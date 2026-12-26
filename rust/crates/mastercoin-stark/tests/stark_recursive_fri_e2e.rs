//! Phase 2B-3 E2E and attack suite for `FriFoldAir`
//! (`recursive_fri_air.rs`): outer SHA-256-FRI Plonky3 STARK proving
//! `F_{p^5}` FRI folding rounds and quotient recomposition from real
//! `P3I3` (`Poseidon2BabyBear<24>`-FRI) inner proofs.
//!
//! Covers: `log_q <= 2` (8 hiding quotient chunks) pin, real inner
//! fold-chain extraction with native and in-circuit verification, and
//! tamper attacks (final value, beta, `is_odd`, cross-network replay,
//! Mainnet gate, oversized-steps DoS).

use std::time::Instant;

use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateDeltaMode, BABY_BEAR_P, MAX_STARK_BATCH_PROOF_BYTES,
};
use mastercoin_stark::config::{Challenge, Val};
use mastercoin_stark::ext5_air::basis_to_challenge;
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::recursive_fri_air::{
    FRI_FOLD_AIR_WIDTH, FRI_FOLD_NUM_PERIODIC, FRI_FOLD_PUBLIC_INPUTS_LEN,
};
use mastercoin_stark::{
    extract_real_inner_fri_fold_chains, fold_binary_native, fri_fold_trace_height,
    keypair_from_seed, prove_fri_fold_batch, prove_inner_private_transfer,
    tree_fold_native, verify_fri_fold_batch, verify_fri_fold_opening_native,
    FriFoldAir, FriFoldBatchClaim, FriFoldChainClaim, FriFoldOpening, FriFoldRound,
    FriQuotientOpening, FriQuotientStep, InputNoteWitness, OutputNoteWitness, StarkDigest,
    TransferWitness, MAX_FRI_FOLD_STEPS,
};
use p3_air::symbolic::AirLayout;
use p3_field::{PrimeCharacteristicRing, TwoAdicField};
use p3_uni_stark::get_log_num_quotient_chunks;

fn ch(v: [u32; 5]) -> Challenge {
    basis_to_challenge([
        Val::new(v[0]),
        Val::new(v[1]),
        Val::new(v[2]),
        Val::new(v[3]),
        Val::new(v[4]),
    ])
}

fn digest_seed(tag: u32) -> StarkDigest {
    StarkDigest([
        tag.wrapping_mul(17).wrapping_add(1) % BABY_BEAR_P,
        tag.wrapping_mul(31).wrapping_add(2) % BABY_BEAR_P,
        tag.wrapping_mul(47).wrapping_add(3) % BABY_BEAR_P,
        tag.wrapping_mul(61).wrapping_add(4) % BABY_BEAR_P,
        tag.wrapping_mul(73).wrapping_add(5) % BABY_BEAR_P,
        tag.wrapping_mul(89).wrapping_add(6) % BABY_BEAR_P,
        tag.wrapping_mul(101).wrapping_add(7) % BABY_BEAR_P,
        tag.wrapping_mul(113).wrapping_add(8) % BABY_BEAR_P,
    ])
}

fn binary_round(
    y0: Challenge,
    y1: Challenge,
    beta: Challenge,
    x_lo: Val,
    position: usize,
) -> FriFoldRound {
    let folded = fold_binary_native(&y0, &y1, &beta, x_lo);
    FriFoldRound {
        evals: vec![y0, y1],
        beta,
        points: vec![x_lo, -x_lo],
        position,
        folded,
    }
}

fn arity8_points(start: Val) -> Vec<Val> {
    let w = Val::two_adic_generator(3usize);
    let mut xs = Vec::with_capacity(8);
    let mut cur = start;
    for _ in 0..8 {
        xs.push(cur);
        cur *= w;
    }
    // Bit-reversed order, matching Plonky3 `fold_row`.
    let orig = xs.clone();
    for i in 0..8 {
        let rev = ((i & 1) << 2) | (i & 2) | ((i & 4) >> 2);
        xs[rev] = orig[i];
    }
    xs
}

fn synthetic_openings() -> (Vec<FriFoldOpening>, FriQuotientOpening) {
    // Chain A: two binary rounds, the second with `is_odd == true`.
    let y0 = ch([3, 5, 7, 11, 13]);
    let y1 = ch([17, 19, 23, 29, 31]);
    let r0 = binary_round(y0, y1, ch([37, 41, 43, 47, 53]), Val::new(12_345), 0);
    let sib = ch([59, 61, 67, 71, 73]);
    let r1 = binary_round(sib, r0.folded, ch([79, 83, 89, 97, 101]), Val::new(54_321), 1);
    assert!(r1.is_odd());
    let chain_a = FriFoldOpening {
        initial: y0,
        rounds: vec![r0, r1.clone()],
        final_value: r1.folded,
    };
    // Chain B: one arity-8 round folded by the binary tree.
    let points = arity8_points(Val::new(98_765));
    let evals: Vec<Challenge> = (0..8)
        .map(|i| {
            ch([
                100 + i * 10,
                200 + i * 10,
                300 + i * 10,
                400 + i * 10,
                500 + i * 10,
            ])
        })
        .collect();
    let beta_b = ch([1009, 1013, 1019, 1021, 1031]);
    let folded_b = tree_fold_native(&evals, &beta_b, &points).unwrap();
    let chain_b = FriFoldOpening {
        initial: evals[3],
        rounds: vec![FriFoldRound {
            evals,
            beta: beta_b,
            points,
            position: 3,
            folded: folded_b,
        }],
        final_value: folded_b,
    };
    let q = FriQuotientOpening {
        steps: vec![
            FriQuotientStep {
                chunk: ch([11, 22, 33, 44, 55]),
                coeff: ch([66, 77, 88, 99, 111]),
            },
            FriQuotientStep {
                chunk: ch([122, 133, 144, 155, 166]),
                coeff: ch([177, 188, 199, 211, 222]),
            },
        ],
        recomposed: ch([11, 22, 33, 44, 55]) * ch([66, 77, 88, 99, 111])
            + ch([122, 133, 144, 155, 166]) * ch([177, 188, 199, 211, 222]),
    };
    (vec![chain_a, chain_b], q)
}

fn assert_log_q_le_2(claim: &FriFoldBatchClaim) {
    let air = FriFoldAir::new(claim).unwrap();
    let layout = AirLayout {
        main_width: FRI_FOLD_AIR_WIDTH,
        num_public_values: FRI_FOLD_PUBLIC_INPUTS_LEN,
        num_periodic_columns: FRI_FOLD_NUM_PERIODIC,
        ..Default::default()
    };
    let height = fri_fold_trace_height(claim).unwrap();
    let log_q = get_log_num_quotient_chunks::<Val, _>(&air, layout, height, 1);
    assert!(
        log_q <= 2,
        "FriFoldAir must keep log_q <= 2 (8 hiding quotient chunks), got {log_q}"
    );
}

#[test]
fn fri_fold_air_synthetic_binary_arity8_and_quotient_prove_verify_and_tamper() {
    let net = LedgerNetwork::Signet;
    let (openings, quotient) = synthetic_openings();
    for op in &openings {
        verify_fri_fold_opening_native(op).unwrap();
    }
    let t0 = Instant::now();
    let (claim, proof_bytes) = prove_fri_fold_batch(net, &openings, &quotient).unwrap();
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_log_q_le_2(&claim);
    let t1 = Instant::now();
    verify_fri_fold_batch(net, &claim, &proof_bytes).unwrap();
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[Phase 2B-3 FriFoldAir synthetic] chains=2 quotient=2: proof={} B, prove={:.1} ms, verify={:.2} ms",
        proof_bytes.len(),
        prove_ms,
        verify_ms
    );

    // Tampered beta is rejected natively before proving.
    let mut bad_beta = openings.clone();
    bad_beta[0].rounds[0].beta += Challenge::ONE;
    assert_eq!(
        prove_fri_fold_batch(net, &bad_beta, &quotient).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Flipped `is_odd` (binary position 1 -> 0) is rejected.
    let mut bad_odd = openings.clone();
    bad_odd[0].rounds[1].position = 0;
    assert!(!bad_odd[0].rounds[1].is_odd());
    assert_eq!(
        prove_fri_fold_batch(net, &bad_odd, &quotient).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Tampered final value is rejected by the verifier.
    let mut bad_final = claim.clone();
    bad_final.chains[0].final_value += Challenge::ONE;
    assert_eq!(
        verify_fri_fold_batch(net, &bad_final, &proof_bytes).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Tampered quotient recomposition is rejected by the verifier.
    let mut bad_q = claim.clone();
    bad_q.recomposed += Challenge::ONE;
    assert_eq!(
        verify_fri_fold_batch(net, &bad_q, &proof_bytes).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
}

#[test]
fn real_inner_fri_fold_chains_extracted_proven_and_verified_in_fri_fold_air() {
    let net = LedgerNetwork::Signet;
    let root = empty_root(net).to_bytes();
    let (_sk, pk) = keypair_from_seed(net, &[0x55; 32]);
    let acct = [0x02; 33];
    let wit = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(digest_seed(1), digest_seed(2)),
            InputNoteWitness::dummy(digest_seed(3), digest_seed(4)),
        ],
        outputs: [
            OutputNoteWitness {
                amount: 99_990,
                pk_hash: pk,
                salt: digest_seed(5),
            },
            OutputNoteWitness {
                amount: 10,
                pk_hash: pk,
                salt: digest_seed(6),
            },
        ],
    };
    let (stmt, inner_proof) = prove_inner_private_transfer(
        net,
        31,
        PrivateDeltaMode::Shield,
        100_000,
        Some(acct),
        root,
        &wit,
    )
    .unwrap();

    // Extract real FRI fold chains and check them natively.
    let ext = extract_real_inner_fri_fold_chains(net, &stmt, &inner_proof)
        .expect("real P3I3 FRI extraction must succeed");
    assert_eq!(ext.witness.degree_bits, 10);
    assert_eq!(ext.fold_openings.len(), 26, "one fold chain per FRI query");
    assert_eq!(ext.log_arities, vec![3, 3, 3, 1]);
    assert_eq!(ext.fri_betas.len(), 4);
    assert_eq!(ext.query_indices.len(), 26);
    assert_eq!(ext.quotient_opening.steps.len(), 8);
    assert_eq!(ext.final_poly.len(), 1);
    for op in &ext.fold_openings {
        assert_eq!(op.rounds.len(), 4);
        verify_fri_fold_opening_native(op).unwrap();
        // Final-poly check: constant final polynomial.
        assert_eq!(op.final_value, ext.final_poly[0]);
    }
    assert_eq!(
        ext.quotient_opening.recomposed,
        ext.witness.recomposed_quotient
    );

    // Prove every extracted chain in ONE outer FriFoldAir proof.
    let t0 = Instant::now();
    let (claim, proof_bytes) =
        prove_fri_fold_batch(net, &ext.fold_openings, &ext.quotient_opening).unwrap();
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(claim.chains.len(), 26);
    assert_eq!(claim.quotient_chunks, 8);
    assert_log_q_le_2(&claim);
    let t1 = Instant::now();
    verify_fri_fold_batch(net, &claim, &proof_bytes).unwrap();
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[Phase 2B-3 FriFoldAir real P3I3] queries=26 rounds/chain=4 quotient=8: proof={} B, prove={:.1} ms, verify={:.2} ms",
        proof_bytes.len(),
        prove_ms,
        verify_ms
    );

    // Tampered `y_final` fails verification.
    let mut bad_final = claim.clone();
    bad_final.chains[0].final_value += Challenge::ONE;
    assert_eq!(
        verify_fri_fold_batch(net, &bad_final, &proof_bytes).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Tampered beta fails natively at prove time.
    let mut bad_beta = ext.fold_openings.clone();
    bad_beta[0].rounds[0].beta += Challenge::ONE;
    assert_eq!(
        prove_fri_fold_batch(net, &bad_beta, &ext.quotient_opening).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Flipped `is_odd` on the final binary round fails at prove time.
    let mut bad_odd = ext.fold_openings.clone();
    let last = bad_odd[0].rounds.len() - 1;
    assert_eq!(bad_odd[0].rounds[last].evals.len(), 2);
    bad_odd[0].rounds[last].position = 1 - bad_odd[0].rounds[last].position;
    assert_eq!(
        prove_fri_fold_batch(net, &bad_odd, &ext.quotient_opening).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Cross-network replay fails.
    assert_eq!(
        verify_fri_fold_batch(LedgerNetwork::Regtest, &claim, &proof_bytes).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Mainnet is gated off on both sides.
    assert_eq!(
        verify_fri_fold_batch(LedgerNetwork::Mainnet, &claim, &proof_bytes).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        prove_fri_fold_batch(
            LedgerNetwork::Mainnet,
            &ext.fold_openings,
            &ext.quotient_opening
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        extract_real_inner_fri_fold_chains(LedgerNetwork::Mainnet, &stmt, &inner_proof)
            .unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Oversized proof bytes are rejected before verification work.
    assert_eq!(
        verify_fri_fold_batch(net, &claim, &vec![0u8; MAX_STARK_BATCH_PROOF_BYTES + 1])
            .unwrap_err(),
        LedgerError::ProofTooLarge
    );

    // Oversized folding steps are rejected (DoS cap).
    let mut big_claim = claim.clone();
    big_claim.chains = vec![FriFoldChainClaim {
        initial: claim.chains[0].initial,
        final_value: claim.chains[0].final_value,
        log_arities: vec![1; MAX_FRI_FOLD_STEPS + 1],
    }];
    assert_eq!(
        verify_fri_fold_batch(net, &big_claim, &proof_bytes).unwrap_err(),
        LedgerError::InvalidPrivateStatement
    );
    let (syn_openings, syn_quotient) = synthetic_openings();
    let many = vec![syn_openings[0].clone(); MAX_FRI_FOLD_STEPS];
    assert_eq!(
        prove_fri_fold_batch(net, &many, &syn_quotient).unwrap_err(),
        LedgerError::InvalidPrivateStatement
    );

    // A tampered inner proof cannot be extracted.
    let mut bad_inner = inner_proof.clone();
    let n = bad_inner.len();
    bad_inner[n - 5] ^= 0xFF;
    assert!(extract_real_inner_fri_fold_chains(net, &stmt, &bad_inner).is_err());
}
