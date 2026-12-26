//! Phase 2B-3 E2E & attack suite for `DuplexSpongeAir`:
//! Proves and verifies the ENTIRE `DuplexChallenger<BabyBear, Poseidon2BabyBear<24>, 24, 16>`
//! Fiat-Shamir transcript of REAL `P3I3` inner STARK proofs (`prove_inner_private_transfer`)
//! inside ONE outer SHA-256-FRI Plonky3 STARK proof (8 hiding quotient chunks).

use std::time::Instant;

use mastercoin_ledger_core::{AccountId, LedgerError, LedgerNetwork, PrivateDeltaMode, BABY_BEAR_P};
use mastercoin_stark::config::{batch_verifier_config, Val};
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::recursive_sponge_air::{
    sponge_air_trace_height, DuplexSpongeAir, DuplexSpongeStep, MAX_SPONGE_AIR_STEPS,
    SPONGE_AIR_WIDTH, SPONGE_NUM_PERIODIC, SPONGE_PUBLIC_INPUTS_LEN,
};
use mastercoin_stark::{
    execute_duplex_sponge_native, keypair_from_seed, prove_duplex_sponge_batch,
    prove_inner_private_transfer, record_inner_proof_sponge_transcript, verify_duplex_sponge_batch,
    InputNoteWitness, OutputNoteWitness, StarkDigest, TransferWitness,
};
use p3_air::symbolic::AirLayout;
use p3_commit::Pcs;
use p3_field::PrimeCharacteristicRing;
use p3_uni_stark::{get_log_num_quotient_chunks_for_domain, StarkGenericConfig};

fn digest_seed(tag: u32) -> StarkDigest {
    StarkDigest([
        tag.wrapping_mul(17).wrapping_add(1) % BABY_BEAR_P,
        tag.wrapping_mul(31).wrapping_add(2) % BABY_BEAR_P,
        tag.wrapping_mul(47).wrapping_add(3) % BABY_BEAR_P,
        tag.wrapping_mul(61).wrapping_add(4) % BABY_BEAR_P,
        tag.wrapping_mul(73).wrapping_add(5) % BABY_BEAR_P,
        tag.wrapping_mul(89).wrapping_add(6) % BABY_BEAR_P,
        tag.wrapping_mul(97).wrapping_add(7) % BABY_BEAR_P,
        tag.wrapping_mul(101).wrapping_add(8) % BABY_BEAR_P,
    ])
}

fn sample_shield_proof(
    net: LedgerNetwork,
    seed: u8,
    amount: u64,
) -> (mastercoin_ledger_core::PrivateTransferStatement, Vec<u8>) {
    let root = empty_root(net).to_bytes();
    let (_sk, pk) = keypair_from_seed(net, &[seed; 32]);
    let mut acct: AccountId = [0x02u8; 33];
    acct[1] = seed;
    let wit = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(
                digest_seed(seed as u32 * 10 + 1),
                digest_seed(seed as u32 * 10 + 2),
            ),
            InputNoteWitness::dummy(
                digest_seed(seed as u32 * 10 + 3),
                digest_seed(seed as u32 * 10 + 4),
            ),
        ],
        outputs: [
            OutputNoteWitness {
                amount,
                pk_hash: pk,
                salt: digest_seed(seed as u32 * 10 + 5),
            },
            OutputNoteWitness {
                amount: 0,
                pk_hash: pk,
                salt: digest_seed(seed as u32 * 10 + 6),
            },
        ],
    };
    prove_inner_private_transfer(
        net,
        1,
        PrivateDeltaMode::Shield,
        amount,
        Some(acct),
        root,
        &wit,
    )
    .unwrap()
}

#[test]
fn duplex_sponge_air_verifies_real_multi_user_p3i3_transcripts_and_rejects_tamper() {
    let net = LedgerNetwork::Signet;

    // Generate 2 real independent users' P3I3 inner proofs (each with fresh OS CSPRNG hiding).
    let (stmt1, proof1) = sample_shield_proof(net, 0x21, 50_000);
    let (stmt2, proof2) = sample_shield_proof(net, 0x22, 75_000);

    // Record the ENTIRE DuplexChallenger transcript of both real P3I3 verifications!
    let t1 = record_inner_proof_sponge_transcript(net, &stmt1, &proof1)
        .expect("recording user 1 P3I3 sponge transcript must succeed");
    let t2 = record_inner_proof_sponge_transcript(net, &stmt2, &proof2)
        .expect("recording user 2 P3I3 sponge transcript must succeed");
    assert!(
        t1.steps.len() >= 10 && t2.steps.len() >= 10,
        "real P3I3 transcript should perform >= 10 duplexing steps (got {}, {})",
        t1.steps.len(),
        t2.steps.len()
    );
    assert_ne!(t1.alpha, t2.alpha);
    assert_ne!(t1.zeta, t2.zeta);

    // Native reference execution must succeed on both recorded transcripts.
    let end1 = execute_duplex_sponge_native(&t1.steps).expect("native replay t1");
    let end2 = execute_duplex_sponge_native(&t2.steps).expect("native replay t2");
    assert_ne!(end1, end2);

    let batch_refs: [&[DuplexSpongeStep]; 2] = [&t1.steps, &t2.steps];

    // Pin actual domain-aware quotient chunks <= 8 (log_q <= 2) under HidingFriPcs!
    let air = DuplexSpongeAir::new(&batch_refs).unwrap();
    let cfg = batch_verifier_config();
    let height = sponge_air_trace_height(&batch_refs).unwrap();
    let init_domain = <mastercoin_stark::config::Pcs as Pcs<
        mastercoin_stark::config::Challenge,
        mastercoin_stark::config::Challenger,
    >>::natural_domain_for_degree(cfg.pcs(), height);
    let layout = AirLayout {
        main_width: SPONGE_AIR_WIDTH,
        num_public_values: SPONGE_PUBLIC_INPUTS_LEN,
        num_periodic_columns: SPONGE_NUM_PERIODIC,
        ..Default::default()
    };
    let log_q = get_log_num_quotient_chunks_for_domain::<Val, _>(&air, layout, init_domain, 1);
    assert!(
        log_q <= 2,
        "DuplexSpongeAir must stay within 8 hiding quotient chunks (log_q <= 2), got {log_q}"
    );

    // Prove BOTH real P3I3 Fiat-Shamir transcripts inside ONE outer SHA-256-FRI STARK proof!
    let t_prove = Instant::now();
    let agg_proof = prove_duplex_sponge_batch(net, &batch_refs)
        .expect("proving real multi-user DuplexSpongeAir batch must succeed");
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    let t_ver = Instant::now();
    verify_duplex_sponge_batch(net, &batch_refs, &agg_proof)
        .expect("verifying real multi-user DuplexSpongeAir batch must succeed");
    let ver_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    eprintln!(
        "[Phase 2B-3 DuplexSpongeAir] K=2 real P3I3 transcripts ({} total sponge permutations): log_q={}, proof={} B, prove={:.1} ms, verify={:.2} ms",
        t1.steps.len() + t2.steps.len(),
        log_q,
        agg_proof.len(),
        prove_ms,
        ver_ms
    );

    // Negative tamper tests:
    // 1. Tampering any pinned squeezed challenge rate (e.g. final output rate) fails verification.
    let mut bad_t1 = t1.steps.clone();
    let last = bad_t1.last_mut().unwrap();
    last.check_output_rate.as_mut().unwrap()[0] += Val::ONE;
    assert_eq!(
        verify_duplex_sponge_batch(net, &[&bad_t1, &t2.steps], &agg_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 2. Tampering any absorbed input element fails verification.
    let mut bad_abs = t1.steps.clone();
    let first_abs = bad_abs.iter_mut().find(|s| s.num_absorbed > 0).unwrap();
    first_abs.absorb_rate[0] += Val::ONE;
    assert_eq!(
        verify_duplex_sponge_batch(net, &[&bad_abs, &t2.steps], &agg_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 3. Cross-network replay fails.
    assert_eq!(
        verify_duplex_sponge_batch(LedgerNetwork::Regtest, &batch_refs, &agg_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 4. Mainnet stays fail-closed.
    assert_eq!(
        verify_duplex_sponge_batch(LedgerNetwork::Mainnet, &batch_refs, &agg_proof).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // 5. Oversized step count rejected cleanly before trace allocation.
    let huge = vec![
        DuplexSpongeStep {
            num_absorbed: 0,
            absorb_rate: [Val::ZERO; 16],
            check_output_rate: None,
        };
        MAX_SPONGE_AIR_STEPS + 1
    ];
    assert_eq!(
        verify_duplex_sponge_batch(net, &[&huge], &agg_proof).unwrap_err(),
        LedgerError::InvalidPrivateStatement
    );

    // 6. Non-canonical pure squeeze (`num_absorbed == 0` with non-zero `absorb_rate`) is rejected.
    let mut non_canon_squeeze = t1.steps.clone();
    if let Some(sq) = non_canon_squeeze.iter_mut().find(|s| s.num_absorbed == 0) {
        sq.absorb_rate[0] = Val::ONE;
        assert_eq!(
            execute_duplex_sponge_native(&non_canon_squeeze).unwrap_err(),
            LedgerError::InvalidPrivateStatement
        );
        assert_eq!(
            verify_duplex_sponge_batch(net, &[&non_canon_squeeze, &t2.steps], &agg_proof)
                .unwrap_err(),
            LedgerError::InvalidPrivateStatement
        );
    } else {
        let mut fake = [Val::ZERO; 16];
        fake[0] = Val::ONE;
        let bad_step = [DuplexSpongeStep {
            num_absorbed: 0,
            absorb_rate: fake,
            check_output_rate: None,
        }];
        assert_eq!(
            execute_duplex_sponge_native(&bad_step).unwrap_err(),
            LedgerError::InvalidPrivateStatement
        );
        assert_eq!(
            verify_duplex_sponge_batch(net, &[&bad_step], &agg_proof).unwrap_err(),
            LedgerError::InvalidPrivateStatement
        );
    }
}
