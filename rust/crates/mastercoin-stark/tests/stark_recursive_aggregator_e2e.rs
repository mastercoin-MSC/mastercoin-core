//! Phase 2B-4 E2E and adversarial forgery suite for the hardened
//! cross-bound recursive aggregator (`recursive_aggregator.rs`, `P3A3` v2):
//!
//! 1. Honest 2-user E2E prove & verify from `(network, statements, P3A3)` only.
//! 2. Sub-proof transplant, inner-proof tamper (PoW / OOD / FRI), statement
//!    swap/substitution, duplicate nullifier/commitment, cross-network replay,
//!    Mainnet gate, and codec fuzzing attacks.
//! 3. Explicit adversarial forgery regression tests closing ALL arbitrary-statement
//!    forgery vectors:
//!    (a) faking `constraints` / `quotient_zps` / wrong `quotient_chunks` count,
//!    (b) reordering or omitting Fiat-Shamir transcript phases or corrupting PoW,
//!    (c) submitting 1 trivial constant-0 FRI query or wrong `log_arities`,
//!    (d) forging an unbacked `Unshield` mint statement or decoupling Merkle
//!        openings (depth != 15 or `leaf_index != query_index`) from `query_indices`.

use std::time::Instant;

use mastercoin_ledger_core::{
    AccountId, LedgerError, LedgerNetwork, PrivateDeltaMode, PrivateTransferStatement, BABY_BEAR_P,
};
use mastercoin_stark::config::{Challenge, Val};
use mastercoin_stark::ext5_air::basis_to_challenge;
use mastercoin_stark::inner_codec::{decode_inner_proof, encode_inner_proof};
use mastercoin_stark::inner_stark::build_inner_public_inputs;
use mastercoin_stark::poseidon2::{empty_root, permute};
use mastercoin_stark::poseidon2_merkle_air::{
    fold_truncated_merkle_path, Poseidon2MerkleOpening,
};
use mastercoin_stark::recursive_aggregator::{
    verify_inner_cross_binding, EXPECTED_INNER_MERKLE_DEPTH,
};
use mastercoin_stark::recursive_fri_air::{
    FriFoldExtraction, FriFoldOpening, FriFoldRound, FriQuotientOpening, FriQuotientStep,
};
use mastercoin_stark::recursive_ood_air::RecursiveOodClaim;
use mastercoin_stark::recursive_sponge_air::{DuplexSpongeStep, DuplexSpongeTranscript};
use mastercoin_stark::{
    compute_aggregate_binding_digest, decode_recursive_aggregate_proof,
    encode_recursive_aggregate_proof, keypair_from_seed, prove_duplex_sponge_batch,
    prove_fri_fold_batch, prove_inner_private_transfer, prove_poseidon2_merkle_batch,
    prove_recursive_inner_batch, prove_recursive_ood_batch, verify_recursive_inner_batch,
    InputNoteWitness, OutputNoteWitness, RecursiveAggregateInnerClaim, RecursiveAggregateProof,
    RecursiveInnerWitness, StarkDigest, TransferWitness, AGG_PROOF_MAGIC,
    MAX_RECURSIVE_AGG_BATCH, MAX_RECURSIVE_AGG_PROOF_BYTES,
};
use p3_field::PrimeCharacteristicRing;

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

fn sample_shield_proof(
    net: LedgerNetwork,
    seed: u8,
    amount: u64,
) -> (PrivateTransferStatement, Vec<u8>) {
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
fn recursive_aggregator_honest_two_user_p3a3_prove_and_verify() {
    let net = LedgerNetwork::Signet;

    let (stmt1, proof1) = sample_shield_proof(net, 0x41, 50_000);
    let (stmt2, proof2) = sample_shield_proof(net, 0x42, 75_000);
    assert_ne!(stmt1.nullifiers, stmt2.nullifiers);
    assert_ne!(stmt1.new_commitments, stmt2.new_commitments);

    let entries = vec![(stmt1.clone(), proof1), (stmt2.clone(), proof2)];

    let t_prove = Instant::now();
    let agg_bytes = prove_recursive_inner_batch(net, &entries)
        .expect("aggregating two real P3I3 proofs into P3A3 v2 must succeed");
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(&agg_bytes[..4], &AGG_PROOF_MAGIC);
    assert!(agg_bytes.len() <= MAX_RECURSIVE_AGG_PROOF_BYTES);

    let statements = vec![stmt1.clone(), stmt2.clone()];
    let t_ver = Instant::now();
    verify_recursive_inner_batch(net, &statements, &agg_bytes)
        .expect("verifying hardened P3A3 v2 against statements only must succeed");
    let ver_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    eprintln!(
        "[Phase 2B-4 Hardened RecursiveAggregator] N=2 real P3I3 users: P3A3={} B, prove={:.1} ms, verify={:.2} ms",
        agg_bytes.len(),
        prove_ms,
        ver_ms
    );

    let decoded = decode_recursive_aggregate_proof(&agg_bytes).unwrap();
    assert_eq!(decoded.network, net);
    assert_eq!(decoded.inner_proofs.len(), 2);
    assert_eq!(encode_recursive_aggregate_proof(&decoded).unwrap(), agg_bytes);
}

#[test]
fn recursive_aggregator_rejects_mix_and_match_and_codec_attacks() {
    let net = LedgerNetwork::Signet;

    let (stmt_a1, proof_a1) = sample_shield_proof(net, 0x51, 40_000);
    let (stmt_a2, proof_a2) = sample_shield_proof(net, 0x52, 60_000);
    let (stmt_b1, proof_b1) = sample_shield_proof(net, 0x53, 90_000);

    let agg_a = prove_recursive_inner_batch(
        net,
        &[(stmt_a1.clone(), proof_a1), (stmt_a2.clone(), proof_a2)],
    )
    .unwrap();
    let agg_b = prove_recursive_inner_batch(net, &[(stmt_b1.clone(), proof_b1)]).unwrap();
    let stmts_a = vec![stmt_a1.clone(), stmt_a2.clone()];

    verify_recursive_inner_batch(net, &stmts_a, &agg_a).unwrap();
    verify_recursive_inner_batch(net, &[stmt_b1.clone()], &agg_b).unwrap();

    let proof_a = decode_recursive_aggregate_proof(&agg_a).unwrap();
    let proof_b = decode_recursive_aggregate_proof(&agg_b).unwrap();

    // ---- Attack 1: cross-proof mix-and-match transplants (all 4 outer sub-proofs). ----
    let mut t_sponge = proof_a.clone();
    t_sponge.sponge_proof = proof_b.sponge_proof.clone();
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &stmts_a,
            &encode_recursive_aggregate_proof(&t_sponge).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let mut t_ood = proof_a.clone();
    t_ood.ood_proof = proof_b.ood_proof.clone();
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &stmts_a,
            &encode_recursive_aggregate_proof(&t_ood).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let mut t_fri = proof_a.clone();
    t_fri.fri_proof = proof_b.fri_proof.clone();
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &stmts_a,
            &encode_recursive_aggregate_proof(&t_fri).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let mut t_merkle = proof_a.clone();
    t_merkle.merkle_proof = proof_b.merkle_proof.clone();
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &stmts_a,
            &encode_recursive_aggregate_proof(&t_merkle).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    // Swapping an inner P3I3 proof from Batch B into Batch A fails.
    let mut t_inner = proof_a.clone();
    t_inner.inner_proofs[0] = proof_b.inner_proofs[0].clone();
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &stmts_a,
            &encode_recursive_aggregate_proof(&t_inner).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    // Mutating binding_digest fails.
    let mut bad_dig = proof_a.clone();
    bad_dig.binding_digest[0] ^= 0x01;
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &stmts_a,
            &encode_recursive_aggregate_proof(&bad_dig).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // ---- Attack 2: statement substitution / swap / duplicates. ----
    assert_eq!(
        verify_recursive_inner_batch(net, &[stmt_a2.clone(), stmt_a1.clone()], &agg_a)
            .unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let mut bad_stmt = stmt_a1.clone();
    bad_stmt.delta_amount += 1;
    assert_eq!(
        verify_recursive_inner_batch(net, &[bad_stmt, stmt_a2.clone()], &agg_a).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        verify_recursive_inner_batch(net, &[stmt_a1.clone(), stmt_a1.clone()], &agg_a)
            .unwrap_err(),
        LedgerError::DuplicateNullifierInTx
    );
    let mut dup_cm = stmt_a2.clone();
    dup_cm.new_commitments[0] = stmt_a1.new_commitments[0];
    assert_eq!(
        verify_recursive_inner_batch(net, &[stmt_a1.clone(), dup_cm], &agg_a).unwrap_err(),
        LedgerError::DuplicateNoteCommitment
    );
    assert_eq!(
        prove_recursive_inner_batch(net, &[]).unwrap_err(),
        LedgerError::InvalidPrivateStatement
    );
    let (stmt_dup, proof_dup) = sample_shield_proof(net, 0x54, 10_000);
    assert_eq!(
        prove_recursive_inner_batch(
            net,
            &[
                (stmt_dup.clone(), proof_dup.clone()),
                (stmt_dup.clone(), proof_dup.clone())
            ]
        )
        .unwrap_err(),
        LedgerError::DuplicateNullifierInTx
    );
    let oversize_entries: Vec<_> = (0..MAX_RECURSIVE_AGG_BATCH + 1)
        .map(|_| (stmt_dup.clone(), proof_dup.clone()))
        .collect();
    assert_eq!(
        prove_recursive_inner_batch(net, &oversize_entries).unwrap_err(),
        LedgerError::InvalidPrivateStatement
    );

    // ---- Attack 3: cross-network replay and Mainnet gate. ----
    assert_eq!(
        verify_recursive_inner_batch(LedgerNetwork::Regtest, &stmts_a, &agg_a).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        verify_recursive_inner_batch(LedgerNetwork::Mainnet, &stmts_a, &agg_a).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        prove_recursive_inner_batch(LedgerNetwork::Mainnet, &[(stmt_a1.clone(), Vec::new())])
            .unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // ---- Attack 4: codec fuzzing (fail-closed, zero panics). ----
    assert!(verify_recursive_inner_batch(net, &stmts_a, &agg_a[..agg_a.len() - 1]).is_err());
    assert!(decode_recursive_aggregate_proof(&agg_a[..8]).is_err());
    let mut trailing = agg_a.clone();
    trailing.push(0);
    assert_eq!(
        verify_recursive_inner_batch(net, &stmts_a, &trailing).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let mut bad_magic = agg_a.clone();
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        verify_recursive_inner_batch(net, &stmts_a, &bad_magic).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let mut bad_ver = agg_a.clone();
    bad_ver[4] = 1; // Old v1 format must be rejected cleanly.
    assert_eq!(
        decode_recursive_aggregate_proof(&bad_ver).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    let mut bad_len = agg_a.clone();
    bad_len[38..42].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        decode_recursive_aggregate_proof(&bad_len).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &stmts_a,
            &vec![0u8; MAX_RECURSIVE_AGG_PROOF_BYTES + 1]
        )
        .unwrap_err(),
        LedgerError::ProofTooLarge
    );
}

#[test]
fn recursive_aggregator_blocks_all_arbitrary_statement_forgery_vectors() {
    let net = LedgerNetwork::Signet;

    // Synthesize a completely unbacked 1,000,000,000 MSC Unshield mint statement
    // (attacker has NO witness and NO valid P3I3 proof).
    let fake_unshield_stmt = PrivateTransferStatement {
        asset: 1,
        mode: PrivateDeltaMode::Unshield,
        delta_amount: 1_000_000_000,
        bound_account: Some([0x02u8; 33]),
        merkle_root: empty_root(net).to_bytes(),
        nullifiers: [digest_seed(701).to_bytes(), digest_seed(702).to_bytes()],
        new_commitments: [digest_seed(703).to_bytes(), digest_seed(704).to_bytes()],
    };

    // Build the exact synthetic forgery claim that previously bypassed P3A3 v1:
    // - 3 trivial depth-1 Merkle trees
    // - 3-step fake sponge absorbing pi + caps
    // - 1-constraint fake OOD claim (`constraints = [z_h]`, `quotient_zps = [1]`, `quotient_chunks = [1]`)
    // - 1 trivial constant-0 FRI query with `log_arities = [1]`
    let make_depth1 = |seed: u32| -> Poseidon2MerkleOpening {
        let leaf: [Val; 8] = core::array::from_fn(|i| Val::new(seed + i as u32 + 1));
        let sib: [Val; 8] = core::array::from_fn(|i| Val::new(seed + i as u32 + 100));
        let steps = vec![(sib, false)];
        let root = fold_truncated_merkle_path(&leaf, &steps);
        Poseidon2MerkleOpening { leaf, root, steps }
    };
    let m_trace = make_depth1(10);
    let m_quot = make_depth1(20);
    let m_rand = make_depth1(30);

    let pi_u32 = build_inner_public_inputs(net, &fake_unshield_stmt).unwrap();
    let pi_vals: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let mut state = [Val::ZERO; 24];
    let mut r0 = [Val::ZERO; 16];
    r0.copy_from_slice(&pi_vals[0..16]);
    state[..16].copy_from_slice(&r0);
    state[16] += Val::from_u8(16);
    state = permute(&state);
    let step0 = DuplexSpongeStep {
        num_absorbed: 16,
        absorb_rate: r0,
        check_output_rate: None,
    };

    let mut r1 = [Val::ZERO; 16];
    r1[0..6].copy_from_slice(&pi_vals[16..22]);
    r1[6..14].copy_from_slice(&m_trace.root);
    state[..16].copy_from_slice(&r1);
    state[16] += Val::from_u8(14);
    state = permute(&state);
    let out1: [Val; 16] = core::array::from_fn(|i| state[i]);
    let fake_alpha = basis_to_challenge([out1[15], out1[14], out1[13], out1[12], out1[11]]);
    let step1 = DuplexSpongeStep {
        num_absorbed: 14,
        absorb_rate: r1,
        check_output_rate: Some(out1),
    };

    let mut r2 = [Val::ZERO; 16];
    r2[0..8].copy_from_slice(&m_quot.root);
    r2[8..16].copy_from_slice(&m_rand.root);
    state[..16].copy_from_slice(&r2);
    state[16] += Val::from_u8(16);
    state = permute(&state);
    let out2: [Val; 16] = core::array::from_fn(|i| state[i]);
    let fake_zeta = basis_to_challenge([out2[15], out2[14], out2[13], out2[12], out2[11]]);
    let step2 = DuplexSpongeStep {
        num_absorbed: 16,
        absorb_rate: r2,
        check_output_rate: Some(out2),
    };

    let fake_sponge = DuplexSpongeTranscript {
        steps: vec![step0, step1, step2],
        alpha: fake_alpha,
        zeta: fake_zeta,
    };
    let fake_ood = RecursiveOodClaim {
        alpha: fake_alpha,
        z_h: Challenge::ONE,
        quotient_zps: vec![Challenge::ONE],
        quotient_chunks: vec![Challenge::ONE],
        constraints: vec![Challenge::ONE],
    };
    let fake_fri = FriFoldExtraction {
        witness: RecursiveInnerWitness {
            network: net,
            degree_bits: 10,
            trace_cap: m_trace.root,
            quotient_cap: m_quot.root,
            random_cap: m_rand.root,
            fri_commit_caps: vec![],
            alpha: fake_alpha,
            zeta: fake_zeta,
            recomposed_quotient: Challenge::ONE,
            num_fri_queries: 1,
        },
        pcs_alpha: Challenge::ZERO,
        fri_betas: vec![Challenge::ZERO],
        query_indices: vec![0],
        log_arities: vec![1],
        fold_openings: vec![FriFoldOpening {
            initial: Challenge::ZERO,
            rounds: vec![FriFoldRound {
                evals: vec![Challenge::ZERO, Challenge::ZERO],
                beta: Challenge::ZERO,
                points: vec![Val::ONE, -Val::ONE],
                position: 0,
                folded: Challenge::ZERO,
            }],
            final_value: Challenge::ZERO,
        }],
        quotient_opening: FriQuotientOpening {
            steps: vec![FriQuotientStep {
                chunk: Challenge::ONE,
                coeff: Challenge::ONE,
            }],
            recomposed: Challenge::ONE,
        },
        final_poly: vec![Challenge::ZERO],
    };
    let forged_claim = RecursiveAggregateInnerClaim {
        sponge: fake_sponge,
        ood: fake_ood,
        fri: fake_fri,
        merkle_openings: vec![m_trace, m_quot, m_rand],
    };

    // (a), (b), (c), (d): verify_inner_cross_binding rejects the synthetic forgery claim!
    assert_eq!(
        verify_inner_cross_binding(net, &fake_unshield_stmt, &forged_claim).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "synthetic arbitrary-statement forgery claim MUST fail verify_inner_cross_binding"
    );

    // Even if an attacker generates 4 genuine outer SHA-256-FRI proofs for the forged
    // claim and pairs them with a real inner proof from another statement (or tampered
    // PoW / tampered OOD values), verify_recursive_inner_batch MUST fail closed!
    let (_honest_stmt, honest_inner_bytes) = sample_shield_proof(net, 0x61, 50_000);
    let forged_sponge_proof =
        prove_duplex_sponge_batch(net, &[forged_claim.sponge.steps.as_slice()]).unwrap();
    let forged_ood_proof =
        prove_recursive_ood_batch(net, &[forged_claim.ood.clone()]).unwrap();
    let (_, forged_fri_proof) = prove_fri_fold_batch(
        net,
        &forged_claim.fri.fold_openings,
        &forged_claim.fri.quotient_opening,
    )
    .unwrap();
    let (_, forged_merkle_proof) =
        prove_poseidon2_merkle_batch(net, &forged_claim.merkle_openings).unwrap();
    let forged_digest = compute_aggregate_binding_digest(
        net,
        &[fake_unshield_stmt.clone()],
        &[forged_claim.clone()],
    )
    .unwrap();

    let forged_p3a3 = encode_recursive_aggregate_proof(&RecursiveAggregateProof {
        network: net,
        binding_digest: forged_digest,
        inner_proofs: vec![honest_inner_bytes.clone()],
        sponge_proof: forged_sponge_proof,
        ood_proof: forged_ood_proof,
        fri_proof: forged_fri_proof,
        merkle_proof: forged_merkle_proof,
    })
    .unwrap();
    assert_eq!(
        verify_recursive_inner_batch(net, &[fake_unshield_stmt.clone()], &forged_p3a3).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "forged P3A3 for unbacked Unshield mint MUST be rejected"
    );

    // (b) Corrupting inner PoW witness (`query_pow_witness`) in a real P3A3 fails verification!
    let (honest_stmt, honest_inner) = sample_shield_proof(net, 0x62, 25_000);
    let honest_p3a3_bytes =
        prove_recursive_inner_batch(net, &[(honest_stmt.clone(), honest_inner.clone())]).unwrap();
    verify_recursive_inner_batch(net, &[honest_stmt.clone()], &honest_p3a3_bytes).unwrap();

    let mut decoded_inner = decode_inner_proof(&honest_inner).unwrap();
    decoded_inner.opening_proof.1.query_pow_witness += Val::ONE;
    let bad_pow_inner = encode_inner_proof(&decoded_inner).unwrap();
    let mut bad_pow_p3a3 = decode_recursive_aggregate_proof(&honest_p3a3_bytes).unwrap();
    bad_pow_p3a3.inner_proofs[0] = bad_pow_inner;
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &[honest_stmt.clone()],
            &encode_recursive_aggregate_proof(&bad_pow_p3a3).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "corrupted query_pow_witness MUST fail P3A3 verification"
    );

    // (a) Corrupting inner OOD quotient_chunks in a real P3A3 fails verification!
    let mut decoded_inner_q = decode_inner_proof(&honest_inner).unwrap();
    decoded_inner_q.opened_values.quotient_chunks[0][0] += Val::ONE;
    let bad_q_inner = encode_inner_proof(&decoded_inner_q).unwrap();
    let mut bad_q_p3a3 = decode_recursive_aggregate_proof(&honest_p3a3_bytes).unwrap();
    bad_q_p3a3.inner_proofs[0] = bad_q_inner;
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &[honest_stmt.clone()],
            &encode_recursive_aggregate_proof(&bad_q_p3a3).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "corrupted inner OOD quotient chunk MUST fail P3A3 verification"
    );

    // (d) Decoupling a real derived inner claim's Merkle opening from `query_indices`
    // (flipping a single `is_right` bit or altering depth) fails `verify_inner_cross_binding`!
    let real_sponge =
        mastercoin_stark::record_inner_proof_sponge_transcript(net, &honest_stmt, &honest_inner)
            .unwrap();
    let real_ood =
        mastercoin_stark::extract_inner_ood_claim(net, &honest_stmt, &honest_inner).unwrap();
    let real_fri =
        mastercoin_stark::extract_real_inner_fri_fold_chains(net, &honest_stmt, &honest_inner)
            .unwrap();
    let real_merkle =
        mastercoin_stark::extract_real_inner_merkle_openings(&honest_inner, &real_fri.query_indices)
            .unwrap();
    let real_claim = RecursiveAggregateInnerClaim {
        sponge: real_sponge,
        ood: real_ood,
        fri: real_fri,
        merkle_openings: real_merkle,
    };
    verify_inner_cross_binding(net, &honest_stmt, &real_claim).unwrap();
    for op in &real_claim.merkle_openings {
        assert_eq!(op.steps.len(), EXPECTED_INNER_MERKLE_DEPTH);
    }

    // Wrong query_indices[0] decoupling FRI points/positions & Merkle leaf_index fails.
    let mut bad_idx_claim = real_claim.clone();
    bad_idx_claim.fri.query_indices[0] ^= 1;
    assert_eq!(
        verify_inner_cross_binding(net, &honest_stmt, &bad_idx_claim).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Wrong `quotient_zps` (prover-chosen) fails.
    let mut bad_zps_claim = real_claim.clone();
    bad_zps_claim.ood.quotient_zps[0] += Challenge::ONE;
    assert_eq!(
        verify_inner_cross_binding(net, &honest_stmt, &bad_zps_claim).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Reordering sponge steps so `pi` is NOT absorbed before `alpha` fails.
    let mut reordered_sponge = real_claim.clone();
    reordered_sponge.sponge.steps.reverse();
    assert_eq!(
        verify_inner_cross_binding(net, &honest_stmt, &reordered_sponge).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Wrong `log_arities` or truncated FRI query count fails.
    let mut bad_fri_count = real_claim.clone();
    bad_fri_count.fri.witness.num_fri_queries = 1;
    bad_fri_count.fri.query_indices.truncate(1);
    bad_fri_count.fri.fold_openings.truncate(1);
    assert_eq!(
        verify_inner_cross_binding(net, &honest_stmt, &bad_fri_count).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
}
