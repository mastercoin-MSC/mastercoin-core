//! Phase 2B-5 E2E and attack suite for the unified recursive
//! aggregator (`unified_recursive_air.rs`, `P3U3` codec): two
//! independent users generate real `P3I3` inner proofs, an
//! untrusted aggregator folds them into ONE single
//! `UnifiedRecursiveAir` outer SHA-256-FRI proof, and the
//! verifier checks it against only `(network, statements,
//! P3U3)`. The size must fit under Bitcoin's Taproot
//! standardness cap, unlike the 4-proof `P3A3` bundle.

use std::time::Instant;

use mastercoin_ledger_core::{
    AccountId, LedgerError, LedgerNetwork, PrivateDeltaMode, BABY_BEAR_P,
};
use mastercoin_stark::config::{Challenge, Val};
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::{
    decode_unified_recursive_proof, encode_unified_recursive_proof, keypair_from_seed,
    prove_inner_private_transfer, prove_unified_recursive_batch, unified_log_num_quotient_chunks,
    unified_num_quotient_chunks, unified_trace_height, verify_unified_recursive_batch,
    with_unified_outer_degree_bits, InputNoteWitness, OutputNoteWitness, StarkDigest,
    TransferWitness, UnifiedRecursiveAir, BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES,
    MAX_UNIFIED_BATCH, MAX_UNIFIED_PROOF_BYTES, UNIFIED_AIR_WIDTH, UNIFIED_PROOF_MAGIC,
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
fn unified_recursive_honest_two_user_single_proof_prove_and_verify() {
    let net = LedgerNetwork::Signet;
    let (stmt1, proof1) = sample_shield_proof(net, 0x41, 50_000);
    let (stmt2, proof2) = sample_shield_proof(net, 0x42, 75_000);
    assert_ne!(stmt1.nullifiers, stmt2.nullifiers);
    assert_ne!(stmt1.new_commitments, stmt2.new_commitments);

    let entries = vec![(stmt1.clone(), proof1), (stmt2.clone(), proof2)];
    let t_prove = Instant::now();
    let p3u3_bytes = prove_unified_recursive_batch(net, &entries)
        .expect("aggregating two real P3I3 proofs into one unified proof must succeed");
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(&p3u3_bytes[..4], &UNIFIED_PROOF_MAGIC);
    assert!(p3u3_bytes.len() <= MAX_UNIFIED_PROOF_BYTES);
    assert!(
        p3u3_bytes.len() < BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES,
        "P3U3 {} B must fit under Bitcoin Taproot standardness cap {} B",
        p3u3_bytes.len(),
        BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES
    );

    let decoded = decode_unified_recursive_proof(&p3u3_bytes).unwrap();
    assert_eq!(decoded.network, net);
    assert_eq!(decoded.inners.len(), 2);
    assert_eq!(encode_unified_recursive_proof(&decoded).unwrap(), p3u3_bytes);

    // Exactly ONE outer STARK proof, width 156, log_q pinned.
    let outer_bytes = decoded.outer_proof.len();
    let height = unified_trace_height(&decoded.inners).unwrap();
    let air = UnifiedRecursiveAir::new(&decoded.inners).unwrap();
    let log_q = unified_log_num_quotient_chunks(&air, height).unwrap();
    assert_eq!(UNIFIED_AIR_WIDTH, 156);
    assert!(
        log_q <= 2,
        "log_q must be pinned <= 2, got {log_q}"
    );
    assert_eq!(unified_num_quotient_chunks(log_q), 8);
    eprintln!(
        "[Phase 2B-5 UnifiedRecursive] width={}, height={}, log_q={}, quotient_chunks={}",
        UNIFIED_AIR_WIDTH,
        height,
        log_q,
        unified_num_quotient_chunks(log_q)
    );

    let statements = vec![stmt1.clone(), stmt2.clone()];
    let t_ver = Instant::now();
    verify_unified_recursive_batch(net, &statements, &p3u3_bytes)
        .expect("verifying single unified proof against statements only must succeed");
    let ver_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    eprintln!(
        "[Phase 2B-5 UnifiedRecursive] N=2 real P3I3 users: outer_stark_proof={} B, total_P3U3={} B, cap={} B, prove={:.1} ms, verify={:.2} ms, log_q={}",
        outer_bytes,
        p3u3_bytes.len(),
        BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES,
        prove_ms,
        ver_ms,
        log_q
    );
}

#[test]
fn unified_recursive_rejects_tampering_splice_and_codec_attacks() {
    let net = LedgerNetwork::Signet;
    let (stmt_a1, proof_a1) = sample_shield_proof(net, 0x51, 40_000);
    let (stmt_a2, proof_a2) = sample_shield_proof(net, 0x52, 60_000);
    let (stmt_b1, proof_b1) = sample_shield_proof(net, 0x53, 90_000);

    let agg_a = prove_unified_recursive_batch(
        net,
        &[(stmt_a1.clone(), proof_a1), (stmt_a2.clone(), proof_a2)],
    )
    .unwrap();
    let agg_b = prove_unified_recursive_batch(net, &[(stmt_b1.clone(), proof_b1)]).unwrap();
    let stmts_a = vec![stmt_a1.clone(), stmt_a2.clone()];
    verify_unified_recursive_batch(net, &stmts_a, &agg_a).unwrap();
    verify_unified_recursive_batch(net, &[stmt_b1.clone()], &agg_b).unwrap();

    let proof_a = decode_unified_recursive_proof(&agg_a).unwrap();
    let proof_b = decode_unified_recursive_proof(&agg_b).unwrap();

    // Transplanted single outer proof from batch B.
    let mut t_outer = proof_a.clone();
    t_outer.outer_proof = proof_b.outer_proof.clone();
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_outer).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "transplanted outer proof must fail"
    );
    assert_eq!(
        verify_unified_recursive_batch(net, &stmts_a, &agg_b).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // Tampered sponge output: pinned output rate of a checked step.
    let mut t_sponge = proof_a.clone();
    let step = t_sponge.inners[0]
        .sponge
        .steps
        .iter_mut()
        .find(|s| s.check_output_rate.is_some())
        .expect("checked sponge step");
    step.check_output_rate.as_mut().unwrap()[0] += Val::ONE;
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_sponge).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "tampered sponge output must fail"
    );

    // Tampered Merkle root.
    let mut t_merkle = proof_a.clone();
    t_merkle.inners[0].merkle_openings[0].root[0] += Val::ONE;
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_merkle).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "tampered Merkle root must fail"
    );

    // Tampered OOD constraint.
    let mut t_ood = proof_a.clone();
    t_ood.inners[0].ood.constraints[0] += Challenge::ONE;
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_ood).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "tampered OOD constraint must fail"
    );

    // Tampered FRI y_final (final folded value of a fold chain).
    let mut t_fri = proof_a.clone();
    t_fri.inners[0].fri.fold_openings[0].final_value += Challenge::ONE;
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_fri).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "tampered FRI y_final must fail"
    );

    // Alpha splice.
    let mut splice_alpha = proof_a.clone();
    splice_alpha.inners[0].ood.alpha += Challenge::ONE;
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&splice_alpha).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "spliced alpha must fail"
    );
    // Zeta splice (FRI witness zeta vs sponge zeta).
    let mut splice_zeta = proof_a.clone();
    splice_zeta.inners[0].fri.witness.zeta += Challenge::ONE;
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&splice_zeta).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "spliced zeta must fail"
    );
    // Z_H splice.
    let mut splice_zh = proof_a.clone();
    splice_zh.inners[1].ood.z_h += Challenge::ONE;
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&splice_zh).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "spliced z_h must fail"
    );

    // Tampered outer proof bytes.
    let mut t_bytes = proof_a.clone();
    let mid = t_bytes.outer_proof.len() / 2;
    t_bytes.outer_proof[mid] ^= 0xFF;
    assert!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_bytes).unwrap()
        )
        .is_err(),
        "tampered outer proof bytes must fail"
    );

    // Wrong degree_bits in the single outer proof.
    let mut t_degree = proof_a.clone();
    let decoded_outer_degree =
        mastercoin_stark::parse_unified_outer_degree_bits(&proof_a.outer_proof).unwrap();
    t_degree.outer_proof =
        with_unified_outer_degree_bits(&proof_a.outer_proof, decoded_outer_degree + 1).unwrap();
    assert_eq!(
        verify_unified_recursive_batch(
            net,
            &stmts_a,
            &encode_unified_recursive_proof(&t_degree).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "wrong degree_bits must fail"
    );

    // Statement swap / substitution / duplicates.
    assert_eq!(
        verify_unified_recursive_batch(net, &[stmt_a2.clone(), stmt_a1.clone()], &agg_a)
            .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "swapped statements must fail"
    );
    let mut bad_stmt = stmt_a1.clone();
    bad_stmt.delta_amount += 1;
    assert_eq!(
        verify_unified_recursive_batch(net, &[bad_stmt, stmt_a2.clone()], &agg_a).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "substituted statement must fail"
    );
    assert_eq!(
        verify_unified_recursive_batch(net, &[stmt_a1.clone(), stmt_a1.clone()], &agg_a)
            .unwrap_err(),
        LedgerError::DuplicateNullifierInTx,
        "duplicate nullifier must fail"
    );
    let mut dup_cm = stmt_a2.clone();
    dup_cm.new_commitments[0] = stmt_a1.new_commitments[0];
    assert_eq!(
        verify_unified_recursive_batch(net, &[stmt_a1.clone(), dup_cm], &agg_a).unwrap_err(),
        LedgerError::DuplicateNoteCommitment,
        "duplicate commitment must fail"
    );
    assert_eq!(
        prove_unified_recursive_batch(net, &[]).unwrap_err(),
        LedgerError::InvalidPrivateStatement
    );
    let (stmt_dup, proof_dup) = sample_shield_proof(net, 0x54, 10_000);
    assert_eq!(
        prove_unified_recursive_batch(
            net,
            &[
                (stmt_dup.clone(), proof_dup.clone()),
                (stmt_dup.clone(), proof_dup.clone())
            ]
        )
        .unwrap_err(),
        LedgerError::DuplicateNullifierInTx
    );
    let oversize_entries: Vec<_> = (0..MAX_UNIFIED_BATCH + 1)
        .map(|_| (stmt_dup.clone(), proof_dup.clone()))
        .collect();
    assert_eq!(
        prove_unified_recursive_batch(net, &oversize_entries).unwrap_err(),
        LedgerError::InvalidPrivateStatement
    );

    // Cross-network replay and Mainnet gate.
    assert_eq!(
        verify_unified_recursive_batch(LedgerNetwork::Regtest, &stmts_a, &agg_a).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "cross-network replay must fail"
    );
    assert_eq!(
        verify_unified_recursive_batch(LedgerNetwork::Mainnet, &stmts_a, &agg_a).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "Mainnet verifier gate must fail"
    );
    assert_eq!(
        prove_unified_recursive_batch(LedgerNetwork::Mainnet, &[(stmt_a1.clone(), Vec::new())])
            .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "Mainnet prover gate must fail"
    );

    // Codec fuzzing.
    assert!(verify_unified_recursive_batch(net, &stmts_a, &agg_a[..agg_a.len() - 1]).is_err());
    assert!(decode_unified_recursive_proof(&agg_a[..8]).is_err());
    let mut trailing = agg_a.clone();
    trailing.push(0);
    assert_eq!(
        verify_unified_recursive_batch(net, &stmts_a, &trailing).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "trailing byte must fail"
    );
    let mut bad_magic = agg_a.clone();
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        verify_unified_recursive_batch(net, &stmts_a, &bad_magic).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "bad magic must fail"
    );
    let mut bad_version = agg_a.clone();
    bad_version[4] = 0xFF;
    assert_eq!(
        decode_unified_recursive_proof(&bad_version).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "bad version must fail"
    );
    let mut bad_len = agg_a.clone();
    bad_len[38..42].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        decode_unified_recursive_proof(&bad_len).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "corrupted length must fail"
    );
    assert_eq!(
        verify_unified_recursive_batch(net, &stmts_a, &vec![0u8; MAX_UNIFIED_PROOF_BYTES + 1])
            .unwrap_err(),
        LedgerError::ProofTooLarge,
        "oversize proof must fail"
    );
}
