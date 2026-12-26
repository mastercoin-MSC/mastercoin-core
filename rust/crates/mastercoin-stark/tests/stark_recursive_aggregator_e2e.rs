//! Phase 2B-4 E2E and mix-and-match attack suite for the cross-bound
//! recursive aggregator (`recursive_aggregator.rs`, `P3A3` codec):
//! two independent users generate real `P3I3` inner proofs, an
//! untrusted aggregator folds them into ONE `P3A3` proof, and the
//! verifier checks it against only `(network, statements, P3A3)`.
//! The attack suite then tries cross-proof transplants, challenge
//! splices, statement substitution, cross-network replay, and codec
//! fuzzing; every attack must fail closed.

use std::time::Instant;

use mastercoin_ledger_core::{
    AccountId, LedgerError, LedgerNetwork, PrivateDeltaMode, BABY_BEAR_P,
};
use mastercoin_stark::config::Challenge;
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::{
    decode_recursive_aggregate_proof, encode_recursive_aggregate_proof, keypair_from_seed,
    prove_inner_private_transfer, prove_recursive_inner_batch, verify_recursive_inner_batch,
    InputNoteWitness, OutputNoteWitness, StarkDigest, TransferWitness, AGG_PROOF_MAGIC,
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
fn recursive_aggregator_honest_two_user_p3a3_prove_and_verify() {
    let net = LedgerNetwork::Signet;

    // Two independent users each prove locally; secrets never leave
    // their devices. Only (statement, P3I3) reaches the aggregator.
    let (stmt1, proof1) = sample_shield_proof(net, 0x41, 50_000);
    let (stmt2, proof2) = sample_shield_proof(net, 0x42, 75_000);
    assert_ne!(stmt1.nullifiers, stmt2.nullifiers);
    assert_ne!(stmt1.new_commitments, stmt2.new_commitments);

    let entries = vec![(stmt1.clone(), proof1), (stmt2.clone(), proof2)];

    let t_prove = Instant::now();
    let agg_bytes = prove_recursive_inner_batch(net, &entries)
        .expect("aggregating two real P3I3 proofs into P3A3 must succeed");
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(&agg_bytes[..4], &AGG_PROOF_MAGIC);
    assert!(agg_bytes.len() <= MAX_RECURSIVE_AGG_PROOF_BYTES);

    // The verifier sees ONLY (network, statements, P3A3 bytes).
    let statements = vec![stmt1.clone(), stmt2.clone()];
    let t_ver = Instant::now();
    verify_recursive_inner_batch(net, &statements, &agg_bytes)
        .expect("verifying cross-bound P3A3 against statements only must succeed");
    let ver_ms = t_ver.elapsed().as_secs_f64() * 1000.0;

    eprintln!(
        "[Phase 2B-4 RecursiveAggregator] N=2 real P3I3 users: P3A3={} B, prove={:.1} ms, verify={:.2} ms",
        agg_bytes.len(),
        prove_ms,
        ver_ms
    );

    // Canonical codec round-trips byte-for-byte.
    let decoded = decode_recursive_aggregate_proof(&agg_bytes).unwrap();
    assert_eq!(decoded.network, net);
    assert_eq!(decoded.inners.len(), 2);
    assert_eq!(encode_recursive_aggregate_proof(&decoded).unwrap(), agg_bytes);
}

#[test]
fn recursive_aggregator_rejects_mix_and_match_and_splice_attacks() {
    let net = LedgerNetwork::Signet;

    // Batch A: two users. Batch B: one different user.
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

    // Both honest aggregates verify before any tampering.
    verify_recursive_inner_batch(net, &stmts_a, &agg_a).unwrap();
    verify_recursive_inner_batch(net, &[stmt_b1.clone()], &agg_b).unwrap();

    let proof_a = decode_recursive_aggregate_proof(&agg_a).unwrap();
    let proof_b = decode_recursive_aggregate_proof(&agg_b).unwrap();

    // ---- Attack 1: cross-proof mix-and-match transplants. ----
    // Each of Batch B's four sub-proofs transplanted into Batch A
    // must fail, because it was proven over Batch B's claims, not
    // the cross-checked Batch A claim set in the P3A3 body.
    let mut t_sponge = proof_a.clone();
    t_sponge.sponge_proof = proof_b.sponge_proof.clone();
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &stmts_a,
            &encode_recursive_aggregate_proof(&t_sponge).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "transplanted sponge_proof must fail"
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
        LedgerError::InvalidStarkProof,
        "transplanted ood_proof must fail"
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
        LedgerError::InvalidStarkProof,
        "transplanted fri_proof must fail"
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
        LedgerError::InvalidStarkProof,
        "transplanted merkle_proof must fail"
    );
    // Batch B's whole body against Batch A's statements also fails
    // (statement count / transcript binding).
    assert_eq!(
        verify_recursive_inner_batch(net, &stmts_a, &agg_b).unwrap_err(),
        LedgerError::InvalidStarkProof
    );

    // ---- Attack 2: challenge splice. ----
    // Mutate alpha in the OOD claim while the sponge claim stays
    // intact: sponge.alpha != ood.alpha must fail.
    let mut splice_alpha = proof_a.clone();
    splice_alpha.inners[0].ood.alpha += Challenge::ONE;
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &stmts_a,
            &encode_recursive_aggregate_proof(&splice_alpha).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "spliced OOD alpha must fail"
    );
    // Mutate Z_H(zeta) in the OOD claim: the vanishing-polynomial
    // cross-check against sponge zeta must fail.
    let mut splice_zh = proof_a.clone();
    splice_zh.inners[1].ood.z_h += Challenge::ONE;
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &stmts_a,
            &encode_recursive_aggregate_proof(&splice_zh).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "spliced OOD z_h must fail"
    );
    // Mutate zeta on the FRI side only: sponge.zeta != fri.zeta.
    let mut splice_zeta = proof_a.clone();
    splice_zeta.inners[0].fri.witness.zeta += Challenge::ONE;
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &stmts_a,
            &encode_recursive_aggregate_proof(&splice_zeta).unwrap()
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "spliced FRI zeta must fail"
    );

    // ---- Attack 3: statement substitution / swap / duplicates. ----
    // Swapped statement order: each sponge transcript absorbs the
    // other user's public inputs, so both positions fail.
    assert_eq!(
        verify_recursive_inner_batch(net, &[stmt_a2.clone(), stmt_a1.clone()], &agg_a)
            .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "swapped statements must fail"
    );
    // Substituted statement field (delta) changes the public inputs.
    let mut bad_stmt = stmt_a1.clone();
    bad_stmt.delta_amount += 1;
    assert_eq!(
        verify_recursive_inner_batch(net, &[bad_stmt, stmt_a2.clone()], &agg_a).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "substituted statement must fail"
    );
    // Duplicate nullifier across the verifier-supplied batch.
    assert_eq!(
        verify_recursive_inner_batch(net, &[stmt_a1.clone(), stmt_a1.clone()], &agg_a)
            .unwrap_err(),
        LedgerError::DuplicateNullifierInTx,
        "duplicate nullifier must fail"
    );
    // Duplicate output commitment across the batch.
    let mut dup_cm = stmt_a2.clone();
    dup_cm.new_commitments[0] = stmt_a1.new_commitments[0];
    assert_eq!(
        verify_recursive_inner_batch(net, &[stmt_a1.clone(), dup_cm], &agg_a).unwrap_err(),
        LedgerError::DuplicateNoteCommitment,
        "duplicate commitment must fail"
    );
    // Prove-side gates mirror the verifier-side ones, before proving.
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

    // ---- Attack 4: cross-network replay and the Mainnet gate. ----
    assert_eq!(
        verify_recursive_inner_batch(LedgerNetwork::Regtest, &stmts_a, &agg_a).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "cross-network replay must fail"
    );
    assert_eq!(
        verify_recursive_inner_batch(LedgerNetwork::Mainnet, &stmts_a, &agg_a).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "Mainnet verifier gate must fail"
    );
    assert_eq!(
        prove_recursive_inner_batch(
            LedgerNetwork::Mainnet,
            &[(stmt_a1.clone(), Vec::new())]
        )
        .unwrap_err(),
        LedgerError::InvalidStarkProof,
        "Mainnet prover gate must fail"
    );

    // ---- Attack 5: codec fuzzing (no panics, all fail closed). ----
    // Truncation.
    assert!(verify_recursive_inner_batch(net, &stmts_a, &agg_a[..agg_a.len() - 1]).is_err());
    assert!(decode_recursive_aggregate_proof(&agg_a[..8]).is_err());
    // Trailing byte.
    let mut trailing = agg_a.clone();
    trailing.push(0);
    assert_eq!(
        verify_recursive_inner_batch(net, &stmts_a, &trailing).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "trailing byte must fail"
    );
    // Bad magic.
    let mut bad_magic = agg_a.clone();
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        verify_recursive_inner_batch(net, &stmts_a, &bad_magic).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "bad magic must fail"
    );
    // Bad version.
    let mut bad_version = agg_a.clone();
    bad_version[4] = 0xFF;
    assert_eq!(
        decode_recursive_aggregate_proof(&bad_version).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "bad version must fail"
    );
    // Corrupted inner-count length prefix (offset: magic 4 +
    // version 1 + network 1 + digest 32 = 38).
    let mut bad_len = agg_a.clone();
    bad_len[38..42].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        decode_recursive_aggregate_proof(&bad_len).unwrap_err(),
        LedgerError::InvalidStarkProof,
        "corrupted length must fail"
    );
    assert_eq!(
        verify_recursive_inner_batch(net, &stmts_a, &bad_len).unwrap_err(),
        LedgerError::InvalidStarkProof
    );
    // Oversize.
    assert_eq!(
        verify_recursive_inner_batch(
            net,
            &stmts_a,
            &vec![0u8; MAX_RECURSIVE_AGG_PROOF_BYTES + 1]
        )
        .unwrap_err(),
        LedgerError::ProofTooLarge,
        "oversize proof must fail"
    );
}
