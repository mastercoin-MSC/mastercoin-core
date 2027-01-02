//! Phase 2B permissionless inner-proof relay: accept, refuse, bound, aggregate.

use std::time::Instant;

use mastercoin_batcher::{
    verify_folded_p3a4_batch, InnerProofRelay, InnerRelayError, MAX_P3A4_RELAY_BATCH,
};
use mastercoin_ledger_core::{
    AccountId, LedgerError, LedgerNetwork, PrivateDeltaMode, BABY_BEAR_P,
};
use mastercoin_stark::params::MAX_INNER_STARK_PROOF_BYTES;
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::{
    build_p3a4_public_inputs, compute_statements_merkle_root, keypair_from_seed,
    prove_inner_private_transfer, verify_recursive_inner_batch, InputNoteWitness,
    OutputNoteWitness, StarkDigest, TransferWitness, AGG_PROOF_MAGIC, FOLD_PROOF_MAGIC,
    MAX_P3A4_PROOF_BYTES,
};

/// Property ID 1 is MSC.
const PROPERTY_ID_MSC: u32 = 1;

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

fn distinct_root(i: u32) -> [u8; 32] {
    StarkDigest([
        (i.wrapping_mul(17).wrapping_add(1)) % BABY_BEAR_P,
        (i.wrapping_mul(31).wrapping_add(2)) % BABY_BEAR_P,
        (i.wrapping_mul(47).wrapping_add(3)) % BABY_BEAR_P,
        (i.wrapping_mul(61).wrapping_add(4)) % BABY_BEAR_P,
        (i.wrapping_mul(73).wrapping_add(5)) % BABY_BEAR_P,
        (i.wrapping_mul(89).wrapping_add(6)) % BABY_BEAR_P,
        (i.wrapping_mul(101).wrapping_add(7)) % BABY_BEAR_P,
        (i.wrapping_mul(113).wrapping_add(8)) % BABY_BEAR_P,
    ])
    .to_bytes()
}

fn sample_msc_shield_with_root(
    net: LedgerNetwork,
    seed: u8,
    amount: u64,
    root: [u8; 32],
) -> (mastercoin_ledger_core::PrivateTransferStatement, Vec<u8>) {
    let (_sk, pk) = keypair_from_seed(net, &[seed; 32]);
    let mut acct: AccountId = [0x02u8; 33];
    acct[1] = seed;
    let wit = TransferWitness {
        inputs: [
            InputNoteWitness::dummy(
                digest_seed(u32::from(seed) * 10 + 1),
                digest_seed(u32::from(seed) * 10 + 2),
            ),
            InputNoteWitness::dummy(
                digest_seed(u32::from(seed) * 10 + 3),
                digest_seed(u32::from(seed) * 10 + 4),
            ),
        ],
        outputs: [
            OutputNoteWitness {
                amount,
                pk_hash: pk,
                salt: digest_seed(u32::from(seed) * 10 + 5),
            },
            OutputNoteWitness {
                amount: 0,
                pk_hash: pk,
                salt: digest_seed(u32::from(seed) * 10 + 6),
            },
        ],
    };
    prove_inner_private_transfer(
        net,
        PROPERTY_ID_MSC,
        PrivateDeltaMode::Shield,
        amount,
        Some(acct),
        root,
        &wit,
    )
    .expect("local P3I3 prove for MSC")
}

fn sample_msc_shield(
    net: LedgerNetwork,
    seed: u8,
    amount: u64,
) -> (mastercoin_ledger_core::PrivateTransferStatement, Vec<u8>) {
    sample_msc_shield_with_root(net, seed, amount, empty_root(net).to_bytes())
}

fn relay_for_n(n: usize) -> InnerProofRelay {
    InnerProofRelay::with_limits(
        LedgerNetwork::Regtest,
        60,
        n.max(1) + 4,
        n.max(1) + 4,
        MAX_INNER_STARK_PROOF_BYTES * (n.max(1) + 4),
    )
    .unwrap()
}

fn enqueue_distinct_roots(relay: &mut InnerProofRelay, n: usize) {
    let net = LedgerNetwork::Regtest;
    for i in 0..n {
        let seed = 0x70u8.wrapping_add(i as u8);
        let (stmt, proof) =
            sample_msc_shield_with_root(net, seed, 50_000 + i as u64, distinct_root(i as u32 + 1));
        relay
            .submit(stmt, proof, &format!("peer-{i}"), 300 + i as u64)
            .unwrap_or_else(|e| panic!("enqueue distinct root {i}: {e}"));
    }
}

fn dummy_statement() -> mastercoin_ledger_core::PrivateTransferStatement {
    mastercoin_ledger_core::PrivateTransferStatement {
        asset: PROPERTY_ID_MSC,
        mode: PrivateDeltaMode::Transfer,
        delta_amount: 0,
        bound_account: None,
        merkle_root: [1u8; 32],
        nullifiers: [[2u8; 32], [3u8; 32]],
        new_commitments: [[4u8; 32], [5u8; 32]],
    }
}

#[test]
fn relay_refuses_mainnet_and_non_regtest() {
    assert_eq!(
        InnerProofRelay::new(LedgerNetwork::Mainnet).unwrap_err(),
        InnerRelayError::MainnetRefused
    );
    assert_eq!(
        InnerProofRelay::new(LedgerNetwork::Signet).unwrap_err(),
        InnerRelayError::NetworkNotLocal
    );
    assert_eq!(
        InnerProofRelay::new(LedgerNetwork::Testnet).unwrap_err(),
        InnerRelayError::NetworkNotLocal
    );
    InnerProofRelay::new(LedgerNetwork::Regtest).expect("regtest relay");
}

#[test]
fn relay_refuses_oversized_empty_and_bad_magic_without_proving() {
    let mut relay = InnerProofRelay::new(LedgerNetwork::Regtest).unwrap();
    let stmt = dummy_statement();

    let oversized = vec![0u8; MAX_INNER_STARK_PROOF_BYTES + 1];
    assert_eq!(
        relay
            .submit(stmt.clone(), oversized, "127.0.0.1", 1)
            .unwrap_err(),
        InnerRelayError::Oversized
    );

    assert_eq!(
        relay
            .submit(stmt.clone(), Vec::new(), "127.0.0.1", 2)
            .unwrap_err(),
        InnerRelayError::EmptyProof
    );

    assert_eq!(
        relay
            .submit(stmt, b"P3B2xxxx".to_vec(), "127.0.0.1", 3)
            .unwrap_err(),
        InnerRelayError::BadMagic
    );
    assert_eq!(relay.queued_len(), 0);
}

#[test]
fn relay_rate_limit_and_queue_item_cap() {
    let mut relay = InnerProofRelay::with_limits(
        LedgerNetwork::Regtest,
        60,
        1,
        1,
        MAX_INNER_STARK_PROOF_BYTES,
    )
    .unwrap();
    let stmt = dummy_statement();
    let blob = {
        let mut b = b"P3I3".to_vec();
        b.extend_from_slice(&[0u8; 8]);
        b
    };

    // First submit consumes the single rate slot, then fails verification.
    let first = relay.submit(stmt.clone(), blob.clone(), "peer-a", 10);
    assert!(matches!(first, Err(InnerRelayError::Invalid(_))));
    assert_eq!(
        relay
            .submit(stmt.clone(), blob.clone(), "peer-a", 11)
            .unwrap_err(),
        InnerRelayError::RateLimited
    );
}

#[test]
fn relay_accepts_valid_inner_proof_and_refuses_bad_duplicate_and_queue_full() {
    let net = LedgerNetwork::Regtest;
    let mut relay =
        InnerProofRelay::with_limits(net, 60, 16, 1, MAX_INNER_STARK_PROOF_BYTES * 2).unwrap();

    let (stmt, proof) = sample_msc_shield(net, 0x51, 40_000);
    relay
        .submit(stmt.clone(), proof.clone(), "127.0.0.1", 100)
        .expect("valid P3I3 submission must be accepted");
    assert_eq!(relay.queued_len(), 1);
    assert_eq!(relay.queued_bytes(), proof.len());

    assert_eq!(
        relay
            .submit(stmt.clone(), proof.clone(), "127.0.0.1", 101)
            .unwrap_err(),
        InnerRelayError::Duplicate
    );

    let mut bad = proof.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    // Tampered proof is a new blob; queue is already full so the item cap
    // fires before verify. Drain is covered separately. Use a second relay
    // for the bad-proof path so the check is not masked by QueueFull.
    let mut verify_relay = InnerProofRelay::new(net).unwrap();
    let bad_err = verify_relay
        .submit(stmt.clone(), bad, "127.0.0.1", 102)
        .unwrap_err();
    assert!(
        matches!(
            bad_err,
            InnerRelayError::Invalid(LedgerError::InvalidStarkProof)
        ),
        "tampered inner proof must fail verification, got {bad_err:?}"
    );
    assert_eq!(verify_relay.queued_len(), 0);

    let (stmt2, proof2) = sample_msc_shield(net, 0x52, 41_000);
    assert_eq!(
        relay.submit(stmt2, proof2, "127.0.0.1", 103).unwrap_err(),
        InnerRelayError::QueueFull
    );
    assert_eq!(relay.queued_len(), 1);
}

#[test]
fn relay_handoff_to_existing_p3a3_aggregator() {
    let net = LedgerNetwork::Regtest;
    let mut relay = InnerProofRelay::new(net).unwrap();

    let (stmt1, proof1) = sample_msc_shield(net, 0x61, 50_000);
    let (stmt2, proof2) = sample_msc_shield(net, 0x62, 75_000);
    relay
        .submit(stmt1.clone(), proof1, "alice", 200)
        .expect("alice inner proof");
    relay
        .submit(stmt2.clone(), proof2, "bob", 201)
        .expect("bob inner proof");
    assert_eq!(relay.queued_len(), 2);

    let agg = relay
        .drain_and_aggregate()
        .expect("handoff to prove_recursive_inner_batch");
    assert_eq!(&agg[..4], &AGG_PROOF_MAGIC);
    verify_recursive_inner_batch(net, &[stmt1.clone(), stmt2.clone()], &agg)
        .expect("aggregated P3A3 must verify from statements only");
    assert_eq!(relay.queued_len(), 0);
    assert_eq!(relay.queued_bytes(), 0);

    // Replay of a handed-off spend stays refused.
    let (_stmt1b, proof1b) = sample_msc_shield(net, 0x61, 50_000);
    // Same seed produces the same statement/nullifiers; hiding PCS randomizes
    // the proof bytes, but duplicate detection is by nullifier.
    let err = relay.submit(stmt1, proof1b, "alice", 202).unwrap_err();
    assert_eq!(err, InnerRelayError::Duplicate);
}

fn drain_until_empty(relay: &mut InnerProofRelay) -> usize {
    let mut folds = 0usize;
    while relay.queued_len() > 0 {
        let before = relay.queued_len();
        let agg = relay
            .drain_and_aggregate()
            .unwrap_or_else(|e| panic!("fold {folds} failed with {before} queued: {e}"));
        assert_eq!(&agg[..4], &AGG_PROOF_MAGIC);
        assert!(
            relay.queued_len() < before,
            "fold must drain at least one queued item"
        );
        folds += 1;
        assert!(folds <= 4, "queue failed to drain");
    }
    folds
}

#[test]
fn relay_drain_empty_queue_is_boundary_zero() {
    let mut relay = InnerProofRelay::new(LedgerNetwork::Regtest).unwrap();
    assert_eq!(relay.queued_len(), 0);
    assert_eq!(
        relay.drain_and_aggregate().unwrap_err(),
        InnerRelayError::Invalid(LedgerError::InvalidPrivateStatement)
    );
    assert_eq!(relay.queued_len(), 0);
}

#[test]
fn relay_drain_eight_distinct_roots_in_one_fold() {
    let mut relay = relay_for_n(8);
    enqueue_distinct_roots(&mut relay, 8);
    assert_eq!(relay.queued_len(), 8);
    let folds = drain_until_empty(&mut relay);
    assert_eq!(folds, 1, "MAX_BATCH_ROOTS=8 must fold in one drain");
    assert_eq!(relay.queued_bytes(), 0);
}

#[test]
fn relay_drain_nine_distinct_roots_without_wedging() {
    let mut relay = relay_for_n(9);
    enqueue_distinct_roots(&mut relay, 9);
    assert_eq!(relay.queued_len(), 9);
    let first = relay
        .drain_and_aggregate()
        .expect("first fold of 8 roots must succeed");
    assert_eq!(&first[..4], &AGG_PROOF_MAGIC);
    assert_eq!(relay.queued_len(), 1, "9th root stays for the next fold");
    let folds = 1 + drain_until_empty(&mut relay);
    assert_eq!(folds, 2);
    assert_eq!(relay.queued_len(), 0);
    assert_eq!(relay.queued_bytes(), 0);
}

#[test]
fn relay_drain_sixteen_distinct_roots_without_wedging() {
    let mut relay = relay_for_n(16);
    enqueue_distinct_roots(&mut relay, 16);
    assert_eq!(relay.queued_len(), 16);
    let folds = drain_until_empty(&mut relay);
    assert_eq!(folds, 2, "16 distinct roots drain as two 8-root folds");
    assert_eq!(relay.queued_len(), 0);
    assert_eq!(relay.queued_bytes(), 0);
}

#[test]
fn relay_p3a4_empty_queue_returns_none() {
    let mut relay = InnerProofRelay::new(LedgerNetwork::Regtest).unwrap();
    assert_eq!(relay.queued_len(), 0);
    assert_eq!(
        relay.fold_next_batch_p3a4().expect("empty fold returns Ok(None)"),
        None
    );
    assert_eq!(relay.queued_len(), 0);
    assert_eq!(relay.queued_bytes(), 0);
}

#[test]
fn relay_p3a4_two_user_multi_leaf_fold_and_fail_closed_verification() {
    let net = LedgerNetwork::Regtest;
    let mut relay = InnerProofRelay::new(net).unwrap();

    // Two independent users prove their P3I3 inner proofs client-side.
    let (stmt1, proof1) = sample_msc_shield(net, 0x91, 60_000);
    let (stmt2, proof2) = sample_msc_shield(net, 0x92, 85_000);
    relay
        .submit(stmt1.clone(), proof1, "alice-p3a4", 400)
        .expect("alice P3I3 submit");
    relay
        .submit(stmt2.clone(), proof2, "bob-p3a4", 401)
        .expect("bob P3I3 submit");
    assert_eq!(relay.queued_len(), 2);

    let batch = relay
        .fold_next_batch_p3a4()
        .expect("N=2 P3A4 fold must succeed")
        .expect("queue was non-empty");
    assert_eq!(batch.batch_count, 2);
    assert_eq!(batch.statements, vec![stmt1.clone(), stmt2.clone()]);
    assert_eq!(batch.wire_bytes, batch.proof_bytes.len());
    assert!(
        batch.proof_bytes.starts_with(&FOLD_PROOF_MAGIC),
        "P3A4 folded batch must start with P3A4 magic"
    );
    assert!(
        batch.proof_bytes.len() <= MAX_P3A4_PROOF_BYTES,
        "P3A4 proof ({} bytes) must fit within MAX_P3A4_PROOF_BYTES ({})",
        batch.proof_bytes.len(),
        MAX_P3A4_PROOF_BYTES
    );

    let expected_root_vals = compute_statements_merkle_root(net, &batch.statements)
        .expect("compute statements merkle root");
    let expected_pi = build_p3a4_public_inputs(net, 2, &expected_root_vals)
        .expect("build P3A4 public inputs");
    assert_eq!(&batch.statements_merkle_root[..], &expected_pi[4..12]);

    assert_eq!(relay.queued_len(), 0);
    assert_eq!(relay.queued_bytes(), 0);

    // Independent verifier checks ONLY (network, statements, proof_bytes) — zero inner_proofs.
    let verify_start = Instant::now();
    verify_folded_p3a4_batch(net, &batch.statements, &batch.proof_bytes)
        .expect("N=2 P3A4 folded batch must verify from statements + P3A4 bytes only");
    let verify_elapsed = verify_start.elapsed();
    InnerProofRelay::verify_folded_p3a4_batch(net, &batch.statements, &batch.proof_bytes)
        .expect("associated verifier must accept valid P3A4 batch");
    eprintln!(
        "[p3a4-batcher-n2] wire_bytes={} verify_ms={:.2}",
        batch.wire_bytes,
        verify_elapsed.as_secs_f64() * 1000.0
    );

    // Replay of a folded spend remains rejected by seen nullifiers.
    let (_stmt1_replay, proof1_replay) = sample_msc_shield(net, 0x91, 60_000);
    assert_eq!(
        relay
            .submit(stmt1.clone(), proof1_replay, "alice-p3a4", 402)
            .unwrap_err(),
        InnerRelayError::Duplicate
    );

    // Negative 1: Tampered statement (mutated delta_amount) fails closed.
    let mut tampered_amt = stmt1.clone();
    tampered_amt.delta_amount = tampered_amt.delta_amount.saturating_add(1);
    assert!(matches!(
        verify_folded_p3a4_batch(net, &[tampered_amt, stmt2.clone()], &batch.proof_bytes),
        Err(InnerRelayError::Invalid(_))
    ));

    // Negative 2: Tampered statement (mutated merkle_root) fails closed.
    let mut tampered_root = stmt2.clone();
    tampered_root.merkle_root[31] ^= 0x01;
    assert!(matches!(
        verify_folded_p3a4_batch(net, &[stmt1.clone(), tampered_root], &batch.proof_bytes),
        Err(InnerRelayError::Invalid(_))
    ));

    // Negative 3: Swapped statement order fails closed (order is committed in Merkle tree).
    assert!(matches!(
        verify_folded_p3a4_batch(net, &[stmt2.clone(), stmt1.clone()], &batch.proof_bytes),
        Err(InnerRelayError::Invalid(_))
    ));

    // Negative 4: Subset / wrong statement count fails closed.
    assert!(matches!(
        verify_folded_p3a4_batch(net, std::slice::from_ref(&stmt1), &batch.proof_bytes),
        Err(InnerRelayError::Invalid(_))
    ));

    // Negative 5: Duplicate statement fails closed with Duplicate.
    assert_eq!(
        verify_folded_p3a4_batch(net, &[stmt1.clone(), stmt1.clone()], &batch.proof_bytes)
            .unwrap_err(),
        InnerRelayError::Duplicate
    );

    // Negative 6: Truncated proof (by 1 byte, sub-header, and empty) fails closed.
    let truncated_one = &batch.proof_bytes[..batch.proof_bytes.len() - 1];
    assert!(matches!(
        verify_folded_p3a4_batch(net, &batch.statements, truncated_one),
        Err(InnerRelayError::Invalid(_))
    ));
    assert!(matches!(
        verify_folded_p3a4_batch(net, &batch.statements, &batch.proof_bytes[..45]),
        Err(InnerRelayError::Invalid(_))
    ));
    assert_eq!(
        verify_folded_p3a4_batch(net, &batch.statements, &[]).unwrap_err(),
        InnerRelayError::EmptyProof
    );

    // Negative 7: Trailing byte appended fails closed.
    let mut with_trailing = batch.proof_bytes.clone();
    with_trailing.push(0x00);
    assert!(matches!(
        verify_folded_p3a4_batch(net, &batch.statements, &with_trailing),
        Err(InnerRelayError::Invalid(_))
    ));

    // Negative 8: Bit-flipped outer proof payload fails closed.
    let mut bit_flipped = batch.proof_bytes.clone();
    let flip_idx = bit_flipped.len() - 17;
    bit_flipped[flip_idx] ^= 0x01;
    assert!(matches!(
        verify_folded_p3a4_batch(net, &batch.statements, &bit_flipped),
        Err(InnerRelayError::Invalid(_))
    ));

    // Negative 9: Bad magic & oversized proof fail closed before decode.
    let mut bad_magic = batch.proof_bytes.clone();
    bad_magic[..4].copy_from_slice(&AGG_PROOF_MAGIC);
    assert_eq!(
        verify_folded_p3a4_batch(net, &batch.statements, &bad_magic).unwrap_err(),
        InnerRelayError::BadMagic
    );
    let oversized = vec![0u8; MAX_P3A4_PROOF_BYTES + 1];
    assert_eq!(
        verify_folded_p3a4_batch(net, &batch.statements, &oversized).unwrap_err(),
        InnerRelayError::Oversized
    );

    // Negative 10: Non-regtest network rejected fail-closed.
    assert_eq!(
        verify_folded_p3a4_batch(LedgerNetwork::Mainnet, &batch.statements, &batch.proof_bytes)
            .unwrap_err(),
        InnerRelayError::MainnetRefused
    );
    assert_eq!(
        verify_folded_p3a4_batch(LedgerNetwork::Testnet, &batch.statements, &batch.proof_bytes)
            .unwrap_err(),
        InnerRelayError::NetworkNotLocal
    );
}

#[test]
fn relay_p3a4_five_proofs_caps_first_fold_at_four_and_preserves_fifth() {
    let net = LedgerNetwork::Regtest;
    let mut relay = relay_for_n(5);
    assert_eq!(MAX_P3A4_RELAY_BATCH, 4);

    let mut total_bytes = 0usize;
    for i in 0..5usize {
        let seed = 0xA1u8.wrapping_add(i as u8);
        let (stmt, proof) =
            sample_msc_shield_with_root(net, seed, 70_000 + i as u64, distinct_root(100 + i as u32));
        total_bytes += proof.len();
        relay
            .submit(stmt, proof, &format!("p3a4-peer-{i}"), 500 + i as u64)
            .unwrap_or_else(|e| panic!("submit proof {i} failed: {e}"));
    }
    assert_eq!(relay.queued_len(), 5);
    assert_eq!(relay.queued_bytes(), total_bytes);

    // Submitting a 5th proof caps the first P3A4 fold cleanly at MAX_P3A4_RELAY_BATCH (4),
    // never attempting an out-of-range 5-leaf fold and never dropping the 5th queued proof.
    assert_eq!(
        relay.next_p3a4_batch_len(),
        MAX_P3A4_RELAY_BATCH,
        "first P3A4 fold must cap at MAX_P3A4_RELAY_BATCH (4)"
    );
    assert_eq!(
        relay
            .fold_next_batch_p3a4_capped(MAX_P3A4_RELAY_BATCH + 1)
            .unwrap_err(),
        InnerRelayError::Invalid(LedgerError::InvalidPrivateStatement)
    );
    assert_eq!(
        relay.fold_next_batch_p3a4_capped(0).unwrap_err(),
        InnerRelayError::Invalid(LedgerError::InvalidPrivateStatement)
    );
    assert_eq!(
        relay.queued_len(),
        5,
        "fail-closed cap rejections must preserve all 5 queued proofs"
    );
    assert_eq!(relay.queued_bytes(), total_bytes);
}

#[test]
#[ignore = "proves K=4 (65,536-row) + K=1 P3A4 batches (~10m on 4 vCPU); run with --ignored"]
fn relay_p3a4_five_proofs_full_n4_then_n1_e2e() {
    let net = LedgerNetwork::Regtest;
    let mut relay = relay_for_n(5);
    assert_eq!(MAX_P3A4_RELAY_BATCH, 4);

    let mut submitted_stmts = Vec::with_capacity(5);
    let mut fifth_proof_len = 0usize;
    for i in 0..5usize {
        let seed = 0xB1u8.wrapping_add(i as u8);
        let (stmt, proof) =
            sample_msc_shield_with_root(net, seed, 70_000 + i as u64, distinct_root(200 + i as u32));
        if i == 4 {
            fifth_proof_len = proof.len();
        }
        relay
            .submit(stmt.clone(), proof, &format!("p3a4-e2e-{i}"), 600 + i as u64)
            .unwrap_or_else(|e| panic!("submit proof {i} failed: {e}"));
        submitted_stmts.push(stmt);
    }
    assert_eq!(relay.queued_len(), 5);

    // First fold MUST cap cleanly at MAX_P3A4_RELAY_BATCH (4) and leave the 5th queued.
    let first = relay
        .fold_next_batch_p3a4()
        .expect("first P3A4 fold of 4 proofs must succeed")
        .expect("non-empty batch");
    assert_eq!(first.batch_count, MAX_P3A4_RELAY_BATCH);
    assert_eq!(first.statements, submitted_stmts[..4]);
    assert!(first.proof_bytes.starts_with(&FOLD_PROOF_MAGIC));
    assert!(first.proof_bytes.len() <= MAX_P3A4_PROOF_BYTES);
    verify_folded_p3a4_batch(net, &first.statements, &first.proof_bytes)
        .expect("N=4 P3A4 folded batch must verify");

    assert_eq!(
        relay.queued_len(),
        1,
        "5th proof must remain queued after 4-leaf P3A4 fold"
    );
    assert_eq!(
        relay.queued_bytes(),
        fifth_proof_len,
        "queued_bytes must equal exact byte length of remaining 5th proof"
    );

    // Second fold drains the remaining 5th proof cleanly as N=1.
    let second = relay
        .fold_next_batch_p3a4()
        .expect("second P3A4 fold of remaining 5th proof must succeed")
        .expect("remaining 1-leaf batch");
    assert_eq!(second.batch_count, 1);
    assert_eq!(second.statements, vec![submitted_stmts[4].clone()]);
    assert!(second.proof_bytes.starts_with(&FOLD_PROOF_MAGIC));
    assert!(second.proof_bytes.len() <= MAX_P3A4_PROOF_BYTES);
    verify_folded_p3a4_batch(net, &second.statements, &second.proof_bytes)
        .expect("N=1 remainder P3A4 folded batch must verify");

    assert_eq!(relay.queued_len(), 0);
    assert_eq!(relay.queued_bytes(), 0);
    assert_eq!(
        relay.fold_next_batch_p3a4().expect("empty fold after drain"),
        None
    );
}

