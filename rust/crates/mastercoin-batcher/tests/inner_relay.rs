//! Phase 2B permissionless inner-proof relay: accept, refuse, bound, aggregate.

use mastercoin_batcher::{InnerProofRelay, InnerRelayError};
use mastercoin_ledger_core::{
    AccountId, LedgerError, LedgerNetwork, PrivateDeltaMode, BABY_BEAR_P,
};
use mastercoin_stark::params::MAX_INNER_STARK_PROOF_BYTES;
use mastercoin_stark::poseidon2::empty_root;
use mastercoin_stark::{
    keypair_from_seed, prove_inner_private_transfer, verify_recursive_inner_batch,
    InputNoteWitness, OutputNoteWitness, StarkDigest, TransferWitness, AGG_PROOF_MAGIC,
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
