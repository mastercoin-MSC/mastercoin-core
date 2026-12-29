//! Wave 3 Adversarial Regression Test — `sync_wallet_from_wal` Leaf Relocation & Spent Recovery (EXIT-H5)

use mastercoin_consensus_ffi::Pool;
use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_private_sender::{wire_of, Wallet};

const ASSET_MSC: u32 = 1;

#[test]
fn exit_h5_sync_wallet_from_wal_relocates_shifted_leaf_and_recovers_orphaned_spent_flag() {
    let net = LedgerNetwork::Regtest;
    let mut pool = Pool::new(net);

    let mut alice = Wallet::from_seed(net, [0x41u8; 32]);
    let bob = Wallet::from_seed(net, [0x42u8; 32]);

    // Both Alice and Bob prepare Shield transactions against the empty pool concurrently
    // (simulating mempool concurrency where both predict leaf index 0 locally).
    let a1 = alice.prepare_shield(ASSET_MSC, 25, None).expect("alice shield");
    let b1 = bob.prepare_shield(ASSET_MSC, 50, None).expect("bob shield");

    // Miner confirms Bob BEFORE Alice!
    // Pool leaves become: [bob_cm, bob_pad, alice_cm, alice_pad].
    assert_eq!(pool.apply_wire(&wire_of(net, &b1.pt), Some([1u8; 36])), 0);
    assert_eq!(pool.apply_wire(&wire_of(net, &a1.pt), Some([2u8; 36])), 0);

    // Alice recorded her local note at predicted leaf 0 before seeing Bob's confirmation.
    alice.apply_prepared(&a1);
    assert_eq!(alice.notes[0].leaf, 0);

    // 1. Test leaf relocation on an unspent shifted note:
    let summary = alice
        .sync_from_wal(&pool.snapshot())
        .expect("sync_wallet_from_wal must relocate shifted leaf instead of failing closed");
    assert_eq!(summary.unspent_notes, 1);
    assert_eq!(
        alice.notes[0].leaf, 2,
        "Alice's note leaf must be relocated from predicted 0 to canonical 2"
    );

    // 2. Simulate an orphaned local spend flag: canonical WAL does NOT contain Alice's
    // nullifier, so syncing from WAL must un-mark `spent` and restore exitability!
    alice.notes[0].spent = true;
    let summary2 = alice
        .sync_from_wal(&pool.snapshot())
        .expect("sync_wallet_from_wal must recover orphaned local spent mark");
    assert_eq!(summary2.unspent_notes, 1);
    assert!(
        !alice.notes[0].spent,
        "canonical WAL without nullifier must un-mark orphaned local spent flag"
    );

    // 3. Prove Alice can now actually Unshield 100% of her 25 MSC using the relocated leaf!
    let dest_pk = alice.btc_key().unwrap().compressed_pubkey();
    let exit_tx = alice
        .prepare_unshield(ASSET_MSC, 25, dest_pk)
        .expect("prepare unshield from relocated leaf");
    assert_eq!(
        pool.apply_wire(&wire_of(net, &exit_tx.pt), None),
        0,
        "consensus pool must accept unshield proved against relocated leaf"
    );
    assert_eq!(pool.shielded_supply(ASSET_MSC), 50);
}

#[test]
fn exit_h5_spent_then_sync_relocates_shifted_leaf_and_unshields_immediately() {
    // Original failing order: mark spent first, then sync an orphaned spend whose
    // leaf also shifted. Loop 1 must not skip the spent note before Loop 2 un-marks it.
    let net = LedgerNetwork::Regtest;
    let mut pool = Pool::new(net);

    let mut alice = Wallet::from_seed(net, [0x41u8; 32]);
    let bob = Wallet::from_seed(net, [0x42u8; 32]);

    let a1 = alice.prepare_shield(ASSET_MSC, 25, None).expect("alice shield");
    let b1 = bob.prepare_shield(ASSET_MSC, 50, None).expect("bob shield");

    assert_eq!(pool.apply_wire(&wire_of(net, &b1.pt), Some([1u8; 36])), 0);
    assert_eq!(pool.apply_wire(&wire_of(net, &a1.pt), Some([2u8; 36])), 0);

    alice.apply_prepared(&a1);
    assert_eq!(alice.notes[0].leaf, 0);
    alice.notes[0].spent = true;

    let summary = alice
        .sync_from_wal(&pool.snapshot())
        .expect("sync must relocate a locally spent note and recover the orphaned spend");
    assert_eq!(summary.unspent_notes, 1);
    assert!(
        !alice.notes[0].spent,
        "canonical WAL without nullifier must un-mark the orphaned local spent flag"
    );
    assert_eq!(
        alice.notes[0].leaf, 2,
        "spent-then-sync must still relocate Alice's leaf from predicted 0 to canonical 2"
    );

    let dest_pk = alice.btc_key().unwrap().compressed_pubkey();
    let exit_tx = alice
        .prepare_unshield(ASSET_MSC, 25, dest_pk)
        .expect("immediate prepare_unshield must succeed after spent-then-sync recovery");
    assert_eq!(
        pool.apply_wire(&wire_of(net, &exit_tx.pt), None),
        0,
        "consensus pool must accept unshield proved against the relocated leaf"
    );
    assert_eq!(pool.shielded_supply(ASSET_MSC), 50);
}

#[test]
fn exit_h5_reorg_does_not_resurrect_phantom_unspent_note() {
    let net = LedgerNetwork::Regtest;
    let mut pool = Pool::new(net);
    let empty_wal = Pool::new(net).snapshot();

    let mut alice = Wallet::from_seed(net, [0x41u8; 32]);
    let a1 = alice.prepare_shield(ASSET_MSC, 25, None).expect("alice shield");
    assert_eq!(pool.apply_wire(&wire_of(net, &a1.pt), Some([3u8; 36])), 0);
    alice.apply_prepared(&a1);
    alice
        .sync_from_wal(&pool.snapshot())
        .expect("sync confirmed shield");
    alice.notes[0].spent = true;

    let summary = alice
        .sync_from_wal(&empty_wal)
        .expect("reorg of a locally spent create+spend must not fail closed");
    assert_eq!(
        summary.unspent_notes, 0,
        "reorg must not resurrect a phantom unspent note"
    );
    assert!(
        alice.notes[0].spent,
        "locally spent note absent from canonical history must stay spent"
    );
    let dest_pk = alice.btc_key().unwrap().compressed_pubkey();
    assert!(
        alice.prepare_unshield(ASSET_MSC, 25, dest_pk).is_err(),
        "phantom unspent note must not become exit-ready after reorg"
    );
}

#[test]
fn exit_h5_orphaned_apply_prepared_change_does_not_wedge_parent_recovery() {
    let net = LedgerNetwork::Regtest;
    let mut pool = Pool::new(net);

    let mut alice = Wallet::from_seed(net, [0x41u8; 32]);
    let bob = Wallet::from_seed(net, [0x42u8; 32]);

    let shield = alice.prepare_shield(ASSET_MSC, 50, None).expect("alice shield");
    assert_eq!(pool.apply_wire(&wire_of(net, &shield.pt), Some([4u8; 36])), 0);
    alice.apply_prepared(&shield);
    alice
        .sync_from_wal(&pool.snapshot())
        .expect("sync confirmed shield");

    // Real sender path: apply_prepared marks the input spent AND appends the
    // unconfirmed change note. The transfer is never applied to the pool.
    let transfer = alice
        .prepare_transfer(ASSET_MSC, 20, bob.stark_keypair().1)
        .expect("prepare transfer with change");
    alice.apply_prepared(&transfer);
    assert!(alice.notes.iter().any(|n| n.spent && n.amount == 50));
    assert!(alice.notes.iter().any(|n| !n.spent && n.amount == 30));

    let summary = alice
        .sync_from_wal(&pool.snapshot())
        .expect("orphaned change output must not fail closed and wedge parent recovery");
    assert_eq!(summary.unspent_notes, 1);
    assert!(
        alice.notes.iter().any(|n| !n.spent && n.amount == 50),
        "confirmed parent note must recover after the orphaned spend"
    );
    assert!(
        alice
            .notes
            .iter()
            .filter(|n| n.amount == 30)
            .all(|n| n.spent),
        "unconfirmed change must not resurrect as a phantom unspent note"
    );

    let dest_pk = alice.btc_key().unwrap().compressed_pubkey();
    let exit_tx = alice
        .prepare_unshield(ASSET_MSC, 50, dest_pk)
        .expect("prepare_unshield of recovered parent");
    assert_eq!(pool.apply_wire(&wire_of(net, &exit_tx.pt), None), 0);
}
