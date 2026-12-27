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
