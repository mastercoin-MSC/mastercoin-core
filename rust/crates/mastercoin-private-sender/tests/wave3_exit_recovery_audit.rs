//! Wave 3 Adversarial Regression Test — `sync_wallet_from_wal` Leaf Relocation & Spent Recovery (EXIT-H5)

use mastercoin_consensus_ffi::Pool;
use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_private_sender::{wire_of, Wallet};

const ASSET_MSC: u32 = 1;

fn confirm_shield(pool: &mut Pool, wallet: &mut Wallet, amount: u64, dep: u8) {
    let net = LedgerNetwork::Regtest;
    let prepared = wallet
        .prepare_shield(ASSET_MSC, amount, None)
        .expect("prepare shield");
    assert_eq!(
        pool.apply_wire(&wire_of(net, &prepared.pt), Some([dep; 36])),
        0
    );
    wallet.apply_prepared(&prepared);
    wallet
        .sync_from_wal(&pool.snapshot())
        .expect("sync confirmed shield");
}

#[test]
fn exit_h5_sync_wallet_from_wal_relocates_shifted_leaf_and_recovers_orphaned_spent_flag() {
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
    assert!(!alice.notes[0].confirmed);

    let summary = alice
        .sync_from_wal(&pool.snapshot())
        .expect("sync_wallet_from_wal must relocate shifted leaf instead of failing closed");
    assert_eq!(summary.unspent_notes, 1);
    assert!(alice.notes[0].confirmed);
    assert_eq!(
        alice.notes[0].leaf, 2,
        "Alice's note leaf must be relocated from predicted 0 to canonical 2"
    );

    let spend = alice
        .prepare_unshield(ASSET_MSC, 25, alice.btc_key().unwrap().compressed_pubkey())
        .expect("prepare local spend");
    alice.apply_prepared(&spend);
    assert!(alice.notes[0].spent);

    let summary2 = alice
        .sync_from_wal(&pool.snapshot())
        .expect("sync_wallet_from_wal must recover orphaned local spent mark");
    assert_eq!(summary2.unspent_notes, 1);
    assert!(
        !alice.notes[0].spent,
        "canonical WAL without nullifier must un-mark orphaned local spent flag"
    );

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
    let spend = alice
        .prepare_unshield(ASSET_MSC, 25, alice.btc_key().unwrap().compressed_pubkey())
        .expect("prepare local spend before sync");
    alice.apply_prepared(&spend);

    let summary = alice
        .sync_from_wal(&pool.snapshot())
        .expect("sync must relocate a locally spent note and recover the orphaned spend");
    assert_eq!(summary.unspent_notes, 1);
    assert!(!alice.notes[0].spent);
    assert_eq!(alice.notes[0].leaf, 2);

    let dest_pk = alice.btc_key().unwrap().compressed_pubkey();
    let exit_tx = alice
        .prepare_unshield(ASSET_MSC, 25, dest_pk)
        .expect("immediate prepare_unshield must succeed after spent-then-sync recovery");
    assert_eq!(pool.apply_wire(&wire_of(net, &exit_tx.pt), None), 0);
    assert_eq!(pool.shielded_supply(ASSET_MSC), 50);
}

#[test]
fn exit_h5_reorg_does_not_resurrect_phantom_unspent_note() {
    let net = LedgerNetwork::Regtest;
    let mut pool = Pool::new(net);
    let empty_wal = Pool::new(net).snapshot();

    let mut alice = Wallet::from_seed(net, [0x41u8; 32]);
    confirm_shield(&mut pool, &mut alice, 25, 3);
    let spend = alice
        .prepare_unshield(ASSET_MSC, 25, alice.btc_key().unwrap().compressed_pubkey())
        .expect("prepare spend");
    alice.apply_prepared(&spend);

    let summary = alice
        .sync_from_wal(&empty_wal)
        .expect("reorg of a locally spent create+spend must not fail closed");
    assert_eq!(summary.unspent_notes, 0);
    assert!(alice.notes[0].spent);
    let dest_pk = alice.btc_key().unwrap().compressed_pubkey();
    assert!(alice.prepare_unshield(ASSET_MSC, 25, dest_pk).is_err());
}

#[test]
fn exit_h5_orphaned_change_with_empty_intervening_leaf_recovers_parent() {
    let net = LedgerNetwork::Regtest;
    let mut pool = Pool::new(net);
    let mut alice = Wallet::from_seed(net, [0x41u8; 32]);
    let bob = Wallet::from_seed(net, [0x42u8; 32]);
    confirm_shield(&mut pool, &mut alice, 50, 4);

    let transfer = alice
        .prepare_transfer(ASSET_MSC, 20, bob.stark_keypair().1)
        .expect("prepare transfer with change");
    alice.apply_prepared(&transfer);
    let change = alice
        .notes
        .iter()
        .find(|n| n.amount == 30)
        .expect("change note");
    assert!(!change.confirmed);

    let summary = alice
        .sync_from_wal(&pool.snapshot())
        .expect("orphaned change must not wedge parent recovery");
    alice
        .sync_from_wal(&pool.snapshot())
        .expect("repeated sync after orphan must stay recovered");
    assert_eq!(summary.unspent_notes, 1);
    assert!(alice.notes.iter().any(|n| !n.spent && n.amount == 50 && n.confirmed));
    assert!(alice
        .notes
        .iter()
        .filter(|n| n.amount == 30)
        .all(|n| n.spent && !n.confirmed));

    let dest_pk = alice.btc_key().unwrap().compressed_pubkey();
    let exit_tx = alice
        .prepare_unshield(ASSET_MSC, 50, dest_pk)
        .expect("prepare_unshield of recovered parent");
    assert_eq!(pool.apply_wire(&wire_of(net, &exit_tx.pt), None), 0);
}

#[test]
fn exit_h5_orphaned_change_whose_leaf_was_taken_recovers_parent() {
    let net = LedgerNetwork::Regtest;
    let mut pool = Pool::new(net);
    let mut alice = Wallet::from_seed(net, [0x41u8; 32]);
    let bob = Wallet::from_seed(net, [0x42u8; 32]);
    confirm_shield(&mut pool, &mut alice, 50, 4);

    let transfer = alice
        .prepare_transfer(ASSET_MSC, 20, bob.stark_keypair().1)
        .expect("prepare transfer with change");
    alice.apply_prepared(&transfer);
    let predicted = alice
        .notes
        .iter()
        .find(|n| n.amount == 30)
        .map(|n| n.leaf)
        .expect("change leaf");

    let bob_shield = bob.prepare_shield(ASSET_MSC, 7, None).expect("bob shield");
    assert_eq!(
        pool.apply_wire(&wire_of(net, &bob_shield.pt), Some([5u8; 36])),
        0
    );
    assert!(
        predicted < pool.note_leaves().len(),
        "Bob's shield must occupy Alice's predicted change leaf"
    );

    alice
        .sync_from_wal(&pool.snapshot())
        .expect("orphaned change whose leaf was taken must not fail closed");
    assert!(alice.notes.iter().any(|n| !n.spent && n.amount == 50));
    assert!(alice
        .notes
        .iter()
        .filter(|n| n.amount == 30)
        .all(|n| n.spent));
}

#[test]
fn exit_h5_transfer_landing_later_at_different_leaf_confirms_change() {
    let net = LedgerNetwork::Regtest;
    let mut pool = Pool::new(net);
    let mut alice = Wallet::from_seed(net, [0x41u8; 32]);
    let bob = Wallet::from_seed(net, [0x42u8; 32]);
    confirm_shield(&mut pool, &mut alice, 50, 4);

    let transfer = alice
        .prepare_transfer(ASSET_MSC, 20, bob.stark_keypair().1)
        .expect("prepare transfer with change");
    alice.apply_prepared(&transfer);
    let predicted = alice
        .notes
        .iter()
        .find(|n| n.amount == 30)
        .map(|n| n.leaf)
        .expect("change leaf");

    let bob_shield = bob.prepare_shield(ASSET_MSC, 7, None).expect("bob shield");
    assert_eq!(
        pool.apply_wire(&wire_of(net, &bob_shield.pt), Some([6u8; 36])),
        0
    );
    assert_eq!(pool.apply_wire(&wire_of(net, &transfer.pt), None), 0);

    alice
        .sync_from_wal(&pool.snapshot())
        .expect("landed transfer must confirm and relocate change");
    let change = alice
        .notes
        .iter()
        .find(|n| n.amount == 30)
        .expect("change note");
    assert!(change.confirmed);
    assert!(!change.spent);
    assert_ne!(change.leaf, predicted);
}

#[test]
fn exit_h5_reorg_of_parent_and_child_keeps_both_spent() {
    let net = LedgerNetwork::Regtest;
    let mut pool = Pool::new(net);
    let mut alice = Wallet::from_seed(net, [0x41u8; 32]);
    let bob = Wallet::from_seed(net, [0x42u8; 32]);
    confirm_shield(&mut pool, &mut alice, 50, 4);
    let transfer = alice
        .prepare_transfer(ASSET_MSC, 20, bob.stark_keypair().1)
        .expect("prepare child transfer");
    alice.apply_prepared(&transfer);

    let empty = Pool::new(net).snapshot();
    let summary = alice
        .sync_from_wal(&empty)
        .expect("reorg of parent plus unconfirmed child must not fail closed");
    assert_eq!(summary.unspent_notes, 0);
    assert!(alice
        .notes
        .iter()
        .filter(|n| n.amount > 0)
        .all(|n| n.spent));
    alice
        .sync_from_wal(&empty)
        .expect("repeated sync after parent+child reorg must stay spent");
}

#[test]
fn exit_h5_confirmed_unspent_note_that_vanishes_fails_closed() {
    let net = LedgerNetwork::Regtest;
    let mut pool = Pool::new(net);
    let mut alice = Wallet::from_seed(net, [0x41u8; 32]);
    confirm_shield(&mut pool, &mut alice, 50, 4);
    assert!(alice.notes[0].confirmed);
    assert!(!alice.notes[0].spent);

    let err = alice
        .sync_from_wal(&Pool::new(net).snapshot())
        .expect_err("confirmed unspent note missing from canonical WAL must fail closed");
    assert!(
        err.contains("confirmed unspent note"),
        "unexpected error: {err}"
    );
}
