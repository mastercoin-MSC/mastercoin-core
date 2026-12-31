//! Regression tests for the range-encoded (v3) wallet persistence format:
//! legacy sequential wallets beyond ~12,000 issued subaddresses restore
//! fully (previously the 4,096-entry v2 issued list plus the 8,192-entry
//! restore prefix budget left a blind gap in the middle), mixed
//! sequential+sparse state survives save/restore, and nothing is silently
//! dropped on issuance, migration, or catalog import. Uses only the
//! pre-existing public APIs so the core test also runs (and fails)
//! against the original behavior.
use std::collections::BTreeSet;
use std::path::PathBuf;

use mastercoin_shielded::pool_server::PoolNoteRecord;
use mastercoin_shielded::secp256k1::{pedersen_commit_asset, Scalar};
use mastercoin_shielded::subaddress::{
    encrypt_subaddress_note_envelope, SubaddressIndex, SubaddressWallet,
};
use mastercoin_shielded::wallet_catalog::{migrate_mcw1_bytes, BoundNetwork, WalletCatalog};
use mastercoin_shielded::wallet_daemon::ShieldedWallet;
use mastercoin_shielded::wallet_store::{
    decrypt_wallet_bytes, encrypt_wallet_bytes_with_state, load_encrypted_wallet,
    WalletSubaddressState,
};

fn tmp_wallet(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("mc_range1048_{}_{}.mcw", name, std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn note_for_seed(seed: &[u8; 32], idx: SubaddressIndex, amount: u64) -> PoolNoteRecord {
    let mut scratch = ShieldedWallet::from_seed(seed, "127.0.0.1:18700");
    let addr = scratch.subaddress(idx).unwrap();
    let bl = Scalar::from_be_bytes_exact(&[0x44; 32]).unwrap();
    let (note_pk, env) = encrypt_subaddress_note_envelope(&addr, 3, amount, bl, b"pay").unwrap();
    PoolNoteRecord {
        commitment: pedersen_commit_asset(amount, bl, 3).to_bytes(),
        note_pk,
        envelope_bytes: env,
    }
}

// Core regression: a legacy v2 file for a 15,000-address sequential
// wallet retains only the most recent 4,096 issued indices. Restore must
// recover the whole prefix — including minors in the previously blind
// middle (past the 8,192 prefix budget, below the retained tail) — so a
// payment to such an address stays visible, and a re-save records every
// issued address.
#[test]
fn legacy_sequential_over_12000_restores_fully_and_payment_visible() {
    let seed = [0x81u8; 32];
    let tail: Vec<(u32, u32)> = (10905..=15000u32).map(|m| (0, m)).collect();
    assert_eq!(tail.len(), 4096);
    let state = WalletSubaddressState {
        next_minor_by_account: vec![(0, 15001)],
        issued: tail,
    };
    let raw =
        encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &state)
            .unwrap();
    assert_eq!(raw[4], 2, "legacy-shaped state must still be writable as v2");
    let stored = decrypt_wallet_bytes(&raw, "correct-horse-1").unwrap();
    assert_eq!(
        stored.subaddress_state.issued.len(),
        15000,
        "legacy sequential prefix not fully restored on load: {} issued",
        stored.subaddress_state.issued.len()
    );
    for minor in [1u32, 4096, 8192, 9000, 10904, 10905, 15000] {
        assert!(
            stored.subaddress_state.issued.contains(&(0, minor)),
            "blind gap remains at (0,{minor})"
        );
    }

    let mut w = ShieldedWallet::from_stored_wallet(&stored, "127.0.0.1:18700").unwrap();
    let round_tripped = w.subaddress_persistence_state();
    assert_eq!(round_tripped.issued.len(), 15000);
    // Funds paid to a previously-blind middle address are visible.
    let rec = note_for_seed(&seed, SubaddressIndex::new(0, 9000), 4242);
    assert_eq!(w.scan_notes(&[rec], &BTreeSet::new()), 1);
    assert_eq!(w.balances().get(&3), Some(&4242));

    // Re-save upgrades to the range format and keeps every address.
    let path = tmp_wallet("legacy15k");
    w.save_to_wallet_file(&path, "correct-horse-1").unwrap();
    let disk = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(disk[4], 3, "15k-address wallet must upgrade to range format on save");
    let reloaded = decrypt_wallet_bytes(&disk, "correct-horse-1").unwrap();
    assert_eq!(reloaded.subaddress_state.issued.len(), 15000);
    assert_eq!(reloaded.subaddress_state.next_minor_by_account, vec![(0, 15001)]);
}

// View-key level: the same legacy truncated shape past 12k has no blind
// gap in the scan table.
#[test]
fn legacy_truncated_over_12000_view_key_has_no_blind_gap() {
    let seed = [0x82u8; 32];
    let w = SubaddressWallet::from_seed(&seed).unwrap();
    let mut vk = w.export_view_key().unwrap();
    let tail: Vec<SubaddressIndex> =
        (10905..=15000u32).map(|m| SubaddressIndex::new(0, m)).collect();
    vk.restore_registered_range(&[(0, 15001)], &tail).unwrap();
    let registered = vk.registered_indices();
    for minor in [1u32, 8192, 9000, 10904, 15000] {
        assert!(
            registered.contains(&SubaddressIndex::new(0, minor)),
            "blind gap: (0,{minor}) not registered after restore"
        );
    }
}

// Mixed sequential + sparse across accounts survives save/restore
// exactly, via the range format, and sequential issuance past the old
// 4,096 cap now succeeds and persists.
#[test]
fn mixed_sequential_and_sparse_survive_save_restore_and_issuance_past_4096() {
    let seed = [0x83u8; 32];
    let path = tmp_wallet("mixed");
    let mut w = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700")
        .with_wallet_file_and_passphrase(path.clone(), "correct-horse-1");
    w.save_to_wallet_file(&path, "correct-horse-1").unwrap();
    // Bring the wallet to 5,000 sequential issued on account 0 plus
    // sparse indices on two accounts via persisted-state restore (fast,
    // no per-address ML-KEM derivation), then issue one more live.
    {
        let mut issued: Vec<SubaddressIndex> =
            (1..=5000u32).map(|m| SubaddressIndex::new(0, m)).collect();
        issued.push(SubaddressIndex::new(0, 500_000));
        issued.push(SubaddressIndex::new(3, 7));
        issued.push(SubaddressIndex::new(3, 9));
        let state = WalletSubaddressState {
            next_minor_by_account: vec![(0, 5001), (3, 8)],
            issued: issued.iter().map(|i| (i.major, i.minor)).collect(),
        };
        w.restore_subaddress_persistence(&state).unwrap();
    }
    let (idx, _) = w
        .next_receiving_subaddress(0)
        .expect("sequential issuance past the old 4,096 cap must succeed");
    assert_eq!(idx, SubaddressIndex::new(0, 5001));
    w.save_to_wallet_file(&path, "correct-horse-1").unwrap();
    drop(w);

    let stored = load_encrypted_wallet(&path, "correct-horse-1").unwrap();
    let _ = std::fs::remove_file(&path);
    let st = &stored.subaddress_state;
    assert_eq!(st.issued.len(), 5004);
    for pair in [(0u32, 1u32), (0, 4097), (0, 5001), (0, 500_000), (3, 7), (3, 9)] {
        assert!(st.issued.contains(&pair), "lost issued {pair:?} across save/restore");
    }
    assert_eq!(st.next_minor_by_account, vec![(0, 5002), (3, 8)]);
    let w2 = ShieldedWallet::from_stored_wallet(&stored, "127.0.0.1:18700").unwrap();
    assert_eq!(w2.subaddress_persistence_state().issued.len(), 5004);
}

// A single sparse high index must not be "expanded" into a fake
// sequential prefix, force O(minor) derivations, or brick restore.
#[test]
fn single_sparse_high_index_is_not_prefix_expanded() {
    let seed = [0x84u8; 32];
    let state = WalletSubaddressState {
        next_minor_by_account: vec![(0, 100_001)],
        issued: vec![(0, 100_000)],
    };
    let raw =
        encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &state)
            .unwrap();
    let stored = decrypt_wallet_bytes(&raw, "correct-horse-1").unwrap();
    assert_eq!(stored.subaddress_state.issued, vec![(0, 100_000)]);
    let w = ShieldedWallet::from_stored_wallet(&stored, "127.0.0.1:18700").unwrap();
    assert!(w.registered_subaddress_lookahead() < 10_000);
    assert_eq!(w.subaddress_persistence_state().issued, vec![(0, 100_000)]);
}

// Malformed inputs fail closed; an oversized inferred prefix opens
// with the recorded indices only, never fabricated ones.
#[test]
fn sparse_two_suffix_decrypts_without_fabricated_prefix() {
    let seed = [0x87u8; 32];
    let state = WalletSubaddressState { next_minor_by_account: vec![(0, 200_001)], issued: vec![(0, 200_000), (0, 199_999)] };
    let raw = encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &state).unwrap();
    let stored = decrypt_wallet_bytes(&raw, "correct-horse-1").expect("decryption must succeed");
    assert_eq!(stored.subaddress_state.issued, vec![(0, 199_999), (0, 200_000)]);
    let w = ShieldedWallet::from_stored_wallet(&stored, "127.0.0.1:18700").unwrap();
    assert_eq!(w.subaddress_persistence_state().issued, vec![(0, 199_999), (0, 200_000)]);
}

#[test]
fn recovered_sparse_wallet_issues_one_and_reloads() {
    let seed = [0x88u8; 32];
    let state = WalletSubaddressState { next_minor_by_account: vec![(0, 100_001)], issued: vec![(0, 100_000)] };
    let raw = encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &state).unwrap();
    let stored = decrypt_wallet_bytes(&raw, "correct-horse-1").unwrap();
    let mut w = ShieldedWallet::from_stored_wallet(&stored, "127.0.0.1:18700").unwrap();
    let (idx, _) = w.next_receiving_subaddress(0).unwrap();
    assert_eq!(idx, SubaddressIndex::new(0, 100_001));
    let persisted = w.subaddress_persistence_state();
    let raw2 = encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &persisted).unwrap();
    let reloaded = decrypt_wallet_bytes(&raw2, "correct-horse-1").expect("reload must decrypt");
    assert_eq!(reloaded.subaddress_state.issued, vec![(0, 100_000), (0, 100_001)]);
}

#[test]
fn tampered_v3_and_over_capacity_prefix_fail_closed() {
    let seed = [0x85u8; 32];
    let big: Vec<(u32, u32)> = (1..=6000u32).map(|m| (0, m)).collect();
    let state = WalletSubaddressState {
        next_minor_by_account: vec![(0, 6001)],
        issued: big,
    };
    let raw =
        encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &state)
            .unwrap();
    assert_eq!(raw[4], 3);
    let mut tampered = raw.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(decrypt_wallet_bytes(&tampered, "correct-horse-1").is_err());

    // Oversized inferred prefix: restore opens with recorded tail only.
    let mut sub_w = SubaddressWallet::from_seed(&seed).unwrap();
    let tail: Vec<SubaddressIndex> =
        (199_001..=200_000u32).map(|m| SubaddressIndex::new(0, m)).collect();
    sub_w.restore_persisted_state(&[(0, 200_001)], &tail).unwrap();
    assert_eq!(sub_w.issued_indices(), tail);
    assert_eq!(sub_w.next_minor_by_account(), vec![(0, 200_001)]);
}

// Catalog migration must refuse (leaving the catalog untouched) rather
// than silently dropping issued subaddress state it cannot store.
#[test]
fn catalog_migration_with_subaddress_state_fails_closed() {
    let seed = [0x86u8; 32];
    let state = WalletSubaddressState {
        next_minor_by_account: vec![(0, 61)],
        issued: vec![(0, 60)],
    };
    let raw =
        encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &state)
            .unwrap();
    let mut cat = WalletCatalog::new().unwrap();
    let err = migrate_mcw1_bytes(
        &mut cat,
        &raw,
        "correct-horse-1",
        "legacy",
        BoundNetwork::BitcoinRegtest,
    )
    .expect_err("migration carrying subaddress state must fail closed");
    assert!(err.contains("subaddress"), "got: {err}");
    assert!(cat.list().is_empty(), "failed migration mutated the catalog");
}
