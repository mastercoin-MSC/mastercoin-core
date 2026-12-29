//! Attack tests for the PR #1048 red-team blockers B-1..B-5. Each test
//! reproduces the reported attack/failure mode; every one failed before
//! the fix (sparse-index restart brick, v2 import rejection, restore
//! dropping state, wrong-network addresses, mutate-before-persist leaks).
use std::collections::BTreeSet;
use std::path::PathBuf;

use mastercoin_shielded::pool_server::PoolNoteRecord;
use mastercoin_shielded::secp256k1::{pedersen_commit_asset, Scalar};
use mastercoin_shielded::subaddress::{
    encrypt_subaddress_note_envelope, ShieldedNetwork, ShieldedSubaddress, SubaddressIndex,
    SubaddressWallet,
};
use mastercoin_shielded::wallet_daemon::{
    http_request, ShieldedWallet, ShieldedWalletServer,
};
use mastercoin_shielded::wallet_store::{
    decrypt_wallet_bytes, encode_base64, encrypt_wallet_bytes, encrypt_wallet_bytes_with_state,
    load_encrypted_wallet, WalletSubaddressState,
};
use mastercoin_wire::hex;

fn tmp_wallet(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("mc_rt1048_{}_{}.mcw", name, std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// Build a pool note paying `idx` of the wallet with `seed`, using a scratch
/// wallet so the wallet under test never derives/registers the index itself.
fn note_for_seed(seed: &[u8; 32], idx: SubaddressIndex, amount: u64) -> PoolNoteRecord {
    let mut scratch = ShieldedWallet::from_seed(seed, "127.0.0.1:18700");
    let addr = scratch.subaddress(idx).unwrap();
    let bl = Scalar::from_be_bytes_exact(&[0x33; 32]).unwrap();
    let (note_pk, env) = encrypt_subaddress_note_envelope(&addr, 3, amount, bl, b"pay").unwrap();
    PoolNoteRecord {
        commitment: pedersen_commit_asset(amount, bl, 3).to_bytes(),
        note_pk,
        envelope_bytes: env,
    }
}

// B-1: one sparse subaddress must not drag the persisted counter to
// minor+1, brick the restart, or force O(minor) re-registration.
#[test]
fn sparse_subaddress_does_not_brick_restart_or_drag_counter() {
    let seed = [0x61u8; 32];
    let path = tmp_wallet("sparse");
    let mut w = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700")
        .with_wallet_file_and_passphrase(path.clone(), "correct-horse-1");
    w.save_to_wallet_file(&path, "correct-horse-1").unwrap();
    w.subaddress(SubaddressIndex::new(0, 100_000)).unwrap();

    let state = w.subaddress_persistence_state();
    assert!(
        state
            .next_minor_by_account
            .iter()
            .all(|&(_, next)| next < 1_000),
        "sparse issuance dragged next counter: {:?}",
        state.next_minor_by_account
    );
    assert!(state.issued.contains(&(0, 100_000)));
    let rec = note_for_seed(&seed, SubaddressIndex::new(0, 100_000), 500);
    drop(w);

    let stored = load_encrypted_wallet(&path, "correct-horse-1").unwrap();
    let _ = std::fs::remove_file(&path);
    let mut reloaded =
        ShieldedWallet::from_stored_wallet(&stored, stored.pool_addr.clone()).unwrap();
    assert!(
        reloaded.registered_subaddress_lookahead() < 10_000,
        "restart re-registered O(minor) entries: {}",
        reloaded.registered_subaddress_lookahead()
    );
    assert_eq!(reloaded.scan_notes(&[rec], &BTreeSet::new()), 1);
    assert_eq!(reloaded.balances().get(&3), Some(&500));
    let (next, _) = reloaded.next_receiving_subaddress(0).unwrap();
    assert_eq!(next, SubaddressIndex::new(0, 1), "sequential issuance must not jump to the sparse index");
}

// B-1 (legacy): a file persisted by the buggy version (next = sparse+1)
// must still load, find the sparse payment, and start fast.
#[test]
fn legacy_bricked_sparse_state_still_restores() {
    let seed = [0x62u8; 32];
    let state = WalletSubaddressState {
        next_minor_by_account: vec![(0, 100_001)],
        issued: vec![(0, 100_000)],
    };
    let raw = encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &state).unwrap();
    let stored = decrypt_wallet_bytes(&raw, "correct-horse-1").unwrap();
    let mut w = ShieldedWallet::from_stored_wallet(&stored, "127.0.0.1:18700")
        .expect("legacy sparse state must not brick wallet startup");
    assert!(w.registered_subaddress_lookahead() < 10_000);
    let rec = note_for_seed(&seed, SubaddressIndex::new(0, 100_000), 700);
    assert_eq!(w.scan_notes(&[rec], &BTreeSet::new()), 1);
    // The raw counter is preserved so no already-passed index is reissued.
    let (next, _) = w.next_receiving_subaddress(0).unwrap();
    assert_eq!(next, SubaddressIndex::new(0, 100_001));
}

// B-1: sequential issuance skips an explicitly issued sparse index instead
// of handing the same address out twice.
#[test]
fn sequential_issuance_skips_sparse_issued_index() {
    let seed = [0x63u8; 32];
    let mut w = SubaddressWallet::from_seed(&seed).unwrap();
    w.subaddress(SubaddressIndex::new(0, 3)).unwrap();
    let mut issued = Vec::new();
    for _ in 0..3 {
        issued.push(w.next_receiving_subaddress(0).unwrap().0.minor);
    }
    assert_eq!(issued, vec![1, 2, 4], "sparse index 3 must be skipped, never reissued");
}

// B-2: MCW v2 backups must pass universal wallet import; empty-state
// backups must stay version 1 for older importers; unknown versions fail.
#[test]
fn mcw_v2_imports_via_universal_import_and_empty_state_stays_v1() {
    let seed = [0x64u8; 32];
    let v1 = encrypt_wallet_bytes(&seed, "127.0.0.1:18700", "correct-horse-1", 100).unwrap();
    assert_eq!(v1[4], 1, "empty-state backup must remain version 1");
    let v1_b64 = encode_base64(&v1);
    assert!(mastercoin_wire::inspect_wallet_import(&v1_b64).is_ok());

    let state = WalletSubaddressState {
        next_minor_by_account: vec![(0, 61)],
        issued: vec![(0, 60)],
    };
    let v2 = encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &state).unwrap();
    assert_eq!(v2[4], 2);
    let v2_b64 = encode_base64(&v2);
    let insp = mastercoin_wire::inspect_wallet_import(&v2_b64)
        .expect("newly created v2 backup must be importable");
    assert!(insp.requires_passphrase);
    match mastercoin_wire::normalize_wallet_import(&v2_b64, None).unwrap() {
        mastercoin_wire::NormalizedWalletImport::EncryptedMcw {
            ref mcw_base64, ..
        } => {
            assert_eq!(mcw_base64, &v2_b64)
        }
        _ => panic!("v2 backup must normalize to EncryptedMcw"),
    }

    // Version 3 (range-encoded state) is a supported header, so import
    // inspection accepts it structurally; decryption still rejects this
    // byte-flipped file because the MAC binds the version byte.
    let mut v3 = v2.clone();
    v3[4] = 3;
    assert!(mastercoin_wire::inspect_wallet_import(&encode_base64(&v3)).is_ok());
    assert!(decrypt_wallet_bytes(&v3, "correct-horse-1").is_err());
    // Unknown future versions stay rejected at both layers.
    let mut v4 = v2.clone();
    v4[4] = 4;
    assert!(mastercoin_wire::inspect_wallet_import(&encode_base64(&v4)).is_err());
    assert!(decrypt_wallet_bytes(&v4, "correct-horse-1").is_err());
}

// B-4: changing network after restore must re-encode issued subaddresses;
// a testnet/regtest wallet must never list mainnet `msc1...` strings.
#[test]
fn with_network_reencodes_issued_subaddresses() {
    let seed = [0x65u8; 32];
    let state = WalletSubaddressState {
        next_minor_by_account: vec![(0, 61)],
        issued: vec![(0, 60), (0, 1)],
    };
    let raw = encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &state).unwrap();
    let stored = decrypt_wallet_bytes(&raw, "correct-horse-1").unwrap();
    // Restored before --network is applied (defaults to mainnet)...
    let w = ShieldedWallet::from_stored_wallet(&stored, "127.0.0.1:18700").unwrap();
    assert!(w
        .issued_subaddresses()
        .iter()
        .all(|(_, a)| a.starts_with("msc1")));
    // ...then the daemon applies --network regtest.
    let w = w.with_network(ShieldedNetwork::Regtest);
    assert_eq!(w.issued_subaddresses().len(), 2);
    for (idx, encoded) in w.issued_subaddresses() {
        assert!(
            encoded.starts_with("rmsc1"),
            "regtest wallet lists non-regtest address for {idx}: {encoded}"
        );
        let decoded =
            ShieldedSubaddress::decode_unified_for_network(encoded, ShieldedNetwork::Regtest)
                .unwrap();
        let mut scratch = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700");
        assert_eq!(decoded.spend_pk, scratch.subaddress(*idx).unwrap().spend_pk);
        assert!(
            ShieldedSubaddress::decode_unified_for_network(encoded, ShieldedNetwork::Mainnet)
                .is_err()
        );
    }
    let w = w.with_network(ShieldedNetwork::Testnet);
    assert!(w
        .issued_subaddresses()
        .iter()
        .all(|(_, a)| a.starts_with("tmsc1")));
}

// B-5: when persistence fails, issuance must fail without consuming an
// index, registering anything, or recording an issued subaddress.
#[test]
fn persist_failure_consumes_no_index_and_mutates_nothing() {
    let seed = [0x66u8; 32];
    // Parent path is a regular file, so every wallet-file write fails.
    let blocker = std::env::temp_dir().join(format!("mc_rt1048_blocker_{}", std::process::id()));
    std::fs::write(&blocker, b"x").unwrap();
    let bad_path = blocker.join("wallet.mcw");
    let mut w = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700")
        .with_wallet_file_and_passphrase(bad_path, "correct-horse-1");
    let registered_before = w.registered_subaddress_lookahead();

    assert!(w.next_receiving_subaddress(0).is_err());
    assert!(w.next_receiving_subaddress(0).is_err(), "retry must fail identically");
    assert!(w.subaddress(SubaddressIndex::new(0, 7)).is_err());
    assert!(w.subaddress(SubaddressIndex::new(9, 1)).is_err());

    assert_eq!(w.registered_subaddress_lookahead(), registered_before);
    assert!(w.issued_subaddresses().is_empty(), "failed issuance leaked into issued list");
    let state = w.subaddress_persistence_state();
    assert!(state.next_minor_by_account.is_empty(), "failed issuance advanced a counter: {state:?}");
    assert!(state.issued.is_empty());
    let _ = std::fs::remove_file(&blocker);
}

// B-3: POST /wallet/restore from an MCW backup must restore the issued
// subaddress range (payment at minor 60 visible), persist it back to
// disk, and keep auto-persisting subaddresses issued after the restore.
#[test]
fn http_restore_preserves_subaddress_state_and_keeps_persisting() {
    let token = [0x67u8; 32];
    let tok_hex = hex::encode(&token);
    let seed = [0x68u8; 32];

    // Source wallet: issue sparse/sequential state and export an MCW backup.
    let mut src = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700");
    for _ in 0..60 {
        src.next_receiving_subaddress(0).unwrap();
    }
    let backup = src.export_encrypted_backup_bytes("backup-pass-1").unwrap();
    let backup_b64 = encode_base64(&backup);
    let rec = note_for_seed(&seed, SubaddressIndex::new(0, 60), 900);
    drop(src);

    // Target daemon: different seed, backed by its own wallet file.
    let target_path = tmp_wallet("restore_target");
    let w = ShieldedWallet::from_seed(&[0x99u8; 32], "127.0.0.1:18700")
        .with_wallet_file(target_path.clone());
    let mut srv = ShieldedWalletServer::start("127.0.0.1:0", w, token).unwrap();

    let restore = format!(
        r#"{{"mcw_base64":"{backup_b64}","passphrase":"backup-pass-1","save_passphrase":"saved-pass-2","confirm_overwrite":true}}"#
    );
    let resp = http_request(&srv.bind_addr, "POST", "/wallet/restore", Some(&tok_hex), Some(&restore)).unwrap();
    assert!(resp.contains("\"persisted_to_disk\":true"), "got: {resp}");

    // Restored wallet sees the payment to minor 60 and lists the address.
    {
        let mut w = srv.wallet.lock().unwrap();
        assert_eq!(w.scan_notes(std::slice::from_ref(&rec), &BTreeSet::new()), 1,
            "payment to restored minor 60 invisible after /wallet/restore");
        assert_eq!(w.balances().get(&3), Some(&900));
    }
    let subs = http_request(&srv.bind_addr, "GET", "/wallet/subaddresses", Some(&tok_hex), None).unwrap();
    assert!(subs.contains("\"index\":60"), "got: {subs}");

    // The on-disk file carries the restored state (not an empty overwrite).
    let on_disk = load_encrypted_wallet(&target_path, "saved-pass-2").unwrap();
    assert!(on_disk.subaddress_state.issued.contains(&(0, 60)), "disk state: {:?}", on_disk.subaddress_state);
    assert_eq!(on_disk.subaddress_state.next_minor_by_account, vec![(0, 61)]);

    // A subaddress issued after restore auto-persists under the save passphrase.
    let issued = http_request(&srv.bind_addr, "POST", "/wallet/subaddress", Some(&tok_hex), Some(r#"{"account":0}"#)).unwrap();
    assert!(issued.contains("\"index\":61"), "got: {issued}");
    let on_disk2 = load_encrypted_wallet(&target_path, "saved-pass-2").unwrap();
    assert!(on_disk2.subaddress_state.issued.contains(&(0, 61)),
        "post-restore issuance did not persist: {:?}", on_disk2.subaddress_state);
    assert_eq!(on_disk2.subaddress_state.next_minor_by_account, vec![(0, 62)]);

    srv.stop();
    let _ = std::fs::remove_file(&target_path);
}
