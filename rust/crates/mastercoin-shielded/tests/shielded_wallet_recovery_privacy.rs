//! Regression tests: subaddress recovery past minor 49, nullifier dedupe,
//! passphrase minimum, equal payment/change envelope lengths.
//! Before the fix all four tests failed (minor-60 payment invisible after
//! reload, duplicate nullifier double-counted, 5-char passphrase accepted,
//! payment 1242 vs change 1322 bytes).
use std::collections::BTreeSet;

use mastercoin_shielded::pool_server::PoolNoteRecord;
use mastercoin_shielded::secp256k1::{pedersen_commit_asset, Scalar};
use mastercoin_shielded::subaddress::{
    encrypt_subaddress_note_envelope, encrypt_subaddress_note_envelope_padded,
    uniform_subaddress_padded_len, SubaddressIndex,
};
use mastercoin_shielded::wallet_daemon::{
    encrypt_hybrid_note_envelope_padded, uniform_hybrid_padded_len, ShieldedWallet,
};
use mastercoin_shielded::wallet_store::{encrypt_wallet_bytes, load_encrypted_wallet};

fn note_for(wallet: &mut ShieldedWallet, idx: SubaddressIndex, amount: u64) -> PoolNoteRecord {
    let addr = wallet.subaddress(idx).unwrap();
    let bl = Scalar::from_be_bytes_exact(&[0x33; 32]).unwrap();
    let (note_pk, env) = encrypt_subaddress_note_envelope(&addr, 3, amount, bl, b"pay").unwrap();
    PoolNoteRecord {
        commitment: pedersen_commit_asset(amount, bl, 3).to_bytes(),
        note_pk,
        envelope_bytes: env,
    }
}

#[test]
fn subaddress_past_49_survives_restart_and_next_index_continues() {
    let seed = [0x42u8; 32];
    let path = std::env::temp_dir().join(format!("mc_recov_{}.mcw", std::process::id()));
    let _ = std::fs::remove_file(&path);
    // Bound wallet auto-persists on issuance.
    let mut w = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700")
        .with_wallet_file_and_passphrase(path.clone(), "correct-horse-1");
    w.save_to_wallet_file(&path, "correct-horse-1").unwrap();
    let mut last = None;
    for _ in 0..60 {
        let (idx, _) = w.next_receiving_subaddress(0).unwrap();
        last = Some(idx);
    }
    assert_eq!(last.unwrap(), SubaddressIndex::new(0, 60));
    let rec = note_for(&mut w, SubaddressIndex::new(0, 60), 500);
    drop(w);

    // Restart: load encrypted file and restore persisted subaddress state.
    let stored = load_encrypted_wallet(&path, "correct-horse-1").unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(stored.subaddress_state.next_minor_by_account, vec![(0, 61)]);
    let mut reloaded =
        ShieldedWallet::from_stored_wallet(&stored, stored.pool_addr.clone()).unwrap();
    let found = reloaded.scan_notes(&[rec], &BTreeSet::new());
    assert_eq!(found, 1, "payment to minor 60 invisible after reload");
    assert_eq!(reloaded.balances().get(&3), Some(&500));
    let (next, _) = reloaded.next_receiving_subaddress(0).unwrap();
    assert_eq!(next, SubaddressIndex::new(0, 61), "next index restarted");
}

#[test]
fn notes_deduped_by_nullifier_against_duplicate_pool_records() {
    let seed = [0x43u8; 32];
    let mut w = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700");
    let rec = note_for(&mut w, SubaddressIndex::new(0, 1), 700);
    let dup = PoolNoteRecord {
        commitment: rec.commitment,
        note_pk: rec.note_pk,
        envelope_bytes: rec.envelope_bytes.clone(),
    };
    let found = w.scan_notes(&[rec, dup], &BTreeSet::new());
    assert_eq!(found, 1, "same nullifier counted twice");
    assert_eq!(w.owned_notes.len(), 1);
    assert_eq!(w.balances().get(&3), Some(&700), "balance doubled by duplicate");
}

#[test]
fn short_passphrase_rejected_on_create() {
    assert!(encrypt_wallet_bytes(&[0x44; 32], "127.0.0.1:18700", "short", 100).is_err());
    assert!(encrypt_wallet_bytes(&[0x44; 32], "127.0.0.1:18700", "", 100).is_err());
    assert!(encrypt_wallet_bytes(&[0x44; 32], "127.0.0.1:18700", "12345678", 100).is_ok());
}

#[test]
fn payment_and_change_envelopes_have_equal_lengths() {
    let seed = [0x45u8; 32];
    let mut w = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700");
    let pay_addr = w.subaddress(SubaddressIndex::new(0, 1)).unwrap();
    let change_addr = w.subaddress(SubaddressIndex::new(0, 0)).unwrap();
    let bl = Scalar::from_be_bytes_exact(&[0x33; 32]).unwrap();
    for pay_memo in [b"".as_slice(), b"hello".as_slice(), &[b'x'; 200][..]] {
        let pad = uniform_subaddress_padded_len(&[pay_memo.len(), 0]);
        let (_, pay_env) =
            encrypt_subaddress_note_envelope_padded(&pay_addr, 3, 100, bl, pay_memo, pad).unwrap();
        let (chg_pk, chg_env) =
            encrypt_subaddress_note_envelope_padded(&change_addr, 3, 50, bl, b"", pad).unwrap();
        assert_eq!(pay_env.len(), chg_env.len());
        // Padded change envelope still decrypts/scans.
        let rec = PoolNoteRecord {
            commitment: pedersen_commit_asset(50, bl, 3).to_bytes(),
            note_pk: chg_pk,
            envelope_bytes: chg_env,
        };
        let mut scanner = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700");
        assert_eq!(scanner.scan_notes(&[rec], &BTreeSet::new()), 1);
    }
    // Hybrid (primary) pair as well.
    let addr = w.address();
    let pad = uniform_hybrid_padded_len(&[200, 0]);
    let (_, e1) =
        encrypt_hybrid_note_envelope_padded(&addr, 3, 100, bl, &[b'y'; 200], pad).unwrap();
    let (_, e2) = encrypt_hybrid_note_envelope_padded(&addr, 3, 50, bl, b"", pad).unwrap();
    assert_eq!(e1.len(), e2.len());
}
