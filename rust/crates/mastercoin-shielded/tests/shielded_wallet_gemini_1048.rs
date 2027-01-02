//! Regression/attack tests for the Gemini blocking findings B-1..B-4 on
//! PR #1048 @ 7b73acdbd2. Each test reproduces the reported failure mode
//! against the public wallet/pool APIs (builder level, not helpers).
use std::collections::BTreeSet;
use std::path::PathBuf;

use mastercoin_shielded::pool_server::{PoolNoteRecord, ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::secp256k1::{mul_g_ct, pedersen_commit_asset, Scalar};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::subaddress::{
    encrypt_subaddress_note_envelope, SubaddressIndex, SubaddressWallet,
};
use mastercoin_shielded::wallet_daemon::{
    build_hybrid_pegin_note, http_request, ShieldedRecipient, ShieldedWallet,
    ShieldedWalletServer,
};
use mastercoin_shielded::wallet_store::{
    decrypt_wallet_bytes, encode_base64, encrypt_wallet_bytes_with_state, load_encrypted_wallet,
    WalletSubaddressState, MAX_PERSISTED_ISSUED_RANGES, MAX_PERSISTED_SUBADDRESS_ACCOUNTS,
};
use mastercoin_wire::hex;

fn tmp_wallet(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("mc_gem1048_{}_{}.mcw", name, std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

// B-1: a sparse subaddress issued first must not be evicted from the
// persisted state once more than 1,024 further subaddresses are issued.
#[test]
fn b1_sparse_subaddress_survives_over_1024_sequential_issuances() {
    let seed = [0x71u8; 32];
    let mut w = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700");
    w.subaddress(SubaddressIndex::new(0, 100_000)).unwrap();
    for _ in 0..1024 {
        w.next_receiving_subaddress(0).unwrap();
    }
    let state = w.subaddress_persistence_state();
    assert!(
        state.issued.contains(&(0, 100_000)),
        "sparse subaddress (0,100000) evicted from persisted state: {} entries",
        state.issued.len()
    );
    assert_eq!(state.issued.len(), 1025);
    // The display list itself must not silently drop it either within the
    // persisted cap.
    assert!(w
        .issued_subaddresses()
        .iter()
        .any(|(idx, _)| *idx == SubaddressIndex::new(0, 100_000)));
}

// B-1: loading a valid v2 file with more than 1,024 issued indices must
// not truncate the oldest entries out of the state re-persisted later.
#[test]
fn b1_reload_with_over_1024_issued_indices_keeps_every_entry() {
    let seed = [0x72u8; 32];
    let mut issued: Vec<(u32, u32)> = (1..=1100u32).map(|m| (0, m)).collect();
    issued.push((0, 100_000));
    let state = WalletSubaddressState {
        next_minor_by_account: vec![(0, 1101)],
        issued,
    };
    let raw =
        encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &state)
            .unwrap();
    let stored = decrypt_wallet_bytes(&raw, "correct-horse-1").unwrap();
    let w = ShieldedWallet::from_stored_wallet(&stored, "127.0.0.1:18700").unwrap();
    let round_tripped = w.subaddress_persistence_state();
    assert_eq!(
        round_tripped.issued.len(),
        1101,
        "reload truncated persisted issued indices to {}",
        round_tripped.issued.len()
    );
    assert!(round_tripped.issued.contains(&(0, 1)));
    assert!(round_tripped.issued.contains(&(0, 100_000)));
}

// B-1: restore prefix backfill must be fair across accounts and must not
// burn its budget re-registering already-registered indices (here account
// 4, which starts at watermark 0 because it is past the default major
// lookahead, followed by secondary account 1).
#[test]
fn b1_restore_prefix_fair_across_accounts_and_skips_registered() {
    let seed = [0x73u8; 32];
    let w = SubaddressWallet::from_seed(&seed).unwrap();
    let mut vk = w.export_view_key().unwrap();
    let issued_acct4: Vec<SubaddressIndex> =
        (1..=2000u32).map(|m| SubaddressIndex::new(4, m)).collect();
    vk.restore_registered_range(&[(4, 5000), (1, 100)], &issued_acct4)
        .unwrap();
    let registered = vk.registered_indices();
    assert!(
        registered.contains(&SubaddressIndex::new(1, 99)),
        "secondary account starved by first account's prefix backfill"
    );
    assert!(
        registered.contains(&SubaddressIndex::new(4, 4500)),
        "prefix budget burned re-registering already-registered account-4 indices"
    );
    assert!(registered.contains(&SubaddressIndex::new(4, 4999)));
}

// B-1 (legacy): a wallet file written by the buggy version carries only
// the most recent 1,024 issued indices for a 5,500-address sequential
// wallet. Restore must re-register the whole sequential prefix, with no
// blind gap between the prefix backfill and the persisted tail.
#[test]
fn b1_legacy_truncated_sequential_wallet_has_no_blind_gap() {
    let seed = [0x79u8; 32];
    let w = SubaddressWallet::from_seed(&seed).unwrap();
    let mut vk = w.export_view_key().unwrap();
    let persisted_tail: Vec<SubaddressIndex> =
        (4477..=5500u32).map(|m| SubaddressIndex::new(0, m)).collect();
    vk.restore_registered_range(&[(0, 5501)], &persisted_tail).unwrap();
    let registered = vk.registered_indices();
    for minor in [4146u32, 4300, 4476, 4477, 5500] {
        assert!(
            registered.contains(&SubaddressIndex::new(0, minor)),
            "blind gap: issued sequential subaddress (0,{minor}) not registered after restore"
        );
    }
}

// B-2: builder-level equal envelope lengths for send, DEX prepare, and
// adaptor-swap lock (claim + refund), across memo sizes and recipient
// types. Reverting the padding in any of these builders fails this test.
#[test]
fn b2_builder_outputs_have_equal_envelope_lengths() {
    let pool_id = sha256(b"gem1048-b2-pool");
    let admin_tok = sha256(b"gem1048-b2-admin");
    let state = ShieldedPoolState::new(pool_id, vec![1], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_tok, None).unwrap();

    let mut alice = ShieldedWallet::from_seed(&sha256(b"gem1048-alice"), pool.bind_addr.clone())
        .with_network(mastercoin_shielded::subaddress::ShieldedNetwork::Regtest);
    let mut bob = ShieldedWallet::from_seed(&sha256(b"gem1048-bob"), pool.bind_addr.clone())
        .with_network(mastercoin_shielded::subaddress::ShieldedNetwork::Regtest);
    let decoy = ShieldedWallet::from_seed(&sha256(b"gem1048-decoy"), pool.bind_addr.clone());
    let alice_addr = alice.address();
    let bob_primary = bob.address();
    let bob_sub = bob.subaddress(SubaddressIndex::new(0, 1)).unwrap();

    // 6 peg-ins; Alice owns three 1_000-unit notes (dex-prepare reuses
    // one without spending, the send and the lock spend one each).
    let targets = [
        &alice_addr,
        &decoy.address(),
        &alice_addr,
        &decoy.address(),
        &alice_addr,
        &decoy.address(),
    ];
    for (i, target) in targets.iter().enumerate() {
        let (c, pk, env) =
            build_hybrid_pegin_note(target, 1, 1_000, format!("seed-{i}").as_bytes()).unwrap();
        pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
    }
    assert_eq!(alice.sync_from_pool().unwrap(), 3);

    // DEX builder: both recipient types x empty/short/200-byte memos.
    for recipient in [
        ShieldedRecipient::Primary(bob_primary.clone()),
        ShieldedRecipient::Subaddress(bob_sub.clone()),
    ] {
        for memo in [b"".as_slice(), b"hi".as_slice(), &[b'x'; 200][..]] {
            let out = alice
                .prepare_dex_swap_inputs_and_outputs(&recipient, 1, 400, memo)
                .unwrap()
                .7;
            assert_eq!(out.len(), 2);
            assert_eq!(
                out[0].envelope_bytes.len(),
                out[1].envelope_bytes.len(),
                "dex payment/change envelope lengths differ for memo len {}: {} vs {}",
                memo.len(),
                out[0].envelope_bytes.len(),
                out[1].envelope_bytes.len()
            );
        }
    }

    // Top Alice up so every memo case below spends its own note.
    for i in 0..5 {
        let (c, pk, env) =
            build_hybrid_pegin_note(&alice_addr, 1, 1_000, format!("topup-{i}").as_bytes())
                .unwrap();
        pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
    }
    assert_eq!(alice.sync_from_pool().unwrap(), 5);

    // Private send builder (subaddress recipient), empty/short/200-byte
    // memos: the two notes the pool appends must have identical envelope
    // lengths. With uniform padding removed, the 200-byte payment grows
    // past the empty-memo change output and this fails.
    for memo in [b"".as_slice(), b"hi".as_slice(), &[b'x'; 200][..]] {
        let notes_before = pool.state.lock().unwrap().notes.len();
        alice
            .send_private_recipient(
                &ShieldedRecipient::Subaddress(bob_sub.clone()),
                1,
                400,
                memo,
                false,
            )
            .unwrap();
        let st = pool.state.lock().unwrap();
        assert_eq!(st.notes.len(), notes_before + 2);
        let a = st.notes[notes_before].envelope_bytes.len();
        let b = st.notes[notes_before + 1].envelope_bytes.len();
        assert_eq!(
            a, b,
            "send payment/change envelope lengths differ for memo len {}: {a} vs {b}",
            memo.len()
        );
    }

    // Adaptor swap lock builder, empty/short/200-byte taker memos: claim
    // pair and refund pair must each be length-uniform. With uniform
    // padding removed, the 200-byte claim payment grows past its
    // empty-memo change output and this fails.
    let t_secp = mul_g_ct(Scalar::from_u64(0xAB_CDE)).to_bytes();
    for memo in [b"".as_slice(), b"hi".as_slice(), &[b'x'; 200][..]] {
        let lock = alice
            .lock_adaptor_swap(
                &ShieldedRecipient::Subaddress(bob_sub.clone()),
                1,
                400,
                &t_secp,
                5,
                memo,
            )
            .unwrap();
        let claim = &lock.claim_tx_unsigned.outputs;
        assert_eq!(claim.len(), 2);
        assert_eq!(
            claim[0].envelope_bytes.len(),
            claim[1].envelope_bytes.len(),
            "swap claim payment/change envelope lengths differ for memo len {}: {} vs {}",
            memo.len(),
            claim[0].envelope_bytes.len(),
            claim[1].envelope_bytes.len()
        );
        let refund = &lock.refund_tx.outputs;
        assert_eq!(refund.len(), 2);
        assert_eq!(
            refund[0].envelope_bytes.len(),
            refund[1].envelope_bytes.len(),
            "swap refund/dummy envelope lengths differ for memo len {}: {} vs {}",
            memo.len(),
            refund[0].envelope_bytes.len(),
            refund[1].envelope_bytes.len()
        );
    }

    pool.stop();
}

// B-3: an empty persistent passphrase must never encrypt the wallet file;
// issuance against a wallet bound with "" fails closed and writes nothing.
#[test]
fn b3_empty_persistent_passphrase_fails_closed_and_writes_nothing() {
    let seed = [0x74u8; 32];
    let path = tmp_wallet("empty_pass");
    let mut w = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700")
        .with_wallet_file_and_passphrase(path.clone(), "");
    assert!(
        w.next_receiving_subaddress(0).is_err(),
        "empty passphrase must fail closed at issuance persist"
    );
    assert!(!path.exists(), "wallet file was written under an empty passphrase");
    assert!(w.issued_subaddresses().is_empty());
    assert!(w.subaddress_persistence_state().issued.is_empty());

    // Same via set_persistent_passphrase on an already-bound wallet.
    let mut w2 = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700").with_wallet_file(path.clone());
    w2.set_persistent_passphrase("");
    assert!(w2.subaddress(SubaddressIndex::new(0, 7)).is_err());
    assert!(!path.exists());
}

// B-4: a valid v2 state with next_minor == u32::MAX and that index issued
// must restore without overflow, and re-deriving the already-issued
// u32::MAX index must be idempotent rather than an overflow error.
#[test]
fn b4_restore_with_u32_max_issued_index_does_not_brick() {
    let seed = [0x75u8; 32];
    // Direct SubaddressWallet level.
    let mut sub_w = SubaddressWallet::from_seed(&seed).unwrap();
    sub_w
        .restore_persisted_state(&[(0, u32::MAX)], &[SubaddressIndex::new(0, u32::MAX)])
        .unwrap();
    sub_w
        .subaddress(SubaddressIndex::new(0, u32::MAX))
        .expect("re-deriving already-issued u32::MAX index must not overflow");
    assert_eq!(sub_w.next_minor_by_account(), vec![(0, u32::MAX)]);

    // Encrypted-file level: startup/unlock must not brick.
    let state = WalletSubaddressState {
        next_minor_by_account: vec![(0, u32::MAX)],
        issued: vec![(0, u32::MAX)],
    };
    let raw =
        encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &state)
            .unwrap();
    let stored = decrypt_wallet_bytes(&raw, "correct-horse-1").unwrap();
    let w = ShieldedWallet::from_stored_wallet(&stored, "127.0.0.1:18700")
        .expect("u32::MAX persisted state must not brick wallet startup");
    let round_tripped = w.subaddress_persistence_state();
    assert_eq!(round_tripped.next_minor_by_account, vec![(0, u32::MAX)]);
    assert!(round_tripped.issued.contains(&(0, u32::MAX)));
}

// B-4: a failed POST /wallet/restore (here the save to disk fails) must
// leave the live daemon wallet exactly as it was, not half-restored.
#[test]
fn b4_failed_http_restore_leaves_live_wallet_unchanged() {
    let token = [0x76u8; 32];
    let tok_hex = hex::encode(&token);
    let src_seed = [0x77u8; 32];
    let src = ShieldedWallet::from_seed(&src_seed, "127.0.0.1:18700");
    let backup_b64 = encode_base64(&src.export_encrypted_backup_bytes("backup-pass-1").unwrap());
    let src_fp = src.seed_fingerprint();
    drop(src);

    // Target daemon whose wallet-file parent is a regular file, so every
    // save to disk fails.
    let blocker = std::env::temp_dir().join(format!("mc_gem1048_blocker_{}", std::process::id()));
    std::fs::write(&blocker, b"x").unwrap();
    let bad_path = blocker.join("wallet.mcw");
    let live_seed = [0x78u8; 32];
    let w = ShieldedWallet::from_seed(&live_seed, "127.0.0.1:18700").with_wallet_file(bad_path);
    let live_fp = w.seed_fingerprint();
    assert_ne!(live_fp, src_fp);
    let mut srv = ShieldedWalletServer::start("127.0.0.1:0", w, token).unwrap();

    let restore = format!(
        r#"{{"mcw_base64":"{backup_b64}","passphrase":"backup-pass-1","save_passphrase":"saved-pass-2","confirm_overwrite":true}}"#
    );
    let resp = http_request(&srv.bind_addr, "POST", "/wallet/restore", Some(&tok_hex), Some(&restore));
    assert!(resp.is_err(), "restore with unwritable wallet file must fail: {resp:?}");

    let w = srv.wallet.lock().unwrap();
    assert_eq!(
        w.seed_fingerprint(),
        live_fp,
        "failed restore mutated the live wallet (now the restored seed)"
    );
    assert!(w.issued_subaddresses().is_empty());
    drop(w);
    srv.stop();
    let _ = std::fs::remove_file(&blocker);
}

// ---------------------------------------------------------------------
// Swarm 1048-gemini-b8a9d056 follow-up blockers B-1/B-2 (numbering of
// that verdict, distinct from the B-1..B-4 above).
// B-1: cover traffic and the adaptor-swap refund branch derived
// `(major, 0)` directly on SubaddressWallet, bypassing
// ShieldedWallet::subaddress persistence/capacity checks, so the
// covered/refunded note was invisible after a restart for accounts
// past the default lookahead (major >= 4), and near capacity the
// unpersisted index broke later saves/backups.

fn explicit_subnote_fixture(
    name: &str,
    tag: &[u8],
    major: u32,
    minor: u32,
) -> (ShieldedPoolServer, ShieldedWallet, String, PathBuf) {
    let pool_id = sha256(tag);
    let admin_tok = sha256(b"gem1048-b1-admin");
    let admin_hex = hex::encode(&admin_tok);
    let state = ShieldedPoolState::new(pool_id, vec![1], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_tok, None).unwrap();
    let path = tmp_wallet(name);
    let mut alice = ShieldedWallet::from_seed(&sha256(tag), pool.bind_addr.clone())
        .with_wallet_file_and_passphrase(path.clone(), "correct-horse-1");
    alice.save_to_wallet_file(&path, "correct-horse-1").unwrap();
    let alice_sub = alice.subaddress(SubaddressIndex::new(major, minor)).unwrap();
    let decoy = ShieldedWallet::from_seed(&sha256(b"gem1048-b1-decoy"), pool.bind_addr.clone());
    for i in 0..3u8 {
        let (c, pk, env) =
            build_hybrid_pegin_note(&decoy.address(), 1, 1_000, &[b'd', i]).unwrap();
        pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
    }
    let bl = Scalar::from_be_bytes_exact(&[0x33; 32]).unwrap();
    let (pk, env) = encrypt_subaddress_note_envelope(&alice_sub, 1, 1_000, bl, b"pay").unwrap();
    let c = pedersen_commit_asset(1_000, bl, 1).to_bytes();
    pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
    assert_eq!(alice.sync_from_pool().unwrap(), 1);
    assert_eq!(
        alice.subaddress_balances_by_account()[&major][&1],
        1_000,
        "fixture explicit subaddress note not visible"
    );
    (pool, alice, admin_hex, path)
}

#[test]
fn b1_cover_to_account_zero_index_survives_save_restore() {
    let (mut pool, mut alice, admin_hex, path) =
        explicit_subnote_fixture("cover42", b"gem1048-b1-cover", 4, 2);
    alice.send_cover_traffic(1).unwrap();
    assert!(
        alice.subaddress_persistence_state().issued.contains(&(4, 0)),
        "cover target (4,0) not in persisted issued state"
    );
    http_request(&pool.bind_addr, "POST", "/v2/epoch/flush", Some(&admin_hex), Some("{}"))
        .expect("flush cover epoch");
    alice.save_to_wallet_file(&path, "correct-horse-1").unwrap();
    drop(alice);
    let stored = load_encrypted_wallet(&path, "correct-horse-1").unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(stored.subaddress_state.issued.contains(&(4, 0)));
    let mut restored =
        ShieldedWallet::from_stored_wallet(&stored, stored.pool_addr.clone()).unwrap();
    restored.sync_from_pool().unwrap();
    assert_eq!(restored.balances().get(&1), Some(&1_000), "covered balance invisible after restore");
    assert_eq!(restored.subaddress_balances_by_account()[&4][&1], 1_000);
    pool.stop();
}

#[test]
fn b1_refund_to_account_zero_index_survives_save_restore() {
    let (mut pool, mut alice, _admin_hex, path) =
        explicit_subnote_fixture("refund53", b"gem1048-b1-refund", 5, 3);
    // New mainnet swaps are refused until external audit.
    alice = alice.with_network(mastercoin_shielded::subaddress::ShieldedNetwork::Regtest);
    let bob = ShieldedWallet::from_seed(&sha256(b"gem1048-b1-bob"), pool.bind_addr.clone())
        .with_network(mastercoin_shielded::subaddress::ShieldedNetwork::Regtest);
    let t_secp = mul_g_ct(Scalar::from_u64(0xFEED)).to_bytes();
    let lock = alice
        .lock_adaptor_swap(&ShieldedRecipient::Primary(bob.address()), 1, 400, &t_secp, 5, b"swap-memo")
        .unwrap();
    assert!(
        alice.subaddress_persistence_state().issued.contains(&(5, 0)),
        "refund target (5,0) not in persisted issued state"
    );
    let refund_records: Vec<PoolNoteRecord> = lock
        .refund_tx
        .outputs
        .iter()
        .map(|o| PoolNoteRecord {
            commitment: o.commitment,
            note_pk: o.note_pk,
            envelope_bytes: o.envelope_bytes.clone(),
        })
        .collect();
    alice.save_to_wallet_file(&path, "correct-horse-1").unwrap();
    drop(alice);
    let stored = load_encrypted_wallet(&path, "correct-horse-1").unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(stored.subaddress_state.issued.contains(&(5, 0)));
    let mut restored =
        ShieldedWallet::from_stored_wallet(&stored, stored.pool_addr.clone()).unwrap();
    assert_eq!(restored.scan_notes(&refund_records, &BTreeSet::new()), 1);
    assert_eq!(restored.balances().get(&1), Some(&1_000), "refunded balance invisible after restore");
    assert_eq!(restored.subaddress_balances_by_account()[&5][&1], 1_000);
    pool.stop();
}

#[test]
fn b1_cover_and_refund_fail_closed_near_persisted_capacity() {
    // Fill every persisted range slot (4095 isolated odd minors on
    // account 0 plus the explicit (4,2)), so issuing internal (4,0)
    // would exceed MAX_PERSISTED_ISSUED_RANGES.
    let pool_id = sha256(b"gem1048-b1-cap-pool");
    let admin_tok = sha256(b"gem1048-b1-cap-admin");
    let state = ShieldedPoolState::new(pool_id, vec![1], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_tok, None).unwrap();
    let seed = sha256(b"gem1048-b1-cap");
    let mut issued: Vec<(u32, u32)> = (0..(MAX_PERSISTED_ISSUED_RANGES as u32 - 1))
        .map(|i| (0, 2 * i + 1))
        .collect();
    issued.push((4, 2));
    let full_state = WalletSubaddressState {
        next_minor_by_account: vec![(0, 1), (4, 1)],
        issued,
    };
    let raw = encrypt_wallet_bytes_with_state(
        &seed,
        &pool.bind_addr.clone(),
        "correct-horse-1",
        100,
        &full_state,
    )
    .unwrap();
    let stored = decrypt_wallet_bytes(&raw, "correct-horse-1").unwrap();
    // New mainnet swaps are refused until external audit.
    let mut alice =
        ShieldedWallet::from_stored_wallet(&stored, stored.pool_addr.clone()).unwrap()
            .with_network(mastercoin_shielded::subaddress::ShieldedNetwork::Regtest);
    let alice_sub = alice.subaddress(SubaddressIndex::new(4, 2)).unwrap();
    let decoy = ShieldedWallet::from_seed(&sha256(b"gem1048-b1-cap-decoy"), pool.bind_addr.clone());
    for i in 0..3u8 {
        let (c, pk, env) =
            build_hybrid_pegin_note(&decoy.address(), 1, 1_000, &[b'd', i]).unwrap();
        pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
    }
    let bl = Scalar::from_be_bytes_exact(&[0x33; 32]).unwrap();
    let (pk, env) = encrypt_subaddress_note_envelope(&alice_sub, 1, 1_000, bl, b"pay").unwrap();
    let c = pedersen_commit_asset(1_000, bl, 1).to_bytes();
    pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
    assert_eq!(alice.sync_from_pool().unwrap(), 1);

    let notes_before = pool.state.lock().unwrap().notes.len();
    let err = alice
        .send_cover_traffic(1)
        .expect_err("cover past persisted capacity must fail closed");
    assert!(err.contains("capacity"), "got: {err}");
    let bob = ShieldedWallet::from_seed(&sha256(b"gem1048-b1-cap-bob"), pool.bind_addr.clone())
        .with_network(mastercoin_shielded::subaddress::ShieldedNetwork::Regtest);
    let t_secp = mul_g_ct(Scalar::from_u64(0xBEEF)).to_bytes();
    let err = alice
        .lock_adaptor_swap(&ShieldedRecipient::Primary(bob.address()), 1, 400, &t_secp, 5, b"m")
        .expect_err("refund issuance past persisted capacity must fail closed");
    assert!(err.contains("capacity"), "got: {err}");
    assert!(!alice.subaddress_persistence_state().issued.contains(&(4, 0)));
    assert_eq!(pool.state.lock().unwrap().notes.len(), notes_before, "failed ops submitted notes");
    alice
        .export_encrypted_backup_bytes("backup-pass-1")
        .expect("backup must still succeed after failed cover/refund issuance");
    pool.stop();
}

// B-2 (swarm verdict numbering): the 1,024-account persisted cap must
// be enforced at issuance (candidate state), including for ephemeral
// wallets with no bound wallet file. Mobile FFI routes through the
// same ShieldedWallet::subaddress/next_receiving_subaddress methods
// (sess.wallet.subaddress), so it inherits this check.
#[test]
fn b2_account_cap_enforced_at_issuance_ephemeral() {
    let seed = [0x7au8; 32];
    let full = WalletSubaddressState {
        next_minor_by_account: (0..MAX_PERSISTED_SUBADDRESS_ACCOUNTS as u32)
            .map(|m| (m, 1))
            .collect(),
        issued: Vec::new(),
    };
    let raw =
        encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &full)
            .unwrap();
    let stored = decrypt_wallet_bytes(&raw, "correct-horse-1").unwrap();
    let mut w = ShieldedWallet::from_stored_wallet(&stored, "127.0.0.1:18700").unwrap();
    assert!(!w.is_persistent(), "fixture must be an ephemeral wallet");
    let err = w
        .next_receiving_subaddress(5_000)
        .expect_err("issuing account 1025 must fail closed at issuance");
    assert!(err.contains("too many persisted subaddress accounts"), "got: {err}");
    let err = w
        .subaddress(SubaddressIndex::new(5_001, 1))
        .expect_err("explicit (new_major, 1) must fail closed at issuance");
    assert!(err.contains("too many persisted subaddress accounts"), "got: {err}");
    let after = w.subaddress_persistence_state();
    assert_eq!(after.next_minor_by_account.len(), MAX_PERSISTED_SUBADDRESS_ACCOUNTS);
    assert!(after.issued.is_empty(), "failed issuance leaked an issued index");
    w.export_encrypted_backup_bytes("backup-pass-1")
        .expect("state at the cap must remain backup-able");
}
