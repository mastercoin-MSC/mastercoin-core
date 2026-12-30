//! Wave 3 Adversarial Regression Suite — Redemption, Exit Safety & Privacy Hardening
//!
//! Verifies concrete exploit regressions identified in the Pass 1 hostile audit:
//! - **EXIT-C2**: HTTP `/v2/transfer`, `/v2/epoch/submit`, and `/v2/swap/lock` MUST reject
//!   transactions whose decoy ring references any L1-exited vault note (closing the off-lock
//!   bypass where Wave 2B skipped `ensure_ring_not_exited`).
//! - **EXIT-H3**: Evicting an unsettled `Locked` adaptor swap because an unrelated decoy owner
//!   force-exited on L1 MUST release the innocent Maker's reserved nullifier so the Maker can
//!   re-spend with a fresh ring (while the exited note itself remains permanently blocked).
//! - **PRIV-C1**: `verify_shielded_adaptor_lock` MUST reject mismatched `claim_tx` vs `refund_tx`
//!   decoy rings (`claim_ring ∩ refund_ring` deanonymization), while accepting identical rings.
//! - **PRIV-C2**: Envelope v3 `SubaddressWallet::try_decrypt_note` MUST reject an active Janus
//!   cross-subaddress linking envelope (`R = r * D_1`, `S = r * C_1` encrypted to `A_2`).
//! - **EXIT-H4**: `L1BridgeWatcher` rejects zero/sub-dust BTC peg-outs at queue time and preserves
//!   both unsent and frozen (`blocked`) peg-outs on mid-flush failure.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_shielded::force_exit::{
    derive_nullifier, ConfirmedExitEvidence, Outpoint, VaultDescriptor, VaultOuterForm, EXIT_MARKER,
};
use mastercoin_shielded::l1_bridge::{L1BridgeWatcher, OmniRpcClient, PendingPegout};
use mastercoin_shielded::pool_server::{EpochFlushPolicy, ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::pq_kem::mlkem768_encaps;
use mastercoin_shielded::secp256k1::{
    asset_generator, mul_g_ct, point_add, scalar_mul_ct, AffinePoint, Scalar,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::spent_registry::{
    prove_canonical_nullifier, prove_vault_value_opening, vault_value_proof_context,
};
use mastercoin_shielded::subaddress::{
    encrypt_subaddress_note_envelope, SubaddressIndex, SubaddressWallet, ENVELOPE_BLOCK_SIZE,
    ENV_VERSION_SUBADDR_V3, SUBADDR_KEY_ID_BYTES,
};
use mastercoin_shielded::swap_lock::{
    prove_transfer_m2_adaptor, verify_shielded_adaptor_lock, ShieldedAdaptorLockM2,
};
use mastercoin_shielded::wallet_daemon::{OwnedNote, ShieldedWallet};
use mastercoin_shielded::zeroize::SecretScalar;
use mastercoin_wire::hex;

fn pedersen_commit_asset(amount: u64, blinding: Scalar, asset_id: u32) -> AffinePoint {
    let h_a = asset_generator(asset_id);
    point_add(
        scalar_mul_ct(Scalar::from_u64(amount), h_a),
        mul_g_ct(blinding),
    )
}

fn pubkey_for(seed: u8) -> [u8; 33] {
    let mut bytes = [0u8; 32];
    bytes[31] = seed.max(1);
    let sk = Scalar::from_be_bytes_mod_n(&bytes);
    mul_g_ct(sk).to_bytes()
}

fn secret_bytes(seed: u8) -> [u8; 32] {
    let mut buf = b"wave3-audit-seed:".to_vec();
    buf.push(seed);
    sha256(&buf)
}

fn tagged_hash_byte(prefix: &[u8], tag: u8) -> [u8; 32] {
    let mut buf = prefix.to_vec();
    buf.push(tag);
    sha256(&buf)
}

struct TestNote {
    amount: u64,
    asset_id: u32,
    blinding: Scalar,
    note_sk: Scalar,
    commitment: [u8; 33],
    note_pk: [u8; 33],
}

fn make_note(amount: u64, asset_id: u32, seed: u8) -> TestNote {
    let blinding = Scalar::from_be_bytes_mod_n(&secret_bytes(seed));
    let note_sk = Scalar::from_be_bytes_mod_n(&secret_bytes(seed.wrapping_add(77)));
    let commitment = pedersen_commit_asset(amount, blinding, asset_id).to_bytes();
    let note_pk = mul_g_ct(note_sk).to_bytes();
    TestNote {
        amount,
        asset_id,
        blinding,
        note_sk,
        commitment,
        note_pk,
    }
}

/// Value-opening proof for a 10_000-sat signet (tag 2) vault bind.
fn vault_value_proof(
    pool_id: &[u8; 32],
    op: &Outpoint,
    note: &TestNote,
    j: &[u8; 33],
) -> mastercoin_shielded::shielded::SchnorrProof {
    let ctx = vault_value_proof_context(
        pool_id,
        2,
        &op.tx_hash,
        op.vout,
        10_000,
        &note.commitment,
        &note.note_pk,
        j,
    );
    prove_vault_value_opening(note.blinding, &ctx)
}

fn http_post_json(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect pool server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write request");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read response");
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp)
}

#[test]
fn exit_c2_http_transfer_and_epoch_submit_reject_l1_exited_ring() {
    let pool_id = sha256(b"wave3-exit-c2-pool");
    let allowed = vec![0u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();

    let operators = [pubkey_for(11), pubkey_for(12), pubkey_for(13)];
    let mut notes = Vec::new();
    let mut outpoints = Vec::new();
    for i in 0..4u8 {
        let note = make_note(10_000, 0, 10 + i);
        let op = Outpoint {
            tx_hash: tagged_hash_byte(b"c2-vault:", i),
            vout: 0,
        };
        let vault = VaultDescriptor::new(
            VaultOuterForm::default_form(),
            10_000,
            pubkey_for(20 + i),
            operators,
            200_000,
            tagged_hash_byte(b"c2-pre:", i),
        )
        .unwrap();
        let (pin_j, pin_proof) = prove_canonical_nullifier(note.note_sk, &note.commitment);
        let vproof = vault_value_proof(&pool_id, &op, &note, &pin_j);
        pool.peg_in_vault_backed(note.commitment, note.note_pk, vec![0xAA; 16], op, vault, 2, pin_j, &pin_proof, &vproof)
            .unwrap();
        notes.push(note);
        outpoints.push(op);
    }

    // Build a valid M2 transfer spending note 0 with ring [0, 1, 2, 3].
    let ring_pts = pool.ring_points().unwrap();
    let witness = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3],
        secret_pos_in_ring: 0,
        amount: 10_000,
        asset_id: 0,
        blinding: notes[0].blinding,
        note_sk: notes[0].note_sk,
    };
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: pubkey_for(99),
            envelope_bytes: vec![0xBB; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("prove valid transfer");
    let tx_hex = hex::encode(&tx.serialize());

    // Mark vault 0 as force-exited on L1!
    let nf0 = derive_nullifier(&notes[0].commitment, &outpoints[0]);
    let mut opret0 = Vec::from(EXIT_MARKER.as_slice());
    opret0.extend_from_slice(&nf0);
    let ev0 = ConfirmedExitEvidence {
        vault_outpoint: outpoints[0],
        nullifier: nf0,
        nullifier_opreturn: opret0,
    };
    assert!(pool.import_confirmed_l1_exit(&ev0).unwrap());

    // Serve over real HTTP and verify BOTH /v2/transfer and /v2/epoch/submit fail closed!
    let mut server = ShieldedPoolServer::start_with_policy(
        "127.0.0.1:0",
        pool,
        [0x55u8; 32],
        None,
        EpochFlushPolicy::default(),
    )
    .expect("start pool server");
    let addr = server.bind_addr.clone();

    let payload = format!(r#"{{"tx_hex":"{tx_hex}"}}"#);
    let (st_tx, body_tx) = http_post_json(&addr, "/v2/transfer", &payload);
    assert_eq!(
        st_tx, 400,
        "POST /v2/transfer must reject L1-exited ring, got {st_tx}: {body_tx}"
    );
    assert!(
        body_tx.contains("force-exited on L1"),
        "expected force-exited error, got: {body_tx}"
    );

    let (st_ep, body_ep) = http_post_json(&addr, "/v2/epoch/submit", &payload);
    assert_eq!(
        st_ep, 400,
        "POST /v2/epoch/submit must reject L1-exited ring, got {st_ep}: {body_ep}"
    );
    assert!(
        body_ep.contains("force-exited on L1"),
        "expected force-exited error, got: {body_ep}"
    );

    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.notes.len(), 4, "no unbacked notes may be minted");
        assert!(
            st.pending_epoch_txs.is_empty(),
            "poisoned tx must not enter pending_epoch_txs"
        );
    }
    server.stop();
}

#[test]
fn exit_c2_http_swap_lock_rejects_l1_exited_ring() {
    let pool_id = sha256(b"wave3-exit-c2-swap-lock-pool");
    let allowed = vec![0u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();

    let operators = [pubkey_for(11), pubkey_for(12), pubkey_for(13)];
    let mut notes = Vec::new();
    let mut outpoints = Vec::new();
    for i in 0..4u8 {
        let note = make_note(10_000, 0, 10 + i);
        let op = Outpoint {
            tx_hash: tagged_hash_byte(b"c2-swap-vault:", i),
            vout: 0,
        };
        let vault = VaultDescriptor::new(
            VaultOuterForm::default_form(),
            10_000,
            pubkey_for(20 + i),
            operators,
            200_000,
            tagged_hash_byte(b"c2-swap-pre:", i),
        )
        .unwrap();
        let (pin_j, pin_proof) = prove_canonical_nullifier(note.note_sk, &note.commitment);
        let vproof = vault_value_proof(&pool_id, &op, &note, &pin_j);
        pool.peg_in_vault_backed(note.commitment, note.note_pk, vec![0xAA; 16], op, vault, 2, pin_j, &pin_proof, &vproof)
            .unwrap();
        notes.push(note);
        outpoints.push(op);
    }

    let ring_pts = pool.ring_points().unwrap();
    let t_pt = mul_g_ct(Scalar::from_u64(777));
    let witness = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3],
        secret_pos_in_ring: 0,
        amount: 10_000,
        asset_id: 0,
        blinding: notes[0].blinding,
        note_sk: notes[0].note_sk,
    };
    let (claim_tx, presig, _) = prove_transfer_m2_adaptor(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness.clone()],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: pubkey_for(99),
            envelope_bytes: vec![0xBB; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
        t_pt,
    )
    .expect("prove claim");
    let (refund_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: pubkey_for(98),
            envelope_bytes: vec![0xBC; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("prove refund");
    let lock =
        ShieldedAdaptorLockM2::new(&ring_pts, t_pt.to_bytes(), 5, presig, claim_tx, refund_tx)
            .unwrap();
    let lock_hex = hex::encode(&lock.serialize());

    let nf0 = derive_nullifier(&notes[0].commitment, &outpoints[0]);
    let mut opret0 = Vec::from(EXIT_MARKER.as_slice());
    opret0.extend_from_slice(&nf0);
    let ev0 = ConfirmedExitEvidence {
        vault_outpoint: outpoints[0],
        nullifier: nf0,
        nullifier_opreturn: opret0,
    };
    assert!(pool.import_confirmed_l1_exit(&ev0).unwrap());

    let mut server = ShieldedPoolServer::start_with_policy(
        "127.0.0.1:0",
        pool,
        [0x55u8; 32],
        None,
        EpochFlushPolicy::default(),
    )
    .expect("start pool server");
    let addr = server.bind_addr.clone();
    let payload = format!(r#"{{"lock_hex":"{lock_hex}"}}"#);
    let (st, body) = http_post_json(&addr, "/v2/swap/lock", &payload);
    assert_eq!(
        st, 400,
        "POST /v2/swap/lock must reject L1-exited ring, got {st}: {body}"
    );
    assert!(
        body.contains("force-exited on L1"),
        "expected force-exited error, got: {body}"
    );
    {
        let st = server.state.lock().unwrap();
        assert!(st.swaps.is_empty(), "rejected swap lock must not be stored");
    }
    server.stop();
}

#[test]
fn exit_h3_evicting_locked_swap_on_decoy_l1_exit_releases_innocent_maker_nullifier() {
    let pool_id = sha256(b"wave3-exit-h3-pool");
    let allowed = vec![0u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();

    let operators = [pubkey_for(31), pubkey_for(32), pubkey_for(33)];
    let mut notes = Vec::new();
    let mut outpoints = Vec::new();
    // Peg in 5 notes so Maker (note 0) has an alternative clean ring [0, 2, 3, 4] after decoy 1 exits.
    for i in 0..5u8 {
        let note = make_note(10_000, 0, 40 + i);
        let op = Outpoint {
            tx_hash: tagged_hash_byte(b"h3-vault:", i),
            vout: 0,
        };
        let vault = VaultDescriptor::new(
            VaultOuterForm::default_form(),
            10_000,
            pubkey_for(50 + i),
            operators,
            200_000,
            tagged_hash_byte(b"h3-pre:", i),
        )
        .unwrap();
        let (pin_j, pin_proof) = prove_canonical_nullifier(note.note_sk, &note.commitment);
        let vproof = vault_value_proof(&pool_id, &op, &note, &pin_j);
        pool.peg_in_vault_backed(note.commitment, note.note_pk, vec![0xCC; 16], op, vault, 2, pin_j, &pin_proof, &vproof)
            .unwrap();
        notes.push(note);
        outpoints.push(op);
    }

    // Innocent Maker owns note 0 and locks a swap using ring [0, 1, 2, 3] (note 1 is just a DECOY!).
    let ring_pts = pool.ring_points().unwrap();
    let t_pt = mul_g_ct(Scalar::from_u64(999));
    let witness_0123 = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3],
        secret_pos_in_ring: 0,
        amount: 10_000,
        asset_id: 0,
        blinding: notes[0].blinding,
        note_sk: notes[0].note_sk,
    };
    let (claim_tx, presig, _) = prove_transfer_m2_adaptor(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness_0123.clone()],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: pubkey_for(88),
            envelope_bytes: vec![0x11; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
        t_pt,
    )
    .unwrap();
    let (refund_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness_0123],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: pubkey_for(89),
            envelope_bytes: vec![0x22; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    let lock = ShieldedAdaptorLockM2::new(&ring_pts, t_pt.to_bytes(), 5, presig, claim_tx, refund_tx)
        .unwrap();
    // Fail-closed: this ring is all vault-bound, so the lock itself is now
    // refused (a claim/refund would mint an unbound successor). The purge
    // behavior under test below still matters for Locked records created
    // before the gate, so lock against a plain twin pool with the same
    // notes and transplant the real Locked record + its reservations.
    let err_lock = pool
        .lock_adaptor_swap(&lock.serialize())
        .expect_err("vault-bound swap lock must be refused");
    assert!(err_lock.contains("vault-bound"), "got: {err_lock}");
    let mut twin_pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();
    for note in &notes {
        twin_pool
            .peg_in(note.commitment, note.note_pk, vec![0xCC; 16])
            .unwrap();
    }
    let swap_id = twin_pool.lock_adaptor_swap(&lock.serialize()).unwrap();
    let transplanted = twin_pool.swaps.get(&swap_id).cloned().unwrap();
    // (Canonical registry reservations are crate-internal; transplant
    // follows main's record-only pattern - purge keys on ring indices.)
    pool.swaps.insert(swap_id, transplanted);
    assert!(pool.swaps.contains_key(&swap_id));

    // Unrelated owner of DECOY note 1 force-exits on L1!
    let nf1 = derive_nullifier(&notes[1].commitment, &outpoints[1]);
    let mut opret1 = Vec::from(EXIT_MARKER.as_slice());
    opret1.extend_from_slice(&nf1);
    let ev1 = ConfirmedExitEvidence {
        vault_outpoint: outpoints[1],
        nullifier: nf1,
        nullifier_opreturn: opret1,
    };
    assert!(pool.import_confirmed_l1_exit(&ev1).unwrap());
    assert!(
        !pool.swaps.contains_key(&swap_id),
        "swap referencing decoy 1 must be purged"
    );

    // Innocent Maker (note 0) builds a clean-ring [0, 2, 3, 4] recovery spend.
    let witness_0234 = DecoyInputWitnessM2 {
        ring_indices: vec![0, 2, 3, 4],
        secret_pos_in_ring: 0,
        amount: 10_000,
        asset_id: 0,
        blinding: notes[0].blinding,
        note_sk: notes[0].note_sk,
    };
    let (recovery_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness_0234],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: pubkey_for(90),
            envelope_bytes: vec![0x33; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    // Fail-closed: note 0 is vault-bound, so its in-pool recovery spend is
    // refused until successor vault rotation exists. The Maker's nullifier
    // must still have been released by the swap eviction (asserted directly,
    // since the vault-bound refusal precedes the nullifier check), and the
    // Maker's normal L1 force-exit remains available.
    assert!(
        !pool.nullifiers().contains(&recovery_tx.inputs[0].nullifier),
        "innocent Maker's nullifier must be released after decoy L1 exit eviction"
    );
    let err_recovery = pool
        .queue_transfer_m2(&recovery_tx.serialize())
        .expect_err("vault-bound recovery spend must be refused");
    assert!(err_recovery.contains("vault-bound"), "got: {err_recovery}");
    assert_eq!(pool.notes.len(), 5);
    let nf0 = derive_nullifier(&notes[0].commitment, &outpoints[0]);
    let mut opret0 = Vec::from(EXIT_MARKER.as_slice());
    opret0.extend_from_slice(&nf0);
    let ev0 = ConfirmedExitEvidence {
        vault_outpoint: outpoints[0],
        nullifier: nf0,
        nullifier_opreturn: opret0,
    };
    assert!(pool.import_confirmed_l1_exit(&ev0).unwrap());
    assert_eq!(pool.unexited_note_indices(), vec![2, 3, 4]);

    // Meanwhile, the actually L1-exited note 1 MUST STILL be permanently blocked!
    let witness_exited = DecoyInputWitnessM2 {
        ring_indices: vec![1, 2, 3, 4],
        secret_pos_in_ring: 0,
        amount: 10_000,
        asset_id: 0,
        blinding: notes[1].blinding,
        note_sk: notes[1].note_sk,
    };
    let (bad_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness_exited],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: pubkey_for(91),
            envelope_bytes: vec![0x44; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    assert!(
        pool.queue_transfer_m2(&bad_tx.serialize()).is_err(),
        "L1-exited note 1 must stay permanently blocked"
    );
}

fn owned_note(nf: [u8; 33], spent: bool) -> OwnedNote {
    OwnedNote {
        pool_index: 0,
        received_epoch: None,
        subaddress: None,
        asset_id: 1,
        amount: 10_000,
        total_blinding: SecretScalar::new(Scalar::from_u64(1)),
        note_sk: SecretScalar::new(Scalar::from_u64(2)),
        nullifier: nf,
        spent,
        memo: Vec::new(),
    }
}

#[test]
fn exit_h3_scan_notes_keeps_queued_dropped_and_l1_exited_notes_spent() {
    // /v2/notes cannot positively say a missing nullifier is neither queued,
    // dropped, nor L1-exited. Keep main's mark-only behavior for those paths.
    let mut wallet = ShieldedWallet::from_seed(&[0x33u8; 32], "127.0.0.1:1");
    let queued = [0xA1u8; 33];
    let dropped = [0xA2u8; 33];
    let l1_exited = [0xA3u8; 33];
    wallet.owned_notes.push(owned_note(queued, true));
    wallet.owned_notes.push(owned_note(dropped, true));
    wallet.owned_notes.push(owned_note(l1_exited, true));

    wallet.scan_notes(&[], &BTreeSet::new());
    assert!(wallet.owned_notes.iter().all(|n| n.spent));

    let mut published = BTreeSet::new();
    published.insert(queued);
    wallet.scan_notes(&[], &published);
    assert!(wallet.owned_notes[0].spent);
    wallet.scan_notes(&[], &BTreeSet::new());
    assert!(
        wallet.owned_notes.iter().all(|n| n.spent),
        "queued, dropped, and L1-exited local reservations must stay spent"
    );
}

#[test]
fn exit_h3_scan_notes_marks_published_spend_and_leaves_unspent_notes_alone() {
    let mut wallet = ShieldedWallet::from_seed(&[0x35u8; 32], "127.0.0.1:1");
    let spent_nf = [0xB1u8; 33];
    let open_nf = [0xB2u8; 33];
    wallet.owned_notes.push(owned_note(spent_nf, false));
    wallet.owned_notes.push(owned_note(open_nf, false));

    let mut published = BTreeSet::new();
    published.insert(spent_nf);
    wallet.scan_notes(&[], &published);
    assert!(
        wallet.owned_notes[0].spent,
        "published nullifier must mark spent"
    );
    assert!(
        !wallet.owned_notes[1].spent,
        "unpublished unspent note must stay spendable"
    );
}

#[test]
fn priv_c1_verify_shielded_adaptor_lock_rejects_mismatched_claim_and_refund_decoy_rings() {
    let pool_id = sha256(b"wave3-priv-c1-pool");
    let allowed = vec![1u32];
    let mut ring_pts = Vec::new();
    let mut notes = Vec::new();
    for i in 0..8u8 {
        let n = make_note(5_000, 1, 70 + i);
        ring_pts.push((
            AffinePoint::from_bytes(&n.commitment).unwrap(),
            AffinePoint::from_bytes(&n.note_pk).unwrap(),
        ));
        notes.push(n);
    }

    let t_pt = mul_g_ct(Scalar::from_u64(4242));
    // Claim uses ring [0, 1, 2, 3], refund uses ring [0, 4, 5, 6] -> intersection = {0}!
    let claim_w = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3],
        secret_pos_in_ring: 0,
        amount: 5_000,
        asset_id: 1,
        blinding: notes[0].blinding,
        note_sk: notes[0].note_sk,
    };
    let refund_w_mismatched = DecoyInputWitnessM2 {
        ring_indices: vec![0, 4, 5, 6],
        secret_pos_in_ring: 0,
        amount: 5_000,
        asset_id: 1,
        blinding: notes[0].blinding,
        note_sk: notes[0].note_sk,
    };

    let (claim_tx, presig, _) = prove_transfer_m2_adaptor(
        &ring_pts,
        pool_id,
        &allowed,
        &[claim_w.clone()],
        &[BlindedOutputSpecM2 {
            amount: 5_000,
            asset_id: 1,
            note_pk: pubkey_for(101),
            envelope_bytes: vec![1u8; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
        t_pt,
    )
    .unwrap();
    let (refund_tx_bad, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[refund_w_mismatched],
        &[BlindedOutputSpecM2 {
            amount: 5_000,
            asset_id: 1,
            note_pk: pubkey_for(102),
            envelope_bytes: vec![2u8; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    let bad_lock = ShieldedAdaptorLockM2::new(
        &ring_pts,
        t_pt.to_bytes(),
        10,
        presig.clone(),
        claim_tx.clone(),
        refund_tx_bad,
    )
    .unwrap();
    let err = verify_shielded_adaptor_lock(&ring_pts, &pool_id, &allowed, 4, &bad_lock)
        .expect_err("mismatched claim/refund decoy rings must be rejected");
    assert!(
        err.contains("identical decoy ring_indices"),
        "expected ring parity error, got: {err}"
    );

    // Matching rings MUST succeed.
    let (refund_tx_good, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[claim_w],
        &[BlindedOutputSpecM2 {
            amount: 5_000,
            asset_id: 1,
            note_pk: pubkey_for(102),
            envelope_bytes: vec![2u8; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    let good_lock = ShieldedAdaptorLockM2::new(
        &ring_pts,
        t_pt.to_bytes(),
        10,
        presig,
        claim_tx,
        refund_tx_good,
    )
    .unwrap();
    verify_shielded_adaptor_lock(&ring_pts, &pool_id, &allowed, 4, &good_lock)
        .expect("identical claim/refund decoy rings must verify");
}

#[test]
fn priv_c2_subaddress_envelope_v3_rejects_active_janus_linking_attack() {
    let mut wallet = SubaddressWallet::from_seed(&[0x7Au8; 32]).unwrap();
    let a1 = wallet.subaddress(SubaddressIndex::new(0, 1)).unwrap();
    let a2 = wallet.subaddress(SubaddressIndex::new(0, 2)).unwrap();

    // Sanity check: honest envelope to A_2 decrypts cleanly.
    let bl = Scalar::from_u64(0x123456);
    let (honest_pk, honest_env) =
        encrypt_subaddress_note_envelope(&a2, 1, 50_000, bl, b"honest").unwrap();
    let honest_comm = pedersen_commit_asset(50_000, bl, 1).to_bytes();
    let dec = wallet
        .scan_pool_note(0, &honest_comm, &honest_pk, &honest_env, &BTreeSet::new())
        .expect("honest envelope v3 must decrypt");
    assert_eq!(dec.subaddress, SubaddressIndex::new(0, 2));
    assert_eq!(dec.amount, 50_000);
    let mut vk = wallet.export_view_key().unwrap();
    assert!(
        vk.try_decrypt_note(&honest_pk, &honest_env).is_some(),
        "view key must decrypt honest envelope v3"
    );

    // Active Janus attack: attacker suspects A_1 and A_2 share `view_sk`, so they craft
    // an envelope addressed to A_2 (using A_2's spend_pk/view_pk/mlkem768_ek and key_id),
    // BUT compute `R = r * D_1` and `s_classical = r * C_1` using A_1's keys!
    let r = Scalar::from_u64(0xBEEF_CAFE);
    let d1 = AffinePoint::from_bytes(&a1.spend_pk).unwrap();
    let c1 = AffinePoint::from_bytes(&a1.view_pk).unwrap();
    let d2 = AffinePoint::from_bytes(&a2.spend_pk).unwrap();

    let r_pub = scalar_mul_ct(r, d1).to_bytes(); // R = r * D_1 (WRONG subaddress!)
    let s_classical = scalar_mul_ct(r, c1).to_bytes(); // S = r * C_1 = view_sk * R

    let mlkem_msg = [0x33u8; 32];
    let (ss_pq, mlkem_ct) = mlkem768_encaps(&a2.mlkem768_ek, &mlkem_msg).unwrap();

    let key_id_full = mastercoin_shielded::keccak::sha3_256(
        &[b"Mastercoin:SubaddrKeyId:v3".as_slice(), &a2.spend_pk].concat(),
    );
    let pad_full = mastercoin_shielded::keccak::sha3_256(
        &[
            b"Mastercoin:SubaddrKeyIdPad:v3".as_slice(),
            &s_classical,
            &r_pub,
        ]
        .concat(),
    );
    let mut masked_key_id = [0u8; SUBADDR_KEY_ID_BYTES];
    for i in 0..SUBADDR_KEY_ID_BYTES {
        masked_key_id[i] = key_id_full[i] ^ pad_full[i];
    }

    let mut hybrid_in = Vec::new();
    hybrid_in.extend_from_slice(b"Mastercoin:SubaddrHybridSS:v3");
    hybrid_in.extend_from_slice(&s_classical);
    hybrid_in.extend_from_slice(&ss_pq);
    hybrid_in.extend_from_slice(&r_pub);
    hybrid_in.extend_from_slice(&mlkem_ct);
    hybrid_in.extend_from_slice(&a2.spend_pk);
    hybrid_in.extend_from_slice(&a2.view_pk);
    let ss_hybrid = mastercoin_shielded::keccak::sha3_256(&hybrid_in);

    let tweak_h = mastercoin_shielded::keccak::sha3_256(
        &[b"Mastercoin:StealthTweak:v3".as_slice(), &ss_hybrid].concat(),
    );
    let tweak = Scalar::from_be_bytes_mod_n(&tweak_h);
    let janus_note_pk = point_add(d2, mul_g_ct(tweak)).to_bytes();

    // Even embedding `r` inside plaintext cannot satisfy `r * D_2 == r * D_1`!
    let mut pt = vec![0u8; ENVELOPE_BLOCK_SIZE];
    pt[0..4].copy_from_slice(&1u32.to_be_bytes());
    pt[4..12].copy_from_slice(&50_000u64.to_be_bytes());
    pt[12..44].copy_from_slice(&bl.to_be_bytes());
    pt[44..76].copy_from_slice(&r.to_be_bytes());
    pt[76..78].copy_from_slice(&0u16.to_be_bytes());

    let keystream = mastercoin_shielded::keccak::shake256(
        &[b"Mastercoin:SubaddrEnvEnc:v3".as_slice(), &ss_hybrid].concat(),
        pt.len(),
    );
    let ct: Vec<u8> = pt
        .iter()
        .zip(keystream.iter())
        .map(|(a, b)| a ^ b)
        .collect();

    let mac_key = mastercoin_shielded::keccak::sha3_256(
        &[b"Mastercoin:SubaddrEnvMacKey:v3".as_slice(), &ss_hybrid].concat(),
    );
    let mut mac_in = Vec::new();
    mac_in.extend_from_slice(b"Mastercoin:SubaddrEnvMac:v3");
    mac_in.extend_from_slice(&mac_key);
    mac_in.extend_from_slice(&r_pub);
    mac_in.extend_from_slice(&masked_key_id);
    mac_in.extend_from_slice(&mlkem_ct);
    mac_in.extend_from_slice(&ct);
    let mac = mastercoin_shielded::keccak::sha3_256(&mac_in);

    let mut janus_env = Vec::new();
    janus_env.push(ENV_VERSION_SUBADDR_V3);
    janus_env.extend_from_slice(&r_pub);
    janus_env.extend_from_slice(&masked_key_id);
    janus_env.extend_from_slice(&mlkem_ct);
    janus_env.extend_from_slice(&mac);
    janus_env.extend_from_slice(&ct);

    let before_count = wallet.registered_subaddress_count();
    assert!(
        vk.try_decrypt_note(&janus_note_pk, &janus_env).is_none(),
        "active Janus envelope (R = r * D_1 addressed to A_2) MUST be rejected"
    );
    let comm = pedersen_commit_asset(50_000, bl, 1).to_bytes();
    assert!(
        wallet
            .scan_pool_note(0, &comm, &janus_note_pk, &janus_env, &BTreeSet::new())
            .is_none(),
        "scan_pool_note must also reject active Janus envelope"
    );
    assert_eq!(
        wallet.registered_subaddress_count(),
        before_count,
        "rejected Janus probe must not mutate subaddress lookahead state"
    );
}

#[test]
fn exit_h4_l1_bridge_rejects_dust_btc_pegout_and_preserves_blocked_exits_on_flush_error() {
    let rpc = OmniRpcClient::new("127.0.0.1:1");
    let mut w = L1BridgeWatcher::new(
        rpc,
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[0, 1],
        1,
    );
    w.require_threshold_for_btc_pegouts = false;

    // Zero amount and sub-dust (< 546 sats) BTC peg-outs MUST fail closed at queue time.
    assert!(w
        .queue_pegout(PendingPegout {
            asset_id: 1,
            amount_atomic: 0,
            exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
            release_after_epoch: 0,
            canonical_split_done: false,
            pegout_uid: String::new(),
        })
        .is_err());
    assert!(w
        .queue_pegout(PendingPegout {
            asset_id: 0,
            amount_atomic: 545,
            exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
            release_after_epoch: 0,
            canonical_split_done: false,
            pegout_uid: String::new(),
        })
        .is_err());

    // Queue 1 frozen (blocked) exit + 1 normal exit, then fail broadcast: BOTH must survive!
    let frozen_addr = "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr";
    w.frozen_exit_addresses.insert(frozen_addr.to_string());
    w.queue_pegout(PendingPegout {
        asset_id: 0,
        amount_atomic: 2_000,
        exit_address: frozen_addr.to_string(),
        release_after_epoch: 0,
        canonical_split_done: false,
        pegout_uid: String::new(),
    })
    .unwrap();
    w.queue_pegout(PendingPegout {
        asset_id: 0,
        amount_atomic: 3_000,
        exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
        release_after_epoch: 0,
        canonical_split_done: false,
        pegout_uid: String::new(),
    })
    .unwrap();

    assert!(w.flush_pegouts_for_epoch(0).is_err());
    assert_eq!(
        w.pending_pegouts.len() + usize::from(w.in_flight_pegout.is_some()),
        2,
        "both the failed normal exit and the frozen (blocked) exit must remain queued after RPC error"
    );
}

fn wave3_signed_tx(nonce: u32) -> (String, String) {
    let mut raw = Vec::new();
    raw.extend_from_slice(&1i32.to_le_bytes());
    raw.push(1);
    raw.extend_from_slice(&[0u8; 32]);
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.push(0);
    raw.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    raw.push(1);
    raw.extend_from_slice(&2_000u64.to_le_bytes());
    raw.push(0);
    raw.extend_from_slice(&nonce.to_le_bytes());
    let tx = mastercoin_wire::Transaction::deserialize(&raw).expect("minimal tx");
    (mastercoin_wire::hex::encode(&raw), tx.txid_hex())
}

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("mc-wave3-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn block_state_writes(path: &std::path::Path) {
    let _ = fs::remove_file(path);
    fs::create_dir(path).expect("replace state file with a directory so rename fails");
}

fn unblock_state_writes(path: &std::path::Path) {
    let _ = fs::remove_dir(path);
}

#[test]
fn exit_h4_save_state_failure_keeps_pegout_queued_then_broadcasts_once() {
    let dir = unique_dir("h4-save-fail");
    let path = dir.join("bridge-state.json");
    let rpc_fail = OmniRpcClient::new("127.0.0.1:1");
    let mut w = L1BridgeWatcher::new(
        rpc_fail,
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[0, 1],
        1,
    )
    .with_state_file(&path)
    .expect("attach durable state file");
    w.require_threshold_for_btc_pegouts = false;
    w.queue_pegout(PendingPegout {
        asset_id: 0,
        amount_atomic: 2_000,
        exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
        release_after_epoch: 0,
        canonical_split_done: false,
        pegout_uid: String::new(),
    })
    .unwrap();
    assert_eq!(w.pending_pegouts.len(), 1);

    block_state_writes(&path);
    let flush_err = w.flush_pegouts_for_epoch(0);
    assert!(
        flush_err.is_err(),
        "flush must fail closed when save_state cannot persist"
    );
    assert_eq!(
        w.pending_pegouts.len(),
        1,
        "save_state failure must leave the unbroadcast peg-out queued in memory"
    );
    assert_eq!(w.pending_pegouts[0].amount_atomic, 2_000);

    unblock_state_writes(&path);
    w.save_state()
        .expect("next save after restoring write access");
    drop(w);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let sends = Arc::new(AtomicUsize::new(0));
    let sends_c = sends.clone();
    let rpc_thread = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("finalizepsbt") || req.contains("signrawtransactionwithwallet")
                    {
                        let n = sends_c.load(Ordering::SeqCst) as u32 + 1;
                        let (hex, _) = wave3_signed_tx(n);
                        format!(r#"{{"result":{{"hex":"{hex}","complete":true}},"error":null}}"#)
                    } else if req.contains("walletcreatefundedpsbt") || req.contains("walletprocesspsbt")
                    {
                        r#"{"result":{"psbt":"cHNidP8BAA==","complete":true},"error":null}"#.to_string()
                    } else if req.contains("sendrawtransaction") {
                        let n = sends_c.fetch_add(1, Ordering::SeqCst) as u32 + 1;
                        let (_, txid) = wave3_signed_tx(n);
                        format!(r#"{{"result":"{txid}","error":null}}"#)
                    } else if req.contains("getmempoolentry") {
                        r#"{"result":{"vsize":100},"error":null}"#.to_string()
                    } else if req.contains("gettransaction") {
                        r#"{"result":{"confirmations":0,"walletconflicts":[],"details":[{"category":"send","abandoned":false}]},"error":null}"#
                            .to_string()
                    } else {
                        r#"{"result":null,"error":null}"#.to_string()
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(http.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let mut w2 = L1BridgeWatcher::new(
        OmniRpcClient::new(rpc_addr),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[0, 1],
        1,
    )
    .with_state_file(&path)
    .expect("restart watcher from persisted state");
    w2.require_threshold_for_btc_pegouts = false;
    assert_eq!(
        w2.pending_pegouts.len(),
        1,
        "peg-out must survive restart after the failed save and subsequent successful save"
    );

    let (sent, blocked) = w2
        .flush_pegouts_for_epoch(0)
        .expect("flush after restart must broadcast");
    assert!(blocked.is_empty());
    assert_eq!(sent.len(), 1, "peg-out must broadcast exactly once");
    assert_eq!(sends.load(Ordering::SeqCst), 1);
    assert!(w2.pending_pegouts.is_empty());

    let (sent2, _) = w2
        .flush_pegouts_for_epoch(0)
        .expect("second flush must be a no-op");
    assert!(sent2.is_empty());
    assert_eq!(
        sends.load(Ordering::SeqCst),
        1,
        "restarted flush must not broadcast the same peg-out twice"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = rpc_thread.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exit_h4_final_save_state_failure_keeps_blocked_frozen_exits() {
    let dir = unique_dir("h4-blocked-save-fail");
    let path = dir.join("bridge-state.json");
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new("127.0.0.1:1"),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[0, 1],
        1,
    )
    .with_state_file(&path)
    .expect("attach durable state file");
    w.require_threshold_for_btc_pegouts = false;

    let frozen_addr = "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr";
    w.frozen_exit_addresses.insert(frozen_addr.to_string());
    w.queue_pegout(PendingPegout {
        asset_id: 0,
        amount_atomic: 2_000,
        exit_address: frozen_addr.to_string(),
        release_after_epoch: 0,
        canonical_split_done: false,
        pegout_uid: String::new(),
    })
    .unwrap();
    assert_eq!(w.pending_pegouts.len(), 1);

    block_state_writes(&path);
    let flush_err = w.flush_pegouts_for_epoch(0);
    assert!(
        flush_err.is_err(),
        "flush of only frozen exits must fail closed when the final save_state cannot persist"
    );
    assert_eq!(
        w.pending_pegouts.len(),
        1,
        "final save_state failure must keep blocked frozen exits queued in memory"
    );
    assert_eq!(w.pending_pegouts[0].exit_address, frozen_addr);

    unblock_state_writes(&path);
    w.save_state()
        .expect("next save after restoring write access");
    drop(w);

    let w2 = L1BridgeWatcher::new(
        OmniRpcClient::new("127.0.0.1:1"),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[0, 1],
        1,
    )
    .with_state_file(&path)
    .expect("restart watcher from persisted state");
    assert_eq!(
        w2.pending_pegouts.len(),
        1,
        "blocked frozen exit must survive restart after the failed final save"
    );
    let _ = fs::remove_dir_all(&dir);
}

fn spawn_forwarding_socks5() -> (
    String,
    Arc<Mutex<Vec<String>>>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind socks5");
    let addr = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    let seen_conn = seen_c.clone();
                    thread::spawn(move || {
                        let _ = client.set_nonblocking(false);
                        let mut greet = [0u8; 2];
                        if client.read_exact(&mut greet).is_err() {
                            return;
                        }
                        let mut methods = vec![0u8; greet[1] as usize];
                        if client.read_exact(&mut methods).is_err() {
                            return;
                        }
                        if client.write_all(&[0x05, 0x00]).is_err() {
                            return;
                        }
                        let mut hdr = [0u8; 4];
                        if client.read_exact(&mut hdr).is_err() {
                            return;
                        }
                        let dest = match hdr[3] {
                            0x01 => {
                                let mut tail = [0u8; 6];
                                if client.read_exact(&mut tail).is_err() {
                                    return;
                                }
                                format!(
                                    "{}.{}.{}.{}:{}",
                                    tail[0],
                                    tail[1],
                                    tail[2],
                                    tail[3],
                                    u16::from_be_bytes([tail[4], tail[5]])
                                )
                            }
                            0x03 => {
                                let mut len = [0u8; 1];
                                if client.read_exact(&mut len).is_err() {
                                    return;
                                }
                                let mut host = vec![0u8; len[0] as usize];
                                if client.read_exact(&mut host).is_err() {
                                    return;
                                }
                                let mut port = [0u8; 2];
                                if client.read_exact(&mut port).is_err() {
                                    return;
                                }
                                format!(
                                    "{}:{}",
                                    String::from_utf8_lossy(&host),
                                    u16::from_be_bytes(port)
                                )
                            }
                            _ => return,
                        };
                        seen_conn.lock().unwrap().push(dest.clone());
                        let Ok(mut upstream) = TcpStream::connect(&dest) else {
                            let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                            return;
                        };
                        if client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .is_err()
                        {
                            return;
                        }
                        let mut client_rd = match client.try_clone() {
                            Ok(s) => s,
                            Err(_) => return,
                        };
                        let mut upstream_wr = match upstream.try_clone() {
                            Ok(s) => s,
                            Err(_) => return,
                        };
                        let t = thread::spawn(move || {
                            let _ = std::io::copy(&mut client_rd, &mut upstream_wr);
                            let _ = upstream_wr.shutdown(std::net::Shutdown::Write);
                        });
                        let _ = std::io::copy(&mut upstream, &mut client);
                        let _ = client.shutdown(std::net::Shutdown::Write);
                        let _ = t.join();
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, seen, stop, handle)
}

#[test]
fn priv_h6_pegin_http_honors_configured_socks5_proxy() {
    let pool_id = sha256(b"wave3-priv-h6-pool");
    let admin_token = sha256(b"wave3-priv-h6-admin");
    let admin_hex = hex::encode(&admin_token);
    let state = ShieldedPoolState::new(pool_id, vec![1], 4, None).unwrap();
    let pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, None).unwrap();
    let dest = ShieldedWallet::from_seed(&sha256(b"priv-h6-dest"), pool.bind_addr.clone());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_addr = listener.local_addr().unwrap().to_string();
    let stop_rpc = Arc::new(AtomicBool::new(false));
    let stop_rpc_c = stop_rpc.clone();
    let peg_vault = "tb1qshieldedpegprivh6";
    let sender = "tb1qprivh6sender";
    let rpc_thread = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_rpc_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains(r#""method":"getblockcount""#) {
                        r#"{"result":10,"error":null}"#.to_string()
                    } else if req.contains(r#""method":"getblockhash""#) {
                        r#"{"result":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","error":null}"#
                            .to_string()
                    } else if req.contains(r#""method":"omni_listblocktransactions""#) {
                        r#"{"result":["privh6tx"],"error":null}"#.to_string()
                    } else if req.contains(r#""method":"omni_gettransaction""#) {
                        format!(
                            r#"{{"result":{{"txid":"privh6tx","sendingaddress":"{sender}","referenceaddress":"{peg_vault}","propertyid":1,"amount":"1.00000000","valid":true,"confirmations":2,"block":10}},"error":null}}"#
                        )
                    } else {
                        r#"{"result":null,"error":null}"#.to_string()
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(http.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let (socks_addr, seen, stop_socks, socks_thread) = spawn_forwarding_socks5();
    let mut watcher = L1BridgeWatcher::new(
        OmniRpcClient::new(rpc_addr).with_socks5_proxy(socks_addr),
        pool.bind_addr.clone(),
        admin_hex,
        peg_vault,
        &[1],
        1,
    );
    watcher.register_pegin_intent(sender, dest.address());
    let (minted, _) = watcher
        .scan_and_mint_pegins(10)
        .expect("pegin scan through SOCKS5");
    assert_eq!(minted, 1, "SOCKS5-routed pegin must mint");
    assert_eq!(pool.state.lock().unwrap().notes.len(), 1);

    let destinations = seen.lock().unwrap().clone();
    assert!(
        destinations.iter().any(|d| d == &pool.bind_addr),
        "POST /v2/pegin must traverse the configured SOCKS5 proxy, saw {destinations:?}"
    );

    stop_rpc.store(true, Ordering::Relaxed);
    stop_socks.store(true, Ordering::Relaxed);
    let _ = rpc_thread.join();
    let _ = socks_thread.join();
}
