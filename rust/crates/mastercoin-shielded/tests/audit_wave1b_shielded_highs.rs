//! Regression test for MSC-HIGH-03 (audit wave 1B): the immediate-transfer HTTP
//! handler (`POST /v2/transfer`) must honour the pending-nullifier set populated
//! by `POST /v2/epoch/submit`. Before the fix, `process_transfer` checked only
//! the spent-nullifier set at both lock acquisitions, so a transfer conflicting
//! with a queued epoch transaction was accepted immediately — and the queued
//! transaction then bricked `flush_epoch` when its nullifier turned up spent.

use mastercoin_shielded::pool_server::{EpochFlushPolicy, ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::secp256k1::{mul_g_ct, pedersen_commit_asset, Scalar};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2};
use mastercoin_shielded::wallet_daemon::http_request;
use mastercoin_wire::hex;

fn make_pegin_note(
    asset_id: u32,
    amount: u64,
    seed: u64,
) -> (Scalar, Scalar, [u8; 33], [u8; 33]) {
    let blind = Scalar::from_u64(seed * 97 + 13);
    let note_sk = Scalar::from_u64(seed * 131 + 29);
    let commitment = pedersen_commit_asset(amount, blind, asset_id).to_bytes();
    let note_pk = mul_g_ct(note_sk).to_bytes();
    (blind, note_sk, commitment, note_pk)
}

#[test]
fn transfer_conflicting_with_queued_epoch_tx_is_refused_and_flush_succeeds() {
    let pool_id = sha256(b"audit-wave1b-high03-pool");
    let asset_id = 3u32;
    let admin_tok = sha256(b"audit-wave1b-high03-admin");
    let admin_hex = hex::encode(&admin_tok);

    // Seed 4 notes (decoy ring size 4) directly into the pool state.
    let mut state = ShieldedPoolState::new(pool_id, vec![1, asset_id], 4, None).expect("pool init");
    let mut notes_meta = Vec::new();
    for i in 0..4u64 {
        let (blind, sk, c, p) = make_pegin_note(asset_id, 100, i + 1);
        state.peg_in(c, p, vec![0xAA; 16]).expect("peg_in");
        notes_meta.push((blind, sk));
    }
    let ring_pts = state.ring_points().expect("ring points");

    // tx_A spends note 0; it will be queued via /v2/epoch/submit.
    let (tx_a, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &[1, asset_id],
        &[DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3],
            secret_pos_in_ring: 0,
            amount: 100,
            asset_id,
            blinding: notes_meta[0].0,
            note_sk: notes_meta[0].1,
        }],
        &[BlindedOutputSpecM2 {
            amount: 100,
            asset_id,
            note_pk: mul_g_ct(Scalar::from_u64(9001)).to_bytes(),
            envelope_bytes: vec![0xBB; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("build tx_A");
    let tx_a_hex = hex::encode(&tx_a.serialize());

    // tx_B spends the SAME note 0 (same nullifier) to a different output.
    let (tx_b, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &[1, asset_id],
        &[DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3],
            secret_pos_in_ring: 0,
            amount: 100,
            asset_id,
            blinding: notes_meta[0].0,
            note_sk: notes_meta[0].1,
        }],
        &[BlindedOutputSpecM2 {
            amount: 100,
            asset_id,
            note_pk: mul_g_ct(Scalar::from_u64(9002)).to_bytes(),
            envelope_bytes: vec![0xCC; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("build tx_B");
    let tx_b_hex = hex::encode(&tx_b.serialize());
    assert_ne!(tx_a_hex, tx_b_hex, "conflicting txs must differ as transactions");

    let policy = EpochFlushPolicy {
        min_batch_size: 1,
        flush_interval_secs: 0,
        batch_only: false,
    };
    let mut pool =
        ShieldedPoolServer::start_with_policy("127.0.0.1:0", state, admin_tok, None, policy)
            .expect("start pool server");

    // 1. Queue tx_A into the epoch batch: its nullifier enters pending_nullifiers.
    let submit_body = format!(r#"{{"tx_hex":"{tx_a_hex}"}}"#);
    let submit = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/epoch/submit",
        None,
        Some(&submit_body),
    )
    .expect("epoch submit tx_A");
    assert!(submit.contains(r#""queued":true"#), "got: {submit}");

    // 2. Conflicting tx_B on the immediate path MUST be refused (400) because
    //    its nullifier is already pending in the epoch queue.
    let transfer_body = format!(r#"{{"tx_hex":"{tx_b_hex}"}}"#);
    let conflict = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/transfer",
        None,
        Some(&transfer_body),
    )
    .expect_err("conflicting /v2/transfer must be refused while tx_A is queued");
    assert!(
        conflict.contains("400") && conflict.contains("already spent or queued"),
        "expected pending-nullifier refusal, got: {conflict}"
    );

    // 3. The epoch flush must still succeed (previously bricked by the bypass):
    //    tx_A commits, epoch advances to 1, one new note is appended.
    let flush = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_hex),
        Some("{}"),
    )
    .expect("flush epoch after refused conflict");
    assert!(flush.contains(r#""epoch":1"#), "got: {flush}");

    let status = http_request(&pool.bind_addr, "GET", "/v2/status", None, None).expect("status");
    assert!(
        status.contains(r#""note_count":5"#),
        "tx_A output must land exactly once, got: {status}"
    );

    pool.stop();
}
