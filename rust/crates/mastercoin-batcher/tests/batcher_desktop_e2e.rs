//! Live E2E test wiring `mastercoin-batcher` (zero-fee send + auto micro-PoW +
//! "Settle to Bitcoin Now" + `MCPM2` view-tag/Janus/TxViewKey envelope) through
//! `mastercoin-desktop`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};

use mastercoin_batcher::{spawn_batcher_server, BatcherConfig, ZeroFeeSequencer};
use mastercoin_consensus_ffi::wire;
use mastercoin_desktop::{spawn_desktop_server, DesktopConfig};
use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_private_sender::{Wallet, ASSET_MSC};
use mastercoin_shielded::pq_kem::x25519_base;
use mastercoin_shielded::secp256k1::fill_os_random;
use mastercoin_stark::StarkDigest;
use mastercoin_wire::hex;

fn http_req(
    addr: SocketAddr,
    session_token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect desktop HTTP");
    let payload = body.unwrap_or("");
    let auth_hdr = match session_token {
        Some(tok) => format!("X-Mastercoin-Session: {tok}\r\n"),
        None => String::new(),
    };
    let req = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Connection: close\r\n\r\n")
    };
    stream.write_all(req.as_bytes()).expect("write request");
    stream.flush().expect("flush");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read response");
    let (head, resp_body) = resp.split_once("\r\n\r\n").expect("valid HTTP response");
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, resp_body.to_string())
}

fn json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

#[test]
fn desktop_zero_fee_batcher_settle_now_and_mcpm2_e2e() {
    // Adversarial config check: non-loopback batcher_addr must be rejected
    let mut bad_cfg = DesktopConfig::default();
    bad_cfg.batcher_addr = "8.8.8.8:18900".parse().unwrap();
    assert!(bad_cfg.validate().is_err());

    // 1. Spawn live zero-fee batcher daemon with admin token
    let net = LedgerNetwork::Regtest;
    let b_cfg = BatcherConfig {
        network: net,
        pow_difficulty_bits: 6,
        target_batch_size: 1,
        ..BatcherConfig::default()
    };
    let seq = Arc::new(Mutex::new(ZeroFeeSequencer::new(b_cfg).unwrap()));
    let mut batcher_srv =
        spawn_batcher_server("127.0.0.1:0", seq, Some("desktop-admin-secret".to_string()))
            .expect("spawn batcher");

    // 2. Spawn live Desktop shell pointing at the batcher daemon
    let d_cfg = DesktopConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        network: "regtest".to_string(),
        batcher_addr: batcher_srv.addr,
        batcher_admin_token: Some("desktop-admin-secret".to_string()),
        ..DesktopConfig::default()
    };
    let desktop_srv = spawn_desktop_server(d_cfg).expect("spawn desktop");

    // 3. Health reports batcher reachable + admin_configured
    let (code, health) = http_req(desktop_srv.listen_addr, Some(desktop_srv.session_token()), "GET", "/api/v1/health", None);
    assert_eq!(code, 200, "health: {health}");
    assert!(health.contains("\"batcher\":"), "health: {health}");
    assert!(health.contains("\"admin_configured\":true"), "health: {health}");

    // 3b. Unauthenticated /api/v1/batcher/status MUST fail closed (401) under PR #814 session auth
    let (unauth_code, _) = http_req(desktop_srv.listen_addr, None, "GET", "/api/v1/batcher/status", None);
    assert_eq!(unauth_code, 401, "unauthenticated batcher status must return 401");

    // 4. GET /api/v1/batcher/status -> 0 satoshi user fee
    let (code, st) = http_req(desktop_srv.listen_addr, Some(desktop_srv.session_token()), "GET", "/api/v1/batcher/status", None);
    assert_eq!(code, 200, "status: {st}");
    assert!(st.contains("\"user_fee_sats\":0"), "status: {st}");

    // 5. Fund sponsor pot through Desktop proxy
    let (code, fund) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "POST",
        "/api/v1/batcher/sponsor/fund",
        Some(r#"{"sats":5000}"#),
    );
    assert_eq!(code, 200, "fund: {fund}");
    assert!(fund.contains("\"sponsor_pot_sats\":5000"), "fund: {fund}");

    // 6. Approve confirmed L1 Shield deposit bound to exact (account, asset, amount) via server-side
    //    Desktop admin proxy, then submit real Plonky3 PrivateTransfer at 0 satoshis WITHOUT pow_nonce!
    let alice = Wallet::generate(net);
    let shield = alice
        .prepare_shield(ASSET_MSC, 50_000_000, None)
        .expect("prepare shield");
    let dep_hex = "33".repeat(36);
    let acct_hex = hex::encode(&shield.pt.statement.bound_account.unwrap());
    let (code, approved) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "POST",
        "/api/v1/batcher/l1-deposit/approve",
        Some(&format!(
            r#"{{"funding_deposit_id_hex":"{dep_hex}","account_pubkey_hex":"{acct_hex}","asset":{ASSET_MSC},"amount":50000000}}"#
        )),
    );
    assert_eq!(code, 200, "approve: {approved}");

    let wire_hex = hex::encode(&wire::encode(net, &shield.pt));
    let submit_body = format!(
        r#"{{"wire_hex":"{wire_hex}","sender_tag":"alice-desktop","funding_deposit_id_hex":"{dep_hex}"}}"#,
    );
    let (code, submitted) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "POST",
        "/api/v1/batcher/submit-zero-fee",
        Some(&submit_body),
    );
    assert_eq!(code, 200, "submit: {submitted}");
    assert!(submitted.contains("\"user_fee_sats\":0"), "submit: {submitted}");
    assert!(
        submitted.contains("\"solved_pow_nonce\":"),
        "submit: {submitted}"
    );
    let digest = json_str(&submitted, "transfer_digest").expect("transfer_digest");

    // 7. Unilateral escape hatch returns exact wire_hex
    let (code, esc) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "GET",
        &format!("/api/v1/batcher/escape/{digest}"),
        None,
    );
    assert_eq!(code, 200, "escape: {esc}");
    assert!(esc.contains(&wire_hex), "escape: {esc}");

    // Invalid digest fails closed with 400
    let (bad_code, _) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "GET",
        "/api/v1/batcher/receipt/not-hex",
        None,
    );
    assert_eq!(bad_code, 400);

    // 8. "Settle to Bitcoin Now" injects server-side admin token and anchors batch on Bitcoin L1
    let settle_body = format!(
        r#"{{"sponsor_txid":"{}","sponsor_vout":0,"sponsor_value_sats":25000,"sponsor_change_spk_hex":"5120010203","fee_sats":500}}"#,
        "cc".repeat(32)
    );
    let (code, settled) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "POST",
        "/api/v1/batcher/settle-now",
        Some(&settle_body),
    );
    assert_eq!(code, 200, "settle: {settled}");
    assert!(settled.contains("\"batch_id\":1"), "settle: {settled}");
    assert!(settled.contains("\"user_fee_sats\":0"), "settle: {settled}");

    // 9. Receipt is upgraded to settled_on_bitcoin with Merkle inclusion proof
    let (code, rcpt) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "GET",
        &format!("/api/v1/batcher/receipt/{digest}"),
        None,
    );
    assert_eq!(code, 200, "receipt: {rcpt}");
    assert!(
        rcpt.contains("\"status\":\"settled_on_bitcoin\""),
        "receipt: {rcpt}"
    );
    assert!(
        rcpt.contains("\"has_inclusion_proof\":true"),
        "receipt: {rcpt}"
    );

    // 10. MCPM2 121-byte envelope seal -> 2-byte view-tag fast scan -> Janus defense -> TxViewKey verify
    let mut bob_vsk = [0u8; 32];
    fill_os_random(&mut bob_vsk);
    let bob_vpk = x25519_base(&bob_vsk);
    let mut carol_vsk = [0u8; 32];
    fill_os_random(&mut carol_vsk);
    let carol_vpk = x25519_base(&carol_vsk);

    let bob_pk_hash = StarkDigest([11, 22, 33, 44, 55, 66, 77, 88]);
    let salt = StarkDigest([1, 2, 3, 4, 5, 6, 7, 8]);
    let seal_body = format!(
        r#"{{"network":"signet","recipient_vpk_hex":"{}","recipient_pk_hash_hex":"{}","asset":1,"amount":42000000,"salt_hex":"{}"}}"#,
        hex::encode(&bob_vpk),
        hex::encode(&bob_pk_hash.to_bytes()),
        hex::encode(&salt.to_bytes())
    );
    let (code, sealed) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "POST",
        "/api/v1/batcher/envelope/seal",
        Some(&seal_body),
    );
    assert_eq!(code, 200, "seal: {sealed}");
    assert!(sealed.contains("\"envelope_bytes\":121"), "seal: {sealed}");
    let env_hex = json_str(&sealed, "envelope_hex").unwrap();
    let cm_hex = json_str(&sealed, "commitment_hex").unwrap();
    let tvk_hex = json_str(&sealed, "tvk_hex").unwrap();

    // Bob scans with verified Poseidon2 commitment opening -> matched
    let bob_scan = format!(
        r#"{{"view_sk_hex":"{}","recipient_vpk_hex":"{}","recipient_pk_hash_hex":"{}","commitment_hex":"{}","envelope_hex":"{}"}}"#,
        hex::encode(&bob_vsk),
        hex::encode(&bob_vpk),
        hex::encode(&bob_pk_hash.to_bytes()),
        cm_hex,
        env_hex
    );
    let (code, scan_ok) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "POST",
        "/api/v1/batcher/envelope/scan",
        Some(&bob_scan),
    );
    assert_eq!(code, 200, "scan_ok: {scan_ok}");
    assert!(scan_ok.contains("\"matched\":true"), "scan_ok: {scan_ok}");
    assert!(scan_ok.contains("\"amount\":42000000"), "scan_ok: {scan_ok}");

    // Verified scan rejects wrong recipient_pk_hash even when view_sk + MAC match!
    let wrong_pk_scan = format!(
        r#"{{"view_sk_hex":"{}","recipient_vpk_hex":"{}","recipient_pk_hash_hex":"{}","commitment_hex":"{}","envelope_hex":"{}"}}"#,
        hex::encode(&bob_vsk),
        hex::encode(&bob_vpk),
        hex::encode(&StarkDigest([9, 9, 9, 9, 9, 9, 9, 9]).to_bytes()),
        cm_hex,
        env_hex
    );
    let (code, scan_spoof) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "POST",
        "/api/v1/batcher/envelope/scan",
        Some(&wrong_pk_scan),
    );
    assert_eq!(code, 200, "scan_spoof: {scan_spoof}");
    assert!(
        scan_spoof.contains("\"matched\":false"),
        "verified scan must reject mismatched commitment opening: {scan_spoof}"
    );

    // Carol scans -> rejected at view tag
    let carol_scan = format!(
        r#"{{"view_sk_hex":"{}","recipient_vpk_hex":"{}","recipient_pk_hash_hex":"{}","commitment_hex":"{}","envelope_hex":"{}"}}"#,
        hex::encode(&carol_vsk),
        hex::encode(&carol_vpk),
        hex::encode(&bob_pk_hash.to_bytes()),
        cm_hex,
        env_hex
    );
    let (code, scan_miss) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "POST",
        "/api/v1/batcher/envelope/scan",
        Some(&carol_scan),
    );
    assert_eq!(code, 200, "scan_miss: {scan_miss}");
    assert!(
        scan_miss.contains("\"matched\":false"),
        "scan_miss: {scan_miss}"
    );

    // Per-tx TxViewKey selective disclosure verifies for Bob's pk_hash and rejects wrong pk_hash
    let tvk_body = format!(
        r#"{{"envelope_hex":"{env_hex}","tvk_hex":"{tvk_hex}","commitment_hex":"{cm_hex}","recipient_pk_hash_hex":"{}"}}"#,
        hex::encode(&bob_pk_hash.to_bytes())
    );
    let (code, tvk_ok) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "POST",
        "/api/v1/batcher/envelope/verify-tvk",
        Some(&tvk_body),
    );
    assert_eq!(code, 200, "tvk_ok: {tvk_ok}");
    assert!(tvk_ok.contains("\"verified\":true"), "tvk_ok: {tvk_ok}");

    let wrong_pk = StarkDigest([9, 9, 9, 9, 9, 9, 9, 9]);
    let tvk_bad_body = format!(
        r#"{{"envelope_hex":"{env_hex}","tvk_hex":"{tvk_hex}","commitment_hex":"{cm_hex}","recipient_pk_hash_hex":"{}"}}"#,
        hex::encode(&wrong_pk.to_bytes())
    );
    let (bad_tvk_code, _) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "POST",
        "/api/v1/batcher/envelope/verify-tvk",
        Some(&tvk_bad_body),
    );
    assert_eq!(bad_tvk_code, 400);

    // 11. Zero-fee auto-split planner
    let (code, split) = http_req(
        desktop_srv.listen_addr,
        Some(desktop_srv.session_token()),
        "POST",
        "/api/v1/batcher/auto-split/plan",
        Some(r#"{"note_amounts_csv":"100000000","target_ready_notes":3,"min_note_amount":1000000}"#),
    );
    assert_eq!(code, 200, "split: {split}");
    assert!(split.contains("\"should_split\":true"), "split: {split}");
    assert!(
        split.contains("\"split_outputs\":[50000000,50000000]"),
        "split: {split}"
    );

    batcher_srv.stop();
}
