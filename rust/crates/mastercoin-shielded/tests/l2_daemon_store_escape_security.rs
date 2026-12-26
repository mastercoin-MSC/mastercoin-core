//! Adversarial L2 Security Regression Suite for `wallet_daemon.rs`, `wallet_store.rs`,
//! and `exit_l1.rs` (L2-SEC-1 through L2-SEC-5).

use std::io::{Read, Write};
use std::net::TcpStream;

use mastercoin_shielded::exit_l1::{
    merkle_root, merkle_root_checked, parse_block, BlockHeader, ExitL1Error, MAX_RAW_BLOCK_BYTES,
};
use mastercoin_shielded::wallet_daemon::{
    http_request, ShieldedWallet, ShieldedWalletServer,
};
use mastercoin_shielded::wallet_store::{
    encrypt_wallet_bytes, load_encrypted_wallet, MAX_WALLET_FILE_BYTES,
};
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};

fn raw_http_exchange(addr: &str, raw_req: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    s.write_all(raw_req).unwrap();
    let _ = s.flush();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    String::from_utf8_lossy(&out).to_string()
}

#[test]
fn l2_sec1_strict_json_blocks_parameter_smuggling_and_confirmation_bypass() {
    let token = [0x44u8; 32];
    let tok_hex = hex::encode(&token);
    let wallet = ShieldedWallet::from_seed(&[0x19u8; 32], "127.0.0.1:1");
    let srv = ShieldedWalletServer::start("127.0.0.1:0", wallet, token).unwrap();

    // 1. Substring-spoofing attempt on /wallet/export-seed must be rejected (400),
    //    NOT leak the 24-word mnemonic or hex seed!
    let spoof_export = r#"{"memo":"\"confirm_reveal_secret\":true","confirm_reveal_secret":false}"#;
    let err = http_request(
        &srv.bind_addr,
        "POST",
        "/wallet/export-seed",
        Some(&tok_hex),
        Some(spoof_export),
    )
    .expect_err("unknown field / spoofed confirm_reveal_secret must fail");
    assert!(err.contains("400"), "expected 400, got: {err}");
    assert!(!err.contains("seed_hex"));

    // 2. Duplicate key smuggling on /wallet/export-seed must be rejected.
    let dup_export = r#"{"confirm_reveal_secret":false,"confirm_reveal_secret":true}"#;
    let err_dup = http_request(
        &srv.bind_addr,
        "POST",
        "/wallet/export-seed",
        Some(&tok_hex),
        Some(dup_export),
    )
    .expect_err("duplicate key must fail");
    assert!(err_dup.contains("400"), "expected 400, got: {err_dup}");

    // 3. Substring-spoofing attempt on /wallet/backup confirm=true must fail.
    let spoof_backup = r#"{"passphrase":"\"confirm\":true-longpass","confirm":false}"#;
    let err_bkp = http_request(
        &srv.bind_addr,
        "POST",
        "/wallet/backup",
        Some(&tok_hex),
        Some(spoof_backup),
    )
    .expect_err("spoofed confirm in passphrase must fail");
    assert!(err_bkp.contains("400"), "expected 400, got: {err_bkp}");

    // 4. Substring-spoofing attempt on /wallet/send memo trying to hijack amount must fail.
    let spoof_send = r#"{"memo":"\"amount\":999999","asset_id":1,"amount":0,"address":"msc1invalid"}"#;
    let err_send = http_request(
        &srv.bind_addr,
        "POST",
        "/wallet/send",
        Some(&tok_hex),
        Some(spoof_send),
    )
    .expect_err("amount=0 with spoofed memo must fail");
    assert!(
        err_send.contains("amount must be > 0"),
        "must parse real amount=0 not spoofed memo amount, got: {err_send}"
    );

    // 5. Weak save_passphrase (< 8 chars) on /wallet/restore must fail closed.
    let weak_restore = format!(
        r#"{{"confirm_overwrite":true,"seed_hex":"{}","save_passphrase":"short"}}"#,
        hex::encode(&[0x77u8; 32])
    );
    let err_rest = http_request(
        &srv.bind_addr,
        "POST",
        "/wallet/restore",
        Some(&tok_hex),
        Some(&weak_restore),
    )
    .expect_err("short save_passphrase must fail");
    assert!(err_rest.contains("400"), "expected 400, got: {err_rest}");
}

#[test]
fn l2_sec2_cors_blocks_external_origins_wildcard_duplicate_auth_and_adds_no_store() {
    let token = [0x55u8; 32];
    let tok_hex = hex::encode(&token);
    let wallet = ShieldedWallet::from_seed(&[0x29u8; 32], "127.0.0.1:1");
    let srv = ShieldedWalletServer::start("127.0.0.1:0", wallet, token).unwrap();

    // 1. External malicious Origin on OPTIONS preflight MUST be rejected with 403 and NO ACAO.
    for evil in [
        "https://evil.example",
        "http://127.0.0.1.evil.com",
        "http://localhost.attacker.test:8787",
        "null",
    ] {
        let req = format!(
            "OPTIONS /wallet/export-seed HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {evil}\r\nConnection: close\r\n\r\n"
        );
        let resp = raw_http_exchange(&srv.bind_addr, req.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "evil Origin '{evil}' must be rejected with 403, got: {resp}"
        );
        assert!(
            !resp.contains("Access-Control-Allow-Origin"),
            "evil Origin must never receive ACAO header: {resp}"
        );
    }

    // 2. Valid loopback Origin receives exact echoed origin (NEVER wildcard '*') + Cache-Control: no-store.
    let ok_req = format!(
        "GET /wallet/status HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:3000\r\nAuthorization: Bearer {tok_hex}\r\nConnection: close\r\n\r\n"
    );
    let ok_resp = raw_http_exchange(&srv.bind_addr, ok_req.as_bytes());
    assert!(ok_resp.starts_with("HTTP/1.1 200"), "got: {ok_resp}");
    assert!(ok_resp.contains("Access-Control-Allow-Origin: http://localhost:3000"));
    assert!(!ok_resp.contains("Access-Control-Allow-Origin: *"));
    assert!(ok_resp.contains("Cache-Control: no-store"));
    assert!(ok_resp.contains("X-Content-Type-Options: nosniff"));
    assert!(ok_resp.contains("Vary: Origin"));

    // 3. Duplicate Authorization headers MUST fail closed with 401 even if the first is valid.
    let dup_auth = format!(
        "GET /wallet/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok_hex}\r\nAuthorization: Bearer 0000\r\nConnection: close\r\n\r\n"
    );
    let dup_resp = raw_http_exchange(&srv.bind_addr, dup_auth.as_bytes());
    assert!(
        dup_resp.starts_with("HTTP/1.1 401"),
        "duplicate Authorization header must be rejected with 401, got: {dup_resp}"
    );
}

#[test]
fn l2_sec3_http_client_refuses_crlf_header_injection() {
    assert!(
        http_request("127.0.0.1:1", "GET", "/wallet/status\r\nX-Injected: 1", None, None).is_err()
    );
    assert!(
        http_request("127.0.0.1:1", "GET\r\n", "/wallet/status", None, None).is_err()
    );
    assert!(
        http_request("127.0.0.1:1", "GET", "/wallet/status", Some("aa\r\nX-Evil: 1"), None)
            .is_err()
    );
}

#[test]
fn l2_sec4_exit_l1_rejects_cve_2012_2459_duplicate_txid_merkle_mutation_and_oversize_block() {
    let make_tx = |tag: u8| Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: [tag; 32],
                vout: 0,
            },
            script_sig: vec![],
            sequence: 0xffff_fffe,
            witness: vec![],
        }],
        outputs: vec![TxOut {
            value: 10_000,
            script_pubkey: vec![0x00, 0x14, tag, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        }],
        lock_time: 0,
    };

    let tx0 = make_tx(1);
    let tx1 = make_tx(2);
    let tx2 = make_tx(3);
    let id0 = tx0.txid_bytes();
    let id1 = tx1.txid_bytes();
    let id2 = tx2.txid_bytes();

    // Legitimate 3-tx block root equals the CVE-2012-2459 mutated 4-tx block [tx0, tx1, tx2, tx2] root!
    let honest_root = merkle_root(&[id0, id1, id2]);
    assert_eq!(merkle_root(&[id0, id1, id2, id2]), honest_root);
    assert_eq!(merkle_root_checked(&[id0, id1, id2]), Some(honest_root));
    assert_eq!(
        merkle_root_checked(&[id0, id1, id2, id2]),
        None,
        "CVE-2012-2459 duplicate adjacent txid must be detected"
    );

    // Serialize the mutated 4-tx block with the honest block header's merkle root:
    // parse_block MUST reject it with MerkleMismatch!
    let header = BlockHeader {
        version: 0x2000_0000,
        prev_block_hash: [0x11; 32],
        merkle_root: honest_root,
        time: 1_700_000_000,
        bits: 0x207f_ffff,
        nonce: 7,
    };
    let mut mutated_raw = header.serialize().to_vec();
    mutated_raw.push(4); // compact size = 4 txs
    mutated_raw.extend_from_slice(&tx0.serialize());
    mutated_raw.extend_from_slice(&tx1.serialize());
    mutated_raw.extend_from_slice(&tx2.serialize());
    mutated_raw.extend_from_slice(&tx2.serialize());
    assert_eq!(
        parse_block(&mutated_raw).unwrap_err(),
        ExitL1Error::MerkleMismatch
    );

    // Honest 3-tx block parses cleanly.
    let mut honest_raw = header.serialize().to_vec();
    honest_raw.push(3);
    honest_raw.extend_from_slice(&tx0.serialize());
    honest_raw.extend_from_slice(&tx1.serialize());
    honest_raw.extend_from_slice(&tx2.serialize());
    assert_eq!(parse_block(&honest_raw).unwrap().txs.len(), 3);

    // Oversized block (> MAX_RAW_BLOCK_BYTES) rejected before parsing.
    let huge = vec![0u8; MAX_RAW_BLOCK_BYTES + 1];
    assert!(matches!(
        parse_block(&huge),
        Err(ExitL1Error::MalformedBlock(_))
    ));
}

#[test]
fn l2_sec5_wallet_store_redacts_debug_and_bounds_oversized_file_read() {
    let seed = [0xab; 32];
    let raw = encrypt_wallet_bytes(&seed, "127.0.0.1:18700", "strong-passphrase-1", 100).unwrap();
    let dir = std::env::temp_dir().join(format!("mcw_sec5_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let ok_path = dir.join("ok.mcw");
    std::fs::write(&ok_path, &raw).unwrap();
    let loaded = load_encrypted_wallet(&ok_path, "strong-passphrase-1").unwrap();
    let dbg = format!("{loaded:?}");
    assert!(dbg.contains("[redacted]"), "Debug output must redact seed: {dbg}");
    assert!(!dbg.contains("171"), "Debug must not leak raw seed bytes: {dbg}");

    let big_path = dir.join("huge.mcw");
    std::fs::write(&big_path, vec![0u8; MAX_WALLET_FILE_BYTES + 64]).unwrap();
    assert!(load_encrypted_wallet(&big_path, "strong-passphrase-1").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
