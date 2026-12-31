//! Adversarial red-team regression tests for `mastercoin-mcp` and the
//! Universal Wallet Importer (`mastercoin_wire::wallet_import`).
//!
//! Every test pins a concrete vulnerability that was reproduced against the
//! pre-fix code; each must pass after hardening and must not break valid
//! existing behaviour (positive controls are included next to the attacks).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use mastercoin_mcp::http::http_request;
use mastercoin_mcp::json::parse_json;
use mastercoin_mcp::{handle_mcp_line, McpConfig};

/// Message-size cap the hardened server enforces (kept in sync with
/// `mastercoin_mcp::MAX_MCP_MESSAGE_BYTES`).
const EXPECTED_CAP: usize = 4 * 1024 * 1024;

fn cfg() -> McpConfig {
    McpConfig::default()
}

fn call(cfg: &McpConfig, line: &str) -> String {
    handle_mcp_line(line, cfg).expect("request with id must produce a response")
}

fn is_error(resp: &str) -> bool {
    resp.contains("\"isError\":true")
}

// ---------------------------------------------------------------------------
// MCP transport / JSON-RPC surface
// ---------------------------------------------------------------------------

#[test]
fn oversized_mcp_message_is_rejected_before_parsing() {
    let c = cfg();
    let big = "a".repeat(EXPECTED_CAP + 1);
    let resp = call(&c, &big);
    assert!(resp.contains("-32700"), "oversized line must be a parse error: {}", &resp[..resp.len().min(200)]);
    // A normal request still works afterwards (no wedged state).
    let ok = call(&c, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
    assert!(ok.contains("\"id\":1"), "ping must still succeed: {ok}");
}

#[test]
fn fractional_amounts_are_not_silently_truncated() {
    let c = cfg();
    // Pre-fix `Json::as_u64` truncated 100.5 -> 100 and produced a dry-run.
    let frac_amount = call(
        &c,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shielded_send_private","arguments":{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1,"amount":100.5}}}"#,
    );
    assert!(is_error(&frac_amount), "fractional amount must be rejected, not truncated: {frac_amount}");
    let frac_asset = call(
        &c,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shielded_send_private","arguments":{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1.5,"amount":100}}}"#,
    );
    assert!(is_error(&frac_asset), "fractional asset_id must be rejected: {frac_asset}");
    // Positive control: integer amount still reaches the dry-run preview.
    let ok = call(
        &c,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"shielded_send_private","arguments":{"spend_pk":"02aa","x25519_pk":"bb","mlkem768_ek":"cc","asset_id":1,"amount":100}}}"#,
    );
    assert!(!is_error(&ok) && ok.contains("dry_run"), "integer dry-run must keep working: {ok}");
}

#[test]
fn nonfinite_and_noncanonical_json_numbers_are_rejected() {
    assert!(parse_json("1e999").is_err(), "1e999 (Infinity) must be rejected");
    assert!(parse_json("[01]").is_err(), "leading-zero number must be rejected");
    assert!(parse_json("1.").is_err(), "trailing-dot number must be rejected");
    assert!(parse_json("1e").is_err(), "empty exponent must be rejected");
    assert!(parse_json("-").is_err(), "lone minus must be rejected");
    // Positive controls: ordinary numbers keep parsing exactly.
    assert_eq!(parse_json("0").unwrap(), mastercoin_mcp::json::Json::Number(0.0));
    assert_eq!(parse_json("-12.5e2").unwrap(), mastercoin_mcp::json::Json::Number(-1250.0));
    assert!(parse_json("9007199254740991").is_ok());
}

#[test]
fn json_strings_reject_raw_control_chars_and_parse_unicode_efficiently() {
    // Raw (unescaped) control characters are invalid inside JSON strings.
    assert!(parse_json("\"a\u{0001}b\"").is_err());
    assert!(parse_json("\"a\tb\"").is_err());
    // Positive controls: escaped controls and multibyte UTF-8 still parse.
    let v = parse_json(r#""a\tbé😀""#).unwrap();
    assert_eq!(v.as_str(), Some("a\tbé😀"));
    // Large multibyte string: parser must decode char-by-char, not rescan the
    // whole remainder per character (pre-fix quadratic behaviour).
    let payload = "é".repeat(24_000);
    let doc = format!("\"{payload}\"");
    let parsed = parse_json(&doc).unwrap();
    assert_eq!(parsed.as_str().unwrap().chars().count(), 24_000);
}

#[test]
fn mcp_config_debug_never_prints_secrets() {
    let mut c = cfg();
    c.rpc_user = Some("rpcadmin".to_string());
    c.rpc_pass = Some("SUPERSECRET_RPC_PASS_1".to_string());
    c.proxy_api_key = Some("SUPERSECRET_PROXY_KEY_2".to_string());
    c.shielded_token_hex = Some("SUPERSECRET_SHIELDED_TOKEN_3".to_string());
    let dbg = format!("{c:?}");
    for secret in [
        "SUPERSECRET_RPC_PASS_1",
        "SUPERSECRET_PROXY_KEY_2",
        "SUPERSECRET_SHIELDED_TOKEN_3",
    ] {
        assert!(!dbg.contains(secret), "Debug output leaked {secret}: {dbg}");
    }
    assert!(dbg.contains("signet"), "Debug should still show non-secret fields: {dbg}");
}

// ---------------------------------------------------------------------------
// Secret-key screening (approval audit + QSB public-bundle audit)
// ---------------------------------------------------------------------------

fn tools_call_line(id: u64, tool: &str, arguments: mastercoin_mcp::json::Json) -> String {
    use mastercoin_mcp::json::{obj, Json};
    obj(vec![
        ("jsonrpc", Json::Str("2.0".to_string())),
        ("id", Json::Number(id as f64)),
        ("method", Json::Str("tools/call".to_string())),
        (
            "params",
            obj(vec![
                ("name", Json::Str(tool.to_string())),
                ("arguments", arguments),
            ]),
        ),
    ])
    .to_json_string()
}

#[test]
fn camelcase_and_separator_secret_keys_are_refused_on_mutating_tools() {
    use mastercoin_mcp::json::{obj, Json};
    let c = cfg();
    // "privateKey" evaded the underscore-only substring list pre-fix and the
    // call fell through to the RPC layer instead of being REFUSED up front.
    for key in ["privateKey", "private-key", "private.key", "apiKey", "seedPhrase"] {
        let args = obj(vec![
            ("qsb_id", Json::Str("qst1abc".to_string())),
            ("amount_btc", Json::Number(0.001)),
            ("confirm", Json::Bool(true)),
            (key, Json::Str("should-never-be-accepted".to_string())),
        ]);
        let resp = call(&c, &tools_call_line(5, "qsb_fund_address", args));
        assert!(
            is_error(&resp) && resp.contains("REFUSED"),
            "key {key} must be refused before any RPC: {resp}"
        );
    }
}

#[test]
fn qsb_audit_rejects_camelcase_private_key_but_allows_public_bundle() {
    use mastercoin_mcp::json::{obj, Json};
    let c = cfg();
    let txid = "a".repeat(64);
    let bundle_with = |extra_key: &str, extra_val: Json| {
        let bundle = obj(vec![
            ("funding_txid", Json::Str(txid.clone())),
            ("funding_vout", Json::Number(0.0)),
            ("dest_address", Json::Str("qst1dest".to_string())),
            ("pin_sig", Json::Str("3006".to_string())),
            ("sig_r1", Json::Str("3006".to_string())),
            ("sig_r2", Json::Str("3006".to_string())),
            (extra_key, extra_val),
        ]);
        tools_call_line(
            6,
            "qsb_audit_bundle",
            obj(vec![("bundle_json", Json::Str(bundle.to_json_string()))]),
        )
    };
    let resp = call(&c, &bundle_with("privateKey", Json::Str("deadbeefcafe".to_string())));
    assert!(is_error(&resp), "bundle carrying privateKey must fail the audit: {resp}");

    // Positive control: the documented public bundle (incl. the explicitly
    // allowed public preimage keys) still passes.
    let good_bundle = obj(vec![
        ("funding_txid", Json::Str(txid.clone())),
        ("funding_vout", Json::Number(0.0)),
        ("dest_address", Json::Str("qst1dest".to_string())),
        ("pin_sig", Json::Str("3006".to_string())),
        ("sig_r1", Json::Str("3006".to_string())),
        ("sig_r2", Json::Str("3006".to_string())),
        ("txin0_preimage_hex", Json::Str("0102".to_string())),
        ("contains_preimages", Json::Bool(false)),
    ]);
    let good_line = tools_call_line(
        7,
        "qsb_audit_bundle",
        obj(vec![("bundle_json", Json::Str(good_bundle.to_json_string()))]),
    );
    let resp = call(&c, &good_line);
    assert!(!is_error(&resp), "public bundle must still pass: {resp}");
}

// ---------------------------------------------------------------------------
// Loopback HTTP client (CRLF / request splitting)
// ---------------------------------------------------------------------------

fn read_full_http_request(s: &mut std::net::TcpStream) -> String {
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut raw = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw);
                if let Some(pos) = text.find("\r\n\r\n") {
                    let head = &text[..pos];
                    let mut need = pos + 4;
                    for line in head.lines() {
                        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            need += v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                    if raw.len() >= need {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&raw).to_string()
}

#[test]
fn http_request_rejects_crlf_header_injection_before_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let err = http_request(
        addr,
        "GET",
        "/api/v1/status",
        &[("X-API-Key", "good\r\nInjected-Header: 1")],
        None,
    )
    .unwrap_err();
    assert!(err.contains("header"), "CRLF header value must be refused: {err}");
    assert!(
        listener.accept().is_err(),
        "no TCP connection may be opened for a CRLF-poisoned request"
    );
    // CRLF in the request path is refused the same way.
    let err = http_request(addr, "GET", "/ok\r\nInjected: 1", &[], None).unwrap_err();
    assert!(err.contains("path"), "CRLF path must be refused: {err}");
}

#[test]
fn http_request_still_roundtrips_valid_loopback_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let req = read_full_http_request(&mut s);
        assert!(req.starts_with("POST /wallet/sync HTTP/1.1"), "req: {req}");
        let body = r#"{"ok":true}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        s.write_all(resp.as_bytes()).unwrap();
    });
    let (status, body) = http_request(
        addr,
        "POST",
        "/wallet/sync",
        &[("Authorization", "Bearer test-token")],
        Some("{}"),
    )
    .unwrap();
    assert_eq!(status, 200);
    assert!(body.contains("\"ok\":true"), "body: {body}");
    server.join().unwrap();
}

// ---------------------------------------------------------------------------
// stdio binary: a hostile overlong line must not wedge the server
// ---------------------------------------------------------------------------

#[test]
fn stdio_server_survives_overlong_line_and_answers_next_request() {
    use std::io::BufRead;
    use std::process::{Command, Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_mastercoin-mcp"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mastercoin-mcp");
    {
        let mut stdin = child.stdin.take().unwrap();
        let big = "a".repeat(EXPECTED_CAP + 64 * 1024);
        stdin.write_all(big.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"ping\"}\n")
            .unwrap();
        stdin.flush().unwrap();
        drop(stdin);
    }
    let stdout = child.stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(stdout);
    let mut lines = Vec::new();
    loop {
        let mut l = String::new();
        match reader.read_line(&mut l) {
            Ok(0) => break,
            Ok(_) => lines.push(l),
            Err(_) => break,
        }
        if lines.iter().any(|l| l.contains("\"id\":77")) {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        lines.iter().any(|l| l.contains("\"id\":77")),
        "server must answer the request after the overlong line, got: {lines:?}"
    );
}

// ---------------------------------------------------------------------------
// Universal Wallet Importer (mastercoin-wire::wallet_import)
// ---------------------------------------------------------------------------

use mastercoin_wire::base58;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::wallet_import::NormalizedWalletImport;
use mastercoin_wire::{inspect_wallet_import, normalize_wallet_import};

fn make_wif(version: u8, key: [u8; 32], compressed: bool) -> String {
    let mut payload = vec![version];
    payload.extend_from_slice(&key);
    if compressed {
        payload.push(0x01);
    }
    base58::encode_check(&payload)
}

#[test]
fn descriptor_embedding_wif_is_never_watch_only() {
    let wif = make_wif(0x80, [0x11u8; 32], true);
    let desc = format!("wpkh({wif})");
    let insp = inspect_wallet_import(&desc).unwrap();
    assert!(insp.can_spend, "WIF descriptor must be spendable: {insp:?}");
    assert!(!insp.watch_only, "WIF descriptor must NOT be watch-only: {insp:?}");
    let normalized = normalize_wallet_import(&desc, None).unwrap();
    assert!(
        !matches!(normalized, NormalizedWalletImport::WatchOnly { .. }),
        "plaintext WIF must never land in the watch-only store"
    );
    // Positive control: the same descriptor shape with an xpub stays watch-only.
    let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    let watch = format!("wpkh([73c5da0a/84h/0h/0h]{xpub}/0/*)");
    let insp2 = inspect_wallet_import(&watch).unwrap();
    assert!(insp2.watch_only && !insp2.can_spend, "xpub descriptor must stay watch-only: {insp2:?}");
}

const SEED_BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn build_valid_mscseed1(seed: [u8; 32]) -> String {
    // Mirrors mastercoin-shielded wallet_store::encode_recovery_code.
    let mut payload = vec![1u8];
    payload.extend_from_slice(&seed);
    let mut pre = Vec::new();
    pre.extend_from_slice(b"Mastercoin:ShieldedSeed:v1:");
    pre.extend_from_slice(&payload);
    let h1 = sha256(&pre);
    let h2 = sha256(&h1);
    let mut wire = payload;
    wire.extend_from_slice(&h2[..4]);
    let mut out = String::from("mscseed1");
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in &wire {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(SEED_BECH32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(SEED_BECH32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

#[test]
fn mscseed1_requires_valid_checksum_and_structure() {
    // Pre-fix any "mscseed1" + 40 chars was reported as a spendable recovery code.
    let garbage = format!("mscseed1{}", "q".repeat(60));
    assert!(inspect_wallet_import(&garbage).is_err(), "garbage mscseed1 must be rejected");
    let short = format!("mscseed1{}", "q".repeat(40));
    assert!(inspect_wallet_import(&short).is_err(), "short mscseed1 must be rejected");

    let valid = build_valid_mscseed1([0x07u8; 32]);
    let insp = inspect_wallet_import(&valid).unwrap();
    assert_eq!(insp.format.kind_name(), "mastercoin_recovery_code");
    assert!(insp.can_spend);

    // One flipped character breaks the checksum and must fail closed.
    let mut tampered = valid.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'q' { 'p' } else { 'q' });
    assert!(inspect_wallet_import(&tampered).is_err(), "tampered mscseed1 must be rejected");
}

fn b64_encode(data: &[u8]) -> String {
    mastercoin_mcp::http::base64_encode(data)
}

fn mcw1_bytes(version: u8, rounds: u32, ct_len: usize) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"MCW1");
    b.push(version);
    b.extend_from_slice(&rounds.to_be_bytes());
    b.extend_from_slice(&[0xABu8; 16]);
    b.extend_from_slice(&[0xCDu8; 32]);
    b.extend_from_slice(&vec![0xEFu8; ct_len]);
    b
}

#[test]
fn mcw1_backup_requires_real_header_not_just_prefix() {
    // Pre-fix: prefix "TUNXMQ" + any base64-charset padding was accepted.
    let fake = format!("TUNXMQ{}", "A".repeat(100));
    assert!(inspect_wallet_import(&fake).is_err(), "fake MCW1 must be rejected");

    let valid = b64_encode(&mcw1_bytes(1, 100_000, 34));
    let insp = inspect_wallet_import(&valid).unwrap();
    assert_eq!(insp.format.kind_name(), "mastercoin_mcw1_backup");
    assert!(insp.requires_passphrase);

    // Version 2 (subaddress-state trailer) is a supported MCW1 backup.
    let valid_v2 = b64_encode(&mcw1_bytes(2, 100_000, 38));
    let insp_v2 = inspect_wallet_import(&valid_v2).unwrap();
    assert_eq!(insp_v2.format.kind_name(), "mastercoin_mcw1_backup");
    assert!(insp_v2.requires_passphrase);
    assert!(normalize_wallet_import(&valid_v2, None).is_ok(), "MCW version 2 must normalize");

    // Version 3 (range-encoded subaddress state) is a supported MCW1 backup.
    let valid_v3 = b64_encode(&mcw1_bytes(3, 100_000, 40));
    let insp_v3 = inspect_wallet_import(&valid_v3).unwrap();
    assert_eq!(insp_v3.format.kind_name(), "mastercoin_mcw1_backup");
    assert!(insp_v3.requires_passphrase);
    assert!(normalize_wallet_import(&valid_v3, None).is_ok(), "MCW version 3 must normalize");

    let bad_version = b64_encode(&mcw1_bytes(4, 100_000, 34));
    assert!(inspect_wallet_import(&bad_version).is_err(), "MCW version 4 must be rejected");
    let bad_rounds = b64_encode(&mcw1_bytes(1, 0, 34));
    assert!(inspect_wallet_import(&bad_rounds).is_err(), "MCW kdf_rounds=0 must be rejected");
    let huge_rounds = b64_encode(&mcw1_bytes(1, 5_000_001, 34));
    assert!(inspect_wallet_import(&huge_rounds).is_err(), "MCW kdf_rounds above cap must be rejected");
    let truncated = b64_encode(&mcw1_bytes(1, 100_000, 10));
    assert!(inspect_wallet_import(&truncated).is_err(), "truncated MCW1 must be rejected");
    // Non-canonical base64 padding must be rejected.
    let mut noncanonical = b64_encode(&mcw1_bytes(1, 100_000, 34));
    noncanonical.push('=');
    assert!(inspect_wallet_import(&noncanonical).is_err(), "extra padding must be rejected");
}

#[test]
fn raw_hex_seed_rejects_all_zero_but_accepts_real_seed() {
    assert!(inspect_wallet_import(&"00".repeat(32)).is_err(), "all-zero seed must be rejected");
    assert!(normalize_wallet_import(&"00".repeat(32), None).is_err());
    let ok = inspect_wallet_import(&"ab".repeat(32)).unwrap();
    assert_eq!(ok.format.kind_name(), "raw_hex_seed");
}

#[test]
fn dumpwallet_mixing_networks_is_refused_at_normalize() {
    let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    let testnet_wif = make_wif(0xEF, [0x02u8; 32], true);
    let dump = format!(
        "# Wallet dump created by Mastercoin Core v24.1\n# extended private masterkey: {xprv}\n{testnet_wif} 2026-01-01T00:00:00Z reserve=1 # addr=tb1abc\n"
    );
    // Detection (metadata) still works; normalization must fail closed rather
    // than silently combining a mainnet master with a testnet WIF.
    assert!(inspect_wallet_import(&dump).is_ok());
    assert!(
        normalize_wallet_import(&dump, None).is_err(),
        "cross-network dumpwallet must be refused"
    );
    // Positive control: same-network dump still normalizes.
    let mainnet_wif = make_wif(0x80, [0x02u8; 32], true);
    let good = format!(
        "# Wallet dump created by Mastercoin Core v24.1\n# extended private masterkey: {xprv}\n{mainnet_wif} 2026-01-01T00:00:00Z reserve=1 # addr=1abc\n"
    );
    assert!(normalize_wallet_import(&good, None).is_ok());
}

#[test]
fn extended_public_key_rejects_off_curve_x_coordinate() {
    // Craft an "xpub" whose key is 0x02 || 0xFF*32 (x >= field prime p).
    let mut payload = Vec::with_capacity(78);
    payload.extend_from_slice(&[0x04, 0x88, 0xB2, 0x1E]); // xpub
    payload.push(0); // depth
    payload.extend_from_slice(&[0u8; 4]); // parent fingerprint
    payload.extend_from_slice(&[0u8; 4]); // child number
    payload.extend_from_slice(&[0x22u8; 32]); // chain code
    payload.push(0x02);
    payload.extend_from_slice(&[0xFFu8; 32]);
    assert_eq!(payload.len(), 78);
    let fake_xpub = base58::encode_check(&payload);
    assert!(
        inspect_wallet_import(&fake_xpub).is_err(),
        "xpub with x >= p must be rejected"
    );
    // Positive control: the BIP-32 test-vector xpub still imports watch-only.
    let real = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    let insp = inspect_wallet_import(real).unwrap();
    assert!(insp.watch_only && !insp.can_spend);
}
