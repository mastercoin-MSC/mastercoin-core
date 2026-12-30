//! Integration tests for `mastercoin-desktop` live BTC <-> XMR atomic swap bridge:
//! - `POST /api/v1/swap/maker-quote` against a live `MakerSwapServer`
//! - `POST /api/v1/exchange/quote` with live `maker_endpoints` ranking real BTC <-> XMR quotes
//! - Fail-closed Tor `.onion` and non-loopback SSRF refusal when `--socks5` is unset
//! - `GET /api/v1/swap/list` secret redaction against a persisted `SwapJournal`

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use mastercoin_desktop::swap_bridge::validate_maker_endpoint;
use mastercoin_desktop::{spawn_desktop_server, DesktopConfig};
use mastercoin_swap::daemon::{maker_operator_token_hash, MakerConfig, MakerSwapServer};

const TEST_OPERATOR_TOKEN: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
use mastercoin_swap::dleq::{ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, U256};
use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
    JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;

fn http_req(
    addr: &str,
    session_token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect desktop");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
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
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (hdr, resp_body) = raw.split_once("\r\n\r\n").expect("valid http response");
    let code = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (code, resp_body.to_string())
}

fn start_test_maker(btc_sats: u64, xmr_piconero: u64, tag: &[u8]) -> MakerSwapServer {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(tag));
    let mut refund_in = tag.to_vec();
    refund_in.extend_from_slice(b"-refund");
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(&refund_in));
    let mut view_in = tag.to_vec();
    view_in.extend_from_slice(b"-view");
    let view_sk_scalar = ed_reduce_mod_l(U256::from_be_bytes(&sha256(&view_in)));

    let cfg = MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk: ed_point_to_bytes(ed_mul_g_ct(view_sk_scalar)),
        xmr_lock_view_sk_le: Some(view_sk_scalar.to_le_bytes()),
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: btc_sats,
        xmr_amount_piconero: xmr_piconero,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:desktop-bridge:test".to_string(),
        operator_token_hash: maker_operator_token_hash(TEST_OPERATOR_TOKEN).ok(),
    };
    MakerSwapServer::start("127.0.0.1:0", cfg).expect("start maker")
}

#[test]
fn test_desktop_swap_bridge_live_quotes_exchange_ranking_tor_fail_closed_and_journal_redaction() {
    // 1. Endpoint validation & Tor / SSRF fail-closed policy
    let onion_v3 = format!("{}.onion:18800", "a".repeat(56));
    let err_onion = validate_maker_endpoint(&onion_v3, None)
        .expect_err(".onion without socks5 must fail closed");
    assert!(err_onion.contains("--socks5"), "got: {err_onion}");

    let ok_onion = validate_maker_endpoint(&onion_v3, Some("127.0.0.1:9050".parse().unwrap()))
        .expect(".onion with socks5 must be accepted");
    assert!(ok_onion.is_tor_v3 && ok_onion.use_socks5);

    let err_lan = validate_maker_endpoint("192.168.1.50:18800", None)
        .expect_err("non-loopback LAN endpoint without socks5 must be refused");
    assert!(err_lan.contains("non-loopback"), "got: {err_lan}");

    assert!(
        validate_maker_endpoint("127.0.0.1:18800\r\nX-Injected: 1", None).is_err(),
        "CRLF injection must be rejected"
    );

    // 2. Start two live BTC <-> XMR Maker daemons (maker_b offers strictly better XMR rate)
    let maker_a = start_test_maker(100_000, 480_000_000_000, b"desktop-maker-a");
    let maker_b = start_test_maker(100_000, 520_000_000_000, b"desktop-maker-b");

    // 3. Seed a persisted swap journal containing secret scalars so we can verify redaction
    let journal_dir = std::env::temp_dir().join(format!(
        "mc-desktop-swap-bridge-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&journal_dir);
    let journal = SwapJournal::open(&journal_dir).unwrap();
    let secret_sentinel = [0xDEu8; 32];
    let swap_id = sha256(b"desktop-swap-list-record");
    let rec = SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Taker,
        swap_id,
        phase: SwapPhase::XmrFunded,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 520_000_000_000,
        csv_refund_blocks: 144,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_internal_xonly: [0x11; 32],
        btc_refund_xonly: [0x22; 32],
        btc_p2tr_address: "tb1pexamplelockaddress".to_string(),
        btc_output_xonly: [0x33; 32],
        xmr_lock_spend_pk: [0x44; 32],
        xmr_lock_view_pk: [0x55; 32],
        xmr_lock_address: "5ExampleXmrLockAddress".to_string(),
        t_secp: [0x02; 33],
        t_ed: [0x66; 32],
        claim_sighash: [0x77; 32],
        presig: None,
        live_claim_presig_issued: false,
        btc_claim_fee_sats: None,
        btc_funding_txid: Some("aa".repeat(32)),
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: Some(200_000),
        btc_fee_sats: 500,
        btc_claim_dest_spk: None,
        btc_refund_dest_spk: None,
        btc_claim_txid: None,
        btc_refund_txid: None,
        xmr_lock_txid: Some("bb".repeat(32)),
        xmr_restore_height: Some(1_500_000),
        xmr_claim_dest_address: None,
        xmr_sweep_txid: None,
        taker_refund_xonly: Some([0x88; 32]),
        refund_presig: None,
        maker_share_secp: None,
        maker_xmr_spend_pk: None,
        agg_internal_claim: true,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: Some(secret_sentinel),
            btc_internal_sk_be: Some([0xAD; 32]),
            btc_refund_sk_be: Some([0xBE; 32]),
            xmr_view_sk_le: Some([0xEF; 32]),
            xmr_spend_share_le: Some([0xCA; 32]),
        },
        participant_token_hash: None,
    };
    journal.save(&rec).unwrap();

    // 4. Launch mastercoin-desktop server on an ephemeral loopback port
    let cfg = DesktopConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        network: "signet".to_string(),
        swap_journal_dir: Some(journal_dir.clone()),
        ..DesktopConfig::default()
    };
    let srv = spawn_desktop_server(cfg).expect("spawn desktop server");
    let desktop_addr = srv.listen_addr.to_string();

    // 4b. Unauthenticated /api/v1/swap/list MUST fail closed (401) under PR #814 session auth
    let (unauth_code, _) = http_req(&desktop_addr, None, "GET", "/api/v1/swap/list", None);
    assert_eq!(unauth_code, 401, "unauthenticated swap/list must return 401");

    // 5. POST /api/v1/swap/maker-quote returns live Maker BTC <-> XMR quote
    let (code, body) = http_req(
        &desktop_addr,
        Some(srv.session_token()),
        "POST",
        "/api/v1/swap/maker-quote",
        Some(&format!(r#"{{"maker_endpoint":"{}"}}"#, maker_a.bind_addr)),
    );
    assert_eq!(code, 200, "maker-quote failed: {body}");
    assert!(body.contains(r#""asset_mode":"l1_btc""#), "got: {body}");
    assert!(body.contains(r#""btc_amount_sats":100000"#), "got: {body}");
    assert!(body.contains(r#""xmr_amount_piconero":480000000000"#), "got: {body}");
    assert!(body.contains(r#""protocol_fee_msc":0"#), "got: {body}");

    // 6. POST /api/v1/swap/maker-quote refuses .onion without --socks5 (400 Bad Request)
    let (code_onion, body_onion) = http_req(
        &desktop_addr,
        Some(srv.session_token()),
        "POST",
        "/api/v1/swap/maker-quote",
        Some(&format!(r#"{{"maker_endpoint":"{onion_v3}"}}"#)),
    );
    assert_eq!(code_onion, 400, "expected 400 for .onion without tor: {body_onion}");

    // 7. POST /api/v1/exchange/quote with live maker_endpoints selects maker_b (520B > 480B piconero)
    let stagenet_xmr_dest = "55LTR8KniP4LQGJSPtbYDacR7dz8RBFnsfAKMaMuwUNj6aQbB8iG7sQ2x9rA11111111111111111111111111111111111";
    let (ex_code, ex_body) = http_req(
        &desktop_addr,
        Some(srv.session_token()),
        "POST",
        "/api/v1/exchange/quote",
        Some(&format!(
            r#"{{"from_rail":"bitcoin-l1","from_asset":"BTC","amount_atomic":100000,"destination_input":"{stagenet_xmr_dest}","preset":"lowest_cost_private","maker_endpoints":"{},{}"}}"#,
            maker_a.bind_addr, maker_b.bind_addr
        )),
    );
    assert_eq!(ex_code, 200, "exchange quote with live makers failed: {ex_body}");
    assert!(
        ex_body.contains(r#""selected_quote_id":"live-maker-1""#),
        "expected maker_b (index 1, 520B piconero) to win, got: {ex_body}"
    );
    assert!(
        ex_body.contains(r#""selected_output_atomic":"520000000000""#)
            || ex_body.contains(r#""selected_output_atomic":520000000000"#),
        "expected selected_output_atomic 520000000000, got: {ex_body}"
    );

    // 8. GET /api/v1/swap/list returns persisted swap metadata and NEVER leaks any secret bytes!
    let (list_code, list_body) = http_req(&desktop_addr, Some(srv.session_token()), "GET", "/api/v1/swap/list", None);
    assert_eq!(list_code, 200, "swap list failed: {list_body}");
    assert!(list_body.contains(r#""journal_configured":true"#), "got: {list_body}");
    assert!(list_body.contains(r#""phase":"xmr_funded""#), "got: {list_body}");
    assert!(list_body.contains(&"aa".repeat(32)), "expected btc_funding_txid");
    assert!(list_body.contains(&"bb".repeat(32)), "expected xmr_lock_txid");
    assert!(!list_body.contains(&"de".repeat(32)), "MUST NOT leak adaptor_secret_be");
    assert!(!list_body.contains(&"ef".repeat(32)), "MUST NOT leak xmr_view_sk_le");
    assert!(!list_body.contains(&"ca".repeat(32)), "MUST NOT leak xmr_spend_share_le");

    let _ = std::fs::remove_dir_all(&journal_dir);
}
