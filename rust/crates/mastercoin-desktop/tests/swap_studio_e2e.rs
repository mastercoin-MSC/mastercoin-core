//! Integration tests for `mastercoin-desktop` Cross-Chain Swap Studio (`swap_studio.rs`):
//! - Fail-closed 401 session auth on `/api/v1/swap/preflight` & `/api/v1/swap/recovery-health`
//! - `POST /api/v1/swap/preflight` SAFE_TO_SIGN on valid Signet+Stagenet parameters
//! - REFUSE_TO_SIGN on mixed network, mainnet audit gate, rogue key doubling, dust BTC, short CSV
//! - `GET /api/v1/swap/recovery-health` journal counts, Unix 0700/0600 perm alerts, zero secret leak
//! - Live `MakerSwapServer` -> `/api/v1/swap/maker-quote` -> `/api/v1/swap/preflight` end-to-end

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use mastercoin_desktop::{spawn_desktop_server, DesktopConfig};
use mastercoin_swap::daemon::{maker_operator_token_hash, MakerConfig, MakerSwapServer};
use mastercoin_swap::dleq::{ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, U256};
use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
    JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

const TEST_OPERATOR_TOKEN: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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

fn xonly_hex(tag: &[u8]) -> String {
    let sk = Scalar::from_be_bytes_mod_n(&sha256(tag));
    hex::encode(&mul_g_ct(sk).x_only_bytes())
}

fn sample_record(swap_id: [u8; 32], phase: SwapPhase) -> SwapJournalRecord {
    SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Taker,
        swap_id,
        phase,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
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
        btc_funding_txid: None,
        btc_funding_vout: None,
        btc_funding_sats: None,
        btc_funding_height: None,
        btc_fee_sats: 500,
        btc_claim_dest_spk: None,
        btc_refund_dest_spk: None,
        btc_claim_txid: None,
        btc_refund_txid: None,
        xmr_lock_txid: None,
        xmr_restore_height: None,
        xmr_claim_dest_address: None,
        xmr_sweep_txid: None,
        taker_refund_xonly: None,
        refund_presig: None,
        maker_share_secp: None,
        maker_xmr_spend_pk: None,
        agg_internal_claim: true,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: Some([0xDE; 32]),
            btc_internal_sk_be: Some([0xAD; 32]),
            btc_refund_sk_be: Some([0xBE; 32]),
            xmr_view_sk_le: Some([0xEF; 32]),
            xmr_spend_share_le: Some([0xCA; 32]),
        },
        participant_token_hash: None,
    }
}

#[test]
fn test_swap_studio_preflight_recovery_health_and_live_maker_flow() {
    let journal_dir = std::env::temp_dir().join(format!(
        "mc-desktop-swap-studio-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&journal_dir);
    let journal = SwapJournal::open(&journal_dir).unwrap();
    journal
        .save(&sample_record(sha256(b"studio-active"), SwapPhase::XmrFunded))
        .unwrap();
    journal
        .save(&sample_record(sha256(b"studio-terminal"), SwapPhase::XmrSwept))
        .unwrap();

    let signet_srv = spawn_desktop_server(DesktopConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        network: "signet".to_string(),
        swap_journal_dir: Some(journal_dir.clone()),
        ..DesktopConfig::default()
    })
    .expect("spawn signet desktop");
    let addr = signet_srv.listen_addr.to_string();
    let tok = signet_srv.session_token();

    // 1. Unauthenticated requests fail closed (401)
    let (u1, _) = http_req(&addr, None, "POST", "/api/v1/swap/preflight", Some("{}"));
    let (u2, _) = http_req(&addr, None, "GET", "/api/v1/swap/recovery-health", None);
    assert_eq!(u1, 401);
    assert_eq!(u2, 401);

    let maker_int = xonly_hex(b"studio-maker-int");
    let maker_ref = xonly_hex(b"studio-maker-ref");
    let adaptor_t = xonly_hex(b"studio-adaptor-t");

    // 2. Valid Signet + Stagenet preflight -> SAFE_TO_SIGN
    let valid_body = format!(
        r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":"100000","btc_fee_sats":"500","csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
    );
    let (c_ok, b_ok) = http_req(&addr, Some(tok), "POST", "/api/v1/swap/preflight", Some(&valid_body));
    assert_eq!(c_ok, 200, "valid preflight failed: {b_ok}");
    assert!(b_ok.contains(r#""verdict_safe_to_sign": true"#), "got: {b_ok}");
    assert!(b_ok.contains(r#""verdict": "SAFE_TO_SIGN""#), "got: {b_ok}");

    // 3a. Mixed Mainnet BTC + Stagenet XMR -> REFUSE_TO_SIGN
    let mixed_body = format!(
        r#"{{"btc_network":"mainnet","xmr_network":"stagenet","btc_amount_sats":100000,"btc_fee_sats":500,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
    );
    let (c_mix, b_mix) = http_req(&addr, Some(tok), "POST", "/api/v1/swap/preflight", Some(&mixed_body));
    assert_eq!(c_mix, 200, "got: {b_mix}");
    assert!(b_mix.contains(r#""verdict": "REFUSE_TO_SIGN""#), "got: {b_mix}");
    assert!(b_mix.contains("network_parity"), "got: {b_mix}");

    // 3b. Mainnet BTC + Mainnet XMR on mainnet desktop -> REFUSE_TO_SIGN via mainnet_audit_gate
    let mainnet_srv = spawn_desktop_server(DesktopConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        network: "mainnet".to_string(),
        ..DesktopConfig::default()
    })
    .expect("spawn mainnet desktop");
    let main_body = format!(
        r#"{{"btc_network":"mainnet","xmr_network":"mainnet","btc_amount_sats":100000,"btc_fee_sats":500,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
    );
    let (c_main, b_main) = http_req(
        &mainnet_srv.listen_addr.to_string(),
        Some(mainnet_srv.session_token()),
        "POST",
        "/api/v1/swap/preflight",
        Some(&main_body),
    );
    assert_eq!(c_main, 200, "got: {b_main}");
    assert!(b_main.contains(r#""verdict": "REFUSE_TO_SIGN""#), "got: {b_main}");
    assert!(b_main.contains("mainnet_audit_gate"), "got: {b_main}");

    // 3c. Rogue key doubling (maker_internal_xonly == adaptor_point_t) -> REFUSE_TO_SIGN
    let rogue_body = format!(
        r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000,"btc_fee_sats":500,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{maker_int}"}}"#
    );
    let (c_rog, b_rog) = http_req(&addr, Some(tok), "POST", "/api/v1/swap/preflight", Some(&rogue_body));
    assert_eq!(c_rog, 200, "got: {b_rog}");
    assert!(b_rog.contains(r#""verdict": "REFUSE_TO_SIGN""#), "got: {b_rog}");
    assert!(b_rog.contains("rogue_key_collapse_guard"), "got: {b_rog}");

    // 3d. Dust BTC (500 sats) -> REFUSE_TO_SIGN
    let dust_body = format!(
        r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":500,"btc_fee_sats":200,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
    );
    let (c_dust, b_dust) = http_req(&addr, Some(tok), "POST", "/api/v1/swap/preflight", Some(&dust_body));
    assert_eq!(c_dust, 200, "got: {b_dust}");
    assert!(b_dust.contains(r#""verdict": "REFUSE_TO_SIGN""#), "got: {b_dust}");
    assert!(b_dust.contains("amounts_and_fees"), "got: {b_dust}");

    // 3e. Unsafe short CSV (6 blocks fails Poisson timeout ordering vs 10 XMR confs) -> REFUSE_TO_SIGN
    let csv_body = format!(
        r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000,"btc_fee_sats":500,"csv_refund_blocks":6,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
    );
    let (c_csv, b_csv) = http_req(&addr, Some(tok), "POST", "/api/v1/swap/preflight", Some(&csv_body));
    assert_eq!(c_csv, 200, "got: {b_csv}");
    assert!(b_csv.contains(r#""verdict": "REFUSE_TO_SIGN""#), "got: {b_csv}");
    assert!(b_csv.contains("csv_poisson_timeout_margin"), "got: {b_csv}");

    // 4. Recovery health reports accurate counts, 0700/0600 ok, zero secrets leaked
    let (ch, bh) = http_req(&addr, Some(tok), "GET", "/api/v1/swap/recovery-health", None);
    assert_eq!(ch, 200, "recovery-health failed: {bh}");
    assert!(bh.contains(r#""journal_configured":true"#), "got: {bh}");
    assert!(bh.contains(r#""journal_dir_exists":true"#), "got: {bh}");
    assert!(bh.contains(r#""journal_perms_ok":true"#), "got: {bh}");
    assert!(bh.contains(r#""total_swaps":2"#), "got: {bh}");
    assert!(bh.contains(r#""active_inflight_swaps":1"#), "got: {bh}");
    assert!(bh.contains(r#""terminal_swaps":1"#), "got: {bh}");
    assert!(bh.contains(r#""needs_watchtower_attention":true"#), "got: {bh}");
    assert!(!bh.contains(&"de".repeat(32)), "MUST NOT leak secrets");
    assert!(!bh.contains(&"ca".repeat(32)), "MUST NOT leak secrets");

    // 4b. Widening a journal file to 0644 (Unix) MUST fail closed with HTTP 403 and NOT mutate perms
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let first_json = std::fs::read_dir(&journal_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .expect("journal json file");
        std::fs::set_permissions(&first_json, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (ch2, bh2) = http_req(&addr, Some(tok), "GET", "/api/v1/swap/recovery-health", None);
        assert_eq!(ch2, 403, "expected fail-closed 403, got: {bh2}");
        assert!(bh2.contains(r#""ok":false"#), "expected ok:false: {bh2}");
        assert!(bh2.contains(r#""journal_perms_ok":false"#), "expected perms warning: {bh2}");
        assert!(bh2.contains(r#""journal_refused":true"#), "expected journal_refused:true: {bh2}");
        assert!(bh2.contains("0600"), "expected 0600 remediation hint: {bh2}");
        let mode_after = std::fs::symlink_metadata(&first_json)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode_after, 0o644, "recovery-health must NOT mutate file perms");
        std::fs::set_permissions(&first_json, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 5. Strict JSON rejects float amount
    let (c_bad, b_bad) = http_req(
        &addr,
        Some(tok),
        "POST",
        "/api/v1/swap/preflight",
        Some(&format!(
            r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000.5,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
        )),
    );
    assert_eq!(c_bad, 400, "float btc_amount_sats must fail 400: {b_bad}");

    // 6. Live MakerSwapServer -> /api/v1/swap/maker-quote -> /api/v1/swap/preflight E2E
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"studio-live-int"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"studio-live-ref"));
    let view_sk = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"studio-live-view")));
    let maker_srv = MakerSwapServer::start(
        "127.0.0.1:0",
        MakerConfig {
            internal_sk,
            refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
            xmr_view_pk: ed_point_to_bytes(ed_mul_g_ct(view_sk)),
            xmr_lock_view_sk_le: Some(view_sk.to_le_bytes()),
            btc_network: TaprootNetwork::Signet,
            xmr_network: MoneroNetwork::Stagenet,
            btc_amount_sats: 120_000,
            xmr_amount_piconero: 550_000_000_000,
            csv_refund_blocks: 144,
            context: "mastercoin-swap:studio-e2e".to_string(),
            operator_token_hash: maker_operator_token_hash(TEST_OPERATOR_TOKEN).ok(),
        },
    )
    .expect("start maker");
    let (cq, bq) = http_req(
        &addr,
        Some(tok),
        "POST",
        "/api/v1/swap/maker-quote",
        Some(&format!(r#"{{"maker_endpoint":"{}"}}"#, maker_srv.bind_addr)),
    );
    assert_eq!(cq, 200, "maker-quote failed: {bq}");
    assert!(bq.contains(r#""btc_amount_sats":120000"#), "got: {bq}");

    let e2e_pf_body = format!(
        r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":"120000","btc_fee_sats":"500","csv_refund_blocks":144,"maker_internal_xonly":"{}","maker_refund_xonly":"{}","adaptor_point_t":"{adaptor_t}"}}"#,
        hex::encode(&mul_g_ct(internal_sk).x_only_bytes()),
        hex::encode(&mul_g_ct(refund_sk).x_only_bytes()),
    );
    let (cp, bp) = http_req(&addr, Some(tok), "POST", "/api/v1/swap/preflight", Some(&e2e_pf_body));
    assert_eq!(cp, 200, "live maker preflight failed: {bp}");
    assert!(bp.contains(r#""verdict": "SAFE_TO_SIGN""#), "got: {bp}");

    let _ = std::fs::remove_dir_all(&journal_dir);
}

#[test]
fn test_swap_preflight_rejects_malformed_duplicate_unknown_and_oversize_json() {
    let srv = spawn_desktop_server(DesktopConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        network: "signet".to_string(),
        ..DesktopConfig::default()
    })
    .expect("spawn signet desktop");
    let addr = srv.listen_addr.to_string();
    let tok = srv.session_token();

    let maker_int = xonly_hex(b"attack-maker-int");
    let maker_ref = xonly_hex(b"attack-maker-ref");
    let adaptor_t = xonly_hex(b"attack-adaptor-t");

    let cases: Vec<(&str, String)> = vec![
        (
            "duplicate btc_network",
            format!(
                r#"{{"btc_network":"signet","btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000,"btc_fee_sats":500,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
            ),
        ),
        (
            "duplicate btc_amount_sats",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000,"btc_amount_sats":200000,"btc_fee_sats":500,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
            ),
        ),
        (
            "unknown field",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000,"btc_fee_sats":500,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}","extra":1}}"#
            ),
        ),
        (
            "bare non-JSON token",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}","extra":not_valid_json}}"#
            ),
        ),
        (
            "mismatched brackets [}",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}","extra":[}}"#
            ),
        ),
        (
            "mismatched brackets {]",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}","extra":{{]}}"#
            ),
        ),
        (
            "multi-token garbage",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}","extra":true "junk" 123}}"#
            ),
        ),
        (
            "truncated JSON",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000"#
            ),
        ),
        (
            "trailing garbage after }",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}} trailing"#
            ),
        ),
        (
            "trailing comma",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}",}}"#
            ),
        ),
        (
            "leading-zero number 0100000",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":0100000,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
            ),
        ),
        (
            "leading-zero string 0100000",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":"0100000","csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
            ),
        ),
        (
            "negative integer -1",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":-1,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
            ),
        ),
        (
            "exponent 1e5",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":1e5,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
            ),
        ),
        (
            "plus-prefixed string +1",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":"+1","csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"}}"#
            ),
        ),
        (
            "payload exceeding 16 KiB cap",
            format!(
                r#"{{"btc_network":"signet","xmr_network":"stagenet","btc_amount_sats":100000,"csv_refund_blocks":144,"maker_internal_xonly":"{maker_int}","maker_refund_xonly":"{maker_ref}","adaptor_point_t":"{adaptor_t}"{}}}"#,
                " ".repeat(16_384)
            ),
        ),
    ];

    for (label, body) in cases {
        let (code, resp) = http_req(&addr, Some(tok), "POST", "/api/v1/swap/preflight", Some(&body));
        assert_eq!(code, 400, "case '{label}' must return HTTP 400, got {code}: {resp}");
    }
}

#[cfg(unix)]
#[test]
fn test_swap_recovery_health_fail_closed_unix_perms_and_symlinks() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let base = std::env::temp_dir().join(format!(
        "mc-desktop-swap-perms-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    // Helper assertions for fail-closed HTTP 403 refusal response.
    let assert_refused = |code: u16, body: &str, ctx: &str| {
        assert_eq!(code, 403, "{ctx}: expected HTTP 403, got {code}: {body}");
        assert!(body.contains(r#""ok":false"#), "{ctx}: expected ok:false: {body}");
        assert!(
            body.contains(r#""journal_perms_ok":false"#),
            "{ctx}: expected journal_perms_ok:false: {body}"
        );
        assert!(
            body.contains(r#""journal_refused":true"#),
            "{ctx}: expected journal_refused:true: {body}"
        );
        assert!(
            body.contains(r#""needs_watchtower_attention":true"#),
            "{ctx}: expected needs_watchtower_attention:true: {body}"
        );
    };

    // 1. World-readable 0o755, 0o777, and sticky-bit 0o1700 directories must be refused
    //    without mutating directory permissions even across two consecutive calls.
    for (name, bad_mode) in [("dir755", 0o755u32), ("dir777", 0o777u32), ("dir1700", 0o1700u32)] {
        let dir = base.join(name);
        let journal = SwapJournal::open(&dir).unwrap();
        journal
            .save(&sample_record(sha256(name.as_bytes()), SwapPhase::XmrFunded))
            .unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(bad_mode)).unwrap();

        let srv = spawn_desktop_server(DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            network: "signet".to_string(),
            swap_journal_dir: Some(dir.clone()),
            ..DesktopConfig::default()
        })
        .unwrap();
        let addr = srv.listen_addr.to_string();
        let tok = srv.session_token();

        for attempt in 1..=2 {
            let (code, body) = http_req(&addr, Some(tok), "GET", "/api/v1/swap/recovery-health", None);
            assert_refused(code, &body, &format!("{name} attempt {attempt}"));
            let mode_after = std::fs::symlink_metadata(&dir).unwrap().permissions().mode() & 0o7777;
            assert_eq!(
                mode_after, bad_mode,
                "{name} attempt {attempt}: recovery-health must NOT mutate mode {bad_mode:04o} -> {mode_after:04o}"
            );
        }

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // 2. World-readable .swap.tmp file (0o644) inside 0o700 dir must be refused and remain 0o644.
    {
        let dir = base.join("dir_tmp_0644");
        let _journal = SwapJournal::open(&dir).unwrap();
        let tmp_file = dir.join("partial.swap.tmp");
        std::fs::write(&tmp_file, b"secret-partial-state").unwrap();
        std::fs::set_permissions(&tmp_file, std::fs::Permissions::from_mode(0o644)).unwrap();

        let srv = spawn_desktop_server(DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            network: "signet".to_string(),
            swap_journal_dir: Some(dir.clone()),
            ..DesktopConfig::default()
        })
        .unwrap();
        let (code, body) = http_req(
            &srv.listen_addr.to_string(),
            Some(srv.session_token()),
            "GET",
            "/api/v1/swap/recovery-health",
            None,
        );
        assert_refused(code, &body, "partial.swap.tmp 0644");
        let mode_after = std::fs::symlink_metadata(&tmp_file).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode_after, 0o644, "tmp file perms must NOT be mutated");
        std::fs::set_permissions(&tmp_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 3. Symlink entry inside 0o700 journal dir must be refused.
    {
        let dir = base.join("dir_inner_symlink");
        let _journal = SwapJournal::open(&dir).unwrap();
        let outside = base.join("outside.json");
        std::fs::write(&outside, b"{}").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("linked.json");
        symlink(&outside, &link).unwrap();

        let srv = spawn_desktop_server(DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            network: "signet".to_string(),
            swap_journal_dir: Some(dir.clone()),
            ..DesktopConfig::default()
        })
        .unwrap();
        let (code, body) = http_req(
            &srv.listen_addr.to_string(),
            Some(srv.session_token()),
            "GET",
            "/api/v1/swap/recovery-health",
            None,
        );
        assert_refused(code, &body, "symlink inside 0700 dir");
    }

    // 4. Symlinked journal directory itself (both valid target and broken target) must be refused.
    {
        let real_dir = base.join("real_0700_dir");
        let _journal = SwapJournal::open(&real_dir).unwrap();
        let dir_link = base.join("symlink_to_journal");
        symlink(&real_dir, &dir_link).unwrap();

        let srv = spawn_desktop_server(DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            network: "signet".to_string(),
            swap_journal_dir: Some(dir_link.clone()),
            ..DesktopConfig::default()
        })
        .unwrap();
        let (code, body) = http_req(
            &srv.listen_addr.to_string(),
            Some(srv.session_token()),
            "GET",
            "/api/v1/swap/recovery-health",
            None,
        );
        assert_refused(code, &body, "symlinked journal dir");

        let broken_link = base.join("broken_symlink_journal");
        symlink(base.join("does_not_exist"), &broken_link).unwrap();
        let srv2 = spawn_desktop_server(DesktopConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            network: "signet".to_string(),
            swap_journal_dir: Some(broken_link),
            ..DesktopConfig::default()
        })
        .unwrap();
        let (code2, body2) = http_req(
            &srv2.listen_addr.to_string(),
            Some(srv2.session_token()),
            "GET",
            "/api/v1/swap/recovery-health",
            None,
        );
        assert_refused(code2, &body2, "broken symlinked journal dir");
    }

    let _ = std::fs::remove_dir_all(&base);
}
