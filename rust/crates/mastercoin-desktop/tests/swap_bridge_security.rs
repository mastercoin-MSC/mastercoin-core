//! Security regression tests for `mastercoin-desktop::swap_bridge` (DNS-rebinding/SSRF
//! blocking, strict live maker quote validation, duplicate endpoint rejection, and
//! deterministic journal listing).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::thread;
use std::time::Duration;

use mastercoin_desktop::swap_bridge::{
    fetch_exchange_candidates, fetch_live_maker_quote, handle_swap_list, validate_live_maker_quote,
    validate_maker_endpoint,
};
use mastercoin_desktop::DesktopConfig;
use mastercoin_swap::daemon::{MakerQuote, SwapAssetMode};
use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
    JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::pay_intent::PaymentRail;
use mastercoin_swap::taproot_leg::TaprootNetwork;

fn sample_valid_quote() -> MakerQuote {
    MakerQuote {
        asset_mode: SwapAssetMode::L1Btc,
        maker_internal_xonly: [0x11; 32],
        maker_refund_xonly: [0x22; 32],
        maker_xmr_spend_pk: [0x33; 32],
        maker_xmr_view_pk: [0x44; 32],
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:security-test".to_string(),
    }
}

fn signet_cfg() -> DesktopConfig {
    DesktopConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        network: "signet".to_string(),
        ..DesktopConfig::default()
    }
}

fn spawn_mock_quote_server(response_body: String) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock quote server");
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (addr, handle)
}

#[test]
fn test_localhost_and_private_hosts_refused_with_and_without_socks5() {
    let socks: SocketAddr = "127.0.0.1:9050".parse().unwrap();

    let forbidden = [
        "localhost:18800",
        "LOCALHOST:18800",
        "localhost.:18800",
        "sub.localhost:18800",
        "box.local:18800",
        "api.internal:18800",
        "router.home.arpa:18800",
        "192.168.1.50:18800",
        "10.0.0.1:18800",
        "172.16.0.1:18800",
        "169.254.169.254:80",
        "100.64.0.1:18800",
        "0.0.0.0:18800",
        "198.18.0.1:18800",
        "240.0.0.1:18800",
        "[::ffff:127.0.0.1]:18800",
        "[::ffff:169.254.169.254]:80",
        "[::ffff:192.168.1.1]:18800",
        "[fc00::1]:18800",
        "[fd12:3456::1]:18800",
        "[fe80::1]:18800",
        "[::]:18800",
        "::1:18800",
    ];

    for ep in forbidden {
        let err_direct = validate_maker_endpoint(ep, None)
            .expect_err(&format!("expected {ep} refused without socks5"));
        assert!(
            err_direct.contains("non-loopback"),
            "unexpected direct error for {ep}: {err_direct}"
        );
        let err_socks = validate_maker_endpoint(ep, Some(socks))
            .expect_err(&format!("expected {ep} refused even with socks5"));
        assert!(
            err_socks.contains("non-loopback"),
            "unexpected socks5 error for {ep}: {err_socks}"
        );
    }
}

#[test]
fn test_literal_loopback_public_clearnet_and_onion_policy() {
    let socks: SocketAddr = "127.0.0.1:9050".parse().unwrap();

    for ep in ["127.0.0.1:18800", "127.0.0.2:18800", "[::1]:18800"] {
        let v = validate_maker_endpoint(ep, None)
            .unwrap_or_else(|e| panic!("literal loopback {ep} must pass: {e}"));
        assert!(v.is_loopback && !v.is_tor_v3 && !v.use_socks5);
    }

    let onion = format!("{}.onion:18800", "a".repeat(56));
    assert!(validate_maker_endpoint(&onion, None).is_err());
    let v_onion = validate_maker_endpoint(&onion, Some(socks)).unwrap();
    assert!(!v_onion.is_loopback && v_onion.is_tor_v3 && v_onion.use_socks5);

    for ep in ["1.1.1.1:18800", "maker.example.org:18800"] {
        assert!(validate_maker_endpoint(ep, None).is_err());
        let v = validate_maker_endpoint(ep, Some(socks)).unwrap();
        assert!(!v.is_loopback && !v.is_tor_v3 && v.use_socks5);
    }
}

#[test]
fn test_validate_live_maker_quote_invariants() {
    let cfg = signet_cfg();
    let valid = sample_valid_quote();
    assert!(validate_live_maker_quote(&valid, &cfg).is_ok());

    // Mixed mainnet / stagenet
    let mut q = sample_valid_quote();
    q.btc_network = TaprootNetwork::Mainnet;
    assert!(validate_live_maker_quote(&q, &cfg).is_err());

    let mut q = sample_valid_quote();
    q.xmr_network = MoneroNetwork::Mainnet;
    assert!(validate_live_maker_quote(&q, &cfg).is_err());

    // Desktop network mismatch (signet vs testnet, signet vs mainnet)
    let mut q = sample_valid_quote();
    q.btc_network = TaprootNetwork::Testnet;
    assert!(validate_live_maker_quote(&q, &cfg).is_err());

    let mut q = sample_valid_quote();
    q.btc_network = TaprootNetwork::Mainnet;
    q.xmr_network = MoneroNetwork::Mainnet;
    assert!(validate_live_maker_quote(&q, &cfg).is_err());

    // Unknown desktop network must fail closed against mainnet quotes
    let unknown_cfg = DesktopConfig {
        network: "custom-unknown".to_string(),
        ..signet_cfg()
    };
    assert!(validate_live_maker_quote(&q, &unknown_cfg).is_err());

    // Mainnet desktop accepts matching mainnet+mainnet quote
    let mainnet_cfg = DesktopConfig {
        network: "mainnet".to_string(),
        ..signet_cfg()
    };
    assert!(validate_live_maker_quote(&q, &mainnet_cfg).is_ok());

    // Dust BTC and zero XMR
    let mut q = sample_valid_quote();
    q.btc_amount_sats = 545;
    assert!(validate_live_maker_quote(&q, &cfg).is_err());
    q.btc_amount_sats = 546;
    assert!(validate_live_maker_quote(&q, &cfg).is_ok());

    let mut q = sample_valid_quote();
    q.xmr_amount_piconero = 0;
    assert!(validate_live_maker_quote(&q, &cfg).is_err());

    // CSV refund block bounds & unsafe short window
    for bad_csv in [0u32, 5, 65_536] {
        let mut q = sample_valid_quote();
        q.csv_refund_blocks = bad_csv;
        assert!(
            validate_live_maker_quote(&q, &cfg).is_err(),
            "csv_refund_blocks={bad_csv} must be refused"
        );
    }

    // L1 Omni bounds
    let mut q = sample_valid_quote();
    q.asset_mode = SwapAssetMode::L1Omni {
        property_id: 0,
        property_amount: 100,
    };
    assert!(validate_live_maker_quote(&q, &cfg).is_err());
    q.asset_mode = SwapAssetMode::L1Omni {
        property_id: 31,
        property_amount: 0,
    };
    assert!(validate_live_maker_quote(&q, &cfg).is_err());
    q.asset_mode = SwapAssetMode::L1Omni {
        property_id: 31,
        property_amount: 1_000_000,
    };
    assert!(validate_live_maker_quote(&q, &cfg).is_ok());

    // Shielded pool bounds
    let mut q = sample_valid_quote();
    q.asset_mode = SwapAssetMode::ShieldedPool {
        pool_addr: " ".to_string(),
        asset_id: 31,
        shielded_amount: 100,
        refund_epoch_delta: 4,
    };
    assert!(validate_live_maker_quote(&q, &cfg).is_err());
    q.asset_mode = SwapAssetMode::ShieldedPool {
        pool_addr: "smsc1pool\nctrl".to_string(),
        asset_id: 31,
        shielded_amount: 100,
        refund_epoch_delta: 4,
    };
    assert!(validate_live_maker_quote(&q, &cfg).is_err());
    q.asset_mode = SwapAssetMode::ShieldedPool {
        pool_addr: "smsc1pool".to_string(),
        asset_id: 31,
        shielded_amount: 0,
        refund_epoch_delta: 4,
    };
    assert!(validate_live_maker_quote(&q, &cfg).is_err());
    q.asset_mode = SwapAssetMode::ShieldedPool {
        pool_addr: "smsc1pool".to_string(),
        asset_id: 31,
        shielded_amount: 100,
        refund_epoch_delta: 0,
    };
    assert!(validate_live_maker_quote(&q, &cfg).is_err());
    q.asset_mode = SwapAssetMode::ShieldedPool {
        pool_addr: "smsc1pool".to_string(),
        asset_id: 31,
        shielded_amount: 100,
        refund_epoch_delta: 4,
    };
    assert!(validate_live_maker_quote(&q, &cfg).is_ok());

    // Context length & control chars
    let mut q = sample_valid_quote();
    q.context = "x".repeat(257);
    assert!(validate_live_maker_quote(&q, &cfg).is_err());
    q.context = "bad\r\nheader".to_string();
    assert!(validate_live_maker_quote(&q, &cfg).is_err());
}

#[test]
fn test_fetch_live_maker_quote_rejects_mixed_network_and_duplicate_endpoints() {
    let mixed_json = format!(
        r#"{{"asset_mode":"l1_btc","maker_internal_xonly":"{}","maker_refund_xonly":"{}","maker_xmr_spend_pk":"{}","maker_xmr_view_pk":"{}","btc_network":"mainnet","xmr_network":"stagenet","btc_amount_sats":100000,"xmr_amount_piconero":500000000000,"csv_refund_blocks":144,"context":"mixed","protocol_fee_msc":0}}"#,
        "11".repeat(32),
        "22".repeat(32),
        "33".repeat(32),
        "44".repeat(32),
    );
    let (addr, handle) = spawn_mock_quote_server(mixed_json);
    let cfg = signet_cfg();
    let err = fetch_live_maker_quote(&addr.to_string(), &cfg)
        .expect_err("mixed mainnet/stagenet live quote must fail closed");
    assert!(
        err.contains("mixed") || err.contains("network"),
        "unexpected error: {err}"
    );
    let _ = handle.join();

    // Duplicate endpoints (including casing difference) must be refused before fanout
    let dup_err = fetch_exchange_candidates(
        "127.0.0.1:18800, 127.0.0.1:18800",
        &cfg,
        PaymentRail::BitcoinL1,
        5,
    )
    .expect_err("duplicate maker endpoints must be rejected");
    assert!(dup_err.contains("duplicate"), "unexpected error: {dup_err}");

    let dup_case_err = fetch_exchange_candidates(
        &format!("{}.onion:18800,{}.ONION:18800", "a".repeat(56), "a".repeat(56)),
        &DesktopConfig {
            socks5_proxy: Some("127.0.0.1:9050".parse().unwrap()),
            ..cfg
        },
        PaymentRail::BitcoinL1,
        5,
    )
    .expect_err("case-insensitive duplicate maker endpoints must be rejected");
    assert!(
        dup_case_err.contains("duplicate"),
        "unexpected error: {dup_case_err}"
    );
}

fn dummy_record(swap_id: [u8; 32]) -> SwapJournalRecord {
    SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Taker,
        swap_id,
        phase: SwapPhase::Proposed,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_internal_xonly: [0x11; 32],
        btc_refund_xonly: [0x22; 32],
        btc_p2tr_address: "tb1pexample".to_string(),
        btc_output_xonly: [0x33; 32],
        xmr_lock_spend_pk: [0x44; 32],
        xmr_lock_view_pk: [0x55; 32],
        xmr_lock_address: "5Example".to_string(),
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
        secrets: SwapJournalSecrets::default(),
        participant_token_hash: None,
    }
}

#[test]
fn test_handle_swap_list_sorts_deterministically_by_swap_id() {
    let dir = std::env::temp_dir().join(format!("mc-desktop-swap-sort-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let journal = SwapJournal::open(&dir).unwrap();
    let id_c = [0xCCu8; 32];
    let id_a = [0xAAu8; 32];
    let id_b = [0xBBu8; 32];
    journal.save(&dummy_record(id_c)).unwrap();
    journal.save(&dummy_record(id_a)).unwrap();
    journal.save(&dummy_record(id_b)).unwrap();

    let cfg = DesktopConfig {
        swap_journal_dir: Some(dir.clone()),
        ..signet_cfg()
    };
    let json = handle_swap_list(&cfg).expect("handle_swap_list");
    let pos_a = json.find(&"aa".repeat(32)).expect("id_a present");
    let pos_b = json.find(&"bb".repeat(32)).expect("id_b present");
    let pos_c = json.find(&"cc".repeat(32)).expect("id_c present");
    assert!(pos_a < pos_b && pos_b < pos_c, "swaps not sorted: {json}");
    let _ = std::fs::remove_dir_all(&dir);
}
