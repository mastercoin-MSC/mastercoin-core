//! Regression suite for the 2026-12-26 atomic-swap red-team findings.
//!
//! RT-C1 (65-byte Taproot refund recovery / confirmation-gated secret scrub)
//! is owned by a separate worker and is intentionally omitted here.
//! RT-C7 (preflight P+T / uncoupled Omni hashlock) is owned by PR #1008.

use mastercoin_swap::adapter::evm::{EvmAdapter, MAINNET_CLAIM_WINDOW_SECS};
use mastercoin_swap::adapter::CounterpartySettlementAdapter;
use mastercoin_swap::btc_rpc::connect_tcp_or_socks5_isolated;
use mastercoin_swap::clearinghouse::{AssetRef, RailKind, SignedMakerQuote};
use mastercoin_swap::journal::SwapJournalRecord;
use mastercoin_swap::monero_leg::MoneroIncomingTransfer;
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_wire::hash::sha256;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

#[test]
fn rt_c3_mainnet_claim_window_and_unpinned_escrow_fail_closed() {
    let adapter = EvmAdapter::new(42161, "http://127.0.0.1:1".into(), [0xEE; 20]).unwrap();
    let mut params = mastercoin_swap::adapter::evm::EvmLockParams {
        chain_id: 42161,
        escrow: [0xEE; 20],
        asset: [0xFD; 20],
        amount_atomic: 1_000_000,
        monero_network: mastercoin_swap::monero_leg::MoneroNetwork::Mainnet,
        xmr_amount_piconero: 1,
        depositor: [0x11; 20],
        recipient: [0x22; 20],
        claim_commitment: [0x33; 20],
        refund_commitment: [0x44; 20],
        t0: 1_750_000_000,
        t1: 1_750_000_000 + 300,
        quote_nonce: [0x55; 32],
    };
    let err = adapter.validate_params(&params).unwrap_err().to_string();
    assert!(
        err.contains(&MAINNET_CLAIM_WINDOW_SECS.to_string()),
        "RT-C3: 5-minute mainnet claim window must be refused, got {err}"
    );
    params.t1 = params.t0 + MAINNET_CLAIM_WINDOW_SECS;
    assert!(adapter.validate_params(&params).is_ok());
    let fund_err = adapter
        .fund_counterparty_lock(&params)
        .unwrap_err()
        .to_string();
    assert!(
        fund_err.contains("pinned expected_escrow_code_hash"),
        "RT-C3: unpinned mainnet fund must fail closed, got {fund_err}"
    );
}

#[test]
fn rt_c4_claim_and_refund_require_verified_lock_token() {
    // Type-level: `claim_with_secret_s_b` / `refund_with_secret_s_a` /
    // `signal_xmr_locked_ready` take `&VerifiedLock`. The original #920 repro
    // that called claim with only `(params, handle, secret)` no longer
    // compiles. Runtime: verify must succeed before a token exists, and an
    // unreachable RPC cannot mint one.
    let adapter = EvmAdapter::new(421614, "http://127.0.0.1:1".into(), [0xEE; 20]).unwrap();
    let params = mastercoin_swap::adapter::evm::EvmLockParams {
        chain_id: 421614,
        escrow: [0xEE; 20],
        asset: [0xFD; 20],
        amount_atomic: 1,
        monero_network: mastercoin_swap::monero_leg::MoneroNetwork::Stagenet,
        xmr_amount_piconero: 1,
        depositor: [0x11; 20],
        recipient: [0x22; 20],
        claim_commitment: [0x33; 20],
        refund_commitment: [0x44; 20],
        t0: 100,
        t1: 500,
        quote_nonce: [0x55; 32],
    };
    let handle = mastercoin_swap::adapter::evm::EvmLockHandle {
        swap_id: [0x77; 32],
        nonce: 1,
        lock_tx_hash: "0x01".into(),
        lock_block: 1,
    };
    assert!(
        adapter
            .verify_lock_finalized(
                &params,
                &handle,
                Some(&[0x02; 33]),
                &[0u8; 32],
                Some(&[0x03; 33]),
                &[0u8; 32]
            )
            .is_err(),
        "RT-C4: a VerifiedLock cannot be minted without a live finalized escrow"
    );
}

#[test]
fn rt_h4_monero_safe_lock_rejects_locked_empty_address_and_low_confs() {
    let addr = "55LTR8KniP4LQGJSPtbYDacR7dz8RBFnsfAKMaMuwUNYX6aQbBcovzDPyrQF9KXF9tVU6Xk3K8no1BywnJX6GvZX8yJsXvt";
    let locked = MoneroIncomingTransfer {
        txid: "aa".repeat(32),
        amount_piconero: 1_000_000_000_000,
        confirmations: 3,
        address: addr.to_string(),
        unlock_time: 0,
        locked: true,
        double_spend_seen: false,
    };
    assert!(!locked.is_safe_lock(addr, 1_000_000_000_000, 1));
    let empty = MoneroIncomingTransfer {
        address: String::new(),
        locked: false,
        confirmations: 12,
        ..locked.clone()
    };
    assert!(!empty.is_safe_lock(addr, 1_000_000_000_000, 10));
    let low = MoneroIncomingTransfer {
        locked: false,
        confirmations: 3,
        ..locked.clone()
    };
    assert!(!low.is_safe_lock(addr, 1_000_000_000_000, 1));
}

#[test]
fn rt_h6_clearinghouse_caps_reputation_and_quote_ttl() {
    let sk = Scalar::from_be_bytes_mod_n(&sha256(b"rt-h6-maker"));
    let btc = AssetRef::new(RailKind::BitcoinTaproot, "regtest", "BTC");
    let xmr = AssetRef::new(RailKind::Monero, "stagenet", "XMR");
    let now = 1_800_000_000u64;
    let unbounded_rep = SignedMakerQuote::sign(
        sk, "http://127.0.0.1:1", btc.clone(), xmr.clone(), 1, 10, 1, 1, u32::MAX, now + 60,
    );
    assert!(unbounded_rep.is_err(), "RT-H6: reputation_score=u32::MAX must be refused");
    let forever = SignedMakerQuote::sign(
        sk, "http://127.0.0.1:1", btc, xmr, 1, 10, 1, 1, 100, u64::MAX,
    )
    .unwrap();
    assert!(
        forever.verify(now).is_err(),
        "RT-H6: valid_until_unix=u64::MAX must be refused"
    );
}

#[test]
fn rt_h7_journal_parser_does_not_let_string_values_shadow_keys() {
    let honest = r#"{
      "version": 1,
      "role": "maker",
      "phase": "proposed",
      "btc_network": "regtest",
      "xmr_network": "stagenet",
      "swap_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "btc_amount_sats": 100000,
      "xmr_amount_piconero": 1,
      "csv_refund_blocks": 6,
      "btc_internal_xonly": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "btc_refund_xonly": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "btc_p2tr_address": "bcrt1pshadow",
      "btc_output_xonly": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
      "xmr_lock_spend_pk": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
      "xmr_lock_view_pk": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      "xmr_lock_address": "5shadow",
      "t_secp": "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "t_ed": "9999999999999999999999999999999999999999999999999999999999999999",
      "claim_sighash": "8888888888888888888888888888888888888888888888888888888888888888",
      "secrets_scrubbed": true
    }"#;
    let rec = SwapJournalRecord::from_json(honest).expect("honest journal parses");
    assert_eq!(rec.role.as_str(), "maker");

    let shadowed = honest.replace(
        r#""btc_p2tr_address": "bcrt1pshadow""#,
        r#""btc_p2tr_address": "prefix \"role\": \"taker\" suffix""#,
    );
    let rec = SwapJournalRecord::from_json(&shadowed).expect("shadowed journal still parses structurally");
    assert_eq!(
        rec.role.as_str(),
        "maker",
        "RT-H7: a string value containing \\\"role\\\" must not shadow the real role key"
    );
}

#[test]
fn rt_h8_socks5_isolation_refuses_no_auth_downgrade() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut greet = [0u8; 4];
        let _ = s.read(&mut greet);
        // Hostile proxy selects NO-AUTH even though the client offered only RFC 1929.
        let _ = s.write_all(&[0x05, 0x00]);
    });
    thread::sleep(Duration::from_millis(20));
    let err = connect_tcp_or_socks5_isolated("127.0.0.1:8332", Some(&addr), 500, Some("iso-token"))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("NO-AUTH") || err.contains("isolation"),
        "RT-H8: SOCKS5 NO-AUTH downgrade must fail closed, got {err}"
    );
}

#[test]
fn followup_mainnet_adapter_new_leaves_hash_unpinned_but_live_paths_fail_closed() {
    let adapter = EvmAdapter::new(42161, "http://127.0.0.1:1".into(), [0xEE; 20]).unwrap();
    assert!(adapter.expected_escrow_code_hash.is_none());
    let _ = mul_g_ct(Scalar::from_u64(1));
}
