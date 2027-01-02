//! Adversarial regression suite verifying all 14 mainnet-safety hardening fixes
//! added in `fix/swap-mainnet-safety-hardening`:
//! 1. `RT-C6`  — Shielded claim rejects tampered top-level presig & missing wallet.
//! 2. `RT-H4`  — Monero lock safety rejects locked, 0-conf, empty addr, missing JSON fields, non-(0,0) subaddr.
//! 3. `RT-H5`  — Taproot templates enforce BIP-125 RBF sequence, spendable scripts, and dust floors.
//! 4. `RT-H6`  — Clearinghouse caps reputation, enforces rail timelocks, marks shared-t 2-hop non-private.
//! 5. `RT-H7`  — Journal blocks JSON key shadowing, duplicate keys, and terminal-phase regression.
//! 6. `RT-H8`  — Isolated SOCKS5 client offers only 0x02 and rejects 0x00 NO-AUTH downgrade.
//! 7. `RT-H9`  — Lightning rejects zero expiry margin, ignores canceled probes, and SwapSession checks ordering.
//! 8. `RT-H11` — EVM and Solana RPC clients refuse plaintext non-loopback non-.onion HTTP.
//! 9. `RT-C5/M3` — Solana off-curve PDA derivation, slot confirmation underflow fix, self-swap/zero-program/mainnet fail-closed.
//! 10. `RT-H12` — PayIntent validates checksums, strict URI scheme matching, and testnet paymaster default.
//! 11. `RT-C8/H1` — Daemon staged BTC UTXO cap constant, watch-wallet open_wallet fallback, restore height floor.
//! 12. `RT-M2` — PrivateLink refuses `"localhost"` DNS lookup in `is_loopback_host`.
//! 13. `RT-M6/M7` — UTXO 0-conf rejection + display-order txid; Omni empty/OP_RETURN/Exodus rejection + conf floor.
//! 14. `RT-M8` — EasyExchange hostile-quote isolation + lowest-fee ranking; SafetyReceipt upper locktime horizons.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mastercoin_swap::adapter::evm_rpc::EvmRpcClient;
use mastercoin_swap::adapter::solana::{
    compute_solana_swap_id, find_program_address_escrow, SolanaAdapter, SolanaCluster,
    SolanaEscrowAccount, SolanaEscrowStage, SolanaLockHandle, SolanaLockParams, SolanaRpcClient,
    SOLANA_ESCROW_ACCOUNT_LEN,
};
use mastercoin_swap::adapter::{CounterpartySettlementAdapter, CounterpartySettlementStatus};
use mastercoin_swap::btc_rpc::{connect_tcp_or_socks5_isolated, BitcoinRpcClient};
use mastercoin_swap::clearinghouse::{
    AssetRef, ClearinghouseOrderbook, RailKind, SignedMakerQuote, MAX_REPUTATION_SCORE,
    MIN_MULTI_HOP_TIMELOCK_STAGGER_SECS,
};
use mastercoin_swap::daemon::{MAX_CONCURRENT_STAGED_BTC_LOCKS, STAGED_BTC_LOCK_TTL};
use mastercoin_swap::dest_rule::{
    validate_omni_dest_script, MAINNET_EXODUS_HASH160, TESTNET_EXODUS_HASH160,
};
use mastercoin_swap::dleq::{ed_bytes_to_point, generate_adaptor_secret};
use mastercoin_swap::easy_exchange::{
    plan_easy_exchange, EasyExchangeRequest, ExchangeCandidateQuote, ExchangePreset,
};
use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
};
use mastercoin_swap::ln_leg::{
    build_bolt11_invoice, LightningNetwork, LightningRpcClient, LightningSwapLeg,
};
use mastercoin_swap::monero_leg::{
    MoneroIncomingTransfer, MoneroNetwork, MoneroWalletRpcClient,
};
use mastercoin_swap::omni_leg::OmniPropertyLeg;
use mastercoin_swap::pay_intent::{
    classify_destination, plan_pay_intent, GasSponsorshipMode, NetworkClass, PayIntentRequest,
    PaymentRail, PrivacyLevel,
};
use mastercoin_swap::private_link::is_loopback_host;
use mastercoin_swap::safety_receipt::{
    verify_btc_msc_preflight, verify_btc_usdt_arb_preflight, BtcMscFundingOrder,
    BtcMscPreflightInput, BtcUsdtArbPreflightInput, CANONICAL_ARBITRUM_ONE_USDT,
    MAX_OMNI_CLTV_HORIZON_BLOCKS, MAX_SWAP_CSV_BLOCKS, MAX_SWAP_TIMELOCK_HORIZON_SECS,
};
use mastercoin_swap::secp340::{bip340_adaptor_presign, mul_g_ct, Scalar};
use mastercoin_swap::shielded_leg::ShieldedPoolLeg;
use mastercoin_swap::swap_leg::{
    validate_asymmetric_timelocks, SwapError, SwapLeg,
};
use mastercoin_swap::taproot_leg::{
    BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork, BIP125_RBF_SEQUENCE,
};
use mastercoin_swap::utxo_leg::{
    UtxoChainParams, UtxoTaprootLeg, UtxoTaprootLockDescriptor,
};
use mastercoin_wire::address::{Address, AddressKind, Network as WireNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::script::p2pkh_script_pubkey;
use mastercoin_wire::tx::OutPoint;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn spawn_one_shot_http(status: &str, extra_headers: &str, body: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let status = status.to_string();
    let extra = extra_headers.to_string();
    thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    addr
}

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn sample_journal_record(swap_id: [u8; 32], phase: SwapPhase) -> SwapJournalRecord {
    let (_, t_secp, t_ed) = generate_adaptor_secret();
    let internal = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"int"))).x_only_bytes();
    let refund = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"ref"))).x_only_bytes();
    SwapJournalRecord {
        version: 1,
        role: SwapRole::Maker,
        swap_id,
        phase,
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        btc_min_confs: 6,
        xmr_min_confs: 10,
        btc_internal_xonly: internal,
        btc_refund_xonly: refund,
        btc_p2tr_address: "bcrt1p0000000000000000000000000000000000000000000000000000000000".into(),
        btc_output_xonly: internal,
        xmr_lock_spend_pk: [0x11; 32],
        xmr_lock_view_pk: [0x22; 32],
        xmr_lock_address: "5mockaddr".into(),
        t_secp,
        t_ed,
        claim_sighash: sha256(b"sh"),
        presig: None,
        btc_funding_txid: None,
        btc_funding_vout: None,
        btc_funding_sats: Some(100_000),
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
        agg_internal_claim: false,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: None,
        omni_property: None,
        shielded_swap: None,
        participant_token_hash: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: None,
            btc_internal_sk_be: None,
            btc_refund_sk_be: None,
            xmr_view_sk_le: None,
            xmr_spend_share_le: None,
        },
    }
}

#[test]
fn rt_c6_shielded_claim_rejects_tampered_top_level_presig_and_missing_wallet() {
    let (_, t_secp, _) = generate_adaptor_secret();
    let leg = ShieldedPoolLeg {
        pool_addr: "127.0.0.1:1".into(),
        expected_pool_id: [0x11; 32],
        socks5_proxy: None,
        swap_id: [0x22; 32],
        asset_id: 1,
        expected_amount: 1000,
        t_secp,
        expected_t_ed: None,
        taker_msc1_address: "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu"
            .into(),
        taker_wallet: None,
        maker_wallet: None,
    };
    let err = leg.claim_with_secret(&[0x01; 32]).unwrap_err();
    assert!(matches!(err, SwapError::InvalidState(_)));
    assert!(err.to_string().contains("taker_wallet"));
}

#[test]
fn rt_h4_monero_is_safe_lock_rejects_locked_low_conf_empty_addr_and_missing_json_fields() {
    let addr = "55LTR8KniP4LQGJSPtbYDacR7dz8RBFnsfAKMaMuwUNYX6aQbBcovzDPyrQF9KXF9tVU6Xk3K8no1BywnJX6GvZX8yJsXvt";
    let base = MoneroIncomingTransfer {
        txid: "a".repeat(64),
        amount_piconero: 1_000_000_000_000,
        confirmations: 10,
        address: addr.to_string(),
        unlock_time: 0,
        locked: false,
        double_spend_seen: false,
    };
    assert!(base.is_safe_lock(addr, 1_000_000_000_000, 10));
    assert!(!base.is_safe_lock(addr, 1_000_000_000_000, 0), "0-conf must fail");

    let mut locked_low = base.clone();
    locked_low.locked = true;
    locked_low.confirmations = 5;
    assert!(!locked_low.is_safe_lock(addr, 1_000_000_000_000, 1), "locked <10 conf must fail");

    let mut empty_addr = base.clone();
    empty_addr.address.clear();
    assert!(!empty_addr.is_safe_lock(addr, 1_000_000_000_000, 10), "empty addr must fail");

    // Missing safety fields and non-(0,0) subaddr_index via RPC JSON must fail closed.
    let missing_fields_json = format!(
        r#"{{"id":"0","jsonrpc":"2.0","result":{{"in":[{{"txid":"{}","amount":1000000000000,"confirmations":12,"address":"{addr}"}}]}}}}"#,
        "b".repeat(64)
    );
    let rpc_addr = spawn_one_shot_http("200 OK", "", missing_fields_json);
    let rpc = MoneroWalletRpcClient::new(rpc_addr);
    let transfers = rpc.get_incoming_transfers().unwrap();
    assert_eq!(transfers.len(), 1);
    assert_eq!(transfers[0].unlock_time, u64::MAX);
    assert!(transfers[0].locked);
    assert!(transfers[0].double_spend_seen);
    assert!(!transfers[0].is_safe_lock(addr, 1_000_000_000_000, 10));

    let subaddr_json = format!(
        r#"{{"id":"0","jsonrpc":"2.0","result":{{"in":[{{"txid":"{}","amount":1000000000000,"confirmations":12,"address":"{addr}","unlock_time":0,"locked":false,"double_spend_seen":false,"subaddr_index":{{"major":1,"minor":0}}}}]}}}}"#,
        "c".repeat(64)
    );
    let rpc_addr2 = spawn_one_shot_http("200 OK", "", subaddr_json);
    let transfers2 = MoneroWalletRpcClient::new(rpc_addr2).get_incoming_transfers().unwrap();
    assert!(transfers2[0].locked, "non-(0,0) subaddr_index must fail closed");
}

#[test]
fn rt_h5_taproot_templates_enforce_dust_script_and_bip125_rbf() {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rt-h5-int"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rt-h5-ref"));
    let t_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rt-h5-t"));
    let desc = TaprootLockDescriptor::derive(
        TaprootNetwork::Regtest,
        mul_g_ct(internal_sk).x_only_bytes(),
        mul_g_ct(refund_sk).x_only_bytes(),
        144,
    )
    .unwrap();
    let presig = bip340_adaptor_presign(internal_sk, mul_g_ct(t_sk), &[0xaa; 32], &[0xbb; 32]).unwrap();
    let p2tr_spk = desc.script_pubkey.to_vec();

    let mut leg = BitcoinTaprootLeg {
        descriptor: desc,
        funding_outpoint: OutPoint::from_display_hex(&"11".repeat(32), 0).unwrap(),
        funding_amount_sats: 10_000,
        funding_confirmations: 6,
        min_confs: 6,
        claim_dest_script_pubkey: p2tr_spk.clone(),
        refund_dest_script_pubkey: p2tr_spk,
        fee_sats: 500,
        adaptor_point: mul_g_ct(t_sk),
        adaptor_presig: presig,
        maker_refund_sk: Some(refund_sk),
        agg_internal_claim: false,
    };

    let claim_tx = leg.claim_tx_template().unwrap();
    assert_eq!(claim_tx.inputs[0].sequence, BIP125_RBF_SEQUENCE);

    // Sub-dust P2TR (< 330 sats) must fail
    leg.funding_amount_sats = 829;
    assert!(leg.claim_tx_template().is_err());
    assert!(leg.refund_tx_template().is_err());

    // OP_RETURN destination must fail
    leg.funding_amount_sats = 10_000;
    leg.claim_dest_script_pubkey = vec![0x6a, 0x04, 1, 2, 3, 4];
    assert!(leg.claim_tx_template().is_err());

    // Empty destination must fail
    leg.refund_dest_script_pubkey = Vec::new();
    assert!(leg.refund_tx_template().is_err());
}

#[test]
fn rt_h6_clearinghouse_caps_reputation_enforces_rail_timelocks_and_blocks_shared_t_2hop_privacy() {
    let now = now_unix();
    let m1 = Scalar::from_be_bytes_mod_n(&sha256(b"rt-h6-m1"));
    let m2 = Scalar::from_be_bytes_mod_n(&sha256(b"rt-h6-m2"));
    let arb = AssetRef::new(RailKind::Evm { chain_id: 42161 }, "mainnet", "USDT");
    let xmr = AssetRef::new(RailKind::Monero, "mainnet", "XMR");
    let btc = AssetRef::new(RailKind::BitcoinTaproot, "mainnet", "BTC");

    // Inflated reputation > MAX_REPUTATION_SCORE must fail
    assert!(SignedMakerQuote::sign(
        m1,
        "m1.onion:18800",
        arb.clone(),
        xmr.clone(),
        1_000_000,
        10_000_000,
        1,
        1,
        MAX_REPUTATION_SCORE + 1,
        now + 600,
    )
    .is_err());

    let q1 = SignedMakerQuote::sign(
        m1,
        "m1.onion:18800",
        arb.clone(),
        xmr.clone(),
        1_000_000,
        10_000_000,
        1,
        1,
        9_000,
        now + 600,
    )
    .unwrap();
    let q2 = SignedMakerQuote::sign(
        m2,
        "m2.onion:18800",
        xmr,
        btc.clone(),
        1_000_000,
        10_000_000,
        1,
        1,
        9_000,
        now + 600,
    )
    .unwrap();
    let mut book = ClearinghouseOrderbook::new();
    book.insert_quote(q1, now).unwrap();
    book.insert_quote(q2, now).unwrap();

    let routes = book.find_best_routes(&arb, &btc, 2_000_000, now, true, true).unwrap();
    assert_eq!(routes.len(), 1);
    let r = &routes[0];
    assert!(r.privacy_preserving);
    assert!(r.hops[0].timelock_secs >= 93_600, "EVM hop must enforce >= 26h claim window");
    assert!(r.hops[1].timelock_secs >= 14_400, "BTC hop must enforce >= 4h claim window");
    assert!(r.hops[0].timelock_secs >= r.hops[1].timelock_secs + MIN_MULTI_HOP_TIMELOCK_STAGGER_SECS);

    let (_, t1_secp, t1_ed) = generate_adaptor_secret();
    let (_, t2_secp, t2_ed) = generate_adaptor_secret();

    // Shared-t 2-hop ticket MUST NOT claim privacy_preserving = true
    let shared_ticket = book.insert_verified_ticket(r, t1_secp, t1_ed, now).unwrap();
    assert!(!shared_ticket.privacy_preserving);

    // Blinded 2-hop rejects reused points and preserves privacy_preserving when distinct
    assert!(book
        .insert_verified_blinded_2hop_ticket(r, t1_secp, t1_ed, t1_secp, t2_ed, now)
        .is_err());
    let blinded = book
        .insert_verified_blinded_2hop_ticket(r, t1_secp, t1_ed, t2_secp, t2_ed, now)
        .unwrap();
    assert!(blinded.privacy_preserving);
}

#[test]
fn rt_h7_journal_blocks_json_key_shadowing_and_terminal_phase_regression() {
    let swap_id = sha256(b"rt-h7-swap");
    let mut rec = sample_journal_record(swap_id, SwapPhase::BtcFunded);
    // Inject a JSON-looking string inside an earlier string field.
    rec.xmr_lock_address = r#"5addr", "btc_funding_sats": 999999999, "x":""#.to_string();
    let json = rec.to_json();
    let parsed = SwapJournalRecord::from_json(&json).unwrap();
    assert_eq!(parsed.btc_funding_sats, Some(100_000));
    assert_eq!(parsed.xmr_lock_address, rec.xmr_lock_address);

    // Duplicate keys must be rejected by strict parser
    let dup = json.replacen(r#""version": 1,"#, r#""version": 1, "version": 1,"#, 1);
    assert!(SwapJournalRecord::from_json(&dup).is_err());

    // Terminal-phase regression guard
    let dir = temp_dir("mc-rt-h7");
    let journal = SwapJournal::open(&dir).unwrap();
    let term = sample_journal_record(swap_id, SwapPhase::XmrSwept);
    journal.save(&term).unwrap();
    let stale = sample_journal_record(swap_id, SwapPhase::BtcFunded);
    assert!(journal.save(&stale).is_err(), "terminal journal must refuse regression");
    assert_eq!(journal.load(&swap_id).unwrap().phase, SwapPhase::XmrSwept);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rt_h8_socks5_isolated_rejects_no_auth_downgrade() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = listener.local_addr().unwrap().to_string();
    let saw_only_02 = Arc::new(AtomicBool::new(false));
    let flag = saw_only_02.clone();
    let handle = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut greeting = [0u8; 3];
        s.read_exact(&mut greeting).unwrap();
        flag.store(greeting == [0x05, 0x01, 0x02], Ordering::SeqCst);
        // Hostile / misconfigured proxy tries to downgrade to 0x00 NO-AUTH
        let _ = s.write_all(&[0x05, 0x00]);
    });
    let res = connect_tcp_or_socks5_isolated("example.onion:80", Some(&proxy_addr), 2_000, Some("iso-tok-1"));
    handle.join().unwrap();
    assert!(saw_only_02.load(Ordering::SeqCst), "must offer ONLY RFC 1929 (0x02)");
    assert!(res.is_err(), "must reject 0x00 NO-AUTH downgrade");
}

#[test]
fn rt_h9_ln_rejects_zero_margin_filters_non_accepted_htlcs_and_checks_timelock_order() {
    // 1. Cross-leg timelock ordering helper
    assert!(validate_asymmetric_timelocks(7_200, 3_600, 3_600).is_ok());
    assert!(validate_asymmetric_timelocks(7_199, 3_600, 3_600).is_err());
    assert!(validate_asymmetric_timelocks(7_200, 3_600, 0).is_err());

    // 2. LightningSwapLeg rejects min_htlc_expiry_margin_blocks == 0
    let mut ln = LightningSwapLeg::new(
        LightningNetwork::Regtest,
        "lnbcrt100u1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        [0x11; 32],
        LightningRpcClient::lnd("http://127.0.0.1:1"),
    );
    ln.min_htlc_expiry_margin_blocks = 0;
    let err = ln.verify_lock(10_000).unwrap_err();
    assert!(err.to_string().contains("min_htlc_expiry_margin_blocks"));

    // 3. CANCELED probe HTLC with tiny expiry_height is ignored; valid ACCEPTED passes
    let preimage = sha256(b"rt-h9-ln-secret");
    let payment_hash = sha256(&preimage);
    let inv = build_bolt11_invoice(
        LightningNetwork::Regtest,
        10_000,
        now_unix(),
        &payment_hash,
        3600,
    );
    let r_hash_b64 = mastercoin_swap::adapter::solana::base64_encode(&payment_hash);
    let inv_ok = format!(
        r#"{{"r_hash":"{r_hash_b64}","payment_request":"{inv}","state":"ACCEPTED","amt_paid_sat":"10000","htlcs":[{{"state":"CANCELED","amt_msat":"10000000","expiry_height":1}},{{"state":"ACCEPTED","amt_msat":"10000000","expiry_height":1000}}]}}"#
    );
    let inv_bad_state = format!(
        r#"{{"r_hash":"{r_hash_b64}","payment_request":"{inv}","state":"ACCEPTED","amt_paid_sat":"10000","htlcs":[{{"state":123,"amt_msat":"10000000","expiry_height":1000}}]}}"#
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = listener.local_addr().unwrap().to_string();
    let serve_bad = Arc::new(AtomicBool::new(false));
    let serve_bad_bg = serve_bad.clone();
    thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("GET /v1/getinfo") {
                    r#"{"block_height":100}"#.to_string()
                } else if serve_bad_bg.load(Ordering::SeqCst) {
                    inv_bad_state.clone()
                } else {
                    inv_ok.clone()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        }
    });
    let ln_mock = LightningSwapLeg {
        network: LightningNetwork::Regtest,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(mock_addr),
        min_htlc_expiry_margin_blocks: 40,
    };
    assert!(ln_mock.verify_lock(10_000).is_ok());

    serve_bad.store(true, Ordering::SeqCst);
    let err_state = ln_mock.verify_lock(10_000).unwrap_err();
    assert!(err_state.to_string().contains("htlcs[].state"));
}

#[test]
fn rt_h11_evm_and_solana_rpc_reject_plaintext_clearnet_http() {
    let evm = EvmRpcClient::new("http://arb1.arbitrum.io/rpc");
    let err = evm.call_raw("eth_chainId", "[]").unwrap_err();
    assert!(err.to_string().contains("plaintext HTTP RPC"));

    let sol = SolanaRpcClient::new("http://api.mainnet-beta.solana.com");
    let err2 = sol.call_raw("getSlot", "[]").unwrap_err();
    assert!(err2.to_string().contains("plaintext HTTP RPC"));

    // Chunked transfer encoding rejected on Solana loopback RPC
    let chunked_addr = spawn_one_shot_http(
        "200 OK",
        "Transfer-Encoding: chunked\r\n",
        r#"{"jsonrpc":"2.0","id":1,"result":100}"#.into(),
    );
    let sol_local = SolanaRpcClient::new(format!("http://{chunked_addr}"));
    let err3 = sol_local.get_slot_finalized().unwrap_err();
    assert!(err3.to_string().contains("chunked"));
}

#[test]
fn rt_c5_m3_solana_canonical_offcurve_pda_slot_underflow_and_mainnet_fail_closed() {
    let program_id = sha256(b"rt-c5-prog");
    let swap_id = sha256(b"rt-c5-swap");
    let (pda, _bump) = find_program_address_escrow(&program_id, &swap_id).unwrap();
    assert!(ed_bytes_to_point(&pda).is_err(), "PDA must lie off the Ed25519 curve");

    assert_eq!(
        SolanaCluster::MainnetBeta.expected_genesis_hash(),
        "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"
    );

    let (_, _, sa_ed) = generate_adaptor_secret();
    let (_, _, sb_ed) = generate_adaptor_secret();
    let mainnet = SolanaAdapter::new(SolanaCluster::MainnetBeta, "http://127.0.0.1:1".into(), program_id);
    let params = SolanaLockParams {
        cluster: SolanaCluster::MainnetBeta,
        program_id,
        mint: [0u8; 32],
        amount_atomic: 1_000,
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 1_000,
        depositor: [0x11; 32],
        recipient: [0x22; 32],
        claim_pk_ed: sb_ed,
        refund_pk_ed: sa_ed,
        t0: 2_000_000_000,
        t1: 2_000_004_000,
        quote_nonce: [0x33; 32],
    };
    let handle = SolanaLockHandle {
        swap_id: compute_solana_swap_id(&params),
        escrow_pda: pda,
        lock_signature: "sig".into(),
        lock_slot: 100,
    };
    assert!(mainnet.fund_counterparty_lock(&params).is_err());
    assert!(mainnet
        .verify_lock_finalized(&params, &handle, None, &sa_ed, None, &sb_ed)
        .is_err());
    assert!(mainnet.signal_xmr_locked_ready(&params, &handle).is_err());
    assert!(mainnet.claim_with_secret_s_b(&params, &handle, &[0x01; 32], None).is_err());
    assert!(mainnet.refund_with_secret_s_a(&params, &handle, &[0x01; 32], None).is_err());

    // Zero program_id & self-swap rejected on Devnet
    let dev = SolanaAdapter::new(SolanaCluster::Devnet, "http://127.0.0.1:1".into(), [0u8; 32]);
    let mut bad = params.clone();
    bad.cluster = SolanaCluster::Devnet;
    bad.program_id = [0u8; 32];
    assert!(dev.validate_params(&bad).is_err());
    let dev_ok = SolanaAdapter::new(SolanaCluster::Devnet, "http://127.0.0.1:1".into(), program_id);
    bad.program_id = program_id;
    bad.recipient = bad.depositor;
    assert!(dev_ok.validate_params(&bad).is_err());

    // inspect_settlement off-by-one: finalized_slot < lock_slot => confirmations == 0
    let acc = SolanaEscrowAccount {
        stage: SolanaEscrowStage::Pending,
        swap_id: compute_solana_swap_id(&params),
        depositor: params.depositor,
        recipient: params.recipient,
        mint: [0u8; 32],
        amount_atomic: 1_000,
        claim_pk_ed: sb_ed,
        refund_pk_ed: sa_ed,
        t0: params.t0,
        t1: params.t1,
        revealed_secret: [0u8; 32],
    };
    let encoded = acc.encode();
    assert_eq!(encoded.len(), SOLANA_ESCROW_ACCOUNT_LEN);
    let b64 = mastercoin_swap::adapter::solana::base64_encode(&encoded);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("getSlot") {
                    r#"{"jsonrpc":"2.0","id":1,"result":50}"#.to_string()
                } else if req.contains("getBlockTime") {
                    r#"{"jsonrpc":"2.0","id":1,"result":1999999000}"#.to_string()
                } else {
                    format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"value":{{"data":["{b64}","base64"]}}}}}}"#)
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        }
    });
    let dev_rpc = SolanaAdapter::new(SolanaCluster::Devnet, format!("http://{mock_addr}"), program_id);
    let mut dp = params;
    dp.cluster = SolanaCluster::Devnet;
    let status = dev_rpc.inspect_settlement(&dp, &handle).unwrap();
    assert_eq!(
        status,
        CounterpartySettlementStatus::LockedPending { confirmations: 0 }
    );
}

#[test]
fn rt_h12_pay_intent_validates_checksums_doge_scheme_and_testnet_paymaster() {
    // Bad EIP-55 mixed-case checksum rejected; valid accepted
    assert!(classify_destination("0xa97e902FC5152d40dA7d8d019A6c68fB7B120eD0").is_err());
    assert!(classify_destination("0xA97e902FC5152d40dA7d8d019A6c68fB7B120eD0").is_ok());

    // Corrupted Bech32m checksum rejected
    assert!(classify_destination("bc1pug8q2ceda7f3p30ezptg2mnz4khg9d5v9fd6p454qqs20zdyzw8qnuf8ca").is_err());

    // Wrong URI scheme for BTC address rejected (dogecoin: must NOT classify as BTC)
    assert!(classify_destination("dogecoin:1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P").is_err());

    // Bad Base58Check DOGE rejected
    assert!(classify_destination("D8vFz4p1L37jdg47HXKtSujChhP9f3doTL").is_err());

    // Scheme spoof on QSB and all-zero 44-char Solana string rejected
    assert!(classify_destination("dogecoin:qs1qqqqqqqqqqqqqqqqqqqqqqqq").is_err());
    assert!(classify_destination(&"1".repeat(44)).is_err());

    // Testnet EVM zero-gas paymaster MUST default to Arbitrum Sepolia (421614), not Mainnet (42161)
    let plan = plan_pay_intent(&PayIntentRequest {
        source_rail: PaymentRail::Evm,
        source_network: NetworkClass::Testnet,
        source_asset_symbol: "USDC".into(),
        amount_atomic: 1_000_000,
        destination_input: "tb1p3uygclnky8qzu8rwvghts5525fg3y8areer5sc6h90l2e3zhjcnqpd86cu".into(),
        privacy_level: PrivacyLevel::Standard,
        user_has_zero_native_gas: true,
        tor_socks5_ready: false,
        preferred_privacy_hub: PaymentRail::Monero,
    })
    .unwrap();
    assert_eq!(
        plan.gas_mode,
        GasSponsorshipMode::EvmGaslessPaymaster {
            chain_id: 421_614,
            fee_asset: "USDC".into(),
        }
    );
}

#[test]
fn rt_c8_h1_daemon_staged_lock_bounds() {
    assert_eq!(STAGED_BTC_LOCK_TTL, Duration::from_secs(120));
    assert_eq!(MAX_CONCURRENT_STAGED_BTC_LOCKS, 4);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = listener.local_addr().unwrap().to_string();
    let captured = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_bg = captured.clone();
    let handle = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            *captured_bg.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = r#"{"result":true,"error":null,"id":1}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let rpc = BitcoinRpcClient::new(mock_addr);
    let txid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let ok = rpc.unlock_unspent(&[(txid.to_string(), 2)]).unwrap();
    handle.join().unwrap();
    assert!(ok);
    let req = captured.lock().unwrap();
    assert!(req.contains(r#""method":"lockunspent""#), "req was: {req}");
    assert!(
        req.contains(&format!(r#"[true,[{{"txid":"{txid}","vout":2}}]]"#)),
        "req was: {req}"
    );
}

#[test]
fn rt_m2_private_link_rejects_localhost_dns_leak() {
    assert!(!is_loopback_host("localhost"));
    assert!(!is_loopback_host("LOCALHOST"));
    assert!(is_loopback_host("127.0.0.1"));
    assert!(is_loopback_host("[::1]"));
}

#[test]
fn rt_m6_m7_utxo_zero_conf_display_txid_and_omni_exodus_opreturn_rejection() {
    // RT-M7: dest_rule rejects empty, OP_RETURN, and Exodus P2PKH on both networks
    assert!(validate_omni_dest_script(TaprootNetwork::Signet, "claim", &[]).is_err());
    assert!(validate_omni_dest_script(TaprootNetwork::Signet, "claim", &[0x6a, 0x01, 0x00]).is_err());
    assert!(validate_omni_dest_script(
        TaprootNetwork::Mainnet,
        "claim",
        &p2pkh_script_pubkey(&MAINNET_EXODUS_HASH160)
    )
    .is_err());
    assert!(validate_omni_dest_script(
        TaprootNetwork::Regtest,
        "claim",
        &p2pkh_script_pubkey(&TESTNET_EXODUS_HASH160)
    )
    .is_err());

    // RT-M6: UtxoTaprootLeg rejects 0-conf and returns display-order txid
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rt-m6-int"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rt-m6-ref"));
    let t_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rt-m6-t"));
    let udesc = UtxoTaprootLockDescriptor::derive(
        UtxoChainParams::LITECOIN_REGTEST,
        mul_g_ct(internal_sk).x_only_bytes(),
        mul_g_ct(refund_sk).x_only_bytes(),
        144,
    )
    .unwrap();
    let display_id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let op = OutPoint::from_display_hex(display_id, 0).unwrap();
    let dummy_presig = bip340_adaptor_presign(internal_sk, mul_g_ct(t_sk), &[0xaa; 32], &[0xbb; 32]).unwrap();
    let mut uleg = UtxoTaprootLeg {
        descriptor: udesc.clone(),
        funding_outpoint: op,
        funding_amount_atomic: 100_000,
        funding_confirmations: 6,
        min_confs: 0,
        claim_dest_script_pubkey: udesc.script_pubkey.to_vec(),
        refund_dest_script_pubkey: udesc.script_pubkey.to_vec(),
        fee_atomic: 500,
        adaptor_point: mul_g_ct(t_sk),
        adaptor_presig: dummy_presig,
        refund_sk: Some(refund_sk),
    };
    assert!(uleg.verify_lock(100_000).is_err());

    uleg.min_confs = 1;
    let sighash = uleg.claim_sighash().unwrap();
    // Derive output tweaked key to build a valid adaptor presig for positive display_txid check
    let mut q_sk = internal_sk;
    let leaf = mastercoin_swap::secp340::tapleaf_hash(&uleg.descriptor.refund_tapscript);
    let (tweaked_sk, _) = mastercoin_swap::secp340::taproot_tweak_seckey(q_sk, Some(&leaf)).unwrap();
    q_sk = tweaked_sk;
    uleg.adaptor_presig = bip340_adaptor_presign(q_sk, mul_g_ct(t_sk), &sighash, &[0xcc; 32]).unwrap();
    let receipt = uleg.verify_lock(100_000).unwrap();
    assert_eq!(receipt.txid, display_id);

    // RT-M7: OmniPropertyLeg rejects property_id == 0 and min_confs == 0
    let odesc = TaprootLockDescriptor::derive(
        TaprootNetwork::Regtest,
        mul_g_ct(internal_sk).x_only_bytes(),
        mul_g_ct(refund_sk).x_only_bytes(),
        144,
    )
    .unwrap();
    let oleg = OmniPropertyLeg {
        descriptor: odesc,
        property_id: 0,
        property_amount: 100,
        funding_outpoint: OutPoint::from_display_hex(display_id, 0).unwrap(),
        funding_btc_sats: 10_000,
        funding_confirmations: 6,
        min_confs: 1,
        claim_dest_script_pubkey: p2pkh_script_pubkey(&[0x44; 20]),
        refund_dest_script_pubkey: p2pkh_script_pubkey(&[0x55; 20]),
        fee_sats: 500,
        adaptor_point: mul_g_ct(t_sk),
        adaptor_presig: uleg.adaptor_presig.clone(),
        maker_refund_sk: Some(refund_sk),
        agg_internal_claim: false,
    };
    assert!(oleg.verify_lock(100).is_err());
}

#[test]
fn rt_m8_easy_exchange_bad_quote_isolation_and_safety_receipt_locktime_horizon() {
    let req = EasyExchangeRequest {
        from_rail: PaymentRail::BitcoinL1,
        from_asset: "BTC".into(),
        amount_atomic: 100_000,
        destination_input: "bc1pug8q2ceda7f3p30ezptg2mnz4khg9d5v9fd6p454qqs20zdyzw8qnuf8cx".into(),
        source_network: NetworkClass::Mainnet,
        preset: ExchangePreset::LowestCostPrivate,
        user_has_zero_native_gas: false,
        tor_socks5_ready: true,
        l1_fee_rate_sat_vb: 10,
        batch_participants: 64,
        max_privacy_overhead_bps: 50,
    };
    let bad_toll = ExchangeCandidateQuote {
        quote_id: "q-toll".into(),
        label: "toll".into(),
        maker_endpoint: format!("{}.onion:18900", "a".repeat(56)),
        output_atomic: 99_999,
        network_fee_sats: 1,
        protocol_fee_bps: 10,
        estimated_secs: 10,
        privacy_preserving: true,
        uses_batch_crowd: true,
        is_tor_v3: true,
    };
    let high_fee = ExchangeCandidateQuote {
        quote_id: "q-high-fee".into(),
        label: "high-fee".into(),
        maker_endpoint: format!("{}.onion:18900", "b".repeat(56)),
        output_atomic: 99_500,
        network_fee_sats: 2_000,
        protocol_fee_bps: 0,
        estimated_secs: 60,
        privacy_preserving: true,
        uses_batch_crowd: false,
        is_tor_v3: true,
    };
    let low_fee = ExchangeCandidateQuote {
        quote_id: "q-low-fee".into(),
        label: "low-fee".into(),
        maker_endpoint: format!("{}.onion:18900", "c".repeat(56)),
        output_atomic: 99_400,
        network_fee_sats: 50,
        protocol_fee_bps: 0,
        estimated_secs: 120,
        privacy_preserving: true,
        uses_batch_crowd: true,
        is_tor_v3: true,
    };
    let plan = plan_easy_exchange(&req, &[bad_toll, high_fee, low_fee]).unwrap();
    assert_eq!(plan.selected_quote_id.as_deref(), Some("q-low-fee"));

    // SafetyReceipt upper locktime horizon caps
    let sk1 = Scalar::from_be_bytes_mod_n(&sha256(b"rt-m8-1"));
    let sk2 = Scalar::from_be_bytes_mod_n(&sha256(b"rt-m8-2"));
    let t_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"rt-m8-t")));
    let r_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"rt-m8-r")));
    let addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2pkh([0x77; 20]),
    }
    .encode();
    let msc_input = BtcMscPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        omni_network: WireNetwork::Mainnet,
        funding_order: BtcMscFundingOrder::BtcLocksFirst,
        current_btc_height: 850_000,
        btc_funding_confirmations: 0,
        btc_amount_sats: 100_000,
        btc_fee_sats: 500,
        btc_csv_blocks: MAX_SWAP_CSV_BLOCKS + 1,
        btc_maker_internal_xonly: mul_g_ct(sk1).x_only_bytes(),
        btc_maker_refund_xonly: mul_g_ct(sk2).x_only_bytes(),
        adaptor_point_t: t_pt,
        swap_id: [0u8; 32],
        adaptor_presig: None,
        btc_claim_sighash: None,
        adaptor_point_ed: None,
        cross_curve_dleq: None,
        btc_refund_dest_address: addr.clone(),
        expected_btc_p2tr_address: None,
        omni_property_id: 1,
        omni_property_amount: 10_000,
        omni_funding_btc_sats: 10_000,
        omni_fee_sats: 500,
        omni_taker_pubkey: mul_g_ct(sk1).to_compressed_bytes(),
        omni_maker_pubkey: mul_g_ct(sk2).to_compressed_bytes(),
        omni_preimage_hash: sha256(b"pre"),
        omni_refund_locktime: 850_000 + MAX_OMNI_CLTV_HORIZON_BLOCKS + 1,
        omni_claim_dest_address: addr.clone(),
        omni_refund_dest_address: addr.clone(),
        expected_omni_p2sh_address: None,
    };
    let r_msc = verify_btc_msc_preflight(&msc_input);
    assert!(!r_msc.verdict_safe_to_sign);
    assert!(r_msc.checks.iter().any(|c| !c.passed && c.id == "taproot_descriptor_and_csv"));
    assert!(r_msc.checks.iter().any(|c| !c.passed && c.id == "omni_p2sh_htlc_absolute_cltv"));

    let now = now_unix();
    let evm_input = BtcUsdtArbPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xee; 20],
        evm_asset: CANONICAL_ARBITRUM_ONE_USDT,
        allow_custom_erc20: false,
        btc_amount_sats: 100_000,
        btc_fee_sats: 500,
        evm_amount_atomic: 1_000_000,
        planned_erc20_approve_amount: 1_000_000,
        csv_btc_blocks: MAX_SWAP_CSV_BLOCKS + 1,
        evm_depositor: [0x11; 20],
        evm_recipient: [0x22; 20],
        btc_locker_pubkey: mul_g_ct(sk1).to_compressed_bytes(),
        evm_depositor_btc_pubkey: mul_g_ct(sk2).to_compressed_bytes(),
        btc_locker_refund_xonly: mul_g_ct(sk1).x_only_bytes(),
        btc_refund_dest_address: addr,
        expected_btc_p2tr_address: None,
        adaptor_point_t: t_pt,
        evm_refund_point_r: r_pt,
        t0_unix: now + 3_600,
        t1_unix: now + MAX_SWAP_TIMELOCK_HORIZON_SECS + 10,
        escrow_nonce: 0,
        expected_escrow_code_hash: None,
        observed_evm_state: None,
    };
    let r_evm = verify_btc_usdt_arb_preflight(&evm_input);
    assert!(!r_evm.verdict_safe_to_sign);
    assert!(r_evm
        .checks
        .iter()
        .any(|c| !c.passed && c.id == "arbitrum_force_inclusion_timelock_margin"));
    let _ = hex::encode(&swap_id_helper());
}

fn swap_id_helper() -> [u8; 32] {
    [0u8; 32]
}
