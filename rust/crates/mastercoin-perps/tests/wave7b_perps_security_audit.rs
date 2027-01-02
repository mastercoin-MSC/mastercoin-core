//! Wave 7B Adversarial Security Audit Regression Suite (`mastercoin-perps`).
//!
//! Covers all 7 CRITICAL/HIGH red-team findings:
//! 1. CRITICAL #1: `reduce_only` taker adverse-price vault drain & unliquidatable ghost bad debt.
//! 2. CRITICAL #2: Unbacked unrealized-PnL withdrawal & negative vault floor refused.
//! 3. HIGH #3: Per-oracle monotonic timestamp anti-replay & tight batch timestamp skew cap.
//! 4. HIGH #4: Unauthenticated 100k nonce-table exhaustion via unknown accounts/grants blocked.
//! 5. HIGH #5: O(N^2) JSON UTF-8 DoS eliminated (200 KiB JSON string parses in milliseconds).
//! 6. HIGH #6: Session key `max_order_notional` bypass via off-mark `$1` limit price blocked.
//! 7. HIGH #7: Funding rounding-direction asymmetry cannot drain `insurance_fund`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use mastercoin_perps::oracle::{
    sign_oracle_attestation, OracleQuorumConfig, OracleQuorumVerifier,
};
use mastercoin_perps::server::{
    owner_session_auth_digest, owner_withdraw_digest, session_order_digest, spawn_loopback_server,
    PerpEngineState,
};
use mastercoin_perps::{
    MarketParams, PerpMarket, Side, TimeInForce, INSURANCE_BACKSTOP_ACCOUNT, SCALE,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::{hex, Network};

fn sk(seed: u8) -> SecretKey {
    SecretKey::from_bytes([seed; 32], Network::Regtest).unwrap()
}

fn btc_market(mark_px: u64) -> PerpMarket {
    let params = MarketParams {
        symbol: "BTC-USD-PERP".to_string(),
        initial_margin_bps: 1000,    // 10% (10x)
        maintenance_margin_bps: 500, // 5%
        tick_size: 1,
        lot_size: 1,
    };
    PerpMarket::new(params, mark_px).unwrap()
}

fn post_http(addr: std::net::SocketAddr, path: &str, headers: &str, body: &str) -> String {
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    resp
}

#[test]
fn wave7b_critical1_reduce_only_adverse_price_vault_drain_blocked() {
    let mark = 100_000 * SCALE as u64; // $100,000
    let mut m = btc_market(mark);
    let a = sk(1).xonly_pubkey();
    let b = sk(2).xonly_pubkey();
    let honest = sk(3).xonly_pubkey();

    // Honest depositor puts $1,000,000 into shared vault; colluders A and B each deposit $20,000.
    m.deposit_collateral(honest, 1_000_000 * SCALE).unwrap();
    m.deposit_collateral(a, 20_000 * SCALE).unwrap();
    m.deposit_collateral(b, 20_000 * SCALE).unwrap();

    // A opens Short 1 BTC, B opens Long 1 BTC at $100,000.
    m.place_order(b, Side::Buy, mark, SCALE as u64, TimeInForce::Gtc, false)
        .unwrap();
    m.place_order(a, Side::Sell, mark, SCALE as u64, TimeInForce::Ioc, false)
        .unwrap();

    // Collusion exploit: B rests a reduce_only Ask at $10,000,000 (100x mark!)
    let absurd_px = 10_000_000 * SCALE as u64;
    m.place_order(b, Side::Sell, absurd_px, SCALE as u64, TimeInForce::Gtc, true)
        .unwrap();

    // A attempts an IOC reduce_only Buy @ $10,000,000 to transfer $9.9M of honest user funds to B!
    let (_, fills) = m
        .place_order(a, Side::Buy, absurd_px, SCALE as u64, TimeInForce::Ioc, true)
        .unwrap();
    assert!(
        fills.is_empty(),
        "CRITICAL #1: reduce_only taker must NOT fill at adverse price that pushes equity negative"
    );

    // Solvency holds and B cannot drain honest funds.
    assert!(m.check_solvency_invariant().is_ok());
    assert!(m.withdraw_collateral(b, 50_000 * SCALE).is_err());
}

#[test]
fn wave7b_critical2_blocks_unbacked_unrealized_pnl_withdrawal() {
    let mark = 100_000 * SCALE as u64;
    let mut m = btc_market(mark);
    let long = sk(10).xonly_pubkey();
    let short = sk(11).xonly_pubkey();
    let honest = sk(12).xonly_pubkey();

    m.deposit_collateral(honest, 500_000 * SCALE).unwrap();
    m.deposit_collateral(long, 20_000 * SCALE).unwrap();
    m.deposit_collateral(short, 20_000 * SCALE).unwrap();

    // Match 1 BTC @ $100,000.
    m.place_order(long, Side::Buy, mark, SCALE as u64, TimeInForce::Gtc, false)
        .unwrap();
    m.place_order(short, Side::Sell, mark, SCALE as u64, TimeInForce::Ioc, false)
        .unwrap();

    // Mark jumps +50% to $150,000 -> long has +$50,000 UNREALIZED PnL, while short only deposited $20,000!
    m.update_mark_price(150_000 * SCALE as u64).unwrap();

    // CRITICAL #2: Long must NOT be able to withdraw $35,000 (> $20,000 realized collateral)
    // out of honest depositors' vault funds!
    let err = m.withdraw_collateral(long, 35_000 * SCALE).unwrap_err();
    assert!(
        err.contains("exceeds realized collateral"),
        "expected realized-collateral cap rejection, got: {err}"
    );
    assert!(m.check_solvency_invariant().is_ok());
}

#[test]
fn wave7b_high3_oracle_rejects_cross_batch_stale_replay_and_ts_skew() {
    let o1 = sk(21);
    let o2 = sk(22);
    let o3 = sk(23);
    let cfg = OracleQuorumConfig {
        network_tag: "regtest".to_string(),
        market_symbol: "BTC-USD-PERP".to_string(),
        authorized_pubkeys: vec![o1.xonly_pubkey(), o2.xonly_pubkey(), o3.xonly_pubkey()],
        threshold: 2,
        max_staleness_secs: 120,
        max_future_drift_secs: 15,
        max_price_spread_bps: 500,
    };
    let mut verifier = OracleQuorumVerifier::new(cfg).unwrap();

    let p1 = 100_000 * SCALE as u64;
    let p2 = 101_000 * SCALE as u64;

    // Batch 1 at t=1000: O1 + O2 accepted.
    let a1_t1000 = sign_oracle_attestation(&o1, "regtest", "BTC-USD-PERP", p1, 1_000).unwrap();
    let a2_t1000 = sign_oracle_attestation(&o2, "regtest", "BTC-USD-PERP", p1, 1_000).unwrap();
    verifier
        .verify_and_aggregate(&[a1_t1000.clone(), a2_t1000], 1_000)
        .unwrap();

    // Attack A (Cross-batch replay): Replay O1's already-accepted t=1000 attestation paired with fresh O3 at t=1010!
    // Must reject because O1's per-signer timestamp did not advance (only 1 fresh signer < threshold 2).
    let a3_t1010 = sign_oracle_attestation(&o3, "regtest", "BTC-USD-PERP", p2, 1_010).unwrap();
    let err = verifier
        .verify_and_aggregate(&[a1_t1000, a3_t1010], 1_010)
        .unwrap_err();
    assert!(
        err.contains("oracle quorum not met"),
        "replayed O1 attestation must be ignored, got: {err}"
    );

    // Attack B (Wide batch timestamp skew > 30s): O1 at t=1005 and O3 at t=1060 (55s skew > 30s).
    let a1_t1005 = sign_oracle_attestation(&o1, "regtest", "BTC-USD-PERP", p1, 1_005).unwrap();
    let a3_t1060 = sign_oracle_attestation(&o3, "regtest", "BTC-USD-PERP", p2, 1_060).unwrap();
    let skew_err = verifier
        .verify_and_aggregate(&[a1_t1005, a3_t1060], 1_060)
        .unwrap_err();
    assert!(
        skew_err.contains("timestamp skew"),
        "wide batch timestamp skew must fail closed, got: {skew_err}"
    );
}

#[test]
fn wave7b_high7_funding_rounding_never_drains_insurance_fund() {
    let mark = 100_000 * SCALE as u64;
    let mut m = btc_market(mark);
    assert_eq!(m.insurance_fund, 0);

    // 1 consolidated receiver (Short 10 x 1_000 = 10_000 units) vs 10 sybil payers (Long 1_000 each)
    let receiver = sk(30).xonly_pubkey();
    m.deposit_collateral(receiver, 100_000 * SCALE).unwrap();
    for i in 1..=10u8 {
        let sybil = sk(30 + i).xonly_pubkey();
        m.deposit_collateral(sybil, 10_000 * SCALE).unwrap();
        m.place_order(receiver, Side::Sell, mark, 1_000, TimeInForce::Gtc, false)
            .unwrap();
        m.place_order(sybil, Side::Buy, mark, 1_000, TimeInForce::Ioc, false)
            .unwrap();
    }

    // Apply tiny positive funding rate (1 bps) -> previously sybil truncation drained insurance_fund negative!
    let net_delta = m.apply_funding(1).unwrap();
    assert!(
        net_delta <= 0,
        "net account delta must be <= 0 (traders never extract dust from insurance_fund), got {net_delta}"
    );
    assert!(
        m.insurance_fund >= 0,
        "insurance_fund must never go negative, got {}",
        m.insurance_fund
    );
    assert!(m.check_solvency_invariant().is_ok());
    // Also verify backstop is untouched
    assert!(!m.accounts.contains_key(&INSURANCE_BACKSTOP_ACCOUNT));
}

#[test]
fn wave7b_high4_high5_high6_server_nonce_dos_utf8_speed_and_session_notional_cap() {
    let mark = 100_000 * SCALE as u64;
    let market = btc_market(mark);
    let state = PerpEngineState::new_for_network("regtest", market, None, true)
        .unwrap()
        .with_admin_token("perps-admin-secret");
    let shared = Arc::new(Mutex::new(state));
    let srv = spawn_loopback_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&shared)).unwrap();
    let addr = srv.local_addr();

    // 1. HIGH #4: Unknown zero-deposit sybil signing /withdraw MUST NOT pollute last_owner_nonce!
    let sybil = sk(41);
    let sybil_pk = sybil.xonly_pubkey();
    let wd_digest = owner_withdraw_digest("regtest", "BTC-USD-PERP", &sybil_pk, 100, 1);
    let wd_sig = sybil.sign_bip340(&wd_digest).unwrap();
    let wd_body = format!(
        r#"{{"account_hex":"{}","amount":100,"nonce":1,"owner_sig_hex":"{}"}}"#,
        hex::encode(&sybil_pk),
        hex::encode(&wd_sig)
    );
    let wd_resp = post_http(addr, "/withdraw", "", &wd_body);
    assert!(wd_resp.contains("400 Bad Request"), "got: {wd_resp}");
    assert_eq!(
        shared.lock().unwrap().tracked_owner_nonce_count(),
        0,
        "HIGH #4: unknown account withdraw must not insert into last_owner_nonce"
    );

    // 2. HIGH #6: Session key capped at $100 cannot sell 1 BTC ($100,000 mark value) at $10 limit price!
    let owner = sk(42);
    let owner_pk = owner.xonly_pubkey();
    let session = sk(43);
    let session_pk = session.xonly_pubkey();
    let dep_body = format!(
        r#"{{"account_hex":"{}","amount":{}}}"#,
        hex::encode(&owner_pk),
        20_000 * SCALE
    );
    let dep_resp = post_http(
        addr,
        "/deposit",
        "X-Perps-Admin: perps-admin-secret\r\n",
        &dep_body,
    );
    assert!(dep_resp.starts_with("HTTP/1.1 200 OK"), "dep: {dep_resp}");

    let expires = shared.lock().unwrap().now_unix_secs() + 3600;
    let auth_digest = owner_session_auth_digest(
        "regtest",
        "BTC-USD-PERP",
        &owner_pk,
        &session_pk,
        100 * SCALE, // $100 cap!
        expires,
        1,
    );
    let auth_sig = owner.sign_bip340(&auth_digest).unwrap();
    let auth_body = format!(
        r#"{{"owner_hex":"{}","session_key_hex":"{}","max_notional":{},"expires_at":{},"nonce":1,"owner_sig_hex":"{}"}}"#,
        hex::encode(&owner_pk),
        hex::encode(&session_pk),
        100 * SCALE,
        expires,
        hex::encode(&auth_sig)
    );
    let auth_resp = post_http(addr, "/session/authorize", "", &auth_body);
    assert!(auth_resp.starts_with("HTTP/1.1 200 OK"), "auth: {auth_resp}");

    // Try placing Sell 1 BTC @ $10 (limit notional $10 <= $100, but mark notional is $100,000 >> $100!)
    let low_px = 10 * SCALE as u64;
    let ord_digest = session_order_digest(
        "regtest",
        "BTC-USD-PERP",
        &owner_pk,
        Side::Sell,
        low_px,
        SCALE as u64,
        TimeInForce::Ioc,
        false,
        1,
    );
    let ord_sig = session.sign_bip340(&ord_digest).unwrap();
    let ord_body = format!(
        r#"{{"account_hex":"{}","side":"sell","price":{},"size":{},"tif":"ioc","reduce_only":false,"session_key_hex":"{}","nonce":1,"session_sig_hex":"{}"}}"#,
        hex::encode(&owner_pk),
        low_px,
        SCALE,
        hex::encode(&session_pk),
        hex::encode(&ord_sig)
    );
    let ord_resp = post_http(addr, "/order", "", &ord_body);
    assert!(
        ord_resp.contains("403 Forbidden") && ord_resp.contains("max_order_notional"),
        "HIGH #6: off-mark $10 limit order must be evaluated at mark_price ($100k) and blocked, got: {ord_resp}"
    );

    // 3. HIGH #5: 200 KiB JSON string parses in linear time (< 2s, previously ~20+ seconds O(N^2)!)
    let big_str = "a".repeat(200_000);
    let big_body = format!(r#"{{"account_hex":"{big_str}"}}"#);
    let t0 = Instant::now();
    let big_resp = post_http(addr, "/order", "", &big_body);
    let elapsed = t0.elapsed();
    assert!(big_resp.contains("400 Bad Request"));
    assert!(
        elapsed.as_millis() < 2_000,
        "HIGH #5: 200 KiB JSON string took {:?} (expected linear-time parse)",
        elapsed
    );

    srv.shutdown();
}

#[test]
fn wave7b_qa_finding1_bankrupt_reduce_only_close_at_mark_blocked() {
    let mark = 100_000 * SCALE as u64;
    let mut m = btc_market(mark);
    let a = sk(51).xonly_pubkey();
    let b = sk(52).xonly_pubkey();
    let honest = sk(53).xonly_pubkey();

    // Honest depositor puts $1,000,000 in vault; A and B each deposit $20,000.
    m.deposit_collateral(honest, 1_000_000 * SCALE).unwrap();
    m.deposit_collateral(a, 20_000 * SCALE).unwrap();
    m.deposit_collateral(b, 20_000 * SCALE).unwrap();

    // B opens Long 1 BTC, A opens Short 1 BTC @ $100,000.
    m.place_order(b, Side::Buy, mark, SCALE as u64, TimeInForce::Gtc, false)
        .unwrap();
    m.place_order(a, Side::Sell, mark, SCALE as u64, TimeInForce::Ioc, false)
        .unwrap();

    // Mark jumps +50% to $150,000 -> A is bankrupt (equity = -$30,000), B has +$50,000 unrealized PnL.
    let new_mark = 150_000 * SCALE as u64;
    m.update_mark_price(new_mark).unwrap();

    // B rests reduce_only Sell @ $150,000; bankrupt A attempts reduce_only Buy @ $150,000.
    m.place_order(b, Side::Sell, new_mark, SCALE as u64, TimeInForce::Gtc, true)
        .unwrap();
    let (_, fills) = m
        .place_order(a, Side::Buy, new_mark, SCALE as u64, TimeInForce::Ioc, true)
        .unwrap();
    assert!(
        fills.is_empty(),
        "QA Finding #1: bankrupt account (post_eq < 0) must NOT close via reduce_only P2P matching"
    );

    // Solvency invariant still holds, B still cannot withdraw unbacked PnL, and A remains liquidatable!
    assert!(m.check_solvency_invariant().is_ok());
    assert!(m.withdraw_collateral(b, 70_000 * SCALE).is_err());
    assert!(
        m.liquidate_if_underwater(a).unwrap(),
        "bankrupt A must remain liquidatable via insurance/backstop"
    );
    assert!(m.check_solvency_invariant().is_ok());
    // Honest depositor's full $1,000,000 remains safe and withdrawable.
    m.withdraw_collateral(honest, 1_000_000 * SCALE).unwrap();
    assert!(m.check_solvency_invariant().is_ok());
}

#[test]
fn wave7b_qa_finding2_session_authorize_revoke_churn_capped_per_owner() {
    use mastercoin_perps::SessionKeyRegistry;
    let mut reg = SessionKeyRegistry::default();
    let owner = sk(60).xonly_pubkey();

    // Churn authorize + revoke up to the lifetime per-owner cap (64).
    for i in 1..=64u8 {
        let mut key = [0u8; 32];
        key[0] = i;
        key[31] = 0xAA;
        reg.authorize(owner, key, 100 * SCALE, 10_000).unwrap();
        reg.revoke(owner, key).unwrap();
    }

    // 65th distinct key from the same owner MUST fail closed, preventing 100k global table DoS.
    let mut overflow_key = [0u8; 32];
    overflow_key[0] = 65;
    overflow_key[31] = 0xAA;
    let err = reg
        .authorize(owner, overflow_key, 100 * SCALE, 10_000)
        .unwrap_err();
    assert!(
        err.contains("lifetime session keys"),
        "QA Finding #2: expected lifetime per-owner cap error, got: {err}"
    );
}

