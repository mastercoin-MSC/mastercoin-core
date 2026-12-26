//! Issue #779 PR 5 — Unified Cross-Chain Clearinghouse & Decentralized RFQ E2E + adversarial tests.

use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_swap::clearinghouse::{
    read_bounded_clearinghouse_response, AssetRef, ClearinghouseClient, ClearinghouseOrderbook,
    ClearinghouseServer, RailKind, SignedMakerQuote, MIN_MULTI_HOP_TIMELOCK_STAGGER_SECS,
};
use mastercoin_swap::dleq::{
    generate_adaptor_secret, prove_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS,
};
use mastercoin_swap::secp340::Scalar;
use mastercoin_wire::hash::sha256;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn test_clearinghouse_multi_hop_privacy_routing_and_adversarial_guards() {
    let now = now_unix();
    let arb_usdt = AssetRef::new(RailKind::Evm { chain_id: 42161 }, "mainnet", "USDT");
    let xmr = AssetRef::new(RailKind::Monero, "mainnet", "XMR");
    let btc = AssetRef::new(RailKind::BitcoinTaproot, "mainnet", "BTC");
    let sol_usdc = AssetRef::new(RailKind::Solana, "mainnet-beta", "USDC");
    let shielded_msc = AssetRef::new(RailKind::MastercoinShielded, "mainnet", "MSC");

    // Roundtrip canonical asset IDs across all rail types
    for a in [&arb_usdt, &xmr, &btc, &sol_usdc, &shielded_msc] {
        assert_eq!(AssetRef::parse_canonical(&a.canonical_id()).unwrap(), *a);
    }

    let maker1_sk = Scalar::from_be_bytes_mod_n(&sha256(b"clearing-maker-1"));
    let maker2_sk = Scalar::from_be_bytes_mod_n(&sha256(b"clearing-maker-2"));
    let maker3_sk = Scalar::from_be_bytes_mod_n(&sha256(b"clearing-maker-3"));

    // Maker 1: Arbitrum USDT -> Monero XMR (privacy hub hop 1)
    let q_arb_xmr = SignedMakerQuote::sign(
        maker1_sk,
        "maker1xyz.onion:18800",
        arb_usdt.clone(),
        xmr.clone(),
        10_000_000,       // 10 USDT
        100_000_000_000,  // 100k USDT
        5_000,            // 1 USDT (1e6) -> 0.005 XMR (5e9 piconero) => rate 5000 / 1
        1,
        9_800,
        now + 3600,
    )
    .unwrap();

    // Maker 2: Monero XMR -> Bitcoin Taproot BTC (privacy hub hop 2)
    let q_xmr_btc = SignedMakerQuote::sign(
        maker2_sk,
        "maker2xyz.onion:18800",
        xmr.clone(),
        btc.clone(),
        1_000_000_000,        // 0.001 XMR
        100_000_000_000_000,  // 100 XMR
        1,                    // 1 XMR (1e12) -> 0.002 BTC (200_000 sats) => 1 / 5_000_000
        5_000_000,
        9_900,
        now + 3600,
    )
    .unwrap();

    // Maker 3: Direct Arbitrum USDT -> Bitcoin Taproot BTC (non-privacy direct route, slightly worse rate)
    let q_direct = SignedMakerQuote::sign(
        maker3_sk,
        "maker3xyz.onion:18800",
        arb_usdt.clone(),
        btc.clone(),
        10_000_000,
        100_000_000_000,
        95, // 1000 USDT (1e9) -> 950_000 sats vs 1_000_000 sats via XMR hub
        100_000,
        8_500,
        now + 3600,
    )
    .unwrap();

    let mut book = ClearinghouseOrderbook::new();
    book.insert_quote(q_arb_xmr.clone(), now).unwrap();
    book.insert_quote(q_xmr_btc.clone(), now).unwrap();
    book.insert_quote(q_direct.clone(), now).unwrap();

    // Adversarial: tampered signature rejected
    let mut forged = q_direct.clone();
    forged.bip340_sig[0] ^= 1;
    assert!(book.insert_quote(forged, now).is_err());

    // Adversarial: non-zero protocol fee rejected
    let mut fee_quote = q_direct.clone();
    fee_quote.protocol_fee_bps = 10;
    assert!(book.insert_quote(fee_quote, now).is_err());

    // Adversarial: expired quote rejected
    let expired = SignedMakerQuote::sign(
        maker1_sk,
        "expired.onion:18800",
        arb_usdt.clone(),
        sol_usdc.clone(),
        1_000_000,
        10_000_000,
        1,
        1,
        9_000,
        now.saturating_sub(10),
    )
    .unwrap();
    assert!(book.insert_quote(expired, now).is_err());

    // Route discovery: 1,000 USDT (1_000_000_000 atomic) -> BTC
    // Expects 2-hop Arbitrum USDT -> XMR -> BTC (1,000,000 sats) ranked ABOVE direct (950,000 sats)
    let routes = book
        .find_best_routes(&arb_usdt, &btc, 1_000_000_000, now, false, true)
        .unwrap();
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].hops.len(), 2);
    assert_eq!(routes[0].output_atomic, 1_000_000);
    assert!(routes[0].privacy_preserving);
    assert!(
        routes[0].hops[0].timelock_secs
            >= routes[0].hops[1].timelock_secs + MIN_MULTI_HOP_TIMELOCK_STAGGER_SECS
    );

    // Privacy-required routing filters out non-privacy direct route
    let priv_routes = book
        .find_best_routes(&arb_usdt, &btc, 1_000_000_000, now, true, true)
        .unwrap();
    assert_eq!(priv_routes.len(), 1);
    assert!(priv_routes[0].privacy_preserving);
}

#[test]
fn test_clearinghouse_http_server_publish_route_and_dleq_clear_handshake() {
    let now = now_unix();
    let srv = ClearinghouseServer::start("127.0.0.1:0").expect("start clearinghouse server");
    let client = ClearinghouseClient::new(srv.bind_addr.clone());

    let arb_usdt = AssetRef::new(RailKind::Evm { chain_id: 42161 }, "mainnet", "USDT");
    let xmr = AssetRef::new(RailKind::Monero, "mainnet", "XMR");
    let sol_usdc = AssetRef::new(RailKind::Solana, "mainnet-beta", "USDC");

    let m1 = Scalar::from_be_bytes_mod_n(&sha256(b"http-maker-1"));
    let m2 = Scalar::from_be_bytes_mod_n(&sha256(b"http-maker-2"));

    let q1 = SignedMakerQuote::sign(
        m1,
        "m1.onion:18800",
        arb_usdt.clone(),
        xmr.clone(),
        1_000_000,
        10_000_000_000,
        5_000,
        1,
        9_500,
        now + 3600,
    )
    .unwrap();
    let q2 = SignedMakerQuote::sign(
        m2,
        "m2.onion:18800",
        xmr.clone(),
        sol_usdc.clone(),
        1_000_000_000,
        100_000_000_000_000,
        1,
        5_000,
        9_600,
        now + 3600,
    )
    .unwrap();

    assert_eq!(client.publish_quote(&q1).unwrap(), q1.quote_id);
    assert_eq!(client.publish_quote(&q2).unwrap(), q2.quote_id);

    // Discover 2-hop privacy-preserving Arbitrum USDT -> Monero XMR -> Solana USDC route!
    let (route_id, hops, out, is_priv) = client
        .request_best_route(&arb_usdt, &sol_usdc, 500_000_000, true)
        .expect("route arb->xmr->sol");
    assert_eq!(hops, 2);
    assert_eq!(out, 500_000_000);
    assert!(is_priv);

    // Bind 128-round cross-curve DLEQ proof to route_id and obtain zero-custody ClearingTicket
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let mut ctx = Vec::with_capacity(64);
    ctx.extend_from_slice(b"Mastercoin:Clearinghouse:DLEQ:v1:");
    ctx.extend_from_slice(&route_id);
    let (_ps, _pe, proof) =
        prove_cross_curve_dleq(&secret, &ctx, DEFAULT_DLEQ_ROUNDS).unwrap();

    let clearing_id = client
        .clear_route(&arb_usdt, &sol_usdc, 500_000_000, true, &t_secp, &t_ed, &proof)
        .expect("clear route");
    assert_ne!(clearing_id, [0u8; 32]);

    // Adversarial: replaying the same clearing ticket MUST be rejected (409 Conflict)
    assert!(client
        .clear_route(&arb_usdt, &sol_usdc, 500_000_000, true, &t_secp, &t_ed, &proof)
        .is_err());

    // Adversarial: DLEQ proof bound to wrong context MUST be rejected (400 Bad Request)
    let (secret2, t_secp2, t_ed2) = generate_adaptor_secret();
    let (_, _, bad_proof) =
        prove_cross_curve_dleq(&secret2, b"wrong-context", DEFAULT_DLEQ_ROUNDS).unwrap();
    assert!(client
        .clear_route(&arb_usdt, &sol_usdc, 500_000_000, true, &t_secp2, &t_ed2, &bad_proof)
        .is_err());

    // B-2 regression: publishing a better quote after /rfq/route does NOT break pinned route_id clear!
    let maker_better = Scalar::from_be_bytes_mod_n(&sha256(b"maker-better-rate"));
    let q1_better = SignedMakerQuote::sign(
        maker_better,
        "http://127.0.0.1:19999",
        arb_usdt.clone(),
        xmr.clone(),
        10_000_000,
        10_000_000_000,
        6_000, // better output rate than q1 (5_000)
        1,
        9_900,
        now + 3600,
    )
    .unwrap();
    client.publish_quote(&q1_better).unwrap();
    let (secret3, t_secp3, t_ed3) = generate_adaptor_secret();
    let (_, _, proof3) = prove_cross_curve_dleq(&secret3, &ctx, DEFAULT_DLEQ_ROUNDS).unwrap();
    let pinned_clearing = client
        .clear_pinned_route(
            &arb_usdt,
            &sol_usdc,
            500_000_000,
            true,
            Some(&route_id),
            &t_secp3,
            &t_ed3,
            &proof3,
        )
        .expect("pinned route_id clearing must still succeed even after a newer quote arrives");
    assert_ne!(pinned_clearing, clearing_id);
}

#[test]
fn test_clearinghouse_security_bounds_ticket_expiry_json_overflow_and_tor_isolation() {
    // 1. B-1a: bounded HTTP response read rejects oversized payloads
    let ok = vec![b'a'; 128];
    assert_eq!(
        read_bounded_clearinghouse_response(&ok[..], 128).unwrap().len(),
        128
    );
    let big = vec![b'a'; 129];
    assert!(read_bounded_clearinghouse_response(&big[..], 128).is_err());

    // 2. HIGH: SignedMakerQuote::from_json rejects u16/u32/u64 overflow instead of truncating to 0!
    let sk = Scalar::from_be_bytes_mod_n(&sha256(b"overflow-quote-maker"));
    let btc = AssetRef::new(RailKind::BitcoinTaproot, "mainnet", "BTC");
    let xmr = AssetRef::new(RailKind::Monero, "mainnet", "XMR");
    let q = SignedMakerQuote::sign(
        sk,
        "http://127.0.0.1:18800",
        btc.clone(),
        xmr.clone(),
        10_000,
        1_000_000,
        1,
        1,
        100,
        1_900_000_000,
    )
    .unwrap();
    let overflow_fee_json = q
        .to_json()
        .replace(r#""protocol_fee_bps":0"#, r#""protocol_fee_bps":65536"#);
    assert!(
        SignedMakerQuote::from_json(&overflow_fee_json).is_err(),
        "protocol_fee_bps=65536 must fail closed instead of wrapping to 0"
    );

    // 3. B-1b: expired clearing tickets are pruned automatically
    let mut book = ClearinghouseOrderbook::new();
    book.insert_quote(q.clone(), 1_800_000_000).unwrap();
    let routes = book
        .find_best_routes(&btc, &xmr, 100_000, 1_800_000_000, false, false)
        .unwrap();
    let (_s, ts, te) = generate_adaptor_secret();
    book.insert_verified_ticket(&routes[0], ts, te, 1_800_000_000)
        .unwrap();
    assert_eq!(book.ticket_count(), 1);
    assert_eq!(book.prune_expired_tickets(1_900_000_001), 1);
    assert_eq!(book.ticket_count(), 0);

    // 4. MEDIUM: unique per-session Tor stream isolation tokens + override
    let c1 = ClearinghouseClient::new("127.0.0.1:18800");
    let c2 = ClearinghouseClient::new("127.0.0.1:18800");
    assert_ne!(c1.isolation_token, c2.isolation_token);
    let c3 = c1.with_isolation_token("ch-swap-99");
    assert_eq!(c3.isolation_token, "ch-swap-99");
}
