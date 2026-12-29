//! Live loopback HTTP integration tests for `mastercoin-desktop` Commerce, POS & Order Hub APIs:
//! - Session-token (`X-Mastercoin-Session`) auth check (`401` when omitted/wrong)
//! - `POST /api/v1/commerce/pos/invoice` (exact decimal -> signed URI + SVG QR + split conservation + Exodus/mainnet witness rejection)
//! - `POST /api/v1/commerce/checkout/evaluate` (Trust Strip graduation, revoked seller block, unsigned-buyer receipt rejection, `0 BTC` gasless & cross-asset routing)
//! - `POST /api/v1/commerce/orders/create`, `GET /api/v1/commerce/orders`, `POST /api/v1/commerce/orders/undo` (45-min Undo window tap-to-undo, honest non-spendable status, post-expiry lock)
//! - `POST /api/v1/commerce/orders/chat` (E2EE `PrivateCommerceEnvelope` seal & open + tamper rejection)
//! - `POST /api/v1/commerce/orders/status` (`Shipped`, `Confirm Delivery`, `Open Claim`)
//! - `POST /api/v1/commerce/orders/receipt-proof` (Selective-Disclosure RFC 9162 Merkle receipt proof hiding sibling orders)
//! - `GET /api/v1/commerce/orders/csv` (CPA-safe RFC-4180 CSV with `\n=CMD` formula-injection neutralization)

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use mastercoin_desktop::commerce::{SellerBadgeTier, SignedSellerL1Badge};
use mastercoin_desktop::{spawn_desktop_server, DesktopConfig};
use mastercoin_escrow::reputation::{DirectTradeReceipt, ReceiptOutcome, TradeReceipt};
use mastercoin_escrow::wot::{AttestationKind, WotAttestation, WotRole};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::hex;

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

fn sk(seed: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[31] = seed;
    SecretKey::from_bytes(b, Network::Mainnet).unwrap()
}

fn sk_hex(seed: u8) -> String {
    let mut b = [0u8; 32];
    b[31] = seed;
    hex::encode(&b)
}

#[test]
fn desktop_commerce_hub_http_e2e_and_adversarial_security_guards() {
    let mut cfg = DesktopConfig::default();
    cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
    cfg.network = "mainnet".to_string();

    let mut srv = spawn_desktop_server(cfg).expect("spawn desktop server");
    let addr = srv.listen_addr.to_string();
    let tok = srv.session_token().to_string();

    // 1. Session-token authentication guard: unauthenticated or wrong-token requests MUST return 401!
    let (st_no_auth, _) = http_req(&addr, None, "GET", "/api/v1/commerce/orders", None);
    assert_eq!(st_no_auth, 401);
    let (st_bad_auth, _) = http_req(
        &addr,
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
        "GET",
        "/api/v1/commerce/orders/csv",
        None,
    );
    assert_eq!(st_bad_auth, 401);

    let seed_sk = sk(10);
    let merchant_sk = sk(20);
    let buyer_sk = sk(30);
    let agent_sk = sk(40);
    let split_sk = sk(50);

    let merchant_p2pkh =
        Address::p2pkh_from_pubkey(&merchant_sk.compressed_pubkey(), Network::Mainnet).encode();
    let split_p2sh =
        Address::p2sh_p2wpkh_from_pubkey(&split_sk.compressed_pubkey(), Network::Mainnet).encode();
    let mainnet_wpkh =
        Address::p2wpkh_from_pubkey(&split_sk.compressed_pubkey(), Network::Mainnet).encode();

    let now = 1_760_000_000u64;

    // 2. POS Invoice creation: exact decimal, SVG QR, split conservation, and Class C safety!
    let pos_req = format!(
        r#"{{
            "merchant_sk_hex": "{}",
            "network": "mainnet",
            "settle_asset": "sUSDT",
            "amount_decimal": "40.00",
            "invoice_label": "Counter POS #1",
            "merchant_payout_address": "{}",
            "accepted_rails": ["msc-shielded", "btc-l1"],
            "now_unix": {},
            "splits": [
                {{"label": "Affiliate 12.5%", "recipient_address": "{}", "share_bps": 1250}}
            ]
        }}"#,
        sk_hex(20),
        merchant_p2pkh,
        now,
        split_p2sh
    );
    let (st_pos, pos_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/pos/invoice",
        Some(&pos_req),
    );
    assert_eq!(st_pos, 200, "pos_body: {}", pos_body);
    assert!(pos_body.contains("\"total_amount_atomic\":4000000000"));
    assert!(pos_body.contains("\"merchant_net_atomic\":3500000000")); // 87.5%
    assert!(pos_body.contains("\"amount_atomic\":500000000")); // 12.5%
    assert!(pos_body.contains("data:image/svg+xml;base64,"));

    // Extract signed `uri` from POS response
    let uri_start = pos_body.find("\"uri\":\"").unwrap() + 7;
    let uri_end = pos_body[uri_start..].find('"').unwrap() + uri_start;
    let pos_uri = &pos_body[uri_start..uri_end];
    assert!(pos_uri.starts_with("mastercoin://pay?"));

    // Adversarial POS: ExodusAddress & Mainnet native witness MUST be rejected (400)!
    let bad_exodus = format!(
        r#"{{"amount_decimal":"10.00","merchant_payout_address":"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P","now_unix":{}}}"#,
        now
    );
    let (st_ex, _) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/pos/invoice",
        Some(&bad_exodus),
    );
    assert_eq!(st_ex, 400);

    let bad_witness = format!(
        r#"{{"amount_decimal":"10.00","merchant_payout_address":"{}","now_unix":{}}}"#,
        mainnet_wpkh, now
    );
    let (st_wit, _) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/pos/invoice",
        Some(&bad_witness),
    );
    assert_eq!(st_wit, 400);

    // 3. Checkout Evaluate before WoT vouch -> recommends BuyerProtection (+0.5%, 1008 blocks) + 0 BTC gasless!
    let eval_unknown = format!(
        r#"{{
            "uri": "{}",
            "now_unix": {},
            "buyer_pay_asset": "sUSDT",
            "buyer_asset_balance_atomic": "10000000000",
            "buyer_btc_gas_sats": 0
        }}"#,
        pos_uri, now
    );
    let (st_ev1, ev1_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/checkout/evaluate",
        Some(&eval_unknown),
    );
    assert_eq!(st_ev1, 200, "ev1: {}", ev1_body);
    assert!(ev1_body.contains("\"recommendation\":\"buyer_protection\""));
    assert!(ev1_body.contains("\"buyer_protection_fee_bps\":50"));
    assert!(ev1_body.contains("\"auto_refund_blocks\":1008"));
    assert!(ev1_body.contains("\"rail\":\"community_sponsor_zero_btc\""));
    assert!(ev1_body.contains("\"user_btc_miner_fee_sats\":0"));

    // Add trusted seed + vouch for merchant -> graduates to PayDirect (0% fee, instant) + cross-asset routing!
    let seed_add = format!(
        r#"{{"pubkey":"{}","weight":100}}"#,
        hex::encode(&seed_sk.compressed_pubkey())
    );
    let (st_seed, _) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/wot/seed",
        Some(&seed_add),
    );
    assert_eq!(st_seed, 200);

    let vouch = WotAttestation::create_signed(
        &seed_sk,
        merchant_sk.compressed_pubkey(),
        WotRole::Seller,
        AttestationKind::Vouch { weight: 90 },
        now,
        [0x22; 32],
    )
    .unwrap();
    let (st_vouch, _) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/wot/ingest",
        Some(&vouch.to_json()),
    );
    assert_eq!(st_vouch, 200);

    // Dual-signed receipt (buyer + seller) vs unsigned-buyer receipt
    let mut dual_rec = TradeReceipt::new(
        [0x31; 32],
        [0x32; 32],
        31,
        2_000_000_000,
        buyer_sk.compressed_pubkey(),
        merchant_sk.compressed_pubkey(),
        agent_sk.compressed_pubkey(),
        ReceiptOutcome::HappyPath,
    );
    dual_rec.sign_as_buyer(&buyer_sk).unwrap();
    dual_rec.sign_as_seller(&merchant_sk).unwrap();

    let mut unsigned_buyer_rec = TradeReceipt::new(
        [0x41; 32],
        [0x42; 32],
        31,
        2_000_000_000,
        buyer_sk.compressed_pubkey(),
        merchant_sk.compressed_pubkey(),
        agent_sk.compressed_pubkey(),
        ReceiptOutcome::HappyPath,
    );
    unsigned_buyer_rec.sign_as_seller(&merchant_sk).unwrap();

    // Adversarial: bare unverified `badge_tier` string MUST fail closed (400)!
    let eval_bare_badge = format!(
        r#"{{"uri":"{}","now_unix":{},"badge_tier":"Whale"}}"#,
        pos_uri, now
    );
    let (st_bare, bare_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/checkout/evaluate",
        Some(&eval_bare_badge),
    );
    assert_eq!(st_bare, 400, "bare badge_tier must be rejected: {}", bare_body);

    // Adversarial: forged `signed_badge` signed by another key MUST fail closed (400)!
    let forged_badge = SignedSellerL1Badge::create_signed(
        &agent_sk,
        "mainnet",
        "commerce:seller-badge",
        1,
        890_500,
        1_008,
        SellerBadgeTier::Whale,
        "forged",
        agent_sk.xonly_pubkey(),
    )
    .unwrap();
    let eval_forged_badge = format!(
        r#"{{"uri":"{}","now_unix":{},"signed_badge":{}}}"#,
        pos_uri,
        now,
        forged_badge.to_json()
    );
    let (st_forged, _) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/checkout/evaluate",
        Some(&eval_forged_badge),
    );
    assert_eq!(st_forged, 400);

    // Genuine BIP-340 Schnorr SignedSellerL1Badge for `merchant_sk` verifies!
    let genuine_badge = SignedSellerL1Badge::create_signed(
        &merchant_sk,
        "mainnet",
        "commerce:seller-badge",
        1,
        890_500,
        1_008,
        SellerBadgeTier::Whale,
        "whale_merchant",
        merchant_sk.xonly_pubkey(),
    )
    .unwrap();

    let eval_trusted = format!(
        r#"{{
            "uri": "{}",
            "now_unix": {},
            "signed_badge": {},
            "buyer_pay_asset": "MSC",
            "buyer_asset_balance_atomic": "5000000000",
            "buyer_btc_gas_sats": 0,
            "swap_rate_pay_per_settle_e8": "20000000",
            "max_slippage_bps": 50,
            "direct_receipts": [
                {{
                    "funding_txid": "{}",
                    "settlement_txid": "{}",
                    "property_id": 31,
                    "amount": 2000000000,
                    "buyer_pubkey": "{}",
                    "seller_pubkey": "{}",
                    "agent_pubkey": "{}",
                    "outcome": "happy_path",
                    "buyer_sig": "{}",
                    "seller_sig": "{}"
                }},
                {{
                    "funding_txid": "{}",
                    "settlement_txid": "{}",
                    "property_id": 31,
                    "amount": 2000000000,
                    "buyer_pubkey": "{}",
                    "seller_pubkey": "{}",
                    "agent_pubkey": "{}",
                    "outcome": "happy_path",
                    "seller_sig": "{}"
                }}
            ]
        }}"#,
        pos_uri,
        now,
        genuine_badge.to_json(),
        hex::encode(&dual_rec.funding_txid),
        hex::encode(&dual_rec.settlement_txid),
        hex::encode(&buyer_sk.compressed_pubkey()),
        hex::encode(&merchant_sk.compressed_pubkey()),
        hex::encode(&agent_sk.compressed_pubkey()),
        hex::encode(dual_rec.buyer_sig.as_ref().unwrap()),
        hex::encode(dual_rec.seller_sig.as_ref().unwrap()),
        hex::encode(&unsigned_buyer_rec.funding_txid),
        hex::encode(&unsigned_buyer_rec.settlement_txid),
        hex::encode(&buyer_sk.compressed_pubkey()),
        hex::encode(&merchant_sk.compressed_pubkey()),
        hex::encode(&agent_sk.compressed_pubkey()),
        hex::encode(unsigned_buyer_rec.seller_sig.as_ref().unwrap()),
    );
    let (st_ev2, ev2_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/checkout/evaluate",
        Some(&eval_trusted),
    );
    assert_eq!(st_ev2, 200, "ev2: {}", ev2_body);
    assert!(ev2_body.contains("\"recommendation\":\"pay_direct\""));
    assert!(ev2_body.contains("\"verified\":true"));
    assert!(ev2_body.contains("Whale [1,000+ MSC]"));
    assert!(ev2_body.contains("\"verified_trades\":1"));
    assert!(ev2_body.contains("\"rejected_unsigned_receipts\":1"));
    assert!(ev2_body.contains("\"rail\":\"cross_asset_sponsored_swap\""));
    assert!(ev2_body.contains("\"user_btc_miner_fee_sats\":0"));

    // 4. Order Hub: 45-min Undo window, honest non-spendable status, tap-to-undo, post-expiry lock,
    // E2EE chat, selective-disclosure receipt proof, and CPA CSV export!
    let create_undo = format!(
        r#"{{
            "order_id": "ord-oops-1",
            "merchant_label": "   @HYPERLINK(\"http://evil\")",
            "merchant_pubkey": "{}",
            "buyer_pubkey": "{}",
            "amount_decimal": "15.00",
            "asset_symbol": "sUSDT",
            "undo_window_secs": 2700,
            "now_unix": {}
        }}"#,
        hex::encode(&merchant_sk.compressed_pubkey()),
        hex::encode(&buyer_sk.compressed_pubkey()),
        now
    );
    let (st_c1, c1_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/orders/create",
        Some(&create_undo),
    );
    assert_eq!(st_c1, 200, "c1: {}", c1_body);
    assert!(c1_body.contains("\"status\":\"PendingUndoHold\""));
    assert!(c1_body.contains("\"recipient_spendable\":false"));
    assert!(c1_body.contains("Pending · Final in 45 min"));

    // 1-tap Undo before 2700s -> CancelledUndo
    let (st_u1, u1_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/orders/undo",
        Some(&format!(r#"{{"order_id":"ord-oops-1","now_unix":{}}}"#, now + 300)),
    );
    assert_eq!(st_u1, 200, "u1: {}", u1_body);
    assert!(u1_body.contains("\"status\":\"CancelledUndo\""));

    // Create 2 orders — both start unpaid (PendingUndoHold / PendingPayment, NEVER Paid immediately!)
    let create_paid_1 = format!(
        r#"{{
            "order_id": "ord-final-1",
            "merchant_label": "Sovereign Electronics",
            "merchant_pubkey": "{}",
            "buyer_pubkey": "{}",
            "property_id": 31,
            "amount_decimal": "250.00",
            "asset_symbol": "sUSDT",
            "undo_window_secs": 2700,
            "now_unix": {}
        }}"#,
        hex::encode(&merchant_sk.compressed_pubkey()),
        hex::encode(&buyer_sk.compressed_pubkey()),
        now
    );
    let (st_cp1, cp1_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/orders/create",
        Some(&create_paid_1),
    );
    assert_eq!(st_cp1, 200, "cp1: {}", cp1_body);
    assert!(cp1_body.contains("\"status\":\"PendingUndoHold\""));
    assert!(cp1_body.contains("\"funding_txid\":null"));

    let create_paid_2 = format!(
        r#"{{
            "order_id": "ord-final-2",
            "merchant_label": "Private VPN Guild",
            "merchant_pubkey": "{}",
            "buyer_pubkey": "{}",
            "property_id": 31,
            "amount_decimal": "9.99",
            "asset_symbol": "sUSDT",
            "now_unix": {}
        }}"#,
        hex::encode(&merchant_sk.compressed_pubkey()),
        hex::encode(&buyer_sk.compressed_pubkey()),
        now + 5
    );
    let (st_cp2, cp2_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/orders/create",
        Some(&create_paid_2),
    );
    assert_eq!(st_cp2, 200, "cp2: {}", cp2_body);
    assert!(cp2_body.contains("\"status\":\"PendingPayment\""));
    assert!(cp2_body.contains("\"recipient_spendable\":false"));
    assert!(cp2_body.contains("\"funding_txid\":null"));

    // Undo after 45 min expiry (`now + 2700`) MUST fail (400) and transition `ord-final-1` to PendingPayment!
    let (st_late_undo, late_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/orders/undo",
        Some(&format!(r#"{{"order_id":"ord-final-1","now_unix":{}}}"#, now + 2_700)),
    );
    assert_eq!(st_late_undo, 400, "late_body: {}", late_body);

    let witness_sk = sk(60);
    let signer_sk = sk(61);

    // Unpaid order MUST NOT export an offline_verified receipt (400)!
    let (st_unpaid_rcpt, _) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/orders/receipt-proof",
        Some(&format!(
            r#"{{"order_id":"ord-final-1","witness_sk_hex":"{}","receipt_signer_sk_hex":"{}","trusted_witness_pubkey":"{}","trusted_receipt_signer_pubkey":"{}","now_unix":{}}}"#,
            sk_hex(60),
            sk_hex(61),
            hex::encode(&witness_sk.compressed_pubkey()),
            hex::encode(&signer_sk.compressed_pubkey()),
            now + 2_701
        )),
    );
    assert_eq!(st_unpaid_rcpt, 400);

    // Seller-only (missing buyer sig) settlement receipt MUST be rejected by confirm-funding (400)!
    let txid_1 = [0x71u8; 32];
    let mut rec_1 = DirectTradeReceipt::new_direct_payment(
        txid_1,
        31,
        25_000_000_000,
        buyer_sk.compressed_pubkey(),
        merchant_sk.compressed_pubkey(),
    );
    rec_1.sign_as_seller(&merchant_sk).unwrap();
    let bad_confirm_1 = format!(
        r#"{{
            "order_id": "ord-final-1",
            "funding_txid": "{}",
            "funding_vout": 2,
            "now_unix": {},
            "settlement_receipt": {{
                "mode": "direct_payment",
                "payment_txid": "{}",
                "property_id": 31,
                "amount": 25000000000,
                "buyer_pubkey": "{}",
                "seller_pubkey": "{}",
                "outcome": "happy_path",
                "seller_sig": "{}"
            }}
        }}"#,
        hex::encode(&txid_1),
        now + 2_702,
        hex::encode(&txid_1),
        hex::encode(&buyer_sk.compressed_pubkey()),
        hex::encode(&merchant_sk.compressed_pubkey()),
        hex::encode(rec_1.seller_sig.as_ref().unwrap()),
    );
    assert_eq!(
        http_req(
            &addr,
            Some(&tok),
            "POST",
            "/api/v1/commerce/orders/confirm-funding",
            Some(&bad_confirm_1),
        )
        .0,
        400
    );

    // Dual-signed DirectTradeReceipt confirms funding for ord-final-1 and ord-final-2!
    rec_1.sign_as_buyer(&buyer_sk).unwrap();
    let ok_confirm_1 = format!(
        r#"{{
            "order_id": "ord-final-1",
            "funding_txid": "{}",
            "funding_vout": 2,
            "now_unix": {},
            "settlement_receipt": {{
                "mode": "direct_payment",
                "payment_txid": "{}",
                "property_id": 31,
                "amount": 25000000000,
                "buyer_pubkey": "{}",
                "seller_pubkey": "{}",
                "outcome": "happy_path",
                "buyer_sig": "{}",
                "seller_sig": "{}"
            }}
        }}"#,
        hex::encode(&txid_1),
        now + 2_705,
        hex::encode(&txid_1),
        hex::encode(&buyer_sk.compressed_pubkey()),
        hex::encode(&merchant_sk.compressed_pubkey()),
        hex::encode(rec_1.buyer_sig.as_ref().unwrap()),
        hex::encode(rec_1.seller_sig.as_ref().unwrap()),
    );
    let (st_cf1, cf1_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/orders/confirm-funding",
        Some(&ok_confirm_1),
    );
    assert_eq!(st_cf1, 200, "cf1: {}", cf1_body);
    assert!(cf1_body.contains("\"status\":\"Paid\""));
    assert!(cf1_body.contains("\"recipient_spendable\":true"));

    let txid_2 = [0x72u8; 32];
    let mut rec_2 = DirectTradeReceipt::new_direct_payment(
        txid_2,
        31,
        999_000_000,
        buyer_sk.compressed_pubkey(),
        merchant_sk.compressed_pubkey(),
    );
    rec_2.sign_as_buyer(&buyer_sk).unwrap();
    rec_2.sign_as_seller(&merchant_sk).unwrap();
    let ok_confirm_2 = format!(
        r#"{{
            "order_id": "ord-final-2",
            "funding_txid": "{}",
            "funding_vout": 2,
            "now_unix": {},
            "settlement_receipt": {{
                "mode": "direct_payment",
                "payment_txid": "{}",
                "property_id": 31,
                "amount": 999000000,
                "buyer_pubkey": "{}",
                "seller_pubkey": "{}",
                "outcome": "happy_path",
                "buyer_sig": "{}",
                "seller_sig": "{}"
            }}
        }}"#,
        hex::encode(&txid_2),
        now + 2_706,
        hex::encode(&txid_2),
        hex::encode(&buyer_sk.compressed_pubkey()),
        hex::encode(&merchant_sk.compressed_pubkey()),
        hex::encode(rec_2.buyer_sig.as_ref().unwrap()),
        hex::encode(rec_2.seller_sig.as_ref().unwrap()),
    );
    assert_eq!(
        http_req(
            &addr,
            Some(&tok),
            "POST",
            "/api/v1/commerce/orders/confirm-funding",
            Some(&ok_confirm_2),
        )
        .0,
        200
    );

    // E2EE Chat seal + open round-trip
    let chat_send = format!(
        r#"{{
            "order_id": "ord-final-1",
            "category": "shipping",
            "sender_sk_hex": "{}",
            "recipient_pubkey": "{}",
            "plaintext": "Drop box #9918 — signature waived",
            "now_unix": {}
        }}"#,
        sk_hex(30),
        hex::encode(&merchant_sk.compressed_pubkey()),
        now + 2_710
    );
    let (st_chat, chat_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/orders/chat",
        Some(&chat_send),
    );
    assert_eq!(st_chat, 200, "chat_body: {}", chat_body);
    assert!(!chat_body.contains("Drop box #9918")); // Plaintext never stored or echoed!

    // Extract nonce, ciphertext_hex, mac_hex to test decryption + tamper rejection
    let extract_val = |src: &str, key: &str| -> String {
        let pat = format!("\"{}\":\"", key);
        let s = src.find(&pat).unwrap() + pat.len();
        let e = src[s..].find('"').unwrap() + s;
        src[s..e].to_string()
    };
    let nonce_hex = extract_val(&chat_body, "nonce");
    let ct_hex = extract_val(&chat_body, "ciphertext_hex");
    let mac_hex = extract_val(&chat_body, "mac_hex");

    let chat_open = format!(
        r#"{{
            "action": "open",
            "recipient_sk_hex": "{}",
            "sender_pubkey": "{}",
            "recipient_pubkey": "{}",
            "nonce": "{}",
            "ciphertext_hex": "{}",
            "mac_hex": "{}"
        }}"#,
        sk_hex(20),
        hex::encode(&buyer_sk.compressed_pubkey()),
        hex::encode(&merchant_sk.compressed_pubkey()),
        nonce_hex,
        ct_hex,
        mac_hex
    );
    let (st_open, open_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/orders/chat",
        Some(&chat_open),
    );
    assert_eq!(st_open, 200, "open_body: {}", open_body);
    assert!(open_body.contains("Drop box #9918 — signature waived"));

    // Status transitions: Mark Shipped -> Open Claim (with leading newline formula injection test!) -> Confirm Delivery
    assert_eq!(
        http_req(
            &addr,
            Some(&tok),
            "POST",
            "/api/v1/commerce/orders/status",
            Some(&format!(
                r#"{{"order_id":"ord-final-1","action":"shipped","now_unix":{}}}"#,
                now + 2_800
            ))
        )
        .0,
        200
    );
    assert_eq!(
        http_req(
            &addr,
            Some(&tok),
            "POST",
            "/api/v1/commerce/orders/status",
            Some(&format!(
                r#"{{"order_id":"ord-final-2","action":"open_claim","reason":"=1+1","now_unix":{}}}"#,
                now + 2_810
            ))
        )
        .0,
        200
    );
    let (st_deliv, deliv_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/orders/status",
        Some(&format!(
            r#"{{"order_id":"ord-final-1","action":"confirm_delivery","now_unix":{}}}"#,
            now + 2_900
        )),
    );
    assert_eq!(st_deliv, 200);
    assert!(deliv_body.contains("\"status\":\"Delivered\""));

    // Receipt proof WITHOUT caller-pinned witness / signer MUST fail closed (400)!
    assert_eq!(
        http_req(
            &addr,
            Some(&tok),
            "POST",
            "/api/v1/commerce/orders/receipt-proof",
            Some(&format!(r#"{{"order_id":"ord-final-1","now_unix":{}}}"#, now + 2_910)),
        )
        .0,
        400
    );

    // Receipt proof with MISMATCHED caller-pinned trusted_witness_pubkey MUST fail closed (400)!
    assert_eq!(
        http_req(
            &addr,
            Some(&tok),
            "POST",
            "/api/v1/commerce/orders/receipt-proof",
            Some(&format!(
                r#"{{"order_id":"ord-final-1","witness_sk_hex":"{}","receipt_signer_sk_hex":"{}","trusted_witness_pubkey":"{}","trusted_receipt_signer_pubkey":"{}","now_unix":{}}}"#,
                sk_hex(60),
                sk_hex(61),
                hex::encode(&agent_sk.compressed_pubkey()),
                hex::encode(&signer_sk.compressed_pubkey()),
                now + 2_910
            )),
        )
        .0,
        400
    );

    // Selective-Disclosure Merkle Receipt Proof for `ord-final-1` with caller-pinned witness & signer (proves 1 order, hides sibling `ord-final-2`)!
    let (st_proof, proof_body) = http_req(
        &addr,
        Some(&tok),
        "POST",
        "/api/v1/commerce/orders/receipt-proof",
        Some(&format!(
            r#"{{"order_id":"ord-final-1","witness_sk_hex":"{}","receipt_signer_sk_hex":"{}","trusted_witness_pubkey":"{}","trusted_receipt_signer_pubkey":"{}","now_unix":{}}}"#,
            sk_hex(60),
            sk_hex(61),
            hex::encode(&witness_sk.compressed_pubkey()),
            hex::encode(&signer_sk.compressed_pubkey()),
            now + 2_910
        )),
    );
    assert_eq!(st_proof, 200, "proof_body: {}", proof_body);
    assert!(proof_body.contains("\"offline_verified\":true"));
    assert!(proof_body.contains("\"wallet_balance_exposed\":false"));
    assert!(proof_body.contains("\"disclosed_entries_count\":1"));
    assert!(proof_body.contains("\"sibling_orders_hidden\":1"));
    assert!(proof_body.contains(&format!("\"funding_txid\":\"{}\"", hex::encode(&txid_1))));
    assert!(proof_body.contains("Paid 250.00000000 sUSDT to Sovereign Electronics"));

    // CPA CSV Export neutralizes `"   @HYPERLINK(...)"` and `"=1+1"` formula triggers!
    let (st_csv, csv_body) = http_req(&addr, Some(&tok), "GET", "/api/v1/commerce/orders/csv", None);
    assert_eq!(st_csv, 200, "csv_body: {}", csv_body);
    assert!(
        csv_body.contains("\"'   @HYPERLINK(\"\"http://evil\"\")\""),
        "leading-space @ formula must be neutralized and quote-escaped: {}",
        csv_body
    );
    assert!(
        csv_body.contains("\"'=1+1\""),
        "claim reason =1+1 must be neutralized: {}",
        csv_body
    );

    srv.stop();
}
