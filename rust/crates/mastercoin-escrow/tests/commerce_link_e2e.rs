//! E2E & adversarial tests for Signed P2P Commerce Links (direct-pay invoices and
//! signed escrow-terms advertisements), ISO/IEC 18004 QR Code generation, and
//! Sovereign Bootstrap (`commerce_link`).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use mastercoin_escrow::commerce_link::{
    generate_sovereign_bootstrap_plan, is_socks5_endpoint, AdvertisedEscrowTerms,
    CommerceLinkKind, CommercePaymentLink, QrCode, ESCROW_TIMEOUT_MAX_BLOCKS,
    ESCROW_TIMEOUT_MIN_BLOCKS,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::Network;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

/// Recompute the trailing `&cs=` checksum for a tampered URI body, so parser
/// tests reach the parameter checks instead of failing on the checksum alone.
fn with_valid_checksum(body_without_cs: &str) -> String {
    let mut pre = b"Mastercoin:CommerceLinkCS:v1\0".to_vec();
    pre.extend_from_slice(body_without_cs.as_bytes());
    let h = sha256(&pre);
    format!("{body_without_cs}&cs={}", hex::encode(&h[0..4]))
}

fn strip_checksum(uri: &str) -> &str {
    uri.rsplit_once("&cs=").expect("uri has &cs=").0
}

fn test_keys() -> (SecretKey, SecretKey) {
    (
        SecretKey::from_bytes(sha256(b"merchant-seller-sk"), Network::Mainnet).unwrap(),
        SecretKey::from_bytes(sha256(b"wot-trusted-arbiter-sk"), Network::Mainnet).unwrap(),
    )
}

fn signed_pay_link(seller_sk: &SecretKey) -> CommercePaymentLink {
    let mut link = CommercePaymentLink {
        kind: CommerceLinkKind::DirectPay,
        seller_pubkey: seller_sk.compressed_pubkey(),
        settle_asset: "sUSDT".into(),
        amount_atomic: 250_000_000,
        network: "mainnet".into(),
        accepted_rails: vec!["btc-ln".into(), "arb-usdc".into(), "xmr".into()],
        private_onion: Some(format!("{}.onion:18900", "m".repeat(56))),
        memo_hash: Some(sha256(b"order-#42-hardware-wallet")),
        expires_at_unix: 1_800_000_000,
        escrow_terms: None,
        signature: Vec::new(),
    };
    link.sign(seller_sk).expect("sign pay link");
    link
}

fn escrow_terms_link(
    seller_sk: &SecretKey,
    arbiter_sk: &SecretKey,
    timeout_blocks: u32,
) -> CommercePaymentLink {
    CommercePaymentLink {
        kind: CommerceLinkKind::EscrowTermsAdvertisement,
        seller_pubkey: seller_sk.compressed_pubkey(),
        settle_asset: "MSC".into(),
        amount_atomic: 1_000_000_000,
        network: "mainnet".into(),
        accepted_rails: vec!["btc-ln".into(), "xmr".into()],
        private_onion: None,
        memo_hash: None,
        expires_at_unix: 1_800_000_000,
        escrow_terms: Some(AdvertisedEscrowTerms {
            arbiter_pubkey: arbiter_sk.compressed_pubkey(),
            timeout_blocks,
            arbiter_fee_bps: 100,
        }),
        signature: Vec::new(),
    }
}

#[test]
fn test_signed_p2p_pay_and_escrow_links_roundtrip_and_adversarial() {
    let seller_sk = SecretKey::from_bytes(sha256(b"merchant-seller-sk"), Network::Mainnet).unwrap();
    let arbiter_sk =
        SecretKey::from_bytes(sha256(b"wot-trusted-arbiter-sk"), Network::Mainnet).unwrap();
    let v3_onion = format!("{}.onion:18900", "m".repeat(56));

    // 1. Direct P2P private invoice (`mastercoin://pay?...`)
    let mut pay_link = CommercePaymentLink {
        kind: CommerceLinkKind::DirectPay,
        seller_pubkey: seller_sk.compressed_pubkey(),
        settle_asset: "sUSDT".into(),
        amount_atomic: 250_000_000,
        network: "mainnet".into(),
        accepted_rails: vec!["btc-ln".into(), "arb-usdc".into(), "xmr".into()],
        private_onion: Some(v3_onion.clone()),
        memo_hash: Some(sha256(b"order-#42-hardware-wallet")),
        expires_at_unix: 1_800_000_000,
        escrow_terms: None,
        signature: Vec::new(),
    };
    pay_link.sign(&seller_sk).expect("sign pay link");
    let pay_uri = pay_link.to_uri().expect("encode pay uri");
    assert!(pay_uri.starts_with("mastercoin://pay?pk="));

    let parsed_pay =
        CommercePaymentLink::parse_and_verify_uri(&pay_uri, 1_799_000_000).expect("verify pay uri");
    assert_eq!(parsed_pay, pay_link);

    // 2. Signed advertisement of proposed escrow terms (`mastercoin://escrow?...`).
    // This link alone creates no escrow, funding output, release, or refund.
    let mut escrow_link = CommercePaymentLink {
        kind: CommerceLinkKind::EscrowTermsAdvertisement,
        seller_pubkey: seller_sk.compressed_pubkey(),
        settle_asset: "MSC".into(),
        amount_atomic: 1_000_000_000,
        network: "mainnet".into(),
        accepted_rails: vec!["btc-ln".into(), "xmr".into(), "msc-shielded".into()],
        private_onion: Some(v3_onion),
        memo_hash: None,
        expires_at_unix: 1_800_000_000,
        escrow_terms: Some(AdvertisedEscrowTerms {
            arbiter_pubkey: arbiter_sk.compressed_pubkey(),
            timeout_blocks: 144,
            arbiter_fee_bps: 100, // 1%
        }),
        signature: Vec::new(),
    };
    escrow_link.sign(&seller_sk).expect("sign escrow link");
    let escrow_uri = escrow_link.to_uri().expect("encode escrow uri");
    assert!(escrow_uri.starts_with("mastercoin://escrow?pk="));

    let parsed_escrow = CommercePaymentLink::parse_and_verify_uri(&escrow_uri, 1_799_000_000)
        .expect("verify escrow uri");
    assert_eq!(parsed_escrow, escrow_link);

    // 3. Adversarial: expired link MUST fail verification
    assert!(CommercePaymentLink::parse_and_verify_uri(&pay_uri, 1_800_000_001).is_err());

    // 4. Adversarial: tampering with amount breaks checksum & signature immediately!
    let tampered = pay_uri.replace("amt=250000000", "amt=999000000");
    assert!(CommercePaymentLink::parse_and_verify_uri(&tampered, 1_799_000_000).is_err());

    // 4b. Adversarial: forged signature (re-encoded with valid checksum!) MUST fail ECDSA verification!
    let mut forged = pay_link.clone();
    forged.amount_atomic = 999_000_000; // keeps old signature from 250_000_000
    let forged_uri = forged.to_uri().unwrap();
    assert!(CommercePaymentLink::parse_and_verify_uri(&forged_uri, 1_799_000_000).is_err());

    // 5. Adversarial: clearnet IP in private_onion MUST be rejected fail-closed!
    let mut bad_onion = pay_link.clone();
    bad_onion.private_onion = Some("93.184.216.34:18900".into());
    assert!(bad_onion.sign(&seller_sk).is_err());
}

#[test]
fn test_iso18004_qr_code_generation_terminal_svg_and_sovereign_bootstrap() {
    // Use a real signed commerce URI (several hundred bytes), not a short
    // look-alike string: real links need a version well past V10.
    let (seller_sk, _) = test_keys();
    let sample_uri = signed_pay_link(&seller_sk).to_uri().expect("encode pay uri");
    let qr = QrCode::encode_byte_m(sample_uri.as_bytes()).expect("encode QR for real commerce URI");

    assert!(qr.version > 10, "real commerce URI needs V11+, got V{}", qr.version);
    assert_eq!(qr.size, 17 + 4 * (qr.version as usize));
    assert_eq!(qr.modules.len(), qr.size * qr.size);

    // Verify all 3 finder patterns have solid 3x3 dark cores and white 5x5 inner borders!
    for &(fx, fy) in &[(0usize, 0usize), (qr.size - 7, 0), (0, qr.size - 7)] {
        assert!(qr.get(fx, fy));
        assert!(qr.get(fx + 3, fy + 3));
        assert!(!qr.get(fx + 1, fy + 1));
    }
    // Verify fixed dark module at (8, size - 8)
    assert!(qr.get(8, qr.size - 8));

    // Verify terminal UTF-8 and SVG outputs render cleanly
    let term = qr.render_terminal_utf8();
    assert!(term.contains('█') && term.contains('▀') && term.contains('▄'));
    let svg = qr.render_svg(4);
    assert!(svg.starts_with("<svg ") && svg.ends_with("</svg>") && svg.contains("<rect "));

    // Sovereign bootstrap generates ready-to-paste torrc hidden service snippet.
    // The hidden service listens on the private-link port (18900) and forwards to
    // the upstream loopback service (18800) -- not to itself (B1).
    let boot = generate_sovereign_bootstrap_plan("/var/lib/mastercoin", 18900, 18800, 10)
        .expect("bootstrap plan");
    assert!(boot.torrc_hidden_service_snippet.contains("HiddenServiceVersion 3"));
    assert!(boot
        .torrc_hidden_service_snippet
        .contains("HiddenServicePort 18900 127.0.0.1:18800"));
    assert_eq!(boot.private_link_port, 18900);
    assert_eq!(boot.upstream_loopback_port, 18800);
}

#[test]
fn test_uri_parser_fails_closed_on_cross_kind_duplicate_and_empty_rail() {
    let (seller_sk, arbiter_sk) = test_keys();
    let pay_link = signed_pay_link(&seller_sk);
    let pay_uri = pay_link.to_uri().expect("encode pay uri");
    let body = strip_checksum(&pay_uri).to_string();
    // Sanity: the untouched link still verifies.
    assert!(CommercePaymentLink::parse_and_verify_uri(&pay_uri, 1_799_000_000).is_ok());

    // B3a: escrow-terms params on a pay link must be rejected, not silently
    // discarded. The signature covers no escrow terms, so a discarding parser
    // would accept this re-checksummed URI as the same signed pay link.
    let arb_hex = hex::encode(&arbiter_sk.compressed_pubkey());
    for extra in [
        format!("&arb={arb_hex}"),
        "&to=144".to_string(),
        "&fee=100".to_string(),
        format!("&arb={arb_hex}&to=144&fee=100"),
    ] {
        let attack = with_valid_checksum(&format!("{body}{extra}"));
        assert!(
            CommercePaymentLink::parse_and_verify_uri(&attack, 1_799_000_000).is_err(),
            "pay link carrying '{extra}' must be rejected"
        );
    }

    // B3b: duplicate query keys must be rejected, even when the duplicated
    // value is identical (last-win parsing would verify this URI unchanged).
    for extra in ["&amt=250000000", "&net=mainnet", "&exp=1800000000"] {
        let attack = with_valid_checksum(&format!("{body}{extra}"));
        assert!(
            CommercePaymentLink::parse_and_verify_uri(&attack, 1_799_000_000).is_err(),
            "duplicate key in '{extra}' must be rejected"
        );
    }

    // B3c: empty rail segments must be rejected. Filtering them out would
    // recover exactly the signed rail list, so these would verify if the
    // parser dropped empties instead of failing closed.
    for bad_rails in ["btc-ln,,arb-usdc,xmr", "btc-ln,arb-usdc,xmr,", ",btc-ln,arb-usdc,xmr"] {
        let attacked_body = body.replace("btc-ln,arb-usdc,xmr", bad_rails);
        assert_ne!(attacked_body, body);
        let attack = with_valid_checksum(&attacked_body);
        assert!(
            CommercePaymentLink::parse_and_verify_uri(&attack, 1_799_000_000).is_err(),
            "rails '{bad_rails}' must be rejected"
        );
    }
}

#[test]
fn test_advertised_escrow_timeout_is_bounded() {
    let (seller_sk, arbiter_sk) = test_keys();

    // B2: a timeout of 1 block or u32::MAX (and anything outside the advertised
    // bounds) must be refused at signing/validation time.
    for bad in [0u32, 1, ESCROW_TIMEOUT_MIN_BLOCKS - 1, ESCROW_TIMEOUT_MAX_BLOCKS + 1, u32::MAX] {
        let mut link = escrow_terms_link(&seller_sk, &arbiter_sk, bad);
        assert!(link.sign(&seller_sk).is_err(), "timeout_blocks={bad} must be rejected");
        assert!(link.validate_fields().is_err());
    }

    // The boundary values themselves remain valid and round-trip.
    for good in [ESCROW_TIMEOUT_MIN_BLOCKS, 144, ESCROW_TIMEOUT_MAX_BLOCKS] {
        let mut link = escrow_terms_link(&seller_sk, &arbiter_sk, good);
        link.sign(&seller_sk).expect("sign in-bounds advertisement");
        let uri = link.to_uri().expect("encode advertisement");
        let parsed = CommercePaymentLink::parse_and_verify_uri(&uri, 1_799_000_000)
            .expect("verify advertisement");
        assert_eq!(parsed, link);
        assert_eq!(
            parsed.escrow_terms.expect("terms present").timeout_blocks,
            good
        );
    }
}

#[test]
fn test_bootstrap_rejects_torrc_injection_zero_ports_and_non_socks_listeners() {
    // B4a: a newline (or CR / quote / whitespace / comment marker) in data_dir
    // would inject arbitrary torrc directives and must be refused.
    for bad_dir in [
        "/var/lib/mastercoin\nHiddenServicePort 1 127.0.0.1:1",
        "/var/lib/mastercoin\rHiddenServiceDir /tmp/evil",
        "/var/lib/master coin",
        "/var/lib/\"mastercoin",
        "/var/lib/mastercoin#x",
        "",
    ] {
        assert!(
            generate_sovereign_bootstrap_plan(bad_dir, 18900, 18800, 10).is_err(),
            "data_dir {bad_dir:?} must be rejected"
        );
    }

    // B4b: port 0 is never a usable hidden-service or upstream port.
    assert!(generate_sovereign_bootstrap_plan("/var/lib/mastercoin", 0, 18800, 10).is_err());
    assert!(generate_sovereign_bootstrap_plan("/var/lib/mastercoin", 18900, 0, 10).is_err());
    assert!(generate_sovereign_bootstrap_plan("/var/lib/mastercoin", 0, 0, 10).is_err());

    // B4c: a listener that answers with non-SOCKS5 bytes is not Tor SOCKS5,
    // even though a bare TCP connect to it succeeds. Sandboxes that forbid
    // binding loopback sockets skip only this network part; the greeting logic
    // itself is covered without sockets by the `commerce_link` unit tests.
    let http_listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => listener,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
        Err(e) => panic!("bind fake listener: {e}"),
    };
    let http_addr = http_listener.local_addr().unwrap();
    let http_thread = thread::spawn(move || {
        if let Ok((mut stream, _)) = http_listener.accept() {
            let mut buf = [0u8; 3];
            let _ = stream.read_exact(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
        }
    });
    assert!(!is_socks5_endpoint(http_addr, 2_000));
    http_thread.join().expect("fake listener thread");

    // Positive control: a listener that receives the exact SOCKS5 greeting
    // (0x05 0x01 0x00) and replies 0x05 0x00 is reported as SOCKS5.
    let socks_listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => listener,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
        Err(e) => panic!("bind socks listener: {e}"),
    };
    let socks_addr = socks_listener.local_addr().unwrap();
    let socks_thread = thread::spawn(move || {
        if let Ok((mut stream, _)) = socks_listener.accept() {
            let mut greeting = [0u8; 3];
            let _ = stream.read_exact(&mut greeting);
            if greeting == [0x05, 0x01, 0x00] {
                let _ = stream.write_all(&[0x05, 0x00]);
            } else {
                let _ = stream.write_all(&[0x00, 0x00]);
            }
        }
    });
    assert!(is_socks5_endpoint(socks_addr, 2_000));
    socks_thread.join().expect("socks listener thread");
}

#[test]
fn test_self_arbitration_is_rejected() {
    let (seller_sk, _arbiter_sk) = test_keys();

    // Attack: the seller names their own key as the proposed arbiter. A
    // 2-of-3 escrow built on these terms would let the seller reach quorum
    // alone (seller + "arbiter"), so the advertisement must be refused at
    // validation, signing, URI encoding, and verification time.
    let mut link = escrow_terms_link(&seller_sk, &seller_sk, 144);
    let err = link.validate_fields().expect_err("self-arbitration must be rejected");
    assert!(err.contains("arbiter"), "unexpected error: {err}");
    assert!(link.sign(&seller_sk).is_err());
    assert!(link.to_uri().is_err());
    assert!(link.verify_at(1_799_000_000).is_err());
}

#[test]
fn test_sign_verifies_seller_key_and_never_mutates_on_error() {
    let (seller_sk, arbiter_sk) = test_keys();

    // Attack/regression: sign() with a secret key that does not match the
    // advertised seller_pubkey must fail instead of silently rewriting the
    // seller identity on the link.
    let mut link = signed_pay_link(&seller_sk);
    link.signature = Vec::new();
    link.seller_pubkey = arbiter_sk.compressed_pubkey();
    let pk_before = link.seller_pubkey;
    assert!(link.sign(&seller_sk).is_err(), "mismatched seller_sk must be rejected");
    assert_eq!(link.seller_pubkey, pk_before, "failed sign() must not rewrite seller_pubkey");
    assert!(link.signature.is_empty(), "failed sign() must not set a signature");

    // A validation failure during sign() must likewise leave the link
    // byte-for-byte untouched.
    let mut bad = escrow_terms_link(&seller_sk, &arbiter_sk, 1);
    let pk_before = bad.seller_pubkey;
    assert!(bad.sign(&seller_sk).is_err());
    assert_eq!(bad.seller_pubkey, pk_before);
    assert!(bad.signature.is_empty());
}

#[test]
fn test_uri_malleability_is_rejected() {
    let (seller_sk, arbiter_sk) = test_keys();
    let pay_link = signed_pay_link(&seller_sk);
    let pay_uri = pay_link.to_uri().expect("encode pay uri");
    let body = strip_checksum(&pay_uri).to_string();
    assert!(CommercePaymentLink::parse_and_verify_uri(&pay_uri, 1_799_000_000).is_ok());

    let pk_hex = hex::encode(&seller_sk.compressed_pubkey());
    let mut attacks: Vec<String> = Vec::new();

    // Non-canonical hex for the seller key: uppercase and 0x-prefixed forms
    // decode to the signed key, so a lenient parser verifies them unchanged.
    attacks.push(with_valid_checksum(&body.replace(&pk_hex, &pk_hex.to_uppercase())));
    attacks.push(with_valid_checksum(&body.replace(&pk_hex, &format!("0x{pk_hex}"))));
    // Non-canonical decimals: leading zeros and a '+' sign parse to the
    // signed values with str::parse.
    attacks.push(with_valid_checksum(&body.replace("amt=250000000", "amt=0250000000")));
    attacks.push(with_valid_checksum(&body.replace("amt=250000000", "amt=+250000000")));
    attacks.push(with_valid_checksum(&body.replace("exp=1800000000", "exp=01800000000")));
    // Non-canonical onion port.
    attacks.push(with_valid_checksum(&body.replace(".onion:18900", ".onion:018900")));
    attacks.push(with_valid_checksum(&body.replace(".onion:18900", ".onion:+18900")));
    // Parameter reordering: swap the asset and amt parameters.
    let asset_pair = "asset=sUSDT";
    let amt_pair = "amt=250000000";
    let reordered = body
        .replace(asset_pair, "@@AMT@@")
        .replace(amt_pair, asset_pair)
        .replace("@@AMT@@", amt_pair);
    assert_ne!(reordered, body);
    attacks.push(with_valid_checksum(&reordered));
    // Surrounding whitespace / CR-LF must not be trimmed away.
    attacks.push(format!(" {pay_uri}"));
    attacks.push(format!("{pay_uri}\n"));
    attacks.push(format!("\r\n{pay_uri}\r\n"));
    // Oversized URIs: zero-padding the amount past the 2048-byte bound (and
    // to ~1 MB) must fail before signature verification, not verify.
    let padded = body.replace("amt=250000000", &format!("amt={}250000000", "0".repeat(3_000)));
    attacks.push(with_valid_checksum(&padded));
    let huge = body.replace("amt=250000000", &format!("amt={}250000000", "0".repeat(1_000_000)));
    attacks.push(with_valid_checksum(&huge));

    for (i, attack) in attacks.iter().enumerate() {
        assert!(
            CommercePaymentLink::parse_and_verify_uri(attack, 1_799_000_000).is_err(),
            "malleable pay URI #{i} must be rejected"
        );
    }

    // The escrow-terms decimals (to/fee) get the same canonical treatment.
    let mut escrow_link = escrow_terms_link(&seller_sk, &arbiter_sk, 144);
    escrow_link.sign(&seller_sk).expect("sign escrow link");
    let escrow_uri = escrow_link.to_uri().expect("encode escrow uri");
    let ebody = strip_checksum(&escrow_uri).to_string();
    assert!(CommercePaymentLink::parse_and_verify_uri(&escrow_uri, 1_799_000_000).is_ok());
    for (from, to) in [("to=144", "to=0144"), ("to=144", "to=+144"), ("fee=100", "fee=0100"), ("fee=100", "fee=+100")] {
        let attack = with_valid_checksum(&ebody.replace(from, to));
        assert!(
            CommercePaymentLink::parse_and_verify_uri(&attack, 1_799_000_000).is_err(),
            "malleable escrow URI '{to}' must be rejected"
        );
    }
}

#[test]
fn test_qr_encodes_real_commerce_uris() {
    let (seller_sk, arbiter_sk) = test_keys();

    // Every real commerce link URI must be QR-encodable: the smallest
    // possible pay URI is already far beyond the old V10-M byte capacity.
    let pay_link = signed_pay_link(&seller_sk);
    let pay_uri = pay_link.to_uri().expect("encode pay uri");
    assert!(pay_uri.len() > 213, "fixture must exceed V10-M capacity: {}", pay_uri.len());
    let qr = QrCode::encode_byte_m(pay_uri.as_bytes()).expect("QR-encode real pay URI");
    assert_eq!(qr.size, 17 + 4 * (qr.version as usize));
    assert_eq!(qr.modules.len(), qr.size * qr.size);
    assert!(qr.get(8, qr.size - 8), "fixed dark module");

    let mut escrow_link = escrow_terms_link(&seller_sk, &arbiter_sk, 144);
    escrow_link.sign(&seller_sk).expect("sign escrow link");
    let escrow_uri = escrow_link.to_uri().expect("encode escrow uri");
    assert!(escrow_uri.len() > 213);
    let qr = QrCode::encode_byte_m(escrow_uri.as_bytes()).expect("QR-encode real escrow URI");
    assert_eq!(qr.size, 17 + 4 * (qr.version as usize));
    assert_eq!(qr.modules.len(), qr.size * qr.size);

    // A minimal-field pay link (shortest URI this module can produce) also
    // encodes, and an over-capacity payload still fails with an error.
    let mut minimal = CommercePaymentLink {
        kind: CommerceLinkKind::DirectPay,
        seller_pubkey: seller_sk.compressed_pubkey(),
        settle_asset: "MSC".into(),
        amount_atomic: 1,
        network: "regtest".into(),
        accepted_rails: vec!["xmr".into()],
        private_onion: None,
        memo_hash: None,
        expires_at_unix: 1_800_000_000,
        escrow_terms: None,
        signature: Vec::new(),
    };
    minimal.sign(&seller_sk).expect("sign minimal link");
    let minimal_uri = minimal.to_uri().expect("encode minimal uri");
    assert!(minimal_uri.len() > 213, "even the minimal URI exceeds V10-M: {}", minimal_uri.len());
    QrCode::encode_byte_m(minimal_uri.as_bytes()).expect("QR-encode minimal commerce URI");
    assert!(QrCode::encode_byte_m(&vec![b'a'; 100_000]).is_err());
}
