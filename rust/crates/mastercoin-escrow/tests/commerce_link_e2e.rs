//! E2E & adversarial tests for Signed P2P Commerce/Escrow Links, ISO/IEC 18004 QR Code
//! generation, and Sovereign Bootstrap (`commerce_link`).

use mastercoin_escrow::commerce_link::{
    generate_sovereign_bootstrap_plan, CommerceLinkKind, CommercePaymentLink, EscrowCheckoutTerms,
    QrCode,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::Network;
use mastercoin_wire::hash::sha256;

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
        escrow: None,
        signature: Vec::new(),
    };
    pay_link.sign(&seller_sk).expect("sign pay link");
    let pay_uri = pay_link.to_uri().expect("encode pay uri");
    assert!(pay_uri.starts_with("mastercoin://pay?pk="));

    let parsed_pay =
        CommercePaymentLink::parse_and_verify_uri(&pay_uri, 1_799_000_000).expect("verify pay uri");
    assert_eq!(parsed_pay, pay_link);

    // 2. 1-Click non-custodial 2-of-3 Escrow Checkout (`mastercoin://escrow?...`)
    let mut escrow_link = CommercePaymentLink {
        kind: CommerceLinkKind::EscrowCheckout,
        seller_pubkey: seller_sk.compressed_pubkey(),
        settle_asset: "MSC".into(),
        amount_atomic: 1_000_000_000,
        network: "mainnet".into(),
        accepted_rails: vec!["btc-ln".into(), "xmr".into(), "msc-shielded".into()],
        private_onion: Some(v3_onion),
        memo_hash: None,
        expires_at_unix: 1_800_000_000,
        escrow: Some(EscrowCheckoutTerms {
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
    let sample_uri = "mastercoin://link?ep=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:18900&net=mainnet&mode=tor-strict";
    let qr = QrCode::encode_byte_m(sample_uri.as_bytes()).expect("encode QR V1..V10");

    assert!(qr.version >= 5 && qr.version <= 10);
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

    // Sovereign bootstrap generates ready-to-paste torrc hidden service snippet
    let boot = generate_sovereign_bootstrap_plan("/var/lib/mastercoin", 18900, 18800, 10);
    assert!(boot.torrc_hidden_service_snippet.contains("HiddenServiceVersion 3"));
    assert!(boot
        .torrc_hidden_service_snippet
        .contains("HiddenServicePort 18900 127.0.0.1:18900"));
}
