//! Payment URI integration tests for canonical unified msc1 receivers.
//!
//! Covers v0 and v1 round-trips on all four networks, all 12 cross-network
//! mismatches per version, legacy/pool/malformed refusal, and public L1 /
//! PQSB / QSB recipient round-trips.

use mastercoin_wire::pq_hash::McqrScheme;
use mastercoin_wire::qsb::encode_qsb_address;
use mastercoin_wire::unified_addr::{encode_unified_address, UnifiedNetwork, UnifiedReceiver};
use mastercoin_wire::{
    parse_mastercoin_uri, Address, MastercoinPaymentUri, Network, PaymentRail, PaymentUriError,
    RecipientKind, UriNetwork, MAX_PAYMENT_URI_LEN,
};

const PK_HASH: [u8; 32] = [
    0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x2c,
    0x00, 0x00, 0x00, 0x37, 0x00, 0x00, 0x00, 0x42, 0x00, 0x00, 0x00, 0x4d, 0x00, 0x00, 0x00, 0x58,
];
const MCQR_ROOT: [u8; 32] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
];

const NETWORKS: [(UnifiedNetwork, UriNetwork); 4] = [
    (UnifiedNetwork::Mainnet, UriNetwork::Mainnet),
    (UnifiedNetwork::Signet, UriNetwork::Signet),
    (UnifiedNetwork::Testnet, UriNetwork::Testnet),
    (UnifiedNetwork::Regtest, UriNetwork::Regtest),
];

fn v0_receiver() -> UnifiedReceiver {
    UnifiedReceiver::ShieldedStarkV0 { pk_hash: PK_HASH }
}

fn v1_receiver() -> UnifiedReceiver {
    UnifiedReceiver::ShieldedMcqrV1 {
        pk_hash: PK_HASH,
        mcqr_scheme: McqrScheme::HashMerkleWotsSha256,
        mcqr_pq_root: MCQR_ROOT,
    }
}

fn encode_receiver(network: UnifiedNetwork, v1: bool) -> String {
    let receiver = if v1 { v1_receiver() } else { v0_receiver() };
    encode_unified_address(network, &receiver).expect("encode unified")
}

fn payment_uri(recipient: &str, kind: RecipientKind, network: UriNetwork) -> MastercoinPaymentUri {
    MastercoinPaymentUri {
        recipient: recipient.to_string(),
        recipient_kind: kind,
        network,
        asset_id: Some(1),
        amount_atomic: Some(100_000_000),
        rails: vec![PaymentRail::Msc, PaymentRail::Shielded],
        clearinghouse: None,
        expires_at_unix: None,
        label: Some("recv".to_string()),
        memo: None,
    }
}

fn roundtrip(recipient: &str, kind: RecipientKind, network: UriNetwork) -> MastercoinPaymentUri {
    let uri = payment_uri(recipient, kind, network);
    let encoded = uri.to_uri_string().expect("serialize PaymentUri");
    assert!(
        encoded.starts_with(&format!("mastercoin:{recipient}?")),
        "encoder must emit the recipient: {encoded}"
    );
    let parsed =
        MastercoinPaymentUri::parse_for_network(&encoded, network).expect("parse PaymentUri");
    assert_eq!(parsed, uri);
    parsed
}

#[test]
fn v0_and_v1_roundtrip_on_all_four_networks() {
    for (unified_net, uri_net) in NETWORKS {
        for v1 in [false, true] {
            let addr = encode_receiver(unified_net, v1);
            let parsed = roundtrip(&addr, RecipientKind::StarkPrivate, uri_net);
            assert_eq!(parsed.recipient, addr);
            let expected_len = match (unified_net, v1) {
                (UnifiedNetwork::Mainnet, false) => 63,
                (UnifiedNetwork::Mainnet, true) => 116,
                (_, false) => 64,
                (_, true) => 117,
            };
            assert_eq!(addr.len(), expected_len, "{addr}");
        }
    }
}

#[test]
fn spec_vectors_parse_and_serialize() {
    let vectors = [
        (
            "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6",
            UriNetwork::Mainnet,
        ),
        (
            "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu",
            UriNetwork::Signet,
        ),
        (
            "tmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sgclhu0",
            UriNetwork::Testnet,
        ),
        (
            "rmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sjpr0e8",
            UriNetwork::Regtest,
        ),
        (
            "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ul680km",
            UriNetwork::Mainnet,
        ),
        (
            "smsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9u0hpdln",
            UriNetwork::Signet,
        ),
        (
            "tmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ue4ujr3",
            UriNetwork::Testnet,
        ),
        (
            "rmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uxyc8mq",
            UriNetwork::Regtest,
        ),
    ];
    for (addr, net) in vectors {
        let encoded_from_codec = encode_receiver(
            match net {
                UriNetwork::Mainnet => UnifiedNetwork::Mainnet,
                UriNetwork::Signet => UnifiedNetwork::Signet,
                UriNetwork::Testnet => UnifiedNetwork::Testnet,
                UriNetwork::Regtest => UnifiedNetwork::Regtest,
            },
            addr.len() > 80,
        );
        assert_eq!(encoded_from_codec, addr);
        roundtrip(addr, RecipientKind::StarkPrivate, net);
        let upper = addr.to_ascii_uppercase();
        let parsed =
            MastercoinPaymentUri::parse(&format!("mastercoin:{upper}")).expect("uppercase QR form");
        assert_eq!(parsed.network, net);
        assert_eq!(parsed.recipient_kind, RecipientKind::StarkPrivate);
    }
}

#[test]
fn twelve_cross_network_mismatches_for_v0_and_v1() {
    for v1 in [false, true] {
        let mut mismatches = 0usize;
        for (minted_unified, minted_uri) in NETWORKS {
            let addr = encode_receiver(minted_unified, v1);
            let uri = format!("mastercoin:{addr}?asset=1&amount=1");
            for (_, presented) in NETWORKS {
                if presented == minted_uri {
                    MastercoinPaymentUri::parse_for_network(&uri, presented)
                        .expect("same-network parse");
                } else {
                    let err = MastercoinPaymentUri::parse_for_network(&uri, presented)
                        .expect_err("cross-network URI must fail");
                    assert_eq!(
                        err,
                        PaymentUriError::NetworkMismatch {
                            expected: presented,
                            actual: minted_uri,
                        }
                    );
                    mismatches += 1;
                }
            }
        }
        assert_eq!(mismatches, 12, "v1={v1}");
    }
}

fn hybrid_prototype_addr(hrp: &str, version: u8, fill: u8) -> String {
    let payload_len = if version == 1 { 1250 } else { 1251 };
    let mut payload = vec![fill; payload_len];
    payload[0] = version;
    payload[1] = 0x02;
    if version == 2 {
        payload[34] = 0x03;
    }
    let digest: [u8; 32] = if version == 1 {
        let mut pre = Vec::new();
        pre.extend_from_slice(b"Mastercoin:ShieldedAddr:v1:");
        if hrp != "msc" {
            pre.extend_from_slice(hrp.as_bytes());
            pre.push(b':');
        }
        pre.extend_from_slice(&payload);
        mastercoin_wire::hash::sha256d(&pre)
    } else {
        let mut pre = Vec::new();
        pre.extend_from_slice(b"Mastercoin:ShieldedSubaddr:v2:");
        if hrp != "msc" {
            pre.extend_from_slice(hrp.as_bytes());
            pre.push(b':');
        }
        pre.extend_from_slice(&payload);
        mastercoin_wire::hash::sha3_256(&pre)
    };
    let mut wire = payload;
    wire.extend_from_slice(&digest[..4]);
    let charset = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut out = format!("{hrp}1");
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in &wire {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(charset[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(charset[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

#[test]
fn canonical_and_cross_rail_codecs_agree_on_unified_recipients() {
    let addr = encode_receiver(UnifiedNetwork::Mainnet, false);
    let universal = MastercoinPaymentUri::parse_canonical(&format!("mastercoin:{addr}"))
        .expect("canonical universal URI");
    let cross_rail = parse_mastercoin_uri(&format!("mastercoin:{addr}")).expect("cross-rail URI");
    assert_eq!(
        universal.recipient.to_ascii_lowercase(),
        cross_rail.recipient
    );
    assert_eq!(universal.recipient_kind, RecipientKind::StarkPrivate);
}

#[test]
fn legacy_prototype_path_keeps_unmigrated_callers_working() {
    let v1 = hybrid_prototype_addr("msc", 1, 0x42);
    let v2 = hybrid_prototype_addr("msc", 2, 0x42);
    assert!(v1.len() > 2000 && v2.len() > 2000);

    let parsed_v1 = MastercoinPaymentUri::parse(&format!("mastercoin:{v1}?rails=shielded"))
        .expect("compat parse accepts prototype v1");
    assert_eq!(parsed_v1.recipient_kind, RecipientKind::ShieldedHybridPq);
    assert_eq!(parsed_v1.network, UriNetwork::Mainnet);

    let named = MastercoinPaymentUri::parse_legacy_prototype(&format!("mastercoin:{v2}"))
        .expect("named legacy path");
    assert_eq!(named.recipient_kind, RecipientKind::ShieldedHybridPq);

    assert!(MastercoinPaymentUri::parse_canonical(&format!("mastercoin:{v1}")).is_err());
    assert!(parse_mastercoin_uri(&format!("mastercoin:{v1}")).is_err());
    assert!(MastercoinPaymentUri::parse_legacy_prototype(&format!(
        "mastercoin:{}",
        encode_receiver(UnifiedNetwork::Mainnet, false)
    ))
    .is_err());
}

#[test]
fn rejects_legacy_mscq_and_internal_pool_prefixes() {
    let refused = [
        "mscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s4tsk07",
        "smscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s8ymq8z",
        "tmscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s22y4g4",
        "rmscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9stx38ck",
        "mscq1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uzy3yv0",
        "mscpool1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swgpkk9",
        "smscpool1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s",
        "tmscpool1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s",
        "rmscpool1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s",
    ];
    for addr in refused {
        assert!(
            matches!(
                MastercoinPaymentUri::parse(&format!("mastercoin:{addr}")),
                Err(PaymentUriError::InvalidRecipient(_))
            ),
            "must refuse {addr}"
        );
    }
}

#[test]
fn rejects_malformed_unified_payloads() {
    let malformed = [
        "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfrq", // bad checksum
        "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sktt9xc", // plain Bech32
        "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqqqfphmr6", // too short
        "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqqq54qyxv", // truncated v0
        "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqqrh2ljw", // trailing v0
        "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfwr5h608", // truncated v1
        "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uqqraar9p", // trailing v1
        "msc1qgqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s7qc79a", // version 0x02
        "smsc1luqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s8qju0q", // version 0xff
        "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq937p0u7g", // nonzero pad v0
        "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9azvn6tf", // nonzero pad v1
        "smsc1qpuqqqqpqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swxmux3", // noncanonical BabyBear
        "msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq09pgzh", // zero pk_hash
        "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqqszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uzdycsu", // scheme 0
        "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9spqszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uax5adz", // scheme 4
        "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9qqvpy", // zero mcqr root
        "Msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6", // mixed case
        "msc11qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6", // double separator
        "msc1bqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6", // invalid charset
    ];
    for addr in malformed {
        assert!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{addr}")).is_err(),
            "must refuse malformed {addr}"
        );
    }
}

#[test]
fn public_l1_pqsb_and_qsb_recipients_still_roundtrip() {
    let p2pkh = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    let parsed_p2pkh = Address::parse(p2pkh).expect("p2pkh");
    assert_eq!(parsed_p2pkh.network, Network::Mainnet);
    roundtrip(p2pkh, RecipientKind::BitcoinL1, UriNetwork::Mainnet);

    let bc1 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    roundtrip(bc1, RecipientKind::BitcoinL1, UriNetwork::Mainnet);

    // #65 PQSB vaults are Bitcoin P2SH (`3...` mainnet / `2...` test networks).
    let pqsb_mainnet = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
    let parsed_pqsb = Address::parse(pqsb_mainnet).expect("p2sh");
    assert_eq!(parsed_pqsb.network, Network::Mainnet);
    roundtrip(pqsb_mainnet, RecipientKind::BitcoinL1, UriNetwork::Mainnet);

    let qsb = encode_qsb_address(&[0x11; 20], Network::Mainnet).expect("qsb");
    roundtrip(&qsb, RecipientKind::QsbL1, UriNetwork::Mainnet);
}

#[test]
fn preserves_uri_security_invariants() {
    let addr = encode_receiver(UnifiedNetwork::Mainnet, false);
    let base = format!("mastercoin:{addr}");

    assert_eq!(
        MastercoinPaymentUri::parse(&format!(
            "mastercoin:1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P?asset=1&amount=1"
        )),
        Err(PaymentUriError::ExodusRecipientForbidden)
    );
    assert!(matches!(
        MastercoinPaymentUri::parse(&format!("{base}?amount=1&amount=2")),
        Err(PaymentUriError::DuplicateParameter(_))
    ));
    assert!(matches!(
        MastercoinPaymentUri::parse(&format!("{base}?req-foo=1")),
        Err(PaymentUriError::UnknownParameter(_))
    ));
    assert!(matches!(
        MastercoinPaymentUri::parse(&format!("{base}?foo=1")),
        Err(PaymentUriError::UnknownParameter(_))
    ));
    assert_eq!(
        MastercoinPaymentUri::parse(&format!("mastercoin://{addr}")),
        Err(PaymentUriError::ForbiddenAuthorityOrFragment)
    );
    assert_eq!(
        MastercoinPaymentUri::parse(&format!("{base}#frag")),
        Err(PaymentUriError::ForbiddenAuthorityOrFragment)
    );
    assert_eq!(
        MastercoinPaymentUri::parse(&format!("mastercoin:{addr} ")),
        Err(PaymentUriError::InvalidCharacters)
    );
    assert_eq!(
        MastercoinPaymentUri::parse(&format!("mastercoin:{addr}\n")),
        Err(PaymentUriError::InvalidCharacters)
    );
    let too_long = format!("mastercoin:{}", "a".repeat(MAX_PAYMENT_URI_LEN));
    assert_eq!(
        MastercoinPaymentUri::parse(&too_long),
        Err(PaymentUriError::TooLong)
    );
}
