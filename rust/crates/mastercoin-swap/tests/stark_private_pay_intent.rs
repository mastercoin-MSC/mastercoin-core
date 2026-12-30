//! B-2 regression: Easy Exchange / pay-intent must classify canonical
//! unified receivers as Plonky3 private, keep validated Hybrid-PQ prototypes
//! on the shielded-pool rail, and refuse retired prefixes.

use mastercoin_swap::pay_intent::{classify_destination, NetworkClass, PaymentRail};
use mastercoin_wire::pq_hash::McqrScheme;
use mastercoin_wire::unified_addr::{encode_unified_address, UnifiedNetwork, UnifiedReceiver};

const PK_HASH: [u8; 32] = [
    0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x2c,
    0x00, 0x00, 0x00, 0x37, 0x00, 0x00, 0x00, 0x42, 0x00, 0x00, 0x00, 0x4d, 0x00, 0x00, 0x00, 0x58,
];

fn hybrid_prototype_addr(hrp: &str) -> String {
    let mut payload = vec![0x42u8; 1250];
    payload[0] = 1;
    payload[1] = 0x02;
    let mut pre = Vec::new();
    pre.extend_from_slice(b"Mastercoin:ShieldedAddr:v1:");
    if hrp != "msc" {
        pre.extend_from_slice(hrp.as_bytes());
        pre.push(b':');
    }
    pre.extend_from_slice(&payload);
    let digest = mastercoin_wire::hash::sha256d(&pre);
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
fn b2_pay_intent_classifies_stark_private_and_refuses_retired_prefixes() {
    let v0 = encode_unified_address(
        UnifiedNetwork::Mainnet,
        &UnifiedReceiver::ShieldedStarkV0 { pk_hash: PK_HASH },
    )
    .unwrap();
    let classified = classify_destination(&format!("mastercoin:{v0}")).unwrap();
    assert_eq!(classified.rail, PaymentRail::MastercoinPlonky3Private);
    assert_eq!(classified.network, NetworkClass::Mainnet);
    assert_eq!(classified.suggested_asset, "MSC-PRIVATE");

    let signet = encode_unified_address(
        UnifiedNetwork::Signet,
        &UnifiedReceiver::ShieldedStarkV0 { pk_hash: PK_HASH },
    )
    .unwrap();
    let signet_classified = classify_destination(&signet).unwrap();
    assert_eq!(
        signet_classified.rail,
        PaymentRail::MastercoinPlonky3Private
    );
    assert_eq!(signet_classified.network, NetworkClass::Testnet);

    let v1 = encode_unified_address(
        UnifiedNetwork::Regtest,
        &UnifiedReceiver::ShieldedMcqrV1 {
            pk_hash: PK_HASH,
            mcqr_scheme: McqrScheme::HashMerkleWotsSha256,
            mcqr_pq_root: [0x11; 32],
        },
    )
    .unwrap();
    assert_eq!(
        classify_destination(&v1).unwrap().rail,
        PaymentRail::MastercoinPlonky3Private
    );

    let proto = hybrid_prototype_addr("msc");
    let pool = classify_destination(&proto).unwrap();
    assert_eq!(pool.rail, PaymentRail::MastercoinShieldedPool);
    assert_eq!(pool.suggested_asset, "sMSC");

    for retired in [
        "mscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s4tsk07",
        "smscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s8ymq8z",
        "mscpool1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swgpkk9",
    ] {
        assert!(
            classify_destination(retired).is_err(),
            "must refuse {retired}"
        );
    }
}
