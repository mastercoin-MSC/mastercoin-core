//! E2E & adversarial tests for Mastercoin Stablecoin Issuer Proof-of-Reserve (PoR)
//! dual BIP-340 attestations and 72-byte `MCPR1` Bitcoin L1 `OP_RETURN` anchors.

use mastercoin_issuer::{
    anchor_reserve_attestation, IssuerFunding, ReserveClaim, ReserveL1Anchor, MCPR1_WIRE_BYTES,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_tx::{QuantumHygienePolicy, SpendingKind, UtxoInput};
use mastercoin_wire::dust::DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::script::parse_omni_class_c_script;
use mastercoin_wire::{Address, Network, OmniPayload, OutPoint};

fn sample_sk(seed: u8) -> SecretKey {
    let bytes = sha256(&[seed; 32]);
    SecretKey::from_bytes(bytes, Network::Testnet).expect("valid secp256k1 key")
}

fn sample_funding(sk: &SecretKey) -> IssuerFunding {
    let change_sk = sample_sk(99);
    let change_addr = Address::p2pkh_from_pubkey(&change_sk.compressed_pubkey(), Network::Testnet);
    IssuerFunding {
        issuer_inputs: vec![UtxoInput {
            outpoint: OutPoint {
                txid: [0x11u8; 32],
                vout: 0,
            },
            value_sats: 100_000,
            kind: SpendingKind::P2pkh,
            secret_key: Some(sk.clone()),
        }],
        fee_inputs: Vec::new(),
        change_address: change_addr,
        fee_rate_sat_vb: 5,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        quantum_hygiene: QuantumHygienePolicy::StrictAtRest,
    }
}

#[test]
fn proof_of_reserve_dual_sign_mcpr1_l1_anchor_and_offline_verify_e2e() {
    let issuer_sk = sample_sk(1);
    let auditor_sk = sample_sk(2);
    let now = 1_767_000_000u64;

    let claim = ReserveClaim {
        network_tag: "signet".to_string(),
        property_id: 31,
        epoch: 12,
        l1_circulating_atomic: 1_000_000_000_000, // 10,000.00000000 USDm
        l2_shielded_locked_atomic: 350_000_000_000,
        offchain_reserves_atomic: 1_015_000_000_000, // 101.50% backed
        issuer_pubkey: issuer_sk.xonly_pubkey(),
        auditor_pubkey: auditor_sk.xonly_pubkey(),
        report_sha256: sha256(b"compliance-report-epoch-12"),
        attestation_uri_sha256: sha256(b"https://example.org/por/epoch-12.json"),
        timestamp_unix: now - 30,
        expiry_unix: now + 86_400,
    };

    let att = claim
        .sign_dual(&issuer_sk, &auditor_sk)
        .expect("dual BIP-340 sign");
    assert_eq!(att.reserve_ratio_bps(), 10_150);

    // Build real Bitcoin Class C OP_RETURN tx carrying the 72-byte MCPR1 anchor
    let funding = sample_funding(&issuer_sk);
    let built = anchor_reserve_attestation(&att, now, &funding)
        .expect("build MCPR1 Class C OP_RETURN transaction");

    // Locate OP_RETURN output and confirm <= 83 B standard Bitcoin Core relay cap
    let op_ret = built
        .tx
        .outputs
        .iter()
        .find(|o| o.script_pubkey.first() == Some(&0x6a))
        .expect("OP_RETURN output present");
    assert_eq!(
        op_ret.script_pubkey.len(),
        83,
        "MCPR1 Class C scriptPubKey must fit exactly in 83 B standard Bitcoin Core relay cap"
    );

    // Parse Omni Class C AnyData back out and cross-verify against the signed ReserveAttestation
    let raw_omni = parse_omni_class_c_script(&op_ret.script_pubkey)
        .expect("valid Omni Class C OP_RETURN");
    let decoded_payload = OmniPayload::decode(&raw_omni).expect("valid OmniPayload");
    let OmniPayload::AnyData { data } = decoded_payload else {
        panic!("expected OmniPayload::AnyData");
    };
    assert_eq!(data.len(), MCPR1_WIRE_BYTES);

    let anchor = ReserveL1Anchor::decode(&data).expect("valid MCPR1 L1 anchor");
    anchor
        .verify_matches_attestation(&att, now)
        .expect("on-chain MCPR1 anchor matches dual-signed ReserveAttestation");

    // Canonical JSON includes MCPR1 anchor hex and exact reserve ratio
    let json = att.to_json().expect("serialize PoR JSON");
    assert!(json.contains(r#""reserve_ratio_bps":10150"#));
    assert!(json.contains("mcpr1_anchor_hex"));
}

#[test]
fn proof_of_reserve_rejects_insolvency_self_audit_swapped_sigs_expiry_and_tamper() {
    let issuer_sk = sample_sk(3);
    let auditor_sk = sample_sk(4);
    let now = 1_767_000_000u64;

    let base = ReserveClaim {
        network_tag: "mainnet".to_string(),
        property_id: 31,
        epoch: 1,
        l1_circulating_atomic: 1_000_000,
        l2_shielded_locked_atomic: 250_000,
        offchain_reserves_atomic: 1_000_000,
        issuer_pubkey: issuer_sk.xonly_pubkey(),
        auditor_pubkey: auditor_sk.xonly_pubkey(),
        report_sha256: [0x22u8; 32],
        attestation_uri_sha256: [0x33u8; 32],
        timestamp_unix: now,
        expiry_unix: now + 3600,
    };

    // 1. Under-collateralized claim MUST fail closed
    let mut insolvent = base.clone();
    insolvent.offchain_reserves_atomic = 999_999;
    assert!(insolvent.validate().is_err());

    // 2. Impossible L2 supply > L1 supply MUST fail closed
    let mut l2_inflated = base.clone();
    l2_inflated.l2_shielded_locked_atomic = 1_000_001;
    assert!(l2_inflated.validate().is_err());

    // 3. Self-auditing (issuer_pubkey == auditor_pubkey) MUST fail closed
    let mut self_audit = base.clone();
    self_audit.auditor_pubkey = self_audit.issuer_pubkey;
    assert!(self_audit.validate().is_err());

    // 4. Swapped signatures MUST fail verification
    let valid = base.clone().sign_dual(&issuer_sk, &auditor_sk).unwrap();
    let mut swapped = valid.clone();
    swapped.auditor_sig = valid.issuer_sig;
    assert!(swapped.verify_signatures().is_err());

    // 5. Tampered reserve amount after signing MUST fail verification
    let mut tampered = valid.clone();
    tampered.claim.offchain_reserves_atomic += 1;
    assert!(tampered.verify_signatures().is_err());

    // 6. Expired attestation and future-skewed timestamp MUST fail closed
    assert!(valid.verify_at_unix(now + 3601).is_err());
    assert!(valid.verify_at_unix(now - 301).is_err());

    // 7. Corrupt MCPR1 anchor bytes (insolvent on-chain bytes or tampered digest) fail closed
    let anchor = valid.to_l1_anchor().unwrap();
    let mut raw = anchor.encode().unwrap();
    raw[26..34].copy_from_slice(&500_000u64.to_be_bytes());
    assert!(ReserveL1Anchor::decode(&raw).is_err());

    let mut wrong_anchor = anchor.clone();
    wrong_anchor.epoch = 2;
    assert!(wrong_anchor.verify_matches_attestation(&valid, now).is_err());
}
