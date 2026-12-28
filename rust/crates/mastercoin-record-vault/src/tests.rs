//! Unit and adversarial tests for Record Vault v1.

use mastercoin_tx::SecretKey;
use mastercoin_wire::Network;

use crate::agent::{grant_agent_read, revoke_agent_read, verify_agent_claim};
use crate::api::dispatch_json;
use crate::bundle::{
    burn_record_bundle, create_record_bundle, delete_record_bundle, open_record_bundle,
    place_legal_hold, transfer_record_bundle, verify_record_bundle_transfer, LegalHoldAttestation,
    LegalHoldRelease, RecordField, VaultRecord,
};
use crate::crypto::hex_encode;
use crate::error::RecordVaultError;
use crate::loyalty::{issue_loyalty_pass, redeem_perk, verify_loyalty_pass};

fn sk(byte: u8) -> SecretKey {
    SecretKey::from_bytes([byte; 32], Network::Mainnet).expect("sk")
}

fn sample_records() -> Vec<VaultRecord> {
    vec![
        VaultRecord {
            record_id: "deed-1".into(),
            kind: "deed".into(),
            fields: vec![RecordField {
                name: "parcel".into(),
                value: "lot-42".into(),
            }],
        },
        VaultRecord {
            record_id: "ins-1".into(),
            kind: "insurance".into(),
            fields: vec![
                RecordField {
                    name: "insurance.active_through".into(),
                    value: "2027-12-31".into(),
                },
                RecordField {
                    name: "carrier".into(),
                    value: "local-mutual".into(),
                },
            ],
        },
        VaultRecord {
            record_id: "war-1".into(),
            kind: "warranty".into(),
            fields: vec![RecordField {
                name: "warranty.coverage_years".into(),
                value: "10".into(),
            }],
        },
    ]
}

fn fresh_bundle() -> (SecretKey, crate::bundle::RecordBundle) {
    let owner = sk(0x11);
    let bundle = create_record_bundle(
        &owner,
        &sample_records(),
        1_700_000_000,
        &[0x22; 32],
        &[0x33; 32],
    )
    .expect("create");
    (owner, bundle)
}

#[test]
fn create_open_and_transfer_round_trip() {
    let (seller, bundle) = fresh_bundle();
    let opened = open_record_bundle(&seller, &bundle).expect("open");
    assert_eq!(opened.len(), 3);
    let buyer = sk(0x44);
    let proof = transfer_record_bundle(&bundle, &seller, &buyer, 1_700_000_100, &[0x55; 32], None)
        .expect("transfer");
    verify_record_bundle_transfer(&bundle, &proof, Some(&buyer)).expect("verify");
    let buyer_opened = open_record_bundle(&buyer, &proof.bundle).expect("buyer open");
    assert_eq!(buyer_opened[1].fields[0].value, "2027-12-31");
    assert_eq!(proof.dcan_payload.len(), 65);
    assert_eq!(&proof.dcan_payload[0..4], b"DCAN");
}

#[test]
fn legal_hold_blocks_transfer_delete_and_burn() {
    let (owner, mut bundle) = fresh_bundle();
    let authority = sk(0x66);
    let hold = LegalHoldAttestation {
        hold_id: "hold-9".into(),
        bundle_id: bundle.bundle_id,
        authority_pubkey: authority.compressed_pubkey(),
        placed_unix: 1_700_000_050,
        reason: "court-order".into(),
        signature_der: Vec::new(),
    }
    .sign(&authority)
    .unwrap();
    place_legal_hold(&mut bundle, hold).unwrap();

    let buyer = sk(0x44);
    let err = transfer_record_bundle(&bundle, &owner, &buyer, 1_700_000_100, &[0x55; 32], None)
        .unwrap_err();
    assert!(matches!(err, RecordVaultError::LegalHoldActive { .. }));

    let err = delete_record_bundle(&bundle, &owner, 1_700_000_100, None).unwrap_err();
    assert!(matches!(err, RecordVaultError::LegalHoldActive { .. }));

    let err = burn_record_bundle(&bundle, &owner, 1_700_000_100, None).unwrap_err();
    assert!(matches!(err, RecordVaultError::LegalHoldActive { .. }));
}

#[test]
fn forged_or_mismatched_release_cannot_bypass_hold() {
    let (owner, mut bundle) = fresh_bundle();
    let authority = sk(0x66);
    let attacker = sk(0x77);
    let hold = LegalHoldAttestation {
        hold_id: "hold-9".into(),
        bundle_id: bundle.bundle_id,
        authority_pubkey: authority.compressed_pubkey(),
        placed_unix: 1_700_000_050,
        reason: "court-order".into(),
        signature_der: Vec::new(),
    }
    .sign(&authority)
    .unwrap();
    place_legal_hold(&mut bundle, hold.clone()).unwrap();

    let forged = LegalHoldRelease {
        hold_id: hold.hold_id.clone(),
        bundle_id: hold.bundle_id,
        authority_pubkey: attacker.compressed_pubkey(),
        released_unix: 1_700_000_080,
        signature_der: Vec::new(),
    }
    .sign(&attacker)
    .unwrap();
    let buyer = sk(0x44);
    assert!(transfer_record_bundle(
        &bundle,
        &owner,
        &buyer,
        1_700_000_100,
        &[0x55; 32],
        Some(&forged)
    )
    .is_err());

    let mut tampered = LegalHoldRelease {
        hold_id: hold.hold_id.clone(),
        bundle_id: hold.bundle_id,
        authority_pubkey: authority.compressed_pubkey(),
        released_unix: 1_700_000_080,
        signature_der: Vec::new(),
    }
    .sign(&authority)
    .unwrap();
    tampered.signature_der[4] ^= 0xff;
    assert!(delete_record_bundle(&bundle, &owner, 1_700_000_100, Some(&tampered)).is_err());

    let good = LegalHoldRelease {
        hold_id: hold.hold_id,
        bundle_id: hold.bundle_id,
        authority_pubkey: authority.compressed_pubkey(),
        released_unix: 1_700_000_080,
        signature_der: Vec::new(),
    }
    .sign(&authority)
    .unwrap();
    transfer_record_bundle(
        &bundle,
        &owner,
        &buyer,
        1_700_000_100,
        &[0x55; 32],
        Some(&good),
    )
    .expect("authorized release");
}

#[test]
fn replay_tamper_cross_bundle_and_wrong_buyer_fail() {
    let (seller, bundle) = fresh_bundle();
    let buyer = sk(0x44);
    let proof =
        transfer_record_bundle(&bundle, &seller, &buyer, 1_700_000_100, &[0x55; 32], None).unwrap();

    // Replay against the already-transferred bundle (seq mismatch).
    assert!(verify_record_bundle_transfer(&proof.bundle, &proof, Some(&buyer)).is_err());

    // Tampered seller signature.
    let mut tampered = proof.clone();
    tampered.seller_sig[5] ^= 0x01;
    assert!(verify_record_bundle_transfer(&bundle, &tampered, Some(&buyer)).is_err());

    // Cross-bundle: different create entropy -> different bundle_id.
    let other = create_record_bundle(
        &seller,
        &sample_records(),
        1_700_000_000,
        &[0x99; 32],
        &[0x33; 32],
    )
    .unwrap();
    assert!(verify_record_bundle_transfer(&other, &proof, Some(&buyer)).is_err());

    // Wrong buyer key cannot decrypt.
    let stranger = sk(0x88);
    assert!(open_record_bundle(&stranger, &proof.bundle).is_err());
    assert!(verify_record_bundle_transfer(&bundle, &proof, Some(&stranger)).is_err());
}

#[test]
fn agent_grant_verify_and_adversarial_tokens() {
    let (owner, mut bundle) = fresh_bundle();
    let agent = sk(0x21);
    let cap = grant_agent_read(
        &bundle,
        &owner,
        agent.compressed_pubkey(),
        vec!["ins-1".into()],
        vec!["insurance.active_through".into()],
        1_700_000_000,
        1_800_000_000,
        &[0x31; 32],
    )
    .unwrap();

    let value = verify_agent_claim(
        &bundle,
        &cap,
        "ins-1",
        "insurance.active_through",
        "2027-12-31",
        1_700_000_200,
        bundle.epoch,
        &[],
    )
    .unwrap();
    assert_eq!(value, "2027-12-31");

    // Expired
    assert!(matches!(
        verify_agent_claim(
            &bundle,
            &cap,
            "ins-1",
            "insurance.active_through",
            "2027-12-31",
            1_900_000_000,
            bundle.epoch,
            &[],
        )
        .unwrap_err(),
        RecordVaultError::Expired { .. }
    ));

    // Out-of-scope field
    assert!(matches!(
        verify_agent_claim(
            &bundle,
            &cap,
            "ins-1",
            "carrier",
            "local-mutual",
            1_700_000_200,
            bundle.epoch,
            &[],
        )
        .unwrap_err(),
        RecordVaultError::OutOfScope(_)
    ));

    // Out-of-scope record
    assert!(verify_agent_claim(
        &bundle,
        &cap,
        "deed-1",
        "parcel",
        "lot-42",
        1_700_000_200,
        bundle.epoch,
        &[],
    )
    .is_err());

    // Forged signature
    let mut forged = cap.clone();
    forged.signature_der[6] ^= 0xaa;
    assert!(verify_agent_claim(
        &bundle,
        &forged,
        "ins-1",
        "insurance.active_through",
        "2027-12-31",
        1_700_000_200,
        bundle.epoch,
        &[],
    )
    .is_err());

    // Revocation list
    assert!(matches!(
        verify_agent_claim(
            &bundle,
            &cap,
            "ins-1",
            "insurance.active_through",
            "2027-12-31",
            1_700_000_200,
            bundle.epoch,
            &[cap.token_id],
        )
        .unwrap_err(),
        RecordVaultError::Revoked(_)
    ));

    // Epoch bump
    revoke_agent_read(&mut bundle, &owner, cap.token_id, 1_700_000_300).unwrap();
    assert!(matches!(
        verify_agent_claim(
            &bundle,
            &cap,
            "ins-1",
            "insurance.active_through",
            "2027-12-31",
            1_700_000_400,
            bundle.epoch,
            &[],
        )
        .unwrap_err(),
        RecordVaultError::Revoked(_)
    ));
}

#[test]
fn loyalty_issue_verify_redeem_and_adversarial() {
    let issuer = sk(0x51);
    let vault = [0x61; 32];
    let holder = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    let pass = issue_loyalty_pass(
        &issuer,
        holder,
        vault,
        "oil-change",
        2,
        1_700_000_000,
        1_800_000_000,
        &[0x71; 32],
        None,
    )
    .unwrap();
    verify_loyalty_pass(
        &pass,
        Some(&issuer.compressed_pubkey()),
        Some(holder),
        1_700_000_100,
    )
    .unwrap();

    let r0 = redeem_perk(&pass, holder, 0, 1_700_000_100, &[]).unwrap();
    // Double redemption
    assert!(matches!(
        redeem_perk(&pass, holder, 0, 1_700_000_100, &[r0.nullifier]).unwrap_err(),
        RecordVaultError::Replay(_)
    ));
    // Second quota slot works
    redeem_perk(&pass, holder, 1, 1_700_000_100, &[r0.nullifier]).unwrap();
    // Over quota
    assert!(matches!(
        redeem_perk(&pass, holder, 2, 1_700_000_100, &[]).unwrap_err(),
        RecordVaultError::QuotaExceeded { .. }
    ));

    // Forged issuer
    let mut forged = pass.clone();
    let attacker = sk(0x52);
    forged.issuer_pubkey = attacker.compressed_pubkey();
    assert!(verify_loyalty_pass(&forged, None, Some(holder), 1_700_000_100).is_err());

    let mut tampered = pass.clone();
    tampered.signature_der[3] ^= 0x11;
    assert!(verify_loyalty_pass(&tampered, None, Some(holder), 1_700_000_100).is_err());
}

#[test]
fn json_dispatch_happy_path_and_duplicate_key_reject() {
    let owner = hex_encode(&[0x11; 32]);
    let create = format!(
        r#"{{"owner_sk_hex":"{owner}","created_unix":1700000000,"entropy_hex":"{}","dek_hex":"{}","records":[{{"record_id":"ins-1","kind":"insurance","fields":{{"insurance.active_through":"2027-12-31"}}}}]}}"#,
        hex_encode(&[0x22; 32]),
        hex_encode(&[0x33; 32])
    );
    let created = dispatch_json("create_record_bundle", &create);
    assert!(created.contains("\"ok\":true"), "{created}");

    let dup = r#"{"owner_sk_hex":"aa","owner_sk_hex":"bb"}"#;
    let rejected = dispatch_json("create_record_bundle", dup);
    assert!(rejected.contains("\"ok\":false"), "{rejected}");
}

#[test]
fn wildcard_agent_scope_is_rejected() {
    let (owner, bundle) = fresh_bundle();
    let agent = sk(0x21);
    assert!(grant_agent_read(
        &bundle,
        &owner,
        agent.compressed_pubkey(),
        vec!["*".into()],
        vec!["insurance.active_through".into()],
        1_700_000_000,
        1_800_000_000,
        &[0x31; 32],
    )
    .is_err());
}
