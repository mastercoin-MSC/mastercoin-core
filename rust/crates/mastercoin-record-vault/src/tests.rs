//! Unit and adversarial tests for Record Vault v1.

use mastercoin_tx::SecretKey;
use mastercoin_wire::Network;

use crate::agent::{grant_agent_read, revoke_agent_read, verify_agent_claim};
use crate::api::dispatch_json;
use crate::bundle::{
    burn_record_bundle, create_record_bundle, delete_record_bundle, open_record_bundle,
    place_legal_hold, seal_dcan, sign_bundle_header, transfer_record_bundle,
    verify_record_bundle_transfer, LegalHoldAttestation, LegalHoldRelease, RecordField,
    VaultRecord,
};
use crate::crypto::{dcan_leaf_hex, hex_encode};
use crate::error::RecordVaultError;
use crate::loyalty::{issue_loyalty_pass, redeem_perk, verify_loyalty_pass, PerkLedger};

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
    let proof = transfer_record_bundle(
        &bundle,
        &seller,
        &buyer,
        1_700_000_100,
        &[0x55; 32],
        None,
        &[],
    )
    .expect("transfer");
    verify_record_bundle_transfer(&bundle, &proof, Some(&buyer), 1_700_000_100, &[], None)
        .expect("verify");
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
    let trusted = [authority.compressed_pubkey()];
    place_legal_hold(&mut bundle, hold, &trusted).unwrap();

    let buyer = sk(0x44);
    let err = transfer_record_bundle(
        &bundle,
        &owner,
        &buyer,
        1_700_000_100,
        &[0x55; 32],
        None,
        &trusted,
    )
    .unwrap_err();
    assert!(matches!(err, RecordVaultError::LegalHoldActive { .. }));

    let err = delete_record_bundle(&bundle, &owner, 1_700_000_100, None, &trusted).unwrap_err();
    assert!(matches!(err, RecordVaultError::LegalHoldActive { .. }));

    let err = burn_record_bundle(&bundle, &owner, 1_700_000_100, None, &trusted).unwrap_err();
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
    let trusted = [authority.compressed_pubkey()];
    place_legal_hold(&mut bundle, hold.clone(), &trusted).unwrap();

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
        Some(&forged),
        &trusted,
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
    assert!(
        delete_record_bundle(&bundle, &owner, 1_700_000_100, Some(&tampered), &trusted).is_err()
    );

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
        &trusted,
    )
    .expect("authorized release");
}

#[test]
fn replay_tamper_cross_bundle_and_wrong_buyer_fail() {
    let (seller, bundle) = fresh_bundle();
    let buyer = sk(0x44);
    let proof = transfer_record_bundle(
        &bundle,
        &seller,
        &buyer,
        1_700_000_100,
        &[0x55; 32],
        None,
        &[],
    )
    .unwrap();

    // Replay against the already-transferred bundle (seq mismatch).
    assert!(verify_record_bundle_transfer(
        &proof.bundle,
        &proof,
        Some(&buyer),
        1_700_000_100,
        &[],
        None
    )
    .is_err());

    // Tampered seller signature.
    let mut tampered = proof.clone();
    tampered.seller_sig[5] ^= 0x01;
    assert!(verify_record_bundle_transfer(
        &bundle,
        &tampered,
        Some(&buyer),
        1_700_000_100,
        &[],
        None
    )
    .is_err());

    // Cross-bundle: different create entropy -> different bundle_id.
    let other = create_record_bundle(
        &seller,
        &sample_records(),
        1_700_000_000,
        &[0x99; 32],
        &[0x33; 32],
    )
    .unwrap();
    assert!(
        verify_record_bundle_transfer(&other, &proof, Some(&buyer), 1_700_000_100, &[], None)
            .is_err()
    );

    // Wrong buyer key cannot decrypt.
    let stranger = sk(0x88);
    assert!(open_record_bundle(&stranger, &proof.bundle).is_err());
    assert!(verify_record_bundle_transfer(
        &bundle,
        &proof,
        Some(&stranger),
        1_700_000_100,
        &[],
        None
    )
    .is_err());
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
        &bundle.owner_pubkey,
        &bundle.bundle_id,
        &[],
    )
    .unwrap();
    assert_eq!(value, "2027-12-31");

    // Missing trusted epoch fails closed.
    assert!(verify_agent_claim(
        &bundle,
        &cap,
        "ins-1",
        "insurance.active_through",
        "2027-12-31",
        1_700_000_200,
        0,
        &bundle.owner_pubkey,
        &bundle.bundle_id,
        &[],
    )
    .is_err());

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
            &bundle.owner_pubkey,
            &bundle.bundle_id,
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
            &bundle.owner_pubkey,
            &bundle.bundle_id,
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
        &bundle.owner_pubkey,
        &bundle.bundle_id,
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
        &bundle.owner_pubkey,
        &bundle.bundle_id,
        &[],
    )
    .is_err());

    // Signed revocation list
    let listed =
        revoke_agent_read(&mut bundle.clone(), &owner, cap.token_id, 1_700_000_210).unwrap();
    assert!(matches!(
        verify_agent_claim(
            &bundle,
            &cap,
            "ins-1",
            "insurance.active_through",
            "2027-12-31",
            1_700_000_200,
            bundle.epoch,
            &bundle.owner_pubkey,
            &bundle.bundle_id,
            &[listed],
        )
        .unwrap_err(),
        RecordVaultError::Revoked(_)
    ));

    // Forged revocation signature is rejected.
    let mut forged_rev =
        revoke_agent_read(&mut bundle.clone(), &owner, cap.token_id, 1_700_000_250).unwrap();
    forged_rev.signature_der[4] ^= 0x11;
    assert!(verify_agent_claim(
        &bundle,
        &cap,
        "ins-1",
        "insurance.active_through",
        "2027-12-31",
        1_700_000_260,
        bundle.epoch,
        &bundle.owner_pubkey,
        &bundle.bundle_id,
        &[forged_rev],
    )
    .is_err());

    // Epoch bump
    let rev = revoke_agent_read(&mut bundle, &owner, cap.token_id, 1_700_000_300).unwrap();
    assert!(matches!(
        verify_agent_claim(
            &bundle,
            &cap,
            "ins-1",
            "insurance.active_through",
            "2027-12-31",
            1_700_000_400,
            bundle.epoch,
            &bundle.owner_pubkey,
            &bundle.bundle_id,
            &[rev],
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
    let issuer_pk = issuer.compressed_pubkey();
    verify_loyalty_pass(&pass, &issuer_pk, Some(holder), 1_700_000_100).unwrap();

    let mut ledger = PerkLedger::new();
    let r0 = redeem_perk(&pass, holder, 0, 1_700_000_100, &issuer_pk, &mut ledger).unwrap();
    assert!(ledger.contains(&r0.nullifier));
    // Double redemption against the issuer ledger
    assert!(matches!(
        redeem_perk(&pass, holder, 0, 1_700_000_100, &issuer_pk, &mut ledger).unwrap_err(),
        RecordVaultError::Replay(_)
    ));
    // Second quota slot works
    redeem_perk(&pass, holder, 1, 1_700_000_100, &issuer_pk, &mut ledger).unwrap();
    // Over quota
    assert!(matches!(
        redeem_perk(&pass, holder, 2, 1_700_000_100, &issuer_pk, &mut ledger).unwrap_err(),
        RecordVaultError::QuotaExceeded { .. }
    ));

    // Self-issued / unpinned issuer fails closed
    let attacker = sk(0x52);
    let self_issued = issue_loyalty_pass(
        &attacker,
        holder,
        vault,
        "oil-change",
        1,
        1_700_000_000,
        1_800_000_000,
        &[0x72; 32],
        None,
    )
    .unwrap();
    let mut attacker_ledger = PerkLedger::new();
    assert!(redeem_perk(
        &self_issued,
        holder,
        0,
        1_700_000_100,
        &issuer_pk,
        &mut attacker_ledger
    )
    .is_err());

    // Forged issuer
    let mut forged = pass.clone();
    forged.issuer_pubkey = attacker.compressed_pubkey();
    assert!(verify_loyalty_pass(&forged, &issuer_pk, Some(holder), 1_700_000_100).is_err());

    let mut tampered = pass.clone();
    tampered.signature_der[3] ^= 0x11;
    assert!(verify_loyalty_pass(&tampered, &issuer_pk, Some(holder), 1_700_000_100).is_err());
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
fn regression_hold_stripped_transfer_verify_fails() {
    let (owner, mut held) = fresh_bundle();
    let authority = sk(0x66);
    let trusted = [authority.compressed_pubkey()];
    let hold = LegalHoldAttestation {
        hold_id: "hold-9".into(),
        bundle_id: held.bundle_id,
        authority_pubkey: authority.compressed_pubkey(),
        placed_unix: 1_700_000_050,
        reason: "court-order".into(),
        signature_der: Vec::new(),
    }
    .sign(&authority)
    .unwrap();
    place_legal_hold(&mut held, hold, &trusted).unwrap();

    // Attacker strips the hold locally. Header authentication now rejects the copy.
    let mut stripped = held.clone();
    stripped.legal_hold = None;
    let buyer = sk(0x44);
    assert!(transfer_record_bundle(
        &stripped,
        &owner,
        &buyer,
        1_700_000_100,
        &[0x55; 32],
        None,
        &[],
    )
    .is_err());
}

#[test]
fn regression_self_asserted_hold_authority_is_rejected() {
    let (_owner, mut bundle) = fresh_bundle();
    let attacker = sk(0x77);
    let trusted_authority = sk(0x66);
    let hold = LegalHoldAttestation {
        hold_id: "hold-x".into(),
        bundle_id: bundle.bundle_id,
        authority_pubkey: attacker.compressed_pubkey(),
        placed_unix: 1_700_000_050,
        reason: "self-asserted".into(),
        signature_der: Vec::new(),
    }
    .sign(&attacker)
    .unwrap();
    assert!(
        place_legal_hold(&mut bundle, hold, &[trusted_authority.compressed_pubkey()],).is_err()
    );
    let hold_y = LegalHoldAttestation {
        hold_id: "hold-y".into(),
        bundle_id: bundle.bundle_id,
        authority_pubkey: attacker.compressed_pubkey(),
        placed_unix: 1_700_000_050,
        reason: "self-asserted".into(),
        signature_der: Vec::new(),
    }
    .sign(&attacker)
    .unwrap();
    assert!(place_legal_hold(&mut bundle, hold_y, &[]).is_err());
}

#[test]
fn regression_claimant_asserted_revocation_defaults_fail_closed() {
    let missing_epoch = dispatch_json(
        "verify_agent_claim",
        r#"{"bundle":{},"capability":{},"record_id":"ins-1","claim_field":"insurance.active_through","value":"2027-12-31","now_unix":1700000200}"#,
    );
    assert!(missing_epoch.contains("\"ok\":false"), "{missing_epoch}");

    let missing_revocations = dispatch_json(
        "verify_agent_claim",
        r#"{"bundle":{},"capability":{},"record_id":"ins-1","claim_field":"insurance.active_through","value":"2027-12-31","now_unix":1700000200,"trusted_epoch":1}"#,
    );
    assert!(
        missing_revocations.contains("\"ok\":false"),
        "{missing_revocations}"
    );
}

#[test]
fn regression_loyalty_redeemer_nullifiers_and_unpinned_issuer_fail() {
    let missing_issuer = dispatch_json(
        "redeem_perk",
        r#"{"pass":{},"holder_address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","redemption_index":0,"now_unix":1700000100}"#,
    );
    assert!(missing_issuer.contains("\"ok\":false"), "{missing_issuer}");

    let redeemer_set = dispatch_json(
        "redeem_perk",
        r#"{"pass":{},"holder_address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","redemption_index":0,"now_unix":1700000100,"issuer_pubkey":"00","spent_nullifiers":[]}"#,
    );
    assert!(redeemer_set.contains("\"ok\":false"), "{redeemer_set}");
    assert!(redeemer_set.contains("spent_nullifiers"), "{redeemer_set}");

    let issuer_ledger = dispatch_json(
        "redeem_perk",
        r#"{"pass":{},"holder_address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","redemption_index":0,"now_unix":1700000100,"issuer_pubkey":"00","issuer_ledger":[]}"#,
    );
    assert!(issuer_ledger.contains("\"ok\":false"), "{issuer_ledger}");
    assert!(issuer_ledger.contains("issuer_ledger"), "{issuer_ledger}");
}

#[test]
fn regression_substituted_records_commit_fails_agent_claim() {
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
    bundle.records_commit[1].fields[0].commit_hex = hex_encode(&crate::crypto::field_commitment(
        "ins-1",
        "insurance.active_through",
        "2099-01-01",
    ));
    assert!(verify_agent_claim(
        &bundle,
        &cap,
        "ins-1",
        "insurance.active_through",
        "2099-01-01",
        1_700_000_200,
        bundle.epoch,
        &bundle.owner_pubkey,
        &bundle.bundle_id,
        &[],
    )
    .is_err());
}

#[test]
fn regression_open_rejects_commit_mismatch() {
    let (owner, mut bundle) = fresh_bundle();
    bundle.records_commit[0].fields[0].commit_hex = "11".repeat(32);
    assert!(open_record_bundle(&owner, &bundle).is_err());
}

#[test]
fn regression_loyalty_now_unix_zero_rejected() {
    let issuer = sk(0x51);
    let holder = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    let pass = issue_loyalty_pass(
        &issuer,
        holder,
        [0x61; 32],
        "oil-change",
        1,
        1_700_000_000,
        1_800_000_000,
        &[0x71; 32],
        None,
    )
    .unwrap();
    let issuer_pk = issuer.compressed_pubkey();
    assert!(verify_loyalty_pass(&pass, &issuer_pk, Some(holder), 0).is_err());
    let mut ledger = PerkLedger::new();
    assert!(redeem_perk(&pass, holder, 0, 0, &issuer_pk, &mut ledger).is_err());
}

#[test]
fn regression_third_party_transfer_verify_reports_undecrypted() {
    let (seller, bundle) = fresh_bundle();
    let buyer = sk(0x44);
    let proof = transfer_record_bundle(
        &bundle,
        &seller,
        &buyer,
        1_700_000_100,
        &[0x55; 32],
        None,
        &[],
    )
    .unwrap();
    let outcome =
        verify_record_bundle_transfer(&bundle, &proof, None, 1_700_000_100, &[], None).unwrap();
    assert!(!outcome.buyer_decryption_verified);
    let full =
        verify_record_bundle_transfer(&bundle, &proof, Some(&buyer), 1_700_000_100, &[], None)
            .unwrap();
    assert!(full.buyer_decryption_verified);
}

#[test]
fn regression_json_redeem_is_stateless_and_returns_nullifier() {
    let issuer = sk(0x51);
    let holder = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    let pass = issue_loyalty_pass(
        &issuer,
        holder,
        [0x61; 32],
        "oil-change",
        1,
        1_700_000_000,
        1_800_000_000,
        &[0x71; 32],
        None,
    )
    .unwrap();
    let req = format!(
        r#"{{"pass":{},"holder_address":"{holder}","redemption_index":0,"now_unix":1700000100,"issuer_pubkey":"{}"}}"#,
        crate::loyalty::pass_to_json(&pass),
        hex_encode(&issuer.compressed_pubkey())
    );
    let out = dispatch_json("redeem_perk", &req);
    assert!(out.contains("\"ok\":true"), "{out}");
    assert!(
        out.contains("host_must_atomically_record_nullifier"),
        "{out}"
    );
    assert!(
        out.contains("host must atomically check and record the nullifier"),
        "{out}"
    );
    assert!(!out.contains("issuer_ledger"), "{out}");
    assert!(!out.contains("spent_nullifiers"), "{out}");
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

#[test]
fn regression_legal_hold_places_without_owner_key() {
    let (_owner, mut bundle) = fresh_bundle();
    let signed_header = bundle.header_sig.clone();
    let prefix_len = bundle.chain_hashes.len();
    let authority = sk(0x66);
    let trusted = [authority.compressed_pubkey()];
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
    place_legal_hold(&mut bundle, hold, &trusted).unwrap();
    assert_eq!(bundle.header_sig, signed_header);
    assert_eq!(bundle.chain_hashes.len(), prefix_len + 1);
    crate::bundle::verify_bundle_header(&bundle).unwrap();

    let json_hold = dispatch_json(
        "place_legal_hold",
        &format!(
            r#"{{"bundle":{},"authority_sk_hex":"{}","hold_id":"hold-json","placed_unix":1700000050,"reason":"court-order","trusted_hold_authorities":["{}"]}}"#,
            crate::bundle::bundle_to_json(&fresh_bundle().1),
            hex_encode(&[0x66; 32]),
            hex_encode(&authority.compressed_pubkey())
        ),
    );
    assert!(json_hold.contains("\"ok\":true"), "{json_hold}");
}

#[test]
fn regression_self_signed_agent_claim_without_trust_anchor_fails() {
    let attacker = sk(0x88);
    let forged = create_record_bundle(
        &attacker,
        &sample_records(),
        1_700_000_000,
        &[0x22; 32],
        &[0x33; 32],
    )
    .unwrap();
    let agent = sk(0x21);
    let cap = grant_agent_read(
        &forged,
        &attacker,
        agent.compressed_pubkey(),
        vec!["ins-1".into()],
        vec!["insurance.active_through".into()],
        1_700_000_000,
        1_800_000_000,
        &[0x31; 32],
    )
    .unwrap();
    let (_owner, real) = fresh_bundle();
    assert!(verify_agent_claim(
        &forged,
        &cap,
        "ins-1",
        "insurance.active_through",
        "2027-12-31",
        1_700_000_200,
        forged.epoch,
        &real.owner_pubkey,
        &real.bundle_id,
        &[],
    )
    .is_err());

    let missing_anchor = dispatch_json(
        "verify_agent_claim",
        r#"{"bundle":{},"capability":{},"record_id":"ins-1","claim_field":"insurance.active_through","value":"2027-12-31","now_unix":1700000200,"trusted_epoch":1,"revocations":[]}"#,
    );
    assert!(missing_anchor.contains("\"ok\":false"), "{missing_anchor}");
}

#[test]
fn regression_agent_claim_requires_bundle_epoch_match() {
    let (owner, bundle) = fresh_bundle();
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
    assert!(verify_agent_claim(
        &bundle,
        &cap,
        "ins-1",
        "insurance.active_through",
        "2027-12-31",
        1_700_000_200,
        bundle.epoch + 1,
        &bundle.owner_pubkey,
        &bundle.bundle_id,
        &[],
    )
    .is_err());
}

#[test]
fn regression_grant_rejects_unauthenticated_header() {
    let (owner, mut bundle) = fresh_bundle();
    bundle.records_commit[0].fields[0].commit_hex = "11".repeat(32);
    let agent = sk(0x21);
    assert!(grant_agent_read(
        &bundle,
        &owner,
        agent.compressed_pubkey(),
        vec!["deed-1".into()],
        vec!["parcel".into()],
        1_700_000_000,
        1_800_000_000,
        &[0x31; 32],
    )
    .is_err());
}

#[test]
fn regression_transfer_verify_rejects_resigned_broken_nonce_or_tag() {
    let (seller, bundle) = fresh_bundle();
    let buyer = sk(0x44);
    let mut proof = transfer_record_bundle(
        &bundle,
        &seller,
        &buyer,
        1_700_000_100,
        &[0x55; 32],
        None,
        &[],
    )
    .unwrap();
    proof.bundle.data_tag[0] ^= 0xff;
    sign_bundle_header(&mut proof.bundle, &buyer).unwrap();
    assert!(
        verify_record_bundle_transfer(&bundle, &proof, None, 1_700_000_100, &[], None).is_err()
    );

    let mut proof = transfer_record_bundle(
        &bundle,
        &seller,
        &buyer,
        1_700_000_100,
        &[0x55; 32],
        None,
        &[],
    )
    .unwrap();
    proof.bundle.data_nonce[0] ^= 0xff;
    sign_bundle_header(&mut proof.bundle, &buyer).unwrap();
    assert!(
        verify_record_bundle_transfer(&bundle, &proof, None, 1_700_000_100, &[], None).is_err()
    );
}

#[test]
fn regression_transfer_verify_rejects_created_unix_or_extra_chain_leaf() {
    let (seller, bundle) = fresh_bundle();
    let buyer = sk(0x44);
    let mut proof = transfer_record_bundle(
        &bundle,
        &seller,
        &buyer,
        1_700_000_100,
        &[0x55; 32],
        None,
        &[],
    )
    .unwrap();
    proof.bundle.created_unix = proof.bundle.created_unix.saturating_add(1);
    sign_bundle_header(&mut proof.bundle, &buyer).unwrap();
    assert!(
        verify_record_bundle_transfer(&bundle, &proof, None, 1_700_000_100, &[], None).is_err()
    );

    let mut proof = transfer_record_bundle(
        &bundle,
        &seller,
        &buyer,
        1_700_000_100,
        &[0x55; 32],
        None,
        &[],
    )
    .unwrap();
    proof.bundle.chain_hashes.push(dcan_leaf_hex(b"extra-leaf"));
    let anchor = seal_dcan(
        &proof.bundle.chain_hashes,
        proof.bundle.transfer_seq.saturating_add(1).max(1),
    )
    .unwrap();
    proof.bundle.prev_anchor_digest = anchor.merkle_root;
    proof.dcan_payload = anchor.encode().unwrap();
    sign_bundle_header(&mut proof.bundle, &buyer).unwrap();
    assert!(
        verify_record_bundle_transfer(&bundle, &proof, None, 1_700_000_100, &[], None).is_err()
    );
}

#[test]
fn regression_quota_and_redemption_index_reject_u32_overflow() {
    let overflow_quota = dispatch_json(
        "issue_loyalty_pass",
        &format!(
            r#"{{"issuer_sk_hex":"{}","holder_address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","vault_commitment":"{}","perk_id":"oil-change","quota":4294967296,"issued_at_unix":1700000000,"expires_at_unix":1800000000,"entropy_hex":"{}"}}"#,
            hex_encode(&[0x51; 32]),
            hex_encode(&[0x61; 32]),
            hex_encode(&[0x71; 32])
        ),
    );
    assert!(overflow_quota.contains("\"ok\":false"), "{overflow_quota}");
    assert!(overflow_quota.contains("quota"), "{overflow_quota}");

    let overflow_index = dispatch_json(
        "redeem_perk",
        r#"{"pass":{},"holder_address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","redemption_index":4294967296,"now_unix":1700000100,"issuer_pubkey":"02"}"#,
    );
    assert!(overflow_index.contains("\"ok\":false"), "{overflow_index}");
    assert!(
        overflow_index.contains("redemption_index") || overflow_index.contains("u32"),
        "{overflow_index}"
    );
}
