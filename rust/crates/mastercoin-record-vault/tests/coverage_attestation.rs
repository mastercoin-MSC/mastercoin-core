//! Adversarial fail-closed tests for mastercoin-coverage-proof/v1.

use mastercoin_record_vault::coverage_attestation::{
    holder_policy_commitment, sign_coverage_attestation, verify_coverage_attestation,
    verify_coverage_attestation_json, CoverageAttestation, CoverageVerifyRequest, FreshnessAnchor,
    HolderOpening, MAX_COVERAGE_HOST_JSON_BYTES, MAX_COVERAGE_PRESENTER_JSON_BYTES,
    MAX_REVOCATION_BITS_HEX_CHARS,
};
use mastercoin_record_vault::l1_anchor::{
    coverage_state_root, decode_mccv1, encode_mccv1, mccv1_class_c_script, underwriter_id,
    CoverageL1Anchor,
};
use mastercoin_record_vault::reserve_proof::{sign_reserve_proof, ReserveProof};
use mastercoin_record_vault::underwriter_registry::{
    new_revocation_bitmap, sign_revocation_bitmap, UnderwriterRegistry,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::Network;

fn sk_from(byte: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[31] = byte;
    SecretKey::from_bytes(b, Network::Regtest).expect("secret")
}

struct Fixture {
    underwriter: SecretKey,
    holder: SecretKey,
    attestation: CoverageAttestation,
    reserve: mastercoin_record_vault::ReserveProof,
    revocation: mastercoin_record_vault::RevocationBitmap,
    holder_commitment: [u8; 32],
    holder_opening: HolderOpening,
    freshness: FreshnessAnchor,
    now: u64,
    amount: u64,
}

fn fixture() -> Fixture {
    let underwriter = sk_from(0x11);
    let holder = sk_from(0x22);
    let uw_pk = underwriter.compressed_pubkey();
    let holder_pk = holder.compressed_pubkey();
    let policy_id = sha256(b"policy-home-warranty-001");
    let doc_hash = sha256(b"full-policy-document-bytes-not-revealed");
    let salt = sha256(b"holder-salt-001");
    let holder_commitment =
        holder_policy_commitment(&holder_pk, &policy_id, &doc_hash, &salt).unwrap();

    let assets = sha256(b"offchain-reserve-evidence-v1");
    let reserve = sign_reserve_proof(
        &underwriter,
        ReserveProof {
            underwriter_pubkey: uw_pk,
            epoch: 7,
            reserve_floor: 1_000_000,
            assets_commitment: assets,
            commitment: [0u8; 32],
            signature_der: Vec::new(),
        },
    )
    .unwrap();

    let mut bitmap = new_revocation_bitmap(uw_pk, 7, 64).unwrap();
    bitmap.set_revoked(3, true).unwrap(); // unrelated lapsed policy
    let revocation = sign_revocation_bitmap(&underwriter, bitmap).unwrap();

    let attestation = sign_coverage_attestation(
        &underwriter,
        CoverageAttestation {
            underwriter_pubkey: uw_pk,
            policy_id,
            policy_index: 5,
            policy_commitment: holder_commitment,
            coverage_ceiling: 250_000,
            reserve_floor_commitment: reserve.commitment,
            valid_from: 1_700_000_000,
            valid_until: 1_800_000_000,
            revocation_epoch: 7,
            signature_der: Vec::new(),
        },
    )
    .unwrap();

    let freshness = FreshnessAnchor {
        expected_underwriter_pubkey: uw_pk,
        min_revocation_epoch: revocation.epoch,
        expected_merkle_root: revocation.merkle_root,
    };

    Fixture {
        underwriter,
        holder,
        attestation,
        reserve,
        revocation,
        holder_commitment,
        holder_opening: HolderOpening {
            holder_pubkey: holder_pk,
            policy_document_hash: doc_hash,
            salt,
        },
        freshness,
        now: 1_750_000_000,
        amount: 100_000,
    }
}

fn verify_ok(f: &Fixture) -> Result<(), String> {
    verify_coverage_attestation(&CoverageVerifyRequest {
        attestation: &f.attestation,
        reserve_proof: &f.reserve,
        revocation: &f.revocation,
        holder_policy_commitment: f.holder_commitment,
        holder_opening: &f.holder_opening,
        requested_amount: f.amount,
        now_unix: f.now,
        registry: None,
        freshness: Some(&f.freshness),
    })
}

#[test]
fn valid_coverage_attestation_passes() {
    let f = fixture();
    verify_ok(&f).expect("valid fixture must pass");
}

#[test]
fn forged_underwriter_signature_fails_closed() {
    let mut f = fixture();
    let attacker = sk_from(0x33);
    // Re-sign with a different key while leaving the claimed underwriter pubkey.
    let digest = f.attestation.digest().unwrap();
    f.attestation.signature_der = attacker.sign_ecdsa_der(&digest);
    let err = verify_ok(&f).unwrap_err();
    assert!(
        err.contains("forged") || err.contains("invalid") || err.contains("signature"),
        "{err}"
    );
}

#[test]
fn expired_policy_fails_closed() {
    let mut f = fixture();
    f.now = f.attestation.valid_until + 1;
    let err = verify_ok(&f).unwrap_err();
    assert!(err.contains("expired"), "{err}");
}

#[test]
fn revoked_policy_in_bitmap_fails_closed() {
    let mut f = fixture();
    let mut bitmap = new_revocation_bitmap(f.underwriter.compressed_pubkey(), 7, 64).unwrap();
    bitmap
        .set_revoked(f.attestation.policy_index, true)
        .unwrap();
    f.revocation = sign_revocation_bitmap(&f.underwriter, bitmap).unwrap();
    let err = verify_ok(&f).unwrap_err();
    assert!(err.contains("revoked") || err.contains("lapsed"), "{err}");
}

#[test]
fn under_insured_escrow_amount_fails_closed() {
    let mut f = fixture();
    f.amount = f.attestation.coverage_ceiling + 1;
    let err = verify_ok(&f).unwrap_err();
    assert!(err.contains("under-insured"), "{err}");
}

#[test]
fn mismatched_holder_commitment_fails_closed() {
    let mut f = fixture();
    f.attestation.policy_commitment[0] ^= 0xff;
    f.attestation = sign_coverage_attestation(&f.underwriter, f.attestation.clone()).unwrap();
    let err = verify_ok(&f).unwrap_err();
    assert!(err.contains("mismatched holder"), "{err}");
}

#[test]
fn tampered_reserve_commitment_fails_closed() {
    let mut f = fixture();
    f.reserve.commitment[0] ^= 0x01;
    let err = verify_ok(&f).unwrap_err();
    assert!(err.contains("tampered reserve"), "{err}");
}

#[test]
fn tampered_attestation_reserve_binding_fails_closed() {
    let mut f = fixture();
    // Keep a valid reserve proof, but point the attestation at a different commitment
    // and re-sign so the failure is the binding check, not the attestation signature.
    f.attestation.reserve_floor_commitment[1] ^= 0x02;
    f.attestation = sign_coverage_attestation(&f.underwriter, f.attestation.clone()).unwrap();
    let err = verify_ok(&f).unwrap_err();
    assert!(err.contains("tampered reserve"), "{err}");
}

#[test]
fn not_yet_valid_policy_fails_closed() {
    let mut f = fixture();
    f.now = f.attestation.valid_from - 1;
    let err = verify_ok(&f).unwrap_err();
    assert!(err.contains("not yet valid"), "{err}");
}

#[test]
fn unregistered_underwriter_fails_closed() {
    let f = fixture();
    let registry = UnderwriterRegistry::new();
    let err = verify_coverage_attestation(&CoverageVerifyRequest {
        attestation: &f.attestation,
        reserve_proof: &f.reserve,
        revocation: &f.revocation,
        holder_policy_commitment: f.holder_commitment,
        holder_opening: &f.holder_opening,
        requested_amount: f.amount,
        now_unix: f.now,
        registry: Some(&registry),
        freshness: None,
    })
    .unwrap_err();
    assert!(err.contains("not registered"), "{err}");
}

#[test]
fn registered_underwriter_passes() {
    let f = fixture();
    let mut registry = UnderwriterRegistry::new();
    registry
        .register(
            f.attestation.underwriter_pubkey,
            f.revocation.epoch,
            f.revocation.merkle_root,
        )
        .unwrap();
    verify_coverage_attestation(&CoverageVerifyRequest {
        attestation: &f.attestation,
        reserve_proof: &f.reserve,
        revocation: &f.revocation,
        holder_policy_commitment: f.holder_commitment,
        holder_opening: &f.holder_opening,
        requested_amount: f.amount,
        now_unix: f.now,
        registry: Some(&registry),
        freshness: None,
    })
    .unwrap();
}

#[test]
fn mccv1_roundtrip_and_class_c_size() {
    let f = fixture();
    let digest = f.attestation.digest().unwrap();
    let root = coverage_state_root(&f.reserve.commitment, &f.revocation.merkle_root, &digest);
    let anchor = CoverageL1Anchor {
        epoch: 7,
        state_root: root,
        expiry_unix: 1_800_000_000,
        underwriter_id: underwriter_id(&f.attestation.underwriter_pubkey),
    };
    let body = encode_mccv1(&anchor).unwrap();
    let decoded = decode_mccv1(&body, f.now).unwrap();
    assert_eq!(decoded, anchor);
    let script = mccv1_class_c_script(&anchor).unwrap();
    assert!(script.len() <= 83, "script len {}", script.len());
    assert_eq!(script[0], 0x6a);
}

#[test]
fn holder_commitment_hides_document_and_is_deterministic() {
    let f = fixture();
    let holder_pk = f.holder.compressed_pubkey();
    let policy_id = f.attestation.policy_id;
    let a = holder_policy_commitment(
        &holder_pk,
        &policy_id,
        &sha256(b"full-policy-document-bytes-not-revealed"),
        &sha256(b"holder-salt-001"),
    )
    .unwrap();
    let b = holder_policy_commitment(
        &holder_pk,
        &policy_id,
        &sha256(b"full-policy-document-bytes-not-revealed"),
        &sha256(b"holder-salt-001"),
    )
    .unwrap();
    assert_eq!(a, b);
    assert_eq!(a, f.holder_commitment);
}

fn presenter_json_fixture(f: &Fixture) -> String {
    format!(
        concat!(
            "{{",
            "\"holder_policy_commitment_hex\":\"{holder}\",",
            "\"holder_pubkey_hex\":\"{hpk}\",",
            "\"policy_document_hash_hex\":\"{doch}\",",
            "\"holder_salt_hex\":\"{salt}\",",
            "\"underwriter_pubkey_hex\":\"{uw}\",",
            "\"policy_id_hex\":\"{pid}\",",
            "\"policy_index\":{idx},",
            "\"policy_commitment_hex\":\"{pc}\",",
            "\"coverage_ceiling\":{ceil},",
            "\"reserve_floor_commitment_hex\":\"{rfc}\",",
            "\"valid_from\":{vf},",
            "\"valid_until\":{vu},",
            "\"revocation_epoch\":{re},",
            "\"attestation_signature_der_hex\":\"{asig}\",",
            "\"reserve_underwriter_pubkey_hex\":\"{ruw}\",",
            "\"reserve_epoch\":{rep},",
            "\"reserve_floor\":{rfloor},",
            "\"assets_commitment_hex\":\"{ac}\",",
            "\"reserve_commitment_hex\":\"{rc}\",",
            "\"reserve_signature_der_hex\":\"{rsig}\",",
            "\"revocation_bit_len\":{blen},",
            "\"revocation_underwriter_pubkey_hex\":\"{buw}\",",
            "\"revocation_bitmap_epoch\":{bep},",
            "\"revocation_bits_hex\":\"{bits}\",",
            "\"revocation_merkle_root_hex\":\"{bmr}\",",
            "\"revocation_signature_der_hex\":\"{bsig}\"",
            "}}"
        ),
        holder = hex::encode(&f.holder_commitment),
        hpk = hex::encode(&f.holder_opening.holder_pubkey),
        doch = hex::encode(&f.holder_opening.policy_document_hash),
        salt = hex::encode(&f.holder_opening.salt),
        uw = hex::encode(&f.attestation.underwriter_pubkey),
        pid = hex::encode(&f.attestation.policy_id),
        idx = f.attestation.policy_index,
        pc = hex::encode(&f.attestation.policy_commitment),
        ceil = f.attestation.coverage_ceiling,
        rfc = hex::encode(&f.attestation.reserve_floor_commitment),
        vf = f.attestation.valid_from,
        vu = f.attestation.valid_until,
        re = f.attestation.revocation_epoch,
        asig = hex::encode(&f.attestation.signature_der),
        ruw = hex::encode(&f.reserve.underwriter_pubkey),
        rep = f.reserve.epoch,
        rfloor = f.reserve.reserve_floor,
        ac = hex::encode(&f.reserve.assets_commitment),
        rc = hex::encode(&f.reserve.commitment),
        rsig = hex::encode(&f.reserve.signature_der),
        blen = f.revocation.bit_len,
        buw = hex::encode(&f.revocation.underwriter_pubkey),
        bep = f.revocation.epoch,
        bits = hex::encode(&f.revocation.bits),
        bmr = hex::encode(&f.revocation.merkle_root),
        bsig = hex::encode(&f.revocation.signature_der),
    )
}

fn host_json_fixture(f: &Fixture) -> String {
    format!(
        concat!(
            "{{",
            "\"now_unix\":{now},",
            "\"requested_amount\":{amount},",
            "\"expected_underwriter_pubkey_hex\":\"{expuw}\",",
            "\"min_revocation_epoch\":{minep},",
            "\"expected_revocation_merkle_root_hex\":\"{exproot}\"",
            "}}"
        ),
        now = f.now,
        amount = f.amount,
        expuw = hex::encode(&f.freshness.expected_underwriter_pubkey),
        minep = f.freshness.min_revocation_epoch,
        exproot = hex::encode(&f.freshness.expected_merkle_root),
    )
}

fn verify_json_fixture(f: &Fixture) -> Result<String, String> {
    verify_coverage_attestation_json(&presenter_json_fixture(f), &host_json_fixture(f))
}

#[test]
fn json_verifier_accepts_valid_and_rejects_expired() {
    let f = fixture();
    let ok = verify_json_fixture(&f).unwrap();
    assert!(ok.contains("\"ok\":true"), "{ok}");

    let mut expired = fixture();
    expired.now = expired.attestation.valid_until + 5;
    let err = verify_json_fixture(&expired).unwrap_err();
    assert!(err.contains("expired"), "{err}");
}

#[test]
fn missing_freshness_fails_closed() {
    let f = fixture();
    let err = verify_coverage_attestation(&CoverageVerifyRequest {
        attestation: &f.attestation,
        reserve_proof: &f.reserve,
        revocation: &f.revocation,
        holder_policy_commitment: f.holder_commitment,
        holder_opening: &f.holder_opening,
        requested_amount: f.amount,
        now_unix: f.now,
        registry: None,
        freshness: None,
    })
    .unwrap_err();
    assert!(err.contains("freshness required"), "{err}");
}

#[test]
fn stale_revocation_bitmap_fails_closed() {
    let mut f = fixture();
    f.freshness.min_revocation_epoch = f.revocation.epoch + 1;
    let err = verify_ok(&f).unwrap_err();
    assert!(err.contains("stale revocation"), "{err}");
}

#[test]
fn json_stale_bitmap_against_host_pin_fails_closed() {
    let mut f = fixture();
    // Host pin is a newer epoch than the presenter-supplied triple.
    f.freshness.min_revocation_epoch = 8;
    let err = verify_json_fixture(&f).unwrap_err();
    assert!(err.contains("stale revocation"), "{err}");
}

#[test]
fn registry_wrong_merkle_root_fails_closed() {
    let f = fixture();
    let mut registry = UnderwriterRegistry::new();
    let mut wrong = f.revocation.merkle_root;
    wrong[0] ^= 0xff;
    registry
        .register(f.attestation.underwriter_pubkey, f.revocation.epoch, wrong)
        .unwrap();
    let err = verify_coverage_attestation(&CoverageVerifyRequest {
        attestation: &f.attestation,
        reserve_proof: &f.reserve,
        revocation: &f.revocation,
        holder_policy_commitment: f.holder_commitment,
        holder_opening: &f.holder_opening,
        requested_amount: f.amount,
        now_unix: f.now,
        registry: Some(&registry),
        freshness: None,
    })
    .unwrap_err();
    assert!(err.contains("merkle_root"), "{err}");
}

#[test]
fn same_epoch_registry_root_change_rejected() {
    let f = fixture();
    let mut registry = UnderwriterRegistry::new();
    registry
        .register(
            f.attestation.underwriter_pubkey,
            f.revocation.epoch,
            f.revocation.merkle_root,
        )
        .unwrap();
    let mut other = f.revocation.merkle_root;
    other[1] ^= 0x01;
    let err = registry
        .register(f.attestation.underwriter_pubkey, f.revocation.epoch, other)
        .unwrap_err();
    assert!(err.contains("same-epoch"), "{err}");
}

#[test]
fn copied_commitment_without_opening_fails_closed() {
    let mut f = fixture();
    f.holder_opening.salt[0] ^= 0x5a;
    let err = verify_ok(&f).unwrap_err();
    assert!(err.contains("holder opening"), "{err}");
}

#[test]
fn json_missing_freshness_pin_fails_closed() {
    let f = fixture();
    let host = host_json_fixture(&f).replace(
        &format!(
            "\"min_revocation_epoch\":{},",
            f.freshness.min_revocation_epoch
        ),
        "",
    );
    let err = verify_coverage_attestation_json(&presenter_json_fixture(&f), &host).unwrap_err();
    assert!(
        err.contains("min_revocation_epoch") || err.contains("missing"),
        "{err}"
    );
}

#[test]
fn zero_now_unix_fails_closed() {
    let mut f = fixture();
    f.now = 0;
    let err = verify_ok(&f).unwrap_err();
    assert!(err.contains("now_unix"), "{err}");
}

#[test]
fn zero_valid_from_fails_closed() {
    let mut f = fixture();
    f.attestation.valid_from = 0;
    let err = sign_coverage_attestation(&f.underwriter, f.attestation.clone()).unwrap_err();
    assert!(err.contains("valid_from"), "{err}");
    let err = verify_ok(&f).unwrap_err();
    assert!(
        err.contains("valid_from") || err.contains("signature") || err.contains("forged"),
        "{err}"
    );
}

#[test]
fn json_unpinned_underwriter_fails_closed() {
    let mut f = fixture();
    let attacker = sk_from(0x44);
    f.freshness.expected_underwriter_pubkey = attacker.compressed_pubkey();
    let err = verify_json_fixture(&f).unwrap_err();
    assert!(
        err.contains("host-pinned issuer") || err.contains("underwriter"),
        "{err}"
    );
}

#[test]
fn json_missing_expected_underwriter_fails_closed() {
    let f = fixture();
    let host = host_json_fixture(&f).replace(
        &format!(
            "\"expected_underwriter_pubkey_hex\":\"{}\",",
            hex::encode(&f.freshness.expected_underwriter_pubkey)
        ),
        "",
    );
    let err = verify_coverage_attestation_json(&presenter_json_fixture(&f), &host).unwrap_err();
    assert!(
        err.contains("expected_underwriter_pubkey_hex") || err.contains("missing"),
        "{err}"
    );
}

#[test]
fn self_signed_unregistered_underwriter_fails_closed() {
    let mut f = fixture();
    let attacker = sk_from(0x55);
    let attacker_pk = attacker.compressed_pubkey();
    f.reserve.underwriter_pubkey = attacker_pk;
    f.reserve = sign_reserve_proof(&attacker, f.reserve.clone()).unwrap();
    let mut bitmap = new_revocation_bitmap(attacker_pk, 7, 64).unwrap();
    bitmap.set_revoked(3, true).unwrap();
    f.revocation = sign_revocation_bitmap(&attacker, bitmap).unwrap();
    f.attestation.underwriter_pubkey = attacker_pk;
    f.attestation.reserve_floor_commitment = f.reserve.commitment;
    f.attestation = sign_coverage_attestation(&attacker, f.attestation.clone()).unwrap();
    // Host pin still names the real underwriter; a self-signed triple must fail.
    let err = verify_ok(&f).unwrap_err();
    assert!(err.contains("host-pinned issuer"), "{err}");
}

#[test]
fn freshness_zero_merkle_root_fails_closed() {
    let mut f = fixture();
    f.freshness.expected_merkle_root = [0u8; 32];
    let err = verify_ok(&f).unwrap_err();
    assert!(err.contains("merkle_root"), "{err}");
}

#[test]
fn registry_and_freshness_must_both_pass() {
    let f = fixture();
    let mut registry = UnderwriterRegistry::new();
    registry
        .register(
            f.attestation.underwriter_pubkey,
            f.revocation.epoch,
            f.revocation.merkle_root,
        )
        .unwrap();
    let mut stale = f.freshness;
    stale.min_revocation_epoch = f.revocation.epoch + 1;
    let err = verify_coverage_attestation(&CoverageVerifyRequest {
        attestation: &f.attestation,
        reserve_proof: &f.reserve,
        revocation: &f.revocation,
        holder_policy_commitment: f.holder_commitment,
        holder_opening: &f.holder_opening,
        requested_amount: f.amount,
        now_unix: f.now,
        registry: Some(&registry),
        freshness: Some(&stale),
    })
    .unwrap_err();
    assert!(err.contains("stale revocation"), "{err}");
}

#[test]
fn mccv1_zero_now_unix_fails_closed() {
    let f = fixture();
    let digest = f.attestation.digest().unwrap();
    let root = coverage_state_root(&f.reserve.commitment, &f.revocation.merkle_root, &digest);
    let anchor = CoverageL1Anchor {
        epoch: 7,
        state_root: root,
        expiry_unix: 1_800_000_000,
        underwriter_id: underwriter_id(&f.attestation.underwriter_pubkey),
    };
    let body = encode_mccv1(&anchor).unwrap();
    let err = decode_mccv1(&body, 0).unwrap_err();
    assert!(err.contains("now_unix"), "{err}");
}

#[test]
fn json_zero_now_unix_fails_closed() {
    let mut f = fixture();
    f.now = 0;
    let err = verify_json_fixture(&f).unwrap_err();
    assert!(err.contains("now_unix"), "{err}");
}

#[test]
fn presenter_supplied_host_fields_fail_closed() {
    let f = fixture();
    let mut presenter = presenter_json_fixture(&f);
    presenter.pop();
    presenter.push_str(&format!(
        ",\"now_unix\":{},\"requested_amount\":{},\"expected_underwriter_pubkey_hex\":\"{}\",\"min_revocation_epoch\":{},\"expected_revocation_merkle_root_hex\":\"{}\"}}",
        f.now,
        f.amount,
        hex::encode(&f.freshness.expected_underwriter_pubkey),
        f.freshness.min_revocation_epoch,
        hex::encode(&f.freshness.expected_merkle_root),
    ));
    let err = verify_coverage_attestation_json(&presenter, &host_json_fixture(&f)).unwrap_err();
    assert!(
        err.contains("presenter JSON must not supply host-controlled field"),
        "{err}"
    );
}

#[test]
fn oversized_presenter_json_fails_closed_before_parse() {
    let f = fixture();
    let oversized = "x".repeat(MAX_COVERAGE_PRESENTER_JSON_BYTES + 1);
    let err = verify_coverage_attestation_json(&oversized, &host_json_fixture(&f)).unwrap_err();
    assert!(err.contains("presenter JSON exceeds maximum size"), "{err}");
}

#[test]
fn oversized_host_json_fails_closed_before_parse() {
    let f = fixture();
    let oversized = "x".repeat(MAX_COVERAGE_HOST_JSON_BYTES + 1);
    let err = verify_coverage_attestation_json(&presenter_json_fixture(&f), &oversized).unwrap_err();
    assert!(err.contains("host JSON exceeds maximum size"), "{err}");
}

#[test]
fn oversized_revocation_bits_hex_fails_closed_before_decode() {
    let f = fixture();
    let mut presenter = presenter_json_fixture(&f);
    let too_long = "00".repeat(MAX_REVOCATION_BITS_HEX_CHARS / 2 + 1);
    presenter = presenter.replace(
        &format!(
            "\"revocation_bits_hex\":\"{}\"",
            hex::encode(&f.revocation.bits)
        ),
        &format!("\"revocation_bits_hex\":\"{too_long}\""),
    );
    let err = verify_coverage_attestation_json(&presenter, &host_json_fixture(&f)).unwrap_err();
    assert!(
        err.contains("revocation_bits_hex exceeds maximum size"),
        "{err}"
    );
}

#[test]
fn max_bitmap_json_fits_presenter_cap() {
    // 1_048_576 bits = 131_072 bytes = 262_144 hex chars, plus JSON overhead.
    assert!(MAX_REVOCATION_BITS_HEX_CHARS + 2048 < MAX_COVERAGE_PRESENTER_JSON_BYTES);
}
