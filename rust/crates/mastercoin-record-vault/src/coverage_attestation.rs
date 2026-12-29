//! Signed underwriter coverage attestation and fail-closed verifier.

use mastercoin_tx::crypto::{tagged_hash, validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::reserve_proof::{verify_reserve_proof, ReserveProof};
use crate::underwriter_registry::{RevocationBitmap, UnderwriterRegistry, MAX_REVOCATION_BITS};

/// Host-controlled JSON keys. These MUST arrive only in the host parameter.
pub const HOST_CONTROLLED_JSON_KEYS: &[&str] = &[
    "now_unix",
    "requested_amount",
    "expected_underwriter_pubkey_hex",
    "min_revocation_epoch",
    "expected_revocation_merkle_root_hex",
];

/// Presenter JSON cap. Large enough for a max-size hex bitmap plus the signed triple.
pub const MAX_COVERAGE_PRESENTER_JSON_BYTES: usize = 384 * 1024;
/// Host JSON cap for pins, `now_unix`, and `requested_amount`.
pub const MAX_COVERAGE_HOST_JSON_BYTES: usize = 2 * 1024;
/// Hex length of a max-size revocation bitmap (`MAX_REVOCATION_BITS / 8 * 2`).
pub const MAX_REVOCATION_BITS_HEX_CHARS: usize = (MAX_REVOCATION_BITS as usize / 8) * 2;

/// Protocol profile identifier.
pub const COVERAGE_PROFILE_V1: &str = "mastercoin-coverage-proof/v1";

/// Domain tag for `CoverageAttestation` ECDSA digests.
pub const COVERAGE_ATTEST_TAG: &str = "MC_COVERAGE_ATTEST_V1";

const HOLDER_COMMIT_DOMAIN: &[u8] = b"mastercoin-coverage-proof/v1/holder";

/// Signed underwriter statement that a policy commitment is active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageAttestation {
    pub underwriter_pubkey: [u8; 33],
    pub policy_id: [u8; 32],
    pub policy_index: u32,
    pub policy_commitment: [u8; 32],
    pub coverage_ceiling: u64,
    pub reserve_floor_commitment: [u8; 32],
    pub valid_from: u64,
    pub valid_until: u64,
    pub revocation_epoch: u64,
    pub signature_der: Vec<u8>,
}

/// Holder opening of the hiding commitment. The policy document itself is
/// never an input; possession of this opening is the holder-side proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderOpening {
    pub holder_pubkey: [u8; 33],
    pub policy_document_hash: [u8; 32],
    pub salt: [u8; 32],
}

/// Host-supplied freshness pin from a trusted channel (not the presenter).
/// The presented underwriter, bitmap epoch, and Merkle root MUST match this pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessAnchor {
    pub expected_underwriter_pubkey: [u8; 33],
    pub min_revocation_epoch: u64,
    pub expected_merkle_root: [u8; 32],
}

/// Inputs required by the fail-closed verifier.
#[derive(Debug, Clone)]
pub struct CoverageVerifyRequest<'a> {
    pub attestation: &'a CoverageAttestation,
    pub reserve_proof: &'a ReserveProof,
    pub revocation: &'a RevocationBitmap,
    pub holder_policy_commitment: [u8; 32],
    pub holder_opening: &'a HolderOpening,
    pub requested_amount: u64,
    pub now_unix: u64,
    pub registry: Option<&'a UnderwriterRegistry>,
    pub freshness: Option<&'a FreshnessAnchor>,
}

fn is_zero32(b: &[u8; 32]) -> bool {
    b.iter().all(|&x| x == 0)
}

fn ct_eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for i in 0..32 {
        acc |= a[i] ^ b[i];
    }
    acc == 0
}

/// Holder-side hiding commitment. The policy document is never an input to
/// verification — only this 32-byte value is compared.
pub fn holder_policy_commitment(
    holder_pubkey: &[u8; 33],
    policy_id: &[u8; 32],
    policy_document_hash: &[u8; 32],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    validate_compressed_pubkey(holder_pubkey)?;
    if is_zero32(policy_id) {
        return Err("policy_id must not be all-zero".to_string());
    }
    if is_zero32(policy_document_hash) {
        return Err("policy_document_hash must not be all-zero".to_string());
    }
    if is_zero32(salt) {
        return Err("salt must not be all-zero".to_string());
    }
    let mut pre = Vec::with_capacity(HOLDER_COMMIT_DOMAIN.len() + 33 + 32 + 32 + 32);
    pre.extend_from_slice(HOLDER_COMMIT_DOMAIN);
    pre.extend_from_slice(holder_pubkey);
    pre.extend_from_slice(policy_id);
    pre.extend_from_slice(policy_document_hash);
    pre.extend_from_slice(salt);
    Ok(sha256(&pre))
}

impl CoverageAttestation {
    pub fn canonical_body(&self) -> Result<Vec<u8>, String> {
        validate_compressed_pubkey(&self.underwriter_pubkey)?;
        if is_zero32(&self.policy_id) {
            return Err("policy_id must not be all-zero".to_string());
        }
        if is_zero32(&self.policy_commitment) {
            return Err("policy_commitment must not be all-zero".to_string());
        }
        if is_zero32(&self.reserve_floor_commitment) {
            return Err("reserve_floor_commitment must not be all-zero".to_string());
        }
        if self.coverage_ceiling == 0 {
            return Err("coverage_ceiling must be > 0".to_string());
        }
        if self.valid_from == 0 {
            return Err("valid_from must be >= 1".to_string());
        }
        if self.valid_until == 0 || self.valid_until <= self.valid_from {
            return Err("valid_until must be > valid_from".to_string());
        }
        if self.revocation_epoch == 0 {
            return Err("revocation_epoch must be >= 1".to_string());
        }
        let mut body = Vec::with_capacity(33 + 32 + 4 + 32 + 8 + 32 + 8 + 8 + 8);
        body.extend_from_slice(&self.underwriter_pubkey);
        body.extend_from_slice(&self.policy_id);
        body.extend_from_slice(&self.policy_index.to_be_bytes());
        body.extend_from_slice(&self.policy_commitment);
        body.extend_from_slice(&self.coverage_ceiling.to_be_bytes());
        body.extend_from_slice(&self.reserve_floor_commitment);
        body.extend_from_slice(&self.valid_from.to_be_bytes());
        body.extend_from_slice(&self.valid_until.to_be_bytes());
        body.extend_from_slice(&self.revocation_epoch.to_be_bytes());
        Ok(body)
    }

    pub fn digest(&self) -> Result<[u8; 32], String> {
        Ok(tagged_hash(COVERAGE_ATTEST_TAG, &self.canonical_body()?))
    }
}

/// Sign a coverage attestation with the underwriter key. The pubkey on the
/// attestation MUST match `sk`.
pub fn sign_coverage_attestation(
    sk: &SecretKey,
    mut attestation: CoverageAttestation,
) -> Result<CoverageAttestation, String> {
    let pk = sk.compressed_pubkey();
    if pk != attestation.underwriter_pubkey {
        return Err("underwriter_pubkey does not match signing key".to_string());
    }
    let digest = attestation.digest()?;
    attestation.signature_der = sk.sign_ecdsa_der(&digest);
    Ok(attestation)
}

fn verify_attestation_signature(attestation: &CoverageAttestation) -> Result<(), String> {
    if attestation.signature_der.is_empty() {
        return Err("missing coverage attestation signature".to_string());
    }
    let digest = attestation.digest()?;
    match verify_ecdsa_der(
        &attestation.underwriter_pubkey,
        &digest,
        &attestation.signature_der,
    ) {
        Ok(true) => Ok(()),
        Ok(false) => Err("forged or invalid underwriter coverage signature".to_string()),
        Err(e) => Err(format!("coverage signature rejected: {e}")),
    }
}

/// Fail-closed coverage verifier. Every check must pass.
pub fn verify_coverage_attestation(req: &CoverageVerifyRequest<'_>) -> Result<(), String> {
    let att = req.attestation;
    verify_attestation_signature(att)?;

    if req.now_unix == 0 {
        return Err("now_unix must be >= 1".to_string());
    }
    if req.now_unix < att.valid_from {
        return Err("coverage not yet valid".to_string());
    }
    if req.now_unix > att.valid_until {
        return Err("expired policy".to_string());
    }

    if req.requested_amount == 0 {
        return Err("requested_amount must be > 0".to_string());
    }
    if att.coverage_ceiling < req.requested_amount {
        return Err("under-insured: coverage_ceiling < requested amount".to_string());
    }

    if is_zero32(&req.holder_policy_commitment) {
        return Err("holder policy commitment must not be all-zero".to_string());
    }
    let opened = holder_policy_commitment(
        &req.holder_opening.holder_pubkey,
        &att.policy_id,
        &req.holder_opening.policy_document_hash,
        &req.holder_opening.salt,
    )?;
    if !ct_eq32(&opened, &req.holder_policy_commitment) {
        return Err("holder opening does not match presented commitment".to_string());
    }
    if !ct_eq32(&req.holder_policy_commitment, &att.policy_commitment) {
        return Err("mismatched holder policy commitment".to_string());
    }

    verify_reserve_proof(req.reserve_proof)?;
    if req.reserve_proof.underwriter_pubkey != att.underwriter_pubkey {
        return Err("reserve proof underwriter mismatch".to_string());
    }
    if req.reserve_proof.epoch != att.revocation_epoch {
        return Err("reserve proof epoch mismatch".to_string());
    }
    if !ct_eq32(&req.reserve_proof.commitment, &att.reserve_floor_commitment) {
        return Err("tampered reserve commitment".to_string());
    }
    if req.reserve_proof.reserve_floor < att.coverage_ceiling {
        return Err("reserve floor below coverage ceiling".to_string());
    }

    req.revocation.verify_signature()?;
    if req.revocation.underwriter_pubkey != att.underwriter_pubkey {
        return Err("revocation bitmap underwriter mismatch".to_string());
    }
    if req.revocation.epoch != att.revocation_epoch {
        return Err("revocation epoch mismatch".to_string());
    }
    if req.revocation.is_revoked(att.policy_index)? {
        return Err("revoked or lapsed policy".to_string());
    }

    match (req.registry, req.freshness) {
        (None, None) => {
            return Err(
                "freshness required: supply UnderwriterRegistry or FreshnessAnchor".to_string(),
            );
        }
        (registry, freshness) => {
            if let Some(registry) = registry {
                registry.check_bitmap(att, req.revocation)?;
            }
            if let Some(fresh) = freshness {
                check_freshness_anchor(att, req.reserve_proof, req.revocation, fresh)?;
            }
        }
    }
    Ok(())
}

fn check_freshness_anchor(
    att: &CoverageAttestation,
    reserve: &ReserveProof,
    revocation: &RevocationBitmap,
    fresh: &FreshnessAnchor,
) -> Result<(), String> {
    validate_compressed_pubkey(&fresh.expected_underwriter_pubkey)?;
    if fresh.expected_underwriter_pubkey != att.underwriter_pubkey
        || fresh.expected_underwriter_pubkey != reserve.underwriter_pubkey
        || fresh.expected_underwriter_pubkey != revocation.underwriter_pubkey
    {
        return Err("underwriter is not the host-pinned issuer".to_string());
    }
    if fresh.min_revocation_epoch == 0 {
        return Err("min_revocation_epoch must be >= 1".to_string());
    }
    if is_zero32(&fresh.expected_merkle_root) {
        return Err("freshness merkle_root must not be all-zero".to_string());
    }
    if revocation.epoch < fresh.min_revocation_epoch
        || att.revocation_epoch < fresh.min_revocation_epoch
    {
        return Err("stale revocation bitmap".to_string());
    }
    if revocation.epoch != fresh.min_revocation_epoch {
        return Err("presented revocation epoch is not the pinned latest".to_string());
    }
    if !ct_eq32(&revocation.merkle_root, &fresh.expected_merkle_root) {
        return Err("presented revocation merkle_root does not match freshness pin".to_string());
    }
    Ok(())
}

fn parse_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let trimmed = s.trim();
    if trimmed.len() != N * 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be exactly {} hex characters", N * 2));
    }
    let raw = hex::decode(trimmed).map_err(|_| format!("invalid {label}"))?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

fn reject_oversized(json: &str, max: usize, label: &str) -> Result<(), String> {
    if json.len() > max {
        return Err(format!("{label} exceeds maximum size ({max} bytes)"));
    }
    Ok(())
}

fn parse_hex_vec(s: &str, label: &str) -> Result<Vec<u8>, String> {
    parse_hex_vec_bounded(s, label, usize::MAX)
}

fn parse_hex_vec_bounded(s: &str, label: &str, max_hex_chars: usize) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    if trimmed.len() > max_hex_chars {
        return Err(format!("{label} exceeds maximum size ({max_hex_chars} hex chars)"));
    }
    if trimmed.is_empty()
        || trimmed.len() % 2 != 0
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!("{label} must be even-length hex"));
    }
    hex::decode(trimmed).map_err(|_| format!("invalid {label}"))
}

/// JSON verifier used by the WASM entrypoint. Fail-closed on any parse error.
/// Host-controlled fields are read only from `host_json`. Presenter copies of
/// those keys are rejected.
pub fn verify_coverage_attestation_json(
    presenter_json: &str,
    host_json: &str,
) -> Result<String, String> {
    use crate::json::{json_has_key, json_req_str, json_req_u64};

    reject_oversized(
        presenter_json,
        MAX_COVERAGE_PRESENTER_JSON_BYTES,
        "presenter JSON",
    )?;
    reject_oversized(host_json, MAX_COVERAGE_HOST_JSON_BYTES, "host JSON")?;
    for key in HOST_CONTROLLED_JSON_KEYS {
        if json_has_key(presenter_json, key)? {
            return Err(format!(
                "presenter JSON must not supply host-controlled field '{key}'"
            ));
        }
    }

    let now_unix = json_req_u64(host_json, "now_unix")?;
    if now_unix == 0 {
        return Err("now_unix must be >= 1".to_string());
    }
    let requested_amount = json_req_u64(host_json, "requested_amount")?;
    let holder_policy_commitment = parse_hex_fixed::<32>(
        &json_req_str(presenter_json, "holder_policy_commitment_hex")?,
        "holder_policy_commitment_hex",
    )?;
    let holder_opening = HolderOpening {
        holder_pubkey: parse_hex_fixed::<33>(
            &json_req_str(presenter_json, "holder_pubkey_hex")?,
            "holder_pubkey_hex",
        )?,
        policy_document_hash: parse_hex_fixed::<32>(
            &json_req_str(presenter_json, "policy_document_hash_hex")?,
            "policy_document_hash_hex",
        )?,
        salt: parse_hex_fixed::<32>(
            &json_req_str(presenter_json, "holder_salt_hex")?,
            "holder_salt_hex",
        )?,
    };
    let freshness = FreshnessAnchor {
        expected_underwriter_pubkey: parse_hex_fixed::<33>(
            &json_req_str(host_json, "expected_underwriter_pubkey_hex")?,
            "expected_underwriter_pubkey_hex",
        )?,
        min_revocation_epoch: json_req_u64(host_json, "min_revocation_epoch")?,
        expected_merkle_root: parse_hex_fixed::<32>(
            &json_req_str(host_json, "expected_revocation_merkle_root_hex")?,
            "expected_revocation_merkle_root_hex",
        )?,
    };

    let attestation = CoverageAttestation {
        underwriter_pubkey: parse_hex_fixed::<33>(
            &json_req_str(presenter_json, "underwriter_pubkey_hex")?,
            "underwriter_pubkey_hex",
        )?,
        policy_id: parse_hex_fixed::<32>(
            &json_req_str(presenter_json, "policy_id_hex")?,
            "policy_id_hex",
        )?,
        policy_index: {
            let idx = json_req_u64(presenter_json, "policy_index")?;
            if idx > u32::MAX as u64 {
                return Err("policy_index out of u32 range".to_string());
            }
            idx as u32
        },
        policy_commitment: parse_hex_fixed::<32>(
            &json_req_str(presenter_json, "policy_commitment_hex")?,
            "policy_commitment_hex",
        )?,
        coverage_ceiling: json_req_u64(presenter_json, "coverage_ceiling")?,
        reserve_floor_commitment: parse_hex_fixed::<32>(
            &json_req_str(presenter_json, "reserve_floor_commitment_hex")?,
            "reserve_floor_commitment_hex",
        )?,
        valid_from: json_req_u64(presenter_json, "valid_from")?,
        valid_until: json_req_u64(presenter_json, "valid_until")?,
        revocation_epoch: json_req_u64(presenter_json, "revocation_epoch")?,
        signature_der: parse_hex_vec(
            &json_req_str(presenter_json, "attestation_signature_der_hex")?,
            "attestation_signature_der_hex",
        )?,
    };

    let reserve_proof = ReserveProof {
        underwriter_pubkey: parse_hex_fixed::<33>(
            &json_req_str(presenter_json, "reserve_underwriter_pubkey_hex")?,
            "reserve_underwriter_pubkey_hex",
        )?,
        epoch: json_req_u64(presenter_json, "reserve_epoch")?,
        reserve_floor: json_req_u64(presenter_json, "reserve_floor")?,
        assets_commitment: parse_hex_fixed::<32>(
            &json_req_str(presenter_json, "assets_commitment_hex")?,
            "assets_commitment_hex",
        )?,
        commitment: parse_hex_fixed::<32>(
            &json_req_str(presenter_json, "reserve_commitment_hex")?,
            "reserve_commitment_hex",
        )?,
        signature_der: parse_hex_vec(
            &json_req_str(presenter_json, "reserve_signature_der_hex")?,
            "reserve_signature_der_hex",
        )?,
    };

    let bit_len = {
        let n = json_req_u64(presenter_json, "revocation_bit_len")?;
        if n > u32::MAX as u64 {
            return Err("revocation_bit_len out of u32 range".to_string());
        }
        n as u32
    };
    let bits_hex = json_req_str(presenter_json, "revocation_bits_hex")?;
    let revocation = RevocationBitmap {
        underwriter_pubkey: parse_hex_fixed::<33>(
            &json_req_str(presenter_json, "revocation_underwriter_pubkey_hex")?,
            "revocation_underwriter_pubkey_hex",
        )?,
        epoch: json_req_u64(presenter_json, "revocation_bitmap_epoch")?,
        bit_len,
        bits: parse_hex_vec_bounded(
            &bits_hex,
            "revocation_bits_hex",
            MAX_REVOCATION_BITS_HEX_CHARS,
        )?,
        merkle_root: parse_hex_fixed::<32>(
            &json_req_str(presenter_json, "revocation_merkle_root_hex")?,
            "revocation_merkle_root_hex",
        )?,
        signature_der: parse_hex_vec(
            &json_req_str(presenter_json, "revocation_signature_der_hex")?,
            "revocation_signature_der_hex",
        )?,
    };

    verify_coverage_attestation(&CoverageVerifyRequest {
        attestation: &attestation,
        reserve_proof: &reserve_proof,
        revocation: &revocation,
        holder_policy_commitment,
        holder_opening: &holder_opening,
        requested_amount,
        now_unix,
        registry: None,
        freshness: Some(&freshness),
    })?;

    Ok(format!(
        r#"{{"ok":true,"profile":"{COVERAGE_PROFILE_V1}","coverage_ceiling":{},"policy_index":{}}}"#,
        attestation.coverage_ceiling, attestation.policy_index
    ))
}
