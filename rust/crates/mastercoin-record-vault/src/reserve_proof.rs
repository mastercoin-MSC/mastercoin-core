//! Underwriter reserve / bond floor attestation.

use mastercoin_tx::crypto::{tagged_hash, validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::hash::sha256;

/// Domain tag for `ReserveProof` ECDSA digests.
pub const RESERVE_PROOF_TAG: &str = "MC_COVERAGE_RESERVE_V1";

const RESERVE_COMMIT_DOMAIN: &[u8] = b"mastercoin-coverage-proof/v1/reserve";

/// Signed reserve / bond floor statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveProof {
    pub underwriter_pubkey: [u8; 33],
    pub epoch: u64,
    pub reserve_floor: u64,
    pub assets_commitment: [u8; 32],
    pub commitment: [u8; 32],
    pub signature_der: Vec<u8>,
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

/// Canonical reserve commitment bound into `CoverageAttestation`.
pub fn compute_reserve_commitment(
    underwriter_pubkey: &[u8; 33],
    epoch: u64,
    reserve_floor: u64,
    assets_commitment: &[u8; 32],
) -> Result<[u8; 32], String> {
    validate_compressed_pubkey(underwriter_pubkey)?;
    if epoch == 0 {
        return Err("reserve epoch must be >= 1".to_string());
    }
    if reserve_floor == 0 {
        return Err("reserve_floor must be > 0".to_string());
    }
    if is_zero32(assets_commitment) {
        return Err("assets_commitment must not be all-zero".to_string());
    }
    let mut pre = Vec::with_capacity(RESERVE_COMMIT_DOMAIN.len() + 33 + 8 + 8 + 32);
    pre.extend_from_slice(RESERVE_COMMIT_DOMAIN);
    pre.extend_from_slice(underwriter_pubkey);
    pre.extend_from_slice(&epoch.to_be_bytes());
    pre.extend_from_slice(&reserve_floor.to_be_bytes());
    pre.extend_from_slice(assets_commitment);
    Ok(sha256(&pre))
}

impl ReserveProof {
    pub fn canonical_body(&self) -> Result<Vec<u8>, String> {
        validate_compressed_pubkey(&self.underwriter_pubkey)?;
        if self.epoch == 0 {
            return Err("reserve epoch must be >= 1".to_string());
        }
        if self.reserve_floor == 0 {
            return Err("reserve_floor must be > 0".to_string());
        }
        if is_zero32(&self.assets_commitment) {
            return Err("assets_commitment must not be all-zero".to_string());
        }
        if is_zero32(&self.commitment) {
            return Err("reserve commitment must not be all-zero".to_string());
        }
        let mut body = Vec::with_capacity(33 + 8 + 8 + 32 + 32);
        body.extend_from_slice(&self.underwriter_pubkey);
        body.extend_from_slice(&self.epoch.to_be_bytes());
        body.extend_from_slice(&self.reserve_floor.to_be_bytes());
        body.extend_from_slice(&self.assets_commitment);
        body.extend_from_slice(&self.commitment);
        Ok(body)
    }

    pub fn digest(&self) -> Result<[u8; 32], String> {
        Ok(tagged_hash(RESERVE_PROOF_TAG, &self.canonical_body()?))
    }
}

/// Fill `commitment` and sign with the underwriter key.
pub fn sign_reserve_proof(sk: &SecretKey, mut proof: ReserveProof) -> Result<ReserveProof, String> {
    let pk = sk.compressed_pubkey();
    if pk != proof.underwriter_pubkey {
        return Err("reserve underwriter_pubkey does not match signing key".to_string());
    }
    proof.commitment = compute_reserve_commitment(
        &proof.underwriter_pubkey,
        proof.epoch,
        proof.reserve_floor,
        &proof.assets_commitment,
    )?;
    let digest = proof.digest()?;
    proof.signature_der = sk.sign_ecdsa_der(&digest);
    Ok(proof)
}

/// Recompute the commitment, then verify the underwriter signature.
pub fn verify_reserve_proof(proof: &ReserveProof) -> Result<(), String> {
    let expected = compute_reserve_commitment(
        &proof.underwriter_pubkey,
        proof.epoch,
        proof.reserve_floor,
        &proof.assets_commitment,
    )?;
    if !ct_eq32(&expected, &proof.commitment) {
        return Err("tampered reserve commitment".to_string());
    }
    if proof.signature_der.is_empty() {
        return Err("missing reserve proof signature".to_string());
    }
    let digest = proof.digest()?;
    match verify_ecdsa_der(&proof.underwriter_pubkey, &digest, &proof.signature_der) {
        Ok(true) => Ok(()),
        Ok(false) => Err("forged or invalid underwriter reserve signature".to_string()),
        Err(e) => Err(format!("reserve signature rejected: {e}")),
    }
}
