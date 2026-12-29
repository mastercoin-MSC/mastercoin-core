//! Underwriter registry and signed revocation / lapse bitmap.

use std::collections::BTreeMap;

use mastercoin_tx::crypto::{tagged_hash, validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::hash::sha256;

use crate::coverage_attestation::CoverageAttestation;

/// Domain tag for `RevocationBitmap` ECDSA digests.
pub const REVOCATION_BITMAP_TAG: &str = "MC_COVERAGE_REVOKE_V1";

/// Hard cap on bitmap size (DoS bound).
pub const MAX_REVOCATION_BITS: u32 = 1_048_576;

/// Signed instant-revocation bitmap for one underwriter epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationBitmap {
    pub underwriter_pubkey: [u8; 33],
    pub epoch: u64,
    pub bit_len: u32,
    pub bits: Vec<u8>,
    pub merkle_root: [u8; 32],
    pub signature_der: Vec<u8>,
}

/// Local registry of underwriter keys and latest revocation epochs.
#[derive(Debug, Clone, Default)]
pub struct UnderwriterRegistry {
    entries: BTreeMap<[u8; 33], UnderwriterRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnderwriterRecord {
    pub latest_revocation_epoch: u64,
    pub latest_merkle_root: [u8; 32],
}

fn expected_bit_bytes(bit_len: u32) -> usize {
    ((bit_len as usize) + 7) / 8
}

fn unused_high_bits_are_zero(bits: &[u8], bit_len: u32) -> bool {
    let rem = bit_len % 8;
    if rem == 0 {
        return true;
    }
    let last = bits[bits.len() - 1];
    let mask = !((1u8 << rem) - 1);
    last & mask == 0
}

/// Merkle root of 32-byte bitmap chunks. Empty input is rejected by callers.
pub fn bitmap_merkle_root(bits: &[u8]) -> Result<[u8; 32], String> {
    if bits.is_empty() {
        return Err("revocation bitmap must not be empty".to_string());
    }
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    let mut index: u32 = 0;
    for chunk in bits.chunks(32) {
        let mut padded = [0u8; 32];
        padded[..chunk.len()].copy_from_slice(chunk);
        let mut pre = Vec::with_capacity(1 + 4 + 32);
        pre.push(0x00);
        pre.extend_from_slice(&index.to_be_bytes());
        pre.extend_from_slice(&padded);
        leaves.push(sha256(&pre));
        index = index.saturating_add(1);
    }
    while leaves.len() > 1 {
        let mut next = Vec::with_capacity((leaves.len() + 1) / 2);
        let mut i = 0;
        while i < leaves.len() {
            if i + 1 < leaves.len() {
                let mut pre = Vec::with_capacity(1 + 64);
                pre.push(0x01);
                pre.extend_from_slice(&leaves[i]);
                pre.extend_from_slice(&leaves[i + 1]);
                next.push(sha256(&pre));
                i += 2;
            } else {
                next.push(leaves[i]);
                i += 1;
            }
        }
        leaves = next;
    }
    Ok(leaves[0])
}

impl RevocationBitmap {
    pub fn canonical_body(&self) -> Result<Vec<u8>, String> {
        validate_compressed_pubkey(&self.underwriter_pubkey)?;
        if self.epoch == 0 {
            return Err("revocation epoch must be >= 1".to_string());
        }
        if self.bit_len == 0 || self.bit_len > MAX_REVOCATION_BITS {
            return Err("revocation bit_len out of range".to_string());
        }
        if self.bits.len() != expected_bit_bytes(self.bit_len) {
            return Err("revocation bits length does not match bit_len".to_string());
        }
        if !unused_high_bits_are_zero(&self.bits, self.bit_len) {
            return Err("revocation bitmap unused high bits must be zero".to_string());
        }
        let root = bitmap_merkle_root(&self.bits)?;
        if root != self.merkle_root {
            return Err("revocation merkle_root mismatch".to_string());
        }
        let mut body = Vec::with_capacity(33 + 8 + 4 + self.bits.len() + 32);
        body.extend_from_slice(&self.underwriter_pubkey);
        body.extend_from_slice(&self.epoch.to_be_bytes());
        body.extend_from_slice(&self.bit_len.to_be_bytes());
        body.extend_from_slice(&self.bits);
        body.extend_from_slice(&self.merkle_root);
        Ok(body)
    }

    pub fn digest(&self) -> Result<[u8; 32], String> {
        Ok(tagged_hash(REVOCATION_BITMAP_TAG, &self.canonical_body()?))
    }

    pub fn verify_signature(&self) -> Result<(), String> {
        if self.signature_der.is_empty() {
            return Err("missing revocation bitmap signature".to_string());
        }
        let digest = self.digest()?;
        match verify_ecdsa_der(&self.underwriter_pubkey, &digest, &self.signature_der) {
            Ok(true) => Ok(()),
            Ok(false) => Err("forged or invalid underwriter revocation signature".to_string()),
            Err(e) => Err(format!("revocation signature rejected: {e}")),
        }
    }

    /// Returns true when the policy index is revoked. Out-of-range fails closed.
    pub fn is_revoked(&self, policy_index: u32) -> Result<bool, String> {
        if policy_index >= self.bit_len {
            return Err("policy_index outside revocation bitmap".to_string());
        }
        let byte = (policy_index / 8) as usize;
        let bit = policy_index % 8;
        Ok((self.bits[byte] & (1u8 << bit)) != 0)
    }

    /// Set or clear a revocation bit and refresh `merkle_root`. Does not re-sign.
    pub fn set_revoked(&mut self, policy_index: u32, revoked: bool) -> Result<(), String> {
        if policy_index >= self.bit_len {
            return Err("policy_index outside revocation bitmap".to_string());
        }
        let byte = (policy_index / 8) as usize;
        let bit = policy_index % 8;
        if revoked {
            self.bits[byte] |= 1u8 << bit;
        } else {
            self.bits[byte] &= !(1u8 << bit);
        }
        self.merkle_root = bitmap_merkle_root(&self.bits)?;
        self.signature_der.clear();
        Ok(())
    }
}

/// Build an unsigned empty (all-active) bitmap and fill `merkle_root`.
pub fn new_revocation_bitmap(
    underwriter_pubkey: [u8; 33],
    epoch: u64,
    bit_len: u32,
) -> Result<RevocationBitmap, String> {
    validate_compressed_pubkey(&underwriter_pubkey)?;
    if epoch == 0 {
        return Err("revocation epoch must be >= 1".to_string());
    }
    if bit_len == 0 || bit_len > MAX_REVOCATION_BITS {
        return Err("revocation bit_len out of range".to_string());
    }
    let bits = vec![0u8; expected_bit_bytes(bit_len)];
    let merkle_root = bitmap_merkle_root(&bits)?;
    Ok(RevocationBitmap {
        underwriter_pubkey,
        epoch,
        bit_len,
        bits,
        merkle_root,
        signature_der: Vec::new(),
    })
}

pub fn sign_revocation_bitmap(
    sk: &SecretKey,
    mut bitmap: RevocationBitmap,
) -> Result<RevocationBitmap, String> {
    let pk = sk.compressed_pubkey();
    if pk != bitmap.underwriter_pubkey {
        return Err("revocation underwriter_pubkey does not match signing key".to_string());
    }
    bitmap.merkle_root = bitmap_merkle_root(&bitmap.bits)?;
    let digest = bitmap.digest()?;
    bitmap.signature_der = sk.sign_ecdsa_der(&digest);
    Ok(bitmap)
}

impl UnderwriterRegistry {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn register(
        &mut self,
        underwriter_pubkey: [u8; 33],
        latest_revocation_epoch: u64,
        latest_merkle_root: [u8; 32],
    ) -> Result<(), String> {
        validate_compressed_pubkey(&underwriter_pubkey)?;
        if latest_revocation_epoch == 0 {
            return Err("registry revocation epoch must be >= 1".to_string());
        }
        if latest_merkle_root.iter().all(|&b| b == 0) {
            return Err("registry merkle_root must not be all-zero".to_string());
        }
        if let Some(prev) = self.entries.get(&underwriter_pubkey) {
            if latest_revocation_epoch < prev.latest_revocation_epoch {
                return Err("registry epoch must not move backwards".to_string());
            }
            if latest_revocation_epoch == prev.latest_revocation_epoch
                && latest_merkle_root != prev.latest_merkle_root
            {
                return Err("same-epoch registry merkle_root change rejected".to_string());
            }
        }
        self.entries.insert(
            underwriter_pubkey,
            UnderwriterRecord {
                latest_revocation_epoch,
                latest_merkle_root,
            },
        );
        Ok(())
    }

    pub fn check_bitmap(
        &self,
        attestation: &CoverageAttestation,
        bitmap: &RevocationBitmap,
    ) -> Result<(), String> {
        let rec = self
            .entries
            .get(&attestation.underwriter_pubkey)
            .ok_or_else(|| "underwriter is not registered".to_string())?;
        if attestation.revocation_epoch < rec.latest_revocation_epoch
            || bitmap.epoch < rec.latest_revocation_epoch
        {
            return Err("stale revocation epoch".to_string());
        }
        if bitmap.epoch != rec.latest_revocation_epoch {
            return Err("presented revocation epoch is not the registered latest".to_string());
        }
        if bitmap.merkle_root != rec.latest_merkle_root {
            return Err("presented revocation merkle_root does not match registry".to_string());
        }
        Ok(())
    }
}
