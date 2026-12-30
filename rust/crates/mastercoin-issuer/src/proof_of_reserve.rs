//! Cryptographic Proof-of-Reserve (PoR), Dual-Signed BIP-340 Reserve Attestations,
//! and 72-Byte Bitcoin L1 `MCPR1` `OP_RETURN` Anchors for Private Stablecoin Issuers
//! (Phase 5 Step 13 / `REVIVAL-ROADMAP.md`).
//!
//! Security & solvency invariants (zero external `crates.io` dependencies):
//! 1. **100% Full-Reserve Solvency:** Refuses to build, sign, encode, decode, or verify
//!    any attestation where `offchain_reserves_atomic < l1_circulating_atomic` or
//!    `l2_shielded_locked_atomic > l1_circulating_atomic`.
//! 2. **Separation of Duties:** Requires **two distinct** BIP-340 x-only keys —
//!    the Issuer (`issuer_pubkey`) AND an independent Auditor (`auditor_pubkey`) —
//!    refusing self-attestation (`issuer_pubkey == auditor_pubkey`).
//! 3. **Domain-Separated BIP-340 Signing:** Both signatures bind the exact canonical
//!    `tagged_hash("MC_ISSUER_POR_V1", ...)` covering `network_tag`, `property_id`,
//!    `epoch`, `l1_circulating_atomic`, `l2_shielded_locked_atomic`,
//!    `offchain_reserves_atomic`, `issuer_pubkey`, `auditor_pubkey`, `report_sha256`,
//!    `attestation_uri_sha256`, `timestamp_unix`, and `expiry_unix`.
//! 4. **Mainnet-Live 72-Byte `MCPR1` L1 Anchor (`<= 83 B` Class C `OP_RETURN`):**
//!    Inside Omni Type 200 (`AnyData`), `4 B ("omni") + 4 B (ver=0, type=200) + 72 B`
//!    = `80 B` push (`83 B` `scriptPubKey`, within standard Bitcoin Core `MAX_OP_RETURN_RELAY`),
//!    working on Bitcoin mainnet today with zero consensus changes.

use mastercoin_tx::crypto::{tagged_hash, verify_bip340_schnorr, SecretKey};
use mastercoin_wire::hex;

use crate::rpc_client::escape_json_str;

/// 5-byte protocol magic `"MCPR1"` for Bitcoin L1 Proof-of-Reserve anchors.
pub const MCPR1_MAGIC: [u8; 5] = *b"MCPR1";

/// Protocol version (`1`).
pub const MCPR1_VERSION: u8 = 1;

/// Exact encoded byte length of a `ReserveL1Anchor` (`72` bytes; `80 B` Class C push, `83 B` scriptPubKey).
pub const MCPR1_WIRE_BYTES: usize = 72;

/// Domain tag for canonical BIP-340 Proof-of-Reserve signing digests.
pub const ISSUER_POR_DIGEST_TAG: &str = "MC_ISSUER_POR_V1";

/// Maximum allowed future clock skew (seconds) when verifying attestation freshness.
pub const MAX_POR_FUTURE_SKEW_SECS: u64 = 300;

/// Maximum allowed 48-bit Unix timestamp representable in `MCPR1`.
pub const MAX_U48_TIMESTAMP: u64 = (1u64 << 48) - 1;

/// Maximum byte length of `network_tag`.
const MAX_NETWORK_TAG_LEN: usize = 32;

fn validate_network_tag(tag: &str) -> Result<(), String> {
    if tag.is_empty() || tag.len() > MAX_NETWORK_TAG_LEN {
        return Err(format!(
            "network_tag must be 1..={MAX_NETWORK_TAG_LEN} characters"
        ));
    }
    if !tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("network_tag contains invalid characters".to_string());
    }
    Ok(())
}

/// Unsigned Proof-of-Reserve claim prior to dual BIP-340 Issuer + Auditor signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveClaim {
    pub network_tag: String,
    pub property_id: u32,
    pub epoch: u64,
    pub l1_circulating_atomic: u64,
    pub l2_shielded_locked_atomic: u64,
    pub offchain_reserves_atomic: u64,
    pub issuer_pubkey: [u8; 32],
    pub auditor_pubkey: [u8; 32],
    /// SHA-256 of the off-chain compliance/reserve report (`IssuerComplianceReport::to_json`).
    pub report_sha256: [u8; 32],
    /// SHA-256 of the public attestation document URI (or `[0; 32]` if none).
    pub attestation_uri_sha256: [u8; 32],
    pub timestamp_unix: u64,
    pub expiry_unix: u64,
}

impl ReserveClaim {
    /// Enforce solvency, separation-of-duties, non-zero bounds, and timestamp validity.
    pub fn validate(&self) -> Result<(), String> {
        validate_network_tag(&self.network_tag)?;
        if self.property_id == 0 {
            return Err("property_id must be >= 1".to_string());
        }
        if self.epoch == 0 {
            return Err("epoch must be >= 1".to_string());
        }
        if self.offchain_reserves_atomic < self.l1_circulating_atomic {
            return Err(format!(
                "under-collateralized reserve claim: offchain_reserves ({}) < l1_circulating ({})",
                self.offchain_reserves_atomic, self.l1_circulating_atomic
            ));
        }
        if self.l2_shielded_locked_atomic > self.l1_circulating_atomic {
            return Err(format!(
                "impossible L2 supply inflation: l2_shielded_locked ({}) > l1_circulating ({})",
                self.l2_shielded_locked_atomic, self.l1_circulating_atomic
            ));
        }
        if self.issuer_pubkey == [0u8; 32] || self.auditor_pubkey == [0u8; 32] {
            return Err("issuer_pubkey and auditor_pubkey must be non-zero".to_string());
        }
        if self.issuer_pubkey == self.auditor_pubkey {
            return Err(
                "separation-of-duties violation: issuer_pubkey and auditor_pubkey must differ"
                    .to_string(),
            );
        }
        if self.report_sha256 == [0u8; 32] {
            return Err("report_sha256 must be non-zero".to_string());
        }
        if self.timestamp_unix == 0 || self.expiry_unix <= self.timestamp_unix {
            return Err("expiry_unix must be strictly greater than non-zero timestamp_unix".to_string());
        }
        if self.expiry_unix > MAX_U48_TIMESTAMP {
            return Err("expiry_unix exceeds 48-bit MCPR1 timestamp limit".to_string());
        }
        Ok(())
    }

    /// Compute the canonical 32-byte BIP-340 tagged signing digest (`MC_ISSUER_POR_V1`).
    pub fn signing_digest(&self) -> Result<[u8; 32], String> {
        self.validate()?;
        let tag_bytes = self.network_tag.as_bytes();
        let mut pre = Vec::with_capacity(4 + tag_bytes.len() + 4 + 8 + 8 + 8 + 8 + 32 * 4 + 16);
        pre.extend_from_slice(&(tag_bytes.len() as u32).to_be_bytes());
        pre.extend_from_slice(tag_bytes);
        pre.extend_from_slice(&self.property_id.to_be_bytes());
        pre.extend_from_slice(&self.epoch.to_be_bytes());
        pre.extend_from_slice(&self.l1_circulating_atomic.to_be_bytes());
        pre.extend_from_slice(&self.l2_shielded_locked_atomic.to_be_bytes());
        pre.extend_from_slice(&self.offchain_reserves_atomic.to_be_bytes());
        pre.extend_from_slice(&self.issuer_pubkey);
        pre.extend_from_slice(&self.auditor_pubkey);
        pre.extend_from_slice(&self.report_sha256);
        pre.extend_from_slice(&self.attestation_uri_sha256);
        pre.extend_from_slice(&self.timestamp_unix.to_be_bytes());
        pre.extend_from_slice(&self.expiry_unix.to_be_bytes());
        Ok(tagged_hash(ISSUER_POR_DIGEST_TAG, &pre))
    }

    /// Sign this reserve claim with both the Issuer and independent Auditor BIP-340 secret keys.
    pub fn sign_dual(
        self,
        issuer_sk: &SecretKey,
        auditor_sk: &SecretKey,
    ) -> Result<ReserveAttestation, String> {
        if issuer_sk.xonly_pubkey() != self.issuer_pubkey {
            return Err("issuer_sk x-only pubkey does not match claim.issuer_pubkey".to_string());
        }
        if auditor_sk.xonly_pubkey() != self.auditor_pubkey {
            return Err("auditor_sk x-only pubkey does not match claim.auditor_pubkey".to_string());
        }
        let digest = self.signing_digest()?;
        let issuer_sig = issuer_sk.sign_bip340(&digest)?;
        let auditor_sig = auditor_sk.sign_bip340(&digest)?;
        let att = ReserveAttestation {
            claim: self,
            issuer_sig,
            auditor_sig,
        };
        att.verify_signatures()?;
        Ok(att)
    }

    /// Sign this claim with one party's key after checking it matches the bound pubkey.
    pub fn sign_party(&self, sk: &SecretKey, expected_pubkey: [u8; 32]) -> Result<[u8; 64], String> {
        if sk.xonly_pubkey() != expected_pubkey {
            return Err("signing key x-only pubkey does not match the bound claim pubkey".to_string());
        }
        let digest = self.signing_digest()?;
        sk.sign_bip340(&digest)
    }
}

/// Dual-signed (Issuer + Independent Auditor) BIP-340 Proof-of-Reserve Attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveAttestation {
    pub claim: ReserveClaim,
    pub issuer_sig: [u8; 64],
    pub auditor_sig: [u8; 64],
}

impl ReserveAttestation {
    /// Assemble a dual-signed attestation from detached issuer and auditor signatures.
    pub fn from_signed_parts(
        claim: ReserveClaim,
        issuer_sig: [u8; 64],
        auditor_sig: [u8; 64],
    ) -> Result<Self, String> {
        let att = Self {
            claim,
            issuer_sig,
            auditor_sig,
        };
        att.verify_signatures()?;
        Ok(att)
    }

    /// Verify claim invariants and BOTH independent BIP-340 Schnorr signatures.
    pub fn verify_signatures(&self) -> Result<[u8; 32], String> {
        let digest = self.claim.signing_digest()?;
        let issuer_ok = verify_bip340_schnorr(&self.claim.issuer_pubkey, &digest, &self.issuer_sig)?;
        if !issuer_ok {
            return Err("invalid issuer BIP-340 signature on reserve attestation".to_string());
        }
        let auditor_ok =
            verify_bip340_schnorr(&self.claim.auditor_pubkey, &digest, &self.auditor_sig)?;
        if !auditor_ok {
            return Err("invalid auditor BIP-340 signature on reserve attestation".to_string());
        }
        Ok(digest)
    }

    /// Verify signatures, solvency, AND freshness at `now_unix`.
    pub fn verify_at_unix(&self, now_unix: u64) -> Result<[u8; 32], String> {
        let digest = self.verify_signatures()?;
        if now_unix > self.claim.expiry_unix {
            return Err(format!(
                "reserve attestation expired at {} (now={now_unix})",
                self.claim.expiry_unix
            ));
        }
        if self.claim.timestamp_unix > now_unix.saturating_add(MAX_POR_FUTURE_SKEW_SECS) {
            return Err(format!(
                "reserve attestation timestamp {} exceeds future skew window (now={now_unix})",
                self.claim.timestamp_unix
            ));
        }
        Ok(digest)
    }

    /// Derive the compact 72-byte Bitcoin L1 `MCPR1` anchor bound to this attestation.
    pub fn to_l1_anchor(&self) -> Result<ReserveL1Anchor, String> {
        let digest = self.verify_signatures()?;
        let anchor = ReserveL1Anchor {
            property_id: self.claim.property_id,
            epoch: self.claim.epoch,
            l1_circulating_atomic: self.claim.l1_circulating_atomic,
            offchain_reserves_atomic: self.claim.offchain_reserves_atomic,
            expiry_unix: self.claim.expiry_unix,
            attestation_digest: digest,
        };
        anchor.validate()?;
        Ok(anchor)
    }

    /// Reserve coverage ratio in basis points (`10_000` = 100.00%, capped at `u64::MAX`).
    pub fn reserve_ratio_bps(&self) -> u64 {
        if self.claim.l1_circulating_atomic == 0 {
            return 10_000;
        }
        let num = (self.claim.offchain_reserves_atomic as u128).saturating_mul(10_000u128);
        let ratio = num / (self.claim.l1_circulating_atomic as u128);
        ratio.min(u64::MAX as u128) as u64
    }

    /// Serialize into canonical JSON for off-chain publication alongside the L1 anchor.
    pub fn to_json(&self) -> Result<String, String> {
        let digest = self.verify_signatures()?;
        let anchor_hex = hex::encode(&self.to_l1_anchor()?.encode()?);
        Ok(format!(
            "{{\"tag\":\"{}\",\"network_tag\":\"{}\",\"property_id\":{},\"epoch\":{},\"l1_circulating_atomic\":{},\"l2_shielded_locked_atomic\":{},\"offchain_reserves_atomic\":{},\"reserve_ratio_bps\":{},\"issuer_pubkey\":\"{}\",\"auditor_pubkey\":\"{}\",\"report_sha256\":\"{}\",\"attestation_uri_sha256\":\"{}\",\"timestamp_unix\":{},\"expiry_unix\":{},\"attestation_digest\":\"{}\",\"issuer_sig\":\"{}\",\"auditor_sig\":\"{}\",\"mcpr1_anchor_hex\":\"{}\"}}",
            ISSUER_POR_DIGEST_TAG,
            escape_json_str(&self.claim.network_tag),
            self.claim.property_id,
            self.claim.epoch,
            self.claim.l1_circulating_atomic,
            self.claim.l2_shielded_locked_atomic,
            self.claim.offchain_reserves_atomic,
            self.reserve_ratio_bps(),
            hex::encode(&self.claim.issuer_pubkey),
            hex::encode(&self.claim.auditor_pubkey),
            hex::encode(&self.claim.report_sha256),
            hex::encode(&self.claim.attestation_uri_sha256),
            self.claim.timestamp_unix,
            self.claim.expiry_unix,
            hex::encode(&digest),
            hex::encode(&self.issuer_sig),
            hex::encode(&self.auditor_sig),
            anchor_hex,
        ))
    }
}

/// Compact 72-byte Bitcoin L1 `MCPR1` `OP_RETURN` Proof-of-Reserve commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveL1Anchor {
    pub property_id: u32,
    pub epoch: u64,
    pub l1_circulating_atomic: u64,
    pub offchain_reserves_atomic: u64,
    pub expiry_unix: u64,
    pub attestation_digest: [u8; 32],
}

impl ReserveL1Anchor {
    pub fn validate(&self) -> Result<(), String> {
        if self.property_id == 0 {
            return Err("MCPR1 property_id must be >= 1".to_string());
        }
        if self.epoch == 0 {
            return Err("MCPR1 epoch must be >= 1".to_string());
        }
        if self.offchain_reserves_atomic < self.l1_circulating_atomic {
            return Err(
                "MCPR1 solvency violation: offchain_reserves_atomic < l1_circulating_atomic"
                    .to_string(),
            );
        }
        if self.expiry_unix == 0 || self.expiry_unix > MAX_U48_TIMESTAMP {
            return Err("MCPR1 expiry_unix out of 1..=2^48-1 bounds".to_string());
        }
        if self.attestation_digest == [0u8; 32] {
            return Err("MCPR1 attestation_digest must be non-zero".to_string());
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; MCPR1_WIRE_BYTES], String> {
        self.validate()?;
        let mut out = [0u8; MCPR1_WIRE_BYTES];
        out[0..5].copy_from_slice(&MCPR1_MAGIC);
        out[5] = MCPR1_VERSION;
        out[6..10].copy_from_slice(&self.property_id.to_be_bytes());
        out[10..18].copy_from_slice(&self.epoch.to_be_bytes());
        out[18..26].copy_from_slice(&self.l1_circulating_atomic.to_be_bytes());
        out[26..34].copy_from_slice(&self.offchain_reserves_atomic.to_be_bytes());
        let exp_be = self.expiry_unix.to_be_bytes();
        out[34..40].copy_from_slice(&exp_be[2..8]);
        out[40..72].copy_from_slice(&self.attestation_digest);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != MCPR1_WIRE_BYTES {
            return Err(format!(
                "invalid MCPR1 length: expected {MCPR1_WIRE_BYTES}, got {}",
                bytes.len()
            ));
        }
        if bytes[0..5] != MCPR1_MAGIC {
            return Err("invalid MCPR1 magic".to_string());
        }
        if bytes[5] != MCPR1_VERSION {
            return Err(format!("unsupported MCPR1 version {}", bytes[5]));
        }
        let mut exp_be = [0u8; 8];
        exp_be[2..8].copy_from_slice(&bytes[34..40]);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[40..72]);
        let anchor = Self {
            property_id: u32::from_be_bytes(bytes[6..10].try_into().unwrap()),
            epoch: u64::from_be_bytes(bytes[10..18].try_into().unwrap()),
            l1_circulating_atomic: u64::from_be_bytes(bytes[18..26].try_into().unwrap()),
            offchain_reserves_atomic: u64::from_be_bytes(bytes[26..34].try_into().unwrap()),
            expiry_unix: u64::from_be_bytes(exp_be),
            attestation_digest: digest,
        };
        anchor.validate()?;
        Ok(anchor)
    }

    /// Cross-verify that `attestation` matches this on-chain `MCPR1` commitment AND is valid at `now_unix`.
    pub fn verify_matches_attestation(
        &self,
        attestation: &ReserveAttestation,
        now_unix: u64,
    ) -> Result<(), String> {
        self.validate()?;
        let digest = attestation.verify_at_unix(now_unix)?;
        if self.attestation_digest != digest
            || self.property_id != attestation.claim.property_id
            || self.epoch != attestation.claim.epoch
            || self.l1_circulating_atomic != attestation.claim.l1_circulating_atomic
            || self.offchain_reserves_atomic != attestation.claim.offchain_reserves_atomic
            || self.expiry_unix != attestation.claim.expiry_unix
        {
            return Err(
                "MCPR1 Bitcoin L1 anchor fields do not match the signed ReserveAttestation"
                    .to_string(),
            );
        }
        Ok(())
    }
}
