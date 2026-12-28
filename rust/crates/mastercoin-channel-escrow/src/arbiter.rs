//! Certified & insured arbiter registry with fail-closed eligibility checks.

use std::collections::HashMap;

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};

use crate::codec::sha256_domain;
use crate::error::{ChannelEscrowError, Result};

pub const SURETY_ATTESTATION_DOMAIN: &[u8] = b"mastercoin-surety-attestation-v1\0";
pub const ARBITER_PROFILE_DOMAIN: &[u8] = b"mastercoin-arbiter-profile-v1\0";
pub const ARBITER_REVOCATION_DOMAIN: &[u8] = b"mastercoin-arbiter-revocation-v1\0";
pub const BOND_CLAIM_DOMAIN: &[u8] = b"mastercoin-arbiter-bond-claim-v1\0";
pub const MAX_ARBITER_FEE_BPS: u16 = 1000;
pub const MAX_BOND_ADDRESS_LEN: usize = 128;
pub const SURETY_ATTESTATION_VERSION: u8 = 1;
pub const ARBITER_PROFILE_VERSION: u8 = 1;

/// Insurer/surety coverage window bound to one arbiter identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuretyAttestation {
    pub version: u8,
    pub arbiter_pubkey: [u8; 33],
    pub insurer_pubkey: [u8; 33],
    pub bond_ceiling_atomic: u64,
    pub attestation_ref: [u8; 32],
    pub valid_from_unix: u64,
    pub valid_until_unix: u64,
    pub insurer_signature: Vec<u8>,
    pub arbiter_signature: Vec<u8>,
}

impl SuretyAttestation {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut payload = Vec::with_capacity(160);
        payload.push(self.version);
        payload.extend_from_slice(&self.arbiter_pubkey);
        payload.extend_from_slice(&self.insurer_pubkey);
        payload.extend_from_slice(&self.bond_ceiling_atomic.to_be_bytes());
        payload.extend_from_slice(&self.attestation_ref);
        payload.extend_from_slice(&self.valid_from_unix.to_be_bytes());
        payload.extend_from_slice(&self.valid_until_unix.to_be_bytes());
        sha256_domain(SURETY_ATTESTATION_DOMAIN, &payload)
    }

    pub fn sign(&mut self, insurer: &SecretKey, arbiter: &SecretKey) -> Result<()> {
        if insurer.compressed_pubkey() != self.insurer_pubkey {
            return Err(ChannelEscrowError::InvalidSignature(
                "insurer key does not match attestation insurer_pubkey".into(),
            ));
        }
        if arbiter.compressed_pubkey() != self.arbiter_pubkey {
            return Err(ChannelEscrowError::InvalidSignature(
                "arbiter key does not match attestation arbiter_pubkey".into(),
            ));
        }
        let digest = self.signing_digest();
        self.insurer_signature = insurer.sign_ecdsa_der(&digest);
        self.arbiter_signature = arbiter.sign_ecdsa_der(&digest);
        Ok(())
    }

    pub fn verify_signatures(&self) -> Result<()> {
        if self.version != SURETY_ATTESTATION_VERSION {
            return Err(ChannelEscrowError::InvalidAttestation(format!(
                "unsupported attestation version {}",
                self.version
            )));
        }
        validate_compressed_pubkey(&self.arbiter_pubkey)
            .map_err(ChannelEscrowError::InvalidPubkey)?;
        validate_compressed_pubkey(&self.insurer_pubkey)
            .map_err(ChannelEscrowError::InvalidPubkey)?;
        if self.arbiter_pubkey == self.insurer_pubkey {
            return Err(ChannelEscrowError::RoleCollision(
                "insurer_pubkey must differ from arbiter_pubkey",
            ));
        }
        if self.attestation_ref == [0u8; 32] {
            return Err(ChannelEscrowError::InvalidAttestation(
                "attestation_ref must be non-zero".into(),
            ));
        }
        if self.bond_ceiling_atomic == 0 {
            return Err(ChannelEscrowError::InvalidAttestation(
                "bond_ceiling_atomic must be > 0".into(),
            ));
        }
        if self.valid_until_unix <= self.valid_from_unix {
            return Err(ChannelEscrowError::InvalidAttestation(
                "valid_until_unix must be > valid_from_unix".into(),
            ));
        }
        let digest = self.signing_digest();
        let insurer_ok = verify_ecdsa_der(&self.insurer_pubkey, &digest, &self.insurer_signature)
            .map_err(ChannelEscrowError::InvalidSignature)?;
        let arbiter_ok = verify_ecdsa_der(&self.arbiter_pubkey, &digest, &self.arbiter_signature)
            .map_err(ChannelEscrowError::InvalidSignature)?;
        if !insurer_ok || !arbiter_ok {
            return Err(ChannelEscrowError::InvalidSignature(
                "surety attestation signature verification failed".into(),
            ));
        }
        Ok(())
    }
}

/// Registered certified/insured arbiter profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArbiterSuretyProfile {
    pub version: u8,
    pub arbiter_pubkey: [u8; 33],
    pub fee_bps: u16,
    pub bond_ceiling_atomic: u64,
    pub bond_address: Option<String>,
    pub attestation: SuretyAttestation,
    pub revoked: bool,
    pub profile_signature: Vec<u8>,
}

impl ArbiterSuretyProfile {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut payload = Vec::with_capacity(256);
        payload.push(self.version);
        payload.extend_from_slice(&self.arbiter_pubkey);
        payload.extend_from_slice(&self.fee_bps.to_be_bytes());
        payload.extend_from_slice(&self.bond_ceiling_atomic.to_be_bytes());
        match &self.bond_address {
            None => payload.push(0x00),
            Some(addr) => {
                payload.push(0x01);
                let bytes = addr.as_bytes();
                payload.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                payload.extend_from_slice(bytes);
            }
        }
        payload.extend_from_slice(&self.attestation.signing_digest());
        sha256_domain(ARBITER_PROFILE_DOMAIN, &payload)
    }

    pub fn sign(&mut self, arbiter: &SecretKey) -> Result<()> {
        if arbiter.compressed_pubkey() != self.arbiter_pubkey {
            return Err(ChannelEscrowError::InvalidSignature(
                "profile signer is not arbiter_pubkey".into(),
            ));
        }
        self.profile_signature = arbiter.sign_ecdsa_der(&self.signing_digest());
        Ok(())
    }

    pub fn verify_profile_signature(&self) -> Result<()> {
        if self.version != ARBITER_PROFILE_VERSION {
            return Err(ChannelEscrowError::Policy(format!(
                "unsupported profile version {}",
                self.version
            )));
        }
        validate_compressed_pubkey(&self.arbiter_pubkey)
            .map_err(ChannelEscrowError::InvalidPubkey)?;
        if self.fee_bps > MAX_ARBITER_FEE_BPS {
            return Err(ChannelEscrowError::Policy(format!(
                "fee_bps {} exceeds {MAX_ARBITER_FEE_BPS}",
                self.fee_bps
            )));
        }
        if let Some(addr) = &self.bond_address {
            if addr.len() > MAX_BOND_ADDRESS_LEN {
                return Err(ChannelEscrowError::Policy(
                    "bond_address exceeds MAX_BOND_ADDRESS_LEN".into(),
                ));
            }
        }
        if self.arbiter_pubkey != self.attestation.arbiter_pubkey {
            return Err(ChannelEscrowError::InvalidAttestation(
                "profile arbiter_pubkey does not match attestation".into(),
            ));
        }
        if self.bond_ceiling_atomic != self.attestation.bond_ceiling_atomic {
            return Err(ChannelEscrowError::InvalidAttestation(
                "profile bond ceiling does not match attestation ceiling".into(),
            ));
        }
        self.attestation.verify_signatures()?;
        let ok = verify_ecdsa_der(
            &self.arbiter_pubkey,
            &self.signing_digest(),
            &self.profile_signature,
        )
        .map_err(ChannelEscrowError::InvalidSignature)?;
        if !ok {
            return Err(ChannelEscrowError::InvalidSignature(
                "arbiter profile signature verification failed".into(),
            ));
        }
        Ok(())
    }
}

/// Fail-closed eligibility: expired, under-bonded, revoked, or forged profiles are rejected.
pub fn verify_arbiter_eligible(
    profile: &ArbiterSuretyProfile,
    escrow_value: u64,
    now_unix: u64,
) -> Result<()> {
    profile.verify_profile_signature()?;
    if profile.revoked {
        return Err(ChannelEscrowError::ArbiterRevoked);
    }
    if escrow_value == 0 {
        return Err(ChannelEscrowError::InvalidAmount);
    }
    let att = &profile.attestation;
    if now_unix < att.valid_from_unix {
        return Err(ChannelEscrowError::SuretyNotYetValid {
            now_unix,
            valid_from_unix: att.valid_from_unix,
        });
    }
    if now_unix >= att.valid_until_unix {
        return Err(ChannelEscrowError::SuretyExpired {
            now_unix,
            valid_until_unix: att.valid_until_unix,
        });
    }
    if profile.bond_ceiling_atomic < escrow_value {
        return Err(ChannelEscrowError::UnderBonded {
            escrow_value,
            bond_ceiling: profile.bond_ceiling_atomic,
        });
    }
    Ok(())
}

/// Signed revocation by the arbiter or the active insurer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArbiterRevocation {
    pub arbiter_pubkey: [u8; 33],
    pub revoked_at_unix: u64,
    pub reason_code: u8,
    pub signer_pubkey: [u8; 33],
    pub signature: Vec<u8>,
}

impl ArbiterRevocation {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut payload = Vec::with_capacity(80);
        payload.extend_from_slice(&self.arbiter_pubkey);
        payload.extend_from_slice(&self.revoked_at_unix.to_be_bytes());
        payload.push(self.reason_code);
        payload.extend_from_slice(&self.signer_pubkey);
        sha256_domain(ARBITER_REVOCATION_DOMAIN, &payload)
    }

    pub fn sign(&mut self, signer: &SecretKey) -> Result<()> {
        if signer.compressed_pubkey() != self.signer_pubkey {
            return Err(ChannelEscrowError::InvalidSignature(
                "revocation signer mismatch".into(),
            ));
        }
        self.signature = signer.sign_ecdsa_der(&self.signing_digest());
        Ok(())
    }

    pub fn verify(&self, profile: &ArbiterSuretyProfile) -> Result<()> {
        if self.arbiter_pubkey != profile.arbiter_pubkey {
            return Err(ChannelEscrowError::Policy(
                "revocation arbiter_pubkey mismatch".into(),
            ));
        }
        if self.signer_pubkey != profile.arbiter_pubkey
            && self.signer_pubkey != profile.attestation.insurer_pubkey
        {
            return Err(ChannelEscrowError::UnauthorizedParty);
        }
        let ok = verify_ecdsa_der(&self.signer_pubkey, &self.signing_digest(), &self.signature)
            .map_err(ChannelEscrowError::InvalidSignature)?;
        if !ok {
            return Err(ChannelEscrowError::InvalidSignature(
                "revocation signature verification failed".into(),
            ));
        }
        Ok(())
    }
}

/// Bond-claim reason codes (registry policy; not an L1 slash opcode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BondClaimReason {
    Equivocation = 1,
    RulingWithoutDispute = 2,
    ExpiredSuretyRuling = 3,
    ForgedAttestation = 4,
}

/// Off-chain bond-claim artifact. Does not itself spend `bond_address`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BondClaim {
    pub arbiter_pubkey: [u8; 33],
    pub escrow_id: [u8; 32],
    pub reason: BondClaimReason,
    pub evidence_hash: [u8; 32],
    pub claimant_pubkey: [u8; 33],
    pub signature: Vec<u8>,
}

impl BondClaim {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut payload = Vec::with_capacity(128);
        payload.extend_from_slice(&self.arbiter_pubkey);
        payload.extend_from_slice(&self.escrow_id);
        payload.push(self.reason as u8);
        payload.extend_from_slice(&self.evidence_hash);
        payload.extend_from_slice(&self.claimant_pubkey);
        sha256_domain(BOND_CLAIM_DOMAIN, &payload)
    }

    pub fn sign(&mut self, claimant: &SecretKey) -> Result<()> {
        if claimant.compressed_pubkey() != self.claimant_pubkey {
            return Err(ChannelEscrowError::InvalidSignature(
                "bond claim signer mismatch".into(),
            ));
        }
        self.signature = claimant.sign_ecdsa_der(&self.signing_digest());
        Ok(())
    }

    pub fn verify(&self) -> Result<()> {
        validate_compressed_pubkey(&self.arbiter_pubkey)
            .map_err(ChannelEscrowError::InvalidPubkey)?;
        validate_compressed_pubkey(&self.claimant_pubkey)
            .map_err(ChannelEscrowError::InvalidPubkey)?;
        if self.evidence_hash == [0u8; 32] || self.escrow_id == [0u8; 32] {
            return Err(ChannelEscrowError::Policy(
                "bond claim escrow_id and evidence_hash must be non-zero".into(),
            ));
        }
        let ok = verify_ecdsa_der(
            &self.claimant_pubkey,
            &self.signing_digest(),
            &self.signature,
        )
        .map_err(ChannelEscrowError::InvalidSignature)?;
        if !ok {
            return Err(ChannelEscrowError::InvalidSignature(
                "bond claim signature verification failed".into(),
            ));
        }
        Ok(())
    }
}

/// In-memory certified arbiter registry.
#[derive(Debug, Default, Clone)]
pub struct ArbiterRegistry {
    profiles: HashMap<[u8; 33], ArbiterSuretyProfile>,
    revoked_at: HashMap<[u8; 33], u64>,
}

impl ArbiterRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, profile: ArbiterSuretyProfile, now_unix: u64) -> Result<()> {
        verify_arbiter_eligible(&profile, 1, now_unix)?;
        if let Some(revoked_at) = self.revoked_at.get(&profile.arbiter_pubkey) {
            if profile.attestation.valid_from_unix < *revoked_at {
                return Err(ChannelEscrowError::ArbiterRevoked);
            }
        }
        self.profiles.insert(profile.arbiter_pubkey, profile);
        Ok(())
    }

    pub fn get(&self, arbiter_pubkey: &[u8; 33]) -> Option<&ArbiterSuretyProfile> {
        self.profiles.get(arbiter_pubkey)
    }

    pub fn require_eligible(
        &self,
        arbiter_pubkey: &[u8; 33],
        escrow_value: u64,
        now_unix: u64,
    ) -> Result<&ArbiterSuretyProfile> {
        let profile = self
            .profiles
            .get(arbiter_pubkey)
            .ok_or_else(|| ChannelEscrowError::Policy("arbiter is not registered".into()))?;
        verify_arbiter_eligible(profile, escrow_value, now_unix)?;
        Ok(profile)
    }

    pub fn apply_revocation(&mut self, revocation: &ArbiterRevocation) -> Result<()> {
        let profile = self
            .profiles
            .get(&revocation.arbiter_pubkey)
            .ok_or_else(|| ChannelEscrowError::Policy("arbiter is not registered".into()))?
            .clone();
        revocation.verify(&profile)?;
        self.revoked_at
            .insert(revocation.arbiter_pubkey, revocation.revoked_at_unix);
        if let Some(stored) = self.profiles.get_mut(&revocation.arbiter_pubkey) {
            stored.revoked = true;
        }
        Ok(())
    }

    pub fn apply_bond_claim(&mut self, claim: &BondClaim) -> Result<()> {
        claim.verify()?;
        self.revoked_at.insert(claim.arbiter_pubkey, u64::MAX);
        if let Some(stored) = self.profiles.get_mut(&claim.arbiter_pubkey) {
            stored.revoked = true;
        } else {
            return Err(ChannelEscrowError::Policy(
                "arbiter is not registered".into(),
            ));
        }
        Ok(())
    }

    /// Eligibility that also honors registry-level revocation even if a caller
    /// presents a stale unrevoked profile copy.
    pub fn verify_registered_eligible(
        &self,
        arbiter_pubkey: &[u8; 33],
        escrow_value: u64,
        now_unix: u64,
    ) -> Result<()> {
        if self.revoked_at.contains_key(arbiter_pubkey) {
            return Err(ChannelEscrowError::ArbiterRevoked);
        }
        self.require_eligible(arbiter_pubkey, escrow_value, now_unix)?;
        Ok(())
    }
}

/// Helper used by tests and the coordinator to mint a signed profile.
pub fn issue_profile(
    arbiter: &SecretKey,
    insurer: &SecretKey,
    fee_bps: u16,
    bond_ceiling_atomic: u64,
    bond_address: Option<String>,
    attestation_ref: [u8; 32],
    valid_from_unix: u64,
    valid_until_unix: u64,
) -> Result<ArbiterSuretyProfile> {
    let mut attestation = SuretyAttestation {
        version: SURETY_ATTESTATION_VERSION,
        arbiter_pubkey: arbiter.compressed_pubkey(),
        insurer_pubkey: insurer.compressed_pubkey(),
        bond_ceiling_atomic,
        attestation_ref,
        valid_from_unix,
        valid_until_unix,
        insurer_signature: Vec::new(),
        arbiter_signature: Vec::new(),
    };
    attestation.sign(insurer, arbiter)?;
    let mut profile = ArbiterSuretyProfile {
        version: ARBITER_PROFILE_VERSION,
        arbiter_pubkey: arbiter.compressed_pubkey(),
        fee_bps,
        bond_ceiling_atomic,
        bond_address,
        attestation,
        revoked: false,
        profile_signature: Vec::new(),
    };
    profile.sign(arbiter)?;
    Ok(profile)
}
