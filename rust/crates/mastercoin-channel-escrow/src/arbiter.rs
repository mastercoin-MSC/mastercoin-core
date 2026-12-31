//! Certified & insured arbiter registry with fail-closed eligibility checks.

use std::collections::{HashMap, HashSet};

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};

use crate::action::{SignedAction, ACTION_RULE};
use crate::codec::{canonical_key_id, same_key_identity, sha256_domain};
use crate::error::{ChannelEscrowError, Result};

pub const SURETY_ATTESTATION_DOMAIN: &[u8] = b"mastercoin-surety-attestation-v1\0";
pub const ARBITER_PROFILE_DOMAIN: &[u8] = b"mastercoin-arbiter-profile-v1\0";
pub const ARBITER_REVOCATION_DOMAIN: &[u8] = b"mastercoin-arbiter-revocation-v1\0";
pub const BOND_CLAIM_DOMAIN: &[u8] = b"mastercoin-arbiter-bond-claim-v1\0";
pub const ARBITER_REVOCATION_STATUS_DOMAIN: &[u8] = b"mastercoin-arbiter-revocation-status-v1\0";
pub const MAX_REVOCATION_STATUS_AGE_UNIX: u64 = 86_400;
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
        if same_key_identity(&self.arbiter_pubkey, &self.insurer_pubkey)? {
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
        // The revoked flag is signed: clearing it without the arbiter's
        // key (re-signing) invalidates the profile signature.
        payload.push(self.revoked as u8);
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
        if !same_key_identity(&self.arbiter_pubkey, &self.attestation.arbiter_pubkey)? {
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

    /// Canonical digest committing to every field including the signature.
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut payload = Vec::with_capacity(128);
        payload.extend_from_slice(&self.arbiter_pubkey);
        payload.extend_from_slice(&self.revoked_at_unix.to_be_bytes());
        payload.push(self.reason_code);
        payload.extend_from_slice(&self.signer_pubkey);
        payload.extend_from_slice(&(self.signature.len() as u32).to_be_bytes());
        payload.extend_from_slice(&self.signature);
        sha256_domain(b"mastercoin-arbiter-revocation-canonical-v1\0", &payload)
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
        if !same_key_identity(&self.arbiter_pubkey, &profile.arbiter_pubkey)? {
            return Err(ChannelEscrowError::Policy(
                "revocation arbiter_pubkey mismatch".into(),
            ));
        }
        if !same_key_identity(&self.signer_pubkey, &profile.arbiter_pubkey)?
            && !same_key_identity(&self.signer_pubkey, &profile.attestation.insurer_pubkey)?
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

/// Current revocation status signed by the insurer: commits to the
/// canonical set of revocation digests known at `as_of_unix`. An empty
/// set is authenticated evidence of "no revocations", unlike a local
/// `--no-revocations` assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArbiterRevocationStatus {
    pub arbiter_pubkey: [u8; 33],
    pub insurer_pubkey: [u8; 33],
    pub as_of_unix: u64,
    pub revocation_digests: Vec<[u8; 32]>,
    pub insurer_signature: Vec<u8>,
}

impl ArbiterRevocationStatus {
    pub fn for_revocations(
        arbiter_pubkey: [u8; 33],
        insurer_pubkey: [u8; 33],
        as_of_unix: u64,
        revocations: &[ArbiterRevocation],
    ) -> Self {
        let mut d: Vec<[u8; 32]> = revocations.iter().map(|r| r.canonical_digest()).collect();
        d.sort();
        d.dedup();
        Self { arbiter_pubkey, insurer_pubkey, as_of_unix, revocation_digests: d, insurer_signature: Vec::new() }
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut digests = self.revocation_digests.clone();
        digests.sort();
        digests.dedup();
        let mut payload = Vec::with_capacity(96 + digests.len() * 32);
        payload.extend_from_slice(&self.arbiter_pubkey);
        payload.extend_from_slice(&self.insurer_pubkey);
        payload.extend_from_slice(&self.as_of_unix.to_be_bytes());
        payload.extend_from_slice(&(digests.len() as u32).to_be_bytes());
        for d in &digests {
            payload.extend_from_slice(d);
        }
        sha256_domain(ARBITER_REVOCATION_STATUS_DOMAIN, &payload)
    }

    pub fn sign(&mut self, insurer: &SecretKey) -> Result<()> {
        if insurer.compressed_pubkey() != self.insurer_pubkey {
            return Err(ChannelEscrowError::InvalidSignature("revocation status signer is not insurer_pubkey".into()));
        }
        self.revocation_digests.sort();
        self.revocation_digests.dedup();
        self.insurer_signature = insurer.sign_ecdsa_der(&self.signing_digest());
        Ok(())
    }

    pub fn verify(&self, profile: &ArbiterSuretyProfile, now_unix: u64) -> Result<()> {
        if !same_key_identity(&self.arbiter_pubkey, &profile.arbiter_pubkey)? {
            return Err(ChannelEscrowError::Policy("revocation status arbiter mismatch".into()));
        }
        if !same_key_identity(&self.insurer_pubkey, &profile.attestation.insurer_pubkey)? {
            return Err(ChannelEscrowError::Policy("revocation status insurer does not match profile insurer".into()));
        }
        if self.revocation_digests.windows(2).any(|w| w[0] >= w[1]) {
            return Err(ChannelEscrowError::Policy("duplicate revocation digest in status".into()));
        }
        if self.as_of_unix > now_unix {
            return Err(ChannelEscrowError::Policy("revocation status is from the future".into()));
        }
        if now_unix - self.as_of_unix > MAX_REVOCATION_STATUS_AGE_UNIX {
            return Err(ChannelEscrowError::Policy("revocation status is stale".into()));
        }
        let ok = verify_ecdsa_der(&self.insurer_pubkey, &self.signing_digest(), &self.insurer_signature)
            .map_err(ChannelEscrowError::InvalidSignature)?;
        if !ok {
            return Err(ChannelEscrowError::InvalidSignature("revocation status signature verification failed".into()));
        }
        Ok(())
    }

    pub fn matches_revocations(&self, revocations: &[ArbiterRevocation]) -> bool {
        let mut d: Vec<[u8; 32]> = revocations.iter().map(|r| r.canonical_digest()).collect();
        d.sort();
        d.dedup();
        let mut s = self.revocation_digests.clone();
        s.sort();
        s.dedup();
        d == s
    }
}

/// Bond-claim reason codes (registry policy; not an L1 slash opcode).
/// Only [`BondClaimReason::Equivocation`] is enforced by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BondClaimReason {
    Equivocation = 1,
}

/// Two distinct arbiter-signed rulings for the same escrow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationEvidence {
    pub ruling_a: SignedAction,
    pub ruling_b: SignedAction,
}

/// Off-chain bond-claim artifact. Does not itself spend `bond_address`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BondClaim {
    pub arbiter_pubkey: [u8; 33],
    pub escrow_id: [u8; 32],
    pub reason: BondClaimReason,
    pub evidence: EquivocationEvidence,
    pub claimant_pubkey: [u8; 33],
    pub signature: Vec<u8>,
}

impl BondClaim {
    pub fn evidence_hash(&self) -> [u8; 32] {
        let mut payload = Vec::with_capacity(256);
        payload.extend_from_slice(&self.evidence.ruling_a.digest());
        payload.extend_from_slice(&self.evidence.ruling_a.signature);
        payload.extend_from_slice(&self.evidence.ruling_b.digest());
        payload.extend_from_slice(&self.evidence.ruling_b.signature);
        sha256_domain(b"mastercoin-equivocation-evidence-v1\0", &payload)
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut payload = Vec::with_capacity(128);
        payload.extend_from_slice(&self.arbiter_pubkey);
        payload.extend_from_slice(&self.escrow_id);
        payload.push(self.reason as u8);
        payload.extend_from_slice(&self.evidence_hash());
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
        if self.escrow_id == [0u8; 32] {
            return Err(ChannelEscrowError::Policy(
                "bond claim escrow_id must be non-zero".into(),
            ));
        }
        if self.reason != BondClaimReason::Equivocation {
            return Err(ChannelEscrowError::Policy(
                "only equivocation claims are enforced".into(),
            ));
        }
        verify_equivocation(self)?;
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

fn verify_equivocation(claim: &BondClaim) -> Result<()> {
    let a = &claim.evidence.ruling_a;
    let b = &claim.evidence.ruling_b;
    a.verify()?;
    b.verify()?;
    if !same_key_identity(&a.signer_pubkey, &claim.arbiter_pubkey)?
        || !same_key_identity(&b.signer_pubkey, &claim.arbiter_pubkey)?
    {
        return Err(ChannelEscrowError::InvalidSignature(
            "equivocation evidence must be signed by the claimed arbiter".into(),
        ));
    }
    if a.action != ACTION_RULE || b.action != ACTION_RULE {
        return Err(ChannelEscrowError::Policy(
            "equivocation evidence must be ACTION_RULE signatures".into(),
        ));
    }
    if a.escrow_id != claim.escrow_id || b.escrow_id != claim.escrow_id {
        return Err(ChannelEscrowError::Policy(
            "equivocation evidence escrow_id mismatch".into(),
        ));
    }
    if a.payload_hash == b.payload_hash && a.nonce == b.nonce {
        return Err(ChannelEscrowError::Policy(
            "equivocation requires two distinct arbiter rulings".into(),
        ));
    }
    if a.payload_hash == b.payload_hash {
        return Err(ChannelEscrowError::Policy(
            "equivocation requires conflicting ruling payloads".into(),
        ));
    }
    if !is_valid_ruling_payload(&a.payload_hash) || !is_valid_ruling_payload(&b.payload_hash) {
        return Err(ChannelEscrowError::Policy(
            "equivocation rulings must commit to a valid RulingOutcome payload".into(),
        ));
    }
    Ok(())
}

fn is_valid_ruling_payload(payload_hash: &[u8; 32]) -> bool {
    let release = sha256_domain(b"ruling-outcome\0", &[1u8]);
    let refund = sha256_domain(b"ruling-outcome\0", &[2u8]);
    payload_hash == &release || payload_hash == &refund
}

/// In-memory certified arbiter registry.
#[derive(Debug, Default, Clone)]
pub struct ArbiterRegistry {
    profiles: HashMap<[u8; 32], ArbiterSuretyProfile>,
    revoked_at: HashMap<[u8; 32], u64>,
    reservations: HashMap<[u8; 32], HashMap<[u8; 32], u64>>,
    trusted_insurers: HashSet<[u8; 32]>,
    known_escrows: HashSet<[u8; 32]>,
}

impl ArbiterRegistry {
    fn arbiter_id(arbiter_pubkey: &[u8; 33]) -> Result<[u8; 32]> {
        canonical_key_id(arbiter_pubkey)
    }
}

impl ArbiterRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn trust_insurer(&mut self, insurer_pubkey: [u8; 33]) -> Result<()> {
        self.trusted_insurers
            .insert(canonical_key_id(&insurer_pubkey)?);
        Ok(())
    }

    pub fn is_trusted_insurer(&self, insurer_pubkey: &[u8; 33]) -> bool {
        canonical_key_id(insurer_pubkey)
            .map(|id| self.trusted_insurers.contains(&id))
            .unwrap_or(false)
    }

    pub fn has_escrow_id(&self, escrow_id: &[u8; 32]) -> bool {
        self.known_escrows.contains(escrow_id)
    }

    pub fn register_escrow_id(&mut self, escrow_id: [u8; 32]) -> Result<()> {
        if !self.known_escrows.insert(escrow_id) {
            return Err(ChannelEscrowError::DuplicateEscrowId);
        }
        Ok(())
    }

    pub fn register(&mut self, profile: ArbiterSuretyProfile, now_unix: u64) -> Result<()> {
        let insurer_id = canonical_key_id(&profile.attestation.insurer_pubkey)?;
        if !self.trusted_insurers.contains(&insurer_id) {
            return Err(ChannelEscrowError::UntrustedInsurer);
        }
        verify_arbiter_eligible(&profile, 1, now_unix)?;
        let arbiter_id = Self::arbiter_id(&profile.arbiter_pubkey)?;
        if self.revoked_at.contains_key(&arbiter_id) {
            return Err(ChannelEscrowError::ArbiterRevoked);
        }
        if let Some(existing) = self.profiles.get(&arbiter_id) {
            if existing.revoked {
                return Err(ChannelEscrowError::ArbiterRevoked);
            }
            if profile.attestation.valid_from_unix < existing.attestation.valid_from_unix {
                return Err(ChannelEscrowError::OlderAttestationRejected);
            }
        }
        let reserved = self.reserved_exposure(&profile.arbiter_pubkey);
        if reserved > profile.bond_ceiling_atomic {
            return Err(ChannelEscrowError::AggregateExposureExceeded {
                requested: 0,
                reserved,
                bond_ceiling: profile.bond_ceiling_atomic,
            });
        }
        self.profiles.insert(arbiter_id, profile);
        Ok(())
    }

    pub fn reserved_exposure(&self, arbiter_pubkey: &[u8; 33]) -> u64 {
        let Ok(arbiter_id) = Self::arbiter_id(arbiter_pubkey) else {
            return 0;
        };
        self.reservations
            .get(&arbiter_id)
            .map(|m| m.values().copied().sum())
            .unwrap_or(0)
    }

    pub fn reserve_exposure(
        &mut self,
        arbiter_pubkey: &[u8; 33],
        escrow_id: [u8; 32],
        amount: u64,
        now_unix: u64,
    ) -> Result<()> {
        self.verify_registered_eligible(arbiter_pubkey, amount, now_unix)?;
        let arbiter_id = Self::arbiter_id(arbiter_pubkey)?;
        if self
            .reservations
            .get(&arbiter_id)
            .and_then(|m| m.get(&escrow_id))
            .is_some()
        {
            return Err(ChannelEscrowError::DuplicateEscrowId);
        }
        let ceiling = self
            .profiles
            .get(&arbiter_id)
            .map(|p| p.bond_ceiling_atomic)
            .unwrap_or(0);
        let reserved = self.reserved_exposure(arbiter_pubkey);
        let next = reserved
            .checked_add(amount)
            .ok_or(ChannelEscrowError::InvalidAmount)?;
        if next > ceiling {
            return Err(ChannelEscrowError::AggregateExposureExceeded {
                requested: amount,
                reserved,
                bond_ceiling: ceiling,
            });
        }
        self.reservations
            .entry(arbiter_id)
            .or_default()
            .insert(escrow_id, amount);
        Ok(())
    }

    pub fn check_remaining_capacity(
        &self,
        arbiter_pubkey: &[u8; 33],
        amount: u64,
        now_unix: u64,
    ) -> Result<()> {
        self.verify_registered_eligible(arbiter_pubkey, amount, now_unix)?;
        let reserved = self.reserved_exposure(arbiter_pubkey);
        let ceiling = self
            .get(arbiter_pubkey)
            .map(|p| p.bond_ceiling_atomic)
            .unwrap_or(0);
        let next = reserved
            .checked_add(amount)
            .ok_or(ChannelEscrowError::InvalidAmount)?;
        if next > ceiling {
            return Err(ChannelEscrowError::AggregateExposureExceeded {
                requested: amount,
                reserved,
                bond_ceiling: ceiling,
            });
        }
        Ok(())
    }

    pub fn release_exposure(&mut self, arbiter_pubkey: &[u8; 33], escrow_id: &[u8; 32]) {
        if let Ok(arbiter_id) = Self::arbiter_id(arbiter_pubkey) {
            if let Some(map) = self.reservations.get_mut(&arbiter_id) {
                map.remove(escrow_id);
            }
        }
    }

    pub fn get(&self, arbiter_pubkey: &[u8; 33]) -> Option<&ArbiterSuretyProfile> {
        let arbiter_id = Self::arbiter_id(arbiter_pubkey).ok()?;
        self.profiles.get(&arbiter_id)
    }

    /// True when a signed revocation (via `apply_revocation` or
    /// `apply_bond_claim`) has been recorded for this arbiter. Callers
    /// inspecting `get(...)` must use this instead of the stored
    /// profile's `revoked` flag: that flag is covered by the profile
    /// signature and is never mutated by the registry, so
    /// `stored.revoked == false` does NOT mean unrevoked.
    pub fn is_revoked(&self, arbiter_pubkey: &[u8; 33]) -> bool {
        Self::arbiter_id(arbiter_pubkey)
            .map(|id| self.revoked_at.contains_key(&id))
            .unwrap_or(false)
    }

    pub fn require_eligible(
        &self,
        arbiter_pubkey: &[u8; 33],
        escrow_value: u64,
        now_unix: u64,
    ) -> Result<&ArbiterSuretyProfile> {
        let arbiter_id = Self::arbiter_id(arbiter_pubkey)?;
        if self.revoked_at.contains_key(&arbiter_id) {
            return Err(ChannelEscrowError::ArbiterRevoked);
        }
        let profile = self
            .profiles
            .get(&arbiter_id)
            .ok_or_else(|| ChannelEscrowError::Policy("arbiter is not registered".into()))?;
        verify_arbiter_eligible(profile, escrow_value, now_unix)?;
        Ok(profile)
    }

    pub fn apply_revocation(&mut self, revocation: &ArbiterRevocation) -> Result<()> {
        let arbiter_id = Self::arbiter_id(&revocation.arbiter_pubkey)?;
        let profile = self
            .profiles
            .get(&arbiter_id)
            .ok_or_else(|| ChannelEscrowError::Policy("arbiter is not registered".into()))?
            .clone();
        if same_key_identity(
            &revocation.signer_pubkey,
            &profile.attestation.insurer_pubkey,
        )? && !self.is_trusted_insurer(&revocation.signer_pubkey)
        {
            return Err(ChannelEscrowError::UntrustedInsurer);
        }
        revocation.verify(&profile)?;
        // Revocation is derived from this signed revocation record
        // (revoked_at), not from mutating the stored profile: the
        // profile's `revoked` flag is covered by its own signature and
        // the registry holds no arbiter key to re-sign it.
        self.revoked_at
            .insert(arbiter_id, revocation.revoked_at_unix);
        Ok(())
    }

    pub fn apply_bond_claim(&mut self, claim: &BondClaim, now_unix: u64) -> Result<()> {
        let arbiter_id = Self::arbiter_id(&claim.arbiter_pubkey)?;
        if !self.profiles.contains_key(&arbiter_id) {
            return Err(ChannelEscrowError::Policy(
                "arbiter is not registered".into(),
            ));
        }
        if self.revoked_at.contains_key(&arbiter_id) {
            return Err(ChannelEscrowError::ArbiterRevoked);
        }
        claim.verify()?;
        // As in apply_revocation: revocation derives from revoked_at,
        // never from an unsigned mutation of the signed profile.
        self.revoked_at.insert(arbiter_id, now_unix);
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
        let arbiter_id = Self::arbiter_id(arbiter_pubkey)?;
        if self.revoked_at.contains_key(&arbiter_id) {
            return Err(ChannelEscrowError::ArbiterRevoked);
        }
        let profile = self.require_eligible(arbiter_pubkey, escrow_value, now_unix)?;
        let reserved = self.reserved_exposure(arbiter_pubkey);
        if reserved > profile.bond_ceiling_atomic {
            return Err(ChannelEscrowError::AggregateExposureExceeded {
                requested: escrow_value,
                reserved,
                bond_ceiling: profile.bond_ceiling_atomic,
            });
        }
        Ok(())
    }
}

/// Helper used by tests and the coordinator to mint a signed profile.
#[allow(clippy::too_many_arguments)]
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
