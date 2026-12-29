//! Sovereign Property Dossier & Decentralized Open MLS Protocol (`std`-only Rust, zero external crates).
//!
//! Four cohesive pillars built natively on Mastercoin's `PropertyVault`, RFC 9162 §2.1
//! `ReceiptMerkleTree`, Bitcoin L1 `DCAN` (`MSC_TYPE_ANYDATA = 200`) anchors, and
//! sovereign Web of Trust (`WotGraph`):
//!
//! 1. **Sovereign Personal & Property Dossier (`PropertyDossier`, `SignedDossierEvent`)**:
//!    Append-only hash-chained personal & property event log with strict zero-PII record
//!    commitments, optional third-party verifier countersignatures, RFC 9162 Merkle roots,
//!    and 65-byte Bitcoin L1 `DCAN` anchors.
//! 2. **Property Health Report, Insurer/Lender Selective Disclosure & Disaster Recovery**:
//!    Deterministic `PropertyHealthReport` scoring (ignoring self-attested spam and zeroing on
//!    disputed/held vaults), offline-verifiable `UnderwritingDisclosurePacket` with a hard
//!    `PersonalRecord` privacy firewall, `DisasterRecoveryManifest` for catastrophic-loss
//!    contents claims, and `transfer_property_dossier` stripping 100% of seller personal records
//!    while preserving 100% of signature-verifiable `PropertyAsset` history across sales.
//! 3. **Decentralized Open MLS (`OpenMlsRegistry`, `SignedMlsListing`, `SignedBrokerAgreement`,
//!    `SignedShowingPass`)**:
//!    Listings bound to `PropertyVault` + property dossier L1 `DCAN` root, monotonic status
//!    updates, dual-signed buyer-broker commission caps, and WoT-gated time-boxed showing passes.
//! 4. **Wire-Fraud-Proof Earnest Money & Atomic MLS Closing (`SignedMlsOffer`,
//!    `SignedContingencySignoff`, `MlsClosingEngine`, `MlsClosingSettlement`)**:
//!    Immutable escrow payout pubkey locking on acceptance, role- & deadline-enforced
//!    single-use contingency signoffs, exact checked `u128`/`u64` split conservation with
//!    `0` MLS platform cut, and two-phase atomic closing transferring `PropertyVault` +
//!    privacy-firewalled `PropertyDossier`.

use std::collections::{BTreeMap, BTreeSet};

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::ductor_anchor::{ductor_profile_digest, DuctorL1Anchor};
use mastercoin_wire::hash::sha256;

use crate::receipt_merkle::{leaf_hash_bytes, verify_inclusion_path, ReceiptMerkleTree};
use crate::record_contract::{PropertyVault, VaultStatus, MAX_RECOVERY_RECIPIENTS};
use crate::wot::{TrustVerdict, WotGraph, WotRole};

// ============================================================================
// Constants, Bounds & Injective Domain Separation
// ============================================================================

/// Protocol version bound into every Property Dossier & Open MLS signed structure.
pub const PROPERTY_DOSSIER_VERSION: u8 = 1;
/// Bitcoin L1 `DCAN` profile string for Property Dossier anchors.
pub const PROPERTY_DOSSIER_DCAN_PROFILE: &str = "mastercoin-property-dossier/v1";
/// Bitcoin L1 `DCAN` profile string for Decentralized Open MLS registry anchors.
pub const MLS_DCAN_PROFILE: &str = "mastercoin-open-mls/v1";
/// Genesis `prev_chain_hash` for `seq == 1` in a `PropertyDossier`.
pub const PROPERTY_DOSSIER_GENESIS_CHAIN_HASH: [u8; 32] = [0u8; 32];
/// Omni consensus signed 64-bit token amount ceiling (`i64::MAX as u64`).
pub const PROPERTY_MLS_MAX_OMNI_ATOMIC: u64 = i64::MAX as u64;

/// Maximum events stored in a single `PropertyDossier`.
pub const MAX_DOSSIER_EVENTS_PER_VAULT: usize = 2_048;
/// Maximum events disclosed in a single `UnderwritingDisclosurePacket`.
pub const MAX_DOSSIER_DISCLOSED_EVENTS: usize = 64;
/// Maximum listings tracked in an `OpenMlsRegistry`.
pub const MAX_MLS_LISTINGS: usize = 4_096;
/// Maximum offers tracked per MLS listing.
pub const MAX_MLS_OFFERS_PER_LISTING: usize = 64;
/// Maximum escrow contracts tracked in an `OpenMlsRegistry`.
pub const MAX_MLS_CONTRACTS: usize = 2_048;
/// Maximum showing passes tracked in an `OpenMlsRegistry`.
pub const MAX_MLS_SHOWING_PASSES: usize = 256;
/// Hard commission cap per broker side (`500` bps = `5.00%`).
pub const MAX_BROKER_FEE_BPS: u16 = 500;
/// Hard title/escrow fee cap (`300` bps = `3.00%`).
pub const MAX_TITLE_FEE_BPS: u16 = 300;
/// Maximum listing TTL (`365` days).
pub const MAX_MLS_LISTING_TTL_SECS: u64 = 365 * 86_400;
/// Maximum showing pass window (`7` days).
pub const MAX_SHOWING_PASS_TTL_SECS: u64 = 7 * 86_400;
/// Maximum underwriting disclosure packet TTL (`30` days).
pub const MAX_UNDERWRITING_PACKET_TTL_SECS: u64 = 30 * 86_400;
/// Maximum forward clock skew tolerated on signed timestamps (`5` minutes).
pub const MAX_PROPERTY_MLS_CLOCK_SKEW_SECS: u64 = 300;

const MAX_VAULT_ID_BYTES: usize = 128;
const MAX_PARCEL_ID_BYTES: usize = 128;
const MIN_GEOHASH_LEN: usize = 4;
const MAX_GEOHASH_LEN: usize = 12;
const MAX_MLS_BROKER_AGREEMENTS: usize = 4_096;

/// Null-terminated domain separation tags for every signed/hashed artifact.
pub const PROPERTY_DOSSIER_EVENT_DOMAIN: &[u8] = b"Mastercoin/PropertyDossierEvent/v1\0";
pub const PROPERTY_DOSSIER_EVENT_CHAIN_DOMAIN: &[u8] = b"Mastercoin/PropertyDossierEventChain/v1\0";
pub const PROPERTY_DOSSIER_VERIFIER_ATTEST_DOMAIN: &[u8] =
    b"Mastercoin/PropertyDossierVerifierAttest/v1\0";
pub const PROPERTY_UNDERWRITING_DOMAIN: &[u8] = b"Mastercoin/PropertyUnderwriting/v1\0";
pub const PROPERTY_DISASTER_MANIFEST_DOMAIN: &[u8] = b"Mastercoin/PropertyDisasterManifest/v1\0";
pub const MLS_LISTING_DOMAIN: &[u8] = b"Mastercoin/MlsListing/v1\0";
pub const MLS_LISTING_STATUS_DOMAIN: &[u8] = b"Mastercoin/MlsListingStatus/v1\0";
pub const MLS_BROKER_AGREEMENT_DOMAIN: &[u8] = b"Mastercoin/MlsBrokerAgreement/v1\0";
pub const MLS_OFFER_DOMAIN: &[u8] = b"Mastercoin/MlsOffer/v1\0";
pub const MLS_CONTINGENCY_SIGNOFF_DOMAIN: &[u8] = b"Mastercoin/MlsContingencySignoff/v1\0";
pub const MLS_SHOWING_PASS_DOMAIN: &[u8] = b"Mastercoin/MlsShowingPass/v1\0";
pub const MLS_CLOSING_DIGEST_DOMAIN: &[u8] = b"Mastercoin/MlsClosingSettlement/v1\0";
pub const MLS_REGISTRY_LEAF_DOMAIN: &[u8] = b"Mastercoin/MlsRegistryLeaf/v1\0";

// ============================================================================
// Canonical Encoding & Validation Helpers
// ============================================================================

fn push_lp_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn push_lp_str(buf: &mut Vec<u8>, s: &str) {
    push_lp_bytes(buf, s.as_bytes());
}

fn push_opt_pubkey(buf: &mut Vec<u8>, pk: &Option<[u8; 33]>) {
    match pk {
        None => buf.push(0x00),
        Some(k) => {
            buf.push(0x01);
            buf.extend_from_slice(k);
        }
    }
}

fn push_opt_hash32(buf: &mut Vec<u8>, h: &Option<[u8; 32]>) {
    match h {
        None => buf.push(0x00),
        Some(v) => {
            buf.push(0x01);
            buf.extend_from_slice(v);
        }
    }
}

fn push_opt_u8(buf: &mut Vec<u8>, v: Option<u8>) {
    match v {
        None => buf.push(0x00),
        Some(b) => {
            buf.push(0x01);
            buf.push(b);
        }
    }
}

fn validate_clean_string(field: &str, val: &str, max_bytes: usize) -> Result<(), String> {
    if val.trim().is_empty() || val.len() > max_bytes {
        return Err(format!(
            "{field} must be non-empty and <= {max_bytes} bytes"
        ));
    }
    if val.chars().any(|c| c.is_control()) {
        return Err(format!(
            "{field} must not contain ASCII or Unicode control characters"
        ));
    }
    Ok(())
}

fn validate_network(network: &str) -> Result<(), String> {
    match network {
        "mainnet" | "signet" | "regtest" => Ok(()),
        _ => Err(format!(
            "unsupported network '{network}' (expected mainnet, signet, or regtest)"
        )),
    }
}

fn validate_geohash(geohash: &str) -> Result<(), String> {
    if geohash.len() < MIN_GEOHASH_LEN || geohash.len() > MAX_GEOHASH_LEN {
        return Err(format!(
            "geohash length must be in {MIN_GEOHASH_LEN}..={MAX_GEOHASH_LEN}"
        ));
    }
    if geohash.chars().any(|c| c.is_control()) {
        return Err("geohash must not contain control characters".to_string());
    }
    const BASE32: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";
    if !geohash.bytes().all(|b| BASE32.contains(&b)) {
        return Err("geohash must be lowercase geohash base32".to_string());
    }
    Ok(())
}

fn validate_nonzero_32(field: &str, val: &[u8; 32]) -> Result<(), String> {
    if *val == [0u8; 32] {
        return Err(format!("{field} must be non-zero"));
    }
    Ok(())
}

fn validate_clock_skew(ts: u64, now_unix: u64, field: &str) -> Result<(), String> {
    if ts == 0 {
        return Err(format!("{field} must be > 0"));
    }
    if now_unix == 0 {
        return Err("now_unix must be > 0".to_string());
    }
    let max_allowed = now_unix.saturating_add(MAX_PROPERTY_MLS_CLOCK_SKEW_SECS);
    if ts > max_allowed {
        return Err(format!(
            "{field} ({ts}) exceeds now_unix ({now_unix}) + clock skew ({MAX_PROPERTY_MLS_CLOCK_SKEW_SECS})"
        ));
    }
    Ok(())
}

/// Checks ALL 4 `WotRole` variants (`Seller`, `Arbiter`, `PoolOperator`, `SponsorRelay`)
/// and returns `Ok(true)` if `pubkey` has `TrustVerdict::Revoked` in ANY role.
pub fn is_actor_revoked(wot: &WotGraph, pubkey: &[u8; 33]) -> Result<bool, String> {
    validate_compressed_pubkey(pubkey)?;
    for role in [
        WotRole::Seller,
        WotRole::Arbiter,
        WotRole::PoolOperator,
        WotRole::SponsorRelay,
    ] {
        let eval = wot.evaluate(*pubkey, role)?;
        if eval.verdict == TrustVerdict::Revoked {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ensure_actor_not_revoked(wot: &WotGraph, pubkey: &[u8; 33], label: &str) -> Result<(), String> {
    if is_actor_revoked(wot, pubkey)? {
        return Err(format!("{label} pubkey is revoked in Web of Trust"));
    }
    Ok(())
}

// ============================================================================
// Pillar 1 — Sovereign Personal & Property Dossier
// ============================================================================

/// Hard privacy scope partition between personal records and transferable property asset records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DossierRecordScope {
    PersonalRecord = 1,
    PropertyAsset = 2,
}

/// Typed event taxonomy whose scope is derived strictly from the variant (unspoofable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DossierEventKind {
    // PersonalRecord variants (1..=6) — NEVER exported in underwriting or property transfers
    BirthRecord = 1,
    MedicalSummary = 2,
    EducationCredential = 3,
    PersonalInsurancePolicy = 4,
    FinancialAccountRef = 5,
    EstateDirective = 6,

    // PropertyAsset variants (101..=109) — transferable property history dossier
    DeedAndTitle = 101,
    SurveyAndParcel = 102,
    PermitAndInspection = 103,
    RenovationAndUpgrade = 104,
    ApplianceAndSystemInstall = 105,
    MaintenanceEvent = 106,
    HomeInsurancePolicy = 107,
    InsuranceClaim = 108,
    DisasterInventorySnapshot = 109,
}

impl DossierEventKind {
    /// Derives the immutable privacy scope from the event kind so scope can never be spoofed.
    pub fn scope(&self) -> DossierRecordScope {
        match self {
            Self::BirthRecord
            | Self::MedicalSummary
            | Self::EducationCredential
            | Self::PersonalInsurancePolicy
            | Self::FinancialAccountRef
            | Self::EstateDirective => DossierRecordScope::PersonalRecord,
            Self::DeedAndTitle
            | Self::SurveyAndParcel
            | Self::PermitAndInspection
            | Self::RenovationAndUpgrade
            | Self::ApplianceAndSystemInstall
            | Self::MaintenanceEvent
            | Self::HomeInsurancePolicy
            | Self::InsuranceClaim
            | Self::DisasterInventorySnapshot => DossierRecordScope::PropertyAsset,
        }
    }
}

/// Authorized third-party countersigner role for a `SignedDossierEvent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DossierVerifierRole {
    CountyRecorder = 1,
    LicensedInspector = 2,
    LicensedContractor = 3,
    Insurer = 4,
    HealthcareProvider = 5,
    Manufacturer = 6,
    Appraiser = 7,
}

/// Zero-PII signed event inside a `PropertyDossier` with optional third-party countersignature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDossierEvent {
    pub version: u8,
    pub event_id: [u8; 32],
    pub vault_id: String,
    pub network: String,
    pub seq: u64,
    pub prev_chain_hash: [u8; 32],
    pub kind: DossierEventKind,
    /// Salted commitment to the off-chain encrypted record (zero plaintext PII).
    pub record_commitment: [u8; 32],
    /// Digest of the off-chain encrypted ciphertext envelope.
    pub encrypted_envelope_digest: [u8; 32],
    /// Declared replacement value in Omni atomic units (`<= PROPERTY_MLS_MAX_OMNI_ATOMIC`).
    pub declared_replacement_value_atomic: u64,
    pub recorded_at_unix: u64,
    pub owner_pubkey: [u8; 33],
    pub owner_signature: Vec<u8>,
    pub verifier_pubkey: Option<[u8; 33]>,
    pub verifier_role: Option<DossierVerifierRole>,
    pub verifier_signature: Option<Vec<u8>>,
}

impl SignedDossierEvent {
    /// Injective signing digest over every non-signature field of the event.
    pub fn owner_signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(PROPERTY_DOSSIER_EVENT_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.event_id);
        push_lp_str(&mut buf, &self.vault_id);
        push_lp_str(&mut buf, &self.network);
        buf.extend_from_slice(&self.seq.to_be_bytes());
        buf.extend_from_slice(&self.prev_chain_hash);
        buf.push(self.kind as u8);
        buf.push(self.kind.scope() as u8);
        buf.extend_from_slice(&self.record_commitment);
        buf.extend_from_slice(&self.encrypted_envelope_digest);
        buf.extend_from_slice(&self.declared_replacement_value_atomic.to_be_bytes());
        buf.extend_from_slice(&self.recorded_at_unix.to_be_bytes());
        buf.extend_from_slice(&self.owner_pubkey);
        push_opt_pubkey(&mut buf, &self.verifier_pubkey);
        push_opt_u8(&mut buf, self.verifier_role.map(|r| r as u8));
        sha256(&buf)
    }

    /// Canonical event chain hash committed into the dossier hash chain and RFC 9162 Merkle leaves.
    pub fn event_chain_hash(&self) -> [u8; 32] {
        let owner_digest = self.owner_signing_digest();
        let mut buf = Vec::with_capacity(PROPERTY_DOSSIER_EVENT_CHAIN_DOMAIN.len() + 32);
        buf.extend_from_slice(PROPERTY_DOSSIER_EVENT_CHAIN_DOMAIN);
        buf.extend_from_slice(&owner_digest);
        sha256(&buf)
    }

    /// Domain-separated countersignature digest over `(event_chain_hash, verifier_pubkey, verifier_role)`.
    pub fn verifier_signing_digest(
        event_chain_hash: &[u8; 32],
        verifier_pubkey: &[u8; 33],
        verifier_role: DossierVerifierRole,
    ) -> [u8; 32] {
        let mut buf =
            Vec::with_capacity(PROPERTY_DOSSIER_VERIFIER_ATTEST_DOMAIN.len() + 32 + 33 + 1);
        buf.extend_from_slice(PROPERTY_DOSSIER_VERIFIER_ATTEST_DOMAIN);
        buf.extend_from_slice(event_chain_hash);
        buf.extend_from_slice(verifier_pubkey);
        buf.push(verifier_role as u8);
        sha256(&buf)
    }

    /// Creates a self-attested event signed by `owner_sk` (no verifier).
    #[allow(clippy::too_many_arguments)]
    pub fn create_self_attested(
        owner_sk: &SecretKey,
        event_id: [u8; 32],
        vault_id: impl Into<String>,
        network: impl Into<String>,
        seq: u64,
        prev_chain_hash: [u8; 32],
        kind: DossierEventKind,
        record_commitment: [u8; 32],
        encrypted_envelope_digest: [u8; 32],
        declared_replacement_value_atomic: u64,
        recorded_at_unix: u64,
    ) -> Result<Self, String> {
        let mut ev = Self {
            version: PROPERTY_DOSSIER_VERSION,
            event_id,
            vault_id: vault_id.into(),
            network: network.into(),
            seq,
            prev_chain_hash,
            kind,
            record_commitment,
            encrypted_envelope_digest,
            declared_replacement_value_atomic,
            recorded_at_unix,
            owner_pubkey: owner_sk.compressed_pubkey(),
            owner_signature: Vec::new(),
            verifier_pubkey: None,
            verifier_role: None,
            verifier_signature: None,
        };
        ev.validate_base_fields()?;
        let digest = ev.owner_signing_digest();
        ev.owner_signature = owner_sk.sign_ecdsa_der(&digest);
        ev.verify()?;
        Ok(ev)
    }

    /// Creates an owner-signed event bound to an expected verifier and immediately countersigns it.
    #[allow(clippy::too_many_arguments)]
    pub fn create_countersigned(
        owner_sk: &SecretKey,
        verifier_sk: &SecretKey,
        verifier_role: DossierVerifierRole,
        event_id: [u8; 32],
        vault_id: impl Into<String>,
        network: impl Into<String>,
        seq: u64,
        prev_chain_hash: [u8; 32],
        kind: DossierEventKind,
        record_commitment: [u8; 32],
        encrypted_envelope_digest: [u8; 32],
        declared_replacement_value_atomic: u64,
        recorded_at_unix: u64,
    ) -> Result<Self, String> {
        let owner_pk = owner_sk.compressed_pubkey();
        let verifier_pk = verifier_sk.compressed_pubkey();
        if verifier_pk == owner_pk {
            return Err("verifier_pubkey must differ from owner_pubkey".to_string());
        }
        let mut ev = Self {
            version: PROPERTY_DOSSIER_VERSION,
            event_id,
            vault_id: vault_id.into(),
            network: network.into(),
            seq,
            prev_chain_hash,
            kind,
            record_commitment,
            encrypted_envelope_digest,
            declared_replacement_value_atomic,
            recorded_at_unix,
            owner_pubkey: owner_pk,
            owner_signature: Vec::new(),
            verifier_pubkey: Some(verifier_pk),
            verifier_role: Some(verifier_role),
            verifier_signature: None,
        };
        ev.validate_base_fields()?;
        let owner_digest = ev.owner_signing_digest();
        ev.owner_signature = owner_sk.sign_ecdsa_der(&owner_digest);
        let chain_hash = ev.event_chain_hash();
        let vdigest = Self::verifier_signing_digest(&chain_hash, &verifier_pk, verifier_role);
        ev.verifier_signature = Some(verifier_sk.sign_ecdsa_der(&vdigest));
        ev.verify()?;
        Ok(ev)
    }

    fn validate_base_fields(&self) -> Result<(), String> {
        if self.version != PROPERTY_DOSSIER_VERSION {
            return Err(format!(
                "unsupported SignedDossierEvent version {}",
                self.version
            ));
        }
        validate_nonzero_32("event_id", &self.event_id)?;
        validate_clean_string("vault_id", &self.vault_id, MAX_VAULT_ID_BYTES)?;
        validate_network(&self.network)?;
        if self.seq == 0 {
            return Err("SignedDossierEvent seq must be >= 1".to_string());
        }
        if (self.seq == 1) != (self.prev_chain_hash == PROPERTY_DOSSIER_GENESIS_CHAIN_HASH) {
            return Err(
                "SignedDossierEvent prev_chain_hash must equal PROPERTY_DOSSIER_GENESIS_CHAIN_HASH iff seq == 1"
                    .to_string(),
            );
        }
        validate_nonzero_32("record_commitment", &self.record_commitment)?;
        validate_nonzero_32("encrypted_envelope_digest", &self.encrypted_envelope_digest)?;
        if self.declared_replacement_value_atomic > PROPERTY_MLS_MAX_OMNI_ATOMIC {
            return Err(format!(
                "declared_replacement_value_atomic {} exceeds PROPERTY_MLS_MAX_OMNI_ATOMIC",
                self.declared_replacement_value_atomic
            ));
        }
        if self.recorded_at_unix == 0 {
            return Err("recorded_at_unix must be > 0".to_string());
        }
        validate_compressed_pubkey(&self.owner_pubkey)?;
        Ok(())
    }

    /// Strict fail-closed validation of all fields, owner signature, and all-Some/all-None verifier countersignature.
    pub fn verify(&self) -> Result<(), String> {
        self.validate_base_fields()?;
        let owner_digest = self.owner_signing_digest();
        if !verify_ecdsa_der(&self.owner_pubkey, &owner_digest, &self.owner_signature)? {
            return Err("SignedDossierEvent owner_signature verification failed".to_string());
        }
        match (
            &self.verifier_pubkey,
            &self.verifier_role,
            &self.verifier_signature,
        ) {
            (None, None, None) => Ok(()),
            (Some(vpk), Some(vrole), Some(vsig)) => {
                validate_compressed_pubkey(vpk)?;
                if *vpk == self.owner_pubkey {
                    return Err("verifier_pubkey must differ from owner_pubkey".to_string());
                }
                let chain_hash = self.event_chain_hash();
                let vdigest = Self::verifier_signing_digest(&chain_hash, vpk, *vrole);
                if !verify_ecdsa_der(vpk, &vdigest, vsig)? {
                    return Err(
                        "SignedDossierEvent verifier_signature verification failed".to_string()
                    );
                }
                Ok(())
            }
            _ => Err(
                "verifier_pubkey, verifier_role, and verifier_signature must be all-Some or all-None"
                    .to_string(),
            ),
        }
    }
}

/// Append-only sovereign personal & property record dossier bound to a `PropertyVault`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyDossier {
    pub property_vault_id: String,
    pub network: String,
    pub owner_pubkey: [u8; 33],
    /// Prior owner's anchored Merkle root carried across property sales.
    pub lineage_parent_root: Option<[u8; 32]>,
    /// Verified `PropertyAsset` history inherited from prior owner(s) with intact signatures.
    pub prior_property_events: Vec<SignedDossierEvent>,
    /// Current owner's append-only hash-chained event log (`seq == 1..=events.len()`).
    pub events: Vec<SignedDossierEvent>,
}

impl PropertyDossier {
    pub fn new(property_vault: &PropertyVault, network: impl Into<String>) -> Result<Self, String> {
        let network = network.into();
        validate_clean_string(
            "property_vault_id",
            &property_vault.vault_id,
            MAX_VAULT_ID_BYTES,
        )?;
        validate_network(&network)?;
        validate_compressed_pubkey(&property_vault.current_controller)?;
        Ok(Self {
            property_vault_id: property_vault.vault_id.clone(),
            network,
            owner_pubkey: property_vault.current_controller,
            lineage_parent_root: None,
            prior_property_events: Vec::new(),
            events: Vec::new(),
        })
    }

    /// Current chain tip hash (`PROPERTY_DOSSIER_GENESIS_CHAIN_HASH` when `events` is empty).
    pub fn tip_chain_hash(&self) -> [u8; 32] {
        self.events
            .last()
            .map(|e| e.event_chain_hash())
            .unwrap_or(PROPERTY_DOSSIER_GENESIS_CHAIN_HASH)
    }

    /// Next expected 1-based sequence number.
    pub fn next_seq(&self) -> u64 {
        (self.events.len() as u64).saturating_add(1)
    }

    /// Validates and atomically appends a signed event to the dossier log.
    pub fn append_event(
        &mut self,
        event: SignedDossierEvent,
        property_vault: &PropertyVault,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<[u8; 32], String> {
        if property_vault.vault_id != self.property_vault_id {
            return Err("property_vault.vault_id does not match PropertyDossier".to_string());
        }
        if property_vault.current_controller != self.owner_pubkey {
            return Err(
                "property_vault.current_controller does not match PropertyDossier owner"
                    .to_string(),
            );
        }
        if event.vault_id != self.property_vault_id {
            return Err("event.vault_id does not match PropertyDossier".to_string());
        }
        if event.network != self.network {
            return Err("event.network does not match PropertyDossier".to_string());
        }
        if event.owner_pubkey != self.owner_pubkey {
            return Err("event.owner_pubkey does not match PropertyDossier owner".to_string());
        }
        if self.events.len() >= MAX_DOSSIER_EVENTS_PER_VAULT {
            return Err(format!(
                "PropertyDossier event cap ({MAX_DOSSIER_EVENTS_PER_VAULT}) reached"
            ));
        }
        let expected_seq = (self.events.len() as u64)
            .checked_add(1)
            .ok_or_else(|| "sequence overflow".to_string())?;
        if event.seq != expected_seq {
            return Err(format!(
                "expected sequential event seq {expected_seq}, got {}",
                event.seq
            ));
        }
        let expected_prev = self.tip_chain_hash();
        if event.prev_chain_hash != expected_prev {
            return Err("event.prev_chain_hash does not match dossier tip_chain_hash".to_string());
        }
        if self.events.iter().any(|e| e.event_id == event.event_id)
            || self
                .prior_property_events
                .iter()
                .any(|e| e.event_id == event.event_id)
        {
            return Err("duplicate event_id in PropertyDossier".to_string());
        }
        validate_clock_skew(event.recorded_at_unix, now_unix, "recorded_at_unix")?;
        event.verify()?;
        ensure_actor_not_revoked(wot, &event.owner_pubkey, "owner")?;
        if let Some(ref vpk) = event.verifier_pubkey {
            ensure_actor_not_revoked(wot, vpk, "verifier")?;
        }

        let chain_hash = event.event_chain_hash();
        self.events.push(event);
        Ok(chain_hash)
    }

    /// Audits the full append-only chain from genesis and builds its RFC 9162 `ReceiptMerkleTree`.
    pub fn build_merkle_tree(&self) -> Result<ReceiptMerkleTree, String> {
        if self.events.is_empty() {
            return Err("cannot build Merkle tree for empty PropertyDossier".to_string());
        }
        if self.events.len() > MAX_DOSSIER_EVENTS_PER_VAULT {
            return Err(format!(
                "PropertyDossier exceeds cap ({MAX_DOSSIER_EVENTS_PER_VAULT})"
            ));
        }
        let mut prev = PROPERTY_DOSSIER_GENESIS_CHAIN_HASH;
        let mut chain_hashes = Vec::with_capacity(self.events.len());
        let mut seen_ids = BTreeSet::new();
        for (idx, ev) in self.events.iter().enumerate() {
            let expected_seq = (idx as u64)
                .checked_add(1)
                .ok_or_else(|| "sequence overflow".to_string())?;
            if ev.seq != expected_seq {
                return Err(format!(
                    "corrupted dossier history: expected seq {expected_seq}, got {}",
                    ev.seq
                ));
            }
            if ev.prev_chain_hash != prev {
                return Err(format!(
                    "corrupted dossier history at seq {expected_seq}: prev_chain_hash mismatch"
                ));
            }
            if ev.vault_id != self.property_vault_id
                || ev.network != self.network
                || ev.owner_pubkey != self.owner_pubkey
            {
                return Err(format!(
                    "corrupted dossier history at seq {expected_seq}: vault binding mismatch"
                ));
            }
            if !seen_ids.insert(ev.event_id) {
                return Err(format!(
                    "corrupted dossier history at seq {expected_seq}: duplicate event_id"
                ));
            }
            ev.verify()?;
            let ch = ev.event_chain_hash();
            prev = ch;
            chain_hashes.push(ch);
        }
        ReceiptMerkleTree::from_chain_hashes(&chain_hashes).map_err(|e| e.to_string())
    }

    /// Computes the RFC 9162 §2.1 Merkle root over `self.events`.
    pub fn merkle_root(&self) -> Result<[u8; 32], String> {
        Ok(self.build_merkle_tree()?.root())
    }

    /// Seals the current dossier Merkle root & event count into a 65-byte Bitcoin L1 `DCAN` anchor.
    pub fn seal_l1_dcan_anchor(&self) -> Result<Vec<u8>, String> {
        let root = self.merkle_root()?;
        let count = self.events.len();
        let anchor = DuctorL1Anchor {
            epoch_seq: count as u64,
            entry_count: count as u32,
            merkle_root: root,
            profile_digest: ductor_profile_digest(PROPERTY_DOSSIER_DCAN_PROFILE),
        };
        anchor.encode().map_err(|e| e.to_string())
    }
}

/// Decodes a 65-byte Bitcoin L1 `DCAN` anchor strictly pinned to `PROPERTY_DOSSIER_DCAN_PROFILE`.
pub fn decode_property_dossier_dcan_anchor(bytes: &[u8]) -> Result<([u8; 32], u64), String> {
    let anchor = DuctorL1Anchor::decode(bytes).map_err(|e| e.to_string())?;
    let expected_profile = ductor_profile_digest(PROPERTY_DOSSIER_DCAN_PROFILE);
    if anchor.profile_digest != expected_profile {
        return Err(
            "DCAN anchor profile_digest does not match PROPERTY_DOSSIER_DCAN_PROFILE".to_string(),
        );
    }
    if (anchor.entry_count as usize) > MAX_DOSSIER_EVENTS_PER_VAULT {
        return Err(format!(
            "DCAN anchor entry_count {} exceeds MAX_DOSSIER_EVENTS_PER_VAULT",
            anchor.entry_count
        ));
    }
    Ok((anchor.merkle_root, anchor.entry_count as u64))
}

/// Decodes a 65-byte Bitcoin L1 `DCAN` anchor strictly pinned to `MLS_DCAN_PROFILE`.
pub fn decode_mls_dcan_anchor(bytes: &[u8]) -> Result<([u8; 32], u64), String> {
    let anchor = DuctorL1Anchor::decode(bytes).map_err(|e| e.to_string())?;
    let expected_profile = ductor_profile_digest(MLS_DCAN_PROFILE);
    if anchor.profile_digest != expected_profile {
        return Err("DCAN anchor profile_digest does not match MLS_DCAN_PROFILE".to_string());
    }
    if (anchor.entry_count as usize) > MAX_MLS_LISTINGS {
        return Err(format!(
            "DCAN anchor entry_count {} exceeds MAX_MLS_LISTINGS",
            anchor.entry_count
        ));
    }
    Ok((anchor.merkle_root, anchor.entry_count as u64))
}

// ============================================================================
// Pillar 2 — Property Health Report, Selective Disclosure & Disaster Recovery
// ============================================================================

/// Verifiable property health score & insurer discount tier derived solely from
/// trusted-verifier-countersigned `PropertyAsset` events and active `PropertyVault` status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyHealthReport {
    pub property_vault_id: String,
    pub vault_status: VaultStatus,
    pub active_legal_holds: usize,
    pub verified_property_event_count: usize,
    pub self_attested_property_event_count: usize,
    pub verified_claims_count: usize,
    pub has_verified_deed: bool,
    pub has_verified_survey: bool,
    pub has_verified_inspection: bool,
    pub has_disaster_inventory: bool,
    pub health_score_bps: u16,
    pub insurance_discount_tier_bps: u16,
}

/// Computes a deterministic `PropertyHealthReport`.
///
/// Security invariants:
/// - Only `PropertyAsset` events countersigned by a non-revoked pubkey in `trusted_verifiers`
///   increase the score (self-attested events NEVER inflate score).
/// - `PersonalRecord` events are completely ignored.
/// - Any non-`Active` `PropertyVault` status or active `LegalHold` immediately forces
///   `health_score_bps = 0` and `insurance_discount_tier_bps = 0`.
pub fn compute_property_health_report(
    dossier: &PropertyDossier,
    property_vault: &PropertyVault,
    trusted_verifiers: &[[u8; 33]],
    wot: &WotGraph,
) -> Result<PropertyHealthReport, String> {
    validate_clean_string(
        "property_vault_id",
        &dossier.property_vault_id,
        MAX_VAULT_ID_BYTES,
    )?;
    validate_network(&dossier.network)?;
    if dossier.property_vault_id != property_vault.vault_id {
        return Err("dossier.property_vault_id does not match property_vault".to_string());
    }
    if dossier.owner_pubkey != property_vault.current_controller {
        return Err("dossier.owner_pubkey does not match property_vault controller".to_string());
    }
    if dossier.prior_property_events.len() > MAX_DOSSIER_EVENTS_PER_VAULT {
        return Err(format!(
            "dossier.prior_property_events exceeds MAX_DOSSIER_EVENTS_PER_VAULT ({MAX_DOSSIER_EVENTS_PER_VAULT})"
        ));
    }
    if dossier.events.len() > MAX_DOSSIER_EVENTS_PER_VAULT {
        return Err(format!(
            "dossier.events exceeds MAX_DOSSIER_EVENTS_PER_VAULT ({MAX_DOSSIER_EVENTS_PER_VAULT})"
        ));
    }
    if !dossier.events.is_empty() {
        let _ = dossier.build_merkle_tree()?;
    }

    let mut trusted_set = BTreeSet::new();
    for vpk in trusted_verifiers {
        validate_compressed_pubkey(vpk)?;
        trusted_set.insert(*vpk);
    }

    let mut verified_property_event_count = 0usize;
    let mut self_attested_property_event_count = 0usize;
    let mut verified_claims_count = 0usize;
    let mut verified_maintenance_count = 0usize;
    let mut has_verified_deed = false;
    let mut has_verified_survey = false;
    let mut has_verified_inspection = false;
    let mut has_verified_renovation = false;
    let mut has_disaster_inventory = false;
    let mut seen_event_ids = BTreeSet::new();

    for ev in dossier
        .prior_property_events
        .iter()
        .chain(dossier.events.iter())
    {
        if !seen_event_ids.insert(ev.event_id) {
            return Err("duplicate event_id across PropertyDossier history".to_string());
        }
        if ev.vault_id != property_vault.vault_id {
            return Err("dossier event vault_id mismatch".to_string());
        }
        if ev.network != dossier.network {
            return Err("dossier event network mismatch".to_string());
        }
        if ev.owner_pubkey != property_vault.current_controller
            && !property_vault.prior_controllers.contains(&ev.owner_pubkey)
        {
            return Err(
                "dossier event owner_pubkey is neither current nor prior property_vault controller"
                    .to_string(),
            );
        }
        ev.verify()?;

        if ev.kind.scope() != DossierRecordScope::PropertyAsset {
            continue;
        }

        match ev.verifier_pubkey {
            None => {
                self_attested_property_event_count += 1;
            }
            Some(vpk) => {
                if trusted_set.contains(&vpk) && !is_actor_revoked(wot, &vpk)? {
                    verified_property_event_count += 1;
                    match ev.kind {
                        DossierEventKind::DeedAndTitle => has_verified_deed = true,
                        DossierEventKind::SurveyAndParcel => has_verified_survey = true,
                        DossierEventKind::PermitAndInspection => has_verified_inspection = true,
                        DossierEventKind::MaintenanceEvent => verified_maintenance_count += 1,
                        DossierEventKind::RenovationAndUpgrade => has_verified_renovation = true,
                        DossierEventKind::DisasterInventorySnapshot => {
                            has_disaster_inventory = true
                        }
                        DossierEventKind::InsuranceClaim => verified_claims_count += 1,
                        DossierEventKind::ApplianceAndSystemInstall
                        | DossierEventKind::HomeInsurancePolicy => {}
                        _ => {}
                    }
                }
            }
        }
    }

    let active_legal_holds = property_vault.legal_holds().len();
    let (health_score_bps, insurance_discount_tier_bps) =
        if property_vault.status != VaultStatus::Active || active_legal_holds > 0 {
            (0u16, 0u16)
        } else {
            let mut score: i64 = 5_000;
            if has_verified_deed {
                score += 1_000;
            }
            if has_verified_survey {
                score += 750;
            }
            if has_verified_inspection {
                score += 1_000;
            }
            score += (verified_maintenance_count.min(2) as i64) * 750;
            if has_verified_renovation {
                score += 500;
            }
            if has_disaster_inventory {
                score += 750;
            }
            score -= (verified_claims_count as i64).saturating_mul(1_250);
            let clamped = score.clamp(0, 10_000) as u16;
            let discount = if clamped >= 9_000 {
                1_500
            } else if clamped >= 7_500 {
                1_000
            } else if clamped >= 6_000 {
                500
            } else {
                0
            };
            (clamped, discount)
        };

    Ok(PropertyHealthReport {
        property_vault_id: property_vault.vault_id.clone(),
        vault_status: property_vault.status,
        active_legal_holds,
        verified_property_event_count,
        self_attested_property_event_count,
        verified_claims_count,
        has_verified_deed,
        has_verified_survey,
        has_verified_inspection,
        has_disaster_inventory,
        health_score_bps,
        insurance_discount_tier_bps,
    })
}

/// One selectively disclosed `PropertyAsset` event paired with its RFC 9162 inclusion path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisclosedDossierEvent {
    pub leaf_index: usize,
    pub event: SignedDossierEvent,
    pub merkle_proof: Vec<[u8; 32]>,
}

/// Audience-scoped, time-bounded selective disclosure packet for insurers, lenders, or buyers.
/// Hard privacy firewall: ONLY `PropertyAsset` events are permitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnderwritingDisclosurePacket {
    pub version: u8,
    pub packet_id: [u8; 32],
    pub property_vault_id: String,
    pub network: String,
    pub owner_pubkey: [u8; 33],
    pub audience_pubkey: [u8; 33],
    pub anchored_merkle_root: [u8; 32],
    pub anchored_event_count: u64,
    pub disclosed_events: Vec<DisclosedDossierEvent>,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub owner_signature: Vec<u8>,
}

impl UnderwritingDisclosurePacket {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(PROPERTY_UNDERWRITING_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.packet_id);
        push_lp_str(&mut buf, &self.property_vault_id);
        push_lp_str(&mut buf, &self.network);
        buf.extend_from_slice(&self.owner_pubkey);
        buf.extend_from_slice(&self.audience_pubkey);
        buf.extend_from_slice(&self.anchored_merkle_root);
        buf.extend_from_slice(&self.anchored_event_count.to_be_bytes());
        buf.extend_from_slice(&(self.disclosed_events.len() as u32).to_be_bytes());
        for d in &self.disclosed_events {
            buf.extend_from_slice(&(d.leaf_index as u64).to_be_bytes());
            buf.extend_from_slice(&d.event.event_chain_hash());
            buf.extend_from_slice(&(d.merkle_proof.len() as u32).to_be_bytes());
            for sib in &d.merkle_proof {
                buf.extend_from_slice(sib);
            }
        }
        buf.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        sha256(&buf)
    }
}

/// Exports a signed `UnderwritingDisclosurePacket` containing strictly `PropertyAsset` events.
#[allow(clippy::too_many_arguments)]
pub fn export_underwriting_packet(
    dossier: &PropertyDossier,
    owner_sk: &SecretKey,
    packet_id: [u8; 32],
    audience_pubkey: [u8; 33],
    leaf_indices: &[usize],
    issued_at_unix: u64,
    expires_at_unix: u64,
) -> Result<UnderwritingDisclosurePacket, String> {
    if owner_sk.compressed_pubkey() != dossier.owner_pubkey {
        return Err("owner_sk does not match PropertyDossier owner".to_string());
    }
    validate_nonzero_32("packet_id", &packet_id)?;
    validate_compressed_pubkey(&audience_pubkey)?;
    if audience_pubkey == dossier.owner_pubkey {
        return Err("audience_pubkey must differ from owner_pubkey".to_string());
    }
    if issued_at_unix == 0 || expires_at_unix <= issued_at_unix {
        return Err("invalid underwriting packet validity window".to_string());
    }
    if expires_at_unix - issued_at_unix > MAX_UNDERWRITING_PACKET_TTL_SECS {
        return Err(format!(
            "underwriting packet TTL exceeds MAX_UNDERWRITING_PACKET_TTL_SECS ({MAX_UNDERWRITING_PACKET_TTL_SECS})"
        ));
    }
    if leaf_indices.is_empty() || leaf_indices.len() > MAX_DOSSIER_DISCLOSED_EVENTS {
        return Err(format!(
            "disclosed_events count must be in 1..={MAX_DOSSIER_DISCLOSED_EVENTS}"
        ));
    }

    let tree = dossier.build_merkle_tree()?;
    let mut seen = BTreeSet::new();
    let mut disclosed_events = Vec::with_capacity(leaf_indices.len());
    for &idx in leaf_indices {
        if !seen.insert(idx) {
            return Err(format!("duplicate leaf_index {idx} in underwriting export"));
        }
        if idx >= dossier.events.len() {
            return Err(format!(
                "leaf_index {idx} out of bounds for dossier with {} events",
                dossier.events.len()
            ));
        }
        let ev = &dossier.events[idx];
        if ev.kind.scope() != DossierRecordScope::PropertyAsset {
            return Err(
                "privacy firewall: PersonalRecord events cannot be disclosed in UnderwritingDisclosurePacket"
                    .to_string(),
            );
        }
        if ev.verifier_pubkey.is_none() {
            return Err(
                "underwriting disclosure requires verifier-countersigned PropertyAsset events"
                    .to_string(),
            );
        }
        let proof = tree.inclusion_path(idx).map_err(|e| e.to_string())?;
        disclosed_events.push(DisclosedDossierEvent {
            leaf_index: idx,
            event: ev.clone(),
            merkle_proof: proof,
        });
    }

    let mut packet = UnderwritingDisclosurePacket {
        version: PROPERTY_DOSSIER_VERSION,
        packet_id,
        property_vault_id: dossier.property_vault_id.clone(),
        network: dossier.network.clone(),
        owner_pubkey: dossier.owner_pubkey,
        audience_pubkey,
        anchored_merkle_root: tree.root(),
        anchored_event_count: dossier.events.len() as u64,
        disclosed_events,
        issued_at_unix,
        expires_at_unix,
        owner_signature: Vec::new(),
    };
    let digest = packet.signing_digest();
    packet.owner_signature = owner_sk.sign_ecdsa_der(&digest);
    Ok(packet)
}

/// Offline verifier for `UnderwritingDisclosurePacket` pinned against a 65-byte L1 `DCAN` anchor.
pub fn verify_underwriting_packet(
    packet: &UnderwritingDisclosurePacket,
    expected_dcan_anchor_bytes: &[u8],
    expected_audience_pubkey: &[u8; 33],
    trusted_verifiers: &[[u8; 33]],
    wot: &WotGraph,
    now_unix: u64,
) -> Result<(), String> {
    if packet.version != PROPERTY_DOSSIER_VERSION {
        return Err(format!(
            "unsupported UnderwritingDisclosurePacket version {}",
            packet.version
        ));
    }
    validate_nonzero_32("packet_id", &packet.packet_id)?;
    validate_clean_string(
        "property_vault_id",
        &packet.property_vault_id,
        MAX_VAULT_ID_BYTES,
    )?;
    validate_network(&packet.network)?;
    validate_compressed_pubkey(&packet.owner_pubkey)?;
    validate_compressed_pubkey(&packet.audience_pubkey)?;
    validate_compressed_pubkey(expected_audience_pubkey)?;
    if packet.owner_pubkey == packet.audience_pubkey {
        return Err("audience_pubkey must differ from owner_pubkey".to_string());
    }
    if packet.audience_pubkey != *expected_audience_pubkey {
        return Err("underwriting packet audience_pubkey mismatch".to_string());
    }
    validate_clock_skew(packet.issued_at_unix, now_unix, "issued_at_unix")?;
    if packet.expires_at_unix <= packet.issued_at_unix {
        return Err("underwriting packet expires_at_unix must exceed issued_at_unix".to_string());
    }
    if packet.expires_at_unix - packet.issued_at_unix > MAX_UNDERWRITING_PACKET_TTL_SECS {
        return Err("underwriting packet TTL exceeds maximum allowed".to_string());
    }
    if now_unix > packet.expires_at_unix {
        return Err("underwriting packet has expired".to_string());
    }
    if packet.disclosed_events.is_empty()
        || packet.disclosed_events.len() > MAX_DOSSIER_DISCLOSED_EVENTS
    {
        return Err(format!(
            "disclosed_events must contain 1..={MAX_DOSSIER_DISCLOSED_EVENTS} items"
        ));
    }

    let (l1_root, l1_count) = decode_property_dossier_dcan_anchor(expected_dcan_anchor_bytes)?;
    if packet.anchored_merkle_root != l1_root || packet.anchored_event_count != l1_count {
        return Err("underwriting packet anchor does not match Bitcoin L1 DCAN anchor".to_string());
    }

    ensure_actor_not_revoked(wot, &packet.owner_pubkey, "owner")?;
    let digest = packet.signing_digest();
    if !verify_ecdsa_der(&packet.owner_pubkey, &digest, &packet.owner_signature)? {
        return Err("UnderwritingDisclosurePacket owner_signature invalid".to_string());
    }

    let mut trusted_set = BTreeSet::new();
    for vpk in trusted_verifiers {
        validate_compressed_pubkey(vpk)?;
        trusted_set.insert(*vpk);
    }

    let mut seen_indices = BTreeSet::new();
    let mut seen_event_ids = BTreeSet::new();
    for item in &packet.disclosed_events {
        if !seen_indices.insert(item.leaf_index) {
            return Err(format!(
                "duplicate leaf_index {} in UnderwritingDisclosurePacket",
                item.leaf_index
            ));
        }
        if (item.leaf_index as u64) >= l1_count {
            return Err(format!(
                "leaf_index {} out of range for anchored_event_count {l1_count}",
                item.leaf_index
            ));
        }
        if item.event.kind.scope() != DossierRecordScope::PropertyAsset {
            return Err(
                "privacy firewall: PersonalRecord event rejected in UnderwritingDisclosurePacket"
                    .to_string(),
            );
        }
        if item.event.vault_id != packet.property_vault_id
            || item.event.network != packet.network
            || item.event.owner_pubkey != packet.owner_pubkey
        {
            return Err("disclosed event does not match packet vault/network/owner".to_string());
        }
        let expected_seq = (item.leaf_index as u64)
            .checked_add(1)
            .ok_or_else(|| "leaf_index overflow".to_string())?;
        if item.event.seq != expected_seq {
            return Err(format!(
                "disclosed event seq {} does not match leaf_index + 1 ({expected_seq})",
                item.event.seq
            ));
        }
        if (item.event.seq == 1)
            != (item.event.prev_chain_hash == PROPERTY_DOSSIER_GENESIS_CHAIN_HASH)
        {
            return Err(
                "disclosed event prev_chain_hash must equal PROPERTY_DOSSIER_GENESIS_CHAIN_HASH iff seq == 1"
                    .to_string(),
            );
        }
        if !seen_event_ids.insert(item.event.event_id) {
            return Err("duplicate event_id in UnderwritingDisclosurePacket".to_string());
        }

        item.event.verify()?;
        let vpk = item.event.verifier_pubkey.ok_or_else(|| {
            "underwriting disclosure requires trusted verifier countersignature".to_string()
        })?;
        if !trusted_set.contains(&vpk) {
            return Err("disclosed event verifier_pubkey is not in trusted_verifiers".to_string());
        }
        ensure_actor_not_revoked(wot, &vpk, "verifier")?;

        let leaf = leaf_hash_bytes(&item.event.event_chain_hash());
        let computed_root =
            verify_inclusion_path(item.leaf_index, l1_count as usize, leaf, &item.merkle_proof)
                .map_err(|e| format!("RFC 9162 inclusion proof failed: {e}"))?;
        if computed_root != l1_root {
            return Err("disclosed event Merkle proof does not match L1 DCAN root".to_string());
        }
    }

    Ok(())
}

/// Catastrophic-loss recovery manifest binding verified replacement value
/// and authorized `PropertyVault` recovery guardians to the L1 `DCAN` anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisasterRecoveryManifest {
    pub version: u8,
    pub property_vault_id: String,
    pub network: String,
    pub owner_pubkey: [u8; 33],
    pub anchored_merkle_root: [u8; 32],
    pub anchored_event_count: u64,
    pub verified_contents_replacement_value_atomic: u64,
    pub recovery_guardians: Vec<[u8; 33]>,
    pub encrypted_backup_digest: [u8; 32],
    pub created_at_unix: u64,
    pub owner_signature: Vec<u8>,
}

impl DisasterRecoveryManifest {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(PROPERTY_DISASTER_MANIFEST_DOMAIN);
        buf.push(self.version);
        push_lp_str(&mut buf, &self.property_vault_id);
        push_lp_str(&mut buf, &self.network);
        buf.extend_from_slice(&self.owner_pubkey);
        buf.extend_from_slice(&self.anchored_merkle_root);
        buf.extend_from_slice(&self.anchored_event_count.to_be_bytes());
        buf.extend_from_slice(&self.verified_contents_replacement_value_atomic.to_be_bytes());
        buf.extend_from_slice(&(self.recovery_guardians.len() as u32).to_be_bytes());
        for g in &self.recovery_guardians {
            buf.extend_from_slice(g);
        }
        buf.extend_from_slice(&self.encrypted_backup_digest);
        buf.extend_from_slice(&self.created_at_unix.to_be_bytes());
        sha256(&buf)
    }

    /// Creates a signed `DisasterRecoveryManifest` summing ONLY trusted-verified contents events
    /// (`DisasterInventorySnapshot`, `ApplianceAndSystemInstall`, `RenovationAndUpgrade`) and
    /// verifying that every recovery guardian is registered in `property_vault.recovery_recipients`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        dossier: &PropertyDossier,
        property_vault: &PropertyVault,
        owner_sk: &SecretKey,
        recovery_guardians: Vec<[u8; 33]>,
        encrypted_backup_digest: [u8; 32],
        trusted_verifiers: &[[u8; 33]],
        wot: &WotGraph,
        created_at_unix: u64,
    ) -> Result<Self, String> {
        validate_clean_string(
            "property_vault_id",
            &dossier.property_vault_id,
            MAX_VAULT_ID_BYTES,
        )?;
        validate_network(&dossier.network)?;
        if dossier.property_vault_id != property_vault.vault_id {
            return Err("dossier does not match property_vault".to_string());
        }
        if property_vault.current_controller != dossier.owner_pubkey {
            return Err("property_vault controller does not match dossier owner".to_string());
        }
        if owner_sk.compressed_pubkey() != dossier.owner_pubkey {
            return Err("owner_sk does not match dossier owner".to_string());
        }
        if dossier.prior_property_events.len() > MAX_DOSSIER_EVENTS_PER_VAULT {
            return Err(format!(
                "dossier.prior_property_events exceeds MAX_DOSSIER_EVENTS_PER_VAULT ({MAX_DOSSIER_EVENTS_PER_VAULT})"
            ));
        }
        validate_nonzero_32("encrypted_backup_digest", &encrypted_backup_digest)?;
        if created_at_unix == 0 {
            return Err("created_at_unix must be > 0".to_string());
        }
        ensure_actor_not_revoked(wot, &dossier.owner_pubkey, "owner")?;

        validate_recovery_guardians(
            &recovery_guardians,
            &dossier.owner_pubkey,
            property_vault,
            wot,
        )?;

        let mut trusted_set = BTreeSet::new();
        for vpk in trusted_verifiers {
            validate_compressed_pubkey(vpk)?;
            trusted_set.insert(*vpk);
        }

        let root = dossier.merkle_root()?;
        let mut total_value: u64 = 0;
        let mut seen_event_ids = BTreeSet::new();
        for ev in dossier
            .prior_property_events
            .iter()
            .chain(dossier.events.iter())
        {
            if !seen_event_ids.insert(ev.event_id) {
                return Err("duplicate event_id across PropertyDossier history".to_string());
            }
            if ev.vault_id != dossier.property_vault_id {
                return Err("dossier event vault_id mismatch".to_string());
            }
            if ev.network != dossier.network {
                return Err("dossier event network mismatch".to_string());
            }
            if ev.owner_pubkey != property_vault.current_controller
                && !property_vault.prior_controllers.contains(&ev.owner_pubkey)
            {
                return Err(
                    "dossier event owner_pubkey is neither current nor prior property_vault controller"
                        .to_string(),
                );
            }
            ev.verify()?;
            if !matches!(
                ev.kind,
                DossierEventKind::DisasterInventorySnapshot
                    | DossierEventKind::ApplianceAndSystemInstall
                    | DossierEventKind::RenovationAndUpgrade
            ) {
                continue;
            }
            if let Some(vpk) = ev.verifier_pubkey {
                if trusted_set.contains(&vpk) && !is_actor_revoked(wot, &vpk)? {
                    total_value = total_value
                        .checked_add(ev.declared_replacement_value_atomic)
                        .ok_or_else(|| "disaster contents replacement value overflow".to_string())?;
                    if total_value > PROPERTY_MLS_MAX_OMNI_ATOMIC {
                        return Err(
                            "disaster contents replacement value exceeds PROPERTY_MLS_MAX_OMNI_ATOMIC"
                                .to_string(),
                        );
                    }
                }
            }
        }

        let mut manifest = Self {
            version: PROPERTY_DOSSIER_VERSION,
            property_vault_id: dossier.property_vault_id.clone(),
            network: dossier.network.clone(),
            owner_pubkey: dossier.owner_pubkey,
            anchored_merkle_root: root,
            anchored_event_count: dossier.events.len() as u64,
            verified_contents_replacement_value_atomic: total_value,
            recovery_guardians,
            encrypted_backup_digest,
            created_at_unix,
            owner_signature: Vec::new(),
        };
        let digest = manifest.signing_digest();
        manifest.owner_signature = owner_sk.sign_ecdsa_der(&digest);
        Ok(manifest)
    }

    /// Verifies this manifest against `property_vault`, a pinned L1 `DCAN` anchor, and `wot`.
    pub fn verify(
        &self,
        property_vault: &PropertyVault,
        expected_dcan_anchor_bytes: &[u8],
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        if self.version != PROPERTY_DOSSIER_VERSION {
            return Err(format!(
                "unsupported DisasterRecoveryManifest version {}",
                self.version
            ));
        }
        validate_clean_string(
            "property_vault_id",
            &self.property_vault_id,
            MAX_VAULT_ID_BYTES,
        )?;
        validate_network(&self.network)?;
        if self.property_vault_id != property_vault.vault_id {
            return Err("manifest property_vault_id mismatch".to_string());
        }
        validate_compressed_pubkey(&self.owner_pubkey)?;
        if self.owner_pubkey != property_vault.current_controller {
            return Err(
                "manifest owner_pubkey does not match property_vault.current_controller"
                    .to_string(),
            );
        }
        validate_nonzero_32("encrypted_backup_digest", &self.encrypted_backup_digest)?;
        if self.verified_contents_replacement_value_atomic > PROPERTY_MLS_MAX_OMNI_ATOMIC {
            return Err(
                "verified_contents_replacement_value_atomic exceeds PROPERTY_MLS_MAX_OMNI_ATOMIC"
                    .to_string(),
            );
        }
        validate_clock_skew(self.created_at_unix, now_unix, "created_at_unix")?;

        let (l1_root, l1_count) = decode_property_dossier_dcan_anchor(expected_dcan_anchor_bytes)?;
        if self.anchored_merkle_root != l1_root || self.anchored_event_count != l1_count {
            return Err("manifest anchor does not match L1 DCAN anchor".to_string());
        }

        ensure_actor_not_revoked(wot, &self.owner_pubkey, "owner")?;
        validate_recovery_guardians(
            &self.recovery_guardians,
            &self.owner_pubkey,
            property_vault,
            wot,
        )?;

        let digest = self.signing_digest();
        if !verify_ecdsa_der(&self.owner_pubkey, &digest, &self.owner_signature)? {
            return Err("DisasterRecoveryManifest owner_signature invalid".to_string());
        }
        Ok(())
    }
}

fn validate_recovery_guardians(
    guardians: &[[u8; 33]],
    owner_pubkey: &[u8; 33],
    property_vault: &PropertyVault,
    wot: &WotGraph,
) -> Result<(), String> {
    if guardians.is_empty() || guardians.len() > MAX_RECOVERY_RECIPIENTS {
        return Err(format!(
            "recovery_guardians must contain 1..={MAX_RECOVERY_RECIPIENTS} keys"
        ));
    }
    let mut seen = BTreeSet::new();
    for g in guardians {
        validate_compressed_pubkey(g)?;
        if g == owner_pubkey {
            return Err("recovery guardian must differ from owner_pubkey".to_string());
        }
        if !seen.insert(*g) {
            return Err("duplicate recovery guardian pubkey".to_string());
        }
        if !property_vault.recovery_recipients.contains(g) {
            return Err(
                "recovery guardian is not registered in property_vault.recovery_recipients"
                    .to_string(),
            );
        }
        ensure_actor_not_revoked(wot, g, "recovery_guardian")?;
    }
    Ok(())
}

/// Transfers a property dossier to `new_owner_pubkey` after `PropertyVault` sale transfer.
///
/// **HARD PRIVACY FIREWALL:**
/// - Strips 100% of `DossierRecordScope::PersonalRecord` events (birth, medical, education,
///   financial, estate, personal insurance).
/// - Preserves 100% of verifier-countersigned `PropertyAsset` events verbatim in
///   `prior_property_events` so every original owner & verifier signature remains verifiable.
/// - Anchors `lineage_parent_root = Some(seller_dossier.merkle_root()?)` (when seller has events).
pub fn transfer_property_dossier(
    seller_dossier: &PropertyDossier,
    property_vault: &PropertyVault,
    new_owner_pubkey: [u8; 33],
    now_unix: u64,
) -> Result<PropertyDossier, String> {
    if now_unix == 0 {
        return Err("now_unix must be > 0".to_string());
    }
    validate_clean_string(
        "property_vault_id",
        &seller_dossier.property_vault_id,
        MAX_VAULT_ID_BYTES,
    )?;
    validate_network(&seller_dossier.network)?;
    validate_compressed_pubkey(&seller_dossier.owner_pubkey)?;
    validate_compressed_pubkey(&new_owner_pubkey)?;
    if seller_dossier.lineage_parent_root == Some([0u8; 32]) {
        return Err("seller_dossier.lineage_parent_root must not be all-zero".to_string());
    }
    if seller_dossier.prior_property_events.len() > MAX_DOSSIER_EVENTS_PER_VAULT {
        return Err(format!(
            "seller_dossier.prior_property_events exceeds MAX_DOSSIER_EVENTS_PER_VAULT ({MAX_DOSSIER_EVENTS_PER_VAULT})"
        ));
    }
    if seller_dossier.events.len() > MAX_DOSSIER_EVENTS_PER_VAULT {
        return Err(format!(
            "seller_dossier.events exceeds MAX_DOSSIER_EVENTS_PER_VAULT ({MAX_DOSSIER_EVENTS_PER_VAULT})"
        ));
    }
    if new_owner_pubkey == seller_dossier.owner_pubkey {
        return Err("new_owner_pubkey must differ from seller_dossier.owner_pubkey".to_string());
    }
    if property_vault.vault_id != seller_dossier.property_vault_id {
        return Err("property_vault.vault_id does not match seller_dossier".to_string());
    }
    if property_vault.status != VaultStatus::Active {
        return Err(format!(
            "property_vault must be Active for property dossier transfer, got {:?}",
            property_vault.status
        ));
    }
    if !property_vault.legal_holds().is_empty() {
        return Err("property_vault has active legal holds blocking dossier transfer".to_string());
    }
    if property_vault.current_controller != new_owner_pubkey {
        return Err(
            "property_vault.current_controller must already be transferred to new_owner_pubkey"
                .to_string(),
        );
    }
    if !property_vault
        .prior_controllers
        .contains(&seller_dossier.owner_pubkey)
    {
        return Err(
            "property_vault.prior_controllers must include seller_dossier.owner_pubkey".to_string(),
        );
    }

    let lineage_parent_root = if seller_dossier.events.is_empty() {
        seller_dossier.lineage_parent_root
    } else {
        Some(seller_dossier.merkle_root()?)
    };

    let mut transferred_property_events = Vec::new();
    let mut seen_event_ids = BTreeSet::new();
    for (is_prior, ev) in seller_dossier
        .prior_property_events
        .iter()
        .map(|e| (true, e))
        .chain(seller_dossier.events.iter().map(|e| (false, e)))
    {
        if !seen_event_ids.insert(ev.event_id) {
            return Err("duplicate event_id across seller_dossier history".to_string());
        }
        if ev.vault_id != seller_dossier.property_vault_id {
            return Err("seller_dossier event vault_id mismatch".to_string());
        }
        if ev.network != seller_dossier.network {
            return Err("seller_dossier event network mismatch".to_string());
        }
        if is_prior {
            if !property_vault.prior_controllers.contains(&ev.owner_pubkey) {
                return Err(
                    "prior_property_events owner_pubkey is not a prior_controller of property_vault"
                        .to_string(),
                );
            }
        } else if ev.owner_pubkey != seller_dossier.owner_pubkey
            && !property_vault.prior_controllers.contains(&ev.owner_pubkey)
        {
            return Err(
                "seller_dossier event owner_pubkey is not authorized for property_vault"
                    .to_string(),
            );
        }
        ev.verify()?;
        if ev.kind.scope() != DossierRecordScope::PropertyAsset {
            // HARD PRIVACY FIREWALL: drop 100% of PersonalRecord events.
            continue;
        }
        if ev.verifier_pubkey.is_none() {
            // Only transfer verifier-countersigned PropertyAsset records.
            continue;
        }
        if transferred_property_events.len() >= MAX_DOSSIER_EVENTS_PER_VAULT {
            return Err(format!(
                "transferred property history exceeds MAX_DOSSIER_EVENTS_PER_VAULT ({MAX_DOSSIER_EVENTS_PER_VAULT})"
            ));
        }
        transferred_property_events.push(ev.clone());
    }

    Ok(PropertyDossier {
        property_vault_id: seller_dossier.property_vault_id.clone(),
        network: seller_dossier.network.clone(),
        owner_pubkey: new_owner_pubkey,
        lineage_parent_root,
        prior_property_events: transferred_property_events,
        events: Vec::new(),
    })
}

// ============================================================================
// Pillar 3 — Decentralized Open MLS
// ============================================================================

/// Lifecycle status of an Open MLS property listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum MlsListingStatus {
    ComingSoon = 1,
    Active = 2,
    PendingUnderContract = 3,
    Closed = 4,
    Withdrawn = 5,
    Expired = 6,
}

impl MlsListingStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Closed | Self::Withdrawn | Self::Expired)
    }
}

/// Seller-signed Open MLS property listing bound to `PropertyVault` and dossier L1 `DCAN` root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedMlsListing {
    pub version: u8,
    pub listing_id: [u8; 32],
    pub property_vault_id: String,
    pub network: String,
    pub seller_pubkey: [u8; 33],
    pub dossier_dcan_root: [u8; 32],
    pub property_health_score_bps: u16,
    pub parcel_id: String,
    pub geohash: String,
    pub living_area_sqft: u32,
    pub bedrooms: u8,
    pub bathrooms_tenths: u16,
    pub asking_price_atomic: u64,
    pub offered_buyer_broker_bps: u16,
    pub listing_broker_pubkey: Option<[u8; 33]>,
    pub listing_broker_bps: u16,
    pub seller_disclosures_digest: [u8; 32],
    pub status: MlsListingStatus,
    pub revision: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub seller_signature: Vec<u8>,
}

impl SignedMlsListing {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(MLS_LISTING_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.listing_id);
        push_lp_str(&mut buf, &self.property_vault_id);
        push_lp_str(&mut buf, &self.network);
        buf.extend_from_slice(&self.seller_pubkey);
        buf.extend_from_slice(&self.dossier_dcan_root);
        buf.extend_from_slice(&self.property_health_score_bps.to_be_bytes());
        push_lp_str(&mut buf, &self.parcel_id);
        push_lp_str(&mut buf, &self.geohash);
        buf.extend_from_slice(&self.living_area_sqft.to_be_bytes());
        buf.push(self.bedrooms);
        buf.extend_from_slice(&self.bathrooms_tenths.to_be_bytes());
        buf.extend_from_slice(&self.asking_price_atomic.to_be_bytes());
        buf.extend_from_slice(&self.offered_buyer_broker_bps.to_be_bytes());
        push_opt_pubkey(&mut buf, &self.listing_broker_pubkey);
        buf.extend_from_slice(&self.listing_broker_bps.to_be_bytes());
        buf.extend_from_slice(&self.seller_disclosures_digest);
        buf.push(self.status as u8);
        buf.extend_from_slice(&self.revision.to_be_bytes());
        buf.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        sha256(&buf)
    }

    /// Signs a newly populated `SignedMlsListing` with `seller_sk` and self-verifies.
    pub fn sign(mut self, seller_sk: &SecretKey) -> Result<Self, String> {
        self.version = PROPERTY_DOSSIER_VERSION;
        self.seller_pubkey = seller_sk.compressed_pubkey();
        self.validate_fields()?;
        let digest = self.signing_digest();
        self.seller_signature = seller_sk.sign_ecdsa_der(&digest);
        self.verify()?;
        Ok(self)
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.version != PROPERTY_DOSSIER_VERSION {
            return Err(format!("unsupported MlsListing version {}", self.version));
        }
        validate_nonzero_32("listing_id", &self.listing_id)?;
        validate_clean_string(
            "property_vault_id",
            &self.property_vault_id,
            MAX_VAULT_ID_BYTES,
        )?;
        validate_network(&self.network)?;
        validate_compressed_pubkey(&self.seller_pubkey)?;
        validate_nonzero_32("dossier_dcan_root", &self.dossier_dcan_root)?;
        if self.property_health_score_bps > 10_000 {
            return Err("property_health_score_bps must be <= 10000".to_string());
        }
        validate_clean_string("parcel_id", &self.parcel_id, MAX_PARCEL_ID_BYTES)?;
        validate_geohash(&self.geohash)?;
        if self.living_area_sqft == 0 {
            return Err("living_area_sqft must be > 0".to_string());
        }
        if self.bathrooms_tenths == 0 {
            return Err("bathrooms_tenths must be > 0".to_string());
        }
        if self.asking_price_atomic == 0 || self.asking_price_atomic > PROPERTY_MLS_MAX_OMNI_ATOMIC
        {
            return Err(
                "asking_price_atomic must be in 1..=PROPERTY_MLS_MAX_OMNI_ATOMIC".to_string(),
            );
        }
        if self.offered_buyer_broker_bps > MAX_BROKER_FEE_BPS {
            return Err(format!(
                "offered_buyer_broker_bps exceeds MAX_BROKER_FEE_BPS ({MAX_BROKER_FEE_BPS})"
            ));
        }
        if self.listing_broker_bps > MAX_BROKER_FEE_BPS {
            return Err(format!(
                "listing_broker_bps exceeds MAX_BROKER_FEE_BPS ({MAX_BROKER_FEE_BPS})"
            ));
        }
        match self.listing_broker_pubkey {
            None => {
                if self.listing_broker_bps != 0 {
                    return Err(
                        "listing_broker_bps must be 0 when listing_broker_pubkey is None"
                            .to_string(),
                    );
                }
            }
            Some(bpk) => {
                validate_compressed_pubkey(&bpk)?;
                if bpk == self.seller_pubkey {
                    return Err("listing_broker_pubkey must differ from seller_pubkey".to_string());
                }
            }
        }
        validate_nonzero_32("seller_disclosures_digest", &self.seller_disclosures_digest)?;
        if self.revision == 0 {
            return Err("listing revision must be >= 1".to_string());
        }
        if self.issued_at_unix == 0 || self.expires_at_unix <= self.issued_at_unix {
            return Err("invalid listing validity window".to_string());
        }
        if self.expires_at_unix - self.issued_at_unix > MAX_MLS_LISTING_TTL_SECS {
            return Err(format!(
                "listing TTL exceeds MAX_MLS_LISTING_TTL_SECS ({MAX_MLS_LISTING_TTL_SECS})"
            ));
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<(), String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        if !verify_ecdsa_der(&self.seller_pubkey, &digest, &self.seller_signature)? {
            return Err("SignedMlsListing seller_signature invalid".to_string());
        }
        Ok(())
    }
}

/// Seller-signed monotonic status transition for an existing `SignedMlsListing`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedMlsListingStatusUpdate {
    pub version: u8,
    pub listing_id: [u8; 32],
    pub property_vault_id: String,
    pub network: String,
    pub seller_pubkey: [u8; 33],
    pub new_status: MlsListingStatus,
    pub revision: u64,
    pub updated_at_unix: u64,
    pub seller_signature: Vec<u8>,
}

impl SignedMlsListingStatusUpdate {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(192);
        buf.extend_from_slice(MLS_LISTING_STATUS_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.listing_id);
        push_lp_str(&mut buf, &self.property_vault_id);
        push_lp_str(&mut buf, &self.network);
        buf.extend_from_slice(&self.seller_pubkey);
        buf.push(self.new_status as u8);
        buf.extend_from_slice(&self.revision.to_be_bytes());
        buf.extend_from_slice(&self.updated_at_unix.to_be_bytes());
        sha256(&buf)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        seller_sk: &SecretKey,
        listing_id: [u8; 32],
        property_vault_id: impl Into<String>,
        network: impl Into<String>,
        new_status: MlsListingStatus,
        revision: u64,
        updated_at_unix: u64,
    ) -> Result<Self, String> {
        let mut upd = Self {
            version: PROPERTY_DOSSIER_VERSION,
            listing_id,
            property_vault_id: property_vault_id.into(),
            network: network.into(),
            seller_pubkey: seller_sk.compressed_pubkey(),
            new_status,
            revision,
            updated_at_unix,
            seller_signature: Vec::new(),
        };
        upd.validate_fields()?;
        let digest = upd.signing_digest();
        upd.seller_signature = seller_sk.sign_ecdsa_der(&digest);
        upd.verify()?;
        Ok(upd)
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.version != PROPERTY_DOSSIER_VERSION {
            return Err(format!(
                "unsupported MlsListingStatusUpdate version {}",
                self.version
            ));
        }
        validate_nonzero_32("listing_id", &self.listing_id)?;
        validate_clean_string(
            "property_vault_id",
            &self.property_vault_id,
            MAX_VAULT_ID_BYTES,
        )?;
        validate_network(&self.network)?;
        validate_compressed_pubkey(&self.seller_pubkey)?;
        if self.revision < 2 {
            return Err("status update revision must be >= 2".to_string());
        }
        if self.updated_at_unix == 0 {
            return Err("updated_at_unix must be > 0".to_string());
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<(), String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        if !verify_ecdsa_der(&self.seller_pubkey, &digest, &self.seller_signature)? {
            return Err("SignedMlsListingStatusUpdate seller_signature invalid".to_string());
        }
        Ok(())
    }
}

/// Dual-signed buyer-broker representation agreement enforcing a transparent hard commission cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBrokerAgreement {
    pub version: u8,
    pub agreement_id: [u8; 32],
    pub network: String,
    pub buyer_pubkey: [u8; 33],
    pub broker_pubkey: [u8; 33],
    pub max_commission_bps: u16,
    pub valid_from_unix: u64,
    pub expires_at_unix: u64,
    pub buyer_signature: Vec<u8>,
    pub broker_signature: Vec<u8>,
}

impl SignedBrokerAgreement {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(192);
        buf.extend_from_slice(MLS_BROKER_AGREEMENT_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.agreement_id);
        push_lp_str(&mut buf, &self.network);
        buf.extend_from_slice(&self.buyer_pubkey);
        buf.extend_from_slice(&self.broker_pubkey);
        buf.extend_from_slice(&self.max_commission_bps.to_be_bytes());
        buf.extend_from_slice(&self.valid_from_unix.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        sha256(&buf)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_dual_signed(
        buyer_sk: &SecretKey,
        broker_sk: &SecretKey,
        agreement_id: [u8; 32],
        network: impl Into<String>,
        max_commission_bps: u16,
        valid_from_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self, String> {
        let mut agr = Self {
            version: PROPERTY_DOSSIER_VERSION,
            agreement_id,
            network: network.into(),
            buyer_pubkey: buyer_sk.compressed_pubkey(),
            broker_pubkey: broker_sk.compressed_pubkey(),
            max_commission_bps,
            valid_from_unix,
            expires_at_unix,
            buyer_signature: Vec::new(),
            broker_signature: Vec::new(),
        };
        agr.validate_fields()?;
        let digest = agr.signing_digest();
        agr.buyer_signature = buyer_sk.sign_ecdsa_der(&digest);
        agr.broker_signature = broker_sk.sign_ecdsa_der(&digest);
        agr.verify()?;
        Ok(agr)
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.version != PROPERTY_DOSSIER_VERSION {
            return Err(format!(
                "unsupported BrokerAgreement version {}",
                self.version
            ));
        }
        validate_nonzero_32("agreement_id", &self.agreement_id)?;
        validate_network(&self.network)?;
        validate_compressed_pubkey(&self.buyer_pubkey)?;
        validate_compressed_pubkey(&self.broker_pubkey)?;
        if self.buyer_pubkey == self.broker_pubkey {
            return Err("buyer_pubkey and broker_pubkey must be distinct".to_string());
        }
        if self.max_commission_bps > MAX_BROKER_FEE_BPS {
            return Err(format!(
                "max_commission_bps exceeds MAX_BROKER_FEE_BPS ({MAX_BROKER_FEE_BPS})"
            ));
        }
        if self.valid_from_unix == 0 || self.expires_at_unix <= self.valid_from_unix {
            return Err("invalid broker agreement validity window".to_string());
        }
        if self.expires_at_unix - self.valid_from_unix > MAX_MLS_LISTING_TTL_SECS {
            return Err("broker agreement TTL exceeds MAX_MLS_LISTING_TTL_SECS".to_string());
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<(), String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        if !verify_ecdsa_der(&self.buyer_pubkey, &digest, &self.buyer_signature)? {
            return Err("SignedBrokerAgreement buyer_signature invalid".to_string());
        }
        if !verify_ecdsa_der(&self.broker_pubkey, &digest, &self.broker_signature)? {
            return Err("SignedBrokerAgreement broker_signature invalid".to_string());
        }
        Ok(())
    }
}

/// Time-boxed showing pass issued by the seller or listing broker for a non-revoked visitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedShowingPass {
    pub version: u8,
    pub pass_id: [u8; 32],
    pub listing_id: [u8; 32],
    pub property_vault_id: String,
    pub network: String,
    pub issuer_pubkey: [u8; 33],
    pub visitor_pubkey: [u8; 33],
    pub valid_from_unix: u64,
    pub expires_at_unix: u64,
    pub issuer_signature: Vec<u8>,
}

impl SignedShowingPass {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(224);
        buf.extend_from_slice(MLS_SHOWING_PASS_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.pass_id);
        buf.extend_from_slice(&self.listing_id);
        push_lp_str(&mut buf, &self.property_vault_id);
        push_lp_str(&mut buf, &self.network);
        buf.extend_from_slice(&self.issuer_pubkey);
        buf.extend_from_slice(&self.visitor_pubkey);
        buf.extend_from_slice(&self.valid_from_unix.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        sha256(&buf)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        issuer_sk: &SecretKey,
        pass_id: [u8; 32],
        listing_id: [u8; 32],
        property_vault_id: impl Into<String>,
        network: impl Into<String>,
        visitor_pubkey: [u8; 33],
        valid_from_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self, String> {
        let mut pass = Self {
            version: PROPERTY_DOSSIER_VERSION,
            pass_id,
            listing_id,
            property_vault_id: property_vault_id.into(),
            network: network.into(),
            issuer_pubkey: issuer_sk.compressed_pubkey(),
            visitor_pubkey,
            valid_from_unix,
            expires_at_unix,
            issuer_signature: Vec::new(),
        };
        pass.validate_fields()?;
        let digest = pass.signing_digest();
        pass.issuer_signature = issuer_sk.sign_ecdsa_der(&digest);
        pass.verify()?;
        Ok(pass)
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.version != PROPERTY_DOSSIER_VERSION {
            return Err(format!("unsupported ShowingPass version {}", self.version));
        }
        validate_nonzero_32("pass_id", &self.pass_id)?;
        validate_nonzero_32("listing_id", &self.listing_id)?;
        validate_clean_string(
            "property_vault_id",
            &self.property_vault_id,
            MAX_VAULT_ID_BYTES,
        )?;
        validate_network(&self.network)?;
        validate_compressed_pubkey(&self.issuer_pubkey)?;
        validate_compressed_pubkey(&self.visitor_pubkey)?;
        if self.visitor_pubkey == self.issuer_pubkey {
            return Err("visitor_pubkey must differ from issuer_pubkey".to_string());
        }
        if self.valid_from_unix == 0 || self.expires_at_unix <= self.valid_from_unix {
            return Err("invalid showing pass validity window".to_string());
        }
        if self.expires_at_unix - self.valid_from_unix > MAX_SHOWING_PASS_TTL_SECS {
            return Err(format!(
                "showing pass TTL exceeds MAX_SHOWING_PASS_TTL_SECS ({MAX_SHOWING_PASS_TTL_SECS})"
            ));
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<(), String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        if !verify_ecdsa_der(&self.issuer_pubkey, &digest, &self.issuer_signature)? {
            return Err("SignedShowingPass issuer_signature invalid".to_string());
        }
        Ok(())
    }
}

// ============================================================================
// Pillar 4 — Wire-Fraud-Proof Earnest Money & Atomic MLS Closing
// ============================================================================

/// Four mandatory contingencies that must be cleared before atomic MLS closing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ContingencyKind {
    InspectionCleared = 1,
    AppraisalCleared = 2,
    FinancingCleared = 3,
    TitleAndLienCleared = 4,
}

impl ContingencyKind {
    pub const ALL: [ContingencyKind; 4] = [
        Self::InspectionCleared,
        Self::AppraisalCleared,
        Self::FinancingCleared,
        Self::TitleAndLienCleared,
    ];
}

/// Buyer-signed purchase offer locking earnest money, escrow arbiter, fees, and deadlines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedMlsOffer {
    pub version: u8,
    pub offer_id: [u8; 32],
    pub listing_id: [u8; 32],
    pub property_vault_id: String,
    pub network: String,
    pub buyer_pubkey: [u8; 33],
    pub escrow_arbiter_pubkey: [u8; 33],
    pub offer_price_atomic: u64,
    pub earnest_money_atomic: u64,
    pub buyer_broker_agreement_id: Option<[u8; 32]>,
    pub buyer_broker_pubkey: Option<[u8; 33]>,
    pub requested_buyer_broker_bps: u16,
    pub title_fee_bps: u16,
    pub inspection_deadline_unix: u64,
    pub appraisal_deadline_unix: u64,
    pub financing_deadline_unix: u64,
    pub closing_deadline_unix: u64,
    pub offer_expires_unix: u64,
    pub buyer_signature: Vec<u8>,
}

impl SignedMlsOffer {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(320);
        buf.extend_from_slice(MLS_OFFER_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.offer_id);
        buf.extend_from_slice(&self.listing_id);
        push_lp_str(&mut buf, &self.property_vault_id);
        push_lp_str(&mut buf, &self.network);
        buf.extend_from_slice(&self.buyer_pubkey);
        buf.extend_from_slice(&self.escrow_arbiter_pubkey);
        buf.extend_from_slice(&self.offer_price_atomic.to_be_bytes());
        buf.extend_from_slice(&self.earnest_money_atomic.to_be_bytes());
        push_opt_hash32(&mut buf, &self.buyer_broker_agreement_id);
        push_opt_pubkey(&mut buf, &self.buyer_broker_pubkey);
        buf.extend_from_slice(&self.requested_buyer_broker_bps.to_be_bytes());
        buf.extend_from_slice(&self.title_fee_bps.to_be_bytes());
        buf.extend_from_slice(&self.inspection_deadline_unix.to_be_bytes());
        buf.extend_from_slice(&self.appraisal_deadline_unix.to_be_bytes());
        buf.extend_from_slice(&self.financing_deadline_unix.to_be_bytes());
        buf.extend_from_slice(&self.closing_deadline_unix.to_be_bytes());
        buf.extend_from_slice(&self.offer_expires_unix.to_be_bytes());
        sha256(&buf)
    }

    /// Signs a newly populated `SignedMlsOffer` with `buyer_sk` and self-verifies.
    pub fn sign(mut self, buyer_sk: &SecretKey) -> Result<Self, String> {
        self.version = PROPERTY_DOSSIER_VERSION;
        self.buyer_pubkey = buyer_sk.compressed_pubkey();
        self.validate_fields()?;
        let digest = self.signing_digest();
        self.buyer_signature = buyer_sk.sign_ecdsa_der(&digest);
        self.verify()?;
        Ok(self)
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.version != PROPERTY_DOSSIER_VERSION {
            return Err(format!("unsupported MlsOffer version {}", self.version));
        }
        validate_nonzero_32("offer_id", &self.offer_id)?;
        validate_nonzero_32("listing_id", &self.listing_id)?;
        validate_clean_string(
            "property_vault_id",
            &self.property_vault_id,
            MAX_VAULT_ID_BYTES,
        )?;
        validate_network(&self.network)?;
        validate_compressed_pubkey(&self.buyer_pubkey)?;
        validate_compressed_pubkey(&self.escrow_arbiter_pubkey)?;
        if self.escrow_arbiter_pubkey == self.buyer_pubkey {
            return Err("escrow_arbiter_pubkey must differ from buyer_pubkey".to_string());
        }
        if self.offer_price_atomic == 0 || self.offer_price_atomic > PROPERTY_MLS_MAX_OMNI_ATOMIC {
            return Err(
                "offer_price_atomic must be in 1..=PROPERTY_MLS_MAX_OMNI_ATOMIC".to_string(),
            );
        }
        if self.earnest_money_atomic == 0 || self.earnest_money_atomic > self.offer_price_atomic {
            return Err("earnest_money_atomic must be in 1..=offer_price_atomic".to_string());
        }
        if self.requested_buyer_broker_bps > MAX_BROKER_FEE_BPS {
            return Err(format!(
                "requested_buyer_broker_bps exceeds MAX_BROKER_FEE_BPS ({MAX_BROKER_FEE_BPS})"
            ));
        }
        if self.title_fee_bps > MAX_TITLE_FEE_BPS {
            return Err(format!(
                "title_fee_bps exceeds MAX_TITLE_FEE_BPS ({MAX_TITLE_FEE_BPS})"
            ));
        }
        match (&self.buyer_broker_agreement_id, &self.buyer_broker_pubkey) {
            (None, None) => {
                if self.requested_buyer_broker_bps != 0 {
                    return Err(
                        "requested_buyer_broker_bps must be 0 when buyer_broker_pubkey is None"
                            .to_string(),
                    );
                }
            }
            (Some(agr_id), Some(bpk)) => {
                validate_nonzero_32("buyer_broker_agreement_id", agr_id)?;
                validate_compressed_pubkey(bpk)?;
                if *bpk == self.buyer_pubkey || *bpk == self.escrow_arbiter_pubkey {
                    return Err(
                        "buyer_broker_pubkey must differ from buyer and escrow_arbiter".to_string(),
                    );
                }
            }
            _ => {
                return Err(
                    "buyer_broker_agreement_id and buyer_broker_pubkey must be both Some or both None"
                        .to_string(),
                );
            }
        }
        if self.inspection_deadline_unix == 0
            || self.appraisal_deadline_unix == 0
            || self.financing_deadline_unix == 0
            || self.closing_deadline_unix == 0
            || self.offer_expires_unix == 0
        {
            return Err("all offer deadlines must be > 0".to_string());
        }
        if self.closing_deadline_unix < self.inspection_deadline_unix
            || self.closing_deadline_unix < self.appraisal_deadline_unix
            || self.closing_deadline_unix < self.financing_deadline_unix
            || self.closing_deadline_unix < self.offer_expires_unix
        {
            return Err(
                "closing_deadline_unix must be >= all contingency deadlines and offer_expires_unix"
                    .to_string(),
            );
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<(), String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        if !verify_ecdsa_der(&self.buyer_pubkey, &digest, &self.buyer_signature)? {
            return Err("SignedMlsOffer buyer_signature invalid".to_string());
        }
        Ok(())
    }
}

/// Single-use signed contingency clearance artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedContingencySignoff {
    pub version: u8,
    pub signoff_id: [u8; 32],
    pub contract_id: [u8; 32],
    pub listing_id: [u8; 32],
    pub property_vault_id: String,
    pub network: String,
    pub kind: ContingencyKind,
    pub signer_pubkey: [u8; 33],
    pub evidence_digest: [u8; 32],
    pub signed_at_unix: u64,
    pub signature: Vec<u8>,
}

impl SignedContingencySignoff {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(MLS_CONTINGENCY_SIGNOFF_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.signoff_id);
        buf.extend_from_slice(&self.contract_id);
        buf.extend_from_slice(&self.listing_id);
        push_lp_str(&mut buf, &self.property_vault_id);
        push_lp_str(&mut buf, &self.network);
        buf.push(self.kind as u8);
        buf.extend_from_slice(&self.signer_pubkey);
        buf.extend_from_slice(&self.evidence_digest);
        buf.extend_from_slice(&self.signed_at_unix.to_be_bytes());
        sha256(&buf)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        signer_sk: &SecretKey,
        signoff_id: [u8; 32],
        contract_id: [u8; 32],
        listing_id: [u8; 32],
        property_vault_id: impl Into<String>,
        network: impl Into<String>,
        kind: ContingencyKind,
        evidence_digest: [u8; 32],
        signed_at_unix: u64,
    ) -> Result<Self, String> {
        let mut s = Self {
            version: PROPERTY_DOSSIER_VERSION,
            signoff_id,
            contract_id,
            listing_id,
            property_vault_id: property_vault_id.into(),
            network: network.into(),
            kind,
            signer_pubkey: signer_sk.compressed_pubkey(),
            evidence_digest,
            signed_at_unix,
            signature: Vec::new(),
        };
        s.validate_fields()?;
        let digest = s.signing_digest();
        s.signature = signer_sk.sign_ecdsa_der(&digest);
        s.verify()?;
        Ok(s)
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.version != PROPERTY_DOSSIER_VERSION {
            return Err(format!(
                "unsupported ContingencySignoff version {}",
                self.version
            ));
        }
        validate_nonzero_32("signoff_id", &self.signoff_id)?;
        validate_nonzero_32("contract_id", &self.contract_id)?;
        validate_nonzero_32("listing_id", &self.listing_id)?;
        validate_clean_string(
            "property_vault_id",
            &self.property_vault_id,
            MAX_VAULT_ID_BYTES,
        )?;
        validate_network(&self.network)?;
        validate_compressed_pubkey(&self.signer_pubkey)?;
        validate_nonzero_32("evidence_digest", &self.evidence_digest)?;
        if self.signed_at_unix == 0 {
            return Err("signed_at_unix must be > 0".to_string());
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<(), String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        if !verify_ecdsa_der(&self.signer_pubkey, &digest, &self.signature)? {
            return Err("SignedContingencySignoff signature invalid".to_string());
        }
        Ok(())
    }
}

/// Lifecycle status of a wire-fraud-proof MLS escrow contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum MlsContractStatus {
    UnderContract = 1,
    Closed = 2,
    Cancelled = 3,
}

/// Locked escrow contract pinning every closing destination pubkey and fee split at acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsEscrowContract {
    pub contract_id: [u8; 32],
    pub listing_id: [u8; 32],
    pub offer_id: [u8; 32],
    pub property_vault_id: String,
    pub network: String,
    pub seller_pubkey: [u8; 33],
    pub buyer_pubkey: [u8; 33],
    pub escrow_arbiter_pubkey: [u8; 33],
    pub listing_broker_pubkey: Option<[u8; 33]>,
    pub listing_broker_bps: u16,
    pub buyer_broker_pubkey: Option<[u8; 33]>,
    pub buyer_broker_bps: u16,
    pub title_fee_bps: u16,
    pub offer_price_atomic: u64,
    pub earnest_money_atomic: u64,
    pub inspection_deadline_unix: u64,
    pub appraisal_deadline_unix: u64,
    pub financing_deadline_unix: u64,
    pub closing_deadline_unix: u64,
    pub accepted_at_unix: u64,
    pub status: MlsContractStatus,
    pub cleared_contingencies: BTreeMap<ContingencyKind, SignedContingencySignoff>,
}

/// Exact closing payout breakdown verified by `MlsClosingEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlsClosingPayouts {
    pub offer_price_atomic: u64,
    pub earnest_money_applied_atomic: u64,
    pub remaining_cash_to_close_atomic: u64,
    pub seller_net_payout_atomic: u64,
    pub listing_broker_payout_atomic: u64,
    pub buyer_broker_payout_atomic: u64,
    pub title_escrow_fee_atomic: u64,
    pub mls_platform_cut_atomic: u64,
}

/// Atomic closing receipt returned by `OpenMlsRegistry::finalize_mls_closing`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsClosingSettlement {
    pub contract_id: [u8; 32],
    pub listing_id: [u8; 32],
    pub property_vault_id: String,
    pub offer_price_atomic: u64,
    pub earnest_money_applied_atomic: u64,
    pub remaining_cash_to_close_atomic: u64,
    pub seller_net_payout_atomic: u64,
    pub listing_broker_payout_atomic: u64,
    pub buyer_broker_payout_atomic: u64,
    pub title_escrow_fee_atomic: u64,
    pub mls_platform_cut_atomic: u64,
    pub closing_digest: [u8; 32],
    pub transferred_buyer_dossier: PropertyDossier,
}

/// Pure closing arithmetic & contingency verification engine (zero floating-point math,
/// exact `u128`/`u64` split conservation, `0` MLS platform cut).
#[derive(Debug, Default, Clone, Copy)]
pub struct MlsClosingEngine;

impl MlsClosingEngine {
    /// Computes exact closing payouts using checked `u128`/`u64` arithmetic and verifies
    /// strict conservation: `seller_net + listing_broker + buyer_broker + title_fee == offer_price`.
    pub fn compute_payouts(contract: &MlsEscrowContract) -> Result<MlsClosingPayouts, String> {
        if contract.offer_price_atomic == 0
            || contract.offer_price_atomic > PROPERTY_MLS_MAX_OMNI_ATOMIC
        {
            return Err("invalid contract offer_price_atomic".to_string());
        }
        if contract.earnest_money_atomic == 0
            || contract.earnest_money_atomic > contract.offer_price_atomic
        {
            return Err("invalid contract earnest_money_atomic".to_string());
        }
        if contract.listing_broker_bps > MAX_BROKER_FEE_BPS
            || contract.buyer_broker_bps > MAX_BROKER_FEE_BPS
            || contract.title_fee_bps > MAX_TITLE_FEE_BPS
        {
            return Err("closing fee basis points exceed protocol caps".to_string());
        }

        let price = contract.offer_price_atomic as u128;
        let listing_broker_payout = if contract.listing_broker_pubkey.is_some() {
            let num = price
                .checked_mul(contract.listing_broker_bps as u128)
                .ok_or_else(|| "listing broker fee overflow".to_string())?;
            u64::try_from(num / 10_000).map_err(|_| "listing broker fee u64 overflow".to_string())?
        } else {
            if contract.listing_broker_bps != 0 {
                return Err("listing_broker_bps non-zero without listing_broker_pubkey".to_string());
            }
            0u64
        };

        let buyer_broker_payout = if contract.buyer_broker_pubkey.is_some() {
            let num = price
                .checked_mul(contract.buyer_broker_bps as u128)
                .ok_or_else(|| "buyer broker fee overflow".to_string())?;
            u64::try_from(num / 10_000).map_err(|_| "buyer broker fee u64 overflow".to_string())?
        } else {
            if contract.buyer_broker_bps != 0 {
                return Err("buyer_broker_bps non-zero without buyer_broker_pubkey".to_string());
            }
            0u64
        };

        let title_num = price
            .checked_mul(contract.title_fee_bps as u128)
            .ok_or_else(|| "title fee overflow".to_string())?;
        let title_escrow_fee =
            u64::try_from(title_num / 10_000).map_err(|_| "title fee u64 overflow".to_string())?;

        let total_fees = listing_broker_payout
            .checked_add(buyer_broker_payout)
            .and_then(|s| s.checked_add(title_escrow_fee))
            .ok_or_else(|| "total fees overflow".to_string())?;
        if total_fees >= contract.offer_price_atomic {
            return Err(
                "total closing fees must be strictly less than offer_price_atomic".to_string(),
            );
        }

        let seller_net_payout = contract
            .offer_price_atomic
            .checked_sub(total_fees)
            .ok_or_else(|| "seller net underflow".to_string())?;
        let remaining_cash_to_close = contract
            .offer_price_atomic
            .checked_sub(contract.earnest_money_atomic)
            .ok_or_else(|| "remaining cash underflow".to_string())?;

        let conserved = seller_net_payout
            .checked_add(listing_broker_payout)
            .and_then(|s| s.checked_add(buyer_broker_payout))
            .and_then(|s| s.checked_add(title_escrow_fee))
            .ok_or_else(|| "conservation sum overflow".to_string())?;
        if conserved != contract.offer_price_atomic {
            return Err("closing payout conservation invariant failed".to_string());
        }

        Ok(MlsClosingPayouts {
            offer_price_atomic: contract.offer_price_atomic,
            earnest_money_applied_atomic: contract.earnest_money_atomic,
            remaining_cash_to_close_atomic: remaining_cash_to_close,
            seller_net_payout_atomic: seller_net_payout,
            listing_broker_payout_atomic: listing_broker_payout,
            buyer_broker_payout_atomic: buyer_broker_payout,
            title_escrow_fee_atomic: title_escrow_fee,
            mls_platform_cut_atomic: 0,
        })
    }

    /// Verifies that all 4 mandatory contingencies are cleared with valid authorized signatures.
    pub fn verify_all_contingencies(contract: &MlsEscrowContract) -> Result<(), String> {
        let mut seen_signoff_ids = BTreeSet::new();
        for kind in ContingencyKind::ALL {
            let signoff = contract.cleared_contingencies.get(&kind).ok_or_else(|| {
                format!("cannot close: missing required contingency clearance {kind:?}")
            })?;
            if signoff.kind != kind {
                return Err(format!(
                    "contingency signoff kind mismatch: expected {kind:?}, got {:?}",
                    signoff.kind
                ));
            }
            if !seen_signoff_ids.insert(signoff.signoff_id) {
                return Err(format!(
                    "duplicate contingency signoff_id detected on {kind:?}"
                ));
            }
            let (expected_signer, deadline) = match kind {
                ContingencyKind::InspectionCleared => {
                    (contract.buyer_pubkey, contract.inspection_deadline_unix)
                }
                ContingencyKind::AppraisalCleared => {
                    (contract.buyer_pubkey, contract.appraisal_deadline_unix)
                }
                ContingencyKind::FinancingCleared => {
                    (contract.buyer_pubkey, contract.financing_deadline_unix)
                }
                ContingencyKind::TitleAndLienCleared => {
                    (contract.escrow_arbiter_pubkey, contract.closing_deadline_unix)
                }
            };
            if signoff.signer_pubkey != expected_signer {
                return Err(format!(
                    "contingency {kind:?} signed by unauthorized signer"
                ));
            }
            if signoff.signed_at_unix < contract.accepted_at_unix {
                return Err(format!(
                    "contingency {kind:?} signed before contract accepted_at_unix"
                ));
            }
            if signoff.signed_at_unix > deadline {
                return Err(format!("contingency {kind:?} signed after deadline"));
            }
            if signoff.contract_id != contract.contract_id
                || signoff.listing_id != contract.listing_id
                || signoff.property_vault_id != contract.property_vault_id
                || signoff.network != contract.network
            {
                return Err(format!("contingency {kind:?} binding mismatch"));
            }
            signoff.verify()?;
        }
        Ok(())
    }

    /// Computes the injective closing settlement digest binding sale deed transfer, payouts, and lineage.
    pub fn compute_closing_digest(
        contract: &MlsEscrowContract,
        payouts: &MlsClosingPayouts,
        sale_transfer_digest: &[u8; 32],
        lineage_parent_root: &Option<[u8; 32]>,
        closed_at_unix: u64,
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(320);
        buf.extend_from_slice(MLS_CLOSING_DIGEST_DOMAIN);
        buf.push(PROPERTY_DOSSIER_VERSION);
        buf.extend_from_slice(&contract.contract_id);
        buf.extend_from_slice(&contract.listing_id);
        push_lp_str(&mut buf, &contract.property_vault_id);
        push_lp_str(&mut buf, &contract.network);
        buf.extend_from_slice(&contract.seller_pubkey);
        buf.extend_from_slice(&contract.buyer_pubkey);
        buf.extend_from_slice(&contract.escrow_arbiter_pubkey);
        push_opt_pubkey(&mut buf, &contract.listing_broker_pubkey);
        push_opt_pubkey(&mut buf, &contract.buyer_broker_pubkey);
        buf.extend_from_slice(&payouts.offer_price_atomic.to_be_bytes());
        buf.extend_from_slice(&payouts.earnest_money_applied_atomic.to_be_bytes());
        buf.extend_from_slice(&payouts.remaining_cash_to_close_atomic.to_be_bytes());
        buf.extend_from_slice(&payouts.seller_net_payout_atomic.to_be_bytes());
        buf.extend_from_slice(&payouts.listing_broker_payout_atomic.to_be_bytes());
        buf.extend_from_slice(&payouts.buyer_broker_payout_atomic.to_be_bytes());
        buf.extend_from_slice(&payouts.title_escrow_fee_atomic.to_be_bytes());
        buf.extend_from_slice(&payouts.mls_platform_cut_atomic.to_be_bytes());
        buf.extend_from_slice(sale_transfer_digest);
        push_opt_hash32(&mut buf, lineage_parent_root);
        buf.extend_from_slice(&closed_at_unix.to_be_bytes());
        sha256(&buf)
    }
}

/// Registry state wrapper keeping the seller's original `SignedMlsListing` immutable
/// (so `signed_listing.verify()` ALWAYS succeeds) while tracking monotonic lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsListingRecord {
    pub signed_listing: SignedMlsListing,
    pub current_status: MlsListingStatus,
    pub current_revision: u64,
}

impl MlsListingRecord {
    /// Canonical domain-separated commitment over `(listing_id, signed_listing.signing_digest(),
    /// current_status, current_revision)` anchored into `OpenMlsRegistry::seal_mls_l1_dcan_anchor`.
    pub fn state_commitment(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(MLS_REGISTRY_LEAF_DOMAIN.len() + 32 + 32 + 1 + 8);
        buf.extend_from_slice(MLS_REGISTRY_LEAF_DOMAIN);
        buf.extend_from_slice(&self.signed_listing.listing_id);
        buf.extend_from_slice(&self.signed_listing.signing_digest());
        buf.push(self.current_status as u8);
        buf.extend_from_slice(&self.current_revision.to_be_bytes());
        sha256(&buf)
    }
}

/// Sovereign Decentralized Open MLS Registry coordinating listings, dual-signed broker agreements,
/// WoT-gated showing passes, wire-fraud-proof escrow acceptance, contingency signoffs, and
/// atomic two-phase real estate closings.
#[derive(Debug, Default, Clone)]
pub struct OpenMlsRegistry {
    listings: BTreeMap<[u8; 32], MlsListingRecord>,
    broker_agreements: BTreeMap<[u8; 32], SignedBrokerAgreement>,
    showing_passes: BTreeMap<[u8; 32], SignedShowingPass>,
    offers_by_listing: BTreeMap<[u8; 32], BTreeMap<[u8; 32], SignedMlsOffer>>,
    consumed_offer_ids: BTreeSet<[u8; 32]>,
    contracts: BTreeMap<[u8; 32], MlsEscrowContract>,
    used_signoff_ids: BTreeSet<[u8; 32]>,
}

impl OpenMlsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the immutable original seller-signed listing (its signature always verifies).
    pub fn listing(&self, listing_id: &[u8; 32]) -> Option<&SignedMlsListing> {
        self.listings.get(listing_id).map(|r| &r.signed_listing)
    }

    /// Returns the full listing record (immutable signed listing + current status & revision).
    pub fn listing_record(&self, listing_id: &[u8; 32]) -> Option<&MlsListingRecord> {
        self.listings.get(listing_id)
    }

    /// Returns the current lifecycle status of a registered listing.
    pub fn listing_status(&self, listing_id: &[u8; 32]) -> Option<MlsListingStatus> {
        self.listings.get(listing_id).map(|r| r.current_status)
    }

    /// Returns the current monotonic revision number of a registered listing.
    pub fn listing_revision(&self, listing_id: &[u8; 32]) -> Option<u64> {
        self.listings.get(listing_id).map(|r| r.current_revision)
    }

    pub fn broker_agreement(&self, agreement_id: &[u8; 32]) -> Option<&SignedBrokerAgreement> {
        self.broker_agreements.get(agreement_id)
    }

    pub fn showing_pass(&self, pass_id: &[u8; 32]) -> Option<&SignedShowingPass> {
        self.showing_passes.get(pass_id)
    }

    pub fn contract(&self, contract_id: &[u8; 32]) -> Option<&MlsEscrowContract> {
        self.contracts.get(contract_id)
    }

    pub fn listing_count(&self) -> usize {
        self.listings.len()
    }

    /// Registers a seller-signed MLS listing verified against `PropertyVault` and Bitcoin L1 `DCAN` anchor.
    pub fn register_listing(
        &mut self,
        listing: SignedMlsListing,
        property_vault: &PropertyVault,
        dossier_dcan_anchor_bytes: &[u8],
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        if self.listings.len() >= MAX_MLS_LISTINGS {
            return Err(format!("MLS listing cap ({MAX_MLS_LISTINGS}) reached"));
        }
        if self.listings.contains_key(&listing.listing_id) {
            return Err("duplicate listing_id".to_string());
        }
        listing.verify()?;
        if listing.revision != 1 {
            return Err(format!(
                "initial MLS listing revision must be 1, got {}",
                listing.revision
            ));
        }
        if !matches!(
            listing.status,
            MlsListingStatus::ComingSoon | MlsListingStatus::Active
        ) {
            return Err("initial MLS listing status must be ComingSoon or Active".to_string());
        }
        validate_clock_skew(listing.issued_at_unix, now_unix, "issued_at_unix")?;
        if now_unix > listing.expires_at_unix {
            return Err("listing is already expired".to_string());
        }

        if property_vault.vault_id != listing.property_vault_id {
            return Err("property_vault.vault_id does not match listing".to_string());
        }
        if property_vault.status != VaultStatus::Active {
            return Err(format!(
                "cannot list property in status {:?}",
                property_vault.status
            ));
        }
        if !property_vault.legal_holds().is_empty() {
            return Err("cannot list property with active legal holds".to_string());
        }
        if property_vault.current_controller != listing.seller_pubkey {
            return Err(
                "listing seller_pubkey does not match property_vault controller".to_string(),
            );
        }

        if self.listings.values().any(|existing| {
            existing.signed_listing.property_vault_id == listing.property_vault_id
                && !existing.current_status.is_terminal()
        }) {
            return Err(
                "an active or under-contract MLS listing already exists for this property_vault_id"
                    .to_string(),
            );
        }

        let (l1_root, _) = decode_property_dossier_dcan_anchor(dossier_dcan_anchor_bytes)?;
        if listing.dossier_dcan_root != l1_root {
            return Err("listing dossier_dcan_root does not match L1 DCAN anchor".to_string());
        }

        ensure_actor_not_revoked(wot, &listing.seller_pubkey, "seller")?;
        if let Some(ref bpk) = listing.listing_broker_pubkey {
            ensure_actor_not_revoked(wot, bpk, "listing_broker")?;
        }

        let initial_status = listing.status;
        let initial_revision = listing.revision;
        self.listings.insert(
            listing.listing_id,
            MlsListingRecord {
                signed_listing: listing,
                current_status: initial_status,
                current_revision: initial_revision,
            },
        );
        Ok(())
    }

    /// Applies a monotonic seller-signed listing status update; rejects resurrection from terminal states.
    pub fn apply_status_update(
        &mut self,
        update: SignedMlsListingStatusUpdate,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        update.verify()?;
        validate_clock_skew(update.updated_at_unix, now_unix, "updated_at_unix")?;

        let record = self
            .listings
            .get(&update.listing_id)
            .ok_or_else(|| "listing not found".to_string())?;
        let listing = &record.signed_listing;
        if listing.property_vault_id != update.property_vault_id
            || listing.network != update.network
        {
            return Err("status update property_vault_id/network mismatch".to_string());
        }
        if listing.seller_pubkey != update.seller_pubkey {
            return Err("status update must be signed by listing seller_pubkey".to_string());
        }
        if record.current_status.is_terminal() {
            return Err(format!(
                "cannot resurrect listing from terminal status {:?}",
                record.current_status
            ));
        }
        if record.current_status == MlsListingStatus::PendingUnderContract {
            return Err(
                "cannot mutate listing status manually while PendingUnderContract".to_string(),
            );
        }
        if matches!(
            update.new_status,
            MlsListingStatus::PendingUnderContract | MlsListingStatus::Closed
        ) {
            return Err(
                "PendingUnderContract and Closed transitions require escrow workflow".to_string(),
            );
        }
        if update.revision <= record.current_revision {
            return Err(format!(
                "non-monotonic listing revision: current {}, got {}",
                record.current_revision, update.revision
            ));
        }
        ensure_actor_not_revoked(wot, &update.seller_pubkey, "seller")?;

        let entry = self
            .listings
            .get_mut(&update.listing_id)
            .ok_or_else(|| "listing disappeared".to_string())?;
        entry.current_status = update.new_status;
        entry.current_revision = update.revision;
        Ok(())
    }

    /// Registers a dual-signed buyer-broker representation agreement.
    pub fn register_broker_agreement(
        &mut self,
        agreement: SignedBrokerAgreement,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        if self.broker_agreements.len() >= MAX_MLS_BROKER_AGREEMENTS {
            return Err(format!(
                "broker agreement cap ({MAX_MLS_BROKER_AGREEMENTS}) reached"
            ));
        }
        if self.broker_agreements.contains_key(&agreement.agreement_id) {
            return Err("duplicate broker agreement_id".to_string());
        }
        agreement.verify()?;
        if now_unix == 0 || now_unix > agreement.expires_at_unix {
            return Err("broker agreement is already expired".to_string());
        }
        ensure_actor_not_revoked(wot, &agreement.buyer_pubkey, "buyer")?;
        ensure_actor_not_revoked(wot, &agreement.broker_pubkey, "broker")?;

        self.broker_agreements
            .insert(agreement.agreement_id, agreement);
        Ok(())
    }

    /// Issues and records a time-boxed showing pass verified against listing issuer & WoT.
    pub fn issue_showing_pass(
        &mut self,
        pass: SignedShowingPass,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        if self.showing_passes.len() >= MAX_MLS_SHOWING_PASSES {
            return Err(format!(
                "showing pass cap ({MAX_MLS_SHOWING_PASSES}) reached"
            ));
        }
        if self.showing_passes.contains_key(&pass.pass_id) {
            return Err("duplicate showing pass_id".to_string());
        }
        pass.verify()?;
        if now_unix == 0 || now_unix > pass.expires_at_unix {
            return Err("showing pass is already expired".to_string());
        }

        let record = self
            .listings
            .get(&pass.listing_id)
            .ok_or_else(|| "listing not found for showing pass".to_string())?;
        let listing = &record.signed_listing;
        if listing.property_vault_id != pass.property_vault_id || listing.network != pass.network {
            return Err("showing pass property_vault_id/network mismatch".to_string());
        }
        if record.current_status.is_terminal() || now_unix > listing.expires_at_unix {
            return Err("cannot issue showing pass for terminal or expired listing".to_string());
        }
        if pass.expires_at_unix > listing.expires_at_unix {
            return Err(
                "showing pass expires_at_unix cannot exceed listing expires_at_unix".to_string(),
            );
        }

        let authorized_issuer = pass.issuer_pubkey == listing.seller_pubkey
            || listing.listing_broker_pubkey == Some(pass.issuer_pubkey);
        if !authorized_issuer {
            return Err(
                "showing pass must be signed by listing seller or listing broker".to_string(),
            );
        }
        if pass.visitor_pubkey == listing.seller_pubkey {
            return Err("visitor_pubkey must differ from listing seller".to_string());
        }
        ensure_actor_not_revoked(wot, &pass.issuer_pubkey, "showing_pass_issuer")?;
        ensure_actor_not_revoked(wot, &pass.visitor_pubkey, "showing_pass_visitor")?;

        self.showing_passes.insert(pass.pass_id, pass);
        Ok(())
    }

    /// Validates and records a buyer-signed MLS offer, enforcing broker commission caps and vault health.
    pub fn submit_offer(
        &mut self,
        offer: SignedMlsOffer,
        property_vault: &PropertyVault,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        offer.verify()?;
        if self.consumed_offer_ids.contains(&offer.offer_id) {
            return Err("offer_id has already been consumed".to_string());
        }
        if now_unix == 0 || now_unix > offer.offer_expires_unix {
            return Err("offer has expired".to_string());
        }
        if offer.offer_expires_unix - now_unix > MAX_MLS_LISTING_TTL_SECS {
            return Err(format!(
                "offer_expires_unix exceeds MAX_MLS_LISTING_TTL_SECS ({MAX_MLS_LISTING_TTL_SECS})"
            ));
        }
        if now_unix > offer.closing_deadline_unix {
            return Err("offer closing_deadline_unix already passed".to_string());
        }
        if offer.closing_deadline_unix - now_unix > MAX_MLS_LISTING_TTL_SECS {
            return Err(format!(
                "offer closing_deadline_unix exceeds MAX_MLS_LISTING_TTL_SECS ({MAX_MLS_LISTING_TTL_SECS})"
            ));
        }
        if offer.inspection_deadline_unix < now_unix
            || offer.appraisal_deadline_unix < now_unix
            || offer.financing_deadline_unix < now_unix
        {
            return Err("offer contingency deadline(s) already passed".to_string());
        }

        let record = self
            .listings
            .get(&offer.listing_id)
            .ok_or_else(|| "listing not found for offer".to_string())?;
        let listing = &record.signed_listing;
        if record.current_status != MlsListingStatus::Active {
            return Err(format!(
                "listing must be Active to accept offers, got {:?}",
                record.current_status
            ));
        }
        if now_unix > listing.expires_at_unix {
            return Err("listing has expired".to_string());
        }
        if offer.property_vault_id != listing.property_vault_id || offer.network != listing.network
        {
            return Err("offer property_vault_id/network does not match listing".to_string());
        }
        if property_vault.vault_id != listing.property_vault_id {
            return Err("property_vault does not match listing".to_string());
        }
        if property_vault.status != VaultStatus::Active {
            return Err(format!(
                "cannot submit offer on property in status {:?}",
                property_vault.status
            ));
        }
        if !property_vault.legal_holds().is_empty() {
            return Err("cannot submit offer on property with active legal holds".to_string());
        }
        if property_vault.current_controller != listing.seller_pubkey {
            return Err("property_vault controller no longer matches listing seller".to_string());
        }
        if offer.buyer_pubkey == listing.seller_pubkey {
            return Err("self-offers (buyer == seller) are forbidden".to_string());
        }
        if listing.listing_broker_pubkey == Some(offer.buyer_pubkey) {
            return Err(
                "listing_broker_pubkey cannot be buyer_pubkey (broker self-dealing forbidden)"
                    .to_string(),
            );
        }
        if offer.escrow_arbiter_pubkey == listing.seller_pubkey
            || listing.listing_broker_pubkey == Some(offer.escrow_arbiter_pubkey)
        {
            return Err(
                "escrow_arbiter_pubkey must be distinct from seller and listing broker".to_string(),
            );
        }

        if let (Some(agr_id), Some(bbpk)) =
            (offer.buyer_broker_agreement_id, offer.buyer_broker_pubkey)
        {
            if bbpk == listing.seller_pubkey {
                return Err("buyer_broker_pubkey cannot be seller_pubkey".to_string());
            }
            let agr = self
                .broker_agreements
                .get(&agr_id)
                .ok_or_else(|| "referenced SignedBrokerAgreement not registered".to_string())?;
            if agr.buyer_pubkey != offer.buyer_pubkey || agr.broker_pubkey != bbpk {
                return Err(
                    "SignedBrokerAgreement parties do not match offer buyer/broker".to_string(),
                );
            }
            if agr.network != offer.network {
                return Err("SignedBrokerAgreement network mismatch".to_string());
            }
            if now_unix < agr.valid_from_unix || now_unix > agr.expires_at_unix {
                return Err("SignedBrokerAgreement is not valid at now_unix".to_string());
            }
            if offer.requested_buyer_broker_bps > agr.max_commission_bps {
                return Err(format!(
                    "requested_buyer_broker_bps ({}) exceeds SignedBrokerAgreement cap ({})",
                    offer.requested_buyer_broker_bps, agr.max_commission_bps
                ));
            }
            ensure_actor_not_revoked(wot, &bbpk, "buyer_broker")?;
        }

        ensure_actor_not_revoked(wot, &offer.buyer_pubkey, "buyer")?;
        ensure_actor_not_revoked(wot, &offer.escrow_arbiter_pubkey, "escrow_arbiter")?;

        let listing_offers = self.offers_by_listing.entry(offer.listing_id).or_default();
        if listing_offers.contains_key(&offer.offer_id) {
            return Err("duplicate offer_id on listing".to_string());
        }
        if listing_offers.len() >= MAX_MLS_OFFERS_PER_LISTING {
            return Err(format!(
                "offer cap ({MAX_MLS_OFFERS_PER_LISTING}) reached for listing"
            ));
        }

        listing_offers.insert(offer.offer_id, offer);
        Ok(())
    }

    /// Seller accepts an offer into wire-fraud-proof escrow, locking all closing pubkeys & fee splits
    /// and transitioning the listing to `PendingUnderContract`.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_offer_into_escrow(
        &mut self,
        listing_id: &[u8; 32],
        offer_id: &[u8; 32],
        contract_id: [u8; 32],
        seller_sk: &SecretKey,
        property_vault: &PropertyVault,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<MlsEscrowContract, String> {
        validate_nonzero_32("contract_id", &contract_id)?;
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        if self.contracts.len() >= MAX_MLS_CONTRACTS {
            return Err(format!("MLS contract cap ({MAX_MLS_CONTRACTS}) reached"));
        }
        if self.contracts.contains_key(&contract_id) {
            return Err("duplicate contract_id".to_string());
        }
        if self.consumed_offer_ids.contains(offer_id) {
            return Err("offer_id has already been consumed".to_string());
        }

        let record = self
            .listings
            .get(listing_id)
            .ok_or_else(|| "listing not found".to_string())?;
        let listing = &record.signed_listing;
        if record.current_status != MlsListingStatus::Active {
            return Err(format!(
                "listing must be Active to accept an offer, got {:?}",
                record.current_status
            ));
        }
        let next_revision = record
            .current_revision
            .checked_add(1)
            .ok_or_else(|| "listing revision overflow".to_string())?;
        if now_unix > listing.expires_at_unix {
            return Err("listing has expired".to_string());
        }
        if seller_sk.compressed_pubkey() != listing.seller_pubkey {
            return Err("seller_sk does not match listing seller_pubkey".to_string());
        }
        if property_vault.vault_id != listing.property_vault_id {
            return Err("property_vault does not match listing".to_string());
        }
        if property_vault.status != VaultStatus::Active || !property_vault.legal_holds().is_empty()
        {
            return Err("property_vault must be Active with zero legal holds".to_string());
        }
        if property_vault.current_controller != listing.seller_pubkey {
            return Err("property_vault controller does not match seller".to_string());
        }

        let offer = self
            .offers_by_listing
            .get(listing_id)
            .and_then(|m| m.get(offer_id))
            .ok_or_else(|| "offer not found on listing".to_string())?
            .clone();
        offer.verify()?;
        if now_unix > offer.offer_expires_unix {
            return Err("offer has expired".to_string());
        }
        if offer.offer_expires_unix - now_unix > MAX_MLS_LISTING_TTL_SECS {
            return Err(format!(
                "offer_expires_unix exceeds MAX_MLS_LISTING_TTL_SECS ({MAX_MLS_LISTING_TTL_SECS})"
            ));
        }
        if now_unix > offer.closing_deadline_unix {
            return Err("offer closing_deadline_unix already passed".to_string());
        }
        if offer.closing_deadline_unix - now_unix > MAX_MLS_LISTING_TTL_SECS {
            return Err(format!(
                "offer closing_deadline_unix exceeds MAX_MLS_LISTING_TTL_SECS ({MAX_MLS_LISTING_TTL_SECS})"
            ));
        }
        if offer.inspection_deadline_unix < now_unix
            || offer.appraisal_deadline_unix < now_unix
            || offer.financing_deadline_unix < now_unix
        {
            return Err("offer contingency deadline(s) already passed".to_string());
        }
        if offer.buyer_pubkey == listing.seller_pubkey {
            return Err("self-offers (buyer == seller) are forbidden".to_string());
        }
        if listing.listing_broker_pubkey == Some(offer.buyer_pubkey) {
            return Err(
                "listing_broker_pubkey cannot be buyer_pubkey (broker self-dealing forbidden)"
                    .to_string(),
            );
        }
        if offer.escrow_arbiter_pubkey == listing.seller_pubkey
            || listing.listing_broker_pubkey == Some(offer.escrow_arbiter_pubkey)
        {
            return Err(
                "escrow_arbiter_pubkey must be distinct from seller and listing broker".to_string(),
            );
        }

        if let (Some(agr_id), Some(bbpk)) =
            (offer.buyer_broker_agreement_id, offer.buyer_broker_pubkey)
        {
            let agr = self
                .broker_agreements
                .get(&agr_id)
                .ok_or_else(|| "buyer broker agreement not found".to_string())?;
            if agr.buyer_pubkey != offer.buyer_pubkey
                || agr.broker_pubkey != bbpk
                || now_unix < agr.valid_from_unix
                || now_unix > agr.expires_at_unix
                || offer.requested_buyer_broker_bps > agr.max_commission_bps
            {
                return Err("buyer broker agreement invalid or cap exceeded".to_string());
            }
            ensure_actor_not_revoked(wot, &bbpk, "buyer_broker")?;
        }

        ensure_actor_not_revoked(wot, &listing.seller_pubkey, "seller")?;
        ensure_actor_not_revoked(wot, &offer.buyer_pubkey, "buyer")?;
        ensure_actor_not_revoked(wot, &offer.escrow_arbiter_pubkey, "escrow_arbiter")?;
        if let Some(ref lbpk) = listing.listing_broker_pubkey {
            ensure_actor_not_revoked(wot, lbpk, "listing_broker")?;
        }

        let contract = MlsEscrowContract {
            contract_id,
            listing_id: *listing_id,
            offer_id: *offer_id,
            property_vault_id: listing.property_vault_id.clone(),
            network: listing.network.clone(),
            seller_pubkey: listing.seller_pubkey,
            buyer_pubkey: offer.buyer_pubkey,
            escrow_arbiter_pubkey: offer.escrow_arbiter_pubkey,
            listing_broker_pubkey: listing.listing_broker_pubkey,
            listing_broker_bps: listing.listing_broker_bps,
            buyer_broker_pubkey: offer.buyer_broker_pubkey,
            buyer_broker_bps: offer.requested_buyer_broker_bps,
            title_fee_bps: offer.title_fee_bps,
            offer_price_atomic: offer.offer_price_atomic,
            earnest_money_atomic: offer.earnest_money_atomic,
            inspection_deadline_unix: offer.inspection_deadline_unix,
            appraisal_deadline_unix: offer.appraisal_deadline_unix,
            financing_deadline_unix: offer.financing_deadline_unix,
            closing_deadline_unix: offer.closing_deadline_unix,
            accepted_at_unix: now_unix,
            status: MlsContractStatus::UnderContract,
            cleared_contingencies: BTreeMap::new(),
        };
        MlsClosingEngine::compute_payouts(&contract)?;

        let listing_mut = self
            .listings
            .get_mut(listing_id)
            .ok_or_else(|| "listing disappeared".to_string())?;
        listing_mut.current_status = MlsListingStatus::PendingUnderContract;
        listing_mut.current_revision = next_revision;
        self.consumed_offer_ids.insert(*offer_id);
        if let Some(m) = self.offers_by_listing.get_mut(listing_id) {
            m.remove(offer_id);
        }
        self.contracts.insert(contract_id, contract.clone());
        Ok(contract)
    }

    /// Records a single-use contingency clearance, enforcing exact authorized signer and deadline.
    pub fn record_contingency_signoff(
        &mut self,
        signoff: SignedContingencySignoff,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        signoff.verify()?;
        validate_clock_skew(signoff.signed_at_unix, now_unix, "signed_at_unix")?;
        if self.used_signoff_ids.contains(&signoff.signoff_id) {
            return Err("signoff_id replay rejected".to_string());
        }

        let contract = self
            .contracts
            .get(&signoff.contract_id)
            .ok_or_else(|| "contract not found".to_string())?;
        if contract.status != MlsContractStatus::UnderContract {
            return Err(format!(
                "contract must be UnderContract for contingency signoff, got {:?}",
                contract.status
            ));
        }
        if signoff.listing_id != contract.listing_id
            || signoff.property_vault_id != contract.property_vault_id
            || signoff.network != contract.network
        {
            return Err("contingency signoff does not match contract".to_string());
        }
        if contract.cleared_contingencies.contains_key(&signoff.kind) {
            return Err(format!(
                "contingency {:?} is already cleared on this contract",
                signoff.kind
            ));
        }

        let (expected_signer, deadline) = match signoff.kind {
            ContingencyKind::InspectionCleared => {
                (contract.buyer_pubkey, contract.inspection_deadline_unix)
            }
            ContingencyKind::AppraisalCleared => {
                (contract.buyer_pubkey, contract.appraisal_deadline_unix)
            }
            ContingencyKind::FinancingCleared => {
                (contract.buyer_pubkey, contract.financing_deadline_unix)
            }
            ContingencyKind::TitleAndLienCleared => {
                (contract.escrow_arbiter_pubkey, contract.closing_deadline_unix)
            }
        };
        if signoff.signer_pubkey != expected_signer {
            return Err(format!(
                "unauthorized signer for contingency {:?}",
                signoff.kind
            ));
        }
        if signoff.signed_at_unix < contract.accepted_at_unix {
            return Err(format!(
                "contingency {:?} signoff predates contract accepted_at_unix ({})",
                signoff.kind, contract.accepted_at_unix
            ));
        }
        if signoff.signed_at_unix > deadline || now_unix > deadline {
            return Err(format!(
                "contingency {:?} signoff missed deadline ({deadline})",
                signoff.kind
            ));
        }
        ensure_actor_not_revoked(wot, &signoff.signer_pubkey, "contingency_signer")?;

        self.used_signoff_ids.insert(signoff.signoff_id);
        let contract_mut = self
            .contracts
            .get_mut(&signoff.contract_id)
            .ok_or_else(|| "contract disappeared".to_string())?;
        contract_mut
            .cleared_contingencies
            .insert(signoff.kind, signoff);
        Ok(())
    }

    /// Cancels an active escrow contract (authorized by buyer, seller, or escrow arbiter)
    /// and returns the listing to `Active` (or `Expired` if past `expires_at_unix`).
    pub fn cancel_contract(
        &mut self,
        contract_id: &[u8; 32],
        actor_sk: &SecretKey,
        now_unix: u64,
    ) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        let actor_pk = actor_sk.compressed_pubkey();
        let (listing_id, authorized) = {
            let contract = self
                .contracts
                .get(contract_id)
                .ok_or_else(|| "contract not found".to_string())?;
            if contract.status != MlsContractStatus::UnderContract {
                return Err("only UnderContract contracts can be cancelled".to_string());
            }
            let ok = actor_pk == contract.buyer_pubkey
                || actor_pk == contract.seller_pubkey
                || actor_pk == contract.escrow_arbiter_pubkey;
            (contract.listing_id, ok)
        };
        if !authorized {
            return Err("only buyer, seller, or escrow arbiter may cancel contract".to_string());
        }
        let next_revision = self
            .listings
            .get(&listing_id)
            .ok_or_else(|| "listing not found for contract".to_string())?
            .current_revision
            .checked_add(1)
            .ok_or_else(|| "listing revision overflow".to_string())?;

        if let Some(c) = self.contracts.get_mut(contract_id) {
            c.status = MlsContractStatus::Cancelled;
        }
        if let Some(l) = self.listings.get_mut(&listing_id) {
            l.current_status = if now_unix > l.signed_listing.expires_at_unix {
                MlsListingStatus::Expired
            } else {
                MlsListingStatus::Active
            };
            l.current_revision = next_revision;
        }
        Ok(())
    }

    /// Two-phase atomic MLS closing:
    /// - **Phase 1 (read-only)**: verifies all 4 contingencies, closing deadline, active unheld
    ///   `PropertyVault` owned by seller, matching `PropertyDossier` pinned to `listing.dossier_dcan_root`,
    ///   WoT non-revocation of all parties, exact payout conservation, and executes
    ///   `PropertyVault::transfer_sale` + `transfer_property_dossier` on a clone so any error
    ///   leaves ALL state untouched.
    /// - **Phase 2 (strictly infallible commit)**: swaps `*property_vault = simulated_vault`,
    ///   marks listing & contract `Closed`, and returns `MlsClosingSettlement` (ZERO `?` calls).
    pub fn finalize_mls_closing(
        &mut self,
        contract_id: &[u8; 32],
        seller_sk: &SecretKey,
        property_vault: &mut PropertyVault,
        seller_dossier: &PropertyDossier,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<MlsClosingSettlement, String> {
        // ---- Phase 1: strictly read-only validation ----
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        let contract = self
            .contracts
            .get(contract_id)
            .ok_or_else(|| "contract not found".to_string())?
            .clone();
        if contract.status != MlsContractStatus::UnderContract {
            return Err(format!(
                "contract must be UnderContract to finalize closing, got {:?}",
                contract.status
            ));
        }
        let record = self
            .listings
            .get(&contract.listing_id)
            .ok_or_else(|| "listing not found for contract".to_string())?;
        let listing = &record.signed_listing;
        if record.current_status != MlsListingStatus::PendingUnderContract {
            return Err(format!(
                "listing must be PendingUnderContract to close, got {:?}",
                record.current_status
            ));
        }
        let next_revision = record
            .current_revision
            .checked_add(1)
            .ok_or_else(|| "listing revision overflow".to_string())?;
        if now_unix < contract.accepted_at_unix {
            return Err(format!(
                "cannot close before contract accepted_at_unix ({})",
                contract.accepted_at_unix
            ));
        }
        if now_unix > contract.closing_deadline_unix {
            return Err("closing_deadline_unix has passed".to_string());
        }
        if seller_sk.compressed_pubkey() != contract.seller_pubkey {
            return Err("seller_sk does not match contract seller_pubkey".to_string());
        }

        MlsClosingEngine::verify_all_contingencies(&contract)?;

        if property_vault.vault_id != contract.property_vault_id {
            return Err("property_vault.vault_id mismatch".to_string());
        }
        if property_vault.status != VaultStatus::Active {
            return Err(format!(
                "cannot close: property_vault is {:?}",
                property_vault.status
            ));
        }
        if !property_vault.legal_holds().is_empty() {
            return Err("cannot close: property_vault has active legal hold(s)".to_string());
        }
        if property_vault.current_controller != contract.seller_pubkey {
            return Err("cannot close: property_vault controller is not seller".to_string());
        }

        if seller_dossier.property_vault_id != contract.property_vault_id
            || seller_dossier.network != contract.network
            || seller_dossier.owner_pubkey != contract.seller_pubkey
        {
            return Err(
                "seller_dossier does not match contract property/network/seller".to_string(),
            );
        }
        if seller_dossier.events.is_empty() {
            return Err(
                "cannot close: seller_dossier must contain anchored events matching listing dossier_dcan_root"
                    .to_string(),
            );
        }
        if seller_dossier.merkle_root()? != listing.dossier_dcan_root {
            return Err(
                "cannot close: seller_dossier merkle_root does not match listing dossier_dcan_root"
                    .to_string(),
            );
        }

        ensure_actor_not_revoked(wot, &contract.seller_pubkey, "seller")?;
        ensure_actor_not_revoked(wot, &contract.buyer_pubkey, "buyer")?;
        ensure_actor_not_revoked(wot, &contract.escrow_arbiter_pubkey, "escrow_arbiter")?;
        if let Some(ref lbpk) = contract.listing_broker_pubkey {
            ensure_actor_not_revoked(wot, lbpk, "listing_broker")?;
        }
        if let Some(ref bbpk) = contract.buyer_broker_pubkey {
            ensure_actor_not_revoked(wot, bbpk, "buyer_broker")?;
        }

        let payouts = MlsClosingEngine::compute_payouts(&contract)?;

        // Dry-run PropertyVault transfer + PropertyDossier firewall on clone for strict atomicity
        let mut simulated_vault = property_vault.clone();
        let sale_transfer_digest = simulated_vault
            .transfer_sale(
                seller_sk,
                contract.buyer_pubkey,
                contract.offer_price_atomic,
                now_unix,
            )
            .map_err(|e| format!("property_vault transfer_sale precheck failed: {e}"))?;
        let transferred_buyer_dossier = transfer_property_dossier(
            seller_dossier,
            &simulated_vault,
            contract.buyer_pubkey,
            now_unix,
        )?;
        let closing_digest = MlsClosingEngine::compute_closing_digest(
            &contract,
            &payouts,
            &sale_transfer_digest,
            &transferred_buyer_dossier.lineage_parent_root,
            now_unix,
        );

        // ---- Phase 2: strictly infallible atomic commit (ZERO fallible `?` calls) ----
        *property_vault = simulated_vault;
        if let Some(c) = self.contracts.get_mut(contract_id) {
            c.status = MlsContractStatus::Closed;
        }
        if let Some(l) = self.listings.get_mut(&contract.listing_id) {
            l.current_status = MlsListingStatus::Closed;
            l.current_revision = next_revision;
        }

        Ok(MlsClosingSettlement {
            contract_id: contract.contract_id,
            listing_id: contract.listing_id,
            property_vault_id: contract.property_vault_id,
            offer_price_atomic: payouts.offer_price_atomic,
            earnest_money_applied_atomic: payouts.earnest_money_applied_atomic,
            remaining_cash_to_close_atomic: payouts.remaining_cash_to_close_atomic,
            seller_net_payout_atomic: payouts.seller_net_payout_atomic,
            listing_broker_payout_atomic: payouts.listing_broker_payout_atomic,
            buyer_broker_payout_atomic: payouts.buyer_broker_payout_atomic,
            title_escrow_fee_atomic: payouts.title_escrow_fee_atomic,
            mls_platform_cut_atomic: payouts.mls_platform_cut_atomic,
            closing_digest,
            transferred_buyer_dossier,
        })
    }

    /// Seals all registered MLS listing states into a deterministic 65-byte Bitcoin L1 `DCAN` anchor
    /// tagged with `MLS_DCAN_PROFILE`.
    pub fn seal_mls_l1_dcan_anchor(&self) -> Result<Vec<u8>, String> {
        if self.listings.is_empty() {
            return Err("cannot seal MLS DCAN anchor for empty registry".to_string());
        }
        let hashes: Vec<[u8; 32]> = self
            .listings
            .values()
            .map(|r| r.state_commitment())
            .collect();
        let tree = ReceiptMerkleTree::from_chain_hashes(&hashes).map_err(|e| e.to_string())?;
        let count = self.listings.len();
        let anchor = DuctorL1Anchor {
            epoch_seq: count as u64,
            entry_count: count as u32,
            merkle_root: tree.root(),
            profile_digest: ductor_profile_digest(MLS_DCAN_PROFILE),
        };
        anchor.encode().map_err(|e| e.to_string())
    }
}

// ============================================================================
// Comprehensive Unit & Adversarial Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record_contract::LegalHold;
    use crate::wot::{AttestationKind, WotAttestation};
    use mastercoin_wire::address::Network;

    fn key(seed: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, Network::Regtest).expect("valid key")
    }

    fn id32(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    fn setup_revoked_wot(seed_sk: &SecretKey, victim_pk: [u8; 33], role: WotRole) -> WotGraph {
        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .expect("seed");
        let rev = WotAttestation::create_signed(
            seed_sk,
            victim_pk,
            role,
            AttestationKind::Revoke {
                reason_hash: [0xee; 32],
            },
            1_700_000_000,
            [0xaa; 32],
        )
        .expect("revoke att");
        wot.ingest_attestation(rev).expect("ingest revoke");
        wot
    }

    fn build_rich_seller_dossier(
        seller_sk: &SecretKey,
        recorder_sk: &SecretKey,
        inspector_sk: &SecretKey,
        contractor_sk: &SecretKey,
        guardian_sk: &SecretKey,
        wot: &WotGraph,
        now: u64,
    ) -> (PropertyVault, PropertyDossier, Vec<[u8; 33]>) {
        let pv = PropertyVault::enroll(
            "vault-parcel-742",
            seller_sk.compressed_pubkey(),
            vec![guardian_sk.compressed_pubkey()],
        )
        .expect("enroll");
        let mut dossier = PropertyDossier::new(&pv, "mainnet").expect("dossier");

        // seq 1: PersonalRecord MedicalSummary (must NEVER leak!)
        let ev1 = SignedDossierEvent::create_self_attested(
            seller_sk,
            id32(1),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::MedicalSummary,
            id32(0x11),
            id32(0x21),
            0,
            now - 500,
        )
        .expect("ev1");
        dossier.append_event(ev1, &pv, wot, now).expect("append 1");

        // seq 2: Verified DeedAndTitle (+1000)
        let ev2 = SignedDossierEvent::create_countersigned(
            seller_sk,
            recorder_sk,
            DossierVerifierRole::CountyRecorder,
            id32(2),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::DeedAndTitle,
            id32(0x12),
            id32(0x22),
            0,
            now - 400,
        )
        .expect("ev2");
        dossier.append_event(ev2, &pv, wot, now).expect("append 2");

        // seq 3: Verified SurveyAndParcel (+750)
        let ev3 = SignedDossierEvent::create_countersigned(
            seller_sk,
            inspector_sk,
            DossierVerifierRole::LicensedInspector,
            id32(3),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::SurveyAndParcel,
            id32(0x13),
            id32(0x23),
            0,
            now - 350,
        )
        .expect("ev3");
        dossier.append_event(ev3, &pv, wot, now).expect("append 3");

        // seq 4: Verified PermitAndInspection (+1000)
        let ev4 = SignedDossierEvent::create_countersigned(
            seller_sk,
            inspector_sk,
            DossierVerifierRole::LicensedInspector,
            id32(4),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::PermitAndInspection,
            id32(0x14),
            id32(0x24),
            0,
            now - 300,
        )
        .expect("ev4");
        dossier.append_event(ev4, &pv, wot, now).expect("append 4");

        // seq 5: Verified MaintenanceEvent #1 (+750)
        let ev5 = SignedDossierEvent::create_countersigned(
            seller_sk,
            contractor_sk,
            DossierVerifierRole::LicensedContractor,
            id32(5),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::MaintenanceEvent,
            id32(0x15),
            id32(0x25),
            0,
            now - 250,
        )
        .expect("ev5");
        dossier.append_event(ev5, &pv, wot, now).expect("append 5");

        // seq 6: Verified MaintenanceEvent #2 (+750)
        let ev6 = SignedDossierEvent::create_countersigned(
            seller_sk,
            contractor_sk,
            DossierVerifierRole::LicensedContractor,
            id32(6),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::MaintenanceEvent,
            id32(0x16),
            id32(0x26),
            0,
            now - 200,
        )
        .expect("ev6");
        dossier.append_event(ev6, &pv, wot, now).expect("append 6");

        // seq 7: Verified RenovationAndUpgrade (+500, value 150_000_000)
        let ev7 = SignedDossierEvent::create_countersigned(
            seller_sk,
            contractor_sk,
            DossierVerifierRole::LicensedContractor,
            id32(7),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::RenovationAndUpgrade,
            id32(0x17),
            id32(0x27),
            150_000_000,
            now - 150,
        )
        .expect("ev7");
        dossier.append_event(ev7, &pv, wot, now).expect("append 7");

        // seq 8: Verified DisasterInventorySnapshot (+750, value 250_000_000)
        let ev8 = SignedDossierEvent::create_countersigned(
            seller_sk,
            inspector_sk,
            DossierVerifierRole::Appraiser,
            id32(8),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::DisasterInventorySnapshot,
            id32(0x18),
            id32(0x28),
            250_000_000,
            now - 100,
        )
        .expect("ev8");
        dossier.append_event(ev8, &pv, wot, now).expect("append 8");

        // seq 9: PersonalRecord EstateDirective (must NEVER leak!)
        let ev9 = SignedDossierEvent::create_self_attested(
            seller_sk,
            id32(9),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::EstateDirective,
            id32(0x19),
            id32(0x29),
            0,
            now - 50,
        )
        .expect("ev9");
        dossier.append_event(ev9, &pv, wot, now).expect("append 9");

        let trusted = vec![
            recorder_sk.compressed_pubkey(),
            inspector_sk.compressed_pubkey(),
            contractor_sk.compressed_pubkey(),
        ];
        (pv, dossier, trusted)
    }

    #[test]
    fn pillar1_dossier_append_countersign_dcan_and_merkle_proof() {
        let owner = key(1);
        let inspector = key(2);
        let wot = WotGraph::new();
        let now = 1_750_000_000u64;

        let pv = PropertyVault::enroll("vault-home-001", owner.compressed_pubkey(), vec![])
            .expect("enroll");
        let mut dossier = PropertyDossier::new(&pv, "regtest").expect("dossier");

        // Self-countersign must be rejected
        assert!(SignedDossierEvent::create_countersigned(
            &owner,
            &owner,
            DossierVerifierRole::LicensedInspector,
            id32(10),
            &pv.vault_id,
            "regtest",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::DeedAndTitle,
            id32(1),
            id32(2),
            0,
            now,
        )
        .is_err());

        // Append self-attested PersonalRecord event
        let ev1 = SignedDossierEvent::create_self_attested(
            &owner,
            id32(11),
            &pv.vault_id,
            "regtest",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::BirthRecord,
            id32(0xa1),
            id32(0xb1),
            0,
            now - 10,
        )
        .expect("ev1");
        let ch1 = dossier.append_event(ev1, &pv, &wot, now).expect("append 1");
        assert_eq!(dossier.tip_chain_hash(), ch1);

        // Partial verifier fields (verifier_pubkey Some, signature None) must fail verify()
        let mut partial = SignedDossierEvent::create_countersigned(
            &owner,
            &inspector,
            DossierVerifierRole::LicensedInspector,
            id32(12),
            &pv.vault_id,
            "regtest",
            2,
            ch1,
            DossierEventKind::PermitAndInspection,
            id32(0xa2),
            id32(0xb2),
            0,
            now,
        )
        .expect("ev2");
        let valid_ev2 = partial.clone();
        partial.verifier_signature = None;
        assert!(partial.verify().is_err());

        // Broken chain link must be rejected
        let bad_prev = SignedDossierEvent::create_self_attested(
            &owner,
            id32(13),
            &pv.vault_id,
            "regtest",
            2,
            [0x99; 32],
            DossierEventKind::MaintenanceEvent,
            id32(0xa3),
            id32(0xb3),
            0,
            now,
        )
        .expect("bad_prev");
        assert!(dossier.append_event(bad_prev, &pv, &wot, now).is_err());

        // Append valid countersigned event
        let ch2 = dossier
            .append_event(valid_ev2, &pv, &wot, now)
            .expect("append 2");
        assert_eq!(dossier.tip_chain_hash(), ch2);

        // Duplicate event_id rejected
        let dup_id = SignedDossierEvent::create_self_attested(
            &owner,
            id32(12),
            &pv.vault_id,
            "regtest",
            3,
            ch2,
            DossierEventKind::MaintenanceEvent,
            id32(0xa4),
            id32(0xb4),
            0,
            now,
        )
        .expect("dup");
        assert!(dossier.append_event(dup_id, &pv, &wot, now).is_err());

        // 65-byte L1 DCAN anchor roundtrip + RFC 9162 Merkle proof verification
        let dcan_bytes = dossier.seal_l1_dcan_anchor().expect("seal dcan");
        assert_eq!(dcan_bytes.len(), 65);
        let (root, count) =
            decode_property_dossier_dcan_anchor(&dcan_bytes).expect("decode dcan");
        assert_eq!(count, 2);
        assert_eq!(root, dossier.merkle_root().expect("root"));

        // Wrong profile decoder must reject PropertyDossier DCAN anchor
        assert!(decode_mls_dcan_anchor(&dcan_bytes).is_err());

        let tree = dossier.build_merkle_tree().expect("tree");
        let path1 = tree.inclusion_path(1).expect("path");
        let recomputed =
            verify_inclusion_path(1, 2, leaf_hash_bytes(&ch2), &path1).expect("proof");
        assert_eq!(recomputed, root);

        // Unicode C1 control char rejected in vault_id
        assert!(SignedDossierEvent::create_self_attested(
            &owner,
            id32(19),
            "vault-\u{0085}-bad",
            "regtest",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::MaintenanceEvent,
            id32(0xa9),
            id32(0xb9),
            0,
            now,
        )
        .is_err());

        // Actor revoked in SponsorRelay role must be caught by is_actor_revoked!
        let seed = key(90);
        let revoked_wot = setup_revoked_wot(&seed, owner.compressed_pubkey(), WotRole::SponsorRelay);
        assert!(is_actor_revoked(&revoked_wot, &owner.compressed_pubkey()).expect("check"));
        let ev3 = SignedDossierEvent::create_self_attested(
            &owner,
            id32(15),
            &pv.vault_id,
            "regtest",
            3,
            ch2,
            DossierEventKind::MaintenanceEvent,
            id32(0xa5),
            id32(0xb5),
            0,
            now,
        )
        .expect("ev3");
        assert!(dossier.append_event(ev3, &pv, &revoked_wot, now).is_err());
    }

    #[test]
    fn pillar2_property_health_report_scoring_spam_resistance_and_legal_hold_zeroing() {
        let owner = key(10);
        let recorder = key(11);
        let inspector = key(12);
        let contractor = key(13);
        let insurer = key(14);
        let guardian = key(15);
        let wot = WotGraph::new();
        let now = 1_750_000_000u64;

        // 1. Self-attested spam gets 0 bonus (stays at base 5000, discount 0 bps)
        let pv_spam = PropertyVault::enroll("vault-spam", owner.compressed_pubkey(), vec![])
            .expect("enroll");
        let mut d_spam = PropertyDossier::new(&pv_spam, "mainnet").expect("dossier");
        for i in 1..=5u8 {
            let ev = SignedDossierEvent::create_self_attested(
                &owner,
                id32(i),
                &pv_spam.vault_id,
                "mainnet",
                d_spam.next_seq(),
                d_spam.tip_chain_hash(),
                DossierEventKind::DeedAndTitle,
                id32(i + 10),
                id32(i + 20),
                0,
                now - 10,
            )
            .expect("spam ev");
            d_spam
                .append_event(ev, &pv_spam, &wot, now)
                .expect("append spam");
        }
        let spam_report = compute_property_health_report(
            &d_spam,
            &pv_spam,
            &[recorder.compressed_pubkey()],
            &wot,
        )
        .expect("report");
        assert_eq!(spam_report.verified_property_event_count, 0);
        assert_eq!(spam_report.self_attested_property_event_count, 5);
        assert_eq!(spam_report.health_score_bps, 5_000);
        assert_eq!(spam_report.insurance_discount_tier_bps, 0);

        // 2. Rich verified dossier unlocks 10_000 bps score and 1_500 bps (15%) discount tier
        let (mut pv, mut dossier, mut trusted) = build_rich_seller_dossier(
            &owner,
            &recorder,
            &inspector,
            &contractor,
            &guardian,
            &wot,
            now,
        );
        trusted.push(insurer.compressed_pubkey());

        let rich_report = compute_property_health_report(&dossier, &pv, &trusted, &wot).expect("rich");
        assert_eq!(rich_report.verified_property_event_count, 7);
        assert_eq!(rich_report.self_attested_property_event_count, 0); // PersonalRecord ignored!
        assert!(rich_report.has_verified_deed);
        assert!(rich_report.has_verified_survey);
        assert!(rich_report.has_verified_inspection);
        assert!(rich_report.has_disaster_inventory);
        assert_eq!(rich_report.health_score_bps, 10_000);
        assert_eq!(rich_report.insurance_discount_tier_bps, 1_500);

        // 3. Verified InsuranceClaim subtracts 1_250 bps each (raw 10_500 - 2_500 = 8_000 -> 1_000 bps discount)
        let claim1 = SignedDossierEvent::create_countersigned(
            &owner,
            &insurer,
            DossierVerifierRole::Insurer,
            id32(41),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::InsuranceClaim,
            id32(0x41),
            id32(0x51),
            0,
            now - 20,
        )
        .expect("claim1");
        dossier.append_event(claim1, &pv, &wot, now).expect("append c1");
        let claim2 = SignedDossierEvent::create_countersigned(
            &owner,
            &insurer,
            DossierVerifierRole::Insurer,
            id32(42),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::InsuranceClaim,
            id32(0x42),
            id32(0x52),
            0,
            now - 10,
        )
        .expect("claim2");
        dossier.append_event(claim2, &pv, &wot, now).expect("append c2");
        let after_claims =
            compute_property_health_report(&dossier, &pv, &trusted, &wot).expect("claims");
        assert_eq!(after_claims.verified_claims_count, 2);
        assert_eq!(after_claims.health_score_bps, 8_000);
        assert_eq!(after_claims.insurance_discount_tier_bps, 1_000);

        // 4. Active LegalHold immediately zeroes score & discount
        let mut pv_held = pv.clone();
        pv_held
            .place_legal_hold(LegalHold {
                hold_id: "hold-lien-1".to_string(),
                placed_by: insurer.compressed_pubkey(),
                reason: "mechanic lien dispute".to_string(),
                placed_unix: now,
            })
            .expect("hold");
        let held_report =
            compute_property_health_report(&dossier, &pv_held, &trusted, &wot).expect("held");
        assert_eq!(held_report.active_legal_holds, 1);
        assert_eq!(held_report.health_score_bps, 0);
        assert_eq!(held_report.insurance_discount_tier_bps, 0);

        // 5. Disputed PropertyVault immediately zeroes score & discount
        pv.file_disputed_claim("disp-001", Some(insurer.compressed_pubkey()))
            .expect("dispute");
        let disp_report =
            compute_property_health_report(&dossier, &pv, &trusted, &wot).expect("disp");
        assert_eq!(disp_report.vault_status, VaultStatus::Disputed);
        assert_eq!(disp_report.health_score_bps, 0);
        assert_eq!(disp_report.insurance_discount_tier_bps, 0);
    }

    #[test]
    fn pillar2_underwriting_disclosure_firewall_and_negative_cases() {
        let owner = key(20);
        let recorder = key(21);
        let inspector = key(22);
        let contractor = key(23);
        let guardian = key(24);
        let insurer_audience = key(25);
        let wrong_audience = key(26);
        let wot = WotGraph::new();
        let now = 1_750_000_000u64;

        let (_pv, dossier, trusted) = build_rich_seller_dossier(
            &owner,
            &recorder,
            &inspector,
            &contractor,
            &guardian,
            &wot,
            now,
        );
        let dcan = dossier.seal_l1_dcan_anchor().expect("dcan");

        // Index 0 is MedicalSummary (PersonalRecord) -> HARD REJECT on export!
        assert!(export_underwriting_packet(
            &dossier,
            &owner,
            id32(0x70),
            insurer_audience.compressed_pubkey(),
            &[0, 1],
            now,
            now + 86_400,
        )
        .is_err());

        // Index 8 is EstateDirective (PersonalRecord) -> HARD REJECT on export!
        assert!(export_underwriting_packet(
            &dossier,
            &owner,
            id32(0x71),
            insurer_audience.compressed_pubkey(),
            &[8],
            now,
            now + 86_400,
        )
        .is_err());

        // Duplicate leaf index -> REJECT on export
        assert!(export_underwriting_packet(
            &dossier,
            &owner,
            id32(0x72),
            insurer_audience.compressed_pubkey(),
            &[1, 1],
            now,
            now + 86_400,
        )
        .is_err());

        // Happy path: selectively disclose Deed (1), Inspection (3), DisasterInventory (7)
        let packet = export_underwriting_packet(
            &dossier,
            &owner,
            id32(0x73),
            insurer_audience.compressed_pubkey(),
            &[1, 3, 7],
            now,
            now + 86_400,
        )
        .expect("export");
        verify_underwriting_packet(
            &packet,
            &dcan,
            &insurer_audience.compressed_pubkey(),
            &trusted,
            &wot,
            now + 100,
        )
        .expect("offline verify");

        // Wrong audience -> REJECT
        assert!(verify_underwriting_packet(
            &packet,
            &dcan,
            &wrong_audience.compressed_pubkey(),
            &trusted,
            &wot,
            now + 100,
        )
        .is_err());

        // Expired packet -> REJECT
        assert!(verify_underwriting_packet(
            &packet,
            &dcan,
            &insurer_audience.compressed_pubkey(),
            &trusted,
            &wot,
            now + 86_401,
        )
        .is_err());

        // Tampered Merkle proof -> REJECT
        let mut tampered_proof = packet.clone();
        tampered_proof.disclosed_events[0].merkle_proof[0][0] ^= 0xff;
        let d = tampered_proof.signing_digest();
        tampered_proof.owner_signature = owner.sign_ecdsa_der(&d);
        assert!(verify_underwriting_packet(
            &tampered_proof,
            &dcan,
            &insurer_audience.compressed_pubkey(),
            &trusted,
            &wot,
            now + 100,
        )
        .is_err());

        // Hand-crafted packet containing PersonalRecord event (index 0) even with valid Merkle proof -> HARD REJECT!
        let tree = dossier.build_merkle_tree().expect("tree");
        let mut evil_personal = UnderwritingDisclosurePacket {
            version: PROPERTY_DOSSIER_VERSION,
            packet_id: id32(0x74),
            property_vault_id: dossier.property_vault_id.clone(),
            network: dossier.network.clone(),
            owner_pubkey: owner.compressed_pubkey(),
            audience_pubkey: insurer_audience.compressed_pubkey(),
            anchored_merkle_root: tree.root(),
            anchored_event_count: dossier.events.len() as u64,
            disclosed_events: vec![DisclosedDossierEvent {
                leaf_index: 0,
                event: dossier.events[0].clone(),
                merkle_proof: tree.inclusion_path(0).expect("path 0"),
            }],
            issued_at_unix: now,
            expires_at_unix: now + 86_400,
            owner_signature: Vec::new(),
        };
        let evil_d = evil_personal.signing_digest();
        evil_personal.owner_signature = owner.sign_ecdsa_der(&evil_d);
        assert!(verify_underwriting_packet(
            &evil_personal,
            &dcan,
            &insurer_audience.compressed_pubkey(),
            &trusted,
            &wot,
            now + 10,
        )
        .is_err());

        // Duplicate leaf_index in hand-crafted packet -> REJECT
        let mut dup_leaf = packet.clone();
        dup_leaf
            .disclosed_events
            .push(dup_leaf.disclosed_events[0].clone());
        let dd = dup_leaf.signing_digest();
        dup_leaf.owner_signature = owner.sign_ecdsa_der(&dd);
        assert!(verify_underwriting_packet(
            &dup_leaf,
            &dcan,
            &insurer_audience.compressed_pubkey(),
            &trusted,
            &wot,
            now + 10,
        )
        .is_err());
    }

    #[test]
    fn pillar2_disaster_recovery_manifest_and_property_dossier_privacy_firewall() {
        let seller = key(30);
        let buyer = key(31);
        let recorder = key(32);
        let inspector = key(33);
        let contractor = key(34);
        let guardian = key(35);
        let outsider_guardian = key(36);
        let wot = WotGraph::new();
        let now = 1_750_000_000u64;

        let (mut pv, mut dossier, trusted) = build_rich_seller_dossier(
            &seller,
            &recorder,
            &inspector,
            &contractor,
            &guardian,
            &wot,
            now,
        );
        // Self-attested ApplianceAndSystemInstall MUST NOT inflate verified replacement valuation!
        let self_app = SignedDossierEvent::create_self_attested(
            &seller,
            id32(0x3a),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::ApplianceAndSystemInstall,
            id32(0x3b),
            id32(0x3c),
            999_999_999,
            now - 10,
        )
        .expect("self app");
        dossier.append_event(self_app, &pv, &wot, now).expect("append");

        let dcan = dossier.seal_l1_dcan_anchor().expect("dcan");

        // Unregistered recovery guardian must be rejected
        assert!(DisasterRecoveryManifest::create_signed(
            &dossier,
            &pv,
            &seller,
            vec![outsider_guardian.compressed_pubkey()],
            id32(0x91),
            &trusted,
            &wot,
            now,
        )
        .is_err());

        // Valid DisasterRecoveryManifest: sums ONLY verified Renovation (150M) + DisasterInventory (250M) = 400M!
        let manifest = DisasterRecoveryManifest::create_signed(
            &dossier,
            &pv,
            &seller,
            vec![guardian.compressed_pubkey()],
            id32(0x92),
            &trusted,
            &wot,
            now,
        )
        .expect("manifest");
        assert_eq!(manifest.verified_contents_replacement_value_atomic, 400_000_000);
        manifest
            .verify(&pv, &dcan, &wot, now + 10)
            .expect("verify manifest");

        // Before sale transfer, transfer_property_dossier must fail!
        assert!(transfer_property_dossier(&dossier, &pv, buyer.compressed_pubkey(), now).is_err());

        pv.transfer_sale(&seller, buyer.compressed_pubkey(), 500_000_000, now)
            .expect("sale transfer");
        let buyer_dossier =
            transfer_property_dossier(&dossier, &pv, buyer.compressed_pubkey(), now)
                .expect("dossier");

        assert_eq!(buyer_dossier.owner_pubkey, buyer.compressed_pubkey());
        assert_eq!(
            buyer_dossier.lineage_parent_root,
            Some(dossier.merkle_root().expect("seller root"))
        );
        assert!(buyer_dossier.events.is_empty());
        // 100% of PersonalRecord stripped, 100% of verified PropertyAsset (7) preserved with intact signatures!
        assert_eq!(buyer_dossier.prior_property_events.len(), 7);
        for ev in &buyer_dossier.prior_property_events {
            assert_eq!(ev.kind.scope(), DossierRecordScope::PropertyAsset);
            assert!(ev.verifier_pubkey.is_some());
            ev.verify()
                .expect("original seller + verifier signatures remain cryptographically valid!");
        }

        // Buyer immediately inherits the 10,000 bps property health score!
        let buyer_report =
            compute_property_health_report(&buyer_dossier, &pv, &trusted, &wot).expect("buyer report");
        assert_eq!(buyer_report.health_score_bps, 10_000);
        assert_eq!(buyer_report.insurance_discount_tier_bps, 1_500);
    }

    #[test]
    fn pillar3_and_4_open_mls_end_to_end_and_adversarial_security() {
        let seller = key(40);
        let buyer = key(41);
        let listing_broker = key(42);
        let buyer_broker = key(43);
        let escrow_arbiter = key(44);
        let visitor = key(45);
        let revoked_visitor = key(46);
        let recorder = key(47);
        let inspector = key(48);
        let contractor = key(49);
        let guardian = key(50);
        let wot_seed = key(51);

        let now = 1_750_000_000u64;
        let wot = setup_revoked_wot(
            &wot_seed,
            revoked_visitor.compressed_pubkey(),
            WotRole::PoolOperator,
        );

        let (mut pv, seller_dossier, trusted) = build_rich_seller_dossier(
            &seller,
            &recorder,
            &inspector,
            &contractor,
            &guardian,
            &wot,
            now,
        );
        let dcan = seller_dossier.seal_l1_dcan_anchor().expect("dcan");
        let health =
            compute_property_health_report(&seller_dossier, &pv, &trusted, &wot).expect("health");
        let mut registry = OpenMlsRegistry::new();

        // 1. Register listing as ComingSoon, then monotonically update to Active
        let listing_id = id32(0x50);
        let listing = SignedMlsListing {
            version: PROPERTY_DOSSIER_VERSION,
            listing_id,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            seller_pubkey: seller.compressed_pubkey(),
            dossier_dcan_root: seller_dossier.merkle_root().expect("root"),
            property_health_score_bps: health.health_score_bps,
            parcel_id: "APN-4412-018-007".to_string(),
            geohash: "9q5c7k".to_string(),
            living_area_sqft: 2_850,
            bedrooms: 4,
            bathrooms_tenths: 35,
            asking_price_atomic: 1_200_000_000,
            offered_buyer_broker_bps: 250, // 2.50%
            listing_broker_pubkey: Some(listing_broker.compressed_pubkey()),
            listing_broker_bps: 250, // 2.50%
            seller_disclosures_digest: id32(0x55),
            status: MlsListingStatus::ComingSoon,
            revision: 1,
            issued_at_unix: now,
            expires_at_unix: now + 90 * 86_400,
            seller_signature: Vec::new(),
        }
        .sign(&seller)
        .expect("sign listing");

        registry
            .register_listing(listing, &pv, &dcan, &wot, now)
            .expect("register listing");

        // MLS L1 DCAN anchor roundtrip
        let mls_dcan = registry.seal_mls_l1_dcan_anchor().expect("mls dcan");
        assert_eq!(mls_dcan.len(), 65);
        let (_, mls_count) = decode_mls_dcan_anchor(&mls_dcan).expect("decode mls dcan");
        assert_eq!(mls_count, 1);
        assert!(decode_property_dossier_dcan_anchor(&mls_dcan).is_err());

        // Non-monotonic status revision (rev 1) rejected
        assert!(SignedMlsListingStatusUpdate::create_signed(
            &seller,
            listing_id,
            &pv.vault_id,
            "mainnet",
            MlsListingStatus::Active,
            1,
            now + 10,
        )
        .is_err());

        // Monotonic update ComingSoon -> Active (rev 2)
        let activate = SignedMlsListingStatusUpdate::create_signed(
            &seller,
            listing_id,
            &pv.vault_id,
            "mainnet",
            MlsListingStatus::Active,
            2,
            now + 10,
        )
        .expect("activate");
        registry
            .apply_status_update(activate, &wot, now + 10)
            .expect("apply active");

        // Terminal state resurrection test on a second temporary property
        let pv_temp =
            PropertyVault::enroll("vault-withdraw-test", seller.compressed_pubkey(), vec![])
                .expect("pv_temp");
        let mut d_temp = PropertyDossier::new(&pv_temp, "mainnet").expect("d_temp");
        let ev_t = SignedDossierEvent::create_self_attested(
            &seller,
            id32(0x61),
            &pv_temp.vault_id,
            "mainnet",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::DeedAndTitle,
            id32(0x62),
            id32(0x63),
            0,
            now,
        )
        .expect("ev_t");
        d_temp.append_event(ev_t, &pv_temp, &wot, now).expect("app");
        let dcan_t = d_temp.seal_l1_dcan_anchor().expect("dcan_t");
        let lid_t = id32(0x64);
        let list_t = SignedMlsListing {
            version: PROPERTY_DOSSIER_VERSION,
            listing_id: lid_t,
            property_vault_id: pv_temp.vault_id.clone(),
            network: "mainnet".to_string(),
            seller_pubkey: seller.compressed_pubkey(),
            dossier_dcan_root: d_temp.merkle_root().expect("rt"),
            property_health_score_bps: 5_000,
            parcel_id: "APN-9999".to_string(),
            geohash: "9q5c7m".to_string(),
            living_area_sqft: 1_500,
            bedrooms: 3,
            bathrooms_tenths: 20,
            asking_price_atomic: 500_000_000,
            offered_buyer_broker_bps: 200,
            listing_broker_pubkey: None,
            listing_broker_bps: 0,
            seller_disclosures_digest: id32(0x65),
            status: MlsListingStatus::Active,
            revision: 1,
            issued_at_unix: now,
            expires_at_unix: now + 30 * 86_400,
            seller_signature: Vec::new(),
        }
        .sign(&seller)
        .expect("sign list_t");
        registry
            .register_listing(list_t, &pv_temp, &dcan_t, &wot, now)
            .expect("reg t");
        let withdraw = SignedMlsListingStatusUpdate::create_signed(
            &seller,
            lid_t,
            &pv_temp.vault_id,
            "mainnet",
            MlsListingStatus::Withdrawn,
            2,
            now + 20,
        )
        .expect("withdraw");
        registry
            .apply_status_update(withdraw, &wot, now + 20)
            .expect("apply withdraw");
        // Resurrection from Withdrawn -> Active MUST FAIL!
        let resurrect = SignedMlsListingStatusUpdate::create_signed(
            &seller,
            lid_t,
            &pv_temp.vault_id,
            "mainnet",
            MlsListingStatus::Active,
            3,
            now + 30,
        )
        .expect("resurrect");
        assert!(registry.apply_status_update(resurrect, &wot, now + 30).is_err());

        // 2. ShowingPass: TTL > 7d rejected, WoT-revoked visitor rejected, valid pass accepted
        assert!(SignedShowingPass::create_signed(
            &listing_broker,
            id32(0x70),
            listing_id,
            &pv.vault_id,
            "mainnet",
            visitor.compressed_pubkey(),
            now,
            now + MAX_SHOWING_PASS_TTL_SECS + 1,
        )
        .is_err());

        let pass_revoked = SignedShowingPass::create_signed(
            &listing_broker,
            id32(0x71),
            listing_id,
            &pv.vault_id,
            "mainnet",
            revoked_visitor.compressed_pubkey(),
            now,
            now + 3_600,
        )
        .expect("sign pass revoked");
        assert!(registry.issue_showing_pass(pass_revoked, &wot, now).is_err());

        let pass_ok = SignedShowingPass::create_signed(
            &listing_broker,
            id32(0x72),
            listing_id,
            &pv.vault_id,
            "mainnet",
            visitor.compressed_pubkey(),
            now,
            now + 3_600,
        )
        .expect("sign pass ok");
        registry
            .issue_showing_pass(pass_ok, &wot, now)
            .expect("issue pass");

        // 3. Dual-Signed Buyer Broker Agreement (cap = 200 bps = 2.00%)
        let agr_id = id32(0x80);
        let agr = SignedBrokerAgreement::create_dual_signed(
            &buyer,
            &buyer_broker,
            agr_id,
            "mainnet",
            200, // 2.00% hard cap
            now,
            now + 60 * 86_400,
        )
        .expect("agr");
        registry
            .register_broker_agreement(agr, &wot, now)
            .expect("register agr");

        // Over-cap buyer broker offer (250 bps > 200 bps agreement cap) -> REJECTED!
        let overcap_offer = SignedMlsOffer {
            version: PROPERTY_DOSSIER_VERSION,
            offer_id: id32(0x81),
            listing_id,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            buyer_pubkey: buyer.compressed_pubkey(),
            escrow_arbiter_pubkey: escrow_arbiter.compressed_pubkey(),
            offer_price_atomic: 1_200_000_000,
            earnest_money_atomic: 36_000_000,
            buyer_broker_agreement_id: Some(agr_id),
            buyer_broker_pubkey: Some(buyer_broker.compressed_pubkey()),
            requested_buyer_broker_bps: 250, // exceeds 200 bps cap!
            title_fee_bps: 100,              // 1.00%
            inspection_deadline_unix: now + 10 * 86_400,
            appraisal_deadline_unix: now + 15 * 86_400,
            financing_deadline_unix: now + 20 * 86_400,
            closing_deadline_unix: now + 30 * 86_400,
            offer_expires_unix: now + 3 * 86_400,
            buyer_signature: Vec::new(),
        }
        .sign(&buyer)
        .expect("sign overcap");
        assert!(registry
            .submit_offer(overcap_offer, &pv, &wot, now + 100)
            .is_err());

        // Self-offer (seller offers on own listing) -> REJECTED!
        let self_offer = SignedMlsOffer {
            version: PROPERTY_DOSSIER_VERSION,
            offer_id: id32(0x82),
            listing_id,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            buyer_pubkey: seller.compressed_pubkey(),
            escrow_arbiter_pubkey: escrow_arbiter.compressed_pubkey(),
            offer_price_atomic: 1_200_000_000,
            earnest_money_atomic: 36_000_000,
            buyer_broker_agreement_id: None,
            buyer_broker_pubkey: None,
            requested_buyer_broker_bps: 0,
            title_fee_bps: 100,
            inspection_deadline_unix: now + 10 * 86_400,
            appraisal_deadline_unix: now + 15 * 86_400,
            financing_deadline_unix: now + 20 * 86_400,
            closing_deadline_unix: now + 30 * 86_400,
            offer_expires_unix: now + 3 * 86_400,
            buyer_signature: Vec::new(),
        }
        .sign(&seller)
        .expect("sign self");
        assert!(registry
            .submit_offer(self_offer, &pv, &wot, now + 100)
            .is_err());

        // Valid buyer offer within 200 bps cap
        let offer_id = id32(0x83);
        let offer = SignedMlsOffer {
            version: PROPERTY_DOSSIER_VERSION,
            offer_id,
            listing_id,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            buyer_pubkey: buyer.compressed_pubkey(),
            escrow_arbiter_pubkey: escrow_arbiter.compressed_pubkey(),
            offer_price_atomic: 1_200_000_000,
            earnest_money_atomic: 36_000_000,
            buyer_broker_agreement_id: Some(agr_id),
            buyer_broker_pubkey: Some(buyer_broker.compressed_pubkey()),
            requested_buyer_broker_bps: 200, // 2.00% (within cap!)
            title_fee_bps: 100,              // 1.00%
            inspection_deadline_unix: now + 10 * 86_400,
            appraisal_deadline_unix: now + 15 * 86_400,
            financing_deadline_unix: now + 20 * 86_400,
            closing_deadline_unix: now + 30 * 86_400,
            offer_expires_unix: now + 3 * 86_400,
            buyer_signature: Vec::new(),
        }
        .sign(&buyer)
        .expect("sign offer");
        registry
            .submit_offer(offer, &pv, &wot, now + 100)
            .expect("submit offer");

        // 4. Seller accepts offer into wire-fraud-proof escrow
        let contract_id = id32(0x90);
        let contract = registry
            .accept_offer_into_escrow(
                &listing_id,
                &offer_id,
                contract_id,
                &seller,
                &pv,
                &wot,
                now + 200,
            )
            .expect("accept into escrow");
        assert_eq!(contract.status, MlsContractStatus::UnderContract);
        assert_eq!(
            registry.listing_status(&listing_id),
            Some(MlsListingStatus::PendingUnderContract)
        );
        registry.listing(&listing_id).unwrap().verify().expect("original signed listing stays valid");

        // 5. Contingency signoffs: unauthorized signer, post-deadline, replay, and happy path
        let forged_insp = SignedContingencySignoff::create_signed(
            &seller,
            id32(0xa0),
            contract_id,
            listing_id,
            &pv.vault_id,
            "mainnet",
            ContingencyKind::InspectionCleared,
            id32(0xe1),
            now + 1_000,
        )
        .expect("forged insp");
        assert!(registry
            .record_contingency_signoff(forged_insp, &wot, now + 1_000)
            .is_err());

        let forged_title = SignedContingencySignoff::create_signed(
            &buyer,
            id32(0xa1),
            contract_id,
            listing_id,
            &pv.vault_id,
            "mainnet",
            ContingencyKind::TitleAndLienCleared,
            id32(0xe2),
            now + 1_000,
        )
        .expect("forged title");
        assert!(registry
            .record_contingency_signoff(forged_title, &wot, now + 1_000)
            .is_err());

        let late_insp = SignedContingencySignoff::create_signed(
            &buyer,
            id32(0xa2),
            contract_id,
            listing_id,
            &pv.vault_id,
            "mainnet",
            ContingencyKind::InspectionCleared,
            id32(0xe3),
            now + 10 * 86_400 + 1,
        )
        .expect("late insp");
        assert!(registry
            .record_contingency_signoff(late_insp, &wot, now + 10 * 86_400 + 1)
            .is_err());

        let c1 = SignedContingencySignoff::create_signed(
            &buyer,
            id32(0xb1),
            contract_id,
            listing_id,
            &pv.vault_id,
            "mainnet",
            ContingencyKind::InspectionCleared,
            id32(0xf1),
            now + 5 * 86_400,
        )
        .expect("c1");
        registry
            .record_contingency_signoff(c1, &wot, now + 5 * 86_400)
            .expect("rec c1");

        // Replay of signoff_id 0xb1 -> REJECTED!
        let replay_c2 = SignedContingencySignoff::create_signed(
            &buyer,
            id32(0xb1),
            contract_id,
            listing_id,
            &pv.vault_id,
            "mainnet",
            ContingencyKind::AppraisalCleared,
            id32(0xf2),
            now + 6 * 86_400,
        )
        .expect("replay c2");
        assert!(registry
            .record_contingency_signoff(replay_c2, &wot, now + 6 * 86_400)
            .is_err());

        let c2 = SignedContingencySignoff::create_signed(
            &buyer,
            id32(0xb2),
            contract_id,
            listing_id,
            &pv.vault_id,
            "mainnet",
            ContingencyKind::AppraisalCleared,
            id32(0xf2),
            now + 6 * 86_400,
        )
        .expect("c2");
        registry
            .record_contingency_signoff(c2, &wot, now + 6 * 86_400)
            .expect("rec c2");

        let c3 = SignedContingencySignoff::create_signed(
            &buyer,
            id32(0xb3),
            contract_id,
            listing_id,
            &pv.vault_id,
            "mainnet",
            ContingencyKind::FinancingCleared,
            id32(0xf3),
            now + 7 * 86_400,
        )
        .expect("c3");
        registry
            .record_contingency_signoff(c3, &wot, now + 7 * 86_400)
            .expect("rec c3");

        // Missing 4th contingency -> finalize_mls_closing MUST REJECT without mutating state!
        assert!(registry
            .finalize_mls_closing(
                &contract_id,
                &seller,
                &mut pv,
                &seller_dossier,
                &wot,
                now + 8 * 86_400,
            )
            .is_err());
        assert_eq!(pv.current_controller, seller.compressed_pubkey());

        let c4 = SignedContingencySignoff::create_signed(
            &escrow_arbiter,
            id32(0xb4),
            contract_id,
            listing_id,
            &pv.vault_id,
            "mainnet",
            ContingencyKind::TitleAndLienCleared,
            id32(0xf4),
            now + 8 * 86_400,
        )
        .expect("c4");
        registry
            .record_contingency_signoff(c4, &wot, now + 8 * 86_400)
            .expect("rec c4");

        // Active LegalHold placed mid-escrow -> MUST REJECT without mutating vault or registry!
        let mut pv_with_hold = pv.clone();
        pv_with_hold
            .place_legal_hold(LegalHold {
                hold_id: "mid-escrow-tax-lien".to_string(),
                placed_by: escrow_arbiter.compressed_pubkey(),
                reason: "county tax lien discovered".to_string(),
                placed_unix: now + 9 * 86_400,
            })
            .expect("hold");
        assert!(registry
            .finalize_mls_closing(
                &contract_id,
                &seller,
                &mut pv_with_hold,
                &seller_dossier,
                &wot,
                now + 9 * 86_400,
            )
            .is_err());
        assert_eq!(pv_with_hold.current_controller, seller.compressed_pubkey());
        assert_eq!(
            registry.contract(&contract_id).unwrap().status,
            MlsContractStatus::UnderContract
        );

        // Revoked escrow_arbiter at closing time -> MUST REJECT!
        let wot_revoked_arbiter = setup_revoked_wot(
            &wot_seed,
            escrow_arbiter.compressed_pubkey(),
            WotRole::Arbiter,
        );
        assert!(registry
            .finalize_mls_closing(
                &contract_id,
                &seller,
                &mut pv,
                &seller_dossier,
                &wot_revoked_arbiter,
                now + 9 * 86_400,
            )
            .is_err());
        assert_eq!(pv.current_controller, seller.compressed_pubkey());

        // 6. Atomic Happy-Path Closing!
        let settlement = registry
            .finalize_mls_closing(
                &contract_id,
                &seller,
                &mut pv,
                &seller_dossier,
                &wot,
                now + 10 * 86_400,
            )
            .expect("atomic closing");

        assert_eq!(settlement.offer_price_atomic, 1_200_000_000);
        assert_eq!(settlement.earnest_money_applied_atomic, 36_000_000);
        assert_eq!(settlement.remaining_cash_to_close_atomic, 1_164_000_000);
        assert_eq!(settlement.listing_broker_payout_atomic, 30_000_000);
        assert_eq!(settlement.buyer_broker_payout_atomic, 24_000_000);
        assert_eq!(settlement.title_escrow_fee_atomic, 12_000_000);
        assert_eq!(settlement.seller_net_payout_atomic, 1_134_000_000);
        assert_eq!(settlement.mls_platform_cut_atomic, 0);
        assert_eq!(
            settlement.seller_net_payout_atomic
                + settlement.listing_broker_payout_atomic
                + settlement.buyer_broker_payout_atomic
                + settlement.title_escrow_fee_atomic,
            settlement.offer_price_atomic
        );

        assert_eq!(pv.current_controller, buyer.compressed_pubkey());
        assert!(pv.prior_controllers.contains(&seller.compressed_pubkey()));
        assert_eq!(
            registry.listing_status(&listing_id),
            Some(MlsListingStatus::Closed)
        );
        registry.listing(&listing_id).unwrap().verify().expect("original signed listing stays valid after close");
        assert_eq!(
            registry.contract(&contract_id).unwrap().status,
            MlsContractStatus::Closed
        );

        let buyer_dossier = &settlement.transferred_buyer_dossier;
        assert_eq!(buyer_dossier.owner_pubkey, buyer.compressed_pubkey());
        assert_eq!(buyer_dossier.prior_property_events.len(), 7);
        assert!(buyer_dossier
            .prior_property_events
            .iter()
            .all(|e| e.kind.scope() == DossierRecordScope::PropertyAsset));
    }

    #[test]
    fn max_omni_atomic_fee_math_and_cancel_contract_restore_listing() {
        let seller = key(60);
        let buyer = key(61);
        let lbroker = key(62);
        let bbroker = key(63);
        let arbiter = key(64);
        let now = 1_750_000_000u64;

        let max_contract = MlsEscrowContract {
            contract_id: id32(0xc1),
            listing_id: id32(0xc2),
            offer_id: id32(0xc3),
            property_vault_id: "vault-max-cap".to_string(),
            network: "mainnet".to_string(),
            seller_pubkey: seller.compressed_pubkey(),
            buyer_pubkey: buyer.compressed_pubkey(),
            escrow_arbiter_pubkey: arbiter.compressed_pubkey(),
            listing_broker_pubkey: Some(lbroker.compressed_pubkey()),
            listing_broker_bps: MAX_BROKER_FEE_BPS,
            buyer_broker_pubkey: Some(bbroker.compressed_pubkey()),
            buyer_broker_bps: MAX_BROKER_FEE_BPS,
            title_fee_bps: MAX_TITLE_FEE_BPS,
            offer_price_atomic: PROPERTY_MLS_MAX_OMNI_ATOMIC,
            earnest_money_atomic: 1_000_000_000,
            inspection_deadline_unix: now + 1000,
            appraisal_deadline_unix: now + 2000,
            financing_deadline_unix: now + 3000,
            closing_deadline_unix: now + 4000,
            accepted_at_unix: now,
            status: MlsContractStatus::UnderContract,
            cleared_contingencies: BTreeMap::new(),
        };
        let payouts = MlsClosingEngine::compute_payouts(&max_contract).expect("max payouts");
        assert_eq!(payouts.mls_platform_cut_atomic, 0);
        assert_eq!(
            payouts.seller_net_payout_atomic
                + payouts.listing_broker_payout_atomic
                + payouts.buyer_broker_payout_atomic
                + payouts.title_escrow_fee_atomic,
            PROPERTY_MLS_MAX_OMNI_ATOMIC
        );

        let wot = WotGraph::new();
        let pv = PropertyVault::enroll("vault-cancel-test", seller.compressed_pubkey(), vec![])
            .expect("enroll");
        let mut dossier = PropertyDossier::new(&pv, "signet").expect("dossier");
        let ev = SignedDossierEvent::create_self_attested(
            &seller,
            id32(0xc4),
            &pv.vault_id,
            "signet",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::DeedAndTitle,
            id32(0xc5),
            id32(0xc6),
            0,
            now,
        )
        .expect("ev");
        dossier.append_event(ev, &pv, &wot, now).expect("append");
        let dcan = dossier.seal_l1_dcan_anchor().expect("dcan");

        let mut reg = OpenMlsRegistry::new();
        let lid = id32(0xc7);
        let listing = SignedMlsListing {
            version: PROPERTY_DOSSIER_VERSION,
            listing_id: lid,
            property_vault_id: pv.vault_id.clone(),
            network: "signet".to_string(),
            seller_pubkey: seller.compressed_pubkey(),
            dossier_dcan_root: dossier.merkle_root().expect("root"),
            property_health_score_bps: 5_000,
            parcel_id: "APN-CANCEL-1".to_string(),
            geohash: "9q5c".to_string(),
            living_area_sqft: 1_800,
            bedrooms: 3,
            bathrooms_tenths: 25,
            asking_price_atomic: 300_000_000,
            offered_buyer_broker_bps: 0,
            listing_broker_pubkey: None,
            listing_broker_bps: 0,
            seller_disclosures_digest: id32(0xc8),
            status: MlsListingStatus::Active,
            revision: 1,
            issued_at_unix: now,
            expires_at_unix: now + 30 * 86_400,
            seller_signature: Vec::new(),
        }
        .sign(&seller)
        .expect("sign");
        reg.register_listing(listing, &pv, &dcan, &wot, now)
            .expect("reg");

        let oid = id32(0xc9);
        let offer = SignedMlsOffer {
            version: PROPERTY_DOSSIER_VERSION,
            offer_id: oid,
            listing_id: lid,
            property_vault_id: pv.vault_id.clone(),
            network: "signet".to_string(),
            buyer_pubkey: buyer.compressed_pubkey(),
            escrow_arbiter_pubkey: arbiter.compressed_pubkey(),
            offer_price_atomic: 300_000_000,
            earnest_money_atomic: 10_000_000,
            buyer_broker_agreement_id: None,
            buyer_broker_pubkey: None,
            requested_buyer_broker_bps: 0,
            title_fee_bps: 50,
            inspection_deadline_unix: now + 86_400,
            appraisal_deadline_unix: now + 2 * 86_400,
            financing_deadline_unix: now + 3 * 86_400,
            closing_deadline_unix: now + 5 * 86_400,
            offer_expires_unix: now + 86_400,
            buyer_signature: Vec::new(),
        }
        .sign(&buyer)
        .expect("offer");
        reg.submit_offer(offer, &pv, &wot, now + 10)
            .expect("submit");

        let cid = id32(0xca);
        reg.accept_offer_into_escrow(&lid, &oid, cid, &seller, &pv, &wot, now + 20)
            .expect("accept");
        assert_eq!(
            reg.listing_status(&lid),
            Some(MlsListingStatus::PendingUnderContract)
        );
        reg.listing(&lid).unwrap().verify().expect("original listing verifiable");

        assert!(reg.cancel_contract(&cid, &lbroker, now + 30).is_err());

        reg.cancel_contract(&cid, &buyer, now + 30).expect("cancel");
        assert_eq!(
            reg.contract(&cid).unwrap().status,
            MlsContractStatus::Cancelled
        );
        assert_eq!(reg.listing_status(&lid), Some(MlsListingStatus::Active));
        reg.listing(&lid).unwrap().verify().expect("original listing still verifiable after cancel");
    }

    #[test]
    fn regression_b1_disaster_manifest_rejects_non_controller_owner() {
        let seller = key(101);
        let buyer = key(102);
        let outsider = key(103);
        let recorder = key(104);
        let inspector = key(105);
        let contractor = key(106);
        let guardian = key(107);
        let wot = WotGraph::new();
        let now = 1_760_000_000u64;

        let (mut pv, dossier, trusted) = build_rich_seller_dossier(
            &seller,
            &recorder,
            &inspector,
            &contractor,
            &guardian,
            &wot,
            now,
        );
        let dcan = dossier.seal_l1_dcan_anchor().expect("dcan");
        let manifest = DisasterRecoveryManifest::create_signed(
            &dossier,
            &pv,
            &seller,
            vec![guardian.compressed_pubkey()],
            id32(0xd1),
            &trusted,
            &wot,
            now,
        )
        .expect("manifest");
        manifest.verify(&pv, &dcan, &wot, now + 5).expect("valid before transfer");

        // Transfer vault ownership to buyer: prior owner's manifest MUST now fail verify()!
        pv.transfer_sale(&seller, buyer.compressed_pubkey(), 500_000_000, now + 10)
            .expect("transfer");
        assert!(manifest.verify(&pv, &dcan, &wot, now + 15).is_err());

        // Outsider forging a manifest signed by their own key must also fail verify()!
        let mut forged = manifest.clone();
        forged.owner_pubkey = outsider.compressed_pubkey();
        let fd = forged.signing_digest();
        forged.owner_signature = outsider.sign_ecdsa_der(&fd);
        assert!(forged.verify(&pv, &dcan, &wot, now + 15).is_err());
    }

    #[test]
    fn regression_b2_disaster_manifest_create_rejects_duplicates_bad_network_and_foreign_events() {
        let seller = key(110);
        let outsider = key(111);
        let recorder = key(112);
        let inspector = key(113);
        let contractor = key(114);
        let guardian = key(115);
        let wot = WotGraph::new();
        let now = 1_760_000_000u64;

        let (pv, dossier, trusted) = build_rich_seller_dossier(
            &seller,
            &recorder,
            &inspector,
            &contractor,
            &guardian,
            &wot,
            now,
        );

        // 1. Duplicate event_id across prior_property_events and events (double-count attack) -> REJECT
        let mut dup_dossier = dossier.clone();
        dup_dossier.prior_property_events.push(dossier.events[6].clone()); // RenovationAndUpgrade
        assert!(DisasterRecoveryManifest::create_signed(
            &dup_dossier,
            &pv,
            &seller,
            vec![guardian.compressed_pubkey()],
            id32(0xd2),
            &trusted,
            &wot,
            now,
        )
        .is_err());

        // 2. Unauthorized outsider event injected into prior_property_events -> REJECT
        let foreign_ev = SignedDossierEvent::create_countersigned(
            &outsider,
            &contractor,
            DossierVerifierRole::LicensedContractor,
            id32(0xe1),
            &pv.vault_id,
            "mainnet",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::RenovationAndUpgrade,
            id32(0xe2),
            id32(0xe3),
            900_000_000,
            now - 10,
        )
        .expect("foreign ev");
        let mut foreign_dossier = dossier.clone();
        foreign_dossier.prior_property_events.push(foreign_ev);
        assert!(DisasterRecoveryManifest::create_signed(
            &foreign_dossier,
            &pv,
            &seller,
            vec![guardian.compressed_pubkey()],
            id32(0xd3),
            &trusted,
            &wot,
            now,
        )
        .is_err());

        // 3. Mismatched network on prior event -> REJECT
        let wrong_net_ev = SignedDossierEvent::create_countersigned(
            &seller,
            &contractor,
            DossierVerifierRole::LicensedContractor,
            id32(0xe4),
            &pv.vault_id,
            "signet",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::DeedAndTitle,
            id32(0xe5),
            id32(0xe6),
            0,
            now - 10,
        )
        .expect("wrong net ev");
        let mut bad_net_prior = dossier.clone();
        bad_net_prior.prior_property_events.push(wrong_net_ev);
        assert!(DisasterRecoveryManifest::create_signed(
            &bad_net_prior,
            &pv,
            &seller,
            vec![guardian.compressed_pubkey()],
            id32(0xd4),
            &trusted,
            &wot,
            now,
        )
        .is_err());

        // 4. Unsupported dossier network -> REJECT
        let mut bad_dossier_net = dossier.clone();
        bad_dossier_net.network = "testnet99".to_string();
        assert!(DisasterRecoveryManifest::create_signed(
            &bad_dossier_net,
            &pv,
            &seller,
            vec![guardian.compressed_pubkey()],
            id32(0xd5),
            &trusted,
            &wot,
            now,
        )
        .is_err());

        // 5. prior_property_events exceeding MAX_DOSSIER_EVENTS_PER_VAULT -> REJECT
        let mut oversized = dossier.clone();
        oversized.prior_property_events =
            vec![dossier.events[1].clone(); MAX_DOSSIER_EVENTS_PER_VAULT + 1];
        assert!(DisasterRecoveryManifest::create_signed(
            &oversized,
            &pv,
            &seller,
            vec![guardian.compressed_pubkey()],
            id32(0xd6),
            &trusted,
            &wot,
            now,
        )
        .is_err());
    }

    #[test]
    fn regression_b3_health_report_enforces_chain_dedup_network_and_controllers() {
        let seller = key(120);
        let outsider = key(121);
        let recorder = key(122);
        let inspector = key(123);
        let contractor = key(124);
        let guardian = key(125);
        let wot = WotGraph::new();
        let now = 1_760_000_000u64;

        let (pv, dossier, trusted) = build_rich_seller_dossier(
            &seller,
            &recorder,
            &inspector,
            &contractor,
            &guardian,
            &wot,
            now,
        );

        // 1. Invalid dossier network -> REJECT
        let mut bad_net = dossier.clone();
        bad_net.network = "evilnet".to_string();
        assert!(compute_property_health_report(&bad_net, &pv, &trusted, &wot).is_err());

        // 2. Corrupted events chain (dropped genesis event -> seq gap) -> REJECT
        let mut broken_chain = dossier.clone();
        broken_chain.events.remove(0);
        assert!(compute_property_health_report(&broken_chain, &pv, &trusted, &wot).is_err());

        // 3. Duplicate event_id across prior_property_events and events -> REJECT
        let mut dup_events = dossier.clone();
        dup_events.prior_property_events.push(dossier.events[4].clone());
        assert!(compute_property_health_report(&dup_events, &pv, &trusted, &wot).is_err());

        // 4. Unauthorized outsider event in prior_property_events -> REJECT
        let outsider_ev = SignedDossierEvent::create_countersigned(
            &outsider,
            &inspector,
            DossierVerifierRole::LicensedInspector,
            id32(0xef),
            &pv.vault_id,
            "mainnet",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::PermitAndInspection,
            id32(0xf0),
            id32(0xf1),
            0,
            now - 10,
        )
        .expect("outsider ev");
        let mut bad_owner = dossier.clone();
        bad_owner.prior_property_events.push(outsider_ev);
        assert!(compute_property_health_report(&bad_owner, &pv, &trusted, &wot).is_err());

        // 5. Mismatched network in prior_property_events -> REJECT
        let wrong_net_ev = SignedDossierEvent::create_countersigned(
            &seller,
            &inspector,
            DossierVerifierRole::LicensedInspector,
            id32(0xf2),
            &pv.vault_id,
            "regtest",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::PermitAndInspection,
            id32(0xf3),
            id32(0xf4),
            0,
            now - 10,
        )
        .expect("wrong net ev");
        let mut bad_prior_net = dossier.clone();
        bad_prior_net.prior_property_events.push(wrong_net_ev);
        assert!(compute_property_health_report(&bad_prior_net, &pv, &trusted, &wot).is_err());

        // 6. Oversized prior_property_events -> REJECT
        let mut oversized = dossier.clone();
        oversized.prior_property_events =
            vec![dossier.events[1].clone(); MAX_DOSSIER_EVENTS_PER_VAULT + 1];
        assert!(compute_property_health_report(&oversized, &pv, &trusted, &wot).is_err());
    }

    #[test]
    fn regression_b4_transfer_property_dossier_rejects_bad_lineage_duplicates_and_foreign_prior() {
        let seller = key(130);
        let buyer = key(131);
        let outsider = key(132);
        let recorder = key(133);
        let inspector = key(134);
        let contractor = key(135);
        let guardian = key(136);
        let wot = WotGraph::new();
        let now = 1_760_000_000u64;

        let (mut pv, dossier, _trusted) = build_rich_seller_dossier(
            &seller,
            &recorder,
            &inspector,
            &contractor,
            &guardian,
            &wot,
            now,
        );
        pv.transfer_sale(&seller, buyer.compressed_pubkey(), 750_000_000, now)
            .expect("transfer");

        // 1. All-zero lineage_parent_root -> REJECT
        let mut zero_lineage = dossier.clone();
        zero_lineage.lineage_parent_root = Some([0u8; 32]);
        assert!(
            transfer_property_dossier(&zero_lineage, &pv, buyer.compressed_pubkey(), now).is_err()
        );

        // 2. Invalid network -> REJECT
        let mut bad_net = dossier.clone();
        bad_net.network = "badnet".to_string();
        assert!(transfer_property_dossier(&bad_net, &pv, buyer.compressed_pubkey(), now).is_err());

        // 3. Duplicate event_id across prior_property_events and events -> REJECT
        let mut dup = dossier.clone();
        dup.prior_property_events.push(dossier.events[1].clone());
        assert!(transfer_property_dossier(&dup, &pv, buyer.compressed_pubkey(), now).is_err());

        // 4. Outsider-signed event in prior_property_events -> REJECT
        let outsider_ev = SignedDossierEvent::create_countersigned(
            &outsider,
            &recorder,
            DossierVerifierRole::CountyRecorder,
            id32(0xd8),
            &pv.vault_id,
            "mainnet",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::DeedAndTitle,
            id32(0xd9),
            id32(0xda),
            0,
            now - 10,
        )
        .expect("outsider ev");
        let mut bad_prior_owner = dossier.clone();
        bad_prior_owner.prior_property_events.push(outsider_ev);
        assert!(
            transfer_property_dossier(&bad_prior_owner, &pv, buyer.compressed_pubkey(), now)
                .is_err()
        );

        // 5. Buyer-signed (current controller, NOT prior_controller) event smuggled in prior_property_events -> REJECT
        let buyer_ev = SignedDossierEvent::create_countersigned(
            &buyer,
            &recorder,
            DossierVerifierRole::CountyRecorder,
            id32(0xdb),
            &pv.vault_id,
            "mainnet",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::DeedAndTitle,
            id32(0xdc),
            id32(0xdd),
            0,
            now - 10,
        )
        .expect("buyer ev");
        let mut buyer_prior = dossier.clone();
        buyer_prior.prior_property_events.push(buyer_ev);
        assert!(
            transfer_property_dossier(&buyer_prior, &pv, buyer.compressed_pubkey(), now).is_err()
        );

        // 6. Oversized prior_property_events -> REJECT
        let mut oversized = dossier.clone();
        oversized.prior_property_events =
            vec![dossier.events[1].clone(); MAX_DOSSIER_EVENTS_PER_VAULT + 1];
        assert!(
            transfer_property_dossier(&oversized, &pv, buyer.compressed_pubkey(), now).is_err()
        );
    }

    #[test]
    fn regression_b5_b6_b8_closing_dossier_pin_offer_replay_and_immutable_listing() {
        let seller = key(140);
        let buyer = key(141);
        let arbiter = key(142);
        let recorder = key(143);
        let inspector = key(144);
        let contractor = key(145);
        let guardian = key(146);
        let wot = WotGraph::new();
        let now = 1_760_000_000u64;

        let (mut pv, seller_dossier, _trusted) = build_rich_seller_dossier(
            &seller,
            &recorder,
            &inspector,
            &contractor,
            &guardian,
            &wot,
            now,
        );
        let dcan = seller_dossier.seal_l1_dcan_anchor().expect("dcan");
        let mut reg = OpenMlsRegistry::new();

        // B8: initial revision != 1 MUST be rejected by register_listing!
        let bad_rev_listing = SignedMlsListing {
            version: PROPERTY_DOSSIER_VERSION,
            listing_id: id32(0x11),
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            seller_pubkey: seller.compressed_pubkey(),
            dossier_dcan_root: seller_dossier.merkle_root().expect("root"),
            property_health_score_bps: 10_000,
            parcel_id: "APN-B8-1".to_string(),
            geohash: "9q5c7k".to_string(),
            living_area_sqft: 2_000,
            bedrooms: 3,
            bathrooms_tenths: 25,
            asking_price_atomic: 600_000_000,
            offered_buyer_broker_bps: 0,
            listing_broker_pubkey: None,
            listing_broker_bps: 0,
            seller_disclosures_digest: id32(0x12),
            status: MlsListingStatus::Active,
            revision: 2, // non-1 initial revision!
            issued_at_unix: now,
            expires_at_unix: now + 60 * 86_400,
            seller_signature: Vec::new(),
        }
        .sign(&seller)
        .expect("sign");
        assert!(reg
            .register_listing(bad_rev_listing, &pv, &dcan, &wot, now)
            .is_err());

        // Register valid ComingSoon listing (rev 1)
        let lid = id32(0x13);
        let listing = SignedMlsListing {
            version: PROPERTY_DOSSIER_VERSION,
            listing_id: lid,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            seller_pubkey: seller.compressed_pubkey(),
            dossier_dcan_root: seller_dossier.merkle_root().expect("root"),
            property_health_score_bps: 10_000,
            parcel_id: "APN-B8-2".to_string(),
            geohash: "9q5c7k".to_string(),
            living_area_sqft: 2_000,
            bedrooms: 3,
            bathrooms_tenths: 25,
            asking_price_atomic: 600_000_000,
            offered_buyer_broker_bps: 0,
            listing_broker_pubkey: None,
            listing_broker_bps: 0,
            seller_disclosures_digest: id32(0x14),
            status: MlsListingStatus::ComingSoon,
            revision: 1,
            issued_at_unix: now,
            expires_at_unix: now + 60 * 86_400,
            seller_signature: Vec::new(),
        }
        .sign(&seller)
        .expect("sign");
        reg.register_listing(listing, &pv, &dcan, &wot, now)
            .expect("reg");
        let anchor_rev1 = reg.seal_mls_l1_dcan_anchor().expect("anchor 1");

        // Update ComingSoon -> Active (rev 2)
        let upd = SignedMlsListingStatusUpdate::create_signed(
            &seller,
            lid,
            &pv.vault_id,
            "mainnet",
            MlsListingStatus::Active,
            2,
            now + 10,
        )
        .expect("upd");
        reg.apply_status_update(upd, &wot, now + 10).expect("apply");
        assert_eq!(reg.listing_status(&lid), Some(MlsListingStatus::Active));
        assert_eq!(reg.listing_revision(&lid), Some(2));
        // Original SignedMlsListing MUST remain cryptographically verifiable!
        reg.listing(&lid).unwrap().verify().expect("immutable verify");
        // L1 DCAN anchor MUST change when status/revision changes!
        let anchor_rev2 = reg.seal_mls_l1_dcan_anchor().expect("anchor 2");
        assert_ne!(anchor_rev1, anchor_rev2);

        // Submit offer #1, accept, then cancel -> B6: offer #1 MUST NOT be replayable or re-submittable!
        let oid1 = id32(0x21);
        let offer1 = SignedMlsOffer {
            version: PROPERTY_DOSSIER_VERSION,
            offer_id: oid1,
            listing_id: lid,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            buyer_pubkey: buyer.compressed_pubkey(),
            escrow_arbiter_pubkey: arbiter.compressed_pubkey(),
            offer_price_atomic: 600_000_000,
            earnest_money_atomic: 20_000_000,
            buyer_broker_agreement_id: None,
            buyer_broker_pubkey: None,
            requested_buyer_broker_bps: 0,
            title_fee_bps: 50,
            inspection_deadline_unix: now + 5 * 86_400,
            appraisal_deadline_unix: now + 6 * 86_400,
            financing_deadline_unix: now + 7 * 86_400,
            closing_deadline_unix: now + 10 * 86_400,
            offer_expires_unix: now + 3 * 86_400,
            buyer_signature: Vec::new(),
        }
        .sign(&buyer)
        .expect("offer1");
        reg.submit_offer(offer1.clone(), &pv, &wot, now + 20)
            .expect("submit 1");
        let cid1 = id32(0x22);
        reg.accept_offer_into_escrow(&lid, &oid1, cid1, &seller, &pv, &wot, now + 30)
            .expect("accept 1");
        reg.cancel_contract(&cid1, &buyer, now + 40).expect("cancel 1");
        assert_eq!(reg.listing_status(&lid), Some(MlsListingStatus::Active));
        assert_eq!(reg.listing_revision(&lid), Some(4));
        reg.listing(&lid).unwrap().verify().expect("still valid after cancel");

        // B6: Re-accepting cancelled offer_id MUST fail!
        assert!(reg
            .accept_offer_into_escrow(&lid, &oid1, id32(0x23), &seller, &pv, &wot, now + 50)
            .is_err());
        // B6: Re-submitting the consumed offer_id MUST fail!
        assert!(reg.submit_offer(offer1, &pv, &wot, now + 50).is_err());

        // Submit fresh offer #2 and clear all 4 contingencies
        let oid2 = id32(0x24);
        let offer2 = SignedMlsOffer {
            version: PROPERTY_DOSSIER_VERSION,
            offer_id: oid2,
            listing_id: lid,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            buyer_pubkey: buyer.compressed_pubkey(),
            escrow_arbiter_pubkey: arbiter.compressed_pubkey(),
            offer_price_atomic: 600_000_000,
            earnest_money_atomic: 20_000_000,
            buyer_broker_agreement_id: None,
            buyer_broker_pubkey: None,
            requested_buyer_broker_bps: 0,
            title_fee_bps: 50,
            inspection_deadline_unix: now + 5 * 86_400,
            appraisal_deadline_unix: now + 6 * 86_400,
            financing_deadline_unix: now + 7 * 86_400,
            closing_deadline_unix: now + 10 * 86_400,
            offer_expires_unix: now + 3 * 86_400,
            buyer_signature: Vec::new(),
        }
        .sign(&buyer)
        .expect("offer2");
        reg.submit_offer(offer2, &pv, &wot, now + 60)
            .expect("submit 2");
        let cid2 = id32(0x25);
        reg.accept_offer_into_escrow(&lid, &oid2, cid2, &seller, &pv, &wot, now + 70)
            .expect("accept 2");

        for (idx, (signer, kind)) in [
            (&buyer, ContingencyKind::InspectionCleared),
            (&buyer, ContingencyKind::AppraisalCleared),
            (&buyer, ContingencyKind::FinancingCleared),
            (&arbiter, ContingencyKind::TitleAndLienCleared),
        ]
        .into_iter()
        .enumerate()
        {
            let s = SignedContingencySignoff::create_signed(
                signer,
                id32(0x30 + idx as u8),
                cid2,
                lid,
                &pv.vault_id,
                "mainnet",
                kind,
                id32(0x40 + idx as u8),
                now + 1_000 + idx as u64,
            )
            .expect("signoff");
            reg.record_contingency_signoff(s, &wot, now + 1_000 + idx as u64)
                .expect("record");
        }

        // B5: Seller swaps in an EMPTY dossier at closing -> MUST REJECT without mutating state!
        let empty_dossier = PropertyDossier::new(&pv, "mainnet").expect("empty");
        assert!(reg
            .finalize_mls_closing(&cid2, &seller, &mut pv, &empty_dossier, &wot, now + 2_000)
            .is_err());
        assert_eq!(pv.current_controller, seller.compressed_pubkey());

        // B5: Seller swaps in a non-empty dossier with a DIFFERENT Merkle root -> MUST REJECT!
        let mut stripped_dossier = seller_dossier.clone();
        stripped_dossier.events.truncate(2);
        assert!(reg
            .finalize_mls_closing(&cid2, &seller, &mut pv, &stripped_dossier, &wot, now + 2_000)
            .is_err());
        assert_eq!(pv.current_controller, seller.compressed_pubkey());

        // NB-2: Closing before accepted_at_unix -> MUST REJECT!
        assert!(reg
            .finalize_mls_closing(&cid2, &seller, &mut pv, &seller_dossier, &wot, now + 69)
            .is_err());

        // Valid closing succeeds!
        reg.finalize_mls_closing(&cid2, &seller, &mut pv, &seller_dossier, &wot, now + 2_000)
            .expect("valid closing");
        assert_eq!(pv.current_controller, buyer.compressed_pubkey());
        assert_eq!(reg.listing_status(&lid), Some(MlsListingStatus::Closed));
        assert_eq!(reg.listing_revision(&lid), Some(6));
        reg.listing(&lid).unwrap().verify().expect("still valid after close");

        // Double-closing replay on an already-Closed contract MUST fail!
        assert!(reg
            .finalize_mls_closing(&cid2, &seller, &mut pv, &seller_dossier, &wot, now + 2_001)
            .is_err());

        // B8: Revision overflow (u64::MAX) via apply_status_update -> accept_offer_into_escrow fails cleanly!
        let pv_ov = PropertyVault::enroll("vault-rev-overflow", seller.compressed_pubkey(), vec![])
            .expect("pv_ov");
        let mut d_ov = PropertyDossier::new(&pv_ov, "mainnet").expect("d_ov");
        let ev_ov = SignedDossierEvent::create_self_attested(
            &seller,
            id32(0x7a),
            &pv_ov.vault_id,
            "mainnet",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::DeedAndTitle,
            id32(0x7b),
            id32(0x7c),
            0,
            now,
        )
        .expect("ev_ov");
        d_ov.append_event(ev_ov, &pv_ov, &wot, now).expect("app");
        let dcan_ov = d_ov.seal_l1_dcan_anchor().expect("dcan_ov");
        let lid_ov = id32(0x7d);
        let list_ov = SignedMlsListing {
            version: PROPERTY_DOSSIER_VERSION,
            listing_id: lid_ov,
            property_vault_id: pv_ov.vault_id.clone(),
            network: "mainnet".to_string(),
            seller_pubkey: seller.compressed_pubkey(),
            dossier_dcan_root: d_ov.merkle_root().expect("rt"),
            property_health_score_bps: 5_000,
            parcel_id: "APN-OV".to_string(),
            geohash: "9q5c7k".to_string(),
            living_area_sqft: 1_200,
            bedrooms: 2,
            bathrooms_tenths: 10,
            asking_price_atomic: 200_000_000,
            offered_buyer_broker_bps: 0,
            listing_broker_pubkey: None,
            listing_broker_bps: 0,
            seller_disclosures_digest: id32(0x7e),
            status: MlsListingStatus::ComingSoon,
            revision: 1,
            issued_at_unix: now,
            expires_at_unix: now + 30 * 86_400,
            seller_signature: Vec::new(),
        }
        .sign(&seller)
        .expect("sign");
        reg.register_listing(list_ov, &pv_ov, &dcan_ov, &wot, now)
            .expect("reg ov");
        let max_upd = SignedMlsListingStatusUpdate::create_signed(
            &seller,
            lid_ov,
            &pv_ov.vault_id,
            "mainnet",
            MlsListingStatus::Active,
            u64::MAX,
            now + 5,
        )
        .expect("max_upd");
        reg.apply_status_update(max_upd, &wot, now + 5)
            .expect("apply max");
        let oid_ov = id32(0x7f);
        let offer_ov = SignedMlsOffer {
            version: PROPERTY_DOSSIER_VERSION,
            offer_id: oid_ov,
            listing_id: lid_ov,
            property_vault_id: pv_ov.vault_id.clone(),
            network: "mainnet".to_string(),
            buyer_pubkey: buyer.compressed_pubkey(),
            escrow_arbiter_pubkey: arbiter.compressed_pubkey(),
            offer_price_atomic: 200_000_000,
            earnest_money_atomic: 10_000_000,
            buyer_broker_agreement_id: None,
            buyer_broker_pubkey: None,
            requested_buyer_broker_bps: 0,
            title_fee_bps: 50,
            inspection_deadline_unix: now + 86_400,
            appraisal_deadline_unix: now + 2 * 86_400,
            financing_deadline_unix: now + 3 * 86_400,
            closing_deadline_unix: now + 5 * 86_400,
            offer_expires_unix: now + 86_400,
            buyer_signature: Vec::new(),
        }
        .sign(&buyer)
        .expect("offer_ov");
        reg.submit_offer(offer_ov, &pv_ov, &wot, now + 10)
            .expect("submit ov");
        assert!(reg
            .accept_offer_into_escrow(&lid_ov, &oid_ov, id32(0x88), &seller, &pv_ov, &wot, now + 15)
            .is_err());
    }

    #[test]
    fn regression_b7_and_nb2_verify_all_contingencies_kind_dup_and_timestamp() {
        let seller = key(150);
        let buyer = key(151);
        let arbiter = key(152);
        let now = 1_760_000_000u64;
        let cid = id32(0x51);
        let lid = id32(0x52);

        let make_contract = || MlsEscrowContract {
            contract_id: cid,
            listing_id: lid,
            offer_id: id32(0x53),
            property_vault_id: "vault-b7".to_string(),
            network: "mainnet".to_string(),
            seller_pubkey: seller.compressed_pubkey(),
            buyer_pubkey: buyer.compressed_pubkey(),
            escrow_arbiter_pubkey: arbiter.compressed_pubkey(),
            listing_broker_pubkey: None,
            listing_broker_bps: 0,
            buyer_broker_pubkey: None,
            buyer_broker_bps: 0,
            title_fee_bps: 50,
            offer_price_atomic: 500_000_000,
            earnest_money_atomic: 25_000_000,
            inspection_deadline_unix: now + 5 * 86_400,
            appraisal_deadline_unix: now + 6 * 86_400,
            financing_deadline_unix: now + 7 * 86_400,
            closing_deadline_unix: now + 10 * 86_400,
            accepted_at_unix: now + 100,
            status: MlsContractStatus::UnderContract,
            cleared_contingencies: BTreeMap::new(),
        };

        let s_insp = SignedContingencySignoff::create_signed(
            &buyer,
            id32(0x61),
            cid,
            lid,
            "vault-b7",
            "mainnet",
            ContingencyKind::InspectionCleared,
            id32(0x71),
            now + 200,
        )
        .expect("insp");
        let s_appr = SignedContingencySignoff::create_signed(
            &buyer,
            id32(0x62),
            cid,
            lid,
            "vault-b7",
            "mainnet",
            ContingencyKind::AppraisalCleared,
            id32(0x72),
            now + 201,
        )
        .expect("appr");
        let s_fin = SignedContingencySignoff::create_signed(
            &buyer,
            id32(0x63),
            cid,
            lid,
            "vault-b7",
            "mainnet",
            ContingencyKind::FinancingCleared,
            id32(0x73),
            now + 202,
        )
        .expect("fin");
        let s_title = SignedContingencySignoff::create_signed(
            &arbiter,
            id32(0x64),
            cid,
            lid,
            "vault-b7",
            "mainnet",
            ContingencyKind::TitleAndLienCleared,
            id32(0x74),
            now + 203,
        )
        .expect("title");

        // 1. B7 kind mismatch: InspectionCleared signoff placed under AppraisalCleared key -> REJECT!
        let mut mismatch = make_contract();
        mismatch
            .cleared_contingencies
            .insert(ContingencyKind::InspectionCleared, s_insp.clone());
        mismatch
            .cleared_contingencies
            .insert(ContingencyKind::AppraisalCleared, s_insp.clone());
        mismatch
            .cleared_contingencies
            .insert(ContingencyKind::FinancingCleared, s_fin.clone());
        mismatch
            .cleared_contingencies
            .insert(ContingencyKind::TitleAndLienCleared, s_title.clone());
        assert!(MlsClosingEngine::verify_all_contingencies(&mismatch).is_err());

        // 2. B7 duplicate signoff_id across two distinct contingency kinds -> REJECT!
        let s_appr_dup_id = SignedContingencySignoff::create_signed(
            &buyer,
            id32(0x61), // same signoff_id as s_insp!
            cid,
            lid,
            "vault-b7",
            "mainnet",
            ContingencyKind::AppraisalCleared,
            id32(0x72),
            now + 201,
        )
        .expect("appr dup");
        let mut dup_id = make_contract();
        dup_id
            .cleared_contingencies
            .insert(ContingencyKind::InspectionCleared, s_insp.clone());
        dup_id
            .cleared_contingencies
            .insert(ContingencyKind::AppraisalCleared, s_appr_dup_id);
        dup_id
            .cleared_contingencies
            .insert(ContingencyKind::FinancingCleared, s_fin.clone());
        dup_id
            .cleared_contingencies
            .insert(ContingencyKind::TitleAndLienCleared, s_title.clone());
        assert!(MlsClosingEngine::verify_all_contingencies(&dup_id).is_err());

        // 3. NB-2 pre-dated signoff (signed_at_unix < accepted_at_unix) -> REJECT!
        let s_predated = SignedContingencySignoff::create_signed(
            &buyer,
            id32(0x65),
            cid,
            lid,
            "vault-b7",
            "mainnet",
            ContingencyKind::InspectionCleared,
            id32(0x71),
            now + 99, // < accepted_at_unix (now + 100)!
        )
        .expect("predated");
        let mut predated = make_contract();
        predated
            .cleared_contingencies
            .insert(ContingencyKind::InspectionCleared, s_predated);
        predated
            .cleared_contingencies
            .insert(ContingencyKind::AppraisalCleared, s_appr);
        predated
            .cleared_contingencies
            .insert(ContingencyKind::FinancingCleared, s_fin);
        predated
            .cleared_contingencies
            .insert(ContingencyKind::TitleAndLienCleared, s_title);
        assert!(MlsClosingEngine::verify_all_contingencies(&predated).is_err());
    }

    #[test]
    fn regression_b9_and_nb4_role_collision_deadlines_and_ttl_bounds() {
        let seller = key(160);
        let buyer = key(161);
        let listing_broker = key(162);
        let arbiter = key(163);
        let visitor = key(164);
        let wot = WotGraph::new();
        let now = 1_760_000_000u64;

        let pv = PropertyVault::enroll("vault-b9", seller.compressed_pubkey(), vec![])
            .expect("enroll");
        let mut dossier = PropertyDossier::new(&pv, "mainnet").expect("dossier");
        let ev = SignedDossierEvent::create_self_attested(
            &seller,
            id32(0x91),
            &pv.vault_id,
            "mainnet",
            1,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::DeedAndTitle,
            id32(0x92),
            id32(0x93),
            0,
            now,
        )
        .expect("ev");
        dossier.append_event(ev, &pv, &wot, now).expect("append");
        let dcan = dossier.seal_l1_dcan_anchor().expect("dcan");

        let mut reg = OpenMlsRegistry::new();
        let lid = id32(0x94);
        let listing = SignedMlsListing {
            version: PROPERTY_DOSSIER_VERSION,
            listing_id: lid,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            seller_pubkey: seller.compressed_pubkey(),
            dossier_dcan_root: dossier.merkle_root().expect("root"),
            property_health_score_bps: 5_000,
            parcel_id: "APN-B9".to_string(),
            geohash: "9q5c7k".to_string(),
            living_area_sqft: 2_000,
            bedrooms: 3,
            bathrooms_tenths: 20,
            asking_price_atomic: 400_000_000,
            offered_buyer_broker_bps: 200,
            listing_broker_pubkey: Some(listing_broker.compressed_pubkey()),
            listing_broker_bps: 200,
            seller_disclosures_digest: id32(0x95),
            status: MlsListingStatus::Active,
            revision: 1,
            issued_at_unix: now,
            expires_at_unix: now + 5 * 86_400, // 5 days
            seller_signature: Vec::new(),
        }
        .sign(&seller)
        .expect("listing");
        reg.register_listing(listing, &pv, &dcan, &wot, now)
            .expect("reg");

        // B9-1: Listing broker self-dealing (buyer == listing_broker) -> REJECT in submit_offer!
        let self_deal_offer = SignedMlsOffer {
            version: PROPERTY_DOSSIER_VERSION,
            offer_id: id32(0x96),
            listing_id: lid,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            buyer_pubkey: listing_broker.compressed_pubkey(),
            escrow_arbiter_pubkey: arbiter.compressed_pubkey(),
            offer_price_atomic: 400_000_000,
            earnest_money_atomic: 10_000_000,
            buyer_broker_agreement_id: None,
            buyer_broker_pubkey: None,
            requested_buyer_broker_bps: 0,
            title_fee_bps: 50,
            inspection_deadline_unix: now + 2 * 86_400,
            appraisal_deadline_unix: now + 3 * 86_400,
            financing_deadline_unix: now + 4 * 86_400,
            closing_deadline_unix: now + 5 * 86_400,
            offer_expires_unix: now + 86_400,
            buyer_signature: Vec::new(),
        }
        .sign(&listing_broker)
        .expect("sign self deal");
        assert!(reg
            .submit_offer(self_deal_offer, &pv, &wot, now + 10)
            .is_err());

        // B9-2: Showing pass expires after listing expires_at_unix -> REJECT!
        let over_listing_pass = SignedShowingPass::create_signed(
            &listing_broker,
            id32(0x97),
            lid,
            &pv.vault_id,
            "mainnet",
            visitor.compressed_pubkey(),
            now,
            now + 6 * 86_400, // <= 7d pass cap, but > 5d listing expires_at_unix!
        )
        .expect("pass");
        assert!(reg
            .issue_showing_pass(over_listing_pass, &wot, now + 10)
            .is_err());

        // B9-3: Offer with already-expired inspection_deadline_unix -> REJECT in submit_offer!
        let expired_insp = SignedMlsOffer {
            version: PROPERTY_DOSSIER_VERSION,
            offer_id: id32(0x98),
            listing_id: lid,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            buyer_pubkey: buyer.compressed_pubkey(),
            escrow_arbiter_pubkey: arbiter.compressed_pubkey(),
            offer_price_atomic: 400_000_000,
            earnest_money_atomic: 10_000_000,
            buyer_broker_agreement_id: None,
            buyer_broker_pubkey: None,
            requested_buyer_broker_bps: 0,
            title_fee_bps: 50,
            inspection_deadline_unix: now + 50, // < submit now_unix (now + 100)!
            appraisal_deadline_unix: now + 3 * 86_400,
            financing_deadline_unix: now + 4 * 86_400,
            closing_deadline_unix: now + 5 * 86_400,
            offer_expires_unix: now + 86_400,
            buyer_signature: Vec::new(),
        }
        .sign(&buyer)
        .expect("exp insp");
        assert!(reg.submit_offer(expired_insp, &pv, &wot, now + 100).is_err());

        // B9-4: Offer valid at submit_offer, but inspection_deadline passes before accept_offer_into_escrow -> REJECT!
        let oid_race = id32(0x99);
        let race_offer = SignedMlsOffer {
            version: PROPERTY_DOSSIER_VERSION,
            offer_id: oid_race,
            listing_id: lid,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            buyer_pubkey: buyer.compressed_pubkey(),
            escrow_arbiter_pubkey: arbiter.compressed_pubkey(),
            offer_price_atomic: 400_000_000,
            earnest_money_atomic: 10_000_000,
            buyer_broker_agreement_id: None,
            buyer_broker_pubkey: None,
            requested_buyer_broker_bps: 0,
            title_fee_bps: 50,
            inspection_deadline_unix: now + 500,
            appraisal_deadline_unix: now + 3 * 86_400,
            financing_deadline_unix: now + 4 * 86_400,
            closing_deadline_unix: now + 5 * 86_400,
            offer_expires_unix: now + 2 * 86_400,
            buyer_signature: Vec::new(),
        }
        .sign(&buyer)
        .expect("race offer");
        reg.submit_offer(race_offer, &pv, &wot, now + 100)
            .expect("submit ok at +100");
        assert!(reg
            .accept_offer_into_escrow(&lid, &oid_race, id32(0x9a), &seller, &pv, &wot, now + 600)
            .is_err());

        // NB-4: Offer TTL exceeding MAX_MLS_LISTING_TTL_SECS -> REJECT!
        let huge_ttl_offer = SignedMlsOffer {
            version: PROPERTY_DOSSIER_VERSION,
            offer_id: id32(0x9b),
            listing_id: lid,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            buyer_pubkey: buyer.compressed_pubkey(),
            escrow_arbiter_pubkey: arbiter.compressed_pubkey(),
            offer_price_atomic: 400_000_000,
            earnest_money_atomic: 10_000_000,
            buyer_broker_agreement_id: None,
            buyer_broker_pubkey: None,
            requested_buyer_broker_bps: 0,
            title_fee_bps: 50,
            inspection_deadline_unix: now + 10 * 86_400,
            appraisal_deadline_unix: now + 15 * 86_400,
            financing_deadline_unix: now + 20 * 86_400,
            closing_deadline_unix: now + MAX_MLS_LISTING_TTL_SECS + 1_000,
            offer_expires_unix: now + 86_400,
            buyer_signature: Vec::new(),
        }
        .sign(&buyer)
        .expect("huge ttl");
        assert!(reg
            .submit_offer(huge_ttl_offer, &pv, &wot, now + 100)
            .is_err());

        // NB-2: record_contingency_signoff predating contract.accepted_at_unix -> REJECT!
        let oid_ok = id32(0x9c);
        let ok_offer = SignedMlsOffer {
            version: PROPERTY_DOSSIER_VERSION,
            offer_id: oid_ok,
            listing_id: lid,
            property_vault_id: pv.vault_id.clone(),
            network: "mainnet".to_string(),
            buyer_pubkey: buyer.compressed_pubkey(),
            escrow_arbiter_pubkey: arbiter.compressed_pubkey(),
            offer_price_atomic: 400_000_000,
            earnest_money_atomic: 10_000_000,
            buyer_broker_agreement_id: None,
            buyer_broker_pubkey: None,
            requested_buyer_broker_bps: 0,
            title_fee_bps: 50,
            inspection_deadline_unix: now + 2 * 86_400,
            appraisal_deadline_unix: now + 3 * 86_400,
            financing_deadline_unix: now + 4 * 86_400,
            closing_deadline_unix: now + 5 * 86_400,
            offer_expires_unix: now + 86_400,
            buyer_signature: Vec::new(),
        }
        .sign(&buyer)
        .expect("ok offer");
        reg.submit_offer(ok_offer, &pv, &wot, now + 100)
            .expect("submit ok");
        let cid_ok = id32(0x9d);
        reg.accept_offer_into_escrow(&lid, &oid_ok, cid_ok, &seller, &pv, &wot, now + 200)
            .expect("accept ok");
        let predated_signoff = SignedContingencySignoff::create_signed(
            &buyer,
            id32(0x9e),
            cid_ok,
            lid,
            &pv.vault_id,
            "mainnet",
            ContingencyKind::InspectionCleared,
            id32(0x9f),
            now + 199, // predates accepted_at_unix (now + 200)!
        )
        .expect("predated");
        assert!(reg
            .record_contingency_signoff(predated_signoff, &wot, now + 250)
            .is_err());
    }

    #[test]
    fn regression_nb3_nb5_and_underwriting_revoked_untrusted_self_attested() {
        let owner = key(170);
        let recorder = key(171);
        let untrusted_verifier = key(172);
        let audience = key(173);
        let wot_seed = key(174);
        let wot = WotGraph::new();
        let now = 1_760_000_000u64;

        let pv = PropertyVault::enroll("vault-uw-neg", owner.compressed_pubkey(), vec![])
            .expect("enroll");
        let mut dossier = PropertyDossier::new(&pv, "mainnet").expect("dossier");

        // NB-3: seq == 1 with non-zero prev_chain_hash -> REJECT!
        assert!(SignedDossierEvent::create_self_attested(
            &owner,
            id32(0x11),
            &pv.vault_id,
            "mainnet",
            1,
            [0xaa; 32],
            DossierEventKind::DeedAndTitle,
            id32(0x12),
            id32(0x13),
            0,
            now - 50,
        )
        .is_err());

        // NB-3: seq == 2 with all-zero genesis prev_chain_hash -> REJECT!
        assert!(SignedDossierEvent::create_self_attested(
            &owner,
            id32(0x14),
            &pv.vault_id,
            "mainnet",
            2,
            PROPERTY_DOSSIER_GENESIS_CHAIN_HASH,
            DossierEventKind::DeedAndTitle,
            id32(0x15),
            id32(0x16),
            0,
            now - 40,
        )
        .is_err());

        // Event 0: self-attested PropertyAsset
        let ev_self = SignedDossierEvent::create_self_attested(
            &owner,
            id32(0x21),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::DeedAndTitle,
            id32(0x22),
            id32(0x23),
            0,
            now - 30,
        )
        .expect("ev_self");
        dossier.append_event(ev_self, &pv, &wot, now).expect("app 0");

        // Event 1: countersigned by trusted recorder
        let ev_trusted = SignedDossierEvent::create_countersigned(
            &owner,
            &recorder,
            DossierVerifierRole::CountyRecorder,
            id32(0x24),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::SurveyAndParcel,
            id32(0x25),
            id32(0x26),
            0,
            now - 20,
        )
        .expect("ev_trusted");
        dossier
            .append_event(ev_trusted, &pv, &wot, now)
            .expect("app 1");

        // Event 2: countersigned by untrusted verifier
        let ev_untrusted = SignedDossierEvent::create_countersigned(
            &owner,
            &untrusted_verifier,
            DossierVerifierRole::LicensedInspector,
            id32(0x27),
            &pv.vault_id,
            "mainnet",
            dossier.next_seq(),
            dossier.tip_chain_hash(),
            DossierEventKind::PermitAndInspection,
            id32(0x28),
            id32(0x29),
            0,
            now - 10,
        )
        .expect("ev_untrusted");
        dossier
            .append_event(ev_untrusted, &pv, &wot, now)
            .expect("app 2");

        let dcan = dossier.seal_l1_dcan_anchor().expect("dcan");
        let trusted = [recorder.compressed_pubkey()];

        // NB-5: export_underwriting_packet rejects self-attested PropertyAsset (index 0) early!
        assert!(export_underwriting_packet(
            &dossier,
            &owner,
            id32(0x31),
            audience.compressed_pubkey(),
            &[0],
            now,
            now + 3_600,
        )
        .is_err());

        // Hand-crafted UnderwritingDisclosurePacket with self-attested PropertyAsset (index 0) -> REJECT!
        let tree = dossier.build_merkle_tree().expect("tree");
        let mut self_packet = UnderwritingDisclosurePacket {
            version: PROPERTY_DOSSIER_VERSION,
            packet_id: id32(0x32),
            property_vault_id: dossier.property_vault_id.clone(),
            network: dossier.network.clone(),
            owner_pubkey: owner.compressed_pubkey(),
            audience_pubkey: audience.compressed_pubkey(),
            anchored_merkle_root: tree.root(),
            anchored_event_count: dossier.events.len() as u64,
            disclosed_events: vec![DisclosedDossierEvent {
                leaf_index: 0,
                event: dossier.events[0].clone(),
                merkle_proof: tree.inclusion_path(0).expect("path 0"),
            }],
            issued_at_unix: now,
            expires_at_unix: now + 3_600,
            owner_signature: Vec::new(),
        };
        let sd = self_packet.signing_digest();
        self_packet.owner_signature = owner.sign_ecdsa_der(&sd);
        assert!(verify_underwriting_packet(
            &self_packet,
            &dcan,
            &audience.compressed_pubkey(),
            &trusted,
            &wot,
            now + 5,
        )
        .is_err());

        // Untrusted verifier packet (index 2) -> REJECT!
        let untrusted_packet = export_underwriting_packet(
            &dossier,
            &owner,
            id32(0x33),
            audience.compressed_pubkey(),
            &[2],
            now,
            now + 3_600,
        )
        .expect("export untrusted");
        assert!(verify_underwriting_packet(
            &untrusted_packet,
            &dcan,
            &audience.compressed_pubkey(),
            &trusted,
            &wot,
            now + 5,
        )
        .is_err());

        // Trusted verifier packet (index 1) passes under clean WoT...
        let good_packet = export_underwriting_packet(
            &dossier,
            &owner,
            id32(0x34),
            audience.compressed_pubkey(),
            &[1],
            now,
            now + 3_600,
        )
        .expect("export good");
        verify_underwriting_packet(
            &good_packet,
            &dcan,
            &audience.compressed_pubkey(),
            &trusted,
            &wot,
            now + 5,
        )
        .expect("valid under clean wot");

        // ...but REJECTS when owner is revoked in WoT!
        let wot_revoked_owner =
            setup_revoked_wot(&wot_seed, owner.compressed_pubkey(), WotRole::Seller);
        assert!(verify_underwriting_packet(
            &good_packet,
            &dcan,
            &audience.compressed_pubkey(),
            &trusted,
            &wot_revoked_owner,
            now + 5,
        )
        .is_err());

        // ...and REJECTS when verifier is revoked in WoT!
        let wot_revoked_verifier =
            setup_revoked_wot(&wot_seed, recorder.compressed_pubkey(), WotRole::Arbiter);
        assert!(verify_underwriting_packet(
            &good_packet,
            &dcan,
            &audience.compressed_pubkey(),
            &trusted,
            &wot_revoked_verifier,
            now + 5,
        )
        .is_err());
    }
}
