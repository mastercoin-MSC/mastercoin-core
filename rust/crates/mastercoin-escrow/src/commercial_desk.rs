//! Vendor & Customer Commercial Desk (`std`-only Rust, zero external crates):
//!
//! Real-world commercial workflows built natively on Mastercoin's non-custodial
//! escrow and Bitcoin L1 `DCAN` RFC 9162 §2.1 witness anchors:
//! - **Milestone Draw Schedules & Automatic Retainage:** exact `u128` checked
//!   arithmetic splitting each draw into `(net_release_atomic, retainage_held_atomic)`
//!   with zero base-unit dust loss (`sum(net) + retainage == total`).
//! - **Direct Supplier & Subcontractor Split Payouts:** atomic split validation
//!   eliminating supplier mechanic's lien risk for customers while paying
//!   suppliers directly at draw settlement.
//! - **Typed ECDSA Conditional & Unconditional Lien Waivers:** domain-separated
//!   secp256k1 waivers (`ConditionalProgress`, `UnconditionalProgress`,
//!   `ConditionalFinal`, `UnconditionalFinal`) gating milestone & retainage releases.
//! - **Customer Punch-List & Inspection Gate:** `Blocking` vs `Minor` items with
//!   vendor fix evidence hash + customer sign-off; mechanically blocks final
//!   retainage release until every `Blocking` item is `Accepted`.
//! - **Transferable Warranty & Maintenance Passport:** survives home/property
//!   sales (`transfer_to_new_owner` preserves transferable warranties and voids
//!   non-transferable ones), tracks warranty claims, and seals into a live
//!   65-byte Bitcoin L1 `DCAN` anchor.
//! - **Portable Vendor Track Record, Scoped Zero-PII Proof Packets, and
//!   Formula-Injection-Safe Bookkeeping CSV Export** (QuickBooks/Xero/CPA-ready).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::ductor_anchor::{
    ductor_merkle_path, ductor_merkle_root, ductor_profile_digest, verify_ductor_merkle_path,
    DuctorL1Anchor, MAX_DUCTOR_WITNESS_WINDOW,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

/// Domain prefix for all Commercial Desk typed ECDSA signatures.
pub const COMMERCIAL_DESK_DOMAIN: &[u8] = b"mastercoin-commercial-desk-v1\0";
/// Protocol version bound into every typed signature digest.
pub const COMMERCIAL_DESK_VERSION: u8 = 1;
/// Witness profile name hashed into Bitcoin L1 `DCAN` `profile_digest` (16 bytes).
pub const COMMERCIAL_DESK_DCAN_PROFILE: &str = "mastercoin-commercial-desk/v1";

/// Maximum retainage percentage in basis points (`5000` bps = `50.00%`).
pub const MAX_RETAINAGE_BPS: u16 = 5_000;
/// Maximum milestones in a single commercial contract.
pub const MAX_MILESTONES: usize = 64;
/// Maximum direct supplier/subcontractor splits per milestone draw.
pub const MAX_SUPPLIER_SPLITS_PER_MILESTONE: usize = 16;
/// Maximum punch-list items per contract.
pub const MAX_PUNCH_LIST_ITEMS: usize = 256;
/// Maximum warranties stored in a single property passport.
pub const MAX_WARRANTIES_PER_PASSPORT: usize = 128;
/// Maximum text description length.
pub const MAX_DESC_BYTES: usize = 1_024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommercialError {
    InvalidInput(String),
    InvalidSignature(String),
    UnauthorizedSigner(String),
    MilestoneNotFound(String),
    InvalidState(String),
    SplitConservationMismatch { expected: u64, actual: u64 },
    LienWaiverRequired { missing_signers: Vec<[u8; 33]> },
    BlockingPunchListItemsOpen { open_count: usize },
    PunchItemNotFound(String),
    WarrantyNotFound(String),
    WarrantyExpired { now_unix: u64, expires_unix: u64 },
    WarrantyVoided,
    PrivacyLeakDetected,
    DcanAnchorError(String),
}

impl fmt::Display for CommercialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::InvalidSignature(m) => write!(f, "invalid signature: {m}"),
            Self::UnauthorizedSigner(m) => write!(f, "unauthorized signer: {m}"),
            Self::MilestoneNotFound(id) => write!(f, "milestone '{id}' not found"),
            Self::InvalidState(m) => write!(f, "invalid state: {m}"),
            Self::SplitConservationMismatch { expected, actual } => write!(
                f,
                "supplier split sum ({actual}) does not equal net release ({expected})"
            ),
            Self::LienWaiverRequired { missing_signers } => write!(
                f,
                "signed lien waiver required from {} payee(s) before release",
                missing_signers.len()
            ),
            Self::BlockingPunchListItemsOpen { open_count } => write!(
                f,
                "final retainage release blocked by {open_count} open blocking punch-list item(s)"
            ),
            Self::PunchItemNotFound(id) => write!(f, "punch-list item '{id}' not found"),
            Self::WarrantyNotFound(id) => write!(f, "warranty '{id}' not found"),
            Self::WarrantyExpired {
                now_unix,
                expires_unix,
            } => write!(
                f,
                "warranty expired: now_unix ({now_unix}) > expires_unix ({expires_unix})"
            ),
            Self::WarrantyVoided => write!(f, "warranty is void (non-transferable or revoked)"),
            Self::PrivacyLeakDetected => {
                write!(f, "privacy leak detected in scoped proof packet")
            }
            Self::DcanAnchorError(m) => write!(f, "DCAN anchor error: {m}"),
        }
    }
}

impl std::error::Error for CommercialError {}

fn push_lp_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn push_lp_str(buf: &mut Vec<u8>, s: &str) {
    push_lp_bytes(buf, s.as_bytes());
}

fn validate_id(field: &str, val: &str) -> Result<(), CommercialError> {
    if val.is_empty() || val.len() > 128 || val.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return Err(CommercialError::InvalidInput(format!(
            "{field} must be 1..=128 printable chars"
        )));
    }
    Ok(())
}

fn validate_desc(field: &str, val: &str) -> Result<(), CommercialError> {
    if val.trim().is_empty()
        || val.len() > MAX_DESC_BYTES
        || val.bytes().any(|b| b == 0)
    {
        return Err(CommercialError::InvalidInput(format!(
            "{field} must be 1..={MAX_DESC_BYTES} non-NUL bytes"
        )));
    }
    Ok(())
}

fn typed_digest(type_tag: &str, payload: &[u8]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(
        COMMERCIAL_DESK_DOMAIN.len() + 4 + type_tag.len() + 1 + 4 + payload.len(),
    );
    pre.extend_from_slice(COMMERCIAL_DESK_DOMAIN);
    push_lp_str(&mut pre, type_tag);
    pre.push(COMMERCIAL_DESK_VERSION);
    push_lp_bytes(&mut pre, payload);
    sha256(&pre)
}

fn sign_typed(sk: &SecretKey, type_tag: &str, payload: &[u8]) -> ([u8; 32], Vec<u8>) {
    let d = typed_digest(type_tag, payload);
    let sig = sk.sign_ecdsa_der(&d);
    (d, sig)
}

fn verify_typed(
    pk: &[u8; 33],
    type_tag: &str,
    payload: &[u8],
    sig: &[u8],
) -> Result<[u8; 32], CommercialError> {
    validate_compressed_pubkey(pk)
        .map_err(|e| CommercialError::InvalidSignature(format!("pubkey: {e}")))?;
    let d = typed_digest(type_tag, payload);
    let ok = verify_ecdsa_der(pk, &d, sig)
        .map_err(|e| CommercialError::InvalidSignature(format!("ecdsa: {e}")))?;
    if !ok {
        return Err(CommercialError::InvalidSignature(format!(
            "signature verification failed for '{type_tag}' v{COMMERCIAL_DESK_VERSION}"
        )));
    }
    Ok(d)
}

// ============================================================================
// 1. Lien Waivers (Conditional / Unconditional Progress & Final)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LienWaiverKind {
    ConditionalProgress,
    UnconditionalProgress,
    ConditionalFinal,
    UnconditionalFinal,
}

impl LienWaiverKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConditionalProgress => "conditional_progress",
            Self::UnconditionalProgress => "unconditional_progress",
            Self::ConditionalFinal => "conditional_final",
            Self::UnconditionalFinal => "unconditional_final",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedLienWaiver {
    pub waiver_id: String,
    pub contract_id: String,
    pub milestone_id: String,
    pub kind: LienWaiverKind,
    pub property_id: u32,
    pub amount_atomic: u64,
    pub through_unix: u64,
    pub settlement_outpoint: Option<OutPoint>,
    pub claimant_pubkey: [u8; 33],
    pub claimant_label: String,
    pub signature_der: Vec<u8>,
}

impl SignedLienWaiver {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut b = Vec::new();
        push_lp_str(&mut b, &self.waiver_id);
        push_lp_str(&mut b, &self.contract_id);
        push_lp_str(&mut b, &self.milestone_id);
        push_lp_str(&mut b, self.kind.as_str());
        b.extend_from_slice(&self.property_id.to_be_bytes());
        b.extend_from_slice(&self.amount_atomic.to_be_bytes());
        b.extend_from_slice(&self.through_unix.to_be_bytes());
        match &self.settlement_outpoint {
            Some(op) => {
                b.push(1);
                b.extend_from_slice(&op.txid);
                b.extend_from_slice(&op.vout.to_be_bytes());
            }
            None => b.push(0),
        }
        b.extend_from_slice(&self.claimant_pubkey);
        push_lp_str(&mut b, &self.claimant_label);
        b
    }

    pub fn sign(mut self, claimant_sk: &SecretKey) -> Self {
        self.claimant_pubkey = claimant_sk.compressed_pubkey();
        let (_, sig) = sign_typed(claimant_sk, "lien_waiver/v1", &self.canonical_payload());
        self.signature_der = sig;
        self
    }

    pub fn verify(&self) -> Result<[u8; 32], CommercialError> {
        validate_id("waiver_id", &self.waiver_id)?;
        validate_id("contract_id", &self.contract_id)?;
        validate_id("milestone_id", &self.milestone_id)?;
        validate_desc("claimant_label", &self.claimant_label)?;
        if self.property_id == 0 || self.amount_atomic == 0 || self.through_unix == 0 {
            return Err(CommercialError::InvalidInput(
                "lien waiver property_id, amount_atomic, and through_unix must be > 0".into(),
            ));
        }
        if matches!(
            self.kind,
            LienWaiverKind::UnconditionalProgress | LienWaiverKind::UnconditionalFinal
        ) && self.settlement_outpoint.is_none()
        {
            return Err(CommercialError::InvalidInput(
                "unconditional lien waiver requires confirmed settlement_outpoint".into(),
            ));
        }
        verify_typed(
            &self.claimant_pubkey,
            "lien_waiver/v1",
            &self.canonical_payload(),
            &self.signature_der,
        )
    }
}

// ============================================================================
// 2. Milestones, Retainage, Direct Supplier Splits & Punch-List Gate
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectPaySplit {
    pub payee_label: String,
    pub payee_pubkey: [u8; 33],
    pub amount_atomic: u64,
    pub role: String, // e.g., "general_contractor", "window_supplier", "electrician"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MilestoneStatus {
    Scheduled,
    DrawRequested,
    Released,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MilestoneSpec {
    pub milestone_id: String,
    pub title: String,
    pub gross_amount_atomic: u64,
    pub due_unix: u64,
    pub require_lien_waiver: bool,
    pub splits: Vec<DirectPaySplit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MilestoneState {
    pub milestone_id: String,
    pub title: String,
    pub gross_amount_atomic: u64,
    pub retainage_held_atomic: u64,
    pub net_release_atomic: u64,
    pub due_unix: u64,
    pub require_lien_waiver: bool,
    pub splits: Vec<DirectPaySplit>,
    pub status: MilestoneStatus,
    pub released_unix: Option<u64>,
    pub settlement_outpoint: Option<OutPoint>,
    pub conditional_waivers: BTreeMap<[u8; 33], SignedLienWaiver>,
    pub unconditional_waivers: BTreeMap<[u8; 33], SignedLienWaiver>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchSeverity {
    Blocking,
    Minor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchStatus {
    Open,
    VendorMarkedFixed,
    CustomerAccepted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PunchListItem {
    pub item_id: String,
    pub description: String,
    pub severity: PunchSeverity,
    pub reported_evidence_hash: [u8; 32],
    pub fix_evidence_hash: Option<[u8; 32]>,
    pub status: PunchStatus,
    pub opened_unix: u64,
    pub resolved_unix: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommercialAuditEntry {
    pub event_id: String,
    pub kind: String,
    pub digest: [u8; 32],
    pub recorded_unix: u64,
    pub chain_hash_hex: String,
}

/// Complete Vendor + Customer commercial job contract with milestone draws,
/// automatic retainage, direct supplier splits, lien-waiver enforcement,
/// customer punch-list gating, bookkeeping CSV export, and Bitcoin L1 `DCAN` proofs.
#[derive(Debug, Clone)]
pub struct CommercialProjectContract {
    pub contract_id: String,
    pub property_vault_id: String,
    pub property_id: u32,
    pub vendor_name: String,
    pub vendor_pubkey: [u8; 33],
    pub customer_pubkey: [u8; 33],
    pub retainage_bps: u16,
    pub total_gross_atomic: u64,
    pub total_retainage_held_atomic: u64,
    pub total_net_released_atomic: u64,
    pub retainage_released: bool,
    pub retainage_outpoint: Option<OutPoint>,
    pub final_waivers: BTreeMap<[u8; 33], SignedLienWaiver>,
    pub milestones: Vec<MilestoneState>,
    pub punch_list: BTreeMap<String, PunchListItem>,
    pub audit_log: Vec<CommercialAuditEntry>,
    private_customer_notes: Vec<String>,
}

/// Exact `u128` checked floor retainage calculation: `retainage + net == gross`.
pub fn compute_milestone_retainage(gross_amount_atomic: u64, retainage_bps: u16) -> Result<(u64, u64), CommercialError> {
    if retainage_bps > MAX_RETAINAGE_BPS {
        return Err(CommercialError::InvalidInput(format!(
            "retainage_bps {retainage_bps} exceeds maximum {MAX_RETAINAGE_BPS}"
        )));
    }
    let held = ((u128::from(gross_amount_atomic) * u128::from(retainage_bps)) / 10_000u128) as u64;
    let net = gross_amount_atomic - held;
    Ok((net, held))
}

impl CommercialProjectContract {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        contract_id: impl Into<String>,
        property_vault_id: impl Into<String>,
        property_id: u32,
        vendor_name: impl Into<String>,
        vendor_pubkey: [u8; 33],
        customer_pubkey: [u8; 33],
        retainage_bps: u16,
        specs: Vec<MilestoneSpec>,
        created_unix: u64,
    ) -> Result<Self, CommercialError> {
        let contract_id = contract_id.into();
        let property_vault_id = property_vault_id.into();
        let vendor_name = vendor_name.into();
        validate_id("contract_id", &contract_id)?;
        validate_id("property_vault_id", &property_vault_id)?;
        validate_desc("vendor_name", &vendor_name)?;
        if property_id == 0 {
            return Err(CommercialError::InvalidInput("property_id must be >= 1".into()));
        }
        validate_compressed_pubkey(&vendor_pubkey)
            .map_err(|e| CommercialError::InvalidInput(format!("vendor_pubkey: {e}")))?;
        validate_compressed_pubkey(&customer_pubkey)
            .map_err(|e| CommercialError::InvalidInput(format!("customer_pubkey: {e}")))?;
        if vendor_pubkey == customer_pubkey {
            return Err(CommercialError::InvalidInput(
                "vendor_pubkey and customer_pubkey must be distinct".into(),
            ));
        }
        if retainage_bps > MAX_RETAINAGE_BPS {
            return Err(CommercialError::InvalidInput(format!(
                "retainage_bps {retainage_bps} exceeds max {MAX_RETAINAGE_BPS}"
            )));
        }
        if specs.is_empty() || specs.len() > MAX_MILESTONES {
            return Err(CommercialError::InvalidInput(format!(
                "milestones count must be in 1..={MAX_MILESTONES}"
            )));
        }

        let mut seen_ids = BTreeSet::new();
        let mut total_gross = 0u64;
        let mut total_ret = 0u64;
        let mut milestones = Vec::with_capacity(specs.len());

        for spec in specs {
            validate_id("milestone_id", &spec.milestone_id)?;
            validate_desc("milestone.title", &spec.title)?;
            if !seen_ids.insert(spec.milestone_id.clone()) {
                return Err(CommercialError::InvalidInput(format!(
                    "duplicate milestone_id '{}'",
                    spec.milestone_id
                )));
            }
            if spec.gross_amount_atomic == 0 || spec.due_unix == 0 {
                return Err(CommercialError::InvalidInput(
                    "milestone gross_amount_atomic and due_unix must be > 0".into(),
                ));
            }
            let (net_release, ret_held) =
                compute_milestone_retainage(spec.gross_amount_atomic, retainage_bps)?;
            if net_release == 0 {
                return Err(CommercialError::InvalidInput(
                    "milestone net_release_atomic must be > 0".into(),
                ));
            }

            // Default to 100% vendor split when no explicit splits are provided; otherwise verify exact conservation!
            let splits = if spec.splits.is_empty() {
                vec![DirectPaySplit {
                    payee_label: vendor_name.clone(),
                    payee_pubkey: vendor_pubkey,
                    amount_atomic: net_release,
                    role: "general_contractor".into(),
                }]
            } else {
                if spec.splits.len() > MAX_SUPPLIER_SPLITS_PER_MILESTONE {
                    return Err(CommercialError::InvalidInput(format!(
                        "milestone splits exceed {MAX_SUPPLIER_SPLITS_PER_MILESTONE}"
                    )));
                }
                let mut seen_payees = BTreeSet::new();
                let mut split_sum = 0u64;
                for sp in &spec.splits {
                    validate_desc("payee_label", &sp.payee_label)?;
                    validate_id("role", &sp.role)?;
                    validate_compressed_pubkey(&sp.payee_pubkey).map_err(|e| {
                        CommercialError::InvalidInput(format!("split payee_pubkey: {e}"))
                    })?;
                    if sp.amount_atomic == 0 {
                        return Err(CommercialError::InvalidInput(
                            "split amount_atomic must be > 0".into(),
                        ));
                    }
                    if !seen_payees.insert(sp.payee_pubkey) {
                        return Err(CommercialError::InvalidInput(
                            "duplicate payee_pubkey in milestone splits".into(),
                        ));
                    }
                    split_sum = split_sum.checked_add(sp.amount_atomic).ok_or_else(|| {
                        CommercialError::InvalidInput("split sum overflow".into())
                    })?;
                }
                if split_sum != net_release {
                    return Err(CommercialError::SplitConservationMismatch {
                        expected: net_release,
                        actual: split_sum,
                    });
                }
                spec.splits
            };

            total_gross = total_gross
                .checked_add(spec.gross_amount_atomic)
                .ok_or_else(|| CommercialError::InvalidInput("contract total overflow".into()))?;
            total_ret = total_ret
                .checked_add(ret_held)
                .ok_or_else(|| CommercialError::InvalidInput("retainage total overflow".into()))?;

            milestones.push(MilestoneState {
                milestone_id: spec.milestone_id,
                title: spec.title,
                gross_amount_atomic: spec.gross_amount_atomic,
                retainage_held_atomic: ret_held,
                net_release_atomic: net_release,
                due_unix: spec.due_unix,
                require_lien_waiver: spec.require_lien_waiver,
                splits,
                status: MilestoneStatus::Scheduled,
                released_unix: None,
                settlement_outpoint: None,
                conditional_waivers: BTreeMap::new(),
                unconditional_waivers: BTreeMap::new(),
            });
        }

        let mut contract = Self {
            contract_id,
            property_vault_id,
            property_id,
            vendor_name,
            vendor_pubkey,
            customer_pubkey,
            retainage_bps,
            total_gross_atomic: total_gross,
            total_retainage_held_atomic: total_ret,
            total_net_released_atomic: 0,
            retainage_released: false,
            retainage_outpoint: None,
            final_waivers: BTreeMap::new(),
            milestones,
            punch_list: BTreeMap::new(),
            audit_log: Vec::new(),
            private_customer_notes: Vec::new(),
        };
        let init_digest = sha256(contract.contract_id.as_bytes());
        contract.record_event("contract-created", "commercial_contract/v1", init_digest, created_unix)?;
        Ok(contract)
    }

    pub fn add_private_customer_note(&mut self, note: impl Into<String>) -> Result<(), CommercialError> {
        let note = note.into();
        validate_desc("private_note", &note)?;
        self.private_customer_notes.push(note);
        Ok(())
    }

    /// Submit a signed conditional or unconditional progress lien waiver for a milestone.
    pub fn submit_lien_waiver(
        &mut self,
        waiver: SignedLienWaiver,
        now_unix: u64,
    ) -> Result<[u8; 32], CommercialError> {
        let digest = waiver.verify()?;
        if waiver.contract_id != self.contract_id || waiver.property_id != self.property_id {
            return Err(CommercialError::InvalidInput(
                "lien waiver contract_id/property_id mismatch".into(),
            ));
        }

        match waiver.kind {
            LienWaiverKind::ConditionalFinal | LienWaiverKind::UnconditionalFinal => {
                if waiver.claimant_pubkey != self.vendor_pubkey {
                    return Err(CommercialError::UnauthorizedSigner(
                        "final lien waiver must be signed by vendor_pubkey".into(),
                    ));
                }
                if waiver.amount_atomic != self.total_retainage_held_atomic
                    && waiver.amount_atomic != self.total_gross_atomic
                {
                    return Err(CommercialError::InvalidInput(
                        "final lien waiver amount must cover retainage or full contract total".into(),
                    ));
                }
                let ev_id = format!("waiver-final-{}", waiver.waiver_id);
                self.final_waivers.insert(waiver.claimant_pubkey, waiver);
                self.record_event(&ev_id, "lien_waiver/v1", digest, now_unix)?;
                Ok(digest)
            }
            LienWaiverKind::ConditionalProgress | LienWaiverKind::UnconditionalProgress => {
                let ms = self
                    .milestones
                    .iter_mut()
                    .find(|m| m.milestone_id == waiver.milestone_id)
                    .ok_or_else(|| CommercialError::MilestoneNotFound(waiver.milestone_id.clone()))?;
                let split = ms
                    .splits
                    .iter()
                    .find(|s| s.payee_pubkey == waiver.claimant_pubkey)
                    .ok_or_else(|| {
                        CommercialError::UnauthorizedSigner(
                            "lien waiver claimant is not a payee on this milestone".into(),
                        )
                    })?;
                if waiver.amount_atomic != split.amount_atomic {
                    return Err(CommercialError::InvalidInput(format!(
                        "lien waiver amount {} does not match payee split {}",
                        waiver.amount_atomic, split.amount_atomic
                    )));
                }
                let ev_id = format!("waiver-{}", waiver.waiver_id);
                if waiver.kind == LienWaiverKind::ConditionalProgress {
                    ms.conditional_waivers.insert(waiver.claimant_pubkey, waiver);
                } else {
                    if ms.status != MilestoneStatus::Released {
                        return Err(CommercialError::InvalidState(
                            "unconditional progress waiver requires milestone already Released".into(),
                        ));
                    }
                    ms.unconditional_waivers.insert(waiver.claimant_pubkey, waiver);
                }
                self.record_event(&ev_id, "lien_waiver/v1", digest, now_unix)?;
                Ok(digest)
            }
        }
    }

    /// Approve and release a milestone draw (including all direct supplier splits).
    /// Fails closed if `require_lien_waiver == true` and ANY split payee has not signed
    /// their `ConditionalProgress` lien waiver!
    pub fn release_milestone_draw(
        &mut self,
        milestone_id: &str,
        customer_sk: &SecretKey,
        settlement_outpoint: OutPoint,
        now_unix: u64,
    ) -> Result<[u8; 32], CommercialError> {
        if customer_sk.compressed_pubkey() != self.customer_pubkey {
            return Err(CommercialError::UnauthorizedSigner(
                "only customer_pubkey may authorize milestone release".into(),
            ));
        }
        let idx = self
            .milestones
            .iter()
            .position(|m| m.milestone_id == milestone_id)
            .ok_or_else(|| CommercialError::MilestoneNotFound(milestone_id.to_string()))?;

        if self.milestones[idx].status == MilestoneStatus::Released {
            return Err(CommercialError::InvalidState(format!(
                "milestone '{milestone_id}' is already released"
            )));
        }

        // Lien-waiver gate: every payee receiving funds on this draw must have signed!
        if self.milestones[idx].require_lien_waiver {
            let missing: Vec<[u8; 33]> = self.milestones[idx]
                .splits
                .iter()
                .filter(|s| !self.milestones[idx].conditional_waivers.contains_key(&s.payee_pubkey))
                .map(|s| s.payee_pubkey)
                .collect();
            if !missing.is_empty() {
                return Err(CommercialError::LienWaiverRequired {
                    missing_signers: missing,
                });
            }
        }

        let net_amount = self.milestones[idx].net_release_atomic;
        let mut body = Vec::new();
        push_lp_str(&mut body, &self.contract_id);
        push_lp_str(&mut body, milestone_id);
        body.extend_from_slice(&net_amount.to_be_bytes());
        body.extend_from_slice(&settlement_outpoint.txid);
        body.extend_from_slice(&settlement_outpoint.vout.to_be_bytes());
        body.extend_from_slice(&now_unix.to_be_bytes());
        let (digest, sig) = sign_typed(customer_sk, "milestone_release/v1", &body);
        verify_typed(&self.customer_pubkey, "milestone_release/v1", &body, &sig)?;

        self.milestones[idx].status = MilestoneStatus::Released;
        self.milestones[idx].released_unix = Some(now_unix);
        self.milestones[idx].settlement_outpoint = Some(settlement_outpoint);
        self.total_net_released_atomic = self
            .total_net_released_atomic
            .checked_add(net_amount)
            .ok_or_else(|| CommercialError::InvalidInput("released sum overflow".into()))?;
        self.record_event(
            &format!("milestone-released-{milestone_id}"),
            "milestone_release/v1",
            digest,
            now_unix,
        )?;
        Ok(digest)
    }

    /// Customer adds a punch-list item (`Blocking` holds back final retainage; `Minor` does not).
    pub fn add_punch_item(
        &mut self,
        customer_sk: &SecretKey,
        item_id: impl Into<String>,
        description: impl Into<String>,
        severity: PunchSeverity,
        reported_evidence_hash: [u8; 32],
        now_unix: u64,
    ) -> Result<(), CommercialError> {
        if customer_sk.compressed_pubkey() != self.customer_pubkey {
            return Err(CommercialError::UnauthorizedSigner(
                "only customer_pubkey may open punch-list items".into(),
            ));
        }
        let item_id = item_id.into();
        let description = description.into();
        validate_id("item_id", &item_id)?;
        validate_desc("description", &description)?;
        if reported_evidence_hash == [0u8; 32] {
            return Err(CommercialError::InvalidInput(
                "reported_evidence_hash must be non-zero".into(),
            ));
        }
        if self.punch_list.len() >= MAX_PUNCH_LIST_ITEMS && !self.punch_list.contains_key(&item_id)
        {
            return Err(CommercialError::InvalidInput(format!(
                "punch-list item cap ({MAX_PUNCH_LIST_ITEMS}) reached"
            )));
        }
        self.punch_list.insert(
            item_id.clone(),
            PunchListItem {
                item_id: item_id.clone(),
                description,
                severity,
                reported_evidence_hash,
                fix_evidence_hash: None,
                status: PunchStatus::Open,
                opened_unix: now_unix,
                resolved_unix: None,
            },
        );
        self.record_event(
            &format!("punch-open-{item_id}"),
            "punch_item/v1",
            reported_evidence_hash,
            now_unix,
        )?;
        Ok(())
    }

    /// Vendor marks a punch-list item fixed with photo/inspection evidence SHA-256 hash.
    pub fn vendor_mark_punch_fixed(
        &mut self,
        vendor_sk: &SecretKey,
        item_id: &str,
        fix_evidence_hash: [u8; 32],
        now_unix: u64,
    ) -> Result<(), CommercialError> {
        if vendor_sk.compressed_pubkey() != self.vendor_pubkey {
            return Err(CommercialError::UnauthorizedSigner(
                "only vendor_pubkey may mark punch item fixed".into(),
            ));
        }
        if fix_evidence_hash == [0u8; 32] {
            return Err(CommercialError::InvalidInput(
                "fix_evidence_hash must be non-zero".into(),
            ));
        }
        let item = self
            .punch_list
            .get_mut(item_id)
            .ok_or_else(|| CommercialError::PunchItemNotFound(item_id.to_string()))?;
        if item.status == PunchStatus::CustomerAccepted {
            return Err(CommercialError::InvalidState(
                "punch item already accepted by customer".into(),
            ));
        }
        item.fix_evidence_hash = Some(fix_evidence_hash);
        item.status = PunchStatus::VendorMarkedFixed;
        self.record_event(
            &format!("punch-fixed-{item_id}"),
            "punch_fix/v1",
            fix_evidence_hash,
            now_unix,
        )?;
        Ok(())
    }

    /// Customer signs off on a fixed punch-list item.
    pub fn customer_accept_punch_item(
        &mut self,
        customer_sk: &SecretKey,
        item_id: &str,
        now_unix: u64,
    ) -> Result<(), CommercialError> {
        if customer_sk.compressed_pubkey() != self.customer_pubkey {
            return Err(CommercialError::UnauthorizedSigner(
                "only customer_pubkey may accept punch item".into(),
            ));
        }
        let item = self
            .punch_list
            .get_mut(item_id)
            .ok_or_else(|| CommercialError::PunchItemNotFound(item_id.to_string()))?;
        let fix_hash = item.fix_evidence_hash.ok_or_else(|| {
            CommercialError::InvalidState("vendor has not submitted fix evidence yet".into())
        })?;
        item.status = PunchStatus::CustomerAccepted;
        item.resolved_unix = Some(now_unix);
        self.record_event(
            &format!("punch-accepted-{item_id}"),
            "punch_accept/v1",
            fix_hash,
            now_unix,
        )?;
        Ok(())
    }

    pub fn open_blocking_punch_count(&self) -> usize {
        self.punch_list
            .values()
            .filter(|p| {
                p.severity == PunchSeverity::Blocking && p.status != PunchStatus::CustomerAccepted
            })
            .count()
    }

    /// Release held retainage upon job completion:
    /// 1. All milestones MUST be `Released`.
    /// 2. Zero `PunchSeverity::Blocking` punch-list items may remain unaccepted.
    /// 3. Vendor MUST have signed a `ConditionalFinal` or `UnconditionalFinal` lien waiver.
    pub fn release_final_retainage(
        &mut self,
        customer_sk: &SecretKey,
        settlement_outpoint: OutPoint,
        now_unix: u64,
    ) -> Result<[u8; 32], CommercialError> {
        if customer_sk.compressed_pubkey() != self.customer_pubkey {
            return Err(CommercialError::UnauthorizedSigner(
                "only customer_pubkey may release retainage".into(),
            ));
        }
        if self.retainage_released {
            return Err(CommercialError::InvalidState("retainage already released".into()));
        }
        if self.milestones.iter().any(|m| m.status != MilestoneStatus::Released) {
            return Err(CommercialError::InvalidState(
                "all milestones must be released before final retainage".into(),
            ));
        }
        let open_blocking = self.open_blocking_punch_count();
        if open_blocking > 0 {
            return Err(CommercialError::BlockingPunchListItemsOpen {
                open_count: open_blocking,
            });
        }
        if self.total_retainage_held_atomic > 0
            && !self.final_waivers.contains_key(&self.vendor_pubkey)
        {
            return Err(CommercialError::LienWaiverRequired {
                missing_signers: vec![self.vendor_pubkey],
            });
        }

        let mut body = Vec::new();
        push_lp_str(&mut body, &self.contract_id);
        body.extend_from_slice(&self.total_retainage_held_atomic.to_be_bytes());
        body.extend_from_slice(&settlement_outpoint.txid);
        body.extend_from_slice(&settlement_outpoint.vout.to_be_bytes());
        body.extend_from_slice(&now_unix.to_be_bytes());
        let (digest, sig) = sign_typed(customer_sk, "retainage_release/v1", &body);
        verify_typed(&self.customer_pubkey, "retainage_release/v1", &body, &sig)?;

        self.retainage_released = true;
        self.retainage_outpoint = Some(settlement_outpoint);
        self.total_net_released_atomic = self
            .total_net_released_atomic
            .checked_add(self.total_retainage_held_atomic)
            .ok_or_else(|| CommercialError::InvalidInput("released sum overflow".into()))?;
        self.record_event("retainage-released", "retainage_release/v1", digest, now_unix)?;
        Ok(digest)
    }

    fn record_event(
        &mut self,
        event_id: &str,
        kind: &str,
        digest: [u8; 32],
        recorded_unix: u64,
    ) -> Result<(), CommercialError> {
        if self.audit_log.len() >= MAX_DUCTOR_WITNESS_WINDOW {
            return Err(CommercialError::DcanAnchorError(
                "audit log exceeds MAX_DUCTOR_WITNESS_WINDOW".into(),
            ));
        }
        let prev = self
            .audit_log
            .last()
            .map(|e| e.chain_hash_hex.as_str())
            .unwrap_or("0000000000000000000000000000000000000000000000000000000000000000");
        let mut pre = Vec::new();
        pre.extend_from_slice(b"mastercoin-commercial-chain-v1\0");
        push_lp_str(&mut pre, prev);
        push_lp_str(&mut pre, event_id);
        push_lp_str(&mut pre, kind);
        pre.extend_from_slice(&digest);
        pre.extend_from_slice(&recorded_unix.to_be_bytes());
        let chain_hash_hex = hex::encode(&sha256(&pre));
        self.audit_log.push(CommercialAuditEntry {
            event_id: event_id.to_string(),
            kind: kind.to_string(),
            digest,
            recorded_unix,
            chain_hash_hex,
        });
        Ok(())
    }

    /// Seal contract draw, lien-waiver, and punch-list history into a live 65-byte Bitcoin L1 `DCAN` anchor.
    pub fn seal_dcan_anchor(&self, epoch_seq: u64) -> Result<DuctorL1Anchor, CommercialError> {
        let hashes: Vec<&str> = self
            .audit_log
            .iter()
            .map(|e| e.chain_hash_hex.as_str())
            .collect();
        let root = ductor_merkle_root(&hashes)
            .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;
        let anchor = DuctorL1Anchor {
            epoch_seq,
            entry_count: hashes.len() as u32,
            merkle_root: root,
            profile_digest: ductor_profile_digest(COMMERCIAL_DESK_DCAN_PROFILE),
        };
        anchor
            .validate()
            .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;
        Ok(anchor)
    }

    /// Export CPA / QuickBooks / Xero-ready bookkeeping CSV with RFC-4180 + formula-injection protection.
    pub fn export_bookkeeping_csv(&self, epoch_seq: u64) -> Result<String, CommercialError> {
        let anchor = self.seal_dcan_anchor(epoch_seq)?;
        let anchor_hex = hex::encode(
            &anchor
                .encode()
                .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?,
        );
        let mut out = String::from(
            "contract_id,milestone_id,payee_label,role,property_id,gross_atomic,retainage_atomic,net_payout_atomic,status,released_unix,l1_outpoint,dcan_anchor_hex\n",
        );
        for ms in &self.milestones {
            let status_str = match ms.status {
                MilestoneStatus::Scheduled => "scheduled",
                MilestoneStatus::DrawRequested => "draw_requested",
                MilestoneStatus::Released => "released",
            };
            let op_str = ms
                .settlement_outpoint
                .as_ref()
                .map(|op| format!("{}:{}", hex::encode(&op.txid), op.vout))
                .unwrap_or_default();
            let rel_str = ms.released_unix.map(|t| t.to_string()).unwrap_or_default();
            for (idx, sp) in ms.splits.iter().enumerate() {
                let gross_col = if idx == 0 { ms.gross_amount_atomic } else { 0 };
                let ret_col = if idx == 0 { ms.retainage_held_atomic } else { 0 };
                out.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{},{},{}\n",
                    csv_safe_cell(&self.contract_id),
                    csv_safe_cell(&ms.milestone_id),
                    csv_safe_cell(&sp.payee_label),
                    csv_safe_cell(&sp.role),
                    self.property_id,
                    gross_col,
                    ret_col,
                    sp.amount_atomic,
                    status_str,
                    rel_str,
                    csv_safe_cell(&op_str),
                    anchor_hex,
                ));
            }
        }
        if self.total_retainage_held_atomic > 0 {
            let op_str = self
                .retainage_outpoint
                .as_ref()
                .map(|op| format!("{}:{}", hex::encode(&op.txid), op.vout))
                .unwrap_or_default();
            let st = if self.retainage_released {
                "released"
            } else {
                "held"
            };
            out.push_str(&format!(
                "{},FINAL-RETAINAGE,{},retainage_release,{},0,0,{},{},,{},{}\n",
                csv_safe_cell(&self.contract_id),
                csv_safe_cell(&self.vendor_name),
                self.property_id,
                self.total_retainage_held_atomic,
                st,
                csv_safe_cell(&op_str),
                anchor_hex,
            ));
        }
        Ok(out)
    }

    /// Compute portable, verifiable vendor performance metrics from this contract.
    pub fn vendor_track_record(&self) -> VendorTrackRecord {
        let completed = self
            .milestones
            .iter()
            .filter(|m| m.status == MilestoneStatus::Released)
            .count() as u32;
        let on_time = self
            .milestones
            .iter()
            .filter(|m| {
                m.status == MilestoneStatus::Released
                    && m.released_unix.map(|t| t <= m.due_unix).unwrap_or(false)
            })
            .count() as u32;
        let waivers_issued = self
            .milestones
            .iter()
            .map(|m| (m.conditional_waivers.len() + m.unconditional_waivers.len()) as u32)
            .sum::<u32>()
            + self.final_waivers.len() as u32;
        let blocking_resolved = self
            .punch_list
            .values()
            .filter(|p| {
                p.severity == PunchSeverity::Blocking && p.status == PunchStatus::CustomerAccepted
            })
            .count() as u32;
        VendorTrackRecord {
            vendor_pubkey: self.vendor_pubkey,
            contracts_completed: u32::from(
                self.retainage_released
                    && self.milestones.iter().all(|m| m.status == MilestoneStatus::Released),
            ),
            milestones_completed: completed,
            milestones_on_time: on_time,
            total_settled_atomic: self.total_net_released_atomic,
            lien_waivers_signed: waivers_issued,
            blocking_punch_items_resolved: blocking_resolved,
        }
    }

    /// Generate a zero-PII scoped proof packet for a Lender, Insurer, or Home Buyer.
    pub fn export_scoped_packet(
        &self,
        audience: PacketAudience,
        entry_index: usize,
        epoch_seq: u64,
    ) -> Result<ScopedProofPacket, CommercialError> {
        if entry_index >= self.audit_log.len() {
            return Err(CommercialError::DcanAnchorError("entry_index out of bounds".into()));
        }
        let hashes: Vec<&str> = self
            .audit_log
            .iter()
            .map(|e| e.chain_hash_hex.as_str())
            .collect();
        let path = ductor_merkle_path(&hashes, entry_index)
            .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;
        let anchor = self.seal_dcan_anchor(epoch_seq)?;
        let anchor_hex = hex::encode(
            &anchor
                .encode()
                .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?,
        );
        let entry = &self.audit_log[entry_index];
        let payload_json = format!(
            "{{\"schema\":\"mastercoin.scoped-packet/v1\",\"audience\":\"{}\",\"contract_id\":\"{}\",\"property_vault_id\":\"{}\",\"property_id\":{},\"total_gross_atomic\":{},\"total_net_released_atomic\":{},\"retainage_released\":{},\"open_blocking_punch_items\":{},\"event_id\":\"{}\",\"event_kind\":\"{}\",\"dcan_anchor_hex\":\"{}\"}}",
            audience.as_str(),
            escape_json(&self.contract_id),
            escape_json(&self.property_vault_id),
            self.property_id,
            self.total_gross_atomic,
            self.total_net_released_atomic,
            self.retainage_released,
            self.open_blocking_punch_count(),
            escape_json(&entry.event_id),
            escape_json(&entry.kind),
            anchor_hex,
        );
        for secret in &self.private_customer_notes {
            if !secret.is_empty() && payload_json.contains(secret.as_str()) {
                return Err(CommercialError::PrivacyLeakDetected);
            }
        }
        Ok(ScopedProofPacket {
            audience,
            entry_index,
            entry_count: self.audit_log.len(),
            chain_hash_hex: entry.chain_hash_hex.clone(),
            audit_path_hex: path,
            anchor_bytes_hex: anchor_hex,
            payload_json,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketAudience {
    LenderDraw,
    InsurerWarranty,
    HomeBuyerPassport,
}

impl PacketAudience {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LenderDraw => "lender_draw",
            Self::InsurerWarranty => "insurer_warranty",
            Self::HomeBuyerPassport => "home_buyer_passport",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedProofPacket {
    pub audience: PacketAudience,
    pub entry_index: usize,
    pub entry_count: usize,
    pub chain_hash_hex: String,
    pub audit_path_hex: Vec<String>,
    pub anchor_bytes_hex: String,
    pub payload_json: String,
}

pub fn verify_scoped_proof_packet(
    packet: &ScopedProofPacket,
    expected_anchor: &DuctorL1Anchor,
) -> Result<(), CommercialError> {
    let raw = hex::decode(&packet.anchor_bytes_hex)
        .map_err(|e| CommercialError::DcanAnchorError(format!("anchor hex: {e}")))?;
    let decoded = DuctorL1Anchor::decode(&raw)
        .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;
    if &decoded != expected_anchor {
        return Err(CommercialError::DcanAnchorError(
            "packet DCAN anchor does not match expected L1 anchor".into(),
        ));
    }
    let path_refs: Vec<&str> = packet.audit_path_hex.iter().map(|s| s.as_str()).collect();
    verify_ductor_merkle_path(
        packet.entry_index,
        packet.entry_count,
        &packet.chain_hash_hex,
        &path_refs,
        &decoded.merkle_root,
    )
    .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorTrackRecord {
    pub vendor_pubkey: [u8; 33],
    pub contracts_completed: u32,
    pub milestones_completed: u32,
    pub milestones_on_time: u32,
    pub total_settled_atomic: u64,
    pub lien_waivers_signed: u32,
    pub blocking_punch_items_resolved: u32,
}

// ============================================================================
// 3. Transferable Homeowner Warranty & Maintenance Passport
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarrantyStatus {
    Active,
    VoidOnTransfer,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarrantyRecord {
    pub warranty_id: String,
    pub category: String, // e.g., "windows", "roof", "hvac", "solar"
    pub issuer_pubkey: [u8; 33],
    pub start_unix: u64,
    pub expires_unix: u64,
    pub transferable: bool,
    pub coverage_terms_digest: [u8; 32],
    pub status: WarrantyStatus,
    pub claims_fulfilled: u32,
}

/// Property-scoped Warranty & Maintenance Passport that survives home sales!
#[derive(Debug, Clone)]
pub struct WarrantyPassport {
    pub property_vault_id: String,
    pub current_owner_pubkey: [u8; 33],
    pub transfer_count: u32,
    pub warranties: BTreeMap<String, WarrantyRecord>,
    pub chain_hashes: Vec<String>,
}

impl WarrantyPassport {
    pub fn new(
        property_vault_id: impl Into<String>,
        owner_pubkey: [u8; 33],
    ) -> Result<Self, CommercialError> {
        let property_vault_id = property_vault_id.into();
        validate_id("property_vault_id", &property_vault_id)?;
        validate_compressed_pubkey(&owner_pubkey)
            .map_err(|e| CommercialError::InvalidInput(format!("owner_pubkey: {e}")))?;
        Ok(Self {
            property_vault_id,
            current_owner_pubkey: owner_pubkey,
            transfer_count: 0,
            warranties: BTreeMap::new(),
            chain_hashes: Vec::new(),
        })
    }

    pub fn register_warranty(
        &mut self,
        issuer_sk: &SecretKey,
        warranty_id: impl Into<String>,
        category: impl Into<String>,
        start_unix: u64,
        expires_unix: u64,
        transferable: bool,
        coverage_terms_digest: [u8; 32],
    ) -> Result<[u8; 32], CommercialError> {
        let warranty_id = warranty_id.into();
        let category = category.into();
        validate_id("warranty_id", &warranty_id)?;
        validate_id("category", &category)?;
        if start_unix == 0 || expires_unix <= start_unix || coverage_terms_digest == [0u8; 32] {
            return Err(CommercialError::InvalidInput(
                "invalid warranty window or zero coverage_terms_digest".into(),
            ));
        }
        if self.warranties.len() >= MAX_WARRANTIES_PER_PASSPORT {
            return Err(CommercialError::InvalidInput(format!(
                "passport warranty cap ({MAX_WARRANTIES_PER_PASSPORT}) reached"
            )));
        }
        let issuer_pk = issuer_sk.compressed_pubkey();
        let mut body = Vec::new();
        push_lp_str(&mut body, &self.property_vault_id);
        push_lp_str(&mut body, &warranty_id);
        push_lp_str(&mut body, &category);
        body.extend_from_slice(&start_unix.to_be_bytes());
        body.extend_from_slice(&expires_unix.to_be_bytes());
        body.push(u8::from(transferable));
        body.extend_from_slice(&coverage_terms_digest);
        let (digest, sig) = sign_typed(issuer_sk, "warranty_register/v1", &body);
        verify_typed(&issuer_pk, "warranty_register/v1", &body, &sig)?;

        self.warranties.insert(
            warranty_id.clone(),
            WarrantyRecord {
                warranty_id,
                category,
                issuer_pubkey: issuer_pk,
                start_unix,
                expires_unix,
                transferable,
                coverage_terms_digest,
                status: WarrantyStatus::Active,
                claims_fulfilled: 0,
            },
        );
        self.chain_hashes.push(hex::encode(&digest));
        Ok(digest)
    }

    /// Record a verified warranty claim fulfillment (fails closed if expired or voided).
    pub fn record_claim_fulfilled(
        &mut self,
        issuer_sk: &SecretKey,
        warranty_id: &str,
        now_unix: u64,
    ) -> Result<(), CommercialError> {
        let w = self
            .warranties
            .get_mut(warranty_id)
            .ok_or_else(|| CommercialError::WarrantyNotFound(warranty_id.to_string()))?;
        if issuer_sk.compressed_pubkey() != w.issuer_pubkey {
            return Err(CommercialError::UnauthorizedSigner(
                "only warranty issuer may record claim fulfillment".into(),
            ));
        }
        if w.status != WarrantyStatus::Active {
            return Err(CommercialError::WarrantyVoided);
        }
        if now_unix > w.expires_unix {
            return Err(CommercialError::WarrantyExpired {
                now_unix,
                expires_unix: w.expires_unix,
            });
        }
        w.claims_fulfilled = w.claims_fulfilled.saturating_add(1);
        let d = sha256(&[warranty_id.as_bytes(), &now_unix.to_be_bytes()].concat());
        self.chain_hashes.push(hex::encode(&d));
        Ok(())
    }

    /// One-click Home Sale Transfer: transfers all `transferable == true` warranties
    /// to `new_owner_pubkey` and automatically marks non-transferable ones `VoidOnTransfer`.
    pub fn transfer_to_new_owner(
        &mut self,
        current_owner_sk: &SecretKey,
        new_owner_pubkey: [u8; 33],
        sale_unix: u64,
    ) -> Result<(usize, usize, [u8; 32]), CommercialError> {
        if current_owner_sk.compressed_pubkey() != self.current_owner_pubkey {
            return Err(CommercialError::UnauthorizedSigner(
                "only current_owner_pubkey may transfer warranty passport".into(),
            ));
        }
        validate_compressed_pubkey(&new_owner_pubkey)
            .map_err(|e| CommercialError::InvalidInput(format!("new_owner_pubkey: {e}")))?;
        if new_owner_pubkey == self.current_owner_pubkey {
            return Err(CommercialError::InvalidInput(
                "new_owner_pubkey must differ from current owner".into(),
            ));
        }
        let mut body = Vec::new();
        push_lp_str(&mut body, &self.property_vault_id);
        body.extend_from_slice(&self.current_owner_pubkey);
        body.extend_from_slice(&new_owner_pubkey);
        body.extend_from_slice(&sale_unix.to_be_bytes());
        let (digest, sig) = sign_typed(current_owner_sk, "passport_transfer/v1", &body);
        verify_typed(&self.current_owner_pubkey, "passport_transfer/v1", &body, &sig)?;

        let mut transferred = 0usize;
        let mut voided = 0usize;
        for w in self.warranties.values_mut() {
            if w.status == WarrantyStatus::Active {
                if w.transferable {
                    transferred += 1;
                } else {
                    w.status = WarrantyStatus::VoidOnTransfer;
                    voided += 1;
                }
            }
        }
        self.current_owner_pubkey = new_owner_pubkey;
        self.transfer_count = self.transfer_count.saturating_add(1);
        self.chain_hashes.push(hex::encode(&digest));
        Ok((transferred, voided, digest))
    }

    /// Seal the full warranty passport history into a 65-byte Bitcoin L1 `DCAN` anchor.
    pub fn seal_dcan_anchor(&self, epoch_seq: u64) -> Result<DuctorL1Anchor, CommercialError> {
        let refs: Vec<&str> = self.chain_hashes.iter().map(|s| s.as_str()).collect();
        let root = ductor_merkle_root(&refs)
            .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;
        let anchor = DuctorL1Anchor {
            epoch_seq,
            entry_count: refs.len() as u32,
            merkle_root: root,
            profile_digest: ductor_profile_digest(COMMERCIAL_DESK_DCAN_PROFILE),
        };
        anchor
            .validate()
            .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;
        Ok(anchor)
    }
}

/// Neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`) and quote RFC-4180 CSV cells.
pub fn csv_safe_cell(raw: &str) -> String {
    let trimmed_start = raw.trim_start_matches(' ');
    let needs_neutralize = trimmed_start
        .chars()
        .next()
        .map(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'))
        .unwrap_or(false);
    let mut safe = if needs_neutralize {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    safe = safe.replace('\r', " ").replace('\n', " ");
    if safe.contains(',') || safe.contains('"') || safe.contains('\'') {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::address::Network;

    fn sk(seed: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = seed;
        SecretKey::from_bytes(b, Network::Regtest).expect("valid key")
    }

    fn op(seed: u8, vout: u32) -> OutPoint {
        OutPoint {
            txid: [seed; 32],
            vout,
        }
    }

    #[test]
    fn vendor_customer_milestone_retainage_supplier_split_waiver_punch_and_csv_e2e() {
        let vendor = sk(1);
        let customer = sk(2);
        let supplier = sk(3);

        // 10% retainage (1000 bps) on two milestones totaling 10_000_000_000 atomic (100.00000000 USDm)
        // Draw 1: 4B gross -> 3.6B net (2.0B window supplier + 1.6B contractor), 0.4B retainage
        // Draw 2: 6B gross -> 5.4B net (100% contractor), 0.6B retainage
        // Total retainage held = 1.0B atomic
        let specs = vec![
            MilestoneSpec {
                milestone_id: "ms-1-materials".into(),
                title: "Window Delivery & Deposit".into(),
                gross_amount_atomic: 4_000_000_000,
                due_unix: 1_800_050_000,
                require_lien_waiver: true,
                splits: vec![
                    DirectPaySplit {
                        payee_label: "Acme Glass Supply".into(),
                        payee_pubkey: supplier.compressed_pubkey(),
                        amount_atomic: 2_000_000_000,
                        role: "window_supplier".into(),
                    },
                    DirectPaySplit {
                        payee_label: "=CMD|' /C calc'!A0 Installer".into(), // CSV injection probe!
                        payee_pubkey: vendor.compressed_pubkey(),
                        amount_atomic: 1_600_000_000,
                        role: "general_contractor".into(),
                    },
                ],
            },
            MilestoneSpec {
                milestone_id: "ms-2-install".into(),
                title: "Installation Complete".into(),
                gross_amount_atomic: 6_000_000_000,
                due_unix: 1_800_100_000,
                require_lien_waiver: true,
                splits: vec![],
            },
        ];

        let mut contract = CommercialProjectContract::create(
            "job-2026-win-01",
            "vault-oak-st-42",
            31,
            "Apex Windows LLC",
            vendor.compressed_pubkey(),
            customer.compressed_pubkey(),
            1_000, // 10% retainage
            specs,
            1_800_000_000,
        )
        .unwrap();
        contract
            .add_private_customer_note("GATE-CODE-7741-PRIVATE-PHONE-555-0199")
            .unwrap();

        assert_eq!(contract.total_gross_atomic, 10_000_000_000);
        assert_eq!(contract.total_retainage_held_atomic, 1_000_000_000);

        // Draw 1 release MUST fail until BOTH supplier AND vendor sign conditional progress waivers!
        assert!(matches!(
            contract.release_milestone_draw("ms-1-materials", &customer, op(0x11, 0), 1_800_010_000),
            Err(CommercialError::LienWaiverRequired { ref missing_signers }) if missing_signers.len() == 2
        ));

        let w_sup = SignedLienWaiver {
            waiver_id: "lw-ms1-sup".into(),
            contract_id: "job-2026-win-01".into(),
            milestone_id: "ms-1-materials".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: 2_000_000_000,
            through_unix: 1_800_010_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Acme Glass Supply".into(),
            signature_der: Vec::new(),
        }
        .sign(&supplier);
        contract.submit_lien_waiver(w_sup, 1_800_010_000).unwrap();

        // Still blocked waiting on vendor waiver (missing 1)
        assert!(matches!(
            contract.release_milestone_draw("ms-1-materials", &customer, op(0x11, 0), 1_800_010_001),
            Err(CommercialError::LienWaiverRequired { ref missing_signers }) if missing_signers.len() == 1
        ));

        let w_ven1 = SignedLienWaiver {
            waiver_id: "lw-ms1-ven".into(),
            contract_id: "job-2026-win-01".into(),
            milestone_id: "ms-1-materials".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: 1_600_000_000,
            through_unix: 1_800_010_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Windows LLC".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        contract.submit_lien_waiver(w_ven1, 1_800_010_002).unwrap();

        // Now Draw 1 releases cleanly on time!
        contract
            .release_milestone_draw("ms-1-materials", &customer, op(0x11, 0), 1_800_010_005)
            .unwrap();

        // Draw 2: sign waiver & release
        let w_ven2 = SignedLienWaiver {
            waiver_id: "lw-ms2-ven".into(),
            contract_id: "job-2026-win-01".into(),
            milestone_id: "ms-2-install".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: 5_400_000_000,
            through_unix: 1_800_080_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Windows LLC".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        contract.submit_lien_waiver(w_ven2, 1_800_080_000).unwrap();
        contract
            .release_milestone_draw("ms-2-install", &customer, op(0x22, 0), 1_800_080_010)
            .unwrap();

        // Customer opens 1 Blocking punch item and 1 Minor item
        contract
            .add_punch_item(
                &customer,
                "punch-trim-gap",
                "Window #3 exterior flashing gap",
                PunchSeverity::Blocking,
                sha256(b"photo-before-gap"),
                1_800_081_000,
            )
            .unwrap();
        contract
            .add_punch_item(
                &customer,
                "punch-paint-smudge",
                "Minor touch-up paint on interior trim",
                PunchSeverity::Minor,
                sha256(b"photo-paint"),
                1_800_081_001,
            )
            .unwrap();

        // Retainage release MUST be blocked by the open Blocking punch item!
        assert_eq!(
            contract.release_final_retainage(&customer, op(0x33, 0), 1_800_082_000),
            Err(CommercialError::BlockingPunchListItemsOpen { open_count: 1 })
        );

        // Vendor fixes blocking item & customer accepts (Minor item stays open — does NOT block!)
        contract
            .vendor_mark_punch_fixed(&vendor, "punch-trim-gap", sha256(b"photo-fixed"), 1_800_083_000)
            .unwrap();
        contract
            .customer_accept_punch_item(&customer, "punch-trim-gap", 1_800_083_500)
            .unwrap();

        // Still blocked until vendor signs ConditionalFinal lien waiver!
        assert!(matches!(
            contract.release_final_retainage(&customer, op(0x33, 0), 1_800_084_000),
            Err(CommercialError::LienWaiverRequired { .. })
        ));

        let w_final = SignedLienWaiver {
            waiver_id: "lw-final".into(),
            contract_id: "job-2026-win-01".into(),
            milestone_id: "FINAL-RETAINAGE".into(),
            kind: LienWaiverKind::ConditionalFinal,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            through_unix: 1_800_084_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Windows LLC".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        contract.submit_lien_waiver(w_final, 1_800_084_000).unwrap();

        // Final retainage releases cleanly -> total settled == exact 10_000_000_000 (zero dust!)
        contract
            .release_final_retainage(&customer, op(0x33, 0), 1_800_084_500)
            .unwrap();
        assert_eq!(contract.total_net_released_atomic, 10_000_000_000);

        // Portable vendor track record reflects exact verified history
        let tr = contract.vendor_track_record();
        assert_eq!(tr.contracts_completed, 1);
        assert_eq!(tr.milestones_completed, 2);
        assert_eq!(tr.milestones_on_time, 2);
        assert_eq!(tr.lien_waivers_signed, 4);
        assert_eq!(tr.blocking_punch_items_resolved, 1);

        // Zero-PII Scoped Proof Packet for Lender verifies offline against 65-byte L1 DCAN anchor!
        let anchor = contract.seal_dcan_anchor(12).unwrap();
        let packet = contract
            .export_scoped_packet(PacketAudience::LenderDraw, 3, 12)
            .unwrap();
        assert!(!packet.payload_json.contains("GATE-CODE-7741"));
        verify_scoped_proof_packet(&packet, &anchor).unwrap();

        // Bookkeeping CSV neutralizes Excel/QuickBooks formula injection (`=CMD|...` -> `'=CMD|...`)
        let csv = contract.export_bookkeeping_csv(12).unwrap();
        assert!(csv.contains("\"'=CMD|' /C calc'!A0 Installer\""));
        assert!(csv.contains("FINAL-RETAINAGE"));
    }

    #[test]
    fn warranty_passport_survives_home_sale_and_seals_l1_dcan_anchor() {
        let owner1 = sk(20);
        let owner2 = sk(21);
        let roofer = sk(22);
        let window_co = sk(23);

        let mut passport = WarrantyPassport::new("vault-oak-st-42", owner1.compressed_pubkey()).unwrap();
        passport
            .register_warranty(
                &window_co,
                "war-windows-25yr",
                "windows",
                1_800_000_000,
                2_588_400_000,
                true, // transferable on home sale!
                sha256(b"25yr-transferable-window-seal-terms"),
            )
            .unwrap();
        passport
            .register_warranty(
                &roofer,
                "war-roof-labor-5yr",
                "roof",
                1_800_000_000,
                1_957_680_000,
                false, // non-transferable original-owner labor warranty
                sha256(b"5yr-original-owner-roof-labor"),
            )
            .unwrap();

        // Home sale transfers transferable window warranty to owner2 and voids non-transferable roof labor warranty
        let (transferred, voided, _) = passport
            .transfer_to_new_owner(&owner1, owner2.compressed_pubkey(), 1_820_000_000)
            .unwrap();
        assert_eq!(transferred, 1);
        assert_eq!(voided, 1);
        assert_eq!(passport.current_owner_pubkey, owner2.compressed_pubkey());
        assert_eq!(passport.warranties["war-windows-25yr"].status, WarrantyStatus::Active);
        assert_eq!(passport.warranties["war-roof-labor-5yr"].status, WarrantyStatus::VoidOnTransfer);

        // Claim on transferred active window warranty succeeds; claim on voided roof warranty fails closed
        passport
            .record_claim_fulfilled(&window_co, "war-windows-25yr", 1_830_000_000)
            .unwrap();
        assert_eq!(
            passport.record_claim_fulfilled(&roofer, "war-roof-labor-5yr", 1_830_000_000),
            Err(CommercialError::WarrantyVoided)
        );

        // Seals cleanly into 65-byte Bitcoin L1 DCAN anchor
        let anchor = passport.seal_dcan_anchor(5).unwrap();
        assert_eq!(anchor.encode().unwrap().len(), 65);
    }
}
