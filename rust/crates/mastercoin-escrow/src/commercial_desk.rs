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
    ductor_merkle_path, ductor_merkle_root, ductor_profile_digest, is_canonical_chain_hash,
    verify_ductor_merkle_path, DuctorL1Anchor, MAX_DUCTOR_WITNESS_WINDOW,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

/// Domain prefix for all Commercial Desk typed ECDSA signatures.
pub const COMMERCIAL_DESK_DOMAIN: &[u8] = b"mastercoin-commercial-desk-v1\0";
/// Protocol version bound into every typed signature digest.
pub const COMMERCIAL_DESK_VERSION: u8 = 1;
/// Witness profile name hashed into Bitcoin L1 `DCAN` `profile_digest` (16 bytes) for contracts.
pub const COMMERCIAL_DESK_DCAN_PROFILE: &str = "mastercoin-commercial-desk/v1";
/// Distinct witness profile name hashed into Bitcoin L1 `DCAN` `profile_digest` for Warranty Passports.
pub const WARRANTY_PASSPORT_DCAN_PROFILE: &str = "mastercoin-warranty-passport/v1";
/// Genesis previous chain hash (64 lowercase ASCII zero hex digits) for entry index 0.
pub const COMMERCIAL_GENESIS_CHAIN_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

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
/// Omni consensus signed 64-bit token amount ceiling (`i64::MAX as u64`).
const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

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
        if self.amount_atomic > MAX_INT_8_BYTES {
            return Err(CommercialError::InvalidInput(format!(
                "lien waiver amount_atomic {} exceeds Omni MAX_INT_8_BYTES ({MAX_INT_8_BYTES})",
                self.amount_atomic
            )));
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
    pub prev_chain_hash_hex: String,
    pub event_id: String,
    pub kind: String,
    pub digest: [u8; 32],
    pub recorded_unix: u64,
    pub contract_id: String,
    pub property_vault_id: String,
    pub property_id: u32,
    pub vendor_pubkey: [u8; 33],
    pub customer_pubkey: [u8; 33],
    pub total_gross_atomic: u64,
    pub total_net_released_atomic: u64,
    pub retainage_released: bool,
    pub open_blocking_punch_items: usize,
    pub chain_hash_hex: String,
}

impl CommercialAuditEntry {
    /// Deterministic domain-separated chain hash committing to both the audit event
    /// and the exact contract snapshot state at the moment the event was recorded.
    pub fn compute_chain_hash(&self) -> String {
        let mut pre = Vec::new();
        pre.extend_from_slice(b"mastercoin-commercial-chain-v1\0");
        push_lp_str(&mut pre, &self.prev_chain_hash_hex);
        push_lp_str(&mut pre, &self.event_id);
        push_lp_str(&mut pre, &self.kind);
        pre.extend_from_slice(&self.digest);
        pre.extend_from_slice(&self.recorded_unix.to_be_bytes());
        push_lp_str(&mut pre, &self.contract_id);
        push_lp_str(&mut pre, &self.property_vault_id);
        pre.extend_from_slice(&self.property_id.to_be_bytes());
        pre.extend_from_slice(&self.vendor_pubkey);
        pre.extend_from_slice(&self.customer_pubkey);
        pre.extend_from_slice(&self.total_gross_atomic.to_be_bytes());
        pre.extend_from_slice(&self.total_net_released_atomic.to_be_bytes());
        pre.push(u8::from(self.retainage_released));
        pre.extend_from_slice(&(self.open_blocking_punch_items as u64).to_be_bytes());
        hex::encode(&sha256(&pre))
    }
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
    if gross_amount_atomic > MAX_INT_8_BYTES {
        return Err(CommercialError::InvalidInput(format!(
            "gross_amount_atomic {gross_amount_atomic} exceeds Omni MAX_INT_8_BYTES ({MAX_INT_8_BYTES})"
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
        if property_id == 0 || created_unix == 0 {
            return Err(CommercialError::InvalidInput(
                "property_id and created_unix must be >= 1".into(),
            ));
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
            if spec.gross_amount_atomic > MAX_INT_8_BYTES {
                return Err(CommercialError::InvalidInput(format!(
                    "milestone gross_amount_atomic {} exceeds Omni MAX_INT_8_BYTES ({MAX_INT_8_BYTES})",
                    spec.gross_amount_atomic
                )));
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
                    if sp.amount_atomic == 0 || sp.amount_atomic > MAX_INT_8_BYTES {
                        return Err(CommercialError::InvalidInput(format!(
                            "split amount_atomic must be in 1..={MAX_INT_8_BYTES}"
                        )));
                    }
                    if !seen_payees.insert(sp.payee_pubkey) {
                        return Err(CommercialError::InvalidInput(
                            "duplicate payee_pubkey in milestone splits".into(),
                        ));
                    }
                    split_sum = split_sum.checked_add(sp.amount_atomic).ok_or_else(|| {
                        CommercialError::InvalidInput("split sum overflow".into())
                    })?;
                    if split_sum > MAX_INT_8_BYTES {
                        return Err(CommercialError::InvalidInput(format!(
                            "milestone split sum {split_sum} exceeds Omni MAX_INT_8_BYTES ({MAX_INT_8_BYTES})"
                        )));
                    }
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
            if total_gross > MAX_INT_8_BYTES {
                return Err(CommercialError::InvalidInput(format!(
                    "contract total_gross_atomic {total_gross} exceeds Omni MAX_INT_8_BYTES ({MAX_INT_8_BYTES})"
                )));
            }
            total_ret = total_ret
                .checked_add(ret_held)
                .ok_or_else(|| CommercialError::InvalidInput("retainage total overflow".into()))?;
            if total_ret > MAX_INT_8_BYTES {
                return Err(CommercialError::InvalidInput(format!(
                    "contract total_retainage_held_atomic {total_ret} exceeds Omni MAX_INT_8_BYTES ({MAX_INT_8_BYTES})"
                )));
            }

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
        let mut init_body = Vec::new();
        push_lp_str(&mut init_body, &contract.contract_id);
        push_lp_str(&mut init_body, &contract.property_vault_id);
        init_body.extend_from_slice(&contract.property_id.to_be_bytes());
        init_body.extend_from_slice(&contract.vendor_pubkey);
        init_body.extend_from_slice(&contract.customer_pubkey);
        init_body.extend_from_slice(&contract.retainage_bps.to_be_bytes());
        init_body.extend_from_slice(&contract.total_gross_atomic.to_be_bytes());
        init_body.extend_from_slice(&contract.total_retainage_held_atomic.to_be_bytes());
        let init_digest = typed_digest("commercial_contract/v1", &init_body);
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
                let expected_retainage_match = self.total_retainage_held_atomic > 0
                    && waiver.amount_atomic == self.total_retainage_held_atomic;
                if !expected_retainage_match && waiver.amount_atomic != self.total_gross_atomic {
                    return Err(CommercialError::InvalidInput(
                        "final lien waiver amount must cover retainage or full contract total".into(),
                    ));
                }
                if waiver.kind == LienWaiverKind::ConditionalFinal {
                    if self.retainage_released {
                        return Err(CommercialError::InvalidState(
                            "cannot submit conditional final waiver after final retainage release"
                                .into(),
                        ));
                    }
                    if matches!(
                        self.final_waivers.get(&waiver.claimant_pubkey).map(|w| w.kind),
                        Some(LienWaiverKind::UnconditionalFinal)
                    ) {
                        return Err(CommercialError::InvalidState(
                            "cannot downgrade unconditional final waiver to conditional".into(),
                        ));
                    }
                } else {
                    if !self.retainage_released {
                        return Err(CommercialError::InvalidState(
                            "unconditional final waiver requires final retainage already released"
                                .into(),
                        ));
                    }
                    if self.retainage_outpoint.is_none()
                        || waiver.settlement_outpoint != self.retainage_outpoint
                    {
                        return Err(CommercialError::InvalidInput(
                            "unconditional final waiver settlement_outpoint does not match retainage_outpoint"
                                .into(),
                        ));
                    }
                    if matches!(
                        self.final_waivers.get(&waiver.claimant_pubkey).map(|w| w.kind),
                        Some(LienWaiverKind::UnconditionalFinal)
                    ) {
                        return Err(CommercialError::InvalidState(
                            "unconditional final waiver already recorded".into(),
                        ));
                    }
                }
                self.ensure_can_record_event(now_unix)?;
                let ev_id = format!("waiver-final-{}", waiver.waiver_id);
                self.final_waivers.insert(waiver.claimant_pubkey, waiver);
                self.record_event(&ev_id, "lien_waiver/v1", digest, now_unix)?;
                Ok(digest)
            }
            LienWaiverKind::ConditionalProgress | LienWaiverKind::UnconditionalProgress => {
                let ms_idx = self
                    .milestones
                    .iter()
                    .position(|m| m.milestone_id == waiver.milestone_id)
                    .ok_or_else(|| CommercialError::MilestoneNotFound(waiver.milestone_id.clone()))?;
                {
                    let ms = &self.milestones[ms_idx];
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
                    if waiver.kind == LienWaiverKind::ConditionalProgress {
                        if ms.status == MilestoneStatus::Released {
                            return Err(CommercialError::InvalidState(
                                "cannot submit conditional progress waiver after milestone release"
                                    .into(),
                            ));
                        }
                    } else {
                        if ms.status != MilestoneStatus::Released {
                            return Err(CommercialError::InvalidState(
                                "unconditional progress waiver requires milestone already Released".into(),
                            ));
                        }
                        if ms.settlement_outpoint.is_none()
                            || waiver.settlement_outpoint != ms.settlement_outpoint
                        {
                            return Err(CommercialError::InvalidInput(
                                "unconditional progress waiver settlement_outpoint does not match milestone settlement_outpoint"
                                    .into(),
                            ));
                        }
                        if ms.unconditional_waivers.contains_key(&waiver.claimant_pubkey) {
                            return Err(CommercialError::InvalidState(
                                "unconditional progress waiver already recorded for claimant".into(),
                            ));
                        }
                    }
                }
                self.ensure_can_record_event(now_unix)?;
                let ev_id = format!("waiver-{}", waiver.waiver_id);
                if waiver.kind == LienWaiverKind::ConditionalProgress {
                    self.milestones[ms_idx]
                        .conditional_waivers
                        .insert(waiver.claimant_pubkey, waiver);
                } else {
                    self.milestones[ms_idx]
                        .unconditional_waivers
                        .insert(waiver.claimant_pubkey, waiver);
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
        self.ensure_can_record_event(now_unix)?;

        let net_amount = self.milestones[idx].net_release_atomic;
        let next_released = self
            .total_net_released_atomic
            .checked_add(net_amount)
            .ok_or_else(|| CommercialError::InvalidInput("released sum overflow".into()))?;
        if next_released > self.total_gross_atomic || next_released > MAX_INT_8_BYTES {
            return Err(CommercialError::InvalidState(
                "released sum exceeds contract total_gross_atomic".into(),
            ));
        }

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
        self.total_net_released_atomic = next_released;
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
        if reported_evidence_hash == [0u8; 32] || now_unix == 0 {
            return Err(CommercialError::InvalidInput(
                "reported_evidence_hash and now_unix must be non-zero".into(),
            ));
        }
        if self.retainage_released && severity == PunchSeverity::Blocking {
            return Err(CommercialError::InvalidState(
                "cannot add blocking punch-list item after final retainage has been released"
                    .into(),
            ));
        }
        if self.punch_list.contains_key(&item_id) {
            return Err(CommercialError::InvalidState(format!(
                "punch-list item '{item_id}' already exists and cannot be overwritten"
            )));
        }
        if self.punch_list.len() >= MAX_PUNCH_LIST_ITEMS {
            return Err(CommercialError::InvalidInput(format!(
                "punch-list item cap ({MAX_PUNCH_LIST_ITEMS}) reached"
            )));
        }
        self.ensure_can_record_event(now_unix)?;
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
        {
            let item = self
                .punch_list
                .get(item_id)
                .ok_or_else(|| CommercialError::PunchItemNotFound(item_id.to_string()))?;
            if item.status == PunchStatus::CustomerAccepted {
                return Err(CommercialError::InvalidState(
                    "punch item already accepted by customer".into(),
                ));
            }
        }
        self.ensure_can_record_event(now_unix)?;
        if let Some(item) = self.punch_list.get_mut(item_id) {
            item.fix_evidence_hash = Some(fix_evidence_hash);
            item.status = PunchStatus::VendorMarkedFixed;
        }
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
        let fix_hash = {
            let item = self
                .punch_list
                .get(item_id)
                .ok_or_else(|| CommercialError::PunchItemNotFound(item_id.to_string()))?;
            if item.status == PunchStatus::CustomerAccepted {
                return Err(CommercialError::InvalidState(
                    "punch item already accepted by customer".into(),
                ));
            }
            if item.status != PunchStatus::VendorMarkedFixed {
                return Err(CommercialError::InvalidState(
                    "vendor has not submitted fix evidence yet".into(),
                ));
            }
            item.fix_evidence_hash.ok_or_else(|| {
                CommercialError::InvalidState("vendor has not submitted fix evidence yet".into())
            })?
        };
        self.ensure_can_record_event(now_unix)?;
        if let Some(item) = self.punch_list.get_mut(item_id) {
            item.status = PunchStatus::CustomerAccepted;
            item.resolved_unix = Some(now_unix);
        }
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
        if !self.final_waivers.contains_key(&self.vendor_pubkey) {
            return Err(CommercialError::LienWaiverRequired {
                missing_signers: vec![self.vendor_pubkey],
            });
        }
        self.ensure_can_record_event(now_unix)?;

        let next_released = self
            .total_net_released_atomic
            .checked_add(self.total_retainage_held_atomic)
            .ok_or_else(|| CommercialError::InvalidInput("released sum overflow".into()))?;
        if next_released > self.total_gross_atomic || next_released > MAX_INT_8_BYTES {
            return Err(CommercialError::InvalidState(
                "released sum exceeds contract total_gross_atomic".into(),
            ));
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
        self.total_net_released_atomic = next_released;
        self.record_event("retainage-released", "retainage_release/v1", digest, now_unix)?;
        Ok(digest)
    }

    fn ensure_can_record_event(&self, recorded_unix: u64) -> Result<(), CommercialError> {
        if recorded_unix == 0 {
            return Err(CommercialError::InvalidInput(
                "recorded_unix / now_unix must be > 0".into(),
            ));
        }
        if self.audit_log.len() >= MAX_DUCTOR_WITNESS_WINDOW {
            return Err(CommercialError::DcanAnchorError(
                "audit log exceeds MAX_DUCTOR_WITNESS_WINDOW".into(),
            ));
        }
        Ok(())
    }

    fn record_event(
        &mut self,
        event_id: &str,
        kind: &str,
        digest: [u8; 32],
        recorded_unix: u64,
    ) -> Result<(), CommercialError> {
        self.ensure_can_record_event(recorded_unix)?;
        let prev = self
            .audit_log
            .last()
            .map(|e| e.chain_hash_hex.clone())
            .unwrap_or_else(|| COMMERCIAL_GENESIS_CHAIN_HASH.to_string());
        let mut entry = CommercialAuditEntry {
            prev_chain_hash_hex: prev,
            event_id: event_id.to_string(),
            kind: kind.to_string(),
            digest,
            recorded_unix,
            contract_id: self.contract_id.clone(),
            property_vault_id: self.property_vault_id.clone(),
            property_id: self.property_id,
            vendor_pubkey: self.vendor_pubkey,
            customer_pubkey: self.customer_pubkey,
            total_gross_atomic: self.total_gross_atomic,
            total_net_released_atomic: self.total_net_released_atomic,
            retainage_released: self.retainage_released,
            open_blocking_punch_items: self.open_blocking_punch_count(),
            chain_hash_hex: String::new(),
        };
        entry.chain_hash_hex = entry.compute_chain_hash();
        self.audit_log.push(entry);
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

    /// Generate an authenticated zero-PII scoped proof packet for a Lender, Insurer, or Home Buyer.
    ///
    /// Signed by an anchored contract party (`customer_pubkey` or `vendor_pubkey`) so that
    /// `audience`, `payload_json`, `entry_index`, `entry_count`, and the historical contract
    /// snapshot at `entry_index` are all cryptographically bound to the Bitcoin L1 `DCAN` anchor.
    pub fn export_scoped_packet(
        &self,
        signer_sk: &SecretKey,
        audience: PacketAudience,
        entry_index: usize,
        epoch_seq: u64,
    ) -> Result<ScopedProofPacket, CommercialError> {
        let signer_pk = signer_sk.compressed_pubkey();
        if signer_pk != self.customer_pubkey && signer_pk != self.vendor_pubkey {
            return Err(CommercialError::UnauthorizedSigner(
                "only customer_pubkey or vendor_pubkey may export scoped proof packets".into(),
            ));
        }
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
        let entry = self.audit_log[entry_index].clone();
        let payload_json = build_scoped_payload_json(audience, &entry, &anchor_hex);
        for secret in &self.private_customer_notes {
            if !secret.is_empty() && payload_json.contains(secret.as_str()) {
                return Err(CommercialError::PrivacyLeakDetected);
            }
        }
        let sig_body = scoped_packet_signing_payload(
            audience,
            entry_index,
            self.audit_log.len(),
            &entry.chain_hash_hex,
            &anchor_hex,
            &payload_json,
        );
        let (_, packet_signature_der) = sign_typed(signer_sk, "scoped_proof_packet/v1", &sig_body);
        Ok(ScopedProofPacket {
            audience,
            entry_index,
            entry_count: self.audit_log.len(),
            chain_hash_hex: entry.chain_hash_hex.clone(),
            disclosed_entry: entry,
            audit_path_hex: path,
            anchor_bytes_hex: anchor_hex,
            payload_json,
            signer_pubkey: signer_pk,
            packet_signature_der,
        })
    }
}

fn build_scoped_payload_json(
    audience: PacketAudience,
    entry: &CommercialAuditEntry,
    anchor_hex: &str,
) -> String {
    format!(
        "{{\"schema\":\"mastercoin.scoped-packet/v1\",\"audience\":\"{}\",\"contract_id\":\"{}\",\"property_vault_id\":\"{}\",\"property_id\":{},\"total_gross_atomic\":{},\"total_net_released_atomic\":{},\"retainage_released\":{},\"open_blocking_punch_items\":{},\"event_id\":\"{}\",\"event_kind\":\"{}\",\"recorded_unix\":{},\"dcan_anchor_hex\":\"{}\"}}",
        audience.as_str(),
        escape_json(&entry.contract_id),
        escape_json(&entry.property_vault_id),
        entry.property_id,
        entry.total_gross_atomic,
        entry.total_net_released_atomic,
        entry.retainage_released,
        entry.open_blocking_punch_items,
        escape_json(&entry.event_id),
        escape_json(&entry.kind),
        entry.recorded_unix,
        anchor_hex,
    )
}

fn scoped_packet_signing_payload(
    audience: PacketAudience,
    entry_index: usize,
    entry_count: usize,
    chain_hash_hex: &str,
    anchor_bytes_hex: &str,
    payload_json: &str,
) -> Vec<u8> {
    let payload_hash = sha256(payload_json.as_bytes());
    let mut body = Vec::new();
    push_lp_str(&mut body, audience.as_str());
    body.extend_from_slice(&(entry_index as u64).to_be_bytes());
    body.extend_from_slice(&(entry_count as u64).to_be_bytes());
    push_lp_str(&mut body, chain_hash_hex);
    push_lp_str(&mut body, anchor_bytes_hex);
    body.extend_from_slice(&payload_hash);
    body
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
    pub disclosed_entry: CommercialAuditEntry,
    pub chain_hash_hex: String,
    pub audit_path_hex: Vec<String>,
    pub anchor_bytes_hex: String,
    pub payload_json: String,
    pub signer_pubkey: [u8; 33],
    pub packet_signature_der: Vec<u8>,
}

pub fn verify_scoped_proof_packet(
    packet: &ScopedProofPacket,
    expected_anchor: &DuctorL1Anchor,
) -> Result<(), CommercialError> {
    expected_anchor
        .validate()
        .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;
    let raw = hex::decode(&packet.anchor_bytes_hex)
        .map_err(|e| CommercialError::DcanAnchorError(format!("anchor hex: {e}")))?;
    let decoded = DuctorL1Anchor::decode(&raw)
        .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;
    let canonical_anchor_hex = hex::encode(
        &decoded
            .encode()
            .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?,
    );
    if packet.anchor_bytes_hex != canonical_anchor_hex {
        return Err(CommercialError::DcanAnchorError(
            "packet anchor_bytes_hex must be canonical lowercase hex".into(),
        ));
    }
    if &decoded != expected_anchor {
        return Err(CommercialError::DcanAnchorError(
            "packet DCAN anchor does not match expected L1 anchor".into(),
        ));
    }
    if decoded.profile_digest != ductor_profile_digest(COMMERCIAL_DESK_DCAN_PROFILE) {
        return Err(CommercialError::DcanAnchorError(
            "DCAN anchor profile_digest does not match commercial desk profile".into(),
        ));
    }
    if packet.entry_count != decoded.entry_count as usize {
        return Err(CommercialError::DcanAnchorError(format!(
            "packet entry_count ({}) does not match DCAN anchor entry_count ({})",
            packet.entry_count, decoded.entry_count
        )));
    }

    let entry = &packet.disclosed_entry;
    validate_id("contract_id", &entry.contract_id)?;
    validate_id("property_vault_id", &entry.property_vault_id)?;
    validate_id("event_id", &entry.event_id)?;
    validate_id("kind", &entry.kind)?;
    if entry.property_id == 0 || entry.recorded_unix == 0 {
        return Err(CommercialError::DcanAnchorError(
            "disclosed entry property_id and recorded_unix must be > 0".into(),
        ));
    }
    if entry.total_gross_atomic == 0 || entry.total_gross_atomic > MAX_INT_8_BYTES {
        return Err(CommercialError::DcanAnchorError(format!(
            "disclosed entry total_gross_atomic {} must be in 1..={MAX_INT_8_BYTES}",
            entry.total_gross_atomic
        )));
    }
    if entry.total_net_released_atomic > MAX_INT_8_BYTES
        || entry.total_net_released_atomic > entry.total_gross_atomic
    {
        return Err(CommercialError::DcanAnchorError(format!(
            "disclosed entry total_net_released_atomic ({}) exceeds total_gross_atomic ({}) or MAX_INT_8_BYTES",
            entry.total_net_released_atomic, entry.total_gross_atomic
        )));
    }
    validate_compressed_pubkey(&entry.vendor_pubkey)
        .map_err(|e| CommercialError::DcanAnchorError(format!("vendor_pubkey: {e}")))?;
    validate_compressed_pubkey(&entry.customer_pubkey)
        .map_err(|e| CommercialError::DcanAnchorError(format!("customer_pubkey: {e}")))?;
    if entry.vendor_pubkey == entry.customer_pubkey {
        return Err(CommercialError::DcanAnchorError(
            "disclosed entry vendor_pubkey and customer_pubkey must be distinct".into(),
        ));
    }
    if !is_canonical_chain_hash(&entry.prev_chain_hash_hex) {
        return Err(CommercialError::DcanAnchorError(
            "disclosed entry prev_chain_hash_hex is not canonical lowercase hex".into(),
        ));
    }
    if packet.entry_index == 0 {
        if entry.prev_chain_hash_hex != COMMERCIAL_GENESIS_CHAIN_HASH {
            return Err(CommercialError::DcanAnchorError(
                "entry_index 0 must link to genesis prev_chain_hash_hex".into(),
            ));
        }
    } else if entry.prev_chain_hash_hex == COMMERCIAL_GENESIS_CHAIN_HASH {
        return Err(CommercialError::DcanAnchorError(
            "non-genesis entry cannot use genesis prev_chain_hash_hex".into(),
        ));
    }

    let recomputed_chain_hash = entry.compute_chain_hash();
    if entry.chain_hash_hex != recomputed_chain_hash
        || packet.chain_hash_hex != recomputed_chain_hash
    {
        return Err(CommercialError::DcanAnchorError(
            "disclosed entry snapshot does not hash to packet chain_hash_hex".into(),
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
    .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;

    let expected_payload =
        build_scoped_payload_json(packet.audience, entry, &canonical_anchor_hex);
    if packet.payload_json != expected_payload {
        return Err(CommercialError::DcanAnchorError(
            "packet payload_json does not match canonical anchored snapshot and audience".into(),
        ));
    }

    if packet.signer_pubkey != entry.customer_pubkey
        && packet.signer_pubkey != entry.vendor_pubkey
    {
        return Err(CommercialError::UnauthorizedSigner(
            "scoped proof packet signer is not an anchored contract party".into(),
        ));
    }
    let sig_body = scoped_packet_signing_payload(
        packet.audience,
        packet.entry_index,
        packet.entry_count,
        &packet.chain_hash_hex,
        &canonical_anchor_hex,
        &packet.payload_json,
    );
    verify_typed(
        &packet.signer_pubkey,
        "scoped_proof_packet/v1",
        &sig_body,
        &packet.packet_signature_der,
    )?;
    Ok(())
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

impl WarrantyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::VoidOnTransfer => "void_on_transfer",
            Self::Revoked => "revoked",
        }
    }
    pub fn parse(s: &str) -> Result<Self, CommercialError> {
        match s {
            "active" => Ok(Self::Active),
            "void_on_transfer" => Ok(Self::VoidOnTransfer),
            "revoked" => Ok(Self::Revoked),
            other => Err(CommercialError::InvalidInput(format!(
                "unknown warranty status '{other}'"
            ))),
        }
    }
}

/// Canonical `warranty_register/v1` payload (see `WarrantyPassport::register_warranty`).
/// Binds the genesis owner and the predecessor chain hash so the issuer
/// signature cannot be replayed onto a hijacked or truncated passport.
pub fn warranty_register_payload(
    property_vault_id: &str,
    warranty_id: &str,
    category: &str,
    start_unix: u64,
    expires_unix: u64,
    transferable: bool,
    coverage_terms_digest: &[u8; 32],
    genesis_owner_pubkey: &[u8; 33],
    prev_chain_hash: &str,
) -> Vec<u8> {
    let mut body = Vec::new();
    push_lp_str(&mut body, property_vault_id);
    push_lp_str(&mut body, warranty_id);
    push_lp_str(&mut body, category);
    body.extend_from_slice(&start_unix.to_be_bytes());
    body.extend_from_slice(&expires_unix.to_be_bytes());
    body.push(u8::from(transferable));
    body.extend_from_slice(coverage_terms_digest);
    body.extend_from_slice(genesis_owner_pubkey);
    push_lp_str(&mut body, prev_chain_hash);
    body
}

/// Canonical `passport_transfer/v1` payload (see `WarrantyPassport::transfer_to_new_owner`).
/// Binds the genesis owner and the predecessor chain hash.
pub fn passport_transfer_payload(
    property_vault_id: &str,
    from_pubkey: &[u8; 33],
    to_pubkey: &[u8; 33],
    sale_unix: u64,
    genesis_owner_pubkey: &[u8; 33],
    prev_chain_hash: &str,
) -> Vec<u8> {
    let mut body = Vec::new();
    push_lp_str(&mut body, property_vault_id);
    body.extend_from_slice(from_pubkey);
    body.extend_from_slice(to_pubkey);
    body.extend_from_slice(&sale_unix.to_be_bytes());
    body.extend_from_slice(genesis_owner_pubkey);
    push_lp_str(&mut body, prev_chain_hash);
    body
}

#[allow(clippy::too_many_arguments)]
pub fn verify_warranty_register_sig(
    issuer_pubkey: &[u8; 33],
    property_vault_id: &str,
    warranty_id: &str,
    category: &str,
    start_unix: u64,
    expires_unix: u64,
    transferable: bool,
    coverage_terms_digest: &[u8; 32],
    genesis_owner_pubkey: &[u8; 33],
    prev_chain_hash: &str,
    sig: &[u8],
) -> Result<[u8; 32], CommercialError> {
    verify_typed(
        issuer_pubkey,
        "warranty_register/v1",
        &warranty_register_payload(
            property_vault_id,
            warranty_id,
            category,
            start_unix,
            expires_unix,
            transferable,
            coverage_terms_digest,
            genesis_owner_pubkey,
            prev_chain_hash,
        ),
        sig,
    )
}

pub fn verify_passport_transfer_sig(
    from_pubkey: &[u8; 33],
    property_vault_id: &str,
    to_pubkey: &[u8; 33],
    sale_unix: u64,
    genesis_owner_pubkey: &[u8; 33],
    prev_chain_hash: &str,
    sig: &[u8],
) -> Result<[u8; 32], CommercialError> {
    verify_typed(
        from_pubkey,
        "passport_transfer/v1",
        &passport_transfer_payload(property_vault_id, from_pubkey, to_pubkey, sale_unix, genesis_owner_pubkey, prev_chain_hash),
        sig,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarrantyChainEvent {
    pub event_id: String,
    pub kind: String,
    pub recorded_unix: u64,
    pub sig: Vec<u8>,
}

fn warranty_register_chain_digest(register_digest: &[u8; 32], issuer_pubkey: &[u8; 33]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(41 + 32 + 33);
    pre.extend_from_slice(b"mastercoin-warranty-register-issuer-v1\0");
    pre.extend_from_slice(register_digest);
    pre.extend_from_slice(issuer_pubkey);
    sha256(&pre)
}

fn warranty_claim_payload(property_vault_id: &str, warranty_id: &str, issuer_pubkey: &[u8; 33], next_claims: u32, now_unix: u64, genesis_owner_pubkey: &[u8; 33], prev_chain_hash: &str) -> Vec<u8> {
    let mut body = Vec::new();
    push_lp_str(&mut body, property_vault_id);
    push_lp_str(&mut body, warranty_id);
    body.extend_from_slice(issuer_pubkey);
    body.extend_from_slice(&next_claims.to_be_bytes());
    body.extend_from_slice(&now_unix.to_be_bytes());
    body.extend_from_slice(genesis_owner_pubkey);
    push_lp_str(&mut body, prev_chain_hash);
    body
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarrantyTransferRecord {
    pub from_pubkey: [u8; 33],
    pub to_pubkey: [u8; 33],
    pub sale_unix: u64,
    pub owner_sig: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarrantyAttestationEntry {
    pub warranty_id: String,
    pub category: String,
    pub issuer_pubkey: [u8; 33],
    pub start_unix: u64,
    pub expires_unix: u64,
    pub transferable: bool,
    pub coverage_terms_digest: [u8; 32],
    pub status: WarrantyStatus,
    pub claims_fulfilled: u32,
    pub issuer_sig: Vec<u8>,
}

/// Public, offline-verifiable warranty attestation (v1). Sigs use the existing
/// `mastercoin-commercial-desk-v1` typed domains (`warranty_register/v1`,
/// `passport_transfer/v1`); no new signature scheme is introduced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarrantyAttestation {
    pub v: u8,
    pub property_ref: String,
    pub genesis_owner_pubkey: [u8; 33],
    pub owner_pubkey: [u8; 33],
    pub warranties: Vec<WarrantyAttestationEntry>,
    pub transfers: Vec<WarrantyTransferRecord>,
    pub chain_hashes: Vec<String>,
    pub chain_events: Vec<WarrantyChainEvent>,
}

impl WarrantyAttestation {
    pub fn build(
        passport: &WarrantyPassport,
        issuer_sigs: &BTreeMap<String, Vec<u8>>,
        transfers: &[WarrantyTransferRecord],
    ) -> Result<Self, CommercialError> {
        let mut warranties = Vec::with_capacity(passport.warranties.len());
        for w in passport.warranties.values() {
            let sig = issuer_sigs.get(&w.warranty_id).cloned().ok_or_else(|| {
                CommercialError::InvalidInput(format!(
                    "missing issuer signature for warranty '{}'",
                    w.warranty_id
                ))
            })?;
            warranties.push(WarrantyAttestationEntry {
                warranty_id: w.warranty_id.clone(),
                category: w.category.clone(),
                issuer_pubkey: w.issuer_pubkey,
                start_unix: w.start_unix,
                expires_unix: w.expires_unix,
                transferable: w.transferable,
                coverage_terms_digest: w.coverage_terms_digest,
                status: w.status,
                claims_fulfilled: w.claims_fulfilled,
                issuer_sig: sig,
            });
        }
        Ok(Self {
            v: 1,
            property_ref: passport.property_vault_id.clone(),
            genesis_owner_pubkey: passport.genesis_owner_pubkey,
            owner_pubkey: passport.current_owner_pubkey,
            warranties,
            transfers: transfers.to_vec(),
            chain_hashes: passport.chain_hashes.clone(),
            chain_events: passport.chain_events.clone(),
        })
    }

    pub fn verify(&self, anchor: Option<&DuctorL1Anchor>) -> Result<(), CommercialError> {
        if self.v != 1 {
            return Err(CommercialError::InvalidInput(format!(
                "unsupported attestation version {}",
                self.v
            )));
        }
        validate_id("property_ref", &self.property_ref)?;
        validate_compressed_pubkey(&self.genesis_owner_pubkey)
            .map_err(|e| CommercialError::InvalidInput(format!("genesis_owner_pubkey: {e}")))?;
        validate_compressed_pubkey(&self.owner_pubkey)
            .map_err(|e| CommercialError::InvalidInput(format!("owner_pubkey: {e}")))?;
        if self.transfers.is_empty() && self.owner_pubkey != self.genesis_owner_pubkey {
            return Err(CommercialError::InvalidInput(
                "owner_pubkey does not match genesis owner (no transfers)".into(),
            ));
        }
        if let Some(first) = self.transfers.first() {
            if first.from_pubkey != self.genesis_owner_pubkey {
                return Err(CommercialError::InvalidInput(
                    "first transfer does not originate from genesis owner".into(),
                ));
            }
        }
        if self.warranties.len() > MAX_WARRANTIES_PER_PASSPORT {
            return Err(CommercialError::InvalidInput(
                "too many warranties in attestation".into(),
            ));
        }
        if self.transfers.len() > MAX_DUCTOR_WITNESS_WINDOW || self.chain_hashes.len() > MAX_DUCTOR_WITNESS_WINDOW || self.chain_events.len() > MAX_DUCTOR_WITNESS_WINDOW {
            return Err(CommercialError::InvalidInput("attestation exceeds witness window cap".into()));
        }
        if self.chain_events.len() != self.chain_hashes.len() {
            return Err(CommercialError::InvalidInput("chain_events count does not match chain_hashes count".into()));
        }
        let mut seen = BTreeSet::new();
        let mut claim_events: u64 = 0;
        for w in &self.warranties {
            validate_id("warranty_id", &w.warranty_id)?;
            validate_id("category", &w.category)?;
            if !seen.insert(w.warranty_id.clone()) {
                return Err(CommercialError::InvalidInput(format!(
                    "duplicate warranty '{}'",
                    w.warranty_id
                )));
            }
            if w.start_unix == 0 || w.expires_unix <= w.start_unix {
                return Err(CommercialError::InvalidInput(
                    "invalid warranty window in attestation".into(),
                ));
            }
            if w.coverage_terms_digest == [0u8; 32] {
                return Err(CommercialError::InvalidInput(
                    "zero coverage_terms_digest in attestation".into(),
                ));
            }
            if w.issuer_sig.is_empty() {
                return Err(CommercialError::InvalidSignature(format!(
                    "missing issuer signature for warranty '{}'",
                    w.warranty_id
                )));
            }
            // Full issuer-signature verification happens in the chain-event
            // loop below, where the predecessor hash bound into the signed
            // payload is known.
            claim_events = claim_events
                .checked_add(u64::from(w.claims_fulfilled))
                .ok_or_else(|| CommercialError::InvalidInput("claims overflow".into()))?;
        }
        // Owner chain: each transfer is signed by its `from` owner and links to the next.
        for (i, t) in self.transfers.iter().enumerate() {
            if t.sale_unix == 0 || t.from_pubkey == t.to_pubkey || t.owner_sig.is_empty() {
                return Err(CommercialError::InvalidInput(format!(
                    "invalid transfer at index {i}"
                )));
            }
            // Full owner-signature verification happens in the chain-event
            // loop below, where the predecessor hash is known.
            if let Some(next) = self.transfers.get(i + 1) {
                if next.from_pubkey != t.to_pubkey {
                    return Err(CommercialError::InvalidInput(format!(
                        "owner chain broken at transfer index {i}"
                    )));
                }
            }
        }
        if let Some(last) = self.transfers.last() {
            if last.to_pubkey != self.owner_pubkey {
                return Err(CommercialError::InvalidInput(
                    "owner_pubkey does not match last transfer recipient".into(),
                ));
            }
        }
        for h in &self.chain_hashes {
            if !is_canonical_chain_hash(h) {
                return Err(CommercialError::InvalidInput(format!(
                    "chain hash '{h}' is not 64 lowercase hex chars"
                )));
            }
        }
        // Recompute every chain event and derive status/claims from it. This
        // binds status, claims_fulfilled and issuer_pubkey to the hashes
        // that a DCAN anchor commits to; a tampered field or a substituted
        // issuer key/signature changes a recomputed digest and fails here.
        {
            let by_id: BTreeMap<&str, &WarrantyAttestationEntry> = self.warranties.iter().map(|w| (w.warranty_id.as_str(), w)).collect();
            let mut registered: BTreeMap<String, WarrantyStatus> = BTreeMap::new();
            let mut derived_claims: BTreeMap<String, u32> = BTreeMap::new();
            let mut transfer_idx = 0usize;
            let mut prev = COMMERCIAL_GENESIS_CHAIN_HASH.to_string();
            for (i, ev) in self.chain_events.iter().enumerate() {
                validate_id("event_id", &ev.event_id)?;
                validate_id("kind", &ev.kind)?;
                if ev.recorded_unix == 0 { return Err(CommercialError::InvalidInput(format!("invalid chain event at index {i}"))); }
                if i > 0 && ev.recorded_unix < self.chain_events[i - 1].recorded_unix { return Err(CommercialError::InvalidInput(format!("non-monotonic chain event at index {i}"))); }
                let digest: [u8; 32] = match ev.kind.as_str() {
                    "warranty_register/v1" => {
                        let wid = ev.event_id.strip_prefix("warranty-register-").ok_or_else(|| CommercialError::InvalidInput(format!("bad register event at index {i}")))?;
                        let w = by_id.get(wid).ok_or_else(|| CommercialError::InvalidInput(format!("chain event for unknown warranty at index {i}")))?;
                        if registered.contains_key(wid) || ev.recorded_unix != w.start_unix { return Err(CommercialError::InvalidInput(format!("duplicate or mistimed register event at index {i}"))); }
                        registered.insert(wid.to_string(), WarrantyStatus::Active);
                        derived_claims.insert(wid.to_string(), 0);
                        if ev.sig.is_empty() || ev.sig != w.issuer_sig { return Err(CommercialError::InvalidInput(format!("register signature mismatch at index {i}"))); }
                        let td = verify_warranty_register_sig(&w.issuer_pubkey, &self.property_ref, &w.warranty_id, &w.category, w.start_unix, w.expires_unix, w.transferable, &w.coverage_terms_digest, &self.genesis_owner_pubkey, &prev, &ev.sig)?;
                        warranty_register_chain_digest(&td, &w.issuer_pubkey)
                    }
                    "warranty_claim/v1" => {
                        let mut found: Option<(&WarrantyAttestationEntry, u32)> = None;
                        for w in &self.warranties {
                            let next = derived_claims.get(&w.warranty_id).copied().unwrap_or(0).checked_add(1).ok_or_else(|| CommercialError::InvalidInput("claims overflow".into()))?;
                            if ev.event_id == format!("warranty-claim-{}-{}", w.warranty_id, next) { found = Some((w, next)); break; }
                        }
                        let (w, next) = found.ok_or_else(|| CommercialError::InvalidInput(format!("bad claim event at index {i}")))?;
                        if registered.get(&w.warranty_id) != Some(&WarrantyStatus::Active) || ev.recorded_unix < w.start_unix || ev.recorded_unix > w.expires_unix { return Err(CommercialError::InvalidInput(format!("claim event out of window at index {i}"))); }
                        if ev.sig.is_empty() { return Err(CommercialError::InvalidInput(format!("missing claim signature at index {i}"))); }
                        verify_typed(&w.issuer_pubkey, "warranty_claim/v1", &warranty_claim_payload(&self.property_ref, &w.warranty_id, &w.issuer_pubkey, next, ev.recorded_unix, &self.genesis_owner_pubkey, &prev), &ev.sig)?;
                        derived_claims.insert(w.warranty_id.clone(), next);
                        typed_digest("warranty_claim/v1", &warranty_claim_payload(&self.property_ref, &w.warranty_id, &w.issuer_pubkey, next, ev.recorded_unix, &self.genesis_owner_pubkey, &prev))
                    }
                    "passport_transfer/v1" => {
                        if ev.event_id != format!("passport-transfer-{}", transfer_idx + 1) { return Err(CommercialError::InvalidInput(format!("bad transfer event at index {i}"))); }
                        let t = self.transfers.get(transfer_idx).ok_or_else(|| CommercialError::InvalidInput(format!("transfer event without record at index {i}")))?;
                        if ev.recorded_unix != t.sale_unix { return Err(CommercialError::InvalidInput(format!("mistimed transfer event at index {i}"))); }
                        if ev.sig.is_empty() || ev.sig != t.owner_sig { return Err(CommercialError::InvalidInput(format!("transfer signature mismatch at index {i}"))); }
                        verify_passport_transfer_sig(&t.from_pubkey, &self.property_ref, &t.to_pubkey, t.sale_unix, &self.genesis_owner_pubkey, &prev, &ev.sig)?;
                        transfer_idx += 1;
                        for (wid, st) in registered.iter_mut() {
                            if *st == WarrantyStatus::Active {
                                if let Some(w) = by_id.get(wid.as_str()) { if !w.transferable { *st = WarrantyStatus::VoidOnTransfer; } }
                            }
                        }
                        typed_digest("passport_transfer/v1", &passport_transfer_payload(&self.property_ref, &t.from_pubkey, &t.to_pubkey, t.sale_unix, &self.genesis_owner_pubkey, &prev))
                    }
                    _ => return Err(CommercialError::InvalidInput(format!("unknown chain event kind at index {i}"))),
                };
                let mut pre = Vec::new();
                pre.extend_from_slice(b"mastercoin-warranty-passport-chain-v1\0");
                pre.extend_from_slice(&self.genesis_owner_pubkey);
                push_lp_str(&mut pre, &prev);
                push_lp_str(&mut pre, &self.property_ref);
                push_lp_str(&mut pre, &ev.event_id);
                push_lp_str(&mut pre, &ev.kind);
                pre.extend_from_slice(&digest);
                pre.extend_from_slice(&ev.recorded_unix.to_be_bytes());
                let recomputed = hex::encode(&sha256(&pre));
                if recomputed != self.chain_hashes[i] { return Err(CommercialError::InvalidInput(format!("chain hash mismatch at index {i}: exported field does not match chained event"))); }
                prev = recomputed;
            }
            if registered.len() != self.warranties.len() || transfer_idx != self.transfers.len() { return Err(CommercialError::InvalidInput("chain events do not cover all warranties/transfers".into())); }
            for w in &self.warranties {
                if derived_claims.get(&w.warranty_id).copied().unwrap_or(0) != w.claims_fulfilled { return Err(CommercialError::InvalidInput(format!("claims_fulfilled for '{}' does not match chained claim events", w.warranty_id))); }
                if registered.get(&w.warranty_id) != Some(&w.status) { return Err(CommercialError::InvalidInput(format!("status for '{}' does not match chained events", w.warranty_id))); }
            }
        }
        let expected_events = (self.warranties.len() as u64)
            .checked_add(claim_events)
            .and_then(|n| n.checked_add(self.transfers.len() as u64))
            .ok_or_else(|| CommercialError::InvalidInput("event count overflow".into()))?;
        if self.chain_hashes.len() as u64 != expected_events {
            return Err(CommercialError::InvalidInput(format!(
                "chain_hashes count {} does not match event count {expected_events}",
                self.chain_hashes.len()
            )));
        }
        if let Some(a) = anchor {
            a.validate()
                .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;
            if a.entry_count as usize != self.chain_hashes.len() {
                return Err(CommercialError::DcanAnchorError(format!(
                    "anchor entry_count {} != chain_hashes {}",
                    a.entry_count,
                    self.chain_hashes.len()
                )));
            }
            let refs: Vec<&str> = self.chain_hashes.iter().map(|s| s.as_str()).collect();
            let root = ductor_merkle_root(&refs)
                .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;
            if root != a.merkle_root {
                return Err(CommercialError::DcanAnchorError(
                    "anchor merkle root does not match passport chain hashes".into(),
                ));
            }
            if a.profile_digest != ductor_profile_digest(WARRANTY_PASSPORT_DCAN_PROFILE) {
                return Err(CommercialError::DcanAnchorError(
                    "anchor profile digest does not match warranty passport profile".into(),
                ));
            }
        }
        Ok(())
    }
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
    pub genesis_owner_pubkey: [u8; 33],
    pub current_owner_pubkey: [u8; 33],
    pub transfer_count: u32,
    pub warranties: BTreeMap<String, WarrantyRecord>,
    pub chain_hashes: Vec<String>,
    pub chain_events: Vec<WarrantyChainEvent>,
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
            genesis_owner_pubkey: owner_pubkey,
            current_owner_pubkey: owner_pubkey,
            transfer_count: 0,
            warranties: BTreeMap::new(),
            chain_hashes: Vec::new(),
            chain_events: Vec::new(),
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
        if self.warranties.contains_key(&warranty_id) {
            return Err(CommercialError::InvalidState(format!(
                "warranty '{warranty_id}' already registered and cannot be overwritten"
            )));
        }
        if self.warranties.len() >= MAX_WARRANTIES_PER_PASSPORT {
            return Err(CommercialError::InvalidInput(format!(
                "passport warranty cap ({MAX_WARRANTIES_PER_PASSPORT}) reached"
            )));
        }
        if self.chain_hashes.len() >= MAX_DUCTOR_WITNESS_WINDOW {
            return Err(CommercialError::DcanAnchorError(
                "warranty passport log exceeds MAX_DUCTOR_WITNESS_WINDOW".into(),
            ));
        }
        let ev_id_pre = format!("warranty-register-{warranty_id}");
        validate_id("event_id", &ev_id_pre)?;
        let issuer_pk = issuer_sk.compressed_pubkey();
        let prev_hash = self.chain_hashes.last().map(|s| s.as_str()).unwrap_or(COMMERCIAL_GENESIS_CHAIN_HASH).to_string();
        let body = warranty_register_payload(
            &self.property_vault_id,
            &warranty_id,
            &category,
            start_unix,
            expires_unix,
            transferable,
            &coverage_terms_digest,
            &self.genesis_owner_pubkey,
            &prev_hash,
        );
        let (digest, sig) = sign_typed(issuer_sk, "warranty_register/v1", &body);
        verify_typed(&issuer_pk, "warranty_register/v1", &body, &sig)?;

        let ev_id = format!("warranty-register-{warranty_id}");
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
        let chain_digest = warranty_register_chain_digest(&digest, &issuer_pk);
        self.append_chain_event(&ev_id, "warranty_register/v1", chain_digest, start_unix, sig)?;
        Ok(digest)
    }

    /// Like `register_warranty`, but also returns the issuer's DER signature.
    /// Signing is RFC 6979 deterministic, so this matches the sig made inside.
    #[allow(clippy::too_many_arguments)]
    pub fn register_warranty_signed(
        &mut self,
        issuer_sk: &SecretKey,
        warranty_id: impl Into<String>,
        category: impl Into<String>,
        start_unix: u64,
        expires_unix: u64,
        transferable: bool,
        coverage_terms_digest: [u8; 32],
    ) -> Result<([u8; 32], Vec<u8>), CommercialError> {
        let warranty_id = warranty_id.into();
        let category = category.into();
        let digest = self.register_warranty(
            issuer_sk,
            warranty_id.clone(),
            category.clone(),
            start_unix,
            expires_unix,
            transferable,
            coverage_terms_digest,
        )?;
        let prev_hash = if self.chain_hashes.len() >= 2 { self.chain_hashes[self.chain_hashes.len() - 2].clone() } else { COMMERCIAL_GENESIS_CHAIN_HASH.to_string() };
        let body = warranty_register_payload(
            &self.property_vault_id,
            &warranty_id,
            &category,
            start_unix,
            expires_unix,
            transferable,
            &coverage_terms_digest,
            &self.genesis_owner_pubkey,
            &prev_hash,
        );
        let (_, sig) = sign_typed(issuer_sk, "warranty_register/v1", &body);
        Ok((digest, sig))
    }

    /// Like `transfer_to_new_owner`, but also returns the owner's DER signature.
    pub fn transfer_to_new_owner_signed(
        &mut self,
        current_owner_sk: &SecretKey,
        new_owner_pubkey: [u8; 33],
        sale_unix: u64,
    ) -> Result<(usize, usize, [u8; 32], Vec<u8>), CommercialError> {
        let from = self.current_owner_pubkey;
        let (t, v, digest) =
            self.transfer_to_new_owner(current_owner_sk, new_owner_pubkey, sale_unix)?;
        let prev_hash = if self.chain_hashes.len() >= 2 { self.chain_hashes[self.chain_hashes.len() - 2].clone() } else { COMMERCIAL_GENESIS_CHAIN_HASH.to_string() };
        let body = passport_transfer_payload(&self.property_vault_id, &from, &new_owner_pubkey, sale_unix, &self.genesis_owner_pubkey, &prev_hash);
        let (_, sig) = sign_typed(current_owner_sk, "passport_transfer/v1", &body);
        Ok((t, v, digest, sig))
    }

    /// Record a verified warranty claim fulfillment (fails closed if expired or voided).
    pub fn record_claim_fulfilled(
        &mut self,
        issuer_sk: &SecretKey,
        warranty_id: &str,
        now_unix: u64,
    ) -> Result<(), CommercialError> {
        if self.chain_hashes.len() >= MAX_DUCTOR_WITNESS_WINDOW {
            return Err(CommercialError::DcanAnchorError(
                "warranty passport log exceeds MAX_DUCTOR_WITNESS_WINDOW".into(),
            ));
        }
        let (issuer_pk, next_claims) = {
            let w = self
                .warranties
                .get(warranty_id)
                .ok_or_else(|| CommercialError::WarrantyNotFound(warranty_id.to_string()))?;
            if issuer_sk.compressed_pubkey() != w.issuer_pubkey {
                return Err(CommercialError::UnauthorizedSigner(
                    "only warranty issuer may record claim fulfillment".into(),
                ));
            }
            if w.status != WarrantyStatus::Active {
                return Err(CommercialError::WarrantyVoided);
            }
            if now_unix < w.start_unix {
                return Err(CommercialError::InvalidInput(format!(
                    "warranty claim timestamp ({now_unix}) precedes start_unix ({})",
                    w.start_unix
                )));
            }
            if now_unix > w.expires_unix {
                return Err(CommercialError::WarrantyExpired {
                    now_unix,
                    expires_unix: w.expires_unix,
                });
            }
            let next_claims = w.claims_fulfilled.checked_add(1).ok_or_else(|| {
                CommercialError::InvalidState("warranty claims_fulfilled overflow".into())
            })?;
            (w.issuer_pubkey, next_claims)
        };
        let ev_id_pre = format!("warranty-claim-{warranty_id}-{next_claims}");
        validate_id("event_id", &ev_id_pre)?;
        let prev_hash = self.chain_hashes.last().map(|s| s.as_str()).unwrap_or(COMMERCIAL_GENESIS_CHAIN_HASH).to_string();
        let body = warranty_claim_payload(&self.property_vault_id, warranty_id, &issuer_pk, next_claims, now_unix, &self.genesis_owner_pubkey, &prev_hash);
        let (digest, sig) = sign_typed(issuer_sk, "warranty_claim/v1", &body);
        verify_typed(&issuer_pk, "warranty_claim/v1", &body, &sig)?;

        if let Some(w) = self.warranties.get_mut(warranty_id) {
            w.claims_fulfilled = next_claims;
        }
        let ev_id = format!("warranty-claim-{warranty_id}-{next_claims}");
        self.append_chain_event(&ev_id, "warranty_claim/v1", digest, now_unix, sig)?;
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
        if sale_unix == 0 {
            return Err(CommercialError::InvalidInput("sale_unix must be > 0".into()));
        }
        validate_compressed_pubkey(&new_owner_pubkey)
            .map_err(|e| CommercialError::InvalidInput(format!("new_owner_pubkey: {e}")))?;
        if new_owner_pubkey == self.current_owner_pubkey {
            return Err(CommercialError::InvalidInput(
                "new_owner_pubkey must differ from current owner".into(),
            ));
        }
        if self.chain_hashes.len() >= MAX_DUCTOR_WITNESS_WINDOW {
            return Err(CommercialError::DcanAnchorError(
                "warranty passport log exceeds MAX_DUCTOR_WITNESS_WINDOW".into(),
            ));
        }
        let prev_hash = self.chain_hashes.last().map(|s| s.as_str()).unwrap_or(COMMERCIAL_GENESIS_CHAIN_HASH).to_string();
        let body = passport_transfer_payload(&self.property_vault_id, &self.current_owner_pubkey, &new_owner_pubkey, sale_unix, &self.genesis_owner_pubkey, &prev_hash);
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
        let ev_id = format!("passport-transfer-{}", self.transfer_count);
        self.append_chain_event(&ev_id, "passport_transfer/v1", digest, sale_unix, sig)?;
        Ok((transferred, voided, digest))
    }

    fn append_chain_event(
        &mut self,
        event_id: &str,
        kind: &str,
        digest: [u8; 32],
        recorded_unix: u64,
        sig: Vec<u8>,
    ) -> Result<(), CommercialError> {
        validate_id("event_id", event_id)?;
        validate_id("kind", kind)?;
        if recorded_unix == 0 {
            return Err(CommercialError::InvalidInput(
                "recorded_unix must be > 0".into(),
            ));
        }
        if let Some(last) = self.chain_events.last() {
            if recorded_unix < last.recorded_unix {
                return Err(CommercialError::InvalidInput(
                    "chain event timestamps must be non-decreasing".into(),
                ));
            }
        }
        if self.chain_hashes.len() >= MAX_DUCTOR_WITNESS_WINDOW {
            return Err(CommercialError::DcanAnchorError(
                "warranty passport log exceeds MAX_DUCTOR_WITNESS_WINDOW".into(),
            ));
        }
        let prev = self
            .chain_hashes
            .last()
            .map(|s| s.as_str())
            .unwrap_or(COMMERCIAL_GENESIS_CHAIN_HASH);
        let mut pre = Vec::new();
        pre.extend_from_slice(b"mastercoin-warranty-passport-chain-v1\0");
        pre.extend_from_slice(&self.genesis_owner_pubkey);
        push_lp_str(&mut pre, prev);
        push_lp_str(&mut pre, &self.property_vault_id);
        push_lp_str(&mut pre, event_id);
        push_lp_str(&mut pre, kind);
        pre.extend_from_slice(&digest);
        pre.extend_from_slice(&recorded_unix.to_be_bytes());
        self.chain_hashes.push(hex::encode(&sha256(&pre)));
        self.chain_events.push(WarrantyChainEvent { event_id: event_id.to_string(), kind: kind.to_string(), recorded_unix, sig });
        Ok(())
    }

    /// Seal the full warranty passport history into a 65-byte Bitcoin L1 `DCAN` anchor
    /// under `WARRANTY_PASSPORT_DCAN_PROFILE` (domain-separated from commercial contracts).
    pub fn seal_dcan_anchor(&self, epoch_seq: u64) -> Result<DuctorL1Anchor, CommercialError> {
        let refs: Vec<&str> = self.chain_hashes.iter().map(|s| s.as_str()).collect();
        let root = ductor_merkle_root(&refs)
            .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;
        let anchor = DuctorL1Anchor {
            epoch_seq,
            entry_count: refs.len() as u32,
            merkle_root: root,
            profile_digest: ductor_profile_digest(WARRANTY_PASSPORT_DCAN_PROFILE),
        };
        anchor
            .validate()
            .map_err(|e| CommercialError::DcanAnchorError(e.to_string()))?;
        Ok(anchor)
    }
}

/// Neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`, `|`, leading control/whitespace)
/// and quote RFC-4180 CSV cells. Control & newline characters are normalized *before* inspecting
/// the first non-whitespace/non-control character so payloads like `"\n=CMD|..."` cannot bypass.
pub fn csv_safe_cell(raw: &str) -> String {
    let normalized: String = raw
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed_start = normalized.trim_start_matches(|c: char| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '\u{feff}' | '\u{200b}' | '\u{200c}' | '\u{200d}')
    });
    let needs_neutralize = trimmed_start
        .chars()
        .next()
        .map(|c| matches!(c, '=' | '+' | '-' | '@' | '|'))
        .unwrap_or(false)
        || raw.starts_with(['\t', '\r', '\n']);
    let safe = if needs_neutralize {
        format!("'{normalized}")
    } else {
        normalized
    };
    if safe.contains(',')
        || safe.contains('"')
        || safe.contains('\'')
        || safe.starts_with(' ')
        || safe.ends_with(' ')
    {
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
            .export_scoped_packet(&customer, PacketAudience::LenderDraw, 3, 12)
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

        // Seals cleanly into 65-byte Bitcoin L1 DCAN anchor under dedicated warranty profile
        let anchor = passport.seal_dcan_anchor(5).unwrap();
        assert_eq!(anchor.encode().unwrap().len(), 65);
        assert_eq!(
            anchor.profile_digest,
            ductor_profile_digest(WARRANTY_PASSPORT_DCAN_PROFILE)
        );
        assert_ne!(
            anchor.profile_digest,
            ductor_profile_digest(COMMERCIAL_DESK_DCAN_PROFILE)
        );
    }

    fn build_two_milestone_contract(
        vendor: &SecretKey,
        customer: &SecretKey,
        retainage_bps: u16,
    ) -> CommercialProjectContract {
        let specs = vec![
            MilestoneSpec {
                milestone_id: "ms-1".into(),
                title: "Phase 1".into(),
                gross_amount_atomic: 4_000_000_000,
                due_unix: 1_800_050_000,
                require_lien_waiver: true,
                splits: vec![],
            },
            MilestoneSpec {
                milestone_id: "ms-2".into(),
                title: "Phase 2".into(),
                gross_amount_atomic: 6_000_000_000,
                due_unix: 1_800_100_000,
                require_lien_waiver: true,
                splits: vec![],
            },
        ];
        CommercialProjectContract::create(
            "job-neg-01",
            "vault-neg-01",
            31,
            "Apex Builders",
            vendor.compressed_pubkey(),
            customer.compressed_pubkey(),
            retainage_bps,
            specs,
            1_800_000_000,
        )
        .unwrap()
    }

    #[test]
    fn scoped_proof_packet_rejects_payload_audience_entry_count_snapshot_and_profile_tampering() {
        let vendor = sk(31);
        let customer = sk(32);
        let attacker = sk(33);

        let mut contract = build_two_milestone_contract(&vendor, &customer, 1_000);
        // Add 3 more events so audit_log has exactly 4 entries (entry_count = 4).
        let w1 = SignedLienWaiver {
            waiver_id: "lw-1".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-1".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: 3_600_000_000,
            through_unix: 1_800_010_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        contract.submit_lien_waiver(w1, 1_800_010_000).unwrap();
        contract
            .release_milestone_draw("ms-1", &customer, op(0x41, 0), 1_800_010_005)
            .unwrap();
        contract
            .add_punch_item(
                &customer,
                "punch-open-1",
                "Blocking defect",
                PunchSeverity::Blocking,
                sha256(b"defect"),
                1_800_011_000,
            )
            .unwrap();
        assert_eq!(contract.audit_log.len(), 4);

        // Unauthorized third party cannot export a scoped proof packet.
        assert!(matches!(
            contract.export_scoped_packet(&attacker, PacketAudience::LenderDraw, 0, 7),
            Err(CommercialError::UnauthorizedSigner(_))
        ));

        let anchor = contract.seal_dcan_anchor(7).unwrap();
        let valid_packet = contract
            .export_scoped_packet(&customer, PacketAudience::LenderDraw, 0, 7)
            .unwrap();
        verify_scoped_proof_packet(&valid_packet, &anchor).unwrap();

        // Vendor (anchored party) can also export and verify.
        let vendor_packet = contract
            .export_scoped_packet(&vendor, PacketAudience::InsurerWarranty, 3, 7)
            .unwrap();
        verify_scoped_proof_packet(&vendor_packet, &anchor).unwrap();
        assert!(vendor_packet.payload_json.contains("\"open_blocking_punch_items\":1"));

        // 1. Overwriting payload_json on entry_index=0 to forge settled/released claims MUST fail.
        let mut forged_payload = valid_packet.clone();
        forged_payload.payload_json = forged_payload
            .payload_json
            .replace("\"retainage_released\":false", "\"retainage_released\":true")
            .replace(
                "\"total_net_released_atomic\":0",
                "\"total_net_released_atomic\":10000000000",
            );
        assert!(matches!(
            verify_scoped_proof_packet(&forged_payload, &anchor),
            Err(CommercialError::DcanAnchorError(_))
        ));

        // 2. Mutating disclosed_entry snapshot + matching payload_json MUST fail chain_hash/Merkle check.
        let mut forged_snapshot = valid_packet.clone();
        forged_snapshot.disclosed_entry.retainage_released = true;
        forged_snapshot.disclosed_entry.total_net_released_atomic = 10_000_000_000;
        forged_snapshot.payload_json = build_scoped_payload_json(
            forged_snapshot.audience,
            &forged_snapshot.disclosed_entry,
            &forged_snapshot.anchor_bytes_hex,
        );
        assert!(matches!(
            verify_scoped_proof_packet(&forged_snapshot, &anchor),
            Err(CommercialError::DcanAnchorError(_))
        ));

        // 3. Mutating audience alone MUST fail.
        let mut forged_aud_only = valid_packet.clone();
        forged_aud_only.audience = PacketAudience::HomeBuyerPassport;
        assert!(matches!(
            verify_scoped_proof_packet(&forged_aud_only, &anchor),
            Err(CommercialError::DcanAnchorError(_))
        ));

        // 4. Mutating BOTH packet.audience AND payload_json "audience" MUST fail ECDSA signature check.
        let mut forged_aud_both = valid_packet.clone();
        forged_aud_both.audience = PacketAudience::HomeBuyerPassport;
        forged_aud_both.payload_json = build_scoped_payload_json(
            forged_aud_both.audience,
            &forged_aud_both.disclosed_entry,
            &forged_aud_both.anchor_bytes_hex,
        );
        assert!(matches!(
            verify_scoped_proof_packet(&forged_aud_both, &anchor),
            Err(CommercialError::InvalidSignature(_))
        ));

        // 5. Re-signing mutated audience with an unauthorized attacker key MUST fail UnauthorizedSigner.
        let mut attacker_signed = forged_aud_both.clone();
        let sig_body = scoped_packet_signing_payload(
            attacker_signed.audience,
            attacker_signed.entry_index,
            attacker_signed.entry_count,
            &attacker_signed.chain_hash_hex,
            &attacker_signed.anchor_bytes_hex,
            &attacker_signed.payload_json,
        );
        let (_, attacker_sig) = sign_typed(&attacker, "scoped_proof_packet/v1", &sig_body);
        attacker_signed.signer_pubkey = attacker.compressed_pubkey();
        attacker_signed.packet_signature_der = attacker_sig;
        assert!(matches!(
            verify_scoped_proof_packet(&attacker_signed, &anchor),
            Err(CommercialError::UnauthorizedSigner(_))
        ));

        // 6. Mutating entry_count from 4 to 3 on entry_index=0 (RFC 9162 split k=2 edge case) MUST fail.
        let mut forged_count = valid_packet.clone();
        forged_count.entry_count = 3;
        assert!(matches!(
            verify_scoped_proof_packet(&forged_count, &anchor),
            Err(CommercialError::DcanAnchorError(_))
        ));

        // 7. Wrong profile_digest (e.g., WarrantyPassport DCAN anchor) MUST fail even if expected_anchor matches it.
        let mut wrong_profile_anchor = anchor.clone();
        wrong_profile_anchor.profile_digest = ductor_profile_digest(WARRANTY_PASSPORT_DCAN_PROFILE);
        let wrong_anchor_hex = hex::encode(&wrong_profile_anchor.encode().unwrap());
        let mut wrong_profile_packet = valid_packet.clone();
        wrong_profile_packet.anchor_bytes_hex = wrong_anchor_hex.clone();
        wrong_profile_packet.payload_json = build_scoped_payload_json(
            wrong_profile_packet.audience,
            &wrong_profile_packet.disclosed_entry,
            &wrong_anchor_hex,
        );
        assert!(matches!(
            verify_scoped_proof_packet(&wrong_profile_packet, &wrong_profile_anchor),
            Err(CommercialError::DcanAnchorError(_))
        ));
    }

    #[test]
    fn csv_safe_cell_neutralizes_newline_control_and_whitespace_formula_injection() {
        let probes = [
            "\n=CMD|' /C calc'!A0",
            "\r\n+1+1",
            "\x0b-2+3",
            "\x0c@SUM(A1:A2)",
            "\t|calc",
            "  \n\u{00a0}=HYPERLINK(\"http://evil\")",
            "\u{feff}=1+1",
            "\u{2028}=1+1",
        ];
        for probe in probes {
            let cell = csv_safe_cell(probe);
            assert!(
                cell.starts_with("\"'"),
                "expected quoted single-quote neutralization for {probe:?}, got {cell:?}"
            );
            assert!(!cell.contains('\n'), "cell must not contain raw LF: {cell:?}");
            assert!(!cell.contains('\r'), "cell must not contain raw CR: {cell:?}");
            assert!(!cell.contains('\x0b'), "cell must not contain raw VT: {cell:?}");
            assert!(!cell.contains('\x0c'), "cell must not contain raw FF: {cell:?}");
        }

        // End-to-end bookkeeping CSV with leading-newline formula payload in payee_label.
        let vendor = sk(41);
        let customer = sk(42);
        let specs = vec![MilestoneSpec {
            milestone_id: "ms-csv".into(),
            title: "CSV test".into(),
            gross_amount_atomic: 1_000_000,
            due_unix: 1_800_050_000,
            require_lien_waiver: false,
            splits: vec![DirectPaySplit {
                payee_label: "\n=CMD|' /C calc'!A0".into(),
                payee_pubkey: vendor.compressed_pubkey(),
                amount_atomic: 1_000_000,
                role: "general_contractor".into(),
            }],
        }];
        let contract = CommercialProjectContract::create(
            "job-csv-01",
            "vault-csv-01",
            31,
            "Clean Vendor",
            vendor.compressed_pubkey(),
            customer.compressed_pubkey(),
            0,
            specs,
            1_800_000_000,
        )
        .unwrap();
        let csv = contract.export_bookkeeping_csv(1).unwrap();
        assert!(csv.contains("\"' =CMD|' /C calc'!A0\""));
        // Header + 1 milestone row (retainage is 0) -> no injected extra newline rows!
        assert_eq!(csv.lines().count(), 2);
    }

    #[test]
    fn warranty_passport_rejects_cross_issuer_clobbering_resurrection_and_enforces_chained_logs() {
        let owner1 = sk(51);
        let owner2 = sk(52);
        let issuer_a = sk(53);
        let issuer_b = sk(54);

        let mut passport = WarrantyPassport::new("vault-w-01", owner1.compressed_pubkey()).unwrap();
        passport
            .register_warranty(
                &issuer_a,
                "war-roof-1",
                "roof",
                1_800_000_000,
                1_900_000_000,
                false,
                sha256(b"orig-roof-terms"),
            )
            .unwrap();

        // Cross-issuer overwrite of an active warranty MUST fail!
        assert!(matches!(
            passport.register_warranty(
                &issuer_b,
                "war-roof-1",
                "roof",
                1_800_000_000,
                2_900_000_000,
                true,
                sha256(b"hijacked-terms"),
            ),
            Err(CommercialError::InvalidState(_))
        ));
        assert_eq!(passport.warranties["war-roof-1"].issuer_pubkey, issuer_a.compressed_pubkey());

        // Claim before start_unix and after expires_unix MUST fail; unauthorized issuer MUST fail.
        assert!(matches!(
            passport.record_claim_fulfilled(&issuer_a, "war-roof-1", 1_799_999_999),
            Err(CommercialError::InvalidInput(_))
        ));
        assert!(matches!(
            passport.record_claim_fulfilled(&issuer_a, "war-roof-1", 1_900_000_001),
            Err(CommercialError::WarrantyExpired { .. })
        ));
        assert!(matches!(
            passport.record_claim_fulfilled(&issuer_b, "war-roof-1", 1_810_000_000),
            Err(CommercialError::UnauthorizedSigner(_))
        ));

        // Valid claim produces domain-separated, hash-chained entry (not bare sha256(id || ts)).
        passport
            .record_claim_fulfilled(&issuer_a, "war-roof-1", 1_810_000_000)
            .unwrap();
        let naive_hash = hex::encode(&sha256(
            &[b"war-roof-1".as_slice(), &1_810_000_000u64.to_be_bytes()].concat(),
        ));
        assert_ne!(passport.chain_hashes[1], naive_hash);

        // Transfer voids non-transferable warranty; attempting to resurrect via register_warranty MUST fail!
        passport
            .transfer_to_new_owner(&owner1, owner2.compressed_pubkey(), 1_820_000_000)
            .unwrap();
        assert_eq!(passport.warranties["war-roof-1"].status, WarrantyStatus::VoidOnTransfer);
        assert!(matches!(
            passport.register_warranty(
                &issuer_a,
                "war-roof-1",
                "roof",
                1_820_000_001,
                2_900_000_000,
                true,
                sha256(b"resurrected"),
            ),
            Err(CommercialError::InvalidState(_))
        ));
        assert_eq!(passport.warranties["war-roof-1"].status, WarrantyStatus::VoidOnTransfer);
        assert_eq!(passport.warranties["war-roof-1"].claims_fulfilled, 1);
    }

    fn recompute_chain(att: &mut WarrantyAttestation) {
        // Attacker-side recomputation of the unkeyed chain hashes (POC1).
        let by_id: BTreeMap<&str, &WarrantyAttestationEntry> = att.warranties.iter().map(|w| (w.warranty_id.as_str(), w)).collect();
        let mut derived: BTreeMap<String, u32> = BTreeMap::new();
        let mut tidx = 0usize;
        let mut prev = COMMERCIAL_GENESIS_CHAIN_HASH.to_string();
        let mut hashes = Vec::new();
        for ev in &att.chain_events {
            let digest: [u8; 32] = match ev.kind.as_str() {
                "warranty_register/v1" => {
                    let wid = ev.event_id.strip_prefix("warranty-register-").unwrap();
                    let w = by_id[wid];
                    derived.insert(wid.to_string(), 0);
                    let td = typed_digest("warranty_register/v1", &warranty_register_payload(&att.property_ref, &w.warranty_id, &w.category, w.start_unix, w.expires_unix, w.transferable, &w.coverage_terms_digest, &att.genesis_owner_pubkey, &prev));
                    warranty_register_chain_digest(&td, &w.issuer_pubkey)
                }
                "warranty_claim/v1" => {
                    let w = att.warranties.iter().find(|w| ev.event_id.starts_with(&format!("warranty-claim-{}-", w.warranty_id))).unwrap();
                    let next = derived.get(&w.warranty_id).copied().unwrap_or(0) + 1;
                    derived.insert(w.warranty_id.clone(), next);
                    typed_digest("warranty_claim/v1", &warranty_claim_payload(&att.property_ref, &w.warranty_id, &w.issuer_pubkey, next, ev.recorded_unix, &att.genesis_owner_pubkey, &prev))
                }
                _ => {
                    let t = &att.transfers[tidx];
                    tidx += 1;
                    typed_digest("passport_transfer/v1", &passport_transfer_payload(&att.property_ref, &t.from_pubkey, &t.to_pubkey, t.sale_unix, &att.genesis_owner_pubkey, &prev))
                }
            };
            let mut pre = Vec::new();
            pre.extend_from_slice(b"mastercoin-warranty-passport-chain-v1\0");
            pre.extend_from_slice(&att.genesis_owner_pubkey);
            push_lp_str(&mut pre, &prev);
            push_lp_str(&mut pre, &att.property_ref);
            push_lp_str(&mut pre, &ev.event_id);
            push_lp_str(&mut pre, &ev.kind);
            pre.extend_from_slice(&digest);
            pre.extend_from_slice(&ev.recorded_unix.to_be_bytes());
            let h = hex::encode(&sha256(&pre));
            hashes.push(h.clone());
            prev = h;
        }
        att.chain_hashes = hashes;
    }

    #[test]
    fn attestation_rejects_zero_key_hijack_resurrect_and_claim_wipe() {
        let owner1 = sk(61);
        let owner2 = sk(62);
        let attacker = sk(63);
        let issuer = sk(64);
        let mut passport = WarrantyPassport::new("vault-atk-1", owner1.compressed_pubkey()).unwrap();
        let (_d, sig) = passport.register_warranty_signed(&issuer, "w1", "roof", 1000, 999999, false, sha256(b"terms")).unwrap();
        let mut sigs = BTreeMap::new();
        sigs.insert("w1".to_string(), sig);
        passport.record_claim_fulfilled(&issuer, "w1", 2000).unwrap();
        let (_t, _v, _d2, tsig) = passport.transfer_to_new_owner_signed(&owner1, owner2.compressed_pubkey(), 3000).unwrap();
        let transfers = vec![WarrantyTransferRecord { from_pubkey: owner1.compressed_pubkey(), to_pubkey: owner2.compressed_pubkey(), sale_unix: 3000, owner_sig: tsig }];
        let att = WarrantyAttestation::build(&passport, &sigs, &transfers).unwrap();
        att.verify(None).unwrap();
        assert_eq!(att.warranties[0].status, WarrantyStatus::VoidOnTransfer);

        // Zero-key hijack: swap genesis+owner to attacker, recompute hashes.
        let mut forged = att.clone();
        forged.genesis_owner_pubkey = attacker.compressed_pubkey();
        forged.owner_pubkey = attacker.compressed_pubkey();
        recompute_chain(&mut forged);
        assert!(forged.verify(None).is_err(), "genesis hijack must fail");

        // Resurrect voided warranty: strip transfers, own it, flip status.
        let mut forged = att.clone();
        forged.transfers.clear();
        forged.chain_events.retain(|e| e.kind != "passport_transfer/v1");
        forged.genesis_owner_pubkey = owner2.compressed_pubkey();
        forged.owner_pubkey = owner2.compressed_pubkey();
        forged.warranties[0].status = WarrantyStatus::Active;
        recompute_chain(&mut forged);
        assert!(forged.verify(None).is_err(), "VoidOnTransfer resurrection must fail");

        // Claim wipe: delete the claim event, reset the counter, recompute.
        let mut forged = att.clone();
        forged.chain_events.retain(|e| e.kind != "warranty_claim/v1");
        forged.warranties[0].claims_fulfilled = 0;
        recompute_chain(&mut forged);
        assert!(forged.verify(None).is_err(), "claim wipe must fail");

        // Oversized warranty_id whose event_id would exceed 128 chars.
        let mut passport2 = WarrantyPassport::new("vault-atk-2", owner1.compressed_pubkey()).unwrap();
        assert!(passport2.register_warranty(&issuer, "w".repeat(120), "roof", 1000, 999999, true, sha256(b"t")).is_err());
    }

    #[test]
    fn punch_list_rejects_post_acceptance_overwrite_and_post_release_blocking_items() {
        let vendor = sk(61);
        let customer = sk(62);
        let mut contract = build_two_milestone_contract(&vendor, &customer, 1_000);

        contract
            .add_punch_item(
                &customer,
                "punch-1",
                "Fix flashing",
                PunchSeverity::Blocking,
                sha256(b"before"),
                1_800_001_000,
            )
            .unwrap();
        // Overwriting an existing Open punch item MUST fail.
        assert!(matches!(
            contract.add_punch_item(
                &customer,
                "punch-1",
                "Overwrite attempt",
                PunchSeverity::Minor,
                sha256(b"other"),
                1_800_001_001,
            ),
            Err(CommercialError::InvalidState(_))
        ));
        // Accepting before vendor fix MUST fail.
        assert!(matches!(
            contract.customer_accept_punch_item(&customer, "punch-1", 1_800_001_002),
            Err(CommercialError::InvalidState(_))
        ));

        contract
            .vendor_mark_punch_fixed(&vendor, "punch-1", sha256(b"fixed"), 1_800_002_000)
            .unwrap();
        contract
            .customer_accept_punch_item(&customer, "punch-1", 1_800_003_000)
            .unwrap();
        // Double-accepting and overwriting a CustomerAccepted item MUST fail.
        assert!(matches!(
            contract.customer_accept_punch_item(&customer, "punch-1", 1_800_003_001),
            Err(CommercialError::InvalidState(_))
        ));
        assert!(matches!(
            contract.add_punch_item(
                &customer,
                "punch-1",
                "Re-open overwrite",
                PunchSeverity::Blocking,
                sha256(b"reopen"),
                1_800_003_002,
            ),
            Err(CommercialError::InvalidState(_))
        ));
        assert_eq!(contract.punch_list["punch-1"].status, PunchStatus::CustomerAccepted);

        // Complete both milestones and final retainage release.
        for (ms_id, amt, out) in [
            ("ms-1", 3_600_000_000u64, op(0x61, 0)),
            ("ms-2", 5_400_000_000u64, op(0x62, 0)),
        ] {
            let w = SignedLienWaiver {
                waiver_id: format!("lw-{ms_id}"),
                contract_id: "job-neg-01".into(),
                milestone_id: ms_id.into(),
                kind: LienWaiverKind::ConditionalProgress,
                property_id: 31,
                amount_atomic: amt,
                through_unix: 1_800_010_000,
                settlement_outpoint: None,
                claimant_pubkey: [0u8; 33],
                claimant_label: "Apex Builders".into(),
                signature_der: Vec::new(),
            }
            .sign(&vendor);
            contract.submit_lien_waiver(w, 1_800_010_000).unwrap();
            contract
                .release_milestone_draw(ms_id, &customer, out, 1_800_010_005)
                .unwrap();
        }
        let wf = SignedLienWaiver {
            waiver_id: "lw-final".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "FINAL-RETAINAGE".into(),
            kind: LienWaiverKind::ConditionalFinal,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            through_unix: 1_800_020_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        contract.submit_lien_waiver(wf, 1_800_020_000).unwrap();
        contract
            .release_final_retainage(&customer, op(0x63, 0), 1_800_020_005)
            .unwrap();

        // Adding a Blocking punch item AFTER retainage_released == true MUST fail!
        assert!(matches!(
            contract.add_punch_item(
                &customer,
                "punch-post-release",
                "Late blocking item",
                PunchSeverity::Blocking,
                sha256(b"late"),
                1_800_030_000,
            ),
            Err(CommercialError::InvalidState(_))
        ));
    }

    #[test]
    fn lien_waivers_enforce_settlement_outpoints_forbid_downgrade_and_gate_zero_retainage() {
        let vendor = sk(71);
        let customer = sk(72);
        let outsider = sk(73);
        let mut contract = build_two_milestone_contract(&vendor, &customer, 1_000);

        // 1. Forged/tampered waiver signature MUST fail InvalidSignature.
        let mut tampered = SignedLienWaiver {
            waiver_id: "lw-tampered".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-1".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: 3_600_000_000,
            through_unix: 1_800_010_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        tampered.amount_atomic += 1;
        assert!(matches!(
            contract.submit_lien_waiver(tampered, 1_800_010_000),
            Err(CommercialError::InvalidSignature(_))
        ));

        // 2. Non-payee signing progress waiver MUST fail UnauthorizedSigner.
        let outsider_w = SignedLienWaiver {
            waiver_id: "lw-outsider".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-1".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: 3_600_000_000,
            through_unix: 1_800_010_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Outsider".into(),
            signature_der: Vec::new(),
        }
        .sign(&outsider);
        assert!(matches!(
            contract.submit_lien_waiver(outsider_w, 1_800_010_000),
            Err(CommercialError::UnauthorizedSigner(_))
        ));

        // 3. Release ms-1 and verify UnconditionalProgress outpoint matching + no post-release conditional mutation.
        let ms1_op = op(0x71, 2);
        let w1 = SignedLienWaiver {
            waiver_id: "lw-ms1-cond".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-1".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: 3_600_000_000,
            through_unix: 1_800_010_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        contract.submit_lien_waiver(w1.clone(), 1_800_010_000).unwrap();
        contract
            .release_milestone_draw("ms-1", &customer, ms1_op.clone(), 1_800_010_005)
            .unwrap();

        // ConditionalProgress post-release MUST fail.
        assert!(matches!(
            contract.submit_lien_waiver(w1, 1_800_010_006),
            Err(CommercialError::InvalidState(_))
        ));
        // UnconditionalProgress with WRONG settlement_outpoint MUST fail!
        let bad_uncond_ms1 = SignedLienWaiver {
            waiver_id: "lw-ms1-uncond-bad".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-1".into(),
            kind: LienWaiverKind::UnconditionalProgress,
            property_id: 31,
            amount_atomic: 3_600_000_000,
            through_unix: 1_800_010_010,
            settlement_outpoint: Some(op(0x99, 0)),
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        assert!(matches!(
            contract.submit_lien_waiver(bad_uncond_ms1, 1_800_010_010),
            Err(CommercialError::InvalidInput(_))
        ));
        // UnconditionalProgress with EXACT ms1_op succeeds; duplicate fails.
        let good_uncond_ms1 = SignedLienWaiver {
            waiver_id: "lw-ms1-uncond-ok".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-1".into(),
            kind: LienWaiverKind::UnconditionalProgress,
            property_id: 31,
            amount_atomic: 3_600_000_000,
            through_unix: 1_800_010_010,
            settlement_outpoint: Some(ms1_op),
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        contract
            .submit_lien_waiver(good_uncond_ms1.clone(), 1_800_010_010)
            .unwrap();
        assert!(matches!(
            contract.submit_lien_waiver(good_uncond_ms1, 1_800_010_011),
            Err(CommercialError::InvalidState(_))
        ));

        // 4. Complete ms-2 and test UnconditionalFinal pre-release rejection, wrong-outpoint rejection,
        //    valid upgrade, and post-release downgrade rejection!
        let w2 = SignedLienWaiver {
            waiver_id: "lw-ms2-cond".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-2".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: 5_400_000_000,
            through_unix: 1_800_020_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        contract.submit_lien_waiver(w2, 1_800_020_000).unwrap();
        contract
            .release_milestone_draw("ms-2", &customer, op(0x72, 0), 1_800_020_005)
            .unwrap();

        let ret_op = op(0x73, 1);
        let early_uncond_final = SignedLienWaiver {
            waiver_id: "lw-final-early".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "FINAL-RETAINAGE".into(),
            kind: LienWaiverKind::UnconditionalFinal,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            through_unix: 1_800_025_000,
            settlement_outpoint: Some(ret_op.clone()),
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        // UnconditionalFinal BEFORE retainage release MUST fail.
        assert!(matches!(
            contract.submit_lien_waiver(early_uncond_final, 1_800_025_000),
            Err(CommercialError::InvalidState(_))
        ));

        let cond_final = SignedLienWaiver {
            waiver_id: "lw-final-cond".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "FINAL-RETAINAGE".into(),
            kind: LienWaiverKind::ConditionalFinal,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            through_unix: 1_800_025_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        contract.submit_lien_waiver(cond_final.clone(), 1_800_025_000).unwrap();
        contract
            .release_final_retainage(&customer, ret_op.clone(), 1_800_025_005)
            .unwrap();

        // UnconditionalFinal with WRONG settlement_outpoint MUST fail!
        let bad_uncond_final = SignedLienWaiver {
            waiver_id: "lw-final-uncond-bad".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "FINAL-RETAINAGE".into(),
            kind: LienWaiverKind::UnconditionalFinal,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            through_unix: 1_800_026_000,
            settlement_outpoint: Some(op(0x88, 9)),
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        assert!(matches!(
            contract.submit_lien_waiver(bad_uncond_final, 1_800_026_000),
            Err(CommercialError::InvalidInput(_))
        ));

        // UnconditionalFinal with EXACT retainage_outpoint upgrades final_waivers cleanly.
        let good_uncond_final = SignedLienWaiver {
            waiver_id: "lw-final-uncond-ok".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "FINAL-RETAINAGE".into(),
            kind: LienWaiverKind::UnconditionalFinal,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            through_unix: 1_800_026_000,
            settlement_outpoint: Some(ret_op),
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        contract.submit_lien_waiver(good_uncond_final, 1_800_026_000).unwrap();
        assert_eq!(
            contract.final_waivers[&vendor.compressed_pubkey()].kind,
            LienWaiverKind::UnconditionalFinal
        );

        // Downgrading UnconditionalFinal -> ConditionalFinal (or mutating post-release) MUST fail!
        assert!(matches!(
            contract.submit_lien_waiver(cond_final, 1_800_027_000),
            Err(CommercialError::InvalidState(_))
        ));
        assert_eq!(
            contract.final_waivers[&vendor.compressed_pubkey()].kind,
            LienWaiverKind::UnconditionalFinal
        );

        // 5. Zero-retainage contract (retainage_bps == 0) MUST STILL require final lien waiver!
        let mut zero_ret = build_two_milestone_contract(&vendor, &customer, 0);
        assert_eq!(zero_ret.total_retainage_held_atomic, 0);
        for (ms_id, amt, out) in [
            ("ms-1", 4_000_000_000u64, op(0x74, 0)),
            ("ms-2", 6_000_000_000u64, op(0x75, 0)),
        ] {
            let w = SignedLienWaiver {
                waiver_id: format!("lw-zr-{ms_id}"),
                contract_id: "job-neg-01".into(),
                milestone_id: ms_id.into(),
                kind: LienWaiverKind::ConditionalProgress,
                property_id: 31,
                amount_atomic: amt,
                through_unix: 1_800_010_000,
                settlement_outpoint: None,
                claimant_pubkey: [0u8; 33],
                claimant_label: "Apex Builders".into(),
                signature_der: Vec::new(),
            }
            .sign(&vendor);
            zero_ret.submit_lien_waiver(w, 1_800_010_000).unwrap();
            zero_ret
                .release_milestone_draw(ms_id, &customer, out, 1_800_010_005)
                .unwrap();
        }
        assert!(matches!(
            zero_ret.release_final_retainage(&customer, op(0x76, 0), 1_800_030_000),
            Err(CommercialError::LienWaiverRequired { .. })
        ));
        let zr_final = SignedLienWaiver {
            waiver_id: "lw-zr-final".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "FINAL-RETAINAGE".into(),
            kind: LienWaiverKind::ConditionalFinal,
            property_id: 31,
            amount_atomic: zero_ret.total_gross_atomic,
            through_unix: 1_800_030_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        zero_ret.submit_lien_waiver(zr_final, 1_800_030_000).unwrap();
        zero_ret
            .release_final_retainage(&customer, op(0x76, 0), 1_800_030_005)
            .unwrap();
    }

    #[test]
    fn split_conservation_and_privacy_leak_refusal() {
        let vendor = sk(81);
        let customer = sk(82);
        let supplier = sk(83);

        // Supplier splits summing to 3.5B instead of net 3.6B MUST fail SplitConservationMismatch!
        let bad_specs = vec![MilestoneSpec {
            milestone_id: "ms-bad-split".into(),
            title: "Bad Split".into(),
            gross_amount_atomic: 4_000_000_000,
            due_unix: 1_800_050_000,
            require_lien_waiver: true,
            splits: vec![
                DirectPaySplit {
                    payee_label: "Supplier".into(),
                    payee_pubkey: supplier.compressed_pubkey(),
                    amount_atomic: 2_000_000_000,
                    role: "supplier".into(),
                },
                DirectPaySplit {
                    payee_label: "Vendor".into(),
                    payee_pubkey: vendor.compressed_pubkey(),
                    amount_atomic: 1_500_000_000, // 100M short of 3.6B net!
                    role: "general_contractor".into(),
                },
            ],
        }];
        assert_eq!(
            CommercialProjectContract::create(
                "job-split-01",
                "vault-split-01",
                31,
                "Apex",
                vendor.compressed_pubkey(),
                customer.compressed_pubkey(),
                1_000,
                bad_specs,
                1_800_000_000,
            )
            .unwrap_err(),
            CommercialError::SplitConservationMismatch {
                expected: 3_600_000_000,
                actual: 3_500_000_000,
            }
        );

        // Privacy-leak refusal: if a private customer note collides with exported payload_json,
        // export_scoped_packet MUST fail closed with PrivacyLeakDetected!
        let mut contract = build_two_milestone_contract(&vendor, &customer, 1_000);
        contract
            .add_private_customer_note("vault-neg-01")
            .unwrap();
        assert_eq!(
            contract.export_scoped_packet(&customer, PacketAudience::LenderDraw, 0, 1),
            Err(CommercialError::PrivacyLeakDetected)
        );
    }

    fn build_signed_packet_for_entry(
        entry: CommercialAuditEntry,
        signer_sk: &SecretKey,
        audience: PacketAudience,
        epoch_seq: u64,
    ) -> (ScopedProofPacket, DuctorL1Anchor) {
        let mut entry = entry;
        entry.chain_hash_hex = entry.compute_chain_hash();
        let hashes = [entry.chain_hash_hex.as_str()];
        let root = ductor_merkle_root(&hashes).unwrap();
        let path = ductor_merkle_path(&hashes, 0).unwrap();
        let anchor = DuctorL1Anchor {
            epoch_seq,
            entry_count: 1,
            merkle_root: root,
            profile_digest: ductor_profile_digest(COMMERCIAL_DESK_DCAN_PROFILE),
        };
        let anchor_hex = hex::encode(&anchor.encode().unwrap());
        let payload_json = build_scoped_payload_json(audience, &entry, &anchor_hex);
        let sig_body = scoped_packet_signing_payload(
            audience,
            0,
            1,
            &entry.chain_hash_hex,
            &anchor_hex,
            &payload_json,
        );
        let (_, sig) = sign_typed(signer_sk, "scoped_proof_packet/v1", &sig_body);
        let packet = ScopedProofPacket {
            audience,
            entry_index: 0,
            entry_count: 1,
            chain_hash_hex: entry.chain_hash_hex.clone(),
            disclosed_entry: entry,
            audit_path_hex: path,
            anchor_bytes_hex: anchor_hex,
            payload_json,
            signer_pubkey: signer_sk.compressed_pubkey(),
            packet_signature_der: sig,
        };
        (packet, anchor)
    }

    #[test]
    fn omni_max_int_8_bytes_ceiling_enforced_across_all_entrypoints() {
        let vendor = sk(91);
        let customer = sk(92);
        let supplier = sk(93);
        let over_max = (i64::MAX as u64) + 1;

        // 1. compute_milestone_retainage: accepts exact i64::MAX and rejects i64::MAX + 1.
        let (net_max, ret_max) = compute_milestone_retainage(i64::MAX as u64, 1_000).unwrap();
        assert_eq!(net_max + ret_max, i64::MAX as u64);
        assert!(matches!(
            compute_milestone_retainage(over_max, 1_000),
            Err(CommercialError::InvalidInput(_))
        ));

        // 2. SignedLienWaiver::verify: rejects amount_atomic > i64::MAX even when validly signed.
        let over_waiver = SignedLienWaiver {
            waiver_id: "lw-over-max".into(),
            contract_id: "job-max-01".into(),
            milestone_id: "ms-1".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: over_max,
            through_unix: 1_800_010_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        assert!(matches!(
            over_waiver.verify(),
            Err(CommercialError::InvalidInput(_))
        ));

        // 3a. CommercialProjectContract::create: rejects single milestone > i64::MAX.
        let over_ms_specs = vec![MilestoneSpec {
            milestone_id: "ms-over".into(),
            title: "Over Max".into(),
            gross_amount_atomic: over_max,
            due_unix: 1_800_050_000,
            require_lien_waiver: false,
            splits: vec![],
        }];
        assert!(matches!(
            CommercialProjectContract::create(
                "job-over-1",
                "vault-over-1",
                31,
                "Apex",
                vendor.compressed_pubkey(),
                customer.compressed_pubkey(),
                0,
                over_ms_specs,
                1_800_000_000,
            ),
            Err(CommercialError::InvalidInput(_))
        ));

        // 3b. CommercialProjectContract::create: rejects multi-milestone sum > i64::MAX
        //     even though each individual milestone is <= i64::MAX and sum fits in u64.
        let half_plus_one = (i64::MAX as u64 / 2) + 1;
        let sum_over_specs = vec![
            MilestoneSpec {
                milestone_id: "ms-half-1".into(),
                title: "Half 1".into(),
                gross_amount_atomic: half_plus_one,
                due_unix: 1_800_050_000,
                require_lien_waiver: false,
                splits: vec![],
            },
            MilestoneSpec {
                milestone_id: "ms-half-2".into(),
                title: "Half 2".into(),
                gross_amount_atomic: half_plus_one,
                due_unix: 1_800_060_000,
                require_lien_waiver: false,
                splits: vec![],
            },
        ];
        assert!(matches!(
            CommercialProjectContract::create(
                "job-over-sum",
                "vault-over-sum",
                31,
                "Apex",
                vendor.compressed_pubkey(),
                customer.compressed_pubkey(),
                0,
                sum_over_specs,
                1_800_000_000,
            ),
            Err(CommercialError::InvalidInput(_))
        ));

        // 3c. CommercialProjectContract::create: rejects supplier split amount > i64::MAX.
        let over_split_specs = vec![MilestoneSpec {
            milestone_id: "ms-over-split".into(),
            title: "Over Split".into(),
            gross_amount_atomic: 1_000_000,
            due_unix: 1_800_050_000,
            require_lien_waiver: false,
            splits: vec![DirectPaySplit {
                payee_label: "Supplier".into(),
                payee_pubkey: supplier.compressed_pubkey(),
                amount_atomic: over_max,
                role: "supplier".into(),
            }],
        }];
        assert!(matches!(
            CommercialProjectContract::create(
                "job-over-split",
                "vault-over-split",
                31,
                "Apex",
                vendor.compressed_pubkey(),
                customer.compressed_pubkey(),
                0,
                over_split_specs,
                1_800_000_000,
            ),
            Err(CommercialError::InvalidInput(_))
        ));

        // 3d. Boundary: exact i64::MAX contract succeeds cleanly.
        let exact_max_contract = CommercialProjectContract::create(
            "job-exact-max",
            "vault-exact-max",
            31,
            "Apex",
            vendor.compressed_pubkey(),
            customer.compressed_pubkey(),
            1_000,
            vec![MilestoneSpec {
                milestone_id: "ms-max".into(),
                title: "Exact Max".into(),
                gross_amount_atomic: i64::MAX as u64,
                due_unix: 1_800_050_000,
                require_lien_waiver: false,
                splits: vec![],
            }],
            1_800_000_000,
        )
        .unwrap();
        assert_eq!(exact_max_contract.total_gross_atomic, i64::MAX as u64);

        // 4. verify_scoped_proof_packet: rejects > i64::MAX gross, zero gross, and
        //    total_net_released_atomic > total_gross_atomic even with valid anchor & signature!
        let base_entry = CommercialAuditEntry {
            prev_chain_hash_hex: COMMERCIAL_GENESIS_CHAIN_HASH.to_string(),
            event_id: "contract-created".into(),
            kind: "commercial_contract/v1".into(),
            digest: sha256(b"snapshot"),
            recorded_unix: 1_800_000_000,
            contract_id: "job-max-01".into(),
            property_vault_id: "vault-max-01".into(),
            property_id: 31,
            vendor_pubkey: vendor.compressed_pubkey(),
            customer_pubkey: customer.compressed_pubkey(),
            total_gross_atomic: 1_000_000,
            total_net_released_atomic: 500_000,
            retainage_released: false,
            open_blocking_punch_items: 0,
            chain_hash_hex: String::new(),
        };
        let (ok_pkt, ok_anchor) =
            build_signed_packet_for_entry(base_entry.clone(), &customer, PacketAudience::LenderDraw, 1);
        verify_scoped_proof_packet(&ok_pkt, &ok_anchor).unwrap();

        let mut gross_over = base_entry.clone();
        gross_over.total_gross_atomic = over_max;
        let (pkt_gross_over, anc_gross_over) =
            build_signed_packet_for_entry(gross_over, &customer, PacketAudience::LenderDraw, 1);
        assert!(matches!(
            verify_scoped_proof_packet(&pkt_gross_over, &anc_gross_over),
            Err(CommercialError::DcanAnchorError(_))
        ));

        let mut gross_zero = base_entry.clone();
        gross_zero.total_gross_atomic = 0;
        gross_zero.total_net_released_atomic = 0;
        let (pkt_gross_zero, anc_gross_zero) =
            build_signed_packet_for_entry(gross_zero, &customer, PacketAudience::LenderDraw, 1);
        assert!(matches!(
            verify_scoped_proof_packet(&pkt_gross_zero, &anc_gross_zero),
            Err(CommercialError::DcanAnchorError(_))
        ));

        let mut released_gt_gross = base_entry.clone();
        released_gt_gross.total_net_released_atomic = released_gt_gross.total_gross_atomic + 1;
        let (pkt_rel_gt, anc_rel_gt) = build_signed_packet_for_entry(
            released_gt_gross,
            &customer,
            PacketAudience::LenderDraw,
            1,
        );
        assert!(matches!(
            verify_scoped_proof_packet(&pkt_rel_gt, &anc_rel_gt),
            Err(CommercialError::DcanAnchorError(_))
        ));

        let mut released_over_max = base_entry;
        released_over_max.total_net_released_atomic = over_max;
        let (pkt_rel_over, anc_rel_over) = build_signed_packet_for_entry(
            released_over_max,
            &customer,
            PacketAudience::LenderDraw,
            1,
        );
        assert!(matches!(
            verify_scoped_proof_packet(&pkt_rel_over, &anc_rel_over),
            Err(CommercialError::DcanAnchorError(_))
        ));
    }

    #[test]
    fn zero_timestamp_fails_cleanly_with_zero_state_mutation() {
        let vendor = sk(101);
        let customer = sk(102);
        let mut contract = build_two_milestone_contract(&vendor, &customer, 1_000);

        let w_ms1 = SignedLienWaiver {
            waiver_id: "lw-z-ms1".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-1".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: 3_600_000_000,
            through_unix: 1_800_010_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);

        // 1. submit_lien_waiver (ConditionalProgress) with now_unix == 0
        let log_len = contract.audit_log.len();
        assert!(matches!(
            contract.submit_lien_waiver(w_ms1.clone(), 0),
            Err(CommercialError::InvalidInput(_))
        ));
        assert!(contract.milestones[0].conditional_waivers.is_empty());
        assert_eq!(contract.audit_log.len(), log_len);

        contract.submit_lien_waiver(w_ms1, 1_800_010_000).unwrap();

        // 2. release_milestone_draw with now_unix == 0
        let log_len = contract.audit_log.len();
        assert!(matches!(
            contract.release_milestone_draw("ms-1", &customer, op(0xa1, 0), 0),
            Err(CommercialError::InvalidInput(_))
        ));
        assert_eq!(contract.milestones[0].status, MilestoneStatus::Scheduled);
        assert_eq!(contract.milestones[0].released_unix, None);
        assert_eq!(contract.milestones[0].settlement_outpoint, None);
        assert_eq!(contract.total_net_released_atomic, 0);
        assert_eq!(contract.audit_log.len(), log_len);

        contract
            .release_milestone_draw("ms-1", &customer, op(0xa1, 0), 1_800_010_005)
            .unwrap();

        // 3. submit_lien_waiver (UnconditionalProgress) with now_unix == 0
        let w_ms1_uncond = SignedLienWaiver {
            waiver_id: "lw-z-ms1-u".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-1".into(),
            kind: LienWaiverKind::UnconditionalProgress,
            property_id: 31,
            amount_atomic: 3_600_000_000,
            through_unix: 1_800_010_010,
            settlement_outpoint: Some(op(0xa1, 0)),
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        let log_len = contract.audit_log.len();
        assert!(matches!(
            contract.submit_lien_waiver(w_ms1_uncond, 0),
            Err(CommercialError::InvalidInput(_))
        ));
        assert!(contract.milestones[0].unconditional_waivers.is_empty());
        assert_eq!(contract.audit_log.len(), log_len);

        // 4. add_punch_item with now_unix == 0
        let log_len = contract.audit_log.len();
        assert!(matches!(
            contract.add_punch_item(
                &customer,
                "p-zero",
                "Trim defect",
                PunchSeverity::Blocking,
                sha256(b"p-zero"),
                0,
            ),
            Err(CommercialError::InvalidInput(_))
        ));
        assert!(contract.punch_list.is_empty());
        assert_eq!(contract.audit_log.len(), log_len);

        contract
            .add_punch_item(
                &customer,
                "p-zero",
                "Trim defect",
                PunchSeverity::Blocking,
                sha256(b"p-zero"),
                1_800_011_000,
            )
            .unwrap();

        // 5. vendor_mark_punch_fixed with now_unix == 0
        let log_len = contract.audit_log.len();
        assert!(matches!(
            contract.vendor_mark_punch_fixed(&vendor, "p-zero", sha256(b"fix-zero"), 0),
            Err(CommercialError::InvalidInput(_))
        ));
        assert_eq!(contract.punch_list["p-zero"].status, PunchStatus::Open);
        assert_eq!(contract.punch_list["p-zero"].fix_evidence_hash, None);
        assert_eq!(contract.audit_log.len(), log_len);

        contract
            .vendor_mark_punch_fixed(&vendor, "p-zero", sha256(b"fix-zero"), 1_800_012_000)
            .unwrap();

        // 6. customer_accept_punch_item with now_unix == 0
        let log_len = contract.audit_log.len();
        assert!(matches!(
            contract.customer_accept_punch_item(&customer, "p-zero", 0),
            Err(CommercialError::InvalidInput(_))
        ));
        assert_eq!(
            contract.punch_list["p-zero"].status,
            PunchStatus::VendorMarkedFixed
        );
        assert_eq!(contract.punch_list["p-zero"].resolved_unix, None);
        assert_eq!(contract.audit_log.len(), log_len);

        contract
            .customer_accept_punch_item(&customer, "p-zero", 1_800_013_000)
            .unwrap();

        // Complete ms-2 to test final waiver & retainage release with now_unix == 0
        let w_ms2 = SignedLienWaiver {
            waiver_id: "lw-z-ms2".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-2".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: 5_400_000_000,
            through_unix: 1_800_020_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        contract.submit_lien_waiver(w_ms2, 1_800_020_000).unwrap();
        contract
            .release_milestone_draw("ms-2", &customer, op(0xa2, 0), 1_800_020_005)
            .unwrap();

        // 7. submit_lien_waiver (ConditionalFinal) with now_unix == 0
        let w_final = SignedLienWaiver {
            waiver_id: "lw-z-final".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "FINAL-RETAINAGE".into(),
            kind: LienWaiverKind::ConditionalFinal,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            through_unix: 1_800_025_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        let log_len = contract.audit_log.len();
        assert!(matches!(
            contract.submit_lien_waiver(w_final.clone(), 0),
            Err(CommercialError::InvalidInput(_))
        ));
        assert!(contract.final_waivers.is_empty());
        assert_eq!(contract.audit_log.len(), log_len);

        contract.submit_lien_waiver(w_final, 1_800_025_000).unwrap();

        // 8. release_final_retainage with now_unix == 0
        let log_len = contract.audit_log.len();
        let released_before = contract.total_net_released_atomic;
        assert!(matches!(
            contract.release_final_retainage(&customer, op(0xa3, 0), 0),
            Err(CommercialError::InvalidInput(_))
        ));
        assert!(!contract.retainage_released);
        assert_eq!(contract.retainage_outpoint, None);
        assert_eq!(contract.total_net_released_atomic, released_before);
        assert_eq!(contract.audit_log.len(), log_len);

        contract
            .release_final_retainage(&customer, op(0xa3, 0), 1_800_025_005)
            .unwrap();

        // 9. submit_lien_waiver (UnconditionalFinal) with now_unix == 0
        let w_final_uncond = SignedLienWaiver {
            waiver_id: "lw-z-final-u".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "FINAL-RETAINAGE".into(),
            kind: LienWaiverKind::UnconditionalFinal,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            through_unix: 1_800_026_000,
            settlement_outpoint: Some(op(0xa3, 0)),
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        let log_len = contract.audit_log.len();
        assert!(matches!(
            contract.submit_lien_waiver(w_final_uncond, 0),
            Err(CommercialError::InvalidInput(_))
        ));
        assert_eq!(
            contract.final_waivers[&vendor.compressed_pubkey()].kind,
            LienWaiverKind::ConditionalFinal
        );
        assert_eq!(contract.audit_log.len(), log_len);
    }

    #[test]
    fn full_audit_log_fails_cleanly_with_zero_state_mutation() {
        let vendor = sk(111);
        let customer = sk(112);

        let pad_audit_log = |c: &mut CommercialProjectContract| {
            let template = c.audit_log[0].clone();
            c.audit_log.resize(MAX_DUCTOR_WITNESS_WINDOW, template);
            assert_eq!(c.audit_log.len(), MAX_DUCTOR_WITNESS_WINDOW);
        };

        let mut base = build_two_milestone_contract(&vendor, &customer, 1_000);

        let w_ms1 = SignedLienWaiver {
            waiver_id: "lw-cap-ms1".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-1".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: 3_600_000_000,
            through_unix: 1_800_010_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);

        // 1. submit_lien_waiver (ConditionalProgress) at full audit_log
        let mut c1 = base.clone();
        pad_audit_log(&mut c1);
        assert!(matches!(
            c1.submit_lien_waiver(w_ms1.clone(), 1_800_010_000),
            Err(CommercialError::DcanAnchorError(_))
        ));
        assert!(c1.milestones[0].conditional_waivers.is_empty());
        assert_eq!(c1.audit_log.len(), MAX_DUCTOR_WITNESS_WINDOW);

        base.submit_lien_waiver(w_ms1, 1_800_010_000).unwrap();

        // 2. release_milestone_draw at full audit_log
        let mut c2 = base.clone();
        pad_audit_log(&mut c2);
        assert!(matches!(
            c2.release_milestone_draw("ms-1", &customer, op(0xb1, 0), 1_800_010_005),
            Err(CommercialError::DcanAnchorError(_))
        ));
        assert_eq!(c2.milestones[0].status, MilestoneStatus::Scheduled);
        assert_eq!(c2.milestones[0].released_unix, None);
        assert_eq!(c2.milestones[0].settlement_outpoint, None);
        assert_eq!(c2.total_net_released_atomic, 0);
        assert_eq!(c2.audit_log.len(), MAX_DUCTOR_WITNESS_WINDOW);

        base.release_milestone_draw("ms-1", &customer, op(0xb1, 0), 1_800_010_005)
            .unwrap();

        // 3. submit_lien_waiver (UnconditionalProgress) at full audit_log
        let w_ms1_uncond = SignedLienWaiver {
            waiver_id: "lw-cap-ms1-u".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-1".into(),
            kind: LienWaiverKind::UnconditionalProgress,
            property_id: 31,
            amount_atomic: 3_600_000_000,
            through_unix: 1_800_010_010,
            settlement_outpoint: Some(op(0xb1, 0)),
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        let mut c3 = base.clone();
        pad_audit_log(&mut c3);
        assert!(matches!(
            c3.submit_lien_waiver(w_ms1_uncond, 1_800_010_010),
            Err(CommercialError::DcanAnchorError(_))
        ));
        assert!(c3.milestones[0].unconditional_waivers.is_empty());
        assert_eq!(c3.audit_log.len(), MAX_DUCTOR_WITNESS_WINDOW);

        // 4. add_punch_item at full audit_log
        let mut c4 = base.clone();
        pad_audit_log(&mut c4);
        assert!(matches!(
            c4.add_punch_item(
                &customer,
                "p-cap",
                "Flashing gap",
                PunchSeverity::Blocking,
                sha256(b"p-cap"),
                1_800_011_000,
            ),
            Err(CommercialError::DcanAnchorError(_))
        ));
        assert!(c4.punch_list.is_empty());
        assert_eq!(c4.audit_log.len(), MAX_DUCTOR_WITNESS_WINDOW);

        base.add_punch_item(
            &customer,
            "p-cap",
            "Flashing gap",
            PunchSeverity::Blocking,
            sha256(b"p-cap"),
            1_800_011_000,
        )
        .unwrap();

        // 5. vendor_mark_punch_fixed at full audit_log
        let mut c5 = base.clone();
        pad_audit_log(&mut c5);
        assert!(matches!(
            c5.vendor_mark_punch_fixed(&vendor, "p-cap", sha256(b"fix-cap"), 1_800_012_000),
            Err(CommercialError::DcanAnchorError(_))
        ));
        assert_eq!(c5.punch_list["p-cap"].status, PunchStatus::Open);
        assert_eq!(c5.punch_list["p-cap"].fix_evidence_hash, None);
        assert_eq!(c5.audit_log.len(), MAX_DUCTOR_WITNESS_WINDOW);

        base.vendor_mark_punch_fixed(&vendor, "p-cap", sha256(b"fix-cap"), 1_800_012_000)
            .unwrap();

        // 6. customer_accept_punch_item at full audit_log
        let mut c6 = base.clone();
        pad_audit_log(&mut c6);
        assert!(matches!(
            c6.customer_accept_punch_item(&customer, "p-cap", 1_800_013_000),
            Err(CommercialError::DcanAnchorError(_))
        ));
        assert_eq!(c6.punch_list["p-cap"].status, PunchStatus::VendorMarkedFixed);
        assert_eq!(c6.punch_list["p-cap"].resolved_unix, None);
        assert_eq!(c6.audit_log.len(), MAX_DUCTOR_WITNESS_WINDOW);

        base.customer_accept_punch_item(&customer, "p-cap", 1_800_013_000)
            .unwrap();

        // Finish ms-2 for final waiver & final retainage checks
        let w_ms2 = SignedLienWaiver {
            waiver_id: "lw-cap-ms2".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "ms-2".into(),
            kind: LienWaiverKind::ConditionalProgress,
            property_id: 31,
            amount_atomic: 5_400_000_000,
            through_unix: 1_800_020_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        base.submit_lien_waiver(w_ms2, 1_800_020_000).unwrap();
        base.release_milestone_draw("ms-2", &customer, op(0xb2, 0), 1_800_020_005)
            .unwrap();

        // 7. submit_lien_waiver (ConditionalFinal) at full audit_log
        let w_final = SignedLienWaiver {
            waiver_id: "lw-cap-final".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "FINAL-RETAINAGE".into(),
            kind: LienWaiverKind::ConditionalFinal,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            through_unix: 1_800_025_000,
            settlement_outpoint: None,
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        let mut c7 = base.clone();
        pad_audit_log(&mut c7);
        assert!(matches!(
            c7.submit_lien_waiver(w_final.clone(), 1_800_025_000),
            Err(CommercialError::DcanAnchorError(_))
        ));
        assert!(c7.final_waivers.is_empty());
        assert_eq!(c7.audit_log.len(), MAX_DUCTOR_WITNESS_WINDOW);

        base.submit_lien_waiver(w_final, 1_800_025_000).unwrap();

        // 8. release_final_retainage at full audit_log
        let mut c8 = base.clone();
        pad_audit_log(&mut c8);
        let released_before = c8.total_net_released_atomic;
        assert!(matches!(
            c8.release_final_retainage(&customer, op(0xb3, 0), 1_800_025_005),
            Err(CommercialError::DcanAnchorError(_))
        ));
        assert!(!c8.retainage_released);
        assert_eq!(c8.retainage_outpoint, None);
        assert_eq!(c8.total_net_released_atomic, released_before);
        assert_eq!(c8.audit_log.len(), MAX_DUCTOR_WITNESS_WINDOW);

        base.release_final_retainage(&customer, op(0xb3, 0), 1_800_025_005)
            .unwrap();

        // 9. submit_lien_waiver (UnconditionalFinal) at full audit_log
        let w_final_uncond = SignedLienWaiver {
            waiver_id: "lw-cap-final-u".into(),
            contract_id: "job-neg-01".into(),
            milestone_id: "FINAL-RETAINAGE".into(),
            kind: LienWaiverKind::UnconditionalFinal,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            through_unix: 1_800_026_000,
            settlement_outpoint: Some(op(0xb3, 0)),
            claimant_pubkey: [0u8; 33],
            claimant_label: "Apex Builders".into(),
            signature_der: Vec::new(),
        }
        .sign(&vendor);
        let mut c9 = base;
        pad_audit_log(&mut c9);
        assert!(matches!(
            c9.submit_lien_waiver(w_final_uncond, 1_800_026_000),
            Err(CommercialError::DcanAnchorError(_))
        ));
        assert_eq!(
            c9.final_waivers[&vendor.compressed_pubkey()].kind,
            LienWaiverKind::ConditionalFinal
        );
        assert_eq!(c9.audit_log.len(), MAX_DUCTOR_WITNESS_WINDOW);
    }
}
