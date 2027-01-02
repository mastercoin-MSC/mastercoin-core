//! Live Mastercoin Record Contract v1: verifiable commercial project clearing,
//! property vault controller governance, unified selective-disclosure grants,
//! immutable decision evidence with legal-hold deletion fencing, hold-matched
//! settlement enforcement, and live Bitcoin L1 `DCAN` RFC 9162 §2.1 anchoring.
//!
//! Adopted from Ductor (`github.com/ductor-io/ductor`, PRs `#269`, `#322`,
//! `#307`, `#309`, `#323`) by Alex Gibson (`realtydev`), Apache-2.0,
//! re-implemented natively in `std`-only Rust for `mastercoin-core` and bound
//! directly to Bitcoin L1 `DCAN` (`MSC_TYPE_ANYDATA = 200`) anchors and
//! secp256k1 cryptographic signatures.
//!
//! Zero external `crates.io` dependencies; zero L1 consensus changes.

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

/// Domain prefix for all Record Contract v1 typed signatures (`0fef52d7` pattern).
pub const RECORD_CONTRACT_DOMAIN: &[u8] = b"mastercoin-record-contract-v1\0";
/// Protocol version bound into every typed signature digest.
pub const RECORD_CONTRACT_VERSION: u8 = 1;
/// Witness profile name hashed into Bitcoin L1 `DCAN` `profile_digest` (16 bytes).
pub const RECORD_CONTRACT_DCAN_PROFILE: &str = "mastercoin-record-contract/v1";
/// Genesis chain-hash predecessor (`64` lowercase ASCII `'0'` chars) for `seq == 0`.
pub const RECORD_CHAIN_GENESIS_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum bounded collections (DoS / memory safety on untrusted inputs).
pub const MAX_CO_OWNERS: usize = 16;
pub const MAX_RECOVERY_RECIPIENTS: usize = 16;
pub const MAX_SPLIT_CHILDREN: usize = 16;
pub const MAX_LEGAL_HOLDS_PER_VAULT: usize = 64;
pub const MAX_PRIVATE_FIELDS_SCAN: usize = 128;
pub const MAX_TEXT_FIELD_BYTES: usize = 4_096;

/// Allowed claim policy identifiers for grant evaluation (`#322`).
pub const KNOWN_CLAIM_POLICIES: &[&str] = &[
    "standard-v1",
    "lender-escrow-v1",
    "warranty-packet-v1",
];

/// Closed refusal / error taxonomy for Record Contract operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordContractError {
    InvalidInput(String),
    InvalidSignature(String),
    QuoteExpired { now_unix: u64, expires_unix: u64 },
    InvalidStateTransition(String),
    NotCurrentController,
    UnknownRecoveryRecipient,
    VaultDisputed,
    VaultCancelled,
    UnknownClaimPolicy(String),
    SurveyPlanNotText,
    HoldMismatch(String),
    InvalidPaymentCommand(String),
    RepeatedOwnerFundingIgnored,
    LegalHoldActive { hold_id: String },
    ImmutableEvidenceConflict(String),
    DcanAnchorError(String),
}

impl fmt::Display for RecordContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "deny/invalid_input: {m}"),
            Self::InvalidSignature(m) => write!(f, "deny/invalid_signature: {m}"),
            Self::QuoteExpired {
                now_unix,
                expires_unix,
            } => write!(
                f,
                "deny/quote_expired: now_unix ({now_unix}) > expires_unix ({expires_unix})"
            ),
            Self::InvalidStateTransition(m) => write!(f, "deny/invalid_state: {m}"),
            Self::NotCurrentController => {
                write!(f, "deny/not_current_controller: signer is not active controller")
            }
            Self::UnknownRecoveryRecipient => {
                write!(f, "deny/unknown_recovery_recipient: recipient not registered")
            }
            Self::VaultDisputed => write!(f, "deny/vault_disputed: operation blocked by dispute"),
            Self::VaultCancelled => write!(f, "deny/vault_cancelled: vault is cancelled"),
            Self::UnknownClaimPolicy(p) => write!(f, "deny/unknown_claim_policy: {p}"),
            Self::SurveyPlanNotText => {
                write!(f, "deny/survey_plan_not_text: survey plan must be non-empty UTF-8 text")
            }
            Self::HoldMismatch(m) => write!(f, "deny/hold_mismatch: {m}"),
            Self::InvalidPaymentCommand(m) => write!(f, "deny/invalid_payment: {m}"),
            Self::RepeatedOwnerFundingIgnored => {
                write!(f, "deny/repeated_owner_funding: owner funding does not credit lender lane")
            }
            Self::LegalHoldActive { hold_id } => {
                write!(f, "deny/legal_hold_active: operation blocked by hold '{hold_id}'")
            }
            Self::ImmutableEvidenceConflict(m) => {
                write!(f, "deny/immutable_evidence_conflict: {m}")
            }
            Self::DcanAnchorError(m) => write!(f, "deny/dcan_anchor: {m}"),
        }
    }
}

impl std::error::Error for RecordContractError {}

/// Length-prefixed canonical hashing helper eliminating delimiter collisions.
fn push_lp_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn push_lp_str(buf: &mut Vec<u8>, s: &str) {
    push_lp_bytes(buf, s.as_bytes());
}

fn typed_digest(type_tag: &str, payload: &[u8]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(
        RECORD_CONTRACT_DOMAIN.len() + 4 + type_tag.len() + 1 + 4 + payload.len(),
    );
    pre.extend_from_slice(RECORD_CONTRACT_DOMAIN);
    push_lp_str(&mut pre, type_tag);
    pre.push(RECORD_CONTRACT_VERSION);
    push_lp_bytes(&mut pre, payload);
    sha256(&pre)
}

fn validate_nonempty_id(field: &str, val: &str) -> Result<(), RecordContractError> {
    if val.is_empty()
        || val.len() > 128
        || val.bytes().any(|b| b <= 0x1f || b == 0x7f)
    {
        return Err(RecordContractError::InvalidInput(format!(
            "{field} must be 1..=128 printable chars"
        )));
    }
    Ok(())
}

fn is_canonical_hex64(val: &str) -> bool {
    val.len() == 64 && val.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Canonical chain-hash commitment binding every disclosed `DecisionEvidence` field
/// (`seq`, `prev_chain_hash_hex`, `event_id`, `kind`, `decision_digest`, `recorded_unix`).
pub fn compute_evidence_chain_hash_hex(
    seq: u64,
    prev_chain_hash_hex: &str,
    event_id: &str,
    kind: &str,
    decision_digest: &[u8; 32],
    recorded_unix: u64,
) -> Result<String, RecordContractError> {
    if !is_canonical_hex64(prev_chain_hash_hex) {
        return Err(RecordContractError::InvalidInput(
            "prev_chain_hash_hex must be 64 lowercase hex chars".into(),
        ));
    }
    validate_nonempty_id("event_id", event_id)?;
    validate_nonempty_id("kind", kind)?;
    let mut pre = Vec::new();
    pre.extend_from_slice(b"mastercoin-record-chain-v1\0");
    pre.extend_from_slice(&seq.to_be_bytes());
    push_lp_str(&mut pre, prev_chain_hash_hex);
    push_lp_str(&mut pre, event_id);
    push_lp_str(&mut pre, kind);
    pre.extend_from_slice(decision_digest);
    pre.extend_from_slice(&recorded_unix.to_be_bytes());
    Ok(hex::encode(&sha256(&pre)))
}

fn verify_typed_sig(
    pubkey: &[u8; 33],
    type_tag: &str,
    payload: &[u8],
    sig_der: &[u8],
) -> Result<[u8; 32], RecordContractError> {
    validate_compressed_pubkey(pubkey)
        .map_err(|e| RecordContractError::InvalidSignature(format!("invalid pubkey: {e}")))?;
    let digest = typed_digest(type_tag, payload);
    let ok = verify_ecdsa_der(pubkey, &digest, sig_der)
        .map_err(|e| RecordContractError::InvalidSignature(format!("ecdsa verify error: {e}")))?;
    if !ok {
        return Err(RecordContractError::InvalidSignature(format!(
            "signature failed for typed schema '{type_tag}' v{RECORD_CONTRACT_VERSION}"
        )));
    }
    Ok(digest)
}

fn sign_typed(sk: &SecretKey, type_tag: &str, payload: &[u8]) -> ([u8; 32], Vec<u8>) {
    let digest = typed_digest(type_tag, payload);
    let sig = sk.sign_ecdsa_der(&digest);
    (digest, sig)
}

// ============================================================================
// 1. Property Vault Controller Engine (Enrollment, Sale, Co-Owners, Recovery,
//    Disputed Claims, Cancellation, Splits & Merges) — Ductor #269 / 56ba52c0
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultStatus {
    Active,
    Disputed,
    Split,
    Merged,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalHold {
    pub hold_id: String,
    pub placed_by: [u8; 33],
    pub reason: String,
    pub placed_unix: u64,
}

/// Canonical `vault_event/v1` payload for a controller sale transfer.
pub fn vault_transfer_payload(
    vault_id: &str,
    from_controller: &[u8; 33],
    new_controller: &[u8; 33],
    sale_price_atomic: u64,
    sale_unix: u64,
) -> Vec<u8> {
    let mut body = Vec::new();
    push_lp_str(&mut body, vault_id);
    body.extend_from_slice(from_controller);
    body.extend_from_slice(new_controller);
    body.extend_from_slice(&sale_price_atomic.to_be_bytes());
    body.extend_from_slice(&sale_unix.to_be_bytes());
    body
}

pub fn verify_vault_transfer_sig(
    from_controller: &[u8; 33],
    vault_id: &str,
    new_controller: &[u8; 33],
    sale_price_atomic: u64,
    sale_unix: u64,
    sig: &[u8],
) -> Result<[u8; 32], RecordContractError> {
    verify_typed_sig(
        from_controller,
        "vault_event/v1",
        &vault_transfer_payload(vault_id, from_controller, new_controller, sale_price_atomic, sale_unix),
        sig,
    )
}

/// Distinct DCAN witness profile for property title vault anchors.
pub const TITLE_DCAN_PROFILE: &str = "mastercoin-title/v1";

/// Canonical sorted hold-authority list (deduped, validated).
pub fn canonical_hold_authorities(
    authorities: &[[u8; 33]],
) -> Result<Vec<[u8; 33]>, RecordContractError> {
    if authorities.len() > MAX_RECOVERY_RECIPIENTS {
        return Err(RecordContractError::InvalidInput(format!(
            "hold_authorities exceeds {MAX_RECOVERY_RECIPIENTS}"
        )));
    }
    let mut out: Vec<[u8; 33]> = Vec::with_capacity(authorities.len());
    for pk in authorities {
        validate_compressed_pubkey(pk)
            .map_err(|e| RecordContractError::InvalidInput(format!("hold authority pubkey: {e}")))?;
        if !out.contains(pk) {
            out.push(*pk);
        }
    }
    out.sort();
    Ok(out)
}

/// Single hold-reason rule shared by write and verify paths so any
/// accepted write can always be exported and verified.
pub fn validate_hold_reason(reason: &str) -> Result<(), RecordContractError> {
    validate_nonempty_id("reason", reason)
}

/// Genesis payload committing vault id, genesis controller and the
/// authorized hold authorities into the title hash chain.
pub fn title_genesis_payload(
    vault_id: &str,
    genesis_controller: &[u8; 33],
    hold_authorities: &[[u8; 33]],
) -> Vec<u8> {
    let mut body = Vec::new();
    push_lp_str(&mut body, vault_id);
    body.extend_from_slice(genesis_controller);
    body.extend_from_slice(&(hold_authorities.len() as u32).to_be_bytes());
    for pk in hold_authorities {
        body.extend_from_slice(pk);
    }
    body
}

/// Network identifier bound into every home-demo authority signature so a
/// signature cannot be replayed on another network or in another role.
/// The home demo is Signet/regtest-only test evidence, never mainnet.
pub const HOME_DEMO_NETWORK: &str = "signet";

/// Length-prefixed `vault_legal_hold/v1` payload signed by a hold authority.
/// Binds network, title (`vault_id`), event type (typed tag), authority key,
/// hold id, reason and timestamp; the holder key cannot satisfy it unless the
/// holder is itself a configured hold authority.
pub fn vault_legal_hold_payload(
    vault_id: &str,
    hold_id: &str,
    placed_by: &[u8; 33],
    reason: &str,
    placed_unix: u64,
) -> Vec<u8> {
    let mut body = Vec::new();
    push_lp_str(&mut body, HOME_DEMO_NETWORK);
    push_lp_str(&mut body, vault_id);
    push_lp_str(&mut body, hold_id);
    body.extend_from_slice(placed_by);
    push_lp_str(&mut body, reason);
    body.extend_from_slice(&placed_unix.to_be_bytes());
    body
}

pub fn verify_vault_legal_hold_sig(
    placed_by: &[u8; 33],
    vault_id: &str,
    hold_id: &str,
    reason: &str,
    placed_unix: u64,
    sig: &[u8],
) -> Result<[u8; 32], RecordContractError> {
    verify_typed_sig(
        placed_by,
        "vault_legal_hold/v1",
        &vault_legal_hold_payload(vault_id, hold_id, placed_by, reason, placed_unix),
        sig,
    )
}

pub fn sign_vault_legal_hold(
    authority_sk: &SecretKey,
    vault_id: &str,
    hold_id: &str,
    reason: &str,
    placed_unix: u64,
) -> ([u8; 32], Vec<u8>) {
    let placed_by = authority_sk.compressed_pubkey();
    sign_typed(
        authority_sk,
        "vault_legal_hold/v1",
        &vault_legal_hold_payload(vault_id, hold_id, &placed_by, reason, placed_unix),
    )
}

/// `head_attestation/v1` payload: binds network, kind (title/warranty role),
/// title id, head anchor txid (display-order bytes), anchor height, monotonic
/// seq and the full event set (`chain_hashes`) the authority attests to.
/// Signed only by a hold-authority (title) or warrantor (warranty) key.
pub fn head_attestation_payload(
    network: &str,
    kind: &str,
    title_id: &str,
    head_anchor_txid: &[u8; 32],
    anchor_height: u64,
    seq: u64,
    chain_hashes: &[String],
) -> Vec<u8> {
    let mut body = Vec::new();
    push_lp_str(&mut body, network);
    push_lp_str(&mut body, kind);
    push_lp_str(&mut body, title_id);
    body.extend_from_slice(head_anchor_txid);
    body.extend_from_slice(&anchor_height.to_be_bytes());
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(&(chain_hashes.len() as u32).to_be_bytes());
    for h in chain_hashes {
        push_lp_str(&mut body, h);
    }
    body
}

/// Event-set digest committed inside a head attestation.
pub fn head_event_set_digest(chain_hashes: &[String]) -> String {
    let mut pre = Vec::new();
    pre.extend_from_slice(b"mastercoin-head-event-set/v1\0");
    pre.extend_from_slice(&(chain_hashes.len() as u32).to_be_bytes());
    for h in chain_hashes {
        push_lp_str(&mut pre, h);
    }
    hex::encode(&sha256(&pre))
}

pub fn sign_head_attestation(
    authority_sk: &SecretKey,
    network: &str,
    kind: &str,
    title_id: &str,
    head_anchor_txid: &[u8; 32],
    anchor_height: u64,
    seq: u64,
    chain_hashes: &[String],
) -> ([u8; 32], Vec<u8>) {
    sign_typed(
        authority_sk,
        "head_attestation/v1",
        &head_attestation_payload(network, kind, title_id, head_anchor_txid, anchor_height, seq, chain_hashes),
    )
}

pub fn verify_head_attestation_sig(
    signer: &[u8; 33],
    network: &str,
    kind: &str,
    title_id: &str,
    head_anchor_txid: &[u8; 32],
    anchor_height: u64,
    seq: u64,
    chain_hashes: &[String],
    sig: &[u8],
) -> Result<[u8; 32], RecordContractError> {
    verify_typed_sig(
        signer,
        "head_attestation/v1",
        &head_attestation_payload(network, kind, title_id, head_anchor_txid, anchor_height, seq, chain_hashes),
        sig,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TitleTransferRecord {
    pub from_pubkey: [u8; 33],
    pub to_pubkey: [u8; 33],
    pub price: u64,
    pub sale_unix: u64,
    pub sig: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TitleLegalHoldRecord {
    pub hold_id: String,
    pub placed_by: [u8; 33],
    pub reason: String,
    pub placed_unix: u64,
    pub sig: Vec<u8>,
}

/// Recompute the append-only title hash chain (genesis, transfers, holds).
/// Event ids are positional so long hold ids cannot overflow the id cap.
pub fn compute_title_chain_hashes(
    property_ref: &str,
    genesis_controller: &[u8; 33],
    hold_authorities: &[[u8; 33]],
    transfers: &[TitleTransferRecord],
    legal_holds: &[TitleLegalHoldRecord],
) -> Result<Vec<String>, RecordContractError> {
    let authorities = canonical_hold_authorities(hold_authorities)?;
    let genesis_digest = typed_digest(
        "title_genesis/v1",
        &title_genesis_payload(property_ref, genesis_controller, &authorities),
    );
    let mut hashes = Vec::with_capacity(1 + transfers.len() + legal_holds.len());
    let mut prev = RECORD_CHAIN_GENESIS_HEX.to_string();
    let h = compute_evidence_chain_hash_hex(0, &prev, "title-genesis", "title_genesis/v1", &genesis_digest, 0)?;
    hashes.push(h.clone());
    prev = h;
    for (i, t) in transfers.iter().enumerate() {
        let digest = verify_vault_transfer_sig(&t.from_pubkey, property_ref, &t.to_pubkey, t.price, t.sale_unix, &t.sig)?;
        let seq = (i + 1) as u64;
        let event_id = format!("title-transfer-{}", i + 1);
        let h = compute_evidence_chain_hash_hex(seq, &prev, &event_id, "vault_event/v1", &digest, t.sale_unix)?;
        hashes.push(h.clone());
        prev = h;
    }
    let offset = transfers.len();
    for (i, hold) in legal_holds.iter().enumerate() {
        let digest = verify_vault_legal_hold_sig(&hold.placed_by, property_ref, &hold.hold_id, &hold.reason, hold.placed_unix, &hold.sig)?;
        let seq = (offset + i + 1) as u64;
        let event_id = format!("title-hold-{}", i + 1);
        let h = compute_evidence_chain_hash_hex(seq, &prev, &event_id, "vault_legal_hold/v1", &digest, hold.placed_unix)?;
        hashes.push(h.clone());
        prev = h;
    }
    Ok(hashes)
}

/// Build a DCAN anchor over title chain hashes under the title profile.
pub fn title_dcan_anchor(chain_hashes: &[String], epoch_seq: u64) -> Result<DuctorL1Anchor, RecordContractError> {
    if chain_hashes.is_empty() {
        return Err(RecordContractError::DcanAnchorError("cannot seal empty title chain".into()));
    }
    if chain_hashes.len() > MAX_DUCTOR_WITNESS_WINDOW {
        return Err(RecordContractError::DcanAnchorError("title chain exceeds witness window".into()));
    }
    let refs: Vec<&str> = chain_hashes.iter().map(|s| s.as_str()).collect();
    let root = ductor_merkle_root(&refs).map_err(|e| RecordContractError::DcanAnchorError(e.to_string()))?;
    let anchor = DuctorL1Anchor {
        epoch_seq,
        entry_count: chain_hashes.len() as u32,
        merkle_root: root,
        profile_digest: ductor_profile_digest(TITLE_DCAN_PROFILE),
    };
    anchor.validate().map_err(|e| RecordContractError::DcanAnchorError(e.to_string()))?;
    Ok(anchor)
}

fn title_attestation_v2_payload(a: &TitleAttestation) -> Vec<u8> {
    let mut body = Vec::new();
    push_lp_str(&mut body, &a.property_ref);
    body.extend_from_slice(&a.genesis_controller_pubkey);
    body.extend_from_slice(&a.controller_pubkey);
    body.extend_from_slice(&a.transfer_count.to_be_bytes());
    body.push(u8::from(a.legal_hold));
    body.extend_from_slice(&a.last_event_digest);
    body.extend_from_slice(&(a.hold_authorities.len() as u32).to_be_bytes());
    for pk in &a.hold_authorities {
        body.extend_from_slice(pk);
    }
    body.extend_from_slice(&(a.chain_hashes.len() as u32).to_be_bytes());
    for h in &a.chain_hashes {
        push_lp_str(&mut body, h);
    }
    body.extend_from_slice(&(a.transfers.len() as u32).to_be_bytes());
    for t in &a.transfers {
        body.extend_from_slice(&t.from_pubkey);
        body.extend_from_slice(&t.to_pubkey);
        body.extend_from_slice(&t.price.to_be_bytes());
        body.extend_from_slice(&t.sale_unix.to_be_bytes());
        push_lp_bytes(&mut body, &t.sig);
    }
    body.extend_from_slice(&(a.legal_holds.len() as u32).to_be_bytes());
    for h in &a.legal_holds {
        push_lp_str(&mut body, &h.hold_id);
        body.extend_from_slice(&h.placed_by);
        push_lp_str(&mut body, &h.reason);
        body.extend_from_slice(&h.placed_unix.to_be_bytes());
        push_lp_bytes(&mut body, &h.sig);
    }
    body
}

/// Public, offline-verifiable title attestation (v1).
/// Note: a purely local vault file cannot prevent its controller from
/// deleting events and re-signing; verifiers must check the chain against
/// a trusted external DCAN anchor (or a pinned genesis pubkey).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TitleAttestation {
    pub v: u8,
    pub property_ref: String,
    pub genesis_controller_pubkey: [u8; 33],
    pub controller_pubkey: [u8; 33],
    pub transfer_count: u32,
    pub legal_hold: bool,
    pub last_event_digest: [u8; 32],
    pub controller_sig: Vec<u8>,
    pub transfers: Vec<TitleTransferRecord>,
    pub legal_holds: Vec<TitleLegalHoldRecord>,
    pub hold_authorities: Vec<[u8; 33]>,
    pub chain_hashes: Vec<String>,
}

impl TitleAttestation {
    #[allow(clippy::too_many_arguments)]
    pub fn signed(
        controller_sk: &SecretKey,
        vault_id: impl Into<String>,
        genesis_controller_pubkey: [u8; 33],
        transfer_count: u32,
        legal_hold: bool,
        last_event_digest: [u8; 32],
        transfers: Vec<TitleTransferRecord>,
        legal_holds: Vec<TitleLegalHoldRecord>,
        hold_authorities: Vec<[u8; 33]>,
    ) -> Self {
        let vault_id = vault_id.into();
        let controller_pubkey = controller_sk.compressed_pubkey();
        let hold_authorities = canonical_hold_authorities(&hold_authorities).unwrap_or_default();
        let chain_hashes = compute_title_chain_hashes(
            &vault_id,
            &genesis_controller_pubkey,
            &hold_authorities,
            &transfers,
            &legal_holds,
        )
        .unwrap_or_default();
        let mut att = Self {
            v: 1,
            property_ref: vault_id,
            genesis_controller_pubkey,
            controller_pubkey,
            transfer_count,
            legal_hold,
            last_event_digest,
            controller_sig: Vec::new(),
            transfers,
            legal_holds,
            hold_authorities,
            chain_hashes,
        };
        let body = title_attestation_v2_payload(&att);
        let (_, sig) = sign_typed(controller_sk, "title_attestation/v1", &body);
        att.controller_sig = sig;
        att
    }

    pub fn seal_dcan_anchor(&self, epoch_seq: u64) -> Result<DuctorL1Anchor, RecordContractError> {
        title_dcan_anchor(&self.chain_hashes, epoch_seq)
    }

    pub fn verify(&self, anchor: Option<&DuctorL1Anchor>) -> Result<(), RecordContractError> {
        if self.v != 1 {
            return Err(RecordContractError::InvalidInput(format!(
                "unsupported title attestation version {}",
                self.v
            )));
        }
        validate_nonempty_id("property_ref", &self.property_ref)?;
        validate_compressed_pubkey(&self.genesis_controller_pubkey)
            .map_err(|e| RecordContractError::InvalidInput(format!("genesis_controller_pubkey: {e}")))?;
        validate_compressed_pubkey(&self.controller_pubkey)
            .map_err(|e| RecordContractError::InvalidInput(format!("controller_pubkey: {e}")))?;
        if self.controller_sig.is_empty() {
            return Err(RecordContractError::InvalidSignature(
                "missing controller signature".into(),
            ));
        }
        if self.transfers.len() > MAX_LEGAL_HOLDS_PER_VAULT * 16 || self.legal_holds.len() > MAX_LEGAL_HOLDS_PER_VAULT {
            return Err(RecordContractError::InvalidInput("title attestation exceeds bounds".into()));
        }
        if self.transfer_count as usize != self.transfers.len() {
            return Err(RecordContractError::InvalidInput("transfer_count does not match transfers".into()));
        }
        if self.legal_hold != !self.legal_holds.is_empty() {
            return Err(RecordContractError::InvalidInput("legal_hold flag does not match legal_holds".into()));
        }
        let authorities = canonical_hold_authorities(&self.hold_authorities)?;
        if authorities != self.hold_authorities {
            return Err(RecordContractError::InvalidInput("hold_authorities must be sorted and deduped".into()));
        }
        let mut seen_holds = BTreeSet::new();
        for h in &self.legal_holds {
            validate_nonempty_id("hold_id", &h.hold_id)?;
            validate_hold_reason(&h.reason)?;
            if h.placed_unix == 0 {
                return Err(RecordContractError::InvalidInput("invalid legal hold in attestation".into()));
            }
            validate_compressed_pubkey(&h.placed_by)
                .map_err(|e| RecordContractError::InvalidInput(format!("hold placed_by: {e}")))?;
            if !authorities.contains(&h.placed_by) {
                return Err(RecordContractError::InvalidSignature("legal hold placed by unauthorized authority".into()));
            }
            if h.sig.is_empty() {
                return Err(RecordContractError::InvalidSignature("missing legal hold signature".into()));
            }
            verify_vault_legal_hold_sig(&h.placed_by, &self.property_ref, &h.hold_id, &h.reason, h.placed_unix, &h.sig)?;
            if !seen_holds.insert(h.hold_id.clone()) {
                return Err(RecordContractError::InvalidInput("duplicate legal hold".into()));
            }
        }
        if !self.legal_holds.is_empty() && authorities.is_empty() {
            return Err(RecordContractError::InvalidInput("legal holds require hold authorities".into()));
        }
        let mut expected_from = self.genesis_controller_pubkey;
        let mut last_digest = [0u8; 32];
        for (i, t) in self.transfers.iter().enumerate() {
            if t.from_pubkey != expected_from || t.sale_unix == 0 || t.from_pubkey == t.to_pubkey || t.sig.is_empty() {
                return Err(RecordContractError::InvalidInput(format!("title transfer chain broken at index {i}")));
            }
            last_digest = verify_vault_transfer_sig(&t.from_pubkey, &self.property_ref, &t.to_pubkey, t.price, t.sale_unix, &t.sig)?;
            expected_from = t.to_pubkey;
        }
        if expected_from != self.controller_pubkey {
            return Err(RecordContractError::InvalidInput("controller_pubkey is not derived from transfer chain".into()));
        }
        if last_digest != self.last_event_digest {
            return Err(RecordContractError::InvalidInput("last_event_digest does not match transfer chain".into()));
        }
        if self.chain_hashes.is_empty() {
            return Err(RecordContractError::InvalidInput("missing title chain hashes".into()));
        }
        for h in &self.chain_hashes {
            if !is_canonical_hex64(h) {
                return Err(RecordContractError::InvalidInput("title chain hash is not canonical hex".into()));
            }
        }
        let recomputed = compute_title_chain_hashes(&self.property_ref, &self.genesis_controller_pubkey, &self.hold_authorities, &self.transfers, &self.legal_holds)?;
        if recomputed != self.chain_hashes {
            return Err(RecordContractError::InvalidInput("title chain hashes do not match recomputed chain".into()));
        }
        let body = title_attestation_v2_payload(self);
        verify_typed_sig(&self.controller_pubkey, "title_attestation/v1", &body, &self.controller_sig)?;
        if let Some(a) = anchor {
            a.validate().map_err(|e| RecordContractError::DcanAnchorError(e.to_string()))?;
            if a.entry_count as usize != self.chain_hashes.len() {
                return Err(RecordContractError::DcanAnchorError("title anchor entry_count mismatch".into()));
            }
            let refs: Vec<&str> = self.chain_hashes.iter().map(|s| s.as_str()).collect();
            let root = ductor_merkle_root(&refs).map_err(|e| RecordContractError::DcanAnchorError(e.to_string()))?;
            if root != a.merkle_root {
                return Err(RecordContractError::DcanAnchorError("title anchor merkle root mismatch".into()));
            }
            if a.profile_digest != ductor_profile_digest(TITLE_DCAN_PROFILE) {
                return Err(RecordContractError::DcanAnchorError("title anchor profile mismatch".into()));
            }
        }
        Ok(())
    }
}

/// Cryptographically signed dispute clearance for `PropertyVault::clear_disputed_claim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDisputeClearance {
    pub vault_id: String,
    pub dispute_id: String,
    pub signer_pubkey: [u8; 33],
    pub cleared_unix: u64,
    pub signature_der: Vec<u8>,
}

impl SignedDisputeClearance {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut b = Vec::new();
        push_lp_str(&mut b, &self.vault_id);
        push_lp_str(&mut b, &self.dispute_id);
        b.extend_from_slice(&self.signer_pubkey);
        b.extend_from_slice(&self.cleared_unix.to_be_bytes());
        b
    }

    pub fn sign(mut self, signer_sk: &SecretKey) -> Self {
        self.signer_pubkey = signer_sk.compressed_pubkey();
        let (_, sig) = sign_typed(signer_sk, "vault_dispute_clear/v1", &self.canonical_payload());
        self.signature_der = sig;
        self
    }
}

/// Authoritative property vault controlling who may issue selective-disclosure
/// grants and how ownership transfers, splits, merges, and recovers.
#[derive(Debug, Clone)]
pub struct PropertyVault {
    pub vault_id: String,
    pub status: VaultStatus,
    pub current_controller: [u8; 33],
    pub prior_controllers: Vec<[u8; 33]>,
    pub co_owners: Vec<[u8; 33]>,
    pub co_owner_threshold: u8,
    pub recovery_recipients: BTreeSet<[u8; 33]>,
    pub parent_vault_ids: Vec<String>,
    pub child_vault_ids: Vec<String>,
    pub active_dispute_id: Option<String>,
    active_dispute_arbiter: Option<[u8; 33]>,
    legal_holds: BTreeMap<String, LegalHold>,
    pub hold_authorities: Vec<[u8; 33]>,
    /// Instrumentation counter proving unknown recovery recipients never touch/hash controller key.
    pub controller_key_hash_ops: u64,
}

impl PropertyVault {
    pub fn enroll(
        vault_id: impl Into<String>,
        controller: [u8; 33],
        recovery_recipients: Vec<[u8; 33]>,
    ) -> Result<Self, RecordContractError> {
        let vault_id = vault_id.into();
        validate_nonempty_id("vault_id", &vault_id)?;
        validate_compressed_pubkey(&controller)
            .map_err(|e| RecordContractError::InvalidInput(format!("controller pubkey: {e}")))?;
        if recovery_recipients.len() > MAX_RECOVERY_RECIPIENTS {
            return Err(RecordContractError::InvalidInput(format!(
                "recovery_recipients exceeds {MAX_RECOVERY_RECIPIENTS}"
            )));
        }
        let mut rec_set = BTreeSet::new();
        for pk in recovery_recipients {
            validate_compressed_pubkey(&pk)
                .map_err(|e| RecordContractError::InvalidInput(format!("recovery pubkey: {e}")))?;
            rec_set.insert(pk);
        }
        Ok(Self {
            vault_id,
            status: VaultStatus::Active,
            current_controller: controller,
            prior_controllers: Vec::new(),
            co_owners: vec![controller],
            co_owner_threshold: 1,
            recovery_recipients: rec_set,
            parent_vault_ids: Vec::new(),
            child_vault_ids: Vec::new(),
            active_dispute_id: None,
            active_dispute_arbiter: None,
            legal_holds: BTreeMap::new(),
            hold_authorities: Vec::new(),
            controller_key_hash_ops: 0,
        })
    }

    pub fn enroll_with_hold_authorities(
        vault_id: impl Into<String>,
        controller: [u8; 33],
        recovery_recipients: Vec<[u8; 33]>,
        hold_authorities: Vec<[u8; 33]>,
    ) -> Result<Self, RecordContractError> {
        let mut v = Self::enroll(vault_id, controller, recovery_recipients)?;
        v.hold_authorities = canonical_hold_authorities(&hold_authorities)?;
        Ok(v)
    }

    /// Configure M-of-N co-owners (controller must remain a member, zero duplicates).
    pub fn set_co_owners(
        &mut self,
        controller_sk: &SecretKey,
        co_owners: Vec<[u8; 33]>,
        threshold: u8,
    ) -> Result<(), RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        self.ensure_mutable_active()?;
        if controller_sk.compressed_pubkey() != self.current_controller {
            return Err(RecordContractError::NotCurrentController);
        }
        if co_owners.is_empty() || co_owners.len() > MAX_CO_OWNERS {
            return Err(RecordContractError::InvalidInput(format!(
                "co_owners must contain 1..={MAX_CO_OWNERS} keys"
            )));
        }
        if threshold == 0 || usize::from(threshold) > co_owners.len() {
            return Err(RecordContractError::InvalidInput(
                "co_owner_threshold must be in 1..=co_owners.len()".into(),
            ));
        }
        let mut seen = BTreeSet::new();
        for pk in &co_owners {
            validate_compressed_pubkey(pk)
                .map_err(|e| RecordContractError::InvalidInput(format!("co_owner pubkey: {e}")))?;
            if !seen.insert(*pk) {
                return Err(RecordContractError::InvalidInput(
                    "duplicate co_owner pubkey".into(),
                ));
            }
        }
        if !seen.contains(&self.current_controller) {
            return Err(RecordContractError::InvalidInput(
                "current_controller must be included in co_owners".into(),
            ));
        }
        self.co_owners = co_owners;
        self.co_owner_threshold = threshold;
        Ok(())
    }

    /// Property sale: atomically hands controller authority to `new_controller`.
    /// Prior controller key is immediately revoked for all future grants (`#269`).
    pub fn transfer_sale(
        &mut self,
        seller_sk: &SecretKey,
        new_controller: [u8; 33],
        sale_price_atomic: u64,
        sale_unix: u64,
    ) -> Result<[u8; 32], RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        self.ensure_mutable_active()?;
        if seller_sk.compressed_pubkey() != self.current_controller {
            return Err(RecordContractError::NotCurrentController);
        }
        if sale_unix == 0 {
            return Err(RecordContractError::InvalidInput("sale_unix must be > 0".into()));
        }
        validate_compressed_pubkey(&new_controller)
            .map_err(|e| RecordContractError::InvalidInput(format!("new_controller: {e}")))?;
        if new_controller == self.current_controller {
            return Err(RecordContractError::InvalidInput(
                "new_controller must differ from current_controller".into(),
            ));
        }
        let mut body = Vec::new();
        push_lp_str(&mut body, &self.vault_id);
        body.extend_from_slice(&self.current_controller);
        body.extend_from_slice(&new_controller);
        body.extend_from_slice(&sale_price_atomic.to_be_bytes());
        body.extend_from_slice(&sale_unix.to_be_bytes());
        let (digest, sig) = sign_typed(seller_sk, "vault_event/v1", &body);
        verify_typed_sig(&self.current_controller, "vault_event/v1", &body, &sig)?;

        self.prior_controllers.push(self.current_controller);
        self.current_controller = new_controller;
        self.co_owners = vec![new_controller];
        self.co_owner_threshold = 1;
        Ok(digest)
    }

    /// Like `transfer_sale`, but also returns the seller's DER signature.
    /// Signing is RFC 6979 deterministic, so this matches the sig made inside.
    pub fn transfer_sale_signed(
        &mut self,
        seller_sk: &SecretKey,
        new_controller: [u8; 33],
        sale_price_atomic: u64,
        sale_unix: u64,
    ) -> Result<([u8; 32], Vec<u8>), RecordContractError> {
        let from = self.current_controller;
        let vault_id = self.vault_id.clone();
        let digest = self.transfer_sale(seller_sk, new_controller, sale_price_atomic, sale_unix)?;
        let body = vault_transfer_payload(&vault_id, &from, &new_controller, sale_price_atomic, sale_unix);
        let (_, sig) = sign_typed(seller_sk, "vault_event/v1", &body);
        Ok((digest, sig))
    }

    /// Key recovery (`56ba52c0` invariant): rejects unknown recovery recipients
    /// BEFORE hashing or reading the controller key (`controller_key_hash_ops` stays 0).
    pub fn recover_controller(
        &mut self,
        recovery_sk: &SecretKey,
        new_controller: [u8; 33],
    ) -> Result<[u8; 32], RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        self.ensure_mutable_active()?;
        let recovery_pk = recovery_sk.compressed_pubkey();
        // STRICT PRE-CHECK BEFORE ANY CONTROLLER KEY HASHING (`56ba52c0`):
        if !self.recovery_recipients.contains(&recovery_pk) {
            return Err(RecordContractError::UnknownRecoveryRecipient);
        }
        validate_compressed_pubkey(&new_controller)
            .map_err(|e| RecordContractError::InvalidInput(format!("new_controller: {e}")))?;

        self.controller_key_hash_ops = self.controller_key_hash_ops.saturating_add(1);
        let controller_fingerprint = sha256(&self.current_controller);

        let mut body = Vec::new();
        push_lp_str(&mut body, &self.vault_id);
        body.extend_from_slice(&controller_fingerprint);
        body.extend_from_slice(&new_controller);
        let (digest, sig) = sign_typed(recovery_sk, "vault_event/v1", &body);
        verify_typed_sig(&recovery_pk, "vault_event/v1", &body, &sig)?;

        self.prior_controllers.push(self.current_controller);
        self.current_controller = new_controller;
        self.co_owners = vec![new_controller];
        self.co_owner_threshold = 1;
        Ok(digest)
    }

    pub fn file_disputed_claim(
        &mut self,
        dispute_id: impl Into<String>,
        arbiter_pubkey: Option<[u8; 33]>,
    ) -> Result<(), RecordContractError> {
        let dispute_id = dispute_id.into();
        validate_nonempty_id("dispute_id", &dispute_id)?;
        if let Some(apk) = arbiter_pubkey {
            validate_compressed_pubkey(&apk)
                .map_err(|e| RecordContractError::InvalidInput(format!("arbiter_pubkey: {e}")))?;
        }
        if self.status == VaultStatus::Cancelled {
            return Err(RecordContractError::VaultCancelled);
        }
        if self.status != VaultStatus::Active {
            return Err(RecordContractError::InvalidStateTransition(format!(
                "cannot file dispute in status {:?}",
                self.status
            )));
        }
        self.status = VaultStatus::Disputed;
        self.active_dispute_id = Some(dispute_id);
        self.active_dispute_arbiter = arbiter_pubkey;
        Ok(())
    }

    /// Clear an active vault dispute only with a valid typed signature from the
    /// designated dispute arbiter (if set) or the current vault controller, and
    /// never while an active legal hold is in place.
    pub fn clear_disputed_claim(
        &mut self,
        clearance: &SignedDisputeClearance,
    ) -> Result<[u8; 32], RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        validate_nonempty_id("vault_id", &clearance.vault_id)?;
        validate_nonempty_id("dispute_id", &clearance.dispute_id)?;
        if clearance.vault_id != self.vault_id {
            return Err(RecordContractError::InvalidInput(
                "clearance vault_id does not match target PropertyVault".into(),
            ));
        }
        if self.status != VaultStatus::Disputed
            || self.active_dispute_id.as_deref() != Some(clearance.dispute_id.as_str())
        {
            return Err(RecordContractError::InvalidStateTransition(
                "dispute_id does not match active vault dispute".into(),
            ));
        }
        if let Some(arbiter_pk) = self.active_dispute_arbiter {
            if clearance.signer_pubkey != arbiter_pk {
                return Err(RecordContractError::InvalidSignature(
                    "dispute clearance must be signed by designated arbiter".into(),
                ));
            }
        } else if clearance.signer_pubkey != self.current_controller {
            return Err(RecordContractError::NotCurrentController);
        }
        let digest = verify_typed_sig(
            &clearance.signer_pubkey,
            "vault_dispute_clear/v1",
            &clearance.canonical_payload(),
            &clearance.signature_der,
        )?;
        self.status = VaultStatus::Active;
        self.active_dispute_id = None;
        self.active_dispute_arbiter = None;
        Ok(digest)
    }

    pub fn active_dispute_arbiter(&self) -> Option<[u8; 33]> {
        self.active_dispute_arbiter
    }

    pub fn place_legal_hold(&mut self, hold: LegalHold) -> Result<(), RecordContractError> {
        validate_nonempty_id("hold_id", &hold.hold_id)?;
        validate_hold_reason(&hold.reason)?;
        if hold.placed_unix == 0 {
            return Err(RecordContractError::InvalidInput("placed_unix must be > 0".into()));
        }
        validate_compressed_pubkey(&hold.placed_by)
            .map_err(|e| RecordContractError::InvalidInput(format!("placed_by: {e}")))?;
        if self.legal_holds.contains_key(&hold.hold_id) {
            return Err(RecordContractError::ImmutableEvidenceConflict(format!(
                "legal hold '{}' already exists and cannot be overwritten",
                hold.hold_id
            )));
        }
        if self.legal_holds.len() >= MAX_LEGAL_HOLDS_PER_VAULT {
            return Err(RecordContractError::InvalidInput(format!(
                "legal holds cap ({MAX_LEGAL_HOLDS_PER_VAULT}) reached"
            )));
        }
        self.legal_holds.insert(hold.hold_id.clone(), hold);
        Ok(())
    }

    /// Signed title hold: signer must be an authorized hold authority and
    /// must produce a valid `vault_legal_hold/v1` signature.
    pub fn place_legal_hold_signed(
        &mut self,
        hold: LegalHold,
        sig: &[u8],
    ) -> Result<[u8; 32], RecordContractError> {
        if !self.hold_authorities.contains(&hold.placed_by) {
            return Err(RecordContractError::InvalidSignature(
                "legal hold placed by unauthorized authority".into(),
            ));
        }
        let digest = verify_vault_legal_hold_sig(
            &hold.placed_by,
            &self.vault_id,
            &hold.hold_id,
            &hold.reason,
            hold.placed_unix,
            sig,
        )?;
        self.place_legal_hold(hold)?;
        Ok(digest)
    }

    pub fn legal_holds(&self) -> &BTreeMap<String, LegalHold> {
        &self.legal_holds
    }

    pub fn has_active_legal_hold(&self) -> Option<&str> {
        self.legal_holds.keys().next().map(|s| s.as_str())
    }

    pub fn cancel(&mut self, controller_sk: &SecretKey) -> Result<(), RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        self.ensure_mutable_active()?;
        if controller_sk.compressed_pubkey() != self.current_controller {
            return Err(RecordContractError::NotCurrentController);
        }
        self.status = VaultStatus::Cancelled;
        Ok(())
    }

    /// Split one active property vault into `child_ids` (2..=MAX_SPLIT_CHILDREN).
    pub fn split_property(
        &mut self,
        controller_sk: &SecretKey,
        child_ids: Vec<String>,
    ) -> Result<Vec<PropertyVault>, RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        self.ensure_mutable_active()?;
        if controller_sk.compressed_pubkey() != self.current_controller {
            return Err(RecordContractError::NotCurrentController);
        }
        if child_ids.len() < 2 || child_ids.len() > MAX_SPLIT_CHILDREN {
            return Err(RecordContractError::InvalidInput(format!(
                "split requires 2..={MAX_SPLIT_CHILDREN} child_ids"
            )));
        }
        let mut uniq = BTreeSet::new();
        let mut children = Vec::with_capacity(child_ids.len());
        for cid in &child_ids {
            validate_nonempty_id("child_id", cid)?;
            if cid == &self.vault_id || !uniq.insert(cid.clone()) {
                return Err(RecordContractError::InvalidInput(
                    "duplicate or self-referential child_id".into(),
                ));
            }
            let mut child = PropertyVault::enroll(
                cid.clone(),
                self.current_controller,
                self.recovery_recipients.iter().copied().collect(),
            )?;
            child.parent_vault_ids = vec![self.vault_id.clone()];
            children.push(child);
        }
        self.status = VaultStatus::Split;
        self.child_vault_ids = child_ids;
        Ok(children)
    }

    /// Merge two active property vaults controlled by the same controller into `merged_id`.
    pub fn merge_properties(
        first: &mut PropertyVault,
        second: &mut PropertyVault,
        controller_sk: &SecretKey,
        merged_id: impl Into<String>,
    ) -> Result<PropertyVault, RecordContractError> {
        let merged_id = merged_id.into();
        validate_nonempty_id("merged_id", &merged_id)?;
        if first.vault_id == second.vault_id {
            return Err(RecordContractError::InvalidInput(
                "cannot merge a vault with itself".into(),
            ));
        }
        if merged_id == first.vault_id || merged_id == second.vault_id {
            return Err(RecordContractError::InvalidInput(
                "merged_id must differ from parent vault_ids".into(),
            ));
        }
        if let Some(h) = first.has_active_legal_hold().or_else(|| second.has_active_legal_hold()) {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: h.to_string(),
            });
        }
        first.ensure_mutable_active()?;
        second.ensure_mutable_active()?;
        let pk = controller_sk.compressed_pubkey();
        if first.current_controller != pk || second.current_controller != pk {
            return Err(RecordContractError::NotCurrentController);
        }
        let mut merged_recovery: BTreeSet<[u8; 33]> = first.recovery_recipients.clone();
        merged_recovery.extend(second.recovery_recipients.iter().copied());
        if merged_recovery.len() > MAX_RECOVERY_RECIPIENTS {
            return Err(RecordContractError::InvalidInput(
                "merged recovery_recipients exceeds cap".into(),
            ));
        }
        let mut merged = PropertyVault::enroll(
            merged_id.clone(),
            pk,
            merged_recovery.into_iter().collect(),
        )?;
        merged.parent_vault_ids = vec![first.vault_id.clone(), second.vault_id.clone()];
        first.status = VaultStatus::Merged;
        first.child_vault_ids = vec![merged_id.clone()];
        second.status = VaultStatus::Merged;
        second.child_vault_ids = vec![merged_id];
        Ok(merged)
    }

    fn ensure_mutable_active(&self) -> Result<(), RecordContractError> {
        match self.status {
            VaultStatus::Active => Ok(()),
            VaultStatus::Disputed => Err(RecordContractError::VaultDisputed),
            VaultStatus::Cancelled => Err(RecordContractError::VaultCancelled),
            other => Err(RecordContractError::InvalidStateTransition(format!(
                "vault is in terminal status {other:?}"
            ))),
        }
    }
}

// ============================================================================
// 2. Unified Selective-Disclosure Grant Evaluator & Decoupled Warranty Reply
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantKind {
    Survey,
    Permit,
    Financing,
    Warranty,
}

impl GrantKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Survey => "survey",
            Self::Permit => "permit",
            Self::Financing => "financing",
            Self::Warranty => "warranty",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedGrantRequest {
    pub grant_id: String,
    pub vault_id: String,
    pub project_id: String,
    pub kind: GrantKind,
    pub claim_policy: String,
    pub recipient_pubkey: [u8; 33],
    pub issuer_pubkey: [u8; 33],
    /// For `GrantKind::Survey`, MUST be `Some(non_empty_utf8_text)` (`#322`).
    pub survey_plan_text: Option<String>,
    pub issued_unix: u64,
    pub expires_unix: u64,
    pub signature_der: Vec<u8>,
}

impl SignedGrantRequest {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut b = Vec::new();
        push_lp_str(&mut b, &self.grant_id);
        push_lp_str(&mut b, &self.vault_id);
        push_lp_str(&mut b, &self.project_id);
        push_lp_str(&mut b, self.kind.as_str());
        push_lp_str(&mut b, &self.claim_policy);
        b.extend_from_slice(&self.recipient_pubkey);
        b.extend_from_slice(&self.issuer_pubkey);
        match &self.survey_plan_text {
            Some(t) => {
                b.push(1);
                push_lp_str(&mut b, t);
            }
            None => b.push(0),
        }
        b.extend_from_slice(&self.issued_unix.to_be_bytes());
        b.extend_from_slice(&self.expires_unix.to_be_bytes());
        b
    }

    pub fn sign(mut self, issuer_sk: &SecretKey) -> Self {
        self.issuer_pubkey = issuer_sk.compressed_pubkey();
        let (_, sig) = sign_typed(issuer_sk, "grant/v1", &self.canonical_payload());
        self.signature_der = sig;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantEvaluation {
    pub allowed: bool,
    pub reason: String,
    pub grant_digest: [u8; 32],
    /// Warranty packet delivery is decided without requiring a manufacturer reply (`#269`).
    pub deliverable_without_reply: bool,
}

/// Unified evaluator for survey, permit, financing, and warranty grants (`#269` / `#322`).
pub fn evaluate_grant(
    vault: &PropertyVault,
    grant: &SignedGrantRequest,
    now_unix: u64,
) -> Result<GrantEvaluation, RecordContractError> {
    validate_nonempty_id("grant_id", &grant.grant_id)?;
    validate_nonempty_id("project_id", &grant.project_id)?;
    validate_compressed_pubkey(&grant.recipient_pubkey)
        .map_err(|e| RecordContractError::InvalidInput(format!("recipient_pubkey: {e}")))?;

    if grant.vault_id != vault.vault_id {
        return Err(RecordContractError::InvalidInput(
            "grant vault_id does not match target PropertyVault".into(),
        ));
    }
    if vault.status == VaultStatus::Cancelled {
        return Err(RecordContractError::VaultCancelled);
    }
    if vault.status == VaultStatus::Disputed {
        return Err(RecordContractError::VaultDisputed);
    }
    if vault.status != VaultStatus::Active {
        return Err(RecordContractError::InvalidStateTransition(format!(
            "cannot issue grant on vault in status {:?}",
            vault.status
        )));
    }
    if !KNOWN_CLAIM_POLICIES.contains(&grant.claim_policy.as_str()) {
        return Err(RecordContractError::UnknownClaimPolicy(
            grant.claim_policy.clone(),
        ));
    }
    if grant.kind == GrantKind::Survey {
        match &grant.survey_plan_text {
            Some(s) if !s.trim().is_empty() && s.len() <= MAX_TEXT_FIELD_BYTES => {}
            _ => return Err(RecordContractError::SurveyPlanNotText),
        }
    }
    if grant.expires_unix == 0 || now_unix > grant.expires_unix {
        return Err(RecordContractError::QuoteExpired {
            now_unix,
            expires_unix: grant.expires_unix,
        });
    }
    // Controller check (`#269`): only the vault's CURRENT controller may issue grants.
    if grant.issuer_pubkey != vault.current_controller {
        return Err(RecordContractError::NotCurrentController);
    }
    let digest = verify_typed_sig(
        &grant.issuer_pubkey,
        "grant/v1",
        &grant.canonical_payload(),
        &grant.signature_der,
    )?;

    Ok(GrantEvaluation {
        allowed: true,
        reason: format!("allow/{}", grant.kind.as_str()),
        grant_digest: digest,
        deliverable_without_reply: grant.kind == GrantKind::Warranty,
    })
}

/// Separate manufacturer warranty reply schema (`#269` / `0fef52d7` typed signature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarrantyManufacturerReply {
    pub reply_id: String,
    pub grant_digest: [u8; 32],
    pub manufacturer_pubkey: [u8; 33],
    pub accepted: bool,
    pub notes: String,
    pub replied_unix: u64,
    pub signature_der: Vec<u8>,
}

impl WarrantyManufacturerReply {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut b = Vec::new();
        push_lp_str(&mut b, &self.reply_id);
        b.extend_from_slice(&self.grant_digest);
        b.extend_from_slice(&self.manufacturer_pubkey);
        b.push(u8::from(self.accepted));
        push_lp_str(&mut b, &self.notes);
        b.extend_from_slice(&self.replied_unix.to_be_bytes());
        b
    }

    pub fn sign(mut self, manufacturer_sk: &SecretKey) -> Self {
        self.manufacturer_pubkey = manufacturer_sk.compressed_pubkey();
        let (_, sig) = sign_typed(manufacturer_sk, "warranty_reply/v1", &self.canonical_payload());
        self.signature_der = sig;
        self
    }

    pub fn verify(&self) -> Result<[u8; 32], RecordContractError> {
        validate_nonempty_id("reply_id", &self.reply_id)?;
        if self.grant_digest == [0u8; 32] {
            return Err(RecordContractError::InvalidInput(
                "grant_digest must be non-zero".into(),
            ));
        }
        if self.notes.len() > MAX_TEXT_FIELD_BYTES {
            return Err(RecordContractError::InvalidInput("notes too long".into()));
        }
        verify_typed_sig(
            &self.manufacturer_pubkey,
            "warranty_reply/v1",
            &self.canonical_payload(),
            &self.signature_der,
        )
    }
}

// ============================================================================
// 3. Commercial Project Clearing Machine (Quote, Acceptance, Corrections,
//    Extra Work, Owner/Lender Payment Lanes, Prompt Early Settlement, Timeout,
//    Hold-Matched Dispute/Settlement) — Ductor #269 / #322 / #309
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectStatus {
    Quoted,
    Accepted,
    Funded,
    Settled,
    Disputed,
    TimedOut,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PaymentLane {
    Owner,
    Lender,
}

impl PaymentLane {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Lender => "lender",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedProjectQuote {
    pub project_id: String,
    pub vault_id: String,
    pub property_id: u32,
    pub contractor_pubkey: [u8; 33],
    pub buyer_pubkey: [u8; 33],
    pub base_amount_atomic: u64,
    pub fee_amount_atomic: u64,
    pub expires_unix: u64,
    pub payment_due_unix: u64,
    pub scope_digest: [u8; 32],
    pub signature_der: Vec<u8>,
}

impl SignedProjectQuote {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut b = Vec::new();
        push_lp_str(&mut b, &self.project_id);
        push_lp_str(&mut b, &self.vault_id);
        b.extend_from_slice(&self.property_id.to_be_bytes());
        b.extend_from_slice(&self.contractor_pubkey);
        b.extend_from_slice(&self.buyer_pubkey);
        b.extend_from_slice(&self.base_amount_atomic.to_be_bytes());
        b.extend_from_slice(&self.fee_amount_atomic.to_be_bytes());
        b.extend_from_slice(&self.expires_unix.to_be_bytes());
        b.extend_from_slice(&self.payment_due_unix.to_be_bytes());
        b.extend_from_slice(&self.scope_digest);
        b
    }

    pub fn sign(mut self, contractor_sk: &SecretKey) -> Self {
        self.contractor_pubkey = contractor_sk.compressed_pubkey();
        let (_, sig) = sign_typed(contractor_sk, "quote/v1", &self.canonical_payload());
        self.signature_der = sig;
        self
    }

    pub fn verify(&self) -> Result<[u8; 32], RecordContractError> {
        validate_nonempty_id("project_id", &self.project_id)?;
        validate_nonempty_id("vault_id", &self.vault_id)?;
        if self.property_id == 0 {
            return Err(RecordContractError::InvalidInput(
                "property_id must be >= 1".into(),
            ));
        }
        if self.base_amount_atomic == 0 {
            return Err(RecordContractError::InvalidInput(
                "base_amount_atomic must be > 0".into(),
            ));
        }
        if self.fee_amount_atomic > self.base_amount_atomic {
            return Err(RecordContractError::InvalidInput(
                "fee_amount_atomic exceeds base_amount_atomic".into(),
            ));
        }
        if self.expires_unix == 0 || self.payment_due_unix < self.expires_unix {
            return Err(RecordContractError::InvalidInput(
                "payment_due_unix must be >= expires_unix > 0".into(),
            ));
        }
        if self.scope_digest == [0u8; 32] {
            return Err(RecordContractError::InvalidInput(
                "scope_digest must be non-zero".into(),
            ));
        }
        validate_compressed_pubkey(&self.buyer_pubkey)
            .map_err(|e| RecordContractError::InvalidInput(format!("buyer_pubkey: {e}")))?;
        verify_typed_sig(
            &self.contractor_pubkey,
            "quote/v1",
            &self.canonical_payload(),
            &self.signature_der,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPaymentCallback {
    pub callback_id: String,
    pub project_id: String,
    pub lane: PaymentLane,
    pub property_id: u32,
    pub amount_atomic: u64,
    pub fee_amount_atomic: u64,
    pub payee_pubkey: [u8; 33],
    pub funding_outpoint: OutPoint,
    pub settled_unix: u64,
    pub signer_pubkey: [u8; 33],
    pub signature_der: Vec<u8>,
}

impl SignedPaymentCallback {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut b = Vec::new();
        push_lp_str(&mut b, &self.callback_id);
        push_lp_str(&mut b, &self.project_id);
        push_lp_str(&mut b, self.lane.as_str());
        b.extend_from_slice(&self.property_id.to_be_bytes());
        b.extend_from_slice(&self.amount_atomic.to_be_bytes());
        b.extend_from_slice(&self.fee_amount_atomic.to_be_bytes());
        b.extend_from_slice(&self.payee_pubkey);
        b.extend_from_slice(&self.funding_outpoint.txid);
        b.extend_from_slice(&self.funding_outpoint.vout.to_be_bytes());
        b.extend_from_slice(&self.settled_unix.to_be_bytes());
        b.extend_from_slice(&self.signer_pubkey);
        b
    }

    pub fn sign(mut self, payer_or_oracle_sk: &SecretKey) -> Self {
        self.signer_pubkey = payer_or_oracle_sk.compressed_pubkey();
        let (_, sig) = sign_typed(
            payer_or_oracle_sk,
            "payment_callback/v1",
            &self.canonical_payload(),
        );
        self.signature_der = sig;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmittedPayment {
    pub lane: PaymentLane,
    pub property_id: u32,
    pub amount_atomic: u64,
    pub fee_amount_atomic: u64,
    pub payee_pubkey: [u8; 33],
    pub funding_outpoint: OutPoint,
    pub settled: bool,
}

/// Append-only immutable decision evidence entry (`#307` / `#317`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionEvidence {
    pub seq: u64,
    pub prev_chain_hash_hex: String,
    pub event_id: String,
    pub kind: String,
    pub decision_digest: [u8; 32],
    pub recorded_unix: u64,
    /// Chain hash hex (`64` lowercase ASCII hex chars) for RFC 9162 §2.1 `DCAN` Merkle anchoring.
    pub chain_hash_hex: String,
}

/// Live Record Contract project + immutable evidence journal + Bitcoin L1 `DCAN` sealer.
#[derive(Debug, Clone)]
pub struct RecordProject {
    pub quote: SignedProjectQuote,
    pub quote_digest: [u8; 32],
    pub status: ProjectStatus,
    pub approved_total_atomic: u64,
    pub approved_fee_atomic: u64,
    pub accepted_unix: Option<u64>,
    pub lender_pubkey: Option<[u8; 33]>,
    pub submitted_payments: BTreeMap<PaymentLane, SubmittedPayment>,
    pub settled_total_atomic: u64,
    pub refunded_total_atomic: u64,
    /// Immutable decision lineage — ordinary outcomes/replays can never overwrite (`#307`).
    evidence_by_id: BTreeMap<String, DecisionEvidence>,
    evidence_order: Vec<String>,
    /// Permanent set of all previously recorded event IDs (never pruned) preventing replay.
    seen_event_ids: BTreeSet<String>,
    next_evidence_seq: u64,
    last_chain_hash_hex: String,
    /// Active legal holds preventing deletion/pruning and financial/state mutation (`#323`).
    legal_holds: BTreeMap<String, LegalHold>,
    /// Private notes (excluded from `PublicRecordProjection` and checked by `assert_no_private_leak`).
    private_notes: Vec<String>,
}

impl RecordProject {
    pub fn from_signed_quote(
        quote: SignedProjectQuote,
        lender_pubkey: Option<[u8; 33]>,
    ) -> Result<Self, RecordContractError> {
        let quote_digest = quote.verify()?;
        if let Some(lpk) = lender_pubkey {
            validate_compressed_pubkey(&lpk)
                .map_err(|e| RecordContractError::InvalidInput(format!("lender_pubkey: {e}")))?;
        }
        let mut proj = Self {
            approved_total_atomic: quote.base_amount_atomic,
            approved_fee_atomic: quote.fee_amount_atomic,
            quote,
            quote_digest,
            status: ProjectStatus::Quoted,
            accepted_unix: None,
            lender_pubkey,
            submitted_payments: BTreeMap::new(),
            settled_total_atomic: 0,
            refunded_total_atomic: 0,
            evidence_by_id: BTreeMap::new(),
            evidence_order: Vec::new(),
            seen_event_ids: BTreeSet::new(),
            next_evidence_seq: 0,
            last_chain_hash_hex: RECORD_CHAIN_GENESIS_HEX.to_string(),
            legal_holds: BTreeMap::new(),
            private_notes: Vec::new(),
        };
        proj.append_new_evidence("quote-created", "quote/v1", quote_digest, 0)?;
        Ok(proj)
    }

    pub fn add_private_note(&mut self, note: impl Into<String>) -> Result<(), RecordContractError> {
        let note = note.into();
        if note.is_empty() || note.len() > MAX_TEXT_FIELD_BYTES {
            return Err(RecordContractError::InvalidInput("invalid private note".into()));
        }
        if self.private_notes.len() >= MAX_PRIVATE_FIELDS_SCAN {
            return Err(RecordContractError::InvalidInput("private notes cap reached".into()));
        }
        self.private_notes.push(note);
        Ok(())
    }

    pub fn legal_holds(&self) -> &BTreeMap<String, LegalHold> {
        &self.legal_holds
    }

    pub fn has_active_legal_hold(&self) -> Option<&str> {
        self.legal_holds.keys().next().map(|s| s.as_str())
    }

    /// Buyer signs acceptance with timestamp; strictly refused after `quote.expires_unix` (`#269`).
    pub fn accept_quote(
        &mut self,
        buyer_sk: &SecretKey,
        now_unix: u64,
    ) -> Result<[u8; 32], RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        if self.status != ProjectStatus::Quoted {
            return Err(RecordContractError::InvalidStateTransition(format!(
                "cannot accept quote in status {:?}",
                self.status
            )));
        }
        if buyer_sk.compressed_pubkey() != self.quote.buyer_pubkey {
            return Err(RecordContractError::InvalidSignature(
                "acceptance must be signed by quote buyer_pubkey".into(),
            ));
        }
        if now_unix > self.quote.expires_unix {
            return Err(RecordContractError::QuoteExpired {
                now_unix,
                expires_unix: self.quote.expires_unix,
            });
        }
        let mut body = Vec::new();
        body.extend_from_slice(&self.quote_digest);
        body.extend_from_slice(&now_unix.to_be_bytes());
        let (digest, sig) = sign_typed(buyer_sk, "acceptance/v1", &body);
        verify_typed_sig(&self.quote.buyer_pubkey, "acceptance/v1", &body, &sig)?;

        self.append_new_evidence("quote-accepted", "acceptance/v1", digest, now_unix)?;
        self.status = ProjectStatus::Accepted;
        self.accepted_unix = Some(now_unix);
        Ok(digest)
    }

    /// Dual-signed correction or approved extra work change order (`#269`).
    pub fn approve_extra_work(
        &mut self,
        change_id: &str,
        delta_atomic: i64,
        contractor_sk: &SecretKey,
        buyer_sk: &SecretKey,
        now_unix: u64,
    ) -> Result<[u8; 32], RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        validate_nonempty_id("change_id", change_id)?;
        if self.status != ProjectStatus::Accepted {
            return Err(RecordContractError::InvalidStateTransition(
                "extra work / corrections require Accepted status before funding".into(),
            ));
        }
        if contractor_sk.compressed_pubkey() != self.quote.contractor_pubkey
            || buyer_sk.compressed_pubkey() != self.quote.buyer_pubkey
        {
            return Err(RecordContractError::InvalidSignature(
                "change order requires both contractor and buyer keys".into(),
            ));
        }
        let already_committed: u64 = self
            .submitted_payments
            .values()
            .try_fold(0u64, |acc, p| acc.checked_add(p.amount_atomic))
            .ok_or_else(|| RecordContractError::InvalidInput("funding sum overflow".into()))?;
        let new_total = if delta_atomic >= 0 {
            self.approved_total_atomic
                .checked_add(delta_atomic as u64)
                .ok_or_else(|| RecordContractError::InvalidInput("approved_total overflow".into()))?
        } else {
            let dec = delta_atomic.unsigned_abs();
            let v = self
                .approved_total_atomic
                .checked_sub(dec)
                .ok_or_else(|| RecordContractError::InvalidInput("approved_total underflow".into()))?;
            if v == 0 || v < self.approved_fee_atomic {
                return Err(RecordContractError::InvalidInput(
                    "corrected total must stay > 0 and >= approved_fee_atomic".into(),
                ));
            }
            v
        };
        if new_total < already_committed {
            return Err(RecordContractError::HoldMismatch(format!(
                "corrected total {new_total} cannot drop below already-submitted lane funding {already_committed}"
            )));
        }
        let mut body = Vec::new();
        push_lp_str(&mut body, change_id);
        body.extend_from_slice(&self.quote_digest);
        body.extend_from_slice(&delta_atomic.to_be_bytes());
        body.extend_from_slice(&new_total.to_be_bytes());
        let (digest, sig_c) = sign_typed(contractor_sk, "extra_work/v1", &body);
        let (_, sig_b) = sign_typed(buyer_sk, "extra_work/v1", &body);
        verify_typed_sig(&self.quote.contractor_pubkey, "extra_work/v1", &body, &sig_c)?;
        verify_typed_sig(&self.quote.buyer_pubkey, "extra_work/v1", &body, &sig_b)?;

        self.append_new_evidence(change_id, "extra_work/v1", digest, now_unix)?;
        self.approved_total_atomic = new_total;
        if already_committed > 0 && new_total == already_committed {
            if self.settled_total_atomic == new_total {
                self.status = ProjectStatus::Settled;
            } else {
                self.status = ProjectStatus::Funded;
            }
        }
        Ok(digest)
    }

    /// Submit a payment funding commitment on the Owner or Lender lane (`#322`).
    ///
    /// - Rejects zero-amount / mismatched-property / unauthorized payment commands
    ///   with `deny/invalid_payment`.
    /// - Repeated owner funding is refused with `RepeatedOwnerFundingIgnored` and
    ///   NEVER spills over to satisfy the lender's lane (`#322`).
    pub fn submit_payment_funding(
        &mut self,
        lane: PaymentLane,
        property_id: u32,
        amount_atomic: u64,
        fee_amount_atomic: u64,
        funding_outpoint: OutPoint,
        now_unix: u64,
    ) -> Result<(), RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        if self.status != ProjectStatus::Accepted && self.status != ProjectStatus::Funded {
            return Err(RecordContractError::InvalidPaymentCommand(format!(
                "cannot submit funding in status {:?}",
                self.status
            )));
        }
        if property_id != self.quote.property_id {
            return Err(RecordContractError::HoldMismatch(format!(
                "payment property_id {} != quote property_id {}",
                property_id, self.quote.property_id
            )));
        }
        if amount_atomic == 0 || fee_amount_atomic > amount_atomic {
            return Err(RecordContractError::InvalidPaymentCommand(
                "amount_atomic must be > 0 and >= fee_amount_atomic".into(),
            ));
        }
        if lane == PaymentLane::Lender && self.lender_pubkey.is_none() {
            return Err(RecordContractError::InvalidPaymentCommand(
                "lender lane payment submitted on project without configured lender".into(),
            ));
        }
        if self.submitted_payments.contains_key(&lane) {
            if lane == PaymentLane::Owner {
                return Err(RecordContractError::RepeatedOwnerFundingIgnored);
            }
            return Err(RecordContractError::InvalidPaymentCommand(
                "lender lane already funded".into(),
            ));
        }
        let already_committed: u64 = self
            .submitted_payments
            .values()
            .try_fold(0u64, |acc, p| acc.checked_add(p.amount_atomic))
            .ok_or_else(|| RecordContractError::InvalidPaymentCommand("funding sum overflow".into()))?;
        let new_committed = already_committed
            .checked_add(amount_atomic)
            .ok_or_else(|| RecordContractError::InvalidPaymentCommand("funding sum overflow".into()))?;
        if new_committed > self.approved_total_atomic {
            return Err(RecordContractError::HoldMismatch(format!(
                "submitted funding {} exceeds approved_total {}",
                new_committed, self.approved_total_atomic
            )));
        }

        let ev_digest = sha256(&[lane.as_str().as_bytes(), &funding_outpoint.txid].concat());
        let event_id = format!("payment-submitted-{}", lane.as_str());
        self.append_new_evidence(&event_id, "payment_submit/v1", ev_digest, now_unix)?;

        self.submitted_payments.insert(
            lane,
            SubmittedPayment {
                lane,
                property_id,
                amount_atomic,
                fee_amount_atomic,
                payee_pubkey: self.quote.contractor_pubkey,
                funding_outpoint,
                settled: false,
            },
        );
        if new_committed == self.approved_total_atomic {
            self.status = ProjectStatus::Funded;
        }
        Ok(())
    }

    /// Prompt early settlement (`#322`) + hold-matched enforcement (`#309`):
    /// settles immediately if the signed callback matches a submitted payment's
    /// exact `(project_id, lane, property_id, amount, fee_split, payee, outpoint)`.
    pub fn settle_prompt_payment(
        &mut self,
        callback: &SignedPaymentCallback,
    ) -> Result<[u8; 32], RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        validate_nonempty_id("callback_id", &callback.callback_id)?;
        if self.status != ProjectStatus::Accepted && self.status != ProjectStatus::Funded {
            return Err(RecordContractError::InvalidStateTransition(format!(
                "cannot settle payment in status {:?}",
                self.status
            )));
        }
        if callback.project_id != self.quote.project_id {
            return Err(RecordContractError::HoldMismatch(
                "callback project_id mismatch".into(),
            ));
        }
        let expected_signer = match callback.lane {
            PaymentLane::Owner => self.quote.buyer_pubkey,
            PaymentLane::Lender => self
                .lender_pubkey
                .ok_or_else(|| RecordContractError::InvalidPaymentCommand("no lender configured".into()))?,
        };
        if callback.signer_pubkey != expected_signer {
            return Err(RecordContractError::InvalidSignature(
                "callback signer does not match lane payer".into(),
            ));
        }
        let digest = verify_typed_sig(
            &callback.signer_pubkey,
            "payment_callback/v1",
            &callback.canonical_payload(),
            &callback.signature_der,
        )?;

        // Hold-matched settlement verification (`#309`) — read-only before evidence append:
        let submitted = self
            .submitted_payments
            .get(&callback.lane)
            .ok_or_else(|| {
                RecordContractError::HoldMismatch(format!(
                    "no submitted payment on lane '{}'",
                    callback.lane.as_str()
                ))
            })?;
        if submitted.settled {
            return Err(RecordContractError::InvalidStateTransition(
                "payment lane already settled".into(),
            ));
        }
        if callback.property_id != submitted.property_id
            || callback.amount_atomic != submitted.amount_atomic
            || callback.fee_amount_atomic != submitted.fee_amount_atomic
            || callback.payee_pubkey != submitted.payee_pubkey
            || callback.funding_outpoint != submitted.funding_outpoint
        {
            return Err(RecordContractError::HoldMismatch(
                "callback does not match original held payment (amount, property, fee_split, payee, or outpoint)".into(),
            ));
        }
        let new_settled_total = self
            .settled_total_atomic
            .checked_add(callback.amount_atomic)
            .ok_or_else(|| RecordContractError::InvalidInput("settled_total overflow".into()))?;

        // Append immutable evidence FIRST so any conflict/error leaves financial state untouched.
        self.append_new_evidence(
            &callback.callback_id,
            "payment_callback/v1",
            digest,
            callback.settled_unix,
        )?;

        self.submitted_payments
            .get_mut(&callback.lane)
            .expect("verified submitted lane")
            .settled = true;
        self.settled_total_atomic = new_settled_total;
        if self.settled_total_atomic == self.approved_total_atomic {
            self.status = ProjectStatus::Settled;
        }
        Ok(digest)
    }

    /// Hold-matched return / clawback (`#309`): refuses any return credit whose
    /// amount exceeds settled capture, whose property_id differs from the original hold,
    /// whose `return_id` was already applied (no double-refund replay), or while a legal hold is active.
    pub fn apply_return_credit(
        &mut self,
        return_id: &str,
        property_id: u32,
        return_amount_atomic: u64,
        now_unix: u64,
    ) -> Result<(), RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        validate_nonempty_id("return_id", return_id)?;
        if property_id != self.quote.property_id {
            return Err(RecordContractError::HoldMismatch(format!(
                "return credit property_id {property_id} != hold property_id {}",
                self.quote.property_id
            )));
        }
        let remaining_captured = self.settled_total_atomic.saturating_sub(self.refunded_total_atomic);
        if return_amount_atomic == 0 || return_amount_atomic > remaining_captured {
            return Err(RecordContractError::HoldMismatch(format!(
                "return credit {return_amount_atomic} exceeds remaining captured {remaining_captured}"
            )));
        }
        let new_refunded = self
            .refunded_total_atomic
            .checked_add(return_amount_atomic)
            .ok_or_else(|| RecordContractError::InvalidInput("refunded_total overflow".into()))?;
        let mut pre = Vec::new();
        push_lp_str(&mut pre, return_id);
        pre.extend_from_slice(&property_id.to_be_bytes());
        pre.extend_from_slice(&return_amount_atomic.to_be_bytes());
        let digest = sha256(&pre);

        // Append strictly-new evidence BEFORE mutating refunded_total_atomic (blocks replay!).
        self.append_new_evidence(return_id, "return_credit/v1", digest, now_unix)?;
        self.refunded_total_atomic = new_refunded;
        Ok(())
    }

    pub fn trigger_payment_timeout(&mut self, now_unix: u64) -> Result<(), RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        if self.status == ProjectStatus::Settled
            || self.status == ProjectStatus::Cancelled
            || self.status == ProjectStatus::TimedOut
        {
            return Err(RecordContractError::InvalidStateTransition(
                "cannot timeout already settled/cancelled/timed-out project".into(),
            ));
        }
        if now_unix <= self.quote.payment_due_unix {
            return Err(RecordContractError::InvalidStateTransition(
                "payment_due_unix has not passed yet".into(),
            ));
        }
        let digest = sha256(&[self.quote.project_id.as_bytes(), &now_unix.to_be_bytes()].concat());
        self.append_new_evidence("payment-timeout", "timeout/v1", digest, now_unix)?;
        self.status = ProjectStatus::TimedOut;
        Ok(())
    }

    pub fn place_legal_hold(&mut self, hold: LegalHold) -> Result<(), RecordContractError> {
        validate_nonempty_id("hold_id", &hold.hold_id)?;
        validate_hold_reason(&hold.reason)?;
        if hold.placed_unix == 0 {
            return Err(RecordContractError::InvalidInput("placed_unix must be > 0".into()));
        }
        validate_compressed_pubkey(&hold.placed_by)
            .map_err(|e| RecordContractError::InvalidInput(format!("placed_by: {e}")))?;
        if self.legal_holds.contains_key(&hold.hold_id) {
            return Err(RecordContractError::ImmutableEvidenceConflict(format!(
                "legal hold '{}' already exists and cannot be overwritten",
                hold.hold_id
            )));
        }
        if self.legal_holds.len() >= MAX_LEGAL_HOLDS_PER_VAULT {
            return Err(RecordContractError::InvalidInput(format!(
                "legal holds cap ({MAX_LEGAL_HOLDS_PER_VAULT}) reached"
            )));
        }
        self.legal_holds.insert(hold.hold_id.clone(), hold);
        Ok(())
    }

    /// Legal-hold deletion fence (`#323`): pruning/deleting evidence is strictly
    /// refused while ANY legal hold is active on this project.
    pub fn prune_evidence_before(&mut self, cutoff_unix: u64) -> Result<usize, RecordContractError> {
        if let Some(hold_id) = self.has_active_legal_hold() {
            return Err(RecordContractError::LegalHoldActive {
                hold_id: hold_id.to_string(),
            });
        }
        let before = self.evidence_order.len();
        self.evidence_order.retain(|id| {
            let keep = self
                .evidence_by_id
                .get(id)
                .map(|ev| ev.recorded_unix >= cutoff_unix)
                .unwrap_or(false);
            if !keep {
                self.evidence_by_id.remove(id);
            }
            keep
        });
        Ok(before - self.evidence_order.len())
    }

    /// Strict non-duplicate evidence append used by state-mutating transitions so
    /// replaying a financial/state operation with the same `event_id` always fails closed.
    fn append_new_evidence(
        &mut self,
        event_id: &str,
        kind: &str,
        decision_digest: [u8; 32],
        recorded_unix: u64,
    ) -> Result<&DecisionEvidence, RecordContractError> {
        validate_nonempty_id("event_id", event_id)?;
        validate_nonempty_id("kind", kind)?;
        if self.evidence_by_id.contains_key(event_id) || self.seen_event_ids.contains(event_id) {
            return Err(RecordContractError::ImmutableEvidenceConflict(format!(
                "duplicate immutable evidence event_id '{event_id}'"
            )));
        }
        if self.evidence_order.len() >= MAX_DUCTOR_WITNESS_WINDOW
            || self.seen_event_ids.len() >= MAX_DUCTOR_WITNESS_WINDOW
        {
            return Err(RecordContractError::DcanAnchorError(format!(
                "evidence window cap ({MAX_DUCTOR_WITNESS_WINDOW}) reached"
            )));
        }
        let seq = self.next_evidence_seq;
        let prev_chain_hash_hex = self.last_chain_hash_hex.clone();
        let chain_hash_hex = compute_evidence_chain_hash_hex(
            seq,
            &prev_chain_hash_hex,
            event_id,
            kind,
            &decision_digest,
            recorded_unix,
        )?;
        let ev = DecisionEvidence {
            seq,
            prev_chain_hash_hex,
            event_id: event_id.to_string(),
            kind: kind.to_string(),
            decision_digest,
            recorded_unix,
            chain_hash_hex: chain_hash_hex.clone(),
        };
        self.evidence_by_id.insert(event_id.to_string(), ev);
        self.evidence_order.push(event_id.to_string());
        self.seen_event_ids.insert(event_id.to_string());
        self.next_evidence_seq = self.next_evidence_seq.saturating_add(1);
        self.last_chain_hash_hex = chain_hash_hex;
        Ok(self.evidence_by_id.get(event_id).expect("present"))
    }

    /// Append immutable decision evidence (`#307`, `#308`, `#317`):
    /// - Exact replay of `(event_id, kind, decision_digest, recorded_unix)` is idempotent (preserves original).
    /// - Any attempt to overwrite an existing `event_id` with different fields fails closed.
    pub fn append_evidence(
        &mut self,
        event_id: &str,
        kind: &str,
        decision_digest: [u8; 32],
        recorded_unix: u64,
    ) -> Result<&DecisionEvidence, RecordContractError> {
        validate_nonempty_id("event_id", event_id)?;
        validate_nonempty_id("kind", kind)?;
        let already_matches = if let Some(existing) = self.evidence_by_id.get(event_id) {
            if existing.kind == kind
                && existing.decision_digest == decision_digest
                && existing.recorded_unix == recorded_unix
            {
                true
            } else {
                return Err(RecordContractError::ImmutableEvidenceConflict(format!(
                    "cannot overwrite immutable evidence '{event_id}'"
                )));
            }
        } else {
            false
        };
        if already_matches {
            return Ok(self.evidence_by_id.get(event_id).expect("present"));
        }
        if self.seen_event_ids.contains(event_id) {
            return Err(RecordContractError::ImmutableEvidenceConflict(format!(
                "cannot reuse previously recorded evidence '{event_id}'"
            )));
        }
        self.append_new_evidence(event_id, kind, decision_digest, recorded_unix)
    }

    pub fn evidence_entries(&self) -> Vec<&DecisionEvidence> {
        self.evidence_order
            .iter()
            .filter_map(|id| self.evidence_by_id.get(id))
            .collect()
    }

    /// Seal all recorded project/grant decision evidence into a live 65-byte
    /// Bitcoin L1 `DCAN` (`MSC_TYPE_ANYDATA = 200`) RFC 9162 §2.1 anchor!
    pub fn seal_dcan_anchor(&self, epoch_seq: u64) -> Result<DuctorL1Anchor, RecordContractError> {
        let hashes: Vec<&str> = self
            .evidence_entries()
            .into_iter()
            .map(|e| e.chain_hash_hex.as_str())
            .collect();
        if hashes.is_empty() {
            return Err(RecordContractError::DcanAnchorError(
                "cannot seal empty evidence log".into(),
            ));
        }
        let merkle_root = ductor_merkle_root(&hashes)
            .map_err(|e| RecordContractError::DcanAnchorError(e.to_string()))?;
        let anchor = DuctorL1Anchor {
            epoch_seq,
            entry_count: hashes.len() as u32,
            merkle_root,
            profile_digest: ductor_profile_digest(RECORD_CONTRACT_DCAN_PROFILE),
        };
        anchor
            .validate()
            .map_err(|e| RecordContractError::DcanAnchorError(e.to_string()))?;
        Ok(anchor)
    }

    /// Export a compact RFC 9162 §2.1 selective-disclosure proof for ONE decision
    /// entry against the Bitcoin L1 `DCAN` anchor without revealing sibling entries.
    pub fn export_selective_proof(
        &self,
        entry_index: usize,
        epoch_seq: u64,
    ) -> Result<RecordSelectiveProof, RecordContractError> {
        let entries = self.evidence_entries();
        if entry_index >= entries.len() {
            return Err(RecordContractError::DcanAnchorError(format!(
                "entry_index {entry_index} out of bounds (len={})",
                entries.len()
            )));
        }
        let hashes: Vec<&str> = entries.iter().map(|e| e.chain_hash_hex.as_str()).collect();
        let audit_path = ductor_merkle_path(&hashes, entry_index)
            .map_err(|e| RecordContractError::DcanAnchorError(e.to_string()))?;
        let anchor = self.seal_dcan_anchor(epoch_seq)?;
        Ok(RecordSelectiveProof {
            entry_index,
            entry_count: entries.len(),
            entry: entries[entry_index].clone(),
            audit_path_hex: audit_path,
            anchor_bytes_hex: hex::encode(
                &anchor
                    .encode()
                    .map_err(|e| RecordContractError::DcanAnchorError(e.to_string()))?,
            ),
        })
    }

    /// Project a privacy-safe public summary excluding all `private_notes` and
    /// verifying zero accidental secret leakage (`2cae2a7e` / `#322`).
    pub fn public_projection_json(&self, epoch_seq: u64) -> Result<String, RecordContractError> {
        let anchor = self.seal_dcan_anchor(epoch_seq)?;
        let anchor_hex = hex::encode(
            &anchor
                .encode()
                .map_err(|e| RecordContractError::DcanAnchorError(e.to_string()))?,
        );
        let status_str = match self.status {
            ProjectStatus::Quoted => "quoted",
            ProjectStatus::Accepted => "accepted",
            ProjectStatus::Funded => "funded",
            ProjectStatus::Settled => "settled",
            ProjectStatus::Disputed => "disputed",
            ProjectStatus::TimedOut => "timed_out",
            ProjectStatus::Cancelled => "cancelled",
        };
        let json = format!(
            "{{\"schema\":\"mastercoin.record-public/v1\",\"project_id\":\"{}\",\"vault_id\":\"{}\",\"property_id\":{},\"status\":\"{}\",\"approved_total_atomic\":{},\"settled_total_atomic\":{},\"refunded_total_atomic\":{},\"evidence_count\":{},\"dcan_anchor_hex\":\"{}\"}}",
            escape_json(&self.quote.project_id),
            escape_json(&self.quote.vault_id),
            self.quote.property_id,
            status_str,
            self.approved_total_atomic,
            self.settled_total_atomic,
            self.refunded_total_atomic,
            self.evidence_order.len(),
            anchor_hex,
        );
        assert_no_private_leak(&json, &self.private_notes)?;
        Ok(json)
    }
}

/// Selective-disclosure inclusion proof verifiable offline against a 65-byte Bitcoin L1 `DCAN` anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSelectiveProof {
    pub entry_index: usize,
    pub entry_count: usize,
    pub entry: DecisionEvidence,
    pub audit_path_hex: Vec<String>,
    pub anchor_bytes_hex: String,
}

impl RecordSelectiveProof {
    /// Serialize the proof bundle to the canonical JSON format accepted by
    /// `contrib/mastercoin/tools/record_contract_verify.py`.
    pub fn to_json(&self) -> String {
        let path_items: Vec<String> = self
            .audit_path_hex
            .iter()
            .map(|h| format!("\"{}\"", escape_json(h)))
            .collect();
        format!(
            "{{\"entry_index\":{},\"entry_count\":{},\"entry\":{{\"seq\":{},\"prev_chain_hash_hex\":\"{}\",\"event_id\":\"{}\",\"kind\":\"{}\",\"decision_digest_hex\":\"{}\",\"recorded_unix\":{},\"chain_hash_hex\":\"{}\"}},\"audit_path_hex\":[{}],\"anchor_bytes_hex\":\"{}\"}}",
            self.entry_index,
            self.entry_count,
            self.entry.seq,
            escape_json(&self.entry.prev_chain_hash_hex),
            escape_json(&self.entry.event_id),
            escape_json(&self.entry.kind),
            hex::encode(&self.entry.decision_digest),
            self.entry.recorded_unix,
            escape_json(&self.entry.chain_hash_hex),
            path_items.join(","),
            escape_json(&self.anchor_bytes_hex),
        )
    }
}

/// Standalone offline verifier: proves `proof.entry` is committed inside `dcan_anchor`
/// by recomputing the canonical chain hash over ALL disclosed fields (`seq`,
/// `prev_chain_hash_hex`, `event_id`, `kind`, `decision_digest`, `recorded_unix`),
/// asserting parity against `proof.entry.chain_hash_hex`, and verifying the
/// RFC 9162 §2.1 domain-separated SHA-256 Merkle inclusion path.
pub fn verify_record_selective_proof(
    proof: &RecordSelectiveProof,
    expected_anchor: &DuctorL1Anchor,
) -> Result<(), RecordContractError> {
    let raw = hex::decode(&proof.anchor_bytes_hex)
        .map_err(|e| RecordContractError::DcanAnchorError(format!("anchor hex: {e}")))?;
    let decoded = DuctorL1Anchor::decode(&raw)
        .map_err(|e| RecordContractError::DcanAnchorError(e.to_string()))?;
    if &decoded != expected_anchor {
        return Err(RecordContractError::DcanAnchorError(
            "proof DCAN anchor does not match expected Bitcoin L1 anchor".into(),
        ));
    }
    if decoded.profile_digest != ductor_profile_digest(RECORD_CONTRACT_DCAN_PROFILE) {
        return Err(RecordContractError::DcanAnchorError(
            "DCAN profile_digest mismatch for mastercoin-record-contract/v1".into(),
        ));
    }
    if proof.entry_count != decoded.entry_count as usize {
        return Err(RecordContractError::DcanAnchorError(
            "proof entry_count does not match DCAN anchor".into(),
        ));
    }
    if proof.entry_index >= proof.entry_count {
        return Err(RecordContractError::DcanAnchorError(
            "proof entry_index out of bounds".into(),
        ));
    }
    if proof.entry.seq < proof.entry_index as u64 {
        return Err(RecordContractError::DcanAnchorError(
            "evidence seq cannot be less than entry_index".into(),
        ));
    }
    if proof.entry.seq == 0 && proof.entry.prev_chain_hash_hex != RECORD_CHAIN_GENESIS_HEX {
        return Err(RecordContractError::DcanAnchorError(
            "genesis evidence entry (seq=0) must chain from all-zero prev_chain_hash_hex".into(),
        ));
    }
    if proof.entry.seq > 0 && proof.entry.prev_chain_hash_hex == RECORD_CHAIN_GENESIS_HEX {
        return Err(RecordContractError::DcanAnchorError(
            "non-genesis evidence entry (seq>0) must not chain from all-zero prev_chain_hash_hex"
                .into(),
        ));
    }
    if !is_canonical_hex64(&proof.entry.chain_hash_hex) {
        return Err(RecordContractError::DcanAnchorError(
            "entry chain_hash_hex must be 64 lowercase hex chars".into(),
        ));
    }
    let recomputed = compute_evidence_chain_hash_hex(
        proof.entry.seq,
        &proof.entry.prev_chain_hash_hex,
        &proof.entry.event_id,
        &proof.entry.kind,
        &proof.entry.decision_digest,
        proof.entry.recorded_unix,
    )?;
    if recomputed != proof.entry.chain_hash_hex {
        return Err(RecordContractError::DcanAnchorError(
            "recomputed evidence chain_hash_hex does not match disclosed entry fields".into(),
        ));
    }
    let path_refs: Vec<&str> = proof.audit_path_hex.iter().map(|s| s.as_str()).collect();
    verify_ductor_merkle_path(
        proof.entry_index,
        proof.entry_count,
        &recomputed,
        &path_refs,
        &decoded.merkle_root,
    )
    .map_err(|e| RecordContractError::DcanAnchorError(e.to_string()))
}

/// Fail-closed privacy leak guard (`#322`): rejects any public schema projection
/// containing any non-empty private secret string.
pub fn assert_no_private_leak(
    public_payload: &str,
    private_secrets: &[String],
) -> Result<(), RecordContractError> {
    for secret in private_secrets {
        if !secret.is_empty() && public_payload.contains(secret.as_str()) {
            return Err(RecordContractError::InvalidInput(
                "privacy leak detected: private field appeared in public projection".into(),
            ));
        }
    }
    Ok(())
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

    fn outpoint(seed: u8, vout: u32) -> OutPoint {
        OutPoint {
            txid: [seed; 32],
            vout,
        }
    }

    #[test]
    fn six_window_project_quote_extra_work_lender_prompt_settlement_and_l1_dcan_proof() {
        let contractor = sk(1);
        let buyer = sk(2);
        let lender = sk(3);

        let quote = SignedProjectQuote {
            project_id: "proj-six-windows-001".into(),
            vault_id: "vault-home-42".into(),
            property_id: 31,
            contractor_pubkey: contractor.compressed_pubkey(),
            buyer_pubkey: buyer.compressed_pubkey(),
            base_amount_atomic: 1_000_000_000,
            fee_amount_atomic: 20_000_000,
            expires_unix: 1_800_000_000,
            payment_due_unix: 1_800_086_400,
            scope_digest: sha256(b"six-double-pane-windows-spec"),
            signature_der: Vec::new(),
        }
        .sign(&contractor);

        let mut proj =
            RecordProject::from_signed_quote(quote.clone(), Some(lender.compressed_pubkey()))
                .unwrap();
        proj.add_private_note("SSN-REDACTED-999-HOMEOWNER-ACCESS-PIN-4821")
            .unwrap();

        // Expired acceptance MUST be refused (#269)
        assert!(matches!(
            proj.accept_quote(&buyer, 1_800_000_001),
            Err(RecordContractError::QuoteExpired { .. })
        ));

        // Timely acceptance succeeds
        proj.accept_quote(&buyer, 1_799_999_900).unwrap();

        // Approved extra work (+200M) increases approved_total to 1.2B
        proj.approve_extra_work("extra-trim-01", 200_000_000, &contractor, &buyer, 1_799_999_950)
            .unwrap();
        assert_eq!(proj.approved_total_atomic, 1_200_000_000);

        // Owner funds 400M; repeated owner funding MUST NOT pay for lender's lane (#322)
        let owner_op = outpoint(0x11, 0);
        proj.submit_payment_funding(PaymentLane::Owner, 31, 400_000_000, 5_000_000, owner_op.clone(), 1_800_000_100)
            .unwrap();
        assert_eq!(
            proj.submit_payment_funding(PaymentLane::Owner, 31, 800_000_000, 0, outpoint(0x12, 0), 1_800_000_101),
            Err(RecordContractError::RepeatedOwnerFundingIgnored)
        );
        assert!(!proj.submitted_payments.contains_key(&PaymentLane::Lender));

        // Lender funds remaining 800M -> project becomes Funded
        let lender_op = outpoint(0x22, 1);
        proj.submit_payment_funding(PaymentLane::Lender, 31, 800_000_000, 15_000_000, lender_op.clone(), 1_800_000_200)
            .unwrap();
        assert_eq!(proj.status, ProjectStatus::Funded);

        // Hold-matched mismatch (#309): wrong amount or wrong property refused without mutating state
        let bad_cb = SignedPaymentCallback {
            callback_id: "cb-bad".into(),
            project_id: "proj-six-windows-001".into(),
            lane: PaymentLane::Owner,
            property_id: 31,
            amount_atomic: 399_999_999,
            fee_amount_atomic: 5_000_000,
            payee_pubkey: contractor.compressed_pubkey(),
            funding_outpoint: owner_op.clone(),
            settled_unix: 1_800_000_300,
            signer_pubkey: [0u8; 33],
            signature_der: Vec::new(),
        }
        .sign(&buyer);
        assert!(matches!(
            proj.settle_prompt_payment(&bad_cb),
            Err(RecordContractError::HoldMismatch(_))
        ));

        // Prompt early settlement on Owner + Lender lanes (#322)
        let owner_cb = SignedPaymentCallback {
            callback_id: "cb-owner-01".into(),
            project_id: "proj-six-windows-001".into(),
            lane: PaymentLane::Owner,
            property_id: 31,
            amount_atomic: 400_000_000,
            fee_amount_atomic: 5_000_000,
            payee_pubkey: contractor.compressed_pubkey(),
            funding_outpoint: owner_op,
            settled_unix: 1_800_000_301,
            signer_pubkey: [0u8; 33],
            signature_der: Vec::new(),
        }
        .sign(&buyer);
        proj.settle_prompt_payment(&owner_cb).unwrap();
        assert_eq!(proj.settled_total_atomic, 400_000_000);
        assert_eq!(proj.status, ProjectStatus::Funded);

        let lender_cb = SignedPaymentCallback {
            callback_id: "cb-lender-01".into(),
            project_id: "proj-six-windows-001".into(),
            lane: PaymentLane::Lender,
            property_id: 31,
            amount_atomic: 800_000_000,
            fee_amount_atomic: 15_000_000,
            payee_pubkey: contractor.compressed_pubkey(),
            funding_outpoint: lender_op,
            settled_unix: 1_800_000_302,
            signer_pubkey: [0u8; 33],
            signature_der: Vec::new(),
        }
        .sign(&lender);
        proj.settle_prompt_payment(&lender_cb).unwrap();
        assert_eq!(proj.status, ProjectStatus::Settled);
        assert_eq!(proj.settled_total_atomic, 1_200_000_000);

        // Return credit mismatch (#309): wrong property or > settled refused
        assert!(matches!(
            proj.apply_return_credit("ret-bad-prop", 1, 100, 1_800_000_400),
            Err(RecordContractError::HoldMismatch(_))
        ));
        assert!(matches!(
            proj.apply_return_credit("ret-over", 31, 1_200_000_001, 1_800_000_400),
            Err(RecordContractError::HoldMismatch(_))
        ));

        // Immutable decision evidence (#307): overwriting existing event fails closed
        assert!(matches!(
            proj.append_evidence("cb-owner-01", "payment_callback/v1", [0x99u8; 32], 1_800_000_500),
            Err(RecordContractError::ImmutableEvidenceConflict(_))
        ));

        // Legal hold blocks deletion/pruning (#323)
        proj.place_legal_hold(LegalHold {
            hold_id: "hold-audit-2026".into(),
            placed_by: buyer.compressed_pubkey(),
            reason: "warranty-litigation-hold".into(),
            placed_unix: 1_800_000_600,
        })
        .unwrap();
        assert!(matches!(
            proj.prune_evidence_before(u64::MAX),
            Err(RecordContractError::LegalHoldActive { .. })
        ));

        // Seal into live 65-byte Bitcoin L1 DCAN anchor & verify RFC 9162 §2.1 selective proof!
        let anchor = proj.seal_dcan_anchor(7).unwrap();
        assert_eq!(anchor.encode().unwrap().len(), 65);
        assert_eq!(anchor.entry_count as usize, proj.evidence_entries().len());
        let proof = proj.export_selective_proof(2, 7).unwrap();
        verify_record_selective_proof(&proof, &anchor).unwrap();

        // Tampered selective proof fails closed
        let mut bad_proof = proof.clone();
        bad_proof.entry.chain_hash_hex = "ff".repeat(32);
        assert!(verify_record_selective_proof(&bad_proof, &anchor).is_err());

        // Public projection strips private notes & passes leak detector (#322)
        let pub_json = proj.public_projection_json(7).unwrap();
        assert!(!pub_json.contains("HOMEOWNER-ACCESS-PIN-4821"));
        assert!(assert_no_private_leak(
            "leaked HOMEOWNER-ACCESS-PIN-4821 here",
            &["HOMEOWNER-ACCESS-PIN-4821".into()]
        )
        .is_err());
    }

    #[test]
    fn property_vault_sale_controller_handoff_recovery_split_merge_and_grants() {
        let owner1 = sk(10);
        let owner2 = sk(11);
        let recovery = sk(12);
        let attacker = sk(13);
        let recipient = sk(14);
        let manufacturer = sk(15);

        let mut vault = PropertyVault::enroll(
            "vault-parcel-1",
            owner1.compressed_pubkey(),
            vec![recovery.compressed_pubkey()],
        )
        .unwrap();

        // Unknown recovery recipient MUST be rejected BEFORE hashing controller key (56ba52c0)
        assert_eq!(
            vault.recover_controller(&attacker, attacker.compressed_pubkey()),
            Err(RecordContractError::UnknownRecoveryRecipient)
        );
        assert_eq!(vault.controller_key_hash_ops, 0);

        // Sale hands controller authority from owner1 -> owner2 (#269)
        vault
            .transfer_sale(&owner1, owner2.compressed_pubkey(), 50_000_000_000, 1_800_000_000)
            .unwrap();

        // Old owner1 can NO LONGER issue grants; new owner2 CAN!
        let old_grant = SignedGrantRequest {
            grant_id: "g-old".into(),
            vault_id: "vault-parcel-1".into(),
            project_id: "proj-1".into(),
            kind: GrantKind::Permit,
            claim_policy: "standard-v1".into(),
            recipient_pubkey: recipient.compressed_pubkey(),
            issuer_pubkey: [0u8; 33],
            survey_plan_text: None,
            issued_unix: 1_800_000_010,
            expires_unix: 1_800_099_999,
            signature_der: Vec::new(),
        }
        .sign(&owner1);
        assert_eq!(
            evaluate_grant(&vault, &old_grant, 1_800_000_020),
            Err(RecordContractError::NotCurrentController)
        );

        // Unknown claim policy refused (#322)
        let bad_policy = SignedGrantRequest {
            grant_id: "g-badpol".into(),
            claim_policy: "mystery-policy-v99".into(),
            ..old_grant.clone()
        }
        .sign(&owner2);
        assert!(matches!(
            evaluate_grant(&vault, &bad_policy, 1_800_000_020),
            Err(RecordContractError::UnknownClaimPolicy(_))
        ));

        // Survey grant without non-empty text plan refused (#322)
        let bad_survey = SignedGrantRequest {
            grant_id: "g-survey-bad".into(),
            kind: GrantKind::Survey,
            survey_plan_text: Some("   ".into()),
            ..old_grant.clone()
        }
        .sign(&owner2);
        assert_eq!(
            evaluate_grant(&vault, &bad_survey, 1_800_000_020),
            Err(RecordContractError::SurveyPlanNotText)
        );

        // Warranty grant is deliverable WITHOUT waiting for manufacturer reply (#269)
        let warranty_grant = SignedGrantRequest {
            grant_id: "g-warranty-1".into(),
            kind: GrantKind::Warranty,
            claim_policy: "warranty-packet-v1".into(),
            ..old_grant.clone()
        }
        .sign(&owner2);
        let eval = evaluate_grant(&vault, &warranty_grant, 1_800_000_020).unwrap();
        assert!(eval.allowed && eval.deliverable_without_reply);

        // Manufacturer reply has its own separate typed schema (`warranty_reply/v1`, `0fef52d7`)
        let reply = WarrantyManufacturerReply {
            reply_id: "mfr-reply-1".into(),
            grant_digest: eval.grant_digest,
            manufacturer_pubkey: [0u8; 33],
            accepted: true,
            notes: "6-window seal warranty registered".into(),
            replied_unix: 1_800_000_500,
            signature_der: Vec::new(),
        }
        .sign(&manufacturer);
        reply.verify().unwrap();

        // Cross-schema signature replay (using grant signature as warranty reply) MUST fail!
        let mut forged_reply = reply.clone();
        forged_reply.signature_der = warranty_grant.signature_der.clone();
        assert!(forged_reply.verify().is_err());

        // Authorized recovery works and increments controller_key_hash_ops
        let owner3 = sk(16);
        vault
            .recover_controller(&recovery, owner3.compressed_pubkey())
            .unwrap();
        assert_eq!(vault.controller_key_hash_ops, 1);
        assert_eq!(vault.current_controller, owner3.compressed_pubkey());

        // Split into 2 parcels, then merge them back cleanly
        let mut kids = vault
            .split_property(&owner3, vec!["parcel-1a".into(), "parcel-1b".into()])
            .unwrap();
        assert_eq!(vault.status, VaultStatus::Split);
        let (left, right) = kids.split_at_mut(1);
        let merged =
            PropertyVault::merge_properties(&mut left[0], &mut right[0], &owner3, "parcel-merged")
                .unwrap();
        assert_eq!(merged.parent_vault_ids, vec!["parcel-1a", "parcel-1b"]);
        assert_eq!(merged.status, VaultStatus::Active);
    }

    fn make_accepted_project(
        contractor: &SecretKey,
        buyer: &SecretKey,
        lender: Option<&SecretKey>,
    ) -> RecordProject {
        let quote = SignedProjectQuote {
            project_id: "proj-neg-001".into(),
            vault_id: "vault-neg-001".into(),
            property_id: 31,
            contractor_pubkey: contractor.compressed_pubkey(),
            buyer_pubkey: buyer.compressed_pubkey(),
            base_amount_atomic: 1_000_000_000,
            fee_amount_atomic: 20_000_000,
            expires_unix: 1_800_000_000,
            payment_due_unix: 1_800_086_400,
            scope_digest: sha256(b"negative-regression-scope"),
            signature_der: Vec::new(),
        }
        .sign(contractor);
        let mut proj =
            RecordProject::from_signed_quote(quote, lender.map(|l| l.compressed_pubkey())).unwrap();
        proj.accept_quote(buyer, 1_799_999_900).unwrap();
        proj
    }

    #[test]
    fn selective_proof_rejects_every_disclosed_claim_forgery() {
        let contractor = sk(21);
        let buyer = sk(22);
        let lender = sk(23);
        let mut proj = make_accepted_project(&contractor, &buyer, Some(&lender));
        proj.approve_extra_work("extra-01", 200_000_000, &contractor, &buyer, 1_799_999_950)
            .unwrap();
        let owner_op = outpoint(0x31, 0);
        proj.submit_payment_funding(
            PaymentLane::Owner,
            31,
            400_000_000,
            5_000_000,
            owner_op.clone(),
            1_800_000_100,
        )
        .unwrap();
        let owner_cb = SignedPaymentCallback {
            callback_id: "cb-owner-01".into(),
            project_id: "proj-neg-001".into(),
            lane: PaymentLane::Owner,
            property_id: 31,
            amount_atomic: 400_000_000,
            fee_amount_atomic: 5_000_000,
            payee_pubkey: contractor.compressed_pubkey(),
            funding_outpoint: owner_op,
            settled_unix: 1_800_000_301,
            signer_pubkey: [0u8; 33],
            signature_der: Vec::new(),
        }
        .sign(&buyer);
        proj.settle_prompt_payment(&owner_cb).unwrap();

        let anchor = proj.seal_dcan_anchor(9).unwrap();

        // Both genesis (index 0) and non-genesis (index 2) proofs verify cleanly.
        let genesis_proof = proj.export_selective_proof(0, 9).unwrap();
        assert_eq!(genesis_proof.entry.seq, 0);
        assert_eq!(genesis_proof.entry.prev_chain_hash_hex, RECORD_CHAIN_GENESIS_HEX);
        verify_record_selective_proof(&genesis_proof, &anchor).unwrap();

        let proof = proj.export_selective_proof(2, 9).unwrap();
        assert_eq!(proof.entry.seq, 2);
        assert_ne!(proof.entry.prev_chain_hash_hex, RECORD_CHAIN_GENESIS_HEX);
        verify_record_selective_proof(&proof, &anchor).unwrap();
        let json = proof.to_json();
        assert!(json.contains("\"prev_chain_hash_hex\""));
        assert!(json.contains("\"decision_digest_hex\""));
        assert!(json.contains("\"seq\":2"));

        // 1. Mutate event_id while keeping chain_hash_hex & audit_path_hex intact -> MUST FAIL
        let mut p = proof.clone();
        p.entry.event_id = "cb-owner-01".into();
        assert!(verify_record_selective_proof(&p, &anchor).is_err());

        // 2. Mutate kind (e.g. forging "quote/v1" into "payment_callback/v1") -> MUST FAIL
        let mut p = genesis_proof.clone();
        p.entry.kind = "payment_callback/v1".into();
        assert!(verify_record_selective_proof(&p, &anchor).is_err());

        // 3. Mutate decision_digest by 1 bit -> MUST FAIL
        let mut p = proof.clone();
        p.entry.decision_digest[0] ^= 0x01;
        assert!(verify_record_selective_proof(&p, &anchor).is_err());

        // 4. Mutate recorded_unix by +1 -> MUST FAIL
        let mut p = proof.clone();
        p.entry.recorded_unix += 1;
        assert!(verify_record_selective_proof(&p, &anchor).is_err());

        // 5. Mutate prev_chain_hash_hex -> MUST FAIL
        let mut p = proof.clone();
        p.entry.prev_chain_hash_hex = "ab".repeat(32);
        assert!(verify_record_selective_proof(&p, &anchor).is_err());

        // 6. Mutate seq (both +1 and 0) -> MUST FAIL
        let mut p = proof.clone();
        p.entry.seq += 1;
        assert!(verify_record_selective_proof(&p, &anchor).is_err());
        let mut p = proof.clone();
        p.entry.seq = 0;
        assert!(verify_record_selective_proof(&p, &anchor).is_err());

        // 7. Recompute chain_hash_hex for forged event_id -> fails Merkle inclusion!
        let mut p = proof.clone();
        p.entry.event_id = "forged-event".into();
        p.entry.chain_hash_hex = compute_evidence_chain_hash_hex(
            p.entry.seq,
            &p.entry.prev_chain_hash_hex,
            &p.entry.event_id,
            &p.entry.kind,
            &p.entry.decision_digest,
            p.entry.recorded_unix,
        )
        .unwrap();
        assert!(verify_record_selective_proof(&p, &anchor).is_err());

        // 8. Genesis entry (seq=0) with non-zero prev_chain_hash_hex -> MUST FAIL
        let mut p = genesis_proof.clone();
        p.entry.prev_chain_hash_hex = "11".repeat(32);
        assert!(verify_record_selective_proof(&p, &anchor).is_err());
    }

    #[test]
    fn double_refund_replay_and_pre_evidence_state_corruption_are_blocked() {
        let contractor = sk(31);
        let buyer = sk(32);

        // A. Pre-evidence failure on accept_quote leaves status Quoted and accepted_unix None
        let quote = SignedProjectQuote {
            project_id: "proj-atom-001".into(),
            vault_id: "vault-atom-001".into(),
            property_id: 31,
            contractor_pubkey: contractor.compressed_pubkey(),
            buyer_pubkey: buyer.compressed_pubkey(),
            base_amount_atomic: 1_000_000_000,
            fee_amount_atomic: 20_000_000,
            expires_unix: 1_800_000_000,
            payment_due_unix: 1_800_086_400,
            scope_digest: sha256(b"atomicity-scope"),
            signature_der: Vec::new(),
        }
        .sign(&contractor);
        let mut proj_accept = RecordProject::from_signed_quote(quote, None).unwrap();
        proj_accept
            .append_evidence("quote-accepted", "preoccupied/v1", [0x42; 32], 1_799_000_000)
            .unwrap();
        assert!(matches!(
            proj_accept.accept_quote(&buyer, 1_799_999_900),
            Err(RecordContractError::ImmutableEvidenceConflict(_))
        ));
        assert_eq!(proj_accept.status, ProjectStatus::Quoted);
        assert_eq!(proj_accept.accepted_unix, None);

        // B. Pre-evidence failure on approve_extra_work leaves approved_total_atomic unchanged
        let mut proj = make_accepted_project(&contractor, &buyer, None);
        assert!(matches!(
            proj.approve_extra_work("quote-created", 100_000_000, &contractor, &buyer, 1_799_999_950),
            Err(RecordContractError::ImmutableEvidenceConflict(_))
        ));
        assert_eq!(proj.approved_total_atomic, 1_000_000_000);

        // Replaying the same change_id is also refused without mutating approved_total_atomic
        proj.approve_extra_work("chg-01", 100_000_000, &contractor, &buyer, 1_799_999_951)
            .unwrap();
        assert_eq!(proj.approved_total_atomic, 1_100_000_000);
        assert!(matches!(
            proj.approve_extra_work("chg-01", 100_000_000, &contractor, &buyer, 1_799_999_952),
            Err(RecordContractError::ImmutableEvidenceConflict(_))
        ));
        assert_eq!(proj.approved_total_atomic, 1_100_000_000);

        // C. Negative approve_extra_work cannot drop approved_total below already-submitted partial lane funding
        let mut proj_partial = make_accepted_project(&contractor, &buyer, Some(&sk(33)));
        let partial_op = outpoint(0x41, 0);
        proj_partial
            .submit_payment_funding(
                PaymentLane::Owner,
                31,
                600_000_000,
                5_000_000,
                partial_op,
                1_800_000_100,
            )
            .unwrap();
        assert!(matches!(
            proj_partial.approve_extra_work(
                "chg-under-funded",
                -500_000_000,
                &contractor,
                &buyer,
                1_800_000_101
            ),
            Err(RecordContractError::HoldMismatch(_))
        ));
        assert_eq!(proj_partial.approved_total_atomic, 1_000_000_000);

        // D. Pre-evidence failure on submit_payment_funding leaves submitted_payments & status untouched
        let mut proj_fund = make_accepted_project(&contractor, &buyer, None);
        proj_fund
            .append_evidence("payment-submitted-owner", "occupied/v1", [0x77; 32], 1_800_000_001)
            .unwrap();
        assert!(matches!(
            proj_fund.submit_payment_funding(
                PaymentLane::Owner,
                31,
                1_000_000_000,
                20_000_000,
                outpoint(0x42, 0),
                1_800_000_002
            ),
            Err(RecordContractError::ImmutableEvidenceConflict(_))
        ));
        assert!(proj_fund.submitted_payments.is_empty());
        assert_eq!(proj_fund.status, ProjectStatus::Accepted);

        // E. Pre-evidence failure on settle_prompt_payment leaves settled flag, settled_total & status untouched
        let mut proj_settle = make_accepted_project(&contractor, &buyer, None);
        let settle_op = outpoint(0x43, 0);
        proj_settle
            .submit_payment_funding(
                PaymentLane::Owner,
                31,
                1_000_000_000,
                20_000_000,
                settle_op.clone(),
                1_800_000_100,
            )
            .unwrap();
        let colliding_cb = SignedPaymentCallback {
            callback_id: "quote-created".into(),
            project_id: "proj-neg-001".into(),
            lane: PaymentLane::Owner,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            fee_amount_atomic: 20_000_000,
            payee_pubkey: contractor.compressed_pubkey(),
            funding_outpoint: settle_op.clone(),
            settled_unix: 1_800_000_200,
            signer_pubkey: [0u8; 33],
            signature_der: Vec::new(),
        }
        .sign(&buyer);
        assert!(matches!(
            proj_settle.settle_prompt_payment(&colliding_cb),
            Err(RecordContractError::ImmutableEvidenceConflict(_))
        ));
        assert!(!proj_settle.submitted_payments[&PaymentLane::Owner].settled);
        assert_eq!(proj_settle.settled_total_atomic, 0);
        assert_eq!(proj_settle.status, ProjectStatus::Funded);

        // Now settle cleanly with unique callback_id
        let valid_cb = SignedPaymentCallback {
            callback_id: "cb-unique-01".into(),
            ..colliding_cb
        }
        .sign(&buyer);
        proj_settle.settle_prompt_payment(&valid_cb).unwrap();
        assert_eq!(proj_settle.status, ProjectStatus::Settled);
        assert_eq!(proj_settle.settled_total_atomic, 1_000_000_000);

        // F. Double-refund replay MUST fail closed with ZERO extra drain!
        proj_settle
            .apply_return_credit("ret-01", 31, 200_000_000, 1_800_000_300)
            .unwrap();
        assert_eq!(proj_settle.refunded_total_atomic, 200_000_000);
        let ev_count_before = proj_settle.evidence_entries().len();

        // Exact identical replay MUST be refused (no silent double-refund drain!)
        assert!(matches!(
            proj_settle.apply_return_credit("ret-01", 31, 200_000_000, 1_800_000_300),
            Err(RecordContractError::ImmutableEvidenceConflict(_))
        ));
        assert_eq!(proj_settle.refunded_total_atomic, 200_000_000);
        assert_eq!(proj_settle.evidence_entries().len(), ev_count_before);

        // Colliding return_id with existing event MUST also leave refunded_total_atomic unchanged
        assert!(matches!(
            proj_settle.apply_return_credit("quote-created", 31, 100_000_000, 1_800_000_301),
            Err(RecordContractError::ImmutableEvidenceConflict(_))
        ));
        assert_eq!(proj_settle.refunded_total_atomic, 200_000_000);

        // Even after pruning older evidence (with no legal hold), replaying "ret-01" MUST STILL fail!
        let pruned = proj_settle.prune_evidence_before(1_800_000_400).unwrap();
        assert!(pruned > 0);
        assert!(matches!(
            proj_settle.apply_return_credit("ret-01", 31, 200_000_000, 1_800_000_500),
            Err(RecordContractError::ImmutableEvidenceConflict(_))
        ));
        assert_eq!(proj_settle.refunded_total_atomic, 200_000_000);
    }

    #[test]
    fn legal_hold_and_dispute_fence_block_all_bypass_paths() {
        let owner1 = sk(41);
        let owner2 = sk(42);
        let recovery = sk(43);
        let arbiter = sk(44);
        let attacker = sk(45);

        // 1. PropertyVault legal hold blocks transfer_sale, recover_controller, set_co_owners,
        //    cancel, split_property, merge_properties, and cannot be overwritten.
        let mut vault = PropertyVault::enroll(
            "vault-hold-1",
            owner1.compressed_pubkey(),
            vec![recovery.compressed_pubkey()],
        )
        .unwrap();
        let hold1 = LegalHold {
            hold_id: "hold-vault-1".into(),
            placed_by: arbiter.compressed_pubkey(),
            reason: "court-order-2026".into(),
            placed_unix: 1_800_000_000,
        };
        vault.place_legal_hold(hold1.clone()).unwrap();
        assert_eq!(vault.legal_holds().len(), 1);

        // Duplicate hold_id MUST NOT overwrite existing legal hold
        assert!(matches!(
            vault.place_legal_hold(LegalHold {
                reason: "tampered-reason".into(),
                ..hold1
            }),
            Err(RecordContractError::ImmutableEvidenceConflict(_))
        ));
        assert_eq!(vault.legal_holds()["hold-vault-1"].reason, "court-order-2026");

        // All vault mutations MUST fail closed under active legal hold
        assert!(matches!(
            vault.transfer_sale(&owner1, owner2.compressed_pubkey(), 1000, 1_800_000_001),
            Err(RecordContractError::LegalHoldActive { .. })
        ));
        assert!(matches!(
            vault.recover_controller(&recovery, owner2.compressed_pubkey()),
            Err(RecordContractError::LegalHoldActive { .. })
        ));
        assert_eq!(vault.controller_key_hash_ops, 0);
        assert!(matches!(
            vault.set_co_owners(
                &owner1,
                vec![owner1.compressed_pubkey(), owner2.compressed_pubkey()],
                2
            ),
            Err(RecordContractError::LegalHoldActive { .. })
        ));
        assert!(matches!(
            vault.cancel(&owner1),
            Err(RecordContractError::LegalHoldActive { .. })
        ));
        assert!(matches!(
            vault.split_property(&owner1, vec!["c1".into(), "c2".into()]),
            Err(RecordContractError::LegalHoldActive { .. })
        ));

        // 2. recover_controller MUST be refused on terminal VaultStatus::Split and VaultStatus::Merged
        let mut split_vault = PropertyVault::enroll(
            "vault-split-term",
            owner1.compressed_pubkey(),
            vec![recovery.compressed_pubkey()],
        )
        .unwrap();
        let mut kids = split_vault
            .split_property(&owner1, vec!["kid-a".into(), "kid-b".into()])
            .unwrap();
        assert_eq!(split_vault.status, VaultStatus::Split);
        assert!(matches!(
            split_vault.recover_controller(&recovery, owner2.compressed_pubkey()),
            Err(RecordContractError::InvalidStateTransition(_))
        ));
        assert_eq!(split_vault.controller_key_hash_ops, 0);

        let (left, right) = kids.split_at_mut(1);
        let _merged =
            PropertyVault::merge_properties(&mut left[0], &mut right[0], &owner1, "kid-merged")
                .unwrap();
        assert_eq!(left[0].status, VaultStatus::Merged);
        assert!(matches!(
            left[0].recover_controller(&recovery, owner2.compressed_pubkey()),
            Err(RecordContractError::InvalidStateTransition(_))
        ));
        assert_eq!(left[0].controller_key_hash_ops, 0);

        // 3. Authenticated clear_disputed_claim (arbiter-designated and controller-only)
        let mut disp_vault = PropertyVault::enroll(
            "vault-dispute-1",
            owner1.compressed_pubkey(),
            vec![recovery.compressed_pubkey()],
        )
        .unwrap();
        disp_vault
            .file_disputed_claim("disp-arb-1", Some(arbiter.compressed_pubkey()))
            .unwrap();

        // Attacker and even controller CANNOT clear an arbiter-designated dispute
        let attacker_clear = SignedDisputeClearance {
            vault_id: "vault-dispute-1".into(),
            dispute_id: "disp-arb-1".into(),
            signer_pubkey: [0u8; 33],
            cleared_unix: 1_800_000_100,
            signature_der: Vec::new(),
        }
        .sign(&attacker);
        assert!(matches!(
            disp_vault.clear_disputed_claim(&attacker_clear),
            Err(RecordContractError::InvalidSignature(_))
        ));
        let owner_clear = SignedDisputeClearance {
            vault_id: "vault-dispute-1".into(),
            dispute_id: "disp-arb-1".into(),
            signer_pubkey: [0u8; 33],
            cleared_unix: 1_800_000_101,
            signature_der: Vec::new(),
        }
        .sign(&owner1);
        assert!(matches!(
            disp_vault.clear_disputed_claim(&owner_clear),
            Err(RecordContractError::InvalidSignature(_))
        ));

        // Tampered arbiter signature MUST fail
        let mut bad_arb_clear = SignedDisputeClearance {
            vault_id: "vault-dispute-1".into(),
            dispute_id: "disp-arb-1".into(),
            signer_pubkey: [0u8; 33],
            cleared_unix: 1_800_000_102,
            signature_der: Vec::new(),
        }
        .sign(&arbiter);
        bad_arb_clear.cleared_unix += 1;
        assert!(matches!(
            disp_vault.clear_disputed_claim(&bad_arb_clear),
            Err(RecordContractError::InvalidSignature(_))
        ));

        // Valid arbiter signature clears the dispute cleanly
        let good_arb_clear = SignedDisputeClearance {
            vault_id: "vault-dispute-1".into(),
            dispute_id: "disp-arb-1".into(),
            signer_pubkey: [0u8; 33],
            cleared_unix: 1_800_000_102,
            signature_der: Vec::new(),
        }
        .sign(&arbiter);
        disp_vault.clear_disputed_claim(&good_arb_clear).unwrap();
        assert_eq!(disp_vault.status, VaultStatus::Active);

        // Controller-only dispute (arbiter = None) rejects attacker & legal hold, accepts controller
        disp_vault.file_disputed_claim("disp-ctrl-2", None).unwrap();
        let ctrl_attacker = SignedDisputeClearance {
            vault_id: "vault-dispute-1".into(),
            dispute_id: "disp-ctrl-2".into(),
            signer_pubkey: [0u8; 33],
            cleared_unix: 1_800_000_200,
            signature_der: Vec::new(),
        }
        .sign(&attacker);
        assert_eq!(
            disp_vault.clear_disputed_claim(&ctrl_attacker),
            Err(RecordContractError::NotCurrentController)
        );
        let ctrl_clear = SignedDisputeClearance {
            vault_id: "vault-dispute-1".into(),
            dispute_id: "disp-ctrl-2".into(),
            signer_pubkey: [0u8; 33],
            cleared_unix: 1_800_000_201,
            signature_der: Vec::new(),
        }
        .sign(&owner1);
        disp_vault.clear_disputed_claim(&ctrl_clear).unwrap();
        assert_eq!(disp_vault.status, VaultStatus::Active);

        // 4. RecordProject legal hold blocks settle_prompt_payment, apply_return_credit,
        //    overwrite of existing hold_id, and enforces MAX_LEGAL_HOLDS_PER_VAULT cap.
        let contractor = sk(46);
        let buyer = sk(47);
        let mut proj = make_accepted_project(&contractor, &buyer, None);
        let op = outpoint(0x51, 0);
        proj.submit_payment_funding(
            PaymentLane::Owner,
            31,
            1_000_000_000,
            20_000_000,
            op.clone(),
            1_800_000_100,
        )
        .unwrap();
        let cb = SignedPaymentCallback {
            callback_id: "cb-hold-test".into(),
            project_id: "proj-neg-001".into(),
            lane: PaymentLane::Owner,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            fee_amount_atomic: 20_000_000,
            payee_pubkey: contractor.compressed_pubkey(),
            funding_outpoint: op,
            settled_unix: 1_800_000_200,
            signer_pubkey: [0u8; 33],
            signature_der: Vec::new(),
        }
        .sign(&buyer);

        proj.place_legal_hold(LegalHold {
            hold_id: "hold-proj-0".into(),
            placed_by: arbiter.compressed_pubkey(),
            reason: "freeze-settlement".into(),
            placed_unix: 1_800_000_150,
        })
        .unwrap();
        assert!(matches!(
            proj.settle_prompt_payment(&cb),
            Err(RecordContractError::LegalHoldActive { .. })
        ));
        assert_eq!(proj.settled_total_atomic, 0);

        // Duplicate hold_id cannot overwrite
        assert!(matches!(
            proj.place_legal_hold(LegalHold {
                hold_id: "hold-proj-0".into(),
                placed_by: attacker.compressed_pubkey(),
                reason: "overwritten".into(),
                placed_unix: 1_800_000_151,
            }),
            Err(RecordContractError::ImmutableEvidenceConflict(_))
        ));
        assert_eq!(proj.legal_holds()["hold-proj-0"].reason, "freeze-settlement");

        // Cap enforcement (MAX_LEGAL_HOLDS_PER_VAULT = 64) on RecordProject
        for i in 1..MAX_LEGAL_HOLDS_PER_VAULT {
            proj.place_legal_hold(LegalHold {
                hold_id: format!("hold-proj-{i}"),
                placed_by: arbiter.compressed_pubkey(),
                reason: "audit-cap".into(),
                placed_unix: 1_800_000_150 + i as u64,
            })
            .unwrap();
        }
        assert!(matches!(
            proj.place_legal_hold(LegalHold {
                hold_id: "hold-proj-overflow".into(),
                placed_by: arbiter.compressed_pubkey(),
                reason: "over-cap".into(),
                placed_unix: 1_800_000_999,
            }),
            Err(RecordContractError::InvalidInput(_))
        ));

        // Legal hold on settled project blocks apply_return_credit
        let mut proj_ret = make_accepted_project(&contractor, &buyer, None);
        let op2 = outpoint(0x52, 0);
        proj_ret
            .submit_payment_funding(
                PaymentLane::Owner,
                31,
                1_000_000_000,
                20_000_000,
                op2.clone(),
                1_800_000_100,
            )
            .unwrap();
        let cb2 = SignedPaymentCallback {
            callback_id: "cb-ret-hold".into(),
            project_id: "proj-neg-001".into(),
            lane: PaymentLane::Owner,
            property_id: 31,
            amount_atomic: 1_000_000_000,
            fee_amount_atomic: 20_000_000,
            payee_pubkey: contractor.compressed_pubkey(),
            funding_outpoint: op2,
            settled_unix: 1_800_000_200,
            signer_pubkey: [0u8; 33],
            signature_der: Vec::new(),
        }
        .sign(&buyer);
        proj_ret.settle_prompt_payment(&cb2).unwrap();
        proj_ret
            .place_legal_hold(LegalHold {
                hold_id: "hold-ret-1".into(),
                placed_by: arbiter.compressed_pubkey(),
                reason: "freeze-clawback".into(),
                placed_unix: 1_800_000_250,
            })
            .unwrap();
        assert!(matches!(
            proj_ret.apply_return_credit("ret-blocked", 31, 100_000_000, 1_800_000_251),
            Err(RecordContractError::LegalHoldActive { .. })
        ));
        assert_eq!(proj_ret.refunded_total_atomic, 0);
    }

    #[test]
    fn canonical_chain_hash_matches_python_cross_language_vector() {
        let digest = [0x11u8; 32];
        let h0 = compute_evidence_chain_hash_hex(
            0,
            RECORD_CHAIN_GENESIS_HEX,
            "quote-created",
            "quote/v1",
            &digest,
            1_800_000_000,
        )
        .unwrap();
        let h1 = compute_evidence_chain_hash_hex(
            1,
            &h0,
            "cb-owner-01",
            "payment_callback/v1",
            &[0x22u8; 32],
            1_800_000_301,
        )
        .unwrap();
        assert_eq!(
            h0,
            "46df35aa1d5b088eab167a1b4d5cec7c99ca22a0eed0cb61eb656ecec82ef658"
        );
        assert_eq!(
            h1,
            "29412b402ccea438bf452a6461cb49fe5ed1c8712e96476c90d87cf50567699e"
        );
    }
}
