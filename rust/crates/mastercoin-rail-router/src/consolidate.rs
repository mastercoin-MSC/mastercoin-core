//! Deterministic multi-wallet consolidation planner and execution tracker.
//!
//! This module **plans and tracks**. It does not sign, broadcast, wrap, or
//! custody funds. Callers supply holdings and quotes. A same-rail move is
//! marked done only on confirmed transfer evidence. A convert leg cannot be
//! marked done: this crate has no real settlement proof. `SettlementIntent` is
//! an in-memory state machine, not an on-chain verification path.
//!
//! Same-rail Mastercoin properties are ordered ahead of the BTC that pays
//! their fees, matching the Send-All-before-BTC-sweep rule used by wallet
//! rollover.

use std::collections::BTreeSet;

use crate::error::RouterError;
use crate::hash::{ct_eq_32, sha256};
use crate::policy::{PolicyEngine, RoutingDecision, SettlementMode};
use crate::rail::{is_custodial_wrapped_symbol, AssetId, Rail, RailAddress};
use crate::rfq::{QuoteRequest, SolverQuote};
use crate::settlement::{SettlementIntent, SettlementState};

/// Maximum opaque wallet-id length.
pub const MAX_WALLET_ID_LEN: usize = 128;
/// Maximum holdings accepted in one plan.
pub const MAX_HOLDINGS: usize = 256;
/// Maximum quotes accepted in one plan.
pub const MAX_QUOTES: usize = 512;
/// Property ID 1 is MSC.
pub const MSC_PROPERTY_ID: u32 = 1;

const PLAN_DOMAIN: &[u8] = b"Mastercoin:RailRouter:consolidate-plan:v1";
const EVIDENCE_DOMAIN: &[u8] = b"Mastercoin:RailRouter:consolidate-evidence:v1";

/// Network a holding or destination lives on. Cross-network legs are rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Network {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Mainnet => 1,
            Self::Testnet => 2,
            Self::Signet => 3,
            Self::Regtest => 4,
        }
    }
}

/// Whether the planner may spend a holding or must wait for an external signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HoldingAccess {
    Spendable,
    WatchOnly,
}

impl HoldingAccess {
    fn tag(self) -> u8 {
        match self {
            Self::Spendable => 1,
            Self::WatchOnly => 2,
        }
    }
}

/// One observed balance. `wallet_id` is opaque; never a seed or key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holding {
    pub wallet_id: String,
    pub rail: Rail,
    pub network: Network,
    pub asset: AssetId,
    pub amount: u128,
    pub access: HoldingAccess,
    pub frozen: bool,
    /// Mastercoin property id when this holding is an L1 property.
    /// Property ID 1 is MSC. Shielded USD uses a caller-supplied id.
    pub property_id: Option<u32>,
    /// Fee to move this holding, denominated in the holding's own units.
    pub move_fee: u128,
}

/// User-owned consolidation destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationTarget {
    pub rail: Rail,
    pub network: Network,
    pub asset: AssetId,
    pub destination: RailAddress,
    pub owner_id: [u8; 32],
    /// Wallet id that already holds the target, if the caller knows it.
    pub destination_wallet_id: Option<String>,
    /// Caller-supplied property id when the target is a Mastercoin property
    /// (including shielded USD). Property ID 1 is MSC.
    pub property_id: Option<u32>,
}

/// Addresses bound to one owner. Destinations outside this set are rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DestinationBinding {
    pub owner_id: [u8; 32],
    pub addresses: Vec<RailAddress>,
}

/// Plan-wide limits. Integer units only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationLimits {
    pub min_received: u128,
    pub max_total_fee: u128,
    pub max_slippage_bps: u32,
    pub expiry_unix: u64,
    pub dust_threshold: u128,
    pub now_unix: u64,
}

/// RFQ quote bound to a source asset, destination, and network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationQuote {
    pub request: QuoteRequest,
    pub quote: SolverQuote,
    pub network: Network,
    /// If non-empty, this quote may only spend that wallet's holding.
    pub source_wallet_id: String,
    /// Mastercoin property spent by this quote. MSC is property ID 1.
    /// Must match the holding. `None` is only valid for non-property rails.
    pub source_property_id: Option<u32>,
    /// Mid / reference output used for slippage. Must be >= quoted output.
    pub reference_output: u128,
}

/// Target-unit fee derived from the quote, not declared by the caller.
///
/// The source fee is [`crate::rail::fee_amount`] (`ceil(input * fee_bps / 10_000)`).
/// It is converted at the quote rate `output / input` and rounded up.
/// `fee_bps == 0` yields `0`.
pub fn quote_target_fee(quote: &SolverQuote) -> Result<u128, RouterError> {
    if quote.input_amount == 0 {
        return Err(RouterError::InvalidAmount {
            reason: "input_amount must be > 0".to_string(),
        });
    }
    let source_fee = crate::rail::fee_amount(quote.input_amount, quote.fee_bps)?;
    if source_fee == 0 {
        return Ok(0);
    }
    let scaled = source_fee
        .checked_mul(quote.output_amount)
        .ok_or(RouterError::Overflow)?;
    let whole = scaled / quote.input_amount;
    if scaled % quote.input_amount == 0 {
        Ok(whole)
    } else {
        whole.checked_add(1).ok_or(RouterError::Overflow)
    }
}

/// Why a holding was left in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SkipReason {
    Dust,
    NoRoute,
    FeeExceedsValue,
    Frozen,
}

impl SkipReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dust => "dust",
            Self::NoRoute => "no-route",
            Self::FeeExceedsValue => "fee-exceeds-value",
            Self::Frozen => "frozen",
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Dust => 1,
            Self::NoRoute => 2,
            Self::FeeExceedsValue => 3,
            Self::Frozen => 4,
        }
    }
}

/// Action chosen for one holding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LegAction {
    Keep,
    Move {
        fee: u128,
        expected_received: u128,
    },
    Convert {
        quote_id: [u8; 32],
        expected_received: u128,
        fee: u128,
        settlement_mode: SettlementMode,
    },
    NeedsExternalSignature {
        intended: Box<LegAction>,
    },
    Skip {
        reason: SkipReason,
    },
}

impl LegAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Move { .. } => "move",
            Self::Convert { .. } => "convert",
            Self::NeedsExternalSignature { .. } => "needs-external-signature",
            Self::Skip { .. } => "skip",
        }
    }

    fn expected_received(&self) -> u128 {
        match self {
            Self::Keep => 0,
            Self::Move {
                expected_received, ..
            } => *expected_received,
            Self::Convert {
                expected_received, ..
            } => *expected_received,
            Self::NeedsExternalSignature { intended } => intended.expected_received(),
            Self::Skip { .. } => 0,
        }
    }

    fn fee(&self) -> u128 {
        match self {
            Self::Keep | Self::Skip { .. } => 0,
            Self::Move { fee, .. } => *fee,
            Self::Convert { fee, .. } => *fee,
            Self::NeedsExternalSignature { intended } => intended.fee(),
        }
    }
}

/// One ordered plan leg, one per input holding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationLeg {
    pub index: u32,
    pub wallet_id: String,
    pub rail: Rail,
    pub network: Network,
    pub asset: AssetId,
    pub amount: u128,
    pub access: HoldingAccess,
    pub property_id: Option<u32>,
    pub action: LegAction,
}

/// Ordered plan the user approves by `plan_hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationPlan {
    pub plan_hash: [u8; 32],
    pub owner_id: [u8; 32],
    pub target: ConsolidationTarget,
    pub limits: ConsolidationLimits,
    pub legs: Vec<ConsolidationLeg>,
    pub total_expected_received: u128,
    pub total_fee: u128,
}

/// Inputs to [`plan_consolidation`].
pub struct PlanRequest<'a> {
    pub holdings: &'a [Holding],
    pub target: &'a ConsolidationTarget,
    pub quotes: &'a [ConsolidationQuote],
    pub limits: &'a ConsolidationLimits,
    pub binding: &'a DestinationBinding,
    pub policy: Option<&'a PolicyEngine>,
    pub trustless_only: bool,
}

/// Evidence a caller obtained from a real settlement or same-rail transfer.
/// The tracker never invents this.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LegEvidence {
    /// Convert evidence. This crate has no real settlement proof, so a
    /// caller-assembled intent cannot mark a convert leg done.
    Settlement {
        intent: Box<SettlementIntent>,
        delivered_amount: u128,
        preimage: Vec<u8>,
    },
    /// Same-rail move: caller-observed delivery to the bound destination.
    SameRailTransfer {
        txid: [u8; 32],
        delivered_amount: u128,
        destination: RailAddress,
        confirmations: u32,
    },
}

/// Per-leg execution state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LegExecState {
    Pending,
    Done { evidence_hash: [u8; 32] },
    Failed { reason: String },
    Skipped,
    Kept,
}

/// Partial or complete tracking snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialResult {
    pub plan_hash: [u8; 32],
    pub completed: Vec<u32>,
    pub failed: Vec<u32>,
    pub pending: Vec<u32>,
    pub skipped: Vec<u32>,
    pub kept: Vec<u32>,
}

/// Idempotent, resumable per-leg tracker. Does not execute anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanExecution {
    plan_hash: [u8; 32],
    states: Vec<LegExecState>,
    used_txids: BTreeSet<[u8; 32]>,
}

/// Build a deterministic consolidation plan. Fail closed on security faults.
pub fn plan_consolidation(req: &PlanRequest<'_>) -> Result<ConsolidationPlan, RouterError> {
    validate_limits(req.limits)?;
    if let Some(policy) = req.policy {
        if policy.trustless_only && !req.trustless_only {
            return Err(RouterError::PolicyRejected {
                reason: "policy trustless_only requires plan trustless_only".to_string(),
            });
        }
    }
    validate_binding(req.binding, req.trustless_only)?;
    validate_target(req.target, req.binding, req.trustless_only)?;
    if req.holdings.is_empty() {
        return Err(RouterError::BoundsViolation {
            reason: "consolidation requires at least one holding".to_string(),
        });
    }
    if req.holdings.len() > MAX_HOLDINGS {
        return Err(RouterError::BoundsViolation {
            reason: "too many holdings".to_string(),
        });
    }
    if req.quotes.len() > MAX_QUOTES {
        return Err(RouterError::BoundsViolation {
            reason: "too many quotes".to_string(),
        });
    }

    let mut normalized_holdings = Vec::with_capacity(req.holdings.len());
    for holding in req.holdings {
        normalized_holdings.push(normalize_holding(holding)?);
    }
    let mut normalized_target = req.target.clone();
    normalized_target.asset.symbol = canonical_symbol(&normalized_target.asset.symbol)?;
    normalized_target.property_id =
        canonical_property_id(&normalized_target.asset, normalized_target.property_id)?;
    require_property_id(
        &normalized_target.rail,
        &normalized_target.asset,
        normalized_target.property_id,
    )?;
    validate_destination_network(&normalized_target.destination, normalized_target.network)?;

    let mut normalized_quotes = Vec::with_capacity(req.quotes.len());
    for quote in req.quotes {
        normalized_quotes.push(normalize_quote(quote)?);
    }

    let mut seen_holdings = BTreeSet::new();
    for holding in &normalized_holdings {
        validate_holding(holding, &normalized_target, req.trustless_only)?;
        let key = holding_key(holding);
        if !seen_holdings.insert(key) {
            return Err(RouterError::ReplayDetected {
                kind: "duplicate holding".to_string(),
            });
        }
    }

    let mut seen_quotes = BTreeSet::new();
    let mut seen_nonces = BTreeSet::new();
    for quote in &normalized_quotes {
        validate_consolidation_quote(quote, &normalized_target, req.limits, req.trustless_only)?;
        if !seen_quotes.insert(quote.quote.quote_id) {
            return Err(RouterError::ReplayDetected {
                kind: "duplicate quote".to_string(),
            });
        }
        if !seen_nonces.insert(quote.quote.nonce) {
            return Err(RouterError::ReplayDetected {
                kind: "duplicate quote nonce".to_string(),
            });
        }
    }

    let norm_req = PlanRequest {
        holdings: &normalized_holdings,
        target: &normalized_target,
        quotes: &normalized_quotes,
        limits: req.limits,
        binding: req.binding,
        policy: req.policy,
        trustless_only: req.trustless_only,
    };

    let mut order: Vec<usize> = (0..req.holdings.len()).collect();
    order.sort_by(|&a, &b| holding_order(&normalized_holdings[a], &normalized_holdings[b]));

    let mut used_quotes = BTreeSet::new();
    let mut used_sources = BTreeSet::new();
    let mut legs = Vec::with_capacity(order.len());
    let mut total_fee = 0u128;
    let mut total_expected = 0u128;

    for (leg_index, holding_idx) in order.into_iter().enumerate() {
        let holding = &normalized_holdings[holding_idx];
        let source_key = holding_key(holding);
        if !used_sources.insert(source_key) {
            return Err(RouterError::ReplayDetected {
                kind: "double use of source amount".to_string(),
            });
        }

        let mut action = classify_holding(holding, &norm_req, &used_quotes)?;
        if let Some(quote_id) = convert_quote_id(&action) {
            if !used_quotes.insert(quote_id) {
                return Err(RouterError::ReplayDetected {
                    kind: "double use of quote".to_string(),
                });
            }
        }

        if holding.access == HoldingAccess::WatchOnly {
            action = match action {
                LegAction::Keep | LegAction::Skip { .. } => action,
                other => LegAction::NeedsExternalSignature {
                    intended: Box::new(other),
                },
            };
        }

        if !matches!(action, LegAction::Skip { .. } | LegAction::Keep) {
            let received = action.expected_received();
            if received < req.limits.min_received {
                return Err(RouterError::BoundsViolation {
                    reason: "leg output below min_received".to_string(),
                });
            }
        }

        total_fee = total_fee
            .checked_add(action.fee())
            .ok_or(RouterError::Overflow)?;
        if matches!(action, LegAction::Keep) {
            total_expected = total_expected
                .checked_add(holding.amount)
                .ok_or(RouterError::Overflow)?;
        } else if !matches!(action, LegAction::Skip { .. }) {
            total_expected = total_expected
                .checked_add(action.expected_received())
                .ok_or(RouterError::Overflow)?;
        }

        legs.push(ConsolidationLeg {
            index: u32::try_from(leg_index).map_err(|_| RouterError::Overflow)?,
            wallet_id: holding.wallet_id.clone(),
            rail: holding.rail.clone(),
            network: holding.network,
            asset: holding.asset.clone(),
            amount: holding.amount,
            access: holding.access,
            property_id: holding.property_id,
            action,
        });
    }

    if total_fee > req.limits.max_total_fee {
        return Err(RouterError::BoundsViolation {
            reason: "plan total fee exceeds max_total_fee".to_string(),
        });
    }

    let mut plan = ConsolidationPlan {
        plan_hash: [0u8; 32],
        owner_id: normalized_target.owner_id,
        target: normalized_target,
        limits: req.limits.clone(),
        legs,
        total_expected_received: total_expected,
        total_fee,
    };
    plan.plan_hash = compute_plan_hash(&plan);
    Ok(plan)
}

impl PlanExecution {
    /// Start tracking `plan`. Keep/skip legs complete immediately; others wait
    /// for verified evidence. This does not execute any transfer.
    pub fn start(plan: &ConsolidationPlan) -> Result<Self, RouterError> {
        if plan.legs.is_empty() {
            return Err(RouterError::BoundsViolation {
                reason: "cannot track an empty plan".to_string(),
            });
        }
        let expected = compute_plan_hash(plan);
        if !ct_eq_32(&expected, &plan.plan_hash) {
            return Err(RouterError::ProofMismatch);
        }
        let mut states = Vec::with_capacity(plan.legs.len());
        for leg in &plan.legs {
            states.push(match &leg.action {
                LegAction::Keep => LegExecState::Kept,
                LegAction::Skip { .. } => LegExecState::Skipped,
                _ => LegExecState::Pending,
            });
        }
        Ok(Self {
            plan_hash: plan.plan_hash,
            states,
            used_txids: BTreeSet::new(),
        })
    }

    /// Restore a tracker from a previously recorded snapshot.
    /// `Done` is accepted only when the matching evidence re-verifies.
    pub fn resume(
        plan: &ConsolidationPlan,
        states: Vec<LegExecState>,
        evidence: &[(u32, LegEvidence)],
        now_unix: u64,
    ) -> Result<Self, RouterError> {
        let mut started = Self::start(plan)?;
        if states.len() != started.states.len() {
            return Err(RouterError::BoundsViolation {
                reason: "resume state length mismatch".to_string(),
            });
        }
        for (i, state) in states.iter().enumerate() {
            match (&plan.legs[i].action, state) {
                (LegAction::Keep, LegExecState::Kept) => {}
                (LegAction::Skip { .. }, LegExecState::Skipped) => {}
                (LegAction::Keep, _) | (LegAction::Skip { .. }, _) => {
                    return Err(RouterError::PolicyRejected {
                        reason: "keep/skip legs cannot change state".to_string(),
                    });
                }
                (_, LegExecState::Kept | LegExecState::Skipped) => {
                    return Err(RouterError::PolicyRejected {
                        reason: "action leg cannot be marked keep/skip".to_string(),
                    });
                }
                (_, LegExecState::Done { evidence_hash }) => {
                    let found = evidence.iter().find(|(idx, _)| *idx == plan.legs[i].index);
                    let Some((_, ev)) = found else {
                        return Err(RouterError::PolicyRejected {
                            reason: "resume Done requires verified evidence".to_string(),
                        });
                    };
                    started.record_evidence(plan, plan.legs[i].index, ev, now_unix)?;
                    match &started.states[i] {
                        LegExecState::Done {
                            evidence_hash: got, ..
                        } if ct_eq_32(got, evidence_hash) => {}
                        _ => return Err(RouterError::ProofMismatch),
                    }
                }
                (_, LegExecState::Pending | LegExecState::Failed { .. }) => {
                    started.states[i] = state.clone();
                }
            }
        }
        Ok(started)
    }

    pub fn plan_hash(&self) -> [u8; 32] {
        self.plan_hash
    }

    pub fn states(&self) -> &[LegExecState] {
        &self.states
    }

    /// Record verified evidence for `leg_index`. Idempotent on the same evidence.
    /// Failed or completed legs are left intact.
    pub fn record_evidence(
        &mut self,
        plan: &ConsolidationPlan,
        leg_index: u32,
        evidence: &LegEvidence,
        now_unix: u64,
    ) -> Result<(), RouterError> {
        self.require_plan(plan)?;
        if now_unix >= plan.limits.expiry_unix {
            return Err(RouterError::QuoteExpired);
        }
        let idx = leg_index as usize;
        let leg = plan.legs.get(idx).ok_or(RouterError::BoundsViolation {
            reason: "unknown leg index".to_string(),
        })?;
        if leg.index != leg_index {
            return Err(RouterError::PolicyRejected {
                reason: "leg index mismatch".to_string(),
            });
        }
        let evidence_hash = hash_evidence(plan.plan_hash, leg_index, evidence);
        match &self.states[idx] {
            LegExecState::Done {
                evidence_hash: prev,
            } => {
                if ct_eq_32(prev, &evidence_hash) {
                    return Ok(());
                }
                return Err(RouterError::ReplayDetected {
                    kind: "leg already completed with different evidence".to_string(),
                });
            }
            LegExecState::Failed { .. } => {
                return Err(RouterError::PolicyRejected {
                    reason: "failed leg cannot be marked done".to_string(),
                });
            }
            LegExecState::Kept | LegExecState::Skipped => {
                return Err(RouterError::PolicyRejected {
                    reason: "keep/skip legs take no settlement evidence".to_string(),
                });
            }
            LegExecState::Pending => {}
        }

        verify_evidence(plan, leg, evidence)?;
        if let Some(txid) = evidence_txid(evidence) {
            if !self.used_txids.insert(txid) {
                return Err(RouterError::ReplayDetected {
                    kind: "txid already completed another leg".to_string(),
                });
            }
        }
        self.states[idx] = LegExecState::Done { evidence_hash };
        Ok(())
    }

    /// Mark a pending leg failed. Completed legs stay completed.
    pub fn fail_leg(
        &mut self,
        plan: &ConsolidationPlan,
        leg_index: u32,
        reason: impl Into<String>,
    ) -> Result<PartialResult, RouterError> {
        self.require_plan(plan)?;
        let idx = leg_index as usize;
        if idx >= self.states.len() {
            return Err(RouterError::BoundsViolation {
                reason: "unknown leg index".to_string(),
            });
        }
        match &self.states[idx] {
            LegExecState::Pending => {
                self.states[idx] = LegExecState::Failed {
                    reason: reason.into(),
                };
            }
            LegExecState::Failed { .. } => {}
            LegExecState::Done { .. } => {
                return Err(RouterError::PolicyRejected {
                    reason: "completed leg cannot be failed".to_string(),
                });
            }
            LegExecState::Kept | LegExecState::Skipped => {
                return Err(RouterError::PolicyRejected {
                    reason: "keep/skip legs cannot fail".to_string(),
                });
            }
        }
        Ok(self.partial_result())
    }

    pub fn partial_result(&self) -> PartialResult {
        let mut completed = Vec::new();
        let mut failed = Vec::new();
        let mut pending = Vec::new();
        let mut skipped = Vec::new();
        let mut kept = Vec::new();
        for (i, state) in self.states.iter().enumerate() {
            let idx = i as u32;
            match state {
                LegExecState::Done { .. } => completed.push(idx),
                LegExecState::Failed { .. } => failed.push(idx),
                LegExecState::Pending => pending.push(idx),
                LegExecState::Skipped => skipped.push(idx),
                LegExecState::Kept => kept.push(idx),
            }
        }
        PartialResult {
            plan_hash: self.plan_hash,
            completed,
            failed,
            pending,
            skipped,
            kept,
        }
    }

    fn require_plan(&self, plan: &ConsolidationPlan) -> Result<(), RouterError> {
        if !ct_eq_32(&self.plan_hash, &plan.plan_hash) {
            return Err(RouterError::ProofMismatch);
        }
        let expected = compute_plan_hash(plan);
        if !ct_eq_32(&expected, &plan.plan_hash) {
            return Err(RouterError::ProofMismatch);
        }
        Ok(())
    }
}

fn classify_holding(
    holding: &Holding,
    req: &PlanRequest<'_>,
    used_quotes: &BTreeSet<[u8; 32]>,
) -> Result<LegAction, RouterError> {
    if holding.frozen {
        return Ok(LegAction::Skip {
            reason: SkipReason::Frozen,
        });
    }
    if holding.amount == 0 || holding.amount < req.limits.dust_threshold {
        return Ok(LegAction::Skip {
            reason: SkipReason::Dust,
        });
    }

    let same_target = holding.rail == req.target.rail
        && holding.asset == req.target.asset
        && holding.network == req.target.network
        && holding.property_id == req.target.property_id;

    if same_target {
        let already_there = req
            .target
            .destination_wallet_id
            .as_ref()
            .map(|id| id == &holding.wallet_id)
            .unwrap_or(false);
        if already_there {
            return Ok(LegAction::Keep);
        }
        if holding.move_fee >= holding.amount {
            return Ok(LegAction::Skip {
                reason: SkipReason::FeeExceedsValue,
            });
        }
        let expected = holding
            .amount
            .checked_sub(holding.move_fee)
            .ok_or(RouterError::Overflow)?;
        return Ok(LegAction::Move {
            fee: holding.move_fee,
            expected_received: expected,
        });
    }

    match select_route(holding, req, used_quotes)? {
        Some(quote) => {
            let fee = quote_target_fee(&quote.quote)?;
            if fee >= quote.quote.output_amount {
                return Ok(LegAction::Skip {
                    reason: SkipReason::FeeExceedsValue,
                });
            }
            let net = quote
                .quote
                .output_amount
                .checked_sub(fee)
                .ok_or(RouterError::Overflow)?;
            Ok(LegAction::Convert {
                quote_id: quote.quote.quote_id,
                expected_received: net,
                fee,
                settlement_mode: quote.quote.settlement_mode,
            })
        }
        None => Ok(LegAction::Skip {
            reason: SkipReason::NoRoute,
        }),
    }
}

fn select_route<'a>(
    holding: &Holding,
    req: &'a PlanRequest<'_>,
    used_quotes: &BTreeSet<[u8; 32]>,
) -> Result<Option<&'a ConsolidationQuote>, RouterError> {
    if let Some(policy) = req.policy {
        let outbound = crate::policy::OutboundRequest {
            source_rail: holding.rail.clone(),
            source_asset: holding.asset.clone(),
            source_amount: holding.amount,
            target_rail: req.target.rail.clone(),
            target_asset: req.target.asset.clone(),
            exact_output: req.limits.min_received.max(1),
            preferred_mode: None,
            now_unix: req.limits.now_unix,
        };
        let decision = policy.evaluate_outbound(&outbound);
        let (max_fee_bps, max_quote_ttl_secs, allowed_modes) = match decision {
            RoutingDecision::RequestQuotes {
                max_fee_bps,
                max_quote_ttl_secs,
                allowed_modes,
                ..
            } => (
                Some(max_fee_bps),
                Some(max_quote_ttl_secs),
                Some(allowed_modes),
            ),
            RoutingDecision::Reject { .. } => return Ok(None),
            _ => return Ok(None),
        };
        return select_route_filtered(
            holding,
            req,
            used_quotes,
            max_fee_bps,
            max_quote_ttl_secs,
            allowed_modes.as_deref(),
        );
    }

    select_route_filtered(holding, req, used_quotes, None, None, None)
}

fn select_route_filtered<'a>(
    holding: &Holding,
    req: &'a PlanRequest<'_>,
    used_quotes: &BTreeSet<[u8; 32]>,
    max_fee_bps: Option<u32>,
    max_quote_ttl_secs: Option<u64>,
    allowed_modes: Option<&[SettlementMode]>,
) -> Result<Option<&'a ConsolidationQuote>, RouterError> {
    let mut eligible = Vec::new();
    let mut below_min: Option<&ConsolidationQuote> = None;
    let mut fee_consumed: Option<&ConsolidationQuote> = None;
    for quote in req.quotes {
        if !quote_passes_route_filters(
            quote,
            holding,
            req,
            used_quotes,
            max_fee_bps,
            max_quote_ttl_secs,
            allowed_modes,
        )? {
            continue;
        }
        if slippage_bps(quote, quote.reference_output)? > req.limits.max_slippage_bps {
            continue;
        }
        match quote_net_received(quote)? {
            Some(net) if net >= req.limits.min_received => eligible.push(quote),
            Some(_) => {
                below_min = Some(match below_min {
                    None => quote,
                    Some(cur) => better_consolidation_quote(cur, quote)?,
                });
            }
            None => {
                fee_consumed = Some(quote);
            }
        }
    }

    if eligible.is_empty() {
        // Preserve the existing single-quote outcomes: a shortfall still
        // fails the plan, and a fee that consumes the output still skips.
        // These quotes never set the slippage baseline for a viable quote.
        if let Some(quote) = below_min {
            return Ok(Some(quote));
        }
        return Ok(fee_consumed);
    }

    let mut baseline = 0u128;
    for quote in &eligible {
        if quote.reference_output > baseline {
            baseline = quote.reference_output;
        }
    }

    let mut best: Option<&ConsolidationQuote> = None;
    for quote in eligible {
        if slippage_bps(quote, baseline)? > req.limits.max_slippage_bps {
            continue;
        }
        best = Some(match best {
            None => quote,
            Some(cur) => better_consolidation_quote(cur, quote)?,
        });
    }
    Ok(best)
}

fn quote_passes_route_filters(
    quote: &ConsolidationQuote,
    holding: &Holding,
    req: &PlanRequest<'_>,
    used_quotes: &BTreeSet<[u8; 32]>,
    max_fee_bps: Option<u32>,
    max_quote_ttl_secs: Option<u64>,
    allowed_modes: Option<&[SettlementMode]>,
) -> Result<bool, RouterError> {
    if used_quotes.contains(&quote.quote.quote_id) {
        return Ok(false);
    }
    if !quote_matches_holding(quote, holding, req.target) {
        return Ok(false);
    }
    if quote.quote.input_amount != holding.amount {
        return Ok(false);
    }
    if quote
        .quote
        .validate_against(&quote.request, req.limits.now_unix)
        .is_err()
    {
        return Ok(false);
    }
    if let Some(max_fee) = max_fee_bps {
        if quote.quote.fee_bps > max_fee {
            return Ok(false);
        }
    }
    if let Some(max_ttl) = max_quote_ttl_secs {
        let ttl = quote
            .quote
            .expires_at
            .checked_sub(quote.quote.created_at)
            .ok_or(RouterError::Overflow)?;
        if ttl > max_ttl {
            return Ok(false);
        }
    }
    if let Some(modes) = allowed_modes {
        if !modes.contains(&quote.quote.settlement_mode) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn convert_quote_id(action: &LegAction) -> Option<[u8; 32]> {
    match action {
        LegAction::Convert { quote_id, .. } => Some(*quote_id),
        LegAction::NeedsExternalSignature { intended } => convert_quote_id(intended),
        _ => None,
    }
}

fn quote_matches_holding(
    quote: &ConsolidationQuote,
    holding: &Holding,
    target: &ConsolidationTarget,
) -> bool {
    if quote.network != holding.network || quote.network != target.network {
        return false;
    }
    if !same_canonical_asset(&quote.request.source_asset, &holding.asset)
        || !same_canonical_asset(&quote.request.target_asset, &target.asset)
    {
        return false;
    }
    if quote.source_property_id != holding.property_id {
        return false;
    }
    if quote.request.destination != target.destination {
        return false;
    }
    if !quote.source_wallet_id.is_empty() && quote.source_wallet_id != holding.wallet_id {
        return false;
    }
    true
}

/// Net target units after the derived fee. `None` means the fee consumes the output.
fn quote_net_received(quote: &ConsolidationQuote) -> Result<Option<u128>, RouterError> {
    let fee = quote_target_fee(&quote.quote)?;
    if fee >= quote.quote.output_amount {
        return Ok(None);
    }
    Ok(Some(
        quote
            .quote
            .output_amount
            .checked_sub(fee)
            .ok_or(RouterError::Overflow)?,
    ))
}

fn better_consolidation_quote<'a>(
    a: &'a ConsolidationQuote,
    b: &'a ConsolidationQuote,
) -> Result<&'a ConsolidationQuote, RouterError> {
    let a_net = quote_net_received(a)?.unwrap_or(0);
    let b_net = quote_net_received(b)?.unwrap_or(0);
    Ok(match a_net.cmp(&b_net) {
        core::cmp::Ordering::Greater => a,
        core::cmp::Ordering::Less => b,
        core::cmp::Ordering::Equal => {
            let a_fee = quote_target_fee(&a.quote)?;
            let b_fee = quote_target_fee(&b.quote)?;
            match a_fee.cmp(&b_fee) {
                core::cmp::Ordering::Less => a,
                core::cmp::Ordering::Greater => b,
                core::cmp::Ordering::Equal => match a.quote.input_amount.cmp(&b.quote.input_amount)
                {
                    core::cmp::Ordering::Less => a,
                    core::cmp::Ordering::Greater => b,
                    core::cmp::Ordering::Equal => {
                        if a.quote.quote_id <= b.quote.quote_id {
                            a
                        } else {
                            b
                        }
                    }
                },
            }
        }
    })
}

/// Slippage in bps of gross quote output against `reference_output`.
/// Uses ceiling division so a shortfall below one bp still counts.
/// Callers pass the highest `reference_output` among quotes for the same holding
/// so one quote cannot lower its own baseline.
fn slippage_bps(quote: &ConsolidationQuote, reference_output: u128) -> Result<u32, RouterError> {
    if reference_output == 0 {
        return Err(RouterError::InvalidAmount {
            reason: "reference_output must be > 0".to_string(),
        });
    }
    if quote.quote.output_amount > reference_output {
        return Ok(0);
    }
    let delta = reference_output
        .checked_sub(quote.quote.output_amount)
        .ok_or(RouterError::Overflow)?;
    let scaled = delta.checked_mul(10_000).ok_or(RouterError::Overflow)?;
    let whole = scaled / reference_output;
    let bps = if scaled % reference_output == 0 {
        whole
    } else {
        whole.checked_add(1).ok_or(RouterError::Overflow)?
    };
    u32::try_from(bps).map_err(|_| RouterError::Overflow)
}

fn validate_limits(limits: &ConsolidationLimits) -> Result<(), RouterError> {
    if limits.expiry_unix == 0 || limits.now_unix >= limits.expiry_unix {
        return Err(RouterError::QuoteExpired);
    }
    if limits.max_slippage_bps > 10_000 {
        return Err(RouterError::BoundsViolation {
            reason: "max_slippage_bps exceeds 10000".to_string(),
        });
    }
    Ok(())
}

fn validate_binding(binding: &DestinationBinding, trustless_only: bool) -> Result<(), RouterError> {
    if binding.addresses.is_empty() {
        return Err(RouterError::PolicyRejected {
            reason: "destination binding is empty".to_string(),
        });
    }
    if binding.owner_id == [0u8; 32] {
        return Err(RouterError::PolicyRejected {
            reason: "owner_id must be bound".to_string(),
        });
    }
    for addr in &binding.addresses {
        addr.validate(trustless_only)?;
    }
    Ok(())
}

fn validate_target(
    target: &ConsolidationTarget,
    binding: &DestinationBinding,
    trustless_only: bool,
) -> Result<(), RouterError> {
    target.asset.validate(trustless_only)?;
    target.destination.validate(trustless_only)?;
    validate_destination_network(&target.destination, target.network)?;
    if target.asset.rail != target.rail || target.destination.rail != target.rail {
        return Err(RouterError::PolicyRejected {
            reason: "target rail, asset, and destination must match".to_string(),
        });
    }
    if target.owner_id != binding.owner_id {
        return Err(RouterError::PolicyRejected {
            reason: "target owner_id is not bound to the user".to_string(),
        });
    }
    if !binding
        .addresses
        .iter()
        .any(|addr| addr == &target.destination)
    {
        return Err(RouterError::PolicyRejected {
            reason: "destination is not bound to the user".to_string(),
        });
    }
    if is_custodial_wrapped_symbol(&target.asset.symbol) {
        return Err(RouterError::CustodialWrappedAsset {
            symbol: target.asset.symbol.clone(),
        });
    }
    validate_property_binding(target.property_id, &target.asset)?;
    require_property_id(&target.rail, &target.asset, target.property_id)?;
    if let Some(id) = &target.destination_wallet_id {
        validate_wallet_id(id)?;
    }
    Ok(())
}

fn validate_holding(
    holding: &Holding,
    target: &ConsolidationTarget,
    trustless_only: bool,
) -> Result<(), RouterError> {
    validate_wallet_id(&holding.wallet_id)?;
    holding.asset.validate(trustless_only)?;
    if is_custodial_wrapped_symbol(&holding.asset.symbol) {
        return Err(RouterError::CustodialWrappedAsset {
            symbol: holding.asset.symbol.clone(),
        });
    }
    if holding.asset.rail != holding.rail {
        return Err(RouterError::PolicyRejected {
            reason: "holding asset rail mismatch".to_string(),
        });
    }
    if holding.network != target.network {
        return Err(RouterError::PolicyRejected {
            reason: "cross-network consolidation leg rejected".to_string(),
        });
    }
    if holding.amount == u128::MAX {
        return Err(RouterError::Overflow);
    }
    validate_property_binding(holding.property_id, &holding.asset)?;
    Ok(())
}

fn canonical_property_id(
    asset: &AssetId,
    property_id: Option<u32>,
) -> Result<Option<u32>, RouterError> {
    if crate::rail::normalize_symbol(&asset.symbol) == "MSC" {
        return match property_id {
            None | Some(MSC_PROPERTY_ID) => Ok(Some(MSC_PROPERTY_ID)),
            Some(_) => Err(RouterError::InvalidAsset {
                reason: "property ID 1 is MSC".to_string(),
            }),
        };
    }
    if property_id == Some(MSC_PROPERTY_ID) {
        return Err(RouterError::InvalidAsset {
            reason: "property ID 1 is MSC".to_string(),
        });
    }
    Ok(property_id)
}

fn canonical_symbol(symbol: &str) -> Result<String, RouterError> {
    let norm = crate::rail::normalize_symbol(symbol);
    if norm.is_empty() {
        return Err(RouterError::InvalidAsset {
            reason: "symbol has no alphanumeric characters".to_string(),
        });
    }
    Ok(norm)
}

fn same_canonical_asset(a: &AssetId, b: &AssetId) -> bool {
    a.rail == b.rail
        && crate::rail::normalize_symbol(&a.symbol) == crate::rail::normalize_symbol(&b.symbol)
}

fn require_property_id(
    rail: &Rail,
    asset: &AssetId,
    property_id: Option<u32>,
) -> Result<(), RouterError> {
    if *rail == Rail::MastercoinShielded
        && crate::rail::normalize_symbol(&asset.symbol) != "MSC"
        && property_id.is_none()
    {
        return Err(RouterError::InvalidAsset {
            reason: "Mastercoin property requires a property_id".to_string(),
        });
    }
    Ok(())
}

fn normalize_holding(holding: &Holding) -> Result<Holding, RouterError> {
    let mut out = holding.clone();
    out.asset.symbol = canonical_symbol(&out.asset.symbol)?;
    out.property_id = canonical_property_id(&out.asset, out.property_id)?;
    require_property_id(&out.rail, &out.asset, out.property_id)?;
    Ok(out)
}

fn normalize_quote(quote: &ConsolidationQuote) -> Result<ConsolidationQuote, RouterError> {
    // Leave QuoteRequest symbols untouched. request_id and quote_id commit to
    // the original bytes, including mixed-case tickers such as USDCx.
    let mut out = quote.clone();
    let mut source = out.request.source_asset.clone();
    source.symbol = canonical_symbol(&source.symbol)?;
    out.source_property_id = canonical_property_id(&source, out.source_property_id)?;
    Ok(out)
}

fn validate_destination_network(addr: &RailAddress, network: Network) -> Result<(), RouterError> {
    match &addr.rail {
        Rail::MastercoinShielded => {
            let expected = match network {
                Network::Mainnet => mastercoin_wire::unified_addr::UnifiedNetwork::Mainnet,
                Network::Testnet => mastercoin_wire::unified_addr::UnifiedNetwork::Testnet,
                Network::Signet => mastercoin_wire::unified_addr::UnifiedNetwork::Signet,
                Network::Regtest => mastercoin_wire::unified_addr::UnifiedNetwork::Regtest,
            };
            mastercoin_wire::unified_addr::decode_unified_address_for(expected, &addr.value)
                .map(|_| ())
                .map_err(|_| RouterError::PolicyRejected {
                    reason: "destination network does not match plan network".to_string(),
                })
        }
        Rail::BitcoinL1 => {
            let parsed = mastercoin_wire::Address::parse(&addr.value).map_err(|_| {
                RouterError::PolicyRejected {
                    reason: "destination network does not match plan network".to_string(),
                }
            })?;
            let ok = matches!(
                (network, parsed.network),
                (Network::Mainnet, mastercoin_wire::address::Network::Mainnet)
                    | (
                        Network::Testnet | Network::Signet,
                        mastercoin_wire::address::Network::Testnet
                    )
                    | (Network::Regtest, mastercoin_wire::address::Network::Regtest)
            );
            if ok {
                Ok(())
            } else {
                Err(RouterError::PolicyRejected {
                    reason: "destination network does not match plan network".to_string(),
                })
            }
        }
        Rail::BitcoinLightning | Rail::Monero => {
            if network == Network::Mainnet {
                Ok(())
            } else {
                Err(RouterError::PolicyRejected {
                    reason: "lightning and monero destinations are mainnet-only".to_string(),
                })
            }
        }
        _ => Ok(()),
    }
}

fn validate_property_binding(property_id: Option<u32>, asset: &AssetId) -> Result<(), RouterError> {
    match property_id {
        None => Ok(()),
        Some(0) => Err(RouterError::InvalidAsset {
            reason: "property_id must be >= 1 (1 = MSC)".to_string(),
        }),
        Some(MSC_PROPERTY_ID) => {
            if crate::rail::normalize_symbol(&asset.symbol) != "MSC" {
                return Err(RouterError::InvalidAsset {
                    reason: "property ID 1 is MSC".to_string(),
                });
            }
            Ok(())
        }
        Some(_) => Ok(()),
    }
}

fn validate_wallet_id(id: &str) -> Result<(), RouterError> {
    if id.is_empty() || id.len() > MAX_WALLET_ID_LEN {
        return Err(RouterError::BoundsViolation {
            reason: "wallet_id length out of range".to_string(),
        });
    }
    if id.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return Err(RouterError::BoundsViolation {
            reason: "wallet_id contains whitespace or control bytes".to_string(),
        });
    }
    let upper = id.to_ascii_uppercase();
    if upper.contains("XPRV")
        || upper.contains("SEED")
        || upper.contains("WIF")
        || upper.contains("PRIVATE")
    {
        return Err(RouterError::PolicyRejected {
            reason: "wallet_id must be opaque; secret material rejected".to_string(),
        });
    }
    Ok(())
}

fn validate_consolidation_quote(
    quote: &ConsolidationQuote,
    target: &ConsolidationTarget,
    limits: &ConsolidationLimits,
    trustless_only: bool,
) -> Result<(), RouterError> {
    if quote.request.trustless_only != trustless_only {
        return Err(RouterError::PolicyRejected {
            reason: "quote trustless_only mismatch".to_string(),
        });
    }
    quote.request.validate()?;
    if quote.network != target.network {
        return Err(RouterError::PolicyRejected {
            reason: "cross-network quote rejected".to_string(),
        });
    }
    if !same_canonical_asset(&quote.request.target_asset, &target.asset)
        || quote.request.destination != target.destination
    {
        return Err(RouterError::PolicyRejected {
            reason: "quote target or destination mismatch".to_string(),
        });
    }
    let mut source = quote.request.source_asset.clone();
    source.symbol = canonical_symbol(&source.symbol)?;
    validate_property_binding(quote.source_property_id, &source)?;
    if quote.quote.request_id != quote.request.request_id {
        return Err(RouterError::PolicyRejected {
            reason: "quote request_id mismatch".to_string(),
        });
    }
    if limits.now_unix < quote.quote.created_at {
        return Err(RouterError::QuoteNotYetValid);
    }
    if limits.now_unix >= quote.quote.expires_at {
        return Err(RouterError::QuoteExpired);
    }
    quote
        .quote
        .validate_against(&quote.request, limits.now_unix)?;
    if quote.reference_output == 0 {
        return Err(RouterError::InvalidAmount {
            reason: "reference_output must be > 0".to_string(),
        });
    }
    if !quote.source_wallet_id.is_empty() {
        validate_wallet_id(&quote.source_wallet_id)?;
    }
    let _ = quote_target_fee(&quote.quote)?;
    let _ = slippage_bps(quote, quote.reference_output)?;
    Ok(())
}

fn holding_key(holding: &Holding) -> (String, u8, u32, Network, String, Option<u32>) {
    (
        holding.wallet_id.clone(),
        holding.rail.tag(),
        holding.rail.custom_id(),
        holding.network,
        holding.asset.symbol.clone(),
        holding.property_id,
    )
}

fn is_mastercoin_property(holding: &Holding) -> bool {
    holding.property_id.is_some()
        || holding.rail == Rail::MastercoinShielded
        || holding.asset.rail == Rail::MastercoinShielded
}

fn is_fee_paying_btc(holding: &Holding) -> bool {
    matches!(holding.rail, Rail::BitcoinL1 | Rail::BitcoinLightning)
        && holding.asset.symbol == "BTC"
        && holding.property_id.is_none()
}

fn holding_order(a: &Holding, b: &Holding) -> core::cmp::Ordering {
    rank(a)
        .cmp(&rank(b))
        .then_with(|| a.wallet_id.cmp(&b.wallet_id))
        .then_with(|| a.rail.cmp(&b.rail))
        .then_with(|| a.asset.symbol.cmp(&b.asset.symbol))
        .then_with(|| a.property_id.cmp(&b.property_id))
        .then_with(|| a.amount.cmp(&b.amount))
}

fn rank(holding: &Holding) -> u8 {
    if is_mastercoin_property(holding) {
        0
    } else if is_fee_paying_btc(holding) {
        2
    } else {
        1
    }
}

fn compute_plan_hash(plan: &ConsolidationPlan) -> [u8; 32] {
    let mut pre = Vec::new();
    pre.extend_from_slice(PLAN_DOMAIN);
    pre.extend_from_slice(&plan.owner_id);
    encode_target(&mut pre, &plan.target);
    encode_limits(&mut pre, &plan.limits);
    pre.extend_from_slice(&(plan.legs.len() as u32).to_be_bytes());
    for leg in &plan.legs {
        encode_leg(&mut pre, leg);
    }
    pre.extend_from_slice(&plan.total_expected_received.to_be_bytes());
    pre.extend_from_slice(&plan.total_fee.to_be_bytes());
    sha256(&pre)
}

fn encode_target(pre: &mut Vec<u8>, target: &ConsolidationTarget) {
    pre.push(target.rail.tag());
    pre.extend_from_slice(&target.rail.custom_id().to_be_bytes());
    pre.push(target.network.tag());
    encode_str(pre, &target.asset.symbol);
    encode_str(pre, &target.destination.value);
    pre.extend_from_slice(&target.owner_id);
    match &target.destination_wallet_id {
        Some(id) => {
            pre.push(1);
            encode_str(pre, id);
        }
        None => pre.push(0),
    }
    match target.property_id {
        Some(id) => {
            pre.push(1);
            pre.extend_from_slice(&id.to_be_bytes());
        }
        None => pre.push(0),
    }
}

fn encode_limits(pre: &mut Vec<u8>, limits: &ConsolidationLimits) {
    pre.extend_from_slice(&limits.min_received.to_be_bytes());
    pre.extend_from_slice(&limits.max_total_fee.to_be_bytes());
    pre.extend_from_slice(&limits.max_slippage_bps.to_be_bytes());
    pre.extend_from_slice(&limits.expiry_unix.to_be_bytes());
    pre.extend_from_slice(&limits.dust_threshold.to_be_bytes());
    pre.extend_from_slice(&limits.now_unix.to_be_bytes());
}

fn encode_leg(pre: &mut Vec<u8>, leg: &ConsolidationLeg) {
    pre.extend_from_slice(&leg.index.to_be_bytes());
    encode_str(pre, &leg.wallet_id);
    pre.push(leg.rail.tag());
    pre.extend_from_slice(&leg.rail.custom_id().to_be_bytes());
    pre.push(leg.network.tag());
    encode_str(pre, &leg.asset.symbol);
    pre.extend_from_slice(&leg.amount.to_be_bytes());
    pre.push(leg.access.tag());
    match leg.property_id {
        Some(id) => {
            pre.push(1);
            pre.extend_from_slice(&id.to_be_bytes());
        }
        None => pre.push(0),
    }
    encode_action(pre, &leg.action);
}

fn encode_action(pre: &mut Vec<u8>, action: &LegAction) {
    match action {
        LegAction::Keep => pre.push(1),
        LegAction::Move {
            fee,
            expected_received,
        } => {
            pre.push(2);
            pre.extend_from_slice(&fee.to_be_bytes());
            pre.extend_from_slice(&expected_received.to_be_bytes());
        }
        LegAction::Convert {
            quote_id,
            expected_received,
            fee,
            settlement_mode,
        } => {
            pre.push(3);
            pre.extend_from_slice(quote_id);
            pre.extend_from_slice(&expected_received.to_be_bytes());
            pre.extend_from_slice(&fee.to_be_bytes());
            pre.push(match settlement_mode {
                SettlementMode::DirectAtomic => 1,
                SettlementMode::TwoHopAtomic => 2,
                SettlementMode::BondedSolverRfq => 3,
            });
        }
        LegAction::NeedsExternalSignature { intended } => {
            pre.push(4);
            encode_action(pre, intended);
        }
        LegAction::Skip { reason } => {
            pre.push(5);
            pre.push(reason.tag());
        }
    }
}

fn encode_str(pre: &mut Vec<u8>, s: &str) {
    pre.extend_from_slice(&(s.len() as u32).to_be_bytes());
    pre.extend_from_slice(s.as_bytes());
}

fn hash_evidence(plan_hash: [u8; 32], leg_index: u32, evidence: &LegEvidence) -> [u8; 32] {
    let mut pre = Vec::new();
    pre.extend_from_slice(EVIDENCE_DOMAIN);
    pre.extend_from_slice(&plan_hash);
    pre.extend_from_slice(&leg_index.to_be_bytes());
    match evidence {
        LegEvidence::Settlement {
            intent,
            delivered_amount,
            preimage,
        } => {
            pre.push(1);
            pre.extend_from_slice(&intent.intent_id);
            pre.extend_from_slice(&intent.quote.quote_id);
            pre.extend_from_slice(&intent.expected_proof_hash);
            pre.extend_from_slice(&(preimage.len() as u32).to_be_bytes());
            pre.extend_from_slice(preimage);
            pre.push(match intent.state {
                SettlementState::Quoted => 1,
                SettlementState::InputLocked => 2,
                SettlementState::OutputDelivered => 3,
                SettlementState::Finalized => 4,
                SettlementState::Expired => 5,
                SettlementState::Refunded => 6,
                SettlementState::Defaulted => 7,
                SettlementState::SolverSlashed => 8,
            });
            encode_str(&mut pre, &intent.destination.value);
            pre.extend_from_slice(&delivered_amount.to_be_bytes());
        }
        LegEvidence::SameRailTransfer {
            txid,
            delivered_amount,
            destination,
            confirmations,
        } => {
            pre.push(2);
            pre.extend_from_slice(txid);
            pre.extend_from_slice(&delivered_amount.to_be_bytes());
            encode_str(&mut pre, &destination.value);
            pre.extend_from_slice(&confirmations.to_be_bytes());
        }
    }
    sha256(&pre)
}

fn verify_evidence(
    plan: &ConsolidationPlan,
    leg: &ConsolidationLeg,
    evidence: &LegEvidence,
) -> Result<(), RouterError> {
    match (&leg.action, evidence) {
        (
            LegAction::Convert {
                quote_id,
                expected_received,
                ..
            },
            LegEvidence::Settlement {
                intent,
                delivered_amount,
                preimage,
            },
        ) => {
            let _ = (
                plan,
                leg,
                quote_id,
                expected_received,
                intent,
                delivered_amount,
                preimage,
            );
            Err(RouterError::PolicyRejected {
                reason:
                    "convert legs cannot be marked done: this crate has no real settlement proof"
                        .to_string(),
            })
        }
        (
            LegAction::Move {
                expected_received, ..
            },
            LegEvidence::SameRailTransfer {
                txid,
                delivered_amount,
                destination,
                confirmations,
            },
        ) => verify_move(
            plan,
            *expected_received,
            txid,
            *delivered_amount,
            destination,
            *confirmations,
        ),
        (LegAction::NeedsExternalSignature { intended }, ev) => {
            let mut shadow = leg.clone();
            shadow.action = (**intended).clone();
            verify_evidence(plan, &shadow, ev)
        }
        (LegAction::Convert { .. }, _) => Err(RouterError::PolicyRejected {
            reason: "convert leg requires finalized settlement evidence".to_string(),
        }),
        (LegAction::Move { .. }, _) => Err(RouterError::PolicyRejected {
            reason: "move leg requires same-rail transfer evidence".to_string(),
        }),
        _ => Err(RouterError::PolicyRejected {
            reason: "leg does not accept settlement evidence".to_string(),
        }),
    }
}

fn evidence_txid(evidence: &LegEvidence) -> Option<[u8; 32]> {
    match evidence {
        LegEvidence::SameRailTransfer { txid, .. } => Some(*txid),
        LegEvidence::Settlement { .. } => None,
    }
}

fn verify_move(
    plan: &ConsolidationPlan,
    expected_received: u128,
    txid: &[u8; 32],
    delivered_amount: u128,
    destination: &RailAddress,
    confirmations: u32,
) -> Result<(), RouterError> {
    if txid == &[0u8; 32] {
        return Err(RouterError::ProofMismatch);
    }
    if confirmations == 0 {
        return Err(RouterError::PolicyRejected {
            reason: "same-rail transfer is unconfirmed".to_string(),
        });
    }
    if destination != &plan.target.destination {
        return Err(RouterError::PolicyRejected {
            reason: "move destination mismatch".to_string(),
        });
    }
    if delivered_amount != expected_received {
        return Err(RouterError::OutputMismatch {
            expected: expected_received,
            provided: delivered_amount,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rail::required_bond;

    fn owner() -> [u8; 32] {
        [0xABu8; 32]
    }

    fn msc1_with(pk0: u8) -> RailAddress {
        let mut pk = [0u8; 32];
        pk[0] = pk0;
        let value = mastercoin_wire::unified_addr::encode_unified_address(
            mastercoin_wire::unified_addr::UnifiedNetwork::Mainnet,
            &mastercoin_wire::unified_addr::UnifiedReceiver::ShieldedStarkV0 { pk_hash: pk },
        )
        .expect("msc1");
        RailAddress::parse(Rail::MastercoinShielded, value, false).unwrap()
    }

    fn msc1() -> RailAddress {
        msc1_with(1)
    }

    fn xmr_addr() -> RailAddress {
        RailAddress::parse(
            Rail::Monero,
            crate::addr::encode_monero_address(0x12, &[0x11; 32], &[0x22; 32]),
            false,
        )
        .unwrap()
    }

    fn susd_target() -> ConsolidationTarget {
        ConsolidationTarget {
            rail: Rail::MastercoinShielded,
            network: Network::Mainnet,
            asset: AssetId::new(Rail::MastercoinShielded, "SUSD", false).unwrap(),
            destination: msc1(),
            owner_id: owner(),
            destination_wallet_id: Some("wallet-dest".to_string()),
            property_id: Some(9001),
        }
    }

    fn binding() -> DestinationBinding {
        DestinationBinding {
            owner_id: owner(),
            addresses: vec![msc1(), xmr_addr()],
        }
    }

    fn limits() -> ConsolidationLimits {
        ConsolidationLimits {
            min_received: 1,
            max_total_fee: 1_000_000,
            max_slippage_bps: 200,
            expiry_unix: 2_000,
            dust_threshold: 10,
            now_unix: 1_000,
        }
    }

    fn holding(
        wallet: &str,
        rail: Rail,
        symbol: &str,
        amount: u128,
        property_id: Option<u32>,
    ) -> Holding {
        Holding {
            wallet_id: wallet.to_string(),
            rail: rail.clone(),
            network: Network::Mainnet,
            asset: AssetId::new(rail, symbol, false).unwrap(),
            amount,
            access: HoldingAccess::Spendable,
            frozen: false,
            property_id,
            move_fee: 0,
        }
    }

    fn quote_for(
        source_rail: Rail,
        source_sym: &str,
        input: u128,
        output: u128,
        nonce: u8,
        wallet: &str,
    ) -> ConsolidationQuote {
        let dest = msc1();
        let mut req = QuoteRequest {
            request_id: [0u8; 32],
            source_asset: AssetId::new(source_rail, source_sym, false).unwrap(),
            target_asset: AssetId::new(Rail::MastercoinShielded, "SUSD", false).unwrap(),
            output_amount: output,
            destination: dest,
            max_fee_bps: 75,
            max_quote_ttl_secs: 180,
            allowed_modes: vec![
                SettlementMode::DirectAtomic,
                SettlementMode::BondedSolverRfq,
            ],
            created_at: 1_000,
            trustless_only: false,
        };
        req.request_id = req.compute_request_id();
        let bond = required_bond(output).unwrap();
        let mut q = SolverQuote {
            quote_id: [0u8; 32],
            request_id: req.request_id,
            solver_id: format!("solver-{nonce}"),
            input_amount: input,
            output_amount: output,
            fee_bps: 20,
            created_at: 1_000,
            expires_at: 1_120,
            settlement_mode: SettlementMode::BondedSolverRfq,
            solver_bond_amount: bond,
            nonce: [nonce; 32],
        };
        q.quote_id = q.compute_quote_id();
        ConsolidationQuote {
            request: req,
            quote: q,
            network: Network::Mainnet,
            source_wallet_id: wallet.to_string(),
            source_property_id: if source_sym.eq_ignore_ascii_case("MSC") {
                Some(MSC_PROPERTY_ID)
            } else {
                None
            },
            reference_output: output,
        }
    }

    fn plan(
        holdings: &[Holding],
        quotes: &[ConsolidationQuote],
        target: &ConsolidationTarget,
    ) -> Result<ConsolidationPlan, RouterError> {
        plan_consolidation(&PlanRequest {
            holdings,
            target,
            quotes,
            limits: &limits(),
            binding: &binding(),
            policy: None,
            trustless_only: false,
        })
    }

    #[test]
    fn mixed_btc_msc_stablecoin_xmr_orders_properties_before_btc() {
        let holdings = vec![
            holding("wallet-btc", Rail::BitcoinL1, "BTC", 100_000, None),
            holding(
                "wallet-msc",
                Rail::MastercoinShielded,
                "MSC",
                50,
                Some(MSC_PROPERTY_ID),
            ),
            holding("wallet-usdt", Rail::EthereumErc20, "USDT", 1_000_000, None),
            holding("wallet-xmr", Rail::Monero, "XMR", 2_000_000, None),
            holding(
                "wallet-dest",
                Rail::MastercoinShielded,
                "SUSD",
                25,
                Some(9001),
            ),
        ];
        let quotes = vec![
            quote_for(Rail::BitcoinL1, "BTC", 100_000, 40_000, 1, "wallet-btc"),
            quote_for(Rail::MastercoinShielded, "MSC", 50, 4_000, 2, "wallet-msc"),
            quote_for(
                Rail::EthereumErc20,
                "USDT",
                1_000_000,
                9_000,
                3,
                "wallet-usdt",
            ),
            quote_for(Rail::Monero, "XMR", 2_000_000, 8_000, 4, "wallet-xmr"),
        ];
        let planned = plan(&holdings, &quotes, &susd_target()).unwrap();
        assert_eq!(planned.legs.len(), 5);
        let btc_pos = planned
            .legs
            .iter()
            .position(|l| l.asset.symbol == "BTC")
            .unwrap();
        let msc_pos = planned
            .legs
            .iter()
            .position(|l| l.asset.symbol == "MSC")
            .unwrap();
        let susd_pos = planned
            .legs
            .iter()
            .position(|l| l.asset.symbol == "SUSD")
            .unwrap();
        assert!(msc_pos < btc_pos);
        assert!(susd_pos < btc_pos);
        assert!(matches!(planned.legs[susd_pos].action, LegAction::Keep));
        assert!(matches!(
            planned.legs[msc_pos].action,
            LegAction::Convert { .. }
        ));
        assert_eq!(planned.legs[btc_pos].index as usize, btc_pos);
        assert!(planned.total_expected_received > 0);
        let again = plan(&holdings, &quotes, &susd_target()).unwrap();
        assert_eq!(planned.plan_hash, again.plan_hash);
    }

    #[test]
    fn rejects_cross_network_duplicate_unbound_dest_and_expired_quote() {
        let mut h = holding("wallet-btc", Rail::BitcoinL1, "BTC", 100_000, None);
        h.network = Network::Signet;
        let quotes = vec![quote_for(
            Rail::BitcoinL1,
            "BTC",
            100_000,
            40_000,
            1,
            "wallet-btc",
        )];
        assert!(plan(&[h], &quotes, &susd_target()).is_err());

        let dup = holding("wallet-btc", Rail::BitcoinL1, "BTC", 100_000, None);
        assert!(plan(&[dup.clone(), dup], &quotes, &susd_target()).is_err());

        let mut unbound = susd_target();
        unbound.destination = msc1_with(2);
        let ok_h = holding("wallet-btc", Rail::BitcoinL1, "BTC", 100_000, None);
        assert!(plan(std::slice::from_ref(&ok_h), &quotes, &unbound).is_err());

        let mut expired = quotes.clone();
        expired[0].quote.expires_at = 1_000;
        expired[0].quote.quote_id = expired[0].quote.compute_quote_id();
        assert!(plan(&[ok_h], &expired, &susd_target()).is_err());
    }

    #[test]
    fn skip_dust_frozen_noroute_and_fee_exceeds_value() {
        let mut dust = holding("w1", Rail::Monero, "XMR", 5, None);
        dust.amount = 5;
        let mut frozen = holding("w2", Rail::Monero, "XMR", 2_000, None);
        frozen.frozen = true;
        let no_route = holding("w3", Rail::Solana, "SOL", 9_000, None);
        let mut expensive = holding(
            "wallet-dest-2",
            Rail::MastercoinShielded,
            "SUSD",
            50,
            Some(9001),
        );
        expensive.move_fee = 50;
        let holdings = vec![dust, frozen, no_route, expensive];
        let planned = plan(&holdings, &[], &susd_target()).unwrap();
        let reasons: Vec<_> = planned
            .legs
            .iter()
            .filter_map(|l| match l.action {
                LegAction::Skip { reason } => Some(reason),
                _ => None,
            })
            .collect();
        assert!(reasons.contains(&SkipReason::Dust));
        assert!(reasons.contains(&SkipReason::Frozen));
        assert!(reasons.contains(&SkipReason::NoRoute));
        assert!(reasons.contains(&SkipReason::FeeExceedsValue));
    }

    #[test]
    fn watch_only_needs_external_signature() {
        let mut h = holding("wallet-btc", Rail::BitcoinL1, "BTC", 100_000, None);
        h.access = HoldingAccess::WatchOnly;
        let quotes = vec![quote_for(
            Rail::BitcoinL1,
            "BTC",
            100_000,
            40_000,
            9,
            "wallet-btc",
        )];
        let planned = plan(&[h], &quotes, &susd_target()).unwrap();
        assert!(matches!(
            planned.legs[0].action,
            LegAction::NeedsExternalSignature { .. }
        ));
    }

    #[test]
    fn tracker_requires_finalized_settlement_and_is_idempotent() {
        let holdings = vec![holding("wallet-btc", Rail::BitcoinL1, "BTC", 100_000, None)];
        let quotes = vec![quote_for(
            Rail::BitcoinL1,
            "BTC",
            100_000,
            40_000,
            7,
            "wallet-btc",
        )];
        let planned = plan(&holdings, &quotes, &susd_target()).unwrap();
        let mut exec = PlanExecution::start(&planned).unwrap();

        let mut intent = SettlementIntent::open(crate::settlement::SettlementOpen {
            direction: crate::settlement::IntentDirection::Outbound,
            quote: quotes[0].quote.clone(),
            request: quotes[0].request.clone(),
            source_asset: holdings[0].asset.clone(),
            target_asset: planned.target.asset.clone(),
            destination: planned.target.destination.clone(),
            preimage: b"btc-to-susd".to_vec(),
            delivery_timeout_secs: 60,
            trustless_only: false,
            now_unix: 1_010,
        })
        .unwrap();
        let unfinished = LegEvidence::Settlement {
            intent: Box::new(intent.clone()),
            delivered_amount: 39_995,
            preimage: b"btc-to-susd".to_vec(),
        };
        assert!(exec
            .record_evidence(&planned, 0, &unfinished, 1_010)
            .is_err());

        intent.lock_input(1_010).unwrap();
        intent.deliver_output(b"btc-to-susd", 1_011).unwrap();
        intent.finalize().unwrap();
        let done = LegEvidence::Settlement {
            intent: Box::new(intent),
            delivered_amount: 39_995,
            preimage: b"btc-to-susd".to_vec(),
        };
        assert!(exec.record_evidence(&planned, 0, &done, 1_012).is_err());
        assert!(matches!(exec.states()[0], LegExecState::Pending));
    }

    #[test]
    fn failed_leg_leaves_completed_legs_intact() {
        let holdings = vec![
            holding(
                "wallet-a",
                Rail::MastercoinShielded,
                "SUSD",
                5_000,
                Some(9001),
            ),
            holding(
                "wallet-b",
                Rail::MastercoinShielded,
                "SUSD",
                6_000,
                Some(9001),
            ),
        ];
        let planned = plan(&holdings, &[], &susd_target()).unwrap();
        let mut exec = PlanExecution::start(&planned).unwrap();
        let done_idx = planned.legs[0].index;
        let fail_idx = planned.legs[1].index;
        exec.record_evidence(
            &planned,
            done_idx,
            &LegEvidence::SameRailTransfer {
                txid: [4u8; 32],
                delivered_amount: planned.legs[0].amount,
                destination: planned.target.destination.clone(),
                confirmations: 1,
            },
            1_012,
        )
        .unwrap();

        let partial = exec
            .fail_leg(&planned, fail_idx, "solver defaulted")
            .unwrap();
        assert!(partial.completed.contains(&done_idx));
        assert!(partial.failed.contains(&fail_idx));
        assert!(matches!(
            exec.states()[done_idx as usize],
            LegExecState::Done { .. }
        ));
    }

    #[test]
    fn rejects_wrapped_target_and_secret_wallet_id() {
        let mut target = susd_target();
        target.asset = AssetId::new(Rail::MastercoinShielded, "wXMR", false).unwrap();
        let h = holding("wallet-btc", Rail::BitcoinL1, "BTC", 100_000, None);
        assert!(plan_consolidation(&PlanRequest {
            holdings: std::slice::from_ref(&h),
            target: &target,
            quotes: &[],
            limits: &limits(),
            binding: &binding(),
            policy: None,
            trustless_only: false,
        })
        .is_err());

        let mut secret = h;
        secret.wallet_id = "xprv-not-opaque".to_string();
        assert!(plan(&[secret], &[], &susd_target()).is_err());
    }

    #[test]
    fn property_id_one_is_msc_and_susd_is_caller_supplied() {
        let bad = holding(
            "wallet-msc",
            Rail::MastercoinShielded,
            "SUSD",
            50,
            Some(MSC_PROPERTY_ID),
        );
        assert!(plan(&[bad], &[], &susd_target()).is_err());
        let ok = holding(
            "wallet-msc",
            Rail::MastercoinShielded,
            "MSC",
            50,
            Some(MSC_PROPERTY_ID),
        );
        let quotes = vec![quote_for(
            Rail::MastercoinShielded,
            "MSC",
            50,
            4_000,
            3,
            "wallet-msc",
        )];
        let planned = plan(&[ok], &quotes, &susd_target()).unwrap();
        assert_eq!(planned.target.property_id, Some(9001));
        assert_eq!(planned.legs[0].property_id, Some(MSC_PROPERTY_ID));
    }
}
