//! Timing-budget scheduler, deadline prioritization, and non-standard multi-path
//! fee/relay strategy (BITVM-WATCHER-DESIGN.md §4).

use crate::types::{ClaimId, WatcherError};
use std::collections::BTreeMap;

/// Deployed Clementine BitVM2 challenge window (~1.5 days = 36 hours).
pub const CLEMENTINE_CHALLENGE_WINDOW_SECS: u64 = 36 * 3600;
/// BitVM2 paper relaxed challenge window (~2 weeks = 336 hours).
pub const BITVM2_PAPER_WINDOW_SECS: u64 = 14 * 86_400;

/// Step-by-step worst-case budgets (§4 table: total 21h inside 36h window = 15h / 42% margin).
pub const DETECT_BUDGET_SECS: u64 = 3_600; // 1h
pub const FETCH_PIN_BUDGET_SECS: u64 = 4 * 3_600; // 4h
pub const VERIFY_BUDGET_SECS: u64 = 6 * 3_600; // 6h
pub const DISPROOF_BUDGET_SECS: u64 = 4 * 3_600; // 4h
pub const BROADCAST_BUDGET_SECS: u64 = 6 * 3_600; // 6h
pub const TOTAL_WORST_CASE_BUDGET_SECS: u64 = DETECT_BUDGET_SECS
    + FETCH_PIN_BUDGET_SECS
    + VERIFY_BUDGET_SECS
    + DISPROOF_BUDGET_SECS
    + BROADCAST_BUDGET_SECS; // 21h

/// Fixed RBF/CPFP bump cadence (§4.3): bump if unconfirmed after every 6 blocks.
pub const BUMP_INTERVAL_BLOCKS: u64 = 6;
/// Minimum independent non-standard miner submission paths tried in parallel (§4.3).
pub const MIN_INDEPENDENT_RELAY_PATHS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipelineStep {
    Detection,
    DataFetchPin,
    Verification,
    DisproofConstruction,
    BroadcastConfirmation,
}

impl PipelineStep {
    pub const fn name(self) -> &'static str {
        match self {
            PipelineStep::Detection => "detection",
            PipelineStep::DataFetchPin => "data_fetch_pin",
            PipelineStep::Verification => "verification",
            PipelineStep::DisproofConstruction => "disproof_construction",
            PipelineStep::BroadcastConfirmation => "broadcast_confirmation",
        }
    }

    pub const fn budget_secs(self) -> u64 {
        match self {
            PipelineStep::Detection => DETECT_BUDGET_SECS,
            PipelineStep::DataFetchPin => FETCH_PIN_BUDGET_SECS,
            PipelineStep::Verification => VERIFY_BUDGET_SECS,
            PipelineStep::DisproofConstruction => DISPROOF_BUDGET_SECS,
            PipelineStep::BroadcastConfirmation => BROADCAST_BUDGET_SECS,
        }
    }
}

/// Alert tier emitted when evaluating elapsed step time against §4 budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetAlert {
    WithinBudget,
    /// > 50% of step budget consumed: raises internal alert (§4).
    HalfBudgetWarning,
    /// 100% of step budget consumed: raises maintainer alert (and public flag for data step).
    FullBudgetExceeded,
}

pub fn evaluate_step_budget(step: PipelineStep, elapsed_secs: u64) -> BudgetAlert {
    let budget = step.budget_secs();
    if elapsed_secs >= budget {
        BudgetAlert::FullBudgetExceeded
    } else if elapsed_secs > budget / 2 {
        BudgetAlert::HalfBudgetWarning
    } else {
        BudgetAlert::WithinBudget
    }
}

/// Per-claim deadline tracking entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimScheduleEntry {
    pub claim_id: ClaimId,
    pub confirmed_ts: u64,
    pub window_close_ts: u64,
    pub current_step: PipelineStep,
    pub step_started_ts: u64,
}

/// Deadline-ordered scheduler (§4: always works claims in `window_close_ts` order, never FIFO).
#[derive(Clone, Debug, Default)]
pub struct DeadlineScheduler {
    entries: BTreeMap<ClaimId, ClaimScheduleEntry>,
}

impl DeadlineScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn track_claim(
        &mut self,
        claim_id: ClaimId,
        confirmed_ts: u64,
        window_secs: u64,
    ) -> Result<(), WatcherError> {
        if window_secs < TOTAL_WORST_CASE_BUDGET_SECS {
            return Err(WatcherError::InvalidInput(format!(
                "challenge window {window_secs}s is smaller than 21h worst-case pipeline budget ({TOTAL_WORST_CASE_BUDGET_SECS}s)"
            )));
        }
        let window_close_ts = confirmed_ts
            .checked_add(window_secs)
            .ok_or(WatcherError::ArithmeticOverflow("window_close_ts"))?;
        if self.entries.contains_key(&claim_id) {
            return Err(WatcherError::DuplicateClaim(claim_id));
        }
        self.entries.insert(
            claim_id,
            ClaimScheduleEntry {
                claim_id,
                confirmed_ts,
                window_close_ts,
                current_step: PipelineStep::Detection,
                step_started_ts: confirmed_ts,
            },
        );
        Ok(())
    }

    pub fn advance_step(
        &mut self,
        claim_id: ClaimId,
        next_step: PipelineStep,
        now_ts: u64,
    ) -> Result<BudgetAlert, WatcherError> {
        let entry = self
            .entries
            .get_mut(&claim_id)
            .ok_or(WatcherError::UnknownClaim(claim_id))?;
        if now_ts < entry.step_started_ts {
            return Err(WatcherError::InvalidInput(
                "scheduler clock moved backwards".into(),
            ));
        }
        let elapsed = now_ts - entry.step_started_ts;
        let alert = evaluate_step_budget(entry.current_step, elapsed);
        entry.current_step = next_step;
        entry.step_started_ts = now_ts;
        Ok(alert)
    }

    pub fn remove_claim(&mut self, claim_id: ClaimId) {
        self.entries.remove(&claim_id);
    }

    /// Returns all active claims ordered strictly by earliest `window_close_ts` (tie-broken by `ClaimId`).
    pub fn prioritized_claims(&self) -> Vec<&ClaimScheduleEntry> {
        let mut list: Vec<&ClaimScheduleEntry> = self.entries.values().collect();
        list.sort_by_key(|e| (e.window_close_ts, e.claim_id));
        list
    }

    pub fn remaining_window_secs(&self, claim_id: ClaimId, now_ts: u64) -> Option<u64> {
        self.entries
            .get(&claim_id)
            .map(|e| e.window_close_ts.saturating_sub(now_ts))
    }

    pub fn safety_margin_secs(window_secs: u64) -> u64 {
        window_secs.saturating_sub(TOTAL_WORST_CASE_BUDGET_SECS)
    }
}

/// Independent miner / out-of-band non-standard transaction submission endpoint (§4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MinerRelayPath {
    pub name: String,
    pub endpoint: String,
}

/// Fixed-schedule fee bump & multi-path relay policy (§4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeRelayPolicy {
    pub initial_fee_sats: u64,
    pub bump_step_sats: u64,
    pub per_dispute_fee_ceiling_sats: u64,
    pub bump_interval_blocks: u64,
    pub relay_paths: Vec<MinerRelayPath>,
}

impl FeeRelayPolicy {
    pub fn validate(&self) -> Result<(), WatcherError> {
        if self.relay_paths.len() < MIN_INDEPENDENT_RELAY_PATHS {
            return Err(WatcherError::InsufficientRelayPaths {
                have: self.relay_paths.len(),
                required: MIN_INDEPENDENT_RELAY_PATHS,
            });
        }
        // Reject duplicate relay endpoint names or URLs so 3 paths are genuinely distinct.
        let mut names = std::collections::BTreeSet::new();
        let mut endpoints = std::collections::BTreeSet::new();
        for p in &self.relay_paths {
            if p.name.trim().is_empty() || p.endpoint.trim().is_empty() {
                return Err(WatcherError::InvalidInput(
                    "relay path name and endpoint must be non-empty".into(),
                ));
            }
            if !names.insert(p.name.as_str()) || !endpoints.insert(p.endpoint.as_str()) {
                return Err(WatcherError::InvalidInput(
                    "relay paths must have distinct names and endpoints (§4.3)".into(),
                ));
            }
        }
        if self.initial_fee_sats == 0
            || self.bump_step_sats == 0
            || self.initial_fee_sats > self.per_dispute_fee_ceiling_sats
            || self.bump_interval_blocks == 0
        {
            return Err(WatcherError::InvalidInput(
                "invalid fee schedule bounds (§4.3)".into(),
            ));
        }
        Ok(())
    }

    /// Computes the deterministic fee target after `unconfirmed_blocks` on the fixed 6-block schedule,
    /// strictly capped at `per_dispute_fee_ceiling_sats` (never improvised mid-dispute).
    pub fn fee_for_unconfirmed_blocks(&self, unconfirmed_blocks: u64) -> (u64, u32) {
        let bumps_u64 = unconfirmed_blocks / self.bump_interval_blocks;
        let bumps = u32::try_from(bumps_u64).unwrap_or(u32::MAX);
        let bump_total = self.bump_step_sats.saturating_mul(bumps_u64);
        let fee = self
            .initial_fee_sats
            .saturating_add(bump_total)
            .min(self.per_dispute_fee_ceiling_sats);
        (fee, bumps)
    }
}

/// Abstract parallel non-standard transaction submitter (§4.3).
pub trait NonStandardRelay {
    /// Submit `raw_tx` to `path`; returns `Ok(txid)` if accepted by that pool/relay.
    fn submit(&mut self, path: &MinerRelayPath, raw_tx: &[u8]) -> Result<[u8; 32], String>;
}

/// Result of attempting parallel submission across all configured independent relay paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParallelRelayReport {
    pub txid: [u8; 32],
    pub accepted_paths: Vec<String>,
    pub failed_paths: Vec<(String, String)>,
}

/// Broadcasts `raw_tx` across ALL configured relay paths (never stopping on first failure);
/// if every path fails, returns `WatcherError::AllRelayPathsFailed` as an immediate censorship signal.
pub fn broadcast_parallel(
    policy: &FeeRelayPolicy,
    relay: &mut dyn NonStandardRelay,
    raw_tx: &[u8],
) -> Result<ParallelRelayReport, WatcherError> {
    policy.validate()?;
    if raw_tx.is_empty() {
        return Err(WatcherError::InvalidInput(
            "empty disproof transaction".into(),
        ));
    }
    let mut accepted = Vec::new();
    let mut failed = Vec::new();
    let mut accepted_txid: Option<[u8; 32]> = None;
    for path in &policy.relay_paths {
        match relay.submit(path, raw_tx) {
            Ok(txid) => {
                if let Some(prev) = accepted_txid {
                    if prev != txid {
                        return Err(WatcherError::AllRelayPathsFailed(
                            "inconsistent txid returned across relay paths".into(),
                        ));
                    }
                } else {
                    accepted_txid = Some(txid);
                }
                accepted.push(path.name.clone());
            }
            Err(e) => failed.push((path.name.clone(), e)),
        }
    }
    match accepted_txid {
        Some(txid) => Ok(ParallelRelayReport {
            txid,
            accepted_paths: accepted,
            failed_paths: failed,
        }),
        None => Err(WatcherError::AllRelayPathsFailed(format!(
            "all {} relay paths failed (censorship signal): {:?}",
            policy.relay_paths.len(),
            failed
        ))),
    }
}
