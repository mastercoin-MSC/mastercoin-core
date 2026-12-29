//! Capital float accounting and liveness-economics tracking (BITVM-WATCHER-DESIGN.md §5, §7.5).
//!
//! Challenge-fee capital is an operating expense of the bridge/peg infrastructure,
//! held strictly separate from user reserves and from the watcher's slashable liveness bond.

use crate::types::{ClaimId, WatcherError};
use std::collections::BTreeMap;

/// BitVM2 budgeted per-dispute spend: 0.20 BTC (0.149 BTC measured + ~1/3 congestion buffer).
pub const DEFAULT_DISPUTE_BUDGET_SATS: u64 = 20_000_000;
/// BitVM2 design operating float: 1.0 BTC (4 concurrent disputes × 0.20 BTC rounded up).
pub const DEFAULT_OPERATING_FLOAT_SATS: u64 = 100_000_000;
/// Low-float maintainer alert floor: 0.40 BTC (two disputes' worth, §5).
pub const LOW_FLOAT_ALERT_SATS: u64 = 40_000_000;
/// Default simultaneous-dispute concurrency design parameter (§5).
pub const DEFAULT_CONCURRENCY: u32 = 4;

/// Public capital-accounting snapshot included in signed epoch status output (§5, §7.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapitalAccountingSnapshot {
    pub float_balance_sats: u64,
    pub reserved_dispute_sats: u64,
    pub available_float_sats: u64,
    pub watcher_bond_sats: u64,
    pub per_dispute_budget_sats: u64,
    pub low_float_alert_sats: u64,
    pub low_float_alert_active: bool,
    pub total_dispute_spend_sats: u64,
    pub total_slash_recovered_sats: u64,
    pub total_replenished_sats: u64,
    pub total_verification_fees_sats: u64,
}

/// Checked-math capital accounting ledger for the watcher's operating float and liveness bond.
#[derive(Clone, Debug)]
pub struct CapitalLedger {
    float_balance_sats: u64,
    watcher_bond_sats: u64,
    per_dispute_budget_sats: u64,
    low_float_alert_sats: u64,
    reserved_by_claim: BTreeMap<ClaimId, u64>,
    total_dispute_spend_sats: u64,
    total_slash_recovered_sats: u64,
    total_replenished_sats: u64,
    total_verification_fees_sats: u64,
}

impl CapitalLedger {
    pub fn new(
        initial_float_sats: u64,
        watcher_bond_sats: u64,
        per_dispute_budget_sats: u64,
        low_float_alert_sats: u64,
    ) -> Result<Self, WatcherError> {
        if per_dispute_budget_sats == 0 {
            return Err(WatcherError::InvalidInput(
                "per_dispute_budget_sats must be > 0".into(),
            ));
        }
        Ok(Self {
            float_balance_sats: initial_float_sats,
            watcher_bond_sats,
            per_dispute_budget_sats,
            low_float_alert_sats,
            reserved_by_claim: BTreeMap::new(),
            total_dispute_spend_sats: 0,
            total_slash_recovered_sats: 0,
            total_replenished_sats: 0,
            total_verification_fees_sats: 0,
        })
    }

    pub fn bitvm2_default(watcher_bond_sats: u64) -> Self {
        Self::new(
            DEFAULT_OPERATING_FLOAT_SATS,
            watcher_bond_sats,
            DEFAULT_DISPUTE_BUDGET_SATS,
            LOW_FLOAT_ALERT_SATS,
        )
        .expect("default constants are valid")
    }

    pub fn reserved_total_sats(&self) -> u64 {
        self.reserved_by_claim
            .values()
            .fold(0u64, |acc, &v| acc.saturating_add(v))
    }

    pub fn available_float_sats(&self) -> u64 {
        self.float_balance_sats
            .saturating_sub(self.reserved_total_sats())
    }

    pub fn is_low_float_alert(&self) -> bool {
        self.available_float_sats() < self.low_float_alert_sats
    }

    pub fn per_dispute_budget_sats(&self) -> u64 {
        self.per_dispute_budget_sats
    }

    /// Reserve `per_dispute_budget_sats` from the operating float before broadcasting a dispute.
    /// Never touches `watcher_bond_sats`.
    pub fn reserve_for_dispute(&mut self, claim_id: ClaimId) -> Result<u64, WatcherError> {
        if self.reserved_by_claim.contains_key(&claim_id) {
            return Ok(self.reserved_by_claim[&claim_id]);
        }
        let avail = self.available_float_sats();
        if avail < self.per_dispute_budget_sats {
            return Err(WatcherError::InsufficientFloat {
                available_sats: avail,
                needed_sats: self.per_dispute_budget_sats,
            });
        }
        self.reserved_by_claim
            .insert(claim_id, self.per_dispute_budget_sats);
        Ok(self.per_dispute_budget_sats)
    }

    /// Settle a completed dispute: deduct actual fee spend (<= reserved budget), release unused
    /// reservation, and credit any slash recovery routed to the challenger.
    pub fn settle_dispute(
        &mut self,
        claim_id: ClaimId,
        actual_fee_spent_sats: u64,
        slash_recovered_sats: u64,
    ) -> Result<(), WatcherError> {
        let reserved = *self
            .reserved_by_claim
            .get(&claim_id)
            .ok_or(WatcherError::UnknownClaim(claim_id))?;
        if actual_fee_spent_sats > reserved {
            return Err(WatcherError::InvalidInput(format!(
                "actual_fee_spent_sats ({actual_fee_spent_sats}) exceeds reserved dispute ceiling ({reserved})"
            )));
        }
        let after_spend = self
            .float_balance_sats
            .checked_sub(actual_fee_spent_sats)
            .ok_or(WatcherError::ArithmeticOverflow("float spend underflow"))?;
        let after_recover = after_spend
            .checked_add(slash_recovered_sats)
            .ok_or(WatcherError::ArithmeticOverflow("slash recovery overflow"))?;
        let total_spend = self
            .total_dispute_spend_sats
            .checked_add(actual_fee_spent_sats)
            .ok_or(WatcherError::ArithmeticOverflow("total spend overflow"))?;
        let total_slash = self
            .total_slash_recovered_sats
            .checked_add(slash_recovered_sats)
            .ok_or(WatcherError::ArithmeticOverflow("total slash overflow"))?;
        // Commit only after every checked add/sub succeeds so a failed settle
        // cannot drop the reservation (H-6).
        self.reserved_by_claim.remove(&claim_id);
        self.total_dispute_spend_sats = total_spend;
        self.total_slash_recovered_sats = total_slash;
        self.float_balance_sats = after_recover;
        Ok(())
    }

    /// Drop a reservation that never became a broadcast dispute.
    pub fn release_reservation(&mut self, claim_id: ClaimId) -> Result<(), WatcherError> {
        self.reserved_by_claim
            .remove(&claim_id)
            .ok_or(WatcherError::UnknownClaim(claim_id))?;
        Ok(())
    }

    /// Credit operating-budget replenishment back to the float (§5).
    pub fn replenish_float(&mut self, amount_sats: u64) -> Result<(), WatcherError> {
        self.float_balance_sats = self
            .float_balance_sats
            .checked_add(amount_sats)
            .ok_or(WatcherError::ArithmeticOverflow("float replenish overflow"))?;
        self.total_replenished_sats = self
            .total_replenished_sats
            .checked_add(amount_sats)
            .ok_or(WatcherError::ArithmeticOverflow("total replenish overflow"))?;
        Ok(())
    }

    /// Record per-claim verification fee earned by an honest, live watcher (§7.5).
    pub fn credit_verification_fee(&mut self, fee_sats: u64) -> Result<(), WatcherError> {
        self.total_verification_fees_sats = self
            .total_verification_fees_sats
            .checked_add(fee_sats)
            .ok_or(WatcherError::ArithmeticOverflow(
                "verification fee overflow",
            ))?;
        Ok(())
    }

    /// Release watcher liveness bond on completed graceful exit (§7.6).
    pub fn release_bond_on_exit(&mut self) -> Result<u64, WatcherError> {
        if !self.reserved_by_claim.is_empty() {
            return Err(WatcherError::GracefulExitViolation(
                "cannot release watcher bond while active disputes hold reserved float".into(),
            ));
        }
        let released = self.watcher_bond_sats;
        self.watcher_bond_sats = 0;
        Ok(released)
    }

    pub fn snapshot(&self) -> CapitalAccountingSnapshot {
        let reserved = self.reserved_total_sats();
        let avail = self.float_balance_sats.saturating_sub(reserved);
        CapitalAccountingSnapshot {
            float_balance_sats: self.float_balance_sats,
            reserved_dispute_sats: reserved,
            available_float_sats: avail,
            watcher_bond_sats: self.watcher_bond_sats,
            per_dispute_budget_sats: self.per_dispute_budget_sats,
            low_float_alert_sats: self.low_float_alert_sats,
            low_float_alert_active: avail < self.low_float_alert_sats,
            total_dispute_spend_sats: self.total_dispute_spend_sats,
            total_slash_recovered_sats: self.total_slash_recovered_sats,
            total_replenished_sats: self.total_replenished_sats,
            total_verification_fees_sats: self.total_verification_fees_sats,
        }
    }
}
