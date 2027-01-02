//! Per-property Rolling-Window Rate-Limited Addresses (`FEATURE_RATELIMIT = 24`, Types 12 & 14).
//!
//! Implements the A12-decided L1 consensus rules from
//! `doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md` inside `mastercoin-indexer` with zero
//! external dependencies and bit-for-bit state-hash/snapshot invariance when inactive.

use std::collections::BTreeMap;

use mastercoin_wire::Network;

use crate::dex::FEATURE_RATELIMIT;
use crate::parse::ParsedOmniTx;
use crate::state::OmniState;

const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

/// Minimum rolling window on mainnet & testnet (~1 hour; A12 OPEN-2).
pub const RATELIMIT_MIN_WINDOW_MAINNET: u32 = 6;
/// Minimum rolling window on regtest (A12 OPEN-2).
pub const RATELIMIT_MIN_WINDOW_REGTEST: u32 = 1;
/// Maximum rolling window across all networks (~1 year; A12 OPEN-2).
pub const RATELIMIT_MAX_WINDOW: u32 = 52_560;

/// Minimum per-mark removal/loosening delay on mainnet & testnet (~1 day; A12 OPEN-1).
pub const RATELIMIT_REMOVAL_DELAY_MIN_MAINNET: u32 = 144;
/// Minimum per-mark removal/loosening delay on regtest (A12 OPEN-1).
pub const RATELIMIT_REMOVAL_DELAY_MIN_REGTEST: u32 = 1;
/// Maximum per-mark removal/loosening delay across all networks (~30 days; A12 OPEN-1).
pub const RATELIMIT_REMOVAL_DELAY_MAX: u32 = 4_320;
/// Wallet default removal delay (~1 week; A12 OPEN-1).
pub const RATELIMIT_DEFAULT_REMOVAL_DELAY: u32 = 1_008;

pub fn ratelimit_min_window(network: Network) -> u32 {
    match network {
        Network::Regtest => RATELIMIT_MIN_WINDOW_REGTEST,
        Network::Mainnet | Network::Testnet => RATELIMIT_MIN_WINDOW_MAINNET,
    }
}

pub fn ratelimit_max_window(_network: Network) -> u32 {
    RATELIMIT_MAX_WINDOW
}

pub fn ratelimit_min_removal_delay(network: Network) -> u32 {
    match network {
        Network::Regtest => RATELIMIT_REMOVAL_DELAY_MIN_REGTEST,
        Network::Mainnet | Network::Testnet => RATELIMIT_REMOVAL_DELAY_MIN_MAINNET,
    }
}

pub fn ratelimit_max_removal_delay(_network: Network) -> u32 {
    RATELIMIT_REMOVAL_DELAY_MAX
}

/// Pending delayed loosening or removal on a [`RateLimitMark`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRateLimitChange {
    pub is_removal: bool,
    pub new_cap: u64,
    pub new_window: u32,
    pub new_removal_delay: u32,
    pub announced_block: u32,
    pub effective_block: u32,
}

/// Per-`(address, property_id)` rolling-window outflow rate limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitMark {
    pub cap: u64,
    pub window_blocks: u32,
    pub removal_delay: u32,
    pub marked_block: u32,
    pub pending_change: Option<PendingRateLimitChange>,
    /// Block-aggregated counted spends within `(height - window_blocks, height]`.
    pub spent_by_block: BTreeMap<u32, u64>,
}

/// Deterministically prune `spent_by_block` entries at or before `height - window_blocks`.
/// Uses signed 64-bit subtraction so `height < window_blocks` never underflows.
pub fn prune_window(mark: &mut RateLimitMark, height: u32) {
    let cutoff: i64 = (height as i64) - (mark.window_blocks as i64);
    mark.spent_by_block.retain(|&b, _| (b as i64) > cutoff);
}

/// Read-only rolling sum of counted spends strictly within `(height - window_blocks, height]`.
pub fn window_spent(mark: &RateLimitMark, height: u32) -> u64 {
    let cutoff: i64 = (height as i64) - (mark.window_blocks as i64);
    mark.spent_by_block
        .iter()
        .filter(|(&b, _)| (b as i64) > cutoff)
        .fold(0u64, |acc, (_, &amt)| acc.saturating_add(amt))
}

/// Block height at which the oldest active spend bucket in `(height - window_blocks, height]`
/// rolls out of the window (or `None` if no spend is currently in the window).
pub fn next_budget_release_block(mark: &RateLimitMark, height: u32) -> Option<u32> {
    let cutoff: i64 = (height as i64) - (mark.window_blocks as i64);
    mark.spent_by_block
        .iter()
        .find(|(&b, &amt)| (b as i64) > cutoff && amt > 0)
        .map(|(&b, _)| b.saturating_add(mark.window_blocks))
}

impl OmniState {
    /// Read-only pre-mutation check (`RATE-LIMITED-ADDRESSES.md` §5.2).
    /// Returns `Ok(())` immediately when `FEATURE_RATELIMIT` is inactive or no mark exists.
    pub fn check_rate_limit(
        &self,
        address: &str,
        property_id: u32,
        amount: u64,
        height: u32,
    ) -> Result<(), String> {
        if amount == 0
            || self.rate_limits.is_empty()
            || !self.feature_active(FEATURE_RATELIMIT, height)
        {
            return Ok(());
        }
        let Some(mark) = self.rate_limits.get(&(address.to_string(), property_id)) else {
            return Ok(());
        };
        let spent = window_spent(mark, height);
        // Subtraction form guarantees zero overflow even when cap == MAX_INT_8_BYTES.
        if amount > mark.cap || spent > mark.cap - amount {
            return Err(format!(
                "outbound spend {} exceeds rate limit cap {} for {} on #{} (spent {} in window {})",
                amount, mark.cap, address, property_id, spent, mark.window_blocks
            ));
        }
        Ok(())
    }

    /// Record a counted outbound debit after `check_rate_limit` and balance mutation succeeded.
    pub fn record_rate_limit_spend(
        &mut self,
        address: &str,
        property_id: u32,
        amount: u64,
        height: u32,
    ) {
        if amount == 0
            || self.rate_limits.is_empty()
            || !self.feature_active(FEATURE_RATELIMIT, height)
        {
            return;
        }
        if let Some(mark) = self.rate_limits.get_mut(&(address.to_string(), property_id)) {
            prune_window(mark, height);
            let entry = mark.spent_by_block.entry(height).or_insert(0);
            *entry = entry.saturating_add(amount);
        }
    }

    /// Type 12 — `MSC_TYPE_RATELIMITED_MARK` (`RATE-LIMITED-ADDRESSES.md` §4.1).
    pub(crate) fn apply_rate_limit_mark(
        &mut self,
        tx: &ParsedOmniTx,
        block_height: u32,
        property_id: u32,
        cap: u64,
        window_blocks: u32,
        removal_delay: u32,
    ) -> Result<(), String> {
        if !self.feature_active(FEATURE_RATELIMIT, block_height) {
            return Err("FEATURE_RATELIMIT is not active at this height".to_string());
        }
        // Per-property only (A12 OPEN-3: allowWildcard = false).
        if property_id == 0 || !self.properties.contains_key(&property_id) {
            return Err(format!("RateLimitMark property #{} does not exist", property_id));
        }
        if self.is_frozen(&tx.sender, property_id) {
            return Err("RateLimitMark sender is frozen for property".to_string());
        }
        if cap == 0 || cap > MAX_INT_8_BYTES {
            return Err("RateLimitMark cap out of range [1..=MAX_INT_8_BYTES]".to_string());
        }
        let min_w = ratelimit_min_window(self.network);
        let max_w = ratelimit_max_window(self.network);
        if window_blocks < min_w || window_blocks > max_w {
            return Err(format!(
                "RateLimitMark window_blocks {} out of range [{}..={}]",
                window_blocks, min_w, max_w
            ));
        }
        let min_d = ratelimit_min_removal_delay(self.network);
        let max_d = ratelimit_max_removal_delay(self.network);
        if removal_delay < min_d || removal_delay > max_d {
            return Err(format!(
                "RateLimitMark removal_delay {} out of range [{}..={}]",
                removal_delay, min_d, max_d
            ));
        }

        let key = (tx.sender.clone(), property_id);
        if let Some(mark) = self.rate_limits.get_mut(&key) {
            // Tighten or re-affirm (including lengthening removal_delay) takes effect immediately
            // and cancels any pending removal/loosening (A12 OPEN-1).
            if cap <= mark.cap
                && window_blocks >= mark.window_blocks
                && removal_delay >= mark.removal_delay
            {
                mark.cap = cap;
                mark.window_blocks = window_blocks;
                mark.removal_delay = removal_delay;
                mark.pending_change = None;
                prune_window(mark, block_height);
                Ok(())
            } else {
                // Any loosening of cap/window OR shortening of removal_delay is delayed by
                // the mark's CURRENT removal_delay (first-announcement-wins).
                if mark.pending_change.is_some() {
                    return Err(
                        "RateLimitMark pending removal or loosening already scheduled".to_string(),
                    );
                }
                let effective_block = block_height
                    .checked_add(mark.removal_delay)
                    .ok_or("RateLimitMark effective_block overflow")?;
                mark.pending_change = Some(PendingRateLimitChange {
                    is_removal: false,
                    new_cap: cap,
                    new_window: window_blocks,
                    new_removal_delay: removal_delay,
                    announced_block: block_height,
                    effective_block,
                });
                Ok(())
            }
        } else {
            self.rate_limits.insert(
                key,
                RateLimitMark {
                    cap,
                    window_blocks,
                    removal_delay,
                    marked_block: block_height,
                    pending_change: None,
                    spent_by_block: BTreeMap::new(),
                },
            );
            Ok(())
        }
    }

    /// Type 14 — `MSC_TYPE_RATELIMITED_REMOVE` (`RATE-LIMITED-ADDRESSES.md` §4.2).
    pub(crate) fn apply_rate_limit_remove(
        &mut self,
        tx: &ParsedOmniTx,
        block_height: u32,
        property_id: u32,
    ) -> Result<(), String> {
        if !self.feature_active(FEATURE_RATELIMIT, block_height) {
            return Err("FEATURE_RATELIMIT is not active at this height".to_string());
        }
        if property_id == 0 || !self.properties.contains_key(&property_id) {
            return Err(format!(
                "RateLimitRemove property #{} does not exist",
                property_id
            ));
        }
        if self.is_frozen(&tx.sender, property_id) {
            return Err("RateLimitRemove sender is frozen for property".to_string());
        }
        let key = (tx.sender.clone(), property_id);
        let mark = self
            .rate_limits
            .get_mut(&key)
            .ok_or("RateLimitRemove: no active rate limit for property")?;
        if mark.pending_change.is_some() {
            return Err("RateLimitRemove: pending removal or loosening already scheduled".to_string());
        }
        let effective_block = block_height
            .checked_add(mark.removal_delay)
            .ok_or("RateLimitRemove effective_block overflow")?;
        mark.pending_change = Some(PendingRateLimitChange {
            is_removal: true,
            new_cap: 0,
            new_window: 0,
            new_removal_delay: mark.removal_delay,
            announced_block: block_height,
            effective_block,
        });
        Ok(())
    }

    /// Deterministic block-boundary hook (`RATE-LIMITED-ADDRESSES.md` §5.3):
    /// 1. Apply matured removals and loosenings (`effective_block <= height`).
    /// 2. Deterministically prune expired `spent_by_block` entries across all marks.
    pub fn process_rate_limit_block_begin(&mut self, height: u32) {
        if self.rate_limits.is_empty() {
            return;
        }
        let to_remove: Vec<(String, u32)> = self
            .rate_limits
            .iter()
            .filter(|(_, m)| {
                m.pending_change
                    .as_ref()
                    .is_some_and(|c| c.is_removal && c.effective_block <= height)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in to_remove {
            self.rate_limits.remove(&k);
        }
        for mark in self.rate_limits.values_mut() {
            if let Some(change) = mark.pending_change.as_ref() {
                if !change.is_removal && change.effective_block <= height {
                    let change = mark.pending_change.take().unwrap();
                    mark.cap = change.new_cap;
                    mark.window_blocks = change.new_window;
                    mark.removal_delay = change.new_removal_delay;
                }
            }
            prune_window(mark, height);
        }
    }

    /// Emergency deactivation handler (`FEATURE_RATELIMIT`, Type 65533; A12 OPEN-5).
    /// Clears all active rate-limit marks immediately so no address can be locked out of removal.
    pub fn shutdown_rate_limits(&mut self) {
        self.rate_limits.clear();
    }
}
