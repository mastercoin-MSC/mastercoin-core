//! Guardian-Reversible Savings Addresses (`FEATURE_SAVINGS = 23`, Types 10, 11, 0 v1).
//!
//! Implements the A12-decided L1 consensus rules from
//! `doc/mastercoin/design/REVERSIBLE-SENDS.md` inside `mastercoin-indexer` with zero
//! external dependencies and bit-for-bit state-hash/snapshot invariance when inactive.

use mastercoin_wire::payload::SavingsMarkSubaction;
use mastercoin_wire::{hex, Network};

use crate::dex::{FEATURE_RATELIMIT, FEATURE_SAVINGS};
use crate::parse::{decode_omni_address_bytes, ParsedOmniTx};
use crate::state::{OmniState, PROPERTY_TYPE_NONFUNGIBLE};

const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

/// Maximum concurrent active pending reversible sends per sending address
/// (`REVERSIBLE-SENDS.md` §8.6). Bounds `COMPROMISED_SWEEP` loop cost.
pub const MAX_PENDING_SENDS_PER_ADDRESS: usize = 256;

/// Minimum reversal window on mainnet & testnet (~1 hour).
pub const SAVINGS_MIN_WINDOW_MAINNET: u32 = 6;
/// Minimum reversal window on regtest.
pub const SAVINGS_MIN_WINDOW_REGTEST: u32 = 1;
/// Maximum reversal window across all networks (~90 days; A12 OPEN-2).
pub const SAVINGS_MAX_WINDOW: u32 = 12_960;
/// Minimum delayed-change floor on mainnet & testnet (~1 day; A12 OPEN-3).
pub const SAVINGS_CHANGE_MIN_DELAY_MAINNET: u32 = 144;
/// Minimum delayed-change floor on regtest.
pub const SAVINGS_CHANGE_MIN_DELAY_REGTEST: u32 = 5;

pub fn savings_min_window(network: Network) -> u32 {
    match network {
        Network::Regtest => SAVINGS_MIN_WINDOW_REGTEST,
        Network::Mainnet | Network::Testnet => SAVINGS_MIN_WINDOW_MAINNET,
    }
}

pub fn savings_max_window(_network: Network) -> u32 {
    SAVINGS_MAX_WINDOW
}

pub fn savings_change_min_delay(network: Network) -> u32 {
    match network {
        Network::Regtest => SAVINGS_CHANGE_MIN_DELAY_REGTEST,
        Network::Mainnet | Network::Testnet => SAVINGS_CHANGE_MIN_DELAY_MAINNET,
    }
}

/// Convert a 32-byte txid in Bitcoin internal byte order (as carried on the wire by
/// Type 11 subactions 1 & 3) to canonical lowercase display-order hex matching
/// `ParsedOmniTx::txid`.
pub fn txid_internal_to_display_hex(internal: &[u8; 32]) -> String {
    let mut rev = *internal;
    rev.reverse();
    hex::encode(&rev)
}

/// Pending delayed loosening, guardian rotation, or removal on a [`SavingsMark`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSavingsChange {
    /// `true` removes the mark at `effective_block`; `false` applies `new_guardian` & `new_window`.
    pub is_removal: bool,
    /// Ignored (empty) when `is_removal == true`.
    pub new_guardian: String,
    pub new_window: u32,
    pub announced_block: u32,
    pub effective_block: u32,
}

/// Active (or permanently retired `compromised`) savings mark on an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavingsMark {
    /// Guardian address (`== address` for self-reversible mode).
    pub guardian: String,
    pub window_blocks: u32,
    pub marked_block: u32,
    pub compromised: bool,
    pub pending_change: Option<PendingSavingsChange>,
}

/// In-flight reversible send held in `SAVINGS_RESERVE` until `expiry_block`, clawback,
/// early finalization, or compromised sweep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReversibleSend {
    /// Canonical lowercase display-order txid.
    pub txid: String,
    pub sender: String,
    pub receiver: String,
    /// Snapshotted at creation time (`mark[sender].guardian`, or `sender` for unmarked Type 0 v1).
    pub guardian: String,
    pub property_id: u32,
    pub amount: u64,
    pub created_block: u32,
    pub created_tx_idx: u32,
    pub expiry_block: u32,
}

impl OmniState {
    pub fn is_savings_marked(&self, address: &str) -> bool {
        self.savings_marks.contains_key(address)
    }

    pub fn is_address_compromised(&self, address: &str) -> bool {
        self.savings_marks
            .get(address)
            .map(|m| m.compromised)
            .unwrap_or(false)
    }

    pub fn savings_reserve_of(&self, address: &str, property_id: u32) -> u64 {
        self.savings_reserve
            .get(&(address.to_string(), property_id))
            .copied()
            .unwrap_or(0)
    }

    pub fn savings_incoming_pending_of(&self, address: &str, property_id: u32) -> u64 {
        self.pending_reversible_sends
            .values()
            .filter(|p| p.receiver == address && p.property_id == property_id)
            .fold(0u64, |acc, p| acc.saturating_add(p.amount))
    }

    pub fn pending_outgoing_count(&self, address: &str) -> usize {
        self.pending_reversible_sends
            .values()
            .filter(|p| p.sender == address)
            .count()
    }

    pub(crate) fn add_savings_reserve(
        &mut self,
        address: &str,
        property_id: u32,
        amount: u64,
    ) -> Result<(), String> {
        if amount == 0 {
            return Ok(());
        }
        let key = (address.to_string(), property_id);
        let cur = self.savings_reserve.get(&key).copied().unwrap_or(0);
        let next = cur
            .checked_add(amount)
            .filter(|&v| v <= MAX_INT_8_BYTES)
            .ok_or("savings_reserve overflow")?;
        self.reserve_add(address, property_id, amount)?;
        self.savings_reserve.insert(key, next);
        Ok(())
    }

    pub(crate) fn sub_savings_reserve(
        &mut self,
        address: &str,
        property_id: u32,
        amount: u64,
    ) -> Result<(), String> {
        if amount == 0 {
            return Ok(());
        }
        let key = (address.to_string(), property_id);
        let cur = self.savings_reserve.get(&key).copied().unwrap_or(0);
        if cur < amount {
            return Err("savings_reserve underflow".to_string());
        }
        self.reserve_sub(address, property_id, amount)?;
        let next = cur - amount;
        if next == 0 {
            self.savings_reserve.remove(&key);
        } else {
            self.savings_reserve.insert(key, next);
        }
        Ok(())
    }

    /// Reject non-conforming outbound transaction types from a savings-marked or
    /// compromised address (`REVERSIBLE-SENDS.md` §7).
    pub(crate) fn check_savings_outbound_allowed(
        &self,
        sender: &str,
        block_height: u32,
        action_name: &str,
    ) -> Result<(), String> {
        if self.feature_active(FEATURE_SAVINGS, block_height) && self.is_savings_marked(sender) {
            return Err(format!(
                "{} is not permitted from a savings-marked or compromised address",
                action_name
            ));
        }
        Ok(())
    }

    /// Type 10 — `MSC_TYPE_SAVINGS_MARK` (`REVERSIBLE-SENDS.md` §4.1).
    pub(crate) fn apply_savings_mark(
        &mut self,
        tx: &ParsedOmniTx,
        block_height: u32,
        subaction: SavingsMarkSubaction,
        window_blocks: u32,
    ) -> Result<(), String> {
        if !self.feature_active(FEATURE_SAVINGS, block_height) {
            return Err("FEATURE_SAVINGS is not active at this height".to_string());
        }
        let min_w = savings_min_window(self.network);
        let max_w = savings_max_window(self.network);
        let min_delay = savings_change_min_delay(self.network);

        match subaction {
            SavingsMarkSubaction::SetOrTighten => {
                let s = tx.sender.as_str();
                let g = tx.reference.as_deref().unwrap_or(s);
                if self.is_address_compromised(s) {
                    return Err("SavingsMark sender is marked COMPROMISED".to_string());
                }
                if self.is_address_compromised(g) {
                    return Err("SavingsMark guardian is marked COMPROMISED".to_string());
                }
                if window_blocks < min_w || window_blocks > max_w {
                    return Err(format!(
                        "SavingsMark window_blocks {} out of range [{}..={}]",
                        window_blocks, min_w, max_w
                    ));
                }
                if let Some(existing) = self.savings_marks.get_mut(s) {
                    if g != existing.guardian || window_blocks < existing.window_blocks {
                        return Err(
                            "SavingsMark loosening or guardian change requires subaction=2"
                                .to_string(),
                        );
                    }
                    existing.window_blocks = window_blocks;
                    existing.pending_change = None;
                } else {
                    self.savings_marks.insert(
                        s.to_string(),
                        SavingsMark {
                            guardian: g.to_string(),
                            window_blocks,
                            marked_block: block_height,
                            compromised: false,
                            pending_change: None,
                        },
                    );
                }
                Ok(())
            }
            SavingsMarkSubaction::RequestChangeOrRemove => {
                let s = tx.sender.as_str();
                let (existing_guardian, existing_window, effective_block) = {
                    let existing = self
                        .savings_marks
                        .get(s)
                        .ok_or("SavingsMark RequestChangeOrRemove requires an active mark")?;
                    if existing.compromised {
                        return Err("SavingsMark sender is marked COMPROMISED".to_string());
                    }
                    if existing.pending_change.is_some() {
                        return Err("SavingsMark pending change already exists".to_string());
                    }
                    let delay = existing.window_blocks.max(min_delay);
                    let eff = block_height
                        .checked_add(delay)
                        .ok_or("SavingsMark effective_block overflow")?;
                    (existing.guardian.clone(), existing.window_blocks, eff)
                };

                let change = if window_blocks == 0 {
                    PendingSavingsChange {
                        is_removal: true,
                        new_guardian: String::new(),
                        new_window: 0,
                        announced_block: block_height,
                        effective_block,
                    }
                } else {
                    if window_blocks < min_w || window_blocks > max_w {
                        return Err(format!(
                            "SavingsMark window_blocks {} out of range [{}..={}]",
                            window_blocks, min_w, max_w
                        ));
                    }
                    let new_g = tx.reference.as_deref().unwrap_or(s);
                    if self.is_address_compromised(new_g) {
                        return Err("SavingsMark new guardian is marked COMPROMISED".to_string());
                    }
                    if new_g == existing_guardian && window_blocks >= existing_window {
                        return Err(
                            "SavingsMark tightening or re-affirmation must use subaction=1"
                                .to_string(),
                        );
                    }
                    PendingSavingsChange {
                        is_removal: false,
                        new_guardian: new_g.to_string(),
                        new_window: window_blocks,
                        announced_block: block_height,
                        effective_block,
                    }
                };
                if let Some(existing) = self.savings_marks.get_mut(s) {
                    existing.pending_change = Some(change);
                }
                Ok(())
            }
            SavingsMarkSubaction::CancelPendingChange => {
                if window_blocks != 0 {
                    return Err(
                        "SavingsMark CancelPendingChange requires window_blocks == 0".to_string()
                    );
                }
                if self.is_address_compromised(&tx.sender) {
                    return Err("SavingsMark CancelPendingChange caller is COMPROMISED".to_string());
                }
                let (target, require_guardian) = match tx.reference.as_deref() {
                    Some(r) if !r.is_empty() && r != tx.sender.as_str() => (r, true),
                    _ => (tx.sender.as_str(), false),
                };
                let existing = self
                    .savings_marks
                    .get_mut(target)
                    .ok_or("SavingsMark CancelPendingChange target is not marked")?;
                if existing.compromised {
                    return Err("SavingsMark CancelPendingChange target is COMPROMISED".to_string());
                }
                if require_guardian && existing.guardian != tx.sender {
                    return Err(
                        "SavingsMark CancelPendingChange caller is not target's guardian"
                            .to_string(),
                    );
                }
                if existing.pending_change.is_none() {
                    return Err("SavingsMark CancelPendingChange: no pending change".to_string());
                }
                existing.pending_change = None;
                Ok(())
            }
        }
    }

    /// Create a [`PendingReversibleSend`] from either an intercepted Type 0 v0 SimpleSend
    /// (on a savings-marked sender) or a Type 0 v1 [`OmniPayload::SimpleSendReversible`].
    /// Never triggers crowdsale participation (`REVERSIBLE-SENDS.md` §7.1).
    pub(crate) fn apply_reversible_send_inner(
        &mut self,
        tx: &ParsedOmniTx,
        block_height: u32,
        tx_idx: u32,
        property_id: u32,
        amount: u64,
        explicit_window: Option<u32>,
    ) -> Result<(), String> {
        let prop = self
            .properties
            .get(&property_id)
            .ok_or_else(|| format!("property #{} does not exist", property_id))?;
        if prop.property_type == PROPERTY_TYPE_NONFUNGIBLE {
            return Err("reversible send is invalid for non-fungible properties".to_string());
        }
        if amount == 0 || amount > MAX_INT_8_BYTES {
            return Err("reversible send amount out of range".to_string());
        }
        if let Some(w) = explicit_window {
            let min_w = savings_min_window(self.network);
            let max_w = savings_max_window(self.network);
            if w < min_w || w > max_w {
                return Err(format!(
                    "SimpleSendReversible window_blocks {} out of range [{}..={}]",
                    w, min_w, max_w
                ));
            }
        }
        if self.is_frozen(&tx.sender, property_id) {
            return Err("sender is frozen".to_string());
        }
        if self.is_address_compromised(&tx.sender) {
            return Err("sender is marked COMPROMISED".to_string());
        }
        let recip = tx
            .reference
            .as_deref()
            .unwrap_or(tx.sender.as_str())
            .to_string();
        if recip == tx.sender {
            return Err("self-send is not permitted for reversible sends".to_string());
        }
        if self.pending_outgoing_count(&tx.sender) >= MAX_PENDING_SENDS_PER_ADDRESS {
            return Err(format!(
                "maximum concurrent pending sends ({}) exceeded for {}",
                MAX_PENDING_SENDS_PER_ADDRESS, tx.sender
            ));
        }

        let (guardian, effective_window) = match (self.savings_marks.get(&tx.sender), explicit_window)
        {
            (Some(mark), Some(w)) => (mark.guardian.clone(), mark.window_blocks.max(w)),
            (Some(mark), None) => (mark.guardian.clone(), mark.window_blocks),
            (None, Some(w)) => (tx.sender.clone(), w),
            (None, None) => {
                return Err("reversible send requires a savings mark or explicit window".to_string());
            }
        };

        let txid_key = tx.txid.to_ascii_lowercase();
        if self.pending_reversible_sends.contains_key(&txid_key) {
            return Err("duplicate pending reversible send txid".to_string());
        }
        if self.balance_of(&tx.sender, property_id) < amount {
            return Err(format!(
                "insufficient balance for {} on #{}: have {}, need {}",
                tx.sender,
                property_id,
                self.balance_of(&tx.sender, property_id),
                amount
            ));
        }
        self.check_rate_limit(&tx.sender, property_id, amount, block_height)?;

        let expiry_block = block_height
            .checked_add(effective_window)
            .ok_or("reversible send expiry_block overflow")?;

        self.debit(&tx.sender, property_id, amount)?;
        self.add_savings_reserve(&tx.sender, property_id, amount)?;
        self.pending_reversible_sends.insert(
            txid_key.clone(),
            PendingReversibleSend {
                txid: txid_key,
                sender: tx.sender.clone(),
                receiver: recip,
                guardian,
                property_id,
                amount,
                created_block: block_height,
                created_tx_idx: tx_idx,
                expiry_block,
            },
        );
        self.record_rate_limit_spend(&tx.sender, property_id, amount, block_height);
        Ok(())
    }

    /// Type 0 v1 — `MSC_TYPE_SIMPLE_SEND` (`version = 1`, `REVERSIBLE-SENDS.md` §4.3).
    pub(crate) fn apply_simple_send_reversible(
        &mut self,
        tx: &ParsedOmniTx,
        block_height: u32,
        tx_idx: u32,
        property_id: u32,
        amount: u64,
        window_blocks: u32,
    ) -> Result<(), String> {
        if !self.feature_active(FEATURE_SAVINGS, block_height) {
            return Err("FEATURE_SAVINGS is not active at this height".to_string());
        }
        self.apply_reversible_send_inner(
            tx,
            block_height,
            tx_idx,
            property_id,
            amount,
            Some(window_blocks),
        )
    }

    /// Type 11 subaction 1 — `CLAWBACK_SEND` (`REVERSIBLE-SENDS.md` §4.2).
    pub(crate) fn apply_savings_clawback(
        &mut self,
        tx: &ParsedOmniTx,
        block_height: u32,
        target_txid: &[u8; 32],
    ) -> Result<(), String> {
        if !self.feature_active(FEATURE_SAVINGS, block_height) {
            return Err("FEATURE_SAVINGS is not active at this height".to_string());
        }
        if self.is_address_compromised(&tx.sender) {
            return Err("SavingsClawbackSend caller is marked COMPROMISED".to_string());
        }
        let key = txid_internal_to_display_hex(target_txid);
        let pending = self
            .pending_reversible_sends
            .get(&key)
            .ok_or("pending reversible send not found")?
            .clone();
        if block_height >= pending.expiry_block {
            return Err("pending reversible send already expired".to_string());
        }
        if tx.sender != pending.sender && tx.sender != pending.guardian {
            return Err("SavingsClawbackSend caller is neither sender nor guardian".to_string());
        }
        self.pending_reversible_sends.remove(&key);
        self.sub_savings_reserve(&pending.sender, pending.property_id, pending.amount)?;
        // Intentionally permitted even if `pending.sender` is frozen (credit back to frozen BALANCE).
        self.credit(&pending.sender, pending.property_id, pending.amount)?;
        Ok(())
    }

    /// Type 11 subaction 3 — `EARLY_FINALIZE` (`REVERSIBLE-SENDS.md` §4.2).
    pub(crate) fn apply_savings_early_finalize(
        &mut self,
        tx: &ParsedOmniTx,
        block_height: u32,
        target_txid: &[u8; 32],
    ) -> Result<(), String> {
        if !self.feature_active(FEATURE_SAVINGS, block_height) {
            return Err("FEATURE_SAVINGS is not active at this height".to_string());
        }
        if self.is_address_compromised(&tx.sender) {
            return Err("SavingsEarlyFinalize caller is marked COMPROMISED".to_string());
        }
        let key = txid_internal_to_display_hex(target_txid);
        let pending = self
            .pending_reversible_sends
            .get(&key)
            .ok_or("pending reversible send not found")?
            .clone();
        if block_height >= pending.expiry_block {
            return Err("pending reversible send already expired".to_string());
        }
        if tx.sender != pending.guardian {
            return Err("SavingsEarlyFinalize caller is not the send's guardian".to_string());
        }
        if self.is_frozen(&pending.sender, pending.property_id) {
            return Err("SavingsEarlyFinalize blocked because sender is frozen".to_string());
        }
        self.pending_reversible_sends.remove(&key);
        self.sub_savings_reserve(&pending.sender, pending.property_id, pending.amount)?;
        self.credit(&pending.receiver, pending.property_id, pending.amount)?;
        Ok(())
    }

    /// Type 11 subaction 2 — `COMPROMISED_SWEEP` (`REVERSIBLE-SENDS.md` §4.2, A12 OPEN-4 & OPEN-5).
    pub(crate) fn apply_savings_compromised_sweep(
        &mut self,
        tx: &ParsedOmniTx,
        block_height: u32,
        address_bytes: &[u8],
    ) -> Result<(), String> {
        if !self.feature_active(FEATURE_SAVINGS, block_height) {
            return Err("FEATURE_SAVINGS is not active at this height".to_string());
        }
        if self.is_address_compromised(&tx.sender) {
            return Err("SavingsCompromisedSweep caller is marked COMPROMISED".to_string());
        }
        let target_addr = decode_omni_address_bytes(address_bytes, self.network)
            .ok_or("SavingsCompromisedSweep invalid target address bytes")?
            .encode();
        let recovery = tx
            .reference
            .as_deref()
            .unwrap_or(tx.sender.as_str())
            .to_string();
        if recovery == target_addr {
            return Err("SavingsCompromisedSweep recovery address cannot equal target".to_string());
        }
        if self.is_address_compromised(&recovery) {
            return Err("SavingsCompromisedSweep recovery address is COMPROMISED".to_string());
        }

        let already_compromised = {
            let mark = self
                .savings_marks
                .get(&target_addr)
                .ok_or("SavingsCompromisedSweep target is not a savings address")?;
            if mark.guardian == target_addr {
                return Err(
                    "SavingsCompromisedSweep not permitted for self-guarded savings address"
                        .to_string(),
                );
            }
            if tx.sender != mark.guardian {
                return Err("SavingsCompromisedSweep caller is not target's guardian".to_string());
            }
            mark.compromised
        };

        if already_compromised {
            let has_sweepable = self.balances.iter().any(|((addr, pid), &bal)| {
                addr == &target_addr
                    && bal > 0
                    && !self.is_frozen(addr, *pid)
                    && self
                        .properties
                        .get(pid)
                        .map(|p| p.property_type != PROPERTY_TYPE_NONFUNGIBLE)
                        .unwrap_or(false)
            });
            if !has_sweepable {
                return Err(
                    "SavingsCompromisedSweep target is already compromised with no sweepable balance"
                        .to_string(),
                );
            }
        }

        // 5a. Cancel all pending reversible sends from `target_addr` in deterministic txid order.
        let pending_txids: Vec<String> = self
            .pending_reversible_sends
            .iter()
            .filter(|(_, p)| p.sender == target_addr)
            .map(|(k, _)| k.clone())
            .collect();
        for txid in pending_txids {
            if let Some(p) = self.pending_reversible_sends.remove(&txid) {
                self.sub_savings_reserve(&p.sender, p.property_id, p.amount)?;
                self.credit(&p.sender, p.property_id, p.amount)?;
            }
        }

        // 5b. Cancel any pending savings-mark change on `target_addr`.
        if let Some(mark) = self.savings_marks.get_mut(&target_addr) {
            mark.pending_change = None;
        }

        // 5c. Cross-feature hook: cancel any pending Type 14 removal or Type 12 loosening on `S`.
        if self.feature_active(FEATURE_RATELIMIT, block_height) {
            for ((addr, _), rl) in self.rate_limits.iter_mut() {
                if addr == &target_addr {
                    rl.pending_change = None;
                }
            }
        }

        // 5d. Sweep all non-frozen fungible balances from `S` to `R_recovery` (bypasses rate limit
        // per A12 OPEN-4; skips NFTs per A12 OPEN-5).
        let to_sweep: Vec<(u32, u64)> = self
            .balances
            .iter()
            .filter(|((addr, pid), &bal)| {
                addr == &target_addr
                    && bal > 0
                    && !self.is_frozen(addr, *pid)
                    && self
                        .properties
                        .get(pid)
                        .map(|p| p.property_type != PROPERTY_TYPE_NONFUNGIBLE)
                        .unwrap_or(false)
            })
            .map(|((_, pid), &bal)| (*pid, bal))
            .collect();
        for (pid, bal) in to_sweep {
            self.debit(&target_addr, pid, bal)?;
            self.credit(&recovery, pid, bal)?;
        }

        // 5e. Permanently mark `target_addr` as `COMPROMISED`.
        if let Some(mark) = self.savings_marks.get_mut(&target_addr) {
            mark.compromised = true;
        }
        Ok(())
    }

    /// Deterministic block-boundary hook (`REVERSIBLE-SENDS.md` §5.3):
    /// 1. Finalize expired pending reversible sends (`expiry_block <= height`) in
    ///    `(created_block, created_tx_idx, txid)` order.
    /// 2. Apply matured savings-mark changes (`effective_block <= height`).
    pub fn process_savings_block_begin(&mut self, height: u32) {
        if self.savings_marks.is_empty() && self.pending_reversible_sends.is_empty() {
            return;
        }

        // Pass 1: finalize expired pending sends.
        let mut expired: Vec<PendingReversibleSend> = self
            .pending_reversible_sends
            .values()
            .filter(|p| p.expiry_block <= height)
            .cloned()
            .collect();
        expired.sort_by(|a, b| {
            a.created_block
                .cmp(&b.created_block)
                .then_with(|| a.created_tx_idx.cmp(&b.created_tx_idx))
                .then_with(|| a.txid.cmp(&b.txid))
        });
        for p in expired {
            self.pending_reversible_sends.remove(&p.txid);
            let _ = self.sub_savings_reserve(&p.sender, p.property_id, p.amount);
            if self.is_frozen(&p.sender, p.property_id) {
                let _ = self.credit(&p.sender, p.property_id, p.amount);
            } else {
                let _ = self.credit(&p.receiver, p.property_id, p.amount);
            }
        }

        // Pass 2: apply matured savings-mark changes.
        let matured_addrs: Vec<String> = self
            .savings_marks
            .iter()
            .filter(|(_, m)| {
                !m.compromised
                    && m.pending_change
                        .as_ref()
                        .is_some_and(|c| c.effective_block <= height)
            })
            .map(|(addr, _)| addr.clone())
            .collect();
        for addr in matured_addrs {
            let Some(change) = self
                .savings_marks
                .get_mut(&addr)
                .and_then(|m| m.pending_change.take())
            else {
                continue;
            };
            if change.is_removal {
                self.savings_marks.remove(&addr);
            } else if let Some(mark) = self.savings_marks.get_mut(&addr) {
                mark.guardian = change.new_guardian;
                mark.window_blocks = change.new_window;
            }
        }
    }

    /// Emergency deactivation handler (`FEATURE_SAVINGS`, Type 65533; A12 OPEN-6).
    /// Immediately returns all `SAVINGS_RESERVE` sends to their senders' `BALANCE`,
    /// then clears `pending_reversible_sends`, `savings_reserve`, and `savings_marks`.
    pub fn shutdown_savings(&mut self) {
        let pending: Vec<PendingReversibleSend> =
            self.pending_reversible_sends.values().cloned().collect();
        self.pending_reversible_sends.clear();
        for p in pending {
            let _ = self.sub_savings_reserve(&p.sender, p.property_id, p.amount);
            let _ = self.credit(&p.sender, p.property_id, p.amount);
        }
        self.savings_reserve.clear();
        self.savings_marks.clear();
    }
}
