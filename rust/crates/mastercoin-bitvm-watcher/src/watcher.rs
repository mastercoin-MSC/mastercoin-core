//! Bridge-agnostic `WatcherEngine<A: ClaimFormatAdapter>` implementing the full
//! BitVM watcher/challenger lifecycle (BITVM-WATCHER-DESIGN.md §§1–8).

use crate::addr::network_byte;
use crate::budget::{
    broadcast_parallel, BudgetAlert, DeadlineScheduler, FeeRelayPolicy, NonStandardRelay,
    ParallelRelayReport, PipelineStep,
};
use crate::bundle::BundleStore;
use crate::capital::CapitalLedger;
use crate::claim_format::{ClaimFormatAdapter, DisproofArtifact, ParsedBridgeClaim};
use crate::ledger::{
    ClaimLedger, DataUnavailableFlag, GracefulExitManager, LedgerEvent, PublicStatusPayload,
    SignedStatusReport,
};
use crate::types::{
    BundleHash, BundleProvenance, ClaimId, ClaimState, ClaimVerdict, DataEscalationStage,
    KeyDomainConfig, PegOutRecord, WatcherError,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::hash::sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Cap on independently recorded L1 peg-out burns (M-3).
pub const MAX_PEG_OUT_RECORDS: usize = 100_000;
/// Cap on `missing_detail` strings stored on a claim (M-3).
pub const MAX_MISSING_DETAIL_BYTES: usize = 512;
/// Minimum confirmations before a claim or burn is treated as observed (M-2).
pub const MIN_OBSERVE_CONFIRMATIONS: u64 = 1;
/// Magic for the durable consumed-burn snapshot (`"MCBC"`).
pub const CONSUMED_BURN_SNAPSHOT_MAGIC: &[u8; 4] = b"MCBC";
/// Snapshot format version.
pub const CONSUMED_BURN_SNAPSHOT_VERSION: u8 = 1;
const CONSUMED_BURN_ENTRY_LEN: usize = 32 + 32 + 8;
const MAX_CONSUMED_BURN_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

/// Burn consumed because the operator withdrawal stood.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ConsumedBurn {
    claim_id: ClaimId,
    confirmed_height: u64,
}

/// Tracked claim record held by `WatcherEngine`.
#[derive(Clone, Debug)]
pub struct TrackedClaim {
    pub parsed: ParsedBridgeClaim,
    pub window_close_ts: u64,
    pub state: ClaimState,
    pub pinned_bundle: Option<BundleHash>,
    pub disproof: Option<DisproofArtifact>,
}

/// Complete bridge-agnostic watcher/challenger service engine (§1–§8).
pub struct WatcherEngine<A: ClaimFormatAdapter> {
    adapter: A,
    keys: KeyDomainConfig,
    relay_policy: FeeRelayPolicy,
    scheduler: DeadlineScheduler,
    bundles: BundleStore,
    capital: CapitalLedger,
    ledger: ClaimLedger,
    exit_mgr: GracefulExitManager,
    claims: BTreeMap<ClaimId, TrackedClaim>,
    peg_outs: BTreeMap<[u8; 32], PegOutRecord>,
    consumed_burns: BTreeMap<[u8; 32], ConsumedBurn>,
    /// v1 human-confirmation gate for disproof broadcast (§8.1).
    require_human_broadcast_confirm: bool,
    verification_fee_per_claim_sats: u64,
    epoch: u64,
    btc_height: u64,
    verified_clean_count: usize,
    disputes_filed_count: usize,
    disputes_won_count: usize,
    disputes_lost_count: usize,
}

impl<A: ClaimFormatAdapter> WatcherEngine<A> {
    pub fn new(
        adapter: A,
        keys: KeyDomainConfig,
        relay_policy: FeeRelayPolicy,
        capital: CapitalLedger,
        require_human_broadcast_confirm: bool,
        verification_fee_per_claim_sats: u64,
    ) -> Result<Self, WatcherError> {
        keys.validate()?;
        relay_policy.validate()?;
        if adapter.network() != keys.network {
            return Err(WatcherError::InvalidInput(
                "adapter network must match KeyDomainConfig.network".into(),
            ));
        }
        if relay_policy.per_dispute_fee_ceiling_sats > capital.per_dispute_budget_sats() {
            return Err(WatcherError::InvalidInput(
                "relay per_dispute_fee_ceiling_sats exceeds capital per_dispute_budget_sats (§5)"
                    .into(),
            ));
        }
        let network = keys.network;
        Ok(Self {
            adapter,
            keys,
            relay_policy,
            scheduler: DeadlineScheduler::new(),
            bundles: BundleStore::new(),
            capital,
            ledger: ClaimLedger::with_network(network),
            exit_mgr: GracefulExitManager::new(),
            claims: BTreeMap::new(),
            peg_outs: BTreeMap::new(),
            consumed_burns: BTreeMap::new(),
            require_human_broadcast_confirm,
            verification_fee_per_claim_sats,
            epoch: 0,
            btc_height: 0,
            verified_clean_count: 0,
            disputes_filed_count: 0,
            disputes_won_count: 0,
            disputes_lost_count: 0,
        })
    }

    pub fn adapter(&self) -> &A {
        &self.adapter
    }

    pub fn ledger(&self) -> &ClaimLedger {
        &self.ledger
    }

    pub fn bundles(&self) -> &BundleStore {
        &self.bundles
    }

    pub fn capital(&self) -> &CapitalLedger {
        &self.capital
    }

    pub fn scheduler(&self) -> &DeadlineScheduler {
        &self.scheduler
    }

    pub fn claim(&self, id: ClaimId) -> Option<&TrackedClaim> {
        self.claims.get(&id)
    }

    pub fn consumed_burn(&self, burn_txid: &[u8; 32]) -> Option<ClaimId> {
        self.consumed_burns.get(burn_txid).map(|c| c.claim_id)
    }

    /// Mark a burn consumed because the operator withdrawal stands.
    /// The first consuming claim is kept if the burn is already recorded.
    fn consume_burn(&mut self, burn_txid: [u8; 32], claim_id: ClaimId, confirmed_height: u64) {
        self.consumed_burns
            .entry(burn_txid)
            .or_insert(ConsumedBurn {
                claim_id,
                confirmed_height,
            });
    }

    fn claim_consumes_burn(state: &ClaimState) -> bool {
        matches!(
            state,
            ClaimState::VerifiedClean { .. }
                | ClaimState::WindowExpiredUnchallenged
                | ClaimState::DisputeResolved { won: false, .. }
                | ClaimState::ClaimFraudNoChunkDisproof {
                    window_closed: true,
                    ..
                }
                | ClaimState::DisproofReadyAwaitingHumanConfirm {
                    window_closed: true,
                    ..
                }
        )
    }

    /// A burn may be freed only when no surviving claim still stands on it in a
    /// consuming state. If the recorded owner is dropped or reverted, transfer
    /// the marker to a surviving consumer. A non-owner cannot free the burn.
    fn surviving_consumer(
        &self,
        burn_txid: [u8; 32],
        except: Option<ClaimId>,
    ) -> Option<(ClaimId, u64)> {
        self.claims.iter().find_map(|(id, claim)| {
            if except == Some(*id) {
                return None;
            }
            if claim.parsed.asserted_burn_txid == burn_txid
                && Self::claim_consumes_burn(&claim.state)
            {
                Some((*id, claim.parsed.confirmed_height))
            } else {
                None
            }
        })
    }

    fn release_or_transfer_consumed_burn(&mut self, burn_txid: [u8; 32], claim_id: ClaimId) {
        let Some(rec) = self.consumed_burns.get(&burn_txid).copied() else {
            return;
        };
        if rec.claim_id != claim_id {
            return;
        }
        if let Some((survivor, height)) = self.surviving_consumer(burn_txid, Some(claim_id)) {
            self.consumed_burns.insert(
                burn_txid,
                ConsumedBurn {
                    claim_id: survivor,
                    confirmed_height: height,
                },
            );
        } else {
            self.consumed_burns.remove(&burn_txid);
        }
    }

    fn standing_consumed_burns(&self) -> BTreeSet<[u8; 32]> {
        self.consumed_burns
            .keys()
            .copied()
            .filter(|burn| self.surviving_consumer(*burn, None).is_some())
            .collect()
    }

    fn peg_out_slice(&self) -> Vec<PegOutRecord> {
        self.peg_outs.values().cloned().collect()
    }

    fn consumed_set(&self) -> BTreeSet<[u8; 32]> {
        self.consumed_burns.keys().copied().collect()
    }

    fn open_claim_ids(&self) -> BTreeSet<ClaimId> {
        self.claims
            .iter()
            .filter(|(_, c)| !claim_is_closed(&c.state))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Record an independently observed Mastercoin/Bitcoin L1 peg-out burn (§1.1 #3).
    pub fn record_l1_peg_out(&mut self, record: PegOutRecord) -> Result<(), WatcherError> {
        if record.burn_txid == [0u8; 32] {
            return Err(WatcherError::InvalidInput(
                "peg-out burn_txid must be non-zero".into(),
            ));
        }
        if record.instance_id.0 == [0u8; 32] {
            return Err(WatcherError::InvalidInput(
                "peg-out instance_id must be non-zero".into(),
            ));
        }
        if record.amount_sats == 0 {
            return Err(WatcherError::InvalidInput(
                "peg-out amount_sats must be > 0".into(),
            ));
        }
        if record.confirmations < MIN_OBSERVE_CONFIRMATIONS {
            return Err(WatcherError::InvalidInput(
                "peg-out burn is unconfirmed".into(),
            ));
        }
        crate::addr::reject_forbidden_destination(&record.btc_destination, self.keys.network)?;
        if let Some(existing) = self.peg_outs.get_mut(&record.burn_txid) {
            if existing.instance_id != record.instance_id
                || existing.property_id != record.property_id
                || existing.amount_sats != record.amount_sats
                || existing.btc_destination != record.btc_destination
                || existing.l1_height != record.l1_height
                || record.confirmations < existing.confirmations
            {
                return Err(WatcherError::InvalidInput(
                    "conflicting peg-out record for the same burn_txid".into(),
                ));
            }
            if record.confirmations > existing.confirmations {
                existing.confirmations = record.confirmations;
            }
            return Ok(());
        }
        if self.peg_outs.len() >= MAX_PEG_OUT_RECORDS {
            return Err(WatcherError::InvalidInput(
                "peg-out record cap reached".into(),
            ));
        }
        self.peg_outs.insert(record.burn_txid, record);
        Ok(())
    }

    pub fn update_chain_tip(&mut self, btc_height: u64) {
        if btc_height > self.btc_height {
            self.btc_height = btc_height;
        }
    }

    /// Drop claims and burns confirmed above `new_tip` after a reorg (M-2).
    pub fn rollback_to_height(&mut self, new_tip: u64) {
        let dropped_claims: Vec<ClaimId> = self
            .claims
            .iter()
            .filter(|(_, c)| c.parsed.confirmed_height > new_tip)
            .map(|(id, _)| *id)
            .collect();
        for id in dropped_claims {
            if let Some(claim) = self.claims.remove(&id) {
                self.scheduler.remove_claim(id);
                self.exit_mgr.mark_tail_claim_resolved(id);
                if Self::claim_consumes_burn(&claim.state) {
                    self.release_or_transfer_consumed_burn(claim.parsed.asserted_burn_txid, id);
                }
                if matches!(claim.state, ClaimState::VerifiedClean { .. }) {
                    self.verified_clean_count = self.verified_clean_count.saturating_sub(1);
                }
                if matches!(claim.state, ClaimState::DisputeBroadcast { .. }) {
                    let _ = self.capital.release_reservation(id);
                }
            }
        }
        self.peg_outs.retain(|_, p| p.l1_height <= new_tip);
        // Keep a marker while any surviving consuming claim stands on the burn.
        // A snapshot-restored marker with no claim map entry stays only while
        // its recorded height is at or below the new tip.
        let standing = self.standing_consumed_burns();
        for burn in &standing {
            if let Some((survivor, height)) = self.surviving_consumer(*burn, None) {
                self.consumed_burns.insert(
                    *burn,
                    ConsumedBurn {
                        claim_id: survivor,
                        confirmed_height: height,
                    },
                );
            }
        }
        self.consumed_burns.retain(|burn, rec| {
            if standing.contains(burn) {
                return true;
            }
            if rec.confirmed_height > new_tip {
                return false;
            }
            match self.claims.get(&rec.claim_id) {
                Some(c) => Self::claim_consumes_burn(&c.state),
                None => true,
            }
        });
        if new_tip < self.btc_height {
            self.btc_height = new_tip;
        }
    }

    /// Drop burn records above `new_tip`. A `VerifiedClean` claim whose burn
    /// disappeared is no longer clean: revert it, free the burn, and put the
    /// claim back on the deadline clock so it can be verified again.
    pub fn reorg_drop_burns_above(&mut self, new_tip: u64) {
        self.peg_outs.retain(|_, p| p.l1_height <= new_tip);
        let surviving_burns: BTreeSet<[u8; 32]> = self.peg_outs.keys().copied().collect();
        let reverted: Vec<ClaimId> = self
            .claims
            .iter()
            .filter(|(_, c)| {
                matches!(c.state, ClaimState::VerifiedClean { .. })
                    && !surviving_burns.contains(&c.parsed.asserted_burn_txid)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in reverted {
            let (burn, confirmed_ts, pinned) = {
                let c = self.claims.get(&id).unwrap();
                (
                    c.parsed.asserted_burn_txid,
                    c.parsed.confirmed_ts,
                    c.pinned_bundle,
                )
            };
            self.release_or_transfer_consumed_burn(burn, id);
            self.verified_clean_count = self.verified_clean_count.saturating_sub(1);
            if let Some(c) = self.claims.get_mut(&id) {
                c.state = match pinned {
                    Some(bundle_hash) => ClaimState::DataPinned {
                        bundle_hash,
                        provenance: BundleProvenance::IndependentSource,
                    },
                    None => ClaimState::Observed,
                };
            }
            let _ =
                self.scheduler
                    .track_claim(id, confirmed_ts, self.adapter.challenge_window_secs());
        }
        // `new_tip` here is a burn-height cutoff, not a claim-height cutoff.
        // Keep a marker while any surviving consuming claim stands on the burn,
        // even if the burn record itself was reorged away.
        let standing = self.standing_consumed_burns();
        for burn in &standing {
            if let Some((survivor, height)) = self.surviving_consumer(*burn, None) {
                self.consumed_burns.insert(
                    *burn,
                    ConsumedBurn {
                        claim_id: survivor,
                        confirmed_height: height,
                    },
                );
            }
        }
        self.consumed_burns.retain(|burn, rec| {
            if standing.contains(burn) {
                return true;
            }
            if surviving_burns.contains(burn) {
                return true;
            }
            match self.claims.get(&rec.claim_id) {
                Some(c) => Self::claim_consumes_burn(&c.state),
                None => rec.confirmed_height > 0,
            }
        });
    }

    /// Expire claims whose challenge window has closed without a dispute in flight (H-4).
    /// Broadcast disputes stay resolvable after the window. A no-chunk fraud or an
    /// unbroadcast disproof keeps its state label, but window closure means the
    /// operator withdrawal stands: consume the burn and unblock graceful exit.
    pub fn expire_closed_windows(&mut self, now_ts: u64) {
        let expired: Vec<ClaimId> = self
            .claims
            .iter()
            .filter(|(_, c)| now_ts >= c.window_close_ts && claim_is_expirable(&c.state))
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.scheduler.remove_claim(id);
            self.exit_mgr.mark_tail_claim_resolved(id);
            if let Some(c) = self.claims.get_mut(&id) {
                let burn = c.parsed.asserted_burn_txid;
                let height = c.parsed.confirmed_height;
                c.state = ClaimState::WindowExpiredUnchallenged;
                c.disproof = None;
                self.consume_burn(burn, id, height);
            }
            self.ledger
                .append(now_ts, LedgerEvent::ClaimWindowExpired { claim_id: id });
        }

        let standing_fraud: Vec<ClaimId> = self
            .claims
            .iter()
            .filter(|(_, c)| {
                now_ts >= c.window_close_ts
                    && matches!(
                        c.state,
                        ClaimState::ClaimFraudNoChunkDisproof {
                            window_closed: false,
                            ..
                        } | ClaimState::DisproofReadyAwaitingHumanConfirm {
                            window_closed: false,
                            ..
                        }
                    )
            })
            .map(|(id, _)| *id)
            .collect();
        for id in standing_fraud {
            self.scheduler.remove_claim(id);
            self.exit_mgr.mark_tail_claim_resolved(id);
            if let Some(c) = self.claims.get_mut(&id) {
                let burn = c.parsed.asserted_burn_txid;
                let height = c.parsed.confirmed_height;
                match &mut c.state {
                    ClaimState::ClaimFraudNoChunkDisproof { window_closed, .. } => {
                        *window_closed = true;
                    }
                    ClaimState::DisproofReadyAwaitingHumanConfirm { window_closed, .. } => {
                        *window_closed = true;
                    }
                    _ => {}
                }
                self.consume_burn(burn, id, height);
            }
            self.ledger
                .append(now_ts, LedgerEvent::ClaimWindowExpired { claim_id: id });
        }
    }

    /// Step 1 (§1.1): Observe a new operator claim on Bitcoin L1 and register its deadline clock.
    pub fn observe_claim(
        &mut self,
        claim_id: ClaimId,
        raw_claim: &[u8],
        confirmed_height: u64,
        confirmed_ts: u64,
    ) -> Result<&TrackedClaim, WatcherError> {
        if self.exit_mgr.notice().map(|n| n.completed).unwrap_or(false) {
            return Err(WatcherError::GracefulExitViolation(
                "watcher has completed graceful exit and no longer accepts claims".into(),
            ));
        }
        if confirmed_height == 0 {
            return Err(WatcherError::InvalidInput(
                "claim confirmed_height must be > 0".into(),
            ));
        }
        if self.claims.contains_key(&claim_id) {
            return Err(WatcherError::DuplicateClaim(claim_id));
        }
        let parsed =
            self.adapter
                .parse_claim(claim_id, raw_claim, confirmed_height, confirmed_ts)?;
        let window_secs = self.adapter.challenge_window_secs();
        let window_close_ts = confirmed_ts
            .checked_add(window_secs)
            .ok_or(WatcherError::ArithmeticOverflow("window_close_ts"))?;
        self.scheduler
            .track_claim(claim_id, confirmed_ts, window_secs)?;
        // Detection completed by observation; remaining fetch/pin time is DataFetchPin (H-6).
        let _ = self
            .scheduler
            .advance_step(claim_id, PipelineStep::DataFetchPin, confirmed_ts)?;
        self.update_chain_tip(confirmed_height);
        self.ledger.append(
            confirmed_ts,
            LedgerEvent::ClaimObserved {
                claim_id,
                operator: parsed.operator,
                amount_sats: parsed.amount_sats,
                confirmed_height,
                window_close_ts,
            },
        );
        if self.exit_mgr.is_exiting_or_completed() {
            self.exit_mgr.add_tail_claim(claim_id);
        }
        self.claims.insert(
            claim_id,
            TrackedClaim {
                parsed,
                window_close_ts,
                state: ClaimState::Observed,
                pinned_bundle: None,
                disproof: None,
            },
        );
        Ok(self.claims.get(&claim_id).unwrap())
    }

    /// Step 2 (§1.1, §3): Hash-pin the claim's assert/challenge data bundle before verification.
    pub fn pin_claim_bundle(
        &mut self,
        claim_id: ClaimId,
        bundle_bytes: Vec<u8>,
        expected_hash: Option<BundleHash>,
        provenance: BundleProvenance,
        now_ts: u64,
        independent_mirror_pinned: bool,
    ) -> Result<(BundleHash, BudgetAlert), WatcherError> {
        let (window_close_ts, state) = {
            let c = self
                .claims
                .get(&claim_id)
                .ok_or(WatcherError::UnknownClaim(claim_id))?;
            (c.window_close_ts, c.state.clone())
        };
        if !matches!(
            state,
            ClaimState::Observed | ClaimState::DataUnavailable { .. }
        ) {
            return Err(WatcherError::InvalidInput(format!(
                "pin_claim_bundle refused in state {state:?}"
            )));
        }
        let bundle_hash = self.bundles.pin_bundle(
            bundle_bytes,
            expected_hash,
            provenance,
            now_ts,
            window_close_ts,
            independent_mirror_pinned,
        )?;
        let alert = self
            .scheduler
            .advance_step(claim_id, PipelineStep::Verification, now_ts)?;
        self.ledger.append(
            now_ts,
            LedgerEvent::BundlePinned {
                claim_id,
                bundle_hash,
                provenance,
            },
        );
        let claim = self.claims.get_mut(&claim_id).unwrap();
        claim.pinned_bundle = Some(bundle_hash);
        claim.state = ClaimState::DataPinned {
            bundle_hash,
            provenance,
        };
        Ok((bundle_hash, alert))
    }

    /// Step 2b (§3.4): Withheld-data escalation ladder — never silently skip or mark verified!
    pub fn escalate_missing_data(
        &mut self,
        claim_id: ClaimId,
        stage: DataEscalationStage,
        missing_detail: impl Into<String>,
        now_ts: u64,
    ) -> Result<(), WatcherError> {
        if stage == DataEscalationStage::Healthy {
            return Err(WatcherError::InvalidInput(
                "cannot escalate missing data to Healthy stage".into(),
            ));
        }
        let mut detail = missing_detail.into();
        if detail.len() > MAX_MISSING_DETAIL_BYTES {
            detail.truncate(MAX_MISSING_DETAIL_BYTES);
        }
        let (operator, state) = {
            let c = self
                .claims
                .get(&claim_id)
                .ok_or(WatcherError::UnknownClaim(claim_id))?;
            (c.parsed.operator, c.state.clone())
        };
        if claim_is_closed(&state)
            || matches!(
                state,
                ClaimState::DisputeBroadcast { .. }
                    | ClaimState::DisproofReadyAwaitingHumanConfirm { .. }
            )
        {
            return Err(WatcherError::InvalidInput(format!(
                "escalate_missing_data refused in state {state:?}"
            )));
        }
        self.ledger.append(
            now_ts,
            LedgerEvent::DataUnavailableEscalated {
                claim_id,
                operator,
                stage,
                missing_detail: detail.clone(),
            },
        );
        let claim = self.claims.get_mut(&claim_id).unwrap();
        claim.state = ClaimState::DataUnavailable {
            stage,
            missing_detail: detail,
        };
        Ok(())
    }

    /// Step 3 (§1.1, §4, §7.2): Verify pinned bundle against independent L1 records.
    /// If fraudulent, constructs the disproof AND runs mandatory independent re-check (§4).
    pub fn verify_and_prepare_disproof(
        &mut self,
        claim_id: ClaimId,
        now_ts: u64,
    ) -> Result<(ClaimVerdict, BudgetAlert), WatcherError> {
        self.expire_closed_windows(now_ts);
        let (parsed, bundle_hash, state) = {
            let c = self
                .claims
                .get(&claim_id)
                .ok_or(WatcherError::UnknownClaim(claim_id))?;
            (c.parsed.clone(), c.pinned_bundle, c.state.clone())
        };
        if !matches!(
            state,
            ClaimState::Observed
                | ClaimState::DataPinned { .. }
                | ClaimState::DataUnavailable { .. }
        ) {
            return Err(WatcherError::InvalidInput(format!(
                "verify_and_prepare_disproof refused in state {state:?}"
            )));
        }
        let bundle_hash = match bundle_hash {
            Some(h) => h,
            None => {
                self.escalate_missing_data(
                    claim_id,
                    DataEscalationStage::PublicDataUnavailable,
                    "assert bundle missing / withheld (§3.4)",
                    now_ts,
                )?;
                return Ok((
                    ClaimVerdict::Unverifiable {
                        reason: "assert bundle missing / withheld (§3.4)".into(),
                    },
                    BudgetAlert::FullBudgetExceeded,
                ));
            }
        };
        if !matches!(state, ClaimState::DataPinned { .. }) {
            return Err(WatcherError::InvalidInput(format!(
                "verify_and_prepare_disproof requires DataPinned, got {state:?}"
            )));
        }
        // Re-verify SHA-256 hash on every read (§3.3).
        let bundle_bytes = self.bundles.read_verified(bundle_hash)?.bytes.clone();
        let peg_outs = self.peg_out_slice();
        let consumed = self.consumed_set();
        let verdict = self
            .adapter
            .verify_claim(&parsed, &bundle_bytes, &peg_outs, &consumed)?;

        match &verdict {
            ClaimVerdict::Clean { basis_hash } => {
                let alert =
                    self.scheduler
                        .advance_step(claim_id, PipelineStep::Verification, now_ts)?;
                self.scheduler.remove_claim(claim_id);
                self.exit_mgr.mark_tail_claim_resolved(claim_id);
                self.verified_clean_count += 1;
                self.consume_burn(parsed.asserted_burn_txid, claim_id, parsed.confirmed_height);
                self.capital
                    .credit_verification_fee(self.verification_fee_per_claim_sats)?;
                self.ledger.append(
                    now_ts,
                    LedgerEvent::ClaimVerifiedClean {
                        claim_id,
                        basis_hash: *basis_hash,
                    },
                );
                self.claims.get_mut(&claim_id).unwrap().state = ClaimState::VerifiedClean {
                    basis_hash: *basis_hash,
                };
                Ok((verdict, alert))
            }
            ClaimVerdict::Fraudulent {
                reason,
                first_false_chunk,
            } => {
                let chunk_false = self
                    .adapter
                    .chunk_disproof_applies(&parsed, &bundle_bytes, *first_false_chunk)
                    .unwrap_or(false);
                if !chunk_false {
                    self.capital
                        .credit_verification_fee(self.verification_fee_per_claim_sats)?;
                    self.ledger.append(
                        now_ts,
                        LedgerEvent::ClaimLevelFraud {
                            claim_id,
                            reason: reason.clone(),
                        },
                    );
                    let c = self.claims.get_mut(&claim_id).unwrap();
                    c.state = ClaimState::ClaimFraudNoChunkDisproof {
                        reason: reason.clone(),
                        window_closed: false,
                    };
                    c.disproof = None;
                    return Ok((verdict, BudgetAlert::WithinBudget));
                }
                let alert = self.scheduler.advance_step(
                    claim_id,
                    PipelineStep::DisproofConstruction,
                    now_ts,
                )?;
                let disproof =
                    self.adapter
                        .construct_disproof(&parsed, &bundle_bytes, *first_false_chunk)?;
                // Mandatory independent re-check (§4 & §7.2): never skipped to save time.
                self.adapter.recheck_disproof(
                    &parsed,
                    &bundle_bytes,
                    &disproof,
                    &peg_outs,
                    &consumed,
                )?;
                self.bundles.lock_for_dispute(bundle_hash)?;
                self.capital
                    .credit_verification_fee(self.verification_fee_per_claim_sats)?;
                self.ledger.append(
                    now_ts,
                    LedgerEvent::FraudDetectedAndRechecked {
                        claim_id,
                        first_false_chunk: *first_false_chunk,
                        disproof_hash: disproof.disproof_hash,
                    },
                );
                let c = self.claims.get_mut(&claim_id).unwrap();
                c.state = ClaimState::DisproofReadyAwaitingHumanConfirm {
                    reason: reason.clone(),
                    disproof_hash: disproof.disproof_hash,
                    window_closed: false,
                };
                c.disproof = Some(disproof);
                Ok((verdict, alert))
            }
            ClaimVerdict::Unverifiable { reason } => {
                self.escalate_missing_data(
                    claim_id,
                    DataEscalationStage::PublicDataUnavailable,
                    reason.clone(),
                    now_ts,
                )?;
                Ok((verdict, BudgetAlert::FullBudgetExceeded))
            }
        }
    }

    /// Step 4 (§4.3, §5, §8.1): Reserve dispute budget from float and broadcast re-checked
    /// disproof across >=3 independent non-standard miner relay paths in parallel.
    pub fn broadcast_disproof(
        &mut self,
        claim_id: ClaimId,
        human_confirmed: bool,
        unconfirmed_blocks: u64,
        relay: &mut dyn NonStandardRelay,
        now_ts: u64,
    ) -> Result<ParallelRelayReport, WatcherError> {
        if self.require_human_broadcast_confirm && !human_confirmed {
            return Err(WatcherError::HumanConfirmationRequired(claim_id));
        }
        let (window_close_ts, disproof_bytes, state) = {
            let c = self
                .claims
                .get(&claim_id)
                .ok_or(WatcherError::UnknownClaim(claim_id))?;
            let dp = c.disproof.as_ref().ok_or_else(|| {
                WatcherError::InvalidInput("no re-checked disproof prepared for claim".into())
            })?;
            (
                c.window_close_ts,
                dp.disproof_bytes.clone(),
                c.state.clone(),
            )
        };
        if !matches!(state, ClaimState::DisproofReadyAwaitingHumanConfirm { .. }) {
            return Err(WatcherError::InvalidInput(format!(
                "broadcast_disproof refused in state {state:?}"
            )));
        }
        if now_ts >= window_close_ts {
            return Err(WatcherError::BudgetExceeded {
                step: "broadcast_confirmation",
                elapsed_secs: now_ts.saturating_sub(window_close_ts),
                budget_secs: 0,
            });
        }
        let (fee_sats, bumps) = self
            .relay_policy
            .fee_for_unconfirmed_blocks(unconfirmed_blocks);
        self.capital.reserve_for_dispute(claim_id)?;
        let report = match broadcast_parallel(&self.relay_policy, relay, &disproof_bytes) {
            Ok(r) => r,
            Err(e) => {
                // Reservation stays until settle or explicit release on failed broadcast.
                let _ = self.capital.release_reservation(claim_id);
                return Err(e);
            }
        };
        let _ = self
            .scheduler
            .advance_step(claim_id, PipelineStep::BroadcastConfirmation, now_ts);
        self.disputes_filed_count += 1;
        self.ledger.append(
            now_ts,
            LedgerEvent::DisputeBroadcast {
                claim_id,
                disproof_txid: report.txid,
                fee_sats,
            },
        );
        self.claims.get_mut(&claim_id).unwrap().state = ClaimState::DisputeBroadcast {
            disproof_txid: report.txid,
            fee_sats,
            bumps,
        };
        Ok(report)
    }

    /// Record on-chain dispute resolution, settle float + slash recovery, and clear deadline (§5).
    pub fn resolve_dispute(
        &mut self,
        claim_id: ClaimId,
        won: bool,
        actual_fee_spent_sats: u64,
        slash_recovered_sats: u64,
        now_ts: u64,
    ) -> Result<(), WatcherError> {
        let state = self
            .claims
            .get(&claim_id)
            .ok_or(WatcherError::UnknownClaim(claim_id))?
            .state
            .clone();
        if !matches!(state, ClaimState::DisputeBroadcast { .. }) {
            return Err(WatcherError::InvalidInput(format!(
                "resolve_dispute refused in state {state:?}"
            )));
        }
        self.capital
            .settle_dispute(claim_id, actual_fee_spent_sats, slash_recovered_sats)?;
        self.scheduler.remove_claim(claim_id);
        self.exit_mgr.mark_tail_claim_resolved(claim_id);
        if won {
            self.disputes_won_count += 1;
        } else {
            self.disputes_lost_count += 1;
        }
        self.ledger.append(
            now_ts,
            LedgerEvent::DisputeResolved {
                claim_id,
                won,
                actual_fee_sats: actual_fee_spent_sats,
                slash_recovered_sats,
            },
        );
        let (burn, height) = {
            let c = self.claims.get(&claim_id).unwrap();
            (c.parsed.asserted_burn_txid, c.parsed.confirmed_height)
        };
        let c = self.claims.get_mut(&claim_id).unwrap();
        c.state = ClaimState::DisputeResolved {
            won,
            slash_recovered_sats,
        };
        c.disproof = None;
        if !won {
            // Dispute lost: the operator withdrawal stands, so the burn is spent.
            self.consume_burn(burn, claim_id, height);
        } else {
            // A won dispute means the withdrawal did not stand. Release only if
            // this claim owns the marker and no other consuming claim survives.
            self.release_or_transfer_consumed_burn(burn, claim_id);
        }
        Ok(())
    }

    /// Snapshot API for callers. A fresh engine starts with an empty consumed
    /// set; the shipped drill binary does not save or load this file. A caller
    /// that wants replay protection after its own process restart must save
    /// after consumption and load before verifying.
    pub fn save_consumed_burns(&self, path: impl AsRef<Path>) -> Result<(), WatcherError> {
        let bytes = self.encode_consumed_burns()?;
        let path = path.as_ref();
        let tmp = {
            let mut raw = path.as_os_str().to_os_string();
            raw.push(".tmp");
            std::path::PathBuf::from(raw)
        };
        fs::write(&tmp, &bytes).map_err(|e| {
            WatcherError::InvalidInput(format!("consumed-burn snapshot write failed: {e}"))
        })?;
        fs::rename(&tmp, path).map_err(|e| {
            WatcherError::InvalidInput(format!("consumed-burn snapshot rename failed: {e}"))
        })?;
        Ok(())
    }

    /// Restore consumed burns from a snapshot written by [`Self::save_consumed_burns`].
    /// Callers must invoke this; constructing a new engine does not load anything.
    pub fn load_consumed_burns(&mut self, path: impl AsRef<Path>) -> Result<usize, WatcherError> {
        let path = path.as_ref();
        let meta = fs::metadata(path).map_err(|e| {
            WatcherError::InvalidInput(format!("consumed-burn snapshot missing: {e}"))
        })?;
        if meta.len() as usize > MAX_CONSUMED_BURN_SNAPSHOT_BYTES {
            return Err(WatcherError::InvalidInput(
                "consumed-burn snapshot exceeds size cap".into(),
            ));
        }
        let bytes = fs::read(path).map_err(|e| {
            WatcherError::InvalidInput(format!("consumed-burn snapshot read failed: {e}"))
        })?;
        self.decode_consumed_burns(&bytes)
    }

    fn encode_consumed_burns(&self) -> Result<Vec<u8>, WatcherError> {
        let count = u32::try_from(self.consumed_burns.len())
            .map_err(|_| WatcherError::InvalidInput("consumed-burn count exceeds u32".into()))?;
        let mut out =
            Vec::with_capacity(10 + self.consumed_burns.len() * CONSUMED_BURN_ENTRY_LEN + 32);
        out.extend_from_slice(CONSUMED_BURN_SNAPSHOT_MAGIC);
        out.push(CONSUMED_BURN_SNAPSHOT_VERSION);
        out.push(network_byte(self.keys.network));
        out.extend_from_slice(&count.to_be_bytes());
        for (burn, rec) in &self.consumed_burns {
            out.extend_from_slice(burn);
            out.extend_from_slice(&rec.claim_id.0);
            out.extend_from_slice(&rec.confirmed_height.to_be_bytes());
        }
        let digest = sha256(&out);
        out.extend_from_slice(&digest);
        Ok(out)
    }

    fn decode_consumed_burns(&mut self, bytes: &[u8]) -> Result<usize, WatcherError> {
        if bytes.len() < 10 + 32 {
            return Err(WatcherError::InvalidInput(
                "consumed-burn snapshot truncated".into(),
            ));
        }
        let (body, digest) = bytes.split_at(bytes.len() - 32);
        if sha256(body) != digest {
            return Err(WatcherError::InvalidInput(
                "consumed-burn snapshot checksum mismatch".into(),
            ));
        }
        if &body[0..4] != CONSUMED_BURN_SNAPSHOT_MAGIC {
            return Err(WatcherError::InvalidInput(
                "consumed-burn snapshot magic mismatch".into(),
            ));
        }
        if body[4] != CONSUMED_BURN_SNAPSHOT_VERSION {
            return Err(WatcherError::InvalidInput(
                "consumed-burn snapshot version mismatch".into(),
            ));
        }
        if body[5] != network_byte(self.keys.network) {
            return Err(WatcherError::InvalidInput(
                "consumed-burn snapshot network mismatch".into(),
            ));
        }
        let count = u32::from_be_bytes(body[6..10].try_into().unwrap()) as usize;
        let expected = 10 + count.saturating_mul(CONSUMED_BURN_ENTRY_LEN);
        if body.len() != expected {
            return Err(WatcherError::InvalidInput(
                "consumed-burn snapshot length mismatch".into(),
            ));
        }
        let mut loaded = BTreeMap::new();
        for i in 0..count {
            let off = 10 + i * CONSUMED_BURN_ENTRY_LEN;
            let mut burn = [0u8; 32];
            burn.copy_from_slice(&body[off..off + 32]);
            let mut claim = [0u8; 32];
            claim.copy_from_slice(&body[off + 32..off + 64]);
            let height = u64::from_be_bytes(body[off + 64..off + 72].try_into().unwrap());
            if burn == [0u8; 32] || claim == [0u8; 32] || height == 0 {
                return Err(WatcherError::InvalidInput(
                    "consumed-burn snapshot has a zero burn, claim, or height".into(),
                ));
            }
            if loaded
                .insert(
                    burn,
                    ConsumedBurn {
                        claim_id: ClaimId(claim),
                        confirmed_height: height,
                    },
                )
                .is_some()
            {
                return Err(WatcherError::InvalidInput(
                    "consumed-burn snapshot repeats a burn".into(),
                ));
            }
        }
        let n = loaded.len();
        for (burn, rec) in loaded {
            self.consumed_burns.entry(burn).or_insert(rec);
        }
        Ok(n)
    }

    pub fn replenish_float(&mut self, amount_sats: u64) -> Result<(), WatcherError> {
        self.capital.replenish_float(amount_sats)
    }

    /// Initiate announced graceful exit >=2 full challenge windows ahead (§7.6).
    pub fn announce_graceful_exit(&mut self, now_ts: u64) -> Result<(), WatcherError> {
        self.expire_closed_windows(now_ts);
        let in_flight = self.open_claim_ids();
        let notice =
            self.exit_mgr
                .announce(now_ts, self.adapter.challenge_window_secs(), in_flight)?;
        self.ledger.append(
            now_ts,
            LedgerEvent::GracefulExitAnnounced {
                announced_ts: notice.announced_ts,
                earliest_exit_ts: notice.earliest_exit_ts,
                tail_claim_count: notice.tail_claims.len(),
            },
        );
        Ok(())
    }

    pub fn record_successor_heartbeat(&mut self) {
        self.exit_mgr.record_successor_heartbeat();
    }

    /// Complete graceful exit once notice elapsed (or successor alive) AND all tail claims closed (§7.6).
    pub fn complete_graceful_exit(&mut self, now_ts: u64) -> Result<u64, WatcherError> {
        self.expire_closed_windows(now_ts);
        let still_open = self.open_claim_ids();
        if !still_open.is_empty() {
            return Err(WatcherError::GracefulExitViolation(format!(
                "{} open claim(s) remain; watcher bond stays locked (§7.6)",
                still_open.len()
            )));
        }
        self.exit_mgr.complete(now_ts)?;
        let released = self.capital.release_bond_on_exit()?;
        let final_head = self.ledger.head_hash();
        self.ledger.append(
            now_ts,
            LedgerEvent::GracefulExitCompleted {
                completed_ts: now_ts,
                released_bond_sats: released,
                final_head_hash: final_head,
            },
        );
        Ok(released)
    }

    /// Produce and BIP-340-sign the public epoch status report (§7.1, §7.4).
    /// Verifies that `attestation_sk` matches the configured `KeyDomainConfig.attestation_pubkey`.
    pub fn sign_epoch_status(
        &mut self,
        attestation_sk: &SecretKey,
        now_ts: u64,
    ) -> Result<SignedStatusReport, WatcherError> {
        if attestation_sk.xonly_pubkey() != self.keys.attestation_pubkey {
            return Err(WatcherError::KeySeparationViolation(
                "signing key does not match configured attestation_pubkey (§6)",
            ));
        }
        self.expire_closed_windows(now_ts);
        self.ledger.verify_integrity()?;
        self.epoch = self.epoch.saturating_add(1);
        let data_unavailable_flags: Vec<DataUnavailableFlag> = self
            .claims
            .values()
            .filter_map(|c| match &c.state {
                ClaimState::DataUnavailable {
                    stage,
                    missing_detail,
                } => Some(DataUnavailableFlag {
                    claim_id: c.parsed.claim_id,
                    operator: c.parsed.operator,
                    stage: *stage,
                    missing_detail: missing_detail.clone(),
                    window_close_ts: c.window_close_ts,
                }),
                _ => None,
            })
            .collect();
        let is_final = self.exit_mgr.notice().map(|n| n.completed).unwrap_or(false);
        let payload = PublicStatusPayload {
            network: self.keys.network,
            epoch: self.epoch,
            timestamp: now_ts,
            btc_height: self.btc_height,
            ledger_seq: self.ledger.len() as u64,
            ledger_head_hash: self.ledger.head_hash(),
            active_claims: self.scheduler.prioritized_claims().len(),
            verified_clean_count: self.verified_clean_count,
            disputes_filed_count: self.disputes_filed_count,
            disputes_won_count: self.disputes_won_count,
            disputes_lost_count: self.disputes_lost_count,
            data_unavailable_flags,
            capital: self.capital.snapshot(),
            trust_disclosure: self.adapter.trust_disclosure(),
            exit_notice: self.exit_mgr.notice().cloned(),
            is_final_status: is_final,
        };
        SignedStatusReport::sign(payload, attestation_sk)
    }
}

fn claim_is_closed(state: &ClaimState) -> bool {
    matches!(
        state,
        ClaimState::VerifiedClean { .. }
            | ClaimState::DisputeResolved { .. }
            | ClaimState::WindowExpiredUnchallenged
            | ClaimState::ClaimFraudNoChunkDisproof {
                window_closed: true,
                ..
            }
            | ClaimState::DisproofReadyAwaitingHumanConfirm {
                window_closed: true,
                ..
            }
    )
}

fn claim_is_expirable(state: &ClaimState) -> bool {
    matches!(
        state,
        ClaimState::Observed | ClaimState::DataPinned { .. } | ClaimState::DataUnavailable { .. }
    )
}
