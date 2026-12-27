//! Bridge-agnostic `WatcherEngine<A: ClaimFormatAdapter>` implementing the full
//! BitVM watcher/challenger lifecycle (BITVM-WATCHER-DESIGN.md §§1–8).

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
use std::collections::{BTreeMap, BTreeSet};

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
    peg_outs: Vec<PegOutRecord>,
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
        if relay_policy.per_dispute_fee_ceiling_sats > capital.per_dispute_budget_sats() {
            return Err(WatcherError::InvalidInput(
                "relay per_dispute_fee_ceiling_sats exceeds capital per_dispute_budget_sats (§5)"
                    .into(),
            ));
        }
        Ok(Self {
            adapter,
            keys,
            relay_policy,
            scheduler: DeadlineScheduler::new(),
            bundles: BundleStore::new(),
            capital,
            ledger: ClaimLedger::new(),
            exit_mgr: GracefulExitManager::new(),
            claims: BTreeMap::new(),
            peg_outs: Vec::new(),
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

    /// Record an independently observed Mastercoin/Bitcoin L1 peg-out burn (§1.1 #3).
    pub fn record_l1_peg_out(&mut self, record: PegOutRecord) {
        self.peg_outs.push(record);
    }

    pub fn update_chain_tip(&mut self, btc_height: u64) {
        if btc_height > self.btc_height {
            self.btc_height = btc_height;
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
        if self.claims.contains_key(&claim_id) {
            return Err(WatcherError::DuplicateClaim(claim_id));
        }
        let parsed = self
            .adapter
            .parse_claim(claim_id, raw_claim, confirmed_height, confirmed_ts)?;
        let window_secs = self.adapter.challenge_window_secs();
        let window_close_ts = confirmed_ts
            .checked_add(window_secs)
            .ok_or(WatcherError::ArithmeticOverflow("window_close_ts"))?;
        self.scheduler
            .track_claim(claim_id, confirmed_ts, window_secs)?;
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
        let window_close_ts = self
            .claims
            .get(&claim_id)
            .ok_or(WatcherError::UnknownClaim(claim_id))?
            .window_close_ts;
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
        let detail = missing_detail.into();
        let operator = self
            .claims
            .get(&claim_id)
            .ok_or(WatcherError::UnknownClaim(claim_id))?
            .parsed
            .operator;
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
        let (parsed, bundle_hash) = {
            let c = self
                .claims
                .get(&claim_id)
                .ok_or(WatcherError::UnknownClaim(claim_id))?;
            let bh = match c.pinned_bundle {
                Some(h) => h,
                None => {
                    return Ok((
                        ClaimVerdict::Unverifiable {
                            reason: "assert bundle missing / withheld (§3.4)".into(),
                        },
                        BudgetAlert::FullBudgetExceeded,
                    ));
                }
            };
            (c.parsed.clone(), bh)
        };
        // Re-verify SHA-256 hash on every read (§3.3).
        let bundle_bytes = self.bundles.read_verified(bundle_hash)?.bytes.clone();
        let verdict = self
            .adapter
            .verify_claim(&parsed, &bundle_bytes, &self.peg_outs)?;

        match &verdict {
            ClaimVerdict::Clean { basis_hash } => {
                let alert = self
                    .scheduler
                    .advance_step(claim_id, PipelineStep::Verification, now_ts)?;
                self.scheduler.remove_claim(claim_id);
                self.exit_mgr.mark_tail_claim_resolved(claim_id);
                self.verified_clean_count += 1;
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
                let alert = self.scheduler.advance_step(
                    claim_id,
                    PipelineStep::DisproofConstruction,
                    now_ts,
                )?;
                let disproof = self.adapter.construct_disproof(
                    &parsed,
                    &bundle_bytes,
                    *first_false_chunk,
                )?;
                // Mandatory independent re-check (§4 & §7.2): never skipped to save time.
                self.adapter
                    .recheck_disproof(&parsed, &bundle_bytes, &disproof)?;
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
        let (window_close_ts, disproof_bytes) = {
            let c = self
                .claims
                .get(&claim_id)
                .ok_or(WatcherError::UnknownClaim(claim_id))?;
            let dp = c.disproof.as_ref().ok_or_else(|| {
                WatcherError::InvalidInput("no re-checked disproof prepared for claim".into())
            })?;
            (c.window_close_ts, dp.disproof_bytes.clone())
        };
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
        let report = broadcast_parallel(&self.relay_policy, relay, &disproof_bytes)?;
        let _ = self.scheduler.advance_step(
            claim_id,
            PipelineStep::BroadcastConfirmation,
            now_ts,
        );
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
        if !self.claims.contains_key(&claim_id) {
            return Err(WatcherError::UnknownClaim(claim_id));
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
        self.claims.get_mut(&claim_id).unwrap().state = ClaimState::DisputeResolved {
            won,
            slash_recovered_sats,
        };
        Ok(())
    }

    pub fn replenish_float(&mut self, amount_sats: u64) -> Result<(), WatcherError> {
        self.capital.replenish_float(amount_sats)
    }

    /// Initiate announced graceful exit >=2 full challenge windows ahead (§7.6).
    pub fn announce_graceful_exit(&mut self, now_ts: u64) -> Result<(), WatcherError> {
        let in_flight: BTreeSet<ClaimId> = self
            .scheduler
            .prioritized_claims()
            .into_iter()
            .map(|e| e.claim_id)
            .collect();
        let notice = self.exit_mgr.announce(
            now_ts,
            self.adapter.challenge_window_secs(),
            in_flight,
        )?;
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
