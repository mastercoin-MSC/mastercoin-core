//! Fault-isolated automated watchtower for EVM counterparty atomic swaps.
//!
//! Periodically polls an [`EvmSwapJournal`] against an [`EvmAdapter`] to:
//! - Capture and cryptographically verify revealed peer secrets (`s_b` on claim
//!   for `EvmDepositor`, `s_a` on refund for `CounterpartyLocker`), persisting
//!   them durably before returning so the counterparty leg can always be swept.
//! - Auto-claim open EVM locks for `CounterpartyLocker` only when BOTH local
//!   wall-clock and `latest` RPC block timestamp maintain at least
//!   `min_claim_safety_secs` before `t1` (never leaking `s_b` into a losing
//!   expiry race!).
//! - Auto-refund post-expiry (`>= t1`) or explicitly requested safe early-abort
//!   (`< t0 - early_abort_safety_secs`) locks for `EvmDepositor`.
//! - Fail closed on stalled or future-skewed RPC block timestamps and isolate
//!   errors per swap so one broken record never starves healthy swaps.

use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_wire::hex;

use crate::adapter::evm::{
    commitment_from_secp_point, EvmAdapter, MAX_EVM_RPC_TIMESTAMP_AHEAD_SECS,
    MAX_EVM_SEQUENCER_STALL_SECS,
};
use crate::adapter::evm_rpc::EvmRpcClient;
use crate::adapter::{CounterpartySettlementAdapter, CounterpartySettlementStatus};
use crate::evm_journal::{EvmSwapJournal, EvmSwapJournalRecord, EvmSwapPhase, EvmSwapRole};
use crate::secp340::{mul_g_ct, Scalar};
use crate::swap_leg::SwapError;

const MIN_PLAUSIBLE_UNIX_SECS: u64 = 1_000_000_000;
const MAX_PLAUSIBLE_UNIX_SECS: u64 = 4_102_444_800;

/// Safety margins and operating flags for [`EvmWatchtower`].
#[derive(Clone, Debug)]
pub struct EvmWatchtowerConfig {
    /// Minimum remaining seconds before `t1` required on BOTH local clock and
    /// `latest` block timestamp before revealing `s_b` in `claim()`.
    pub min_claim_safety_secs: u64,
    /// Minimum remaining seconds before `t0` required for early-abort `refund()`.
    pub early_abort_safety_secs: u64,
    /// Emit `WarningClaimWindowShrinking` when remaining seconds drop below this.
    pub claim_warning_secs: u64,
    /// When true, `EvmDepositor` may abort an un-readied `LockedPending` swap
    /// safely before `t0 - early_abort_safety_secs`.
    pub force_early_abort: bool,
    /// Confirmation floor before secrets may be scrubbed from terminal records.
    pub min_evm_confs_for_scrub: u64,
    /// Inspect and log intended actions without broadcasting any transaction or
    /// modifying journal broadcast state (revealed on-chain secrets are not
    /// persisted in dry-run mode).
    pub dry_run: bool,
}

impl Default for EvmWatchtowerConfig {
    fn default() -> Self {
        Self {
            min_claim_safety_secs: 300,
            early_abort_safety_secs: 300,
            claim_warning_secs: 1_800,
            force_early_abort: false,
            min_evm_confs_for_scrub: 12,
            dry_run: false,
        }
    }
}

/// Per-swap outcome emitted by [`EvmWatchtower::poll_once`] / `poll_once_at_time`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvmWatchtowerAction {
    SkipTerminal,
    SkipNoLockHandle,
    SkipChainMismatch,
    NoActionWaiting { remaining_secs_to_t1: u64 },
    WarningClaimWindowShrinking { remaining_secs_to_t1: u64 },
    WarningClaimWindowTooShort { remaining_secs_to_t1: u64 },
    AutoClaimEvm { tx_hash: String },
    RecordedPeerClaimSecret { revealed_s_b_be: [u8; 32] },
    AutoRefundEvm { tx_hash: String, early_abort: bool },
    RecordedPeerRefundSecret { revealed_s_a_be: [u8; 32] },
    DryRunWouldAct { description: String },
    ErrorIsolated { error: String },
}

/// Aggregate result of a single watchtower sweep across an [`EvmSwapJournal`].
#[derive(Clone, Debug, Default)]
pub struct EvmWatchtowerReport {
    pub actions: Vec<([u8; 32], EvmWatchtowerAction)>,
    pub claims_broadcast: usize,
    pub refunds_broadcast: usize,
    pub secrets_recorded: usize,
    pub warnings: usize,
    pub errors: usize,
}

/// Automated fault-isolated watchtower for EVM atomic swaps.
#[derive(Clone, Debug)]
pub struct EvmWatchtower {
    pub config: EvmWatchtowerConfig,
}

impl EvmWatchtower {
    pub fn new(config: EvmWatchtowerConfig) -> Self {
        Self { config }
    }

    /// Sweep all records in `journal` using the host's wall-clock (`SystemTime`).
    pub fn poll_once(
        &self,
        journal: &EvmSwapJournal,
        adapter: &EvmAdapter,
    ) -> Result<EvmWatchtowerReport, SwapError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| SwapError::InvalidState(format!("system clock error: {e}")))?
            .as_secs();
        self.poll_once_at_time(journal, adapter, now)
    }

    /// Sweep all records in `journal` at explicit unix-seconds timestamp
    /// (validated against `[1_000_000_000, 4_102_444_800]`).
    pub fn poll_once_at_time(
        &self,
        journal: &EvmSwapJournal,
        adapter: &EvmAdapter,
        local_now_unix: u64,
    ) -> Result<EvmWatchtowerReport, SwapError> {
        if !(MIN_PLAUSIBLE_UNIX_SECS..=MAX_PLAUSIBLE_UNIX_SECS).contains(&local_now_unix) {
            return Err(SwapError::InvalidState(format!(
                "local_now_unix {local_now_unix} is outside plausible unix-seconds range [{MIN_PLAUSIBLE_UNIX_SECS}, {MAX_PLAUSIBLE_UNIX_SECS}]"
            )));
        }

        let records = journal.list()?;
        let mut report = EvmWatchtowerReport::default();

        for mut rec in records {
            let swap_id = rec.swap_id;
            let action = match self.process_record(&mut rec, journal, adapter, local_now_unix) {
                Ok(act) => act,
                Err(e) => EvmWatchtowerAction::ErrorIsolated {
                    error: e.to_string(),
                },
            };
            match &action {
                EvmWatchtowerAction::AutoClaimEvm { .. } => report.claims_broadcast += 1,
                EvmWatchtowerAction::AutoRefundEvm { .. } => report.refunds_broadcast += 1,
                EvmWatchtowerAction::RecordedPeerClaimSecret { .. }
                | EvmWatchtowerAction::RecordedPeerRefundSecret { .. } => {
                    report.secrets_recorded += 1
                }
                EvmWatchtowerAction::WarningClaimWindowShrinking { .. }
                | EvmWatchtowerAction::WarningClaimWindowTooShort { .. } => report.warnings += 1,
                EvmWatchtowerAction::ErrorIsolated { .. } => report.errors += 1,
                _ => {}
            }
            report.actions.push((swap_id, action));
        }
        Ok(report)
    }

    fn process_record(
        &self,
        rec: &mut EvmSwapJournalRecord,
        journal: &EvmSwapJournal,
        adapter: &EvmAdapter,
        local_now_unix: u64,
    ) -> Result<EvmWatchtowerAction, SwapError> {
        if rec.phase.is_terminal() {
            return Ok(EvmWatchtowerAction::SkipTerminal);
        }
        let Some(handle) = rec.evm.handle.clone() else {
            return Ok(EvmWatchtowerAction::SkipNoLockHandle);
        };
        let params = rec.evm.params.clone();
        if params.chain_id != adapter.chain.chain_id || params.escrow != adapter.escrow {
            return Ok(EvmWatchtowerAction::SkipChainMismatch);
        }

        let mut rpc = EvmRpcClient::new(adapter.rpc_url.clone());
        if let Some(ref proxy) = adapter.socks5_proxy {
            rpc = rpc.with_socks5_proxy(proxy.clone());
        }
        let latest = rpc.eth_get_block_by_tag("latest")?;
        if latest.timestamp > local_now_unix.saturating_add(MAX_EVM_RPC_TIMESTAMP_AHEAD_SECS) {
            return Err(SwapError::InvalidState(format!(
                "EVM latest block timestamp {} exceeds local clock {} by > {MAX_EVM_RPC_TIMESTAMP_AHEAD_SECS}s",
                latest.timestamp, local_now_unix
            )));
        }
        let stall_age = local_now_unix.saturating_sub(latest.timestamp);
        if stall_age > MAX_EVM_SEQUENCER_STALL_SECS {
            return Err(SwapError::InvalidState(format!(
                "EVM RPC/sequencer stale by {stall_age}s (> max {MAX_EVM_SEQUENCER_STALL_SECS}s)"
            )));
        }

        let status = adapter.inspect_settlement(&params, &handle)?;
        let payout_override = rec
            .payout_override_address
            .map(|a| format!("0x{}", hex::encode(&a)));

        match status {
            CounterpartySettlementStatus::Claimed { revealed_s_b_be, .. } => {
                verify_revealed_secret("revealed_s_b_be", &revealed_s_b_be, &params.claim_commitment)?;
                if rec.role == EvmSwapRole::EvmDepositor {
                    if self.config.dry_run {
                        return Ok(EvmWatchtowerAction::DryRunWouldAct {
                            description: "record verified revealed s_b from claimed EVM escrow".into(),
                        });
                    }
                    rec.secrets.extracted_peer_secret_be = Some(revealed_s_b_be);
                    rec.phase = EvmSwapPhase::EvmClaimed;
                    journal.save(rec)?;
                    return Ok(EvmWatchtowerAction::RecordedPeerClaimSecret { revealed_s_b_be });
                }
                if !self.config.dry_run && rec.phase.rank() < EvmSwapPhase::EvmClaimed.rank() {
                    rec.phase = EvmSwapPhase::EvmClaimed;
                    journal.save(rec)?;
                }
                Ok(EvmWatchtowerAction::NoActionWaiting {
                    remaining_secs_to_t1: 0,
                })
            }
            CounterpartySettlementStatus::Refunded { revealed_s_a_be, .. } => {
                verify_revealed_secret("revealed_s_a_be", &revealed_s_a_be, &params.refund_commitment)?;
                if rec.role == EvmSwapRole::CounterpartyLocker {
                    if self.config.dry_run {
                        return Ok(EvmWatchtowerAction::DryRunWouldAct {
                            description: "record verified revealed s_a from refunded EVM escrow".into(),
                        });
                    }
                    rec.secrets.extracted_peer_secret_be = Some(revealed_s_a_be);
                    rec.phase = EvmSwapPhase::EvmRefunded;
                    journal.save(rec)?;
                    return Ok(EvmWatchtowerAction::RecordedPeerRefundSecret { revealed_s_a_be });
                }
                if !self.config.dry_run && rec.phase.rank() < EvmSwapPhase::EvmRefunded.rank() {
                    rec.phase = EvmSwapPhase::EvmRefunded;
                    journal.save(rec)?;
                }
                Ok(EvmWatchtowerAction::NoActionWaiting {
                    remaining_secs_to_t1: 0,
                })
            }
            CounterpartySettlementStatus::ClaimWindowOpen { .. }
                if rec.role == EvmSwapRole::CounterpartyLocker =>
            {
                let rem_local = params.t1.saturating_sub(local_now_unix);
                let rem_chain = params.t1.saturating_sub(latest.timestamp);
                let remaining = rem_local.min(rem_chain);
                if matches!(
                    rec.phase,
                    EvmSwapPhase::CounterpartyLocked | EvmSwapPhase::ReadySignaled
                ) {
                    let safe_cutoff = params.t1.saturating_sub(self.config.min_claim_safety_secs);
                    if local_now_unix >= safe_cutoff || latest.timestamp >= safe_cutoff {
                        return Ok(EvmWatchtowerAction::WarningClaimWindowTooShort {
                            remaining_secs_to_t1: remaining,
                        });
                    }
                    let Some(s_b_be) = rec.secrets.local_secret_be else {
                        return Ok(EvmWatchtowerAction::WarningClaimWindowShrinking {
                            remaining_secs_to_t1: remaining,
                        });
                    };
                    if self.config.dry_run {
                        return Ok(EvmWatchtowerAction::DryRunWouldAct {
                            description: format!(
                                "claim EVM swap with {remaining}s remaining before t1"
                            ),
                        });
                    }
                    let tx_hash = adapter.claim_with_secret_s_b(
                        &params,
                        &handle,
                        &s_b_be,
                        payout_override.as_deref(),
                    )?;
                    rec.evm_claim_tx_hash = Some(tx_hash.clone());
                    rec.phase = EvmSwapPhase::EvmClaimBroadcast;
                    journal.save(rec)?;
                    return Ok(EvmWatchtowerAction::AutoClaimEvm { tx_hash });
                }
                Ok(EvmWatchtowerAction::NoActionWaiting {
                    remaining_secs_to_t1: remaining,
                })
            }
            status @ (CounterpartySettlementStatus::LockedPending { .. }
            | CounterpartySettlementStatus::ClaimWindowOpen { .. }) => {
                let remaining = params
                    .t1
                    .saturating_sub(local_now_unix)
                    .min(params.t1.saturating_sub(latest.timestamp));

                if rec.role == EvmSwapRole::EvmDepositor
                    && rec.phase != EvmSwapPhase::EvmRefundBroadcast
                {
                    let post_expiry = local_now_unix >= params.t1 && latest.timestamp >= params.t1;
                    let early_abort = self.config.force_early_abort
                        && matches!(status, CounterpartySettlementStatus::LockedPending { .. })
                        && local_now_unix.saturating_add(self.config.early_abort_safety_secs)
                            < params.t0
                        && latest
                            .timestamp
                            .saturating_add(self.config.early_abort_safety_secs)
                            < params.t0;

                    if post_expiry || early_abort {
                        let Some(s_a_be) = rec.secrets.local_secret_be else {
                            return Err(SwapError::InvalidState(
                                "EvmDepositor missing local_secret_be (s_a) for refund".into(),
                            ));
                        };
                        if self.config.dry_run {
                            return Ok(EvmWatchtowerAction::DryRunWouldAct {
                                description: if early_abort {
                                    "early-abort refund EVM swap before t0".into()
                                } else {
                                    "post-expiry refund EVM swap after t1".into()
                                },
                            });
                        }
                        let tx_hash = adapter.refund_with_secret_s_a(
                            &params,
                            &handle,
                            &s_a_be,
                            payout_override.as_deref(),
                        )?;
                        rec.evm_refund_tx_hash = Some(tx_hash.clone());
                        rec.phase = EvmSwapPhase::EvmRefundBroadcast;
                        journal.save(rec)?;
                        return Ok(EvmWatchtowerAction::AutoRefundEvm {
                            tx_hash,
                            early_abort,
                        });
                    }
                }

                if rec.role == EvmSwapRole::CounterpartyLocker
                    && remaining < self.config.claim_warning_secs
                {
                    Ok(EvmWatchtowerAction::WarningClaimWindowShrinking {
                        remaining_secs_to_t1: remaining,
                    })
                } else {
                    Ok(EvmWatchtowerAction::NoActionWaiting {
                        remaining_secs_to_t1: remaining,
                    })
                }
            }
        }
    }
}

fn verify_revealed_secret(
    label: &str,
    secret_be: &[u8; 32],
    expected_commitment: &[u8; 20],
) -> Result<(), SwapError> {
    let mut sk = Scalar::from_be_bytes_exact(secret_be).ok_or_else(|| {
        SwapError::InvalidProof(format!("{label} is not a canonical secp256k1 scalar"))
    })?;
    if sk.is_zero() {
        return Err(SwapError::InvalidProof(format!("{label} must be non-zero")));
    }
    let derived = commitment_from_secp_point(mul_g_ct(sk));
    sk.zeroize();
    if derived? != *expected_commitment {
        return Err(SwapError::InvalidProof(format!(
            "{label} does not match expected escrow commitment 0x{}",
            hex::encode(expected_commitment)
        )));
    }
    Ok(())
}
