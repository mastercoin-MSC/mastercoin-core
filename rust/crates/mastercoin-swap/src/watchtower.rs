//! Autonomous Background Swap Watchtower & Crash-Proof Auto-Recovery (`watchtower`).
//!
//! Continuously monitors every persisted record in a [`SwapJournal`] directory so users
//! never lose funds if their laptop sleeps, restarts, or goes offline mid-swap:
//! - Automatically extracts revealed adaptor secrets and sweeps unlocked Monero (`auto_claim_sweep`).
//! - Automatically warns as timelocks approach expiry and triggers BIP-68 CSV / Shielded timeout
//!   refunds once maturity is reached (`auto_refund_on_expiry`).
//! - Isolates per-swap RPC or I/O faults so one unhealthy swap never starves other active swaps.
//! - Redacts all secret material from telemetry and bounds in-memory event history.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_wire::hex;

use crate::btc_rpc::BitcoinRpcClient;
use crate::journal::{SwapJournal, SwapJournalRecord, SwapPhase, SwapRole};
use crate::live::resume_swap_from_journal;
use crate::monero_leg::MoneroWalletRpcClient;
use crate::swap_leg::SwapError;

const MAX_EVENT_LOG: usize = 512;

#[derive(Clone, Debug)]
pub struct WatchtowerPolicy {
    pub poll_interval: Duration,
    pub per_swap_resume_timeout: Duration,
    /// Emit a warning event when fewer than this many blocks remain before CSV refund maturity.
    pub warning_lead_blocks: u64,
    pub auto_claim_sweep: bool,
    pub auto_refund_on_expiry: bool,
}

impl Default for WatchtowerPolicy {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(30),
            per_swap_resume_timeout: Duration::from_secs(20),
            warning_lead_blocks: 12,
            auto_claim_sweep: true,
            auto_refund_on_expiry: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchtowerDecision {
    SkipTerminal {
        phase: SwapPhase,
    },
    AwaitingFunding,
    AttemptClaimSweep {
        phase: SwapPhase,
    },
    TriggerTimeoutRefund {
        current_height: u64,
        refund_maturity_height: u64,
    },
    MonitorWithWarning {
        blocks_until_maturity: u64,
    },
    MonitorHealthy {
        blocks_until_maturity: Option<u64>,
    },
}

/// Pure, deterministic evaluation of what the watchtower should do for a persisted swap record
/// at `current_btc_height`.
pub fn evaluate_record(
    rec: &SwapJournalRecord,
    current_btc_height: u64,
    policy: &WatchtowerPolicy,
) -> WatchtowerDecision {
    if rec.phase.is_terminal() {
        return WatchtowerDecision::SkipTerminal { phase: rec.phase };
    }

    match rec.phase {
        SwapPhase::Proposed => WatchtowerDecision::AwaitingFunding,
        SwapPhase::BtcRefundBroadcast => {
            // Refund is visible but below the confirmation floor. Keep watching
            // so confirmation, eviction, or a winning claim can still be handled.
            if rec.role == SwapRole::Maker && policy.auto_refund_on_expiry {
                WatchtowerDecision::TriggerTimeoutRefund {
                    current_height: current_btc_height,
                    refund_maturity_height: rec
                        .btc_funding_height
                        .unwrap_or(0)
                        .saturating_add(rec.csv_refund_blocks as u64),
                }
            } else if policy.auto_claim_sweep {
                WatchtowerDecision::AttemptClaimSweep {
                    phase: SwapPhase::BtcRefundBroadcast,
                }
            } else {
                WatchtowerDecision::MonitorHealthy {
                    blocks_until_maturity: None,
                }
            }
        }
        SwapPhase::BtcClaimed => {
            // A journaled claim txid is this record's evidence of a
            // real on-chain claim: daemon settlement and crash
            // recovery only write `btc_claim_txid` after observing
            // the spending claim, and recovery re-verifies the
            // confirmation floor before sweeping or scrubbing
            // secrets, so such a swap keeps sweeping its XMR even
            // past CSV maturity (the funding output is spent; a
            // refund could never land). With no claim txid, no
            // confirmed spend is recorded, so the funded output
            // stays guarded: past CSV maturity the maker's timeout
            // refund runs, and recovery checks the outpoint first
            // so a claim it discovers there still falls through to
            // the sweep instead of a doomed refund. Both outcomes
            // are forward edges of `swap_phase_transition`
            // (`BtcClaimed -> XmrSwept` / `BtcClaimed ->
            // BtcRefundBroadcast`/`BtcRefunded`); the journaled
            // spend evidence, not the phase alone, picks between
            // them.
            let maturity_opt = rec
                .btc_funding_height
                .map(|h| h.saturating_add(rec.csv_refund_blocks as u64));
            if let Some(maturity) = maturity_opt {
                if current_btc_height >= maturity
                    && rec.role == SwapRole::Maker
                    && policy.auto_refund_on_expiry
                    && rec.btc_claim_txid.is_none()
                {
                    return WatchtowerDecision::TriggerTimeoutRefund {
                        current_height: current_btc_height,
                        refund_maturity_height: maturity,
                    };
                }
            }
            if policy.auto_claim_sweep {
                WatchtowerDecision::AttemptClaimSweep {
                    phase: SwapPhase::BtcClaimed,
                }
            } else {
                WatchtowerDecision::MonitorHealthy {
                    blocks_until_maturity: None,
                }
            }
        }
        // `BtcBroadcastPending` carries write-ahead broadcast
        // intent (signed tx + txid journaled before broadcast):
        // it is guarded exactly like funded BTC so a landed
        // broadcast is promoted by recovery and, past CSV
        // maturity, refunded.
        SwapPhase::BtcBroadcastPending | SwapPhase::BtcFunded | SwapPhase::XmrFunded => {
            let maturity_opt = rec
                .btc_funding_height
                .map(|h| h.saturating_add(rec.csv_refund_blocks as u64));

            if let Some(maturity) = maturity_opt {
                if current_btc_height >= maturity {
                    if rec.role == SwapRole::Maker && policy.auto_refund_on_expiry {
                        return WatchtowerDecision::TriggerTimeoutRefund {
                            current_height: current_btc_height,
                            refund_maturity_height: maturity,
                        };
                    }
                    // Taker can still attempt claim/refund-recovery sweep via resume_swap_from_journal
                    if policy.auto_claim_sweep {
                        return WatchtowerDecision::AttemptClaimSweep { phase: rec.phase };
                    }
                }
                let remaining = maturity.saturating_sub(current_btc_height);
                // When XMR is funded (swap is live) or a claim txid is already recorded,
                // run the O(1) UTXO check via resume_swap_from_journal so on-chain BTC claims
                // (or Maker CSV refunds for Taker) are detected immediately (MSC-HIGH-01).
                if policy.auto_claim_sweep
                    && (rec.btc_claim_txid.is_some()
                        || rec.phase == SwapPhase::XmrFunded
                        || rec.phase == SwapPhase::BtcBroadcastPending)
                {
                    return WatchtowerDecision::AttemptClaimSweep { phase: rec.phase };
                }
                if remaining <= policy.warning_lead_blocks {
                    return WatchtowerDecision::MonitorWithWarning {
                        blocks_until_maturity: remaining,
                    };
                }
                return WatchtowerDecision::MonitorHealthy {
                    blocks_until_maturity: Some(remaining),
                };
            }

            if policy.auto_claim_sweep
                && (rec.btc_claim_txid.is_some()
                    || rec.phase == SwapPhase::XmrFunded
                    || rec.phase == SwapPhase::BtcBroadcastPending
                    || rec.btc_funding_txid.is_some())
            {
                WatchtowerDecision::AttemptClaimSweep { phase: rec.phase }
            } else {
                WatchtowerDecision::MonitorHealthy {
                    blocks_until_maturity: None,
                }
            }
        }
        // Terminal phases (already returned above via
        // `is_terminal`, listed explicitly so a new phase must be
        // handled here).
        SwapPhase::XmrSwept => WatchtowerDecision::SkipTerminal {
            phase: SwapPhase::XmrSwept,
        },
        SwapPhase::BtcRefunded => WatchtowerDecision::SkipTerminal {
            phase: SwapPhase::BtcRefunded,
        },
        SwapPhase::XmrRefunded => WatchtowerDecision::SkipTerminal {
            phase: SwapPhase::XmrRefunded,
        },
        SwapPhase::Aborted => WatchtowerDecision::SkipTerminal {
            phase: SwapPhase::Aborted,
        },
    }
}

/// Secret-free telemetry event emitted for each inspected swap during a watchtower sweep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchtowerEvent {
    pub swap_id_hex: String,
    pub role: SwapRole,
    pub decision: WatchtowerDecision,
    pub resulting_phase: Option<SwapPhase>,
    pub error: Option<String>,
}

/// Summary of a single watchtower sweep pass across the journal directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WatchtowerSweepReport {
    pub btc_height: u64,
    pub total_records: usize,
    pub terminal_skipped: usize,
    pub claims_attempted: usize,
    pub refunds_triggered: usize,
    pub warnings_emitted: usize,
    pub errors: usize,
    pub events: Vec<WatchtowerEvent>,
}

/// Execution backend for [`SwapWatchtower`] (real RPCs in production, injectable mock in tests).
pub trait WatchtowerActionBackend: Send + Sync {
    fn current_btc_height(&self) -> Result<u64, SwapError>;
    fn execute_resume(
        &self,
        journal: &SwapJournal,
        swap_id: &[u8; 32],
        force_refund: bool,
        timeout: Duration,
    ) -> Result<SwapPhase, SwapError>;
}

/// Production backend backed by live `BitcoinRpcClient` + optional `MoneroWalletRpcClient`.
pub struct LiveWatchtowerBackend {
    pub btc_rpc: BitcoinRpcClient,
    pub xmr_rpc: Option<MoneroWalletRpcClient>,
}

impl WatchtowerActionBackend for LiveWatchtowerBackend {
    fn current_btc_height(&self) -> Result<u64, SwapError> {
        self.btc_rpc.get_block_count()
    }

    fn execute_resume(
        &self,
        journal: &SwapJournal,
        swap_id: &[u8; 32],
        force_refund: bool,
        timeout: Duration,
    ) -> Result<SwapPhase, SwapError> {
        match resume_swap_from_journal(
            journal,
            swap_id,
            &self.btc_rpc,
            self.xmr_rpc.as_ref(),
            force_refund,
            Duration::from_secs(2),
            timeout,
        ) {
            Ok(updated) => Ok(updated.phase),
            Err(SwapError::InvalidState(ref msg))
                if !force_refund && msg.contains("still unspent") =>
            {
                Ok(journal.load(swap_id)?.phase)
            }
            Err(e) => Err(e),
        }
    }
}

/// Autonomous swap watchtower scanning a [`SwapJournal`] directory.
pub struct SwapWatchtower<B: WatchtowerActionBackend + 'static> {
    journal: SwapJournal,
    backend: Arc<B>,
    policy: WatchtowerPolicy,
}

impl<B: WatchtowerActionBackend + 'static> SwapWatchtower<B> {
    pub fn new(journal: SwapJournal, backend: B, policy: WatchtowerPolicy) -> Self {
        Self {
            journal,
            backend: Arc::new(backend),
            policy,
        }
    }

    /// Execute one fault-isolated sweep pass across every swap record in the journal.
    pub fn sweep_once(&self) -> Result<WatchtowerSweepReport, SwapError> {
        let btc_height = self.backend.current_btc_height()?;
        let records = self.journal.list()?;
        let mut report = WatchtowerSweepReport {
            btc_height,
            total_records: records.len(),
            ..Default::default()
        };

        for rec in &records {
            let swap_id_hex = hex::encode(&rec.swap_id);
            let decision = evaluate_record(rec, btc_height, &self.policy);
            match &decision {
                WatchtowerDecision::SkipTerminal { .. } => {
                    report.terminal_skipped += 1;
                    continue;
                }
                WatchtowerDecision::AwaitingFunding | WatchtowerDecision::MonitorHealthy { .. } => {
                    report.events.push(WatchtowerEvent {
                        swap_id_hex,
                        role: rec.role,
                        decision,
                        resulting_phase: Some(rec.phase),
                        error: None,
                    });
                }
                WatchtowerDecision::MonitorWithWarning { .. } => {
                    report.warnings_emitted += 1;
                    report.events.push(WatchtowerEvent {
                        swap_id_hex,
                        role: rec.role,
                        decision,
                        resulting_phase: Some(rec.phase),
                        error: None,
                    });
                }
                WatchtowerDecision::AttemptClaimSweep { .. } => {
                    report.claims_attempted += 1;
                    match self.backend.execute_resume(
                        &self.journal,
                        &rec.swap_id,
                        false,
                        self.policy.per_swap_resume_timeout,
                    ) {
                        Ok(new_phase) => report.events.push(WatchtowerEvent {
                            swap_id_hex,
                            role: rec.role,
                            decision,
                            resulting_phase: Some(new_phase),
                            error: None,
                        }),
                        Err(e) => {
                            report.errors += 1;
                            report.events.push(WatchtowerEvent {
                                swap_id_hex,
                                role: rec.role,
                                decision,
                                resulting_phase: None,
                                error: Some(e.to_string()),
                            });
                        }
                    }
                }
                WatchtowerDecision::TriggerTimeoutRefund { .. } => {
                    report.refunds_triggered += 1;
                    match self.backend.execute_resume(
                        &self.journal,
                        &rec.swap_id,
                        true,
                        self.policy.per_swap_resume_timeout,
                    ) {
                        Ok(new_phase) => report.events.push(WatchtowerEvent {
                            swap_id_hex,
                            role: rec.role,
                            decision,
                            resulting_phase: Some(new_phase),
                            error: None,
                        }),
                        Err(e) => {
                            report.errors += 1;
                            report.events.push(WatchtowerEvent {
                                swap_id_hex,
                                role: rec.role,
                                decision,
                                resulting_phase: None,
                                error: Some(e.to_string()),
                            });
                        }
                    }
                }
            }
        }

        Ok(report)
    }

    /// Spawn a background watchtower thread that continuously runs [`Self::sweep_once`]
    /// until [`WatchtowerHandle::stop`] is called (or dropped).
    pub fn spawn_background(self) -> WatchtowerHandle {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let latest = Arc::new(Mutex::new(None::<WatchtowerSweepReport>));
        let latest_bg = latest.clone();
        let events = Arc::new(Mutex::new(VecDeque::<WatchtowerEvent>::new()));
        let events_bg = events.clone();

        let poll = self.policy.poll_interval;
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                if let Ok(rep) = self.sweep_once() {
                    {
                        let mut ev_q = events_bg.lock().unwrap_or_else(|e| e.into_inner());
                        for ev in &rep.events {
                            ev_q.push_back(ev.clone());
                            while ev_q.len() > MAX_EVENT_LOG {
                                ev_q.pop_front();
                            }
                        }
                    }
                    let mut lat = latest_bg.lock().unwrap_or_else(|e| e.into_inner());
                    *lat = Some(rep);
                }
                // Sleep in short slices so stop() wakes promptly.
                let slice = Duration::from_millis(25);
                let mut waited = Duration::ZERO;
                while waited < poll && !stop_bg.load(Ordering::Relaxed) {
                    let step = slice.min(poll - waited);
                    thread::sleep(step);
                    waited += step;
                }
            }
        });

        WatchtowerHandle {
            stop,
            latest,
            events,
            handle: Some(handle),
        }
    }
}

pub struct WatchtowerHandle {
    stop: Arc<AtomicBool>,
    latest: Arc<Mutex<Option<WatchtowerSweepReport>>>,
    events: Arc<Mutex<VecDeque<WatchtowerEvent>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl WatchtowerHandle {
    pub fn latest_report(&self) -> Option<WatchtowerSweepReport> {
        self.latest.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn recent_events(&self) -> Vec<WatchtowerEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for WatchtowerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}
