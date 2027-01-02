//! Issue #30 Stage E — Crash-safe atomic disk persistence for atomic swaps.
//!
//! Stores per-swap state in `<journal_dir>/<swap_id_hex>.json` using atomic
//! write-fsync-rename with strict `0600` permissions on Unix and volatile
//! zeroization of all secret scalars when records are dropped or scrubbed.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{compiler_fence, Ordering};

use mastercoin_wire::hex;

use crate::monero_leg::MoneroNetwork;
use crate::secp340::Bip340AdaptorPreSig;
use crate::swap_leg::SwapError;
use crate::taproot_leg::TaprootNetwork;

/// Current on-disk journal schema version.
pub const JOURNAL_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted journal file size. A legitimate record serializes to a
/// few KiB; anything larger is corrupt or hostile and must not be buffered
/// whole into memory.
pub const MAX_JOURNAL_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[inline(never)]
pub(crate) fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference inside `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_opt_32(opt: &mut Option<[u8; 32]>) {
    if let Some(arr) = opt.as_mut() {
        zeroize_slice(arr);
    }
    *opt = None;
}

/// Participant role for a persisted swap record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapRole {
    Maker,
    Taker,
}

impl SwapRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            SwapRole::Maker => "maker",
            SwapRole::Taker => "taker",
        }
    }

    pub fn parse(s: &str) -> Result<Self, SwapError> {
        match s {
            "maker" => Ok(SwapRole::Maker),
            "taker" => Ok(SwapRole::Taker),
            other => Err(SwapError::InvalidState(format!("unknown swap role '{other}'"))),
        }
    }
}

/// Lifecycle phase of a persisted atomic swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapPhase {
    Proposed,
    /// Write-ahead broadcast intent: the signed BTC funding transaction
    /// and its txid are durably journaled (`btc_funding_raw_hex`) before
    /// `sendrawtransaction` runs, so a crash or RPC timeout after the
    /// broadcast can never strand live BTC in `Proposed`. Recovery
    /// probes the journaled txid on chain and either promotes the swap
    /// to `BtcFunded` / `XmrFunded` or keeps watching it.
    BtcBroadcastPending,
    BtcFunded,
    XmrFunded,
    BtcClaimed,
    /// Bitcoin CSV refund is broadcast (mempool or shallow confirmations) but
    /// has not yet reached the confirmation floor. Non-terminal: recovery
    /// secrets stay on disk so an eviction or claim/refund race can still
    /// recover funds.
    BtcRefundBroadcast,
    XmrSwept,
    BtcRefunded,
    /// Taker swept its Monero refund after the maker's dual-key BTC refund
    /// revealed the maker spend share. Terminal.
    XmrRefunded,
    Aborted,
}

impl SwapPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            SwapPhase::Proposed => "proposed",
            SwapPhase::BtcBroadcastPending => "btc_broadcast_pending",
            SwapPhase::BtcFunded => "btc_funded",
            SwapPhase::XmrFunded => "xmr_funded",
            SwapPhase::BtcClaimed => "btc_claimed",
            SwapPhase::BtcRefundBroadcast => "btc_refund_broadcast",
            SwapPhase::XmrSwept => "xmr_swept",
            SwapPhase::BtcRefunded => "btc_refunded",
            SwapPhase::XmrRefunded => "xmr_refunded",
            SwapPhase::Aborted => "aborted",
        }
    }

    pub fn parse(s: &str) -> Result<Self, SwapError> {
        match s {
            "proposed" => Ok(SwapPhase::Proposed),
            "btc_broadcast_pending" => Ok(SwapPhase::BtcBroadcastPending),
            "btc_funded" => Ok(SwapPhase::BtcFunded),
            "xmr_funded" => Ok(SwapPhase::XmrFunded),
            "btc_claimed" => Ok(SwapPhase::BtcClaimed),
            "btc_refund_broadcast" => Ok(SwapPhase::BtcRefundBroadcast),
            "xmr_swept" => Ok(SwapPhase::XmrSwept),
            "btc_refunded" => Ok(SwapPhase::BtcRefunded),
            "xmr_refunded" => Ok(SwapPhase::XmrRefunded),
            "aborted" => Ok(SwapPhase::Aborted),
            other => Err(SwapError::InvalidState(format!("unknown swap phase '{other}'"))),
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            SwapPhase::XmrSwept
                | SwapPhase::BtcRefunded
                | SwapPhase::XmrRefunded
                | SwapPhase::Aborted
        )
    }

    /// Every phase, for exhaustive transition-table tests.
    pub const ALL: [SwapPhase; 10] = [
        SwapPhase::Proposed,
        SwapPhase::BtcBroadcastPending,
        SwapPhase::BtcFunded,
        SwapPhase::XmrFunded,
        SwapPhase::BtcClaimed,
        SwapPhase::BtcRefundBroadcast,
        SwapPhase::XmrSwept,
        SwapPhase::BtcRefunded,
        SwapPhase::XmrRefunded,
        SwapPhase::Aborted,
    ];

    /// Forward-progress rank along the swap lifecycle; a phase may
    /// only move to the same rank or forward (see
    /// [`swap_phase_transition`]). `Aborted` ranks with the terminals
    /// but stays reachable from every non-terminal phase as the
    /// explicit operator abort path.
    fn rank(&self) -> u8 {
        match self {
            SwapPhase::Proposed => 0,
            SwapPhase::BtcBroadcastPending => 1,
            SwapPhase::BtcFunded => 2,
            SwapPhase::XmrFunded => 3,
            SwapPhase::BtcClaimed => 4,
            SwapPhase::BtcRefundBroadcast => 4,
            SwapPhase::XmrSwept => 5,
            SwapPhase::BtcRefunded => 5,
            SwapPhase::XmrRefunded => 5,
            SwapPhase::Aborted => 5,
        }
    }

    /// Whether the journal may move from `self` to `to`. Same-phase
    /// re-persistence (metadata updates, idempotent retries) is
    /// always allowed; every other move must be an allowed forward
    /// edge in [`swap_phase_transition`].
    pub fn can_transition_to(&self, to: SwapPhase) -> bool {
        swap_phase_transition(*self, to).is_ok()
    }
}

/// The one central, exhaustive swap-journal transition function.
///
/// Every code path that changes a journaled swap's phase — daemon
/// handlers, crash recovery (`resume_swap_from_journal`), the
/// watchtower (via recovery), and the taker client — goes through
/// this table (directly, through
/// [`SwapJournalRecord::apply_transition`], or through the daemon's
/// `persist_record`). Phases only move forward along the listed
/// edges; there is no downgrade path, so a funding endpoint can
/// never recompute an earlier phase over a live or settling swap.
/// The match on `from` is exhaustive with no wildcard arm: adding a
/// `SwapPhase` variant breaks the build here until its outgoing
/// edges are declared.
pub fn swap_phase_transition(from: SwapPhase, to: SwapPhase) -> Result<SwapPhase, SwapError> {
    if from == to {
        return Ok(to);
    }
    use SwapPhase::*;
    let allowed: &[SwapPhase] = match from {
        // Broadcast write-ahead, externally verified funding (BTC
        // only or BTC+XMR in one step), shielded-pool lock, offline
        // settlement of a never-funded swap, or abort.
        Proposed => &[BtcBroadcastPending, BtcFunded, XmrFunded, BtcClaimed, Aborted],
        // Chain probe confirms the broadcast landed, or the funding
        // output is later observed spent by a confirmed refund.
        BtcBroadcastPending => &[
            BtcFunded,
            XmrFunded,
            BtcRefundBroadcast,
            BtcRefunded,
            Aborted,
        ],
        BtcFunded => &[
            XmrFunded,
            BtcClaimed,
            BtcRefundBroadcast,
            BtcRefunded,
            XmrSwept,
            XmrRefunded,
            Aborted,
        ],
        XmrFunded => &[
            BtcClaimed,
            BtcRefundBroadcast,
            BtcRefunded,
            XmrSwept,
            XmrRefunded,
            Aborted,
        ],
        // Claim settlement completes, or the CSV refund still guards
        // a funded output with no confirmed claim spend.
        BtcClaimed => &[XmrSwept, BtcRefundBroadcast, BtcRefunded, Aborted],
        // The refund confirms, or a winning claim spends the output
        // first and settlement proceeds from there.
        BtcRefundBroadcast => &[BtcRefunded, BtcClaimed, XmrSwept, XmrRefunded, Aborted],
        // Terminal phases have no outgoing edges.
        XmrSwept => &[],
        BtcRefunded => &[],
        XmrRefunded => &[],
        Aborted => &[],
    };
    if allowed.contains(&to) && to.rank() >= from.rank() {
        Ok(to)
    } else {
        Err(SwapError::InvalidState(format!(
            "illegal swap phase transition {} -> {}",
            from.as_str(),
            to.as_str()
        )))
    }
}

/// Secret key material stored in a swap journal record.
/// Automatically zeroized on [`Drop`] and redacted in [`fmt::Debug`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SwapJournalSecrets {
    /// 32-byte big-endian adaptor secret `t` (Taker pre-claim or extractor post-claim).
    pub adaptor_secret_be: Option<[u8; 32]>,
    /// Taproot internal key secret scalar (big-endian) for the BTC locker.
    pub btc_internal_sk_be: Option<[u8; 32]>,
    /// Tapscript CSV refund secret scalar (big-endian) for the BTC locker.
    pub btc_refund_sk_be: Option<[u8; 32]>,
    /// Shared Monero Ed25519 private view key (little-endian).
    pub xmr_view_sk_le: Option<[u8; 32]>,
    /// Optional local Monero Ed25519 private spend-key share (little-endian).
    pub xmr_spend_share_le: Option<[u8; 32]>,
}

/// Unforgeable proof that a Bitcoin spend reached the confirmation floor.
/// Constructed only by observing confirmations on-chain (see
/// [`crate::live::observe_confirmed_spend`]). Disk scrub of recovery secrets
/// requires this proof, or the explicit abort path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedSpendProof {
    txid: String,
    confirmations: u64,
    floor: u64,
}

impl ConfirmedSpendProof {
    pub(crate) fn from_observed(
        txid: String,
        confirmations: u64,
        floor: u64,
    ) -> Result<Self, SwapError> {
        if floor < 1 {
            return Err(SwapError::InvalidState(
                "confirmation floor must be >= 1".to_string(),
            ));
        }
        if confirmations < floor {
            return Err(SwapError::InsufficientConfirmations {
                have: confirmations,
                need: floor,
            });
        }
        Ok(Self {
            txid,
            confirmations,
            floor,
        })
    }

    pub fn txid(&self) -> &str {
        &self.txid
    }

    pub fn confirmations(&self) -> u64 {
        self.confirmations
    }

    pub fn floor(&self) -> u64 {
        self.floor
    }
}

impl SwapJournalSecrets {
    fn zeroize_all(&mut self) {
        zeroize_opt_32(&mut self.adaptor_secret_be);
        zeroize_opt_32(&mut self.btc_internal_sk_be);
        zeroize_opt_32(&mut self.btc_refund_sk_be);
        zeroize_opt_32(&mut self.xmr_view_sk_le);
        zeroize_opt_32(&mut self.xmr_spend_share_le);
    }

    pub fn is_empty(&self) -> bool {
        self.adaptor_secret_be.is_none()
            && self.btc_internal_sk_be.is_none()
            && self.btc_refund_sk_be.is_none()
            && self.xmr_view_sk_le.is_none()
            && self.xmr_spend_share_le.is_none()
    }
}

impl Drop for SwapJournalSecrets {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}

impl fmt::Debug for SwapJournalSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwapJournalSecrets")
            .field("adaptor_secret_be", &self.adaptor_secret_be.as_ref().map(|_| "[redacted]"))
            .field("btc_internal_sk_be", &self.btc_internal_sk_be.as_ref().map(|_| "[redacted]"))
            .field("btc_refund_sk_be", &self.btc_refund_sk_be.as_ref().map(|_| "[redacted]"))
            .field("xmr_view_sk_le", &self.xmr_view_sk_le.as_ref().map(|_| "[redacted]"))
            .field("xmr_spend_share_le", &self.xmr_spend_share_le.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

/// Optional persisted L1 Mastercoin / Omni property metadata for `L1Omni` swaps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OmniJournalMeta {
    pub property_id: u32,
    pub property_amount: u64,
}

/// Optional persisted Shielded Pool lock metadata for `ShieldedPool` swaps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedJournalMeta {
    pub pool_addr: String,
    pub expected_pool_id: [u8; 32],
    pub shielded_swap_id: [u8; 32],
    pub asset_id: u32,
    pub shielded_amount: u64,
    pub refund_epoch: u32,
    pub taker_msc1_address: String,
}

/// Complete crash-recoverable swap state record.
#[derive(Clone, Debug)]
pub struct SwapJournalRecord {
    pub version: u32,
    pub role: SwapRole,
    pub swap_id: [u8; 32],
    pub phase: SwapPhase,
    pub btc_network: TaprootNetwork,
    pub xmr_network: MoneroNetwork,
    pub btc_amount_sats: u64,
    pub xmr_amount_piconero: u64,
    pub csv_refund_blocks: u32,
    pub btc_min_confs: u64,
    pub xmr_min_confs: u64,
    pub btc_internal_xonly: [u8; 32],
    pub btc_refund_xonly: [u8; 32],
    pub btc_p2tr_address: String,
    pub btc_output_xonly: [u8; 32],
    pub xmr_lock_spend_pk: [u8; 32],
    pub xmr_lock_view_pk: [u8; 32],
    pub xmr_lock_address: String,
    pub t_secp: [u8; 33],
    pub t_ed: [u8; 32],
    pub claim_sighash: [u8; 32],
    pub presig: Option<Bip340AdaptorPreSig>,
    pub btc_funding_txid: Option<String>,
    /// Signed BTC funding transaction hex, journaled write-ahead in
    /// `BtcBroadcastPending` before any broadcast so recovery can
    /// identify (and, via the daemon, rebroadcast) exactly the
    /// transaction whose txid is `btc_funding_txid`. Cleared once the
    /// broadcast is confirmed recorded in `BtcFunded` / `XmrFunded`.
    pub btc_funding_raw_hex: Option<String>,
    pub btc_funding_vout: Option<u32>,
    pub btc_funding_sats: Option<u64>,
    pub btc_funding_height: Option<u64>,
    pub btc_fee_sats: u64,
    pub btc_claim_dest_spk: Option<Vec<u8>>,
    pub btc_refund_dest_spk: Option<Vec<u8>>,
    pub btc_claim_txid: Option<String>,
    pub btc_refund_txid: Option<String>,
    pub xmr_lock_txid: Option<String>,
    pub xmr_restore_height: Option<u64>,
    pub xmr_claim_dest_address: Option<String>,
    pub xmr_sweep_txid: Option<String>,
    /// Taker Tapscript refund x-only key for the dual-key CSV refund leaf.
    /// Journal rebuild re-derives the descriptor with
    /// `TaprootLockDescriptor::derive_dual_refund` and fails closed when
    /// this is `None` (a legacy single-key refund lock, 737-F2).
    pub taker_refund_xonly: Option<[u8; 32]>,
    /// Taker's refund adaptor pre-signature (encrypted under the maker's
    /// per-swap spend-share secp point), exchanged via `/swap/refund_presig`.
    pub refund_presig: Option<Bip340AdaptorPreSig>,
    /// Maker per-swap Monero spend-share secp256k1 point (33-byte compressed),
    /// DLEQ-bound to `maker_xmr_spend_pk`.
    pub maker_share_secp: Option<[u8; 33]>,
    /// Maker per-swap Monero spend-share Ed25519 point used in the 2-of-2 lock.
    pub maker_xmr_spend_pk: Option<[u8; 32]>,
    /// Claim uses the aggregated internal key `lift_x(P_maker) + T`
    /// (`btc_internal_xonly` then holds that aggregate x-only key).
    pub agg_internal_claim: bool,
    /// Taker's Monero refund sweep transaction id, once swept.
    pub xmr_refund_sweep_txid: Option<String>,
    /// Taker's Monero refund destination address.
    pub xmr_refund_dest_address: Option<String>,
    pub omni_property: Option<OmniJournalMeta>,
    pub shielded_swap: Option<ShieldedJournalMeta>,
    /// Hash of the per-swap participant API token issued at proposal
    /// time (maker role only). Only the hash is persisted; records
    /// written before participant tokens existed load with `None`.
    pub participant_token_hash: Option<[u8; 32]>,
    pub secrets: SwapJournalSecrets,
}

impl SwapJournalRecord {
    /// Move this record's phase through the one central transition
    /// table ([`swap_phase_transition`]). Every journal phase change
    /// in recovery, watchtower, and client paths goes through here;
    /// a rejected transition leaves the phase untouched.
    pub fn apply_transition(&mut self, to: SwapPhase) -> Result<(), SwapError> {
        self.phase = swap_phase_transition(self.phase, to)?;
        Ok(())
    }

    /// Scrub recovery secrets only after a Bitcoin spend is proven confirmed
    /// at the confirmation floor. This is the sole disk-scrub path for
    /// completed claims, refunds, and XMR settlement.
    pub fn scrub_after_confirmed_spend(
        &mut self,
        proof: &ConfirmedSpendProof,
    ) -> Result<(), SwapError> {
        if proof.confirmations < proof.floor || proof.floor < 1 {
            return Err(SwapError::InsufficientConfirmations {
                have: proof.confirmations,
                need: proof.floor.max(1),
            });
        }
        self.secrets.zeroize_all();
        Ok(())
    }

    /// Explicit abort path: the swap is cancelled and recovery secrets are
    /// destroyed. Distinct from confirmation-gated settlement.
    pub fn scrub_on_abort(&mut self) {
        // Route the abort through the central transition table; a
        // record already in a terminal phase keeps that phase (its
        // settlement is a fact) and only its secrets are destroyed.
        let _ = self.apply_transition(SwapPhase::Aborted);
        self.secrets.zeroize_all();
    }

    /// Shielded-pool refunds settle off Bitcoin L1 CSV. Secrets are scrubbed
    /// only after the pool reports the refund complete.
    pub(crate) fn scrub_after_shielded_pool_settlement(&mut self) {
        self.secrets.zeroize_all();
    }

    /// Serialize to canonical JSON string (zero external dependencies).
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(2048);
        s.push_str("{\n");
        push_kv_u64(&mut s, "version", self.version as u64, true);
        push_kv_str(&mut s, "role", self.role.as_str(), true);
        push_kv_str(&mut s, "swap_id", &hex::encode(&self.swap_id), true);
        push_kv_str(&mut s, "phase", self.phase.as_str(), true);
        push_kv_str(&mut s, "btc_network", btc_net_to_str(self.btc_network), true);
        push_kv_str(&mut s, "xmr_network", xmr_net_to_str(self.xmr_network), true);
        push_kv_u64(&mut s, "btc_amount_sats", self.btc_amount_sats, true);
        push_kv_u64(&mut s, "xmr_amount_piconero", self.xmr_amount_piconero, true);
        push_kv_u64(&mut s, "csv_refund_blocks", self.csv_refund_blocks as u64, true);
        push_kv_u64(&mut s, "btc_min_confs", self.btc_min_confs, true);
        push_kv_u64(&mut s, "xmr_min_confs", self.xmr_min_confs, true);
        push_kv_str(&mut s, "btc_internal_xonly", &hex::encode(&self.btc_internal_xonly), true);
        push_kv_str(&mut s, "btc_refund_xonly", &hex::encode(&self.btc_refund_xonly), true);
        push_kv_str(&mut s, "btc_p2tr_address", &self.btc_p2tr_address, true);
        push_kv_str(&mut s, "btc_output_xonly", &hex::encode(&self.btc_output_xonly), true);
        push_kv_str(&mut s, "xmr_lock_spend_pk", &hex::encode(&self.xmr_lock_spend_pk), true);
        push_kv_str(&mut s, "xmr_lock_view_pk", &hex::encode(&self.xmr_lock_view_pk), true);
        push_kv_str(&mut s, "xmr_lock_address", &self.xmr_lock_address, true);
        push_kv_str(&mut s, "t_secp", &hex::encode(&self.t_secp), true);
        push_kv_str(&mut s, "t_ed", &hex::encode(&self.t_ed), true);
        push_kv_str(&mut s, "claim_sighash", &hex::encode(&self.claim_sighash), true);

        if let Some(pre) = &self.presig {
            push_kv_str(&mut s, "presig_r", &hex::encode(&pre.r_compressed), true);
            push_kv_str(&mut s, "presig_s_hat", &hex::encode(&pre.s_hat), true);
            push_kv_bool(&mut s, "presig_negated_t", pre.negated_t, true);
        }
        if let Some(v) = &self.btc_funding_txid {
            push_kv_str(&mut s, "btc_funding_txid", v, true);
        }
        if let Some(v) = &self.btc_funding_raw_hex {
            push_kv_str(&mut s, "btc_funding_raw_hex", v, true);
        }
        if let Some(v) = self.btc_funding_vout {
            push_kv_u64(&mut s, "btc_funding_vout", v as u64, true);
        }
        if let Some(v) = self.btc_funding_sats {
            push_kv_u64(&mut s, "btc_funding_sats", v, true);
        }
        if let Some(v) = self.btc_funding_height {
            push_kv_u64(&mut s, "btc_funding_height", v, true);
        }
        push_kv_u64(&mut s, "btc_fee_sats", self.btc_fee_sats, true);
        if let Some(v) = &self.btc_claim_dest_spk {
            push_kv_str(&mut s, "btc_claim_dest_spk", &hex::encode(v), true);
        }
        if let Some(v) = &self.btc_refund_dest_spk {
            push_kv_str(&mut s, "btc_refund_dest_spk", &hex::encode(v), true);
        }
        if let Some(v) = &self.btc_claim_txid {
            push_kv_str(&mut s, "btc_claim_txid", v, true);
        }
        if let Some(v) = &self.btc_refund_txid {
            push_kv_str(&mut s, "btc_refund_txid", v, true);
        }
        if let Some(v) = &self.xmr_lock_txid {
            push_kv_str(&mut s, "xmr_lock_txid", v, true);
        }
        if let Some(v) = self.xmr_restore_height {
            push_kv_u64(&mut s, "xmr_restore_height", v, true);
        }
        if let Some(v) = &self.xmr_claim_dest_address {
            push_kv_str(&mut s, "xmr_claim_dest_address", v, true);
        }
        if let Some(v) = &self.xmr_sweep_txid {
            push_kv_str(&mut s, "xmr_sweep_txid", v, true);
        }
        if let Some(v) = &self.taker_refund_xonly {
            push_kv_str(&mut s, "taker_refund_xonly", &hex::encode(v), true);
        }
        if let Some(pre) = &self.refund_presig {
            push_kv_str(&mut s, "refund_presig_r", &hex::encode(&pre.r_compressed), true);
            push_kv_str(&mut s, "refund_presig_s_hat", &hex::encode(&pre.s_hat), true);
            push_kv_bool(&mut s, "refund_presig_negated_t", pre.negated_t, true);
        }
        if let Some(v) = &self.maker_share_secp {
            push_kv_str(&mut s, "maker_share_secp", &hex::encode(v), true);
        }
        if let Some(v) = &self.maker_xmr_spend_pk {
            push_kv_str(&mut s, "maker_xmr_spend_pk", &hex::encode(v), true);
        }
        push_kv_bool(&mut s, "agg_internal_claim", self.agg_internal_claim, true);
        if let Some(v) = &self.xmr_refund_sweep_txid {
            push_kv_str(&mut s, "xmr_refund_sweep_txid", v, true);
        }
        if let Some(v) = &self.xmr_refund_dest_address {
            push_kv_str(&mut s, "xmr_refund_dest_address", v, true);
        }
        if let Some(om) = &self.omni_property {
            push_kv_u64(&mut s, "omni_property_id", om.property_id as u64, true);
            push_kv_u64(&mut s, "omni_property_amount", om.property_amount, true);
        }
        if let Some(sh) = &self.shielded_swap {
            push_kv_str(&mut s, "shielded_pool_addr", &sh.pool_addr, true);
            push_kv_str(&mut s, "shielded_expected_pool_id", &hex::encode(&sh.expected_pool_id), true);
            push_kv_str(&mut s, "shielded_swap_id", &hex::encode(&sh.shielded_swap_id), true);
            push_kv_u64(&mut s, "shielded_asset_id", sh.asset_id as u64, true);
            push_kv_u64(&mut s, "shielded_amount", sh.shielded_amount, true);
            push_kv_u64(&mut s, "shielded_refund_epoch", sh.refund_epoch as u64, true);
            push_kv_str(&mut s, "shielded_taker_msc1_address", &sh.taker_msc1_address, true);
        }
        if let Some(v) = &self.participant_token_hash {
            push_kv_str(&mut s, "participant_token_hash", &hex::encode(v), true);
        }
        if let Some(v) = &self.secrets.adaptor_secret_be {
            push_kv_str(&mut s, "secret_adaptor_be", &hex::encode(v), true);
        }
        if let Some(v) = &self.secrets.btc_internal_sk_be {
            push_kv_str(&mut s, "secret_btc_internal_sk_be", &hex::encode(v), true);
        }
        if let Some(v) = &self.secrets.btc_refund_sk_be {
            push_kv_str(&mut s, "secret_btc_refund_sk_be", &hex::encode(v), true);
        }
        if let Some(v) = &self.secrets.xmr_view_sk_le {
            push_kv_str(&mut s, "secret_xmr_view_sk_le", &hex::encode(v), true);
        }
        if let Some(v) = &self.secrets.xmr_spend_share_le {
            push_kv_str(&mut s, "secret_xmr_spend_share_le", &hex::encode(v), true);
        }
        // Final sentinel key without trailing comma so JSON is always strictly valid.
        push_kv_bool(&mut s, "secrets_scrubbed", self.secrets.is_empty(), false);
        s.push_str("}\n");
        s
    }

    /// Deserialize from canonical journal JSON.
    pub fn from_json(json: &str) -> Result<Self, SwapError> {
        let version = u32::try_from(
            extract_u64(json, "version")
                .ok_or_else(|| SwapError::InvalidState("journal missing version".to_string()))?,
        )
        .map_err(|_| SwapError::InvalidState("journal version overflow".to_string()))?;
        if version != JOURNAL_SCHEMA_VERSION {
            return Err(SwapError::InvalidState(format!(
                "unsupported journal schema version {version}"
            )));
        }
        let role = SwapRole::parse(
            &extract_str(json, "role")
                .ok_or_else(|| SwapError::InvalidState("journal missing role".to_string()))?,
        )?;
        let phase = SwapPhase::parse(
            &extract_str(json, "phase")
                .ok_or_else(|| SwapError::InvalidState("journal missing phase".to_string()))?,
        )?;
        let btc_network = parse_btc_net(
            &extract_str(json, "btc_network")
                .ok_or_else(|| SwapError::InvalidState("journal missing btc_network".to_string()))?,
        )?;
        let xmr_network = parse_xmr_net(
            &extract_str(json, "xmr_network")
                .ok_or_else(|| SwapError::InvalidState("journal missing xmr_network".to_string()))?,
        )?;

        let presig = match (
            extract_str(json, "presig_r"),
            extract_str(json, "presig_s_hat"),
            extract_bool(json, "presig_negated_t"),
        ) {
            (Some(r_hex), Some(s_hex), Some(neg)) => {
                let r_v = hex::decode(&r_hex)
                    .map_err(|e| SwapError::InvalidState(format!("invalid presig_r: {e}")))?;
                let s_v = hex::decode(&s_hex)
                    .map_err(|e| SwapError::InvalidState(format!("invalid presig_s_hat: {e}")))?;
                if r_v.len() != 33 || s_v.len() != 32 {
                    return Err(SwapError::InvalidState(
                        "invalid presig field lengths in journal".to_string(),
                    ));
                }
                Some(Bip340AdaptorPreSig {
                    r_compressed: r_v.try_into().unwrap(),
                    s_hat: s_v.try_into().unwrap(),
                    negated_t: neg,
                })
            }
            (None, None, None) => None,
            _ => {
                return Err(SwapError::InvalidState(
                    "partial presig fields in journal".to_string(),
                ))
            }
        };

        let btc_claim_dest_spk = match extract_str(json, "btc_claim_dest_spk") {
            Some(h) => Some(
                hex::decode(&h)
                    .map_err(|e| SwapError::InvalidState(format!("invalid btc_claim_dest_spk: {e}")))?,
            ),
            None => None,
        };
        let btc_refund_dest_spk = match extract_str(json, "btc_refund_dest_spk") {
            Some(h) => Some(
                hex::decode(&h)
                    .map_err(|e| SwapError::InvalidState(format!("invalid btc_refund_dest_spk: {e}")))?,
            ),
            None => None,
        };

        let omni_property = match (
            extract_u64(json, "omni_property_id"),
            extract_u64(json, "omni_property_amount"),
        ) {
            (Some(pid), Some(amt)) => Some(OmniJournalMeta {
                property_id: u32::try_from(pid)
                    .map_err(|_| SwapError::InvalidState("omni_property_id overflow".into()))?,
                property_amount: amt,
            }),
            (None, None) => None,
            _ => {
                return Err(SwapError::InvalidState(
                    "partial omni_property fields in journal".into(),
                ))
            }
        };

        let shielded_swap = if let Some(pool_addr) = extract_str(json, "shielded_pool_addr") {
            let expected_pool_id = parse_req_hex32(json, "shielded_expected_pool_id")?;
            let shielded_swap_id = parse_req_hex32(json, "shielded_swap_id")?;
            let asset_id = u32::try_from(
                extract_u64(json, "shielded_asset_id")
                    .ok_or_else(|| SwapError::InvalidState("missing shielded_asset_id".into()))?,
            )
            .map_err(|_| SwapError::InvalidState("shielded_asset_id overflow".into()))?;
            let shielded_amount = extract_u64(json, "shielded_amount")
                .ok_or_else(|| SwapError::InvalidState("missing shielded_amount".into()))?;
            let refund_epoch = u32::try_from(
                extract_u64(json, "shielded_refund_epoch").ok_or_else(|| {
                    SwapError::InvalidState("missing shielded_refund_epoch".into())
                })?,
            )
            .map_err(|_| SwapError::InvalidState("shielded_refund_epoch overflow".into()))?;
            let taker_msc1_address = extract_str(json, "shielded_taker_msc1_address")
                .ok_or_else(|| {
                    SwapError::InvalidState("missing shielded_taker_msc1_address".into())
                })?;
            Some(ShieldedJournalMeta {
                pool_addr,
                expected_pool_id,
                shielded_swap_id,
                asset_id,
                shielded_amount,
                refund_epoch,
                taker_msc1_address,
            })
        } else {
            None
        };

        let secrets = SwapJournalSecrets {
            adaptor_secret_be: parse_opt_hex32(json, "secret_adaptor_be")?,
            btc_internal_sk_be: parse_opt_hex32(json, "secret_btc_internal_sk_be")?,
            btc_refund_sk_be: parse_opt_hex32(json, "secret_btc_refund_sk_be")?,
            xmr_view_sk_le: parse_opt_hex32(json, "secret_xmr_view_sk_le")?,
            xmr_spend_share_le: parse_opt_hex32(json, "secret_xmr_spend_share_le")?,
        };

        Ok(Self {
            version,
            role,
            swap_id: parse_req_hex32(json, "swap_id")?,
            phase,
            btc_network,
            xmr_network,
            btc_amount_sats: extract_u64(json, "btc_amount_sats")
                .ok_or_else(|| SwapError::InvalidState("journal missing btc_amount_sats".to_string()))?,
            xmr_amount_piconero: extract_u64(json, "xmr_amount_piconero")
                .ok_or_else(|| SwapError::InvalidState("journal missing xmr_amount_piconero".to_string()))?,
            csv_refund_blocks: u32::try_from(
                extract_u64(json, "csv_refund_blocks")
                    .ok_or_else(|| SwapError::InvalidState("journal missing csv_refund_blocks".to_string()))?,
            )
            .map_err(|_| SwapError::InvalidState("csv_refund_blocks overflow".to_string()))?,
            btc_min_confs: extract_u64(json, "btc_min_confs").unwrap_or(1),
            xmr_min_confs: extract_u64(json, "xmr_min_confs").unwrap_or(10),
            btc_internal_xonly: parse_req_hex32(json, "btc_internal_xonly")?,
            btc_refund_xonly: parse_req_hex32(json, "btc_refund_xonly")?,
            btc_p2tr_address: extract_str(json, "btc_p2tr_address")
                .ok_or_else(|| SwapError::InvalidState("journal missing btc_p2tr_address".to_string()))?,
            btc_output_xonly: parse_req_hex32(json, "btc_output_xonly")?,
            xmr_lock_spend_pk: parse_req_hex32(json, "xmr_lock_spend_pk")?,
            xmr_lock_view_pk: parse_req_hex32(json, "xmr_lock_view_pk")?,
            xmr_lock_address: extract_str(json, "xmr_lock_address")
                .ok_or_else(|| SwapError::InvalidState("journal missing xmr_lock_address".to_string()))?,
            t_secp: parse_req_hex33(json, "t_secp")?,
            t_ed: parse_req_hex32(json, "t_ed")?,
            claim_sighash: parse_req_hex32(json, "claim_sighash")?,
            presig,
            btc_funding_txid: extract_str(json, "btc_funding_txid"),
            btc_funding_raw_hex: extract_str(json, "btc_funding_raw_hex"),
            btc_funding_vout: match extract_u64(json, "btc_funding_vout") {
                Some(v) => Some(
                    u32::try_from(v)
                        .map_err(|_| SwapError::InvalidState("btc_funding_vout overflow".to_string()))?,
                ),
                None => None,
            },
            btc_funding_sats: extract_u64(json, "btc_funding_sats"),
            btc_funding_height: extract_u64(json, "btc_funding_height"),
            btc_fee_sats: extract_u64(json, "btc_fee_sats").unwrap_or(500),
            btc_claim_dest_spk,
            btc_refund_dest_spk,
            btc_claim_txid: extract_str(json, "btc_claim_txid"),
            btc_refund_txid: extract_str(json, "btc_refund_txid"),
            xmr_lock_txid: extract_str(json, "xmr_lock_txid"),
            xmr_restore_height: extract_u64(json, "xmr_restore_height"),
            xmr_claim_dest_address: extract_str(json, "xmr_claim_dest_address"),
            xmr_sweep_txid: extract_str(json, "xmr_sweep_txid"),
            taker_refund_xonly: parse_opt_hex32(json, "taker_refund_xonly")?,
            refund_presig: match (
                extract_str(json, "refund_presig_r"),
                extract_str(json, "refund_presig_s_hat"),
                extract_bool(json, "refund_presig_negated_t"),
            ) {
                (Some(r_hex), Some(s_hex), Some(neg)) => {
                    let r_v = hex::decode(&r_hex).map_err(|e| {
                        SwapError::InvalidState(format!("invalid refund_presig_r: {e}"))
                    })?;
                    let s_v = hex::decode(&s_hex).map_err(|e| {
                        SwapError::InvalidState(format!("invalid refund_presig_s_hat: {e}"))
                    })?;
                    if r_v.len() != 33 || s_v.len() != 32 {
                        return Err(SwapError::InvalidState(
                            "invalid refund presig field lengths in journal".to_string(),
                        ));
                    }
                    Some(Bip340AdaptorPreSig {
                        r_compressed: r_v.try_into().unwrap(),
                        s_hat: s_v.try_into().unwrap(),
                        negated_t: neg,
                    })
                }
                (None, None, None) => None,
                _ => {
                    return Err(SwapError::InvalidState(
                        "partial refund presig fields in journal".to_string(),
                    ))
                }
            },
            maker_share_secp: match extract_str(json, "maker_share_secp") {
                Some(h) => {
                    let v = hex::decode(&h).map_err(|e| {
                        SwapError::InvalidState(format!("invalid maker_share_secp: {e}"))
                    })?;
                    if v.len() != 33 {
                        return Err(SwapError::InvalidState(
                            "'maker_share_secp' must be 33 bytes".to_string(),
                        ));
                    }
                    Some(v.try_into().unwrap())
                }
                None => None,
            },
            maker_xmr_spend_pk: parse_opt_hex32(json, "maker_xmr_spend_pk")?,
            agg_internal_claim: extract_bool(json, "agg_internal_claim").unwrap_or(false),
            xmr_refund_sweep_txid: extract_str(json, "xmr_refund_sweep_txid"),
            xmr_refund_dest_address: extract_str(json, "xmr_refund_dest_address"),
            omni_property,
            shielded_swap,
            participant_token_hash: parse_opt_hex32(json, "participant_token_hash")?,
            secrets,
        })
    }
}

/// Crash-safe atomic swap journal directory manager.
///
/// Each swap is persisted in `<dir>/<swap_id_hex>.json`. Writes go through a
/// `0600`-mode temporary file, `sync_all()`, atomic `rename()`, and directory
/// fsync so a mid-write crash can never corrupt an existing journal record.
#[derive(Clone, Debug)]
pub struct SwapJournal {
    dir: PathBuf,
}

impl SwapJournal {
    /// Open or create a journal directory (with `0700` permissions on Unix).
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, SwapError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)
            .map_err(|e| SwapError::InvalidState(format!("create journal dir {}: {e}", dir.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn record_path(&self, swap_id: &[u8; 32]) -> PathBuf {
        self.dir.join(format!("{}.json", hex::encode(swap_id)))
    }

    /// Atomically persist `record` with `0600` permissions and full `sync_all`.
    pub fn save(&self, record: &SwapJournalRecord) -> Result<PathBuf, SwapError> {
        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let final_path = self.record_path(&record.swap_id);
        let pid = std::process::id();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .dir
            .join(format!(".{}.json.tmp.{}.{}", hex::encode(&record.swap_id), pid, seq));

        let mut payload = record.to_json().into_bytes();

        let write_res: Result<(), SwapError> = (|| {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path).map_err(|e| {
                SwapError::InvalidState(format!("open tmp journal {}: {e}", tmp_path.display()))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|e| SwapError::InvalidState(format!("chmod 0600 journal: {e}")))?;
            }
            f.write_all(&payload)
                .map_err(|e| SwapError::InvalidState(format!("write tmp journal: {e}")))?;
            f.sync_all()
                .map_err(|e| SwapError::InvalidState(format!("fsync tmp journal: {e}")))?;
            drop(f);

            fs::rename(&tmp_path, &final_path)
                .map_err(|e| SwapError::InvalidState(format!("atomic rename journal: {e}")))?;

            #[cfg(unix)]
            {
                if let Ok(dir_f) = fs::File::open(&self.dir) {
                    let _ = dir_f.sync_all();
                }
            }
            Ok(())
        })();

        // Zeroize serialized secret bytes in memory immediately after writing.
        zeroize_slice(&mut payload);
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_res?;
        Ok(final_path)
    }

    /// Load a single swap record by `swap_id`.
    /// Destination identifiers recorded for a swap, for address-reuse checks:
    /// hex-encoded BTC claim/refund destination scriptPubKeys, the Monero
    /// claim destination address, and the shielded taker `msc1...` address.
    fn record_destinations(record: &SwapJournalRecord) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(spk) = &record.btc_claim_dest_spk {
            out.push(format!("btc_claim:{}", hex::encode(spk)));
        }
        if let Some(spk) = &record.btc_refund_dest_spk {
            out.push(format!("btc_refund:{}", hex::encode(spk)));
        }
        if let Some(addr) = &record.xmr_claim_dest_address {
            out.push(format!("xmr_claim:{addr}"));
        }
        if let Some(sh) = &record.shielded_swap {
            out.push(format!("shielded_taker:{}", sh.taker_msc1_address));
        }
        out
    }

    /// Reject when any destination in `record` was already recorded for a
    /// DIFFERENT swap in this journal: reusing a destination/refund address
    /// or an `msc1...` subaddress across swaps links the swaps on-chain.
    /// The same swap re-saving its own record is not reuse.
    pub fn check_address_reuse(&self, record: &SwapJournalRecord) -> Result<(), SwapError> {
        let mine = Self::record_destinations(record);
        if mine.is_empty() {
            return Ok(());
        }
        for other in self.list()? {
            if other.swap_id == record.swap_id {
                continue;
            }
            for dest in Self::record_destinations(&other) {
                if mine.contains(&dest) {
                    return Err(SwapError::InvalidState(format!(
                        "address reuse: destination {dest} already recorded for swap {}",
                        hex::encode(&other.swap_id)
                    )));
                }
            }
        }
        Ok(())
    }

    /// Save a record after the address-reuse check, unless `allow_reuse`
    /// explicitly overrides it (e.g. a counterparty-mandated refund address).
    pub fn save_guarded(
        &self,
        record: &SwapJournalRecord,
        allow_reuse: bool,
    ) -> Result<PathBuf, SwapError> {
        if !allow_reuse {
            self.check_address_reuse(record)?;
        }
        self.save(record)
    }

    pub fn load(&self, swap_id: &[u8; 32]) -> Result<SwapJournalRecord, SwapError> {
        use std::io::Read;
        let path = self.record_path(swap_id);
        let file = fs::File::open(&path)
            .map_err(|e| SwapError::InvalidState(format!("open journal {}: {e}", path.display())))?;
        let mut raw = Vec::new();
        file.take(MAX_JOURNAL_FILE_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| SwapError::InvalidState(format!("read journal {}: {e}", path.display())))?;
        if raw.len() as u64 > MAX_JOURNAL_FILE_BYTES {
            zeroize_slice(&mut raw);
            return Err(SwapError::InvalidState(format!(
                "journal file {} exceeds maximum size (> {MAX_JOURNAL_FILE_BYTES} bytes)",
                path.display()
            )));
        }
        let mut text = match String::from_utf8(raw) {
            Ok(s) => s,
            Err(e) => {
                let mut bad = e.into_bytes();
                zeroize_slice(&mut bad);
                return Err(SwapError::InvalidState("non-utf8 journal".to_string()));
            }
        };
        let parsed = SwapJournalRecord::from_json(&text);
        // Zeroize the raw JSON buffer that may contain hex-encoded secrets.
        unsafe { zeroize_slice(text.as_bytes_mut()) };
        let record = parsed?;
        // The record's own identity must match the file it was loaded from:
        // otherwise a planted record would be returned under another swap's
        // id and a later save would overwrite that swap's journal.
        if record.swap_id != *swap_id {
            return Err(SwapError::InvalidState(format!(
                "journal record swap_id {} does not match requested swap_id {}",
                hex::encode(&record.swap_id),
                hex::encode(swap_id)
            )));
        }
        Ok(record)
    }

    /// List all valid swap records stored in this journal directory.
    pub fn list(&self) -> Result<Vec<SwapJournalRecord>, SwapError> {
        let mut out = Vec::new();
        let entries = fs::read_dir(&self.dir)
            .map_err(|e| SwapError::InvalidState(format!("read journal dir: {e}")))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(".json") {
                continue;
            }
            let stem = &name[..name.len() - 5];
            let Ok(id_bytes) = hex::decode(stem) else {
                continue;
            };
            if id_bytes.len() != 32 {
                continue;
            }
            let swap_id: [u8; 32] = id_bytes.try_into().unwrap();
            if let Ok(rec) = self.load(&swap_id) {
                out.push(rec);
            }
        }
        Ok(out)
    }

    /// Scrub persisted recovery secrets after a confirmed Bitcoin spend at the floor.
    pub fn scrub_secrets_after_confirmed_spend(
        &self,
        swap_id: &[u8; 32],
        proof: &ConfirmedSpendProof,
    ) -> Result<(), SwapError> {
        let mut rec = self.load(swap_id)?;
        rec.scrub_after_confirmed_spend(proof)?;
        self.save(&rec)?;
        Ok(())
    }

    /// Explicit abort scrub: cancel the swap and destroy recovery secrets.
    pub fn scrub_secrets_on_abort(&self, swap_id: &[u8; 32]) -> Result<(), SwapError> {
        let mut rec = self.load(swap_id)?;
        rec.scrub_on_abort();
        self.save(&rec)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Minimal std-only JSON helpers for journal serialization
// ---------------------------------------------------------------------------

fn json_escape(s: &str) -> String {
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

fn push_kv_str(out: &mut String, key: &str, val: &str, comma: bool) {
    out.push_str(&format!("  \"{key}\": \"{}\"{}\n", json_escape(val), if comma { "," } else { "" }));
}

fn push_kv_u64(out: &mut String, key: &str, val: u64, comma: bool) {
    out.push_str(&format!("  \"{key}\": {val}{}\n", if comma { "," } else { "" }));
}

fn push_kv_bool(out: &mut String, key: &str, val: bool, comma: bool) {
    out.push_str(&format!("  \"{key}\": {val}{}\n", if comma { "," } else { "" }));
}

fn extract_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let after = after_colon.trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                let esc = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    None
}

fn extract_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let after = after_colon.trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}

fn extract_bool(json: &str, key: &str) -> Option<bool> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let val = after_colon.trim_start();
    if val.starts_with("true") {
        Some(true)
    } else if val.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn parse_req_hex32(json: &str, key: &str) -> Result<[u8; 32], SwapError> {
    let h = extract_str(json, key)
        .ok_or_else(|| SwapError::InvalidState(format!("journal missing '{key}'")))?;
    let v = hex::decode(&h)
        .map_err(|e| SwapError::InvalidState(format!("invalid hex for '{key}': {e}")))?;
    if v.len() != 32 {
        return Err(SwapError::InvalidState(format!("'{key}' must be 32 bytes")));
    }
    Ok(v.try_into().unwrap())
}

fn parse_req_hex33(json: &str, key: &str) -> Result<[u8; 33], SwapError> {
    let h = extract_str(json, key)
        .ok_or_else(|| SwapError::InvalidState(format!("journal missing '{key}'")))?;
    let v = hex::decode(&h)
        .map_err(|e| SwapError::InvalidState(format!("invalid hex for '{key}': {e}")))?;
    if v.len() != 33 {
        return Err(SwapError::InvalidState(format!("'{key}' must be 33 bytes")));
    }
    Ok(v.try_into().unwrap())
}

fn parse_opt_hex32(json: &str, key: &str) -> Result<Option<[u8; 32]>, SwapError> {
    let Some(h) = extract_str(json, key) else {
        return Ok(None);
    };
    let v = hex::decode(&h)
        .map_err(|e| SwapError::InvalidState(format!("invalid hex for '{key}': {e}")))?;
    if v.len() != 32 {
        return Err(SwapError::InvalidState(format!("'{key}' must be 32 bytes")));
    }
    Ok(Some(v.try_into().unwrap()))
}

fn btc_net_to_str(net: TaprootNetwork) -> &'static str {
    match net {
        TaprootNetwork::Mainnet => "mainnet",
        TaprootNetwork::Testnet => "testnet",
        TaprootNetwork::Signet => "signet",
        TaprootNetwork::Regtest => "regtest",
    }
}

fn parse_btc_net(s: &str) -> Result<TaprootNetwork, SwapError> {
    match s {
        "mainnet" => Ok(TaprootNetwork::Mainnet),
        "testnet" => Ok(TaprootNetwork::Testnet),
        "signet" => Ok(TaprootNetwork::Signet),
        "regtest" => Ok(TaprootNetwork::Regtest),
        other => Err(SwapError::InvalidState(format!("unknown btc_network '{other}'"))),
    }
}

fn xmr_net_to_str(net: MoneroNetwork) -> &'static str {
    match net {
        MoneroNetwork::Mainnet => "mainnet",
        MoneroNetwork::Testnet => "testnet",
        MoneroNetwork::Stagenet => "stagenet",
    }
}

fn parse_xmr_net(s: &str) -> Result<MoneroNetwork, SwapError> {
    match s {
        "mainnet" => Ok(MoneroNetwork::Mainnet),
        "testnet" => Ok(MoneroNetwork::Testnet),
        "stagenet" => Ok(MoneroNetwork::Stagenet),
        other => Err(SwapError::InvalidState(format!("unknown xmr_network '{other}'"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::hash::sha256;

    fn sample_record() -> SwapJournalRecord {
        SwapJournalRecord {
            version: JOURNAL_SCHEMA_VERSION,
            role: SwapRole::Taker,
            swap_id: sha256(b"stage-e-journal-test"),
            phase: SwapPhase::BtcFunded,
            btc_network: TaprootNetwork::Regtest,
            xmr_network: MoneroNetwork::Stagenet,
            btc_amount_sats: 100_000,
            xmr_amount_piconero: 50_000_000_000,
            csv_refund_blocks: 6,
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_internal_xonly: [0x11; 32],
            btc_refund_xonly: [0x22; 32],
            btc_p2tr_address: "bcrt1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5z0q4k".to_string(),
            btc_output_xonly: [0x33; 32],
            xmr_lock_spend_pk: [0x44; 32],
            xmr_lock_view_pk: [0x55; 32],
            xmr_lock_address: "55555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555".to_string(),
            t_secp: [0x02; 33],
            t_ed: [0x66; 32],
            claim_sighash: [0x77; 32],
            presig: Some(Bip340AdaptorPreSig {
                r_compressed: [0x03; 33],
                s_hat: [0x88; 32],
                negated_t: true,
            }),
            btc_funding_txid: Some("aa".repeat(32)),
            btc_funding_raw_hex: None,
            btc_funding_vout: Some(1),
            btc_funding_sats: Some(100_000),
            btc_funding_height: Some(150),
            btc_fee_sats: 500,
            btc_claim_dest_spk: Some(vec![0x51, 0x20, 0xaa]),
            btc_refund_dest_spk: Some(vec![0x51, 0x20, 0xbb]),
            btc_claim_txid: None,
            btc_refund_txid: None,
            xmr_lock_txid: Some("bb".repeat(32)),
            xmr_restore_height: Some(2_271_341),
            xmr_claim_dest_address: Some("5dest".to_string()),
            xmr_sweep_txid: None,
            taker_refund_xonly: Some([0x24; 32]),
            refund_presig: Some(Bip340AdaptorPreSig {
                r_compressed: [0x02; 33],
                s_hat: [0x89; 32],
                negated_t: false,
            }),
            maker_share_secp: Some([0x03; 33]),
            maker_xmr_spend_pk: Some([0x45; 32]),
            agg_internal_claim: true,
            xmr_refund_sweep_txid: Some("cc".repeat(32)),
            xmr_refund_dest_address: Some("5refund".to_string()),
            omni_property: None,
            shielded_swap: None,
            participant_token_hash: Some([0xee; 32]),
            secrets: SwapJournalSecrets {
                adaptor_secret_be: Some([0x99; 32]),
                btc_internal_sk_be: Some([0xaa; 32]),
                btc_refund_sk_be: Some([0xbb; 32]),
                xmr_view_sk_le: Some([0xcc; 32]),
                xmr_spend_share_le: Some([0xdd; 32]),
            },
        }
    }

    #[test]
    fn test_journal_address_reuse_guard() {
        let dir = std::env::temp_dir().join(format!(
            "mastercoin-swap-journal-reuse-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let journal = SwapJournal::open(&dir).expect("open journal");
        let rec = sample_record();
        journal.save_guarded(&rec, false).expect("first save ok");

        // Same swap re-saving its own record is not reuse.
        journal
            .save_guarded(&rec, false)
            .expect("same-swap re-save ok");

        // A different swap reusing the claim destination is rejected...
        let mut other = sample_record();
        other.swap_id = sha256(b"stage-e-journal-reuse-other");
        let err = journal
            .save_guarded(&other, false)
            .expect_err("cross-swap destination reuse must be rejected");
        assert!(format!("{err}").contains("address reuse"), "got: {err}");

        // ...unless explicitly overridden.
        journal
            .save_guarded(&other, true)
            .expect("override save ok");

        // A different swap with fresh destinations passes.
        let mut fresh = sample_record();
        fresh.swap_id = sha256(b"stage-e-journal-reuse-fresh");
        fresh.btc_claim_dest_spk = Some(vec![0x51, 0x20, 0xcc]);
        fresh.btc_refund_dest_spk = Some(vec![0x51, 0x20, 0xdd]);
        fresh.xmr_claim_dest_address = Some("5fresh".to_string());
        journal.save_guarded(&fresh, false).expect("fresh save ok");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_journal_atomic_save_load_perms_and_scrub() {
        let dir = std::env::temp_dir().join(format!(
            "mastercoin-swap-journal-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let journal = SwapJournal::open(&dir).expect("open journal");
        let rec = sample_record();
        let saved_path = journal.save(&rec).expect("save");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&saved_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "journal file must have 0600 permissions");
        }

        let loaded = journal.load(&rec.swap_id).expect("load");
        assert_eq!(loaded.swap_id, rec.swap_id);
        assert_eq!(loaded.phase, SwapPhase::BtcFunded);
        assert_eq!(loaded.presig, rec.presig);
        assert_eq!(loaded.secrets.adaptor_secret_be, Some([0x99; 32]));
        assert_eq!(loaded.secrets.btc_refund_sk_be, Some([0xbb; 32]));
        assert_eq!(loaded.btc_funding_vout, Some(1));
        assert_eq!(loaded.taker_refund_xonly, rec.taker_refund_xonly);
        assert_eq!(loaded.refund_presig, rec.refund_presig);
        assert_eq!(loaded.maker_share_secp, rec.maker_share_secp);
        assert_eq!(loaded.maker_xmr_spend_pk, rec.maker_xmr_spend_pk);
        assert_eq!(loaded.agg_internal_claim, rec.agg_internal_claim);
        assert_eq!(loaded.xmr_refund_sweep_txid, rec.xmr_refund_sweep_txid);
        assert_eq!(loaded.xmr_refund_dest_address, rec.xmr_refund_dest_address);
        assert_eq!(loaded.participant_token_hash, Some([0xee; 32]));

        // Old journals written before participant tokens existed carry
        // no hash field and must still load.
        let old_json: String = rec
            .to_json()
            .lines()
            .filter(|l| !l.contains("participant_token_hash"))
            .collect::<Vec<_>>()
            .join("\n");
        let old_loaded = SwapJournalRecord::from_json(&old_json).expect("old journal loads");
        assert_eq!(old_loaded.participant_token_hash, None);
        assert_eq!(old_loaded.swap_id, rec.swap_id);

        // Debug must redact secrets
        let dbg = format!("{:?}", loaded.secrets);
        assert!(!dbg.contains("99"));
        assert!(dbg.contains("[redacted]"));

        // Abort scrubbing removes all sensitive material from disk
        journal.scrub_secrets_on_abort(&rec.swap_id).expect("scrub");
        let scrubbed = journal.load(&rec.swap_id).expect("load scrubbed");
        assert!(scrubbed.secrets.is_empty());
        assert_eq!(scrubbed.phase, SwapPhase::Aborted);

        // Confirmation-gated scrub refuses a proof below the floor.
        let below = ConfirmedSpendProof::from_observed("aa".repeat(32), 5, 6);
        assert!(below.is_err());
        let proof = ConfirmedSpendProof::from_observed("aa".repeat(32), 6, 6).expect("floor proof");
        let mut gated = sample_record();
        gated.swap_id = sha256(b"stage-e-journal-confirm-scrub");
        journal.save(&gated).expect("save gated");
        journal
            .scrub_secrets_after_confirmed_spend(&gated.swap_id, &proof)
            .expect("confirmed scrub");
        assert!(journal.load(&gated.swap_id).unwrap().secrets.is_empty());
        assert_eq!(journal.list().unwrap().len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
