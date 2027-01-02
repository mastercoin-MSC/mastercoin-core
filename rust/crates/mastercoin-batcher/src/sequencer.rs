//! Zero-Fee Off-Chain Sequencer, Instant Receipt Engine, and On-Demand Escape Hatch.
//!
//! Users submit Plonky3-proved `PrivateTransfer`s with **0 satoshi fee** and a lightweight
//! client micro-PoW nonce. The sequencer verifies the real Plonky3 STARK proof (off-lock
//! on HTTP intake), stages the state transition on the consensus `Pool`, issues an instant
//! off-chain receipt, preserves bounded escape carriers, and rolls pending transfers into
//! one sponsored Bitcoin L1 settlement anchor.
//!
//! Security hardening:
//! - Fail-closed L1 Shield funding: `PrivateDeltaMode::Shield` transfers require an L1
//!   deposit pre-approved via [`ZeroFeeSequencer::approve_l1_shield_deposit`] (consumed
//!   once) so unauthenticated callers cannot mint unbacked shielded tokens off-chain.
//! - Bounded memory: settled `receipts` and `escape_carriers` evict oldest settled entries
//!   above their caps while NEVER evicting still-pending escape carriers.
//! - Crash-safe atomic persistence: [`ZeroFeeSequencer::save_snapshot_atomic`] and
//!   [`ZeroFeeSequencer::load_snapshot`] persist `Pool` WAL, `next_batch_id`,
//!   `sponsor_pot_sats`, approved deposits, pending transfers, settled
//!   receipts + escape carriers, and settled batches with their unsigned
//!   L1 anchors via temp-file + fsync + atomic rename so
//!   restarts never lose escape hatches, anchors, or reuse `batch_id`. When a state
//!   path is configured ([`ZeroFeeSequencer::set_state_path`]), every accepted
//!   submit (and settlement) is fsynced to disk before its receipt is issued.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use mastercoin_consensus_ffi::{wire, Pool, MCPT_OK};
use mastercoin_ledger_core::{
    LedgerNetwork, PrivateDeltaMode, PrivateProofVerifier, PrivateTransfer,
};
use mastercoin_shielded::exit_l1::ConfirmedChainView;
use mastercoin_shielded::secp256k1::AffinePoint;
use mastercoin_stark::Plonky3PrivateVerifier;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

use crate::aggregator::{
    build_batch_merkle_tree, build_l1_anchor_op_return_script, build_sponsored_l1_anchor_tx,
    compute_l1_anchor_commitment, BatchInclusionProof, BatchProofBackend, SponsoredL1AnchorTx,
};
use crate::antispam::{verify_pow, ZeroFeeRateLimiter, MAX_POW_DIFFICULTY_BITS};
use crate::l1_reconcile::{
    scan_confirmed_l1_mcpt_blocks, L1NullifierConflict, L1NullifierRecord, L1ReconcileBatch,
    L1ReconcileReport, MAX_L1_CONFLICTS, MAX_L1_INGESTED_NULLIFIERS,
};

/// Hard cap on pending transfers per un-settled batch to bound memory and proving work.
pub const MAX_PENDING_BATCH_SIZE: usize = 1024;

/// Hard cap on retained settled batch history in memory.
pub const MAX_SETTLED_BATCH_HISTORY: usize = 256;

/// Hard cap on retained receipts in memory (settled receipts evicted FIFO once exceeded).
pub const MAX_RETAINED_RECEIPTS: usize = 4_096;

/// Hard cap on retained escape carriers in memory (only settled carriers are evicted FIFO;
/// pending carriers are NEVER evicted).
pub const MAX_RETAINED_ESCAPE_CARRIERS: usize = 1_024;

/// Hard cap on queued L1-approved Shield deposit IDs waiting for submission.
pub const MAX_APPROVED_SHIELD_DEPOSITS: usize = 4_096;

const SNAPSHOT_MAGIC: [u8; 4] = *b"MCBJ";
/// Version 2 binds every approved L1 Shield `deposit_id` to its exact confirmed
/// `(account, asset, amount)` tuple (Issue #483 / Settlement R2).
const SNAPSHOT_VERSION_V2: u8 = 2;
/// Version 3 additionally persists settled receipts (with inclusion proofs)
/// and settled escape carriers, which v2 dropped on restart.
const SNAPSHOT_VERSION_V3: u8 = 3;
/// Version 4 additionally persists settled batches, including the unsigned
/// L1 anchor tx, in the same atomic snapshot that clears pending. Without
/// it a crash after settlement left receipts claiming `SettledOnBitcoin`
/// with no way to recover the anchor to sign/broadcast.
const SNAPSHOT_VERSION_V4: u8 = 4;
/// Version 5 additionally persists reconciled Bitcoin L1 `MCPT` nullifiers,
/// the L1 scan cursor `(height, block_hash)`, sequencer-seen nullifier digests,
/// and any durable L1↔L2 conflict-halt records.
const SNAPSHOT_VERSION: u8 = 5;

/// Bounds for settled-batch fields in a v4 snapshot. Anything outside these
/// on load is corruption and fails closed; the save path refuses to write
/// a batch outside them so it can never brick the next boot.
const MAX_BACKEND_NAME_LEN: usize = 64;
const MAX_AGGREGATE_PROOF_BYTES: usize = 1024 * 1024;
const MAX_UNSIGNED_ANCHOR_TX_BYTES: usize = 1024 * 1024;

/// Map a persisted backend name back to its `&'static str`. Only backends
/// this build knows may be restored; an unknown name fails closed rather
/// than being trusted from disk.
fn known_backend_name(name: &str) -> Option<&'static str> {
    match name {
        "plonky3-individual-v1" => Some("plonky3-individual-v1"),
        _ => None,
    }
}

/// Temp path used by [`ZeroFeeSequencer::save_snapshot_atomic`]: the suffix
/// is appended to the full file name (`snap.bin` -> `snap.bin.tmp`,
/// `state.tmp` -> `state.tmp.tmp`) so the temp path can never equal the
/// state path itself and clobber/delete the live snapshot.
pub fn snapshot_tmp_path(path: &Path) -> PathBuf {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    PathBuf::from(tmp)
}

/// Confirmed L1 Shield funding authorization bound to exact L1 output metadata
/// (Issue #483 / Settlement R2).
///
/// A `PrivateDeltaMode::Shield` transfer referencing a pre-approved `deposit_id`
/// is accepted ONLY if its `bound_account` (and `shield_auth.from`), `asset`, and
/// `delta_amount` match this confirmed L1 deposit verbatim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovedL1Deposit {
    /// Confirmed L1 depositor's 33-byte compressed secp256k1 public key.
    pub account: [u8; 33],
    /// Confirmed Omni property / asset ID (must be non-zero).
    pub asset: u32,
    /// Confirmed L1 deposit amount (must be `1..=i64::MAX`, matching Omni `int64_t` tallies).
    pub amount: u64,
}

impl ApprovedL1Deposit {
    pub fn validate(&self) -> Result<(), String> {
        if self.asset == 0 {
            return Err("approved L1 shield deposit asset must be non-zero".into());
        }
        if self.amount == 0 || self.amount > i64::MAX as u64 {
            return Err(format!(
                "approved L1 shield deposit amount ({}) must be in 1..={}",
                self.amount,
                i64::MAX
            ));
        }
        match AffinePoint::from_bytes(&self.account) {
            Ok(pt) if pt.is_on_curve() => Ok(()),
            _ => Err(
                "approved L1 shield deposit account must be a valid on-curve compressed secp256k1 pubkey"
                    .into(),
            ),
        }
    }
}

/// Policy configuration for [`ZeroFeeSequencer`].
#[derive(Clone, Debug)]
pub struct BatcherConfig {
    pub network: LedgerNetwork,
    /// Client micro-PoW leading-zero-bit requirement (0 = disabled for tests; 12–16 typical).
    pub pow_difficulty_bits: u8,
    /// Per-peer sliding-window duration in seconds.
    pub rate_limit_window_secs: u64,
    /// Maximum zero-fee transfers per peer per window.
    pub max_txs_per_window: usize,
    /// Target batch size that signals automatic L1 settlement readiness.
    pub target_batch_size: usize,
    /// Maximum pending transfers buffered before forcing a settlement flush.
    pub max_pending_batch: usize,
    /// Target L1 Bitcoin fee (in satoshis) paid by the sponsor pot for one batch anchor tx.
    pub target_l1_fee_sats: u64,
}

impl Default for BatcherConfig {
    fn default() -> Self {
        Self {
            network: LedgerNetwork::Signet,
            pow_difficulty_bits: 12,
            rate_limit_window_secs: 60,
            max_txs_per_window: 20,
            target_batch_size: 64,
            max_pending_batch: 256,
            target_l1_fee_sats: 500,
        }
    }
}

/// Lifecycle state of a zero-fee Mastercoin transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiptStatus {
    /// Verified by Plonky3 STARK and sequenced off-chain at 0 satoshis; awaiting Bitcoin anchor.
    SequencedOffChain,
    /// Rolled into a STARK batch and anchored in a sponsored Bitcoin L1 transaction.
    SettledOnBitcoin {
        batch_id: u64,
        anchor_txid_hex: String,
        l1_anchor_commitment: [u8; 32],
    },
}

/// Instant receipt returned to a zero-fee user upon submission (and upgraded on L1 settlement).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZeroFeeReceipt {
    pub transfer_digest: [u8; 32],
    pub batch_id: u64,
    pub seq_index: usize,
    pub asset: u32,
    pub new_commitments: [[u8; 32]; 2],
    /// Always 0 — transacting users pay zero BTC fees.
    pub user_fee_sats: u64,
    pub sequenced_at_secs: u64,
    pub status: ReceiptStatus,
    pub inclusion_proof: Option<BatchInclusionProof>,
}

/// Summary of a settled STARK batch anchored on Bitcoin L1.
#[derive(Clone, Debug)]
pub struct SettledBatch {
    pub batch_id: u64,
    pub tx_count: usize,
    pub backend_name: &'static str,
    pub batch_root: [u8; 32],
    pub post_wal_digest: [u8; 32],
    pub aggregate_proof_bytes: Vec<u8>,
    pub anchor_tx: SponsoredL1AnchorTx,
    pub settled_at_secs: u64,
}

/// Live status snapshot of the zero-fee sequencer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequencerStatus {
    pub network_tag: u8,
    pub current_batch_id: u64,
    pub pending_count: usize,
    pub target_batch_size: usize,
    pub ready_to_settle: bool,
    pub settled_batches: usize,
    pub total_zero_fee_txs: u64,
    pub user_fee_sats: u64,
    pub pow_difficulty_bits: u8,
    pub sponsor_pot_sats: u64,
    pub target_l1_fee_sats: u64,
    pub wal_checkpoint: u64,
    /// True once the sequencer has failed closed after a durability
    /// failure; it rejects further mutations until restarted.
    pub poisoned: bool,
    /// Last confirmed Bitcoin L1 block height reconciled by the L1 `MCPT` watcher, if any.
    pub l1_reconciled_height: Option<u32>,
    /// Total distinct non-zero L1 `MCPT` nullifiers ingested (monotonic across restarts/reorgs).
    pub l1_ingested_nullifier_count: usize,
    /// True once a confirmed L1 `MCPT` escape conflicted with a different off-chain transfer
    /// spending the same nullifier; rejects all further off-chain submits & settlements.
    pub l1_conflict_halted: bool,
    /// Number of recorded L1↔L2 nullifier conflicts.
    pub l1_conflict_count: usize,
}

/// Immutable snapshot of pending batch data taken under a brief lock so
/// `BatchProofBackend::aggregate_and_verify` can run completely **off-lock**.
pub struct PendingSettlementSnapshot {
    pub network: LedgerNetwork,
    pub batch_id: u64,
    pub digests: Vec<[u8; 32]>,
    pub transfers: Vec<PrivateTransfer>,
    pub batch_root: [u8; 32],
    pub inclusion_proofs: Vec<BatchInclusionProof>,
    pub post_wal_digest: [u8; 32],
}

/// Result of off-lock micro-PoW + wire decode + Plonky3 STARK verification.
pub struct PreVerifiedSubmission {
    pub transfer_digest: [u8; 32],
    pub wire_bytes: Vec<u8>,
    pub pt: PrivateTransfer,
}

/// Failure of a durable snapshot save, classified by whether the atomic
/// rename had already committed the new snapshot onto the state path.
///
/// `committed == false`: the state path still holds the previous snapshot,
/// so callers may safely roll the in-memory transition back.
/// `committed == true`: the state path already holds the NEW snapshot
/// (only the post-rename parent-directory fsync failed, so the rename's
/// durability across a power loss is unconfirmed). Callers must NEVER roll
/// back or claim "rolled back" in this case: memory would diverge from
/// disk and a restart would resurrect the supposedly-rejected transition.
struct PersistError {
    message: String,
    committed: bool,
}

impl PersistError {
    fn pre_commit(message: String) -> Self {
        Self {
            message,
            committed: false,
        }
    }
    // Only constructed on Unix / in tests; unused in non-test Windows builds.
    #[allow(dead_code)]
    fn committed(message: String) -> Self {
        Self {
            message,
            committed: true,
        }
    }
}

impl From<String> for PersistError {
    fn from(message: String) -> Self {
        Self::pre_commit(message)
    }
}

/// Entries removed by `enforce_memory_bounds`, kept so a persistence-failure
/// rollback can restore them instead of silently dropping settled escape
/// carriers and receipts that were only evicted speculatively.
#[derive(Default)]
struct EvictedEntries {
    receipts: Vec<([u8; 32], ZeroFeeReceipt)>,
    escape_carriers: Vec<([u8; 32], Vec<u8>)>,
}

struct PendingZeroFeeTx {
    transfer_digest: [u8; 32],
    wire_bytes: Vec<u8>,
    pt: PrivateTransfer,
}

/// Verify micro-PoW, decode `PrivateTransfer`, check network tag, and verify the real
/// Plonky3 STARK proof **without holding any sequencer lock**.
pub fn verify_zero_fee_submission_offlock(
    expected_network: LedgerNetwork,
    pow_difficulty_bits: u8,
    wire_bytes: &[u8],
    pow_nonce: u64,
) -> Result<PreVerifiedSubmission, String> {
    if wire_bytes.is_empty() {
        return Err("empty wire_bytes".into());
    }
    let transfer_digest = sha256(wire_bytes);

    // Anti-spam check 1: O(1) micro-PoW verification (before expensive STARK verify!).
    if !verify_pow(
        expected_network.tag_byte(),
        &transfer_digest,
        pow_nonce,
        pow_difficulty_bits,
    ) {
        return Err(format!(
            "invalid micro-PoW nonce (requires {pow_difficulty_bits} leading zero bits)"
        ));
    }

    // Decode and verify network match.
    let (decoded_net, pt) = wire::decode(wire_bytes)
        .map_err(|e| format!("invalid PrivateTransfer wire encoding: {e:?}"))?;
    if decoded_net != expected_network {
        return Err(format!(
            "network mismatch: transfer is {:?}, sequencer is {:?}",
            decoded_net, expected_network
        ));
    }

    // Expensive Plonky3 STARK verification runs completely off-lock.
    Plonky3PrivateVerifier
        .verify_private_transfer(expected_network, &pt.statement, &pt.stark_proof)
        .map_err(|e| format!("Plonky3 STARK verification failed: {e:?}"))?;

    Ok(PreVerifiedSubmission {
        transfer_digest,
        wire_bytes: wire_bytes.to_vec(),
        pt,
    })
}

/// Stateful zero-fee Mastercoin sequencer + sponsored STARK batch aggregator.
pub struct ZeroFeeSequencer {
    config: BatcherConfig,
    pool: Pool,
    rate_limiter: ZeroFeeRateLimiter,
    pending: Vec<PendingZeroFeeTx>,
    receipts: BTreeMap<[u8; 32], ZeroFeeReceipt>,
    settled_receipt_order: VecDeque<[u8; 32]>,
    /// Preserved wire bytes per transfer digest so any user can ALWAYS export their
    /// unilateral Bitcoin L1 escape-hatch carrier without operator cooperation.
    escape_carriers: BTreeMap<[u8; 32], Vec<u8>>,
    settled_escape_order: VecDeque<[u8; 32]>,
    settled_batches: BTreeMap<u64, SettledBatch>,
    /// Fail-closed Shield funding allowlist: only L1-verified deposit IDs pre-approved
    /// with their exact confirmed `(account, asset, amount)` tuple by the trusted L1
    /// watcher/admin may mint shielded supply via `Shield` mode (Issue #483 / Settlement R2).
    require_approved_shield_deposits: bool,
    approved_shield_deposits: BTreeMap<[u8; 36], ApprovedL1Deposit>,
    sponsor_pot_sats: u64,
    next_batch_id: u64,
    total_zero_fee_txs: u64,
    /// Last confirmed Bitcoin L1 block `(height, block_hash)` reconciled for `MCPT` nullifiers.
    l1_reconciled_height: Option<u32>,
    l1_reconciled_hash: Option<[u8; 32]>,
    /// Monotonic registry of non-zero nullifiers proven spent by STARK-verified confirmed L1
    /// `MCPT` transactions. Never un-spent on reorg; persisted in Snapshot v5.
    l1_ingested_nullifiers: BTreeMap<[u8; 32], L1NullifierRecord>,
    /// Non-zero input nullifiers accepted by this sequencer mapped to their `transfer_digest`,
    /// retained across batch settlements and restarts so L1 reconciliation distinguishes benign
    /// self-escapes (same digest) from genuine L1↔L2 double-spend conflicts (different digest).
    sequencer_nullifiers: BTreeMap<[u8; 32], [u8; 32]>,
    /// Recorded L1↔L2 double-spend conflicts keyed by nullifier. Non-empty => sequencer halts
    /// all further off-chain submits, settlements, and approvals fail-closed.
    l1_conflicts: BTreeMap<[u8; 32], L1NullifierConflict>,
    /// When set, accepted submits and settlements are fsynced to this
    /// snapshot path before a receipt / settled batch is returned.
    state_path: Option<PathBuf>,
    /// Fail-closed latch set when durable state can no longer be trusted
    /// to match memory (post-rename fsync failure, failed `Pool`
    /// rollback). While set, every mutation is rejected; the operator
    /// must restart so state is reloaded from disk.
    poisoned: Option<String>,
    /// Test-only fault injection: deterministically simulate a Unix
    /// post-rename parent-directory fsync failure on every platform.
    #[cfg(test)]
    fail_dir_fsync_after_rename: bool,
}

impl ZeroFeeSequencer {
    pub fn new(config: BatcherConfig) -> Result<Self, String> {
        if config.pow_difficulty_bits > MAX_POW_DIFFICULTY_BITS {
            return Err(format!(
                "pow_difficulty_bits ({}) exceeds MAX_POW_DIFFICULTY_BITS ({MAX_POW_DIFFICULTY_BITS})",
                config.pow_difficulty_bits
            ));
        }
        if config.max_pending_batch == 0 || config.max_pending_batch > MAX_PENDING_BATCH_SIZE {
            return Err(format!(
                "max_pending_batch must be 1..={MAX_PENDING_BATCH_SIZE}"
            ));
        }
        let pool = Pool::new(config.network);
        let rate_limiter =
            ZeroFeeRateLimiter::new(config.rate_limit_window_secs, config.max_txs_per_window);
        Ok(Self {
            config,
            pool,
            rate_limiter,
            pending: Vec::new(),
            receipts: BTreeMap::new(),
            settled_receipt_order: VecDeque::new(),
            escape_carriers: BTreeMap::new(),
            settled_escape_order: VecDeque::new(),
            settled_batches: BTreeMap::new(),
            require_approved_shield_deposits: true,
            approved_shield_deposits: BTreeMap::new(),
            sponsor_pot_sats: 0,
            next_batch_id: 1,
            total_zero_fee_txs: 0,
            l1_reconciled_height: None,
            l1_reconciled_hash: None,
            l1_ingested_nullifiers: BTreeMap::new(),
            sequencer_nullifiers: BTreeMap::new(),
            l1_conflicts: BTreeMap::new(),
            state_path: None,
            poisoned: None,
            #[cfg(test)]
            fail_dir_fsync_after_rename: false,
        })
    }

    pub fn config(&self) -> &BatcherConfig {
        &self.config
    }

    /// Configure the durable snapshot path. Once set, `commit_preverified_zero_fee`
    /// and settlement fsync the full snapshot before returning a receipt/batch;
    /// on a pre-commit persistence failure the in-memory transition is rolled
    /// back and no receipt is issued, so a crash can never lose an accepted
    /// submit. If a failure happens only after the atomic rename already
    /// committed the new snapshot (parent-directory fsync), the transition
    /// is kept (memory == disk), its receipt/batch is still returned, and
    /// the sequencer poisons itself against further mutations until restart.
    pub fn set_state_path(&mut self, path: Option<PathBuf>) {
        self.state_path = path;
    }

    pub fn state_path(&self) -> Option<&Path> {
        self.state_path.as_deref()
    }

    fn persist_state_if_configured(&self) -> Result<(), PersistError> {
        match &self.state_path {
            Some(p) => self.save_snapshot_atomic_inner(p),
            None => Ok(()),
        }
    }

    /// Reason the sequencer failed closed, if it has. A poisoned sequencer
    /// rejects every further mutation until restarted from disk.
    pub fn poisoned_reason(&self) -> Option<&str> {
        self.poisoned.as_deref()
    }

    /// Whether the sequencer has halted off-chain mutations due to a recorded L1↔L2
    /// nullifier conflict.
    pub fn is_l1_conflict_halted(&self) -> bool {
        !self.l1_conflicts.is_empty()
    }

    /// Whether the sequencer is halted for either durability poisoning or an L1 conflict.
    pub fn is_halted(&self) -> bool {
        self.poisoned.is_some() || !self.l1_conflicts.is_empty()
    }

    /// Current reconciled Bitcoin L1 cursor `(height, block_hash)`, if any.
    pub fn l1_reconcile_cursor(&self) -> Option<(u32, [u8; 32])> {
        match (self.l1_reconciled_height, self.l1_reconciled_hash) {
            (Some(h), Some(hash)) => Some((h, hash)),
            _ => None,
        }
    }

    /// Read-only view of all STARK-verified confirmed L1 nullifiers ingested into this sequencer.
    pub fn l1_ingested_nullifiers(&self) -> &BTreeMap<[u8; 32], L1NullifierRecord> {
        &self.l1_ingested_nullifiers
    }

    /// Whether `nullifier` has been proven spent on Bitcoin L1 via confirmed `MCPT` reconciliation.
    pub fn is_l1_nullifier_ingested(&self, nullifier: &[u8; 32]) -> bool {
        *nullifier != [0u8; 32] && self.l1_ingested_nullifiers.contains_key(nullifier)
    }

    /// Read-only view of recorded L1↔L2 nullifier conflicts.
    pub fn l1_conflicts(&self) -> &BTreeMap<[u8; 32], L1NullifierConflict> {
        &self.l1_conflicts
    }

    fn ensure_not_poisoned(&self) -> Result<(), String> {
        match &self.poisoned {
            Some(reason) => Err(format!(
                "sequencer halted after snapshot durability failure (restart required): {reason}"
            )),
            None => Ok(()),
        }
    }

    fn ensure_operational(&self) -> Result<(), String> {
        self.ensure_not_poisoned()?;
        if !self.l1_conflicts.is_empty() {
            return Err(format!(
                "sequencer halted due to L1 nullifier conflict ({} conflicting L1 escape(s) recorded): new off-chain mutations refused",
                self.l1_conflicts.len()
            ));
        }
        Ok(())
    }

    /// Latch the fail-closed state after a snapshot was committed to the
    /// state path but its directory fsync failed: the transition stays
    /// (disk already holds it) but nothing further may mutate state.
    fn poison_after_committed_persist_failure(&mut self, e: &PersistError) {
        self.poisoned = Some(format!(
            "snapshot committed to disk but directory fsync failed: {}",
            e.message
        ));
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// Pre-approve a confirmed L1 Shield funding deposit (`txid || vout_le`) bound to the
    /// exact confirmed L1 depositor pubkey, Omni asset ID, and amount (Issue #483 / Settlement R2).
    ///
    /// Re-approving the same `deposit_id` with identical `(account, asset, amount)` is idempotent;
    /// attempting to rebind an existing `deposit_id` to different metadata fails closed.
    pub fn approve_l1_shield_deposit(
        &mut self,
        deposit_id: [u8; 36],
        deposit: ApprovedL1Deposit,
    ) -> Result<(), String> {
        self.ensure_operational()?;
        deposit.validate()?;
        if let Some(existing) = self.approved_shield_deposits.get(&deposit_id) {
            if *existing != deposit {
                return Err(
                    "L1 shield deposit_id already approved with different (account, asset, amount) binding"
                        .into(),
                );
            }
            return Ok(());
        }
        if self.approved_shield_deposits.len() >= MAX_APPROVED_SHIELD_DEPOSITS {
            return Err(format!(
                "approved shield deposit registry full ({MAX_APPROVED_SHIELD_DEPOSITS})"
            ));
        }
        self.approved_shield_deposits.insert(deposit_id, deposit);
        Ok(())
    }

    /// Inspect the currently pre-approved L1 deposit binding for `deposit_id`, if any.
    pub fn approved_l1_shield_deposit(&self, deposit_id: &[u8; 36]) -> Option<ApprovedL1Deposit> {
        self.approved_shield_deposits.get(deposit_id).copied()
    }

    /// Configure whether `Shield` transfers require prior L1 deposit approval (defaults to `true`).
    pub fn set_require_approved_shield_deposits(&mut self, require: bool) {
        self.require_approved_shield_deposits = require;
    }

    pub fn status(&self) -> SequencerStatus {
        SequencerStatus {
            network_tag: self.config.network.tag_byte(),
            current_batch_id: self.next_batch_id,
            pending_count: self.pending.len(),
            target_batch_size: self.config.target_batch_size,
            ready_to_settle: !self.is_halted()
                && self.pending.len() >= self.config.target_batch_size
                && self.sponsor_pot_sats >= self.config.target_l1_fee_sats,
            settled_batches: self.settled_batches.len(),
            total_zero_fee_txs: self.total_zero_fee_txs,
            user_fee_sats: 0,
            pow_difficulty_bits: self.config.pow_difficulty_bits,
            sponsor_pot_sats: self.sponsor_pot_sats,
            target_l1_fee_sats: self.config.target_l1_fee_sats,
            wal_checkpoint: self.pool.checkpoint(),
            poisoned: self.poisoned.is_some(),
            l1_reconciled_height: self.l1_reconciled_height,
            l1_ingested_nullifier_count: self.l1_ingested_nullifiers.len(),
            l1_conflict_halted: self.is_l1_conflict_halted(),
            l1_conflict_count: self.l1_conflicts.len(),
        }
    }

    /// Top up the sponsor fee pot that pays the single Bitcoin L1 settlement fee
    /// so transacting Mastercoin users pay 0 satoshis.
    pub fn fund_sponsor_pot(&mut self, sats: u64) -> Result<u64, String> {
        self.ensure_operational()?;
        if sats == 0 {
            return Err("sponsor funding amount must be > 0".into());
        }
        self.sponsor_pot_sats = self
            .sponsor_pot_sats
            .checked_add(sats)
            .ok_or_else(|| "sponsor_pot_sats overflow".to_string())?;
        Ok(self.sponsor_pot_sats)
    }

    /// Phase 1 (brief lock) of 3-phase lock-free HTTP intake: checks batch capacity,
    /// duplicate digest, and peer-keyed sliding-window rate limit, returning
    /// `(network, pow_difficulty_bits)` so Phase 2 can verify micro-PoW + Plonky3 STARK
    /// completely off-lock.
    pub fn precheck_submit_intake(
        &mut self,
        transfer_digest: &[u8; 32],
        rate_limit_key: &str,
        now_secs: u64,
    ) -> Result<(LedgerNetwork, u8), String> {
        self.ensure_operational()?;
        if self.pending.len() >= self.config.max_pending_batch {
            return Err(format!(
                "pending batch full ({}); settle batch before submitting more transfers",
                self.config.max_pending_batch
            ));
        }
        if self.receipts.contains_key(transfer_digest) {
            return Err("duplicate transfer already sequenced".into());
        }
        self.rate_limiter.check_and_record(rate_limit_key, now_secs)?;
        Ok((self.config.network, self.config.pow_difficulty_bits))
    }

    /// Phase 3 (brief lock) of 3-phase lock-free intake: re-checks TOCTOU bounds and
    /// Shield L1 funding authorization, commits the pre-verified transfer into `Pool`,
    /// records receipt & escape carrier, and enforces memory eviction bounds.
    pub fn commit_preverified_zero_fee(
        &mut self,
        preverified: PreVerifiedSubmission,
        funding_deposit_id: Option<[u8; 36]>,
        now_secs: u64,
    ) -> Result<ZeroFeeReceipt, String> {
        let PreVerifiedSubmission {
            transfer_digest,
            wire_bytes,
            pt,
        } = preverified;

        self.ensure_operational()?;
        if self.pending.len() >= self.config.max_pending_batch {
            return Err(format!(
                "pending batch full ({}); settle batch before submitting more transfers",
                self.config.max_pending_batch
            ));
        }
        if self.receipts.contains_key(&transfer_digest) {
            return Err("duplicate transfer already sequenced".into());
        }
        // Fail closed against confirmed Bitcoin L1 escapes: any non-zero input
        // nullifier already proven spent in a confirmed L1 `MCPT` transfer is
        // rejected before touching the off-chain `Pool`.
        for (idx, nf) in pt.statement.nullifiers.iter().enumerate() {
            if *nf != [0u8; 32] && self.l1_ingested_nullifiers.contains_key(nf) {
                return Err(format!(
                    "input {idx} nullifier already spent on Bitcoin L1 (reconciled L1 escape; double-spend rejected)"
                ));
            }
        }

        // Fail-closed Shield funding authorization (Issue #483 / Settlement R2):
        // bind the Shield transfer's exact (account, asset, delta_amount) to the
        // confirmed L1 deposit record so a small L1 deposit can NEVER mint an inflated
        // amount, substitute assets, or hijack another depositor's credit.
        let mut consumed_deposit: Option<[u8; 36]> = None;
        if pt.statement.mode == PrivateDeltaMode::Shield && self.require_approved_shield_deposits {
            let dep_id = funding_deposit_id.ok_or_else(|| {
                "Shield transfer requires an L1-approved funding_deposit_id".to_string()
            })?;
            let approved = self.approved_shield_deposits.get(&dep_id).ok_or_else(|| {
                "unverified Shield funding_deposit_id rejected: deposit must be pre-approved from confirmed L1 carrier"
                    .to_string()
            })?;
            if pt.statement.asset != approved.asset {
                return Err(format!(
                    "Shield L1 deposit asset mismatch: transfer claims asset {}, L1 deposit approved asset {}",
                    pt.statement.asset, approved.asset
                ));
            }
            if pt.statement.delta_amount != approved.amount {
                return Err(format!(
                    "Shield L1 deposit value mismatch: transfer claims delta_amount {}, L1 deposit approved amount {}",
                    pt.statement.delta_amount, approved.amount
                ));
            }
            if pt.statement.bound_account != Some(approved.account) {
                return Err(
                    "Shield L1 deposit account mismatch: transfer bound_account does not match approved L1 depositor"
                        .to_string(),
                );
            }
            let auth_from = pt.shield_auth.as_ref().map(|a| a.from);
            if auth_from != Some(approved.account) {
                return Err(
                    "Shield L1 deposit signer mismatch: shield_auth.from does not match approved L1 depositor"
                        .to_string(),
                );
            }
            consumed_deposit = Some(dep_id);
        }

        // Checkpoint for rollback if durable persistence (below) fails: no
        // receipt may be issued for a submit that is not on disk.
        let pool_checkpoint = self.pool.checkpoint();
        let consumed_backup = consumed_deposit.and_then(|id| {
            self.approved_shield_deposits
                .get(&id)
                .copied()
                .map(|d| (id, d))
        });

        // Apply state transition into consensus Pool (checks nullifiers, root, turnstile, sig).
        let code = self.pool.apply_wire(&wire_bytes, funding_deposit_id);
        if code != MCPT_OK {
            return Err(format!("consensus pool rejected transfer (code={code})"));
        }

        // Consume approved Shield deposit only after Pool accepts the transfer.
        if let Some(dep_id) = consumed_deposit {
            self.approved_shield_deposits.remove(&dep_id);
        }

        let seq_index = self.pending.len();
        let receipt = ZeroFeeReceipt {
            transfer_digest,
            batch_id: self.next_batch_id,
            seq_index,
            asset: pt.statement.asset,
            new_commitments: pt.statement.new_commitments,
            user_fee_sats: 0,
            sequenced_at_secs: now_secs,
            status: ReceiptStatus::SequencedOffChain,
            inclusion_proof: None,
        };

        let mut recorded_seq_nfs: Vec<[u8; 32]> = Vec::new();
        for nf in pt.statement.nullifiers {
            if nf != [0u8; 32] && !self.sequencer_nullifiers.contains_key(&nf) {
                self.sequencer_nullifiers.insert(nf, transfer_digest);
                recorded_seq_nfs.push(nf);
            }
        }
        self.pending.push(PendingZeroFeeTx {
            transfer_digest,
            wire_bytes: wire_bytes.clone(),
            pt,
        });
        self.escape_carriers.insert(transfer_digest, wire_bytes);
        self.receipts.insert(transfer_digest, receipt.clone());
        let total_txs_backup = self.total_zero_fee_txs;
        self.total_zero_fee_txs = self.total_zero_fee_txs.saturating_add(1);
        let settled_receipt_order_backup = self.settled_receipt_order.clone();
        let settled_escape_order_backup = self.settled_escape_order.clone();
        let evicted = self.enforce_memory_bounds();
        // Fsync the accepted submit before issuing the receipt; on failure
        // roll the in-memory transition back so no receipt escapes undurably.
        if let Err(e) = self.persist_state_if_configured() {
            if e.committed {
                // The rename already put this submit on disk; rolling back
                // would split memory from disk and lie to the caller. The
                // receipt describes on-disk state, so issue it, then halt.
                self.poison_after_committed_persist_failure(&e);
                return Ok(receipt);
            }
            for nf in recorded_seq_nfs {
                self.sequencer_nullifiers.remove(&nf);
            }
            self.pending
                .retain(|p| p.transfer_digest != transfer_digest);
            self.receipts.remove(&transfer_digest);
            self.escape_carriers.remove(&transfer_digest);
            self.total_zero_fee_txs = total_txs_backup;
            self.restore_evicted(evicted);
            self.settled_receipt_order = settled_receipt_order_backup;
            self.settled_escape_order = settled_escape_order_backup;
            if let Some((dep_id, dep)) = consumed_backup {
                self.approved_shield_deposits.insert(dep_id, dep);
            }
            let rollback_note = match self.pool.rollback(pool_checkpoint) {
                Ok(()) => "rolled back".to_string(),
                Err(rb) => {
                    // Memory can no longer be trusted to match the Pool;
                    // fail closed instead of serving inconsistent state.
                    self.poisoned = Some(format!(
                        "pool rollback failed after persistence error: {rb:?}"
                    ));
                    format!("pool rollback also failed: {rb:?}")
                }
            };
            return Err(format!(
                "failed to persist accepted submit before issuing receipt ({rollback_note}): {}",
                e.message
            ));
        }
        Ok(receipt)
    }

    /// Synchronous convenience wrapper for direct Rust callers: runs intake precheck,
    /// micro-PoW + wire + Plonky3 STARK verification, and atomic commit.
    ///
    /// `rate_limit_key` is the rate-limiter key: HTTP callers pass the peer IP
    /// observed from `stream.peer_addr()` — never an attacker-supplied JSON
    /// field such as `sender_tag`.
    pub fn submit_zero_fee(
        &mut self,
        wire_bytes: &[u8],
        funding_deposit_id: Option<[u8; 36]>,
        rate_limit_key: &str,
        pow_nonce: u64,
        now_secs: u64,
    ) -> Result<ZeroFeeReceipt, String> {
        if wire_bytes.is_empty() {
            return Err("empty wire_bytes".into());
        }
        let transfer_digest = sha256(wire_bytes);
        let (net, pow_bits) =
            self.precheck_submit_intake(&transfer_digest, rate_limit_key, now_secs)?;
        let preverified =
            verify_zero_fee_submission_offlock(net, pow_bits, wire_bytes, pow_nonce)?;
        self.commit_preverified_zero_fee(preverified, funding_deposit_id, now_secs)
    }

    fn enforce_memory_bounds(&mut self) -> EvictedEntries {
        let mut evicted = EvictedEntries::default();
        while self.receipts.len() > MAX_RETAINED_RECEIPTS {
            let Some(oldest) = self.settled_receipt_order.pop_front() else {
                break;
            };
            if let Some(rec) = self.receipts.remove(&oldest) {
                evicted.receipts.push((oldest, rec));
            }
        }
        while self.escape_carriers.len() > MAX_RETAINED_ESCAPE_CARRIERS {
            let Some(oldest) = self.settled_escape_order.pop_front() else {
                break;
            };
            if let Some(wire_bytes) = self.escape_carriers.remove(&oldest) {
                evicted.escape_carriers.push((oldest, wire_bytes));
            }
        }
        evicted
    }

    /// Re-insert entries evicted by [`Self::enforce_memory_bounds`]. Callers
    /// must also restore the settled FIFO order queues they backed up before
    /// evicting, so a persistence-failure rollback is lossless.
    fn restore_evicted(&mut self, evicted: EvictedEntries) {
        for (digest, rec) in evicted.receipts {
            self.receipts.entry(digest).or_insert(rec);
        }
        for (digest, wire_bytes) in evicted.escape_carriers {
            self.escape_carriers.entry(digest).or_insert(wire_bytes);
        }
    }

    pub fn receipt(&self, transfer_digest: &[u8; 32]) -> Option<&ZeroFeeReceipt> {
        self.receipts.get(transfer_digest)
    }

    /// On-demand unilateral escape hatch: export the exact `PrivateTransfer` wire bytes
    /// so any user can broadcast directly to Bitcoin L1 without sequencer cooperation.
    pub fn export_unilateral_escape_carrier(&self, transfer_digest: &[u8; 32]) -> Option<&[u8]> {
        self.escape_carriers.get(transfer_digest).map(Vec::as_slice)
    }

    pub fn settled_batch(&self, batch_id: u64) -> Option<&SettledBatch> {
        self.settled_batches.get(&batch_id)
    }

    /// Phase 1 (brief lock) of off-lock settlement: validates pot & pending state and
    /// returns a snapshot so `backend.aggregate_and_verify(...)` runs outside the mutex.
    pub fn prepare_settlement_snapshot(
        &self,
        fee_sats: u64,
    ) -> Result<PendingSettlementSnapshot, String> {
        self.ensure_operational()?;
        if self.pending.is_empty() {
            return Err("no pending zero-fee transfers to settle".into());
        }
        if fee_sats == 0 {
            return Err("L1 settlement fee_sats must be > 0".into());
        }
        if self.sponsor_pot_sats < fee_sats {
            return Err(format!(
                "insufficient sponsor pot ({} sats) for L1 settlement fee ({fee_sats} sats)",
                self.sponsor_pot_sats
            ));
        }

        let batch_id = self.next_batch_id;
        let digests: Vec<[u8; 32]> = self.pending.iter().map(|p| p.transfer_digest).collect();
        let (batch_root, inclusion_proofs) = build_batch_merkle_tree(batch_id, &digests)?;
        let transfers: Vec<PrivateTransfer> = self.pending.iter().map(|p| p.pt.clone()).collect();
        let post_wal_digest = sha256(&self.pool.snapshot());

        Ok(PendingSettlementSnapshot {
            network: self.config.network,
            batch_id,
            digests,
            transfers,
            batch_root,
            inclusion_proofs,
            post_wal_digest,
        })
    }

    /// Phase 3 (brief lock) of off-lock settlement: re-checks TOCTOU invariants (batch_id,
    /// exact pending digest sequence, sponsor pot), builds the sponsored L1 anchor tx,
    /// upgrades receipts, and queues settled entries for bounded FIFO eviction.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_prepared_settlement(
        &mut self,
        snap: PendingSettlementSnapshot,
        backend_name: &'static str,
        aggregate_proof_bytes: Vec<u8>,
        sponsor_utxo: OutPoint,
        sponsor_utxo_value_sats: u64,
        sponsor_change_spk: Vec<u8>,
        fee_sats: u64,
        now_secs: u64,
    ) -> Result<SettledBatch, String> {
        self.ensure_operational()?;
        if self.next_batch_id != snap.batch_id {
            return Err("concurrent settlement modified batch_id; retry settlement".into());
        }
        if self.pending.len() != snap.digests.len()
            || !self
                .pending
                .iter()
                .zip(snap.digests.iter())
                .all(|(p, d)| &p.transfer_digest == d)
        {
            return Err("pending batch changed during off-lock verification; retry settlement".into());
        }
        if fee_sats == 0 {
            return Err("L1 settlement fee_sats must be > 0".into());
        }
        if self.sponsor_pot_sats < fee_sats {
            return Err(format!(
                "insufficient sponsor pot ({} sats) for L1 settlement fee ({fee_sats} sats)",
                self.sponsor_pot_sats
            ));
        }

        let tx_count_u32 = u32::try_from(snap.digests.len())
            .map_err(|_| "batch tx_count exceeds u32::MAX".to_string())?;
        let l1_anchor_commitment = compute_l1_anchor_commitment(
            self.config.network.tag_byte(),
            snap.batch_id,
            &snap.batch_root,
            &snap.post_wal_digest,
            tx_count_u32,
        );

        let anchor_tx = build_sponsored_l1_anchor_tx(
            snap.batch_id,
            snap.digests.len(),
            snap.batch_root,
            l1_anchor_commitment,
            sponsor_utxo,
            sponsor_utxo_value_sats,
            sponsor_change_spk,
            fee_sats,
        )?;

        // Backups for rollback if durable persistence (below) fails, so a
        // settled batch (and its upgraded receipts) is never handed out
        // without being on disk. The Pool is untouched by settlement.
        let sponsor_backup = self.sponsor_pot_sats;
        let next_batch_backup = self.next_batch_id;
        let settled_batches_backup = self.settled_batches.clone();
        let settled_receipt_order_backup = self.settled_receipt_order.clone();
        let settled_escape_order_backup = self.settled_escape_order.clone();
        let receipts_backup: Vec<([u8; 32], Option<ZeroFeeReceipt>)> = self
            .pending
            .iter()
            .map(|p| (p.transfer_digest, self.receipts.get(&p.transfer_digest).cloned()))
            .collect();
        let pending_backup: Vec<([u8; 32], Vec<u8>, PrivateTransfer)> = self
            .pending
            .iter()
            .map(|p| (p.transfer_digest, p.wire_bytes.clone(), p.pt.clone()))
            .collect();

        self.sponsor_pot_sats -= fee_sats;
        let tx_count = self.pending.len();
        let anchor_txid_hex = anchor_tx.anchor_txid_hex.clone();

        for (pending_tx, proof) in self.pending.drain(..).zip(snap.inclusion_proofs.into_iter()) {
            if let Some(rec) = self.receipts.get_mut(&pending_tx.transfer_digest) {
                rec.status = ReceiptStatus::SettledOnBitcoin {
                    batch_id: snap.batch_id,
                    anchor_txid_hex: anchor_txid_hex.clone(),
                    l1_anchor_commitment,
                };
                rec.inclusion_proof = Some(proof);
            }
            self.settled_receipt_order
                .push_back(pending_tx.transfer_digest);
            self.settled_escape_order
                .push_back(pending_tx.transfer_digest);
            let _ = pending_tx.wire_bytes;
        }
        let evicted = self.enforce_memory_bounds();

        let settled = SettledBatch {
            batch_id: snap.batch_id,
            tx_count,
            backend_name,
            batch_root: snap.batch_root,
            post_wal_digest: snap.post_wal_digest,
            aggregate_proof_bytes,
            anchor_tx,
            settled_at_secs: now_secs,
        };

        if self.settled_batches.len() >= MAX_SETTLED_BATCH_HISTORY {
            if let Some(&oldest_id) = self.settled_batches.keys().next() {
                self.settled_batches.remove(&oldest_id);
            }
        }
        self.settled_batches.insert(snap.batch_id, settled.clone());
        self.next_batch_id = self.next_batch_id.saturating_add(1);
        if let Err(e) = self.persist_state_if_configured() {
            if e.committed {
                // Disk already claims this batch settled; withholding the
                // anchor tx or claiming "rolled back" would strand the
                // settlement (restart would show SettledOnBitcoin against
                // an anchor nobody can broadcast). Hand the batch out so
                // it can be signed/broadcast, then halt for restart.
                self.poison_after_committed_persist_failure(&e);
                return Ok(settled);
            }
            self.sponsor_pot_sats = sponsor_backup;
            self.next_batch_id = next_batch_backup;
            self.settled_batches = settled_batches_backup;
            self.settled_receipt_order = settled_receipt_order_backup;
            self.settled_escape_order = settled_escape_order_backup;
            self.restore_evicted(evicted);
            for (digest, rec) in receipts_backup {
                match rec {
                    Some(r) => {
                        self.receipts.insert(digest, r);
                    }
                    None => {
                        self.receipts.remove(&digest);
                    }
                }
            }
            self.pending = pending_backup
                .into_iter()
                .map(|(transfer_digest, wire_bytes, pt)| PendingZeroFeeTx {
                    transfer_digest,
                    wire_bytes,
                    pt,
                })
                .collect();
            return Err(format!(
                "failed to persist settlement before returning settled batch (rolled back): {}",
                e.message
            ));
        }
        Ok(settled)
    }

    /// Commit an off-lock [`L1ReconcileBatch`] into this sequencer atomically.
    ///
    /// - Re-checks cursor continuity (`expected_prev_cursor`) as a TOCTOU guard.
    /// - Ingests every non-zero STARK-verified L1 nullifier monotonically (never un-spent).
    /// - Distinguishes benign self-escapes (L1 `transfer_digest == sequencer_digest`) from
    ///   genuine L1↔L2 double-spend conflicts (`transfer_digest != sequencer_digest`), latching
    ///   a durable conflict halt when any conflict is detected.
    /// - Atomically fsyncs Snapshot v5 if `state_path` is configured (with pre-commit rollback
    ///   or post-rename poisoning on disk errors).
    pub fn apply_l1_reconcile_batch(
        &mut self,
        batch: L1ReconcileBatch,
    ) -> Result<L1ReconcileReport, String> {
        self.ensure_not_poisoned()?;
        if self.l1_reconcile_cursor() != batch.expected_prev_cursor {
            return Err("L1 reconcile cursor changed concurrently; retry L1 scan".into());
        }
        let mut staged_nullifiers = self.l1_ingested_nullifiers.clone();
        let mut staged_conflicts = self.l1_conflicts.clone();
        let mut new_nullifiers_ingested = 0usize;
        let mut benign_self_escapes = 0usize;
        let mut new_conflicts_recorded = 0usize;

        for tx in &batch.verified_txs {
            for &nf in &tx.nullifiers {
                if nf == [0u8; 32] {
                    continue;
                }
                if let Some(&seq_digest) = self.sequencer_nullifiers.get(&nf) {
                    if seq_digest == tx.transfer_digest {
                        benign_self_escapes += 1;
                    } else if !staged_conflicts.contains_key(&nf) {
                        if staged_conflicts.len() >= MAX_L1_CONFLICTS {
                            return Err(format!(
                                "L1 conflict registry full ({MAX_L1_CONFLICTS})"
                            ));
                        }
                        staged_conflicts.insert(
                            nf,
                            L1NullifierConflict {
                                nullifier: nf,
                                l1_txid: tx.l1_txid,
                                l1_height: tx.block_height,
                                l1_transfer_digest: tx.transfer_digest,
                                sequencer_transfer_digest: seq_digest,
                            },
                        );
                        new_conflicts_recorded += 1;
                    }
                }
                if let Some(existing) = staged_nullifiers.get(&nf) {
                    if existing.transfer_digest != tx.transfer_digest
                        && !staged_conflicts.contains_key(&nf)
                    {
                        if staged_conflicts.len() >= MAX_L1_CONFLICTS {
                            return Err(format!(
                                "L1 conflict registry full ({MAX_L1_CONFLICTS})"
                            ));
                        }
                        staged_conflicts.insert(
                            nf,
                            L1NullifierConflict {
                                nullifier: nf,
                                l1_txid: tx.l1_txid,
                                l1_height: tx.block_height,
                                l1_transfer_digest: tx.transfer_digest,
                                sequencer_transfer_digest: existing.transfer_digest,
                            },
                        );
                        new_conflicts_recorded += 1;
                    }
                } else {
                    if staged_nullifiers.len() >= MAX_L1_INGESTED_NULLIFIERS {
                        return Err(format!(
                            "L1 ingested nullifier registry full ({MAX_L1_INGESTED_NULLIFIERS})"
                        ));
                    }
                    staged_nullifiers.insert(
                        nf,
                        L1NullifierRecord {
                            transfer_digest: tx.transfer_digest,
                            l1_txid: tx.l1_txid,
                            block_height: tx.block_height,
                        },
                    );
                    new_nullifiers_ingested += 1;
                }
            }
        }

        let prev_height = self.l1_reconciled_height;
        let prev_hash = self.l1_reconciled_hash;
        let prev_nullifiers = std::mem::replace(&mut self.l1_ingested_nullifiers, staged_nullifiers);
        let prev_conflicts = std::mem::replace(&mut self.l1_conflicts, staged_conflicts);
        if let Some((h, hash)) = batch.new_cursor {
            self.l1_reconciled_height = Some(h);
            self.l1_reconciled_hash = Some(hash);
        }

        let mutated = batch.blocks_scanned > 0
            || new_nullifiers_ingested > 0
            || new_conflicts_recorded > 0;
        if mutated {
            if let Err(e) = self.persist_state_if_configured() {
                if e.committed {
                    self.poison_after_committed_persist_failure(&e);
                } else {
                    self.l1_reconciled_height = prev_height;
                    self.l1_reconciled_hash = prev_hash;
                    self.l1_ingested_nullifiers = prev_nullifiers;
                    self.l1_conflicts = prev_conflicts;
                    return Err(format!(
                        "failed to persist L1 reconciliation batch (rolled back): {}",
                        e.message
                    ));
                }
            }
        }

        Ok(L1ReconcileReport {
            blocks_scanned: batch.blocks_scanned,
            tip_height: batch.tip_height,
            reconciled_height: self.l1_reconciled_height,
            new_nullifiers_ingested,
            benign_self_escapes,
            new_conflicts_recorded,
            conflict_halted: self.is_l1_conflict_halted(),
        })
    }

    /// Synchronous convenience wrapper: scans newly confirmed Bitcoin L1 blocks via
    /// [`scan_confirmed_l1_mcpt_blocks`] and commits them via [`Self::apply_l1_reconcile_batch`].
    pub fn reconcile_l1_blocks(
        &mut self,
        chain: &dyn ConfirmedChainView,
        min_confirmations: u32,
        start_height: u32,
        max_blocks: u32,
    ) -> Result<L1ReconcileReport, String> {
        self.ensure_not_poisoned()?;
        let batch = scan_confirmed_l1_mcpt_blocks(
            chain,
            self.config.network,
            min_confirmations,
            self.l1_reconcile_cursor(),
            start_height,
            max_blocks,
        )
        .map_err(|e| e.to_string())?;
        self.apply_l1_reconcile_batch(batch)
    }

    /// Rewind the L1 scan cursor after an operator-confirmed chain reorganization so scanning
    /// can resume from the common ancestor. **Monotonicity invariant:** previously ingested
    /// L1 nullifiers and recorded conflicts are NEVER erased.
    pub fn reset_l1_cursor_after_reorg(
        &mut self,
        common_ancestor: Option<(u32, [u8; 32])>,
    ) -> Result<(), String> {
        self.ensure_not_poisoned()?;
        let prev_h = self.l1_reconciled_height;
        let prev_hash = self.l1_reconciled_hash;
        match common_ancestor {
            Some((h, hash)) => {
                self.l1_reconciled_height = Some(h);
                self.l1_reconciled_hash = Some(hash);
            }
            None => {
                self.l1_reconciled_height = None;
                self.l1_reconciled_hash = None;
            }
        }
        if let Err(e) = self.persist_state_if_configured() {
            if e.committed {
                self.poison_after_committed_persist_failure(&e);
            } else {
                self.l1_reconciled_height = prev_h;
                self.l1_reconciled_hash = prev_hash;
                return Err(format!(
                    "failed to persist L1 cursor reset (rolled back): {}",
                    e.message
                ));
            }
        }
        Ok(())
    }

    /// Aggregate all pending zero-fee transfers into one STARK-verified batch and build
    /// the single sponsored Bitcoin L1 settlement anchor transaction.
    pub fn settle_batch(
        &mut self,
        backend: &dyn BatchProofBackend,
        sponsor_utxo: OutPoint,
        sponsor_utxo_value_sats: u64,
        sponsor_change_spk: Vec<u8>,
        fee_sats: u64,
        now_secs: u64,
    ) -> Result<SettledBatch, String> {
        let snap = self.prepare_settlement_snapshot(fee_sats)?;
        let pt_refs: Vec<&PrivateTransfer> = snap.transfers.iter().collect();
        let aggregate_proof_bytes =
            backend.aggregate_and_verify(snap.network, &pt_refs, &snap.batch_root)?;
        self.commit_prepared_settlement(
            snap,
            backend.backend_name(),
            aggregate_proof_bytes,
            sponsor_utxo,
            sponsor_utxo_value_sats,
            sponsor_change_spk,
            fee_sats,
            now_secs,
        )
    }

    /// Persist crash-safe durable state (`Pool` WAL, `next_batch_id`, `sponsor_pot_sats`,
    /// `total_zero_fee_txs`, approved Shield deposits, pending transfers, settled
    /// receipts + escape carriers, and settled batches with unsigned L1 anchors)
    /// via temp-file write + fsync + atomic rename so a
    /// crash or restart never loses escape hatches or collides prior `batch_id`s.
    pub fn save_snapshot_atomic(&self, path: &Path) -> Result<(), String> {
        self.save_snapshot_atomic_inner(path).map_err(|e| e.message)
    }

    fn save_snapshot_atomic_inner(&self, path: &Path) -> Result<(), PersistError> {
        let wal = self.pool.snapshot();
        let mut buf = Vec::with_capacity(64 + wal.len());
        buf.extend_from_slice(&SNAPSHOT_MAGIC);
        buf.push(SNAPSHOT_VERSION);
        buf.push(self.config.network.tag_byte());
        buf.extend_from_slice(&self.next_batch_id.to_le_bytes());
        buf.extend_from_slice(&self.sponsor_pot_sats.to_le_bytes());
        buf.extend_from_slice(&self.total_zero_fee_txs.to_le_bytes());

        let wal_len = u32::try_from(wal.len()).map_err(|_| "WAL exceeds u32::MAX".to_string())?;
        buf.extend_from_slice(&wal_len.to_le_bytes());
        buf.extend_from_slice(&wal);

        let dep_count = u32::try_from(self.approved_shield_deposits.len())
            .map_err(|_| "approved deposits exceed u32::MAX".to_string())?;
        buf.extend_from_slice(&dep_count.to_le_bytes());
        for (dep_id, approved) in &self.approved_shield_deposits {
            buf.extend_from_slice(dep_id);
            buf.extend_from_slice(&approved.account);
            buf.extend_from_slice(&approved.asset.to_le_bytes());
            buf.extend_from_slice(&approved.amount.to_le_bytes());
        }

        let pend_count = u32::try_from(self.pending.len())
            .map_err(|_| "pending batch exceeds u32::MAX".to_string())?;
        buf.extend_from_slice(&pend_count.to_le_bytes());
        for p in &self.pending {
            let seq_at = self
                .receipts
                .get(&p.transfer_digest)
                .map(|r| r.sequenced_at_secs)
                .unwrap_or(0);
            buf.extend_from_slice(&seq_at.to_le_bytes());
            let wlen = u32::try_from(p.wire_bytes.len())
                .map_err(|_| "wire_bytes exceeds u32::MAX".to_string())?;
            buf.extend_from_slice(&wlen.to_le_bytes());
            buf.extend_from_slice(&p.wire_bytes);
        }

        // v3: settled receipts + settled escape carriers (v2 dropped these,
        // losing users' emergency-exit data and settled receipts on restart).
        // Written in FIFO settlement order so eviction order is preserved.
        let pending_digests: BTreeSet<[u8; 32]> =
            self.pending.iter().map(|p| p.transfer_digest).collect();
        let ordered = |order: &VecDeque<[u8; 32]>,
                       keys: &dyn Fn() -> Vec<[u8; 32]>|
         -> Vec<[u8; 32]> {
            let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
            let mut out: Vec<[u8; 32]> = Vec::new();
            for d in order {
                if !pending_digests.contains(d) && seen.insert(*d) {
                    out.push(*d);
                }
            }
            for d in keys() {
                if !pending_digests.contains(&d) && seen.insert(d) {
                    out.push(d);
                }
            }
            out
        };
        let settled_receipt_digests = ordered(&self.settled_receipt_order, &|| {
            self.receipts
                .iter()
                .filter(|(_, r)| matches!(r.status, ReceiptStatus::SettledOnBitcoin { .. }))
                .map(|(d, _)| *d)
                .collect()
        })
        .into_iter()
        .filter(|d| self.receipts.contains_key(d))
        .collect::<Vec<_>>();
        let sr_count = u32::try_from(settled_receipt_digests.len())
            .map_err(|_| "settled receipts exceed u32::MAX".to_string())?;
        buf.extend_from_slice(&sr_count.to_le_bytes());
        for digest in &settled_receipt_digests {
            let rec = &self.receipts[digest];
            buf.extend_from_slice(digest);
            buf.extend_from_slice(&rec.batch_id.to_le_bytes());
            buf.extend_from_slice(&(rec.seq_index as u64).to_le_bytes());
            buf.extend_from_slice(&rec.asset.to_le_bytes());
            buf.extend_from_slice(&rec.new_commitments[0]);
            buf.extend_from_slice(&rec.new_commitments[1]);
            buf.extend_from_slice(&rec.sequenced_at_secs.to_le_bytes());
            match &rec.status {
                ReceiptStatus::SequencedOffChain => buf.push(0u8),
                ReceiptStatus::SettledOnBitcoin {
                    batch_id,
                    anchor_txid_hex,
                    l1_anchor_commitment,
                } => {
                    buf.push(1u8);
                    buf.extend_from_slice(&batch_id.to_le_bytes());
                    let alen = u32::try_from(anchor_txid_hex.len())
                        .map_err(|_| "anchor txid exceeds u32::MAX".to_string())?;
                    buf.extend_from_slice(&alen.to_le_bytes());
                    buf.extend_from_slice(anchor_txid_hex.as_bytes());
                    buf.extend_from_slice(l1_anchor_commitment);
                }
            }
            match &rec.inclusion_proof {
                None => buf.push(0u8),
                Some(proof) => {
                    buf.push(1u8);
                    buf.extend_from_slice(&proof.batch_id.to_le_bytes());
                    buf.extend_from_slice(&(proof.leaf_index as u64).to_le_bytes());
                    buf.extend_from_slice(&(proof.leaf_count as u64).to_le_bytes());
                    buf.extend_from_slice(&proof.transfer_digest);
                    let scount = u32::try_from(proof.siblings.len())
                        .map_err(|_| "proof siblings exceed u32::MAX".to_string())?;
                    buf.extend_from_slice(&scount.to_le_bytes());
                    for (sib, is_right) in &proof.siblings {
                        buf.extend_from_slice(sib);
                        buf.push(u8::from(*is_right));
                    }
                    buf.extend_from_slice(&proof.batch_root);
                }
            }
        }
        let settled_carrier_digests = ordered(&self.settled_escape_order, &|| {
            self.escape_carriers.keys().copied().collect()
        })
        .into_iter()
        .filter(|d| self.escape_carriers.contains_key(d))
        .collect::<Vec<_>>();
        let sc_count = u32::try_from(settled_carrier_digests.len())
            .map_err(|_| "settled escape carriers exceed u32::MAX".to_string())?;
        buf.extend_from_slice(&sc_count.to_le_bytes());
        for digest in &settled_carrier_digests {
            let wire_bytes = &self.escape_carriers[digest];
            buf.extend_from_slice(digest);
            let wlen = u32::try_from(wire_bytes.len())
                .map_err(|_| "wire_bytes exceeds u32::MAX".to_string())?;
            buf.extend_from_slice(&wlen.to_le_bytes());
            buf.extend_from_slice(wire_bytes);
        }

        // v4: settled batches with their unsigned L1 anchors, in ascending
        // batch_id order (BTreeMap). This is the same atomic snapshot that
        // clears pending, so disk can never claim settlement without the
        // anchor needed to sign/broadcast it. Refuse (pre-commit) to write
        // any batch the loader would reject, so a save can never brick boot.
        if self.settled_batches.len() > MAX_SETTLED_BATCH_HISTORY {
            return Err(PersistError::pre_commit(
                "settled batches exceed history cap".to_string(),
            ));
        }
        let sb_count = u32::try_from(self.settled_batches.len())
            .map_err(|_| "settled batches exceed u32::MAX".to_string())?;
        buf.extend_from_slice(&sb_count.to_le_bytes());
        for (batch_id, batch) in &self.settled_batches {
            if *batch_id != batch.batch_id || batch.batch_id == 0 {
                return Err(PersistError::pre_commit(
                    "settled batch_id key mismatch".to_string(),
                ));
            }
            if known_backend_name(batch.backend_name).is_none()
                || batch.backend_name.len() > MAX_BACKEND_NAME_LEN
            {
                return Err(PersistError::pre_commit(format!(
                    "settled batch backend {:?} is not persistable",
                    batch.backend_name
                )));
            }
            if batch.tx_count == 0 || batch.tx_count > MAX_PENDING_BATCH_SIZE {
                return Err(PersistError::pre_commit(
                    "settled batch tx_count out of bounds".to_string(),
                ));
            }
            if batch.aggregate_proof_bytes.is_empty()
                || batch.aggregate_proof_bytes.len() > MAX_AGGREGATE_PROOF_BYTES
            {
                return Err(PersistError::pre_commit(
                    "settled batch aggregate proof out of bounds".to_string(),
                ));
            }
            let anchor = &batch.anchor_tx;
            if anchor.unsigned_tx_bytes.is_empty()
                || anchor.unsigned_tx_bytes.len() > MAX_UNSIGNED_ANCHOR_TX_BYTES
            {
                return Err(PersistError::pre_commit(
                    "settled batch unsigned anchor tx out of bounds".to_string(),
                ));
            }
            buf.extend_from_slice(&batch.batch_id.to_le_bytes());
            buf.extend_from_slice(&(batch.tx_count as u64).to_le_bytes());
            buf.extend_from_slice(&batch.settled_at_secs.to_le_bytes());
            let blen = u32::try_from(batch.backend_name.len())
                .map_err(|_| "backend name exceeds u32::MAX".to_string())?;
            buf.extend_from_slice(&blen.to_le_bytes());
            buf.extend_from_slice(batch.backend_name.as_bytes());
            buf.extend_from_slice(&batch.batch_root);
            buf.extend_from_slice(&batch.post_wal_digest);
            let plen = u32::try_from(batch.aggregate_proof_bytes.len())
                .map_err(|_| "aggregate proof exceeds u32::MAX".to_string())?;
            buf.extend_from_slice(&plen.to_le_bytes());
            buf.extend_from_slice(&batch.aggregate_proof_bytes);
            buf.extend_from_slice(&anchor.batch_id.to_le_bytes());
            buf.extend_from_slice(&(anchor.tx_count as u64).to_le_bytes());
            buf.extend_from_slice(&anchor.batch_root);
            buf.extend_from_slice(&anchor.l1_anchor_commitment);
            let olen = u32::try_from(anchor.op_return_script.len())
                .map_err(|_| "op_return script exceeds u32::MAX".to_string())?;
            buf.extend_from_slice(&olen.to_le_bytes());
            buf.extend_from_slice(&anchor.op_return_script);
            buf.extend_from_slice(&anchor.sponsor_fee_sats.to_le_bytes());
            buf.extend_from_slice(&anchor.user_fee_sats.to_le_bytes());
            let ulen = u32::try_from(anchor.unsigned_tx_bytes.len())
                .map_err(|_| "unsigned anchor tx exceeds u32::MAX".to_string())?;
            buf.extend_from_slice(&ulen.to_le_bytes());
            buf.extend_from_slice(&anchor.unsigned_tx_bytes);
            let tlen = u32::try_from(anchor.anchor_txid_hex.len())
                .map_err(|_| "anchor txid exceeds u32::MAX".to_string())?;
            buf.extend_from_slice(&tlen.to_le_bytes());
            buf.extend_from_slice(anchor.anchor_txid_hex.as_bytes());
        }

        // v5: Bitcoin L1 `MCPT` nullifier reconciliation state (cursor, ingested
        // L1 nullifiers, sequencer-seen nullifier digests, and conflict-halt records).
        match (self.l1_reconciled_height, self.l1_reconciled_hash) {
            (Some(h), Some(hash)) => {
                buf.push(1u8);
                buf.extend_from_slice(&h.to_le_bytes());
                buf.extend_from_slice(&hash);
            }
            (None, None) => {
                buf.push(0u8);
            }
            _ => {
                return Err(PersistError::pre_commit(
                    "inconsistent L1 reconcile cursor state".to_string(),
                ));
            }
        }
        if self.l1_ingested_nullifiers.len() > MAX_L1_INGESTED_NULLIFIERS {
            return Err(PersistError::pre_commit(
                "L1 ingested nullifiers exceed cap".to_string(),
            ));
        }
        let l1_nf_count = u32::try_from(self.l1_ingested_nullifiers.len())
            .map_err(|_| "L1 ingested nullifiers exceed u32::MAX".to_string())?;
        buf.extend_from_slice(&l1_nf_count.to_le_bytes());
        for (nf, rec) in &self.l1_ingested_nullifiers {
            buf.extend_from_slice(nf);
            buf.extend_from_slice(&rec.transfer_digest);
            buf.extend_from_slice(&rec.l1_txid);
            buf.extend_from_slice(&rec.block_height.to_le_bytes());
        }
        if self.sequencer_nullifiers.len() > MAX_L1_INGESTED_NULLIFIERS {
            return Err(PersistError::pre_commit(
                "sequencer nullifiers exceed cap".to_string(),
            ));
        }
        let seq_nf_count = u32::try_from(self.sequencer_nullifiers.len())
            .map_err(|_| "sequencer nullifiers exceed u32::MAX".to_string())?;
        buf.extend_from_slice(&seq_nf_count.to_le_bytes());
        for (nf, digest) in &self.sequencer_nullifiers {
            buf.extend_from_slice(nf);
            buf.extend_from_slice(digest);
        }
        if self.l1_conflicts.len() > MAX_L1_CONFLICTS {
            return Err(PersistError::pre_commit(
                "L1 conflicts exceed cap".to_string(),
            ));
        }
        let conf_count = u32::try_from(self.l1_conflicts.len())
            .map_err(|_| "L1 conflicts exceed u32::MAX".to_string())?;
        buf.extend_from_slice(&conf_count.to_le_bytes());
        for (nf, c) in &self.l1_conflicts {
            buf.extend_from_slice(nf);
            buf.extend_from_slice(&c.l1_txid);
            buf.extend_from_slice(&c.l1_height.to_le_bytes());
            buf.extend_from_slice(&c.l1_transfer_digest);
            buf.extend_from_slice(&c.sequencer_transfer_digest);
        }

        let checksum = sha256(&buf);
        buf.extend_from_slice(&checksum);

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create snapshot dir: {e}"))?;
            }
        }
        let tmp_path = snapshot_tmp_path(path);
        // On ANY pre-rename failure the temp file is unlinked: a leaked temp
        // would make `load_snapshot_or_new` resurrect a transition its
        // caller was told had rolled back, or brick boot over a torn write.
        let write_tmp = (|| -> Result<(), String> {
            let mut file = fs::File::create(&tmp_path)
                .map_err(|e| format!("failed to create temp snapshot: {e}"))?;
            file.write_all(&buf)
                .map_err(|e| format!("failed to write temp snapshot: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("failed to fsync temp snapshot: {e}"))?;
            Ok(())
        })();
        if let Err(e) = write_tmp {
            let _ = fs::remove_file(&tmp_path);
            return Err(PersistError::pre_commit(e));
        }
        // Open the parent directory BEFORE the rename so an unopenable dir
        // (EACCES/ENOENT) fails pre-commit, while the old snapshot is still
        // in place and callers can safely roll back.
        #[cfg(unix)]
        let dir_file = {
            let dir = match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => PathBuf::from("."),
            };
            match fs::File::open(&dir) {
                Ok(f) => f,
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(PersistError::pre_commit(format!(
                        "failed to open snapshot dir for fsync: {e}"
                    )));
                }
            }
        };
        // A single rename replaces the destination atomically on Unix and
        // on Windows (MoveFileEx with REPLACE_EXISTING). Never unlink the
        // destination first: that opens a window where no state file exists
        // and a crash/restart would silently boot an empty sequencer.
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(PersistError::pre_commit(format!(
                "failed to commit snapshot: {e}"
            )));
        }
        // Commit point: `path` now holds the new snapshot. Any failure from
        // here is `committed`: callers must not roll back over it.
        #[cfg(test)]
        if self.fail_dir_fsync_after_rename {
            return Err(PersistError::committed(
                "failed to fsync snapshot dir: injected test failure".to_string(),
            ));
        }
        // Fsync the parent directory so the rename itself survives a crash.
        #[cfg(unix)]
        if let Err(e) = dir_file.sync_all() {
            return Err(PersistError::committed(format!(
                "failed to fsync snapshot dir: {e}"
            )));
        }
        Ok(())
    }

    /// Reload a persisted sequencer snapshot (v2, v3, or v4), verifying SHA-256 integrity,
    /// network match, WAL replay into `Pool`, and decoding every pending and settled
    /// escape carrier. The reloaded sequencer keeps persisting to `path`.
    ///
    /// Older snapshots still load: v2 has no settled receipts/carriers and
    /// v2/v3 have no settled batches, so `settled_batches` starts empty and
    /// no anchor is invented for settlements those formats never stored
    /// (such pre-v4 anchors are unrecoverable; their receipts/carriers are
    /// preserved as-is). Any corruption returns `Err` and no partial state.
    pub fn load_snapshot(path: &Path, config: BatcherConfig) -> Result<Self, String> {
        let raw = fs::read(path).map_err(|e| format!("failed to read snapshot: {e}"))?;
        if raw.len() < 4 + 1 + 1 + 24 + 12 + 32 {
            return Err("snapshot truncated".into());
        }
        let body = &raw[..raw.len() - 32];
        let expected_sum = &raw[raw.len() - 32..];
        if sha256(body) != expected_sum {
            return Err("snapshot checksum mismatch (corrupted or torn write)".into());
        }

        let mut pos = 0usize;
        fn take<'a>(b: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8], String> {
            let end = p
                .checked_add(n)
                .ok_or_else(|| "snapshot overflow".to_string())?;
            let s = b
                .get(*p..end)
                .ok_or_else(|| "snapshot truncated".to_string())?;
            *p = end;
            Ok(s)
        }

        if take(body, &mut pos, 4)? != SNAPSHOT_MAGIC {
            return Err("bad snapshot magic".into());
        }
        let version = take(body, &mut pos, 1)?[0];
        if version != SNAPSHOT_VERSION
            && version != SNAPSHOT_VERSION_V4
            && version != SNAPSHOT_VERSION_V3
            && version != SNAPSHOT_VERSION_V2
        {
            return Err("unsupported snapshot version".into());
        }
        let net_tag = take(body, &mut pos, 1)?[0];
        if net_tag != config.network.tag_byte() {
            return Err("snapshot network mismatch".into());
        }

        let next_batch_id = u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
        let sponsor_pot_sats = u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
        let total_zero_fee_txs = u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());

        let wal_len = u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
        let wal_bytes = take(body, &mut pos, wal_len)?;

        let mut seq = Self::new(config)?;
        seq.pool
            .restore(wal_bytes)
            .map_err(|e| format!("failed to replay Pool WAL from snapshot: {e:?}"))?;
        seq.next_batch_id = next_batch_id.max(1);
        seq.sponsor_pot_sats = sponsor_pot_sats;
        seq.total_zero_fee_txs = total_zero_fee_txs;

        let dep_count = u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
        if dep_count > MAX_APPROVED_SHIELD_DEPOSITS {
            return Err("snapshot approved_shield_deposits exceeds cap".into());
        }
        for _ in 0..dep_count {
            let dep_id: [u8; 36] = take(body, &mut pos, 36)?.try_into().unwrap();
            let account: [u8; 33] = take(body, &mut pos, 33)?.try_into().unwrap();
            let asset = u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap());
            let amount = u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
            let approved = ApprovedL1Deposit {
                account,
                asset,
                amount,
            };
            seq.approve_l1_shield_deposit(dep_id, approved)?;
        }

        let pend_count = u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
        if pend_count > seq.config.max_pending_batch {
            return Err("snapshot pending count exceeds max_pending_batch".into());
        }
        for idx in 0..pend_count {
            let seq_at = u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
            let wlen = u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
            let wbytes = take(body, &mut pos, wlen)?;
            let (dnet, pt) = wire::decode(wbytes)
                .map_err(|e| format!("corrupt pending wire_bytes in snapshot: {e:?}"))?;
            if dnet != seq.config.network {
                return Err("pending tx network mismatch in snapshot".into());
            }
            let transfer_digest = sha256(wbytes);
            let receipt = ZeroFeeReceipt {
                transfer_digest,
                batch_id: seq.next_batch_id,
                seq_index: idx,
                asset: pt.statement.asset,
                new_commitments: pt.statement.new_commitments,
                user_fee_sats: 0,
                sequenced_at_secs: seq_at,
                status: ReceiptStatus::SequencedOffChain,
                inclusion_proof: None,
            };
            for nf in pt.statement.nullifiers {
                if nf != [0u8; 32] {
                    seq.sequencer_nullifiers
                        .entry(nf)
                        .or_insert(transfer_digest);
                }
            }
            seq.pending.push(PendingZeroFeeTx {
                transfer_digest,
                wire_bytes: wbytes.to_vec(),
                pt,
            });
            seq.escape_carriers.insert(transfer_digest, wbytes.to_vec());
            seq.receipts.insert(transfer_digest, receipt);
        }

        if version >= SNAPSHOT_VERSION_V3 {
            // v3+ settled receipts.
            let sr_count =
                u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
            if sr_count > MAX_RETAINED_RECEIPTS {
                return Err("snapshot settled receipts exceed cap".into());
            }
            for _ in 0..sr_count {
                let digest: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                if seq.receipts.contains_key(&digest) {
                    return Err("duplicate settled receipt digest in snapshot".into());
                }
                let batch_id = u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
                let seq_index = usize::try_from(u64::from_le_bytes(
                    take(body, &mut pos, 8)?.try_into().unwrap(),
                ))
                .map_err(|_| "snapshot seq_index overflow".to_string())?;
                let asset = u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap());
                let nc0: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                let nc1: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                let sequenced_at_secs =
                    u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
                let status = match take(body, &mut pos, 1)?[0] {
                    0 => ReceiptStatus::SequencedOffChain,
                    1 => {
                        let s_batch =
                            u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
                        let alen = u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap())
                            as usize;
                        if alen > 256 {
                            return Err("snapshot anchor txid too long".into());
                        }
                        let anchor_bytes = take(body, &mut pos, alen)?;
                        let anchor_txid_hex = std::str::from_utf8(anchor_bytes)
                            .map_err(|_| "snapshot anchor txid not UTF-8".to_string())?
                            .to_string();
                        let commitment: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                        ReceiptStatus::SettledOnBitcoin {
                            batch_id: s_batch,
                            anchor_txid_hex,
                            l1_anchor_commitment: commitment,
                        }
                    }
                    _ => return Err("invalid receipt status tag in snapshot".into()),
                };
                let inclusion_proof = match take(body, &mut pos, 1)?[0] {
                    0 => None,
                    1 => {
                        let p_batch =
                            u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
                        let leaf_index = usize::try_from(u64::from_le_bytes(
                            take(body, &mut pos, 8)?.try_into().unwrap(),
                        ))
                        .map_err(|_| "snapshot leaf_index overflow".to_string())?;
                        let leaf_count = usize::try_from(u64::from_le_bytes(
                            take(body, &mut pos, 8)?.try_into().unwrap(),
                        ))
                        .map_err(|_| "snapshot leaf_count overflow".to_string())?;
                        let p_digest: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                        if p_digest != digest {
                            return Err("snapshot inclusion proof digest mismatch".into());
                        }
                        let scount = u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap())
                            as usize;
                        if scount > 64 {
                            return Err("snapshot inclusion proof siblings exceed cap".into());
                        }
                        let mut siblings = Vec::with_capacity(scount);
                        for _ in 0..scount {
                            let sib: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                            let is_right = match take(body, &mut pos, 1)?[0] {
                                0 => false,
                                1 => true,
                                _ => return Err("invalid sibling flag in snapshot".into()),
                            };
                            siblings.push((sib, is_right));
                        }
                        let batch_root: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                        let proof = BatchInclusionProof {
                            batch_id: p_batch,
                            leaf_index,
                            leaf_count,
                            transfer_digest: p_digest,
                            siblings,
                            batch_root,
                        };
                        if !proof.verify(&batch_root) {
                            return Err("snapshot inclusion proof does not verify".into());
                        }
                        Some(proof)
                    }
                    _ => return Err("invalid inclusion proof tag in snapshot".into()),
                };
                seq.receipts.insert(
                    digest,
                    ZeroFeeReceipt {
                        transfer_digest: digest,
                        batch_id,
                        seq_index,
                        asset,
                        new_commitments: [nc0, nc1],
                        user_fee_sats: 0,
                        sequenced_at_secs,
                        status,
                        inclusion_proof,
                    },
                );
                seq.settled_receipt_order.push_back(digest);
            }
            // v3 settled escape carriers.
            let sc_count =
                u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
            if sc_count > MAX_RETAINED_ESCAPE_CARRIERS {
                return Err("snapshot settled escape carriers exceed cap".into());
            }
            for _ in 0..sc_count {
                let digest: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                if seq.escape_carriers.contains_key(&digest) {
                    return Err("duplicate settled escape carrier digest in snapshot".into());
                }
                let wlen =
                    u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
                let wbytes = take(body, &mut pos, wlen)?;
                if sha256(wbytes) != digest {
                    return Err("settled escape carrier digest mismatch in snapshot".into());
                }
                let (dnet, pt) = wire::decode(wbytes)
                    .map_err(|e| format!("corrupt settled wire_bytes in snapshot: {e:?}"))?;
                if dnet != seq.config.network {
                    return Err("settled tx network mismatch in snapshot".into());
                }
                for nf in pt.statement.nullifiers {
                    if nf != [0u8; 32] {
                        seq.sequencer_nullifiers.entry(nf).or_insert(digest);
                    }
                }
                seq.escape_carriers.insert(digest, wbytes.to_vec());
                seq.settled_escape_order.push_back(digest);
            }
        }

        // v4+ settled batches: parsed into a local map and cross-checked
        // against receipts/next_batch_id before being installed, so a
        // corrupt entry never yields a partially restored sequencer.
        let mut restored_batches: BTreeMap<u64, SettledBatch> = BTreeMap::new();
        if version >= SNAPSHOT_VERSION_V4 {
            let sb_count =
                u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
            if sb_count > MAX_SETTLED_BATCH_HISTORY {
                return Err("snapshot settled batches exceed cap".into());
            }
            let mut prev_batch_id: Option<u64> = None;
            for _ in 0..sb_count {
                let batch_id = u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
                if batch_id == 0 {
                    return Err("snapshot settled batch_id is zero".into());
                }
                if batch_id >= seq.next_batch_id
                    && !(batch_id == u64::MAX && seq.next_batch_id == u64::MAX)
                {
                    return Err(
                        "snapshot settled batch_id not below next_batch_id".into()
                    );
                }
                if prev_batch_id.is_some_and(|p| batch_id <= p) {
                    return Err(
                        "snapshot settled batch_ids not strictly increasing".into()
                    );
                }
                prev_batch_id = Some(batch_id);
                let tx_count = usize::try_from(u64::from_le_bytes(
                    take(body, &mut pos, 8)?.try_into().unwrap(),
                ))
                .map_err(|_| "snapshot settled tx_count overflow".to_string())?;
                if tx_count == 0 || tx_count > MAX_PENDING_BATCH_SIZE {
                    return Err("snapshot settled tx_count out of bounds".into());
                }
                let settled_at_secs =
                    u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
                let blen =
                    u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
                if blen == 0 || blen > MAX_BACKEND_NAME_LEN {
                    return Err("snapshot settled backend name out of bounds".into());
                }
                let backend_raw = take(body, &mut pos, blen)?;
                let backend_str = std::str::from_utf8(backend_raw)
                    .map_err(|_| "snapshot settled backend name not UTF-8".to_string())?;
                let backend_name = known_backend_name(backend_str)
                    .ok_or_else(|| "snapshot settled backend name unknown".to_string())?;
                let batch_root: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                let post_wal_digest: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                let plen =
                    u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
                if plen == 0 || plen > MAX_AGGREGATE_PROOF_BYTES {
                    return Err("snapshot settled aggregate proof out of bounds".into());
                }
                let aggregate_proof_bytes = take(body, &mut pos, plen)?.to_vec();
                let a_batch_id = u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
                let a_tx_count = usize::try_from(u64::from_le_bytes(
                    take(body, &mut pos, 8)?.try_into().unwrap(),
                ))
                .map_err(|_| "snapshot anchor tx_count overflow".to_string())?;
                let a_batch_root: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                let l1_anchor_commitment: [u8; 32] =
                    take(body, &mut pos, 32)?.try_into().unwrap();
                let olen =
                    u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
                if olen > 1024 {
                    return Err("snapshot anchor op_return script out of bounds".into());
                }
                let op_return_script = take(body, &mut pos, olen)?.to_vec();
                let sponsor_fee_sats =
                    u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
                let user_fee_sats =
                    u64::from_le_bytes(take(body, &mut pos, 8)?.try_into().unwrap());
                let ulen =
                    u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
                if ulen == 0 || ulen > MAX_UNSIGNED_ANCHOR_TX_BYTES {
                    return Err("snapshot unsigned anchor tx out of bounds".into());
                }
                let unsigned_tx_bytes = take(body, &mut pos, ulen)?.to_vec();
                let tlen =
                    u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
                if tlen != 64 {
                    return Err("snapshot anchor txid must be 64 hex chars".into());
                }
                let txid_raw = take(body, &mut pos, tlen)?;
                let anchor_txid_hex = std::str::from_utf8(txid_raw)
                    .map_err(|_| "snapshot anchor txid not UTF-8".to_string())?
                    .to_string();
                if a_batch_id != batch_id || a_tx_count != tx_count || a_batch_root != batch_root
                {
                    return Err("snapshot settled anchor header mismatch".into());
                }
                if sponsor_fee_sats == 0 || user_fee_sats != 0 {
                    return Err("snapshot settled anchor fee mismatch".into());
                }
                let tx_count_u32 = u32::try_from(tx_count)
                    .map_err(|_| "snapshot settled tx_count exceeds u32".to_string())?;
                let expected_commitment = compute_l1_anchor_commitment(
                    seq.config.network.tag_byte(),
                    batch_id,
                    &batch_root,
                    &post_wal_digest,
                    tx_count_u32,
                );
                if expected_commitment != l1_anchor_commitment {
                    return Err("snapshot settled anchor commitment mismatch".into());
                }
                if op_return_script != build_l1_anchor_op_return_script(&l1_anchor_commitment) {
                    return Err("snapshot settled anchor op_return mismatch".into());
                }
                let mut expected_txid = sha256(&sha256(&unsigned_tx_bytes));
                expected_txid.reverse();
                if hex::encode(&expected_txid) != anchor_txid_hex {
                    return Err("snapshot settled anchor txid mismatch".into());
                }
                let batch = SettledBatch {
                    batch_id,
                    tx_count,
                    backend_name,
                    batch_root,
                    post_wal_digest,
                    aggregate_proof_bytes,
                    anchor_tx: SponsoredL1AnchorTx {
                        batch_id: a_batch_id,
                        tx_count: a_tx_count,
                        batch_root: a_batch_root,
                        l1_anchor_commitment,
                        op_return_script,
                        sponsor_fee_sats,
                        user_fee_sats,
                        unsigned_tx_bytes,
                        anchor_txid_hex,
                    },
                    settled_at_secs,
                };
                if restored_batches.insert(batch_id, batch).is_some() {
                    return Err("duplicate settled batch_id in snapshot".into());
                }
            }
            // Cross-check against receipts: any retained settled receipt
            // naming a restored batch must agree with it exactly. Receipts
            // naming an evicted batch (history cap) have nothing to check.
            let mut per_batch_receipts: BTreeMap<u64, usize> = BTreeMap::new();
            for rec in seq.receipts.values() {
                let ReceiptStatus::SettledOnBitcoin {
                    batch_id: r_batch,
                    anchor_txid_hex: r_txid,
                    l1_anchor_commitment: r_commitment,
                } = &rec.status
                else {
                    continue;
                };
                let Some(batch) = restored_batches.get(r_batch) else {
                    continue;
                };
                if rec.batch_id != *r_batch
                    || *r_txid != batch.anchor_tx.anchor_txid_hex
                    || *r_commitment != batch.anchor_tx.l1_anchor_commitment
                {
                    return Err(
                        "snapshot settled receipt inconsistent with settled batch".into()
                    );
                }
                if let Some(proof) = &rec.inclusion_proof {
                    if proof.batch_id != *r_batch
                        || proof.batch_root != batch.batch_root
                        || proof.leaf_count != batch.tx_count
                        || !proof.verify(&batch.batch_root)
                    {
                        return Err(
                            "snapshot inclusion proof inconsistent with settled batch"
                                .into(),
                        );
                    }
                }
                let n = per_batch_receipts.entry(*r_batch).or_insert(0);
                *n += 1;
                if *n > batch.tx_count {
                    return Err(
                        "snapshot settled receipts exceed batch tx_count".into()
                    );
                }
            }
        }

        // v5: Bitcoin L1 `MCPT` nullifier reconciliation state.
        if version >= SNAPSHOT_VERSION {
            match take(body, &mut pos, 1)?[0] {
                0 => {
                    seq.l1_reconciled_height = None;
                    seq.l1_reconciled_hash = None;
                }
                1 => {
                    let h = u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap());
                    let hash: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                    seq.l1_reconciled_height = Some(h);
                    seq.l1_reconciled_hash = Some(hash);
                }
                _ => return Err("invalid L1 reconcile cursor tag in snapshot".into()),
            }
            let l1_nf_count =
                u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
            if l1_nf_count > MAX_L1_INGESTED_NULLIFIERS {
                return Err("snapshot L1 ingested nullifiers exceed cap".into());
            }
            for _ in 0..l1_nf_count {
                let nf: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                if nf == [0u8; 32] {
                    return Err("snapshot contains all-zero L1 ingested nullifier".into());
                }
                let transfer_digest: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                let l1_txid: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                let block_height =
                    u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap());
                if seq
                    .l1_ingested_nullifiers
                    .insert(
                        nf,
                        L1NullifierRecord {
                            transfer_digest,
                            l1_txid,
                            block_height,
                        },
                    )
                    .is_some()
                {
                    return Err("duplicate L1 ingested nullifier in snapshot".into());
                }
            }
            let seq_nf_count =
                u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
            if seq_nf_count > MAX_L1_INGESTED_NULLIFIERS {
                return Err("snapshot sequencer nullifiers exceed cap".into());
            }
            let mut persisted_seq_nfs: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new();
            for _ in 0..seq_nf_count {
                let nf: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                if nf == [0u8; 32] {
                    return Err("snapshot contains all-zero sequencer nullifier".into());
                }
                let digest: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                if persisted_seq_nfs.insert(nf, digest).is_some() {
                    return Err("duplicate sequencer nullifier in snapshot".into());
                }
            }
            for (nf, digest) in persisted_seq_nfs {
                seq.sequencer_nullifiers.entry(nf).or_insert(digest);
            }
            let conf_count =
                u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap()) as usize;
            if conf_count > MAX_L1_CONFLICTS {
                return Err("snapshot L1 conflicts exceed cap".into());
            }
            for _ in 0..conf_count {
                let nf: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                if nf == [0u8; 32] {
                    return Err("snapshot contains all-zero L1 conflict nullifier".into());
                }
                let l1_txid: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                let l1_height = u32::from_le_bytes(take(body, &mut pos, 4)?.try_into().unwrap());
                let l1_transfer_digest: [u8; 32] = take(body, &mut pos, 32)?.try_into().unwrap();
                let sequencer_transfer_digest: [u8; 32] =
                    take(body, &mut pos, 32)?.try_into().unwrap();
                if l1_transfer_digest == sequencer_transfer_digest {
                    return Err("snapshot L1 conflict has identical digests".into());
                }
                if seq
                    .l1_conflicts
                    .insert(
                        nf,
                        L1NullifierConflict {
                            nullifier: nf,
                            l1_txid,
                            l1_height,
                            l1_transfer_digest,
                            sequencer_transfer_digest,
                        },
                    )
                    .is_some()
                {
                    return Err("duplicate L1 conflict nullifier in snapshot".into());
                }
            }
        }

        if pos != body.len() {
            return Err("trailing bytes in snapshot".into());
        }
        seq.settled_batches = restored_batches;
        seq.state_path = Some(path.to_path_buf());
        Ok(seq)
    }

    /// Boot helper for the daemon: load the snapshot at `path` when it
    /// exists, recover a fully-written temp snapshot left by an interrupted
    /// save when only the temp file exists, and otherwise start empty.
    /// Fails closed when the state file is missing but an unreadable temp
    /// snapshot exists, instead of silently booting an empty sequencer
    /// over state whose outcome is uncertain.
    pub fn load_snapshot_or_new(path: &Path, config: BatcherConfig) -> Result<Self, String> {
        // `try_exists`, not `exists`: `Path::exists` swallows I/O errors
        // (EACCES/EIO/stale mount) as `false`, which would silently boot an
        // empty sequencer over a live snapshot that a later save destroys.
        let path_exists = path
            .try_exists()
            .map_err(|e| format!("failed to stat state file {}: {e}", path.display()))?;
        if path_exists {
            return Self::load_snapshot(path, config);
        }
        let tmp_path = snapshot_tmp_path(path);
        let tmp_exists = tmp_path.try_exists().map_err(|e| {
            format!("failed to stat state file temp {}: {e}", tmp_path.display())
        })?;
        if tmp_exists {
            let mut seq = Self::load_snapshot(&tmp_path, config).map_err(|e| {
                format!(
                    "state file {} is missing but interrupted snapshot temp {} \
                     cannot be loaded; refusing to boot an empty sequencer: {e}",
                    path.display(),
                    tmp_path.display()
                )
            })?;
            #[cfg(unix)]
            let dir_file = {
                let dir = match path.parent() {
                    Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                    _ => PathBuf::from("."),
                };
                fs::File::open(&dir).map_err(|e| {
                    format!("failed to open snapshot dir for fsync during recovery: {e}")
                })?
            };
            fs::rename(&tmp_path, path).map_err(|e| {
                format!("failed to recover interrupted snapshot temp into place: {e}")
            })?;
            #[cfg(unix)]
            dir_file.sync_all().map_err(|e| {
                format!("failed to fsync snapshot dir after recovering temp snapshot: {e}")
            })?;
            seq.state_path = Some(path.to_path_buf());
            return Ok(seq);
        }
        let mut seq = Self::new(config)?;
        seq.state_path = Some(path.to_path_buf());
        Ok(seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_private_sender::{Wallet, ASSET_MSC};

    fn test_cfg() -> BatcherConfig {
        BatcherConfig {
            network: LedgerNetwork::Regtest,
            pow_difficulty_bits: 0,
            rate_limit_window_secs: 60,
            max_txs_per_window: 10,
            target_batch_size: 1,
            max_pending_batch: 32,
            target_l1_fee_sats: 500,
        }
    }

    fn fake_digest(i: u64) -> [u8; 32] {
        let mut d = [0u8; 32];
        d[..8].copy_from_slice(&i.to_le_bytes());
        d[31] = 0xA5;
        d
    }

    fn fill_settled_to_caps(seq: &mut ZeroFeeSequencer) -> [u8; 32] {
        let oldest = fake_digest(0);
        for i in 0..MAX_RETAINED_RECEIPTS as u64 {
            let d = fake_digest(i);
            seq.receipts.insert(
                d,
                ZeroFeeReceipt {
                    transfer_digest: d,
                    batch_id: 1,
                    seq_index: i as usize,
                    asset: 1,
                    new_commitments: [[0u8; 32]; 2],
                    user_fee_sats: 0,
                    sequenced_at_secs: 1,
                    status: ReceiptStatus::SequencedOffChain,
                    inclusion_proof: None,
                },
            );
            seq.settled_receipt_order.push_back(d);
        }
        for i in 0..MAX_RETAINED_ESCAPE_CARRIERS as u64 {
            let d = fake_digest(i);
            seq.escape_carriers.insert(d, vec![0xEE; 8]);
            seq.settled_escape_order.push_back(d);
        }
        oldest
    }

    fn bad_state_path(name: &str) -> (PathBuf, PathBuf) {
        let blocker = std::env::temp_dir().join(format!(
            "mastercoin_batcher_unit_{}_{}",
            name,
            std::process::id()
        ));
        std::fs::write(&blocker, b"not a directory").unwrap();
        (blocker.join("sub").join("snap.bin"), blocker)
    }

    fn shield_fixture(
        seq: &mut ZeroFeeSequencer,
        dep: [u8; 36],
    ) -> (Vec<u8>, [u8; 32]) {
        let alice = Wallet::generate(LedgerNetwork::Regtest);
        let shield = alice.prepare_shield(ASSET_MSC, 25_000_000, None).unwrap();
        let wire_bytes = wire::encode(LedgerNetwork::Regtest, &shield.pt);
        let digest = sha256(&wire_bytes);
        seq.approve_l1_shield_deposit(
            dep,
            ApprovedL1Deposit {
                account: shield.pt.statement.bound_account.unwrap(),
                asset: shield.pt.statement.asset,
                amount: shield.pt.statement.delta_amount,
            },
        )
        .unwrap();
        (wire_bytes, digest)
    }

    #[test]
    fn persistence_failure_on_submit_restores_evicted_settled_entries() {
        let mut seq = ZeroFeeSequencer::new(test_cfg()).unwrap();
        let (wire_bytes, digest) = shield_fixture(&mut seq, [0x11; 36]);
        let oldest = fill_settled_to_caps(&mut seq);
        let (bad_path, blocker) = bad_state_path("submit_blocker");
        seq.set_state_path(Some(bad_path));

        let err = seq
            .submit_zero_fee(&wire_bytes, Some([0x11; 36]), "127.0.0.1", 0, 4_000)
            .unwrap_err();
        assert!(err.contains("failed to persist accepted submit"), "{err}");

        assert!(
            seq.receipt(&oldest).is_some(),
            "evicted settled receipt must be restored when persistence fails"
        );
        assert_eq!(
            seq.export_unilateral_escape_carrier(&oldest),
            Some(&[0xEE; 8][..]),
            "evicted settled escape carrier must be restored when persistence fails"
        );
        assert_eq!(seq.settled_receipt_order.front(), Some(&oldest));
        assert_eq!(seq.settled_escape_order.front(), Some(&oldest));
        assert!(seq.receipt(&digest).is_none());
        let _ = std::fs::remove_file(&blocker);
    }

    #[test]
    fn persistence_failure_on_settlement_restores_evicted_settled_entries() {
        let mut seq = ZeroFeeSequencer::new(test_cfg()).unwrap();
        seq.fund_sponsor_pot(5_000).unwrap();
        let (wire_bytes, digest) = shield_fixture(&mut seq, [0x22; 36]);
        seq.submit_zero_fee(&wire_bytes, Some([0x22; 36]), "127.0.0.1", 0, 5_000)
            .unwrap();
        let oldest = fill_settled_to_caps(&mut seq);
        let (bad_path, blocker) = bad_state_path("settle_blocker");
        seq.set_state_path(Some(bad_path));

        let sponsor_utxo = OutPoint::from_display_hex(&"aa".repeat(32), 0).unwrap();
        let err = seq
            .settle_batch(
                &crate::aggregator::Plonky3IndividualBackend,
                sponsor_utxo,
                50_000,
                vec![0x51, 0x20, 0x01],
                500,
                5_010,
            )
            .unwrap_err();
        assert!(err.contains("failed to persist settlement"), "{err}");

        assert!(
            seq.receipt(&oldest).is_some(),
            "evicted settled receipt must be restored when settlement persistence fails"
        );
        assert_eq!(
            seq.export_unilateral_escape_carrier(&oldest),
            Some(&[0xEE; 8][..]),
            "evicted settled escape carrier must be restored when settlement persistence fails"
        );
        assert_eq!(seq.settled_receipt_order.front(), Some(&oldest));
        assert_eq!(seq.settled_escape_order.front(), Some(&oldest));
        assert_eq!(seq.status().pending_count, 1);
        assert_eq!(seq.status().sponsor_pot_sats, 5_000);
        assert_eq!(
            seq.status().current_batch_id,
            1,
            "next_batch_id must be restored when settlement persistence fails"
        );
        assert!(
            seq.settled_batch(1).is_none(),
            "settled batch must not survive a settlement persistence rollback"
        );
        assert!(matches!(
            seq.receipt(&digest).map(|r| &r.status),
            Some(ReceiptStatus::SequencedOffChain)
        ));
        let _ = std::fs::remove_file(&blocker);
    }

    #[test]
    fn save_snapshot_atomic_works_for_tmp_extension_state_path() {
        let path = std::env::temp_dir().join(format!(
            "mastercoin_batcher_unit_state_{}.tmp",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let mut seq = ZeroFeeSequencer::new(test_cfg()).unwrap();
        seq.fund_sponsor_pot(7_777).unwrap();
        seq.save_snapshot_atomic(&path)
            .expect("first save to a .tmp state path must succeed");
        assert!(path.exists(), ".tmp state file must not delete itself");
        seq.fund_sponsor_pot(1).unwrap();
        seq.save_snapshot_atomic(&path)
            .expect("second save must atomically replace the .tmp state file");
        let reloaded = ZeroFeeSequencer::load_snapshot(&path, test_cfg()).unwrap();
        assert_eq!(reloaded.status().sponsor_pot_sats, 7_778);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn snapshot_tmp_path_never_equals_state_path() {
        for name in ["state.tmp", "snap.bin", "snap", ".tmp"] {
            let path = PathBuf::from(name);
            let tmp = snapshot_tmp_path(&path);
            assert_ne!(tmp, path);
            assert!(
                tmp.to_string_lossy().ends_with(".tmp"),
                "{}",
                tmp.display()
            );
            assert!(
                tmp.to_string_lossy().starts_with(name),
                "{}",
                tmp.display()
            );
        }
    }

    #[test]
    fn load_snapshot_or_new_recovers_orphaned_tmp_and_refuses_corrupt_tmp() {
        let path = std::env::temp_dir().join(format!(
            "mastercoin_batcher_unit_orphan_{}.bin",
            std::process::id()
        ));
        let tmp = snapshot_tmp_path(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&tmp);

        // No state and no temp: a genuinely fresh boot starts empty.
        let fresh = ZeroFeeSequencer::load_snapshot_or_new(&path, test_cfg()).unwrap();
        assert_eq!(fresh.status().sponsor_pot_sats, 0);
        drop(fresh);

        // Interrupted save: a valid snapshot exists only at the temp path.
        // Boot must recover it, not silently start empty.
        let mut seq = ZeroFeeSequencer::new(test_cfg()).unwrap();
        seq.fund_sponsor_pot(9_001).unwrap();
        seq.save_snapshot_atomic(&path).unwrap();
        std::fs::rename(&path, &tmp).unwrap();
        let recovered = ZeroFeeSequencer::load_snapshot_or_new(&path, test_cfg()).unwrap();
        assert_eq!(recovered.status().sponsor_pot_sats, 9_001);
        assert!(path.exists(), "recovered snapshot must be moved into place");
        assert_eq!(recovered.state_path(), Some(path.as_path()));
        drop(recovered);

        // Missing state with a corrupt temp snapshot: fail closed.
        let _ = std::fs::remove_file(&path);
        std::fs::write(&tmp, b"torn write").unwrap();
        let err = match ZeroFeeSequencer::load_snapshot_or_new(&path, test_cfg()) {
            Ok(_) => panic!("corrupt orphaned temp snapshot must fail closed"),
            Err(e) => e,
        };
        assert!(
            err.contains("refusing to boot an empty sequencer"),
            "{err}"
        );
        let _ = std::fs::remove_file(&tmp);
    }

    fn fresh_state_path(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "mastercoin_batcher_unit_{}_{}.bin",
            name,
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(snapshot_tmp_path(&path));
        path
    }

    // B-1: a post-rename directory-fsync failure must never roll memory
    // back (claiming "rolled back") while disk already holds the new
    // snapshot: memory and disk must agree about the transfer.
    #[test]
    fn post_rename_fsync_failure_on_submit_must_not_split_memory_and_disk() {
        let mut seq = ZeroFeeSequencer::new(test_cfg()).unwrap();
        let (wire_bytes, digest) = shield_fixture(&mut seq, [0x33; 36]);
        let path = fresh_state_path("b1_submit");
        seq.set_state_path(Some(path.clone()));
        seq.fail_dir_fsync_after_rename = true;

        let result = seq.submit_zero_fee(&wire_bytes, Some([0x33; 36]), "127.0.0.1", 0, 6_000);

        let on_disk = ZeroFeeSequencer::load_snapshot(&path, test_cfg())
            .expect("snapshot on disk must be loadable after post-rename fsync failure");
        let disk_has = on_disk.receipt(&digest).is_some();
        assert_eq!(
            seq.receipt(&digest).is_some(),
            disk_has,
            "memory/disk split-brain: in-memory receipt presence must match disk"
        );
        if let Err(e) = &result {
            assert!(
                !e.contains("rolled back") || !disk_has,
                "caller was told the submit rolled back but disk committed it: {e}"
            );
        }
        assert!(
            result.is_ok(),
            "committed submit must issue its receipt (disk already holds it): {result:?}"
        );
        assert!(
            seq.poisoned_reason().is_some(),
            "sequencer must fail closed after a post-rename fsync failure"
        );
        assert!(seq.status().poisoned);
        assert!(
            seq.fund_sponsor_pot(1).is_err(),
            "poisoned sequencer must reject further mutations"
        );
        let _ = std::fs::remove_file(&path);
    }

    // B-1 (settlement): the same post-rename failure during settlement
    // must not tell the admin "rolled back" (withholding the anchor tx)
    // while disk already claims the batch settled on Bitcoin.
    #[test]
    fn post_rename_fsync_failure_on_settlement_must_not_split_memory_and_disk() {
        let mut seq = ZeroFeeSequencer::new(test_cfg()).unwrap();
        seq.fund_sponsor_pot(5_000).unwrap();
        let (wire_bytes, digest) = shield_fixture(&mut seq, [0x44; 36]);
        let path = fresh_state_path("b1_settle");
        seq.set_state_path(Some(path.clone()));
        seq.submit_zero_fee(&wire_bytes, Some([0x44; 36]), "127.0.0.1", 0, 6_100)
            .unwrap();
        seq.fail_dir_fsync_after_rename = true;

        let sponsor_utxo = OutPoint::from_display_hex(&"bb".repeat(32), 0).unwrap();
        let result = seq.settle_batch(
            &crate::aggregator::Plonky3IndividualBackend,
            sponsor_utxo,
            50_000,
            vec![0x51, 0x20, 0x01],
            500,
            6_110,
        );

        let on_disk = ZeroFeeSequencer::load_snapshot(&path, test_cfg())
            .expect("snapshot on disk must be loadable after post-rename fsync failure");
        let disk_settled = matches!(
            on_disk.receipt(&digest).map(|r| &r.status),
            Some(ReceiptStatus::SettledOnBitcoin { .. })
        );
        let mem_settled = matches!(
            seq.receipt(&digest).map(|r| &r.status),
            Some(ReceiptStatus::SettledOnBitcoin { .. })
        );
        assert_eq!(
            mem_settled, disk_settled,
            "memory/disk split-brain on settlement status"
        );
        assert_eq!(
            seq.status().pending_count,
            on_disk.status().pending_count,
            "memory/disk split-brain on pending count"
        );
        assert_eq!(
            seq.status().sponsor_pot_sats,
            on_disk.status().sponsor_pot_sats,
            "memory/disk split-brain on sponsor pot"
        );
        if let Err(e) = &result {
            assert!(
                !e.contains("rolled back") || !disk_settled,
                "admin was told settlement rolled back but disk claims settled: {e}"
            );
        }
        assert!(
            result.is_ok(),
            "committed settlement must hand out the anchor tx, not strand it: {result:?}"
        );
        assert!(
            seq.poisoned_reason().is_some(),
            "sequencer must fail closed after a post-rename fsync failure"
        );
        let _ = std::fs::remove_file(&path);
    }

    // B-2: when the atomic rename fails (state path is an existing
    // directory), the fully-written temp snapshot must be unlinked, or
    // load_snapshot_or_new resurrects a submit the caller was told had
    // rolled back.
    #[test]
    fn failed_rename_must_not_leak_tmp_that_resurrects_rolled_back_submit() {
        let mut seq = ZeroFeeSequencer::new(test_cfg()).unwrap();
        let (wire_bytes, digest) = shield_fixture(&mut seq, [0x55; 36]);
        let path = fresh_state_path("b2_resurrect");
        // Renaming a file onto an existing directory fails on Unix and
        // Windows, after the temp snapshot is fully written + fsynced.
        std::fs::create_dir_all(&path).unwrap();
        seq.set_state_path(Some(path.clone()));

        let err = seq
            .submit_zero_fee(&wire_bytes, Some([0x55; 36]), "127.0.0.1", 0, 6_200)
            .unwrap_err();
        assert!(err.contains("failed to persist accepted submit"), "{err}");
        assert!(seq.receipt(&digest).is_none(), "submit must roll back");
        assert!(
            seq.poisoned_reason().is_none(),
            "a pre-commit persistence failure must stay recoverable, not poison"
        );

        let tmp = snapshot_tmp_path(&path);
        assert!(
            !tmp.exists(),
            "failed save leaked temp snapshot {}",
            tmp.display()
        );

        std::fs::remove_dir_all(&path).unwrap();
        let booted = ZeroFeeSequencer::load_snapshot_or_new(&path, test_cfg()).unwrap();
        assert!(
            booted.receipt(&digest).is_none(),
            "rolled-back submit was resurrected from leaked temp snapshot"
        );
        assert_eq!(booted.status().pending_count, 0);
        let _ = std::fs::remove_file(&tmp);
    }

    // B-2 (Unix): when the state path cannot even be stat'ed (parent
    // directory without search permission), boot must fail closed
    // instead of silently starting an empty sequencer over live state.
    #[cfg(unix)]
    #[test]
    fn load_snapshot_or_new_fails_closed_when_state_path_unstatable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "mastercoin_batcher_unit_b2_stat_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("snap.bin");
        let mut seq = ZeroFeeSequencer::new(test_cfg()).unwrap();
        seq.fund_sponsor_pot(4_242).unwrap();
        seq.save_snapshot_atomic(&path).unwrap();
        drop(seq);

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let result = ZeroFeeSequencer::load_snapshot_or_new(&path, test_cfg());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = match result {
            Ok(_) => panic!("unstatable state path must fail closed, not boot empty"),
            Err(e) => e,
        };
        assert!(err.contains("state file"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // B-1 (Unix, real filesystem path): with an execute-only parent
    // directory (0o300), opening the directory for fsync fails. That
    // must happen BEFORE the rename commits the new snapshot, so a
    // rolled-back submit leaves memory and disk in agreement.
    #[cfg(unix)]
    #[test]
    fn unix_unopenable_dir_fails_submit_before_rename_commit() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "mastercoin_batcher_unit_b1_dir_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("snap.bin");

        let mut seq = ZeroFeeSequencer::new(test_cfg()).unwrap();
        let (wire_bytes, digest) = shield_fixture(&mut seq, [0x66; 36]);
        seq.set_state_path(Some(path.clone()));
        seq.save_snapshot_atomic(&path).unwrap();

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
        let result = seq.submit_zero_fee(&wire_bytes, Some([0x66; 36]), "127.0.0.1", 0, 6_300);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let on_disk = ZeroFeeSequencer::load_snapshot(&path, test_cfg()).unwrap();
        assert_eq!(
            seq.receipt(&digest).is_some(),
            on_disk.receipt(&digest).is_some(),
            "memory/disk split-brain with unopenable snapshot dir: result={result:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // NB-4: the tx counter rollback must restore the exact backup, not
    // `saturating_sub(1)` (wrong at `u64::MAX` after `saturating_add(1)`).
    #[test]
    fn persistence_failure_restores_total_zero_fee_txs_exactly() {
        let mut seq = ZeroFeeSequencer::new(test_cfg()).unwrap();
        let (wire_bytes, _digest) = shield_fixture(&mut seq, [0x77; 36]);
        seq.total_zero_fee_txs = u64::MAX;
        let (bad_path, blocker) = bad_state_path("total_blocker");
        seq.set_state_path(Some(bad_path));

        let err = seq
            .submit_zero_fee(&wire_bytes, Some([0x77; 36]), "127.0.0.1", 0, 6_400)
            .unwrap_err();
        assert!(err.contains("failed to persist accepted submit"), "{err}");
        assert_eq!(seq.status().total_zero_fee_txs, u64::MAX);
        let _ = std::fs::remove_file(&blocker);
    }

    #[test]
    fn settled_batch_and_unsigned_anchor_survive_reload() {
        let mut seq = ZeroFeeSequencer::new(test_cfg()).unwrap();
        seq.fund_sponsor_pot(5_000).unwrap();
        let (wire_bytes, digest) = shield_fixture(&mut seq, [0x88; 36]);
        let path = fresh_state_path("settled_reload");
        seq.set_state_path(Some(path.clone()));
        seq.submit_zero_fee(&wire_bytes, Some([0x88; 36]), "127.0.0.1", 0, 7_000)
            .unwrap();
        let sponsor_utxo = OutPoint::from_display_hex(&"cc".repeat(32), 1).unwrap();
        let settled = seq
            .settle_batch(
                &crate::aggregator::Plonky3IndividualBackend,
                sponsor_utxo,
                50_000,
                vec![0x51, 0x20, 0x01],
                500,
                7_010,
            )
            .unwrap();
        let anchor_bytes = settled.anchor_tx.unsigned_tx_bytes.clone();
        let anchor_txid = settled.anchor_tx.anchor_txid_hex.clone();
        assert!(!anchor_bytes.is_empty());
        drop(seq);

        let reloaded = ZeroFeeSequencer::load_snapshot(&path, test_cfg()).unwrap();
        assert!(matches!(
            reloaded.receipt(&digest).map(|r| &r.status),
            Some(ReceiptStatus::SettledOnBitcoin { batch_id: 1, .. })
        ));
        let recovered = reloaded
            .settled_batch(1)
            .expect("settled batch must survive reload so its anchor can be recovered");
        assert_eq!(recovered.anchor_tx.unsigned_tx_bytes, anchor_bytes);
        assert_eq!(recovered.anchor_tx.anchor_txid_hex, anchor_txid);
        assert_eq!(recovered.batch_id, 1);
        let _ = std::fs::remove_file(&path);
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> usize {
        haystack
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("needle in snapshot")
    }

    /// Rewrite snapshot body with a fresh checksum, so only semantic
    /// validation (not the checksum) can refuse the mutated snapshot.
    fn rewrite_snapshot(path: &Path, orig: &[u8], mutate: impl Fn(&mut Vec<u8>)) {
        let mut body = orig[..orig.len() - 32].to_vec();
        mutate(&mut body);
        let sum = sha256(&body);
        body.extend_from_slice(&sum);
        std::fs::write(path, body).unwrap();
    }

    fn settled_section_len(batch: &SettledBatch) -> usize {
        4 + 8
            + 8
            + 8
            + 4
            + batch.backend_name.len()
            + 32
            + 32
            + 4
            + batch.aggregate_proof_bytes.len()
            + 8
            + 8
            + 32
            + 32
            + 4
            + batch.anchor_tx.op_return_script.len()
            + 8
            + 8
            + 4
            + batch.anchor_tx.unsigned_tx_bytes.len()
            + 4
            + batch.anchor_tx.anchor_txid_hex.len()
    }

    fn settled_snapshot(name: &str) -> (PathBuf, Vec<u8>, SettledBatch, [u8; 32], usize) {
        let mut seq = ZeroFeeSequencer::new(test_cfg()).unwrap();
        seq.fund_sponsor_pot(5_000).unwrap();
        let (wire_bytes, digest) = shield_fixture(&mut seq, [0x99; 36]);
        let path = fresh_state_path(name);
        seq.set_state_path(Some(path.clone()));
        seq.submit_zero_fee(&wire_bytes, Some([0x99; 36]), "127.0.0.1", 0, 7_100)
            .unwrap();
        let settled = seq
            .settle_batch(
                &crate::aggregator::Plonky3IndividualBackend,
                OutPoint::from_display_hex(&"dd".repeat(32), 0).unwrap(),
                50_000,
                vec![0x51, 0x20, 0x01],
                500,
                7_110,
            )
            .unwrap();
        let v5_trailer_len = 1 + 4 + 4 + seq.sequencer_nullifiers.len() * 64 + 4;
        drop(seq);
        let orig = std::fs::read(&path).unwrap();
        (path, orig, settled, digest, v5_trailer_len)
    }

    #[test]
    fn malformed_settled_batch_entries_are_refused_on_load() {
        let (path, orig, settled, _digest, v5_trailer_len) = settled_snapshot("malformed_settled");
        assert_eq!(orig[4], SNAPSHOT_VERSION, "new snapshots must be v5");

        // Tampered anchor txid (valid checksum): txid recomputation and
        // receipt consistency must fail closed with no partial state.
        let txid = settled.anchor_tx.anchor_txid_hex.clone();
        rewrite_snapshot(&path, &orig, |body| {
            // Last occurrence is the settled-batch copy (receipt has its own).
            let at = body
                .windows(txid.len())
                .rposition(|w| w == txid.as_bytes())
                .expect("txid in snapshot");
            body[at] = if body[at] == b'0' { b'1' } else { b'0' };
        });
        let err = match ZeroFeeSequencer::load_snapshot(&path, test_cfg()) {
            Ok(_) => panic!("tampered anchor txid must be refused"),
            Err(e) => e,
        };
        assert!(err.contains("anchor"), "{err}");

        // Unknown backend name (valid checksum) must fail closed.
        rewrite_snapshot(&path, &orig, |body| {
            let at = find_subslice(body, b"plonky3-individual-v1");
            body[at] = b'X';
        });
        let err = match ZeroFeeSequencer::load_snapshot(&path, test_cfg()) {
            Ok(_) => panic!("unknown backend must be refused"),
            Err(e) => e,
        };
        assert!(err.contains("backend"), "{err}");

        // Settled-batch count above the retention cap must fail closed.
        let section_len = settled_section_len(&settled);
        rewrite_snapshot(&path, &orig, |body| {
            let count_at = body.len() - v5_trailer_len - section_len;
            body[count_at..count_at + 4]
                .copy_from_slice(&((MAX_SETTLED_BATCH_HISTORY as u32 + 1).to_le_bytes()));
        });
        let err = match ZeroFeeSequencer::load_snapshot(&path, test_cfg()) {
            Ok(_) => panic!("over-cap settled batch count must be refused"),
            Err(e) => e,
        };
        assert!(err.contains("exceed cap"), "{err}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn v3_snapshot_loads_without_inventing_settled_anchor() {
        let (path, orig, settled, digest, v5_trailer_len) = settled_snapshot("v3_compat");
        let section_len = settled_section_len(&settled);
        // Verify v4 backward compatibility (drop only the v5 L1 reconciliation trailer).
        rewrite_snapshot(&path, &orig, |body| {
            body.truncate(body.len() - v5_trailer_len);
            body[4] = SNAPSHOT_VERSION_V4;
        });
        let reloaded_v4 = ZeroFeeSequencer::load_snapshot(&path, test_cfg())
            .expect("v4 snapshots must still load");
        assert!(reloaded_v4.settled_batch(1).is_some());
        assert_eq!(reloaded_v4.status().l1_reconciled_height, None);

        // Downgrade to v3 by dropping both the v4 settled-batches section and v5 trailer.
        rewrite_snapshot(&path, &orig, |body| {
            body.truncate(body.len() - v5_trailer_len - section_len);
            body[4] = SNAPSHOT_VERSION_V3;
        });
        let reloaded = ZeroFeeSequencer::load_snapshot(&path, test_cfg())
            .expect("v3 snapshots must still load");
        assert!(matches!(
            reloaded.receipt(&digest).map(|r| &r.status),
            Some(ReceiptStatus::SettledOnBitcoin { batch_id: 1, .. })
        ));
        assert!(
            reloaded.settled_batch(1).is_none(),
            "v3 never stored an anchor; none may be invented"
        );
        assert_eq!(reloaded.status().settled_batches, 0);
        let _ = std::fs::remove_file(&path);
    }
}
