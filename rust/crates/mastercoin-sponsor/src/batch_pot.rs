//! Crowdfunded Batch Fee Threshold + Express Top-Up Engine (issue #381).
//!
//! Coordinates patient batch participants and urgent express senders sharing a single
//! L1 Mastercoin batch settlement anchor without touching consensus rules:
//!
//! - Every queued transfer commits `committed_tip_sats >= effective_floor_sats`, where
//!   `effective_floor_sats = max(min_marginal_floor_sats, ceil(target_l1_fee_sats / max_batch_size))`
//!   so spam cannot fill a batch for free while patient users pay only their exact committed tip.
//! - Candidate transfers are selected highest-tip-first (FIFO tie-break, then `intent_id`).
//!   When a batch has spare capacity, low-tip transfers ride along in empty seats and expand the
//!   anonymity set; under congestion, higher-tip transfers take priority.
//! - When `sum(top max_batch_size tips) >= target_l1_fee_sats`, the batch auto-flushes with a
//!   deterministic SHA-256 `batch_root` commitment.
//! - An urgent sender can call `enqueue_express` with a `max_tip_sats` cap: the engine calculates
//!   the exact shortfall needed to flush immediately (accounting for `N`-slot displacement when the
//!   queue is at or above `max_batch_size`), charges only the required top-up (never overcharging
//!   the caller's ceiling), and flushes the whole batch at once.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::policy::SponsorPolicy;

/// Domain separation prefix for deterministic SHA-256 `batch_root` commitments.
pub const BATCH_ROOT_DOMAIN: &[u8] = b"mastercoin:batch_pot:v1\0";

/// Default L1 anchor fee target in satoshis (~200 vB anchor at 10 sat/vB).
pub const DEFAULT_TARGET_L1_FEE_SATS: u64 = 2_000;

/// Default maximum transfers settled per L1 batch anchor.
pub const DEFAULT_MAX_BATCH_SIZE: usize = 256;

/// Hard upper bound on `max_batch_size` to bound per-flush CPU/memory.
pub const MAX_ALLOWED_BATCH_SIZE: usize = 2_048;

/// Default minimum marginal anti-spam floor per queued transfer in satoshis.
pub const DEFAULT_MIN_MARGINAL_FLOOR_SATS: u64 = 1;

/// Default bounded waiting queue capacity across all senders.
pub const DEFAULT_MAX_QUEUE_SIZE: usize = 4_096;

/// Hard upper bound on total waiting queue entries.
pub const MAX_ALLOWED_QUEUE_SIZE: usize = 16_384;

/// Default maximum concurrent waiting transfers per `sender_id`.
pub const DEFAULT_MAX_PER_SENDER_QUEUED: usize = 16;

/// Default TTL in seconds for an unflushed queued transfer.
pub const DEFAULT_ENTRY_TTL_SECS: u64 = 3_600;

/// Maximum tip in satoshis accepted for a single queued or express transfer (0.1 BTC).
/// Guarantees `MAX_ALLOWED_BATCH_SIZE * MAX_BATCH_TIP_SATS` stays far below `u64::MAX`.
pub const MAX_BATCH_TIP_SATS: u64 = 10_000_000;

/// Maximum length in bytes of a `sender_id` identifier.
pub const MAX_SENDER_ID_LEN: usize = 128;

/// Maximum recently flushed `intent_id`s retained in the replay guard.
pub const MAX_FLUSHED_HISTORY: usize = 16_384;

/// Estimated virtual size of a single L1 batch anchor transaction when syncing from `SponsorPolicy`.
const DEFAULT_ANCHOR_VBYTES: u64 = 200;

/// Minimum L1 fee target in satoshis when derived from `SponsorPolicy`.
const MIN_DERIVED_TARGET_FEE_SATS: u64 = 154;

fn ceil_div_u64(num: u64, den: u64) -> u64 {
    if den == 0 {
        return u64::MAX;
    }
    num.div_ceil(den)
}

fn validate_hex32(raw: &str, field: &str) -> Result<String, BatchPotError> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BatchPotError::InvalidInput(format!(
            "{} must be exactly 64 hex characters",
            field
        )));
    }
    Ok(raw.to_ascii_lowercase())
}

fn validate_sender_id(raw: &str) -> Result<String, BatchPotError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BatchPotError::InvalidInput(
            "sender_id must be non-empty".to_string(),
        ));
    }
    if trimmed.len() > MAX_SENDER_ID_LEN {
        return Err(BatchPotError::InvalidInput(format!(
            "sender_id exceeds {} bytes",
            MAX_SENDER_ID_LEN
        )));
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(BatchPotError::InvalidInput(
            "sender_id must contain only printable non-whitespace ASCII characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Configuration for a `BatchFeePot` instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchPotPolicy {
    /// Target L1 miner fee (in satoshis) required to flush a batch anchor transaction.
    pub target_l1_fee_sats: u64,
    /// Maximum number of transfers included in a single flushed batch.
    pub max_batch_size: usize,
    /// Minimum per-transfer marginal anti-spam floor (in satoshis).
    pub min_marginal_floor_sats: u64,
    /// Maximum total transfers held in the waiting queue before strict-higher-tip eviction applies.
    pub max_queue_size: usize,
    /// Maximum concurrent queued transfers per `sender_id`.
    pub max_per_sender_queued: usize,
    /// Lifetime (in seconds) of an unflushed queued transfer before expiration.
    pub entry_ttl_secs: u64,
}

impl Default for BatchPotPolicy {
    fn default() -> Self {
        Self {
            target_l1_fee_sats: DEFAULT_TARGET_L1_FEE_SATS,
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            min_marginal_floor_sats: DEFAULT_MIN_MARGINAL_FLOOR_SATS,
            max_queue_size: DEFAULT_MAX_QUEUE_SIZE,
            max_per_sender_queued: DEFAULT_MAX_PER_SENDER_QUEUED,
            entry_ttl_secs: DEFAULT_ENTRY_TTL_SECS,
        }
    }
}

impl BatchPotPolicy {
    /// Build a default batch-pot policy calibrated to a `SponsorPolicy`'s fee rate.
    pub fn from_sponsor_policy(policy: &SponsorPolicy) -> Self {
        let target = policy
            .fee_rate_sat_vb
            .saturating_mul(DEFAULT_ANCHOR_VBYTES)
            .clamp(MIN_DERIVED_TARGET_FEE_SATS, MAX_BATCH_TIP_SATS);
        Self {
            target_l1_fee_sats: target,
            ..Self::default()
        }
    }

    /// Validate all policy invariants.
    pub fn validate(&self) -> Result<(), String> {
        if self.target_l1_fee_sats == 0 || self.target_l1_fee_sats > MAX_BATCH_TIP_SATS {
            return Err(format!(
                "target_l1_fee_sats must be in 1..={}",
                MAX_BATCH_TIP_SATS
            ));
        }
        if self.max_batch_size == 0 || self.max_batch_size > MAX_ALLOWED_BATCH_SIZE {
            return Err(format!(
                "max_batch_size must be in 1..={}",
                MAX_ALLOWED_BATCH_SIZE
            ));
        }
        if self.min_marginal_floor_sats == 0 || self.min_marginal_floor_sats > MAX_BATCH_TIP_SATS {
            return Err(format!(
                "min_marginal_floor_sats must be in 1..={}",
                MAX_BATCH_TIP_SATS
            ));
        }
        if self.max_queue_size < self.max_batch_size
            || self.max_queue_size > MAX_ALLOWED_QUEUE_SIZE
        {
            return Err(format!(
                "max_queue_size must be in {}..={}",
                self.max_batch_size, MAX_ALLOWED_QUEUE_SIZE
            ));
        }
        if self.max_per_sender_queued == 0 || self.max_per_sender_queued > self.max_queue_size {
            return Err(format!(
                "max_per_sender_queued must be in 1..={}",
                self.max_queue_size
            ));
        }
        if self.entry_ttl_secs == 0 {
            return Err("entry_ttl_secs must be >= 1".to_string());
        }
        Ok(())
    }

    /// Effective anti-spam floor per transfer:
    /// `max(min_marginal_floor_sats, ceil(target_l1_fee_sats / max_batch_size))`.
    pub fn effective_floor_sats(&self) -> u64 {
        let amortized = ceil_div_u64(self.target_l1_fee_sats, self.max_batch_size as u64);
        self.min_marginal_floor_sats
            .max(amortized)
            .min(MAX_BATCH_TIP_SATS)
    }
}

/// Request to enqueue a patient transfer with an exact committed tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchEnqueueRequest {
    pub intent_id: String,
    pub sender_id: String,
    pub payload_commitment: String,
    pub committed_tip_sats: u64,
}

/// Request to flush immediately as an express sender up to `max_tip_sats`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchExpressRequest {
    pub intent_id: String,
    pub sender_id: String,
    pub payload_commitment: String,
    pub max_tip_sats: u64,
}

/// Single queued or settled transfer participating in the batch fee pot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedTransfer {
    pub intent_id: String,
    pub sender_id: String,
    pub payload_commitment: String,
    pub committed_tip_sats: u64,
    pub enqueued_at_unix: u64,
    pub expires_at_unix: u64,
    pub is_express: bool,
}

/// Live observable state of the batch fee pot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchPotSnapshot {
    pub next_batch_seq: u64,
    pub target_l1_fee_sats: u64,
    pub effective_floor_sats: u64,
    pub max_batch_size: usize,
    pub queued_count: usize,
    pub candidate_count: usize,
    pub accumulated_tip_sats: u64,
    pub shortfall_sats: u64,
    pub express_required_tip_sats: u64,
    pub ready_to_flush: bool,
    pub total_batches_flushed: u64,
    pub total_transfers_flushed: u64,
    pub total_tips_collected_sats: u64,
}

/// Deterministic settlement plan emitted whenever the batch pot reaches `target_l1_fee_sats`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchFlushPlan {
    pub batch_seq: u64,
    pub batch_root: String,
    pub flushed_at_unix: u64,
    pub target_l1_fee_sats: u64,
    pub total_tip_sats: u64,
    pub surplus_sats: u64,
    pub triggered_by_express: bool,
    pub entries: Vec<QueuedTransfer>,
}

/// Outcome returned by `BatchFeePot::enqueue` and `BatchFeePot::enqueue_express`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchEnqueueOutcome {
    Queued {
        entry: QueuedTransfer,
        snapshot: BatchPotSnapshot,
    },
    Flushed {
        entry: QueuedTransfer,
        plan: BatchFlushPlan,
        snapshot: BatchPotSnapshot,
    },
}

/// Structured errors returned by `BatchFeePot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchPotError {
    InvalidInput(String),
    TipBelowFloor { committed: u64, floor: u64 },
    TipExceedsMax { tip: u64, max: u64 },
    ExpressBudgetInsufficient { max_tip_sats: u64, required_tip_sats: u64 },
    DuplicateIntent(String),
    AlreadyFlushed(String),
    SenderQueueLimit { sender_id: String, limit: usize },
    QueueFull { min_eviction_tip_sats: u64 },
    NotFound(String),
    UnauthorizedCancel(String),
}

impl BatchPotError {
    /// Suggested HTTP status code for JSON API responses.
    pub fn http_status(&self) -> u16 {
        match self {
            BatchPotError::InvalidInput(_) => 400,
            BatchPotError::NotFound(_) => 404,
            BatchPotError::UnauthorizedCancel(_) => 403,
            BatchPotError::DuplicateIntent(_) | BatchPotError::AlreadyFlushed(_) => 409,
            BatchPotError::TipBelowFloor { .. }
            | BatchPotError::TipExceedsMax { .. }
            | BatchPotError::ExpressBudgetInsufficient { .. }
            | BatchPotError::SenderQueueLimit { .. }
            | BatchPotError::QueueFull { .. } => 422,
        }
    }
}

impl fmt::Display for BatchPotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BatchPotError::InvalidInput(msg) => f.write_str(msg),
            BatchPotError::TipBelowFloor { committed, floor } => write!(
                f,
                "committed_tip_sats ({}) is below effective anti-spam floor ({})",
                committed, floor
            ),
            BatchPotError::TipExceedsMax { tip, max } => write!(
                f,
                "tip ({}) exceeds maximum allowed single-transfer tip ({})",
                tip, max
            ),
            BatchPotError::ExpressBudgetInsufficient {
                max_tip_sats,
                required_tip_sats,
            } => write!(
                f,
                "express max_tip_sats ({}) is below required top-up ({}) to flush now",
                max_tip_sats, required_tip_sats
            ),
            BatchPotError::DuplicateIntent(id) => {
                write!(f, "intent_id '{}' is already queued", id)
            }
            BatchPotError::AlreadyFlushed(id) => {
                write!(f, "intent_id '{}' was already settled in a flushed batch", id)
            }
            BatchPotError::SenderQueueLimit { sender_id, limit } => write!(
                f,
                "sender '{}' reached max concurrent queued transfers ({})",
                sender_id, limit
            ),
            BatchPotError::QueueFull {
                min_eviction_tip_sats,
            } => write!(
                f,
                "batch queue is full; commit at least {} sats to evict the lowest-tip entry",
                min_eviction_tip_sats
            ),
            BatchPotError::NotFound(id) => write!(f, "queued intent_id '{}' not found", id),
            BatchPotError::UnauthorizedCancel(id) => write!(
                f,
                "sender_id does not own queued intent_id '{}'",
                id
            ),
        }
    }
}

/// Highest-priority first: highest tip, earliest enqueue timestamp, lexicographically smallest intent_id.
fn cmp_priority(a: &QueuedTransfer, b: &QueuedTransfer) -> Ordering {
    b.committed_tip_sats
        .cmp(&a.committed_tip_sats)
        .then_with(|| a.enqueued_at_unix.cmp(&b.enqueued_at_unix))
        .then_with(|| a.intent_id.cmp(&b.intent_id))
}

/// Deterministic order-independent SHA-256 commitment over a flushed batch.
pub fn compute_batch_root(batch_seq: u64, entries: &[QueuedTransfer]) -> String {
    let mut pairs: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(entries.len());
    for e in entries {
        let mut commit = [0u8; 32];
        let mut intent = [0u8; 32];
        if let Ok(c) = hex::decode(&e.payload_commitment) {
            if c.len() == 32 {
                commit.copy_from_slice(&c);
            }
        }
        if let Ok(i) = hex::decode(&e.intent_id) {
            if i.len() == 32 {
                intent.copy_from_slice(&i);
            }
        }
        pairs.push((commit, intent));
    }
    pairs.sort_unstable();

    let mut preimage = Vec::with_capacity(BATCH_ROOT_DOMAIN.len() + 8 + 4 + pairs.len() * 64);
    preimage.extend_from_slice(BATCH_ROOT_DOMAIN);
    preimage.extend_from_slice(&batch_seq.to_be_bytes());
    preimage.extend_from_slice(&(pairs.len() as u32).to_be_bytes());
    for (commit, intent) in &pairs {
        preimage.extend_from_slice(commit);
        preimage.extend_from_slice(intent);
    }
    hex::encode(&sha256(&preimage))
}

/// Stateful crowdfunded batch fee pot and express top-up coordinator.
#[derive(Debug)]
pub struct BatchFeePot {
    policy: BatchPotPolicy,
    entries: HashMap<String, QueuedTransfer>,
    sender_counts: HashMap<String, usize>,
    flushed_set: HashSet<String>,
    flushed_order: VecDeque<String>,
    next_batch_seq: u64,
    total_batches_flushed: u64,
    total_transfers_flushed: u64,
    total_tips_collected_sats: u64,
}

impl BatchFeePot {
    pub fn new(policy: BatchPotPolicy) -> Result<Self, String> {
        policy.validate()?;
        Ok(Self {
            policy,
            entries: HashMap::new(),
            sender_counts: HashMap::new(),
            flushed_set: HashSet::new(),
            flushed_order: VecDeque::new(),
            next_batch_seq: 1,
            total_batches_flushed: 0,
            total_transfers_flushed: 0,
            total_tips_collected_sats: 0,
        })
    }

    pub fn policy(&self) -> &BatchPotPolicy {
        &self.policy
    }

    /// Update the L1 fee target dynamically (for example when Bitcoin mempool fee rates move).
    /// Does not retroactively evict already-queued transfers, and returns a flush plan if the
    /// lowered target makes the existing pot immediately ready to flush.
    pub fn update_target_l1_fee(
        &mut self,
        new_target_l1_fee_sats: u64,
        now_unix: u64,
    ) -> Result<Option<BatchFlushPlan>, BatchPotError> {
        if new_target_l1_fee_sats == 0 || new_target_l1_fee_sats > MAX_BATCH_TIP_SATS {
            return Err(BatchPotError::InvalidInput(format!(
                "target_l1_fee_sats must be in 1..={}",
                MAX_BATCH_TIP_SATS
            )));
        }
        self.policy.target_l1_fee_sats = new_target_l1_fee_sats;
        Ok(self.try_flush(now_unix))
    }

    /// Remove all expired queued entries (`expires_at_unix <= now_unix`) and return how many expired.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let expired: Vec<(String, String)> = self
            .entries
            .values()
            .filter(|e| now_unix >= e.expires_at_unix)
            .map(|e| (e.intent_id.clone(), e.sender_id.clone()))
            .collect();
        for (intent_id, sender_id) in &expired {
            self.entries.remove(intent_id);
            self.decrement_sender(sender_id);
        }
        expired.len()
    }

    /// Return a live snapshot of pot fullness, shortfall, and exact express top-up required.
    pub fn snapshot(&mut self, now_unix: u64) -> BatchPotSnapshot {
        self.prune_expired(now_unix);
        self.snapshot_no_prune()
    }

    /// Enqueue a patient transfer with an exact committed tip. If the pot reaches
    /// `target_l1_fee_sats`, flushes the top `max_batch_size` transfers immediately.
    pub fn enqueue(
        &mut self,
        req: &BatchEnqueueRequest,
        now_unix: u64,
    ) -> Result<BatchEnqueueOutcome, BatchPotError> {
        self.prune_expired(now_unix);

        let intent_id = validate_hex32(&req.intent_id, "intent_id")?;
        let sender_id = validate_sender_id(&req.sender_id)?;
        let payload_commitment = validate_hex32(&req.payload_commitment, "payload_commitment")?;

        let floor = self.policy.effective_floor_sats();
        if req.committed_tip_sats < floor {
            return Err(BatchPotError::TipBelowFloor {
                committed: req.committed_tip_sats,
                floor,
            });
        }
        if req.committed_tip_sats > MAX_BATCH_TIP_SATS {
            return Err(BatchPotError::TipExceedsMax {
                tip: req.committed_tip_sats,
                max: MAX_BATCH_TIP_SATS,
            });
        }
        if self.entries.contains_key(&intent_id) {
            return Err(BatchPotError::DuplicateIntent(intent_id));
        }
        if self.flushed_set.contains(&intent_id) {
            return Err(BatchPotError::AlreadyFlushed(intent_id));
        }

        let current_sender_count = self.sender_counts.get(&sender_id).copied().unwrap_or(0);
        if current_sender_count >= self.policy.max_per_sender_queued {
            return Err(BatchPotError::SenderQueueLimit {
                sender_id,
                limit: self.policy.max_per_sender_queued,
            });
        }

        if self.entries.len() >= self.policy.max_queue_size {
            let worst = self
                .entries
                .values()
                .max_by(|a, b| cmp_priority(a, b))
                .cloned();
            if let Some(victim) = worst {
                if req.committed_tip_sats <= victim.committed_tip_sats {
                    return Err(BatchPotError::QueueFull {
                        min_eviction_tip_sats: victim.committed_tip_sats.saturating_add(1),
                    });
                }
                self.entries.remove(&victim.intent_id);
                self.decrement_sender(&victim.sender_id);
            }
        }

        let entry = QueuedTransfer {
            intent_id: intent_id.clone(),
            sender_id: sender_id.clone(),
            payload_commitment,
            committed_tip_sats: req.committed_tip_sats,
            enqueued_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(self.policy.entry_ttl_secs),
            is_express: false,
        };
        self.entries.insert(intent_id, entry.clone());
        *self.sender_counts.entry(sender_id).or_insert(0) += 1;

        if let Some(plan) = self.try_flush_inner(now_unix, false) {
            let snap = self.snapshot_no_prune();
            Ok(BatchEnqueueOutcome::Flushed {
                entry,
                plan,
                snapshot: snap,
            })
        } else {
            let snap = self.snapshot_no_prune();
            Ok(BatchEnqueueOutcome::Queued {
                entry,
                snapshot: snap,
            })
        }
    }

    /// Enqueue an express transfer that pays ONLY the exact shortfall needed to flush right now
    /// (clamped from below by `effective_floor_sats`, and accounting for `N`-slot displacement
    /// when `queued_count >= max_batch_size`), capped by `req.max_tip_sats`.
    pub fn enqueue_express(
        &mut self,
        req: &BatchExpressRequest,
        now_unix: u64,
    ) -> Result<BatchEnqueueOutcome, BatchPotError> {
        self.prune_expired(now_unix);

        let intent_id = validate_hex32(&req.intent_id, "intent_id")?;
        let sender_id = validate_sender_id(&req.sender_id)?;
        let payload_commitment = validate_hex32(&req.payload_commitment, "payload_commitment")?;

        if req.max_tip_sats > MAX_BATCH_TIP_SATS {
            return Err(BatchPotError::TipExceedsMax {
                tip: req.max_tip_sats,
                max: MAX_BATCH_TIP_SATS,
            });
        }
        if self.entries.contains_key(&intent_id) {
            return Err(BatchPotError::DuplicateIntent(intent_id));
        }
        if self.flushed_set.contains(&intent_id) {
            return Err(BatchPotError::AlreadyFlushed(intent_id));
        }

        let required = self.compute_express_required_tip_sats();
        if required > MAX_BATCH_TIP_SATS {
            return Err(BatchPotError::TipExceedsMax {
                tip: required,
                max: MAX_BATCH_TIP_SATS,
            });
        }
        if req.max_tip_sats < required {
            return Err(BatchPotError::ExpressBudgetInsufficient {
                max_tip_sats: req.max_tip_sats,
                required_tip_sats: required,
            });
        }

        let entry = QueuedTransfer {
            intent_id: intent_id.clone(),
            sender_id: sender_id.clone(),
            payload_commitment,
            committed_tip_sats: required,
            enqueued_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(self.policy.entry_ttl_secs),
            is_express: true,
        };

        // Select up to (max_batch_size - 1) top existing transfers to ride along with the express sender.
        let mut sorted = self.sorted_entries();
        let companion_slots = self.policy.max_batch_size.saturating_sub(1);
        sorted.truncate(companion_slots);

        let mut batch_entries = Vec::with_capacity(sorted.len() + 1);
        batch_entries.push(entry.clone());
        for c in sorted {
            self.entries.remove(&c.intent_id);
            self.decrement_sender(&c.sender_id);
            batch_entries.push(c);
        }
        batch_entries.sort_by(cmp_priority);

        let plan = self.finalize_batch_plan(batch_entries, now_unix, true);
        let snap = self.snapshot_no_prune();
        Ok(BatchEnqueueOutcome::Flushed {
            entry,
            plan,
            snapshot: snap,
        })
    }

    /// Cancel an unflushed transfer owned by `sender_id`.
    pub fn cancel(
        &mut self,
        intent_id: &str,
        sender_id: &str,
        now_unix: u64,
    ) -> Result<(QueuedTransfer, BatchPotSnapshot), BatchPotError> {
        self.prune_expired(now_unix);

        let intent_id = validate_hex32(intent_id, "intent_id")?;
        let sender_id = validate_sender_id(sender_id)?;

        match self.entries.get(&intent_id) {
            None => {
                if self.flushed_set.contains(&intent_id) {
                    return Err(BatchPotError::AlreadyFlushed(intent_id));
                }
                return Err(BatchPotError::NotFound(intent_id));
            }
            Some(existing) if existing.sender_id != sender_id => {
                return Err(BatchPotError::UnauthorizedCancel(intent_id));
            }
            Some(_) => {}
        }

        let removed = self.entries.remove(&intent_id).unwrap();
        self.decrement_sender(&removed.sender_id);
        let snap = self.snapshot_no_prune();
        Ok((removed, snap))
    }

    /// Attempt to flush a ready batch if `sum(top max_batch_size) >= target_l1_fee_sats`.
    pub fn try_flush(&mut self, now_unix: u64) -> Option<BatchFlushPlan> {
        self.prune_expired(now_unix);
        self.try_flush_inner(now_unix, false)
    }

    fn try_flush_inner(&mut self, now_unix: u64, triggered_by_express: bool) -> Option<BatchFlushPlan> {
        let mut sorted = self.sorted_entries();
        if sorted.is_empty() {
            return None;
        }
        sorted.truncate(self.policy.max_batch_size);
        let sum: u64 = sorted
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.committed_tip_sats));
        if sum < self.policy.target_l1_fee_sats {
            return None;
        }
        for e in &sorted {
            self.entries.remove(&e.intent_id);
            self.decrement_sender(&e.sender_id);
        }
        Some(self.finalize_batch_plan(sorted, now_unix, triggered_by_express))
    }

    fn finalize_batch_plan(
        &mut self,
        entries: Vec<QueuedTransfer>,
        now_unix: u64,
        triggered_by_express: bool,
    ) -> BatchFlushPlan {
        let batch_seq = self.next_batch_seq;
        self.next_batch_seq = self.next_batch_seq.saturating_add(1);

        let total_tip_sats: u64 = entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.committed_tip_sats));
        let surplus_sats = total_tip_sats.saturating_sub(self.policy.target_l1_fee_sats);
        let batch_root = compute_batch_root(batch_seq, &entries);

        for e in &entries {
            self.record_flushed_intent(e.intent_id.clone());
        }
        self.total_batches_flushed = self.total_batches_flushed.saturating_add(1);
        self.total_transfers_flushed = self
            .total_transfers_flushed
            .saturating_add(entries.len() as u64);
        self.total_tips_collected_sats = self
            .total_tips_collected_sats
            .saturating_add(total_tip_sats);

        BatchFlushPlan {
            batch_seq,
            batch_root,
            flushed_at_unix: now_unix,
            target_l1_fee_sats: self.policy.target_l1_fee_sats,
            total_tip_sats,
            surplus_sats,
            triggered_by_express,
            entries,
        }
    }

    fn record_flushed_intent(&mut self, intent_id: String) {
        if self.flushed_set.insert(intent_id.clone()) {
            self.flushed_order.push_back(intent_id);
            while self.flushed_order.len() > MAX_FLUSHED_HISTORY {
                if let Some(oldest) = self.flushed_order.pop_front() {
                    self.flushed_set.remove(&oldest);
                }
            }
        }
    }

    fn decrement_sender(&mut self, sender_id: &str) {
        if let Some(cnt) = self.sender_counts.get_mut(sender_id) {
            if *cnt <= 1 {
                self.sender_counts.remove(sender_id);
            } else {
                *cnt -= 1;
            }
        }
    }

    fn sorted_entries(&self) -> Vec<QueuedTransfer> {
        let mut list: Vec<QueuedTransfer> = self.entries.values().cloned().collect();
        list.sort_by(cmp_priority);
        list
    }

    fn compute_express_required_tip_sats(&self) -> u64 {
        let floor = self.policy.effective_floor_sats();
        let sorted = self.sorted_entries();
        let companion_slots = self.policy.max_batch_size.saturating_sub(1);
        let pot_top_companions: u64 = sorted
            .iter()
            .take(companion_slots)
            .fold(0u64, |acc, e| acc.saturating_add(e.committed_tip_sats));
        let shortfall = self
            .policy
            .target_l1_fee_sats
            .saturating_sub(pot_top_companions);
        let mut required = floor.max(shortfall);
        // When the queue already has >= max_batch_size entries, guarantee the express sender
        // strictly outranks the displaced N-th entry even if target_l1_fee_sats dropped recently.
        if let Some(displaced) = sorted.get(companion_slots) {
            required = required.max(displaced.committed_tip_sats.saturating_add(1));
        }
        required
    }

    fn snapshot_no_prune(&self) -> BatchPotSnapshot {
        let sorted = self.sorted_entries();
        let candidate_count = sorted.len().min(self.policy.max_batch_size);
        let accumulated_tip_sats: u64 = sorted
            .iter()
            .take(candidate_count)
            .fold(0u64, |acc, e| acc.saturating_add(e.committed_tip_sats));
        let shortfall_sats = self
            .policy
            .target_l1_fee_sats
            .saturating_sub(accumulated_tip_sats);
        let express_required_tip_sats = self.compute_express_required_tip_sats();
        BatchPotSnapshot {
            next_batch_seq: self.next_batch_seq,
            target_l1_fee_sats: self.policy.target_l1_fee_sats,
            effective_floor_sats: self.policy.effective_floor_sats(),
            max_batch_size: self.policy.max_batch_size,
            queued_count: sorted.len(),
            candidate_count,
            accumulated_tip_sats,
            shortfall_sats,
            express_required_tip_sats,
            ready_to_flush: candidate_count > 0
                && accumulated_tip_sats >= self.policy.target_l1_fee_sats,
            total_batches_flushed: self.total_batches_flushed,
            total_transfers_flushed: self.total_transfers_flushed,
            total_tips_collected_sats: self.total_tips_collected_sats,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(byte: u8) -> String {
        format!("{:02x}", byte).repeat(32)
    }

    fn hex32_u64(n: u64) -> String {
        format!("{:064x}", n)
    }

    #[test]
    fn patient_crowd_reaches_threshold_and_auto_flushes() {
        let policy = BatchPotPolicy {
            target_l1_fee_sats: 1_000,
            max_batch_size: 10,
            min_marginal_floor_sats: 1,
            max_queue_size: 64,
            max_per_sender_queued: 16,
            entry_ttl_secs: 600,
        };
        // Effective floor = max(1, ceil(1000 / 10)) = 100 sats
        assert_eq!(policy.effective_floor_sats(), 100);

        let mut pot = BatchFeePot::new(policy).unwrap();

        // 4 patient users commit 250 sats each -> 4th triggers immediate flush at 1,000 sats
        for i in 1..=3u8 {
            let res = pot
                .enqueue(
                    &BatchEnqueueRequest {
                        intent_id: hex32(i),
                        sender_id: format!("user{}", i),
                        payload_commitment: hex32(100 + i),
                        committed_tip_sats: 250,
                    },
                    1_700_000_000 + u64::from(i),
                )
                .unwrap();
            match res {
                BatchEnqueueOutcome::Queued { snapshot, .. } => {
                    assert_eq!(snapshot.queued_count, usize::from(i));
                    assert_eq!(snapshot.accumulated_tip_sats, 250 * u64::from(i));
                    assert_eq!(snapshot.shortfall_sats, 1_000 - 250 * u64::from(i));
                    assert_eq!(snapshot.express_required_tip_sats, 1_000 - 250 * u64::from(i));
                }
                BatchEnqueueOutcome::Flushed { .. } => panic!("should not flush before 1000 sats"),
            }
        }

        let final_res = pot
            .enqueue(
                &BatchEnqueueRequest {
                    intent_id: hex32(4),
                    sender_id: "user4".to_string(),
                    payload_commitment: hex32(104),
                    committed_tip_sats: 250,
                },
                1_700_000_004,
            )
            .unwrap();
        match final_res {
            BatchEnqueueOutcome::Flushed { plan, snapshot, .. } => {
                assert_eq!(plan.batch_seq, 1);
                assert!(!plan.triggered_by_express);
                assert_eq!(plan.entries.len(), 4);
                assert_eq!(plan.total_tip_sats, 1_000);
                assert_eq!(plan.surplus_sats, 0);
                assert_eq!(plan.batch_root.len(), 64);
                assert_eq!(snapshot.queued_count, 0);
                assert_eq!(snapshot.next_batch_seq, 2);
                assert_eq!(snapshot.total_batches_flushed, 1);
                assert_eq!(snapshot.total_transfers_flushed, 4);
                assert_eq!(snapshot.total_tips_collected_sats, 1_000);
            }
            BatchEnqueueOutcome::Queued { .. } => panic!("4th user should flush batch"),
        }
    }

    #[test]
    fn express_sender_pays_only_exact_shortfall_and_carries_patient_crowd() {
        let policy = BatchPotPolicy {
            target_l1_fee_sats: 2_000,
            max_batch_size: 100,
            min_marginal_floor_sats: 10,
            ..BatchPotPolicy::default()
        };
        let mut pot = BatchFeePot::new(policy).unwrap();

        // 5 patient users commit 100 sats each -> pot = 500 sats, shortfall = 1,500 sats
        for i in 1..=5u8 {
            pot.enqueue(
                &BatchEnqueueRequest {
                    intent_id: hex32(i),
                    sender_id: format!("patient{}", i),
                    payload_commitment: hex32(50 + i),
                    committed_tip_sats: 100,
                },
                1_700_000_000 + u64::from(i),
            )
            .unwrap();
        }

        // Express sender willing to pay up to 1,499 sats is rejected with exact shortfall
        let err = pot
            .enqueue_express(
                &BatchExpressRequest {
                    intent_id: hex32(99),
                    sender_id: "urgent".to_string(),
                    payload_commitment: hex32(199),
                    max_tip_sats: 1_499,
                },
                1_700_000_010,
            )
            .unwrap_err();
        assert_eq!(
            err,
            BatchPotError::ExpressBudgetInsufficient {
                max_tip_sats: 1_499,
                required_tip_sats: 1_500,
            }
        );

        // Express sender willing to pay up to 5,000 sats is charged ONLY 1,500 sats (not 5,000!)
        let outcome = pot
            .enqueue_express(
                &BatchExpressRequest {
                    intent_id: hex32(99),
                    sender_id: "urgent".to_string(),
                    payload_commitment: hex32(199),
                    max_tip_sats: 5_000,
                },
                1_700_000_011,
            )
            .unwrap();
        match outcome {
            BatchEnqueueOutcome::Flushed {
                entry,
                plan,
                snapshot,
            } => {
                assert!(entry.is_express);
                assert_eq!(entry.committed_tip_sats, 1_500);
                assert!(plan.triggered_by_express);
                assert_eq!(plan.entries.len(), 6);
                assert_eq!(plan.total_tip_sats, 2_000);
                assert_eq!(plan.surplus_sats, 0);
                assert_eq!(plan.entries[0].intent_id, hex32(99));
                assert_eq!(snapshot.queued_count, 0);
            }
            BatchEnqueueOutcome::Queued { .. } => panic!("express must flush immediately"),
        }
    }

    #[test]
    fn express_n_slot_displacement_computes_exact_shortfall_after_fee_spike() {
        let policy = BatchPotPolicy {
            target_l1_fee_sats: 1_000,
            max_batch_size: 3,
            min_marginal_floor_sats: 1,
            max_queue_size: 16,
            max_per_sender_queued: 16,
            entry_ttl_secs: 600,
        };
        let mut pot = BatchFeePot::new(policy).unwrap();

        // Queue 2 entries (400 + 350 = 750 < 1000)
        pot.enqueue(
            &BatchEnqueueRequest {
                intent_id: hex32(1),
                sender_id: "a".to_string(),
                payload_commitment: hex32(11),
                committed_tip_sats: 400,
            },
            1_700_000_001,
        )
        .unwrap();
        pot.enqueue(
            &BatchEnqueueRequest {
                intent_id: hex32(2),
                sender_id: "b".to_string(),
                payload_commitment: hex32(12),
                committed_tip_sats: 350,
            },
            1_700_000_002,
        )
        .unwrap();

        // Fee spikes to 1,500 sats! Now add a 3rd entry at 500 sats (effective floor = ceil(1500/3) = 500).
        // Total of 3 entries = 500 + 400 + 350 = 1,250 < 1,500 -> queue now has N = max_batch_size = 3 entries!
        assert!(pot.update_target_l1_fee(1_500, 1_700_000_003).unwrap().is_none());
        pot.enqueue(
            &BatchEnqueueRequest {
                intent_id: hex32(3),
                sender_id: "c".to_string(),
                payload_commitment: hex32(13),
                committed_tip_sats: 500,
            },
            1_700_000_004,
        )
        .unwrap();

        let snap = pot.snapshot(1_700_000_005);
        assert_eq!(snap.queued_count, 3);
        assert_eq!(snap.accumulated_tip_sats, 1_250);
        assert_eq!(snap.shortfall_sats, 250);
        // CRITICAL: Inserting an express tx displaces the 3rd-lowest entry (350 sats),
        // leaving top (N-1) = 500 + 400 = 900 sats. So express MUST pay 1,500 - 900 = 600 sats!
        assert_eq!(snap.express_required_tip_sats, 600);

        // Budget of 599 fails
        assert_eq!(
            pot.enqueue_express(
                &BatchExpressRequest {
                    intent_id: hex32(4),
                    sender_id: "express".to_string(),
                    payload_commitment: hex32(14),
                    max_tip_sats: 599,
                },
                1_700_000_006,
            )
            .unwrap_err(),
            BatchPotError::ExpressBudgetInsufficient {
                max_tip_sats: 599,
                required_tip_sats: 600,
            }
        );

        // Budget of 700 succeeds, charges exact 600, flushes [express(600), c(500), a(400)] = 1,500,
        // and leaves displaced b(350) safely waiting for the next batch!
        let outcome = pot
            .enqueue_express(
                &BatchExpressRequest {
                    intent_id: hex32(4),
                    sender_id: "express".to_string(),
                    payload_commitment: hex32(14),
                    max_tip_sats: 700,
                },
                1_700_000_007,
            )
            .unwrap();
        match outcome {
            BatchEnqueueOutcome::Flushed {
                entry,
                plan,
                snapshot,
            } => {
                assert_eq!(entry.committed_tip_sats, 600);
                assert_eq!(plan.entries.len(), 3);
                assert_eq!(plan.total_tip_sats, 1_500);
                assert_eq!(plan.entries[0].sender_id, "express");
                assert_eq!(plan.entries[1].sender_id, "c");
                assert_eq!(plan.entries[2].sender_id, "a");
                // Displaced user 'b' stays queued with 350 sats!
                assert_eq!(snapshot.queued_count, 1);
                assert_eq!(snapshot.accumulated_tip_sats, 350);
            }
            BatchEnqueueOutcome::Queued { .. } => panic!("expected flush"),
        }
    }

    #[test]
    fn enforces_anti_spam_floor_per_sender_cap_eviction_cancel_expiry_and_replay_guard() {
        let policy = BatchPotPolicy {
            target_l1_fee_sats: 1_000,
            max_batch_size: 2,
            min_marginal_floor_sats: 50,
            max_queue_size: 3,
            max_per_sender_queued: 2,
            entry_ttl_secs: 100,
        };
        // Effective floor = max(50, ceil(1000 / 2)) = 500
        assert_eq!(policy.effective_floor_sats(), 500);
        let mut pot = BatchFeePot::new(policy).unwrap();

        // 1. Below effective floor rejected
        assert_eq!(
            pot.enqueue(
                &BatchEnqueueRequest {
                    intent_id: hex32(1),
                    sender_id: "alice".to_string(),
                    payload_commitment: hex32(10),
                    committed_tip_sats: 499,
                },
                1_000,
            )
            .unwrap_err(),
            BatchPotError::TipBelowFloor {
                committed: 499,
                floor: 500,
            }
        );

        // Raise target so floor=200 with max_batch_size=4, max_queue_size=4, max_per_sender=2
        let mut pot = BatchFeePot::new(BatchPotPolicy {
            target_l1_fee_sats: 2_000,
            max_batch_size: 4,
            min_marginal_floor_sats: 10,
            max_queue_size: 4,
            max_per_sender_queued: 2,
            entry_ttl_secs: 100,
        })
        .unwrap();

        // Alice queues 2 transfers at 500 sats -> hits per-sender cap (2)
        for i in 1..=2u8 {
            pot.enqueue(
                &BatchEnqueueRequest {
                    intent_id: hex32(i),
                    sender_id: "alice".to_string(),
                    payload_commitment: hex32(10 + i),
                    committed_tip_sats: 500,
                },
                1_000 + u64::from(i),
            )
            .unwrap();
        }
        // Duplicate intent (even uppercase hex) rejected
        assert!(matches!(
            pot.enqueue(
                &BatchEnqueueRequest {
                    intent_id: hex32(1).to_ascii_uppercase(),
                    sender_id: "bob".to_string(),
                    payload_commitment: hex32(99),
                    committed_tip_sats: 500,
                },
                1_003,
            )
            .unwrap_err(),
            BatchPotError::DuplicateIntent(_)
        ));
        // 3rd from Alice rejected by per-sender cap
        assert!(matches!(
            pot.enqueue(
                &BatchEnqueueRequest {
                    intent_id: hex32(3),
                    sender_id: "alice".to_string(),
                    payload_commitment: hex32(13),
                    committed_tip_sats: 500,
                },
                1_003,
            )
            .unwrap_err(),
            BatchPotError::SenderQueueLimit { limit: 2, .. }
        ));

        // Bob tries to cancel Alice's intent -> UnauthorizedCancel (403)
        assert!(matches!(
            pot.cancel(&hex32(1), "bob", 1_004).unwrap_err(),
            BatchPotError::UnauthorizedCancel(_)
        ));
        // Alice cancels her own intent #2 -> succeeds
        let (removed, snap) = pot.cancel(&hex32(2), "alice", 1_005).unwrap();
        assert_eq!(removed.intent_id, hex32(2));
        assert_eq!(snap.queued_count, 1);

        // Fill queue to max_queue_size (4) with target raised to 5_000 so it doesn't flush yet
        pot.update_target_l1_fee(5_000, 1_006).unwrap();
        // Now floor = ceil(5000 / 4) = 1250; existing alice#1 has 500 sats (lowest!)
        for (idx, sender, tip) in [(20u8, "bob", 1_250), (21, "carol", 1_300), (22, "dave", 1_350)]
        {
            pot.enqueue(
                &BatchEnqueueRequest {
                    intent_id: hex32(idx),
                    sender_id: sender.to_string(),
                    payload_commitment: hex32(idx + 50),
                    committed_tip_sats: tip,
                },
                1_007 + u64::from(idx),
            )
            .unwrap();
        }
        // Queue is full (4 entries: dave=1350, carol=1300, bob=1250, alice=500; sum = 4400 < 5000).
        // Eve offers 1250 (> alice's 500!) -> evicts alice(500) and pushes sum to 1350+1300+1250+1250 = 5150 -> FLUSHES!
        let outcome = pot
            .enqueue(
                &BatchEnqueueRequest {
                    intent_id: hex32(23),
                    sender_id: "eve".to_string(),
                    payload_commitment: hex32(73),
                    committed_tip_sats: 1_250,
                },
                1_040,
            )
            .unwrap();
        match outcome {
            BatchEnqueueOutcome::Flushed { plan, snapshot, .. } => {
                assert_eq!(plan.entries.len(), 4);
                assert_eq!(plan.total_tip_sats, 5_150);
                assert_eq!(plan.surplus_sats, 150);
                assert_eq!(snapshot.queued_count, 0);
            }
            BatchEnqueueOutcome::Queued { .. } => panic!("evicting 500 with 1250 should flush"),
        }

        // Replaying flushed intent #23 is rejected with AlreadyFlushed (409)
        assert!(matches!(
            pot.enqueue(
                &BatchEnqueueRequest {
                    intent_id: hex32(23),
                    sender_id: "eve".to_string(),
                    payload_commitment: hex32(73),
                    committed_tip_sats: 1_250,
                },
                1_045,
            )
            .unwrap_err(),
            BatchPotError::AlreadyFlushed(_)
        ));

        // Expiry pruning test
        pot.enqueue(
            &BatchEnqueueRequest {
                intent_id: hex32_u64(999),
                sender_id: "frank".to_string(),
                payload_commitment: hex32_u64(1999),
                committed_tip_sats: 1_250,
            },
            2_000,
        )
        .unwrap();
        assert_eq!(pot.prune_expired(2_099), 0);
        assert_eq!(pot.prune_expired(2_100), 1);
        assert_eq!(pot.snapshot(2_100).queued_count, 0);
    }

    #[test]
    fn validates_inputs_policy_bounds_fee_drop_flush_and_single_slot_express() {
        // Invalid policy bounds rejected
        assert!(BatchPotPolicy {
            target_l1_fee_sats: 0,
            ..BatchPotPolicy::default()
        }
        .validate()
        .is_err());
        assert!(BatchPotPolicy {
            max_batch_size: 0,
            ..BatchPotPolicy::default()
        }
        .validate()
        .is_err());
        assert!(BatchPotPolicy {
            max_batch_size: MAX_ALLOWED_BATCH_SIZE + 1,
            ..BatchPotPolicy::default()
        }
        .validate()
        .is_err());
        assert!(BatchPotPolicy {
            max_batch_size: 16,
            max_queue_size: 8,
            ..BatchPotPolicy::default()
        }
        .validate()
        .is_err());

        let mut pot = BatchFeePot::new(BatchPotPolicy {
            target_l1_fee_sats: 1_000,
            max_batch_size: 4,
            min_marginal_floor_sats: 10,
            max_queue_size: 16,
            max_per_sender_queued: 4,
            entry_ttl_secs: 600,
        })
        .unwrap();

        // Malformed hex32, whitespace sender_id, and over-max tip rejected
        assert!(matches!(
            pot.enqueue(
                &BatchEnqueueRequest {
                    intent_id: "short".to_string(),
                    sender_id: "alice".to_string(),
                    payload_commitment: hex32(1),
                    committed_tip_sats: 250,
                },
                100,
            ),
            Err(BatchPotError::InvalidInput(_))
        ));
        assert!(matches!(
            pot.enqueue(
                &BatchEnqueueRequest {
                    intent_id: hex32(1),
                    sender_id: "alice\nbob".to_string(),
                    payload_commitment: hex32(1),
                    committed_tip_sats: 250,
                },
                100,
            ),
            Err(BatchPotError::InvalidInput(_))
        ));
        assert!(matches!(
            pot.enqueue(
                &BatchEnqueueRequest {
                    intent_id: hex32(1),
                    sender_id: "alice".to_string(),
                    payload_commitment: hex32(1),
                    committed_tip_sats: MAX_BATCH_TIP_SATS + 1,
                },
                100,
            ),
            Err(BatchPotError::TipExceedsMax { .. })
        ));

        // Dropping target_l1_fee_sats triggers an immediate flush when existing pot covers new target
        pot.enqueue(
            &BatchEnqueueRequest {
                intent_id: hex32(1),
                sender_id: "alice".to_string(),
                payload_commitment: hex32(11),
                committed_tip_sats: 400,
            },
            100,
        )
        .unwrap();
        pot.enqueue(
            &BatchEnqueueRequest {
                intent_id: hex32(2),
                sender_id: "bob".to_string(),
                payload_commitment: hex32(12),
                committed_tip_sats: 400,
            },
            101,
        )
        .unwrap();
        let drop_plan = pot
            .update_target_l1_fee(800, 102)
            .unwrap()
            .expect("lowering target to 800 should immediately flush 400+400");
        assert_eq!(drop_plan.entries.len(), 2);
        assert_eq!(drop_plan.total_tip_sats, 800);

        // Single-slot (max_batch_size == 1) express flush displaces older entry cleanly
        let mut pot1 = BatchFeePot::new(BatchPotPolicy {
            target_l1_fee_sats: 500,
            max_batch_size: 1,
            min_marginal_floor_sats: 10,
            max_queue_size: 4,
            max_per_sender_queued: 4,
            entry_ttl_secs: 600,
        })
        .unwrap();
        // Queue 1 entry at 500 would auto-flush immediately; spike target after? If max_batch_size=1,
        // any single entry at >= floor (= target) flushes immediately! Express on empty pot pays target.
        let exp = pot1
            .enqueue_express(
                &BatchExpressRequest {
                    intent_id: hex32(9),
                    sender_id: "solo".to_string(),
                    payload_commitment: hex32(19),
                    max_tip_sats: 900,
                },
                200,
            )
            .unwrap();
        match exp {
            BatchEnqueueOutcome::Flushed { entry, plan, .. } => {
                assert_eq!(entry.committed_tip_sats, 500);
                assert_eq!(plan.entries.len(), 1);
                assert_eq!(plan.total_tip_sats, 500);
            }
            BatchEnqueueOutcome::Queued { .. } => panic!("single-slot express must flush"),
        }
    }

    #[test]
    fn batch_root_is_deterministic_and_order_independent() {
        let e1 = QueuedTransfer {
            intent_id: hex32(1),
            sender_id: "alice".to_string(),
            payload_commitment: hex32(0xaa),
            committed_tip_sats: 500,
            enqueued_at_unix: 10,
            expires_at_unix: 110,
            is_express: false,
        };
        let e2 = QueuedTransfer {
            intent_id: hex32(2),
            sender_id: "bob".to_string(),
            payload_commitment: hex32(0xbb),
            committed_tip_sats: 600,
            enqueued_at_unix: 11,
            expires_at_unix: 111,
            is_express: false,
        };
        let r_ab = compute_batch_root(7, &[e1.clone(), e2.clone()]);
        let r_ba = compute_batch_root(7, &[e2.clone(), e1.clone()]);
        let r_seq8 = compute_batch_root(8, &[e1, e2]);
        assert_eq!(r_ab, r_ba);
        assert_ne!(r_ab, r_seq8);
    }
}
