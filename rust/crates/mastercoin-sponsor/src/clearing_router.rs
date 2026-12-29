//! Lease-fenced worker/relay job claiming, atomic all-or-nothing stored-weight
//! rotation, and length-prefixed tenant-isolated routing keys.
//!
//! Adopted from Ductor (`github.com/ductor-io/ductor`, PRs `#270`, `#279`,
//! and open upstream defect classes `#314`, `#315`, `#316`, `#329`, `#330`,
//! `#331`) by Alex Gibson (`realtydev`), Apache-2.0, re-implemented natively
//! in `std`-only Rust for `mastercoin-core` with zero external crates.
//!
//! Security & correctness invariants:
//! - **Lost-lease fencing (`#270`):** Every claim carries a monotonically
//!   increasing `(worker_id, attempt_seq, lease_expiry_unix)` fencing token.
//!   Lease renewal, completion+release, and `UnknownDelivery` recording
//!   atomically require an exact `(worker_id, attempt_seq)` match; a slow
//!   worker whose lease expired and was reassigned gets [`ClearingError::LeaseLost`]
//!   and cannot overwrite the new owner's result.
//! - **Anti-starvation slot reservation (`#270`):** Workers run at most
//!   [`MAX_CONCURRENT_JOBS_PER_WORKER`] (`3`) concurrent jobs, with
//!   [`JobClass::WebhookOrRelay`] capped at `2` so at least `1` slot always
//!   remains available for [`JobClass::Ordinary`] work.
//! - **Length-prefixed composite keys (`#314`, `#315`, `#330`, `#331`):**
//!   Composite `(tenant_id, pool_id, item_id)` keys are encoded with big-endian
//!   `u32` length prefixes rather than `|` delimiters, eliminating both
//!   delimiter-injection collisions when IDs contain `|` and cross-tenant
//!   rotation-history bleed when two tenants share a `pool_id`.
//! - **Atomic all-or-nothing weight batches (`#279`):** If any row in a
//!   stored-weight update batch fails validation or optimistic version check,
//!   zero rows mutate; every row still receives a receipt (`VersionConflict`
//!   or `BatchRejected`), and idempotent `batch_id` retries return the exact
//!   original receipts.
//! - **Fair alternate crediting (`#316`, `#329`):** When a full or skipped
//!   recipient overflows to an alternate, the alternate's rotation credit is
//!   updated while preserving relative weights across skipped attempts.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

/// Maximum concurrent jobs a single worker may hold (`#270`).
pub const MAX_CONCURRENT_JOBS_PER_WORKER: usize = 3;
/// Maximum concurrent webhook/relay jobs per worker (leaves >= 1 ordinary slot, `#270`).
pub const MAX_WEBHOOK_SLOTS_PER_WORKER: usize = 2;
/// Maximum tracked claims retained in [`LeaseFencedClaimStore`].
pub const MAX_TRACKED_CLAIMS: usize = 16_384;
/// Maximum distinct `(tenant_id, pool_id)` pools tracked in [`StoredRotationRouter`].
pub const MAX_TENANT_POOLS: usize = 1_024;
/// Maximum recipients registered within a single tenant pool.
pub const MAX_RECIPIENTS_PER_POOL: usize = 256;
/// Maximum weight update rows permitted in a single atomic batch (`#279`).
pub const MAX_WEIGHT_UPDATES_PER_BATCH: usize = 256;
/// Maximum permitted weight per recipient.
pub const MAX_RECIPIENT_WEIGHT: u32 = 1_000;
/// Maximum aggregate weight per tenant pool.
pub const MAX_POOL_TOTAL_WEIGHT: u32 = 10_000;
/// Maximum cached idempotent applied weight-batch receipt histories per pool.
pub const MAX_CACHED_WEIGHT_BATCHES: usize = 1_024;
/// Maximum cached rejected weight-batch receipt histories per pool (isolated from applied cache).
pub const MAX_CACHED_REJECTED_WEIGHT_BATCHES: usize = 256;
/// Maximum lease TTL (7 days).
pub const MAX_LEASE_TTL_SECS: u64 = 604_800;

fn validate_segment(label: &str, value: &str) -> Result<(), ClearingError> {
    if value.is_empty() || value.len() > 256 || value.bytes().any(|b| b == 0) {
        return Err(ClearingError::InvalidInput(format!(
            "{label} must be 1..=256 non-NUL bytes"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClearingError {
    InvalidInput(String),
    LeaseHeldByActiveOwner {
        owner_id: String,
        attempt_seq: u64,
        lease_expiry_unix: u64,
    },
    LeaseLost {
        expected_owner: String,
        expected_attempt: u64,
    },
    WorkerConcurrencyFull {
        worker_id: String,
        active: usize,
        limit: usize,
    },
    WebhookSlotCapReached {
        worker_id: String,
        active_webhooks: usize,
        limit: usize,
    },
    CapacityLimitExceeded {
        resource: &'static str,
        limit: usize,
    },
    DuplicateRecipient(String),
    ClaimUnderflow {
        recipient_id: String,
    },
    ArithmeticOverflow(&'static str),
    JobNotFound,
    JobAlreadyTerminal(ClaimStatus),
    UnknownDeliveryRequiresReconciliation,
    PoolNotFound,
    NoEligibleRecipient,
    IdempotencyConflict(String),
}

impl fmt::Display for ClearingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::LeaseHeldByActiveOwner {
                owner_id,
                attempt_seq,
                lease_expiry_unix,
            } => write!(
                f,
                "job lease held by '{owner_id}' (attempt {attempt_seq}, expires {lease_expiry_unix})"
            ),
            Self::LeaseLost {
                expected_owner,
                expected_attempt,
            } => write!(
                f,
                "ErrEffectIntentLeaseLost: worker '{expected_owner}' lost lease at attempt {expected_attempt}"
            ),
            Self::WorkerConcurrencyFull {
                worker_id,
                active,
                limit,
            } => write!(f, "worker '{worker_id}' at concurrency limit {active}/{limit}"),
            Self::WebhookSlotCapReached {
                worker_id,
                active_webhooks,
                limit,
            } => write!(
                f,
                "worker '{worker_id}' at webhook/relay slot cap {active_webhooks}/{limit}"
            ),
            Self::CapacityLimitExceeded { resource, limit } => {
                write!(f, "capacity limit exceeded for {resource} (max {limit})")
            }
            Self::DuplicateRecipient(id) => {
                write!(f, "recipient '{id}' is already registered in pool")
            }
            Self::ClaimUnderflow { recipient_id } => {
                write!(
                    f,
                    "cannot release claim for recipient '{recipient_id}': active_claims is already 0"
                )
            }
            Self::ArithmeticOverflow(field) => write!(f, "arithmetic overflow in {field}"),
            Self::JobNotFound => write!(f, "job claim not found"),
            Self::JobAlreadyTerminal(st) => write!(f, "job already in terminal state {st:?}"),
            Self::UnknownDeliveryRequiresReconciliation => {
                write!(f, "job is in UnknownDelivery and requires explicit reconciliation before re-claim")
            }
            Self::PoolNotFound => write!(f, "tenant pool not found"),
            Self::NoEligibleRecipient => write!(f, "no eligible recipient available in pool"),
            Self::IdempotencyConflict(m) => write!(f, "idempotency conflict: {m}"),
        }
    }
}

impl std::error::Error for ClearingError {}

/// Length-prefixed binary composite key eliminating `|` delimiter collisions
/// (`#330`, `#331`) and cross-tenant pool bleed (`#314`, `#315`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalRoutingKey(Vec<u8>);

impl CanonicalRoutingKey {
    pub fn encode(parts: &[&str]) -> Result<Self, ClearingError> {
        if parts.is_empty() {
            return Err(ClearingError::InvalidInput("key parts cannot be empty".into()));
        }
        let mut total = 0usize;
        for p in parts {
            validate_segment("key segment", p)?;
            total += 4 + p.len();
        }
        let mut buf = Vec::with_capacity(total);
        for p in parts {
            buf.extend_from_slice(&(p.len() as u32).to_be_bytes());
            buf.extend_from_slice(p.as_bytes());
        }
        Ok(Self(buf))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

// ============================================================================
// 1. Lease-Fenced Job / Relay Claim Store (`#270` + `ADR 008`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobClass {
    Ordinary,
    WebhookOrRelay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimStatus {
    Claimed,
    Completed,
    UnknownDelivery,
    Requeued,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimLease {
    pub tenant_id: String,
    pub pool_id: String,
    pub job_id: String,
    pub owner_id: String,
    pub job_class: JobClass,
    pub attempt_seq: u64,
    pub claimed_unix: u64,
    pub lease_expiry_unix: u64,
    pub status: ClaimStatus,
    pub outcome_digest: Option<[u8; 32]>,
}

/// In-memory atomic lease-fenced claim coordinator for relay, escrow, and Fast Lane workers.
#[derive(Debug, Default, Clone)]
pub struct LeaseFencedClaimStore {
    claims: BTreeMap<CanonicalRoutingKey, ClaimLease>,
    /// Secondary index of actively `Claimed` keys per worker so slot-cap checks
    /// never scan historical `Completed`/`Cancelled`/`UnknownDelivery`/`Requeued` claims.
    worker_claims: BTreeMap<String, BTreeSet<CanonicalRoutingKey>>,
}

impl LeaseFencedClaimStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.claims.len()
    }

    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }

    fn untrack_worker_claim(&mut self, worker_id: &str, key: &CanonicalRoutingKey) {
        if worker_id.is_empty() {
            return;
        }
        let remove_worker = if let Some(set) = self.worker_claims.get_mut(worker_id) {
            set.remove(key);
            set.is_empty()
        } else {
            false
        };
        if remove_worker {
            self.worker_claims.remove(worker_id);
        }
    }

    fn prune_expired_for_worker(&mut self, worker_id: &str, now_unix: u64) {
        let remove_worker = if let Some(set) = self.worker_claims.get_mut(worker_id) {
            let claims = &self.claims;
            set.retain(|k| {
                claims.get(k).is_some_and(|c| {
                    c.status == ClaimStatus::Claimed
                        && c.owner_id == worker_id
                        && now_unix <= c.lease_expiry_unix
                })
            });
            set.is_empty()
        } else {
            false
        };
        if remove_worker {
            self.worker_claims.remove(worker_id);
        }
    }

    /// Count active (non-expired, `Claimed`) jobs held by `worker_id` at `now_unix`.
    pub fn worker_active_counts(&self, worker_id: &str, now_unix: u64) -> (usize, usize) {
        let mut total = 0usize;
        let mut webhooks = 0usize;
        if let Some(keys) = self.worker_claims.get(worker_id) {
            for k in keys {
                if let Some(c) = self.claims.get(k) {
                    if c.status == ClaimStatus::Claimed
                        && c.owner_id == worker_id
                        && now_unix <= c.lease_expiry_unix
                    {
                        total += 1;
                        if c.job_class == JobClass::WebhookOrRelay {
                            webhooks += 1;
                        }
                    }
                }
            }
        }
        (total, webhooks)
    }

    /// Claim (or take over an expired/requeued lease on) `(tenant_id, pool_id, job_id)`.
    #[allow(clippy::too_many_arguments)]
    pub fn claim_job(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        job_id: &str,
        worker_id: &str,
        job_class: JobClass,
        now_unix: u64,
        lease_ttl_secs: u64,
    ) -> Result<ClaimLease, ClearingError> {
        validate_segment("worker_id", worker_id)?;
        if lease_ttl_secs == 0 || lease_ttl_secs > MAX_LEASE_TTL_SECS {
            return Err(ClearingError::InvalidInput(format!(
                "lease_ttl_secs must be in 1..={MAX_LEASE_TTL_SECS}"
            )));
        }
        let key = CanonicalRoutingKey::encode(&[tenant_id, pool_id, job_id])?;

        // Enforce hard capacity cap for brand-new tracked claims while still
        // allowing takeovers of existing expired or requeued claims.
        if !self.claims.contains_key(&key) && self.claims.len() >= MAX_TRACKED_CLAIMS {
            return Err(ClearingError::CapacityLimitExceeded {
                resource: "claims",
                limit: MAX_TRACKED_CLAIMS,
            });
        }

        // Prune expired entries for this worker so its secondary index stays bounded
        // by MAX_CONCURRENT_JOBS_PER_WORKER and never degrades to O(N).
        self.prune_expired_for_worker(worker_id, now_unix);

        // Check worker slot limits BEFORE claiming (`#270` anti-starvation).
        let (active_total, active_webhooks) = self.worker_active_counts(worker_id, now_unix);
        if active_total >= MAX_CONCURRENT_JOBS_PER_WORKER {
            return Err(ClearingError::WorkerConcurrencyFull {
                worker_id: worker_id.to_string(),
                active: active_total,
                limit: MAX_CONCURRENT_JOBS_PER_WORKER,
            });
        }
        if job_class == JobClass::WebhookOrRelay && active_webhooks >= MAX_WEBHOOK_SLOTS_PER_WORKER
        {
            return Err(ClearingError::WebhookSlotCapReached {
                worker_id: worker_id.to_string(),
                active_webhooks,
                limit: MAX_WEBHOOK_SLOTS_PER_WORKER,
            });
        }

        let mut prev_owner: Option<String> = None;
        let next_attempt = if let Some(existing) = self.claims.get(&key) {
            match existing.status {
                ClaimStatus::Completed | ClaimStatus::Cancelled => {
                    return Err(ClearingError::JobAlreadyTerminal(existing.status));
                }
                ClaimStatus::UnknownDelivery => {
                    return Err(ClearingError::UnknownDeliveryRequiresReconciliation);
                }
                ClaimStatus::Requeued => existing
                    .attempt_seq
                    .checked_add(1)
                    .ok_or(ClearingError::ArithmeticOverflow("attempt_seq"))?,
                ClaimStatus::Claimed => {
                    if now_unix <= existing.lease_expiry_unix {
                        return Err(ClearingError::LeaseHeldByActiveOwner {
                            owner_id: existing.owner_id.clone(),
                            attempt_seq: existing.attempt_seq,
                            lease_expiry_unix: existing.lease_expiry_unix,
                        });
                    }
                    prev_owner = Some(existing.owner_id.clone());
                    existing
                        .attempt_seq
                        .checked_add(1)
                        .ok_or(ClearingError::ArithmeticOverflow("attempt_seq"))?
                }
            }
        } else {
            1
        };

        let lease_expiry_unix = now_unix
            .checked_add(lease_ttl_secs)
            .ok_or(ClearingError::ArithmeticOverflow("lease_expiry_unix"))?;
        let lease = ClaimLease {
            tenant_id: tenant_id.to_string(),
            pool_id: pool_id.to_string(),
            job_id: job_id.to_string(),
            owner_id: worker_id.to_string(),
            job_class,
            attempt_seq: next_attempt,
            claimed_unix: now_unix,
            lease_expiry_unix,
            status: ClaimStatus::Claimed,
            outcome_digest: None,
        };
        if let Some(old_owner) = prev_owner {
            self.untrack_worker_claim(&old_owner, &key);
        }
        self.claims.insert(key.clone(), lease.clone());
        self.worker_claims
            .entry(worker_id.to_string())
            .or_default()
            .insert(key);
        Ok(lease)
    }

    /// Renew an active lease for a slow running job (`#270`); fails with `LeaseLost`
    /// if the lease already expired or was taken over by another worker.
    #[allow(clippy::too_many_arguments)]
    pub fn renew_lease(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        job_id: &str,
        worker_id: &str,
        attempt_seq: u64,
        now_unix: u64,
        extend_secs: u64,
    ) -> Result<ClaimLease, ClearingError> {
        validate_segment("worker_id", worker_id)?;
        if extend_secs == 0 || extend_secs > MAX_LEASE_TTL_SECS {
            return Err(ClearingError::InvalidInput("invalid extend_secs".into()));
        }
        let key = CanonicalRoutingKey::encode(&[tenant_id, pool_id, job_id])?;
        let claim = self.claims.get_mut(&key).ok_or(ClearingError::JobNotFound)?;
        if claim.status != ClaimStatus::Claimed
            || claim.owner_id != worker_id
            || claim.attempt_seq != attempt_seq
            || now_unix > claim.lease_expiry_unix
        {
            return Err(ClearingError::LeaseLost {
                expected_owner: worker_id.to_string(),
                expected_attempt: attempt_seq,
            });
        }
        claim.lease_expiry_unix = now_unix
            .checked_add(extend_secs)
            .ok_or(ClearingError::ArithmeticOverflow("lease_expiry_unix"))?;
        Ok(claim.clone())
    }

    /// Atomically record completion outcome AND release the worker slot (`#270`).
    ///
    /// Strictly enforces BOTH an exact `(worker_id, attempt_seq)` fencing-token
    /// match AND `now_unix <= claim.lease_expiry_unix`, failing closed with
    /// [`ClearingError::LeaseLost`] once a lease has expired or been revoked.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_and_release(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        job_id: &str,
        worker_id: &str,
        attempt_seq: u64,
        now_unix: u64,
        outcome_digest: [u8; 32],
    ) -> Result<ClaimLease, ClearingError> {
        validate_segment("worker_id", worker_id)?;
        if outcome_digest == [0u8; 32] {
            return Err(ClearingError::InvalidInput(
                "outcome_digest must be non-zero".into(),
            ));
        }
        let key = CanonicalRoutingKey::encode(&[tenant_id, pool_id, job_id])?;
        let updated = {
            let claim = self.claims.get_mut(&key).ok_or(ClearingError::JobNotFound)?;
            if claim.status != ClaimStatus::Claimed
                || claim.owner_id != worker_id
                || claim.attempt_seq != attempt_seq
                || now_unix > claim.lease_expiry_unix
            {
                return Err(ClearingError::LeaseLost {
                    expected_owner: worker_id.to_string(),
                    expected_attempt: attempt_seq,
                });
            }
            claim.status = ClaimStatus::Completed;
            claim.outcome_digest = Some(outcome_digest);
            claim.clone()
        };
        self.untrack_worker_claim(worker_id, &key);
        Ok(updated)
    }

    /// Record `UnknownDelivery` on dispatch timeout (`ADR 008`) — prevents blind
    /// duplicate re-dispatch until an explicit reconciliation resolves it.
    /// Strictly requires an active, non-expired `(worker_id, attempt_seq)` lease.
    #[allow(clippy::too_many_arguments)]
    pub fn mark_unknown_delivery(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        job_id: &str,
        worker_id: &str,
        attempt_seq: u64,
        now_unix: u64,
    ) -> Result<ClaimLease, ClearingError> {
        validate_segment("worker_id", worker_id)?;
        let key = CanonicalRoutingKey::encode(&[tenant_id, pool_id, job_id])?;
        let updated = {
            let claim = self.claims.get_mut(&key).ok_or(ClearingError::JobNotFound)?;
            if claim.status != ClaimStatus::Claimed
                || claim.owner_id != worker_id
                || claim.attempt_seq != attempt_seq
                || now_unix > claim.lease_expiry_unix
            {
                return Err(ClearingError::LeaseLost {
                    expected_owner: worker_id.to_string(),
                    expected_attempt: attempt_seq,
                });
            }
            claim.status = ClaimStatus::UnknownDelivery;
            claim.clone()
        };
        self.untrack_worker_claim(worker_id, &key);
        Ok(updated)
    }

    /// Explicitly reconcile an `UnknownDelivery` claim either as confirmed `Completed`
    /// or safe to re-queue (`ClaimStatus::Requeued`), revoking the prior owner's
    /// fencing token by bumping `attempt_seq`, clearing `owner_id`, and zeroing
    /// `lease_expiry_unix`.
    pub fn reconcile_unknown_delivery(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        job_id: &str,
        confirmed_outcome: Option<[u8; 32]>,
    ) -> Result<ClaimLease, ClearingError> {
        let key = CanonicalRoutingKey::encode(&[tenant_id, pool_id, job_id])?;
        let (prev_owner, updated) = {
            let claim = self.claims.get_mut(&key).ok_or(ClearingError::JobNotFound)?;
            if claim.status != ClaimStatus::UnknownDelivery {
                return Err(ClearingError::InvalidInput(
                    "job is not in UnknownDelivery".into(),
                ));
            }
            let prev_owner = claim.owner_id.clone();
            if let Some(digest) = confirmed_outcome {
                if digest == [0u8; 32] {
                    return Err(ClearingError::InvalidInput(
                        "outcome_digest must be non-zero".into(),
                    ));
                }
                claim.status = ClaimStatus::Completed;
                claim.outcome_digest = Some(digest);
            } else {
                // Permanently revoke the prior worker's fencing token before re-queuing.
                claim.attempt_seq = claim
                    .attempt_seq
                    .checked_add(1)
                    .ok_or(ClearingError::ArithmeticOverflow("attempt_seq"))?;
                claim.owner_id.clear();
                claim.lease_expiry_unix = 0;
                claim.status = ClaimStatus::Requeued;
            }
            (prev_owner, claim.clone())
        };
        self.untrack_worker_claim(&prev_owner, &key);
        Ok(updated)
    }

    pub fn get_claim(
        &self,
        tenant_id: &str,
        pool_id: &str,
        job_id: &str,
    ) -> Result<Option<&ClaimLease>, ClearingError> {
        let key = CanonicalRoutingKey::encode(&[tenant_id, pool_id, job_id])?;
        Ok(self.claims.get(&key))
    }
}

// ============================================================================
// 2. Atomic All-or-Nothing Stored-Weight Rotation (`#279`, `#314/#315`, `#316`, `#329`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientSlot {
    pub recipient_id: String,
    pub weight: u32,
    pub version: u64,
    pub enabled: bool,
    pub active_claims: u32,
    pub max_claims: u32,
    /// Cumulative deterministic credit counter (`#316`, `#329`).
    pub assigned_count: u64,
    /// Deficit accumulator for smooth weighted round-robin (`#329`).
    pub deficit: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeightUpdateItem {
    pub recipient_id: String,
    pub expected_version: u64,
    pub new_weight: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeightUpdateStatus {
    Applied,
    VersionConflict,
    NotFound,
    InvalidWeight,
    PoolWeightCapExceeded,
    BatchRejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeightUpdateReceipt {
    pub recipient_id: String,
    pub status: WeightUpdateStatus,
    pub resulting_version: u64,
    pub resulting_weight: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedBatchEntry {
    request_fingerprint: Vec<u8>,
    receipts: Vec<WeightUpdateReceipt>,
}

#[derive(Debug, Default, Clone)]
struct TenantPoolState {
    recipients: BTreeMap<String, RecipientSlot>,
    /// FIFO-evicted cache for APPLIED weight batches (isolated from rejected batches
    /// so invalid/adversarial batches can never evict applied idempotency receipts).
    cached_applied_batches: BTreeMap<String, CachedBatchEntry>,
    cached_applied_order: VecDeque<String>,
    /// FIFO-evicted cache for REJECTED weight batches.
    cached_rejected_batches: BTreeMap<String, CachedBatchEntry>,
    cached_rejected_order: VecDeque<String>,
}

impl TenantPoolState {
    fn lookup_cached_batch(&self, batch_id: &str) -> Option<&CachedBatchEntry> {
        self.cached_applied_batches
            .get(batch_id)
            .or_else(|| self.cached_rejected_batches.get(batch_id))
    }

    fn insert_applied_batch(&mut self, batch_id: String, entry: CachedBatchEntry) {
        while self.cached_applied_batches.len() >= MAX_CACHED_WEIGHT_BATCHES {
            if let Some(oldest) = self.cached_applied_order.pop_front() {
                self.cached_applied_batches.remove(&oldest);
            } else {
                break;
            }
        }
        self.cached_applied_order.push_back(batch_id.clone());
        self.cached_applied_batches.insert(batch_id, entry);
    }

    fn insert_rejected_batch(&mut self, batch_id: String, entry: CachedBatchEntry) {
        while self.cached_rejected_batches.len() >= MAX_CACHED_REJECTED_WEIGHT_BATCHES {
            if let Some(oldest) = self.cached_rejected_order.pop_front() {
                self.cached_rejected_batches.remove(&oldest);
            } else {
                break;
            }
        }
        self.cached_rejected_order.push_back(batch_id.clone());
        self.cached_rejected_batches.insert(batch_id, entry);
    }
}

/// Multi-tenant stored-weight rotation router with length-prefixed tenant isolation,
/// atomic all-or-nothing batch updates, and alternate-crediting smooth WRR.
#[derive(Debug, Default, Clone)]
pub struct StoredRotationRouter {
    pools: BTreeMap<CanonicalRoutingKey, TenantPoolState>,
}

impl StoredRotationRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pool_count(&self) -> usize {
        self.pools.len()
    }

    pub fn register_recipient(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        recipient_id: &str,
        weight: u32,
        max_claims: u32,
    ) -> Result<(), ClearingError> {
        if weight == 0 || weight > MAX_RECIPIENT_WEIGHT {
            return Err(ClearingError::InvalidInput(format!(
                "weight must be in 1..={MAX_RECIPIENT_WEIGHT}"
            )));
        }
        if max_claims == 0 {
            return Err(ClearingError::InvalidInput("max_claims must be >= 1".into()));
        }
        // Validate all key segments via length-prefixed framing check.
        let _ = CanonicalRoutingKey::encode(&[tenant_id, pool_id, recipient_id])?;
        let pool_key = CanonicalRoutingKey::encode(&[tenant_id, pool_id])?;

        // Validate capacity, duplicate registration, and aggregate weight BEFORE
        // creating any new pool entry so failed calls never leak empty pools.
        if let Some(pool) = self.pools.get(&pool_key) {
            if pool.recipients.contains_key(recipient_id) {
                return Err(ClearingError::DuplicateRecipient(recipient_id.to_string()));
            }
            if pool.recipients.len() >= MAX_RECIPIENTS_PER_POOL {
                return Err(ClearingError::CapacityLimitExceeded {
                    resource: "pool_recipients",
                    limit: MAX_RECIPIENTS_PER_POOL,
                });
            }
            let existing_sum: u64 = pool.recipients.values().map(|r| u64::from(r.weight)).sum();
            if existing_sum + u64::from(weight) > u64::from(MAX_POOL_TOTAL_WEIGHT) {
                return Err(ClearingError::InvalidInput(
                    "pool total weight exceeds cap".into(),
                ));
            }
        } else if self.pools.len() >= MAX_TENANT_POOLS {
            return Err(ClearingError::CapacityLimitExceeded {
                resource: "tenant_pools",
                limit: MAX_TENANT_POOLS,
            });
        }

        let pool = self.pools.entry(pool_key).or_default();
        pool.recipients.insert(
            recipient_id.to_string(),
            RecipientSlot {
                recipient_id: recipient_id.to_string(),
                weight,
                version: 1,
                enabled: true,
                active_claims: 0,
                max_claims,
                assigned_count: 0,
                deficit: 0,
            },
        );
        Ok(())
    }

    /// Atomic all-or-nothing weight update batch (`#279`):
    /// - Idempotent on `batch_id` (same `batch_id` + same items returns identical receipts;
    ///   same `batch_id` with different items returns `IdempotencyConflict`).
    /// - Uses FIFO eviction (`VecDeque`) and isolates applied batch receipts from rejected
    ///   batches so invalid batches can never evict applied idempotency history.
    /// - If ANY item fails version/weight/pool-cap validation, ZERO rows are mutated and
    ///   otherwise-valid items receive `WeightUpdateStatus::BatchRejected`.
    pub fn apply_weight_updates_atomic(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        batch_id: &str,
        updates: &[WeightUpdateItem],
    ) -> Result<Vec<WeightUpdateReceipt>, ClearingError> {
        if batch_id.is_empty() || batch_id.len() > 128 || batch_id.bytes().any(|b| b == 0) {
            return Err(ClearingError::InvalidInput(
                "batch_id must be 1..=128 non-NUL bytes".into(),
            ));
        }
        if updates.is_empty() {
            return Err(ClearingError::InvalidInput(
                "updates must be non-empty".into(),
            ));
        }
        if updates.len() > MAX_WEIGHT_UPDATES_PER_BATCH {
            return Err(ClearingError::CapacityLimitExceeded {
                resource: "weight_updates_per_batch",
                limit: MAX_WEIGHT_UPDATES_PER_BATCH,
            });
        }
        let pool_key = CanonicalRoutingKey::encode(&[tenant_id, pool_id])?;

        let mut fp = Vec::new();
        let mut seen_ids = BTreeSet::new();
        for u in updates {
            validate_segment("recipient_id", &u.recipient_id)?;
            if !seen_ids.insert(u.recipient_id.as_str()) {
                return Err(ClearingError::InvalidInput(format!(
                    "duplicate recipient_id '{}' in weight batch",
                    u.recipient_id
                )));
            }
            fp.extend_from_slice(&(u.recipient_id.len() as u32).to_be_bytes());
            fp.extend_from_slice(u.recipient_id.as_bytes());
            fp.extend_from_slice(&u.expected_version.to_be_bytes());
            fp.extend_from_slice(&u.new_weight.to_be_bytes());
        }

        let pool = self
            .pools
            .get_mut(&pool_key)
            .ok_or(ClearingError::PoolNotFound)?;

        if let Some(cached) = pool.lookup_cached_batch(batch_id) {
            if cached.request_fingerprint == fp {
                return Ok(cached.receipts.clone());
            }
            return Err(ClearingError::IdempotencyConflict(format!(
                "batch_id '{batch_id}' reused with different updates"
            )));
        }

        // Phase 1: dry-run validate every row + projected total pool weight.
        let mut per_item_err: Vec<Option<WeightUpdateStatus>> = Vec::with_capacity(updates.len());
        let mut any_failed = false;
        let mut projected_weights: BTreeMap<&str, u32> = pool
            .recipients
            .iter()
            .map(|(k, r)| (k.as_str(), r.weight))
            .collect();

        for u in updates {
            if u.new_weight == 0 || u.new_weight > MAX_RECIPIENT_WEIGHT {
                per_item_err.push(Some(WeightUpdateStatus::InvalidWeight));
                any_failed = true;
                continue;
            }
            match pool.recipients.get(&u.recipient_id) {
                None => {
                    per_item_err.push(Some(WeightUpdateStatus::NotFound));
                    any_failed = true;
                }
                Some(slot) if slot.version != u.expected_version => {
                    per_item_err.push(Some(WeightUpdateStatus::VersionConflict));
                    any_failed = true;
                }
                Some(slot) => {
                    if slot.version.checked_add(1).is_none() {
                        return Err(ClearingError::ArithmeticOverflow("recipient version"));
                    }
                    projected_weights.insert(u.recipient_id.as_str(), u.new_weight);
                    per_item_err.push(None);
                }
            }
        }
        let projected_total: u64 = projected_weights.values().map(|&w| u64::from(w)).sum();
        if projected_total > u64::from(MAX_POOL_TOTAL_WEIGHT) {
            any_failed = true;
            for err in &mut per_item_err {
                if err.is_none() {
                    *err = Some(WeightUpdateStatus::PoolWeightCapExceeded);
                }
            }
        }

        // Phase 2: commit ALL or commit NONE.
        let mut receipts = Vec::with_capacity(updates.len());
        if any_failed {
            for (u, err) in updates.iter().zip(per_item_err.into_iter()) {
                let (ver, wt) = pool
                    .recipients
                    .get(&u.recipient_id)
                    .map(|r| (r.version, r.weight))
                    .unwrap_or((0, 0));
                receipts.push(WeightUpdateReceipt {
                    recipient_id: u.recipient_id.clone(),
                    status: err.unwrap_or(WeightUpdateStatus::BatchRejected),
                    resulting_version: ver,
                    resulting_weight: wt,
                });
            }
            pool.insert_rejected_batch(
                batch_id.to_string(),
                CachedBatchEntry {
                    request_fingerprint: fp,
                    receipts: receipts.clone(),
                },
            );
        } else {
            for u in updates {
                let slot = pool
                    .recipients
                    .get_mut(&u.recipient_id)
                    .expect("validated above");
                slot.weight = u.new_weight;
                slot.version = slot
                    .version
                    .checked_add(1)
                    .expect("version overflow pre-checked in phase 1");
                receipts.push(WeightUpdateReceipt {
                    recipient_id: u.recipient_id.clone(),
                    status: WeightUpdateStatus::Applied,
                    resulting_version: slot.version,
                    resulting_weight: slot.weight,
                });
            }
            pool.insert_applied_batch(
                batch_id.to_string(),
                CachedBatchEntry {
                    request_fingerprint: fp,
                    receipts: receipts.clone(),
                },
            );
        }

        Ok(receipts)
    }

    /// Select next eligible recipient using smooth deficit WRR strictly isolated
    /// per `(tenant_id, pool_id)` (`#314/#315`), crediting alternates when a
    /// full recipient overflows (`#316`), and preserving relative weight ratios
    /// across skipped attempts (`#329`).
    pub fn select_next_recipient(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        skipped_recipients: &BTreeSet<String>,
    ) -> Result<String, ClearingError> {
        let pool_key = CanonicalRoutingKey::encode(&[tenant_id, pool_id])?;
        let pool = self
            .pools
            .get_mut(&pool_key)
            .ok_or(ClearingError::PoolNotFound)?;

        // Eligible = enabled, under max_claims, and not skipped on this attempt.
        let eligible_ids: Vec<String> = pool
            .recipients
            .iter()
            .filter(|(id, r)| {
                r.enabled && r.active_claims < r.max_claims && !skipped_recipients.contains(*id)
            })
            .map(|(id, _)| id.clone())
            .collect();

        if eligible_ids.is_empty() {
            return Err(ClearingError::NoEligibleRecipient);
        }

        // Advance deficit ONLY across eligible recipients so full/skipped nodes
        // do not distort relative weights (`#329`) and the chosen alternate IS
        // accurately credited (`#316`). Compute purely first with checked i64
        // arithmetic so overflow never leaves partial pool mutations.
        let mut eligible_total_weight: i64 = 0;
        for id in &eligible_ids {
            eligible_total_weight = eligible_total_weight
                .checked_add(i64::from(pool.recipients[id].weight))
                .ok_or(ClearingError::ArithmeticOverflow("eligible_total_weight"))?;
        }

        let mut next_deficits: Vec<(String, i64)> = Vec::with_capacity(eligible_ids.len());
        let mut winner_idx: Option<usize> = None;
        let mut best_deficit: Option<i64> = None;
        for (idx, id) in eligible_ids.iter().enumerate() {
            let slot = &pool.recipients[id];
            let next_def = slot
                .deficit
                .checked_add(i64::from(slot.weight))
                .ok_or(ClearingError::ArithmeticOverflow("recipient deficit addition"))?;
            if best_deficit.map_or(true, |best| next_def > best) {
                best_deficit = Some(next_def);
                winner_idx = Some(idx);
            }
            next_deficits.push((id.clone(), next_def));
        }

        let w_idx = winner_idx.expect("eligible_ids non-empty");
        let winner_final_deficit = next_deficits[w_idx]
            .1
            .checked_sub(eligible_total_weight)
            .ok_or(ClearingError::ArithmeticOverflow(
                "winner deficit subtraction",
            ))?;
        let winner_id = next_deficits[w_idx].0.clone();
        let winner_next_active = pool.recipients[&winner_id]
            .active_claims
            .checked_add(1)
            .ok_or(ClearingError::ArithmeticOverflow("active_claims"))?;
        let winner_next_assigned = pool.recipients[&winner_id]
            .assigned_count
            .checked_add(1)
            .ok_or(ClearingError::ArithmeticOverflow("assigned_count"))?;

        for (idx, (id, next_def)) in next_deficits.into_iter().enumerate() {
            let slot = pool.recipients.get_mut(&id).expect("eligible");
            slot.deficit = if idx == w_idx {
                winner_final_deficit
            } else {
                next_def
            };
        }
        let wslot = pool.recipients.get_mut(&winner_id).expect("winner exists");
        wslot.assigned_count = winner_next_assigned;
        wslot.active_claims = winner_next_active;
        Ok(winner_id)
    }

    pub fn release_recipient_claim(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        recipient_id: &str,
    ) -> Result<(), ClearingError> {
        validate_segment("recipient_id", recipient_id)?;
        let pool_key = CanonicalRoutingKey::encode(&[tenant_id, pool_id])?;
        let pool = self
            .pools
            .get_mut(&pool_key)
            .ok_or(ClearingError::PoolNotFound)?;
        let slot = pool
            .recipients
            .get_mut(recipient_id)
            .ok_or(ClearingError::NoEligibleRecipient)?;
        slot.active_claims = slot.active_claims.checked_sub(1).ok_or_else(|| {
            ClearingError::ClaimUnderflow {
                recipient_id: recipient_id.to_string(),
            }
        })?;
        Ok(())
    }

    pub fn recipient_slot(
        &self,
        tenant_id: &str,
        pool_id: &str,
        recipient_id: &str,
    ) -> Result<Option<&RecipientSlot>, ClearingError> {
        validate_segment("recipient_id", recipient_id)?;
        let pool_key = CanonicalRoutingKey::encode(&[tenant_id, pool_id])?;
        Ok(self
            .pools
            .get(&pool_key)
            .and_then(|p| p.recipients.get(recipient_id)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefixed_keys_prevent_pipe_collisions_and_tenant_bleed() {
        // Ductor #330/#331: job/recipient IDs containing '|' MUST NOT collide!
        let k1 = CanonicalRoutingKey::encode(&["t1", "p1", "a|b"]).unwrap();
        let k2 = CanonicalRoutingKey::encode(&["t1", "p1|a", "b"]).unwrap();
        let k3 = CanonicalRoutingKey::encode(&["t1|p1", "a", "b"]).unwrap();
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k2, k3);

        // Ductor #314/#315: two tenants sharing pool_id "default" stay strictly isolated!
        let mut router = StoredRotationRouter::new();
        router
            .register_recipient("tenant-a", "default", "w1", 10, 5)
            .unwrap();
        router
            .register_recipient("tenant-b", "default", "w1", 10, 5)
            .unwrap();
        let empty = BTreeSet::new();
        for _ in 0..3 {
            router
                .select_next_recipient("tenant-a", "default", &empty)
                .unwrap();
        }
        assert_eq!(
            router
                .recipient_slot("tenant-a", "default", "w1")
                .unwrap()
                .unwrap()
                .assigned_count,
            3
        );
        assert_eq!(
            router
                .recipient_slot("tenant-b", "default", "w1")
                .unwrap()
                .unwrap()
                .assigned_count,
            0
        );
    }

    #[test]
    fn lost_lease_fencing_blocks_stale_worker_and_enforces_webhook_slot_cap() {
        let mut store = LeaseFencedClaimStore::new();

        // Worker A claims job-1 for 30s (attempt 1)
        let l1 = store
            .claim_job("t1", "p1", "job|1", "worker-a", JobClass::Ordinary, 1_000, 30)
            .unwrap();
        assert_eq!(l1.attempt_seq, 1);

        // Worker B cannot steal active lease at t=1025
        assert!(matches!(
            store.claim_job("t1", "p1", "job|1", "worker-b", JobClass::Ordinary, 1_025, 30),
            Err(ClearingError::LeaseHeldByActiveOwner { .. })
        ));

        // After lease expires at t=1031, Worker B takes over at attempt 2
        let l2 = store
            .claim_job("t1", "p1", "job|1", "worker-b", JobClass::Ordinary, 1_031, 30)
            .unwrap();
        assert_eq!(l2.attempt_seq, 2);
        assert_eq!(l2.owner_id, "worker-b");

        // Slow Worker A (attempt 1) MUST get LeaseLost on both renew and complete (#270)!
        assert!(matches!(
            store.renew_lease("t1", "p1", "job|1", "worker-a", 1, 1_032, 30),
            Err(ClearingError::LeaseLost { .. })
        ));
        assert!(matches!(
            store.complete_and_release("t1", "p1", "job|1", "worker-a", 1, 1_032, [0xaa; 32]),
            Err(ClearingError::LeaseLost { .. })
        ));

        // Worker B renews and completes cleanly
        store
            .renew_lease("t1", "p1", "job|1", "worker-b", 2, 1_040, 30)
            .unwrap();
        let done = store
            .complete_and_release("t1", "p1", "job|1", "worker-b", 2, 1_050, [0xbb; 32])
            .unwrap();
        assert_eq!(done.status, ClaimStatus::Completed);
        assert_eq!(done.outcome_digest, Some([0xbb; 32]));

        // Anti-starvation slot cap (#270): webhook capped at 2, 3rd slot reserved for ordinary!
        store
            .claim_job(
                "t1",
                "p1",
                "wh-1",
                "worker-c",
                JobClass::WebhookOrRelay,
                2_000,
                60,
            )
            .unwrap();
        store
            .claim_job(
                "t1",
                "p1",
                "wh-2",
                "worker-c",
                JobClass::WebhookOrRelay,
                2_000,
                60,
            )
            .unwrap();
        assert!(matches!(
            store.claim_job(
                "t1",
                "p1",
                "wh-3",
                "worker-c",
                JobClass::WebhookOrRelay,
                2_000,
                60
            ),
            Err(ClearingError::WebhookSlotCapReached { .. })
        ));
        // Ordinary job CAN still take slot 3!
        store
            .claim_job("t1", "p1", "ord-1", "worker-c", JobClass::Ordinary, 2_000, 60)
            .unwrap();
        // 4th job hits concurrency limit 3/3
        assert!(matches!(
            store.claim_job("t1", "p1", "ord-2", "worker-c", JobClass::Ordinary, 2_000, 60),
            Err(ClearingError::WorkerConcurrencyFull { .. })
        ));

        // UnknownDelivery blocks blind re-claim until explicitly reconciled (ADR 008)
        let lu = store
            .claim_job("t1", "p1", "job-unk", "worker-d", JobClass::Ordinary, 3_000, 30)
            .unwrap();
        store
            .mark_unknown_delivery("t1", "p1", "job-unk", "worker-d", lu.attempt_seq, 3_010)
            .unwrap();
        assert_eq!(
            store.claim_job("t1", "p1", "job-unk", "worker-e", JobClass::Ordinary, 4_000, 30),
            Err(ClearingError::UnknownDeliveryRequiresReconciliation)
        );
        let req = store
            .reconcile_unknown_delivery("t1", "p1", "job-unk", None)
            .unwrap();
        assert_eq!(req.status, ClaimStatus::Requeued);
        assert!(req.owner_id.is_empty());
        assert_eq!(req.attempt_seq, 2);

        let lre = store
            .claim_job("t1", "p1", "job-unk", "worker-e", JobClass::Ordinary, 4_001, 30)
            .unwrap();
        assert_eq!(lre.attempt_seq, 3);
    }

    #[test]
    fn reconcile_unknown_delivery_revokes_zombie_token_and_blocks_resurrection() {
        let mut store = LeaseFencedClaimStore::new();
        let l1 = store
            .claim_job("t1", "p1", "job-zombie", "worker-d", JobClass::Ordinary, 3_000, 30)
            .unwrap();
        assert_eq!(l1.attempt_seq, 1);

        store
            .mark_unknown_delivery("t1", "p1", "job-zombie", "worker-d", 1, 3_015)
            .unwrap();
        let requeued = store
            .reconcile_unknown_delivery("t1", "p1", "job-zombie", None)
            .unwrap();
        assert_eq!(requeued.status, ClaimStatus::Requeued);
        assert!(requeued.owner_id.is_empty());
        assert_eq!(requeued.lease_expiry_unix, 0);
        assert_eq!(requeued.attempt_seq, 2);

        // Zombie worker's old (worker-d, 1) token MUST fail even at now_unix = 0 or 3_016!
        assert!(matches!(
            store.complete_and_release("t1", "p1", "job-zombie", "worker-d", 1, 0, [0xde; 32]),
            Err(ClearingError::LeaseLost { .. })
        ));
        assert!(matches!(
            store.complete_and_release("t1", "p1", "job-zombie", "worker-d", 1, 3_016, [0xde; 32]),
            Err(ClearingError::LeaseLost { .. })
        ));
        assert!(matches!(
            store.renew_lease("t1", "p1", "job-zombie", "worker-d", 1, 0, 30),
            Err(ClearingError::LeaseLost { .. })
        ));
        assert!(matches!(
            store.mark_unknown_delivery("t1", "p1", "job-zombie", "worker-d", 1, 0),
            Err(ClearingError::LeaseLost { .. })
        ));
        // Forged empty owner_id with bumped attempt_seq MUST also be rejected!
        assert!(matches!(
            store.complete_and_release("t1", "p1", "job-zombie", "", 2, 0, [0xde; 32]),
            Err(ClearingError::InvalidInput(_))
        ));
        // Even (worker-d, 2) while Requeued MUST fail with LeaseLost!
        assert!(matches!(
            store.complete_and_release("t1", "p1", "job-zombie", "worker-d", 2, 0, [0xde; 32]),
            Err(ClearingError::LeaseLost { .. })
        ));

        // Fresh worker can cleanly claim and complete after reconciliation.
        let l2 = store
            .claim_job("t1", "p1", "job-zombie", "worker-e", JobClass::Ordinary, 4_000, 30)
            .unwrap();
        assert_eq!(l2.attempt_seq, 3);
        let done = store
            .complete_and_release("t1", "p1", "job-zombie", "worker-e", 3, 4_010, [0x42; 32])
            .unwrap();
        assert_eq!(done.status, ClaimStatus::Completed);
    }

    #[test]
    fn expired_lease_rejected_by_complete_and_mark_unknown_before_takeover() {
        let mut store = LeaseFencedClaimStore::new();
        let l1 = store
            .claim_job("t1", "p1", "job-exp", "worker-a", JobClass::Ordinary, 1_000, 30)
            .unwrap();
        assert_eq!(l1.lease_expiry_unix, 1_030);

        // At t=1031 (expired, before any other worker claims it), worker_active_counts is 0
        // and ALL mutating lease operations MUST fail closed with LeaseLost.
        assert_eq!(store.worker_active_counts("worker-a", 1_031), (0, 0));
        assert!(matches!(
            store.complete_and_release("t1", "p1", "job-exp", "worker-a", 1, 1_031, [0xaa; 32]),
            Err(ClearingError::LeaseLost { .. })
        ));
        assert!(matches!(
            store.mark_unknown_delivery("t1", "p1", "job-exp", "worker-a", 1, 1_031),
            Err(ClearingError::LeaseLost { .. })
        ));
        assert!(matches!(
            store.renew_lease("t1", "p1", "job-exp", "worker-a", 1, 1_031, 30),
            Err(ClearingError::LeaseLost { .. })
        ));

        // Exact inclusive boundary t=1030 succeeds on a separate claim.
        let l2 = store
            .claim_job("t1", "p1", "job-edge", "worker-a", JobClass::Ordinary, 1_000, 30)
            .unwrap();
        let done = store
            .complete_and_release(
                "t1",
                "p1",
                "job-edge",
                "worker-a",
                l2.attempt_seq,
                1_030,
                [0xbb; 32],
            )
            .unwrap();
        assert_eq!(done.status, ClaimStatus::Completed);
    }

    #[test]
    fn atomic_weight_updates_all_or_nothing_and_alternate_crediting_rotation() {
        let mut router = StoredRotationRouter::new();
        router.register_recipient("t1", "pool", "r1", 20, 1).unwrap();
        router.register_recipient("t1", "pool", "r2", 10, 5).unwrap();

        // Batch with one stale version MUST reject ALL rows atomically (#279)
        let bad_batch = vec![
            WeightUpdateItem {
                recipient_id: "r1".into(),
                expected_version: 1,
                new_weight: 50,
            },
            WeightUpdateItem {
                recipient_id: "r2".into(),
                expected_version: 99, // stale!
                new_weight: 30,
            },
        ];
        let receipts = router
            .apply_weight_updates_atomic("t1", "pool", "batch-fail-1", &bad_batch)
            .unwrap();
        assert_eq!(receipts[0].status, WeightUpdateStatus::BatchRejected);
        assert_eq!(receipts[1].status, WeightUpdateStatus::VersionConflict);
        // Zero mutation on r1 or r2!
        assert_eq!(
            router.recipient_slot("t1", "pool", "r1").unwrap().unwrap().weight,
            20
        );
        assert_eq!(
            router.recipient_slot("t1", "pool", "r2").unwrap().unwrap().weight,
            10
        );

        // Idempotent retry returns exact same receipts (#279)
        let retry = router
            .apply_weight_updates_atomic("t1", "pool", "batch-fail-1", &bad_batch)
            .unwrap();
        assert_eq!(retry, receipts);

        // Valid batch applies ALL rows atomically and bumps versions
        let good_batch = vec![
            WeightUpdateItem {
                recipient_id: "r1".into(),
                expected_version: 1,
                new_weight: 30,
            },
            WeightUpdateItem {
                recipient_id: "r2".into(),
                expected_version: 1,
                new_weight: 10,
            },
        ];
        let ok_receipts = router
            .apply_weight_updates_atomic("t1", "pool", "batch-ok-1", &good_batch)
            .unwrap();
        assert_eq!(ok_receipts[0].status, WeightUpdateStatus::Applied);
        assert_eq!(ok_receipts[1].status, WeightUpdateStatus::Applied);
        assert_eq!(
            router.recipient_slot("t1", "pool", "r1").unwrap().unwrap().version,
            2
        );
        assert_eq!(
            router.recipient_slot("t1", "pool", "r2").unwrap().unwrap().weight,
            10
        );

        // Alternate crediting when r1 is full (max_claims=1) (#316):
        let empty = BTreeSet::new();
        let first = router.select_next_recipient("t1", "pool", &empty).unwrap();
        assert_eq!(first, "r1");
        let second = router.select_next_recipient("t1", "pool", &empty).unwrap();
        assert_eq!(second, "r2");
        assert_eq!(
            router
                .recipient_slot("t1", "pool", "r2")
                .unwrap()
                .unwrap()
                .assigned_count,
            1
        );
    }

    #[test]
    fn batch_cache_uses_fifo_eviction_and_invalid_batches_do_not_evict_applied() {
        let mut router = StoredRotationRouter::new();
        router.register_recipient("t1", "pool", "r1", 10, 5).unwrap();

        // Fill the applied batch cache to capacity with high-sorting batch IDs.
        let mut ver = 1u64;
        for i in 0..MAX_CACHED_WEIGHT_BATCHES {
            let wt = ((i % 900) + 1) as u32;
            let bid = format!("z_batch_{i:04}");
            let r = router
                .apply_weight_updates_atomic(
                    "t1",
                    "pool",
                    &bid,
                    &[WeightUpdateItem {
                        recipient_id: "r1".into(),
                        expected_version: ver,
                        new_weight: wt,
                    }],
                )
                .unwrap();
            assert_eq!(r[0].status, WeightUpdateStatus::Applied);
            ver += 1;
        }

        // Apply a lexicographically SMALL batch_id ("0000_low_sort") on a full cache.
        // FIFO must evict "z_batch_0000" (oldest), NOT "0000_low_sort".
        let low_batch = vec![WeightUpdateItem {
            recipient_id: "r1".into(),
            expected_version: ver,
            new_weight: 777,
        }];
        let low_receipts = router
            .apply_weight_updates_atomic("t1", "pool", "0000_low_sort", &low_batch)
            .unwrap();
        assert_eq!(low_receipts[0].status, WeightUpdateStatus::Applied);
        ver += 1;

        // Apply another batch — FIFO must evict "z_batch_0001", NOT "0000_low_sort"!
        let next_receipts = router
            .apply_weight_updates_atomic(
                "t1",
                "pool",
                "z_batch_after",
                &[WeightUpdateItem {
                    recipient_id: "r1".into(),
                    expected_version: ver,
                    new_weight: 888,
                }],
            )
            .unwrap();
        assert_eq!(next_receipts[0].status, WeightUpdateStatus::Applied);

        // Idempotent retry of "0000_low_sort" MUST succeed with its exact Applied receipt
        // (regression for BTreeMap lexicographical eviction returning VersionConflict).
        let low_retry = router
            .apply_weight_updates_atomic("t1", "pool", "0000_low_sort", &low_batch)
            .unwrap();
        assert_eq!(low_retry, low_receipts);

        // Flooding invalid/rejected batches MUST NEVER evict applied receipts.
        for i in 0..(MAX_CACHED_REJECTED_WEIGHT_BATCHES + 64) {
            let bad = router
                .apply_weight_updates_atomic(
                    "t1",
                    "pool",
                    &format!("bad_flood_{i:04}"),
                    &[WeightUpdateItem {
                        recipient_id: "r1".into(),
                        expected_version: 999_999, // stale
                        new_weight: 10,
                    }],
                )
                .unwrap();
            assert_eq!(bad[0].status, WeightUpdateStatus::VersionConflict);
        }
        let low_retry_after_flood = router
            .apply_weight_updates_atomic("t1", "pool", "0000_low_sort", &low_batch)
            .unwrap();
        assert_eq!(low_retry_after_flood, low_receipts);

        // Oversized updates batch (> MAX_WEIGHT_UPDATES_PER_BATCH) rejected cleanly.
        let oversized: Vec<WeightUpdateItem> = (0..=MAX_WEIGHT_UPDATES_PER_BATCH)
            .map(|i| WeightUpdateItem {
                recipient_id: format!("r_{i}"),
                expected_version: 1,
                new_weight: 10,
            })
            .collect();
        assert_eq!(
            router.apply_weight_updates_atomic("t1", "pool", "batch-oversized", &oversized),
            Err(ClearingError::CapacityLimitExceeded {
                resource: "weight_updates_per_batch",
                limit: MAX_WEIGHT_UPDATES_PER_BATCH,
            })
        );

        // Invalid recipient_id (empty, NUL byte, >256 bytes) and NUL batch_id rejected.
        for bad_rid in ["", "bad\0id", &"x".repeat(257)] {
            assert!(matches!(
                router.apply_weight_updates_atomic(
                    "t1",
                    "pool",
                    "batch-bad-rid",
                    &[WeightUpdateItem {
                        recipient_id: bad_rid.to_string(),
                        expected_version: 1,
                        new_weight: 10,
                    }]
                ),
                Err(ClearingError::InvalidInput(_))
            ));
        }
        assert!(matches!(
            router.apply_weight_updates_atomic("t1", "pool", "bad\0batch", &low_batch),
            Err(ClearingError::InvalidInput(_))
        ));
    }

    #[test]
    fn capacity_caps_enforced_for_claims_pools_and_recipients() {
        // 1. LeaseFencedClaimStore hard cap (MAX_TRACKED_CLAIMS) + O(1) active index.
        let mut store = LeaseFencedClaimStore::new();
        for i in 0..MAX_TRACKED_CLAIMS {
            let jid = format!("job-{i}");
            let lease = store
                .claim_job("t1", "p1", &jid, "worker-bulk", JobClass::Ordinary, 1_000, 30)
                .unwrap();
            // Leave the last claim expired (uncompleted) to prove takeover still works at cap.
            if i + 1 < MAX_TRACKED_CLAIMS {
                store
                    .complete_and_release(
                        "t1",
                        "p1",
                        &jid,
                        "worker-bulk",
                        lease.attempt_seq,
                        1_001,
                        [0x11; 32],
                    )
                    .unwrap();
            }
        }
        assert_eq!(store.len(), MAX_TRACKED_CLAIMS);
        assert_eq!(
            store.claim_job(
                "t1",
                "p1",
                "job-over-cap",
                "worker-bulk",
                JobClass::Ordinary,
                1_002,
                30,
            ),
            Err(ClearingError::CapacityLimitExceeded {
                resource: "claims",
                limit: MAX_TRACKED_CLAIMS,
            })
        );
        // Existing expired claim can still be taken over at capacity without failing.
        let last_jid = format!("job-{}", MAX_TRACKED_CLAIMS - 1);
        let takeover = store
            .claim_job(
                "t1",
                "p1",
                &last_jid,
                "worker-takeover",
                JobClass::Ordinary,
                1_050,
                30,
            )
            .unwrap();
        assert_eq!(takeover.attempt_seq, 2);
        assert_eq!(store.worker_active_counts("worker-bulk", 1_050), (0, 0));

        // 2. StoredRotationRouter hard cap on MAX_TENANT_POOLS.
        let mut router = StoredRotationRouter::new();
        for i in 0..MAX_TENANT_POOLS {
            router
                .register_recipient(&format!("tenant-{i}"), "p", "r1", 10, 1)
                .unwrap();
        }
        assert_eq!(router.pool_count(), MAX_TENANT_POOLS);
        assert_eq!(
            router.register_recipient("tenant-overflow", "p", "r1", 10, 1),
            Err(ClearingError::CapacityLimitExceeded {
                resource: "tenant_pools",
                limit: MAX_TENANT_POOLS,
            })
        );
        assert_eq!(router.pool_count(), MAX_TENANT_POOLS);

        // 3. StoredRotationRouter hard cap on MAX_RECIPIENTS_PER_POOL.
        let mut pool_router = StoredRotationRouter::new();
        for i in 0..MAX_RECIPIENTS_PER_POOL {
            pool_router
                .register_recipient("t1", "p1", &format!("r-{i}"), 1, 1)
                .unwrap();
        }
        assert_eq!(
            pool_router.register_recipient("t1", "p1", "r-over-cap", 1, 1),
            Err(ClearingError::CapacityLimitExceeded {
                resource: "pool_recipients",
                limit: MAX_RECIPIENTS_PER_POOL,
            })
        );
    }

    #[test]
    fn duplicate_registration_release_underflow_and_deficit_overflow_fail_closed() {
        let mut router = StoredRotationRouter::new();
        router.register_recipient("t1", "pool", "r1", 10, 1).unwrap();
        router.register_recipient("t1", "pool", "r2", 10, 5).unwrap();

        // Claim r1 and bump its version via atomic weight update.
        let empty = BTreeSet::new();
        let chosen = router.select_next_recipient("t1", "pool", &empty).unwrap();
        assert_eq!(chosen, "r1");
        router
            .apply_weight_updates_atomic(
                "t1",
                "pool",
                "bump-r1",
                &[WeightUpdateItem {
                    recipient_id: "r1".into(),
                    expected_version: 1,
                    new_weight: 25,
                }],
            )
            .unwrap();

        // Re-registering r1 MUST fail closed and MUST NOT reset active_claims or version!
        assert_eq!(
            router.register_recipient("t1", "pool", "r1", 50, 10),
            Err(ClearingError::DuplicateRecipient("r1".into()))
        );
        let r1 = router.recipient_slot("t1", "pool", "r1").unwrap().unwrap();
        assert_eq!(r1.active_claims, 1);
        assert_eq!(r1.version, 2);
        assert_eq!(r1.weight, 25);

        // Releasing once succeeds; releasing again at active_claims == 0 MUST fail closed.
        router.release_recipient_claim("t1", "pool", "r1").unwrap();
        assert_eq!(
            router.release_recipient_claim("t1", "pool", "r1"),
            Err(ClearingError::ClaimUnderflow {
                recipient_id: "r1".into(),
            })
        );

        // Checked i64 deficit overflow MUST fail closed with zero partial mutation.
        let pool_key = CanonicalRoutingKey::encode(&["t1", "pool"]).unwrap();
        {
            let pool = router.pools.get_mut(&pool_key).unwrap();
            pool.recipients.get_mut("r1").unwrap().deficit = 0;
            pool.recipients.get_mut("r2").unwrap().deficit = i64::MAX;
        }
        assert!(matches!(
            router.select_next_recipient("t1", "pool", &empty),
            Err(ClearingError::ArithmeticOverflow(_))
        ));
        // r1's deficit was NOT partially incremented before r2 overflowed!
        assert_eq!(
            router.recipient_slot("t1", "pool", "r1").unwrap().unwrap().deficit,
            0
        );
        assert_eq!(
            router.recipient_slot("t1", "pool", "r2").unwrap().unwrap().deficit,
            i64::MAX
        );

        // Checked i64 deficit subtraction underflow near i64::MIN MUST fail closed cleanly.
        {
            let pool = router.pools.get_mut(&pool_key).unwrap();
            pool.recipients.get_mut("r1").unwrap().deficit = i64::MIN;
            pool.recipients.get_mut("r2").unwrap().deficit = i64::MIN;
        }
        assert!(matches!(
            router.select_next_recipient("t1", "pool", &empty),
            Err(ClearingError::ArithmeticOverflow(_))
        ));
    }
}
