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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Maximum concurrent jobs a single worker may hold (`#270`).
pub const MAX_CONCURRENT_JOBS_PER_WORKER: usize = 3;
/// Maximum concurrent webhook/relay jobs per worker (leaves >= 1 ordinary slot, `#270`).
pub const MAX_WEBHOOK_SLOTS_PER_WORKER: usize = 2;
/// Maximum permitted weight per recipient.
pub const MAX_RECIPIENT_WEIGHT: u32 = 1_000;
/// Maximum aggregate weight per tenant pool.
pub const MAX_POOL_TOTAL_WEIGHT: u32 = 10_000;
/// Maximum cached idempotent weight-batch receipt histories per pool.
pub const MAX_CACHED_WEIGHT_BATCHES: usize = 1_024;
/// Maximum lease TTL (7 days).
pub const MAX_LEASE_TTL_SECS: u64 = 604_800;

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
            if p.is_empty() || p.len() > 256 || p.bytes().any(|b| b == 0) {
                return Err(ClearingError::InvalidInput(
                    "key segment must be 1..=256 non-NUL bytes".into(),
                ));
            }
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
}

impl LeaseFencedClaimStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Count active (non-expired, `Claimed`) jobs held by `worker_id` at `now_unix`.
    pub fn worker_active_counts(&self, worker_id: &str, now_unix: u64) -> (usize, usize) {
        let mut total = 0usize;
        let mut webhooks = 0usize;
        for c in self.claims.values() {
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
        (total, webhooks)
    }

    /// Claim (or take over an expired lease on) `(tenant_id, pool_id, job_id)`.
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
        if worker_id.is_empty() || worker_id.len() > 256 || worker_id.bytes().any(|b| b == 0) {
            return Err(ClearingError::InvalidInput("invalid worker_id".into()));
        }
        if lease_ttl_secs == 0 || lease_ttl_secs > MAX_LEASE_TTL_SECS {
            return Err(ClearingError::InvalidInput(format!(
                "lease_ttl_secs must be in 1..={MAX_LEASE_TTL_SECS}"
            )));
        }
        let key = CanonicalRoutingKey::encode(&[tenant_id, pool_id, job_id])?;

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

        let next_attempt = if let Some(existing) = self.claims.get(&key) {
            match existing.status {
                ClaimStatus::Completed | ClaimStatus::Cancelled => {
                    return Err(ClearingError::JobAlreadyTerminal(existing.status));
                }
                ClaimStatus::UnknownDelivery => {
                    return Err(ClearingError::UnknownDeliveryRequiresReconciliation);
                }
                ClaimStatus::Claimed => {
                    if now_unix <= existing.lease_expiry_unix {
                        return Err(ClearingError::LeaseHeldByActiveOwner {
                            owner_id: existing.owner_id.clone(),
                            attempt_seq: existing.attempt_seq,
                            lease_expiry_unix: existing.lease_expiry_unix,
                        });
                    }
                    existing
                        .attempt_seq
                        .checked_add(1)
                        .ok_or_else(|| ClearingError::InvalidInput("attempt_seq overflow".into()))?
                }
            }
        } else {
            1
        };

        let lease_expiry_unix = now_unix
            .checked_add(lease_ttl_secs)
            .ok_or_else(|| ClearingError::InvalidInput("lease expiry overflow".into()))?;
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
        self.claims.insert(key, lease.clone());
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
            .ok_or_else(|| ClearingError::InvalidInput("lease expiry overflow".into()))?;
        Ok(claim.clone())
    }

    /// Atomically record completion outcome AND release the worker slot (`#270`).
    ///
    /// Notice: saving a result checks whether `(worker_id, attempt_seq)` is STILL the
    /// authoritative owner — matching `#270`'s rule that the store decides claim validity
    /// even if a delivery finishes right at the timer edge, while strictly fencing out
    /// any worker whose claim was taken over by a newer `attempt_seq`.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_and_release(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        job_id: &str,
        worker_id: &str,
        attempt_seq: u64,
        outcome_digest: [u8; 32],
    ) -> Result<ClaimLease, ClearingError> {
        if outcome_digest == [0u8; 32] {
            return Err(ClearingError::InvalidInput(
                "outcome_digest must be non-zero".into(),
            ));
        }
        let key = CanonicalRoutingKey::encode(&[tenant_id, pool_id, job_id])?;
        let claim = self.claims.get_mut(&key).ok_or(ClearingError::JobNotFound)?;
        if claim.status != ClaimStatus::Claimed
            || claim.owner_id != worker_id
            || claim.attempt_seq != attempt_seq
        {
            return Err(ClearingError::LeaseLost {
                expected_owner: worker_id.to_string(),
                expected_attempt: attempt_seq,
            });
        }
        claim.status = ClaimStatus::Completed;
        claim.outcome_digest = Some(outcome_digest);
        Ok(claim.clone())
    }

    /// Record `UnknownDelivery` on dispatch timeout (`ADR 008`) — prevents blind
    /// duplicate re-dispatch until an explicit reconciliation resolves it.
    pub fn mark_unknown_delivery(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        job_id: &str,
        worker_id: &str,
        attempt_seq: u64,
    ) -> Result<ClaimLease, ClearingError> {
        let key = CanonicalRoutingKey::encode(&[tenant_id, pool_id, job_id])?;
        let claim = self.claims.get_mut(&key).ok_or(ClearingError::JobNotFound)?;
        if claim.status != ClaimStatus::Claimed
            || claim.owner_id != worker_id
            || claim.attempt_seq != attempt_seq
        {
            return Err(ClearingError::LeaseLost {
                expected_owner: worker_id.to_string(),
                expected_attempt: attempt_seq,
            });
        }
        claim.status = ClaimStatus::UnknownDelivery;
        Ok(claim.clone())
    }

    /// Explicitly reconcile an `UnknownDelivery` claim either as confirmed `Completed`
    /// or safe to re-queue (releasing back to `Cancelled` or clearing for a fresh attempt).
    pub fn reconcile_unknown_delivery(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        job_id: &str,
        confirmed_outcome: Option<[u8; 32]>,
    ) -> Result<ClaimLease, ClearingError> {
        let key = CanonicalRoutingKey::encode(&[tenant_id, pool_id, job_id])?;
        let claim = self.claims.get_mut(&key).ok_or(ClearingError::JobNotFound)?;
        if claim.status != ClaimStatus::UnknownDelivery {
            return Err(ClearingError::InvalidInput(
                "job is not in UnknownDelivery".into(),
            ));
        }
        if let Some(digest) = confirmed_outcome {
            if digest == [0u8; 32] {
                return Err(ClearingError::InvalidInput(
                    "outcome_digest must be non-zero".into(),
                ));
            }
            claim.status = ClaimStatus::Completed;
            claim.outcome_digest = Some(digest);
        } else {
            // Re-open with expired lease so the next claim increments attempt_seq cleanly.
            claim.status = ClaimStatus::Claimed;
            claim.lease_expiry_unix = 0;
        }
        Ok(claim.clone())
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
    cached_batches: BTreeMap<String, CachedBatchEntry>,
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
        // Validate recipient_id via length-prefixed framing check
        let _ = CanonicalRoutingKey::encode(&[tenant_id, pool_id, recipient_id])?;
        let pool_key = CanonicalRoutingKey::encode(&[tenant_id, pool_id])?;
        let pool = self.pools.entry(pool_key).or_default();
        let existing_sum: u64 = pool
            .recipients
            .iter()
            .filter(|(k, _)| k.as_str() != recipient_id)
            .map(|(_, r)| u64::from(r.weight))
            .sum();
        if existing_sum + u64::from(weight) > u64::from(MAX_POOL_TOTAL_WEIGHT) {
            return Err(ClearingError::InvalidInput(
                "pool total weight exceeds cap".into(),
            ));
        }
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
    /// - If ANY item fails version/weight/pool-cap validation, ZERO rows are mutated and
    ///   otherwise-valid items receive `WeightUpdateStatus::BatchRejected`.
    pub fn apply_weight_updates_atomic(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        batch_id: &str,
        updates: &[WeightUpdateItem],
    ) -> Result<Vec<WeightUpdateReceipt>, ClearingError> {
        if batch_id.is_empty() || batch_id.len() > 128 || updates.is_empty() {
            return Err(ClearingError::InvalidInput(
                "batch_id and updates must be non-empty".into(),
            ));
        }
        let pool_key = CanonicalRoutingKey::encode(&[tenant_id, pool_id])?;
        let pool = self
            .pools
            .get_mut(&pool_key)
            .ok_or(ClearingError::PoolNotFound)?;

        let mut fp = Vec::new();
        let mut seen_ids = BTreeSet::new();
        for u in updates {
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

        if let Some(cached) = pool.cached_batches.get(batch_id) {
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
                Some(_) => {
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
        } else {
            for u in updates {
                let slot = pool
                    .recipients
                    .get_mut(&u.recipient_id)
                    .expect("validated above");
                slot.weight = u.new_weight;
                slot.version = slot.version.saturating_add(1);
                receipts.push(WeightUpdateReceipt {
                    recipient_id: u.recipient_id.clone(),
                    status: WeightUpdateStatus::Applied,
                    resulting_version: slot.version,
                    resulting_weight: slot.weight,
                });
            }
        }

        if pool.cached_batches.len() >= MAX_CACHED_WEIGHT_BATCHES {
            if let Some(oldest) = pool.cached_batches.keys().next().cloned() {
                pool.cached_batches.remove(&oldest);
            }
        }
        pool.cached_batches.insert(
            batch_id.to_string(),
            CachedBatchEntry {
                request_fingerprint: fp,
                receipts: receipts.clone(),
            },
        );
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
        // accurately credited (`#316`).
        let eligible_total_weight: i64 = eligible_ids
            .iter()
            .map(|id| i64::from(pool.recipients[id].weight))
            .sum();

        let mut chosen_id: Option<String> = None;
        let mut best_deficit = i64::MIN;
        for id in &eligible_ids {
            let slot = pool.recipients.get_mut(id).expect("eligible");
            slot.deficit += i64::from(slot.weight);
            if slot.deficit > best_deficit {
                best_deficit = slot.deficit;
                chosen_id = Some(id.clone());
            }
        }
        let winner = chosen_id.expect("eligible_ids non-empty");
        let wslot = pool.recipients.get_mut(&winner).expect("winner exists");
        wslot.deficit -= eligible_total_weight;
        wslot.assigned_count = wslot.assigned_count.saturating_add(1);
        wslot.active_claims = wslot.active_claims.saturating_add(1);
        Ok(winner)
    }

    pub fn release_recipient_claim(
        &mut self,
        tenant_id: &str,
        pool_id: &str,
        recipient_id: &str,
    ) -> Result<(), ClearingError> {
        let pool_key = CanonicalRoutingKey::encode(&[tenant_id, pool_id])?;
        let pool = self
            .pools
            .get_mut(&pool_key)
            .ok_or(ClearingError::PoolNotFound)?;
        let slot = pool
            .recipients
            .get_mut(recipient_id)
            .ok_or(ClearingError::NoEligibleRecipient)?;
        slot.active_claims = slot.active_claims.saturating_sub(1);
        Ok(())
    }

    pub fn recipient_slot(
        &self,
        tenant_id: &str,
        pool_id: &str,
        recipient_id: &str,
    ) -> Result<Option<&RecipientSlot>, ClearingError> {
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
        router.register_recipient("tenant-a", "default", "w1", 10, 5).unwrap();
        router.register_recipient("tenant-b", "default", "w1", 10, 5).unwrap();
        let empty = BTreeSet::new();
        for _ in 0..3 {
            router.select_next_recipient("tenant-a", "default", &empty).unwrap();
        }
        assert_eq!(
            router.recipient_slot("tenant-a", "default", "w1").unwrap().unwrap().assigned_count,
            3
        );
        assert_eq!(
            router.recipient_slot("tenant-b", "default", "w1").unwrap().unwrap().assigned_count,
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
            store.complete_and_release("t1", "p1", "job|1", "worker-a", 1, [0xaa; 32]),
            Err(ClearingError::LeaseLost { .. })
        ));

        // Worker B renews and completes cleanly
        store
            .renew_lease("t1", "p1", "job|1", "worker-b", 2, 1_040, 30)
            .unwrap();
        let done = store
            .complete_and_release("t1", "p1", "job|1", "worker-b", 2, [0xbb; 32])
            .unwrap();
        assert_eq!(done.status, ClaimStatus::Completed);
        assert_eq!(done.outcome_digest, Some([0xbb; 32]));

        // Anti-starvation slot cap (#270): webhook capped at 2, 3rd slot reserved for ordinary!
        store
            .claim_job("t1", "p1", "wh-1", "worker-c", JobClass::WebhookOrRelay, 2_000, 60)
            .unwrap();
        store
            .claim_job("t1", "p1", "wh-2", "worker-c", JobClass::WebhookOrRelay, 2_000, 60)
            .unwrap();
        assert!(matches!(
            store.claim_job("t1", "p1", "wh-3", "worker-c", JobClass::WebhookOrRelay, 2_000, 60),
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
            .mark_unknown_delivery("t1", "p1", "job-unk", "worker-d", lu.attempt_seq)
            .unwrap();
        assert_eq!(
            store.claim_job("t1", "p1", "job-unk", "worker-e", JobClass::Ordinary, 4_000, 30),
            Err(ClearingError::UnknownDeliveryRequiresReconciliation)
        );
        store
            .reconcile_unknown_delivery("t1", "p1", "job-unk", None)
            .unwrap();
        let lre = store
            .claim_job("t1", "p1", "job-unk", "worker-e", JobClass::Ordinary, 4_001, 30)
            .unwrap();
        assert_eq!(lre.attempt_seq, 2);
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
        assert_eq!(router.recipient_slot("t1", "pool", "r1").unwrap().unwrap().weight, 20);
        assert_eq!(router.recipient_slot("t1", "pool", "r2").unwrap().unwrap().weight, 10);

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
        assert_eq!(router.recipient_slot("t1", "pool", "r1").unwrap().unwrap().version, 2);
        assert_eq!(router.recipient_slot("t1", "pool", "r2").unwrap().unwrap().weight, 10);

        // Alternate crediting when r1 is full (max_claims=1) (#316):
        let empty = BTreeSet::new();
        let first = router.select_next_recipient("t1", "pool", &empty).unwrap();
        assert_eq!(first, "r1");
        let second = router.select_next_recipient("t1", "pool", &empty).unwrap();
        assert_eq!(second, "r2");
        assert_eq!(
            router.recipient_slot("t1", "pool", "r2").unwrap().unwrap().assigned_count,
            1
        );
    }
}
