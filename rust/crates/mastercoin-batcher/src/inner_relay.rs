//! Phase 2B permissionless inner-proof relay for local/regtest batchers.
//!
//! Users prove on their own device and submit only
//! `(PrivateTransferStatement, P3I3 inner_proof)`. This relay:
//!
//! 1. Bounds blob size, queue occupancy, queued bytes, and per-peer rate.
//! 2. Verifies each inner proof **before** queueing.
//! 3. Rejects duplicate nullifiers and commitments.
//! 4. Hands verified items to the existing `P3A3` aggregator
//!    (`prove_recursive_inner_batch`).
//!
//! No public network listener is started here. Construction is refused
//! outside [`LedgerNetwork::Regtest`]. Spending keys never enter this
//! module.

use std::collections::{HashSet, VecDeque};
use std::fmt;

use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateTransferStatement, EMPTY_LEAF, MAX_BATCH_ROOTS,
};
use mastercoin_stark::inner_codec::INNER_PROOF_MAGIC;
use mastercoin_stark::params::MAX_INNER_STARK_PROOF_BYTES;
use mastercoin_stark::public_inputs::validate_statement_shape;
use mastercoin_stark::{
    prove_recursive_inner_batch, verify_inner_private_transfer, verify_recursive_inner_batch,
    MAX_RECURSIVE_AGG_BATCH,
};

use crate::antispam::{ZeroFeeRateLimiter, MAX_SENDER_TAG_LEN};

/// Hard cap on queued verified inner proofs (two aggregator folds).
pub const MAX_RELAY_QUEUE_ITEMS: usize = MAX_RECURSIVE_AGG_BATCH * 2;

/// Hard cap on queued inner-proof bytes.
pub const MAX_RELAY_QUEUE_BYTES: usize = MAX_RELAY_QUEUE_ITEMS * MAX_INNER_STARK_PROOF_BYTES;

/// Hard cap on remembered nullifiers/commitments after handoff so a
/// drained proof cannot be replayed into a later fold, while memory
/// stays bounded.
pub const MAX_RELAY_SEEN_DIGESTS: usize = 4_096;

/// Default per-peer submission window.
pub const DEFAULT_RELAY_RATE_WINDOW_SECS: u64 = 60;

/// Default per-peer submissions accepted inside one window.
pub const DEFAULT_RELAY_MAX_SUBMITS_PER_WINDOW: usize = 8;

/// Fail-closed relay errors. Inner STARK / aggregator failures keep
/// the original [`LedgerError`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InnerRelayError {
    /// Mainnet intake is refused; L1 recursive batching stays parked.
    MainnetRefused,
    /// This slice is local/regtest only.
    NetworkNotLocal,
    /// Per-peer submission budget exhausted.
    RateLimited,
    /// Peer key empty or longer than [`MAX_SENDER_TAG_LEN`].
    BadPeerKey,
    /// Inner proof exceeds [`MAX_INNER_STARK_PROOF_BYTES`].
    Oversized,
    /// Empty inner-proof blob.
    EmptyProof,
    /// Blob is not a `P3I3` inner proof.
    BadMagic,
    /// Nullifier or output commitment already queued or handed off.
    Duplicate,
    /// Queue item cap reached.
    QueueFull,
    /// Queue byte cap reached.
    QueueBytesExceeded,
    /// Seen-digest memory cap reached; fail closed rather than forget.
    SeenSetFull,
    /// Statement shape, decode, or inner-proof verification failed.
    Invalid(LedgerError),
    /// Existing aggregator refused the drained batch.
    AggregateFailed(LedgerError),
}

impl fmt::Display for InnerRelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MainnetRefused => write!(f, "inner-proof relay refuses Mainnet"),
            Self::NetworkNotLocal => write!(f, "inner-proof relay is regtest/local only"),
            Self::RateLimited => write!(f, "inner-proof relay rate limit exceeded"),
            Self::BadPeerKey => write!(f, "inner-proof relay peer key is invalid"),
            Self::Oversized => write!(f, "inner proof exceeds {MAX_INNER_STARK_PROOF_BYTES} bytes"),
            Self::EmptyProof => write!(f, "inner proof is empty"),
            Self::BadMagic => write!(f, "inner proof is not a P3I3 blob"),
            Self::Duplicate => write!(f, "duplicate nullifier or commitment"),
            Self::QueueFull => write!(f, "inner-proof relay queue is full"),
            Self::QueueBytesExceeded => write!(f, "inner-proof relay queue byte cap exceeded"),
            Self::SeenSetFull => write!(f, "inner-proof relay seen-digest cap exceeded"),
            Self::Invalid(e) => write!(f, "inner proof refused: {e:?}"),
            Self::AggregateFailed(e) => write!(f, "aggregation refused: {e:?}"),
        }
    }
}

#[derive(Clone, Debug)]
struct QueuedInner {
    statement: PrivateTransferStatement,
    proof: Vec<u8>,
}

/// In-process permissionless relay: verify, queue, aggregate.
#[derive(Debug)]
pub struct InnerProofRelay {
    network: LedgerNetwork,
    queue: VecDeque<QueuedInner>,
    queued_bytes: usize,
    max_queue_items: usize,
    max_queue_bytes: usize,
    seen_nullifiers: HashSet<[u8; 32]>,
    seen_commitments: HashSet<[u8; 32]>,
    rate: ZeroFeeRateLimiter,
}

impl InnerProofRelay {
    /// Construct a regtest relay with default queue and rate bounds.
    pub fn new(network: LedgerNetwork) -> Result<Self, InnerRelayError> {
        Self::with_limits(
            network,
            DEFAULT_RELAY_RATE_WINDOW_SECS,
            DEFAULT_RELAY_MAX_SUBMITS_PER_WINDOW,
            MAX_RELAY_QUEUE_ITEMS,
            MAX_RELAY_QUEUE_BYTES,
        )
    }

    /// Construct a relay with explicit rate and queue bounds (tests).
    pub fn with_limits(
        network: LedgerNetwork,
        window_secs: u64,
        max_submits_per_window: usize,
        max_queue_items: usize,
        max_queue_bytes: usize,
    ) -> Result<Self, InnerRelayError> {
        if matches!(network, LedgerNetwork::Mainnet) {
            return Err(InnerRelayError::MainnetRefused);
        }
        if !matches!(network, LedgerNetwork::Regtest) {
            return Err(InnerRelayError::NetworkNotLocal);
        }
        Ok(Self {
            network,
            queue: VecDeque::new(),
            queued_bytes: 0,
            max_queue_items: max_queue_items.max(1),
            max_queue_bytes: max_queue_bytes.max(1),
            seen_nullifiers: HashSet::new(),
            seen_commitments: HashSet::new(),
            rate: ZeroFeeRateLimiter::new(window_secs, max_submits_per_window),
        })
    }

    pub fn network(&self) -> LedgerNetwork {
        self.network
    }

    pub fn queued_len(&self) -> usize {
        self.queue.len()
    }

    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    /// Accept one bounded `(statement, P3I3)` submission after verifying
    /// the inner proof. `peer_key` MUST be a locally observed identifier
    /// (never an attacker-supplied JSON tag).
    pub fn submit(
        &mut self,
        statement: PrivateTransferStatement,
        inner_proof: Vec<u8>,
        peer_key: &str,
        now_secs: u64,
    ) -> Result<(), InnerRelayError> {
        let key = peer_key.trim();
        if key.is_empty() || key.len() > MAX_SENDER_TAG_LEN {
            return Err(InnerRelayError::BadPeerKey);
        }
        self.rate
            .check_and_record(key, now_secs)
            .map_err(|_| InnerRelayError::RateLimited)?;

        if inner_proof.len() > MAX_INNER_STARK_PROOF_BYTES {
            return Err(InnerRelayError::Oversized);
        }
        if inner_proof.is_empty() {
            return Err(InnerRelayError::EmptyProof);
        }
        if inner_proof.len() < INNER_PROOF_MAGIC.len()
            || inner_proof[..INNER_PROOF_MAGIC.len()] != INNER_PROOF_MAGIC
        {
            return Err(InnerRelayError::BadMagic);
        }

        validate_statement_shape(&statement).map_err(InnerRelayError::Invalid)?;
        self.reject_duplicates(&statement)?;

        if self.queue.len() >= self.max_queue_items {
            return Err(InnerRelayError::QueueFull);
        }
        let next_bytes = self
            .queued_bytes
            .checked_add(inner_proof.len())
            .ok_or(InnerRelayError::QueueBytesExceeded)?;
        if next_bytes > self.max_queue_bytes {
            return Err(InnerRelayError::QueueBytesExceeded);
        }
        if self.seen_nullifiers.len() + statement.nullifiers.len() > MAX_RELAY_SEEN_DIGESTS
            || self.seen_commitments.len() + statement.new_commitments.len()
                > MAX_RELAY_SEEN_DIGESTS
        {
            return Err(InnerRelayError::SeenSetFull);
        }

        verify_inner_private_transfer(self.network, &statement, &inner_proof)
            .map_err(InnerRelayError::Invalid)?;

        for nf in statement.nullifiers {
            self.seen_nullifiers.insert(nf);
        }
        for cm in statement.new_commitments {
            self.seen_commitments.insert(cm);
        }
        self.queued_bytes = next_bytes;
        self.queue.push_back(QueuedInner {
            statement,
            proof: inner_proof,
        });
        Ok(())
    }

    /// Drain a FIFO prefix that fits both [`MAX_RECURSIVE_AGG_BATCH`]
    /// and [`MAX_BATCH_ROOTS`], then fold it with the existing `P3A3`
    /// aggregator. A 9th distinct snapshot root starts the next fold
    /// instead of wedging the queue. On aggregator failure the items
    /// stay queued. Seen nullifiers/commitments are retained after a
    /// successful handoff so the same spend cannot be replayed.
    pub fn drain_and_aggregate(&mut self) -> Result<Vec<u8>, InnerRelayError> {
        if self.queue.is_empty() {
            return Err(InnerRelayError::Invalid(
                LedgerError::InvalidPrivateStatement,
            ));
        }
        let n = self.next_fold_len();
        if n == 0 {
            return Err(InnerRelayError::Invalid(
                LedgerError::InvalidPrivateStatement,
            ));
        }
        let entries: Vec<(PrivateTransferStatement, Vec<u8>)> = self
            .queue
            .iter()
            .take(n)
            .map(|item| (item.statement.clone(), item.proof.clone()))
            .collect();
        let statements: Vec<PrivateTransferStatement> =
            entries.iter().map(|(s, _)| s.clone()).collect();

        let agg = prove_recursive_inner_batch(self.network, &entries)
            .map_err(InnerRelayError::AggregateFailed)?;
        verify_recursive_inner_batch(self.network, &statements, &agg)
            .map_err(InnerRelayError::AggregateFailed)?;

        for _ in 0..n {
            if let Some(item) = self.queue.pop_front() {
                self.queued_bytes = self.queued_bytes.saturating_sub(item.proof.len());
            }
        }
        Ok(agg)
    }

    /// Longest FIFO prefix that the aggregator will accept: at most
    /// [`MAX_RECURSIVE_AGG_BATCH`] items and [`MAX_BATCH_ROOTS`] distinct
    /// snapshot roots. Always at least 1 when the queue is non-empty,
    /// because each queued statement carries exactly one root.
    fn next_fold_len(&self) -> usize {
        let mut roots: HashSet<[u8; 32]> = HashSet::new();
        let mut n = 0usize;
        for item in &self.queue {
            if n >= MAX_RECURSIVE_AGG_BATCH {
                break;
            }
            let root = item.statement.merkle_root;
            if !roots.contains(&root) {
                if roots.len() >= MAX_BATCH_ROOTS {
                    break;
                }
                roots.insert(root);
            }
            n += 1;
        }
        n
    }

    fn reject_duplicates(
        &self,
        statement: &PrivateTransferStatement,
    ) -> Result<(), InnerRelayError> {
        if statement.nullifiers[0] == statement.nullifiers[1] {
            return Err(InnerRelayError::Invalid(
                LedgerError::DuplicateNullifierInTx,
            ));
        }
        for nf in &statement.nullifiers {
            if self.seen_nullifiers.contains(nf) {
                return Err(InnerRelayError::Duplicate);
            }
        }
        for cm in &statement.new_commitments {
            if *cm == EMPTY_LEAF {
                return Err(InnerRelayError::Invalid(LedgerError::InvalidNoteCommitment));
            }
            if self.seen_commitments.contains(cm) {
                return Err(InnerRelayError::Duplicate);
            }
        }
        Ok(())
    }
}
