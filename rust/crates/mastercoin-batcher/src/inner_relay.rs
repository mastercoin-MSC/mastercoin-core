//! Phase 2B / P3A4 permissionless inner-proof relay for local/regtest batchers.
//!
//! Users prove on their own device and submit only
//! `(PrivateTransferStatement, P3I3 inner_proof)`. This relay:
//!
//! 1. Bounds blob size, queue occupancy, queued bytes, and per-peer rate.
//! 2. Verifies each inner proof **before** queueing.
//! 3. Rejects duplicate nullifiers and commitments.
//! 4. Hands verified items to either the legacy `P3A3` aggregator
//!    ([`InnerProofRelay::drain_and_aggregate`]) or the compact multi-leaf
//!    `P3A4` folder ([`InnerProofRelay::fold_next_batch_p3a4`], `N = 1..=4`,
//!    zero raw `inner_proofs` on the wire).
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
    build_p3a4_public_inputs, compute_statements_merkle_root, decode_p3a4_proof, encode_p3a4_proof,
    prove_p3a4_folded_batch, prove_recursive_inner_batch, verify_inner_private_transfer,
    verify_p3a4_folded_batch, verify_recursive_inner_batch, FOLD_PROOF_MAGIC, INNER_VERIFIER_WIDTH,
    MAX_P3A4_DIRECT_LEAVES, MAX_P3A4_PROOF_BYTES, MAX_RECURSIVE_AGG_BATCH,
};

use crate::antispam::{ZeroFeeRateLimiter, MAX_SENDER_TAG_LEN};

/// Hard cap on queued verified inner proofs (two `P3A3` aggregator folds).
pub const MAX_RELAY_QUEUE_ITEMS: usize = MAX_RECURSIVE_AGG_BATCH * 2;

/// Hard cap on leaves folded in a single `P3A4` multi-leaf outer proof (`4`).
pub const MAX_P3A4_RELAY_BATCH: usize = MAX_P3A4_DIRECT_LEAVES;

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
    /// Proof exceeds its maximum allowed byte cap.
    Oversized,
    /// Empty proof blob.
    EmptyProof,
    /// Blob does not carry the expected magic prefix (`P3I3` or `P3A4`).
    BadMagic,
    /// Nullifier or output commitment already queued or handed off.
    Duplicate,
    /// Queue item cap reached.
    QueueFull,
    /// Queue byte cap reached.
    QueueBytesExceeded,
    /// Seen-digest memory cap reached; fail closed rather than forget.
    SeenSetFull,
    /// Statement shape, decode, or STARK proof verification failed.
    Invalid(LedgerError),
    /// Aggregator / folder refused or failed to self-verify the drained batch.
    AggregateFailed(LedgerError),
}

impl fmt::Display for InnerRelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MainnetRefused => write!(f, "inner-proof relay refuses Mainnet"),
            Self::NetworkNotLocal => write!(f, "inner-proof relay is regtest/local only"),
            Self::RateLimited => write!(f, "inner-proof relay rate limit exceeded"),
            Self::BadPeerKey => write!(f, "inner-proof relay peer key is invalid"),
            Self::Oversized => write!(f, "proof exceeds maximum allowed byte cap"),
            Self::EmptyProof => write!(f, "proof is empty"),
            Self::BadMagic => write!(f, "proof does not carry the expected magic prefix"),
            Self::Duplicate => write!(f, "duplicate nullifier or commitment"),
            Self::QueueFull => write!(f, "inner-proof relay queue is full"),
            Self::QueueBytesExceeded => write!(f, "inner-proof relay queue byte cap exceeded"),
            Self::SeenSetFull => write!(f, "inner-proof relay seen-digest cap exceeded"),
            Self::Invalid(e) => write!(f, "proof refused: {e:?}"),
            Self::AggregateFailed(e) => write!(f, "aggregation refused: {e:?}"),
        }
    }
}

impl std::error::Error for InnerRelayError {}

/// Compact multi-leaf `P3A4` folded batch emitted by
/// [`InnerProofRelay::fold_next_batch_p3a4`].
///
/// Carries only the ordered statements, their canonical binary Poseidon2
/// Merkle root (`pi[4..12]`), and the single outer `P3A4` SHA-256-FRI proof
/// bytes (`<= MAX_P3A4_PROOF_BYTES`) — zero raw `inner_proofs` on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldedP3a4RelayBatch {
    /// Folded statements in canonical FIFO order (`1..=MAX_P3A4_RELAY_BATCH`).
    pub statements: Vec<PrivateTransferStatement>,
    /// Canonical 8-word BabyBear Poseidon2 binary Merkle root over `statements`.
    pub statements_merkle_root: [u32; 8],
    /// Canonical `P3A4` wire bytes (`magic = b"P3A4"`, zero `inner_proofs`).
    pub proof_bytes: Vec<u8>,
    /// Number of folded statements (`statements.len()`).
    pub batch_count: usize,
    /// Exact wire length in bytes (`proof_bytes.len()`).
    pub wire_bytes: usize,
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

        self.drain_committed_prefix(n);
        Ok(agg)
    }

    /// Return the exact FIFO batch size (`0..=MAX_P3A4_RELAY_BATCH`) that the
    /// next [`Self::fold_next_batch_p3a4`] call will fold, respecting both
    /// [`MAX_P3A4_RELAY_BATCH`] (`4`) and [`MAX_BATCH_ROOTS`].
    pub fn next_p3a4_batch_len(&self) -> usize {
        self.next_p3a4_fold_len()
    }

    /// Drain a FIFO prefix that fits both [`MAX_P3A4_RELAY_BATCH`] (`4`) and
    /// [`MAX_BATCH_ROOTS`], then fold it into a single compact `P3A4` outer
    /// SHA-256-FRI proof with **zero** raw `inner_proofs` on the wire.
    ///
    /// Returns `Ok(None)` when the queue is empty. Before committing the drain
    /// from the queue, this method runs:
    /// 1. [`prove_p3a4_folded_batch`] (`N = 1..=4`, `K = N.next_power_of_two()`),
    /// 2. canonical `decode_p3a4_proof` + `encode_p3a4_proof` round-trip check, and
    /// 3. full fail-closed [`verify_folded_p3a4_batch`] self-verification.
    ///
    /// On any error, the queue and `queued_bytes` remain completely untouched
    /// (atomic rollback-on-error: queued proofs are never silently dropped).
    /// Seen nullifiers and commitments are retained after a successful fold so
    /// a folded spend cannot be replayed.
    pub fn fold_next_batch_p3a4(
        &mut self,
    ) -> Result<Option<FoldedP3a4RelayBatch>, InnerRelayError> {
        self.fold_next_batch_p3a4_capped(MAX_P3A4_RELAY_BATCH)
    }

    /// Same as [`Self::fold_next_batch_p3a4`], with an explicit caller-provided
    /// leaf cap `max_leaves` (`1..=MAX_P3A4_RELAY_BATCH`). Fails closed if
    /// `max_leaves == 0` or `max_leaves > MAX_P3A4_RELAY_BATCH`.
    pub fn fold_next_batch_p3a4_capped(
        &mut self,
        max_leaves: usize,
    ) -> Result<Option<FoldedP3a4RelayBatch>, InnerRelayError> {
        if max_leaves == 0 || max_leaves > MAX_P3A4_RELAY_BATCH {
            return Err(InnerRelayError::Invalid(
                LedgerError::InvalidPrivateStatement,
            ));
        }
        if self.queue.is_empty() {
            return Ok(None);
        }
        let n = self.next_fold_len_with_cap(max_leaves);
        if n == 0 {
            return Ok(None);
        }
        let entries: Vec<(PrivateTransferStatement, Vec<u8>)> = self
            .queue
            .iter()
            .take(n)
            .map(|item| (item.statement.clone(), item.proof.clone()))
            .collect();
        let statements: Vec<PrivateTransferStatement> =
            entries.iter().map(|(s, _)| s.clone()).collect();

        let proof_bytes = prove_p3a4_folded_batch(self.network, &entries)
            .map_err(InnerRelayError::AggregateFailed)?;
        if proof_bytes.len() > MAX_P3A4_PROOF_BYTES {
            return Err(InnerRelayError::AggregateFailed(LedgerError::ProofTooLarge));
        }
        if proof_bytes.len() < FOLD_PROOF_MAGIC.len()
            || proof_bytes[..FOLD_PROOF_MAGIC.len()] != FOLD_PROOF_MAGIC
        {
            return Err(InnerRelayError::AggregateFailed(
                LedgerError::InvalidStarkProof,
            ));
        }

        // Canonical encode/decode round-trip self-check before committing drain.
        let decoded = decode_p3a4_proof(&proof_bytes, INNER_VERIFIER_WIDTH)
            .map_err(InnerRelayError::AggregateFailed)?;
        let reencoded = encode_p3a4_proof(&decoded, INNER_VERIFIER_WIDTH)
            .map_err(InnerRelayError::AggregateFailed)?;
        if reencoded != proof_bytes {
            return Err(InnerRelayError::AggregateFailed(
                LedgerError::InvalidStarkProof,
            ));
        }

        let root_vals = compute_statements_merkle_root(self.network, &statements)
            .map_err(InnerRelayError::AggregateFailed)?;
        let pi = build_p3a4_public_inputs(self.network, statements.len() as u32, &root_vals)
            .map_err(InnerRelayError::AggregateFailed)?;
        let mut statements_merkle_root = [0u32; 8];
        statements_merkle_root.copy_from_slice(&pi[4..12]);

        verify_folded_p3a4_batch(self.network, &statements, &proof_bytes).map_err(|e| match e {
            InnerRelayError::Invalid(le) | InnerRelayError::AggregateFailed(le) => {
                InnerRelayError::AggregateFailed(le)
            }
            other => other,
        })?;

        self.drain_committed_prefix(n);
        let batch_count = statements.len();
        let wire_bytes = proof_bytes.len();
        Ok(Some(FoldedP3a4RelayBatch {
            statements,
            statements_merkle_root,
            proof_bytes,
            batch_count,
            wire_bytes,
        }))
    }

    /// Fail-closed verifier for a folded `P3A4` relay batch against ONLY
    /// `(network, statements, proof_bytes)` — zero raw `inner_proofs` on the
    /// wire and zero inner `p3_uni_stark::verify` calls.
    pub fn verify_folded_p3a4_batch(
        network: LedgerNetwork,
        statements: &[PrivateTransferStatement],
        proof_bytes: &[u8],
    ) -> Result<(), InnerRelayError> {
        verify_folded_p3a4_batch(network, statements, proof_bytes)
    }

    fn drain_committed_prefix(&mut self, n: usize) {
        for _ in 0..n {
            if let Some(item) = self.queue.pop_front() {
                self.queued_bytes = self.queued_bytes.saturating_sub(item.proof.len());
            }
        }
    }

    /// Longest FIFO prefix that the `P3A3` aggregator will accept: at most
    /// [`MAX_RECURSIVE_AGG_BATCH`] items and [`MAX_BATCH_ROOTS`] distinct
    /// snapshot roots. Always at least 1 when the queue is non-empty,
    /// because each queued statement carries exactly one root.
    fn next_fold_len(&self) -> usize {
        self.next_fold_len_with_cap(MAX_RECURSIVE_AGG_BATCH)
    }

    /// Longest FIFO prefix that the `P3A4` multi-leaf folder will accept: at
    /// most [`MAX_P3A4_RELAY_BATCH`] (`4`) items and [`MAX_BATCH_ROOTS`]
    /// distinct snapshot roots.
    fn next_p3a4_fold_len(&self) -> usize {
        self.next_fold_len_with_cap(MAX_P3A4_RELAY_BATCH)
    }

    fn next_fold_len_with_cap(&self, max_items: usize) -> usize {
        let mut roots: HashSet<[u8; 32]> = HashSet::new();
        let mut n = 0usize;
        for item in &self.queue {
            if n >= max_items {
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

/// Fail-closed verifier for a compact `P3A4` folded relay batch against ONLY
/// `(network, statements, proof_bytes)`.
///
/// Decodes the `P3A4` envelope via [`decode_p3a4_proof`] and verifies the
/// single outer SHA-256-FRI proof via [`verify_p3a4_folded_batch`] (zero
/// inner `p3_uni_stark::verify` calls, zero raw `inner_proofs` on the wire).
/// Enforces local/regtest network policy, magic/size bounds, batch leaf count
/// (`1..=MAX_P3A4_RELAY_BATCH`), `MAX_BATCH_ROOTS`, and cross-statement
/// duplicate nullifier/commitment rejection.
pub fn verify_folded_p3a4_batch(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    proof_bytes: &[u8],
) -> Result<(), InnerRelayError> {
    if matches!(network, LedgerNetwork::Mainnet) {
        return Err(InnerRelayError::MainnetRefused);
    }
    if !matches!(network, LedgerNetwork::Regtest) {
        return Err(InnerRelayError::NetworkNotLocal);
    }
    if proof_bytes.is_empty() {
        return Err(InnerRelayError::EmptyProof);
    }
    if proof_bytes.len() > MAX_P3A4_PROOF_BYTES {
        return Err(InnerRelayError::Oversized);
    }
    if proof_bytes.len() < FOLD_PROOF_MAGIC.len()
        || proof_bytes[..FOLD_PROOF_MAGIC.len()] != FOLD_PROOF_MAGIC
    {
        return Err(InnerRelayError::BadMagic);
    }
    if statements.is_empty() || statements.len() > MAX_P3A4_RELAY_BATCH {
        return Err(InnerRelayError::Invalid(
            LedgerError::InvalidPrivateStatement,
        ));
    }

    let mut roots: HashSet<[u8; 32]> = HashSet::new();
    let mut seen_nullifiers: HashSet<[u8; 32]> = HashSet::new();
    let mut seen_commitments: HashSet<[u8; 32]> = HashSet::new();
    for stmt in statements {
        validate_statement_shape(stmt).map_err(InnerRelayError::Invalid)?;
        if stmt.nullifiers[0] == stmt.nullifiers[1] {
            return Err(InnerRelayError::Invalid(
                LedgerError::DuplicateNullifierInTx,
            ));
        }
        for nf in &stmt.nullifiers {
            if !seen_nullifiers.insert(*nf) {
                return Err(InnerRelayError::Duplicate);
            }
        }
        for cm in &stmt.new_commitments {
            if *cm == EMPTY_LEAF {
                return Err(InnerRelayError::Invalid(LedgerError::InvalidNoteCommitment));
            }
            if !seen_commitments.insert(*cm) {
                return Err(InnerRelayError::Duplicate);
            }
        }
        roots.insert(stmt.merkle_root);
        if roots.len() > MAX_BATCH_ROOTS {
            return Err(InnerRelayError::Invalid(
                LedgerError::InvalidPrivateStatement,
            ));
        }
    }

    let decoded =
        decode_p3a4_proof(proof_bytes, INNER_VERIFIER_WIDTH).map_err(InnerRelayError::Invalid)?;
    if decoded.network != network || decoded.batch_count as usize != statements.len() {
        return Err(InnerRelayError::Invalid(LedgerError::InvalidStarkProof));
    }
    verify_p3a4_folded_batch(network, statements, proof_bytes).map_err(InnerRelayError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_ledger_core::PrivateDeltaMode;

    fn synthetic_stmt(tag: u8) -> PrivateTransferStatement {
        PrivateTransferStatement {
            asset: 1,
            mode: PrivateDeltaMode::Transfer,
            delta_amount: 0,
            bound_account: None,
            merkle_root: [tag; 32],
            nullifiers: [[tag.wrapping_add(10); 32], [tag.wrapping_add(20); 32]],
            new_commitments: [[tag.wrapping_add(30); 32], [tag.wrapping_add(40); 32]],
        }
    }

    #[test]
    fn fold_next_batch_p3a4_preserves_queue_on_proving_error() {
        let mut relay = InnerProofRelay::new(LedgerNetwork::Regtest).expect("regtest relay");
        let stmt = synthetic_stmt(1);
        // Inject a malformed inner proof directly into the internal queue to exercise
        // fail-closed rollback semantics if P3A4 proving fails mid-fold.
        let corrupt_proof = b"P3I3corrupt-bytes".to_vec();
        let expected_bytes = corrupt_proof.len();
        relay.queued_bytes = expected_bytes;
        relay.queue.push_back(QueuedInner {
            statement: stmt,
            proof: corrupt_proof,
        });

        let err = relay
            .fold_next_batch_p3a4()
            .expect_err("corrupt queued inner proof must fail closed");
        assert!(
            matches!(err, InnerRelayError::AggregateFailed(_)),
            "expected AggregateFailed, got {err:?}"
        );
        assert_eq!(
            relay.queued_len(),
            1,
            "failed P3A4 fold must not drop queued items"
        );
        assert_eq!(
            relay.queued_bytes(),
            expected_bytes,
            "failed P3A4 fold must preserve queued_bytes"
        );
    }

    #[test]
    fn p3a4_five_queued_items_cap_first_fold_at_four_and_preserve_fifth() {
        let mut relay = InnerProofRelay::new(LedgerNetwork::Regtest).expect("regtest relay");
        let fifth_stmt = synthetic_stmt(5);
        let mut fifth_len = 0usize;
        for i in 1u8..=5u8 {
            let proof = vec![i; 64 + usize::from(i) * 10];
            if i == 5 {
                fifth_len = proof.len();
            }
            relay.queued_bytes += proof.len();
            relay.queue.push_back(QueuedInner {
                statement: synthetic_stmt(i),
                proof,
            });
        }
        assert_eq!(relay.queued_len(), 5);
        assert_eq!(
            relay.next_p3a4_batch_len(),
            MAX_P3A4_RELAY_BATCH,
            "first P3A4 batch must cap cleanly at MAX_P3A4_RELAY_BATCH (4)"
        );

        let n1 = relay.next_p3a4_batch_len();
        assert_eq!(n1, 4);
        relay.drain_committed_prefix(n1);
        assert_eq!(relay.queued_len(), 1, "5th proof must remain queued");
        assert_eq!(relay.queued_bytes(), fifth_len);
        assert_eq!(relay.queue.front().unwrap().statement, fifth_stmt);
        assert_eq!(relay.next_p3a4_batch_len(), 1);

        relay.drain_committed_prefix(1);
        assert_eq!(relay.queued_len(), 0);
        assert_eq!(relay.queued_bytes(), 0);
        assert_eq!(relay.next_p3a4_batch_len(), 0);
    }
}

