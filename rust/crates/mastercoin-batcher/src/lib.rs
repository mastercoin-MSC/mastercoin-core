//! `mastercoin-batcher` — Zero-Fee Off-Chain Mastercoin Sequencer, Micro-PoW Anti-Spam,
//! STARK Batch Aggregator, and Sponsored Bitcoin L1 Settlement Engine (Issue #381).
//!
//! Verifies individual Plonky3 STARK proofs and maintains its own sequencer-side `Pool`
//! state (`ZeroFeeSequencer`) with **0 satoshi user fees**, instant off-chain receipts,
//! cryptographic Merkle inclusion proofs, wire-format escape-carrier exports
//! (`export_unilateral_escape_carrier`), and batched sponsored Bitcoin L1 anchor
//! commitments (< 2 vB per transfer at batch 1,000).
//!
//! ## Current trust / L1-reconciliation boundary
//!
//! `mastercoin-batcher` maintains its own sequencer `Pool` instance; automatic Bitcoin L1
//! nullifier ingestion into the sequencer pool is **not yet wired**. Consequently, direct
//! L1 escapes are not yet automatically reconciled against the sequencer's off-chain pool
//! state, and the batcher is not yet trustless end-to-end.

#![forbid(unsafe_code)]

pub mod aggregator;
pub mod antispam;
pub mod clearing;
pub mod envelope;
pub mod inner_relay;
pub mod sequencer;
pub mod server;

pub use aggregator::{
    build_batch_merkle_tree, build_l1_anchor_op_return_script, build_sponsored_l1_anchor_tx,
    compute_l1_anchor_commitment, finalize_batch_root, hash_batch_leaf, hash_batch_node,
    BatchInclusionProof, BatchProofBackend, Plonky3IndividualBackend, SponsoredL1AnchorTx,
    BATCH_MERKLE_ROOT_DOMAIN, L1_ANCHOR_OP_RETURN_MAGIC,
};
pub use antispam::{
    leading_zero_bits, pow_hash, solve_pow, verify_pow, ZeroFeeRateLimiter,
    MAX_POW_DIFFICULTY_BITS, MAX_SENDER_TAG_LEN, MAX_TRACKED_SENDERS, ZERO_FEE_POW_DOMAIN,
};
pub use clearing::{
    clear_sealed_epoch_batch, plan_zero_fee_auto_split, AutoSplitPlan, BatchOrderFill,
    EpochClearingResult, OrderSide, SealedSwapOrder, PRICE_SCALE_E8,
};
pub use envelope::{
    encrypt_envelope_v2, scan_envelope_v2, scan_envelope_v2_verified, verify_tx_view_key,
    DisclosedPayment, TxViewKey, ENVELOPE_V2_LEN, ENVELOPE_V2_MAGIC, ENVELOPE_V2_PLAINTEXT_LEN,
    ENVELOPE_V2_VERSION,
};
pub use inner_relay::{
    InnerProofRelay, InnerRelayError, DEFAULT_RELAY_MAX_SUBMITS_PER_WINDOW,
    DEFAULT_RELAY_RATE_WINDOW_SECS, MAX_RELAY_QUEUE_BYTES, MAX_RELAY_QUEUE_ITEMS,
    MAX_RELAY_SEEN_DIGESTS,
};
pub use sequencer::{
    snapshot_tmp_path, verify_zero_fee_submission_offlock, ApprovedL1Deposit, BatcherConfig,
    PendingSettlementSnapshot, PreVerifiedSubmission, ReceiptStatus, SequencerStatus, SettledBatch,
    ZeroFeeReceipt, ZeroFeeSequencer, MAX_APPROVED_SHIELD_DEPOSITS, MAX_PENDING_BATCH_SIZE,
    MAX_RETAINED_ESCAPE_CARRIERS, MAX_RETAINED_RECEIPTS, MAX_SETTLED_BATCH_HISTORY,
};
pub use server::{spawn_batcher_server, RunningBatcherServer};
