//! `mastercoin-batcher` — Zero-Fee Off-Chain Mastercoin Sequencer, Micro-PoW Anti-Spam,
//! Trustless STARK Batch Aggregator, and Sponsored Bitcoin L1 Settlement Engine (Issue #381).
//!
//! Enables users to conduct private Mastercoin transactions at **0 satoshis (zero BTC required)**
//! with instant off-chain receipts, cryptographic Merkle inclusion proofs, an on-demand
//! unilateral Bitcoin L1 escape hatch, and batched sponsored Bitcoin settlement (< 2 vB per
//! transfer at batch 1,000).

#![forbid(unsafe_code)]

pub mod aggregator;
pub mod antispam;
pub mod clearing;
pub mod envelope;
pub mod inner_relay;
pub mod l1_sync;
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
pub use l1_sync::{
    extract_nullifiers_from_l1_wal, L1NullifierIngestionReport, L1NullifierTracker,
    MAX_CONFLICTED_TRANSFER_DIGESTS, MAX_L1_INGEST_BATCH, MAX_L1_TRACKED_NULLIFIERS,
    MAX_L1_WAL_SNAPSHOT_BYTES,
};
pub use sequencer::{
    snapshot_tmp_path, verify_zero_fee_submission_offlock, ApprovedL1Deposit, BatcherConfig,
    PendingSettlementSnapshot, PreVerifiedSubmission, ReceiptStatus, SequencerStatus, SettledBatch,
    ZeroFeeReceipt, ZeroFeeSequencer, MAX_APPROVED_SHIELD_DEPOSITS, MAX_PENDING_BATCH_SIZE,
    MAX_RETAINED_ESCAPE_CARRIERS, MAX_RETAINED_RECEIPTS, MAX_SETTLED_BATCH_HISTORY,
};
pub use server::{spawn_batcher_server, RunningBatcherServer};
