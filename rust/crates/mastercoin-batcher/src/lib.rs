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
pub mod sequencer;
pub mod server;

pub use aggregator::{
    build_batch_merkle_tree, build_l1_anchor_op_return_script, build_sponsored_l1_anchor_tx,
    compute_l1_anchor_commitment, hash_batch_leaf, hash_batch_node, BatchInclusionProof,
    BatchProofBackend, Plonky3IndividualBackend, SponsoredL1AnchorTx, L1_ANCHOR_OP_RETURN_MAGIC,
};
pub use antispam::{
    leading_zero_bits, pow_hash, solve_pow, verify_pow, ZeroFeeRateLimiter,
    MAX_POW_DIFFICULTY_BITS, MAX_SENDER_TAG_LEN, MAX_TRACKED_SENDERS, ZERO_FEE_POW_DOMAIN,
};
pub use sequencer::{
    BatcherConfig, ReceiptStatus, SequencerStatus, SettledBatch, ZeroFeeReceipt, ZeroFeeSequencer,
    MAX_PENDING_BATCH_SIZE, MAX_SETTLED_BATCH_HISTORY,
};
pub use server::{spawn_batcher_server, RunningBatcherServer};
