//! Frictionless account-model transfer ledger core.
//!
//! Spec: `doc/mastercoin/design/LEDGER-CORE-SPEC.md` (FROZEN, Slice A).
//! ONE `LedgerState`, ONE mutation path (`LedgerState::apply_transition`),
//! ONE `WalRecord` enum with spec-allocated never-reused tags. STARK
//! private transfers (STARK-PRIVATE-TRANSFER-SPEC) enter through the
//! same state via the zero-dependency `PrivateProofVerifier` hook; the
//! Poseidon2/FRI machinery itself lives in `mastercoin-stark`.
//!
//! Slice B implements the frozen spec against the Slice A attack suite
//! in `tests/`. Not wired into the daemon; activation parked at
//! `NEVER_ACTIVATED_BLOCK`.

pub(crate) mod commitment;
pub mod error;
pub mod state;
pub mod types;
pub mod wal;

/// Parked activation height (spec §10), mirroring
/// `mastercore::NEVER_ACTIVATED_BLOCK` = INT_MAX in `src/omnicore/rules.h`.
/// No code path in this crate activates anything at any height.
pub const NEVER_ACTIVATED_BLOCK: i32 = i32::MAX;

pub use error::LedgerError;
pub use state::{extract_private_pool_sync_from_wal, LedgerState, PrivatePoolWalSync};
pub use types::{
    batch_funding_id, shield_signing_bytes, validate_canonical_digest, AccountId, Amount,
    AssetId, DepositId, DepositProof, DepositVerifier, EpochId, ExitId, ExitPrecommitment,
    ExitRequest, L1Destination, L1ExitProof, L1ExitVerifier, LedgerNetwork, Nonce,
    PayloadAvailability, PayloadStatus, PrivateBatchEntry, PrivateBatchVerifier,
    PrivateDeltaMode, PrivateProofVerifier, PrivateTransfer, PrivateTransferBatch,
    PrivateTransferStatement, RejectPrivateProofs, ShieldAuth, Signature, SignatureVerifier,
    SignedExit, SignedTransfer, Transfer, Transition, TransitionKind, TransitionReceipt, WalSink,
    BABY_BEAR_P, BATCH_FUND_DOMAIN, EMPTY_LEAF, FEATURE_PRIVATE_BATCH, MAX_BATCH_ROOTS,
    MAX_BATCH_TRANSFERS, MAX_ENCRYPTED_MEMO_BYTES, MAX_HISTORICAL_MERKLE_ROOTS,
    MAX_STARK_BATCH_PROOF_BYTES, MAX_STARK_PROOF_BYTES, MESSAGE_DOMAIN, MESSAGE_TAG_EXIT,
    MESSAGE_TAG_PEGOUT, MESSAGE_TAG_SHIELD, MESSAGE_TAG_TRANSFER, MIN_L1_CONFIRMATIONS,
    NOTE_TREE_CAPACITY, NOTE_TREE_DEPTH, NOTE_TREE_ENTRY_CAP,
};
pub use wal::{WalBatchEntry, WalRecord};
