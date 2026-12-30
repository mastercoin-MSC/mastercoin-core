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
//! in `tests/`. Slice C (`daemon` module) wires the state for daemon
//! use through `mastercoin-consensus-ffi`: inert on mainnet/testnet
//! (activation parked at `NEVER_ACTIVATED_BLOCK`), exercisable on
//! signet/regtest. See `doc/mastercoin/design/LEDGER-SLICE-C-NOTES.md`.

pub(crate) mod commitment;
pub mod daemon;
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
pub use daemon::{
    anchor_carrier_vbytes, anchor_carrier_vbytes_for_sig_len, anchor_payload, attach_fees,
    build_epoch_anchor, is_pinned_carrier_vbytes, load_daemon_from_file, load_daemon_from_wal_bytes,
    merged_anchor_root, parse_anchor_payload, recover_wal_bytes,
    relay_holder_authorization_message, replay_crash_safe, replay_crash_safe_with_private,
    verify_relay_package, verify_relay_package_authorized, AnchorTracker, DaemonError,
    EpochAnchorCarrier, FeeAttachment, FileWalSink, LedgerActivation, LedgerDaemon,
    ObservedAnchor, RelayEnvelope, RelayPackage, VecWalSink as DaemonVecWalSink, WalRecovery,
    ANCHOR_CARRIER_PINNED_VBYTES, ANCHOR_CARRIER_VBYTES_ALLOWED, ANCHOR_CPFP_VALUE_SATS,
    ANCHOR_MAGIC, ANCHOR_PAYLOAD_LEN, P2A_SCRIPT, SIGHASH_ALL_ANYONECANPAY,
};
pub use wal::{WalBatchEntry, WalRecord};
