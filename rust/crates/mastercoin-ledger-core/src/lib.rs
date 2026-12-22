//! Frictionless account-model transfer ledger core.
//!
//! Spec: `doc/mastercoin/design/LEDGER-CORE-SPEC.md` (FROZEN, Slice A).
//! ONE `LedgerState`, ONE mutation path (`LedgerState::apply_transition`),
//! ONE `WalRecord` enum with spec-allocated never-reused tags. Balances,
//! not notes: no shielded machinery lives in this crate.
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
pub use state::LedgerState;
pub use types::{
    AccountId, Amount, AssetId, DepositId, DepositProof, DepositVerifier, EpochId, ExitId,
    ExitPrecommitment, ExitRequest, L1Destination, L1ExitProof, L1ExitVerifier, LedgerNetwork,
    Nonce, PayloadAvailability, PayloadStatus, Signature, SignatureVerifier, SignedExit,
    SignedTransfer, Transfer, Transition, TransitionKind, TransitionReceipt, WalSink,
    MESSAGE_DOMAIN, MESSAGE_TAG_EXIT, MESSAGE_TAG_PEGOUT, MESSAGE_TAG_TRANSFER,
    MIN_L1_CONFIRMATIONS,
};
pub use wal::WalRecord;
