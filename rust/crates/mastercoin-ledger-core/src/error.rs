//! Frozen error taxonomy (LEDGER-CORE-SPEC §9). Tests assert exact variants;
//! renaming or merging one is a spec amendment.

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerError {
    /// Skeleton-only: the operation is specified but not yet implemented.
    /// Must not survive Slice B.
    NotImplemented,
    BadSignature,
    NonceReplay { expected: u64, got: u64 },
    NonceGap { expected: u64, got: u64 },
    NonceExhausted,
    ZeroAmount,
    InsufficientBalance,
    AmountOverflow,
    DepositUnconfirmed,
    DepositAlreadyCredited,
    DepositAccountMismatch,
    ExitNoPrecommitment,
    ExitDestinationMismatch,
    /// A peg-in carried a pre-commitment naming a different
    /// `(account, asset)` than its deposit proof ([743-F3]).
    ExitPrecommitmentMismatch,
    /// A peg-in tried to re-register `(account, asset)` with a different
    /// destination or template than the stored pre-commitment; identical
    /// re-registration is idempotent and admissible ([743-F3]).
    ExitPrecommitmentConflict,
    /// The claimed L1 force-exit is unconfirmed, below finality, or does
    /// not bind the proof's fields ([743-F2]).
    L1ExitUnconfirmed,
    /// This `exit_id` was already imported and burned ([743-F2]).
    L1ExitAlreadyImported,
    AnchorStateMismatch,
    AnchorEpochOutOfOrder { expected: u64, got: u64 },
    UnwindUnknownEpoch,
    /// Unwind was requested after post-anchor transitions already landed
    /// in the current epoch; unwind never rolls back transitions ([743-F5]).
    UnwindPostAnchorActivity,
    WalUnknownTag(u8),
    WalTruncated,
    WalChecksumMismatch,
    WalSinkFailed,
    /// Internal invariant trip (sum(balances) != reserve). Returning it
    /// means the implementation is broken; it must be unreachable in tests.
    ConservationViolated,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for LedgerError {}
