//! Frozen error taxonomy (LEDGER-CORE-SPEC §9). Tests assert exact variants;
//! renaming or merging one is a spec amendment.

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerError {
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
    // --- STARK private transfer (STARK-PRIVATE-TRANSFER-SPEC §3/§4) ---
    /// The `PrivateProofVerifier` refused the STARK proof for the
    /// statement (including the fail-closed `RejectPrivateProofs`).
    InvalidStarkProof,
    /// `stark_proof` exceeded `MAX_STARK_PROOF_BYTES` (262144 =
    /// 256 KiB DoS ceiling, checked before any verification work;
    /// raised from 131072 per Antony approval t794s2755,
    /// 9:15 AM ET 22 Dec 2026).
    ProofTooLarge,
    /// A `[u8; 32]` digest carried a 4-byte word `>= BABY_BEAR_P`; such
    /// an alias of a canonical digest must never reach the spent set.
    NonCanonicalFieldEncoding,
    /// The statement's Merkle root was never produced by this state (or
    /// was evicted from the `MAX_HISTORICAL_MERKLE_ROOTS` window).
    UnknownMerkleRoot,
    /// A nullifier in the statement is already in the spent set.
    NullifierAlreadySpent,
    /// Both input nullifiers of one 2-in transfer are identical.
    DuplicateNullifierInTx,
    /// An output commitment is the empty leaf `[0u8; 32]`.
    InvalidNoteCommitment,
    /// An output commitment repeats its sibling or an existing note.
    DuplicateNoteCommitment,
    /// An unshield tried to release more than the shielded pool holds
    /// for the asset (turnstile, spec §1.3).
    ShieldedTurnstileExceeded,
    /// Mode / `delta_amount` / `bound_account` / `shield_auth` are
    /// mutually inconsistent, the memo exceeds its cap, or the note
    /// tree is full.
    InvalidPrivateStatement,
    /// WAL replay hit a private-transfer record but no
    /// `PrivateProofVerifier` was supplied to rebuild the note tree.
    PrivateVerifierRequired,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for LedgerError {}
