//! The ONE WAL record set (LEDGER-CORE-SPEC §7). Tags are allocated in the
//! spec and never reused; `0x00` is reserved-invalid; unknown tags fail
//! replay closed; a torn tail refuses to start (I10, I11).
//!
//! Framing: `length(u32 BE, covering tag+payload) || tag(u8) || payload ||
//! checksum(u32 BE, FNV-1a-32 over tag+payload)`. The payload's first byte
//! repeats the tag as a domain byte, so a re-tagged record does not
//! cross-decode even before its checksum is considered.
//!
//! Frozen decode precedence ([743-F5], spec §7): (1) framing/truncation,
//! (2) tag allocation (`WalUnknownTag`, checked *before* the checksum so
//! an unknown tag is reported even with a stale checksum), (3) checksum
//! (`WalChecksumMismatch`), (4) payload domain byte and exact payload
//! length for the tag (`WalChecksumMismatch` / `WalTruncated`). The
//! FNV-1a checksum detects corruption; it is not authentication — the WAL
//! lives in trusted local storage (spec §7).
//!
//! Atomicity ([743-F3]): every `apply_transition` appends at most one
//! record. `PegInCredited` therefore carries the optional exit
//! pre-commitment inline; there is no second append to fail halfway.

use crate::error::LedgerError;
use crate::types::{
    AccountId, Amount, AssetId, DepositId, EpochId, ExitId, ExitPrecommitment, L1Destination,
    Nonce,
};

pub const TAG_PEG_IN_CREDITED: u8 = 0x01;
pub const TAG_TRANSFER_APPLIED: u8 = 0x02;
pub const TAG_EXIT_APPLIED: u8 = 0x03;
pub const TAG_PEG_OUT_APPLIED: u8 = 0x04;
pub const TAG_EPOCH_ANCHORED: u8 = 0x05;
pub const TAG_EPOCH_UNWOUND: u8 = 0x06;
/// Reserved, never emitted and never reused: Slice A v1 allocated `0x07`
/// to a standalone pre-commitment record, superseded in v2 by carrying
/// the pre-commitment inside `PegInCredited` (`0x01`) for single-append
/// atomicity ([743-F3]). Replay must report it as `WalUnknownTag(0x07)`.
pub const TAG_EXIT_PRECOMMITMENT_REGISTERED_RESERVED: u8 = 0x07;
pub const TAG_L1_EXIT_IMPORTED: u8 = 0x08;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalRecord {
    PegInCredited {
        deposit_id: DepositId,
        account: AccountId,
        asset: AssetId,
        amount: Amount,
        /// Registered in the same atomic record when the peg-in carried
        /// one ([743-F3]); `None` is a distinct, explicit encoding.
        exit_precommitment: Option<ExitPrecommitment>,
    },
    TransferApplied {
        from: AccountId,
        to: AccountId,
        asset: AssetId,
        amount: Amount,
        nonce: Nonce,
    },
    ExitApplied {
        from: AccountId,
        asset: AssetId,
        amount: Amount,
        nonce: Nonce,
        l1_destination: L1Destination,
    },
    PegOutApplied {
        from: AccountId,
        asset: AssetId,
        amount: Amount,
        nonce: Nonce,
        l1_destination: L1Destination,
    },
    EpochAnchored {
        epoch: EpochId,
        state_commitment: [u8; 32],
        payload_commitment: [u8; 32],
        anchor_txid: [u8; 32],
    },
    EpochUnwound {
        epoch: EpochId,
    },
    L1ExitImported {
        exit_id: ExitId,
        account: AccountId,
        asset: AssetId,
        amount: Amount,
        l1_destination: L1Destination,
        l1_height: u64,
    },
}

impl WalRecord {
    /// The frozen tag for this record kind (spec §7).
    pub fn tag(&self) -> u8 {
        match self {
            WalRecord::PegInCredited { .. } => TAG_PEG_IN_CREDITED,
            WalRecord::TransferApplied { .. } => TAG_TRANSFER_APPLIED,
            WalRecord::ExitApplied { .. } => TAG_EXIT_APPLIED,
            WalRecord::PegOutApplied { .. } => TAG_PEG_OUT_APPLIED,
            WalRecord::EpochAnchored { .. } => TAG_EPOCH_ANCHORED,
            WalRecord::EpochUnwound { .. } => TAG_EPOCH_UNWOUND,
            WalRecord::L1ExitImported { .. } => TAG_L1_EXIT_IMPORTED,
        }
    }

    /// Every tag an encoder may emit, frozen by the spec. Excludes the
    /// reserved `0x07`. Tests assert these are pairwise distinct and that
    /// no record cross-decodes as another kind.
    pub fn all_tags() -> [u8; 7] {
        [
            TAG_PEG_IN_CREDITED,
            TAG_TRANSFER_APPLIED,
            TAG_EXIT_APPLIED,
            TAG_PEG_OUT_APPLIED,
            TAG_EPOCH_ANCHORED,
            TAG_EPOCH_UNWOUND,
            TAG_L1_EXIT_IMPORTED,
        ]
    }

    /// Serialize one framed record. Slice B body.
    pub fn encode(&self) -> Result<Vec<u8>, LedgerError> {
        Err(LedgerError::NotImplemented)
    }

    /// Decode exactly one framed record from the front of `bytes`,
    /// returning the record and the number of bytes consumed, following
    /// the frozen precedence in this module's docs: truncation, then
    /// `WalUnknownTag` (before checksum), then `WalChecksumMismatch`.
    /// Never yields a record of a different kind. Slice B body.
    pub fn decode(_bytes: &[u8]) -> Result<(WalRecord, usize), LedgerError> {
        Err(LedgerError::NotImplemented)
    }
}
