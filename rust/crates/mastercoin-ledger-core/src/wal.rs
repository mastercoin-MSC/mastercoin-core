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
    Nonce, PrivateDeltaMode, MAX_BATCH_ROOTS, MAX_BATCH_TRANSFERS,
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
/// STARK private transfer applied (STARK-PRIVATE-TRANSFER-SPEC §3.2).
/// Stores the compact validated effect plus `proof_sha256`, never the
/// proof blob itself.
pub const TAG_PRIVATE_TRANSFER_APPLIED: u8 = 0x09;
/// Private Unshield release settled out of the ledger (issue #751
/// B-7): the consensus FFI burns the balance an Unshield credited to
/// its bound account (and the backing reserve) in the same apply, so
/// shield/unshield cycles do not grow ledger balances/reserve
/// monotonically. Only the FFI emits this; generic users that keep
/// the Unshield credit simply never write it.
pub const TAG_PRIVATE_UNSHIELD_SETTLED: u8 = 0x0a;
/// STARK self-batch applied (STARK-BATCHING-DESIGN §3.2, slice
/// 2A-1): ONE record per accepted batch, storing the snapshot root
/// table, all validated entry summaries, the single post-batch
/// root, and `proof_sha256` — never the STARK proof bytes.
pub const TAG_PRIVATE_BATCH_APPLIED: u8 = 0x0b;

/// One validated batch entry as stored in `PrivateBatchApplied`
/// (spec §3.2): the compact effect only, no proof or memo bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalBatchEntry {
    pub asset: AssetId,
    pub mode: PrivateDeltaMode,
    pub delta_amount: Amount,
    pub bound_account: Option<AccountId>,
    pub root_idx: u8,
    pub nullifiers: [[u8; 32]; 2],
    pub new_commitments: [[u8; 32]; 2],
    /// Present iff `mode == Shield` (the consumed holder nonce).
    pub shield_nonce: Option<Nonce>,
}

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
    PrivateTransferApplied {
        asset: AssetId,
        mode: PrivateDeltaMode,
        delta_amount: Amount,
        bound_account: Option<AccountId>,
        merkle_root: [u8; 32],
        nullifiers: [[u8; 32]; 2],
        new_commitments: [[u8; 32]; 2],
        /// Present iff `mode == Shield` (the consumed holder nonce).
        shield_nonce: Option<Nonce>,
        new_merkle_root: [u8; 32],
        proof_sha256: [u8; 32],
    },
    PrivateUnshieldSettled {
        account: AccountId,
        asset: AssetId,
        amount: Amount,
        /// Nullifier pair of the settled Unshield, bound so replay
        /// settles exactly the same unsettled entry the live path did
        /// (identical-amount unshields are otherwise indistinguishable).
        nullifiers: [[u8; 32]; 2],
    },
    /// #767-era `PrivateUnshieldSettled` (tag `0x0a`) without the
    /// nullifier pair #872 appended. Decode-only for snapshot
    /// restore: the live path never constructs it, and replay
    /// settles it by `(account, asset, amount)` under the legacy
    /// rule (see `LedgerState::apply_record`). Its framed length
    /// is 47 (tag + domain byte + 33 + 4 + 8); no other length for
    /// this tag is accepted.
    PrivateUnshieldSettledLegacy {
        account: AccountId,
        asset: AssetId,
        amount: Amount,
    },
    PrivateBatchApplied {
        /// Snapshot root table (`1..=MAX_BATCH_ROOTS`), all valid
        /// before the batch.
        roots: Vec<[u8; 32]>,
        /// Entry summaries in wire order (`1..=MAX_BATCH_TRANSFERS`).
        entries: Vec<WalBatchEntry>,
        /// The single post-batch root, after all `2N` output
        /// commitments were inserted in wire order.
        new_merkle_root: [u8; 32],
        proof_sha256: [u8; 32],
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
            WalRecord::PrivateTransferApplied { .. } => TAG_PRIVATE_TRANSFER_APPLIED,
            WalRecord::PrivateUnshieldSettled { .. }
            | WalRecord::PrivateUnshieldSettledLegacy { .. } => TAG_PRIVATE_UNSHIELD_SETTLED,
            WalRecord::PrivateBatchApplied { .. } => TAG_PRIVATE_BATCH_APPLIED,
        }
    }

    /// Every tag an encoder may emit, frozen by the spec. Excludes the
    /// reserved `0x07`. Tests assert these are pairwise distinct and that
    /// no record cross-decodes as another kind.
    pub fn all_tags() -> [u8; 10] {
        [
            TAG_PEG_IN_CREDITED,
            TAG_TRANSFER_APPLIED,
            TAG_EXIT_APPLIED,
            TAG_PEG_OUT_APPLIED,
            TAG_EPOCH_ANCHORED,
            TAG_EPOCH_UNWOUND,
            TAG_L1_EXIT_IMPORTED,
            TAG_PRIVATE_TRANSFER_APPLIED,
            TAG_PRIVATE_UNSHIELD_SETTLED,
            TAG_PRIVATE_BATCH_APPLIED,
        ]
    }

    /// Serialize one framed record: `length(u32 BE, tag+payload) || tag ||
    /// payload || checksum(u32 BE)`. The payload's first byte repeats the
    /// tag as a domain byte; all payload integers are big-endian.
    pub fn encode(&self) -> Result<Vec<u8>, LedgerError> {
        let tag = self.tag();
        let mut payload = Vec::new();
        payload.push(tag);
        match self {
            WalRecord::PegInCredited {
                deposit_id,
                account,
                asset,
                amount,
                exit_precommitment,
            } => {
                payload.extend_from_slice(deposit_id);
                payload.extend_from_slice(account);
                payload.extend_from_slice(&asset.to_be_bytes());
                payload.extend_from_slice(&amount.to_be_bytes());
                match exit_precommitment {
                    None => payload.push(0),
                    Some(p) => {
                        payload.push(1);
                        payload.extend_from_slice(&p.account);
                        payload.extend_from_slice(&p.asset.to_be_bytes());
                        payload.extend_from_slice(&p.l1_destination);
                        payload.extend_from_slice(&p.exit_template_hash);
                    }
                }
            }
            WalRecord::TransferApplied {
                from,
                to,
                asset,
                amount,
                nonce,
            } => {
                payload.extend_from_slice(from);
                payload.extend_from_slice(to);
                payload.extend_from_slice(&asset.to_be_bytes());
                payload.extend_from_slice(&amount.to_be_bytes());
                payload.extend_from_slice(&nonce.to_be_bytes());
            }
            WalRecord::ExitApplied {
                from,
                asset,
                amount,
                nonce,
                l1_destination,
            }
            | WalRecord::PegOutApplied {
                from,
                asset,
                amount,
                nonce,
                l1_destination,
            } => {
                payload.extend_from_slice(from);
                payload.extend_from_slice(&asset.to_be_bytes());
                payload.extend_from_slice(&amount.to_be_bytes());
                payload.extend_from_slice(&nonce.to_be_bytes());
                payload.extend_from_slice(l1_destination);
            }
            WalRecord::EpochAnchored {
                epoch,
                state_commitment,
                payload_commitment,
                anchor_txid,
            } => {
                payload.extend_from_slice(&epoch.to_be_bytes());
                payload.extend_from_slice(state_commitment);
                payload.extend_from_slice(payload_commitment);
                payload.extend_from_slice(anchor_txid);
            }
            WalRecord::EpochUnwound { epoch } => {
                payload.extend_from_slice(&epoch.to_be_bytes());
            }
            WalRecord::L1ExitImported {
                exit_id,
                account,
                asset,
                amount,
                l1_destination,
                l1_height,
            } => {
                payload.extend_from_slice(exit_id);
                payload.extend_from_slice(account);
                payload.extend_from_slice(&asset.to_be_bytes());
                payload.extend_from_slice(&amount.to_be_bytes());
                payload.extend_from_slice(l1_destination);
                payload.extend_from_slice(&l1_height.to_be_bytes());
            }
            WalRecord::PrivateTransferApplied {
                asset,
                mode,
                delta_amount,
                bound_account,
                merkle_root,
                nullifiers,
                new_commitments,
                shield_nonce,
                new_merkle_root,
                proof_sha256,
            } => {
                payload.extend_from_slice(&asset.to_be_bytes());
                payload.push(mode.tag_byte());
                payload.extend_from_slice(&delta_amount.to_be_bytes());
                match bound_account {
                    None => {
                        payload.push(0);
                        payload.extend_from_slice(&[0u8; 33]);
                    }
                    Some(account) => {
                        payload.push(1);
                        payload.extend_from_slice(account);
                    }
                }
                payload.extend_from_slice(merkle_root);
                payload.extend_from_slice(&nullifiers[0]);
                payload.extend_from_slice(&nullifiers[1]);
                payload.extend_from_slice(&new_commitments[0]);
                payload.extend_from_slice(&new_commitments[1]);
                match shield_nonce {
                    None => {
                        payload.push(0);
                        payload.extend_from_slice(&0u64.to_be_bytes());
                    }
                    Some(nonce) => {
                        payload.push(1);
                        payload.extend_from_slice(&nonce.to_be_bytes());
                    }
                }
                payload.extend_from_slice(new_merkle_root);
                payload.extend_from_slice(proof_sha256);
            }
            WalRecord::PrivateUnshieldSettled {
                account,
                asset,
                amount,
                nullifiers,
            } => {
                payload.extend_from_slice(account);
                payload.extend_from_slice(&asset.to_be_bytes());
                payload.extend_from_slice(&amount.to_be_bytes());
                payload.extend_from_slice(&nullifiers[0]);
                payload.extend_from_slice(&nullifiers[1]);
            }
            // Legacy encoding exists only so tests and the restore
            // canonicalizer can frame a #767 record; no live code
            // path constructs this variant.
            WalRecord::PrivateUnshieldSettledLegacy {
                account,
                asset,
                amount,
            } => {
                payload.extend_from_slice(account);
                payload.extend_from_slice(&asset.to_be_bytes());
                payload.extend_from_slice(&amount.to_be_bytes());
            }
            WalRecord::PrivateBatchApplied { roots, entries, new_merkle_root, proof_sha256 } => {
                // Never emit a record `decode` must refuse: the caps
                // bound every count `decode` allocates from.
                if roots.is_empty()
                    || roots.len() > MAX_BATCH_ROOTS
                    || entries.is_empty()
                    || entries.len() > MAX_BATCH_TRANSFERS
                {
                    return Err(LedgerError::InvalidPrivateStatement);
                }
                payload.push(roots.len() as u8);
                for root in roots {
                    payload.extend_from_slice(root);
                }
                payload.extend_from_slice(&(entries.len() as u16).to_be_bytes());
                for e in entries {
                    if usize::from(e.root_idx) >= roots.len() {
                        return Err(LedgerError::InvalidPrivateStatement);
                    }
                    payload.extend_from_slice(&e.asset.to_be_bytes());
                    payload.push(e.mode.tag_byte());
                    payload.extend_from_slice(&e.delta_amount.to_be_bytes());
                    match e.bound_account {
                        None => {
                            payload.push(0);
                            payload.extend_from_slice(&[0u8; 33]);
                        }
                        Some(account) => {
                            payload.push(1);
                            payload.extend_from_slice(&account);
                        }
                    }
                    payload.push(e.root_idx);
                    payload.extend_from_slice(&e.nullifiers[0]);
                    payload.extend_from_slice(&e.nullifiers[1]);
                    payload.extend_from_slice(&e.new_commitments[0]);
                    payload.extend_from_slice(&e.new_commitments[1]);
                    match e.shield_nonce {
                        None => {
                            payload.push(0);
                            payload.extend_from_slice(&0u64.to_be_bytes());
                        }
                        Some(nonce) => {
                            payload.push(1);
                            payload.extend_from_slice(&nonce.to_be_bytes());
                        }
                    }
                }
                payload.extend_from_slice(new_merkle_root);
                payload.extend_from_slice(proof_sha256);
            }
        }
        let len = u32::try_from(1 + payload.len()).map_err(|_| LedgerError::WalTruncated)?;
        let mut tag_payload = Vec::with_capacity(1 + payload.len());
        tag_payload.push(tag);
        tag_payload.extend_from_slice(&payload);
        let checksum = fnv1a32(&tag_payload);
        let mut out = Vec::with_capacity(4 + tag_payload.len() + 4);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&tag_payload);
        out.extend_from_slice(&checksum.to_be_bytes());
        Ok(out)
    }

    /// Decode exactly one framed record from the front of `bytes`,
    /// returning the record and the number of bytes consumed, following
    /// the frozen precedence in this module's docs: truncation, then
    /// `WalUnknownTag` (before checksum), then `WalChecksumMismatch`,
    /// then payload domain byte / exact length. Never yields a record of
    /// a different kind.
    pub fn decode(bytes: &[u8]) -> Result<(WalRecord, usize), LedgerError> {
        // (1) Framing.
        if bytes.len() < 4 {
            return Err(LedgerError::WalTruncated);
        }
        let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if len == 0 {
            return Err(LedgerError::WalTruncated);
        }
        let total = 4usize
            .checked_add(len)
            .and_then(|n| n.checked_add(4))
            .ok_or(LedgerError::WalTruncated)?;
        if bytes.len() < total {
            return Err(LedgerError::WalTruncated);
        }
        // (2) Tag allocation — before the checksum, so a re-tagged record
        // with a stale checksum still reports the unknown tag.
        let tag = bytes[4];
        if !Self::all_tags().contains(&tag) {
            return Err(LedgerError::WalUnknownTag(tag));
        }
        // (3) Checksum over tag+payload.
        let tag_payload = &bytes[4..4 + len];
        let stored = u32::from_be_bytes([
            bytes[4 + len],
            bytes[4 + len + 1],
            bytes[4 + len + 2],
            bytes[4 + len + 3],
        ]);
        if fnv1a32(tag_payload) != stored {
            return Err(LedgerError::WalChecksumMismatch);
        }
        // (4) Payload domain byte and exact payload length for the tag.
        let payload = &tag_payload[1..];
        if payload.is_empty() || payload[0] != tag {
            return Err(LedgerError::WalChecksumMismatch);
        }
        let mut cur = Cursor { buf: &payload[1..], pos: 0 };
        let record = match tag {
            TAG_PEG_IN_CREDITED => {
                let deposit_id = cur.take36()?;
                let account = cur.take33()?;
                let asset = cur.u32be()?;
                let amount = cur.u64be()?;
                let flag = cur.byte()?;
                let exit_precommitment = match flag {
                    0 => None,
                    1 => Some(ExitPrecommitment {
                        account: cur.take33()?,
                        asset: cur.u32be()?,
                        l1_destination: cur.take32()?,
                        exit_template_hash: cur.take32()?,
                    }),
                    _ => return Err(LedgerError::WalChecksumMismatch),
                };
                WalRecord::PegInCredited {
                    deposit_id,
                    account,
                    asset,
                    amount,
                    exit_precommitment,
                }
            }
            TAG_TRANSFER_APPLIED => WalRecord::TransferApplied {
                from: cur.take33()?,
                to: cur.take33()?,
                asset: cur.u32be()?,
                amount: cur.u64be()?,
                nonce: cur.u64be()?,
            },
            TAG_EXIT_APPLIED => WalRecord::ExitApplied {
                from: cur.take33()?,
                asset: cur.u32be()?,
                amount: cur.u64be()?,
                nonce: cur.u64be()?,
                l1_destination: cur.take32()?,
            },
            TAG_PEG_OUT_APPLIED => WalRecord::PegOutApplied {
                from: cur.take33()?,
                asset: cur.u32be()?,
                amount: cur.u64be()?,
                nonce: cur.u64be()?,
                l1_destination: cur.take32()?,
            },
            TAG_EPOCH_ANCHORED => WalRecord::EpochAnchored {
                epoch: cur.u64be()?,
                state_commitment: cur.take32()?,
                payload_commitment: cur.take32()?,
                anchor_txid: cur.take32()?,
            },
            TAG_EPOCH_UNWOUND => WalRecord::EpochUnwound { epoch: cur.u64be()? },
            TAG_L1_EXIT_IMPORTED => WalRecord::L1ExitImported {
                exit_id: cur.take36()?,
                account: cur.take33()?,
                asset: cur.u32be()?,
                amount: cur.u64be()?,
                l1_destination: cur.take32()?,
                l1_height: cur.u64be()?,
            },
            TAG_PRIVATE_TRANSFER_APPLIED => {
                let asset = cur.u32be()?;
                let mode = PrivateDeltaMode::from_tag_byte(cur.byte()?)
                    .ok_or(LedgerError::WalChecksumMismatch)?;
                let delta_amount = cur.u64be()?;
                let bound_flag = cur.byte()?;
                let bound_bytes = cur.take33()?;
                let bound_account = match bound_flag {
                    // The encoder zeroes the slot when absent; nonzero
                    // padding is non-canonical and must not decode.
                    0 if bound_bytes == [0u8; 33] => None,
                    0 => return Err(LedgerError::WalChecksumMismatch),
                    1 => Some(bound_bytes),
                    _ => return Err(LedgerError::WalChecksumMismatch),
                };
                let merkle_root = cur.take32()?;
                let nullifiers = [cur.take32()?, cur.take32()?];
                let new_commitments = [cur.take32()?, cur.take32()?];
                let nonce_flag = cur.byte()?;
                let nonce_value = cur.u64be()?;
                let shield_nonce = match nonce_flag {
                    0 if nonce_value == 0 => None,
                    0 => return Err(LedgerError::WalChecksumMismatch),
                    1 => Some(nonce_value),
                    _ => return Err(LedgerError::WalChecksumMismatch),
                };
                WalRecord::PrivateTransferApplied {
                    asset,
                    mode,
                    delta_amount,
                    bound_account,
                    merkle_root,
                    nullifiers,
                    new_commitments,
                    shield_nonce,
                    new_merkle_root: cur.take32()?,
                    proof_sha256: cur.take32()?,
                }
            }
            TAG_PRIVATE_UNSHIELD_SETTLED => {
                // `cur.buf` is the payload after the domain byte:
                // 45 bytes is the #767 legacy form (33+4+8, framed
                // length 47), 109 the current form with nullifiers.
                // Any other length falls into the current branch and
                // fails the exact-length check below.
                if cur.buf.len() == 45 {
                    WalRecord::PrivateUnshieldSettledLegacy {
                        account: cur.take33()?,
                        asset: cur.u32be()?,
                        amount: cur.u64be()?,
                    }
                } else {
                    WalRecord::PrivateUnshieldSettled {
                        account: cur.take33()?,
                        asset: cur.u32be()?,
                        amount: cur.u64be()?,
                        nullifiers: [cur.take32()?, cur.take32()?],
                    }
                }
            }
            TAG_PRIVATE_BATCH_APPLIED => {
                // Cap every count taken from the payload BEFORE it
                // drives an allocation (untrusted WAL bytes).
                let root_count = usize::from(cur.byte()?);
                if root_count == 0 || root_count > MAX_BATCH_ROOTS {
                    return Err(LedgerError::WalChecksumMismatch);
                }
                let mut roots = Vec::with_capacity(root_count);
                for _ in 0..root_count {
                    roots.push(cur.take32()?);
                }
                let entry_count = usize::from(cur.u16be()?);
                if entry_count == 0 || entry_count > MAX_BATCH_TRANSFERS {
                    return Err(LedgerError::WalChecksumMismatch);
                }
                let mut entries = Vec::with_capacity(entry_count);
                for _ in 0..entry_count {
                    let asset = cur.u32be()?;
                    let mode = PrivateDeltaMode::from_tag_byte(cur.byte()?)
                        .ok_or(LedgerError::WalChecksumMismatch)?;
                    let delta_amount = cur.u64be()?;
                    let bound_flag = cur.byte()?;
                    let bound_bytes = cur.take33()?;
                    let bound_account = match bound_flag {
                        // The encoder zeroes the slot when absent; nonzero
                        // padding is non-canonical and must not decode.
                        0 if bound_bytes == [0u8; 33] => None,
                        0 => return Err(LedgerError::WalChecksumMismatch),
                        1 => Some(bound_bytes),
                        _ => return Err(LedgerError::WalChecksumMismatch),
                    };
                    let root_idx = cur.byte()?;
                    if usize::from(root_idx) >= root_count {
                        return Err(LedgerError::WalChecksumMismatch);
                    }
                    let nullifiers = [cur.take32()?, cur.take32()?];
                    let new_commitments = [cur.take32()?, cur.take32()?];
                    let nonce_flag = cur.byte()?;
                    let nonce_value = cur.u64be()?;
                    let shield_nonce = match nonce_flag {
                        0 if nonce_value == 0 => None,
                        0 => return Err(LedgerError::WalChecksumMismatch),
                        1 => Some(nonce_value),
                        _ => return Err(LedgerError::WalChecksumMismatch),
                    };
                    entries.push(WalBatchEntry {
                        asset,
                        mode,
                        delta_amount,
                        bound_account,
                        root_idx,
                        nullifiers,
                        new_commitments,
                        shield_nonce,
                    });
                }
                WalRecord::PrivateBatchApplied {
                    roots,
                    entries,
                    new_merkle_root: cur.take32()?,
                    proof_sha256: cur.take32()?,
                }
            }
            _ => return Err(LedgerError::WalUnknownTag(tag)),
        };
        if cur.pos != cur.buf.len() {
            return Err(LedgerError::WalChecksumMismatch);
        }
        Ok((record, total))
    }
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], LedgerError> {
        let end = self.pos.checked_add(n).ok_or(LedgerError::WalTruncated)?;
        if end > self.buf.len() {
            return Err(LedgerError::WalTruncated);
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn byte(&mut self) -> Result<u8, LedgerError> {
        Ok(self.take(1)?[0])
    }
    fn u16be(&mut self) -> Result<u16, LedgerError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32be(&mut self) -> Result<u32, LedgerError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64be(&mut self) -> Result<u64, LedgerError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
    fn take32(&mut self) -> Result<[u8; 32], LedgerError> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.take(32)?);
        Ok(out)
    }
    fn take33(&mut self) -> Result<[u8; 33], LedgerError> {
        let mut out = [0u8; 33];
        out.copy_from_slice(self.take(33)?);
        Ok(out)
    }
    fn take36(&mut self) -> Result<[u8; 36], LedgerError> {
        let mut out = [0u8; 36];
        out.copy_from_slice(self.take(36)?);
        Ok(out)
    }
}
