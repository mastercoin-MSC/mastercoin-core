//! Reorg-safe Bitcoin L1 `DCAN` v1 Witness Indexer & `receipt-batch/v1` Sealer (`ductor-io/ductor` #228, #262).
//!
//! Design invariants:
//! - **Zero L1 consensus change:** Indexes mainnet-live Type 200 (`MSC_TYPE_ANYDATA`) payloads
//!   carrying `"DCAN"` v1 magic (`65` inner bytes; `75 B` Class C `OP_RETURN`). Malformed or
//!   non-`DCAN` `AnyData` payloads are ignored without affecting L1 `AnyData` transaction validity.
//! - **Excluded from consensus `OmniState::state_hash()` and `PartialEq`:** Moved out via
//!   `std::mem::take` inside `OmniState::apply_tx` so per-tx consensus rollback stays O(1), and
//!   automatically rolled back across Bitcoin L1 chain reorganizations via `ReorgSafeIndexer`
//!   (withdrawing affected inclusions per `ductor-io/ductor#228`).
//! - **Equivocation / split-history detection:** If an authenticated `vin[0]` publisher ever
//!   anchors two conflicting `(merkle_root, entry_count)` commitments for the same
//!   `(sender, profile_digest, epoch_seq)`, the first confirmed anchor stays recorded while the
//!   conflict is flagged in `equivocations`, causing `verify_inclusion` to fail closed.
//! - **Idempotent duplicate handling:** Re-anchoring the identical `(merkle_root, entry_count)`
//!   for the same `(sender, profile_digest, epoch_seq)` increments `duplicate_deliveries`
//!   without altering canonical finality.
//! - **Zero private metadata on-chain:** `seal_receipt_batch_v1` deduplicates receipts,
//!   quarantines conflicting digests for the same receipt ID, salts each leaf, and emits only a
//!   compact 65-byte `DuctorL1Anchor` (`epoch_seq`, `entry_count`, `merkle_root`, `profile_digest`).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use mastercoin_wire::ductor_anchor::{
    ductor_merkle_leaf, ductor_merkle_node, ductor_merkle_split, ductor_profile_digest,
    is_canonical_chain_hash, DuctorL1Anchor, DUCTOR_BATCH_PROFILE_V1, MAX_DUCTOR_WITNESS_WINDOW,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::OmniPayload;

use crate::pq_recovery::is_exodus_str;

/// Domain-separated prefix for salted `receipt-batch/v1` leaf digests.
pub const RECEIPT_BATCH_V1_LEAF_DOMAIN: &[u8] = b"receipt-batch/v1\x00leaf\x00";

/// Maximum input entries accepted in a single `seal_receipt_batch_v1` call
/// (caps pre-dedup allocation from untrusted batch inputs).
pub const MAX_SEAL_INPUT_ENTRIES: usize = MAX_DUCTOR_WITNESS_WINDOW * 2;

/// Maximum length in bytes for an off-chain `receipt_id`.
pub const MAX_RECEIPT_ID_LEN: usize = 256;

/// Maximum distinct `(sender, profile_digest, epoch_seq)` anchors retained in memory
/// to prevent unbounded growth from untrusted L1 `AnyData` spam.
pub const MAX_INDEXED_DUCTOR_ANCHORS: usize = 250_000;

/// Maximum duplicate txids recorded per canonical anchor scope.
pub const MAX_RECORDED_DUPLICATES: usize = 64;

/// Maximum equivocation conflict records retained per canonical anchor scope.
pub const MAX_RECORDED_EQUIVOCATIONS: usize = 64;

/// Maximum entries returned in a single `omni_listductoranchors` RPC response.
pub const MAX_LIST_DUCTOR_ANCHORS: usize = 500;

/// Unique witness scope key isolating publisher, witnessing profile, and epoch sequence.
pub type DuctorAnchorKey = (String, [u8; 16], u64);

/// Input entry for sealing a `receipt-batch/v1` epoch window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptBatchEntry {
    /// Application-level receipt identifier (kept strictly off-chain; never emitted in `DuctorL1Anchor`).
    pub receipt_id: String,
    /// Stable monotonic export sequence within the UTC window.
    pub export_seq: u64,
    /// 32-byte canonical SHA-256 digest of the signed receipt payload.
    pub receipt_digest: [u8; 32],
    /// 32-byte fresh private salt per leaf (kept strictly off-chain; delivered privately to authorized readers).
    pub salt: [u8; 32],
}

/// Quarantined conflict when the same `receipt_id` is submitted with two distinct digests in one window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptBatchConflict {
    pub receipt_id: String,
    pub first_digest: [u8; 32],
    pub conflicting_digest: [u8; 32],
}

/// Private per-receipt inclusion proof emitted alongside the public `DuctorL1Anchor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedReceiptProof {
    pub receipt_id: String,
    pub export_seq: u64,
    pub index: usize,
    pub receipt_digest: [u8; 32],
    pub salt: [u8; 32],
    /// Canonical 64-char lowercase hex salted leaf digest fed into RFC 9162 §2.1.
    pub leaf_chain_hash: String,
    /// Ordered RFC 9162 §2.1 sibling hashes proving inclusion in `anchor.merkle_root`.
    pub inclusion_path: Vec<String>,
}

/// Result of sealing one `receipt-batch/v1` window into a zero-PII Bitcoin L1 `DCAN` anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedReceiptBatch {
    pub anchor: DuctorL1Anchor,
    pub proofs: Vec<SealedReceiptProof>,
    pub deduplicated_count: usize,
    pub quarantined: Vec<ReceiptBatchConflict>,
}

/// Compute the deterministic 64-char lowercase hex salted leaf digest for `receipt-batch/v1`:
/// `hex(SHA-256("receipt-batch/v1\x00leaf\x00" || u64_be(index) || salt[32] || receipt_digest[32]))`.
pub fn receipt_batch_v1_salted_chain_hash(
    index: usize,
    salt: &[u8; 32],
    receipt_digest: &[u8; 32],
) -> String {
    let mut preimage = Vec::with_capacity(RECEIPT_BATCH_V1_LEAF_DOMAIN.len() + 8 + 32 + 32);
    preimage.extend_from_slice(RECEIPT_BATCH_V1_LEAF_DOMAIN);
    preimage.extend_from_slice(&(index as u64).to_be_bytes());
    preimage.extend_from_slice(salt);
    preimage.extend_from_slice(receipt_digest);
    hex::encode(&sha256(&preimage))
}

/// Build the RFC 9162 §2.1 Merkle root AND every leaf's exact sibling inclusion path
/// in a single O(N) hash pass (`2N - 1` SHA-256 calls total instead of `O(N^2)`).
fn build_rfc9162_root_and_paths(
    leaves: &[[u8; 32]],
    paths: &mut [Vec<String>],
) -> Result<[u8; 32], String> {
    if leaves.len() == 1 {
        return Ok(leaves[0]);
    }
    let k = ductor_merkle_split(leaves.len()).map_err(|e| e.to_string())?;
    let (left_leaves, right_leaves) = leaves.split_at(k);
    let (left_paths, right_paths) = paths.split_at_mut(k);
    let left_root = build_rfc9162_root_and_paths(left_leaves, left_paths)?;
    let right_root = build_rfc9162_root_and_paths(right_leaves, right_paths)?;
    let left_hex = hex::encode(&left_root);
    let right_hex = hex::encode(&right_root);
    for p in left_paths.iter_mut() {
        p.push(right_hex.clone());
    }
    for p in right_paths.iter_mut() {
        p.push(left_hex.clone());
    }
    Ok(ductor_merkle_node(&left_root, &right_root))
}

/// Seal a `receipt-batch/v1` UTC epoch window:
/// 1. Deduplicates identical `(receipt_id, receipt_digest)` pairs.
/// 2. Quarantines any `receipt_id` submitted with conflicting digests (removing it from the batch).
/// 3. Orders valid entries deterministically by `(export_seq, receipt_id)` and assigns indices `0..n-1`.
/// 4. Computes salted leaf digests and builds the RFC 9162 §2.1 Merkle root and inclusion paths.
/// 5. Emits a compact 65-byte `DuctorL1Anchor` (`DCAN` v1) containing zero private metadata.
pub fn seal_receipt_batch_v1(
    epoch_seq: u64,
    profile_name: &str,
    entries: &[ReceiptBatchEntry],
) -> Result<SealedReceiptBatch, String> {
    if epoch_seq == 0 {
        return Err("epoch_seq must be >= 1".to_string());
    }
    if profile_name.is_empty() || profile_name.len() > 256 {
        return Err("profile_name must be 1..=256 bytes".to_string());
    }
    if entries.is_empty() {
        return Err("receipt batch must contain at least one entry".to_string());
    }
    if entries.len() > MAX_SEAL_INPUT_ENTRIES {
        return Err(format!(
            "input batch entry count {} exceeds MAX_SEAL_INPUT_ENTRIES ({MAX_SEAL_INPUT_ENTRIES})",
            entries.len()
        ));
    }

    let mut by_id: BTreeMap<String, ReceiptBatchEntry> = BTreeMap::new();
    let mut conflicted_ids: BTreeSet<String> = BTreeSet::new();
    let mut quarantined: Vec<ReceiptBatchConflict> = Vec::new();
    let mut deduplicated_count: usize = 0;

    for e in entries {
        if e.receipt_id.is_empty() || e.receipt_id.len() > MAX_RECEIPT_ID_LEN {
            return Err(format!(
                "receipt_id must be 1..={MAX_RECEIPT_ID_LEN} bytes"
            ));
        }
        if e.receipt_digest == [0u8; 32] {
            return Err(format!(
                "receipt '{}' has all-zero receipt_digest",
                e.receipt_id
            ));
        }
        if e.salt == [0u8; 32] {
            return Err(format!("receipt '{}' has all-zero private salt", e.receipt_id));
        }
        if conflicted_ids.contains(&e.receipt_id) {
            continue;
        }
        match by_id.get(&e.receipt_id) {
            None => {
                by_id.insert(e.receipt_id.clone(), e.clone());
            }
            Some(existing) if existing.receipt_digest == e.receipt_digest => {
                deduplicated_count += 1;
                if (e.export_seq, e.salt) < (existing.export_seq, existing.salt) {
                    by_id.insert(e.receipt_id.clone(), e.clone());
                }
            }
            Some(existing) => {
                let first_digest = existing.receipt_digest;
                by_id.remove(&e.receipt_id);
                conflicted_ids.insert(e.receipt_id.clone());
                quarantined.push(ReceiptBatchConflict {
                    receipt_id: e.receipt_id.clone(),
                    first_digest,
                    conflicting_digest: e.receipt_digest,
                });
            }
        }
    }

    if by_id.is_empty() {
        return Err("no non-conflicting entries remain after quarantine".to_string());
    }
    if by_id.len() > MAX_DUCTOR_WITNESS_WINDOW {
        return Err(format!(
            "batch entry count {} exceeds MAX_DUCTOR_WITNESS_WINDOW ({})",
            by_id.len(),
            MAX_DUCTOR_WITNESS_WINDOW
        ));
    }

    let mut ordered: Vec<ReceiptBatchEntry> = by_id.into_values().collect();
    // Reject private salt reuse across distinct non-conflicting receipts (prevents cross-receipt
    // disclosure correlation in receipt-batch/v1).
    let mut seen_salts: BTreeSet<[u8; 32]> = BTreeSet::new();
    for e in &ordered {
        if !seen_salts.insert(e.salt) {
            return Err(format!(
                "duplicate private salt reused across distinct receipts (conflicting receipt '{}')",
                e.receipt_id
            ));
        }
    }
    ordered.sort_by(|a, b| {
        a.export_seq
            .cmp(&b.export_seq)
            .then_with(|| a.receipt_id.cmp(&b.receipt_id))
    });

    let chain_hashes: Vec<String> = ordered
        .iter()
        .enumerate()
        .map(|(idx, e)| receipt_batch_v1_salted_chain_hash(idx, &e.salt, &e.receipt_digest))
        .collect();
    let leaves: Vec<[u8; 32]> = chain_hashes
        .iter()
        .map(|h| ductor_merkle_leaf(h).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut paths: Vec<Vec<String>> = vec![Vec::new(); leaves.len()];
    let merkle_root = build_rfc9162_root_and_paths(&leaves, &mut paths)?;

    let mut proofs = Vec::with_capacity(ordered.len());
    for ((idx, e), inclusion_path) in ordered.into_iter().enumerate().zip(paths.into_iter()) {
        proofs.push(SealedReceiptProof {
            receipt_id: e.receipt_id,
            export_seq: e.export_seq,
            index: idx,
            receipt_digest: e.receipt_digest,
            salt: e.salt,
            leaf_chain_hash: chain_hashes[idx].clone(),
            inclusion_path,
        });
    }

    let anchor = DuctorL1Anchor {
        epoch_seq,
        entry_count: proofs.len() as u32,
        merkle_root,
        profile_digest: ductor_profile_digest(profile_name),
    };
    anchor.validate().map_err(|e| e.to_string())?;

    Ok(SealedReceiptBatch {
        anchor,
        proofs,
        deduplicated_count,
        quarantined,
    })
}

/// Offline verification of a privately disclosed `receipt-batch/v1` entry against a `DuctorL1Anchor`.
pub fn verify_salted_receipt_batch_inclusion(
    anchor: &DuctorL1Anchor,
    index: usize,
    salt: &[u8; 32],
    receipt_digest: &[u8; 32],
    path: &[&str],
) -> Result<(), String> {
    if *salt == [0u8; 32] {
        return Err("receipt salt must not be all zeros".to_string());
    }
    if *receipt_digest == [0u8; 32] {
        return Err("receipt_digest must not be all zeros".to_string());
    }
    let ch = receipt_batch_v1_salted_chain_hash(index, salt, receipt_digest);
    anchor
        .verify_entry_inclusion(index, &ch, path)
        .map_err(|e| e.to_string())
}

/// Single confirmed Bitcoin L1 `DCAN` v1 commitment indexed from an authenticated `vin[0]` sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedDuctorAnchor {
    pub sender: String,
    pub epoch_seq: u64,
    pub entry_count: u32,
    pub merkle_root: [u8; 32],
    pub profile_digest: [u8; 16],
    pub block_height: u32,
    pub position_in_block: usize,
    pub txid: String,
    pub duplicate_deliveries: u64,
    pub duplicate_txids: Vec<String>,
}

impl IndexedDuctorAnchor {
    pub fn to_wire_anchor(&self) -> DuctorL1Anchor {
        DuctorL1Anchor {
            epoch_seq: self.epoch_seq,
            entry_count: self.entry_count,
            merkle_root: self.merkle_root,
            profile_digest: self.profile_digest,
        }
    }
}

/// Conflicting Bitcoin L1 `DCAN` v1 commitment published for an already-committed
/// `(sender, profile_digest, epoch_seq)` scope — direct on-chain proof of equivocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuctorEquivocation {
    pub sender: String,
    pub epoch_seq: u64,
    pub profile_digest: [u8; 16],
    pub conflicting_entry_count: u32,
    pub conflicting_merkle_root: [u8; 32],
    pub block_height: u32,
    pub position_in_block: usize,
    pub txid: String,
}

/// Verdict returned by [`DuctorWitnessState::verify_inclusion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuctorInclusionVerdict {
    pub valid: bool,
    pub equivocated: bool,
    pub reason: Option<String>,
    pub anchor: Option<IndexedDuctorAnchor>,
    pub equivocation_count: usize,
}

/// Resolve an optional RPC/CLI profile selector (`None` -> default `"receipt-batch/v1"`,
/// 32 lowercase hex chars -> raw 16-byte digest, otherwise `ductor_profile_digest(s)`).
pub fn resolve_profile_digest(profile_or_digest: Option<&str>) -> Result<[u8; 16], String> {
    let Some(raw) = profile_or_digest else {
        return Ok(ductor_profile_digest(DUCTOR_BATCH_PROFILE_V1));
    };
    let s = raw.trim();
    if s.is_empty() || s.len() > 256 {
        return Err("profile selector must be 1..=256 bytes".to_string());
    }
    if s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        let bytes = hex::decode(s).map_err(|e| e.to_string())?;
        let mut out = [0u8; 16];
        out.copy_from_slice(&bytes);
        return Ok(out);
    }
    Ok(ductor_profile_digest(s))
}

/// Normalize a publisher address for Ductor scope indexing: Bech32/Bech32m addresses
/// (`bc1`/`tb1`/`bcrt1` per BIP-173/350) are ASCII-case-insensitive and canonicalized to
/// lowercase so mixed-case queries or publications cannot split equivocation scopes;
/// Base58 addresses remain case-sensitive.
pub fn normalize_ductor_sender(sender: &str) -> String {
    let trimmed = sender.trim();
    let lower_prefix = trimmed.len() >= 4
        && (trimmed[..3].eq_ignore_ascii_case("bc1")
            || trimmed[..3].eq_ignore_ascii_case("tb1")
            || (trimmed.len() >= 6 && trimmed[..5].eq_ignore_ascii_case("bcrt1")));
    if lower_prefix {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

/// Reorg-safe Bitcoin L1 `DCAN` v1 witness index attached to `OmniState`.
#[derive(Debug, Clone, Default)]
pub struct DuctorWitnessState {
    /// Earliest block height covered by `AnyData` `DCAN` indexing (`0` for genesis sync).
    pub min_indexed_height: u32,
    /// Canonical first-seen anchors keyed by `(sender, profile_digest, epoch_seq)`.
    pub anchors: BTreeMap<DuctorAnchorKey, IndexedDuctorAnchor>,
    /// Recorded equivocation conflicts keyed by `(sender, profile_digest, epoch_seq)`.
    pub equivocations: BTreeMap<DuctorAnchorKey, Vec<DuctorEquivocation>>,
}

impl DuctorWitnessState {
    pub fn new() -> Self {
        Self {
            min_indexed_height: 0,
            anchors: BTreeMap::new(),
            equivocations: BTreeMap::new(),
        }
    }

    pub fn seed_from_snapshot(tip_height: u32) -> Self {
        Self {
            // Snapshots carry no query indexes, so block `tip_height` itself was not
            // scanned for `DCAN` anchors; indexing begins at `tip_height + 1` (0 for genesis).
            min_indexed_height: if tip_height == 0 {
                0
            } else {
                tip_height.saturating_add(1)
            },
            anchors: BTreeMap::new(),
            equivocations: BTreeMap::new(),
        }
    }

    /// Inspect a valid L1 `AnyData` transaction and index any conforming `DCAN` v1 anchor.
    ///
    /// - Non-`DCAN` or malformed `AnyData` payloads are ignored cleanly.
    /// - Exodus senders are excluded.
    /// - Identical redeliveries increment `duplicate_deliveries` idempotently.
    /// - Conflicting `(merkle_root, entry_count)` for an existing `(sender, profile_digest, epoch_seq)`
    ///   is recorded in `equivocations` while preserving the original canonical anchor.
    pub fn process_anydata(
        &mut self,
        txid: &str,
        sender: &str,
        payload: &OmniPayload,
        block_height: u32,
        position_in_block: usize,
    ) {
        let sender_norm = normalize_ductor_sender(sender);
        if sender_norm.is_empty() || is_exodus_str(&sender_norm) {
            return;
        }
        let Some(Ok(anchor)) = DuctorL1Anchor::from_anydata_payload(payload) else {
            return;
        };
        let key: DuctorAnchorKey = (
            sender_norm.clone(),
            anchor.profile_digest,
            anchor.epoch_seq,
        );
        let txid_lower = txid.to_ascii_lowercase();

        if let Some(existing) = self.anchors.get_mut(&key) {
            if existing.merkle_root == anchor.merkle_root
                && existing.entry_count == anchor.entry_count
            {
                existing.duplicate_deliveries = existing.duplicate_deliveries.saturating_add(1);
                if existing.duplicate_txids.len() < MAX_RECORDED_DUPLICATES
                    && existing.txid != txid_lower
                    && !existing.duplicate_txids.contains(&txid_lower)
                {
                    existing.duplicate_txids.push(txid_lower);
                }
            } else {
                let eqs = self.equivocations.entry(key).or_default();
                if eqs.len() < MAX_RECORDED_EQUIVOCATIONS {
                    eqs.push(DuctorEquivocation {
                        sender: sender_norm.clone(),
                        epoch_seq: anchor.epoch_seq,
                        profile_digest: anchor.profile_digest,
                        conflicting_entry_count: anchor.entry_count,
                        conflicting_merkle_root: anchor.merkle_root,
                        block_height,
                        position_in_block,
                        txid: txid_lower,
                    });
                }
            }
            return;
        }

        if self.anchors.len() >= MAX_INDEXED_DUCTOR_ANCHORS {
            return;
        }

        self.anchors.insert(
            key,
            IndexedDuctorAnchor {
                sender: sender_norm,
                epoch_seq: anchor.epoch_seq,
                entry_count: anchor.entry_count,
                merkle_root: anchor.merkle_root,
                profile_digest: anchor.profile_digest,
                block_height,
                position_in_block,
                txid: txid_lower,
                duplicate_deliveries: 0,
                duplicate_txids: Vec::new(),
            },
        );
    }

    pub fn anchor_for(
        &self,
        sender: &str,
        profile_digest: [u8; 16],
        epoch_seq: u64,
    ) -> Option<&IndexedDuctorAnchor> {
        self.anchors
            .get(&(normalize_ductor_sender(sender), profile_digest, epoch_seq))
    }

    pub fn equivocations_for(
        &self,
        sender: &str,
        profile_digest: [u8; 16],
        epoch_seq: u64,
    ) -> &[DuctorEquivocation] {
        self.equivocations
            .get(&(normalize_ductor_sender(sender), profile_digest, epoch_seq))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn anchors_for_sender(&self, sender: Option<&str>) -> Vec<&IndexedDuctorAnchor> {
        match sender
            .map(normalize_ductor_sender)
            .filter(|s| !s.is_empty())
        {
            Some(s) => {
                let lo = (s.clone(), [0u8; 16], 0u64);
                let hi = (s, [0xffu8; 16], u64::MAX);
                self.anchors
                    .range((Bound::Included(lo), Bound::Included(hi)))
                    .map(|(_, v)| v)
                    .take(MAX_LIST_DUCTOR_ANCHORS)
                    .collect()
            }
            None => self.anchors.values().take(MAX_LIST_DUCTOR_ANCHORS).collect(),
        }
    }

    /// Verify a disclosed RFC 9162 §2.1 entry against the confirmed Bitcoin L1 anchor for
    /// `(sender, profile_digest, epoch_seq)`. Fails closed if the anchor is missing or if
    /// any conflicting equivocation commitment was observed on Bitcoin L1 for that scope.
    pub fn verify_inclusion(
        &self,
        sender: &str,
        profile_digest: [u8; 16],
        epoch_seq: u64,
        index: usize,
        chain_hash: &str,
        path: &[&str],
    ) -> DuctorInclusionVerdict {
        let Some(indexed) = self.anchor_for(sender, profile_digest, epoch_seq) else {
            return DuctorInclusionVerdict {
                valid: false,
                equivocated: false,
                reason: Some(format!(
                    "no confirmed DCAN anchor found for sender '{}' epoch {}",
                    sender.trim(),
                    epoch_seq
                )),
                anchor: None,
                equivocation_count: 0,
            };
        };

        let eq_count = self.equivocations_for(sender, profile_digest, epoch_seq).len();
        if eq_count > 0 {
            return DuctorInclusionVerdict {
                valid: false,
                equivocated: true,
                reason: Some(format!(
                    "equivocation conflict detected on Bitcoin L1 ({} conflicting commitment(s) for sender '{}' epoch {})",
                    eq_count,
                    indexed.sender,
                    epoch_seq
                )),
                anchor: Some(indexed.clone()),
                equivocation_count: eq_count,
            };
        }

        if !is_canonical_chain_hash(chain_hash) {
            return DuctorInclusionVerdict {
                valid: false,
                equivocated: false,
                reason: Some("chain_hash must be 64 lowercase hex characters".to_string()),
                anchor: Some(indexed.clone()),
                equivocation_count: 0,
            };
        }

        match indexed
            .to_wire_anchor()
            .verify_entry_inclusion(index, chain_hash, path)
        {
            Ok(()) => DuctorInclusionVerdict {
                valid: true,
                equivocated: false,
                reason: None,
                anchor: Some(indexed.clone()),
                equivocation_count: 0,
            },
            Err(e) => DuctorInclusionVerdict {
                valid: false,
                equivocated: false,
                reason: Some(e.to_string()),
                anchor: Some(indexed.clone()),
                equivocation_count: 0,
            },
        }
    }

    /// Convenience helper verifying a privately disclosed `receipt-batch/v1` entry
    /// `(index, salt, receipt_digest, path)` against the confirmed, equivocation-free Bitcoin L1 anchor.
    pub fn verify_salted_receipt_inclusion(
        &self,
        sender: &str,
        profile_digest: [u8; 16],
        epoch_seq: u64,
        index: usize,
        salt: &[u8; 32],
        receipt_digest: &[u8; 32],
        path: &[&str],
    ) -> DuctorInclusionVerdict {
        if *salt == [0u8; 32] || *receipt_digest == [0u8; 32] {
            let eq_count = self
                .equivocations_for(sender, profile_digest, epoch_seq)
                .len();
            return DuctorInclusionVerdict {
                valid: false,
                equivocated: eq_count > 0,
                reason: Some("salt and receipt_digest must be non-zero".to_string()),
                anchor: self
                    .anchor_for(sender, profile_digest, epoch_seq)
                    .cloned(),
                equivocation_count: eq_count,
            };
        }
        let ch = receipt_batch_v1_salted_chain_hash(index, salt, receipt_digest);
        self.verify_inclusion(sender, profile_digest, epoch_seq, index, &ch, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::ParsedOmniTx;
    use crate::state::ReorgSafeIndexer;
    use mastercoin_wire::ductor_anchor::DUCTOR_SELECTIVE_PROFILE_V1;
    use mastercoin_wire::Network;

    fn make_anydata_parsed(txid: &str, sender: &str, payload: OmniPayload) -> ParsedOmniTx {
        let raw_payload = payload.encode();
        ParsedOmniTx {
            txid: txid.to_string(),
            sender: sender.to_string(),
            reference: None,
            payload,
            raw_payload,
            stm_outputs: BTreeMap::new(),
            fee_paid: 0,
        }
    }

    #[test]
    fn receipt_batch_v1_deduplicates_quarantines_conflicts_and_verifies_offline() {
        let d1 = sha256(b"receipt-payload-1");
        let d2 = sha256(b"receipt-payload-2");
        let d3 = sha256(b"receipt-payload-3");
        let d3_conflict = sha256(b"receipt-payload-3-tampered");

        let entries = vec![
            ReceiptBatchEntry {
                receipt_id: "rcpt-002".to_string(),
                export_seq: 20,
                receipt_digest: d2,
                salt: [0x22; 32],
            },
            // Exact duplicate of rcpt-002 -> deduplicated
            ReceiptBatchEntry {
                receipt_id: "rcpt-002".to_string(),
                export_seq: 25,
                receipt_digest: d2,
                salt: [0x99; 32],
            },
            ReceiptBatchEntry {
                receipt_id: "rcpt-001".to_string(),
                export_seq: 10,
                receipt_digest: d1,
                salt: [0x11; 32],
            },
            // Conflicting rcpt-003 -> quarantined out of batch
            ReceiptBatchEntry {
                receipt_id: "rcpt-003".to_string(),
                export_seq: 30,
                receipt_digest: d3,
                salt: [0x33; 32],
            },
            ReceiptBatchEntry {
                receipt_id: "rcpt-003".to_string(),
                export_seq: 31,
                receipt_digest: d3_conflict,
                salt: [0x34; 32],
            },
        ];

        let sealed = seal_receipt_batch_v1(9, DUCTOR_BATCH_PROFILE_V1, &entries).expect("seal");
        assert_eq!(sealed.anchor.epoch_seq, 9);
        assert_eq!(sealed.anchor.entry_count, 2);
        assert_eq!(sealed.deduplicated_count, 1);
        assert_eq!(sealed.quarantined.len(), 1);
        assert_eq!(sealed.quarantined[0].receipt_id, "rcpt-003");
        // Deterministic ordering by export_seq: rcpt-001 (10) -> idx 0, rcpt-002 (20) -> idx 1
        assert_eq!(sealed.proofs[0].receipt_id, "rcpt-001");
        assert_eq!(sealed.proofs[0].index, 0);
        assert_eq!(sealed.proofs[1].receipt_id, "rcpt-002");
        assert_eq!(sealed.proofs[1].index, 1);

        // Verify both receipts offline against the 65-byte DCAN anchor
        for p in &sealed.proofs {
            let refs: Vec<&str> = p.inclusion_path.iter().map(String::as_str).collect();
            verify_salted_receipt_batch_inclusion(
                &sealed.anchor,
                p.index,
                &p.salt,
                &p.receipt_digest,
                &refs,
            )
            .expect("salted inclusion must verify");
        }

        // Wrong salt MUST fail
        let p0_refs: Vec<&str> = sealed.proofs[0]
            .inclusion_path
            .iter()
            .map(String::as_str)
            .collect();
        assert!(verify_salted_receipt_batch_inclusion(
            &sealed.anchor,
            0,
            &[0xaa; 32],
            &d1,
            &p0_refs,
        )
        .is_err());

        // Encoded OP_RETURN carries ZERO private receipt IDs
        let spk = sealed.anchor.to_op_return_script().expect("op_return");
        assert_eq!(spk.len(), 75);
        assert!(!spk.windows(8).any(|w| w == b"rcpt-001" || w == b"rcpt-002"));
    }

    #[test]
    fn indexer_tracks_duplicates_detects_equivocation_and_rolls_back_on_reorg() {
        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 8);
        let pub_addr = "bcrt1qductorpublisher0000000000000000000001";
        let other_addr = "bcrt1qotherpublisher0000000000000000000002";

        let batch = seal_receipt_batch_v1(
            1,
            DUCTOR_BATCH_PROFILE_V1,
            &[
                ReceiptBatchEntry {
                    receipt_id: "r1".to_string(),
                    export_seq: 1,
                    receipt_digest: sha256(b"r1"),
                    salt: [0x11; 32],
                },
                ReceiptBatchEntry {
                    receipt_id: "r2".to_string(),
                    export_seq: 2,
                    receipt_digest: sha256(b"r2"),
                    salt: [0x22; 32],
                },
            ],
        )
        .unwrap();

        let payload = batch.anchor.to_anydata_payload().unwrap();
        let consensus_hash_before = idx.state.state_hash();

        // Block 100: canonical DCAN anchor
        idx.connect_block_with_time(
            100,
            "block100_a".to_string(),
            1_700_000_100,
            &[make_anydata_parsed("tx_anchor_1", pub_addr, payload.clone())],
        );
        // Zero L1 consensus mutation: state_hash depends only on consensus fields (tip_height changes, balances untouched)
        assert_ne!(idx.state.state_hash(), consensus_hash_before);

        // Block 101: idempotent duplicate delivery reuses canonical result
        idx.connect_block_with_time(
            101,
            "block101_a".to_string(),
            1_700_000_200,
            &[make_anydata_parsed("tx_anchor_dup", pub_addr, payload)],
        );
        let pd = ductor_profile_digest(DUCTOR_BATCH_PROFILE_V1);
        let indexed = idx
            .state
            .ductor_witness
            .anchor_for(pub_addr, pd, 1)
            .expect("canonical anchor");
        assert_eq!(indexed.txid, "tx_anchor_1");
        assert_eq!(indexed.duplicate_deliveries, 1);
        assert_eq!(indexed.duplicate_txids, vec!["tx_anchor_dup"]);

        // Inclusion verifies cleanly on canonical scope; cross-scope replay fails
        let p0_refs: Vec<&str> = batch.proofs[0]
            .inclusion_path
            .iter()
            .map(String::as_str)
            .collect();
        let ok = idx.state.ductor_witness.verify_salted_receipt_inclusion(
            pub_addr,
            pd,
            1,
            0,
            &batch.proofs[0].salt,
            &batch.proofs[0].receipt_digest,
            &p0_refs,
        );
        assert!(ok.valid && !ok.equivocated);

        let cross_scope = idx.state.ductor_witness.verify_salted_receipt_inclusion(
            other_addr,
            pd,
            1,
            0,
            &batch.proofs[0].salt,
            &batch.proofs[0].receipt_digest,
            &p0_refs,
        );
        assert!(!cross_scope.valid);

        // Block 102: equivocating root for same (pub_addr, pd, epoch=1) -> fails closed!
        let mut conflicting_anchor = batch.anchor.clone();
        conflicting_anchor.merkle_root = sha256(b"conflicting-history");
        idx.connect_block_with_time(
            102,
            "block102_a".to_string(),
            1_700_000_300,
            &[make_anydata_parsed(
                "tx_equivocate",
                pub_addr,
                conflicting_anchor.to_anydata_payload().unwrap(),
            )],
        );
        let eq_verdict = idx.state.ductor_witness.verify_salted_receipt_inclusion(
            pub_addr,
            pd,
            1,
            0,
            &batch.proofs[0].salt,
            &batch.proofs[0].receipt_digest,
            &p0_refs,
        );
        assert!(!eq_verdict.valid);
        assert!(eq_verdict.equivocated);
        assert_eq!(eq_verdict.equivocation_count, 1);

        // Reorg back to before height 100: withdraws BOTH canonical anchor and equivocation!
        idx.rollback_to_before(100).expect("reorg rollback");
        assert!(idx
            .state
            .ductor_witness
            .anchor_for(pub_addr, pd, 1)
            .is_none());
        assert!(idx
            .state
            .ductor_witness
            .equivocations_for(pub_addr, pd, 1)
            .is_empty());

        // Re-connect clean replacement chain committing real Ductor V13 proof!
        let v13_root_vec =
            hex::decode("0d7be24cc222790f9c2a6dc1ee4d1a2991fdab65a52f7e43421dbfa6b26f93cf")
                .unwrap();
        let mut v13_root = [0u8; 32];
        v13_root.copy_from_slice(&v13_root_vec);
        let v13_anchor = DuctorL1Anchor {
            epoch_seq: 1,
            entry_count: 5,
            merkle_root: v13_root,
            profile_digest: ductor_profile_digest(DUCTOR_SELECTIVE_PROFILE_V1),
        };
        idx.connect_block_with_time(
            100,
            "block100_b".to_string(),
            1_700_000_105,
            &[make_anydata_parsed(
                "tx_v13_clean",
                pub_addr,
                v13_anchor.to_anydata_payload().unwrap(),
            )],
        );
        let v13_pd = ductor_profile_digest(DUCTOR_SELECTIVE_PROFILE_V1);
        let v13_ver = idx.state.ductor_witness.verify_inclusion(
            pub_addr,
            v13_pd,
            1,
            4,
            "6c4e7b3e0cadc32b17a33eb75c2cf4e85b2eb25948465406ee7739fb3433100d",
            &["cc37ed245136b28dd09e4cc4f404ed5d19bc051c4de716ce8002006aafacc951"],
        );
        assert!(v13_ver.valid && !v13_ver.equivocated);
    }

    #[test]
    fn ductor_sec1_bech32_case_normalization_blocks_equivocation_split_and_sec2_rejects_salt_reuse() {
        // DUCTOR-SEC-1: Uppercase Bech32 publisher address must normalize to lowercase so a
        // conflicting commitment published/queried in uppercase cannot bypass equivocation detection.
        let mut state = DuctorWitnessState::new();
        let lower_pub = "bcrt1qductorpublisher0000000000000000000001";
        let upper_pub = lower_pub.to_ascii_uppercase();
        let pd = ductor_profile_digest(DUCTOR_BATCH_PROFILE_V1);

        let a1 = DuctorL1Anchor {
            epoch_seq: 7,
            entry_count: 1,
            merkle_root: sha256(b"root-1"),
            profile_digest: pd,
        };
        let a2 = DuctorL1Anchor {
            epoch_seq: 7,
            entry_count: 1,
            merkle_root: sha256(b"root-2-equivocate"),
            profile_digest: pd,
        };
        state.process_anydata("tx1", lower_pub, &a1.to_anydata_payload().unwrap(), 10, 0);
        state.process_anydata("tx2", &upper_pub, &a2.to_anydata_payload().unwrap(), 11, 0);

        assert_eq!(state.anchors.len(), 1);
        assert_eq!(state.equivocations_for(lower_pub, pd, 7).len(), 1);
        assert_eq!(state.equivocations_for(&upper_pub, pd, 7).len(), 1);
        assert!(state.anchor_for(&upper_pub, pd, 7).is_some());

        // Base58 remains strictly case-sensitive
        assert_eq!(normalize_ductor_sender("1AbCdEf"), "1AbCdEf");

        // DUCTOR-SEC-2: Reusing the same private 32-byte salt across two distinct receipts fails closed.
        let dup_salt_err = seal_receipt_batch_v1(
            1,
            DUCTOR_BATCH_PROFILE_V1,
            &[
                ReceiptBatchEntry {
                    receipt_id: "r1".to_string(),
                    export_seq: 1,
                    receipt_digest: sha256(b"r1"),
                    salt: [0x77; 32],
                },
                ReceiptBatchEntry {
                    receipt_id: "r2".to_string(),
                    export_seq: 2,
                    receipt_digest: sha256(b"r2"),
                    salt: [0x77; 32],
                },
            ],
        )
        .expect_err("duplicate salt across distinct receipts must be rejected");
        assert!(dup_salt_err.contains("duplicate private salt"));
    }

    #[test]
    fn seal_linear_complexity_parity_snapshot_height_and_adversarial_bounds() {
        use mastercoin_wire::ductor_anchor::{ductor_merkle_path, ductor_merkle_root};

        // 1. O(N) sealer matches reference RFC 9162 root & paths byte-for-byte on non-power-of-two batch
        let n = 1_029usize;
        let entries: Vec<ReceiptBatchEntry> = (0..n)
            .map(|i| ReceiptBatchEntry {
                receipt_id: format!("rcpt-{i:04}"),
                export_seq: i as u64 + 1,
                receipt_digest: sha256(format!("digest-{i}").as_bytes()),
                salt: sha256(format!("salt-{i}").as_bytes()),
            })
            .collect();
        let sealed = seal_receipt_batch_v1(7, DUCTOR_BATCH_PROFILE_V1, &entries).expect("seal 1029");
        assert_eq!(sealed.anchor.entry_count, n as u32);
        let chain_refs: Vec<&str> = sealed
            .proofs
            .iter()
            .map(|p| p.leaf_chain_hash.as_str())
            .collect();
        let ref_root = ductor_merkle_root(&chain_refs).expect("ref root");
        assert_eq!(sealed.anchor.merkle_root, ref_root);
        for check_idx in [0usize, 1, 511, 512, 1023, 1024, n - 1] {
            let ref_path = ductor_merkle_path(&chain_refs, check_idx).expect("ref path");
            assert_eq!(
                sealed.proofs[check_idx].inclusion_path, ref_path,
                "path mismatch at index {check_idx}"
            );
            let refs: Vec<&str> = sealed.proofs[check_idx]
                .inclusion_path
                .iter()
                .map(String::as_str)
                .collect();
            verify_salted_receipt_batch_inclusion(
                &sealed.anchor,
                check_idx,
                &sealed.proofs[check_idx].salt,
                &sealed.proofs[check_idx].receipt_digest,
                &refs,
            )
            .expect("verify sample leaf");
        }

        // 2. Equal (receipt_id, receipt_digest, export_seq) deduplicates deterministically across input order
        let d = sha256(b"same-receipt");
        let a = ReceiptBatchEntry {
            receipt_id: "r-dup".to_string(),
            export_seq: 10,
            receipt_digest: d,
            salt: [0x11; 32],
        };
        let b = ReceiptBatchEntry {
            receipt_id: "r-dup".to_string(),
            export_seq: 10,
            receipt_digest: d,
            salt: [0x22; 32],
        };
        let s_ab = seal_receipt_batch_v1(1, DUCTOR_BATCH_PROFILE_V1, &[a.clone(), b.clone()]).unwrap();
        let s_ba = seal_receipt_batch_v1(1, DUCTOR_BATCH_PROFILE_V1, &[b, a]).unwrap();
        assert_eq!(s_ab.anchor.merkle_root, s_ba.anchor.merkle_root);
        assert_eq!(s_ab.proofs[0].salt, [0x11; 32]);

        // 3. Oversized receipt_id rejected fail-closed
        let huge_id = ReceiptBatchEntry {
            receipt_id: "x".repeat(MAX_RECEIPT_ID_LEN + 1),
            export_seq: 1,
            receipt_digest: d,
            salt: [0x11; 32],
        };
        assert!(seal_receipt_batch_v1(1, DUCTOR_BATCH_PROFILE_V1, &[huge_id]).is_err());

        // 4. Snapshot seed min_indexed_height starts at tip_height + 1 (0 for genesis)
        assert_eq!(DuctorWitnessState::seed_from_snapshot(0).min_indexed_height, 0);
        assert_eq!(
            DuctorWitnessState::seed_from_snapshot(500_000).min_indexed_height,
            500_001
        );

        // 5. Range-based anchors_for_sender isolates senders accurately
        let mut ws = DuctorWitnessState::new();
        let p1 = sealed.anchor.to_anydata_payload().unwrap();
        ws.process_anydata("tx1", "bcrt1qalice", &p1, 10, 0);
        ws.process_anydata("tx2", "bcrt1qbob", &p1, 11, 0);
        assert_eq!(ws.anchors_for_sender(Some("bcrt1qalice")).len(), 1);
        assert_eq!(ws.anchors_for_sender(Some("bcrt1qbob")).len(), 1);
        assert_eq!(ws.anchors_for_sender(Some("bcrt1qcarol")).len(), 0);
        assert_eq!(ws.anchors_for_sender(None).len(), 2);

        // 6. Equivocated flag remains consistent even when zero salt/digest is passed
        let mut eq_anchor = sealed.anchor.clone();
        eq_anchor.merkle_root = sha256(b"split-history");
        ws.process_anydata("tx_eq", "bcrt1qalice", &eq_anchor.to_anydata_payload().unwrap(), 12, 0);
        let zero_ver = ws.verify_salted_receipt_inclusion(
            "bcrt1qalice",
            sealed.anchor.profile_digest,
            7,
            0,
            &[0u8; 32],
            &d,
            &[],
        );
        assert!(!zero_ver.valid);
        assert!(zero_ver.equivocated);
        assert_eq!(zero_ver.equivocation_count, 1);
    }
}
