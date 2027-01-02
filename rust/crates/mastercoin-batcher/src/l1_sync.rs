//! L1 Nullifier Sync & Unilateral Escape Consistency for `mastercoin-batcher`
//! (Issues #381, #751, #1171).
//!
//! Tracks private-pool nullifiers confirmed spent or unshielded on Bitcoin L1 so
//! the zero-fee off-chain sequencer:
//! 1. Fails closed on new submissions whose input nullifiers were already spent
//!    on Bitcoin L1 (before STARK verification and before any `Pool` mutation).
//! 2. Evicts pending off-chain transfers that conflict with newly confirmed L1
//!    spends (rolling back and replaying surviving pending transfers so `Pool`
//!    remains strictly consistent and conflicted transfers can never settle).
//! 3. Raises durable conflict alerts when an already-settled off-chain transfer
//!    has an input nullifier independently spent on Bitcoin L1.

use std::collections::BTreeSet;

use mastercoin_consensus_ffi::{wire, Pool};
use mastercoin_ledger_core::{extract_private_pool_sync_from_wal, LedgerNetwork};

/// Hard cap on total L1-spent nullifiers tracked in memory and persisted snapshots.
pub const MAX_L1_TRACKED_NULLIFIERS: usize = 131_072;

/// Hard cap on nullifiers accepted in a single L1 ingestion call.
pub const MAX_L1_INGEST_BATCH: usize = 4_096;

/// Hard cap on retained settled-transfer conflict digests in memory and snapshots.
pub const MAX_CONFLICTED_TRANSFER_DIGESTS: usize = 4_096;

/// Hard cap on raw L1 WAL snapshot byte length accepted by `extract_nullifiers_from_l1_wal`.
pub const MAX_L1_WAL_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

/// Summary returned by L1 nullifier ingestion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct L1NullifierIngestionReport {
    pub block_height: u64,
    pub added_nullifiers: usize,
    pub duplicate_nullifiers: usize,
    pub evicted_pending_transfers: usize,
    pub settled_conflict_alerts: usize,
    pub total_tracked_nullifiers: usize,
}

/// Bounded, deterministically serializable tracker for L1-confirmed spent nullifiers
/// and post-settlement L1 conflict alerts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct L1NullifierTracker {
    last_l1_sync_height: u64,
    l1_spent_nullifiers: BTreeSet<[u8; 32]>,
    l1_conflict_count: u64,
    conflicted_transfer_digests: Vec<[u8; 32]>,
}

impl L1NullifierTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_l1_sync_height(&self) -> u64 {
        self.last_l1_sync_height
    }

    pub fn l1_conflict_count(&self) -> u64 {
        self.l1_conflict_count
    }

    pub fn tracked_nullifier_count(&self) -> usize {
        self.l1_spent_nullifiers.len()
    }

    pub fn l1_spent_nullifiers(&self) -> &BTreeSet<[u8; 32]> {
        &self.l1_spent_nullifiers
    }

    pub fn conflicted_transfer_digests(&self) -> &[[u8; 32]] {
        &self.conflicted_transfer_digests
    }

    pub fn is_spent_on_l1(&self, nullifier: &[u8; 32]) -> bool {
        self.l1_spent_nullifiers.contains(nullifier)
    }

    /// Ingest a batch of L1-confirmed spent nullifiers at `block_height`.
    ///
    /// Fails closed before mutating any state if:
    /// - `block_height < self.last_l1_sync_height` (height regression),
    /// - `nullifiers.len() > MAX_L1_INGEST_BATCH`,
    /// - any nullifier is all-zero (`[0u8; 32]`), or
    /// - adding unique new nullifiers would exceed `MAX_L1_TRACKED_NULLIFIERS`.
    pub fn ingest_l1_confirmed_nullifiers(
        &mut self,
        block_height: u64,
        nullifiers: &[[u8; 32]],
    ) -> Result<L1NullifierIngestionReport, String> {
        let (report, _newly_added) = self.ingest_with_delta(block_height, nullifiers)?;
        Ok(report)
    }

    /// Internal ingestion returning both the report and the exact set of newly
    /// added nullifiers so the sequencer can reconcile pending and settled state.
    pub(crate) fn ingest_with_delta(
        &mut self,
        block_height: u64,
        nullifiers: &[[u8; 32]],
    ) -> Result<(L1NullifierIngestionReport, BTreeSet<[u8; 32]>), String> {
        if block_height < self.last_l1_sync_height {
            return Err(format!(
                "L1 sync block_height regression: got {block_height}, current synced height is {}",
                self.last_l1_sync_height
            ));
        }
        if nullifiers.len() > MAX_L1_INGEST_BATCH {
            return Err(format!(
                "L1 nullifier batch size ({}) exceeds MAX_L1_INGEST_BATCH ({MAX_L1_INGEST_BATCH})",
                nullifiers.len()
            ));
        }

        let mut unique_new: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut duplicate_nullifiers: usize = 0;
        for &nf in nullifiers {
            if nf == [0u8; 32] {
                return Err("all-zero L1 nullifier rejected".into());
            }
            if self.l1_spent_nullifiers.contains(&nf) || !unique_new.insert(nf) {
                duplicate_nullifiers += 1;
            }
        }

        let projected_total = self
            .l1_spent_nullifiers
            .len()
            .checked_add(unique_new.len())
            .ok_or_else(|| "L1 tracked nullifier count overflow".to_string())?;
        if projected_total > MAX_L1_TRACKED_NULLIFIERS {
            return Err(format!(
                "L1 tracked nullifiers ({projected_total}) would exceed MAX_L1_TRACKED_NULLIFIERS ({MAX_L1_TRACKED_NULLIFIERS})"
            ));
        }

        let added_nullifiers = unique_new.len();
        self.l1_spent_nullifiers.extend(unique_new.iter().copied());
        self.last_l1_sync_height = block_height;

        let report = L1NullifierIngestionReport {
            block_height,
            added_nullifiers,
            duplicate_nullifiers,
            evicted_pending_transfers: 0,
            settled_conflict_alerts: 0,
            total_tracked_nullifiers: self.l1_spent_nullifiers.len(),
        };
        Ok((report, unique_new))
    }

    /// Record a post-settlement L1 conflict alert for `transfer_digest`.
    /// Returns `true` if newly recorded (deduplicated against retained digests).
    pub(crate) fn record_settled_conflict(&mut self, transfer_digest: [u8; 32]) -> bool {
        if self.conflicted_transfer_digests.contains(&transfer_digest) {
            return false;
        }
        if self.conflicted_transfer_digests.len() >= MAX_CONFLICTED_TRANSFER_DIGESTS {
            self.conflicted_transfer_digests.remove(0);
        }
        self.conflicted_transfer_digests.push(transfer_digest);
        self.l1_conflict_count = self.l1_conflict_count.saturating_add(1);
        true
    }

    /// Construct a tracker from validated persisted snapshot fields.
    pub(crate) fn from_persisted(
        last_l1_sync_height: u64,
        l1_conflict_count: u64,
        l1_spent_nullifiers: BTreeSet<[u8; 32]>,
        conflicted_transfer_digests: Vec<[u8; 32]>,
    ) -> Result<Self, String> {
        if l1_spent_nullifiers.len() > MAX_L1_TRACKED_NULLIFIERS {
            return Err("snapshot L1 nullifiers exceed cap".into());
        }
        if l1_spent_nullifiers.contains(&[0u8; 32]) {
            return Err("snapshot contains all-zero L1 nullifier".into());
        }
        if conflicted_transfer_digests.len() > MAX_CONFLICTED_TRANSFER_DIGESTS {
            return Err("snapshot conflicted transfer digests exceed cap".into());
        }
        if l1_conflict_count < conflicted_transfer_digests.len() as u64 {
            return Err(
                "snapshot l1_conflict_count inconsistent with conflicted transfer digests".into(),
            );
        }
        Ok(Self {
            last_l1_sync_height,
            l1_spent_nullifiers,
            l1_conflict_count,
            conflicted_transfer_digests,
        })
    }
}

/// Replay and validate a raw `mastercoin-ledger-core` L1 WAL snapshot through
/// `Pool::restore` (full framing, tag, FNV-1a checksum, and consensus state
/// replay verification) and extract its sorted list of spent L1 nullifiers.
///
/// Fails closed on oversized, truncated, corrupted, wrong-network, or invalid WALs.
pub fn extract_nullifiers_from_l1_wal(
    network: LedgerNetwork,
    wal_bytes: &[u8],
) -> Result<Vec<[u8; 32]>, String> {
    if wal_bytes.len() > MAX_L1_WAL_SNAPSHOT_BYTES {
        return Err(format!(
            "L1 WAL snapshot size ({}) exceeds MAX_L1_WAL_SNAPSHOT_BYTES ({MAX_L1_WAL_SNAPSHOT_BYTES})",
            wal_bytes.len()
        ));
    }
    let mut pool = Pool::new(network);
    pool.restore(wal_bytes)
        .map_err(|e| format!("invalid L1 WAL snapshot: {e:?}"))?;
    let canonical = pool.snapshot();
    let sync = extract_private_pool_sync_from_wal(&canonical)
        .map_err(|e| format!("failed to extract nullifiers from L1 WAL: {e:?}"))?;
    if sync.spent_nullifiers.len() > MAX_L1_TRACKED_NULLIFIERS {
        return Err(format!(
            "L1 WAL contains {} nullifiers, exceeding MAX_L1_TRACKED_NULLIFIERS ({MAX_L1_TRACKED_NULLIFIERS})",
            sync.spent_nullifiers.len()
        ));
    }
    if sync.spent_nullifiers.contains(&[0u8; 32]) {
        return Err("L1 WAL contains all-zero nullifier".into());
    }
    Ok(sync.spent_nullifiers.into_iter().collect())
}

/// Zero-allocation O(1) header peek for the two 32-byte input nullifiers in a
/// canonical `mastercoin_consensus_ffi::wire` `PrivateTransfer` payload.
///
/// Returns `None` if the header magic, version, bound flag, or byte length is
/// invalid (leaving full decode/PoW error reporting to the caller).
pub(crate) fn peek_wire_nullifiers(wire_bytes: &[u8]) -> Option<[[u8; 32]; 2]> {
    if wire_bytes.len() < 20 {
        return None;
    }
    if &wire_bytes[0..4] != wire::WIRE_MAGIC || wire_bytes[4] != wire::WIRE_VERSION {
        return None;
    }
    let root_offset = match wire_bytes[19] {
        0 => 20usize,
        1 => 20usize + 33usize,
        _ => return None,
    };
    let nf0_start = root_offset + 32;
    let nf1_start = nf0_start + 32;
    let nf1_end = nf1_start + 32;
    if wire_bytes.len() < nf1_end {
        return None;
    }
    let nf0: [u8; 32] = wire_bytes[nf0_start..nf1_start].try_into().ok()?;
    let nf1: [u8; 32] = wire_bytes[nf1_start..nf1_end].try_into().ok()?;
    Some([nf0, nf1])
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_private_sender::{Wallet, ASSET_MSC};

    fn nf(seed: u8) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = seed;
        out[31] = 0x5A;
        out
    }

    #[test]
    fn tracker_bounds_and_fail_closed_invariants() {
        let mut tracker = L1NullifierTracker::new();
        let rep = tracker
            .ingest_l1_confirmed_nullifiers(100, &[nf(1), nf(2), nf(1)])
            .expect("valid batch");
        assert_eq!(rep.block_height, 100);
        assert_eq!(rep.added_nullifiers, 2);
        assert_eq!(rep.duplicate_nullifiers, 1);
        assert_eq!(rep.total_tracked_nullifiers, 2);
        assert!(tracker.is_spent_on_l1(&nf(1)));
        assert!(tracker.is_spent_on_l1(&nf(2)));

        // Height regression fails closed without mutating state.
        let err = tracker
            .ingest_l1_confirmed_nullifiers(99, &[nf(3)])
            .unwrap_err();
        assert!(err.contains("regression"), "{err}");
        assert!(!tracker.is_spent_on_l1(&nf(3)));
        assert_eq!(tracker.last_l1_sync_height(), 100);

        // All-zero nullifier fails closed atomically (nf(4) must not be inserted).
        let err = tracker
            .ingest_l1_confirmed_nullifiers(101, &[nf(4), [0u8; 32]])
            .unwrap_err();
        assert!(err.contains("all-zero"), "{err}");
        assert!(!tracker.is_spent_on_l1(&nf(4)));
        assert_eq!(tracker.last_l1_sync_height(), 100);

        // Batch exceeding MAX_L1_INGEST_BATCH fails closed.
        let oversized = vec![nf(5); MAX_L1_INGEST_BATCH + 1];
        let err = tracker
            .ingest_l1_confirmed_nullifiers(101, &oversized)
            .unwrap_err();
        assert!(err.contains("MAX_L1_INGEST_BATCH"), "{err}");
        assert_eq!(tracker.last_l1_sync_height(), 100);
    }

    #[test]
    fn peek_wire_nullifiers_matches_full_wire_decode_for_shield_and_transfer() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let bob = Wallet::generate(net);

        let shield = alice.prepare_shield(ASSET_MSC, 50_000_000, None).unwrap();
        let shield_wire = wire::encode(net, &shield.pt);
        assert_eq!(
            peek_wire_nullifiers(&shield_wire),
            Some(shield.pt.statement.nullifiers)
        );
        alice.apply_prepared(&shield);

        let (_, bob_pk) = bob.stark_keypair();
        let xfer = alice.prepare_transfer(ASSET_MSC, 10_000_000, bob_pk).unwrap();
        let xfer_wire = wire::encode(net, &xfer.pt);
        assert_eq!(
            peek_wire_nullifiers(&xfer_wire),
            Some(xfer.pt.statement.nullifiers)
        );

        assert_eq!(peek_wire_nullifiers(b"garbage"), None);
    }
}
