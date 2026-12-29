//! Content-addressed assert/challenge bundle store with dual-store redundancy,
//! retention floors, and fail-closed integrity verification (BITVM-WATCHER-DESIGN.md §3, §7.4).

use crate::types::{BundleHash, BundleProvenance, WatcherError};
use mastercoin_wire::hash::sha256;
use std::collections::BTreeMap;

/// Hard per-bundle cap (16 MiB) preventing OOM DoS from untrusted operator channels.
pub const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
/// Cap on distinct pinned bundles held at once (M-3).
pub const MAX_BUNDLE_COUNT: usize = 4_096;
/// Cap on total pinned bytes across the store (M-3).
pub const MAX_BUNDLE_STORE_BYTES: usize = 256 * 1024 * 1024;
/// Minimum retention floor for verified claims: challenge window + 1 year (§3.3).
pub const RETENTION_VERIFIED_EXTRA_SECS: u64 = 365 * 86_400;

/// Retention policy attached to a content-addressed bundle (§3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionPolicy {
    /// Retain until `window_close_ts + 1 year`.
    VerifiedUntil(u64),
    /// Disputed claim: locked for the life of the bond position (cannot be deleted until released).
    DisputedBondLife,
}

/// Stored assert/challenge data bundle with provenance and redundancy metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedBundle {
    pub hash: BundleHash,
    pub bytes: Vec<u8>,
    pub provenance: BundleProvenance,
    pub pinned_at_ts: u64,
    pub local_store_pinned: bool,
    pub independent_mirror_pinned: bool,
    pub retention: RetentionPolicy,
}

/// In-memory / pluggable content-addressed bundle store enforcing §3.2–§3.3 & §7.4 sharing.
#[derive(Clone, Debug, Default)]
pub struct BundleStore {
    bundles: BTreeMap<BundleHash, PinnedBundle>,
}

impl BundleStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hash-pin a bundle at first receipt (before any verification use).
    /// Fails closed on empty/oversized payload or unexpected hash.
    pub fn pin_bundle(
        &mut self,
        bytes: Vec<u8>,
        expected_hash: Option<BundleHash>,
        provenance: BundleProvenance,
        now_ts: u64,
        window_close_ts: u64,
        independent_mirror_pinned: bool,
    ) -> Result<BundleHash, WatcherError> {
        if bytes.is_empty() {
            return Err(WatcherError::InvalidInput("empty assert bundle".into()));
        }
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(WatcherError::BundleTooLarge {
                size: bytes.len(),
                max: MAX_BUNDLE_BYTES,
            });
        }
        let digest = sha256(&bytes);
        if let Some(exp) = expected_hash {
            if exp.0 != digest {
                return Err(WatcherError::BundleHashMismatch {
                    expected: exp.0,
                    actual: digest,
                });
            }
        }
        let hash = BundleHash(digest);
        if !self.bundles.contains_key(&hash) {
            if self.bundles.len() >= MAX_BUNDLE_COUNT {
                return Err(WatcherError::InvalidInput(
                    "bundle store count cap reached".into(),
                ));
            }
            let stored: usize = self.bundles.values().map(|b| b.bytes.len()).sum();
            if stored.saturating_add(bytes.len()) > MAX_BUNDLE_STORE_BYTES {
                return Err(WatcherError::InvalidInput(
                    "bundle store byte cap reached".into(),
                ));
            }
        }
        let retain_until = window_close_ts
            .checked_add(RETENTION_VERIFIED_EXTRA_SECS)
            .ok_or(WatcherError::ArithmeticOverflow("retention timestamp"))?;
        self.bundles
            .entry(hash)
            .and_modify(|existing| {
                // Upgrade provenance if an independent source confirms a claimant-only bundle.
                if provenance == BundleProvenance::IndependentSource {
                    existing.provenance = BundleProvenance::IndependentSource;
                }
                if independent_mirror_pinned {
                    existing.independent_mirror_pinned = true;
                }
                if let RetentionPolicy::VerifiedUntil(prev) = existing.retention {
                    if retain_until > prev {
                        existing.retention = RetentionPolicy::VerifiedUntil(retain_until);
                    }
                }
            })
            .or_insert(PinnedBundle {
                hash,
                bytes,
                provenance,
                pinned_at_ts: now_ts,
                local_store_pinned: true,
                independent_mirror_pinned,
                retention: RetentionPolicy::VerifiedUntil(retain_until),
            });
        Ok(hash)
    }

    /// Escalate a bundle's retention policy to `DisputedBondLife` (§3.3).
    pub fn lock_for_dispute(&mut self, hash: BundleHash) -> Result<(), WatcherError> {
        let entry = self
            .bundles
            .get_mut(&hash)
            .ok_or(WatcherError::BundleNotFound(hash))?;
        entry.retention = RetentionPolicy::DisputedBondLife;
        Ok(())
    }

    /// Re-verify SHA-256 hash on every read (§3.3) — fails closed if storage was corrupted or tampered.
    pub fn read_verified(&self, hash: BundleHash) -> Result<&PinnedBundle, WatcherError> {
        let entry = self
            .bundles
            .get(&hash)
            .ok_or(WatcherError::BundleNotFound(hash))?;
        let actual = sha256(&entry.bytes);
        if actual != hash.0 {
            return Err(WatcherError::BundleHashMismatch {
                expected: hash.0,
                actual,
            });
        }
        Ok(entry)
    }

    /// Serve a verified pinned bundle to another watcher on request (§7.4 data sharing).
    pub fn serve_to_peer_watcher(&self, hash: BundleHash) -> Result<Vec<u8>, WatcherError> {
        Ok(self.read_verified(hash)?.bytes.clone())
    }

    /// Deliberate deletion honoring retention floors (§3.3: refuses premature or disputed deletion).
    pub fn delete_if_expired(&mut self, hash: BundleHash, now_ts: u64) -> Result<(), WatcherError> {
        let entry = self
            .bundles
            .get(&hash)
            .ok_or(WatcherError::BundleNotFound(hash))?;
        match entry.retention {
            RetentionPolicy::DisputedBondLife => Err(WatcherError::RetentionLockActive {
                hash,
                retain_until_ts: u64::MAX,
            }),
            RetentionPolicy::VerifiedUntil(until) if now_ts < until => {
                Err(WatcherError::RetentionLockActive {
                    hash,
                    retain_until_ts: until,
                })
            }
            RetentionPolicy::VerifiedUntil(_) => {
                self.bundles.remove(&hash);
                Ok(())
            }
        }
    }

    pub fn has_dual_store_redundancy(&self, hash: BundleHash) -> bool {
        self.bundles
            .get(&hash)
            .map(|b| b.local_store_pinned && b.independent_mirror_pinned)
            .unwrap_or(false)
    }

    pub fn count(&self) -> usize {
        self.bundles.len()
    }

    #[cfg(test)]
    pub(crate) fn corrupt_bytes_for_test(&mut self, hash: BundleHash) {
        if let Some(b) = self.bundles.get_mut(&hash) {
            if let Some(first) = b.bytes.first_mut() {
                *first ^= 0xFF;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tampered_bundle_storage_fails_closed_on_read() {
        let mut store = BundleStore::new();
        let bh = store
            .pin_bundle(
                b"honest-groth16-bundle".to_vec(),
                None,
                BundleProvenance::IndependentSource,
                100,
                500,
                true,
            )
            .unwrap();
        assert!(store.read_verified(bh).is_ok());
        store.corrupt_bytes_for_test(bh);
        assert!(matches!(
            store.read_verified(bh),
            Err(WatcherError::BundleHashMismatch { .. })
        ));
    }
}
