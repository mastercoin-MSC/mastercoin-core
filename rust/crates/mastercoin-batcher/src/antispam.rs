//! Zero-fee anti-spam primitives for off-chain Mastercoin sequencing:
//! 1. Domain-separated SHA-256 micro-PoW (Hashcash) so submitting a 0-satoshi
//!    transfer costs ~1–15 ms of client CPU and O(1) verification on the sequencer.
//! 2. Bounded sliding-window per-sender rate limiter (`MAX_TRACKED_SENDERS = 16_384`)
//!    so unauthenticated floods cannot exhaust memory or starve honest users.

use std::collections::{BTreeMap, VecDeque};

use mastercoin_wire::hash::sha256;

/// Domain tag for zero-fee transfer micro-PoW commitments.
pub const ZERO_FEE_POW_DOMAIN: &[u8] = b"MSC_ZERO_FEE_POW_V1";

/// Maximum permitted PoW difficulty bits (hard cap prevents DoS via misconfiguration).
pub const MAX_POW_DIFFICULTY_BITS: u8 = 28;

/// Maximum distinct sender tags tracked in memory before oldest-activity eviction.
pub const MAX_TRACKED_SENDERS: usize = 16_384;

/// Maximum byte length of a rate-limit key (the peer IP string at the HTTP
/// boundary; never an attacker-supplied JSON field such as `sender_tag`).
pub const MAX_SENDER_TAG_LEN: usize = 128;

/// Compute the 32-byte micro-PoW hash for `(network_tag, transfer_digest, nonce)`.
pub fn pow_hash(network_tag: u8, transfer_digest: &[u8; 32], nonce: u64) -> [u8; 32] {
    let mut pre = Vec::with_capacity(ZERO_FEE_POW_DOMAIN.len() + 1 + 32 + 8);
    pre.extend_from_slice(ZERO_FEE_POW_DOMAIN);
    pre.push(network_tag);
    pre.extend_from_slice(transfer_digest);
    pre.extend_from_slice(&nonce.to_le_bytes());
    sha256(&pre)
}

/// Count leading zero bits in a 32-byte digest.
pub fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for &b in digest {
        if b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    bits
}

/// Verify that `nonce` satisfies at least `difficulty_bits` leading zero bits.
pub fn verify_pow(
    network_tag: u8,
    transfer_digest: &[u8; 32],
    nonce: u64,
    difficulty_bits: u8,
) -> bool {
    if difficulty_bits == 0 {
        return true;
    }
    if difficulty_bits > MAX_POW_DIFFICULTY_BITS {
        return false;
    }
    let h = pow_hash(network_tag, transfer_digest, nonce);
    leading_zero_bits(&h) >= u32::from(difficulty_bits)
}

/// Solve a client-side micro-PoW nonce for a zero-fee transfer.
/// Returns `None` if `difficulty_bits > MAX_POW_DIFFICULTY_BITS` or `max_attempts` is exhausted.
pub fn solve_pow(
    network_tag: u8,
    transfer_digest: &[u8; 32],
    difficulty_bits: u8,
    max_attempts: u64,
) -> Option<u64> {
    if difficulty_bits == 0 {
        return Some(0);
    }
    if difficulty_bits > MAX_POW_DIFFICULTY_BITS {
        return None;
    }
    for nonce in 0..max_attempts {
        let h = pow_hash(network_tag, transfer_digest, nonce);
        if leading_zero_bits(&h) >= u32::from(difficulty_bits) {
            return Some(nonce);
        }
    }
    None
}

/// Bounded sliding-window per-sender rate limiter for zero-fee submissions.
#[derive(Clone, Debug)]
pub struct ZeroFeeRateLimiter {
    pub window_secs: u64,
    pub max_txs_per_window: usize,
    entries: BTreeMap<String, VecDeque<u64>>,
}

impl ZeroFeeRateLimiter {
    pub fn new(window_secs: u64, max_txs_per_window: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            max_txs_per_window: max_txs_per_window.max(1),
            entries: BTreeMap::new(),
        }
    }

    /// Check and record one zero-fee submission for `rate_limit_key` at `now_secs`.
    ///
    /// The key MUST be a server-observed identifier — at the HTTP boundary this
    /// is the peer IP from `stream.peer_addr()`. It must never be a value taken
    /// from the request body (e.g. a JSON `sender_tag`), or an attacker could
    /// mint a fresh key per request and bypass the limiter entirely.
    pub fn check_and_record(&mut self, rate_limit_key: &str, now_secs: u64) -> Result<usize, String> {
        let key = rate_limit_key.trim();
        if key.is_empty() || key.len() > MAX_SENDER_TAG_LEN {
            return Err(format!(
                "rate-limit key must be 1..={MAX_SENDER_TAG_LEN} bytes"
            ));
        }
        let cutoff = now_secs.saturating_sub(self.window_secs);

        // Evict stale senders if approaching the cap so memory stays strictly O(1).
        if !self.entries.contains_key(key) && self.entries.len() >= MAX_TRACKED_SENDERS {
            self.entries.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if front <= cutoff {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if self.entries.len() >= MAX_TRACKED_SENDERS {
                if let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(0))
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&oldest_key);
                }
            }
        }

        let q = self.entries.entry(key.to_string()).or_default();
        while let Some(&front) = q.front() {
            if front <= cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_txs_per_window {
            return Err(format!(
                "zero-fee rate limit exceeded ({} txs per {}s window)",
                self.max_txs_per_window, self.window_secs
            ));
        }
        q.push_back(now_secs);
        Ok(self.max_txs_per_window.saturating_sub(q.len()))
    }

    pub fn tracked_senders(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_solve_and_verify_roundtrip_and_tamper_reject() {
        let digest = sha256(b"zero-fee-transfer-1");
        let nonce = solve_pow(2, &digest, 10, 1_000_000).expect("solve 10-bit PoW");
        assert!(verify_pow(2, &digest, nonce, 10));
        // Wrong network tag fails
        assert!(!verify_pow(1, &digest, nonce, 10));
        // Tampered digest fails
        let mut bad = digest;
        bad[0] ^= 0x01;
        assert!(!verify_pow(2, &bad, nonce, 10));
        // Excessive difficulty cap fails closed
        assert!(!verify_pow(2, &digest, nonce, MAX_POW_DIFFICULTY_BITS + 1));
    }

    #[test]
    fn rate_limiter_enforces_window_and_recovers_after_expiry() {
        let mut rl = ZeroFeeRateLimiter::new(60, 2);
        assert_eq!(rl.check_and_record("203.0.113.7", 1000).unwrap(), 1);
        assert_eq!(rl.check_and_record("203.0.113.7", 1010).unwrap(), 0);
        assert!(rl.check_and_record("203.0.113.7", 1020).is_err());
        // A distinct peer IP has an independent budget in the same window.
        assert_eq!(rl.check_and_record("203.0.113.8", 1020).unwrap(), 1);
        // After 60s window passes, the first peer can submit again
        assert_eq!(rl.check_and_record("203.0.113.7", 1061).unwrap(), 0);
        assert_eq!(rl.check_and_record("203.0.113.7", 1071).unwrap(), 0);
    }
}
