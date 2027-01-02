//! Per-instance randomness, `std`-only and `unsafe`-free.
//!
//! On Unix this reads `/dev/urandom` directly. `forbid(unsafe_code)`
//! rules out calling `BCryptGenRandom` on Windows without an external
//! crate, so there (and as a belt-and-braces mixer everywhere) the seed
//! also folds in `std`'s OS-seeded `RandomState` hashes, wall-clock
//! nanoseconds, pid and a process-wide counter, expanded with SHA-256
//! in counter mode. This is a benchmark harness, not a custody RNG;
//! the construction under test (fresh random global offset per garbling
//! instance, never a fixed/public delta) is what matters here.

use crate::sha256::sha256;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
#[cfg(unix)]
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn os_bytes(buf: &mut [u8]) -> bool {
    #[cfg(unix)]
    {
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            return f.read_exact(buf).is_ok();
        }
        false
    }
    #[cfg(not(unix))]
    {
        let _ = buf;
        false
    }
}

pub struct Drbg {
    seed: [u8; 32],
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl Drbg {
    pub fn new_seeded() -> Self {
        let mut material = Vec::with_capacity(128);
        let mut os = [0u8; 32];
        if os_bytes(&mut os) {
            material.extend_from_slice(&os);
        }
        for i in 0..4u64 {
            let state = RandomState::new();
            let mut h = state.build_hasher();
            h.write_u64(i ^ 0x9e37_79b9_7f4a_7c15);
            material.extend_from_slice(&h.finish().to_le_bytes());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        material.extend_from_slice(&now.to_le_bytes());
        material.extend_from_slice(&std::process::id().to_le_bytes());
        material.extend_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        Self::from_seed(sha256(&material))
    }

    /// Deterministic DRBG for tests that need a reproducible stream.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Drbg { seed, counter: 0, block: [0; 32], used: 32 }
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for byte in out.iter_mut() {
            if self.used == 32 {
                let mut inp = Vec::with_capacity(40);
                inp.extend_from_slice(&self.seed);
                inp.extend_from_slice(&self.counter.to_le_bytes());
                self.block = sha256(&inp);
                self.counter += 1;
                self.used = 0;
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
    }

    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        self.fill(&mut b);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_instances_distinct_streams() {
        let a: [u8; 32] = Drbg::new_seeded().bytes();
        let b: [u8; 32] = Drbg::new_seeded().bytes();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }
}
