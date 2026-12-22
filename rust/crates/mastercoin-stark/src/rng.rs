//! Deterministic SHA-256 counter-mode DRBG for hiding salts and
//! rehearsal/test witness generation.
//!
//! The seed is supplied explicitly by the caller: production wallet
//! code must seed from the OS CSPRNG; the prover API takes the seed
//! as a parameter precisely so this `std`-only crate never pretends
//! to have entropy of its own. Distinct seeds give distinct hiding
//! salts, which is what makes two proofs of the same witness differ
//! byte-for-byte (spec attack #13).

use crate::digest::StarkDigest;
use crate::field::{BabyBear, P};
use crate::sha256::sha256;

pub struct StarkRng {
    seed: [u8; 32],
    counter: u64,
    pool: [u8; 32],
    pos: usize,
}

impl StarkRng {
    pub fn new(seed: [u8; 32]) -> StarkRng {
        StarkRng { seed, counter: 0, pool: [0u8; 32], pos: 32 }
    }

    fn refill(&mut self) {
        let mut input = Vec::with_capacity(19 + 32 + 8);
        input.extend_from_slice(b"MCL1-STARK-v1/rng");
        input.extend_from_slice(&self.seed);
        input.extend_from_slice(&self.counter.to_be_bytes());
        self.counter += 1;
        self.pool = sha256(&input);
        self.pos = 0;
    }

    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        for byte in out.iter_mut() {
            if self.pos == 32 {
                self.refill();
            }
            *byte = self.pool[self.pos];
            self.pos += 1;
        }
    }

    pub fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_be_bytes(b)
    }

    /// Uniform field element by rejection sampling 31-bit words.
    pub fn next_field(&mut self) -> BabyBear {
        loop {
            let v = self.next_u32() & 0x7fff_ffff;
            if v < P {
                return BabyBear::new(v);
            }
        }
    }

    pub fn next_digest(&mut self) -> StarkDigest {
        let mut words = [0u32; 8];
        for w in words.iter_mut() {
            *w = self.next_field().value();
        }
        StarkDigest(words)
    }

    pub fn next_salt16(&mut self) -> [u8; 16] {
        let mut out = [0u8; 16];
        self.fill_bytes(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rng_is_deterministic_per_seed() {
        let mut a = StarkRng::new([1u8; 32]);
        let mut b = StarkRng::new([1u8; 32]);
        let mut c = StarkRng::new([2u8; 32]);
        assert_eq!(a.next_digest(), b.next_digest());
        assert_ne!(a.next_digest(), c.next_digest());
        for _ in 0..100 {
            assert!(a.next_field().value() < P);
        }
    }
}
