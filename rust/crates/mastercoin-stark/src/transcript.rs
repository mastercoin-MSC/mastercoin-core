//! Fiat-Shamir transcript over SHA-256 (spec §2.3: the challenger is
//! serializing SHA-256). Every absorb is labeled and length-prefixed
//! so distinct protocol messages can never alias; every squeeze
//! ratchets the state. Prover and verifier replay the identical
//! sequence in `prover`/`verifier`.

use crate::field::{BabyBear, P};
use crate::sha256::sha256;

pub struct Transcript {
    state: [u8; 32],
}

impl Transcript {
    pub fn new() -> Transcript {
        Transcript { state: sha256(b"MCL1-STARK-v1/transcript") }
    }

    pub fn state(&self) -> &[u8; 32] {
        &self.state
    }

    pub fn absorb(&mut self, label: &str, data: &[u8]) {
        let mut input = Vec::with_capacity(32 + 8 + label.len() + 8 + data.len());
        input.extend_from_slice(&self.state);
        input.extend_from_slice(&(label.len() as u64).to_be_bytes());
        input.extend_from_slice(label.as_bytes());
        input.extend_from_slice(&(data.len() as u64).to_be_bytes());
        input.extend_from_slice(data);
        self.state = sha256(&input);
    }

    pub fn absorb_fields(&mut self, label: &str, fields: &[BabyBear]) {
        let mut data = Vec::with_capacity(fields.len() * 4);
        for f in fields {
            data.extend_from_slice(&f.to_bytes());
        }
        self.absorb(label, &data);
    }

    fn squeeze_u32(&mut self) -> u32 {
        let mut input = Vec::with_capacity(32 + 8);
        input.extend_from_slice(&self.state);
        input.extend_from_slice(b"/squeeze");
        self.state = sha256(&input);
        u32::from_be_bytes([self.state[0], self.state[1], self.state[2], self.state[3]])
    }

    /// Uniform field challenge by rejection sampling 31-bit words.
    pub fn challenge_field(&mut self) -> BabyBear {
        loop {
            let v = self.squeeze_u32() & 0x7fff_ffff;
            if v < P {
                return BabyBear::new(v);
            }
        }
    }

    /// Uniform index into a domain of size 2048 (power of two, so the
    /// mask is exact).
    pub fn challenge_index_2048(&mut self) -> usize {
        (self.squeeze_u32() & 2047) as usize
    }
}

impl Default for Transcript {
    fn default() -> Transcript {
        Transcript::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_is_replayable_and_label_separated() {
        let mut a = Transcript::new();
        let mut b = Transcript::new();
        a.absorb("x", b"data");
        b.absorb("x", b"data");
        assert_eq!(a.challenge_field(), b.challenge_field());
        let mut c = Transcript::new();
        c.absorb("y", b"data");
        let mut a2 = Transcript::new();
        a2.absorb("x", b"data");
        assert_ne!(a2.challenge_field(), c.challenge_field());
        for _ in 0..50 {
            assert!(a.challenge_field().value() < P);
            assert!(a.challenge_index_2048() < 2048);
        }
    }
}
