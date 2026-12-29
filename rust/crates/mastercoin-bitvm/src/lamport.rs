//! Lamport bit commitments for the 13-bit ADD claim.
//!
//! Each bit has two SHA-256 hashes. Revealing one preimage opens that bit.
//! Script verifies the same openings on Assert and on Disprove.

use mastercoin_wire::hash::{sha256, Sha256};

use crate::addclaim::CLAIM_BITS;
use crate::error::BitvmError;

pub const LAMPORT_BITS: usize = CLAIM_BITS;
pub const LAMPORT_PK_BYTES: usize = LAMPORT_BITS * 2 * 32;
pub const LAMPORT_SIG_BYTES: usize = LAMPORT_BITS * 32;

#[derive(Clone)]
pub struct LamportSecret {
    preimages: [[[u8; 32]; 2]; LAMPORT_BITS],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LamportPublic {
    pub hashes: [[[u8; 32]; 2]; LAMPORT_BITS],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LamportSignature {
    pub revealed: [[u8; 32]; LAMPORT_BITS],
}

impl LamportSecret {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut preimages = [[[0u8; 32]; 2]; LAMPORT_BITS];
        for bit in 0..LAMPORT_BITS {
            for side in 0..2 {
                let mut h = Sha256::new();
                h.update(b"Mastercoin:BitVM:Lamport:sk:v2");
                h.update(seed);
                h.update(&(bit as u16).to_be_bytes());
                h.update(&[side as u8]);
                preimages[bit][side] = h.finalize();
            }
        }
        Self { preimages }
    }

    pub fn public_key(&self) -> LamportPublic {
        let mut hashes = [[[0u8; 32]; 2]; LAMPORT_BITS];
        for bit in 0..LAMPORT_BITS {
            hashes[bit][0] = sha256(&self.preimages[bit][0]);
            hashes[bit][1] = sha256(&self.preimages[bit][1]);
        }
        LamportPublic { hashes }
    }

    pub fn sign_bits(&self, bits: &[usize; LAMPORT_BITS]) -> Result<LamportSignature, BitvmError> {
        let mut revealed = [[0u8; 32]; LAMPORT_BITS];
        for bit in 0..LAMPORT_BITS {
            let side = bits[bit];
            if side > 1 {
                return Err(BitvmError::InvalidInput("claim bit must be 0 or 1".into()));
            }
            revealed[bit] = self.preimages[bit][side];
        }
        Ok(LamportSignature { revealed })
    }
}

impl LamportPublic {
    pub fn verify_bits(&self, bits: &[usize; LAMPORT_BITS], sig: &LamportSignature) -> bool {
        for bit in 0..LAMPORT_BITS {
            let side = bits[bit];
            if side > 1 || sha256(&sig.revealed[bit]) != self.hashes[bit][side] {
                return false;
            }
        }
        true
    }
}

pub fn find_equivocation(
    pk: &LamportPublic,
    bits_a: &[usize; LAMPORT_BITS],
    sig_a: &LamportSignature,
    bits_b: &[usize; LAMPORT_BITS],
    sig_b: &LamportSignature,
) -> Option<usize> {
    if bits_a == bits_b {
        return None;
    }
    if !pk.verify_bits(bits_a, sig_a) || !pk.verify_bits(bits_b, sig_b) {
        return None;
    }
    (0..LAMPORT_BITS).find(|&bit| bits_a[bit] != bits_b[bit])
}
