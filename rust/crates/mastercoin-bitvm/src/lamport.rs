//! Lamport one-time signatures over SHA-256 (BitVM1-style bit commitments).
//!
//! A public key is 256 pairs of 32-byte hashes (16,384 bytes). Signing reveals
//! one preimage per message bit. Reusing a key to sign two distinct messages
//! leaks both preimages of every differing bit. Equivocation is checked
//! off-chain by `find_equivocation`. No Script leaf verifies Lamport signatures.

use mastercoin_wire::hash::{sha256, Sha256};

use crate::error::BitvmError;

pub const LAMPORT_BITS: usize = 256;
pub const LAMPORT_PK_BYTES: usize = LAMPORT_BITS * 2 * 32;
pub const LAMPORT_SIG_BYTES: usize = LAMPORT_BITS * 32;

#[derive(Clone)]
pub struct LamportSecret {
    /// `sk[bit][0]` / `sk[bit][1]` preimages.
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
    /// Deterministic key from a 32-byte seed. Test/regtest only; production
    /// setup must use a CSPRNG and delete the seed after the public key is fixed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut preimages = [[[0u8; 32]; 2]; LAMPORT_BITS];
        for bit in 0..LAMPORT_BITS {
            for side in 0..2 {
                let mut h = Sha256::new();
                h.update(b"Mastercoin:BitVM:Lamport:sk:v1");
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

    pub fn sign(&self, msg: &[u8; 32]) -> LamportSignature {
        let mut revealed = [[0u8; 32]; LAMPORT_BITS];
        for bit in 0..LAMPORT_BITS {
            let b = message_bit(msg, bit);
            revealed[bit] = self.preimages[bit][b];
        }
        LamportSignature { revealed }
    }
}

impl LamportPublic {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LAMPORT_PK_BYTES);
        for bit in 0..LAMPORT_BITS {
            out.extend_from_slice(&self.hashes[bit][0]);
            out.extend_from_slice(&self.hashes[bit][1]);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BitvmError> {
        if bytes.len() != LAMPORT_PK_BYTES {
            return Err(BitvmError::InvalidInput(format!(
                "Lamport public key must be {LAMPORT_PK_BYTES} bytes, got {}",
                bytes.len()
            )));
        }
        let mut hashes = [[[0u8; 32]; 2]; LAMPORT_BITS];
        for bit in 0..LAMPORT_BITS {
            hashes[bit][0].copy_from_slice(&bytes[bit * 64..bit * 64 + 32]);
            hashes[bit][1].copy_from_slice(&bytes[bit * 64 + 32..bit * 64 + 64]);
        }
        Ok(Self { hashes })
    }

    pub fn verify(&self, msg: &[u8; 32], sig: &LamportSignature) -> bool {
        for bit in 0..LAMPORT_BITS {
            let b = message_bit(msg, bit);
            if sha256(&sig.revealed[bit]) != self.hashes[bit][b] {
                return false;
            }
        }
        true
    }
}

impl LamportSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LAMPORT_SIG_BYTES);
        for bit in 0..LAMPORT_BITS {
            out.extend_from_slice(&self.revealed[bit]);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BitvmError> {
        if bytes.len() != LAMPORT_SIG_BYTES {
            return Err(BitvmError::InvalidInput(format!(
                "Lamport signature must be {LAMPORT_SIG_BYTES} bytes, got {}",
                bytes.len()
            )));
        }
        let mut revealed = [[0u8; 32]; LAMPORT_BITS];
        for bit in 0..LAMPORT_BITS {
            revealed[bit].copy_from_slice(&bytes[bit * 32..(bit + 1) * 32]);
        }
        Ok(Self { revealed })
    }
}

/// Bit `i` of a 32-byte message: bit 0 is the high bit of byte 0.
pub fn message_bit(msg: &[u8; 32], i: usize) -> usize {
    let byte = msg[i / 8];
    let shift = 7 - (i % 8);
    ((byte >> shift) & 1) as usize
}

/// If two signatures under the same key open distinct messages, return a bit
/// index at which both preimages are known (equivocation).
pub fn find_equivocation(
    pk: &LamportPublic,
    msg_a: &[u8; 32],
    sig_a: &LamportSignature,
    msg_b: &[u8; 32],
    sig_b: &LamportSignature,
) -> Option<usize> {
    if msg_a == msg_b {
        return None;
    }
    if !pk.verify(msg_a, sig_a) || !pk.verify(msg_b, sig_b) {
        return None;
    }
    (0..LAMPORT_BITS).find(|&bit| message_bit(msg_a, bit) != message_bit(msg_b, bit))
}
