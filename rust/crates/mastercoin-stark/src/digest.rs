//! Canonical `StarkDigest` (`[BabyBear; 8]` as `[u32; 8]`) and the
//! 16-bit limb decomposition (STARK-PRIVATE-TRANSFER-SPEC §1.1).
//!
//! Anti-aliasing rule: deserializing bytes rejects any word
//! `>= BABY_BEAR_P` with `NonCanonicalFieldEncoding`; nothing in this
//! module ever reduces mod `p` implicitly.

use mastercoin_ledger_core::{LedgerError, BABY_BEAR_P};

/// One digest: 8 canonical BabyBear words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StarkDigest(pub [u32; 8]);

impl StarkDigest {
    pub fn zero() -> Self {
        StarkDigest([0; 8])
    }

    /// Build from words, rejecting any word `>= BABY_BEAR_P`.
    pub fn from_words(words: [u32; 8]) -> Result<Self, LedgerError> {
        for w in words {
            if w >= BABY_BEAR_P {
                return Err(LedgerError::NonCanonicalFieldEncoding);
            }
        }
        Ok(StarkDigest(words))
    }

    /// Deserialize the wire form (8 big-endian `u32` words).
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, LedgerError> {
        let mut words = [0u32; 8];
        for i in 0..8 {
            words[i] = u32::from_be_bytes([
                bytes[i * 4],
                bytes[i * 4 + 1],
                bytes[i * 4 + 2],
                bytes[i * 4 + 3],
            ]);
        }
        Self::from_words(words)
    }

    /// Serialize to the wire form. Always canonical by construction.
    pub fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, w) in self.0.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

/// `u32` as 2 big-endian `u16` limbs `[hi, lo]` (held in `u32` field
/// elements), each in `[0, 2^16)` (§1.1).
pub fn split_u32_be(value: u32) -> [u32; 2] {
    [(value >> 16) & 0xFFFF, value & 0xFFFF]
}

/// `u64` as 4 big-endian `u16` limbs `[amt_3, amt_2, amt_1, amt_0]`
/// (§1.1), so `value = sum limb[3-k] * 2^(16k)`.
pub fn split_u64_be(value: u64) -> [u32; 4] {
    [
        ((value >> 48) & 0xFFFF) as u32,
        ((value >> 32) & 0xFFFF) as u32,
        ((value >> 16) & 0xFFFF) as u32,
        (value & 0xFFFF) as u32,
    ]
}

fn check_limbs(limbs: &[u32]) -> Result<(), LedgerError> {
    for limb in limbs {
        if *limb > 0xFFFF {
            return Err(LedgerError::NonCanonicalFieldEncoding);
        }
    }
    Ok(())
}

/// Inverse of `split_u32_be`; rejects out-of-range limbs instead of
/// truncating them.
pub fn join_u32_be(limbs: &[u32; 2]) -> Result<u32, LedgerError> {
    check_limbs(limbs)?;
    Ok((limbs[0] << 16) | limbs[1])
}

/// Inverse of `split_u64_be`; rejects out-of-range limbs instead of
/// truncating them (no mod-`p` or `u64` wrap is ever applied).
pub fn join_u64_be(limbs: &[u32; 4]) -> Result<u64, LedgerError> {
    check_limbs(limbs)?;
    Ok((u64::from(limbs[0]) << 48)
        | (u64::from(limbs[1]) << 32)
        | (u64::from(limbs[2]) << 16)
        | u64::from(limbs[3]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_roundtrip_and_alias_refused() {
        let d = StarkDigest::from_words([1, 2, 3, 4, 5, 6, 7, BABY_BEAR_P - 1]).expect("canonical");
        assert_eq!(StarkDigest::from_bytes(&d.to_bytes()).expect("decode"), d);
        // nf + p in one word: distinct bytes, congruent mod p. Refused.
        let mut aliased = d.to_bytes();
        let w = BABY_BEAR_P + 1;
        aliased[0..4].copy_from_slice(&w.to_be_bytes());
        assert!(matches!(
            StarkDigest::from_bytes(&aliased),
            Err(LedgerError::NonCanonicalFieldEncoding)
        ));
        let mut at_p = d.to_bytes();
        at_p[0..4].copy_from_slice(&BABY_BEAR_P.to_be_bytes());
        assert!(matches!(
            StarkDigest::from_bytes(&at_p),
            Err(LedgerError::NonCanonicalFieldEncoding)
        ));
    }

    #[test]
    fn limb_roundtrips_at_boundaries() {
        for v in [0u32, 1, 0xFFFF, 0x1_0000, 0x4D53_4302, u32::MAX] {
            assert_eq!(join_u32_be(&split_u32_be(v)).expect("join"), v);
        }
        for v in [0u64, 1, 0xFFFF, 1 << 32, u64::MAX - 1, u64::MAX] {
            assert_eq!(join_u64_be(&split_u64_be(v)).expect("join"), v);
        }
        assert_eq!(split_u64_be(0x0001_0002_0003_0004), [1, 2, 3, 4]);
        // A limb of 2^16 must refuse, never truncate to 0.
        assert!(matches!(
            join_u64_be(&[0, 0, 0, 0x1_0000]),
            Err(LedgerError::NonCanonicalFieldEncoding)
        ));
    }
}
