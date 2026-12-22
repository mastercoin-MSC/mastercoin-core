//! BabyBear base field arithmetic (STARK-PRIVATE-TRANSFER-SPEC §1.1):
//! `p = 2^31 - 2^27 + 1 = 0x7800_0001`, two-adicity 27.
//!
//! Values are always held canonical (`< p`). `BabyBear::new` is for
//! small constants and limbs that are canonical by construction;
//! anything parsed from bytes goes through `from_canonical`, which
//! rejects `>= p` instead of reducing (the anti-aliasing rule).

use std::ops::{Add, Mul, Neg, Sub};

pub use mastercoin_ledger_core::BABY_BEAR_P as P;

/// A primitive root of `F_p^*` (order `p - 1 = 2^27 * 3 * 5`).
/// Used to derive every roots-of-unity domain in this crate.
pub const GENERATOR: u32 = 31;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BabyBear(u32);

impl BabyBear {
    pub const ZERO: BabyBear = BabyBear(0);
    pub const ONE: BabyBear = BabyBear(1);

    /// Build from a value that must already be canonical (`< P`).
    /// Panics in debug builds otherwise; release callers only pass
    /// small constants, validated limbs, or masked hash words that
    /// were range-checked at the call site.
    pub fn new(v: u32) -> BabyBear {
        debug_assert!(v < P, "non-canonical BabyBear value {v}");
        BabyBear(if v < P { v } else { v % P })
    }

    /// Strict parse: `None` for any word `>= P` (never reduced).
    pub fn from_canonical(v: u32) -> Option<BabyBear> {
        if v < P {
            Some(BabyBear(v))
        } else {
            None
        }
    }

    pub fn value(self) -> u32 {
        self.0
    }

    pub fn is_zero(self) -> bool {
        self.0 == 0
    }

    pub fn pow(self, mut e: u64) -> BabyBear {
        let mut base = self.0 as u64;
        let mut acc: u64 = 1;
        let m = P as u64;
        while e > 0 {
            if e & 1 == 1 {
                acc = acc * base % m;
            }
            base = base * base % m;
            e >>= 1;
        }
        BabyBear(acc as u32)
    }

    /// Multiplicative inverse (Fermat). Zero has no inverse; internal
    /// callers only invert values that are nonzero by construction
    /// (domain points off the trace subgroup, nonzero denominators).
    pub fn inv(self) -> BabyBear {
        debug_assert!(!self.is_zero(), "inverse of zero");
        self.pow((P - 2) as u64)
    }

    /// Big-endian wire word, matching the `StarkDigest` convention.
    pub fn to_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }

    /// A primitive `n`-th root of unity (`n` a power of two, `<= 2^27`).
    pub fn primitive_root_of_unity(n: usize) -> BabyBear {
        debug_assert!(n.is_power_of_two() && n >= 1 && (n as u64) <= (1 << 27));
        if n == 1 {
            return BabyBear::ONE;
        }
        BabyBear(GENERATOR).pow(((P - 1) as u64) / (n as u64))
    }

    /// The subgroup of order `n` as `[1, w, w^2, ..., w^(n-1)]`.
    pub fn subgroup(n: usize) -> Vec<BabyBear> {
        let w = Self::primitive_root_of_unity(n);
        let mut out = Vec::with_capacity(n);
        let mut cur = BabyBear::ONE;
        for _ in 0..n {
            out.push(cur);
            cur = cur * w;
        }
        out
    }
}

impl Add for BabyBear {
    type Output = BabyBear;
    fn add(self, rhs: BabyBear) -> BabyBear {
        let s = self.0 as u64 + rhs.0 as u64;
        BabyBear((s % (P as u64)) as u32)
    }
}

impl Sub for BabyBear {
    type Output = BabyBear;
    fn sub(self, rhs: BabyBear) -> BabyBear {
        if self.0 >= rhs.0 {
            BabyBear(self.0 - rhs.0)
        } else {
            BabyBear(P - (rhs.0 - self.0))
        }
    }
}

impl Mul for BabyBear {
    type Output = BabyBear;
    fn mul(self, rhs: BabyBear) -> BabyBear {
        BabyBear(((self.0 as u64 * rhs.0 as u64) % (P as u64)) as u32)
    }
}

impl Neg for BabyBear {
    type Output = BabyBear;
    fn neg(self) -> BabyBear {
        if self.0 == 0 {
            BabyBear::ZERO
        } else {
            BabyBear(P - self.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_laws_and_roots() {
        let a = BabyBear::new(123_456_789);
        let b = BabyBear::new(P - 1);
        assert_eq!((a + b) - b, a);
        assert_eq!(a * a.inv(), BabyBear::ONE);
        assert_eq!(-BabyBear::ONE, BabyBear::new(P - 1));
        assert_eq!(BabyBear::new(2).pow(10), BabyBear::new(1024));
        // x^7 is a permutation because gcd(7, p-1) = 1 (spec S-box).
        assert_eq!(BabyBear(GENERATOR).pow((P - 1) as u64), BabyBear::ONE);
        for q in [2u64, 3, 5] {
            assert_ne!(BabyBear(GENERATOR).pow(((P - 1) as u64) / q), BabyBear::ONE);
        }
        let h = BabyBear::subgroup(64);
        assert_eq!(h.len(), 64);
        assert_eq!(h[32], -BabyBear::ONE);
        assert!(BabyBear::from_canonical(P).is_none());
        assert!(BabyBear::from_canonical(P - 1).is_some());
    }
}
