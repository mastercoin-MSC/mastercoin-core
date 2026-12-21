//! Minimal 256-bit unsigned arithmetic modulo the secp256k1 group
//! order `q`, written from scratch for this crate (std-only, MIT).
//!
//! Only the operations the Distance Puzzle predicate needs exist here:
//! comparison, addition/subtraction modulo `q`, negation, doubling,
//! digest reduction, and right shift (for deriving the half-width `L`
//! from a security profile). There is no general multiplication: the
//! pure-hash prover's inner loop is integer comparison only, which is
//! the point of the construction (design doc section 1.1).
//!
//! Clean-room note: this is textbook multi-limb arithmetic over
//! `[u64; 4]`, written for Mastercoin. It is not derived from any
//! Espresso Systems source (none was read; see crate-level provenance).

use std::cmp::Ordering;

use crate::distance::GROUP_ORDER_Q;

/// A 256-bit unsigned integer, little-endian limbs (`limbs[0]` least
/// significant).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0, 0, 0, 0]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);

    pub fn from_u64(v: u64) -> Self {
        U256([v, 0, 0, 0])
    }

    /// The secp256k1 group order `q`.
    pub fn q() -> Self {
        Self::from_be_bytes(&GROUP_ORDER_Q)
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            // limb i (from the top) occupies bytes [8i, 8i+8).
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
            limbs[3 - i] = u64::from_be_bytes(buf);
        }
        U256(limbs)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.0[3 - i].to_be_bytes());
        }
        out
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    /// `2^k` for `k < 256`.
    pub fn pow2(k: usize) -> Self {
        assert!(k < 256, "pow2 exponent out of range");
        let mut limbs = [0u64; 4];
        limbs[k / 64] = 1u64 << (k % 64);
        U256(limbs)
    }

    /// Wrapping addition modulo 2^256; returns (value, carry_out).
    pub fn add_wrapping(self, rhs: U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (U256(out), carry != 0)
    }

    /// Wrapping subtraction modulo 2^256; returns (value, borrow_out).
    pub fn sub_wrapping(self, rhs: U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = (b1 || b2) as u64;
        }
        (U256(out), borrow != 0)
    }

    /// Logical right shift by `k` bits (`k < 256`).
    pub fn shr(self, k: usize) -> Self {
        assert!(k < 256, "shift out of range");
        if k == 0 {
            return self;
        }
        let limb_shift = k / 64;
        let bit_shift = k % 64;
        let mut out = [0u64; 4];
        for i in 0..4 {
            let src = i + limb_shift;
            if src >= 4 {
                break;
            }
            let mut v = self.0[src] >> bit_shift;
            if bit_shift != 0 && src + 1 < 4 {
                v |= self.0[src + 1] << (64 - bit_shift);
            }
            out[i] = v;
        }
        U256(out)
    }

    /// Reduce a 256-bit digest into `[0, q)`. A digest is `< 2^256 < 2q`
    /// (because `q > 2^255`), so one conditional subtraction suffices.
    pub fn reduce_mod_q(self) -> Self {
        let q = Self::q();
        if self >= q {
            self.sub_wrapping(q).0
        } else {
            self
        }
    }

    /// `(self + rhs) mod q`; both inputs must already be in `[0, q)`.
    pub fn add_mod_q(self, rhs: U256) -> Self {
        let q = Self::q();
        let (sum, carry) = self.add_wrapping(rhs);
        // True sum is < 2q. If it carried past 2^256 or reached q,
        // subtracting q (wrapping) yields the representative in [0, q).
        if carry || sum >= q {
            sum.sub_wrapping(q).0
        } else {
            sum
        }
    }

    /// `(self - rhs) mod q`; both inputs must already be in `[0, q)`.
    pub fn sub_mod_q(self, rhs: U256) -> Self {
        if self >= rhs {
            self.sub_wrapping(rhs).0
        } else {
            // self - rhs + q, computed as wrapping (self - rhs) + q.
            self.sub_wrapping(rhs).0.add_wrapping(Self::q()).0
        }
    }

    /// `(-self) mod q`; input must be in `[0, q)`.
    pub fn neg_mod_q(self) -> Self {
        if self.is_zero() {
            self
        } else {
            Self::q().sub_wrapping(self).0
        }
    }

    /// `(2 * self) mod q`; input must be in `[0, q)`.
    pub fn double_mod_q(self) -> Self {
        self.add_mod_q(self)
    }

    /// Bit `i` of the integer (`i < 256`, 0 = least significant).
    pub fn bit(self, i: usize) -> bool {
        debug_assert!(i < 256);
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }

    /// `(self * rhs) mod q` by double-and-add over `rhs`; both inputs
    /// must be in `[0, q)`. No 512-bit intermediate is needed: the
    /// Sigma key derivation (see `sigma.rs`) does a few dozen such
    /// products per spend, never in the grind loop.
    pub fn mul_mod_q(self, rhs: U256) -> Self {
        let mut acc = U256::ZERO;
        let mut cur = self;
        for i in 0..256 {
            if rhs.bit(i) {
                acc = acc.add_mod_q(cur);
            }
            if i != 255 {
                cur = cur.double_mod_q();
            }
        }
        acc
    }

    /// `(self ^ e) mod q` by square-and-multiply; `self` in `[0, q)`.
    pub fn pow_mod_q(self, e: U256) -> Self {
        let mut acc = U256::ONE;
        let mut cur = self;
        for i in 0..256 {
            if e.bit(i) {
                acc = acc.mul_mod_q(cur);
            }
            if i != 255 {
                cur = cur.mul_mod_q(cur);
            }
        }
        acc
    }

    /// Modular inverse mod q via Fermat's little theorem
    /// (`self^(q-2)`); input must be in `[1, q)`. Zero has no inverse
    /// and is rejected by the caller-visible debug assertion path —
    /// use [`U256::inv_mod_q_checked`] where zero is possible.
    pub fn inv_mod_q(self) -> Self {
        debug_assert!(!self.is_zero(), "zero has no inverse mod q");
        let q_minus_2 = Self::q().sub_wrapping(U256::from_u64(2)).0;
        self.pow_mod_q(q_minus_2)
    }

    /// Checked inverse: `None` for zero (or any input outside
    /// `[1, q)`).
    pub fn inv_mod_q_checked(self) -> Option<Self> {
        if self.is_zero() || self >= Self::q() {
            None
        } else {
            Some(self.inv_mod_q())
        }
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn be(v: U256) -> [u8; 32] {
        v.to_be_bytes()
    }

    #[test]
    fn roundtrip_be_bytes() {
        assert_eq!(be(U256::q()), GROUP_ORDER_Q);
        assert_eq!(U256::from_be_bytes(&GROUP_ORDER_Q), U256::q());
        assert_eq!(be(U256::from_u64(521))[30..], [0x02, 0x09]);
        assert_eq!(be(U256::pow2(248))[0], 0x01);
        assert!(be(U256::pow2(248))[1..].iter().all(|&b| b == 0));
    }

    #[test]
    fn ordering_and_shifts() {
        assert!(U256::from_u64(2) > U256::from_u64(1));
        assert!(U256::pow2(255) > U256::pow2(254));
        // q >> 12 and q >> 14 cross-checked against an independent
        // bignum (Python): in the full 32-byte big-endian array,
        //   q>>12 = 000f ffff...ffeb aaed...0364  (so [1]=0x0f, [3]=0xff)
        //   q>>14 = 0003 ffff...fffa eabb...40d9  (so [1]=0x03)
        // (Earlier assertions indexed a trimmed representation and
        // failed against the correct `shr`; indices fixed, values
        // reverified against Python's bignum.)
        let l12 = U256::q().shr(12).to_be_bytes();
        assert_eq!(l12[0], 0x00);
        assert_eq!(l12[1], 0x0f);
        assert_eq!(l12[3], 0xff);
        assert_eq!(l12[31], 0x64);
        let l14 = U256::q().shr(14).to_be_bytes();
        assert_eq!(l14[0], 0x00);
        assert_eq!(l14[1], 0x03);
        assert_eq!(l14[31], 0xd9);
        assert_eq!(U256::pow2(200).shr(200), U256::ONE);
        assert_eq!(U256::pow2(200).shr(0), U256::pow2(200));
    }

    #[test]
    fn modular_arithmetic_edges() {
        let q = U256::q();
        let qm1 = q.sub_wrapping(U256::ONE).0;
        // (q-1) + 1 == 0, (q-1) + (q-1) == q-2, 0 - 1 == q-1.
        assert_eq!(qm1.add_mod_q(U256::ONE), U256::ZERO);
        assert_eq!(
            qm1.add_mod_q(qm1),
            q.sub_wrapping(U256::from_u64(2)).0
        );
        assert_eq!(U256::ZERO.sub_mod_q(U256::ONE), qm1);
        assert_eq!(U256::from_u64(7).sub_mod_q(U256::from_u64(7)), U256::ZERO);
        assert_eq!(U256::ONE.neg_mod_q(), qm1);
        assert_eq!(U256::ZERO.neg_mod_q(), U256::ZERO);
        // 2*(q-1) mod q == q-2 (carry past 2^256 path).
        assert_eq!(qm1.double_mod_q(), q.sub_wrapping(U256::from_u64(2)).0);
        // Digest reduction: 2^256-1 (>= q) reduces by one subtraction.
        let max = U256([u64::MAX; 4]);
        assert_eq!(max.reduce_mod_q(), max.sub_wrapping(q).0);
        assert_eq!(U256::from_u64(5).reduce_mod_q(), U256::from_u64(5));
    }

    #[test]
    fn mul_and_inv_mod_q_against_independent_bignum() {
        // Vectors computed with Python's bignum (independent oracle):
        //   a = 0x0102...20 (bytes 1..=32), b = 0x201f...01
        //   a*b mod q = 0xfcedad88...0517f18, a^-1 mod q = 0x778bccb9...755191
        fn from_hex(s: &str) -> U256 {
            let mut bytes = [0u8; 32];
            for i in 0..32 {
                bytes[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
            }
            U256::from_be_bytes(&bytes)
        }
        let mut ab = [0u8; 32];
        let mut bb = [0u8; 32];
        for i in 0..32 {
            ab[i] = (i + 1) as u8;
            bb[i] = (32 - i) as u8;
        }
        let a = U256::from_be_bytes(&ab);
        let b = U256::from_be_bytes(&bb);
        assert_eq!(
            a.mul_mod_q(b),
            from_hex("fcedad8818f461c151faf3b8ed0b99e78d6bffc1ca02c13c8840e125e0517f18")
        );
        assert_eq!(
            a.inv_mod_q(),
            from_hex("778bccb9e6a24c5053c062837abc188e2971b071784e4534a518cf6e6a755191")
        );
        assert_eq!(a.mul_mod_q(a.inv_mod_q()), U256::ONE);
        // Identities and edges.
        let qm1 = U256::q().sub_wrapping(U256::ONE).0;
        assert_eq!(qm1.mul_mod_q(qm1), U256::ONE); // (-1)*(-1)
        assert_eq!(a.mul_mod_q(U256::ZERO), U256::ZERO);
        assert_eq!(a.mul_mod_q(U256::ONE), a);
        assert_eq!(U256::ONE.inv_mod_q(), U256::ONE);
        assert_eq!(U256::ZERO.inv_mod_q_checked(), None);
        assert_eq!(U256::q().inv_mod_q_checked(), None);
        // 2^-1 mod q is (q+1)/2 -- the kappa of the distance puzzle.
        let two_inv = U256::from_u64(2).inv_mod_q();
        assert_eq!(
            two_inv,
            U256::q().shr(1).add_wrapping(U256::ONE).0,
            "kappa = (q+1)/2"
        );
    }
}
