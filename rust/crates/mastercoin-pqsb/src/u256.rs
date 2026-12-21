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

    /// `(q - 1) / 2`: the BIP 62 low-S upper bound on ECDSA signature scalars.
    pub fn half_q() -> Self {
        Self::q().shr(1)
    }

    /// Test bit `i` (`0 <= i < 256`, little-endian bit numbering).
    pub fn bit(self, i: usize) -> bool {
        assert!(i < 256, "bit index out of range");
        ((self.0[i / 64] >> (i % 64)) & 1) == 1
    }

    /// `(self * rhs) mod q` via textbook double-and-add. Used once per
    /// position during post-grind ECDSA witness key assembly (`A_l`, `B_l`),
    /// never inside the pure-integer grind loop.
    pub fn mul_mod_q(self, rhs: U256) -> Self {
        let mut res = Self::ZERO;
        let mut base = self.reduce_mod_q();
        let mult = rhs.reduce_mod_q();
        for i in 0..256 {
            if mult.bit(i) {
                res = res.add_mod_q(base);
            }
            base = base.double_mod_q();
        }
        res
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
        // bignum (Python) when this test was written:
        //   q>>12 = 0x000fffff...ffebaaedce6af48a03bbfd25e8cd0364 (30.5 bytes -> byte[0]=0x00, byte[1]=0x0f)
        //   q>>14 = 0x0003ffff...fffaeabb739abd2280eeff497a3340d9 (30.25 bytes -> byte[0]=0x00, byte[1]=0x03)
        let l12 = U256::q().shr(12).to_be_bytes();
        assert_eq!(l12[0], 0x00);
        assert_eq!(l12[1], 0x0f);
        assert_eq!(l12[2], 0xff);
        assert_eq!(l12[31], 0x64);
        let l14 = U256::q().shr(14).to_be_bytes();
        assert_eq!(l14[0], 0x00);
        assert_eq!(l14[1], 0x03);
        assert_eq!(l14[2], 0xff);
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
}
