//! The Distance Puzzle predicate, stated as mathematics (design doc
//! section 1.1) and — since sub-job 2 — implemented as pure integer
//! comparison over the secp256k1 scalar ring.
//!
//! Predicate: for digests (z0, z1), d = 2*(z0 - z1) mod q. Scalar s
//! "catches" d at half-width L iff d is within distance L of +s or of -s
//! on the cyclic group of order q, with the short difference t in
//! 1..=L (equivalently d - e*s lies in W_L = {-L..-1, 1..L} for some
//! sign e, distances measured on the cycle; t = 0 never catches).
//!
//! Clean-room note: this implementation was written from the predicate
//! definition above (published specification). No Espresso Systems
//! source was read, and in particular the solver table in `keygen.rs`
//! is an original sorted-neighbourhood search derived from this
//! predicate, not a translation of any existing solver.

use crate::u256::U256;

/// secp256k1 group order q, big-endian. Public constant of the curve.
pub const GROUP_ORDER_Q: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// A 256-bit scalar/digest value, big-endian, as carried through the
/// predicate.
pub type Scalar = [u8; 32];

/// One distance position's challenge: the pair of sighash digests the
/// script's paired CHECKSIGs see across an OP_CODESEPARATOR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestPair {
    pub z0: Scalar,
    pub z1: Scalar,
}

/// The h = 8 challenges of one candidate spend, chained from h+1 digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeSet {
    pub pairs: [DigestPair; crate::params::POSITIONS_H],
}

impl ChallengeSet {
    /// Build the 8 chained pairs (z0,z1), (z1,z2), ... from 9 digests.
    pub fn from_digests(digests: &[[u8; 32]; 9]) -> Self {
        let mut pairs = [DigestPair {
            z0: [0u8; 32],
            z1: [0u8; 32],
        }; crate::params::POSITIONS_H];
        for i in 0..crate::params::POSITIONS_H {
            pairs[i] = DigestPair {
                z0: digests[i],
                z1: digests[i + 1],
            };
        }
        ChallengeSet { pairs }
    }
}

/// Chained pairs for a variable prototype position count: digests
/// `z_0..z_h` (h+1 of them) yield pairs (z_i, z_{i+1}).
pub fn chained_pairs(digests: &[[u8; 32]]) -> Vec<DigestPair> {
    digests
        .windows(2)
        .map(|w| DigestPair { z0: w[0], z1: w[1] })
        .collect()
}

/// What a successful catch at one position yields: which pool entry, the
/// sign, and the short value t (1 <= t <= L) the script forces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Catch {
    /// 0-based pool index of the catching scalar.
    pub pool_index: usize,
    /// True if d was caught near +s, false if near -s.
    pub positive: bool,
    /// The short difference, as a scalar; must satisfy 1 <= t <= L.
    pub t: Scalar,
}

/// The challenge value `d = 2*(z0 - z1) mod q` for one position.
/// Digests are first reduced into `[0, q)`.
pub fn challenge_d(pair: &DigestPair) -> U256 {
    let z0 = U256::from_be_bytes(&pair.z0).reduce_mod_q();
    let z1 = U256::from_be_bytes(&pair.z1).reduce_mod_q();
    z0.sub_mod_q(z1).double_mod_q()
}

/// If `d` lies within cyclic distance `l` of `target` (both in
/// `[0, q)`), with short difference in `1..=l`, return that difference.
pub fn short_difference(d: U256, target: U256, l: U256) -> Option<U256> {
    let diff = d.sub_mod_q(target);
    if diff.is_zero() {
        return None; // W_L excludes 0: t must be at least 1.
    }
    if diff <= l {
        return Some(diff);
    }
    let wrap = U256::q().sub_wrapping(diff).0;
    if wrap <= l {
        return Some(wrap);
    }
    None
}

/// Test one scalar against one challenge value. Returns the catch
/// (sign + short t) without a pool index; callers that know the index
/// use [`catch_at`].
pub fn scalar_catches(d: U256, s: U256, l: U256) -> Option<(bool, U256)> {
    if let Some(t) = short_difference(d, s, l) {
        return Some((true, t));
    }
    if let Some(t) = short_difference(d, s.neg_mod_q(), l) {
        return Some((false, t));
    }
    None
}

/// Test pool entry `pool_index` (scalar bytes `s_be`) against `d`.
pub fn catch_at(pool_index: usize, s_be: &Scalar, d: U256, l: U256) -> Option<Catch> {
    let s = U256::from_be_bytes(s_be).reduce_mod_q();
    let (positive, t) = scalar_catches(d, s, l)?;
    Some(Catch {
        pool_index,
        positive,
        t: t.to_be_bytes(),
    })
}

/// Validate a claimed catch from first principles: pool scalar, sign,
/// and t must reproduce the predicate exactly, with `1 <= t <= L`.
/// This is the verifier's per-position check; it trusts nothing the
/// prover computed.
pub fn verify_catch(s_be: &Scalar, d: U256, l: U256, catch: &Catch) -> bool {
    let t = U256::from_be_bytes(&catch.t);
    if t.is_zero() || t > l {
        return false;
    }
    let s = U256::from_be_bytes(s_be).reduce_mod_q();
    let target = if catch.positive { s } else { s.neg_mod_q() };
    short_difference(d, target, l) == Some(t)
}

/// Checks whether the 2N acceptance intervals W_L +/- s_j are pairwise
/// disjoint in terms of total measure (necessary condition only):
/// 2 * N * 2L must not exceed q. Over a 256-bit ring with L ~ 2^242 this
/// is a real constraint key generation must respect via bucketed
/// sampling; `keygen::intervals_disjoint` asserts the full disjointness
/// on a sampled set itself. Exposed because parameter choice depends
/// on it.
pub fn intervals_fit(log2_l: f64, n: usize) -> bool {
    // total covered measure = 2 signs * N intervals * 2L points each
    let log2_covered = 1.0 + (n as f64).log2() + 1.0 + log2_l;
    log2_covered < 256.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::SecurityProfile;

    fn scalar(v: u64) -> Scalar {
        U256::from_u64(v).to_be_bytes()
    }

    #[test]
    fn published_profiles_intervals_fit() {
        for profile in [
            SecurityProfile::Bits80,
            SecurityProfile::Bits88,
            SecurityProfile::Bits95,
            SecurityProfile::Bits96,
        ] {
            let log2_l = 254.0 + profile.log2_p_per_position();
            assert!(intervals_fit(log2_l, crate::params::POOL_SIZE_N));
        }
        assert!(!intervals_fit(255.0, crate::params::POOL_SIZE_N));
    }

    #[test]
    fn group_order_is_the_secp256k1_constant() {
        assert_eq!(GROUP_ORDER_Q[31], 0x41);
        assert_eq!(GROUP_ORDER_Q[15], 0xfe);
    }

    #[test]
    fn planted_positive_catch_vector() {
        // Hand-computed vector (cross-checked with an independent
        // bignum): s = 1000, L = 100, z0 - z1 = 521, so
        // d = 2*521 = 1042 = s + 42 and t = 42 near +s.
        let pair = DigestPair {
            z0: scalar(600),
            z1: scalar(79),
        };
        let d = challenge_d(&pair);
        assert_eq!(d, U256::from_u64(1042));
        let catch = catch_at(3, &scalar(1000), d, U256::from_u64(100)).unwrap();
        assert_eq!(catch.pool_index, 3);
        assert!(catch.positive);
        assert_eq!(U256::from_be_bytes(&catch.t), U256::from_u64(42));
        assert!(verify_catch(&scalar(1000), d, U256::from_u64(100), &catch));
    }

    #[test]
    fn planted_negative_catch_vector_wraps() {
        // s = 1000, L = 100, d = -s - 7 (mod q): short distance 7 from
        // -s across the 0/q wrap. z0 below is (q-1007)/2 mod q with
        // z1 = 0, computed independently of this crate.
        let z0: Scalar = [
            0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46,
            0x68, 0x1b, 0x1e, 0xa9,
        ];
        let pair = DigestPair { z0, z1: scalar(0) };
        let d = challenge_d(&pair);
        let expect_d = U256::q().sub_wrapping(U256::from_u64(1007)).0;
        assert_eq!(d, expect_d);
        let catch = catch_at(0, &scalar(1000), d, U256::from_u64(100)).unwrap();
        assert!(!catch.positive);
        assert_eq!(U256::from_be_bytes(&catch.t), U256::from_u64(7));
        assert!(verify_catch(&scalar(1000), d, U256::from_u64(100), &catch));
    }

    #[test]
    fn misses_and_boundaries() {
        let l = U256::from_u64(100);
        let s = scalar(1000);
        // Exactly L away catches; L+1 does not; distance 0 does not.
        let at_l = U256::from_u64(1100);
        assert_eq!(
            scalar_catches(at_l, U256::from_u64(1000), l),
            Some((true, U256::from_u64(100)))
        );
        assert_eq!(catch_at(0, &s, U256::from_u64(1101), l), None);
        assert_eq!(catch_at(0, &s, U256::from_u64(1000), l), None);
        // Far away on the cycle: no catch at either sign.
        assert_eq!(catch_at(0, &s, U256::from_u64(5000), l), None);
        // Tampered t / sign must fail verification.
        let d = U256::from_u64(1042);
        let mut catch = catch_at(0, &s, d, l).unwrap();
        catch.t = scalar(41);
        assert!(!verify_catch(&s, d, l, &catch));
        let mut catch = catch_at(0, &s, d, l).unwrap();
        catch.positive = false;
        assert!(!verify_catch(&s, d, l, &catch));
        let mut catch = catch_at(0, &s, d, l).unwrap();
        catch.t = scalar(0);
        assert!(!verify_catch(&s, d, l, &catch));
        let mut catch = catch_at(0, &s, d, l).unwrap();
        catch.t = scalar(101); // t > L even though < q
        assert!(!verify_catch(&s, d, l, &catch));
    }

    #[test]
    fn chained_pairs_shape() {
        let digests: Vec<[u8; 32]> = (0..4u8).map(|i| [i; 32]).collect();
        let pairs = chained_pairs(&digests);
        assert_eq!(pairs.len(), 3);
        assert_eq!(pairs[1].z0, [1u8; 32]);
        assert_eq!(pairs[1].z1, [2u8; 32]);
        let nine = [[7u8; 32]; 9];
        assert_eq!(ChallengeSet::from_digests(&nine).pairs.len(), 8);
    }
}
