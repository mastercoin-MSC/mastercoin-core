//! Secret scalar pool generation and the prover's sorted solver table.
//!
//! Clean-room provenance for the solver (Gate 3): the published
//! specification states that the signer "holds all N scalars sorted, so
//! one binary search per challenge tests all N at once" (design doc
//! section 1.1, summarizing the Delving Bitcoin post and paper). The
//! table below is an original implementation of that one published
//! sentence plus the predicate in `distance.rs`: sort the 2N signed
//! targets (+s_j and -s_j), binary-search the neighbourhood of each
//! challenge value d, and test the few neighbours with the predicate.
//! No Espresso Systems source — solver, table layout, or search loop —
//! was read or consulted; if a behaviour were knowable only from that
//! source the rule is to stop and report, which did not arise here
//! because the predicate fully determines correctness.
//!
//! Prototype opening format: in the full construction each pool entry
//! opens to an encoded ECDSA value Sigma_j = (r, s_j) for the fixed
//! point R = 2^-1 * G, and the lock commits to HASH160(Sigma_j). This
//! pure-hash prototype opens each entry to the 32-byte big-endian
//! scalar itself and commits to HASH160(scalar). That keeps keygen,
//! grind, prove, and verify free of elliptic-curve arithmetic (the
//! "pure-hash" scope of sub-job 2); the Sigma encoding and the
//! CHECKSIG distance blocks that consume it remain the regtest/Gate 1
//! line of work and are not claimed here (see the milestone doc).

use mastercoin_wire::hash::{hash160, sha256};

use crate::distance::{catch_at, short_difference, Catch, Scalar};
use crate::error::PqsbError;
use crate::script::Commitment;
use crate::u256::U256;

/// Domain separator for deterministic test key generation.
pub const KEYGEN_DOMAIN: &[u8] = b"mastercoin-pqsb/prototype-keygen/v0";

/// One candidate scalar derived from (seed, index, counter). Rejection
/// sampling: values that are zero or >= q advance the counter.
fn derive_scalar(seed: &[u8; 32], index: u32, counter: u32) -> Scalar {
    let mut msg = Vec::with_capacity(KEYGEN_DOMAIN.len() + 40);
    msg.extend_from_slice(KEYGEN_DOMAIN);
    msg.extend_from_slice(seed);
    msg.extend_from_slice(&index.to_be_bytes());
    msg.extend_from_slice(&counter.to_be_bytes());
    sha256(&msg)
}

fn acceptable_scalar(bytes: &Scalar) -> Option<U256> {
    let v = U256::from_be_bytes(bytes);
    if v.is_zero() || v >= U256::q() {
        None
    } else {
        Some(v)
    }
}

/// Owner-side secret pool. Scalars are secret key material with
/// HORS-class hygiene: one lock, one spend, ever (see `lock.rs`).
/// Redacted `Debug` and volatile `Drop` zeroization prevent heap/log leaks.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretPool {
    scalars: Vec<Scalar>,
}

impl std::fmt::Debug for SecretPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretPool")
            .field("len", &self.scalars.len())
            .field("scalars", &"<redacted>")
            .finish()
    }
}

impl Drop for SecretPool {
    fn drop(&mut self) {
        for s in &mut self.scalars {
            for b in s {
                // SAFETY: `b` is a valid, aligned mutable reference to `u8`.
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl SecretPool {
    /// Wrap caller-supplied scalars, validating each is in [1, q) and
    /// that no scalar repeats (a repeat would silently shrink the
    /// effective pool and break distinctness accounting).
    pub fn from_scalars(scalars: Vec<Scalar>) -> Result<Self, PqsbError> {
        if scalars.is_empty() {
            return Err(PqsbError::InvalidParams("empty scalar pool".into()));
        }
        for (i, s) in scalars.iter().enumerate() {
            if acceptable_scalar(s).is_none() {
                return Err(PqsbError::InvalidParams(format!(
                    "pool scalar {i} is zero or >= q"
                )));
            }
            if scalars[..i].contains(s) {
                return Err(PqsbError::InvalidParams(format!(
                    "pool scalar {i} duplicates an earlier entry"
                )));
            }
        }
        Ok(Self { scalars })
    }

    /// Deterministic pool from a 32-byte seed.
    ///
    /// Determinism is a *test* feature: it makes grind outcomes
    /// reproducible. Production key generation must draw the seed (or
    /// the scalars directly) from operating-system entropy and must
    /// use the bucketed variant below so the acceptance intervals are
    /// disjoint at the profile's L. Nothing in this function reaches
    /// for entropy by itself, so it cannot silently produce a
    /// "random-looking" mainnet key from a guessable seed.
    pub fn from_seed(seed: &[u8; 32], pool_size: usize) -> Result<Self, PqsbError> {
        if pool_size == 0 {
            return Err(PqsbError::InvalidParams("pool size must be nonzero".into()));
        }
        let mut scalars: Vec<Scalar> = Vec::with_capacity(pool_size);
        for index in 0..pool_size {
            let mut counter = 0u32;
            loop {
                let cand = derive_scalar(seed, index as u32, counter);
                counter += 1;
                if acceptable_scalar(&cand).is_some() && !scalars.contains(&cand) {
                    scalars.push(cand);
                    break;
                }
                if counter > 1_000_000 {
                    return Err(PqsbError::InvalidParams(
                        "scalar derivation failed to converge".into(),
                    ));
                }
            }
        }
        Self::from_scalars(scalars)
    }

    /// Deterministic *bucketed* pool: scalars are accepted only while
    /// the 2N acceptance intervals at half-width `l` stay pairwise
    /// disjoint (the keygen discipline the security accounting
    /// assumes). `index_stride` walks fresh derivation indices so a
    /// rejected candidate never reappears. Fails loudly if the budget
    /// runs out — e.g. at prototype-test L, where disjointness is
    /// geometrically impossible for large pools.
    pub fn from_seed_bucketed(
        seed: &[u8; 32],
        pool_size: usize,
        l: U256,
        max_candidates: usize,
    ) -> Result<Self, PqsbError> {
        let mut accepted: Vec<Scalar> = Vec::with_capacity(pool_size);
        let mut tried = 0usize;
        let mut index = 0u32;
        while accepted.len() < pool_size {
            if tried >= max_candidates {
                let placed = accepted.len();
                for s in &mut accepted {
                    for b in s {
                        // SAFETY: `b` is a valid, aligned mutable reference to `u8`.
                        unsafe { std::ptr::write_volatile(b, 0) };
                    }
                }
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                return Err(PqsbError::InvalidParams(format!(
                    "bucketed keygen placed only {placed} of {pool_size} scalars in {max_candidates} candidates at this L",
                )));
            }
            let mut cand = derive_scalar(seed, index, 0);
            index += 1;
            tried += 1;
            if acceptable_scalar(&cand).is_none() || accepted.contains(&cand) {
                for b in &mut cand {
                    // SAFETY: `b` is a valid, aligned mutable reference to `u8`.
                    unsafe { std::ptr::write_volatile(b, 0) };
                }
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                continue;
            }
            accepted.push(cand);
            if !intervals_disjoint(&accepted, l) {
                if let Some(mut rejected) = accepted.pop() {
                    for b in &mut rejected {
                        // SAFETY: `b` is a valid, aligned mutable reference to `u8`.
                        unsafe { std::ptr::write_volatile(b, 0) };
                    }
                    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
        Self::from_scalars(accepted)
    }

    pub fn len(&self) -> usize {
        self.scalars.len()
    }

    pub fn is_empty(&self) -> bool {
        self.scalars.is_empty()
    }

    pub fn scalar(&self, index: usize) -> &Scalar {
        &self.scalars[index]
    }

    pub fn scalars(&self) -> &[Scalar] {
        &self.scalars
    }

    /// HASH160 commitments in pool order (prototype opening = scalar).
    pub fn commitments(&self) -> Vec<Commitment> {
        self.scalars.iter().map(|s| hash160(s)).collect()
    }

    /// 32-byte SHA256 tags in pool order (the value a multi-position
    /// pin checks via RIPEMD160 in the full construction).
    pub fn tags(&self) -> Vec<[u8; 32]> {
        self.scalars.iter().map(|s| sha256(s)).collect()
    }
}

/// Cyclic distance between two ring points: the short way around,
/// in `[0, q/2]`.
fn cyclic_gap(a: U256, b: U256) -> U256 {
    let diff = a.sub_mod_q(b);
    let wrap = U256::q().sub_wrapping(diff).0;
    if diff <= wrap {
        diff
    } else {
        wrap
    }
}

/// True iff the 2N intervals of half-width `l` around +/- s_j are
/// pairwise disjoint on the cycle. Intervals [c-l, c+l] around centres
/// c1 != c2 are disjoint iff the cyclic gap between centres exceeds
/// 2l. O(N log N) after sorting centres; only neighbours can violate.
pub fn intervals_disjoint(scalars: &[Scalar], l: U256) -> bool {
    let two_l = l.double_mod_q();
    // If 2l wrapped the ring this comparison still works for the
    // disjointness question only when l < q/2; larger l can never be
    // disjoint for N >= 1 (a centre's own +s/-s pair may already be
    // fine, but be conservative and fail closed via the gap check with
    // the *unwrapped* bound): represent the bound as (2l >= q) => false.
    let (two_l_raw, carry) = l.add_wrapping(l);
    if carry || two_l_raw >= U256::q() {
        return scalars.is_empty();
    }
    let _ = two_l;
    let mut centres: Vec<U256> = Vec::with_capacity(scalars.len() * 2);
    for s in scalars {
        let v = U256::from_be_bytes(s).reduce_mod_q();
        centres.push(v);
        centres.push(v.neg_mod_q());
    }
    centres.sort();
    for w in centres.windows(2) {
        if cyclic_gap(w[0], w[1]) <= two_l_raw {
            return false;
        }
    }
    if centres.len() > 1 {
        let first = centres[0];
        let last = centres[centres.len() - 1];
        if cyclic_gap(first, last) <= two_l_raw {
            return false;
        }
    }
    true
}

/// One signed target in the solver table: the ring point +s_j or -s_j.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Target {
    point: U256,
    pool_index: usize,
    positive: bool,
}

/// The prover's sorted 2N-target table (see module provenance note).
/// Built once per pool; each challenge then costs one binary search
/// plus a short neighbourhood scan — no EC arithmetic anywhere.
#[derive(Clone)]
pub struct SolverTable {
    targets: Vec<Target>, // sorted by point
}

impl std::fmt::Debug for SolverTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SolverTable")
            .field("target_count", &self.targets.len())
            .field("targets", &"<redacted>")
            .finish()
    }
}

impl Drop for SolverTable {
    fn drop(&mut self) {
        for t in &mut self.targets {
            for limb in &mut t.point.0 {
                // SAFETY: `limb` is a valid, aligned mutable reference to `u64`.
                unsafe { std::ptr::write_volatile(limb, 0) };
            }
            unsafe {
                std::ptr::write_volatile(&mut t.pool_index, 0);
                std::ptr::write_volatile(&mut t.positive, false);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl SolverTable {
    pub fn new(pool: &SecretPool) -> Self {
        let mut targets: Vec<Target> = Vec::with_capacity(pool.len() * 2);
        for (i, s) in pool.scalars().iter().enumerate() {
            let v = U256::from_be_bytes(s);
            targets.push(Target {
                point: v,
                pool_index: i,
                positive: true,
            });
            targets.push(Target {
                point: v.neg_mod_q(),
                pool_index: i,
                positive: false,
            });
        }
        targets.sort_by(|a, b| a.point.cmp(&b.point));
        SolverTable { targets }
    }

    pub fn target_count(&self) -> usize {
        self.targets.len()
    }

    /// All catches for one challenge value `d` at half-width `l`,
    /// distinct by pool index is *not* enforced here (the same scalar
    /// could in principle appear for both signs only if intervals
    /// overlap; the prover's assignment search enforces distinctness).
    /// At disjoint production parameters this returns at most one
    /// entry; at weak prototype parameters it can return several,
    /// which is exactly what the mu audit must see.
    ///
    /// `pool_scalars` is used to recompute each candidate through the
    /// first-principles predicate (`catch_at`), so a table bug can
    /// only lose candidates, never invent one.
    pub fn candidates_for(&self, pool: &SecretPool, d: U256, l: U256) -> Vec<Catch> {
        let n = self.targets.len();
        if n == 0 {
            return Vec::new();
        }
        // Binary search: first target >= d, then scan forward while
        // targets can still be within l ahead of d (cyclically), and
        // backward while within l behind d.
        let lo = self
            .targets
            .partition_point(|t| t.point < d);
        let mut out: Vec<Catch> = Vec::new();
        let mut seen: Vec<usize> = Vec::new();
        let consider = |t: &Target, out: &mut Vec<Catch>, seen: &mut Vec<usize>| {
            if short_difference(d, t.point, l).is_some() {
                if let Some(c) = catch_at(t.pool_index, pool.scalar(t.pool_index), d, l) {
                    // Prefer the table's sign view only insofar as the
                    // predicate agrees; dedupe by pool index keeping
                    // the predicate's own (positive-first) answer.
                    let _ = t;
                    if !seen.contains(&c.pool_index) {
                        seen.push(c.pool_index);
                        out.push(c);
                    }
                }
            }
        };
        // Forward scan with wrap.
        let mut i = lo;
        loop {
            let t = self.targets[i % n];
            if i >= lo + n {
                break;
            }
            // Stop once the forward cyclic gap from d exceeds l and we
            // are not in the wrapped segment that starts the scan.
            let gap = t.point.sub_mod_q(d);
            if gap > l && i > lo {
                break;
            }
            consider(&t, &mut out, &mut seen);
            if gap > l {
                break;
            }
            i += 1;
        }
        // Backward scan with wrap.
        let mut j: isize = lo as isize - 1;
        loop {
            if j < lo as isize - n as isize {
                break;
            }
            let idx = ((j % n as isize) + n as isize) as usize % n;
            let t = self.targets[idx];
            let gap = d.sub_mod_q(t.point);
            if gap > l {
                break;
            }
            consider(&t, &mut out, &mut seen);
            j -= 1;
        }
        out
    }

    /// Zero-allocation stack probe for the grinder hot loop: returns `true`
    /// iff at least one pool entry catches `d` at half-width `l_max` with its
    /// canonical short difference `t` inside `[l_min, l_max]`.
    ///
    /// Preserves exact predicate equivalence with filtering
    /// [`Self::candidates_for`]`(pool, d, l_max)` by `t in [l_min, l_max]`,
    /// including positive-first tie-breaking (`scalar_catches`) when synthetic
    /// test pools have overlapping intervals.
    #[inline]
    pub fn has_catch_in_band(
        &self,
        pool: &SecretPool,
        d: U256,
        l_min: U256,
        l_max: U256,
    ) -> bool {
        let n = self.targets.len();
        if n == 0 || l_min > l_max || l_max.is_zero() {
            return false;
        }
        let lo = self.targets.partition_point(|t| t.point < d);
        let matches = |t: &Target| -> bool {
            if short_difference(d, t.point, l_max).is_some() {
                let s = U256::from_be_bytes(pool.scalar(t.pool_index)).reduce_mod_q();
                if let Some((_positive, t_val)) = crate::distance::scalar_catches(d, s, l_max) {
                    if t_val >= l_min && t_val <= l_max {
                        return true;
                    }
                }
            }
            false
        };

        let mut i = lo;
        loop {
            if i >= lo + n {
                break;
            }
            let t = self.targets[i % n];
            let gap = t.point.sub_mod_q(d);
            if gap > l_max && i > lo {
                break;
            }
            if matches(&t) {
                return true;
            }
            if gap > l_max {
                break;
            }
            i += 1;
        }

        let mut j: isize = lo as isize - 1;
        let floor = lo as isize - n as isize;
        while j >= floor {
            let idx = ((j % n as isize) + n as isize) as usize % n;
            let t = self.targets[idx];
            let gap = d.sub_mod_q(t.point);
            if gap > l_max {
                break;
            }
            if matches(&t) {
                return true;
            }
            j -= 1;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distance::challenge_d;
    use crate::distance::DigestPair;
    use crate::params::PuzzleParams;

    const SEED: [u8; 32] = [42u8; 32];

    #[test]
    fn from_seed_is_deterministic_and_valid() {
        let a = SecretPool::from_seed(&SEED, 16).unwrap();
        let b = SecretPool::from_seed(&SEED, 16).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
        let other = SecretPool::from_seed(&[43u8; 32], 16).unwrap();
        assert_ne!(a, other);
        for s in a.scalars() {
            let v = U256::from_be_bytes(s);
            assert!(!v.is_zero() && v < U256::q());
        }
        // Commitments are HASH160 of the scalar openings.
        assert_eq!(a.commitments()[0], hash160(a.scalar(0)));
        assert_eq!(a.tags()[0], sha256(a.scalar(0)));
    }

    #[test]
    fn invalid_pools_are_refused() {
        assert!(SecretPool::from_scalars(vec![]).is_err());
        assert!(SecretPool::from_scalars(vec![[0u8; 32]]).is_err());
        assert!(SecretPool::from_scalars(vec![crate::distance::GROUP_ORDER_Q]).is_err());
        let good = U256::from_u64(7).to_be_bytes();
        assert!(SecretPool::from_scalars(vec![good, good]).is_err());
        assert!(SecretPool::from_seed(&SEED, 0).is_err());
    }

    #[test]
    fn bucketed_keygen_enforces_disjointness() {
        // Small L: disjoint placement is easy and must verify.
        let l = U256::pow2(200);
        let pool = SecretPool::from_seed_bucketed(&SEED, 16, l, 100_000).unwrap();
        assert!(intervals_disjoint(pool.scalars(), l));
        // Prototype-test L (=2^248) with 16 entries: covered measure
        // 2*16*2L/q = 2^-2 of the ring per... disjointness may or may
        // not be reachable; what must hold is fail-closed behaviour:
        // either a disjoint pool or an error, never a silent overlap.
        let big_l = PuzzleParams::prototype_test().half_width;
        match SecretPool::from_seed_bucketed(&SEED, 16, big_l, 2_000) {
            Ok(p) => assert!(intervals_disjoint(p.scalars(), big_l)),
            Err(e) => assert!(matches!(e, PqsbError::InvalidParams(_))),
        }
        // Two identical centres cannot be disjoint at any L >= 1:
        // s and -s of *different* entries colliding is caught too.
        let s = U256::from_u64(1000).to_be_bytes();
        let near = U256::from_u64(1005).to_be_bytes();
        assert!(!intervals_disjoint(&[s, near], U256::from_u64(100)));
        assert!(intervals_disjoint(&[s, near], U256::from_u64(2)));
    }

    #[test]
    fn solver_table_finds_planted_catch_and_misses() {
        // Plant: pick pool scalar 5, set d = s5 + 9 (in range at
        // L = 2^248). The table must surface index 5. A d built from
        // digests with no relation usually misses; assert at least
        // the predicate agrees with every returned candidate.
        let pool = SecretPool::from_seed(&SEED, 16).unwrap();
        let table = SolverTable::new(&pool);
        assert_eq!(table.target_count(), 32);
        let l = U256::pow2(248);
        let s5 = U256::from_be_bytes(pool.scalar(5));
        let d = s5.add_mod_q(U256::from_u64(9));
        let cands = table.candidates_for(&pool, d, l);
        assert!(cands.iter().any(|c| c.pool_index == 5), "planted catch lost");
        for c in &cands {
            assert!(crate::distance::verify_catch(
                pool.scalar(c.pool_index),
                d,
                l,
                c
            ));
        }
        // Brute-force agreement: table candidates == linear scan.
        let d2 = challenge_d(&DigestPair {
            z0: [9u8; 32],
            z1: [3u8; 32],
        });
        let via_table: Vec<usize> = table
            .candidates_for(&pool, d2, l)
            .iter()
            .map(|c| c.pool_index)
            .collect();
        let mut via_scan: Vec<usize> = (0..pool.len())
            .filter(|&i| catch_at(i, pool.scalar(i), d2, l).is_some())
            .collect();
        let mut sorted_table = via_table.clone();
        sorted_table.sort_unstable();
        via_scan.sort_unstable();
        assert_eq!(sorted_table, via_scan);
    }

    #[test]
    fn has_catch_in_band_matches_candidates_for_across_wraparound_and_overlap_edges() {
        let q = U256::q();
        let q_minus_1 = q.sub_mod_q(U256::ONE);
        let q_minus_5 = q.sub_mod_q(U256::from_u64(5));
        // Include boundary scalars near 0 and q - 1 plus overlapping entries for tie-break parity.
        let pool = SecretPool::from_scalars(vec![
            U256::from_u64(3).to_be_bytes(),
            U256::from_u64(15).to_be_bytes(),
            U256::from_u64(17).to_be_bytes(),
            q_minus_5.to_be_bytes(),
        ])
        .unwrap();
        let table = SolverTable::new(&pool);

        let l_min = U256::from_u64(4);
        let l_max = U256::from_u64(10);
        let reference = |d: U256| -> bool {
            table.candidates_for(&pool, d, l_max).into_iter().any(|c| {
                let t = U256::from_be_bytes(&c.t);
                t >= l_min && t <= l_max
            })
        };

        // Sweep d across [0, 40] and [q - 40, q - 1], covering d=0, d=q-1, d==s,
        // t = l_min - 1, l_min, l_max, l_max + 1, and cyclic 0/q wrap in both directions.
        for offset in 0..=40u64 {
            let d_low = U256::from_u64(offset);
            assert_eq!(
                table.has_catch_in_band(&pool, d_low, l_min, l_max),
                reference(d_low),
                "low-boundary mismatch at d={offset}"
            );
            let d_high = q_minus_1.sub_mod_q(U256::from_u64(offset));
            assert_eq!(
                table.has_catch_in_band(&pool, d_high, l_min, l_max),
                reference(d_high),
                "high-boundary mismatch at d=q-1-{offset}"
            );
        }
    }
}

