//! Published PQSB-segwit (multi-position pin) parameters and the Gate 2
//! security accounting over them. Every number here is recomputed from
//! first principles in `contrib/mastercoin/tools/pqsb_gate2_math.py`;
//! the Rust functions below mirror that script so library callers get the
//! same figures without shelling out.

use mastercoin_wire::Network;

use crate::error::PqsbError;
use crate::u256::U256;

/// Committed scalars in the pool (published construction constant).
pub const POOL_SIZE_N: usize = 105;
/// Chained distance positions; h+1 = 9 digests share one nonce search.
pub const POSITIONS_H: usize = 8;
/// Multi-position pins fired during selection.
pub const PINS_C: usize = 3;
/// HASH160 output width; the at-rest commitment layer.
pub const COMMITMENT_BITS: u32 = 160;
/// Published witness-script length (identical for all four profiles).
pub const WITNESS_SCRIPT_LEN: usize = 2_526;
/// Counted Script operations; exactly the standard P2WSH policy cap.
pub const WITNESS_SCRIPT_OPS: usize = 201;
/// Witness items before the script (policy cap is 100, each <= 80 B).
pub const WITNESS_ITEMS: usize = 44;

/// In-flight forgery target. THE number of §0 of the design doc: what a
/// mempool attacker must grind to redirect one broadcast spend. At-rest
/// security (~150 bits) does not depend on this choice; grind *time for
/// the owner* and in-flight security move together along this axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityProfile {
    Bits80,
    Bits88,
    Bits95,
    Bits96,
}

impl SecurityProfile {
    /// Classical in-flight forgery resistance, in bits.
    pub fn in_flight_bits(self) -> u32 {
        match self {
            SecurityProfile::Bits80 => 80,
            SecurityProfile::Bits88 => 88,
            SecurityProfile::Bits95 => 95,
            SecurityProfile::Bits96 => 96,
        }
    }

    /// Permutation multiplicity the release audit allows: the 95-bit
    /// profile is the published mu <= 2 fast option; all others are mu = 1.
    /// The mu factor is part of the forgery bound (alpha = mu * p^h) and
    /// must never be dropped from the accounting.
    pub fn mu(self) -> u32 {
        match self {
            SecurityProfile::Bits95 => 2,
            _ => 1,
        }
    }

    /// log2 of the per-position forger success probability p = 4L/q,
    /// solved from alpha = mu * p^h = 2^-bits.
    pub fn log2_p_per_position(self) -> f64 {
        (-(self.in_flight_bits() as f64) - (self.mu() as f64).log2()) / POSITIONS_H as f64
    }

    /// Published pin-filter pass fraction p_tot for this profile's mu.
    pub fn p_tot(self) -> f64 {
        match self.mu() {
            2 => 0.3719,
            _ => 0.2490,
        }
    }

    /// log2 of the owner's expected grind trials,
    /// 1 / ((N)_h * p^h * p_tot). Reproduces the published exponents
    /// (28.73 / 36.73 / 44.15 / 44.73) to within the paper's Delta term;
    /// the Gate 2 script asserts the agreement.
    pub fn log2_expected_owner_trials(self) -> f64 {
        let log_falling = falling_log2(POOL_SIZE_N, POSITIONS_H);
        -(log_falling + POSITIONS_H as f64 * self.log2_p_per_position() + self.p_tot().log2())
    }
}

/// log2 of the falling factorial (n)_h, computed in f64 to avoid overflow.
fn falling_log2(n: usize, h: usize) -> f64 {
    (0..h).map(|i| ((n - i) as f64).log2()).sum()
}

/// At-rest classical margin in bits: multi-target preimage search against
/// `n` independent 160-bit commitments costs 2^160 / n.
pub fn at_rest_bits(n: usize) -> f64 {
    COMMITMENT_BITS as f64 - (n as f64).log2()
}

/// A validated parameter set for one lock. Construction is the only way
/// in; there is no `..Default::default()` path around the bounds, and the
/// network is bound here so a lock minted for one network cannot be spent
/// as another (checklist item 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqsbParams {
    pub profile: SecurityProfile,
    pub network: Network,
}

impl PqsbParams {
    pub fn new(profile: SecurityProfile, network: Network) -> Result<Self, PqsbError> {
        // The published script is built for exactly these constants; any
        // future parameterization must re-derive script size/op budget
        // rather than loosening them here.
        if POOL_SIZE_N == 0 || POSITIONS_H == 0 || POSITIONS_H >= POOL_SIZE_N {
            return Err(PqsbError::InvalidParams(
                "pool/position constants out of range".into(),
            ));
        }
        if WITNESS_SCRIPT_LEN > 3_600 || WITNESS_SCRIPT_OPS > 201 || WITNESS_ITEMS > 100 {
            return Err(PqsbError::InvalidParams(
                "witness exceeds standard P2WSH relay policy".into(),
            ));
        }
        Ok(Self { profile, network })
    }

    /// Refuse to operate across networks (checklist item 7). Mutation
    /// anchor: deleting this comparison must redden
    /// `network_mismatch_is_refused` (checklist item 12).
    pub fn require_network(&self, spend_network: Network) -> Result<(), PqsbError> {
        if self.network != spend_network {
            return Err(PqsbError::NetworkMismatch);
        }
        Ok(())
    }
}

/// Concrete Distance Puzzle parameters for the pure-hash prover:
/// pool size, position count, half-width `L`, and the release bound on
/// permutation multiplicity `mu`.
///
/// Two families exist and must never be confused:
///
/// * [`PuzzleParams::published`] — the construction parameters behind
///   the 80-96-bit in-flight profiles (N=105, h=8, L = q*p/4). A spend
///   at these parameters is GPU-grind territory for the owner; the CPU
///   prototype in this crate can *verify* and *select* at them but unit
///   tests do not grind at them.
/// * [`PuzzleParams::prototype_test`] — deliberately weak parameters
///   (N=16, h=3, L=2^248) whose only job is to let the full
///   keygen/script/grind/prove/verify path run in seconds in tests.
///   They offer no meaningful forgery resistance and are labelled as
///   such everywhere they appear; quoting their grind time as a
///   security number would be a category error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PuzzleParams {
    pub pool_size: usize,
    pub positions: usize,
    pub half_width: U256,
    pub max_mu: u32,
}

impl PuzzleParams {
    pub fn new(
        pool_size: usize,
        positions: usize,
        half_width: U256,
        max_mu: u32,
    ) -> Result<Self, PqsbError> {
        if pool_size == 0 || positions == 0 || positions > pool_size {
            return Err(PqsbError::InvalidParams(format!(
                "need 1 <= positions <= pool_size, got positions={positions} pool_size={pool_size}"
            )));
        }
        if half_width.is_zero() {
            return Err(PqsbError::InvalidParams(
                "half-width L must be at least 1".into(),
            ));
        }
        if half_width >= U256::q() {
            return Err(PqsbError::InvalidParams(
                "half-width L must be below the group order q".into(),
            ));
        }
        if max_mu == 0 {
            return Err(PqsbError::InvalidParams(
                "max_mu must be at least 1 (the identity ordering always counts)".into(),
            ));
        }
        Ok(Self {
            pool_size,
            positions,
            half_width,
            max_mu,
        })
    }

    /// Published-construction parameters for a security profile.
    /// `L = q * p / 4` with `p = 2^log2_p`; every published profile has
    /// an integral `log2_p` (-10, -11, -12, -12), so `L` is an exact
    /// right shift of `q` (floor).
    pub fn published(profile: SecurityProfile) -> Self {
        let shift = match profile {
            SecurityProfile::Bits80 => 12, // p = 2^-10, L = q >> 12
            SecurityProfile::Bits88 => 13, // p = 2^-11, L = q >> 13
            SecurityProfile::Bits95 => 14, // p = 2^-12, L = q >> 14
            SecurityProfile::Bits96 => 14, // p = 2^-12, L = q >> 14
        };
        PuzzleParams {
            pool_size: POOL_SIZE_N,
            positions: POSITIONS_H,
            half_width: U256::q().shr(shift),
            max_mu: profile.mu(),
        }
    }

    /// Weak test-only parameters: expected owner grind is on the order
    /// of 10^2 candidate nonces, so end-to-end tests finish in seconds
    /// even in debug builds. NOT a security profile.
    pub fn prototype_test() -> Self {
        PuzzleParams {
            pool_size: 16,
            positions: 3,
            half_width: U256::pow2(248),
            max_mu: 4,
        }
    }

    /// Even weaker parameters for the grinder's own unit test
    /// (expected grind on the order of 10^1 candidates).
    pub fn prototype_trivial() -> Self {
        PuzzleParams {
            pool_size: 16,
            positions: 2,
            half_width: U256::pow2(248),
            max_mu: 4,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_rest_margin_matches_gate2_script() {
        // 160 - log2(105) = 153.29; the design doc quotes ~150 with margin.
        let bits = at_rest_bits(POOL_SIZE_N);
        assert!((bits - 153.29).abs() < 0.01, "at-rest bits drifted: {bits}");
        assert!(bits > 150.0);
    }

    #[test]
    fn owner_trials_reproduce_published_exponents() {
        // Published table (Delving Bitcoin 3228), used as assertion
        // targets only -- same check the Gate 2 Python script performs.
        let published = [
            (SecurityProfile::Bits80, 28.73),
            (SecurityProfile::Bits88, 36.73),
            (SecurityProfile::Bits95, 44.15),
            (SecurityProfile::Bits96, 44.73),
        ];
        for (profile, want) in published {
            let got = profile.log2_expected_owner_trials();
            assert!(
                (got - want).abs() < 0.25,
                "{profile:?}: derived 2^{got:.2} trials, published 2^{want}"
            );
        }
    }

    #[test]
    fn mu_factor_is_in_the_forgery_bound() {
        // Bits95 (mu=2) and Bits96 (mu=1) share p = 2^-12/position; the
        // 1-bit difference is exactly the mu factor. Dropping mu from
        // log2_p_per_position merges these and fails this test.
        let p95 = SecurityProfile::Bits95.log2_p_per_position();
        let p96 = SecurityProfile::Bits96.log2_p_per_position();
        assert!((p95 - p96).abs() < 1e-9);
        assert_eq!(SecurityProfile::Bits95.mu(), 2);
    }

    #[test]
    fn puzzle_params_validation_and_published_l() {
        assert!(PuzzleParams::new(0, 1, U256::ONE, 1).is_err());
        assert!(PuzzleParams::new(4, 5, U256::ONE, 1).is_err());
        assert!(PuzzleParams::new(4, 2, U256::ZERO, 1).is_err());
        assert!(PuzzleParams::new(4, 2, U256::q(), 1).is_err());
        assert!(PuzzleParams::new(4, 2, U256::ONE, 0).is_err());
        assert!(PuzzleParams::new(4, 2, U256::ONE, 1).is_ok());
        // Bits95/Bits96 share L = q>>14; only max_mu differs.
        let p95 = PuzzleParams::published(SecurityProfile::Bits95);
        let p96 = PuzzleParams::published(SecurityProfile::Bits96);
        assert_eq!(p95.half_width, p96.half_width);
        assert_eq!((p95.max_mu, p96.max_mu), (2, 1));
        assert_eq!(p95.half_width, U256::q().shr(14));
        assert_eq!(
            PuzzleParams::published(SecurityProfile::Bits80).half_width,
            U256::q().shr(12)
        );
        assert_eq!(PuzzleParams::prototype_test().half_width, U256::pow2(248));
    }

    #[test]
    fn network_mismatch_is_refused() {
        let p = PqsbParams::new(SecurityProfile::Bits88, Network::Mainnet).unwrap();
        assert_eq!(
            p.require_network(Network::Regtest),
            Err(PqsbError::NetworkMismatch)
        );
        assert!(p.require_network(Network::Mainnet).is_ok());
    }
}
