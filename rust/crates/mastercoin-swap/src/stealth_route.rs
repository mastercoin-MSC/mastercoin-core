//! "Stealth Route" Cross-Chain Edge-Correlation Defense (`stealth_route`).
//!
//! Defeats cross-chain amount-fingerprint and timing-window correlation attacks
//! (`doc/mastercoin/PRIVACY-EDGE-CORRELATION.md`) with zero external dependencies:
//! 1. **Canonical Denomination Bucketing** (`decompose_into_stealth_buckets`):
//!    decomposes arbitrary swap amounts into standard `1-2-5 × 10^k` liquidity
//!    denominations (with optional strict remainder-free rounding so no unique
//!    tail amount leaks user identity).
//! 2. **Multi-Maker Tor Circuit Diversity**:
//!    distributes tranches across independent Tor v3 `.onion` Makers with distinct
//!    `secp256k1` identity keys and per-tranche RFC 1929 stream isolation tokens so
//!    no single liquidity provider sees the aggregate trade size.
//! 3. **CSPRNG Timing Jitter & Order Shuffling**:
//!    uses OS entropy (`fill_os_random`) to Fisher-Yates shuffle tranche execution
//!    order and assign bounded random inter-tranche delays, breaking timing correlation.
//! 4. **Pre-Flight Edge-Linkability Risk Scorer** (`assess_edge_linkability`):
//!    audits any candidate swap schedule before broadcasting and flags exact-amount
//!    fingerprints, single-maker concentration, or zero-jitter burst execution.

use std::collections::HashSet;

use mastercoin_wire::hex;

use crate::dleq::fill_os_random;
use crate::swap_leg::SwapError;

pub const MAX_STEALTH_TRANCHES: usize = 32;

/// Canonical `1-2-5 × 10^k` liquidity bucket ladder (scaled by `unit_base`, e.g. `10^6` for USDT).
pub fn standard_bucket_ladder(unit_base: u128, max_amount: u128) -> Result<Vec<u128>, SwapError> {
    if unit_base == 0 {
        return Err(SwapError::InvalidProof("unit_base must be > 0".into()));
    }
    let mut buckets = Vec::new();
    let mut decade: u128 = unit_base;
    while decade <= max_amount {
        for mult in [1u128, 2, 5] {
            if let Some(val) = decade.checked_mul(mult) {
                if val <= max_amount {
                    buckets.push(val);
                }
            }
        }
        match decade.checked_mul(10) {
            Some(next) if next > decade => decade = next,
            _ => break,
        }
    }
    buckets.sort_unstable();
    buckets.reverse(); // descending for greedy decomposition
    Ok(buckets)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketDecomposition {
    /// Standard denomination tranches (each is an exact member of the canonical bucket ladder).
    pub standard_tranches: Vec<u128>,
    /// Any sub-unit residual below the smallest bucket (`unit_base`).
    /// Under `drop_unique_remainder = true`, this residual is kept unswapped in the user's
    /// local wallet so no unique dust fingerprint ever touches the wire!
    pub unswapped_residual: u128,
}

/// Decompose `total_amount` into standard `1-2-5 × 10^k` liquidity denominations.
///
/// - When `drop_unique_remainder == true` (recommended for maximum privacy), any tail
///   smaller than `unit_base` stays unswapped locally instead of creating a unique
///   amount fingerprint.
/// - Guaranteed conservation invariant:
///   `standard_tranches.iter().sum::<u128>() + unswapped_residual == total_amount`.
pub fn decompose_into_stealth_buckets(
    total_amount: u128,
    unit_base: u128,
    max_tranches: usize,
    drop_unique_remainder: bool,
) -> Result<BucketDecomposition, SwapError> {
    if total_amount == 0 {
        return Err(SwapError::InvalidProof("total_amount must be > 0".into()));
    }
    if unit_base == 0 || unit_base > total_amount {
        return Err(SwapError::InvalidProof(
            "unit_base must be in [1, total_amount]".into(),
        ));
    }
    if max_tranches == 0 || max_tranches > MAX_STEALTH_TRANCHES {
        return Err(SwapError::InvalidProof(
            "max_tranches must be in 1..=MAX_STEALTH_TRANCHES".into(),
        ));
    }

    let ladder = standard_bucket_ladder(unit_base, total_amount)?;
    let mut rem = total_amount;
    let mut tranches = Vec::new();

    for &b in &ladder {
        while rem >= b && tranches.len() < max_tranches {
            tranches.push(b);
            rem -= b;
        }
    }

    if tranches.is_empty() {
        return Err(SwapError::InvalidState(
            "unable to fit any standard liquidity bucket".into(),
        ));
    }

    let unswapped_residual = if drop_unique_remainder {
        rem
    } else if rem > 0 {
        // Caller explicitly opted into exact-sum transfer; attach residual only if capacity allows.
        if tranches.len() >= max_tranches {
            return Err(SwapError::InvalidState(
                "max_tranches reached with non-zero remainder; raise max_tranches or enable drop_unique_remainder"
                    .into(),
            ));
        }
        tranches.push(rem);
        0
    } else {
        0
    };

    Ok(BucketDecomposition {
        standard_tranches: tranches,
        unswapped_residual,
    })
}

/// Candidate liquidity Maker eligible to fill a Stealth Route tranche.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthMakerEndpoint {
    pub maker_xonly_pk: [u8; 32],
    pub endpoint: String,
    pub min_tranche: u128,
    pub max_tranche: u128,
}

#[derive(Clone, Debug)]
pub struct StealthRoutePolicy {
    pub unit_base: u128,
    pub max_tranches: usize,
    pub drop_unique_remainder: bool,
    /// Minimum distinct Makers required when `standard_tranches.len() >= 2`.
    pub min_distinct_makers: usize,
    /// Require Tor v3 `.onion:port` endpoints for all assigned Makers.
    pub require_tor_v3_only: bool,
    /// Minimum and maximum CSPRNG delay (seconds) between consecutive tranches.
    pub min_delay_secs: u64,
    pub max_delay_secs: u64,
}

impl Default for StealthRoutePolicy {
    fn default() -> Self {
        Self {
            unit_base: 10_000_000, // e.g. 10 USDT (6 decimals)
            max_tranches: 8,
            drop_unique_remainder: true,
            min_distinct_makers: 2,
            require_tor_v3_only: true,
            min_delay_secs: 45,
            max_delay_secs: 420,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthTranche {
    pub sequence_index: usize,
    pub amount_atomic: u128,
    pub maker_xonly_pk: [u8; 32],
    pub maker_endpoint: String,
    /// Unique per-tranche RFC 1929 Tor SOCKS5 stream isolation token (`tor_user:tor_pass`).
    pub tor_isolation_token: String,
    /// Cumulative delay from t=0 (in seconds) before broadcasting this tranche.
    pub scheduled_offset_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthSchedule {
    pub tranches: Vec<StealthTranche>,
    pub total_routed_amount: u128,
    pub unswapped_residual: u128,
    pub distinct_makers_used: usize,
    pub total_span_secs: u64,
}

fn is_tor_v3_endpoint(ep: &str) -> bool {
    let Some((host, port_s)) = ep.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port_s.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".onion") else {
        return false;
    };
    stem.len() == 56
        && stem
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

fn csprng_u64() -> u64 {
    let mut b = [0u8; 8];
    fill_os_random(&mut b);
    u64::from_le_bytes(b)
}

fn csprng_range_u64(min: u64, max: u64) -> u64 {
    if max <= min {
        return min;
    }
    let span = max - min + 1;
    // Rejection-sample to avoid modulo bias
    let zone = u64::MAX - (u64::MAX % span);
    loop {
        let r = csprng_u64();
        if r < zone {
            return min + (r % span);
        }
    }
}

/// Build an anti-correlation [`StealthSchedule`] across independent Makers with CSPRNG
/// shuffled order, randomized timing jitter, and unique per-tranche Tor isolation tokens.
pub fn plan_stealth_route(
    total_amount: u128,
    makers: &[StealthMakerEndpoint],
    policy: &StealthRoutePolicy,
) -> Result<StealthSchedule, SwapError> {
    if policy.max_delay_secs < policy.min_delay_secs {
        return Err(SwapError::InvalidProof(
            "max_delay_secs must be >= min_delay_secs".into(),
        ));
    }

    let decomp = decompose_into_stealth_buckets(
        total_amount,
        policy.unit_base,
        policy.max_tranches,
        policy.drop_unique_remainder,
    )?;

    // Filter eligible Makers (deduped by maker_xonly_pk, Tor v3 check if required)
    let mut unique_makers: Vec<&StealthMakerEndpoint> = Vec::new();
    let mut seen_pks = HashSet::new();
    for m in makers {
        if policy.require_tor_v3_only && !is_tor_v3_endpoint(&m.endpoint) {
            continue;
        }
        if seen_pks.insert(m.maker_xonly_pk) {
            unique_makers.push(m);
        }
    }
    if unique_makers.is_empty() {
        return Err(SwapError::InvalidState(
            "no eligible Stealth Makers satisfy transport/diversity policy".into(),
        ));
    }

    // Fisher-Yates shuffle tranche amounts via OS CSPRNG
    let mut amounts = decomp.standard_tranches;
    for i in (1..amounts.len()).rev() {
        let j = csprng_range_u64(0, i as u64) as usize;
        amounts.swap(i, j);
    }

    // Also shuffle Maker priority list via OS CSPRNG
    for i in (1..unique_makers.len()).rev() {
        let j = csprng_range_u64(0, i as u64) as usize;
        unique_makers.swap(i, j);
    }

    // Assign each tranche round-robin across eligible Makers (maximizing Maker diversity)
    let mut tranches = Vec::with_capacity(amounts.len());
    let mut used_makers = HashSet::new();
    let mut cumulative_delay: u64 = 0;

    for (idx, amt) in amounts.into_iter().enumerate() {
        let mut chosen = None;
        for offset in 0..unique_makers.len() {
            let cand = unique_makers[(idx + offset) % unique_makers.len()];
            if amt >= cand.min_tranche && amt <= cand.max_tranche {
                chosen = Some(cand);
                break;
            }
        }
        let maker = chosen.ok_or_else(|| {
            SwapError::InvalidState(format!(
                "no eligible Maker can fill stealth tranche of {amt} atomic units"
            ))
        })?;

        if idx > 0 {
            cumulative_delay = cumulative_delay
                .saturating_add(csprng_range_u64(policy.min_delay_secs, policy.max_delay_secs));
        }

        let mut tok = [0u8; 16];
        fill_os_random(&mut tok);
        let tor_isolation_token = format!("mc-stealth-{}", hex::encode(&tok));
        used_makers.insert(maker.maker_xonly_pk);

        tranches.push(StealthTranche {
            sequence_index: idx,
            amount_atomic: amt,
            maker_xonly_pk: maker.maker_xonly_pk,
            maker_endpoint: maker.endpoint.clone(),
            tor_isolation_token,
            scheduled_offset_secs: cumulative_delay,
        });
    }

    let distinct_makers_used = used_makers.len();
    if tranches.len() >= 2 && distinct_makers_used < policy.min_distinct_makers {
        return Err(SwapError::InvalidState(format!(
            "stealth diversity policy requires >= {} distinct Makers across split tranches, only {} matched",
            policy.min_distinct_makers, distinct_makers_used
        )));
    }

    let total_routed_amount: u128 = tranches.iter().map(|t| t.amount_atomic).sum();
    Ok(StealthSchedule {
        tranches,
        total_routed_amount,
        unswapped_residual: decomp.unswapped_residual,
        distinct_makers_used,
        total_span_secs: cumulative_delay,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkabilityRating {
    Strong,
    Moderate,
    HighRisk,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeLinkabilityReport {
    pub rating: LinkabilityRating,
    pub warnings: Vec<String>,
}

/// Audit a [`StealthSchedule`] before execution for edge-correlation leaks.
pub fn assess_edge_linkability(
    schedule: &StealthSchedule,
    unit_base: u128,
) -> EdgeLinkabilityReport {
    let mut warnings = Vec::new();
    if schedule.tranches.len() == 1 {
        warnings.push("single-tranche swap exposes exact aggregate amount at edge".into());
    }
    if schedule.tranches.len() >= 2 && schedule.distinct_makers_used < 2 {
        warnings.push(
            "all tranches route through 1 Maker (single liquidity provider sees total volume)"
                .into(),
        );
    }
    if schedule.tranches.len() >= 2 && schedule.total_span_secs < 30 {
        warnings.push("tranches execute in a tight <30s burst (timing correlation risk)".into());
    }
    if schedule
        .tranches
        .iter()
        .any(|t| unit_base > 0 && t.amount_atomic % unit_base != 0)
    {
        warnings.push("non-standard remainder tranche carries a unique amount fingerprint".into());
    }
    if schedule
        .tranches
        .iter()
        .any(|t| !is_tor_v3_endpoint(&t.maker_endpoint))
    {
        warnings.push("one or more Makers use non-Tor-v3 clearnet endpoints".into());
    }

    let rating = match warnings.len() {
        0 => LinkabilityRating::Strong,
        1 => LinkabilityRating::Moderate,
        _ => LinkabilityRating::HighRisk,
    };
    EdgeLinkabilityReport { rating, warnings }
}
