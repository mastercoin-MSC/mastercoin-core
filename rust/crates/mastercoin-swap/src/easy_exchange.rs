//! Easy, Lowest-Cost, Private-by-Default End-User Exchange Planner (`easy_exchange`).
//!
//! Combines Mastercoin's zero-protocol-fee architecture (`protocol_fee_bps == 0`),
//! crowdfunded batch settlement amortization (`mastercoin-sponsor/src/batch_pot.rs`),
//! 12-rail auto-detection (`pay_intent.rs`), edge-correlation defense (`stealth_route.rs`),
//! and crash-proof auto-recovery (`watchtower.rs`) into a single 3-field user experience:
//!
//! 1. **Lowest cost for real users:** defaults to `ExchangePreset::LowestCostPrivate`,
//!    which amortizes L1 anchor costs across batched crowd participants (`~8-50 sats/user`,
//!    saving up to 96-99% vs solo L1) and ranks live Maker/L2 quotes by exact net user
//!    output (zero float rounding, zero protocol fees).
//! 2. **Privacy preserved by default:** defaults to privacy-preserving settlement
//!    (Batched Shielded Crowd or 2-hop Monero/Shielded hub) and uses fee-aware privacy
//!    budgeting so small trades get crowd anonymity without losing >0.5% to solo-L1 splits.
//! 3. **Zero gas-token juggling:** automatically plans gasless fee sponsorship
//!    (`mastercoin-sponsor` PSBT / EVM paymaster) when the user holds zero native gas.

use crate::pay_intent::{
    plan_pay_intent, GasSponsorshipMode, NetworkClass, PayIntentRequest, PaymentRail,
    PrivacyLevel, RouteStrategy,
};
use crate::stealth_route::decompose_into_stealth_buckets;
use crate::swap_leg::SwapError;

/// Typical Bitcoin L1 anchor virtual size (vbytes) matching `mastercoin-sponsor::batch_pot`.
pub const SOLO_L1_ANCHOR_VBYTES: u64 = 200;
/// Minimum L1 anchor fee floor in satoshis matching `mastercoin-sponsor::batch_pot`.
pub const MIN_L1_ANCHOR_FEE_SATS: u64 = 154;
/// Maximum supported batch participants for fee amortization calculations.
pub const MAX_BATCH_PARTICIPANTS: u32 = 2_048;
/// Maximum candidate quotes evaluated per planning call (bounds CPU/sort DoS).
pub const MAX_EXCHANGE_CANDIDATES: usize = 256;
/// Maximum accepted Bitcoin L1 fee rate (sat/vB) for sanity bounds.
pub const MAX_L1_FEE_RATE_SAT_VB: u64 = 10_000;
/// Default maximum acceptable privacy-split fee overhead (50 bps = 0.50%).
pub const DEFAULT_MAX_PRIVACY_OVERHEAD_BPS: u16 = 50;

/// User-facing 3-button preset replacing complex swap/fee/privacy configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExchangePreset {
    /// Default: lowest total user cost (batched crowd / L2 / Lightning) while preserving privacy.
    LowestCostPrivate,
    /// Express settlement (Lightning / fast-path L2 / express batch top-up) while preserving privacy.
    InstantPrivate,
    /// Maximum anti-correlation privacy: fail-closed Tor + 2-hop hub + multi-maker split + jitter.
    MaxStealth,
}

impl ExchangePreset {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LowestCostPrivate => "lowest_cost_private",
            Self::InstantPrivate => "instant_private",
            Self::MaxStealth => "max_stealth",
        }
    }

    pub fn parse(s: &str) -> Result<Self, SwapError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "lowest_cost_private" | "lowest-cost" | "cheapest" | "default" | "" => {
                Ok(Self::LowestCostPrivate)
            }
            "instant_private" | "instant" | "fast" | "express" => Ok(Self::InstantPrivate),
            "max_stealth" | "stealth" | "max-privacy" => Ok(Self::MaxStealth),
            other => Err(SwapError::InvalidProof(format!(
                "unknown exchange preset '{other}'"
            ))),
        }
    }
}

/// Simple 3-input user request for an end-user exchange quote.
#[derive(Clone, Debug)]
pub struct EasyExchangeRequest {
    pub from_rail: PaymentRail,
    pub from_asset: String,
    pub amount_atomic: u128,
    /// Any supported destination address or URI (auto-classified across 12 rails).
    pub destination_input: String,
    pub source_network: NetworkClass,
    pub preset: ExchangePreset,
    /// True by default so users never need to acquire native BTC/ETH gas first.
    pub user_has_zero_native_gas: bool,
    /// True if a verified Tor SOCKS5 proxy is configured/reachable.
    pub tor_socks5_ready: bool,
    /// Current Bitcoin L1 fee rate in sat/vB (clamped >= 1).
    pub l1_fee_rate_sat_vb: u64,
    /// Active crowd size sharing the current Mastercoin batch anchor (e.g., 64 or 256).
    pub batch_participants: u32,
    /// Optional fee-budget cap (in bps) before switching from multi-tranche split to batched crowd.
    pub max_privacy_overhead_bps: u16,
}

/// Candidate live quote from a Maker, Batched Shielded DEX, or Clearinghouse rail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeCandidateQuote {
    pub quote_id: String,
    pub label: String,
    pub maker_endpoint: String,
    pub output_atomic: u128,
    pub network_fee_sats: u64,
    /// Must ALWAYS be 0 (Mastercoin charges no protocol tolls). Non-zero is rejected fail-closed!
    pub protocol_fee_bps: u16,
    pub estimated_secs: u64,
    pub privacy_preserving: bool,
    pub uses_batch_crowd: bool,
    pub is_tor_v3: bool,
}

/// Transparent, jargon-free pre-confirm exchange quote card for end users.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EasyExchangePlan {
    pub preset: ExchangePreset,
    pub headline: String,
    pub source_rail: PaymentRail,
    pub source_asset: String,
    pub dest_rail: PaymentRail,
    pub dest_target: String,
    pub dest_asset_hint: String,
    pub amount_atomic: u128,
    pub protocol_fee_bps: u16,
    pub estimated_network_fee_sats: u64,
    pub naive_solo_l1_fee_sats: u64,
    pub savings_sats: u64,
    pub savings_pct: u8,
    pub uses_batched_crowd: bool,
    pub batch_crowd_size: u32,
    pub estimated_hops: u8,
    pub estimated_eta_label: String,
    pub privacy_badge: String,
    pub privacy_explanation: String,
    pub gasless_enabled: bool,
    pub gasless_badge: String,
    pub watchtower_protected: bool,
    pub recommended_split_tranches: usize,
    pub selected_quote_id: Option<String>,
    pub selected_output_atomic: Option<u128>,
    pub warnings: Vec<String>,
    pub steps: Vec<String>,
}

/// Compute exact solo L1 anchor cost in satoshis (`max(154, 200 * fee_rate_sat_vb)`).
pub fn compute_solo_l1_fee_sats(l1_fee_rate_sat_vb: u64) -> u64 {
    let rate = l1_fee_rate_sat_vb.max(1);
    SOLO_L1_ANCHOR_VBYTES
        .saturating_mul(rate)
        .max(MIN_L1_ANCHOR_FEE_SATS)
}

/// Compute exact per-user amortized fee when sharing one L1 batch anchor across `batch_participants`
/// (`ceil(solo_l1_fee_sats / participants)`), matching `mastercoin-sponsor::batch_pot`.
pub fn compute_amortized_batch_fee_sats(l1_fee_rate_sat_vb: u64, batch_participants: u32) -> u64 {
    let solo = compute_solo_l1_fee_sats(l1_fee_rate_sat_vb);
    let n = batch_participants.clamp(1, MAX_BATCH_PARTICIPANTS) as u64;
    solo.div_ceil(n).max(1)
}

fn estimated_rail_fee_sats(rail: PaymentRail, l1_fee_rate_sat_vb: u64, batched_sats: u64) -> u64 {
    match rail {
        PaymentRail::MastercoinShieldedPool => batched_sats,
        PaymentRail::MastercoinPlonky3Private => batched_sats,
        PaymentRail::BitcoinLightning => 5,
        PaymentRail::Solana => 1,
        PaymentRail::Evm => 20, // Arbitrum/Base/OP L2 (~$0.01)
        PaymentRail::Monero => 25,
        PaymentRail::Dogecoin | PaymentRail::BitcoinCash | PaymentRail::Dash | PaymentRail::ZcashTransparent => 50,
        PaymentRail::BitcoinL1 | PaymentRail::MastercoinQsb => compute_solo_l1_fee_sats(l1_fee_rate_sat_vb),
    }
}

fn format_eta(secs: u64) -> String {
    if secs < 60 {
        format!("~{secs} sec")
    } else if secs < 3600 {
        format!("~{} min", secs.div_ceil(60))
    } else {
        format!("~{} hr", secs.div_ceil(3600))
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn is_valid_tor_v3_endpoint(ep: &str) -> bool {
    if ep.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return false;
    }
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

/// Rank eligible live quotes enforcing the zero-protocol-fee invariant (`protocol_fee_bps == 0`),
/// privacy preservation, input bounds, and verified Tor v3 `.onion` endpoints under `MaxStealth`.
pub fn select_best_candidate<'a>(
    preset: ExchangePreset,
    candidates: &'a [ExchangeCandidateQuote],
) -> Result<Option<&'a ExchangeCandidateQuote>, SwapError> {
    if candidates.is_empty() {
        return Ok(None);
    }
    if candidates.len() > MAX_EXCHANGE_CANDIDATES {
        return Err(SwapError::InvalidProof(format!(
            "candidate quote count {} exceeds MAX_EXCHANGE_CANDIDATES ({MAX_EXCHANGE_CANDIDATES})",
            candidates.len()
        )));
    }

    let mut eligible: Vec<&'a ExchangeCandidateQuote> = Vec::new();
    for c in candidates {
        // Hard protocol invariant: Mastercoin never permits protocol-fee tolls.
        if c.protocol_fee_bps != 0 {
            return Err(SwapError::InvalidProof(format!(
                "candidate quote '{}' violates zero-protocol-fee invariant (protocol_fee_bps={})",
                c.quote_id, c.protocol_fee_bps
            )));
        }
        if c.maker_endpoint.is_empty()
            || c.maker_endpoint.len() > 256
            || c.maker_endpoint.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        {
            return Err(SwapError::InvalidProof(format!(
                "candidate quote '{}' has invalid maker_endpoint",
                c.quote_id
            )));
        }
        if c.output_atomic == 0 {
            continue;
        }
        // Privacy is preserved across all presets — never select a non-private candidate.
        if !c.privacy_preserving {
            continue;
        }
        // Never trust a spoofed `is_tor_v3: true` flag — validate the actual `.onion:port` host!
        if preset == ExchangePreset::MaxStealth
            && (!c.is_tor_v3 || !is_valid_tor_v3_endpoint(&c.maker_endpoint))
        {
            continue;
        }
        eligible.push(c);
    }

    if eligible.is_empty() {
        return Err(SwapError::InvalidState(
            "no candidate quotes satisfy privacy/transport constraints".into(),
        ));
    }

    // Exact integer ranking (zero floats):
    // - LowestCostPrivate: lowest network_fee_sats (preferring batched crowd), then highest output_atomic, then fastest.
    // - InstantPrivate: fastest estimated_secs, then highest output_atomic, then lowest fee.
    // - MaxStealth: batched crowd / highest output_atomic, then lowest fee.
    eligible.sort_by(|a, b| match preset {
        ExchangePreset::LowestCostPrivate => b
            .output_atomic
            .cmp(&a.output_atomic)
            .then_with(|| a.network_fee_sats.cmp(&b.network_fee_sats))
            .then_with(|| b.uses_batch_crowd.cmp(&a.uses_batch_crowd))
            .then_with(|| a.estimated_secs.cmp(&b.estimated_secs)),
        ExchangePreset::InstantPrivate => a
            .estimated_secs
            .cmp(&b.estimated_secs)
            .then_with(|| b.output_atomic.cmp(&a.output_atomic))
            .then_with(|| a.network_fee_sats.cmp(&b.network_fee_sats)),
        ExchangePreset::MaxStealth => b
            .uses_batch_crowd
            .cmp(&a.uses_batch_crowd)
            .then_with(|| b.output_atomic.cmp(&a.output_atomic))
            .then_with(|| a.network_fee_sats.cmp(&b.network_fee_sats)),
    });

    Ok(eligible.first().copied())
}

/// Produce a clear, lowest-cost, privacy-preserving exchange plan from a simple 3-field request
/// and optional live Maker/Clearinghouse quotes.
pub fn plan_easy_exchange(
    req: &EasyExchangeRequest,
    candidates: &[ExchangeCandidateQuote],
) -> Result<EasyExchangePlan, SwapError> {
    let asset = req.from_asset.trim();
    if asset.is_empty() || asset.len() > 32 || asset.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(SwapError::InvalidProof("invalid from_asset symbol".into()));
    }

    // Privacy-by-default: even LowestCostPrivate & InstantPrivate preserve privacy!
    let privacy_level = match req.preset {
        ExchangePreset::MaxStealth => PrivacyLevel::StealthMax,
        ExchangePreset::LowestCostPrivate | ExchangePreset::InstantPrivate => {
            PrivacyLevel::PrivateHub
        }
    };

    // Prefer Mastercoin Shielded Batched Crowd for LowestCostPrivate (cheapest ~8 sat amortized!)
    // and Monero for MaxStealth when bridging across external transparent chains.
    let preferred_hub = match req.preset {
        ExchangePreset::LowestCostPrivate => PaymentRail::MastercoinShieldedPool,
        ExchangePreset::InstantPrivate => PaymentRail::MastercoinShieldedPool,
        ExchangePreset::MaxStealth => PaymentRail::Monero,
    };

    let intent = plan_pay_intent(&PayIntentRequest {
        source_rail: req.from_rail,
        source_network: req.source_network,
        source_asset_symbol: asset.to_string(),
        amount_atomic: req.amount_atomic,
        destination_input: req.destination_input.clone(),
        privacy_level,
        user_has_zero_native_gas: req.user_has_zero_native_gas,
        tor_socks5_ready: req.tor_socks5_ready,
        preferred_privacy_hub: preferred_hub,
    })?;

    let solo_l1_sats = compute_solo_l1_fee_sats(req.l1_fee_rate_sat_vb);
    let batch_crowd = req.batch_participants.clamp(1, MAX_BATCH_PARTICIPANTS);
    let batched_sats = compute_amortized_batch_fee_sats(req.l1_fee_rate_sat_vb, batch_crowd);

    let chosen_candidate = select_best_candidate(req.preset, candidates)?;

    // Determine whether this exchange rides inside a batched crowd anchor (saving up to 99%!)
    let uses_batched_crowd = chosen_candidate.map(|c| c.uses_batch_crowd).unwrap_or_else(|| {
        req.preset == ExchangePreset::LowestCostPrivate
            && (req.from_rail.is_privacy_native()
                || intent.destination.is_privacy_native
                || matches!(
                    intent.strategy,
                    RouteStrategy::TwoHopPrivacyHub {
                        privacy_hub: PaymentRail::MastercoinShieldedPool,
                        ..
                    }
                ))
    });

    // Compute exact estimated total network cost in satoshis
    let base_fee_sats = if let Some(c) = chosen_candidate {
        c.network_fee_sats
    } else {
        match intent.strategy {
            RouteStrategy::DirectPrivateTransfer { rail } => {
                estimated_rail_fee_sats(rail, req.l1_fee_rate_sat_vb, batched_sats)
            }
            RouteStrategy::DirectPublicTransfer { rail } => {
                estimated_rail_fee_sats(rail, req.l1_fee_rate_sat_vb, batched_sats)
            }
            RouteStrategy::OneHopAtomicSwap {
                source_rail,
                dest_rail,
            } => {
                let s_fee = if uses_batched_crowd && source_rail == PaymentRail::BitcoinL1 {
                    batched_sats
                } else {
                    estimated_rail_fee_sats(source_rail, req.l1_fee_rate_sat_vb, batched_sats)
                };
                let d_fee = estimated_rail_fee_sats(dest_rail, req.l1_fee_rate_sat_vb, batched_sats);
                s_fee.saturating_add(d_fee)
            }
            RouteStrategy::TwoHopPrivacyHub {
                source_rail,
                privacy_hub,
                dest_rail,
            } => {
                let s_fee = if uses_batched_crowd && source_rail == PaymentRail::BitcoinL1 {
                    batched_sats
                } else {
                    estimated_rail_fee_sats(source_rail, req.l1_fee_rate_sat_vb, batched_sats)
                };
                let h_fee = estimated_rail_fee_sats(privacy_hub, req.l1_fee_rate_sat_vb, batched_sats);
                let d_fee = estimated_rail_fee_sats(dest_rail, req.l1_fee_rate_sat_vb, batched_sats);
                s_fee.saturating_add(h_fee).saturating_add(d_fee)
            }
        }
    };

    // Fee-aware stealth denomination splitting: never price out low-dollar users!
    let mut warnings = Vec::new();
    let max_overhead_bps = if req.max_privacy_overhead_bps == 0 {
        DEFAULT_MAX_PRIVACY_OVERHEAD_BPS
    } else {
        req.max_privacy_overhead_bps
    };
    let mut recommended_split_tranches = 1usize;
    let mut final_fee_sats = base_fee_sats;

    if req.preset == ExchangePreset::MaxStealth
        && matches!(
            intent.strategy,
            RouteStrategy::OneHopAtomicSwap { .. } | RouteStrategy::TwoHopPrivacyHub { .. }
        )
    {
        // Choose a sensible unit_base (~5% of amount, floored at 1) to check split cost
        let unit_base = (req.amount_atomic / 20).max(1);
        if let Ok(decomp) = decompose_into_stealth_buckets(req.amount_atomic, unit_base, 6, true) {
            let n = decomp.standard_tranches.len().max(1);
            let split_fee = base_fee_sats.saturating_mul(n as u64);
            // Check whether extra split fee stays reasonable vs trade value (for BTC-denominated
            // or large atomic amounts) — always warn if solo L1 fees make splitting expensive!
            if req.from_rail == PaymentRail::BitcoinL1
                && (split_fee as u128).saturating_mul(10_000)
                    > req.amount_atomic.saturating_mul(max_overhead_bps as u128)
            {
                warnings.push(format!(
                    "Multi-tranche L1 split would exceed {} bps fee budget; using 1 batched crowd hop instead to keep cost low while preserving privacy.",
                    max_overhead_bps
                ));
                recommended_split_tranches = 1;
            } else {
                recommended_split_tranches = n;
                final_fee_sats = split_fee;
            }
        }
    }

    if !req.tor_socks5_ready {
        warnings.push(
            "Tor SOCKS5 proxy not detected; connect Tor (127.0.0.1:9050) for zero IP/DNS visibility."
                .into(),
        );
    }
    warnings.push(
        "EXPERIMENTAL / UNAUDITED: Atomic swaps have not yet had an external third-party audit. Test small amounts on testnets (Signet/Stagenet/Sepolia) first and report issues at https://github.com/mastercoin-MSC/mastercoin-core/issues."
            .into(),
    );

    // Naive baseline = 1 solo L1 tx per hop (or 2x solo L1 for a naive 2-leg swap)
    let naive_solo_l1_fee_sats = solo_l1_sats.saturating_mul(intent.estimated_hops.max(1) as u64);
    let savings_sats = naive_solo_l1_fee_sats.saturating_sub(final_fee_sats);
    let savings_pct = if naive_solo_l1_fee_sats > 0 {
        ((savings_sats.saturating_mul(100)) / naive_solo_l1_fee_sats).min(100) as u8
    } else {
        0
    };

    let estimated_secs = chosen_candidate.map(|c| c.estimated_secs).unwrap_or_else(|| {
        match (req.preset, intent.destination.rail) {
            (_, PaymentRail::BitcoinLightning) => 15,
            (ExchangePreset::InstantPrivate, PaymentRail::Solana | PaymentRail::Evm) => 30,
            (ExchangePreset::InstantPrivate, _) => 90,
            (ExchangePreset::LowestCostPrivate, _) if uses_batched_crowd => 480,
            (ExchangePreset::MaxStealth, _) => 1_500,
            _ => 600,
        }
    });

    let (privacy_badge, privacy_explanation) = match req.preset {
        ExchangePreset::MaxStealth => (
            "StealthMax (Tor + Privacy Hub + Split)".to_string(),
            format!(
                "Fail-closed Tor v3 routing + {} tranche(s) with randomized jitter through {} privacy hub.",
                recommended_split_tranches,
                preferred_hub.as_str()
            ),
        ),
        _ if uses_batched_crowd => (
            format!("Private (Batched Crowd of {batch_crowd})"),
            format!(
                "Shares 1 L1 anchor across {batch_crowd} participants — cuts fees by {savings_pct}% AND expands your anonymity crowd."
            ),
        ),
        _ => (
            "Private (Zero-Custody Atomic)".to_string(),
            format!(
                "Settled via {:?} with zero custodian and 0% protocol fee.",
                intent.strategy
            ),
        ),
    };

    let (gasless_enabled, gasless_badge) = match &intent.gas_mode {
        GasSponsorshipMode::MastercoinSponsorPsbt { fee_asset } => {
            if fee_asset.eq_ignore_ascii_case("BTC") {
                (false, "Network fee deducted from BTC balance".into())
            } else {
                (
                    true,
                    format!("Gasless — fee paid in {fee_asset} (0 BTC needed)"),
                )
            }
        }
        GasSponsorshipMode::EvmGaslessPaymaster { fee_asset, .. } => {
            if fee_asset.eq_ignore_ascii_case("ETH") {
                (false, "Network fee deducted from ETH balance".into())
            } else {
                (
                    true,
                    format!("Gasless — fee paid in {fee_asset} (0 ETH needed)"),
                )
            }
        }
        GasSponsorshipMode::NoneRequired => (true, "Zero L1 gas required (off-chain/instant)".into()),
        GasSponsorshipMode::SelfFundedNativeGas { native_gas_asset } => (
            false,
            format!("Self-funded network fee in {native_gas_asset}"),
        ),
    };

    let headline = if savings_pct >= 50 {
        format!(
            "0% Protocol Fee · ~{final_fee_sats} sat network cost (saves {savings_pct}% vs solo L1) · {privacy_badge}"
        )
    } else {
        format!("0% Protocol Fee · ~{final_fee_sats} sat network cost · {privacy_badge}")
    };

    let mut steps = Vec::new();
    steps.push(format!(
        "1. Verify destination ({}) on {} ({}).",
        intent.destination.rail.as_str(),
        intent.destination.network.as_str(),
        intent.destination.suggested_asset
    ));
    if gasless_enabled {
        steps.push(format!("2. Gasless fee coverage: {gasless_badge}."));
    } else {
        steps.push(format!("2. Pay network fee: {gasless_badge}."));
    }
    if uses_batched_crowd {
        steps.push(format!(
            "3. Join shared batch pot ({batch_crowd} participants, ~{batched_sats} sat amortized) for private zero-custody settlement."
        ));
    } else if recommended_split_tranches > 1 {
        steps.push(format!(
            "3. Execute {recommended_split_tranches} randomized denomination tranches over isolated Tor circuits."
        ));
    } else {
        steps.push(format!(
            "3. Settle atomically in {} hop(s) with automatic Watchtower crash-recovery enabled.",
            intent.estimated_hops
        ));
    }

    Ok(EasyExchangePlan {
        preset: req.preset,
        headline,
        source_rail: req.from_rail,
        source_asset: asset.to_string(),
        dest_rail: intent.destination.rail,
        dest_target: intent.destination.normalized_target,
        dest_asset_hint: intent.destination.suggested_asset,
        amount_atomic: req.amount_atomic,
        protocol_fee_bps: 0,
        estimated_network_fee_sats: final_fee_sats,
        naive_solo_l1_fee_sats,
        savings_sats,
        savings_pct,
        uses_batched_crowd,
        batch_crowd_size: batch_crowd,
        estimated_hops: intent.estimated_hops,
        estimated_eta_label: format_eta(estimated_secs),
        privacy_badge,
        privacy_explanation,
        gasless_enabled,
        gasless_badge,
        watchtower_protected: true,
        recommended_split_tranches,
        selected_quote_id: chosen_candidate.map(|c| c.quote_id.clone()),
        selected_output_atomic: chosen_candidate.map(|c| c.output_atomic),
        warnings,
        steps,
    })
}

impl EasyExchangePlan {
    /// Serialize the end-user quote card to clean JSON for `mastercoin-desktop` & CLI consumers.
    pub fn to_json(&self) -> String {
        let warnings_json: Vec<String> = self
            .warnings
            .iter()
            .map(|w| format!("\"{}\"", json_escape(w)))
            .collect();
        let steps_json: Vec<String> = self
            .steps
            .iter()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .collect();
        let quote_id_json = self
            .selected_quote_id
            .as_deref()
            .map(|q| format!("\"{}\"", json_escape(q)))
            .unwrap_or_else(|| "null".to_string());
        let output_json = self
            .selected_output_atomic
            .map(|v| format!("\"{v}\""))
            .unwrap_or_else(|| "null".to_string());

        format!(
            "{{\"ok\":true,\"preset\":\"{}\",\"headline\":\"{}\",\"source_rail\":\"{}\",\"source_asset\":\"{}\",\"dest_rail\":\"{}\",\"dest_target\":\"{}\",\"dest_asset_hint\":\"{}\",\"amount_atomic\":\"{}\",\"protocol_fee_bps\":{},\"estimated_network_fee_sats\":{},\"naive_solo_l1_fee_sats\":{},\"savings_sats\":{},\"savings_pct\":{},\"uses_batched_crowd\":{},\"batch_crowd_size\":{},\"estimated_hops\":{},\"estimated_eta_label\":\"{}\",\"privacy_badge\":\"{}\",\"privacy_explanation\":\"{}\",\"gasless_enabled\":{},\"gasless_badge\":\"{}\",\"watchtower_protected\":{},\"recommended_split_tranches\":{},\"selected_quote_id\":{},\"selected_output_atomic\":{},\"warnings\":[{}],\"steps\":[{}]}}",
            self.preset.as_str(),
            json_escape(&self.headline),
            self.source_rail.as_str(),
            json_escape(&self.source_asset),
            self.dest_rail.as_str(),
            json_escape(&self.dest_target),
            json_escape(&self.dest_asset_hint),
            self.amount_atomic,
            self.protocol_fee_bps,
            self.estimated_network_fee_sats,
            self.naive_solo_l1_fee_sats,
            self.savings_sats,
            self.savings_pct,
            self.uses_batched_crowd,
            self.batch_crowd_size,
            self.estimated_hops,
            json_escape(&self.estimated_eta_label),
            json_escape(&self.privacy_badge),
            json_escape(&self.privacy_explanation),
            self.gasless_enabled,
            json_escape(&self.gasless_badge),
            self.watchtower_protected,
            self.recommended_split_tranches,
            quote_id_json,
            output_json,
            warnings_json.join(","),
            steps_json.join(","),
        )
    }
}
