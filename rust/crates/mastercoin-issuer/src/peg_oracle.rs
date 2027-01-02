//! Pure-`std` Phase B Oracle Heartbeat Aggregator, `MBTC-PROFILE-V2` Vault-Solvency
//! `backed_supply` Verifier, and `Type 61` (`PriceAttestation`) Transaction Builder
//! (`doc/mastercoin/PEG-DESIGN.md` §§5, 8.2, 8.5 & `doc/mastercoin/BITVM-WATCHER-DESIGN.md`,
//! issues #38 and #59).
//!
//! Zero external `crates.io` dependencies (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use mastercoin_tx::crypto::verify_bip340_schnorr;
use mastercoin_tx::{BuiltTransaction, QuantumHygienePolicy, UtxoInput};
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::hex;

use crate::ops::{attest_price, IssuerFunding};
use crate::peg_math::{compute_lower_median, MAX_INT_8_BYTES};

/// Maximum JSON payload size accepted from disk/CLI (`256 KiB` DoS bound).
pub const MAX_ORACLE_JSON_BYTES: usize = 256 * 1024;
/// Maximum number of distinct venue quotes processed in one heartbeat round.
pub const MAX_QUOTE_SOURCES: usize = 32;
/// Minimum BitVM2 challenge window (`21h` worst-case watcher pipeline budget, `BITVM-WATCHER-DESIGN.md` §4).
pub const BITVM2_MIN_CHALLENGE_WINDOW_SECS: u64 = 21 * 3600;
/// Minimum BIP-67 federation threshold (`m >= 2`).
pub const MIN_FEDERATION_THRESHOLD: u16 = 2;
/// Maximum BIP-67 federation signer count (`n <= 15`).
pub const MAX_FEDERATION_SIGNERS: u16 = 15;
/// Hard ceiling on future quote timestamp clock skew (`30s`).
pub const MAX_FUTURE_CLOCK_SKEW_SECS: u64 = 30;

/// Single spot BTC/USD quote sample (`price_1e8` = USD per 1.00000000 bond unit * `10^8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteSample {
    pub venue: String,
    pub price_1e8: u64,
    pub timestamp_unix: u64,
}

/// Fail-closed multi-venue aggregation policy for Phase B oracle heartbeats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteAggregationPolicy {
    /// Minimum distinct fresh venues required (`>= 3` recommended for outlier resistance).
    pub min_sources: usize,
    /// Maximum venues accepted (`<= MAX_QUOTE_SOURCES`).
    pub max_sources: usize,
    /// Maximum quote staleness relative to `now_unix` in seconds.
    pub max_quote_age_secs: u64,
    /// Maximum clock-ahead skew tolerated in seconds.
    pub max_future_skew_secs: u64,
    /// Maximum allowed spread (`(high - low) * 10_000 / median`) across the tightest
    /// `min_sources`-sized core quorum window containing the median.
    pub max_quorum_spread_bps: u64,
    /// Sanity floor on `price_1e8` (`>= 1`).
    pub min_price_1e8: u64,
    /// Sanity ceiling on `price_1e8` (`<= MAX_INT_8_BYTES`).
    pub max_price_1e8: u64,
}

impl Default for QuoteAggregationPolicy {
    fn default() -> Self {
        Self {
            min_sources: 3,
            max_sources: MAX_QUOTE_SOURCES,
            max_quote_age_secs: 300,
            max_future_skew_secs: 30,
            max_quorum_spread_bps: 250, // 2.50% core-quorum dispersion cap
            min_price_1e8: 100_000_000, // >= $1.00
            max_price_1e8: MAX_INT_8_BYTES,
        }
    }
}

impl QuoteAggregationPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.min_sources == 0 || self.min_sources > MAX_QUOTE_SOURCES {
            return Err(format!(
                "min_sources {} must be in 1..={}",
                self.min_sources, MAX_QUOTE_SOURCES
            ));
        }
        if self.max_sources < self.min_sources || self.max_sources > MAX_QUOTE_SOURCES {
            return Err(format!(
                "max_sources {} must be in {}..={}",
                self.max_sources, self.min_sources, MAX_QUOTE_SOURCES
            ));
        }
        if self.min_price_1e8 == 0
            || self.min_price_1e8 > self.max_price_1e8
            || self.max_price_1e8 > MAX_INT_8_BYTES
        {
            return Err("invalid min_price_1e8..=max_price_1e8 bounds".into());
        }
        if self.max_quorum_spread_bps > 10_000 {
            return Err("max_quorum_spread_bps must be <= 10000".into());
        }
        if self.max_future_skew_secs > MAX_FUTURE_CLOCK_SKEW_SECS {
            return Err(format!(
                "max_future_skew_secs {} must be <= {}",
                self.max_future_skew_secs, MAX_FUTURE_CLOCK_SKEW_SECS
            ));
        }
        Ok(())
    }
}

/// Verified multi-venue spot aggregation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregatedPriceQuote {
    pub price_1e8: u64,
    pub source_count: usize,
    pub quorum_spread_bps: u64,
    pub full_spread_bps: u64,
    pub outlier_venues: Vec<String>,
}

fn validate_venue_name(venue: &str) -> Result<String, String> {
    let trimmed = venue.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed != venue {
        return Err(format!(
            "quote venue {:?} must be trimmed non-empty ASCII (1..=64 bytes)",
            venue
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "quote venue {:?} contains invalid characters (allowed: [A-Za-z0-9_.-])",
            venue
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Aggregate multi-venue spot quotes into an outlier-resistant conservative lower-median.
///
/// Outlier resistance vs. broken-market safety:
/// - Computes `median_1e8 = sorted[(n - 1) / 2]` across all `n` validated fresh venues.
/// - Finds the tightest contiguous `min_sources`-venue window in sorted order that **contains
///   the median index** `(n - 1) / 2`, requiring its spread `(w_high - w_low) * 10_000 / median`
///   to be `<= max_quorum_spread_bps`.
/// - Thus 1 compromised/flash-wicked outlier out of 5 venues cannot DoS an honest 4-of-5 feed
///   (and is surfaced in `outlier_venues`), whereas a genuinely fractured market where no
///   `min_sources` core cluster agrees within `max_quorum_spread_bps` fails closed before signing.
pub fn aggregate_spot_quotes(
    samples: &[QuoteSample],
    policy: &QuoteAggregationPolicy,
    now_unix: u64,
) -> Result<AggregatedPriceQuote, String> {
    policy.validate()?;
    if samples.len() < policy.min_sources {
        return Err(format!(
            "insufficient quote sources: got {}, require >= {}",
            samples.len(),
            policy.min_sources
        ));
    }
    if samples.len() > policy.max_sources {
        return Err(format!(
            "too many quote sources: got {}, max {}",
            samples.len(),
            policy.max_sources
        ));
    }

    let mut seen_venues = BTreeSet::new();
    let mut ranked: Vec<(u64, String)> = Vec::with_capacity(samples.len());
    for q in samples {
        let norm_venue = validate_venue_name(&q.venue)?;
        if !seen_venues.insert(norm_venue) {
            return Err(format!("duplicate quote venue {:?} (case-insensitive)", q.venue));
        }
        if q.price_1e8 < policy.min_price_1e8 || q.price_1e8 > policy.max_price_1e8 {
            return Err(format!(
                "quote from {} price_1e8={} outside policy bounds {}..={}",
                q.venue, q.price_1e8, policy.min_price_1e8, policy.max_price_1e8
            ));
        }
        if q.timestamp_unix == 0 {
            return Err(format!("quote from {} has zero timestamp", q.venue));
        }
        let allowed_future_skew = policy.max_future_skew_secs.min(MAX_FUTURE_CLOCK_SKEW_SECS);
        if q.timestamp_unix > now_unix.saturating_add(allowed_future_skew) {
            return Err(format!(
                "quote from {} timestamp {} exceeds max future skew (+{}s from {})",
                q.venue, q.timestamp_unix, allowed_future_skew, now_unix
            ));
        }
        if now_unix.saturating_sub(q.timestamp_unix) > policy.max_quote_age_secs {
            return Err(format!(
                "quote from {} is stale ({}s old > max {}s)",
                q.venue,
                now_unix.saturating_sub(q.timestamp_unix),
                policy.max_quote_age_secs
            ));
        }
        ranked.push((q.price_1e8, q.venue.clone()));
    }

    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let prices: Vec<u64> = ranked.iter().map(|(p, _)| *p).collect();
    let median_idx = (prices.len() - 1) / 2;
    let median_1e8 = compute_lower_median(&prices)?;

    let full_diff = prices[prices.len() - 1] - prices[0];
    let full_spread_bps = ((full_diff as u128) * 10_000u128)
        .div_ceil(median_1e8 as u128)
        .min(u64::MAX as u128) as u64;

    let w = policy.min_sources.max(prices.len() / 2 + 1);
    let start_min = median_idx.saturating_add(1).saturating_sub(w);
    let start_max = median_idx.min(prices.len() - w);
    let mut best_window = (start_min, u64::MAX);
    for start in start_min..=start_max {
        let end = start + w - 1;
        let diff = prices[end] - prices[start];
        let spread = ((diff as u128) * 10_000u128)
            .div_ceil(median_1e8 as u128)
            .min(u64::MAX as u128) as u64;
        if spread < best_window.1 {
            best_window = (start, spread);
        }
    }

    let (best_start, quorum_spread_bps) = best_window;
    if quorum_spread_bps > policy.max_quorum_spread_bps {
        return Err(format!(
            "cross-venue quorum dispersion {} bps exceeds max_quorum_spread_bps {}",
            quorum_spread_bps, policy.max_quorum_spread_bps
        ));
    }

    // Any venue outside `max_quorum_spread_bps` distance from `median_1e8` (or outside the core
    // quorum cluster when exceeded) is flagged as an outlier for operator telemetry.
    let mut outlier_venues = Vec::new();
    for (idx, (p, venue)) in ranked.iter().enumerate() {
        let dist_bps = ((p.abs_diff(median_1e8) as u128) * 10_000u128).div_ceil(median_1e8 as u128);
        let in_best = idx >= best_start && idx < best_start + w;
        if !in_best && dist_bps > policy.max_quorum_spread_bps as u128 {
            outlier_venues.push(venue.clone());
        }
    }

    Ok(AggregatedPriceQuote {
        price_1e8: median_1e8,
        source_count: prices.len(),
        quorum_spread_bps,
        full_spread_bps,
        outlier_venues,
    })
}

/// Bridge backing mode mirrored byte-for-byte with `MBTC-PROFILE-V2`
/// (`mastercoin-bitvm-watcher::MbtcBackingMode`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeBackingModeSpec {
    FederationMultisig {
        bridge_name: String,
        threshold_m: u16,
        total_n: u16,
        bip67_vault_script_hash: [u8; 32],
        vault_address: String,
        por_max_stale_blocks: u64,
    },
    BitVm2 {
        bridge_name: String,
        instance_id: [u8; 32],
        setup_signer_count: u16,
        tranche_sats: u64,
        challenge_window_secs: u64,
        active_watcher_count: u16,
        security_council_note: Option<String>,
        watcher_max_stale_blocks: u64,
    },
}

/// Watcher-signed `MBTC-PROFILE-V2` bridge solvency profile consumed by Phase B peg oracles
/// when attesting `backed_supply` on `mBTC`-bonded pegged currencies (`PEG-DESIGN.md` §8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeBackingProfile {
    pub network: Network,
    pub property_id: u32,
    pub divisible: bool,
    pub freezing_enabled: bool,
    pub issuer_of_record_pubkey: [u8; 32],
    pub peg_issuer_pubkey: Option<[u8; 32]>,
    pub watcher_attestation_pubkey: [u8; 32],
    pub verified_vault_btc_sats: u64,
    pub total_mbtc_supply_sats: u64,
    pub pending_pegouts_sats: u64,
    pub blocks_since_last_attestation: u64,
    pub backing: BridgeBackingModeSpec,
    pub watcher_signature: [u8; 64],
}

fn network_byte(network: Network) -> u8 {
    match network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Regtest => 2,
    }
}

fn address_matches_network(parsed: &Address, network: Network) -> bool {
    if parsed.network == network {
        return true;
    }
    matches!(
        (parsed.network, network, &parsed.kind),
        (
            Network::Testnet,
            Network::Regtest,
            AddressKind::P2pkh(_) | AddressKind::P2sh(_)
        ) | (
            Network::Regtest,
            Network::Testnet,
            AddressKind::P2pkh(_) | AddressKind::P2sh(_)
        )
    )
}

fn check_vault_script_hash_commitment(
    vault_address: &str,
    network: Network,
    script_hash: &[u8; 32],
) -> Result<(), String> {
    let parsed = Address::parse(vault_address)
        .map_err(|e| format!("invalid federation vault_address {:?}: {}", vault_address, e))?;
    if !address_matches_network(&parsed, network) {
        return Err(format!(
            "federation vault_address network {:?} != {:?}",
            parsed.network, network
        ));
    }
    match parsed.kind {
        AddressKind::P2wsh(h) if h == *script_hash => Ok(()),
        AddressKind::P2sh(h) => {
            let mut redeem = [0u8; 34];
            redeem[0] = 0x00;
            redeem[1] = 0x20;
            redeem[2..34].copy_from_slice(script_hash);
            if hash160(&redeem) == h {
                Ok(())
            } else {
                Err("P2SH vault_address does not commit to bip67_vault_script_hash".into())
            }
        }
        AddressKind::P2wsh(_) => {
            Err("P2WSH vault_address witness program != bip67_vault_script_hash".into())
        }
        other => Err(format!(
            "federation vault_address must be P2WSH or P2SH-P2WSH, got {:?}",
            other
        )),
    }
}

impl BridgeBackingProfile {
    /// Compute the exact `MBTC-PROFILE-V2` SHA-256 digest matching
    /// `mastercoin-bitvm-watcher::MbtcPropertyProfile::canonical_digest`.
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"MBTC-PROFILE-V2");
        buf.push(network_byte(self.network));
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.push(u8::from(self.divisible));
        buf.push(u8::from(self.freezing_enabled));
        buf.extend_from_slice(&self.issuer_of_record_pubkey);
        match self.peg_issuer_pubkey {
            None => buf.push(0),
            Some(pk) => {
                buf.push(1);
                buf.extend_from_slice(&pk);
            }
        }
        buf.extend_from_slice(&self.watcher_attestation_pubkey);
        buf.extend_from_slice(&self.verified_vault_btc_sats.to_be_bytes());
        buf.extend_from_slice(&self.total_mbtc_supply_sats.to_be_bytes());
        buf.extend_from_slice(&self.pending_pegouts_sats.to_be_bytes());
        buf.extend_from_slice(&self.blocks_since_last_attestation.to_be_bytes());
        match &self.backing {
            BridgeBackingModeSpec::FederationMultisig {
                bridge_name,
                threshold_m,
                total_n,
                bip67_vault_script_hash,
                vault_address,
                por_max_stale_blocks,
            } => {
                buf.push(1);
                buf.extend_from_slice(&(bridge_name.len() as u32).to_be_bytes());
                buf.extend_from_slice(bridge_name.as_bytes());
                buf.extend_from_slice(&threshold_m.to_be_bytes());
                buf.extend_from_slice(&total_n.to_be_bytes());
                buf.extend_from_slice(bip67_vault_script_hash);
                buf.extend_from_slice(&(vault_address.len() as u32).to_be_bytes());
                buf.extend_from_slice(vault_address.as_bytes());
                buf.extend_from_slice(&por_max_stale_blocks.to_be_bytes());
            }
            BridgeBackingModeSpec::BitVm2 {
                bridge_name,
                instance_id,
                setup_signer_count,
                tranche_sats,
                challenge_window_secs,
                active_watcher_count,
                security_council_note,
                watcher_max_stale_blocks,
            } => {
                buf.push(2);
                buf.extend_from_slice(&(bridge_name.len() as u32).to_be_bytes());
                buf.extend_from_slice(bridge_name.as_bytes());
                buf.extend_from_slice(instance_id);
                buf.extend_from_slice(&setup_signer_count.to_be_bytes());
                buf.extend_from_slice(&tranche_sats.to_be_bytes());
                buf.extend_from_slice(&challenge_window_secs.to_be_bytes());
                buf.extend_from_slice(&active_watcher_count.to_be_bytes());
                match security_council_note {
                    None => buf.push(0),
                    Some(n) => {
                        buf.push(1);
                        buf.extend_from_slice(&(n.len() as u32).to_be_bytes());
                        buf.extend_from_slice(n.as_bytes());
                    }
                }
                buf.extend_from_slice(&watcher_max_stale_blocks.to_be_bytes());
            }
        }
        sha256(&buf)
    }
}

/// Oracle behavior when an **authenticated** watcher profile reports an undercollateralized,
/// stale, or halted bridge (`PEG-DESIGN.md` §8.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeShortfallPolicy {
    /// `PEG-DESIGN.md` §8.5 protocol behavior: keep attesting the true secondary-market
    /// `price_1e8` while setting `backed_supply = 0`, tripping the L1 dilution tripwire to
    /// freeze `Type 58` issuance and `Type 60` withdrawals without breaking `Type 59` redemptions.
    HaltBackedSupplyZero,
    /// Strict operator abort: refuse to build/sign a `Type 61` transaction on any bridge failure.
    Refuse,
}

/// Bond collateral source declaration for Phase B `Type 61` heartbeats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BondBackingSource {
    /// Non-bridge native L1 bond (e.g., `MSC` property `#1`): `backed_supply` is always `0`.
    NativeL1,
    /// Bridge-backed `mBTC` bond verified against a watcher-signed `MBTC-PROFILE-V2` receipt
    /// pinned to the operator's configured `expected_watcher_pubkey` (and optional
    /// `expected_peg_issuer_pubkey`).
    BridgeMbtc {
        expected_bond_property_id: u32,
        expected_watcher_pubkey: [u8; 32],
        expected_peg_issuer_pubkey: Option<[u8; 32]>,
        profile: BridgeBackingProfile,
        on_shortfall: BridgeShortfallPolicy,
    },
}

/// Verified `backed_supply` resolution for a `Type 61` heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackedSupplyResolution {
    pub backed_supply: u64,
    pub bridge_halted: bool,
    pub halt_reasons: Vec<String>,
}

/// Verify bond backing and compute `backed_supply` for `Type 61` (`PriceAttestation`).
///
/// Security boundary:
/// - **Authentication, pinned watcher key match, network, property ID, and key-separation failures
///   ALWAYS return `Err(...)`** regardless of `on_shortfall`, so an unauthenticated, self-signed,
///   or replayed file can never trick an oracle into signing an unsolicited `backed_supply = 0`
///   freeze transaction or forging arbitrary vault solvency.
/// - Only an **authenticated** watcher profile signed by `expected_watcher_pubkey` that fails
///   operational liveness/solvency (undercollateralized vault, stale PoR/watcher heartbeat, or
///   `active_watcher_count == 0`) triggers `BridgeShortfallPolicy::HaltBackedSupplyZero`.
pub fn resolve_backed_supply(
    source: &BondBackingSource,
    expected_network: Network,
) -> Result<BackedSupplyResolution, String> {
    match source {
        BondBackingSource::NativeL1 => Ok(BackedSupplyResolution {
            backed_supply: 0,
            bridge_halted: false,
            halt_reasons: Vec::new(),
        }),
        BondBackingSource::BridgeMbtc {
            expected_bond_property_id,
            expected_watcher_pubkey,
            expected_peg_issuer_pubkey,
            profile,
            on_shortfall,
        } => {
            let zero = [0u8; 32];
            if *expected_watcher_pubkey == zero {
                return Err(
                    "expected_watcher_pubkey must be non-zero for bridge bond verification".into(),
                );
            }
            if *expected_bond_property_id == 0 || profile.property_id != *expected_bond_property_id
            {
                return Err(format!(
                    "bridge profile property_id {} does not match expected bond_property {}",
                    profile.property_id, expected_bond_property_id
                ));
            }
            if profile.network != expected_network {
                return Err(format!(
                    "bridge profile network {:?} does not match oracle network {:?}",
                    profile.network, expected_network
                ));
            }
            if profile.issuer_of_record_pubkey == zero || profile.watcher_attestation_pubkey == zero
            {
                return Err("bridge profile pubkeys must be non-zero".into());
            }
            if profile.watcher_attestation_pubkey != *expected_watcher_pubkey {
                return Err(
                    "bridge profile watcher_attestation_pubkey does not match pinned watcher key"
                        .into(),
                );
            }
            if profile.issuer_of_record_pubkey == profile.watcher_attestation_pubkey {
                return Err(
                    "bridge issuer_of_record_pubkey must be distinct from watcher_attestation_pubkey"
                        .into(),
                );
            }
            let peg_pk = profile.peg_issuer_pubkey.ok_or(
                "bridge profile missing peg_issuer_pubkey (Phase B bridge bond requires distinct peg_issuer_pubkey separation)",
            )?;
            if peg_pk == zero
                || peg_pk == profile.issuer_of_record_pubkey
                || peg_pk == profile.watcher_attestation_pubkey
            {
                return Err(
                    "bridge peg_issuer_pubkey must be non-zero and distinct from bridge/watcher keys"
                        .into(),
                );
            }
            if let Some(expected_peg_pk) = expected_peg_issuer_pubkey {
                if *expected_peg_pk == zero
                    || *expected_peg_pk == profile.issuer_of_record_pubkey
                    || *expected_peg_pk == *expected_watcher_pubkey
                {
                    return Err(
                        "expected_peg_issuer_pubkey must be non-zero and distinct from bridge/watcher keys"
                            .into(),
                    );
                }
                if peg_pk != *expected_peg_pk {
                    return Err(
                        "bridge profile peg_issuer_pubkey does not match pinned expected_peg_issuer_pubkey"
                            .into(),
                    );
                }
            }

            let digest = profile.canonical_digest();
            let sig_ok = verify_bip340_schnorr(
                expected_watcher_pubkey,
                &digest,
                &profile.watcher_signature,
            )?;
            if !sig_ok {
                return Err("bridge profile BIP-340 watcher attestation signature invalid".into());
            }

            // Hard structural property invariants (never rotatable mid-life; reject immediately)
            if !profile.divisible {
                return Err("bridge bond property must be divisible (satoshi precision)".into());
            }
            if profile.freezing_enabled {
                return Err(
                    "bridge bond property has freezing_enabled=true (forbidden by BITVM-BRIDGE §4)"
                        .into(),
                );
            }

            let mut operational_failures = Vec::new();
            match &profile.backing {
                BridgeBackingModeSpec::FederationMultisig {
                    threshold_m,
                    total_n,
                    bip67_vault_script_hash,
                    vault_address,
                    por_max_stale_blocks,
                    ..
                } => {
                    if *threshold_m < MIN_FEDERATION_THRESHOLD
                        || *total_n < *threshold_m
                        || *total_n > MAX_FEDERATION_SIGNERS
                    {
                        return Err(format!(
                            "invalid federation quorum {}-of-{}",
                            threshold_m, total_n
                        ));
                    }
                    if *bip67_vault_script_hash == zero {
                        return Err("bip67_vault_script_hash must be non-zero".into());
                    }
                    check_vault_script_hash_commitment(
                        vault_address,
                        profile.network,
                        bip67_vault_script_hash,
                    )?;
                    if *por_max_stale_blocks == 0 {
                        return Err("por_max_stale_blocks must be > 0".into());
                    }
                    if profile.blocks_since_last_attestation > *por_max_stale_blocks {
                        operational_failures.push(format!(
                            "PoR attestation stale: {} blocks > max {}",
                            profile.blocks_since_last_attestation, por_max_stale_blocks
                        ));
                    }
                }
                BridgeBackingModeSpec::BitVm2 {
                    instance_id,
                    setup_signer_count,
                    tranche_sats,
                    challenge_window_secs,
                    active_watcher_count,
                    watcher_max_stale_blocks,
                    ..
                } => {
                    if *instance_id == zero
                        || *setup_signer_count < 2
                        || *tranche_sats == 0
                        || *challenge_window_secs < BITVM2_MIN_CHALLENGE_WINDOW_SECS
                        || *watcher_max_stale_blocks == 0
                    {
                        return Err(
                            "BitVM2 structural parameters invalid (instance_id/signers/tranche/window/max_stale)"
                                .into(),
                        );
                    }
                    if *active_watcher_count == 0 {
                        operational_failures
                            .push("BitVM2 active_watcher_count == 0 (bridge unmonitored)".into());
                    }
                    if profile.blocks_since_last_attestation > *watcher_max_stale_blocks {
                        operational_failures.push(format!(
                            "BitVM2 watcher heartbeat stale: {} blocks > max {}",
                            profile.blocks_since_last_attestation, watcher_max_stale_blocks
                        ));
                    }
                }
            }

            let liabilities = profile
                .total_mbtc_supply_sats
                .checked_add(profile.pending_pegouts_sats)
                .ok_or("bridge supply + pending_pegouts overflow")?;
            if profile.verified_vault_btc_sats < liabilities {
                operational_failures.push(format!(
                    "bridge undercollateralized: vault {} sats < supply {} + pending_pegouts {} = {} sats",
                    profile.verified_vault_btc_sats,
                    profile.total_mbtc_supply_sats,
                    profile.pending_pegouts_sats,
                    liabilities
                ));
            }

            if !operational_failures.is_empty() {
                return match on_shortfall {
                    BridgeShortfallPolicy::HaltBackedSupplyZero => Ok(BackedSupplyResolution {
                        backed_supply: 0,
                        bridge_halted: true,
                        halt_reasons: operational_failures,
                    }),
                    BridgeShortfallPolicy::Refuse => Err(format!(
                        "bridge solvency/liveness failed: {}",
                        operational_failures.join("; ")
                    )),
                };
            }

            let net_deliverable = profile
                .verified_vault_btc_sats
                .checked_sub(profile.pending_pegouts_sats)
                .ok_or("bridge pending_pegouts exceeds verified_vault_btc_sats")?;
            if net_deliverable > MAX_INT_8_BYTES {
                return Err("bridge net_deliverable_sats exceeds MAX_INT_8_BYTES".into());
            }

            Ok(BackedSupplyResolution {
                backed_supply: net_deliverable,
                bridge_halted: false,
                halt_reasons: Vec::new(),
            })
        }
    }
}

/// Complete Phase B oracle heartbeat request.
#[derive(Debug, Clone)]
pub struct OracleHeartbeatRequest {
    pub property_id: u32,
    pub quotes: Vec<QuoteSample>,
    pub quote_policy: QuoteAggregationPolicy,
    pub now_unix: u64,
    pub backing_source: BondBackingSource,
    /// Optional allow-list of the pegged property's active `oracles` addresses; when non-empty,
    /// the derived sender address of `funding.issuer_inputs[0]` must be present.
    pub authorized_oracles: Vec<String>,
    pub funding: IssuerFunding,
}

/// Built `Type 61` (`PriceAttestation`) transaction plus aggregation & solvency telemetry.
#[derive(Debug, Clone)]
pub struct OracleHeartbeatOutput {
    pub built: BuiltTransaction,
    pub sender_address: String,
    pub quote: AggregatedPriceQuote,
    pub backing: BackedSupplyResolution,
}

fn derive_utxo_sender_address(
    utxo: &UtxoInput,
    change_network: Network,
    backing_source: &BondBackingSource,
    authorized_oracles: &[String],
) -> Result<Address, String> {
    let sk = utxo
        .secret_key
        .as_ref()
        .ok_or("oracle sender UTXO[0] requires a signing key to derive/verify oracle address")?;
    if (sk.network == Network::Mainnet) != (change_network == Network::Mainnet) {
        return Err("cross-network mismatch between oracle WIF key and change_address".into());
    }
    // Base58 WIF `0xef` and Base58 P2PKH/P2SH share version bytes between Testnet and Regtest;
    // disambiguate `bcrt1...` vs `tb1...` from Bech32 change_address, bridge profile, or allow-list.
    let allowlist_regtest = authorized_oracles
        .iter()
        .any(|a| Address::parse(a).map(|p| p.network == Network::Regtest).unwrap_or(false));
    let net = if sk.network == Network::Mainnet {
        Network::Mainnet
    } else if change_network == Network::Regtest
        || allowlist_regtest
        || matches!(
            backing_source,
            BondBackingSource::BridgeMbtc { profile, .. } if profile.network == Network::Regtest
        )
    {
        Network::Regtest
    } else {
        sk.network
    };
    match utxo.kind {
        mastercoin_tx::SpendingKind::P2pkh => Ok(Address {
            network: net,
            kind: AddressKind::P2pkh(hash160(&sk.sec1_pubkey_bytes())),
        }),
        mastercoin_tx::SpendingKind::P2shP2wpkh => {
            if !sk.compressed {
                return Err("P2SH-P2WPKH oracle UTXO requires compressed secret key".into());
            }
            Ok(Address::p2sh_p2wpkh_from_pubkey(&sk.compressed_pubkey(), net))
        }
        mastercoin_tx::SpendingKind::P2wpkh => {
            if !sk.compressed {
                return Err("P2WPKH oracle UTXO requires compressed secret key".into());
            }
            Ok(Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), net))
        }
        mastercoin_tx::SpendingKind::P2tr => {
            if !sk.compressed {
                return Err("P2TR oracle UTXO requires compressed secret key".into());
            }
            Ok(Address::p2tr_from_xonly(&sk.taproot_output_xonly(), net))
        }
    }
}

/// Aggregate multi-venue spot quotes, verify bridge `backed_supply`, enforce oracle sender
/// membership and quantum hygiene, and build/sign a `Type 61` (`PriceAttestation`) transaction.
pub fn build_oracle_heartbeat_tx(
    req: &OracleHeartbeatRequest,
) -> Result<OracleHeartbeatOutput, String> {
    if req.property_id == 0 {
        return Err("property_id must be > 0".into());
    }
    let first_input = req
        .funding
        .issuer_inputs
        .first()
        .ok_or("oracle funding requires at least one sender UTXO")?;
    let sender_addr = derive_utxo_sender_address(
        first_input,
        req.funding.change_address.network,
        &req.backing_source,
        &req.authorized_oracles,
    )?;
    let sender_str = sender_addr.encode();

    if !req.authorized_oracles.is_empty() && !req.authorized_oracles.iter().any(|a| a == &sender_str)
    {
        return Err(format!(
            "oracle sender {} is not in authorized_oracles set",
            sender_str
        ));
    }

    let quote = aggregate_spot_quotes(&req.quotes, &req.quote_policy, req.now_unix)?;
    let backing = resolve_backed_supply(&req.backing_source, sender_addr.network)?;
    let built = attest_price(
        req.property_id,
        quote.price_1e8,
        backing.backed_supply,
        &req.funding,
    )?;

    Ok(OracleHeartbeatOutput {
        built,
        sender_address: sender_str,
        quote,
        backing,
    })
}

/// Construct an [`IssuerFunding`] for an oracle heartbeat with `StrictAtRest` quantum hygiene
/// enabled by default (`HASH-ONLY-CRYPTO-RESILIENCE.md` §3).
pub fn strict_oracle_funding(
    oracle_inputs: Vec<UtxoInput>,
    fee_inputs: Vec<UtxoInput>,
    change_address: Address,
    fee_rate_sat_vb: u64,
) -> IssuerFunding {
    IssuerFunding::new(oracle_inputs, fee_inputs, change_address, fee_rate_sat_vb)
        .with_quantum_hygiene(QuantumHygienePolicy::StrictAtRest)
}

// ---------------------------------------------------------------------------
// Strict bounded pure-std JSON parsers for CLI quote files & bridge profiles
// ---------------------------------------------------------------------------

const MAX_JSON_NESTING: usize = 32;

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn skip_json_string(b: &[u8], start: usize) -> Option<usize> {
    if start >= b.len() || b[start] != b'"' {
        return None;
    }
    let mut i = start + 1;
    while i < b.len() {
        match b[i] {
            b'"' => return Some(i + 1),
            b'\\' => {
                if i + 1 >= b.len() {
                    return None;
                }
                let esc = b[i + 1];
                if !matches!(
                    esc,
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' | b'u'
                ) {
                    return None;
                }
                if esc == b'u' {
                    if i + 5 >= b.len()
                        || !b[i + 2..=i + 5].iter().all(|c| c.is_ascii_hexdigit())
                    {
                        return None;
                    }
                    i += 6;
                } else {
                    i += 2;
                }
            }
            c if c < 0x20 => return None,
            _ => i += 1,
        }
    }
    None
}

fn skip_json_value(s: &str, start: usize) -> Option<usize> {
    let b = s.as_bytes();
    if start >= b.len() {
        return None;
    }
    match b[start] {
        b'"' => skip_json_string(b, start),
        b'{' | b'[' => {
            let mut stack: Vec<u8> = Vec::with_capacity(8);
            let mut i = start;
            while i < b.len() {
                match b[i] {
                    b'"' => {
                        i = skip_json_string(b, i)?;
                        continue;
                    }
                    b'{' | b'[' => {
                        if stack.len() >= MAX_JSON_NESTING {
                            return None;
                        }
                        stack.push(b[i]);
                    }
                    b'}' => {
                        if stack.pop() != Some(b'{') {
                            return None;
                        }
                        if stack.is_empty() {
                            return Some(i + 1);
                        }
                    }
                    b']' => {
                        if stack.pop() != Some(b'[') {
                            return None;
                        }
                        if stack.is_empty() {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < b.len()
                && matches!(
                    b[i],
                    b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E' | b'a'..=b'z'
                )
            {
                i += 1;
            }
            if i == start {
                return None;
            }
            if i < b.len() && !matches!(b[i], b',' | b'}' | b']') && !b[i].is_ascii_whitespace() {
                return None;
            }
            Some(i)
        }
    }
}

/// Strictly parse a single top-level JSON object `{ ... }` into a duplicate-free field map,
/// rejecting duplicate keys, missing/extra/trailing commas, mismatched brackets, and trailing bytes.
fn parse_json_top_object<'a>(
    obj: &'a str,
) -> Result<std::collections::BTreeMap<&'a str, &'a str>, String> {
    let trimmed = obj.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'{' {
        return Err("expected JSON object".into());
    }
    let mut map = std::collections::BTreeMap::new();
    let mut i = skip_ws(bytes, 1);
    if i < bytes.len() && bytes[i] == b'}' {
        if i + 1 != bytes.len() {
            return Err("unexpected trailing bytes after JSON object".into());
        }
        return Ok(map);
    }

    loop {
        if i >= bytes.len() || bytes[i] != b'"' {
            return Err("malformed JSON object key".into());
        }
        let key_end = skip_json_string(bytes, i).ok_or("unterminated or invalid JSON key")?;
        let raw_key = &trimmed[i + 1..key_end - 1];
        if raw_key.contains('\\') {
            return Err("JSON object key contains unsupported escape".into());
        }
        i = skip_ws(bytes, key_end);
        if i >= bytes.len() || bytes[i] != b':' {
            return Err("expected ':' after JSON key".into());
        }
        i = skip_ws(bytes, i + 1);
        let val_end = skip_json_value(trimmed, i).ok_or("malformed or unterminated JSON value")?;
        let val_slice = trimmed[i..val_end].trim();
        if map.insert(raw_key, val_slice).is_some() {
            return Err(format!("duplicate JSON key {:?} rejected", raw_key));
        }
        i = skip_ws(bytes, val_end);
        if i >= bytes.len() {
            return Err("unterminated JSON object".into());
        }
        match bytes[i] {
            b',' => {
                i = skip_ws(bytes, i + 1);
                if i >= bytes.len() || bytes[i] == b'}' {
                    return Err("trailing comma in JSON object".into());
                }
            }
            b'}' => {
                if i + 1 != bytes.len() {
                    return Err("unexpected trailing bytes after JSON object".into());
                }
                return Ok(map);
            }
            _ => return Err("expected ',' or '}' after JSON field value".into()),
        }
    }
}

fn map_req_str(
    fields: &std::collections::BTreeMap<&str, &str>,
    key: &str,
) -> Result<String, String> {
    let raw = fields
        .get(key)
        .copied()
        .ok_or_else(|| format!("missing JSON field {:?}", key))?;
    if raw.len() < 2 || !raw.starts_with('"') || !raw.ends_with('"') {
        return Err(format!("JSON field {:?} must be a string", key));
    }
    let inner = &raw[1..raw.len() - 1];
    if inner.contains('\\') {
        return Err(format!("JSON field {:?} contains unsupported escape", key));
    }
    Ok(inner.to_string())
}

fn map_opt_str(
    fields: &std::collections::BTreeMap<&str, &str>,
    key: &str,
) -> Result<Option<String>, String> {
    let Some(&raw) = fields.get(key) else {
        return Ok(None);
    };
    if raw == "null" {
        return Ok(None);
    }
    if raw.len() < 2 || !raw.starts_with('"') || !raw.ends_with('"') {
        return Err(format!("JSON field {:?} must be string or null", key));
    }
    let inner = &raw[1..raw.len() - 1];
    if inner.contains('\\') {
        return Err(format!("JSON field {:?} contains unsupported escape", key));
    }
    Ok(Some(inner.to_string()))
}

fn map_req_u64(fields: &std::collections::BTreeMap<&str, &str>, key: &str) -> Result<u64, String> {
    let raw = fields
        .get(key)
        .copied()
        .ok_or_else(|| format!("missing JSON field {:?}", key))?;
    raw.parse::<u64>()
        .map_err(|_| format!("JSON field {:?} is not a valid u64: {:?}", key, raw))
}

fn map_req_bool(
    fields: &std::collections::BTreeMap<&str, &str>,
    key: &str,
) -> Result<bool, String> {
    let raw = fields
        .get(key)
        .copied()
        .ok_or_else(|| format!("missing JSON field {:?}", key))?;
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("JSON field {:?} must be boolean", key)),
    }
}

fn parse_hex32(field: &str, s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err(format!("{} must be 64 hex chars", field));
    }
    let bytes = hex::decode(s).map_err(|_| format!("{} invalid hex", field))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_hex64(field: &str, s: &str) -> Result<[u8; 64], String> {
    if s.len() != 128 {
        return Err(format!("{} must be 128 hex chars", field));
    }
    let bytes = hex::decode(s).map_err(|_| format!("{} invalid hex", field))?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Parse a JSON array of quote objects `[{"venue":"kraken","price_1e8":9500000000000,"timestamp_unix":1700000000}, ...]`.
pub fn parse_quotes_json(raw: &str) -> Result<Vec<QuoteSample>, String> {
    if raw.len() > MAX_ORACLE_JSON_BYTES {
        return Err("quotes JSON exceeds 256 KiB cap".into());
    }
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'[' {
        return Err("quotes JSON must be a top-level array".into());
    }
    let mut i = skip_ws(bytes, 1);
    let mut out = Vec::new();
    if i < bytes.len() && bytes[i] == b']' {
        if i + 1 != bytes.len() {
            return Err("unexpected trailing bytes after quotes JSON array".into());
        }
        return Ok(out);
    }

    loop {
        if i >= bytes.len() || bytes[i] != b'{' {
            return Err("quotes JSON array element must be an object".into());
        }
        let end = skip_json_value(trimmed, i).ok_or("unterminated or malformed quote JSON object")?;
        let elem = &trimmed[i..end];
        let fields = parse_json_top_object(elem)?;
        out.push(QuoteSample {
            venue: map_req_str(&fields, "venue")?,
            price_1e8: map_req_u64(&fields, "price_1e8")?,
            timestamp_unix: map_req_u64(&fields, "timestamp_unix")?,
        });
        if out.len() > MAX_QUOTE_SOURCES {
            return Err("quotes JSON exceeds MAX_QUOTE_SOURCES".into());
        }
        i = skip_ws(bytes, end);
        if i >= bytes.len() {
            return Err("unterminated quotes JSON array".into());
        }
        match bytes[i] {
            b',' => {
                i = skip_ws(bytes, i + 1);
                if i >= bytes.len() || bytes[i] == b']' {
                    return Err("trailing comma in quotes JSON array".into());
                }
            }
            b']' => {
                if i + 1 != bytes.len() {
                    return Err("unexpected trailing bytes after quotes JSON array".into());
                }
                return Ok(out);
            }
            _ => return Err("expected ',' or ']' in quotes JSON array".into()),
        }
    }
}

/// Parse a watcher-signed `MBTC-PROFILE-V2` JSON profile from disk/CLI.
pub fn parse_bridge_profile_json(raw: &str) -> Result<BridgeBackingProfile, String> {
    if raw.len() > MAX_ORACLE_JSON_BYTES {
        return Err("bridge profile JSON exceeds 256 KiB cap".into());
    }
    let fields = parse_json_top_object(raw)?;
    let network = match map_req_str(&fields, "network")?.to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Network::Mainnet,
        "testnet" | "test" | "signet" => Network::Testnet,
        "regtest" => Network::Regtest,
        other => return Err(format!("unknown bridge profile network {:?}", other)),
    };
    let property_id = u32::try_from(map_req_u64(&fields, "property_id")?)
        .map_err(|_| "property_id exceeds u32")?;
    let divisible = map_req_bool(&fields, "divisible")?;
    let freezing_enabled = map_req_bool(&fields, "freezing_enabled")?;
    let issuer_of_record_pubkey = parse_hex32(
        "issuer_of_record_pubkey",
        &map_req_str(&fields, "issuer_of_record_pubkey")?,
    )?;
    let peg_issuer_pubkey = match map_opt_str(&fields, "peg_issuer_pubkey")? {
        Some(h) => Some(parse_hex32("peg_issuer_pubkey", &h)?),
        None => None,
    };
    let watcher_attestation_pubkey = parse_hex32(
        "watcher_attestation_pubkey",
        &map_req_str(&fields, "watcher_attestation_pubkey")?,
    )?;
    let verified_vault_btc_sats = map_req_u64(&fields, "verified_vault_btc_sats")?;
    let total_mbtc_supply_sats = map_req_u64(&fields, "total_mbtc_supply_sats")?;
    let pending_pegouts_sats = map_req_u64(&fields, "pending_pegouts_sats")?;
    let blocks_since_last_attestation = map_req_u64(&fields, "blocks_since_last_attestation")?;
    let watcher_signature =
        parse_hex64("watcher_signature", &map_req_str(&fields, "watcher_signature")?)?;

    let mode = map_req_str(&fields, "mode")?;
    let backing = match mode.as_str() {
        "federation" => BridgeBackingModeSpec::FederationMultisig {
            bridge_name: map_req_str(&fields, "bridge_name")?,
            threshold_m: u16::try_from(map_req_u64(&fields, "threshold_m")?)
                .map_err(|_| "threshold_m exceeds u16")?,
            total_n: u16::try_from(map_req_u64(&fields, "total_n")?)
                .map_err(|_| "total_n exceeds u16")?,
            bip67_vault_script_hash: parse_hex32(
                "bip67_vault_script_hash",
                &map_req_str(&fields, "bip67_vault_script_hash")?,
            )?,
            vault_address: map_req_str(&fields, "vault_address")?,
            por_max_stale_blocks: map_req_u64(&fields, "max_stale_blocks")?,
        },
        "bitvm2" => BridgeBackingModeSpec::BitVm2 {
            bridge_name: map_req_str(&fields, "bridge_name")?,
            instance_id: parse_hex32("instance_id", &map_req_str(&fields, "instance_id")?)?,
            setup_signer_count: u16::try_from(map_req_u64(&fields, "setup_signer_count")?)
                .map_err(|_| "setup_signer_count exceeds u16")?,
            tranche_sats: map_req_u64(&fields, "tranche_sats")?,
            challenge_window_secs: map_req_u64(&fields, "challenge_window_secs")?,
            active_watcher_count: u16::try_from(map_req_u64(&fields, "active_watcher_count")?)
                .map_err(|_| "active_watcher_count exceeds u16")?,
            security_council_note: map_opt_str(&fields, "security_council_note")?,
            watcher_max_stale_blocks: map_req_u64(&fields, "max_stale_blocks")?,
        },
        other => return Err(format!("unknown bridge mode {:?} (expected federation|bitvm2)", other)),
    };

    Ok(BridgeBackingProfile {
        network,
        property_id,
        divisible,
        freezing_enabled,
        issuer_of_record_pubkey,
        peg_issuer_pubkey,
        watcher_attestation_pubkey,
        verified_vault_btc_sats,
        total_mbtc_supply_sats,
        pending_pegouts_sats,
        blocks_since_last_attestation,
        backing,
        watcher_signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_tx::{SecretKey, SpendingKind};
    use mastercoin_wire::{OmniPayload, OutPoint};

    fn sk(seed: u8) -> SecretKey {
        SecretKey::from_bytes([seed; 32], Network::Regtest).unwrap()
    }

    fn signed_bitvm2_profile(
        watcher_sk: &SecretKey,
        vault_sats: u64,
        supply_sats: u64,
        pending_sats: u64,
        stale_blocks: u64,
    ) -> BridgeBackingProfile {
        let issuer_pk = sk(0x11).xonly_pubkey();
        let peg_pk = sk(0x22).xonly_pubkey();
        let watcher_pk = watcher_sk.xonly_pubkey();
        let mut profile = BridgeBackingProfile {
            network: Network::Regtest,
            property_id: 3,
            divisible: true,
            freezing_enabled: false,
            issuer_of_record_pubkey: issuer_pk,
            peg_issuer_pubkey: Some(peg_pk),
            watcher_attestation_pubkey: watcher_pk,
            verified_vault_btc_sats: vault_sats,
            total_mbtc_supply_sats: supply_sats,
            pending_pegouts_sats: pending_sats,
            blocks_since_last_attestation: stale_blocks,
            backing: BridgeBackingModeSpec::BitVm2 {
                bridge_name: "Clementine-BitVM2".into(),
                instance_id: [0xAB; 32],
                setup_signer_count: 5,
                tranche_sats: 100_000_000,
                challenge_window_secs: 36 * 3600,
                active_watcher_count: 3,
                security_council_note: None,
                watcher_max_stale_blocks: 144,
            },
            watcher_signature: [0u8; 64],
        };
        let digest = profile.canonical_digest();
        profile.watcher_signature = watcher_sk.sign_bip340(&digest).unwrap();
        profile
    }

    #[test]
    fn test_quote_median_resists_single_rogue_outlier_and_halts_on_fractured_quorum() {
        let now = 1_700_000_100;
        let policy = QuoteAggregationPolicy::default(); // min_sources=3, max_quorum_spread_bps=250

        // 4 honest venues around $95,000 + 1 rogue venue at $999,999 -> median $95,010, rogue flagged!
        let quotes = vec![
            QuoteSample {
                venue: "kraken".into(),
                price_1e8: 95_000_0000_0000,
                timestamp_unix: now - 10,
            },
            QuoteSample {
                venue: "coinbase".into(),
                price_1e8: 95_010_0000_0000,
                timestamp_unix: now - 5,
            },
            QuoteSample {
                venue: "bitstamp".into(),
                price_1e8: 95_030_0000_0000,
                timestamp_unix: now - 8,
            },
            QuoteSample {
                venue: "gemini".into(),
                price_1e8: 94_990_0000_0000,
                timestamp_unix: now - 3,
            },
            QuoteSample {
                venue: "rogue-dex".into(),
                price_1e8: 999_999_0000_0000,
                timestamp_unix: now - 1,
            },
        ];
        let agg = aggregate_spot_quotes(&quotes, &policy, now).unwrap();
        assert_eq!(agg.price_1e8, 95_010_0000_0000);
        assert!(agg.quorum_spread_bps <= 10);
        assert_eq!(agg.outlier_venues, vec!["rogue-dex".to_string()]);

        // Sub-bps excess above max_quorum_spread_bps=0 must fail closed (div_ceil, not floor!)
        let zero_spread_policy = QuoteAggregationPolicy {
            max_quorum_spread_bps: 0,
            ..policy.clone()
        };
        assert!(aggregate_spot_quotes(&quotes[..3], &zero_spread_policy, now).is_err());

        // Case-insensitive duplicate venue must fail closed
        let mut dup = quotes[..3].to_vec();
        dup[2].venue = "KRAKEN".into();
        assert!(aggregate_spot_quotes(&dup, &policy, now).is_err());

        // Stale quote must fail closed
        let mut stale = quotes[..3].to_vec();
        stale[1].timestamp_unix = now - 301;
        assert!(aggregate_spot_quotes(&stale, &policy, now).is_err());

        // Fractured 3-way market ($75k, $95k, $115k) exceeds 250 bps across all 3-venue clusters -> fails closed!
        let fractured = vec![
            QuoteSample {
                venue: "kraken".into(),
                price_1e8: 75_000_0000_0000,
                timestamp_unix: now,
            },
            QuoteSample {
                venue: "coinbase".into(),
                price_1e8: 95_000_0000_0000,
                timestamp_unix: now,
            },
            QuoteSample {
                venue: "bitstamp".into(),
                price_1e8: 115_000_0000_0000,
                timestamp_unix: now,
            },
        ];
        assert!(aggregate_spot_quotes(&fractured, &policy, now).is_err());

        // [H-2] 50/50 split market (3 feeds at $1.00 and 3 feeds at $100,000.00 with min_sources=3)
        // MUST fail closed under strict-majority quorum window (w = max(3, 6/2 + 1) = 4), never signing $1.00!
        let split_50_50 = vec![
            QuoteSample {
                venue: "v1".into(),
                price_1e8: 1_0000_0000,
                timestamp_unix: now,
            },
            QuoteSample {
                venue: "v2".into(),
                price_1e8: 1_0000_0000,
                timestamp_unix: now,
            },
            QuoteSample {
                venue: "v3".into(),
                price_1e8: 1_0000_0000,
                timestamp_unix: now,
            },
            QuoteSample {
                venue: "v4".into(),
                price_1e8: 100_000_0000_0000,
                timestamp_unix: now,
            },
            QuoteSample {
                venue: "v5".into(),
                price_1e8: 100_000_0000_0000,
                timestamp_unix: now,
            },
            QuoteSample {
                venue: "v6".into(),
                price_1e8: 100_000_0000_0000,
                timestamp_unix: now,
            },
        ];
        assert!(
            aggregate_spot_quotes(&split_50_50, &policy, now).is_err(),
            "50/50 split market must fail closed instead of signing $1.00/BTC"
        );

        // [H-2] Future timestamp beyond now + 30s (or policy with max_future_skew_secs > 30) MUST fail closed
        let mut future_quote = quotes[..3].to_vec();
        future_quote[0].timestamp_unix = now + 31;
        assert!(aggregate_spot_quotes(&future_quote, &policy, now).is_err());
        future_quote[0].timestamp_unix = now + 30;
        assert!(aggregate_spot_quotes(&future_quote, &policy, now).is_ok());

        let lax_skew_policy = QuoteAggregationPolicy {
            max_future_skew_secs: 31,
            ..policy
        };
        assert!(aggregate_spot_quotes(&future_quote, &lax_skew_policy, now).is_err());
    }

    #[test]
    fn test_bridge_backed_supply_auth_boundary_and_section_8_5_halt_behavior() {
        let watcher_sk = sk(0x33);
        let pinned_pk = watcher_sk.xonly_pubkey();
        let expected_peg_pk = sk(0x22).xonly_pubkey();
        let healthy = signed_bitvm2_profile(&watcher_sk, 250_000_000, 200_000_000, 30_000_000, 12);

        // Net deliverable = 250M - 30M = 220M sats (>= 200M supply)
        let res = resolve_backed_supply(
            &BondBackingSource::BridgeMbtc {
                expected_bond_property_id: 3,
                expected_watcher_pubkey: pinned_pk,
                expected_peg_issuer_pubkey: Some(expected_peg_pk),
                profile: healthy.clone(),
                on_shortfall: BridgeShortfallPolicy::HaltBackedSupplyZero,
            },
            Network::Regtest,
        )
        .unwrap();
        assert_eq!(res.backed_supply, 220_000_000);
        assert!(!res.bridge_halted);

        // [H-1] Wrong pinned expected_peg_issuer_pubkey MUST fail closed even under HaltBackedSupplyZero!
        assert!(resolve_backed_supply(
            &BondBackingSource::BridgeMbtc {
                expected_bond_property_id: 3,
                expected_watcher_pubkey: pinned_pk,
                expected_peg_issuer_pubkey: Some(sk(0x77).xonly_pubkey()),
                profile: healthy.clone(),
                on_shortfall: BridgeShortfallPolicy::HaltBackedSupplyZero,
            },
            Network::Regtest,
        )
        .is_err());

        // [H-1] Watcher-signed profile omitting peg_issuer_pubkey (None) MUST fail closed!
        let mut no_peg_pk = healthy.clone();
        no_peg_pk.peg_issuer_pubkey = None;
        let d_none = no_peg_pk.canonical_digest();
        no_peg_pk.watcher_signature = watcher_sk.sign_bip340(&d_none).unwrap();
        assert!(resolve_backed_supply(
            &BondBackingSource::BridgeMbtc {
                expected_bond_property_id: 3,
                expected_watcher_pubkey: pinned_pk,
                expected_peg_issuer_pubkey: None,
                profile: no_peg_pk,
                on_shortfall: BridgeShortfallPolicy::HaltBackedSupplyZero,
            },
            Network::Regtest,
        )
        .is_err());

        // Zero expected_watcher_pubkey MUST fail closed!
        assert!(resolve_backed_supply(
            &BondBackingSource::BridgeMbtc {
                expected_bond_property_id: 3,
                expected_watcher_pubkey: [0u8; 32],
                expected_peg_issuer_pubkey: None,
                profile: healthy.clone(),
                on_shortfall: BridgeShortfallPolicy::HaltBackedSupplyZero,
            },
            Network::Regtest,
        )
        .is_err());

        // Self-signed rogue profile (valid BIP-340 signature under attacker throwaway key!)
        // MUST return Err even under HaltBackedSupplyZero!
        let rogue_sk = sk(0x99);
        let rogue_signed = signed_bitvm2_profile(&rogue_sk, 0, 200_000_000, 0, 1);
        assert!(resolve_backed_supply(
            &BondBackingSource::BridgeMbtc {
                expected_bond_property_id: 3,
                expected_watcher_pubkey: pinned_pk,
                expected_peg_issuer_pubkey: None,
                profile: rogue_signed,
                on_shortfall: BridgeShortfallPolicy::HaltBackedSupplyZero,
            },
            Network::Regtest,
        )
        .is_err());

        // Tampered vault balance without watcher key MUST return Err even under HaltBackedSupplyZero!
        let mut forged = healthy.clone();
        forged.verified_vault_btc_sats = 10_000_000;
        assert!(resolve_backed_supply(
            &BondBackingSource::BridgeMbtc {
                expected_bond_property_id: 3,
                expected_watcher_pubkey: pinned_pk,
                expected_peg_issuer_pubkey: None,
                profile: forged,
                on_shortfall: BridgeShortfallPolicy::HaltBackedSupplyZero,
            },
            Network::Regtest,
        )
        .is_err());

        // Cross-property replay (profile signed for #3 used on #9) MUST return Err!
        assert!(resolve_backed_supply(
            &BondBackingSource::BridgeMbtc {
                expected_bond_property_id: 9,
                expected_watcher_pubkey: pinned_pk,
                expected_peg_issuer_pubkey: None,
                profile: healthy,
                on_shortfall: BridgeShortfallPolicy::HaltBackedSupplyZero,
            },
            Network::Regtest,
        )
        .is_err());

        // Authenticated watcher report of vault shortfall -> HaltBackedSupplyZero sets backed_supply=0
        let shortfall =
            signed_bitvm2_profile(&watcher_sk, 180_000_000, 200_000_000, 10_000_000, 12);
        let halted = resolve_backed_supply(
            &BondBackingSource::BridgeMbtc {
                expected_bond_property_id: 3,
                expected_watcher_pubkey: pinned_pk,
                expected_peg_issuer_pubkey: Some(expected_peg_pk),
                profile: shortfall.clone(),
                on_shortfall: BridgeShortfallPolicy::HaltBackedSupplyZero,
            },
            Network::Regtest,
        )
        .unwrap();
        assert_eq!(halted.backed_supply, 0);
        assert!(halted.bridge_halted);

        // Under Refuse policy, the same shortfall returns Err
        assert!(resolve_backed_supply(
            &BondBackingSource::BridgeMbtc {
                expected_bond_property_id: 3,
                expected_watcher_pubkey: pinned_pk,
                expected_peg_issuer_pubkey: Some(expected_peg_pk),
                profile: shortfall,
                on_shortfall: BridgeShortfallPolicy::Refuse,
            },
            Network::Regtest,
        )
        .is_err());
    }

    #[test]
    fn test_strict_json_rejects_duplicate_keys_smuggling_and_malformed_syntax() {
        // Duplicate key smuggling rejected
        assert!(parse_quotes_json(
            r#"[{"venue":"kraken","price_1e8":9500000000000,"price_1e8":1,"timestamp_unix":10}]"#
        )
        .is_err());
        // Concatenated arrays / trailing garbage rejected
        assert!(parse_quotes_json(
            r#"[{"venue":"kraken","price_1e8":9500000000000,"timestamp_unix":10}] [{"venue":"x","price_1e8":1,"timestamp_unix":10}]"#
        )
        .is_err());
        // Missing comma, trailing comma, double comma, empty primitive, mismatched nested brackets rejected
        assert!(parse_quotes_json(
            r#"[{"venue":"kraken" "price_1e8":9500000000000,"timestamp_unix":10}]"#
        )
        .is_err());
        assert!(parse_quotes_json(
            r#"[{"venue":"kraken","price_1e8":9500000000000,"timestamp_unix":10,}]"#
        )
        .is_err());
        assert!(parse_quotes_json(
            r#"[{"venue":"kraken","price_1e8":9500000000000,"timestamp_unix":10},]"#
        )
        .is_err());
        assert!(parse_quotes_json(
            r#"[{"extra": ,"venue":"kraken","price_1e8":9500000000000,"timestamp_unix":10}]"#
        )
        .is_err());
        assert!(parse_quotes_json(
            r#"[{"extra":[ } ],"venue":"kraken","price_1e8":9500000000000,"timestamp_unix":10}]"#
        )
        .is_err());
        // Valid extra nested metadata object still parses cleanly
        let parsed = parse_quotes_json(
            r#"[{"meta":{"pair":"BTC/USD","tags":["spot"]},"venue":"kraken","price_1e8":9500000000000,"timestamp_unix":1700000000}]"#,
        )
        .unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].venue, "kraken");
    }

    #[test]
    fn test_build_oracle_heartbeat_tx_enforces_strict_hygiene_and_keeps_live_price_on_halt() {
        let oracle_sk = sk(0x51);
        let oracle_addr =
            Address::p2wpkh_from_pubkey(&oracle_sk.compressed_pubkey(), Network::Regtest);
        let fresh_change =
            Address::p2wpkh_from_pubkey(&sk(0x52).compressed_pubkey(), Network::Regtest);
        let p2tr_change =
            Address::p2tr_from_xonly(&sk(0x53).taproot_output_xonly(), Network::Regtest);

        let watcher_sk = sk(0x33);
        let shortfall =
            signed_bitvm2_profile(&watcher_sk, 150_000_000, 200_000_000, 0, 10);

        let now = 1_700_000_500;
        let quotes = vec![
            QuoteSample {
                venue: "kraken".into(),
                price_1e8: 92_500_0000_0000,
                timestamp_unix: now - 2,
            },
            QuoteSample {
                venue: "coinbase".into(),
                price_1e8: 92_520_0000_0000,
                timestamp_unix: now - 4,
            },
            QuoteSample {
                venue: "bitstamp".into(),
                price_1e8: 92_490_0000_0000,
                timestamp_unix: now - 1,
            },
        ];

        let utxo = UtxoInput {
            outpoint: OutPoint::from_display_hex(&"cd".repeat(32), 0).unwrap(),
            value_sats: 100_000,
            kind: SpendingKind::P2wpkh,
            secret_key: Some(oracle_sk),
        };

        // StrictAtRest MUST reject P2TR change address
        let bad_req = OracleHeartbeatRequest {
            property_id: 6,
            quotes: quotes.clone(),
            quote_policy: QuoteAggregationPolicy::default(),
            now_unix: now,
            backing_source: BondBackingSource::BridgeMbtc {
                expected_bond_property_id: 3,
                expected_watcher_pubkey: watcher_sk.xonly_pubkey(),
                expected_peg_issuer_pubkey: Some(sk(0x22).xonly_pubkey()),
                profile: shortfall.clone(),
                on_shortfall: BridgeShortfallPolicy::HaltBackedSupplyZero,
            },
            authorized_oracles: vec![oracle_addr.encode()],
            funding: strict_oracle_funding(vec![utxo.clone()], vec![], p2tr_change, 5),
        };
        assert!(build_oracle_heartbeat_tx(&bad_req).is_err());

        // Valid fresh P2WPKH change succeeds; on bridge halt, price stays $92,500 and backed_supply=0!
        let good_req = OracleHeartbeatRequest {
            funding: strict_oracle_funding(vec![utxo], vec![], fresh_change, 5),
            ..bad_req
        };
        let out = build_oracle_heartbeat_tx(&good_req).unwrap();
        assert!(out.built.signed);
        assert!(out.backing.bridge_halted);
        assert_eq!(out.quote.price_1e8, 92_500_0000_0000);
        assert_eq!(out.backing.backed_supply, 0);

        let decoded = OmniPayload::decode(&hex::decode(&out.built.payload_hex).unwrap()).unwrap();
        assert_eq!(
            decoded,
            OmniPayload::PriceAttestation {
                property_id: 6,
                price: 92_500_0000_0000,
                backed_supply: 0,
            }
        );
    }
}
