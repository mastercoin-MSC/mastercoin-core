//! Decentralized Prime Fulfillment, SLA, Instant-Return & Anti-Temu Curator Guild Protocol.
//!
//! Zero external `crates.io` dependencies (`std` + workspace crates only) and zero L1 consensus
//! changes.
//!
//! Implements the four pillars of decentralized Prime-grade fulfillment on Mastercoin:
//! 1. **Bonded 3PL & Local Retail Hub Registry** ([`FulfillmentHubRegistry`],
//!    [`SignedFulfillmentHubProfile`], [`HubSlaScorecard`]): regional 3PL warehouses, local
//!    retail POS counters, and locker networks publish signed service catalogs with strict
//!    per-tier ETA ceilings, bond commitments, and monotonic profile updates that never reset
//!    historical dispatch SLA scorecards (preventing SLA-washing).
//! 2. **Live Regional Stock Attestations & Privacy-Preserving Geo-Route Planner**
//!    ([`RegionalStockAttestation`], [`DeliveryRoutePlanner`]): buyers query with only coarse
//!    3-digit ZIP prefixes (`zip3`) and coarse geohashes (`3..=12` base32 chars)—never street
//!    addresses. Realistic UTC dispatch-cutoff rollover (+24h past cutoff) and the default
//!    anti-Temu gate ([`RouteFilterPolicy::FastAndVerifiedOnly`]) strip >48h dropships,
//!    uninspected inventory, unbonded or `<97%` SLA hubs, revoked actors, and unverified clones.
//! 3. **Carrier-Oracle SLA Enforcer, Auto-Rebates & Weight-Verified Scan-to-Refund**
//!    ([`SignedCarrierOracleEvent`], [`ShipmentSlaLedger`]): caller-pinned carrier oracles attest
//!    dispatch (`AcceptedByCarrier`, triggering automatic 100% shipping-fee rebates if late),
//!    delivery (`Delivered`, opening the bounded return window), and return drop-off scans
//!    (`ReturnDropoffScanned`) with exact integer weight-tolerance checks (`max(25g, ceil(5%))`)
//!    authorizing instant refunds (never double-refunding already-rebated shipping fees) or
//!    holding brick-in-box mismatches for manual dispute.
//! 4. **Anti-Temu Curator Guilds & Return-Window-Gated Splits** ([`SignedCuratorEndorsement`],
//!    [`CuratorPayoutAuthorization`]): independent curator guilds audit canonical SKUs for a
//!    capped referral fee (`1..=500 bps`), paid strictly *after* the return window closes with
//!    zero return and permanently forfeited on verified returns or WoT revocation.

use std::collections::{BTreeMap, BTreeSet};

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::hash::sha256;

use crate::wot::{TrustVerdict, WotGraph, WotRole};

/// Protocol version bound into every signed artifact in this module.
pub const FULFILLMENT_ROUTING_VERSION: u8 = 1;

/// Strict Omni Layer `MAX_INT_8_BYTES` ceiling on all bonds, fees, prices, rebates, and payouts.
pub const PRIME_MAX_OMNI_ATOMIC: u64 = i64::MAX as u64;

/// Maximum effective delivery ETA (hours) eligible for the "Fast & Verified" anti-Temu badge.
pub const PRIME_FAST_VERIFIED_MAX_ETA_HOURS: u32 = 48;

/// Minimum on-time dispatch rate in basis points (97.00%) required for "Fast & Verified" status.
pub const PRIME_MIN_SLA_BPS: u16 = 9_700;

/// Maximum unit weight in grams allowed in a regional stock attestation (500 kg).
pub const PRIME_MAX_UNIT_WEIGHT_GRAMS: u32 = 500_000;

/// Maximum number of registered fulfillment hubs tracked in a registry.
pub const MAX_FULFILLMENT_HUBS: usize = 1_024;

/// Maximum number of Zone 1-2 3-digit ZIP prefixes advertised by a single hub.
pub const MAX_HUB_ZONE_PREFIXES: usize = 256;

/// Maximum number of delivery service tiers advertised by a single hub.
pub const MAX_HUB_SERVICES: usize = 8;

/// Maximum number of regional stock attestations held in a registry.
pub const MAX_STOCK_ATTESTATIONS: usize = 8_192;

/// Maximum number of shipments tracked in an SLA ledger.
pub const MAX_TRACKED_SHIPMENTS: usize = 8_192;

/// Maximum number of single-use processed carrier oracle event IDs retained for anti-replay.
pub const MAX_PROCESSED_ORACLE_EVENTS: usize = 32_768;

/// Maximum number of curator endorsements stored in a ledger.
pub const MAX_CURATOR_ENDORSEMENTS: usize = 4_096;

/// Hard ceiling on curator guild referral fee (5.00% = 500 bps; typical 100-200 bps).
pub const MAX_CURATOR_FEE_BPS: u16 = 500;

/// Maximum return window length in days.
pub const MAX_RETURN_WINDOW_DAYS: u16 = 90;

/// Minimum absolute return weight tolerance in grams (`25g`).
pub const MIN_RETURN_WEIGHT_TOLERANCE_GRAMS: u32 = 25;

/// Proportional return weight tolerance in basis points (`5.00% = 500 bps`).
pub const RETURN_WEIGHT_TOLERANCE_BPS: u16 = 500;

/// Maximum permitted future clock skew (seconds) on hub, stock, oracle, and curator timestamps.
pub const MAX_HUB_CLOCK_SKEW_SECS: u64 = 300;

/// Maximum TTL (7 days) for a regional stock attestation.
pub const MAX_STOCK_ATTESTATION_TTL_SECS: u64 = 7 * 86_400;

/// Maximum TTL (180 days) for a curator guild endorsement.
pub const MAX_ENDORSEMENT_TTL_SECS: u64 = 180 * 86_400;

/// Null-terminated domain separation tag for [`SignedFulfillmentHubProfile`].
pub const FULFILLMENT_HUB_PROFILE_DOMAIN: &[u8] = b"Mastercoin/FulfillmentHubProfile/v1\0";

/// Null-terminated domain separation tag for [`RegionalStockAttestation`].
pub const REGIONAL_STOCK_ATTESTATION_DOMAIN: &[u8] = b"Mastercoin/RegionalStockAttestation/v1\0";

/// Null-terminated domain separation tag for [`SignedCarrierOracleEvent`].
pub const CARRIER_ORACLE_EVENT_DOMAIN: &[u8] = b"Mastercoin/CarrierOracleEvent/v1\0";

/// Null-terminated domain separation tag for [`SignedCuratorEndorsement`].
pub const CURATOR_ENDORSEMENT_DOMAIN: &[u8] = b"Mastercoin/CuratorEndorsement/v1\0";

const SECONDS_PER_DAY: u64 = 86_400;
const MINUTES_PER_DAY: u16 = 1_440;
const MAX_DER_SIG_BYTES: usize = 73;
const MIN_DER_SIG_BYTES: usize = 8;

// ---------------------------------------------------------------------------
// Canonical encoding & validation helpers
// ---------------------------------------------------------------------------

fn push_lp_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&data[..(len as usize)]);
}

fn push_lp_str(buf: &mut Vec<u8>, s: &str) {
    push_lp_bytes(buf, s.as_bytes());
}

fn validate_network(network: &str) -> Result<(), String> {
    match network {
        "mainnet" | "signet" | "regtest" => Ok(()),
        _ => Err("network must be one of \"mainnet\", \"signet\", or \"regtest\"".to_string()),
    }
}

fn validate_hub_id(hub_id: &str) -> Result<(), String> {
    if hub_id.is_empty() || hub_id.len() > 64 {
        return Err("hub_id must be 1..=64 ASCII characters".to_string());
    }
    if !hub_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("hub_id must contain only ASCII [A-Za-z0-9_-]".to_string());
    }
    Ok(())
}

fn validate_carrier_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("carrier_or_provider must be 1..=64 ASCII characters".to_string());
    }
    if name.trim() != name || !name.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(
            "carrier_or_provider must be trimmed printable ASCII without control characters"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_zip3(zip3: &str, field: &str) -> Result<(), String> {
    if zip3.len() != 3 || !zip3.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{field} must be exactly 3 ASCII digits"));
    }
    Ok(())
}

fn validate_geohash(geohash: &str, field: &str) -> Result<(), String> {
    if geohash.len() < 3 || geohash.len() > 12 {
        return Err(format!("{field} must be 3..=12 base32 geohash characters"));
    }
    if !geohash.bytes().all(|b| {
        matches!(
            b,
            b'0'..=b'9' | b'b'..=b'h' | b'j'..=b'k' | b'm'..=b'n' | b'p'..=b'z'
        )
    }) {
        return Err(format!(
            "{field} contains invalid base32 geohash character (expected lowercase 0-9b-hjkmnp-z)"
        ));
    }
    Ok(())
}

fn validate_guild_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 || name.trim().is_empty() {
        return Err("guild_name must be 1..=64 non-blank bytes".to_string());
    }
    if name.chars().any(|c| c.is_control()) {
        return Err("guild_name must not contain control characters".to_string());
    }
    Ok(())
}

fn validate_category(category: &str) -> Result<(), String> {
    if category.is_empty() || category.len() > 64 {
        return Err("category must be 1..=64 ASCII characters".to_string());
    }
    if !category
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err("category must contain only lowercase ASCII [a-z0-9_-]".to_string());
    }
    Ok(())
}

fn validate_review_summary(summary: &str) -> Result<(), String> {
    if summary.is_empty() || summary.len() > 280 || summary.trim().is_empty() {
        return Err("review_summary must be 1..=280 non-blank bytes".to_string());
    }
    if summary.chars().any(|c| c.is_control()) {
        return Err("review_summary must not contain control characters".to_string());
    }
    Ok(())
}

fn validate_non_zero_32(field: &str, bytes: &[u8; 32]) -> Result<(), String> {
    if *bytes == [0u8; 32] {
        return Err(format!("{field} must be non-zero"));
    }
    Ok(())
}

fn validate_omni_atomic(field: &str, amount: u64, allow_zero: bool) -> Result<(), String> {
    if !allow_zero && amount == 0 {
        return Err(format!("{field} must be > 0"));
    }
    if amount > PRIME_MAX_OMNI_ATOMIC {
        return Err(format!(
            "{field} ({amount}) exceeds PRIME_MAX_OMNI_ATOMIC ({PRIME_MAX_OMNI_ATOMIC})"
        ));
    }
    Ok(())
}

fn validate_signature_bounds(sig: &[u8]) -> Result<(), String> {
    if sig.len() < MIN_DER_SIG_BYTES || sig.len() > MAX_DER_SIG_BYTES {
        return Err(format!(
            "DER signature length {} out of bounds ({MIN_DER_SIG_BYTES}..={MAX_DER_SIG_BYTES})",
            sig.len()
        ));
    }
    Ok(())
}

/// Fail-closed check: returns `true` if `pubkey` is revoked as `Seller`, `Arbiter`, or
/// `PoolOperator` in `wot`, or if `pubkey` itself fails compressed secp256k1 validation.
fn is_wot_revoked(wot: &WotGraph, pubkey: [u8; 33]) -> bool {
    for role in [WotRole::Seller, WotRole::Arbiter, WotRole::PoolOperator] {
        match wot.evaluate(pubkey, role) {
            Ok(eval) if eval.verdict == TrustVerdict::Revoked => return true,
            Ok(_) => {}
            Err(_) => return true,
        }
    }
    false
}

fn is_wot_trusted_seller(wot: &WotGraph, pubkey: [u8; 33]) -> bool {
    if is_wot_revoked(wot, pubkey) {
        return false;
    }
    match wot.evaluate(pubkey, WotRole::Seller) {
        Ok(eval) => eval.verdict == TrustVerdict::Trusted,
        Err(_) => false,
    }
}

fn is_wot_trusted_curator(wot: &WotGraph, pubkey: [u8; 33]) -> bool {
    if is_wot_revoked(wot, pubkey) {
        return false;
    }
    let trusted_arbiter = matches!(
        wot.evaluate(pubkey, WotRole::Arbiter),
        Ok(eval) if eval.verdict == TrustVerdict::Trusted
    );
    let trusted_seller = matches!(
        wot.evaluate(pubkey, WotRole::Seller),
        Ok(eval) if eval.verdict == TrustVerdict::Trusted
    );
    trusted_arbiter || trusted_seller
}

/// Computes the exact integer return weight tolerance in grams:
/// `max(MIN_RETURN_WEIGHT_TOLERANCE_GRAMS, ceil(expected_weight_grams * RETURN_WEIGHT_TOLERANCE_BPS / 10_000))`.
pub fn compute_return_weight_tolerance_grams(expected_weight_grams: u32) -> u32 {
    let numerator = (expected_weight_grams as u64) * (RETURN_WEIGHT_TOLERANCE_BPS as u64);
    let pct_tol = numerator.div_ceil(10_000);
    pct_tol
        .max(MIN_RETURN_WEIGHT_TOLERANCE_GRAMS as u64)
        .min(u32::MAX as u64) as u32
}

// ---------------------------------------------------------------------------
// Pillar 1 — Bonded 3PL & Local Retail Hub Registry
// ---------------------------------------------------------------------------

/// Classification of a physical fulfillment or pickup node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum HubKind {
    Regional3Pl = 1,
    LocalRetailPos = 2,
    LockerNetwork = 3,
}

/// Standardized delivery speed tier with strict protocol-enforced ETA ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DeliveryTier {
    Pickup15Min = 1,
    SameDayCourier = 2,
    NextDayRegionalGround = 3,
    TwoDayNational = 4,
    /// Explicitly non-Prime (>48h) tier excluded by [`RouteFilterPolicy::FastAndVerifiedOnly`].
    ExtendedDropship = 5,
}

/// A single carrier or pickup service offered by a fulfillment hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubServiceSpec {
    pub tier: DeliveryTier,
    pub carrier_or_provider: String,
    pub fee_atomic: u64,
    pub eta_min_hours: u32,
    pub eta_max_hours: u32,
    pub cutoff_utc_minute: u16,
    pub max_radius_km: u16,
    pub supports_blind_label: bool,
}

impl HubServiceSpec {
    pub fn validate(&self) -> Result<(), String> {
        validate_carrier_name(&self.carrier_or_provider)?;
        validate_omni_atomic("fee_atomic", self.fee_atomic, true)?;
        if self.eta_max_hours == 0 {
            return Err("eta_max_hours must be > 0".to_string());
        }
        if self.eta_min_hours > self.eta_max_hours {
            return Err("eta_min_hours must be <= eta_max_hours".to_string());
        }
        match self.tier {
            DeliveryTier::Pickup15Min => {
                if self.eta_max_hours > 2 {
                    return Err("Pickup15Min requires eta_max_hours <= 2".to_string());
                }
                if self.max_radius_km == 0 {
                    return Err("Pickup15Min requires max_radius_km > 0".to_string());
                }
            }
            DeliveryTier::SameDayCourier => {
                if self.eta_max_hours > 12 {
                    return Err("SameDayCourier requires eta_max_hours <= 12".to_string());
                }
                if self.max_radius_km == 0 {
                    return Err("SameDayCourier requires max_radius_km > 0".to_string());
                }
            }
            DeliveryTier::NextDayRegionalGround => {
                if self.eta_max_hours > 28 {
                    return Err("NextDayRegionalGround requires eta_max_hours <= 28".to_string());
                }
            }
            DeliveryTier::TwoDayNational => {
                if self.eta_max_hours > PRIME_FAST_VERIFIED_MAX_ETA_HOURS {
                    return Err(format!(
                        "TwoDayNational requires eta_max_hours <= {PRIME_FAST_VERIFIED_MAX_ETA_HOURS}"
                    ));
                }
            }
            DeliveryTier::ExtendedDropship => {
                if self.eta_max_hours <= PRIME_FAST_VERIFIED_MAX_ETA_HOURS {
                    return Err(format!(
                        "ExtendedDropship requires eta_max_hours > {PRIME_FAST_VERIFIED_MAX_ETA_HOURS}"
                    ));
                }
            }
        }
        if self.cutoff_utc_minute >= MINUTES_PER_DAY {
            return Err(format!(
                "cutoff_utc_minute ({}) must be < {MINUTES_PER_DAY}",
                self.cutoff_utc_minute
            ));
        }
        Ok(())
    }

    fn encode_for_digest(&self, buf: &mut Vec<u8>) {
        buf.push(self.tier as u8);
        push_lp_str(buf, &self.carrier_or_provider);
        buf.extend_from_slice(&self.fee_atomic.to_be_bytes());
        buf.extend_from_slice(&self.eta_min_hours.to_be_bytes());
        buf.extend_from_slice(&self.eta_max_hours.to_be_bytes());
        buf.extend_from_slice(&self.cutoff_utc_minute.to_be_bytes());
        buf.extend_from_slice(&self.max_radius_km.to_be_bytes());
        buf.push(u8::from(self.supports_blind_label));
    }
}

/// Operator-signed capability, coverage, and bond profile for a fulfillment hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFulfillmentHubProfile {
    pub version: u8,
    pub hub_id: String,
    pub operator_pubkey: [u8; 33],
    pub network: String,
    pub hub_kind: HubKind,
    pub geohash: String,
    pub origin_zip3: String,
    pub zone1_2_zip3_prefixes: Vec<String>,
    pub bond_amount_atomic: u64,
    pub bond_proof_digest: [u8; 32],
    pub services: Vec<HubServiceSpec>,
    pub updated_at_unix: u64,
    pub operator_signature: Vec<u8>,
}

impl SignedFulfillmentHubProfile {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != FULFILLMENT_ROUTING_VERSION {
            return Err(format!(
                "unsupported SignedFulfillmentHubProfile version {}",
                self.version
            ));
        }
        validate_hub_id(&self.hub_id)?;
        validate_compressed_pubkey(&self.operator_pubkey)?;
        validate_network(&self.network)?;
        validate_geohash(&self.geohash, "geohash")?;
        validate_zip3(&self.origin_zip3, "origin_zip3")?;
        if self.zone1_2_zip3_prefixes.len() > MAX_HUB_ZONE_PREFIXES {
            return Err(format!(
                "zone1_2_zip3_prefixes length {} exceeds MAX_HUB_ZONE_PREFIXES ({MAX_HUB_ZONE_PREFIXES})",
                self.zone1_2_zip3_prefixes.len()
            ));
        }
        let mut seen_zips = BTreeSet::new();
        for z in &self.zone1_2_zip3_prefixes {
            validate_zip3(z, "zone1_2_zip3_prefixes entry")?;
            if !seen_zips.insert(z.as_str()) {
                return Err(format!("duplicate zone1_2_zip3_prefixes entry '{z}'"));
            }
        }
        validate_omni_atomic("bond_amount_atomic", self.bond_amount_atomic, true)?;
        if self.bond_amount_atomic > 0 && self.bond_proof_digest == [0u8; 32] {
            return Err(
                "bond_proof_digest must be non-zero when bond_amount_atomic > 0".to_string(),
            );
        }
        if self.services.is_empty() || self.services.len() > MAX_HUB_SERVICES {
            return Err(format!(
                "services count must be in 1..={MAX_HUB_SERVICES}"
            ));
        }
        let mut seen_services = BTreeSet::new();
        for svc in &self.services {
            svc.validate()?;
            if !seen_services.insert((svc.tier, svc.carrier_or_provider.as_str())) {
                return Err(format!(
                    "duplicate service spec ({:?}, '{}')",
                    svc.tier, svc.carrier_or_provider
                ));
            }
            if svc.tier == DeliveryTier::NextDayRegionalGround
                && self.zone1_2_zip3_prefixes.is_empty()
            {
                return Err(
                    "NextDayRegionalGround requires non-empty zone1_2_zip3_prefixes".to_string(),
                );
            }
            if svc.tier == DeliveryTier::Pickup15Min && self.geohash.len() < 4 {
                return Err("Pickup15Min requires hub geohash length >= 4".to_string());
            }
        }
        if self.updated_at_unix == 0 {
            return Err("updated_at_unix must be > 0".to_string());
        }
        Ok(())
    }

    /// Canonical injective SHA-256 signing digest covering every field except `operator_signature`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(FULFILLMENT_HUB_PROFILE_DOMAIN);
        buf.push(self.version);
        push_lp_str(&mut buf, &self.hub_id);
        buf.extend_from_slice(&self.operator_pubkey);
        push_lp_str(&mut buf, &self.network);
        buf.push(self.hub_kind as u8);
        push_lp_str(&mut buf, &self.geohash);
        push_lp_str(&mut buf, &self.origin_zip3);
        buf.extend_from_slice(&(self.zone1_2_zip3_prefixes.len() as u32).to_be_bytes());
        for z in &self.zone1_2_zip3_prefixes {
            push_lp_str(&mut buf, z);
        }
        buf.extend_from_slice(&self.bond_amount_atomic.to_be_bytes());
        buf.extend_from_slice(&self.bond_proof_digest);
        buf.extend_from_slice(&(self.services.len() as u32).to_be_bytes());
        for svc in &self.services {
            svc.encode_for_digest(&mut buf);
        }
        buf.extend_from_slice(&self.updated_at_unix.to_be_bytes());
        sha256(&buf)
    }

    /// Signs the profile with `operator_sk`. Leaves `self` completely untouched on error.
    pub fn sign(&mut self, operator_sk: &SecretKey) -> Result<(), String> {
        if operator_sk.compressed_pubkey() != self.operator_pubkey {
            return Err("operator_sk does not match profile operator_pubkey".to_string());
        }
        self.validate_fields()?;
        let digest = self.signing_digest();
        let sig = operator_sk.sign_ecdsa_der(&digest);
        let ok = verify_ecdsa_der(&self.operator_pubkey, &digest, &sig)?;
        if !ok {
            return Err("internal self-verify failed for SignedFulfillmentHubProfile".to_string());
        }
        self.operator_signature = sig;
        Ok(())
    }

    /// Verifies all fields, clock skew, and BIP-66 low-S DER ECDSA signature.
    pub fn verify(&self, now_unix: u64) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be non-zero".to_string());
        }
        self.validate_fields()?;
        if self.updated_at_unix > now_unix.saturating_add(MAX_HUB_CLOCK_SKEW_SECS) {
            return Err("hub profile updated_at_unix exceeds allowed future clock skew".to_string());
        }
        validate_signature_bounds(&self.operator_signature)?;
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.operator_pubkey, &digest, &self.operator_signature)?;
        if !ok {
            return Err("invalid SignedFulfillmentHubProfile signature".to_string());
        }
        Ok(())
    }
}

/// Persistent dispatch SLA & return-integrity scorecard attached to a registered hub.
///
/// Never reset when an operator submits a newer [`SignedFulfillmentHubProfile`] for the same
/// `hub_id`, preventing SLA-washing via re-registration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HubSlaScorecard {
    pub on_time_dispatches: u64,
    pub late_dispatches: u64,
    pub returned_shipments: u64,
    pub return_weight_fraud_flags: u64,
    pub min_bond_required: u64,
    pub revoked: bool,
}

impl HubSlaScorecard {
    /// On-time dispatch rate in basis points (`0..=10_000`), computed using exact `u128` floor
    /// division so `96.999%` evaluates to `9_699 < PRIME_MIN_SLA_BPS`.
    /// Returns `10_000` when a hub has zero recorded dispatches (clean initial standing).
    pub fn on_time_bps(&self) -> u16 {
        let total = (self.on_time_dispatches as u128) + (self.late_dispatches as u128);
        if total == 0 {
            return 10_000;
        }
        (((self.on_time_dispatches as u128) * 10_000u128) / total) as u16
    }

    /// Evaluates whether this hub satisfies all hub-level "Fast & Verified" prerequisites:
    /// active (not revoked), bonded at or above `max(min_bond_atomic, self.min_bond_required)`
    /// with a non-zero bond proof when required, `on_time_bps() >= 9_700`, and operator not
    /// revoked as `Seller`, `Arbiter`, or `PoolOperator` in `wot`.
    pub fn is_fast_verified_eligible(
        &self,
        profile: &SignedFulfillmentHubProfile,
        min_bond_atomic: u64,
        wot: &WotGraph,
    ) -> bool {
        if self.revoked {
            return false;
        }
        let effective_min_bond = min_bond_atomic.max(self.min_bond_required);
        if effective_min_bond > PRIME_MAX_OMNI_ATOMIC {
            return false;
        }
        if profile.bond_amount_atomic < effective_min_bond {
            return false;
        }
        if effective_min_bond > 0 && profile.bond_proof_digest == [0u8; 32] {
            return false;
        }
        if self.on_time_bps() < PRIME_MIN_SLA_BPS {
            return false;
        }
        !is_wot_revoked(wot, profile.operator_pubkey)
    }
}

/// Stored hub entry pairing the latest verified profile with its immutable-history SLA scorecard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredHub {
    pub profile: SignedFulfillmentHubProfile,
    pub scorecard: HubSlaScorecard,
}

/// Registry of bonded 3PL / local retail hubs and their live regional stock attestations.
#[derive(Debug, Default, Clone)]
pub struct FulfillmentHubRegistry {
    hubs: BTreeMap<String, RegisteredHub>,
    stock_attestations: BTreeMap<[u8; 32], RegionalStockAttestation>,
}

impl FulfillmentHubRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn hub_count(&self) -> usize {
        self.hubs.len()
    }

    pub fn get_hub(&self, hub_id: &str) -> Option<&RegisteredHub> {
        self.hubs.get(hub_id)
    }

    pub fn stock_attestation_count(&self) -> usize {
        self.stock_attestations.len()
    }

    pub fn get_stock_attestation(
        &self,
        attestation_id: &[u8; 32],
    ) -> Option<&RegionalStockAttestation> {
        self.stock_attestations.get(attestation_id)
    }

    /// Registers a new hub or updates an existing hub's profile.
    ///
    /// Security invariants:
    /// - Verifies signature, field caps, and timestamp skew before any state change.
    /// - Rejects cross-operator hijacking of an existing `hub_id`.
    /// - Rejects updates to an already-revoked `hub_id` or network switches.
    /// - Requires strictly monotonic `updated_at_unix` on updates (anti-replay).
    /// - **NEVER** resets [`HubSlaScorecard`] when updating an existing hub (anti-SLA-washing).
    pub fn register_or_update_hub(
        &mut self,
        profile: SignedFulfillmentHubProfile,
        now_unix: u64,
    ) -> Result<(), String> {
        profile.verify(now_unix)?;
        if let Some(existing) = self.hubs.get(&profile.hub_id) {
            if existing.profile.operator_pubkey != profile.operator_pubkey {
                return Err(format!(
                    "hub_id '{}' is already owned by a different operator_pubkey",
                    profile.hub_id
                ));
            }
            if existing.scorecard.revoked {
                return Err(format!(
                    "hub_id '{}' has been revoked and cannot be updated",
                    profile.hub_id
                ));
            }
            if existing.profile.network != profile.network {
                return Err(format!(
                    "hub_id '{}' cannot switch network from '{}' to '{}'",
                    profile.hub_id, existing.profile.network, profile.network
                ));
            }
            if profile.updated_at_unix <= existing.profile.updated_at_unix {
                return Err(
                    "hub profile update requires strictly newer updated_at_unix".to_string(),
                );
            }
            // Safe to commit: update profile ONLY; preserve scorecard verbatim.
            if let Some(entry) = self.hubs.get_mut(&profile.hub_id) {
                entry.profile = profile;
            }
            return Ok(());
        }

        if self.hubs.len() >= MAX_FULFILLMENT_HUBS {
            return Err(format!(
                "MAX_FULFILLMENT_HUBS ({MAX_FULFILLMENT_HUBS}) reached"
            ));
        }
        let hub_id = profile.hub_id.clone();
        self.hubs.insert(
            hub_id,
            RegisteredHub {
                profile,
                scorecard: HubSlaScorecard::default(),
            },
        );
        Ok(())
    }

    /// Permanently revokes a hub after verifying `operator_sk` matches the registered operator.
    pub fn revoke_hub(&mut self, hub_id: &str, operator_sk: &SecretKey) -> Result<(), String> {
        validate_hub_id(hub_id)?;
        let entry = self
            .hubs
            .get_mut(hub_id)
            .ok_or_else(|| format!("unknown hub_id '{hub_id}'"))?;
        if entry.profile.operator_pubkey != operator_sk.compressed_pubkey() {
            return Err(format!(
                "operator_sk does not match owner of hub_id '{hub_id}'"
            ));
        }
        entry.scorecard.revoked = true;
        Ok(())
    }

    /// Registers a verified live [`RegionalStockAttestation`] bound to an active registered hub.
    ///
    /// Validates the incoming attestation completely before any state mutation. When the table is
    /// at [`MAX_STOCK_ATTESTATIONS`], expired entries (`expires_at_unix <= now_unix`) are pruned
    /// only if doing so frees capacity for the validated incoming attestation.
    pub fn register_stock_attestation(
        &mut self,
        attestation: RegionalStockAttestation,
        now_unix: u64,
    ) -> Result<(), String> {
        attestation.verify(now_unix)?;
        if self.stock_attestations.contains_key(&attestation.attestation_id) {
            return Err("duplicate stock attestation_id".to_string());
        }
        let hub = self
            .hubs
            .get(&attestation.hub_id)
            .ok_or_else(|| format!("unknown hub_id '{}' in stock attestation", attestation.hub_id))?;
        if hub.scorecard.revoked {
            return Err(format!(
                "hub '{}' is revoked and cannot publish stock attestations",
                attestation.hub_id
            ));
        }
        if hub.profile.operator_pubkey != attestation.hub_operator_pubkey {
            return Err("stock attestation hub_operator_pubkey does not match registered hub".to_string());
        }
        if hub.profile.network != attestation.network {
            return Err("stock attestation network does not match registered hub".to_string());
        }
        if self.stock_attestations.len() >= MAX_STOCK_ATTESTATIONS {
            let active_count = self
                .stock_attestations
                .values()
                .filter(|att| att.expires_at_unix > now_unix)
                .count();
            if active_count >= MAX_STOCK_ATTESTATIONS {
                return Err(format!(
                    "MAX_STOCK_ATTESTATIONS ({MAX_STOCK_ATTESTATIONS}) reached"
                ));
            }
            self.prune_expired_stock_attestations(now_unix);
        }
        self.stock_attestations
            .insert(attestation.attestation_id, attestation);
        Ok(())
    }

    /// Prunes expired stock attestations (`expires_at_unix <= now_unix`) and returns how many
    /// were removed.
    pub fn prune_expired_stock_attestations(&mut self, now_unix: u64) -> usize {
        let before = self.stock_attestations.len();
        self.stock_attestations
            .retain(|_, att| att.expires_at_unix > now_unix);
        before - self.stock_attestations.len()
    }
}

// ---------------------------------------------------------------------------
// Pillar 2 — Live Regional Stock Attestations & Privacy-Preserving Geo-Route Planner
// ---------------------------------------------------------------------------

/// Hub-signed live inventory attestation proving physical stock at a specific regional hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionalStockAttestation {
    pub version: u8,
    pub attestation_id: [u8; 32],
    pub hub_id: String,
    pub hub_operator_pubkey: [u8; 33],
    pub canonical_sku_id: [u8; 32],
    pub seller_pubkey: [u8; 33],
    pub network: String,
    pub unit_price_atomic: u64,
    pub available_qty: u32,
    pub unit_weight_grams: u32,
    pub warehouse_inspected: bool,
    pub brand_authentic_digest: Option<[u8; 32]>,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub hub_signature: Vec<u8>,
}

impl RegionalStockAttestation {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != FULFILLMENT_ROUTING_VERSION {
            return Err(format!(
                "unsupported RegionalStockAttestation version {}",
                self.version
            ));
        }
        validate_non_zero_32("attestation_id", &self.attestation_id)?;
        validate_hub_id(&self.hub_id)?;
        validate_compressed_pubkey(&self.hub_operator_pubkey)?;
        validate_non_zero_32("canonical_sku_id", &self.canonical_sku_id)?;
        validate_compressed_pubkey(&self.seller_pubkey)?;
        validate_network(&self.network)?;
        validate_omni_atomic("unit_price_atomic", self.unit_price_atomic, false)?;
        if self.available_qty == 0 {
            return Err("available_qty must be > 0".to_string());
        }
        if self.unit_weight_grams == 0 || self.unit_weight_grams > PRIME_MAX_UNIT_WEIGHT_GRAMS {
            return Err(format!(
                "unit_weight_grams must be in 1..={PRIME_MAX_UNIT_WEIGHT_GRAMS}"
            ));
        }
        if let Some(ref digest) = self.brand_authentic_digest {
            validate_non_zero_32("brand_authentic_digest", digest)?;
        }
        if self.issued_at_unix == 0 {
            return Err("issued_at_unix must be > 0".to_string());
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err("expires_at_unix must be > issued_at_unix".to_string());
        }
        if self.expires_at_unix - self.issued_at_unix > MAX_STOCK_ATTESTATION_TTL_SECS {
            return Err(format!(
                "stock attestation TTL exceeds MAX_STOCK_ATTESTATION_TTL_SECS ({MAX_STOCK_ATTESTATION_TTL_SECS})"
            ));
        }
        Ok(())
    }

    /// Canonical injective SHA-256 signing digest covering every field except `hub_signature`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(REGIONAL_STOCK_ATTESTATION_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.attestation_id);
        push_lp_str(&mut buf, &self.hub_id);
        buf.extend_from_slice(&self.hub_operator_pubkey);
        buf.extend_from_slice(&self.canonical_sku_id);
        buf.extend_from_slice(&self.seller_pubkey);
        push_lp_str(&mut buf, &self.network);
        buf.extend_from_slice(&self.unit_price_atomic.to_be_bytes());
        buf.extend_from_slice(&self.available_qty.to_be_bytes());
        buf.extend_from_slice(&self.unit_weight_grams.to_be_bytes());
        buf.push(u8::from(self.warehouse_inspected));
        match &self.brand_authentic_digest {
            None => buf.push(0x00),
            Some(digest) => {
                buf.push(0x01);
                buf.extend_from_slice(digest);
            }
        }
        buf.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        sha256(&buf)
    }

    /// Signs the attestation with `hub_operator_sk`. Leaves `self` untouched on error.
    pub fn sign(&mut self, hub_operator_sk: &SecretKey) -> Result<(), String> {
        if hub_operator_sk.compressed_pubkey() != self.hub_operator_pubkey {
            return Err("hub_operator_sk does not match hub_operator_pubkey".to_string());
        }
        self.validate_fields()?;
        let digest = self.signing_digest();
        let sig = hub_operator_sk.sign_ecdsa_der(&digest);
        let ok = verify_ecdsa_der(&self.hub_operator_pubkey, &digest, &sig)?;
        if !ok {
            return Err("internal self-verify failed for RegionalStockAttestation".to_string());
        }
        self.hub_signature = sig;
        Ok(())
    }

    /// Verifies all fields, TTL, expiration, clock skew, and BIP-66 low-S DER ECDSA signature.
    pub fn verify(&self, now_unix: u64) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be non-zero".to_string());
        }
        self.validate_fields()?;
        if self.issued_at_unix > now_unix.saturating_add(MAX_HUB_CLOCK_SKEW_SECS) {
            return Err(
                "stock attestation issued_at_unix exceeds allowed future clock skew".to_string(),
            );
        }
        if now_unix >= self.expires_at_unix {
            return Err("stock attestation has expired".to_string());
        }
        validate_signature_bounds(&self.hub_signature)?;
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.hub_operator_pubkey, &digest, &self.hub_signature)?;
        if !ok {
            return Err("invalid RegionalStockAttestation signature".to_string());
        }
        Ok(())
    }
}

/// Buyer route filtering policy. Defaults to [`RouteFilterPolicy::FastAndVerifiedOnly`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RouteFilterPolicy {
    /// Strict anti-Temu gate: <=48h effective ETA, non-dropship, warehouse-inspected,
    /// bonded >=97% SLA hub, and brand/curator/WoT provenance.
    #[default]
    FastAndVerifiedOnly,
    /// Includes slower dropship and unverified options (still excluding revoked actors),
    /// with `fast_verified_badge` accurately set per route.
    IncludeExtendedAndUnverified,
}

/// A deterministic, privacy-preserving delivery route option computed from coarse buyer geo inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDeliveryRoute {
    pub hub_id: String,
    pub hub_kind: HubKind,
    pub seller_pubkey: [u8; 33],
    pub tier: DeliveryTier,
    pub carrier_or_provider: String,
    pub item_subtotal_atomic: u64,
    pub shipping_fee_atomic: u64,
    pub landed_total_atomic: u64,
    pub promised_dispatch_cutoff_unix: u64,
    pub effective_eta_hours: u32,
    pub fast_verified_badge: bool,
    pub hub_on_time_bps: u16,
    pub supports_blind_label: bool,
    pub warehouse_inspected: bool,
    pub brand_authentic: bool,
    pub curator_endorsement_count: usize,
}

/// Stateless privacy-preserving geo-route planner matching coarse buyer `zip3` + `geohash`
/// against live regional stock attestations, hub SLA scorecards, and curator endorsements.
pub struct DeliveryRoutePlanner;

impl DeliveryRoutePlanner {
    /// Plans and ranks delivery routes using ONLY coarse buyer inputs (`buyer_zip3`,
    /// `buyer_geohash`), never street addresses.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_routes(
        registry: &FulfillmentHubRegistry,
        ledger: &ShipmentSlaLedger,
        buyer_zip3: &str,
        buyer_geohash: &str,
        network: &str,
        canonical_sku_id: &[u8; 32],
        quantity: u32,
        filter: RouteFilterPolicy,
        min_hub_bond_atomic: u64,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<Vec<PlannedDeliveryRoute>, String> {
        validate_zip3(buyer_zip3, "buyer_zip3")?;
        validate_geohash(buyer_geohash, "buyer_geohash")?;
        validate_network(network)?;
        validate_non_zero_32("canonical_sku_id", canonical_sku_id)?;
        if quantity == 0 {
            return Err("quantity must be >= 1".to_string());
        }
        if now_unix == 0 {
            return Err("now_unix must be non-zero".to_string());
        }
        validate_omni_atomic("min_hub_bond_atomic", min_hub_bond_atomic, true)?;

        // Collect unique active, non-revoked, WoT-trusted curators endorsing this
        // (canonical_sku_id, network). Per-attestation independence (excluding seller_pubkey
        // and hub_operator_pubkey) is enforced below.
        let mut active_trusted_curators = BTreeSet::new();
        for end in ledger.curator_endorsements.values() {
            if end.canonical_sku_id == *canonical_sku_id
                && end.network == network
                && end.issued_at_unix <= now_unix.saturating_add(MAX_HUB_CLOCK_SKEW_SECS)
                && now_unix < end.expires_at_unix
                && is_wot_trusted_curator(wot, end.curator_pubkey)
            {
                active_trusted_curators.insert(end.curator_pubkey);
            }
        }

        let today_start = now_unix - (now_unix % SECONDS_PER_DAY);
        let mut routes = Vec::new();

        for att in registry.stock_attestations.values() {
            if att.canonical_sku_id != *canonical_sku_id || att.network != network {
                continue;
            }
            if att.issued_at_unix > now_unix.saturating_add(MAX_HUB_CLOCK_SKEW_SECS)
                || now_unix >= att.expires_at_unix
            {
                continue;
            }
            if att.available_qty < quantity {
                continue;
            }
            if is_wot_revoked(wot, att.seller_pubkey) {
                continue;
            }
            let Some(hub) = registry.hubs.get(&att.hub_id) else {
                continue;
            };
            if hub.scorecard.revoked
                || hub.profile.operator_pubkey != att.hub_operator_pubkey
                || hub.profile.network != network
                || is_wot_revoked(wot, hub.profile.operator_pubkey)
            {
                continue;
            }
            let Some(item_subtotal_atomic) = att.unit_price_atomic.checked_mul(quantity as u64)
            else {
                continue;
            };
            if item_subtotal_atomic > PRIME_MAX_OMNI_ATOMIC {
                continue;
            }

            let curator_endorsement_count = active_trusted_curators
                .iter()
                .filter(|&&cpk| cpk != att.seller_pubkey && cpk != att.hub_operator_pubkey)
                .count();
            let hub_eligible =
                hub.scorecard
                    .is_fast_verified_eligible(&hub.profile, min_hub_bond_atomic, wot);
            let hub_on_time_bps = hub.scorecard.on_time_bps();
            let brand_authentic = att.brand_authentic_digest.is_some();
            let seller_trusted = is_wot_trusted_seller(wot, att.seller_pubkey);
            let provenance_ok = brand_authentic || curator_endorsement_count > 0 || seller_trusted;

            for svc in &hub.profile.services {
                // Privacy-preserving coarse geo-matching by delivery tier.
                let geo_match = match svc.tier {
                    DeliveryTier::Pickup15Min => {
                        hub.profile.geohash.len() >= 4
                            && buyer_geohash.len() >= 4
                            && hub.profile.geohash.as_bytes()[..4] == buyer_geohash.as_bytes()[..4]
                    }
                    DeliveryTier::SameDayCourier => {
                        (hub.profile.geohash.len() >= 3
                            && buyer_geohash.len() >= 3
                            && hub.profile.geohash.as_bytes()[..3] == buyer_geohash.as_bytes()[..3])
                            || hub.profile.origin_zip3 == buyer_zip3
                    }
                    DeliveryTier::NextDayRegionalGround => hub
                        .profile
                        .zone1_2_zip3_prefixes
                        .iter()
                        .any(|z| z == buyer_zip3),
                    DeliveryTier::TwoDayNational | DeliveryTier::ExtendedDropship => true,
                };
                if !geo_match {
                    continue;
                }

                let Some(landed_total_atomic) = item_subtotal_atomic.checked_add(svc.fee_atomic)
                else {
                    continue;
                };
                if landed_total_atomic > PRIME_MAX_OMNI_ATOMIC {
                    continue;
                }

                // Realistic UTC cutoff rollover (+24h if order time is past today's carrier cutoff).
                let Some(cutoff_today) =
                    today_start.checked_add((svc.cutoff_utc_minute as u64) * 60)
                else {
                    continue;
                };
                let (promised_dispatch_cutoff_unix, rollover_hours) = if now_unix <= cutoff_today {
                    (cutoff_today, 0u32)
                } else {
                    let Some(tomorrow_cutoff) = cutoff_today.checked_add(SECONDS_PER_DAY) else {
                        continue;
                    };
                    (tomorrow_cutoff, 24u32)
                };
                let Some(effective_eta_hours) = svc.eta_max_hours.checked_add(rollover_hours)
                else {
                    continue;
                };

                let speed_ok = svc.tier != DeliveryTier::ExtendedDropship
                    && effective_eta_hours <= PRIME_FAST_VERIFIED_MAX_ETA_HOURS;
                let fast_verified_badge =
                    hub_eligible && att.warehouse_inspected && speed_ok && provenance_ok;

                if filter == RouteFilterPolicy::FastAndVerifiedOnly && !fast_verified_badge {
                    continue;
                }

                routes.push(PlannedDeliveryRoute {
                    hub_id: hub.profile.hub_id.clone(),
                    hub_kind: hub.profile.hub_kind,
                    seller_pubkey: att.seller_pubkey,
                    tier: svc.tier,
                    carrier_or_provider: svc.carrier_or_provider.clone(),
                    item_subtotal_atomic,
                    shipping_fee_atomic: svc.fee_atomic,
                    landed_total_atomic,
                    promised_dispatch_cutoff_unix,
                    effective_eta_hours,
                    fast_verified_badge,
                    hub_on_time_bps,
                    supports_blind_label: svc.supports_blind_label,
                    warehouse_inspected: att.warehouse_inspected,
                    brand_authentic,
                    curator_endorsement_count,
                });
            }
        }

        // Deterministic total-order ranking:
        // 1. fastest effective_eta_hours asc
        // 2. fast_verified_badge desc
        // 3. landed_total_atomic asc
        // 4. hub_on_time_bps desc
        // 5. (hub_id, carrier_or_provider, seller_pubkey) asc
        routes.sort_by(|a, b| {
            a.effective_eta_hours
                .cmp(&b.effective_eta_hours)
                .then_with(|| b.fast_verified_badge.cmp(&a.fast_verified_badge))
                .then_with(|| a.landed_total_atomic.cmp(&b.landed_total_atomic))
                .then_with(|| b.hub_on_time_bps.cmp(&a.hub_on_time_bps))
                .then_with(|| a.hub_id.cmp(&b.hub_id))
                .then_with(|| a.carrier_or_provider.cmp(&b.carrier_or_provider))
                .then_with(|| a.seller_pubkey.cmp(&b.seller_pubkey))
        });

        Ok(routes)
    }
}

// ---------------------------------------------------------------------------
// Pillar 3 — Carrier-Oracle SLA Enforcer, Auto-Rebates & Scan-to-Refund
// ---------------------------------------------------------------------------

/// Carrier scan event attested by a caller-pinned carrier oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierEventKind {
    AcceptedByCarrier,
    Delivered,
    ReturnDropoffScanned { measured_weight_grams: u32 },
}

/// Oracle-signed physical logistics scan event with single-use `event_id` anti-replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCarrierOracleEvent {
    pub version: u8,
    pub event_id: [u8; 32],
    pub shipment_id: [u8; 32],
    pub hub_id: String,
    pub network: String,
    pub kind: CarrierEventKind,
    pub scanned_unix: u64,
    pub oracle_pubkey: [u8; 33],
    pub oracle_signature: Vec<u8>,
}

impl SignedCarrierOracleEvent {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != FULFILLMENT_ROUTING_VERSION {
            return Err(format!(
                "unsupported SignedCarrierOracleEvent version {}",
                self.version
            ));
        }
        validate_non_zero_32("event_id", &self.event_id)?;
        validate_non_zero_32("shipment_id", &self.shipment_id)?;
        validate_hub_id(&self.hub_id)?;
        validate_network(&self.network)?;
        if let CarrierEventKind::ReturnDropoffScanned {
            measured_weight_grams,
        } = self.kind
        {
            if measured_weight_grams == 0 {
                return Err("measured_weight_grams must be > 0".to_string());
            }
        }
        if self.scanned_unix == 0 {
            return Err("scanned_unix must be > 0".to_string());
        }
        validate_compressed_pubkey(&self.oracle_pubkey)?;
        Ok(())
    }

    /// Canonical injective SHA-256 signing digest covering every field except `oracle_signature`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(200);
        buf.extend_from_slice(CARRIER_ORACLE_EVENT_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.event_id);
        buf.extend_from_slice(&self.shipment_id);
        push_lp_str(&mut buf, &self.hub_id);
        push_lp_str(&mut buf, &self.network);
        match self.kind {
            CarrierEventKind::AcceptedByCarrier => buf.push(0x01),
            CarrierEventKind::Delivered => buf.push(0x02),
            CarrierEventKind::ReturnDropoffScanned {
                measured_weight_grams,
            } => {
                buf.push(0x03);
                buf.extend_from_slice(&measured_weight_grams.to_be_bytes());
            }
        }
        buf.extend_from_slice(&self.scanned_unix.to_be_bytes());
        buf.extend_from_slice(&self.oracle_pubkey);
        sha256(&buf)
    }

    /// Signs the event with `oracle_sk`. Leaves `self` untouched on error.
    pub fn sign(&mut self, oracle_sk: &SecretKey) -> Result<(), String> {
        if oracle_sk.compressed_pubkey() != self.oracle_pubkey {
            return Err("oracle_sk does not match event oracle_pubkey".to_string());
        }
        self.validate_fields()?;
        let digest = self.signing_digest();
        let sig = oracle_sk.sign_ecdsa_der(&digest);
        let ok = verify_ecdsa_der(&self.oracle_pubkey, &digest, &sig)?;
        if !ok {
            return Err("internal self-verify failed for SignedCarrierOracleEvent".to_string());
        }
        self.oracle_signature = sig;
        Ok(())
    }

    /// Verifies all fields, clock skew, and BIP-66 low-S DER ECDSA signature.
    pub fn verify(&self, now_unix: u64) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be non-zero".to_string());
        }
        self.validate_fields()?;
        if self.scanned_unix > now_unix.saturating_add(MAX_HUB_CLOCK_SKEW_SECS) {
            return Err("carrier event scanned_unix exceeds allowed future clock skew".to_string());
        }
        validate_signature_bounds(&self.oracle_signature)?;
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.oracle_pubkey, &digest, &self.oracle_signature)?;
        if !ok {
            return Err("invalid SignedCarrierOracleEvent signature".to_string());
        }
        Ok(())
    }
}

/// Lifecycle state of a tracked Prime shipment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShipmentStatus {
    AwaitingDispatch,
    InTransit,
    Delivered,
    ReturnedRefunded,
    ReturnWeightDisputed,
}

/// Full SLA, rebate, return-refund, and curator-split tracking record for a shipment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShipmentRecord {
    pub shipment_id: [u8; 32],
    pub hub_id: String,
    pub canonical_sku_id: [u8; 32],
    pub seller_pubkey: [u8; 33],
    pub buyer_pubkey: [u8; 33],
    pub network: String,
    pub item_subtotal_atomic: u64,
    pub shipping_fee_atomic: u64,
    pub promised_dispatch_cutoff_unix: u64,
    pub expected_weight_grams: u32,
    pub return_window_days: u16,
    pub curator_endorsement_id: Option<[u8; 32]>,
    pub curator_pubkey: Option<[u8; 33]>,
    pub curator_fee_bps: u16,
    pub status: ShipmentStatus,
    pub dispatched_unix: Option<u64>,
    pub delivered_unix: Option<u64>,
    pub return_window_ends_unix: Option<u64>,
    pub late_rebate_atomic: u64,
    pub return_refund_authorized_atomic: u64,
    pub curator_split_claimed: bool,
    pub curator_split_forfeited: bool,
}

/// Parameters required to register a new shipment in [`ShipmentSlaLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShipmentRegistration {
    pub shipment_id: [u8; 32],
    pub hub_id: String,
    pub canonical_sku_id: [u8; 32],
    pub seller_pubkey: [u8; 33],
    pub buyer_pubkey: [u8; 33],
    pub network: String,
    pub item_subtotal_atomic: u64,
    pub shipping_fee_atomic: u64,
    pub promised_dispatch_cutoff_unix: u64,
    pub expected_weight_grams: u32,
    pub return_window_days: u16,
    pub curator_endorsement_id: Option<[u8; 32]>,
}

/// Deterministic outcome produced when a carrier oracle event is committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CarrierEventOutcome {
    DispatchRecorded {
        on_time: bool,
        late_rebate_atomic: u64,
        hub_new_on_time_bps: u16,
        hub_still_fast_verified: bool,
    },
    DeliveryRecorded {
        delivered_unix: u64,
        return_window_ends_unix: u64,
    },
    InstantReturnRefundAuthorized {
        refund_atomic: u64,
        measured_weight_grams: u32,
        expected_weight_grams: u32,
        curator_split_forfeited: bool,
    },
    ReturnWeightMismatchHeld {
        measured_weight_grams: u32,
        expected_weight_grams: u32,
        tolerance_grams: u32,
    },
}

// ---------------------------------------------------------------------------
// Pillar 4 — Anti-Temu Curator Guilds & Return-Window-Gated Splits
// ---------------------------------------------------------------------------

/// Signed anti-Temu curator guild endorsement for a canonical SKU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCuratorEndorsement {
    pub version: u8,
    pub endorsement_id: [u8; 32],
    pub curator_pubkey: [u8; 33],
    pub guild_name: String,
    pub canonical_sku_id: [u8; 32],
    pub category: String,
    pub network: String,
    pub referral_fee_bps: u16,
    pub audit_evidence_hash: [u8; 32],
    pub review_summary: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub curator_signature: Vec<u8>,
}

impl SignedCuratorEndorsement {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != FULFILLMENT_ROUTING_VERSION {
            return Err(format!(
                "unsupported SignedCuratorEndorsement version {}",
                self.version
            ));
        }
        validate_non_zero_32("endorsement_id", &self.endorsement_id)?;
        validate_compressed_pubkey(&self.curator_pubkey)?;
        validate_guild_name(&self.guild_name)?;
        validate_non_zero_32("canonical_sku_id", &self.canonical_sku_id)?;
        validate_category(&self.category)?;
        validate_network(&self.network)?;
        if self.referral_fee_bps == 0 || self.referral_fee_bps > MAX_CURATOR_FEE_BPS {
            return Err(format!(
                "referral_fee_bps ({}) must be in 1..={MAX_CURATOR_FEE_BPS}",
                self.referral_fee_bps
            ));
        }
        validate_non_zero_32("audit_evidence_hash", &self.audit_evidence_hash)?;
        validate_review_summary(&self.review_summary)?;
        if self.issued_at_unix == 0 {
            return Err("issued_at_unix must be > 0".to_string());
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err("expires_at_unix must be > issued_at_unix".to_string());
        }
        if self.expires_at_unix - self.issued_at_unix > MAX_ENDORSEMENT_TTL_SECS {
            return Err(format!(
                "curator endorsement TTL exceeds MAX_ENDORSEMENT_TTL_SECS ({MAX_ENDORSEMENT_TTL_SECS})"
            ));
        }
        Ok(())
    }

    /// Canonical injective SHA-256 signing digest covering every field except `curator_signature`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(CURATOR_ENDORSEMENT_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.endorsement_id);
        buf.extend_from_slice(&self.curator_pubkey);
        push_lp_str(&mut buf, &self.guild_name);
        buf.extend_from_slice(&self.canonical_sku_id);
        push_lp_str(&mut buf, &self.category);
        push_lp_str(&mut buf, &self.network);
        buf.extend_from_slice(&self.referral_fee_bps.to_be_bytes());
        buf.extend_from_slice(&self.audit_evidence_hash);
        push_lp_str(&mut buf, &self.review_summary);
        buf.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        sha256(&buf)
    }

    /// Signs the endorsement with `curator_sk`. Leaves `self` untouched on error.
    pub fn sign(&mut self, curator_sk: &SecretKey) -> Result<(), String> {
        if curator_sk.compressed_pubkey() != self.curator_pubkey {
            return Err("curator_sk does not match endorsement curator_pubkey".to_string());
        }
        self.validate_fields()?;
        let digest = self.signing_digest();
        let sig = curator_sk.sign_ecdsa_der(&digest);
        let ok = verify_ecdsa_der(&self.curator_pubkey, &digest, &sig)?;
        if !ok {
            return Err("internal self-verify failed for SignedCuratorEndorsement".to_string());
        }
        self.curator_signature = sig;
        Ok(())
    }

    /// Verifies all fields, TTL, expiration, clock skew, and BIP-66 low-S DER ECDSA signature.
    pub fn verify(&self, now_unix: u64) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be non-zero".to_string());
        }
        self.validate_fields()?;
        if self.issued_at_unix > now_unix.saturating_add(MAX_HUB_CLOCK_SKEW_SECS) {
            return Err(
                "curator endorsement issued_at_unix exceeds allowed future clock skew".to_string(),
            );
        }
        if now_unix >= self.expires_at_unix {
            return Err("curator endorsement has expired".to_string());
        }
        validate_signature_bounds(&self.curator_signature)?;
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.curator_pubkey, &digest, &self.curator_signature)?;
        if !ok {
            return Err("invalid SignedCuratorEndorsement signature".to_string());
        }
        Ok(())
    }
}

/// Cumulative post-return-window performance counters for a curator guild key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CuratorGuildStats {
    pub clean_orders: u64,
    pub returned_orders: u64,
    pub total_payouts_atomic: u64,
}

impl CuratorGuildStats {
    /// Return rate in basis points (`0..=10_000`) across all completed and returned curator orders.
    pub fn return_rate_bps(&self) -> u16 {
        let total = (self.clean_orders as u128) + (self.returned_orders as u128);
        if total == 0 {
            return 0;
        }
        (((self.returned_orders as u128) * 10_000u128) / total) as u16
    }
}

/// Authorization emitted when a curator referral split unlocks after a clean return window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuratorPayoutAuthorization {
    pub shipment_id: [u8; 32],
    pub endorsement_id: [u8; 32],
    pub curator_pubkey: [u8; 33],
    pub network: String,
    pub item_subtotal_atomic: u64,
    pub curator_fee_bps: u16,
    pub payout_atomic: u64,
    pub authorized_at_unix: u64,
}

/// State machine tracking shipments, anti-replay carrier oracle events, instant return refunds,
/// curator guild endorsements, and return-window-gated curator payouts.
#[derive(Debug, Default, Clone)]
pub struct ShipmentSlaLedger {
    shipments: BTreeMap<[u8; 32], ShipmentRecord>,
    processed_events: BTreeSet<[u8; 32]>,
    curator_endorsements: BTreeMap<[u8; 32], SignedCuratorEndorsement>,
    curator_stats: BTreeMap<[u8; 33], CuratorGuildStats>,
}

impl ShipmentSlaLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn shipment_count(&self) -> usize {
        self.shipments.len()
    }

    pub fn get_shipment(&self, shipment_id: &[u8; 32]) -> Option<&ShipmentRecord> {
        self.shipments.get(shipment_id)
    }

    pub fn processed_event_count(&self) -> usize {
        self.processed_events.len()
    }

    pub fn endorsement_count(&self) -> usize {
        self.curator_endorsements.len()
    }

    pub fn get_endorsement(&self, endorsement_id: &[u8; 32]) -> Option<&SignedCuratorEndorsement> {
        self.curator_endorsements.get(endorsement_id)
    }

    pub fn curator_stats(&self, curator_pubkey: &[u8; 33]) -> CuratorGuildStats {
        self.curator_stats
            .get(curator_pubkey)
            .cloned()
            .unwrap_or_default()
    }

    /// Prunes expired curator endorsements (`expires_at_unix <= now_unix`) and returns how many
    /// were removed.
    pub fn prune_expired_curator_endorsements(&mut self, now_unix: u64) -> usize {
        let before = self.curator_endorsements.len();
        self.curator_endorsements
            .retain(|_, end| end.expires_at_unix > now_unix);
        before - self.curator_endorsements.len()
    }

    /// Registers a verified [`SignedCuratorEndorsement`] after rejecting revoked curators.
    ///
    /// Validates the incoming endorsement completely before any state mutation. When the table is
    /// at [`MAX_CURATOR_ENDORSEMENTS`], expired entries (`expires_at_unix <= now_unix`) are pruned
    /// only if doing so frees capacity for the validated incoming endorsement.
    pub fn register_curator_endorsement(
        &mut self,
        endorsement: SignedCuratorEndorsement,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        endorsement.verify(now_unix)?;
        if is_wot_revoked(wot, endorsement.curator_pubkey) {
            return Err("curator_pubkey is revoked in WOT".to_string());
        }
        if self
            .curator_endorsements
            .contains_key(&endorsement.endorsement_id)
        {
            return Err("duplicate curator endorsement_id".to_string());
        }
        if self.curator_endorsements.len() >= MAX_CURATOR_ENDORSEMENTS {
            let active_count = self
                .curator_endorsements
                .values()
                .filter(|end| end.expires_at_unix > now_unix)
                .count();
            if active_count >= MAX_CURATOR_ENDORSEMENTS {
                return Err(format!(
                    "MAX_CURATOR_ENDORSEMENTS ({MAX_CURATOR_ENDORSEMENTS}) reached"
                ));
            }
            self.prune_expired_curator_endorsements(now_unix);
        }
        self.curator_endorsements
            .insert(endorsement.endorsement_id, endorsement);
        Ok(())
    }

    /// Registers a new shipment bound to an active hub and optional curator endorsement.
    pub fn register_shipment(
        &mut self,
        req: ShipmentRegistration,
        registry: &FulfillmentHubRegistry,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be non-zero".to_string());
        }
        if self.shipments.len() >= MAX_TRACKED_SHIPMENTS {
            return Err(format!(
                "MAX_TRACKED_SHIPMENTS ({MAX_TRACKED_SHIPMENTS}) reached"
            ));
        }
        validate_non_zero_32("shipment_id", &req.shipment_id)?;
        if self.shipments.contains_key(&req.shipment_id) {
            return Err("duplicate shipment_id".to_string());
        }
        validate_hub_id(&req.hub_id)?;
        validate_non_zero_32("canonical_sku_id", &req.canonical_sku_id)?;
        validate_compressed_pubkey(&req.seller_pubkey)?;
        validate_compressed_pubkey(&req.buyer_pubkey)?;
        if req.seller_pubkey == req.buyer_pubkey {
            return Err("seller_pubkey and buyer_pubkey must be distinct".to_string());
        }
        validate_network(&req.network)?;
        validate_omni_atomic("item_subtotal_atomic", req.item_subtotal_atomic, false)?;
        validate_omni_atomic("shipping_fee_atomic", req.shipping_fee_atomic, true)?;
        let total = req
            .item_subtotal_atomic
            .checked_add(req.shipping_fee_atomic)
            .ok_or_else(|| "shipment total overflow".to_string())?;
        validate_omni_atomic("shipment total", total, false)?;
        if req.promised_dispatch_cutoff_unix == 0 {
            return Err("promised_dispatch_cutoff_unix must be > 0".to_string());
        }
        if req.expected_weight_grams == 0 {
            return Err("expected_weight_grams must be > 0".to_string());
        }
        if req.return_window_days == 0 || req.return_window_days > MAX_RETURN_WINDOW_DAYS {
            return Err(format!(
                "return_window_days must be in 1..={MAX_RETURN_WINDOW_DAYS}"
            ));
        }

        let hub = registry
            .hubs
            .get(&req.hub_id)
            .ok_or_else(|| format!("unknown hub_id '{}'", req.hub_id))?;
        if hub.scorecard.revoked {
            return Err(format!("hub '{}' is revoked", req.hub_id));
        }
        if is_wot_revoked(wot, hub.profile.operator_pubkey) {
            return Err(format!(
                "hub '{}' operator_pubkey is revoked in WOT",
                req.hub_id
            ));
        }
        if hub.profile.network != req.network {
            return Err(format!(
                "hub '{}' network '{}' does not match shipment network '{}'",
                req.hub_id, hub.profile.network, req.network
            ));
        }
        if is_wot_revoked(wot, req.seller_pubkey) {
            return Err("seller_pubkey is revoked in WOT".to_string());
        }

        let (curator_pubkey, curator_fee_bps) = match req.curator_endorsement_id {
            None => (None, 0u16),
            Some(end_id) => {
                validate_non_zero_32("curator_endorsement_id", &end_id)?;
                let end = self
                    .curator_endorsements
                    .get(&end_id)
                    .ok_or_else(|| "unknown curator_endorsement_id".to_string())?;
                if end.canonical_sku_id != req.canonical_sku_id {
                    return Err(
                        "curator endorsement canonical_sku_id does not match shipment".to_string(),
                    );
                }
                if end.network != req.network {
                    return Err("curator endorsement network does not match shipment".to_string());
                }
                if end.issued_at_unix > now_unix.saturating_add(MAX_HUB_CLOCK_SKEW_SECS)
                    || now_unix >= end.expires_at_unix
                {
                    return Err("curator endorsement is not active at now_unix".to_string());
                }
                if is_wot_revoked(wot, end.curator_pubkey) {
                    return Err("curator_pubkey is revoked in WOT".to_string());
                }
                if end.curator_pubkey == req.seller_pubkey || end.curator_pubkey == req.buyer_pubkey
                {
                    return Err(
                        "curator_pubkey must be independent of seller_pubkey and buyer_pubkey"
                            .to_string(),
                    );
                }
                (Some(end.curator_pubkey), end.referral_fee_bps)
            }
        };

        self.shipments.insert(
            req.shipment_id,
            ShipmentRecord {
                shipment_id: req.shipment_id,
                hub_id: req.hub_id,
                canonical_sku_id: req.canonical_sku_id,
                seller_pubkey: req.seller_pubkey,
                buyer_pubkey: req.buyer_pubkey,
                network: req.network,
                item_subtotal_atomic: req.item_subtotal_atomic,
                shipping_fee_atomic: req.shipping_fee_atomic,
                promised_dispatch_cutoff_unix: req.promised_dispatch_cutoff_unix,
                expected_weight_grams: req.expected_weight_grams,
                return_window_days: req.return_window_days,
                curator_endorsement_id: req.curator_endorsement_id,
                curator_pubkey,
                curator_fee_bps,
                status: ShipmentStatus::AwaitingDispatch,
                dispatched_unix: None,
                delivered_unix: None,
                return_window_ends_unix: None,
                late_rebate_atomic: 0,
                return_refund_authorized_atomic: 0,
                curator_split_claimed: false,
                curator_split_forfeited: false,
            },
        );
        Ok(())
    }

    /// Processes a caller-pinned carrier oracle scan event in two strict phases:
    /// Phase 1 validates every cryptographic, anti-replay, routing, state-transition, and
    /// arithmetic invariant read-only; Phase 2 commits atomically with zero partial mutation on
    /// error.
    pub fn process_carrier_event(
        &mut self,
        event: &SignedCarrierOracleEvent,
        trusted_carrier_oracles: &[[u8; 33]],
        registry: &mut FulfillmentHubRegistry,
        wot: &WotGraph,
        min_hub_bond_atomic: u64,
        now_unix: u64,
    ) -> Result<CarrierEventOutcome, String> {
        // ---- Phase 1: Strictly read-only validation ----
        if now_unix == 0 {
            return Err("now_unix must be non-zero".to_string());
        }
        validate_omni_atomic("min_hub_bond_atomic", min_hub_bond_atomic, true)?;
        if trusted_carrier_oracles.is_empty() {
            return Err("trusted_carrier_oracles must not be empty".to_string());
        }
        for pk in trusted_carrier_oracles {
            validate_compressed_pubkey(pk)?;
        }
        if !trusted_carrier_oracles.contains(&event.oracle_pubkey) {
            return Err(
                "event oracle_pubkey is not in caller-pinned trusted_carrier_oracles".to_string(),
            );
        }
        event.verify(now_unix)?;
        if self.processed_events.contains(&event.event_id) {
            return Err("duplicate carrier oracle event_id (replay rejected)".to_string());
        }
        if self.processed_events.len() >= MAX_PROCESSED_ORACLE_EVENTS {
            return Err(format!(
                "MAX_PROCESSED_ORACLE_EVENTS ({MAX_PROCESSED_ORACLE_EVENTS}) reached"
            ));
        }

        let shipment = self
            .shipments
            .get(&event.shipment_id)
            .ok_or_else(|| "unknown shipment_id".to_string())?;
        if event.hub_id != shipment.hub_id {
            return Err("carrier event hub_id does not match shipment hub_id".to_string());
        }
        if event.network != shipment.network {
            return Err("carrier event network does not match shipment network".to_string());
        }
        let hub = registry
            .hubs
            .get(&shipment.hub_id)
            .ok_or_else(|| format!("hub '{}' not found in registry", shipment.hub_id))?;
        if hub.profile.network != shipment.network {
            return Err("registered hub network mismatch".to_string());
        }

        enum PreparedCommit {
            Dispatch {
                on_time: bool,
                late_rebate_atomic: u64,
            },
            Delivered {
                delivered_unix: u64,
                return_window_ends_unix: u64,
            },
            ReturnRefunded {
                refund_atomic: u64,
                measured_weight_grams: u32,
                expected_weight_grams: u32,
                curator_pubkey: Option<[u8; 33]>,
            },
            ReturnDisputed {
                measured_weight_grams: u32,
                expected_weight_grams: u32,
                tolerance_grams: u32,
            },
        }

        let commit = match event.kind {
            CarrierEventKind::AcceptedByCarrier => {
                if shipment.status != ShipmentStatus::AwaitingDispatch {
                    return Err(format!(
                        "AcceptedByCarrier invalid from state {:?}",
                        shipment.status
                    ));
                }
                let on_time = event.scanned_unix <= shipment.promised_dispatch_cutoff_unix;
                let late_rebate_atomic = if on_time {
                    0
                } else {
                    shipment.shipping_fee_atomic
                };
                if on_time {
                    hub.scorecard
                        .on_time_dispatches
                        .checked_add(1)
                        .ok_or_else(|| "on_time_dispatches overflow".to_string())?;
                } else {
                    hub.scorecard
                        .late_dispatches
                        .checked_add(1)
                        .ok_or_else(|| "late_dispatches overflow".to_string())?;
                }
                PreparedCommit::Dispatch {
                    on_time,
                    late_rebate_atomic,
                }
            }
            CarrierEventKind::Delivered => {
                if shipment.status != ShipmentStatus::InTransit {
                    return Err(format!(
                        "Delivered invalid from state {:?}",
                        shipment.status
                    ));
                }
                let dispatched_unix = shipment
                    .dispatched_unix
                    .ok_or_else(|| "missing dispatched_unix on InTransit shipment".to_string())?;
                if event.scanned_unix < dispatched_unix {
                    return Err("Delivered scanned_unix cannot precede dispatched_unix".to_string());
                }
                let window_secs = (shipment.return_window_days as u64)
                    .checked_mul(SECONDS_PER_DAY)
                    .ok_or_else(|| "return window seconds overflow".to_string())?;
                let return_window_ends_unix = event
                    .scanned_unix
                    .checked_add(window_secs)
                    .ok_or_else(|| "return_window_ends_unix overflow".to_string())?;
                PreparedCommit::Delivered {
                    delivered_unix: event.scanned_unix,
                    return_window_ends_unix,
                }
            }
            CarrierEventKind::ReturnDropoffScanned {
                measured_weight_grams,
            } => {
                if measured_weight_grams == 0 {
                    return Err(
                        "ReturnDropoffScanned requires measured_weight_grams > 0".to_string()
                    );
                }
                if shipment.status != ShipmentStatus::Delivered {
                    return Err(format!(
                        "ReturnDropoffScanned invalid from state {:?}",
                        shipment.status
                    ));
                }
                if shipment.curator_split_claimed {
                    return Err(
                        "ReturnDropoffScanned rejected: curator split has already been claimed"
                            .to_string(),
                    );
                }
                let delivered_unix = shipment
                    .delivered_unix
                    .ok_or_else(|| "missing delivered_unix on Delivered shipment".to_string())?;
                let return_window_ends_unix = shipment.return_window_ends_unix.ok_or_else(|| {
                    "missing return_window_ends_unix on Delivered shipment".to_string()
                })?;
                if event.scanned_unix < delivered_unix {
                    return Err(
                        "ReturnDropoffScanned scanned_unix cannot precede delivered_unix"
                            .to_string(),
                    );
                }
                if event.scanned_unix > return_window_ends_unix {
                    return Err("return window has expired".to_string());
                }
                let tolerance_grams =
                    compute_return_weight_tolerance_grams(shipment.expected_weight_grams);
                let diff = measured_weight_grams.abs_diff(shipment.expected_weight_grams);
                if diff <= tolerance_grams {
                    let gross = shipment
                        .item_subtotal_atomic
                        .checked_add(shipment.shipping_fee_atomic)
                        .ok_or_else(|| "refund gross total overflow".to_string())?;
                    let refund_atomic = gross
                        .checked_sub(shipment.late_rebate_atomic)
                        .ok_or_else(|| "late rebate exceeds gross order total".to_string())?;
                    validate_omni_atomic("refund_atomic", refund_atomic, false)?;
                    hub.scorecard
                        .returned_shipments
                        .checked_add(1)
                        .ok_or_else(|| "returned_shipments overflow".to_string())?;
                    if let Some(cpk) = shipment.curator_pubkey {
                        if let Some(stats) = self.curator_stats.get(&cpk) {
                            stats
                                .returned_orders
                                .checked_add(1)
                                .ok_or_else(|| "curator returned_orders overflow".to_string())?;
                        }
                    }
                    PreparedCommit::ReturnRefunded {
                        refund_atomic,
                        measured_weight_grams,
                        expected_weight_grams: shipment.expected_weight_grams,
                        curator_pubkey: shipment.curator_pubkey,
                    }
                } else {
                    hub.scorecard
                        .return_weight_fraud_flags
                        .checked_add(1)
                        .ok_or_else(|| "return_weight_fraud_flags overflow".to_string())?;
                    PreparedCommit::ReturnDisputed {
                        measured_weight_grams,
                        expected_weight_grams: shipment.expected_weight_grams,
                        tolerance_grams,
                    }
                }
            }
        };

        // ---- Phase 2: Atomic commit (infallible) ----
        self.processed_events.insert(event.event_id);
        let shipment = self
            .shipments
            .get_mut(&event.shipment_id)
            .expect("verified shipment exists");
        let hub = registry
            .hubs
            .get_mut(&shipment.hub_id)
            .expect("verified hub exists");

        match commit {
            PreparedCommit::Dispatch {
                on_time,
                late_rebate_atomic,
            } => {
                shipment.status = ShipmentStatus::InTransit;
                shipment.dispatched_unix = Some(event.scanned_unix);
                shipment.late_rebate_atomic = late_rebate_atomic;
                if on_time {
                    hub.scorecard.on_time_dispatches += 1;
                } else {
                    hub.scorecard.late_dispatches += 1;
                }
                let hub_new_on_time_bps = hub.scorecard.on_time_bps();
                let hub_still_fast_verified = hub.scorecard.is_fast_verified_eligible(
                    &hub.profile,
                    min_hub_bond_atomic,
                    wot,
                );
                Ok(CarrierEventOutcome::DispatchRecorded {
                    on_time,
                    late_rebate_atomic,
                    hub_new_on_time_bps,
                    hub_still_fast_verified,
                })
            }
            PreparedCommit::Delivered {
                delivered_unix,
                return_window_ends_unix,
            } => {
                shipment.status = ShipmentStatus::Delivered;
                shipment.delivered_unix = Some(delivered_unix);
                shipment.return_window_ends_unix = Some(return_window_ends_unix);
                Ok(CarrierEventOutcome::DeliveryRecorded {
                    delivered_unix,
                    return_window_ends_unix,
                })
            }
            PreparedCommit::ReturnRefunded {
                refund_atomic,
                measured_weight_grams,
                expected_weight_grams,
                curator_pubkey,
            } => {
                shipment.status = ShipmentStatus::ReturnedRefunded;
                shipment.return_refund_authorized_atomic = refund_atomic;
                shipment.curator_split_forfeited = true;
                hub.scorecard.returned_shipments += 1;
                if let Some(cpk) = curator_pubkey {
                    self.curator_stats.entry(cpk).or_default().returned_orders += 1;
                }
                Ok(CarrierEventOutcome::InstantReturnRefundAuthorized {
                    refund_atomic,
                    measured_weight_grams,
                    expected_weight_grams,
                    curator_split_forfeited: true,
                })
            }
            PreparedCommit::ReturnDisputed {
                measured_weight_grams,
                expected_weight_grams,
                tolerance_grams,
            } => {
                shipment.status = ShipmentStatus::ReturnWeightDisputed;
                hub.scorecard.return_weight_fraud_flags += 1;
                Ok(CarrierEventOutcome::ReturnWeightMismatchHeld {
                    measured_weight_grams,
                    expected_weight_grams,
                    tolerance_grams,
                })
            }
        }
    }

    /// Claims a curator guild referral split strictly AFTER the shipment's return window closes
    /// with zero return and while the curator remains non-revoked in `wot`.
    pub fn claim_curator_split(
        &mut self,
        shipment_id: &[u8; 32],
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<CuratorPayoutAuthorization, String> {
        if now_unix == 0 {
            return Err("now_unix must be non-zero".to_string());
        }
        let shipment = self
            .shipments
            .get(shipment_id)
            .ok_or_else(|| "unknown shipment_id".to_string())?;
        if shipment.status != ShipmentStatus::Delivered {
            return Err(format!(
                "curator split cannot be claimed in shipment state {:?}",
                shipment.status
            ));
        }
        let endorsement_id = shipment
            .curator_endorsement_id
            .ok_or_else(|| "shipment has no curator endorsement".to_string())?;
        let curator_pubkey = shipment
            .curator_pubkey
            .ok_or_else(|| "shipment has no curator_pubkey".to_string())?;
        if shipment.curator_split_forfeited {
            return Err("curator split was permanently forfeited due to return".to_string());
        }
        if shipment.curator_split_claimed {
            return Err("curator split already claimed".to_string());
        }
        let window_ends = shipment
            .return_window_ends_unix
            .ok_or_else(|| "return_window_ends_unix not set".to_string())?;
        if now_unix <= window_ends {
            return Err(format!(
                "return window still open through {window_ends} (now_unix={now_unix}; claim requires now_unix > {window_ends})"
            ));
        }
        if is_wot_revoked(wot, curator_pubkey) {
            return Err("curator_pubkey is revoked in WOT".to_string());
        }
        if shipment.curator_fee_bps == 0 || shipment.curator_fee_bps > MAX_CURATOR_FEE_BPS {
            return Err("invalid curator_fee_bps on shipment".to_string());
        }

        let payout_u128 = ((shipment.item_subtotal_atomic as u128)
            * (shipment.curator_fee_bps as u128))
            / 10_000u128;
        let payout_atomic =
            u64::try_from(payout_u128).map_err(|_| "curator payout overflow".to_string())?;
        if payout_atomic > PRIME_MAX_OMNI_ATOMIC {
            return Err("curator payout exceeds PRIME_MAX_OMNI_ATOMIC".to_string());
        }

        // Pre-check stats overflow before committing.
        if let Some(stats) = self.curator_stats.get(&curator_pubkey) {
            stats
                .clean_orders
                .checked_add(1)
                .ok_or_else(|| "curator clean_orders overflow".to_string())?;
            stats
                .total_payouts_atomic
                .checked_add(payout_atomic)
                .ok_or_else(|| "curator total_payouts_atomic overflow".to_string())?;
        }

        // Commit.
        let shipment = self
            .shipments
            .get_mut(shipment_id)
            .expect("verified shipment exists");
        shipment.curator_split_claimed = true;
        let auth = CuratorPayoutAuthorization {
            shipment_id: shipment.shipment_id,
            endorsement_id,
            curator_pubkey,
            network: shipment.network.clone(),
            item_subtotal_atomic: shipment.item_subtotal_atomic,
            curator_fee_bps: shipment.curator_fee_bps,
            payout_atomic,
            authorized_at_unix: now_unix,
        };
        let stats = self.curator_stats.entry(curator_pubkey).or_default();
        stats.clean_orders += 1;
        stats.total_payouts_atomic += payout_atomic;

        Ok(auth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wot::{AttestationKind, WotAttestation};
    use mastercoin_wire::address::Network;

    const T0: u64 = 1_750_000_000; // 2025-06-15 14:46:40 UTC -> today_start = 1_749_945_600
    const MIN_BOND: u64 = 500_000_000; // 5.00 OMNI atomic

    fn key(seed: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, Network::Regtest).expect("valid key")
    }

    fn id32(tag: u8) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = tag;
        out[31] = tag;
        out
    }

    fn make_hub_profile(
        hub_id: &str,
        sk: &SecretKey,
        hub_kind: HubKind,
        geohash: &str,
        origin_zip3: &str,
        zone1_2: Vec<&str>,
        bond: u64,
        services: Vec<HubServiceSpec>,
        updated_at_unix: u64,
    ) -> SignedFulfillmentHubProfile {
        let mut p = SignedFulfillmentHubProfile {
            version: FULFILLMENT_ROUTING_VERSION,
            hub_id: hub_id.to_string(),
            operator_pubkey: sk.compressed_pubkey(),
            network: "regtest".to_string(),
            hub_kind,
            geohash: geohash.to_string(),
            origin_zip3: origin_zip3.to_string(),
            zone1_2_zip3_prefixes: zone1_2.into_iter().map(String::from).collect(),
            bond_amount_atomic: bond,
            bond_proof_digest: if bond > 0 { id32(0xB0) } else { [0u8; 32] },
            services,
            updated_at_unix,
            operator_signature: Vec::new(),
        };
        p.sign(sk).expect("sign hub profile");
        p
    }

    fn make_stock(
        att_id: u8,
        hub_id: &str,
        hub_sk: &SecretKey,
        sku: [u8; 32],
        seller_pk: [u8; 33],
        price: u64,
        qty: u32,
        weight_g: u32,
        inspected: bool,
        brand_digest: Option<[u8; 32]>,
        issued: u64,
        expires: u64,
    ) -> RegionalStockAttestation {
        let mut att = RegionalStockAttestation {
            version: FULFILLMENT_ROUTING_VERSION,
            attestation_id: id32(att_id),
            hub_id: hub_id.to_string(),
            hub_operator_pubkey: hub_sk.compressed_pubkey(),
            canonical_sku_id: sku,
            seller_pubkey: seller_pk,
            network: "regtest".to_string(),
            unit_price_atomic: price,
            available_qty: qty,
            unit_weight_grams: weight_g,
            warehouse_inspected: inspected,
            brand_authentic_digest: brand_digest,
            issued_at_unix: issued,
            expires_at_unix: expires,
            hub_signature: Vec::new(),
        };
        att.sign(hub_sk).expect("sign stock attestation");
        att
    }

    fn make_event(
        ev_id: u8,
        shipment_id: [u8; 32],
        hub_id: &str,
        kind: CarrierEventKind,
        scanned_unix: u64,
        oracle_sk: &SecretKey,
    ) -> SignedCarrierOracleEvent {
        let mut ev = SignedCarrierOracleEvent {
            version: FULFILLMENT_ROUTING_VERSION,
            event_id: id32(ev_id),
            shipment_id,
            hub_id: hub_id.to_string(),
            network: "regtest".to_string(),
            kind,
            scanned_unix,
            oracle_pubkey: oracle_sk.compressed_pubkey(),
            oracle_signature: Vec::new(),
        };
        ev.sign(oracle_sk).expect("sign carrier event");
        ev
    }

    fn make_endorsement(
        end_id: u8,
        curator_sk: &SecretKey,
        sku: [u8; 32],
        fee_bps: u16,
        issued: u64,
        expires: u64,
    ) -> SignedCuratorEndorsement {
        let mut end = SignedCuratorEndorsement {
            version: FULFILLMENT_ROUTING_VERSION,
            endorsement_id: id32(end_id),
            curator_pubkey: curator_sk.compressed_pubkey(),
            guild_name: "BuyItForLife Hardware Guild".to_string(),
            canonical_sku_id: sku,
            category: "electronics_power".to_string(),
            network: "regtest".to_string(),
            referral_fee_bps: fee_bps,
            audit_evidence_hash: id32(0xE1),
            review_summary: "Teardown verified UL-listed GaN MOSFETs and genuine safety fuse."
                .to_string(),
            issued_at_unix: issued,
            expires_at_unix: expires,
            curator_signature: Vec::new(),
        };
        end.sign(curator_sk).expect("sign curator endorsement");
        end
    }

    fn seed_revoke(wot: &mut WotGraph, seed_sk: &SecretKey, subject: [u8; 33], role: WotRole) {
        let rev = WotAttestation::create_signed(
            seed_sk,
            subject,
            role,
            AttestationKind::Revoke {
                reason_hash: id32(0xFA),
            },
            T0,
            id32(0xFB),
        )
        .expect("revoke attestation");
        wot.ingest_attestation(rev).expect("ingest revoke");
    }

    fn seed_vouch(wot: &mut WotGraph, seed_sk: &SecretKey, subject: [u8; 33], role: WotRole) {
        let vouch = WotAttestation::create_signed(
            seed_sk,
            subject,
            role,
            AttestationKind::Vouch { weight: 90 },
            T0,
            id32(0xAA),
        )
        .expect("vouch attestation");
        wot.ingest_attestation(vouch).expect("ingest vouch");
    }

    #[test]
    fn hub_registry_prevents_hijack_sla_wash_and_enforces_97_percent_badge_cutoff() {
        let op_sk = key(10);
        let attacker_sk = key(11);
        let seller_sk = key(12);
        let buyer_sk = key(13);
        let oracle_sk = key(14);
        let wot = WotGraph::new();

        let mut registry = FulfillmentHubRegistry::new();
        let mut ledger = ShipmentSlaLedger::new();

        let svc = HubServiceSpec {
            tier: DeliveryTier::NextDayRegionalGround,
            carrier_or_provider: "ups-ground".to_string(),
            fee_atomic: 500_000,
            eta_min_hours: 18,
            eta_max_hours: 24,
            cutoff_utc_minute: 1_080, // 18:00 UTC
            max_radius_km: 400,
            supports_blind_label: true,
        };
        let profile_v1 = make_hub_profile(
            "hub_dal_01",
            &op_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["750", "751", "752", "753"],
            MIN_BOND,
            vec![svc.clone()],
            T0,
        );
        registry
            .register_or_update_hub(profile_v1.clone(), T0)
            .expect("register v1");

        // Cross-operator hijack of hub_id must fail
        let hijack = make_hub_profile(
            "hub_dal_01",
            &attacker_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["752"],
            MIN_BOND,
            vec![svc.clone()],
            T0 + 10,
        );
        assert!(registry.register_or_update_hub(hijack, T0 + 10).is_err());

        // Non-monotonic timestamp update must fail
        assert!(registry
            .register_or_update_hub(profile_v1, T0 + 10)
            .is_err());

        // Record 32 on-time dispatches + 1 late dispatch => 32/33 = 96.969% -> 9696 bps < 9700 bps
        let oracles = [oracle_sk.compressed_pubkey()];
        for i in 1u8..=32 {
            let sid = id32(i);
            ledger
                .register_shipment(
                    ShipmentRegistration {
                        shipment_id: sid,
                        hub_id: "hub_dal_01".to_string(),
                        canonical_sku_id: id32(0x55),
                        seller_pubkey: seller_sk.compressed_pubkey(),
                        buyer_pubkey: buyer_sk.compressed_pubkey(),
                        network: "regtest".to_string(),
                        item_subtotal_atomic: 10_000_000,
                        shipping_fee_atomic: 500_000,
                        promised_dispatch_cutoff_unix: T0 + 3_600,
                        expected_weight_grams: 800,
                        return_window_days: 30,
                        curator_endorsement_id: None,
                    },
                    &registry,
                    &wot,
                    T0,
                )
                .expect("register shipment");
            let ev = make_event(
                i,
                sid,
                "hub_dal_01",
                CarrierEventKind::AcceptedByCarrier,
                T0 + 1_800,
                &oracle_sk,
            );
            let out = ledger
                .process_carrier_event(&ev, &oracles, &mut registry, &wot, MIN_BOND, T0 + 1_800)
                .expect("on-time dispatch");
            assert_eq!(
                out,
                CarrierEventOutcome::DispatchRecorded {
                    on_time: true,
                    late_rebate_atomic: 0,
                    hub_new_on_time_bps: 10_000,
                    hub_still_fast_verified: true,
                }
            );
        }

        // 33rd shipment is 1 second past promised cutoff -> late rebate + badge auto-revoked!
        let late_sid = id32(33);
        ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: late_sid,
                    hub_id: "hub_dal_01".to_string(),
                    canonical_sku_id: id32(0x55),
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 10_000_000,
                    shipping_fee_atomic: 500_000,
                    promised_dispatch_cutoff_unix: T0 + 3_600,
                    expected_weight_grams: 800,
                    return_window_days: 30,
                    curator_endorsement_id: None,
                },
                &registry,
                &wot,
                T0,
            )
            .expect("register late shipment");
        let late_ev = make_event(
            33,
            late_sid,
            "hub_dal_01",
            CarrierEventKind::AcceptedByCarrier,
            T0 + 3_601,
            &oracle_sk,
        );
        let late_out = ledger
            .process_carrier_event(&late_ev, &oracles, &mut registry, &wot, MIN_BOND, T0 + 3_601)
            .expect("late dispatch");
        assert_eq!(
            late_out,
            CarrierEventOutcome::DispatchRecorded {
                on_time: false,
                late_rebate_atomic: 500_000,
                hub_new_on_time_bps: 9_696,
                hub_still_fast_verified: false,
            }
        );

        // Attempt SLA-washing by submitting a fresh higher-bond profile update for hub_dal_01
        let profile_v2 = make_hub_profile(
            "hub_dal_01",
            &op_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["750", "751", "752", "753"],
            MIN_BOND * 10,
            vec![svc],
            T0 + 5_000,
        );
        registry
            .register_or_update_hub(profile_v2, T0 + 5_000)
            .expect("legitimate profile update");
        let hub = registry.get_hub("hub_dal_01").unwrap();
        assert_eq!(hub.scorecard.on_time_dispatches, 32);
        assert_eq!(hub.scorecard.late_dispatches, 1);
        assert_eq!(hub.scorecard.on_time_bps(), 9_696);
        assert!(!hub
            .scorecard
            .is_fast_verified_eligible(&hub.profile, MIN_BOND, &wot));

        // Wrong operator key cannot revoke hub; true operator can, and revoked hub cannot update
        assert!(registry.revoke_hub("hub_dal_01", &attacker_sk).is_err());
        registry
            .revoke_hub("hub_dal_01", &op_sk)
            .expect("operator revoke");
        assert!(registry.get_hub("hub_dal_01").unwrap().scorecard.revoked);
    }

    #[test]
    fn privacy_geo_routing_cutoff_rollover_and_anti_temu_default_gate() {
        let seed_sk = key(1);
        let local_hub_sk = key(20);
        let regional_hub_sk = key(21);
        let unbonded_hub_sk = key(22);
        let dropship_hub_sk = key(23);
        let revoked_op_sk = key(24);
        let brand_seller_sk = key(30);
        let wot_seller_sk = key(31);
        let unverified_clone_sk = key(32);
        let revoked_seller_sk = key(33);

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        seed_vouch(&mut wot, &seed_sk, wot_seller_sk.compressed_pubkey(), WotRole::Seller);
        seed_revoke(
            &mut wot,
            &seed_sk,
            revoked_op_sk.compressed_pubkey(),
            WotRole::Arbiter,
        );
        seed_revoke(
            &mut wot,
            &seed_sk,
            revoked_seller_sk.compressed_pubkey(),
            WotRole::Seller,
        );

        let mut registry = FulfillmentHubRegistry::new();
        let ledger = ShipmentSlaLedger::new();
        let sku = id32(0x77);

        // Day start: 1_749_945_600 (2025-06-15 00:00:00 UTC)
        let day_start = 1_749_945_600u64;
        let before_cutoff = day_start + 14 * 3_600; // 14:00 UTC
        let after_cutoff = day_start + 17 * 3_600; // 17:00 UTC

        // Hub A: Local retail POS in geohash "9vg4m", zip3 "752", 15-min pickup + same-day courier (16:00 UTC cutoff)
        let hub_local = make_hub_profile(
            "pos_dallas_uptown",
            &local_hub_sk,
            HubKind::LocalRetailPos,
            "9vg4m",
            "752",
            vec!["752"],
            MIN_BOND,
            vec![
                HubServiceSpec {
                    tier: DeliveryTier::Pickup15Min,
                    carrier_or_provider: "pos-counter".to_string(),
                    fee_atomic: 0,
                    eta_min_hours: 1,
                    eta_max_hours: 1,
                    cutoff_utc_minute: 1_200, // 20:00 UTC
                    max_radius_km: 10,
                    supports_blind_label: false,
                },
                HubServiceSpec {
                    tier: DeliveryTier::SameDayCourier,
                    carrier_or_provider: "roadie".to_string(),
                    fee_atomic: 800_000,
                    eta_min_hours: 2,
                    eta_max_hours: 6,
                    cutoff_utc_minute: 960, // 16:00 UTC
                    max_radius_km: 35,
                    supports_blind_label: true,
                },
            ],
            before_cutoff,
        );
        registry
            .register_or_update_hub(hub_local, before_cutoff)
            .unwrap();

        // Hub B: Regional 3PL covering Zone 1-2 ZIP3 "752" with NextDay + TwoDayNational
        let hub_regional = make_hub_profile(
            "3pl_south_central",
            &regional_hub_sk,
            HubKind::Regional3Pl,
            "9v6k2",
            "787",
            vec!["750", "752", "770", "787"],
            MIN_BOND,
            vec![
                HubServiceSpec {
                    tier: DeliveryTier::NextDayRegionalGround,
                    carrier_or_provider: "ontrac".to_string(),
                    fee_atomic: 400_000,
                    eta_min_hours: 16,
                    eta_max_hours: 24,
                    cutoff_utc_minute: 1_080, // 18:00 UTC
                    max_radius_km: 500,
                    supports_blind_label: true,
                },
                HubServiceSpec {
                    tier: DeliveryTier::TwoDayNational,
                    carrier_or_provider: "ups-2day".to_string(),
                    fee_atomic: 900_000,
                    eta_min_hours: 36,
                    eta_max_hours: 48,
                    cutoff_utc_minute: 960, // 16:00 UTC -> after 16:00 UTC becomes 48+24=72h (>48h!)
                    max_radius_km: 4_000,
                    supports_blind_label: true,
                },
            ],
            before_cutoff,
        );
        registry
            .register_or_update_hub(hub_regional, before_cutoff)
            .unwrap();

        // Hub C: Unbonded hub (must be stripped by FastAndVerifiedOnly)
        let hub_unbonded = make_hub_profile(
            "hub_unbonded",
            &unbonded_hub_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["752"],
            0,
            vec![HubServiceSpec {
                tier: DeliveryTier::NextDayRegionalGround,
                carrier_or_provider: "usps-priority".to_string(),
                fee_atomic: 100_000,
                eta_min_hours: 12,
                eta_max_hours: 20,
                cutoff_utc_minute: 1_080,
                max_radius_km: 300,
                supports_blind_label: false,
            }],
            before_cutoff,
        );
        registry
            .register_or_update_hub(hub_unbonded, before_cutoff)
            .unwrap();

        // Hub D: Cheap 14-day overseas dropshipper (must be stripped by FastAndVerifiedOnly)
        let hub_dropship = make_hub_profile(
            "hub_slow_dropship",
            &dropship_hub_sk,
            HubKind::Regional3Pl,
            "ws10b",
            "999",
            vec!["999"],
            MIN_BOND,
            vec![HubServiceSpec {
                tier: DeliveryTier::ExtendedDropship,
                carrier_or_provider: "ocean-epacket".to_string(),
                fee_atomic: 0,
                eta_min_hours: 240,
                eta_max_hours: 336,
                cutoff_utc_minute: 1_080,
                max_radius_km: 20_000,
                supports_blind_label: false,
            }],
            before_cutoff,
        );
        registry
            .register_or_update_hub(hub_dropship, before_cutoff)
            .unwrap();

        // Hub E: Operator revoked in WOT (must be stripped by FastAndVerifiedOnly)
        let hub_revoked_op = make_hub_profile(
            "hub_revoked_op",
            &revoked_op_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["752"],
            MIN_BOND,
            vec![HubServiceSpec {
                tier: DeliveryTier::SameDayCourier,
                carrier_or_provider: "uber-direct".to_string(),
                fee_atomic: 100_000,
                eta_min_hours: 2,
                eta_max_hours: 4,
                cutoff_utc_minute: 1_200,
                max_radius_km: 30,
                supports_blind_label: true,
            }],
            before_cutoff,
        );
        registry
            .register_or_update_hub(hub_revoked_op, before_cutoff)
            .unwrap();

        // Stock attestations:
        // 1. Local POS brand-authentic + inspected
        registry
            .register_stock_attestation(
                make_stock(
                    1,
                    "pos_dallas_uptown",
                    &local_hub_sk,
                    sku,
                    brand_seller_sk.compressed_pubkey(),
                    5_000_000,
                    10,
                    450,
                    true,
                    Some(id32(0x99)),
                    before_cutoff,
                    before_cutoff + 86_400,
                ),
                before_cutoff,
            )
            .unwrap();

        // 2. Regional 3PL WoT-trusted seller + inspected (no brand digest, allowed via WoT Trusted!)
        registry
            .register_stock_attestation(
                make_stock(
                    2,
                    "3pl_south_central",
                    &regional_hub_sk,
                    sku,
                    wot_seller_sk.compressed_pubkey(),
                    4_500_000,
                    20,
                    450,
                    true,
                    None,
                    before_cutoff,
                    before_cutoff + 86_400,
                ),
                before_cutoff,
            )
            .unwrap();

        // 3. Uninspected stock at regional hub -> stripped by FastAndVerifiedOnly
        registry
            .register_stock_attestation(
                make_stock(
                    3,
                    "3pl_south_central",
                    &regional_hub_sk,
                    sku,
                    brand_seller_sk.compressed_pubkey(),
                    3_000_000,
                    20,
                    450,
                    false,
                    Some(id32(0x99)),
                    before_cutoff,
                    before_cutoff + 86_400,
                ),
                before_cutoff,
            )
            .unwrap();

        // 4. Unverified clone seller (no brand digest, no curator, not WoT Trusted) -> stripped!
        registry
            .register_stock_attestation(
                make_stock(
                    4,
                    "3pl_south_central",
                    &regional_hub_sk,
                    sku,
                    unverified_clone_sk.compressed_pubkey(),
                    2_000_000,
                    50,
                    450,
                    true,
                    None,
                    before_cutoff,
                    before_cutoff + 86_400,
                ),
                before_cutoff,
            )
            .unwrap();

        // 5. Revoked seller -> excluded under ALL filter policies!
        registry
            .register_stock_attestation(
                make_stock(
                    5,
                    "3pl_south_central",
                    &regional_hub_sk,
                    sku,
                    revoked_seller_sk.compressed_pubkey(),
                    1_000_000,
                    50,
                    450,
                    true,
                    Some(id32(0x99)),
                    before_cutoff,
                    before_cutoff + 86_400,
                ),
                before_cutoff,
            )
            .unwrap();

        // 6. Unbonded hub stock -> stripped by FastAndVerifiedOnly
        registry
            .register_stock_attestation(
                make_stock(
                    6,
                    "hub_unbonded",
                    &unbonded_hub_sk,
                    sku,
                    brand_seller_sk.compressed_pubkey(),
                    3_500_000,
                    5,
                    450,
                    true,
                    Some(id32(0x99)),
                    before_cutoff,
                    before_cutoff + 86_400,
                ),
                before_cutoff,
            )
            .unwrap();

        // 7. Cheap dropship stock -> stripped by FastAndVerifiedOnly
        registry
            .register_stock_attestation(
                make_stock(
                    7,
                    "hub_slow_dropship",
                    &dropship_hub_sk,
                    sku,
                    brand_seller_sk.compressed_pubkey(),
                    1_500_000,
                    100,
                    450,
                    true,
                    Some(id32(0x99)),
                    before_cutoff,
                    before_cutoff + 86_400,
                ),
                before_cutoff,
            )
            .unwrap();

        // 8. Revoked hub operator stock -> stripped by FastAndVerifiedOnly
        registry
            .register_stock_attestation(
                make_stock(
                    8,
                    "hub_revoked_op",
                    &revoked_op_sk,
                    sku,
                    brand_seller_sk.compressed_pubkey(),
                    3_000_000,
                    5,
                    450,
                    true,
                    Some(id32(0x99)),
                    before_cutoff,
                    before_cutoff + 86_400,
                ),
                before_cutoff,
            )
            .unwrap();

        // Query BEFORE 16:00 UTC cutoff with default FastAndVerifiedOnly:
        let routes_before = DeliveryRoutePlanner::plan_routes(
            &registry,
            &ledger,
            "752",
            "9vg4x", // shares 4-char prefix "9vg4" with local POS!
            "regtest",
            &sku,
            1,
            RouteFilterPolicy::FastAndVerifiedOnly,
            MIN_BOND,
            &wot,
            before_cutoff,
        )
        .expect("plan routes before cutoff");

        assert_eq!(routes_before.len(), 4);
        assert_eq!(routes_before[0].tier, DeliveryTier::Pickup15Min);
        assert_eq!(routes_before[0].effective_eta_hours, 1);
        assert_eq!(routes_before[1].tier, DeliveryTier::SameDayCourier);
        assert_eq!(routes_before[1].effective_eta_hours, 6);
        assert_eq!(routes_before[2].tier, DeliveryTier::NextDayRegionalGround);
        assert_eq!(routes_before[2].effective_eta_hours, 24);
        assert_eq!(routes_before[3].tier, DeliveryTier::TwoDayNational);
        assert_eq!(routes_before[3].effective_eta_hours, 48);
        assert!(routes_before.iter().all(|r| r.fast_verified_badge));

        // Query AFTER 16:00 UTC cutoff (17:00 UTC):
        // - SameDayCourier rolls over +24h -> 6 + 24 = 30h (still <=48h Prime!)
        // - NextDayRegionalGround (cutoff 18:00 UTC) stays 24h -> now ranks FASTER than SameDay!
        // - TwoDayNational (cutoff 16:00 UTC) rolls over 48 + 24 = 72h (>48h -> STRIPPED by Prime gate!)
        let routes_after = DeliveryRoutePlanner::plan_routes(
            &registry,
            &ledger,
            "752",
            "9vg4x",
            "regtest",
            &sku,
            1,
            RouteFilterPolicy::FastAndVerifiedOnly,
            MIN_BOND,
            &wot,
            after_cutoff,
        )
        .expect("plan routes after cutoff");

        assert_eq!(routes_after.len(), 3);
        assert_eq!(routes_after[0].tier, DeliveryTier::Pickup15Min);
        assert_eq!(routes_after[0].effective_eta_hours, 1);
        assert_eq!(routes_after[1].tier, DeliveryTier::NextDayRegionalGround);
        assert_eq!(routes_after[1].effective_eta_hours, 24);
        assert_eq!(routes_after[2].tier, DeliveryTier::SameDayCourier);
        assert_eq!(routes_after[2].effective_eta_hours, 30);
        assert_eq!(
            routes_after[2].promised_dispatch_cutoff_unix,
            day_start + 960 * 60 + 86_400
        );

        // Distant buyer ("100", "dr5ru") does NOT match local POS or Dallas regional ground,
        // only TwoDayNational (under FastAndVerifiedOnly before cutoff).
        let nyc_routes = DeliveryRoutePlanner::plan_routes(
            &registry,
            &ledger,
            "100",
            "dr5ru",
            "regtest",
            &sku,
            1,
            RouteFilterPolicy::FastAndVerifiedOnly,
            MIN_BOND,
            &wot,
            before_cutoff,
        )
        .expect("nyc routes");
        assert_eq!(nyc_routes.len(), 1);
        assert_eq!(nyc_routes[0].tier, DeliveryTier::TwoDayNational);

        // Under IncludeExtendedAndUnverified, dropship/unbonded/unverified appear with badge=false,
        // while revoked seller AND revoked hub operator STILL never appear.
        let all_routes = DeliveryRoutePlanner::plan_routes(
            &registry,
            &ledger,
            "752",
            "9vg4x",
            "regtest",
            &sku,
            1,
            RouteFilterPolicy::IncludeExtendedAndUnverified,
            MIN_BOND,
            &wot,
            before_cutoff,
        )
        .expect("all routes");
        assert!(all_routes
            .iter()
            .any(|r| r.tier == DeliveryTier::ExtendedDropship && !r.fast_verified_badge));
        assert!(all_routes
            .iter()
            .all(|r| r.seller_pubkey != revoked_seller_sk.compressed_pubkey()));
        assert!(all_routes.iter().all(|r| r.hub_id != "hub_revoked_op"));
    }

    #[test]
    fn carrier_oracle_anti_replay_rogue_rejection_and_zero_mutation_on_error() {
        let hub_sk = key(40);
        let seller_sk = key(41);
        let buyer_sk = key(42);
        let oracle_sk = key(43);
        let rogue_oracle_sk = key(44);
        let wot = WotGraph::new();

        let mut registry = FulfillmentHubRegistry::new();
        let mut ledger = ShipmentSlaLedger::new();
        let hub = make_hub_profile(
            "hub_chi_01",
            &hub_sk,
            HubKind::Regional3Pl,
            "dp3wj",
            "606",
            vec!["606"],
            MIN_BOND,
            vec![HubServiceSpec {
                tier: DeliveryTier::NextDayRegionalGround,
                carrier_or_provider: "ups-ground".to_string(),
                fee_atomic: 600_000,
                eta_min_hours: 18,
                eta_max_hours: 24,
                cutoff_utc_minute: 1_080,
                max_radius_km: 400,
                supports_blind_label: true,
            }],
            T0,
        );
        registry.register_or_update_hub(hub, T0).unwrap();

        let sid = id32(0x11);
        ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: sid,
                    hub_id: "hub_chi_01".to_string(),
                    canonical_sku_id: id32(0x22),
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 20_000_000,
                    shipping_fee_atomic: 600_000,
                    promised_dispatch_cutoff_unix: T0 + 3_600,
                    expected_weight_grams: 1_000,
                    return_window_days: 30,
                    curator_endorsement_id: None,
                },
                &registry,
                &wot,
                T0,
            )
            .unwrap();

        let pinned_oracles = [oracle_sk.compressed_pubkey()];

        // 1. Rogue self-signed oracle must be rejected with zero state mutation
        let rogue_ev = make_event(
            1,
            sid,
            "hub_chi_01",
            CarrierEventKind::AcceptedByCarrier,
            T0 + 100,
            &rogue_oracle_sk,
        );
        assert!(ledger
            .process_carrier_event(&rogue_ev, &pinned_oracles, &mut registry, &wot, MIN_BOND, T0 + 100)
            .is_err());
        assert_eq!(ledger.processed_event_count(), 0);
        assert_eq!(
            ledger.get_shipment(&sid).unwrap().status,
            ShipmentStatus::AwaitingDispatch
        );

        // 2. Out-of-order Delivered before AcceptedByCarrier must fail without consuming event_id
        let premature_delivered = make_event(
            2,
            sid,
            "hub_chi_01",
            CarrierEventKind::Delivered,
            T0 + 200,
            &oracle_sk,
        );
        assert!(ledger
            .process_carrier_event(
                &premature_delivered,
                &pinned_oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 200
            )
            .is_err());
        assert_eq!(ledger.processed_event_count(), 0);

        // 3. Cross-hub event spoofing must fail
        let wrong_hub_ev = make_event(
            3,
            sid,
            "hub_fake_99",
            CarrierEventKind::AcceptedByCarrier,
            T0 + 100,
            &oracle_sk,
        );
        assert!(ledger
            .process_carrier_event(
                &wrong_hub_ev,
                &pinned_oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 100
            )
            .is_err());

        // 4. Cross-network event spoofing must fail
        let mut wrong_net_ev = make_event(
            4,
            sid,
            "hub_chi_01",
            CarrierEventKind::AcceptedByCarrier,
            T0 + 100,
            &oracle_sk,
        );
        wrong_net_ev.network = "mainnet".to_string();
        wrong_net_ev.sign(&oracle_sk).unwrap();
        assert!(ledger
            .process_carrier_event(
                &wrong_net_ev,
                &pinned_oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 100
            )
            .is_err());

        // 5. Valid dispatch commits cleanly; replaying same event_id is rejected
        let good_dispatch = make_event(
            5,
            sid,
            "hub_chi_01",
            CarrierEventKind::AcceptedByCarrier,
            T0 + 100,
            &oracle_sk,
        );
        ledger
            .process_carrier_event(
                &good_dispatch,
                &pinned_oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 100,
            )
            .expect("valid dispatch");
        assert_eq!(ledger.processed_event_count(), 1);
        assert!(ledger
            .process_carrier_event(
                &good_dispatch,
                &pinned_oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 150
            )
            .is_err());
    }

    #[test]
    fn weight_verified_instant_return_no_double_rebate_brick_dispute_and_post_window_reject() {
        let hub_sk = key(50);
        let seller_sk = key(51);
        let buyer_sk = key(52);
        let curator_sk = key(53);
        let oracle_sk = key(54);
        let wot = WotGraph::new();
        let sku = id32(0x88);
        let oracles = [oracle_sk.compressed_pubkey()];

        let mut registry = FulfillmentHubRegistry::new();
        let mut ledger = ShipmentSlaLedger::new();

        let hub = make_hub_profile(
            "hub_lax_01",
            &hub_sk,
            HubKind::Regional3Pl,
            "9q5cs",
            "900",
            vec!["900"],
            MIN_BOND,
            vec![HubServiceSpec {
                tier: DeliveryTier::NextDayRegionalGround,
                carrier_or_provider: "ontrac".to_string(),
                fee_atomic: 1_000_000,
                eta_min_hours: 12,
                eta_max_hours: 24,
                cutoff_utc_minute: 1_080,
                max_radius_km: 300,
                supports_blind_label: true,
            }],
            T0,
        );
        registry.register_or_update_hub(hub, T0).unwrap();

        let end = make_endorsement(1, &curator_sk, sku, 200, T0, T0 + 30 * 86_400);
        ledger
            .register_curator_endorsement(end.clone(), &wot, T0)
            .unwrap();

        // Case A: Late dispatch (1_000_000 shipping rebate already paid!) + valid within-tolerance return scan
        // Expected weight = 1000g -> tolerance = max(25, 50) = 50g -> 1050g passes!
        // Refund must be item_subtotal + shipping_fee - late_rebate = 10_000_000 + 1_000_000 - 1_000_000 = 10_000_000
        let sid_a = id32(0xA1);
        ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: sid_a,
                    hub_id: "hub_lax_01".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 10_000_000,
                    shipping_fee_atomic: 1_000_000,
                    promised_dispatch_cutoff_unix: T0 + 1_000,
                    expected_weight_grams: 1_000,
                    return_window_days: 14,
                    curator_endorsement_id: Some(end.endorsement_id),
                },
                &registry,
                &wot,
                T0,
            )
            .unwrap();

        let ev_late = make_event(
            10,
            sid_a,
            "hub_lax_01",
            CarrierEventKind::AcceptedByCarrier,
            T0 + 2_000, // late!
            &oracle_sk,
        );
        ledger
            .process_carrier_event(&ev_late, &oracles, &mut registry, &wot, MIN_BOND, T0 + 2_000)
            .unwrap();
        let ev_del = make_event(
            11,
            sid_a,
            "hub_lax_01",
            CarrierEventKind::Delivered,
            T0 + 50_000,
            &oracle_sk,
        );
        ledger
            .process_carrier_event(&ev_del, &oracles, &mut registry, &wot, MIN_BOND, T0 + 50_000)
            .unwrap();
        let ev_ret = make_event(
            12,
            sid_a,
            "hub_lax_01",
            CarrierEventKind::ReturnDropoffScanned {
                measured_weight_grams: 1_050, // exact upper edge of 5% = 50g tolerance
            },
            T0 + 100_000,
            &oracle_sk,
        );
        let ret_out = ledger
            .process_carrier_event(&ev_ret, &oracles, &mut registry, &wot, MIN_BOND, T0 + 100_000)
            .expect("instant return refund");
        assert_eq!(
            ret_out,
            CarrierEventOutcome::InstantReturnRefundAuthorized {
                refund_atomic: 10_000_000, // shipping already rebated, zero double-refund!
                measured_weight_grams: 1_050,
                expected_weight_grams: 1_000,
                curator_split_forfeited: true,
            }
        );
        assert_eq!(
            ledger.get_shipment(&sid_a).unwrap().status,
            ShipmentStatus::ReturnedRefunded
        );
        assert_eq!(
            ledger.curator_stats(&curator_sk.compressed_pubkey()).returned_orders,
            1
        );
        // Curator split is permanently forfeited even after return window timestamp passes
        assert!(ledger
            .claim_curator_split(&sid_a, &wot, T0 + 50_000 + 20 * 86_400)
            .is_err());

        // Case B: Brick-in-box / empty-box fraud (expected 1000g, measured 50g -> diff 950g > 50g tol)
        let sid_b = id32(0xB2);
        ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: sid_b,
                    hub_id: "hub_lax_01".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 10_000_000,
                    shipping_fee_atomic: 1_000_000,
                    promised_dispatch_cutoff_unix: T0 + 5_000,
                    expected_weight_grams: 1_000,
                    return_window_days: 14,
                    curator_endorsement_id: Some(end.endorsement_id),
                },
                &registry,
                &wot,
                T0,
            )
            .unwrap();
        ledger
            .process_carrier_event(
                &make_event(
                    20,
                    sid_b,
                    "hub_lax_01",
                    CarrierEventKind::AcceptedByCarrier,
                    T0 + 2_000,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 2_000,
            )
            .unwrap();
        ledger
            .process_carrier_event(
                &make_event(
                    21,
                    sid_b,
                    "hub_lax_01",
                    CarrierEventKind::Delivered,
                    T0 + 50_000,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 50_000,
            )
            .unwrap();
        let fraud_out = ledger
            .process_carrier_event(
                &make_event(
                    22,
                    sid_b,
                    "hub_lax_01",
                    CarrierEventKind::ReturnDropoffScanned {
                        measured_weight_grams: 50,
                    },
                    T0 + 60_000,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 60_000,
            )
            .expect("weight mismatch held");
        assert_eq!(
            fraud_out,
            CarrierEventOutcome::ReturnWeightMismatchHeld {
                measured_weight_grams: 50,
                expected_weight_grams: 1_000,
                tolerance_grams: 50,
            }
        );
        assert_eq!(
            ledger.get_shipment(&sid_b).unwrap().status,
            ShipmentStatus::ReturnWeightDisputed
        );
        assert_eq!(
            ledger
                .get_shipment(&sid_b)
                .unwrap()
                .return_refund_authorized_atomic,
            0
        );
        assert_eq!(
            registry
                .get_hub("hub_lax_01")
                .unwrap()
                .scorecard
                .return_weight_fraud_flags,
            1
        );

        // Case C: Post-return-window dropoff scan must be rejected
        let sid_c = id32(0xC3);
        ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: sid_c,
                    hub_id: "hub_lax_01".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 10_000_000,
                    shipping_fee_atomic: 1_000_000,
                    promised_dispatch_cutoff_unix: T0 + 5_000,
                    expected_weight_grams: 200, // tol = max(25, 10) = 25g
                    return_window_days: 7,
                    curator_endorsement_id: None,
                },
                &registry,
                &wot,
                T0,
            )
            .unwrap();
        ledger
            .process_carrier_event(
                &make_event(
                    30,
                    sid_c,
                    "hub_lax_01",
                    CarrierEventKind::AcceptedByCarrier,
                    T0 + 2_000,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 2_000,
            )
            .unwrap();
        let delivered_at = T0 + 50_000;
        ledger
            .process_carrier_event(
                &make_event(
                    31,
                    sid_c,
                    "hub_lax_01",
                    CarrierEventKind::Delivered,
                    delivered_at,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                delivered_at,
            )
            .unwrap();
        let after_window = delivered_at + 7 * 86_400 + 1;
        assert!(ledger
            .process_carrier_event(
                &make_event(
                    32,
                    sid_c,
                    "hub_lax_01",
                    CarrierEventKind::ReturnDropoffScanned {
                        measured_weight_grams: 200,
                    },
                    after_window,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                after_window,
            )
            .is_err());
    }

    #[test]
    fn anti_temu_curator_guild_return_window_gating_double_claim_and_revocation() {
        let seed_sk = key(1);
        let hub_sk = key(60);
        let seller_sk = key(61);
        let buyer_sk = key(62);
        let curator_sk = key(63);
        let revoked_curator_sk = key(64);
        let oracle_sk = key(65);
        let sku = id32(0x99);
        let oracles = [oracle_sk.compressed_pubkey()];

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        seed_vouch(
            &mut wot,
            &seed_sk,
            curator_sk.compressed_pubkey(),
            WotRole::Arbiter,
        );
        seed_revoke(
            &mut wot,
            &seed_sk,
            revoked_curator_sk.compressed_pubkey(),
            WotRole::Arbiter,
        );

        let mut registry = FulfillmentHubRegistry::new();
        let mut ledger = ShipmentSlaLedger::new();

        let hub = make_hub_profile(
            "hub_nyc_01",
            &hub_sk,
            HubKind::Regional3Pl,
            "dr5ru",
            "100",
            vec!["100", "101"],
            MIN_BOND,
            vec![HubServiceSpec {
                tier: DeliveryTier::NextDayRegionalGround,
                carrier_or_provider: "ups-ground".to_string(),
                fee_atomic: 500_000,
                eta_min_hours: 12,
                eta_max_hours: 24,
                cutoff_utc_minute: 1_080,
                max_radius_km: 250,
                supports_blind_label: true,
            }],
            T0,
        );
        registry.register_or_update_hub(hub, T0).unwrap();

        // Revoked curator endorsement rejected at registration
        let bad_end = make_endorsement(99, &revoked_curator_sk, sku, 150, T0, T0 + 30 * 86_400);
        assert!(ledger
            .register_curator_endorsement(bad_end, &wot, T0)
            .is_err());

        // Fee above 500 bps cap rejected at signing
        let mut overfee_end = SignedCuratorEndorsement {
            version: FULFILLMENT_ROUTING_VERSION,
            endorsement_id: id32(98),
            curator_pubkey: curator_sk.compressed_pubkey(),
            guild_name: "Overfee Guild".to_string(),
            canonical_sku_id: sku,
            category: "electronics".to_string(),
            network: "regtest".to_string(),
            referral_fee_bps: MAX_CURATOR_FEE_BPS + 1,
            audit_evidence_hash: id32(0xE2),
            review_summary: "Too expensive".to_string(),
            issued_at_unix: T0,
            expires_at_unix: T0 + 30 * 86_400,
            curator_signature: Vec::new(),
        };
        assert!(overfee_end.sign(&curator_sk).is_err());
        assert!(overfee_end.curator_signature.is_empty()); // zero mutation on error!

        // Register valid 150 bps (1.50%) curator endorsement
        let good_end = make_endorsement(10, &curator_sk, sku, 150, T0, T0 + 60 * 86_400);
        ledger
            .register_curator_endorsement(good_end.clone(), &wot, T0)
            .unwrap();

        // Also verify curator endorsement unlocks Fast & Verified for an otherwise non-brand-signed seller
        registry
            .register_stock_attestation(
                make_stock(
                    10,
                    "hub_nyc_01",
                    &hub_sk,
                    sku,
                    seller_sk.compressed_pubkey(),
                    20_000_000,
                    5,
                    600,
                    true,
                    None, // no brand digest, seller not WoT Trusted -> unlocked ONLY via curator endorsement!
                    T0,
                    T0 + 86_400,
                ),
                T0,
            )
            .unwrap();
        let routes = DeliveryRoutePlanner::plan_routes(
            &registry,
            &ledger,
            "100",
            "dr5ru",
            "regtest",
            &sku,
            1,
            RouteFilterPolicy::FastAndVerifiedOnly,
            MIN_BOND,
            &wot,
            T0,
        )
        .unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].curator_endorsement_count, 1);
        assert!(routes[0].fast_verified_badge);

        // Register and deliver shipment
        let sid = id32(0xD1);
        ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: sid,
                    hub_id: "hub_nyc_01".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 20_000_000,
                    shipping_fee_atomic: 500_000,
                    promised_dispatch_cutoff_unix: T0 + 3_600,
                    expected_weight_grams: 600,
                    return_window_days: 30,
                    curator_endorsement_id: Some(good_end.endorsement_id),
                },
                &registry,
                &wot,
                T0,
            )
            .unwrap();

        ledger
            .process_carrier_event(
                &make_event(
                    40,
                    sid,
                    "hub_nyc_01",
                    CarrierEventKind::AcceptedByCarrier,
                    T0 + 1_000,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 1_000,
            )
            .unwrap();
        let delivered_at = T0 + 20_000;
        let del_out = ledger
            .process_carrier_event(
                &make_event(
                    41,
                    sid,
                    "hub_nyc_01",
                    CarrierEventKind::Delivered,
                    delivered_at,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                delivered_at,
            )
            .unwrap();
        let window_ends = delivered_at + 30 * 86_400;
        assert_eq!(
            del_out,
            CarrierEventOutcome::DeliveryRecorded {
                delivered_unix: delivered_at,
                return_window_ends_unix: window_ends,
            }
        );

        // Claim before or at exact return window close boundary -> REJECTED (strictly > window_ends)!
        assert!(ledger
            .claim_curator_split(&sid, &wot, window_ends - 1)
            .is_err());
        assert!(ledger
            .claim_curator_split(&sid, &wot, window_ends)
            .is_err());

        // If curator gets revoked before claiming -> REJECTED!
        let mut revoked_wot = wot.clone();
        seed_revoke(
            &mut revoked_wot,
            &seed_sk,
            curator_sk.compressed_pubkey(),
            WotRole::Seller,
        );
        assert!(ledger
            .claim_curator_split(&sid, &revoked_wot, window_ends + 1)
            .is_err());

        // Claim cleanly strictly after return window closes with original non-revoked WoT -> SUCCEEDS!
        // 20_000_000 * 150 / 10_000 = 300_000 atomic units
        let auth = ledger
            .claim_curator_split(&sid, &wot, window_ends + 1)
            .expect("claim curator split");
        assert_eq!(auth.payout_atomic, 300_000);
        assert_eq!(auth.curator_pubkey, curator_sk.compressed_pubkey());
        assert_eq!(auth.endorsement_id, good_end.endorsement_id);

        let stats = ledger.curator_stats(&curator_sk.compressed_pubkey());
        assert_eq!(stats.clean_orders, 1);
        assert_eq!(stats.returned_orders, 0);
        assert_eq!(stats.total_payouts_atomic, 300_000);
        assert_eq!(stats.return_rate_bps(), 0);

        // Double-claim must fail
        assert!(ledger
            .claim_curator_split(&sid, &wot, window_ends + 100)
            .is_err());
    }

    #[test]
    fn injective_digests_and_return_weight_tolerance_boundaries() {
        assert_eq!(compute_return_weight_tolerance_grams(100), 25);
        assert_eq!(compute_return_weight_tolerance_grams(500), 25);
        assert_eq!(compute_return_weight_tolerance_grams(501), 26);
        assert_eq!(compute_return_weight_tolerance_grams(1_000), 50);

        let hub_sk = key(70);
        let seller_sk = key(71);
        let sku = id32(0x42);

        // Distinct Option<brand_authentic_digest> None vs Some produces distinct digests
        let att_none = make_stock(
            1,
            "hub_a",
            &hub_sk,
            sku,
            seller_sk.compressed_pubkey(),
            1_000,
            1,
            500,
            true,
            None,
            T0,
            T0 + 3_600,
        );
        let att_some = make_stock(
            1,
            "hub_a",
            &hub_sk,
            sku,
            seller_sk.compressed_pubkey(),
            1_000,
            1,
            500,
            true,
            Some(id32(0x01)),
            T0,
            T0 + 3_600,
        );
        assert_ne!(att_none.signing_digest(), att_some.signing_digest());

        // Tampering any field breaks verify()
        let mut tampered = att_some;
        tampered.unit_price_atomic += 1;
        assert!(tampered.verify(T0).is_err());
    }

    #[test]
    fn adversarial_validation_bounds_tier_caps_clock_skew_and_self_dealing() {
        let op_sk = key(80);
        let seller_sk = key(81);
        let buyer_sk = key(82);
        let curator_sk = key(83);
        let wot = WotGraph::new();
        let sku = id32(0x66);

        let valid_svc = HubServiceSpec {
            tier: DeliveryTier::SameDayCourier,
            carrier_or_provider: "roadie".to_string(),
            fee_atomic: 400_000,
            eta_min_hours: 2,
            eta_max_hours: 6,
            cutoff_utc_minute: 960,
            max_radius_km: 30,
            supports_blind_label: true,
        };

        // 1. Strict tier ETA bounds rejected
        for (tier, bad_eta_max) in [
            (DeliveryTier::Pickup15Min, 3),
            (DeliveryTier::SameDayCourier, 13),
            (DeliveryTier::NextDayRegionalGround, 29),
            (DeliveryTier::TwoDayNational, 49),
            (DeliveryTier::ExtendedDropship, 48),
        ] {
            let bad = HubServiceSpec {
                tier,
                carrier_or_provider: "carrier".to_string(),
                fee_atomic: 100,
                eta_min_hours: 1,
                eta_max_hours: bad_eta_max,
                cutoff_utc_minute: 600,
                max_radius_km: 10,
                supports_blind_label: false,
            };
            assert!(bad.validate().is_err(), "expected tier {:?} eta {} to fail", tier, bad_eta_max);
        }

        // 2. Invalid geohash ('a' excluded in base32), uppercase geohash, bad zip3, duplicate zip3,
        //    duplicate service, zero bond_proof_digest with non-zero bond, overflow fee
        let mut bad_geo = SignedFulfillmentHubProfile {
            version: FULFILLMENT_ROUTING_VERSION,
            hub_id: "hub_adv".to_string(),
            operator_pubkey: op_sk.compressed_pubkey(),
            network: "regtest".to_string(),
            hub_kind: HubKind::Regional3Pl,
            geohash: "ws10a".to_string(), // 'a' invalid in base32 geohash
            origin_zip3: "752".to_string(),
            zone1_2_zip3_prefixes: vec!["752".to_string()],
            bond_amount_atomic: MIN_BOND,
            bond_proof_digest: id32(0xB1),
            services: vec![valid_svc.clone()],
            updated_at_unix: T0,
            operator_signature: Vec::new(),
        };
        assert!(bad_geo.sign(&op_sk).is_err());
        assert!(bad_geo.operator_signature.is_empty());

        bad_geo.geohash = "9vg4m".to_string();
        bad_geo.zone1_2_zip3_prefixes = vec!["752".to_string(), "752".to_string()];
        assert!(bad_geo.sign(&op_sk).is_err());

        bad_geo.zone1_2_zip3_prefixes = vec!["752".to_string()];
        bad_geo.services = vec![valid_svc.clone(), valid_svc.clone()];
        assert!(bad_geo.sign(&op_sk).is_err());

        bad_geo.services = vec![valid_svc.clone()];
        bad_geo.bond_proof_digest = [0u8; 32];
        assert!(bad_geo.sign(&op_sk).is_err());

        bad_geo.bond_proof_digest = id32(0xB1);
        bad_geo.bond_amount_atomic = PRIME_MAX_OMNI_ATOMIC + 1;
        assert!(bad_geo.sign(&op_sk).is_err());

        // 3. Future clock skew > MAX_HUB_CLOCK_SKEW_SECS & now_unix == 0 rejected
        let mut registry = FulfillmentHubRegistry::new();
        let future_profile = make_hub_profile(
            "hub_future",
            &op_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["752"],
            MIN_BOND,
            vec![valid_svc.clone()],
            T0 + MAX_HUB_CLOCK_SKEW_SECS + 1,
        );
        assert!(registry.register_or_update_hub(future_profile, T0).is_err());

        let good_profile = make_hub_profile(
            "hub_adv",
            &op_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["752"],
            MIN_BOND,
            vec![valid_svc],
            T0,
        );
        assert!(good_profile.verify(0).is_err());
        registry.register_or_update_hub(good_profile, T0).unwrap();

        // 4. SameDayCourier matches via origin_zip3 even with distinct geohash prefix;
        //    expired stock attestation pruned cleanly
        registry
            .register_stock_attestation(
                make_stock(
                    90,
                    "hub_adv",
                    &op_sk,
                    sku,
                    seller_sk.compressed_pubkey(),
                    2_000_000,
                    3,
                    300,
                    true,
                    Some(id32(0x71)),
                    T0,
                    T0 + 3_600,
                ),
                T0,
            )
            .unwrap();
        let mut ledger = ShipmentSlaLedger::new();
        let zip3_routes = DeliveryRoutePlanner::plan_routes(
            &registry,
            &ledger,
            "752",
            "dr5ru", // different geohash, same origin_zip3 "752"
            "regtest",
            &sku,
            1,
            RouteFilterPolicy::FastAndVerifiedOnly,
            MIN_BOND,
            &wot,
            T0,
        )
        .unwrap();
        assert_eq!(zip3_routes.len(), 1);
        assert_eq!(zip3_routes[0].tier, DeliveryTier::SameDayCourier);
        assert_eq!(registry.prune_expired_stock_attestations(T0 + 3_600), 1);
        assert_eq!(registry.stock_attestation_count(), 0);

        // 5. Self-dealing shipments rejected (seller == buyer, curator == seller, curator == buyer)
        let self_end = make_endorsement(55, &seller_sk, sku, 100, T0, T0 + 10 * 86_400);
        ledger
            .register_curator_endorsement(self_end.clone(), &wot, T0)
            .unwrap();
        let buyer_end = make_endorsement(56, &buyer_sk, sku, 100, T0, T0 + 10 * 86_400);
        ledger
            .register_curator_endorsement(buyer_end.clone(), &wot, T0)
            .unwrap();
        let ok_end = make_endorsement(57, &curator_sk, sku, 100, T0, T0 + 10 * 86_400);
        ledger
            .register_curator_endorsement(ok_end.clone(), &wot, T0)
            .unwrap();

        // seller == buyer
        assert!(ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: id32(0xE1),
                    hub_id: "hub_adv".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: seller_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 1_000_000,
                    shipping_fee_atomic: 100_000,
                    promised_dispatch_cutoff_unix: T0 + 3_600,
                    expected_weight_grams: 300,
                    return_window_days: 14,
                    curator_endorsement_id: None,
                },
                &registry,
                &wot,
                T0,
            )
            .is_err());

        // curator == seller
        assert!(ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: id32(0xE2),
                    hub_id: "hub_adv".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 1_000_000,
                    shipping_fee_atomic: 100_000,
                    promised_dispatch_cutoff_unix: T0 + 3_600,
                    expected_weight_grams: 300,
                    return_window_days: 14,
                    curator_endorsement_id: Some(self_end.endorsement_id),
                },
                &registry,
                &wot,
                T0,
            )
            .is_err());

        // curator == buyer
        assert!(ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: id32(0xE3),
                    hub_id: "hub_adv".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 1_000_000,
                    shipping_fee_atomic: 100_000,
                    promised_dispatch_cutoff_unix: T0 + 3_600,
                    expected_weight_grams: 300,
                    return_window_days: 14,
                    curator_endorsement_id: Some(buyer_end.endorsement_id),
                },
                &registry,
                &wot,
                T0,
            )
            .is_err());

        // Independent curator succeeds
        ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: id32(0xE4),
                    hub_id: "hub_adv".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 1_000_000,
                    shipping_fee_atomic: 100_000,
                    promised_dispatch_cutoff_unix: T0 + 3_600,
                    expected_weight_grams: 300,
                    return_window_days: 14,
                    curator_endorsement_id: Some(ok_end.endorsement_id),
                },
                &registry,
                &wot,
                T0,
            )
            .expect("independent curator shipment");
    }

    #[test]
    fn b1_disjoint_return_window_and_post_claim_return_rejected() {
        let hub_sk = key(90);
        let seller_sk = key(91);
        let buyer_sk = key(92);
        let curator_sk = key(93);
        let oracle_sk = key(94);
        let wot = WotGraph::new();
        let sku = id32(0xB1);
        let oracles = [oracle_sk.compressed_pubkey()];

        let mut registry = FulfillmentHubRegistry::new();
        let mut ledger = ShipmentSlaLedger::new();

        let hub = make_hub_profile(
            "hub_b1",
            &hub_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["752"],
            MIN_BOND,
            vec![HubServiceSpec {
                tier: DeliveryTier::NextDayRegionalGround,
                carrier_or_provider: "ups-ground".to_string(),
                fee_atomic: 500_000,
                eta_min_hours: 12,
                eta_max_hours: 24,
                cutoff_utc_minute: 1_080,
                max_radius_km: 300,
                supports_blind_label: true,
            }],
            T0,
        );
        registry.register_or_update_hub(hub, T0).unwrap();

        let end = make_endorsement(1, &curator_sk, sku, 200, T0, T0 + 60 * 86_400);
        ledger
            .register_curator_endorsement(end.clone(), &wot, T0)
            .unwrap();

        // Shipment 1: Claim at exact window_ends fails; claim at window_ends + 1 succeeds;
        // delayed ReturnDropoffScanned with scanned_unix <= window_ends is then REJECTED!
        let sid1 = id32(0x11);
        ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: sid1,
                    hub_id: "hub_b1".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 10_000_000,
                    shipping_fee_atomic: 500_000,
                    promised_dispatch_cutoff_unix: T0 + 3_600,
                    expected_weight_grams: 500,
                    return_window_days: 7,
                    curator_endorsement_id: Some(end.endorsement_id),
                },
                &registry,
                &wot,
                T0,
            )
            .unwrap();
        ledger
            .process_carrier_event(
                &make_event(
                    1,
                    sid1,
                    "hub_b1",
                    CarrierEventKind::AcceptedByCarrier,
                    T0 + 1_000,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 1_000,
            )
            .unwrap();
        let delivered_at = T0 + 10_000;
        ledger
            .process_carrier_event(
                &make_event(
                    2,
                    sid1,
                    "hub_b1",
                    CarrierEventKind::Delivered,
                    delivered_at,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                delivered_at,
            )
            .unwrap();
        let window_ends = delivered_at + 7 * 86_400;

        // Exact boundary timestamp is still inside return window -> claim MUST fail.
        assert!(ledger
            .claim_curator_split(&sid1, &wot, window_ends)
            .is_err());
        assert!(!ledger.get_shipment(&sid1).unwrap().curator_split_claimed);

        // Strictly past window_ends -> claim succeeds.
        let auth = ledger
            .claim_curator_split(&sid1, &wot, window_ends + 1)
            .expect("claim strictly after window_ends");
        assert_eq!(auth.payout_atomic, 200_000);
        assert!(ledger.get_shipment(&sid1).unwrap().curator_split_claimed);

        // Delayed return dropoff event carrying scanned_unix == window_ends MUST be rejected
        // with zero mutation after curator split has already been claimed!
        let processed_before = ledger.processed_event_count();
        let delayed_ret = make_event(
            3,
            sid1,
            "hub_b1",
            CarrierEventKind::ReturnDropoffScanned {
                measured_weight_grams: 500,
            },
            window_ends,
            &oracle_sk,
        );
        assert!(ledger
            .process_carrier_event(
                &delayed_ret,
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                window_ends + 5,
            )
            .is_err());
        assert_eq!(ledger.processed_event_count(), processed_before);
        let rec = ledger.get_shipment(&sid1).unwrap();
        assert_eq!(rec.status, ShipmentStatus::Delivered);
        assert!(!rec.curator_split_forfeited);
        assert_eq!(rec.return_refund_authorized_atomic, 0);
        let stats = ledger.curator_stats(&curator_sk.compressed_pubkey());
        assert_eq!(stats.clean_orders, 1);
        assert_eq!(stats.returned_orders, 0);

        // Shipment 2: ReturnDropoffScanned at exact scanned_unix == window_ends succeeds when unclaimed.
        let sid2 = id32(0x12);
        ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: sid2,
                    hub_id: "hub_b1".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 10_000_000,
                    shipping_fee_atomic: 500_000,
                    promised_dispatch_cutoff_unix: T0 + 3_600,
                    expected_weight_grams: 500,
                    return_window_days: 7,
                    curator_endorsement_id: Some(end.endorsement_id),
                },
                &registry,
                &wot,
                T0,
            )
            .unwrap();
        ledger
            .process_carrier_event(
                &make_event(
                    4,
                    sid2,
                    "hub_b1",
                    CarrierEventKind::AcceptedByCarrier,
                    T0 + 1_000,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 1_000,
            )
            .unwrap();
        ledger
            .process_carrier_event(
                &make_event(
                    5,
                    sid2,
                    "hub_b1",
                    CarrierEventKind::Delivered,
                    delivered_at,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                delivered_at,
            )
            .unwrap();
        let on_boundary_ret = make_event(
            6,
            sid2,
            "hub_b1",
            CarrierEventKind::ReturnDropoffScanned {
                measured_weight_grams: 500,
            },
            window_ends,
            &oracle_sk,
        );
        let ret_out = ledger
            .process_carrier_event(
                &on_boundary_ret,
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                window_ends,
            )
            .expect("return at exact window_ends boundary succeeds");
        assert!(matches!(
            ret_out,
            CarrierEventOutcome::InstantReturnRefundAuthorized { .. }
        ));
    }

    #[test]
    fn b2_zero_gram_unweighed_return_scan_rejected_even_on_lightweight_item() {
        let hub_sk = key(95);
        let seller_sk = key(96);
        let buyer_sk = key(97);
        let oracle_sk = key(98);
        let wot = WotGraph::new();
        let sku = id32(0xB2);
        let oracles = [oracle_sk.compressed_pubkey()];

        let mut registry = FulfillmentHubRegistry::new();
        let mut ledger = ShipmentSlaLedger::new();
        let hub = make_hub_profile(
            "hub_b2",
            &hub_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["752"],
            MIN_BOND,
            vec![HubServiceSpec {
                tier: DeliveryTier::NextDayRegionalGround,
                carrier_or_provider: "usps-ground".to_string(),
                fee_atomic: 200_000,
                eta_min_hours: 12,
                eta_max_hours: 24,
                cutoff_utc_minute: 1_080,
                max_radius_km: 300,
                supports_blind_label: true,
            }],
            T0,
        );
        registry.register_or_update_hub(hub, T0).unwrap();

        // Lightweight item (20g <= 25g MIN_RETURN_WEIGHT_TOLERANCE_GRAMS)
        let sid_light = id32(0x21);
        // Heavy item (1000g) to ensure 0g does not pollute return_weight_fraud_flags either
        let sid_heavy = id32(0x22);
        for (sid, weight_g, ev_base) in [(sid_light, 20u32, 10u8), (sid_heavy, 1_000u32, 20u8)] {
            ledger
                .register_shipment(
                    ShipmentRegistration {
                        shipment_id: sid,
                        hub_id: "hub_b2".to_string(),
                        canonical_sku_id: sku,
                        seller_pubkey: seller_sk.compressed_pubkey(),
                        buyer_pubkey: buyer_sk.compressed_pubkey(),
                        network: "regtest".to_string(),
                        item_subtotal_atomic: 5_000_000,
                        shipping_fee_atomic: 200_000,
                        promised_dispatch_cutoff_unix: T0 + 3_600,
                        expected_weight_grams: weight_g,
                        return_window_days: 14,
                        curator_endorsement_id: None,
                    },
                    &registry,
                    &wot,
                    T0,
                )
                .unwrap();
            ledger
                .process_carrier_event(
                    &make_event(
                        ev_base,
                        sid,
                        "hub_b2",
                        CarrierEventKind::AcceptedByCarrier,
                        T0 + 1_000,
                        &oracle_sk,
                    ),
                    &oracles,
                    &mut registry,
                    &wot,
                    MIN_BOND,
                    T0 + 1_000,
                )
                .unwrap();
            ledger
                .process_carrier_event(
                    &make_event(
                        ev_base + 1,
                        sid,
                        "hub_b2",
                        CarrierEventKind::Delivered,
                        T0 + 10_000,
                        &oracle_sk,
                    ),
                    &oracles,
                    &mut registry,
                    &wot,
                    MIN_BOND,
                    T0 + 10_000,
                )
                .unwrap();
        }

        // 1. sign() refuses 0g measured_weight_grams without mutating signature
        let mut zero_ev = SignedCarrierOracleEvent {
            version: FULFILLMENT_ROUTING_VERSION,
            event_id: id32(0x31),
            shipment_id: sid_light,
            hub_id: "hub_b2".to_string(),
            network: "regtest".to_string(),
            kind: CarrierEventKind::ReturnDropoffScanned {
                measured_weight_grams: 0,
            },
            scanned_unix: T0 + 20_000,
            oracle_pubkey: oracle_sk.compressed_pubkey(),
            oracle_signature: Vec::new(),
        };
        assert!(zero_ev.sign(&oracle_sk).is_err());
        assert!(zero_ev.oracle_signature.is_empty());

        // 2. Even if an external oracle directly signs the raw digest for 0g, verify() and
        //    process_carrier_event() reject it with zero mutation on BOTH light and heavy items.
        for (sid, ev_tag) in [(sid_light, 0x32u8), (sid_heavy, 0x33u8)] {
            let mut raw_zero = SignedCarrierOracleEvent {
                version: FULFILLMENT_ROUTING_VERSION,
                event_id: id32(ev_tag),
                shipment_id: sid,
                hub_id: "hub_b2".to_string(),
                network: "regtest".to_string(),
                kind: CarrierEventKind::ReturnDropoffScanned {
                    measured_weight_grams: 0,
                },
                scanned_unix: T0 + 20_000,
                oracle_pubkey: oracle_sk.compressed_pubkey(),
                oracle_signature: Vec::new(),
            };
            let digest = raw_zero.signing_digest();
            raw_zero.oracle_signature = oracle_sk.sign_ecdsa_der(&digest);
            assert!(raw_zero.verify(T0 + 20_000).is_err());

            let before_events = ledger.processed_event_count();
            assert!(ledger
                .process_carrier_event(
                    &raw_zero,
                    &oracles,
                    &mut registry,
                    &wot,
                    MIN_BOND,
                    T0 + 20_000,
                )
                .is_err());
            assert_eq!(ledger.processed_event_count(), before_events);
            let rec = ledger.get_shipment(&sid).unwrap();
            assert_eq!(rec.status, ShipmentStatus::Delivered);
            assert_eq!(rec.return_refund_authorized_atomic, 0);
        }
        assert_eq!(
            registry
                .get_hub("hub_b2")
                .unwrap()
                .scorecard
                .return_weight_fraud_flags,
            0
        );
    }

    #[test]
    fn b3_self_endorsement_hub_endorsement_and_untrusted_sybil_curator_blocked() {
        let seed_sk = key(100);
        let hub_sk = key(101);
        let seller_sk = key(102);
        let sybil_curator_sk = key(103);
        let trusted_curator_sk = key(104);
        let sku = id32(0xB3);

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        // Even if seller & hub operator are WoT-trusted Arbiters, they MUST NOT count as
        // independent curators for their own attestation!
        seed_vouch(
            &mut wot,
            &seed_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Arbiter,
        );
        seed_vouch(
            &mut wot,
            &seed_sk,
            hub_sk.compressed_pubkey(),
            WotRole::Arbiter,
        );

        let mut registry = FulfillmentHubRegistry::new();
        let mut ledger = ShipmentSlaLedger::new();
        let hub = make_hub_profile(
            "hub_b3",
            &hub_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["752"],
            MIN_BOND,
            vec![HubServiceSpec {
                tier: DeliveryTier::NextDayRegionalGround,
                carrier_or_provider: "ups-ground".to_string(),
                fee_atomic: 400_000,
                eta_min_hours: 12,
                eta_max_hours: 24,
                cutoff_utc_minute: 1_080,
                max_radius_km: 300,
                supports_blind_label: true,
            }],
            T0,
        );
        registry.register_or_update_hub(hub, T0).unwrap();

        // Stock attestation with no brand_authentic_digest and seller not WoT-trusted as Seller.
        registry
            .register_stock_attestation(
                make_stock(
                    1,
                    "hub_b3",
                    &hub_sk,
                    sku,
                    seller_sk.compressed_pubkey(),
                    5_000_000,
                    10,
                    400,
                    true,
                    None,
                    T0,
                    T0 + 86_400,
                ),
                T0,
            )
            .unwrap();

        // 1. Seller self-endorsement -> ignored for provenance
        let seller_self_end = make_endorsement(1, &seller_sk, sku, 100, T0, T0 + 30 * 86_400);
        ledger
            .register_curator_endorsement(seller_self_end, &wot, T0)
            .unwrap();

        // 2. Hub operator self-endorsement -> ignored for provenance on attestations at this hub
        let hub_self_end = make_endorsement(2, &hub_sk, sku, 100, T0, T0 + 30 * 86_400);
        ledger
            .register_curator_endorsement(hub_self_end, &wot, T0)
            .unwrap();

        // 3. Throwaway untrusted Sybil curator keypair (not vouched in WoT) -> ignored!
        let sybil_end = make_endorsement(3, &sybil_curator_sk, sku, 100, T0, T0 + 30 * 86_400);
        ledger
            .register_curator_endorsement(sybil_end, &wot, T0)
            .unwrap();

        let fast_routes = DeliveryRoutePlanner::plan_routes(
            &registry,
            &ledger,
            "752",
            "9vg4m",
            "regtest",
            &sku,
            1,
            RouteFilterPolicy::FastAndVerifiedOnly,
            MIN_BOND,
            &wot,
            T0,
        )
        .unwrap();
        assert!(
            fast_routes.is_empty(),
            "self-endorsement, hub endorsement, and untrusted Sybil must fail FastAndVerifiedOnly"
        );

        let ext_routes = DeliveryRoutePlanner::plan_routes(
            &registry,
            &ledger,
            "752",
            "9vg4m",
            "regtest",
            &sku,
            1,
            RouteFilterPolicy::IncludeExtendedAndUnverified,
            MIN_BOND,
            &wot,
            T0,
        )
        .unwrap();
        assert_eq!(ext_routes.len(), 1);
        assert_eq!(ext_routes[0].curator_endorsement_count, 0);
        assert!(!ext_routes[0].fast_verified_badge);

        // 4. Independent WoT-trusted curator unlocks FastAndVerifiedOnly!
        seed_vouch(
            &mut wot,
            &seed_sk,
            trusted_curator_sk.compressed_pubkey(),
            WotRole::Arbiter,
        );
        let trusted_end =
            make_endorsement(4, &trusted_curator_sk, sku, 150, T0, T0 + 30 * 86_400);
        ledger
            .register_curator_endorsement(trusted_end, &wot, T0)
            .unwrap();

        let verified_routes = DeliveryRoutePlanner::plan_routes(
            &registry,
            &ledger,
            "752",
            "9vg4m",
            "regtest",
            &sku,
            1,
            RouteFilterPolicy::FastAndVerifiedOnly,
            MIN_BOND,
            &wot,
            T0,
        )
        .unwrap();
        assert_eq!(verified_routes.len(), 1);
        assert_eq!(verified_routes[0].curator_endorsement_count, 1);
        assert!(verified_routes[0].fast_verified_badge);
    }

    #[test]
    fn b4_expired_slot_pruning_at_table_cap_with_zero_mutation_on_error() {
        let seed_sk = key(110);
        let hub_sk = key(111);
        let wrong_hub_sk = key(112);
        let seller_sk = key(113);
        let curator_sk = key(114);
        let revoked_curator_sk = key(115);
        let sku = id32(0xB4);

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        seed_revoke(
            &mut wot,
            &seed_sk,
            revoked_curator_sk.compressed_pubkey(),
            WotRole::Arbiter,
        );

        let mut registry = FulfillmentHubRegistry::new();
        let hub = make_hub_profile(
            "hub_b4",
            &hub_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["752"],
            MIN_BOND,
            vec![HubServiceSpec {
                tier: DeliveryTier::NextDayRegionalGround,
                carrier_or_provider: "ups-ground".to_string(),
                fee_atomic: 400_000,
                eta_min_hours: 12,
                eta_max_hours: 24,
                cutoff_utc_minute: 1_080,
                max_radius_km: 300,
                supports_blind_label: true,
            }],
            T0,
        );
        registry.register_or_update_hub(hub, T0).unwrap();

        // ---- Stock attestations cap & pruning ----
        let template_stock = make_stock(
            1,
            "hub_b4",
            &hub_sk,
            sku,
            seller_sk.compressed_pubkey(),
            1_000_000,
            5,
            300,
            true,
            Some(id32(0xAA)),
            T0,
            T0 + 100, // expired at T0 + 200
        );
        for idx in 0..MAX_STOCK_ATTESTATIONS {
            let mut entry = template_stock.clone();
            let mut aid = [0u8; 32];
            aid[0] = 0x5A;
            aid[24..32].copy_from_slice(&(idx as u64).to_be_bytes());
            entry.attestation_id = aid;
            registry.stock_attestations.insert(aid, entry);
        }
        assert_eq!(registry.stock_attestation_count(), MAX_STOCK_ATTESTATIONS);

        let now = T0 + 200;
        // Invalid incoming attestation (wrong hub operator) MUST NOT prune table (zero mutation on error!)
        let wrong_op_att = make_stock(
            2,
            "hub_b4",
            &wrong_hub_sk,
            sku,
            seller_sk.compressed_pubkey(),
            1_000_000,
            5,
            300,
            true,
            Some(id32(0xAA)),
            now,
            now + 3_600,
        );
        assert!(registry
            .register_stock_attestation(wrong_op_att, now)
            .is_err());
        assert_eq!(registry.stock_attestation_count(), MAX_STOCK_ATTESTATIONS);

        // Valid incoming attestation prunes expired slots and commits cleanly
        let fresh_att = make_stock(
            3,
            "hub_b4",
            &hub_sk,
            sku,
            seller_sk.compressed_pubkey(),
            1_000_000,
            5,
            300,
            true,
            Some(id32(0xAA)),
            now,
            now + 3_600,
        );
        registry
            .register_stock_attestation(fresh_att.clone(), now)
            .expect("pruning expired stock slots frees capacity");
        assert_eq!(registry.stock_attestation_count(), 1);
        assert!(registry
            .get_stock_attestation(&fresh_att.attestation_id)
            .is_some());

        // When filled to cap with ALL ACTIVE entries, valid incoming attestation is rejected cleanly
        for idx in 0..(MAX_STOCK_ATTESTATIONS - 1) {
            let mut entry = fresh_att.clone();
            let mut aid = [0u8; 32];
            aid[0] = 0x5B;
            aid[24..32].copy_from_slice(&(idx as u64).to_be_bytes());
            entry.attestation_id = aid;
            registry.stock_attestations.insert(aid, entry);
        }
        assert_eq!(registry.stock_attestation_count(), MAX_STOCK_ATTESTATIONS);
        let overflow_att = make_stock(
            4,
            "hub_b4",
            &hub_sk,
            sku,
            seller_sk.compressed_pubkey(),
            1_000_000,
            5,
            300,
            true,
            Some(id32(0xAA)),
            now,
            now + 3_600,
        );
        assert!(registry
            .register_stock_attestation(overflow_att, now)
            .is_err());
        assert_eq!(registry.stock_attestation_count(), MAX_STOCK_ATTESTATIONS);

        // ---- Curator endorsements cap & pruning ----
        let mut ledger = ShipmentSlaLedger::new();
        let template_end = make_endorsement(1, &curator_sk, sku, 150, T0, T0 + 100);
        for idx in 0..MAX_CURATOR_ENDORSEMENTS {
            let mut entry = template_end.clone();
            let mut eid = [0u8; 32];
            eid[0] = 0x6A;
            eid[24..32].copy_from_slice(&(idx as u64).to_be_bytes());
            entry.endorsement_id = eid;
            ledger.curator_endorsements.insert(eid, entry);
        }
        assert_eq!(ledger.endorsement_count(), MAX_CURATOR_ENDORSEMENTS);

        // Invalid (WoT-revoked) incoming endorsement MUST NOT prune expired entries (zero mutation!)
        let revoked_end = make_endorsement(2, &revoked_curator_sk, sku, 150, now, now + 3_600);
        assert!(ledger
            .register_curator_endorsement(revoked_end, &wot, now)
            .is_err());
        assert_eq!(ledger.endorsement_count(), MAX_CURATOR_ENDORSEMENTS);

        // Valid incoming endorsement prunes expired entries and inserts
        let fresh_end = make_endorsement(3, &curator_sk, sku, 150, now, now + 3_600);
        ledger
            .register_curator_endorsement(fresh_end.clone(), &wot, now)
            .expect("pruning expired curator endorsements frees capacity");
        assert_eq!(ledger.endorsement_count(), 1);
        assert!(ledger.get_endorsement(&fresh_end.endorsement_id).is_some());

        // Direct prune_expired_curator_endorsements test
        assert_eq!(ledger.prune_expired_curator_endorsements(now + 3_599), 0);
        assert_eq!(ledger.prune_expired_curator_endorsements(now + 3_600), 1);
        assert_eq!(ledger.endorsement_count(), 0);

        // When filled to cap with ALL ACTIVE entries, valid incoming endorsement is rejected cleanly
        for idx in 0..MAX_CURATOR_ENDORSEMENTS {
            let mut entry = fresh_end.clone();
            let mut eid = [0u8; 32];
            eid[0] = 0x6B;
            eid[24..32].copy_from_slice(&(idx as u64).to_be_bytes());
            entry.endorsement_id = eid;
            ledger.curator_endorsements.insert(eid, entry);
        }
        assert_eq!(ledger.endorsement_count(), MAX_CURATOR_ENDORSEMENTS);
        let overflow_end = make_endorsement(4, &curator_sk, sku, 150, now, now + 3_600);
        assert!(ledger
            .register_curator_endorsement(overflow_end, &wot, now)
            .is_err());
        assert_eq!(ledger.endorsement_count(), MAX_CURATOR_ENDORSEMENTS);
    }

    #[test]
    fn b5_strict_profile_radius_zip3_and_geohash_validation() {
        let op_sk = key(120);
        let seller_sk = key(121);
        let sku = id32(0xB5);
        let wot = WotGraph::new();

        // 1. max_radius_km == 0 rejected for Pickup15Min and SameDayCourier
        for (tier, eta_max) in [
            (DeliveryTier::Pickup15Min, 1u32),
            (DeliveryTier::SameDayCourier, 6u32),
        ] {
            let bad_svc = HubServiceSpec {
                tier,
                carrier_or_provider: "local-runner".to_string(),
                fee_atomic: 100_000,
                eta_min_hours: 1,
                eta_max_hours: eta_max,
                cutoff_utc_minute: 1_000,
                max_radius_km: 0,
                supports_blind_label: false,
            };
            assert!(bad_svc.validate().is_err());
        }

        // 2. NextDayRegionalGround with empty zone1_2_zip3_prefixes rejected
        let mut empty_zones = SignedFulfillmentHubProfile {
            version: FULFILLMENT_ROUTING_VERSION,
            hub_id: "hub_b5_zones".to_string(),
            operator_pubkey: op_sk.compressed_pubkey(),
            network: "regtest".to_string(),
            hub_kind: HubKind::Regional3Pl,
            geohash: "9vg4m".to_string(),
            origin_zip3: "752".to_string(),
            zone1_2_zip3_prefixes: Vec::new(),
            bond_amount_atomic: MIN_BOND,
            bond_proof_digest: id32(0xB5),
            services: vec![HubServiceSpec {
                tier: DeliveryTier::NextDayRegionalGround,
                carrier_or_provider: "ups-ground".to_string(),
                fee_atomic: 400_000,
                eta_min_hours: 12,
                eta_max_hours: 24,
                cutoff_utc_minute: 1_080,
                max_radius_km: 300,
                supports_blind_label: true,
            }],
            updated_at_unix: T0,
            operator_signature: Vec::new(),
        };
        assert!(empty_zones.sign(&op_sk).is_err());
        assert!(empty_zones.operator_signature.is_empty());

        // 3. Pickup15Min with 3-char hub geohash rejected
        let mut short_geohash = SignedFulfillmentHubProfile {
            version: FULFILLMENT_ROUTING_VERSION,
            hub_id: "hub_b5_geo".to_string(),
            operator_pubkey: op_sk.compressed_pubkey(),
            network: "regtest".to_string(),
            hub_kind: HubKind::LocalRetailPos,
            geohash: "9vg".to_string(), // 3 chars < 4 required for Pickup15Min
            origin_zip3: "752".to_string(),
            zone1_2_zip3_prefixes: vec!["752".to_string()],
            bond_amount_atomic: MIN_BOND,
            bond_proof_digest: id32(0xB5),
            services: vec![HubServiceSpec {
                tier: DeliveryTier::Pickup15Min,
                carrier_or_provider: "pos-counter".to_string(),
                fee_atomic: 0,
                eta_min_hours: 1,
                eta_max_hours: 1,
                cutoff_utc_minute: 1_200,
                max_radius_km: 5,
                supports_blind_label: false,
            }],
            updated_at_unix: T0,
            operator_signature: Vec::new(),
        };
        assert!(short_geohash.sign(&op_sk).is_err());
        assert!(short_geohash.operator_signature.is_empty());

        // 4. 3-char buyer_geohash does NOT match Pickup15Min (requires >=4 chars),
        //    while still matching SameDayCourier (3-char prefix match).
        let mut registry = FulfillmentHubRegistry::new();
        let ledger = ShipmentSlaLedger::new();
        let valid_hub = make_hub_profile(
            "hub_b5_valid",
            &op_sk,
            HubKind::LocalRetailPos,
            "9vg4m",
            "752",
            vec!["752"],
            MIN_BOND,
            vec![
                HubServiceSpec {
                    tier: DeliveryTier::Pickup15Min,
                    carrier_or_provider: "pos-counter".to_string(),
                    fee_atomic: 0,
                    eta_min_hours: 1,
                    eta_max_hours: 1,
                    cutoff_utc_minute: 1_200,
                    max_radius_km: 5,
                    supports_blind_label: false,
                },
                HubServiceSpec {
                    tier: DeliveryTier::SameDayCourier,
                    carrier_or_provider: "roadie".to_string(),
                    fee_atomic: 500_000,
                    eta_min_hours: 2,
                    eta_max_hours: 6,
                    cutoff_utc_minute: 1_200,
                    max_radius_km: 25,
                    supports_blind_label: true,
                },
            ],
            T0,
        );
        registry.register_or_update_hub(valid_hub, T0).unwrap();
        registry
            .register_stock_attestation(
                make_stock(
                    1,
                    "hub_b5_valid",
                    &op_sk,
                    sku,
                    seller_sk.compressed_pubkey(),
                    2_000_000,
                    5,
                    300,
                    true,
                    Some(id32(0x77)),
                    T0,
                    T0 + 86_400,
                ),
                T0,
            )
            .unwrap();
        let routes = DeliveryRoutePlanner::plan_routes(
            &registry,
            &ledger,
            "999",
            "9vg", // 3-char buyer geohash -> matches SameDayCourier, NOT Pickup15Min
            "regtest",
            &sku,
            1,
            RouteFilterPolicy::FastAndVerifiedOnly,
            MIN_BOND,
            &wot,
            T0,
        )
        .unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].tier, DeliveryTier::SameDayCourier);
    }

    #[test]
    fn b6_wot_revoked_pool_operator_and_unicode_c1_controls_rejected() {
        let seed_sk = key(130);
        let pool_op_sk = key(131);
        let seller_sk = key(132);
        let buyer_sk = key(133);
        let curator_sk = key(134);
        let sku = id32(0xB6);

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        seed_revoke(
            &mut wot,
            &seed_sk,
            pool_op_sk.compressed_pubkey(),
            WotRole::PoolOperator,
        );

        let mut registry = FulfillmentHubRegistry::new();
        let mut ledger = ShipmentSlaLedger::new();
        let hub = make_hub_profile(
            "hub_b6_pool_revoked",
            &pool_op_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["752"],
            MIN_BOND,
            vec![HubServiceSpec {
                tier: DeliveryTier::NextDayRegionalGround,
                carrier_or_provider: "ups-ground".to_string(),
                fee_atomic: 400_000,
                eta_min_hours: 12,
                eta_max_hours: 24,
                cutoff_utc_minute: 1_080,
                max_radius_km: 300,
                supports_blind_label: true,
            }],
            T0,
        );
        registry.register_or_update_hub(hub, T0).unwrap();
        registry
            .register_stock_attestation(
                make_stock(
                    1,
                    "hub_b6_pool_revoked",
                    &pool_op_sk,
                    sku,
                    seller_sk.compressed_pubkey(),
                    2_000_000,
                    5,
                    400,
                    true,
                    Some(id32(0x88)),
                    T0,
                    T0 + 86_400,
                ),
                T0,
            )
            .unwrap();

        // Excluded under BOTH FastAndVerifiedOnly AND IncludeExtendedAndUnverified
        for policy in [
            RouteFilterPolicy::FastAndVerifiedOnly,
            RouteFilterPolicy::IncludeExtendedAndUnverified,
        ] {
            let routes = DeliveryRoutePlanner::plan_routes(
                &registry,
                &ledger,
                "752",
                "9vg4m",
                "regtest",
                &sku,
                1,
                policy,
                MIN_BOND,
                &wot,
                T0,
            )
            .unwrap();
            assert!(
                routes.is_empty(),
                "PoolOperator-revoked hub must be excluded under {:?}",
                policy
            );
        }

        // Rejected in ShipmentSlaLedger::register_shipment
        assert!(ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: id32(0x61),
                    hub_id: "hub_b6_pool_revoked".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 2_000_000,
                    shipping_fee_atomic: 400_000,
                    promised_dispatch_cutoff_unix: T0 + 3_600,
                    expected_weight_grams: 400,
                    return_window_days: 14,
                    curator_endorsement_id: None,
                },
                &registry,
                &wot,
                T0,
            )
            .is_err());

        // Unicode C1 control chars (U+0085 NEL, U+009B CSI) rejected in guild_name & review_summary
        let mut c1_guild = SignedCuratorEndorsement {
            version: FULFILLMENT_ROUTING_VERSION,
            endorsement_id: id32(0x62),
            curator_pubkey: curator_sk.compressed_pubkey(),
            guild_name: "Hardware\u{0085}Guild".to_string(),
            canonical_sku_id: sku,
            category: "electronics".to_string(),
            network: "regtest".to_string(),
            referral_fee_bps: 100,
            audit_evidence_hash: id32(0xE6),
            review_summary: "Clean audit.".to_string(),
            issued_at_unix: T0,
            expires_at_unix: T0 + 86_400,
            curator_signature: Vec::new(),
        };
        assert!(c1_guild.sign(&curator_sk).is_err());

        c1_guild.guild_name = "Hardware Guild".to_string();
        c1_guild.review_summary = "ANSI\u{009B}31mInjected".to_string();
        assert!(c1_guild.sign(&curator_sk).is_err());
    }

    #[test]
    fn edge_cases_zero_shipping_late_return_network_switch_revoked_hub_and_claim_states() {
        let hub_sk = key(140);
        let seller_sk = key(141);
        let buyer_sk = key(142);
        let curator_sk = key(143);
        let oracle_sk = key(144);
        let wot = WotGraph::new();
        let sku = id32(0xEE);
        let oracles = [oracle_sk.compressed_pubkey()];

        let mut registry = FulfillmentHubRegistry::new();
        let mut ledger = ShipmentSlaLedger::new();

        let svc = HubServiceSpec {
            tier: DeliveryTier::NextDayRegionalGround,
            carrier_or_provider: "ups-ground".to_string(),
            fee_atomic: 0,
            eta_min_hours: 12,
            eta_max_hours: 24,
            cutoff_utc_minute: 1_080,
            max_radius_km: 300,
            supports_blind_label: true,
        };
        let hub = make_hub_profile(
            "hub_edge",
            &hub_sk,
            HubKind::Regional3Pl,
            "9vg4m",
            "752",
            vec!["752"],
            MIN_BOND,
            vec![svc.clone()],
            T0,
        );
        registry.register_or_update_hub(hub, T0).unwrap();

        // 1. Network-switch update rejected with zero mutation
        let mut switch_net = SignedFulfillmentHubProfile {
            version: FULFILLMENT_ROUTING_VERSION,
            hub_id: "hub_edge".to_string(),
            operator_pubkey: hub_sk.compressed_pubkey(),
            network: "mainnet".to_string(),
            hub_kind: HubKind::Regional3Pl,
            geohash: "9vg4m".to_string(),
            origin_zip3: "752".to_string(),
            zone1_2_zip3_prefixes: vec!["752".to_string()],
            bond_amount_atomic: MIN_BOND,
            bond_proof_digest: id32(0xB0),
            services: vec![svc],
            updated_at_unix: T0 + 10,
            operator_signature: Vec::new(),
        };
        switch_net.sign(&hub_sk).unwrap();
        assert!(registry
            .register_or_update_hub(switch_net, T0 + 10)
            .is_err());
        assert_eq!(
            registry.get_hub("hub_edge").unwrap().profile.network,
            "regtest"
        );

        let end = make_endorsement(1, &curator_sk, sku, 100, T0, T0 + 60 * 86_400);
        ledger
            .register_curator_endorsement(end.clone(), &wot, T0)
            .unwrap();

        // 2. shipping_fee_atomic == 0 late dispatch + valid return
        let sid_free = id32(0xF1);
        ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: sid_free,
                    hub_id: "hub_edge".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 7_500_000,
                    shipping_fee_atomic: 0,
                    promised_dispatch_cutoff_unix: T0 + 1_000,
                    expected_weight_grams: 400,
                    return_window_days: 7,
                    curator_endorsement_id: Some(end.endorsement_id),
                },
                &registry,
                &wot,
                T0,
            )
            .unwrap();

        // claim_curator_split rejected in AwaitingDispatch
        assert!(ledger
            .claim_curator_split(&sid_free, &wot, T0 + 30 * 86_400)
            .is_err());

        let late_free = ledger
            .process_carrier_event(
                &make_event(
                    1,
                    sid_free,
                    "hub_edge",
                    CarrierEventKind::AcceptedByCarrier,
                    T0 + 2_000, // late
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 2_000,
            )
            .expect("late free shipping dispatch");
        assert!(matches!(
            late_free,
            CarrierEventOutcome::DispatchRecorded {
                on_time: false,
                late_rebate_atomic: 0,
                ..
            }
        ));

        // claim_curator_split rejected in InTransit
        assert!(ledger
            .claim_curator_split(&sid_free, &wot, T0 + 30 * 86_400)
            .is_err());

        ledger
            .process_carrier_event(
                &make_event(
                    2,
                    sid_free,
                    "hub_edge",
                    CarrierEventKind::Delivered,
                    T0 + 10_000,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 10_000,
            )
            .unwrap();
        let ret_free = ledger
            .process_carrier_event(
                &make_event(
                    3,
                    sid_free,
                    "hub_edge",
                    CarrierEventKind::ReturnDropoffScanned {
                        measured_weight_grams: 400,
                    },
                    T0 + 20_000,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 20_000,
            )
            .expect("valid free-shipping return");
        assert_eq!(
            ret_free,
            CarrierEventOutcome::InstantReturnRefundAuthorized {
                refund_atomic: 7_500_000,
                measured_weight_grams: 400,
                expected_weight_grams: 400,
                curator_split_forfeited: true,
            }
        );

        // 3. claim_curator_split rejected in ReturnWeightDisputed
        let sid_disp = id32(0xF2);
        ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: sid_disp,
                    hub_id: "hub_edge".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 5_000_000,
                    shipping_fee_atomic: 200_000,
                    promised_dispatch_cutoff_unix: T0 + 5_000,
                    expected_weight_grams: 1_000,
                    return_window_days: 7,
                    curator_endorsement_id: Some(end.endorsement_id),
                },
                &registry,
                &wot,
                T0,
            )
            .unwrap();
        ledger
            .process_carrier_event(
                &make_event(
                    4,
                    sid_disp,
                    "hub_edge",
                    CarrierEventKind::AcceptedByCarrier,
                    T0 + 1_000,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 1_000,
            )
            .unwrap();
        ledger
            .process_carrier_event(
                &make_event(
                    5,
                    sid_disp,
                    "hub_edge",
                    CarrierEventKind::Delivered,
                    T0 + 10_000,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 10_000,
            )
            .unwrap();
        ledger
            .process_carrier_event(
                &make_event(
                    6,
                    sid_disp,
                    "hub_edge",
                    CarrierEventKind::ReturnDropoffScanned {
                        measured_weight_grams: 100, // brick mismatch
                    },
                    T0 + 20_000,
                    &oracle_sk,
                ),
                &oracles,
                &mut registry,
                &wot,
                MIN_BOND,
                T0 + 20_000,
            )
            .unwrap();
        assert_eq!(
            ledger.get_shipment(&sid_disp).unwrap().status,
            ShipmentStatus::ReturnWeightDisputed
        );
        assert!(ledger
            .claim_curator_split(&sid_disp, &wot, T0 + 10_000 + 8 * 86_400)
            .is_err());

        // 4. Revoked hub rejected on both register_stock_attestation AND register_shipment
        registry.revoke_hub("hub_edge", &hub_sk).unwrap();
        assert!(registry
            .register_stock_attestation(
                make_stock(
                    9,
                    "hub_edge",
                    &hub_sk,
                    sku,
                    seller_sk.compressed_pubkey(),
                    1_000_000,
                    5,
                    300,
                    true,
                    Some(id32(0x11)),
                    T0,
                    T0 + 86_400,
                ),
                T0,
            )
            .is_err());
        assert!(ledger
            .register_shipment(
                ShipmentRegistration {
                    shipment_id: id32(0xF3),
                    hub_id: "hub_edge".to_string(),
                    canonical_sku_id: sku,
                    seller_pubkey: seller_sk.compressed_pubkey(),
                    buyer_pubkey: buyer_sk.compressed_pubkey(),
                    network: "regtest".to_string(),
                    item_subtotal_atomic: 1_000_000,
                    shipping_fee_atomic: 0,
                    promised_dispatch_cutoff_unix: T0 + 5_000,
                    expected_weight_grams: 300,
                    return_window_days: 7,
                    curator_endorsement_id: None,
                },
                &registry,
                &wot,
                T0,
            )
            .is_err());
    }
}
