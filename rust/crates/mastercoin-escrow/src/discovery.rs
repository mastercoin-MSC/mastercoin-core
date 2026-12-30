//! Federated Trillion-Item Commerce Discovery & Untrusted Multi-Indexer Scatter-Gather
//! Verification Protocol (`discovery.rs`) — `std`-only, zero external dependencies.
//!
//! Designed to scale Mastercoin commerce to billions/trillions of items with **zero**
//! centralized search monopoly, **zero** paid promoted-ad slots (`sponsored_ad_slots == 0`),
//! and **zero** trust in remote search indexers:
//!
//! 1. **Pillar 1 — Merchant Self-Publishing (`.well-known/mastercoin-catalog.json`)**:
//!    - [`DiscoveryEndpoint`] strict SSRF-proof origin validation (public lowercase HTTPS DNS
//!      domains or 56-char Tor v3 `.onion:port` only; rejects `http://`, IPv4/IPv6 literals,
//!      `localhost`, `.local`/`.internal`/`.lan`, Tor v2, userinfo, and control chars).
//!    - [`SignedCatalogManifest`] & [`CatalogManifestRegistry`] with monotonic revision
//!      enforcement, cross-merchant origin-hijack protection, validate-before-prune expiry
//!      eviction, and 4-role WoT revocation checks.
//! 2. **Pillar 2 — 4-Key Consistent Sharding & Relay Directory ([`ShardRouter`])**:
//!    - [`DiscoveryShardKey`] partitioning by coarse `GeohashCell` (`3..=6` base32),
//!      zero-PII `Zip3Region` (`ISO2` + 3-digit ZIP), `Category`, deterministic GS1 Mod-10
//!      [`gtin14_shard_bucket`] (`GtinHashPrefix(u8)`), and `GlobalSearch` fallback.
//!    - [`SignedRelayAnnouncement`] with hard `DISCOVERY_MAX_CURATOR_FEE_BPS = 250` (2.5%) cap,
//!      endpoint-hijack rejection, and anti-Sybil distinct-operator + distinct-endpoint scatter
//!      fan-out ranking.
//! 3. **Pillar 3 — Untrusted Multi-Indexer Scatter-Gather Verification & Quarantine**:
//!    - [`ScatterGatherAggregator::merge_and_verify`] independently verifies every listing's
//!      ECDSA signature, expiry, network, state updates, query filters, and local WoT trust.
//!    - **Cross-Indexer Tombstone Convergence**: a valid higher-revision `SoldOut`/`Delisted`
//!      tombstone from any single honest indexer overrides stale `Active` listings returned by
//!      other indexers and penalizes censoring indexers with
//!      [`IndexerMisbehaviorKind::CensoredTombstone`] in [`IndexerReputationLedger`].
//!    - Deterministic local WoT/price/expiry ranking with `sponsored_ad_slots == 0`.
//! 4. **Pillar 4 — Anti-Spam Relay Quota & Bounded PoW Admission**:
//!    - [`DiscoveryAdmissionController`] grants WoT-trusted sellers a zero-PoW fast path up to
//!      `trusted_quota_per_epoch`, requires replay-protected [`DiscoveryPoWStamp`] proof-of-work
//!      from unverified submitters capped at `unverified_quota_per_epoch`, and blocks revoked
//!      actors unconditionally across all 4 `WotRole` variants.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::address::Network;
use mastercoin_wire::hash::sha256;

use crate::freebay::{
    FreebayCategory, ListingLifecycleState, SignedFreebayListing, SignedListingStateUpdate,
};
use crate::wot::{TrustVerdict, WotGraph, WotRole};

// ---------------------------------------------------------------------------
// Protocol Constants, Bounds & Null-Terminated Domain Tags
// ---------------------------------------------------------------------------

/// Protocol version bound into every signed discovery artifact and query digest.
pub const DISCOVERY_PROTOCOL_VERSION: u8 = 1;

/// Null-terminated domain separation tags (distinct per artifact/digest class).
pub const DISCOVERY_CATALOG_MANIFEST_DOMAIN: &[u8] = b"Mastercoin/CatalogManifest/v1\0";
pub const DISCOVERY_RELAY_ANNOUNCE_DOMAIN: &[u8] = b"Mastercoin/RelayAnnounce/v1\0";
pub const DISCOVERY_GTIN_SHARD_DOMAIN: &[u8] = b"Mastercoin/GtinShard/v1\0";
pub const DISCOVERY_QUERY_DIGEST_DOMAIN: &[u8] = b"Mastercoin/DiscoveryQuery/v1\0";
pub const DISCOVERY_POW_STAMP_DOMAIN: &[u8] = b"Mastercoin/DiscoveryPoW/v1\0";

/// Strict Omni Layer `MAX_INT_8_BYTES` ceiling (`i64::MAX as u64`).
pub const DISCOVERY_MAX_OMNI_ATOMIC: u64 = i64::MAX as u64;

/// Maximum TTL for a merchant catalog manifest (30 days).
pub const DISCOVERY_MAX_MANIFEST_TTL_SECS: u64 = 30 * 86_400;

/// Maximum TTL for a relay directory announcement (30 days).
pub const DISCOVERY_MAX_RELAY_TTL_SECS: u64 = 30 * 86_400;

/// Maximum tolerated forward clock skew (5 minutes).
pub const DISCOVERY_MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Maximum item count declared by a single merchant catalog manifest.
pub const DISCOVERY_MAX_CATALOG_ITEMS: u32 = 1_000_000;

/// Maximum manifests tracked in a [`CatalogManifestRegistry`].
pub const DISCOVERY_MAX_MANIFESTS: usize = 4_096;

/// Maximum concurrent active manifests allowed per `(network, canonical_origin)`.
pub const DISCOVERY_MAX_MANIFESTS_PER_ORIGIN: usize = 8;

/// Maximum relays tracked in a [`ShardRouter`] or [`IndexerReputationLedger`].
pub const DISCOVERY_MAX_RELAYS: usize = 2_048;

/// Maximum shards advertised by a single relay announcement.
pub const DISCOVERY_MAX_RELAY_SHARDS: usize = 64;

/// Maximum shard hints advertised by a single merchant catalog manifest.
pub const DISCOVERY_MAX_MANIFEST_SHARDS: usize = 32;

/// Maximum parallel indexers queried in one scatter-gather fan-out.
pub const DISCOVERY_MAX_SCATTER_FANOUT: usize = 8;

/// Maximum hits per query/response page.
pub const DISCOVERY_MAX_PAGE_SIZE: usize = 100;

/// Hard ceiling on return-gated curator referral fee (2.50% = 250 bps; 0 paid ad slots).
pub const DISCOVERY_MAX_CURATOR_FEE_BPS: u16 = 250;

/// Maximum allowed leading-zero PoW difficulty bits.
pub const DISCOVERY_MAX_POW_BITS: u8 = 28;

/// Maximum single-use PoW stamp hashes retained for replay rejection.
pub const DISCOVERY_MAX_USED_POW_STAMPS: usize = 16_384;

/// Maximum endpoint string byte length.
pub const DISCOVERY_MAX_ENDPOINT_LEN: usize = 256;

/// Maximum catalog path string byte length.
pub const DISCOVERY_MAX_PATH_LEN: usize = 256;

/// Maximum query keyword string byte length.
pub const DISCOVERY_MAX_KEYWORD_LEN: usize = 128;

/// Default strike threshold after which a misbehaving indexer is quarantined.
pub const DISCOVERY_DEFAULT_QUARANTINE_THRESHOLD: u32 = 3;

const DISCOVERY_MIN_GEOHASH_LEN: usize = 3;
const DISCOVERY_MAX_GEOHASH_LEN: usize = 6;
const DISCOVERY_MAX_ADMISSION_ACTORS: usize = 16_384;
const DISCOVERY_MAX_MISBEHAVIOR_LOG_PER_INDEXER: usize = 64;
const MIN_DER_SIG_BYTES: usize = 8;
const MAX_DER_SIG_BYTES: usize = 73;

const RESERVED_NON_PUBLIC_TLDS: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "lan",
    "localdomain",
    "arpa",
    "home",
    "corp",
    "intranet",
    "onion",
];

// ---------------------------------------------------------------------------
// Internal Injective Preimage, Validation & WoT Revocation Helpers
// ---------------------------------------------------------------------------

#[inline]
fn network_tag(net: Network) -> u8 {
    match net {
        Network::Mainnet => 1,
        Network::Testnet => 2,
        Network::Regtest => 3,
    }
}

#[inline]
fn push_lp_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&data[..(len as usize)]);
}

#[inline]
fn push_lp_str(buf: &mut Vec<u8>, s: &str) {
    push_lp_bytes(buf, s.as_bytes());
}

#[inline]
fn push_opt_str(buf: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        None => buf.push(0x00),
        Some(s) => {
            buf.push(0x01);
            push_lp_str(buf, s);
        }
    }
}

#[inline]
fn push_opt_u64(buf: &mut Vec<u8>, opt: Option<u64>) {
    match opt {
        None => buf.push(0x00),
        Some(v) => {
            buf.push(0x01);
            buf.extend_from_slice(&v.to_be_bytes());
        }
    }
}

#[inline]
fn has_any_control_char(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn is_canonical_port_str(port_str: &str) -> Option<u16> {
    if port_str.is_empty()
        || !port_str.bytes().all(|b| b.is_ascii_digit())
        || port_str.starts_with('0')
    {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

fn validate_der_sig_bounds(sig: &[u8], label: &str) -> Result<(), String> {
    if sig.len() < MIN_DER_SIG_BYTES || sig.len() > MAX_DER_SIG_BYTES {
        return Err(format!(
            "{label} DER signature length ({}) must be in {MIN_DER_SIG_BYTES}..={MAX_DER_SIG_BYTES}",
            sig.len()
        ));
    }
    Ok(())
}

fn validate_geohash_cell(s: &str) -> Result<(), String> {
    if s.len() < DISCOVERY_MIN_GEOHASH_LEN || s.len() > DISCOVERY_MAX_GEOHASH_LEN {
        return Err(format!(
            "geohash cell length ({}) must be in {DISCOVERY_MIN_GEOHASH_LEN}..={DISCOVERY_MAX_GEOHASH_LEN}",
            s.len()
        ));
    }
    if has_any_control_char(s) {
        return Err("geohash cell must not contain control characters".to_string());
    }
    const BASE32: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";
    if !s.bytes().all(|b| BASE32.contains(&b)) {
        return Err(
            "geohash cell must contain only lowercase geohash base32 characters (0-9b-hjkmnp-z)"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_zip3_region(country_iso2: &str, zip3: &str) -> Result<(), String> {
    if country_iso2.len() != 2 || !country_iso2.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err("country_iso2 must be exactly 2 uppercase ASCII letters (A-Z)".to_string());
    }
    if zip3.len() != 3 || !zip3.bytes().all(|b| b.is_ascii_digit()) {
        return Err("zip3 must be exactly 3 ASCII digits (0-9) with zero street PII".to_string());
    }
    Ok(())
}

/// Checks ALL 4 [`WotRole`] variants (`Seller`, `Arbiter`, `PoolOperator`, `SponsorRelay`)
/// and returns `Ok(true)` if `pubkey` has [`TrustVerdict::Revoked`] in ANY role.
pub fn is_discovery_actor_revoked(wot: &WotGraph, pubkey: &[u8; 33]) -> Result<bool, String> {
    validate_compressed_pubkey(pubkey)?;
    for role in [
        WotRole::Seller,
        WotRole::Arbiter,
        WotRole::PoolOperator,
        WotRole::SponsorRelay,
    ] {
        let eval = wot.evaluate(*pubkey, role)?;
        if eval.verdict == TrustVerdict::Revoked {
            return Ok(true);
        }
    }
    Ok(false)
}

// ===========================================================================
// Pillar 1 — Merchant Self-Publishing (`.well-known/mastercoin-catalog.json`)
// ===========================================================================

/// Validated SSRF-safe discovery origin endpoint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryEndpoint {
    /// Public lowercase ASCII DNS hostname over HTTPS with optional explicit port.
    Https { host: String, port: Option<u16> },
    /// 56-character lowercase base32 Tor v3 `.onion:port` hidden service endpoint.
    TorV3Onion { host: String, port: u16 },
}

impl DiscoveryEndpoint {
    /// Parse and strictly validate a discovery endpoint string.
    pub fn parse(raw: &str) -> Result<Self, String> {
        validate_discovery_endpoint(raw)
    }

    /// Canonical normalized origin key used for origin-hijack and anti-Sybil deduplication
    /// (normalizes default HTTPS port 443 so `https://a.example` and `https://a.example:443`
    /// map to the identical canonical key).
    pub fn canonical_origin_key(&self) -> String {
        match self {
            DiscoveryEndpoint::Https { host, port } => {
                format!("https://{}:{}", host, port.unwrap_or(443))
            }
            DiscoveryEndpoint::TorV3Onion { host, port } => {
                format!("onion://{host}:{port}")
            }
        }
    }
}

/// Strictly validates a merchant or relay endpoint against SSRF, scheme downgrade,
/// raw IP literals, local/private TLDs, Tor v2 `.onion`, userinfo, paths, and control chars.
///
/// Accepts ONLY:
/// 1. `https://<public-lowercase-dns>[:<port>]`
/// 2. `<56-char lowercase base32>.onion:<port>`
pub fn validate_discovery_endpoint(ep: &str) -> Result<DiscoveryEndpoint, String> {
    if ep.is_empty() || ep.len() > DISCOVERY_MAX_ENDPOINT_LEN {
        return Err(format!(
            "endpoint length ({}) must be in 1..={DISCOVERY_MAX_ENDPOINT_LEN}",
            ep.len()
        ));
    }
    if has_any_control_char(ep) || ep.chars().any(|c| c.is_whitespace()) || !ep.is_ascii() {
        return Err(
            "endpoint must be printable ASCII without whitespace or control characters".to_string(),
        );
    }

    if let Some(authority) = ep.strip_prefix("https://") {
        if authority.is_empty() {
            return Err("HTTPS endpoint missing hostname".to_string());
        }
        if authority
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\' | b'[' | b']'))
        {
            return Err(
                "HTTPS endpoint must not contain userinfo, IPv6 brackets, path, query, or fragment"
                    .to_string(),
            );
        }

        let (host, port) = match authority.split_once(':') {
            Some((h, port_str)) => {
                if port_str.contains(':') {
                    return Err("HTTPS endpoint must not contain multiple colons / IPv6 literals".to_string());
                }
                let p = is_canonical_port_str(port_str).ok_or_else(|| {
                    "HTTPS endpoint port must be a canonical integer in 1..=65535 without leading zeros"
                        .to_string()
                })?;
                (h, Some(p))
            }
            None => (authority, None),
        };

        validate_public_lowercase_dns_host(host)?;
        return Ok(DiscoveryEndpoint::Https {
            host: host.to_string(),
            port,
        });
    }

    if ep.contains("://") {
        return Err(
            "endpoint scheme rejected: only strict https:// or port-qualified Tor v3 .onion:port is allowed"
                .to_string(),
        );
    }

    // Must be strict Tor v3 `<56-char lowercase base32>.onion:<port>`.
    if ep
        .bytes()
        .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\' | b'[' | b']'))
    {
        return Err(
            "Tor v3 .onion endpoint must not contain scheme, userinfo, path, query, or fragment"
                .to_string(),
        );
    }
    let Some((host, port_str)) = ep.split_once(':') else {
        return Err(
            "endpoint must be strict https://<host>[:<port>] or Tor v3 <56-char>.onion:<port>"
                .to_string(),
        );
    };
    if port_str.contains(':') {
        return Err("endpoint contains multiple colons".to_string());
    }
    let port = is_canonical_port_str(port_str).ok_or_else(|| {
        "Tor v3 .onion port must be a canonical integer in 1..=65535 without leading zeros"
            .to_string()
    })?;
    let Some(stem) = host.strip_suffix(".onion") else {
        return Err(
            "non-HTTPS endpoint must be a 56-character lowercase Tor v3 .onion:port".to_string(),
        );
    };
    if stem.len() != 56 || !stem.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')) {
        return Err(
            "Tor endpoint must be a valid 56-character lowercase base32 Tor v3 .onion address"
                .to_string(),
        );
    }
    Ok(DiscoveryEndpoint::TorV3Onion {
        host: host.to_string(),
        port,
    })
}

fn validate_public_lowercase_dns_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 {
        return Err("HTTPS hostname length must be in 1..=253 bytes".to_string());
    }
    if host.starts_with('.') || host.ends_with('.') || !host.contains('.') {
        return Err(
            "HTTPS hostname must be a public multi-label lowercase ASCII DNS domain".to_string(),
        );
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err("HTTPS hostname must contain at least two DNS labels".to_string());
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err("HTTPS DNS label length must be in 1..=63 bytes".to_string());
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
            return Err("HTTPS DNS label must start with lowercase [a-z0-9]".to_string());
        }
        if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit()
        {
            return Err("HTTPS DNS label must end with lowercase [a-z0-9]".to_string());
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(
                "HTTPS DNS label must contain only lowercase ASCII [a-z0-9-]".to_string(),
            );
        }
    }

    let tld = labels[labels.len() - 1];
    // Reject all-numeric / IPv4 literals (including octal/hex/short forms):
    // public DNS TLDs must be >= 2 lowercase ASCII letters or valid `xn--` punycode.
    let valid_alpha_tld = tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase());
    let valid_punycode_tld = tld.len() >= 5
        && tld.starts_with("xn--")
        && tld[4..]
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid_alpha_tld && !valid_punycode_tld {
        return Err(
            "HTTPS hostname TLD must be a valid public DNS TLD (IP literals are forbidden)"
                .to_string(),
        );
    }

    if RESERVED_NON_PUBLIC_TLDS.contains(&tld) || labels.contains(&"localhost") {
        return Err(format!(
            "HTTPS hostname uses forbidden local/private/reserved domain '{tld}'"
        ));
    }
    Ok(())
}

/// Strictly validates a merchant catalog manifest path under `/.well-known/mastercoin-catalog`.
pub fn validate_catalog_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > DISCOVERY_MAX_PATH_LEN {
        return Err(format!(
            "catalog_path length ({}) must be in 1..={DISCOVERY_MAX_PATH_LEN}",
            path.len()
        ));
    }
    if has_any_control_char(path) || path.chars().any(|c| c.is_whitespace()) || !path.is_ascii() {
        return Err(
            "catalog_path must be printable ASCII without whitespace or control characters"
                .to_string(),
        );
    }
    if path.contains("..")
        || path.contains("//")
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.contains('%')
    {
        return Err(
            "catalog_path must not contain traversal ('..'), '//', '\\', '?', '#', or '%'"
                .to_string(),
        );
    }
    if path == "/.well-known/mastercoin-catalog.json" {
        return Ok(());
    }
    let Some(rest) = path.strip_prefix("/.well-known/mastercoin-catalog/") else {
        return Err(
            "catalog_path must be '/.well-known/mastercoin-catalog.json' or start with '/.well-known/mastercoin-catalog/'"
                .to_string(),
        );
    };
    if !rest.ends_with(".json") {
        return Err("catalog_path must end with '.json'".to_string());
    }
    let segments: Vec<&str> = rest.split('/').collect();
    if segments.is_empty() {
        return Err("catalog_path missing filename".to_string());
    }
    for (idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err("catalog_path contains invalid path segment".to_string());
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err("catalog_path segment contains disallowed character".to_string());
        }
        if idx + 1 == segments.len() && seg.len() <= ".json".len() {
            return Err("catalog_path filename must have a non-empty stem before '.json'".to_string());
        }
    }
    Ok(())
}

/// Merchant-signed `.well-known/mastercoin-catalog.json` manifest committing to a catalog
/// Merkle root, item count, and shard routing hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCatalogManifest {
    pub version: u8,
    pub merchant_pubkey: [u8; 33],
    pub network: Network,
    pub origin_endpoint: String,
    pub catalog_path: String,
    pub catalog_merkle_root: [u8; 32],
    pub item_count: u32,
    pub shard_hints: Vec<DiscoveryShardKey>,
    pub published_at_unix: u64,
    pub expires_at_unix: u64,
    pub revision: u64,
    pub signature: Vec<u8>,
}

impl SignedCatalogManifest {
    /// Validate all untrusted field invariants without verifying signature or wall clock.
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != DISCOVERY_PROTOCOL_VERSION {
            return Err(format!(
                "unsupported SignedCatalogManifest version {}",
                self.version
            ));
        }
        validate_compressed_pubkey(&self.merchant_pubkey)
            .map_err(|e| format!("invalid merchant_pubkey: {e}"))?;
        validate_discovery_endpoint(&self.origin_endpoint)?;
        validate_catalog_path(&self.catalog_path)?;
        if self.catalog_merkle_root == [0u8; 32] {
            return Err("catalog_merkle_root must be non-zero".to_string());
        }
        if self.item_count == 0 || self.item_count > DISCOVERY_MAX_CATALOG_ITEMS {
            return Err(format!(
                "item_count ({}) must be in 1..={DISCOVERY_MAX_CATALOG_ITEMS}",
                self.item_count
            ));
        }
        if self.shard_hints.is_empty() || self.shard_hints.len() > DISCOVERY_MAX_MANIFEST_SHARDS {
            return Err(format!(
                "shard_hints count ({}) must be in 1..={DISCOVERY_MAX_MANIFEST_SHARDS}",
                self.shard_hints.len()
            ));
        }
        let mut seen = BTreeSet::new();
        for hint in &self.shard_hints {
            hint.validate()?;
            if !seen.insert(hint) {
                return Err("duplicate shard_hint in SignedCatalogManifest".to_string());
            }
        }
        if self.published_at_unix == 0 {
            return Err("published_at_unix must be > 0".to_string());
        }
        let ttl = self
            .expires_at_unix
            .checked_sub(self.published_at_unix)
            .ok_or_else(|| {
                "expires_at_unix must be strictly greater than published_at_unix".to_string()
            })?;
        if ttl == 0 || ttl > DISCOVERY_MAX_MANIFEST_TTL_SECS {
            return Err(format!(
                "manifest TTL ({ttl}s) must be in 1..={DISCOVERY_MAX_MANIFEST_TTL_SECS}"
            ));
        }
        if self.revision == 0 {
            return Err("revision must be >= 1".to_string());
        }
        Ok(())
    }

    /// Canonical 1-to-1 injective signing digest (`DISCOVERY_CATALOG_MANIFEST_DOMAIN`).
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(256);
        pre.extend_from_slice(DISCOVERY_CATALOG_MANIFEST_DOMAIN);
        pre.push(self.version);
        pre.extend_from_slice(&self.merchant_pubkey);
        pre.push(network_tag(self.network));
        push_lp_str(&mut pre, &self.origin_endpoint);
        push_lp_str(&mut pre, &self.catalog_path);
        pre.extend_from_slice(&self.catalog_merkle_root);
        pre.extend_from_slice(&self.item_count.to_be_bytes());
        pre.extend_from_slice(&(self.shard_hints.len() as u32).to_be_bytes());
        for hint in &self.shard_hints {
            hint.encode_into(&mut pre);
        }
        pre.extend_from_slice(&self.published_at_unix.to_be_bytes());
        pre.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        pre.extend_from_slice(&self.revision.to_be_bytes());
        sha256(&pre)
    }

    /// Construct, validate, sign, and self-verify a [`SignedCatalogManifest`].
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        merchant_sk: &SecretKey,
        network: Network,
        origin_endpoint: String,
        catalog_path: String,
        catalog_merkle_root: [u8; 32],
        item_count: u32,
        shard_hints: Vec<DiscoveryShardKey>,
        published_at_unix: u64,
        expires_at_unix: u64,
        revision: u64,
    ) -> Result<Self, String> {
        let mut manifest = Self {
            version: DISCOVERY_PROTOCOL_VERSION,
            merchant_pubkey: merchant_sk.compressed_pubkey(),
            network,
            origin_endpoint,
            catalog_path,
            catalog_merkle_root,
            item_count,
            shard_hints,
            published_at_unix,
            expires_at_unix,
            revision,
            signature: Vec::new(),
        };
        manifest.validate_fields()?;
        let digest = manifest.signing_digest();
        manifest.signature = merchant_sk.sign_ecdsa_der(&digest);
        manifest.verify_signature_only()?;
        Ok(manifest)
    }

    /// Verify field invariants and strict BIP-66 low-S DER ECDSA signature without expiry check.
    pub fn verify_signature_only(&self) -> Result<(), String> {
        self.validate_fields()?;
        validate_der_sig_bounds(&self.signature, "SignedCatalogManifest")?;
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.merchant_pubkey, &digest, &self.signature)
            .map_err(|e| format!("SignedCatalogManifest signature verification error: {e}"))?;
        if !ok {
            return Err("SignedCatalogManifest ECDSA signature invalid".to_string());
        }
        Ok(())
    }

    /// Verify field invariants, signature, clock-skew bound, and non-expiry at `now_unix`.
    pub fn verify(&self, now_unix: u64) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        self.verify_signature_only()?;
        if self.published_at_unix > now_unix.saturating_add(DISCOVERY_MAX_CLOCK_SKEW_SECS) {
            return Err(format!(
                "SignedCatalogManifest published_at_unix ({}) exceeds now_unix ({now_unix}) + clock skew ({DISCOVERY_MAX_CLOCK_SKEW_SECS})",
                self.published_at_unix
            ));
        }
        if now_unix >= self.expires_at_unix {
            return Err(format!(
                "SignedCatalogManifest expired (now={now_unix} >= expires_at={})",
                self.expires_at_unix
            ));
        }
        Ok(())
    }
}

/// Bounded registry of verified merchant `.well-known/mastercoin-catalog.json` manifests.
#[derive(Debug, Default, Clone)]
pub struct CatalogManifestRegistry {
    /// Keyed by `(network_tag, canonical_origin_key, catalog_path)`.
    manifests: BTreeMap<(u8, String, String), SignedCatalogManifest>,
}

impl CatalogManifestRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.manifests.len()
    }

    pub fn is_empty(&self) -> bool {
        self.manifests.is_empty()
    }

    /// Validate and register a [`SignedCatalogManifest`]:
    /// - Rejects revoked merchants across all 4 [`WotRole`] variants.
    /// - Enforces origin-level ownership across ALL paths on `(network, canonical_origin)`:
    ///   rejects registration if any unexpired manifest on the same origin belongs to a
    ///   different merchant.
    /// - Enforces strict monotonic `revision > prev_revision` for the same merchant/origin/path.
    /// - Enforces `DISCOVERY_MAX_MANIFESTS_PER_ORIGIN` per `(network, canonical_origin)` and
    ///   `DISCOVERY_MAX_MANIFESTS` globally (validate-before-prune).
    pub fn register_manifest(
        &mut self,
        manifest: SignedCatalogManifest,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        if is_discovery_actor_revoked(wot, &manifest.merchant_pubkey)? {
            return Err("merchant_pubkey is revoked in Web of Trust".to_string());
        }
        manifest.verify(now_unix)?;

        let ep = validate_discovery_endpoint(&manifest.origin_endpoint)?;
        let net_tag = network_tag(manifest.network);
        let canon_origin = ep.canonical_origin_key();
        let origin_key = (
            net_tag,
            canon_origin.clone(),
            manifest.catalog_path.clone(),
        );

        // Enforce origin-level ownership across ALL paths on `(network_tag, canonical_origin_key)`
        // and count active unexpired manifests on this origin for per-origin cap enforcement.
        let mut active_on_origin: usize = 0;
        for ((existing_net, existing_origin, _existing_path), existing) in &self.manifests {
            if *existing_net != net_tag || *existing_origin != canon_origin {
                continue;
            }
            if now_unix >= existing.expires_at_unix {
                continue;
            }
            if existing.merchant_pubkey != manifest.merchant_pubkey {
                return Err(
                    "origin hijack rejected: origin is already registered by another merchant"
                        .to_string(),
                );
            }
            active_on_origin = active_on_origin.saturating_add(1);
        }

        let mut is_update_of_active_slot = false;
        if let Some(existing) = self.manifests.get(&origin_key) {
            if existing.merchant_pubkey == manifest.merchant_pubkey {
                if manifest.revision <= existing.revision {
                    return Err(format!(
                        "stale manifest revision ({} <= existing {})",
                        manifest.revision, existing.revision
                    ));
                }
                if now_unix < existing.expires_at_unix {
                    is_update_of_active_slot = true;
                }
            } else if now_unix < existing.expires_at_unix {
                return Err(
                    "origin hijack rejected: origin is already registered by another merchant"
                        .to_string(),
                );
            }
        }

        if !is_update_of_active_slot && active_on_origin >= DISCOVERY_MAX_MANIFESTS_PER_ORIGIN {
            return Err(format!(
                "per-origin manifest capacity ({DISCOVERY_MAX_MANIFESTS_PER_ORIGIN}) reached"
            ));
        }

        let active_total = self
            .manifests
            .values()
            .filter(|existing| now_unix < existing.expires_at_unix)
            .count();
        if !is_update_of_active_slot && active_total >= DISCOVERY_MAX_MANIFESTS {
            return Err(format!(
                "CatalogManifestRegistry capacity ({DISCOVERY_MAX_MANIFESTS}) reached"
            ));
        }

        // Validate-before-prune: only mutate registry after all checks succeed.
        self.manifests
            .retain(|_, existing| now_unix < existing.expires_at_unix);

        self.manifests.insert(origin_key, manifest);
        Ok(())
    }

    /// Look up a manifest by `(network, origin_endpoint, catalog_path)`.
    pub fn get(
        &self,
        network: Network,
        origin_endpoint: &str,
        catalog_path: &str,
    ) -> Option<&SignedCatalogManifest> {
        let ep = validate_discovery_endpoint(origin_endpoint).ok()?;
        let key = (
            network_tag(network),
            ep.canonical_origin_key(),
            catalog_path.to_string(),
        );
        self.manifests.get(&key)
    }

    /// Return all active, non-expired, non-future, non-revoked manifests on `network` at `now_unix`.
    pub fn active_manifests(
        &self,
        network: Network,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<Vec<&SignedCatalogManifest>, String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        let mut out = Vec::new();
        for m in self.manifests.values() {
            if m.network != network
                || now_unix >= m.expires_at_unix
                || m.published_at_unix > now_unix.saturating_add(DISCOVERY_MAX_CLOCK_SKEW_SECS)
            {
                continue;
            }
            if is_discovery_actor_revoked(wot, &m.merchant_pubkey)? {
                continue;
            }
            out.push(m);
        }
        Ok(out)
    }
}

// ===========================================================================
// Pillar 2 — 4-Key Consistent Sharding & Relay Directory (`ShardRouter`)
// ===========================================================================

/// Validates a canonical 14-digit GS1 GTIN-14 (strictly 14 ASCII digits, non-zero, Mod-10 check
/// digit) and returns its deterministic 256-way consistent shard bucket:
/// `sha256(DISCOVERY_GTIN_SHARD_DOMAIN || gtin14)[0]`.
pub fn gtin14_shard_bucket(gtin14: &str) -> Result<u8, String> {
    if gtin14.len() != 14 || !gtin14.bytes().all(|b| b.is_ascii_digit()) {
        return Err("GTIN-14 must be exactly 14 ASCII digits".to_string());
    }
    if gtin14.bytes().all(|b| b == b'0') {
        return Err("GTIN-14 must not be all zeros".to_string());
    }
    let bytes = gtin14.as_bytes();
    let mut sum: u32 = 0;
    for (i, &b) in bytes[..13].iter().enumerate() {
        let d = u32::from(b - b'0');
        let weight = if i % 2 == 0 { 3 } else { 1 };
        sum += d * weight;
    }
    let expected_check = ((10 - (sum % 10)) % 10) as u8;
    let actual_check = bytes[13] - b'0';
    if actual_check != expected_check {
        return Err(format!(
            "GTIN-14 GS1 Mod-10 check digit mismatch (expected {expected_check}, got {actual_check})"
        ));
    }

    let mut pre = Vec::with_capacity(DISCOVERY_GTIN_SHARD_DOMAIN.len() + 14);
    pre.extend_from_slice(DISCOVERY_GTIN_SHARD_DOMAIN);
    pre.extend_from_slice(bytes);
    Ok(sha256(&pre)[0])
}

/// 4-key consistent sharding taxonomy + global search fallback for federated discovery relays.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DiscoveryShardKey {
    /// Coarse geohash cell (`3..=6` lowercase base32 chars, no street-level precision).
    GeohashCell(String),
    /// Coarse country + 3-digit ZIP prefix (`A-Z` x2, `0-9` x3) with zero street PII.
    Zip3Region { country_iso2: String, zip3: String },
    /// Marketplace category shard.
    Category(FreebayCategory),
    /// Consistent 256-way GTIN-14 hash prefix bucket (`0..=255`).
    GtinHashPrefix(u8),
    /// Catch-all global full-text fallback shard.
    GlobalSearch,
}

impl DiscoveryShardKey {
    #[inline]
    fn discriminant(&self) -> u8 {
        match self {
            DiscoveryShardKey::GeohashCell(_) => 1,
            DiscoveryShardKey::Zip3Region { .. } => 2,
            DiscoveryShardKey::Category(_) => 3,
            DiscoveryShardKey::GtinHashPrefix(_) => 4,
            DiscoveryShardKey::GlobalSearch => 5,
        }
    }

    /// Validate shard key bounds and character invariants.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            DiscoveryShardKey::GeohashCell(cell) => validate_geohash_cell(cell),
            DiscoveryShardKey::Zip3Region { country_iso2, zip3 } => {
                validate_zip3_region(country_iso2, zip3)
            }
            DiscoveryShardKey::Category(_)
            | DiscoveryShardKey::GtinHashPrefix(_)
            | DiscoveryShardKey::GlobalSearch => Ok(()),
        }
    }

    /// Injective binary encoding with distinct `u8` discriminant and `u32` BE length prefixes.
    pub fn encode_into(&self, buf: &mut Vec<u8>) {
        buf.push(self.discriminant());
        match self {
            DiscoveryShardKey::GeohashCell(cell) => push_lp_str(buf, cell),
            DiscoveryShardKey::Zip3Region { country_iso2, zip3 } => {
                push_lp_str(buf, country_iso2);
                push_lp_str(buf, zip3);
            }
            DiscoveryShardKey::Category(cat) => buf.push(*cat as u8),
            DiscoveryShardKey::GtinHashPrefix(bucket) => buf.push(*bucket),
            DiscoveryShardKey::GlobalSearch => {}
        }
    }

    /// Returns `true` if a relay serving `self` covers `target` (supports exact geohash prefix
    /// matching: e.g., relay `"9v6"` or `"9v6k"` covers query `"9v6kp"`).
    pub fn covers(&self, target: &DiscoveryShardKey) -> bool {
        match (self, target) {
            (DiscoveryShardKey::GeohashCell(relay_cell), DiscoveryShardKey::GeohashCell(q_cell)) => {
                q_cell.starts_with(relay_cell.as_str())
            }
            (
                DiscoveryShardKey::Zip3Region {
                    country_iso2: rc,
                    zip3: rz,
                },
                DiscoveryShardKey::Zip3Region {
                    country_iso2: qc,
                    zip3: qz,
                },
            ) => rc == qc && rz == qz,
            (DiscoveryShardKey::Category(rc), DiscoveryShardKey::Category(qc)) => rc == qc,
            (DiscoveryShardKey::GtinHashPrefix(rb), DiscoveryShardKey::GtinHashPrefix(qb)) => {
                rb == qb
            }
            (DiscoveryShardKey::GlobalSearch, DiscoveryShardKey::GlobalSearch) => true,
            _ => false,
        }
    }
}

impl Ord for DiscoveryShardKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.discriminant().cmp(&other.discriminant()).then_with(|| {
            match (self, other) {
                (DiscoveryShardKey::GeohashCell(a), DiscoveryShardKey::GeohashCell(b)) => a.cmp(b),
                (
                    DiscoveryShardKey::Zip3Region {
                        country_iso2: ac,
                        zip3: az,
                    },
                    DiscoveryShardKey::Zip3Region {
                        country_iso2: bc,
                        zip3: bz,
                    },
                ) => ac.cmp(bc).then_with(|| az.cmp(bz)),
                (DiscoveryShardKey::Category(a), DiscoveryShardKey::Category(b)) => {
                    (*a as u8).cmp(&(*b as u8))
                }
                (DiscoveryShardKey::GtinHashPrefix(a), DiscoveryShardKey::GtinHashPrefix(b)) => {
                    a.cmp(b)
                }
                (DiscoveryShardKey::GlobalSearch, DiscoveryShardKey::GlobalSearch) => Ordering::Equal,
                _ => Ordering::Equal,
            }
        })
    }
}

impl PartialOrd for DiscoveryShardKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Operator-signed relay directory announcement advertising shard coverage, endpoint, and capped
/// return-gated curator referral fee (`<= 250 bps`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRelayAnnouncement {
    pub version: u8,
    pub operator_pubkey: [u8; 33],
    pub network: Network,
    pub endpoint: String,
    pub shards: Vec<DiscoveryShardKey>,
    pub curator_fee_bps: u16,
    pub max_results_per_query: u16,
    pub announced_at_unix: u64,
    pub expires_at_unix: u64,
    pub revision: u64,
    pub signature: Vec<u8>,
}

impl SignedRelayAnnouncement {
    /// Validate all untrusted field invariants without verifying signature or wall clock.
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != DISCOVERY_PROTOCOL_VERSION {
            return Err(format!(
                "unsupported SignedRelayAnnouncement version {}",
                self.version
            ));
        }
        validate_compressed_pubkey(&self.operator_pubkey)
            .map_err(|e| format!("invalid operator_pubkey: {e}"))?;
        validate_discovery_endpoint(&self.endpoint)?;
        if self.shards.is_empty() || self.shards.len() > DISCOVERY_MAX_RELAY_SHARDS {
            return Err(format!(
                "shards count ({}) must be in 1..={DISCOVERY_MAX_RELAY_SHARDS}",
                self.shards.len()
            ));
        }
        let mut seen = BTreeSet::new();
        for shard in &self.shards {
            shard.validate()?;
            if !seen.insert(shard) {
                return Err("duplicate shard in SignedRelayAnnouncement".to_string());
            }
        }
        if self.curator_fee_bps > DISCOVERY_MAX_CURATOR_FEE_BPS {
            return Err(format!(
                "curator_fee_bps ({}) exceeds DISCOVERY_MAX_CURATOR_FEE_BPS ({DISCOVERY_MAX_CURATOR_FEE_BPS})",
                self.curator_fee_bps
            ));
        }
        if self.max_results_per_query == 0
            || usize::from(self.max_results_per_query) > DISCOVERY_MAX_PAGE_SIZE
        {
            return Err(format!(
                "max_results_per_query ({}) must be in 1..={DISCOVERY_MAX_PAGE_SIZE}",
                self.max_results_per_query
            ));
        }
        if self.announced_at_unix == 0 {
            return Err("announced_at_unix must be > 0".to_string());
        }
        let ttl = self
            .expires_at_unix
            .checked_sub(self.announced_at_unix)
            .ok_or_else(|| {
                "expires_at_unix must be strictly greater than announced_at_unix".to_string()
            })?;
        if ttl == 0 || ttl > DISCOVERY_MAX_RELAY_TTL_SECS {
            return Err(format!(
                "relay TTL ({ttl}s) must be in 1..={DISCOVERY_MAX_RELAY_TTL_SECS}"
            ));
        }
        if self.revision == 0 {
            return Err("revision must be >= 1".to_string());
        }
        Ok(())
    }

    /// Canonical 1-to-1 injective signing digest (`DISCOVERY_RELAY_ANNOUNCE_DOMAIN`).
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(256);
        pre.extend_from_slice(DISCOVERY_RELAY_ANNOUNCE_DOMAIN);
        pre.push(self.version);
        pre.extend_from_slice(&self.operator_pubkey);
        pre.push(network_tag(self.network));
        push_lp_str(&mut pre, &self.endpoint);
        pre.extend_from_slice(&(self.shards.len() as u32).to_be_bytes());
        for shard in &self.shards {
            shard.encode_into(&mut pre);
        }
        pre.extend_from_slice(&self.curator_fee_bps.to_be_bytes());
        pre.extend_from_slice(&self.max_results_per_query.to_be_bytes());
        pre.extend_from_slice(&self.announced_at_unix.to_be_bytes());
        pre.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        pre.extend_from_slice(&self.revision.to_be_bytes());
        sha256(&pre)
    }

    /// Construct, validate, sign, and self-verify a [`SignedRelayAnnouncement`].
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        operator_sk: &SecretKey,
        network: Network,
        endpoint: String,
        shards: Vec<DiscoveryShardKey>,
        curator_fee_bps: u16,
        max_results_per_query: u16,
        announced_at_unix: u64,
        expires_at_unix: u64,
        revision: u64,
    ) -> Result<Self, String> {
        let mut ann = Self {
            version: DISCOVERY_PROTOCOL_VERSION,
            operator_pubkey: operator_sk.compressed_pubkey(),
            network,
            endpoint,
            shards,
            curator_fee_bps,
            max_results_per_query,
            announced_at_unix,
            expires_at_unix,
            revision,
            signature: Vec::new(),
        };
        ann.validate_fields()?;
        let digest = ann.signing_digest();
        ann.signature = operator_sk.sign_ecdsa_der(&digest);
        ann.verify_signature_only()?;
        Ok(ann)
    }

    /// Verify field invariants and strict BIP-66 low-S DER ECDSA signature without expiry check.
    pub fn verify_signature_only(&self) -> Result<(), String> {
        self.validate_fields()?;
        validate_der_sig_bounds(&self.signature, "SignedRelayAnnouncement")?;
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.operator_pubkey, &digest, &self.signature)
            .map_err(|e| format!("SignedRelayAnnouncement signature verification error: {e}"))?;
        if !ok {
            return Err("SignedRelayAnnouncement ECDSA signature invalid".to_string());
        }
        Ok(())
    }

    /// Verify field invariants, signature, clock-skew bound, and non-expiry at `now_unix`.
    pub fn verify(&self, now_unix: u64) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        self.verify_signature_only()?;
        if self.announced_at_unix > now_unix.saturating_add(DISCOVERY_MAX_CLOCK_SKEW_SECS) {
            return Err(format!(
                "SignedRelayAnnouncement announced_at_unix ({}) exceeds now_unix ({now_unix}) + clock skew ({DISCOVERY_MAX_CLOCK_SKEW_SECS})",
                self.announced_at_unix
            ));
        }
        if now_unix >= self.expires_at_unix {
            return Err(format!(
                "SignedRelayAnnouncement expired (now={now_unix} >= expires_at={})",
                self.expires_at_unix
            ));
        }
        Ok(())
    }
}

/// Selected indexer target produced by [`ShardRouter::route_query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedIndexerTarget {
    pub operator_pubkey: [u8; 33],
    pub endpoint: String,
    pub curator_fee_bps: u16,
    pub max_results_per_query: u16,
    pub matched_specialized_shard: bool,
    pub operator_wot_score: u32,
    pub reputation_strikes: u32,
}

/// Bounded consistent-sharding relay directory and anti-Sybil scatter-gather router.
#[derive(Debug, Default, Clone)]
pub struct ShardRouter {
    /// Keyed by `(operator_pubkey, network_tag)`.
    relays: BTreeMap<([u8; 33], u8), SignedRelayAnnouncement>,
}

impl ShardRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.relays.len()
    }

    pub fn is_empty(&self) -> bool {
        self.relays.is_empty()
    }

    /// Validate and register a [`SignedRelayAnnouncement`]:
    /// - Rejects WoT-revoked operators across all 4 [`WotRole`] variants.
    /// - Enforces strict monotonic `revision > prev_revision` per `(operator_pubkey, network)`.
    /// - Rejects endpoint hijacking if a different operator holds an unexpired relay on the same
    ///   `(network, canonical_endpoint)`.
    /// - Validates completely before pruning expired relays and enforcing `DISCOVERY_MAX_RELAYS`.
    pub fn register_relay(
        &mut self,
        ann: SignedRelayAnnouncement,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        if is_discovery_actor_revoked(wot, &ann.operator_pubkey)? {
            return Err("operator_pubkey is revoked in Web of Trust".to_string());
        }
        ann.verify(now_unix)?;

        let key = (ann.operator_pubkey, network_tag(ann.network));
        if let Some(existing) = self.relays.get(&key) {
            if ann.revision <= existing.revision {
                return Err(format!(
                    "stale relay announcement revision ({} <= existing {})",
                    ann.revision, existing.revision
                ));
            }
        }

        let new_canon_ep = validate_discovery_endpoint(&ann.endpoint)?.canonical_origin_key();
        for existing in self.relays.values() {
            if existing.network != ann.network || existing.operator_pubkey == ann.operator_pubkey {
                continue;
            }
            if now_unix >= existing.expires_at_unix {
                continue;
            }
            let existing_canon_ep =
                validate_discovery_endpoint(&existing.endpoint)?.canonical_origin_key();
            if existing_canon_ep == new_canon_ep {
                return Err(
                    "endpoint hijack rejected: another operator holds an unexpired relay on this endpoint"
                        .to_string(),
                );
            }
        }

        // Validate-before-prune: only evict expired relays after all checks succeed.
        self.relays
            .retain(|_, existing| now_unix < existing.expires_at_unix);

        if !self.relays.contains_key(&key) && self.relays.len() >= DISCOVERY_MAX_RELAYS {
            return Err(format!(
                "ShardRouter capacity ({DISCOVERY_MAX_RELAYS}) reached"
            ));
        }

        self.relays.insert(key, ann);
        Ok(())
    }

    /// Select up to `query.fanout` diverse, non-revoked, non-quarantined indexers covering
    /// `query.target_shards()` with exact geohash prefix matching and `GlobalSearch` fallback.
    ///
    /// Guarantees distinct `operator_pubkey` AND distinct canonical endpoint across selected
    /// targets, ranked by:
    /// 1. Exact specialized shard match > `GlobalSearch` fallback
    /// 2. Highest local WoT trust score (`WotRole::PoolOperator`)
    /// 3. Lowest [`IndexerReputationLedger`] strike count
    /// 4. Lowest `curator_fee_bps`
    /// 5. Deterministic `operator_pubkey` tie-break
    pub fn route_query(
        &self,
        query: &DiscoveryQuery,
        wot: &WotGraph,
        rep: &IndexerReputationLedger,
        now_unix: u64,
    ) -> Result<Vec<RoutedIndexerTarget>, String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        query.validate()?;
        let target_shards = query.target_shards()?;
        let specialized_targets: Vec<&DiscoveryShardKey> = target_shards
            .iter()
            .filter(|s| !matches!(s, DiscoveryShardKey::GlobalSearch))
            .collect();

        let mut candidates: Vec<(RoutedIndexerTarget, String)> = Vec::new();

        for relay in self.relays.values() {
            if relay.network != query.network {
                continue;
            }
            if now_unix >= relay.expires_at_unix
                || relay.announced_at_unix > now_unix.saturating_add(DISCOVERY_MAX_CLOCK_SKEW_SECS)
            {
                continue;
            }
            if is_discovery_actor_revoked(wot, &relay.operator_pubkey)? {
                continue;
            }
            if rep.is_quarantined(&relay.operator_pubkey) {
                continue;
            }

            let matched_specialized = !specialized_targets.is_empty()
                && relay
                    .shards
                    .iter()
                    .any(|rs| specialized_targets.iter().any(|ts| rs.covers(ts)));
            let has_global = relay
                .shards
                .iter()
                .any(|rs| matches!(rs, DiscoveryShardKey::GlobalSearch));

            if !matched_specialized && !has_global {
                continue;
            }

            let canon_ep = validate_discovery_endpoint(&relay.endpoint)?.canonical_origin_key();
            let eval = wot.evaluate(relay.operator_pubkey, WotRole::PoolOperator)?;
            let operator_wot_score = u32::from(eval.score);
            let reputation_strikes = rep.strike_count(&relay.operator_pubkey);

            candidates.push((
                RoutedIndexerTarget {
                    operator_pubkey: relay.operator_pubkey,
                    endpoint: relay.endpoint.clone(),
                    curator_fee_bps: relay.curator_fee_bps,
                    max_results_per_query: relay.max_results_per_query,
                    matched_specialized_shard: matched_specialized,
                    operator_wot_score,
                    reputation_strikes,
                },
                canon_ep,
            ));
        }

        candidates.sort_by(|(a, _), (b, _)| {
            (
                Reverse(a.matched_specialized_shard),
                Reverse(a.operator_wot_score),
                a.reputation_strikes,
                a.curator_fee_bps,
                a.operator_pubkey,
            )
                .cmp(&(
                    Reverse(b.matched_specialized_shard),
                    Reverse(b.operator_wot_score),
                    b.reputation_strikes,
                    b.curator_fee_bps,
                    b.operator_pubkey,
                ))
        });

        let mut selected = Vec::with_capacity(query.fanout.min(candidates.len()));
        let mut seen_ops: BTreeSet<[u8; 33]> = BTreeSet::new();
        let mut seen_eps: BTreeSet<String> = BTreeSet::new();

        for (target, canon_ep) in candidates {
            if selected.len() >= query.fanout {
                break;
            }
            if !seen_ops.insert(target.operator_pubkey) {
                continue;
            }
            if !seen_eps.insert(canon_ep) {
                continue;
            }
            selected.push(target);
        }

        Ok(selected)
    }
}

// ===========================================================================
// Pillar 3 — Untrusted Multi-Indexer Scatter-Gather Verification & Quarantine
// ===========================================================================

/// Deterministic, ad-free local sort order applied strictly client-side after verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DiscoverySortOrder {
    WoTTrustThenPrice = 1,
    LowestPrice = 2,
    SoonestExpiry = 3,
}

/// Buyer discovery query dispatched across multiple untrusted federated indexers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryQuery {
    pub network: Network,
    pub keyword: Option<String>,
    pub category: Option<FreebayCategory>,
    pub zip3_region: Option<(String, String)>,
    pub geohash_prefix: Option<String>,
    pub gtin14: Option<String>,
    pub max_price_atomic: Option<u64>,
    pub exclude_revoked_sellers: bool,
    pub min_wot_score: u32,
    pub fanout: usize,
    pub page_size: usize,
    pub sort_order: DiscoverySortOrder,
    pub created_at_unix: u64,
}

impl DiscoveryQuery {
    /// Validate all query field bounds and canonical syntax.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(ref kw) = self.keyword {
            if kw.is_empty() || kw.len() > DISCOVERY_MAX_KEYWORD_LEN || kw.trim().is_empty() {
                return Err(format!(
                    "keyword must be 1..={DISCOVERY_MAX_KEYWORD_LEN} non-blank UTF-8 bytes"
                ));
            }
            if has_any_control_char(kw) {
                return Err("keyword must not contain control characters".to_string());
            }
        }
        if let Some((ref cc, ref z3)) = self.zip3_region {
            validate_zip3_region(cc, z3)?;
        }
        if let Some(ref geo) = self.geohash_prefix {
            validate_geohash_cell(geo)?;
        }
        if let Some(ref gtin) = self.gtin14 {
            gtin14_shard_bucket(gtin)?;
        }
        if let Some(max_price) = self.max_price_atomic {
            if max_price == 0 || max_price > DISCOVERY_MAX_OMNI_ATOMIC {
                return Err(format!(
                    "max_price_atomic ({max_price}) must be in 1..={DISCOVERY_MAX_OMNI_ATOMIC}"
                ));
            }
        }
        if self.fanout == 0 || self.fanout > DISCOVERY_MAX_SCATTER_FANOUT {
            return Err(format!(
                "fanout ({}) must be in 1..={DISCOVERY_MAX_SCATTER_FANOUT}",
                self.fanout
            ));
        }
        if self.page_size == 0 || self.page_size > DISCOVERY_MAX_PAGE_SIZE {
            return Err(format!(
                "page_size ({}) must be in 1..={DISCOVERY_MAX_PAGE_SIZE}",
                self.page_size
            ));
        }
        if self.created_at_unix == 0 {
            return Err("created_at_unix must be > 0".to_string());
        }
        Ok(())
    }

    /// Canonical 1-to-1 injective digest (`DISCOVERY_QUERY_DIGEST_DOMAIN`) binding all query fields.
    pub fn query_digest(&self) -> Result<[u8; 32], String> {
        self.validate()?;
        let mut pre = Vec::with_capacity(256);
        pre.extend_from_slice(DISCOVERY_QUERY_DIGEST_DOMAIN);
        pre.push(DISCOVERY_PROTOCOL_VERSION);
        pre.push(network_tag(self.network));
        push_opt_str(&mut pre, self.keyword.as_deref());
        match self.category {
            None => pre.push(0x00),
            Some(cat) => {
                pre.push(0x01);
                pre.push(cat as u8);
            }
        }
        match &self.zip3_region {
            None => pre.push(0x00),
            Some((cc, z3)) => {
                pre.push(0x01);
                push_lp_str(&mut pre, cc);
                push_lp_str(&mut pre, z3);
            }
        }
        push_opt_str(&mut pre, self.geohash_prefix.as_deref());
        push_opt_str(&mut pre, self.gtin14.as_deref());
        push_opt_u64(&mut pre, self.max_price_atomic);
        pre.push(u8::from(self.exclude_revoked_sellers));
        pre.extend_from_slice(&self.min_wot_score.to_be_bytes());
        pre.extend_from_slice(&(self.fanout as u32).to_be_bytes());
        pre.extend_from_slice(&(self.page_size as u32).to_be_bytes());
        pre.push(self.sort_order as u8);
        pre.extend_from_slice(&self.created_at_unix.to_be_bytes());
        Ok(sha256(&pre))
    }

    /// Derive the deterministic list of shard keys targeted by this query (falling back to
    /// `GlobalSearch` when no specialized key is specified).
    pub fn target_shards(&self) -> Result<Vec<DiscoveryShardKey>, String> {
        self.validate()?;
        let mut shards = Vec::new();
        if let Some(ref gtin) = self.gtin14 {
            shards.push(DiscoveryShardKey::GtinHashPrefix(gtin14_shard_bucket(gtin)?));
        }
        if let Some(ref geo) = self.geohash_prefix {
            shards.push(DiscoveryShardKey::GeohashCell(geo.clone()));
        }
        if let Some((ref cc, ref z3)) = self.zip3_region {
            shards.push(DiscoveryShardKey::Zip3Region {
                country_iso2: cc.clone(),
                zip3: z3.clone(),
            });
        }
        if let Some(cat) = self.category {
            shards.push(DiscoveryShardKey::Category(cat));
        }
        if shards.is_empty() {
            shards.push(DiscoveryShardKey::GlobalSearch);
        }
        Ok(shards)
    }
}

/// Single unverified search hit returned by a remote indexer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexerSearchHit {
    pub listing: SignedFreebayListing,
    pub latest_state_update: Option<SignedListingStateUpdate>,
    pub gtin14_hint: Option<String>,
    pub region_zip3: Option<(String, String)>,
}

/// Response batch returned by one untrusted indexer for a [`DiscoveryQuery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexerSearchResponse {
    pub indexer_pubkey: [u8; 33],
    pub query_digest: [u8; 32],
    pub hits: Vec<IndexerSearchHit>,
}

/// Typed classification of verifiable indexer misbehavior recorded in [`IndexerReputationLedger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum IndexerMisbehaviorKind {
    WrongQueryDigest = 1,
    InvalidListingSignature = 2,
    ExpiredOrFutureListing = 3,
    NetworkMismatch = 4,
    QueryFilterViolation = 5,
    InvalidStateUpdate = 6,
    RevokedSellerServed = 7,
    CensoredTombstone = 8,
    DuplicateListingInResponse = 9,
    OversizedResponse = 10,
}

/// Bounded per-indexer strike record tracked by [`IndexerReputationLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexerReputationRecord {
    pub strikes: u32,
    pub recent_misbehaviors: Vec<IndexerMisbehaviorKind>,
}

/// Local wallet reputation ledger quarantining misbehaving indexers after `quarantine_threshold`
/// verifiable strikes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexerReputationLedger {
    quarantine_threshold: u32,
    records: BTreeMap<[u8; 33], IndexerReputationRecord>,
}

impl Default for IndexerReputationLedger {
    fn default() -> Self {
        Self {
            quarantine_threshold: DISCOVERY_DEFAULT_QUARANTINE_THRESHOLD,
            records: BTreeMap::new(),
        }
    }
}

impl IndexerReputationLedger {
    pub fn new(quarantine_threshold: u32) -> Result<Self, String> {
        if quarantine_threshold == 0 {
            return Err("quarantine_threshold must be >= 1".to_string());
        }
        Ok(Self {
            quarantine_threshold,
            records: BTreeMap::new(),
        })
    }

    pub fn quarantine_threshold(&self) -> u32 {
        self.quarantine_threshold
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn strike_count(&self, pubkey: &[u8; 33]) -> u32 {
        self.records.get(pubkey).map(|r| r.strikes).unwrap_or(0)
    }

    pub fn is_quarantined(&self, pubkey: &[u8; 33]) -> bool {
        self.strike_count(pubkey) >= self.quarantine_threshold
    }

    pub fn record(&self, pubkey: &[u8; 33]) -> Option<&IndexerReputationRecord> {
        self.records.get(pubkey)
    }

    /// Record a verifiable misbehavior strike for `indexer_pubkey` within bounded capacity.
    pub fn record_misbehavior(
        &mut self,
        indexer_pubkey: [u8; 33],
        kind: IndexerMisbehaviorKind,
    ) -> Result<u32, String> {
        validate_compressed_pubkey(&indexer_pubkey)
            .map_err(|e| format!("invalid indexer_pubkey: {e}"))?;
        if !self.records.contains_key(&indexer_pubkey) && self.records.len() >= DISCOVERY_MAX_RELAYS
        {
            return Err(format!(
                "IndexerReputationLedger capacity ({DISCOVERY_MAX_RELAYS}) reached"
            ));
        }
        let rec = self
            .records
            .entry(indexer_pubkey)
            .or_insert_with(|| IndexerReputationRecord {
                strikes: 0,
                recent_misbehaviors: Vec::new(),
            });
        rec.strikes = rec.strikes.saturating_add(1);
        if rec.recent_misbehaviors.len() >= DISCOVERY_MAX_MISBEHAVIOR_LOG_PER_INDEXER {
            rec.recent_misbehaviors.remove(0);
        }
        rec.recent_misbehaviors.push(kind);
        Ok(rec.strikes)
    }
}

/// Client-verified active discovery hit ranked strictly by local buyer preferences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDiscoveryHit {
    pub listing: SignedFreebayListing,
    pub effective_state: ListingLifecycleState,
    pub highest_state_revision: u64,
    pub effective_price_atomic: u64,
    pub seller_wot_score: u32,
    pub corroborating_indexers: Vec<[u8; 33]>,
}

/// Verified, deduplicated, tombstone-converged scatter-gather result (always 0 paid ad slots).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDiscoveryResult {
    pub query_digest: [u8; 32],
    pub hits: Vec<VerifiedDiscoveryHit>,
    pub dropped_count: usize,
    pub tombstoned_listing_ids: Vec<[u8; 32]>,
    pub penalized_indexers: Vec<([u8; 33], IndexerMisbehaviorKind)>,
    pub sponsored_ad_slots: u32,
}

/// Untrusted multi-indexer scatter-gather verifier and tombstone convergence engine.
pub struct ScatterGatherAggregator;

struct ValidatedHitObservation<'a> {
    indexer_pubkey: [u8; 33],
    listing: &'a SignedFreebayListing,
    state_update: Option<&'a SignedListingStateUpdate>,
    seller_wot_score: u32,
}

fn is_tombstone_state(state: &ListingLifecycleState) -> bool {
    matches!(
        state,
        ListingLifecycleState::SoldOut { .. }
            | ListingLifecycleState::Delisted
            | ListingLifecycleState::Active { remaining_qty: 0 }
    )
}

fn state_precedence(state: &ListingLifecycleState) -> u8 {
    match state {
        ListingLifecycleState::Delisted => 3,
        ListingLifecycleState::SoldOut { .. } => 2,
        ListingLifecycleState::Active { remaining_qty: 0 } => 2,
        ListingLifecycleState::Active { .. } => 1,
    }
}

impl ScatterGatherAggregator {
    /// Merge and independently verify responses from up to `DISCOVERY_MAX_SCATTER_FANOUT`
    /// distinct untrusted indexers:
    /// - Rejects duplicate `indexer_pubkey` across `responses` or fan-out overflow.
    /// - Phase 1: Verifies query digest, response size, duplicate listing IDs, ECDSA listing
    ///   signatures, expiry/clock skew, network, state updates, query filters, and WoT rules.
    /// - Phase 2: Converges highest-revision valid state updates across all indexers; any valid
    ///   `SoldOut`/`Delisted` tombstone evicts the listing and penalizes indexers that omitted it
    ///   with [`IndexerMisbehaviorKind::CensoredTombstone`].
    /// - Phase 3: Deduplicates active hits, ranks strictly by `query.sort_order` with local WoT
    ///   scores and deterministic `listing_id` tie-breaks, truncates to `query.page_size`, and
    ///   guarantees `sponsored_ad_slots == 0`.
    pub fn merge_and_verify(
        query: &DiscoveryQuery,
        responses: &[IndexerSearchResponse],
        wot: &WotGraph,
        reputation_ledger: &mut IndexerReputationLedger,
        now_unix: u64,
    ) -> Result<VerifiedDiscoveryResult, String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        query.validate()?;
        if responses.len() > DISCOVERY_MAX_SCATTER_FANOUT {
            return Err(format!(
                "response count ({}) exceeds DISCOVERY_MAX_SCATTER_FANOUT ({DISCOVERY_MAX_SCATTER_FANOUT})",
                responses.len()
            ));
        }

        let mut seen_indexers: BTreeSet<[u8; 33]> = BTreeSet::new();
        for resp in responses {
            validate_compressed_pubkey(&resp.indexer_pubkey)
                .map_err(|e| format!("invalid indexer_pubkey in response: {e}"))?;
            if !seen_indexers.insert(resp.indexer_pubkey) {
                return Err(
                    "duplicate indexer_pubkey across scatter-gather responses rejected".to_string(),
                );
            }
        }

        let expected_digest = query.query_digest()?;
        let keyword_lower = query
            .keyword
            .as_ref()
            .map(|kw| kw.trim().to_lowercase());

        let mut dropped_count: usize = 0;
        let mut penalized_indexers: Vec<([u8; 33], IndexerMisbehaviorKind)> = Vec::new();
        // Keyed by `(seller_pubkey, listing_id)` so an attacker cannot collide another seller's
        // `listing_id` to censor, hijack, or grief honest indexers.
        let mut observations_by_listing: BTreeMap<
            ([u8; 33], [u8; 32]),
            Vec<ValidatedHitObservation<'_>>,
        > = BTreeMap::new();

        let mut record_penalty = |ledger: &mut IndexerReputationLedger,
                                  indexer: [u8; 33],
                                  kind: IndexerMisbehaviorKind| {
            // All `indexer` pubkeys were validated up-front. If the bounded reputation ledger
            // is at `DISCOVERY_MAX_RELAYS` capacity, tolerate the capacity error rather than
            // aborting the entire query so a ledger-fill attack cannot DoS honest results.
            let _ = ledger.record_misbehavior(indexer, kind);
            penalized_indexers.push((indexer, kind));
        };

        let max_clock_skew =
            DISCOVERY_MAX_CLOCK_SKEW_SECS.min(crate::freebay::MAX_CLOCK_SKEW_SECS);

        // Phase 1: Independent per-response & per-hit cryptographic and filter validation.
        for resp in responses {
            // Pre-quarantined indexers are rejected immediately: zero hits admitted, zero
            // corroboration, zero Phase 2 convergence influence.
            if reputation_ledger.is_quarantined(&resp.indexer_pubkey) {
                dropped_count = dropped_count.saturating_add(resp.hits.len());
                continue;
            }

            if resp.query_digest != expected_digest {
                record_penalty(
                    reputation_ledger,
                    resp.indexer_pubkey,
                    IndexerMisbehaviorKind::WrongQueryDigest,
                );
                dropped_count = dropped_count.saturating_add(resp.hits.len());
                continue;
            }
            if resp.hits.len() > DISCOVERY_MAX_PAGE_SIZE || resp.hits.len() > query.page_size {
                record_penalty(
                    reputation_ledger,
                    resp.indexer_pubkey,
                    IndexerMisbehaviorKind::OversizedResponse,
                );
                dropped_count = dropped_count.saturating_add(resp.hits.len());
                continue;
            }

            let mut seen_listings_in_resp: BTreeSet<([u8; 33], [u8; 32])> = BTreeSet::new();
            for hit in &resp.hits {
                let listing_key = (hit.listing.seller_pubkey, hit.listing.listing_id);
                if !seen_listings_in_resp.insert(listing_key) {
                    record_penalty(
                        reputation_ledger,
                        resp.indexer_pubkey,
                        IndexerMisbehaviorKind::DuplicateListingInResponse,
                    );
                    dropped_count = dropped_count.saturating_add(1);
                    continue;
                }

                // Cryptographic listing signature & field invariants (verified once per hit).
                if hit.listing.verify_signature_only().is_err() {
                    record_penalty(
                        reputation_ledger,
                        resp.indexer_pubkey,
                        IndexerMisbehaviorKind::InvalidListingSignature,
                    );
                    dropped_count = dropped_count.saturating_add(1);
                    continue;
                }

                // Clock-skew and expiry checks (equivalent to SignedFreebayListing::verify
                // without repeating ECDSA verification).
                if hit.listing.created_at_unix > now_unix.saturating_add(max_clock_skew)
                    || now_unix >= hit.listing.expires_at_unix
                {
                    record_penalty(
                        reputation_ledger,
                        resp.indexer_pubkey,
                        IndexerMisbehaviorKind::ExpiredOrFutureListing,
                    );
                    dropped_count = dropped_count.saturating_add(1);
                    continue;
                }

                // Network match.
                if hit.listing.network != query.network {
                    record_penalty(
                        reputation_ledger,
                        resp.indexer_pubkey,
                        IndexerMisbehaviorKind::NetworkMismatch,
                    );
                    dropped_count = dropped_count.saturating_add(1);
                    continue;
                }

                // Optional SignedListingStateUpdate verification (including remaining_qty bound).
                if let Some(ref upd) = hit.latest_state_update {
                    let qty_within_bounds = match upd.new_state {
                        ListingLifecycleState::Active { remaining_qty } => {
                            remaining_qty <= hit.listing.initial_quantity()
                        }
                        ListingLifecycleState::SoldOut { .. } | ListingLifecycleState::Delisted => {
                            true
                        }
                    };
                    let valid_update = upd.verify().is_ok()
                        && upd.listing_id == hit.listing.listing_id
                        && upd.seller_pubkey == hit.listing.seller_pubkey
                        && upd.updated_at_unix >= hit.listing.created_at_unix
                        && upd.updated_at_unix
                            <= now_unix.saturating_add(DISCOVERY_MAX_CLOCK_SKEW_SECS)
                        && qty_within_bounds;
                    if !valid_update {
                        record_penalty(
                            reputation_ledger,
                            resp.indexer_pubkey,
                            IndexerMisbehaviorKind::InvalidStateUpdate,
                        );
                        dropped_count = dropped_count.saturating_add(1);
                        continue;
                    }
                }

                // Optional metadata well-formedness & objective query filter checks.
                let mut filter_violated = false;
                if let Some(ref g) = hit.gtin14_hint {
                    if gtin14_shard_bucket(g).is_err() {
                        filter_violated = true;
                    }
                }
                if let Some((ref cc, ref z3)) = hit.region_zip3 {
                    if validate_zip3_region(cc, z3).is_err() {
                        filter_violated = true;
                    }
                }
                if let Some(qcat) = query.category {
                    if hit.listing.category != qcat {
                        filter_violated = true;
                    }
                }
                if let Some(max_p) = query.max_price_atomic {
                    if hit.listing.headline_price_atomic() > max_p {
                        filter_violated = true;
                    }
                }
                if let Some(ref kw_low) = keyword_lower {
                    let title_low = hit.listing.title.to_lowercase();
                    let summary_low = hit.listing.summary.to_lowercase();
                    if !title_low.contains(kw_low.as_str())
                        && !summary_low.contains(kw_low.as_str())
                    {
                        filter_violated = true;
                    }
                }
                if let Some(ref q_zip3) = query.zip3_region {
                    if hit.region_zip3.as_ref() != Some(q_zip3) {
                        filter_violated = true;
                    }
                }
                if let Some(ref q_gtin) = query.gtin14 {
                    if hit.gtin14_hint.as_deref() != Some(q_gtin.as_str()) {
                        filter_violated = true;
                    }
                }

                if filter_violated {
                    record_penalty(
                        reputation_ledger,
                        resp.indexer_pubkey,
                        IndexerMisbehaviorKind::QueryFilterViolation,
                    );
                    dropped_count = dropped_count.saturating_add(1);
                    continue;
                }

                // Local Web-of-Trust revocation and subjective score checks.
                let seller_revoked =
                    is_discovery_actor_revoked(wot, &hit.listing.seller_pubkey)?;
                if query.exclude_revoked_sellers && seller_revoked {
                    record_penalty(
                        reputation_ledger,
                        resp.indexer_pubkey,
                        IndexerMisbehaviorKind::RevokedSellerServed,
                    );
                    dropped_count = dropped_count.saturating_add(1);
                    continue;
                }
                let seller_eval = wot.evaluate(hit.listing.seller_pubkey, WotRole::Seller)?;
                let seller_wot_score = if seller_revoked {
                    0
                } else {
                    u32::from(seller_eval.score)
                };
                // Subjective buyer-local `min_wot_score` filter: drop cleanly without
                // penalizing the remote indexer, which does not hold the buyer's private WotGraph.
                if seller_wot_score < query.min_wot_score {
                    dropped_count = dropped_count.saturating_add(1);
                    continue;
                }

                observations_by_listing
                    .entry(listing_key)
                    .or_default()
                    .push(ValidatedHitObservation {
                        indexer_pubkey: resp.indexer_pubkey,
                        listing: &hit.listing,
                        state_update: hit.latest_state_update.as_ref(),
                        seller_wot_score,
                    });
            }
        }

        // Phase 2: Cross-Indexer Tombstone Convergence & Deduplication.
        let mut tombstoned_listing_ids: Vec<[u8; 32]> = Vec::new();
        let mut surviving_hits: Vec<VerifiedDiscoveryHit> = Vec::new();

        for ((_seller_pubkey, listing_id), obs_list) in observations_by_listing {
            // Deterministically choose the canonical listing copy (prefer newest created_at,
            // then smallest signing_digest) if multiple indexers observed this `(seller, listing_id)`.
            let canonical_obs = obs_list
                .iter()
                .max_by(|a, b| {
                    a.listing
                        .created_at_unix
                        .cmp(&b.listing.created_at_unix)
                        .then_with(|| b.listing.signing_digest().cmp(&a.listing.signing_digest()))
                })
                .expect("non-empty observation list");

            // Find the winning highest-revision state update across ALL indexers.
            // On equal `seq`, tombstones (`Delisted`/`SoldOut`) win fail-closed over `Active`.
            let mut winning_rev: u64 = 0;
            let mut winning_state = ListingLifecycleState::Active {
                remaining_qty: canonical_obs.listing.initial_quantity(),
            };
            let mut winning_updated_at: u64 = 0;

            for obs in &obs_list {
                if let Some(upd) = obs.state_update {
                    let take = upd.seq > winning_rev
                        || (upd.seq == winning_rev
                            && (state_precedence(&upd.new_state)
                                > state_precedence(&winning_state)
                                || (state_precedence(&upd.new_state)
                                    == state_precedence(&winning_state)
                                    && upd.updated_at_unix > winning_updated_at)));
                    if take {
                        winning_rev = upd.seq;
                        winning_state = upd.new_state.clone();
                        winning_updated_at = upd.updated_at_unix;
                    }
                }
            }

            if is_tombstone_state(&winning_state) {
                tombstoned_listing_ids.push(listing_id);
                for obs in &obs_list {
                    // Do not penalize honest indexers that already reported ANY valid tombstone
                    // (e.g., `SoldOut` rev 2) even if another indexer has a higher-revision
                    // tombstone (e.g., `Delisted` rev 3).
                    let supplied_tombstone = matches!(
                        obs.state_update,
                        Some(upd) if is_tombstone_state(&upd.new_state)
                    );
                    if !supplied_tombstone {
                        record_penalty(
                            reputation_ledger,
                            obs.indexer_pubkey,
                            IndexerMisbehaviorKind::CensoredTombstone,
                        );
                        dropped_count = dropped_count.saturating_add(1);
                    }
                }
                continue;
            }

            let mut corroborating: BTreeSet<[u8; 33]> = BTreeSet::new();
            for obs in &obs_list {
                corroborating.insert(obs.indexer_pubkey);
            }

            let listing = canonical_obs.listing.clone();
            let effective_price_atomic = listing.headline_price_atomic();
            surviving_hits.push(VerifiedDiscoveryHit {
                listing,
                effective_state: winning_state,
                highest_state_revision: winning_rev,
                effective_price_atomic,
                seller_wot_score: canonical_obs.seller_wot_score,
                corroborating_indexers: corroborating.into_iter().collect(),
            });
        }

        // Phase 3: Local WoT/price/expiry ranking with deterministic `(listing_id, seller_pubkey)` tie-break.
        surviving_hits.sort_by(|a, b| match query.sort_order {
            DiscoverySortOrder::WoTTrustThenPrice => (
                Reverse(a.seller_wot_score),
                a.effective_price_atomic,
                a.listing.expires_at_unix,
                a.listing.listing_id,
                a.listing.seller_pubkey,
            )
                .cmp(&(
                    Reverse(b.seller_wot_score),
                    b.effective_price_atomic,
                    b.listing.expires_at_unix,
                    b.listing.listing_id,
                    b.listing.seller_pubkey,
                )),
            DiscoverySortOrder::LowestPrice => (
                a.effective_price_atomic,
                Reverse(a.seller_wot_score),
                a.listing.expires_at_unix,
                a.listing.listing_id,
                a.listing.seller_pubkey,
            )
                .cmp(&(
                    b.effective_price_atomic,
                    Reverse(b.seller_wot_score),
                    b.listing.expires_at_unix,
                    b.listing.listing_id,
                    b.listing.seller_pubkey,
                )),
            DiscoverySortOrder::SoonestExpiry => (
                a.listing.expires_at_unix,
                Reverse(a.seller_wot_score),
                a.effective_price_atomic,
                a.listing.listing_id,
                a.listing.seller_pubkey,
            )
                .cmp(&(
                    b.listing.expires_at_unix,
                    Reverse(b.seller_wot_score),
                    b.effective_price_atomic,
                    b.listing.listing_id,
                    b.listing.seller_pubkey,
                )),
        });

        surviving_hits.truncate(query.page_size);
        tombstoned_listing_ids.sort();
        tombstoned_listing_ids.dedup();

        Ok(VerifiedDiscoveryResult {
            query_digest: expected_digest,
            hits: surviving_hits,
            dropped_count,
            tombstoned_listing_ids,
            penalized_indexers,
            sponsored_ad_slots: 0,
        })
    }
}

// ===========================================================================
// Pillar 4 — Anti-Spam Relay Quota & Bounded PoW Admission
// ===========================================================================

/// Domain-separated proof-of-work admission stamp binding `(epoch_id, submitter_pubkey,
/// artifact_digest, nonce)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryPoWStamp {
    pub epoch_id: u64,
    pub submitter_pubkey: [u8; 33],
    pub artifact_digest: [u8; 32],
    pub nonce: u64,
}

impl DiscoveryPoWStamp {
    /// Compute the deterministic PoW hash:
    /// `sha256(DISCOVERY_POW_STAMP_DOMAIN || epoch_id BE || submitter_pubkey[33] || artifact_digest[32] || nonce BE)`.
    pub fn pow_hash(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(DISCOVERY_POW_STAMP_DOMAIN.len() + 8 + 33 + 32 + 8);
        pre.extend_from_slice(DISCOVERY_POW_STAMP_DOMAIN);
        pre.extend_from_slice(&self.epoch_id.to_be_bytes());
        pre.extend_from_slice(&self.submitter_pubkey);
        pre.extend_from_slice(&self.artifact_digest);
        pre.extend_from_slice(&self.nonce.to_be_bytes());
        sha256(&pre)
    }

    /// Count exact leading zero bits across a 32-byte SHA-256 digest (`0..=256`).
    pub fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
        let mut bits: u32 = 0;
        for &byte in hash {
            if byte == 0 {
                bits += 8;
            } else {
                bits += byte.leading_zeros();
                break;
            }
        }
        bits
    }

    /// Deterministically mine a [`DiscoveryPoWStamp`] achieving at least `min_bits` leading zero
    /// bits within `max_iters` nonce trials.
    pub fn mine(
        epoch_id: u64,
        submitter_pubkey: [u8; 33],
        artifact_digest: [u8; 32],
        min_bits: u8,
        max_iters: u64,
    ) -> Result<Self, String> {
        validate_compressed_pubkey(&submitter_pubkey)
            .map_err(|e| format!("invalid submitter_pubkey: {e}"))?;
        if artifact_digest == [0u8; 32] {
            return Err("artifact_digest must be non-zero".to_string());
        }
        if min_bits > DISCOVERY_MAX_POW_BITS {
            return Err(format!(
                "min_bits ({min_bits}) exceeds DISCOVERY_MAX_POW_BITS ({DISCOVERY_MAX_POW_BITS})"
            ));
        }
        if max_iters == 0 {
            return Err("max_iters must be >= 1".to_string());
        }
        let target = u32::from(min_bits);
        for nonce in 0..max_iters {
            let stamp = Self {
                epoch_id,
                submitter_pubkey,
                artifact_digest,
                nonce,
            };
            if Self::leading_zero_bits(&stamp.pow_hash()) >= target {
                return Ok(stamp);
            }
        }
        Err(format!(
            "failed to find PoW stamp with >= {min_bits} leading zero bits within {max_iters} iterations"
        ))
    }

    /// Deterministic test-convenience wrapper calling [`Self::mine`] with up to 1,000,000 trials.
    pub fn mine_for_test(
        epoch_id: u64,
        submitter_pubkey: [u8; 33],
        artifact_digest: [u8; 32],
        min_bits: u8,
    ) -> Result<Self, String> {
        Self::mine(epoch_id, submitter_pubkey, artifact_digest, min_bits, 1_000_000)
    }
}

/// Relay admission policy pairing WoT fast-path quotas with PoW-gated unverified quotas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryAdmissionPolicy {
    pub unverified_quota_per_epoch: u32,
    pub trusted_quota_per_epoch: u32,
    pub min_trusted_wot_score: u32,
    pub unverified_pow_bits: u8,
}

impl Default for DiscoveryAdmissionPolicy {
    fn default() -> Self {
        Self {
            unverified_quota_per_epoch: 3,
            trusted_quota_per_epoch: 128,
            min_trusted_wot_score: 60,
            unverified_pow_bits: 16,
        }
    }
}

impl DiscoveryAdmissionPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.unverified_quota_per_epoch == 0 {
            return Err("unverified_quota_per_epoch must be >= 1".to_string());
        }
        if self.trusted_quota_per_epoch < self.unverified_quota_per_epoch {
            return Err(
                "trusted_quota_per_epoch must be >= unverified_quota_per_epoch".to_string(),
            );
        }
        if self.min_trusted_wot_score == 0 || self.min_trusted_wot_score > 100 {
            return Err("min_trusted_wot_score must be in 1..=100".to_string());
        }
        if self.unverified_pow_bits == 0 || self.unverified_pow_bits > DISCOVERY_MAX_POW_BITS {
            return Err(format!(
                "unverified_pow_bits ({}) must be in 1..={DISCOVERY_MAX_POW_BITS}",
                self.unverified_pow_bits
            ));
        }
        Ok(())
    }
}

/// Admission decision returned by [`DiscoveryAdmissionController::admit_submission`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryAdmissionTier {
    TrustedFastPath {
        wot_score: u32,
        epoch_used: u32,
        epoch_quota: u32,
    },
    UnverifiedPoW {
        pow_leading_zeros: u32,
        epoch_used: u32,
        epoch_quota: u32,
    },
}

/// Bounded anti-spam admission controller for federated discovery relays.
#[derive(Debug, Clone)]
pub struct DiscoveryAdmissionController {
    policy: DiscoveryAdmissionPolicy,
    /// Monotonic floor: epochs strictly older than `min_epoch_id` have been pruned and
    /// are unconditionally rejected to prevent pruned-epoch PoW replay & quota-reset attacks.
    min_epoch_id: u64,
    epoch_counts: BTreeMap<(u64, [u8; 33]), u32>,
    /// Maps consumed PoW stamp hash -> `epoch_id` for replay prevention & epoch pruning.
    used_pow_stamps: BTreeMap<[u8; 32], u64>,
}

impl DiscoveryAdmissionController {
    pub fn new(policy: DiscoveryAdmissionPolicy) -> Result<Self, String> {
        policy.validate()?;
        Ok(Self {
            policy,
            min_epoch_id: 0,
            epoch_counts: BTreeMap::new(),
            used_pow_stamps: BTreeMap::new(),
        })
    }

    pub fn policy(&self) -> DiscoveryAdmissionPolicy {
        self.policy
    }

    pub fn min_epoch_id(&self) -> u64 {
        self.min_epoch_id
    }

    pub fn epoch_usage(&self, epoch_id: u64, pubkey: &[u8; 33]) -> u32 {
        self.epoch_counts
            .get(&(epoch_id, *pubkey))
            .copied()
            .unwrap_or(0)
    }

    pub fn used_pow_stamps_len(&self) -> usize {
        self.used_pow_stamps.len()
    }

    /// Prune quota counters and consumed PoW stamps strictly older than `min_epoch_id`,
    /// monotonically advancing `self.min_epoch_id` so pruned epochs can never be replayed.
    pub fn prune_epochs_before(&mut self, min_epoch_id: u64) {
        self.min_epoch_id = self.min_epoch_id.max(min_epoch_id);
        self.epoch_counts
            .retain(|(ep, _), _| *ep >= self.min_epoch_id);
        self.used_pow_stamps
            .retain(|_, ep| *ep >= self.min_epoch_id);
    }

    /// Evaluate and record admission for a catalog/listing submission:
    /// - Unconditionally rejects pruned epochs (`epoch_id < self.min_epoch_id`).
    /// - Unconditionally rejects WoT-revoked submitters across all 4 [`WotRole`] variants.
    /// - Grants zero-PoW [`DiscoveryAdmissionTier::TrustedFastPath`] up to
    ///   `trusted_quota_per_epoch` when `wot.evaluate(..., WotRole::Seller)` meets
    ///   `min_trusted_wot_score`.
    /// - Requires a fresh, exact-bound [`DiscoveryPoWStamp`] with `leading_zero_bits >=
    ///   unverified_pow_bits` for unverified submitters up to `unverified_quota_per_epoch`.
    pub fn admit_submission(
        &mut self,
        submitter_pubkey: [u8; 33],
        artifact_digest: [u8; 32],
        epoch_id: u64,
        pow_stamp: Option<&DiscoveryPoWStamp>,
        wot: &WotGraph,
    ) -> Result<DiscoveryAdmissionTier, String> {
        validate_compressed_pubkey(&submitter_pubkey)
            .map_err(|e| format!("invalid submitter_pubkey: {e}"))?;
        if artifact_digest == [0u8; 32] {
            return Err("artifact_digest must be non-zero".to_string());
        }
        if epoch_id < self.min_epoch_id {
            return Err(format!(
                "pruned epoch_id ({epoch_id}) rejected: minimum accepted epoch_id is {}",
                self.min_epoch_id
            ));
        }
        if is_discovery_actor_revoked(wot, &submitter_pubkey)? {
            return Err("submitter_pubkey is revoked in Web of Trust".to_string());
        }

        let eval = wot.evaluate(submitter_pubkey, WotRole::Seller)?;
        let wot_score = u32::from(eval.score);
        let key = (epoch_id, submitter_pubkey);
        let used = self.epoch_counts.get(&key).copied().unwrap_or(0);

        if eval.verdict != TrustVerdict::Revoked && wot_score >= self.policy.min_trusted_wot_score {
            if used >= self.policy.trusted_quota_per_epoch {
                return Err(format!(
                    "trusted submitter epoch quota ({}) exceeded",
                    self.policy.trusted_quota_per_epoch
                ));
            }
            if !self.epoch_counts.contains_key(&key)
                && self.epoch_counts.len() >= DISCOVERY_MAX_ADMISSION_ACTORS
            {
                return Err(format!(
                    "admission epoch table capacity ({DISCOVERY_MAX_ADMISSION_ACTORS}) reached"
                ));
            }
            let next_used = used
                .checked_add(1)
                .ok_or_else(|| "epoch submission counter overflow".to_string())?;
            self.epoch_counts.insert(key, next_used);
            return Ok(DiscoveryAdmissionTier::TrustedFastPath {
                wot_score,
                epoch_used: next_used,
                epoch_quota: self.policy.trusted_quota_per_epoch,
            });
        }

        // Unverified submitter path: require valid, un-replayed PoW stamp + bounded quota.
        let stamp = pow_stamp.ok_or_else(|| {
            "unverified submitter requires a valid DiscoveryPoWStamp".to_string()
        })?;
        if stamp.epoch_id != epoch_id {
            return Err(format!(
                "PoW stamp epoch_id ({}) does not match submission epoch_id ({epoch_id})",
                stamp.epoch_id
            ));
        }
        if stamp.submitter_pubkey != submitter_pubkey {
            return Err(
                "PoW stamp submitter_pubkey does not match submission submitter_pubkey".to_string(),
            );
        }
        if stamp.artifact_digest != artifact_digest {
            return Err(
                "PoW stamp artifact_digest does not match submission artifact_digest".to_string(),
            );
        }

        let pow_hash = stamp.pow_hash();
        let leading_zeros = DiscoveryPoWStamp::leading_zero_bits(&pow_hash);
        if leading_zeros < u32::from(self.policy.unverified_pow_bits) {
            return Err(format!(
                "insufficient PoW difficulty: got {leading_zeros} leading zero bits, need >= {}",
                self.policy.unverified_pow_bits
            ));
        }
        if self.used_pow_stamps.contains_key(&pow_hash) {
            return Err("replayed DiscoveryPoWStamp rejected".to_string());
        }
        if used >= self.policy.unverified_quota_per_epoch {
            return Err(format!(
                "unverified submitter epoch quota ({}) exceeded",
                self.policy.unverified_quota_per_epoch
            ));
        }
        if self.used_pow_stamps.len() >= DISCOVERY_MAX_USED_POW_STAMPS {
            return Err(format!(
                "used PoW stamp capacity ({DISCOVERY_MAX_USED_POW_STAMPS}) reached"
            ));
        }
        if !self.epoch_counts.contains_key(&key)
            && self.epoch_counts.len() >= DISCOVERY_MAX_ADMISSION_ACTORS
        {
            return Err(format!(
                "admission epoch table capacity ({DISCOVERY_MAX_ADMISSION_ACTORS}) reached"
            ));
        }

        let next_used = used
            .checked_add(1)
            .ok_or_else(|| "epoch submission counter overflow".to_string())?;
        self.used_pow_stamps.insert(pow_hash, epoch_id);
        self.epoch_counts.insert(key, next_used);
        Ok(DiscoveryAdmissionTier::UnverifiedPoW {
            pow_leading_zeros: leading_zeros,
            epoch_used: next_used,
            epoch_quota: self.policy.unverified_quota_per_epoch,
        })
    }
}

// ===========================================================================
// Comprehensive Unit & Adversarial Test Suite
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freebay::{FreebayListingKind, ItemCondition};
    use crate::wot::{AttestationKind, WotAttestation};
    use mastercoin_wire::address::Address;

    const NOW: u64 = 1_750_000_000;
    const VALID_TOR_V3_A: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:8080";
    const VALID_TOR_V3_B: &str =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion:8080";
    const VALID_GTIN14: &str = "00012345600012"; // GS1 Mod-10 check digit = 2

    fn sk(seed: u8) -> SecretKey {
        let mut raw = [0u8; 32];
        raw[31] = seed;
        SecretKey::from_bytes(raw, Network::Regtest).expect("valid SecretKey")
    }

    fn p2pkh(key: &SecretKey, net: Network) -> Address {
        Address::p2pkh_from_pubkey(&key.compressed_pubkey(), net)
    }

    fn make_listing(
        seller_sk: &SecretKey,
        net: Network,
        title: &str,
        summary: &str,
        category: FreebayCategory,
        price_atomic: u64,
        created_at: u64,
        expires_at: u64,
        salt_byte: u8,
    ) -> SignedFreebayListing {
        let seller_pk = seller_sk.compressed_pubkey();
        let listing_id =
            SignedFreebayListing::derive_listing_id(&seller_pk, title, created_at, &[salt_byte; 32]);
        let mut listing = SignedFreebayListing {
            version: crate::freebay::FREEBAY_VERSION_V1,
            listing_id,
            seller_pubkey: seller_pk,
            seller_receive_address: p2pkh(seller_sk, net),
            network: net,
            title: title.to_string(),
            category,
            condition: ItemCondition::New,
            summary: summary.to_string(),
            media_sha256s: vec![[salt_byte.max(1); 32]],
            settle_asset: "OMNI".to_string(),
            property_id: 1,
            accepted_rails: vec!["omni_class_c".to_string()],
            ships_from_region: Some("US-TX".to_string()),
            private_onion: None,
            kind: FreebayListingKind::BuyItNow {
                price_atomic,
                quantity_available: 5,
                optional_arbiter: None,
                allow_best_offer: false,
            },
            created_at_unix: created_at,
            expires_at_unix: expires_at,
            signature: Vec::new(),
        };
        listing.sign(seller_sk).expect("sign listing");
        listing
    }

    fn vouch(
        seed_sk: &SecretKey,
        subject: [u8; 33],
        role: WotRole,
        weight: u8,
        issued_at: u64,
    ) -> WotAttestation {
        WotAttestation::create_signed(
            seed_sk,
            subject,
            role,
            AttestationKind::Vouch { weight },
            issued_at,
            [0u8; 32],
        )
        .expect("vouch")
    }

    fn revoke(
        seed_sk: &SecretKey,
        subject: [u8; 33],
        role: WotRole,
        issued_at: u64,
    ) -> WotAttestation {
        WotAttestation::create_signed(
            seed_sk,
            subject,
            role,
            AttestationKind::Revoke {
                reason_hash: [0xee; 32],
            },
            issued_at,
            [0u8; 32],
        )
        .expect("revoke")
    }

    // -----------------------------------------------------------------------
    // Test 1: Endpoint SSRF & Path Traversal Defense
    // -----------------------------------------------------------------------
    #[test]
    fn endpoint_ssrf_and_catalog_path_strict_validation() {
        // Valid public HTTPS & Tor v3 endpoints.
        assert_eq!(
            validate_discovery_endpoint("https://shop.example.com").unwrap(),
            DiscoveryEndpoint::Https {
                host: "shop.example.com".to_string(),
                port: None
            }
        );
        assert_eq!(
            validate_discovery_endpoint("https://catalog.sub.example.org:8443").unwrap(),
            DiscoveryEndpoint::Https {
                host: "catalog.sub.example.org".to_string(),
                port: Some(8443)
            }
        );
        assert_eq!(
            validate_discovery_endpoint(VALID_TOR_V3_A).unwrap(),
            DiscoveryEndpoint::TorV3Onion {
                host: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion".to_string(),
                port: 8080
            }
        );
        // Canonical origin normalization treats default 443 identically.
        assert_eq!(
            validate_discovery_endpoint("https://shop.example.com")
                .unwrap()
                .canonical_origin_key(),
            validate_discovery_endpoint("https://shop.example.com:443")
                .unwrap()
                .canonical_origin_key()
        );

        // Adversarial SSRF, downgrade, IP literal, Tor v2, and control-char rejections.
        let bad_endpoints = [
            "",
            "http://shop.example.com",
            "HTTPS://shop.example.com",
            "https://Shop.Example.com",
            "https://127.0.0.1",
            "https://127.0.0.1:443",
            "https://10.0.0.1:8443",
            "https://169.254.169.254",
            "https://192.168.1.5",
            "https://127.1",
            "https://[::1]",
            "https://[::1]:443",
            "https://localhost",
            "https://localhost:8443",
            "https://api.localhost",
            "https://printer.local",
            "https://metadata.internal",
            "https://nas.lan",
            "https://user@shop.example.com",
            "https://shop.example.com/",
            "https://shop.example.com/path",
            "https://shop.example.com?q=1",
            "https://shop.example.com#frag",
            "https://shop.example.com:0",
            "https://shop.example.com:0443",
            "https://shop.example.com:65536",
            "https://shop.example.com\n",
            "https://shop.example.com\u{0085}",
            "expyuzz4wqqyqhjn.onion:80", // Tor v2 16-char
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", // portless Tor v3
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:0",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:080",
            "https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:443",
        ];
        for bad in bad_endpoints {
            assert!(
                validate_discovery_endpoint(bad).is_err(),
                "expected endpoint '{bad}' to be rejected"
            );
        }

        // Valid catalog paths.
        assert!(validate_catalog_path("/.well-known/mastercoin-catalog.json").is_ok());
        assert!(validate_catalog_path("/.well-known/mastercoin-catalog/us-west.json").is_ok());
        assert!(validate_catalog_path("/.well-known/mastercoin-catalog/2026/electronics.json").is_ok());

        // Adversarial path traversal, control chars, and wrong prefix/suffix rejections.
        let bad_paths = [
            "",
            "/catalog.json",
            "/.well-known/other.json",
            "/.well-known/mastercoin-catalog/",
            "/.well-known/mastercoin-catalog/.json",
            "/.well-known/mastercoin-catalog/items.txt",
            "/.well-known/mastercoin-catalog/../secret.json",
            "/.well-known/mastercoin-catalog//items.json",
            "/.well-known/mastercoin-catalog/a\\b.json",
            "/.well-known/mastercoin-catalog/items.json?foo=bar",
            "/.well-known/mastercoin-catalog/items.json#top",
            "/.well-known/mastercoin-catalog/%2e%2e/items.json",
            "/.well-known/mastercoin-catalog/items.json\r\n",
            "/.well-known/mastercoin-catalog/items.json\u{0085}",
        ];
        for bad in bad_paths {
            assert!(
                validate_catalog_path(bad).is_err(),
                "expected catalog_path '{bad}' to be rejected"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Test 2: Merchant Catalog Manifest Signing, Monotonicity, Hijack & 4-Role Revocation
    // -----------------------------------------------------------------------
    #[test]
    fn catalog_manifest_signing_monotonic_hijack_prune_and_4role_revocation() {
        let seed = sk(1);
        let merchant_a = sk(10);
        let merchant_b = sk(11);
        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed.compressed_pubkey(), 100).unwrap();

        let mut reg = CatalogManifestRegistry::new();
        let m1 = SignedCatalogManifest::create_signed(
            &merchant_a,
            Network::Mainnet,
            "https://store.example.com".to_string(),
            "/.well-known/mastercoin-catalog.json".to_string(),
            [0x11; 32],
            500,
            vec![
                DiscoveryShardKey::Category(FreebayCategory::Electronics),
                DiscoveryShardKey::Zip3Region {
                    country_iso2: "US".to_string(),
                    zip3: "787".to_string(),
                },
            ],
            NOW - 10,
            NOW + 3_600,
            1,
        )
        .expect("signed manifest");
        assert!(m1.verify(NOW).is_ok());

        // Tampered manifest fails signature verification.
        let mut tampered = m1.clone();
        tampered.item_count = 501;
        assert!(tampered.verify_signature_only().is_err());

        // Duplicate shard hints rejected.
        assert!(SignedCatalogManifest::create_signed(
            &merchant_a,
            Network::Mainnet,
            "https://store.example.com".to_string(),
            "/.well-known/mastercoin-catalog.json".to_string(),
            [0x11; 32],
            10,
            vec![
                DiscoveryShardKey::GlobalSearch,
                DiscoveryShardKey::GlobalSearch,
            ],
            NOW,
            NOW + 3_600,
            1,
        )
        .is_err());

        reg.register_manifest(m1.clone(), &wot, NOW).unwrap();
        assert_eq!(reg.len(), 1);

        // Stale / equal revision rejected.
        let err = reg.register_manifest(m1.clone(), &wot, NOW).unwrap_err();
        assert!(err.contains("stale"), "got: {err}");

        // Origin hijacking by merchant B (including default :443 port trick!) rejected while unexpired.
        let hijack = SignedCatalogManifest::create_signed(
            &merchant_b,
            Network::Mainnet,
            "https://store.example.com:443".to_string(),
            "/.well-known/mastercoin-catalog.json".to_string(),
            [0x22; 32],
            10,
            vec![DiscoveryShardKey::GlobalSearch],
            NOW,
            NOW + 3_600,
            1,
        )
        .unwrap();
        let err = reg.register_manifest(hijack, &wot, NOW).unwrap_err();
        assert!(err.contains("hijack"), "got: {err}");

        // Monotonic revision 2 from merchant A succeeds.
        let m2 = SignedCatalogManifest::create_signed(
            &merchant_a,
            Network::Mainnet,
            "https://store.example.com".to_string(),
            "/.well-known/mastercoin-catalog.json".to_string(),
            [0x12; 32],
            650,
            vec![DiscoveryShardKey::Category(FreebayCategory::Electronics)],
            NOW + 5,
            NOW + 7_200,
            2,
        )
        .unwrap();
        reg.register_manifest(m2, &wot, NOW + 10).unwrap();
        assert_eq!(
            reg.get(
                Network::Mainnet,
                "https://store.example.com",
                "/.well-known/mastercoin-catalog.json"
            )
            .unwrap()
            .revision,
            2
        );

        // Expired entry is pruned only AFTER validating the incoming manifest (validate-before-prune).
        let bad_incoming = SignedCatalogManifest {
            revision: 3,
            signature: vec![0x30; 10], // forged
            ..m1.clone()
        };
        assert!(reg
            .register_manifest(bad_incoming, &wot, NOW + 10_000)
            .is_err());
        assert_eq!(reg.len(), 1, "failed registration must not prune registry");

        let fresh_b = SignedCatalogManifest::create_signed(
            &merchant_b,
            Network::Mainnet,
            "https://other.example.com".to_string(),
            "/.well-known/mastercoin-catalog.json".to_string(),
            [0x33; 32],
            20,
            vec![DiscoveryShardKey::GlobalSearch],
            NOW + 10_000,
            NOW + 13_600,
            1,
        )
        .unwrap();
        reg.register_manifest(fresh_b, &wot, NOW + 10_000).unwrap();
        assert_eq!(reg.len(), 1, "expired manifest pruned on valid insert");

        // WoT revocation in ANY of the 4 WotRole variants blocks merchant registration.
        for (idx, role) in [
            WotRole::Seller,
            WotRole::Arbiter,
            WotRole::PoolOperator,
            WotRole::SponsorRelay,
        ]
        .into_iter()
        .enumerate()
        {
            let actor = sk(30 + idx as u8);
            let mut role_wot = WotGraph::new();
            role_wot
                .add_trusted_seed(seed.compressed_pubkey(), 100)
                .unwrap();
            role_wot
                .ingest_attestation(revoke(&seed, actor.compressed_pubkey(), role, NOW))
                .unwrap();
            assert!(is_discovery_actor_revoked(&role_wot, &actor.compressed_pubkey()).unwrap());

            let m = SignedCatalogManifest::create_signed(
                &actor,
                Network::Mainnet,
                format!("https://m{idx}.example.com"),
                "/.well-known/mastercoin-catalog.json".to_string(),
                [0x44; 32],
                5,
                vec![DiscoveryShardKey::GlobalSearch],
                NOW,
                NOW + 3_600,
                1,
            )
            .unwrap();
            let err = reg.register_manifest(m, &role_wot, NOW).unwrap_err();
            assert!(err.contains("revoked"), "role {role:?}: {err}");
        }
    }

    // -----------------------------------------------------------------------
    // Test 3: 4-Key Consistent Sharding & GS1 Mod-10 GTIN-14 Validation
    // -----------------------------------------------------------------------
    #[test]
    fn four_key_sharding_and_gtin14_mod10_bucket() {
        let b1 = gtin14_shard_bucket(VALID_GTIN14).expect("valid GTIN-14");
        let b2 = gtin14_shard_bucket(VALID_GTIN14).expect("deterministic");
        assert_eq!(b1, b2);

        // Wrong check digit, wrong length, non-digits, all-zeros rejected.
        assert!(gtin14_shard_bucket("00012345600013").is_err());
        assert!(gtin14_shard_bucket("012345600012").is_err()); // 12 digits (not GTIN-14)
        assert!(gtin14_shard_bucket("0001234560001a").is_err());
        assert!(gtin14_shard_bucket("00000000000000").is_err());

        // Geohash prefix matching & strict base32 validation.
        let relay_geo3 = DiscoveryShardKey::GeohashCell("9v6".to_string());
        let relay_geo4 = DiscoveryShardKey::GeohashCell("9v6k".to_string());
        let query_geo5 = DiscoveryShardKey::GeohashCell("9v6kp".to_string());
        let other_geo = DiscoveryShardKey::GeohashCell("9v7kp".to_string());
        assert!(relay_geo3.covers(&query_geo5));
        assert!(relay_geo4.covers(&query_geo5));
        assert!(!query_geo5.covers(&relay_geo4));
        assert!(!relay_geo4.covers(&other_geo));

        // Invalid geohash (too short, too long, invalid base32 'a'/'i'/'l'/'o', uppercase).
        assert!(DiscoveryShardKey::GeohashCell("9v".to_string()).validate().is_err());
        assert!(DiscoveryShardKey::GeohashCell("9v6kp12".to_string()).validate().is_err());
        assert!(DiscoveryShardKey::GeohashCell("9v6a".to_string()).validate().is_err());
        assert!(DiscoveryShardKey::GeohashCell("9V6K".to_string()).validate().is_err());

        // Zip3Region zero-PII strict ASCII validation.
        assert!(DiscoveryShardKey::Zip3Region {
            country_iso2: "US".to_string(),
            zip3: "787".to_string(),
        }
        .validate()
        .is_ok());
        assert!(DiscoveryShardKey::Zip3Region {
            country_iso2: "us".to_string(),
            zip3: "787".to_string(),
        }
        .validate()
        .is_err());
        assert!(DiscoveryShardKey::Zip3Region {
            country_iso2: "US".to_string(),
            zip3: "78701".to_string(), // 5-digit ZIP rejected; coarse ZIP3 only!
        }
        .validate()
        .is_err());
    }

    // -----------------------------------------------------------------------
    // Test 4: ShardRouter Routing, Curator Fee Cap, Endpoint Hijack & Anti-Sybil Diversity
    // -----------------------------------------------------------------------
    #[test]
    fn shard_router_geohash_routing_fee_cap_and_anti_sybil_diversity() {
        let seed = sk(1);
        let op_spec_trusted = sk(20);
        let op_spec_cheaper = sk(21);
        let op_global = sk(22);
        let op_quarantined = sk(23);
        let op_hijacker = sk(24);

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed.compressed_pubkey(), 100).unwrap();
        wot.ingest_attestation(vouch(
            &seed,
            op_spec_trusted.compressed_pubkey(),
            WotRole::PoolOperator,
            90,
            NOW,
        ))
        .unwrap();
        wot.ingest_attestation(vouch(
            &seed,
            op_spec_cheaper.compressed_pubkey(),
            WotRole::PoolOperator,
            50,
            NOW,
        ))
        .unwrap();

        // Curator fee > 250 bps (2.5%) must be rejected!
        assert!(SignedRelayAnnouncement::create_signed(
            &op_spec_trusted,
            Network::Regtest,
            "https://badfee.example.com".to_string(),
            vec![DiscoveryShardKey::GlobalSearch],
            251,
            50,
            NOW,
            NOW + 3_600,
            1,
        )
        .is_err());

        let mut router = ShardRouter::new();
        let a1 = SignedRelayAnnouncement::create_signed(
            &op_spec_trusted,
            Network::Regtest,
            "https://relay1.example.com".to_string(),
            vec![DiscoveryShardKey::GeohashCell("9v6k".to_string())],
            200,
            100,
            NOW,
            NOW + 3_600,
            1,
        )
        .unwrap();
        let a2 = SignedRelayAnnouncement::create_signed(
            &op_spec_cheaper,
            Network::Regtest,
            VALID_TOR_V3_A.to_string(),
            vec![DiscoveryShardKey::GeohashCell("9v6".to_string())],
            50,
            100,
            NOW,
            NOW + 3_600,
            1,
        )
        .unwrap();
        let a3 = SignedRelayAnnouncement::create_signed(
            &op_global,
            Network::Regtest,
            "https://global.example.com".to_string(),
            vec![DiscoveryShardKey::GlobalSearch],
            100,
            100,
            NOW,
            NOW + 3_600,
            1,
        )
        .unwrap();
        let a4 = SignedRelayAnnouncement::create_signed(
            &op_quarantined,
            Network::Regtest,
            VALID_TOR_V3_B.to_string(),
            vec![DiscoveryShardKey::GeohashCell("9v6k".to_string())],
            0,
            100,
            NOW,
            NOW + 3_600,
            1,
        )
        .unwrap();

        router.register_relay(a1, &wot, NOW).unwrap();
        router.register_relay(a2, &wot, NOW).unwrap();
        router.register_relay(a3, &wot, NOW).unwrap();
        router.register_relay(a4, &wot, NOW).unwrap();

        // Endpoint hijack by different operator (even via explicit :443) rejected!
        let hijack = SignedRelayAnnouncement::create_signed(
            &op_hijacker,
            Network::Regtest,
            "https://relay1.example.com:443".to_string(),
            vec![DiscoveryShardKey::GlobalSearch],
            0,
            50,
            NOW,
            NOW + 3_600,
            1,
        )
        .unwrap();
        assert!(router.register_relay(hijack, &wot, NOW).is_err());

        // Quarantine op_quarantined with 3 strikes.
        let mut rep = IndexerReputationLedger::default();
        for _ in 0..3 {
            rep.record_misbehavior(
                op_quarantined.compressed_pubkey(),
                IndexerMisbehaviorKind::InvalidListingSignature,
            )
            .unwrap();
        }
        assert!(rep.is_quarantined(&op_quarantined.compressed_pubkey()));

        let query = DiscoveryQuery {
            network: Network::Regtest,
            keyword: Some("hardware".to_string()),
            category: None,
            zip3_region: None,
            geohash_prefix: Some("9v6kp".to_string()),
            gtin14: None,
            max_price_atomic: Some(500_000_000),
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 4,
            page_size: 20,
            sort_order: DiscoverySortOrder::WoTTrustThenPrice,
            created_at_unix: NOW,
        };

        let routed = router.route_query(&query, &wot, &rep, NOW).unwrap();
        // op_quarantined excluded; remaining 3 ordered: specialized+highWoT, specialized+lowerWoT, GlobalSearch fallback.
        assert_eq!(routed.len(), 3);
        assert_eq!(routed[0].operator_pubkey, op_spec_trusted.compressed_pubkey());
        assert!(routed[0].matched_specialized_shard);
        assert_eq!(routed[1].operator_pubkey, op_spec_cheaper.compressed_pubkey());
        assert!(routed[1].matched_specialized_shard);
        assert_eq!(routed[2].operator_pubkey, op_global.compressed_pubkey());
        assert!(!routed[2].matched_specialized_shard);
    }

    // -----------------------------------------------------------------------
    // Test 5: Full Multi-Indexer Scatter-Gather E2E, Forgery Dropping, Tombstone Convergence & Quarantine
    // -----------------------------------------------------------------------
    #[test]
    fn scatter_gather_e2e_forged_drops_tombstone_convergence_and_quarantine() {
        let seed = sk(1);
        let seller_trusted = sk(40);
        let seller_untrusted = sk(41);
        let seller_soldout = sk(42);
        let idx_honest = sk(50);
        let idx_malicious = sk(51);
        let idx_censoring = sk(52);

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed.compressed_pubkey(), 100).unwrap();
        wot.ingest_attestation(vouch(
            &seed,
            seller_trusted.compressed_pubkey(),
            WotRole::Seller,
            85,
            NOW,
        ))
        .unwrap();

        let query = DiscoveryQuery {
            network: Network::Regtest,
            keyword: Some("wallet".to_string()),
            category: Some(FreebayCategory::Electronics),
            zip3_region: Some(("US".to_string(), "787".to_string())),
            geohash_prefix: None,
            gtin14: Some(VALID_GTIN14.to_string()),
            max_price_atomic: Some(200_000_000),
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 3,
            page_size: 10,
            sort_order: DiscoverySortOrder::WoTTrustThenPrice,
            created_at_unix: NOW,
        };
        let qdigest = query.query_digest().unwrap();

        // Active listings
        let listing_trusted = make_listing(
            &seller_trusted,
            Network::Regtest,
            "Hardware Wallet Pro",
            "Airgapped Mastercoin hardware wallet",
            FreebayCategory::Electronics,
            150_000_000,
            NOW - 100,
            NOW + 86_400,
            1,
        );
        let listing_cheaper_untrusted = make_listing(
            &seller_untrusted,
            Network::Regtest,
            "Budget Wallet Mini",
            "Compact cold storage wallet",
            FreebayCategory::Electronics,
            80_000_000,
            NOW - 100,
            NOW + 43_200,
            2,
        );
        let listing_soldout = make_listing(
            &seller_soldout,
            Network::Regtest,
            "SoldOut Wallet Edition",
            "Already sold out hardware wallet",
            FreebayCategory::Electronics,
            90_000_000,
            NOW - 200,
            NOW + 86_400,
            3,
        );
        let soldout_tombstone = SignedListingStateUpdate::create_signed(
            &seller_soldout,
            listing_soldout.listing_id,
            2,
            ListingLifecycleState::SoldOut {
                settlement_txid: Some([0xab; 32]),
            },
            NOW - 10,
        )
        .unwrap();
        let stale_active_rev1 = SignedListingStateUpdate::create_signed(
            &seller_soldout,
            listing_soldout.listing_id,
            1,
            ListingLifecycleState::Active { remaining_qty: 2 },
            NOW - 50,
        )
        .unwrap();

        // Tampered-price forged listing, expired listing, and over-max-price listing from malicious indexer
        let mut forged_sig_listing = listing_trusted.clone();
        forged_sig_listing.listing_id = [0x77; 32];
        forged_sig_listing.title = "Forged Wallet Tampered".to_string(); // invalidates signature!

        let expired_listing = make_listing(
            &seller_untrusted,
            Network::Regtest,
            "Expired Wallet",
            "Old expired hardware wallet",
            FreebayCategory::Electronics,
            50_000_000,
            NOW - 7_200,
            NOW - 10, // expired!
            4,
        );

        let overpriced_listing = make_listing(
            &seller_untrusted,
            Network::Regtest,
            "Luxury Wallet",
            "Too expensive wallet",
            FreebayCategory::Electronics,
            250_000_000, // exceeds max_price_atomic 200_000_000!
            NOW - 100,
            NOW + 86_400,
            5,
        );

        let resp_honest = IndexerSearchResponse {
            indexer_pubkey: idx_honest.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![
                IndexerSearchHit {
                    listing: listing_trusted.clone(),
                    latest_state_update: None,
                    gtin14_hint: Some(VALID_GTIN14.to_string()),
                    region_zip3: Some(("US".to_string(), "787".to_string())),
                },
                IndexerSearchHit {
                    listing: listing_cheaper_untrusted.clone(),
                    latest_state_update: None,
                    gtin14_hint: Some(VALID_GTIN14.to_string()),
                    region_zip3: Some(("US".to_string(), "787".to_string())),
                },
                IndexerSearchHit {
                    listing: listing_soldout.clone(),
                    latest_state_update: Some(soldout_tombstone),
                    gtin14_hint: Some(VALID_GTIN14.to_string()),
                    region_zip3: Some(("US".to_string(), "787".to_string())),
                },
            ],
        };

        let resp_malicious = IndexerSearchResponse {
            indexer_pubkey: idx_malicious.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![
                IndexerSearchHit {
                    listing: forged_sig_listing,
                    latest_state_update: None,
                    gtin14_hint: Some(VALID_GTIN14.to_string()),
                    region_zip3: Some(("US".to_string(), "787".to_string())),
                },
                IndexerSearchHit {
                    listing: expired_listing,
                    latest_state_update: None,
                    gtin14_hint: Some(VALID_GTIN14.to_string()),
                    region_zip3: Some(("US".to_string(), "787".to_string())),
                },
                IndexerSearchHit {
                    listing: overpriced_listing,
                    latest_state_update: None,
                    gtin14_hint: Some(VALID_GTIN14.to_string()),
                    region_zip3: Some(("US".to_string(), "787".to_string())),
                },
            ],
        };

        let resp_censoring = IndexerSearchResponse {
            indexer_pubkey: idx_censoring.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![
                IndexerSearchHit {
                    listing: listing_trusted.clone(),
                    latest_state_update: None,
                    gtin14_hint: Some(VALID_GTIN14.to_string()),
                    region_zip3: Some(("US".to_string(), "787".to_string())),
                },
                // Returns stale Active rev=1, hiding the honest indexer's SoldOut rev=2 tombstone!
                IndexerSearchHit {
                    listing: listing_soldout.clone(),
                    latest_state_update: Some(stale_active_rev1),
                    gtin14_hint: Some(VALID_GTIN14.to_string()),
                    region_zip3: Some(("US".to_string(), "787".to_string())),
                },
            ],
        };

        let mut ledger = IndexerReputationLedger::default();
        let result = ScatterGatherAggregator::merge_and_verify(
            &query,
            &[resp_honest, resp_malicious, resp_censoring],
            &wot,
            &mut ledger,
            NOW,
        )
        .expect("merge_and_verify");

        // Zero sponsored ad slots guaranteed!
        assert_eq!(result.sponsored_ad_slots, 0);
        assert_eq!(result.query_digest, qdigest);

        // Exactly 2 active listings survive; trusted seller ranks first despite higher price.
        assert_eq!(result.hits.len(), 2);
        assert_eq!(result.hits[0].listing.listing_id, listing_trusted.listing_id);
        assert!(result.hits[0].seller_wot_score >= 80);
        assert_eq!(result.hits[0].corroborating_indexers.len(), 2);
        assert_eq!(
            result.hits[1].listing.listing_id,
            listing_cheaper_untrusted.listing_id
        );
        assert_eq!(result.hits[1].seller_wot_score, 0);

        // SoldOut listing was tombstoned and evicted.
        assert_eq!(result.tombstoned_listing_ids, vec![listing_soldout.listing_id]);

        // Malicious indexer accumulated 3 strikes -> QUARANTINED!
        assert_eq!(ledger.strike_count(&idx_malicious.compressed_pubkey()), 3);
        assert!(ledger.is_quarantined(&idx_malicious.compressed_pubkey()));
        assert!(result.penalized_indexers.contains(&(
            idx_malicious.compressed_pubkey(),
            IndexerMisbehaviorKind::InvalidListingSignature
        )));
        assert!(result.penalized_indexers.contains(&(
            idx_malicious.compressed_pubkey(),
            IndexerMisbehaviorKind::ExpiredOrFutureListing
        )));
        assert!(result.penalized_indexers.contains(&(
            idx_malicious.compressed_pubkey(),
            IndexerMisbehaviorKind::QueryFilterViolation
        )));

        // Censoring indexer got CensoredTombstone strike; honest indexer got 0 strikes!
        assert_eq!(ledger.strike_count(&idx_censoring.compressed_pubkey()), 1);
        assert!(result.penalized_indexers.contains(&(
            idx_censoring.compressed_pubkey(),
            IndexerMisbehaviorKind::CensoredTombstone
        )));
        assert_eq!(ledger.strike_count(&idx_honest.compressed_pubkey()), 0);
    }

    // -----------------------------------------------------------------------
    // Test 6: Anti-Censorship — Forged Tombstone Cannot Suppress Honest Active Listing
    // -----------------------------------------------------------------------
    #[test]
    fn forged_tombstone_cannot_suppress_honest_active_listing() {
        let seller = sk(60);
        let attacker = sk(61);
        let idx_honest = sk(62);
        let idx_attacker = sk(63);
        let wot = WotGraph::new();

        let query = DiscoveryQuery {
            network: Network::Regtest,
            keyword: None,
            category: Some(FreebayCategory::Collectibles),
            zip3_region: None,
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 2,
            page_size: 10,
            sort_order: DiscoverySortOrder::LowestPrice,
            created_at_unix: NOW,
        };
        let qdigest = query.query_digest().unwrap();
        let listing = make_listing(
            &seller,
            Network::Regtest,
            "Rare Coin",
            "Mint condition",
            FreebayCategory::Collectibles,
            10_000_000,
            NOW - 100,
            NOW + 3_600,
            9,
        );

        // Attacker signs a Delisted tombstone with attacker's key (not seller's key!).
        let fake_tombstone = SignedListingStateUpdate::create_signed(
            &attacker,
            listing.listing_id,
            99,
            ListingLifecycleState::Delisted,
            NOW - 5,
        )
        .unwrap();

        let r_honest = IndexerSearchResponse {
            indexer_pubkey: idx_honest.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![IndexerSearchHit {
                listing: listing.clone(),
                latest_state_update: None,
                gtin14_hint: None,
                region_zip3: None,
            }],
        };
        let r_attacker = IndexerSearchResponse {
            indexer_pubkey: idx_attacker.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![IndexerSearchHit {
                listing: listing.clone(),
                latest_state_update: Some(fake_tombstone),
                gtin14_hint: None,
                region_zip3: None,
            }],
        };

        let mut ledger = IndexerReputationLedger::default();
        let res = ScatterGatherAggregator::merge_and_verify(
            &query,
            &[r_honest, r_attacker],
            &wot,
            &mut ledger,
            NOW,
        )
        .unwrap();

        assert_eq!(res.hits.len(), 1);
        assert!(res.tombstoned_listing_ids.is_empty());
        assert_eq!(ledger.strike_count(&idx_attacker.compressed_pubkey()), 1);
        assert!(res.penalized_indexers.contains(&(
            idx_attacker.compressed_pubkey(),
            IndexerMisbehaviorKind::InvalidStateUpdate
        )));
    }

    // -----------------------------------------------------------------------
    // Test 7: Duplicate Indexer Response, Wrong Digest, Oversized, Network Mismatch & Revoked Seller
    // -----------------------------------------------------------------------
    #[test]
    fn scatter_gather_adversarial_response_checks() {
        let seed = sk(1);
        let revoked_seller = sk(70);
        let good_seller = sk(71);
        let idx1 = sk(72);
        let idx2 = sk(73);
        let idx3 = sk(74);
        let idx4 = sk(75);

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed.compressed_pubkey(), 100).unwrap();
        wot.ingest_attestation(revoke(
            &seed,
            revoked_seller.compressed_pubkey(),
            WotRole::Arbiter, // Revoked in Arbiter role still blocks as Seller!
            NOW,
        ))
        .unwrap();

        let query = DiscoveryQuery {
            network: Network::Mainnet,
            keyword: None,
            category: None,
            zip3_region: None,
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 4,
            page_size: 2,
            sort_order: DiscoverySortOrder::SoonestExpiry,
            created_at_unix: NOW,
        };
        let qdigest = query.query_digest().unwrap();

        let main_listing = make_listing(
            &good_seller,
            Network::Mainnet,
            "Mainnet Item",
            "Valid mainnet item",
            FreebayCategory::Other,
            10_000,
            NOW - 10,
            NOW + 3_600,
            1,
        );
        let regtest_listing = make_listing(
            &good_seller,
            Network::Regtest,
            "Regtest Item",
            "Wrong network item",
            FreebayCategory::Other,
            10_000,
            NOW - 10,
            NOW + 3_600,
            2,
        );
        let revoked_listing = make_listing(
            &revoked_seller,
            Network::Mainnet,
            "Revoked Seller Item",
            "Should be dropped",
            FreebayCategory::Other,
            10_000,
            NOW - 10,
            NOW + 3_600,
            3,
        );

        let mut ledger = IndexerReputationLedger::default();

        // Duplicate indexer_pubkey across responses rejected!
        let dup_resp = IndexerSearchResponse {
            indexer_pubkey: idx1.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![],
        };
        assert!(ScatterGatherAggregator::merge_and_verify(
            &query,
            &[dup_resp.clone(), dup_resp],
            &wot,
            &mut ledger,
            NOW,
        )
        .is_err());

        // Wrong query digest, oversized response (> page_size=2), network mismatch, duplicate listing, revoked seller.
        let r_wrong_digest = IndexerSearchResponse {
            indexer_pubkey: idx1.compressed_pubkey(),
            query_digest: [0x99; 32],
            hits: vec![IndexerSearchHit {
                listing: main_listing.clone(),
                latest_state_update: None,
                gtin14_hint: None,
                region_zip3: None,
            }],
        };
        let r_oversized = IndexerSearchResponse {
            indexer_pubkey: idx2.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![
                IndexerSearchHit {
                    listing: main_listing.clone(),
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
                IndexerSearchHit {
                    listing: regtest_listing.clone(),
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
                IndexerSearchHit {
                    listing: revoked_listing.clone(),
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
            ],
        };
        let r_bad_hits = IndexerSearchResponse {
            indexer_pubkey: idx3.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![
                IndexerSearchHit {
                    listing: regtest_listing,
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
                IndexerSearchHit {
                    listing: revoked_listing,
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
            ],
        };
        let r_dup_hit = IndexerSearchResponse {
            indexer_pubkey: idx4.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![
                IndexerSearchHit {
                    listing: main_listing.clone(),
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
                IndexerSearchHit {
                    listing: main_listing,
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
            ],
        };

        let res = ScatterGatherAggregator::merge_and_verify(
            &query,
            &[r_wrong_digest, r_oversized, r_bad_hits, r_dup_hit],
            &wot,
            &mut ledger,
            NOW,
        )
        .unwrap();

        assert_eq!(res.hits.len(), 1);
        assert!(res.penalized_indexers.contains(&(
            idx1.compressed_pubkey(),
            IndexerMisbehaviorKind::WrongQueryDigest
        )));
        assert!(res.penalized_indexers.contains(&(
            idx2.compressed_pubkey(),
            IndexerMisbehaviorKind::OversizedResponse
        )));
        assert!(res.penalized_indexers.contains(&(
            idx3.compressed_pubkey(),
            IndexerMisbehaviorKind::NetworkMismatch
        )));
        assert!(res.penalized_indexers.contains(&(
            idx3.compressed_pubkey(),
            IndexerMisbehaviorKind::RevokedSellerServed
        )));
        assert!(res.penalized_indexers.contains(&(
            idx4.compressed_pubkey(),
            IndexerMisbehaviorKind::DuplicateListingInResponse
        )));
    }

    // -----------------------------------------------------------------------
    // Test 8: Anti-Spam WoT Fast-Path + PoW Admission, Replay Rejection, Quota & Revocation
    // -----------------------------------------------------------------------
    #[test]
    fn anti_spam_wot_fast_path_and_pow_admission_controller() {
        let seed = sk(1);
        let trusted_seller = sk(80);
        let unverified_seller = sk(81);
        let revoked_seller = sk(82);

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed.compressed_pubkey(), 100).unwrap();
        wot.ingest_attestation(vouch(
            &seed,
            trusted_seller.compressed_pubkey(),
            WotRole::Seller,
            80,
            NOW,
        ))
        .unwrap();
        wot.ingest_attestation(revoke(
            &seed,
            revoked_seller.compressed_pubkey(),
            WotRole::SponsorRelay,
            NOW,
        ))
        .unwrap();

        let policy = DiscoveryAdmissionPolicy {
            unverified_quota_per_epoch: 2,
            trusted_quota_per_epoch: 3,
            min_trusted_wot_score: 60,
            unverified_pow_bits: 8,
        };
        let mut ctrl = DiscoveryAdmissionController::new(policy).unwrap();

        // Trusted seller admitted fast-path WITHOUT PoW up to trusted_quota_per_epoch (3).
        for i in 1u8..=3 {
            let tier = ctrl
                .admit_submission(
                    trusted_seller.compressed_pubkey(),
                    [i; 32],
                    10,
                    None,
                    &wot,
                )
                .expect("trusted fast path");
            assert!(matches!(
                tier,
                DiscoveryAdmissionTier::TrustedFastPath {
                    epoch_used,
                    epoch_quota: 3,
                    ..
                } if epoch_used == u32::from(i)
            ));
        }
        // 4th submission in same epoch exceeds trusted quota.
        assert!(ctrl
            .admit_submission(
                trusted_seller.compressed_pubkey(),
                [4u8; 32],
                10,
                None,
                &wot
            )
            .is_err());

        // Unverified seller rejected without PoW.
        assert!(ctrl
            .admit_submission(
                unverified_seller.compressed_pubkey(),
                [0xaa; 32],
                10,
                None,
                &wot
            )
            .is_err());

        // Unverified seller rejected with insufficient leading zero bits.
        let mut weak_stamp = DiscoveryPoWStamp {
            epoch_id: 10,
            submitter_pubkey: unverified_seller.compressed_pubkey(),
            artifact_digest: [0xaa; 32],
            nonce: 0,
        };
        while DiscoveryPoWStamp::leading_zero_bits(&weak_stamp.pow_hash()) >= 8 {
            weak_stamp.nonce += 1;
        }
        assert!(ctrl
            .admit_submission(
                unverified_seller.compressed_pubkey(),
                [0xaa; 32],
                10,
                Some(&weak_stamp),
                &wot
            )
            .is_err());

        // Valid mined PoW stamp admitted.
        let valid_stamp1 = DiscoveryPoWStamp::mine_for_test(
            10,
            unverified_seller.compressed_pubkey(),
            [0xaa; 32],
            8,
        )
        .unwrap();
        let tier1 = ctrl
            .admit_submission(
                unverified_seller.compressed_pubkey(),
                [0xaa; 32],
                10,
                Some(&valid_stamp1),
                &wot,
            )
            .expect("valid PoW admitted");
        assert!(matches!(
            tier1,
            DiscoveryAdmissionTier::UnverifiedPoW {
                pow_leading_zeros,
                epoch_used: 1,
                epoch_quota: 2,
            } if pow_leading_zeros >= 8
        ));

        // Exact replay of valid_stamp1 rejected!
        let err = ctrl
            .admit_submission(
                unverified_seller.compressed_pubkey(),
                [0xaa; 32],
                10,
                Some(&valid_stamp1),
                &wot,
            )
            .unwrap_err();
        assert!(err.contains("replayed"), "got: {err}");

        // Wrong artifact_digest binding rejected!
        assert!(ctrl
            .admit_submission(
                unverified_seller.compressed_pubkey(),
                [0xbb; 32],
                10,
                Some(&valid_stamp1),
                &wot
            )
            .is_err());

        // 2nd distinct PoW stamp succeeds, 3rd exceeds unverified_quota_per_epoch (2).
        let valid_stamp2 = DiscoveryPoWStamp::mine_for_test(
            10,
            unverified_seller.compressed_pubkey(),
            [0xbb; 32],
            8,
        )
        .unwrap();
        ctrl.admit_submission(
            unverified_seller.compressed_pubkey(),
            [0xbb; 32],
            10,
            Some(&valid_stamp2),
            &wot,
        )
        .unwrap();

        let valid_stamp3 = DiscoveryPoWStamp::mine_for_test(
            10,
            unverified_seller.compressed_pubkey(),
            [0xcc; 32],
            8,
        )
        .unwrap();
        let err = ctrl
            .admit_submission(
                unverified_seller.compressed_pubkey(),
                [0xcc; 32],
                10,
                Some(&valid_stamp3),
                &wot,
            )
            .unwrap_err();
        assert!(err.contains("quota"), "got: {err}");

        // Revoked actor rejected unconditionally even with valid PoW stamp!
        let revoked_stamp = DiscoveryPoWStamp::mine_for_test(
            10,
            revoked_seller.compressed_pubkey(),
            [0xdd; 32],
            8,
        )
        .unwrap();
        let err = ctrl
            .admit_submission(
                revoked_seller.compressed_pubkey(),
                [0xdd; 32],
                10,
                Some(&revoked_stamp),
                &wot,
            )
            .unwrap_err();
        assert!(err.contains("revoked"), "got: {err}");
    }

    // -----------------------------------------------------------------------
    // Test 9: Injective Preimage, Domain Separation & Control-Char Rejections
    // -----------------------------------------------------------------------
    #[test]
    fn injective_preimages_domain_separation_and_control_char_rejection() {
        // Leading zero bits edge cases.
        assert_eq!(DiscoveryPoWStamp::leading_zero_bits(&[0u8; 32]), 256);
        let mut h = [0u8; 32];
        h[0] = 0x80;
        assert_eq!(DiscoveryPoWStamp::leading_zero_bits(&h), 0);
        h[0] = 0x00;
        h[1] = 0x0f;
        assert_eq!(DiscoveryPoWStamp::leading_zero_bits(&h), 12);

        // Domain tags are pairwise distinct and null-terminated.
        let domains: [&[u8]; 5] = [
            DISCOVERY_CATALOG_MANIFEST_DOMAIN,
            DISCOVERY_RELAY_ANNOUNCE_DOMAIN,
            DISCOVERY_GTIN_SHARD_DOMAIN,
            DISCOVERY_QUERY_DIGEST_DOMAIN,
            DISCOVERY_POW_STAMP_DOMAIN,
        ];
        let mut uniq = BTreeSet::new();
        for d in domains {
            assert_eq!(d.last(), Some(&0u8), "domain tag must be null-terminated");
            assert!(uniq.insert(d), "domain tags must be pairwise distinct");
        }

        // DiscoveryQuery injective Option tags & sort order separation.
        let q_none = DiscoveryQuery {
            network: Network::Mainnet,
            keyword: None,
            category: None,
            zip3_region: None,
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 3,
            page_size: 20,
            sort_order: DiscoverySortOrder::WoTTrustThenPrice,
            created_at_unix: NOW,
        };
        let mut q_kw = q_none.clone();
        q_kw.keyword = Some("a".to_string());
        let mut q_sort = q_none.clone();
        q_sort.sort_order = DiscoverySortOrder::LowestPrice;
        let mut q_net = q_none.clone();
        q_net.network = Network::Regtest;

        assert_ne!(q_none.query_digest().unwrap(), q_kw.query_digest().unwrap());
        assert_ne!(q_none.query_digest().unwrap(), q_sort.query_digest().unwrap());
        assert_ne!(q_none.query_digest().unwrap(), q_net.query_digest().unwrap());

        // Control characters in keyword rejected (both ASCII C0 and Unicode C1).
        let mut q_ctrl_ascii = q_none.clone();
        q_ctrl_ascii.keyword = Some("wallet\x07bell".to_string());
        assert!(q_ctrl_ascii.validate().is_err());

        let mut q_ctrl_unicode = q_none.clone();
        q_ctrl_unicode.keyword = Some("wallet\u{0085}nel".to_string());
        assert!(q_ctrl_unicode.validate().is_err());

        // ShardKey encoding injectivity: distinct variants never collide.
        let mut e1 = Vec::new();
        DiscoveryShardKey::GeohashCell("9v6".to_string()).encode_into(&mut e1);
        let mut e2 = Vec::new();
        DiscoveryShardKey::Category(FreebayCategory::Electronics).encode_into(&mut e2);
        let mut e3 = Vec::new();
        DiscoveryShardKey::GtinHashPrefix(1).encode_into(&mut e3);
        let mut e4 = Vec::new();
        DiscoveryShardKey::GlobalSearch.encode_into(&mut e4);
        let encoded_set: BTreeSet<Vec<u8>> = [e1, e2, e3, e4].into_iter().collect();
        assert_eq!(encoded_set.len(), 4);
    }

    // -----------------------------------------------------------------------
    // Test 10: Local Sort Orders (`LowestPrice`, `SoonestExpiry`) & Page Truncation
    // -----------------------------------------------------------------------
    #[test]
    fn scatter_gather_sort_orders_and_page_truncation() {
        let seller = sk(90);
        let idx = sk(91);
        let wot = WotGraph::new();

        let l1 = make_listing(
            &seller,
            Network::Regtest,
            "Alpha",
            "Item A",
            FreebayCategory::BooksAndMedia,
            30_000,
            NOW - 10,
            NOW + 500, // soonest expiry
            1,
        );
        let l2 = make_listing(
            &seller,
            Network::Regtest,
            "Beta",
            "Item B",
            FreebayCategory::BooksAndMedia,
            10_000, // lowest price
            NOW - 10,
            NOW + 5_000,
            2,
        );
        let l3 = make_listing(
            &seller,
            Network::Regtest,
            "Gamma",
            "Item C",
            FreebayCategory::BooksAndMedia,
            20_000,
            NOW - 10,
            NOW + 2_000,
            3,
        );

        let base_query = DiscoveryQuery {
            network: Network::Regtest,
            keyword: None,
            category: Some(FreebayCategory::BooksAndMedia),
            zip3_region: None,
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 1,
            page_size: 3,
            sort_order: DiscoverySortOrder::LowestPrice,
            created_at_unix: NOW,
        };

        let make_resp = |q: &DiscoveryQuery| IndexerSearchResponse {
            indexer_pubkey: idx.compressed_pubkey(),
            query_digest: q.query_digest().unwrap(),
            hits: vec![l1.clone(), l2.clone(), l3.clone()]
                .into_iter()
                .map(|listing| IndexerSearchHit {
                    listing,
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                })
                .collect(),
        };

        let mut ledger = IndexerReputationLedger::default();
        let res_low = ScatterGatherAggregator::merge_and_verify(
            &base_query,
            &[make_resp(&base_query)],
            &wot,
            &mut ledger,
            NOW,
        )
        .unwrap();
        assert_eq!(res_low.hits[0].listing.listing_id, l2.listing_id);
        assert_eq!(res_low.hits[1].listing.listing_id, l3.listing_id);
        assert_eq!(res_low.hits[2].listing.listing_id, l1.listing_id);
        assert_eq!(res_low.sponsored_ad_slots, 0);

        let mut q_exp = base_query.clone();
        q_exp.sort_order = DiscoverySortOrder::SoonestExpiry;
        let res_exp = ScatterGatherAggregator::merge_and_verify(
            &q_exp,
            &[make_resp(&q_exp)],
            &wot,
            &mut ledger,
            NOW,
        )
        .unwrap();
        assert_eq!(res_exp.hits[0].listing.listing_id, l1.listing_id);
        assert_eq!(res_exp.hits[1].listing.listing_id, l3.listing_id);
        assert_eq!(res_exp.hits[2].listing.listing_id, l2.listing_id);
    }

    // -----------------------------------------------------------------------
    // Test 11: Multi-Indexer Active Revision Convergence & Epoch Pruning
    // -----------------------------------------------------------------------
    #[test]
    fn active_state_revision_convergence_and_admission_epoch_pruning() {
        let seller = sk(95);
        let idx1 = sk(96);
        let idx2 = sk(97);
        let wot = WotGraph::new();

        let query = DiscoveryQuery {
            network: Network::Regtest,
            keyword: None,
            category: None,
            zip3_region: None,
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 2,
            page_size: 10,
            sort_order: DiscoverySortOrder::WoTTrustThenPrice,
            created_at_unix: NOW,
        };
        let qdigest = query.query_digest().unwrap();
        let listing = make_listing(
            &seller,
            Network::Regtest,
            "Widget",
            "Quality widget",
            FreebayCategory::HomeAndTools,
            50_000,
            NOW - 100,
            NOW + 3_600,
            7,
        );
        let rev3 = SignedListingStateUpdate::create_signed(
            &seller,
            listing.listing_id,
            3,
            ListingLifecycleState::Active { remaining_qty: 2 },
            NOW - 5,
        )
        .unwrap();

        let r1 = IndexerSearchResponse {
            indexer_pubkey: idx1.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![IndexerSearchHit {
                listing: listing.clone(),
                latest_state_update: None,
                gtin14_hint: None,
                region_zip3: None,
            }],
        };
        let r2 = IndexerSearchResponse {
            indexer_pubkey: idx2.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![IndexerSearchHit {
                listing: listing.clone(),
                latest_state_update: Some(rev3),
                gtin14_hint: None,
                region_zip3: None,
            }],
        };

        let mut ledger = IndexerReputationLedger::default();
        let res = ScatterGatherAggregator::merge_and_verify(&query, &[r1, r2], &wot, &mut ledger, NOW)
            .unwrap();
        assert_eq!(res.hits.len(), 1);
        assert_eq!(res.hits[0].highest_state_revision, 3);
        assert_eq!(
            res.hits[0].effective_state,
            ListingLifecycleState::Active { remaining_qty: 2 }
        );
        assert_eq!(res.hits[0].corroborating_indexers.len(), 2);
        assert!(res.penalized_indexers.is_empty());

        // Admission controller epoch pruning cleans old stamps & counters cleanly.
        let policy = DiscoveryAdmissionPolicy {
            unverified_quota_per_epoch: 1,
            trusted_quota_per_epoch: 10,
            min_trusted_wot_score: 60,
            unverified_pow_bits: 8,
        };
        let mut ctrl = DiscoveryAdmissionController::new(policy).unwrap();
        let stamp_ep1 = DiscoveryPoWStamp::mine_for_test(
            1,
            seller.compressed_pubkey(),
            [0x11; 32],
            8,
        )
        .unwrap();
        ctrl.admit_submission(seller.compressed_pubkey(), [0x11; 32], 1, Some(&stamp_ep1), &wot)
            .unwrap();
        assert_eq!(ctrl.epoch_usage(1, &seller.compressed_pubkey()), 1);
        assert_eq!(ctrl.used_pow_stamps_len(), 1);

        ctrl.prune_epochs_before(2);
        assert_eq!(ctrl.epoch_usage(1, &seller.compressed_pubkey()), 0);
        assert_eq!(ctrl.used_pow_stamps_len(), 0);
        assert_eq!(ctrl.min_epoch_id(), 2);
    }

    // -----------------------------------------------------------------------
    // Round-2 Regression Test 12 (BLOCKING-1): Cross-Seller listing_id Collision
    // -----------------------------------------------------------------------
    #[test]
    fn cross_seller_listing_id_collision_no_censorship_hijack_or_false_penalties() {
        let victim_seller = sk(101);
        let attacker_seller = sk(102);
        let idx_honest = sk(103);
        let idx_attacker = sk(104);
        let wot = WotGraph::new();

        let shared_id = [0x42; 32];

        let mut victim_listing = make_listing(
            &victim_seller,
            Network::Regtest,
            "Victim Genuine Widget",
            "Genuine widget by victim seller",
            FreebayCategory::Electronics,
            100_000,
            NOW - 200,
            NOW + 86_400,
            1,
        );
        victim_listing.listing_id = shared_id;
        victim_listing.sign(&victim_seller).unwrap();

        // Attacker crafts a valid signed listing with the EXACT SAME listing_id and a newer
        // created_at_unix, plus a valid Delisted tombstone signed by attacker_seller!
        let mut attacker_listing = make_listing(
            &attacker_seller,
            Network::Regtest,
            "Attacker Colliding Widget",
            "Colliding listing_id hijack attempt",
            FreebayCategory::Electronics,
            50_000,
            NOW - 10, // newer than victim_listing!
            NOW + 86_400,
            2,
        );
        attacker_listing.listing_id = shared_id;
        attacker_listing.sign(&attacker_seller).unwrap();

        let attacker_tombstone = SignedListingStateUpdate::create_signed(
            &attacker_seller,
            shared_id,
            5,
            ListingLifecycleState::Delisted,
            NOW - 5,
        )
        .unwrap();

        let query = DiscoveryQuery {
            network: Network::Regtest,
            keyword: Some("widget".to_string()),
            category: Some(FreebayCategory::Electronics),
            zip3_region: None,
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 2,
            page_size: 10,
            sort_order: DiscoverySortOrder::WoTTrustThenPrice,
            created_at_unix: NOW,
        };
        let qdigest = query.query_digest().unwrap();

        // Case A: Attacker indexer sends attacker's tombstoned colliding listing while honest
        // indexer sends victim's active listing -> victim's listing MUST survive, honest indexer
        // MUST NOT receive CensoredTombstone!
        let resp_honest = IndexerSearchResponse {
            indexer_pubkey: idx_honest.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![IndexerSearchHit {
                listing: victim_listing.clone(),
                latest_state_update: None,
                gtin14_hint: None,
                region_zip3: None,
            }],
        };
        let resp_attacker = IndexerSearchResponse {
            indexer_pubkey: idx_attacker.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![IndexerSearchHit {
                listing: attacker_listing.clone(),
                latest_state_update: Some(attacker_tombstone.clone()),
                gtin14_hint: None,
                region_zip3: None,
            }],
        };

        let mut ledger = IndexerReputationLedger::default();
        let res = ScatterGatherAggregator::merge_and_verify(
            &query,
            &[resp_honest, resp_attacker],
            &wot,
            &mut ledger,
            NOW,
        )
        .unwrap();

        assert_eq!(res.hits.len(), 1, "victim listing must survive cross-seller collision");
        assert_eq!(
            res.hits[0].listing.seller_pubkey,
            victim_seller.compressed_pubkey(),
            "victim listing must not be hijacked by attacker"
        );
        assert_eq!(res.hits[0].listing.title, "Victim Genuine Widget");
        assert_eq!(res.tombstoned_listing_ids, vec![shared_id]);
        assert!(
            res.penalized_indexers.is_empty(),
            "honest indexer must not get CensoredTombstone for another seller's tombstone"
        );
        assert_eq!(ledger.strike_count(&idx_honest.compressed_pubkey()), 0);

        // Case B: Single honest indexer returns BOTH sellers' active listings sharing `shared_id`
        // in one response -> BOTH survive, ZERO DuplicateListingInResponse strikes!
        let resp_both_in_one = IndexerSearchResponse {
            indexer_pubkey: idx_honest.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![
                IndexerSearchHit {
                    listing: victim_listing.clone(),
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
                IndexerSearchHit {
                    listing: attacker_listing.clone(),
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
            ],
        };
        let mut ledger_b = IndexerReputationLedger::default();
        let res_b = ScatterGatherAggregator::merge_and_verify(
            &query,
            &[resp_both_in_one],
            &wot,
            &mut ledger_b,
            NOW,
        )
        .unwrap();

        assert_eq!(res_b.hits.len(), 2, "both sellers' listings must survive");
        assert!(
            res_b.penalized_indexers.is_empty(),
            "no false DuplicateListingInResponse across distinct sellers"
        );
        assert_eq!(ledger_b.strike_count(&idx_honest.compressed_pubkey()), 0);

        // Case C: Both sellers tombstone `shared_id` -> tombstoned_listing_ids is cleanly deduped.
        let victim_tombstone = SignedListingStateUpdate::create_signed(
            &victim_seller,
            shared_id,
            1,
            ListingLifecycleState::Delisted,
            NOW - 5,
        )
        .unwrap();
        let resp_both_tombstoned = IndexerSearchResponse {
            indexer_pubkey: idx_honest.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![
                IndexerSearchHit {
                    listing: victim_listing,
                    latest_state_update: Some(victim_tombstone),
                    gtin14_hint: None,
                    region_zip3: None,
                },
                IndexerSearchHit {
                    listing: attacker_listing,
                    latest_state_update: Some(attacker_tombstone),
                    gtin14_hint: None,
                    region_zip3: None,
                },
            ],
        };
        let mut ledger_c = IndexerReputationLedger::default();
        let res_c = ScatterGatherAggregator::merge_and_verify(
            &query,
            &[resp_both_tombstoned],
            &wot,
            &mut ledger_c,
            NOW,
        )
        .unwrap();
        assert!(res_c.hits.is_empty());
        assert_eq!(res_c.tombstoned_listing_ids, vec![shared_id]);
        assert!(res_c.penalized_indexers.is_empty());
    }

    // -----------------------------------------------------------------------
    // Round-2 Regression Test 13 (BLOCKING-2): remaining_qty > initial_quantity()
    // -----------------------------------------------------------------------
    #[test]
    fn state_update_remaining_qty_exceeding_initial_quantity_penalized() {
        let seller = sk(105);
        let idx_bad = sk(106);
        let idx_ok = sk(107);
        let wot = WotGraph::new();

        // `make_listing` sets BuyItNow quantity_available = 5.
        let listing = make_listing(
            &seller,
            Network::Regtest,
            "Bounded Stock Item",
            "Only 5 units initially",
            FreebayCategory::HomeAndTools,
            25_000,
            NOW - 100,
            NOW + 3_600,
            3,
        );
        assert_eq!(listing.initial_quantity(), 5);

        let inflated_update = SignedListingStateUpdate::create_signed(
            &seller,
            listing.listing_id,
            1,
            ListingLifecycleState::Active { remaining_qty: 6 }, // > initial_quantity (5)!
            NOW - 10,
        )
        .unwrap();
        let exact_bound_update = SignedListingStateUpdate::create_signed(
            &seller,
            listing.listing_id,
            1,
            ListingLifecycleState::Active { remaining_qty: 5 }, // == initial_quantity (5)
            NOW - 10,
        )
        .unwrap();

        let query = DiscoveryQuery {
            network: Network::Regtest,
            keyword: None,
            category: None,
            zip3_region: None,
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 2,
            page_size: 10,
            sort_order: DiscoverySortOrder::LowestPrice,
            created_at_unix: NOW,
        };
        let qdigest = query.query_digest().unwrap();

        let resp_bad = IndexerSearchResponse {
            indexer_pubkey: idx_bad.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![IndexerSearchHit {
                listing: listing.clone(),
                latest_state_update: Some(inflated_update),
                gtin14_hint: None,
                region_zip3: None,
            }],
        };

        let mut ledger = IndexerReputationLedger::default();
        let res = ScatterGatherAggregator::merge_and_verify(
            &query,
            &[resp_bad],
            &wot,
            &mut ledger,
            NOW,
        )
        .unwrap();

        assert!(res.hits.is_empty());
        assert_eq!(res.dropped_count, 1);
        assert_eq!(ledger.strike_count(&idx_bad.compressed_pubkey()), 1);
        assert!(res.penalized_indexers.contains(&(
            idx_bad.compressed_pubkey(),
            IndexerMisbehaviorKind::InvalidStateUpdate
        )));

        // Exact boundary remaining_qty == initial_quantity() succeeds cleanly.
        let resp_ok = IndexerSearchResponse {
            indexer_pubkey: idx_ok.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![IndexerSearchHit {
                listing,
                latest_state_update: Some(exact_bound_update),
                gtin14_hint: None,
                region_zip3: None,
            }],
        };
        let res_ok = ScatterGatherAggregator::merge_and_verify(
            &query,
            &[resp_ok],
            &wot,
            &mut ledger,
            NOW,
        )
        .unwrap();
        assert_eq!(res_ok.hits.len(), 1);
        assert_eq!(ledger.strike_count(&idx_ok.compressed_pubkey()), 0);
    }

    // -----------------------------------------------------------------------
    // Round-2 Regression Test 14 (BLOCKING-3): Pre-Quarantined Indexer Completely Ignored
    // -----------------------------------------------------------------------
    #[test]
    fn pre_quarantined_indexer_response_completely_ignored() {
        let seller = sk(108);
        let idx_honest = sk(109);
        let idx_quarantined = sk(110);
        let wot = WotGraph::new();

        let listing_shared = make_listing(
            &seller,
            Network::Regtest,
            "Shared Active Item",
            "Served by honest indexer",
            FreebayCategory::Electronics,
            50_000,
            NOW - 100,
            NOW + 3_600,
            1,
        );
        let listing_tombstoned_by_q = make_listing(
            &seller,
            Network::Regtest,
            "Honest Active Item",
            "Quarantined indexer must not influence Phase 2",
            FreebayCategory::Electronics,
            60_000,
            NOW - 100,
            NOW + 3_600,
            2,
        );
        let listing_only_q = make_listing(
            &seller,
            Network::Regtest,
            "Quarantined-Only Item",
            "Must never be admitted",
            FreebayCategory::Electronics,
            40_000,
            NOW - 100,
            NOW + 3_600,
            3,
        );
        let q_tombstone = SignedListingStateUpdate::create_signed(
            &seller,
            listing_tombstoned_by_q.listing_id,
            2,
            ListingLifecycleState::Delisted,
            NOW - 5,
        )
        .unwrap();

        let query = DiscoveryQuery {
            network: Network::Regtest,
            keyword: None,
            category: Some(FreebayCategory::Electronics),
            zip3_region: None,
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 2,
            page_size: 10,
            sort_order: DiscoverySortOrder::LowestPrice,
            created_at_unix: NOW,
        };
        let qdigest = query.query_digest().unwrap();

        let mut ledger = IndexerReputationLedger::default();
        for _ in 0..DISCOVERY_DEFAULT_QUARANTINE_THRESHOLD {
            ledger
                .record_misbehavior(
                    idx_quarantined.compressed_pubkey(),
                    IndexerMisbehaviorKind::InvalidListingSignature,
                )
                .unwrap();
        }
        assert!(ledger.is_quarantined(&idx_quarantined.compressed_pubkey()));

        let resp_honest = IndexerSearchResponse {
            indexer_pubkey: idx_honest.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![
                IndexerSearchHit {
                    listing: listing_shared.clone(),
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
                IndexerSearchHit {
                    listing: listing_tombstoned_by_q.clone(),
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
            ],
        };
        let resp_quarantined = IndexerSearchResponse {
            indexer_pubkey: idx_quarantined.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![
                IndexerSearchHit {
                    listing: listing_shared.clone(),
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
                IndexerSearchHit {
                    listing: listing_tombstoned_by_q.clone(),
                    latest_state_update: Some(q_tombstone),
                    gtin14_hint: None,
                    region_zip3: None,
                },
                IndexerSearchHit {
                    listing: listing_only_q,
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                },
            ],
        };

        let res = ScatterGatherAggregator::merge_and_verify(
            &query,
            &[resp_honest, resp_quarantined],
            &wot,
            &mut ledger,
            NOW,
        )
        .unwrap();

        // All 3 hits from quarantined indexer dropped; zero admitted, zero corroboration, zero Phase 2 effect!
        assert_eq!(res.dropped_count, 3);
        assert_eq!(res.hits.len(), 2);
        assert!(res.tombstoned_listing_ids.is_empty());
        assert!(res.penalized_indexers.is_empty());
        assert_eq!(ledger.strike_count(&idx_honest.compressed_pubkey()), 0);
        for hit in &res.hits {
            assert_eq!(hit.corroborating_indexers, vec![idx_honest.compressed_pubkey()]);
        }
    }

    // -----------------------------------------------------------------------
    // Round-2 Regression Test 15 (BLOCKING-4): Pruned-Epoch PoW Replay & Quota-Reset Rejection
    // -----------------------------------------------------------------------
    #[test]
    fn pruned_epoch_pow_replay_and_quota_reset_rejected() {
        let seed = sk(1);
        let unverified = sk(111);
        let trusted = sk(112);

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed.compressed_pubkey(), 100).unwrap();
        wot.ingest_attestation(vouch(
            &seed,
            trusted.compressed_pubkey(),
            WotRole::Seller,
            85,
            NOW,
        ))
        .unwrap();

        let policy = DiscoveryAdmissionPolicy {
            unverified_quota_per_epoch: 1,
            trusted_quota_per_epoch: 1,
            min_trusted_wot_score: 60,
            unverified_pow_bits: 8,
        };
        let mut ctrl = DiscoveryAdmissionController::new(policy).unwrap();
        assert_eq!(ctrl.min_epoch_id(), 0);

        let stamp_ep1 = DiscoveryPoWStamp::mine_for_test(
            1,
            unverified.compressed_pubkey(),
            [0x11; 32],
            8,
        )
        .unwrap();
        ctrl.admit_submission(
            unverified.compressed_pubkey(),
            [0x11; 32],
            1,
            Some(&stamp_ep1),
            &wot,
        )
        .unwrap();
        ctrl.admit_submission(trusted.compressed_pubkey(), [0x22; 32], 1, None, &wot)
            .unwrap();

        // Advance prune horizon to epoch 2.
        ctrl.prune_epochs_before(2);
        assert_eq!(ctrl.min_epoch_id(), 2);
        assert_eq!(ctrl.used_pow_stamps_len(), 0);

        // Calling prune_epochs_before with a smaller value must NEVER lower min_epoch_id.
        ctrl.prune_epochs_before(1);
        assert_eq!(ctrl.min_epoch_id(), 2);

        // Exact PoW stamp replay for pruned epoch 1 MUST fail-closed.
        let err_replay = ctrl
            .admit_submission(
                unverified.compressed_pubkey(),
                [0x11; 32],
                1,
                Some(&stamp_ep1),
                &wot,
            )
            .unwrap_err();
        assert!(err_replay.contains("pruned epoch_id"), "got: {err_replay}");

        // Fresh PoW stamp for pruned epoch 1 (quota-reset attempt) MUST ALSO fail-closed.
        let fresh_ep1 = DiscoveryPoWStamp::mine_for_test(
            1,
            unverified.compressed_pubkey(),
            [0x33; 32],
            8,
        )
        .unwrap();
        let err_reset = ctrl
            .admit_submission(
                unverified.compressed_pubkey(),
                [0x33; 32],
                1,
                Some(&fresh_ep1),
                &wot,
            )
            .unwrap_err();
        assert!(err_reset.contains("pruned epoch_id"), "got: {err_reset}");

        // Trusted submitter quota-reset attempt on pruned epoch 1 MUST fail-closed.
        let err_trusted = ctrl
            .admit_submission(trusted.compressed_pubkey(), [0x44; 32], 1, None, &wot)
            .unwrap_err();
        assert!(err_trusted.contains("pruned epoch_id"), "got: {err_trusted}");

        // Submissions for current epoch >= min_epoch_id (2) succeed cleanly.
        let stamp_ep2 = DiscoveryPoWStamp::mine_for_test(
            2,
            unverified.compressed_pubkey(),
            [0x55; 32],
            8,
        )
        .unwrap();
        ctrl.admit_submission(
            unverified.compressed_pubkey(),
            [0x55; 32],
            2,
            Some(&stamp_ep2),
            &wot,
        )
        .unwrap();
    }

    // -----------------------------------------------------------------------
    // Round-2 Regression Test 16 (BLOCKING-5 + Hardening-3): Cross-Path Origin Hijack,
    // Per-Origin Cap & active_manifests Guards
    // -----------------------------------------------------------------------
    #[test]
    fn catalog_manifest_cross_path_origin_hijack_per_origin_cap_and_active_guards() {
        let merchant_a = sk(113);
        let merchant_b = sk(114);
        let wot = WotGraph::new();
        let mut reg = CatalogManifestRegistry::new();

        // Merchant A registers default catalog path on https://store.example.com.
        let m_a0 = SignedCatalogManifest::create_signed(
            &merchant_a,
            Network::Mainnet,
            "https://store.example.com".to_string(),
            "/.well-known/mastercoin-catalog.json".to_string(),
            [0x10; 32],
            100,
            vec![DiscoveryShardKey::GlobalSearch],
            NOW,
            NOW + 3_600,
            1,
        )
        .unwrap();
        reg.register_manifest(m_a0, &wot, NOW).unwrap();

        // Merchant B attempts origin hijack via an ALTERNATE catalog_path on the same origin
        // (both bare and explicit :443) -> MUST fail-closed!
        for ep in ["https://store.example.com", "https://store.example.com:443"] {
            let evil = SignedCatalogManifest::create_signed(
                &merchant_b,
                Network::Mainnet,
                ep.to_string(),
                "/.well-known/mastercoin-catalog/evil.json".to_string(),
                [0xee; 32],
                10,
                vec![DiscoveryShardKey::GlobalSearch],
                NOW,
                NOW + 3_600,
                1,
            )
            .unwrap();
            let err = reg.register_manifest(evil, &wot, NOW).unwrap_err();
            assert!(
                err.contains("origin is already registered by another merchant"),
                "got: {err}"
            );
        }

        // Fill remaining slots up to DISCOVERY_MAX_MANIFESTS_PER_ORIGIN (8) for Merchant A.
        for idx in 1..DISCOVERY_MAX_MANIFESTS_PER_ORIGIN {
            let m = SignedCatalogManifest::create_signed(
                &merchant_a,
                Network::Mainnet,
                "https://store.example.com".to_string(),
                format!("/.well-known/mastercoin-catalog/shard-{idx}.json"),
                [0x10 + idx as u8; 32],
                25,
                vec![DiscoveryShardKey::GlobalSearch],
                NOW,
                NOW + 3_600,
                1,
            )
            .unwrap();
            reg.register_manifest(m, &wot, NOW).unwrap();
        }
        assert_eq!(reg.len(), DISCOVERY_MAX_MANIFESTS_PER_ORIGIN);

        // Updating an EXISTING active path at capacity (rev 2) MUST still succeed!
        let m_a0_rev2 = SignedCatalogManifest::create_signed(
            &merchant_a,
            Network::Mainnet,
            "https://store.example.com".to_string(),
            "/.well-known/mastercoin-catalog.json".to_string(),
            [0x20; 32],
            120,
            vec![DiscoveryShardKey::GlobalSearch],
            NOW + 5,
            NOW + 3_600,
            2,
        )
        .unwrap();
        reg.register_manifest(m_a0_rev2, &wot, NOW + 5).unwrap();
        assert_eq!(reg.len(), DISCOVERY_MAX_MANIFESTS_PER_ORIGIN);

        // Adding a 9th distinct path on the same origin MUST fail-closed (single-merchant exhaustion blocked).
        let m_overflow = SignedCatalogManifest::create_signed(
            &merchant_a,
            Network::Mainnet,
            "https://store.example.com".to_string(),
            "/.well-known/mastercoin-catalog/overflow.json".to_string(),
            [0x99; 32],
            5,
            vec![DiscoveryShardKey::GlobalSearch],
            NOW + 5,
            NOW + 3_600,
            1,
        )
        .unwrap();
        let err = reg.register_manifest(m_overflow, &wot, NOW + 5).unwrap_err();
        assert!(err.contains("per-origin manifest capacity"), "got: {err}");

        // Hardening-3: active_manifests rejects now_unix == 0 and filters future-published manifests.
        assert!(reg.active_manifests(Network::Mainnet, &wot, 0).is_err());
        let future_manifest = SignedCatalogManifest::create_signed(
            &merchant_b,
            Network::Mainnet,
            "https://future.example.com".to_string(),
            "/.well-known/mastercoin-catalog.json".to_string(),
            [0x55; 32],
            10,
            vec![DiscoveryShardKey::GlobalSearch],
            NOW + 200, // valid at NOW (within 300s skew)
            NOW + 3_600,
            1,
        )
        .unwrap();
        reg.register_manifest(future_manifest, &wot, NOW).unwrap();
        // When queried at NOW - 200, published_at (NOW + 200) > (NOW - 200) + 300 -> filtered out!
        let active_early = reg
            .active_manifests(Network::Mainnet, &wot, NOW - 200)
            .unwrap();
        assert!(
            active_early
                .iter()
                .all(|m| m.origin_endpoint != "https://future.example.com"),
            "future-dated manifest beyond clock skew must be excluded by active_manifests"
        );
    }

    // -----------------------------------------------------------------------
    // Round-2 Regression Test 17 (BLOCKING-6): Earlier Tombstone Not Penalized
    // -----------------------------------------------------------------------
    #[test]
    fn earlier_tombstone_not_penalized_as_censored_tombstone() {
        let seller = sk(115);
        let idx_soldout_rev2 = sk(116);
        let idx_delisted_rev3 = sk(117);
        let idx_censoring_rev1 = sk(118);
        let wot = WotGraph::new();

        let listing = make_listing(
            &seller,
            Network::Regtest,
            "Discontinued Gadget",
            "First sold out then delisted",
            FreebayCategory::Electronics,
            75_000,
            NOW - 200,
            NOW + 3_600,
            4,
        );

        let rev1_active = SignedListingStateUpdate::create_signed(
            &seller,
            listing.listing_id,
            1,
            ListingLifecycleState::Active { remaining_qty: 1 },
            NOW - 100,
        )
        .unwrap();
        let rev2_soldout = SignedListingStateUpdate::create_signed(
            &seller,
            listing.listing_id,
            2,
            ListingLifecycleState::SoldOut {
                settlement_txid: Some([0xcc; 32]),
            },
            NOW - 50,
        )
        .unwrap();
        let rev3_delisted = SignedListingStateUpdate::create_signed(
            &seller,
            listing.listing_id,
            3,
            ListingLifecycleState::Delisted,
            NOW - 10,
        )
        .unwrap();

        let query = DiscoveryQuery {
            network: Network::Regtest,
            keyword: None,
            category: None,
            zip3_region: None,
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 3,
            page_size: 10,
            sort_order: DiscoverySortOrder::LowestPrice,
            created_at_unix: NOW,
        };
        let qdigest = query.query_digest().unwrap();

        let r_soldout = IndexerSearchResponse {
            indexer_pubkey: idx_soldout_rev2.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![IndexerSearchHit {
                listing: listing.clone(),
                latest_state_update: Some(rev2_soldout),
                gtin14_hint: None,
                region_zip3: None,
            }],
        };
        let r_delisted = IndexerSearchResponse {
            indexer_pubkey: idx_delisted_rev3.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![IndexerSearchHit {
                listing: listing.clone(),
                latest_state_update: Some(rev3_delisted),
                gtin14_hint: None,
                region_zip3: None,
            }],
        };
        let r_censoring = IndexerSearchResponse {
            indexer_pubkey: idx_censoring_rev1.compressed_pubkey(),
            query_digest: qdigest,
            hits: vec![IndexerSearchHit {
                listing: listing.clone(),
                latest_state_update: Some(rev1_active),
                gtin14_hint: None,
                region_zip3: None,
            }],
        };

        let mut ledger = IndexerReputationLedger::default();
        let res = ScatterGatherAggregator::merge_and_verify(
            &query,
            &[r_soldout, r_delisted, r_censoring],
            &wot,
            &mut ledger,
            NOW,
        )
        .unwrap();

        assert!(res.hits.is_empty());
        assert_eq!(res.tombstoned_listing_ids, vec![listing.listing_id]);
        // Honest earlier-tombstone indexer MUST NOT be penalized!
        assert_eq!(ledger.strike_count(&idx_soldout_rev2.compressed_pubkey()), 0);
        assert_eq!(ledger.strike_count(&idx_delisted_rev3.compressed_pubkey()), 0);
        // Only the indexer serving stale Active rev 1 is penalized!
        assert_eq!(
            ledger.strike_count(&idx_censoring_rev1.compressed_pubkey()),
            1
        );
        assert_eq!(
            res.penalized_indexers,
            vec![(
                idx_censoring_rev1.compressed_pubkey(),
                IndexerMisbehaviorKind::CensoredTombstone
            )]
        );
    }

    // -----------------------------------------------------------------------
    // Round-2 Regression Test 18: Missing Hints Fail-Closed, All 4 Listing Kinds
    // max_price_atomic, Extended SSRF Vectors, Subjective min_wot_score & Ledger-Full Resilience
    // -----------------------------------------------------------------------
    #[test]
    fn missing_hints_all_four_listing_kinds_ssrf_subjective_wot_and_ledger_full_resilience() {
        // 1. Extended SSRF endpoint vectors rejected fail-closed.
        let extended_ssrf_bad = [
            "https://2130706433",
            "https://0x7f000001",
            "https://0177.0.0.1",
            "https://[::ffff:127.0.0.1]",
            "https://example.com.",
            "https://example.com:",
            "https://foo.123",
            "https://router.home.arpa",
            "https://portal.intranet",
        ];
        for bad in extended_ssrf_bad {
            assert!(
                validate_discovery_endpoint(bad).is_err(),
                "expected SSRF vector '{bad}' to be rejected"
            );
        }

        let seller = sk(120);
        let arbiter = sk(121);
        let adaptor_sk = sk(122);
        let idx_1 = sk(123);
        let idx_2 = sk(124);
        let wot = WotGraph::new();

        // 2. query.gtin14 and query.zip3_region fail-closed when hit hints are None.
        let base_listing = make_listing(
            &seller,
            Network::Regtest,
            "Hint Check Item",
            "Testing missing hints",
            FreebayCategory::Electronics,
            50_000,
            NOW - 50,
            NOW + 3_600,
            1,
        );
        let q_gtin = DiscoveryQuery {
            network: Network::Regtest,
            keyword: None,
            category: None,
            zip3_region: None,
            geohash_prefix: None,
            gtin14: Some(VALID_GTIN14.to_string()),
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 1,
            page_size: 10,
            sort_order: DiscoverySortOrder::LowestPrice,
            created_at_unix: NOW,
        };
        let mut ledger = IndexerReputationLedger::default();
        let res_gtin = ScatterGatherAggregator::merge_and_verify(
            &q_gtin,
            &[IndexerSearchResponse {
                indexer_pubkey: idx_1.compressed_pubkey(),
                query_digest: q_gtin.query_digest().unwrap(),
                hits: vec![IndexerSearchHit {
                    listing: base_listing.clone(),
                    latest_state_update: None,
                    gtin14_hint: None, // missing hint -> fail-closed!
                    region_zip3: None,
                }],
            }],
            &wot,
            &mut ledger,
            NOW,
        )
        .unwrap();
        assert!(res_gtin.hits.is_empty());
        assert_eq!(res_gtin.dropped_count, 1);
        assert!(res_gtin.penalized_indexers.contains(&(
            idx_1.compressed_pubkey(),
            IndexerMisbehaviorKind::QueryFilterViolation
        )));

        let q_zip3 = DiscoveryQuery {
            network: Network::Regtest,
            keyword: None,
            category: None,
            zip3_region: Some(("US".to_string(), "787".to_string())),
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 1,
            page_size: 10,
            sort_order: DiscoverySortOrder::LowestPrice,
            created_at_unix: NOW,
        };
        let res_zip3 = ScatterGatherAggregator::merge_and_verify(
            &q_zip3,
            &[IndexerSearchResponse {
                indexer_pubkey: idx_2.compressed_pubkey(),
                query_digest: q_zip3.query_digest().unwrap(),
                hits: vec![IndexerSearchHit {
                    listing: base_listing.clone(),
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None, // missing hint -> fail-closed!
                }],
            }],
            &wot,
            &mut ledger,
            NOW,
        )
        .unwrap();
        assert!(res_zip3.hits.is_empty());
        assert_eq!(res_zip3.dropped_count, 1);
        assert!(res_zip3.penalized_indexers.contains(&(
            idx_2.compressed_pubkey(),
            IndexerMisbehaviorKind::QueryFilterViolation
        )));

        // 3. max_price_atomic enforced across ALL 4 FreebayListingKind variants.
        let make_kind_listing = |kind: FreebayListingKind, salt: u8| -> SignedFreebayListing {
            let mut l = make_listing(
                &seller,
                Network::Regtest,
                &format!("Variant {salt}"),
                "Testing all 4 listing kinds",
                FreebayCategory::Other,
                1,
                NOW - 50,
                NOW + 3_600,
                salt,
            );
            l.kind = kind;
            l.sign(&seller).unwrap();
            l
        };

        let adv_arbiter = crate::commerce_link::AdvertisedEscrowTerms {
            arbiter_pubkey: arbiter.compressed_pubkey(),
            timeout_blocks: 144,
            arbiter_fee_bps: 100,
        };

        let under_cap = 100_000u64;
        let over_cap = 100_001u64;

        let ok_kinds = vec![
            make_kind_listing(
                FreebayListingKind::BuyItNow {
                    price_atomic: under_cap,
                    quantity_available: 2,
                    optional_arbiter: None,
                    allow_best_offer: false,
                },
                11,
            ),
            make_kind_listing(
                FreebayListingKind::AtomicDigitalDownload {
                    price_atomic: under_cap,
                    adaptor_point_t: adaptor_sk.compressed_pubkey(),
                    ciphertext_sha256: [0x11; 32],
                    plaintext_sha256: [0x22; 32],
                },
                12,
            ),
            make_kind_listing(
                FreebayListingKind::MilestoneCustomService {
                    total_price_atomic: under_cap,
                    tranche_shares_bps: vec![5_000, 5_000],
                    arbiter: adv_arbiter.clone(),
                },
                13,
            ),
            make_kind_listing(
                FreebayListingKind::EnglishAuction {
                    starting_bid_atomic: under_cap,
                    reserve_atomic: Some(under_cap + 10_000),
                    buy_it_now_atomic: Some(under_cap + 50_000),
                    min_increment_bps: 100,
                    ends_at_unix: NOW + 1_800,
                    anti_snipe_window_secs: 300,
                    anti_snipe_extend_secs: 300,
                    optional_arbiter: None,
                },
                14,
            ),
        ];
        let over_kinds = vec![
            make_kind_listing(
                FreebayListingKind::BuyItNow {
                    price_atomic: over_cap,
                    quantity_available: 2,
                    optional_arbiter: None,
                    allow_best_offer: false,
                },
                21,
            ),
            make_kind_listing(
                FreebayListingKind::AtomicDigitalDownload {
                    price_atomic: over_cap,
                    adaptor_point_t: adaptor_sk.compressed_pubkey(),
                    ciphertext_sha256: [0x11; 32],
                    plaintext_sha256: [0x22; 32],
                },
                22,
            ),
            make_kind_listing(
                FreebayListingKind::MilestoneCustomService {
                    total_price_atomic: over_cap,
                    tranche_shares_bps: vec![5_000, 5_000],
                    arbiter: adv_arbiter,
                },
                23,
            ),
            make_kind_listing(
                FreebayListingKind::EnglishAuction {
                    starting_bid_atomic: over_cap,
                    reserve_atomic: Some(over_cap + 10_000),
                    buy_it_now_atomic: Some(over_cap + 50_000),
                    min_increment_bps: 100,
                    ends_at_unix: NOW + 1_800,
                    anti_snipe_window_secs: 300,
                    anti_snipe_extend_secs: 300,
                    optional_arbiter: None,
                },
                24,
            ),
        ];

        let q_price = DiscoveryQuery {
            network: Network::Regtest,
            keyword: None,
            category: None,
            zip3_region: None,
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: Some(under_cap),
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 2,
            page_size: 10,
            sort_order: DiscoverySortOrder::LowestPrice,
            created_at_unix: NOW,
        };
        let q_price_digest = q_price.query_digest().unwrap();
        let idx_ok_kinds = sk(125);
        let idx_over_kinds = sk(126);
        let mut ledger_kinds = IndexerReputationLedger::new(10).unwrap();
        let res_kinds = ScatterGatherAggregator::merge_and_verify(
            &q_price,
            &[
                IndexerSearchResponse {
                    indexer_pubkey: idx_ok_kinds.compressed_pubkey(),
                    query_digest: q_price_digest,
                    hits: ok_kinds
                        .into_iter()
                        .map(|listing| IndexerSearchHit {
                            listing,
                            latest_state_update: None,
                            gtin14_hint: None,
                            region_zip3: None,
                        })
                        .collect(),
                },
                IndexerSearchResponse {
                    indexer_pubkey: idx_over_kinds.compressed_pubkey(),
                    query_digest: q_price_digest,
                    hits: over_kinds
                        .into_iter()
                        .map(|listing| IndexerSearchHit {
                            listing,
                            latest_state_update: None,
                            gtin14_hint: None,
                            region_zip3: None,
                        })
                        .collect(),
                },
            ],
            &wot,
            &mut ledger_kinds,
            NOW,
        )
        .unwrap();
        assert_eq!(res_kinds.hits.len(), 4, "all 4 under-cap listing kinds survive");
        assert_eq!(res_kinds.dropped_count, 4, "all 4 over-cap listing kinds dropped");
        assert_eq!(ledger_kinds.strike_count(&idx_ok_kinds.compressed_pubkey()), 0);
        assert_eq!(ledger_kinds.strike_count(&idx_over_kinds.compressed_pubkey()), 4);

        // 4. Hardening-4: Subjective buyer-local `min_wot_score` drops low-WoT listings WITHOUT
        //    penalizing the honest remote indexer.
        let idx_subj = sk(127);
        let q_wot = DiscoveryQuery {
            network: Network::Regtest,
            keyword: None,
            category: None,
            zip3_region: None,
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 50,
            fanout: 1,
            page_size: 10,
            sort_order: DiscoverySortOrder::WoTTrustThenPrice,
            created_at_unix: NOW,
        };
        let mut ledger_subj = IndexerReputationLedger::default();
        let res_subj = ScatterGatherAggregator::merge_and_verify(
            &q_wot,
            &[IndexerSearchResponse {
                indexer_pubkey: idx_subj.compressed_pubkey(),
                query_digest: q_wot.query_digest().unwrap(),
                hits: vec![IndexerSearchHit {
                    listing: base_listing.clone(),
                    latest_state_update: None,
                    gtin14_hint: None,
                    region_zip3: None,
                }],
            }],
            &wot,
            &mut ledger_subj,
            NOW,
        )
        .unwrap();
        assert!(res_subj.hits.is_empty());
        assert_eq!(res_subj.dropped_count, 1);
        assert!(
            res_subj.penalized_indexers.is_empty(),
            "subjective min_wot_score drop must NOT strike remote indexer"
        );
        assert_eq!(ledger_subj.strike_count(&idx_subj.compressed_pubkey()), 0);

        // 5. Hardening-1: Full IndexerReputationLedger (DISCOVERY_MAX_RELAYS) must NOT abort
        //    merge_and_verify when a new unknown bad indexer misbehaves.
        let mut full_ledger = IndexerReputationLedger::default();
        let mut x_ctr: u32 = 1;
        while full_ledger.len() < DISCOVERY_MAX_RELAYS {
            let mut pk = [0u8; 33];
            pk[0] = 0x02;
            pk[1] = 0x5a;
            pk[29..33].copy_from_slice(&x_ctr.to_be_bytes());
            x_ctr += 1;
            if validate_compressed_pubkey(&pk).is_ok() {
                full_ledger
                    .record_misbehavior(pk, IndexerMisbehaviorKind::WrongQueryDigest)
                    .unwrap();
                if full_ledger.len() < DISCOVERY_MAX_RELAYS {
                    pk[0] = 0x03;
                    full_ledger
                        .record_misbehavior(pk, IndexerMisbehaviorKind::WrongQueryDigest)
                        .unwrap();
                }
            }
        }
        assert_eq!(full_ledger.len(), DISCOVERY_MAX_RELAYS);

        let idx_honest_full = sk(128);
        let idx_extra_bad = sk(129);
        let q_full = DiscoveryQuery {
            network: Network::Regtest,
            keyword: None,
            category: None,
            zip3_region: None,
            geohash_prefix: None,
            gtin14: None,
            max_price_atomic: None,
            exclude_revoked_sellers: true,
            min_wot_score: 0,
            fanout: 2,
            page_size: 10,
            sort_order: DiscoverySortOrder::LowestPrice,
            created_at_unix: NOW,
        };
        let q_full_digest = q_full.query_digest().unwrap();
        let mut forged = base_listing.clone();
        forged.title = "Tampered When Ledger Full".to_string();

        let res_full = ScatterGatherAggregator::merge_and_verify(
            &q_full,
            &[
                IndexerSearchResponse {
                    indexer_pubkey: idx_honest_full.compressed_pubkey(),
                    query_digest: q_full_digest,
                    hits: vec![IndexerSearchHit {
                        listing: base_listing,
                        latest_state_update: None,
                        gtin14_hint: None,
                        region_zip3: None,
                    }],
                },
                IndexerSearchResponse {
                    indexer_pubkey: idx_extra_bad.compressed_pubkey(),
                    query_digest: q_full_digest,
                    hits: vec![IndexerSearchHit {
                        listing: forged,
                        latest_state_update: None,
                        gtin14_hint: None,
                        region_zip3: None,
                    }],
                },
            ],
            &wot,
            &mut full_ledger,
            NOW,
        )
        .expect("merge_and_verify must stay resilient when reputation ledger is full");
        assert_eq!(res_full.hits.len(), 1, "honest listing must still survive");
        assert_eq!(res_full.dropped_count, 1, "forged hit must still be dropped");
        assert!(res_full.penalized_indexers.contains(&(
            idx_extra_bad.compressed_pubkey(),
            IndexerMisbehaviorKind::InvalidListingSignature
        )));
    }
}

