//! Universal Shopping Protocol (`universal_shopping.rs`) — `std`-only, zero external deps.
//!
//! Built directly on Mastercoin Core's existing wallet-level commerce primitives
//! (`commerce_link`, `privacy`, `receipt_merkle`, `record_contract`, `wot`) with
//! zero L1 consensus changes and zero third-party `crates.io` dependencies.
//!
//! Four Universal Shopping Pillars:
//! 1. **Canonical Product / SKU Graph & Ad-Free Neutral Comparison Index**
//!    - GS1 Mod-10 validated GTIN-14 (accepting 8/12/13/14 digits), ISBN-13 Mod-10
//!      (`978`/`979`), normalized MPN (`brand + part_number`), and 32-byte `SpecDigest`.
//!    - Unifies shipped offers, brick-and-mortar `LocalPickup` (geohash), and
//!      `InstantDigital` offers into a single deterministic, ad-free comparison index
//!      filtered by local `WotGraph` trust and active unencumbered `PropertyVault` provenance.
//! 2. **Universal Multi-Seller Cart & Atomic Split Checkout Plan**
//!    - Multi-seller, multi-item checkout planning across Direct Zero-Fee, 2-of-3 Protected
//!      Escrow, Local Pickup QR, and Atomic Digital lanes with strict Omni `MAX_INT_8_BYTES`
//!      (`i64::MAX`) checked arithmetic, fail-closed provenance verification, deterministic
//!      `cart_commitment`, and automatic 45-minute undo-hold recommendation.
//! 3. **Agentic Shopping Mandates (Prompt-Injection-Resistant Delegated Buying)**
//!    - Owner-signed spending mandates with per-order & cumulative caps, category/SKU
//!      allowlists, forced escrow / WoT-trusted direct / blind-shipping / undo-window rules,
//!      single-use nonces, 1-tap owner revocation, and atomic all-or-nothing validation.
//! 4. **Privacy-Preserving Blind Carrier Shipping Labels & 1-Tap Circular Resale**
//!    - Buyer encrypts destination directly to the carrier's public key using
//!      `privacy::encrypt_commerce_memo`; merchant verifies the carrier-signed label
//!      without ever learning buyer PII and cannot decrypt the destination.
//!    - Resellers prove authentic prior purchase via RFC 9162 `SelectiveReceiptProof`
//!      (verified against caller-pinned receipt signers and `OrderedTrustManifest`) plus
//!      active unencumbered `PropertyVault` control without revealing original purchase price
//!      or sibling wallet receipts.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::hash::sha256;

use crate::commerce_link::CommercePaymentLink;
use crate::privacy::{
    decrypt_commerce_memo, encrypt_commerce_memo, PrivateCommerceEnvelope, MAX_COMMERCE_MEMO_BYTES,
};
use crate::receipt_merkle::{
    verify_offline_receipt_proof, OrderedTrustManifest, SelectiveReceiptProof,
};
use crate::record_contract::{PropertyVault, VaultStatus};
use crate::wot::{TrustVerdict, WotGraph, WotRole};

// ---------------------------------------------------------------------------
// Constants, Bounds & Domain Tags
// ---------------------------------------------------------------------------

/// Protocol version bound into every Universal Shopping signature and commitment.
pub const UNIVERSAL_SHOPPING_VERSION: u8 = 1;

/// Strict Omni Layer `MAX_INT_8_BYTES` ceiling (`i64::MAX as u64`).
pub const MAX_OMNI_ATOMIC_AMOUNT: u64 = i64::MAX as u64;

/// Maximum canonical product cards indexed in a single `UniversalProductIndex`.
pub const MAX_UNIVERSAL_SKU_INDEX: usize = 4_096;

/// Maximum verified offers indexed per canonical SKU.
pub const MAX_OFFERS_PER_SKU: usize = 256;

/// Maximum verified offers indexed per seller on any single canonical SKU.
pub const MAX_OFFERS_PER_SELLER_PER_SKU: usize = 4;

/// Maximum line items in a single `UniversalCart`.
pub const MAX_CART_LINES: usize = 32;

/// Maximum active/historical mandates tracked by an `AgentMandateLedger`.
pub const MAX_AGENT_MANDATES: usize = 512;

/// Maximum single-use nonces tracked per mandate.
pub const MAX_MANDATE_USED_NONCES: usize = 4_096;

/// Maximum category allowlist entries on a single `AgentShoppingMandate`.
pub const MAX_MANDATE_ALLOWED_CATEGORIES: usize = 32;

/// Maximum SKU allowlist entries on a single `AgentShoppingMandate`.
pub const MAX_MANDATE_ALLOWED_SKUS: usize = 64;

/// Hard cap on optional buyer-protection fee in basis points (20% = 2,000 bps).
pub const MAX_PROTECTION_FEE_BPS: u16 = 2_000;

/// Maximum offer quote TTL in seconds (90 days).
pub const MAX_OFFER_TTL_SECS: u64 = 90 * 86_400;

/// Maximum agent shopping mandate TTL in seconds (365 days).
pub const MAX_MANDATE_TTL_SECS: u64 = 365 * 86_400;

/// Maximum tolerated forward clock skew in seconds (5 minutes).
pub const MAX_SHOPPING_CLOCK_SKEW_SECS: u64 = 300;

/// Default recommended undo hold window (45 minutes).
pub const DEFAULT_UNDO_HOLD_SECS: u32 = 2_700;

/// Maximum undo hold window (7 days).
pub const MAX_UNDO_HOLD_SECS: u32 = 7 * 86_400;

/// Maximum length of a `BlindDestinationPayload` text field in UTF-8 bytes.
pub const MAX_BLIND_LABEL_FIELD_LEN: usize = 256;

/// Null-terminated domain separation tags for all Universal Shopping commitments & signatures.
pub const UNIVERSAL_SKU_DOMAIN: &[u8] = b"Mastercoin/UniversalSku/v1\0";
pub const UNIVERSAL_OFFER_DOMAIN: &[u8] = b"Mastercoin/UniversalOffer/v1\0";
pub const UNIVERSAL_CART_DOMAIN: &[u8] = b"Mastercoin/UniversalCart/v1\0";
pub const AGENT_SHOPPING_MANDATE_DOMAIN: &[u8] = b"Mastercoin/AgentShoppingMandate/v1\0";
pub const AGENT_PURCHASE_ORDER_DOMAIN: &[u8] = b"Mastercoin/AgentPurchaseOrder/v1\0";
pub const AGENT_MANDATE_REVOKE_DOMAIN: &[u8] = b"Mastercoin/AgentMandateRevoke/v1\0";
pub const BLIND_SHIPPING_LABEL_DOMAIN: &[u8] = b"Mastercoin/BlindShippingLabel/v1\0";
pub const CIRCULAR_RESALE_DOMAIN: &[u8] = b"Mastercoin/CircularResale/v1\0";
pub const PURCHASE_PROVENANCE_MEMO_DOMAIN: &[u8] = b"Mastercoin/PurchaseProvenanceMemo/v1\0";

const UNIVERSAL_OFFER_ID_DOMAIN: &[u8] = b"Mastercoin/UniversalOfferId/v1\0";
const AGENT_MANDATE_ID_DOMAIN: &[u8] = b"Mastercoin/AgentMandateId/v1\0";
const BLIND_ENVELOPE_DIGEST_DOMAIN: &[u8] = b"Mastercoin/BlindShippingEnvelope/v1\0";
const CIRCULAR_RECEIPT_COMMIT_DOMAIN: &[u8] = b"Mastercoin/CircularReceiptCommit/v1\0";
const BLIND_DEST_MAGIC: &[u8; 4] = b"MBD1";

// ---------------------------------------------------------------------------
// Internal Encoding, Validation & Zeroization Helpers
// ---------------------------------------------------------------------------

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[inline]
fn push_lp_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

#[inline]
fn push_lp_str(buf: &mut Vec<u8>, s: &str) {
    push_lp_bytes(buf, s.as_bytes());
}

#[inline]
fn push_opt_str(buf: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            buf.push(0x01);
            push_lp_str(buf, s);
        }
        None => buf.push(0x00),
    }
}

#[inline]
fn push_opt_pk33(buf: &mut Vec<u8>, opt: Option<&[u8; 33]>) {
    match opt {
        Some(pk) => {
            buf.push(0x01);
            buf.extend_from_slice(pk);
        }
        None => buf.push(0x00),
    }
}

#[inline]
fn read_lp_bytes<'a>(
    data: &'a [u8],
    cursor: &mut usize,
    max_len: usize,
) -> Result<&'a [u8], String> {
    if data.len().saturating_sub(*cursor) < 4 {
        return Err("truncated length prefix in binary payload".to_string());
    }
    let len = u32::from_be_bytes([
        data[*cursor],
        data[*cursor + 1],
        data[*cursor + 2],
        data[*cursor + 3],
    ]) as usize;
    *cursor += 4;
    if len > max_len || data.len().saturating_sub(*cursor) < len {
        return Err("invalid or truncated length-prefixed field".to_string());
    }
    let slice = &data[*cursor..*cursor + len];
    *cursor += len;
    Ok(slice)
}

fn read_lp_str(data: &[u8], cursor: &mut usize, max_len: usize) -> Result<String, String> {
    let raw = read_lp_bytes(data, cursor, max_len)?;
    std::str::from_utf8(raw)
        .map(|s| s.to_string())
        .map_err(|_| "invalid UTF-8 in binary payload".to_string())
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_printable_text(
    field: &str,
    s: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), String> {
    if s.len() < min_len || s.len() > max_len || s.trim().is_empty() || has_control_chars(s) {
        return Err(format!(
            "{field} must be {min_len}..={max_len} non-blank printable bytes without control chars"
        ));
    }
    Ok(())
}

fn validate_printable_ascii(
    field: &str,
    s: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), String> {
    if s.len() < min_len
        || s.len() > max_len
        || s.trim().is_empty()
        || !s.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(format!(
            "{field} must be {min_len}..={max_len} printable ASCII bytes"
        ));
    }
    Ok(())
}

fn validate_category_slug(field: &str, s: &str) -> Result<(), String> {
    if s.is_empty()
        || s.len() > 64
        || !s
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(format!(
            "{field} must be 1..=64 lowercase [a-z0-9_-] characters"
        ));
    }
    Ok(())
}

fn validate_token_ascii(
    field: &str,
    s: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), String> {
    if s.len() < min_len
        || s.len() > max_len
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(format!(
            "{field} must be {min_len}..={max_len} ASCII token chars [A-Za-z0-9._:-]"
        ));
    }
    Ok(())
}

fn is_geohash_base32_byte(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9' | b'b'..=b'h' | b'j' | b'k' | b'm' | b'n' | b'p'..=b'z'
    )
}

fn validate_geohash(field: &str, s: &str, min_len: usize, max_len: usize) -> Result<(), String> {
    if s.len() < min_len
        || s.len() > max_len
        || !s.bytes().all(is_geohash_base32_byte)
    {
        return Err(format!(
            "{field} must be {min_len}..={max_len} lowercase base32 geohash chars (0-9b-hjkmnp-z)"
        ));
    }
    Ok(())
}

fn validate_non_zero_32(field: &str, id: &[u8; 32]) -> Result<(), String> {
    if *id == [0u8; 32] {
        return Err(format!("{field} must be non-zero"));
    }
    Ok(())
}

fn validate_network_name(field: &str, network: &str) -> Result<(), String> {
    if !matches!(network, "mainnet" | "signet" | "regtest") {
        return Err(format!(
            "unsupported {field} '{network}' (expected mainnet, signet, or regtest)"
        ));
    }
    Ok(())
}

fn validate_gs1_gtin(raw: &str) -> Result<String, String> {
    if !matches!(raw.len(), 8 | 12 | 13 | 14) {
        return Err(format!(
            "GTIN length {} invalid (expected 8, 12, 13, or 14 ASCII digits)",
            raw.len()
        ));
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("GTIN must contain ASCII digits only".to_string());
    }
    if raw.bytes().all(|b| b == b'0') {
        return Err("GTIN must not be all zeros".to_string());
    }
    let padded = format!("{:0>14}", raw);
    let bytes = padded.as_bytes();
    let mut sum: u32 = 0;
    for (i, &b) in bytes[..13].iter().enumerate() {
        let d = (b - b'0') as u32;
        let weight = if i % 2 == 0 { 3 } else { 1 };
        sum += d * weight;
    }
    let expected_check = ((10 - (sum % 10)) % 10) as u8;
    let actual_check = bytes[13] - b'0';
    if actual_check != expected_check {
        return Err(format!(
            "GTIN check digit mismatch (expected {expected_check}, got {actual_check})"
        ));
    }
    Ok(padded)
}

fn validate_isbn13(raw: &str) -> Result<String, String> {
    if raw.len() != 13 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("ISBN-13 must be exactly 13 ASCII digits".to_string());
    }
    if !(raw.starts_with("978") || raw.starts_with("979")) {
        return Err("ISBN-13 must start with 978 or 979".to_string());
    }
    let bytes = raw.as_bytes();
    let mut sum: u32 = 0;
    for (i, &b) in bytes[..12].iter().enumerate() {
        let d = (b - b'0') as u32;
        let weight = if i % 2 == 0 { 1 } else { 3 };
        sum += d * weight;
    }
    let expected_check = ((10 - (sum % 10)) % 10) as u8;
    let actual_check = bytes[12] - b'0';
    if actual_check != expected_check {
        return Err(format!(
            "ISBN-13 check digit mismatch (expected {expected_check}, got {actual_check})"
        ));
    }
    Ok(raw.to_string())
}

// ===========================================================================
// Pillar 1 — Canonical Product / SKU Graph & Ad-Free Neutral Comparison Index
// ===========================================================================

/// Globally interoperable canonical product identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum CanonicalProductCode {
    /// Canonical 14-digit GS1 GTIN (validated Mod-10 check digit; accepts 8/12/13/14 digits on input).
    Gtin14(String),
    /// Validated 13-digit ISBN-13 (`978` or `979` prefix + Mod-10 check digit).
    Isbn13(String),
    /// Manufacturer Part Number with trimmed uppercase ASCII `brand` and `part_number` (`1..=64` each).
    Mpn { brand: String, part_number: String },
    /// Non-zero 32-byte specification digest for bespoke, handmade, or digital products.
    SpecDigest([u8; 32]),
}

impl CanonicalProductCode {
    /// Validate and canonicalize an 8-, 12-, 13-, or 14-digit GS1 GTIN into canonical 14 digits.
    pub fn gtin14(raw: &str) -> Result<Self, String> {
        Ok(Self::Gtin14(validate_gs1_gtin(raw)?))
    }

    /// Validate a 13-digit ISBN-13 (`978`/`979` prefix + GS1/ISBN-13 Mod-10 check digit).
    pub fn isbn13(raw: &str) -> Result<Self, String> {
        Ok(Self::Isbn13(validate_isbn13(raw)?))
    }

    /// Normalize and validate an MPN (`brand` and `part_number` trimmed, uppercased, `1..=64` printable ASCII).
    pub fn mpn(brand: &str, part_number: &str) -> Result<Self, String> {
        let b = brand.trim().to_ascii_uppercase();
        let p = part_number.trim().to_ascii_uppercase();
        validate_printable_ascii("mpn.brand", &b, 1, 64)?;
        validate_printable_ascii("mpn.part_number", &p, 1, 64)?;
        Ok(Self::Mpn {
            brand: b,
            part_number: p,
        })
    }

    /// Validate a non-zero 32-byte specification digest.
    pub fn spec_digest(digest: [u8; 32]) -> Result<Self, String> {
        validate_non_zero_32("spec_digest", &digest)?;
        Ok(Self::SpecDigest(digest))
    }

    /// Normalize and validate an arbitrary `CanonicalProductCode` value into canonical form.
    pub fn normalize(&self) -> Result<Self, String> {
        match self {
            Self::Gtin14(s) => Self::gtin14(s),
            Self::Isbn13(s) => Self::isbn13(s),
            Self::Mpn { brand, part_number } => Self::mpn(brand, part_number),
            Self::SpecDigest(d) => Self::spec_digest(*d),
        }
    }

    /// Strictly validate that `self` is already in exact canonical form.
    pub fn verify_canonical(&self) -> Result<(), String> {
        let normalized = self.normalize()?;
        if &normalized != self {
            return Err("CanonicalProductCode is not in canonical normalized form".to_string());
        }
        Ok(())
    }

    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        match self {
            Self::Gtin14(s) => {
                buf.push(1);
                push_lp_str(buf, s);
            }
            Self::Isbn13(s) => {
                buf.push(2);
                push_lp_str(buf, s);
            }
            Self::Mpn { brand, part_number } => {
                buf.push(3);
                push_lp_str(buf, brand);
                push_lp_str(buf, part_number);
            }
            Self::SpecDigest(d) => {
                buf.push(4);
                buf.extend_from_slice(d);
            }
        }
    }
}

/// Deterministic canonical SKU identifier derived from `(CanonicalProductCode, category, spec_hash)`.
pub fn compute_canonical_sku_id(
    code: &CanonicalProductCode,
    category: &str,
    spec_hash: &[u8; 32],
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(160);
    pre.extend_from_slice(UNIVERSAL_SKU_DOMAIN);
    pre.push(UNIVERSAL_SHOPPING_VERSION);
    code.encode_canonical(&mut pre);
    push_lp_str(&mut pre, category);
    pre.extend_from_slice(spec_hash);
    sha256(&pre)
}

/// Canonical product card anchoring multi-seller neutral comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalProductCard {
    pub canonical_sku_id: [u8; 32],
    pub code: CanonicalProductCode,
    pub title: String,
    pub category: String,
    pub spec_hash: [u8; 32],
}

impl CanonicalProductCard {
    /// Construct and canonicalize a `CanonicalProductCard`, computing its deterministic `canonical_sku_id`.
    pub fn new(
        code: CanonicalProductCode,
        title: String,
        category: String,
        spec_hash: [u8; 32],
    ) -> Result<Self, String> {
        let canonical_code = code.normalize()?;
        validate_printable_text("title", &title, 1, 160)?;
        validate_category_slug("category", &category)?;
        let canonical_sku_id = compute_canonical_sku_id(&canonical_code, &category, &spec_hash);
        validate_non_zero_32("canonical_sku_id", &canonical_sku_id)?;
        Ok(Self {
            canonical_sku_id,
            code: canonical_code,
            title,
            category,
            spec_hash,
        })
    }

    /// Verify all field bounds, canonical product code normalization, and deterministic `canonical_sku_id`.
    pub fn verify(&self) -> Result<(), String> {
        self.code.verify_canonical()?;
        validate_printable_text("title", &self.title, 1, 160)?;
        validate_category_slug("category", &self.category)?;
        validate_non_zero_32("canonical_sku_id", &self.canonical_sku_id)?;
        let expected = compute_canonical_sku_id(&self.code, &self.category, &self.spec_hash);
        if self.canonical_sku_id != expected {
            return Err("canonical_sku_id does not match (code, category, spec_hash)".to_string());
        }
        Ok(())
    }
}

/// Physical or digital item condition tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum OfferCondition {
    New = 1,
    OpenBox = 2,
    Refurbished = 3,
    UsedLikeNew = 4,
    UsedGood = 5,
    Digital = 6,
}

/// Coarse fulfillment mode classification bound into [`CartSellerPayoutLeg`] and [`UniversalCartPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum FulfillmentKind {
    Shipped = 1,
    LocalPickup = 2,
    InstantDigital = 3,
}

/// Unified fulfillment mode merging shipped, local brick-and-mortar pickup, and instant digital delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FulfillmentOption {
    Shipped {
        carrier_code: String,
        service_level: String,
        shipping_atomic: u64,
        eta_min_hours: u32,
        eta_max_hours: u32,
        ships_from_region: String,
        supports_blind_label: bool,
        carrier_oracle_pubkey: Option<[u8; 33]>,
    },
    LocalPickup {
        geohash_prefix: String,
        pickup_radius_km: u16,
        ready_within_mins: u32,
        pickup_label: String,
    },
    InstantDigital {
        delivery_mode: String,
    },
}

impl FulfillmentOption {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Shipped {
                carrier_code,
                service_level,
                shipping_atomic,
                eta_min_hours,
                eta_max_hours,
                ships_from_region,
                supports_blind_label: _,
                carrier_oracle_pubkey,
            } => {
                validate_token_ascii("carrier_code", carrier_code, 1, 32)?;
                validate_printable_text("service_level", service_level, 1, 64)?;
                if *shipping_atomic > MAX_OMNI_ATOMIC_AMOUNT {
                    return Err("shipping_atomic exceeds MAX_OMNI_ATOMIC_AMOUNT".to_string());
                }
                if *eta_max_hours == 0 || *eta_min_hours > *eta_max_hours {
                    return Err(
                        "shipped fulfillment requires eta_min_hours <= eta_max_hours and eta_max_hours > 0"
                            .to_string(),
                    );
                }
                validate_token_ascii("ships_from_region", ships_from_region, 1, 32)?;
                if let Some(pk) = carrier_oracle_pubkey {
                    validate_compressed_pubkey(pk)
                        .map_err(|e| format!("invalid carrier_oracle_pubkey: {e}"))?;
                }
                Ok(())
            }
            Self::LocalPickup {
                geohash_prefix,
                pickup_radius_km: _,
                ready_within_mins,
                pickup_label,
            } => {
                validate_geohash("geohash_prefix", geohash_prefix, 3, 12)?;
                if *ready_within_mins == 0 {
                    return Err("ready_within_mins must be > 0".to_string());
                }
                validate_printable_text("pickup_label", pickup_label, 1, 128)?;
                Ok(())
            }
            Self::InstantDigital { delivery_mode } => {
                validate_printable_text("delivery_mode", delivery_mode, 1, 64)
            }
        }
    }

    pub fn kind(&self) -> FulfillmentKind {
        match self {
            Self::Shipped { .. } => FulfillmentKind::Shipped,
            Self::LocalPickup { .. } => FulfillmentKind::LocalPickup,
            Self::InstantDigital { .. } => FulfillmentKind::InstantDigital,
        }
    }

    pub fn effective_eta_hours(&self) -> u32 {
        match self {
            Self::Shipped { eta_max_hours, .. } => *eta_max_hours,
            Self::LocalPickup {
                ready_within_mins, ..
            } => ready_within_mins.div_ceil(60),
            Self::InstantDigital { .. } => 0,
        }
    }

    pub fn shipping_atomic(&self) -> u64 {
        match self {
            Self::Shipped {
                shipping_atomic, ..
            } => *shipping_atomic,
            Self::LocalPickup { .. } | Self::InstantDigital { .. } => 0,
        }
    }

    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        match self {
            Self::Shipped {
                carrier_code,
                service_level,
                shipping_atomic,
                eta_min_hours,
                eta_max_hours,
                ships_from_region,
                supports_blind_label,
                carrier_oracle_pubkey,
            } => {
                buf.push(1);
                push_lp_str(buf, carrier_code);
                push_lp_str(buf, service_level);
                buf.extend_from_slice(&shipping_atomic.to_be_bytes());
                buf.extend_from_slice(&eta_min_hours.to_be_bytes());
                buf.extend_from_slice(&eta_max_hours.to_be_bytes());
                push_lp_str(buf, ships_from_region);
                buf.push(u8::from(*supports_blind_label));
                push_opt_pk33(buf, carrier_oracle_pubkey.as_ref());
            }
            Self::LocalPickup {
                geohash_prefix,
                pickup_radius_km,
                ready_within_mins,
                pickup_label,
            } => {
                buf.push(2);
                push_lp_str(buf, geohash_prefix);
                buf.extend_from_slice(&pickup_radius_km.to_be_bytes());
                buf.extend_from_slice(&ready_within_mins.to_be_bytes());
                push_lp_str(buf, pickup_label);
            }
            Self::InstantDigital { delivery_mode } => {
                buf.push(3);
                push_lp_str(buf, delivery_mode);
            }
        }
    }
}

/// Seller-signed, self-authenticating universal product offer bound to a `CommercePaymentLink`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniversalOfferQuote {
    pub version: u8,
    pub offer_id: [u8; 32],
    pub canonical_sku_id: [u8; 32],
    pub category: String,
    pub seller_pubkey: [u8; 33],
    pub property_id: u32,
    pub settle_asset: String,
    pub unit_price_atomic: u64,
    pub available_qty: u32,
    pub condition: OfferCondition,
    pub fulfillment: FulfillmentOption,
    pub protection_fee_bps: u16,
    pub return_window_days: u16,
    pub payment_link: CommercePaymentLink,
    pub provenance_vault_id: Option<String>,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub seller_signature: Vec<u8>,
}

impl UniversalOfferQuote {
    /// Deterministically derive a non-zero `offer_id` from `(canonical_sku_id, seller_pubkey, nonce)`.
    pub fn derive_offer_id(
        canonical_sku_id: &[u8; 32],
        seller_pubkey: &[u8; 33],
        nonce: &[u8; 32],
    ) -> [u8; 32] {
        let mut pre = Vec::with_capacity(UNIVERSAL_OFFER_ID_DOMAIN.len() + 32 + 33 + 32);
        pre.extend_from_slice(UNIVERSAL_OFFER_ID_DOMAIN);
        pre.extend_from_slice(canonical_sku_id);
        pre.extend_from_slice(seller_pubkey);
        pre.extend_from_slice(nonce);
        sha256(&pre)
    }

    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != UNIVERSAL_SHOPPING_VERSION {
            return Err(format!(
                "unsupported UniversalOfferQuote version {}",
                self.version
            ));
        }
        validate_non_zero_32("offer_id", &self.offer_id)?;
        validate_non_zero_32("canonical_sku_id", &self.canonical_sku_id)?;
        validate_category_slug("category", &self.category)?;
        validate_compressed_pubkey(&self.seller_pubkey)
            .map_err(|e| format!("invalid seller_pubkey: {e}"))?;
        if self.property_id == 0 {
            return Err("property_id must be > 0".to_string());
        }
        validate_token_ascii("settle_asset", &self.settle_asset, 1, 32)?;
        if self.unit_price_atomic == 0 || self.unit_price_atomic > MAX_OMNI_ATOMIC_AMOUNT {
            return Err("unit_price_atomic must be in 1..=MAX_OMNI_ATOMIC_AMOUNT".to_string());
        }
        if self.available_qty == 0 {
            return Err("available_qty must be > 0".to_string());
        }
        self.fulfillment.validate()?;
        if self.protection_fee_bps > MAX_PROTECTION_FEE_BPS {
            return Err(format!(
                "protection_fee_bps {} exceeds MAX_PROTECTION_FEE_BPS ({MAX_PROTECTION_FEE_BPS})",
                self.protection_fee_bps
            ));
        }
        if let Some(ref vid) = self.provenance_vault_id {
            validate_printable_text("provenance_vault_id", vid, 1, 128)?;
        }
        if self.issued_at_unix == 0 {
            return Err("issued_at_unix must be > 0".to_string());
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err("expires_at_unix must be strictly greater than issued_at_unix".to_string());
        }
        if self.expires_at_unix - self.issued_at_unix > MAX_OFFER_TTL_SECS {
            return Err(format!(
                "offer TTL exceeds MAX_OFFER_TTL_SECS ({MAX_OFFER_TTL_SECS})"
            ));
        }

        // Payment link structural & cross-field binding checks.
        self.payment_link.validate_fields()?;
        if self.payment_link.seller_pubkey != self.seller_pubkey {
            return Err("payment_link.seller_pubkey does not match offer seller_pubkey".to_string());
        }
        if self.payment_link.settle_asset != self.settle_asset {
            return Err("payment_link.settle_asset does not match offer settle_asset".to_string());
        }
        if self.payment_link.amount_atomic != u128::from(self.unit_price_atomic) {
            return Err(
                "payment_link.amount_atomic does not match offer unit_price_atomic".to_string(),
            );
        }
        if self.payment_link.expires_at_unix < self.expires_at_unix {
            return Err(
                "payment_link.expires_at_unix must be >= offer expires_at_unix".to_string(),
            );
        }
        if let Some(ref terms) = self.payment_link.escrow_terms {
            if terms.arbiter_fee_bps != self.protection_fee_bps {
                return Err(format!(
                    "payment_link.escrow_terms.arbiter_fee_bps ({}) does not match offer protection_fee_bps ({})",
                    terms.arbiter_fee_bps, self.protection_fee_bps
                ));
            }
        }
        Ok(())
    }

    /// Canonical injective domain-separated digest covering all fields except `seller_signature`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(512);
        pre.extend_from_slice(UNIVERSAL_OFFER_DOMAIN);
        pre.push(self.version);
        pre.extend_from_slice(&self.offer_id);
        pre.extend_from_slice(&self.canonical_sku_id);
        push_lp_str(&mut pre, &self.category);
        pre.extend_from_slice(&self.seller_pubkey);
        pre.extend_from_slice(&self.property_id.to_be_bytes());
        push_lp_str(&mut pre, &self.settle_asset);
        pre.extend_from_slice(&self.unit_price_atomic.to_be_bytes());
        pre.extend_from_slice(&self.available_qty.to_be_bytes());
        pre.push(self.condition as u8);
        self.fulfillment.encode_canonical(&mut pre);
        pre.extend_from_slice(&self.protection_fee_bps.to_be_bytes());
        pre.extend_from_slice(&self.return_window_days.to_be_bytes());
        pre.extend_from_slice(&self.payment_link.signing_digest());
        push_lp_bytes(&mut pre, &self.payment_link.signature);
        push_opt_str(&mut pre, self.provenance_vault_id.as_deref());
        pre.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        pre.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        sha256(&pre)
    }

    /// Sign this offer with `seller_sk`. On any validation or signing error, `self` is unchanged.
    pub fn sign(&mut self, seller_sk: &SecretKey) -> Result<(), String> {
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("seller_sk does not match offer seller_pubkey".to_string());
        }
        self.validate_fields()?;
        self.payment_link
            .verify_at(self.issued_at_unix)
            .map_err(|e| format!("offer payment_link verification failed: {e}"))?;
        let digest = self.signing_digest();
        let sig = seller_sk.sign_ecdsa_der(&digest);
        let ok = verify_ecdsa_der(&self.seller_pubkey, &digest, &sig)
            .map_err(|e| format!("internal self-verify failed: {e}"))?;
        if !ok {
            return Err("internal self-verify failed for UniversalOfferQuote".to_string());
        }
        self.seller_signature = sig;
        Ok(())
    }

    /// Verify field invariants, TTL/clock bounds, payment-link signature/binding, and seller ECDSA signature.
    pub fn verify(&self, now_unix: u64) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        self.validate_fields()?;
        if self.issued_at_unix > now_unix.saturating_add(MAX_SHOPPING_CLOCK_SKEW_SECS) {
            return Err(format!(
                "offer issued_at_unix ({}) exceeds clock skew window at now_unix ({now_unix})",
                self.issued_at_unix
            ));
        }
        if now_unix > self.expires_at_unix {
            return Err(format!(
                "offer expired (now_unix={now_unix} > expires_at_unix={})",
                self.expires_at_unix
            ));
        }
        self.payment_link
            .verify_at(now_unix)
            .map_err(|e| format!("offer payment_link verification failed: {e}"))?;
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.seller_pubkey, &digest, &self.seller_signature)
            .map_err(|e| format!("offer ECDSA verification error: {e}"))?;
        if !ok {
            return Err("offer ECDSA signature invalid".to_string());
        }
        Ok(())
    }

    /// Compute exact checked `(subtotal_atomic, shipping_atomic, protection_fee_atomic)` for `quantity`,
    /// enforcing that the total stays within `1..=MAX_OMNI_ATOMIC_AMOUNT` with ceiling rounding for
    /// non-zero `protection_fee_bps`.
    pub fn landed_total_atomic(
        &self,
        quantity: u32,
        include_protection: bool,
    ) -> Result<(u64, u64, u64), String> {
        if quantity == 0 || quantity > self.available_qty {
            return Err(format!(
                "requested quantity {quantity} outside available 1..={}",
                self.available_qty
            ));
        }
        let subtotal_u128 = u128::from(self.unit_price_atomic)
            .checked_mul(u128::from(quantity))
            .ok_or_else(|| "subtotal overflow".to_string())?;
        if subtotal_u128 == 0 || subtotal_u128 > u128::from(MAX_OMNI_ATOMIC_AMOUNT) {
            return Err("subtotal exceeds MAX_OMNI_ATOMIC_AMOUNT".to_string());
        }
        let subtotal = subtotal_u128 as u64;

        let shipping = self.fulfillment.shipping_atomic();
        if shipping > MAX_OMNI_ATOMIC_AMOUNT {
            return Err("shipping_atomic exceeds MAX_OMNI_ATOMIC_AMOUNT".to_string());
        }

        let protection_fee = if include_protection && self.protection_fee_bps > 0 {
            let num = subtotal_u128
                .checked_mul(u128::from(self.protection_fee_bps))
                .and_then(|v| v.checked_add(9_999))
                .ok_or_else(|| "protection fee overflow".to_string())?;
            let fee_u128 = num / 10_000;
            if fee_u128 > u128::from(MAX_OMNI_ATOMIC_AMOUNT) {
                return Err("protection fee exceeds MAX_OMNI_ATOMIC_AMOUNT".to_string());
            }
            fee_u128 as u64
        } else {
            0
        };

        let total = subtotal
            .checked_add(shipping)
            .and_then(|s| s.checked_add(protection_fee))
            .ok_or_else(|| "landed total overflow".to_string())?;
        if total == 0 || total > MAX_OMNI_ATOMIC_AMOUNT {
            return Err("landed total exceeds MAX_OMNI_ATOMIC_AMOUNT".to_string());
        }
        Ok((subtotal, shipping, protection_fee))
    }
}

/// Checkout settlement lane selected for a cart leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum CheckoutLane {
    DirectZeroFee = 1,
    ProtectedEscrow2Of3 = 2,
    LocalPickupQr = 3,
    AtomicDigital = 4,
}

/// Deterministic, ad-free neutral comparison sort mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComparisonSortMode {
    BestTrustAdjustedValue,
    LowestLandedPrice,
    FastestDelivery,
    LocalPickupFirst,
    HighestWotTrust,
}

/// Evaluated offer returned by [`UniversalProductIndex::compare_offers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparedOffer {
    pub offer: UniversalOfferQuote,
    pub quantity: u32,
    pub subtotal_atomic: u64,
    pub shipping_atomic: u64,
    pub protection_fee_atomic: u64,
    pub landed_total_atomic: u64,
    pub effective_eta_hours: u32,
    pub seller_verdict: TrustVerdict,
    pub recommended_lane: CheckoutLane,
    pub provenance_verified: bool,
    /// Pure integer risk-adjusted effective landed score (lower = better trust-adjusted value).
    pub trust_adjusted_score: u64,
}

fn verdict_sort_rank(v: TrustVerdict) -> u8 {
    match v {
        TrustVerdict::Trusted => 0,
        TrustVerdict::Cautious => 1,
        TrustVerdict::Untrusted => 2,
        TrustVerdict::Revoked => 3,
    }
}

fn compute_trust_adjusted_score(
    landed_total_atomic: u64,
    verdict: TrustVerdict,
    wot_score: u8,
    provenance_verified: bool,
) -> u64 {
    let base_mult_bps: u128 = match verdict {
        TrustVerdict::Trusted => {
            // Up to 5% preference for high local WoT score (100 -> 9,500 bps).
            10_000u128 - u128::from(wot_score.min(100)) * 5
        }
        TrustVerdict::Cautious => 10_800,
        TrustVerdict::Untrusted => 12_000,
        TrustVerdict::Revoked => 100_000,
    };
    let mult_bps = if provenance_verified {
        base_mult_bps.saturating_sub(200)
    } else {
        base_mult_bps
    };
    let scaled = u128::from(landed_total_atomic).saturating_mul(mult_bps) / 10_000;
    scaled.min(u128::from(u64::MAX)) as u64
}

/// Ad-free, neutral multi-seller comparison index organized by canonical SKU.
#[derive(Debug, Default, Clone)]
pub struct UniversalProductIndex {
    products: BTreeMap<[u8; 32], CanonicalProductCard>,
    offers: BTreeMap<[u8; 32], Vec<UniversalOfferQuote>>,
    /// Global uniqueness index mapping `offer_id -> (canonical_sku_id, seller_pubkey)`.
    offer_index: BTreeMap<[u8; 32], ([u8; 32], [u8; 33])>,
}

impl UniversalProductIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn product(&self, canonical_sku_id: &[u8; 32]) -> Option<&CanonicalProductCard> {
        self.products.get(canonical_sku_id)
    }

    pub fn product_count(&self) -> usize {
        self.products.len()
    }

    pub fn offer_count_for_sku(&self, canonical_sku_id: &[u8; 32]) -> usize {
        self.offers
            .get(canonical_sku_id)
            .map_or(0, |list| list.len())
    }

    /// Register a verified `CanonicalProductCard` in the index (capped at `MAX_UNIVERSAL_SKU_INDEX`).
    pub fn register_product(&mut self, card: CanonicalProductCard) -> Result<[u8; 32], String> {
        card.verify()?;
        if let Some(existing) = self.products.get(&card.canonical_sku_id) {
            if existing == &card {
                return Ok(card.canonical_sku_id);
            }
            return Err("canonical_sku_id already registered with conflicting metadata".to_string());
        }
        if self.products.len() >= MAX_UNIVERSAL_SKU_INDEX {
            return Err(format!(
                "UniversalProductIndex SKU cap ({MAX_UNIVERSAL_SKU_INDEX}) reached"
            ));
        }
        let sku_id = card.canonical_sku_id;
        self.products.insert(sku_id, card);
        Ok(sku_id)
    }

    /// Verify and insert or update a seller's offer quote for an indexed SKU.
    ///
    /// Enforces global `offer_id` uniqueness across all SKUs and sellers, and prunes expired
    /// offers on the target SKU (updating `offer_index` atomically) before enforcing per-SKU
    /// and per-seller slot caps.
    pub fn upsert_offer(
        &mut self,
        offer: UniversalOfferQuote,
        now_unix: u64,
    ) -> Result<(), String> {
        offer.verify(now_unix)?;
        let card = self
            .products
            .get(&offer.canonical_sku_id)
            .ok_or_else(|| "cannot upsert offer for unregistered canonical_sku_id".to_string())?;
        if offer.category != card.category {
            return Err(format!(
                "offer category '{}' does not match product card category '{}'",
                offer.category, card.category
            ));
        }

        // Enforce global offer_id uniqueness across all SKUs and sellers before any mutation.
        if let Some(&(existing_sku, existing_seller)) = self.offer_index.get(&offer.offer_id) {
            if existing_sku != offer.canonical_sku_id {
                return Err(
                    "offer_id already registered under a different canonical_sku_id".to_string(),
                );
            }
            if existing_seller != offer.seller_pubkey {
                return Err(
                    "cannot replace existing offer_id with a different seller_pubkey".to_string(),
                );
            }
            if let Some(existing) = self
                .offers
                .get(&existing_sku)
                .and_then(|l| l.iter().find(|o| o.offer_id == offer.offer_id))
            {
                if offer.issued_at_unix <= existing.issued_at_unix {
                    return Err(
                        "stale or duplicate offer_id (issued_at_unix must be strictly newer)"
                            .to_string(),
                    );
                }
            }
        }

        let sku_id = offer.canonical_sku_id;
        let offer_id = offer.offer_id;
        let seller_pubkey = offer.seller_pubkey;

        // Prune expired offers on this SKU and update `offer_index` atomically before checking caps.
        let list = self.offers.entry(sku_id).or_default();
        let mut pruned_ids = Vec::new();
        list.retain(|o| {
            if now_unix > o.expires_at_unix {
                pruned_ids.push(o.offer_id);
                false
            } else {
                true
            }
        });
        for id in pruned_ids {
            self.offer_index.remove(&id);
        }

        if let Some(pos) = list.iter().position(|o| o.offer_id == offer_id) {
            list[pos] = offer;
            return Ok(());
        }

        if list.len() >= MAX_OFFERS_PER_SKU {
            return Err(format!(
                "MAX_OFFERS_PER_SKU ({MAX_OFFERS_PER_SKU}) reached for SKU"
            ));
        }
        let seller_count = list
            .iter()
            .filter(|o| o.seller_pubkey == seller_pubkey)
            .count();
        if seller_count >= MAX_OFFERS_PER_SELLER_PER_SKU {
            return Err(format!(
                "MAX_OFFERS_PER_SELLER_PER_SKU ({MAX_OFFERS_PER_SELLER_PER_SKU}) reached for seller"
            ));
        }

        self.offer_index.insert(offer_id, (sku_id, seller_pubkey));
        list.push(offer);
        Ok(())
    }

    /// Deterministically compare all live offers for `canonical_sku_id` across shipped, local-pickup,
    /// and instant-digital fulfillment with zero ad-slot distortion.
    #[allow(clippy::too_many_arguments)]
    pub fn compare_offers(
        &self,
        canonical_sku_id: &[u8; 32],
        quantity: u32,
        wot: &WotGraph,
        vaults: &BTreeMap<String, PropertyVault>,
        sort_mode: ComparisonSortMode,
        only_local_geohash: Option<&str>,
        max_landed_atomic: Option<u64>,
        now_unix: u64,
    ) -> Result<Vec<ComparedOffer>, String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        if quantity == 0 {
            return Err("quantity must be > 0".to_string());
        }
        if let Some(gh) = only_local_geohash {
            validate_geohash("only_local_geohash", gh, 1, 12)?;
        }
        if !self.products.contains_key(canonical_sku_id) {
            return Err("canonical_sku_id not found in UniversalProductIndex".to_string());
        }

        let Some(sku_offers) = self.offers.get(canonical_sku_id) else {
            return Ok(Vec::new());
        };

        let mut evaluated: Vec<(ComparedOffer, u8)> = Vec::new();
        for offer in sku_offers {
            if offer.verify(now_unix).is_err() || offer.available_qty < quantity {
                continue;
            }
            if let Some(prefix) = only_local_geohash {
                match &offer.fulfillment {
                    FulfillmentOption::LocalPickup { geohash_prefix, .. }
                        if geohash_prefix.starts_with(prefix) => {}
                    _ => continue,
                }
            }

            let Ok(trust_eval) = wot.evaluate(offer.seller_pubkey, WotRole::Seller) else {
                continue;
            };
            if trust_eval.verdict == TrustVerdict::Revoked {
                continue;
            }

            // Fail closed on key-spoofed/disputed/cancelled/legal-held/wrong-controller vaults.
            let provenance_verified = match &offer.provenance_vault_id {
                Some(vid) => match vaults.get(vid) {
                    Some(vault) => {
                        if vault.vault_id != *vid
                            || vault.status != VaultStatus::Active
                            || !vault.legal_holds().is_empty()
                            || vault.current_controller != offer.seller_pubkey
                        {
                            continue;
                        }
                        true
                    }
                    None => false,
                },
                None => false,
            };

            let recommended_lane = match &offer.fulfillment {
                FulfillmentOption::InstantDigital { .. } => CheckoutLane::AtomicDigital,
                FulfillmentOption::LocalPickup { .. } => CheckoutLane::LocalPickupQr,
                FulfillmentOption::Shipped { .. } => {
                    if trust_eval.verdict == TrustVerdict::Trusted {
                        CheckoutLane::DirectZeroFee
                    } else {
                        CheckoutLane::ProtectedEscrow2Of3
                    }
                }
            };

            let include_protection = recommended_lane == CheckoutLane::ProtectedEscrow2Of3;
            let Ok((subtotal_atomic, shipping_atomic, protection_fee_atomic)) =
                offer.landed_total_atomic(quantity, include_protection)
            else {
                continue;
            };
            let landed_total_atomic = subtotal_atomic + shipping_atomic + protection_fee_atomic;
            if let Some(cap) = max_landed_atomic {
                if landed_total_atomic > cap {
                    continue;
                }
            }

            let effective_eta_hours = offer.fulfillment.effective_eta_hours();
            let trust_adjusted_score = compute_trust_adjusted_score(
                landed_total_atomic,
                trust_eval.verdict,
                trust_eval.score,
                provenance_verified,
            );

            evaluated.push((
                ComparedOffer {
                    offer: offer.clone(),
                    quantity,
                    subtotal_atomic,
                    shipping_atomic,
                    protection_fee_atomic,
                    landed_total_atomic,
                    effective_eta_hours,
                    seller_verdict: trust_eval.verdict,
                    recommended_lane,
                    provenance_verified,
                    trust_adjusted_score,
                },
                trust_eval.score,
            ));
        }

        match sort_mode {
            ComparisonSortMode::BestTrustAdjustedValue => {
                evaluated.sort_by_key(|(c, _)| {
                    (
                        c.trust_adjusted_score,
                        c.landed_total_atomic,
                        c.effective_eta_hours,
                        c.offer.offer_id,
                    )
                });
            }
            ComparisonSortMode::LowestLandedPrice => {
                evaluated.sort_by_key(|(c, _)| {
                    (
                        c.landed_total_atomic,
                        c.trust_adjusted_score,
                        c.effective_eta_hours,
                        c.offer.offer_id,
                    )
                });
            }
            ComparisonSortMode::FastestDelivery => {
                evaluated.sort_by_key(|(c, _)| {
                    (
                        c.effective_eta_hours,
                        c.landed_total_atomic,
                        c.trust_adjusted_score,
                        c.offer.offer_id,
                    )
                });
            }
            ComparisonSortMode::LocalPickupFirst => {
                evaluated.sort_by_key(|(c, _)| {
                    (
                        !matches!(c.offer.fulfillment, FulfillmentOption::LocalPickup { .. }),
                        c.effective_eta_hours,
                        c.landed_total_atomic,
                        c.offer.offer_id,
                    )
                });
            }
            ComparisonSortMode::HighestWotTrust => {
                evaluated.sort_by_key(|(c, score)| {
                    (
                        verdict_sort_rank(c.seller_verdict),
                        Reverse(*score),
                        c.landed_total_atomic,
                        c.offer.offer_id,
                    )
                });
            }
        }

        Ok(evaluated.into_iter().map(|(c, _)| c).collect())
    }
}

// ===========================================================================
// Pillar 2 — Universal Multi-Seller Cart & Atomic Split Checkout Plan
// ===========================================================================

/// Single line item inside a [`UniversalCart`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CartLineItem {
    pub offer: UniversalOfferQuote,
    pub quantity: u32,
    pub requested_lane: CheckoutLane,
    pub use_blind_shipping_label: bool,
}

/// Validated, fee-computed payout leg for a single seller line inside a [`UniversalCartPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CartSellerPayoutLeg {
    pub offer_id: [u8; 32],
    pub canonical_sku_id: [u8; 32],
    pub category: String,
    pub seller_pubkey: [u8; 33],
    pub property_id: u32,
    pub settle_asset: String,
    pub quantity: u32,
    pub subtotal_atomic: u64,
    pub shipping_atomic: u64,
    pub protection_fee_atomic: u64,
    pub landed_total_atomic: u64,
    pub lane: CheckoutLane,
    pub fulfillment_kind: FulfillmentKind,
    pub seller_verdict: TrustVerdict,
    pub use_blind_shipping_label: bool,
    pub provenance_vault_id: Option<String>,
    pub provenance_verified: bool,
}

impl CartSellerPayoutLeg {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.offer_id);
        buf.extend_from_slice(&self.canonical_sku_id);
        push_lp_str(buf, &self.category);
        buf.extend_from_slice(&self.seller_pubkey);
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        push_lp_str(buf, &self.settle_asset);
        buf.extend_from_slice(&self.quantity.to_be_bytes());
        buf.extend_from_slice(&self.subtotal_atomic.to_be_bytes());
        buf.extend_from_slice(&self.shipping_atomic.to_be_bytes());
        buf.extend_from_slice(&self.protection_fee_atomic.to_be_bytes());
        buf.extend_from_slice(&self.landed_total_atomic.to_be_bytes());
        buf.push(self.lane as u8);
        buf.push(self.fulfillment_kind as u8);
        buf.push(verdict_sort_rank(self.seller_verdict));
        buf.push(u8::from(self.use_blind_shipping_label));
        push_opt_str(buf, self.provenance_vault_id.as_deref());
        buf.push(u8::from(self.provenance_verified));
    }
}

/// Deterministic, cryptographically committed multi-seller split checkout plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniversalCartPlan {
    pub cart_commitment: [u8; 32],
    pub network: String,
    pub legs: Vec<CartSellerPayoutLeg>,
    pub totals_by_asset: BTreeMap<(u32, String), u64>,
    pub recommended_undo_hold_secs: u32,
    pub built_at_unix: u64,
}

impl UniversalCartPlan {
    /// Recompute the canonical injective `cart_commitment` binding network, every leg, asset total,
    /// recommended undo hold, and build timestamp.
    pub fn compute_commitment(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(256 + self.legs.len() * 192);
        pre.extend_from_slice(UNIVERSAL_CART_DOMAIN);
        pre.push(UNIVERSAL_SHOPPING_VERSION);
        push_lp_str(&mut pre, &self.network);
        pre.extend_from_slice(&self.built_at_unix.to_be_bytes());
        pre.extend_from_slice(&self.recommended_undo_hold_secs.to_be_bytes());
        pre.extend_from_slice(&(self.legs.len() as u32).to_be_bytes());
        for leg in &self.legs {
            leg.encode_canonical(&mut pre);
        }
        pre.extend_from_slice(&(self.totals_by_asset.len() as u32).to_be_bytes());
        for ((prop_id, asset), total) in &self.totals_by_asset {
            pre.extend_from_slice(&prop_id.to_be_bytes());
            push_lp_str(&mut pre, asset);
            pre.extend_from_slice(&total.to_be_bytes());
        }
        sha256(&pre)
    }
}

/// Universal multi-seller shopping cart across Direct, Escrow, Local Pickup, and Digital lanes.
#[derive(Debug, Default, Clone)]
pub struct UniversalCart {
    pub lines: Vec<CartLineItem>,
    /// If `> 0`, any asset total `>= undo_threshold_atomic` recommends `DEFAULT_UNDO_HOLD_SECS`.
    pub undo_threshold_atomic: u64,
}

impl UniversalCart {
    pub fn new(undo_threshold_atomic: u64) -> Self {
        Self {
            lines: Vec::new(),
            undo_threshold_atomic,
        }
    }

    /// Validate every line item against WoT, provenance vaults, fulfillment-lane compatibility,
    /// and Omni `MAX_OMNI_ATOMIC_AMOUNT` bounds, returning a committed [`UniversalCartPlan`].
    pub fn build_checkout_plan(
        &self,
        wot: &WotGraph,
        vaults: &BTreeMap<String, PropertyVault>,
        now_unix: u64,
    ) -> Result<UniversalCartPlan, String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        if self.lines.is_empty() {
            return Err("cart must contain at least one line item".to_string());
        }
        if self.lines.len() > MAX_CART_LINES {
            return Err(format!(
                "cart line count {} exceeds MAX_CART_LINES ({MAX_CART_LINES})",
                self.lines.len()
            ));
        }

        let mut seen_offer_ids: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut cart_network: Option<String> = None;
        let mut legs: Vec<CartSellerPayoutLeg> = Vec::with_capacity(self.lines.len());
        let mut totals_by_asset: BTreeMap<(u32, String), u64> = BTreeMap::new();
        let mut recommend_undo = false;

        for line in &self.lines {
            line.offer.verify(now_unix)?;
            match &cart_network {
                None => {
                    validate_network_name(
                        "offer.payment_link.network",
                        &line.offer.payment_link.network,
                    )?;
                    cart_network = Some(line.offer.payment_link.network.clone());
                }
                Some(expected_net) => {
                    if line.offer.payment_link.network != *expected_net {
                        return Err(format!(
                            "mixed networks in UniversalCart: expected '{expected_net}', got '{}'",
                            line.offer.payment_link.network
                        ));
                    }
                }
            }
            if !seen_offer_ids.insert(line.offer.offer_id) {
                return Err("duplicate offer_id in UniversalCart".to_string());
            }
            if line.quantity == 0 || line.quantity > line.offer.available_qty {
                return Err(format!(
                    "cart line quantity {} outside available 1..={}",
                    line.quantity, line.offer.available_qty
                ));
            }

            // Lane vs fulfillment compatibility checks.
            match line.requested_lane {
                CheckoutLane::LocalPickupQr => {
                    if !matches!(line.offer.fulfillment, FulfillmentOption::LocalPickup { .. }) {
                        return Err(
                            "CheckoutLane::LocalPickupQr requires FulfillmentOption::LocalPickup"
                                .to_string(),
                        );
                    }
                }
                CheckoutLane::AtomicDigital => {
                    if !matches!(
                        line.offer.fulfillment,
                        FulfillmentOption::InstantDigital { .. }
                    ) {
                        return Err(
                            "CheckoutLane::AtomicDigital requires FulfillmentOption::InstantDigital"
                                .to_string(),
                        );
                    }
                }
                CheckoutLane::DirectZeroFee | CheckoutLane::ProtectedEscrow2Of3 => {}
            }

            if line.use_blind_shipping_label {
                match &line.offer.fulfillment {
                    FulfillmentOption::Shipped {
                        supports_blind_label: true,
                        ..
                    } => {}
                    _ => {
                        return Err(
                            "use_blind_shipping_label requires FulfillmentOption::Shipped with supports_blind_label == true"
                                .to_string(),
                        );
                    }
                }
            }

            // Local WoT seller check.
            let trust_eval = wot.evaluate(line.offer.seller_pubkey, WotRole::Seller)?;
            if trust_eval.verdict == TrustVerdict::Revoked {
                return Err("cannot check out with a WoT-revoked seller".to_string());
            }
            if !matches!(trust_eval.verdict, TrustVerdict::Trusted) {
                recommend_undo = true;
            }

            // Fail-closed provenance check: if the offer cites a PropertyVault, it MUST exist,
            // match its map key (`vault.vault_id == *vid`), be Active, have zero legal holds,
            // and be controlled by the seller.
            let provenance_verified = match &line.offer.provenance_vault_id {
                Some(vid) => {
                    let vault = vaults.get(vid).ok_or_else(|| {
                        format!(
                            "provenance_vault_id '{vid}' missing from verified vault registry"
                        )
                    })?;
                    if vault.vault_id != *vid {
                        return Err(format!(
                            "provenance vault key '{vid}' does not match vault.vault_id '{}'",
                            vault.vault_id
                        ));
                    }
                    if vault.status != VaultStatus::Active {
                        return Err(format!(
                            "provenance vault '{vid}' is not Active (status={:?})",
                            vault.status
                        ));
                    }
                    if !vault.legal_holds().is_empty() {
                        return Err(format!(
                            "provenance vault '{vid}' has an active legal hold"
                        ));
                    }
                    if vault.current_controller != line.offer.seller_pubkey {
                        return Err(format!(
                            "provenance vault '{vid}' current_controller does not match seller_pubkey"
                        ));
                    }
                    true
                }
                None => false,
            };

            let include_protection = line.requested_lane == CheckoutLane::ProtectedEscrow2Of3;
            let (subtotal_atomic, shipping_atomic, protection_fee_atomic) =
                line.offer.landed_total_atomic(line.quantity, include_protection)?;
            let landed_total_atomic = subtotal_atomic
                .checked_add(shipping_atomic)
                .and_then(|s| s.checked_add(protection_fee_atomic))
                .ok_or_else(|| "leg landed_total_atomic overflow".to_string())?;
            if landed_total_atomic > MAX_OMNI_ATOMIC_AMOUNT {
                return Err("leg landed_total_atomic exceeds MAX_OMNI_ATOMIC_AMOUNT".to_string());
            }

            let asset_key = (line.offer.property_id, line.offer.settle_asset.clone());
            let entry = totals_by_asset.entry(asset_key).or_insert(0);
            let next_total = entry
                .checked_add(landed_total_atomic)
                .ok_or_else(|| "cart asset total overflow".to_string())?;
            if next_total > MAX_OMNI_ATOMIC_AMOUNT {
                return Err("cart asset total exceeds MAX_OMNI_ATOMIC_AMOUNT".to_string());
            }
            *entry = next_total;

            if self.undo_threshold_atomic > 0 && next_total >= self.undo_threshold_atomic {
                recommend_undo = true;
            }

            legs.push(CartSellerPayoutLeg {
                offer_id: line.offer.offer_id,
                canonical_sku_id: line.offer.canonical_sku_id,
                category: line.offer.category.clone(),
                seller_pubkey: line.offer.seller_pubkey,
                property_id: line.offer.property_id,
                settle_asset: line.offer.settle_asset.clone(),
                quantity: line.quantity,
                subtotal_atomic,
                shipping_atomic,
                protection_fee_atomic,
                landed_total_atomic,
                lane: line.requested_lane,
                fulfillment_kind: line.offer.fulfillment.kind(),
                seller_verdict: trust_eval.verdict,
                use_blind_shipping_label: line.use_blind_shipping_label,
                provenance_vault_id: line.offer.provenance_vault_id.clone(),
                provenance_verified,
            });
        }

        let recommended_undo_hold_secs = if recommend_undo {
            DEFAULT_UNDO_HOLD_SECS
        } else {
            0
        };

        let mut plan = UniversalCartPlan {
            cart_commitment: [0u8; 32],
            network: cart_network.expect("non-empty cart sets network"),
            legs,
            totals_by_asset,
            recommended_undo_hold_secs,
            built_at_unix: now_unix,
        };
        plan.cart_commitment = plan.compute_commitment();
        Ok(plan)
    }
}

// ===========================================================================
// Pillar 3 — Agentic Shopping Mandates (Prompt-Injection-Resistant Buying)
// ===========================================================================

/// Owner-signed spending policy delegating tightly bounded shopping authority to an AI/wallet agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentShoppingMandate {
    pub version: u8,
    pub mandate_id: [u8; 32],
    pub owner_pubkey: [u8; 33],
    pub agent_pubkey: [u8; 33],
    pub network: String,
    pub property_id: u32,
    pub settle_asset: String,
    pub max_per_order_atomic: u64,
    pub max_cumulative_atomic: u64,
    pub allowed_categories: Vec<String>,
    pub allowed_sku_ids: Vec<[u8; 32]>,
    pub require_wot_trusted_for_direct: bool,
    pub force_escrow_above_atomic: u64,
    pub force_undo_window_secs: u32,
    pub require_blind_shipping: bool,
    pub require_verified_provenance_if_vaulted: bool,
    pub valid_from_unix: u64,
    pub expires_at_unix: u64,
    pub owner_signature: Vec<u8>,
}

impl AgentShoppingMandate {
    /// Deterministically derive a non-zero `mandate_id` from `(owner_pubkey, agent_pubkey, nonce)`.
    pub fn derive_mandate_id(
        owner_pubkey: &[u8; 33],
        agent_pubkey: &[u8; 33],
        nonce: &[u8; 32],
    ) -> [u8; 32] {
        let mut pre = Vec::with_capacity(AGENT_MANDATE_ID_DOMAIN.len() + 33 + 33 + 32);
        pre.extend_from_slice(AGENT_MANDATE_ID_DOMAIN);
        pre.extend_from_slice(owner_pubkey);
        pre.extend_from_slice(agent_pubkey);
        pre.extend_from_slice(nonce);
        sha256(&pre)
    }

    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != UNIVERSAL_SHOPPING_VERSION {
            return Err(format!(
                "unsupported AgentShoppingMandate version {}",
                self.version
            ));
        }
        validate_non_zero_32("mandate_id", &self.mandate_id)?;
        validate_compressed_pubkey(&self.owner_pubkey)
            .map_err(|e| format!("invalid owner_pubkey: {e}"))?;
        validate_compressed_pubkey(&self.agent_pubkey)
            .map_err(|e| format!("invalid agent_pubkey: {e}"))?;
        if self.owner_pubkey == self.agent_pubkey {
            return Err("agent_pubkey must be distinct from owner_pubkey".to_string());
        }
        validate_network_name("network", &self.network)?;
        if self.property_id == 0 {
            return Err("property_id must be > 0".to_string());
        }
        validate_token_ascii("settle_asset", &self.settle_asset, 1, 32)?;
        if self.max_per_order_atomic == 0 || self.max_per_order_atomic > MAX_OMNI_ATOMIC_AMOUNT {
            return Err(
                "max_per_order_atomic must be in 1..=MAX_OMNI_ATOMIC_AMOUNT".to_string(),
            );
        }
        if self.max_cumulative_atomic < self.max_per_order_atomic
            || self.max_cumulative_atomic > MAX_OMNI_ATOMIC_AMOUNT
        {
            return Err(
                "max_cumulative_atomic must be in max_per_order_atomic..=MAX_OMNI_ATOMIC_AMOUNT"
                    .to_string(),
            );
        }
        if self.force_escrow_above_atomic > MAX_OMNI_ATOMIC_AMOUNT {
            return Err(
                "force_escrow_above_atomic exceeds MAX_OMNI_ATOMIC_AMOUNT".to_string(),
            );
        }
        if self.force_undo_window_secs > MAX_UNDO_HOLD_SECS {
            return Err(format!(
                "force_undo_window_secs exceeds MAX_UNDO_HOLD_SECS ({MAX_UNDO_HOLD_SECS})"
            ));
        }
        if self.allowed_categories.len() > MAX_MANDATE_ALLOWED_CATEGORIES {
            return Err(format!(
                "allowed_categories exceeds MAX_MANDATE_ALLOWED_CATEGORIES ({MAX_MANDATE_ALLOWED_CATEGORIES})"
            ));
        }
        if self.allowed_sku_ids.len() > MAX_MANDATE_ALLOWED_SKUS {
            return Err(format!(
                "allowed_sku_ids exceeds MAX_MANDATE_ALLOWED_SKUS ({MAX_MANDATE_ALLOWED_SKUS})"
            ));
        }
        if self.allowed_categories.is_empty() && self.allowed_sku_ids.is_empty() {
            return Err(
                "mandate must specify at least one allowed category or allowed SKU (fail-closed)"
                    .to_string(),
            );
        }
        let mut seen_cats: BTreeSet<&str> = BTreeSet::new();
        for cat in &self.allowed_categories {
            validate_category_slug("allowed_categories[]", cat)?;
            if !seen_cats.insert(cat.as_str()) {
                return Err(format!("duplicate allowed category '{cat}'"));
            }
        }
        let mut seen_skus: BTreeSet<[u8; 32]> = BTreeSet::new();
        for sku in &self.allowed_sku_ids {
            validate_non_zero_32("allowed_sku_ids[]", sku)?;
            if !seen_skus.insert(*sku) {
                return Err("duplicate SKU in allowed_sku_ids".to_string());
            }
        }
        if self.valid_from_unix == 0 {
            return Err("valid_from_unix must be > 0".to_string());
        }
        if self.expires_at_unix <= self.valid_from_unix {
            return Err(
                "expires_at_unix must be strictly greater than valid_from_unix".to_string(),
            );
        }
        if self.expires_at_unix - self.valid_from_unix > MAX_MANDATE_TTL_SECS {
            return Err(format!(
                "mandate TTL exceeds MAX_MANDATE_TTL_SECS ({MAX_MANDATE_TTL_SECS})"
            ));
        }
        Ok(())
    }

    /// Canonical injective domain-separated digest covering all fields except `owner_signature`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(512);
        pre.extend_from_slice(AGENT_SHOPPING_MANDATE_DOMAIN);
        pre.push(self.version);
        pre.extend_from_slice(&self.mandate_id);
        pre.extend_from_slice(&self.owner_pubkey);
        pre.extend_from_slice(&self.agent_pubkey);
        push_lp_str(&mut pre, &self.network);
        pre.extend_from_slice(&self.property_id.to_be_bytes());
        push_lp_str(&mut pre, &self.settle_asset);
        pre.extend_from_slice(&self.max_per_order_atomic.to_be_bytes());
        pre.extend_from_slice(&self.max_cumulative_atomic.to_be_bytes());
        pre.extend_from_slice(&(self.allowed_categories.len() as u32).to_be_bytes());
        for cat in &self.allowed_categories {
            push_lp_str(&mut pre, cat);
        }
        pre.extend_from_slice(&(self.allowed_sku_ids.len() as u32).to_be_bytes());
        for sku in &self.allowed_sku_ids {
            pre.extend_from_slice(sku);
        }
        pre.push(u8::from(self.require_wot_trusted_for_direct));
        pre.extend_from_slice(&self.force_escrow_above_atomic.to_be_bytes());
        pre.extend_from_slice(&self.force_undo_window_secs.to_be_bytes());
        pre.push(u8::from(self.require_blind_shipping));
        pre.push(u8::from(self.require_verified_provenance_if_vaulted));
        pre.extend_from_slice(&self.valid_from_unix.to_be_bytes());
        pre.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        sha256(&pre)
    }

    /// Sign this mandate with `owner_sk`. Leaves `self` unchanged on any error.
    pub fn sign(&mut self, owner_sk: &SecretKey) -> Result<(), String> {
        if owner_sk.compressed_pubkey() != self.owner_pubkey {
            return Err("owner_sk does not match mandate owner_pubkey".to_string());
        }
        self.validate_fields()?;
        let digest = self.signing_digest();
        let sig = owner_sk.sign_ecdsa_der(&digest);
        let ok = verify_ecdsa_der(&self.owner_pubkey, &digest, &sig)
            .map_err(|e| format!("internal self-verify failed: {e}"))?;
        if !ok {
            return Err("internal self-verify failed for AgentShoppingMandate".to_string());
        }
        self.owner_signature = sig;
        Ok(())
    }

    /// Verify field invariants and owner ECDSA signature (independent of wall clock).
    pub fn verify_signature(&self) -> Result<(), String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.owner_pubkey, &digest, &self.owner_signature)
            .map_err(|e| format!("mandate ECDSA verification error: {e}"))?;
        if !ok {
            return Err("mandate owner ECDSA signature invalid".to_string());
        }
        Ok(())
    }
}

/// Agent-signed purchase order referencing a single-use `order_nonce` and committed [`UniversalCartPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAgentPurchaseOrder {
    pub version: u8,
    pub mandate_id: [u8; 32],
    pub order_nonce: [u8; 32],
    pub cart_commitment: [u8; 32],
    pub total_landed_atomic: u64,
    pub requested_undo_hold_secs: u32,
    pub created_at_unix: u64,
    pub agent_signature: Vec<u8>,
}

impl SignedAgentPurchaseOrder {
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != UNIVERSAL_SHOPPING_VERSION {
            return Err(format!(
                "unsupported SignedAgentPurchaseOrder version {}",
                self.version
            ));
        }
        validate_non_zero_32("mandate_id", &self.mandate_id)?;
        validate_non_zero_32("order_nonce", &self.order_nonce)?;
        validate_non_zero_32("cart_commitment", &self.cart_commitment)?;
        if self.total_landed_atomic == 0 || self.total_landed_atomic > MAX_OMNI_ATOMIC_AMOUNT {
            return Err("total_landed_atomic must be in 1..=MAX_OMNI_ATOMIC_AMOUNT".to_string());
        }
        if self.requested_undo_hold_secs > MAX_UNDO_HOLD_SECS {
            return Err(format!(
                "requested_undo_hold_secs exceeds MAX_UNDO_HOLD_SECS ({MAX_UNDO_HOLD_SECS})"
            ));
        }
        if self.created_at_unix == 0 {
            return Err("created_at_unix must be > 0".to_string());
        }
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(160);
        pre.extend_from_slice(AGENT_PURCHASE_ORDER_DOMAIN);
        pre.push(self.version);
        pre.extend_from_slice(&self.mandate_id);
        pre.extend_from_slice(&self.order_nonce);
        pre.extend_from_slice(&self.cart_commitment);
        pre.extend_from_slice(&self.total_landed_atomic.to_be_bytes());
        pre.extend_from_slice(&self.requested_undo_hold_secs.to_be_bytes());
        pre.extend_from_slice(&self.created_at_unix.to_be_bytes());
        sha256(&pre)
    }

    /// Sign this purchase order with `agent_sk`. Leaves `self` unchanged on error.
    pub fn sign(&mut self, agent_sk: &SecretKey) -> Result<(), String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        let sig = agent_sk.sign_ecdsa_der(&digest);
        let ok = verify_ecdsa_der(&agent_sk.compressed_pubkey(), &digest, &sig)
            .map_err(|e| format!("internal self-verify failed: {e}"))?;
        if !ok {
            return Err("internal self-verify failed for SignedAgentPurchaseOrder".to_string());
        }
        self.agent_signature = sig;
        Ok(())
    }

    pub fn verify(&self, expected_agent_pubkey: &[u8; 33], now_unix: u64) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        self.validate_fields()?;
        validate_compressed_pubkey(expected_agent_pubkey)
            .map_err(|e| format!("invalid agent_pubkey: {e}"))?;
        if self.created_at_unix > now_unix.saturating_add(MAX_SHOPPING_CLOCK_SKEW_SECS) {
            return Err(format!(
                "order created_at_unix ({}) exceeds clock skew window at now_unix ({now_unix})",
                self.created_at_unix
            ));
        }
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(expected_agent_pubkey, &digest, &self.agent_signature)
            .map_err(|e| format!("agent purchase order ECDSA error: {e}"))?;
        if !ok {
            return Err("agent purchase order ECDSA signature invalid".to_string());
        }
        Ok(())
    }
}

/// Owner-signed 1-tap revocation immediately terminating an [`AgentShoppingMandate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedMandateRevocation {
    pub version: u8,
    pub mandate_id: [u8; 32],
    pub owner_pubkey: [u8; 33],
    pub revoked_at_unix: u64,
    pub reason: String,
    pub owner_signature: Vec<u8>,
}

impl SignedMandateRevocation {
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != UNIVERSAL_SHOPPING_VERSION {
            return Err(format!(
                "unsupported SignedMandateRevocation version {}",
                self.version
            ));
        }
        validate_non_zero_32("mandate_id", &self.mandate_id)?;
        validate_compressed_pubkey(&self.owner_pubkey)
            .map_err(|e| format!("invalid owner_pubkey: {e}"))?;
        if self.revoked_at_unix == 0 {
            return Err("revoked_at_unix must be > 0".to_string());
        }
        validate_printable_text("reason", &self.reason, 1, 160)?;
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(256);
        pre.extend_from_slice(AGENT_MANDATE_REVOKE_DOMAIN);
        pre.push(self.version);
        pre.extend_from_slice(&self.mandate_id);
        pre.extend_from_slice(&self.owner_pubkey);
        pre.extend_from_slice(&self.revoked_at_unix.to_be_bytes());
        push_lp_str(&mut pre, &self.reason);
        sha256(&pre)
    }

    /// Sign this revocation with `owner_sk`. Leaves `self` unchanged on error.
    pub fn sign(&mut self, owner_sk: &SecretKey) -> Result<(), String> {
        if owner_sk.compressed_pubkey() != self.owner_pubkey {
            return Err("owner_sk does not match revocation owner_pubkey".to_string());
        }
        self.validate_fields()?;
        let digest = self.signing_digest();
        let sig = owner_sk.sign_ecdsa_der(&digest);
        let ok = verify_ecdsa_der(&self.owner_pubkey, &digest, &sig)
            .map_err(|e| format!("internal self-verify failed: {e}"))?;
        if !ok {
            return Err("internal self-verify failed for SignedMandateRevocation".to_string());
        }
        self.owner_signature = sig;
        Ok(())
    }

    pub fn verify(&self, now_unix: u64) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        self.validate_fields()?;
        if self.revoked_at_unix > now_unix.saturating_add(MAX_SHOPPING_CLOCK_SKEW_SECS) {
            return Err(format!(
                "revoked_at_unix ({}) exceeds clock skew window at now_unix ({now_unix})",
                self.revoked_at_unix
            ));
        }
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.owner_pubkey, &digest, &self.owner_signature)
            .map_err(|e| format!("mandate revocation ECDSA error: {e}"))?;
        if !ok {
            return Err("mandate revocation ECDSA signature invalid".to_string());
        }
        Ok(())
    }
}

/// Successful authorization receipt returned by [`AgentMandateLedger::authorize_purchase`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOrderAuthorization {
    pub mandate_id: [u8; 32],
    pub order_nonce: [u8; 32],
    pub cart_commitment: [u8; 32],
    pub approved_atomic: u64,
    pub remaining_cumulative_atomic: u64,
    pub effective_undo_hold_secs: u32,
}

#[derive(Debug, Clone)]
struct MandateState {
    mandate: AgentShoppingMandate,
    spent_cumulative_atomic: u64,
    used_nonces: BTreeSet<[u8; 32]>,
    revocation: Option<SignedMandateRevocation>,
}

/// Stateful, fail-closed wallet ledger enforcing delegated AI/agent shopping mandates.
#[derive(Debug, Default, Clone)]
pub struct AgentMandateLedger {
    mandates: BTreeMap<[u8; 32], MandateState>,
}

impl AgentMandateLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn spent_cumulative(&self, mandate_id: &[u8; 32]) -> Option<u64> {
        self.mandates
            .get(mandate_id)
            .map(|s| s.spent_cumulative_atomic)
    }

    pub fn used_nonce_count(&self, mandate_id: &[u8; 32]) -> Option<usize> {
        self.mandates.get(mandate_id).map(|s| s.used_nonces.len())
    }

    pub fn is_revoked(&self, mandate_id: &[u8; 32]) -> Option<bool> {
        self.mandates.get(mandate_id).map(|s| s.revocation.is_some())
    }

    /// Register a verified owner-signed `AgentShoppingMandate` (capped at `MAX_AGENT_MANDATES`).
    pub fn register_mandate(
        &mut self,
        mandate: AgentShoppingMandate,
        now_unix: u64,
    ) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        mandate.verify_signature()?;
        if now_unix > mandate.expires_at_unix {
            return Err("cannot register already-expired AgentShoppingMandate".to_string());
        }
        if self.mandates.contains_key(&mandate.mandate_id) {
            return Err("mandate_id already registered".to_string());
        }
        if self.mandates.len() >= MAX_AGENT_MANDATES {
            return Err(format!(
                "AgentMandateLedger cap ({MAX_AGENT_MANDATES}) reached"
            ));
        }
        let id = mandate.mandate_id;
        self.mandates.insert(
            id,
            MandateState {
                mandate,
                spent_cumulative_atomic: 0,
                used_nonces: BTreeSet::new(),
                revocation: None,
            },
        );
        Ok(())
    }

    /// Immediately revoke a registered mandate upon verifying the owner's signed revocation.
    pub fn revoke_mandate(
        &mut self,
        revocation: SignedMandateRevocation,
        now_unix: u64,
    ) -> Result<(), String> {
        revocation.verify(now_unix)?;
        let state = self
            .mandates
            .get_mut(&revocation.mandate_id)
            .ok_or_else(|| "cannot revoke unknown mandate_id".to_string())?;
        if state.mandate.owner_pubkey != revocation.owner_pubkey {
            return Err("revocation owner_pubkey does not match mandate owner_pubkey".to_string());
        }
        if state.revocation.is_some() {
            return Err("mandate is already revoked".to_string());
        }
        state.revocation = Some(revocation);
        Ok(())
    }

    /// Atomically validate an agent's signed purchase order by authoritatively rebuilding the
    /// [`UniversalCartPlan`] from `cart`, live `wot`, and live `vaults` at `now_unix`, verifying
    /// exact commitment parity and every mandate invariant.
    ///
    /// **Never** mutates `spent_cumulative_atomic` or `used_nonces` on any failure.
    pub fn authorize_purchase(
        &mut self,
        order: &SignedAgentPurchaseOrder,
        cart: &UniversalCart,
        wot: &WotGraph,
        vaults: &BTreeMap<String, PropertyVault>,
        now_unix: u64,
    ) -> Result<AgentOrderAuthorization, String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }

        // Phase 1: Pure read-only validation and authoritative cart rebuild before any mutation.
        let (new_spent, remaining, effective_undo_hold_secs) = {
            let state = self
                .mandates
                .get(&order.mandate_id)
                .ok_or_else(|| "unknown mandate_id".to_string())?;
            let mandate = &state.mandate;

            if state.revocation.is_some() {
                return Err("mandate has been revoked by owner".to_string());
            }
            if now_unix < mandate.valid_from_unix || now_unix > mandate.expires_at_unix {
                return Err(format!(
                    "now_unix ({now_unix}) outside mandate validity window {}..={}",
                    mandate.valid_from_unix, mandate.expires_at_unix
                ));
            }

            order.verify(&mandate.agent_pubkey, now_unix)?;
            if order.created_at_unix < mandate.valid_from_unix
                || order.created_at_unix > mandate.expires_at_unix
            {
                return Err(
                    "order created_at_unix outside mandate validity window".to_string(),
                );
            }
            if state.used_nonces.contains(&order.order_nonce) {
                return Err("order_nonce already used (replay rejected)".to_string());
            }
            if state.used_nonces.len() >= MAX_MANDATE_USED_NONCES {
                return Err(format!(
                    "mandate used nonce cap ({MAX_MANDATE_USED_NONCES}) reached"
                ));
            }

            // Authoritatively rebuild checkout plan from live offers, WoT graph, and PropertyVaults.
            let plan = cart.build_checkout_plan(wot, vaults, now_unix)?;
            if plan.built_at_unix != now_unix {
                return Err("rebuilt cart plan timestamp mismatch".to_string());
            }
            if plan.legs.is_empty() || plan.legs.len() > MAX_CART_LINES {
                return Err("cart plan leg count invalid".to_string());
            }
            if plan.cart_commitment != plan.compute_commitment() {
                return Err("cart plan commitment mismatch (internal integrity error)".to_string());
            }
            if order.cart_commitment != plan.cart_commitment {
                return Err(
                    "order cart_commitment does not match freshly rebuilt UniversalCartPlan"
                        .to_string(),
                );
            }
            if plan.network != mandate.network {
                return Err(format!(
                    "cart plan network '{}' does not match mandate network '{}'",
                    plan.network, mandate.network
                ));
            }

            // Single-asset exact total binding.
            if plan.totals_by_asset.len() != 1 {
                return Err(
                    "agent mandate requires single-asset cart matching mandate asset".to_string(),
                );
            }
            let expected_asset_key = (mandate.property_id, mandate.settle_asset.clone());
            let plan_total = *plan.totals_by_asset.get(&expected_asset_key).ok_or_else(|| {
                "cart asset does not match mandate (property_id, settle_asset)".to_string()
            })?;
            if plan_total == 0 || plan_total != order.total_landed_atomic {
                return Err(
                    "order total_landed_atomic does not match cart plan exact total".to_string(),
                );
            }

            // Recompute legs sum and enforce policy invariants across EVERY leg.
            let mut legs_sum: u64 = 0;
            let mut total_unprotected_atomic: u64 = 0;
            for leg in &plan.legs {
                if leg.property_id != mandate.property_id
                    || leg.settle_asset != mandate.settle_asset
                {
                    return Err(
                        "cart leg asset does not match mandate (property_id, settle_asset)"
                            .to_string(),
                    );
                }
                if leg.seller_verdict == TrustVerdict::Revoked {
                    return Err("cart leg contains WoT-revoked seller".to_string());
                }
                let expected_leg_total = leg
                    .subtotal_atomic
                    .checked_add(leg.shipping_atomic)
                    .and_then(|s| s.checked_add(leg.protection_fee_atomic))
                    .ok_or_else(|| "cart leg arithmetic overflow".to_string())?;
                if expected_leg_total != leg.landed_total_atomic
                    || leg.landed_total_atomic == 0
                    || leg.landed_total_atomic > MAX_OMNI_ATOMIC_AMOUNT
                {
                    return Err("cart leg totals are inconsistent or out of bounds".to_string());
                }
                legs_sum = legs_sum
                    .checked_add(leg.landed_total_atomic)
                    .ok_or_else(|| "cart legs total overflow".to_string())?;

                // Category & SKU allowlist enforcement on EVERY leg (blocks prompt-injection smuggling).
                if !mandate.allowed_categories.is_empty()
                    && !mandate.allowed_categories.contains(&leg.category)
                {
                    return Err(format!(
                        "cart leg category '{}' is not in mandate allowed_categories",
                        leg.category
                    ));
                }
                if !mandate.allowed_sku_ids.is_empty()
                    && !mandate.allowed_sku_ids.contains(&leg.canonical_sku_id)
                {
                    return Err(
                        "cart leg canonical_sku_id is not in mandate allowed_sku_ids".to_string(),
                    );
                }

                // Enforce WoT-trust and cumulative escrow ceiling on ALL non-escrow lanes
                // (DirectZeroFee, LocalPickupQr, AtomicDigital) — prevents lane & multi-leg splitting bypasses.
                if leg.lane != CheckoutLane::ProtectedEscrow2Of3 {
                    if mandate.require_wot_trusted_for_direct
                        && leg.seller_verdict != TrustVerdict::Trusted
                    {
                        return Err(format!(
                            "unprotected lane {:?} rejected: mandate requires WoT-Trusted seller",
                            leg.lane
                        ));
                    }
                    total_unprotected_atomic = total_unprotected_atomic
                        .checked_add(leg.landed_total_atomic)
                        .ok_or_else(|| "unprotected legs total overflow".to_string())?;
                    if mandate.force_escrow_above_atomic > 0
                        && (leg.landed_total_atomic > mandate.force_escrow_above_atomic
                            || total_unprotected_atomic > mandate.force_escrow_above_atomic)
                    {
                        return Err(format!(
                            "unprotected lane {:?} rejected: unprotected spend ({total_unprotected_atomic}) exceeds mandate force_escrow_above_atomic ({})",
                            leg.lane, mandate.force_escrow_above_atomic
                        ));
                    }
                }

                // Blind shipping privacy enforcement keyed on authoritative FulfillmentKind.
                if mandate.require_blind_shipping {
                    match leg.fulfillment_kind {
                        FulfillmentKind::Shipped => {
                            if !leg.use_blind_shipping_label {
                                return Err(
                                    "mandate requires blind shipping labels for Shipped legs"
                                        .to_string(),
                                );
                            }
                        }
                        FulfillmentKind::LocalPickup => {
                            return Err(
                                "LocalPickup rejected: violates mandate require_blind_shipping privacy policy"
                                    .to_string(),
                            );
                        }
                        FulfillmentKind::InstantDigital => {}
                    }
                }

                // Provenance enforcement if vaulted.
                if mandate.require_verified_provenance_if_vaulted
                    && leg.provenance_vault_id.is_some()
                    && !leg.provenance_verified
                {
                    return Err(
                        "mandate requires verified provenance for vaulted items".to_string(),
                    );
                }
            }

            if legs_sum != plan_total {
                return Err("sum of cart legs does not equal totals_by_asset".to_string());
            }

            // Per-order and cumulative spending caps.
            if order.total_landed_atomic > mandate.max_per_order_atomic {
                return Err(format!(
                    "order total {} exceeds mandate max_per_order_atomic {}",
                    order.total_landed_atomic, mandate.max_per_order_atomic
                ));
            }
            let new_spent = state
                .spent_cumulative_atomic
                .checked_add(order.total_landed_atomic)
                .ok_or_else(|| "cumulative spend overflow".to_string())?;
            if new_spent > mandate.max_cumulative_atomic {
                return Err(format!(
                    "cumulative spend {new_spent} exceeds mandate max_cumulative_atomic {}",
                    mandate.max_cumulative_atomic
                ));
            }

            // Undo hold window enforcement (`mandate.force_undo_window_secs..=MAX_UNDO_HOLD_SECS`).
            if order.requested_undo_hold_secs < mandate.force_undo_window_secs {
                return Err(format!(
                    "requested_undo_hold_secs ({}) below mandate force_undo_window_secs ({})",
                    order.requested_undo_hold_secs, mandate.force_undo_window_secs
                ));
            }
            if order.requested_undo_hold_secs > MAX_UNDO_HOLD_SECS {
                return Err(format!(
                    "requested_undo_hold_secs ({}) exceeds MAX_UNDO_HOLD_SECS ({MAX_UNDO_HOLD_SECS})",
                    order.requested_undo_hold_secs
                ));
            }

            let effective_undo = order
                .requested_undo_hold_secs
                .max(plan.recommended_undo_hold_secs)
                .max(mandate.force_undo_window_secs)
                .min(MAX_UNDO_HOLD_SECS);
            let remaining = mandate.max_cumulative_atomic - new_spent;
            (new_spent, remaining, effective_undo)
        };

        // Phase 2: All checks passed — atomically commit nonce and cumulative spend.
        let state = self
            .mandates
            .get_mut(&order.mandate_id)
            .expect("mandate verified in phase 1");
        state.used_nonces.insert(order.order_nonce);
        state.spent_cumulative_atomic = new_spent;

        Ok(AgentOrderAuthorization {
            mandate_id: order.mandate_id,
            order_nonce: order.order_nonce,
            cart_commitment: order.cart_commitment,
            approved_atomic: order.total_landed_atomic,
            remaining_cumulative_atomic: remaining,
            effective_undo_hold_secs,
        })
    }
}

// ===========================================================================
// Pillar 4 — Privacy-Preserving Blind Carrier Labels & 1-Tap Circular Resale
// ===========================================================================

/// Plaintext shipping destination visible ONLY to the buyer and the carrier sorting hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindDestinationPayload {
    pub recipient_name: String,
    pub street_line: String,
    pub city: String,
    pub postal_code: String,
    pub contact_or_locker: String,
}

impl BlindDestinationPayload {
    pub fn validate(&self) -> Result<(), String> {
        validate_printable_text(
            "recipient_name",
            &self.recipient_name,
            1,
            MAX_BLIND_LABEL_FIELD_LEN,
        )?;
        validate_printable_text(
            "street_line",
            &self.street_line,
            1,
            MAX_BLIND_LABEL_FIELD_LEN,
        )?;
        validate_printable_text("city", &self.city, 1, MAX_BLIND_LABEL_FIELD_LEN)?;
        validate_printable_text(
            "postal_code",
            &self.postal_code,
            1,
            MAX_BLIND_LABEL_FIELD_LEN,
        )?;
        validate_printable_text(
            "contact_or_locker",
            &self.contact_or_locker,
            1,
            MAX_BLIND_LABEL_FIELD_LEN,
        )?;
        Ok(())
    }

    /// Canonical length-prefixed binary serialization bounded by [`MAX_COMMERCE_MEMO_BYTES`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(BLIND_DEST_MAGIC);
        out.push(UNIVERSAL_SHOPPING_VERSION);
        push_lp_str(&mut out, &self.recipient_name);
        push_lp_str(&mut out, &self.street_line);
        push_lp_str(&mut out, &self.city);
        push_lp_str(&mut out, &self.postal_code);
        push_lp_str(&mut out, &self.contact_or_locker);
        if out.len() > MAX_COMMERCE_MEMO_BYTES {
            return Err(format!(
                "BlindDestinationPayload serialized length {} exceeds MAX_COMMERCE_MEMO_BYTES ({MAX_COMMERCE_MEMO_BYTES})",
                out.len()
            ));
        }
        Ok(out)
    }

    /// Strictly deserialize a [`BlindDestinationPayload`], rejecting trailing bytes or malformed fields.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 5 || raw.len() > MAX_COMMERCE_MEMO_BYTES {
            return Err("BlindDestinationPayload binary length out of bounds".to_string());
        }
        if &raw[0..4] != BLIND_DEST_MAGIC {
            return Err("invalid BlindDestinationPayload magic".to_string());
        }
        if raw[4] != UNIVERSAL_SHOPPING_VERSION {
            return Err(format!(
                "unsupported BlindDestinationPayload version {}",
                raw[4]
            ));
        }
        let mut cursor = 5usize;
        let recipient_name = read_lp_str(raw, &mut cursor, MAX_BLIND_LABEL_FIELD_LEN)?;
        let street_line = read_lp_str(raw, &mut cursor, MAX_BLIND_LABEL_FIELD_LEN)?;
        let city = read_lp_str(raw, &mut cursor, MAX_BLIND_LABEL_FIELD_LEN)?;
        let postal_code = read_lp_str(raw, &mut cursor, MAX_BLIND_LABEL_FIELD_LEN)?;
        let contact_or_locker = read_lp_str(raw, &mut cursor, MAX_BLIND_LABEL_FIELD_LEN)?;
        if cursor != raw.len() {
            return Err("unexpected trailing bytes in BlindDestinationPayload".to_string());
        }
        let payload = Self {
            recipient_name,
            street_line,
            city,
            postal_code,
            contact_or_locker,
        };
        payload.validate()?;
        Ok(payload)
    }
}

/// Deterministic SHA-256 commitment over all fields of a [`PrivateCommerceEnvelope`].
pub fn blind_envelope_digest(env: &PrivateCommerceEnvelope) -> [u8; 32] {
    let mut pre = Vec::with_capacity(
        BLIND_ENVELOPE_DIGEST_DOMAIN.len() + 1 + 33 + 33 + 16 + 4 + env.ciphertext.len() + 32,
    );
    pre.extend_from_slice(BLIND_ENVELOPE_DIGEST_DOMAIN);
    pre.push(env.version);
    pre.extend_from_slice(&env.sender_pubkey);
    pre.extend_from_slice(&env.recipient_pubkey);
    pre.extend_from_slice(&env.nonce);
    push_lp_bytes(&mut pre, &env.ciphertext);
    pre.extend_from_slice(&env.mac);
    sha256(&pre)
}

/// Buyer-generated blind shipping label request carrying an ECDH-encrypted destination for the carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindShippingLabelRequest {
    pub version: u8,
    pub offer_id: [u8; 32],
    pub cart_commitment: [u8; 32],
    pub carrier_pubkey: [u8; 33],
    pub max_postage_atomic: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub encrypted_destination: PrivateCommerceEnvelope,
}

impl BlindShippingLabelRequest {
    /// Encrypt `destination` directly to `carrier_pubkey` using `buyer_ephemeral_sk` and
    /// `privacy::encrypt_commerce_memo`, zeroizing plaintext buffer immediately after encryption.
    #[allow(clippy::too_many_arguments)]
    pub fn create_encrypted(
        offer_id: [u8; 32],
        cart_commitment: [u8; 32],
        buyer_ephemeral_sk: &SecretKey,
        carrier_pubkey: &[u8; 33],
        nonce: [u8; 16],
        destination: &BlindDestinationPayload,
        max_postage_atomic: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self, String> {
        validate_non_zero_32("offer_id", &offer_id)?;
        validate_non_zero_32("cart_commitment", &cart_commitment)?;
        validate_compressed_pubkey(carrier_pubkey)
            .map_err(|e| format!("invalid carrier_pubkey: {e}"))?;
        if buyer_ephemeral_sk.compressed_pubkey() == *carrier_pubkey {
            return Err("buyer_ephemeral_sk must differ from carrier_pubkey".to_string());
        }
        if max_postage_atomic == 0 || max_postage_atomic > MAX_OMNI_ATOMIC_AMOUNT {
            return Err("max_postage_atomic must be in 1..=MAX_OMNI_ATOMIC_AMOUNT".to_string());
        }
        if issued_at_unix == 0 || expires_at_unix <= issued_at_unix {
            return Err("invalid blind label request timestamps".to_string());
        }
        if expires_at_unix - issued_at_unix > MAX_OFFER_TTL_SECS {
            return Err("blind label request TTL exceeds MAX_OFFER_TTL_SECS".to_string());
        }

        let mut dest_bytes = destination.to_bytes()?;
        let encrypted_res =
            encrypt_commerce_memo(buyer_ephemeral_sk, carrier_pubkey, nonce, &dest_bytes);
        zeroize_bytes(&mut dest_bytes);
        let encrypted_destination = encrypted_res?;

        Ok(Self {
            version: UNIVERSAL_SHOPPING_VERSION,
            offer_id,
            cart_commitment,
            carrier_pubkey: *carrier_pubkey,
            max_postage_atomic,
            issued_at_unix,
            expires_at_unix,
            encrypted_destination,
        })
    }
}

/// Carrier-signed blind shipping label verifiable by the merchant without exposing buyer PII.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindShippingLabel {
    pub version: u8,
    pub tracking_id: String,
    pub routing_hub_code: String,
    pub offer_id: [u8; 32],
    pub cart_commitment: [u8; 32],
    pub carrier_pubkey: [u8; 33],
    pub prepaid_postage_atomic: u64,
    pub envelope_digest: [u8; 32],
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub encrypted_destination: PrivateCommerceEnvelope,
    pub carrier_signature: Vec<u8>,
}

fn check_no_blind_pii_leak(
    field_name: &str,
    value: &str,
    dest: &BlindDestinationPayload,
) -> Result<(), String> {
    let value_lower = value.to_ascii_lowercase();
    let value_alnum: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    let pii_fields = [
        ("recipient_name", dest.recipient_name.as_str()),
        ("street_line", dest.street_line.as_str()),
        ("city", dest.city.as_str()),
        ("postal_code", dest.postal_code.as_str()),
        ("contact_or_locker", dest.contact_or_locker.as_str()),
    ];

    for (pii_name, raw) in pii_fields {
        let trimmed = raw.trim();
        if trimmed.len() >= 3 && value_lower.contains(&trimmed.to_ascii_lowercase()) {
            return Err(format!(
                "{field_name} leaks buyer destination PII ({pii_name})"
            ));
        }
        let compact: String = trimmed
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if compact.len() >= 3 && value_alnum.contains(&compact) {
            return Err(format!(
                "{field_name} leaks normalized buyer destination PII ({pii_name})"
            ));
        }
        for tok in trimmed.split(|c: char| !c.is_ascii_alphanumeric()) {
            if tok.len() >= 3 && value_lower.contains(&tok.to_ascii_lowercase()) {
                return Err(format!(
                    "{field_name} leaks buyer destination PII token ({pii_name})"
                ));
            }
        }
    }
    Ok(())
}

impl BlindShippingLabel {
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != UNIVERSAL_SHOPPING_VERSION {
            return Err(format!(
                "unsupported BlindShippingLabel version {}",
                self.version
            ));
        }
        validate_token_ascii("tracking_id", &self.tracking_id, 1, 64)?;
        validate_token_ascii("routing_hub_code", &self.routing_hub_code, 1, 32)?;
        validate_non_zero_32("offer_id", &self.offer_id)?;
        validate_non_zero_32("cart_commitment", &self.cart_commitment)?;
        validate_compressed_pubkey(&self.carrier_pubkey)
            .map_err(|e| format!("invalid carrier_pubkey: {e}"))?;
        if self.prepaid_postage_atomic == 0 || self.prepaid_postage_atomic > MAX_OMNI_ATOMIC_AMOUNT
        {
            return Err("prepaid_postage_atomic must be in 1..=MAX_OMNI_ATOMIC_AMOUNT".to_string());
        }
        validate_non_zero_32("envelope_digest", &self.envelope_digest)?;
        if self.issued_at_unix == 0 || self.expires_at_unix <= self.issued_at_unix {
            return Err("invalid blind shipping label timestamps".to_string());
        }
        if self.expires_at_unix - self.issued_at_unix > MAX_OFFER_TTL_SECS {
            return Err("blind shipping label TTL exceeds MAX_OFFER_TTL_SECS".to_string());
        }
        // Strict PrivateCommerceEnvelope structural validation.
        if self.encrypted_destination.version != 1 {
            return Err(format!(
                "unsupported encrypted_destination version {}",
                self.encrypted_destination.version
            ));
        }
        if self.encrypted_destination.nonce == [0u8; 16] {
            return Err("encrypted_destination.nonce must be non-zero".to_string());
        }
        validate_compressed_pubkey(&self.encrypted_destination.sender_pubkey)
            .map_err(|e| format!("invalid encrypted_destination.sender_pubkey: {e}"))?;
        if self.encrypted_destination.sender_pubkey == self.carrier_pubkey {
            return Err(
                "encrypted_destination.sender_pubkey must differ from carrier_pubkey".to_string(),
            );
        }
        if self.encrypted_destination.recipient_pubkey != self.carrier_pubkey {
            return Err(
                "encrypted_destination.recipient_pubkey does not match carrier_pubkey".to_string(),
            );
        }
        if self.encrypted_destination.ciphertext.is_empty()
            || self.encrypted_destination.ciphertext.len() > MAX_COMMERCE_MEMO_BYTES
        {
            return Err(format!(
                "encrypted_destination.ciphertext length {} outside 1..={MAX_COMMERCE_MEMO_BYTES}",
                self.encrypted_destination.ciphertext.len()
            ));
        }
        Ok(())
    }

    /// Canonical domain-separated signing digest under `Mastercoin/BlindShippingLabel/v1\0`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(320);
        pre.extend_from_slice(BLIND_SHIPPING_LABEL_DOMAIN);
        pre.push(self.version);
        push_lp_str(&mut pre, &self.tracking_id);
        push_lp_str(&mut pre, &self.routing_hub_code);
        pre.extend_from_slice(&self.offer_id);
        pre.extend_from_slice(&self.cart_commitment);
        pre.extend_from_slice(&self.carrier_pubkey);
        pre.extend_from_slice(&self.prepaid_postage_atomic.to_be_bytes());
        pre.extend_from_slice(&self.envelope_digest);
        pre.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        pre.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        sha256(&pre)
    }

    /// Carrier verifies a buyer's [`BlindShippingLabelRequest`], confirms the encrypted destination
    /// decrypts to a valid [`BlindDestinationPayload`], verifies zero PII leakage into cleartext
    /// `tracking_id` / `routing_hub_code`, enforces `prepaid_postage_atomic <= max_postage_atomic`
    /// and clock bounds at `now_unix`, and issues a signed [`BlindShippingLabel`].
    #[allow(clippy::too_many_arguments)]
    pub fn issue_from_request(
        request: &BlindShippingLabelRequest,
        carrier_sk: &SecretKey,
        tracking_id: String,
        routing_hub_code: String,
        prepaid_postage_atomic: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> Result<Self, String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        if request.version != UNIVERSAL_SHOPPING_VERSION {
            return Err(format!(
                "unsupported BlindShippingLabelRequest version {}",
                request.version
            ));
        }
        if carrier_sk.compressed_pubkey() != request.carrier_pubkey {
            return Err("carrier_sk does not match request carrier_pubkey".to_string());
        }
        if request.encrypted_destination.recipient_pubkey != request.carrier_pubkey {
            return Err(
                "request encrypted_destination.recipient_pubkey does not match carrier_pubkey"
                    .to_string(),
            );
        }
        if request.issued_at_unix == 0
            || request.expires_at_unix <= request.issued_at_unix
            || request.expires_at_unix - request.issued_at_unix > MAX_OFFER_TTL_SECS
        {
            return Err("invalid request timestamp window".to_string());
        }
        if request.issued_at_unix > now_unix.saturating_add(MAX_SHOPPING_CLOCK_SKEW_SECS) {
            return Err("request issued_at_unix exceeds clock skew".to_string());
        }
        if now_unix > request.expires_at_unix {
            return Err("blind shipping label request has expired".to_string());
        }
        if issued_at_unix == 0
            || expires_at_unix <= issued_at_unix
            || expires_at_unix - issued_at_unix > MAX_OFFER_TTL_SECS
        {
            return Err("invalid blind shipping label timestamp window".to_string());
        }
        if issued_at_unix > now_unix.saturating_add(MAX_SHOPPING_CLOCK_SKEW_SECS) {
            return Err("blind shipping label issued_at_unix exceeds clock skew".to_string());
        }
        if now_unix > expires_at_unix {
            return Err("cannot issue already-expired blind shipping label".to_string());
        }
        if request.max_postage_atomic == 0 || request.max_postage_atomic > MAX_OMNI_ATOMIC_AMOUNT {
            return Err("request max_postage_atomic out of bounds".to_string());
        }
        if prepaid_postage_atomic == 0 || prepaid_postage_atomic > request.max_postage_atomic {
            return Err(format!(
                "prepaid_postage_atomic ({prepaid_postage_atomic}) outside 1..={}",
                request.max_postage_atomic
            ));
        }

        // Carrier internally decrypts & validates the destination payload before issuing the label.
        let mut plaintext = decrypt_commerce_memo(carrier_sk, &request.encrypted_destination)
            .map_err(|e| format!("carrier failed to decrypt destination envelope: {e}"))?;
        let parse_res = BlindDestinationPayload::from_bytes(&plaintext);
        zeroize_bytes(&mut plaintext);
        let dest = parse_res?;

        // Fail closed if cleartext merchant-visible label metadata leaks any buyer PII.
        check_no_blind_pii_leak("tracking_id", &tracking_id, &dest)?;
        check_no_blind_pii_leak("routing_hub_code", &routing_hub_code, &dest)?;

        let envelope_digest = blind_envelope_digest(&request.encrypted_destination);
        let mut label = Self {
            version: UNIVERSAL_SHOPPING_VERSION,
            tracking_id,
            routing_hub_code,
            offer_id: request.offer_id,
            cart_commitment: request.cart_commitment,
            carrier_pubkey: request.carrier_pubkey,
            prepaid_postage_atomic,
            envelope_digest,
            issued_at_unix,
            expires_at_unix,
            encrypted_destination: request.encrypted_destination.clone(),
            carrier_signature: Vec::new(),
        };
        label.validate_fields()?;
        let digest = label.signing_digest();
        let sig = carrier_sk.sign_ecdsa_der(&digest);
        let ok = verify_ecdsa_der(&label.carrier_pubkey, &digest, &sig)
            .map_err(|e| format!("internal self-verify failed: {e}"))?;
        if !ok {
            return Err("internal self-verify failed for BlindShippingLabel".to_string());
        }
        label.carrier_signature = sig;
        Ok(label)
    }

    /// Merchant verification: authenticates carrier key against caller-pinned `trusted_carrier_pubkeys`,
    /// verifies carrier signature, envelope bounds & digest binding, `(offer_id, cart_commitment)`
    /// binding, and non-expiry without ever accessing buyer PII.
    pub fn verify_for_merchant(
        &self,
        expected_offer_id: &[u8; 32],
        expected_cart_commitment: &[u8; 32],
        trusted_carrier_pubkeys: &[[u8; 33]],
        now_unix: u64,
    ) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        if trusted_carrier_pubkeys.is_empty() {
            return Err("trusted_carrier_pubkeys must not be empty".to_string());
        }
        for pk in trusted_carrier_pubkeys {
            validate_compressed_pubkey(pk)
                .map_err(|e| format!("invalid pubkey in trusted_carrier_pubkeys: {e}"))?;
        }
        self.validate_fields()?;
        if !trusted_carrier_pubkeys.contains(&self.carrier_pubkey) {
            return Err(
                "blind label carrier_pubkey is not in trusted_carrier_pubkeys".to_string(),
            );
        }
        if self.offer_id != *expected_offer_id {
            return Err("blind label offer_id mismatch".to_string());
        }
        if self.cart_commitment != *expected_cart_commitment {
            return Err("blind label cart_commitment mismatch".to_string());
        }
        if self.issued_at_unix > now_unix.saturating_add(MAX_SHOPPING_CLOCK_SKEW_SECS) {
            return Err("blind label issued_at_unix exceeds clock skew".to_string());
        }
        if now_unix > self.expires_at_unix {
            return Err("blind shipping label expired".to_string());
        }
        if blind_envelope_digest(&self.encrypted_destination) != self.envelope_digest {
            return Err("blind label envelope_digest mismatch (tampered envelope)".to_string());
        }
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.carrier_pubkey, &digest, &self.carrier_signature)
            .map_err(|e| format!("blind label ECDSA error: {e}"))?;
        if !ok {
            return Err("blind label carrier ECDSA signature invalid".to_string());
        }
        Ok(())
    }

    /// Carrier sorting-hub decryption of the buyer's shipping destination.
    pub fn decrypt_destination(
        &self,
        carrier_sk: &SecretKey,
    ) -> Result<BlindDestinationPayload, String> {
        self.validate_fields()?;
        if carrier_sk.compressed_pubkey() != self.carrier_pubkey {
            return Err("carrier_sk does not match blind label carrier_pubkey".to_string());
        }
        if blind_envelope_digest(&self.encrypted_destination) != self.envelope_digest {
            return Err("blind label envelope_digest mismatch (tampered envelope)".to_string());
        }
        let mut plaintext = decrypt_commerce_memo(carrier_sk, &self.encrypted_destination)?;
        let res = BlindDestinationPayload::from_bytes(&plaintext);
        zeroize_bytes(&mut plaintext);
        res
    }
}

/// Compute the canonical domain-separated `memo_hash` binding an original purchase journal posting
/// to `(original_buyer_pubkey, canonical_sku_id, vault_id)`.
pub fn compute_purchase_provenance_memo_hash(
    original_buyer_pubkey: &[u8; 33],
    canonical_sku_id: &[u8; 32],
    vault_id: Option<&str>,
) -> Result<[u8; 32], String> {
    validate_compressed_pubkey(original_buyer_pubkey)
        .map_err(|e| format!("invalid original_buyer_pubkey: {e}"))?;
    validate_non_zero_32("canonical_sku_id", canonical_sku_id)?;
    if let Some(vid) = vault_id {
        validate_printable_text("vault_id", vid, 1, 128)?;
    }
    let mut pre = Vec::with_capacity(
        PURCHASE_PROVENANCE_MEMO_DOMAIN.len()
            + 1
            + 33
            + 32
            + 1
            + 4
            + vault_id.map_or(0, str::len),
    );
    pre.extend_from_slice(PURCHASE_PROVENANCE_MEMO_DOMAIN);
    pre.push(UNIVERSAL_SHOPPING_VERSION);
    pre.extend_from_slice(original_buyer_pubkey);
    pre.extend_from_slice(canonical_sku_id);
    push_opt_str(&mut pre, vault_id);
    Ok(sha256(&pre))
}

fn compute_resale_receipt_commitment(receipt_proof: &SelectiveReceiptProof) -> [u8; 32] {
    let mut pre = Vec::with_capacity(
        CIRCULAR_RECEIPT_COMMIT_DOMAIN.len()
            + 32 * 5
            + 8
            + 4
            + receipt_proof.disclosed_entries.len() * (8 + 32 + 32),
    );
    pre.extend_from_slice(CIRCULAR_RECEIPT_COMMIT_DOMAIN);
    pre.extend_from_slice(&receipt_proof.receipt.receipt_id);
    pre.extend_from_slice(&receipt_proof.receipt.signing_digest());
    pre.extend_from_slice(&receipt_proof.checkpoint.stream_fingerprint);
    pre.extend_from_slice(&receipt_proof.checkpoint.merkle_root);
    pre.extend_from_slice(&(receipt_proof.checkpoint.entry_count as u64).to_be_bytes());
    pre.extend_from_slice(&receipt_proof.checkpoint.signing_digest());
    pre.extend_from_slice(&(receipt_proof.disclosed_entries.len() as u32).to_be_bytes());
    for disclosed in &receipt_proof.disclosed_entries {
        pre.extend_from_slice(&disclosed.entry.seq.to_be_bytes());
        pre.extend_from_slice(&disclosed.entry.chain_hash);
        pre.extend_from_slice(&disclosed.entry.memo_hash);
    }
    sha256(&pre)
}

/// 1-Tap Circular Resale provenance attestation proving authentic prior purchase (via RFC 9162
/// `SelectiveReceiptProof` verified against caller-pinned trust roots and cryptographic
/// `memo_hash` provenance binding) and active unencumbered `PropertyVault` control, without
/// embedding the original purchase amount or sibling receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircularResaleAttestation {
    pub version: u8,
    pub reseller_pubkey: [u8; 33],
    pub original_buyer_pubkey: [u8; 33],
    pub canonical_sku_id: [u8; 32],
    pub resale_condition: OfferCondition,
    pub resale_offer_id: [u8; 32],
    pub original_receipt_id: [u8; 32],
    pub witness_stream_fingerprint: [u8; 32],
    pub checkpoint_merkle_root: [u8; 32],
    pub receipt_commitment: [u8; 32],
    pub vault_id: Option<String>,
    pub issued_at_unix: u64,
    pub reseller_signature: Vec<u8>,
}

impl CircularResaleAttestation {
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != UNIVERSAL_SHOPPING_VERSION {
            return Err(format!(
                "unsupported CircularResaleAttestation version {}",
                self.version
            ));
        }
        validate_compressed_pubkey(&self.reseller_pubkey)
            .map_err(|e| format!("invalid reseller_pubkey: {e}"))?;
        validate_compressed_pubkey(&self.original_buyer_pubkey)
            .map_err(|e| format!("invalid original_buyer_pubkey: {e}"))?;
        validate_non_zero_32("canonical_sku_id", &self.canonical_sku_id)?;
        validate_non_zero_32("resale_offer_id", &self.resale_offer_id)?;
        validate_non_zero_32("original_receipt_id", &self.original_receipt_id)?;
        validate_non_zero_32("witness_stream_fingerprint", &self.witness_stream_fingerprint)?;
        validate_non_zero_32("checkpoint_merkle_root", &self.checkpoint_merkle_root)?;
        validate_non_zero_32("receipt_commitment", &self.receipt_commitment)?;
        if let Some(ref vid) = self.vault_id {
            validate_printable_text("vault_id", vid, 1, 128)?;
        }
        if self.issued_at_unix == 0 {
            return Err("issued_at_unix must be > 0".to_string());
        }
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(384);
        pre.extend_from_slice(CIRCULAR_RESALE_DOMAIN);
        pre.push(self.version);
        pre.extend_from_slice(&self.reseller_pubkey);
        pre.extend_from_slice(&self.original_buyer_pubkey);
        pre.extend_from_slice(&self.canonical_sku_id);
        pre.push(self.resale_condition as u8);
        pre.extend_from_slice(&self.resale_offer_id);
        pre.extend_from_slice(&self.original_receipt_id);
        pre.extend_from_slice(&self.witness_stream_fingerprint);
        pre.extend_from_slice(&self.checkpoint_merkle_root);
        pre.extend_from_slice(&self.receipt_commitment);
        push_opt_str(&mut pre, self.vault_id.as_deref());
        pre.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        sha256(&pre)
    }

    /// Verify the prior purchase proof against caller-pinned `trusted_receipt_signers` &
    /// `caller_pinned_manifest`, verify non-zero seller payout and cryptographic `memo_hash`
    /// provenance binding `(original_buyer_pubkey, canonical_sku_id, vault_id)`, verify ownership
    /// chain (or active unheld `PropertyVault` control), and sign a [`CircularResaleAttestation`]
    /// with `reseller_sk`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_verified(
        reseller_sk: &SecretKey,
        original_buyer_pubkey: [u8; 33],
        receipt_proof: &SelectiveReceiptProof,
        trusted_receipt_signers: &[[u8; 33]],
        caller_pinned_manifest: &OrderedTrustManifest,
        vault: Option<&PropertyVault>,
        canonical_sku_id: [u8; 32],
        resale_condition: OfferCondition,
        resale_offer_id: [u8; 32],
        issued_at_unix: u64,
    ) -> Result<Self, String> {
        verify_offline_receipt_proof(
            receipt_proof,
            trusted_receipt_signers,
            caller_pinned_manifest,
        )
        .map_err(|e| format!("offline receipt proof verification failed: {e}"))?;

        if receipt_proof.receipt.seller_payout == 0 {
            return Err(
                "cannot create circular resale attestation from a 100%-refunded receipt (seller_payout == 0)"
                    .to_string(),
            );
        }

        let reseller_pubkey = reseller_sk.compressed_pubkey();
        validate_compressed_pubkey(&original_buyer_pubkey)
            .map_err(|e| format!("invalid original_buyer_pubkey: {e}"))?;

        if issued_at_unix == 0 || issued_at_unix < receipt_proof.receipt.issued_at_unix {
            return Err(
                "resale issued_at_unix must be > 0 and >= original receipt issued_at_unix"
                    .to_string(),
            );
        }

        let vault_id = match vault {
            Some(v) => {
                if v.status != VaultStatus::Active {
                    return Err(format!(
                        "cannot create circular resale attestation for vault in status {:?}",
                        v.status
                    ));
                }
                if !v.legal_holds().is_empty() {
                    return Err(
                        "cannot create circular resale attestation for vault under legal hold"
                            .to_string(),
                    );
                }
                if v.current_controller != reseller_pubkey {
                    return Err(
                        "reseller_sk is not the current_controller of the PropertyVault"
                            .to_string(),
                    );
                }
                if original_buyer_pubkey != v.current_controller
                    && !v.prior_controllers.contains(&original_buyer_pubkey)
                {
                    return Err(
                        "original_buyer_pubkey is neither current_controller nor in PropertyVault prior_controllers"
                            .to_string(),
                    );
                }
                Some(v.vault_id.clone())
            }
            None => {
                if reseller_pubkey != original_buyer_pubkey {
                    return Err(
                        "unvaulted circular resale requires reseller_pubkey == original_buyer_pubkey"
                            .to_string(),
                    );
                }
                None
            }
        };

        let expected_memo_hash = compute_purchase_provenance_memo_hash(
            &original_buyer_pubkey,
            &canonical_sku_id,
            vault_id.as_deref(),
        )?;
        if !receipt_proof
            .disclosed_entries
            .iter()
            .any(|d| d.entry.memo_hash == expected_memo_hash)
        {
            return Err(
                "receipt proof disclosed_entries do not commit to expected purchase provenance memo_hash"
                    .to_string(),
            );
        }

        let mut att = Self {
            version: UNIVERSAL_SHOPPING_VERSION,
            reseller_pubkey,
            original_buyer_pubkey,
            canonical_sku_id,
            resale_condition,
            resale_offer_id,
            original_receipt_id: receipt_proof.receipt.receipt_id,
            witness_stream_fingerprint: receipt_proof.checkpoint.stream_fingerprint,
            checkpoint_merkle_root: receipt_proof.checkpoint.merkle_root,
            receipt_commitment: compute_resale_receipt_commitment(receipt_proof),
            vault_id,
            issued_at_unix,
            reseller_signature: Vec::new(),
        };
        att.validate_fields()?;
        let digest = att.signing_digest();
        let sig = reseller_sk.sign_ecdsa_der(&digest);
        let ok = verify_ecdsa_der(&att.reseller_pubkey, &digest, &sig)
            .map_err(|e| format!("internal self-verify failed: {e}"))?;
        if !ok {
            return Err("internal self-verify failed for CircularResaleAttestation".to_string());
        }
        att.reseller_signature = sig;
        Ok(att)
    }

    /// Independently verify this circular resale attestation against the supplied
    /// `SelectiveReceiptProof`, caller-pinned `trusted_receipt_signers` & `caller_pinned_manifest`,
    /// cryptographic provenance `memo_hash`, and optional `PropertyVault`.
    pub fn verify(
        &self,
        receipt_proof: &SelectiveReceiptProof,
        trusted_receipt_signers: &[[u8; 33]],
        caller_pinned_manifest: &OrderedTrustManifest,
        vault: Option<&PropertyVault>,
        now_unix: u64,
    ) -> Result<(), String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        self.validate_fields()?;
        if self.issued_at_unix > now_unix.saturating_add(MAX_SHOPPING_CLOCK_SKEW_SECS) {
            return Err("circular resale attestation issued_at_unix exceeds clock skew".to_string());
        }

        // Verify RFC 9162 receipt proof strictly against caller-pinned trust roots.
        verify_offline_receipt_proof(
            receipt_proof,
            trusted_receipt_signers,
            caller_pinned_manifest,
        )
        .map_err(|e| format!("offline receipt proof verification failed: {e}"))?;

        if receipt_proof.receipt.seller_payout == 0 {
            return Err(
                "circular resale proof rejected: receipt seller_payout == 0 (100% refunded)"
                    .to_string(),
            );
        }

        if self.issued_at_unix < receipt_proof.receipt.issued_at_unix {
            return Err(
                "circular resale attestation predates original purchase receipt".to_string(),
            );
        }
        if self.original_receipt_id != receipt_proof.receipt.receipt_id {
            return Err("attestation original_receipt_id mismatch".to_string());
        }
        if self.witness_stream_fingerprint != receipt_proof.checkpoint.stream_fingerprint
            || self.witness_stream_fingerprint != caller_pinned_manifest.stream_fingerprint()
        {
            return Err("attestation witness_stream_fingerprint mismatch".to_string());
        }
        if self.checkpoint_merkle_root != receipt_proof.checkpoint.merkle_root {
            return Err("attestation checkpoint_merkle_root mismatch".to_string());
        }
        if self.receipt_commitment != compute_resale_receipt_commitment(receipt_proof) {
            return Err("attestation receipt_commitment mismatch".to_string());
        }

        match (&self.vault_id, vault) {
            (Some(vid), Some(v)) => {
                if v.vault_id != *vid {
                    return Err("PropertyVault vault_id does not match attestation".to_string());
                }
                if v.status != VaultStatus::Active {
                    return Err(format!(
                        "PropertyVault '{vid}' is not Active (status={:?})",
                        v.status
                    ));
                }
                if !v.legal_holds().is_empty() {
                    return Err(format!(
                        "PropertyVault '{vid}' has an active legal hold"
                    ));
                }
                if v.current_controller != self.reseller_pubkey {
                    return Err(format!(
                        "PropertyVault '{vid}' current_controller does not match reseller_pubkey"
                    ));
                }
                if self.original_buyer_pubkey != v.current_controller
                    && !v.prior_controllers.contains(&self.original_buyer_pubkey)
                {
                    return Err(format!(
                        "PropertyVault '{vid}' provenance broken: original_buyer_pubkey not in controller chain"
                    ));
                }
            }
            (None, None) => {
                if self.reseller_pubkey != self.original_buyer_pubkey {
                    return Err(
                        "unvaulted circular resale requires reseller_pubkey == original_buyer_pubkey"
                            .to_string(),
                    );
                }
            }
            (Some(vid), None) => {
                return Err(format!(
                    "attestation references PropertyVault '{vid}' which was not supplied"
                ));
            }
            (None, Some(_)) => {
                return Err(
                    "unexpected PropertyVault supplied for unvaulted resale attestation"
                        .to_string(),
                );
            }
        }

        let expected_memo_hash = compute_purchase_provenance_memo_hash(
            &self.original_buyer_pubkey,
            &self.canonical_sku_id,
            self.vault_id.as_deref(),
        )?;
        if !receipt_proof
            .disclosed_entries
            .iter()
            .any(|d| d.entry.memo_hash == expected_memo_hash)
        {
            return Err(
                "receipt proof disclosed_entries do not commit to expected purchase provenance memo_hash"
                    .to_string(),
            );
        }

        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.reseller_pubkey, &digest, &self.reseller_signature)
            .map_err(|e| format!("circular resale ECDSA verification error: {e}"))?;
        if !ok {
            return Err("circular resale reseller ECDSA signature invalid".to_string());
        }
        Ok(())
    }

    /// Cross-verify this attestation and bind it strictly to a live [`UniversalOfferQuote`].
    pub fn validate_circular_resale_listing(
        &self,
        resale_offer: &UniversalOfferQuote,
        receipt_proof: &SelectiveReceiptProof,
        trusted_receipt_signers: &[[u8; 33]],
        caller_pinned_manifest: &OrderedTrustManifest,
        vault: Option<&PropertyVault>,
        now_unix: u64,
    ) -> Result<(), String> {
        self.verify(
            receipt_proof,
            trusted_receipt_signers,
            caller_pinned_manifest,
            vault,
            now_unix,
        )?;
        resale_offer.verify(now_unix)?;

        if resale_offer.offer_id != self.resale_offer_id {
            return Err(
                "resale_offer.offer_id does not match CircularResaleAttestation".to_string(),
            );
        }
        if resale_offer.canonical_sku_id != self.canonical_sku_id {
            return Err(
                "resale_offer.canonical_sku_id does not match CircularResaleAttestation"
                    .to_string(),
            );
        }
        if resale_offer.seller_pubkey != self.reseller_pubkey {
            return Err(
                "resale_offer.seller_pubkey does not match CircularResaleAttestation".to_string(),
            );
        }
        if resale_offer.provenance_vault_id != self.vault_id {
            return Err(
                "resale_offer.provenance_vault_id does not match CircularResaleAttestation"
                    .to_string(),
            );
        }
        if resale_offer.condition != self.resale_condition {
            return Err(
                "resale_offer.condition does not match CircularResaleAttestation".to_string(),
            );
        }
        if self.vault_id.is_some() && resale_offer.available_qty != 1 {
            return Err(format!(
                "vaulted circular resale offer must have available_qty == 1 (got {})",
                resale_offer.available_qty
            ));
        }
        Ok(())
    }
}

// ===========================================================================
// Comprehensive Unit & Adversarial Security Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commerce_link::{AdvertisedEscrowTerms, CommerceLinkKind};
    use crate::receipt_merkle::{
        sign_and_export_selective_receipt_proof, JournalPostingInput, SettlementJournal,
        SignedWitnessCheckpoint, WitnessKeyGeneration,
    };
    use crate::record_contract::LegalHold;
    use crate::wot::{AttestationKind, WotAttestation};
    use mastercoin_wire::address::Network;
    use mastercoin_wire::tx::OutPoint;

    const NOW: u64 = 1_750_000_000;

    fn sk(seed: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, Network::Regtest).expect("valid test key")
    }

    fn make_signed_payment_link_on_network(
        seller_sk: &SecretKey,
        settle_asset: &str,
        amount_atomic: u64,
        network: &str,
        expires_at_unix: u64,
    ) -> CommercePaymentLink {
        let mut link = CommercePaymentLink {
            kind: CommerceLinkKind::DirectPay,
            seller_pubkey: seller_sk.compressed_pubkey(),
            settle_asset: settle_asset.to_string(),
            amount_atomic: u128::from(amount_atomic),
            network: network.to_string(),
            accepted_rails: vec!["msc-class-c".to_string()],
            private_onion: None,
            memo_hash: None,
            expires_at_unix,
            escrow_terms: None,
            signature: Vec::new(),
        };
        link.sign(seller_sk).expect("sign payment link");
        link
    }

    fn make_signed_payment_link(
        seller_sk: &SecretKey,
        settle_asset: &str,
        amount_atomic: u64,
        expires_at_unix: u64,
    ) -> CommercePaymentLink {
        make_signed_payment_link_on_network(
            seller_sk,
            settle_asset,
            amount_atomic,
            "regtest",
            expires_at_unix,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_signed_offer(
        seller_sk: &SecretKey,
        sku_id: [u8; 32],
        category: &str,
        nonce_byte: u8,
        property_id: u32,
        settle_asset: &str,
        unit_price_atomic: u64,
        available_qty: u32,
        condition: OfferCondition,
        fulfillment: FulfillmentOption,
        protection_fee_bps: u16,
        provenance_vault_id: Option<String>,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> UniversalOfferQuote {
        let offer_id = UniversalOfferQuote::derive_offer_id(
            &sku_id,
            &seller_sk.compressed_pubkey(),
            &[nonce_byte; 32],
        );
        let payment_link =
            make_signed_payment_link(seller_sk, settle_asset, unit_price_atomic, expires_at_unix);
        let mut offer = UniversalOfferQuote {
            version: UNIVERSAL_SHOPPING_VERSION,
            offer_id,
            canonical_sku_id: sku_id,
            category: category.to_string(),
            seller_pubkey: seller_sk.compressed_pubkey(),
            property_id,
            settle_asset: settle_asset.to_string(),
            unit_price_atomic,
            available_qty,
            condition,
            fulfillment,
            protection_fee_bps,
            return_window_days: 30,
            payment_link,
            provenance_vault_id,
            issued_at_unix,
            expires_at_unix,
            seller_signature: Vec::new(),
        };
        offer.sign(seller_sk).expect("sign offer");
        offer
    }

    fn build_wot_with_trusted_and_revoked(
        seed_sk: &SecretKey,
        trusted_seller: [u8; 33],
        revoked_seller: [u8; 33],
    ) -> WotGraph {
        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        let vouch = WotAttestation::create_signed(
            seed_sk,
            trusted_seller,
            WotRole::Seller,
            AttestationKind::Vouch { weight: 90 },
            NOW - 100,
            [0x11; 32],
        )
        .unwrap();
        wot.ingest_attestation(vouch).unwrap();

        let revoke = WotAttestation::create_signed(
            seed_sk,
            revoked_seller,
            WotRole::Seller,
            AttestationKind::Revoke {
                reason_hash: [0x22; 32],
            },
            NOW - 50,
            [0x22; 32],
        )
        .unwrap();
        wot.ingest_attestation(revoke).unwrap();
        wot
    }

    // -----------------------------------------------------------------------
    // Pillar 1 Tests — Canonical Product Codes, SKU Graph & Ad-Free Comparison
    // -----------------------------------------------------------------------

    #[test]
    fn canonical_product_codes_gs1_gtin_isbn13_mpn_and_spec_digest() {
        // Valid GTIN-8, GTIN-12 (UPC-A), GTIN-13 (EAN-13), GTIN-14 left-pad to 14 digits.
        assert_eq!(
            CanonicalProductCode::gtin14("96385074").unwrap(),
            CanonicalProductCode::Gtin14("00000096385074".to_string())
        );
        assert_eq!(
            CanonicalProductCode::gtin14("036000291452").unwrap(),
            CanonicalProductCode::Gtin14("00036000291452".to_string())
        );
        assert_eq!(
            CanonicalProductCode::gtin14("4006381333931").unwrap(),
            CanonicalProductCode::Gtin14("04006381333931".to_string())
        );
        assert_eq!(
            CanonicalProductCode::gtin14("10012345678902").unwrap(),
            CanonicalProductCode::Gtin14("10012345678902".to_string())
        );

        // Negative GTIN checks: bad check digit, wrong length, non-digit, all zeros.
        assert!(CanonicalProductCode::gtin14("4006381333932").is_err());
        assert!(CanonicalProductCode::gtin14("036000291459").is_err());
        assert!(CanonicalProductCode::gtin14("1234567").is_err());
        assert!(CanonicalProductCode::gtin14("123456789012345").is_err());
        assert!(CanonicalProductCode::gtin14("400638133393A").is_err());
        assert!(CanonicalProductCode::gtin14("00000000000000").is_err());

        // Valid ISBN-13 (978 and 979) and negative checks.
        assert_eq!(
            CanonicalProductCode::isbn13("9780306406157").unwrap(),
            CanonicalProductCode::Isbn13("9780306406157".to_string())
        );
        assert_eq!(
            CanonicalProductCode::isbn13("9791090636071").unwrap(),
            CanonicalProductCode::Isbn13("9791090636071".to_string())
        );
        assert!(CanonicalProductCode::isbn13("9780306406158").is_err());
        assert!(CanonicalProductCode::isbn13("9770306406150").is_err());
        assert!(CanonicalProductCode::isbn13("978030640615").is_err());

        // MPN normalization & validation.
        let mpn = CanonicalProductCode::mpn("  Ledger  ", " nano-s-plus ").unwrap();
        assert_eq!(
            mpn,
            CanonicalProductCode::Mpn {
                brand: "LEDGER".to_string(),
                part_number: "NANO-S-PLUS".to_string(),
            }
        );
        assert!(CanonicalProductCode::mpn("   ", "ABC").is_err());
        assert!(CanonicalProductCode::mpn("ACME", "bad\npart").is_err());

        // SpecDigest non-zero enforcement.
        assert!(CanonicalProductCode::spec_digest([0u8; 32]).is_err());
        assert!(CanonicalProductCode::spec_digest([0x5a; 32]).is_ok());

        // Deterministic canonical_sku_id across equivalent unpadded & padded GTIN inputs.
        let c1 = CanonicalProductCard::new(
            CanonicalProductCode::Gtin14("036000291452".to_string()),
            "Hardware Signing Device".to_string(),
            "hardware_wallets".to_string(),
            [0x42; 32],
        )
        .unwrap();
        let c2 = CanonicalProductCard::new(
            CanonicalProductCode::Gtin14("00036000291452".to_string()),
            "Hardware Signing Device".to_string(),
            "hardware_wallets".to_string(),
            [0x42; 32],
        )
        .unwrap();
        assert_eq!(c1.canonical_sku_id, c2.canonical_sku_id);
        c1.verify().unwrap();

        // Tampered SKU ID fails verify.
        let mut tampered = c1.clone();
        tampered.canonical_sku_id[0] ^= 0x01;
        assert!(tampered.verify().is_err());
    }

    #[test]
    fn ad_free_comparison_merges_shipped_local_digital_filters_revoked_and_held_vaults() {
        let seed_sk = sk(1);
        let trusted_sk = sk(2);
        let untrusted_sk = sk(3);
        let local_sk = sk(4);
        let digital_sk = sk(5);
        let revoked_sk = sk(6);
        let held_vault_sk = sk(7);
        let disputed_vault_sk = sk(8);
        let arbiter_sk = sk(9);

        let wot = build_wot_with_trusted_and_revoked(
            &seed_sk,
            trusted_sk.compressed_pubkey(),
            revoked_sk.compressed_pubkey(),
        );

        let mut vaults = BTreeMap::new();
        let active_vault =
            PropertyVault::enroll("vault-ok", trusted_sk.compressed_pubkey(), vec![]).unwrap();
        vaults.insert(active_vault.vault_id.clone(), active_vault);

        let mut held_vault =
            PropertyVault::enroll("vault-held", held_vault_sk.compressed_pubkey(), vec![]).unwrap();
        held_vault
            .place_legal_hold(LegalHold {
                hold_id: "hold-1".to_string(),
                placed_by: arbiter_sk.compressed_pubkey(),
                reason: "stolen serial claim".to_string(),
                placed_unix: NOW - 10,
            })
            .unwrap();
        vaults.insert(held_vault.vault_id.clone(), held_vault);

        let mut disputed_vault = PropertyVault::enroll(
            "vault-disputed",
            disputed_vault_sk.compressed_pubkey(),
            vec![],
        )
        .unwrap();
        disputed_vault
            .file_disputed_claim("disp-1", Some(arbiter_sk.compressed_pubkey()))
            .unwrap();
        vaults.insert(disputed_vault.vault_id.clone(), disputed_vault);

        let card = CanonicalProductCard::new(
            CanonicalProductCode::gtin14("4006381333931").unwrap(),
            "Mastercoin Sovereign Hardware Node".to_string(),
            "electronics".to_string(),
            [0xaa; 32],
        )
        .unwrap();
        let sku_id = card.canonical_sku_id;

        let mut index = UniversalProductIndex::new();
        index.register_product(card).unwrap();

        // 1. Trusted shipped seller with active vault (10_000 + 500 = 10_500, DirectZeroFee).
        let o_trusted = make_signed_offer(
            &trusted_sk,
            sku_id,
            "electronics",
            1,
            31,
            "USDT",
            10_000,
            5,
            OfferCondition::New,
            FulfillmentOption::Shipped {
                carrier_code: "DHL".to_string(),
                service_level: "Express 2-Day".to_string(),
                shipping_atomic: 500,
                eta_min_hours: 24,
                eta_max_hours: 48,
                ships_from_region: "US-CA".to_string(),
                supports_blind_label: true,
                carrier_oracle_pubkey: None,
            },
            150,
            Some("vault-ok".to_string()),
            NOW - 60,
            NOW + 3_600,
        );
        // 2. Untrusted shipped seller slightly cheaper raw price (9_500 + 400 + 190 escrow fee = 10_090).
        let o_untrusted = make_signed_offer(
            &untrusted_sk,
            sku_id,
            "electronics",
            2,
            31,
            "USDT",
            9_500,
            5,
            OfferCondition::New,
            FulfillmentOption::Shipped {
                carrier_code: "USPS".to_string(),
                service_level: "Ground".to_string(),
                shipping_atomic: 400,
                eta_min_hours: 72,
                eta_max_hours: 120,
                ships_from_region: "US-TX".to_string(),
                supports_blind_label: true,
                carrier_oracle_pubkey: None,
            },
            200,
            Some("vault-missing-unregistered".to_string()),
            NOW - 60,
            NOW + 3_600,
        );
        // 3. Brick-and-mortar LocalPickup (10_800, ready in 30 mins -> 1h).
        let o_local = make_signed_offer(
            &local_sk,
            sku_id,
            "electronics",
            3,
            31,
            "USDT",
            10_800,
            2,
            OfferCondition::New,
            FulfillmentOption::LocalPickup {
                geohash_prefix: "9q8yyk".to_string(),
                pickup_radius_km: 5,
                ready_within_mins: 30,
                pickup_label: "Mission District Hardware Desk".to_string(),
            },
            0,
            None,
            NOW - 60,
            NOW + 3_600,
        );
        // 4. InstantDigital voucher (11_000, 0h ETA).
        let o_digital = make_signed_offer(
            &digital_sk,
            sku_id,
            "electronics",
            4,
            31,
            "USDT",
            11_000,
            10,
            OfferCondition::Digital,
            FulfillmentOption::InstantDigital {
                delivery_mode: "signed-voucher-code".to_string(),
            },
            0,
            None,
            NOW - 60,
            NOW + 3_600,
        );
        // 5. Revoked seller (super cheap decoy 1_000 -> MUST be excluded!).
        let o_revoked = make_signed_offer(
            &revoked_sk,
            sku_id,
            "electronics",
            5,
            31,
            "USDT",
            1_000,
            10,
            OfferCondition::New,
            FulfillmentOption::Shipped {
                carrier_code: "UPS".to_string(),
                service_level: "Next Day".to_string(),
                shipping_atomic: 0,
                eta_min_hours: 12,
                eta_max_hours: 24,
                ships_from_region: "US-NY".to_string(),
                supports_blind_label: false,
                carrier_oracle_pubkey: None,
            },
            0,
            None,
            NOW - 60,
            NOW + 3_600,
        );
        // 6. Legal-held vault seller (MUST be excluded!).
        let o_held = make_signed_offer(
            &held_vault_sk,
            sku_id,
            "electronics",
            6,
            31,
            "USDT",
            2_000,
            1,
            OfferCondition::UsedLikeNew,
            FulfillmentOption::Shipped {
                carrier_code: "UPS".to_string(),
                service_level: "Ground".to_string(),
                shipping_atomic: 0,
                eta_min_hours: 48,
                eta_max_hours: 72,
                ships_from_region: "US-FL".to_string(),
                supports_blind_label: false,
                carrier_oracle_pubkey: None,
            },
            0,
            Some("vault-held".to_string()),
            NOW - 60,
            NOW + 3_600,
        );
        // 7. Disputed vault seller (MUST be excluded!).
        let o_disputed = make_signed_offer(
            &disputed_vault_sk,
            sku_id,
            "electronics",
            7,
            31,
            "USDT",
            2_500,
            1,
            OfferCondition::UsedGood,
            FulfillmentOption::Shipped {
                carrier_code: "UPS".to_string(),
                service_level: "Ground".to_string(),
                shipping_atomic: 0,
                eta_min_hours: 48,
                eta_max_hours: 72,
                ships_from_region: "US-WA".to_string(),
                supports_blind_label: false,
                carrier_oracle_pubkey: None,
            },
            0,
            Some("vault-disputed".to_string()),
            NOW - 60,
            NOW + 3_600,
        );

        for o in [
            o_trusted.clone(),
            o_untrusted.clone(),
            o_local.clone(),
            o_digital.clone(),
            o_revoked,
            o_held,
            o_disputed,
        ] {
            index.upsert_offer(o, NOW).unwrap();
        }

        // BestTrustAdjustedValue: trusted seller with active vault wins despite slightly higher raw price.
        let best = index
            .compare_offers(
                &sku_id,
                1,
                &wot,
                &vaults,
                ComparisonSortMode::BestTrustAdjustedValue,
                None,
                None,
                NOW,
            )
            .unwrap();
        assert_eq!(best.len(), 4);
        assert_eq!(best[0].offer.offer_id, o_trusted.offer_id);
        assert!(best[0].provenance_verified);
        assert_eq!(best[0].recommended_lane, CheckoutLane::DirectZeroFee);
        // Missing vault must NEVER be marked provenance_verified!
        let untrusted_entry = best
            .iter()
            .find(|c| c.offer.offer_id == o_untrusted.offer_id)
            .unwrap();
        assert!(!untrusted_entry.provenance_verified);
        assert_eq!(
            untrusted_entry.recommended_lane,
            CheckoutLane::ProtectedEscrow2Of3
        );

        // LowestLandedPrice: untrusted (10_090) < trusted (10_500) < local (10_800) < digital (11_000).
        let cheapest = index
            .compare_offers(
                &sku_id,
                1,
                &wot,
                &vaults,
                ComparisonSortMode::LowestLandedPrice,
                None,
                None,
                NOW,
            )
            .unwrap();
        assert_eq!(cheapest[0].offer.offer_id, o_untrusted.offer_id);
        assert_eq!(cheapest[0].landed_total_atomic, 10_090);
        assert_eq!(cheapest[1].offer.offer_id, o_trusted.offer_id);
        assert_eq!(cheapest[1].landed_total_atomic, 10_500);

        // FastestDelivery: digital (0h) < local (1h) < trusted (48h) < untrusted (120h).
        let fastest = index
            .compare_offers(
                &sku_id,
                1,
                &wot,
                &vaults,
                ComparisonSortMode::FastestDelivery,
                None,
                None,
                NOW,
            )
            .unwrap();
        assert_eq!(fastest[0].offer.offer_id, o_digital.offer_id);
        assert_eq!(fastest[1].offer.offer_id, o_local.offer_id);
        assert_eq!(fastest[2].offer.offer_id, o_trusted.offer_id);

        // LocalPickupFirst: local pickup always first.
        let local_first = index
            .compare_offers(
                &sku_id,
                1,
                &wot,
                &vaults,
                ComparisonSortMode::LocalPickupFirst,
                None,
                None,
                NOW,
            )
            .unwrap();
        assert_eq!(local_first[0].offer.offer_id, o_local.offer_id);

        // Geohash prefix filter returns only matching local inventory.
        let sf_only = index
            .compare_offers(
                &sku_id,
                1,
                &wot,
                &vaults,
                ComparisonSortMode::LowestLandedPrice,
                Some("9q8y"),
                None,
                NOW,
            )
            .unwrap();
        assert_eq!(sf_only.len(), 1);
        assert_eq!(sf_only[0].offer.offer_id, o_local.offer_id);

        // HighestWotTrust ranks Trusted seller first.
        let wot_top = index
            .compare_offers(
                &sku_id,
                1,
                &wot,
                &vaults,
                ComparisonSortMode::HighestWotTrust,
                None,
                None,
                NOW,
            )
            .unwrap();
        assert_eq!(wot_top[0].offer.offer_id, o_trusted.offer_id);
        assert_eq!(wot_top[0].seller_verdict, TrustVerdict::Trusted);

        // Max landed cap filters out pricier offers.
        let capped = index
            .compare_offers(
                &sku_id,
                1,
                &wot,
                &vaults,
                ComparisonSortMode::LowestLandedPrice,
                None,
                Some(10_500),
                NOW,
            )
            .unwrap();
        assert_eq!(capped.len(), 2);
    }

    // -----------------------------------------------------------------------
    // Pillar 2 Tests — Universal Multi-Seller Cart & Split Checkout Plan
    // -----------------------------------------------------------------------

    #[test]
    fn universal_cart_multi_seller_lanes_undo_and_negative_safety_checks() {
        let seed_sk = sk(10);
        let trusted_sk = sk(11);
        let escrow_sk = sk(12);
        let local_sk = sk(13);
        let digital_sk = sk(14);
        let revoked_sk = sk(15);

        let wot = build_wot_with_trusted_and_revoked(
            &seed_sk,
            trusted_sk.compressed_pubkey(),
            revoked_sk.compressed_pubkey(),
        );

        let mut vaults = BTreeMap::new();
        let active_vault =
            PropertyVault::enroll("v-trusted", trusted_sk.compressed_pubkey(), vec![]).unwrap();
        vaults.insert(active_vault.vault_id.clone(), active_vault);

        let sku1 = CanonicalProductCard::new(
            CanonicalProductCode::gtin14("036000291452").unwrap(),
            "Item A".to_string(),
            "hardware".to_string(),
            [0x11; 32],
        )
        .unwrap()
        .canonical_sku_id;
        let sku2 = CanonicalProductCard::new(
            CanonicalProductCode::isbn13("9780306406157").unwrap(),
            "Item B".to_string(),
            "books".to_string(),
            [0x22; 32],
        )
        .unwrap()
        .canonical_sku_id;

        let o_direct = make_signed_offer(
            &trusted_sk,
            sku1,
            "hardware",
            1,
            31,
            "USDT",
            5_000,
            5,
            OfferCondition::New,
            FulfillmentOption::Shipped {
                carrier_code: "DHL".to_string(),
                service_level: "Express".to_string(),
                shipping_atomic: 250,
                eta_min_hours: 24,
                eta_max_hours: 48,
                ships_from_region: "US-CA".to_string(),
                supports_blind_label: true,
                carrier_oracle_pubkey: None,
            },
            100,
            Some("v-trusted".to_string()),
            NOW - 10,
            NOW + 3_600,
        );
        let o_escrow = make_signed_offer(
            &escrow_sk,
            sku2,
            "books",
            2,
            31,
            "USDT",
            4_000,
            3,
            OfferCondition::New,
            FulfillmentOption::Shipped {
                carrier_code: "USPS".to_string(),
                service_level: "Priority".to_string(),
                shipping_atomic: 300,
                eta_min_hours: 48,
                eta_max_hours: 72,
                ships_from_region: "US-OR".to_string(),
                supports_blind_label: true,
                carrier_oracle_pubkey: None,
            },
            250, // 2.5% -> 2 * 4000 = 8000 -> fee = 200
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let o_local = make_signed_offer(
            &local_sk,
            sku1,
            "hardware",
            3,
            1,
            "OMNI",
            2_000,
            2,
            OfferCondition::OpenBox,
            FulfillmentOption::LocalPickup {
                geohash_prefix: "9q8yy".to_string(),
                pickup_radius_km: 3,
                ready_within_mins: 15,
                pickup_label: "Downtown Pickup".to_string(),
            },
            0,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let o_digital = make_signed_offer(
            &digital_sk,
            sku2,
            "books",
            4,
            1,
            "OMNI",
            1_500,
            10,
            OfferCondition::Digital,
            FulfillmentOption::InstantDigital {
                delivery_mode: "epub-key".to_string(),
            },
            0,
            None,
            NOW - 10,
            NOW + 3_600,
        );

        let mut cart = UniversalCart::new(50_000);
        cart.lines = vec![
            CartLineItem {
                offer: o_direct.clone(),
                quantity: 1,
                requested_lane: CheckoutLane::DirectZeroFee,
                use_blind_shipping_label: true,
            },
            CartLineItem {
                offer: o_escrow.clone(),
                quantity: 2,
                requested_lane: CheckoutLane::ProtectedEscrow2Of3,
                use_blind_shipping_label: true,
            },
            CartLineItem {
                offer: o_local.clone(),
                quantity: 1,
                requested_lane: CheckoutLane::LocalPickupQr,
                use_blind_shipping_label: false,
            },
            CartLineItem {
                offer: o_digital.clone(),
                quantity: 1,
                requested_lane: CheckoutLane::AtomicDigital,
                use_blind_shipping_label: false,
            },
        ];

        let plan = cart.build_checkout_plan(&wot, &vaults, NOW).unwrap();
        assert_eq!(plan.legs.len(), 4);
        assert_eq!(plan.cart_commitment, plan.compute_commitment());
        // USDT: 5250 + (8000 + 300 + 200) = 13_750; OMNI: 2000 + 1500 = 3_500.
        assert_eq!(plan.totals_by_asset.get(&(31, "USDT".to_string())), Some(&13_750));
        assert_eq!(plan.totals_by_asset.get(&(1, "OMNI".to_string())), Some(&3_500));
        // Untrusted sellers present -> automatic 45-min undo hold recommended!
        assert_eq!(plan.recommended_undo_hold_secs, DEFAULT_UNDO_HOLD_SECS);

        // Trusted-only low-value cart -> 0 undo hold; high-value trusted cart >= threshold -> 45-min undo hold.
        let mut trusted_only_cart = UniversalCart::new(10_000);
        trusted_only_cart.lines.push(CartLineItem {
            offer: o_direct.clone(),
            quantity: 1,
            requested_lane: CheckoutLane::DirectZeroFee,
            use_blind_shipping_label: true,
        });
        let p_low = trusted_only_cart
            .build_checkout_plan(&wot, &vaults, NOW)
            .unwrap();
        assert_eq!(p_low.recommended_undo_hold_secs, 0);

        trusted_only_cart.undo_threshold_atomic = 5_000;
        let p_high = trusted_only_cart
            .build_checkout_plan(&wot, &vaults, NOW)
            .unwrap();
        assert_eq!(p_high.recommended_undo_hold_secs, DEFAULT_UNDO_HOLD_SECS);

        // Negative: duplicate offer_id rejected.
        let mut dup_cart = UniversalCart::new(0);
        dup_cart.lines = vec![
            CartLineItem {
                offer: o_direct.clone(),
                quantity: 1,
                requested_lane: CheckoutLane::DirectZeroFee,
                use_blind_shipping_label: false,
            },
            CartLineItem {
                offer: o_direct.clone(),
                quantity: 1,
                requested_lane: CheckoutLane::DirectZeroFee,
                use_blind_shipping_label: false,
            },
        ];
        assert!(dup_cart.build_checkout_plan(&wot, &vaults, NOW).is_err());

        // Negative: mismatched lane vs fulfillment rejected (LocalPickupQr on Shipped, AtomicDigital on LocalPickup, blind label on Digital).
        let mut bad_lane = UniversalCart::new(0);
        bad_lane.lines = vec![CartLineItem {
            offer: o_direct.clone(),
            quantity: 1,
            requested_lane: CheckoutLane::LocalPickupQr,
            use_blind_shipping_label: false,
        }];
        assert!(bad_lane.build_checkout_plan(&wot, &vaults, NOW).is_err());

        bad_lane.lines = vec![CartLineItem {
            offer: o_local.clone(),
            quantity: 1,
            requested_lane: CheckoutLane::AtomicDigital,
            use_blind_shipping_label: false,
        }];
        assert!(bad_lane.build_checkout_plan(&wot, &vaults, NOW).is_err());

        bad_lane.lines = vec![CartLineItem {
            offer: o_digital.clone(),
            quantity: 1,
            requested_lane: CheckoutLane::AtomicDigital,
            use_blind_shipping_label: true,
        }];
        assert!(bad_lane.build_checkout_plan(&wot, &vaults, NOW).is_err());

        // Negative: Omni MAX_INT_8_BYTES overflow across two legs rejected.
        let half_plus = (MAX_OMNI_ATOMIC_AMOUNT / 2) + 100;
        let o_huge_1 = make_signed_offer(
            &trusted_sk,
            sku1,
            "hardware",
            50,
            31,
            "USDT",
            half_plus,
            1,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "key".to_string(),
            },
            0,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let o_huge_2 = make_signed_offer(
            &trusted_sk,
            sku1,
            "hardware",
            51,
            31,
            "USDT",
            half_plus,
            1,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "key".to_string(),
            },
            0,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let mut overflow_cart = UniversalCart::new(0);
        overflow_cart.lines = vec![
            CartLineItem {
                offer: o_huge_1,
                quantity: 1,
                requested_lane: CheckoutLane::AtomicDigital,
                use_blind_shipping_label: false,
            },
            CartLineItem {
                offer: o_huge_2,
                quantity: 1,
                requested_lane: CheckoutLane::AtomicDigital,
                use_blind_shipping_label: false,
            },
        ];
        assert!(overflow_cart.build_checkout_plan(&wot, &vaults, NOW).is_err());

        // Negative: legal hold placed on vault blocks checkout fail-closed.
        let mut held_vaults = vaults.clone();
        held_vaults
            .get_mut("v-trusted")
            .unwrap()
            .place_legal_hold(LegalHold {
                hold_id: "h-court".to_string(),
                placed_by: seed_sk.compressed_pubkey(),
                reason: "freeze".to_string(),
                placed_unix: NOW - 1,
            })
            .unwrap();
        assert!(trusted_only_cart
            .build_checkout_plan(&wot, &held_vaults, NOW)
            .is_err());
    }

    // -----------------------------------------------------------------------
    // Pillar 3 Tests — Agentic Shopping Mandates & Prompt-Injection Defenses
    // -----------------------------------------------------------------------

    #[test]
    fn agentic_shopping_mandate_happy_path_revocation_and_prompt_injection_blocks() {
        let owner_sk = sk(20);
        let agent_sk = sk(21);
        let seed_sk = sk(22);
        let trusted_seller = sk(23);
        let untrusted_seller = sk(24);

        let wot = build_wot_with_trusted_and_revoked(
            &seed_sk,
            trusted_seller.compressed_pubkey(),
            sk(25).compressed_pubkey(),
        );
        let vaults = BTreeMap::new();

        let sku_groceries = CanonicalProductCard::new(
            CanonicalProductCode::gtin14("036000291452").unwrap(),
            "Organic Oats".to_string(),
            "groceries".to_string(),
            [0x01; 32],
        )
        .unwrap()
        .canonical_sku_id;
        let sku_giftcard = CanonicalProductCard::new(
            CanonicalProductCode::spec_digest([0x99; 32]).unwrap(),
            "Gift Card Smuggle".to_string(),
            "gift_cards".to_string(),
            [0x02; 32],
        )
        .unwrap()
        .canonical_sku_id;

        let mandate_id = AgentShoppingMandate::derive_mandate_id(
            &owner_sk.compressed_pubkey(),
            &agent_sk.compressed_pubkey(),
            &[0x77; 32],
        );

        let mut mandate = AgentShoppingMandate {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id,
            owner_pubkey: owner_sk.compressed_pubkey(),
            agent_pubkey: agent_sk.compressed_pubkey(),
            network: "regtest".to_string(),
            property_id: 31,
            settle_asset: "USDT".to_string(),
            max_per_order_atomic: 10_000,
            max_cumulative_atomic: 15_000,
            allowed_categories: vec!["groceries".to_string()],
            allowed_sku_ids: vec![sku_groceries],
            require_wot_trusted_for_direct: true,
            force_escrow_above_atomic: 6_000,
            force_undo_window_secs: 1_800,
            require_blind_shipping: true,
            require_verified_provenance_if_vaulted: true,
            valid_from_unix: NOW - 100,
            expires_at_unix: NOW + 86_400,
            owner_signature: Vec::new(),
        };
        mandate.sign(&owner_sk).unwrap();

        let mut ledger = AgentMandateLedger::new();
        ledger.register_mandate(mandate.clone(), NOW).unwrap();

        // Offer 1: Trusted seller, groceries, 5_000 + 500 = 5_500 (<= force_escrow_above 6_000), blind shipping on.
        let o_valid = make_signed_offer(
            &trusted_seller,
            sku_groceries,
            "groceries",
            1,
            31,
            "USDT",
            5_000,
            10,
            OfferCondition::New,
            FulfillmentOption::Shipped {
                carrier_code: "DHL".to_string(),
                service_level: "Standard".to_string(),
                shipping_atomic: 500,
                eta_min_hours: 24,
                eta_max_hours: 48,
                ships_from_region: "US-CA".to_string(),
                supports_blind_label: true,
                carrier_oracle_pubkey: None,
            },
            100,
            None,
            NOW - 10,
            NOW + 3_600,
        );

        let mut cart = UniversalCart::new(0);
        cart.lines.push(CartLineItem {
            offer: o_valid.clone(),
            quantity: 1,
            requested_lane: CheckoutLane::DirectZeroFee,
            use_blind_shipping_label: true,
        });
        let plan_ok = cart.build_checkout_plan(&wot, &vaults, NOW).unwrap();

        let mut order1 = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id,
            order_nonce: [0x11; 32],
            cart_commitment: plan_ok.cart_commitment,
            total_landed_atomic: 5_500,
            requested_undo_hold_secs: 1_800,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        order1.sign(&agent_sk).unwrap();

        let auth1 = ledger
            .authorize_purchase(&order1, &cart, &wot, &vaults, NOW)
            .unwrap();
        assert_eq!(auth1.approved_atomic, 5_500);
        assert_eq!(auth1.remaining_cumulative_atomic, 9_500);
        assert_eq!(ledger.spent_cumulative(&mandate_id), Some(5_500));
        assert_eq!(ledger.used_nonce_count(&mandate_id), Some(1));

        // Adversarial 1: Replay exact order_nonce -> rejected, state unchanged.
        assert!(ledger
            .authorize_purchase(&order1, &cart, &wot, &vaults, NOW)
            .is_err());
        assert_eq!(ledger.spent_cumulative(&mandate_id), Some(5_500));

        // Adversarial 2: Prompt-injection cart smuggling (valid groceries + smuggled gift_cards).
        let o_smuggle = make_signed_offer(
            &trusted_seller,
            sku_giftcard,
            "gift_cards",
            2,
            31,
            "USDT",
            1_000,
            10,
            OfferCondition::Digital,
            FulfillmentOption::InstantDigital {
                delivery_mode: "code".to_string(),
            },
            0,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let mut smuggle_cart = UniversalCart::new(0);
        smuggle_cart.lines = vec![
            CartLineItem {
                offer: o_valid.clone(),
                quantity: 1,
                requested_lane: CheckoutLane::DirectZeroFee,
                use_blind_shipping_label: true,
            },
            CartLineItem {
                offer: o_smuggle,
                quantity: 1,
                requested_lane: CheckoutLane::AtomicDigital,
                use_blind_shipping_label: false,
            },
        ];
        let plan_smuggle = smuggle_cart
            .build_checkout_plan(&wot, &vaults, NOW)
            .unwrap();
        let mut order_smuggle = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id,
            order_nonce: [0x12; 32],
            cart_commitment: plan_smuggle.cart_commitment,
            total_landed_atomic: 6_500,
            requested_undo_hold_secs: 1_800,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        order_smuggle.sign(&agent_sk).unwrap();
        assert!(ledger
            .authorize_purchase(&order_smuggle, &smuggle_cart, &wot, &vaults, NOW)
            .is_err());
        // Failed authorization MUST NOT consume nonce or cumulative spend!
        assert_eq!(ledger.spent_cumulative(&mandate_id), Some(5_500));
        assert_eq!(ledger.used_nonce_count(&mandate_id), Some(1));

        // Adversarial 3: Bypass require_wot_trusted_for_direct with untrusted seller on DirectZeroFee.
        let o_untrusted = make_signed_offer(
            &untrusted_seller,
            sku_groceries,
            "groceries",
            3,
            31,
            "USDT",
            2_000,
            5,
            OfferCondition::New,
            FulfillmentOption::Shipped {
                carrier_code: "DHL".to_string(),
                service_level: "Std".to_string(),
                shipping_atomic: 100,
                eta_min_hours: 24,
                eta_max_hours: 48,
                ships_from_region: "US-CA".to_string(),
                supports_blind_label: true,
                carrier_oracle_pubkey: None,
            },
            100,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let mut direct_untrusted_cart = UniversalCart::new(0);
        direct_untrusted_cart.lines.push(CartLineItem {
            offer: o_untrusted.clone(),
            quantity: 1,
            requested_lane: CheckoutLane::DirectZeroFee,
            use_blind_shipping_label: true,
        });
        let plan_du = direct_untrusted_cart
            .build_checkout_plan(&wot, &vaults, NOW)
            .unwrap();
        let mut order_du = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id,
            order_nonce: [0x13; 32],
            cart_commitment: plan_du.cart_commitment,
            total_landed_atomic: 2_100,
            requested_undo_hold_secs: 1_800,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        order_du.sign(&agent_sk).unwrap();
        assert!(ledger
            .authorize_purchase(&order_du, &direct_untrusted_cart, &wot, &vaults, NOW)
            .is_err());
        assert_eq!(ledger.spent_cumulative(&mandate_id), Some(5_500));
        assert_eq!(ledger.used_nonce_count(&mandate_id), Some(1));

        // Adversarial 4: Exceed force_escrow_above_atomic (6_000) on DirectZeroFee even with Trusted seller.
        let o_expensive = make_signed_offer(
            &trusted_seller,
            sku_groceries,
            "groceries",
            4,
            31,
            "USDT",
            6_500,
            5,
            OfferCondition::New,
            FulfillmentOption::Shipped {
                carrier_code: "DHL".to_string(),
                service_level: "Std".to_string(),
                shipping_atomic: 500,
                eta_min_hours: 24,
                eta_max_hours: 48,
                ships_from_region: "US-CA".to_string(),
                supports_blind_label: true,
                carrier_oracle_pubkey: None,
            },
            100,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let mut force_esc_cart = UniversalCart::new(0);
        force_esc_cart.lines.push(CartLineItem {
            offer: o_expensive.clone(),
            quantity: 1,
            requested_lane: CheckoutLane::DirectZeroFee,
            use_blind_shipping_label: true,
        });
        let plan_fe = force_esc_cart
            .build_checkout_plan(&wot, &vaults, NOW)
            .unwrap();
        let mut order_fe = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id,
            order_nonce: [0x14; 32],
            cart_commitment: plan_fe.cart_commitment,
            total_landed_atomic: 7_000,
            requested_undo_hold_secs: 1_800,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        order_fe.sign(&agent_sk).unwrap();
        assert!(ledger
            .authorize_purchase(&order_fe, &force_esc_cart, &wot, &vaults, NOW)
            .is_err());

        // Adversarial 5: Omit require_blind_shipping -> rejected.
        let mut no_blind_cart = UniversalCart::new(0);
        no_blind_cart.lines.push(CartLineItem {
            offer: o_valid.clone(),
            quantity: 1,
            requested_lane: CheckoutLane::DirectZeroFee,
            use_blind_shipping_label: false,
        });
        let plan_nb = no_blind_cart
            .build_checkout_plan(&wot, &vaults, NOW)
            .unwrap();
        let mut order_nb = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id,
            order_nonce: [0x15; 32],
            cart_commitment: plan_nb.cart_commitment,
            total_landed_atomic: 5_500,
            requested_undo_hold_secs: 1_800,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        order_nb.sign(&agent_sk).unwrap();
        assert!(ledger
            .authorize_purchase(&order_nb, &no_blind_cart, &wot, &vaults, NOW)
            .is_err());

        // Adversarial 6: Lower requested_undo_hold_secs below force_undo_window_secs -> rejected.
        let mut order_low_undo = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id,
            order_nonce: [0x16; 32],
            cart_commitment: plan_ok.cart_commitment,
            total_landed_atomic: 5_500,
            requested_undo_hold_secs: 600,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        order_low_undo.sign(&agent_sk).unwrap();
        assert!(ledger
            .authorize_purchase(&order_low_undo, &cart, &wot, &vaults, NOW)
            .is_err());

        // Adversarial 7: Mismatched cart_commitment -> rejected.
        let mut order_bad_commit = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id,
            order_nonce: [0x17; 32],
            cart_commitment: [0xfe; 32],
            total_landed_atomic: 5_500,
            requested_undo_hold_secs: 1_800,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        order_bad_commit.sign(&agent_sk).unwrap();
        assert!(ledger
            .authorize_purchase(&order_bad_commit, &cart, &wot, &vaults, NOW)
            .is_err());

        // Confirm none of the 6 failed attacks mutated spent_cumulative or used_nonces!
        assert_eq!(ledger.spent_cumulative(&mandate_id), Some(5_500));
        assert_eq!(ledger.used_nonce_count(&mandate_id), Some(1));

        // Second legitimate order using ProtectedEscrow2Of3 for 7_065 (5_500 + 7_065 = 12_565 <= 15_000).
        let mut esc_ok_cart = UniversalCart::new(0);
        esc_ok_cart.lines.push(CartLineItem {
            offer: o_expensive,
            quantity: 1,
            requested_lane: CheckoutLane::ProtectedEscrow2Of3,
            use_blind_shipping_label: true,
        });
        let plan_esc_ok = esc_ok_cart
            .build_checkout_plan(&wot, &vaults, NOW)
            .unwrap();
        let mut order2 = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id,
            order_nonce: [0x18; 32],
            cart_commitment: plan_esc_ok.cart_commitment,
            total_landed_atomic: 7_065,
            requested_undo_hold_secs: 1_800,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        order2.sign(&agent_sk).unwrap();
        let auth2 = ledger
            .authorize_purchase(&order2, &esc_ok_cart, &wot, &vaults, NOW)
            .unwrap();
        assert_eq!(auth2.remaining_cumulative_atomic, 2_435);

        // 1-Tap Owner Revocation immediately blocks all further orders.
        let mut revoke = SignedMandateRevocation {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id,
            owner_pubkey: owner_sk.compressed_pubkey(),
            revoked_at_unix: NOW + 5,
            reason: "agent behaved unexpectedly".to_string(),
            owner_signature: Vec::new(),
        };
        revoke.sign(&owner_sk).unwrap();
        ledger.revoke_mandate(revoke, NOW + 5).unwrap();
        assert_eq!(ledger.is_revoked(&mandate_id), Some(true));

        let plan_after_revoke = cart.build_checkout_plan(&wot, &vaults, NOW + 10).unwrap();
        let mut order3 = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id,
            order_nonce: [0x19; 32],
            cart_commitment: plan_after_revoke.cart_commitment,
            total_landed_atomic: 5_500,
            requested_undo_hold_secs: 1_800,
            created_at_unix: NOW + 10,
            agent_signature: Vec::new(),
        };
        order3.sign(&agent_sk).unwrap();
        assert!(ledger
            .authorize_purchase(&order3, &cart, &wot, &vaults, NOW + 10)
            .is_err());
    }

    // -----------------------------------------------------------------------
    // Pillar 4A Tests — Privacy-Preserving Blind Carrier Shipping Labels
    // -----------------------------------------------------------------------

    #[test]
    fn blind_shipping_label_hides_pii_from_merchant_and_rejects_tampering() {
        let buyer_eph_sk = sk(30);
        let carrier_sk = sk(31);
        let seller_sk = sk(32);

        let offer_id = [0xaa; 32];
        let cart_commitment = [0xbb; 32];
        let dest = BlindDestinationPayload {
            recipient_name: "Alice Nakamoto".to_string(),
            street_line: "742 Evergreen Terrace".to_string(),
            city: "San Francisco".to_string(),
            postal_code: "94107".to_string(),
            contact_or_locker: "LOCKER-SF-09".to_string(),
        };

        let req = BlindShippingLabelRequest::create_encrypted(
            offer_id,
            cart_commitment,
            &buyer_eph_sk,
            &carrier_sk.compressed_pubkey(),
            [0x44; 16],
            &dest,
            1_000,
            NOW - 10,
            NOW + 3_600,
        )
        .unwrap();

        // Over-budget postage MUST be rejected!
        assert!(BlindShippingLabel::issue_from_request(
            &req,
            &carrier_sk,
            "TRK-999".to_string(),
            "US-WEST-HUB-04".to_string(),
            1_001,
            NOW,
            NOW + 3_600,
            NOW,
        )
        .is_err());

        // Carrier issues valid blind label within budget.
        let label = BlindShippingLabel::issue_from_request(
            &req,
            &carrier_sk,
            "TRK-2026-0001".to_string(),
            "US-WEST-HUB-04".to_string(),
            850,
            NOW,
            NOW + 3_600,
            NOW,
        )
        .unwrap();

        let trusted_carriers = [carrier_sk.compressed_pubkey()];

        // Merchant verifies label binding against pinned trusted carrier without learning PII.
        label
            .verify_for_merchant(&offer_id, &cart_commitment, &trusted_carriers, NOW)
            .unwrap();

        // Seller CANNOT decrypt encrypted_destination mathematically!
        assert!(decrypt_commerce_memo(&seller_sk, &label.encrypted_destination).is_err());
        assert!(label.decrypt_destination(&seller_sk).is_err());

        // Carrier sorting hub decrypts exact destination.
        let decrypted = label.decrypt_destination(&carrier_sk).unwrap();
        assert_eq!(decrypted, dest);

        // Negative: mismatched offer_id or cart_commitment fails merchant verification.
        assert!(label
            .verify_for_merchant(&[0xac; 32], &cart_commitment, &trusted_carriers, NOW)
            .is_err());
        assert!(label
            .verify_for_merchant(&offer_id, &[0xbc; 32], &trusted_carriers, NOW)
            .is_err());

        // Negative: tampered encrypted envelope fails envelope_digest check.
        let mut tampered_env = label.clone();
        tampered_env.encrypted_destination.ciphertext[0] ^= 0x01;
        assert!(tampered_env
            .verify_for_merchant(&offer_id, &cart_commitment, &trusted_carriers, NOW)
            .is_err());
        assert!(tampered_env.decrypt_destination(&carrier_sk).is_err());

        // Negative: expired label fails verification.
        assert!(label
            .verify_for_merchant(&offer_id, &cart_commitment, &trusted_carriers, NOW + 3_601)
            .is_err());
    }

    // -----------------------------------------------------------------------
    // Pillar 4B Tests — 1-Tap Circular Resale Attestation
    // -----------------------------------------------------------------------

    #[test]
    fn circular_resale_attestation_verifies_merkle_proof_vault_and_blocks_forgeries() {
        let witness_sk = sk(40);
        let wrong_witness_sk = sk(41);
        let receipt_signer_sk = sk(42);
        let reseller_sk = sk(43);
        let other_seller_sk = sk(44);
        let arbiter_sk = sk(45);

        let manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
            key_id: "witness-gen-1".to_string(),
            generation: 1,
            pubkey: witness_sk.compressed_pubkey(),
        })
        .unwrap();
        let wrong_manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
            key_id: "rogue-witness".to_string(),
            generation: 1,
            pubkey: wrong_witness_sk.compressed_pubkey(),
        })
        .unwrap();
        let trusted_signers = [receipt_signer_sk.compressed_pubkey()];

        let sku_id = CanonicalProductCard::new(
            CanonicalProductCode::mpn("Sony", "WH-1000XM5").unwrap(),
            "Noise Cancelling Headphones".to_string(),
            "audio".to_string(),
            [0x33; 32],
        )
        .unwrap()
        .canonical_sku_id;

        let provenance_memo_hash = compute_purchase_provenance_memo_hash(
            &reseller_sk.compressed_pubkey(),
            &sku_id,
            Some("vault-item-77"),
        )
        .unwrap();

        // Build settlement journal with sibling private trades (seq 0 & 2) and buyer's purchase (seq 1).
        let mut journal = SettlementJournal::new();
        journal
            .append_posting(JournalPostingInput {
                receipt_id: [0x01; 32],
                funding_outpoint: OutPoint {
                    txid: [0x10; 32],
                    vout: 0,
                },
                property_id: 31,
                buyer_refund: 0,
                seller_payout: 999_000,
                captured_fee: 1_000,
                memo_hash: [0xaa; 32],
            })
            .unwrap();
        let purchase_receipt_id = [0x02; 32];
        let purchase_outpoint = OutPoint {
            txid: [0x20; 32],
            vout: 1,
        };
        journal
            .append_posting(JournalPostingInput {
                receipt_id: purchase_receipt_id,
                funding_outpoint: purchase_outpoint.clone(),
                property_id: 31,
                buyer_refund: 0,
                seller_payout: 49_500,
                captured_fee: 500,
                memo_hash: provenance_memo_hash,
            })
            .unwrap();
        journal
            .append_posting(JournalPostingInput {
                receipt_id: [0x03; 32],
                funding_outpoint: OutPoint {
                    txid: [0x30; 32],
                    vout: 0,
                },
                property_id: 31,
                buyer_refund: 0,
                seller_payout: 250_000,
                captured_fee: 0,
                memo_hash: [0xcc; 32],
            })
            .unwrap();

        let checkpoint =
            SignedWitnessCheckpoint::sign_v1(&journal, 3, NOW - 500, &witness_sk).unwrap();
        let proof = sign_and_export_selective_receipt_proof(
            &journal,
            &checkpoint,
            &manifest,
            purchase_receipt_id,
            purchase_outpoint,
            31,
            [0x55; 32],
            50_000,
            0,
            49_500,
            500,
            vec![1],
            NOW - 400,
            &receipt_signer_sk,
        )
        .unwrap();

        let vault = PropertyVault::enroll(
            "vault-item-77",
            reseller_sk.compressed_pubkey(),
            vec![],
        )
        .unwrap();

        let resale_offer = make_signed_offer(
            &reseller_sk,
            sku_id,
            "audio",
            88,
            31,
            "USDT",
            32_000,
            1,
            OfferCondition::UsedLikeNew,
            FulfillmentOption::Shipped {
                carrier_code: "UPS".to_string(),
                service_level: "2-Day".to_string(),
                shipping_atomic: 600,
                eta_min_hours: 24,
                eta_max_hours: 48,
                ships_from_region: "US-NY".to_string(),
                supports_blind_label: true,
                carrier_oracle_pubkey: None,
            },
            150,
            Some("vault-item-77".to_string()),
            NOW - 20,
            NOW + 7_200,
        );

        // Happy path: create & validate circular resale attestation bound to resale_offer.
        let att = CircularResaleAttestation::create_verified(
            &reseller_sk,
            reseller_sk.compressed_pubkey(),
            &proof,
            &trusted_signers,
            &manifest,
            Some(&vault),
            sku_id,
            OfferCondition::UsedLikeNew,
            resale_offer.offer_id,
            NOW - 10,
        )
        .unwrap();

        att.validate_circular_resale_listing(
            &resale_offer,
            &proof,
            &trusted_signers,
            &manifest,
            Some(&vault),
            NOW,
        )
        .unwrap();

        // Negative 1: Tampered Merkle inclusion path rejected.
        let mut tampered_proof = proof.clone();
        tampered_proof.disclosed_entries[0].inclusion_path[0] = "0".repeat(64);
        assert!(att
            .verify(&tampered_proof, &trusted_signers, &manifest, Some(&vault), NOW)
            .is_err());

        // Negative 2: Wrong caller-pinned OrderedTrustManifest rejected.
        assert!(att
            .verify(&proof, &trusted_signers, &wrong_manifest, Some(&vault), NOW)
            .is_err());

        // Negative 3: Vault under LegalHold rejected.
        let mut held_vault = vault.clone();
        held_vault
            .place_legal_hold(LegalHold {
                hold_id: "hold-theft".to_string(),
                placed_by: arbiter_sk.compressed_pubkey(),
                reason: "disputed title".to_string(),
                placed_unix: NOW - 5,
            })
            .unwrap();
        assert!(att
            .verify(&proof, &trusted_signers, &manifest, Some(&held_vault), NOW)
            .is_err());

        // Negative 4: Disputed vault rejected.
        let mut disputed_vault = vault.clone();
        disputed_vault
            .file_disputed_claim("disp-99", Some(arbiter_sk.compressed_pubkey()))
            .unwrap();
        assert!(att
            .verify(&proof, &trusted_signers, &manifest, Some(&disputed_vault), NOW)
            .is_err());

        // Negative 5: Vault transferred to another controller rejected.
        let mut sold_vault = vault.clone();
        sold_vault
            .transfer_sale(&reseller_sk, other_seller_sk.compressed_pubkey(), 32_000, NOW - 2)
            .unwrap();
        assert!(att
            .verify(&proof, &trusted_signers, &manifest, Some(&sold_vault), NOW)
            .is_err());

        // Negative 6: Cross-offer replay rejected.
        let other_offer = make_signed_offer(
            &reseller_sk,
            sku_id,
            "audio",
            89,
            31,
            "USDT",
            28_000,
            1,
            OfferCondition::UsedLikeNew,
            FulfillmentOption::Shipped {
                carrier_code: "UPS".to_string(),
                service_level: "2-Day".to_string(),
                shipping_atomic: 600,
                eta_min_hours: 24,
                eta_max_hours: 48,
                ships_from_region: "US-NY".to_string(),
                supports_blind_label: true,
                carrier_oracle_pubkey: None,
            },
            150,
            Some("vault-item-77".to_string()),
            NOW - 20,
            NOW + 7_200,
        );
        assert!(att
            .validate_circular_resale_listing(
                &other_offer,
                &proof,
                &trusted_signers,
                &manifest,
                Some(&vault),
                NOW,
            )
            .is_err());
    }

    #[test]
    fn offer_sign_no_mutation_on_error_ceiling_fee_and_index_caps() {
        let seller_sk = sk(50);
        let wrong_sk = sk(51);
        let card = CanonicalProductCard::new(
            CanonicalProductCode::gtin14("96385074").unwrap(),
            "Tiny Widget".to_string(),
            "gadgets".to_string(),
            [0x66; 32],
        )
        .unwrap();
        let sku_id = card.canonical_sku_id;

        // 1. Ceiling protection fee: subtotal=1, bps=1 (0.01%) -> must round UP to 1, never 0.
        let tiny_offer = make_signed_offer(
            &seller_sk,
            sku_id,
            "gadgets",
            1,
            31,
            "USDT",
            1,
            10,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "token".to_string(),
            },
            1,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        assert_eq!(tiny_offer.landed_total_atomic(1, true).unwrap(), (1, 0, 1));
        assert_eq!(tiny_offer.landed_total_atomic(1, false).unwrap(), (1, 0, 0));

        // 2. UniversalOfferQuote::sign leaves self completely unchanged on error (wrong key or mismatched link).
        let mut mut_offer = tiny_offer.clone();
        let orig_sig = mut_offer.seller_signature.clone();
        assert!(mut_offer.sign(&wrong_sk).is_err());
        assert_eq!(mut_offer.seller_signature, orig_sig);

        mut_offer.unit_price_atomic = 999; // mismatches payment_link.amount_atomic (1)
        assert!(mut_offer.sign(&seller_sk).is_err());
        assert_eq!(mut_offer.seller_signature, orig_sig);

        // 3. Future-dated offer beyond MAX_SHOPPING_CLOCK_SKEW_SECS fails verify.
        let future_offer = make_signed_offer(
            &seller_sk,
            sku_id,
            "gadgets",
            2,
            31,
            "USDT",
            100,
            5,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "token".to_string(),
            },
            0,
            None,
            NOW + MAX_SHOPPING_CLOCK_SKEW_SECS + 10,
            NOW + 3_600,
        );
        assert!(future_offer.verify(NOW).is_err());

        // 4. Per-seller cap (MAX_OFFERS_PER_SELLER_PER_SKU = 4) and stale offer_id update rejected.
        let mut index = UniversalProductIndex::new();
        index.register_product(card).unwrap();
        for i in 0..MAX_OFFERS_PER_SELLER_PER_SKU {
            let o = make_signed_offer(
                &seller_sk,
                sku_id,
                "gadgets",
                10 + i as u8,
                31,
                "USDT",
                100 + i as u64,
                5,
                OfferCondition::New,
                FulfillmentOption::InstantDigital {
                    delivery_mode: "token".to_string(),
                },
                0,
                None,
                NOW - 20,
                NOW + 3_600,
            );
            index.upsert_offer(o, NOW).unwrap();
        }
        // 5th distinct offer from same seller on same SKU MUST be rejected.
        let fifth = make_signed_offer(
            &seller_sk,
            sku_id,
            "gadgets",
            99,
            31,
            "USDT",
            200,
            5,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "token".to_string(),
            },
            0,
            None,
            NOW - 20,
            NOW + 3_600,
        );
        assert!(index.upsert_offer(fifth, NOW).is_err());

        // Re-inserting an existing offer_id with same or older issued_at_unix MUST be rejected.
        let stale = make_signed_offer(
            &seller_sk,
            sku_id,
            "gadgets",
            10,
            31,
            "USDT",
            100,
            5,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "token".to_string(),
            },
            0,
            None,
            NOW - 20,
            NOW + 3_600,
        );
        assert!(index.upsert_offer(stale, NOW).is_err());

        // Strictly newer issued_at_unix by same seller cleanly replaces the offer.
        let newer = make_signed_offer(
            &seller_sk,
            sku_id,
            "gadgets",
            10,
            31,
            "USDT",
            95,
            5,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "token".to_string(),
            },
            0,
            None,
            NOW - 5,
            NOW + 3_600,
        );
        index.upsert_offer(newer, NOW).unwrap();
        assert_eq!(index.offer_count_for_sku(&sku_id), MAX_OFFERS_PER_SELLER_PER_SKU);
    }

    #[test]
    fn mandate_fail_closed_bounds_tampered_plan_and_blind_payload_strict_parsing() {
        let owner_sk = sk(60);
        let agent_sk = sk(61);
        let attacker_sk = sk(62);
        let seller_sk = sk(63);
        let sku = CanonicalProductCard::new(
            CanonicalProductCode::spec_digest([0x77; 32]).unwrap(),
            "Digital Key".to_string(),
            "software".to_string(),
            [0x77; 32],
        )
        .unwrap()
        .canonical_sku_id;

        // Empty allowlist (both categories and SKUs empty) MUST fail closed!
        let mid = AgentShoppingMandate::derive_mandate_id(
            &owner_sk.compressed_pubkey(),
            &agent_sk.compressed_pubkey(),
            &[0x01; 32],
        );
        let mut bad_mandate = AgentShoppingMandate {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id: mid,
            owner_pubkey: owner_sk.compressed_pubkey(),
            agent_pubkey: agent_sk.compressed_pubkey(),
            network: "regtest".to_string(),
            property_id: 31,
            settle_asset: "USDT".to_string(),
            max_per_order_atomic: 1_000,
            max_cumulative_atomic: 5_000,
            allowed_categories: vec![],
            allowed_sku_ids: vec![],
            require_wot_trusted_for_direct: false,
            force_escrow_above_atomic: 0,
            force_undo_window_secs: 0,
            require_blind_shipping: false,
            require_verified_provenance_if_vaulted: false,
            valid_from_unix: NOW + 100,
            expires_at_unix: NOW + 3_600,
            owner_signature: Vec::new(),
        };
        assert!(bad_mandate.sign(&owner_sk).is_err());

        // owner_pubkey == agent_pubkey MUST fail closed!
        bad_mandate.allowed_categories = vec!["software".to_string()];
        bad_mandate.agent_pubkey = owner_sk.compressed_pubkey();
        assert!(bad_mandate.sign(&owner_sk).is_err());

        // Valid future-start mandate (valid_from = NOW + 100).
        bad_mandate.agent_pubkey = agent_sk.compressed_pubkey();
        bad_mandate.sign(&owner_sk).unwrap();
        let mut ledger = AgentMandateLedger::new();
        ledger.register_mandate(bad_mandate, NOW).unwrap();

        let o = make_signed_offer(
            &seller_sk,
            sku,
            "software",
            1,
            31,
            "USDT",
            500,
            5,
            OfferCondition::Digital,
            FulfillmentOption::InstantDigital {
                delivery_mode: "key".to_string(),
            },
            0,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let mut cart = UniversalCart::new(0);
        cart.lines.push(CartLineItem {
            offer: o,
            quantity: 1,
            requested_lane: CheckoutLane::AtomicDigital,
            use_blind_shipping_label: false,
        });
        let wot = WotGraph::new();
        let vaults = BTreeMap::new();
        let plan = cart.build_checkout_plan(&wot, &vaults, NOW + 120).unwrap();

        let mut order = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id: mid,
            order_nonce: [0x21; 32],
            cart_commitment: plan.cart_commitment,
            total_landed_atomic: 500,
            requested_undo_hold_secs: 0,
            created_at_unix: NOW + 120,
            agent_signature: Vec::new(),
        };
        order.sign(&agent_sk).unwrap();

        // Pre-valid_from purchase rejected.
        assert!(ledger
            .authorize_purchase(&order, &cart, &wot, &vaults, NOW)
            .is_err());

        // Tampered cart offer (mutated category breaks seller signature / rebuilt commitment) rejected!
        let mut tampered_cart = cart.clone();
        tampered_cart.lines[0].offer.category = "tampered".to_string();
        assert!(ledger
            .authorize_purchase(&order, &tampered_cart, &wot, &vaults, NOW + 120)
            .is_err());

        // Non-owner revocation rejected!
        let mut bogus_revoke = SignedMandateRevocation {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id: mid,
            owner_pubkey: attacker_sk.compressed_pubkey(),
            revoked_at_unix: NOW + 120,
            reason: "hijack attempt".to_string(),
            owner_signature: Vec::new(),
        };
        bogus_revoke.sign(&attacker_sk).unwrap();
        assert!(ledger.revoke_mandate(bogus_revoke, NOW + 120).is_err());

        // BlindDestinationPayload rejects trailing bytes & control characters.
        let dest = BlindDestinationPayload {
            recipient_name: "Bob".to_string(),
            street_line: "1 Main St".to_string(),
            city: "Austin".to_string(),
            postal_code: "78701".to_string(),
            contact_or_locker: "BOX-1".to_string(),
        };
        let mut encoded = dest.to_bytes().unwrap();
        assert_eq!(BlindDestinationPayload::from_bytes(&encoded).unwrap(), dest);
        encoded.push(0x00); // trailing byte
        assert!(BlindDestinationPayload::from_bytes(&encoded).is_err());

        let bad_dest = BlindDestinationPayload {
            recipient_name: "Bob\nInjected".to_string(),
            ..dest
        };
        assert!(bad_dest.to_bytes().is_err());
    }

    // -----------------------------------------------------------------------
    // Adversarial Security Regression Tests (Findings 1–6 + Duplicate Mandate & Pruning)
    // -----------------------------------------------------------------------

    #[test]
    fn qa_fix1_authoritative_cart_rebuild_blocks_post_order_revocation_hold_and_expiry() {
        let owner_sk = sk(70);
        let agent_sk = sk(71);
        let seed_sk = sk(72);
        let seller_sk = sk(73);
        let arbiter_sk = sk(74);

        let wot = build_wot_with_trusted_and_revoked(
            &seed_sk,
            seller_sk.compressed_pubkey(),
            sk(75).compressed_pubkey(),
        );
        let mut vaults = BTreeMap::new();
        let vault = PropertyVault::enroll("v-live-1", seller_sk.compressed_pubkey(), vec![]).unwrap();
        vaults.insert(vault.vault_id.clone(), vault);

        let sku = CanonicalProductCard::new(
            CanonicalProductCode::gtin14("036000291452").unwrap(),
            "Hardware Key".to_string(),
            "security".to_string(),
            [0x51; 32],
        )
        .unwrap()
        .canonical_sku_id;

        let mid = AgentShoppingMandate::derive_mandate_id(
            &owner_sk.compressed_pubkey(),
            &agent_sk.compressed_pubkey(),
            &[0x51; 32],
        );
        let mut mandate = AgentShoppingMandate {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id: mid,
            owner_pubkey: owner_sk.compressed_pubkey(),
            agent_pubkey: agent_sk.compressed_pubkey(),
            network: "regtest".to_string(),
            property_id: 31,
            settle_asset: "USDT".to_string(),
            max_per_order_atomic: 10_000,
            max_cumulative_atomic: 50_000,
            allowed_categories: vec!["security".to_string()],
            allowed_sku_ids: vec![sku],
            require_wot_trusted_for_direct: true,
            force_escrow_above_atomic: 10_000,
            force_undo_window_secs: 600,
            require_blind_shipping: true,
            require_verified_provenance_if_vaulted: true,
            valid_from_unix: NOW - 100,
            expires_at_unix: NOW + 10_000,
            owner_signature: Vec::new(),
        };
        mandate.sign(&owner_sk).unwrap();
        let mut ledger = AgentMandateLedger::new();
        ledger.register_mandate(mandate.clone(), NOW).unwrap();

        // Offer expires at NOW + 500.
        let offer = make_signed_offer(
            &seller_sk,
            sku,
            "security",
            1,
            31,
            "USDT",
            4_000,
            2,
            OfferCondition::New,
            FulfillmentOption::Shipped {
                carrier_code: "DHL".to_string(),
                service_level: "Express".to_string(),
                shipping_atomic: 200,
                eta_min_hours: 24,
                eta_max_hours: 48,
                ships_from_region: "US-CA".to_string(),
                supports_blind_label: true,
                carrier_oracle_pubkey: None,
            },
            100,
            Some("v-live-1".to_string()),
            NOW - 10,
            NOW + 500,
        );
        let mut cart = UniversalCart::new(3_000); // triggers recommended_undo_hold_secs = DEFAULT_UNDO_HOLD_SECS (2700)
        cart.lines.push(CartLineItem {
            offer,
            quantity: 1,
            requested_lane: CheckoutLane::DirectZeroFee,
            use_blind_shipping_label: true,
        });
        let stale_plan = cart.build_checkout_plan(&wot, &vaults, NOW).unwrap();
        assert_eq!(stale_plan.recommended_undo_hold_secs, DEFAULT_UNDO_HOLD_SECS);

        let mut order = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id: mid,
            order_nonce: [0x61; 32],
            cart_commitment: stale_plan.cart_commitment,
            total_landed_atomic: 4_200,
            requested_undo_hold_secs: 600,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        order.sign(&agent_sk).unwrap();

        // 1. Live LegalHold added after plan creation -> authoritative rebuild MUST reject!
        let mut held_vaults = vaults.clone();
        held_vaults
            .get_mut("v-live-1")
            .unwrap()
            .place_legal_hold(LegalHold {
                hold_id: "hold-post-sign".to_string(),
                placed_by: arbiter_sk.compressed_pubkey(),
                reason: "post-order seizure".to_string(),
                placed_unix: NOW,
            })
            .unwrap();
        assert!(ledger
            .authorize_purchase(&order, &cart, &wot, &held_vaults, NOW)
            .is_err());

        // 2. Seller WoT-revoked after plan creation -> authoritative rebuild MUST reject!
        let mut revoked_wot = wot.clone();
        let rev = WotAttestation::create_signed(
            &seed_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Revoke {
                reason_hash: [0xde; 32],
            },
            NOW,
            [0xde; 32],
        )
        .unwrap();
        revoked_wot.ingest_attestation(rev).unwrap();
        assert!(ledger
            .authorize_purchase(&order, &cart, &revoked_wot, &vaults, NOW)
            .is_err());

        // 3. Offer expired by authorization time (NOW + 501) -> authoritative rebuild MUST reject!
        assert!(ledger
            .authorize_purchase(&order, &cart, &wot, &vaults, NOW + 501)
            .is_err());

        // 4. Stale timestamp mismatch (plan built at NOW, authorizing at NOW + 10) -> commitment mismatch!
        assert!(ledger
            .authorize_purchase(&order, &cart, &wot, &vaults, NOW + 10)
            .is_err());

        // Zero state mutated by any of the 4 rejected attempts!
        assert_eq!(ledger.spent_cumulative(&mid), Some(0));
        assert_eq!(ledger.used_nonce_count(&mid), Some(0));

        // 5. Valid live authorization succeeds and elevates effective_undo_hold_secs to DEFAULT_UNDO_HOLD_SECS (2700).
        let auth = ledger
            .authorize_purchase(&order, &cart, &wot, &vaults, NOW)
            .unwrap();
        assert_eq!(auth.effective_undo_hold_secs, DEFAULT_UNDO_HOLD_SECS);
        assert_eq!(ledger.spent_cumulative(&mid), Some(4_200));

        // 6. Duplicate mandate_id registration MUST be rejected and MUST NOT reset spent or revoked state!
        assert!(ledger.register_mandate(mandate.clone(), NOW).is_err());
        assert_eq!(ledger.spent_cumulative(&mid), Some(4_200));
        assert_eq!(ledger.used_nonce_count(&mid), Some(1));

        let mut revoke = SignedMandateRevocation {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id: mid,
            owner_pubkey: owner_sk.compressed_pubkey(),
            revoked_at_unix: NOW + 1,
            reason: "freeze".to_string(),
            owner_signature: Vec::new(),
        };
        revoke.sign(&owner_sk).unwrap();
        ledger.revoke_mandate(revoke, NOW + 1).unwrap();
        assert!(ledger.register_mandate(mandate, NOW + 2).is_err());
        assert_eq!(ledger.is_revoked(&mid), Some(true));
        assert_eq!(ledger.spent_cumulative(&mid), Some(4_200));
    }

    #[test]
    fn qa_fix2_circular_resale_provenance_memo_refund_transfer_and_qty_bounds() {
        let witness_sk = sk(80);
        let receipt_signer_sk = sk(81);
        let orig_buyer_sk = sk(82);
        let second_owner_sk = sk(83);
        let attacker_sk = sk(84);

        let manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
            key_id: "w-gen-1".to_string(),
            generation: 1,
            pubkey: witness_sk.compressed_pubkey(),
        })
        .unwrap();
        let trusted_signers = [receipt_signer_sk.compressed_pubkey()];

        let sku_a = CanonicalProductCard::new(
            CanonicalProductCode::mpn("Leica", "M11").unwrap(),
            "Rangefinder Camera".to_string(),
            "cameras".to_string(),
            [0x81; 32],
        )
        .unwrap()
        .canonical_sku_id;
        let sku_b = CanonicalProductCard::new(
            CanonicalProductCode::mpn("Sony", "A7RV").unwrap(),
            "Other Camera".to_string(),
            "cameras".to_string(),
            [0x82; 32],
        )
        .unwrap()
        .canonical_sku_id;

        // Distinct memo hashes for vaulted, unvaulted, and wrong-SKU purchases.
        let memo_vaulted = compute_purchase_provenance_memo_hash(
            &orig_buyer_sk.compressed_pubkey(),
            &sku_a,
            Some("vault-cam-1"),
        )
        .unwrap();
        let memo_unvaulted = compute_purchase_provenance_memo_hash(
            &orig_buyer_sk.compressed_pubkey(),
            &sku_a,
            None,
        )
        .unwrap();
        assert_ne!(memo_vaulted, memo_unvaulted);

        let mut journal = SettlementJournal::new();
        // seq 0: 100%-refunded purchase (seller_payout == 0) with valid memo_hash!
        let refunded_id = [0x91; 32];
        let refunded_op = OutPoint {
            txid: [0x91; 32],
            vout: 0,
        };
        journal
            .append_posting(JournalPostingInput {
                receipt_id: refunded_id,
                funding_outpoint: refunded_op.clone(),
                property_id: 31,
                buyer_refund: 50_000,
                seller_payout: 0,
                captured_fee: 0,
                memo_hash: memo_unvaulted,
            })
            .unwrap();
        // seq 1: Authentic unvaulted purchase for orig_buyer_sk + sku_a + None.
        let unvaulted_id = [0x92; 32];
        let unvaulted_op = OutPoint {
            txid: [0x92; 32],
            vout: 0,
        };
        journal
            .append_posting(JournalPostingInput {
                receipt_id: unvaulted_id,
                funding_outpoint: unvaulted_op.clone(),
                property_id: 31,
                buyer_refund: 0,
                seller_payout: 49_000,
                captured_fee: 1_000,
                memo_hash: memo_unvaulted,
            })
            .unwrap();
        // seq 2: Authentic vaulted purchase for orig_buyer_sk + sku_a + Some("vault-cam-1").
        let vaulted_id = [0x93; 32];
        let vaulted_op = OutPoint {
            txid: [0x93; 32],
            vout: 0,
        };
        journal
            .append_posting(JournalPostingInput {
                receipt_id: vaulted_id,
                funding_outpoint: vaulted_op.clone(),
                property_id: 31,
                buyer_refund: 0,
                seller_payout: 89_000,
                captured_fee: 1_000,
                memo_hash: memo_vaulted,
            })
            .unwrap();

        let ckpt = SignedWitnessCheckpoint::sign_v1(&journal, 3, NOW - 500, &witness_sk).unwrap();
        let proof_refunded = sign_and_export_selective_receipt_proof(
            &journal,
            &ckpt,
            &manifest,
            refunded_id,
            refunded_op,
            31,
            [0x11; 32],
            50_000,
            50_000,
            0,
            0,
            vec![0],
            NOW - 400,
            &receipt_signer_sk,
        )
        .unwrap();
        let proof_unvaulted = sign_and_export_selective_receipt_proof(
            &journal,
            &ckpt,
            &manifest,
            unvaulted_id,
            unvaulted_op,
            31,
            [0x12; 32],
            50_000,
            0,
            49_000,
            1_000,
            vec![1],
            NOW - 400,
            &receipt_signer_sk,
        )
        .unwrap();
        let proof_vaulted = sign_and_export_selective_receipt_proof(
            &journal,
            &ckpt,
            &manifest,
            vaulted_id,
            vaulted_op,
            31,
            [0x13; 32],
            90_000,
            0,
            89_000,
            1_000,
            vec![2],
            NOW - 400,
            &receipt_signer_sk,
        )
        .unwrap();

        let offer_unvaulted = make_signed_offer(
            &orig_buyer_sk,
            sku_a,
            "cameras",
            1,
            31,
            "USDT",
            40_000,
            1,
            OfferCondition::UsedLikeNew,
            FulfillmentOption::InstantDigital {
                delivery_mode: "voucher".to_string(),
            },
            0,
            None,
            NOW - 10,
            NOW + 3_600,
        );

        // 1. 100%-refunded receipt (seller_payout == 0) MUST be rejected!
        assert!(CircularResaleAttestation::create_verified(
            &orig_buyer_sk,
            orig_buyer_sk.compressed_pubkey(),
            &proof_refunded,
            &trusted_signers,
            &manifest,
            None,
            sku_a,
            OfferCondition::UsedLikeNew,
            offer_unvaulted.offer_id,
            NOW - 5,
        )
        .is_err());

        // 2. Unvaulted hijack by attacker_sk != orig_buyer_sk MUST be rejected!
        assert!(CircularResaleAttestation::create_verified(
            &attacker_sk,
            orig_buyer_sk.compressed_pubkey(),
            &proof_unvaulted,
            &trusted_signers,
            &manifest,
            None,
            sku_a,
            OfferCondition::UsedLikeNew,
            offer_unvaulted.offer_id,
            NOW - 5,
        )
        .is_err());

        // 3. Unvaulted replay on wrong SKU (sku_b) MUST be rejected (memo_hash mismatch)!
        assert!(CircularResaleAttestation::create_verified(
            &orig_buyer_sk,
            orig_buyer_sk.compressed_pubkey(),
            &proof_unvaulted,
            &trusted_signers,
            &manifest,
            None,
            sku_b,
            OfferCondition::UsedLikeNew,
            offer_unvaulted.offer_id,
            NOW - 5,
        )
        .is_err());

        // 4. Valid unvaulted resale by orig_buyer_sk succeeds!
        let att_unvaulted = CircularResaleAttestation::create_verified(
            &orig_buyer_sk,
            orig_buyer_sk.compressed_pubkey(),
            &proof_unvaulted,
            &trusted_signers,
            &manifest,
            None,
            sku_a,
            OfferCondition::UsedLikeNew,
            offer_unvaulted.offer_id,
            NOW - 5,
        )
        .unwrap();
        att_unvaulted
            .validate_circular_resale_listing(
                &offer_unvaulted,
                &proof_unvaulted,
                &trusted_signers,
                &manifest,
                None,
                NOW,
            )
            .unwrap();

        // 5. Vault transferred from orig_buyer_sk -> second_owner_sk: second_owner_sk can validly resell!
        let mut vault =
            PropertyVault::enroll("vault-cam-1", orig_buyer_sk.compressed_pubkey(), vec![])
                .unwrap();
        vault
            .transfer_sale(
                &orig_buyer_sk,
                second_owner_sk.compressed_pubkey(),
                75_000,
                NOW - 50,
            )
            .unwrap();

        let offer_vaulted_qty1 = make_signed_offer(
            &second_owner_sk,
            sku_a,
            "cameras",
            2,
            31,
            "USDT",
            70_000,
            1,
            OfferCondition::UsedGood,
            FulfillmentOption::InstantDigital {
                delivery_mode: "vault-transfer".to_string(),
            },
            0,
            Some("vault-cam-1".to_string()),
            NOW - 10,
            NOW + 3_600,
        );
        let att_transferred = CircularResaleAttestation::create_verified(
            &second_owner_sk,
            orig_buyer_sk.compressed_pubkey(),
            &proof_vaulted,
            &trusted_signers,
            &manifest,
            Some(&vault),
            sku_a,
            OfferCondition::UsedGood,
            offer_vaulted_qty1.offer_id,
            NOW - 5,
        )
        .unwrap();
        att_transferred
            .validate_circular_resale_listing(
                &offer_vaulted_qty1,
                &proof_vaulted,
                &trusted_signers,
                &manifest,
                Some(&vault),
                NOW,
            )
            .unwrap();

        // 6. Vaulted resale listing with available_qty > 1 MUST be rejected!
        let offer_vaulted_qty2 = make_signed_offer(
            &second_owner_sk,
            sku_a,
            "cameras",
            3,
            31,
            "USDT",
            70_000,
            2,
            OfferCondition::UsedGood,
            FulfillmentOption::InstantDigital {
                delivery_mode: "vault-transfer".to_string(),
            },
            0,
            Some("vault-cam-1".to_string()),
            NOW - 10,
            NOW + 3_600,
        );
        let att_qty2 = CircularResaleAttestation::create_verified(
            &second_owner_sk,
            orig_buyer_sk.compressed_pubkey(),
            &proof_vaulted,
            &trusted_signers,
            &manifest,
            Some(&vault),
            sku_a,
            OfferCondition::UsedGood,
            offer_vaulted_qty2.offer_id,
            NOW - 5,
        )
        .unwrap();
        assert!(att_qty2
            .validate_circular_resale_listing(
                &offer_vaulted_qty2,
                &proof_vaulted,
                &trusted_signers,
                &manifest,
                Some(&vault),
                NOW,
            )
            .is_err());

        // 7. Vaulted resale where original_buyer_pubkey is NOT in vault controller chain MUST fail!
        let unrelated_vault =
            PropertyVault::enroll("vault-cam-1", second_owner_sk.compressed_pubkey(), vec![])
                .unwrap();
        assert!(CircularResaleAttestation::create_verified(
            &second_owner_sk,
            orig_buyer_sk.compressed_pubkey(),
            &proof_vaulted,
            &trusted_signers,
            &manifest,
            Some(&unrelated_vault),
            sku_a,
            OfferCondition::UsedGood,
            offer_vaulted_qty1.offer_id,
            NOW - 5,
        )
        .is_err());

        // 8. receipt_commitment commits to disclosed entries & checkpoint.entry_count.
        assert_ne!(
            compute_resale_receipt_commitment(&proof_unvaulted),
            compute_resale_receipt_commitment(&proof_vaulted)
        );
    }

    #[test]
    fn qa_fix3_mandate_blocks_unprotected_lane_splitting_and_local_pickup_blind_bypass() {
        let owner_sk = sk(90);
        let agent_sk = sk(91);
        let seed_sk = sk(92);
        let trusted_sk = sk(93);
        let untrusted_sk = sk(94);

        let wot = build_wot_with_trusted_and_revoked(
            &seed_sk,
            trusted_sk.compressed_pubkey(),
            sk(95).compressed_pubkey(),
        );
        let vaults = BTreeMap::new();
        let sku = CanonicalProductCard::new(
            CanonicalProductCode::gtin14("036000291452").unwrap(),
            "Coffee Beans".to_string(),
            "groceries".to_string(),
            [0x93; 32],
        )
        .unwrap()
        .canonical_sku_id;

        let mid = AgentShoppingMandate::derive_mandate_id(
            &owner_sk.compressed_pubkey(),
            &agent_sk.compressed_pubkey(),
            &[0x93; 32],
        );
        let mut mandate = AgentShoppingMandate {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id: mid,
            owner_pubkey: owner_sk.compressed_pubkey(),
            agent_pubkey: agent_sk.compressed_pubkey(),
            network: "regtest".to_string(),
            property_id: 31,
            settle_asset: "USDT".to_string(),
            max_per_order_atomic: 20_000,
            max_cumulative_atomic: 50_000,
            allowed_categories: vec!["groceries".to_string()],
            allowed_sku_ids: vec![sku],
            require_wot_trusted_for_direct: true,
            force_escrow_above_atomic: 6_000,
            force_undo_window_secs: 600,
            require_blind_shipping: true,
            require_verified_provenance_if_vaulted: true,
            valid_from_unix: NOW - 100,
            expires_at_unix: NOW + 86_400,
            owner_signature: Vec::new(),
        };
        mandate.sign(&owner_sk).unwrap();
        let mut ledger = AgentMandateLedger::new();
        ledger.register_mandate(mandate, NOW).unwrap();

        // 1. Multi-leg splitting bypass: two 3_500 DirectZeroFee legs = 7_000 > force_escrow_above_atomic (6_000) MUST fail!
        let o_split_1 = make_signed_offer(
            &trusted_sk,
            sku,
            "groceries",
            1,
            31,
            "USDT",
            3_500,
            5,
            OfferCondition::New,
            FulfillmentOption::Shipped {
                carrier_code: "DHL".to_string(),
                service_level: "Std".to_string(),
                shipping_atomic: 0,
                eta_min_hours: 24,
                eta_max_hours: 48,
                ships_from_region: "US-CA".to_string(),
                supports_blind_label: true,
                carrier_oracle_pubkey: None,
            },
            100,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let o_split_2 = make_signed_offer(
            &trusted_sk,
            sku,
            "groceries",
            2,
            31,
            "USDT",
            3_500,
            5,
            OfferCondition::New,
            FulfillmentOption::Shipped {
                carrier_code: "DHL".to_string(),
                service_level: "Std".to_string(),
                shipping_atomic: 0,
                eta_min_hours: 24,
                eta_max_hours: 48,
                ships_from_region: "US-CA".to_string(),
                supports_blind_label: true,
                carrier_oracle_pubkey: None,
            },
            100,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let mut split_cart = UniversalCart::new(0);
        split_cart.lines = vec![
            CartLineItem {
                offer: o_split_1,
                quantity: 1,
                requested_lane: CheckoutLane::DirectZeroFee,
                use_blind_shipping_label: true,
            },
            CartLineItem {
                offer: o_split_2,
                quantity: 1,
                requested_lane: CheckoutLane::DirectZeroFee,
                use_blind_shipping_label: true,
            },
        ];
        let plan_split = split_cart.build_checkout_plan(&wot, &vaults, NOW).unwrap();
        let mut ord_split = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id: mid,
            order_nonce: [0xa1; 32],
            cart_commitment: plan_split.cart_commitment,
            total_landed_atomic: 7_000,
            requested_undo_hold_secs: 600,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        ord_split.sign(&agent_sk).unwrap();
        assert!(ledger
            .authorize_purchase(&ord_split, &split_cart, &wot, &vaults, NOW)
            .is_err());

        // 2. Untrusted seller on AtomicDigital MUST be rejected when require_wot_trusted_for_direct == true!
        let o_untrusted_dig = make_signed_offer(
            &untrusted_sk,
            sku,
            "groceries",
            3,
            31,
            "USDT",
            2_000,
            5,
            OfferCondition::Digital,
            FulfillmentOption::InstantDigital {
                delivery_mode: "voucher".to_string(),
            },
            0,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let mut dig_untrusted_cart = UniversalCart::new(0);
        dig_untrusted_cart.lines.push(CartLineItem {
            offer: o_untrusted_dig,
            quantity: 1,
            requested_lane: CheckoutLane::AtomicDigital,
            use_blind_shipping_label: false,
        });
        let plan_du = dig_untrusted_cart
            .build_checkout_plan(&wot, &vaults, NOW)
            .unwrap();
        let mut ord_du = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id: mid,
            order_nonce: [0xa2; 32],
            cart_commitment: plan_du.cart_commitment,
            total_landed_atomic: 2_000,
            requested_undo_hold_secs: 600,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        ord_du.sign(&agent_sk).unwrap();
        assert!(ledger
            .authorize_purchase(&ord_du, &dig_untrusted_cart, &wot, &vaults, NOW)
            .is_err());

        // 3. Trusted LocalPickup MUST be rejected when require_blind_shipping == true (even in ProtectedEscrow2Of3)!
        let o_local = make_signed_offer(
            &trusted_sk,
            sku,
            "groceries",
            4,
            31,
            "USDT",
            2_000,
            5,
            OfferCondition::New,
            FulfillmentOption::LocalPickup {
                geohash_prefix: "9q8yy".to_string(),
                pickup_radius_km: 5,
                ready_within_mins: 30,
                pickup_label: "Corner Store".to_string(),
            },
            0,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        for lane in [CheckoutLane::LocalPickupQr, CheckoutLane::ProtectedEscrow2Of3] {
            let mut local_cart = UniversalCart::new(0);
            local_cart.lines.push(CartLineItem {
                offer: o_local.clone(),
                quantity: 1,
                requested_lane: lane,
                use_blind_shipping_label: false,
            });
            let plan_l = local_cart.build_checkout_plan(&wot, &vaults, NOW).unwrap();
            assert_eq!(plan_l.legs[0].fulfillment_kind, FulfillmentKind::LocalPickup);
            let mut ord_l = SignedAgentPurchaseOrder {
                version: UNIVERSAL_SHOPPING_VERSION,
                mandate_id: mid,
                order_nonce: [0xa3; 32],
                cart_commitment: plan_l.cart_commitment,
                total_landed_atomic: 2_000,
                requested_undo_hold_secs: 600,
                created_at_unix: NOW,
                agent_signature: Vec::new(),
            };
            ord_l.sign(&agent_sk).unwrap();
            assert!(ledger
                .authorize_purchase(&ord_l, &local_cart, &wot, &vaults, NOW)
                .is_err());
        }

        // 4. Trusted InstantDigital within escrow cap IS allowed under require_blind_shipping == true!
        let o_trusted_dig = make_signed_offer(
            &trusted_sk,
            sku,
            "groceries",
            5,
            31,
            "USDT",
            2_500,
            5,
            OfferCondition::Digital,
            FulfillmentOption::InstantDigital {
                delivery_mode: "voucher".to_string(),
            },
            0,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let mut dig_ok_cart = UniversalCart::new(0);
        dig_ok_cart.lines.push(CartLineItem {
            offer: o_trusted_dig,
            quantity: 1,
            requested_lane: CheckoutLane::AtomicDigital,
            use_blind_shipping_label: false,
        });
        let plan_ok = dig_ok_cart.build_checkout_plan(&wot, &vaults, NOW).unwrap();
        assert_eq!(plan_ok.legs[0].fulfillment_kind, FulfillmentKind::InstantDigital);
        let mut ord_ok = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id: mid,
            order_nonce: [0xa4; 32],
            cart_commitment: plan_ok.cart_commitment,
            total_landed_atomic: 2_500,
            requested_undo_hold_secs: 600,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        ord_ok.sign(&agent_sk).unwrap();
        ledger
            .authorize_purchase(&ord_ok, &dig_ok_cart, &wot, &vaults, NOW)
            .unwrap();
    }

    #[test]
    fn qa_fix4_arbiter_fee_bps_binding_and_cross_network_isolation() {
        let owner_sk = sk(100);
        let agent_sk = sk(101);
        let seller_sk = sk(102);
        let arbiter_sk = sk(103);

        let sku = CanonicalProductCard::new(
            CanonicalProductCode::gtin14("036000291452").unwrap(),
            "Cross-Net Item".to_string(),
            "electronics".to_string(),
            [0xa1; 32],
        )
        .unwrap()
        .canonical_sku_id;

        // 1. Mismatched escrow_terms.arbiter_fee_bps != protection_fee_bps MUST fail!
        let mut escrow_link = CommercePaymentLink {
            kind: CommerceLinkKind::EscrowTermsAdvertisement,
            seller_pubkey: seller_sk.compressed_pubkey(),
            settle_asset: "USDT".to_string(),
            amount_atomic: 5_000,
            network: "mainnet".to_string(),
            accepted_rails: vec!["msc-class-c".to_string()],
            private_onion: None,
            memo_hash: None,
            expires_at_unix: NOW + 3_600,
            escrow_terms: Some(AdvertisedEscrowTerms {
                arbiter_pubkey: arbiter_sk.compressed_pubkey(),
                timeout_blocks: 144,
                arbiter_fee_bps: 250,
            }),
            signature: Vec::new(),
        };
        escrow_link.sign(&seller_sk).unwrap();

        let mut bad_fee_offer = UniversalOfferQuote {
            version: UNIVERSAL_SHOPPING_VERSION,
            offer_id: UniversalOfferQuote::derive_offer_id(
                &sku,
                &seller_sk.compressed_pubkey(),
                &[0x01; 32],
            ),
            canonical_sku_id: sku,
            category: "electronics".to_string(),
            seller_pubkey: seller_sk.compressed_pubkey(),
            property_id: 31,
            settle_asset: "USDT".to_string(),
            unit_price_atomic: 5_000,
            available_qty: 2,
            condition: OfferCondition::New,
            fulfillment: FulfillmentOption::InstantDigital {
                delivery_mode: "code".to_string(),
            },
            protection_fee_bps: 100, // Mismatch vs 250!
            return_window_days: 30,
            payment_link: escrow_link.clone(),
            provenance_vault_id: None,
            issued_at_unix: NOW - 10,
            expires_at_unix: NOW + 3_600,
            seller_signature: Vec::new(),
        };
        assert!(bad_fee_offer.validate_fields().is_err());
        assert!(bad_fee_offer.sign(&seller_sk).is_err());

        // Matching arbiter_fee_bps == protection_fee_bps succeeds!
        bad_fee_offer.protection_fee_bps = 250;
        bad_fee_offer.sign(&seller_sk).unwrap();
        bad_fee_offer.verify(NOW).unwrap();

        // 2. Mixed-network UniversalCart (mainnet + regtest) MUST be rejected!
        let regtest_offer = make_signed_offer(
            &seller_sk,
            sku,
            "electronics",
            2,
            31,
            "USDT",
            5_000,
            2,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "code".to_string(),
            },
            0,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        let wot = WotGraph::new();
        let vaults = BTreeMap::new();
        let mut mixed_cart = UniversalCart::new(0);
        mixed_cart.lines = vec![
            CartLineItem {
                offer: bad_fee_offer.clone(),
                quantity: 1,
                requested_lane: CheckoutLane::AtomicDigital,
                use_blind_shipping_label: false,
            },
            CartLineItem {
                offer: regtest_offer,
                quantity: 1,
                requested_lane: CheckoutLane::AtomicDigital,
                use_blind_shipping_label: false,
            },
        ];
        assert!(mixed_cart.build_checkout_plan(&wot, &vaults, NOW).is_err());

        // 3. AgentShoppingMandate rejects invalid network and blocks cross-network cart replay!
        let mid = AgentShoppingMandate::derive_mandate_id(
            &owner_sk.compressed_pubkey(),
            &agent_sk.compressed_pubkey(),
            &[0xa2; 32],
        );
        let mut mandate = AgentShoppingMandate {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id: mid,
            owner_pubkey: owner_sk.compressed_pubkey(),
            agent_pubkey: agent_sk.compressed_pubkey(),
            network: "testnet4".to_string(), // invalid!
            property_id: 31,
            settle_asset: "USDT".to_string(),
            max_per_order_atomic: 10_000,
            max_cumulative_atomic: 50_000,
            allowed_categories: vec!["electronics".to_string()],
            allowed_sku_ids: vec![sku],
            require_wot_trusted_for_direct: false,
            force_escrow_above_atomic: 0,
            force_undo_window_secs: 0,
            require_blind_shipping: false,
            require_verified_provenance_if_vaulted: false,
            valid_from_unix: NOW - 100,
            expires_at_unix: NOW + 86_400,
            owner_signature: Vec::new(),
        };
        assert!(mandate.sign(&owner_sk).is_err());

        // Sign mandate on "regtest", attempt to authorize a "mainnet" cart -> MUST reject!
        mandate.network = "regtest".to_string();
        mandate.sign(&owner_sk).unwrap();
        let mut ledger = AgentMandateLedger::new();
        ledger.register_mandate(mandate, NOW).unwrap();

        let mut mainnet_cart = UniversalCart::new(0);
        mainnet_cart.lines.push(CartLineItem {
            offer: bad_fee_offer,
            quantity: 1,
            requested_lane: CheckoutLane::AtomicDigital,
            use_blind_shipping_label: false,
        });
        let mainnet_plan = mainnet_cart.build_checkout_plan(&wot, &vaults, NOW).unwrap();
        assert_eq!(mainnet_plan.network, "mainnet");
        let mut cross_net_order = SignedAgentPurchaseOrder {
            version: UNIVERSAL_SHOPPING_VERSION,
            mandate_id: mid,
            order_nonce: [0xb1; 32],
            cart_commitment: mainnet_plan.cart_commitment,
            total_landed_atomic: 5_000,
            requested_undo_hold_secs: 0,
            created_at_unix: NOW,
            agent_signature: Vec::new(),
        };
        cross_net_order.sign(&agent_sk).unwrap();
        assert!(ledger
            .authorize_purchase(&cross_net_order, &mainnet_cart, &wot, &vaults, NOW)
            .is_err());
    }

    #[test]
    fn qa_fix5_blind_label_carrier_pinning_envelope_bounds_and_pii_leak_blocking() {
        let buyer_eph_sk = sk(110);
        let trusted_carrier_sk = sk(111);
        let rogue_carrier_sk = sk(112);

        let offer_id = [0xc1; 32];
        let cart_commitment = [0xc2; 32];
        let dest = BlindDestinationPayload {
            recipient_name: "Alice Nakamoto".to_string(),
            street_line: "742 Evergreen Terrace".to_string(),
            city: "San Francisco".to_string(),
            postal_code: "94107".to_string(),
            contact_or_locker: "LOCKER-SF-09".to_string(),
        };

        let req = BlindShippingLabelRequest::create_encrypted(
            offer_id,
            cart_commitment,
            &buyer_eph_sk,
            &trusted_carrier_sk.compressed_pubkey(),
            [0x55; 16],
            &dest,
            1_000,
            NOW - 10,
            NOW + 3_600,
        )
        .unwrap();

        // 1. PII leakage into tracking_id or routing_hub_code MUST fail closed!
        for (trk, hub) in [
            ("TRK-alice-001", "US-WEST-HUB-04"),
            ("TRK-2026-94107", "US-WEST-HUB-04"),
            ("TRK-2026-0001", "HUB-EVERGREEN"),
            ("TRK-2026-0001", "HUB-SanFrancisco"),
            ("TRK-LOCKER-01", "US-WEST-HUB-04"),
        ] {
            assert!(
                BlindShippingLabel::issue_from_request(
                    &req,
                    &trusted_carrier_sk,
                    trk.to_string(),
                    hub.to_string(),
                    500,
                    NOW,
                    NOW + 3_600,
                    NOW,
                )
                .is_err(),
                "expected PII leak rejection for tracking_id={trk}, routing_hub_code={hub}"
            );
        }

        // 2. Clock-skew / expired label timestamps at issuance MUST fail closed!
        assert!(BlindShippingLabel::issue_from_request(
            &req,
            &trusted_carrier_sk,
            "TRK-OK-01".to_string(),
            "US-WEST-HUB-04".to_string(),
            500,
            NOW + MAX_SHOPPING_CLOCK_SKEW_SECS + 10,
            NOW + 3_600,
            NOW,
        )
        .is_err());
        assert!(BlindShippingLabel::issue_from_request(
            &req,
            &trusted_carrier_sk,
            "TRK-OK-01".to_string(),
            "US-WEST-HUB-04".to_string(),
            500,
            NOW - 100,
            NOW - 1,
            NOW,
        )
        .is_err());

        // 3. Valid label issued by trusted carrier, plus rogue-carrier label.
        let valid_label = BlindShippingLabel::issue_from_request(
            &req,
            &trusted_carrier_sk,
            "TRK-2026-0001".to_string(),
            "US-WEST-HUB-04".to_string(),
            500,
            NOW,
            NOW + 3_600,
            NOW,
        )
        .unwrap();
        let rogue_req = BlindShippingLabelRequest::create_encrypted(
            offer_id,
            cart_commitment,
            &buyer_eph_sk,
            &rogue_carrier_sk.compressed_pubkey(),
            [0x56; 16],
            &dest,
            1_000,
            NOW - 10,
            NOW + 3_600,
        )
        .unwrap();
        let rogue_label = BlindShippingLabel::issue_from_request(
            &rogue_req,
            &rogue_carrier_sk,
            "TRK-2026-0002".to_string(),
            "US-WEST-HUB-04".to_string(),
            500,
            NOW,
            NOW + 3_600,
            NOW,
        )
        .unwrap();

        let pinned = [trusted_carrier_sk.compressed_pubkey()];
        // Rogue carrier MUST be rejected!
        assert!(rogue_label
            .verify_for_merchant(&offer_id, &cart_commitment, &pinned, NOW)
            .is_err());
        // Empty trusted carrier set MUST be rejected!
        assert!(valid_label
            .verify_for_merchant(&offer_id, &cart_commitment, &[], NOW)
            .is_err());
        // Invalid pubkey inside trusted carrier set MUST be rejected!
        let mut bad_pk = [0u8; 33];
        bad_pk[0] = 0x02;
        assert!(valid_label
            .verify_for_merchant(&offer_id, &cart_commitment, &[trusted_carrier_sk.compressed_pubkey(), bad_pk], NOW)
            .is_err());

        // 4. Envelope structural bounds enforced in validate_fields():
        let mut bad_ver = valid_label.clone();
        bad_ver.encrypted_destination.version = 2;
        assert!(bad_ver.validate_fields().is_err());

        let mut zero_nonce = valid_label.clone();
        zero_nonce.encrypted_destination.nonce = [0u8; 16];
        assert!(zero_nonce.validate_fields().is_err());

        let mut self_sender = valid_label.clone();
        self_sender.encrypted_destination.sender_pubkey = self_sender.carrier_pubkey;
        assert!(self_sender.validate_fields().is_err());

        let mut empty_ct = valid_label.clone();
        empty_ct.encrypted_destination.ciphertext.clear();
        assert!(empty_ct.validate_fields().is_err());

        let mut huge_ct = valid_label.clone();
        huge_ct.encrypted_destination.ciphertext = vec![0xab; MAX_COMMERCE_MEMO_BYTES + 1];
        assert!(huge_ct.validate_fields().is_err());
    }

    #[test]
    fn qa_fix6_global_offer_id_uniqueness_expired_pruning_and_vault_id_pinning() {
        let seller1_sk = sk(120);
        let seller2_sk = sk(121);
        let seed_sk = sk(122);

        let card1 = CanonicalProductCard::new(
            CanonicalProductCode::gtin14("96385074").unwrap(),
            "Widget One".to_string(),
            "gadgets".to_string(),
            [0xd1; 32],
        )
        .unwrap();
        let card2 = CanonicalProductCard::new(
            CanonicalProductCode::gtin14("036000291452").unwrap(),
            "Widget Two".to_string(),
            "gadgets".to_string(),
            [0xd2; 32],
        )
        .unwrap();
        let sku1 = card1.canonical_sku_id;
        let sku2 = card2.canonical_sku_id;

        let mut index = UniversalProductIndex::new();
        index.register_product(card1).unwrap();
        index.register_product(card2).unwrap();

        // 1. Global offer_id uniqueness across SKUs and across sellers.
        let shared_offer_id = [0xdd; 32];
        let mut o1 = make_signed_offer(
            &seller1_sk,
            sku1,
            "gadgets",
            1,
            31,
            "USDT",
            1_000,
            5,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "key".to_string(),
            },
            0,
            None,
            NOW - 10,
            NOW + 3_600,
        );
        o1.offer_id = shared_offer_id;
        o1.sign(&seller1_sk).unwrap();
        index.upsert_offer(o1, NOW).unwrap();

        // Same offer_id on a DIFFERENT SKU (even by same seller) MUST be rejected!
        let mut o_cross_sku = make_signed_offer(
            &seller1_sk,
            sku2,
            "gadgets",
            2,
            31,
            "USDT",
            1_000,
            5,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "key".to_string(),
            },
            0,
            None,
            NOW - 5,
            NOW + 3_600,
        );
        o_cross_sku.offer_id = shared_offer_id;
        o_cross_sku.sign(&seller1_sk).unwrap();
        assert!(index.upsert_offer(o_cross_sku, NOW).is_err());

        // Same offer_id by a DIFFERENT seller on same SKU MUST be rejected!
        let mut o_other_seller = make_signed_offer(
            &seller2_sk,
            sku1,
            "gadgets",
            3,
            31,
            "USDT",
            900,
            5,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "key".to_string(),
            },
            0,
            None,
            NOW - 5,
            NOW + 3_600,
        );
        o_other_seller.offer_id = shared_offer_id;
        o_other_seller.sign(&seller2_sk).unwrap();
        assert!(index.upsert_offer(o_other_seller, NOW).is_err());

        // 2. Expired-offer slot reclamation: fill MAX_OFFERS_PER_SELLER_PER_SKU on sku2 with short TTL,
        //    advance past expiry, and confirm a new offer reclaims the slots atomically!
        for i in 0..MAX_OFFERS_PER_SELLER_PER_SKU {
            let short_offer = make_signed_offer(
                &seller2_sk,
                sku2,
                "gadgets",
                20 + i as u8,
                31,
                "USDT",
                500 + i as u64,
                5,
                OfferCondition::New,
                FulfillmentOption::InstantDigital {
                    delivery_mode: "key".to_string(),
                },
                0,
                None,
                NOW - 20,
                NOW + 100,
            );
            index.upsert_offer(short_offer, NOW).unwrap();
        }
        assert_eq!(index.offer_count_for_sku(&sku2), MAX_OFFERS_PER_SELLER_PER_SKU);

        let fresh_after_expiry = make_signed_offer(
            &seller2_sk,
            sku2,
            "gadgets",
            99,
            31,
            "USDT",
            450,
            5,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "key".to_string(),
            },
            0,
            None,
            NOW + 150,
            NOW + 3_600,
        );
        // At NOW + 200, all 4 prior offers are expired -> pruned and replaced cleanly!
        index.upsert_offer(fresh_after_expiry, NOW + 200).unwrap();
        assert_eq!(index.offer_count_for_sku(&sku2), 1);

        // 3. vault.vault_id pinning: map key "vault-spoof" pointing to PropertyVault("vault-real")
        //    MUST fail closed in BOTH compare_offers and UniversalCart::build_checkout_plan!
        let wot = build_wot_with_trusted_and_revoked(
            &seed_sk,
            seller1_sk.compressed_pubkey(),
            sk(123).compressed_pubkey(),
        );
        let real_vault =
            PropertyVault::enroll("vault-real", seller1_sk.compressed_pubkey(), vec![]).unwrap();
        let mut spoofed_vaults = BTreeMap::new();
        spoofed_vaults.insert("vault-spoof".to_string(), real_vault);

        let o_spoof = make_signed_offer(
            &seller1_sk,
            sku1,
            "gadgets",
            77,
            31,
            "USDT",
            1_200,
            1,
            OfferCondition::New,
            FulfillmentOption::InstantDigital {
                delivery_mode: "key".to_string(),
            },
            0,
            Some("vault-spoof".to_string()),
            NOW - 10,
            NOW + 3_600,
        );
        index.upsert_offer(o_spoof.clone(), NOW).unwrap();

        let compared = index
            .compare_offers(
                &sku1,
                1,
                &wot,
                &spoofed_vaults,
                ComparisonSortMode::LowestLandedPrice,
                None,
                None,
                NOW,
            )
            .unwrap();
        // o_spoof MUST be excluded by compare_offers because vault.vault_id != "vault-spoof"!
        assert!(compared.iter().all(|c| c.offer.offer_id != o_spoof.offer_id));

        let mut spoof_cart = UniversalCart::new(0);
        spoof_cart.lines.push(CartLineItem {
            offer: o_spoof,
            quantity: 1,
            requested_lane: CheckoutLane::AtomicDigital,
            use_blind_shipping_label: false,
        });
        assert!(spoof_cart
            .build_checkout_plan(&wot, &spoofed_vaults, NOW)
            .is_err());
    }
}
