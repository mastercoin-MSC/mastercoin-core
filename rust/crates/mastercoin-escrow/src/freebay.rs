//! Freebay Decentralized P2P Marketplace Protocol Engine ("Freebay on Mastercoin"):
//! - **0% platform cut** & zero paid promoted-listing slots
//! - **Anti-deplatforming seller-signed listings** ([`SignedFreebayListing`]) & monotonic CRDT-style
//!   lifecycle state updates / tombstones ([`SignedListingStateUpdate`])
//! - **Four non-custodial commerce modes** ([`FreebayListingKind`]):
//!   1. `BuyItNow` (direct 0% fee or buyer-protected 2-of-3 escrow, optional Best-Offer negotiation)
//!   2. `AtomicDigitalDownload` (0% fee instant adaptor-signature digital unlock)
//!   3. `MilestoneCustomService` (sum-to-10,000 bps multi-tranche escrowed service delivery)
//!   4. `EnglishAuction` (non-custodial auction book with automatic anti-sniping window extension
//!      and mechanical anti-shill self-bid rejection)
//! - **Signed offer/bid acceptance** ([`SignedOfferAcceptance`]) -> deterministic signed
//!   [`CommercePaymentLink`] (`mastercoin://pay?...` or `mastercoin://escrow?...`)
//! - **WoT-ranked, Sybil-resistant search directory** ([`FreebayDirectory`]) enforcing cold-start
//!   listing caps (`MAX_UNVERIFIED_LISTINGS_PER_SELLER = 3`), hard WoT revocation blocking, and
//!   deterministic reputation + blind-signed review ranking.

use std::collections::{HashMap, HashSet};

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::ductor_anchor::{ductor_profile_digest, DuctorL1Anchor};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

use crate::commerce_link::{
    AdvertisedEscrowTerms, CommerceLinkKind, CommercePaymentLink, ESCROW_TIMEOUT_MAX_BLOCKS,
    ESCROW_TIMEOUT_MIN_BLOCKS,
};
use crate::freebay_privacy::ListingVisibility;
use crate::wot::{TrustEvaluation, TrustVerdict, WotGraph, WotRole};

// ---------------------------------------------------------------------------
// Null-terminated cryptographic domain tags & strict protocol bounds
// ---------------------------------------------------------------------------

pub const FREEBAY_LISTING_DOMAIN: &[u8] = b"Mastercoin:FreebayListing:v1\0";
pub const FREEBAY_LISTING_UPDATE_DOMAIN: &[u8] = b"Mastercoin:FreebayListingUpdate:v1\0";
pub const FREEBAY_BID_DOMAIN: &[u8] = b"Mastercoin:FreebayBid:v1\0";
pub const FREEBAY_ACCEPT_DOMAIN: &[u8] = b"Mastercoin:FreebayAccept:v1\0";
pub const FREEBAY_CHECKOUT_MEMO_DOMAIN: &[u8] = b"Mastercoin:FreebayCheckoutMemo:v1\0";

/// `DCAN` v1 16-byte `profile_digest` preimage for Ductor Record Contract v1 (`#931`),
/// interoperable alongside [`crate::freebay_mirror::FREEBAY_DCAN_PROFILE`].
pub const RECORD_CONTRACT_DCAN_PROFILE: &str = "mastercoin-record-contract/v1";

pub const FREEBAY_VERSION_V1: u8 = 1;

const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

pub const MAX_LISTING_TITLE_CHARS: usize = 120;
pub const MAX_LISTING_SUMMARY_CHARS: usize = 2_048;
pub const MAX_LISTING_MEDIA_HASHES: usize = 12;
pub const MAX_SETTLE_ASSET_LEN: usize = 16;
pub const MAX_ACCEPTED_RAILS: usize = 16;
pub const MAX_RAIL_TOKEN_LEN: usize = 32;
pub const MAX_SHIPS_FROM_REGION_CHARS: usize = 32;
pub const MAX_MILESTONE_TRANCHES: usize = 16;
pub const TOTAL_BPS: u16 = 10_000;
pub const MAX_ARBITER_FEE_BPS: u16 = 1_000;
pub const MIN_AUCTION_INCREMENT_BPS: u16 = 50;
pub const MAX_AUCTION_INCREMENT_BPS: u16 = 5_000;
pub const MAX_ANTI_SNIPE_WINDOW_SECS: u32 = 3_600;
pub const MAX_ANTI_SNIPE_EXTEND_SECS: u32 = 3_600;
pub const MAX_BIDS_PER_AUCTION: usize = 512;
pub const MAX_AUCTION_EXTENSIONS: u32 = 32;
pub const MAX_DIRECTORY_LISTINGS: usize = 4_096;
pub const MAX_UNVERIFIED_LISTINGS_PER_SELLER: usize = 3;
pub const MAX_TRUSTED_LISTINGS_PER_SELLER: usize = 128;
pub const MAX_SEARCH_KEYWORD_LEN: usize = 128;
pub const MIN_AUCTION_SETTLEMENT_GRACE_SECS: u64 = 3_600;
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
pub const MAX_LISTING_TTL_SECS: u64 = 90 * 86_400;
pub const MAX_BID_TTL_SECS: u64 = MAX_LISTING_TTL_SECS
    + (MAX_AUCTION_EXTENSIONS as u64) * (MAX_ANTI_SNIPE_EXTEND_SECS as u64)
    + MIN_AUCTION_SETTLEMENT_GRACE_SECS
    + MAX_CLOCK_SKEW_SECS;

pub const BADGE_TRUSTED_DIRECT_ZERO_FEE: &str = "Trusted in Network · Direct 0% OK";
pub const BADGE_ESCROW_RECOMMENDED: &str = "Protected Escrow Recommended (+0.5%)";
pub const BADGE_ATOMIC_DIGITAL_ZERO_FEE: &str = "Instant Atomic Digital Unlock (0% Fee)";

/// Mainnet and testnet/regtest Exodus marker HASH160s (`src/omnicore/omnicore.cpp:980`).
/// `omnicored` skips `ExodusAddress()` during Class C reference identification, so allowing
/// Exodus as `seller_receive_address` would silently misroute tokens to `change_address`.
const EXODUS_MAINNET_PKH: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];
const EXODUS_TESTNET_PKH: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];

// ---------------------------------------------------------------------------
// Internal canonical validation & injective preimage helpers
// ---------------------------------------------------------------------------

fn is_exodus_address(addr: &Address) -> bool {
    match addr.kind {
        AddressKind::P2pkh(h) => h == EXODUS_MAINNET_PKH || h == EXODUS_TESTNET_PKH,
        AddressKind::P2sh(_)
        | AddressKind::P2wpkh(_)
        | AddressKind::P2wsh(_)
        | AddressKind::P2tr(_) => false,
    }
}

fn validate_class_c_recipient_address(
    addr: &Address,
    expected_network: Network,
) -> Result<(), String> {
    if is_exodus_address(addr) {
        return Err(
            "seller_receive_address cannot be ExodusAddress (omnicored skips Exodus during Class C reference selection)"
                .to_string(),
        );
    }
    if addr.network != expected_network {
        return Err(format!(
            "seller_receive_address network ({:?}) does not match listing network ({:?})",
            addr.network, expected_network
        ));
    }
    if expected_network == Network::Mainnet && addr.is_witness() {
        return Err(
            "seller_receive_address cannot be native SegWit/Taproot (P2WPKH/P2WSH/P2TR) on Mainnet (omnicored v0.12.0.1 ignores mainnet native witness Class C recipients)"
                .to_string(),
        );
    }
    Ok(())
}

fn valid_commerce_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn is_canonical_decimal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
}

/// Validates a 56-character Tor v3 `.onion:port` endpoint matching `commerce_link`.
fn is_valid_v3_onion_ep(ep: &str) -> bool {
    let Some((host, port_s)) = ep.rsplit_once(':') else {
        return false;
    };
    if !is_canonical_decimal(port_s) {
        return false;
    }
    let Ok(port) = port_s.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    let Some(stem) = host.strip_suffix(".onion") else {
        return false;
    };
    stem.len() == 56 && stem.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

fn validate_printable_single_line(s: &str, field: &str, max_chars: usize) -> Result<(), String> {
    if s.trim().is_empty() {
        return Err(format!("{field} must not be empty or whitespace-only"));
    }
    if s.len() > max_chars.saturating_mul(4) {
        return Err(format!("{field} exceeds maximum UTF-8 byte length"));
    }
    let count = s.chars().count();
    if count == 0 || count > max_chars {
        return Err(format!(
            "{field} length ({count} chars) must be in 1..={max_chars}"
        ));
    }
    if s.chars().any(|c| c.is_control()) {
        return Err(format!(
            "{field} must contain only printable non-control characters"
        ));
    }
    Ok(())
}

fn validate_printable_multiline_summary(s: &str) -> Result<(), String> {
    if s.trim().is_empty() {
        return Err("summary must not be empty or whitespace-only".to_string());
    }
    if s.len() > MAX_LISTING_SUMMARY_CHARS.saturating_mul(4) {
        return Err("summary exceeds maximum UTF-8 byte length".to_string());
    }
    let count = s.chars().count();
    if count == 0 || count > MAX_LISTING_SUMMARY_CHARS {
        return Err(format!(
            "summary length ({count} chars) must be in 1..={MAX_LISTING_SUMMARY_CHARS}"
        ));
    }
    if s.chars().any(|c| c != '\n' && c.is_control()) {
        return Err(
            "summary must contain only printable UTF-8 (allowing '\\n', no NUL or control characters)"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_advertised_arbiter(
    arb: &AdvertisedEscrowTerms,
    seller_pubkey: &[u8; 33],
) -> Result<(), String> {
    validate_compressed_pubkey(&arb.arbiter_pubkey)
        .map_err(|e| format!("invalid arbiter_pubkey: {e}"))?;
    if &arb.arbiter_pubkey == seller_pubkey {
        return Err(
            "arbiter_pubkey must be distinct from seller_pubkey (self-arbitration forbidden)"
                .to_string(),
        );
    }
    if !(ESCROW_TIMEOUT_MIN_BLOCKS..=ESCROW_TIMEOUT_MAX_BLOCKS).contains(&arb.timeout_blocks) {
        return Err(format!(
            "arbiter timeout_blocks ({}) must be in {ESCROW_TIMEOUT_MIN_BLOCKS}..={ESCROW_TIMEOUT_MAX_BLOCKS}",
            arb.timeout_blocks
        ));
    }
    if arb.arbiter_fee_bps > MAX_ARBITER_FEE_BPS {
        return Err(format!(
            "arbiter_fee_bps ({}) exceeds maximum {MAX_ARBITER_FEE_BPS} bps (10%)",
            arb.arbiter_fee_bps
        ));
    }
    Ok(())
}

fn validate_omni_atomic_amount(amount: u64, field: &str) -> Result<(), String> {
    if amount == 0 || amount > MAX_INT_8_BYTES {
        return Err(format!(
            "{field} ({amount}) must be in 1..={MAX_INT_8_BYTES}"
        ));
    }
    Ok(())
}

fn compute_milestone_tranche_amounts_checked(
    total_price_atomic: u64,
    tranche_shares_bps: &[u16],
) -> Result<Vec<u64>, String> {
    validate_omni_atomic_amount(total_price_atomic, "total_price_atomic")?;
    if tranche_shares_bps.is_empty() || tranche_shares_bps.len() > MAX_MILESTONE_TRANCHES {
        return Err(format!(
            "tranche_shares_bps must contain 1..={MAX_MILESTONE_TRANCHES} shares"
        ));
    }
    let mut sum_bps: u32 = 0;
    for (idx, &share) in tranche_shares_bps.iter().enumerate() {
        if share == 0 {
            return Err(format!("tranche_shares_bps[{idx}] must be > 0"));
        }
        sum_bps = sum_bps
            .checked_add(u32::from(share))
            .ok_or_else(|| "tranche_shares_bps sum overflow".to_string())?;
    }
    if sum_bps != u32::from(TOTAL_BPS) {
        return Err(format!(
            "tranche_shares_bps must sum strictly to {TOTAL_BPS} bps, got {sum_bps}"
        ));
    }

    let mut out = Vec::with_capacity(tranche_shares_bps.len());
    let mut allocated: u64 = 0;
    for (idx, &bps) in tranche_shares_bps.iter().enumerate() {
        let amt = if idx + 1 == tranche_shares_bps.len() {
            total_price_atomic
                .checked_sub(allocated)
                .ok_or_else(|| "milestone tranche allocation underflow".to_string())?
        } else {
            let prod = u128::from(total_price_atomic)
                .checked_mul(u128::from(bps))
                .ok_or_else(|| "milestone tranche multiplication overflow".to_string())?;
            (prod / u128::from(TOTAL_BPS)) as u64
        };
        if amt == 0 {
            return Err(
                "milestone tranche rounds to 0 atomic units; increase total_price_atomic"
                    .to_string(),
            );
        }
        allocated = allocated
            .checked_add(amt)
            .ok_or_else(|| "milestone tranche sum overflow".to_string())?;
        out.push(amt);
    }
    Ok(out)
}

fn network_tag(net: Network) -> u8 {
    match net {
        Network::Mainnet => 1,
        Network::Testnet => 2,
        Network::Regtest => 3,
    }
}

fn network_to_commerce_str(net: Network) -> &'static str {
    match net {
        Network::Mainnet => "mainnet",
        Network::Testnet => "signet",
        Network::Regtest => "regtest",
    }
}

fn push_bytes_u32(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn push_str_u32(buf: &mut Vec<u8>, s: &str) {
    push_bytes_u32(buf, s.as_bytes());
}

fn push_opt_str_u32(buf: &mut Vec<u8>, opt: &Option<String>) {
    match opt {
        None => buf.push(0x00),
        Some(s) => {
            buf.push(0x01);
            push_str_u32(buf, s);
        }
    }
}

fn push_opt_u64(buf: &mut Vec<u8>, opt: Option<u64>) {
    match opt {
        None => buf.push(0x00),
        Some(v) => {
            buf.push(0x01);
            buf.extend_from_slice(&v.to_be_bytes());
        }
    }
}

fn push_arbiter(buf: &mut Vec<u8>, arb: &AdvertisedEscrowTerms) {
    buf.extend_from_slice(&arb.arbiter_pubkey);
    buf.extend_from_slice(&arb.timeout_blocks.to_be_bytes());
    buf.extend_from_slice(&arb.arbiter_fee_bps.to_be_bytes());
}

fn push_opt_arbiter(buf: &mut Vec<u8>, opt: &Option<AdvertisedEscrowTerms>) {
    match opt {
        None => buf.push(0x00),
        Some(arb) => {
            buf.push(0x01);
            push_arbiter(buf, arb);
        }
    }
}

fn push_address(buf: &mut Vec<u8>, addr: &Address) {
    buf.push(network_tag(addr.network));
    match &addr.kind {
        AddressKind::P2pkh(h) => {
            buf.push(0x01);
            push_bytes_u32(buf, h);
        }
        AddressKind::P2sh(h) => {
            buf.push(0x02);
            push_bytes_u32(buf, h);
        }
        AddressKind::P2wpkh(h) => {
            buf.push(0x03);
            push_bytes_u32(buf, h);
        }
        AddressKind::P2wsh(h) => {
            buf.push(0x04);
            push_bytes_u32(buf, h);
        }
        AddressKind::P2tr(x) => {
            buf.push(0x05);
            push_bytes_u32(buf, x);
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Portable Seller-Signed Freebay Listings
// ---------------------------------------------------------------------------

/// Top-level marketplace taxonomy for Freebay listings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FreebayCategory {
    Electronics = 1,
    Collectibles = 2,
    DigitalSoftware = 3,
    CustomServices = 4,
    HomeAndTools = 5,
    Apparel = 6,
    BooksAndMedia = 7,
    Other = 8,
}

impl FreebayCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Electronics => "electronics",
            Self::Collectibles => "collectibles",
            Self::DigitalSoftware => "digital_software",
            Self::CustomServices => "custom_services",
            Self::HomeAndTools => "home_and_tools",
            Self::Apparel => "apparel",
            Self::BooksAndMedia => "books_and_media",
            Self::Other => "other",
        }
    }
}

/// Physical or digital item condition disclosed by the seller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ItemCondition {
    New = 1,
    LikeNew = 2,
    Good = 3,
    Fair = 4,
    Digital = 5,
    Service = 6,
}

impl ItemCondition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::LikeNew => "like_new",
            Self::Good => "good",
            Self::Fair => "fair",
            Self::Digital => "digital",
            Self::Service => "service",
        }
    }
}

/// Non-custodial commerce settlement mode advertised by a [`SignedFreebayListing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreebayListingKind {
    /// Fixed-price physical or digital listing supporting 0% direct checkout, optional 2-of-3
    /// buyer protection (`optional_arbiter`), and optional Best-Offer negotiation.
    BuyItNow {
        price_atomic: u64,
        quantity_available: u32,
        optional_arbiter: Option<AdvertisedEscrowTerms>,
        allow_best_offer: bool,
    },
    /// 0%-fee instant adaptor-signature digital good (`T = t*G` revealed atomically upon payment).
    AtomicDigitalDownload {
        price_atomic: u64,
        adaptor_point_t: [u8; 33],
        ciphertext_sha256: [u8; 32],
        plaintext_sha256: [u8; 32],
    },
    /// Multi-tranche milestone service contract backed by an advertised escrow arbiter.
    MilestoneCustomService {
        total_price_atomic: u64,
        tranche_shares_bps: Vec<u16>,
        arbiter: AdvertisedEscrowTerms,
    },
    /// Non-custodial English auction with optional reserve, optional Buy-It-Now ceiling,
    /// basis-point minimum bid increments, and automatic anti-snipe window extensions.
    EnglishAuction {
        starting_bid_atomic: u64,
        reserve_atomic: Option<u64>,
        buy_it_now_atomic: Option<u64>,
        min_increment_bps: u16,
        ends_at_unix: u64,
        anti_snipe_window_secs: u32,
        anti_snipe_extend_secs: u32,
        optional_arbiter: Option<AdvertisedEscrowTerms>,
    },
}

/// Optional 65-byte Bitcoin L1 `DCAN` `PropertyVault` provenance commitment bound directly
/// inside [`SignedFreebayListing`] (`Ductor PropertyVault × SignedFreebayListing`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreebayPropertyVaultBinding {
    pub asset_vault_id: String,
    pub dcan_anchor_bytes: [u8; 65],
    pub l1_anchor_txid: Option<[u8; 32]>,
}

impl FreebayPropertyVaultBinding {
    /// Construct and validate a [`FreebayPropertyVaultBinding`].
    pub fn new(
        asset_vault_id: String,
        dcan_anchor_bytes: [u8; 65],
        l1_anchor_txid: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        let binding = Self {
            asset_vault_id,
            dcan_anchor_bytes,
            l1_anchor_txid,
        };
        binding.validate()?;
        Ok(binding)
    }

    /// Decode `self.dcan_anchor_bytes` as a 65-byte [`DuctorL1Anchor`] (`b"DCAN"`, `version == 1`,
    /// `epoch_seq >= 1`, `1 <= entry_count <= MAX_DUCTOR_WITNESS_WINDOW`, non-zero `merkle_root`)
    /// and verify `profile_digest` matches `"mastercoin-freebay-provenance/v1"` or
    /// [`RECORD_CONTRACT_DCAN_PROFILE`] (`"mastercoin-record-contract/v1"`).
    pub fn decode_anchor(&self) -> Result<DuctorL1Anchor, String> {
        let anchor = DuctorL1Anchor::decode(&self.dcan_anchor_bytes)
            .map_err(|e| format!("invalid PropertyVault DuctorL1Anchor: {e}"))?;
        let freebay_profile = ductor_profile_digest(crate::freebay_mirror::FREEBAY_DCAN_PROFILE);
        let record_contract_profile = ductor_profile_digest(RECORD_CONTRACT_DCAN_PROFILE);
        if anchor.profile_digest != freebay_profile
            && anchor.profile_digest != record_contract_profile
        {
            return Err(format!(
                "PropertyVault DCAN profile_digest mismatch: expected {} or {}, got {}",
                hex::encode(&freebay_profile),
                hex::encode(&record_contract_profile),
                hex::encode(&anchor.profile_digest)
            ));
        }
        Ok(anchor)
    }

    /// Return the canonical 130-character lowercase hex encoding of `self.dcan_anchor_bytes`.
    pub fn anchor_hex(&self) -> String {
        hex::encode(&self.dcan_anchor_bytes)
    }

    /// Validate `asset_vault_id` (`1..=128` printable non-control ASCII with non-empty trim),
    /// `dcan_anchor_bytes`, and optional non-zero `l1_anchor_txid`.
    pub fn validate(&self) -> Result<DuctorL1Anchor, String> {
        crate::freebay_mirror::validate_asset_vault_id(&self.asset_vault_id)?;
        let anchor = self.decode_anchor()?;
        if let Some(txid) = self.l1_anchor_txid {
            if txid == [0u8; 32] {
                return Err(
                    "PropertyVault l1_anchor_txid must be non-zero when present".to_string()
                );
            }
        }
        Ok(anchor)
    }
}

/// Portable, self-authenticating Freebay listing signed by `seller_pubkey`.
///
/// Replicable across any P2P mirror, Tor hidden service, or local wallet directory with zero
/// central marketplace lock-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFreebayListing {
    pub version: u8,
    pub listing_id: [u8; 32],
    pub seller_pubkey: [u8; 33],
    pub seller_receive_address: Address,
    pub network: Network,
    pub title: String,
    pub category: FreebayCategory,
    pub condition: ItemCondition,
    pub summary: String,
    pub media_sha256s: Vec<[u8; 32]>,
    pub settle_asset: String,
    pub property_id: u32,
    pub accepted_rails: Vec<String>,
    pub ships_from_region: Option<String>,
    pub private_onion: Option<String>,
    pub kind: FreebayListingKind,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub property_vault: Option<FreebayPropertyVaultBinding>,
    pub visibility: ListingVisibility,
    pub signature: Vec<u8>,
}

impl SignedFreebayListing {
    /// Deterministically derive a unique 32-byte `listing_id` from `(seller_pubkey, title, created_at_unix, salt)`.
    pub fn derive_listing_id(
        seller_pubkey: &[u8; 33],
        title: &str,
        created_at_unix: u64,
        salt: &[u8; 32],
    ) -> [u8; 32] {
        let mut pre = Vec::with_capacity(128 + title.len());
        pre.extend_from_slice(b"Mastercoin:FreebayListingId:v1\0");
        pre.extend_from_slice(seller_pubkey);
        push_str_u32(&mut pre, title);
        pre.extend_from_slice(&created_at_unix.to_be_bytes());
        pre.extend_from_slice(salt);
        sha256(&pre)
    }

    /// Headline atomic price used for search filtering (`max_price_atomic`):
    /// fixed `price_atomic`, `total_price_atomic`, or `starting_bid_atomic`.
    pub fn headline_price_atomic(&self) -> u64 {
        match &self.kind {
            FreebayListingKind::BuyItNow { price_atomic, .. } => *price_atomic,
            FreebayListingKind::AtomicDigitalDownload { price_atomic, .. } => *price_atomic,
            FreebayListingKind::MilestoneCustomService {
                total_price_atomic, ..
            } => *total_price_atomic,
            FreebayListingKind::EnglishAuction {
                starting_bid_atomic,
                ..
            } => *starting_bid_atomic,
        }
    }

    /// Initial unit quantity available when the listing is first published.
    pub fn initial_quantity(&self) -> u32 {
        match &self.kind {
            FreebayListingKind::BuyItNow {
                quantity_available, ..
            } => *quantity_available,
            FreebayListingKind::AtomicDigitalDownload { .. }
            | FreebayListingKind::MilestoneCustomService { .. }
            | FreebayListingKind::EnglishAuction { .. } => 1,
        }
    }

    /// Return the advertised escrow arbiter terms, if any, across `BuyItNow`,
    /// `MilestoneCustomService`, and `EnglishAuction` modes.
    pub fn advertised_arbiter(&self) -> Option<&AdvertisedEscrowTerms> {
        match &self.kind {
            FreebayListingKind::BuyItNow {
                optional_arbiter, ..
            }
            | FreebayListingKind::EnglishAuction {
                optional_arbiter, ..
            } => optional_arbiter.as_ref(),
            FreebayListingKind::MilestoneCustomService { arbiter, .. } => Some(arbiter),
            FreebayListingKind::AtomicDigitalDownload { .. } => None,
        }
    }

    /// Deterministic order-binding memo hash embedded in a direct fixed-price
    /// [`CommercePaymentLink`].
    pub fn direct_checkout_memo_hash(&self, quantity: u32, amount_atomic: u64) -> [u8; 32] {
        let mut memo_pre = Vec::with_capacity(96);
        memo_pre.extend_from_slice(FREEBAY_CHECKOUT_MEMO_DOMAIN);
        memo_pre.push(0x01); // direct fixed-price checkout tag
        memo_pre.extend_from_slice(&self.listing_id);
        memo_pre.extend_from_slice(&self.signing_digest());
        memo_pre.extend_from_slice(&quantity.to_be_bytes());
        memo_pre.extend_from_slice(&amount_atomic.to_be_bytes());
        sha256(&memo_pre)
    }

    /// Compute exact per-tranche atomic payout amounts for a `MilestoneCustomService` listing,
    /// assigning any integer division remainder to the final tranche so legs sum strictly to
    /// `total_price_atomic` with zero rounding drift.
    pub fn compute_milestone_tranche_amounts(&self) -> Result<Vec<u64>, String> {
        let FreebayListingKind::MilestoneCustomService {
            total_price_atomic,
            tranche_shares_bps,
            ..
        } = &self.kind
        else {
            return Err("listing is not a MilestoneCustomService".to_string());
        };
        self.validate_fields()?;
        compute_milestone_tranche_amounts_checked(*total_price_atomic, tranche_shares_bps)
    }

    /// Validate all untrusted field bounds, Class C recipient rules, and mode-specific invariants.
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != FREEBAY_VERSION_V1 {
            return Err(format!(
                "unsupported FreebayListing version {}",
                self.version
            ));
        }
        if self.listing_id == [0u8; 32] {
            return Err("listing_id must be non-zero".to_string());
        }
        validate_compressed_pubkey(&self.seller_pubkey)
            .map_err(|e| format!("invalid seller_pubkey: {e}"))?;
        validate_class_c_recipient_address(&self.seller_receive_address, self.network)?;

        validate_printable_single_line(&self.title, "title", MAX_LISTING_TITLE_CHARS)?;
        validate_printable_multiline_summary(&self.summary)?;

        if self.media_sha256s.len() > MAX_LISTING_MEDIA_HASHES {
            return Err(format!(
                "media_sha256s count ({}) exceeds MAX_LISTING_MEDIA_HASHES ({MAX_LISTING_MEDIA_HASHES})",
                self.media_sha256s.len()
            ));
        }
        for (i, h) in self.media_sha256s.iter().enumerate() {
            if *h == [0u8; 32] {
                return Err(format!("media_sha256s[{i}] must be non-zero"));
            }
        }

        if !valid_commerce_token(&self.settle_asset, MAX_SETTLE_ASSET_LEN) {
            return Err(format!(
                "settle_asset must be 1..={MAX_SETTLE_ASSET_LEN} canonical token characters"
            ));
        }
        if self.property_id == 0 {
            return Err("property_id must be >= 1".to_string());
        }
        if self.accepted_rails.is_empty() || self.accepted_rails.len() > MAX_ACCEPTED_RAILS {
            return Err(format!(
                "accepted_rails must contain 1..={MAX_ACCEPTED_RAILS} unique rail tokens"
            ));
        }
        let mut seen_rails: HashSet<&str> = HashSet::with_capacity(self.accepted_rails.len());
        for r in &self.accepted_rails {
            if !valid_commerce_token(r, MAX_RAIL_TOKEN_LEN) {
                return Err(format!("invalid rail token '{r}'"));
            }
            if !seen_rails.insert(r.as_str()) {
                return Err(format!("duplicate rail token '{r}' in accepted_rails"));
            }
        }

        if let Some(ref region) = self.ships_from_region {
            validate_printable_single_line(
                region,
                "ships_from_region",
                MAX_SHIPS_FROM_REGION_CHARS,
            )?;
        }
        if let Some(ref ep) = self.private_onion {
            if !is_valid_v3_onion_ep(ep) {
                return Err(format!(
                    "private_onion must be a valid 56-char Tor v3 .onion:port, got '{ep}'"
                ));
            }
        }

        if self.created_at_unix == 0 {
            return Err("created_at_unix must be > 0".to_string());
        }
        let ttl = self
            .expires_at_unix
            .checked_sub(self.created_at_unix)
            .ok_or_else(|| {
                "expires_at_unix must be strictly greater than created_at_unix".to_string()
            })?;
        if ttl == 0 || ttl > MAX_LISTING_TTL_SECS {
            return Err(format!(
                "listing TTL ({ttl}s) must be in 1..={MAX_LISTING_TTL_SECS}"
            ));
        }

        match &self.kind {
            FreebayListingKind::BuyItNow {
                price_atomic,
                quantity_available,
                optional_arbiter,
                allow_best_offer: _,
            } => {
                validate_omni_atomic_amount(*price_atomic, "price_atomic")?;
                if *quantity_available == 0 {
                    return Err("quantity_available must be >= 1".to_string());
                }
                if let Some(ref arb) = optional_arbiter {
                    validate_advertised_arbiter(arb, &self.seller_pubkey)?;
                }
            }
            FreebayListingKind::AtomicDigitalDownload {
                price_atomic,
                adaptor_point_t,
                ciphertext_sha256,
                plaintext_sha256,
            } => {
                validate_omni_atomic_amount(*price_atomic, "price_atomic")?;
                validate_compressed_pubkey(adaptor_point_t)
                    .map_err(|e| format!("invalid adaptor_point_t: {e}"))?;
                if adaptor_point_t == &self.seller_pubkey {
                    return Err("adaptor_point_t must be distinct from seller_pubkey".to_string());
                }
                if *ciphertext_sha256 == [0u8; 32] {
                    return Err("ciphertext_sha256 must be non-zero".to_string());
                }
                if *plaintext_sha256 == [0u8; 32] {
                    return Err("plaintext_sha256 must be non-zero".to_string());
                }
            }
            FreebayListingKind::MilestoneCustomService {
                total_price_atomic,
                tranche_shares_bps,
                arbiter,
            } => {
                compute_milestone_tranche_amounts_checked(*total_price_atomic, tranche_shares_bps)?;
                validate_advertised_arbiter(arbiter, &self.seller_pubkey)?;
            }
            FreebayListingKind::EnglishAuction {
                starting_bid_atomic,
                reserve_atomic,
                buy_it_now_atomic,
                min_increment_bps,
                ends_at_unix,
                anti_snipe_window_secs,
                anti_snipe_extend_secs,
                optional_arbiter,
            } => {
                validate_omni_atomic_amount(*starting_bid_atomic, "starting_bid_atomic")?;
                if let Some(reserve) = reserve_atomic {
                    validate_omni_atomic_amount(*reserve, "reserve_atomic")?;
                    if *reserve < *starting_bid_atomic {
                        return Err("reserve_atomic must be >= starting_bid_atomic".to_string());
                    }
                }
                if let Some(bin) = buy_it_now_atomic {
                    validate_omni_atomic_amount(*bin, "buy_it_now_atomic")?;
                    let floor = reserve_atomic.unwrap_or(*starting_bid_atomic);
                    if *bin <= floor {
                        return Err(
                            "buy_it_now_atomic must be strictly greater than reserve_atomic and starting_bid_atomic"
                                .to_string(),
                        );
                    }
                }
                if !(MIN_AUCTION_INCREMENT_BPS..=MAX_AUCTION_INCREMENT_BPS)
                    .contains(min_increment_bps)
                {
                    return Err(format!(
                        "min_increment_bps ({min_increment_bps}) must be in {MIN_AUCTION_INCREMENT_BPS}..={MAX_AUCTION_INCREMENT_BPS}"
                    ));
                }
                if *ends_at_unix <= self.created_at_unix || *ends_at_unix > self.expires_at_unix {
                    return Err(
                        "EnglishAuction ends_at_unix must satisfy created_at_unix < ends_at_unix <= expires_at_unix"
                            .to_string(),
                    );
                }
                if *anti_snipe_window_secs > MAX_ANTI_SNIPE_WINDOW_SECS {
                    return Err(format!(
                        "anti_snipe_window_secs ({anti_snipe_window_secs}) exceeds {MAX_ANTI_SNIPE_WINDOW_SECS}"
                    ));
                }
                if *anti_snipe_extend_secs > MAX_ANTI_SNIPE_EXTEND_SECS {
                    return Err(format!(
                        "anti_snipe_extend_secs ({anti_snipe_extend_secs}) exceeds {MAX_ANTI_SNIPE_EXTEND_SECS}"
                    ));
                }
                if let Some(ref arb) = optional_arbiter {
                    validate_advertised_arbiter(arb, &self.seller_pubkey)?;
                }
            }
        }

        if let Some(ref pv) = self.property_vault {
            pv.validate()?;
            if matches!(self.kind, FreebayListingKind::AtomicDigitalDownload { .. }) {
                return Err(
                    "property_vault DCAN commitment is not permitted on AtomicDigitalDownload listings"
                        .to_string(),
                );
            }
        }

        Ok(())
    }

    /// Canonical 1-to-1 injective signing digest (`b"Mastercoin:FreebayListing:v1\0"`).
    ///
    /// Every variable-length string or slice carries a 4-byte big-endian (`u32`) length prefix,
    /// every integer uses fixed-width big-endian bytes, and every `Option` carries an explicit
    /// `0x00`/`0x01` presence tag.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(640);
        pre.extend_from_slice(FREEBAY_LISTING_DOMAIN);
        pre.push(self.version);
        pre.extend_from_slice(&self.listing_id);
        pre.extend_from_slice(&self.seller_pubkey);
        push_address(&mut pre, &self.seller_receive_address);
        pre.push(network_tag(self.network));
        push_str_u32(&mut pre, &self.title);
        pre.push(self.category as u8);
        pre.push(self.condition as u8);
        push_str_u32(&mut pre, &self.summary);
        pre.extend_from_slice(&(self.media_sha256s.len() as u32).to_be_bytes());
        for h in &self.media_sha256s {
            pre.extend_from_slice(h);
        }
        push_str_u32(&mut pre, &self.settle_asset);
        pre.extend_from_slice(&self.property_id.to_be_bytes());
        pre.extend_from_slice(&(self.accepted_rails.len() as u32).to_be_bytes());
        for r in &self.accepted_rails {
            push_str_u32(&mut pre, r);
        }
        push_opt_str_u32(&mut pre, &self.ships_from_region);
        push_opt_str_u32(&mut pre, &self.private_onion);

        match &self.kind {
            FreebayListingKind::BuyItNow {
                price_atomic,
                quantity_available,
                optional_arbiter,
                allow_best_offer,
            } => {
                pre.push(0x01);
                pre.extend_from_slice(&price_atomic.to_be_bytes());
                pre.extend_from_slice(&quantity_available.to_be_bytes());
                push_opt_arbiter(&mut pre, optional_arbiter);
                pre.push(u8::from(*allow_best_offer));
            }
            FreebayListingKind::AtomicDigitalDownload {
                price_atomic,
                adaptor_point_t,
                ciphertext_sha256,
                plaintext_sha256,
            } => {
                pre.push(0x02);
                pre.extend_from_slice(&price_atomic.to_be_bytes());
                pre.extend_from_slice(adaptor_point_t);
                pre.extend_from_slice(ciphertext_sha256);
                pre.extend_from_slice(plaintext_sha256);
            }
            FreebayListingKind::MilestoneCustomService {
                total_price_atomic,
                tranche_shares_bps,
                arbiter,
            } => {
                pre.push(0x03);
                pre.extend_from_slice(&total_price_atomic.to_be_bytes());
                pre.extend_from_slice(&(tranche_shares_bps.len() as u32).to_be_bytes());
                for &share in tranche_shares_bps {
                    pre.extend_from_slice(&share.to_be_bytes());
                }
                push_arbiter(&mut pre, arbiter);
            }
            FreebayListingKind::EnglishAuction {
                starting_bid_atomic,
                reserve_atomic,
                buy_it_now_atomic,
                min_increment_bps,
                ends_at_unix,
                anti_snipe_window_secs,
                anti_snipe_extend_secs,
                optional_arbiter,
            } => {
                pre.push(0x04);
                pre.extend_from_slice(&starting_bid_atomic.to_be_bytes());
                push_opt_u64(&mut pre, *reserve_atomic);
                push_opt_u64(&mut pre, *buy_it_now_atomic);
                pre.extend_from_slice(&min_increment_bps.to_be_bytes());
                pre.extend_from_slice(&ends_at_unix.to_be_bytes());
                pre.extend_from_slice(&anti_snipe_window_secs.to_be_bytes());
                pre.extend_from_slice(&anti_snipe_extend_secs.to_be_bytes());
                push_opt_arbiter(&mut pre, optional_arbiter);
            }
        }

        pre.extend_from_slice(&self.created_at_unix.to_be_bytes());
        pre.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        match &self.property_vault {
            None => pre.push(0x00),
            Some(pv) => {
                pre.push(0x01);
                push_str_u32(&mut pre, &pv.asset_vault_id);
                pre.extend_from_slice(&pv.dcan_anchor_bytes);
                match &pv.l1_anchor_txid {
                    None => pre.push(0x00),
                    Some(txid) => {
                        pre.push(0x01);
                        pre.extend_from_slice(txid);
                    }
                }
            }
        }
        pre.push(self.visibility as u8);
        sha256(&pre)
    }

    /// Set (or clear) the optional 65-byte Bitcoin L1 `DCAN` [`FreebayPropertyVaultBinding`]
    /// and atomically re-sign this listing with `seller_sk`.
    pub fn set_property_vault(
        &mut self,
        seller_sk: &SecretKey,
        binding: Option<FreebayPropertyVaultBinding>,
    ) -> Result<(), String> {
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("seller_sk does not match listing.seller_pubkey".to_string());
        }
        if let Some(ref pv) = binding {
            pv.validate()?;
        }
        let prev_pv = std::mem::replace(&mut self.property_vault, binding);
        let prev_sig = self.signature.clone();
        if let Err(e) = self.sign(seller_sk) {
            self.property_vault = prev_pv;
            self.signature = prev_sig;
            return Err(e);
        }
        Ok(())
    }

    /// Update the signed Axis-1 [`ListingVisibility`] and atomically re-sign with `seller_sk`.
    pub fn set_visibility(
        &mut self,
        seller_sk: &SecretKey,
        visibility: ListingVisibility,
    ) -> Result<(), String> {
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("seller_sk does not match listing.seller_pubkey".to_string());
        }
        let prev_vis = std::mem::replace(&mut self.visibility, visibility);
        let prev_sig = self.signature.clone();
        if let Err(e) = self.sign(seller_sk) {
            self.visibility = prev_vis;
            self.signature = prev_sig;
            return Err(e);
        }
        Ok(())
    }

    /// Explicitly verify a 1-to-1 [`ListingVisibility::DirectSubaddressOnly`] bespoke quote
    /// received inside an `MSCM1` stealth envelope (checking ECDSA signature, non-expiry, clock
    /// skew, and optional `viewer_wot` revocation gates without indexing into public directory search).
    pub fn verify_direct_subaddress_quote(
        &self,
        viewer_wot: Option<&WotGraph>,
        now_unix: u64,
    ) -> Result<(), String> {
        if self.visibility != ListingVisibility::DirectSubaddressOnly {
            return Err(format!(
                "expected ListingVisibility::DirectSubaddressOnly for private quote, got '{}'",
                self.visibility.as_str()
            ));
        }
        self.verify(now_unix)?;
        if let Some(wot) = viewer_wot {
            if FreebayDirectory::is_listing_revoked_in_wot(self, wot) {
                return Err(
                    "DirectSubaddressOnly quote rejected: seller or advertised arbiter is actively revoked in Web of Trust"
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    /// Sign this listing with `seller_sk`, validating all fields and self-verifying low-S DER.
    pub fn sign(&mut self, seller_sk: &SecretKey) -> Result<(), String> {
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("seller_sk does not match listing.seller_pubkey".to_string());
        }
        self.validate_fields()?;
        let digest = self.signing_digest();
        let sig = seller_sk.sign_ecdsa_der(&digest);
        if !verify_ecdsa_der(&self.seller_pubkey, &digest, &sig)? {
            return Err("internal self-verify failed on SignedFreebayListing".to_string());
        }
        self.signature = sig;
        Ok(())
    }

    /// Verify field invariants and strict BIP-66 low-S DER ECDSA signature without checking expiry.
    pub fn verify_signature_only(&self) -> Result<(), String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.seller_pubkey, &digest, &self.signature)
            .map_err(|e| format!("FreebayListing signature verification error: {e}"))?;
        if !ok {
            return Err("FreebayListing ECDSA signature invalid".to_string());
        }
        Ok(())
    }

    /// Verify field invariants, strict BIP-66 low-S DER signature, clock-skew bound, and non-expiry at `now_unix`.
    pub fn verify(&self, now_unix: u64) -> Result<(), String> {
        self.verify_signature_only()?;
        if self.created_at_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(format!(
                "FreebayListing created_at_unix ({}) exceeds now_unix ({now_unix}) + MAX_CLOCK_SKEW_SECS ({MAX_CLOCK_SKEW_SECS})",
                self.created_at_unix
            ));
        }
        if now_unix >= self.expires_at_unix {
            return Err(format!(
                "FreebayListing expired (now={now_unix} >= expires_at={})",
                self.expires_at_unix
            ));
        }
        Ok(())
    }

    /// Deterministically generate a seller-signed [`CommercePaymentLink`] (`mastercoin://pay?...`
    /// or `mastercoin://escrow?...`) for fixed-price checkout (`BuyItNow`,
    /// `AtomicDigitalDownload`, or `MilestoneCustomService`).
    pub fn to_direct_checkout_link(
        &self,
        seller_sk: &SecretKey,
        quantity: u32,
        use_escrow_protection: bool,
        now_unix: u64,
        checkout_expires_at_unix: u64,
    ) -> Result<CommercePaymentLink, String> {
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("seller_sk does not match listing.seller_pubkey".to_string());
        }
        self.verify(now_unix)?;
        if quantity == 0 {
            return Err("checkout quantity must be >= 1".to_string());
        }
        if checkout_expires_at_unix <= now_unix {
            return Err("checkout_expires_at_unix must be > now_unix".to_string());
        }
        if checkout_expires_at_unix > self.expires_at_unix {
            return Err(
                "checkout_expires_at_unix cannot exceed listing.expires_at_unix".to_string(),
            );
        }

        let (amount_atomic, escrow_terms) = match &self.kind {
            FreebayListingKind::BuyItNow {
                price_atomic,
                quantity_available,
                optional_arbiter,
                ..
            } => {
                if quantity > *quantity_available {
                    return Err(format!(
                        "requested quantity ({quantity}) exceeds quantity_available ({quantity_available})"
                    ));
                }
                let total = price_atomic
                    .checked_mul(u64::from(quantity))
                    .ok_or_else(|| "checkout total amount overflow".to_string())?;
                validate_omni_atomic_amount(total, "checkout_total_atomic")?;
                let terms =
                    if use_escrow_protection {
                        Some(optional_arbiter.clone().ok_or_else(|| {
                            "listing has no optional_arbiter configured".to_string()
                        })?)
                    } else {
                        None
                    };
                (total, terms)
            }
            FreebayListingKind::AtomicDigitalDownload { price_atomic, .. } => {
                if quantity != 1 {
                    return Err("AtomicDigitalDownload checkout quantity must be 1".to_string());
                }
                if use_escrow_protection {
                    return Err(
                        "AtomicDigitalDownload uses 0%-fee adaptor-sig atomic settlement, not arbiter escrow"
                            .to_string(),
                    );
                }
                (*price_atomic, None)
            }
            FreebayListingKind::MilestoneCustomService {
                total_price_atomic,
                arbiter,
                ..
            } => {
                if quantity != 1 {
                    return Err("MilestoneCustomService checkout quantity must be 1".to_string());
                }
                if !use_escrow_protection {
                    return Err(
                        "MilestoneCustomService requires arbiter escrow protection".to_string()
                    );
                }
                (*total_price_atomic, Some(arbiter.clone()))
            }
            FreebayListingKind::EnglishAuction { .. } => {
                return Err(
                    "EnglishAuction requires AuctionBook resolution and SignedOfferAcceptance"
                        .to_string(),
                );
            }
        };

        let memo_hash = self.direct_checkout_memo_hash(quantity, amount_atomic);

        let kind = if escrow_terms.is_some() {
            CommerceLinkKind::EscrowTermsAdvertisement
        } else {
            CommerceLinkKind::DirectPay
        };

        let mut link = CommercePaymentLink {
            kind,
            seller_pubkey: self.seller_pubkey,
            settle_asset: self.settle_asset.clone(),
            amount_atomic: u128::from(amount_atomic),
            network: network_to_commerce_str(self.network).to_string(),
            accepted_rails: self.accepted_rails.clone(),
            private_onion: self.private_onion.clone(),
            memo_hash: Some(memo_hash),
            expires_at_unix: checkout_expires_at_unix,
            escrow_terms,
            signature: Vec::new(),
        };
        link.sign(seller_sk)?;
        Ok(link)
    }

    /// Buyer-side verification of a fixed-price [`CommercePaymentLink`] against this signed
    /// [`SignedFreebayListing`], blocking amount tampering, escrow-protection stripping,
    /// unagreed arbiter substitution, rail/network/onion mismatch, and expired invoices.
    pub fn verify_direct_checkout_link(
        &self,
        link: &CommercePaymentLink,
        quantity: u32,
        require_escrow: bool,
        now_unix: u64,
    ) -> Result<(), String> {
        self.verify(now_unix)?;
        link.verify_at(now_unix)?;
        if now_unix >= link.expires_at_unix {
            return Err(format!(
                "direct checkout payment link expired (now={now_unix} >= expires_at={})",
                link.expires_at_unix
            ));
        }
        if link.expires_at_unix > self.expires_at_unix {
            return Err(format!(
                "direct checkout link expires_at_unix ({}) exceeds listing expires_at_unix ({})",
                link.expires_at_unix, self.expires_at_unix
            ));
        }
        if quantity == 0 {
            return Err("checkout quantity must be >= 1".to_string());
        }

        let expected_amount_atomic = match &self.kind {
            FreebayListingKind::BuyItNow {
                price_atomic,
                quantity_available,
                optional_arbiter,
                ..
            } => {
                if quantity > *quantity_available {
                    return Err(format!(
                        "checkout quantity ({quantity}) exceeds quantity_available ({quantity_available})"
                    ));
                }
                let total = price_atomic
                    .checked_mul(u64::from(quantity))
                    .ok_or_else(|| "checkout total amount overflow".to_string())?;
                validate_omni_atomic_amount(total, "checkout_total_atomic")?;
                if require_escrow {
                    let expected_arb = optional_arbiter.as_ref().ok_or_else(|| {
                        "buyer requires escrow protection, but listing has no optional_arbiter"
                            .to_string()
                    })?;
                    if link.kind != CommerceLinkKind::EscrowTermsAdvertisement
                        || link.escrow_terms.as_ref() != Some(expected_arb)
                    {
                        return Err(
                            "checkout payment link stripped required escrow protection or substituted unagreed arbiter"
                                .to_string(),
                        );
                    }
                } else {
                    match link.kind {
                        CommerceLinkKind::DirectPay => {
                            if link.escrow_terms.is_some() {
                                return Err("DirectPay link cannot carry escrow_terms".to_string());
                            }
                        }
                        CommerceLinkKind::EscrowTermsAdvertisement => {
                            let expected_arb = optional_arbiter.as_ref().ok_or_else(|| {
                                "payment link advertises escrow, but listing has no optional_arbiter"
                                    .to_string()
                            })?;
                            if link.escrow_terms.as_ref() != Some(expected_arb) {
                                return Err(
                                    "checkout payment link substituted unagreed escrow_terms"
                                        .to_string(),
                                );
                            }
                        }
                    }
                }
                total
            }
            FreebayListingKind::AtomicDigitalDownload { price_atomic, .. } => {
                if quantity != 1 {
                    return Err("AtomicDigitalDownload checkout quantity must be 1".to_string());
                }
                if require_escrow {
                    return Err(
                        "AtomicDigitalDownload uses 0%-fee adaptor-sig atomic settlement, not arbiter escrow"
                            .to_string(),
                    );
                }
                if link.kind != CommerceLinkKind::DirectPay || link.escrow_terms.is_some() {
                    return Err(
                        "AtomicDigitalDownload payment link must be DirectPay without arbiter escrow"
                            .to_string(),
                    );
                }
                *price_atomic
            }
            FreebayListingKind::MilestoneCustomService {
                total_price_atomic,
                arbiter,
                ..
            } => {
                if quantity != 1 {
                    return Err("MilestoneCustomService checkout quantity must be 1".to_string());
                }
                if link.kind != CommerceLinkKind::EscrowTermsAdvertisement
                    || link.escrow_terms.as_ref() != Some(arbiter)
                {
                    return Err(
                        "MilestoneCustomService payment link must preserve exact listing arbiter escrow_terms"
                            .to_string(),
                    );
                }
                *total_price_atomic
            }
            FreebayListingKind::EnglishAuction { .. } => {
                return Err(
                    "EnglishAuction requires SignedOfferAcceptance::verify_checkout_payment_link"
                        .to_string(),
                );
            }
        };

        if link.seller_pubkey != self.seller_pubkey {
            return Err("payment link seller_pubkey does not match listing".to_string());
        }
        if link.settle_asset != self.settle_asset {
            return Err("payment link settle_asset does not match listing".to_string());
        }
        if link.amount_atomic != u128::from(expected_amount_atomic) {
            return Err(format!(
                "payment link amount_atomic ({}) does not match expected checkout total ({expected_amount_atomic})",
                link.amount_atomic
            ));
        }
        if link.network != network_to_commerce_str(self.network) {
            return Err("payment link network does not match listing.network".to_string());
        }
        if link.accepted_rails != self.accepted_rails {
            return Err(
                "payment link accepted_rails do not match listing.accepted_rails".to_string(),
            );
        }
        if link.private_onion != self.private_onion {
            return Err(
                "payment link private_onion does not match listing.private_onion".to_string(),
            );
        }
        let expected_memo = self.direct_checkout_memo_hash(quantity, expected_amount_atomic);
        if link.memo_hash != Some(expected_memo) {
            return Err(
                "payment link memo_hash does not match deterministic listing checkout memo_hash"
                    .to_string(),
            );
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 2. Seller-Signed Listing Updates / Tombstones
// ---------------------------------------------------------------------------

/// Mutable lifecycle status of a Freebay listing attested by its seller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListingLifecycleState {
    /// Listing remains open with `remaining_qty >= 1` available units.
    Active { remaining_qty: u32 },
    /// Listing is completely sold out, optionally referencing the L1/L2 `settlement_txid`.
    SoldOut { settlement_txid: Option<[u8; 32]> },
    /// Listing has been withdrawn/tombstoned by the seller.
    Delisted,
}

/// Outcome of replicating a [`SignedListingStateUpdate`] into a peer/directory state table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateUpdateOutcome {
    /// Higher `seq` applied and superseded any prior state.
    Applied,
    /// Stale lower `seq` ignored because a strictly higher `seq` is already present.
    Superseded,
    /// Exact idempotent duplicate of the current `seq` and state.
    Duplicate,
}

/// Seller-signed monotonic state update or tombstone (`b"Mastercoin:FreebayListingUpdate:v1\0"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedListingStateUpdate {
    pub seq: u64,
    pub listing_id: [u8; 32],
    pub seller_pubkey: [u8; 33],
    pub new_state: ListingLifecycleState,
    pub updated_at_unix: u64,
    pub signature: Vec<u8>,
}

impl SignedListingStateUpdate {
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.seq == 0 {
            return Err("SignedListingStateUpdate seq must be >= 1".to_string());
        }
        if self.listing_id == [0u8; 32] {
            return Err("listing_id must be non-zero".to_string());
        }
        validate_compressed_pubkey(&self.seller_pubkey)
            .map_err(|e| format!("invalid seller_pubkey: {e}"))?;
        if self.updated_at_unix == 0 {
            return Err("updated_at_unix must be > 0".to_string());
        }
        match &self.new_state {
            ListingLifecycleState::Active { remaining_qty } => {
                if *remaining_qty == 0 {
                    return Err(
                        "ListingLifecycleState::Active remaining_qty must be >= 1 (use SoldOut for 0)"
                            .to_string(),
                    );
                }
            }
            ListingLifecycleState::SoldOut {
                settlement_txid: Some(txid),
            } => {
                if *txid == [0u8; 32] {
                    return Err("settlement_txid must be non-zero when present".to_string());
                }
            }
            ListingLifecycleState::SoldOut {
                settlement_txid: None,
            }
            | ListingLifecycleState::Delisted => {}
        }
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(144);
        pre.extend_from_slice(FREEBAY_LISTING_UPDATE_DOMAIN);
        pre.extend_from_slice(&self.seq.to_be_bytes());
        pre.extend_from_slice(&self.listing_id);
        pre.extend_from_slice(&self.seller_pubkey);
        match &self.new_state {
            ListingLifecycleState::Active { remaining_qty } => {
                pre.push(0x01);
                pre.extend_from_slice(&remaining_qty.to_be_bytes());
            }
            ListingLifecycleState::SoldOut { settlement_txid } => {
                pre.push(0x02);
                match settlement_txid {
                    None => pre.push(0x00),
                    Some(txid) => {
                        pre.push(0x01);
                        pre.extend_from_slice(txid);
                    }
                }
            }
            ListingLifecycleState::Delisted => {
                pre.push(0x03);
            }
        }
        pre.extend_from_slice(&self.updated_at_unix.to_be_bytes());
        sha256(&pre)
    }

    pub fn create_signed(
        seller_sk: &SecretKey,
        listing_id: [u8; 32],
        seq: u64,
        new_state: ListingLifecycleState,
        updated_at_unix: u64,
    ) -> Result<Self, String> {
        let mut upd = Self {
            seq,
            listing_id,
            seller_pubkey: seller_sk.compressed_pubkey(),
            new_state,
            updated_at_unix,
            signature: Vec::new(),
        };
        upd.sign(seller_sk)?;
        Ok(upd)
    }

    pub fn sign(&mut self, seller_sk: &SecretKey) -> Result<(), String> {
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("seller_sk does not match update.seller_pubkey".to_string());
        }
        self.validate_fields()?;
        let digest = self.signing_digest();
        let sig = seller_sk.sign_ecdsa_der(&digest);
        if !verify_ecdsa_der(&self.seller_pubkey, &digest, &sig)? {
            return Err("internal self-verify failed on SignedListingStateUpdate".to_string());
        }
        self.signature = sig;
        Ok(())
    }

    pub fn verify(&self) -> Result<(), String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.seller_pubkey, &digest, &self.signature)
            .map_err(|e| format!("SignedListingStateUpdate signature error: {e}"))?;
        if !ok {
            return Err("SignedListingStateUpdate ECDSA signature invalid".to_string());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 3. Non-Custodial Auctions & Best-Offer Negotiation
// ---------------------------------------------------------------------------

/// Distinguishes competitive English-auction bids from fixed-listing Best-Offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BidOrOfferKind {
    AuctionBid = 1,
    BestOffer = 2,
}

/// Buyer-signed non-custodial auction bid or Best-Offer (`b"Mastercoin:FreebayBid:v1\0"`).
///
/// Mechanically forbids `bidder_pubkey == seller_pubkey` so a seller cannot self-bid to shill
/// their own auction under their listing identity key, and supports an optional `proof_of_funds_utxo`
/// commitment so sellers/directories can filter 0-UTXO griefing spam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBidOrOffer {
    pub listing_id: [u8; 32],
    pub seller_pubkey: [u8; 33],
    pub bidder_pubkey: [u8; 33],
    pub bid_kind: BidOrOfferKind,
    pub amount_atomic: u64,
    pub proof_of_funds_utxo: Option<OutPoint>,
    pub submitted_at_unix: u64,
    pub expires_at_unix: u64,
    pub signature: Vec<u8>,
}

impl SignedBidOrOffer {
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.listing_id == [0u8; 32] {
            return Err("listing_id must be non-zero".to_string());
        }
        validate_compressed_pubkey(&self.seller_pubkey)
            .map_err(|e| format!("invalid seller_pubkey: {e}"))?;
        validate_compressed_pubkey(&self.bidder_pubkey)
            .map_err(|e| format!("invalid bidder_pubkey: {e}"))?;
        if self.bidder_pubkey == self.seller_pubkey {
            return Err(
                "shill bid rejected: bidder_pubkey must be distinct from seller_pubkey".to_string(),
            );
        }
        validate_omni_atomic_amount(self.amount_atomic, "amount_atomic")?;
        if let Some(ref op) = self.proof_of_funds_utxo {
            if op.txid == [0u8; 32] {
                return Err("proof_of_funds_utxo.txid must be non-zero".to_string());
            }
        }
        if self.submitted_at_unix == 0 {
            return Err("submitted_at_unix must be > 0".to_string());
        }
        let bid_ttl = self
            .expires_at_unix
            .checked_sub(self.submitted_at_unix)
            .ok_or_else(|| "expires_at_unix must be > submitted_at_unix".to_string())?;
        if bid_ttl == 0 || bid_ttl > MAX_BID_TTL_SECS {
            return Err(format!(
                "SignedBidOrOffer TTL ({bid_ttl}s) must be in 1..={MAX_BID_TTL_SECS}"
            ));
        }
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(192);
        pre.extend_from_slice(FREEBAY_BID_DOMAIN);
        pre.extend_from_slice(&self.listing_id);
        pre.extend_from_slice(&self.seller_pubkey);
        pre.extend_from_slice(&self.bidder_pubkey);
        pre.push(self.bid_kind as u8);
        pre.extend_from_slice(&self.amount_atomic.to_be_bytes());
        match &self.proof_of_funds_utxo {
            None => pre.push(0x00),
            Some(op) => {
                pre.push(0x01);
                pre.extend_from_slice(&op.txid);
                pre.extend_from_slice(&op.vout.to_be_bytes());
            }
        }
        pre.extend_from_slice(&self.submitted_at_unix.to_be_bytes());
        pre.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        sha256(&pre)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        bidder_sk: &SecretKey,
        listing: &SignedFreebayListing,
        bid_kind: BidOrOfferKind,
        amount_atomic: u64,
        proof_of_funds_utxo: Option<OutPoint>,
        submitted_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self, String> {
        let mut bid = Self {
            listing_id: listing.listing_id,
            seller_pubkey: listing.seller_pubkey,
            bidder_pubkey: bidder_sk.compressed_pubkey(),
            bid_kind,
            amount_atomic,
            proof_of_funds_utxo,
            submitted_at_unix,
            expires_at_unix,
            signature: Vec::new(),
        };
        bid.sign(bidder_sk)?;
        Ok(bid)
    }

    pub fn sign(&mut self, bidder_sk: &SecretKey) -> Result<(), String> {
        if bidder_sk.compressed_pubkey() != self.bidder_pubkey {
            return Err("bidder_sk does not match bid.bidder_pubkey".to_string());
        }
        self.validate_fields()?;
        let digest = self.signing_digest();
        let sig = bidder_sk.sign_ecdsa_der(&digest);
        if !verify_ecdsa_der(&self.bidder_pubkey, &digest, &sig)? {
            return Err("internal self-verify failed on SignedBidOrOffer".to_string());
        }
        self.signature = sig;
        Ok(())
    }

    pub fn verify_signature_only(&self) -> Result<(), String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.bidder_pubkey, &digest, &self.signature)
            .map_err(|e| format!("SignedBidOrOffer signature error: {e}"))?;
        if !ok {
            return Err("SignedBidOrOffer ECDSA signature invalid".to_string());
        }
        Ok(())
    }

    pub fn verify_at(&self, now_unix: u64) -> Result<(), String> {
        self.verify_signature_only()?;
        if self.submitted_at_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(format!(
                "SignedBidOrOffer submitted_at_unix ({}) exceeds now_unix ({now_unix}) + MAX_CLOCK_SKEW_SECS ({MAX_CLOCK_SKEW_SECS})",
                self.submitted_at_unix
            ));
        }
        if now_unix >= self.expires_at_unix {
            return Err(format!(
                "SignedBidOrOffer expired (now={now_unix} >= expires_at={})",
                self.expires_at_unix
            ));
        }
        Ok(())
    }
}

/// Result returned when [`AuctionBook::submit_bid`] accepts a new high bid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BidSubmitOutcome {
    pub effective_ends_at_unix: u64,
    pub extended: bool,
    pub extensions_count: u32,
}

/// Terminal outcome of an [`AuctionBook`] once `now_unix >= effective_ends_at_unix`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuctionResolution {
    Won {
        winner_pubkey: [u8; 33],
        winning_bid_atomic: u64,
    },
    ReserveNotMet,
    NoBids,
}

/// Deterministic, non-custodial English auction orderbook with automatic anti-sniping extensions.
#[derive(Debug, Clone)]
pub struct AuctionBook {
    listing: SignedFreebayListing,
    starting_bid_atomic: u64,
    reserve_atomic: Option<u64>,
    min_increment_bps: u16,
    anti_snipe_window_secs: u32,
    anti_snipe_extend_secs: u32,
    effective_ends_at_unix: u64,
    extensions_count: u32,
    require_proof_of_funds: bool,
    last_bid_received_at_unix: Option<u64>,
    bids: Vec<SignedBidOrOffer>,
}

impl AuctionBook {
    /// Open a verified [`AuctionBook`] for an `EnglishAuction` listing.
    pub fn new(
        listing: SignedFreebayListing,
        require_proof_of_funds: bool,
    ) -> Result<Self, String> {
        listing.verify_signature_only()?;
        let FreebayListingKind::EnglishAuction {
            starting_bid_atomic,
            reserve_atomic,
            buy_it_now_atomic: _,
            min_increment_bps,
            ends_at_unix,
            anti_snipe_window_secs,
            anti_snipe_extend_secs,
            optional_arbiter: _,
        } = listing.kind
        else {
            return Err("AuctionBook requires an EnglishAuction listing".to_string());
        };
        Ok(Self {
            listing,
            starting_bid_atomic,
            reserve_atomic,
            min_increment_bps,
            anti_snipe_window_secs,
            anti_snipe_extend_secs,
            effective_ends_at_unix: ends_at_unix,
            extensions_count: 0,
            require_proof_of_funds,
            last_bid_received_at_unix: None,
            bids: Vec::new(),
        })
    }

    pub fn listing(&self) -> &SignedFreebayListing {
        &self.listing
    }

    pub fn bids(&self) -> &[SignedBidOrOffer] {
        &self.bids
    }

    pub fn effective_ends_at_unix(&self) -> u64 {
        self.effective_ends_at_unix
    }

    pub fn extensions_count(&self) -> u32 {
        self.extensions_count
    }

    pub fn high_bid(&self) -> Option<&SignedBidOrOffer> {
        self.bids.last()
    }

    /// Worst-case auction close timestamp if all remaining `MAX_AUCTION_EXTENSIONS` anti-snipe
    /// extensions are triggered.
    pub fn max_possible_close_unix(&self) -> Result<u64, String> {
        let remaining_extensions =
            u64::from(MAX_AUCTION_EXTENSIONS.saturating_sub(self.extensions_count));
        let max_ext_secs = remaining_extensions
            .checked_mul(u64::from(self.anti_snipe_extend_secs))
            .ok_or_else(|| "max_possible_close extension multiplication overflow".to_string())?;
        self.effective_ends_at_unix
            .checked_add(max_ext_secs)
            .ok_or_else(|| "max_possible_close addition overflow".to_string())
    }

    /// Minimum `expires_at_unix` required on any submitted [`SignedBidOrOffer`] so an attacker
    /// cannot win an auction with a short-TTL bid that expires before post-close settlement
    /// (`max_possible_close + MIN_AUCTION_SETTLEMENT_GRACE_SECS`).
    pub fn min_bid_expires_at_unix(&self) -> Result<u64, String> {
        self.max_possible_close_unix()?
            .checked_add(MIN_AUCTION_SETTLEMENT_GRACE_SECS)
            .ok_or_else(|| "min_bid_expires_at_unix addition overflow".to_string())
    }

    /// Minimum atomic bid required for the next bid:
    /// - `starting_bid_atomic` on the first bid
    /// - `high_bid + max(1, (high_bid * min_increment_bps) / 10_000)` on subsequent bids (checked `u128`).
    pub fn min_next_bid_atomic(&self) -> Result<u64, String> {
        let Some(current) = self.high_bid() else {
            return Ok(self.starting_bid_atomic);
        };
        let high = u128::from(current.amount_atomic);
        let prod = high
            .checked_mul(u128::from(self.min_increment_bps))
            .ok_or_else(|| "auction bid increment multiplication overflow".to_string())?;
        let inc = (prod / u128::from(TOTAL_BPS)).max(1);
        let next = high
            .checked_add(inc)
            .ok_or_else(|| "auction next bid overflow".to_string())?;
        if next > u128::from(MAX_INT_8_BYTES) {
            return Err("minimum next bid exceeds MAX_INT_8_BYTES".to_string());
        }
        Ok(next as u64)
    }

    /// Verify and record a new high [`SignedBidOrOffer`] at authoritative wall-clock `now_unix`:
    /// - Enforces `bid.submitted_at_unix <= now_unix + MAX_CLOCK_SKEW_SECS` and monotonic
    ///   `now_unix` so a future-dated `submitted_at_unix` can never lock out honest bidders.
    /// - Enforces `bid.expires_at_unix >= max_possible_close + MIN_AUCTION_SETTLEMENT_GRACE_SECS`
    ///   so winning bids remain valid for post-close seller settlement even after max extensions.
    /// - Automatically extends `effective_ends_at_unix` by `anti_snipe_extend_secs` (up to
    ///   `MAX_AUCTION_EXTENSIONS = 32`) whenever `now_unix` lands inside
    ///   `[effective_ends_at_unix - anti_snipe_window_secs, effective_ends_at_unix)`.
    pub fn submit_bid(
        &mut self,
        bid: SignedBidOrOffer,
        now_unix: u64,
    ) -> Result<BidSubmitOutcome, String> {
        if self.bids.len() >= MAX_BIDS_PER_AUCTION {
            return Err(format!("auction bid cap ({MAX_BIDS_PER_AUCTION}) reached"));
        }
        if bid.bid_kind != BidOrOfferKind::AuctionBid {
            return Err("AuctionBook accepts only BidOrOfferKind::AuctionBid".to_string());
        }
        if bid.listing_id != self.listing.listing_id {
            return Err("bid listing_id does not match auction listing_id".to_string());
        }
        if bid.seller_pubkey != self.listing.seller_pubkey {
            return Err("bid seller_pubkey does not match auction seller_pubkey".to_string());
        }
        if bid.bidder_pubkey == self.listing.seller_pubkey {
            return Err("shill self-bid by seller_pubkey is forbidden".to_string());
        }
        if self.require_proof_of_funds && bid.proof_of_funds_utxo.is_none() {
            return Err(
                "auction requires proof_of_funds_utxo commitment to filter 0-UTXO spam bids"
                    .to_string(),
            );
        }

        if now_unix < self.listing.created_at_unix {
            return Err("now_unix precedes listing created_at_unix".to_string());
        }
        if let Some(last_now) = self.last_bid_received_at_unix {
            if now_unix < last_now {
                return Err(format!(
                    "non-monotonic auction clock (now={now_unix} < previous bid arrival={last_now})"
                ));
            }
        }
        if now_unix >= self.effective_ends_at_unix {
            return Err(format!(
                "auction already closed at {} (now={now_unix})",
                self.effective_ends_at_unix
            ));
        }

        if bid.submitted_at_unix < self.listing.created_at_unix {
            return Err("bid submitted_at_unix precedes listing created_at_unix".to_string());
        }
        let max_allowed_submitted = now_unix.saturating_add(MAX_CLOCK_SKEW_SECS);
        if bid.submitted_at_unix > max_allowed_submitted {
            return Err(format!(
                "future-dated bid submitted_at_unix ({}) exceeds now_unix ({now_unix}) + MAX_CLOCK_SKEW_SECS ({MAX_CLOCK_SKEW_SECS})",
                bid.submitted_at_unix
            ));
        }
        if bid.submitted_at_unix >= self.effective_ends_at_unix {
            return Err(format!(
                "auction already closed at {} (bid submitted at {})",
                self.effective_ends_at_unix, bid.submitted_at_unix
            ));
        }

        let min_bid_expiry = self.min_bid_expires_at_unix()?;
        if bid.expires_at_unix < min_bid_expiry {
            return Err(format!(
                "auction bid expires_at_unix ({}) is below required settlement horizon ({min_bid_expiry})",
                bid.expires_at_unix
            ));
        }

        bid.verify_at(bid.submitted_at_unix)?;
        bid.verify_at(now_unix)?;

        let min_required = self.min_next_bid_atomic()?;
        if bid.amount_atomic < min_required {
            return Err(format!(
                "bid amount {} is below minimum required bid {}",
                bid.amount_atomic, min_required
            ));
        }

        let mut extended = false;
        if self.anti_snipe_window_secs > 0
            && self.anti_snipe_extend_secs > 0
            && self.extensions_count < MAX_AUCTION_EXTENSIONS
        {
            let window_start = self
                .effective_ends_at_unix
                .saturating_sub(u64::from(self.anti_snipe_window_secs));
            if now_unix >= window_start && now_unix < self.effective_ends_at_unix {
                self.effective_ends_at_unix = self
                    .effective_ends_at_unix
                    .checked_add(u64::from(self.anti_snipe_extend_secs))
                    .ok_or_else(|| {
                        "effective_ends_at_unix overflow during anti-snipe extension".to_string()
                    })?;
                self.extensions_count += 1;
                extended = true;
            }
        }

        self.last_bid_received_at_unix = Some(now_unix);
        self.bids.push(bid);
        Ok(BidSubmitOutcome {
            effective_ends_at_unix: self.effective_ends_at_unix,
            extended,
            extensions_count: self.extensions_count,
        })
    }

    /// Resolve the auction outcome once `now_unix >= effective_ends_at_unix`.
    pub fn resolve(&self, now_unix: u64) -> Result<AuctionResolution, String> {
        if now_unix < self.effective_ends_at_unix {
            return Err(format!(
                "auction has not ended yet (now={now_unix} < effective_ends_at={})",
                self.effective_ends_at_unix
            ));
        }
        let Some(top) = self.bids.last() else {
            return Ok(AuctionResolution::NoBids);
        };
        if let Some(reserve) = self.reserve_atomic {
            if top.amount_atomic < reserve {
                return Ok(AuctionResolution::ReserveNotMet);
            }
        }
        Ok(AuctionResolution::Won {
            winner_pubkey: top.bidder_pubkey,
            winning_bid_atomic: top.amount_atomic,
        })
    }
}

/// Seller-signed acceptance of a winning `AuctionBid` or `BestOffer`
/// (`b"Mastercoin:FreebayAccept:v1\0"`), convertible into a deterministic signed
/// [`CommercePaymentLink`] (`mastercoin://pay?...` or `mastercoin://escrow?...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedOfferAcceptance {
    pub listing_id: [u8; 32],
    pub bid_digest: [u8; 32],
    pub bid_kind: BidOrOfferKind,
    pub seller_pubkey: [u8; 33],
    pub buyer_pubkey: [u8; 33],
    pub agreed_amount_atomic: u64,
    pub settle_asset: String,
    pub property_id: u32,
    pub escrow_terms: Option<AdvertisedEscrowTerms>,
    pub accepted_at_unix: u64,
    pub checkout_expires_at_unix: u64,
    pub signature: Vec<u8>,
}

impl SignedOfferAcceptance {
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.listing_id == [0u8; 32] {
            return Err("listing_id must be non-zero".to_string());
        }
        if self.bid_digest == [0u8; 32] {
            return Err("bid_digest must be non-zero".to_string());
        }
        validate_compressed_pubkey(&self.seller_pubkey)
            .map_err(|e| format!("invalid seller_pubkey: {e}"))?;
        validate_compressed_pubkey(&self.buyer_pubkey)
            .map_err(|e| format!("invalid buyer_pubkey: {e}"))?;
        if self.buyer_pubkey == self.seller_pubkey {
            return Err("buyer_pubkey must be distinct from seller_pubkey".to_string());
        }
        validate_omni_atomic_amount(self.agreed_amount_atomic, "agreed_amount_atomic")?;
        if !valid_commerce_token(&self.settle_asset, MAX_SETTLE_ASSET_LEN) {
            return Err("invalid settle_asset in SignedOfferAcceptance".to_string());
        }
        if self.property_id == 0 {
            return Err("property_id must be >= 1".to_string());
        }
        if let Some(ref arb) = self.escrow_terms {
            validate_advertised_arbiter(arb, &self.seller_pubkey)?;
        }
        if self.accepted_at_unix == 0 {
            return Err("accepted_at_unix must be > 0".to_string());
        }
        let checkout_ttl = self
            .checkout_expires_at_unix
            .checked_sub(self.accepted_at_unix)
            .ok_or_else(|| "checkout_expires_at_unix must be > accepted_at_unix".to_string())?;
        if checkout_ttl == 0 || checkout_ttl > MAX_LISTING_TTL_SECS {
            return Err(format!(
                "checkout_expires_at_unix TTL ({checkout_ttl}s) must be in 1..={MAX_LISTING_TTL_SECS}"
            ));
        }
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(256);
        pre.extend_from_slice(FREEBAY_ACCEPT_DOMAIN);
        pre.extend_from_slice(&self.listing_id);
        pre.extend_from_slice(&self.bid_digest);
        pre.push(self.bid_kind as u8);
        pre.extend_from_slice(&self.seller_pubkey);
        pre.extend_from_slice(&self.buyer_pubkey);
        pre.extend_from_slice(&self.agreed_amount_atomic.to_be_bytes());
        push_str_u32(&mut pre, &self.settle_asset);
        pre.extend_from_slice(&self.property_id.to_be_bytes());
        push_opt_arbiter(&mut pre, &self.escrow_terms);
        pre.extend_from_slice(&self.accepted_at_unix.to_be_bytes());
        pre.extend_from_slice(&self.checkout_expires_at_unix.to_be_bytes());
        sha256(&pre)
    }

    /// Deterministic order-binding memo hash embedded in the resulting [`CommercePaymentLink`].
    pub fn checkout_memo_hash(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(96);
        pre.extend_from_slice(FREEBAY_CHECKOUT_MEMO_DOMAIN);
        pre.push(0x02); // accepted bid/offer checkout tag
        pre.extend_from_slice(&self.signing_digest());
        sha256(&pre)
    }

    pub fn sign(&mut self, seller_sk: &SecretKey) -> Result<(), String> {
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("seller_sk does not match acceptance.seller_pubkey".to_string());
        }
        self.validate_fields()?;
        let digest = self.signing_digest();
        let sig = seller_sk.sign_ecdsa_der(&digest);
        if !verify_ecdsa_der(&self.seller_pubkey, &digest, &sig)? {
            return Err("internal self-verify failed on SignedOfferAcceptance".to_string());
        }
        self.signature = sig;
        Ok(())
    }

    pub fn verify_signature_only(&self) -> Result<(), String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.seller_pubkey, &digest, &self.signature)
            .map_err(|e| format!("SignedOfferAcceptance signature error: {e}"))?;
        if !ok {
            return Err("SignedOfferAcceptance ECDSA signature invalid".to_string());
        }
        Ok(())
    }

    pub fn verify_at(&self, now_unix: u64) -> Result<(), String> {
        self.verify_signature_only()?;
        if self.accepted_at_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(format!(
                "SignedOfferAcceptance accepted_at_unix ({}) exceeds now_unix ({now_unix}) + MAX_CLOCK_SKEW_SECS ({MAX_CLOCK_SKEW_SECS})",
                self.accepted_at_unix
            ));
        }
        if now_unix >= self.checkout_expires_at_unix {
            return Err(format!(
                "SignedOfferAcceptance expired (now={now_unix} >= checkout_expires_at={})",
                self.checkout_expires_at_unix
            ));
        }
        Ok(())
    }

    /// Seller signs acceptance of a buyer's [`BidOrOfferKind::BestOffer`] on a `BuyItNow`
    /// listing that has `allow_best_offer == true`.
    pub fn accept_best_offer(
        seller_sk: &SecretKey,
        listing: &SignedFreebayListing,
        offer: &SignedBidOrOffer,
        use_escrow_protection: bool,
        accepted_at_unix: u64,
        checkout_expires_at_unix: u64,
    ) -> Result<Self, String> {
        if seller_sk.compressed_pubkey() != listing.seller_pubkey {
            return Err("seller_sk does not match listing.seller_pubkey".to_string());
        }
        listing.verify(accepted_at_unix)?;
        offer.verify_at(accepted_at_unix)?;
        if offer.bid_kind != BidOrOfferKind::BestOffer {
            return Err("accept_best_offer requires BidOrOfferKind::BestOffer".to_string());
        }
        if offer.listing_id != listing.listing_id || offer.seller_pubkey != listing.seller_pubkey {
            return Err("offer does not match target listing_id and seller_pubkey".to_string());
        }
        let FreebayListingKind::BuyItNow {
            optional_arbiter,
            allow_best_offer,
            ..
        } = &listing.kind
        else {
            return Err("BestOffer is supported only on BuyItNow listings".to_string());
        };
        if !*allow_best_offer {
            return Err("listing does not allow BestOffer negotiation".to_string());
        }
        let escrow_terms = if use_escrow_protection {
            Some(
                optional_arbiter
                    .clone()
                    .ok_or_else(|| "listing has no optional_arbiter configured".to_string())?,
            )
        } else {
            None
        };

        let mut acc = Self {
            listing_id: listing.listing_id,
            bid_digest: offer.signing_digest(),
            bid_kind: BidOrOfferKind::BestOffer,
            seller_pubkey: listing.seller_pubkey,
            buyer_pubkey: offer.bidder_pubkey,
            agreed_amount_atomic: offer.amount_atomic,
            settle_asset: listing.settle_asset.clone(),
            property_id: listing.property_id,
            escrow_terms,
            accepted_at_unix,
            checkout_expires_at_unix,
            signature: Vec::new(),
        };
        acc.sign(seller_sk)?;
        acc.verify_against_bid_and_listing(listing, offer, None)?;
        Ok(acc)
    }

    /// Seller signs acceptance of the winning [`BidOrOfferKind::AuctionBid`] from a resolved
    /// [`AuctionBook`].
    pub fn accept_winning_auction_bid(
        seller_sk: &SecretKey,
        book: &AuctionBook,
        use_escrow_protection: bool,
        accepted_at_unix: u64,
        checkout_expires_at_unix: u64,
    ) -> Result<Self, String> {
        let listing = book.listing();
        if seller_sk.compressed_pubkey() != listing.seller_pubkey {
            return Err("seller_sk does not match auction listing.seller_pubkey".to_string());
        }
        let resolution = book.resolve(accepted_at_unix)?;
        let AuctionResolution::Won {
            winner_pubkey,
            winning_bid_atomic,
        } = resolution
        else {
            return Err(format!(
                "cannot accept auction without winning resolution (got {resolution:?})"
            ));
        };
        let winning_bid = book
            .high_bid()
            .ok_or_else(|| "missing winning high bid".to_string())?;
        winning_bid.verify_at(accepted_at_unix)?;

        let FreebayListingKind::EnglishAuction {
            optional_arbiter, ..
        } = &listing.kind
        else {
            return Err("AuctionBook listing is not EnglishAuction".to_string());
        };
        let escrow_terms =
            if use_escrow_protection {
                Some(optional_arbiter.clone().ok_or_else(|| {
                    "auction listing has no optional_arbiter configured".to_string()
                })?)
            } else {
                None
            };

        let mut acc = Self {
            listing_id: listing.listing_id,
            bid_digest: winning_bid.signing_digest(),
            bid_kind: BidOrOfferKind::AuctionBid,
            seller_pubkey: listing.seller_pubkey,
            buyer_pubkey: winner_pubkey,
            agreed_amount_atomic: winning_bid_atomic,
            settle_asset: listing.settle_asset.clone(),
            property_id: listing.property_id,
            escrow_terms,
            accepted_at_unix,
            checkout_expires_at_unix,
            signature: Vec::new(),
        };
        acc.sign(seller_sk)?;
        acc.verify_against_bid_and_listing(listing, winning_bid, Some(book))?;
        Ok(acc)
    }

    /// Verify this acceptance's signature and strict consistency against the signed
    /// [`SignedFreebayListing`] (blocking bait-and-switch arbiter substitution, BestOffer acceptance
    /// when `allow_best_offer == false` or after listing expiry, and below-reserve, non-winning,
    /// or pre-`effective_ends_at_unix` auction acceptances).
    ///
    /// `AuctionBid` acceptances **fail closed** unless an authoritative [`AuctionBook`] matching
    /// `listing` is supplied, ensuring anti-snipe `effective_ends_at_unix` extensions and the
    /// resolved winning bid cannot be bypassed by a handcrafted acceptance at the static initial
    /// `ends_at_unix`.
    pub fn verify_against_listing(
        &self,
        listing: &SignedFreebayListing,
        auction_book: Option<&AuctionBook>,
    ) -> Result<(), String> {
        self.verify_signature_only()?;
        listing.verify_signature_only()?;
        if self.listing_id != listing.listing_id
            || self.seller_pubkey != listing.seller_pubkey
            || self.settle_asset != listing.settle_asset
            || self.property_id != listing.property_id
        {
            return Err(
                "SignedOfferAcceptance metadata does not match target SignedFreebayListing"
                    .to_string(),
            );
        }
        if self.accepted_at_unix < listing.created_at_unix {
            return Err("accepted_at_unix precedes listing.created_at_unix".to_string());
        }

        match self.bid_kind {
            BidOrOfferKind::BestOffer => {
                if auction_book.is_some() {
                    return Err("BestOffer acceptance must not supply an AuctionBook".to_string());
                }
                let FreebayListingKind::BuyItNow {
                    optional_arbiter,
                    allow_best_offer,
                    ..
                } = &listing.kind
                else {
                    return Err("BestOffer acceptance requires a BuyItNow listing".to_string());
                };
                if !*allow_best_offer {
                    return Err("listing does not permit BestOffer acceptance".to_string());
                }
                if self.accepted_at_unix >= listing.expires_at_unix {
                    return Err(
                        "BestOffer accepted_at_unix must be strictly before listing.expires_at_unix"
                            .to_string(),
                    );
                }
                if let Some(ref terms) = self.escrow_terms {
                    if optional_arbiter.as_ref() != Some(terms) {
                        return Err(
                            "SignedOfferAcceptance escrow_terms do not match listing.optional_arbiter"
                                .to_string(),
                        );
                    }
                }
            }
            BidOrOfferKind::AuctionBid => {
                let FreebayListingKind::EnglishAuction {
                    starting_bid_atomic,
                    reserve_atomic,
                    ends_at_unix,
                    optional_arbiter,
                    ..
                } = &listing.kind
                else {
                    return Err(
                        "AuctionBid acceptance requires an EnglishAuction listing".to_string()
                    );
                };
                let book = auction_book.ok_or_else(|| {
                    "AuctionBid acceptance verification requires an authoritative AuctionBook to enforce anti-snipe effective_ends_at_unix".to_string()
                })?;
                if book.listing().listing_id != listing.listing_id
                    || book.listing().signing_digest() != listing.signing_digest()
                {
                    return Err(
                        "AuctionBook does not match target SignedFreebayListing".to_string()
                    );
                }
                let effective_end = book.effective_ends_at_unix();
                if effective_end < *ends_at_unix {
                    return Err(
                        "AuctionBook effective_ends_at_unix precedes listing.ends_at_unix"
                            .to_string(),
                    );
                }
                if self.accepted_at_unix < effective_end {
                    return Err(format!(
                        "AuctionBid acceptance accepted_at_unix ({}) precedes auction effective_ends_at_unix ({effective_end})",
                        self.accepted_at_unix
                    ));
                }
                let resolution = book.resolve(self.accepted_at_unix)?;
                let AuctionResolution::Won {
                    winner_pubkey,
                    winning_bid_atomic,
                } = resolution
                else {
                    return Err(format!(
                        "AuctionBook did not resolve to a winning bid (got {resolution:?})"
                    ));
                };
                let winning_bid = book
                    .high_bid()
                    .ok_or_else(|| "AuctionBook missing winning high bid".to_string())?;
                if self.buyer_pubkey != winner_pubkey
                    || self.agreed_amount_atomic != winning_bid_atomic
                    || self.bid_digest != winning_bid.signing_digest()
                {
                    return Err(
                        "AuctionBid acceptance does not match AuctionBook resolved winner/amount/bid_digest"
                            .to_string(),
                    );
                }
                let min_floor = reserve_atomic.unwrap_or(*starting_bid_atomic);
                if self.agreed_amount_atomic < min_floor {
                    return Err(
                        "AuctionBid acceptance agreed_amount_atomic is below auction reserve/starting_bid"
                            .to_string(),
                    );
                }
                if let Some(ref terms) = self.escrow_terms {
                    if optional_arbiter.as_ref() != Some(terms) {
                        return Err(
                            "SignedOfferAcceptance escrow_terms do not match auction listing.optional_arbiter"
                                .to_string(),
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Verify full 3-way cryptographic binding across `(self, listing, bid)` (plus authoritative
    /// [`AuctionBook`] for `AuctionBid`): blocks seller amount inflation
    /// (`agreed_amount_atomic != bid.amount_atomic`), bidder impersonation, bid-digest swapping,
    /// premature anti-snipe auction settlement, and acceptance outside
    /// `[bid.submitted_at_unix, bid.expires_at_unix)`.
    pub fn verify_against_bid_and_listing(
        &self,
        listing: &SignedFreebayListing,
        bid: &SignedBidOrOffer,
        auction_book: Option<&AuctionBook>,
    ) -> Result<(), String> {
        self.verify_against_listing(listing, auction_book)?;
        bid.verify_signature_only()?;
        if bid.listing_id != listing.listing_id {
            return Err("bid.listing_id does not match listing.listing_id".to_string());
        }
        if bid.seller_pubkey != listing.seller_pubkey {
            return Err("bid.seller_pubkey does not match listing.seller_pubkey".to_string());
        }
        if self.bid_digest != bid.signing_digest() {
            return Err("acceptance bid_digest does not match bid.signing_digest()".to_string());
        }
        if self.bid_kind != bid.bid_kind {
            return Err("acceptance bid_kind does not match bid.bid_kind".to_string());
        }
        if self.buyer_pubkey != bid.bidder_pubkey {
            return Err("acceptance buyer_pubkey does not match bid.bidder_pubkey".to_string());
        }
        if self.agreed_amount_atomic != bid.amount_atomic {
            return Err(format!(
                "acceptance agreed_amount_atomic ({}) does not match buyer-signed bid.amount_atomic ({})",
                self.agreed_amount_atomic, bid.amount_atomic
            ));
        }
        if self.accepted_at_unix < bid.submitted_at_unix
            || self.accepted_at_unix >= bid.expires_at_unix
        {
            return Err(
                "accepted_at_unix must fall within [bid.submitted_at_unix, bid.expires_at_unix)"
                    .to_string(),
            );
        }
        if self.bid_kind == BidOrOfferKind::BestOffer
            && (self.accepted_at_unix < listing.created_at_unix
                || self.accepted_at_unix >= listing.expires_at_unix)
        {
            return Err(
                "BestOffer accepted_at_unix must fall within [listing.created_at_unix, listing.expires_at_unix)"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Deterministically generate a seller-signed [`CommercePaymentLink`]
    /// (`mastercoin://pay?...` when direct or `mastercoin://escrow?...` when `escrow_terms`
    /// is selected) locked to the exact agreed `agreed_amount_atomic`.
    ///
    /// For `EnglishAuction` listings, an authoritative [`AuctionBook`] is mandatory and `now_unix`
    /// must be `>= book.effective_ends_at_unix()`.
    pub fn to_checkout_payment_link(
        &self,
        seller_sk: &SecretKey,
        listing: &SignedFreebayListing,
        auction_book: Option<&AuctionBook>,
        now_unix: u64,
    ) -> Result<CommercePaymentLink, String> {
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("seller_sk does not match acceptance.seller_pubkey".to_string());
        }
        self.verify_at(now_unix)?;
        self.verify_against_listing(listing, auction_book)?;
        if let FreebayListingKind::EnglishAuction { .. } = &listing.kind {
            let book = auction_book.ok_or_else(|| {
                "EnglishAuction checkout link generation requires an authoritative AuctionBook"
                    .to_string()
            })?;
            let effective_end = book.effective_ends_at_unix();
            if now_unix < effective_end {
                return Err(format!(
                    "cannot generate EnglishAuction checkout link before auction effective close (now={now_unix} < effective_ends_at={effective_end})"
                ));
            }
        }

        let kind = if self.escrow_terms.is_some() {
            CommerceLinkKind::EscrowTermsAdvertisement
        } else {
            CommerceLinkKind::DirectPay
        };

        let mut link = CommercePaymentLink {
            kind,
            seller_pubkey: self.seller_pubkey,
            settle_asset: self.settle_asset.clone(),
            amount_atomic: u128::from(self.agreed_amount_atomic),
            network: network_to_commerce_str(listing.network).to_string(),
            accepted_rails: listing.accepted_rails.clone(),
            private_onion: listing.private_onion.clone(),
            memo_hash: Some(self.checkout_memo_hash()),
            expires_at_unix: self.checkout_expires_at_unix,
            escrow_terms: self.escrow_terms.clone(),
            signature: Vec::new(),
        };
        link.sign(seller_sk)?;
        Ok(link)
    }

    /// Verified checkout link builder enforcing full 3-way `(self, listing, bid)` binding (plus
    /// authoritative [`AuctionBook`] for `EnglishAuction`) before signing and emitting the
    /// [`CommercePaymentLink`].
    pub fn to_verified_checkout_payment_link(
        &self,
        seller_sk: &SecretKey,
        listing: &SignedFreebayListing,
        bid: &SignedBidOrOffer,
        auction_book: Option<&AuctionBook>,
        now_unix: u64,
    ) -> Result<CommercePaymentLink, String> {
        self.verify_against_bid_and_listing(listing, bid, auction_book)?;
        bid.verify_at(now_unix)?;
        self.to_checkout_payment_link(seller_sk, listing, auction_book, now_unix)
    }

    /// Buyer-side verification of a [`CommercePaymentLink`] against `(self, listing, bid)` (plus
    /// authoritative [`AuctionBook`] for `EnglishAuction`): blocks seller amount inflation,
    /// escrow-protection stripping, unagreed arbiter substitution, premature anti-snipe auction
    /// settlement, asset/network/rail/onion/memo tampering, and expired invoices.
    pub fn verify_checkout_payment_link(
        &self,
        link: &CommercePaymentLink,
        listing: &SignedFreebayListing,
        bid: &SignedBidOrOffer,
        auction_book: Option<&AuctionBook>,
        require_escrow: bool,
        now_unix: u64,
    ) -> Result<(), String> {
        self.verify_at(now_unix)?;
        self.verify_against_bid_and_listing(listing, bid, auction_book)?;
        if listing.created_at_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err("listing.created_at_unix exceeds clock-skew bound".to_string());
        }
        if bid.submitted_at_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err("bid.submitted_at_unix exceeds clock-skew bound".to_string());
        }
        if let FreebayListingKind::EnglishAuction { .. } = &listing.kind {
            let book = auction_book.ok_or_else(|| {
                "EnglishAuction checkout link verification requires an authoritative AuctionBook"
                    .to_string()
            })?;
            let effective_end = book.effective_ends_at_unix();
            if now_unix < effective_end {
                return Err(format!(
                    "cannot settle EnglishAuction checkout link before auction effective close (now={now_unix} < effective_ends_at={effective_end})"
                ));
            }
        }
        link.verify_at(now_unix)?;
        if now_unix >= link.expires_at_unix {
            return Err(format!(
                "checkout payment link expired (now={now_unix} >= expires_at={})",
                link.expires_at_unix
            ));
        }
        if require_escrow && self.escrow_terms.is_none() {
            return Err(
                "buyer requires escrow protection, but SignedOfferAcceptance omitted escrow_terms"
                    .to_string(),
            );
        }
        match &self.escrow_terms {
            Some(expected_terms) => {
                if link.kind != CommerceLinkKind::EscrowTermsAdvertisement
                    || link.escrow_terms.as_ref() != Some(expected_terms)
                {
                    return Err(
                        "payment link stripped agreed escrow_terms or substituted unagreed arbiter"
                            .to_string(),
                    );
                }
            }
            None => {
                if link.kind != CommerceLinkKind::DirectPay || link.escrow_terms.is_some() {
                    return Err(
                        "payment link kind/escrow_terms do not match direct SignedOfferAcceptance"
                            .to_string(),
                    );
                }
            }
        }
        if link.seller_pubkey != listing.seller_pubkey {
            return Err("payment link seller_pubkey does not match listing".to_string());
        }
        if link.settle_asset != listing.settle_asset {
            return Err("payment link settle_asset does not match listing".to_string());
        }
        if link.amount_atomic != u128::from(self.agreed_amount_atomic) {
            return Err(format!(
                "payment link amount_atomic ({}) does not match agreed_amount_atomic ({})",
                link.amount_atomic, self.agreed_amount_atomic
            ));
        }
        if link.network != network_to_commerce_str(listing.network) {
            return Err("payment link network does not match listing.network".to_string());
        }
        if link.accepted_rails != listing.accepted_rails {
            return Err(
                "payment link accepted_rails do not match listing.accepted_rails".to_string(),
            );
        }
        if link.private_onion != listing.private_onion {
            return Err(
                "payment link private_onion does not match listing.private_onion".to_string(),
            );
        }
        if link.memo_hash != Some(self.checkout_memo_hash()) {
            return Err(
                "payment link memo_hash does not match acceptance.checkout_memo_hash()".to_string(),
            );
        }
        if link.expires_at_unix != self.checkout_expires_at_unix {
            return Err(
                "payment link expires_at_unix does not match acceptance.checkout_expires_at_unix"
                    .to_string(),
            );
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 4. WoT-Ranked, Zero-Ad-Spam Freebay Search Directory
// ---------------------------------------------------------------------------

/// Search filter criteria for [`FreebayDirectory::search`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FreebaySearchQuery {
    pub category: Option<FreebayCategory>,
    pub keyword: Option<String>,
    pub max_price_atomic: Option<u64>,
    pub required_rail: Option<String>,
    pub trusted_network_only: bool,
    pub zero_escrow_digital_only: bool,
}

/// Deterministically ranked search result pairing a verified [`SignedFreebayListing`] with its
/// live [`TrustEvaluation`] and consumer-ready `trust_badge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedFreebayListing {
    pub listing: SignedFreebayListing,
    pub lifecycle_state: ListingLifecycleState,
    pub wot_eval: TrustEvaluation,
    pub ranking_score: u64,
    pub trust_badge: String,
    pub has_property_vault: bool,
}

fn verdict_rank_tier(verdict: TrustVerdict) -> u8 {
    match verdict {
        TrustVerdict::Trusted => 2,
        TrustVerdict::Cautious => 1,
        TrustVerdict::Untrusted => 0,
        TrustVerdict::Revoked => 0,
    }
}

fn compute_composite_ranking_score(eval: &TrustEvaluation) -> u64 {
    // Combine all three Sybil-resistant WoT signals with exact integer math, weighting
    // per-peer-capped `eval.score` dominant over raw `happy_wot_receipts` count so a single
    // hop-1 peer signing 100 receipts cannot push a `score = 60` seller above a `score = 100`
    // seed-trusted seller:
    // 1. Local 2-hop WoT trust score (0..=100) * 50        -> 0..=5_000
    // 2. WoT-weighted happy trade receipts (0..=50) * 5    -> 0..=250
    // 3. Independent blind-signed review avg (0..=50) * 10 -> 0..=500
    let base = u64::from(eval.score) * 50;
    let receipts = (eval.happy_wot_receipts.min(50) as u64) * 5;
    let reviews = u64::from(eval.anon_rating_avg_tenths) * 10;
    base + receipts + reviews
}

fn derive_trust_badge(listing: &SignedFreebayListing, eval: &TrustEvaluation) -> &'static str {
    if matches!(
        listing.kind,
        FreebayListingKind::AtomicDigitalDownload { .. }
    ) {
        BADGE_ATOMIC_DIGITAL_ZERO_FEE
    } else if eval.verdict == TrustVerdict::Trusted {
        BADGE_TRUSTED_DIRECT_ZERO_FEE
    } else {
        BADGE_ESCROW_RECOMMENDED
    }
}

/// Bounded, Sybil-resistant local Freebay marketplace directory ranked purely by Web-of-Trust
/// standing, verified counterparty trade proofs, and blind-signed anonymous reviews
/// (ZERO paid promoted slots).
#[derive(Debug, Clone, Default)]
pub struct FreebayDirectory {
    listings: HashMap<[u8; 32], SignedFreebayListing>,
    updates: HashMap<[u8; 32], SignedListingStateUpdate>,
    legal_hold_fenced: HashSet<[u8; 32]>,
    pub(crate) dcan_ledger: HashMap<[u8; 32], crate::freebay_mirror::ListingDcanState>,
}

impl FreebayDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.listings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.listings.is_empty()
    }

    pub fn get_listing(&self, listing_id: &[u8; 32]) -> Option<&SignedFreebayListing> {
        self.listings.get(listing_id)
    }

    pub fn is_legal_hold_fenced(&self, listing_id: &[u8; 32]) -> bool {
        self.legal_hold_fenced.contains(listing_id)
    }

    /// Update the Bitcoin L1 `DCAN` active legal-hold fence status for an ingested `listing_id`.
    /// When `active_hold` is `true`, [`FreebayDirectory::search`] blocks the listing until a
    /// higher-sequence release proof sets `active_hold` back to `false`.
    pub fn set_legal_hold_fence(&mut self, listing_id: [u8; 32], active_hold: bool) {
        if self.listings.contains_key(&listing_id) {
            if active_hold {
                self.legal_hold_fenced.insert(listing_id);
            } else {
                self.legal_hold_fenced.remove(&listing_id);
            }
        }
    }

    pub fn lifecycle_state(&self, listing_id: &[u8; 32]) -> Option<ListingLifecycleState> {
        let listing = self.listings.get(listing_id)?;
        if let Some(upd) = self.updates.get(listing_id) {
            Some(upd.new_state.clone())
        } else {
            Some(ListingLifecycleState::Active {
                remaining_qty: listing.initial_quantity(),
            })
        }
    }

    fn is_listing_revoked_in_wot(listing: &SignedFreebayListing, wot: &WotGraph) -> bool {
        let seller_revoked = wot
            .evaluate(listing.seller_pubkey, WotRole::Seller)
            .map(|e| e.verdict == TrustVerdict::Revoked)
            .unwrap_or(true);
        if seller_revoked {
            return true;
        }
        if let Some(arb) = listing.advertised_arbiter() {
            let arbiter_revoked = wot
                .evaluate(arb.arbiter_pubkey, WotRole::Arbiter)
                .map(|e| e.verdict == TrustVerdict::Revoked)
                .unwrap_or(true);
            if arbiter_revoked {
                return true;
            }
        }
        false
    }

    fn prune_expired_and_revoked(&mut self, wot: &WotGraph, now_unix: u64) {
        let dead_ids: Vec<[u8; 32]> = self
            .listings
            .iter()
            .filter(|(_, l)| {
                now_unix >= l.expires_at_unix || Self::is_listing_revoked_in_wot(l, wot)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in dead_ids {
            self.listings.remove(&id);
            self.updates.remove(&id);
            self.legal_hold_fenced.remove(&id);
            self.dcan_ledger.remove(&id);
        }
    }

    /// Verify and ingest a [`SignedFreebayListing`] under local Web-of-Trust admission rules:
    /// - Prunes expired listings and any previously ingested listings whose seller or advertised
    ///   arbiter has since become `TrustVerdict::Revoked` before duplicate/quota/capacity checks.
    /// - Rejects future-dated `created_at_unix > now_unix + MAX_CLOCK_SKEW_SECS` and invalid/expired
    ///   signatures (`listing.verify(now_unix)?`).
    /// - Immediately rejects actively revoked sellers (`WotRole::Seller`) AND listings advertising
    ///   an actively revoked escrow arbiter (`WotRole::Arbiter`).
    /// - Caps cold-start / unverified sellers (`TrustVerdict::Untrusted` / `Cautious`) at
    ///   `MAX_UNVERIFIED_LISTINGS_PER_SELLER = 3` to defeat Sybil catalog flooding.
    /// - Allows `TrustVerdict::Trusted` sellers up to `MAX_TRUSTED_LISTINGS_PER_SELLER = 128`.
    /// Explicitly verify a 1-to-1 [`ListingVisibility::DirectSubaddressOnly`] private quote
    /// against `wot` and `now_unix` without indexing it into searchable directory storage.
    pub fn verify_private_quote(
        listing: &SignedFreebayListing,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        listing.verify_direct_subaddress_quote(Some(wot), now_unix)
    }

    pub fn ingest_listing(
        &mut self,
        listing: SignedFreebayListing,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Result<(), String> {
        self.prune_expired_and_revoked(wot, now_unix);

        if listing.visibility == ListingVisibility::DirectSubaddressOnly {
            return Err(
                "FreebayDirectory rejected DirectSubaddressOnly listing: 1-to-1 private stealth quotes cannot be ingested into directory search (use verify_private_quote / verify_direct_subaddress_quote)"
                    .to_string(),
            );
        }

        if listing.created_at_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(format!(
                "listing created_at_unix ({}) exceeds now_unix ({now_unix}) + MAX_CLOCK_SKEW_SECS ({MAX_CLOCK_SKEW_SECS})",
                listing.created_at_unix
            ));
        }
        listing.verify(now_unix)?;
        if self.listings.contains_key(&listing.listing_id) {
            return Err("duplicate listing_id in FreebayDirectory".to_string());
        }

        let eval = wot.evaluate(listing.seller_pubkey, WotRole::Seller)?;
        if eval.verdict == TrustVerdict::Revoked {
            return Err(
                "FreebayDirectory rejected listing: seller is actively revoked in Web of Trust"
                    .to_string(),
            );
        }
        if let Some(arb) = listing.advertised_arbiter() {
            let arb_eval = wot.evaluate(arb.arbiter_pubkey, WotRole::Arbiter)?;
            if arb_eval.verdict == TrustVerdict::Revoked {
                return Err(
                    "FreebayDirectory rejected listing: advertised escrow arbiter is actively revoked in Web of Trust"
                        .to_string(),
                );
            }
        }

        let per_seller_cap = if eval.verdict == TrustVerdict::Trusted {
            MAX_TRUSTED_LISTINGS_PER_SELLER
        } else {
            MAX_UNVERIFIED_LISTINGS_PER_SELLER
        };

        let existing_for_seller = self
            .listings
            .values()
            .filter(|l| l.seller_pubkey == listing.seller_pubkey)
            .count();
        if existing_for_seller >= per_seller_cap {
            return Err(format!(
                "seller listing quota ({per_seller_cap}) reached for WoT verdict {:?}",
                eval.verdict
            ));
        }

        if self.listings.len() >= MAX_DIRECTORY_LISTINGS {
            if eval.verdict == TrustVerdict::Trusted {
                // Evict the oldest non-trusted listing so Sybil cold-start churn can never block
                // trusted network sellers.
                let victim = self
                    .listings
                    .iter()
                    .filter(|(_, l)| {
                        wot.evaluate(l.seller_pubkey, WotRole::Seller)
                            .map(|e| e.verdict != TrustVerdict::Trusted)
                            .unwrap_or(true)
                    })
                    .min_by_key(|(id, l)| (l.created_at_unix, **id))
                    .map(|(id, _)| *id);
                if let Some(vid) = victim {
                    self.listings.remove(&vid);
                    self.updates.remove(&vid);
                    self.legal_hold_fenced.remove(&vid);
                    self.dcan_ledger.remove(&vid);
                } else {
                    return Err(format!(
                        "FreebayDirectory capacity ({MAX_DIRECTORY_LISTINGS}) reached"
                    ));
                }
            } else {
                return Err(format!(
                    "FreebayDirectory capacity ({MAX_DIRECTORY_LISTINGS}) reached"
                ));
            }
        }

        let lid = listing.listing_id;
        if listing.property_vault.is_some() {
            self.dcan_ledger.insert(
                lid,
                crate::freebay_mirror::ListingDcanState::for_listing(&listing),
            );
        }
        self.listings.insert(lid, listing);
        Ok(())
    }

    /// Replicate a verified [`SignedListingStateUpdate`] for an ingested listing:
    /// - Higher `seq` deterministically supersedes lower `seq` (out-of-order gossip converges).
    /// - Equal `seq` with identical state & timestamp is idempotent (`Duplicate`).
    /// - Equal `seq` with conflicting state or timestamp is rejected (anti-equivocation).
    pub fn apply_state_update(
        &mut self,
        update: SignedListingStateUpdate,
    ) -> Result<StateUpdateOutcome, String> {
        update.verify()?;
        let listing = self
            .listings
            .get(&update.listing_id)
            .ok_or_else(|| "unknown listing_id in FreebayDirectory".to_string())?;
        if update.seller_pubkey != listing.seller_pubkey {
            return Err("update seller_pubkey does not match listing.seller_pubkey".to_string());
        }
        if update.updated_at_unix < listing.created_at_unix {
            return Err("update updated_at_unix precedes listing.created_at_unix".to_string());
        }
        if let ListingLifecycleState::Active { remaining_qty } = update.new_state {
            let max_qty = listing.initial_quantity();
            if remaining_qty > max_qty {
                return Err(format!(
                    "update remaining_qty ({remaining_qty}) exceeds listing.initial_quantity ({max_qty})"
                ));
            }
        }

        if let Some(existing) = self.updates.get(&update.listing_id) {
            if update.seq < existing.seq {
                return Ok(StateUpdateOutcome::Superseded);
            }
            if update.seq == existing.seq {
                if update.new_state == existing.new_state
                    && update.updated_at_unix == existing.updated_at_unix
                {
                    return Ok(StateUpdateOutcome::Duplicate);
                }
                return Err(format!(
                    "equivocating SignedListingStateUpdate rejected at equal seq {}",
                    update.seq
                ));
            }
        }

        self.updates.insert(update.listing_id, update);
        Ok(StateUpdateOutcome::Applied)
    }

    /// Search active listings and rank deterministically by Web-of-Trust standing (ZERO paid ads):
    /// 1. `TrustVerdict::Trusted` ahead of unverified (`Cautious` / `Untrusted`); actively
    ///    revoked sellers (`TrustVerdict::Revoked`) are always hidden even if revoked post-ingest.
    /// 2. Higher composite WoT score (`wot_eval.score` + WoT-weighted happy receipts +
    ///    independent blind-signed `AnonymousReview` average).
    /// 3. Newer `created_at_unix` tie-breaker (with deterministic `listing_id` final tie-breaker).
    pub fn search(
        &self,
        query: &FreebaySearchQuery,
        wot: &WotGraph,
        now_unix: u64,
    ) -> Vec<RankedFreebayListing> {
        let keyword_lower = match &query.keyword {
            Some(kw) => {
                if kw.len() > MAX_SEARCH_KEYWORD_LEN || kw.chars().any(|c| c.is_control()) {
                    return Vec::new();
                }
                let trimmed = kw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_lowercase())
                }
            }
            None => None,
        };

        if let Some(ref rail) = query.required_rail {
            if !valid_commerce_token(rail, MAX_RAIL_TOKEN_LEN) {
                return Vec::new();
            }
        }

        let mut results: Vec<RankedFreebayListing> = Vec::new();

        for (id, listing) in &self.listings {
            if now_unix >= listing.expires_at_unix {
                continue;
            }
            if self.legal_hold_fenced.contains(id) {
                continue;
            }
            let state = match self.updates.get(id) {
                Some(u) => u.new_state.clone(),
                None => ListingLifecycleState::Active {
                    remaining_qty: listing.initial_quantity(),
                },
            };
            if matches!(
                state,
                ListingLifecycleState::SoldOut { .. } | ListingLifecycleState::Delisted
            ) {
                continue;
            }

            if let Some(cat) = query.category {
                if listing.category != cat {
                    continue;
                }
            }
            if query.zero_escrow_digital_only
                && !matches!(
                    listing.kind,
                    FreebayListingKind::AtomicDigitalDownload { .. }
                )
            {
                continue;
            }
            if let Some(max_price) = query.max_price_atomic {
                if listing.headline_price_atomic() > max_price {
                    continue;
                }
            }
            if let Some(ref req_rail) = query.required_rail {
                if !listing.accepted_rails.iter().any(|r| r == req_rail) {
                    continue;
                }
            }
            if let Some(ref kw) = keyword_lower {
                let matches_kw = listing.title.to_lowercase().contains(kw)
                    || listing.summary.to_lowercase().contains(kw);
                if !matches_kw {
                    continue;
                }
            }

            let Ok(wot_eval) = wot.evaluate(listing.seller_pubkey, WotRole::Seller) else {
                continue;
            };
            if wot_eval.verdict == TrustVerdict::Revoked {
                continue;
            }
            if let Some(arb) = listing.advertised_arbiter() {
                let Ok(arb_eval) = wot.evaluate(arb.arbiter_pubkey, WotRole::Arbiter) else {
                    continue;
                };
                if arb_eval.verdict == TrustVerdict::Revoked {
                    continue;
                }
            }
            if query.trusted_network_only && wot_eval.verdict != TrustVerdict::Trusted {
                continue;
            }

            let ranking_score = compute_composite_ranking_score(&wot_eval);
            let trust_badge = derive_trust_badge(listing, &wot_eval).to_string();
            let has_property_vault = listing.property_vault.is_some();

            results.push(RankedFreebayListing {
                listing: listing.clone(),
                lifecycle_state: state,
                wot_eval,
                ranking_score,
                trust_badge,
                has_property_vault,
            });
        }

        results.sort_by(|a, b| {
            verdict_rank_tier(b.wot_eval.verdict)
                .cmp(&verdict_rank_tier(a.wot_eval.verdict))
                .then_with(|| b.ranking_score.cmp(&a.ranking_score))
                .then_with(|| b.listing.created_at_unix.cmp(&a.listing.created_at_unix))
                .then_with(|| a.listing.listing_id.cmp(&b.listing.listing_id))
        });

        results
    }
}

// ---------------------------------------------------------------------------
// 5. Comprehensive Unit & Adversarial Security Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy::private_receipt_commitment;
    use crate::reputation::ReceiptOutcome;
    use crate::wot::{
        AnonymousReview, AttestationKind, BlindReviewToken, BlindedTradeProof, WotAttestation,
    };

    fn sk(seed: u8, net: Network) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x5a;
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, net).expect("valid test SecretKey")
    }

    fn p2pkh(sk: &SecretKey, net: Network) -> Address {
        Address::p2pkh_from_pubkey(&sk.compressed_pubkey(), net)
    }

    fn p2sh_p2wpkh(sk: &SecretKey, net: Network) -> Address {
        Address::p2sh_p2wpkh_from_pubkey(&sk.compressed_pubkey(), net)
    }

    fn valid_onion() -> String {
        format!("{}.onion:18900", "f".repeat(56))
    }

    fn sample_arbiter_terms(arbiter_sk: &SecretKey) -> AdvertisedEscrowTerms {
        AdvertisedEscrowTerms {
            arbiter_pubkey: arbiter_sk.compressed_pubkey(),
            timeout_blocks: 144,
            arbiter_fee_bps: 50, // 0.50%
        }
    }

    fn base_buy_it_now_listing(
        seller_sk: &SecretKey,
        arbiter_sk: Option<&SecretKey>,
        net: Network,
        salt_byte: u8,
    ) -> SignedFreebayListing {
        let seller_pubkey = seller_sk.compressed_pubkey();
        let title = "Open-Hardware RISC-V Cold Signer".to_string();
        let created_at_unix = 1_800_000_000;
        let listing_id = SignedFreebayListing::derive_listing_id(
            &seller_pubkey,
            &title,
            created_at_unix,
            &[salt_byte; 32],
        );
        let mut listing = SignedFreebayListing {
            version: FREEBAY_VERSION_V1,
            listing_id,
            seller_pubkey,
            seller_receive_address: p2sh_p2wpkh(seller_sk, net),
            network: net,
            title,
            category: FreebayCategory::Electronics,
            condition: ItemCondition::New,
            summary: "Air-gapped open-hardware signer.\nShips with deterministic build manifest."
                .to_string(),
            media_sha256s: vec![sha256(b"photo-front"), sha256(b"photo-pcb")],
            settle_asset: "sUSDT".to_string(),
            property_id: 31,
            accepted_rails: vec![
                "msc-shielded".to_string(),
                "msc-gasless".to_string(),
                "btc-ln".to_string(),
                "susdt-l1".to_string(),
            ],
            ships_from_region: Some("US-West".to_string()),
            private_onion: Some(valid_onion()),
            kind: FreebayListingKind::BuyItNow {
                price_atomic: 15_000_000_000, // 150.00000000 sUSDT
                quantity_available: 5,
                optional_arbiter: arbiter_sk.map(sample_arbiter_terms),
                allow_best_offer: true,
            },
            created_at_unix,
            expires_at_unix: created_at_unix + 86_400 * 14,
            property_vault: None,
            visibility: ListingVisibility::Public,
            signature: Vec::new(),
        };
        listing.sign(seller_sk).expect("sign BuyItNow listing");
        listing
    }

    #[allow(clippy::too_many_arguments)]
    fn make_blind_anon_review(
        issuer_sk: &SecretKey,
        subject_pubkey: [u8; 33],
        nonce_seed: u8,
        eph_seed: u8,
        label: &[u8],
        rating: u8,
        issued_at: u64,
    ) -> AnonymousReview {
        let nonce_sk = sk(nonce_seed, Network::Mainnet);
        let issuer_r = nonce_sk.compressed_pubkey();
        let reviewer_eph = sk(eph_seed, Network::Mainnet);
        let token_id = sha256(label);
        let mut alpha = [0u8; 32];
        alpha[31] = 37;
        let mut beta = [0u8; 32];
        beta[31] = 73;

        let (r_prime, blinded_c) = BlindReviewToken::prepare_blind_request(
            &issuer_sk.compressed_pubkey(),
            &subject_pubkey,
            WotRole::Seller,
            &token_id,
            &reviewer_eph.compressed_pubkey(),
            &issuer_r,
            &alpha,
            &beta,
        )
        .expect("prepare blind review request");
        let blind_s =
            BlindReviewToken::issue_blind_signature(issuer_sk, nonce_sk, &blinded_c).unwrap();
        let tok = BlindReviewToken::finalize_unblinded(
            issuer_sk.compressed_pubkey(),
            subject_pubkey,
            WotRole::Seller,
            token_id,
            reviewer_eph.compressed_pubkey(),
            r_prime,
            &blind_s,
            &alpha,
        )
        .expect("finalize unblinded token");
        AnonymousReview::create_signed(&reviewer_eph, tok, rating, sha256(label), issued_at)
            .expect("sign anonymous review")
    }

    #[test]
    fn e2e_all_four_listing_modes_best_offer_checkout_links_and_state_convergence() {
        let net = Network::Mainnet;
        let seller_sk = sk(11, net);
        let buyer_sk = sk(12, net);
        let arbiter_sk = sk(13, net);
        let adaptor_sk = sk(14, net);
        let now = 1_800_000_500;

        // 1. Mode A: BuyItNow + BestOffer -> SignedOfferAcceptance -> mastercoin://pay & mastercoin://escrow
        let bin_listing = base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), net, 1);
        bin_listing.verify(now).expect("valid BuyItNow listing");

        let offer = SignedBidOrOffer::create_signed(
            &buyer_sk,
            &bin_listing,
            BidOrOfferKind::BestOffer,
            12_500_000_000, // negotiated down from 15B to 12.5B
            Some(OutPoint {
                txid: [0x42; 32],
                vout: 1,
            }),
            now,
            now + 7_200,
        )
        .expect("signed BestOffer");
        offer.verify_at(now + 10).expect("verify BestOffer");

        // Direct 0%-fee checkout link (`mastercoin://pay?...`)
        let accept_direct = SignedOfferAcceptance::accept_best_offer(
            &seller_sk,
            &bin_listing,
            &offer,
            false,
            now + 20,
            now + 3_600,
        )
        .expect("accept direct BestOffer");
        let pay_link = accept_direct
            .to_checkout_payment_link(&seller_sk, &bin_listing, None, now + 30)
            .expect("generate direct pay link");
        let pay_uri = pay_link.to_uri().expect("encode pay URI");
        assert!(pay_uri.starts_with("mastercoin://pay?pk="));
        let parsed_pay =
            CommercePaymentLink::parse_and_verify_uri(&pay_uri, now + 30).expect("verify pay URI");
        assert_eq!(parsed_pay.amount_atomic, 12_500_000_000);
        assert_eq!(parsed_pay.escrow_terms, None);
        assert_eq!(
            parsed_pay.memo_hash,
            Some(accept_direct.checkout_memo_hash())
        );

        // Buyer-protected escrow checkout link (`mastercoin://escrow?...`)
        let accept_escrow = SignedOfferAcceptance::accept_best_offer(
            &seller_sk,
            &bin_listing,
            &offer,
            true,
            now + 25,
            now + 3_600,
        )
        .expect("accept escrowed BestOffer");
        let escrow_link = accept_escrow
            .to_checkout_payment_link(&seller_sk, &bin_listing, None, now + 30)
            .expect("generate escrow link");
        let escrow_uri = escrow_link.to_uri().expect("encode escrow URI");
        assert!(escrow_uri.starts_with("mastercoin://escrow?pk="));
        let parsed_escrow = CommercePaymentLink::parse_and_verify_uri(&escrow_uri, now + 30)
            .expect("verify escrow URI");
        assert_eq!(parsed_escrow.amount_atomic, 12_500_000_000);
        assert_eq!(
            parsed_escrow.escrow_terms,
            Some(sample_arbiter_terms(&arbiter_sk))
        );

        // 2. Mode B: AtomicDigitalDownload (0% fee adaptor-sig unlock)
        let mut digital = bin_listing.clone();
        digital.listing_id = [0x22; 32];
        digital.category = FreebayCategory::DigitalSoftware;
        digital.condition = ItemCondition::Digital;
        digital.kind = FreebayListingKind::AtomicDigitalDownload {
            price_atomic: 2_500_000_000,
            adaptor_point_t: adaptor_sk.compressed_pubkey(),
            ciphertext_sha256: sha256(b"encrypted-release-tarball"),
            plaintext_sha256: sha256(b"plaintext-release-tarball"),
        };
        digital
            .sign(&seller_sk)
            .expect("sign AtomicDigitalDownload");
        digital.verify(now).expect("verify AtomicDigitalDownload");
        let digital_link = digital
            .to_direct_checkout_link(&seller_sk, 1, false, now, now + 1_800)
            .expect("direct atomic digital link");
        assert_eq!(digital_link.kind, CommerceLinkKind::DirectPay);
        assert_eq!(digital_link.amount_atomic, 2_500_000_000);

        // 3. Mode C: MilestoneCustomService (tranches summing strictly to 10_000 bps)
        let mut service = bin_listing.clone();
        service.listing_id = [0x33; 32];
        service.category = FreebayCategory::CustomServices;
        service.condition = ItemCondition::Service;
        service.kind = FreebayListingKind::MilestoneCustomService {
            total_price_atomic: 100_000_000,
            tranche_shares_bps: vec![2_000, 3_000, 5_000],
            arbiter: sample_arbiter_terms(&arbiter_sk),
        };
        service
            .sign(&seller_sk)
            .expect("sign MilestoneCustomService");
        service.verify(now).expect("verify MilestoneCustomService");
        assert_eq!(
            service.compute_milestone_tranche_amounts().unwrap(),
            vec![20_000_000, 30_000_000, 50_000_000]
        );
        // Non-10_000 bps sum MUST fail validation
        let mut bad_service = service.clone();
        bad_service.kind = FreebayListingKind::MilestoneCustomService {
            total_price_atomic: 100_000_000,
            tranche_shares_bps: vec![2_000, 3_000, 4_999],
            arbiter: sample_arbiter_terms(&arbiter_sk),
        };
        assert!(bad_service.sign(&seller_sk).is_err());

        // 4. Mode D: EnglishAuction verified listing
        let mut auction = bin_listing.clone();
        auction.listing_id = [0x44; 32];
        auction.category = FreebayCategory::Collectibles;
        auction.kind = FreebayListingKind::EnglishAuction {
            starting_bid_atomic: 1_000_000,
            reserve_atomic: Some(2_000_000),
            buy_it_now_atomic: Some(5_000_000),
            min_increment_bps: 500, // 5%
            ends_at_unix: auction.created_at_unix + 3_600,
            anti_snipe_window_secs: 60,
            anti_snipe_extend_secs: 120,
            optional_arbiter: Some(sample_arbiter_terms(&arbiter_sk)),
        };
        auction.sign(&seller_sk).expect("sign EnglishAuction");
        auction.verify(now).expect("verify EnglishAuction");

        // 5. SignedListingStateUpdate out-of-order monotonic convergence & anti-equivocation
        let wot = WotGraph::new();
        let mut dir_a = FreebayDirectory::new();
        let mut dir_b = FreebayDirectory::new();
        dir_a
            .ingest_listing(bin_listing.clone(), &wot, now)
            .unwrap();
        dir_b
            .ingest_listing(bin_listing.clone(), &wot, now)
            .unwrap();

        let u1 = SignedListingStateUpdate::create_signed(
            &seller_sk,
            bin_listing.listing_id,
            1,
            ListingLifecycleState::Active { remaining_qty: 3 },
            now + 100,
        )
        .unwrap();
        let u2 = SignedListingStateUpdate::create_signed(
            &seller_sk,
            bin_listing.listing_id,
            2,
            ListingLifecycleState::SoldOut {
                settlement_txid: Some([0x99; 32]),
            },
            now + 200,
        )
        .unwrap();

        // Peer A receives [u1, u2]; Peer B receives [u2, u1, u2] -> both converge to u2!
        assert_eq!(
            dir_a.apply_state_update(u1.clone()).unwrap(),
            StateUpdateOutcome::Applied
        );
        assert_eq!(
            dir_a.apply_state_update(u2.clone()).unwrap(),
            StateUpdateOutcome::Applied
        );
        assert_eq!(
            dir_b.apply_state_update(u2.clone()).unwrap(),
            StateUpdateOutcome::Applied
        );
        assert_eq!(
            dir_b.apply_state_update(u1).unwrap(),
            StateUpdateOutcome::Superseded
        );
        assert_eq!(
            dir_b.apply_state_update(u2).unwrap(),
            StateUpdateOutcome::Duplicate
        );
        assert_eq!(
            dir_a.lifecycle_state(&bin_listing.listing_id),
            dir_b.lifecycle_state(&bin_listing.listing_id)
        );
        assert_eq!(
            dir_a.lifecycle_state(&bin_listing.listing_id),
            Some(ListingLifecycleState::SoldOut {
                settlement_txid: Some([0x99; 32])
            })
        );

        // Equivocating update at equal seq=2 with different state MUST be rejected!
        let equivocating_u2 = SignedListingStateUpdate::create_signed(
            &seller_sk,
            bin_listing.listing_id,
            2,
            ListingLifecycleState::Delisted,
            now + 200,
        )
        .unwrap();
        assert!(dir_a.apply_state_update(equivocating_u2).is_err());
    }

    #[test]
    fn english_auction_anti_sniping_anti_shill_reserve_and_winner_checkout_e2e() {
        let net = Network::Regtest;
        let seller_sk = sk(21, net);
        let bidder1_sk = sk(22, net);
        let bidder2_sk = sk(23, net);
        let arbiter_sk = sk(24, net);

        let created = 1_800_010_000;
        let initial_end = created + 600; // 10-minute auction

        let mut listing = SignedFreebayListing {
            version: FREEBAY_VERSION_V1,
            listing_id: [0x77; 32],
            seller_pubkey: seller_sk.compressed_pubkey(),
            seller_receive_address: p2pkh(&seller_sk, net),
            network: net,
            title: "1993 Cypherpunks Mailing List Archive Tape".to_string(),
            category: FreebayCategory::Collectibles,
            condition: ItemCondition::Good,
            summary: "Verified SHA-256 archive dump.".to_string(),
            media_sha256s: vec![sha256(b"tape-reel")],
            settle_asset: "MSC".to_string(),
            property_id: 1,
            accepted_rails: vec!["msc-shielded".to_string(), "msc-gasless".to_string()],
            ships_from_region: None,
            private_onion: None,
            kind: FreebayListingKind::EnglishAuction {
                starting_bid_atomic: 10_000_000,
                reserve_atomic: Some(15_000_000),
                buy_it_now_atomic: Some(50_000_000),
                min_increment_bps: 1_000, // 10%
                ends_at_unix: initial_end,
                anti_snipe_window_secs: 60,
                anti_snipe_extend_secs: 120,
                optional_arbiter: Some(sample_arbiter_terms(&arbiter_sk)),
            },
            created_at_unix: created,
            expires_at_unix: created + 86_400,
            property_vault: None,
            visibility: ListingVisibility::Public,
            signature: Vec::new(),
        };
        listing.sign(&seller_sk).unwrap();

        let pof = Some(OutPoint {
            txid: [0xab; 32],
            vout: 0,
        });

        // 0. Empty auction resolves to NoBids after close, errors before close
        let empty_book = AuctionBook::new(listing.clone(), true).unwrap();
        assert!(empty_book.resolve(initial_end - 1).is_err());
        assert_eq!(
            empty_book.resolve(initial_end).unwrap(),
            AuctionResolution::NoBids
        );

        let mut book = AuctionBook::new(listing.clone(), true).unwrap();

        let min_expiry = book.min_bid_expires_at_unix().unwrap();

        // 1. Self-bid shill attempt by seller_pubkey MUST be mechanically rejected!
        assert!(SignedBidOrOffer::create_signed(
            &seller_sk,
            &listing,
            BidOrOfferKind::AuctionBid,
            10_000_000,
            pof.clone(),
            created + 10,
            min_expiry + 600,
        )
        .is_err());

        // 2. Missing proof_of_funds_utxo rejected when require_proof_of_funds == true
        let spam_bid = SignedBidOrOffer::create_signed(
            &bidder1_sk,
            &listing,
            BidOrOfferKind::AuctionBid,
            10_000_000,
            None,
            created + 15,
            min_expiry + 600,
        )
        .unwrap();
        assert!(book.submit_bid(spam_bid, created + 15).is_err());

        // 3. First valid bid at starting_bid_atomic (10_000_000), well before anti-snipe window
        let bid1 = SignedBidOrOffer::create_signed(
            &bidder1_sk,
            &listing,
            BidOrOfferKind::AuctionBid,
            10_000_000,
            pof.clone(),
            created + 100, // 500s left (> 60s window) -> no extension
            min_expiry + 600,
        )
        .unwrap();
        let out1 = book.submit_bid(bid1, created + 100).unwrap();
        assert!(!out1.extended);
        assert_eq!(out1.effective_ends_at_unix, initial_end);

        // If the auction closed right now at 10_000_000 (< 15_000_000 reserve), ReserveNotMet!
        let reserve_fail_book = book.clone();
        assert_eq!(
            reserve_fail_book.resolve(initial_end).unwrap(),
            AuctionResolution::ReserveNotMet
        );
        // Seller cannot forge SignedOfferAcceptance when ReserveNotMet!
        assert!(SignedOfferAcceptance::accept_winning_auction_bid(
            &seller_sk,
            &reserve_fail_book,
            true,
            initial_end,
            initial_end + 3_600,
        )
        .is_err());

        // 4. Under-increment bid MUST be rejected (10_000_000 + 10% = 11_000_000 required)
        let under_bid = SignedBidOrOffer::create_signed(
            &bidder2_sk,
            &listing,
            BidOrOfferKind::AuctionBid,
            10_999_999,
            pof.clone(),
            created + 200,
            min_expiry + 600,
        )
        .unwrap();
        assert!(book.submit_bid(under_bid, created + 200).is_err());

        // 5. Sniping attempt inside final 60s (`initial_end - 15`) -> extends `effective_ends_at_unix` by +120s!
        let snipe_bid = SignedBidOrOffer::create_signed(
            &bidder2_sk,
            &listing,
            BidOrOfferKind::AuctionBid,
            15_000_000, // meets reserve!
            pof.clone(),
            initial_end - 15,
            min_expiry + 600,
        )
        .unwrap();
        let out2 = book.submit_bid(snipe_bid, initial_end - 15).unwrap();
        assert!(out2.extended);
        assert_eq!(out2.extensions_count, 1);
        assert_eq!(out2.effective_ends_at_unix, initial_end + 120);

        // Counter-bid by bidder1 during the newly opened anti-snipe extension window!
        let counter_bid = SignedBidOrOffer::create_signed(
            &bidder1_sk,
            &listing,
            BidOrOfferKind::AuctionBid,
            16_500_000, // 15_000_000 + 10% = 16_500_000
            pof.clone(),
            initial_end + 10, // 110s before `initial_end + 120` (> 60s window -> no further extension)
            min_expiry + 600,
        )
        .unwrap();
        let out3 = book
            .submit_bid(counter_bid.clone(), initial_end + 10)
            .unwrap();
        assert!(!out3.extended);
        assert_eq!(out3.effective_ends_at_unix, initial_end + 120);

        // 6. Post-close bid at `effective_ends_at_unix` MUST be rejected!
        let late_bid = SignedBidOrOffer::create_signed(
            &bidder2_sk,
            &listing,
            BidOrOfferKind::AuctionBid,
            20_000_000,
            pof,
            initial_end + 120,
            min_expiry + 600,
        )
        .unwrap();
        assert!(book.submit_bid(late_bid, initial_end + 120).is_err());

        // 7. Resolve winning auction & generate verified `mastercoin://escrow` link locked to 16_500_000!
        let close_ts = initial_end + 120;
        let res = book.resolve(close_ts).unwrap();
        assert_eq!(
            res,
            AuctionResolution::Won {
                winner_pubkey: bidder1_sk.compressed_pubkey(),
                winning_bid_atomic: 16_500_000,
            }
        );

        let acceptance = SignedOfferAcceptance::accept_winning_auction_bid(
            &seller_sk,
            &book,
            true,
            close_ts,
            close_ts + 3_600,
        )
        .expect("seller signs winning auction acceptance");
        let checkout_link = acceptance
            .to_verified_checkout_payment_link(&seller_sk, &listing, &counter_bid, Some(&book), close_ts + 5)
            .expect("winning auction checkout link");
        acceptance
            .verify_checkout_payment_link(
                &checkout_link,
                &listing,
                &counter_bid,
                Some(&book),
                true,
                close_ts + 5,
            )
            .expect("buyer verifies winning auction checkout link");
        let uri = checkout_link.to_uri().unwrap();
        assert!(uri.starts_with("mastercoin://escrow?pk="));
        let verified = CommercePaymentLink::parse_and_verify_uri(&uri, close_ts + 5).unwrap();
        assert_eq!(verified.amount_atomic, 16_500_000);
        assert_eq!(verified.settle_asset, "MSC");
    }

    #[test]
    fn wot_ranked_search_sybil_flood_cap_revocation_and_blind_review_ranking_e2e() {
        let net = Network::Mainnet;
        let buyer_seed_sk = sk(31, net);
        let trusted_arbiter_sk = sk(32, net);
        let trusted_seller_a = sk(33, net);
        let trusted_seller_b = sk(34, net);
        let cold_start_sybil = sk(35, net);
        let revoked_scammer = sk(36, net);
        let adaptor_sk = sk(37, net);
        let now = 1_800_050_000;

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(buyer_seed_sk.compressed_pubkey(), 100)
            .unwrap();

        // Buyer seed vouches for trusted_arbiter (weight 100) and both trusted sellers (equal weight 80)
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &buyer_seed_sk,
                trusted_arbiter_sk.compressed_pubkey(),
                WotRole::Arbiter,
                AttestationKind::Vouch { weight: 100 },
                now - 500,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();
        for s_sk in [&trusted_seller_a, &trusted_seller_b] {
            wot.ingest_attestation(
                WotAttestation::create_signed(
                    &buyer_seed_sk,
                    s_sk.compressed_pubkey(),
                    WotRole::Seller,
                    AttestationKind::Vouch { weight: 80 },
                    now - 400,
                    [0u8; 32],
                )
                .unwrap(),
            )
            .unwrap();
        }

        // Actively revoke `revoked_scammer` in WoT before ingest
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &buyer_seed_sk,
                revoked_scammer.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Revoke {
                    reason_hash: sha256(b"counterfeit-hardware-scam"),
                },
                now - 300,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();

        // Give trusted_seller_b a 5-star blind-signed AnonymousReview + WoT happy receipt,
        // and trusted_seller_a a 3-star blind-signed AnonymousReview (even though A posts a newer listing!)
        let rev_b_5star = make_blind_anon_review(
            &trusted_arbiter_sk,
            trusted_seller_b.compressed_pubkey(),
            91,
            92,
            b"review-seller-b-5star",
            5,
            now - 100,
        );
        let rev_a_3star = make_blind_anon_review(
            &trusted_arbiter_sk,
            trusted_seller_a.compressed_pubkey(),
            93,
            94,
            b"review-seller-a-3star",
            3,
            now - 90,
        );
        wot.ingest_anonymous_review(rev_b_5star).unwrap();
        wot.ingest_anonymous_review(rev_a_3star).unwrap();

        let happy_comm = private_receipt_commitment(
            &[0x55; 32],
            31,
            15_000_000_000,
            ReceiptOutcome::HappyPath,
            &[0x66; 32],
        )
        .unwrap();
        let happy_proof = BlindedTradeProof::create_signed(
            &trusted_arbiter_sk,
            trusted_seller_b.compressed_pubkey(),
            WotRole::Seller,
            happy_comm,
            3,
            ReceiptOutcome::HappyPath,
            now - 80,
        )
        .unwrap();
        wot.ingest_blinded_trade(happy_proof).unwrap();

        let mut dir = FreebayDirectory::new();

        // 1. Revoked scammer MUST be immediately rejected at ingest!
        let scam_listing =
            base_buy_it_now_listing(&revoked_scammer, Some(&trusted_arbiter_sk), net, 99);
        assert!(dir.ingest_listing(scam_listing, &wot, now).is_err());

        // 2. Cold-start Sybil bot capped strictly at MAX_UNVERIFIED_LISTINGS_PER_SELLER = 3 (4th rejected!)
        for i in 1..=3u8 {
            let mut l =
                base_buy_it_now_listing(&cold_start_sybil, Some(&trusted_arbiter_sk), net, i);
            l.created_at_unix = now - 10 + (i as u64); // newest timestamps!
            l.expires_at_unix = l.created_at_unix + 86_400;
            l.sign(&cold_start_sybil).unwrap();
            dir.ingest_listing(l, &wot, now)
                .expect("first 3 unverified listings allowed");
        }
        let fourth_sybil =
            base_buy_it_now_listing(&cold_start_sybil, Some(&trusted_arbiter_sk), net, 4);
        assert!(
            dir.ingest_listing(fourth_sybil, &wot, now).is_err(),
            "4th listing from cold-start unverified seller must be rejected"
        );

        // 3. Ingest listings from trusted_seller_a (newer timestamp) and trusted_seller_b (older timestamp, higher review + receipt score)
        let mut listing_a =
            base_buy_it_now_listing(&trusted_seller_a, Some(&trusted_arbiter_sk), net, 10);
        listing_a.created_at_unix = now - 20;
        listing_a.expires_at_unix = now + 86_400;
        listing_a.sign(&trusted_seller_a).unwrap();
        dir.ingest_listing(listing_a.clone(), &wot, now).unwrap();

        let mut listing_b =
            base_buy_it_now_listing(&trusted_seller_b, Some(&trusted_arbiter_sk), net, 20);
        listing_b.created_at_unix = now - 50; // older than A, but higher blind-review + receipt score!
        listing_b.expires_at_unix = now + 86_400;
        listing_b.sign(&trusted_seller_b).unwrap();
        dir.ingest_listing(listing_b.clone(), &wot, now).unwrap();

        // Also ingest a cold-start AtomicDigitalDownload listing to test zero_escrow_digital_only & badge
        let cold_digital_seller = sk(38, net);
        let mut digital_listing = base_buy_it_now_listing(&cold_digital_seller, None, net, 77);
        digital_listing.title = "Zero-Knowledge RISC-V Firmware SDK".to_string();
        digital_listing.category = FreebayCategory::DigitalSoftware;
        digital_listing.condition = ItemCondition::Digital;
        digital_listing.kind = FreebayListingKind::AtomicDigitalDownload {
            price_atomic: 500_000_000,
            adaptor_point_t: adaptor_sk.compressed_pubkey(),
            ciphertext_sha256: sha256(b"sdk-cipher"),
            plaintext_sha256: sha256(b"sdk-plain"),
        };
        digital_listing.sign(&cold_digital_seller).unwrap();
        dir.ingest_listing(digital_listing.clone(), &wot, now)
            .unwrap();

        // 4. Search & verify WoT ranking + consumer badges:
        //    - Rank #1: trusted_seller_b (Trusted, 5.0 blind review + happy receipt)
        //    - Rank #2: trusted_seller_a (Trusted, 3.0 blind review)
        //    - Ranks #3..#6: cold-start sellers (even though they had newer timestamps!)
        let ranked = dir.search(
            &FreebaySearchQuery {
                keyword: Some("risc-v".to_string()), // case-insensitive match!
                required_rail: Some("msc-gasless".to_string()),
                ..Default::default()
            },
            &wot,
            now,
        );
        assert_eq!(ranked.len(), 6);
        assert_eq!(ranked[0].listing.listing_id, listing_b.listing_id);
        assert_eq!(ranked[0].trust_badge, BADGE_TRUSTED_DIRECT_ZERO_FEE);
        assert_eq!(ranked[1].listing.listing_id, listing_a.listing_id);
        assert_eq!(ranked[1].trust_badge, BADGE_TRUSTED_DIRECT_ZERO_FEE);
        assert!(ranked[0].ranking_score > ranked[1].ranking_score);

        for item in &ranked[2..] {
            assert_ne!(item.wot_eval.verdict, TrustVerdict::Trusted);
            if item.listing.listing_id == digital_listing.listing_id {
                assert_eq!(item.trust_badge, BADGE_ATOMIC_DIGITAL_ZERO_FEE);
            } else {
                assert_eq!(item.trust_badge, BADGE_ESCROW_RECOMMENDED);
            }
        }

        // Filter: zero_escrow_digital_only
        let digital_only = dir.search(
            &FreebaySearchQuery {
                zero_escrow_digital_only: true,
                ..Default::default()
            },
            &wot,
            now,
        );
        assert_eq!(digital_only.len(), 1);
        assert_eq!(
            digital_only[0].listing.listing_id,
            digital_listing.listing_id
        );
        assert_eq!(digital_only[0].trust_badge, BADGE_ATOMIC_DIGITAL_ZERO_FEE);

        // Filter: trusted_network_only
        let trusted_only = dir.search(
            &FreebaySearchQuery {
                trusted_network_only: true,
                ..Default::default()
            },
            &wot,
            now,
        );
        assert_eq!(trusted_only.len(), 2);

        // 5. Dynamic post-ingest revocation: seed revokes trusted_seller_b -> immediately hidden from search!
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &buyer_seed_sk,
                trusted_seller_b.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Revoke {
                    reason_hash: sha256(b"compromised-key-emergency-revoke"),
                },
                now + 10,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();
        let after_revoke = dir.search(
            &FreebaySearchQuery {
                trusted_network_only: true,
                ..Default::default()
            },
            &wot,
            now + 10,
        );
        assert_eq!(after_revoke.len(), 1);
        assert_eq!(after_revoke[0].listing.listing_id, listing_a.listing_id);
    }

    #[test]
    fn adversarial_injectivity_field_shifts_and_class_c_recipient_rejections() {
        let seller_sk = sk(41, Network::Mainnet);
        let arbiter_sk = sk(42, Network::Mainnet);

        // 1. Injective preimage check: shifting characters across adjacent variable-length strings
        // (`title`/`summary`, `accepted_rails`, `Option::None` vs `Option::Some`) MUST produce distinct digests!
        let mut l1 = base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), Network::Mainnet, 1);
        let mut l2 = l1.clone();
        l1.title = "Hardware AB".to_string();
        l1.summary = "CD specs".to_string();
        l2.title = "Hardware A".to_string();
        l2.summary = "BCD specs".to_string();
        assert_ne!(l1.signing_digest(), l2.signing_digest());

        let mut r1 = l1.clone();
        let mut r2 = l1.clone();
        r1.accepted_rails = vec!["btc".to_string(), "ln-fast".to_string()];
        r2.accepted_rails = vec!["btc-ln".to_string(), "fast".to_string()];
        assert_ne!(r1.signing_digest(), r2.signing_digest());

        let mut o1 = l1.clone();
        let mut o2 = l1.clone();
        o1.ships_from_region = None;
        o2.ships_from_region = Some("EU".to_string());
        assert_ne!(o1.signing_digest(), o2.signing_digest());

        // 2. Tampered signature or wrong key fails verification
        let mut tampered =
            base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), Network::Mainnet, 2);
        tampered.property_id = 999;
        assert!(tampered.verify(1_800_000_100).is_err());

        // 3. Omni Class C recipient gotcha: Mainnet & Testnet ExodusAddress MUST be rejected!
        let exodus_main = Address::parse("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P").unwrap();
        let mut bad_exodus_main =
            base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), Network::Mainnet, 3);
        bad_exodus_main.seller_receive_address = exodus_main;
        assert!(bad_exodus_main.sign(&seller_sk).is_err());

        let seller_test_sk = sk(41, Network::Testnet);
        let arbiter_test_sk = sk(42, Network::Testnet);
        let exodus_test = Address::parse("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv").unwrap();
        let mut bad_exodus_test =
            base_buy_it_now_listing(&seller_test_sk, Some(&arbiter_test_sk), Network::Testnet, 4);
        bad_exodus_test.seller_receive_address = exodus_test;
        assert!(bad_exodus_test.sign(&seller_test_sk).is_err());

        // 4. Omni Class C Mainnet native witness recipients (P2WPKH, P2WSH, P2TR) MUST be rejected!
        let mainnet_p2wpkh =
            Address::p2wpkh_from_pubkey(&seller_sk.compressed_pubkey(), Network::Mainnet);
        let mainnet_p2wsh = Address {
            network: Network::Mainnet,
            kind: AddressKind::P2wsh([0x33; 32]),
        };
        let mainnet_p2tr =
            Address::p2tr_from_xonly(&seller_sk.taproot_output_xonly(), Network::Mainnet);

        for bad_witness_addr in [mainnet_p2wpkh, mainnet_p2wsh, mainnet_p2tr] {
            let mut bad =
                base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), Network::Mainnet, 5);
            bad.seller_receive_address = bad_witness_addr;
            assert!(
                bad.sign(&seller_sk).is_err(),
                "Mainnet native witness Class C recipient must be rejected"
            );
        }

        // Whereas Regtest native witness recipient IS allowed
        let seller_reg = sk(41, Network::Regtest);
        let mut reg_ok = base_buy_it_now_listing(&seller_reg, None, Network::Regtest, 6);
        reg_ok.seller_receive_address =
            Address::p2wpkh_from_pubkey(&seller_reg.compressed_pubkey(), Network::Regtest);
        reg_ok
            .sign(&seller_reg)
            .expect("Regtest P2WPKH allowed when non-Mainnet");

        // 5. Self-arbitration, self-adaptor point, off-curve adaptor, control chars, duplicate rails, and overflow bounds rejected
        let mut self_arb =
            base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), Network::Mainnet, 7);
        self_arb.kind = FreebayListingKind::BuyItNow {
            price_atomic: 1_000,
            quantity_available: 1,
            optional_arbiter: Some(sample_arbiter_terms(&seller_sk)), // forbidden == seller_pubkey
            allow_best_offer: false,
        };
        assert!(self_arb.sign(&seller_sk).is_err());

        self_arb.kind = FreebayListingKind::AtomicDigitalDownload {
            price_atomic: 1_000,
            adaptor_point_t: seller_sk.compressed_pubkey(), // forbidden == seller_pubkey
            ciphertext_sha256: [0x11; 32],
            plaintext_sha256: [0x22; 32],
        };
        assert!(self_arb.sign(&seller_sk).is_err());

        let mut off_curve = [0u8; 33];
        off_curve[0] = 0x02; // x = 0 -> y^2 = 7 has no root mod p
        self_arb.kind = FreebayListingKind::AtomicDigitalDownload {
            price_atomic: 1_000,
            adaptor_point_t: off_curve,
            ciphertext_sha256: [0x11; 32],
            plaintext_sha256: [0x22; 32],
        };
        assert!(self_arb.sign(&seller_sk).is_err());

        let mut nul_summary =
            base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), Network::Mainnet, 8);
        nul_summary.summary = "bad\0nul".to_string();
        assert!(nul_summary.sign(&seller_sk).is_err());

        let mut newline_title =
            base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), Network::Mainnet, 11);
        newline_title.title = "bad\ntitle".to_string();
        assert!(newline_title.sign(&seller_sk).is_err());

        let mut dup_rails =
            base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), Network::Mainnet, 9);
        dup_rails.accepted_rails = vec!["btc-ln".to_string(), "btc-ln".to_string()];
        assert!(dup_rails.sign(&seller_sk).is_err());

        let mut overflow_amt =
            base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), Network::Mainnet, 10);
        overflow_amt.kind = FreebayListingKind::BuyItNow {
            price_atomic: (i64::MAX as u64) + 1,
            quantity_available: 1,
            optional_arbiter: None,
            allow_best_offer: false,
        };
        assert!(overflow_amt.sign(&seller_sk).is_err());
    }

    #[test]
    fn auction_extension_cap_and_delisted_soldout_expired_search_exclusions() {
        let net = Network::Regtest;
        let seller_sk = sk(51, net);
        let bidder_a = sk(52, net);
        let bidder_b = sk(53, net);
        let arbiter_sk = sk(54, net);
        let created = 1_800_100_000;

        // 1. Verify MAX_AUCTION_EXTENSIONS = 32 cap stops unbounded auction griefing
        let mut auction = base_buy_it_now_listing(&seller_sk, None, net, 60);
        auction.kind = FreebayListingKind::EnglishAuction {
            starting_bid_atomic: 1_000,
            reserve_atomic: None,
            buy_it_now_atomic: None,
            min_increment_bps: 50, // 0.5%
            ends_at_unix: created + 100,
            anti_snipe_window_secs: 30,
            anti_snipe_extend_secs: 30,
            optional_arbiter: None,
        };
        auction.created_at_unix = created;
        auction.expires_at_unix = created + 86_400;
        auction.sign(&seller_sk).unwrap();

        let mut book = AuctionBook::new(auction, false).unwrap();
        let min_bid_exp = book.min_bid_expires_at_unix().unwrap();
        for step in 0..(MAX_AUCTION_EXTENSIONS + 2) {
            let cur_end = book.effective_ends_at_unix();
            let bidder = if step % 2 == 0 { &bidder_a } else { &bidder_b };
            let amt = book.min_next_bid_atomic().unwrap();
            let ts = cur_end - 5; // always inside the final 30s anti-snipe window
            let bid = SignedBidOrOffer::create_signed(
                bidder,
                book.listing(),
                BidOrOfferKind::AuctionBid,
                amt,
                None,
                ts,
                min_bid_exp,
            )
            .unwrap();
            let out = book.submit_bid(bid, ts).unwrap();
            if step < MAX_AUCTION_EXTENSIONS {
                assert!(out.extended);
                assert_eq!(out.extensions_count, step + 1);
            } else {
                assert!(!out.extended);
                assert_eq!(out.extensions_count, MAX_AUCTION_EXTENSIONS);
            }
        }

        // 2. Verify Delisted, SoldOut, Expired, and max_price_atomic filtering in FreebayDirectory::search,
        //    plus BestOffer rejection when allow_best_offer == false
        let wot = WotGraph::new();
        let mut dir = FreebayDirectory::new();

        let mut l_active = base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), net, 71);
        l_active.kind = FreebayListingKind::BuyItNow {
            price_atomic: 5_000_000,
            quantity_available: 1,
            optional_arbiter: Some(sample_arbiter_terms(&arbiter_sk)),
            allow_best_offer: false,
        };
        l_active.sign(&seller_sk).unwrap();

        // Offer on listing with allow_best_offer == false MUST be rejected on acceptance!
        let unsolicited_offer = SignedBidOrOffer::create_signed(
            &bidder_a,
            &l_active,
            BidOrOfferKind::BestOffer,
            4_000_000,
            None,
            l_active.created_at_unix + 10,
            l_active.created_at_unix + 1_000,
        )
        .unwrap();
        assert!(SignedOfferAcceptance::accept_best_offer(
            &seller_sk,
            &l_active,
            &unsolicited_offer,
            false,
            l_active.created_at_unix + 20,
            l_active.created_at_unix + 500,
        )
        .is_err());

        let l_delisted = base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), net, 72);
        let l_soldout = base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), net, 73);

        let now = l_active.created_at_unix + 50;
        dir.ingest_listing(l_active.clone(), &wot, now).unwrap();
        dir.ingest_listing(l_delisted.clone(), &wot, now).unwrap();
        dir.ingest_listing(l_soldout.clone(), &wot, now).unwrap();

        dir.apply_state_update(
            SignedListingStateUpdate::create_signed(
                &seller_sk,
                l_delisted.listing_id,
                1,
                ListingLifecycleState::Delisted,
                now + 1,
            )
            .unwrap(),
        )
        .unwrap();
        dir.apply_state_update(
            SignedListingStateUpdate::create_signed(
                &seller_sk,
                l_soldout.listing_id,
                1,
                ListingLifecycleState::SoldOut {
                    settlement_txid: None,
                },
                now + 2,
            )
            .unwrap(),
        )
        .unwrap();

        let visible = dir.search(&FreebaySearchQuery::default(), &wot, now + 5);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].listing.listing_id, l_active.listing_id);

        // max_price_atomic filter excludes l_active (5_000_000 > 4_999_999)
        let under_cap = dir.search(
            &FreebaySearchQuery {
                max_price_atomic: Some(4_999_999),
                ..Default::default()
            },
            &wot,
            now + 5,
        );
        assert!(under_cap.is_empty());

        // Expired timestamp excludes l_active automatically
        let after_expiry = dir.search(
            &FreebaySearchQuery::default(),
            &wot,
            l_active.expires_at_unix,
        );
        assert!(after_expiry.is_empty());

        // 3. Bait-and-switch arbiter substitution & backdated state update rejected
        let honest_listing = base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), net, 74);
        let rogue_arbiter_sk = sk(99, net);
        let buyer_offer = SignedBidOrOffer::create_signed(
            &bidder_a,
            &honest_listing,
            BidOrOfferKind::BestOffer,
            10_000_000,
            None,
            now,
            now + 3_600,
        )
        .unwrap();
        let mut bait_and_switch = SignedOfferAcceptance::accept_best_offer(
            &seller_sk,
            &honest_listing,
            &buyer_offer,
            true,
            now + 10,
            now + 1_800,
        )
        .unwrap();
        bait_and_switch.escrow_terms = Some(AdvertisedEscrowTerms {
            arbiter_pubkey: rogue_arbiter_sk.compressed_pubkey(),
            timeout_blocks: 144,
            arbiter_fee_bps: 999,
        });
        bait_and_switch.sign(&seller_sk).unwrap();
        assert!(bait_and_switch
            .to_checkout_payment_link(&seller_sk, &honest_listing, None, now + 15)
            .is_err());

        let mut dir2 = FreebayDirectory::new();
        dir2.ingest_listing(honest_listing.clone(), &wot, now)
            .unwrap();
        let backdated_update = SignedListingStateUpdate::create_signed(
            &seller_sk,
            honest_listing.listing_id,
            1,
            ListingLifecycleState::Delisted,
            honest_listing.created_at_unix - 1,
        )
        .unwrap();
        assert!(dir2.apply_state_update(backdated_update).is_err());
    }

    #[test]
    fn regression_blocking1_auction_bid_expiry_enforces_max_extensions_plus_settlement_grace() {
        let net = Network::Regtest;
        let seller_sk = sk(61, net);
        let dos_bidder_sk = sk(62, net);
        let honest_bidder_a = sk(63, net);
        let honest_bidder_b = sk(64, net);
        let arbiter_sk = sk(65, net);

        let created = 1_800_200_000;
        let initial_end = created + 600;
        let extend_secs = 120u32;

        let mut auction = base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), net, 81);
        auction.created_at_unix = created;
        auction.expires_at_unix = created + 86_400;
        auction.kind = FreebayListingKind::EnglishAuction {
            starting_bid_atomic: 1_000_000,
            reserve_atomic: None,
            buy_it_now_atomic: None,
            min_increment_bps: 100, // 1%
            ends_at_unix: initial_end,
            anti_snipe_window_secs: 60,
            anti_snipe_extend_secs: extend_secs,
            optional_arbiter: Some(sample_arbiter_terms(&arbiter_sk)),
        };
        auction.sign(&seller_sk).unwrap();

        let mut book = AuctionBook::new(auction.clone(), false).unwrap();
        let expected_max_close =
            initial_end + u64::from(MAX_AUCTION_EXTENSIONS) * u64::from(extend_secs);
        let expected_min_expiry = expected_max_close + MIN_AUCTION_SETTLEMENT_GRACE_SECS;
        assert_eq!(book.max_possible_close_unix().unwrap(), expected_max_close);
        assert_eq!(book.min_bid_expires_at_unix().unwrap(), expected_min_expiry);

        // 1. Bid expiring before initial close or 1s short of `max_possible_close + 3600` MUST be rejected!
        for short_expiry in [
            initial_end - 1,
            initial_end + 100,
            expected_max_close,
            expected_min_expiry - 1,
        ] {
            let dos_bid = SignedBidOrOffer::create_signed(
                &dos_bidder_sk,
                &auction,
                BidOrOfferKind::AuctionBid,
                1_000_000,
                None,
                created + 10,
                short_expiry,
            )
            .unwrap();
            assert!(
                book.submit_bid(dos_bid, created + 10).is_err(),
                "short-expiry bid ({short_expiry} < {expected_min_expiry}) must be rejected"
            );
        }

        // 2. Exact boundary `expires_at_unix == expected_min_expiry` succeeds and remains valid
        //    even after ALL 32 anti-snipe extensions are exhausted + 3,599s into post-close grace!
        let mut last_bid = None;
        for step in 0..=MAX_AUCTION_EXTENSIONS {
            let ts = book.effective_ends_at_unix() - 10;
            let bidder = if step % 2 == 0 {
                &honest_bidder_a
            } else {
                &honest_bidder_b
            };
            let amt = book.min_next_bid_atomic().unwrap();
            let bid = SignedBidOrOffer::create_signed(
                bidder,
                &auction,
                BidOrOfferKind::AuctionBid,
                amt,
                None,
                ts,
                expected_min_expiry,
            )
            .unwrap();
            book.submit_bid(bid.clone(), ts).unwrap();
            last_bid = Some(bid);
        }
        assert_eq!(book.effective_ends_at_unix(), expected_max_close);
        let winning_bid = last_bid.unwrap();

        // Settle near the end of the 1-hour grace window (`expected_max_close + 3_500`)
        let settle_at = expected_max_close + MIN_AUCTION_SETTLEMENT_GRACE_SECS - 100;
        let acc = SignedOfferAcceptance::accept_winning_auction_bid(
            &seller_sk,
            &book,
            true,
            settle_at,
            settle_at + 3_600,
        )
        .expect("winning bid remains valid throughout post-close settlement grace window");
        let link = acc
            .to_verified_checkout_payment_link(&seller_sk, &auction, &winning_bid, Some(&book), settle_at + 10)
            .unwrap();
        acc.verify_checkout_payment_link(&link, &auction, &winning_bid, Some(&book), true, settle_at + 10)
            .unwrap();
    }

    #[test]
    fn regression_blocking2_strict_bid_acceptance_and_payment_link_buyer_seller_binding() {
        let net = Network::Mainnet;
        let seller_sk = sk(71, net);
        let buyer_sk = sk(72, net);
        let other_buyer_sk = sk(73, net);
        let arbiter_sk = sk(74, net);
        let rogue_arbiter_sk = sk(75, net);
        let adaptor_sk = sk(76, net);
        let now = 1_800_300_000;

        let mut listing = base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), net, 91);
        listing.created_at_unix = now - 100;
        listing.expires_at_unix = now + 86_400;
        listing.sign(&seller_sk).unwrap();

        let offer = SignedBidOrOffer::create_signed(
            &buyer_sk,
            &listing,
            BidOrOfferKind::BestOffer,
            11_000_000_000,
            None,
            now,
            now + 7_200,
        )
        .unwrap();
        let other_offer = SignedBidOrOffer::create_signed(
            &other_buyer_sk,
            &listing,
            BidOrOfferKind::BestOffer,
            11_000_000_000,
            None,
            now,
            now + 7_200,
        )
        .unwrap();

        let valid_acc = SignedOfferAcceptance::accept_best_offer(
            &seller_sk,
            &listing,
            &offer,
            true,
            now + 20,
            now + 3_600,
        )
        .unwrap();
        valid_acc
            .verify_against_bid_and_listing(&listing, &offer, None)
            .expect("valid 3-way offer acceptance binding");

        // 1. Seller amount inflation in SignedOfferAcceptance MUST fail verification!
        let mut inflated_acc = valid_acc.clone();
        inflated_acc.agreed_amount_atomic = offer.amount_atomic + 1;
        inflated_acc.sign(&seller_sk).unwrap();
        assert!(inflated_acc
            .verify_against_bid_and_listing(&listing, &offer, None)
            .is_err());
        assert!(inflated_acc
            .to_verified_checkout_payment_link(&seller_sk, &listing, &offer, None, now + 30)
            .is_err());

        // 2. Swapped bid_digest / swapped buyer_pubkey / wrong bid_kind / out-of-window accepted_at_unix
        let mut wrong_digest_acc = valid_acc.clone();
        wrong_digest_acc.bid_digest = other_offer.signing_digest();
        wrong_digest_acc.sign(&seller_sk).unwrap();
        assert!(wrong_digest_acc
            .verify_against_bid_and_listing(&listing, &offer, None)
            .is_err());

        let mut wrong_buyer_acc = valid_acc.clone();
        wrong_buyer_acc.buyer_pubkey = other_buyer_sk.compressed_pubkey();
        wrong_buyer_acc.sign(&seller_sk).unwrap();
        assert!(wrong_buyer_acc
            .verify_against_bid_and_listing(&listing, &offer, None)
            .is_err());

        let mut before_bid_acc = valid_acc.clone();
        before_bid_acc.accepted_at_unix = offer.submitted_at_unix - 1;
        before_bid_acc.sign(&seller_sk).unwrap();
        assert!(before_bid_acc
            .verify_against_bid_and_listing(&listing, &offer, None)
            .is_err());

        let mut expired_bid_acc = valid_acc.clone();
        expired_bid_acc.accepted_at_unix = offer.expires_at_unix;
        expired_bid_acc.checkout_expires_at_unix = offer.expires_at_unix + 1_800;
        expired_bid_acc.sign(&seller_sk).unwrap();
        assert!(expired_bid_acc
            .verify_against_bid_and_listing(&listing, &offer, None)
            .is_err());

        // BestOffer accepted at/after listing.expires_at_unix MUST be rejected even if bid hasn't expired
        let long_offer = SignedBidOrOffer::create_signed(
            &buyer_sk,
            &listing,
            BidOrOfferKind::BestOffer,
            11_000_000_000,
            None,
            now,
            listing.expires_at_unix + 3_600,
        )
        .unwrap();
        let mut post_listing_expiry_acc = valid_acc.clone();
        post_listing_expiry_acc.bid_digest = long_offer.signing_digest();
        post_listing_expiry_acc.accepted_at_unix = listing.expires_at_unix;
        post_listing_expiry_acc.checkout_expires_at_unix = listing.expires_at_unix + 1_800;
        post_listing_expiry_acc.sign(&seller_sk).unwrap();
        assert!(post_listing_expiry_acc
            .verify_against_bid_and_listing(&listing, &long_offer, None)
            .is_err());

        // 3. Buyer-side `verify_checkout_payment_link` blocks escrow stripping, arbiter swap,
        //    amount inflation, memo/rail/onion/network/expiry tampering!
        let valid_link = valid_acc
            .to_verified_checkout_payment_link(&seller_sk, &listing, &offer, None, now + 30)
            .unwrap();
        valid_acc
            .verify_checkout_payment_link(&valid_link, &listing, &offer, None, true, now + 30)
            .expect("valid escrowed checkout payment link");

        // 3a. Seller strips escrow in SignedOfferAcceptance + DirectPay link while buyer requires escrow
        let stripped_acc = SignedOfferAcceptance::accept_best_offer(
            &seller_sk,
            &listing,
            &offer,
            false, // seller omitted escrow!
            now + 20,
            now + 3_600,
        )
        .unwrap();
        let stripped_direct_link = stripped_acc
            .to_verified_checkout_payment_link(&seller_sk, &listing, &offer, None, now + 30)
            .unwrap();
        assert!(
            stripped_acc
                .verify_checkout_payment_link(
                    &stripped_direct_link,
                    &listing,
                    &offer,
                    None,
                    true, // buyer requires escrow!
                    now + 30,
                )
                .is_err(),
            "escrow stripping via direct acceptance must fail when require_escrow == true"
        );
        stripped_acc
            .verify_checkout_payment_link(&stripped_direct_link, &listing, &offer, None, false, now + 30)
            .expect("direct checkout link allowed when buyer set require_escrow == false");

        // 3b. Seller signed escrowed acceptance (`valid_acc`), then emits DirectPay link stripping escrow
        let mut downgraded_link = valid_link.clone();
        downgraded_link.kind = CommerceLinkKind::DirectPay;
        downgraded_link.escrow_terms = None;
        downgraded_link.sign(&seller_sk).unwrap();
        assert!(valid_acc
            .verify_checkout_payment_link(&downgraded_link, &listing, &offer, None, false, now + 30)
            .is_err());

        // 3c. Seller substitutes rogue arbiter in CommercePaymentLink
        let mut rogue_link = valid_link.clone();
        rogue_link.escrow_terms = Some(sample_arbiter_terms(&rogue_arbiter_sk));
        rogue_link.sign(&seller_sk).unwrap();
        assert!(valid_acc
            .verify_checkout_payment_link(&rogue_link, &listing, &offer, None, true, now + 30)
            .is_err());

        // 3d. Seller inflates amount, alters rails/onion/memo/expiry/asset/network in CommercePaymentLink
        let mut amt_link = valid_link.clone();
        amt_link.amount_atomic += 1;
        amt_link.sign(&seller_sk).unwrap();
        assert!(valid_acc
            .verify_checkout_payment_link(&amt_link, &listing, &offer, None, true, now + 30)
            .is_err());

        let mut rail_link = valid_link.clone();
        rail_link.accepted_rails = vec!["btc-ln".to_string()];
        rail_link.sign(&seller_sk).unwrap();
        assert!(valid_acc
            .verify_checkout_payment_link(&rail_link, &listing, &offer, None, true, now + 30)
            .is_err());

        let mut onion_link = valid_link.clone();
        onion_link.private_onion = None;
        onion_link.sign(&seller_sk).unwrap();
        assert!(valid_acc
            .verify_checkout_payment_link(&onion_link, &listing, &offer, None, true, now + 30)
            .is_err());

        let mut memo_link = valid_link.clone();
        memo_link.memo_hash = Some([0xee; 32]);
        memo_link.sign(&seller_sk).unwrap();
        assert!(valid_acc
            .verify_checkout_payment_link(&memo_link, &listing, &offer, None, true, now + 30)
            .is_err());

        let mut exp_link = valid_link.clone();
        exp_link.expires_at_unix += 60;
        exp_link.sign(&seller_sk).unwrap();
        assert!(valid_acc
            .verify_checkout_payment_link(&exp_link, &listing, &offer, None, true, now + 30)
            .is_err());

        // 4. Buyer-side `SignedFreebayListing::verify_direct_checkout_link` across fixed-price modes
        let bin_escrow_link = listing
            .to_direct_checkout_link(&seller_sk, 2, true, now, now + 1_800)
            .unwrap();
        listing
            .verify_direct_checkout_link(&bin_escrow_link, 2, true, now + 10)
            .expect("valid BuyItNow qty=2 escrowed direct checkout link");
        // Quantity mismatch (`qty=1` vs `qty=2`) MUST fail!
        assert!(listing
            .verify_direct_checkout_link(&bin_escrow_link, 1, true, now + 10)
            .is_err());

        let bin_direct_link = listing
            .to_direct_checkout_link(&seller_sk, 2, false, now, now + 1_800)
            .unwrap();
        // Escrow-stripping attack on direct checkout when buyer sets `require_escrow = true` MUST fail!
        assert!(listing
            .verify_direct_checkout_link(&bin_direct_link, 2, true, now + 10)
            .is_err());
        listing
            .verify_direct_checkout_link(&bin_direct_link, 2, false, now + 10)
            .expect("valid BuyItNow direct 0%-fee checkout link");

        // Rogue arbiter in direct BuyItNow link MUST fail even when `require_escrow == false`!
        let mut rogue_direct_escrow = bin_escrow_link.clone();
        rogue_direct_escrow.escrow_terms = Some(sample_arbiter_terms(&rogue_arbiter_sk));
        rogue_direct_escrow.sign(&seller_sk).unwrap();
        assert!(listing
            .verify_direct_checkout_link(&rogue_direct_escrow, 2, false, now + 10)
            .is_err());

        // AtomicDigitalDownload direct link verification
        let mut digital = listing.clone();
        digital.listing_id = [0x92; 32];
        digital.kind = FreebayListingKind::AtomicDigitalDownload {
            price_atomic: 4_000_000,
            adaptor_point_t: adaptor_sk.compressed_pubkey(),
            ciphertext_sha256: sha256(b"cipher"),
            plaintext_sha256: sha256(b"plain"),
        };
        digital.sign(&seller_sk).unwrap();
        let dig_link = digital
            .to_direct_checkout_link(&seller_sk, 1, false, now, now + 1_800)
            .unwrap();
        digital
            .verify_direct_checkout_link(&dig_link, 1, false, now + 5)
            .unwrap();
        assert!(digital
            .verify_direct_checkout_link(&dig_link, 1, true, now + 5)
            .is_err());

        // MilestoneCustomService MUST reject escrow-stripping even when `require_escrow == false`!
        let mut service = listing.clone();
        service.listing_id = [0x93; 32];
        service.kind = FreebayListingKind::MilestoneCustomService {
            total_price_atomic: 50_000_000,
            tranche_shares_bps: vec![5_000, 5_000],
            arbiter: sample_arbiter_terms(&arbiter_sk),
        };
        service.sign(&seller_sk).unwrap();
        let svc_link = service
            .to_direct_checkout_link(&seller_sk, 1, true, now, now + 1_800)
            .unwrap();
        service
            .verify_direct_checkout_link(&svc_link, 1, true, now + 5)
            .unwrap();
        let mut stripped_svc_link = svc_link.clone();
        stripped_svc_link.kind = CommerceLinkKind::DirectPay;
        stripped_svc_link.escrow_terms = None;
        stripped_svc_link.sign(&seller_sk).unwrap();
        assert!(service
            .verify_direct_checkout_link(&stripped_svc_link, 1, false, now + 5)
            .is_err());
    }

    #[test]
    fn regression_blocking3_future_timestamp_bid_lockout_and_immortal_listing_ttl_bounds() {
        let net = Network::Regtest;
        let seller_sk = sk(81, net);
        let attacker_sk = sk(82, net);
        let honest_sk = sk(83, net);
        let now = 1_800_400_000;

        // 1. Immortal `u64::MAX` and `> MAX_LISTING_TTL_SECS` (90 days) listings MUST fail validation
        let mut immortal = base_buy_it_now_listing(&seller_sk, None, net, 101);
        immortal.created_at_unix = now;
        immortal.expires_at_unix = u64::MAX;
        assert!(immortal.sign(&seller_sk).is_err());

        immortal.expires_at_unix = now + MAX_LISTING_TTL_SECS + 1;
        assert!(immortal.sign(&seller_sk).is_err());

        immortal.expires_at_unix = now + MAX_LISTING_TTL_SECS;
        immortal
            .sign(&seller_sk)
            .expect("exact 90-day MAX_LISTING_TTL_SECS allowed");

        // Future-dated listing `created_at_unix > now + MAX_CLOCK_SKEW_SECS` rejected on directory ingest
        let wot = WotGraph::new();
        let mut dir = FreebayDirectory::new();
        let mut future_listing = base_buy_it_now_listing(&seller_sk, None, net, 102);
        future_listing.created_at_unix = now + MAX_CLOCK_SKEW_SECS + 1;
        future_listing.expires_at_unix = future_listing.created_at_unix + 3_600;
        future_listing.sign(&seller_sk).unwrap();
        assert!(dir.ingest_listing(future_listing, &wot, now).is_err());

        let mut skew_boundary_listing = base_buy_it_now_listing(&seller_sk, None, net, 103);
        skew_boundary_listing.created_at_unix = now + MAX_CLOCK_SKEW_SECS;
        skew_boundary_listing.expires_at_unix = skew_boundary_listing.created_at_unix + 3_600;
        skew_boundary_listing.sign(&seller_sk).unwrap();
        dir.ingest_listing(skew_boundary_listing, &wot, now)
            .expect("listing within MAX_CLOCK_SKEW_SECS allowed");

        // 2. Auction future-timestamp bid lockout defense (`created = 1_000`, `ends_at = 1_600`)
        let created = 1_000u64;
        let ends_at = 1_600u64;
        let mut auction = base_buy_it_now_listing(&seller_sk, None, net, 104);
        auction.created_at_unix = created;
        auction.expires_at_unix = created + 86_400;
        auction.kind = FreebayListingKind::EnglishAuction {
            starting_bid_atomic: 1_000_000,
            reserve_atomic: None,
            buy_it_now_atomic: None,
            min_increment_bps: 500, // 5%
            ends_at_unix: ends_at,
            anti_snipe_window_secs: 60,
            anti_snipe_extend_secs: 120,
            optional_arbiter: None,
        };
        auction.sign(&seller_sk).unwrap();

        let mut book = AuctionBook::new(auction.clone(), false).unwrap();
        let min_exp = book.min_bid_expires_at_unix().unwrap();

        // 2a. Attacker at `now = 1_010` submits `submitted_at_unix = 1_599` -> REJECTED!
        let lockout_attempt = SignedBidOrOffer::create_signed(
            &attacker_sk,
            &auction,
            BidOrOfferKind::AuctionBid,
            1_000_000,
            None,
            1_599,
            min_exp,
        )
        .unwrap();
        assert!(
            book.submit_bid(lockout_attempt, 1_010).is_err(),
            "future-dated bid submitted_at_unix=1599 at now=1010 must be rejected"
        );

        // 2b. Even if attacker uses maximum allowed +300s clock skew (`submitted_at_unix = 1_310` at `now = 1_010`),
        //     honest bidder with accurate clock `submitted_at_unix = 1_020` at `now = 1_020` is NOT locked out!
        let max_skew_bid = SignedBidOrOffer::create_signed(
            &attacker_sk,
            &auction,
            BidOrOfferKind::AuctionBid,
            1_000_000,
            None,
            1_010 + MAX_CLOCK_SKEW_SECS,
            min_exp,
        )
        .unwrap();
        book.submit_bid(max_skew_bid, 1_010).unwrap();

        let honest_counter = SignedBidOrOffer::create_signed(
            &honest_sk,
            &auction,
            BidOrOfferKind::AuctionBid,
            1_050_000,
            None,
            1_020,
            min_exp,
        )
        .unwrap();
        let honest_out = book
            .submit_bid(honest_counter, 1_020)
            .expect("honest bidder at now=1020 must never be locked out by prior +300s clock skew");
        assert!(!honest_out.extended);

        // 2c. At `now = 1_500` (100s before close, outside 60s anti-snipe window), a +50s skewed
        //     `submitted_at_unix = 1_550` CANNOT prematurely trigger/burn an anti-snipe extension!
        let skew_outside_window = SignedBidOrOffer::create_signed(
            &attacker_sk,
            &auction,
            BidOrOfferKind::AuctionBid,
            1_200_000,
            None,
            1_550,
            min_exp,
        )
        .unwrap();
        let out_no_ext = book.submit_bid(skew_outside_window, 1_500).unwrap();
        assert!(!out_no_ext.extended);
        assert_eq!(out_no_ext.effective_ends_at_unix, ends_at);

        // 2d. At `now = 1_595` (5s before close, inside 60s anti-snipe window), a backdated
        //     `submitted_at_unix = 1_500` CANNOT bypass anti-snipe window extension!
        let backdated_snipe = SignedBidOrOffer::create_signed(
            &honest_sk,
            &auction,
            BidOrOfferKind::AuctionBid,
            1_300_000,
            None,
            1_500,
            min_exp,
        )
        .unwrap();
        let out_ext = book.submit_bid(backdated_snipe, 1_595).unwrap();
        assert!(out_ext.extended);
        assert_eq!(out_ext.effective_ends_at_unix, ends_at + 120);
    }

    #[test]
    fn regression_blocking4_and_hardening_revoked_arbiter_zero_willet_tranche_pruning_and_wot_ranking(
    ) {
        let net = Network::Mainnet;
        let seed_sk = sk(91, net);
        let top_seed_seller_sk = sk(92, net);
        let receipt_farmer_seller_sk = sk(93, net);
        let hop1_peer_sk = sk(94, net);
        let revoked_arbiter_sk = sk(95, net);
        let later_revoked_arbiter_sk = sk(96, net);
        let healthy_arbiter_sk = sk(97, net);
        let cold_seller_sk = sk(98, net);
        let now = 1_800_500_000;

        // 1. Hardening Note #1: 0-willet rounded MilestoneCustomService tranche MUST fail validate_fields/sign
        let mut zero_willet_svc =
            base_buy_it_now_listing(&top_seed_seller_sk, Some(&healthy_arbiter_sk), net, 111);
        zero_willet_svc.kind = FreebayListingKind::MilestoneCustomService {
            total_price_atomic: 5, // 5 willets * 1000 bps / 10000 = 0 atomic units in tranche 0!
            tranche_shares_bps: vec![1_000, 9_000],
            arbiter: sample_arbiter_terms(&healthy_arbiter_sk),
        };
        assert!(
            zero_willet_svc.validate_fields().is_err(),
            "0-willet rounded tranche must fail validate_fields before signing/ingest"
        );
        assert!(zero_willet_svc.sign(&top_seed_seller_sk).is_err());

        // 2. [BLOCKING-4] + Hardening Note #2: Revoked Arbiter rejected on ingest across BuyItNow,
        //    MilestoneCustomService & EnglishAuction; hidden dynamically in search; and pruned on next ingest
        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        wot.add_trusted_seed(top_seed_seller_sk.compressed_pubkey(), 100)
            .unwrap();
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &seed_sk,
                revoked_arbiter_sk.compressed_pubkey(),
                WotRole::Arbiter,
                AttestationKind::Revoke {
                    reason_hash: sha256(b"colluding-escrow-arbiter"),
                },
                now - 500,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();

        let mut dir = FreebayDirectory::new();

        // 2a. BuyItNow advertising revoked_arbiter_sk -> REJECTED even for a seed-trusted seller!
        let bad_bin =
            base_buy_it_now_listing(&top_seed_seller_sk, Some(&revoked_arbiter_sk), net, 112);
        assert_eq!(
            bad_bin.advertised_arbiter(),
            Some(&sample_arbiter_terms(&revoked_arbiter_sk))
        );
        assert!(dir.ingest_listing(bad_bin.clone(), &wot, now).is_err());

        // 2b. MilestoneCustomService advertising revoked_arbiter_sk -> REJECTED!
        let mut bad_svc = bad_bin.clone();
        bad_svc.listing_id = [0xb2; 32];
        bad_svc.kind = FreebayListingKind::MilestoneCustomService {
            total_price_atomic: 10_000_000,
            tranche_shares_bps: vec![5_000, 5_000],
            arbiter: sample_arbiter_terms(&revoked_arbiter_sk),
        };
        bad_svc.sign(&top_seed_seller_sk).unwrap();
        assert!(dir.ingest_listing(bad_svc, &wot, now).is_err());

        // 2c. EnglishAuction advertising revoked_arbiter_sk -> REJECTED!
        let mut bad_auc = bad_bin;
        bad_auc.listing_id = [0xb3; 32];
        bad_auc.kind = FreebayListingKind::EnglishAuction {
            starting_bid_atomic: 1_000_000,
            reserve_atomic: None,
            buy_it_now_atomic: None,
            min_increment_bps: 500,
            ends_at_unix: bad_auc.created_at_unix + 3_600,
            anti_snipe_window_secs: 60,
            anti_snipe_extend_secs: 60,
            optional_arbiter: Some(sample_arbiter_terms(&revoked_arbiter_sk)),
        };
        bad_auc.sign(&top_seed_seller_sk).unwrap();
        assert!(dir.ingest_listing(bad_auc, &wot, now).is_err());

        // 2d. Cold-start seller fills all 3 `MAX_UNVERIFIED_LISTINGS_PER_SELLER` slots using
        //     `later_revoked_arbiter_sk`. Once `later_revoked_arbiter_sk` is revoked in WotRole::Arbiter:
        //     - `search` hides all 3 immediately
        //     - next `ingest_listing` prunes those 3 dead entries at the top of `ingest_listing`
        //       so `cold_seller_sk` is NOT permanently quota-blocked from posting with `healthy_arbiter_sk`!
        let mut old_ids = Vec::new();
        for idx in 1..=3u8 {
            let mut l = base_buy_it_now_listing(
                &cold_seller_sk,
                Some(&later_revoked_arbiter_sk),
                net,
                120 + idx,
            );
            l.created_at_unix = now - 30 + u64::from(idx);
            l.expires_at_unix = now + 86_400;
            l.sign(&cold_seller_sk).unwrap();
            old_ids.push(l.listing_id);
            dir.ingest_listing(l, &wot, now).unwrap();
        }
        assert_eq!(
            dir.search(&FreebaySearchQuery::default(), &wot, now).len(),
            3
        );

        wot.ingest_attestation(
            WotAttestation::create_signed(
                &seed_sk,
                later_revoked_arbiter_sk.compressed_pubkey(),
                WotRole::Arbiter,
                AttestationKind::Revoke {
                    reason_hash: sha256(b"arbiter-key-compromised"),
                },
                now + 5,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();

        // Dynamically excluded from search immediately!
        assert!(dir
            .search(&FreebaySearchQuery::default(), &wot, now + 5)
            .is_empty());

        // Top-of-ingest pruning cleans up the 3 revoked-arbiter listings before quota checks!
        let mut replacement =
            base_buy_it_now_listing(&cold_seller_sk, Some(&healthy_arbiter_sk), net, 129);
        replacement.created_at_unix = now + 5;
        replacement.expires_at_unix = now + 86_400;
        replacement.sign(&cold_seller_sk).unwrap();
        dir.ingest_listing(replacement.clone(), &wot, now + 5)
            .expect("pruning revoked-arbiter listings frees seller quota");
        for old_id in &old_ids {
            assert!(dir.get_listing(old_id).is_none());
        }
        assert_eq!(dir.len(), 1);

        // 3. Hardening Note #3: `eval.score` dominates `happy_wot_receipts` so a single hop-1 peer
        //    signing 100 receipts cannot push a `score = 60` seller above a `score = 100` seed seller!
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &seed_sk,
                hop1_peer_sk.compressed_pubkey(),
                WotRole::Arbiter,
                AttestationKind::Vouch { weight: 100 },
                now - 400,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();
        // Give receipt_farmer_seller_sk a seed vouch of 50 -> with +10 capped peer receipt bonus, score = 60!
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &seed_sk,
                receipt_farmer_seller_sk.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Vouch { weight: 50 },
                now - 400,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();
        for i in 0..100u32 {
            let mut txid = [0x31u8; 32];
            txid[0..4].copy_from_slice(&i.to_be_bytes());
            let comm = private_receipt_commitment(
                &txid,
                31,
                1_000_000,
                ReceiptOutcome::HappyPath,
                &[9u8; 32],
            )
            .unwrap();
            let proof = BlindedTradeProof::create_signed(
                &hop1_peer_sk,
                receipt_farmer_seller_sk.compressed_pubkey(),
                WotRole::Seller,
                comm,
                2,
                ReceiptOutcome::HappyPath,
                now - 200,
            )
            .unwrap();
            wot.ingest_blinded_trade(proof).unwrap();
        }
        let rev_5star = make_blind_anon_review(
            &hop1_peer_sk,
            receipt_farmer_seller_sk.compressed_pubkey(),
            101,
            102,
            b"farmer-5star",
            5,
            now - 100,
        );
        wot.ingest_anonymous_review(rev_5star).unwrap();

        let eval_seed_100 = wot
            .evaluate(top_seed_seller_sk.compressed_pubkey(), WotRole::Seller)
            .unwrap();
        let eval_farmer_60 = wot
            .evaluate(
                receipt_farmer_seller_sk.compressed_pubkey(),
                WotRole::Seller,
            )
            .unwrap();
        assert_eq!(eval_seed_100.score, 100);
        assert_eq!(eval_farmer_60.score, 60);
        assert_eq!(eval_farmer_60.happy_wot_receipts, 100);

        let mut seed_listing =
            base_buy_it_now_listing(&top_seed_seller_sk, Some(&healthy_arbiter_sk), net, 130);
        seed_listing.created_at_unix = now - 100; // older timestamp than farmer!
        seed_listing.expires_at_unix = now + 86_400;
        seed_listing.sign(&top_seed_seller_sk).unwrap();

        let mut farmer_listing = base_buy_it_now_listing(
            &receipt_farmer_seller_sk,
            Some(&healthy_arbiter_sk),
            net,
            131,
        );
        farmer_listing.created_at_unix = now + 5; // newer timestamp + 100 receipts + 5.0 review!
        farmer_listing.expires_at_unix = now + 86_400;
        farmer_listing.sign(&receipt_farmer_seller_sk).unwrap();

        dir.ingest_listing(seed_listing.clone(), &wot, now + 10)
            .unwrap();
        dir.ingest_listing(farmer_listing.clone(), &wot, now + 10)
            .unwrap();

        let ranked_trusted = dir.search(
            &FreebaySearchQuery {
                trusted_network_only: true,
                ..Default::default()
            },
            &wot,
            now + 10,
        );
        assert_eq!(ranked_trusted.len(), 2);
        assert_eq!(
            ranked_trusted[0].listing.listing_id, seed_listing.listing_id,
            "score=100 seed-trusted seller must rank above score=60 seller with 100 single-peer receipts"
        );
        assert_eq!(
            ranked_trusted[1].listing.listing_id,
            farmer_listing.listing_id
        );
        assert!(ranked_trusted[0].ranking_score > ranked_trusted[1].ranking_score);
    }

    #[test]
    fn regression_r2_preclose_postdated_auction_acceptance_bid_ttl_and_qty_cap() {
        let net = Network::Mainnet;
        let seller_sk = sk(91, net);
        let arbiter_sk = sk(92, net);
        let bidder_sk = sk(93, net);
        let now = 1_800_200_000;

        // 1. Out-of-band future-dated listing (> now + MAX_CLOCK_SKEW_SECS) rejected by verify(now) & direct checkout
        let mut future_listing = base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), net, 199);
        future_listing.created_at_unix = now + MAX_CLOCK_SKEW_SECS + 10;
        future_listing.expires_at_unix = future_listing.created_at_unix + 3_600;
        future_listing.sign(&seller_sk).unwrap();
        assert!(future_listing.verify(now).is_err());
        assert!(future_listing
            .to_direct_checkout_link(&seller_sk, 1, false, now, now + 1_800)
            .is_err());

        // 2. Oversized SignedBidOrOffer TTL (> MAX_BID_TTL_SECS) & future submitted_at_unix rejected
        let mut valid_listing = base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), net, 200);
        valid_listing.created_at_unix = now;
        valid_listing.expires_at_unix = now + 86_400;
        valid_listing.sign(&seller_sk).unwrap();
        assert!(SignedBidOrOffer::create_signed(
            &bidder_sk,
            &valid_listing,
            BidOrOfferKind::BestOffer,
            9_000_000,
            None,
            now,
            now + MAX_BID_TTL_SECS + 1,
        )
        .is_err());
        let future_bid = SignedBidOrOffer::create_signed(
            &bidder_sk,
            &valid_listing,
            BidOrOfferKind::BestOffer,
            9_000_000,
            None,
            now + MAX_CLOCK_SKEW_SECS + 5,
            now + MAX_CLOCK_SKEW_SECS + 3_600,
        )
        .unwrap();
        assert!(future_bid.verify_at(now).is_err());

        // 3. Pre-close post-dated EnglishAuction acceptance MUST fail before ends_at_unix!
        let ends_at = now + 3_600;
        let mut auc_listing = base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), net, 201);
        auc_listing.created_at_unix = now;
        auc_listing.expires_at_unix = now + 86_400;
        auc_listing.kind = FreebayListingKind::EnglishAuction {
            starting_bid_atomic: 10_000_000,
            reserve_atomic: Some(10_000_000),
            buy_it_now_atomic: None,
            min_increment_bps: 500,
            ends_at_unix: ends_at,
            anti_snipe_window_secs: 60,
            anti_snipe_extend_secs: 60,
            optional_arbiter: None,
        };
        auc_listing.sign(&seller_sk).unwrap();
        let mut auc_book = AuctionBook::new(auc_listing.clone(), false).unwrap();
        let min_exp = auc_book.min_bid_expires_at_unix().unwrap();
        let early_bid = SignedBidOrOffer::create_signed(
            &bidder_sk,
            &auc_listing,
            BidOrOfferKind::AuctionBid,
            12_000_000,
            None,
            now + 10,
            min_exp + 600,
        )
        .unwrap();
        auc_book.submit_bid(early_bid.clone(), now + 10).unwrap();

        let mut postdated_acc = SignedOfferAcceptance {
            listing_id: auc_listing.listing_id,
            bid_digest: early_bid.signing_digest(),
            bid_kind: BidOrOfferKind::AuctionBid,
            seller_pubkey: seller_sk.compressed_pubkey(),
            buyer_pubkey: bidder_sk.compressed_pubkey(),
            agreed_amount_atomic: early_bid.amount_atomic,
            settle_asset: auc_listing.settle_asset.clone(),
            property_id: auc_listing.property_id,
            escrow_terms: None,
            accepted_at_unix: ends_at, // post-dated 1 hour into the future!
            checkout_expires_at_unix: ends_at + 3_600,
            signature: Vec::new(),
        };
        postdated_acc.sign(&seller_sk).unwrap();
        // Omitting AuctionBook on EnglishAuction MUST fail closed!
        assert!(postdated_acc.verify_against_listing(&auc_listing, None).is_err());
        assert!(postdated_acc.verify_against_bid_and_listing(&auc_listing, &early_bid, None).is_err());
        assert!(postdated_acc.to_checkout_payment_link(&seller_sk, &auc_listing, None, ends_at).is_err());
        // While auction is still open (`now + 20 < ends_at`), verify_at & checkout link generation/verification MUST fail!
        assert!(postdated_acc.verify_at(now + 20).is_err());
        assert!(postdated_acc
            .to_checkout_payment_link(&seller_sk, &auc_listing, Some(&auc_book), now + 20)
            .is_err());
        // Even within 300s clock skew of ends_at (`ends_at - 100`), authoritative `now < effective_ends_at` blocks pre-close checkout!
        assert!(postdated_acc
            .to_checkout_payment_link(&seller_sk, &auc_listing, Some(&auc_book), ends_at - 100)
            .is_err());
        // Once auction actually closes (`ends_at == effective_ends_at_unix`), checkout link succeeds and verifies!
        let valid_link = postdated_acc
            .to_verified_checkout_payment_link(&seller_sk, &auc_listing, &early_bid, Some(&auc_book), ends_at)
            .unwrap();
        assert!(postdated_acc
            .verify_checkout_payment_link(&valid_link, &auc_listing, &early_bid, Some(&auc_book), false, ends_at - 10)
            .is_err());
        assert!(postdated_acc
            .verify_checkout_payment_link(&valid_link, &auc_listing, &early_bid, None, false, ends_at)
            .is_err());
        postdated_acc
            .verify_checkout_payment_link(&valid_link, &auc_listing, &early_bid, Some(&auc_book), false, ends_at)
            .unwrap();

        // 3b. Muse QA regression: after an anti-snipe extension (`effective_ends_at_unix > ends_at`),
        //     a seller-handcrafted acceptance at the original `ends_at` MUST be rejected at ALL three
        //     downstream sites (`verify_against_listing`, `to_checkout_payment_link`, `verify_checkout_payment_link`)!
        let snipe_bidder_sk = sk(205, net);
        let snipe_bid = SignedBidOrOffer::create_signed(
            &snipe_bidder_sk,
            &auc_listing,
            BidOrOfferKind::AuctionBid,
            13_000_000,
            None,
            ends_at - 15,
            min_exp + 600,
        )
        .unwrap();
        let snipe_out = auc_book
            .submit_bid(snipe_bid.clone(), ends_at - 15)
            .unwrap();
        assert!(snipe_out.extended);
        assert_eq!(snipe_out.effective_ends_at_unix, ends_at + 60);

        let mut premature_snipe_acc = SignedOfferAcceptance {
            listing_id: auc_listing.listing_id,
            bid_digest: snipe_bid.signing_digest(),
            bid_kind: BidOrOfferKind::AuctionBid,
            seller_pubkey: seller_sk.compressed_pubkey(),
            buyer_pubkey: snipe_bidder_sk.compressed_pubkey(),
            agreed_amount_atomic: snipe_bid.amount_atomic,
            settle_asset: auc_listing.settle_asset.clone(),
            property_id: auc_listing.property_id,
            escrow_terms: None,
            accepted_at_unix: ends_at, // original close, BEFORE extended close (`ends_at + 60`)!
            checkout_expires_at_unix: ends_at + 3_600,
            signature: Vec::new(),
        };
        premature_snipe_acc.sign(&seller_sk).unwrap();
        assert!(premature_snipe_acc
            .verify_against_listing(&auc_listing, Some(&auc_book))
            .is_err());
        assert!(premature_snipe_acc
            .verify_against_bid_and_listing(&auc_listing, &snipe_bid, Some(&auc_book))
            .is_err());
        assert!(premature_snipe_acc
            .to_checkout_payment_link(&seller_sk, &auc_listing, Some(&auc_book), ends_at)
            .is_err());
        assert!(premature_snipe_acc
            .to_verified_checkout_payment_link(&seller_sk, &auc_listing, &snipe_bid, Some(&auc_book), ends_at)
            .is_err());
        // Even if seller forged a raw CommercePaymentLink manually, buyer verify_checkout_payment_link rejects!
        let mut forged_premature_link = valid_link.clone();
        forged_premature_link.amount_atomic = u128::from(snipe_bid.amount_atomic);
        forged_premature_link.memo_hash = Some(premature_snipe_acc.checkout_memo_hash());
        forged_premature_link.sign(&seller_sk).unwrap();
        assert!(premature_snipe_acc
            .verify_checkout_payment_link(&forged_premature_link, &auc_listing, &snipe_bid, Some(&auc_book), false, ends_at)
            .is_err());
        // And after the extended close (`ends_at + 60`), genuine acceptance + checkout succeeds!
        let genuine_post_ext_acc = SignedOfferAcceptance::accept_winning_auction_bid(
            &seller_sk,
            &auc_book,
            false,
            ends_at + 60,
            ends_at + 3_660,
        )
        .unwrap();
        let genuine_link = genuine_post_ext_acc
            .to_verified_checkout_payment_link(&seller_sk, &auc_listing, &snipe_bid, Some(&auc_book), ends_at + 60)
            .unwrap();
        assert!(genuine_post_ext_acc
            .verify_checkout_payment_link(&genuine_link, &auc_listing, &snipe_bid, Some(&auc_book), false, ends_at + 59)
            .is_err());
        genuine_post_ext_acc
            .verify_checkout_payment_link(&genuine_link, &auc_listing, &snipe_bid, Some(&auc_book), false, ends_at + 60)
            .unwrap();

        // 4. apply_state_update rejects remaining_qty > listing.initial_quantity()
        let wot = WotGraph::new();
        let mut dir = FreebayDirectory::new();
        dir.ingest_listing(valid_listing.clone(), &wot, now).unwrap();
        let inflated_qty_update = SignedListingStateUpdate::create_signed(
            &seller_sk,
            valid_listing.listing_id,
            1,
            ListingLifecycleState::Active {
                remaining_qty: valid_listing.initial_quantity() + 1,
            },
            now + 5,
        )
        .unwrap();
        assert!(dir.apply_state_update(inflated_qty_update).is_err());
    }

    #[test]
    fn property_vault_binding_injective_signing_search_flag_and_adversarial_rejections() {
        use mastercoin_wire::ductor_anchor::{DUCTOR_BATCH_PROFILE_V1, MAX_DUCTOR_WITNESS_WINDOW};

        let net = Network::Mainnet;
        let seller_sk = sk(91, net);
        let other_sk = sk(92, net);
        let arbiter_sk = sk(93, net);
        let adaptor_sk = sk(94, net);
        let now = 1_800_000_500;

        let make_anchor_bytes = |epoch_seq: u64, entry_count: u32, root: [u8; 32], profile: &str| {
            let anchor = DuctorL1Anchor {
                epoch_seq,
                entry_count,
                merkle_root: root,
                profile_digest: ductor_profile_digest(profile),
            };
            let vec = anchor.encode().expect("encode valid DCAN anchor");
            let mut arr = [0u8; 65];
            arr.copy_from_slice(&vec);
            arr
        };

        let anchor_freebay = make_anchor_bytes(
            3,
            5,
            sha256(b"freebay-vault-root-1"),
            crate::freebay_mirror::FREEBAY_DCAN_PROFILE,
        );
        let anchor_record_contract = make_anchor_bytes(
            7,
            12,
            sha256(b"record-contract-root-1"),
            RECORD_CONTRACT_DCAN_PROFILE,
        );

        let pv_freebay = FreebayPropertyVaultBinding::new(
            "VAULT-MAINNET-DEED-001".to_string(),
            anchor_freebay,
            Some([0x5c; 32]),
        )
        .expect("valid Freebay provenance PropertyVault binding");
        assert_eq!(pv_freebay.anchor_hex().len(), 130);
        assert_eq!(pv_freebay.decode_anchor().unwrap().epoch_seq, 3);

        let pv_record = FreebayPropertyVaultBinding::new(
            "VAULT-RECORD-CONTRACT-77".to_string(),
            anchor_record_contract,
            None,
        )
        .expect("valid RecordContract PropertyVault binding");
        assert_eq!(pv_record.decode_anchor().unwrap().epoch_seq, 7);

        // 1. Happy path across BuyItNow, MilestoneCustomService, and EnglishAuction + search flag
        let base_listing = base_buy_it_now_listing(&seller_sk, Some(&arbiter_sk), net, 91);
        let digest_none = base_listing.signing_digest();

        let mut bin_with_pv = base_listing.clone();
        bin_with_pv
            .set_property_vault(&seller_sk, Some(pv_freebay.clone()))
            .expect("set_property_vault on BuyItNow");
        bin_with_pv.verify(now).expect("verify BuyItNow with PropertyVault");
        let digest_with_txid = bin_with_pv.signing_digest();
        assert_ne!(digest_none, digest_with_txid);

        let mut bin_no_txid = base_listing.clone();
        bin_no_txid
            .set_property_vault(
                &seller_sk,
                Some(
                    FreebayPropertyVaultBinding::new(
                        "VAULT-MAINNET-DEED-001".to_string(),
                        anchor_freebay,
                        None,
                    )
                    .unwrap(),
                ),
            )
            .unwrap();
        assert_ne!(digest_with_txid, bin_no_txid.signing_digest());
        assert_ne!(digest_none, bin_no_txid.signing_digest());

        let mut milestone_pv = base_listing.clone();
        milestone_pv.listing_id = [0x92; 32];
        milestone_pv.kind = FreebayListingKind::MilestoneCustomService {
            total_price_atomic: 90_000_000,
            tranche_shares_bps: vec![4_000, 6_000],
            arbiter: sample_arbiter_terms(&arbiter_sk),
        };
        milestone_pv
            .set_property_vault(&seller_sk, Some(pv_record.clone()))
            .expect("set_property_vault on MilestoneCustomService");
        milestone_pv.verify(now).unwrap();

        let mut auction_pv = base_listing.clone();
        auction_pv.listing_id = [0x93; 32];
        auction_pv.kind = FreebayListingKind::EnglishAuction {
            starting_bid_atomic: 25_000_000,
            reserve_atomic: Some(50_000_000),
            buy_it_now_atomic: None,
            min_increment_bps: 500,
            ends_at_unix: auction_pv.created_at_unix + 7_200,
            anti_snipe_window_secs: 120,
            anti_snipe_extend_secs: 120,
            optional_arbiter: Some(sample_arbiter_terms(&arbiter_sk)),
        };
        auction_pv
            .set_property_vault(&seller_sk, Some(pv_freebay.clone()))
            .expect("set_property_vault on EnglishAuction");
        auction_pv.verify(now).unwrap();

        let wot = WotGraph::new();
        let mut dir = FreebayDirectory::new();
        dir.ingest_listing(base_listing.clone(), &wot, now).unwrap();
        let mut bin_with_pv_distinct = bin_with_pv.clone();
        bin_with_pv_distinct.listing_id = [0x94; 32];
        bin_with_pv_distinct.sign(&seller_sk).unwrap();
        dir.ingest_listing(bin_with_pv_distinct.clone(), &wot, now)
            .unwrap();
        assert_eq!(
            dir.dcan_ledger[&bin_with_pv_distinct.listing_id].established_vault_id,
            Some("VAULT-MAINNET-DEED-001".to_string())
        );

        let hits = dir.search(&FreebaySearchQuery::default(), &wot, now);
        assert_eq!(hits.len(), 2);
        let hit_plain = hits
            .iter()
            .find(|h| h.listing.listing_id == base_listing.listing_id)
            .unwrap();
        let hit_pv = hits
            .iter()
            .find(|h| h.listing.listing_id == bin_with_pv_distinct.listing_id)
            .unwrap();
        assert!(!hit_plain.has_property_vault);
        assert!(hit_pv.has_property_vault);

        // 2. Adversarial: tampering with asset_vault_id, dcan_anchor_bytes, or l1_anchor_txid breaks ECDSA signature
        let mut tampered_vid = bin_with_pv.clone();
        tampered_vid
            .property_vault
            .as_mut()
            .unwrap()
            .asset_vault_id = "VAULT-MAINNET-DEED-002".to_string();
        assert!(tampered_vid.verify_signature_only().is_err());

        let mut tampered_anchor = bin_with_pv.clone();
        tampered_anchor.property_vault.as_mut().unwrap().dcan_anchor_bytes[20] ^= 0x01;
        assert!(tampered_anchor.verify_signature_only().is_err());

        let mut tampered_txid = bin_with_pv.clone();
        tampered_txid.property_vault.as_mut().unwrap().l1_anchor_txid = Some([0x99; 32]);
        assert!(tampered_txid.verify_signature_only().is_err());

        let mut stripped_pv = bin_with_pv.clone();
        stripped_pv.property_vault = None;
        assert!(stripped_pv.verify_signature_only().is_err());

        // Wrong secret key rejected on set_property_vault without mutating listing
        assert!(bin_with_pv.set_property_vault(&other_sk, None).is_err());
        assert_eq!(bin_with_pv.property_vault, Some(pv_freebay.clone()));
        bin_with_pv.verify(now).unwrap();

        // 3. Adversarial: AtomicDigitalDownload MUST reject property_vault (and roll back set_property_vault)
        let mut digital = base_listing.clone();
        digital.listing_id = [0x95; 32];
        digital.kind = FreebayListingKind::AtomicDigitalDownload {
            price_atomic: 5_000_000,
            adaptor_point_t: adaptor_sk.compressed_pubkey(),
            ciphertext_sha256: sha256(b"ct"),
            plaintext_sha256: sha256(b"pt"),
        };
        digital.sign(&seller_sk).unwrap();
        assert!(digital
            .set_property_vault(&seller_sk, Some(pv_freebay.clone()))
            .is_err());
        assert!(digital.property_vault.is_none());
        digital.verify(now).expect("failed set_property_vault must preserve valid digital listing");

        let mut forced_digital = digital.clone();
        forced_digital.property_vault = Some(pv_freebay);
        assert!(forced_digital.validate_fields().is_err());
        assert!(forced_digital.sign(&seller_sk).is_err());

        // 4. Adversarial: malformed DCAN magic, version, epoch_seq=0, entry_count out of bounds,
        //    zero merkle_root, wrong profile_digest, zero l1_anchor_txid, and invalid asset_vault_id
        let mut bad_magic = anchor_freebay;
        bad_magic[0] = b'X';
        assert!(FreebayPropertyVaultBinding::new("VAULT-1".into(), bad_magic, None).is_err());

        let mut bad_ver = anchor_freebay;
        bad_ver[4] = 2;
        assert!(FreebayPropertyVaultBinding::new("VAULT-1".into(), bad_ver, None).is_err());

        let mut zero_epoch = anchor_freebay;
        zero_epoch[5..13].copy_from_slice(&0u64.to_be_bytes());
        assert!(FreebayPropertyVaultBinding::new("VAULT-1".into(), zero_epoch, None).is_err());

        let mut over_count = anchor_freebay;
        over_count[13..17]
            .copy_from_slice(&((MAX_DUCTOR_WITNESS_WINDOW as u32) + 1).to_be_bytes());
        assert!(FreebayPropertyVaultBinding::new("VAULT-1".into(), over_count, None).is_err());

        let mut zero_root = anchor_freebay;
        zero_root[17..49].copy_from_slice(&[0u8; 32]);
        assert!(FreebayPropertyVaultBinding::new("VAULT-1".into(), zero_root, None).is_err());

        let wrong_profile = make_anchor_bytes(
            1,
            1,
            sha256(b"wrong-profile-root"),
            DUCTOR_BATCH_PROFILE_V1,
        );
        assert!(FreebayPropertyVaultBinding::new("VAULT-1".into(), wrong_profile, None).is_err());

        assert!(FreebayPropertyVaultBinding::new(
            "VAULT-1".into(),
            anchor_freebay,
            Some([0u8; 32])
        )
        .is_err());

        assert!(FreebayPropertyVaultBinding::new("   ".into(), anchor_freebay, None).is_err());
        assert!(
            FreebayPropertyVaultBinding::new("VAULT\nINJECT".into(), anchor_freebay, None).is_err()
        );
        assert!(FreebayPropertyVaultBinding::new(
            "V".repeat(crate::freebay_mirror::MAX_ASSET_VAULT_ID_LEN + 1),
            anchor_freebay,
            None
        )
        .is_err());
    }
}
