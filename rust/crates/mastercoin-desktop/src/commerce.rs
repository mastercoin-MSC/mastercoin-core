//! Trust-Adaptive 1-Tap Checkout, Zero-Gas Pay-in-Anything Router, Portable Storefront &
//! Retaliation-Proof Blind-Review Filter, Order Hub (E2EE Chat + Selective-Disclosure Receipts),
//! Instant Merchant POS Mode + Auto-Splits, and Optional 45-Min "Oops" Undo Window.
//!
//! Zero external `crates.io` dependencies (`std` + workspace crates only) and zero L1 consensus
//! changes (`COMMERCE-PRIMITIVES.md` §1–§2).

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_escrow::commerce_link::{
    AdvertisedEscrowTerms, CommerceLinkKind, CommercePaymentLink, QrCode,
};
use mastercoin_escrow::privacy::{
    decrypt_commerce_memo, encrypt_commerce_memo, fill_os_random, random_envelope_nonce,
    PrivateCommerceEnvelope, MAX_COMMERCE_MEMO_BYTES,
};
use mastercoin_escrow::receipt_merkle::{
    sign_and_export_selective_receipt_proof, verify_offline_receipt_proof, OrderedTrustManifest,
    SelectiveReceiptProof, SettlementJournal, SignedWitnessCheckpoint, WitnessKeyGeneration,
};
use mastercoin_escrow::reputation::{
    DirectTradeReceipt, ReceiptOutcome, TradeReceipt, TradeSettlementMode,
};
use mastercoin_escrow::wot::{
    AnonymousReview, AttestationKind, TrustVerdict, WotGraph, WotRole,
};
use mastercoin_escrow::wot_store::{
    ingest_bundle_or_artifact_json, IngestReport, MAX_BUNDLE_BYTES,
};
use mastercoin_swap::easy_exchange::{
    plan_easy_exchange, EasyExchangeRequest, ExchangePreset, DEFAULT_MAX_PRIVACY_OVERHEAD_BPS,
};
use mastercoin_swap::pay_intent::{NetworkClass, PaymentRail};
use mastercoin_tx::crypto::{
    validate_compressed_pubkey, verify_bip340_schnorr, verify_ecdsa_der, SecretKey,
};
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

use crate::ux::{encode_b64_standard, escape_json};

/// Maximum Omni Layer token amount (`i64::MAX as u64`, 8-byte signed integer consensus cap).
pub const MAX_INT_8_BYTES: u64 = i64::MAX as u64;
/// Maximum Bitcoin supply in satoshis (`21,000,000 * 10^8`).
pub const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;
/// 8-decimal atomic unit scale (`10^8`).
pub const ATOMIC_SCALE_8: u64 = 100_000_000;

/// Thread-safe Order Hub capacity bounds.
pub const MAX_ORDERS: usize = 512;
pub const MAX_CHAT_MESSAGES_PER_ORDER: usize = 128;
pub const MAX_UNDO_HOLDS: usize = 256;

/// Reversible "Oops" Undo window bounds (`60s` to `24h`; default `45 min = 2700s`).
pub const MIN_UNDO_WINDOW_SECS: u64 = 60;
pub const MAX_UNDO_WINDOW_SECS: u64 = 86_400;
pub const DEFAULT_OOPS_UNDO_WINDOW_SECS: u64 = 2_700;

/// Checkout recommendation defaults.
pub const DEFAULT_DIRECT_PAY_LIMIT_ATOMIC: u128 = 50_000_000_000; // 500.00000000 units
pub const BUYER_PROTECTION_FEE_BPS: u16 = 50; // +0.50%
pub const BUYER_PROTECTION_AUTO_REFUND_BLOCKS: u32 = 1_008; // ~7 days at 10 min/block

/// Zero-gas & cross-asset swap bounds.
pub const MAX_SLIPPAGE_BPS_CAP: u16 = 1_000; // 10.00% hard ceiling
pub const DEFAULT_MAX_SLIPPAGE_BPS: u16 = 50; // 0.50% default
pub const MIN_SELF_FUNDED_L1_GAS_SATS: u64 = 2_000;
pub const SPONSORED_L1_ESTIMATED_SATS: u64 = 1_883;
pub const SELF_FUNDED_L1_ESTIMATED_SATS: u64 = 1_970;

/// POS & Storefront bounds.
pub const MAX_POS_SPLIT_RULES: usize = 16;
pub const MAX_STOREFRONT_CATALOG_ITEMS: usize = 128;
pub const MAX_ORDER_ID_BYTES: usize = 64;
pub const MAX_LABEL_BYTES: usize = 120;
pub const MAX_CLAIM_REASON_BYTES: usize = 512;
const MAX_JSON_DEPTH: usize = 16;

/// Null-terminated cryptographic domain tags (injective preimage separation).
const STOREFRONT_PASSPORT_DOMAIN: &[u8] = b"Mastercoin:StorefrontPassport:v1\0";
const POS_INVOICE_MEMO_DOMAIN: &[u8] = b"Mastercoin:PosInvoiceMemo:v1\0";
const ORDER_RECEIPT_ID_DOMAIN: &[u8] = b"Mastercoin:OrderReceiptId:v1\0";
const ORDER_POLICY_DOMAIN: &[u8] = b"Mastercoin:CommerceOrderPolicy:v1\0";
const ORDER_MEMO_COMMIT_DOMAIN: &[u8] = b"Mastercoin:CommerceOrderMemo:v1\0";
const L1_BADGE_DOMAIN: &[u8] = b"MCBG-L1-V1\x00";

/// Mainnet and testnet/regtest Exodus marker HASH160s (`src/omnicore/omnicore.cpp:980`).
/// `omnicored` skips `ExodusAddress` during Class C reference identification!
const EXODUS_MAINNET_PKH: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];
const EXODUS_TESTNET_PKH: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];

fn zeroize_slice(buf: &mut [u8]) {
    for b in buf {
        // SAFETY: `b` is a valid aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_750_000_000)
        .max(1)
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn has_non_ws_control_chars(s: &str) -> bool {
    s.bytes()
        .any(|b| !matches!(b, b'\t' | b'\n' | b'\r') && (b < 0x20 || b == 0x7f))
}

fn valid_ascii_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn parse_network_name(s: &str) -> Result<Network, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "main" | "mainnet" => Ok(Network::Mainnet),
        "test" | "testnet" | "signet" => Ok(Network::Testnet),
        "regtest" => Ok(Network::Regtest),
        other => Err(format!(
            "unsupported network '{}' (expected mainnet, signet/testnet, or regtest)",
            other
        )),
    }
}

fn canonical_network_slug(net: Network) -> &'static str {
    match net {
        Network::Mainnet => "mainnet",
        Network::Testnet => "signet",
        Network::Regtest => "regtest",
    }
}

fn decode_pubkey_33(hex_str: &str, field_name: &str) -> Result<[u8; 33], String> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 66 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{} must be a 66-hex compressed secp256k1 public key",
            field_name
        ));
    }
    let bytes = hex::decode(trimmed).map_err(|e| format!("invalid {}: {}", field_name, e))?;
    let pk: [u8; 33] = bytes
        .try_into()
        .map_err(|_| format!("{} must be 33 bytes", field_name))?;
    validate_compressed_pubkey(&pk).map_err(|e| format!("invalid {}: {}", field_name, e))?;
    Ok(pk)
}

fn decode_hash_32(hex_str: &str, field_name: &str) -> Result<[u8; 32], String> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{} must be 64 hex characters", field_name));
    }
    let bytes = hex::decode(trimmed).map_err(|e| format!("invalid {}: {}", field_name, e))?;
    bytes
        .try_into()
        .map_err(|_| format!("{} must be 32 bytes", field_name))
}

fn decode_sig_64(hex_str: &str, field_name: &str) -> Result<[u8; 64], String> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 128 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{} must be 128 hex characters", field_name));
    }
    let bytes = hex::decode(trimmed).map_err(|e| format!("invalid {}: {}", field_name, e))?;
    bytes
        .try_into()
        .map_err(|_| format!("{} must be 64 bytes", field_name))
}

fn validate_xonly_pubkey(pk: &[u8; 32], field_name: &str) -> Result<(), String> {
    if pk.iter().all(|&b| b == 0) {
        return Err(format!("{} must be non-zero", field_name));
    }
    let mut compressed = [0u8; 33];
    compressed[0] = 0x02;
    compressed[1..33].copy_from_slice(pk);
    validate_compressed_pubkey(&compressed)
        .map_err(|e| format!("invalid {} x-only pubkey: {}", field_name, e))
}

fn decode_secret_key(hex_str: &str, network: Network, field_name: &str) -> Result<SecretKey, String> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{} must be a 64-hex secret key", field_name));
    }
    let mut vec_bytes =
        hex::decode(trimmed).map_err(|_| format!("invalid hex in {}", field_name))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&vec_bytes);
    zeroize_slice(&mut vec_bytes);
    let res = SecretKey::from_bytes(arr, network)
        .map_err(|_| format!("{} is not a valid non-zero secp256k1 scalar", field_name));
    zeroize_slice(&mut arr);
    res
}

fn mul_div_ceil_u128(a: u128, b: u128, denom: u128) -> Result<u128, String> {
    if denom == 0 {
        return Err("division by zero in integer conversion".to_string());
    }
    if a == 0 || b == 0 {
        return Ok(0);
    }
    let prod = a
        .checked_mul(b)
        .ok_or_else(|| "integer overflow in atomic conversion".to_string())?;
    let q = prod / denom;
    let r = prod % denom;
    q.checked_add(u128::from(r != 0))
        .ok_or_else(|| "integer overflow rounding atomic conversion".to_string())
}

fn compute_bps_ceil_u128(amount: u128, bps: u16) -> Result<u128, String> {
    mul_div_ceil_u128(amount, bps as u128, 10_000)
}

/// Write a `u32` big-endian length prefix followed by `bytes` for injective preimages.
fn push_len_prefixed_u32(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

// ===========================================================================
// A. Trust-Adaptive 1-Tap Checkout Evaluator (`evaluate_checkout_trust`)
// ===========================================================================

/// Opt-in `MSC` (`#1`) holder badge tier labels (`mastercoin-badge` compatible).
///
/// Purely an opt-in reputational signal; never overrides a `Revoked` WoT verdict or
/// forces any protocol toll (`COMMERCE-PRIMITIVES.md` §1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SellerBadgeTier {
    Spark,
    Holder,
    Steward,
    Veteran,
    Patron,
    Whale,
}

impl SellerBadgeTier {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "spark" | "0.01msc" => Ok(Self::Spark),
            "holder" | "1msc" => Ok(Self::Holder),
            "steward" | "10msc" => Ok(Self::Steward),
            "veteran" | "og" => Ok(Self::Veteran),
            "patron" | "100msc" => Ok(Self::Patron),
            "whale" | "1000msc" => Ok(Self::Whale),
            other => Err(format!(
                "unsupported badge_tier '{}' (expected Holder, Veteran, Whale, Spark, Steward, or Patron)",
                other
            )),
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            Self::Spark => "Spark",
            Self::Holder => "Holder",
            Self::Steward => "Steward",
            Self::Veteran => "Veteran",
            Self::Patron => "Patron",
            Self::Whale => "Whale",
        }
    }

    pub fn display_pill(self) -> &'static str {
        match self {
            Self::Spark => "Spark [0.01+ MSC]",
            Self::Holder => "Holder [1+ MSC]",
            Self::Steward => "Steward [10+ MSC]",
            Self::Veteran => "Veteran [Long-Term MSC]",
            Self::Patron => "Patron [100+ MSC]",
            Self::Whale => "Whale [1,000+ MSC]",
        }
    }

    pub fn min_willets(self) -> u64 {
        match self {
            Self::Spark => 1_000_000,
            Self::Holder => ATOMIC_SCALE_8,
            Self::Steward | Self::Veteran => 10 * ATOMIC_SCALE_8,
            Self::Patron => 100 * ATOMIC_SCALE_8,
            Self::Whale => 1_000 * ATOMIC_SCALE_8,
        }
    }
}

/// Optional signed L1 `MCBG-L1-V1\0` BIP-340 Schnorr MSC badge claim verifiable offline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSellerL1Badge {
    pub network_tag: String,
    pub scope_id: String,
    pub epoch: u64,
    pub block_height: u32,
    pub min_age_blocks: u32,
    pub tier: SellerBadgeTier,
    pub handle: String,
    pub holder_pubkey_xonly: [u8; 32],
    pub posting_pubkey_xonly: [u8; 32],
    pub signature: [u8; 64],
}

impl SignedSellerL1Badge {
    /// Canonical `MCBG-L1-V1\0` BIP-340 Schnorr challenge digest.
    pub fn signing_digest(&self) -> Result<[u8; 32], String> {
        if self.network_tag.is_empty()
            || self.network_tag.len() > 16
            || has_control_chars(&self.network_tag)
        {
            return Err("invalid badge network_tag".to_string());
        }
        let _ = parse_network_name(&self.network_tag)?;
        if self.scope_id.is_empty() || self.scope_id.len() > 64 || has_control_chars(&self.scope_id)
        {
            return Err("invalid badge scope_id".to_string());
        }
        if self.handle.len() > 32 || has_control_chars(&self.handle) {
            return Err("invalid badge handle".to_string());
        }
        if self.block_height == 0 {
            return Err("badge block_height must be >= 1".to_string());
        }
        validate_xonly_pubkey(&self.holder_pubkey_xonly, "holder_pubkey_xonly")?;
        validate_xonly_pubkey(&self.posting_pubkey_xonly, "posting_pubkey_xonly")?;

        let mut buf = Vec::with_capacity(192);
        buf.extend_from_slice(L1_BADGE_DOMAIN);
        buf.extend_from_slice(&(self.network_tag.len() as u16).to_be_bytes());
        buf.extend_from_slice(self.network_tag.as_bytes());
        buf.extend_from_slice(&(self.scope_id.len() as u16).to_be_bytes());
        buf.extend_from_slice(self.scope_id.as_bytes());
        buf.extend_from_slice(&self.epoch.to_be_bytes());
        buf.extend_from_slice(&self.block_height.to_be_bytes());
        buf.extend_from_slice(&self.min_age_blocks.to_be_bytes());
        buf.extend_from_slice(&self.tier.min_willets().to_be_bytes());
        buf.extend_from_slice(&(self.handle.len() as u16).to_be_bytes());
        buf.extend_from_slice(self.handle.as_bytes());
        buf.extend_from_slice(&self.posting_pubkey_xonly);
        buf.extend_from_slice(&self.holder_pubkey_xonly);
        Ok(sha256(&buf))
    }

    /// Create and sign an `MCBG-L1-V1\0` BIP-340 Schnorr MSC badge claim.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        holder_sk: &SecretKey,
        network_tag: &str,
        scope_id: &str,
        epoch: u64,
        block_height: u32,
        min_age_blocks: u32,
        tier: SellerBadgeTier,
        handle: &str,
        posting_pubkey_xonly: [u8; 32],
    ) -> Result<Self, String> {
        let holder_pubkey_xonly = holder_sk.xonly_pubkey();
        let mut badge = Self {
            network_tag: network_tag.to_string(),
            scope_id: scope_id.to_string(),
            epoch,
            block_height,
            min_age_blocks,
            tier,
            handle: handle.to_string(),
            holder_pubkey_xonly,
            posting_pubkey_xonly,
            signature: [0u8; 64],
        };
        let digest = badge.signing_digest()?;
        badge.signature = holder_sk.sign_bip340(&digest)?;
        Ok(badge)
    }

    /// Verify the `MCBG-L1-V1\0` BIP-340 Schnorr badge signature, bind it to `expected_network`
    /// and `now_unix > 0`, and ensure `posting_pubkey_xonly` or `holder_pubkey_xonly` matches the
    /// seller's compressed pubkey x-coordinate.
    pub fn verify_for_seller(
        &self,
        seller_pubkey: &[u8; 33],
        expected_network: &str,
        now_unix: u64,
    ) -> Result<SellerBadgeTier, String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0 for badge verification".to_string());
        }
        validate_compressed_pubkey(seller_pubkey)?;
        let digest = self.signing_digest()?;
        let badge_net = parse_network_name(&self.network_tag)?;
        let expected_net = parse_network_name(expected_network)?;
        if badge_net != expected_net {
            return Err(format!(
                "signed badge network '{}' does not match checkout network '{}'",
                self.network_tag, expected_network
            ));
        }
        let seller_x = &seller_pubkey[1..33];
        if self.holder_pubkey_xonly.as_slice() != seller_x
            && self.posting_pubkey_xonly.as_slice() != seller_x
        {
            return Err("badge key does not match seller_pubkey x-coordinate".to_string());
        }
        let ok = verify_bip340_schnorr(&self.holder_pubkey_xonly, &digest, &self.signature)?;
        if !ok {
            return Err("invalid BIP-340 Schnorr signature on L1 MSC badge".to_string());
        }
        Ok(self.tier)
    }

    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"network_tag\":\"{}\",\"scope_id\":\"{}\",\"epoch\":{},",
                "\"block_height\":{},\"min_age_blocks\":{},\"tier\":\"{}\",",
                "\"handle\":\"{}\",\"holder_pubkey_xonly\":\"{}\",",
                "\"posting_pubkey_xonly\":\"{}\",\"signature\":\"{}\"}}"
            ),
            escape_json(&self.network_tag),
            escape_json(&self.scope_id),
            self.epoch,
            self.block_height,
            self.min_age_blocks,
            self.tier.short_name(),
            escape_json(&self.handle),
            hex::encode(&self.holder_pubkey_xonly),
            hex::encode(&self.posting_pubkey_xonly),
            hex::encode(&self.signature),
        )
    }
}

/// Zero-jargon consumer checkout recommendation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckoutRecommendation {
    /// Revoked in user's trust network — blocked by default.
    BlockedRevoked,
    /// Established network vendor within direct-pay cap — 1-tap Pay Direct (0% fee, instant).
    PayDirect,
    /// Unknown / first-time / high-ticket vendor — 1-tap Buyer Protection (+0.5%, 7-day auto-refund).
    BuyerProtection,
}

impl CheckoutRecommendation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BlockedRevoked => "blocked_revoked",
            Self::PayDirect => "pay_direct",
            Self::BuyerProtection => "buyer_protection",
        }
    }
}

/// Consumer-facing Trust Strip produced by [`evaluate_checkout_trust`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckoutTrustStrip {
    pub recommendation: CheckoutRecommendation,
    pub headline: String,
    pub seller_pubkey: [u8; 33],
    pub seller_display_name: Option<String>,
    pub settle_asset: String,
    pub amount_atomic: u128,
    pub network: String,
    pub wot_verdict: TrustVerdict,
    pub wot_score: u8,
    pub network_verifiers: usize,
    pub verified_trades: usize,
    pub disputed_trades: usize,
    pub rejected_unsigned_receipts: usize,
    pub badge_tier: Option<SellerBadgeTier>,
    pub buyer_protection_fee_bps: u16,
    pub buyer_protection_fee_atomic: u128,
    pub auto_refund_blocks: u32,
    pub allow_one_tap_pay: bool,
}

impl CheckoutTrustStrip {
    pub fn to_json(&self) -> String {
        let name_json = match &self.seller_display_name {
            Some(n) => format!("\"{}\"", escape_json(n)),
            None => "null".to_string(),
        };
        let badge_json = match self.badge_tier {
            Some(b) => format!(
                "{{\"tier\":\"{}\",\"label\":\"{}\",\"verified\":true}}",
                b.short_name(),
                escape_json(b.display_pill())
            ),
            None => "null".to_string(),
        };
        format!(
            concat!(
                "{{\"recommendation\":\"{}\",",
                "\"headline\":\"{}\",",
                "\"seller_pubkey\":\"{}\",",
                "\"seller_display_name\":{},",
                "\"settle_asset\":\"{}\",",
                "\"amount_atomic\":\"{}\",",
                "\"network\":\"{}\",",
                "\"wot_verdict\":\"{}\",",
                "\"wot_score\":{},",
                "\"network_verifiers\":{},",
                "\"verified_trades\":{},",
                "\"disputed_trades\":{},",
                "\"rejected_unsigned_receipts\":{},",
                "\"badge\":{},",
                "\"buyer_protection_fee_bps\":{},",
                "\"buyer_protection_fee_atomic\":\"{}\",",
                "\"auto_refund_blocks\":{},",
                "\"allow_one_tap_pay\":{}}}"
            ),
            self.recommendation.as_str(),
            escape_json(&self.headline),
            hex::encode(&self.seller_pubkey),
            name_json,
            escape_json(&self.settle_asset),
            self.amount_atomic,
            escape_json(&self.network),
            self.wot_verdict.as_str(),
            self.wot_score,
            self.network_verifiers,
            self.verified_trades,
            self.disputed_trades,
            self.rejected_unsigned_receipts,
            badge_json,
            self.buyer_protection_fee_bps,
            self.buyer_protection_fee_atomic,
            self.auto_refund_blocks,
            self.allow_one_tap_pay,
        )
    }
}

/// Parse & verify a signed `CommercePaymentLink` (`mastercoin://pay?...` or `mastercoin://escrow?...`)
/// and evaluate the seller against `wot_graph`, dual-signed `TradeReceipt`s (requiring BOTH
/// buyer + seller signatures and `ReceiptOutcome::HappyPath`), and an optional cryptographically
/// verified [`SignedSellerL1Badge`].
pub fn evaluate_checkout_trust(
    uri: &str,
    now_unix: u64,
    wot_graph: &WotGraph,
    direct_receipts: &[TradeReceipt],
    signed_badge: Option<&SignedSellerL1Badge>,
    direct_pay_limit_atomic: u128,
) -> Result<(CommercePaymentLink, CheckoutTrustStrip), String> {
    let link = CommercePaymentLink::parse_and_verify_uri(uri, now_unix)?;
    let badge_tier = match signed_badge {
        Some(badge) => Some(badge.verify_for_seller(&link.seller_pubkey, &link.network, now_unix)?),
        None => None,
    };
    let wot_eval = wot_graph.evaluate(link.seller_pubkey, WotRole::Seller)?;

    // Audit direct receipts:
    // 1. Must match `link.seller_pubkey`.
    // 2. MUST carry BOTH a valid buyer ECDSA signature AND a valid seller ECDSA signature!
    //    Unsigned-buyer or seller-only receipts are strictly rejected and never credited.
    // 3. Deduplicate by `(funding_txid, settlement_txid)` so replaying one receipt cannot farm count.
    let mut seen_trades: HashSet<([u8; 32], [u8; 32])> = HashSet::new();
    let mut dual_signed_happy = 0usize;
    let mut dual_signed_disputed = 0usize;
    let mut rejected_unsigned_receipts = 0usize;

    for r in direct_receipts {
        if r.seller_pubkey != link.seller_pubkey {
            rejected_unsigned_receipts += 1;
            continue;
        }
        match r.verify_signatures() {
            Ok((true, true, _agent_ok)) => {
                if !seen_trades.insert((r.funding_txid, r.settlement_txid)) {
                    // Duplicate replay of an already-counted trade receipt
                    continue;
                }
                if r.outcome == ReceiptOutcome::HappyPath {
                    dual_signed_happy += 1;
                } else {
                    dual_signed_disputed += 1;
                }
            }
            _ => {
                // Missing buyer_sig, missing seller_sig, or invalid signature -> reject!
                rejected_unsigned_receipts += 1;
            }
        }
    }

    let network_verifiers = wot_eval
        .hop1_vouch_count
        .saturating_add(wot_eval.hop2_vouch_count)
        .saturating_add(usize::from(wot_eval.is_trusted_seed));
    let verified_trades = wot_eval
        .happy_wot_receipts
        .saturating_add(dual_signed_happy);
    let disputed_trades = wot_eval
        .disputed_wot_receipts
        .saturating_add(dual_signed_disputed);

    let is_revoked = wot_eval.verdict == TrustVerdict::Revoked
        || wot_eval.revoked_by_seed
        || wot_eval.hop1_revoke_count > 0;

    let (
        recommendation,
        headline,
        buyer_protection_fee_bps,
        buyer_protection_fee_atomic,
        auto_refund_blocks,
        allow_one_tap_pay,
    ) = if is_revoked {
        (
            CheckoutRecommendation::BlockedRevoked,
            "Warning: Revoked in your trust network — payment blocked by default".to_string(),
            0u16,
            0u128,
            0u32,
            false,
        )
    } else if wot_eval.verdict == TrustVerdict::Trusted
        && link.amount_atomic <= direct_pay_limit_atomic
    {
        let base = format!(
            "Verified by {} people in your network · {} verified trades — Pay Direct (0% fee, instant)",
            network_verifiers, verified_trades
        );
        let headline = match badge_tier {
            Some(b) => format!("{} · {}", base, b.display_pill()),
            None => base,
        };
        (
            CheckoutRecommendation::PayDirect,
            headline,
            0u16,
            0u128,
            0u32,
            true,
        )
    } else {
        let fee_atomic = compute_bps_ceil_u128(link.amount_atomic, BUYER_PROTECTION_FEE_BPS)?;
        (
            CheckoutRecommendation::BuyerProtection,
            "Add Buyer Protection (+0.5%, covered up to cap, auto-refunds if unshipped in 7 days)"
                .to_string(),
            BUYER_PROTECTION_FEE_BPS,
            fee_atomic,
            BUYER_PROTECTION_AUTO_REFUND_BLOCKS,
            true,
        )
    };

    let strip = CheckoutTrustStrip {
        recommendation,
        headline,
        seller_pubkey: link.seller_pubkey,
        seller_display_name: wot_eval.card_display_name,
        settle_asset: link.settle_asset.clone(),
        amount_atomic: link.amount_atomic,
        network: link.network.clone(),
        wot_verdict: wot_eval.verdict,
        wot_score: wot_eval.score,
        network_verifiers,
        verified_trades,
        disputed_trades,
        rejected_unsigned_receipts,
        badge_tier,
        buyer_protection_fee_bps,
        buyer_protection_fee_atomic,
        auto_refund_blocks,
        allow_one_tap_pay,
    };

    Ok((link, strip))
}

// ===========================================================================
// B. "Pay in Anything, Zero Gas Friction" Checkout Planner
// ===========================================================================

/// Gas & routing rail selected by [`plan_zero_gas_checkout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GasSponsorRail {
    /// Same-asset payment with `0 BTC` user miner fee (`mastercoin-sponsor` `vin[1]` co-sign).
    CommunitySponsorZeroBtc,
    /// Shielded Hybrid-PQ / STARK Zero-Fee Batcher settlement (`0 vB` L1 gas).
    ZeroFeeBatcherOrShieldedPool,
    /// Cross-asset atomic conversion (`mastercoin-swap` preflight + `mastercoin-sponsor` gas coverage).
    CrossAssetSponsoredSwap,
    /// Direct L1 payment funded by buyer's own native BTC gas UTXOs.
    SelfFundedBtcL1,
}

impl GasSponsorRail {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CommunitySponsorZeroBtc => "community_sponsor_zero_btc",
            Self::ZeroFeeBatcherOrShieldedPool => "zero_fee_batcher_or_shielded_pool",
            Self::CrossAssetSponsoredSwap => "cross_asset_sponsored_swap",
            Self::SelfFundedBtcL1 => "self_funded_btc_l1",
        }
    }
}

/// Buyer wallet inputs for [`plan_zero_gas_checkout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZeroGasCheckoutInput {
    /// Asset buyer wants to pay with (`"sUSDT"`, `"BTC"`, `"MSC"`, `"msc-shielded"`, etc.).
    pub buyer_pay_asset: String,
    /// Buyer's spendable balance in `buyer_pay_asset` atomic units.
    pub buyer_asset_balance_atomic: u128,
    /// Buyer's native Bitcoin L1 gas balance in satoshis (may be `0`!).
    pub buyer_btc_gas_sats: u64,
    /// Optional fixed-point conversion rate (`buyer_pay_asset` atomic units per `10^8`
    /// `link.settle_asset` atomic units; zero floating point!).
    pub swap_rate_pay_per_settle_e8: Option<u128>,
    /// Maximum allowed slippage in basis points (`0..=MAX_SLIPPAGE_BPS_CAP`).
    pub max_slippage_bps: u16,
    /// Optional Buyer Protection fee in basis points (`0` for Pay Direct, `50` for Protected).
    pub protection_fee_bps: u16,
}

/// Zero-gas checkout execution plan ensuring there is never an "insufficient BTC for gas" dead end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZeroGasCheckoutPlan {
    pub rail: GasSponsorRail,
    pub buyer_pay_asset: String,
    pub settle_asset: String,
    pub settle_amount_atomic: u128,
    pub protection_fee_settle_atomic: u128,
    pub total_settle_target_atomic: u128,
    pub required_pay_asset_atomic: u128,
    pub max_pay_with_slippage_atomic: u128,
    pub user_btc_miner_fee_sats: u64,
    pub sponsor_covered_btc_sats: u64,
    pub is_cross_asset: bool,
    pub sponsored_vin1_cosign: bool,
    pub zero_l1_vbytes: bool,
    pub max_slippage_bps: u16,
    pub protocol_fee_bps: u16,
    pub route_summary: String,
}

impl ZeroGasCheckoutPlan {
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"rail\":\"{}\",",
                "\"buyer_pay_asset\":\"{}\",",
                "\"settle_asset\":\"{}\",",
                "\"settle_amount_atomic\":\"{}\",",
                "\"protection_fee_settle_atomic\":\"{}\",",
                "\"total_settle_target_atomic\":\"{}\",",
                "\"required_pay_asset_atomic\":\"{}\",",
                "\"max_pay_with_slippage_atomic\":\"{}\",",
                "\"user_btc_miner_fee_sats\":{},",
                "\"sponsor_covered_btc_sats\":{},",
                "\"is_cross_asset\":{},",
                "\"sponsored_vin1_cosign\":{},",
                "\"zero_l1_vbytes\":{},",
                "\"max_slippage_bps\":{},",
                "\"protocol_fee_bps\":{},",
                "\"route_summary\":\"{}\"}}"
            ),
            self.rail.as_str(),
            escape_json(&self.buyer_pay_asset),
            escape_json(&self.settle_asset),
            self.settle_amount_atomic,
            self.protection_fee_settle_atomic,
            self.total_settle_target_atomic,
            self.required_pay_asset_atomic,
            self.max_pay_with_slippage_atomic,
            self.user_btc_miner_fee_sats,
            self.sponsor_covered_btc_sats,
            self.is_cross_asset,
            self.sponsored_vin1_cosign,
            self.zero_l1_vbytes,
            self.max_slippage_bps,
            self.protocol_fee_bps,
            escape_json(&self.route_summary),
        )
    }
}

fn normalize_asset_key(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

fn source_rail_for_asset(asset: &str) -> PaymentRail {
    match normalize_asset_key(asset).as_str() {
        "msc-shielded" | "shielded" => PaymentRail::MastercoinShieldedPool,
        "btc-ln" | "ln-btc" => PaymentRail::BitcoinLightning,
        "xmr" | "monero" => PaymentRail::Monero,
        "arb-usdc" | "arb-usdt" | "usdc" => PaymentRail::Evm,
        _ => PaymentRail::BitcoinL1,
    }
}

/// Plan a frictionless checkout from `buyer_pay_asset` -> `link.settle_asset`, routing around
/// `0 BTC` gas balances automatically via `CommunitySponsorZeroBtc`, `ZeroFeeBatcherOrShieldedPool`,
/// or `CrossAssetSponsoredSwap`.
pub fn plan_zero_gas_checkout(
    link: &CommercePaymentLink,
    input: &ZeroGasCheckoutInput,
) -> Result<ZeroGasCheckoutPlan, String> {
    link.validate_fields()?;
    if !valid_ascii_token(&input.buyer_pay_asset, 32) {
        return Err("invalid buyer_pay_asset token".to_string());
    }
    if input.buyer_btc_gas_sats > MAX_MONEY_SATS {
        return Err("buyer_btc_gas_sats exceeds MAX_MONEY_SATS".to_string());
    }
    if input.max_slippage_bps > MAX_SLIPPAGE_BPS_CAP {
        return Err(format!(
            "max_slippage_bps {} exceeds {} bps safety cap",
            input.max_slippage_bps, MAX_SLIPPAGE_BPS_CAP
        ));
    }
    if input.protection_fee_bps > 1_000 {
        return Err("protection_fee_bps exceeds 1000 bps cap".to_string());
    }

    let protection_fee_settle_atomic = if input.protection_fee_bps == 0 {
        0
    } else {
        compute_bps_ceil_u128(link.amount_atomic, input.protection_fee_bps)?
    };
    let total_settle_target_atomic = link
        .amount_atomic
        .checked_add(protection_fee_settle_atomic)
        .ok_or_else(|| "total_settle_target_atomic overflow".to_string())?;

    let pay_norm = normalize_asset_key(&input.buyer_pay_asset);
    let settle_norm = normalize_asset_key(&link.settle_asset);
    let link_accepts_shielded = link.accepted_rails.iter().any(|r| {
        let rl = r.to_ascii_lowercase();
        rl == "msc-shielded" || rl == "shielded" || rl == "mastercoin-shielded"
    });

    // 1. Direct Shielded PQ / Zero-Fee Batcher rail (`0 vB` L1 gas, `0 BTC` miner fee)
    if pay_norm == "msc-shielded" && link_accepts_shielded {
        let required_pay = match input.swap_rate_pay_per_settle_e8 {
            Some(rate_e8) => {
                if rate_e8 == 0 {
                    return Err("swap_rate_pay_per_settle_e8 must be > 0".to_string());
                }
                mul_div_ceil_u128(total_settle_target_atomic, rate_e8, ATOMIC_SCALE_8 as u128)?
            }
            None => total_settle_target_atomic,
        };
        if input.buyer_asset_balance_atomic < required_pay {
            return Err(format!(
                "insufficient {} balance: have {}, need {}",
                input.buyer_pay_asset, input.buyer_asset_balance_atomic, required_pay
            ));
        }
        return Ok(ZeroGasCheckoutPlan {
            rail: GasSponsorRail::ZeroFeeBatcherOrShieldedPool,
            buyer_pay_asset: input.buyer_pay_asset.clone(),
            settle_asset: link.settle_asset.clone(),
            settle_amount_atomic: link.amount_atomic,
            protection_fee_settle_atomic,
            total_settle_target_atomic,
            required_pay_asset_atomic: required_pay,
            max_pay_with_slippage_atomic: required_pay,
            user_btc_miner_fee_sats: 0,
            sponsor_covered_btc_sats: 0,
            is_cross_asset: false,
            sponsored_vin1_cosign: false,
            zero_l1_vbytes: true,
            max_slippage_bps: 0,
            protocol_fee_bps: 0,
            route_summary: "Shielded PQ / Zero-Fee Batcher rail (0 vB L1 gas, 0 BTC user fee)"
                .to_string(),
        });
    }

    // 2. Same-asset payment (`buyer_pay_asset == link.settle_asset`)
    if pay_norm == settle_norm {
        let required_pay = total_settle_target_atomic;
        if input.buyer_asset_balance_atomic < required_pay {
            return Err(format!(
                "insufficient {} balance: have {}, need {}",
                input.buyer_pay_asset, input.buyer_asset_balance_atomic, required_pay
            ));
        }
        if input.buyer_btc_gas_sats < MIN_SELF_FUNDED_L1_GAS_SATS {
            return Ok(ZeroGasCheckoutPlan {
                rail: GasSponsorRail::CommunitySponsorZeroBtc,
                buyer_pay_asset: input.buyer_pay_asset.clone(),
                settle_asset: link.settle_asset.clone(),
                settle_amount_atomic: link.amount_atomic,
                protection_fee_settle_atomic,
                total_settle_target_atomic,
                required_pay_asset_atomic: required_pay,
                max_pay_with_slippage_atomic: required_pay,
                user_btc_miner_fee_sats: 0,
                sponsor_covered_btc_sats: SPONSORED_L1_ESTIMATED_SATS,
                is_cross_asset: false,
                sponsored_vin1_cosign: true,
                zero_l1_vbytes: false,
                max_slippage_bps: 0,
                protocol_fee_bps: 0,
                route_summary: format!(
                    "Direct {} payment with 0 BTC user gas (sponsored vin[1] co-sign covers ~{} sats)",
                    link.settle_asset, SPONSORED_L1_ESTIMATED_SATS
                ),
            });
        }
        // If buyer is paying native BTC on self-funded L1, check combined sats if balance == gas pool
        if pay_norm == "btc" {
            let combined_needed = required_pay
                .checked_add(SELF_FUNDED_L1_ESTIMATED_SATS as u128)
                .ok_or_else(|| "BTC total + fee overflow".to_string())?;
            if input.buyer_asset_balance_atomic < combined_needed {
                // Fall back seamlessly to CommunitySponsorZeroBtc instead of stranding the user!
                return Ok(ZeroGasCheckoutPlan {
                    rail: GasSponsorRail::CommunitySponsorZeroBtc,
                    buyer_pay_asset: input.buyer_pay_asset.clone(),
                    settle_asset: link.settle_asset.clone(),
                    settle_amount_atomic: link.amount_atomic,
                    protection_fee_settle_atomic,
                    total_settle_target_atomic,
                    required_pay_asset_atomic: required_pay,
                    max_pay_with_slippage_atomic: required_pay,
                    user_btc_miner_fee_sats: 0,
                    sponsor_covered_btc_sats: SPONSORED_L1_ESTIMATED_SATS,
                    is_cross_asset: false,
                    sponsored_vin1_cosign: true,
                    zero_l1_vbytes: false,
                    max_slippage_bps: 0,
                    protocol_fee_bps: 0,
                    route_summary:
                        "BTC payment with sponsored vin[1] miner fee (0 extra BTC fee required)"
                            .to_string(),
                });
            }
        }
        return Ok(ZeroGasCheckoutPlan {
            rail: GasSponsorRail::SelfFundedBtcL1,
            buyer_pay_asset: input.buyer_pay_asset.clone(),
            settle_asset: link.settle_asset.clone(),
            settle_amount_atomic: link.amount_atomic,
            protection_fee_settle_atomic,
            total_settle_target_atomic,
            required_pay_asset_atomic: required_pay,
            max_pay_with_slippage_atomic: required_pay,
            user_btc_miner_fee_sats: SELF_FUNDED_L1_ESTIMATED_SATS,
            sponsor_covered_btc_sats: 0,
            is_cross_asset: false,
            sponsored_vin1_cosign: false,
            zero_l1_vbytes: false,
            max_slippage_bps: 0,
            protocol_fee_bps: 0,
            route_summary: format!(
                "Direct {} payment using self-funded L1 BTC gas (~{} sats)",
                link.settle_asset, SELF_FUNDED_L1_ESTIMATED_SATS
            ),
        });
    }

    // 3. Cross-asset payment (`buyer_pay_asset != link.settle_asset`):
    // Exact integer conversion + slippage guard + mastercoin-swap preflight + gas sponsorship!
    if pay_norm == "msc-shielded" && !link_accepts_shielded && input.swap_rate_pay_per_settle_e8.is_none()
    {
        return Err(
            "link does not accept msc-shielded directly; supply swap_rate_pay_per_settle_e8 for cross-asset conversion"
                .to_string(),
        );
    }
    let rate_e8 = input.swap_rate_pay_per_settle_e8.ok_or_else(|| {
        format!(
            "cross-asset checkout ({} -> {}) requires swap_rate_pay_per_settle_e8",
            input.buyer_pay_asset, link.settle_asset
        )
    })?;
    if rate_e8 == 0 {
        return Err("swap_rate_pay_per_settle_e8 must be > 0".to_string());
    }

    let required_pay =
        mul_div_ceil_u128(total_settle_target_atomic, rate_e8, ATOMIC_SCALE_8 as u128)?;
    let slip_num = 10_000u128
        .checked_add(input.max_slippage_bps as u128)
        .ok_or_else(|| "slippage numerator overflow".to_string())?;
    let max_pay_with_slippage = mul_div_ceil_u128(required_pay, slip_num, 10_000)?;

    if input.buyer_asset_balance_atomic < max_pay_with_slippage {
        return Err(format!(
            "insufficient {} balance for cross-asset checkout (including {} bps slippage cap): have {}, need {}",
            input.buyer_pay_asset,
            input.max_slippage_bps,
            input.buyer_asset_balance_atomic,
            max_pay_with_slippage
        ));
    }

    // Run `mastercoin-swap` preflight route planner (enforces protocol_fee_bps == 0)
    let net_class = if link.network == "mainnet" {
        NetworkClass::Mainnet
    } else {
        NetworkClass::Testnet
    };
    let unified_net = match link.network.as_str() {
        "mainnet" => mastercoin_wire::UnifiedNetwork::Mainnet,
        "signet" => mastercoin_wire::UnifiedNetwork::Signet,
        "regtest" => mastercoin_wire::UnifiedNetwork::Regtest,
        _ => mastercoin_wire::UnifiedNetwork::Testnet,
    };
    // Canonical non-zero BabyBear pk_hash (each LE limb 0x01010101 < 0x78000001) for swap route preflight.
    let preflight_dest = mastercoin_wire::encode_unified_address(
        unified_net,
        &mastercoin_wire::UnifiedReceiver::ShieldedStarkV0 { pk_hash: [1u8; 32] },
    )
    .map_err(|e| format!("cross-asset swap preflight destination error: {}", e))?;
    let user_zero_gas = input.buyer_btc_gas_sats < MIN_SELF_FUNDED_L1_GAS_SATS;
    let swap_req = EasyExchangeRequest {
        from_rail: source_rail_for_asset(&input.buyer_pay_asset),
        from_asset: input.buyer_pay_asset.clone(),
        amount_atomic: required_pay.max(1),
        destination_input: preflight_dest,
        source_network: net_class,
        preset: ExchangePreset::LowestCostPrivate,
        user_has_zero_native_gas: user_zero_gas,
        tor_socks5_ready: true,
        l1_fee_rate_sat_vb: 8,
        batch_participants: 64,
        max_privacy_overhead_bps: DEFAULT_MAX_PRIVACY_OVERHEAD_BPS,
    };
    let swap_plan = plan_easy_exchange(&swap_req, &[])
        .map_err(|e| format!("cross-asset swap preflight error: {}", e))?;

    let (user_btc_fee, sponsor_covered, sponsored_cosign) = if user_zero_gas {
        (0u64, SPONSORED_L1_ESTIMATED_SATS, true)
    } else {
        (swap_plan.estimated_network_fee_sats, 0u64, false)
    };

    Ok(ZeroGasCheckoutPlan {
        rail: GasSponsorRail::CrossAssetSponsoredSwap,
        buyer_pay_asset: input.buyer_pay_asset.clone(),
        settle_asset: link.settle_asset.clone(),
        settle_amount_atomic: link.amount_atomic,
        protection_fee_settle_atomic,
        total_settle_target_atomic,
        required_pay_asset_atomic: required_pay,
        max_pay_with_slippage_atomic: max_pay_with_slippage,
        user_btc_miner_fee_sats: user_btc_fee,
        sponsor_covered_btc_sats: sponsor_covered,
        is_cross_asset: true,
        sponsored_vin1_cosign: sponsored_cosign,
        zero_l1_vbytes: false,
        max_slippage_bps: input.max_slippage_bps,
        protocol_fee_bps: swap_plan.protocol_fee_bps,
        route_summary: format!(
            "Atomic swap {} -> {} (max slippage {} bps, 0% protocol fee{})",
            input.buyer_pay_asset,
            link.settle_asset,
            input.max_slippage_bps,
            if sponsored_cosign {
                ", 0 BTC user gas via mastercoin-sponsor"
            } else {
                ""
            }
        ),
    })
}

// ===========================================================================
// C. Portable "Anti-Deplatforming" Storefront & Blind-Review Filter
// ===========================================================================

/// Single item in a seller-signed [`SignedStorefrontPassport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorefrontCatalogItem {
    pub sku: String,
    pub title: String,
    pub description: String,
    pub price_atomic: u64,
    pub settle_asset: String,
    pub accepted_rails: Vec<String>,
}

impl StorefrontCatalogItem {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_ascii_token(&self.sku, 64) {
            return Err("invalid catalog item sku (1..=64 ASCII token chars)".to_string());
        }
        if self.title.trim().is_empty()
            || self.title.len() > MAX_LABEL_BYTES
            || has_control_chars(&self.title)
        {
            return Err(format!(
                "catalog item title must be 1..={} printable bytes",
                MAX_LABEL_BYTES
            ));
        }
        if self.description.len() > 512 || has_control_chars(&self.description) {
            return Err("catalog item description must be <= 512 printable bytes".to_string());
        }
        if self.price_atomic == 0 || self.price_atomic > MAX_INT_8_BYTES {
            return Err("catalog item price_atomic must be in 1..=i64::MAX".to_string());
        }
        if !valid_ascii_token(&self.settle_asset, 32) {
            return Err("invalid catalog item settle_asset".to_string());
        }
        if self.accepted_rails.is_empty() || self.accepted_rails.len() > 16 {
            return Err("catalog item accepted_rails must contain 1..=16 entries".to_string());
        }
        for r in &self.accepted_rails {
            if !valid_ascii_token(r, 32) {
                return Err(format!("invalid rail '{}' in catalog item", r));
            }
        }
        Ok(())
    }
}

/// Seller-signed portable storefront catalog + embedded WoT passport bundle.
///
/// Allows a merchant to move across web hosts, `.onion` mirrors, or P2P chat channels
/// without losing their cryptographic identity, catalog integrity, or verified reviews.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedStorefrontPassport {
    pub version: u8,
    pub seller_pubkey: [u8; 33],
    pub store_name: String,
    pub tagline: String,
    pub onion_url: Option<String>,
    pub catalog: Vec<StorefrontCatalogItem>,
    pub wot_passport_bundle_json: String,
    pub updated_at_unix: u64,
    pub signature: Vec<u8>,
}

fn validate_optional_onion_host(ep: &str) -> Result<(), String> {
    if ep.is_empty() || ep.len() > 128 || ep.bytes().any(|b| b <= b' ' || b >= 0x7f) {
        return Err("invalid onion_url length or characters".to_string());
    }
    let host = match ep.rsplit_once(':') {
        Some((h, port_s)) => {
            let port: u16 = port_s
                .parse()
                .map_err(|_| "invalid port in onion_url".to_string())?;
            if port == 0 {
                return Err("onion_url port must be non-zero".to_string());
            }
            h
        }
        None => ep,
    };
    let lower = host.to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".onion") else {
        return Err("onion_url must end with .onion (optional :port)".to_string());
    };
    if stem.len() != 56 || !stem.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')) {
        return Err("onion_url must be a 56-char Tor v3 .onion address".to_string());
    }
    Ok(())
}

impl SignedStorefrontPassport {
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!(
                "unsupported SignedStorefrontPassport version {}",
                self.version
            ));
        }
        validate_compressed_pubkey(&self.seller_pubkey)
            .map_err(|e| format!("invalid seller_pubkey: {}", e))?;
        if self.store_name.trim().is_empty()
            || self.store_name.len() > 80
            || has_control_chars(&self.store_name)
        {
            return Err("store_name must be 1..=80 printable bytes".to_string());
        }
        if self.tagline.len() > 240 || has_control_chars(&self.tagline) {
            return Err("tagline must be <= 240 printable bytes".to_string());
        }
        if let Some(ref onion) = self.onion_url {
            validate_optional_onion_host(onion)?;
        }
        if self.catalog.is_empty() || self.catalog.len() > MAX_STOREFRONT_CATALOG_ITEMS {
            return Err(format!(
                "catalog must contain 1..={} items",
                MAX_STOREFRONT_CATALOG_ITEMS
            ));
        }
        let mut seen_skus = HashSet::with_capacity(self.catalog.len());
        for item in &self.catalog {
            item.validate()?;
            if !seen_skus.insert(item.sku.as_str()) {
                return Err(format!("duplicate catalog sku '{}'", item.sku));
            }
        }
        if self.wot_passport_bundle_json.is_empty()
            || self.wot_passport_bundle_json.len() > MAX_BUNDLE_BYTES
        {
            return Err("wot_passport_bundle_json must be non-empty and within MAX_BUNDLE_BYTES"
                .to_string());
        }
        if self.updated_at_unix == 0 {
            return Err("updated_at_unix must be > 0".to_string());
        }
        Ok(())
    }

    /// Canonical 1-to-1 injective signing digest (`Mastercoin:StorefrontPassport:v1\0`).
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(512 + self.wot_passport_bundle_json.len());
        buf.extend_from_slice(STOREFRONT_PASSPORT_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.seller_pubkey);
        push_len_prefixed_u32(&mut buf, self.store_name.as_bytes());
        push_len_prefixed_u32(&mut buf, self.tagline.as_bytes());
        match &self.onion_url {
            None => buf.push(0x00),
            Some(onion) => {
                buf.push(0x01);
                push_len_prefixed_u32(&mut buf, onion.as_bytes());
            }
        }
        buf.extend_from_slice(&(self.catalog.len() as u32).to_be_bytes());
        for item in &self.catalog {
            push_len_prefixed_u32(&mut buf, item.sku.as_bytes());
            push_len_prefixed_u32(&mut buf, item.title.as_bytes());
            push_len_prefixed_u32(&mut buf, item.description.as_bytes());
            buf.extend_from_slice(&item.price_atomic.to_be_bytes());
            push_len_prefixed_u32(&mut buf, item.settle_asset.as_bytes());
            buf.extend_from_slice(&(item.accepted_rails.len() as u32).to_be_bytes());
            for rail in &item.accepted_rails {
                push_len_prefixed_u32(&mut buf, rail.as_bytes());
            }
        }
        push_len_prefixed_u32(&mut buf, self.wot_passport_bundle_json.as_bytes());
        buf.extend_from_slice(&self.updated_at_unix.to_be_bytes());
        sha256(&buf)
    }

    pub fn create_signed(
        seller_sk: &SecretKey,
        store_name: String,
        tagline: String,
        onion_url: Option<String>,
        catalog: Vec<StorefrontCatalogItem>,
        wot_passport_bundle_json: String,
        updated_at_unix: u64,
    ) -> Result<Self, String> {
        let mut passport = Self {
            version: 1,
            seller_pubkey: seller_sk.compressed_pubkey(),
            store_name,
            tagline,
            onion_url,
            catalog,
            wot_passport_bundle_json,
            updated_at_unix,
            signature: Vec::new(),
        };
        passport.validate_fields()?;
        // Ensure embedded WoT bundle parses & cryptographically verifies before signing!
        let mut probe_graph = WotGraph::new();
        let report =
            ingest_bundle_or_artifact_json(&mut probe_graph, &passport.wot_passport_bundle_json)?;
        if report.rejected > 0 || report.accepted == 0 {
            return Err(format!(
                "embedded wot_passport_bundle_json failed pre-sign verification (accepted={}, rejected={})",
                report.accepted, report.rejected
            ));
        }
        let digest = passport.signing_digest();
        passport.signature = seller_sk.sign_ecdsa_der(&digest);
        Ok(passport)
    }

    /// Verify storefront fields, BIP-66 low-S DER signature, and ingest the embedded WoT passport
    /// bundle into `target_graph` (staging first so a partially corrupted bundle is atomic/fail-closed).
    pub fn verify_and_ingest(&self, target_graph: &mut WotGraph) -> Result<IngestReport, String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        let sig_ok = verify_ecdsa_der(&self.seller_pubkey, &digest, &self.signature)
            .map_err(|e| format!("storefront signature error: {}", e))?;
        if !sig_ok {
            return Err("storefront passport ECDSA signature verification failed".to_string());
        }
        let mut staged = target_graph.clone();
        let report = ingest_bundle_or_artifact_json(&mut staged, &self.wot_passport_bundle_json)?;
        if report.rejected > 0 || report.accepted == 0 {
            return Err(format!(
                "storefront embedded WoT bundle contained invalid artifacts (accepted={}, rejected={})",
                report.accepted, report.rejected
            ));
        }
        *target_graph = staged;
        Ok(report)
    }
}

/// Filter selector for retaliation-proof blind-signed storefront reviews.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewFilterMode {
    /// Only blind-signed reviews issued by independent arbiters/peers trusted in `wot_graph`.
    MyNetworkOnly,
    /// All cryptographically valid blind-signed reviews (deduped by token nonce).
    VerifiedBlindTokensOnly,
}

/// Result of [`filter_storefront_reviews`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilteredReviewsReport {
    pub mode: ReviewFilterMode,
    pub accepted_reviews: Vec<AnonymousReview>,
    pub rejected_unverified: usize,
    pub deduped_replay_tokens: usize,
    pub filtered_out_of_network: usize,
    pub average_rating_tenths: u16,
}

fn compute_trusted_review_issuers(wot_graph: &WotGraph) -> HashSet<[u8; 33]> {
    let raw_seeds: HashMap<[u8; 33], u8> = wot_graph.trusted_seeds().into_iter().collect();
    let attestations = wot_graph.attestations();

    let mut revoked_seeds = HashSet::new();
    for att in &attestations {
        if raw_seeds.contains_key(&att.issuer_pubkey)
            && raw_seeds.contains_key(&att.subject_pubkey)
            && matches!(att.kind, AttestationKind::Revoke { .. })
        {
            revoked_seeds.insert(att.subject_pubkey);
        }
    }
    let active_seeds: HashSet<[u8; 33]> = raw_seeds
        .keys()
        .copied()
        .filter(|pk| !revoked_seeds.contains(pk))
        .collect();

    let mut revoked_by_active_seed = HashSet::new();
    let mut hop1_vouched = HashSet::new();
    for att in &attestations {
        if !active_seeds.contains(&att.issuer_pubkey) {
            continue;
        }
        match att.kind {
            AttestationKind::Revoke { .. } => {
                revoked_by_active_seed.insert(att.subject_pubkey);
            }
            AttestationKind::Vouch { .. } => {
                if matches!(att.role, WotRole::Arbiter | WotRole::Seller) {
                    hop1_vouched.insert(att.subject_pubkey);
                }
            }
        }
    }

    let mut trusted = active_seeds;
    for pk in hop1_vouched {
        if !revoked_by_active_seed.contains(&pk) {
            trusted.insert(pk);
        }
    }
    trusted
}

/// Filter `AnonymousReview` blind-signed tokens for `seller_pubkey`, rejecting unverified or
/// tampered reviews, deduplicating replayed token nonces, and optionally restricting to
/// `MyNetworkOnly` independent WoT-trusted issuers.
pub fn filter_storefront_reviews(
    reviews: &[AnonymousReview],
    seller_pubkey: [u8; 33],
    wot_graph: &WotGraph,
    mode: ReviewFilterMode,
) -> Result<FilteredReviewsReport, String> {
    validate_compressed_pubkey(&seller_pubkey)?;
    let trusted_issuers = compute_trusted_review_issuers(wot_graph);

    let mut seen_issuer_tokens: HashSet<([u8; 33], [u8; 32])> = HashSet::new();
    let mut seen_token_ids: HashSet<[u8; 32]> = HashSet::new();
    let mut accepted_reviews = Vec::new();
    let mut rejected_unverified = 0usize;
    let mut deduped_replay_tokens = 0usize;
    let mut filtered_out_of_network = 0usize;
    let mut rating_sum = 0u64;

    for rev in reviews {
        if rev.token.subject_pubkey != seller_pubkey || rev.token.subject_role != WotRole::Seller {
            rejected_unverified += 1;
            continue;
        }
        match rev.verify() {
            Ok(true) => {}
            _ => {
                rejected_unverified += 1;
                continue;
            }
        }
        if !seen_issuer_tokens.insert((rev.token.issuer_pubkey, rev.token.token_id))
            || !seen_token_ids.insert(rev.token.token_id)
        {
            deduped_replay_tokens += 1;
            continue;
        }
        if mode == ReviewFilterMode::MyNetworkOnly {
            let issuer = rev.token.issuer_pubkey;
            if issuer == seller_pubkey || !trusted_issuers.contains(&issuer) {
                filtered_out_of_network += 1;
                continue;
            }
        }
        rating_sum += rev.rating as u64;
        accepted_reviews.push(rev.clone());
    }

    let average_rating_tenths = if accepted_reviews.is_empty() {
        0
    } else {
        ((rating_sum * 10) / (accepted_reviews.len() as u64)) as u16
    };

    Ok(FilteredReviewsReport {
        mode,
        accepted_reviews,
        rejected_unverified,
        deduped_replay_tokens,
        filtered_out_of_network,
        average_rating_tenths,
    })
}

// ===========================================================================
// E. Instant Merchant POS Mode + Auto-Splits + QR + Exact 8-Decimal Math
// ===========================================================================

/// Parse an exact decimal currency string (up to 8 decimal places) into `u64` atomic units.
///
/// Enforces:
/// - **Zero `f64` / floating-point math**
/// - Strict ASCII digits with at most one `.` (no signs, whitespace, scientific notation, or
///   empty integer/fractional sides like `.5` or `5.`)
/// - Rejects `> 8` fractional digits (never truncates sub-willet/sub-satoshi dust silently)
/// - Capped strictly to `1..=i64::MAX as u64` (`MAX_INT_8_BYTES`)
pub fn parse_decimal_atomic_8(input: &str) -> Result<u64, String> {
    if input.is_empty() || input.len() > 32 {
        return Err("decimal amount must be 1..=32 ASCII characters".to_string());
    }
    let (whole_str, frac_str) = match input.split_once('.') {
        Some((w, f)) => {
            if w.is_empty() || f.is_empty() {
                return Err(
                    "decimal amount must include digits on both sides of '.' (e.g. '0.50')"
                        .to_string(),
                );
            }
            if f.len() > 8 {
                return Err("decimal amount exceeds 8 decimal places".to_string());
            }
            (w, f)
        }
        None => (input, ""),
    };
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("decimal amount must contain only ASCII digits and optional '.'".to_string());
    }

    let whole: u64 = whole_str
        .parse::<u64>()
        .map_err(|_| "decimal whole part overflow".to_string())?;
    let whole_atomic = whole
        .checked_mul(ATOMIC_SCALE_8)
        .ok_or_else(|| "decimal amount overflow".to_string())?;

    let mut frac_atomic = 0u64;
    if !frac_str.is_empty() {
        let mut padded = [b'0'; 8];
        padded[..frac_str.len()].copy_from_slice(frac_str.as_bytes());
        let padded_s = std::str::from_utf8(&padded).unwrap();
        frac_atomic = padded_s
            .parse::<u64>()
            .map_err(|_| "decimal fractional part invalid".to_string())?;
    }

    let total = whole_atomic
        .checked_add(frac_atomic)
        .ok_or_else(|| "decimal amount overflow".to_string())?;
    if total == 0 || total > MAX_INT_8_BYTES {
        return Err(format!(
            "amount_atomic {} must be in 1..={} (MAX_INT_8_BYTES)",
            total, MAX_INT_8_BYTES
        ));
    }
    Ok(total)
}

/// Format `u64` atomic units as an exact 8-decimal string (`"12.50000000"`), zero floats.
pub fn format_atomic_8(amount_atomic: u64) -> String {
    let whole = amount_atomic / ATOMIC_SCALE_8;
    let frac = amount_atomic % ATOMIC_SCALE_8;
    format!("{}.{:08}", whole, frac)
}

/// Validate an Omni Class C token recipient address:
/// 1. Valid Bitcoin address matching `expected_network`.
/// 2. Rejects `ExodusAddress` (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` /
///    `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`), which `omnicored` skips during Class C reference
///    output selection (`src/omnicore/omnicore.cpp`).
/// 3. Rejects native witness recipient outputs (`P2wpkh` / `P2wsh` / `P2tr`) on `Network::Mainnet`
///    because Omni Core `v0.12.0.1` ignores native SegWit/Taproot recipients on Mainnet.
pub fn validate_class_c_recipient_address(
    addr_str: &str,
    expected_network: Network,
) -> Result<Address, String> {
    let trimmed = addr_str.trim();
    let addr = Address::parse(trimmed)
        .map_err(|e| format!("invalid Bitcoin recipient address '{}': {}", trimmed, e))?;

    if let AddressKind::P2pkh(pkh) = addr.kind {
        if pkh == EXODUS_MAINNET_PKH || pkh == EXODUS_TESTNET_PKH {
            return Err(
                "ExodusAddress is forbidden as an Omni Class C recipient (omnicored skips Exodus and silently misroutes tokens)"
                    .to_string(),
            );
        }
    }

    match expected_network {
        Network::Mainnet => {
            if addr.network != Network::Mainnet {
                return Err(format!(
                    "recipient address '{}' is not a Mainnet address",
                    trimmed
                ));
            }
            if matches!(
                addr.kind,
                AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_)
            ) {
                return Err(format!(
                    "native SegWit/Taproot recipient '{}' is rejected on Mainnet (Omni v0.12.0.1 Class C ignores mainnet witness recipients; use P2PKH 1... or P2SH 3...)",
                    trimmed
                ));
            }
        }
        Network::Testnet => {
            if addr.network != Network::Testnet {
                return Err(format!(
                    "recipient address '{}' does not match Signet/Testnet",
                    trimmed
                ));
            }
        }
        Network::Regtest => {
            let is_witness = matches!(
                addr.kind,
                AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_)
            );
            if is_witness {
                if addr.network != Network::Regtest {
                    return Err(format!(
                        "witness recipient '{}' must use bcrt1... on Regtest",
                        trimmed
                    ));
                }
            } else if addr.network != Network::Testnet && addr.network != Network::Regtest {
                return Err(format!(
                    "legacy/P2SH recipient '{}' is not valid for Regtest",
                    trimmed
                ));
            }
        }
    }

    Ok(addr)
}

/// Optional auto-split payout rule for Instant Merchant POS Mode (e.g. tip jar, affiliate, tax).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PosSplitRule {
    pub label: String,
    pub recipient_address: String,
    /// Basis points (`1..=10_000`) of total invoice allocated to this split leg.
    pub share_bps: u16,
}

/// Exact integer payout leg in a [`PosInvoiceBundle`], carrying explicit Class C `vout` ordering
/// (`OP_RETURN = 0`, `btc_change_vout = 1`, `class_c_recipient_vout = 2`) so BTC change is ALWAYS
/// at a strictly lower `vout` than the intended Class C token recipient!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PosSplitAllocation {
    pub label: String,
    pub recipient_address: String,
    pub share_bps: u16,
    pub amount_atomic: u64,
    pub op_return_vout: u32,
    pub btc_change_vout: u32,
    pub class_c_recipient_vout: u32,
}

/// Request to create an instant signed POS invoice + QR + exact auto-split payout breakdown.
#[derive(Debug, Clone)]
pub struct PosInvoiceRequest {
    pub merchant_sk: SecretKey,
    pub network_name: String,
    pub settle_asset: String,
    pub amount_decimal: String,
    pub invoice_label: String,
    pub merchant_payout_address: String,
    pub accepted_rails: Vec<String>,
    pub splits: Vec<PosSplitRule>,
    pub expires_at_unix: u64,
    pub escrow_terms: Option<AdvertisedEscrowTerms>,
}

/// Signed POS invoice output with ISO/IEC 18004 SVG QR, terminal UTF-8 QR, and exact split legs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PosInvoiceBundle {
    pub uri: String,
    pub link: CommercePaymentLink,
    pub invoice_label: String,
    pub total_amount_atomic: u64,
    pub total_amount_decimal: String,
    pub merchant_payout_address: String,
    pub merchant_net_atomic: u64,
    pub merchant_share_bps: u16,
    pub merchant_class_c_recipient_vout: u32,
    pub merchant_btc_change_vout: u32,
    pub splits: Vec<PosSplitAllocation>,
    pub memo_hash: [u8; 32],
    pub qr_svg: String,
    pub qr_svg_data_uri: String,
    pub qr_utf8: String,
}

impl PosInvoiceBundle {
    pub fn to_json(&self) -> String {
        let splits_json: Vec<String> = self
            .splits
            .iter()
            .map(|s| {
                format!(
                    concat!(
                        "{{\"label\":\"{}\",\"recipient_address\":\"{}\",",
                        "\"share_bps\":{},\"amount_atomic\":{},\"amount_decimal\":\"{}\",",
                        "\"op_return_vout\":{},\"btc_change_vout\":{},\"class_c_recipient_vout\":{}}}"
                    ),
                    escape_json(&s.label),
                    escape_json(&s.recipient_address),
                    s.share_bps,
                    s.amount_atomic,
                    format_atomic_8(s.amount_atomic),
                    s.op_return_vout,
                    s.btc_change_vout,
                    s.class_c_recipient_vout,
                )
            })
            .collect();
        format!(
            concat!(
                "{{\"ok\":true,",
                "\"uri\":\"{}\",",
                "\"seller_pubkey\":\"{}\",",
                "\"network\":\"{}\",",
                "\"settle_asset\":\"{}\",",
                "\"invoice_label\":\"{}\",",
                "\"total_amount_atomic\":{},",
                "\"total_amount_decimal\":\"{}\",",
                "\"merchant_payout_address\":\"{}\",",
                "\"merchant_net_atomic\":{},",
                "\"merchant_net_decimal\":\"{}\",",
                "\"merchant_share_bps\":{},",
                "\"merchant_btc_change_vout\":{},",
                "\"merchant_class_c_recipient_vout\":{},",
                "\"splits\":[{}],",
                "\"memo_hash\":\"{}\",",
                "\"expires_at_unix\":{},",
                "\"qr_svg\":\"{}\",",
                "\"qr_svg_data_uri\":\"{}\",",
                "\"qr_utf8\":\"{}\"}}"
            ),
            escape_json(&self.uri),
            hex::encode(&self.link.seller_pubkey),
            escape_json(&self.link.network),
            escape_json(&self.link.settle_asset),
            escape_json(&self.invoice_label),
            self.total_amount_atomic,
            self.total_amount_decimal,
            escape_json(&self.merchant_payout_address),
            self.merchant_net_atomic,
            format_atomic_8(self.merchant_net_atomic),
            self.merchant_share_bps,
            self.merchant_btc_change_vout,
            self.merchant_class_c_recipient_vout,
            splits_json.join(","),
            hex::encode(&self.memo_hash),
            self.link.expires_at_unix,
            escape_json(&self.qr_svg),
            escape_json(&self.qr_svg_data_uri),
            escape_json(&self.qr_utf8),
        )
    }
}

/// Render a standalone ISO/IEC 18004 SVG QR code (`module_px` pixels per module).
pub fn render_qr_svg(payload: &str, module_px: usize) -> Result<String, String> {
    let qr = QrCode::encode_byte_m(payload.as_bytes())?;
    Ok(qr.render_svg(module_px.clamp(1, 32)))
}

/// Render a compact UTF-8 half-block QR code for terminal or plain-text `<pre>` display.
pub fn render_qr_utf8(payload: &str) -> Result<String, String> {
    let qr = QrCode::encode_byte_m(payload.as_bytes())?;
    Ok(qr.render_terminal_utf8())
}

/// Create a seller-signed POS `CommercePaymentLink`, validate every split & merchant recipient
/// against Omni Class C rules, enforce exact integer conservation, and render SVG + UTF-8 QR codes.
pub fn create_pos_invoice(req: &PosInvoiceRequest) -> Result<PosInvoiceBundle, String> {
    let network = parse_network_name(&req.network_name)?;
    let link_network = canonical_network_slug(network);
    let total_amount_atomic = parse_decimal_atomic_8(&req.amount_decimal)?;

    if !valid_ascii_token(&req.settle_asset, 32) {
        return Err("invalid settle_asset".to_string());
    }
    if req.invoice_label.trim().is_empty()
        || req.invoice_label.len() > MAX_LABEL_BYTES
        || has_control_chars(&req.invoice_label)
    {
        return Err(format!(
            "invoice_label must be 1..={} printable bytes",
            MAX_LABEL_BYTES
        ));
    }
    if req.splits.len() > MAX_POS_SPLIT_RULES {
        return Err(format!(
            "POS split count {} exceeds {} cap",
            req.splits.len(),
            MAX_POS_SPLIT_RULES
        ));
    }

    let merchant_addr =
        validate_class_c_recipient_address(&req.merchant_payout_address, network)?;
    let merchant_addr_canonical = merchant_addr.encode();

    let mut total_split_bps = 0u16;
    let mut split_sum_atomic = 0u64;
    let mut allocations = Vec::with_capacity(req.splits.len());

    for rule in &req.splits {
        if rule.label.trim().is_empty()
            || rule.label.len() > 64
            || has_control_chars(&rule.label)
        {
            return Err("POS split label must be 1..=64 printable bytes".to_string());
        }
        if rule.share_bps == 0 || rule.share_bps > 10_000 {
            return Err("POS split share_bps must be in 1..=10000".to_string());
        }
        total_split_bps = total_split_bps
            .checked_add(rule.share_bps)
            .ok_or_else(|| "POS split share_bps sum overflow".to_string())?;
        if total_split_bps > 10_000 {
            return Err(format!(
                "POS split share_bps sum {} exceeds 10000 bps (100%)",
                total_split_bps
            ));
        }
        let split_addr = validate_class_c_recipient_address(&rule.recipient_address, network)?;
        let leg_u128 = (total_amount_atomic as u128)
            .checked_mul(rule.share_bps as u128)
            .ok_or_else(|| "POS split multiplication overflow".to_string())?
            / 10_000u128;
        let leg_atomic = u64::try_from(leg_u128)
            .map_err(|_| "POS split leg exceeds u64".to_string())?;
        if leg_atomic == 0 {
            return Err(format!(
                "POS split '{}' ({} bps) rounds to 0 atomic units; increase invoice amount or share_bps",
                rule.label, rule.share_bps
            ));
        }
        split_sum_atomic = split_sum_atomic
            .checked_add(leg_atomic)
            .ok_or_else(|| "POS split amount sum overflow".to_string())?;

        // Highest-vout invariant: OP_RETURN at vout 0, BTC change/continuation at vout 1,
        // intended Class C recipient strictly highest at vout 2!
        allocations.push(PosSplitAllocation {
            label: rule.label.clone(),
            recipient_address: split_addr.encode(),
            share_bps: rule.share_bps,
            amount_atomic: leg_atomic,
            op_return_vout: 0,
            btc_change_vout: 1,
            class_c_recipient_vout: 2,
        });
    }

    let merchant_net_atomic = total_amount_atomic
        .checked_sub(split_sum_atomic)
        .ok_or_else(|| "POS split total exceeded invoice amount".to_string())?;
    let merchant_share_bps = 10_000u16
        .checked_sub(total_split_bps)
        .ok_or_else(|| "merchant share_bps underflow".to_string())?;

    // Hard conservation assertion: sum(splits) + merchant_net == total_amount_atomic
    let conserved = split_sum_atomic
        .checked_add(merchant_net_atomic)
        .ok_or_else(|| "POS conservation check overflow".to_string())?;
    if conserved != total_amount_atomic {
        return Err("POS split conservation invariant violated".to_string());
    }

    let seller_pubkey = req.merchant_sk.compressed_pubkey();
    let mut memo_pre = Vec::with_capacity(256);
    memo_pre.extend_from_slice(POS_INVOICE_MEMO_DOMAIN);
    memo_pre.extend_from_slice(&seller_pubkey);
    push_len_prefixed_u32(&mut memo_pre, req.invoice_label.as_bytes());
    push_len_prefixed_u32(&mut memo_pre, merchant_addr_canonical.as_bytes());
    memo_pre.extend_from_slice(&total_amount_atomic.to_be_bytes());
    memo_pre.extend_from_slice(&merchant_net_atomic.to_be_bytes());
    memo_pre.extend_from_slice(&(allocations.len() as u32).to_be_bytes());
    for a in &allocations {
        push_len_prefixed_u32(&mut memo_pre, a.label.as_bytes());
        push_len_prefixed_u32(&mut memo_pre, a.recipient_address.as_bytes());
        memo_pre.extend_from_slice(&a.share_bps.to_be_bytes());
        memo_pre.extend_from_slice(&a.amount_atomic.to_be_bytes());
    }
    let memo_hash = sha256(&memo_pre);

    let rails = if req.accepted_rails.is_empty() {
        vec!["msc-shielded".to_string(), "btc-l1".to_string()]
    } else {
        req.accepted_rails.clone()
    };
    let kind = if req.escrow_terms.is_some() {
        CommerceLinkKind::EscrowTermsAdvertisement
    } else {
        CommerceLinkKind::DirectPay
    };

    let mut link = CommercePaymentLink {
        kind,
        seller_pubkey,
        settle_asset: req.settle_asset.clone(),
        amount_atomic: total_amount_atomic as u128,
        network: link_network.to_string(),
        accepted_rails: rails,
        private_onion: None,
        memo_hash: Some(memo_hash),
        expires_at_unix: req.expires_at_unix,
        escrow_terms: req.escrow_terms.clone(),
        signature: Vec::new(),
    };
    link.sign(&req.merchant_sk)?;
    let uri = link.to_uri()?;

    let qr = QrCode::encode_byte_m(uri.as_bytes())?;
    let qr_svg = qr.render_svg(4);
    let qr_svg_data_uri = format!(
        "data:image/svg+xml;base64,{}",
        encode_b64_standard(qr_svg.as_bytes())
    );
    let qr_utf8 = qr.render_terminal_utf8();

    Ok(PosInvoiceBundle {
        uri,
        link,
        invoice_label: req.invoice_label.clone(),
        total_amount_atomic,
        total_amount_decimal: format_atomic_8(total_amount_atomic),
        merchant_payout_address: merchant_addr_canonical,
        merchant_net_atomic,
        merchant_share_bps,
        merchant_btc_change_vout: 1,
        merchant_class_c_recipient_vout: 2,
        splits: allocations,
        memo_hash,
        qr_svg,
        qr_svg_data_uri,
        qr_utf8,
    })
}

/// Airtight CSV cell sanitizer neutralizing spreadsheet formula injection (`=`, `+`, `-`, `@`, `|`,
/// leading tabs/newlines/control chars) BEFORE RFC-4180 quote-escaping.
pub fn sanitize_csv_cell(raw: &str) -> String {
    let raw_starts_with_ctrl = raw.chars().next().is_some_and(|c| {
        matches!(c, '\r' | '\n' | '\t' | '\x0b' | '\x0c') || c.is_control()
    });
    // 1. Collapse [\r\n\t\x0b\x0c] and any control characters to `' '` FIRST!
    let collapsed: String = raw
        .chars()
        .map(|c| {
            if matches!(c, '\r' | '\n' | '\t' | '\x0b' | '\x0c') || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    // 2. Inspect first non-whitespace/non-control char for formula triggers!
    let trimmed = collapsed.trim_start_matches(|c: char| c.is_whitespace() || c.is_control());
    let triggers_formula = raw_starts_with_ctrl
        || matches!(trimmed.chars().next(), Some('=' | '+' | '-' | '@' | '|'));
    let neutralized = if triggers_formula {
        format!("'{}", collapsed)
    } else {
        collapsed
    };
    // 3. RFC-4180 double-quote escaping (`"` -> `""`).
    let escaped = neutralized.replace('"', "\"\"");
    format!("\"{}\"", escaped)
}

// ===========================================================================
// D & F. Order Hub, E2EE Chat, Selective-Disclosure Receipts, & Undo Window
// ===========================================================================

/// Order lifecycle timeline states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderStatus {
    /// Order created (or exited Undo hold) awaiting verified on-chain/escrow funding evidence.
    PendingPayment,
    PendingUndoHold,
    Paid,
    Shipped,
    ProtectedAutoRefund,
    Delivered,
    ClaimOpened,
    CancelledUndo,
    Refunded,
}

impl OrderStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingPayment => "PendingPayment",
            Self::PendingUndoHold => "PendingUndoHold",
            Self::Paid => "Paid",
            Self::Shipped => "Shipped",
            Self::ProtectedAutoRefund => "ProtectedAutoRefund",
            Self::Delivered => "Delivered",
            Self::ClaimOpened => "ClaimOpened",
            Self::CancelledUndo => "CancelledUndo",
            Self::Refunded => "Refunded",
        }
    }
}

/// Reversible send / pre-broadcast "Oops" Undo hold (`COMMERCE-PRIMITIVES.md` §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoHoldEntry {
    pub order_id: String,
    pub created_at_unix: u64,
    pub undo_window_secs: u64,
    pub finalizes_at_unix: u64,
}

impl UndoHoldEntry {
    pub fn remaining_secs(&self, now_unix: u64) -> u64 {
        self.finalizes_at_unix.saturating_sub(now_unix)
    }

    pub fn remaining_minutes_ceil(&self, now_unix: u64) -> u64 {
        let rem = self.remaining_secs(now_unix);
        if rem == 0 {
            0
        } else {
            rem.div_ceil(60)
        }
    }
}

/// Off-chain E2EE order message (`PrivateCommerceEnvelope` — zero plaintext stored in Order Hub).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderChatMessage {
    pub msg_index: usize,
    pub category: String,
    pub sent_at_unix: u64,
    pub envelope: PrivateCommerceEnvelope,
}

impl OrderChatMessage {
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"msg_index\":{},\"category\":\"{}\",\"sent_at_unix\":{},",
                "\"version\":{},\"sender_pubkey\":\"{}\",\"recipient_pubkey\":\"{}\",",
                "\"nonce\":\"{}\",\"ciphertext_hex\":\"{}\",\"mac_hex\":\"{}\"}}"
            ),
            self.msg_index,
            escape_json(&self.category),
            self.sent_at_unix,
            self.envelope.version,
            hex::encode(&self.envelope.sender_pubkey),
            hex::encode(&self.envelope.recipient_pubkey),
            hex::encode(&self.envelope.nonce),
            hex::encode(&self.envelope.ciphertext),
            hex::encode(&self.envelope.mac),
        )
    }
}

/// Seal an E2EE order chat / shipping / tracking / claim message into a [`PrivateCommerceEnvelope`].
pub fn seal_order_chat_message(
    sender_sk: &SecretKey,
    recipient_pubkey: &[u8; 33],
    nonce_opt: Option<[u8; 16]>,
    plaintext: &[u8],
) -> Result<PrivateCommerceEnvelope, String> {
    let nonce = match nonce_opt {
        Some(n) => n,
        None => random_envelope_nonce()?,
    };
    encrypt_commerce_memo(sender_sk, recipient_pubkey, nonce, plaintext)
}

/// Constant-time MAC-verify and decrypt an E2EE [`PrivateCommerceEnvelope`] into UTF-8 text.
pub fn open_order_chat_message(
    recipient_sk: &SecretKey,
    envelope: &PrivateCommerceEnvelope,
) -> Result<String, String> {
    let mut pt = decrypt_commerce_memo(recipient_sk, envelope)?;
    let res = String::from_utf8(pt.clone())
        .map_err(|_| "decrypted commerce chat message is not valid UTF-8".to_string());
    zeroize_slice(&mut pt);
    res
}

/// Input parameters for [`CommerceHubState::create_order`].
#[derive(Debug, Clone)]
pub struct CreateOrderRequest {
    pub order_id: Option<String>,
    pub merchant_label: String,
    pub merchant_pubkey: [u8; 33],
    pub buyer_pubkey: [u8; 33],
    pub arbiter_pubkey: Option<[u8; 33]>,
    pub property_id: u32,
    pub asset_symbol: String,
    pub amount_atomic: u64,
    pub protection_fee_atomic: u64,
    pub rail: String,
    /// Optional reversible "Oops" Undo hold window in seconds (`60..=86_400`, e.g. `2700` = 45 min).
    pub undo_window_secs: Option<u64>,
    pub now_unix: u64,
}

/// Cryptographic settlement evidence required before an order may transition to `Paid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderSettlementEvidence {
    /// Dual-signed 2-party direct payment or optional insured escrow receipt (`DirectTradeReceipt`).
    Direct(DirectTradeReceipt),
    /// Dual-signed 2-of-3 escrow settlement receipt (`TradeReceipt`).
    Escrow(TradeReceipt),
}

impl OrderSettlementEvidence {
    /// Verify structural invariants, buyer+seller ECDSA signatures, and exact binding to
    /// `funding_outpoint` and order parameters. Fails closed on any mismatch or missing signature.
    pub fn verify_for_order(
        &self,
        funding_outpoint: &OutPoint,
        merchant_pubkey: &[u8; 33],
        buyer_pubkey: &[u8; 33],
        arbiter_pubkey: Option<[u8; 33]>,
        property_id: u32,
        amount_atomic: u64,
    ) -> Result<(), String> {
        if funding_outpoint.txid == [0u8; 32] {
            return Err("funding_outpoint.txid must be non-zero".to_string());
        }
        match self {
            Self::Direct(rec) => {
                rec.validate()?;
                if rec.mode == TradeSettlementMode::FreeSample {
                    return Err(
                        "FreeSample DirectTradeReceipt cannot confirm funded order payment"
                            .to_string(),
                    );
                }
                match rec.verify_signatures()? {
                    (true, true, _) => {}
                    _ => {
                        return Err(
                            "DirectTradeReceipt requires valid buyer AND seller ECDSA signatures"
                                .to_string(),
                        );
                    }
                }
                if rec.payment_txid != Some(funding_outpoint.txid) {
                    return Err(
                        "DirectTradeReceipt payment_txid does not match funding_outpoint.txid"
                            .to_string(),
                    );
                }
                if rec.buyer_pubkey != *buyer_pubkey || rec.seller_pubkey != *merchant_pubkey {
                    return Err(
                        "DirectTradeReceipt buyer/seller pubkeys do not match order".to_string(),
                    );
                }
                if rec.property_id != property_id || rec.amount != amount_atomic {
                    return Err(
                        "DirectTradeReceipt property_id or amount does not match order".to_string(),
                    );
                }
                if rec.outcome != ReceiptOutcome::HappyPath {
                    return Err(
                        "DirectTradeReceipt outcome must be HappyPath to confirm order funding"
                            .to_string(),
                    );
                }
                if let (Some(order_arb), Some(rec_arb)) = (arbiter_pubkey, rec.agent_pubkey) {
                    if order_arb != rec_arb {
                        return Err(
                            "DirectTradeReceipt agent_pubkey does not match order arbiter_pubkey"
                                .to_string(),
                        );
                    }
                }
                Ok(())
            }
            Self::Escrow(rec) => {
                match rec.verify_signatures()? {
                    (true, true, _) => {}
                    _ => {
                        return Err(
                            "TradeReceipt requires valid buyer AND seller ECDSA signatures"
                                .to_string(),
                        );
                    }
                }
                if rec.funding_txid != funding_outpoint.txid {
                    return Err(
                        "TradeReceipt funding_txid does not match funding_outpoint.txid"
                            .to_string(),
                    );
                }
                if rec.buyer_pubkey != *buyer_pubkey || rec.seller_pubkey != *merchant_pubkey {
                    return Err(
                        "TradeReceipt buyer/seller pubkeys do not match order".to_string(),
                    );
                }
                if rec.property_id != property_id || rec.amount != amount_atomic {
                    return Err(
                        "TradeReceipt property_id or amount does not match order".to_string(),
                    );
                }
                if rec.outcome != ReceiptOutcome::HappyPath {
                    return Err(
                        "TradeReceipt outcome must be HappyPath to confirm order funding"
                            .to_string(),
                    );
                }
                if let Some(order_arb) = arbiter_pubkey {
                    if rec.agent_pubkey != order_arb {
                        return Err(
                            "TradeReceipt agent_pubkey does not match order arbiter_pubkey"
                                .to_string(),
                        );
                    }
                }
                Ok(())
            }
        }
    }
}

/// Explicit funding/settlement confirmation request transitioning `PendingPayment` -> `Paid`.
#[derive(Debug, Clone)]
pub struct ConfirmOrderFundingRequest {
    pub order_id: String,
    pub funding_outpoint: OutPoint,
    pub evidence: OrderSettlementEvidence,
    pub now_unix: u64,
}

/// Explicit request for offline-verified selective-disclosure receipt export.
///
/// Requires caller-supplied signing keys AND caller-pinned trust anchors
/// (`trusted_witness_pubkey` and `trusted_receipt_signer_pubkey`); never mints throwaway keys or
/// auto-trusts self-minted signers.
#[derive(Debug, Clone)]
pub struct ExportSelectiveReceiptRequest {
    pub order_id: String,
    pub now_unix: u64,
    pub witness_sk: SecretKey,
    pub receipt_signer_sk: SecretKey,
    pub trusted_witness_pubkey: [u8; 33],
    pub trusted_receipt_signer_pubkey: [u8; 33],
}

#[derive(Debug, Clone)]
struct StoredOrder {
    order_id: String,
    merchant_label: String,
    merchant_pubkey: [u8; 33],
    buyer_pubkey: [u8; 33],
    arbiter_pubkey: Option<[u8; 33]>,
    property_id: u32,
    asset_symbol: String,
    amount_atomic: u64,
    protection_fee_atomic: u64,
    rail: String,
    status: OrderStatus,
    claim_reason: Option<String>,
    created_at_unix: u64,
    updated_at_unix: u64,
    receipt_id: [u8; 32],
    funding_outpoint: Option<OutPoint>,
    settlement_evidence: Option<OrderSettlementEvidence>,
    memo_hash: [u8; 32],
    journal_seq: Option<u64>,
    chat_messages: Vec<OrderChatMessage>,
}

/// Honest consumer & merchant view of an order, including explicit non-spendable status until
/// real funding/settlement evidence is confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommerceOrderView {
    pub order_id: String,
    pub merchant_label: String,
    pub merchant_pubkey: [u8; 33],
    pub buyer_pubkey: [u8; 33],
    pub arbiter_pubkey: Option<[u8; 33]>,
    pub property_id: u32,
    pub asset_symbol: String,
    pub amount_atomic: u64,
    pub amount_decimal: String,
    pub protection_fee_atomic: u64,
    pub rail: String,
    pub status: OrderStatus,
    pub claim_reason: Option<String>,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    /// Strictly `false` while in `PendingPayment`, `PendingUndoHold` (`COMMERCE-PRIMITIVES.md` §2.4), `CancelledUndo`, or `Refunded`.
    pub recipient_spendable: bool,
    /// E.g. `"Pending · Final in 45 min"` while reversible, `"Pending Payment · Awaiting Verified Funding"` before confirmation, `"Paid · Final"` once confirmed.
    pub recipient_display_status: String,
    pub undo_finalizes_at_unix: Option<u64>,
    pub undo_remaining_secs: u64,
    pub funding_txid: Option<[u8; 32]>,
    pub funding_vout: Option<u32>,
    pub journal_seq: Option<u64>,
    pub chat_count: usize,
    pub chat_messages: Vec<OrderChatMessage>,
}

impl CommerceOrderView {
    pub fn to_json(&self) -> String {
        let arb_json = match self.arbiter_pubkey {
            Some(pk) => format!("\"{}\"", hex::encode(&pk)),
            None => "null".to_string(),
        };
        let claim_json = match &self.claim_reason {
            Some(r) => format!("\"{}\"", escape_json(r)),
            None => "null".to_string(),
        };
        let undo_fin_json = match self.undo_finalizes_at_unix {
            Some(ts) => ts.to_string(),
            None => "null".to_string(),
        };
        let funding_txid_json = match self.funding_txid {
            Some(txid) => format!("\"{}\"", hex::encode(&txid)),
            None => "null".to_string(),
        };
        let funding_vout_json = match self.funding_vout {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        let seq_json = match self.journal_seq {
            Some(seq) => seq.to_string(),
            None => "null".to_string(),
        };
        let chats_json: Vec<String> = self.chat_messages.iter().map(|m| m.to_json()).collect();
        format!(
            concat!(
                "{{\"order_id\":\"{}\",",
                "\"merchant_label\":\"{}\",",
                "\"merchant_pubkey\":\"{}\",",
                "\"buyer_pubkey\":\"{}\",",
                "\"arbiter_pubkey\":{},",
                "\"property_id\":{},",
                "\"asset_symbol\":\"{}\",",
                "\"amount_atomic\":{},",
                "\"amount_decimal\":\"{}\",",
                "\"protection_fee_atomic\":{},",
                "\"rail\":\"{}\",",
                "\"status\":\"{}\",",
                "\"claim_reason\":{},",
                "\"created_at_unix\":{},",
                "\"updated_at_unix\":{},",
                "\"recipient_spendable\":{},",
                "\"recipient_display_status\":\"{}\",",
                "\"undo_finalizes_at_unix\":{},",
                "\"undo_remaining_secs\":{},",
                "\"funding_txid\":{},",
                "\"funding_vout\":{},",
                "\"journal_seq\":{},",
                "\"chat_count\":{},",
                "\"chat_messages\":[{}]}}"
            ),
            escape_json(&self.order_id),
            escape_json(&self.merchant_label),
            hex::encode(&self.merchant_pubkey),
            hex::encode(&self.buyer_pubkey),
            arb_json,
            self.property_id,
            escape_json(&self.asset_symbol),
            self.amount_atomic,
            self.amount_decimal,
            self.protection_fee_atomic,
            escape_json(&self.rail),
            self.status.as_str(),
            claim_json,
            self.created_at_unix,
            self.updated_at_unix,
            self.recipient_spendable,
            escape_json(&self.recipient_display_status),
            undo_fin_json,
            self.undo_remaining_secs,
            funding_txid_json,
            funding_vout_json,
            seq_json,
            self.chat_count,
            chats_json.join(","),
        )
    }
}

/// Offline-verified Selective-Disclosure Merkle warranty/tax receipt proof for a single order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOrderReceiptBundle {
    pub order_id: String,
    pub statement: String,
    pub merchant_label: String,
    pub merchant_pubkey: [u8; 33],
    pub asset_symbol: String,
    pub amount_atomic: u64,
    pub protection_fee_atomic: u64,
    pub funding_outpoint: OutPoint,
    pub offline_verified: bool,
    pub total_journal_entries: usize,
    pub disclosed_entries_count: usize,
    pub sibling_orders_hidden: usize,
    pub proof: SelectiveReceiptProof,
    pub receipt_signer_pubkey: [u8; 33],
    pub trusted_witness_pubkey: [u8; 33],
    pub witness_manifest: OrderedTrustManifest,
}

impl VerifiedOrderReceiptBundle {
    pub fn to_json(&self) -> Result<String, String> {
        let entry = self
            .proof
            .disclosed_entries
            .first()
            .ok_or_else(|| "SelectiveReceiptProof contains zero disclosed entries".to_string())?;
        let path_json: Vec<String> = entry
            .inclusion_path
            .iter()
            .map(|h| format!("\"{}\"", h))
            .collect();
        Ok(format!(
            concat!(
                "{{\"ok\":true,",
                "\"order_id\":\"{}\",",
                "\"statement\":\"{}\",",
                "\"merchant_label\":\"{}\",",
                "\"merchant_pubkey\":\"{}\",",
                "\"asset_symbol\":\"{}\",",
                "\"seller_payout_atomic\":{},",
                "\"seller_payout_decimal\":\"{}\",",
                "\"captured_fee_atomic\":{},",
                "\"total_amount_atomic\":{},",
                "\"funding_txid\":\"{}\",",
                "\"funding_vout\":{},",
                "\"offline_verified\":{},",
                "\"wallet_balance_exposed\":false,",
                "\"total_journal_entries\":{},",
                "\"disclosed_entries_count\":{},",
                "\"sibling_orders_hidden\":{},",
                "\"journal_seq\":{},",
                "\"receipt_id\":\"{}\",",
                "\"entry_chain_hash\":\"{}\",",
                "\"merkle_root\":\"{}\",",
                "\"inclusion_path\":[{}],",
                "\"receipt_signer_pubkey\":\"{}\",",
                "\"trusted_witness_pubkey\":\"{}\",",
                "\"receipt_signature\":\"{}\",",
                "\"witness_stream_fingerprint\":\"{}\",",
                "\"witness_checkpoint_signature\":\"{}\"}}"
            ),
            escape_json(&self.order_id),
            escape_json(&self.statement),
            escape_json(&self.merchant_label),
            hex::encode(&self.merchant_pubkey),
            escape_json(&self.asset_symbol),
            self.amount_atomic,
            format_atomic_8(self.amount_atomic),
            self.protection_fee_atomic,
            self.proof.receipt.total_amount,
            hex::encode(&self.funding_outpoint.txid),
            self.funding_outpoint.vout,
            self.offline_verified,
            self.total_journal_entries,
            self.disclosed_entries_count,
            self.sibling_orders_hidden,
            entry.entry.seq,
            hex::encode(&self.proof.receipt.receipt_id),
            hex::encode(&entry.entry.chain_hash),
            hex::encode(&self.proof.checkpoint.merkle_root),
            path_json.join(","),
            hex::encode(&self.receipt_signer_pubkey),
            hex::encode(&self.trusted_witness_pubkey),
            hex::encode(&self.proof.receipt.signature),
            hex::encode(&self.proof.checkpoint.stream_fingerprint),
            hex::encode(&self.proof.checkpoint.signature),
        ))
    }
}

struct CommerceHubInner {
    next_counter: u64,
    orders: Vec<StoredOrder>,
    undo_holds: Vec<UndoHoldEntry>,
    journal: SettlementJournal,
}

/// Thread-safe bounded Order Hub (`MAX_ORDERS = 512`, `MAX_CHAT_MESSAGES_PER_ORDER = 128`,
/// `MAX_UNDO_HOLDS = 256`) backing E2EE chat, 45-min Undo windows, verified settlement funding,
/// selective-disclosure Merkle tax/warranty receipts, and CPA-safe CSV exports.
pub struct CommerceHubState {
    inner: Mutex<CommerceHubInner>,
}

fn fresh_ephemeral_seckey_with<F>(net: Network, mut rng: F) -> Result<SecretKey, String>
where
    F: FnMut(&mut [u8]) -> Result<(), String>,
{
    for _ in 0..8 {
        let mut rnd = [0u8; 32];
        if let Err(e) = rng(&mut rnd) {
            zeroize_slice(&mut rnd);
            return Err(format!(
                "OS CSPRNG failure generating ephemeral signing key: {}",
                e
            ));
        }
        let res = SecretKey::from_bytes(rnd, net);
        zeroize_slice(&mut rnd);
        if let Ok(sk) = res {
            return Ok(sk);
        }
    }
    Err("OS CSPRNG failed to produce a valid non-zero secp256k1 scalar".to_string())
}

fn fresh_ephemeral_seckey(net: Network) -> Result<SecretKey, String> {
    fresh_ephemeral_seckey_with(net, fill_os_random)
}

impl Default for CommerceHubState {
    fn default() -> Self {
        Self::new()
    }
}

impl CommerceHubState {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(CommerceHubInner {
                next_counter: 1,
                orders: Vec::new(),
                undo_holds: Vec::new(),
                journal: SettlementJournal::new(),
            }),
        }
    }

    fn build_order_view(
        order: &StoredOrder,
        hold_opt: Option<&UndoHoldEntry>,
        now_unix: u64,
    ) -> CommerceOrderView {
        let (recipient_spendable, recipient_display_status, undo_fin, undo_rem) =
            match (order.status, hold_opt) {
                (OrderStatus::PendingPayment, _) => (
                    false,
                    "Pending Payment · Awaiting Verified Funding".to_string(),
                    None,
                    0,
                ),
                (OrderStatus::PendingUndoHold, Some(h)) => {
                    let mins = h.remaining_minutes_ceil(now_unix).max(1);
                    (
                        false,
                        format!("Pending · Final in {} min", mins),
                        Some(h.finalizes_at_unix),
                        h.remaining_secs(now_unix),
                    )
                }
                (OrderStatus::PendingUndoHold, None) => (
                    false,
                    "Pending · Reversible hold".to_string(),
                    None,
                    0,
                ),
                (OrderStatus::CancelledUndo, _) => (
                    false,
                    "Reversed by sender within Undo window".to_string(),
                    None,
                    0,
                ),
                (OrderStatus::Refunded, _) | (OrderStatus::ProtectedAutoRefund, _) => (
                    false,
                    "Refunded to buyer".to_string(),
                    None,
                    0,
                ),
                (OrderStatus::Paid, _) => (true, "Paid · Final".to_string(), None, 0),
                (OrderStatus::Shipped, _) => (true, "Shipped · Final".to_string(), None, 0),
                (OrderStatus::Delivered, _) => (true, "Delivered · Confirmed".to_string(), None, 0),
                (OrderStatus::ClaimOpened, _) => (
                    false,
                    "Dispute Claim Open · Escrowed".to_string(),
                    None,
                    0,
                ),
            };

        CommerceOrderView {
            order_id: order.order_id.clone(),
            merchant_label: order.merchant_label.clone(),
            merchant_pubkey: order.merchant_pubkey,
            buyer_pubkey: order.buyer_pubkey,
            arbiter_pubkey: order.arbiter_pubkey,
            property_id: order.property_id,
            asset_symbol: order.asset_symbol.clone(),
            amount_atomic: order.amount_atomic,
            amount_decimal: format_atomic_8(order.amount_atomic),
            protection_fee_atomic: order.protection_fee_atomic,
            rail: order.rail.clone(),
            status: order.status,
            claim_reason: order.claim_reason.clone(),
            created_at_unix: order.created_at_unix,
            updated_at_unix: order.updated_at_unix,
            recipient_spendable,
            recipient_display_status,
            undo_finalizes_at_unix: undo_fin,
            undo_remaining_secs: undo_rem,
            funding_txid: order.funding_outpoint.as_ref().map(|o| o.txid),
            funding_vout: order.funding_outpoint.as_ref().map(|o| o.vout),
            journal_seq: order.journal_seq,
            chat_count: order.chat_messages.len(),
            chat_messages: order.chat_messages.clone(),
        }
    }

    fn post_order_to_journal(
        journal: &mut SettlementJournal,
        order: &mut StoredOrder,
    ) -> Result<u64, String> {
        if let Some(seq) = order.journal_seq {
            return Ok(seq);
        }
        let funding_outpoint = order.funding_outpoint.clone().ok_or_else(|| {
            format!(
                "order '{}' has no verified funding_outpoint and cannot be posted to SettlementJournal",
                order.order_id
            )
        })?;
        let entry = journal
            .append_posting(mastercoin_escrow::receipt_merkle::JournalPostingInput {
                receipt_id: order.receipt_id,
                funding_outpoint,
                property_id: order.property_id,
                buyer_refund: 0,
                seller_payout: order.amount_atomic,
                captured_fee: order.protection_fee_atomic,
                memo_hash: order.memo_hash,
            })
            .map_err(|e| format!("failed appending settlement journal posting: {}", e))?;
        order.journal_seq = Some(entry.seq);
        Ok(entry.seq)
    }

    fn finalize_matured_locked(inner: &mut CommerceHubInner, now_unix: u64) -> Result<usize, String> {
        let matured_ids: Vec<(String, u64)> = inner
            .undo_holds
            .iter()
            .filter(|h| now_unix >= h.finalizes_at_unix)
            .map(|h| (h.order_id.clone(), h.finalizes_at_unix))
            .collect();

        if matured_ids.is_empty() {
            return Ok(0);
        }

        let mut count = 0usize;
        for (oid, fin_ts) in &matured_ids {
            if let Some(pos) = inner.orders.iter().position(|o| &o.order_id == oid) {
                if inner.orders[pos].status == OrderStatus::PendingUndoHold {
                    // Undo hold expired: lock out reversal and transition to `PendingPayment`
                    // awaiting verified on-chain/escrow funding confirmation (NEVER auto-Paid!).
                    inner.orders[pos].status = OrderStatus::PendingPayment;
                    inner.orders[pos].updated_at_unix = (*fin_ts).max(now_unix);
                    count += 1;
                }
            }
        }
        inner
            .undo_holds
            .retain(|h| now_unix < h.finalizes_at_unix);
        Ok(count)
    }

    /// Expire matured reversible Undo holds where `now_unix >= finalizes_at_unix`,
    /// transitioning them from `PendingUndoHold` to `PendingPayment` (locking out reversal while
    /// still requiring explicit [`confirm_order_funding`] with real settlement evidence before `Paid`).
    pub fn finalize_matured_holds(&self, now_unix: u64) -> Result<usize, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "commerce hub lock poisoned".to_string())?;
        Self::finalize_matured_locked(&mut inner, now_unix)
    }

    /// Create an order in the Order Hub, optionally queued inside a reversible Undo hold window
    /// (`60..=86_400` secs, e.g. `2700` = 45 minutes).
    pub fn create_order(&self, req: CreateOrderRequest) -> Result<CommerceOrderView, String> {
        validate_compressed_pubkey(&req.merchant_pubkey)
            .map_err(|e| format!("invalid merchant_pubkey: {}", e))?;
        validate_compressed_pubkey(&req.buyer_pubkey)
            .map_err(|e| format!("invalid buyer_pubkey: {}", e))?;
        if req.merchant_pubkey == req.buyer_pubkey {
            return Err("merchant_pubkey and buyer_pubkey must be distinct".to_string());
        }
        if let Some(arb) = req.arbiter_pubkey {
            validate_compressed_pubkey(&arb)
                .map_err(|e| format!("invalid arbiter_pubkey: {}", e))?;
            if arb == req.merchant_pubkey || arb == req.buyer_pubkey {
                return Err("arbiter_pubkey must be distinct from buyer and merchant".to_string());
            }
        }
        if req.merchant_label.trim().is_empty()
            || req.merchant_label.len() > MAX_LABEL_BYTES
            || has_non_ws_control_chars(&req.merchant_label)
        {
            return Err(format!(
                "merchant_label must be 1..={} printable bytes",
                MAX_LABEL_BYTES
            ));
        }
        if req.property_id == 0 {
            return Err("property_id must be >= 1".to_string());
        }
        if !valid_ascii_token(&req.asset_symbol, 32) {
            return Err("invalid asset_symbol".to_string());
        }
        if req.amount_atomic == 0 || req.amount_atomic > MAX_INT_8_BYTES {
            return Err("amount_atomic must be in 1..=MAX_INT_8_BYTES".to_string());
        }
        let total_with_fee = req
            .amount_atomic
            .checked_add(req.protection_fee_atomic)
            .ok_or_else(|| "amount_atomic + protection_fee_atomic overflow".to_string())?;
        if total_with_fee > MAX_INT_8_BYTES {
            return Err("amount_atomic + protection_fee_atomic exceeds MAX_INT_8_BYTES".to_string());
        }
        if !valid_ascii_token(&req.rail, 64) {
            return Err("invalid rail identifier".to_string());
        }
        if req.now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        if let Some(win) = req.undo_window_secs {
            if !(MIN_UNDO_WINDOW_SECS..=MAX_UNDO_WINDOW_SECS).contains(&win) {
                return Err(format!(
                    "undo_window_secs {} must be in {}..={} seconds",
                    win, MIN_UNDO_WINDOW_SECS, MAX_UNDO_WINDOW_SECS
                ));
            }
        }

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "commerce hub lock poisoned".to_string())?;
        Self::finalize_matured_locked(&mut inner, req.now_unix)?;

        if inner.orders.len() >= MAX_ORDERS {
            return Err(format!("Order Hub capacity ({}) reached", MAX_ORDERS));
        }
        if req.undo_window_secs.is_some() && inner.undo_holds.len() >= MAX_UNDO_HOLDS {
            return Err(format!("Undo Hold queue capacity ({}) reached", MAX_UNDO_HOLDS));
        }

        let seq_num = inner.next_counter;
        let order_id = match req.order_id {
            Some(ref id) if !id.trim().is_empty() => {
                let clean = id.trim();
                if !valid_ascii_token(clean, MAX_ORDER_ID_BYTES) {
                    return Err("order_id must be 1..=64 ASCII token chars".to_string());
                }
                clean.to_string()
            }
            _ => format!("ord-{:06}", seq_num),
        };
        if inner.orders.iter().any(|o| o.order_id == order_id) {
            return Err(format!("duplicate order_id '{}'", order_id));
        }
        inner.next_counter = inner.next_counter.saturating_add(1);

        let mut rid_pre = Vec::with_capacity(160);
        rid_pre.extend_from_slice(ORDER_RECEIPT_ID_DOMAIN);
        push_len_prefixed_u32(&mut rid_pre, order_id.as_bytes());
        rid_pre.extend_from_slice(&req.merchant_pubkey);
        rid_pre.extend_from_slice(&req.buyer_pubkey);
        rid_pre.extend_from_slice(&req.property_id.to_be_bytes());
        rid_pre.extend_from_slice(&req.amount_atomic.to_be_bytes());
        rid_pre.extend_from_slice(&req.now_unix.to_be_bytes());
        rid_pre.extend_from_slice(&seq_num.to_be_bytes());
        let mut receipt_id = sha256(&rid_pre);
        if receipt_id == [0u8; 32] {
            receipt_id[31] = 1;
        }

        let mut memo_pre = Vec::with_capacity(160);
        memo_pre.extend_from_slice(ORDER_MEMO_COMMIT_DOMAIN);
        push_len_prefixed_u32(&mut memo_pre, order_id.as_bytes());
        push_len_prefixed_u32(&mut memo_pre, req.merchant_label.as_bytes());
        push_len_prefixed_u32(&mut memo_pre, req.asset_symbol.as_bytes());
        let memo_hash = sha256(&memo_pre);

        let initial_status = if req.undo_window_secs.is_some() {
            OrderStatus::PendingUndoHold
        } else {
            OrderStatus::PendingPayment
        };

        let stored = StoredOrder {
            order_id: order_id.clone(),
            merchant_label: req.merchant_label,
            merchant_pubkey: req.merchant_pubkey,
            buyer_pubkey: req.buyer_pubkey,
            arbiter_pubkey: req.arbiter_pubkey,
            property_id: req.property_id,
            asset_symbol: req.asset_symbol,
            amount_atomic: req.amount_atomic,
            protection_fee_atomic: req.protection_fee_atomic,
            rail: req.rail,
            status: initial_status,
            claim_reason: None,
            created_at_unix: req.now_unix,
            updated_at_unix: req.now_unix,
            receipt_id,
            funding_outpoint: None,
            settlement_evidence: None,
            memo_hash,
            journal_seq: None,
            chat_messages: Vec::new(),
        };

        let view = if let Some(win) = req.undo_window_secs {
            let finalizes_at_unix = req
                .now_unix
                .checked_add(win)
                .ok_or_else(|| "undo finalizes_at_unix overflow".to_string())?;
            let hold = UndoHoldEntry {
                order_id,
                created_at_unix: req.now_unix,
                undo_window_secs: win,
                finalizes_at_unix,
            };
            let v = Self::build_order_view(&stored, Some(&hold), req.now_unix);
            inner.undo_holds.push(hold);
            inner.orders.push(stored);
            v
        } else {
            let v = Self::build_order_view(&stored, None, req.now_unix);
            inner.orders.push(stored);
            v
        };

        Ok(view)
    }

    /// Explicitly confirm verified funding & dual-signed settlement evidence (`DirectTradeReceipt`
    /// or `TradeReceipt`) for an order in `PendingPayment`, transitioning it to `Paid` and
    /// committing the real `funding_outpoint` to the `SettlementJournal`.
    pub fn confirm_order_funding(
        &self,
        req: ConfirmOrderFundingRequest,
    ) -> Result<CommerceOrderView, String> {
        if req.now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        if req.funding_outpoint.txid == [0u8; 32] {
            return Err("funding_outpoint.txid must be non-zero".to_string());
        }

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "commerce hub lock poisoned".to_string())?;
        Self::finalize_matured_locked(&mut inner, req.now_unix)?;

        if inner
            .orders
            .iter()
            .any(|o| o.funding_outpoint.as_ref() == Some(&req.funding_outpoint))
        {
            return Err(format!(
                "funding_outpoint {}:{} is already bound to another order",
                hex::encode(&req.funding_outpoint.txid),
                req.funding_outpoint.vout
            ));
        }

        let pos = inner
            .orders
            .iter()
            .position(|o| o.order_id == req.order_id)
            .ok_or_else(|| format!("order '{}' not found", req.order_id))?;

        if inner.orders[pos].status != OrderStatus::PendingPayment {
            return Err(format!(
                "cannot confirm funding for order '{}' in state {} (must be PendingPayment)",
                req.order_id,
                inner.orders[pos].status.as_str()
            ));
        }

        req.evidence.verify_for_order(
            &req.funding_outpoint,
            &inner.orders[pos].merchant_pubkey,
            &inner.orders[pos].buyer_pubkey,
            inner.orders[pos].arbiter_pubkey,
            inner.orders[pos].property_id,
            inner.orders[pos].amount_atomic,
        )?;

        let mut updated = inner.orders[pos].clone();
        updated.funding_outpoint = Some(req.funding_outpoint);
        updated.settlement_evidence = Some(req.evidence);
        updated.status = OrderStatus::Paid;
        updated.updated_at_unix = req.now_unix;
        Self::post_order_to_journal(&mut inner.journal, &mut updated)?;
        let view = Self::build_order_view(&updated, None, req.now_unix);
        inner.orders[pos] = updated;
        Ok(view)
    }

    /// 1-tap Undo of a queued reversible order while `now_unix < finalizes_at_unix`.
    /// Fails closed if the window has already expired (`now_unix >= finalizes_at_unix`).
    pub fn undo_pending_order(
        &self,
        order_id: &str,
        now_unix: u64,
    ) -> Result<CommerceOrderView, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "commerce hub lock poisoned".to_string())?;

        // Check whether this order had a hold that already matured at `now_unix`!
        let hold_pos = inner.undo_holds.iter().position(|h| h.order_id == order_id);
        if let Some(h_idx) = hold_pos {
            if now_unix >= inner.undo_holds[h_idx].finalizes_at_unix {
                Self::finalize_matured_locked(&mut inner, now_unix)?;
                return Err(
                    "Undo window has expired; payment is already finalized and cannot be reversed"
                        .to_string(),
                );
            }
            inner.undo_holds.remove(h_idx);
            let order = inner
                .orders
                .iter_mut()
                .find(|o| o.order_id == order_id)
                .ok_or_else(|| format!("order '{}' not found", order_id))?;
            order.status = OrderStatus::CancelledUndo;
            order.updated_at_unix = now_unix;
            return Ok(Self::build_order_view(order, None, now_unix));
        }

        Self::finalize_matured_locked(&mut inner, now_unix)?;
        match inner.orders.iter().find(|o| o.order_id == order_id) {
            Some(o) if o.status == OrderStatus::CancelledUndo => {
                Err("order was already reversed".to_string())
            }
            Some(_) => Err(
                "order has no active Undo window (already finalized and non-reversible)"
                    .to_string(),
            ),
            None => Err(format!("order '{}' not found", order_id)),
        }
    }

    pub fn mark_shipped(&self, order_id: &str, now_unix: u64) -> Result<CommerceOrderView, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "commerce hub lock poisoned".to_string())?;
        Self::finalize_matured_locked(&mut inner, now_unix)?;
        let order = inner
            .orders
            .iter_mut()
            .find(|o| o.order_id == order_id)
            .ok_or_else(|| format!("order '{}' not found", order_id))?;
        if order.status != OrderStatus::Paid {
            return Err(format!(
                "cannot mark order '{}' as Shipped while in state {} (never ship against a pending reversible hold!)",
                order_id,
                order.status.as_str()
            ));
        }
        order.status = OrderStatus::Shipped;
        order.updated_at_unix = now_unix;
        Ok(Self::build_order_view(order, None, now_unix))
    }

    /// 1-tap Confirm Delivery (`Paid` / `Shipped` / `ClaimOpened` -> `Delivered`).
    pub fn confirm_delivery(
        &self,
        order_id: &str,
        now_unix: u64,
    ) -> Result<CommerceOrderView, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "commerce hub lock poisoned".to_string())?;
        Self::finalize_matured_locked(&mut inner, now_unix)?;
        let order = inner
            .orders
            .iter_mut()
            .find(|o| o.order_id == order_id)
            .ok_or_else(|| format!("order '{}' not found", order_id))?;
        if !matches!(
            order.status,
            OrderStatus::Paid | OrderStatus::Shipped | OrderStatus::ClaimOpened
        ) {
            return Err(format!(
                "cannot confirm delivery for order '{}' in state {}",
                order_id,
                order.status.as_str()
            ));
        }
        order.status = OrderStatus::Delivered;
        order.updated_at_unix = now_unix;
        Ok(Self::build_order_view(order, None, now_unix))
    }

    /// 1-tap Open Claim (`Paid` / `Shipped` -> `ClaimOpened`).
    pub fn open_claim(
        &self,
        order_id: &str,
        reason: &str,
        now_unix: u64,
    ) -> Result<CommerceOrderView, String> {
        if reason.trim().is_empty()
            || reason.len() > MAX_CLAIM_REASON_BYTES
            || has_non_ws_control_chars(reason)
        {
            return Err(format!(
                "claim reason must be 1..={} printable bytes",
                MAX_CLAIM_REASON_BYTES
            ));
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "commerce hub lock poisoned".to_string())?;
        Self::finalize_matured_locked(&mut inner, now_unix)?;
        let order = inner
            .orders
            .iter_mut()
            .find(|o| o.order_id == order_id)
            .ok_or_else(|| format!("order '{}' not found", order_id))?;
        if !matches!(order.status, OrderStatus::Paid | OrderStatus::Shipped) {
            return Err(format!(
                "cannot open claim for order '{}' in state {}",
                order_id,
                order.status.as_str()
            ));
        }
        order.status = OrderStatus::ClaimOpened;
        order.claim_reason = Some(reason.to_string());
        order.updated_at_unix = now_unix;
        Ok(Self::build_order_view(order, None, now_unix))
    }

    /// Trigger Buyer Protection 7-day unshipped auto-refund or dispute refund.
    pub fn mark_protected_refund(
        &self,
        order_id: &str,
        auto_timeout: bool,
        now_unix: u64,
    ) -> Result<CommerceOrderView, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "commerce hub lock poisoned".to_string())?;
        Self::finalize_matured_locked(&mut inner, now_unix)?;
        let order = inner
            .orders
            .iter_mut()
            .find(|o| o.order_id == order_id)
            .ok_or_else(|| format!("order '{}' not found", order_id))?;
        if !matches!(
            order.status,
            OrderStatus::Paid | OrderStatus::ClaimOpened | OrderStatus::ProtectedAutoRefund
        ) {
            return Err(format!(
                "cannot refund order '{}' in state {}",
                order_id,
                order.status.as_str()
            ));
        }
        order.status = if auto_timeout {
            OrderStatus::ProtectedAutoRefund
        } else {
            OrderStatus::Refunded
        };
        order.updated_at_unix = now_unix;
        Ok(Self::build_order_view(order, None, now_unix))
    }

    /// Append a verified E2EE [`PrivateCommerceEnvelope`] message to an order's encrypted thread.
    pub fn append_chat_envelope(
        &self,
        order_id: &str,
        category: &str,
        envelope: PrivateCommerceEnvelope,
        now_unix: u64,
    ) -> Result<OrderChatMessage, String> {
        if !valid_ascii_token(category, 32) {
            return Err("chat category must be 1..=32 ASCII token chars".to_string());
        }
        if envelope.version != 1 {
            return Err(format!(
                "unsupported PrivateCommerceEnvelope version {}",
                envelope.version
            ));
        }
        if envelope.nonce.iter().all(|&b| b == 0) {
            return Err("envelope nonce must be non-zero".to_string());
        }
        if envelope.ciphertext.is_empty() || envelope.ciphertext.len() > MAX_COMMERCE_MEMO_BYTES {
            return Err(format!(
                "envelope ciphertext must be 1..={} bytes",
                MAX_COMMERCE_MEMO_BYTES
            ));
        }
        validate_compressed_pubkey(&envelope.sender_pubkey)?;
        validate_compressed_pubkey(&envelope.recipient_pubkey)?;
        if envelope.sender_pubkey == envelope.recipient_pubkey {
            return Err("envelope sender_pubkey and recipient_pubkey must be distinct".to_string());
        }

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "commerce hub lock poisoned".to_string())?;
        Self::finalize_matured_locked(&mut inner, now_unix)?;
        let order = inner
            .orders
            .iter_mut()
            .find(|o| o.order_id == order_id)
            .ok_or_else(|| format!("order '{}' not found", order_id))?;

        if order.chat_messages.len() >= MAX_CHAT_MESSAGES_PER_ORDER {
            return Err(format!(
                "order '{}' E2EE chat limit ({}) reached",
                order_id, MAX_CHAT_MESSAGES_PER_ORDER
            ));
        }

        let is_participant = |pk: &[u8; 33]| -> bool {
            *pk == order.buyer_pubkey
                || *pk == order.merchant_pubkey
                || order.arbiter_pubkey.as_ref() == Some(pk)
        };
        if !is_participant(&envelope.sender_pubkey) || !is_participant(&envelope.recipient_pubkey) {
            return Err(
                "E2EE chat envelope sender and recipient must be participants in this order"
                    .to_string(),
            );
        }

        let msg = OrderChatMessage {
            msg_index: order.chat_messages.len(),
            category: category.to_string(),
            sent_at_unix: now_unix,
            envelope,
        };
        order.chat_messages.push(msg.clone());
        order.updated_at_unix = now_unix;
        Ok(msg)
    }

    /// Export & offline-verify a single-order [`SelectiveReceiptProof`] proving
    /// `"Paid <amount> <asset> to <merchant>"` for warranty or tax accounting without exposing
    /// wallet balance or sibling orders in the `SettlementJournal`.
    ///
    /// Fails closed unless:
    /// 1. The order is funded (`Paid`, `Shipped`, or `Delivered`) with a verified `funding_outpoint`
    ///    and dual-signed `DirectTradeReceipt`/`TradeReceipt` evidence (re-verified on export).
    /// 2. Distinct caller-supplied witness & receipt-signer keys verify against caller-pinned
    ///    `trusted_witness_pubkey` and `trusted_receipt_signer_pubkey` (zero throwaway keys!).
    pub fn export_selective_receipt_proof(
        &self,
        req: ExportSelectiveReceiptRequest,
    ) -> Result<VerifiedOrderReceiptBundle, String> {
        if req.now_unix == 0 {
            return Err("now_unix must be > 0".to_string());
        }
        validate_compressed_pubkey(&req.trusted_witness_pubkey)
            .map_err(|e| format!("invalid trusted_witness_pubkey: {}", e))?;
        validate_compressed_pubkey(&req.trusted_receipt_signer_pubkey)
            .map_err(|e| format!("invalid trusted_receipt_signer_pubkey: {}", e))?;
        if req.trusted_witness_pubkey == req.trusted_receipt_signer_pubkey {
            return Err(
                "trusted_witness_pubkey and trusted_receipt_signer_pubkey must be distinct"
                    .to_string(),
            );
        }
        if req.witness_sk.compressed_pubkey() == req.receipt_signer_sk.compressed_pubkey() {
            return Err("witness_sk and receipt_signer_sk must be distinct".to_string());
        }

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "commerce hub lock poisoned".to_string())?;
        Self::finalize_matured_locked(&mut inner, req.now_unix)?;

        let order = inner
            .orders
            .iter()
            .find(|o| o.order_id == req.order_id)
            .cloned()
            .ok_or_else(|| format!("order '{}' not found", req.order_id))?;

        if !matches!(
            order.status,
            OrderStatus::Paid | OrderStatus::Shipped | OrderStatus::Delivered
        ) {
            return Err(format!(
                "order '{}' is in state {} and cannot export a paid receipt proof",
                req.order_id,
                order.status.as_str()
            ));
        }

        let funding_outpoint = order.funding_outpoint.clone().ok_or_else(|| {
            format!(
                "order '{}' lacks a verified funding_outpoint; confirm funding first",
                req.order_id
            )
        })?;
        let evidence = order.settlement_evidence.as_ref().ok_or_else(|| {
            format!(
                "order '{}' lacks verified DirectTradeReceipt/TradeReceipt settlement evidence",
                req.order_id
            )
        })?;
        evidence.verify_for_order(
            &funding_outpoint,
            &order.merchant_pubkey,
            &order.buyer_pubkey,
            order.arbiter_pubkey,
            order.property_id,
            order.amount_atomic,
        )?;

        let Some(seq) = order.journal_seq else {
            return Err(format!(
                "order '{}' has not been committed to the SettlementJournal yet",
                req.order_id
            ));
        };

        let witness_manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
            key_id: "pinned-witness-v1".to_string(),
            generation: 1,
            pubkey: req.trusted_witness_pubkey,
        })
        .map_err(|e| format!("invalid caller-pinned witness manifest: {}", e))?;

        let total_entries = inner.journal.len();
        let checkpoint = SignedWitnessCheckpoint::sign_v1(
            &inner.journal,
            total_entries,
            req.now_unix,
            &req.witness_sk,
        )
        .map_err(|e| format!("failed signing journal witness checkpoint: {}", e))?;

        let mut pol_pre = Vec::with_capacity(128);
        pol_pre.extend_from_slice(ORDER_POLICY_DOMAIN);
        push_len_prefixed_u32(&mut pol_pre, order.order_id.as_bytes());
        pol_pre.extend_from_slice(&order.merchant_pubkey);
        let mut policy_hash = sha256(&pol_pre);
        if policy_hash == [0u8; 32] {
            policy_hash[31] = 1;
        }

        let total_amount = order
            .amount_atomic
            .checked_add(order.protection_fee_atomic)
            .ok_or_else(|| "receipt total_amount overflow".to_string())?;

        let proof = sign_and_export_selective_receipt_proof(
            &inner.journal,
            &checkpoint,
            &witness_manifest,
            order.receipt_id,
            funding_outpoint.clone(),
            order.property_id,
            policy_hash,
            total_amount,
            0,
            order.amount_atomic,
            order.protection_fee_atomic,
            vec![seq],
            req.now_unix,
            &req.receipt_signer_sk,
        )
        .map_err(|e| format!("selective receipt export failed: {}", e))?;

        verify_offline_receipt_proof(
            &proof,
            &[req.trusted_receipt_signer_pubkey],
            &witness_manifest,
        )
        .map_err(|e| format!("offline selective receipt verification failed: {}", e))?;

        if proof.disclosed_entries.first().is_none() {
            return Err("SelectiveReceiptProof contains zero disclosed entries".to_string());
        }

        let statement = format!(
            "Paid {} {} to {} ({})",
            format_atomic_8(order.amount_atomic),
            order.asset_symbol,
            order.merchant_label,
            hex::encode(&order.merchant_pubkey)
        );

        Ok(VerifiedOrderReceiptBundle {
            order_id: order.order_id,
            statement,
            merchant_label: order.merchant_label,
            merchant_pubkey: order.merchant_pubkey,
            asset_symbol: order.asset_symbol,
            amount_atomic: order.amount_atomic,
            protection_fee_atomic: order.protection_fee_atomic,
            funding_outpoint,
            offline_verified: true,
            total_journal_entries: total_entries,
            disclosed_entries_count: proof.disclosed_entries.len(),
            sibling_orders_hidden: total_entries.saturating_sub(proof.disclosed_entries.len()),
            proof,
            receipt_signer_pubkey: req.trusted_receipt_signer_pubkey,
            trusted_witness_pubkey: req.trusted_witness_pubkey,
            witness_manifest,
        })
    }

    /// List all orders (with live Undo hold countdowns and explicit `recipient_spendable: false`
    /// while pending reversible) and active Undo holds.
    pub fn list_orders(&self, now_unix: u64) -> Result<(Vec<CommerceOrderView>, Vec<UndoHoldEntry>), String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "commerce hub lock poisoned".to_string())?;
        Self::finalize_matured_locked(&mut inner, now_unix)?;

        let views: Vec<CommerceOrderView> = inner
            .orders
            .iter()
            .map(|o| {
                let hold = inner.undo_holds.iter().find(|h| h.order_id == o.order_id);
                Self::build_order_view(o, hold, now_unix)
            })
            .collect();
        Ok((views, inner.undo_holds.clone()))
    }

    /// Export all orders as a CPA-safe RFC-4180 CSV document with formula-injection neutralization.
    pub fn export_orders_csv(&self, now_unix: u64) -> Result<String, String> {
        let (views, _) = self.list_orders(now_unix)?;
        let mut out = String::from(
            "\"order_id\",\"created_at_unix\",\"status\",\"recipient_spendable\",\"recipient_display_status\",\"merchant_label\",\"merchant_pubkey\",\"asset_symbol\",\"amount_decimal\",\"amount_atomic\",\"protection_fee_atomic\",\"rail\",\"claim_reason\"\r\n",
        );
        for v in views {
            let cells = [
                sanitize_csv_cell(&v.order_id),
                sanitize_csv_cell(&v.created_at_unix.to_string()),
                sanitize_csv_cell(v.status.as_str()),
                sanitize_csv_cell(if v.recipient_spendable { "true" } else { "false" }),
                sanitize_csv_cell(&v.recipient_display_status),
                sanitize_csv_cell(&v.merchant_label),
                sanitize_csv_cell(&hex::encode(&v.merchant_pubkey)),
                sanitize_csv_cell(&v.asset_symbol),
                sanitize_csv_cell(&v.amount_decimal),
                sanitize_csv_cell(&v.amount_atomic.to_string()),
                sanitize_csv_cell(&v.protection_fee_atomic.to_string()),
                sanitize_csv_cell(&v.rail),
                sanitize_csv_cell(v.claim_reason.as_deref().unwrap_or("")),
            ];
            out.push_str(&cells.join(","));
            out.push_str("\r\n");
        }
        Ok(out)
    }
}

// ===========================================================================
// Strict Zero-Dependency RFC 8259 JSON AST Parser for Commerce HTTP Handlers
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum JVal {
    Str(String),
    Num(String),
    Bool(bool),
    Null,
    Array(Vec<JVal>),
    Object(Vec<(String, JVal)>),
}

struct JParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid UTF-8 in \\uXXXX".to_string())?;
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("non-hex digit in \\uXXXX".to_string());
        }
        let v = u16::from_str_radix(s, 16).map_err(|_| "invalid \\uXXXX".to_string())?;
        self.pos += 4;
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err("expected JSON string".to_string());
        }
        self.pos += 1;
        let mut out = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return String::from_utf8(out)
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string());
            }
            if b < 0x20 {
                return Err("unescaped control char in JSON string".to_string());
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated JSON string escape".to_string());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err("unpaired high surrogate".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate".to_string());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            char::from_u32(cp).ok_or_else(|| "invalid scalar".to_string())?
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unpaired low surrogate".to_string());
                        } else {
                            char::from_u32(code as u32)
                                .ok_or_else(|| "invalid scalar".to_string())?
                        };
                        let mut ubuf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut ubuf).as_bytes());
                    }
                    _ => return Err("invalid escape in JSON string".to_string()),
                }
            } else {
                out.push(b);
                self.pos += 1;
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return Err("truncated JSON number".to_string());
        }
        match self.bytes[self.pos] {
            b'0' => {
                self.pos += 1;
                if self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    return Err("leading zero in JSON number".to_string());
                }
            }
            b'1'..=b'9' => {
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".to_string()),
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            let fstart = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == fstart {
                return Err("trailing decimal point in JSON number".to_string());
            }
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth limit exceeded".to_string());
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err("unexpected end of JSON".to_string());
        }
        match self.bytes[self.pos] {
            b'"' => Ok(JVal::Str(self.parse_string()?)),
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b't' if self.src[self.pos..].starts_with("true") => {
                self.pos += 4;
                Ok(JVal::Bool(true))
            }
            b'f' if self.src[self.pos..].starts_with("false") => {
                self.pos += 5;
                Ok(JVal::Bool(false))
            }
            b'n' if self.src[self.pos..].starts_with("null") => {
                self.pos += 4;
                Ok(JVal::Null)
            }
            b'-' | b'0'..=b'9' => Ok(JVal::Num(self.parse_number()?)),
            _ => Err("unexpected JSON token".to_string()),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JVal, String> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
            self.pos += 1;
            return Ok(JVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("unterminated JSON array".to_string());
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Ok(JVal::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JVal, String> {
        self.pos += 1;
        self.skip_ws();
        let mut entries: Vec<(String, JVal)> = Vec::new();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
            self.pos += 1;
            return Ok(JVal::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if entries.iter().any(|(k, _)| k == &key) {
                return Err(format!("duplicate JSON key '{}'", key));
            }
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                return Err("expected ':' after JSON key".to_string());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("unterminated JSON object".to_string());
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Ok(JVal::Object(entries));
                }
                _ => return Err("expected ',' or '}' in JSON object".to_string()),
            }
        }
    }
}

fn parse_json_obj(body: &str) -> Result<Vec<(String, JVal)>, String> {
    let mut p = JParser::new(body);
    let val = p.parse_value(1)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing characters after JSON object".to_string());
    }
    match val {
        JVal::Object(entries) => Ok(entries),
        _ => Err("expected top-level JSON object".to_string()),
    }
}

fn obj_get<'a>(obj: &'a [(String, JVal)], key: &str) -> Option<&'a JVal> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn obj_str<'a>(obj: &'a [(String, JVal)], key: &str) -> Result<Option<&'a str>, String> {
    match obj_get(obj, key) {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Str(s)) => Ok(Some(s.as_str())),
        _ => Err(format!("'{}' must be a string", key)),
    }
}

fn obj_req_str<'a>(obj: &'a [(String, JVal)], key: &str) -> Result<&'a str, String> {
    obj_str(obj, key)?.ok_or_else(|| format!("missing required field '{}'", key))
}

fn obj_u64(obj: &[(String, JVal)], key: &str) -> Result<Option<u64>, String> {
    match obj_get(obj, key) {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Num(s)) => {
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("'{}' must be a non-negative integer", key));
            }
            s.parse::<u64>()
                .map(Some)
                .map_err(|_| format!("'{}' overflows u64", key))
        }
        Some(JVal::Str(s)) => {
            if !s.bytes().all(|b| b.is_ascii_digit()) || s.is_empty() {
                return Err(format!("'{}' string must contain digits only", key));
            }
            s.parse::<u64>()
                .map(Some)
                .map_err(|_| format!("'{}' overflows u64", key))
        }
        _ => Err(format!("'{}' must be an unsigned integer", key)),
    }
}

fn obj_u128(obj: &[(String, JVal)], key: &str) -> Result<Option<u128>, String> {
    match obj_get(obj, key) {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Num(s)) | Some(JVal::Str(s)) => {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("'{}' must be a non-negative integer", key));
            }
            s.parse::<u128>()
                .map(Some)
                .map_err(|_| format!("'{}' overflows u128", key))
        }
        _ => Err(format!("'{}' must be an unsigned integer", key)),
    }
}

fn obj_bool(obj: &[(String, JVal)], key: &str) -> Result<Option<bool>, String> {
    match obj_get(obj, key) {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Bool(b)) => Ok(Some(*b)),
        _ => Err(format!("'{}' must be a boolean", key)),
    }
}

fn parse_trade_receipt_from_jval(val: &JVal) -> Result<TradeReceipt, String> {
    let JVal::Object(o) = val else {
        return Err("receipt entry must be a JSON object".to_string());
    };
    let funding_txid = decode_hash_32(obj_req_str(o, "funding_txid")?, "funding_txid")?;
    let settlement_txid = decode_hash_32(obj_req_str(o, "settlement_txid")?, "settlement_txid")?;
    let property_id = obj_u64(o, "property_id")?
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| "missing or invalid receipt property_id".to_string())?;
    let amount = obj_u64(o, "amount")?.ok_or_else(|| "missing receipt amount".to_string())?;
    let buyer_pubkey = decode_pubkey_33(obj_req_str(o, "buyer_pubkey")?, "buyer_pubkey")?;
    let seller_pubkey = decode_pubkey_33(obj_req_str(o, "seller_pubkey")?, "seller_pubkey")?;
    let agent_pubkey = decode_pubkey_33(obj_req_str(o, "agent_pubkey")?, "agent_pubkey")?;
    let outcome = match obj_str(o, "outcome")?.unwrap_or("happy_path") {
        "happy_path" => ReceiptOutcome::HappyPath,
        "dispute_buyer" => ReceiptOutcome::DisputeBuyer,
        "dispute_seller" => ReceiptOutcome::DisputeSeller,
        "dispute_split" => ReceiptOutcome::DisputeSplit,
        "timeout_refund" => ReceiptOutcome::TimeoutRefund,
        other => return Err(format!("unknown receipt outcome '{}'", other)),
    };
    let mut rec = TradeReceipt::new(
        funding_txid,
        settlement_txid,
        property_id,
        amount,
        buyer_pubkey,
        seller_pubkey,
        agent_pubkey,
        outcome,
    );
    if let Some(bs) = obj_str(o, "buyer_sig")? {
        if !bs.is_empty() {
            rec.buyer_sig = Some(hex::decode(bs).map_err(|_| "invalid buyer_sig hex".to_string())?);
        }
    }
    if let Some(ss) = obj_str(o, "seller_sig")? {
        if !ss.is_empty() {
            rec.seller_sig =
                Some(hex::decode(ss).map_err(|_| "invalid seller_sig hex".to_string())?);
        }
    }
    if let Some(asig) = obj_str(o, "agent_sig")? {
        if !asig.is_empty() {
            rec.agent_sig =
                Some(hex::decode(asig).map_err(|_| "invalid agent_sig hex".to_string())?);
        }
    }
    Ok(rec)
}

fn parse_signed_seller_l1_badge(val: &JVal) -> Result<SignedSellerL1Badge, String> {
    let owned_obj;
    let o: &[(String, JVal)] = match val {
        JVal::Object(entries) => entries.as_slice(),
        JVal::Str(raw) => {
            if raw.len() > 8_192 {
                return Err("signed_badge JSON exceeds 8192 byte cap".to_string());
            }
            owned_obj = parse_json_obj(raw)?;
            owned_obj.as_slice()
        }
        _ => {
            return Err(
                "'signed_badge' must be a signed MCBG-L1-V1 JSON object (or JSON string)"
                    .to_string(),
            );
        }
    };

    let network_tag = obj_req_str(o, "network_tag")?.to_string();
    let scope_id = obj_req_str(o, "scope_id")?.to_string();
    let epoch = obj_u64(o, "epoch")?.ok_or_else(|| "missing badge 'epoch'".to_string())?;
    let block_height = obj_u64(o, "block_height")?
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| "missing or invalid badge 'block_height'".to_string())?;
    let min_age_blocks = obj_u64(o, "min_age_blocks")?
        .unwrap_or(0)
        .try_into()
        .map_err(|_| "badge 'min_age_blocks' overflows u32".to_string())?;
    let tier = SellerBadgeTier::parse(obj_req_str(o, "tier")?)?;
    let handle = obj_str(o, "handle")?.unwrap_or("").to_string();
    let holder_pubkey_xonly =
        decode_hash_32(obj_req_str(o, "holder_pubkey_xonly")?, "holder_pubkey_xonly")?;
    let posting_pubkey_xonly = decode_hash_32(
        obj_req_str(o, "posting_pubkey_xonly")?,
        "posting_pubkey_xonly",
    )?;
    let signature = decode_sig_64(obj_req_str(o, "signature")?, "signature")?;

    Ok(SignedSellerL1Badge {
        network_tag,
        scope_id,
        epoch,
        block_height,
        min_age_blocks,
        tier,
        handle,
        holder_pubkey_xonly,
        posting_pubkey_xonly,
        signature,
    })
}

fn parse_direct_trade_receipt_from_jval(val: &JVal) -> Result<DirectTradeReceipt, String> {
    let JVal::Object(o) = val else {
        return Err("settlement_receipt must be a JSON object".to_string());
    };
    let mode = match obj_str(o, "mode")?.unwrap_or("direct_payment") {
        "direct_payment" => TradeSettlementMode::DirectPayment,
        "optional_insured_escrow" => TradeSettlementMode::OptionalInsuredEscrow,
        "free_sample" => TradeSettlementMode::FreeSample,
        other => return Err(format!("unknown DirectTradeReceipt mode '{}'", other)),
    };
    let payment_txid = match obj_str(o, "payment_txid")? {
        Some(h) if !h.trim().is_empty() => Some(decode_hash_32(h, "payment_txid")?),
        _ => None,
    };
    let sample_reference = match obj_str(o, "sample_reference")? {
        Some(h) if !h.trim().is_empty() => Some(decode_hash_32(h, "sample_reference")?),
        _ => None,
    };
    let property_id = obj_u64(o, "property_id")?
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| "missing or invalid direct receipt property_id".to_string())?;
    let amount =
        obj_u64(o, "amount")?.ok_or_else(|| "missing direct receipt amount".to_string())?;
    let insurance_cap_willets = obj_u64(o, "insurance_cap_willets")?.unwrap_or(0);
    let buyer_pubkey = decode_pubkey_33(obj_req_str(o, "buyer_pubkey")?, "buyer_pubkey")?;
    let seller_pubkey = decode_pubkey_33(obj_req_str(o, "seller_pubkey")?, "seller_pubkey")?;
    let agent_pubkey = match obj_str(o, "agent_pubkey")? {
        Some(pk) if !pk.trim().is_empty() => Some(decode_pubkey_33(pk, "agent_pubkey")?),
        _ => None,
    };
    let outcome = match obj_str(o, "outcome")?.unwrap_or("happy_path") {
        "happy_path" => ReceiptOutcome::HappyPath,
        "dispute_buyer" => ReceiptOutcome::DisputeBuyer,
        "dispute_seller" => ReceiptOutcome::DisputeSeller,
        "dispute_split" => ReceiptOutcome::DisputeSplit,
        "timeout_refund" => ReceiptOutcome::TimeoutRefund,
        other => return Err(format!("unknown receipt outcome '{}'", other)),
    };
    let buyer_sig = match obj_str(o, "buyer_sig")? {
        Some(bs) if !bs.is_empty() => {
            Some(hex::decode(bs).map_err(|_| "invalid buyer_sig hex".to_string())?)
        }
        _ => None,
    };
    let seller_sig = match obj_str(o, "seller_sig")? {
        Some(ss) if !ss.is_empty() => {
            Some(hex::decode(ss).map_err(|_| "invalid seller_sig hex".to_string())?)
        }
        _ => None,
    };
    let agent_sig = match obj_str(o, "agent_sig")? {
        Some(asig) if !asig.is_empty() => {
            Some(hex::decode(asig).map_err(|_| "invalid agent_sig hex".to_string())?)
        }
        _ => None,
    };
    let version = obj_u64(o, "version")?
        .unwrap_or(1)
        .try_into()
        .map_err(|_| "receipt version out of range".to_string())?;
    Ok(DirectTradeReceipt {
        version,
        mode,
        payment_txid,
        sample_reference,
        property_id,
        amount,
        insurance_cap_willets,
        buyer_pubkey,
        seller_pubkey,
        agent_pubkey,
        outcome,
        buyer_sig,
        seller_sig,
        agent_sig,
    })
}

fn parse_order_settlement_evidence(val: &JVal) -> Result<OrderSettlementEvidence, String> {
    let JVal::Object(o) = val else {
        return Err("'settlement_receipt' must be a JSON object".to_string());
    };
    let kind = obj_str(o, "kind")?;
    if kind == Some("escrow")
        || (kind.is_none()
            && obj_get(o, "funding_txid").is_some()
            && obj_get(o, "settlement_txid").is_some())
    {
        Ok(OrderSettlementEvidence::Escrow(parse_trade_receipt_from_jval(val)?))
    } else {
        Ok(OrderSettlementEvidence::Direct(
            parse_direct_trade_receipt_from_jval(val)?,
        ))
    }
}

// ===========================================================================
// HTTP JSON Handlers wired into `mastercoin-desktop/src/lib.rs`
// ===========================================================================

/// `POST /api/v1/commerce/checkout/evaluate` — Trust-Adaptive 1-Tap Checkout + Zero-Gas Router.
pub fn handle_commerce_checkout_evaluate(
    body: &str,
    wot_graph: &WotGraph,
) -> Result<String, String> {
    let obj = parse_json_obj(body)?;
    let uri = obj_req_str(&obj, "uri")?;
    let now_unix = obj_u64(&obj, "now_unix")?.unwrap_or_else(current_unix_secs);

    // Fail closed if caller attempts to spoof an unverified bare `badge_tier` string!
    if let Some(raw_tier) = obj_get(&obj, "badge_tier") {
        let is_empty_or_null = match raw_tier {
            JVal::Null => true,
            JVal::Str(s) => s.trim().is_empty(),
            _ => false,
        };
        if !is_empty_or_null {
            return Err(
                "unverified bare 'badge_tier' is rejected; supply a cryptographically signed 'signed_badge' (MCBG-L1-V1 BIP-340 Schnorr attestation)"
                    .to_string(),
            );
        }
    }

    let signed_badge = match obj_get(&obj, "signed_badge") {
        None | Some(JVal::Null) => None,
        Some(JVal::Str(s)) if s.trim().is_empty() => None,
        Some(val) => Some(parse_signed_seller_l1_badge(val)?),
    };
    let direct_pay_limit = obj_u128(&obj, "direct_pay_limit_atomic")?
        .unwrap_or(DEFAULT_DIRECT_PAY_LIMIT_ATOMIC);

    let mut receipts = Vec::new();
    if let Some(val) = obj_get(&obj, "direct_receipts") {
        let JVal::Array(items) = val else {
            return Err("'direct_receipts' must be a JSON array".to_string());
        };
        if items.len() > 256 {
            return Err("direct_receipts exceeds 256 item cap".to_string());
        }
        for item in items {
            receipts.push(parse_trade_receipt_from_jval(item)?);
        }
    }

    let (link, strip) = evaluate_checkout_trust(
        uri,
        now_unix,
        wot_graph,
        &receipts,
        signed_badge.as_ref(),
        direct_pay_limit,
    )?;

    let buyer_pay_asset = obj_str(&obj, "buyer_pay_asset")?
        .unwrap_or(link.settle_asset.as_str())
        .to_string();
    let buyer_asset_balance_atomic = obj_u128(&obj, "buyer_asset_balance_atomic")?
        .unwrap_or(link.amount_atomic.saturating_mul(2).max(1_000_000_000));
    let buyer_btc_gas_sats = obj_u64(&obj, "buyer_btc_gas_sats")?.unwrap_or(0);
    let swap_rate = obj_u128(&obj, "swap_rate_pay_per_settle_e8")?;
    let max_slippage_bps = obj_u64(&obj, "max_slippage_bps")?
        .map(|v| u16::try_from(v).map_err(|_| "max_slippage_bps out of range".to_string()))
        .transpose()?
        .unwrap_or(DEFAULT_MAX_SLIPPAGE_BPS);

    let plan_input = ZeroGasCheckoutInput {
        buyer_pay_asset,
        buyer_asset_balance_atomic,
        buyer_btc_gas_sats,
        swap_rate_pay_per_settle_e8: swap_rate,
        max_slippage_bps,
        protection_fee_bps: strip.buyer_protection_fee_bps,
    };
    let plan = plan_zero_gas_checkout(&link, &plan_input)?;

    Ok(format!(
        "{{\"ok\":true,\"trust_strip\":{},\"checkout_plan\":{}}}",
        strip.to_json(),
        plan.to_json()
    ))
}

/// `POST /api/v1/commerce/pos/invoice` — Instant Merchant POS signed URI + SVG QR + Auto-Splits.
pub fn handle_commerce_pos_invoice(body: &str, default_network: &str) -> Result<String, String> {
    let obj = parse_json_obj(body)?;
    let network_name = obj_str(&obj, "network")?.unwrap_or(default_network);
    let net = parse_network_name(network_name)?;
    let merchant_sk = match obj_str(&obj, "merchant_sk_hex")? {
        Some(sk_hex) if !sk_hex.trim().is_empty() => {
            decode_secret_key(sk_hex, net, "merchant_sk_hex")?
        }
        _ => fresh_ephemeral_seckey(net)?,
    };
    let settle_asset = obj_str(&obj, "settle_asset")?.unwrap_or("sUSDT").to_string();
    let amount_decimal = obj_req_str(&obj, "amount_decimal")?.to_string();
    let invoice_label = obj_str(&obj, "invoice_label")?
        .unwrap_or("POS Checkout")
        .to_string();
    let merchant_payout_address = obj_req_str(&obj, "merchant_payout_address")?.to_string();
    let now_unix = obj_u64(&obj, "now_unix")?.unwrap_or_else(current_unix_secs);
    let ttl_secs = obj_u64(&obj, "ttl_secs")?.unwrap_or(3_600).clamp(60, 604_800);
    let expires_at_unix = obj_u64(&obj, "expires_at_unix")?
        .unwrap_or_else(|| now_unix.saturating_add(ttl_secs));

    let mut accepted_rails = Vec::new();
    if let Some(val) = obj_get(&obj, "accepted_rails") {
        let JVal::Array(arr) = val else {
            return Err("'accepted_rails' must be an array of strings".to_string());
        };
        if arr.len() > 16 {
            return Err("accepted_rails exceeds 16 entries".to_string());
        }
        for item in arr {
            let JVal::Str(r) = item else {
                return Err("accepted_rails entries must be strings".to_string());
            };
            accepted_rails.push(r.clone());
        }
    }

    let mut splits = Vec::new();
    if let Some(val) = obj_get(&obj, "splits") {
        let JVal::Array(arr) = val else {
            return Err("'splits' must be a JSON array".to_string());
        };
        if arr.len() > MAX_POS_SPLIT_RULES {
            return Err(format!("splits exceeds {} cap", MAX_POS_SPLIT_RULES));
        }
        for item in arr {
            let JVal::Object(so) = item else {
                return Err("each split rule must be a JSON object".to_string());
            };
            let label = obj_req_str(so, "label")?.to_string();
            let recipient_address = obj_req_str(so, "recipient_address")?.to_string();
            let share_u64 = obj_u64(so, "share_bps")?
                .ok_or_else(|| "missing split share_bps".to_string())?;
            let share_bps = u16::try_from(share_u64)
                .map_err(|_| "split share_bps exceeds u16".to_string())?;
            splits.push(PosSplitRule {
                label,
                recipient_address,
                share_bps,
            });
        }
    }

    let bundle = create_pos_invoice(&PosInvoiceRequest {
        merchant_sk,
        network_name: network_name.to_string(),
        settle_asset,
        amount_decimal,
        invoice_label,
        merchant_payout_address,
        accepted_rails,
        splits,
        expires_at_unix,
        escrow_terms: None,
    })?;
    Ok(bundle.to_json())
}

/// `GET /api/v1/commerce/orders` — Order Hub list + active Undo holds.
pub fn handle_commerce_orders_list(hub: &CommerceHubState) -> Result<String, String> {
    let now_unix = current_unix_secs();
    let (orders, holds) = hub.list_orders(now_unix)?;
    let orders_json: Vec<String> = orders.iter().map(|o| o.to_json()).collect();
    let holds_json: Vec<String> = holds
        .iter()
        .map(|h| {
            format!(
                "{{\"order_id\":\"{}\",\"created_at_unix\":{},\"undo_window_secs\":{},\"finalizes_at_unix\":{},\"remaining_secs\":{}}}",
                escape_json(&h.order_id),
                h.created_at_unix,
                h.undo_window_secs,
                h.finalizes_at_unix,
                h.remaining_secs(now_unix),
            )
        })
        .collect();
    Ok(format!(
        "{{\"ok\":true,\"orders\":[{}],\"active_undo_holds\":[{}]}}",
        orders_json.join(","),
        holds_json.join(",")
    ))
}

/// `POST /api/v1/commerce/orders/create` — Create order with optional 45-min Undo window.
pub fn handle_commerce_orders_create(
    body: &str,
    hub: &CommerceHubState,
) -> Result<String, String> {
    let obj = parse_json_obj(body)?;
    let order_id = obj_str(&obj, "order_id")?.map(|s| s.to_string());
    let merchant_label = obj_req_str(&obj, "merchant_label")?.to_string();
    let merchant_pubkey =
        decode_pubkey_33(obj_req_str(&obj, "merchant_pubkey")?, "merchant_pubkey")?;
    let buyer_pubkey = decode_pubkey_33(obj_req_str(&obj, "buyer_pubkey")?, "buyer_pubkey")?;
    let arbiter_pubkey = match obj_str(&obj, "arbiter_pubkey")? {
        Some(s) if !s.trim().is_empty() => Some(decode_pubkey_33(s, "arbiter_pubkey")?),
        _ => None,
    };
    let property_id = obj_u64(&obj, "property_id")?
        .unwrap_or(1)
        .try_into()
        .map_err(|_| "property_id overflows u32".to_string())?;
    let asset_symbol = obj_str(&obj, "asset_symbol")?.unwrap_or("sUSDT").to_string();
    let amount_atomic = match obj_u64(&obj, "amount_atomic")? {
        Some(a) => a,
        None => {
            let dec = obj_req_str(&obj, "amount_decimal")?;
            parse_decimal_atomic_8(dec)?
        }
    };
    let protection_fee_atomic = obj_u64(&obj, "protection_fee_atomic")?.unwrap_or(0);
    let rail = obj_str(&obj, "rail")?
        .unwrap_or("zero_fee_batcher_or_shielded_pool")
        .to_string();
    let undo_window_secs = match obj_u64(&obj, "undo_window_secs")? {
        Some(0) => None,
        Some(w) => Some(w),
        None => {
            if obj_bool(&obj, "enable_oops_undo")?.unwrap_or(false) {
                Some(DEFAULT_OOPS_UNDO_WINDOW_SECS)
            } else {
                None
            }
        }
    };
    let now_unix = obj_u64(&obj, "now_unix")?.unwrap_or_else(current_unix_secs);

    let view = hub.create_order(CreateOrderRequest {
        order_id,
        merchant_label,
        merchant_pubkey,
        buyer_pubkey,
        arbiter_pubkey,
        property_id,
        asset_symbol,
        amount_atomic,
        protection_fee_atomic,
        rail,
        undo_window_secs,
        now_unix,
    })?;

    Ok(format!("{{\"ok\":true,\"order\":{}}}", view.to_json()))
}

/// `POST /api/v1/commerce/orders/undo` — 1-tap Undo within reversible window.
pub fn handle_commerce_orders_undo(
    body: &str,
    hub: &CommerceHubState,
) -> Result<String, String> {
    let obj = parse_json_obj(body)?;
    let order_id = obj_req_str(&obj, "order_id")?;
    let now_unix = obj_u64(&obj, "now_unix")?.unwrap_or_else(current_unix_secs);
    let view = hub.undo_pending_order(order_id, now_unix)?;
    Ok(format!("{{\"ok\":true,\"order\":{}}}", view.to_json()))
}

/// `POST /api/v1/commerce/orders/confirm-funding` — Confirm verified `funding_outpoint` +
/// dual-signed `DirectTradeReceipt` or `TradeReceipt` evidence (`PendingPayment` -> `Paid`).
pub fn handle_commerce_orders_confirm_funding(
    body: &str,
    hub: &CommerceHubState,
) -> Result<String, String> {
    let obj = parse_json_obj(body)?;
    let order_id = obj_req_str(&obj, "order_id")?.to_string();
    let funding_txid = decode_hash_32(obj_req_str(&obj, "funding_txid")?, "funding_txid")?;
    let funding_vout: u32 = obj_u64(&obj, "funding_vout")?
        .ok_or_else(|| "missing required field 'funding_vout'".to_string())?
        .try_into()
        .map_err(|_| "funding_vout overflows u32".to_string())?;
    let evidence_val = obj_get(&obj, "settlement_receipt")
        .ok_or_else(|| "missing required field 'settlement_receipt'".to_string())?;
    let evidence = parse_order_settlement_evidence(evidence_val)?;
    let now_unix = obj_u64(&obj, "now_unix")?.unwrap_or_else(current_unix_secs);

    let view = hub.confirm_order_funding(ConfirmOrderFundingRequest {
        order_id,
        funding_outpoint: OutPoint {
            txid: funding_txid,
            vout: funding_vout,
        },
        evidence,
        now_unix,
    })?;
    Ok(format!("{{\"ok\":true,\"order\":{}}}", view.to_json()))
}

/// `POST /api/v1/commerce/orders/status` — Confirm funding, Mark `Shipped`, 1-tap `Confirm Delivery`, `Open Claim`, or `Finalize`.
pub fn handle_commerce_orders_status(
    body: &str,
    hub: &CommerceHubState,
) -> Result<String, String> {
    let obj = parse_json_obj(body)?;
    let action = obj_req_str(&obj, "action")?;
    let now_unix = obj_u64(&obj, "now_unix")?.unwrap_or_else(current_unix_secs);

    if action.eq_ignore_ascii_case("finalize_matured") {
        let count = hub.finalize_matured_holds(now_unix)?;
        return Ok(format!(
            "{{\"ok\":true,\"finalized_count\":{}}}",
            count
        ));
    }

    if action.eq_ignore_ascii_case("confirm_funding") {
        return handle_commerce_orders_confirm_funding(body, hub);
    }

    let order_id = obj_req_str(&obj, "order_id")?;
    let view = match action.trim().to_ascii_lowercase().as_str() {
        "shipped" | "mark_shipped" => hub.mark_shipped(order_id, now_unix)?,
        "confirm_delivery" | "delivered" => hub.confirm_delivery(order_id, now_unix)?,
        "open_claim" | "claim" => {
            let reason = obj_req_str(&obj, "reason")?;
            hub.open_claim(order_id, reason, now_unix)?
        }
        "auto_refund" | "protected_auto_refund" => {
            hub.mark_protected_refund(order_id, true, now_unix)?
        }
        "refund" | "refunded" => hub.mark_protected_refund(order_id, false, now_unix)?,
        other => {
            return Err(format!(
                "unsupported order status action '{}' (expected confirm_funding, shipped, confirm_delivery, open_claim, auto_refund, refund, or finalize_matured)",
                other
            ));
        }
    };
    Ok(format!("{{\"ok\":true,\"order\":{}}}", view.to_json()))
}

/// `POST /api/v1/commerce/orders/chat` — Encrypt & append (or decrypt) E2EE `PrivateCommerceEnvelope`.
pub fn handle_commerce_orders_chat(
    body: &str,
    hub: &CommerceHubState,
) -> Result<String, String> {
    let obj = parse_json_obj(body)?;
    let action = obj_str(&obj, "action")?.unwrap_or("send");

    if action.eq_ignore_ascii_case("decrypt") || action.eq_ignore_ascii_case("open") {
        let recip_sk = decode_secret_key(
            obj_req_str(&obj, "recipient_sk_hex")?,
            Network::Mainnet,
            "recipient_sk_hex",
        )?;
        let sender_pubkey =
            decode_pubkey_33(obj_req_str(&obj, "sender_pubkey")?, "sender_pubkey")?;
        let recipient_pubkey =
            decode_pubkey_33(obj_req_str(&obj, "recipient_pubkey")?, "recipient_pubkey")?;
        let nonce_raw = hex::decode(obj_req_str(&obj, "nonce")?)
            .map_err(|_| "invalid nonce hex".to_string())?;
        let nonce: [u8; 16] = nonce_raw
            .try_into()
            .map_err(|_| "nonce must be 16 bytes (32 hex chars)".to_string())?;
        let ciphertext = hex::decode(obj_req_str(&obj, "ciphertext_hex")?)
            .map_err(|_| "invalid ciphertext_hex".to_string())?;
        let mac = decode_hash_32(obj_req_str(&obj, "mac_hex")?, "mac_hex")?;

        let env = PrivateCommerceEnvelope {
            version: 1,
            sender_pubkey,
            recipient_pubkey,
            nonce,
            ciphertext,
            mac,
        };
        let plaintext = open_order_chat_message(&recip_sk, &env)?;
        return Ok(format!(
            "{{\"ok\":true,\"sender_pubkey\":\"{}\",\"recipient_pubkey\":\"{}\",\"plaintext\":\"{}\"}}",
            hex::encode(&sender_pubkey),
            hex::encode(&recipient_pubkey),
            escape_json(&plaintext),
        ));
    }

    let order_id = obj_req_str(&obj, "order_id")?;
    let category = obj_str(&obj, "category")?.unwrap_or("message");
    let now_unix = obj_u64(&obj, "now_unix")?.unwrap_or_else(current_unix_secs);

    let envelope = if let Some(sender_sk_hex) = obj_str(&obj, "sender_sk_hex")? {
        let sender_sk = decode_secret_key(sender_sk_hex, Network::Mainnet, "sender_sk_hex")?;
        let recipient_pubkey =
            decode_pubkey_33(obj_req_str(&obj, "recipient_pubkey")?, "recipient_pubkey")?;
        let plaintext = obj_req_str(&obj, "plaintext")?;
        let nonce_opt = match obj_str(&obj, "nonce_hex")? {
            Some(nh) if !nh.is_empty() => {
                let b = hex::decode(nh).map_err(|_| "invalid nonce_hex".to_string())?;
                let arr: [u8; 16] = b
                    .try_into()
                    .map_err(|_| "nonce_hex must be 16 bytes".to_string())?;
                Some(arr)
            }
            _ => None,
        };
        seal_order_chat_message(&sender_sk, &recipient_pubkey, nonce_opt, plaintext.as_bytes())?
    } else {
        let sender_pubkey =
            decode_pubkey_33(obj_req_str(&obj, "sender_pubkey")?, "sender_pubkey")?;
        let recipient_pubkey =
            decode_pubkey_33(obj_req_str(&obj, "recipient_pubkey")?, "recipient_pubkey")?;
        let nonce_raw = hex::decode(obj_req_str(&obj, "nonce")?)
            .map_err(|_| "invalid nonce hex".to_string())?;
        let nonce: [u8; 16] = nonce_raw
            .try_into()
            .map_err(|_| "nonce must be 16 bytes".to_string())?;
        let ciphertext = hex::decode(obj_req_str(&obj, "ciphertext_hex")?)
            .map_err(|_| "invalid ciphertext_hex".to_string())?;
        let mac = decode_hash_32(obj_req_str(&obj, "mac_hex")?, "mac_hex")?;
        PrivateCommerceEnvelope {
            version: 1,
            sender_pubkey,
            recipient_pubkey,
            nonce,
            ciphertext,
            mac,
        }
    };

    let stored_msg = hub.append_chat_envelope(order_id, category, envelope, now_unix)?;
    Ok(format!(
        "{{\"ok\":true,\"order_id\":\"{}\",\"message\":{}}}",
        escape_json(order_id),
        stored_msg.to_json()
    ))
}

/// `POST /api/v1/commerce/orders/receipt-proof` — Selective-Disclosure Merkle receipt export &
/// offline verification against caller-pinned witness & receipt-signer trust anchors.
pub fn handle_commerce_orders_receipt_proof(
    body: &str,
    hub: &CommerceHubState,
) -> Result<String, String> {
    let obj = parse_json_obj(body)?;
    let order_id = obj_req_str(&obj, "order_id")?.to_string();
    let now_unix = obj_u64(&obj, "now_unix")?.unwrap_or_else(current_unix_secs);
    let witness_sk = decode_secret_key(
        obj_req_str(&obj, "witness_sk_hex")?,
        Network::Mainnet,
        "witness_sk_hex",
    )?;
    let receipt_signer_sk = decode_secret_key(
        obj_req_str(&obj, "receipt_signer_sk_hex")?,
        Network::Mainnet,
        "receipt_signer_sk_hex",
    )?;
    let trusted_witness_pubkey = decode_pubkey_33(
        obj_req_str(&obj, "trusted_witness_pubkey")?,
        "trusted_witness_pubkey",
    )?;
    let trusted_signer_hex = match obj_str(&obj, "trusted_receipt_signer_pubkey")? {
        Some(s) if !s.trim().is_empty() => s,
        _ => obj_req_str(&obj, "expected_signer_pubkey")?,
    };
    let trusted_receipt_signer_pubkey =
        decode_pubkey_33(trusted_signer_hex, "trusted_receipt_signer_pubkey")?;

    let bundle = hub.export_selective_receipt_proof(ExportSelectiveReceiptRequest {
        order_id,
        now_unix,
        witness_sk,
        receipt_signer_sk,
        trusted_witness_pubkey,
        trusted_receipt_signer_pubkey,
    })?;
    bundle.to_json()
}

// ===========================================================================
// Comprehensive Unit & Adversarial Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_escrow::wot::{BlindReviewToken, IdentityCard, WotAttestation};
    use mastercoin_escrow::wot_store::export_passport_bundle_json;

    fn test_sk(seed: u8, net: Network) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = seed;
        SecretKey::from_bytes(b, net).expect("valid test key")
    }

    fn make_signed_pay_uri(
        seller_sk: &SecretKey,
        asset: &str,
        amount_atomic: u128,
        net: &str,
        rails: &[&str],
        expires_at_unix: u64,
    ) -> String {
        let mut link = CommercePaymentLink {
            kind: CommerceLinkKind::DirectPay,
            seller_pubkey: seller_sk.compressed_pubkey(),
            settle_asset: asset.to_string(),
            amount_atomic,
            network: net.to_string(),
            accepted_rails: rails.iter().map(|s| (*s).to_string()).collect(),
            private_onion: None,
            memo_hash: None,
            expires_at_unix,
            escrow_terms: None,
            signature: Vec::new(),
        };
        link.sign(seller_sk).expect("sign payment link");
        link.to_uri().expect("encode payment URI")
    }

    #[test]
    fn trust_strip_graduates_trusted_vendor_blocks_revoked_and_rejects_unsigned_buyer_receipts() {
        let seed_sk = test_sk(1, Network::Mainnet);
        let seller_sk = test_sk(2, Network::Mainnet);
        let buyer_sk = test_sk(3, Network::Mainnet);
        let agent_sk = test_sk(4, Network::Mainnet);

        let now = 1_750_000_000u64;
        let uri_small = make_signed_pay_uri(
            &seller_sk,
            "sUSDT",
            2_500_000_000, // 25.00 sUSDT
            "mainnet",
            &["msc-shielded", "btc-l1"],
            now + 3600,
        );

        // 1. Unknown first-time seller -> recommends Buyer Protection (+0.5%, 1008 blocks)
        let mut graph = WotGraph::new();
        graph
            .add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();

        // Adversarial: seller submits a receipt signed ONLY by seller (unsigned buyer!)
        let mut fake_receipt = TradeReceipt::new(
            [0x11; 32],
            [0x22; 32],
            31,
            1_000_000_000,
            buyer_sk.compressed_pubkey(),
            seller_sk.compressed_pubkey(),
            agent_sk.compressed_pubkey(),
            ReceiptOutcome::HappyPath,
        );
        fake_receipt.sign_as_seller(&seller_sk).unwrap();

        let (_, strip_unknown) = evaluate_checkout_trust(
            &uri_small,
            now,
            &graph,
            &[fake_receipt.clone()],
            None,
            DEFAULT_DIRECT_PAY_LIMIT_ATOMIC,
        )
        .expect("evaluate unknown seller");
        assert_eq!(
            strip_unknown.recommendation,
            CheckoutRecommendation::BuyerProtection
        );
        assert_eq!(strip_unknown.buyer_protection_fee_bps, 50);
        assert_eq!(strip_unknown.auto_refund_blocks, 1_008);
        assert_eq!(strip_unknown.verified_trades, 0);
        assert_eq!(strip_unknown.rejected_unsigned_receipts, 1);
        assert!(strip_unknown.headline.contains("+0.5%"));

        // 2. Trusted seed vouches for seller + dual-signed (buyer + seller) HappyPath receipt -> PayDirect!
        let vouch = WotAttestation::create_signed(
            &seed_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 85 },
            now,
            [0xaa; 32],
        )
        .unwrap();
        graph.ingest_attestation(vouch).unwrap();

        let mut valid_receipt = fake_receipt.clone();
        valid_receipt.sign_as_buyer(&buyer_sk).unwrap();

        let veteran_badge = SignedSellerL1Badge::create_signed(
            &seller_sk,
            "mainnet",
            "commerce:seller-badge",
            1,
            890_000,
            1_008,
            SellerBadgeTier::Veteran,
            "trusted_vendor",
            seller_sk.xonly_pubkey(),
        )
        .expect("sign veteran badge");

        // Pass valid_receipt twice to verify replay deduplication + fake_receipt to verify rejection!
        let (_, strip_trusted) = evaluate_checkout_trust(
            &uri_small,
            now,
            &graph,
            &[valid_receipt.clone(), valid_receipt.clone(), fake_receipt],
            Some(&veteran_badge),
            DEFAULT_DIRECT_PAY_LIMIT_ATOMIC,
        )
        .expect("evaluate trusted seller");
        assert_eq!(
            strip_trusted.recommendation,
            CheckoutRecommendation::PayDirect
        );
        assert_eq!(strip_trusted.buyer_protection_fee_bps, 0);
        assert_eq!(strip_trusted.buyer_protection_fee_atomic, 0);
        assert_eq!(strip_trusted.verified_trades, 1);
        assert_eq!(strip_trusted.rejected_unsigned_receipts, 1);
        assert_eq!(strip_trusted.badge_tier, Some(SellerBadgeTier::Veteran));
        assert!(strip_trusted.headline.contains("Pay Direct (0% fee, instant)"));
        assert!(strip_trusted.headline.contains("Veteran [Long-Term MSC]"));

        // 3. High-ticket order above direct_pay_limit_atomic even for Trusted seller -> BuyerProtection!
        let uri_high_ticket = make_signed_pay_uri(
            &seller_sk,
            "sUSDT",
            200_000_000_000, // 2,000 sUSDT > 500 sUSDT cap
            "mainnet",
            &["msc-shielded", "btc-l1"],
            now + 3600,
        );
        let whale_badge = SignedSellerL1Badge::create_signed(
            &seller_sk,
            "mainnet",
            "commerce:seller-badge",
            2,
            890_500,
            1_008,
            SellerBadgeTier::Whale,
            "whale_vendor",
            seller_sk.xonly_pubkey(),
        )
        .expect("sign whale badge");
        let (_, strip_high) = evaluate_checkout_trust(
            &uri_high_ticket,
            now,
            &graph,
            &[valid_receipt.clone()],
            Some(&whale_badge),
            DEFAULT_DIRECT_PAY_LIMIT_ATOMIC,
        )
        .unwrap();
        assert_eq!(
            strip_high.recommendation,
            CheckoutRecommendation::BuyerProtection
        );
        assert_eq!(strip_high.buyer_protection_fee_bps, 50);

        // 4. Trusted seed revokes seller -> BlockedRevoked (even with Whale badge & receipts)!
        let revoke = WotAttestation::create_signed(
            &seed_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Revoke {
                reason_hash: [0xff; 32],
            },
            now + 10,
            [0xbb; 32],
        )
        .unwrap();
        graph.ingest_attestation(revoke).unwrap();

        let (_, strip_revoked) = evaluate_checkout_trust(
            &uri_small,
            now + 10,
            &graph,
            &[valid_receipt],
            Some(&whale_badge),
            DEFAULT_DIRECT_PAY_LIMIT_ATOMIC,
        )
        .unwrap();
        assert_eq!(
            strip_revoked.recommendation,
            CheckoutRecommendation::BlockedRevoked
        );
        assert!(!strip_revoked.allow_one_tap_pay);
        assert!(strip_revoked
            .headline
            .contains("Revoked in your trust network"));
    }

    #[test]
    fn zero_gas_checkout_routes_0_btc_same_asset_shielded_and_cross_asset_with_slippage_guard() {
        let seller_sk = test_sk(5, Network::Mainnet);
        let now = 1_750_000_000u64;
        let uri = make_signed_pay_uri(
            &seller_sk,
            "sUSDT",
            10_000_000_000, // 100.00000000 sUSDT
            "mainnet",
            &["msc-shielded", "btc-l1", "arb-usdc"],
            now + 3600,
        );
        let link = CommercePaymentLink::parse_and_verify_uri(&uri, now).unwrap();

        // Case 1: Same asset ("sUSDT") + 0 BTC gas -> CommunitySponsorZeroBtc (0 BTC user miner fee!)
        let plan_zero_btc = plan_zero_gas_checkout(
            &link,
            &ZeroGasCheckoutInput {
                buyer_pay_asset: "sUSDT".to_string(),
                buyer_asset_balance_atomic: 15_000_000_000,
                buyer_btc_gas_sats: 0,
                swap_rate_pay_per_settle_e8: None,
                max_slippage_bps: 50,
                protection_fee_bps: 0,
            },
        )
        .expect("0 BTC same-asset plan");
        assert_eq!(plan_zero_btc.rail, GasSponsorRail::CommunitySponsorZeroBtc);
        assert_eq!(plan_zero_btc.user_btc_miner_fee_sats, 0);
        assert!(plan_zero_btc.sponsored_vin1_cosign);
        assert_eq!(plan_zero_btc.required_pay_asset_atomic, 10_000_000_000);

        // Case 2: Shielded PQ rail ("msc-shielded") -> ZeroFeeBatcherOrShieldedPool (0 vB L1 gas!)
        let plan_shielded = plan_zero_gas_checkout(
            &link,
            &ZeroGasCheckoutInput {
                buyer_pay_asset: "msc-shielded".to_string(),
                buyer_asset_balance_atomic: 12_000_000_000,
                buyer_btc_gas_sats: 0,
                swap_rate_pay_per_settle_e8: None,
                max_slippage_bps: 0,
                protection_fee_bps: 50, // +0.5% buyer protection = +50_000_000
            },
        )
        .expect("shielded PQ plan");
        assert_eq!(
            plan_shielded.rail,
            GasSponsorRail::ZeroFeeBatcherOrShieldedPool
        );
        assert!(plan_shielded.zero_l1_vbytes);
        assert_eq!(plan_shielded.user_btc_miner_fee_sats, 0);
        assert_eq!(plan_shielded.required_pay_asset_atomic, 10_050_000_000);

        // Case 3: Cross-asset ("MSC" -> "sUSDT") with 0 BTC gas -> CrossAssetSponsoredSwap!
        // Rate: 0.25 MSC per 1 sUSDT => rate_e8 = 25_000_000
        let plan_cross = plan_zero_gas_checkout(
            &link,
            &ZeroGasCheckoutInput {
                buyer_pay_asset: "MSC".to_string(),
                buyer_asset_balance_atomic: 3_000_000_000, // 30 MSC
                buyer_btc_gas_sats: 0,
                swap_rate_pay_per_settle_e8: Some(25_000_000),
                max_slippage_bps: 100, // 1.00%
                protection_fee_bps: 0,
            },
        )
        .expect("cross-asset zero-gas plan");
        assert_eq!(plan_cross.rail, GasSponsorRail::CrossAssetSponsoredSwap);
        assert!(plan_cross.is_cross_asset);
        assert!(plan_cross.sponsored_vin1_cosign);
        assert_eq!(plan_cross.user_btc_miner_fee_sats, 0);
        assert_eq!(plan_cross.protocol_fee_bps, 0);
        assert_eq!(plan_cross.required_pay_asset_atomic, 2_500_000_000); // 25.00 MSC
        assert_eq!(plan_cross.max_pay_with_slippage_atomic, 2_525_000_000); // 25.25 MSC

        // Adversarial: excessive slippage (> 1000 bps) or insufficient balance fails closed!
        assert!(plan_zero_gas_checkout(
            &link,
            &ZeroGasCheckoutInput {
                buyer_pay_asset: "MSC".to_string(),
                buyer_asset_balance_atomic: 5_000_000_000,
                buyer_btc_gas_sats: 0,
                swap_rate_pay_per_settle_e8: Some(25_000_000),
                max_slippage_bps: 2_500,
                protection_fee_bps: 0,
            },
        )
        .is_err());

        assert!(plan_zero_gas_checkout(
            &link,
            &ZeroGasCheckoutInput {
                buyer_pay_asset: "MSC".to_string(),
                buyer_asset_balance_atomic: 2_510_000_000, // < 2_525_000_000 with slippage!
                buyer_btc_gas_sats: 0,
                swap_rate_pay_per_settle_e8: Some(25_000_000),
                max_slippage_bps: 100,
                protection_fee_bps: 0,
            },
        )
        .is_err());
    }

    #[test]
    fn portable_storefront_passport_and_blind_review_filter_dedup_and_reject_tampering() {
        let seed_sk = test_sk(11, Network::Mainnet);
        let arbiter_sk = test_sk(12, Network::Mainnet);
        let seller_sk = test_sk(13, Network::Mainnet);
        let sybil_issuer_sk = test_sk(14, Network::Mainnet);
        let rev_eph_1 = test_sk(15, Network::Mainnet);
        let rev_eph_2 = test_sk(16, Network::Mainnet);
        let now = 1_750_000_000u64;

        let mut seller_wot = WotGraph::new();
        let card = IdentityCard::create_signed(
            &seller_sk,
            WotRole::Seller,
            "Sovereign Coffee Roasters".to_string(),
            None,
            None,
            0,
            None,
            now,
        )
        .unwrap();
        seller_wot.ingest_card(card).unwrap();
        let bundle_json = export_passport_bundle_json(
            &seller_wot,
            &seller_sk.compressed_pubkey(),
            WotRole::Seller,
        );

        let catalog = vec![StorefrontCatalogItem {
            sku: "ETHIOPIA-250G".to_string(),
            title: "Single-Origin Yirgacheffe 250g".to_string(),
            description: "Whole bean light roast".to_string(),
            price_atomic: 1_850_000_000,
            settle_asset: "sUSDT".to_string(),
            accepted_rails: vec!["msc-shielded".to_string(), "btc-l1".to_string()],
        }];

        let mut passport = SignedStorefrontPassport::create_signed(
            &seller_sk,
            "Sovereign Coffee Roasters".to_string(),
            "Uncensorable direct-trade coffee".to_string(),
            None,
            catalog,
            bundle_json,
            now,
        )
        .expect("sign storefront passport");

        let mut buyer_graph = WotGraph::new();
        buyer_graph
            .add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        let vouch_arb = WotAttestation::create_signed(
            &seed_sk,
            arbiter_sk.compressed_pubkey(),
            WotRole::Arbiter,
            AttestationKind::Vouch { weight: 90 },
            now,
            [0x10; 32],
        )
        .unwrap();
        buyer_graph.ingest_attestation(vouch_arb).unwrap();

        let ingest_rep = passport
            .verify_and_ingest(&mut buyer_graph)
            .expect("verify & ingest storefront passport");
        assert!(ingest_rep.accepted >= 1);

        // Tampering catalog price invalidates signature!
        passport.catalog[0].price_atomic = 100;
        assert!(passport.verify_and_ingest(&mut buyer_graph).is_err());

        // Mint 1 network-trusted blind review (issued by arbiter_sk) and 1 out-of-network blind review
        let make_blind_review = |issuer_sk: &SecretKey,
                                 nonce_seed: u8,
                                 token_seed: u8,
                                 eph_sk: &SecretKey,
                                 rating: u8|
         -> AnonymousReview {
            let nonce_sk = test_sk(nonce_seed, Network::Mainnet);
            let alpha = [token_seed; 32];
            let beta = [token_seed.wrapping_add(1); 32];
            let token_id = [token_seed.wrapping_add(2); 32];
            let (r_prime, blinded_c) = BlindReviewToken::prepare_blind_request(
                &issuer_sk.compressed_pubkey(),
                &seller_sk.compressed_pubkey(),
                WotRole::Seller,
                &token_id,
                &eph_sk.compressed_pubkey(),
                &nonce_sk.compressed_pubkey(),
                &alpha,
                &beta,
            )
            .unwrap();
            let blind_s =
                BlindReviewToken::issue_blind_signature(issuer_sk, nonce_sk, &blinded_c).unwrap();
            let tok = BlindReviewToken::finalize_unblinded(
                issuer_sk.compressed_pubkey(),
                seller_sk.compressed_pubkey(),
                WotRole::Seller,
                token_id,
                eph_sk.compressed_pubkey(),
                r_prime,
                &blind_s,
                &alpha,
            )
            .unwrap();
            AnonymousReview::create_signed(eph_sk, tok, rating, [0x55; 32], now).unwrap()
        };

        let net_review = make_blind_review(&arbiter_sk, 41, 51, &rev_eph_1, 5);
        let sybil_review = make_blind_review(&sybil_issuer_sk, 42, 61, &rev_eph_2, 1);
        let mut forged_review = net_review.clone();
        forged_review.rating = 2; // Tampered after signing!

        let input_reviews = vec![
            net_review.clone(),
            net_review.clone(), // duplicate nonce replay!
            sybil_review,
            forged_review,
        ];

        let my_net = filter_storefront_reviews(
            &input_reviews,
            seller_sk.compressed_pubkey(),
            &buyer_graph,
            ReviewFilterMode::MyNetworkOnly,
        )
        .unwrap();
        assert_eq!(my_net.accepted_reviews.len(), 1);
        assert_eq!(my_net.deduped_replay_tokens, 1);
        assert_eq!(my_net.filtered_out_of_network, 1);
        assert_eq!(my_net.rejected_unverified, 1);
        assert_eq!(my_net.average_rating_tenths, 50);

        let all_blind = filter_storefront_reviews(
            &input_reviews,
            seller_sk.compressed_pubkey(),
            &buyer_graph,
            ReviewFilterMode::VerifiedBlindTokensOnly,
        )
        .unwrap();
        assert_eq!(all_blind.accepted_reviews.len(), 2);
        assert_eq!(all_blind.deduped_replay_tokens, 1);
        assert_eq!(all_blind.rejected_unverified, 1);
    }

    #[test]
    fn pos_invoice_exact_decimal_split_conservation_qr_and_class_c_exodus_witness_rejection() {
        let merchant_sk = test_sk(21, Network::Mainnet);
        let split1_sk = test_sk(22, Network::Mainnet);
        let split2_sk = test_sk(23, Network::Mainnet);

        let merchant_p2pkh =
            Address::p2pkh_from_pubkey(&merchant_sk.compressed_pubkey(), Network::Mainnet).encode();
        let split1_p2sh =
            Address::p2sh_p2wpkh_from_pubkey(&split1_sk.compressed_pubkey(), Network::Mainnet)
                .encode();
        let split2_p2pkh =
            Address::p2pkh_from_pubkey(&split2_sk.compressed_pubkey(), Network::Mainnet).encode();

        // Exact 8-decimal math checks (ZERO floats)
        assert_eq!(parse_decimal_atomic_8("19.99").unwrap(), 1_999_000_000);
        assert_eq!(parse_decimal_atomic_8("0.00000001").unwrap(), 1);
        assert!(parse_decimal_atomic_8("0").is_err());
        assert!(parse_decimal_atomic_8("1.123456789").is_err());
        assert!(parse_decimal_atomic_8("-5.00").is_err());
        assert!(parse_decimal_atomic_8("92233720368.54775808").is_err()); // > i64::MAX

        let pos = create_pos_invoice(&PosInvoiceRequest {
            merchant_sk: merchant_sk.clone(),
            network_name: "mainnet".to_string(),
            settle_asset: "sUSDT".to_string(),
            amount_decimal: "33.33333333".to_string(),
            invoice_label: "Table 7 Espresso".to_string(),
            merchant_payout_address: merchant_p2pkh.clone(),
            accepted_rails: vec!["msc-shielded".to_string(), "btc-l1".to_string()],
            splits: vec![
                PosSplitRule {
                    label: "Barista Tip Pool".to_string(),
                    recipient_address: split1_p2sh,
                    share_bps: 1_500, // 15%
                },
                PosSplitRule {
                    label: "Sales Tax Vault".to_string(),
                    recipient_address: split2_p2pkh.clone(),
                    share_bps: 825, // 8.25%
                },
            ],
            expires_at_unix: 1_750_003_600,
            escrow_terms: None,
        })
        .expect("valid POS invoice");

        let split_total: u64 = pos.splits.iter().map(|s| s.amount_atomic).sum();
        assert_eq!(split_total + pos.merchant_net_atomic, pos.total_amount_atomic);
        assert_eq!(pos.total_amount_atomic, 3_333_333_333);
        assert!(pos.uri.starts_with("mastercoin://pay?"));
        assert!(pos.qr_svg.starts_with("<svg ") && pos.qr_svg.ends_with("</svg>"));
        assert!(pos.qr_svg_data_uri.starts_with("data:image/svg+xml;base64,"));
        assert!(!pos.qr_utf8.is_empty());
        // Highest-vout invariant: BTC change at vout 1 < Class C recipient at vout 2
        assert!(pos.merchant_btc_change_vout < pos.merchant_class_c_recipient_vout);
        for leg in &pos.splits {
            assert!(leg.btc_change_vout < leg.class_c_recipient_vout);
        }

        // Adversarial 1: Mainnet ExodusAddress MUST be rejected!
        assert!(create_pos_invoice(&PosInvoiceRequest {
            merchant_sk: merchant_sk.clone(),
            network_name: "mainnet".to_string(),
            settle_asset: "sUSDT".to_string(),
            amount_decimal: "10.00".to_string(),
            invoice_label: "Bad Exodus".to_string(),
            merchant_payout_address: "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P".to_string(),
            accepted_rails: vec!["btc-l1".to_string()],
            splits: vec![],
            expires_at_unix: 1_750_003_600,
            escrow_terms: None,
        })
        .is_err());

        // Adversarial 2: Testnet ExodusAddress MUST be rejected!
        let test_sk_m = test_sk(21, Network::Testnet);
        assert!(create_pos_invoice(&PosInvoiceRequest {
            merchant_sk: test_sk_m,
            network_name: "signet".to_string(),
            settle_asset: "sUSDT".to_string(),
            amount_decimal: "10.00".to_string(),
            invoice_label: "Bad Testnet Exodus".to_string(),
            merchant_payout_address: "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv".to_string(),
            accepted_rails: vec!["btc-l1".to_string()],
            splits: vec![],
            expires_at_unix: 1_750_003_600,
            escrow_terms: None,
        })
        .is_err());

        // Adversarial 3: Mainnet native witness (bc1q / bc1p) recipient MUST be rejected!
        let mainnet_wpkh =
            Address::p2wpkh_from_pubkey(&split2_sk.compressed_pubkey(), Network::Mainnet).encode();
        assert!(create_pos_invoice(&PosInvoiceRequest {
            merchant_sk: merchant_sk.clone(),
            network_name: "mainnet".to_string(),
            settle_asset: "sUSDT".to_string(),
            amount_decimal: "10.00".to_string(),
            invoice_label: "Mainnet Witness Split".to_string(),
            merchant_payout_address: merchant_p2pkh.clone(),
            accepted_rails: vec!["btc-l1".to_string()],
            splits: vec![PosSplitRule {
                label: "Witness Split".to_string(),
                recipient_address: mainnet_wpkh,
                share_bps: 500,
            }],
            expires_at_unix: 1_750_003_600,
            escrow_terms: None,
        })
        .is_err());

        // Adversarial 4: Split sum > 10_000 bps MUST be rejected!
        assert!(create_pos_invoice(&PosInvoiceRequest {
            merchant_sk,
            network_name: "mainnet".to_string(),
            settle_asset: "sUSDT".to_string(),
            amount_decimal: "10.00".to_string(),
            invoice_label: "Over 100%".to_string(),
            merchant_payout_address: merchant_p2pkh,
            accepted_rails: vec!["btc-l1".to_string()],
            splits: vec![
                PosSplitRule {
                    label: "A".to_string(),
                    recipient_address: split2_p2pkh.clone(),
                    share_bps: 6_000,
                },
                PosSplitRule {
                    label: "B".to_string(),
                    recipient_address: split2_p2pkh,
                    share_bps: 4_001,
                },
            ],
            expires_at_unix: 1_750_003_600,
            escrow_terms: None,
        })
        .is_err());
    }

    #[test]
    fn order_hub_45_min_undo_window_e2ee_chat_selective_receipt_and_csv_formula_neutralization() {
        let buyer_sk = test_sk(31, Network::Mainnet);
        let merchant_sk = test_sk(32, Network::Mainnet);
        let wrong_sk = test_sk(33, Network::Mainnet);
        let witness_sk = test_sk(34, Network::Mainnet);
        let signer_sk = test_sk(35, Network::Mainnet);
        let hub = CommerceHubState::new();
        let t0 = 1_750_100_000u64;

        // 1. Create Order A with 45-min (2700s) Undo window -> PendingUndoHold, NOT spendable!
        let ord_a = hub
            .create_order(CreateOrderRequest {
                order_id: Some("ord-undo-a".to_string()),
                merchant_label: "\n=CMD|' /C calc'!A0".to_string(), // Adversarial CSV formula injection!
                merchant_pubkey: merchant_sk.compressed_pubkey(),
                buyer_pubkey: buyer_sk.compressed_pubkey(),
                arbiter_pubkey: None,
                property_id: 31,
                asset_symbol: "sUSDT".to_string(),
                amount_atomic: 4_500_000_000,
                protection_fee_atomic: 0,
                rail: "community_sponsor_zero_btc".to_string(),
                undo_window_secs: Some(2_700),
                now_unix: t0,
            })
            .expect("create undo order A");
        assert_eq!(ord_a.status, OrderStatus::PendingUndoHold);
        assert!(!ord_a.recipient_spendable);
        assert_eq!(ord_a.recipient_display_status, "Pending · Final in 45 min");
        assert!(ord_a.funding_txid.is_none());
        assert!(ord_a.journal_seq.is_none());

        // Merchant cannot ship against a PendingUndoHold!
        assert!(hub.mark_shipped("ord-undo-a", t0 + 60).is_err());

        // Tap-to-undo at t0 + 600s (10 min in) succeeds -> CancelledUndo!
        let undone = hub
            .undo_pending_order("ord-undo-a", t0 + 600)
            .expect("1-tap undo within 45-min window");
        assert_eq!(undone.status, OrderStatus::CancelledUndo);
        assert!(!undone.recipient_spendable);

        // 2. Create Order B with 45-min Undo window, let it mature past t0 + 2700 -> Undo rejected,
        //    order enters PendingPayment (NEVER auto-Paid without verified funding evidence!).
        let ord_b = hub
            .create_order(CreateOrderRequest {
                order_id: Some("ord-mature-b".to_string()),
                merchant_label: "Hardware Security Store".to_string(),
                merchant_pubkey: merchant_sk.compressed_pubkey(),
                buyer_pubkey: buyer_sk.compressed_pubkey(),
                arbiter_pubkey: None,
                property_id: 31,
                asset_symbol: "sUSDT".to_string(),
                amount_atomic: 12_000_000_000,
                protection_fee_atomic: 60_000_000,
                rail: "zero_fee_batcher_or_shielded_pool".to_string(),
                undo_window_secs: Some(2_700),
                now_unix: t0,
            })
            .unwrap();
        assert!(!ord_b.recipient_spendable);

        // Also create immediate Order C (starts in PendingPayment, NEVER Paid immediately!)
        let ord_c = hub
            .create_order(CreateOrderRequest {
                order_id: Some("ord-sibling-c".to_string()),
                merchant_label: "\t+SUM(A1:A9)".to_string(),
                merchant_pubkey: merchant_sk.compressed_pubkey(),
                buyer_pubkey: buyer_sk.compressed_pubkey(),
                arbiter_pubkey: None,
                property_id: 1,
                asset_symbol: "MSC".to_string(),
                amount_atomic: 500_000_000,
                protection_fee_atomic: 0,
                rail: "zero_fee_batcher_or_shielded_pool".to_string(),
                undo_window_secs: None,
                now_unix: t0 + 10,
            })
            .unwrap();
        assert_eq!(ord_c.status, OrderStatus::PendingPayment);
        assert!(!ord_c.recipient_spendable);
        assert!(ord_c.funding_txid.is_none());
        assert!(ord_c.journal_seq.is_none());

        // After 45 minutes (`t0 + 2700`), Undo on Order B MUST fail closed and Order B enters PendingPayment!
        assert!(hub.undo_pending_order("ord-mature-b", t0 + 2_700).is_err());
        let (orders_after, active_holds) = hub.list_orders(t0 + 2_700).unwrap();
        assert!(active_holds.is_empty());
        let b_view = orders_after
            .iter()
            .find(|o| o.order_id == "ord-mature-b")
            .unwrap();
        assert_eq!(b_view.status, OrderStatus::PendingPayment);
        assert!(!b_view.recipient_spendable);
        assert!(b_view.journal_seq.is_none());

        // Cannot ship or export paid receipt before real funding confirmation!
        assert!(hub.mark_shipped("ord-mature-b", t0 + 2_701).is_err());
        assert!(hub
            .export_selective_receipt_proof(ExportSelectiveReceiptRequest {
                order_id: "ord-mature-b".to_string(),
                now_unix: t0 + 2_701,
                witness_sk: witness_sk.clone(),
                receipt_signer_sk: signer_sk.clone(),
                trusted_witness_pubkey: witness_sk.compressed_pubkey(),
                trusted_receipt_signer_pubkey: signer_sk.compressed_pubkey(),
            })
            .is_err());

        // Confirm funding for Order B and sibling Order C using verified dual-signed DirectTradeReceipts!
        let txid_b = [0x42u8; 32];
        let mut rec_b = DirectTradeReceipt::new_direct_payment(
            txid_b,
            31,
            12_000_000_000,
            buyer_sk.compressed_pubkey(),
            merchant_sk.compressed_pubkey(),
        );
        rec_b.sign_as_buyer(&buyer_sk).unwrap();
        rec_b.sign_as_seller(&merchant_sk).unwrap();

        let paid_b = hub
            .confirm_order_funding(ConfirmOrderFundingRequest {
                order_id: "ord-mature-b".to_string(),
                funding_outpoint: OutPoint {
                    txid: txid_b,
                    vout: 2,
                },
                evidence: OrderSettlementEvidence::Direct(rec_b),
                now_unix: t0 + 2_705,
            })
            .expect("confirm funding for order B");
        assert_eq!(paid_b.status, OrderStatus::Paid);
        assert!(paid_b.recipient_spendable);
        assert_eq!(paid_b.recipient_display_status, "Paid · Final");
        assert_eq!(paid_b.funding_txid, Some(txid_b));
        assert_eq!(paid_b.funding_vout, Some(2));
        assert!(paid_b.journal_seq.is_some());

        let txid_c = [0x43u8; 32];
        let mut rec_c = DirectTradeReceipt::new_direct_payment(
            txid_c,
            1,
            500_000_000,
            buyer_sk.compressed_pubkey(),
            merchant_sk.compressed_pubkey(),
        );
        rec_c.sign_as_buyer(&buyer_sk).unwrap();
        rec_c.sign_as_seller(&merchant_sk).unwrap();
        let paid_c = hub
            .confirm_order_funding(ConfirmOrderFundingRequest {
                order_id: "ord-sibling-c".to_string(),
                funding_outpoint: OutPoint {
                    txid: txid_c,
                    vout: 2,
                },
                evidence: OrderSettlementEvidence::Direct(rec_c),
                now_unix: t0 + 2_706,
            })
            .expect("confirm funding for sibling order C");
        assert_eq!(paid_c.status, OrderStatus::Paid);

        // 3. E2EE Order Chat round-trip + tamper & wrong-key rejection!
        let env = seal_order_chat_message(
            &buyer_sk,
            &merchant_sk.compressed_pubkey(),
            None,
            b"Ship to: 42 Satoshi Lane, Apt 7B",
        )
        .expect("seal E2EE shipping address");
        hub.append_chat_envelope("ord-mature-b", "shipping", env.clone(), t0 + 2_710)
            .expect("append E2EE chat");

        let opened = open_order_chat_message(&merchant_sk, &env).expect("merchant decrypts chat");
        assert_eq!(opened, "Ship to: 42 Satoshi Lane, Apt 7B");
        assert!(open_order_chat_message(&wrong_sk, &env).is_err());

        let mut tampered_env = env.clone();
        tampered_env.ciphertext[0] ^= 0x01;
        assert!(open_order_chat_message(&merchant_sk, &tampered_env).is_err());

        // Non-participant key rejected from order chat thread!
        let outsider_env = seal_order_chat_message(
            &wrong_sk,
            &merchant_sk.compressed_pubkey(),
            None,
            b"spoofed tracking",
        )
        .unwrap();
        assert!(hub
            .append_chat_envelope("ord-mature-b", "tracking", outsider_env, t0 + 2_715)
            .is_err());

        // Order lifecycle: Paid -> Shipped -> Delivered
        let shipped = hub.mark_shipped("ord-mature-b", t0 + 2_800).unwrap();
        assert_eq!(shipped.status, OrderStatus::Shipped);
        let delivered = hub.confirm_delivery("ord-mature-b", t0 + 3_600).unwrap();
        assert_eq!(delivered.status, OrderStatus::Delivered);

        // 4. Selective-Disclosure Merkle Warranty/Tax Receipt Proof (Order B proven, sibling Order C hidden!)
        let receipt_bundle = hub
            .export_selective_receipt_proof(ExportSelectiveReceiptRequest {
                order_id: "ord-mature-b".to_string(),
                now_unix: t0 + 3_610,
                witness_sk: witness_sk.clone(),
                receipt_signer_sk: signer_sk.clone(),
                trusted_witness_pubkey: witness_sk.compressed_pubkey(),
                trusted_receipt_signer_pubkey: signer_sk.compressed_pubkey(),
            })
            .expect("export & verify selective receipt");
        assert!(receipt_bundle.offline_verified);
        assert_eq!(receipt_bundle.total_journal_entries, 2);
        assert_eq!(receipt_bundle.disclosed_entries_count, 1);
        assert_eq!(receipt_bundle.sibling_orders_hidden, 1);
        assert_eq!(receipt_bundle.funding_outpoint.txid, txid_b);
        assert!(receipt_bundle
            .statement
            .contains("Paid 120.00000000 sUSDT to Hardware Security Store"));
        let json_out = receipt_bundle.to_json().expect("serialize receipt JSON");
        assert!(json_out.contains("\"offline_verified\":true"));

        // Tampering with the disclosed payout amount breaks offline Merkle verification!
        let mut bad_proof = receipt_bundle.proof.clone();
        bad_proof.disclosed_entries[0].entry.seller_payout += 1;
        assert!(verify_offline_receipt_proof(
            &bad_proof,
            &[receipt_bundle.receipt_signer_pubkey],
            &receipt_bundle.witness_manifest
        )
        .is_err());

        // 5. CPA CSV Export neutralizes leading-newline `\n=CMD` and `\t+SUM` formula payloads!
        let csv = hub.export_orders_csv(t0 + 3_620).expect("export CSV");
        let lines: Vec<&str> = csv.split("\r\n").filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 4); // header + 3 orders (no embedded raw newlines broke row count!)
        assert!(
            csv.contains("\"' =CMD|' /C calc'!A0\""),
            "newline + '=' formula must collapse newline and prepend single quote: {}",
            csv
        );
        assert!(
            csv.contains("\"' +SUM(A1:A9)\""),
            "tab + '+' formula must collapse tab and prepend single quote: {}",
            csv
        );
    }

    #[test]
    fn signed_seller_l1_badge_verifies_bip340_schnorr_and_rejects_wrong_seller_or_tampering() {
        let seller_sk = test_sk(41, Network::Mainnet);
        let other_sk = test_sk(42, Network::Mainnet);
        let now = 1_750_000_000u64;

        let mut badge = SignedSellerL1Badge::create_signed(
            &seller_sk,
            "mainnet",
            "commerce:seller-badge",
            7,
            890_500,
            1_008,
            SellerBadgeTier::Whale,
            "whale_vendor",
            seller_sk.xonly_pubkey(),
        )
        .expect("create signed L1 badge");

        assert_eq!(
            badge
                .verify_for_seller(&seller_sk.compressed_pubkey(), "mainnet", now)
                .expect("valid signed L1 badge"),
            SellerBadgeTier::Whale
        );
        // Wrong network must fail closed
        assert!(badge
            .verify_for_seller(&seller_sk.compressed_pubkey(), "signet", now)
            .is_err());
        // Zero timestamp must fail closed
        assert!(badge
            .verify_for_seller(&seller_sk.compressed_pubkey(), "mainnet", 0)
            .is_err());
        // Wrong seller key must fail closed
        assert!(badge
            .verify_for_seller(&other_sk.compressed_pubkey(), "mainnet", now)
            .is_err());
        // Tampered tier must fail Schnorr verification
        badge.tier = SellerBadgeTier::Holder;
        assert!(badge
            .verify_for_seller(&seller_sk.compressed_pubkey(), "mainnet", now)
            .is_err());
    }

    #[test]
    fn regression_bare_and_forged_badge_rejected_while_genuine_signed_badge_verifies() {
        let seed_sk = test_sk(51, Network::Mainnet);
        let seller_sk = test_sk(52, Network::Mainnet);
        let attacker_sk = test_sk(53, Network::Mainnet);
        let now = 1_755_000_000u64;

        let uri = make_signed_pay_uri(
            &seller_sk,
            "sUSDT",
            2_500_000_000,
            "mainnet",
            &["msc-shielded", "btc-l1"],
            now + 3600,
        );
        let mut graph = WotGraph::new();
        graph
            .add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        let vouch = WotAttestation::create_signed(
            &seed_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 90 },
            now,
            [0x55; 32],
        )
        .unwrap();
        graph.ingest_attestation(vouch).unwrap();

        // 1. Bare unverified `badge_tier` string MUST fail closed!
        let bare_req = format!(
            r#"{{"uri":"{}","now_unix":{},"badge_tier":"Whale"}}"#,
            uri, now
        );
        let err = handle_commerce_checkout_evaluate(&bare_req, &graph)
            .expect_err("bare badge_tier must be rejected");
        assert!(err.contains("badge_tier"));

        // 2. Forged signed_badge (signed by attacker for attacker, presented for seller) MUST fail closed!
        let attacker_badge = SignedSellerL1Badge::create_signed(
            &attacker_sk,
            "mainnet",
            "commerce:seller-badge",
            1,
            890_000,
            1_008,
            SellerBadgeTier::Whale,
            "spoof",
            attacker_sk.xonly_pubkey(),
        )
        .unwrap();
        let forged_req = format!(
            r#"{{"uri":"{}","now_unix":{},"signed_badge":{}}}"#,
            uri,
            now,
            attacker_badge.to_json()
        );
        assert!(handle_commerce_checkout_evaluate(&forged_req, &graph).is_err());

        // 3. Tampered signature on seller's badge MUST fail closed!
        let mut tampered_badge = SignedSellerL1Badge::create_signed(
            &seller_sk,
            "mainnet",
            "commerce:seller-badge",
            1,
            890_000,
            1_008,
            SellerBadgeTier::Whale,
            "real_whale",
            seller_sk.xonly_pubkey(),
        )
        .unwrap();
        tampered_badge.signature[0] ^= 0xff;
        let tampered_req = format!(
            r#"{{"uri":"{}","now_unix":{},"signed_badge":{}}}"#,
            uri,
            now,
            tampered_badge.to_json()
        );
        assert!(handle_commerce_checkout_evaluate(&tampered_req, &graph).is_err());

        // 4. Genuine SignedSellerL1Badge verifies and renders verified Whale pill!
        let genuine_badge = SignedSellerL1Badge::create_signed(
            &seller_sk,
            "mainnet",
            "commerce:seller-badge",
            1,
            890_000,
            1_008,
            SellerBadgeTier::Whale,
            "real_whale",
            seller_sk.xonly_pubkey(),
        )
        .unwrap();
        let ok_req = format!(
            r#"{{"uri":"{}","now_unix":{},"signed_badge":{}}}"#,
            uri,
            now,
            genuine_badge.to_json()
        );
        let resp = handle_commerce_checkout_evaluate(&ok_req, &graph)
            .expect("genuine signed L1 badge verifies");
        assert!(resp.contains("\"tier\":\"Whale\""));
        assert!(resp.contains("\"verified\":true"));
        assert!(resp.contains("Whale [1,000+ MSC]"));
    }

    #[test]
    fn regression_unpaid_order_not_paid_and_receipt_requires_verified_funding_and_pinned_witness() {
        let buyer_sk = test_sk(61, Network::Mainnet);
        let merchant_sk = test_sk(62, Network::Mainnet);
        let witness_sk = test_sk(63, Network::Mainnet);
        let signer_sk = test_sk(64, Network::Mainnet);
        let rogue_sk = test_sk(65, Network::Mainnet);
        let hub = CommerceHubState::new();
        let now = 1_756_000_000u64;

        // Newly created order without undo window starts in PendingPayment (NEVER Paid!)
        let ord = hub
            .create_order(CreateOrderRequest {
                order_id: Some("ord-unpaid-1".to_string()),
                merchant_label: "Test Merchant".to_string(),
                merchant_pubkey: merchant_sk.compressed_pubkey(),
                buyer_pubkey: buyer_sk.compressed_pubkey(),
                arbiter_pubkey: None,
                property_id: 31,
                asset_symbol: "sUSDT".to_string(),
                amount_atomic: 5_000_000_000,
                protection_fee_atomic: 0,
                rail: "community_sponsor_zero_btc".to_string(),
                undo_window_secs: None,
                now_unix: now,
            })
            .unwrap();
        assert_eq!(ord.status, OrderStatus::PendingPayment);
        assert!(!ord.recipient_spendable);
        assert!(ord.funding_txid.is_none());
        assert!(ord.journal_seq.is_none());

        // Exporting receipt proof for unpaid order MUST fail closed!
        assert!(hub
            .export_selective_receipt_proof(ExportSelectiveReceiptRequest {
                order_id: "ord-unpaid-1".to_string(),
                now_unix: now + 1,
                witness_sk: witness_sk.clone(),
                receipt_signer_sk: signer_sk.clone(),
                trusted_witness_pubkey: witness_sk.compressed_pubkey(),
                trusted_receipt_signer_pubkey: signer_sk.compressed_pubkey(),
            })
            .is_err());

        // Seller-only (missing buyer signature) DirectTradeReceipt MUST be rejected!
        let real_txid = [0x99u8; 32];
        let mut seller_only = DirectTradeReceipt::new_direct_payment(
            real_txid,
            31,
            5_000_000_000,
            buyer_sk.compressed_pubkey(),
            merchant_sk.compressed_pubkey(),
        );
        seller_only.sign_as_seller(&merchant_sk).unwrap();
        assert!(hub
            .confirm_order_funding(ConfirmOrderFundingRequest {
                order_id: "ord-unpaid-1".to_string(),
                funding_outpoint: OutPoint {
                    txid: real_txid,
                    vout: 2,
                },
                evidence: OrderSettlementEvidence::Direct(seller_only.clone()),
                now_unix: now + 2,
            })
            .is_err());

        // Dual-signed receipt with mismatched funding_outpoint.txid MUST be rejected!
        let mut dual_signed = seller_only;
        dual_signed.sign_as_buyer(&buyer_sk).unwrap();
        assert!(hub
            .confirm_order_funding(ConfirmOrderFundingRequest {
                order_id: "ord-unpaid-1".to_string(),
                funding_outpoint: OutPoint {
                    txid: [0x88u8; 32],
                    vout: 2,
                },
                evidence: OrderSettlementEvidence::Direct(dual_signed.clone()),
                now_unix: now + 3,
            })
            .is_err());

        // Valid dual-signed receipt + matching funding_outpoint transitions to Paid!
        let paid = hub
            .confirm_order_funding(ConfirmOrderFundingRequest {
                order_id: "ord-unpaid-1".to_string(),
                funding_outpoint: OutPoint {
                    txid: real_txid,
                    vout: 2,
                },
                evidence: OrderSettlementEvidence::Direct(dual_signed),
                now_unix: now + 4,
            })
            .expect("confirm valid funding");
        assert_eq!(paid.status, OrderStatus::Paid);
        assert!(paid.recipient_spendable);

        // Unpinned / mismatched trusted_witness_pubkey MUST fail closed!
        assert!(hub
            .export_selective_receipt_proof(ExportSelectiveReceiptRequest {
                order_id: "ord-unpaid-1".to_string(),
                now_unix: now + 5,
                witness_sk: witness_sk.clone(),
                receipt_signer_sk: signer_sk.clone(),
                trusted_witness_pubkey: rogue_sk.compressed_pubkey(),
                trusted_receipt_signer_pubkey: signer_sk.compressed_pubkey(),
            })
            .is_err());

        // Unpinned / mismatched trusted_receipt_signer_pubkey MUST fail closed!
        assert!(hub
            .export_selective_receipt_proof(ExportSelectiveReceiptRequest {
                order_id: "ord-unpaid-1".to_string(),
                now_unix: now + 5,
                witness_sk: witness_sk.clone(),
                receipt_signer_sk: signer_sk.clone(),
                trusted_witness_pubkey: witness_sk.compressed_pubkey(),
                trusted_receipt_signer_pubkey: rogue_sk.compressed_pubkey(),
            })
            .is_err());

        // Same key used for witness and receipt signer MUST fail closed!
        assert!(hub
            .export_selective_receipt_proof(ExportSelectiveReceiptRequest {
                order_id: "ord-unpaid-1".to_string(),
                now_unix: now + 5,
                witness_sk: witness_sk.clone(),
                receipt_signer_sk: witness_sk.clone(),
                trusted_witness_pubkey: witness_sk.compressed_pubkey(),
                trusted_receipt_signer_pubkey: witness_sk.compressed_pubkey(),
            })
            .is_err());

        // HTTP handler without explicit pinned witness / signer keys MUST fail closed!
        assert!(handle_commerce_orders_receipt_proof(
            &format!(r#"{{"order_id":"ord-unpaid-1","now_unix":{}}}"#, now + 5),
            &hub
        )
        .is_err());

        // Genuine export with caller-pinned witness & receipt signer succeeds AND empty
        // `disclosed_entries` fails cleanly without panicking!
        let mut bundle = hub
            .export_selective_receipt_proof(ExportSelectiveReceiptRequest {
                order_id: "ord-unpaid-1".to_string(),
                now_unix: now + 6,
                witness_sk: witness_sk.clone(),
                receipt_signer_sk: signer_sk.clone(),
                trusted_witness_pubkey: witness_sk.compressed_pubkey(),
                trusted_receipt_signer_pubkey: signer_sk.compressed_pubkey(),
            })
            .expect("genuine offline-verified receipt");
        assert!(bundle.offline_verified);
        assert!(bundle.to_json().is_ok());

        bundle.proof.disclosed_entries.clear();
        let empty_err = bundle
            .to_json()
            .expect_err("empty disclosed_entries must return Err, never panic");
        assert!(empty_err.contains("zero disclosed entries"));
    }

    #[test]
    fn regression_os_csprng_failure_fails_closed_without_fallback() {
        let err = fresh_ephemeral_seckey_with(Network::Mainnet, |_| {
            Err("simulated /dev/urandom unavailable".to_string())
        })
        .expect_err("CSPRNG failure must return Err with no deterministic fallback");
        assert!(err.contains("OS CSPRNG failure"));

        let err_zero = fresh_ephemeral_seckey_with(Network::Mainnet, |buf| {
            buf.fill(0);
            Ok(())
        })
        .expect_err("all-zero CSPRNG output must fail closed");
        assert!(err_zero.contains("valid non-zero secp256k1 scalar"));
    }
}
