//! Freebay 3-Axis Programmable Privacy Dial (`freebay_privacy.rs`):
//!
//! 1. **Axis 1 — Who Can View a Listing ([`ListingVisibility`] & [`SealedFreebayListing`]):**
//!    - `Public`: standard cleartext [`SignedFreebayListing`].
//!    - `TrustedCircle`: symmetric Encrypt-then-MAC `FBP1` envelope encrypted under a 32-byte
//!      [`CircleListingKey`] with an 8-byte `circle_routing_tag`, fixed-size padded `4,096` B or
//!      `16,384` B ciphertext buckets (canonical `0x00` trailing pad), pre-decryption TTL & clock-skew
//!      gates, constant-time MAC check, and volatile keystream/key zeroization.
//!    - `DirectSubaddressOnly`: 1-to-1 bespoke private quote intended strictly for `MSCM1` hybrid-PQ
//!      stealth envelope delivery; mechanically blocked from cleartext mirror broadcast and public
//!      [`FreebayDirectory`](crate::freebay::FreebayDirectory) search ingestion unless explicitly
//!      verified as a private quote.
//!
//! 2. **Axis 2 — Seller Standing & Past-Tx Feedback Disclosure ([`StandingDisclosureLevel`] &
//!    [`PrivacyStandingPassport`]):**
//!    - `ZeroHistoryStealth`: `0` past trades, `0` `txid`s, `0` reviews, `0` identity card metadata.
//!    - `ThresholdBlindedProofs`: `1..=64` distinct counterparty-cosigned [`BlindedTradeProof`]s
//!      proving `>= N` happy trades (and local WoT counterparty reachability) with zero `txid`s,
//!      zero amounts, and zero item descriptions revealed.
//!    - `CuratedBlindReviewsAndSelectiveMerkle`: `0..=32` verified [`AnonymousReview`]s (enforcing
//!      `rating >= min_rating_stars`, distinct `token_id` + [`SingleUseStore`] one-time burn without
//!      touching signed bytes) and/or `0..=16` RFC 9162 [`SelectiveReceiptProof`]s verified offline
//!      against [`OrderedTrustManifest`].
//!    - `FullPublicPassport`: full [`IdentityCard`] + verified [`BlindedTradeProof`]s +
//!      [`AnonymousReview`]s.
//!
//! 3. **Axis 3 — Zero-Leakage `MSCM1` Stealth Envelope Wire Invariants ([`Mscm1Bucket`]):**
//!    - Validates fixed `MSCM1` wire framing (`b"MSCM1"`, `version == 1`, `bucket_code` in
//!      `[0x01, 0x02, 0x03]` -> exact `3,216` / `5,264` / `17,552` bytes, `SHA-256` `envelope_id_hex`,
//!      `<= 30d` TTL, and clock-skew bounds) with zero `mastercoin-shielded` dependency.

use std::collections::HashSet;
use std::fmt;

use mastercoin_tx::crypto::{
    tagged_hash, validate_compressed_pubkey, verify_ecdsa_der, SecretKey,
};
use mastercoin_wire::hash::{hmac_sha256, sha256};
use mastercoin_wire::hex;
use mastercoin_wire::single_use::{NoncePoint33, SingleUseStore};
use mastercoin_wire::tx::OutPoint;

use crate::freebay::{SignedFreebayListing, MAX_CLOCK_SKEW_SECS, MAX_LISTING_TTL_SECS};
use crate::freebay_mirror::{parse_signed_listing_json, serialize_signed_listing_json};
use crate::privacy::{ct_eq_32, fill_os_random, random_envelope_nonce, zeroize_slice};
use crate::receipt_merkle::{
    verify_offline_receipt_proof, DisclosedJournalEntry, JournalEntry, OrderedTrustManifest,
    SelectiveReceiptProof, SignedSettlementReceipt, SignedWitnessCheckpoint,
    WitnessCheckpointScheme, WitnessKeyGeneration, MAX_WITNESS_PREFIX_ENTRIES,
};
use crate::reputation::ReceiptOutcome;
use crate::wot::{
    AnonymousReview, BlindReviewToken, BlindedTradeProof, IdentityCard, TrustVerdict, WotGraph,
    WotRole,
};
use crate::wot_store::{
    escape_json, field_unique_array, field_unique_nullable_str, field_unique_str, field_unique_u64,
    parse_der_sig_hex, parse_hex_32, parse_json_root_object, parse_pubkey_hex, JsonVal,
};

// ---------------------------------------------------------------------------
// Protocol Constants, Domain Tags & Bounds
// ---------------------------------------------------------------------------

/// `FBP1` 4-byte wire magic for [`SealedFreebayListing`].
pub const SEALED_LISTING_MAGIC: &[u8; 4] = b"FBP1";

/// `FBP1` wire/JSON envelope version (`1`).
pub const SEALED_LISTING_VERSION: u8 = 1;

/// Fixed 4 KiB padded ciphertext bucket size for [`SealedListingBucket::Bucket4K`].
pub const SEALED_BUCKET_4K_BYTES: usize = 4_096;

/// Fixed 16 KiB padded ciphertext bucket size for [`SealedListingBucket::Bucket16K`].
pub const SEALED_BUCKET_16K_BYTES: usize = 16_384;

/// Null-terminated `HMAC-SHA256` domain tag for `circle_routing_tag` (`[u8; 8]`).
pub const FREEBAY_CIRCLE_TAG_DOMAIN: &[u8] = b"Mastercoin:FreebayCircleTag:v1\0";

const FREEBAY_SEALED_ENC_DOMAIN: &[u8] = b"Mastercoin:FreebaySealedEnc:v1\0";
const FREEBAY_SEALED_MAC_DOMAIN: &[u8] = b"Mastercoin:FreebaySealedMac:v1\0";
const FREEBAY_SEALED_STREAM_DOMAIN: &[u8] = b"Mastercoin:FreebaySealedStream:v1\0";

/// Null-terminated ECDSA signing domain for [`PrivacyStandingPassport`].
pub const FREEBAY_PRIVACY_STANDING_DOMAIN: &[u8] = b"Mastercoin:FreebayPrivacyStanding:v1\0";

/// Protocol version for [`PrivacyStandingPassport`] (`1`).
pub const PRIVACY_STANDING_VERSION_V1: u8 = 1;

/// Maximum [`BlindedTradeProof`]s carried in a [`PrivacyStandingPassport`].
pub const MAX_STANDING_BLINDED_PROOFS: usize = 64;

/// Maximum [`AnonymousReview`]s carried in a [`PrivacyStandingPassport`].
pub const MAX_STANDING_BLIND_REVIEWS: usize = 32;

/// Maximum [`SelectiveReceiptProof`]s carried in a [`PrivacyStandingPassport`].
pub const MAX_STANDING_SELECTIVE_PROOFS: usize = 16;

/// Maximum active witness key generations inside an embedded [`OrderedTrustManifest`].
pub const MAX_STANDING_MANIFEST_GENERATIONS: usize = 32;

/// Maximum disclosed entries per embedded [`SelectiveReceiptProof`].
pub const MAX_STANDING_DISCLOSED_ENTRIES_PER_PROOF: usize = 16;

/// Maximum Merkle inclusion path depth per disclosed journal entry (`log2(50_000) < 16`).
pub const MAX_STANDING_INCLUSION_SIBLINGS: usize = 32;

/// Maximum TTL (`expires_at_unix - created_at_unix`) for a [`PrivacyStandingPassport`] (90 days).
pub const MAX_STANDING_PASSPORT_TTL_SECS: u64 = MAX_LISTING_TTL_SECS;

/// Maximum JSON byte length accepted when parsing an untrusted [`PrivacyStandingPassport`] (256 KiB).
pub const MAX_STANDING_PASSPORT_JSON_BYTES: usize = 262_144;

/// Maximum JSON byte length accepted when parsing an untrusted [`SealedFreebayListing`] (40 KiB).
pub const MAX_SEALED_LISTING_JSON_BYTES: usize = 40_960;

/// `MSCM1` 5-byte wire magic for hybrid-PQ stealth communication envelopes.
pub const MSCM1_MAGIC: &[u8; 5] = b"MSCM1";

/// `MSCM1` protocol version (`1`).
pub const MSCM1_VERSION_V1: u8 = 1;

/// Fixed `MSCM1` hybrid-PQ KEM + ephemeral header byte length (`1,168` bytes).
pub const MSCM1_HEADER_BYTES: usize = 1_168;

/// Exact total wire byte length for `MSCM1` `bucket_code == 0x01` (`1,168 + 2,048 = 3,216`).
pub const MSCM1_BUCKET_2K_TOTAL_BYTES: usize = MSCM1_HEADER_BYTES + 2_048;

/// Exact total wire byte length for `MSCM1` `bucket_code == 0x02` (`1,168 + 4,096 = 5,264`).
pub const MSCM1_BUCKET_4K_TOTAL_BYTES: usize = MSCM1_HEADER_BYTES + 4_096;

/// Exact total wire byte length for `MSCM1` `bucket_code == 0x03` (`1,168 + 16,384 = 17,552`).
pub const MSCM1_BUCKET_16K_TOTAL_BYTES: usize = MSCM1_HEADER_BYTES + 16_384;

/// Maximum TTL (`30` days) accepted on relayed `MSCM1` stealth envelopes.
pub const MAX_STEALTH_ENVELOPE_TTL_SECS: u64 = 30 * 86_400;

fn ct_eq_8(a: &[u8; 8], b: &[u8; 8]) -> bool {
    let mut diff = 0u8;
    for i in 0..8 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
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

fn is_canonical_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// ---------------------------------------------------------------------------
// Axis 1 — Listing Visibility, CircleListingKey & SealedFreebayListing (`FBP1`)
// ---------------------------------------------------------------------------

/// Axis 1 privacy dial governing who can view and index a [`SignedFreebayListing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum ListingVisibility {
    /// Cleartext public marketplace listing replicable on public mirrors and directories.
    #[default]
    Public = 1,
    /// Encrypted under a shared [`CircleListingKey`] (`SealedFreebayListing` `FBP1`) so mirrors
    /// learn zero title, price, category, `DCAN` vault, or seller identity.
    TrustedCircle = 2,
    /// 1-to-1 bespoke private listing/quote delivered exclusively inside an `MSCM1` stealth
    /// envelope; rejected from public `FreebayDirectory` search ingestion unless explicitly
    /// verified as a private quote.
    DirectSubaddressOnly = 3,
}

impl ListingVisibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::TrustedCircle => "trusted_circle",
            Self::DirectSubaddressOnly => "direct_subaddress_only",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "public" => Ok(Self::Public),
            "trusted_circle" | "trusted-circle" | "circle" => Ok(Self::TrustedCircle),
            "direct_subaddress_only" | "direct-subaddress-only" | "subaddress" | "direct" => {
                Ok(Self::DirectSubaddressOnly)
            }
            other => Err(format!(
                "unsupported ListingVisibility '{other}' (expected public, trusted_circle, or direct_subaddress_only)"
            )),
        }
    }
}

/// Compute the 8-byte `circle_routing_tag` from a non-zero 32-byte `circle_key`:
/// `hmac_sha256(&circle_key, b"Mastercoin:FreebayCircleTag:v1\0")[..8]`.
pub fn compute_circle_routing_tag(circle_key: &[u8; 32]) -> Result<[u8; 8], String> {
    if circle_key.iter().all(|&b| b == 0) {
        return Err("CircleListingKey must be non-zero".to_string());
    }
    let mut full = hmac_sha256(circle_key, FREEBAY_CIRCLE_TAG_DOMAIN);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&full[..8]);
    zeroize_slice(&mut full);
    Ok(tag)
}

/// Non-zero 32-byte symmetric key shared with a trusted buyer circle over `MSCM1` stealth chat
/// to encrypt and trial-unseal [`SealedFreebayListing`] envelopes.
///
/// Automatically zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct CircleListingKey([u8; 32]);

impl fmt::Debug for CircleListingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CircleListingKey([REDACTED])")
    }
}

impl Drop for CircleListingKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

impl CircleListingKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, String> {
        if bytes.iter().all(|&b| b == 0) {
            return Err("CircleListingKey must be non-zero".to_string());
        }
        Ok(Self(bytes))
    }

    pub fn generate() -> Result<Self, String> {
        for _ in 0..8 {
            let mut raw = [0u8; 32];
            fill_os_random(&mut raw)?;
            if !raw.iter().all(|&b| b == 0) {
                let out = Self(raw);
                zeroize_slice(&mut raw);
                return Ok(out);
            }
        }
        Err("OS CSPRNG returned all-zero CircleListingKey".to_string())
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, String> {
        let t = hex_str.trim();
        if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("CircleListingKey must be 64 hex characters (value redacted)".to_string());
        }
        let mut decoded =
            hex::decode(t).map_err(|_| "invalid CircleListingKey hex (value redacted)".to_string())?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&decoded);
        zeroize_slice(&mut decoded);
        let res = Self::from_bytes(arr);
        zeroize_slice(&mut arr);
        res
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn routing_tag(&self) -> [u8; 8] {
        compute_circle_routing_tag(&self.0).expect("CircleListingKey is always non-zero")
    }
}

/// Fixed ciphertext padding bucket sizes for [`SealedFreebayListing`] (`FBP1`) so mirror operators
/// cannot fingerprint listings by exact JSON byte length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SealedListingBucket {
    /// `4,096`-byte padded ciphertext bucket (`bucket_code = 1`, max `4,092` JSON bytes).
    Bucket4K = 1,
    /// `16,384`-byte padded ciphertext bucket (`bucket_code = 2`, max `16,380` JSON bytes).
    Bucket16K = 2,
}

impl SealedListingBucket {
    pub fn byte_len(self) -> usize {
        match self {
            Self::Bucket4K => SEALED_BUCKET_4K_BYTES,
            Self::Bucket16K => SEALED_BUCKET_16K_BYTES,
        }
    }

    pub fn from_code(code: u8) -> Result<Self, String> {
        match code {
            1 => Ok(Self::Bucket4K),
            2 => Ok(Self::Bucket16K),
            other => Err(format!(
                "unsupported FBP1 bucket_code {other} (expected 1=4096B or 2=16384B)"
            )),
        }
    }

    pub fn select_for_plaintext_len(
        plain_len: usize,
        requested: Option<Self>,
    ) -> Result<Self, String> {
        if plain_len == 0 {
            return Err("sealed listing plaintext must be non-empty".to_string());
        }
        let needed = plain_len
            .checked_add(4)
            .ok_or_else(|| "sealed listing plaintext length overflow".to_string())?;
        match requested {
            Some(b) => {
                if needed > b.byte_len() {
                    return Err(format!(
                        "listing JSON ({plain_len} bytes + 4B length prefix) exceeds requested {}B bucket",
                        b.byte_len()
                    ));
                }
                Ok(b)
            }
            None => {
                if needed <= SEALED_BUCKET_4K_BYTES {
                    Ok(Self::Bucket4K)
                } else if needed <= SEALED_BUCKET_16K_BYTES {
                    Ok(Self::Bucket16K)
                } else {
                    Err(format!(
                        "listing JSON ({plain_len} bytes + 4B length prefix) exceeds max {SEALED_BUCKET_16K_BYTES}B FBP1 bucket"
                    ))
                }
            }
        }
    }
}

fn derive_sealed_listing_keys(
    circle_key: &[u8; 32],
    nonce: &[u8; 16],
    circle_routing_tag: &[u8; 8],
) -> ([u8; 32], [u8; 32]) {
    let mut enc_pre = Vec::with_capacity(FREEBAY_SEALED_ENC_DOMAIN.len() + 24);
    enc_pre.extend_from_slice(FREEBAY_SEALED_ENC_DOMAIN);
    enc_pre.extend_from_slice(nonce);
    enc_pre.extend_from_slice(circle_routing_tag);
    let enc_key = hmac_sha256(circle_key, &enc_pre);
    zeroize_slice(&mut enc_pre);

    let mut mac_pre = Vec::with_capacity(FREEBAY_SEALED_MAC_DOMAIN.len() + 24);
    mac_pre.extend_from_slice(FREEBAY_SEALED_MAC_DOMAIN);
    mac_pre.extend_from_slice(nonce);
    mac_pre.extend_from_slice(circle_routing_tag);
    let mac_key = hmac_sha256(circle_key, &mac_pre);
    zeroize_slice(&mut mac_pre);

    (enc_key, mac_key)
}

fn xor_sealed_keystream(enc_key: &[u8; 32], nonce: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let prefix_len = FREEBAY_SEALED_STREAM_DOMAIN.len();
    let mut block_in = vec![0u8; prefix_len + 16 + 4];
    block_in[..prefix_len].copy_from_slice(FREEBAY_SEALED_STREAM_DOMAIN);
    block_in[prefix_len..prefix_len + 16].copy_from_slice(nonce);

    for (block_idx, chunk) in data.chunks(32).enumerate() {
        block_in[prefix_len + 16..prefix_len + 20]
            .copy_from_slice(&(block_idx as u32).to_be_bytes());
        let mut ks = hmac_sha256(enc_key, &block_in);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        zeroize_slice(&mut ks);
    }
    zeroize_slice(&mut block_in);
    out
}

#[allow(clippy::too_many_arguments)]
fn compute_sealed_listing_mac(
    mac_key: &[u8; 32],
    version: u8,
    bucket: SealedListingBucket,
    nonce: &[u8; 16],
    circle_routing_tag: &[u8; 8],
    created_at_unix: u64,
    expires_at_unix: u64,
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(4 + 1 + 1 + 16 + 8 + 8 + 8 + 4 + ciphertext.len());
    msg.extend_from_slice(SEALED_LISTING_MAGIC);
    msg.push(version);
    msg.push(bucket as u8);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(circle_routing_tag);
    msg.extend_from_slice(&created_at_unix.to_be_bytes());
    msg.extend_from_slice(&expires_at_unix.to_be_bytes());
    msg.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    msg.extend_from_slice(ciphertext);
    hmac_sha256(mac_key, &msg)
}

/// Circle-encrypted `FBP1` Freebay listing envelope hiding title, price, category, `DCAN` vault,
/// and seller identity behind fixed-size (`4,096` B or `16,384` B) authenticated ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedFreebayListing {
    pub version: u8,
    pub bucket: SealedListingBucket,
    pub nonce: [u8; 16],
    pub circle_routing_tag: [u8; 8],
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub ciphertext: Vec<u8>,
    pub mac: [u8; 32],
}

impl SealedFreebayListing {
    /// Validate public structural bounds (version, bucket size, non-zero nonce, bounded TTL)
    /// without decrypting or requiring a wall-clock reference.
    pub fn validate_structure(&self) -> Result<(), String> {
        if self.version != SEALED_LISTING_VERSION {
            return Err(format!(
                "unsupported SealedFreebayListing version {} (expected {})",
                self.version, SEALED_LISTING_VERSION
            ));
        }
        if self.nonce.iter().all(|&b| b == 0) {
            return Err("SealedFreebayListing nonce must be non-zero".to_string());
        }
        let expected_len = self.bucket.byte_len();
        if self.ciphertext.len() != expected_len {
            return Err(format!(
                "SealedFreebayListing ciphertext length ({}) does not match bucket {:?} ({} bytes)",
                self.ciphertext.len(),
                self.bucket,
                expected_len
            ));
        }
        if self.created_at_unix == 0 {
            return Err("SealedFreebayListing created_at_unix must be > 0".to_string());
        }
        let ttl = self
            .expires_at_unix
            .checked_sub(self.created_at_unix)
            .ok_or_else(|| {
                "SealedFreebayListing expires_at_unix must be strictly greater than created_at_unix"
                    .to_string()
            })?;
        if ttl == 0 || ttl > MAX_LISTING_TTL_SECS {
            return Err(format!(
                "SealedFreebayListing TTL ({ttl}s) must be in 1..={MAX_LISTING_TTL_SECS}"
            ));
        }
        Ok(())
    }

    /// Enforce public envelope bounds, future clock-skew bound, and non-expiry at `now_unix`
    /// BEFORE attempting MAC verification or decryption.
    pub fn validate_at(&self, now_unix: u64) -> Result<(), String> {
        self.validate_structure()?;
        if self.created_at_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(format!(
                "SealedFreebayListing created_at_unix ({}) exceeds now_unix ({now_unix}) + MAX_CLOCK_SKEW_SECS ({MAX_CLOCK_SKEW_SECS})",
                self.created_at_unix
            ));
        }
        if now_unix >= self.expires_at_unix {
            return Err(format!(
                "SealedFreebayListing expired (now={now_unix} >= expires_at={})",
                self.expires_at_unix
            ));
        }
        Ok(())
    }

    /// Encrypt and authenticate a verified [`SignedFreebayListing`] under `circle_key` with a
    /// fresh 16-byte CSPRNG nonce (`privacy::random_envelope_nonce()`).
    pub fn seal(
        listing: &SignedFreebayListing,
        circle_key: &[u8; 32],
        requested_bucket: Option<SealedListingBucket>,
        now_unix: u64,
    ) -> Result<Self, String> {
        let nonce = random_envelope_nonce()?;
        Self::seal_with_nonce(listing, circle_key, nonce, requested_bucket, now_unix)
    }

    /// Deterministic sealing entrypoint taking an explicit non-zero 16-byte `nonce`.
    pub fn seal_with_nonce(
        listing: &SignedFreebayListing,
        circle_key: &[u8; 32],
        nonce: [u8; 16],
        requested_bucket: Option<SealedListingBucket>,
        now_unix: u64,
    ) -> Result<Self, String> {
        if nonce.iter().all(|&b| b == 0) {
            return Err("SealedFreebayListing nonce must be non-zero".to_string());
        }
        if listing.visibility != ListingVisibility::TrustedCircle {
            return Err(format!(
                "SealedFreebayListing requires ListingVisibility::TrustedCircle, got '{}'",
                listing.visibility.as_str()
            ));
        }
        listing.verify(now_unix)?;
        let circle_routing_tag = compute_circle_routing_tag(circle_key)?;

        let mut canonical_json = serialize_signed_listing_json(listing);
        let plain_bytes = canonical_json.as_bytes();
        let bucket =
            SealedListingBucket::select_for_plaintext_len(plain_bytes.len(), requested_bucket)?;
        let bucket_len = bucket.byte_len();

        let mut padded = vec![0u8; bucket_len];
        padded[0..4].copy_from_slice(&(plain_bytes.len() as u32).to_be_bytes());
        padded[4..4 + plain_bytes.len()].copy_from_slice(plain_bytes);
        // Zeroize plaintext JSON buffer immediately after copying into `padded`.
        unsafe { zeroize_slice(canonical_json.as_bytes_mut()) };

        let (mut enc_key, mut mac_key) =
            derive_sealed_listing_keys(circle_key, &nonce, &circle_routing_tag);
        let ciphertext = xor_sealed_keystream(&enc_key, &nonce, &padded);
        zeroize_slice(&mut padded);
        zeroize_slice(&mut enc_key);

        let mac = compute_sealed_listing_mac(
            &mac_key,
            SEALED_LISTING_VERSION,
            bucket,
            &nonce,
            &circle_routing_tag,
            listing.created_at_unix,
            listing.expires_at_unix,
            &ciphertext,
        );
        zeroize_slice(&mut mac_key);

        let sealed = Self {
            version: SEALED_LISTING_VERSION,
            bucket,
            nonce,
            circle_routing_tag,
            created_at_unix: listing.created_at_unix,
            expires_at_unix: listing.expires_at_unix,
            ciphertext,
            mac,
        };
        sealed.validate_at(now_unix)?;
        Ok(sealed)
    }

    /// Trial-unseal this [`SealedFreebayListing`] under `circle_key` at `now_unix`:
    /// - Enforces TTL, expiry, and clock-skew bounds BEFORE checking `circle_routing_tag` or decrypting.
    /// - Returns `Ok(None)` in O(1) if `circle_routing_tag` does not match `circle_key`.
    /// - If `circle_routing_tag` matches, verifies `mac` in constant time (`ct_eq_32`), decrypts,
    ///   enforces canonical `0x00` trailing pad bytes, verifies `listing.verify_signature_only()`,
    ///   verifies outer-vs-inner timestamp parity and `listing.expires_at_unix > now_unix`, and
    ///   zeroizes all derived key/plaintext buffers.
    pub fn try_unseal(
        &self,
        circle_key: &[u8; 32],
        now_unix: u64,
    ) -> Result<Option<SignedFreebayListing>, String> {
        let expected_tag = compute_circle_routing_tag(circle_key)?;
        self.validate_at(now_unix)?;

        if !ct_eq_8(&self.circle_routing_tag, &expected_tag) {
            return Ok(None);
        }

        let (mut enc_key, mut mac_key) =
            derive_sealed_listing_keys(circle_key, &self.nonce, &self.circle_routing_tag);
        let expected_mac = compute_sealed_listing_mac(
            &mac_key,
            self.version,
            self.bucket,
            &self.nonce,
            &self.circle_routing_tag,
            self.created_at_unix,
            self.expires_at_unix,
            &self.ciphertext,
        );
        zeroize_slice(&mut mac_key);

        if !ct_eq_32(&expected_mac, &self.mac) {
            zeroize_slice(&mut enc_key);
            return Err("SealedFreebayListing MAC verification failed".to_string());
        }

        let mut padded = xor_sealed_keystream(&enc_key, &self.nonce, &self.ciphertext);
        zeroize_slice(&mut enc_key);

        let bucket_len = self.bucket.byte_len();
        let plain_len =
            u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
        if plain_len == 0 || plain_len > bucket_len - 4 {
            zeroize_slice(&mut padded);
            return Err("SealedFreebayListing invalid plaintext length prefix".to_string());
        }

        // Constant-time non-zero pad check across the entire trailing padding region.
        let mut non_zero_pad = 0u8;
        for &b in &padded[4 + plain_len..bucket_len] {
            non_zero_pad |= b;
        }
        if non_zero_pad != 0 {
            zeroize_slice(&mut padded);
            return Err(
                "SealedFreebayListing non-zero trailing padding byte rejected".to_string()
            );
        }

        let parse_res = std::str::from_utf8(&padded[4..4 + plain_len])
            .map_err(|_| "SealedFreebayListing decrypted payload is not valid UTF-8".to_string())
            .and_then(parse_signed_listing_json);
        zeroize_slice(&mut padded);

        let listing = parse_res?;
        if listing.visibility != ListingVisibility::TrustedCircle {
            return Err(format!(
                "SealedFreebayListing requires inner ListingVisibility::TrustedCircle, got '{}'",
                listing.visibility.as_str()
            ));
        }
        if listing.created_at_unix != self.created_at_unix
            || listing.expires_at_unix != self.expires_at_unix
        {
            return Err(
                "SealedFreebayListing outer timestamps do not match inner signed listing timestamps"
                    .to_string(),
            );
        }
        listing.verify(now_unix)?;
        Ok(Some(listing))
    }

    /// Encode to canonical `FBP1` binary wire framing:
    /// `b"FBP1" (4B) || version (1B) || bucket_code (1B) || nonce (16B) || circle_routing_tag (8B) || created_at_unix (8B BE) || expires_at_unix (8B BE) || ciphertext (4096|16384 B) || mac (32B)`.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, String> {
        self.validate_structure()?;
        let mut out = Vec::with_capacity(4 + 1 + 1 + 16 + 8 + 8 + 8 + self.ciphertext.len() + 32);
        out.extend_from_slice(SEALED_LISTING_MAGIC);
        out.push(self.version);
        out.push(self.bucket as u8);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.circle_routing_tag);
        out.extend_from_slice(&self.created_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.mac);
        Ok(out)
    }

    /// Decode and structurally validate a canonical `FBP1` binary wire envelope.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, String> {
        const HEADER_LEN: usize = 4 + 1 + 1 + 16 + 8 + 8 + 8;
        const TRAILER_LEN: usize = 32;
        if bytes.len() < HEADER_LEN + SEALED_BUCKET_4K_BYTES + TRAILER_LEN {
            return Err("truncated FBP1 SealedFreebayListing wire envelope".to_string());
        }
        if &bytes[0..4] != SEALED_LISTING_MAGIC {
            return Err("invalid FBP1 SealedFreebayListing magic".to_string());
        }
        let version = bytes[4];
        let bucket = SealedListingBucket::from_code(bytes[5])?;
        let expected_total = HEADER_LEN + bucket.byte_len() + TRAILER_LEN;
        if bytes.len() != expected_total {
            return Err(format!(
                "FBP1 wire envelope length mismatch: expected {expected_total}, got {}",
                bytes.len()
            ));
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[6..22]);
        let mut circle_routing_tag = [0u8; 8];
        circle_routing_tag.copy_from_slice(&bytes[22..30]);
        let created_at_unix = u64::from_be_bytes(bytes[30..38].try_into().unwrap());
        let expires_at_unix = u64::from_be_bytes(bytes[38..46].try_into().unwrap());
        let ct_end = HEADER_LEN + bucket.byte_len();
        let ciphertext = bytes[HEADER_LEN..ct_end].to_vec();
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[ct_end..ct_end + 32]);

        let out = Self {
            version,
            bucket,
            nonce,
            circle_routing_tag,
            created_at_unix,
            expires_at_unix,
            ciphertext,
            mac,
        };
        out.validate_structure()?;
        Ok(out)
    }

    /// Serialize to canonical JSON (`"artifact_kind":"sealed_listing"`).
    pub fn to_json(&self) -> String {
        format!(
            "{{\"artifact_kind\":\"sealed_listing\",\"magic\":\"FBP1\",\"version\":{},\"bucket_code\":{},\"nonce\":\"{}\",\"circle_routing_tag\":\"{}\",\"created_at_unix\":{},\"expires_at_unix\":{},\"ciphertext_hex\":\"{}\",\"mac\":\"{}\"}}",
            self.version,
            self.bucket as u8,
            hex::encode(&self.nonce),
            hex::encode(&self.circle_routing_tag),
            self.created_at_unix,
            self.expires_at_unix,
            hex::encode(&self.ciphertext),
            hex::encode(&self.mac),
        )
    }

    /// Parse and structurally validate a [`SealedFreebayListing`] from parsed JSON object fields.
    pub(crate) fn from_json_fields(fields: &[(String, JsonVal)]) -> Result<Self, String> {
        if let Some(kind) = field_unique_str(fields, "artifact_kind")? {
            if kind != "sealed_listing" {
                return Err(format!(
                    "expected artifact_kind 'sealed_listing', got '{kind}'"
                ));
            }
        }
        let magic = field_unique_str(fields, "magic")?.ok_or("missing 'magic'")?;
        if magic != "FBP1" {
            return Err(format!("invalid SealedFreebayListing magic '{magic}'"));
        }
        let version_u64 = field_unique_u64(fields, "version")?.ok_or("missing 'version'")?;
        let version =
            u8::try_from(version_u64).map_err(|_| "'version' exceeds u8::MAX".to_string())?;
        let bucket_u64 =
            field_unique_u64(fields, "bucket_code")?.ok_or("missing 'bucket_code'")?;
        let bucket_code =
            u8::try_from(bucket_u64).map_err(|_| "'bucket_code' exceeds u8::MAX".to_string())?;
        let bucket = SealedListingBucket::from_code(bucket_code)?;

        let nonce_hex = field_unique_str(fields, "nonce")?.ok_or("missing 'nonce'")?;
        if !is_canonical_lower_hex(nonce_hex, 32) {
            return Err("'nonce' must be 32 canonical lowercase hex characters".to_string());
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&hex::decode(nonce_hex).map_err(|e| format!("decode nonce: {e}"))?);

        let tag_hex = field_unique_str(fields, "circle_routing_tag")?
            .ok_or("missing 'circle_routing_tag'")?;
        if !is_canonical_lower_hex(tag_hex, 16) {
            return Err(
                "'circle_routing_tag' must be 16 canonical lowercase hex characters".to_string(),
            );
        }
        let mut circle_routing_tag = [0u8; 8];
        circle_routing_tag.copy_from_slice(
            &hex::decode(tag_hex).map_err(|e| format!("decode circle_routing_tag: {e}"))?,
        );

        let created_at_unix =
            field_unique_u64(fields, "created_at_unix")?.ok_or("missing 'created_at_unix'")?;
        let expires_at_unix =
            field_unique_u64(fields, "expires_at_unix")?.ok_or("missing 'expires_at_unix'")?;

        let ct_hex =
            field_unique_str(fields, "ciphertext_hex")?.ok_or("missing 'ciphertext_hex'")?;
        let expected_ct_hex_len = bucket.byte_len() * 2;
        if !is_canonical_lower_hex(ct_hex, expected_ct_hex_len) {
            return Err(format!(
                "'ciphertext_hex' must be strictly {expected_ct_hex_len} canonical lowercase hex characters"
            ));
        }
        let ciphertext =
            hex::decode(ct_hex).map_err(|e| format!("decode ciphertext_hex: {e}"))?;

        let mac_hex = field_unique_str(fields, "mac")?.ok_or("missing 'mac'")?;
        if !is_canonical_lower_hex(mac_hex, 64) {
            return Err("'mac' must be 64 canonical lowercase hex characters".to_string());
        }
        let mac = parse_hex_32(mac_hex, "mac")?;

        let out = Self {
            version,
            bucket,
            nonce,
            circle_routing_tag,
            created_at_unix,
            expires_at_unix,
            ciphertext,
            mac,
        };
        out.validate_structure()?;
        Ok(out)
    }

    /// Parse and structurally validate a [`SealedFreebayListing`] from untrusted JSON.
    pub fn from_json(json: &str) -> Result<Self, String> {
        if json.len() > MAX_SEALED_LISTING_JSON_BYTES {
            return Err(format!(
                "SealedFreebayListing JSON ({} bytes) exceeds MAX_SEALED_LISTING_JSON_BYTES ({MAX_SEALED_LISTING_JSON_BYTES})",
                json.len()
            ));
        }
        let fields = parse_json_root_object(json)?;
        Self::from_json_fields(&fields)
    }
}

// ---------------------------------------------------------------------------
// Axis 2 — Seller Standing & Past-Tx Feedback Disclosure
// ---------------------------------------------------------------------------

/// Programmable standing & past-transaction disclosure tier signed inside [`PrivacyStandingPassport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandingDisclosureLevel {
    /// Discloses `0` past trades, `0` `txid`s, `0` reviews, and `0` identity card metadata.
    /// Buyers settle purely via `AtomicDigitalDownload` adaptor fair-exchange or `2-of-3` escrow.
    ZeroHistoryStealth,
    /// Discloses `1..=64` genuine counterparty-cosigned [`BlindedTradeProof`]s proving at least
    /// `claimed_min_happy_trades` distinct happy settlements (zero `txid`s, zero exact amounts,
    /// zero item descriptions).
    ThresholdBlindedProofs {
        claimed_min_happy_trades: u32,
        blinded_proofs: Vec<BlindedTradeProof>,
    },
    /// Discloses `0..=32` genuine [`AnonymousReview`]s (`rating >= min_rating_stars`, distinct
    /// `token_id` + optional [`SingleUseStore`] burn) and/or `0..=16` RFC 9162
    /// [`SelectiveReceiptProof`]s verified offline strictly against the **verifier's** pinned
    /// [`OrderedTrustManifest`] (never a seller-supplied root of trust!).
    CuratedBlindReviewsAndSelectiveMerkle {
        min_rating_stars: u8,
        blind_reviews: Vec<AnonymousReview>,
        selective_merkle_proofs: Vec<SelectiveReceiptProof>,
    },
    /// Full portable storefront passport combining a verified [`IdentityCard`],
    /// [`BlindedTradeProof`]s, and [`AnonymousReview`]s.
    FullPublicPassport {
        card: IdentityCard,
        blinded_proofs: Vec<BlindedTradeProof>,
        blind_reviews: Vec<AnonymousReview>,
    },
}

impl StandingDisclosureLevel {
    pub fn tier_str(&self) -> &'static str {
        match self {
            Self::ZeroHistoryStealth => "zero_history_stealth",
            Self::ThresholdBlindedProofs { .. } => "threshold_blinded_proofs",
            Self::CuratedBlindReviewsAndSelectiveMerkle { .. } => {
                "curated_blind_reviews_and_selective_merkle"
            }
            Self::FullPublicPassport { .. } => "full_public_passport",
        }
    }
}

/// Structured verification summary returned by [`PrivacyStandingPassport::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingVerificationReport {
    pub seller_pubkey: [u8; 33],
    pub tier_name: &'static str,
    pub seller_wot_verdict: Option<TrustVerdict>,
    pub seller_wot_score: Option<u8>,
    pub distinct_happy_blinded_proofs: u32,
    pub wot_reachable_counterparties: u32,
    pub verified_blind_reviews: u32,
    pub independent_issuer_reviews: u32,
    pub selective_merkle_proofs_verified: u32,
    pub recommended_settlement_mode: &'static str,
}

impl StandingVerificationReport {
    pub fn to_json(&self) -> String {
        let verdict_json = match self.seller_wot_verdict {
            Some(v) => format!("\"{}\"", v.as_str()),
            None => "null".to_string(),
        };
        let score_json = match self.seller_wot_score {
            Some(s) => s.to_string(),
            None => "null".to_string(),
        };
        format!(
            "{{\"ok\":true,\"seller_pubkey\":\"{}\",\"tier\":\"{}\",\"seller_wot_verdict\":{},\"seller_wot_score\":{},\"distinct_happy_blinded_proofs\":{},\"wot_reachable_counterparties\":{},\"verified_blind_reviews\":{},\"independent_issuer_reviews\":{},\"selective_merkle_proofs_verified\":{},\"recommended_settlement_mode\":\"{}\"}}",
            hex::encode(&self.seller_pubkey),
            self.tier_name,
            verdict_json,
            score_json,
            self.distinct_happy_blinded_proofs,
            self.wot_reachable_counterparties,
            self.verified_blind_reviews,
            self.independent_issuer_reviews,
            self.selective_merkle_proofs_verified,
            self.recommended_settlement_mode,
        )
    }
}

fn push_blinded_trade_proof_injective(buf: &mut Vec<u8>, p: &BlindedTradeProof) {
    buf.push(p.version);
    buf.extend_from_slice(&p.subject_pubkey);
    buf.push(p.subject_role as u8);
    buf.extend_from_slice(&p.counterparty_pubkey);
    buf.extend_from_slice(&p.receipt_commitment);
    buf.push(p.amount_tier);
    buf.push(p.outcome as u8);
    buf.extend_from_slice(&p.issued_at.to_be_bytes());
    push_bytes_u32(buf, &p.signature);
}

fn push_anonymous_review_injective(buf: &mut Vec<u8>, r: &AnonymousReview) {
    buf.push(r.version);
    buf.extend_from_slice(&r.token.issuer_pubkey);
    buf.extend_from_slice(&r.token.subject_pubkey);
    buf.push(r.token.subject_role as u8);
    buf.extend_from_slice(&r.token.token_id);
    buf.extend_from_slice(&r.token.reviewer_ephemeral_pubkey);
    buf.extend_from_slice(&r.token.blind_r);
    buf.extend_from_slice(&r.token.blind_s);
    buf.push(r.rating);
    buf.extend_from_slice(&r.comment_hash);
    buf.extend_from_slice(&r.issued_at.to_be_bytes());
    push_bytes_u32(buf, &r.review_signature);
}

fn push_identity_card_injective(buf: &mut Vec<u8>, c: &IdentityCard) {
    buf.push(c.version);
    buf.extend_from_slice(&c.identity_pubkey);
    buf.push(c.role as u8);
    push_str_u32(buf, &c.display_name);
    push_opt_str_u32(buf, &c.onion_endpoint);
    match &c.shielded_address_hash {
        None => buf.push(0x00),
        Some(h) => {
            buf.push(0x01);
            buf.extend_from_slice(h);
        }
    }
    buf.extend_from_slice(&c.fee_bps.to_be_bytes());
    push_opt_str_u32(buf, &c.bond_address);
    buf.extend_from_slice(&c.created_at.to_be_bytes());
    push_bytes_u32(buf, &c.signature);
}

fn push_selective_receipt_proof_injective(buf: &mut Vec<u8>, sp: &SelectiveReceiptProof) {
    let rec = &sp.receipt;
    buf.push(rec.version);
    buf.extend_from_slice(&rec.receipt_id);
    buf.extend_from_slice(&rec.funding_outpoint.txid);
    buf.extend_from_slice(&rec.funding_outpoint.vout.to_be_bytes());
    buf.extend_from_slice(&rec.property_id.to_be_bytes());
    buf.extend_from_slice(&rec.worker_policy_hash);
    buf.extend_from_slice(&rec.total_amount.to_be_bytes());
    buf.extend_from_slice(&rec.buyer_refund.to_be_bytes());
    buf.extend_from_slice(&rec.seller_payout.to_be_bytes());
    buf.extend_from_slice(&rec.captured_fee.to_be_bytes());
    buf.extend_from_slice(&(rec.referenced_seqs.len() as u32).to_be_bytes());
    for &seq in &rec.referenced_seqs {
        buf.extend_from_slice(&seq.to_be_bytes());
    }
    buf.extend_from_slice(&rec.issued_at_unix.to_be_bytes());
    buf.extend_from_slice(&rec.signer_pubkey);
    push_bytes_u32(buf, &rec.signature);

    let ckpt = &sp.checkpoint;
    match &ckpt.scheme {
        WitnessCheckpointScheme::V1Genesis => {
            buf.push(0x01);
        }
        WitnessCheckpointScheme::V2Rotated { key_id, generation } => {
            buf.push(0x02);
            push_str_u32(buf, key_id);
            buf.extend_from_slice(&generation.to_be_bytes());
        }
    }
    buf.extend_from_slice(&ckpt.stream_fingerprint);
    buf.extend_from_slice(&(ckpt.entry_count as u64).to_be_bytes());
    buf.extend_from_slice(&ckpt.merkle_root);
    buf.extend_from_slice(&ckpt.witnessed_at_unix.to_be_bytes());
    push_bytes_u32(buf, &ckpt.signature);

    buf.extend_from_slice(&(sp.disclosed_entries.len() as u32).to_be_bytes());
    for de in &sp.disclosed_entries {
        let e = &de.entry;
        buf.extend_from_slice(&e.seq.to_be_bytes());
        buf.extend_from_slice(&e.receipt_id);
        buf.extend_from_slice(&e.funding_outpoint.txid);
        buf.extend_from_slice(&e.funding_outpoint.vout.to_be_bytes());
        buf.extend_from_slice(&e.property_id.to_be_bytes());
        buf.extend_from_slice(&e.buyer_refund.to_be_bytes());
        buf.extend_from_slice(&e.seller_payout.to_be_bytes());
        buf.extend_from_slice(&e.captured_fee.to_be_bytes());
        buf.extend_from_slice(&e.memo_hash);
        buf.extend_from_slice(&e.prev_chain_hash);
        buf.extend_from_slice(&e.payload_hash);
        buf.extend_from_slice(&e.chain_hash);
        buf.extend_from_slice(&(de.inclusion_path.len() as u32).to_be_bytes());
        for sib in &de.inclusion_path {
            push_str_u32(buf, sib);
        }
    }
}

fn review_token_burn_point(token: &BlindReviewToken) -> Result<NoncePoint33, String> {
    let mut pre = [0u8; 33 + 33 + 1 + 32];
    pre[0..33].copy_from_slice(&token.issuer_pubkey);
    pre[33..66].copy_from_slice(&token.subject_pubkey);
    pre[66] = token.subject_role as u8;
    pre[67..99].copy_from_slice(&token.token_id);
    let digest = tagged_hash("Mastercoin/FreebayReviewTokenBurn/v1", &pre);
    let mut pt = [0u8; 33];
    pt[0] = 0x02;
    pt[1..33].copy_from_slice(&digest);
    NoncePoint33::from_array(pt).map_err(|e| format!("derive review token burn point: {e}"))
}

fn is_pubkey_revoked_in_wot(pk: &[u8; 33], wot: &WotGraph) -> bool {
    wot.evaluate(*pk, WotRole::Arbiter)
        .map(|e| e.verdict == TrustVerdict::Revoked)
        .unwrap_or(true)
        || wot
            .evaluate(*pk, WotRole::Seller)
            .map(|e| e.verdict == TrustVerdict::Revoked)
            .unwrap_or(true)
}

fn is_counterparty_reachable_in_wot(cp: &[u8; 33], wot: &WotGraph) -> bool {
    let eval_seller = wot.evaluate(*cp, WotRole::Seller).ok();
    let eval_arbiter = wot.evaluate(*cp, WotRole::Arbiter).ok();
    if eval_seller
        .as_ref()
        .is_some_and(|e| e.verdict == TrustVerdict::Revoked)
        || eval_arbiter
            .as_ref()
            .is_some_and(|e| e.verdict == TrustVerdict::Revoked)
    {
        return false;
    }
    if wot.compute_all_trusted_actors().contains(cp) {
        return true;
    }
    eval_seller
        .as_ref()
        .is_some_and(|e| matches!(e.verdict, TrustVerdict::Trusted | TrustVerdict::Cautious))
        || eval_arbiter
            .as_ref()
            .is_some_and(|e| matches!(e.verdict, TrustVerdict::Trusted | TrustVerdict::Cautious))
}

/// Seller-signed programmable reputation disclosure passport (`Mastercoin:FreebayPrivacyStanding:v1\0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyStandingPassport {
    pub version: u8,
    pub seller_pubkey: [u8; 33],
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub level: StandingDisclosureLevel,
    pub seller_sig: Vec<u8>,
}

impl PrivacyStandingPassport {
    /// Canonical 1-to-1 injective signing digest (`b"Mastercoin:FreebayPrivacyStanding:v1\0"`).
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(FREEBAY_PRIVACY_STANDING_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.seller_pubkey);
        buf.extend_from_slice(&self.created_at_unix.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_unix.to_be_bytes());

        match &self.level {
            StandingDisclosureLevel::ZeroHistoryStealth => {
                buf.push(0x01);
            }
            StandingDisclosureLevel::ThresholdBlindedProofs {
                claimed_min_happy_trades,
                blinded_proofs,
            } => {
                buf.push(0x02);
                buf.extend_from_slice(&claimed_min_happy_trades.to_be_bytes());
                buf.extend_from_slice(&(blinded_proofs.len() as u32).to_be_bytes());
                for p in blinded_proofs {
                    push_blinded_trade_proof_injective(&mut buf, p);
                }
            }
            StandingDisclosureLevel::CuratedBlindReviewsAndSelectiveMerkle {
                min_rating_stars,
                blind_reviews,
                selective_merkle_proofs,
            } => {
                buf.push(0x03);
                buf.push(*min_rating_stars);
                buf.extend_from_slice(&(blind_reviews.len() as u32).to_be_bytes());
                for r in blind_reviews {
                    push_anonymous_review_injective(&mut buf, r);
                }
                buf.extend_from_slice(&(selective_merkle_proofs.len() as u32).to_be_bytes());
                for sp in selective_merkle_proofs {
                    push_selective_receipt_proof_injective(&mut buf, sp);
                }
            }
            StandingDisclosureLevel::FullPublicPassport {
                card,
                blinded_proofs,
                blind_reviews,
            } => {
                buf.push(0x04);
                push_identity_card_injective(&mut buf, card);
                buf.extend_from_slice(&(blinded_proofs.len() as u32).to_be_bytes());
                for p in blinded_proofs {
                    push_blinded_trade_proof_injective(&mut buf, p);
                }
                buf.extend_from_slice(&(blind_reviews.len() as u32).to_be_bytes());
                for r in blind_reviews {
                    push_anonymous_review_injective(&mut buf, r);
                }
            }
        }

        sha256(&buf)
    }

    fn validate_and_verify_inner(
        &self,
        viewer_wot: Option<&WotGraph>,
        pinned_manifest: Option<&OrderedTrustManifest>,
        require_manifest_for_selective: bool,
        now_unix: Option<u64>,
    ) -> Result<(StandingVerificationReport, Vec<NoncePoint33>), String> {
        if self.version != PRIVACY_STANDING_VERSION_V1 {
            return Err(format!(
                "unsupported PrivacyStandingPassport version {}",
                self.version
            ));
        }
        validate_compressed_pubkey(&self.seller_pubkey)
            .map_err(|e| format!("invalid seller_pubkey: {e}"))?;
        if self.created_at_unix == 0 {
            return Err("created_at_unix must be > 0".to_string());
        }
        let ttl = self
            .expires_at_unix
            .checked_sub(self.created_at_unix)
            .ok_or_else(|| "expires_at_unix must be strictly greater than created_at_unix".to_string())?;
        if ttl == 0 || ttl > MAX_STANDING_PASSPORT_TTL_SECS {
            return Err(format!(
                "PrivacyStandingPassport TTL ({ttl}s) must be in 1..={MAX_STANDING_PASSPORT_TTL_SECS}"
            ));
        }
        if let Some(now) = now_unix {
            if self.created_at_unix > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
                return Err(format!(
                    "PrivacyStandingPassport created_at_unix ({}) exceeds now_unix ({now}) + MAX_CLOCK_SKEW_SECS ({MAX_CLOCK_SKEW_SECS})",
                    self.created_at_unix
                ));
            }
            if now >= self.expires_at_unix {
                return Err(format!(
                    "PrivacyStandingPassport expired (now={now} >= expires_at={})",
                    self.expires_at_unix
                ));
            }
        }

        let (seller_wot_verdict, seller_wot_score) = match viewer_wot {
            Some(wot) => {
                let eval = wot.evaluate(self.seller_pubkey, WotRole::Seller)?;
                if eval.verdict == TrustVerdict::Revoked {
                    return Err(
                        "PrivacyStandingPassport rejected: seller_pubkey is actively revoked in viewer Web of Trust"
                            .to_string(),
                    );
                }
                (Some(eval.verdict), Some(eval.score))
            }
            None => (None, None),
        };

        let mut distinct_happy_blinded_proofs = 0u32;
        let mut wot_reachable_counterparties = 0u32;
        let mut verified_blind_reviews = 0u32;
        let mut independent_issuer_reviews = 0u32;
        let mut selective_merkle_proofs_verified = 0u32;
        let mut pending_burns: Vec<NoncePoint33> = Vec::new();

        match &self.level {
            StandingDisclosureLevel::ZeroHistoryStealth => {}
            StandingDisclosureLevel::ThresholdBlindedProofs {
                claimed_min_happy_trades,
                blinded_proofs,
            } => {
                if *claimed_min_happy_trades == 0 {
                    return Err("claimed_min_happy_trades must be >= 1".to_string());
                }
                if blinded_proofs.is_empty() || blinded_proofs.len() > MAX_STANDING_BLINDED_PROOFS {
                    return Err(format!(
                        "ThresholdBlindedProofs must carry 1..={MAX_STANDING_BLINDED_PROOFS} proofs, got {}",
                        blinded_proofs.len()
                    ));
                }
                let mut seen_pairs: HashSet<([u8; 32], [u8; 33])> =
                    HashSet::with_capacity(blinded_proofs.len());
                let mut seen_commitments: HashSet<[u8; 32]> =
                    HashSet::with_capacity(blinded_proofs.len());
                let mut reachable_cps: HashSet<[u8; 33]> = HashSet::new();

                for (idx, proof) in blinded_proofs.iter().enumerate() {
                    if proof.subject_pubkey != self.seller_pubkey {
                        return Err(format!(
                            "blinded_proofs[{idx}] subject_pubkey does not match passport seller_pubkey"
                        ));
                    }
                    if proof.subject_role != WotRole::Seller {
                        return Err(format!(
                            "blinded_proofs[{idx}] subject_role must be WotRole::Seller"
                        ));
                    }
                    if proof.outcome != ReceiptOutcome::HappyPath {
                        return Err(format!(
                            "blinded_proofs[{idx}] outcome must be HappyPath for ThresholdBlindedProofs"
                        ));
                    }
                    if let Some(now) = now_unix {
                        if proof.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
                            return Err(format!(
                                "blinded_proofs[{idx}] issued_at exceeds clock-skew bound"
                            ));
                        }
                    }
                    if !seen_pairs.insert((proof.receipt_commitment, proof.counterparty_pubkey))
                        || !seen_commitments.insert(proof.receipt_commitment)
                    {
                        return Err(format!(
                            "duplicate BlindedTradeProof stuffing rejected at blinded_proofs[{idx}]"
                        ));
                    }
                    if !proof.verify()? {
                        return Err(format!(
                            "blinded_proofs[{idx}] ECDSA signature verification failed"
                        ));
                    }
                    if let Some(wot) = viewer_wot {
                        if is_counterparty_reachable_in_wot(&proof.counterparty_pubkey, wot) {
                            reachable_cps.insert(proof.counterparty_pubkey);
                        }
                    }
                }

                distinct_happy_blinded_proofs = seen_commitments.len() as u32;
                if distinct_happy_blinded_proofs < *claimed_min_happy_trades {
                    return Err(format!(
                        "distinct verified happy BlindedTradeProofs ({distinct_happy_blinded_proofs}) < claimed_min_happy_trades ({claimed_min_happy_trades})"
                    ));
                }
                wot_reachable_counterparties = reachable_cps.len() as u32;
            }
            StandingDisclosureLevel::CuratedBlindReviewsAndSelectiveMerkle {
                min_rating_stars,
                blind_reviews,
                selective_merkle_proofs,
            } => {
                if !(1..=5).contains(min_rating_stars) {
                    return Err(format!(
                        "min_rating_stars ({min_rating_stars}) must be in 1..=5"
                    ));
                }
                if blind_reviews.len() > MAX_STANDING_BLIND_REVIEWS {
                    return Err(format!(
                        "blind_reviews count ({}) exceeds MAX_STANDING_BLIND_REVIEWS ({MAX_STANDING_BLIND_REVIEWS})",
                        blind_reviews.len()
                    ));
                }
                if selective_merkle_proofs.len() > MAX_STANDING_SELECTIVE_PROOFS {
                    return Err(format!(
                        "selective_merkle_proofs count ({}) exceeds MAX_STANDING_SELECTIVE_PROOFS ({MAX_STANDING_SELECTIVE_PROOFS})",
                        selective_merkle_proofs.len()
                    ));
                }
                if blind_reviews.is_empty() && selective_merkle_proofs.is_empty() {
                    return Err(
                        "CuratedBlindReviewsAndSelectiveMerkle requires at least 1 blind_review or 1 selective_merkle_proof"
                            .to_string(),
                    );
                }

                let mut seen_token_ids: HashSet<[u8; 32]> =
                    HashSet::with_capacity(blind_reviews.len());
                let mut seen_blind_nonces: HashSet<NoncePoint33> =
                    HashSet::with_capacity(blind_reviews.len());

                for (idx, rev) in blind_reviews.iter().enumerate() {
                    if rev.token.subject_pubkey != self.seller_pubkey {
                        return Err(format!(
                            "blind_reviews[{idx}] subject_pubkey does not match passport seller_pubkey"
                        ));
                    }
                    if rev.token.subject_role != WotRole::Seller {
                        return Err(format!(
                            "blind_reviews[{idx}] subject_role must be WotRole::Seller"
                        ));
                    }
                    if rev.rating < *min_rating_stars {
                        return Err(format!(
                            "blind_reviews[{idx}] rating ({}) is below min_rating_stars ({min_rating_stars})",
                            rev.rating
                        ));
                    }
                    if let Some(now) = now_unix {
                        if rev.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
                            return Err(format!(
                                "blind_reviews[{idx}] issued_at exceeds clock-skew bound"
                            ));
                        }
                    }
                    if !seen_token_ids.insert(rev.token.token_id) {
                        return Err(format!(
                            "duplicate AnonymousReview token_id replay rejected at blind_reviews[{idx}]"
                        ));
                    }
                    let blind_r_pt = NoncePoint33::from_array(rev.token.blind_r)
                        .map_err(|e| format!("blind_reviews[{idx}] invalid blind_r: {e}"))?;
                    if !seen_blind_nonces.insert(blind_r_pt) {
                        return Err(format!(
                            "duplicate AnonymousReview blind_r nonce replay rejected at blind_reviews[{idx}]"
                        ));
                    }
                    if !rev.verify()? {
                        return Err(format!(
                            "blind_reviews[{idx}] Blind Schnorr / ECDSA verification failed"
                        ));
                    }
                    if let Some(wot) = viewer_wot {
                        if is_pubkey_revoked_in_wot(&rev.token.issuer_pubkey, wot) {
                            return Err(format!(
                                "blind_reviews[{idx}] token issuer is actively revoked in viewer Web of Trust"
                            ));
                        }
                    }
                    if rev.token.issuer_pubkey != self.seller_pubkey {
                        independent_issuer_reviews += 1;
                    }
                    pending_burns.push(review_token_burn_point(&rev.token)?);
                }
                verified_blind_reviews = blind_reviews.len() as u32;

                if !selective_merkle_proofs.is_empty() {
                    let mut seen_receipt_ids: HashSet<[u8; 32]> =
                        HashSet::with_capacity(selective_merkle_proofs.len());
                    for (idx, sp) in selective_merkle_proofs.iter().enumerate() {
                        if sp.disclosed_entries.is_empty()
                            || sp.disclosed_entries.len() > MAX_STANDING_DISCLOSED_ENTRIES_PER_PROOF
                        {
                            return Err(format!(
                                "selective_merkle_proofs[{idx}] disclosed_entries count out of bounds"
                            ));
                        }
                        if sp.checkpoint.entry_count == 0
                            || sp.checkpoint.entry_count > MAX_WITNESS_PREFIX_ENTRIES
                        {
                            return Err(format!(
                                "selective_merkle_proofs[{idx}] checkpoint entry_count out of bounds"
                            ));
                        }
                        if !seen_receipt_ids.insert(sp.receipt.receipt_id) {
                            return Err(format!(
                                "duplicate SelectiveReceiptProof receipt_id stuffing rejected at selective_merkle_proofs[{idx}]"
                            ));
                        }
                        sp.receipt.verify_self().map_err(|e| {
                            format!("selective_merkle_proofs[{idx}] receipt self-verify failed: {e}")
                        })?;
                    }

                    if require_manifest_for_selective || pinned_manifest.is_some() {
                        let manifest = pinned_manifest.ok_or_else(|| {
                            "selective_merkle_proofs require an explicit verifier-pinned OrderedTrustManifest"
                                .to_string()
                        })?;
                        let mut allowed_signers: Vec<[u8; 33]> = vec![self.seller_pubkey];
                        if !allowed_signers.contains(&manifest.genesis_pubkey()) {
                            allowed_signers.push(manifest.genesis_pubkey());
                        }
                        for g in manifest.active_generations() {
                            if !allowed_signers.contains(&g.pubkey) {
                                allowed_signers.push(g.pubkey);
                            }
                        }
                        if let Some(wot) = viewer_wot {
                            if is_pubkey_revoked_in_wot(&manifest.genesis_pubkey(), wot) {
                                return Err(
                                    "selective_merkle_proofs witness genesis_pubkey is revoked in viewer Web of Trust"
                                        .to_string(),
                                );
                            }
                        }

                        for (idx, sp) in selective_merkle_proofs.iter().enumerate() {
                            let mut local_signers = allowed_signers.clone();
                            if let Some(wot) = viewer_wot {
                                // Check that the checkpoint's resolved signing witness pubkey is NOT revoked in viewer_wot
                                match &sp.checkpoint.scheme {
                                    WitnessCheckpointScheme::V1Genesis => {
                                        if is_pubkey_revoked_in_wot(&manifest.genesis_pubkey(), wot)
                                        {
                                            return Err(format!(
                                                "selective_merkle_proofs[{idx}] v1 checkpoint witness is revoked in viewer Web of Trust"
                                            ));
                                        }
                                    }
                                    WitnessCheckpointScheme::V2Rotated {
                                        key_id,
                                        generation,
                                    } => {
                                        if let Some(gen_entry) = manifest
                                            .active_generations()
                                            .iter()
                                            .find(|g| {
                                                g.generation == *generation && g.key_id == *key_id
                                            })
                                        {
                                            if is_pubkey_revoked_in_wot(&gen_entry.pubkey, wot) {
                                                return Err(format!(
                                                    "selective_merkle_proofs[{idx}] rotated checkpoint witness key '{key_id}' (gen {generation}) is revoked in viewer Web of Trust"
                                                ));
                                            }
                                        }
                                    }
                                }
                                if is_pubkey_revoked_in_wot(&sp.receipt.signer_pubkey, wot) {
                                    return Err(format!(
                                        "selective_merkle_proofs[{idx}] receipt signer is revoked in viewer Web of Trust"
                                    ));
                                }
                                let signer_eval =
                                    wot.evaluate(sp.receipt.signer_pubkey, WotRole::Arbiter)?;
                                if signer_eval.verdict == TrustVerdict::Trusted
                                    && !local_signers.contains(&sp.receipt.signer_pubkey)
                                {
                                    local_signers.push(sp.receipt.signer_pubkey);
                                }
                            }
                            verify_offline_receipt_proof(sp, &local_signers, manifest).map_err(
                                |e| {
                                    format!(
                                        "selective_merkle_proofs[{idx}] failed offline verification against pinned manifest: {e}"
                                    )
                                },
                            )?;
                        }
                        selective_merkle_proofs_verified = selective_merkle_proofs.len() as u32;
                    }
                }
            }
            StandingDisclosureLevel::FullPublicPassport {
                card,
                blinded_proofs,
                blind_reviews,
            } => {
                if card.identity_pubkey != self.seller_pubkey {
                    return Err(
                        "FullPublicPassport card.identity_pubkey does not match passport seller_pubkey"
                            .to_string(),
                    );
                }
                if card.role != WotRole::Seller {
                    return Err("FullPublicPassport card.role must be WotRole::Seller".to_string());
                }
                if let Some(now) = now_unix {
                    if card.created_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
                        return Err("FullPublicPassport card.created_at exceeds clock-skew bound".to_string());
                    }
                }
                if !card.verify()? {
                    return Err("FullPublicPassport IdentityCard signature invalid".to_string());
                }
                if blinded_proofs.len() > MAX_STANDING_BLINDED_PROOFS {
                    return Err(format!(
                        "FullPublicPassport blinded_proofs count ({}) exceeds {MAX_STANDING_BLINDED_PROOFS}",
                        blinded_proofs.len()
                    ));
                }
                if blind_reviews.len() > MAX_STANDING_BLIND_REVIEWS {
                    return Err(format!(
                        "FullPublicPassport blind_reviews count ({}) exceeds {MAX_STANDING_BLIND_REVIEWS}",
                        blind_reviews.len()
                    ));
                }

                let mut seen_commitments: HashSet<[u8; 32]> =
                    HashSet::with_capacity(blinded_proofs.len());
                let mut reachable_cps: HashSet<[u8; 33]> = HashSet::new();
                for (idx, proof) in blinded_proofs.iter().enumerate() {
                    if proof.subject_pubkey != self.seller_pubkey {
                        return Err(format!(
                            "FullPublicPassport blinded_proofs[{idx}] subject_pubkey mismatch"
                        ));
                    }
                    if proof.subject_role != WotRole::Seller {
                        return Err(format!(
                            "FullPublicPassport blinded_proofs[{idx}] subject_role must be Seller"
                        ));
                    }
                    if let Some(now) = now_unix {
                        if proof.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
                            return Err(format!(
                                "FullPublicPassport blinded_proofs[{idx}] issued_at exceeds clock-skew bound"
                            ));
                        }
                    }
                    if !seen_commitments.insert(proof.receipt_commitment) {
                        return Err(format!(
                            "duplicate BlindedTradeProof stuffing rejected at blinded_proofs[{idx}]"
                        ));
                    }
                    if !proof.verify()? {
                        return Err(format!(
                            "FullPublicPassport blinded_proofs[{idx}] signature invalid"
                        ));
                    }
                    if proof.outcome == ReceiptOutcome::HappyPath {
                        distinct_happy_blinded_proofs += 1;
                        if let Some(wot) = viewer_wot {
                            if is_counterparty_reachable_in_wot(&proof.counterparty_pubkey, wot) {
                                reachable_cps.insert(proof.counterparty_pubkey);
                            }
                        }
                    }
                }
                wot_reachable_counterparties = reachable_cps.len() as u32;

                let mut seen_token_ids: HashSet<[u8; 32]> =
                    HashSet::with_capacity(blind_reviews.len());
                let mut seen_blind_nonces: HashSet<NoncePoint33> =
                    HashSet::with_capacity(blind_reviews.len());
                for (idx, rev) in blind_reviews.iter().enumerate() {
                    if rev.token.subject_pubkey != self.seller_pubkey {
                        return Err(format!(
                            "FullPublicPassport blind_reviews[{idx}] subject_pubkey mismatch"
                        ));
                    }
                    if rev.token.subject_role != WotRole::Seller {
                        return Err(format!(
                            "FullPublicPassport blind_reviews[{idx}] subject_role must be Seller"
                        ));
                    }
                    if let Some(now) = now_unix {
                        if rev.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
                            return Err(format!(
                                "FullPublicPassport blind_reviews[{idx}] issued_at exceeds clock-skew bound"
                            ));
                        }
                    }
                    if !seen_token_ids.insert(rev.token.token_id) {
                        return Err(format!(
                            "duplicate AnonymousReview token_id replay rejected at blind_reviews[{idx}]"
                        ));
                    }
                    let blind_r_pt = NoncePoint33::from_array(rev.token.blind_r)
                        .map_err(|e| format!("blind_reviews[{idx}] invalid blind_r: {e}"))?;
                    if !seen_blind_nonces.insert(blind_r_pt) {
                        return Err(format!(
                            "duplicate AnonymousReview blind_r nonce replay rejected at blind_reviews[{idx}]"
                        ));
                    }
                    if !rev.verify()? {
                        return Err(format!(
                            "FullPublicPassport blind_reviews[{idx}] signature invalid"
                        ));
                    }
                    if let Some(wot) = viewer_wot {
                        if is_pubkey_revoked_in_wot(&rev.token.issuer_pubkey, wot) {
                            return Err(format!(
                                "FullPublicPassport blind_reviews[{idx}] token issuer is actively revoked in viewer Web of Trust"
                            ));
                        }
                    }
                    if rev.token.issuer_pubkey != self.seller_pubkey {
                        independent_issuer_reviews += 1;
                    }
                    pending_burns.push(review_token_burn_point(&rev.token)?);
                }
                verified_blind_reviews = blind_reviews.len() as u32;
            }
        }

        let recommended_settlement_mode = if matches!(
            self.level,
            StandingDisclosureLevel::ZeroHistoryStealth
        ) || seller_wot_verdict != Some(TrustVerdict::Trusted)
        {
            "atomic_adaptor_or_2of3_escrow"
        } else {
            "trusted_direct_0pct_or_escrow"
        };

        Ok((
            StandingVerificationReport {
                seller_pubkey: self.seller_pubkey,
                tier_name: self.level.tier_str(),
                seller_wot_verdict,
                seller_wot_score,
                distinct_happy_blinded_proofs,
                wot_reachable_counterparties,
                verified_blind_reviews,
                independent_issuer_reviews,
                selective_merkle_proofs_verified,
                recommended_settlement_mode,
            },
            pending_burns,
        ))
    }

    /// Sign this standing passport with `seller_sk`, validating all embedded proofs/reviews and
    /// self-verifying strict BIP-66 low-S DER ECDSA.
    pub fn sign(&mut self, seller_sk: &SecretKey) -> Result<(), String> {
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("seller_sk does not match passport.seller_pubkey".to_string());
        }
        self.validate_and_verify_inner(None, None, false, None)?;
        let digest = self.signing_digest();
        let sig = seller_sk.sign_ecdsa_der(&digest);
        if !verify_ecdsa_der(&self.seller_pubkey, &digest, &sig)? {
            return Err("internal self-verify failed on PrivacyStandingPassport".to_string());
        }
        self.seller_sig = sig;
        Ok(())
    }

    /// Create and sign a verified [`PrivacyStandingPassport`].
    pub fn create_signed(
        seller_sk: &SecretKey,
        created_at_unix: u64,
        expires_at_unix: u64,
        level: StandingDisclosureLevel,
    ) -> Result<Self, String> {
        let mut passport = Self {
            version: PRIVACY_STANDING_VERSION_V1,
            seller_pubkey: seller_sk.compressed_pubkey(),
            created_at_unix,
            expires_at_unix,
            level,
            seller_sig: Vec::new(),
        };
        passport.sign(seller_sk)?;
        Ok(passport)
    }

    /// Verify `seller_sig` and all embedded cryptographic proofs without requiring `now_unix`
    /// (fails closed if `selective_merkle_proofs` is non-empty; use
    /// [`Self::verify_signature_only_with_manifest`] when verifying selective Merkle proofs).
    pub fn verify_signature_only(&self) -> Result<StandingVerificationReport, String> {
        self.verify_signature_only_with_manifest(None)
    }

    /// Stateless signature + embedded proof verification with an explicit verifier-pinned
    /// [`OrderedTrustManifest`].
    pub fn verify_signature_only_with_manifest(
        &self,
        pinned_manifest: Option<&OrderedTrustManifest>,
    ) -> Result<StandingVerificationReport, String> {
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.seller_pubkey, &digest, &self.seller_sig)
            .map_err(|e| format!("PrivacyStandingPassport signature error: {e}"))?;
        if !ok {
            return Err("PrivacyStandingPassport ECDSA seller_sig invalid".to_string());
        }
        let (report, _) =
            self.validate_and_verify_inner(None, pinned_manifest, true, None)?;
        Ok(report)
    }

    /// Verify `seller_sig`, expiry/clock-skew at `now_unix`, all embedded proofs/reviews, and
    /// optional local `viewer_wot` standing & revocation gates (fails closed if
    /// `selective_merkle_proofs` is non-empty; pass a verifier-pinned manifest via
    /// [`Self::verify_with_manifest`]).
    pub fn verify(
        &self,
        viewer_wot: Option<&WotGraph>,
        now_unix: u64,
    ) -> Result<StandingVerificationReport, String> {
        self.verify_with_manifest(viewer_wot, None, now_unix)
    }

    /// Verify `seller_sig`, expiry/clock-skew at `now_unix`, all embedded proofs/reviews,
    /// optional `viewer_wot` standing/revocation gates, and any `selective_merkle_proofs`
    /// strictly against the caller's `pinned_manifest`.
    pub fn verify_with_manifest(
        &self,
        viewer_wot: Option<&WotGraph>,
        pinned_manifest: Option<&OrderedTrustManifest>,
        now_unix: u64,
    ) -> Result<StandingVerificationReport, String> {
        self.verify_with_opt_replay_store_and_manifest(
            viewer_wot,
            pinned_manifest,
            None,
            now_unix,
        )
    }

    /// Full verification with optional persistent [`SingleUseStore`] one-time burn for every
    /// [`AnonymousReview`] `token_id` (fails closed if `selective_merkle_proofs` is non-empty).
    pub fn verify_with_replay_store(
        &self,
        viewer_wot: Option<&WotGraph>,
        replay_store: Option<&SingleUseStore>,
        now_unix: u64,
    ) -> Result<StandingVerificationReport, String> {
        self.verify_with_opt_replay_store_and_manifest(viewer_wot, None, replay_store, now_unix)
    }

    /// Full verification against an explicit verifier-pinned `pinned_manifest` AND persistent
    /// [`SingleUseStore`] one-time review-token replay protection.
    pub fn verify_with_replay_store_and_manifest(
        &self,
        viewer_wot: Option<&WotGraph>,
        pinned_manifest: Option<&OrderedTrustManifest>,
        replay_store: &mut SingleUseStore,
        now_unix: u64,
    ) -> Result<StandingVerificationReport, String> {
        self.verify_with_opt_replay_store_and_manifest(
            viewer_wot,
            pinned_manifest,
            Some(&*replay_store),
            now_unix,
        )
    }

    /// Full verification with optional `pinned_manifest` and optional `replay_store`.
    pub fn verify_with_opt_replay_store_and_manifest(
        &self,
        viewer_wot: Option<&WotGraph>,
        pinned_manifest: Option<&OrderedTrustManifest>,
        replay_store: Option<&SingleUseStore>,
        now_unix: u64,
    ) -> Result<StandingVerificationReport, String> {
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.seller_pubkey, &digest, &self.seller_sig)
            .map_err(|e| format!("PrivacyStandingPassport signature error: {e}"))?;
        if !ok {
            return Err("PrivacyStandingPassport ECDSA seller_sig invalid".to_string());
        }
        let (report, pending_burns) =
            self.validate_and_verify_inner(viewer_wot, pinned_manifest, true, Some(now_unix))?;
        if let Some(store) = replay_store {
            for burn_pt in pending_burns {
                store
                    .claim_burn_once(burn_pt)
                    .map_err(|e| format!("AnonymousReview token_id replay rejected by SingleUseStore: {e}"))?;
            }
        }
        Ok(report)
    }

    /// Serialize to canonical deterministic JSON (never embedding an untrusted `OrderedTrustManifest`).
    pub fn to_json(&self) -> String {
        let level_fields = match &self.level {
            StandingDisclosureLevel::ZeroHistoryStealth => {
                "\"tier\":\"zero_history_stealth\"".to_string()
            }
            StandingDisclosureLevel::ThresholdBlindedProofs {
                claimed_min_happy_trades,
                blinded_proofs,
            } => {
                let proofs_json: Vec<String> =
                    blinded_proofs.iter().map(BlindedTradeProof::to_json).collect();
                format!(
                    "\"tier\":\"threshold_blinded_proofs\",\"claimed_min_happy_trades\":{},\"blinded_proofs\":[{}]",
                    claimed_min_happy_trades,
                    proofs_json.join(",")
                )
            }
            StandingDisclosureLevel::CuratedBlindReviewsAndSelectiveMerkle {
                min_rating_stars,
                blind_reviews,
                selective_merkle_proofs,
            } => {
                let reviews_json: Vec<String> =
                    blind_reviews.iter().map(AnonymousReview::to_json).collect();
                let merkle_json: Vec<String> = selective_merkle_proofs
                    .iter()
                    .map(serialize_selective_receipt_proof_json)
                    .collect();
                format!(
                    "\"tier\":\"curated_blind_reviews_and_selective_merkle\",\"min_rating_stars\":{},\"blind_reviews\":[{}],\"selective_merkle_proofs\":[{}]",
                    min_rating_stars,
                    reviews_json.join(","),
                    merkle_json.join(",")
                )
            }
            StandingDisclosureLevel::FullPublicPassport {
                card,
                blinded_proofs,
                blind_reviews,
            } => {
                let proofs_json: Vec<String> =
                    blinded_proofs.iter().map(BlindedTradeProof::to_json).collect();
                let reviews_json: Vec<String> =
                    blind_reviews.iter().map(AnonymousReview::to_json).collect();
                format!(
                    "\"tier\":\"full_public_passport\",\"card\":{},\"blinded_proofs\":[{}],\"blind_reviews\":[{}]",
                    card.to_ingest_json(),
                    proofs_json.join(","),
                    reviews_json.join(",")
                )
            }
        };

        format!(
            "{{\"schema\":\"mastercoin-freebay-standing-v1\",\"version\":{},\"seller_pubkey\":\"{}\",\"created_at_unix\":{},\"expires_at_unix\":{},{},\"seller_sig\":\"{}\"}}",
            self.version,
            hex::encode(&self.seller_pubkey),
            self.created_at_unix,
            self.expires_at_unix,
            level_fields,
            hex::encode(&self.seller_sig),
        )
    }

    /// Parse a [`PrivacyStandingPassport`] from untrusted JSON (`<= 256 KiB`) without running
    /// wall-clock or WoT verification yet (follow with [`Self::verify_with_manifest`] or
    /// [`Self::verify_with_replay_store_and_manifest`]).
    pub fn from_unverified_json(json: &str) -> Result<Self, String> {
        if json.len() > MAX_STANDING_PASSPORT_JSON_BYTES {
            return Err(format!(
                "PrivacyStandingPassport JSON ({} bytes) exceeds MAX_STANDING_PASSPORT_JSON_BYTES ({MAX_STANDING_PASSPORT_JSON_BYTES})",
                json.len()
            ));
        }
        let fields = parse_json_root_object(json)?;
        if fields.iter().any(|(k, _)| k == "trusted_manifest") {
            return Err(
                "self-supplied 'trusted_manifest' is forbidden inside PrivacyStandingPassport; supply a verifier-pinned OrderedTrustManifest out-of-band"
                    .to_string(),
            );
        }
        let schema = field_unique_str(&fields, "schema")?.ok_or("missing 'schema'")?;
        if schema != "mastercoin-freebay-standing-v1" {
            return Err(format!("unsupported standing passport schema '{schema}'"));
        }
        let version_u64 = field_unique_u64(&fields, "version")?.ok_or("missing 'version'")?;
        let version =
            u8::try_from(version_u64).map_err(|_| "'version' exceeds u8::MAX".to_string())?;
        let seller_pubkey = parse_pubkey_hex(
            field_unique_str(&fields, "seller_pubkey")?.ok_or("missing 'seller_pubkey'")?,
            "seller_pubkey",
        )?;
        let created_at_unix =
            field_unique_u64(&fields, "created_at_unix")?.ok_or("missing 'created_at_unix'")?;
        let expires_at_unix =
            field_unique_u64(&fields, "expires_at_unix")?.ok_or("missing 'expires_at_unix'")?;
        let tier = field_unique_str(&fields, "tier")?.ok_or("missing 'tier'")?;

        let level = match tier {
            "zero_history_stealth" => StandingDisclosureLevel::ZeroHistoryStealth,
            "threshold_blinded_proofs" => {
                let min_u64 = field_unique_u64(&fields, "claimed_min_happy_trades")?
                    .ok_or("missing 'claimed_min_happy_trades'")?;
                let claimed_min_happy_trades = u32::try_from(min_u64)
                    .map_err(|_| "'claimed_min_happy_trades' exceeds u32::MAX".to_string())?;
                let arr = field_unique_array(&fields, "blinded_proofs")?
                    .ok_or("missing 'blinded_proofs'")?;
                let blinded_proofs = parse_blinded_proof_array(arr)?;
                StandingDisclosureLevel::ThresholdBlindedProofs {
                    claimed_min_happy_trades,
                    blinded_proofs,
                }
            }
            "curated_blind_reviews_and_selective_merkle" => {
                let stars_u64 = field_unique_u64(&fields, "min_rating_stars")?
                    .ok_or("missing 'min_rating_stars'")?;
                let min_rating_stars = u8::try_from(stars_u64)
                    .map_err(|_| "'min_rating_stars' exceeds u8::MAX".to_string())?;
                let rev_arr = field_unique_array(&fields, "blind_reviews")?
                    .ok_or("missing 'blind_reviews'")?;
                let blind_reviews = parse_anonymous_review_array(rev_arr)?;
                let sp_arr = field_unique_array(&fields, "selective_merkle_proofs")?
                    .ok_or("missing 'selective_merkle_proofs'")?;
                let selective_merkle_proofs = parse_selective_proof_array(sp_arr)?;
                StandingDisclosureLevel::CuratedBlindReviewsAndSelectiveMerkle {
                    min_rating_stars,
                    blind_reviews,
                    selective_merkle_proofs,
                }
            }
            "full_public_passport" => {
                let card_fields = field_unique_nullable_object(&fields, "card")?
                    .ok_or("missing 'card' object in full_public_passport")?;
                let card = parse_identity_card_struct(card_fields)?;
                let bp_arr = field_unique_array(&fields, "blinded_proofs")?
                    .ok_or("missing 'blinded_proofs'")?;
                let blinded_proofs = parse_blinded_proof_array(bp_arr)?;
                let rev_arr = field_unique_array(&fields, "blind_reviews")?
                    .ok_or("missing 'blind_reviews'")?;
                let blind_reviews = parse_anonymous_review_array(rev_arr)?;
                StandingDisclosureLevel::FullPublicPassport {
                    card,
                    blinded_proofs,
                    blind_reviews,
                }
            }
            other => return Err(format!("unsupported standing tier '{other}'")),
        };

        let seller_sig = parse_der_sig_hex(
            field_unique_str(&fields, "seller_sig")?.ok_or("missing 'seller_sig'")?,
            "seller_sig",
        )?;

        Ok(Self {
            version,
            seller_pubkey,
            created_at_unix,
            expires_at_unix,
            level,
            seller_sig,
        })
    }

    /// Parse and cryptographically verify a [`PrivacyStandingPassport`] from untrusted JSON
    /// (delegates with `pinned_manifest = None`; fails closed if `selective_merkle_proofs` is non-empty).
    pub fn from_verified_json(
        json: &str,
        viewer_wot: Option<&WotGraph>,
        now_unix: u64,
    ) -> Result<(Self, StandingVerificationReport), String> {
        Self::from_verified_json_with_manifest(json, viewer_wot, None, now_unix)
    }

    /// Parse and cryptographically verify a [`PrivacyStandingPassport`] from untrusted JSON
    /// against an explicit verifier-pinned `pinned_manifest`.
    pub fn from_verified_json_with_manifest(
        json: &str,
        viewer_wot: Option<&WotGraph>,
        pinned_manifest: Option<&OrderedTrustManifest>,
        now_unix: u64,
    ) -> Result<(Self, StandingVerificationReport), String> {
        let passport = Self::from_unverified_json(json)?;
        let report = passport.verify_with_manifest(viewer_wot, pinned_manifest, now_unix)?;
        Ok((passport, report))
    }
}

// ---------------------------------------------------------------------------
// Axis 3 — Zero-Leakage `MSCM1` Stealth Communication Envelope Wire Validator
// ---------------------------------------------------------------------------

/// Fixed `MSCM1` hybrid-PQ stealth envelope bucket classifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Mscm1Bucket {
    /// `0x01`: `1,168` B header + `2,048` B padded body = `3,216` bytes.
    Bucket2K = 0x01,
    /// `0x02`: `1,168` B header + `4,096` B padded body = `5,264` bytes.
    Bucket4K = 0x02,
    /// `0x03`: `1,168` B header + `16,384` B padded body = `17,552` bytes.
    Bucket16K = 0x03,
}

impl Mscm1Bucket {
    pub fn total_wire_bytes(self) -> usize {
        match self {
            Self::Bucket2K => MSCM1_BUCKET_2K_TOTAL_BYTES,
            Self::Bucket4K => MSCM1_BUCKET_4K_TOTAL_BYTES,
            Self::Bucket16K => MSCM1_BUCKET_16K_TOTAL_BYTES,
        }
    }

    pub fn from_code(code: u8) -> Result<Self, String> {
        match code {
            0x01 => Ok(Self::Bucket2K),
            0x02 => Ok(Self::Bucket4K),
            0x03 => Ok(Self::Bucket16K),
            other => Err(format!(
                "unsupported MSCM1 bucket_code 0x{other:02x} (expected 0x01, 0x02, or 0x03)"
            )),
        }
    }
}

/// Validate all fixed `MSCM1` wire invariants (`b"MSCM1"`, `version == 1`, `bucket_code` ->
/// exact `3,216` / `5,264` / `17,552` byte length, `envelope_id_hex == sha256(envelope_bytes)`,
/// `expires_at_unix > created_at_unix`, TTL `<= 30 * 86_400`, and optional `now_unix` clock-skew /
/// expiry bounds) with zero `mastercoin-shielded` dependency.
pub fn validate_mscm1_stealth_envelope(
    envelope_id_hex: &str,
    created_at_unix: u64,
    expires_at_unix: u64,
    envelope_bytes: &[u8],
    now_unix: Option<u64>,
) -> Result<Mscm1Bucket, String> {
    if !is_canonical_lower_hex(envelope_id_hex, 64) {
        return Err(
            "MSCM1 envelope_id_hex must be strictly 64 canonical lowercase hex characters"
                .to_string(),
        );
    }
    if envelope_bytes.len() < MSCM1_BUCKET_2K_TOTAL_BYTES {
        return Err(format!(
            "MSCM1 envelope_bytes too short ({} bytes < {})",
            envelope_bytes.len(),
            MSCM1_BUCKET_2K_TOTAL_BYTES
        ));
    }
    if &envelope_bytes[0..5] != MSCM1_MAGIC {
        return Err("invalid MSCM1 magic prefix (expected b\"MSCM1\")".to_string());
    }
    if envelope_bytes[5] != MSCM1_VERSION_V1 {
        return Err(format!(
            "unsupported MSCM1 version {} (expected {})",
            envelope_bytes[5], MSCM1_VERSION_V1
        ));
    }
    let bucket = Mscm1Bucket::from_code(envelope_bytes[6])?;
    if envelope_bytes.len() != bucket.total_wire_bytes() {
        return Err(format!(
            "MSCM1 envelope_bytes length ({}) does not match bucket_code 0x{:02x} (expected {} bytes)",
            envelope_bytes.len(),
            bucket as u8,
            bucket.total_wire_bytes()
        ));
    }
    let expected_id_hex = hex::encode(&sha256(envelope_bytes));
    if envelope_id_hex != expected_id_hex {
        return Err(format!(
            "MSCM1 envelope_id_hex mismatch: expected {expected_id_hex}, got {envelope_id_hex}"
        ));
    }
    if created_at_unix == 0 {
        return Err("MSCM1 created_at_unix must be > 0".to_string());
    }
    let ttl = expires_at_unix
        .checked_sub(created_at_unix)
        .ok_or_else(|| "MSCM1 expires_at_unix must be > created_at_unix".to_string())?;
    if ttl == 0 || ttl > MAX_STEALTH_ENVELOPE_TTL_SECS {
        return Err(format!(
            "MSCM1 TTL ({ttl}s) must be in 1..={MAX_STEALTH_ENVELOPE_TTL_SECS}"
        ));
    }
    if let Some(now) = now_unix {
        if created_at_unix > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(format!(
                "MSCM1 created_at_unix ({created_at_unix}) exceeds now_unix ({now}) + MAX_CLOCK_SKEW_SECS ({MAX_CLOCK_SKEW_SECS})"
            ));
        }
        if now >= expires_at_unix {
            return Err(format!(
                "MSCM1 stealth envelope expired (now={now} >= expires_at={expires_at_unix})"
            ));
        }
    }
    Ok(bucket)
}

// ---------------------------------------------------------------------------
// JSON Serialization & Parsing Helpers for Standing Passports & CLI Bundles
// ---------------------------------------------------------------------------

fn field_unique_nullable_object<'a>(
    fields: &'a [(String, JsonVal)],
    key: &str,
) -> Result<Option<&'a [(String, JsonVal)]>, String> {
    let mut seen = false;
    let mut found = None;
    for (k, v) in fields {
        if k == key {
            if seen {
                return Err(format!("duplicate '{key}' field"));
            }
            seen = true;
            match v {
                JsonVal::Object(obj) => found = Some(obj.as_slice()),
                JsonVal::Null => found = None,
                _ => return Err(format!("'{key}' must be a JSON object or null")),
            }
        }
    }
    Ok(found)
}

fn parse_outcome_str(s: &str) -> Result<ReceiptOutcome, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "happy_path" | "happy" => Ok(ReceiptOutcome::HappyPath),
        "dispute_buyer" => Ok(ReceiptOutcome::DisputeBuyer),
        "dispute_seller" => Ok(ReceiptOutcome::DisputeSeller),
        "dispute_split" => Ok(ReceiptOutcome::DisputeSplit),
        "timeout_refund" => Ok(ReceiptOutcome::TimeoutRefund),
        other => Err(format!("unsupported receipt outcome '{other}'")),
    }
}

pub(crate) fn parse_identity_card_struct(
    fields: &[(String, JsonVal)],
) -> Result<IdentityCard, String> {
    if let Some(kind) = field_unique_str(fields, "kind")? {
        if kind != "card" {
            return Err(format!("expected IdentityCard kind 'card', got '{kind}'"));
        }
    }
    let version_u64 = field_unique_u64(fields, "version")?.unwrap_or(1);
    let version =
        u8::try_from(version_u64).map_err(|_| "'version' exceeds u8::MAX".to_string())?;
    let identity_pubkey = parse_pubkey_hex(
        field_unique_str(fields, "identity_pubkey")?.ok_or("missing 'identity_pubkey'")?,
        "identity_pubkey",
    )?;
    let role = WotRole::parse(field_unique_str(fields, "role")?.ok_or("missing 'role'")?)?;
    let display_name = field_unique_str(fields, "display_name")?
        .ok_or("missing 'display_name'")?
        .to_string();
    let onion_endpoint = field_unique_nullable_str(fields, "onion_endpoint")?
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    let shielded_address_hash = match field_unique_nullable_str(fields, "shielded_address_hash")? {
        Some(h) if !h.trim().is_empty() => Some(parse_hex_32(h, "shielded_address_hash")?),
        _ => None,
    };
    let fee_u64 = field_unique_u64(fields, "fee_bps")?.unwrap_or(0);
    let fee_bps =
        u16::try_from(fee_u64).map_err(|_| "'fee_bps' exceeds u16::MAX".to_string())?;
    let bond_address = field_unique_nullable_str(fields, "bond_address")?
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    let created_at = field_unique_u64(fields, "created_at")?.ok_or("missing 'created_at'")?;
    let signature = parse_der_sig_hex(
        field_unique_str(fields, "signature")?.ok_or("missing 'signature'")?,
        "signature",
    )?;
    Ok(IdentityCard {
        version,
        identity_pubkey,
        role,
        display_name,
        onion_endpoint,
        shielded_address_hash,
        fee_bps,
        bond_address,
        created_at,
        signature,
    })
}

pub(crate) fn parse_blinded_trade_struct(
    fields: &[(String, JsonVal)],
) -> Result<BlindedTradeProof, String> {
    if let Some(kind) = field_unique_str(fields, "kind")? {
        if kind != "blinded_trade" {
            return Err(format!(
                "expected BlindedTradeProof kind 'blinded_trade', got '{kind}'"
            ));
        }
    }
    let version_u64 = field_unique_u64(fields, "version")?.unwrap_or(1);
    let version =
        u8::try_from(version_u64).map_err(|_| "'version' exceeds u8::MAX".to_string())?;
    let subject_pubkey = parse_pubkey_hex(
        field_unique_str(fields, "subject_pubkey")?.ok_or("missing 'subject_pubkey'")?,
        "subject_pubkey",
    )?;
    let subject_role = WotRole::parse(
        field_unique_str(fields, "subject_role")?.ok_or("missing 'subject_role'")?,
    )?;
    let counterparty_pubkey = parse_pubkey_hex(
        field_unique_str(fields, "counterparty_pubkey")?
            .ok_or("missing 'counterparty_pubkey'")?,
        "counterparty_pubkey",
    )?;
    let receipt_commitment = parse_hex_32(
        field_unique_str(fields, "receipt_commitment")?
            .ok_or("missing 'receipt_commitment'")?,
        "receipt_commitment",
    )?;
    let tier_u64 = field_unique_u64(fields, "amount_tier")?.unwrap_or(0);
    let amount_tier =
        u8::try_from(tier_u64).map_err(|_| "'amount_tier' exceeds u8::MAX".to_string())?;
    let outcome = parse_outcome_str(
        field_unique_str(fields, "outcome")?.unwrap_or("happy_path"),
    )?;
    let issued_at = field_unique_u64(fields, "issued_at")?.ok_or("missing 'issued_at'")?;
    let signature = parse_der_sig_hex(
        field_unique_str(fields, "signature")?.ok_or("missing 'signature'")?,
        "signature",
    )?;
    Ok(BlindedTradeProof {
        version,
        subject_pubkey,
        subject_role,
        counterparty_pubkey,
        receipt_commitment,
        amount_tier,
        outcome,
        issued_at,
        signature,
    })
}

pub(crate) fn parse_anonymous_review_struct(
    fields: &[(String, JsonVal)],
) -> Result<AnonymousReview, String> {
    if let Some(kind) = field_unique_str(fields, "kind")? {
        if kind != "anonymous_review" {
            return Err(format!(
                "expected AnonymousReview kind 'anonymous_review', got '{kind}'"
            ));
        }
    }
    let version_u64 = field_unique_u64(fields, "version")?.unwrap_or(1);
    let version =
        u8::try_from(version_u64).map_err(|_| "'version' exceeds u8::MAX".to_string())?;
    let issuer_pubkey = parse_pubkey_hex(
        field_unique_str(fields, "issuer_pubkey")?.ok_or("missing 'issuer_pubkey'")?,
        "issuer_pubkey",
    )?;
    let subject_pubkey = parse_pubkey_hex(
        field_unique_str(fields, "subject_pubkey")?.ok_or("missing 'subject_pubkey'")?,
        "subject_pubkey",
    )?;
    let subject_role = WotRole::parse(
        field_unique_str(fields, "subject_role")?.ok_or("missing 'subject_role'")?,
    )?;
    let token_id = parse_hex_32(
        field_unique_str(fields, "token_id")?.ok_or("missing 'token_id'")?,
        "token_id",
    )?;
    let reviewer_ephemeral_pubkey = parse_pubkey_hex(
        field_unique_str(fields, "reviewer_ephemeral_pubkey")?
            .ok_or("missing 'reviewer_ephemeral_pubkey'")?,
        "reviewer_ephemeral_pubkey",
    )?;
    let blind_r = parse_pubkey_hex(
        field_unique_str(fields, "blind_r")?.ok_or("missing 'blind_r'")?,
        "blind_r",
    )?;
    let blind_s = parse_hex_32(
        field_unique_str(fields, "blind_s")?.ok_or("missing 'blind_s'")?,
        "blind_s",
    )?;
    let rating_u64 = field_unique_u64(fields, "rating")?.ok_or("missing 'rating'")?;
    let rating = u8::try_from(rating_u64).map_err(|_| "'rating' exceeds u8::MAX".to_string())?;
    let comment_hash = match field_unique_nullable_str(fields, "comment_hash")? {
        Some(s) if !s.trim().is_empty() => parse_hex_32(s, "comment_hash")?,
        _ => [0u8; 32],
    };
    let issued_at = field_unique_u64(fields, "issued_at")?.ok_or("missing 'issued_at'")?;
    let review_signature = parse_der_sig_hex(
        field_unique_str(fields, "review_signature")?.ok_or("missing 'review_signature'")?,
        "review_signature",
    )?;
    Ok(AnonymousReview {
        version,
        token: BlindReviewToken {
            issuer_pubkey,
            subject_pubkey,
            subject_role,
            token_id,
            reviewer_ephemeral_pubkey,
            blind_r,
            blind_s,
        },
        rating,
        comment_hash,
        issued_at,
        review_signature,
    })
}

fn parse_blinded_proof_array(arr: &[JsonVal]) -> Result<Vec<BlindedTradeProof>, String> {
    if arr.len() > MAX_STANDING_BLINDED_PROOFS {
        return Err(format!(
            "blinded_proofs exceeds MAX_STANDING_BLINDED_PROOFS ({MAX_STANDING_BLINDED_PROOFS})"
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let JsonVal::Object(obj) = item else {
            return Err("blinded_proofs item must be a JSON object".to_string());
        };
        out.push(parse_blinded_trade_struct(obj)?);
    }
    Ok(out)
}

fn parse_anonymous_review_array(arr: &[JsonVal]) -> Result<Vec<AnonymousReview>, String> {
    if arr.len() > MAX_STANDING_BLIND_REVIEWS {
        return Err(format!(
            "blind_reviews exceeds MAX_STANDING_BLIND_REVIEWS ({MAX_STANDING_BLIND_REVIEWS})"
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let JsonVal::Object(obj) = item else {
            return Err("blind_reviews item must be a JSON object".to_string());
        };
        out.push(parse_anonymous_review_struct(obj)?);
    }
    Ok(out)
}

pub fn serialize_trust_manifest_json(m: &OrderedTrustManifest) -> String {
    let gens: Vec<String> = m
        .active_generations()
        .iter()
        .map(|g| {
            format!(
                "{{\"key_id\":\"{}\",\"generation\":{},\"pubkey\":\"{}\"}}",
                escape_json(&g.key_id),
                g.generation,
                hex::encode(&g.pubkey)
            )
        })
        .collect();
    format!(
        "{{\"genesis_pubkey\":\"{}\",\"highest_generation\":{},\"active_generations\":[{}]}}",
        hex::encode(&m.genesis_pubkey()),
        m.highest_generation(),
        gens.join(",")
    )
}

pub(crate) fn parse_trust_manifest_fields(
    fields: &[(String, JsonVal)],
) -> Result<OrderedTrustManifest, String> {
    let genesis_pubkey = parse_pubkey_hex(
        field_unique_str(fields, "genesis_pubkey")?.ok_or("missing manifest 'genesis_pubkey'")?,
        "genesis_pubkey",
    )?;
    let highest_opt = field_unique_u64(fields, "highest_generation")?;
    let arr = field_unique_array(fields, "active_generations")?
        .ok_or("missing manifest 'active_generations'")?;
    if arr.is_empty() || arr.len() > MAX_STANDING_MANIFEST_GENERATIONS {
        return Err("manifest active_generations count out of bounds".to_string());
    }
    let mut gens = Vec::with_capacity(arr.len());
    for item in arr {
        let JsonVal::Object(gf) = item else {
            return Err("manifest active_generations entry must be an object".to_string());
        };
        let key_id = field_unique_str(gf, "key_id")?
            .ok_or("missing generation 'key_id'")?
            .to_string();
        let gen_u64 =
            field_unique_u64(gf, "generation")?.ok_or("missing generation 'generation'")?;
        let generation =
            u32::try_from(gen_u64).map_err(|_| "'generation' exceeds u32::MAX".to_string())?;
        let pubkey = parse_pubkey_hex(
            field_unique_str(gf, "pubkey")?.ok_or("missing generation 'pubkey'")?,
            "generation.pubkey",
        )?;
        gens.push(WitnessKeyGeneration {
            key_id,
            generation,
            pubkey,
        });
    }
    let manifest = OrderedTrustManifest::from_ordered_generations(genesis_pubkey, gens)
        .map_err(|e| format!("invalid OrderedTrustManifest: {e}"))?;
    if let Some(hg_u64) = highest_opt {
        let hg =
            u32::try_from(hg_u64).map_err(|_| "'highest_generation' exceeds u32::MAX".to_string())?;
        manifest
            .with_highest_generation(hg)
            .map_err(|e| format!("invalid manifest highest_generation: {e}"))
    } else {
        Ok(manifest)
    }
}

pub fn serialize_selective_receipt_proof_json(sp: &SelectiveReceiptProof) -> String {
    let r = &sp.receipt;
    let seqs: Vec<String> = r.referenced_seqs.iter().map(u64::to_string).collect();
    let ckpt = &sp.checkpoint;
    let scheme_fields = match &ckpt.scheme {
        WitnessCheckpointScheme::V1Genesis => {
            "\"scheme\":\"v1_genesis\",\"key_id\":null,\"generation\":null".to_string()
        }
        WitnessCheckpointScheme::V2Rotated { key_id, generation } => format!(
            "\"scheme\":\"v2_rotated\",\"key_id\":\"{}\",\"generation\":{}",
            escape_json(key_id),
            generation
        ),
    };
    let entries_json: Vec<String> = sp
        .disclosed_entries
        .iter()
        .map(|de| {
            let e = &de.entry;
            let sibs: Vec<String> = de
                .inclusion_path
                .iter()
                .map(|s| format!("\"{}\"", escape_json(s)))
                .collect();
            format!(
                "{{\"seq\":{},\"receipt_id\":\"{}\",\"funding_txid\":\"{}\",\"funding_vout\":{},\"property_id\":{},\"buyer_refund\":{},\"seller_payout\":{},\"captured_fee\":{},\"memo_hash\":\"{}\",\"prev_chain_hash\":\"{}\",\"payload_hash\":\"{}\",\"chain_hash\":\"{}\",\"inclusion_path\":[{}]}}",
                e.seq,
                hex::encode(&e.receipt_id),
                hex::encode(&e.funding_outpoint.txid),
                e.funding_outpoint.vout,
                e.property_id,
                e.buyer_refund,
                e.seller_payout,
                e.captured_fee,
                hex::encode(&e.memo_hash),
                hex::encode(&e.prev_chain_hash),
                hex::encode(&e.payload_hash),
                hex::encode(&e.chain_hash),
                sibs.join(",")
            )
        })
        .collect();

    format!(
        "{{\"receipt\":{{\"version\":{},\"receipt_id\":\"{}\",\"funding_txid\":\"{}\",\"funding_vout\":{},\"property_id\":{},\"worker_policy_hash\":\"{}\",\"total_amount\":{},\"buyer_refund\":{},\"seller_payout\":{},\"captured_fee\":{},\"referenced_seqs\":[{}],\"issued_at_unix\":{},\"signer_pubkey\":\"{}\",\"signature\":\"{}\"}},\"checkpoint\":{{{scheme_fields},\"stream_fingerprint\":\"{}\",\"entry_count\":{},\"merkle_root\":\"{}\",\"witnessed_at_unix\":{},\"signature\":\"{}\"}},\"disclosed_entries\":[{}]}}",
        r.version,
        hex::encode(&r.receipt_id),
        hex::encode(&r.funding_outpoint.txid),
        r.funding_outpoint.vout,
        r.property_id,
        hex::encode(&r.worker_policy_hash),
        r.total_amount,
        r.buyer_refund,
        r.seller_payout,
        r.captured_fee,
        seqs.join(","),
        r.issued_at_unix,
        hex::encode(&r.signer_pubkey),
        hex::encode(&r.signature),
        hex::encode(&ckpt.stream_fingerprint),
        ckpt.entry_count,
        hex::encode(&ckpt.merkle_root),
        ckpt.witnessed_at_unix,
        hex::encode(&ckpt.signature),
        entries_json.join(",")
    )
}

pub(crate) fn parse_selective_receipt_proof_fields(
    fields: &[(String, JsonVal)],
) -> Result<SelectiveReceiptProof, String> {
    let rf = field_unique_nullable_object(fields, "receipt")?.ok_or("missing 'receipt' object")?;
    let r_ver_u64 = field_unique_u64(rf, "version")?.ok_or("missing receipt 'version'")?;
    let r_ver = u8::try_from(r_ver_u64).map_err(|_| "receipt 'version' exceeds u8::MAX")?;
    let receipt_id = parse_hex_32(
        field_unique_str(rf, "receipt_id")?.ok_or("missing receipt 'receipt_id'")?,
        "receipt.receipt_id",
    )?;
    let funding_txid = parse_hex_32(
        field_unique_str(rf, "funding_txid")?.ok_or("missing receipt 'funding_txid'")?,
        "receipt.funding_txid",
    )?;
    let funding_vout_u64 =
        field_unique_u64(rf, "funding_vout")?.ok_or("missing receipt 'funding_vout'")?;
    let funding_vout =
        u32::try_from(funding_vout_u64).map_err(|_| "receipt 'funding_vout' exceeds u32::MAX")?;
    let prop_u64 = field_unique_u64(rf, "property_id")?.ok_or("missing receipt 'property_id'")?;
    let property_id =
        u32::try_from(prop_u64).map_err(|_| "receipt 'property_id' exceeds u32::MAX")?;
    let worker_policy_hash = parse_hex_32(
        field_unique_str(rf, "worker_policy_hash")?.ok_or("missing receipt 'worker_policy_hash'")?,
        "receipt.worker_policy_hash",
    )?;
    let total_amount =
        field_unique_u64(rf, "total_amount")?.ok_or("missing receipt 'total_amount'")?;
    let buyer_refund =
        field_unique_u64(rf, "buyer_refund")?.ok_or("missing receipt 'buyer_refund'")?;
    let seller_payout =
        field_unique_u64(rf, "seller_payout")?.ok_or("missing receipt 'seller_payout'")?;
    let captured_fee =
        field_unique_u64(rf, "captured_fee")?.ok_or("missing receipt 'captured_fee'")?;
    let seq_arr = field_unique_array(rf, "referenced_seqs")?
        .ok_or("missing receipt 'referenced_seqs'")?;
    if seq_arr.is_empty() || seq_arr.len() > MAX_STANDING_DISCLOSED_ENTRIES_PER_PROOF {
        return Err("receipt referenced_seqs count out of bounds".to_string());
    }
    let mut referenced_seqs = Vec::with_capacity(seq_arr.len());
    for item in seq_arr {
        let JsonVal::Num(raw) = item else {
            return Err("referenced_seqs item must be unsigned integer".to_string());
        };
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err("referenced_seqs item must be unsigned integer".to_string());
        }
        referenced_seqs.push(
            raw.parse::<u64>()
                .map_err(|_| "referenced_seqs u64 overflow".to_string())?,
        );
    }
    let issued_at_unix =
        field_unique_u64(rf, "issued_at_unix")?.ok_or("missing receipt 'issued_at_unix'")?;
    let signer_pubkey = parse_pubkey_hex(
        field_unique_str(rf, "signer_pubkey")?.ok_or("missing receipt 'signer_pubkey'")?,
        "receipt.signer_pubkey",
    )?;
    let signature = parse_der_sig_hex(
        field_unique_str(rf, "signature")?.ok_or("missing receipt 'signature'")?,
        "receipt.signature",
    )?;
    let receipt = SignedSettlementReceipt {
        version: r_ver,
        receipt_id,
        funding_outpoint: OutPoint {
            txid: funding_txid,
            vout: funding_vout,
        },
        property_id,
        worker_policy_hash,
        total_amount,
        buyer_refund,
        seller_payout,
        captured_fee,
        referenced_seqs,
        issued_at_unix,
        signer_pubkey,
        signature,
    };

    let cf =
        field_unique_nullable_object(fields, "checkpoint")?.ok_or("missing 'checkpoint' object")?;
    let scheme_str = field_unique_str(cf, "scheme")?.ok_or("missing checkpoint 'scheme'")?;
    let scheme = match scheme_str {
        "v1_genesis" => WitnessCheckpointScheme::V1Genesis,
        "v2_rotated" => {
            let key_id = field_unique_nullable_str(cf, "key_id")?
                .ok_or("missing checkpoint 'key_id'")?
                .to_string();
            let gen_u64 =
                field_unique_u64(cf, "generation")?.ok_or("missing checkpoint 'generation'")?;
            let generation =
                u32::try_from(gen_u64).map_err(|_| "checkpoint 'generation' exceeds u32::MAX")?;
            WitnessCheckpointScheme::V2Rotated { key_id, generation }
        }
        other => return Err(format!("unsupported checkpoint scheme '{other}'")),
    };
    let stream_fingerprint = parse_hex_32(
        field_unique_str(cf, "stream_fingerprint")?
            .ok_or("missing checkpoint 'stream_fingerprint'")?,
        "checkpoint.stream_fingerprint",
    )?;
    let ec_u64 = field_unique_u64(cf, "entry_count")?.ok_or("missing checkpoint 'entry_count'")?;
    let entry_count =
        usize::try_from(ec_u64).map_err(|_| "checkpoint 'entry_count' exceeds usize::MAX")?;
    if entry_count == 0 || entry_count > MAX_WITNESS_PREFIX_ENTRIES {
        return Err("checkpoint entry_count out of bounds".to_string());
    }
    let merkle_root = parse_hex_32(
        field_unique_str(cf, "merkle_root")?.ok_or("missing checkpoint 'merkle_root'")?,
        "checkpoint.merkle_root",
    )?;
    let witnessed_at_unix =
        field_unique_u64(cf, "witnessed_at_unix")?.ok_or("missing checkpoint 'witnessed_at_unix'")?;
    let ckpt_sig = parse_der_sig_hex(
        field_unique_str(cf, "signature")?.ok_or("missing checkpoint 'signature'")?,
        "checkpoint.signature",
    )?;
    let checkpoint = SignedWitnessCheckpoint {
        scheme,
        stream_fingerprint,
        entry_count,
        merkle_root,
        witnessed_at_unix,
        signature: ckpt_sig,
    };

    let de_arr = field_unique_array(fields, "disclosed_entries")?
        .ok_or("missing 'disclosed_entries'")?;
    if de_arr.is_empty() || de_arr.len() > MAX_STANDING_DISCLOSED_ENTRIES_PER_PROOF {
        return Err("disclosed_entries count out of bounds".to_string());
    }
    let mut disclosed_entries = Vec::with_capacity(de_arr.len());
    for item in de_arr {
        let JsonVal::Object(ef) = item else {
            return Err("disclosed_entries item must be an object".to_string());
        };
        let seq = field_unique_u64(ef, "seq")?.ok_or("missing entry 'seq'")?;
        let e_rid = parse_hex_32(
            field_unique_str(ef, "receipt_id")?.ok_or("missing entry 'receipt_id'")?,
            "entry.receipt_id",
        )?;
        let e_txid = parse_hex_32(
            field_unique_str(ef, "funding_txid")?.ok_or("missing entry 'funding_txid'")?,
            "entry.funding_txid",
        )?;
        let e_vout_u64 =
            field_unique_u64(ef, "funding_vout")?.ok_or("missing entry 'funding_vout'")?;
        let e_vout =
            u32::try_from(e_vout_u64).map_err(|_| "entry 'funding_vout' exceeds u32::MAX")?;
        let e_prop_u64 =
            field_unique_u64(ef, "property_id")?.ok_or("missing entry 'property_id'")?;
        let e_prop =
            u32::try_from(e_prop_u64).map_err(|_| "entry 'property_id' exceeds u32::MAX")?;
        let e_bref =
            field_unique_u64(ef, "buyer_refund")?.ok_or("missing entry 'buyer_refund'")?;
        let e_spay =
            field_unique_u64(ef, "seller_payout")?.ok_or("missing entry 'seller_payout'")?;
        let e_cfee =
            field_unique_u64(ef, "captured_fee")?.ok_or("missing entry 'captured_fee'")?;
        let memo_hash = parse_hex_32(
            field_unique_str(ef, "memo_hash")?.ok_or("missing entry 'memo_hash'")?,
            "entry.memo_hash",
        )?;
        let prev_chain_hash = parse_hex_32(
            field_unique_str(ef, "prev_chain_hash")?.ok_or("missing entry 'prev_chain_hash'")?,
            "entry.prev_chain_hash",
        )?;
        let payload_hash = parse_hex_32(
            field_unique_str(ef, "payload_hash")?.ok_or("missing entry 'payload_hash'")?,
            "entry.payload_hash",
        )?;
        let chain_hash = parse_hex_32(
            field_unique_str(ef, "chain_hash")?.ok_or("missing entry 'chain_hash'")?,
            "entry.chain_hash",
        )?;
        let path_arr = field_unique_array(ef, "inclusion_path")?
            .ok_or("missing entry 'inclusion_path'")?;
        if path_arr.len() > MAX_STANDING_INCLUSION_SIBLINGS {
            return Err("entry inclusion_path exceeds MAX_STANDING_INCLUSION_SIBLINGS".to_string());
        }
        let mut inclusion_path = Vec::with_capacity(path_arr.len());
        for s_item in path_arr {
            let JsonVal::Str(s) = s_item else {
                return Err("inclusion_path item must be hex string".to_string());
            };
            inclusion_path.push(s.clone());
        }
        disclosed_entries.push(DisclosedJournalEntry {
            entry: JournalEntry {
                seq,
                receipt_id: e_rid,
                funding_outpoint: OutPoint {
                    txid: e_txid,
                    vout: e_vout,
                },
                property_id: e_prop,
                buyer_refund: e_bref,
                seller_payout: e_spay,
                captured_fee: e_cfee,
                memo_hash,
                prev_chain_hash,
                payload_hash,
                chain_hash,
            },
            inclusion_path,
        });
    }

    Ok(SelectiveReceiptProof {
        receipt,
        checkpoint,
        disclosed_entries,
    })
}

fn parse_selective_proof_array(arr: &[JsonVal]) -> Result<Vec<SelectiveReceiptProof>, String> {
    if arr.len() > MAX_STANDING_SELECTIVE_PROOFS {
        return Err(format!(
            "selective_merkle_proofs exceeds MAX_STANDING_SELECTIVE_PROOFS ({MAX_STANDING_SELECTIVE_PROOFS})"
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let JsonVal::Object(obj) = item else {
            return Err("selective_merkle_proofs item must be an object".to_string());
        };
        out.push(parse_selective_receipt_proof_fields(obj)?);
    }
    Ok(out)
}

/// Parse a JSON bundle containing `{"selective_merkle_proofs": [...]}` (or a single
/// [`SelectiveReceiptProof`] object) for CLI `standing-create --selective-merkle-file <path>`.
pub fn parse_selective_merkle_bundle_json(
    json: &str,
) -> Result<Vec<SelectiveReceiptProof>, String> {
    if json.len() > MAX_STANDING_PASSPORT_JSON_BYTES {
        return Err(format!(
            "selective merkle bundle exceeds {MAX_STANDING_PASSPORT_JSON_BYTES} byte cap"
        ));
    }
    let fields = parse_json_root_object(json)?;
    if let Some(sp_arr) = field_unique_array(&fields, "selective_merkle_proofs")? {
        return parse_selective_proof_array(sp_arr);
    }
    Ok(vec![parse_selective_receipt_proof_fields(&fields)?])
}

/// Parse a verifier-pinned [`OrderedTrustManifest`] from JSON (`--trust-manifest <path>`).
pub fn parse_trust_manifest_json(json: &str) -> Result<OrderedTrustManifest, String> {
    if json.len() > MAX_STANDING_PASSPORT_JSON_BYTES {
        return Err(format!(
            "OrderedTrustManifest JSON exceeds {MAX_STANDING_PASSPORT_JSON_BYTES} byte cap"
        ));
    }
    let fields = parse_json_root_object(json)?;
    if let Some(nested) = field_unique_nullable_object(&fields, "trusted_manifest")? {
        return parse_trust_manifest_fields(nested);
    }
    parse_trust_manifest_fields(&fields)
}

/// Parse an [`IdentityCard`] from JSON (`{"kind":"card",...}` or `IdentityCard::to_json()`).
pub fn parse_identity_card_json(json: &str) -> Result<IdentityCard, String> {
    if json.len() > MAX_STANDING_PASSPORT_JSON_BYTES {
        return Err(format!(
            "IdentityCard JSON exceeds {MAX_STANDING_PASSPORT_JSON_BYTES} byte cap"
        ));
    }
    let fields = parse_json_root_object(json)?;
    parse_identity_card_struct(&fields)
}

/// Parse one or more [`BlindedTradeProof`]s from either a single `"kind":"blinded_trade"` JSON
/// object or a JSON bundle (`{"blinded_proofs":[...]}` / `{"proofs":[...]}` / `{"artifacts":[...]}`),
/// preserving exact input order so duplicate-stuffing checks trigger deterministically.
pub fn parse_blinded_proofs_collection_json(json: &str) -> Result<Vec<BlindedTradeProof>, String> {
    if json.len() > MAX_STANDING_PASSPORT_JSON_BYTES {
        return Err(format!(
            "blinded proofs JSON exceeds {MAX_STANDING_PASSPORT_JSON_BYTES} byte cap"
        ));
    }
    let fields = parse_json_root_object(json)?;
    if let Some(arr) = field_unique_array(&fields, "blinded_proofs")?
        .or(field_unique_array(&fields, "proofs")?)
        .or(field_unique_array(&fields, "artifacts")?)
    {
        let mut out = Vec::new();
        for item in arr {
            let JsonVal::Object(obj) = item else {
                return Err("proofs collection entry must be a JSON object".to_string());
            };
            if let Some(kind) = field_unique_str(obj, "kind")? {
                if kind != "blinded_trade" {
                    continue;
                }
            }
            if out.len() >= MAX_STANDING_BLINDED_PROOFS {
                return Err(format!(
                    "blinded proofs count exceeds MAX_STANDING_BLINDED_PROOFS ({MAX_STANDING_BLINDED_PROOFS})"
                ));
            }
            out.push(parse_blinded_trade_struct(obj)?);
        }
        return Ok(out);
    }
    Ok(vec![parse_blinded_trade_struct(&fields)?])
}

/// Parse one or more [`AnonymousReview`]s from either a single `"kind":"anonymous_review"` JSON
/// object or a JSON bundle (`{"blind_reviews":[...]}` / `{"reviews":[...]}` / `{"artifacts":[...]}`),
/// preserving exact input order so duplicate `token_id` replay checks trigger deterministically.
pub fn parse_anonymous_reviews_collection_json(json: &str) -> Result<Vec<AnonymousReview>, String> {
    if json.len() > MAX_STANDING_PASSPORT_JSON_BYTES {
        return Err(format!(
            "anonymous reviews JSON exceeds {MAX_STANDING_PASSPORT_JSON_BYTES} byte cap"
        ));
    }
    let fields = parse_json_root_object(json)?;
    if let Some(arr) = field_unique_array(&fields, "blind_reviews")?
        .or(field_unique_array(&fields, "reviews")?)
        .or(field_unique_array(&fields, "artifacts")?)
    {
        let mut out = Vec::new();
        for item in arr {
            let JsonVal::Object(obj) = item else {
                return Err("reviews collection entry must be a JSON object".to_string());
            };
            if let Some(kind) = field_unique_str(obj, "kind")? {
                if kind != "anonymous_review" {
                    continue;
                }
            }
            if out.len() >= MAX_STANDING_BLIND_REVIEWS {
                return Err(format!(
                    "blind reviews count exceeds MAX_STANDING_BLIND_REVIEWS ({MAX_STANDING_BLIND_REVIEWS})"
                ));
            }
            out.push(parse_anonymous_review_struct(obj)?);
        }
        return Ok(out);
    }
    Ok(vec![parse_anonymous_review_struct(&fields)?])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commerce_link::AdvertisedEscrowTerms;
    use crate::freebay::{
        FreebayCategory, FreebayDirectory, FreebayListingKind, ItemCondition, FREEBAY_VERSION_V1,
    };
    use crate::privacy::private_receipt_commitment;
    use crate::receipt_merkle::{
        sign_and_export_selective_receipt_proof, JournalPostingInput, SettlementJournal,
    };
    use crate::wot::{AttestationKind, WotAttestation};
    use mastercoin_wire::address::{Address, Network};

    fn sk(seed: u8) -> SecretKey {
        let mut raw = [0u8; 32];
        raw[0] = 0x73;
        raw[31] = seed;
        SecretKey::from_bytes(raw, Network::Regtest).expect("valid test SecretKey")
    }

    fn make_listing(
        seller_sk: &SecretKey,
        arbiter_pk: [u8; 33],
        visibility: ListingVisibility,
        title: &str,
        summary_len: usize,
        created_at: u64,
    ) -> SignedFreebayListing {
        let seller_pk = seller_sk.compressed_pubkey();
        let listing_id =
            SignedFreebayListing::derive_listing_id(&seller_pk, title, created_at, &[0x11; 32]);
        let mut listing = SignedFreebayListing {
            version: FREEBAY_VERSION_V1,
            listing_id,
            seller_pubkey: seller_pk,
            seller_receive_address: Address::p2pkh_from_pubkey(&seller_pk, Network::Regtest),
            network: Network::Regtest,
            title: title.to_string(),
            category: FreebayCategory::Electronics,
            condition: ItemCondition::New,
            summary: "S".repeat(summary_len),
            media_sha256s: vec![sha256(b"img-1")],
            settle_asset: "sUSDT".to_string(),
            property_id: 31,
            accepted_rails: vec!["msc-shielded".to_string(), "omni-l1".to_string()],
            ships_from_region: Some("CH".to_string()),
            private_onion: None,
            kind: FreebayListingKind::BuyItNow {
                price_atomic: 45_000_000_000,
                quantity_available: 1,
                optional_arbiter: Some(AdvertisedEscrowTerms {
                    arbiter_pubkey: arbiter_pk,
                    timeout_blocks: 144,
                    arbiter_fee_bps: 50,
                }),
                allow_best_offer: true,
            },
            created_at_unix: created_at,
            expires_at_unix: created_at + 7 * 86_400,
            property_vault: None,
            visibility,
            signature: Vec::new(),
        };
        listing.sign(seller_sk).expect("sign listing");
        listing
    }

    fn make_anon_review(
        issuer_sk: &SecretKey,
        subject_pk: [u8; 33],
        nonce_seed: u8,
        eph_seed: u8,
        token_label: &[u8],
        rating: u8,
        issued_at: u64,
    ) -> AnonymousReview {
        let nonce_sk = sk(nonce_seed);
        let issuer_r = nonce_sk.compressed_pubkey();
        let reviewer_eph = sk(eph_seed);
        let token_id = sha256(token_label);
        let mut alpha = [0u8; 32];
        alpha[31] = 19;
        let mut beta = [0u8; 32];
        beta[31] = 29;
        let (r_prime, blinded_c) = BlindReviewToken::prepare_blind_request(
            &issuer_sk.compressed_pubkey(),
            &subject_pk,
            WotRole::Seller,
            &token_id,
            &reviewer_eph.compressed_pubkey(),
            &issuer_r,
            &alpha,
            &beta,
        )
        .unwrap();
        let blind_s =
            BlindReviewToken::issue_blind_signature(issuer_sk, nonce_sk, &blinded_c).unwrap();
        let tok = BlindReviewToken::finalize_unblinded(
            issuer_sk.compressed_pubkey(),
            subject_pk,
            WotRole::Seller,
            token_id,
            reviewer_eph.compressed_pubkey(),
            r_prime,
            &blind_s,
            &alpha,
        )
        .unwrap();
        AnonymousReview::create_signed(&reviewer_eph, tok, rating, sha256(token_label), issued_at)
            .unwrap()
    }

    #[test]
    fn sealed_freebay_listing_4k_and_16k_roundtrip_wrong_key_none_and_adversarial_tamper() {
        let seller_sk = sk(1);
        let arb_sk = sk(2);
        let now = 1_780_000_100;

        let circle_key = CircleListingKey::from_bytes([0x42; 32]).unwrap();
        let wrong_key = CircleListingKey::from_bytes([0x99; 32]).unwrap();
        assert!(CircleListingKey::from_bytes([0u8; 32]).is_err());
        assert!(format!("{circle_key:?}").contains("REDACTED"));

        let listing_small = make_listing(
            &seller_sk,
            arb_sk.compressed_pubkey(),
            ListingVisibility::TrustedCircle,
            "Circle-Only FPGA Logic Analyzer",
            64,
            now - 10,
        );

        // 1. 4 KiB bucket roundtrip (JSON & binary FBP1 wire)
        let sealed_4k = SealedFreebayListing::seal(
            &listing_small,
            circle_key.as_bytes(),
            Some(SealedListingBucket::Bucket4K),
            now,
        )
        .expect("seal 4K");
        assert_eq!(sealed_4k.ciphertext.len(), SEALED_BUCKET_4K_BYTES);
        assert_eq!(sealed_4k.circle_routing_tag, circle_key.routing_tag());

        // Ciphertext hides title, asset, and seller pubkey hex
        let json_4k = sealed_4k.to_json();
        assert!(!json_4k.contains("FPGA Logic Analyzer"));
        assert!(!json_4k.contains(&hex::encode(&seller_sk.compressed_pubkey())));
        let parsed_4k = SealedFreebayListing::from_json(&json_4k).expect("parse 4K JSON");
        assert_eq!(parsed_4k, sealed_4k);
        let wire_4k = sealed_4k.to_wire_bytes().unwrap();
        assert_eq!(SealedFreebayListing::from_wire_bytes(&wire_4k).unwrap(), sealed_4k);

        // Wrong CircleListingKey returns Ok(None) cleanly
        assert_eq!(
            sealed_4k.try_unseal(wrong_key.as_bytes(), now).unwrap(),
            None
        );
        // Correct CircleListingKey decrypts & verifies signature
        let unsealed_4k = sealed_4k
            .try_unseal(circle_key.as_bytes(), now)
            .unwrap()
            .expect("matched circle");
        assert_eq!(unsealed_4k, listing_small);

        // 2. 16 KiB bucket roundtrip (auto-selected when > 4,092B or explicitly requested)
        let mut listing_large = make_listing(
            &seller_sk,
            arb_sk.compressed_pubkey(),
            ListingVisibility::TrustedCircle,
            "Industrial Wafer Prober",
            2_000,
            now - 10,
        );
        listing_large.media_sha256s = (0..12u8).map(|i| sha256(&[i; 8])).collect();
        listing_large.accepted_rails = (0..16u8).map(|i| format!("rail-custom-token-{i:02}")).collect();
        listing_large.sign(&seller_sk).unwrap();

        let sealed_16k = SealedFreebayListing::seal(
            &listing_large,
            circle_key.as_bytes(),
            Some(SealedListingBucket::Bucket16K),
            now,
        )
        .expect("seal 16K");
        assert_eq!(sealed_16k.ciphertext.len(), SEALED_BUCKET_16K_BYTES);
        let unsealed_16k = sealed_16k
            .try_unseal(circle_key.as_bytes(), now)
            .unwrap()
            .expect("matched 16K");
        assert_eq!(unsealed_16k, listing_large);

        // 3. Adversarial: tampered ciphertext & tampered MAC fail closed
        let mut bad_ct = sealed_4k.clone();
        bad_ct.ciphertext[100] ^= 0x01;
        assert!(bad_ct.try_unseal(circle_key.as_bytes(), now).is_err());

        let mut bad_mac = sealed_4k.clone();
        bad_mac.mac[0] ^= 0x80;
        assert!(bad_mac.try_unseal(circle_key.as_bytes(), now).is_err());

        // 4. Adversarial: non-zero trailing padding byte (validly re-MACed by malicious sender!) MUST fail closed!
        let nonce = [0x33u8; 16];
        let tag = circle_key.routing_tag();
        let raw_json = serialize_signed_listing_json(&listing_small);
        let mut dirty_pad = vec![0u8; SEALED_BUCKET_4K_BYTES];
        dirty_pad[0..4].copy_from_slice(&(raw_json.len() as u32).to_be_bytes());
        dirty_pad[4..4 + raw_json.len()].copy_from_slice(raw_json.as_bytes());
        dirty_pad[SEALED_BUCKET_4K_BYTES - 1] = 0x7f; // illegal non-zero trailing pad byte!
        let (enc_k, mac_k) = derive_sealed_listing_keys(circle_key.as_bytes(), &nonce, &tag);
        let dirty_ct = xor_sealed_keystream(&enc_k, &nonce, &dirty_pad);
        let dirty_mac = compute_sealed_listing_mac(
            &mac_k,
            SEALED_LISTING_VERSION,
            SealedListingBucket::Bucket4K,
            &nonce,
            &tag,
            listing_small.created_at_unix,
            listing_small.expires_at_unix,
            &dirty_ct,
        );
        let dirty_env = SealedFreebayListing {
            version: SEALED_LISTING_VERSION,
            bucket: SealedListingBucket::Bucket4K,
            nonce,
            circle_routing_tag: tag,
            created_at_unix: listing_small.created_at_unix,
            expires_at_unix: listing_small.expires_at_unix,
            ciphertext: dirty_ct,
            mac: dirty_mac,
        };
        let pad_err = dirty_env
            .try_unseal(circle_key.as_bytes(), now)
            .unwrap_err();
        assert!(pad_err.contains("trailing padding"), "got: {pad_err}");

        // 5. Adversarial: expired envelope, future clock-skew envelope, immortal TTL > MAX_LISTING_TTL_SECS,
        //    non-standard bucket size, Public listing (Hardening-4), and DirectSubaddressOnly listing rejected!
        assert!(sealed_4k
            .try_unseal(circle_key.as_bytes(), listing_small.expires_at_unix)
            .is_err());
        assert!(sealed_4k
            .try_unseal(
                circle_key.as_bytes(),
                listing_small.created_at_unix - MAX_CLOCK_SKEW_SECS - 10
            )
            .is_err());

        let mut immortal = sealed_4k.clone();
        immortal.expires_at_unix = immortal.created_at_unix + MAX_LISTING_TTL_SECS + 1;
        assert!(immortal.validate_structure().is_err());
        assert!(immortal.try_unseal(wrong_key.as_bytes(), now).is_err());

        let mut bad_bucket = sealed_4k.clone();
        bad_bucket.ciphertext.truncate(2048);
        assert!(bad_bucket.validate_structure().is_err());

        // Hardening-4: Public listing rejected by `SealedFreebayListing::seal` AND rejected by `try_unseal`
        // even if manually encrypted & validly MACed inside an FBP1 ciphertext!
        let public_listing = make_listing(
            &seller_sk,
            arb_sk.compressed_pubkey(),
            ListingVisibility::Public,
            "Public Item Cannot Be Circle Sealed",
            32,
            now - 5,
        );
        assert!(SealedFreebayListing::seal(&public_listing, circle_key.as_bytes(), None, now).is_err());
        let pub_raw_json = serialize_signed_listing_json(&public_listing);
        let mut pub_pad = vec![0u8; SEALED_BUCKET_4K_BYTES];
        pub_pad[0..4].copy_from_slice(&(pub_raw_json.len() as u32).to_be_bytes());
        pub_pad[4..4 + pub_raw_json.len()].copy_from_slice(pub_raw_json.as_bytes());
        let pub_ct = xor_sealed_keystream(&enc_k, &nonce, &pub_pad);
        let pub_mac = compute_sealed_listing_mac(
            &mac_k,
            SEALED_LISTING_VERSION,
            SealedListingBucket::Bucket4K,
            &nonce,
            &tag,
            public_listing.created_at_unix,
            public_listing.expires_at_unix,
            &pub_ct,
        );
        let forged_pub_sealed = SealedFreebayListing {
            version: SEALED_LISTING_VERSION,
            bucket: SealedListingBucket::Bucket4K,
            nonce,
            circle_routing_tag: tag,
            created_at_unix: public_listing.created_at_unix,
            expires_at_unix: public_listing.expires_at_unix,
            ciphertext: pub_ct,
            mac: pub_mac,
        };
        assert!(forged_pub_sealed
            .try_unseal(circle_key.as_bytes(), now)
            .is_err());

        let direct_quote = make_listing(
            &seller_sk,
            arb_sk.compressed_pubkey(),
            ListingVisibility::DirectSubaddressOnly,
            "1-to-1 Stealth Quote",
            32,
            now - 5,
        );
        assert!(SealedFreebayListing::seal(&direct_quote, circle_key.as_bytes(), None, now).is_err());

        let wot = WotGraph::new();
        let mut dir = FreebayDirectory::new();
        assert!(
            dir.ingest_listing(direct_quote.clone(), &wot, now).is_err(),
            "DirectSubaddressOnly MUST be rejected from public FreebayDirectory ingestion"
        );
        direct_quote
            .verify_direct_subaddress_quote(Some(&wot), now)
            .expect("explicit private quote verification succeeds");
    }

    #[test]
    fn privacy_standing_passport_all_four_tiers_replay_store_and_adversarial_negatives() {
        let seed_sk = sk(10);
        let seller_sk = sk(11);
        let other_seller_sk = sk(12);
        let buyer1_sk = sk(13);
        let buyer2_sk = sk(14);
        let arb_sk = sk(15);
        let witness_sk = sk(16);
        let now = 1_781_000_000;

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        // Seed vouches buyer1 and arb_sk so buyer1 is WoT-reachable and arb_sk is a trusted Arbiter
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &seed_sk,
                buyer1_sk.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Vouch { weight: 90 },
                now - 500,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &seed_sk,
                arb_sk.compressed_pubkey(),
                WotRole::Arbiter,
                AttestationKind::Vouch { weight: 100 },
                now - 500,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();

        // Tier 1: ZeroHistoryStealth
        let p_stealth = PrivacyStandingPassport::create_signed(
            &seller_sk,
            now - 20,
            now + 86_400,
            StandingDisclosureLevel::ZeroHistoryStealth,
        )
        .expect("sign ZeroHistoryStealth");
        let (rt_stealth, rep_stealth) =
            PrivacyStandingPassport::from_verified_json(&p_stealth.to_json(), Some(&wot), now)
                .expect("roundtrip ZeroHistoryStealth");
        assert_eq!(rt_stealth, p_stealth);
        assert_eq!(rep_stealth.distinct_happy_blinded_proofs, 0);
        assert_eq!(
            rep_stealth.recommended_settlement_mode,
            "atomic_adaptor_or_2of3_escrow"
        );

        // Tier 2: ThresholdBlindedProofs
        let comm1 = private_receipt_commitment(
            &[0x01; 32],
            31,
            10_000_000,
            ReceiptOutcome::HappyPath,
            &[0xa1; 32],
        )
        .unwrap();
        let comm2 = private_receipt_commitment(
            &[0x02; 32],
            31,
            25_000_000,
            ReceiptOutcome::HappyPath,
            &[0xa2; 32],
        )
        .unwrap();
        let bp1 = BlindedTradeProof::create_signed(
            &buyer1_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            comm1,
            2,
            ReceiptOutcome::HappyPath,
            now - 100,
        )
        .unwrap();
        let bp2 = BlindedTradeProof::create_signed(
            &buyer2_sk,
            seller_sk.compressed_pubkey(),
            WotRole::Seller,
            comm2,
            3,
            ReceiptOutcome::HappyPath,
            now - 90,
        )
        .unwrap();

        let p_thresh = PrivacyStandingPassport::create_signed(
            &seller_sk,
            now - 20,
            now + 86_400,
            StandingDisclosureLevel::ThresholdBlindedProofs {
                claimed_min_happy_trades: 2,
                blinded_proofs: vec![bp1.clone(), bp2.clone()],
            },
        )
        .expect("sign ThresholdBlindedProofs");
        let (rt_thresh, rep_thresh) =
            PrivacyStandingPassport::from_verified_json(&p_thresh.to_json(), Some(&wot), now)
                .unwrap();
        assert_eq!(rt_thresh, p_thresh);
        assert_eq!(rep_thresh.distinct_happy_blinded_proofs, 2);
        assert_eq!(rep_thresh.wot_reachable_counterparties, 1); // buyer1 is vouched; buyer2 is cold

        // Adversarial Tier 2: duplicate BlindedTradeProof stuffing rejected!
        assert!(PrivacyStandingPassport::create_signed(
            &seller_sk,
            now - 20,
            now + 86_400,
            StandingDisclosureLevel::ThresholdBlindedProofs {
                claimed_min_happy_trades: 2,
                blinded_proofs: vec![bp1.clone(), bp1.clone()],
            },
        )
        .is_err());

        // Adversarial Tier 2: wrong `subject_pubkey` (proof belonging to other_seller_sk) rejected!
        let bp_wrong_subj = BlindedTradeProof::create_signed(
            &buyer1_sk,
            other_seller_sk.compressed_pubkey(),
            WotRole::Seller,
            sha256(b"other-comm"),
            1,
            ReceiptOutcome::HappyPath,
            now - 80,
        )
        .unwrap();
        assert!(PrivacyStandingPassport::create_signed(
            &seller_sk,
            now - 20,
            now + 86_400,
            StandingDisclosureLevel::ThresholdBlindedProofs {
                claimed_min_happy_trades: 1,
                blinded_proofs: vec![bp_wrong_subj],
            },
        )
        .is_err());

        // Tier 3: CuratedBlindReviewsAndSelectiveMerkle (with BOTH AnonymousReviews AND RFC 9162 SelectiveReceiptProof!)
        let rev1 = make_anon_review(
            &arb_sk,
            seller_sk.compressed_pubkey(),
            41,
            42,
            b"review-tok-1",
            5,
            now - 60,
        );
        let rev2 = make_anon_review(
            &arb_sk,
            seller_sk.compressed_pubkey(),
            43,
            44,
            b"review-tok-2",
            4,
            now - 50,
        );

        let mut journal = SettlementJournal::new();
        journal
            .append_posting(JournalPostingInput {
                receipt_id: [0x51; 32],
                funding_outpoint: OutPoint {
                    txid: [0x61; 32],
                    vout: 1,
                },
                property_id: 31,
                buyer_refund: 0,
                seller_payout: 80_000_000,
                captured_fee: 0,
                memo_hash: sha256(b"unrelated-trade-0"),
            })
            .unwrap();
        journal
            .append_posting(JournalPostingInput {
                receipt_id: [0x52; 32],
                funding_outpoint: OutPoint {
                    txid: [0x62; 32],
                    vout: 2,
                },
                property_id: 31,
                buyer_refund: 0,
                seller_payout: 120_000_000,
                captured_fee: 0,
                memo_hash: sha256(b"disclosed-trade-1"),
            })
            .unwrap();
        let manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
            key_id: "witness-gen-1".to_string(),
            generation: 1,
            pubkey: witness_sk.compressed_pubkey(),
        })
        .unwrap();
        let ckpt = SignedWitnessCheckpoint::sign_v1(&journal, 2, now - 40, &witness_sk).unwrap();
        let sel_proof = sign_and_export_selective_receipt_proof(
            &journal,
            &ckpt,
            &manifest,
            [0x52; 32],
            OutPoint {
                txid: [0x62; 32],
                vout: 2,
            },
            31,
            sha256(b"policy-v1"),
            120_000_000,
            0,
            120_000_000,
            0,
            vec![1],
            now - 35,
            &seller_sk,
        )
        .unwrap();

        let p_curated = PrivacyStandingPassport::create_signed(
            &seller_sk,
            now - 20,
            now + 86_400,
            StandingDisclosureLevel::CuratedBlindReviewsAndSelectiveMerkle {
                min_rating_stars: 4,
                blind_reviews: vec![rev1.clone(), rev2.clone()],
                selective_merkle_proofs: vec![sel_proof],
            },
        )
        .expect("sign CuratedBlindReviewsAndSelectiveMerkle");

        // BLOCKING-1: verifying a passport carrying non-empty `selective_merkle_proofs` WITHOUT a
        // verifier-pinned `OrderedTrustManifest` (`pinned_manifest = None`) MUST fail closed!
        let missing_manifest_err = p_curated.verify(Some(&wot), now).unwrap_err();
        assert!(
            missing_manifest_err.contains("verifier-pinned OrderedTrustManifest"),
            "got: {missing_manifest_err}"
        );
        assert!(p_curated.verify_signature_only().is_err());

        // Sneaking `"trusted_manifest"` into untrusted JSON MUST also fail closed!
        let injected_manifest_json = p_curated.to_json().replace(
            "\"selective_merkle_proofs\":",
            &format!(
                "\"trusted_manifest\":{},\"selective_merkle_proofs\":",
                serialize_trust_manifest_json(&manifest)
            ),
        );
        assert!(PrivacyStandingPassport::from_unverified_json(&injected_manifest_json).is_err());

        // With the buyer's explicit pinned `manifest`, roundtrip & verification succeed!
        let (rt_curated, rep_curated) = PrivacyStandingPassport::from_verified_json_with_manifest(
            &p_curated.to_json(),
            Some(&wot),
            Some(&manifest),
            now,
        )
        .expect("roundtrip CuratedBlindReviewsAndSelectiveMerkle with pinned manifest");
        assert_eq!(rt_curated, p_curated);
        assert_eq!(rep_curated.verified_blind_reviews, 2);
        assert_eq!(rep_curated.independent_issuer_reviews, 2);
        assert_eq!(rep_curated.selective_merkle_proofs_verified, 1);

        // BLOCKING-1A regression: seller-minted `SelectiveReceiptProof` signed by a throwaway
        // `fake_witness_sk` (`TrustVerdict::Untrusted`, not `Revoked`) MUST fail closed against
        // both `None` AND the buyer's pinned `manifest`!
        let fake_witness_sk = sk(91);
        let fake_manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
            key_id: "attacker-self-witness".to_string(),
            generation: 1,
            pubkey: fake_witness_sk.compressed_pubkey(),
        })
        .unwrap();
        let fake_ckpt =
            SignedWitnessCheckpoint::sign_v1(&journal, 2, now - 39, &fake_witness_sk).unwrap();
        let fake_sel_proof = sign_and_export_selective_receipt_proof(
            &journal,
            &fake_ckpt,
            &fake_manifest,
            [0x52; 32],
            OutPoint {
                txid: [0x62; 32],
                vout: 2,
            },
            31,
            sha256(b"policy-v1"),
            120_000_000,
            0,
            120_000_000,
            0,
            vec![1],
            now - 35,
            &seller_sk,
        )
        .unwrap();
        let p_fake_witness = PrivacyStandingPassport::create_signed(
            &seller_sk,
            now - 20,
            now + 86_400,
            StandingDisclosureLevel::CuratedBlindReviewsAndSelectiveMerkle {
                min_rating_stars: 4,
                blind_reviews: Vec::new(),
                selective_merkle_proofs: vec![fake_sel_proof],
            },
        )
        .unwrap();
        assert!(p_fake_witness.verify(Some(&wot), now).is_err());
        assert!(
            p_fake_witness
                .verify_with_manifest(Some(&wot), Some(&manifest), now)
                .is_err(),
            "BLOCKING-1A: throwaway fake_witness_sk MUST fail against buyer's pinned manifest!"
        );

        // BLOCKING-1B regression: seller-minted `V2Rotated` `SelectiveReceiptProof` using an
        // attacker-injected `generation: 2` key under the REAL witness's `genesis_pubkey` MUST
        // fail closed against the buyer's real pinned `manifest`!
        let attacker_gen2_sk = sk(92);
        let mut forged_rot_manifest = manifest.clone();
        forged_rot_manifest
            .rotate_key(WitnessKeyGeneration {
                key_id: "forged-gen-2".to_string(),
                generation: 2,
                pubkey: attacker_gen2_sk.compressed_pubkey(),
            })
            .unwrap();
        let forged_v2_ckpt = SignedWitnessCheckpoint::sign_v2(
            &journal,
            2,
            now - 38,
            &witness_sk.compressed_pubkey(),
            "forged-gen-2",
            2,
            &attacker_gen2_sk,
        )
        .unwrap();
        let forged_v2_proof = sign_and_export_selective_receipt_proof(
            &journal,
            &forged_v2_ckpt,
            &forged_rot_manifest,
            [0x52; 32],
            OutPoint {
                txid: [0x62; 32],
                vout: 2,
            },
            31,
            sha256(b"policy-v1"),
            120_000_000,
            0,
            120_000_000,
            0,
            vec![1],
            now - 35,
            &seller_sk,
        )
        .unwrap();
        let p_forged_v2 = PrivacyStandingPassport::create_signed(
            &seller_sk,
            now - 20,
            now + 86_400,
            StandingDisclosureLevel::CuratedBlindReviewsAndSelectiveMerkle {
                min_rating_stars: 4,
                blind_reviews: Vec::new(),
                selective_merkle_proofs: vec![forged_v2_proof.clone()],
            },
        )
        .unwrap();
        assert!(
            p_forged_v2
                .verify_with_manifest(Some(&wot), Some(&manifest), now)
                .is_err(),
            "BLOCKING-1B: forged V2Rotated generation-2 key under real genesis_pubkey MUST fail closed!"
        );

        // Also check rotated witness key WoT revocation: even if `forged_rot_manifest` WERE pinned,
        // revoking `attacker_gen2_sk` in `wot` causes `verify_with_manifest` to fail closed!
        let mut wot_rev_rot = wot.clone();
        wot_rev_rot
            .ingest_attestation(
                WotAttestation::create_signed(
                    &seed_sk,
                    attacker_gen2_sk.compressed_pubkey(),
                    WotRole::Arbiter,
                    AttestationKind::Revoke {
                        reason_hash: sha256(b"compromised-gen2-witness"),
                    },
                    now,
                    [0u8; 32],
                )
                .unwrap(),
            )
            .unwrap();
        assert!(p_forged_v2
            .verify_with_manifest(Some(&wot_rev_rot), Some(&forged_rot_manifest), now)
            .is_err());

        // Adversarial Tier 3: duplicate `token_id` within passport rejected!
        assert!(PrivacyStandingPassport::create_signed(
            &seller_sk,
            now - 20,
            now + 86_400,
            StandingDisclosureLevel::CuratedBlindReviewsAndSelectiveMerkle {
                min_rating_stars: 4,
                blind_reviews: vec![rev1.clone(), rev1.clone()],
                selective_merkle_proofs: Vec::new(),
            },
        )
        .is_err());

        // Adversarial Tier 3: cross-passport `token_id` replay rejected by `SingleUseStore`!
        let mut rnd = [0u8; 6];
        fill_os_random(&mut rnd).unwrap();
        let wal_path = std::env::temp_dir().join(format!(
            "mc_freebay_standing_su_{}.wal",
            hex::encode(&rnd)
        ));
        let mut su_store = SingleUseStore::create(&wal_path).unwrap();
        p_curated
            .verify_with_replay_store_and_manifest(
                Some(&wot),
                Some(&manifest),
                &mut su_store,
                now,
            )
            .expect("first verification burns review tokens cleanly");
        assert!(
            p_curated
                .verify_with_replay_store_and_manifest(
                    Some(&wot),
                    Some(&manifest),
                    &mut su_store,
                    now
                )
                .is_err(),
            "replaying already-burned AnonymousReview token_id against SingleUseStore MUST fail closed"
        );
        let _ = std::fs::remove_file(&wal_path);

        // Tier 4: FullPublicPassport (+ BLOCKING-3 revoked review token issuer gate!)
        let card = IdentityCard::create_signed(
            &seller_sk,
            WotRole::Seller,
            "Alpine Precision Instruments".to_string(),
            None,
            Some(sha256(b"pq-shielded-addr")),
            0,
            None,
            now - 300,
        )
        .unwrap();
        let p_full = PrivacyStandingPassport::create_signed(
            &seller_sk,
            now - 20,
            now + 86_400,
            StandingDisclosureLevel::FullPublicPassport {
                card,
                blinded_proofs: vec![bp1],
                blind_reviews: vec![rev1],
            },
        )
        .expect("sign FullPublicPassport");
        let (rt_full, rep_full) =
            PrivacyStandingPassport::from_verified_json(&p_full.to_json(), Some(&wot), now)
                .expect("roundtrip FullPublicPassport");
        assert_eq!(rt_full, p_full);
        assert_eq!(rep_full.distinct_happy_blinded_proofs, 1);
        assert_eq!(rep_full.verified_blind_reviews, 1);

        // BLOCKING-3 regression: when `arb_sk` (who blind-issued `rev1`'s token) is revoked in
        // `viewer_wot` while `seller_sk` remains unrevoked, `FullPublicPassport::verify` MUST fail closed!
        let mut wot_revoked_arb = wot.clone();
        wot_revoked_arb
            .ingest_attestation(
                WotAttestation::create_signed(
                    &seed_sk,
                    arb_sk.compressed_pubkey(),
                    WotRole::Arbiter,
                    AttestationKind::Revoke {
                        reason_hash: sha256(b"revoked-review-arbiter"),
                    },
                    now + 1,
                    [0u8; 32],
                )
                .unwrap(),
            )
            .unwrap();
        let rev_arb_err = p_full
            .verify(Some(&wot_revoked_arb), now + 2)
            .unwrap_err();
        assert!(
            rev_arb_err.contains("token issuer is actively revoked"),
            "got: {rev_arb_err}"
        );

        // Adversarial: tampered `seller_sig` fails closed!
        let mut tampered_sig = p_full.clone();
        let last_idx = tampered_sig.seller_sig.len() - 1;
        tampered_sig.seller_sig[last_idx] ^= 0x01;
        assert!(tampered_sig.verify(Some(&wot), now).is_err());

        // Adversarial: once `seller_sk` is revoked in `viewer_wot`, ALL 4 passport tiers fail closed!
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &seed_sk,
                seller_sk.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Revoke {
                    reason_hash: sha256(b"fraud-confirmed"),
                },
                now + 1,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();
        for p in [&p_stealth, &p_thresh, &p_full] {
            assert!(
                p.verify(Some(&wot), now + 2).is_err(),
                "revoked seller passport MUST fail closed under viewer_wot"
            );
        }
        assert!(
            p_curated
                .verify_with_manifest(Some(&wot), Some(&manifest), now + 2)
                .is_err(),
            "revoked seller Tier-3 passport MUST fail closed even with valid pinned manifest"
        );
    }

    #[test]
    fn mscm1_stealth_envelope_wire_validator_accepts_3_buckets_and_rejects_malformed() {
        let now = 1_782_000_000;
        for (code, total_len) in [
            (0x01u8, MSCM1_BUCKET_2K_TOTAL_BYTES),
            (0x02u8, MSCM1_BUCKET_4K_TOTAL_BYTES),
            (0x03u8, MSCM1_BUCKET_16K_TOTAL_BYTES),
        ] {
            let mut env = vec![0xabu8; total_len];
            env[0..5].copy_from_slice(MSCM1_MAGIC);
            env[5] = MSCM1_VERSION_V1;
            env[6] = code;
            let id_hex = hex::encode(&sha256(&env));
            let b = validate_mscm1_stealth_envelope(&id_hex, now - 5, now + 3_600, &env, Some(now))
                .expect("valid MSCM1 envelope");
            assert_eq!(b as u8, code);

            // Wrong length for bucket_code rejected
            let mut wrong_len = env.clone();
            wrong_len.push(0x00);
            let wrong_len_id = hex::encode(&sha256(&wrong_len));
            assert!(validate_mscm1_stealth_envelope(
                &wrong_len_id,
                now - 5,
                now + 3_600,
                &wrong_len,
                Some(now)
            )
            .is_err());

            // Mismatched envelope_id_hex rejected
            assert!(validate_mscm1_stealth_envelope(
                &"11".repeat(32),
                now - 5,
                now + 3_600,
                &env,
                Some(now)
            )
            .is_err());

            // Excessive TTL > 30 days rejected
            assert!(validate_mscm1_stealth_envelope(
                &id_hex,
                now,
                now + MAX_STEALTH_ENVELOPE_TTL_SECS + 1,
                &env,
                Some(now)
            )
            .is_err());
        }
    }
}
