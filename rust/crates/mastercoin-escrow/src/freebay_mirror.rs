//! Bitcoin L1 `DCAN` Physical-Asset Provenance & Legal-Hold Fence + Zero-Search-Leakage
//! Tor-Aware Freebay P2P Mirror (`std`-only, zero external dependencies, zero consensus changes).
//!
//! ## Part A — 65-Byte Bitcoin L1 `DCAN` Physical-Asset Provenance & Legal-Hold Fence
//! - Built directly over [`mastercoin_wire::ductor_anchor::DuctorL1Anchor`] (`MSC_TYPE_ANYDATA = 200`,
//!   65-byte body -> 75-byte standard Class C `OP_RETURN` <= 83-byte relay policy) under profile
//!   [`FREEBAY_DCAN_PROFILE`] (`"mastercoin-freebay-provenance/v1"`).
//! - Anti-forgery binding: [`FreebayDcanProvenanceClaim::canonical_chain_hash_hex`] verifies the
//!   strict BIP-66 low-S DER `issuer_sig` and commits **every** disclosed field (`seq`,
//!   `prev_chain_hash_hex`, `asset_vault_id`, `listing_id`, `seller_pubkey`, `issuer_pubkey`,
//!   `event_kind`, `summary`, `evidence_sha256`, `active_legal_hold`, `recorded_at_unix`) plus
//!   length-prefixed `issuer_sig` into the RFC 9162 §2.1 leaf hash verified against
//!   `anchor.merkle_root`. Even an attacker holding `issuer_sk` cannot mutate an already-anchored
//!   claim or swap signature nonces without breaking the L1 Merkle root.
//! - Legal-hold fence: when `active_legal_hold == true` (`LegalHoldPlaced`), checkout
//!   ([`ensure_provenance_clear_for_checkout`]) and mirror directory search automatically freeze
//!   the listing with strict authority-vs-seller hold isolation and sticky non-hold semantics.
//!
//! ## Part B — Zero-Search-Leakage Tor-Aware Freebay Mirror
//! - Clients NEVER send search keywords, categories, or target pubkeys to the mirror.
//! - Mirrors serve an incremental append-only feed `GET /freebay/feed?since=<N>&limit=<K>` and
//!   accept `POST /freebay/submit` with local cryptographic verification, SHA-256 deduplication,
//!   per-signer Sybil quotas (`MAX_FREEBAY_ITEMS_PER_SIGNER = 64`), and atomic disk persistence
//!   prior to in-memory visibility (zero dirty-read window).
//! - RFC 7686 fail-closed `.onion` support via loopback SOCKS5 `ATYP = 0x03` remote domain
//!   resolution so `.onion` hostnames never leak to clearnet DNS.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::ductor_anchor::{
    ductor_merkle_path, ductor_merkle_root, ductor_profile_digest, is_canonical_chain_hash,
    verify_ductor_merkle_path, DuctorL1Anchor, DUCTOR_ANCHOR_LEN, MAX_DUCTOR_WITNESS_WINDOW,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

use crate::commerce_link::AdvertisedEscrowTerms;
use crate::freebay::{
    BidOrOfferKind, FreebayCategory, FreebayDirectory, FreebayListingKind,
    FreebayPropertyVaultBinding, ItemCondition, ListingLifecycleState, SignedBidOrOffer,
    SignedFreebayListing, SignedListingStateUpdate, SignedOfferAcceptance, StateUpdateOutcome,
    FREEBAY_VERSION_V1, MAX_ACCEPTED_RAILS, MAX_LISTING_MEDIA_HASHES, MAX_MILESTONE_TRANCHES,
};
use crate::freebay_privacy::{
    validate_mscm1_stealth_envelope, CircleListingKey, ListingVisibility, SealedFreebayListing,
};
use crate::privacy::fill_os_random;
use crate::wot::{TrustVerdict, WotGraph, WotRole};
use crate::wot_mirror::SubmitOutcome;
use crate::wot_store::{
    escape_json, field_unique_array, field_unique_bool, field_unique_nullable_str,
    field_unique_str, field_unique_u64, parse_der_sig_hex, parse_hex_32, parse_json_root_object,
    parse_pubkey_hex, JsonVal,
};

// ---------------------------------------------------------------------------
// Protocol Constants & Bounds
// ---------------------------------------------------------------------------

/// `DCAN` v1 16-byte `profile_digest` preimage for Freebay physical-asset provenance anchors.
pub const FREEBAY_DCAN_PROFILE: &str = "mastercoin-freebay-provenance/v1";

/// Null-terminated ECDSA signing domain for [`FreebayDcanProvenanceClaim`].
pub const FREEBAY_DCAN_CLAIM_DOMAIN: &[u8] = b"Mastercoin:FreebayDcanClaim:v1\0";

/// Null-terminated Ductor RFC 9162 chain-hash domain for [`FreebayDcanProvenanceClaim`].
pub const FREEBAY_DCAN_CHAIN_DOMAIN: &[u8] = b"Mastercoin:FreebayDcanChain:v1\0";

/// Canonical 64-zero lowercase hex genesis chain hash required iff `seq == 0`.
pub const GENESIS_FREEBAY_DCAN_CHAIN_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum claims in a single [`FreebayDcanProvenanceLog`].
pub const MAX_FREEBAY_DCAN_LOG_CLAIMS: usize = 4_096;

/// Maximum ASCII byte length of `asset_vault_id`.
pub const MAX_ASSET_VAULT_ID_LEN: usize = 128;

/// Maximum printable character count of a provenance claim `summary`.
pub const MAX_PROVENANCE_SUMMARY_CHARS: usize = 512;

/// Maximum RFC 9162 Merkle inclusion sibling path length accepted on untrusted proofs.
pub const MAX_DCAN_MERKLE_SIBLINGS: usize = 32;

/// Maximum JSON byte length of a single serialized [`FreebayFeedArtifact`]
/// (`40 KiB` comfortably accommodates `17,552`-byte hex-encoded `MSCM1` envelopes ~`35.3 KiB`
/// and `16,384`-byte hex-encoded `FBP1` `SealedFreebayListing`s ~`33.1 KiB`).
pub const MAX_FREEBAY_ARTIFACT_JSON_BYTES: usize = 40_960;

/// Maximum page size served by `GET /freebay/feed?since=<N>&limit=<K>` (or `?cursor=<N>`).
pub const MAX_FREEBAY_FEED_LIMIT: usize = 256;

/// Default page size served by `GET /freebay/feed` when `limit` is omitted.
pub const DEFAULT_FREEBAY_FEED_LIMIT: usize = 128;

/// Maximum HTTP request header bytes accepted by [`FreebayMirrorServer`].
pub const MAX_FREEBAY_HTTP_HEADER_BYTES: usize = 8_192;

/// Maximum HTTP request body bytes accepted by [`FreebayMirrorServer`] (`64 KiB > 40 KiB`).
pub const MAX_FREEBAY_REQUEST_BODY_BYTES: usize = 65_536;

/// Maximum HTTP response bytes read by [`FreebayMirrorClient`] (`12 MiB > 256 * 40 KiB`).
pub const MAX_FREEBAY_RESPONSE_BYTES: usize = 12 * 1024 * 1024;

/// Maximum concurrent client connections handled by [`FreebayMirrorServer`].
pub const MAX_FREEBAY_CONCURRENT_CONNS: usize = 64;

/// Maximum verified artifacts retained in a [`FreebayMirrorServer`] feed.
pub const MAX_FREEBAY_FEED_ITEMS: usize = 8_192;

/// Per-signer submission cap on [`FreebayMirrorServer`] so one Sybil key cannot exhaust the feed.
pub const MAX_FREEBAY_ITEMS_PER_SIGNER: usize = 64;

/// Bounded mirror retention cap for `FBP1` circle-encrypted [`SealedFreebayListing`] envelopes.
pub const MAX_MIRROR_SEALED_LISTINGS: usize = 512;

/// Bounded mirror retention cap for `MSCM1` hybrid-PQ stealth communication envelopes.
pub const MAX_MIRROR_STEALTH_ENVELOPES: usize = 1_024;

/// Maximum persisted mirror feed snapshot file size (`384 MiB`, accommodating all `8,192` signed
/// slots plus isolated `512` `SealedListing` and `1,024` `StealthEnvelope` pools at max JSON size).
pub const MAX_FREEBAY_FEED_FILE_BYTES: usize = 384 * 1024 * 1024;

const MAX_SIGNED_FEED_PAYLOAD_BYTES: usize = 321 * 1024 * 1024;
const MAX_ANON_FEED_PAYLOAD_BYTES: usize = 61 * 1024 * 1024;
const MAX_FREEBAY_FEED_PAYLOAD_BYTES: usize = MAX_FREEBAY_FEED_FILE_BYTES - (512 * 1024);
const MAX_FREEBAY_SYNC_PAGES: usize = 128;
const SERVER_IO_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(15);

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1)
}

// ---------------------------------------------------------------------------
// Part A — 65-Byte Bitcoin L1 `DCAN` Physical-Asset Provenance & Legal-Hold Fence
// ---------------------------------------------------------------------------

/// Physical-asset provenance or legal-hold lifecycle event anchored via Bitcoin L1 `DCAN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FreebayProvenanceEventKind {
    TitleMinted = 1,
    InspectionPassed = 2,
    ServiceRecord = 3,
    WarrantyIssued = 4,
    LegalHoldPlaced = 5,
    LegalHoldReleased = 6,
}

impl FreebayProvenanceEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TitleMinted => "title_minted",
            Self::InspectionPassed => "inspection_passed",
            Self::ServiceRecord => "service_record",
            Self::WarrantyIssued => "warranty_issued",
            Self::LegalHoldPlaced => "legal_hold_placed",
            Self::LegalHoldReleased => "legal_hold_released",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "title_minted" | "title-minted" => Ok(Self::TitleMinted),
            "inspection_passed" | "inspection-passed" => Ok(Self::InspectionPassed),
            "service_record" | "service-record" => Ok(Self::ServiceRecord),
            "warranty_issued" | "warranty-issued" => Ok(Self::WarrantyIssued),
            "legal_hold_placed" | "legal-hold-placed" => Ok(Self::LegalHoldPlaced),
            "legal_hold_released" | "legal-hold-released" => Ok(Self::LegalHoldReleased),
            other => Err(format!(
                "unsupported FreebayProvenanceEventKind '{other}'"
            )),
        }
    }
}

fn push_lp_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

pub(crate) fn validate_asset_vault_id(vault_id: &str) -> Result<(), String> {
    if vault_id.trim().is_empty() {
        return Err("asset_vault_id must not be empty or whitespace-only".to_string());
    }
    if vault_id.len() > MAX_ASSET_VAULT_ID_LEN {
        return Err(format!(
            "asset_vault_id length ({}) exceeds MAX_ASSET_VAULT_ID_LEN ({MAX_ASSET_VAULT_ID_LEN})",
            vault_id.len()
        ));
    }
    if !vault_id.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(
            "asset_vault_id must contain only printable non-control ASCII (0x20..=0x7e)"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_provenance_summary(summary: &str) -> Result<(), String> {
    if summary.trim().is_empty() {
        return Err("provenance summary must not be empty or whitespace-only".to_string());
    }
    if summary.len() > MAX_PROVENANCE_SUMMARY_CHARS.saturating_mul(4) {
        return Err("provenance summary exceeds maximum UTF-8 byte length".to_string());
    }
    let chars = summary.chars().count();
    if chars == 0 || chars > MAX_PROVENANCE_SUMMARY_CHARS {
        return Err(format!(
            "provenance summary length ({chars} chars) must be in 1..={MAX_PROVENANCE_SUMMARY_CHARS}"
        ));
    }
    if summary.chars().any(|c| c.is_control()) {
        return Err("provenance summary must not contain control characters".to_string());
    }
    Ok(())
}

/// Issuer-signed physical-asset provenance or legal-hold claim committed into a `DCAN` Merkle tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreebayDcanProvenanceClaim {
    pub seq: u64,
    pub prev_chain_hash_hex: String,
    pub asset_vault_id: String,
    pub listing_id: [u8; 32],
    pub seller_pubkey: [u8; 33],
    pub issuer_pubkey: [u8; 33],
    pub event_kind: FreebayProvenanceEventKind,
    pub summary: String,
    pub evidence_sha256: [u8; 32],
    pub active_legal_hold: bool,
    pub recorded_at_unix: u64,
    pub issuer_sig: Vec<u8>,
}

impl FreebayDcanProvenanceClaim {
    /// Validate all untrusted field invariants and decode `prev_chain_hash_hex` to 32 bytes.
    pub fn validate_fields(&self) -> Result<[u8; 32], String> {
        if !is_canonical_chain_hash(&self.prev_chain_hash_hex) {
            return Err(
                "prev_chain_hash_hex must be 64 canonical lowercase hex characters".to_string(),
            );
        }
        if self.seq == 0 {
            if self.prev_chain_hash_hex != GENESIS_FREEBAY_DCAN_CHAIN_HASH {
                return Err(
                    "prev_chain_hash_hex must be all-zero genesis hash when seq == 0".to_string(),
                );
            }
        } else if self.prev_chain_hash_hex == GENESIS_FREEBAY_DCAN_CHAIN_HASH {
            return Err(
                "prev_chain_hash_hex must be non-zero 64-char lowercase hex when seq > 0"
                    .to_string(),
            );
        }

        let prev_vec = hex::decode(&self.prev_chain_hash_hex)
            .map_err(|e| format!("invalid prev_chain_hash_hex: {e}"))?;
        let mut prev_bytes = [0u8; 32];
        prev_bytes.copy_from_slice(&prev_vec);

        validate_asset_vault_id(&self.asset_vault_id)?;
        if self.listing_id == [0u8; 32] {
            return Err("listing_id must be non-zero".to_string());
        }
        validate_compressed_pubkey(&self.seller_pubkey)
            .map_err(|e| format!("invalid seller_pubkey: {e}"))?;
        validate_compressed_pubkey(&self.issuer_pubkey)
            .map_err(|e| format!("invalid issuer_pubkey: {e}"))?;
        validate_provenance_summary(&self.summary)?;
        if self.evidence_sha256 == [0u8; 32] {
            return Err("evidence_sha256 must be non-zero".to_string());
        }
        let expected_hold = self.event_kind == FreebayProvenanceEventKind::LegalHoldPlaced;
        if self.active_legal_hold != expected_hold {
            return Err(format!(
                "active_legal_hold ({}) does not match event_kind '{}' (expected {expected_hold})",
                self.active_legal_hold,
                self.event_kind.as_str()
            ));
        }
        if self.recorded_at_unix == 0 {
            return Err("recorded_at_unix must be > 0".to_string());
        }
        Ok(prev_bytes)
    }

    fn encode_injective_body(&self, domain: &[u8], prev_bytes: &[u8; 32]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            domain.len() + 200 + self.asset_vault_id.len() + self.summary.len(),
        );
        buf.extend_from_slice(domain);
        buf.extend_from_slice(&self.seq.to_be_bytes());
        buf.extend_from_slice(prev_bytes);
        push_lp_str(&mut buf, &self.asset_vault_id);
        buf.extend_from_slice(&self.listing_id);
        buf.extend_from_slice(&self.seller_pubkey);
        buf.extend_from_slice(&self.issuer_pubkey);
        buf.push(self.event_kind as u8);
        push_lp_str(&mut buf, &self.summary);
        buf.extend_from_slice(&self.evidence_sha256);
        buf.push(u8::from(self.active_legal_hold));
        buf.extend_from_slice(&self.recorded_at_unix.to_be_bytes());
        buf
    }

    /// Compute the 1-to-1 injective ECDSA signing digest under `b"Mastercoin:FreebayDcanClaim:v1\0"`.
    pub fn signing_digest(&self) -> Result<[u8; 32], String> {
        let prev_bytes = self.validate_fields()?;
        Ok(sha256(&self.encode_injective_body(
            FREEBAY_DCAN_CLAIM_DOMAIN,
            &prev_bytes,
        )))
    }

    /// Sign this provenance claim with `issuer_sk` and self-verify strict BIP-66 low-S DER.
    pub fn sign(&mut self, issuer_sk: &SecretKey) -> Result<(), String> {
        if issuer_sk.compressed_pubkey() != self.issuer_pubkey {
            return Err("issuer_sk does not match claim.issuer_pubkey".to_string());
        }
        let digest = self.signing_digest()?;
        let sig = issuer_sk.sign_ecdsa_der(&digest);
        if !verify_ecdsa_der(&self.issuer_pubkey, &digest, &sig)? {
            return Err("internal self-verify failed on FreebayDcanProvenanceClaim".to_string());
        }
        self.issuer_sig = sig;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        issuer_sk: &SecretKey,
        seq: u64,
        prev_chain_hash_hex: String,
        asset_vault_id: String,
        listing_id: [u8; 32],
        seller_pubkey: [u8; 33],
        event_kind: FreebayProvenanceEventKind,
        summary: String,
        evidence_sha256: [u8; 32],
        active_legal_hold: bool,
        recorded_at_unix: u64,
    ) -> Result<Self, String> {
        let mut claim = Self {
            seq,
            prev_chain_hash_hex,
            asset_vault_id,
            listing_id,
            seller_pubkey,
            issuer_pubkey: issuer_sk.compressed_pubkey(),
            event_kind,
            summary,
            evidence_sha256,
            active_legal_hold,
            recorded_at_unix,
            issuer_sig: Vec::new(),
        };
        claim.sign(issuer_sk)?;
        Ok(claim)
    }

    /// Validate all fields and verify `issuer_sig` (strict BIP-66 low-S DER ECDSA).
    pub fn verify_signature(&self) -> Result<(), String> {
        let digest = self.signing_digest()?;
        let ok = verify_ecdsa_der(&self.issuer_pubkey, &digest, &self.issuer_sig)
            .map_err(|e| format!("FreebayDcanProvenanceClaim signature error: {e}"))?;
        if !ok {
            return Err("FreebayDcanProvenanceClaim ECDSA signature invalid".to_string());
        }
        Ok(())
    }

    /// Validate all fields, verify `issuer_sig`, and compute the canonical 64-char lowercase hex
    /// chain hash committed as an RFC 9162 §2.1 leaf in `DuctorL1Anchor`.
    ///
    /// Commits every disclosed semantic field plus length-prefixed `issuer_sig` under
    /// `b"Mastercoin:FreebayDcanChain:v1\0"` so zero fields or signature bytes are ever
    /// unauthenticated or mutable post-anchor.
    pub fn canonical_chain_hash_hex(&self) -> Result<String, String> {
        let prev_bytes = self.validate_fields()?;
        let sign_digest = sha256(&self.encode_injective_body(
            FREEBAY_DCAN_CLAIM_DOMAIN,
            &prev_bytes,
        ));
        let ok = verify_ecdsa_der(&self.issuer_pubkey, &sign_digest, &self.issuer_sig)
            .map_err(|e| format!("FreebayDcanProvenanceClaim signature error: {e}"))?;
        if !ok {
            return Err("FreebayDcanProvenanceClaim ECDSA signature invalid".to_string());
        }
        let mut chain_preimage =
            self.encode_injective_body(FREEBAY_DCAN_CHAIN_DOMAIN, &prev_bytes);
        chain_preimage.extend_from_slice(&(self.issuer_sig.len() as u32).to_be_bytes());
        chain_preimage.extend_from_slice(&self.issuer_sig);
        Ok(hex::encode(&sha256(&chain_preimage)))
    }
}

/// Self-contained selective-disclosure Bitcoin L1 `DCAN` provenance inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreebayDcanProvenanceProof {
    /// Canonical 130-char lowercase hex encoding of the 65-byte [`DuctorL1Anchor`].
    pub anchor_65_hex: String,
    /// 0-based index of `claim` inside the `DCAN` witness batch (`== claim.seq as usize`).
    pub entry_index: usize,
    /// Total leaves committed in the `DCAN` witness batch (`== anchor.entry_count as usize`).
    pub entry_count: usize,
    /// Ordered 64-char lowercase hex RFC 9162 §2.1 Merkle sibling hashes.
    pub sibling_hashes: Vec<String>,
    /// Disclosed signed provenance or legal-hold claim.
    pub claim: FreebayDcanProvenanceClaim,
}

/// Append-only bounded provenance log (`<= 4,096` claims) sealing into a 65-byte [`DuctorL1Anchor`].
#[derive(Debug, Clone, Default)]
pub struct FreebayDcanProvenanceLog {
    claims: Vec<FreebayDcanProvenanceClaim>,
    chain_hashes: Vec<String>,
}

impl FreebayDcanProvenanceLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.claims.len()
    }

    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }

    pub fn next_seq(&self) -> u64 {
        self.claims.len() as u64
    }

    pub fn tip_chain_hash_hex(&self) -> &str {
        self.chain_hashes
            .last()
            .map(String::as_str)
            .unwrap_or(GENESIS_FREEBAY_DCAN_CHAIN_HASH)
    }

    pub fn claims(&self) -> &[FreebayDcanProvenanceClaim] {
        &self.claims
    }

    pub fn chain_hashes(&self) -> &[String] {
        &self.chain_hashes
    }

    /// Verify and append a signed [`FreebayDcanProvenanceClaim`], enforcing monotonic `seq`
    /// and unbroken `prev_chain_hash_hex` linkage.
    pub fn append_claim(&mut self, claim: FreebayDcanProvenanceClaim) -> Result<String, String> {
        if self.claims.len() >= MAX_FREEBAY_DCAN_LOG_CLAIMS
            || self.claims.len() >= MAX_DUCTOR_WITNESS_WINDOW
        {
            return Err(format!(
                "FreebayDcanProvenanceLog capacity ({MAX_FREEBAY_DCAN_LOG_CLAIMS}) reached"
            ));
        }
        let expected_seq = self.next_seq();
        if claim.seq != expected_seq {
            return Err(format!(
                "FreebayDcanProvenanceLog expected seq {expected_seq}, got {}",
                claim.seq
            ));
        }
        let expected_prev = self.tip_chain_hash_hex();
        if claim.prev_chain_hash_hex != expected_prev {
            return Err(format!(
                "FreebayDcanProvenanceLog prev_chain_hash_hex mismatch at seq {expected_seq}"
            ));
        }
        let chain_hash = claim.canonical_chain_hash_hex()?;
        self.claims.push(claim);
        self.chain_hashes.push(chain_hash.clone());
        Ok(chain_hash)
    }

    /// Sign and append a new provenance event chained directly onto `self.tip_chain_hash_hex()`.
    #[allow(clippy::too_many_arguments)]
    pub fn append_signed_claim(
        &mut self,
        issuer_sk: &SecretKey,
        asset_vault_id: String,
        listing_id: [u8; 32],
        seller_pubkey: [u8; 33],
        event_kind: FreebayProvenanceEventKind,
        summary: String,
        evidence_sha256: [u8; 32],
        active_legal_hold: bool,
        recorded_at_unix: u64,
    ) -> Result<String, String> {
        let claim = FreebayDcanProvenanceClaim::create_signed(
            issuer_sk,
            self.next_seq(),
            self.tip_chain_hash_hex().to_string(),
            asset_vault_id,
            listing_id,
            seller_pubkey,
            event_kind,
            summary,
            evidence_sha256,
            active_legal_hold,
            recorded_at_unix,
        )?;
        self.append_claim(claim)
    }

    /// Seal the log into a 65-byte Bitcoin L1 [`DuctorL1Anchor`] (`MSC_TYPE_ANYDATA = 200`).
    pub fn seal_anchor(&self, epoch_seq: u64) -> Result<DuctorL1Anchor, String> {
        if self.claims.is_empty() {
            return Err("cannot seal empty FreebayDcanProvenanceLog".to_string());
        }
        if epoch_seq == 0 {
            return Err("DCAN epoch_seq must be >= 1".to_string());
        }
        let refs: Vec<&str> = self.chain_hashes.iter().map(String::as_str).collect();
        let merkle_root =
            ductor_merkle_root(&refs).map_err(|e| format!("ductor_merkle_root failed: {e}"))?;
        let anchor = DuctorL1Anchor {
            epoch_seq,
            entry_count: self.claims.len() as u32,
            merkle_root,
            profile_digest: ductor_profile_digest(FREEBAY_DCAN_PROFILE),
        };
        anchor
            .validate()
            .map_err(|e| format!("invalid DuctorL1Anchor: {e}"))?;
        Ok(anchor)
    }

    /// Export and self-verify a selective-disclosure [`FreebayDcanProvenanceProof`] for `entry_index`.
    pub fn export_proof(
        &self,
        epoch_seq: u64,
        entry_index: usize,
    ) -> Result<FreebayDcanProvenanceProof, String> {
        if entry_index >= self.claims.len() {
            return Err(format!(
                "entry_index ({entry_index}) out of bounds for log of length {}",
                self.claims.len()
            ));
        }
        let anchor = self.seal_anchor(epoch_seq)?;
        let anchor_bytes = anchor
            .encode()
            .map_err(|e| format!("encode DuctorL1Anchor: {e}"))?;
        let refs: Vec<&str> = self.chain_hashes.iter().map(String::as_str).collect();
        let sibling_hashes = ductor_merkle_path(&refs, entry_index)
            .map_err(|e| format!("ductor_merkle_path failed: {e}"))?;
        let proof = FreebayDcanProvenanceProof {
            anchor_65_hex: hex::encode(&anchor_bytes),
            entry_index,
            entry_count: self.claims.len(),
            sibling_hashes,
            claim: self.claims[entry_index].clone(),
        };
        verify_freebay_dcan_provenance_proof(&proof, None)?;
        Ok(proof)
    }
}

/// Strictly decode a 130-char lowercase hex string into a 65-byte [`DuctorL1Anchor`] and enforce
/// [`FREEBAY_DCAN_PROFILE`].
pub fn decode_freebay_dcan_anchor(anchor_65_hex: &str) -> Result<DuctorL1Anchor, String> {
    if anchor_65_hex.len() != DUCTOR_ANCHOR_LEN * 2
        || !anchor_65_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(
            "anchor_65_hex must be strictly 130 canonical lowercase hex characters (65 bytes)"
                .to_string(),
        );
    }
    let raw = hex::decode(anchor_65_hex).map_err(|e| format!("decode anchor_65_hex: {e}"))?;
    let anchor =
        DuctorL1Anchor::decode(&raw).map_err(|e| format!("invalid DuctorL1Anchor: {e}"))?;
    let expected_profile = ductor_profile_digest(FREEBAY_DCAN_PROFILE);
    if anchor.profile_digest != expected_profile {
        return Err(format!(
            "DCAN profile_digest mismatch: expected {}, got {}",
            hex::encode(&expected_profile),
            hex::encode(&anchor.profile_digest)
        ));
    }
    Ok(anchor)
}

/// Offline fail-closed cryptographic verifier for a [`FreebayDcanProvenanceProof`].
///
/// 1. Decodes [`DuctorL1Anchor`] from strict 130-char lowercase hex `anchor_65_hex`.
/// 2. Enforces `anchor.profile_digest == ductor_profile_digest(FREEBAY_DCAN_PROFILE)`.
/// 3. Enforces `proof.entry_count == anchor.entry_count as usize`, `proof.entry_index < proof.entry_count`,
///    `proof.entry_count <= MAX_FREEBAY_DCAN_LOG_CLAIMS`, and `proof.claim.seq == proof.entry_index as u64`.
/// 4. Recomputes `canonical_chain_hash_hex()` from the disclosed claim fields + verifies strict
///    BIP-66 low-S DER `issuer_sig`.
/// 5. If `expected_listing` is `Some(listing)`, verifies `listing` signature and enforces
///    `listing_id` + `seller_pubkey` match.
/// 6. Verifies RFC 9162 §2.1 Merkle inclusion of `recomputed_chain_hex` against `anchor.merkle_root`.
pub fn verify_freebay_dcan_provenance_proof(
    proof: &FreebayDcanProvenanceProof,
    expected_listing: Option<&SignedFreebayListing>,
) -> Result<(), String> {
    let anchor = decode_freebay_dcan_anchor(&proof.anchor_65_hex)?;
    if proof.entry_count == 0
        || proof.entry_count > MAX_FREEBAY_DCAN_LOG_CLAIMS
        || proof.entry_count > MAX_DUCTOR_WITNESS_WINDOW
    {
        return Err(format!(
            "proof.entry_count ({}) must be in 1..={MAX_FREEBAY_DCAN_LOG_CLAIMS}",
            proof.entry_count
        ));
    }
    if proof.entry_count != anchor.entry_count as usize {
        return Err(format!(
            "proof.entry_count ({}) does not match anchor.entry_count ({})",
            proof.entry_count, anchor.entry_count
        ));
    }
    if proof.entry_index >= proof.entry_count {
        return Err(format!(
            "proof.entry_index ({}) must be < proof.entry_count ({})",
            proof.entry_index, proof.entry_count
        ));
    }
    if proof.claim.seq != proof.entry_index as u64 {
        return Err(format!(
            "proof.claim.seq ({}) must equal proof.entry_index ({})",
            proof.claim.seq, proof.entry_index
        ));
    }
    if proof.sibling_hashes.len() > MAX_DCAN_MERKLE_SIBLINGS {
        return Err(format!(
            "proof.sibling_hashes count ({}) exceeds MAX_DCAN_MERKLE_SIBLINGS ({MAX_DCAN_MERKLE_SIBLINGS})",
            proof.sibling_hashes.len()
        ));
    }

    let recomputed_chain_hex = proof.claim.canonical_chain_hash_hex()?;

    if let Some(listing) = expected_listing {
        listing.verify_signature_only()?;
        if proof.claim.listing_id != listing.listing_id {
            return Err(
                "DCAN provenance claim listing_id does not match expected listing".to_string(),
            );
        }
        if proof.claim.seller_pubkey != listing.seller_pubkey {
            return Err(
                "DCAN provenance claim seller_pubkey does not match expected listing".to_string(),
            );
        }
        if let Some(ref pv) = listing.property_vault {
            let pinned_anchor = pv.validate()?;
            let is_authority_hold = proof.claim.issuer_pubkey != listing.seller_pubkey
                && matches!(
                    proof.claim.event_kind,
                    FreebayProvenanceEventKind::LegalHoldPlaced
                        | FreebayProvenanceEventKind::LegalHoldReleased
                );
            if !is_authority_hold && proof.claim.asset_vault_id != pv.asset_vault_id {
                return Err(format!(
                    "DCAN provenance claim asset_vault_id ('{}') does not match listing.property_vault.asset_vault_id ('{}')",
                    proof.claim.asset_vault_id, pv.asset_vault_id
                ));
            }
            if proof.claim.issuer_pubkey == listing.seller_pubkey {
                if anchor.epoch_seq < pinned_anchor.epoch_seq {
                    return Err(format!(
                        "seller DCAN provenance proof epoch_seq ({}) precedes listing.property_vault pinned epoch_seq ({})",
                        anchor.epoch_seq, pinned_anchor.epoch_seq
                    ));
                }
                if anchor.epoch_seq == pinned_anchor.epoch_seq
                    && proof.anchor_65_hex != pv.anchor_hex()
                {
                    return Err(format!(
                        "seller DCAN provenance proof equivocates against listing.property_vault 65-byte anchor at pinned epoch_seq {}",
                        pinned_anchor.epoch_seq
                    ));
                }
            }
        }
    }

    let sib_refs: Vec<&str> = proof.sibling_hashes.iter().map(String::as_str).collect();
    verify_ductor_merkle_path(
        proof.entry_index,
        proof.entry_count,
        &recomputed_chain_hex,
        &sib_refs,
        &anchor.merkle_root,
    )
    .map_err(|e| format!("DCAN Merkle path verification failed: {e}"))?;

    Ok(())
}

/// Checkout gate verifying full `DCAN` provenance against `listing` AND failing closed whenever
/// `proof.claim.active_legal_hold` is `true`.
///
/// Note: For proofs produced via [`sync_mirror_into_directory`], issuer authorization against the
/// local [`WotGraph`] is already enforced. Standalone callers verifying an untrusted proof packet
/// directly should prefer [`ensure_provenance_clear_for_checkout_with_wot`].
pub fn ensure_provenance_clear_for_checkout(
    proof: &FreebayDcanProvenanceProof,
    listing: &SignedFreebayListing,
) -> Result<(), String> {
    verify_freebay_dcan_provenance_proof(proof, Some(listing))?;
    if proof.claim.active_legal_hold {
        return Err(format!(
            "checkout blocked: asset vault '{}' is under an active DCAN legal hold (seq={}, event={})",
            proof.claim.asset_vault_id,
            proof.claim.seq,
            proof.claim.event_kind.as_str()
        ));
    }
    Ok(())
}

/// Standalone WoT-aware checkout gate that enforces [`is_authorized_provenance_issuer`] (seller,
/// unrevoked advertised listing arbiter, or WoT-trusted `WotRole::Arbiter`) in addition to
/// [`ensure_provenance_clear_for_checkout`].
pub fn ensure_provenance_clear_for_checkout_with_wot(
    proof: &FreebayDcanProvenanceProof,
    listing: &SignedFreebayListing,
    wot: &WotGraph,
) -> Result<(), String> {
    ensure_provenance_clear_for_checkout(proof, listing)?;
    is_authorized_provenance_issuer(&proof.claim.issuer_pubkey, listing, wot)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Part B — Canonical JSON Serialization for `FreebayFeedArtifact`
// ---------------------------------------------------------------------------

/// Self-authenticating Freebay P2P marketplace feed artifact replicated across zero-search-leakage
/// Tor/loopback mirrors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreebayFeedArtifact {
    Listing(SignedFreebayListing),
    StateUpdate(SignedListingStateUpdate),
    Bid(SignedBidOrOffer),
    Acceptance(SignedOfferAcceptance),
    DcanProvenance(FreebayDcanProvenanceProof),
    SealedListing(SealedFreebayListing),
    StealthCommEnvelope {
        envelope_id_hex: String,
        created_at_unix: u64,
        expires_at_unix: u64,
        envelope_bytes: Vec<u8>,
    },
}

impl FreebayFeedArtifact {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Listing(_) => "listing",
            Self::StateUpdate(_) => "state_update",
            Self::Bid(_) => "bid",
            Self::Acceptance(_) => "acceptance",
            Self::DcanProvenance(_) => "dcan_provenance",
            Self::SealedListing(_) => "sealed_listing",
            Self::StealthCommEnvelope { .. } => "stealth_envelope",
        }
    }

    /// Returns the authenticated ECDSA signer pubkey for per-signer Sybil quota tracking, or
    /// `None` for anonymous encrypted relay envelopes (`SealedListing` / `StealthCommEnvelope`).
    pub fn signer_pubkey(&self) -> Option<[u8; 33]> {
        match self {
            Self::Listing(l) => Some(l.seller_pubkey),
            Self::StateUpdate(u) => Some(u.seller_pubkey),
            Self::Bid(b) => Some(b.bidder_pubkey),
            Self::Acceptance(a) => Some(a.seller_pubkey),
            Self::DcanProvenance(p) => Some(p.claim.issuer_pubkey),
            Self::SealedListing(_) | Self::StealthCommEnvelope { .. } => None,
        }
    }

    /// Re-verify the cryptographic signature / `DCAN` proof / `FBP1` or `MSCM1` wire invariants
    /// on this artifact. Cleartext `FreebayFeedArtifact::Listing` MUST carry
    /// [`ListingVisibility::Public`] so non-public listings can never leak onto or from a mirror feed.
    pub fn verify(&self) -> Result<(), String> {
        match self {
            Self::Listing(l) => {
                if l.visibility != ListingVisibility::Public {
                    return Err(format!(
                        "cleartext FreebayFeedArtifact::Listing requires ListingVisibility::Public, got '{}'",
                        l.visibility.as_str()
                    ));
                }
                l.verify_signature_only()
            }
            Self::StateUpdate(u) => u.verify(),
            Self::Bid(b) => b.verify_signature_only(),
            Self::Acceptance(a) => a.verify_signature_only(),
            Self::DcanProvenance(p) => verify_freebay_dcan_provenance_proof(p, None),
            Self::SealedListing(s) => s.validate_structure(),
            Self::StealthCommEnvelope {
                envelope_id_hex,
                created_at_unix,
                expires_at_unix,
                envelope_bytes,
            } => validate_mscm1_stealth_envelope(
                envelope_id_hex,
                *created_at_unix,
                *expires_at_unix,
                envelope_bytes,
                None,
            )
            .map(|_| ()),
        }
    }

    /// Verify both structural/cryptographic invariants and wall-clock `now_unix` expiry/skew bounds.
    pub fn verify_at(&self, now_unix: u64) -> Result<(), String> {
        match self {
            Self::SealedListing(s) => s.validate_at(now_unix),
            Self::StealthCommEnvelope {
                envelope_id_hex,
                created_at_unix,
                expires_at_unix,
                envelope_bytes,
            } => validate_mscm1_stealth_envelope(
                envelope_id_hex,
                *created_at_unix,
                *expires_at_unix,
                envelope_bytes,
                Some(now_unix),
            )
            .map(|_| ()),
            other => other.verify(),
        }
    }

    /// Encode to canonical deterministic JSON.
    pub fn to_json(&self) -> String {
        match self {
            Self::Listing(l) => serialize_listing_json(l),
            Self::StateUpdate(u) => serialize_state_update_json(u),
            Self::Bid(b) => serialize_bid_json(b),
            Self::Acceptance(a) => serialize_acceptance_json(a),
            Self::DcanProvenance(p) => serialize_dcan_proof_json(p),
            Self::SealedListing(s) => s.to_json(),
            Self::StealthCommEnvelope {
                envelope_id_hex,
                created_at_unix,
                expires_at_unix,
                envelope_bytes,
            } => serialize_stealth_envelope_json(
                envelope_id_hex,
                *created_at_unix,
                *expires_at_unix,
                envelope_bytes,
            ),
        }
    }

    /// Parse and cryptographically verify a [`FreebayFeedArtifact`] from untrusted JSON
    /// (`<= MAX_FREEBAY_ARTIFACT_JSON_BYTES`), failing closed on any malformed field or bad signature.
    pub fn from_verified_json(json: &str) -> Result<Self, String> {
        if json.len() > MAX_FREEBAY_ARTIFACT_JSON_BYTES {
            return Err(format!(
                "Freebay artifact JSON ({} bytes) exceeds MAX_FREEBAY_ARTIFACT_JSON_BYTES ({MAX_FREEBAY_ARTIFACT_JSON_BYTES})",
                json.len()
            ));
        }
        let fields = parse_json_root_object(json)?;
        parse_and_verify_freebay_artifact_fields(&fields)
    }
}

fn network_as_str(net: Network) -> &'static str {
    match net {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
    }
}

fn parse_network_str(s: &str) -> Result<Network, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(Network::Mainnet),
        "testnet" | "test" | "signet" => Ok(Network::Testnet),
        "regtest" => Ok(Network::Regtest),
        other => Err(format!("unsupported network '{other}'")),
    }
}

/// Parse an [`Address`] for `expected_network`, normalizing Base58 version `0x6f`/`0xc4`
/// (`Testnet` vs `Regtest`) while strictly enforcing Bech32/Bech32m HRP parity.
pub fn parse_address_for_network(addr_str: &str, expected_network: Network) -> Result<Address, String> {
    let trimmed = addr_str.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("invalid address length".to_string());
    }
    let mut parsed =
        Address::parse(trimmed).map_err(|e| format!("invalid address '{trimmed}': {e}"))?;
    let is_witness = matches!(
        parsed.kind,
        AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_)
    );
    if is_witness {
        if parsed.network != expected_network {
            return Err(format!(
                "witness address network ({:?}) does not match expected network ({:?})",
                parsed.network, expected_network
            ));
        }
    } else {
        if (parsed.network == Network::Mainnet) != (expected_network == Network::Mainnet) {
            return Err(format!(
                "base58 address network ({:?}) does not match expected network ({:?})",
                parsed.network, expected_network
            ));
        }
        parsed.network = expected_network;
    }
    Ok(parsed)
}

fn parse_category_str(s: &str) -> Result<FreebayCategory, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "electronics" => Ok(FreebayCategory::Electronics),
        "collectibles" => Ok(FreebayCategory::Collectibles),
        "digital_software" | "digital-software" => Ok(FreebayCategory::DigitalSoftware),
        "custom_services" | "custom-services" => Ok(FreebayCategory::CustomServices),
        "home_and_tools" | "home-and-tools" => Ok(FreebayCategory::HomeAndTools),
        "apparel" => Ok(FreebayCategory::Apparel),
        "books_and_media" | "books-and-media" => Ok(FreebayCategory::BooksAndMedia),
        "other" => Ok(FreebayCategory::Other),
        other => Err(format!("unsupported FreebayCategory '{other}'")),
    }
}

fn parse_condition_str(s: &str) -> Result<ItemCondition, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "new" => Ok(ItemCondition::New),
        "like_new" | "like-new" => Ok(ItemCondition::LikeNew),
        "good" => Ok(ItemCondition::Good),
        "fair" => Ok(ItemCondition::Fair),
        "digital" => Ok(ItemCondition::Digital),
        "service" => Ok(ItemCondition::Service),
        other => Err(format!("unsupported ItemCondition '{other}'")),
    }
}

fn bid_kind_as_str(k: BidOrOfferKind) -> &'static str {
    match k {
        BidOrOfferKind::AuctionBid => "auction_bid",
        BidOrOfferKind::BestOffer => "best_offer",
    }
}

fn parse_bid_kind_str(s: &str) -> Result<BidOrOfferKind, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "auction_bid" | "auction-bid" => Ok(BidOrOfferKind::AuctionBid),
        "best_offer" | "best-offer" => Ok(BidOrOfferKind::BestOffer),
        other => Err(format!("unsupported BidOrOfferKind '{other}'")),
    }
}

fn serialize_opt_str(opt: &Option<String>) -> String {
    match opt {
        Some(s) => format!("\"{}\"", escape_json(s)),
        None => "null".to_string(),
    }
}

fn serialize_opt_u64(opt: Option<u64>) -> String {
    match opt {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    }
}

fn serialize_arbiter_json(arb: &AdvertisedEscrowTerms) -> String {
    format!(
        "{{\"arbiter_pubkey\":\"{}\",\"timeout_blocks\":{},\"arbiter_fee_bps\":{}}}",
        hex::encode(&arb.arbiter_pubkey),
        arb.timeout_blocks,
        arb.arbiter_fee_bps
    )
}

fn serialize_opt_arbiter_json(opt: &Option<AdvertisedEscrowTerms>) -> String {
    match opt {
        Some(arb) => serialize_arbiter_json(arb),
        None => "null".to_string(),
    }
}

fn serialize_opt_property_vault_json(opt: &Option<FreebayPropertyVaultBinding>) -> String {
    match opt {
        Some(pv) => {
            let txid_json = match &pv.l1_anchor_txid {
                Some(txid) => format!("\"{}\"", hex::encode(txid)),
                None => "null".to_string(),
            };
            format!(
                "{{\"asset_vault_id\":\"{}\",\"dcan_anchor_hex\":\"{}\",\"l1_anchor_txid\":{}}}",
                escape_json(&pv.asset_vault_id),
                pv.anchor_hex(),
                txid_json
            )
        }
        None => "null".to_string(),
    }
}

/// Serialize any verified [`SignedFreebayListing`] (regardless of [`ListingVisibility`]) to
/// canonical JSON for local storage, `FBP1` circle sealing, or `MSCM1` stealth quote delivery.
pub fn serialize_signed_listing_json(l: &SignedFreebayListing) -> String {
    serialize_listing_json(l)
}

fn serialize_listing_json(l: &SignedFreebayListing) -> String {
    let media: Vec<String> = l
        .media_sha256s
        .iter()
        .map(|h| format!("\"{}\"", hex::encode(h)))
        .collect();
    let rails: Vec<String> = l
        .accepted_rails
        .iter()
        .map(|r| format!("\"{}\"", escape_json(r)))
        .collect();
    let mode_fields = match &l.kind {
        FreebayListingKind::BuyItNow {
            price_atomic,
            quantity_available,
            optional_arbiter,
            allow_best_offer,
        } => format!(
            "\"listing_mode\":\"buy_it_now\",\"price_atomic\":{},\"quantity_available\":{},\"optional_arbiter\":{},\"allow_best_offer\":{}",
            price_atomic,
            quantity_available,
            serialize_opt_arbiter_json(optional_arbiter),
            allow_best_offer
        ),
        FreebayListingKind::AtomicDigitalDownload {
            price_atomic,
            adaptor_point_t,
            ciphertext_sha256,
            plaintext_sha256,
        } => format!(
            "\"listing_mode\":\"atomic_digital_download\",\"price_atomic\":{},\"adaptor_point_t\":\"{}\",\"ciphertext_sha256\":\"{}\",\"plaintext_sha256\":\"{}\"",
            price_atomic,
            hex::encode(adaptor_point_t),
            hex::encode(ciphertext_sha256),
            hex::encode(plaintext_sha256)
        ),
        FreebayListingKind::MilestoneCustomService {
            total_price_atomic,
            tranche_shares_bps,
            arbiter,
        } => {
            let shares: Vec<String> = tranche_shares_bps.iter().map(u16::to_string).collect();
            format!(
                "\"listing_mode\":\"milestone_custom_service\",\"total_price_atomic\":{},\"tranche_shares_bps\":[{}],\"arbiter\":{}",
                total_price_atomic,
                shares.join(","),
                serialize_arbiter_json(arbiter)
            )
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
        } => format!(
            "\"listing_mode\":\"english_auction\",\"starting_bid_atomic\":{},\"reserve_atomic\":{},\"buy_it_now_atomic\":{},\"min_increment_bps\":{},\"ends_at_unix\":{},\"anti_snipe_window_secs\":{},\"anti_snipe_extend_secs\":{},\"optional_arbiter\":{}",
            starting_bid_atomic,
            serialize_opt_u64(*reserve_atomic),
            serialize_opt_u64(*buy_it_now_atomic),
            min_increment_bps,
            ends_at_unix,
            anti_snipe_window_secs,
            anti_snipe_extend_secs,
            serialize_opt_arbiter_json(optional_arbiter)
        ),
    };

    format!(
        "{{\"artifact_kind\":\"listing\",\"version\":{},\"listing_id\":\"{}\",\"seller_pubkey\":\"{}\",\"seller_receive_address\":\"{}\",\"network\":\"{}\",\"title\":\"{}\",\"category\":\"{}\",\"condition\":\"{}\",\"summary\":\"{}\",\"media_sha256s\":[{}],\"settle_asset\":\"{}\",\"property_id\":{},\"accepted_rails\":[{}],\"ships_from_region\":{},\"private_onion\":{},{},\"created_at_unix\":{},\"expires_at_unix\":{},\"property_vault\":{},\"visibility\":\"{}\",\"signature\":\"{}\"}}",
        l.version,
        hex::encode(&l.listing_id),
        hex::encode(&l.seller_pubkey),
        escape_json(&l.seller_receive_address.encode()),
        network_as_str(l.network),
        escape_json(&l.title),
        l.category.as_str(),
        l.condition.as_str(),
        escape_json(&l.summary),
        media.join(","),
        escape_json(&l.settle_asset),
        l.property_id,
        rails.join(","),
        serialize_opt_str(&l.ships_from_region),
        serialize_opt_str(&l.private_onion),
        mode_fields,
        l.created_at_unix,
        l.expires_at_unix,
        serialize_opt_property_vault_json(&l.property_vault),
        l.visibility.as_str(),
        hex::encode(&l.signature),
    )
}

fn serialize_stealth_envelope_json(
    envelope_id_hex: &str,
    created_at_unix: u64,
    expires_at_unix: u64,
    envelope_bytes: &[u8],
) -> String {
    format!(
        "{{\"artifact_kind\":\"stealth_envelope\",\"envelope_id_hex\":\"{}\",\"created_at_unix\":{},\"expires_at_unix\":{},\"envelope_hex\":\"{}\"}}",
        escape_json(envelope_id_hex),
        created_at_unix,
        expires_at_unix,
        hex::encode(envelope_bytes),
    )
}

fn serialize_state_update_json(u: &SignedListingStateUpdate) -> String {
    let state_fields = match &u.new_state {
        ListingLifecycleState::Active { remaining_qty } => format!(
            "\"state\":\"active\",\"remaining_qty\":{},\"settlement_txid\":null",
            remaining_qty
        ),
        ListingLifecycleState::SoldOut { settlement_txid } => {
            let txid_json = match settlement_txid {
                Some(txid) => format!("\"{}\"", hex::encode(txid)),
                None => "null".to_string(),
            };
            format!(
                "\"state\":\"sold_out\",\"remaining_qty\":null,\"settlement_txid\":{}",
                txid_json
            )
        }
        ListingLifecycleState::Delisted => {
            "\"state\":\"delisted\",\"remaining_qty\":null,\"settlement_txid\":null".to_string()
        }
    };
    format!(
        "{{\"artifact_kind\":\"state_update\",\"seq\":{},\"listing_id\":\"{}\",\"seller_pubkey\":\"{}\",{},\"updated_at_unix\":{},\"signature\":\"{}\"}}",
        u.seq,
        hex::encode(&u.listing_id),
        hex::encode(&u.seller_pubkey),
        state_fields,
        u.updated_at_unix,
        hex::encode(&u.signature),
    )
}

fn serialize_bid_json(b: &SignedBidOrOffer) -> String {
    let pof_json = match &b.proof_of_funds_utxo {
        Some(op) => format!("{{\"txid\":\"{}\",\"vout\":{}}}", hex::encode(&op.txid), op.vout),
        None => "null".to_string(),
    };
    format!(
        "{{\"artifact_kind\":\"bid\",\"listing_id\":\"{}\",\"seller_pubkey\":\"{}\",\"bidder_pubkey\":\"{}\",\"bid_kind\":\"{}\",\"amount_atomic\":{},\"proof_of_funds_utxo\":{},\"submitted_at_unix\":{},\"expires_at_unix\":{},\"signature\":\"{}\"}}",
        hex::encode(&b.listing_id),
        hex::encode(&b.seller_pubkey),
        hex::encode(&b.bidder_pubkey),
        bid_kind_as_str(b.bid_kind),
        b.amount_atomic,
        pof_json,
        b.submitted_at_unix,
        b.expires_at_unix,
        hex::encode(&b.signature),
    )
}

fn serialize_acceptance_json(a: &SignedOfferAcceptance) -> String {
    format!(
        "{{\"artifact_kind\":\"acceptance\",\"listing_id\":\"{}\",\"bid_digest\":\"{}\",\"bid_kind\":\"{}\",\"seller_pubkey\":\"{}\",\"buyer_pubkey\":\"{}\",\"agreed_amount_atomic\":{},\"settle_asset\":\"{}\",\"property_id\":{},\"escrow_terms\":{},\"accepted_at_unix\":{},\"checkout_expires_at_unix\":{},\"signature\":\"{}\"}}",
        hex::encode(&a.listing_id),
        hex::encode(&a.bid_digest),
        bid_kind_as_str(a.bid_kind),
        hex::encode(&a.seller_pubkey),
        hex::encode(&a.buyer_pubkey),
        a.agreed_amount_atomic,
        escape_json(&a.settle_asset),
        a.property_id,
        serialize_opt_arbiter_json(&a.escrow_terms),
        a.accepted_at_unix,
        a.checkout_expires_at_unix,
        hex::encode(&a.signature),
    )
}

fn serialize_dcan_proof_json(p: &FreebayDcanProvenanceProof) -> String {
    let sibs: Vec<String> = p
        .sibling_hashes
        .iter()
        .map(|s| format!("\"{}\"", escape_json(s)))
        .collect();
    let c = &p.claim;
    format!(
        "{{\"artifact_kind\":\"dcan_provenance\",\"anchor_65_hex\":\"{}\",\"entry_index\":{},\"entry_count\":{},\"sibling_hashes\":[{}],\"claim\":{{\"seq\":{},\"prev_chain_hash_hex\":\"{}\",\"asset_vault_id\":\"{}\",\"listing_id\":\"{}\",\"seller_pubkey\":\"{}\",\"issuer_pubkey\":\"{}\",\"event_kind\":\"{}\",\"summary\":\"{}\",\"evidence_sha256\":\"{}\",\"active_legal_hold\":{},\"recorded_at_unix\":{},\"issuer_sig\":\"{}\"}}}}",
        escape_json(&p.anchor_65_hex),
        p.entry_index,
        p.entry_count,
        sibs.join(","),
        c.seq,
        escape_json(&c.prev_chain_hash_hex),
        escape_json(&c.asset_vault_id),
        hex::encode(&c.listing_id),
        hex::encode(&c.seller_pubkey),
        hex::encode(&c.issuer_pubkey),
        c.event_kind.as_str(),
        escape_json(&c.summary),
        hex::encode(&c.evidence_sha256),
        c.active_legal_hold,
        c.recorded_at_unix,
        hex::encode(&c.issuer_sig),
    )
}

fn field_unique_object<'a>(
    fields: &'a [(String, JsonVal)],
    key: &str,
) -> Result<Option<&'a [(String, JsonVal)]>, String> {
    let mut seen = false;
    let mut found: Option<&'a [(String, JsonVal)]> = None;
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

fn field_unique_nullable_u64(
    fields: &[(String, JsonVal)],
    key: &str,
) -> Result<Option<u64>, String> {
    let mut seen = false;
    let mut found: Option<u64> = None;
    for (k, v) in fields {
        if k == key {
            if seen {
                return Err(format!("duplicate '{key}' field"));
            }
            seen = true;
            match v {
                JsonVal::Null => found = None,
                JsonVal::Num(raw) => {
                    if !raw.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(format!("'{key}' must be an unsigned integer or null"));
                    }
                    let n = raw
                        .parse::<u64>()
                        .map_err(|_| format!("'{key}' integer overflow"))?;
                    found = Some(n);
                }
                _ => return Err(format!("'{key}' must be an unsigned integer or null")),
            }
        }
    }
    Ok(found)
}

fn req_u32_field(fields: &[(String, JsonVal)], key: &str) -> Result<u32, String> {
    let raw = field_unique_u64(fields, key)?.ok_or_else(|| format!("missing '{key}'"))?;
    u32::try_from(raw).map_err(|_| format!("'{key}' exceeds u32::MAX"))
}

fn req_u16_field(fields: &[(String, JsonVal)], key: &str) -> Result<u16, String> {
    let raw = field_unique_u64(fields, key)?.ok_or_else(|| format!("missing '{key}'"))?;
    u16::try_from(raw).map_err(|_| format!("'{key}' exceeds u16::MAX"))
}

fn req_usize_field(fields: &[(String, JsonVal)], key: &str) -> Result<usize, String> {
    let raw = field_unique_u64(fields, key)?.ok_or_else(|| format!("missing '{key}'"))?;
    usize::try_from(raw).map_err(|_| format!("'{key}' exceeds usize::MAX"))
}

fn parse_arbiter_fields(fields: &[(String, JsonVal)]) -> Result<AdvertisedEscrowTerms, String> {
    let arbiter_pubkey = parse_pubkey_hex(
        field_unique_str(fields, "arbiter_pubkey")?.ok_or("missing arbiter_pubkey")?,
        "arbiter_pubkey",
    )?;
    let timeout_blocks = req_u32_field(fields, "timeout_blocks")?;
    let arbiter_fee_bps = req_u16_field(fields, "arbiter_fee_bps")?;
    Ok(AdvertisedEscrowTerms {
        arbiter_pubkey,
        timeout_blocks,
        arbiter_fee_bps,
    })
}

fn parse_property_vault_fields(
    fields: &[(String, JsonVal)],
) -> Result<FreebayPropertyVaultBinding, String> {
    for (k, _) in fields {
        if !matches!(
            k.as_str(),
            "asset_vault_id" | "dcan_anchor_hex" | "l1_anchor_txid"
        ) {
            return Err(format!("unknown field '{k}' in property_vault"));
        }
    }
    let asset_vault_id = field_unique_str(fields, "asset_vault_id")?
        .ok_or("missing property_vault 'asset_vault_id'")?
        .to_string();
    let anchor_hex = field_unique_str(fields, "dcan_anchor_hex")?
        .ok_or("missing property_vault 'dcan_anchor_hex'")?;
    if anchor_hex.len() != DUCTOR_ANCHOR_LEN * 2
        || !anchor_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(
            "property_vault.dcan_anchor_hex must be strictly 130 canonical lowercase hex characters"
                .to_string(),
        );
    }
    let anchor_vec = hex::decode(anchor_hex)
        .map_err(|e| format!("decode property_vault.dcan_anchor_hex: {e}"))?;
    let mut dcan_anchor_bytes = [0u8; DUCTOR_ANCHOR_LEN];
    dcan_anchor_bytes.copy_from_slice(&anchor_vec);

    let has_txid_key = fields.iter().any(|(k, _)| k == "l1_anchor_txid");
    if !has_txid_key {
        return Err("missing property_vault 'l1_anchor_txid'".to_string());
    }
    let l1_anchor_txid = match field_unique_nullable_str(fields, "l1_anchor_txid")? {
        Some(txid_hex) => {
            if txid_hex.len() != 64
                || !txid_hex
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(
                    "property_vault.l1_anchor_txid must be strictly 64 canonical lowercase hex characters or null"
                        .to_string(),
                );
            }
            Some(parse_hex_32(txid_hex, "property_vault.l1_anchor_txid")?)
        }
        None => None,
    };

    FreebayPropertyVaultBinding::new(asset_vault_id, dcan_anchor_bytes, l1_anchor_txid)
}

fn parse_signed_listing_fields(
    fields: &[(String, JsonVal)],
) -> Result<SignedFreebayListing, String> {
    if let Some(kind) = field_unique_str(fields, "artifact_kind")? {
        if kind != "listing" {
            return Err(format!("expected artifact_kind 'listing', got '{kind}'"));
        }
    }
    let version_u64 = field_unique_u64(fields, "version")?.ok_or("missing 'version'")?;
    let version =
        u8::try_from(version_u64).map_err(|_| "'version' exceeds u8::MAX".to_string())?;
    if version != FREEBAY_VERSION_V1 {
        return Err(format!("unsupported listing version {version}"));
    }
    let listing_id = parse_hex_32(
        field_unique_str(fields, "listing_id")?.ok_or("missing 'listing_id'")?,
        "listing_id",
    )?;
    let seller_pubkey = parse_pubkey_hex(
        field_unique_str(fields, "seller_pubkey")?.ok_or("missing 'seller_pubkey'")?,
        "seller_pubkey",
    )?;
    let network =
        parse_network_str(field_unique_str(fields, "network")?.ok_or("missing 'network'")?)?;
    let seller_receive_address = parse_address_for_network(
        field_unique_str(fields, "seller_receive_address")?
            .ok_or("missing 'seller_receive_address'")?,
        network,
    )?;
    let title = field_unique_str(fields, "title")?
        .ok_or("missing 'title'")?
        .to_string();
    let category =
        parse_category_str(field_unique_str(fields, "category")?.ok_or("missing 'category'")?)?;
    let condition = parse_condition_str(
        field_unique_str(fields, "condition")?.ok_or("missing 'condition'")?,
    )?;
    let summary = field_unique_str(fields, "summary")?
        .ok_or("missing 'summary'")?
        .to_string();

    let media_arr =
        field_unique_array(fields, "media_sha256s")?.ok_or("missing 'media_sha256s'")?;
    if media_arr.len() > MAX_LISTING_MEDIA_HASHES {
        return Err("media_sha256s exceeds MAX_LISTING_MEDIA_HASHES".to_string());
    }
    let mut media_sha256s = Vec::with_capacity(media_arr.len());
    for item in media_arr {
        let JsonVal::Str(s) = item else {
            return Err("media_sha256s item must be hex string".to_string());
        };
        media_sha256s.push(parse_hex_32(s, "media_sha256")?);
    }

    let settle_asset = field_unique_str(fields, "settle_asset")?
        .ok_or("missing 'settle_asset'")?
        .to_string();
    let property_id = req_u32_field(fields, "property_id")?;

    let rails_arr =
        field_unique_array(fields, "accepted_rails")?.ok_or("missing 'accepted_rails'")?;
    if rails_arr.is_empty() || rails_arr.len() > MAX_ACCEPTED_RAILS {
        return Err("accepted_rails count out of bounds".to_string());
    }
    let mut accepted_rails = Vec::with_capacity(rails_arr.len());
    for item in rails_arr {
        let JsonVal::Str(s) = item else {
            return Err("accepted_rails item must be string".to_string());
        };
        accepted_rails.push(s.clone());
    }

    let ships_from_region =
        field_unique_nullable_str(fields, "ships_from_region")?.map(str::to_string);
    let private_onion = field_unique_nullable_str(fields, "private_onion")?.map(str::to_string);

    let mode = field_unique_str(fields, "listing_mode")?.ok_or("missing 'listing_mode'")?;
    let listing_kind = match mode {
        "buy_it_now" => {
            let price_atomic =
                field_unique_u64(fields, "price_atomic")?.ok_or("missing 'price_atomic'")?;
            let quantity_available = req_u32_field(fields, "quantity_available")?;
            let optional_arbiter = match field_unique_object(fields, "optional_arbiter")? {
                Some(obj) => Some(parse_arbiter_fields(obj)?),
                None => None,
            };
            let allow_best_offer = field_unique_bool(fields, "allow_best_offer")?
                .ok_or("missing 'allow_best_offer'")?;
            FreebayListingKind::BuyItNow {
                price_atomic,
                quantity_available,
                optional_arbiter,
                allow_best_offer,
            }
        }
        "atomic_digital_download" => {
            let price_atomic =
                field_unique_u64(fields, "price_atomic")?.ok_or("missing 'price_atomic'")?;
            let adaptor_point_t = parse_pubkey_hex(
                field_unique_str(fields, "adaptor_point_t")?.ok_or("missing 'adaptor_point_t'")?,
                "adaptor_point_t",
            )?;
            let ciphertext_sha256 = parse_hex_32(
                field_unique_str(fields, "ciphertext_sha256")?
                    .ok_or("missing 'ciphertext_sha256'")?,
                "ciphertext_sha256",
            )?;
            let plaintext_sha256 = parse_hex_32(
                field_unique_str(fields, "plaintext_sha256")?
                    .ok_or("missing 'plaintext_sha256'")?,
                "plaintext_sha256",
            )?;
            FreebayListingKind::AtomicDigitalDownload {
                price_atomic,
                adaptor_point_t,
                ciphertext_sha256,
                plaintext_sha256,
            }
        }
        "milestone_custom_service" => {
            let total_price_atomic = field_unique_u64(fields, "total_price_atomic")?
                .ok_or("missing 'total_price_atomic'")?;
            let shares_arr = field_unique_array(fields, "tranche_shares_bps")?
                .ok_or("missing 'tranche_shares_bps'")?;
            if shares_arr.is_empty() || shares_arr.len() > MAX_MILESTONE_TRANCHES {
                return Err("tranche_shares_bps count out of bounds".to_string());
            }
            let mut tranche_shares_bps = Vec::with_capacity(shares_arr.len());
            for item in shares_arr {
                let JsonVal::Num(raw) = item else {
                    return Err("tranche_shares_bps item must be integer".to_string());
                };
                if !raw.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("tranche_shares_bps item must be unsigned".to_string());
                }
                let val = raw
                    .parse::<u16>()
                    .map_err(|_| "tranche_shares_bps u16 overflow".to_string())?;
                tranche_shares_bps.push(val);
            }
            let arb_obj =
                field_unique_object(fields, "arbiter")?.ok_or("missing 'arbiter' object")?;
            let arbiter = parse_arbiter_fields(arb_obj)?;
            FreebayListingKind::MilestoneCustomService {
                total_price_atomic,
                tranche_shares_bps,
                arbiter,
            }
        }
        "english_auction" => {
            let starting_bid_atomic = field_unique_u64(fields, "starting_bid_atomic")?
                .ok_or("missing 'starting_bid_atomic'")?;
            let reserve_atomic = field_unique_nullable_u64(fields, "reserve_atomic")?;
            let buy_it_now_atomic = field_unique_nullable_u64(fields, "buy_it_now_atomic")?;
            let min_increment_bps = req_u16_field(fields, "min_increment_bps")?;
            let ends_at_unix =
                field_unique_u64(fields, "ends_at_unix")?.ok_or("missing 'ends_at_unix'")?;
            let anti_snipe_window_secs = req_u32_field(fields, "anti_snipe_window_secs")?;
            let anti_snipe_extend_secs = req_u32_field(fields, "anti_snipe_extend_secs")?;
            let optional_arbiter = match field_unique_object(fields, "optional_arbiter")? {
                Some(obj) => Some(parse_arbiter_fields(obj)?),
                None => None,
            };
            FreebayListingKind::EnglishAuction {
                starting_bid_atomic,
                reserve_atomic,
                buy_it_now_atomic,
                min_increment_bps,
                ends_at_unix,
                anti_snipe_window_secs,
                anti_snipe_extend_secs,
                optional_arbiter,
            }
        }
        other => return Err(format!("unsupported listing_mode '{other}'")),
    };

    let created_at_unix =
        field_unique_u64(fields, "created_at_unix")?.ok_or("missing 'created_at_unix'")?;
    let expires_at_unix =
        field_unique_u64(fields, "expires_at_unix")?.ok_or("missing 'expires_at_unix'")?;
    let property_vault = match field_unique_object(fields, "property_vault")? {
        Some(obj) => Some(parse_property_vault_fields(obj)?),
        None => None,
    };
    let visibility = match field_unique_str(fields, "visibility")? {
        Some(v) => ListingVisibility::parse(v)?,
        None => ListingVisibility::Public,
    };
    let signature = parse_der_sig_hex(
        field_unique_str(fields, "signature")?.ok_or("missing 'signature'")?,
        "signature",
    )?;

    Ok(SignedFreebayListing {
        version,
        listing_id,
        seller_pubkey,
        seller_receive_address,
        network,
        title,
        category,
        condition,
        summary,
        media_sha256s,
        settle_asset,
        property_id,
        accepted_rails,
        ships_from_region,
        private_onion,
        kind: listing_kind,
        created_at_unix,
        expires_at_unix,
        property_vault,
        visibility,
        signature,
    })
}

/// Parse and verify the ECDSA signature of a [`SignedFreebayListing`] JSON object across any
/// [`ListingVisibility`] (`Public`, `TrustedCircle`, or `DirectSubaddressOnly`) for local CLI
/// files, `FBP1` circle unsealing, or `MSCM1` private quote verification.
pub fn parse_signed_listing_json(json: &str) -> Result<SignedFreebayListing, String> {
    if json.len() > MAX_FREEBAY_ARTIFACT_JSON_BYTES {
        return Err(format!(
            "SignedFreebayListing JSON ({} bytes) exceeds MAX_FREEBAY_ARTIFACT_JSON_BYTES ({MAX_FREEBAY_ARTIFACT_JSON_BYTES})",
            json.len()
        ));
    }
    let fields = parse_json_root_object(json)?;
    let listing = parse_signed_listing_fields(&fields)?;
    listing.verify_signature_only()?;
    Ok(listing)
}

fn parse_and_verify_freebay_artifact_fields(
    fields: &[(String, JsonVal)],
) -> Result<FreebayFeedArtifact, String> {
    let kind = field_unique_str(fields, "artifact_kind")?
        .ok_or_else(|| "missing 'artifact_kind'".to_string())?;
    let artifact = match kind {
        "listing" => FreebayFeedArtifact::Listing(parse_signed_listing_fields(fields)?),
        "state_update" => {
            let seq = field_unique_u64(fields, "seq")?.ok_or("missing 'seq'")?;
            let listing_id = parse_hex_32(
                field_unique_str(fields, "listing_id")?.ok_or("missing 'listing_id'")?,
                "listing_id",
            )?;
            let seller_pubkey = parse_pubkey_hex(
                field_unique_str(fields, "seller_pubkey")?.ok_or("missing 'seller_pubkey'")?,
                "seller_pubkey",
            )?;
            let state_str = field_unique_str(fields, "state")?.ok_or("missing 'state'")?;
            let new_state = match state_str {
                "active" => {
                    let qty_u64 = field_unique_nullable_u64(fields, "remaining_qty")?
                        .ok_or("missing 'remaining_qty' for active state")?;
                    let remaining_qty = u32::try_from(qty_u64)
                        .map_err(|_| "'remaining_qty' exceeds u32::MAX".to_string())?;
                    if field_unique_nullable_str(fields, "settlement_txid")?.is_some() {
                        return Err("'settlement_txid' must be null for active state".to_string());
                    }
                    ListingLifecycleState::Active { remaining_qty }
                }
                "sold_out" => {
                    if field_unique_nullable_u64(fields, "remaining_qty")?.is_some() {
                        return Err("'remaining_qty' must be null for sold_out state".to_string());
                    }
                    let settlement_txid = match field_unique_nullable_str(fields, "settlement_txid")?
                    {
                        Some(h) => Some(parse_hex_32(h, "settlement_txid")?),
                        None => None,
                    };
                    ListingLifecycleState::SoldOut { settlement_txid }
                }
                "delisted" => {
                    if field_unique_nullable_u64(fields, "remaining_qty")?.is_some() {
                        return Err("'remaining_qty' must be null for delisted state".to_string());
                    }
                    if field_unique_nullable_str(fields, "settlement_txid")?.is_some() {
                        return Err("'settlement_txid' must be null for delisted state".to_string());
                    }
                    ListingLifecycleState::Delisted
                }
                other => return Err(format!("unsupported listing state '{other}'")),
            };
            let updated_at_unix = field_unique_u64(fields, "updated_at_unix")?
                .ok_or("missing 'updated_at_unix'")?;
            let signature = parse_der_sig_hex(
                field_unique_str(fields, "signature")?.ok_or("missing 'signature'")?,
                "signature",
            )?;
            FreebayFeedArtifact::StateUpdate(SignedListingStateUpdate {
                seq,
                listing_id,
                seller_pubkey,
                new_state,
                updated_at_unix,
                signature,
            })
        }
        "bid" => {
            let listing_id = parse_hex_32(
                field_unique_str(fields, "listing_id")?.ok_or("missing 'listing_id'")?,
                "listing_id",
            )?;
            let seller_pubkey = parse_pubkey_hex(
                field_unique_str(fields, "seller_pubkey")?.ok_or("missing 'seller_pubkey'")?,
                "seller_pubkey",
            )?;
            let bidder_pubkey = parse_pubkey_hex(
                field_unique_str(fields, "bidder_pubkey")?.ok_or("missing 'bidder_pubkey'")?,
                "bidder_pubkey",
            )?;
            let bid_kind = parse_bid_kind_str(
                field_unique_str(fields, "bid_kind")?.ok_or("missing 'bid_kind'")?,
            )?;
            let amount_atomic = field_unique_u64(fields, "amount_atomic")?
                .ok_or("missing 'amount_atomic'")?;
            let proof_of_funds_utxo = match field_unique_object(fields, "proof_of_funds_utxo")? {
                Some(op_fields) => {
                    let txid = parse_hex_32(
                        field_unique_str(op_fields, "txid")?.ok_or("missing utxo 'txid'")?,
                        "proof_of_funds_utxo.txid",
                    )?;
                    let vout = req_u32_field(op_fields, "vout")?;
                    Some(OutPoint { txid, vout })
                }
                None => None,
            };
            let submitted_at_unix = field_unique_u64(fields, "submitted_at_unix")?
                .ok_or("missing 'submitted_at_unix'")?;
            let expires_at_unix = field_unique_u64(fields, "expires_at_unix")?
                .ok_or("missing 'expires_at_unix'")?;
            let signature = parse_der_sig_hex(
                field_unique_str(fields, "signature")?.ok_or("missing 'signature'")?,
                "signature",
            )?;
            FreebayFeedArtifact::Bid(SignedBidOrOffer {
                listing_id,
                seller_pubkey,
                bidder_pubkey,
                bid_kind,
                amount_atomic,
                proof_of_funds_utxo,
                submitted_at_unix,
                expires_at_unix,
                signature,
            })
        }
        "acceptance" => {
            let listing_id = parse_hex_32(
                field_unique_str(fields, "listing_id")?.ok_or("missing 'listing_id'")?,
                "listing_id",
            )?;
            let bid_digest = parse_hex_32(
                field_unique_str(fields, "bid_digest")?.ok_or("missing 'bid_digest'")?,
                "bid_digest",
            )?;
            let bid_kind = parse_bid_kind_str(
                field_unique_str(fields, "bid_kind")?.ok_or("missing 'bid_kind'")?,
            )?;
            let seller_pubkey = parse_pubkey_hex(
                field_unique_str(fields, "seller_pubkey")?.ok_or("missing 'seller_pubkey'")?,
                "seller_pubkey",
            )?;
            let buyer_pubkey = parse_pubkey_hex(
                field_unique_str(fields, "buyer_pubkey")?.ok_or("missing 'buyer_pubkey'")?,
                "buyer_pubkey",
            )?;
            let agreed_amount_atomic = field_unique_u64(fields, "agreed_amount_atomic")?
                .ok_or("missing 'agreed_amount_atomic'")?;
            let settle_asset = field_unique_str(fields, "settle_asset")?
                .ok_or("missing 'settle_asset'")?
                .to_string();
            let property_id = req_u32_field(fields, "property_id")?;
            let escrow_terms = match field_unique_object(fields, "escrow_terms")? {
                Some(obj) => Some(parse_arbiter_fields(obj)?),
                None => None,
            };
            let accepted_at_unix = field_unique_u64(fields, "accepted_at_unix")?
                .ok_or("missing 'accepted_at_unix'")?;
            let checkout_expires_at_unix = field_unique_u64(fields, "checkout_expires_at_unix")?
                .ok_or("missing 'checkout_expires_at_unix'")?;
            let signature = parse_der_sig_hex(
                field_unique_str(fields, "signature")?.ok_or("missing 'signature'")?,
                "signature",
            )?;
            FreebayFeedArtifact::Acceptance(SignedOfferAcceptance {
                listing_id,
                bid_digest,
                bid_kind,
                seller_pubkey,
                buyer_pubkey,
                agreed_amount_atomic,
                settle_asset,
                property_id,
                escrow_terms,
                accepted_at_unix,
                checkout_expires_at_unix,
                signature,
            })
        }
        "dcan_provenance" => {
            let anchor_65_hex = field_unique_str(fields, "anchor_65_hex")?
                .ok_or("missing 'anchor_65_hex'")?
                .to_string();
            let entry_index = req_usize_field(fields, "entry_index")?;
            let entry_count = req_usize_field(fields, "entry_count")?;
            let sib_arr = field_unique_array(fields, "sibling_hashes")?
                .ok_or("missing 'sibling_hashes'")?;
            if sib_arr.len() > MAX_DCAN_MERKLE_SIBLINGS {
                return Err("sibling_hashes exceeds MAX_DCAN_MERKLE_SIBLINGS".to_string());
            }
            let mut sibling_hashes = Vec::with_capacity(sib_arr.len());
            for item in sib_arr {
                let JsonVal::Str(s) = item else {
                    return Err("sibling_hashes item must be hex string".to_string());
                };
                sibling_hashes.push(s.clone());
            }

            let cf =
                field_unique_object(fields, "claim")?.ok_or("missing 'claim' object in proof")?;
            let seq = field_unique_u64(cf, "seq")?.ok_or("missing claim 'seq'")?;
            let prev_chain_hash_hex = field_unique_str(cf, "prev_chain_hash_hex")?
                .ok_or("missing claim 'prev_chain_hash_hex'")?
                .to_string();
            let asset_vault_id = field_unique_str(cf, "asset_vault_id")?
                .ok_or("missing claim 'asset_vault_id'")?
                .to_string();
            let listing_id = parse_hex_32(
                field_unique_str(cf, "listing_id")?.ok_or("missing claim 'listing_id'")?,
                "claim.listing_id",
            )?;
            let seller_pubkey = parse_pubkey_hex(
                field_unique_str(cf, "seller_pubkey")?.ok_or("missing claim 'seller_pubkey'")?,
                "claim.seller_pubkey",
            )?;
            let issuer_pubkey = parse_pubkey_hex(
                field_unique_str(cf, "issuer_pubkey")?.ok_or("missing claim 'issuer_pubkey'")?,
                "claim.issuer_pubkey",
            )?;
            let event_kind = FreebayProvenanceEventKind::parse(
                field_unique_str(cf, "event_kind")?.ok_or("missing claim 'event_kind'")?,
            )?;
            let summary = field_unique_str(cf, "summary")?
                .ok_or("missing claim 'summary'")?
                .to_string();
            let evidence_sha256 = parse_hex_32(
                field_unique_str(cf, "evidence_sha256")?
                    .ok_or("missing claim 'evidence_sha256'")?,
                "claim.evidence_sha256",
            )?;
            let active_legal_hold = field_unique_bool(cf, "active_legal_hold")?
                .ok_or("missing claim 'active_legal_hold'")?;
            let recorded_at_unix = field_unique_u64(cf, "recorded_at_unix")?
                .ok_or("missing claim 'recorded_at_unix'")?;
            let issuer_sig = parse_der_sig_hex(
                field_unique_str(cf, "issuer_sig")?.ok_or("missing claim 'issuer_sig'")?,
                "claim.issuer_sig",
            )?;

            FreebayFeedArtifact::DcanProvenance(FreebayDcanProvenanceProof {
                anchor_65_hex,
                entry_index,
                entry_count,
                sibling_hashes,
                claim: FreebayDcanProvenanceClaim {
                    seq,
                    prev_chain_hash_hex,
                    asset_vault_id,
                    listing_id,
                    seller_pubkey,
                    issuer_pubkey,
                    event_kind,
                    summary,
                    evidence_sha256,
                    active_legal_hold,
                    recorded_at_unix,
                    issuer_sig,
                },
            })
        }
        "sealed_listing" => {
            FreebayFeedArtifact::SealedListing(SealedFreebayListing::from_json_fields(fields)?)
        }
        "stealth_envelope" => parse_stealth_envelope_artifact_fields(fields)?,
        other => return Err(format!("unsupported Freebay artifact_kind '{other}'")),
    };

    // Fail-closed cryptographic signature / DCAN proof / FBP1 / MSCM1 verification on every decoded artifact!
    artifact.verify()?;
    Ok(artifact)
}

fn parse_stealth_envelope_artifact_fields(
    fields: &[(String, JsonVal)],
) -> Result<FreebayFeedArtifact, String> {
    if let Some(kind) = field_unique_str(fields, "artifact_kind")? {
        if kind != "stealth_envelope" {
            return Err(format!(
                "expected artifact_kind 'stealth_envelope', got '{kind}'"
            ));
        }
    }
    let envelope_id_hex = field_unique_str(fields, "envelope_id_hex")?
        .ok_or("missing 'envelope_id_hex'")?
        .to_string();
    let created_at_unix =
        field_unique_u64(fields, "created_at_unix")?.ok_or("missing 'created_at_unix'")?;
    let expires_at_unix =
        field_unique_u64(fields, "expires_at_unix")?.ok_or("missing 'expires_at_unix'")?;
    let env_hex = field_unique_str(fields, "envelope_hex")?.ok_or("missing 'envelope_hex'")?;
    if env_hex.is_empty()
        || env_hex.len() % 2 != 0
        || !env_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(
            "'envelope_hex' must be non-empty even-length canonical lowercase hex".to_string(),
        );
    }
    let envelope_bytes =
        hex::decode(env_hex).map_err(|e| format!("decode 'envelope_hex': {e}"))?;
    validate_mscm1_stealth_envelope(
        &envelope_id_hex,
        created_at_unix,
        expires_at_unix,
        &envelope_bytes,
        None,
    )?;
    Ok(FreebayFeedArtifact::StealthCommEnvelope {
        envelope_id_hex,
        created_at_unix,
        expires_at_unix,
        envelope_bytes,
    })
}

// ---------------------------------------------------------------------------
// Zero-Search-Leakage Tor-Aware Freebay Mirror Server & Client
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MirrorEntryRetention {
    Signed { signer: [u8; 33] },
    SealedListing {
        created_at_unix: u64,
        expires_at_unix: u64,
    },
    StealthEnvelope {
        created_at_unix: u64,
        expires_at_unix: u64,
    },
}

impl MirrorEntryRetention {
    fn from_artifact(artifact: &FreebayFeedArtifact) -> Self {
        match artifact {
            FreebayFeedArtifact::SealedListing(s) => Self::SealedListing {
                created_at_unix: s.created_at_unix,
                expires_at_unix: s.expires_at_unix,
            },
            FreebayFeedArtifact::StealthCommEnvelope {
                created_at_unix,
                expires_at_unix,
                ..
            } => Self::StealthEnvelope {
                created_at_unix: *created_at_unix,
                expires_at_unix: *expires_at_unix,
            },
            other => Self::Signed {
                signer: other.signer_pubkey().expect("signed artifact has signer"),
            },
        }
    }

    fn is_expired_at(self, now_unix: u64) -> bool {
        match self {
            Self::Signed { .. } => false,
            Self::SealedListing {
                expires_at_unix, ..
            }
            | Self::StealthEnvelope {
                expires_at_unix, ..
            } => now_unix >= expires_at_unix,
        }
    }
}

#[derive(Debug, Clone)]
struct MirrorStoredEntry {
    seq: u64,
    canonical: String,
    digest: [u8; 32],
    retention: MirrorEntryRetention,
}

#[derive(Debug, Clone, Default)]
struct FreebayMirrorState {
    entries: Vec<MirrorStoredEntry>,
    next_seq: u64,
    total_payload_bytes: usize,
}

impl FreebayMirrorState {
    fn signed_item_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| matches!(e.retention, MirrorEntryRetention::Signed { .. }))
            .count()
    }

    fn sealed_listing_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| matches!(e.retention, MirrorEntryRetention::SealedListing { .. }))
            .count()
    }

    fn stealth_envelope_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| matches!(e.retention, MirrorEntryRetention::StealthEnvelope { .. }))
            .count()
    }

    fn from_entries_recomputed(
        entries: Vec<MirrorStoredEntry>,
        next_seq: u64,
    ) -> Result<Self, (u16, String)> {
        let mut total_payload_bytes = 0usize;
        let mut prev_seq: Option<u64> = None;
        for (idx, e) in entries.iter().enumerate() {
            if let Some(p) = prev_seq {
                if e.seq <= p {
                    return Err((
                        500,
                        "mirror entries must maintain strictly ascending monotonic seq".to_string(),
                    ));
                }
            }
            if e.seq >= next_seq {
                return Err((
                    500,
                    "mirror entry seq must be strictly less than next_seq".to_string(),
                ));
            }
            prev_seq = Some(e.seq);
            let added = e.canonical.len() + usize::from(idx > 0);
            total_payload_bytes = total_payload_bytes.saturating_add(added);
        }
        let mut signed_payload_bytes = 0usize;
        let mut anon_payload_bytes = 0usize;
        for e in &entries {
            match e.retention {
                MirrorEntryRetention::Signed { .. } => {
                    signed_payload_bytes = signed_payload_bytes.saturating_add(e.canonical.len());
                }
                MirrorEntryRetention::SealedListing { .. }
                | MirrorEntryRetention::StealthEnvelope { .. } => {
                    anon_payload_bytes = anon_payload_bytes.saturating_add(e.canonical.len());
                }
            }
        }
        if signed_payload_bytes > MAX_SIGNED_FEED_PAYLOAD_BYTES
            || anon_payload_bytes > MAX_ANON_FEED_PAYLOAD_BYTES
            || total_payload_bytes > MAX_FREEBAY_FEED_PAYLOAD_BYTES
        {
            return Err((429, "freebay mirror feed byte capacity reached".to_string()));
        }
        Ok(Self {
            entries,
            next_seq,
            total_payload_bytes,
        })
    }

    fn prepare_mutation(
        &self,
        artifact: &FreebayFeedArtifact,
        prune_now_unix: Option<u64>,
    ) -> Result<(Self, u64), (u16, String)> {
        let canonical = artifact.to_json();
        if canonical.len() > MAX_FREEBAY_ARTIFACT_JSON_BYTES {
            return Err((
                413,
                format!(
                    "canonical artifact JSON exceeds {} byte cap",
                    MAX_FREEBAY_ARTIFACT_JSON_BYTES
                ),
            ));
        }
        let digest = sha256(canonical.as_bytes());
        let retention = MirrorEntryRetention::from_artifact(artifact);

        let mut kept: Vec<MirrorStoredEntry> = match prune_now_unix {
            Some(now) => self
                .entries
                .iter()
                .filter(|e| !e.retention.is_expired_at(now))
                .cloned()
                .collect(),
            None => self.entries.clone(),
        };

        if kept.iter().any(|e| e.digest == digest) {
            return Err((409, "duplicate artifact".to_string()));
        }

        match retention {
            MirrorEntryRetention::Signed { signer } => {
                let signer_cnt = kept
                    .iter()
                    .filter(|e| e.retention == MirrorEntryRetention::Signed { signer })
                    .count();
                if signer_cnt >= MAX_FREEBAY_ITEMS_PER_SIGNER {
                    return Err((
                        429,
                        format!(
                            "per-signer mirror quota ({MAX_FREEBAY_ITEMS_PER_SIGNER}) reached"
                        ),
                    ));
                }
                let signed_total = kept
                    .iter()
                    .filter(|e| matches!(e.retention, MirrorEntryRetention::Signed { .. }))
                    .count();
                if signed_total >= MAX_FREEBAY_FEED_ITEMS {
                    return Err((429, "freebay mirror feed capacity reached".to_string()));
                }
            }
            MirrorEntryRetention::SealedListing { .. } => {
                loop {
                    let sealed_cnt = kept
                        .iter()
                        .filter(|e| {
                            matches!(e.retention, MirrorEntryRetention::SealedListing { .. })
                        })
                        .count();
                    if sealed_cnt < MAX_MIRROR_SEALED_LISTINGS {
                        break;
                    }
                    // Deterministic earliest-expiry FIFO eviction within isolated SealedListing pool
                    if let Some(victim_idx) = kept
                        .iter()
                        .enumerate()
                        .filter_map(|(idx, e)| match e.retention {
                            MirrorEntryRetention::SealedListing {
                                created_at_unix,
                                expires_at_unix,
                            } => Some(((expires_at_unix, created_at_unix, e.seq), idx)),
                            _ => None,
                        })
                        .min_by_key(|(k, _)| *k)
                        .map(|(_, idx)| idx)
                    {
                        kept.remove(victim_idx);
                    } else {
                        break;
                    }
                }
            }
            MirrorEntryRetention::StealthEnvelope { .. } => {
                loop {
                    let stealth_cnt = kept
                        .iter()
                        .filter(|e| {
                            matches!(e.retention, MirrorEntryRetention::StealthEnvelope { .. })
                        })
                        .count();
                    if stealth_cnt < MAX_MIRROR_STEALTH_ENVELOPES {
                        break;
                    }
                    // Deterministic earliest-expiry FIFO eviction within isolated StealthEnvelope pool
                    if let Some(victim_idx) = kept
                        .iter()
                        .enumerate()
                        .filter_map(|(idx, e)| match e.retention {
                            MirrorEntryRetention::StealthEnvelope {
                                created_at_unix,
                                expires_at_unix,
                            } => Some(((expires_at_unix, created_at_unix, e.seq), idx)),
                            _ => None,
                        })
                        .min_by_key(|(k, _)| *k)
                        .map(|(_, idx)| idx)
                    {
                        kept.remove(victim_idx);
                    } else {
                        break;
                    }
                }
            }
        }

        let assigned_seq = self.next_seq;
        let next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or_else(|| (500, "mirror monotonic sequence counter overflow".to_string()))?;

        kept.push(MirrorStoredEntry {
            seq: assigned_seq,
            canonical,
            digest,
            retention,
        });
        let next_state = Self::from_entries_recomputed(kept, next_seq)?;
        Ok((next_state, assigned_seq))
    }

    fn snapshot_json(&self) -> String {
        let mut out =
            String::with_capacity(128 + self.total_payload_bytes + self.entries.len() * 12);
        out.push_str("{\"schema\":\"mastercoin-freebay-mirror-v1\",\"next_seq\":");
        out.push_str(&self.next_seq.to_string());
        out.push_str(",\"seqs\":[");
        for (i, entry) in self.entries.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&entry.seq.to_string());
        }
        out.push_str("],\"artifacts\":[");
        for (i, entry) in self.entries.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&entry.canonical);
        }
        out.push_str("]}");
        out
    }

    fn push_verified_at(
        &mut self,
        artifact: &FreebayFeedArtifact,
        prune_now_unix: Option<u64>,
    ) -> Result<(u64, u64), (u16, String)> {
        let (next_state, assigned_seq) = self.prepare_mutation(artifact, prune_now_unix)?;
        let total = next_state.next_seq;
        *self = next_state;
        Ok((assigned_seq, total))
    }

    fn load_from_file(f: File) -> Result<Self, String> {
        let mut raw = Vec::new();
        f.take((MAX_FREEBAY_FEED_FILE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| format!("read freebay mirror feed: {e}"))?;
        if raw.len() > MAX_FREEBAY_FEED_FILE_BYTES {
            return Err(format!(
                "freebay mirror feed exceeds {MAX_FREEBAY_FEED_FILE_BYTES} byte cap"
            ));
        }
        let text = String::from_utf8(raw)
            .map_err(|_| "freebay mirror feed is not valid UTF-8".to_string())?;
        let root = parse_json_root_object(&text)?;
        let schema =
            field_unique_str(&root, "schema")?.ok_or("missing freebay mirror feed schema")?;
        if schema != "mastercoin-freebay-mirror-v1" {
            return Err("unsupported freebay mirror feed schema".to_string());
        }
        let arr = field_unique_array(&root, "artifacts")?
            .ok_or_else(|| "missing 'artifacts' array in freebay mirror feed".to_string())?;
        let seqs_opt = field_unique_array(&root, "seqs")?;
        let next_seq_opt = field_unique_u64(&root, "next_seq")?;

        let explicit_seqs: Option<Vec<u64>> = match seqs_opt {
            Some(s_arr) => {
                if s_arr.len() != arr.len() {
                    return Err("freebay mirror feed 'seqs' length does not match 'artifacts'".to_string());
                }
                let mut v = Vec::with_capacity(s_arr.len());
                let mut prev: Option<u64> = None;
                for item in s_arr {
                    let JsonVal::Num(raw_num) = item else {
                        return Err("freebay mirror feed 'seqs' item must be integer".to_string());
                    };
                    let seq = parse_strict_u64(raw_num)
                        .map_err(|_| "invalid u64 in freebay mirror feed 'seqs'".to_string())?;
                    if let Some(p) = prev {
                        if seq <= p {
                            return Err("freebay mirror feed 'seqs' must be strictly ascending".to_string());
                        }
                    }
                    prev = Some(seq);
                    v.push(seq);
                }
                Some(v)
            }
            None => None,
        };

        let mut state = FreebayMirrorState::default();
        for (idx, item) in arr.iter().enumerate() {
            let JsonVal::Object(fields) = item else {
                return Err("freebay mirror feed entry is not a JSON object".to_string());
            };
            let artifact = parse_and_verify_freebay_artifact_fields(fields)?;
            let target_seq = match &explicit_seqs {
                Some(v) => v[idx],
                None => idx as u64,
            };
            if target_seq < state.next_seq {
                return Err("freebay mirror feed seq regression on reload".to_string());
            }
            state.next_seq = target_seq;
            state
                .push_verified_at(&artifact, None)
                .map_err(|(_, msg)| format!("load freebay mirror feed entry rejected: {msg}"))?;
        }
        if let Some(persisted_next_seq) = next_seq_opt {
            if persisted_next_seq < state.next_seq {
                return Err(
                    "freebay mirror feed 'next_seq' is smaller than highest loaded entry seq + 1"
                        .to_string(),
                );
            }
            state.next_seq = persisted_next_seq;
        }
        Ok(state)
    }
}

fn save_freebay_feed_atomic(path: &Path, json: &str) -> Result<(), String> {
    if json.len() > MAX_FREEBAY_FEED_FILE_BYTES {
        return Err(format!(
            "freebay mirror snapshot ({} bytes) exceeds {MAX_FREEBAY_FEED_FILE_BYTES} byte cap",
            json.len()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create mirror dir: {e}"))?;
        }
    }
    let mut rnd = [0u8; 8];
    fill_os_random(&mut rnd)?;
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("freebay-mirror.json"),
        std::process::id(),
        hex::encode(&rnd),
    );
    let tmp_path = path.with_file_name(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("create temp freebay mirror file: {e}"))?;
    if let Err(e) = f.write_all(json.as_bytes()).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write temp freebay mirror file: {e}"));
    }
    drop(f);
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename freebay mirror file: {e}")
    })
}

/// Loopback-bound Zero-Search-Leakage Freebay P2P Mirror HTTP server.
pub struct FreebayMirrorServer {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FreebayMirrorServer {
    /// Start an in-memory Freebay mirror bound strictly to a loopback `SocketAddr`.
    pub fn bind_in_memory(bind_addr: SocketAddr) -> Result<Self, String> {
        Self::bind(bind_addr, None)
    }

    /// Start a Freebay mirror bound strictly to loopback (`127.0.0.1` / `::1`), optionally
    /// loading and atomically persisting its append-only verified feed at `persist_path`.
    pub fn bind(bind_addr: SocketAddr, persist_path: Option<PathBuf>) -> Result<Self, String> {
        Self::bind_with_clock(bind_addr, persist_path, Arc::new(unix_now_secs))
    }

    /// Start a loopback Freebay mirror with a caller-supplied wall-clock source (for deterministic
    /// TTL expiry / clock-skew testing).
    pub fn bind_with_clock(
        bind_addr: SocketAddr,
        persist_path: Option<PathBuf>,
        clock_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Result<Self, String> {
        if !bind_addr.ip().is_loopback() {
            return Err(format!(
                "refusing non-loopback Freebay mirror bind '{bind_addr}'; bind to 127.0.0.1 or ::1 (expose via Tor HiddenServicePort)"
            ));
        }

        let initial_state = match persist_path.as_ref() {
            Some(p) => match File::open(p) {
                Ok(f) => FreebayMirrorState::load_from_file(f)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => FreebayMirrorState::default(),
                Err(e) => return Err(format!("open freebay mirror feed '{}': {e}", p.display())),
            },
            None => FreebayMirrorState::default(),
        };

        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| format!("bind freebay mirror {bind_addr}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("freebay mirror local_addr: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("freebay mirror set_nonblocking: {e}"))?;

        let state = Arc::new(Mutex::new(initial_state));
        let persist_lock = Arc::new(Mutex::new(()));
        let persist_path = persist_path.map(Arc::new);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let _ = stream.set_nonblocking(false);
                        let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                        if prev >= MAX_FREEBAY_CONCURRENT_CONNS {
                            active_conns.fetch_sub(1, Ordering::AcqRel);
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                            let mut s = stream;
                            let _ = write_http_json(
                                &mut s,
                                503,
                                "Service Unavailable",
                                "{\"ok\":false,\"error\":\"mirror busy\"}",
                            );
                            continue;
                        }
                        let st = Arc::clone(&state);
                        let pl = Arc::clone(&persist_lock);
                        let pp = persist_path.clone();
                        let ac = Arc::clone(&active_conns);
                        let clk = Arc::clone(&clock_fn);
                        let _ = thread::spawn(move || {
                            let _guard = ConnGuard(ac);
                            handle_freebay_mirror_conn(
                                stream,
                                &st,
                                &pl,
                                pp.as_deref().map(PathBuf::as_path),
                                clk(),
                            );
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => {
                        if stop_bg.load(Ordering::Relaxed) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Block until stopped (used by `mastercoin-freebay mirror-serve`).
    pub fn wait(mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    /// Gracefully stop the accept loop and join the listener thread.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for FreebayMirrorServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct HttpRequest {
    method: String,
    target: String,
    body: Vec<u8>,
}

fn find_crlfcrlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_strict_usize(s: &str) -> Result<usize, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid unsigned integer".to_string());
    }
    s.parse::<usize>()
        .map_err(|_| "unsigned integer overflow".to_string())
}

fn parse_strict_u64(s: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid unsigned integer".to_string());
    }
    s.parse::<u64>()
        .map_err(|_| "unsigned integer overflow".to_string())
}

fn remaining_until(deadline: Instant) -> Result<Duration, (u16, String)> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| (408, "request deadline exceeded".to_string()))
}

fn read_http_request(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<HttpRequest, (u16, String)> {
    let max_header_buf = MAX_FREEBAY_HTTP_HEADER_BYTES + 4;
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_crlfcrlf(&buf) {
            if pos > MAX_FREEBAY_HTTP_HEADER_BYTES {
                return Err((431, "HTTP headers exceed cap".to_string()));
            }
            break pos;
        }
        if buf.len() >= max_header_buf {
            return Err((431, "HTTP headers exceed cap".to_string()));
        }
        let rem = remaining_until(deadline)?;
        let _ = stream.set_read_timeout(Some(rem));
        let max_read = (max_header_buf - buf.len()).min(tmp.len());
        let n = stream
            .read(&mut tmp[..max_read])
            .map_err(|e| (400, format!("read request: {e}")))?;
        if n == 0 {
            return Err((400, "unexpected EOF reading HTTP headers".to_string()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| (400, "non-UTF-8 HTTP headers".to_string()))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| (400, "empty HTTP request".to_string()))?;
    let mut parts = req_line.split(' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (400, "missing HTTP method".to_string()))?
        .to_string();
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (400, "missing HTTP target".to_string()))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP version".to_string()))?;
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err((400, "invalid HTTP request line".to_string()));
    }

    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, val) = line
            .split_once(':')
            .ok_or_else(|| (400, "malformed HTTP header".to_string()))?;
        let lname = name.trim().to_ascii_lowercase();
        let vtrim = val.trim();
        if lname == "transfer-encoding" {
            return Err((400, "Transfer-Encoding is not supported".to_string()));
        }
        if lname == "content-length" {
            if content_length.is_some() {
                return Err((400, "duplicate Content-Length header".to_string()));
            }
            let len = parse_strict_usize(vtrim)
                .map_err(|_| (400, "invalid Content-Length".to_string()))?;
            if len > MAX_FREEBAY_REQUEST_BODY_BYTES {
                return Err((
                    413,
                    format!(
                        "request body exceeds {MAX_FREEBAY_REQUEST_BODY_BYTES} byte cap"
                    ),
                ));
            }
            content_length = Some(len);
        }
    }

    let want_len = content_length.unwrap_or(0);
    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(want_len);
    if buf.len() > body_start {
        let extra = &buf[body_start..];
        let copy_n = extra.len().min(want_len);
        body.extend_from_slice(&extra[..copy_n]);
    }
    let mut chunk = [0u8; 4096];
    while body.len() < want_len {
        let rem = remaining_until(deadline)?;
        let _ = stream.set_read_timeout(Some(rem));
        let need = (want_len - body.len()).min(chunk.len());
        let n = stream
            .read(&mut chunk[..need])
            .map_err(|e| (400, format!("read request body: {e}")))?;
        if n == 0 {
            return Err((400, "truncated HTTP request body".to_string()));
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(HttpRequest {
        method,
        target,
        body,
    })
}

fn write_http_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> Result<(), String> {
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    );
    stream
        .write_all(resp.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write response: {e}"))?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn parse_freebay_feed_query(query: Option<&str>) -> Result<(u64, usize), String> {
    let mut since: Option<u64> = None;
    let mut limit: Option<usize> = None;
    if let Some(q) = query {
        if !q.is_empty() {
            for pair in q.split('&') {
                let (k, v) = pair
                    .split_once('=')
                    .ok_or_else(|| "malformed query parameter".to_string())?;
                match k {
                    "since" | "cursor" => {
                        if since.is_some() {
                            return Err("duplicate 'since'/'cursor' parameter".to_string());
                        }
                        since = Some(
                            parse_strict_u64(v)
                                .map_err(|_| format!("invalid '{k}' parameter"))?,
                        );
                    }
                    "limit" => {
                        if limit.is_some() {
                            return Err("duplicate 'limit' parameter".to_string());
                        }
                        let parsed = parse_strict_usize(v)
                            .map_err(|_| "invalid 'limit' parameter".to_string())?;
                        if parsed == 0 || parsed > MAX_FREEBAY_FEED_LIMIT {
                            return Err(format!(
                                "'limit' must be in 1..={MAX_FREEBAY_FEED_LIMIT}"
                            ));
                        }
                        limit = Some(parsed);
                    }
                    // Privacy invariant: reject any search keyword / target pubkey query param!
                    _ => {
                        return Err(
                            "unsupported query parameter (mirror accepts only since/cursor & limit)"
                                .to_string(),
                        )
                    }
                }
            }
        }
    }
    Ok((since.unwrap_or(0), limit.unwrap_or(DEFAULT_FREEBAY_FEED_LIMIT)))
}

fn commit_verified_mirror_artifact(
    verified: &FreebayFeedArtifact,
    prune_now_unix: Option<u64>,
    state: &Mutex<FreebayMirrorState>,
    persist_lock: &Mutex<()>,
    persist_path: Option<&Path>,
) -> Result<(u64, u64), (u16, String)> {
    if let Some(path) = persist_path {
        match persist_lock.lock() {
            Err(_) => Err((500, "mirror persist lock poisoned".to_string())),
            Ok(_io_guard) => {
                // Prepare & serialize candidate snapshot BEFORE mutating visible `state` so
                // concurrent `GET /freebay/feed` readers NEVER observe an unpersisted dirty entry.
                let prepared = match state.lock() {
                    Ok(guard) => guard
                        .prepare_mutation(verified, prune_now_unix)
                        .map(|(next_state, assigned_seq)| {
                            let snap = next_state.snapshot_json();
                            (next_state, assigned_seq, snap)
                        }),
                    Err(_) => Err((500, "mirror state lock poisoned".to_string())),
                };
                match prepared {
                    Ok((next_state, assigned_seq, snap)) => {
                        if let Err(e) = save_freebay_feed_atomic(path, &snap) {
                            Err((500, format!("persist freebay mirror feed failed: {e}")))
                        } else {
                            match state.lock() {
                                Ok(mut guard) => {
                                    let total = next_state.next_seq;
                                    *guard = next_state;
                                    Ok((assigned_seq, total))
                                }
                                Err(_) => Err((500, "mirror state lock poisoned".to_string())),
                            }
                        }
                    }
                    Err(err) => Err(err),
                }
            }
        }
    } else {
        match state.lock() {
            Ok(mut guard) => guard.push_verified_at(verified, prune_now_unix),
            Err(_) => Err((500, "mirror state lock poisoned".to_string())),
        }
    }
}

fn handle_freebay_mirror_conn(
    mut stream: TcpStream,
    state: &Mutex<FreebayMirrorState>,
    persist_lock: &Mutex<()>,
    persist_path: Option<&Path>,
    server_now: u64,
) {
    let deadline = Instant::now() + SERVER_IO_TIMEOUT;
    let _ = stream.set_read_timeout(Some(SERVER_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SERVER_IO_TIMEOUT));

    let req = match read_http_request(&mut stream, deadline) {
        Ok(r) => r,
        Err((code, msg)) => {
            let body = format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&msg));
            let _ = write_http_json(&mut stream, code, status_reason(code), &body);
            return;
        }
    };

    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.target.as_str(), None),
    };

    let (status, resp_body) = match (req.method.as_str(), path) {
        ("GET", "/freebay/health") => {
            if query.is_some() {
                (
                    400,
                    "{\"ok\":false,\"error\":\"unexpected query parameters\"}".to_string(),
                )
            } else {
                match state.lock() {
                    Ok(guard) => {
                        let feed_len = guard.entries.len();
                        let signed_cnt = guard.signed_item_count();
                        let sealed_cnt = guard.sealed_listing_count();
                        let stealth_cnt = guard.stealth_envelope_count();
                        let next_seq = guard.next_seq;
                        drop(guard);
                        (
                            200,
                            format!(
                                "{{\"ok\":true,\"feed_len\":{},\"next_seq\":{},\"signed_items\":{},\"max_feed_items\":{},\"sealed_listings\":{},\"max_sealed_listings\":{},\"stealth_envelopes\":{},\"max_stealth_envelopes\":{}}}",
                                feed_len,
                                next_seq,
                                signed_cnt,
                                MAX_FREEBAY_FEED_ITEMS,
                                sealed_cnt,
                                MAX_MIRROR_SEALED_LISTINGS,
                                stealth_cnt,
                                MAX_MIRROR_STEALTH_ENVELOPES,
                            ),
                        )
                    }
                    Err(_) => (
                        500,
                        "{\"ok\":false,\"error\":\"mirror state lock poisoned\"}".to_string(),
                    ),
                }
            }
        }
        ("GET", "/freebay/feed") => match parse_freebay_feed_query(query) {
            Err(e) => (
                400,
                format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e)),
            ),
            Ok((since, limit)) => match state.lock() {
                Ok(guard) => {
                    if since > guard.next_seq {
                        let total = guard.next_seq;
                        drop(guard);
                        (
                            400,
                            format!(
                                "{{\"ok\":false,\"error\":\"cursor/since ({since}) out of range (> next_seq {total})\"}}"
                            ),
                        )
                    } else {
                        let total = guard.next_seq;
                        let start_idx = guard.entries.partition_point(|e| e.seq < since);
                        let end_idx = start_idx.saturating_add(limit).min(guard.entries.len());
                        let page = &guard.entries[start_idx..end_idx];
                        let next_since = if start_idx + page.len() >= guard.entries.len() {
                            guard.next_seq
                        } else {
                            page.last()
                                .expect("non-empty page when more entries remain")
                                .seq
                                .saturating_add(1)
                        };
                        let seqs_str: Vec<String> =
                            page.iter().map(|e| e.seq.to_string()).collect();
                        let slice: Vec<&str> =
                            page.iter().map(|e| e.canonical.as_str()).collect();
                        let joined_seqs = seqs_str.join(",");
                        let joined = slice.join(",");
                        drop(guard);
                        (
                            200,
                            format!(
                                "{{\"ok\":true,\"since\":{},\"next_since\":{},\"cursor\":{},\"next_cursor\":{},\"total\":{},\"seqs\":[{}],\"artifacts\":[{}]}}",
                                since, next_since, since, next_since, total, joined_seqs, joined
                            ),
                        )
                    }
                }
                Err(_) => (
                    500,
                    "{\"ok\":false,\"error\":\"mirror state lock poisoned\"}".to_string(),
                ),
            },
        },
        ("POST", "/freebay/submit" | "/freebay/sealed-listing" | "/freebay/stealth-envelope") => {
            if query.is_some() {
                (
                    400,
                    "{\"ok\":false,\"error\":\"unexpected query parameters\"}".to_string(),
                )
            } else {
                let body_str = match std::str::from_utf8(&req.body) {
                    Ok(s) => s,
                    Err(_) => {
                        let _ = write_http_json(
                            &mut stream,
                            400,
                            "Bad Request",
                            "{\"ok\":false,\"error\":\"request body must be UTF-8\"}",
                        );
                        return;
                    }
                };
                if body_str.len() > MAX_FREEBAY_ARTIFACT_JSON_BYTES {
                    let body = format!(
                        "{{\"ok\":false,\"error\":\"artifact JSON exceeds {} byte cap\"}}",
                        MAX_FREEBAY_ARTIFACT_JSON_BYTES
                    );
                    let _ = write_http_json(&mut stream, 413, "Payload Too Large", &body);
                    return;
                }

                let parse_res: Result<(FreebayFeedArtifact, Option<u64>), String> = match path {
                    "/freebay/submit" => {
                        FreebayFeedArtifact::from_verified_json(body_str).and_then(|art| {
                            match &art {
                                FreebayFeedArtifact::Listing(l)
                                    if l.visibility != ListingVisibility::Public =>
                                {
                                    Err(format!(
                                        "non-public listing visibility '{}' cannot be submitted in cleartext to /freebay/submit (use /freebay/sealed-listing or /freebay/stealth-envelope)",
                                        l.visibility.as_str()
                                    ))
                                }
                                FreebayFeedArtifact::SealedListing(_) => {
                                    Err("submit SealedListing via POST /freebay/sealed-listing".to_string())
                                }
                                FreebayFeedArtifact::StealthCommEnvelope { .. } => {
                                    Err("submit StealthCommEnvelope via POST /freebay/stealth-envelope".to_string())
                                }
                                _ => Ok((art, Some(server_now))),
                            }
                        })
                    }
                    "/freebay/sealed-listing" => parse_json_root_object(body_str)
                        .and_then(|fields| SealedFreebayListing::from_json_fields(&fields))
                        .and_then(|sealed| {
                            sealed.validate_at(server_now)?;
                            Ok((FreebayFeedArtifact::SealedListing(sealed), Some(server_now)))
                        }),
                    "/freebay/stealth-envelope" => parse_json_root_object(body_str)
                        .and_then(|fields| parse_stealth_envelope_artifact_fields(&fields))
                        .and_then(|art| {
                            art.verify_at(server_now)?;
                            Ok((art, Some(server_now)))
                        }),
                    _ => unreachable!(),
                };

                let (verified, prune_now) = match parse_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        let body = format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e));
                        let _ = write_http_json(&mut stream, 400, "Bad Request", &body);
                        return;
                    }
                };

                match commit_verified_mirror_artifact(
                    &verified,
                    prune_now,
                    state,
                    persist_lock,
                    persist_path,
                ) {
                    Ok((seq, total)) => (
                        200,
                        format!("{{\"ok\":true,\"seq\":{},\"total\":{}}}", seq, total),
                    ),
                    Err((code, msg)) => (
                        code,
                        format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&msg)),
                    ),
                }
            }
        }
        (
            _,
            "/freebay/health"
            | "/freebay/feed"
            | "/freebay/submit"
            | "/freebay/sealed-listing"
            | "/freebay/stealth-envelope",
        ) => (
            405,
            "{\"ok\":false,\"error\":\"method not allowed\"}".to_string(),
        ),
        _ => (404, "{\"ok\":false,\"error\":\"not found\"}".to_string()),
    };

    let _ = write_http_json(&mut stream, status, status_reason(status), &resp_body);
}

// ---------------------------------------------------------------------------
// Tor-Aware Freebay Mirror Client & Directory Sync
// ---------------------------------------------------------------------------

/// Single verified page fetched from `GET /freebay/feed`.
#[derive(Debug, Clone)]
pub struct FreebayFeedPage {
    pub since: u64,
    pub next_since: u64,
    pub total: u64,
    pub verified_artifacts: Vec<FreebayFeedArtifact>,
    pub rejected_count: usize,
    pub errors: Vec<String>,
}

/// Summary report returned by [`sync_mirror_into_directory`] and
/// [`sync_mirror_into_directory_with_privacy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreebaySyncReport {
    pub fetched: usize,
    pub listings_accepted: usize,
    pub state_updates_applied: usize,
    pub provenance_accepted: usize,
    pub bids_observed: usize,
    pub acceptances_observed: usize,
    pub sealed_listings_observed: usize,
    pub sealed_listings_unsealed: usize,
    pub stealth_envelopes_observed: usize,
    pub legal_holds_active: usize,
    pub rejected: usize,
    pub next_since: u64,
    pub total: u64,
    pub errors: Vec<String>,
}

impl FreebaySyncReport {
    pub fn to_json(&self) -> String {
        let errs: Vec<String> = self
            .errors
            .iter()
            .take(16)
            .map(|e| format!("\"{}\"", escape_json(e)))
            .collect();
        format!(
            "{{\"ok\":true,\"fetched\":{},\"listings_accepted\":{},\"state_updates_applied\":{},\"provenance_accepted\":{},\"bids_observed\":{},\"acceptances_observed\":{},\"sealed_listings_observed\":{},\"sealed_listings_unsealed\":{},\"stealth_envelopes_observed\":{},\"legal_holds_active\":{},\"rejected\":{},\"next_since\":{},\"total\":{},\"errors\":[{}]}}",
            self.fetched,
            self.listings_accepted,
            self.state_updates_applied,
            self.provenance_accepted,
            self.bids_observed,
            self.acceptances_observed,
            self.sealed_listings_observed,
            self.sealed_listings_unsealed,
            self.stealth_envelopes_observed,
            self.legal_holds_active,
            self.rejected,
            self.next_since,
            self.total,
            errs.join(",")
        )
    }
}

/// Tor-aware Freebay mirror client enforcing RFC 7686 `.onion` fail-closed routing via loopback
/// SOCKS5 (`ATYP = 0x03`) and local cryptographic verification of every feed entry.
#[derive(Debug, Clone)]
pub struct FreebayMirrorClient {
    host: String,
    port: u16,
    socks5_proxy: Option<SocketAddr>,
}

impl FreebayMirrorClient {
    pub fn new(mirror_addr: &str, socks5_proxy: Option<SocketAddr>) -> Result<Self, String> {
        let (host, port) = parse_host_port(mirror_addr)?;
        if let Some(proxy) = socks5_proxy {
            if !proxy.ip().is_loopback() {
                return Err(format!(
                    "refusing non-loopback SOCKS5 proxy '{proxy}'; bind Tor SOCKS5 on 127.0.0.1 or ::1"
                ));
            }
        }
        if is_onion_host(&host) && socks5_proxy.is_none() {
            return Err(format!(
                "refusing clearnet connection to .onion mirror '{host}:{port}' without --socks5 proxy (RFC 7686 fail-closed)"
            ));
        }
        Ok(Self {
            host,
            port,
            socks5_proxy,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn canonical_key(&self) -> String {
        if let Ok(ip6) = self.host.parse::<Ipv6Addr>() {
            format!("[{ip6}]:{}", self.port)
        } else {
            format!(
                "{}:{}",
                self.host.trim_end_matches('.').to_ascii_lowercase(),
                self.port
            )
        }
    }

    fn connect(&self) -> Result<TcpStream, String> {
        let stream = if let Some(proxy) = self.socks5_proxy {
            connect_via_socks5(proxy, &self.host, self.port)?
        } else {
            if is_onion_host(&self.host) {
                return Err("refusing clearnet DNS lookup for .onion host".to_string());
            }
            if let Ok(ip) = self.host.parse::<std::net::IpAddr>() {
                let addr = SocketAddr::new(ip, self.port);
                TcpStream::connect_timeout(&addr, CLIENT_IO_TIMEOUT)
                    .map_err(|e| format!("connect freebay mirror {addr}: {e}"))?
            } else {
                let mut addrs = (self.host.as_str(), self.port)
                    .to_socket_addrs()
                    .map_err(|e| {
                        format!(
                            "resolve freebay mirror '{}:{}': {e}",
                            self.host, self.port
                        )
                    })?;
                let first = addrs
                    .next()
                    .ok_or_else(|| format!("no address resolved for '{}'", self.host))?;
                TcpStream::connect_timeout(&first, CLIENT_IO_TIMEOUT)
                    .map_err(|e| format!("connect freebay mirror {first}: {e}"))?
            }
        };
        stream
            .set_read_timeout(Some(CLIENT_IO_TIMEOUT))
            .map_err(|e| format!("set_read_timeout: {e}"))?;
        stream
            .set_write_timeout(Some(CLIENT_IO_TIMEOUT))
            .map_err(|e| format!("set_write_timeout: {e}"))?;
        Ok(stream)
    }

    fn http_request(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), String> {
        let deadline = Instant::now() + CLIENT_IO_TIMEOUT;
        let mut stream = self.connect()?;
        let host_header = if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let req = match body {
            Some(b) => format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                method,
                path_and_query,
                host_header,
                b.len(),
                b
            ),
            None => format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                method, path_and_query, host_header
            ),
        };
        stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| format!("send HTTP request: {e}"))?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let rem = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| "freebay mirror HTTP response deadline exceeded".to_string())?;
            let _ = stream.set_read_timeout(Some(rem));
            let cap_left = (MAX_FREEBAY_RESPONSE_BYTES + 1).saturating_sub(raw.len());
            if cap_left == 0 {
                break;
            }
            let to_read = cap_left.min(chunk.len());
            let n = stream
                .read(&mut chunk[..to_read])
                .map_err(|e| format!("read HTTP response: {e}"))?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        if raw.len() > MAX_FREEBAY_RESPONSE_BYTES {
            return Err(format!(
                "freebay mirror HTTP response exceeds {MAX_FREEBAY_RESPONSE_BYTES} byte cap"
            ));
        }

        let header_end = find_crlfcrlf(&raw)
            .ok_or_else(|| "malformed HTTP response (missing header end)".to_string())?;
        let head_str = std::str::from_utf8(&raw[..header_end])
            .map_err(|_| "non-UTF-8 HTTP response headers".to_string())?;
        let mut lines = head_str.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| "empty HTTP response".to_string())?;
        let mut sp = status_line.split(' ');
        let proto = sp.next().ok_or("missing HTTP response version")?;
        if proto != "HTTP/1.1" && proto != "HTTP/1.0" {
            return Err("unsupported HTTP response version".to_string());
        }
        let code_str = sp.next().ok_or("missing HTTP status code")?;
        if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid HTTP status code".to_string());
        }
        let status = code_str
            .parse::<u16>()
            .map_err(|_| "invalid HTTP status code".to_string())?;

        let mut expected_len: Option<usize> = None;
        for line in lines {
            if let Some((name, val)) = line.split_once(':') {
                let lname = name.trim().to_ascii_lowercase();
                if lname == "transfer-encoding" {
                    return Err("chunked Transfer-Encoding responses are not supported".to_string());
                }
                if lname == "content-length" {
                    if expected_len.is_some() {
                        return Err("duplicate Content-Length in response".to_string());
                    }
                    expected_len = Some(
                        parse_strict_usize(val.trim())
                            .map_err(|_| "invalid response Content-Length".to_string())?,
                    );
                }
            }
        }

        let body_bytes = &raw[header_end + 4..];
        if let Some(len) = expected_len {
            if body_bytes.len() != len {
                return Err(format!(
                    "HTTP response length mismatch (got {}, expected {len})",
                    body_bytes.len()
                ));
            }
        }
        let body_text = String::from_utf8(body_bytes.to_vec())
            .map_err(|_| "non-UTF-8 HTTP response body".to_string())?;
        Ok((status, body_text))
    }

    /// Query `GET /freebay/health` and return `(feed_len, max_feed_items)`.
    pub fn health(&self) -> Result<(u64, u64), String> {
        let (status, body) = self.http_request("GET", "/freebay/health", None)?;
        let root = parse_json_root_object(&body)?;
        if status != 200 || field_unique_bool(&root, "ok")? != Some(true) {
            let err = field_unique_str(&root, "error")?.unwrap_or("mirror health check failed");
            return Err(format!("mirror error (HTTP {status}): {err}"));
        }
        let feed_len = field_unique_u64(&root, "feed_len")?.ok_or("missing feed_len")?;
        let max_items =
            field_unique_u64(&root, "max_feed_items")?.ok_or("missing max_feed_items")?;
        Ok((feed_len, max_items))
    }

    /// Submit a locally verified [`FreebayFeedArtifact`] to its canonical mirror endpoint
    /// (`/freebay/sealed-listing`, `/freebay/stealth-envelope`, or `/freebay/submit`).
    pub fn submit_artifact(&self, artifact: &FreebayFeedArtifact) -> Result<u64, String> {
        match self.submit_artifact_status(artifact)? {
            SubmitOutcome::Accepted { seq } => Ok(seq),
            SubmitOutcome::Duplicate => {
                Err("mirror submit failed (HTTP 409): duplicate artifact".to_string())
            }
        }
    }

    /// Submit a circle-encrypted [`SealedFreebayListing`] to `POST /freebay/sealed-listing`.
    pub fn submit_sealed_listing(&self, sealed: &SealedFreebayListing) -> Result<u64, String> {
        self.submit_artifact(&FreebayFeedArtifact::SealedListing(sealed.clone()))
    }

    /// Submit an `MSCM1` hybrid-PQ stealth communication envelope to `POST /freebay/stealth-envelope`.
    pub fn submit_stealth_envelope(
        &self,
        created_at_unix: u64,
        expires_at_unix: u64,
        envelope_bytes: &[u8],
    ) -> Result<u64, String> {
        let envelope_id_hex = hex::encode(&sha256(envelope_bytes));
        self.submit_artifact(&FreebayFeedArtifact::StealthCommEnvelope {
            envelope_id_hex,
            created_at_unix,
            expires_at_unix,
            envelope_bytes: envelope_bytes.to_vec(),
        })
    }

    /// Submit a locally verified [`FreebayFeedArtifact`] to its canonical mirror endpoint,
    /// returning [`SubmitOutcome::Duplicate`] on HTTP 409 duplicate conflict.
    pub fn submit_artifact_status(
        &self,
        artifact: &FreebayFeedArtifact,
    ) -> Result<SubmitOutcome, String> {
        artifact.verify()?;
        let endpoint = match artifact {
            FreebayFeedArtifact::SealedListing(_) => "/freebay/sealed-listing",
            FreebayFeedArtifact::StealthCommEnvelope { .. } => "/freebay/stealth-envelope",
            _ => "/freebay/submit",
        };
        let payload = artifact.to_json();
        if payload.len() > MAX_FREEBAY_ARTIFACT_JSON_BYTES {
            return Err(format!(
                "artifact JSON ({} bytes) exceeds {MAX_FREEBAY_ARTIFACT_JSON_BYTES} byte cap",
                payload.len()
            ));
        }
        let (status, body) = self.http_request("POST", endpoint, Some(&payload))?;
        let root = parse_json_root_object(&body)?;
        if status == 409 {
            if field_unique_bool(&root, "ok")? == Some(false) {
                if let Some(err) = field_unique_str(&root, "error")? {
                    if err.to_ascii_lowercase().contains("duplicate") {
                        return Ok(SubmitOutcome::Duplicate);
                    }
                }
            }
            let err = field_unique_str(&root, "error")?.unwrap_or("HTTP 409 conflict");
            return Err(format!("mirror submit failed (HTTP 409): {err}"));
        }
        if status != 200 || field_unique_bool(&root, "ok")? != Some(true) {
            let err = field_unique_str(&root, "error")?.unwrap_or("mirror submit rejected");
            return Err(format!("mirror submit failed (HTTP {status}): {err}"));
        }
        let seq = field_unique_u64(&root, "seq")?
            .ok_or_else(|| "missing 'seq' in mirror response".to_string())?;
        Ok(SubmitOutcome::Accepted { seq })
    }

    /// Fetch a single incremental page from `GET /freebay/feed?cursor=<cursor>&limit=<limit>`,
    /// cryptographically verifying every returned artifact locally.
    pub fn fetch_feed_cursor(&self, cursor: u64, limit: usize) -> Result<FreebayFeedPage, String> {
        self.fetch_feed_with_param("cursor", cursor, limit)
    }

    /// Fetch a single incremental page from `GET /freebay/feed?since=<since>&limit=<limit>`,
    /// cryptographically verifying every returned artifact before returning it.
    pub fn fetch_feed(&self, since: u64, limit: usize) -> Result<FreebayFeedPage, String> {
        self.fetch_feed_with_param("since", since, limit)
    }

    fn fetch_feed_with_param(
        &self,
        cursor_param: &str,
        since: u64,
        limit: usize,
    ) -> Result<FreebayFeedPage, String> {
        let clamped_limit = limit.clamp(1, MAX_FREEBAY_FEED_LIMIT);
        let path = format!("/freebay/feed?{cursor_param}={since}&limit={clamped_limit}");
        let (status, body) = self.http_request("GET", &path, None)?;
        let root = parse_json_root_object(&body)?;
        if status != 200 || field_unique_bool(&root, "ok")? != Some(true) {
            let err = field_unique_str(&root, "error")?.unwrap_or("mirror feed fetch failed");
            return Err(format!("mirror feed failed (HTTP {status}): {err}"));
        }
        let next_since = field_unique_u64(&root, "next_since")?.ok_or("missing next_since")?;
        let total = field_unique_u64(&root, "total")?.ok_or("missing total")?;
        if next_since > total {
            return Err("malicious mirror returned next_since > total".to_string());
        }
        let arr = field_unique_array(&root, "artifacts")?
            .ok_or_else(|| "missing 'artifacts' array in feed response".to_string())?;
        if arr.len() > clamped_limit {
            return Err(format!(
                "malicious mirror returned {} artifacts exceeding requested limit ({clamped_limit})",
                arr.len()
            ));
        }
        let seqs_opt = field_unique_array(&root, "seqs")?;
        let mut parsed_seqs: Option<Vec<u64>> = None;
        if since <= total {
            if next_since < since {
                return Err(format!(
                    "malicious mirror returned rewound next_since ({next_since} < since {since})"
                ));
            }
            if arr.is_empty() {
                if since < total && next_since < total {
                    return Err(format!(
                        "malicious mirror returned empty page without advancing next_since ({next_since}) to total ({total})"
                    ));
                }
            } else {
                let min_expected_next_since = since.saturating_add(arr.len() as u64);
                if next_since < min_expected_next_since {
                    return Err(format!(
                        "malicious mirror returned inconsistent next_since ({next_since} < expected minimum {min_expected_next_since})"
                    ));
                }
                if let Some(s_arr) = seqs_opt {
                    if s_arr.len() != arr.len() {
                        return Err(format!(
                            "malicious mirror returned mismatched seqs length ({} != {})",
                            s_arr.len(),
                            arr.len()
                        ));
                    }
                    let mut seq_vec = Vec::with_capacity(s_arr.len());
                    let mut prev_seq: Option<u64> = None;
                    for item in s_arr {
                        let JsonVal::Num(raw_num) = item else {
                            return Err("malicious mirror returned non-numeric seq".to_string());
                        };
                        let seq = parse_strict_u64(raw_num)
                            .map_err(|_| "malicious mirror returned invalid u64 seq".to_string())?;
                        if seq < since {
                            return Err(format!(
                                "malicious mirror returned seq ({seq}) < requested cursor ({since})"
                            ));
                        }
                        if let Some(p) = prev_seq {
                            if seq <= p {
                                return Err(
                                    "malicious mirror returned non-ascending seqs".to_string(),
                                );
                            }
                        }
                        if seq >= next_since {
                            return Err(format!(
                                "malicious mirror returned seq ({seq}) >= next_since ({next_since})"
                            ));
                        }
                        prev_seq = Some(seq);
                        seq_vec.push(seq);
                    }
                    if arr.len() < clamped_limit && next_since != total {
                        return Err(format!(
                            "malicious mirror returned inconsistent next_since ({next_since} != total {total}) on partial page"
                        ));
                    }
                    parsed_seqs = Some(seq_vec);
                } else if next_since != min_expected_next_since {
                    return Err(format!(
                        "malicious mirror returned inconsistent next_since ({next_since} != expected {min_expected_next_since})"
                    ));
                }
            }
        } else if !arr.is_empty() || next_since != total {
            return Err(format!(
                "malicious mirror returned invalid out-of-range page for since ({since}) > total ({total})"
            ));
        }

        let mut verified_artifacts = Vec::with_capacity(arr.len());
        let mut rejected_count = 0usize;
        let mut errors = Vec::new();
        for (idx, item) in arr.iter().enumerate() {
            let entry_seq = parsed_seqs
                .as_ref()
                .map_or_else(|| since.saturating_add(idx as u64), |v| v[idx]);
            match item {
                JsonVal::Object(fields) => match parse_and_verify_freebay_artifact_fields(fields) {
                    Ok(art) => verified_artifacts.push(art),
                    Err(e) => {
                        rejected_count += 1;
                        if errors.len() < 16 {
                            errors.push(format!("seq {entry_seq}: {e}"));
                        }
                    }
                },
                _ => {
                    rejected_count += 1;
                    if errors.len() < 16 {
                        errors.push(format!("seq {entry_seq}: feed entry is not a JSON object"));
                    }
                }
            }
        }

        Ok(FreebayFeedPage {
            since,
            next_since,
            total,
            verified_artifacts,
            rejected_count,
            errors,
        })
    }
}

fn is_issuer_revoked_in_wot(issuer_pubkey: &[u8; 33], wot: &WotGraph) -> bool {
    let revoked_as_arbiter = wot
        .evaluate(*issuer_pubkey, WotRole::Arbiter)
        .map(|e| e.verdict == TrustVerdict::Revoked)
        .unwrap_or(true);
    let revoked_as_seller = wot
        .evaluate(*issuer_pubkey, WotRole::Seller)
        .map(|e| e.verdict == TrustVerdict::Revoked)
        .unwrap_or(true);
    revoked_as_arbiter || revoked_as_seller
}

fn is_wot_trusted_arbiter(issuer_pubkey: &[u8; 33], wot: &WotGraph) -> bool {
    wot.evaluate(*issuer_pubkey, WotRole::Arbiter)
        .map(|e| e.verdict == TrustVerdict::Trusted)
        .unwrap_or(false)
}

fn is_authorized_provenance_issuer(
    issuer_pubkey: &[u8; 33],
    listing: &SignedFreebayListing,
    wot: &WotGraph,
) -> Result<(), String> {
    if is_issuer_revoked_in_wot(issuer_pubkey, wot) {
        return Err("DCAN provenance issuer_pubkey is actively revoked in Web of Trust".to_string());
    }

    if issuer_pubkey == &listing.seller_pubkey {
        return Ok(());
    }
    if listing
        .advertised_arbiter()
        .is_some_and(|arb| &arb.arbiter_pubkey == issuer_pubkey)
    {
        return Ok(());
    }
    if is_wot_trusted_arbiter(issuer_pubkey, wot) {
        return Ok(());
    }

    Err(
        "DCAN provenance issuer_pubkey is not listing seller, advertised arbiter, or WoT-trusted WotRole::Arbiter authority"
            .to_string(),
    )
}

#[derive(Debug, Clone)]
pub(crate) struct IssuerProvenanceCursor {
    pub epoch_seq: u64,
    pub seq: u64,
    pub anchor_65_hex: String,
    pub chain_hash_hex: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct IssuerHoldState {
    pub active: bool,
    pub latest_hold_cursor: Option<(u64, u64)>,
    pub active_hold_proof: Option<FreebayDcanProvenanceProof>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ListingDcanState {
    pub established_vault_id: Option<String>,
    pub issuer_cursors: BTreeMap<[u8; 33], IssuerProvenanceCursor>,
    pub authority_holds: BTreeMap<[u8; 33], IssuerHoldState>,
    pub seller_hold: IssuerHoldState,
    pub latest_clear_proof: Option<FreebayDcanProvenanceProof>,
}

impl ListingDcanState {
    pub(crate) fn for_listing(listing: &SignedFreebayListing) -> Self {
        Self {
            established_vault_id: listing
                .property_vault
                .as_ref()
                .map(|pv| pv.asset_vault_id.clone()),
            ..Self::default()
        }
    }

    pub(crate) fn prune_revoked_authorities(
        &mut self,
        listing: &SignedFreebayListing,
        wot: &WotGraph,
    ) {
        let seller = listing.seller_pubkey;
        let advertised_arbiter = listing.advertised_arbiter().map(|a| a.arbiter_pubkey);
        self.authority_holds.retain(|pk, _| {
            if is_issuer_revoked_in_wot(pk, wot) {
                return false;
            }
            if *pk != seller && Some(*pk) != advertised_arbiter {
                return is_wot_trusted_arbiter(pk, wot);
            }
            true
        });
        if let Some(ref clear) = self.latest_clear_proof {
            let issuer = clear.claim.issuer_pubkey;
            if is_issuer_revoked_in_wot(&issuer, wot)
                || (issuer != seller
                    && Some(issuer) != advertised_arbiter
                    && !is_wot_trusted_arbiter(&issuer, wot))
            {
                self.latest_clear_proof = None;
            }
        }
    }

    pub(crate) fn has_active_authority_hold(&self) -> bool {
        self.authority_holds.values().any(|h| h.active)
    }

    pub(crate) fn is_hold_active(&self) -> bool {
        self.has_active_authority_hold() || self.seller_hold.active
    }

    pub(crate) fn effective_proof(&self) -> Option<&FreebayDcanProvenanceProof> {
        if let Some(active_auth) = self
            .authority_holds
            .iter()
            .filter(|(_, h)| h.active)
            .max_by_key(|(pk, h)| (h.latest_hold_cursor, **pk))
            .and_then(|(_, h)| h.active_hold_proof.as_ref())
        {
            return Some(active_auth);
        }
        if self.seller_hold.active {
            if let Some(ref p) = self.seller_hold.active_hold_proof {
                return Some(p);
            }
        }
        self.latest_clear_proof.as_ref()
    }

    pub(crate) fn apply_verified_proof(
        &mut self,
        proof: FreebayDcanProvenanceProof,
        listing: &SignedFreebayListing,
        wot: &WotGraph,
    ) -> Result<bool, String> {
        verify_freebay_dcan_provenance_proof(&proof, Some(listing))?;
        is_authorized_provenance_issuer(&proof.claim.issuer_pubkey, listing, wot)?;
        if self.established_vault_id.is_none() {
            self.established_vault_id = listing
                .property_vault
                .as_ref()
                .map(|pv| pv.asset_vault_id.clone());
        }
        let new_anchor = decode_freebay_dcan_anchor(&proof.anchor_65_hex)?;
        let new_key = (new_anchor.epoch_seq, proof.claim.seq);
        let new_chain_hash = proof.claim.canonical_chain_hash_hex()?;
        let issuer = proof.claim.issuer_pubkey;
        let is_seller = issuer == listing.seller_pubkey;

        // 1. Track (epoch_seq, seq) cursors strictly per (listing_id, issuer_pubkey) so a
        //    malicious seller sealing at epoch_seq = u64::MAX cannot block an authority hold.
        if let Some(cur) = self.issuer_cursors.get(&issuer) {
            let cur_key = (cur.epoch_seq, cur.seq);
            if new_key < cur_key {
                return Ok(false);
            }
            if new_key == cur_key {
                if proof.anchor_65_hex == cur.anchor_65_hex
                    && new_chain_hash == cur.chain_hash_hex
                {
                    return Ok(false);
                }
                return Err(format!(
                    "equivocating DcanProvenance rejected at epoch={} seq={}",
                    new_anchor.epoch_seq, proof.claim.seq
                ));
            }
            if new_anchor.epoch_seq == cur.epoch_seq
                && proof.claim.seq == cur.seq + 1
                && proof.claim.prev_chain_hash_hex != cur.chain_hash_hex
            {
                return Err(
                    "broken DcanProvenance prev_chain_hash_hex linkage within epoch".to_string(),
                );
            }
        }

        // 2. Enforce asset_vault_id consistency without allowing third-party authority holds to
        //    squat or block the real seller's asset_vault_id (nor vice versa).
        let is_hold_event = matches!(
            proof.claim.event_kind,
            FreebayProvenanceEventKind::LegalHoldPlaced
                | FreebayProvenanceEventKind::LegalHoldReleased
        );
        let is_authority_hold = !is_seller && is_hold_event;
        if !is_authority_hold {
            if let Some(ref cur_vid) = self.established_vault_id {
                if &proof.claim.asset_vault_id != cur_vid {
                    return Err(format!(
                        "DcanProvenance asset_vault_id mismatch ('{}' != '{cur_vid}')",
                        proof.claim.asset_vault_id
                    ));
                }
            }
        }

        // 3. Enforce strict authority-vs-seller legal-hold isolation & sticky non-hold semantics.
        match proof.claim.event_kind {
            FreebayProvenanceEventKind::LegalHoldPlaced => {
                if is_seller {
                    if self
                        .seller_hold
                        .latest_hold_cursor
                        .is_some_and(|prev| new_key <= prev)
                    {
                        return Ok(false);
                    }
                    self.seller_hold.active = true;
                    self.seller_hold.latest_hold_cursor = Some(new_key);
                    self.seller_hold.active_hold_proof = Some(proof.clone());
                } else {
                    if self
                        .authority_holds
                        .get(&issuer)
                        .and_then(|h| h.latest_hold_cursor)
                        .is_some_and(|prev| new_key <= prev)
                    {
                        return Ok(false);
                    }
                    let h = self.authority_holds.entry(issuer).or_default();
                    h.active = true;
                    h.latest_hold_cursor = Some(new_key);
                    h.active_hold_proof = Some(proof.clone());
                }
            }
            FreebayProvenanceEventKind::LegalHoldReleased => {
                if is_seller {
                    if !self.seller_hold.active {
                        return Err(
                            "seller LegalHoldReleased rejected: seller cannot release an authority legal hold or release without an active seller self-hold"
                                .to_string(),
                        );
                    }
                    if self
                        .seller_hold
                        .latest_hold_cursor
                        .is_some_and(|prev| new_key <= prev)
                    {
                        return Ok(false);
                    }
                    self.seller_hold.active = false;
                    self.seller_hold.latest_hold_cursor = Some(new_key);
                    self.seller_hold.active_hold_proof = None;
                    if !self.has_active_authority_hold() {
                        self.latest_clear_proof = Some(proof.clone());
                    }
                } else {
                    if self
                        .authority_holds
                        .get(&issuer)
                        .and_then(|h| h.latest_hold_cursor)
                        .is_some_and(|prev| new_key <= prev)
                    {
                        return Ok(false);
                    }
                    let h = self.authority_holds.entry(issuer).or_default();
                    h.active = false;
                    h.latest_hold_cursor = Some(new_key);
                    h.active_hold_proof = None;
                    if !self.is_hold_active() {
                        self.latest_clear_proof = Some(proof.clone());
                    }
                }
            }
            FreebayProvenanceEventKind::TitleMinted
            | FreebayProvenanceEventKind::InspectionPassed
            | FreebayProvenanceEventKind::ServiceRecord
            | FreebayProvenanceEventKind::WarrantyIssued => {
                // Sticky hold across non-hold events: never clears authority_holds or seller_hold.
                self.latest_clear_proof = Some(proof.clone());
            }
        }

        if !is_authority_hold
            && self.established_vault_id.is_none()
            && (is_seller || is_wot_trusted_arbiter(&issuer, wot))
        {
            self.established_vault_id = Some(proof.claim.asset_vault_id);
        }

        self.issuer_cursors.insert(
            issuer,
            IssuerProvenanceCursor {
                epoch_seq: new_anchor.epoch_seq,
                seq: proof.claim.seq,
                anchor_65_hex: proof.anchor_65_hex,
                chain_hash_hex: new_chain_hash,
            },
        );
        Ok(true)
    }
}

/// Incrementally page through `GET /freebay/feed?since=<since_seq>` without leaking any search
/// keywords or pubkeys, verifying & applying `Listing`s, `StateUpdate`s, and `DcanProvenance`
/// proofs while enforcing per-issuer legal-hold isolation and sticky active legal-hold fencing.
pub fn sync_mirror_into_directory(
    client: &FreebayMirrorClient,
    since_seq: u64,
    directory: &mut FreebayDirectory,
    provenance_map: &mut BTreeMap<[u8; 32], FreebayDcanProvenanceProof>,
    wot: &WotGraph,
    now_unix: u64,
) -> Result<FreebaySyncReport, String> {
    sync_mirror_into_directory_with_privacy(
        client,
        since_seq,
        directory,
        provenance_map,
        &[],
        None,
        wot,
        now_unix,
    )
}

/// Zero-leakage incremental mirror sync (`GET /freebay/feed?cursor=<cursor_seq>`) that ALSO
/// locally trial-unseals matching `SealedListing`s with `circle_keys` and collects verified
/// `MSCM1` `StealthCommEnvelope`s into `stealth_envelopes_out` for O(1) `SubaddressViewKey`
/// view-tag scanning.
#[allow(clippy::too_many_arguments)]
pub fn sync_mirror_into_directory_with_privacy(
    client: &FreebayMirrorClient,
    since_seq: u64,
    directory: &mut FreebayDirectory,
    provenance_map: &mut BTreeMap<[u8; 32], FreebayDcanProvenanceProof>,
    circle_keys: &[CircleListingKey],
    mut stealth_envelopes_out: Option<&mut Vec<FreebayFeedArtifact>>,
    wot: &WotGraph,
    now_unix: u64,
) -> Result<FreebaySyncReport, String> {
    let mut cur_since = since_seq;
    let mut fetched = 0usize;
    let mut rejected = 0usize;
    let mut total = since_seq;
    let mut max_seen_total: Option<u64> = None;
    let mut reached_tip = false;
    let mut errors = Vec::new();
    let mut staged_artifacts: Vec<FreebayFeedArtifact> = Vec::new();

    for page_idx in 0..MAX_FREEBAY_SYNC_PAGES {
        let page = client.fetch_feed_cursor(cur_since, DEFAULT_FREEBAY_FEED_LIMIT)?;
        if let Some(prev_max) = max_seen_total {
            if page.total < prev_max {
                return Err(format!(
                    "malicious mirror rolled back feed total mid-sync ({} < {prev_max})",
                    page.total
                ));
            }
            if page.next_since < cur_since {
                return Err(format!(
                    "malicious mirror rewound next_since cursor mid-sync ({} < {cur_since})",
                    page.next_since
                ));
            }
        } else if page_idx == 0 && page.total >= cur_since && page.next_since < cur_since {
            return Err(format!(
                "malicious mirror rewound next_since cursor ({} < {cur_since})",
                page.next_since
            ));
        }
        max_seen_total = Some(max_seen_total.map_or(page.total, |m| m.max(page.total)));
        total = page.total;
        fetched = fetched
            .saturating_add(page.verified_artifacts.len())
            .saturating_add(page.rejected_count);
        rejected = rejected.saturating_add(page.rejected_count);
        for e in page.errors {
            if errors.len() < 16 {
                errors.push(e);
            }
        }
        staged_artifacts.extend(page.verified_artifacts);

        if page.next_since >= page.total {
            cur_since = page.next_since;
            reached_tip = true;
            break;
        }
        if page.next_since <= cur_since {
            return Err(
                "malicious mirror returned non-advancing next_since pagination cursor".to_string(),
            );
        }
        cur_since = page.next_since;
    }

    if !reached_tip {
        return Err(format!(
            "freebay mirror sync exceeded {MAX_FREEBAY_SYNC_PAGES} page cap before reaching feed total ({cur_since} < {total})"
        ));
    }

    let mut listings_accepted = 0usize;
    let mut state_updates_applied = 0usize;
    let mut provenance_accepted = 0usize;
    let mut bids_observed = 0usize;
    let mut acceptances_observed = 0usize;
    let mut sealed_listings_observed = 0usize;
    let mut sealed_listings_unsealed = 0usize;
    let mut stealth_envelopes_observed = 0usize;

    let ingest_one_listing = |listing: SignedFreebayListing,
                              directory: &mut FreebayDirectory,
                              provenance_map: &mut BTreeMap<[u8; 32], FreebayDcanProvenanceProof>,
                              listings_accepted: &mut usize,
                              rejected: &mut usize,
                              errors: &mut Vec<String>| {
        let lid = listing.listing_id;
        match directory.ingest_listing(listing, wot, now_unix) {
            Ok(()) => {
                *listings_accepted += 1;
                let has_applied_cursors = directory
                    .dcan_ledger
                    .get(&lid)
                    .is_some_and(|st| !st.issuer_cursors.is_empty());
                if !has_applied_cursors {
                    if let Some(existing_prov) = provenance_map.get(&lid).cloned() {
                        if let Some(ingested_listing) = directory.get_listing(&lid).cloned() {
                            let mut st = ListingDcanState::for_listing(&ingested_listing);
                            if st
                                .apply_verified_proof(existing_prov, &ingested_listing, wot)
                                .is_ok()
                            {
                                let fenced = st.is_hold_active();
                                directory.dcan_ledger.insert(lid, st);
                                directory.set_legal_hold_fence(lid, fenced);
                            } else {
                                provenance_map.remove(&lid);
                            }
                        }
                    }
                }
            }
            Err(e) => {
                *rejected += 1;
                if errors.len() < 16 {
                    errors.push(e);
                }
            }
        }
    };

    // Pass 1: ingest all cleartext `Listing`s AND locally trial-unsealed `SealedListing`s first
    // so out-of-order `StateUpdate` or `DcanProvenance` items within the same sync window find their listing.
    let mut non_listing_artifacts: Vec<FreebayFeedArtifact> = Vec::new();
    for art in staged_artifacts {
        match art {
            FreebayFeedArtifact::Listing(listing) => {
                if listing.visibility != ListingVisibility::Public {
                    rejected += 1;
                    if errors.len() < 16 {
                        errors.push(format!(
                            "rejected leaked cleartext non-public listing visibility '{}'",
                            listing.visibility.as_str()
                        ));
                    }
                    continue;
                }
                ingest_one_listing(
                    listing,
                    directory,
                    provenance_map,
                    &mut listings_accepted,
                    &mut rejected,
                    &mut errors,
                );
            }
            FreebayFeedArtifact::SealedListing(sealed) => {
                sealed_listings_observed += 1;
                for ck in circle_keys {
                    match sealed.try_unseal(ck.as_bytes(), now_unix) {
                        Ok(Some(unsealed_listing)) => {
                            sealed_listings_unsealed += 1;
                            ingest_one_listing(
                                unsealed_listing,
                                directory,
                                provenance_map,
                                &mut listings_accepted,
                                &mut rejected,
                                &mut errors,
                            );
                            break;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            rejected += 1;
                            if errors.len() < 16 {
                                errors.push(e);
                            }
                            break;
                        }
                    }
                }
            }
            FreebayFeedArtifact::StealthCommEnvelope { .. } => {
                stealth_envelopes_observed += 1;
                if let Some(ref mut out) = stealth_envelopes_out {
                    out.push(art);
                }
            }
            other => non_listing_artifacts.push(other),
        }
    }

    // Pass 2: apply `StateUpdate`s, `DcanProvenance` proofs, `Bid`s, and `Acceptance`s in exact feed order.
    for art in non_listing_artifacts {
        match art {
            FreebayFeedArtifact::Listing(_)
            | FreebayFeedArtifact::SealedListing(_)
            | FreebayFeedArtifact::StealthCommEnvelope { .. } => unreachable!(),
            FreebayFeedArtifact::StateUpdate(upd) => match directory.apply_state_update(upd) {
                Ok(StateUpdateOutcome::Applied) => state_updates_applied += 1,
                Ok(StateUpdateOutcome::Superseded | StateUpdateOutcome::Duplicate) => {}
                Err(e) => {
                    rejected += 1;
                    if errors.len() < 16 {
                        errors.push(e);
                    }
                }
            },
            FreebayFeedArtifact::DcanProvenance(proof) => {
                let lid = proof.claim.listing_id;
                let res: Result<bool, String> = match directory.get_listing(&lid).cloned() {
                    None => {
                        Err("unknown listing_id in FreebayDirectory for DcanProvenance".to_string())
                    }
                    Some(listing) => {
                        let st = directory
                            .dcan_ledger
                            .entry(lid)
                            .or_insert_with(|| ListingDcanState::for_listing(&listing));
                        st.apply_verified_proof(proof, &listing, wot)
                    }
                };

                match res {
                    Ok(true) => {
                        provenance_accepted += 1;
                        if let Some(st) = directory.dcan_ledger.get(&lid) {
                            let hold_active = st.is_hold_active();
                            if let Some(eff) = st.effective_proof().cloned() {
                                provenance_map.insert(lid, eff);
                            }
                            directory.set_legal_hold_fence(lid, hold_active);
                        }
                    }
                    Ok(false) => {}
                    Err(e) => {
                        rejected += 1;
                        if errors.len() < 16 {
                            errors.push(e);
                        }
                    }
                }
            }
            FreebayFeedArtifact::Bid(bid) => {
                if let Some(listing) = directory.get_listing(&bid.listing_id) {
                    if bid.seller_pubkey != listing.seller_pubkey {
                        rejected += 1;
                        if errors.len() < 16 {
                            errors.push("bid seller_pubkey mismatches listing".to_string());
                        }
                    } else {
                        bids_observed += 1;
                    }
                } else {
                    rejected += 1;
                    if errors.len() < 16 {
                        errors.push("unknown listing_id for Bid".to_string());
                    }
                }
            }
            FreebayFeedArtifact::Acceptance(acc) => {
                if let Some(listing) = directory.get_listing(&acc.listing_id) {
                    match acc.verify_against_listing(listing, None) {
                        Ok(()) => acceptances_observed += 1,
                        Err(e) => {
                            rejected += 1;
                            if errors.len() < 16 {
                                errors.push(e);
                            }
                        }
                    }
                } else {
                    rejected += 1;
                    if errors.len() < 16 {
                        errors.push("unknown listing_id for Acceptance".to_string());
                    }
                }
            }
        }
    }

    // Prune any dcan_ledger / provenance_map entries whose listings were evicted/expired/revoked
    // from `directory`, prune any newly-revoked authority holds, and synchronize `directory` fence
    // state and `provenance_map` 1-to-1 with `ListingDcanState`.
    let dead_dcan_ids: Vec<[u8; 32]> = directory
        .dcan_ledger
        .keys()
        .filter(|id| directory.get_listing(id).is_none())
        .copied()
        .collect();
    for id in dead_dcan_ids {
        directory.dcan_ledger.remove(&id);
    }
    let stale_prov_ids: Vec<[u8; 32]> = provenance_map
        .keys()
        .filter(|id| directory.get_listing(id).is_none())
        .copied()
        .collect();
    for id in stale_prov_ids {
        provenance_map.remove(&id);
    }

    let tracked_ids: Vec<[u8; 32]> = directory.dcan_ledger.keys().copied().collect();
    for id in tracked_ids {
        let Some(listing) = directory.get_listing(&id).cloned() else {
            continue;
        };
        let (hold_active, eff_opt) = {
            let st = directory
                .dcan_ledger
                .get_mut(&id)
                .expect("tracked dcan_ledger id");
            st.prune_revoked_authorities(&listing, wot);
            (st.is_hold_active(), st.effective_proof().cloned())
        };
        directory.set_legal_hold_fence(id, hold_active);
        match eff_opt {
            Some(eff) => {
                provenance_map.insert(id, eff);
            }
            None => {
                provenance_map.remove(&id);
            }
        }
    }

    let legal_holds_active = directory
        .dcan_ledger
        .keys()
        .filter(|id| directory.is_legal_hold_fenced(id))
        .count();

    Ok(FreebaySyncReport {
        fetched,
        listings_accepted,
        state_updates_applied,
        provenance_accepted,
        bids_observed,
        acceptances_observed,
        sealed_listings_observed,
        sealed_listings_unsealed,
        stealth_envelopes_observed,
        legal_holds_active,
        rejected,
        next_since: cur_since,
        total,
        errors,
    })
}

fn is_onion_host(host: &str) -> bool {
    let norm = host.trim_end_matches('.').to_ascii_lowercase();
    norm == "onion" || norm.ends_with(".onion")
}

fn parse_host_port(addr: &str) -> Result<(String, u16), String> {
    let s = addr.trim();
    if s.is_empty() {
        return Err("mirror address cannot be empty".to_string());
    }
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| "IPv6 mirror address must use [host]:port format".to_string())?;
        h.parse::<Ipv6Addr>()
            .map_err(|_| "invalid IPv6 address inside [...]".to_string())?;
        (h, p)
    } else {
        let (h, p) = s
            .rsplit_once(':')
            .ok_or_else(|| "mirror address must be in host:port format".to_string())?;
        if h.is_empty()
            || h.len() > 253
            || h.trim_end_matches('.').is_empty()
            || h.starts_with('.')
            || h.contains("..")
            || !h
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err("invalid mirror hostname (ASCII alphanumeric, '-', '.' only)".to_string());
        }
        (h, p)
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid mirror port".to_string());
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| "invalid mirror port".to_string())?;
    if port == 0 {
        return Err("mirror port must be > 0".to_string());
    }
    Ok((host.to_string(), port))
}

/// Pure-Rust RFC 1928 SOCKS5 `CONNECT` using `ATYP = 0x03` (remote domain resolution so `.onion`
/// hostnames never leak to clearnet DNS).
fn connect_via_socks5(proxy: SocketAddr, host: &str, port: u16) -> Result<TcpStream, String> {
    if host.is_empty() || host.len() > 255 {
        return Err("SOCKS5 target host must be 1..=255 bytes".to_string());
    }
    let mut stream = TcpStream::connect_timeout(&proxy, CLIENT_IO_TIMEOUT)
        .map_err(|e| format!("connect SOCKS5 proxy {proxy}: {e}"))?;
    stream
        .set_read_timeout(Some(CLIENT_IO_TIMEOUT))
        .map_err(|e| format!("socks5 set_read_timeout: {e}"))?;
    stream
        .set_write_timeout(Some(CLIENT_IO_TIMEOUT))
        .map_err(|e| format!("socks5 set_write_timeout: {e}"))?;

    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("socks5 write greeting: {e}"))?;
    let mut greet_resp = [0u8; 2];
    stream
        .read_exact(&mut greet_resp)
        .map_err(|e| format!("socks5 read greeting: {e}"))?;
    if greet_resp != [0x05, 0x00] {
        return Err(format!("socks5 auth negotiation failed: {greet_resp:?}"));
    }

    let hb = host.as_bytes();
    let mut req = Vec::with_capacity(7 + hb.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hb.len() as u8]);
    req.extend_from_slice(hb);
    req.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| format!("socks5 write connect: {e}"))?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|e| format!("socks5 read reply header: {e}"))?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(format!("socks5 connect rejected (rep=0x{:02x})", head[1]));
    }
    let drain_len = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut dlen = [0u8; 1];
            stream
                .read_exact(&mut dlen)
                .map_err(|e| format!("socks5 read domain len: {e}"))?;
            dlen[0] as usize + 2
        }
        other => return Err(format!("socks5 unknown ATYP 0x{other:02x}")),
    };
    let mut discard = vec![0u8; drain_len];
    stream
        .read_exact(&mut discard)
        .map_err(|e| format!("socks5 read bound addr: {e}"))?;

    Ok(stream)
}

// ---------------------------------------------------------------------------
// Comprehensive Unit & Adversarial Security Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freebay::FreebaySearchQuery;
    use crate::wot::{AttestationKind, WotAttestation};
    use mastercoin_wire::ductor_anchor::DUCTOR_BATCH_PROFILE_V1;
    use mastercoin_wire::script::MAX_OP_RETURN_RELAY;

    fn test_sk(seed: u8, net: Network) -> SecretKey {
        let mut raw = [0u8; 32];
        raw[0] = 0x42;
        raw[31] = seed;
        SecretKey::from_bytes(raw, net).expect("valid test SecretKey")
    }

    fn make_buy_now_listing(
        seller_sk: &SecretKey,
        arbiter_pk: Option<[u8; 33]>,
        title: &str,
        created_at: u64,
    ) -> SignedFreebayListing {
        let seller_pk = seller_sk.compressed_pubkey();
        let salt = sha256(title.as_bytes());
        let listing_id =
            SignedFreebayListing::derive_listing_id(&seller_pk, title, created_at, &salt);
        let optional_arbiter = arbiter_pk.map(|arbiter_pubkey| AdvertisedEscrowTerms {
            arbiter_pubkey,
            timeout_blocks: 144,
            arbiter_fee_bps: 50,
        });
        let mut listing = SignedFreebayListing {
            version: FREEBAY_VERSION_V1,
            listing_id,
            seller_pubkey: seller_pk,
            seller_receive_address: Address::p2pkh_from_pubkey(&seller_pk, Network::Regtest),
            network: Network::Regtest,
            title: title.to_string(),
            category: FreebayCategory::Collectibles,
            condition: ItemCondition::LikeNew,
            summary: format!("Verified physical asset listing for {title}"),
            media_sha256s: vec![sha256(b"photo-front"), sha256(b"photo-serial")],
            settle_asset: "MSC".to_string(),
            property_id: 1,
            accepted_rails: vec!["omni-l1".to_string(), "escrow-2of3".to_string()],
            ships_from_region: Some("US-CA".to_string()),
            private_onion: Some(format!("{}.onion:18900", "a".repeat(56))),
            kind: FreebayListingKind::BuyItNow {
                price_atomic: 250_000_000,
                quantity_available: 2,
                optional_arbiter,
                allow_best_offer: true,
            },
            created_at_unix: created_at,
            expires_at_unix: created_at + 7 * 86_400,
            property_vault: None,
            visibility: ListingVisibility::Public,
            signature: Vec::new(),
        };
        listing.sign(seller_sk).expect("sign listing");
        listing
    }

    #[test]
    fn multi_entry_dcan_provenance_log_seals_standard_l1_anchor_and_verifies_offline() {
        let seller_sk = test_sk(1, Network::Regtest);
        let inspector_sk = test_sk(2, Network::Regtest);
        let title_ctrl_sk = test_sk(3, Network::Regtest);
        let listing = make_buy_now_listing(
            &seller_sk,
            Some(title_ctrl_sk.compressed_pubkey()),
            "1967 Vintage Mechanical Chronograph",
            1_760_000_000,
        );

        let mut log = FreebayDcanProvenanceLog::new();
        let vault_id = "VAULT-CHRONO-1967-001".to_string();

        // Entry 0: TitleMinted
        let h0 = log
            .append_signed_claim(
                &seller_sk,
                vault_id.clone(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::TitleMinted,
                "Original vault title deed minted with macro serial photos".to_string(),
                sha256(b"deed-pdf-v1"),
                false,
                1_760_000_010,
            )
            .expect("append TitleMinted");

        // Entry 1: InspectionPassed
        let h1 = log
            .append_signed_claim(
                &inspector_sk,
                vault_id.clone(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::InspectionPassed,
                "Independent horological movement & authenticity inspection passed".to_string(),
                sha256(b"inspection-report-v1"),
                false,
                1_760_000_020,
            )
            .expect("append InspectionPassed");
        assert_eq!(log.claims()[1].prev_chain_hash_hex, h0);

        // Entry 2: LegalHoldPlaced
        let h2 = log
            .append_signed_claim(
                &title_ctrl_sk,
                vault_id.clone(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldPlaced,
                "Temporary customs lien review hold placed".to_string(),
                sha256(b"lien-notice-v1"),
                true,
                1_760_000_030,
            )
            .expect("append LegalHoldPlaced");
        assert_eq!(log.claims()[2].prev_chain_hash_hex, h1);

        // Entry 3: LegalHoldReleased
        let _h3 = log
            .append_signed_claim(
                &title_ctrl_sk,
                vault_id,
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldReleased,
                "Customs clearance verified; legal hold released".to_string(),
                sha256(b"lien-release-v1"),
                false,
                1_760_000_040,
            )
            .expect("append LegalHoldReleased");
        assert_eq!(log.claims()[3].prev_chain_hash_hex, h2);
        assert_eq!(log.len(), 4);

        // Seal into 65-byte Bitcoin L1 DCAN AnyData Type 200 anchor and verify <= 83-byte OP_RETURN
        let anchor = log.seal_anchor(7).expect("seal DCAN L1 anchor");
        assert_eq!(anchor.encode().unwrap().len(), DUCTOR_ANCHOR_LEN);
        let script = anchor.to_op_return_script().expect("Class C OP_RETURN");
        assert_eq!(script.len(), 75);
        assert!(script.len() <= MAX_OP_RETURN_RELAY);
        let roundtrip_anchor =
            DuctorL1Anchor::from_op_return_script(&script).expect("decode OP_RETURN");
        assert_eq!(roundtrip_anchor, anchor);

        // Export and verify all 4 selective-disclosure proofs offline
        for idx in 0..4 {
            let proof = log.export_proof(7, idx).expect("export proof");
            verify_freebay_dcan_provenance_proof(&proof, None).expect("offline verify");
            verify_freebay_dcan_provenance_proof(&proof, Some(&listing))
                .expect("offline verify bound to listing");
            if idx == 2 {
                // LegalHoldPlaced MUST fail closed for checkout!
                assert!(ensure_provenance_clear_for_checkout(&proof, &listing).is_err());
            } else {
                ensure_provenance_clear_for_checkout(&proof, &listing)
                    .expect("non-held proof must pass checkout fence");
            }
        }
    }

    #[test]
    fn adversarial_dcan_forgery_every_tampered_field_fails_closed() {
        let seller_sk = test_sk(11, Network::Regtest);
        let issuer_sk = test_sk(12, Network::Regtest);
        let other_seller_sk = test_sk(13, Network::Regtest);
        let listing = make_buy_now_listing(&seller_sk, None, "Titanium Field Watch", 1_760_100_000);
        let other_listing =
            make_buy_now_listing(&other_seller_sk, None, "Decoy Watch", 1_760_100_000);

        let mut log = FreebayDcanProvenanceLog::new();
        log.append_signed_claim(
            &issuer_sk,
            "VAULT-TI-01".to_string(),
            listing.listing_id,
            listing.seller_pubkey,
            FreebayProvenanceEventKind::TitleMinted,
            "Genesis vault mint".to_string(),
            sha256(b"ev-0"),
            false,
            1_760_100_010,
        )
        .unwrap();
        log.append_signed_claim(
            &issuer_sk,
            "VAULT-TI-01".to_string(),
            listing.listing_id,
            listing.seller_pubkey,
            FreebayProvenanceEventKind::InspectionPassed,
            "Ultrasonic pressure test passed 200m".to_string(),
            sha256(b"ev-1"),
            false,
            1_760_100_020,
        )
        .unwrap();

        let base_proof = log.export_proof(1, 1).expect("valid base proof");
        verify_freebay_dcan_provenance_proof(&base_proof, Some(&listing)).unwrap();

        // 1. Mutate `summary` (both without re-signing AND even if colluding issuer re-signs after L1 anchor!)
        let mut bad_summary = base_proof.clone();
        bad_summary.claim.summary = "Tampered summary after L1 anchor".to_string();
        assert!(verify_freebay_dcan_provenance_proof(&bad_summary, Some(&listing)).is_err());
        bad_summary.claim.sign(&issuer_sk).unwrap();
        assert!(
            verify_freebay_dcan_provenance_proof(&bad_summary, Some(&listing)).is_err(),
            "even re-signed post-anchor summary mutation MUST fail Merkle root check"
        );

        // 2. Mutate `event_kind`
        let mut bad_event = base_proof.clone();
        bad_event.claim.event_kind = FreebayProvenanceEventKind::WarrantyIssued;
        assert!(verify_freebay_dcan_provenance_proof(&bad_event, Some(&listing)).is_err());
        bad_event.claim.sign(&issuer_sk).unwrap();
        assert!(verify_freebay_dcan_provenance_proof(&bad_event, Some(&listing)).is_err());

        // 3. Mutate `evidence_sha256`
        let mut bad_evidence = base_proof.clone();
        bad_evidence.claim.evidence_sha256 = sha256(b"forged-pdf");
        assert!(verify_freebay_dcan_provenance_proof(&bad_evidence, Some(&listing)).is_err());
        bad_evidence.claim.sign(&issuer_sk).unwrap();
        assert!(verify_freebay_dcan_provenance_proof(&bad_evidence, Some(&listing)).is_err());

        // 4. Mutate `active_legal_hold` (strict parity: active_legal_hold == (event_kind == LegalHoldPlaced))
        let mut bad_hold = base_proof.clone();
        bad_hold.claim.active_legal_hold = true;
        assert!(bad_hold.claim.validate_fields().is_err());
        assert!(bad_hold.claim.sign(&issuer_sk).is_err());
        assert!(verify_freebay_dcan_provenance_proof(&bad_hold, Some(&listing)).is_err());
        // Even if colluding issuer switches BOTH event_kind = LegalHoldPlaced AND active_legal_hold = true and re-signs:
        bad_hold.claim.event_kind = FreebayProvenanceEventKind::LegalHoldPlaced;
        bad_hold.claim.sign(&issuer_sk).unwrap();
        assert!(verify_freebay_dcan_provenance_proof(&bad_hold, Some(&listing)).is_err());
        assert!(FreebayDcanProvenanceClaim::create_signed(
            &issuer_sk,
            0,
            GENESIS_FREEBAY_DCAN_CHAIN_HASH.to_string(),
            "VAULT-X".to_string(),
            listing.listing_id,
            listing.seller_pubkey,
            FreebayProvenanceEventKind::LegalHoldPlaced,
            "Illegal false flag on hold".to_string(),
            sha256(b"ev"),
            false,
            1_760_100_050,
        )
        .is_err());

        // 5. Mutate `recorded_at_unix`
        let mut bad_time = base_proof.clone();
        bad_time.claim.recorded_at_unix += 1;
        assert!(verify_freebay_dcan_provenance_proof(&bad_time, Some(&listing)).is_err());
        bad_time.claim.sign(&issuer_sk).unwrap();
        assert!(verify_freebay_dcan_provenance_proof(&bad_time, Some(&listing)).is_err());

        // 6. Mutate `prev_chain_hash_hex` (flipped nibble, all-zero at seq>0, non-zero at seq==0)
        let mut bad_prev = base_proof.clone();
        bad_prev.claim.prev_chain_hash_hex = "ff".repeat(32);
        assert!(verify_freebay_dcan_provenance_proof(&bad_prev, Some(&listing)).is_err());
        bad_prev.claim.sign(&issuer_sk).unwrap();
        assert!(verify_freebay_dcan_provenance_proof(&bad_prev, Some(&listing)).is_err());

        let mut zero_prev_nonzero_seq = base_proof.clone();
        zero_prev_nonzero_seq.claim.prev_chain_hash_hex =
            GENESIS_FREEBAY_DCAN_CHAIN_HASH.to_string();
        assert!(zero_prev_nonzero_seq.claim.validate_fields().is_err());

        let proof0 = log.export_proof(1, 0).unwrap();
        let mut nonzero_prev_seq0 = proof0.clone();
        nonzero_prev_seq0.claim.prev_chain_hash_hex = "11".repeat(32);
        assert!(nonzero_prev_seq0.claim.validate_fields().is_err());

        // 7. Mutate `entry_count` & `entry_index`
        let mut bad_count = base_proof.clone();
        bad_count.entry_count = 3;
        assert!(verify_freebay_dcan_provenance_proof(&bad_count, Some(&listing)).is_err());

        let mut bad_idx = base_proof.clone();
        bad_idx.entry_index = 0;
        assert!(verify_freebay_dcan_provenance_proof(&bad_idx, Some(&listing)).is_err());

        // 8. Mutate `profile_digest` in 65-byte `DuctorL1Anchor` (cross-profile substitution attack)
        let mut wrong_profile_anchor = decode_freebay_dcan_anchor(&base_proof.anchor_65_hex).unwrap();
        wrong_profile_anchor.profile_digest = ductor_profile_digest(DUCTOR_BATCH_PROFILE_V1);
        let mut bad_profile_proof = base_proof.clone();
        bad_profile_proof.anchor_65_hex = hex::encode(&wrong_profile_anchor.encode().unwrap());
        assert!(verify_freebay_dcan_provenance_proof(&bad_profile_proof, Some(&listing)).is_err());

        // Uppercase `anchor_65_hex` rejected (strict 130 lowercase hex rule)
        let mut upper_anchor_proof = base_proof.clone();
        upper_anchor_proof.anchor_65_hex = base_proof.anchor_65_hex.to_ascii_uppercase();
        assert!(verify_freebay_dcan_provenance_proof(&upper_anchor_proof, None).is_err());

        // 9. Mutate `listing_id` / verify against wrong `expected_listing`
        assert!(
            verify_freebay_dcan_provenance_proof(&base_proof, Some(&other_listing)).is_err(),
            "cross-listing provenance replay must fail closed"
        );
        let mut bad_lid = base_proof.clone();
        bad_lid.claim.listing_id = other_listing.listing_id;
        assert!(verify_freebay_dcan_provenance_proof(&bad_lid, None).is_err());
        bad_lid.claim.sign(&issuer_sk).unwrap();
        assert!(verify_freebay_dcan_provenance_proof(&bad_lid, None).is_err());
    }

    #[test]
    fn active_legal_hold_fence_blocks_search_and_checkout_until_superseded_by_release() {
        let server = FreebayMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = FreebayMirrorClient::new(&server.local_addr().to_string(), None).unwrap();

        let seed_sk = test_sk(21, Network::Regtest);
        let title_authority_sk = test_sk(22, Network::Regtest);
        let seller_sk = test_sk(23, Network::Regtest);
        let random_attacker_sk = test_sk(24, Network::Regtest);

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        let vouch_authority = WotAttestation::create_signed(
            &seed_sk,
            title_authority_sk.compressed_pubkey(),
            WotRole::Arbiter,
            AttestationKind::Vouch { weight: 100 },
            1_760_200_000,
            [0u8; 32],
        )
        .unwrap();
        wot.ingest_attestation(vouch_authority).unwrap();

        let now = 1_760_200_100;
        let listing = make_buy_now_listing(&seller_sk, None, " CNC Milling Machine", now - 10);

        let mut log = FreebayDcanProvenanceLog::new();
        log.append_signed_claim(
            &title_authority_sk,
            "VAULT-CNC-88".to_string(),
            listing.listing_id,
            listing.seller_pubkey,
            FreebayProvenanceEventKind::TitleMinted,
            "Industrial machinery serial registered".to_string(),
            sha256(b"cnc-title"),
            false,
            now - 5,
        )
        .unwrap();
        let proof_minted = log.export_proof(1, 0).unwrap();

        client
            .submit_artifact(&FreebayFeedArtifact::Listing(listing.clone()))
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(proof_minted.clone()))
            .unwrap();

        let mut dir = FreebayDirectory::new();
        let mut prov_map = BTreeMap::new();
        let rep1 =
            sync_mirror_into_directory(&client, 0, &mut dir, &mut prov_map, &wot, now).unwrap();
        assert_eq!(rep1.listings_accepted, 1);
        assert_eq!(rep1.provenance_accepted, 1);
        assert_eq!(rep1.legal_holds_active, 0);
        ensure_provenance_clear_for_checkout(&prov_map[&listing.listing_id], &listing).unwrap();
        assert_eq!(
            dir.search(&FreebaySearchQuery::default(), &wot, now).len(),
            1
        );

        // Adversarial griefing attempt: random untrusted key submits a bogus LegalHoldPlaced on victim's listing!
        let mut grief_log = FreebayDcanProvenanceLog::new();
        grief_log
            .append_signed_claim(
                &random_attacker_sk,
                "VAULT-CNC-88".to_string(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldPlaced,
                "Bogus Sybil censorship hold".to_string(),
                sha256(b"fake"),
                true,
                now,
            )
            .unwrap();
        let grief_proof = grief_log.export_proof(99, 0).unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(grief_proof))
            .unwrap();
        let rep_grief = sync_mirror_into_directory(
            &client,
            rep1.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now,
        )
        .unwrap();
        assert_eq!(rep_grief.rejected, 1);
        assert_eq!(rep_grief.legal_holds_active, 0);
        assert_eq!(
            dir.search(&FreebaySearchQuery::default(), &wot, now).len(),
            1,
            "unauthorized third-party LegalHoldPlaced must NEVER censor an honest listing"
        );

        // Authorized WoT-trusted title authority places LegalHoldPlaced (seq = 1)
        log.append_signed_claim(
            &title_authority_sk,
            "VAULT-CNC-88".to_string(),
            listing.listing_id,
            listing.seller_pubkey,
            FreebayProvenanceEventKind::LegalHoldPlaced,
            "Stolen-equipment investigation freeze".to_string(),
            sha256(b"court-order-1"),
            true,
            now + 10,
        )
        .unwrap();
        let proof_hold = log.export_proof(2, 1).unwrap();
        assert!(ensure_provenance_clear_for_checkout(&proof_hold, &listing).is_err());

        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(proof_hold))
            .unwrap();
        let rep2 = sync_mirror_into_directory(
            &client,
            rep_grief.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now + 15,
        )
        .unwrap();
        assert_eq!(rep2.provenance_accepted, 1);
        assert_eq!(rep2.legal_holds_active, 1);
        assert!(dir.is_legal_hold_fenced(&listing.listing_id));
        assert!(
            dir.search(&FreebaySearchQuery::default(), &wot, now + 15)
                .is_empty(),
            "fenced listing under LegalHoldPlaced must be hidden from search"
        );

        // Higher-seq LegalHoldReleased (seq = 2) supersedes the hold and restores the listing!
        log.append_signed_claim(
            &title_authority_sk,
            "VAULT-CNC-88".to_string(),
            listing.listing_id,
            listing.seller_pubkey,
            FreebayProvenanceEventKind::LegalHoldReleased,
            "Ownership verified; hold lifted".to_string(),
            sha256(b"court-release-2"),
            false,
            now + 20,
        )
        .unwrap();
        let proof_release = log.export_proof(3, 2).unwrap();
        ensure_provenance_clear_for_checkout(&proof_release, &listing).unwrap();

        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(proof_release))
            .unwrap();
        let rep3 = sync_mirror_into_directory(
            &client,
            rep2.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now + 25,
        )
        .unwrap();
        assert_eq!(rep3.provenance_accepted, 1);
        assert_eq!(rep3.legal_holds_active, 0);
        assert!(!dir.is_legal_hold_fenced(&listing.listing_id));
        assert_eq!(
            dir.search(&FreebaySearchQuery::default(), &wot, now + 25)
                .len(),
            1,
            "listing must reappear once higher-seq LegalHoldReleased supersedes hold"
        );

        server.shutdown();
    }

    #[test]
    fn canonical_json_roundtrip_all_five_artifact_variants_and_negative_bounds() {
        let seller_sk = test_sk(31, Network::Regtest);
        let buyer_sk = test_sk(32, Network::Regtest);
        let arb_sk = test_sk(33, Network::Regtest);
        let adaptor_sk = test_sk(34, Network::Regtest);
        let now = 1_760_300_000;

        // 1. Listing (all 4 modes: BuyItNow, AtomicDigitalDownload, MilestoneCustomService, EnglishAuction)
        let bin_listing =
            make_buy_now_listing(&seller_sk, Some(arb_sk.compressed_pubkey()), "Laptop", now);
        let mut atomic_listing = bin_listing.clone();
        atomic_listing.kind = FreebayListingKind::AtomicDigitalDownload {
            price_atomic: 10_000_000,
            adaptor_point_t: adaptor_sk.compressed_pubkey(),
            ciphertext_sha256: sha256(b"cipher"),
            plaintext_sha256: sha256(b"plain"),
        };
        atomic_listing.sign(&seller_sk).unwrap();

        let mut milestone_listing = bin_listing.clone();
        milestone_listing.kind = FreebayListingKind::MilestoneCustomService {
            total_price_atomic: 90_000_000,
            tranche_shares_bps: vec![3_000, 3_000, 4_000],
            arbiter: AdvertisedEscrowTerms {
                arbiter_pubkey: arb_sk.compressed_pubkey(),
                timeout_blocks: 288,
                arbiter_fee_bps: 75,
            },
        };
        milestone_listing.sign(&seller_sk).unwrap();

        let mut auction_listing = bin_listing.clone();
        auction_listing.seller_receive_address =
            Address::p2wpkh_from_pubkey(&seller_sk.compressed_pubkey(), Network::Regtest);
        auction_listing.kind = FreebayListingKind::EnglishAuction {
            starting_bid_atomic: 50_000_000,
            reserve_atomic: Some(75_000_000),
            buy_it_now_atomic: Some(150_000_000),
            min_increment_bps: 500,
            ends_at_unix: now + 3_600,
            anti_snipe_window_secs: 300,
            anti_snipe_extend_secs: 300,
            optional_arbiter: None,
        };
        auction_listing.sign(&seller_sk).unwrap();

        for l in [
            &bin_listing,
            &atomic_listing,
            &milestone_listing,
            &auction_listing,
        ] {
            let art = FreebayFeedArtifact::Listing(l.clone());
            let json = art.to_json();
            let decoded = FreebayFeedArtifact::from_verified_json(&json).expect("roundtrip listing");
            assert_eq!(decoded, art);
        }

        // 2. StateUpdate
        let upd = SignedListingStateUpdate::create_signed(
            &seller_sk,
            bin_listing.listing_id,
            1,
            ListingLifecycleState::SoldOut {
                settlement_txid: Some([0x77; 32]),
            },
            now + 100,
        )
        .unwrap();
        let art_upd = FreebayFeedArtifact::StateUpdate(upd);
        assert_eq!(
            FreebayFeedArtifact::from_verified_json(&art_upd.to_json()).unwrap(),
            art_upd
        );

        // 3. Bid
        let offer = SignedBidOrOffer::create_signed(
            &buyer_sk,
            &bin_listing,
            BidOrOfferKind::BestOffer,
            200_000_000,
            Some(OutPoint {
                txid: [0x55; 32],
                vout: 1,
            }),
            now + 10,
            now + 3_600,
        )
        .unwrap();
        let art_bid = FreebayFeedArtifact::Bid(offer.clone());
        assert_eq!(
            FreebayFeedArtifact::from_verified_json(&art_bid.to_json()).unwrap(),
            art_bid
        );

        // 4. Acceptance
        let acc = SignedOfferAcceptance::accept_best_offer(
            &seller_sk,
            &bin_listing,
            &offer,
            true,
            now + 20,
            now + 7_200,
        )
        .unwrap();
        let art_acc = FreebayFeedArtifact::Acceptance(acc);
        assert_eq!(
            FreebayFeedArtifact::from_verified_json(&art_acc.to_json()).unwrap(),
            art_acc
        );

        // 5. DcanProvenance
        let mut log = FreebayDcanProvenanceLog::new();
        log.append_signed_claim(
            &seller_sk,
            "VAULT-LAPTOP-1".to_string(),
            bin_listing.listing_id,
            bin_listing.seller_pubkey,
            FreebayProvenanceEventKind::TitleMinted,
            "Sealed factory box serial verified".to_string(),
            sha256(b"box-photo"),
            false,
            now + 1,
        )
        .unwrap();
        let art_prov = FreebayFeedArtifact::DcanProvenance(log.export_proof(1, 0).unwrap());
        assert_eq!(
            FreebayFeedArtifact::from_verified_json(&art_prov.to_json()).unwrap(),
            art_prov
        );

        // Negative: tampered price in JSON fails ECDSA verification
        let tampered_json = FreebayFeedArtifact::Listing(bin_listing)
            .to_json()
            .replace("250000000", "1");
        assert!(FreebayFeedArtifact::from_verified_json(&tampered_json).is_err());

        // Negative: oversized JSON > MAX_FREEBAY_ARTIFACT_JSON_BYTES fails closed
        let huge = format!("{{\"artifact_kind\":\"listing\",\"pad\":\"{}\"}}", "x".repeat(MAX_FREEBAY_ARTIFACT_JSON_BYTES));
        assert!(FreebayFeedArtifact::from_verified_json(&huge).is_err());
    }

    #[test]
    fn mirror_server_pagination_quotas_dedup_persistence_rollback_and_onion_socks5() {
        let mut rnd = [0u8; 6];
        fill_os_random(&mut rnd).unwrap();
        let feed_path =
            std::env::temp_dir().join(format!("mc_freebay_mirror_{}.json", hex::encode(&rnd)));

        let server =
            FreebayMirrorServer::bind("127.0.0.1:0".parse().unwrap(), Some(feed_path.clone()))
                .unwrap();
        let addr_str = server.local_addr().to_string();
        let client = FreebayMirrorClient::new(&addr_str, None).unwrap();

        let (len0, max_items) = client.health().unwrap();
        assert_eq!(len0, 0);
        assert_eq!(max_items, MAX_FREEBAY_FEED_ITEMS as u64);

        let seller_sk = test_sk(41, Network::Regtest);
        let other_sk = test_sk(42, Network::Regtest);
        let now = 1_760_400_000;

        let l1 = make_buy_now_listing(&seller_sk, None, "Item One", now);
        let a1 = FreebayFeedArtifact::Listing(l1.clone());
        assert_eq!(
            client.submit_artifact_status(&a1).unwrap(),
            SubmitOutcome::Accepted { seq: 0 }
        );
        // Duplicate -> 409 SubmitOutcome::Duplicate
        assert_eq!(
            client.submit_artifact_status(&a1).unwrap(),
            SubmitOutcome::Duplicate
        );

        // Zero-search-leakage guard: GET /freebay/feed?keyword=Item MUST be rejected with HTTP 400!
        let (q_status, _) = client
            .http_request("GET", "/freebay/feed?keyword=Item", None)
            .unwrap();
        assert_eq!(q_status, 400);

        // Forged JSON -> HTTP 400
        let forged = a1.to_json().replace("Item One", "Item Forged");
        let (f_status, _) = client
            .http_request("POST", "/freebay/submit", Some(&forged))
            .unwrap();
        assert_eq!(f_status, 400);

        // Oversized Content-Length (> MAX_FREEBAY_REQUEST_BODY_BYTES = 65_536) -> HTTP 413
        {
            let mut s413 = TcpStream::connect(server.local_addr()).unwrap();
            s413.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let req413 = format!(
                "POST /freebay/submit HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                addr_str,
                MAX_FREEBAY_REQUEST_BODY_BYTES + 1
            );
            s413.write_all(req413.as_bytes()).unwrap();
            let mut resp413 = String::new();
            s413.read_to_string(&mut resp413).unwrap();
            assert!(resp413.starts_with("HTTP/1.1 413 "), "got: {resp413}");
        }

        // Oversized artifact JSON (> MAX_FREEBAY_ARTIFACT_JSON_BYTES = 32_768) -> HTTP 413
        let oversized_artifact = "x".repeat(MAX_FREEBAY_ARTIFACT_JSON_BYTES + 512);
        let (o_status, _) = client
            .http_request("POST", "/freebay/submit", Some(&oversized_artifact))
            .unwrap();
        assert_eq!(o_status, 413);

        // Oversized HTTP headers (> MAX_FREEBAY_HTTP_HEADER_BYTES = 8_192) -> HTTP 431
        {
            let mut s431 = TcpStream::connect(server.local_addr()).unwrap();
            s431.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let req431 = format!(
                "GET /freebay/health HTTP/1.1\r\nHost: {}\r\nX-Huge: {}\r\n\r\n",
                addr_str,
                "h".repeat(MAX_FREEBAY_HTTP_HEADER_BYTES + 64)
            );
            s431.write_all(req431.as_bytes()).unwrap();
            let mut resp431 = String::new();
            s431.read_to_string(&mut resp431).unwrap();
            assert!(resp431.starts_with("HTTP/1.1 431 "), "got: {resp431}");
        }

        // Per-signer Sybil quota: seller_sk already submitted 1 item; submit 63 more (seq 1..=63)
        // to reach MAX_FREEBAY_ITEMS_PER_SIGNER = 64, then verify the 65th fails with HTTP 429!
        for seq_u in 1..MAX_FREEBAY_ITEMS_PER_SIGNER {
            let upd = SignedListingStateUpdate::create_signed(
                &seller_sk,
                l1.listing_id,
                seq_u as u64,
                ListingLifecycleState::Active { remaining_qty: 1 },
                now + seq_u as u64,
            )
            .unwrap();
            client
                .submit_artifact(&FreebayFeedArtifact::StateUpdate(upd))
                .unwrap();
        }
        let over_quota_upd = SignedListingStateUpdate::create_signed(
            &seller_sk,
            l1.listing_id,
            999,
            ListingLifecycleState::Delisted,
            now + 999,
        )
        .unwrap();
        let over_err = client
            .submit_artifact(&FreebayFeedArtifact::StateUpdate(over_quota_upd))
            .unwrap_err();
        assert!(over_err.contains("429"), "expected 429, got: {over_err}");

        // Another independent honest signer STILL succeeds even when seller_sk hit quota!
        let l_other = make_buy_now_listing(&other_sk, None, "Other Honest Item", now);
        let seq_other = client
            .submit_artifact(&FreebayFeedArtifact::Listing(l_other))
            .unwrap();
        assert_eq!(seq_other, MAX_FREEBAY_ITEMS_PER_SIGNER as u64);

        // Incremental cursor pagination test (limit = 10 across 65 items)
        let page0 = client.fetch_feed(0, 10).unwrap();
        assert_eq!(page0.verified_artifacts.len(), 10);
        assert_eq!(page0.next_since, 10);
        assert_eq!(page0.total, 65);

        // Shut down & reload from persisted disk snapshot (re-verifying all 65 artifacts!)
        server.shutdown();
        let reloaded =
            FreebayMirrorServer::bind("127.0.0.1:0".parse().unwrap(), Some(feed_path.clone()))
                .unwrap();
        let reloaded_addr = reloaded.local_addr();
        let reloaded_client = FreebayMirrorClient::new(&reloaded_addr.to_string(), None).unwrap();
        assert_eq!(reloaded_client.health().unwrap().0, 65);

        // RFC 7686 `.onion` fail-closed without SOCKS5 + success via mock SOCKS5 ATYP=0x03 proxy!
        assert!(FreebayMirrorClient::new("freebaymarket777.onion:80", None).is_err());
        assert!(FreebayMirrorClient::new("FREEBAYMARKET777.ONION.:80", None).is_err());
        assert!(FreebayMirrorClient::new("onion:80", None).is_err());
        assert!(FreebayMirrorClient::new(
            "freebaymarket777.onion:80",
            Some("8.8.8.8:9050".parse().unwrap())
        )
        .is_err());
        assert!(FreebayMirrorServer::bind_in_memory("0.0.0.0:0".parse().unwrap()).is_err());

        let socks_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let expected_onion = "freebaymarket777.onion".to_string();
        let expected_onion_bg = expected_onion.clone();
        let proxy_thread = thread::spawn(move || {
            let (mut cs, _) = socks_listener.accept().unwrap();
            let mut g = [0u8; 3];
            cs.read_exact(&mut g).unwrap();
            assert_eq!(g, [0x05, 0x01, 0x00]);
            cs.write_all(&[0x05, 0x00]).unwrap();

            let mut hdr = [0u8; 5];
            cs.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], 0x05);
            assert_eq!(hdr[1], 0x01);
            assert_eq!(hdr[3], 0x03); // ATYP=DOMAIN (zero clearnet DNS leak!)
            let dlen = hdr[4] as usize;
            let mut dom = vec![0u8; dlen];
            cs.read_exact(&mut dom).unwrap();
            assert_eq!(std::str::from_utf8(&dom).unwrap(), expected_onion_bg);
            let mut pb = [0u8; 2];
            cs.read_exact(&mut pb).unwrap();
            assert_eq!(u16::from_be_bytes(pb), 80);

            cs.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .unwrap();

            let mut up = TcpStream::connect(reloaded_addr).unwrap();
            let mut c2 = cs.try_clone().unwrap();
            let mut u2 = up.try_clone().unwrap();
            let t = thread::spawn(move || {
                let _ = std::io::copy(&mut c2, &mut u2);
                let _ = u2.shutdown(std::net::Shutdown::Write);
            });
            let _ = std::io::copy(&mut up, &mut cs);
            let _ = cs.shutdown(std::net::Shutdown::Write);
            let _ = t.join();
        });

        let onion_client =
            FreebayMirrorClient::new(&format!("{expected_onion}:80"), Some(socks_addr)).unwrap();
        assert_eq!(onion_client.health().unwrap().0, 65);
        let _ = proxy_thread.join();
        reloaded.shutdown();
        let _ = fs::remove_file(&feed_path);

        // Disk-failure rollback test: bind first while path is NotFound, then place a regular file
        // at parent path so atomic save fails with HTTP 500 and rolls back in-memory state!
        let blocker_file =
            std::env::temp_dir().join(format!("mc_freebay_blocker_{}", hex::encode(&rnd)));
        let unwritable_feed = blocker_file.join("nested").join("feed.json");
        let broken_srv =
            FreebayMirrorServer::bind("127.0.0.1:0".parse().unwrap(), Some(unwritable_feed))
                .unwrap();
        fs::write(&blocker_file, b"not-a-dir").unwrap();
        let broken_cli = FreebayMirrorClient::new(&broken_srv.local_addr().to_string(), None).unwrap();
        let err_500 = broken_cli.submit_artifact(&a1).unwrap_err();
        assert!(err_500.contains("500"), "expected 500, got: {err_500}");
        assert_eq!(
            broken_cli.health().unwrap().0,
            0,
            "failed persistence MUST roll back in-memory mirror state"
        );
        // Once disk obstacle is cleared, the exact same artifact succeeds at seq 0 (proving zero dirty commit!)
        fs::remove_file(&blocker_file).unwrap();
        assert_eq!(broken_cli.submit_artifact(&a1).unwrap(), 0);
        broken_srv.shutdown();
        let _ = fs::remove_dir_all(&blocker_file);
    }

    #[test]
    fn adversarial_seller_cannot_release_or_preempt_authority_legal_hold_at_max_epoch() {
        let server = FreebayMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = FreebayMirrorClient::new(&server.local_addr().to_string(), None).unwrap();

        let seed_sk = test_sk(51, Network::Regtest);
        let wot_arb_sk = test_sk(52, Network::Regtest);
        let adv_arb_sk = test_sk(53, Network::Regtest);
        let seller_sk = test_sk(54, Network::Regtest);
        let now = 1_760_500_000;

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &seed_sk,
                wot_arb_sk.compressed_pubkey(),
                WotRole::Arbiter,
                AttestationKind::Vouch { weight: 100 },
                now - 100,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();

        // Listing A uses advertised_arbiter; Listing B has no advertised_arbiter (fenced by WoT WotRole::Arbiter).
        let listing_a = make_buy_now_listing(
            &seller_sk,
            Some(adv_arb_sk.compressed_pubkey()),
            "Preempted Seller Listing A",
            now - 20,
        );
        let listing_b = make_buy_now_listing(
            &seller_sk,
            None,
            "Preempted Seller Listing B",
            now - 19,
        );

        client
            .submit_artifact(&FreebayFeedArtifact::Listing(listing_a.clone()))
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::Listing(listing_b.clone()))
            .unwrap();

        // 1. Preemptive attack: seller seals TitleMinted at epoch_seq = u64::MAX on BOTH listings!
        for (listing, vid) in [(&listing_a, "VAULT-A"), (&listing_b, "VAULT-B")] {
            let mut seller_log = FreebayDcanProvenanceLog::new();
            seller_log
                .append_signed_claim(
                    &seller_sk,
                    vid.to_string(),
                    listing.listing_id,
                    listing.seller_pubkey,
                    FreebayProvenanceEventKind::TitleMinted,
                    "Seller preemptive max-epoch mint".to_string(),
                    sha256(vid.as_bytes()),
                    false,
                    now - 10,
                )
                .unwrap();
            let max_epoch_mint = seller_log.export_proof(u64::MAX, 0).unwrap();
            client
                .submit_artifact(&FreebayFeedArtifact::DcanProvenance(max_epoch_mint))
                .unwrap();
        }

        let mut dir = FreebayDirectory::new();
        let mut prov_map = BTreeMap::new();
        let rep0 =
            sync_mirror_into_directory(&client, 0, &mut dir, &mut prov_map, &wot, now).unwrap();
        assert_eq!(rep0.listings_accepted, 2);
        assert_eq!(rep0.provenance_accepted, 2);
        assert_eq!(rep0.legal_holds_active, 0);

        // 2. Both advertised_arbiter (epoch_seq = 1) and WoT WotRole::Arbiter (epoch_seq = 1) MUST still fence!
        for (arb_sk, listing, vid) in [
            (&adv_arb_sk, &listing_a, "VAULT-A"),
            (&wot_arb_sk, &listing_b, "VAULT-B"),
        ] {
            let mut arb_log = FreebayDcanProvenanceLog::new();
            arb_log
                .append_signed_claim(
                    arb_sk,
                    vid.to_string(),
                    listing.listing_id,
                    listing.seller_pubkey,
                    FreebayProvenanceEventKind::LegalHoldPlaced,
                    "Authority dispute freeze at epoch 1".to_string(),
                    sha256(b"authority-hold-1"),
                    true,
                    now + 1,
                )
                .unwrap();
            let arb_hold = arb_log.export_proof(1, 0).unwrap();
            client
                .submit_artifact(&FreebayFeedArtifact::DcanProvenance(arb_hold))
                .unwrap();
        }

        let rep1 = sync_mirror_into_directory(
            &client,
            rep0.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now + 2,
        )
        .unwrap();
        assert_eq!(rep1.provenance_accepted, 2);
        assert_eq!(rep1.legal_holds_active, 2);
        assert!(dir.is_legal_hold_fenced(&listing_a.listing_id));
        assert!(dir.is_legal_hold_fenced(&listing_b.listing_id));
        assert!(dir
            .search(&FreebaySearchQuery::default(), &wot, now + 2)
            .is_empty());
        assert!(
            ensure_provenance_clear_for_checkout(&prov_map[&listing_a.listing_id], &listing_a)
                .is_err()
        );
        assert!(
            ensure_provenance_clear_for_checkout(&prov_map[&listing_b.listing_id], &listing_b)
                .is_err()
        );

        // 3. Disputed seller attempts direct LegalHoldReleased at (epoch_seq = u64::MAX, seq = 1) -> REJECTED!
        for (listing, vid) in [(&listing_a, "VAULT-A"), (&listing_b, "VAULT-B")] {
            let mut seller_log = FreebayDcanProvenanceLog::new();
            seller_log
                .append_signed_claim(
                    &seller_sk,
                    vid.to_string(),
                    listing.listing_id,
                    listing.seller_pubkey,
                    FreebayProvenanceEventKind::TitleMinted,
                    "Seller preemptive max-epoch mint".to_string(),
                    sha256(vid.as_bytes()),
                    false,
                    now - 10,
                )
                .unwrap();
            seller_log
                .append_signed_claim(
                    &seller_sk,
                    vid.to_string(),
                    listing.listing_id,
                    listing.seller_pubkey,
                    FreebayProvenanceEventKind::LegalHoldReleased,
                    "Malicious seller attempting to lift arbiter hold".to_string(),
                    sha256(b"forged-self-release"),
                    false,
                    now + 5,
                )
                .unwrap();
            let seller_rel = seller_log.export_proof(u64::MAX, 1).unwrap();
            client
                .submit_artifact(&FreebayFeedArtifact::DcanProvenance(seller_rel))
                .unwrap();
        }

        let rep2 = sync_mirror_into_directory(
            &client,
            rep1.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now + 6,
        )
        .unwrap();
        assert_eq!(rep2.rejected, 2);
        assert_eq!(rep2.legal_holds_active, 2);
        assert!(dir.is_legal_hold_fenced(&listing_a.listing_id));
        assert!(dir.is_legal_hold_fenced(&listing_b.listing_id));

        // 4. Disputed seller attempts 2-step self-hold + self-release at (u64::MAX, seq 1 & 2) -> authority hold STILL active!
        {
            let mut seller_log = FreebayDcanProvenanceLog::new();
            seller_log
                .append_signed_claim(
                    &seller_sk,
                    "VAULT-A".to_string(),
                    listing_a.listing_id,
                    listing_a.seller_pubkey,
                    FreebayProvenanceEventKind::TitleMinted,
                    "Seller preemptive max-epoch mint".to_string(),
                    sha256(b"VAULT-A"),
                    false,
                    now - 10,
                )
                .unwrap();
            seller_log
                .append_signed_claim(
                    &seller_sk,
                    "VAULT-A".to_string(),
                    listing_a.listing_id,
                    listing_a.seller_pubkey,
                    FreebayProvenanceEventKind::LegalHoldPlaced,
                    "Seller decoy self-hold".to_string(),
                    sha256(b"decoy-self-hold"),
                    true,
                    now + 7,
                )
                .unwrap();
            seller_log
                .append_signed_claim(
                    &seller_sk,
                    "VAULT-A".to_string(),
                    listing_a.listing_id,
                    listing_a.seller_pubkey,
                    FreebayProvenanceEventKind::LegalHoldReleased,
                    "Seller decoy self-release".to_string(),
                    sha256(b"decoy-self-release"),
                    false,
                    now + 8,
                )
                .unwrap();
            let p_self_hold = seller_log.export_proof(u64::MAX, 1).unwrap();
            let p_self_rel = seller_log.export_proof(u64::MAX, 2).unwrap();
            client
                .submit_artifact(&FreebayFeedArtifact::DcanProvenance(p_self_hold))
                .unwrap();
            client
                .submit_artifact(&FreebayFeedArtifact::DcanProvenance(p_self_rel))
                .unwrap();
        }

        let rep3 = sync_mirror_into_directory(
            &client,
            rep2.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now + 9,
        )
        .unwrap();
        assert_eq!(rep3.legal_holds_active, 2);
        assert!(dir.is_legal_hold_fenced(&listing_a.listing_id));
        assert!(
            ensure_provenance_clear_for_checkout(&prov_map[&listing_a.listing_id], &listing_a)
                .is_err()
        );

        // 5. Third-party arbiter hold placed BEFORE seller mints asset_vault_id neither blocks seller's
        //    asset_vault_id nor is cleared by seller's non-hold TitleMinted!
        let listing_c =
            make_buy_now_listing(&seller_sk, None, "Early Arbiter Hold Listing C", now - 5);
        client
            .submit_artifact(&FreebayFeedArtifact::Listing(listing_c.clone()))
            .unwrap();
        let mut early_hold_log = FreebayDcanProvenanceLog::new();
        early_hold_log
            .append_signed_claim(
                &wot_arb_sk,
                "COURT-WARRANT-CASE-77".to_string(),
                listing_c.listing_id,
                listing_c.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldPlaced,
                "Pre-mint judicial hold".to_string(),
                sha256(b"warrant-77"),
                true,
                now + 10,
            )
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(
                early_hold_log.export_proof(1, 0).unwrap(),
            ))
            .unwrap();
        let mut seller_c_log = FreebayDcanProvenanceLog::new();
        seller_c_log
            .append_signed_claim(
                &seller_sk,
                "VAULT-REAL-SELLER-C".to_string(),
                listing_c.listing_id,
                listing_c.seller_pubkey,
                FreebayProvenanceEventKind::TitleMinted,
                "Seller establishes canonical vault ID".to_string(),
                sha256(b"seller-c-deed"),
                false,
                now + 11,
            )
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(
                seller_c_log.export_proof(1, 0).unwrap(),
            ))
            .unwrap();

        let rep4 = sync_mirror_into_directory(
            &client,
            rep3.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now + 12,
        )
        .unwrap();
        assert_eq!(rep4.rejected, 0);
        assert_eq!(rep4.provenance_accepted, 2);
        assert!(dir.is_legal_hold_fenced(&listing_c.listing_id));

        server.shutdown();
    }

    #[test]
    fn adversarial_stale_authority_release_replay_and_sticky_non_hold_events_keep_fence_active() {
        let server = FreebayMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = FreebayMirrorClient::new(&server.local_addr().to_string(), None).unwrap();

        let seller_sk = test_sk(61, Network::Regtest);
        let arb_sk = test_sk(62, Network::Regtest);
        let now = 1_760_600_000;
        let wot = WotGraph::new();

        let listing = make_buy_now_listing(
            &seller_sk,
            Some(arb_sk.compressed_pubkey()),
            "Sticky Hold Industrial Lathe",
            now - 50,
        );
        client
            .submit_artifact(&FreebayFeedArtifact::Listing(listing.clone()))
            .unwrap();

        // Authority prepares an older LegalHoldReleased at epoch 1 (withheld for replay attack)
        // and a intra-epoch (epoch=3, seq=0) LegalHoldReleased followed by (epoch=3, seq=1) LegalHoldPlaced!
        let mut old_rel_log = FreebayDcanProvenanceLog::new();
        old_rel_log
            .append_signed_claim(
                &arb_sk,
                "VAULT-LATHE-1".to_string(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldReleased,
                "Old epoch-1 release".to_string(),
                sha256(b"old-rel-e1"),
                false,
                now - 30,
            )
            .unwrap();
        let stale_epoch1_release = old_rel_log.export_proof(1, 0).unwrap();

        let mut epoch3_log = FreebayDcanProvenanceLog::new();
        epoch3_log
            .append_signed_claim(
                &arb_sk,
                "VAULT-LATHE-1".to_string(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldReleased,
                "Earlier seq=0 release in epoch 3".to_string(),
                sha256(b"e3-seq0-rel"),
                false,
                now - 20,
            )
            .unwrap();
        epoch3_log
            .append_signed_claim(
                &arb_sk,
                "VAULT-LATHE-1".to_string(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldPlaced,
                "Newer seq=1 active hold in epoch 3".to_string(),
                sha256(b"e3-seq1-hold"),
                true,
                now - 10,
            )
            .unwrap();
        let stale_intra_epoch_release = epoch3_log.export_proof(3, 0).unwrap();
        let newer_hold = epoch3_log.export_proof(3, 1).unwrap();

        // Publish the newer active hold (epoch=3, seq=1) first
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(newer_hold))
            .unwrap();

        let mut dir = FreebayDirectory::new();
        let mut prov_map = BTreeMap::new();
        let rep1 =
            sync_mirror_into_directory(&client, 0, &mut dir, &mut prov_map, &wot, now).unwrap();
        assert_eq!(rep1.legal_holds_active, 1);
        assert!(dir.is_legal_hold_fenced(&listing.listing_id));

        // 1. Replay BOTH older `(epoch=1, seq=0)` AND older intra-epoch `(epoch=3, seq=0)` LegalHoldReleased -> MUST NOT unfence!
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(stale_epoch1_release))
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(
                stale_intra_epoch_release,
            ))
            .unwrap();

        let rep2 = sync_mirror_into_directory(
            &client,
            rep1.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now + 5,
        )
        .unwrap();
        assert_eq!(rep2.provenance_accepted, 0);
        assert_eq!(rep2.legal_holds_active, 1);
        assert!(dir.is_legal_hold_fenced(&listing.listing_id));
        assert!(
            ensure_provenance_clear_for_checkout(&prov_map[&listing.listing_id], &listing).is_err()
        );

        // 2. Appending higher-epoch non-hold ServiceRecord (by seller) & InspectionPassed (by arbiter) MUST NOT clear the hold!
        let mut seller_srv = FreebayDcanProvenanceLog::new();
        seller_srv
            .append_signed_claim(
                &seller_sk,
                "VAULT-LATHE-1".to_string(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::ServiceRecord,
                "Spindle bearings lubricated during custody".to_string(),
                sha256(b"service-rec-1"),
                false,
                now + 10,
            )
            .unwrap();
        let mut arb_insp = FreebayDcanProvenanceLog::new();
        arb_insp
            .append_signed_claim(
                &arb_sk,
                "VAULT-LATHE-1".to_string(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::InspectionPassed,
                "Physical custody inspection verified".to_string(),
                sha256(b"insp-rec-1"),
                false,
                now + 15,
            )
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(
                seller_srv.export_proof(10, 0).unwrap(),
            ))
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(
                arb_insp.export_proof(11, 0).unwrap(),
            ))
            .unwrap();

        let rep3 = sync_mirror_into_directory(
            &client,
            rep2.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now + 20,
        )
        .unwrap();
        assert_eq!(rep3.provenance_accepted, 2);
        assert_eq!(rep3.legal_holds_active, 1);
        assert!(dir.is_legal_hold_fenced(&listing.listing_id));
        assert!(dir
            .search(&FreebaySearchQuery::default(), &wot, now + 20)
            .is_empty());
        assert!(
            ensure_provenance_clear_for_checkout(&prov_map[&listing.listing_id], &listing).is_err(),
            "provenance_map must retain active LegalHoldPlaced proof while hold remains sticky"
        );

        // 3. Strictly newer authority LegalHoldReleased at epoch 12 cleanly unfences!
        let mut release_log = FreebayDcanProvenanceLog::new();
        release_log
            .append_signed_claim(
                &arb_sk,
                "VAULT-LATHE-1".to_string(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldReleased,
                "Dispute settled; hold lifted".to_string(),
                sha256(b"final-release-e12"),
                false,
                now + 30,
            )
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(
                release_log.export_proof(12, 0).unwrap(),
            ))
            .unwrap();

        let rep4 = sync_mirror_into_directory(
            &client,
            rep3.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now + 35,
        )
        .unwrap();
        assert_eq!(rep4.legal_holds_active, 0);
        assert!(!dir.is_legal_hold_fenced(&listing.listing_id));
        assert_eq!(
            dir.search(&FreebaySearchQuery::default(), &wot, now + 35)
                .len(),
            1
        );
        ensure_provenance_clear_for_checkout(&prov_map[&listing.listing_id], &listing).unwrap();

        server.shutdown();
    }

    #[test]
    fn adversarial_rival_wot_trusted_seller_rejected_on_third_party_listing_provenance_and_holds() {
        let server = FreebayMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = FreebayMirrorClient::new(&server.local_addr().to_string(), None).unwrap();

        let seed_sk = test_sk(71, Network::Regtest);
        let rival_seller_sk = test_sk(72, Network::Regtest);
        let honest_seller_sk = test_sk(73, Network::Regtest);
        let now = 1_760_700_000;

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        // Rival merchant is TrustVerdict::Trusted ONLY under WotRole::Seller (NOT WotRole::Arbiter!)
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &seed_sk,
                rival_seller_sk.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Vouch { weight: 100 },
                now - 100,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            wot.evaluate(rival_seller_sk.compressed_pubkey(), WotRole::Seller)
                .unwrap()
                .verdict,
            TrustVerdict::Trusted
        );
        assert_ne!(
            wot.evaluate(rival_seller_sk.compressed_pubkey(), WotRole::Arbiter)
                .unwrap()
                .verdict,
            TrustVerdict::Trusted
        );

        let victim_listing =
            make_buy_now_listing(&honest_seller_sk, None, "Honest Merchant Camera", now - 20);
        client
            .submit_artifact(&FreebayFeedArtifact::Listing(victim_listing.clone()))
            .unwrap();

        // Rival WotRole::Seller attempts BOTH vault-squatting TitleMinted AND censorship LegalHoldPlaced
        let mut squat_log = FreebayDcanProvenanceLog::new();
        squat_log
            .append_signed_claim(
                &rival_seller_sk,
                "RIVAL-SQUATTED-VAULT".to_string(),
                victim_listing.listing_id,
                victim_listing.seller_pubkey,
                FreebayProvenanceEventKind::TitleMinted,
                "Rival seller attempting vault ID squat".to_string(),
                sha256(b"squat"),
                false,
                now - 10,
            )
            .unwrap();
        let mut censor_log = FreebayDcanProvenanceLog::new();
        censor_log
            .append_signed_claim(
                &rival_seller_sk,
                "RIVAL-SQUATTED-VAULT".to_string(),
                victim_listing.listing_id,
                victim_listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldPlaced,
                "Rival seller attempting competitor freeze".to_string(),
                sha256(b"censor"),
                true,
                now - 5,
            )
            .unwrap();

        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(
                squat_log.export_proof(1, 0).unwrap(),
            ))
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(
                censor_log.export_proof(2, 0).unwrap(),
            ))
            .unwrap();

        let mut dir = FreebayDirectory::new();
        let mut prov_map = BTreeMap::new();
        let rep =
            sync_mirror_into_directory(&client, 0, &mut dir, &mut prov_map, &wot, now).unwrap();
        assert_eq!(rep.listings_accepted, 1);
        assert_eq!(rep.provenance_accepted, 0);
        assert_eq!(rep.rejected, 2);
        assert_eq!(rep.legal_holds_active, 0);
        assert!(!dir.is_legal_hold_fenced(&victim_listing.listing_id));
        assert_eq!(
            dir.search(&FreebaySearchQuery::default(), &wot, now).len(),
            1
        );

        // Honest seller can still cleanly mint their canonical asset_vault_id without interference
        let mut honest_log = FreebayDcanProvenanceLog::new();
        honest_log
            .append_signed_claim(
                &honest_seller_sk,
                "HONEST-CAMERA-VAULT-01".to_string(),
                victim_listing.listing_id,
                victim_listing.seller_pubkey,
                FreebayProvenanceEventKind::TitleMinted,
                "Genuine seller vault registration".to_string(),
                sha256(b"genuine-cert"),
                false,
                now + 1,
            )
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(
                honest_log.export_proof(1, 0).unwrap(),
            ))
            .unwrap();
        let rep_honest = sync_mirror_into_directory(
            &client,
            rep.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now + 2,
        )
        .unwrap();
        assert_eq!(rep_honest.provenance_accepted, 1);
        assert_eq!(
            prov_map[&victim_listing.listing_id].claim.asset_vault_id,
            "HONEST-CAMERA-VAULT-01"
        );

        server.shutdown();
    }

    #[test]
    fn adversarial_alternate_valid_ecdsa_nonce_issuer_sig_fails_dcan_merkle_proof_and_event_parity()
    {
        use mastercoin_tx::crypto::{ecdsa_adaptor_decrypt, ecdsa_adaptor_sign};

        let seller_sk = test_sk(81, Network::Regtest);
        let issuer_sk = test_sk(82, Network::Regtest);
        let adaptor_sk = test_sk(83, Network::Regtest);
        let listing = make_buy_now_listing(&seller_sk, None, "Gold Bullion Bar", 1_760_800_000);

        // 1. Strict active_legal_hold parity for all 6 FreebayProvenanceEventKind variants
        for non_hold_kind in [
            FreebayProvenanceEventKind::TitleMinted,
            FreebayProvenanceEventKind::InspectionPassed,
            FreebayProvenanceEventKind::ServiceRecord,
            FreebayProvenanceEventKind::WarrantyIssued,
            FreebayProvenanceEventKind::LegalHoldReleased,
        ] {
            assert!(
                FreebayDcanProvenanceClaim::create_signed(
                    &issuer_sk,
                    0,
                    GENESIS_FREEBAY_DCAN_CHAIN_HASH.to_string(),
                    "VAULT-AU-1".to_string(),
                    listing.listing_id,
                    listing.seller_pubkey,
                    non_hold_kind,
                    "Mismatched active_legal_hold=true".to_string(),
                    sha256(b"ev"),
                    true,
                    1_760_800_010,
                )
                .is_err(),
                "{:?} with active_legal_hold=true MUST be rejected",
                non_hold_kind
            );
        }
        assert!(FreebayDcanProvenanceClaim::create_signed(
            &issuer_sk,
            0,
            GENESIS_FREEBAY_DCAN_CHAIN_HASH.to_string(),
            "VAULT-AU-1".to_string(),
            listing.listing_id,
            listing.seller_pubkey,
            FreebayProvenanceEventKind::LegalHoldPlaced,
            "Mismatched active_legal_hold=false".to_string(),
            sha256(b"ev"),
            false,
            1_760_800_010,
        )
        .is_err());

        // 2. Alternate valid low-S DER ECDSA signature nonce MUST break canonical_chain_hash_hex & L1 Merkle verification!
        let mut log = FreebayDcanProvenanceLog::new();
        log.append_signed_claim(
            &issuer_sk,
            "VAULT-AU-1".to_string(),
            listing.listing_id,
            listing.seller_pubkey,
            FreebayProvenanceEventKind::TitleMinted,
            "Assay serial sealed in L1 DCAN".to_string(),
            sha256(b"assay-cert"),
            false,
            1_760_800_020,
        )
        .unwrap();
        let proof = log.export_proof(1, 0).unwrap();
        verify_freebay_dcan_provenance_proof(&proof, Some(&listing)).unwrap();

        let digest = proof.claim.signing_digest().unwrap();
        let mut adaptor_scalar = [0u8; 32];
        adaptor_scalar[0] = 0x42;
        adaptor_scalar[31] = 83;
        let adaptor_point = adaptor_sk.compressed_pubkey();
        let pre_sig = ecdsa_adaptor_sign(&issuer_sk, &digest, &adaptor_point).unwrap();
        let alt_valid_der = ecdsa_adaptor_decrypt(
            &issuer_sk.compressed_pubkey(),
            &digest,
            &adaptor_point,
            &pre_sig,
            &adaptor_scalar,
        )
        .unwrap();
        assert_ne!(alt_valid_der, proof.claim.issuer_sig);

        let mut mutated_sig_proof = proof.clone();
        mutated_sig_proof.claim.issuer_sig = alt_valid_der;
        // Signature itself is 100% valid BIP-66 low-S DER over the exact same claim fields:
        mutated_sig_proof.claim.verify_signature().unwrap();
        // Yet verify_freebay_dcan_provenance_proof MUST fail closed because issuer_sig is bound into canonical_chain_hash_hex()!
        assert!(verify_freebay_dcan_provenance_proof(&mutated_sig_proof, Some(&listing)).is_err());
        assert!(verify_freebay_dcan_provenance_proof(&mutated_sig_proof, None).is_err());
    }

    #[test]
    fn adversarial_malicious_mirror_inflated_next_since_and_oversized_page_rejected() {
        let seller_sk = test_sk(91, Network::Regtest);
        let l1 = make_buy_now_listing(&seller_sk, None, "Honest Item 1", 1_760_900_000);
        let l2 = make_buy_now_listing(&seller_sk, None, "Honest Item 2", 1_760_900_001);
        let j1 = FreebayFeedArtifact::Listing(l1).to_json();
        let j2 = FreebayFeedArtifact::Listing(l2).to_json();

        let spawn_mock_mirror = |resp_body: String| -> String {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = [0u8; 1024];
                    let _ = stream.read(&mut req_buf);
                    let _ = write_http_json(&mut stream, 200, "OK", &resp_body);
                }
            });
            addr
        };

        // 1. Inflated `next_since` (returns 1 item at since=0, claims total=5 & next_since=5 to skip 4 items!)
        let inflated_addr = spawn_mock_mirror(format!(
            "{{\"ok\":true,\"since\":0,\"next_since\":5,\"total\":5,\"artifacts\":[{j1}]}}"
        ));
        let inflated_cli = FreebayMirrorClient::new(&inflated_addr, None).unwrap();
        let err_inflated = inflated_cli.fetch_feed(0, 10).unwrap_err();
        assert!(
            err_inflated.contains("inconsistent next_since"),
            "got: {err_inflated}"
        );

        // 2. Oversized page (`arr.len() == 2 > clamped_limit == 1`)
        let over_limit_addr = spawn_mock_mirror(format!(
            "{{\"ok\":true,\"since\":0,\"next_since\":2,\"total\":2,\"artifacts\":[{j1},{j2}]}}"
        ));
        let over_limit_cli = FreebayMirrorClient::new(&over_limit_addr, None).unwrap();
        let err_over = over_limit_cli.fetch_feed(0, 1).unwrap_err();
        assert!(
            err_over.contains("exceeding requested limit"),
            "got: {err_over}"
        );

        // 3. Out-of-range `since > total` with inconsistent `next_since != total`
        let oor_addr = spawn_mock_mirror(
            "{\"ok\":true,\"since\":10,\"next_since\":2,\"total\":3,\"artifacts\":[]}".to_string(),
        );
        let oor_cli = FreebayMirrorClient::new(&oor_addr, None).unwrap();
        let err_oor = oor_cli.fetch_feed(10, 10).unwrap_err();
        assert!(
            err_oor.contains("out-of-range page"),
            "got: {err_oor}"
        );
    }

    #[test]
    fn property_vault_listing_json_cross_binding_equivocation_and_max_epoch_authority_fence() {
        use crate::freebay::RECORD_CONTRACT_DCAN_PROFILE;

        let server = FreebayMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = FreebayMirrorClient::new(&server.local_addr().to_string(), None).unwrap();

        let seed_sk = test_sk(101, Network::Regtest);
        let wot_arb_sk = test_sk(102, Network::Regtest);
        let adv_arb_sk = test_sk(103, Network::Regtest);
        let seller_sk = test_sk(104, Network::Regtest);
        let now = 1_761_000_000;

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
            .unwrap();
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &seed_sk,
                wot_arb_sk.compressed_pubkey(),
                WotRole::Arbiter,
                AttestationKind::Vouch { weight: 100 },
                now - 100,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();

        // 1. Two-phase PropertyVault listing creation: mint genesis TitleMinted at epoch 5,
        //    bind exact 65-byte DCAN anchor + l1_anchor_txid into SignedFreebayListing, roundtrip JSON!
        let mut listing = make_buy_now_listing(
            &seller_sk,
            Some(adv_arb_sk.compressed_pubkey()),
            "1988 CNC Coordinate Measuring Machine",
            now - 30,
        );
        let mut log_e5 = FreebayDcanProvenanceLog::new();
        log_e5
            .append_signed_claim(
                &seller_sk,
                "VAULT-CMM-1988-01".to_string(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::TitleMinted,
                "Genesis metrology calibration title deed".to_string(),
                sha256(b"cmm-deed-v1"),
                false,
                now - 25,
            )
            .unwrap();
        let anchor_e5 = log_e5.seal_anchor(5).unwrap();
        let mut anchor_e5_bytes = [0u8; 65];
        anchor_e5_bytes.copy_from_slice(&anchor_e5.encode().unwrap());
        let proof_e5 = log_e5.export_proof(5, 0).unwrap();

        let pv = FreebayPropertyVaultBinding::new(
            "VAULT-CMM-1988-01".to_string(),
            anchor_e5_bytes,
            Some([0x3b; 32]),
        )
        .unwrap();
        listing
            .set_property_vault(&seller_sk, Some(pv))
            .expect("bind PropertyVault into listing");

        let listing_art = FreebayFeedArtifact::Listing(listing.clone());
        let listing_json = listing_art.to_json();
        assert!(listing_json.contains("\"property_vault\":{\"asset_vault_id\":\"VAULT-CMM-1988-01\""));
        let decoded_art =
            FreebayFeedArtifact::from_verified_json(&listing_json).expect("roundtrip PV listing");
        assert_eq!(decoded_art, listing_art);

        // Also roundtrip RecordContract DCAN profile (`"mastercoin-record-contract/v1"`) with `l1_anchor_txid: None`
        let rc_anchor = DuctorL1Anchor {
            epoch_seq: 2,
            entry_count: 1,
            merkle_root: sha256(b"record-contract-v1-root"),
            profile_digest: ductor_profile_digest(RECORD_CONTRACT_DCAN_PROFILE),
        };
        let mut rc_bytes = [0u8; 65];
        rc_bytes.copy_from_slice(&rc_anchor.encode().unwrap());
        let mut rc_listing = make_buy_now_listing(&seller_sk, None, "RecordContract Deed", now - 28);
        rc_listing
            .set_property_vault(
                &seller_sk,
                Some(
                    FreebayPropertyVaultBinding::new("VAULT-RC-DEED-9".into(), rc_bytes, None)
                        .unwrap(),
                ),
            )
            .unwrap();
        let rc_art = FreebayFeedArtifact::Listing(rc_listing.clone());
        assert_eq!(
            FreebayFeedArtifact::from_verified_json(&rc_art.to_json()).unwrap(),
            rc_art
        );

        // JSON negative guards: tampered asset_vault_id, uppercase hex, unknown field inside property_vault
        let tampered_vid_json = listing_json.replace("VAULT-CMM-1988-01", "VAULT-CMM-1988-99");
        assert!(FreebayFeedArtifact::from_verified_json(&tampered_vid_json).is_err());
        let upper_txid_json = listing_json.replace(&"3b".repeat(32), &"3B".repeat(32));
        assert!(FreebayFeedArtifact::from_verified_json(&upper_txid_json).is_err());
        let extra_field_json = listing_json.replace(
            "\"asset_vault_id\":\"VAULT-CMM-1988-01\"",
            "\"extra\":1,\"asset_vault_id\":\"VAULT-CMM-1988-01\"",
        );
        assert!(FreebayFeedArtifact::from_verified_json(&extra_field_json).is_err());

        // 2. Cross-binding in `verify_freebay_dcan_provenance_proof`:
        //    - Exact pinned epoch=5 proof passes!
        verify_freebay_dcan_provenance_proof(&proof_e5, Some(&listing))
            .expect("pinned epoch=5 proof must verify against listing");

        //    - Higher epoch=6 seller proof with same asset_vault_id passes!
        let mut log_e6 = log_e5.clone();
        log_e6
            .append_signed_claim(
                &seller_sk,
                "VAULT-CMM-1988-01".to_string(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::ServiceRecord,
                "Annual laser interferometer calibration".to_string(),
                sha256(b"cmm-cal-v2"),
                false,
                now - 20,
            )
            .unwrap();
        let proof_e6 = log_e6.export_proof(6, 1).unwrap();
        verify_freebay_dcan_provenance_proof(&proof_e6, Some(&listing))
            .expect("higher epoch=6 seller proof must verify");

        //    - Adversarial: seller attaches proof with mismatched `asset_vault_id` -> REJECTED!
        let mut wrong_vault_log = FreebayDcanProvenanceLog::new();
        wrong_vault_log
            .append_signed_claim(
                &seller_sk,
                "BAIT-AND-SWITCH-VAULT-999".to_string(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::TitleMinted,
                "Seller attempting vault swap".to_string(),
                sha256(b"bait"),
                false,
                now - 19,
            )
            .unwrap();
        let wrong_vault_proof = wrong_vault_log.export_proof(10, 0).unwrap();
        assert!(
            verify_freebay_dcan_provenance_proof(&wrong_vault_proof, Some(&listing)).is_err(),
            "vault-swap bait-and-switch MUST fail closed"
        );

        //    - Adversarial: seller attaches proof at lower epoch=4 (< pinned epoch=5) -> REJECTED!
        let stale_epoch4_proof = log_e5.export_proof(4, 0).unwrap();
        assert!(
            verify_freebay_dcan_provenance_proof(&stale_epoch4_proof, Some(&listing)).is_err(),
            "seller proof below listing.property_vault epoch_seq MUST fail closed"
        );

        //    - Adversarial: seller attaches equivocating `merkle_root` at equal pinned epoch=5 -> REJECTED!
        let mut equiv_log = FreebayDcanProvenanceLog::new();
        equiv_log
            .append_signed_claim(
                &seller_sk,
                "VAULT-CMM-1988-01".to_string(),
                listing.listing_id,
                listing.seller_pubkey,
                FreebayProvenanceEventKind::TitleMinted,
                "Equivocating shadow history at pinned epoch 5".to_string(),
                sha256(b"shadow-deed"),
                false,
                now - 25,
            )
            .unwrap();
        let equiv_e5_proof = equiv_log.export_proof(5, 0).unwrap();
        assert!(
            verify_freebay_dcan_provenance_proof(&equiv_e5_proof, Some(&listing)).is_err(),
            "seller equivocating merkle_root at pinned epoch_seq MUST fail closed"
        );

        // 3. Adversarial: seller pins `epoch_seq = u64::MAX` inside `listing.property_vault`,
        //    yet an authority `LegalHoldPlaced` at `epoch_seq = 1` STILL fences the listing!
        let max_ep_anchor = DuctorL1Anchor {
            epoch_seq: u64::MAX,
            entry_count: 1,
            merkle_root: sha256(b"seller-max-epoch-vault"),
            profile_digest: ductor_profile_digest(RECORD_CONTRACT_DCAN_PROFILE),
        };
        let mut max_ep_bytes = [0u8; 65];
        max_ep_bytes.copy_from_slice(&max_ep_anchor.encode().unwrap());
        let mut max_ep_listing = make_buy_now_listing(
            &seller_sk,
            None,
            "Max-Epoch Immunity Attempt Listing",
            now - 15,
        );
        max_ep_listing
            .set_property_vault(
                &seller_sk,
                Some(
                    FreebayPropertyVaultBinding::new(
                        "VAULT-MAX-EP-01".into(),
                        max_ep_bytes,
                        Some([0xee; 32]),
                    )
                    .unwrap(),
                ),
            )
            .unwrap();

        let mut auth_hold_log = FreebayDcanProvenanceLog::new();
        auth_hold_log
            .append_signed_claim(
                &wot_arb_sk,
                "VAULT-MAX-EP-01".to_string(),
                max_ep_listing.listing_id,
                max_ep_listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldPlaced,
                "Judicial freeze at epoch 1 defeats seller u64::MAX PropertyVault pin".to_string(),
                sha256(b"court-freeze-e1"),
                true,
                now - 5,
            )
            .unwrap();
        let auth_hold_e1 = auth_hold_log.export_proof(1, 0).unwrap();
        verify_freebay_dcan_provenance_proof(&auth_hold_e1, Some(&max_ep_listing))
            .expect("authority LegalHoldPlaced at epoch 1 must verify despite seller u64::MAX pin");

        client
            .submit_artifact(&FreebayFeedArtifact::Listing(listing.clone()))
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(proof_e5))
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(wrong_vault_proof))
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(equiv_e5_proof))
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::Listing(max_ep_listing.clone()))
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(auth_hold_e1))
            .unwrap();

        let mut dir = FreebayDirectory::new();
        let mut prov_map = BTreeMap::new();
        let rep = sync_mirror_into_directory(&client, 0, &mut dir, &mut prov_map, &wot, now)
            .expect("sync mirror");
        assert_eq!(rep.listings_accepted, 2);
        assert_eq!(rep.provenance_accepted, 2);
        assert_eq!(rep.rejected, 2); // wrong_vault_proof + equiv_e5_proof rejected!
        assert_eq!(rep.legal_holds_active, 1);
        assert!(dir.is_legal_hold_fenced(&max_ep_listing.listing_id));
        assert!(!dir.is_legal_hold_fenced(&listing.listing_id));

        let hits = dir.search(&FreebaySearchQuery::default(), &wot, now);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].listing.listing_id, listing.listing_id);
        assert!(hits[0].has_property_vault);

        // 4. R2 informational note: when a third-party `WotRole::Arbiter` that issued `latest_clear_proof`
        //    is later revoked in WoT, `prune_revoked_authorities` clears `latest_clear_proof = None`!
        client
            .submit_artifact(&FreebayFeedArtifact::Listing(rc_listing.clone()))
            .unwrap();
        let mut arb_insp_log = FreebayDcanProvenanceLog::new();
        arb_insp_log
            .append_signed_claim(
                &wot_arb_sk,
                "VAULT-RC-DEED-9".to_string(),
                rc_listing.listing_id,
                rc_listing.seller_pubkey,
                FreebayProvenanceEventKind::InspectionPassed,
                "Third-party arbiter inspection clearance".to_string(),
                sha256(b"arb-insp"),
                false,
                now - 2,
            )
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(
                arb_insp_log.export_proof(1, 0).unwrap(),
            ))
            .unwrap();

        let rep_insp = sync_mirror_into_directory(
            &client,
            rep.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now,
        )
        .unwrap();
        assert_eq!(rep_insp.provenance_accepted, 1);
        assert!(prov_map.contains_key(&rc_listing.listing_id));

        // Now seed revokes `wot_arb_sk` -> next sync prunes both `wot_arb_sk`'s hold on `max_ep_listing`
        // AND `wot_arb_sk`'s `latest_clear_proof` on `rc_listing`, while preserving seller's proof on `listing`!
        wot.ingest_attestation(
            WotAttestation::create_signed(
                &seed_sk,
                wot_arb_sk.compressed_pubkey(),
                WotRole::Arbiter,
                AttestationKind::Revoke {
                    reason_hash: sha256(b"Compromised third-party arbiter key"),
                },
                now + 1,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();

        let rep_pruned = sync_mirror_into_directory(
            &client,
            rep_insp.next_since,
            &mut dir,
            &mut prov_map,
            &wot,
            now + 2,
        )
        .unwrap();
        assert_eq!(rep_pruned.legal_holds_active, 0);
        assert!(
            !prov_map.contains_key(&rc_listing.listing_id),
            "revoked third-party arbiter's latest_clear_proof MUST be cleared to None"
        );
        assert!(
            prov_map.contains_key(&listing.listing_id),
            "unrevoked seller's latest_clear_proof MUST remain intact"
        );

        // NB-2: JSON wire uppercase `dcan_anchor_hex` rejected
        let anchor_hex_lower = listing.property_vault.as_ref().unwrap().anchor_hex();
        let anchor_hex_upper = anchor_hex_lower.to_ascii_uppercase();
        let upper_anchor_json = listing_json.replace(&anchor_hex_lower, &anchor_hex_upper);
        assert!(
            FreebayFeedArtifact::from_verified_json(&upper_anchor_json).is_err(),
            "uppercase dcan_anchor_hex MUST be rejected on JSON wire"
        );

        // BLOCKING-1 & NB-1 regression:
        // (a) Seller re-signs the SAME `listing_id` swapping `property_vault.asset_vault_id` to `"VAULT-SWAP-B"`,
        //     yet an advertised arbiter's `LegalHoldPlaced` under judicial warrant ID `"COURT-WARRANT-77"`
        //     still passes `verify_freebay_dcan_provenance_proof` and fences `listing_id` on fresh mirrors/buyers!
        let swap_arb_sk = test_sk(191, Network::Regtest);
        let mut swap_listing = make_buy_now_listing(
            &seller_sk,
            Some(swap_arb_sk.compressed_pubkey()),
            "Twin Vault Swap Test Asset",
            now - 15,
        );
        let orig_lid = swap_listing.listing_id;
        swap_listing
            .set_property_vault(
                &seller_sk,
                Some(
                    FreebayPropertyVaultBinding::new("VAULT-SWAP-B".into(), rc_bytes, None)
                        .unwrap(),
                ),
            )
            .unwrap();
        assert_eq!(swap_listing.listing_id, orig_lid);

        let mut warrant_hold_log = FreebayDcanProvenanceLog::new();
        warrant_hold_log
            .append_signed_claim(
                &swap_arb_sk,
                "COURT-WARRANT-77".to_string(),
                orig_lid,
                swap_listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldPlaced,
                "Judicial seizure warrant on disputed serial".to_string(),
                sha256(b"warrant-77"),
                true,
                now - 10,
            )
            .unwrap();
        let warrant_hold_proof = warrant_hold_log.export_proof(1, 0).unwrap();
        verify_freebay_dcan_provenance_proof(&warrant_hold_proof, Some(&swap_listing))
            .expect("authority LegalHoldPlaced with warrant ID must not be blocked by seller vault ID");

        let mut dir2 = FreebayDirectory::new();
        let mut prov_map2 = BTreeMap::new();
        client
            .submit_artifact(&FreebayFeedArtifact::Listing(swap_listing.clone()))
            .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(
                warrant_hold_proof.clone(),
            ))
            .unwrap();
        let rep_swap = sync_mirror_into_directory(
            &client,
            rep_pruned.next_since,
            &mut dir2,
            &mut prov_map2,
            &wot,
            now + 3,
        )
        .unwrap();
        assert_eq!(rep_swap.listings_accepted, 1);
        assert_eq!(rep_swap.provenance_accepted, 1);
        assert!(
            dir2.is_legal_hold_fenced(&orig_lid),
            "seller asset_vault_id swap MUST NOT defeat authority LegalHoldPlaced"
        );
        assert!(ensure_provenance_clear_for_checkout_with_wot(
            &warrant_hold_proof,
            &swap_listing,
            &wot
        )
        .is_err());

        // Matching authority `LegalHoldReleased` under `"COURT-WARRANT-77"` cleanly lifts the hold
        warrant_hold_log
            .append_signed_claim(
                &swap_arb_sk,
                "COURT-WARRANT-77".to_string(),
                orig_lid,
                swap_listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldReleased,
                "Judicial warrant lifted after title verification".to_string(),
                sha256(b"warrant-77-clear"),
                false,
                now - 5,
            )
            .unwrap();
        let warrant_rel_proof = warrant_hold_log.export_proof(2, 1).unwrap();
        verify_freebay_dcan_provenance_proof(&warrant_rel_proof, Some(&swap_listing))
            .expect("authority LegalHoldReleased with warrant ID must verify");
        ensure_provenance_clear_for_checkout_with_wot(&warrant_rel_proof, &swap_listing, &wot)
            .expect("authorized arbiter release must pass WoT checkout gate");

        // NB-1: Unvouched stranger key forging a `TitleMinted` / `LegalHoldReleased` fails `ensure_provenance_clear_for_checkout_with_wot`
        let stranger_sk = test_sk(192, Network::Regtest);
        let mut stranger_log = FreebayDcanProvenanceLog::new();
        stranger_log
            .append_signed_claim(
                &stranger_sk,
                "COURT-WARRANT-77".to_string(),
                orig_lid,
                swap_listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldReleased,
                "Unvouched stranger attempting hold clearance".to_string(),
                sha256(b"fake-clear"),
                false,
                now - 4,
            )
            .unwrap();
        let stranger_proof = stranger_log.export_proof(1, 0).unwrap();
        assert!(
            ensure_provenance_clear_for_checkout_with_wot(&stranger_proof, &swap_listing, &wot)
                .is_err(),
            "unvouched third-party issuer MUST fail standalone WoT checkout gate"
        );

        server.shutdown();
    }

    #[test]
    fn mirror_sealed_listing_and_mscm1_stealth_envelope_relay_cursor_sync_and_bounded_eviction() {
        use crate::freebay_privacy::{
            SealedListingBucket, MSCM1_BUCKET_16K_TOTAL_BYTES, MSCM1_BUCKET_2K_TOTAL_BYTES,
            MSCM1_MAGIC, MSCM1_VERSION_V1,
        };

        let server = FreebayMirrorServer::bind_in_memory("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = FreebayMirrorClient::new(&server.local_addr().to_string(), None).unwrap();

        let seller_sk = test_sk(111, Network::Regtest);
        let now = unix_now_secs();
        let circle_a = CircleListingKey::from_bytes([0x51; 32]).unwrap();
        let circle_b = CircleListingKey::from_bytes([0x52; 32]).unwrap();
        let outsider_circle = CircleListingKey::from_bytes([0x53; 32]).unwrap();

        // 1. Cleartext TrustedCircle or DirectSubaddressOnly listing MUST be rejected by POST /freebay/submit!
        let mut circle_listing =
            make_buy_now_listing(&seller_sk, None, "VIP Circle Precision Gyroscope", now - 5);
        circle_listing
            .set_visibility(&seller_sk, ListingVisibility::TrustedCircle)
            .unwrap();
        let (leak_status, leak_body) = client
            .http_request(
                "POST",
                "/freebay/submit",
                Some(&FreebayFeedArtifact::Listing(circle_listing.clone()).to_json()),
            )
            .unwrap();
        assert_eq!(leak_status, 400, "cleartext leak must fail: {leak_body}");

        // 2. Seal under `circle_a` (16 KiB bucket) and `circle_b` (4 KiB bucket) and relay via POST /freebay/sealed-listing!
        let sealed_a_16k = SealedFreebayListing::seal(
            &circle_listing,
            circle_a.as_bytes(),
            Some(SealedListingBucket::Bucket16K),
            now,
        )
        .unwrap();
        let mut other_circle_listing =
            make_buy_now_listing(&seller_sk, None, "Other Circle Spectrometer", now - 4);
        other_circle_listing
            .set_visibility(&seller_sk, ListingVisibility::TrustedCircle)
            .unwrap();
        let sealed_b_4k = SealedFreebayListing::seal(
            &other_circle_listing,
            circle_b.as_bytes(),
            Some(SealedListingBucket::Bucket4K),
            now,
        )
        .unwrap();

        assert_eq!(client.submit_sealed_listing(&sealed_a_16k).unwrap(), 0);
        assert_eq!(client.submit_sealed_listing(&sealed_b_4k).unwrap(), 1);

        // 3. Submit both a 3,216B (0x01) AND a full 17,552B (0x03, ~35.3 KiB JSON) MSCM1 StealthCommEnvelope
        //    to POST /freebay/stealth-envelope!
        let make_mscm1 = |bucket_code: u8, len: usize, fill: u8| -> Vec<u8> {
            let mut env = vec![fill; len];
            env[0..5].copy_from_slice(MSCM1_MAGIC);
            env[5] = MSCM1_VERSION_V1;
            env[6] = bucket_code;
            env
        };
        let env_2k = make_mscm1(0x01, MSCM1_BUCKET_2K_TOTAL_BYTES, 0xaa);
        let env_16k = make_mscm1(0x03, MSCM1_BUCKET_16K_TOTAL_BYTES, 0xbb);
        assert_eq!(
            client
                .submit_stealth_envelope(now - 3, now + 3_600, &env_2k)
                .unwrap(),
            2
        );
        assert_eq!(
            client
                .submit_stealth_envelope(now - 2, now + 7_200, &env_16k)
                .unwrap(),
            3
        );

        // Malformed MSCM1 (bad magic, bad bucket length, expired, or future clock skew) rejected with HTTP 400!
        let mut bad_env = env_2k.clone();
        bad_env[0] = b'X';
        let bad_payload = format!(
            "{{\"artifact_kind\":\"stealth_envelope\",\"envelope_id_hex\":\"{}\",\"created_at_unix\":{},\"expires_at_unix\":{},\"envelope_hex\":\"{}\"}}",
            hex::encode(&sha256(&bad_env)),
            now - 1,
            now + 600,
            hex::encode(&bad_env)
        );
        let (bad_st, _) = client
            .http_request("POST", "/freebay/stealth-envelope", Some(&bad_payload))
            .unwrap();
        assert_eq!(bad_st, 400);

        let expired_payload = format!(
            "{{\"artifact_kind\":\"stealth_envelope\",\"envelope_id_hex\":\"{}\",\"created_at_unix\":{},\"expires_at_unix\":{},\"envelope_hex\":\"{}\"}}",
            hex::encode(&sha256(&env_2k)),
            now - 600,
            now - 1,
            hex::encode(&env_2k)
        );
        let (exp_st, _) = client
            .http_request("POST", "/freebay/stealth-envelope", Some(&expired_payload))
            .unwrap();
        assert_eq!(exp_st, 400);

        // 4. Sync via `GET /freebay/feed?cursor=0` with `circle_a`:
        //    - Unseals `sealed_a_16k` into local directory (`listings_accepted == 1`),
        //    - Skips `sealed_b_4k` (`Ok(None)`),
        //    - Collects both `StealthCommEnvelope`s for O(1) view-key scanning!
        let page_cursor = client.fetch_feed_cursor(0, 10).unwrap();
        assert_eq!(page_cursor.verified_artifacts.len(), 4);
        assert_eq!(page_cursor.next_since, 4);

        let wot = WotGraph::new();
        let mut dir_member_a = FreebayDirectory::new();
        let mut prov_a = BTreeMap::new();
        let mut collected_stealth = Vec::new();
        let rep_a = sync_mirror_into_directory_with_privacy(
            &client,
            0,
            &mut dir_member_a,
            &mut prov_a,
            std::slice::from_ref(&circle_a),
            Some(&mut collected_stealth),
            &wot,
            now,
        )
        .unwrap();
        assert_eq!(rep_a.sealed_listings_observed, 2);
        assert_eq!(rep_a.sealed_listings_unsealed, 1);
        assert_eq!(rep_a.listings_accepted, 1);
        assert_eq!(rep_a.stealth_envelopes_observed, 2);
        assert_eq!(collected_stealth.len(), 2);
        let hits_a = dir_member_a.search(&FreebaySearchQuery::default(), &wot, now);
        assert_eq!(hits_a.len(), 1);
        assert_eq!(hits_a[0].listing.title, "VIP Circle Precision Gyroscope");

        // Outsider without `circle_a` or `circle_b` sees 0 listings!
        let mut dir_outsider = FreebayDirectory::new();
        let mut prov_out = BTreeMap::new();
        let rep_out = sync_mirror_into_directory_with_privacy(
            &client,
            0,
            &mut dir_outsider,
            &mut prov_out,
            &[outsider_circle],
            None,
            &wot,
            now,
        )
        .unwrap();
        assert_eq!(rep_out.sealed_listings_observed, 2);
        assert_eq!(rep_out.sealed_listings_unsealed, 0);
        assert_eq!(rep_out.listings_accepted, 0);

        // 5. Verify deterministic bounded storage eviction (`MAX_MIRROR_SEALED_LISTINGS = 512`,
        //    `MAX_MIRROR_STEALTH_ENVELOPES = 1_024`) and expiry pruning in `FreebayMirrorState`!
        let mut st = FreebayMirrorState::default();
        for i in 0..(MAX_MIRROR_SEALED_LISTINGS + 5) {
            let mut s = sealed_b_4k.clone();
            s.created_at_unix = 1_000 + i as u64;
            s.expires_at_unix = 2_000 + i as u64;
            s.nonce[0..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            st.push_verified_at(&FreebayFeedArtifact::SealedListing(s), Some(1_000))
                .unwrap();
        }
        assert_eq!(st.sealed_listing_count(), MAX_MIRROR_SEALED_LISTINGS);
        // Earliest 5 entries (`expires_at_unix` 2000..=2004) were deterministically evicted; first survivor has expires_at_unix == 2005!
        match st.entries[0].retention {
            MirrorEntryRetention::SealedListing {
                expires_at_unix, ..
            } => assert_eq!(expires_at_unix, 2_005),
            other => panic!("unexpected retention: {other:?}"),
        }

        for i in 0..(MAX_MIRROR_STEALTH_ENVELOPES + 3) {
            let mut env = vec![0u8; MSCM1_BUCKET_2K_TOTAL_BYTES];
            env[0..5].copy_from_slice(MSCM1_MAGIC);
            env[5] = MSCM1_VERSION_V1;
            env[6] = 0x01;
            env[16..24].copy_from_slice(&(i as u64).to_be_bytes());
            let id_hex = hex::encode(&sha256(&env));
            st.push_verified_at(
                &FreebayFeedArtifact::StealthCommEnvelope {
                    envelope_id_hex: id_hex,
                    created_at_unix: 1_000 + i as u64,
                    expires_at_unix: 5_000 + i as u64,
                    envelope_bytes: env,
                },
                Some(1_000),
            )
            .unwrap();
        }
        assert_eq!(st.stealth_envelope_count(), MAX_MIRROR_STEALTH_ENVELOPES);
        assert_eq!(st.sealed_listing_count(), MAX_MIRROR_SEALED_LISTINGS);

        server.shutdown();
    }

    #[test]
    fn blocking2_and_hardening4_monotonic_seq_eviction_never_skips_legal_hold_and_rejects_leaked_cleartext_circle_listing()
    {
        use crate::freebay_privacy::{
            SealedListingBucket, MSCM1_BUCKET_2K_TOTAL_BYTES, MSCM1_MAGIC, MSCM1_VERSION_V1,
        };
        use std::sync::atomic::AtomicU64;

        let now = 1_790_000_000u64;
        let mock_clock = Arc::new(AtomicU64::new(now));
        let clk_for_server = Arc::clone(&mock_clock);
        let server = FreebayMirrorServer::bind_with_clock(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Arc::new(move || clk_for_server.load(Ordering::SeqCst)),
        )
        .unwrap();
        let client = FreebayMirrorClient::new(&server.local_addr().to_string(), None).unwrap();

        let seed_sk = test_sk(121, Network::Regtest);
        let arb_sk = test_sk(122, Network::Regtest);
        let seller_sk = test_sk(123, Network::Regtest);

        let mut wot = WotGraph::new();
        wot.add_trusted_seed(seed_sk.compressed_pubkey(), 100)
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

        let circle_key = CircleListingKey::from_bytes([0x66; 32]).unwrap();

        // 1. Spammer posts initial SealedListings + short-TTL (10s) StealthEnvelopes, and seller posts target Listing!
        let mut spam_circle_listing =
            make_buy_now_listing(&seller_sk, None, "Spam Circle Item", now - 20);
        spam_circle_listing
            .set_visibility(&seller_sk, ListingVisibility::TrustedCircle)
            .unwrap();
        for i in 0..8u64 {
            let mut nonce = [0x11u8; 16];
            nonce[0..8].copy_from_slice(&(i + 1).to_be_bytes());
            let s = SealedFreebayListing::seal_with_nonce(
                &spam_circle_listing,
                circle_key.as_bytes(),
                nonce,
                Some(SealedListingBucket::Bucket4K),
                now,
            )
            .unwrap();
            client.submit_sealed_listing(&s).unwrap();
        }
        for i in 0..4u64 {
            let mut env = vec![0u8; MSCM1_BUCKET_2K_TOTAL_BYTES];
            env[0..5].copy_from_slice(MSCM1_MAGIC);
            env[5] = MSCM1_VERSION_V1;
            env[6] = 0x01;
            env[16..24].copy_from_slice(&i.to_be_bytes());
            client
                .submit_stealth_envelope(now, now + 10, &env)
                .unwrap();
        }

        let target_listing = make_buy_now_listing(
            &seller_sk,
            Some(arb_sk.compressed_pubkey()),
            "High-Value Industrial Lathe",
            now - 10,
        );
        client
            .submit_artifact(&FreebayFeedArtifact::Listing(target_listing.clone()))
            .unwrap();

        // 2. Buyer runs initial sync and records `cursor_1`!
        let mut buyer_dir = FreebayDirectory::new();
        let mut buyer_prov = BTreeMap::new();
        let rep1 = sync_mirror_into_directory_with_privacy(
            &client,
            0,
            &mut buyer_dir,
            &mut buyer_prov,
            &[],
            None,
            &wot,
            now,
        )
        .unwrap();
        let cursor_1 = rep1.next_since;
        assert_eq!(cursor_1, 13);
        assert!(!buyer_dir.is_legal_hold_fenced(&target_listing.listing_id));

        // 3. Authority posts `LegalHoldPlaced` (assigned `seq = 13`), AND seller posts a new `Listing`
        //    (`seq = 14`) + `StateUpdate` (`seq = 15`)!
        let mut hold_log = FreebayDcanProvenanceLog::new();
        hold_log
            .append_signed_claim(
                &arb_sk,
                "VAULT-LATHE-77".to_string(),
                target_listing.listing_id,
                target_listing.seller_pubkey,
                FreebayProvenanceEventKind::LegalHoldPlaced,
                "Court freeze order".to_string(),
                sha256(b"court-order-77"),
                true,
                now,
            )
            .unwrap();
        let hold_seq = client
            .submit_artifact(&FreebayFeedArtifact::DcanProvenance(
                hold_log.export_proof(1, 0).unwrap(),
            ))
            .unwrap();
        assert_eq!(hold_seq, cursor_1);

        let second_listing =
            make_buy_now_listing(&seller_sk, None, "Second Lathe Tooling Kit", now - 5);
        client
            .submit_artifact(&FreebayFeedArtifact::Listing(second_listing.clone()))
            .unwrap();
        let sold_upd = SignedListingStateUpdate::create_signed(
            &seller_sk,
            second_listing.listing_id,
            1,
            ListingLifecycleState::SoldOut {
                settlement_txid: Some([0x99; 32]),
            },
            now,
        )
        .unwrap();
        client
            .submit_artifact(&FreebayFeedArtifact::StateUpdate(sold_upd))
            .unwrap();

        // 4. Advance deterministic server clock past `now + 10` so the 4 short-TTL StealthEnvelopes
        //    (`seq = 8..=11`) EXPIRE, AND flood `MAX_MIRROR_SEALED_LISTINGS + 10` (522) fresh
        //    SealedListings to trigger BOTH expiry pruning of `seq 8..=11` AND FIFO eviction of all
        //    8 initial SealedListings (`seq 0..=7`)!
        let after_sleep_now = now + 30;
        mock_clock.store(after_sleep_now, Ordering::SeqCst);
        for i in 0..(MAX_MIRROR_SEALED_LISTINGS as u64 + 10) {
            let mut nonce = [0x22u8; 16];
            nonce[0..8].copy_from_slice(&(1_000 + i).to_be_bytes());
            let s = SealedFreebayListing::seal_with_nonce(
                &spam_circle_listing,
                circle_key.as_bytes(),
                nonce,
                Some(SealedListingBucket::Bucket4K),
                after_sleep_now,
            )
            .unwrap();
            client.submit_sealed_listing(&s).unwrap();
        }

        // 5. Buyer performs incremental sync from `cursor_1` (`13`):
        //    Even though `seq 0..=11` BEFORE `cursor_1` were ALL evicted/expired from `state.entries`,
        //    monotonic `seq` cursor MUST NOT shift left — buyer MUST receive `LegalHoldPlaced` (`seq=13`),
        //    `second_listing` (`seq=14`), and `sold_upd` (`seq=15`) with ZERO skipped items!
        let rep2 = sync_mirror_into_directory_with_privacy(
            &client,
            cursor_1,
            &mut buyer_dir,
            &mut buyer_prov,
            &[],
            None,
            &wot,
            after_sleep_now,
        )
        .unwrap();
        assert_eq!(rep2.provenance_accepted, 1);
        assert_eq!(rep2.listings_accepted, 1);
        assert_eq!(rep2.state_updates_applied, 1);
        assert_eq!(rep2.legal_holds_active, 1);
        assert!(
            buyer_dir.is_legal_hold_fenced(&target_listing.listing_id),
            "LegalHoldPlaced MUST NOT be skipped when earlier anonymous envelopes expire/evict!"
        );
        assert_eq!(
            buyer_dir.lifecycle_state(&second_listing.listing_id),
            Some(ListingLifecycleState::SoldOut {
                settlement_txid: Some([0x99; 32])
            })
        );

        // Out-of-range cursor (`> next_seq`) returns HTTP 400!
        assert!(client.fetch_feed_cursor(rep2.next_since + 100, 10).is_err());

        // 6. Hardening Item 4: cleartext `FreebayFeedArtifact::Listing` with `TrustedCircle` or
        //    `DirectSubaddressOnly` MUST fail `verify()`, `from_verified_json()`, `load_from_file()`,
        //    and malicious mirror feed responses!
        let leaked_art = FreebayFeedArtifact::Listing(spam_circle_listing.clone());
        assert!(leaked_art.verify().is_err());
        let leaked_json = serialize_signed_listing_json(&spam_circle_listing);
        assert!(FreebayFeedArtifact::from_verified_json(&leaked_json).is_err());

        // Malicious mock mirror serving a leaked cleartext TrustedCircle listing in `GET /freebay/feed`
        // MUST have the item rejected (`listings_accepted == 0`, `rejected == 1`)!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = listener.local_addr().unwrap().to_string();
        let leaked_feed_body = format!(
            "{{\"ok\":true,\"since\":0,\"next_since\":1,\"cursor\":0,\"next_cursor\":1,\"total\":1,\"seqs\":[0],\"artifacts\":[{leaked_json}]}}"
        );
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = write_http_json(&mut s, 200, "OK", &leaked_feed_body);
            }
        });
        let mock_cli = FreebayMirrorClient::new(&mock_addr, None).unwrap();
        let mut victim_dir = FreebayDirectory::new();
        let mut victim_prov = BTreeMap::new();
        let rep_leaked = sync_mirror_into_directory_with_privacy(
            &mock_cli,
            0,
            &mut victim_dir,
            &mut victim_prov,
            &[],
            None,
            &wot,
            after_sleep_now,
        )
        .unwrap();
        assert_eq!(rep_leaked.listings_accepted, 0);
        assert_eq!(rep_leaked.rejected, 1);

        server.shutdown();
    }
}
