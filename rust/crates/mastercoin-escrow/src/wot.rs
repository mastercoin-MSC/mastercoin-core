//! Privacy-preserving Web of Trust (WOT) for Mastercoin sellers, arbiters, and operators.
//!
//! Zero external dependencies (`std` + workspace crates only) and zero L1 consensus changes.
//!
//! Core privacy architecture:
//! - **Identity keys != Payment keys**: A seller, arbiter, or operator publishes one persistent
//!   pseudonymous [`IdentityCard`] carrying their reputation while every actual payment uses
//!   unlinkable Shielded PQ stealth notes or per-trade ephemeral escrow keys (`privacy.rs`).
//! - **Role-scoped vouches & revocations ([`WotAttestation`])**: Trusting Alice as an `Arbiter`
//!   does not automatically trust her as a `Seller`; newer attestations supersede older ones so
//!   compromised or rogue participants can be revoked across the trust graph.
//! - **Sybil-resistant blinded trade proofs ([`BlindedTradeProof`])**: Counterparties sign
//!   blinded `receipt_commitment` hashes (hiding exact amounts and items); [`WotGraph::evaluate`]
//!   weights only receipts signed by counterparties reachable in your local WOT graph, so
//!   self-farmed throwaway receipts score `0`.
//! - **Anti-retaliation anonymous reviews ([`BlindReviewToken`] + [`AnonymousReview`])**:
//!   Built on secp256k1 Blind Schnorr signatures binding a one-time throwaway
//!   `reviewer_ephemeral_pubkey` and `token_id`. Proves a review came from a real settled trade
//!   while preventing even the issuer (seller or arbiter) from linking the review back to the
//!   specific buyer or invoice, and preventing relays from tampering with ratings.

use std::collections::{HashMap, HashSet};

use mastercoin_tx::crypto::{
    blind_schnorr_blind_challenge, blind_schnorr_unblind, tagged_hash, validate_compressed_pubkey,
    verify_blind_schnorr, verify_ecdsa_der, SecretKey,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::reputation::ReceiptOutcome;

const IDENTITY_CARD_DOMAIN: &[u8] = b"Mastercoin/WotIdentityCard/v1\0";
const ATTESTATION_DOMAIN: &[u8] = b"Mastercoin/WotAttestation/v1\0";
const BLINDED_TRADE_DOMAIN: &[u8] = b"Mastercoin/WotBlindedTrade/v1\0";
const ANON_REVIEW_DOMAIN: &[u8] = b"Mastercoin/WotAnonReview/v1\0";

/// Strict untrusted-input bounds for WOT fields and local graph storage.
pub const MAX_DISPLAY_NAME_BYTES: usize = 80;
pub const MAX_ONION_ENDPOINT_BYTES: usize = 128;
pub const MAX_BOND_ADDRESS_BYTES: usize = 128;
pub const MAX_WOT_SEEDS: usize = 256;
pub const MAX_WOT_CARDS: usize = 4_096;
pub const MAX_WOT_ATTESTATIONS: usize = 16_384;
pub const MAX_WOT_RECEIPTS: usize = 16_384;
pub const MAX_WOT_REVIEWS: usize = 16_384;

/// Role scope for identity cards, vouches, revocations, and evaluations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WotRole {
    Seller = 1,
    Arbiter = 2,
    PoolOperator = 3,
    SponsorRelay = 4,
}

impl WotRole {
    pub fn as_str(self) -> &'static str {
        match self {
            WotRole::Seller => "seller",
            WotRole::Arbiter => "arbiter",
            WotRole::PoolOperator => "pool_operator",
            WotRole::SponsorRelay => "sponsor_relay",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "seller" | "merchant" => Ok(WotRole::Seller),
            "arbiter" | "agent" | "escrow" => Ok(WotRole::Arbiter),
            "pool_operator" | "operator" | "pool" => Ok(WotRole::PoolOperator),
            "sponsor_relay" | "sponsor" | "relay" => Ok(WotRole::SponsorRelay),
            other => Err(format!(
                "unsupported WOT role '{}' (expected seller, arbiter, pool_operator, or sponsor_relay)",
                other
            )),
        }
    }
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_onion_endpoint(ep: &str) -> Result<(), String> {
    if ep.is_empty() || ep.len() > MAX_ONION_ENDPOINT_BYTES {
        return Err(format!(
            "onion_endpoint length must be in 1..={}",
            MAX_ONION_ENDPOINT_BYTES
        ));
    }
    if ep.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err("onion_endpoint must not contain whitespace or control chars".to_string());
    }
    let host = match ep.rsplit_once(':') {
        Some((h, port_str)) => {
            let port: u16 = port_str
                .parse()
                .map_err(|_| "invalid port in onion_endpoint".to_string())?;
            if port == 0 {
                return Err("port in onion_endpoint must be non-zero".to_string());
            }
            h
        }
        None => ep,
    };
    let lower = host.to_ascii_lowercase();
    if !lower.ends_with(".onion")
        || lower.len() <= ".onion".len()
        || lower.starts_with('.')
        || lower.contains("..")
        || !lower
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err("onion_endpoint must be a valid .onion hostname (optional :port)".to_string());
    }
    Ok(())
}

/// Persistent pseudonymous reputation identity card for a Seller, Arbiter, or Operator.
///
/// Decoupled from L1 Bitcoin spend addresses and per-trade ephemeral escrow keys so reputation
/// accumulates cleanly off-chain without revealing wallet balances or customer graphs on L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityCard {
    pub version: u8,
    pub identity_pubkey: [u8; 33],
    pub role: WotRole,
    pub display_name: String,
    pub onion_endpoint: Option<String>,
    /// Optional SHA-256 commitment to the party's current Hybrid-PQ Shielded Receive Address JSON.
    pub shielded_address_hash: Option<[u8; 32]>,
    /// Optional advertised fee in basis points (0..=10000; 100 = 1.00%).
    pub fee_bps: u16,
    /// Optional public reputational bond address (NOT protocol-slashable).
    pub bond_address: Option<String>,
    /// Unix timestamp (seconds) when this identity card was signed.
    pub created_at: u64,
    /// Strict BIP-66 low-S DER ECDSA signature by `identity_pubkey`.
    pub signature: Vec<u8>,
}

impl IdentityCard {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported IdentityCard version {}", self.version));
        }
        validate_compressed_pubkey(&self.identity_pubkey)?;
        if self.display_name.trim().is_empty()
            || self.display_name.len() > MAX_DISPLAY_NAME_BYTES
            || has_control_chars(&self.display_name)
        {
            return Err(format!(
                "display_name must be 1..={} printable bytes",
                MAX_DISPLAY_NAME_BYTES
            ));
        }
        if let Some(ref ep) = self.onion_endpoint {
            validate_onion_endpoint(ep)?;
        }
        if self.fee_bps > 10_000 {
            return Err(format!("fee_bps {} exceeds 10000", self.fee_bps));
        }
        if let Some(ref bond) = self.bond_address {
            if bond.trim().is_empty()
                || bond.len() > MAX_BOND_ADDRESS_BYTES
                || has_control_chars(bond)
            {
                return Err(format!(
                    "bond_address must be 1..={} printable bytes",
                    MAX_BOND_ADDRESS_BYTES
                ));
            }
        }
        Ok(())
    }

    /// Canonical domain-separated signing digest covering all fields except `signature`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(IDENTITY_CARD_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.identity_pubkey);
        buf.push(self.role as u8);
        let name_len = self.display_name.len().min(u16::MAX as usize);
        buf.extend_from_slice(&(name_len as u16).to_be_bytes());
        buf.extend_from_slice(&self.display_name.as_bytes()[..name_len]);
        match &self.onion_endpoint {
            None => buf.push(0x00),
            Some(ep) => {
                let len = ep.len().min(u16::MAX as usize);
                buf.push(0x01);
                buf.extend_from_slice(&(len as u16).to_be_bytes());
                buf.extend_from_slice(&ep.as_bytes()[..len]);
            }
        }
        match &self.shielded_address_hash {
            None => buf.push(0x00),
            Some(h) => {
                buf.push(0x01);
                buf.extend_from_slice(h);
            }
        }
        buf.extend_from_slice(&self.fee_bps.to_be_bytes());
        match &self.bond_address {
            None => buf.push(0x00),
            Some(b) => {
                let len = b.len().min(u16::MAX as usize);
                buf.push(0x01);
                buf.extend_from_slice(&(len as u16).to_be_bytes());
                buf.extend_from_slice(&b.as_bytes()[..len]);
            }
        }
        buf.extend_from_slice(&self.created_at.to_be_bytes());
        sha256(&buf)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        sk: &SecretKey,
        role: WotRole,
        display_name: String,
        onion_endpoint: Option<String>,
        shielded_address_hash: Option<[u8; 32]>,
        fee_bps: u16,
        bond_address: Option<String>,
        created_at: u64,
    ) -> Result<Self, String> {
        let mut card = Self {
            version: 1,
            identity_pubkey: sk.compressed_pubkey(),
            role,
            display_name,
            onion_endpoint,
            shielded_address_hash,
            fee_bps,
            bond_address,
            created_at,
            signature: Vec::new(),
        };
        card.validate_fields()?;
        let digest = card.signing_digest();
        card.signature = sk.sign_ecdsa_der(&digest);
        if !card.verify()? {
            return Err("internal self-verify failed for IdentityCard".to_string());
        }
        Ok(card)
    }

    pub fn verify(&self) -> Result<bool, String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        verify_ecdsa_der(&self.identity_pubkey, &digest, &self.signature)
    }

    pub fn to_json(&self) -> String {
        let onion = match &self.onion_endpoint {
            Some(ep) => format!("\"{}\"", escape_json(ep)),
            None => "null".to_string(),
        };
        let sh_hash = match &self.shielded_address_hash {
            Some(h) => format!("\"{}\"", hex::encode(h)),
            None => "null".to_string(),
        };
        let bond = match &self.bond_address {
            Some(b) => format!("\"{}\"", escape_json(b)),
            None => "null".to_string(),
        };
        format!(
            concat!(
                "{{\"version\":{},\"identity_pubkey\":\"{}\",\"role\":\"{}\",",
                "\"display_name\":\"{}\",\"onion_endpoint\":{},\"shielded_address_hash\":{},",
                "\"fee_bps\":{},\"bond_address\":{},\"created_at\":{},\"signature\":\"{}\"}}"
            ),
            self.version,
            hex::encode(&self.identity_pubkey),
            self.role.as_str(),
            escape_json(&self.display_name),
            onion,
            sh_hash,
            self.fee_bps,
            bond,
            self.created_at,
            hex::encode(&self.signature),
        )
    }
}

/// Directed Web-of-Trust edge action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationKind {
    /// Positive endorsement with bounded weight `1..=100`.
    Vouch { weight: u8 },
    /// Negative revocation / fraud warning committing to an off-chain evidence hash.
    Revoke { reason_hash: [u8; 32] },
}

/// Signed, role-scoped vouch or revocation from `issuer_pubkey` about `subject_pubkey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WotAttestation {
    pub version: u8,
    pub issuer_pubkey: [u8; 33],
    pub subject_pubkey: [u8; 33],
    pub role: WotRole,
    pub kind: AttestationKind,
    pub issued_at: u64,
    pub note_hash: [u8; 32],
    pub signature: Vec<u8>,
}

impl WotAttestation {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported WotAttestation version {}", self.version));
        }
        validate_compressed_pubkey(&self.issuer_pubkey)?;
        validate_compressed_pubkey(&self.subject_pubkey)?;
        if self.issuer_pubkey == self.subject_pubkey {
            return Err("self-attestation (issuer == subject) is forbidden".to_string());
        }
        if let AttestationKind::Vouch { weight } = self.kind {
            if weight == 0 || weight > 100 {
                return Err("vouch weight must be in 1..=100".to_string());
            }
        }
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(160);
        buf.extend_from_slice(ATTESTATION_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.issuer_pubkey);
        buf.extend_from_slice(&self.subject_pubkey);
        buf.push(self.role as u8);
        match self.kind {
            AttestationKind::Vouch { weight } => {
                buf.push(0x01);
                buf.push(weight);
            }
            AttestationKind::Revoke { reason_hash } => {
                buf.push(0x02);
                buf.extend_from_slice(&reason_hash);
            }
        }
        buf.extend_from_slice(&self.issued_at.to_be_bytes());
        buf.extend_from_slice(&self.note_hash);
        sha256(&buf)
    }

    pub fn create_signed(
        issuer_sk: &SecretKey,
        subject_pubkey: [u8; 33],
        role: WotRole,
        kind: AttestationKind,
        issued_at: u64,
        note_hash: [u8; 32],
    ) -> Result<Self, String> {
        let mut att = Self {
            version: 1,
            issuer_pubkey: issuer_sk.compressed_pubkey(),
            subject_pubkey,
            role,
            kind,
            issued_at,
            note_hash,
            signature: Vec::new(),
        };
        att.validate_fields()?;
        let digest = att.signing_digest();
        att.signature = issuer_sk.sign_ecdsa_der(&digest);
        if !att.verify()? {
            return Err("internal self-verify failed for WotAttestation".to_string());
        }
        Ok(att)
    }

    pub fn verify(&self) -> Result<bool, String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        verify_ecdsa_der(&self.issuer_pubkey, &digest, &self.signature)
    }
}

/// Counterparty-signed blinded proof of a completed trade for a private Seller or Arbiter.
///
/// Reveals neither the exact trade amount nor item details (`receipt_commitment` is a salted
/// commitment from [`crate::privacy::private_receipt_commitment`]); `amount_tier` is an optional
/// coarse bucket (`0 = hidden`, `1..=4 = micro..large`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindedTradeProof {
    pub version: u8,
    pub subject_pubkey: [u8; 33],
    pub subject_role: WotRole,
    pub counterparty_pubkey: [u8; 33],
    pub receipt_commitment: [u8; 32],
    pub amount_tier: u8,
    pub outcome: ReceiptOutcome,
    pub issued_at: u64,
    pub signature: Vec<u8>,
}

impl BlindedTradeProof {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!(
                "unsupported BlindedTradeProof version {}",
                self.version
            ));
        }
        if self.subject_role != WotRole::Seller && self.subject_role != WotRole::Arbiter {
            return Err("BlindedTradeProof subject_role must be Seller or Arbiter".to_string());
        }
        validate_compressed_pubkey(&self.subject_pubkey)?;
        validate_compressed_pubkey(&self.counterparty_pubkey)?;
        if self.subject_pubkey == self.counterparty_pubkey {
            return Err("subject and counterparty pubkeys must be distinct".to_string());
        }
        if self.receipt_commitment == [0u8; 32] {
            return Err("receipt_commitment must be non-zero".to_string());
        }
        if self.amount_tier > 4 {
            return Err("amount_tier must be in 0..=4".to_string());
        }
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(160);
        buf.extend_from_slice(BLINDED_TRADE_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.subject_pubkey);
        buf.push(self.subject_role as u8);
        buf.extend_from_slice(&self.counterparty_pubkey);
        buf.extend_from_slice(&self.receipt_commitment);
        buf.push(self.amount_tier);
        buf.push(self.outcome as u8);
        buf.extend_from_slice(&self.issued_at.to_be_bytes());
        sha256(&buf)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        counterparty_sk: &SecretKey,
        subject_pubkey: [u8; 33],
        subject_role: WotRole,
        receipt_commitment: [u8; 32],
        amount_tier: u8,
        outcome: ReceiptOutcome,
        issued_at: u64,
    ) -> Result<Self, String> {
        let mut proof = Self {
            version: 1,
            subject_pubkey,
            subject_role,
            counterparty_pubkey: counterparty_sk.compressed_pubkey(),
            receipt_commitment,
            amount_tier,
            outcome,
            issued_at,
            signature: Vec::new(),
        };
        proof.validate_fields()?;
        let digest = proof.signing_digest();
        proof.signature = counterparty_sk.sign_ecdsa_der(&digest);
        if !proof.verify()? {
            return Err("internal self-verify failed for BlindedTradeProof".to_string());
        }
        Ok(proof)
    }

    pub fn verify(&self) -> Result<bool, String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        verify_ecdsa_der(&self.counterparty_pubkey, &digest, &self.signature)
    }
}

/// Computes the canonical digest blind-signed by a seller or arbiter when authorizing a one-time
/// anonymous review token.
///
/// Binds `(issuer_pubkey, subject_pubkey, subject_role, token_id, reviewer_ephemeral_pubkey)` so:
/// 1. The token cannot be replayed against a different seller/arbiter or role.
/// 2. Only the holder of `reviewer_ephemeral_sk` can attach a rating & comment hash, preventing
///    relays or malicious counterparties from altering a published review.
pub fn blind_review_token_digest(
    issuer_pubkey: &[u8; 33],
    subject_pubkey: &[u8; 33],
    subject_role: WotRole,
    token_id: &[u8; 32],
    reviewer_ephemeral_pubkey: &[u8; 33],
) -> [u8; 32] {
    let mut buf = [0u8; 33 + 33 + 1 + 32 + 33];
    buf[0..33].copy_from_slice(issuer_pubkey);
    buf[33..66].copy_from_slice(subject_pubkey);
    buf[66] = subject_role as u8;
    buf[67..99].copy_from_slice(token_id);
    buf[99..132].copy_from_slice(reviewer_ephemeral_pubkey);
    tagged_hash("Mastercoin/WotBlindReviewToken/v1", &buf)
}

/// Unblinded one-time review capability proving a real settled trade authorized by `issuer_pubkey`,
/// completely unlinkable to the original buyer or invoice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindReviewToken {
    pub issuer_pubkey: [u8; 33],
    pub subject_pubkey: [u8; 33],
    pub subject_role: WotRole,
    pub token_id: [u8; 32],
    pub reviewer_ephemeral_pubkey: [u8; 33],
    pub blind_r: [u8; 33],
    pub blind_s: [u8; 32],
}

impl BlindReviewToken {
    /// Requester step 1: blinds the review capability digest before sending `blinded_c` to the issuer.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_blind_request(
        issuer_pubkey: &[u8; 33],
        subject_pubkey: &[u8; 33],
        subject_role: WotRole,
        token_id: &[u8; 32],
        reviewer_ephemeral_pubkey: &[u8; 33],
        issuer_r: &[u8; 33],
        alpha: &[u8; 32],
        beta: &[u8; 32],
    ) -> Result<([u8; 33], [u8; 32]), String> {
        if *token_id == [0u8; 32] {
            return Err("token_id must be non-zero".to_string());
        }
        validate_compressed_pubkey(issuer_pubkey)?;
        validate_compressed_pubkey(subject_pubkey)?;
        validate_compressed_pubkey(reviewer_ephemeral_pubkey)?;
        if reviewer_ephemeral_pubkey == issuer_pubkey || reviewer_ephemeral_pubkey == subject_pubkey
        {
            return Err("reviewer_ephemeral_pubkey must be a fresh throwaway key".to_string());
        }
        let digest = blind_review_token_digest(
            issuer_pubkey,
            subject_pubkey,
            subject_role,
            token_id,
            reviewer_ephemeral_pubkey,
        );
        blind_schnorr_blind_challenge(issuer_pubkey, issuer_r, &digest, alpha, beta)
    }

    /// Issuer step 2: signs `blinded_c` with a single-use sequential nonce `nonce_sk` without ever
    /// learning `token_id`, `reviewer_ephemeral_pubkey`, or `r_prime`.
    pub fn issue_blind_signature(
        issuer_sk: &SecretKey,
        nonce_sk: &SecretKey,
        blinded_c: &[u8; 32],
    ) -> Result<[u8; 32], String> {
        issuer_sk.blind_schnorr_sign(nonce_sk, blinded_c)
    }

    /// Requester step 3: unblinds the issuer's signature and self-verifies the resulting token.
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_unblinded(
        issuer_pubkey: [u8; 33],
        subject_pubkey: [u8; 33],
        subject_role: WotRole,
        token_id: [u8; 32],
        reviewer_ephemeral_pubkey: [u8; 33],
        r_prime: [u8; 33],
        blind_s: &[u8; 32],
        alpha: &[u8; 32],
    ) -> Result<Self, String> {
        let s_prime = blind_schnorr_unblind(blind_s, alpha)?;
        let tok = Self {
            issuer_pubkey,
            subject_pubkey,
            subject_role,
            token_id,
            reviewer_ephemeral_pubkey,
            blind_r: r_prime,
            blind_s: s_prime,
        };
        if !tok.verify()? {
            return Err("unblinded BlindReviewToken failed verification".to_string());
        }
        Ok(tok)
    }

    pub fn verify(&self) -> Result<bool, String> {
        if self.token_id == [0u8; 32] {
            return Ok(false);
        }
        validate_compressed_pubkey(&self.issuer_pubkey)?;
        validate_compressed_pubkey(&self.subject_pubkey)?;
        validate_compressed_pubkey(&self.reviewer_ephemeral_pubkey)?;
        if self.reviewer_ephemeral_pubkey == self.issuer_pubkey
            || self.reviewer_ephemeral_pubkey == self.subject_pubkey
        {
            return Ok(false);
        }
        let digest = blind_review_token_digest(
            &self.issuer_pubkey,
            &self.subject_pubkey,
            self.subject_role,
            &self.token_id,
            &self.reviewer_ephemeral_pubkey,
        );
        verify_blind_schnorr(&self.issuer_pubkey, &digest, &self.blind_r, &self.blind_s)
    }
}

/// Anti-retaliation anonymous buyer review authenticated by a one-time [`BlindReviewToken`]
/// and signed by the buyer's fresh throwaway `reviewer_ephemeral_sk`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnonymousReview {
    pub version: u8,
    pub token: BlindReviewToken,
    /// Rating on a 1..=5 star scale.
    pub rating: u8,
    /// Optional SHA-256 hash of an off-chain review body.
    pub comment_hash: [u8; 32],
    pub issued_at: u64,
    /// DER ECDSA signature by `token.reviewer_ephemeral_pubkey` binding the rating & comment.
    pub review_signature: Vec<u8>,
}

impl AnonymousReview {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!(
                "unsupported AnonymousReview version {}",
                self.version
            ));
        }
        if self.rating < 1 || self.rating > 5 {
            return Err("review rating must be in 1..=5".to_string());
        }
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(140);
        buf.extend_from_slice(ANON_REVIEW_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.token.issuer_pubkey);
        buf.extend_from_slice(&self.token.subject_pubkey);
        buf.push(self.token.subject_role as u8);
        buf.extend_from_slice(&self.token.token_id);
        buf.push(self.rating);
        buf.extend_from_slice(&self.comment_hash);
        buf.extend_from_slice(&self.issued_at.to_be_bytes());
        sha256(&buf)
    }

    pub fn create_signed(
        reviewer_ephemeral_sk: &SecretKey,
        token: BlindReviewToken,
        rating: u8,
        comment_hash: [u8; 32],
        issued_at: u64,
    ) -> Result<Self, String> {
        if reviewer_ephemeral_sk.compressed_pubkey() != token.reviewer_ephemeral_pubkey {
            return Err(
                "reviewer_ephemeral_sk does not match token.reviewer_ephemeral_pubkey".to_string(),
            );
        }
        if !token.verify()? {
            return Err("cannot create AnonymousReview with invalid BlindReviewToken".to_string());
        }
        let mut rev = Self {
            version: 1,
            token,
            rating,
            comment_hash,
            issued_at,
            review_signature: Vec::new(),
        };
        rev.validate_fields()?;
        let digest = rev.signing_digest();
        rev.review_signature = reviewer_ephemeral_sk.sign_ecdsa_der(&digest);
        if !rev.verify()? {
            return Err("internal self-verify failed for AnonymousReview".to_string());
        }
        Ok(rev)
    }

    pub fn verify(&self) -> Result<bool, String> {
        self.validate_fields()?;
        if !self.token.verify()? {
            return Ok(false);
        }
        let digest = self.signing_digest();
        verify_ecdsa_der(
            &self.token.reviewer_ephemeral_pubkey,
            &digest,
            &self.review_signature,
        )
    }
}

/// High-level local trust classification produced by [`WotGraph::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustVerdict {
    Trusted,
    Cautious,
    Untrusted,
    Revoked,
}

impl TrustVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            TrustVerdict::Trusted => "TRUSTED",
            TrustVerdict::Cautious => "CAUTIOUS",
            TrustVerdict::Untrusted => "UNTRUSTED",
            TrustVerdict::Revoked => "REVOKED",
        }
    }
}

/// Detailed local 2-hop Web-of-Trust evaluation for a `(subject_pubkey, role)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustEvaluation {
    pub subject_pubkey: [u8; 33],
    pub role: WotRole,
    pub verdict: TrustVerdict,
    /// Normalized local trust score in `0..=100`.
    pub score: u8,
    pub is_trusted_seed: bool,
    pub revoked_by_seed: bool,
    pub hop1_vouch_count: usize,
    pub hop1_vouch_weight: u32,
    pub hop2_vouch_count: usize,
    pub hop2_vouch_weight: u32,
    pub hop1_revoke_count: usize,
    pub hop2_revoke_count: usize,
    pub total_blinded_receipts: usize,
    /// Only blinded receipts signed by counterparties trusted in this local WOT graph.
    pub wot_weighted_receipts: usize,
    pub verified_anon_reviews: usize,
    /// Anonymous reviews whose blind token was issued by a trusted seed/peer or the subject.
    pub wot_weighted_anon_reviews: usize,
    /// Average anonymous review rating in tenths (e.g. `45` = `4.5 / 5.0`), or `0` if none.
    pub anon_rating_avg_tenths: u16,
    pub card_display_name: Option<String>,
    pub card_onion_endpoint: Option<String>,
}

impl TrustEvaluation {
    pub fn to_json(&self) -> String {
        let name = match &self.card_display_name {
            Some(n) => format!("\"{}\"", escape_json(n)),
            None => "null".to_string(),
        };
        let onion = match &self.card_onion_endpoint {
            Some(o) => format!("\"{}\"", escape_json(o)),
            None => "null".to_string(),
        };
        format!(
            concat!(
                "{{\"ok\":true,\"subject_pubkey\":\"{}\",\"role\":\"{}\",",
                "\"verdict\":\"{}\",\"score\":{},\"is_trusted_seed\":{},\"revoked_by_seed\":{},",
                "\"hop1_vouch_count\":{},\"hop1_vouch_weight\":{},",
                "\"hop2_vouch_count\":{},\"hop2_vouch_weight\":{},",
                "\"hop1_revoke_count\":{},\"hop2_revoke_count\":{},",
                "\"total_blinded_receipts\":{},\"wot_weighted_receipts\":{},",
                "\"verified_anon_reviews\":{},\"wot_weighted_anon_reviews\":{},",
                "\"anon_rating_avg_tenths\":{},",
                "\"display_name\":{},\"onion_endpoint\":{}}}"
            ),
            hex::encode(&self.subject_pubkey),
            self.role.as_str(),
            self.verdict.as_str(),
            self.score,
            self.is_trusted_seed,
            self.revoked_by_seed,
            self.hop1_vouch_count,
            self.hop1_vouch_weight,
            self.hop2_vouch_count,
            self.hop2_vouch_weight,
            self.hop1_revoke_count,
            self.hop2_revoke_count,
            self.total_blinded_receipts,
            self.wot_weighted_receipts,
            self.verified_anon_reviews,
            self.wot_weighted_anon_reviews,
            self.anon_rating_avg_tenths,
            name,
            onion,
        )
    }
}

/// Sovereign local Web-of-Trust graph running inside a user's wallet or desktop shell.
///
/// Zero central reputation server: scores are computed purely from *your* chosen trusted seeds,
/// verified signed attestations, Sybil-filtered blinded trade receipts, and blind-signed reviews.
#[derive(Debug, Default, Clone)]
pub struct WotGraph {
    /// Local user's trusted root seeds (`pubkey -> weight in 1..=100`).
    trusted_seeds: HashMap<[u8; 33], u8>,
    /// Verified pseudonymous identity cards keyed by `(identity_pubkey, role)`.
    cards: HashMap<([u8; 33], WotRole), IdentityCard>,
    /// Latest verified attestation per `(issuer_pubkey, subject_pubkey, role)`.
    attestations: HashMap<([u8; 33], [u8; 33], WotRole), WotAttestation>,
    /// Verified blinded trade proofs deduplicated by `(subject_pubkey, subject_role, receipt_commitment)`.
    receipts: HashMap<([u8; 33], WotRole, [u8; 32]), BlindedTradeProof>,
    /// Verified anonymous reviews deduplicated by `(issuer_pubkey, token_id)`.
    reviews: HashMap<([u8; 33], [u8; 32]), AnonymousReview>,
}

impl WotGraph {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or updates a trusted root seed (e.g. a known contact, arbiter, or community guild).
    pub fn add_trusted_seed(&mut self, pubkey: [u8; 33], weight: u8) -> Result<(), String> {
        validate_compressed_pubkey(&pubkey)?;
        if weight == 0 || weight > 100 {
            return Err("trusted seed weight must be in 1..=100".to_string());
        }
        if !self.trusted_seeds.contains_key(&pubkey) && self.trusted_seeds.len() >= MAX_WOT_SEEDS {
            return Err(format!("trusted seed cap ({}) reached", MAX_WOT_SEEDS));
        }
        self.trusted_seeds.insert(pubkey, weight);
        Ok(())
    }

    pub fn remove_trusted_seed(&mut self, pubkey: &[u8; 33]) -> bool {
        self.trusted_seeds.remove(pubkey).is_some()
    }

    pub fn trusted_seeds(&self) -> Vec<([u8; 33], u8)> {
        let mut out: Vec<_> = self.trusted_seeds.iter().map(|(&k, &w)| (k, w)).collect();
        out.sort_by_key(|(k, _)| *k);
        out
    }

    /// Verifies and ingests a signed [`IdentityCard`], replacing older cards for `(pubkey, role)`.
    pub fn ingest_card(&mut self, card: IdentityCard) -> Result<(), String> {
        if !card.verify()? {
            return Err("IdentityCard signature verification failed".to_string());
        }
        let key = (card.identity_pubkey, card.role);
        if let Some(existing) = self.cards.get(&key) {
            if card.created_at < existing.created_at {
                return Err("stale IdentityCard (older than existing card)".to_string());
            }
        } else if self.cards.len() >= MAX_WOT_CARDS {
            return Err(format!("IdentityCard cap ({}) reached", MAX_WOT_CARDS));
        }
        self.cards.insert(key, card);
        Ok(())
    }

    /// Verifies and ingests a signed [`WotAttestation`].
    ///
    /// Newer timestamps supersede older attestations from the same `(issuer, subject, role)`;
    /// on equal timestamp, `Revoke` always takes precedence over `Vouch` (fail-safe).
    pub fn ingest_attestation(&mut self, att: WotAttestation) -> Result<(), String> {
        if !att.verify()? {
            return Err("WotAttestation signature verification failed".to_string());
        }
        let key = (att.issuer_pubkey, att.subject_pubkey, att.role);
        if let Some(existing) = self.attestations.get(&key) {
            if att.issued_at < existing.issued_at {
                return Err("stale WotAttestation (older than existing attestation)".to_string());
            }
            if att.issued_at == existing.issued_at
                && matches!(existing.kind, AttestationKind::Revoke { .. })
                && matches!(att.kind, AttestationKind::Vouch { .. })
            {
                return Err(
                    "cannot overwrite Revoke with Vouch at the same timestamp".to_string(),
                );
            }
        } else if self.attestations.len() >= MAX_WOT_ATTESTATIONS {
            return Err(format!(
                "WotAttestation cap ({}) reached",
                MAX_WOT_ATTESTATIONS
            ));
        }
        self.attestations.insert(key, att);
        Ok(())
    }

    /// Verifies and ingests a counterparty-signed [`BlindedTradeProof`].
    pub fn ingest_blinded_trade(&mut self, proof: BlindedTradeProof) -> Result<(), String> {
        if !proof.verify()? {
            return Err("BlindedTradeProof signature verification failed".to_string());
        }
        let key = (
            proof.subject_pubkey,
            proof.subject_role,
            proof.receipt_commitment,
        );
        if self.receipts.contains_key(&key) {
            return Err("duplicate BlindedTradeProof receipt_commitment".to_string());
        }
        if self.receipts.len() >= MAX_WOT_RECEIPTS {
            return Err(format!(
                "BlindedTradeProof cap ({}) reached",
                MAX_WOT_RECEIPTS
            ));
        }
        self.receipts.insert(key, proof);
        Ok(())
    }

    /// Verifies and ingests a blind-signed [`AnonymousReview`], deduplicating by `(issuer, token_id)`.
    pub fn ingest_anonymous_review(&mut self, review: AnonymousReview) -> Result<(), String> {
        if !review.verify()? {
            return Err("AnonymousReview verification failed".to_string());
        }
        let key = (review.token.issuer_pubkey, review.token.token_id);
        if self.reviews.contains_key(&key) {
            return Err("duplicate AnonymousReview token_id for issuer".to_string());
        }
        if self.reviews.len() >= MAX_WOT_REVIEWS {
            return Err(format!("AnonymousReview cap ({}) reached", MAX_WOT_REVIEWS));
        }
        self.reviews.insert(key, review);
        Ok(())
    }

    /// Returns a map of hop-1 trusted peers (`pubkey -> effective weight 1..=100`) reachable from
    /// `self.trusted_seeds` via non-revoked vouches in `role` or `WotRole::Arbiter`.
    fn compute_hop1_trusted_peers(&self, target_role: WotRole) -> HashMap<[u8; 33], u8> {
        let mut revoked: HashSet<[u8; 33]> = HashSet::new();
        let mut acc: HashMap<[u8; 33], u32> = HashMap::new();

        for (&(issuer, subject, role), att) in &self.attestations {
            let Some(&seed_w) = self.trusted_seeds.get(&issuer) else {
                continue;
            };
            if role != target_role && role != WotRole::Arbiter {
                continue;
            }
            match att.kind {
                AttestationKind::Revoke { .. } => {
                    revoked.insert(subject);
                }
                AttestationKind::Vouch { weight } => {
                    let eff = ((seed_w as u32) * (weight as u32)) / 100;
                    let entry = acc.entry(subject).or_insert(0);
                    *entry = (*entry).saturating_add(eff.max(1));
                }
            }
        }

        acc.into_iter()
            .filter(|(pk, _)| !revoked.contains(pk) && !self.trusted_seeds.contains_key(pk))
            .map(|(pk, w)| (pk, w.min(100) as u8))
            .collect()
    }

    /// Evaluates `(subject_pubkey, role)` locally using 2-hop Web-of-Trust scoring, hard seed
    /// revocation overrides, Sybil-filtered blinded trade receipts, and blind-signed reviews.
    pub fn evaluate(&self, subject_pubkey: [u8; 33], role: WotRole) -> Result<TrustEvaluation, String> {
        validate_compressed_pubkey(&subject_pubkey)?;

        let seed_weight = self.trusted_seeds.get(&subject_pubkey).copied();
        let is_trusted_seed = seed_weight.is_some();

        let hop1_peers = self.compute_hop1_trusted_peers(role);

        let mut revoked_by_seed = false;
        let mut hop1_vouch_count = 0usize;
        let mut hop1_vouch_weight = 0u32;
        let mut hop1_revoke_count = 0usize;
        let mut hop2_vouch_count = 0usize;
        let mut hop2_vouch_weight = 0u32;
        let mut hop2_revoke_count = 0usize;

        for (&(issuer, subject, att_role), att) in &self.attestations {
            if subject != subject_pubkey || att_role != role {
                continue;
            }
            if let Some(&sw) = self.trusted_seeds.get(&issuer) {
                match att.kind {
                    AttestationKind::Vouch { weight } => {
                        hop1_vouch_count += 1;
                        let eff = ((sw as u32) * (weight as u32)) / 100;
                        hop1_vouch_weight = hop1_vouch_weight.saturating_add(eff.max(1));
                    }
                    AttestationKind::Revoke { .. } => {
                        revoked_by_seed = true;
                        hop1_revoke_count += 1;
                    }
                }
            } else if let Some(&peer_w) = hop1_peers.get(&issuer) {
                match att.kind {
                    AttestationKind::Vouch { weight } => {
                        hop2_vouch_count += 1;
                        // Attenuate hop-2 endorsements by 50% and cap each introducer at 50
                        // so a single compromised peer cannot dominate the score.
                        let raw = ((peer_w as u32) * (weight as u32)) / 200;
                        hop2_vouch_weight = hop2_vouch_weight.saturating_add(raw.clamp(1, 50));
                    }
                    AttestationKind::Revoke { .. } => {
                        hop2_revoke_count += 1;
                    }
                }
            }
        }

        // Blinded trade receipts: count raw vs WOT-trusted counterparties (kills Sybil farming).
        let mut total_blinded_receipts = 0usize;
        let mut wot_weighted_receipts = 0usize;
        let mut happy_wot_receipts = 0usize;
        for (&(subj, subj_role, _), proof) in &self.receipts {
            if subj != subject_pubkey || subj_role != role {
                continue;
            }
            total_blinded_receipts += 1;
            let cp_trusted = self.trusted_seeds.contains_key(&proof.counterparty_pubkey)
                || hop1_peers.contains_key(&proof.counterparty_pubkey);
            if cp_trusted {
                wot_weighted_receipts += 1;
                if proof.outcome == ReceiptOutcome::HappyPath {
                    happy_wot_receipts += 1;
                }
            }
        }

        // Anonymous blind-signed reviews: deduplicated by token_id, weighted when issuer is trusted.
        let mut verified_anon_reviews = 0usize;
        let mut wot_weighted_anon_reviews = 0usize;
        let mut rating_sum = 0u64;
        let mut low_rating_penalty = 0u32;
        for rev in self.reviews.values() {
            if rev.token.subject_pubkey != subject_pubkey || rev.token.subject_role != role {
                continue;
            }
            verified_anon_reviews += 1;
            rating_sum += rev.rating as u64;
            let issuer_trusted = self.trusted_seeds.contains_key(&rev.token.issuer_pubkey)
                || hop1_peers.contains_key(&rev.token.issuer_pubkey)
                || (rev.token.issuer_pubkey == subject_pubkey
                    && (is_trusted_seed || hop1_vouch_count > 0 || hop2_vouch_count > 0));
            if issuer_trusted {
                wot_weighted_anon_reviews += 1;
                if rev.rating <= 2 {
                    low_rating_penalty = low_rating_penalty.saturating_add(15);
                }
            }
        }

        let anon_rating_avg_tenths = if verified_anon_reviews > 0 {
            ((rating_sum * 10) / (verified_anon_reviews as u64)) as u16
        } else {
            0
        };

        let (score, verdict) = if revoked_by_seed {
            (0u8, TrustVerdict::Revoked)
        } else {
            let mut s: i32 = 0;
            if let Some(sw) = seed_weight {
                s += sw as i32;
            }
            s += hop1_vouch_weight.min(100) as i32;
            s += hop2_vouch_weight.min(60) as i32;
            // Each WOT-weighted happy blinded receipt adds +5 (capped at +25).
            s += ((happy_wot_receipts as u32) * 5).min(25) as i32;
            // Hop-2 revocations apply a heavy penalty (-50 each); negative trusted anon reviews -15.
            s -= (hop2_revoke_count as i32) * 50;
            s -= low_rating_penalty as i32;

            let clamped = s.clamp(0, 100) as u8;
            let v = if hop2_revoke_count > 0 && clamped < 20 {
                TrustVerdict::Revoked
            } else if clamped >= 60 {
                TrustVerdict::Trusted
            } else if clamped >= 20 {
                TrustVerdict::Cautious
            } else {
                TrustVerdict::Untrusted
            };
            (clamped, v)
        };

        let card = self.cards.get(&(subject_pubkey, role));
        Ok(TrustEvaluation {
            subject_pubkey,
            role,
            verdict,
            score,
            is_trusted_seed,
            revoked_by_seed,
            hop1_vouch_count,
            hop1_vouch_weight,
            hop2_vouch_count,
            hop2_vouch_weight,
            hop1_revoke_count,
            hop2_revoke_count,
            total_blinded_receipts,
            wot_weighted_receipts,
            verified_anon_reviews,
            wot_weighted_anon_reviews,
            anon_rating_avg_tenths,
            card_display_name: card.map(|c| c.display_name.clone()),
            card_onion_endpoint: card.and_then(|c| c.onion_endpoint.clone()),
        })
    }

    pub fn summary_json(&self) -> String {
        let seeds: Vec<String> = self
            .trusted_seeds()
            .into_iter()
            .map(|(pk, w)| format!("{{\"pubkey\":\"{}\",\"weight\":{}}}", hex::encode(&pk), w))
            .collect();
        let mut cards_vec: Vec<&IdentityCard> = self.cards.values().collect();
        cards_vec.sort_by_key(|c| (c.identity_pubkey, c.role as u8));
        let cards_json: Vec<String> = cards_vec.into_iter().map(IdentityCard::to_json).collect();
        format!(
            concat!(
                "{{\"ok\":true,",
                "\"trusted_seeds\":[{}],",
                "\"identity_cards\":[{}],",
                "\"attestation_count\":{},",
                "\"blinded_receipt_count\":{},",
                "\"anonymous_review_count\":{}}}"
            ),
            seeds.join(","),
            cards_json.join(","),
            self.attestations.len(),
            self.receipts.len(),
            self.reviews.len(),
        )
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy::private_receipt_commitment;
    use mastercoin_wire::address::Network;

    fn sk(seed: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = seed;
        SecretKey::from_bytes(b, Network::Regtest).unwrap()
    }

    #[test]
    fn identity_card_validates_onion_and_rejects_tampering() {
        let seller = sk(10);
        let sh_hash = sha256(b"seller-shielded-pq-address");
        let card = IdentityCard::create_signed(
            &seller,
            WotRole::Seller,
            "Sovereign Hardware Shop".to_string(),
            Some("sovereignshop123456.onion:8080".to_string()),
            Some(sh_hash),
            0,
            None,
            1_750_000_000,
        )
        .unwrap();
        assert!(card.verify().unwrap());

        // Tampered display_name fails verification
        let mut tampered = card.clone();
        tampered.display_name = "Impostor Shop".to_string();
        assert!(!tampered.verify().unwrap());

        // Non-.onion endpoint rejected
        assert!(IdentityCard::create_signed(
            &seller,
            WotRole::Seller,
            "Bad".to_string(),
            Some("clearnet.example.com:80".to_string()),
            None,
            0,
            None,
            1_750_000_000,
        )
        .is_err());
    }

    #[test]
    fn wot_two_hop_scoring_role_isolation_sybil_resistance_and_revocation() {
        let my_seed = sk(1);
        let arbiter = sk(2);
        let seller = sk(3);
        let sybil_attacker = sk(4);
        let sybil_sock1 = sk(5);
        let sybil_sock2 = sk(6);

        let mut g = WotGraph::new();
        g.add_trusted_seed(my_seed.compressed_pubkey(), 100).unwrap();

        // Register pseudonymous Seller & Arbiter cards
        let seller_card = IdentityCard::create_signed(
            &seller,
            WotRole::Seller,
            "Private Goods".to_string(),
            Some("privategoods999.onion".to_string()),
            None,
            0,
            None,
            1_000,
        )
        .unwrap();
        g.ingest_card(seller_card).unwrap();

        // 1. Seed vouches for Arbiter (hop-1)
        let v_arb = WotAttestation::create_signed(
            &my_seed,
            arbiter.compressed_pubkey(),
            WotRole::Arbiter,
            AttestationKind::Vouch { weight: 90 },
            1_000,
            [0u8; 32],
        )
        .unwrap();
        g.ingest_attestation(v_arb).unwrap();

        let arb_eval = g.evaluate(arbiter.compressed_pubkey(), WotRole::Arbiter).unwrap();
        assert_eq!(arb_eval.verdict, TrustVerdict::Trusted);
        assert_eq!(arb_eval.score, 90);

        // Role isolation: vouching Alice as Arbiter does NOT make her a trusted Seller!
        let arb_as_seller = g.evaluate(arbiter.compressed_pubkey(), WotRole::Seller).unwrap();
        assert_eq!(arb_as_seller.verdict, TrustVerdict::Untrusted);
        assert_eq!(arb_as_seller.score, 0);

        // 2. Trusted Arbiter vouches for Private Seller (hop-2, attenuated 50%)
        let v_seller = WotAttestation::create_signed(
            &arbiter,
            seller.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 100 },
            1_010,
            [0u8; 32],
        )
        .unwrap();
        g.ingest_attestation(v_seller).unwrap();

        // Add 3 blinded happy-path receipts from our trusted seed/arbiter -> boosts score into TRUSTED
        for i in 1u8..=3 {
            let comm = private_receipt_commitment(
                &[i; 32],
                1,
                100_000_000,
                ReceiptOutcome::HappyPath,
                &[i + 10; 32],
            )
            .unwrap();
            let proof = BlindedTradeProof::create_signed(
                &my_seed,
                seller.compressed_pubkey(),
                WotRole::Seller,
                comm,
                2,
                ReceiptOutcome::HappyPath,
                1_020 + i as u64,
            )
            .unwrap();
            g.ingest_blinded_trade(proof).unwrap();
        }
        let s_eval = g.evaluate(seller.compressed_pubkey(), WotRole::Seller).unwrap();
        assert_eq!(s_eval.hop2_vouch_count, 1);
        assert_eq!(s_eval.wot_weighted_receipts, 3);
        assert_eq!(s_eval.score, 60); // 45 (hop2) + 15 (3*5)
        assert_eq!(s_eval.verdict, TrustVerdict::Trusted);
        assert_eq!(s_eval.card_display_name.as_deref(), Some("Private Goods"));

        // 3. Sybil farming check: unknown attacker self-farms receipts + vouches from sock puppets -> score MUST stay 0!
        let sybil_vouch = WotAttestation::create_signed(
            &sybil_sock1,
            sybil_attacker.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 100 },
            1_000,
            [0u8; 32],
        )
        .unwrap();
        g.ingest_attestation(sybil_vouch).unwrap();
        let sybil_comm = private_receipt_commitment(
            &[0xaa; 32],
            1,
            500_000_000,
            ReceiptOutcome::HappyPath,
            &[0xbb; 32],
        )
        .unwrap();
        let sybil_receipt = BlindedTradeProof::create_signed(
            &sybil_sock2,
            sybil_attacker.compressed_pubkey(),
            WotRole::Seller,
            sybil_comm,
            4,
            ReceiptOutcome::HappyPath,
            1_001,
        )
        .unwrap();
        g.ingest_blinded_trade(sybil_receipt).unwrap();

        let sybil_eval = g
            .evaluate(sybil_attacker.compressed_pubkey(), WotRole::Seller)
            .unwrap();
        assert_eq!(sybil_eval.total_blinded_receipts, 1);
        assert_eq!(sybil_eval.wot_weighted_receipts, 0);
        assert_eq!(sybil_eval.score, 0);
        assert_eq!(sybil_eval.verdict, TrustVerdict::Untrusted);

        // 4. Hard revocation override: seed revokes Seller -> score drops immediately to 0 (REVOKED)!
        let rev = WotAttestation::create_signed(
            &my_seed,
            seller.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Revoke {
                reason_hash: sha256(b"non-delivery-dispute-lost"),
            },
            1_050,
            [0u8; 32],
        )
        .unwrap();
        g.ingest_attestation(rev).unwrap();
        let revoked_eval = g.evaluate(seller.compressed_pubkey(), WotRole::Seller).unwrap();
        assert!(revoked_eval.revoked_by_seed);
        assert_eq!(revoked_eval.score, 0);
        assert_eq!(revoked_eval.verdict, TrustVerdict::Revoked);

        // Self-vouch MUST be rejected
        assert!(WotAttestation::create_signed(
            &seller,
            seller.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 100 },
            2_000,
            [0u8; 32],
        )
        .is_err());
    }

    #[test]
    fn blind_signed_anonymous_review_anti_retaliation_and_double_spend_rejection() {
        let arbiter = sk(20);
        let seller = sk(21);
        let reviewer_eph = sk(22);
        let issuer_nonce = sk(23);

        let token_id = sha256(b"unique-trade-review-token-42");
        let mut alpha = [0u8; 32];
        alpha[31] = 61;
        let mut beta = [0u8; 32];
        beta[31] = 73;

        // 1. Buyer prepares blinded challenge (arbiter never learns token_id or reviewer_eph)
        let (r_prime, blinded_c) = BlindReviewToken::prepare_blind_request(
            &arbiter.compressed_pubkey(),
            &seller.compressed_pubkey(),
            WotRole::Seller,
            &token_id,
            &reviewer_eph.compressed_pubkey(),
            &issuer_nonce.compressed_pubkey(),
            &alpha,
            &beta,
        )
        .unwrap();

        // 2. Arbiter blind-signs sequentially with single-use nonce
        let blind_s =
            BlindReviewToken::issue_blind_signature(&arbiter, &issuer_nonce, &blinded_c).unwrap();

        // 3. Buyer unblinds into a valid, unlinkable BlindReviewToken
        let tok = BlindReviewToken::finalize_unblinded(
            arbiter.compressed_pubkey(),
            seller.compressed_pubkey(),
            WotRole::Seller,
            token_id,
            reviewer_eph.compressed_pubkey(),
            r_prime,
            &blind_s,
            &alpha,
        )
        .unwrap();
        assert!(tok.verify().unwrap());

        // 4. Buyer posts an honest 2-star anonymous review over Tor; relay cannot tamper with rating!
        let review = AnonymousReview::create_signed(
            &reviewer_eph,
            tok,
            2,
            sha256(b"slow shipping"),
            1_750_000_500,
        )
        .unwrap();
        assert!(review.verify().unwrap());

        let mut tampered_rating = review.clone();
        tampered_rating.rating = 5;
        assert!(!tampered_rating.verify().unwrap());

        // 5. Ingest into WOT graph where arbiter is a trusted seed; duplicate token_id rejected
        let mut g = WotGraph::new();
        g.add_trusted_seed(arbiter.compressed_pubkey(), 100).unwrap();
        g.ingest_anonymous_review(review.clone()).unwrap();
        assert!(g.ingest_anonymous_review(review).is_err());

        let eval = g.evaluate(seller.compressed_pubkey(), WotRole::Seller).unwrap();
        assert_eq!(eval.verified_anon_reviews, 1);
        assert_eq!(eval.wot_weighted_anon_reviews, 1);
        assert_eq!(eval.anon_rating_avg_tenths, 20); // 2.0 / 5.0
    }
}
