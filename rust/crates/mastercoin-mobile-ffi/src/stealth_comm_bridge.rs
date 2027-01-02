//! Mobile C-ABI bridge for Wallet-Key-Native Hybrid Post-Quantum Stealth Messaging (`MSCM1`)
//! and the 3-Axis Freebay Programmable Privacy Dial.
//!
//! Shares byte-for-byte wire, domain-tag, and cryptographic parity with
//! `mastercoin_desktop::stealth_comm` so `MSCM1` envelopes sealed on iOS/Android/Flutter open in
//! O(1) on `mastercoin-desktop` (and vice versa) using read-only [`SubaddressViewKey`]s.
//!
//! Zero external `crates.io` dependencies (`std` + workspace crates only).
//! All secret scalars, seeds, view keys, and parsed JSON strings are volatile-zeroized on drop.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_escrow::wot::{AnonymousReview, WotGraph, WotRole};
use mastercoin_escrow::wot_store::ingest_bundle_or_artifact_json;
use mastercoin_shielded::keccak::{sha3_256, shake256};
use mastercoin_shielded::pq_kem::{
    mlkem768_decaps, mlkem768_encaps, mlkem768_keygen, MLKEM768_CT_BYTES, MLKEM768_EK_BYTES,
};
use mastercoin_shielded::secp256k1::{
    fill_os_random, hash_scalar, mul_g_ct, point_add, random_scalar_from_urandom, scalar_mul_ct,
    AffinePoint, Scalar,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::subaddress::{
    ShieldedNetwork, ShieldedSubaddress, SubaddressIndex, SubaddressViewKey, SubaddressWallet,
    MAX_SUBADDR_ENCODED_LEN,
};
use mastercoin_shielded::zeroize::{
    ct_eq_bytes, zeroize_bytes, zeroize_u64s, SecretBytes, SecretScalar,
};
use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::address::Network;
use mastercoin_wire::hex;

use crate::json_escape;

const MSCM1_MAGIC: &[u8; 5] = b"MSCM1";
const MSCM1_VERSION: u8 = 1;
const STEALTH_KEY_ID_BYTES: usize = 8;
const MSCM1_HEADER_WITHOUT_MAC_BYTES: usize =
    5 + 1 + 1 + 33 + STEALTH_KEY_ID_BYTES + MLKEM768_CT_BYTES;
const MSCM1_HEADER_BYTES: usize = MSCM1_HEADER_WITHOUT_MAC_BYTES + 32;
const PLAINTEXT_FRAME_VERSION: u8 = 1;

const MAX_STEALTH_BODY_BYTES: usize = 14_000;
const MAX_DER_SIG_BYTES: usize = 73;
const DEFAULT_STEALTH_MAJOR_LOOKAHEAD: u32 = 4;
const DEFAULT_STEALTH_MINOR_LOOKAHEAD: u32 = 64;
const MAX_STEALTH_LOOKAHEAD: usize = 10_000;
const MAX_INBOX_MESSAGES: usize = 512;
const MAX_SEEN_ENVELOPE_IDS: usize = 4_096;
const MAX_STEALTH_SCAN_BATCH: usize = 64;
const MAX_CURATED_BLIND_REVIEWS: usize = 64;
const MAX_CIRCLE_NAME_BYTES: usize = 80;
const MAX_BADGE_TIER_BYTES: usize = 32;
const MAX_REVIEW_COMMENT_BYTES: usize = 512;
const MAX_JSON_DEPTH: usize = 16;

const DOMAIN_KEY_ID: &[u8] = b"Mastercoin:StealthComm:KeyId:v1\0";
const DOMAIN_PAD: &[u8] = b"Mastercoin:StealthComm:Pad:v1\0";
const DOMAIN_HYBRID_SS: &[u8] = b"Mastercoin:StealthComm:HybridSS:v1\0";
const DOMAIN_MSG_AUDIT_KEY: &[u8] = b"Mastercoin:StealthComm:MsgAuditKey:v1\0";
const DOMAIN_ENC: &[u8] = b"Mastercoin:StealthComm:Enc:v1\0";
const DOMAIN_MAC_KEY: &[u8] = b"Mastercoin:StealthComm:MacKey:v1\0";
const DOMAIN_MAC: &[u8] = b"Mastercoin:StealthComm:MAC:v1\0";
const DOMAIN_AUTH_DIGEST: &[u8] = b"Mastercoin:StealthComm:AuthDigest:v1\0";
const DOMAIN_SPEND_AUTH: &[u8] = b"Mastercoin:StealthComm:SpendAuth:v1\0";
const DOMAIN_SPEND_NONCE: &[u8] = b"Mastercoin:StealthComm:SpendNonce:v1\0";
const DOMAIN_PRIVACY_CIRCLE: &[u8] = b"Mastercoin:PrivacyDial:CircleCommit:v1\0";

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_760_000_000)
        .max(1)
}

fn has_any_control_char(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn has_forbidden_body_control_char(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
}

fn push_len_prefixed_u32(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn validate_compressed_point(bytes: &[u8; 33], label: &str) -> Result<AffinePoint, String> {
    if bytes[0] != 0x02 && bytes[0] != 0x03 {
        return Err(format!(
            "{label} must be a 33-byte compressed secp256k1 point"
        ));
    }
    let pt = AffinePoint::from_bytes(bytes)
        .map_err(|e| format!("invalid secp256k1 point for {label}: {e}"))?;
    if pt.infinity {
        return Err(format!("{label} cannot be point at infinity"));
    }
    Ok(pt)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum StealthBucket {
    B2048 = 0x01,
    B4096 = 0x02,
    B16384 = 0x03,
}

impl StealthBucket {
    const fn code(self) -> u8 {
        self as u8
    }

    const fn ciphertext_len(self) -> usize {
        match self {
            Self::B2048 => 2_048,
            Self::B4096 => 4_096,
            Self::B16384 => 16_384,
        }
    }

    const fn envelope_len(self) -> usize {
        MSCM1_HEADER_BYTES + self.ciphertext_len()
    }

    fn from_code(code: u8) -> Result<Self, String> {
        match code {
            0x01 => Ok(Self::B2048),
            0x02 => Ok(Self::B4096),
            0x03 => Ok(Self::B16384),
            other => Err(format!(
                "invalid MSCM1 bucket_code 0x{other:02x} (expected 0x01, 0x02, or 0x03)"
            )),
        }
    }

    fn from_ciphertext_len(bytes: usize) -> Result<Self, String> {
        match bytes {
            2_048 => Ok(Self::B2048),
            4_096 => Ok(Self::B4096),
            16_384 => Ok(Self::B16384),
            other => Err(format!(
                "invalid MSCM1 bucket_bytes {other} (expected 2048, 4096, or 16384)"
            )),
        }
    }

    fn select_for_frame_len(frame_len: usize) -> Result<Self, String> {
        if frame_len <= 2_048 {
            Ok(Self::B2048)
        } else if frame_len <= 4_096 {
            Ok(Self::B4096)
        } else if frame_len <= 16_384 {
            Ok(Self::B16384)
        } else {
            Err(format!(
                "MSCM1 plaintext frame ({frame_len} bytes) exceeds max 16384-byte bucket"
            ))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum StealthMessageKind {
    Inquiry = 1,
    PrivateQuote = 2,
    OrderChat = 3,
    SelectiveProofBundle = 4,
    DisputeEvidence = 5,
}

impl StealthMessageKind {
    fn from_byte(b: u8) -> Result<Self, String> {
        match b {
            1 => Ok(Self::Inquiry),
            2 => Ok(Self::PrivateQuote),
            3 => Ok(Self::OrderChat),
            4 => Ok(Self::SelectiveProofBundle),
            5 => Ok(Self::DisputeEvidence),
            other => Err(format!(
                "invalid StealthMessageKind byte {other} (expected 1..=5)"
            )),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Inquiry => "inquiry",
            Self::PrivateQuote => "private_quote",
            Self::OrderChat => "order_chat",
            Self::SelectiveProofBundle => "selective_proof_bundle",
            Self::DisputeEvidence => "dispute_evidence",
        }
    }

    fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "inquiry" => Ok(Self::Inquiry),
            "private_quote" | "quote" => Ok(Self::PrivateQuote),
            "order_chat" | "chat" => Ok(Self::OrderChat),
            "selective_proof_bundle" | "proof_bundle" => Ok(Self::SelectiveProofBundle),
            "dispute_evidence" | "dispute" => Ok(Self::DisputeEvidence),
            other => Err(format!(
                "unsupported stealth message kind '{other}' (expected inquiry, private_quote, order_chat, selective_proof_bundle, or dispute_evidence)"
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SenderAuthProof {
    Anonymous,
    SubaddressSpendKey {
        sender_spend_pk: [u8; 33],
        schnorr_r: [u8; 33],
        schnorr_s: [u8; 32],
    },
    SellerIdentityKey {
        identity_pubkey: [u8; 33],
        der_sig: Vec<u8>,
    },
}

impl SenderAuthProof {
    const fn mode_str(&self) -> &'static str {
        match self {
            Self::Anonymous => "anonymous",
            Self::SubaddressSpendKey { .. } => "subaddress_spend_key",
            Self::SellerIdentityKey { .. } => "seller_identity_key",
        }
    }

    fn sender_pubkey(&self) -> Option<[u8; 33]> {
        match self {
            Self::Anonymous => None,
            Self::SubaddressSpendKey {
                sender_spend_pk, ..
            } => Some(*sender_spend_pk),
            Self::SellerIdentityKey {
                identity_pubkey, ..
            } => Some(*identity_pubkey),
        }
    }

    fn sign_with_subaddress_spend_key(
        wallet_seed: &[u8; 32],
        index: SubaddressIndex,
        recipient: &ShieldedSubaddress,
        auth_digest: &[u8; 32],
    ) -> Result<Self, String> {
        recipient.validate()?;

        let mut spend_sk = hash_scalar(b"Mastercoin:WalletSpend:v2", &[wallet_seed]);
        if spend_sk == Scalar::ZERO {
            spend_sk = Scalar::ONE;
        }
        let mut view_sk = hash_scalar(b"Mastercoin:SubaddrView:v1", &[wallet_seed]);
        if view_sk == Scalar::ZERO {
            view_sk = Scalar::ONE;
        }
        let mut view_sk_be = view_sk.to_be_bytes();
        zeroize_u64s(&mut view_sk.0);

        let maj = index.major.to_be_bytes();
        let min = index.minor.to_be_bytes();
        let mut m_i = hash_scalar(
            b"Mastercoin:SubaddrTweak:v1",
            &[&view_sk_be, &maj, &min],
        );
        zeroize_bytes(&mut view_sk_be);
        if m_i == Scalar::ZERO {
            m_i = Scalar::ONE;
        }

        let mut d_i = spend_sk.add(m_i);
        zeroize_u64s(&mut spend_sk.0);
        zeroize_u64s(&mut m_i.0);
        if d_i == Scalar::ZERO {
            zeroize_u64s(&mut d_i.0);
            return Err("derived diversified subaddress spend scalar is zero".into());
        }

        let d_pt = mul_g_ct(d_i);
        if d_pt.infinity {
            zeroize_u64s(&mut d_i.0);
            return Err("derived diversified subaddress spend pubkey is infinity".into());
        }
        let sender_spend_pk = d_pt.to_bytes();

        let mut d_i_be = d_i.to_be_bytes();
        let mut rand_entropy = [0u8; 32];
        fill_os_random(&mut rand_entropy);

        let mut ctr: u32 = 0;
        let (schnorr_r, schnorr_s) = loop {
            let ctr_be = ctr.to_be_bytes();
            let mut k = hash_scalar(
                DOMAIN_SPEND_NONCE,
                &[&d_i_be, auth_digest, &rand_entropy, &ctr_be],
            );
            if k == Scalar::ZERO {
                k = random_scalar_from_urandom();
            }
            let r_pt = mul_g_ct(k);
            if !r_pt.infinity {
                let r_bytes = r_pt.to_bytes();
                let e = hash_scalar(
                    DOMAIN_SPEND_AUTH,
                    &[
                        &sender_spend_pk,
                        &r_bytes,
                        &recipient.spend_pk,
                        &recipient.view_pk,
                        auth_digest,
                    ],
                );
                if !e.is_zero() {
                    let mut ed = e.mul(d_i);
                    let mut s = k.add(ed);
                    zeroize_u64s(&mut ed.0);
                    zeroize_u64s(&mut k.0);
                    if !s.is_zero() {
                        let s_bytes = s.to_be_bytes();
                        zeroize_u64s(&mut s.0);
                        break (r_bytes, s_bytes);
                    }
                    zeroize_u64s(&mut s.0);
                } else {
                    zeroize_u64s(&mut k.0);
                }
            } else {
                zeroize_u64s(&mut k.0);
            }
            ctr = ctr
                .checked_add(1)
                .ok_or_else(|| "Schnorr nonce retry counter exhausted".to_string())?;
        };

        zeroize_bytes(&mut d_i_be);
        zeroize_bytes(&mut rand_entropy);
        zeroize_u64s(&mut d_i.0);

        let proof = Self::SubaddressSpendKey {
            sender_spend_pk,
            schnorr_r,
            schnorr_s,
        };
        proof.verify(&recipient.spend_pk, &recipient.view_pk, auth_digest)?;
        Ok(proof)
    }

    fn sign_with_seller_identity_key(
        identity_sk: &SecretKey,
        recipient: &ShieldedSubaddress,
        auth_digest: &[u8; 32],
    ) -> Result<Self, String> {
        recipient.validate()?;
        let identity_pubkey = identity_sk.compressed_pubkey();
        let der_sig = identity_sk.sign_ecdsa_der(auth_digest);
        let proof = Self::SellerIdentityKey {
            identity_pubkey,
            der_sig,
        };
        proof.verify(&recipient.spend_pk, &recipient.view_pk, auth_digest)?;
        Ok(proof)
    }

    fn verify(
        &self,
        recipient_spend_pk: &[u8; 33],
        recipient_view_pk: &[u8; 33],
        auth_digest: &[u8; 32],
    ) -> Result<(), String> {
        validate_compressed_point(recipient_spend_pk, "recipient_spend_pk")?;
        validate_compressed_point(recipient_view_pk, "recipient_view_pk")?;

        match self {
            Self::Anonymous => Ok(()),
            Self::SubaddressSpendKey {
                sender_spend_pk,
                schnorr_r,
                schnorr_s,
            } => {
                let d_pt = validate_compressed_point(sender_spend_pk, "sender_spend_pk")?;
                let r_pt = validate_compressed_point(schnorr_r, "schnorr_r")?;
                let s = Scalar::from_be_bytes_exact(schnorr_s).ok_or_else(|| {
                    "SubaddressSpendKey schnorr_s is non-canonical (>= secp256k1 order n)"
                        .to_string()
                })?;
                if s.is_zero() {
                    return Err("SubaddressSpendKey schnorr_s cannot be zero".into());
                }
                let e = hash_scalar(
                    DOMAIN_SPEND_AUTH,
                    &[
                        sender_spend_pk,
                        schnorr_r,
                        recipient_spend_pk,
                        recipient_view_pk,
                        auth_digest,
                    ],
                );
                if e.is_zero() {
                    return Err("SubaddressSpendKey challenge e reduced to zero".into());
                }
                let lhs = mul_g_ct(s);
                let rhs = point_add(r_pt, scalar_mul_ct(e, d_pt));
                if lhs.infinity || rhs.infinity || !ct_eq_bytes(&lhs.to_bytes(), &rhs.to_bytes()) {
                    return Err("SubaddressSpendKey Schnorr proof verification failed".into());
                }
                Ok(())
            }
            Self::SellerIdentityKey {
                identity_pubkey,
                der_sig,
            } => {
                if der_sig.is_empty() || der_sig.len() > MAX_DER_SIG_BYTES {
                    return Err(format!(
                        "SellerIdentityKey DER signature length {} out of bounds 1..={MAX_DER_SIG_BYTES}",
                        der_sig.len()
                    ));
                }
                validate_compressed_pubkey(identity_pubkey)?;
                let ok = verify_ecdsa_der(identity_pubkey, auth_digest, der_sig)?;
                if !ok {
                    return Err("SellerIdentityKey ECDSA DER signature verification failed".into());
                }
                Ok(())
            }
        }
    }
}

fn compute_stealth_auth_digest(
    recipient_spend_pk: &[u8; 33],
    recipient_view_pk: &[u8; 33],
    thread_id: &[u8; 32],
    seq: u64,
    sent_at_unix: u64,
    kind: StealthMessageKind,
    reply_subaddress: Option<&str>,
    body: &str,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(224 + body.len());
    buf.extend_from_slice(DOMAIN_AUTH_DIGEST);
    buf.extend_from_slice(recipient_spend_pk);
    buf.extend_from_slice(recipient_view_pk);
    push_len_prefixed_u32(&mut buf, thread_id);
    push_len_prefixed_u32(&mut buf, &seq.to_be_bytes());
    push_len_prefixed_u32(&mut buf, &sent_at_unix.to_be_bytes());
    push_len_prefixed_u32(&mut buf, &[kind as u8]);
    match reply_subaddress {
        None => buf.push(0x00),
        Some(addr) => {
            buf.push(0x01);
            push_len_prefixed_u32(&mut buf, addr.as_bytes());
        }
    }
    push_len_prefixed_u32(&mut buf, body.as_bytes());
    let out = sha3_256(&buf);
    zeroize_bytes(&mut buf);
    out
}

fn validate_subaddress_str(raw: &str) -> Result<(ShieldedNetwork, ShieldedSubaddress), String> {
    if raw.is_empty() || raw.len() > MAX_SUBADDR_ENCODED_LEN {
        return Err(format!(
            "subaddress length must be in 1..={MAX_SUBADDR_ENCODED_LEN} bytes"
        ));
    }
    if raw != raw.trim() || has_any_control_char(raw) {
        return Err(
            "subaddress must not contain leading/trailing whitespace or control chars".into(),
        );
    }
    ShieldedSubaddress::decode_unified_any(raw)
}

fn validate_message_fields(
    thread_id: &[u8; 32],
    sent_at_unix: u64,
    reply_subaddress: Option<&str>,
    body: &str,
) -> Result<Option<ShieldedSubaddress>, String> {
    if thread_id.iter().all(|&b| b == 0) {
        return Err("thread_id must be non-zero".into());
    }
    if sent_at_unix == 0 {
        return Err("sent_at_unix must be > 0".into());
    }
    let decoded_reply = match reply_subaddress {
        None => None,
        Some(addr) => Some(validate_subaddress_str(addr)?.1),
    };
    if body.is_empty() || body.len() > MAX_STEALTH_BODY_BYTES {
        return Err(format!(
            "stealth message body length {} must be in 1..={MAX_STEALTH_BODY_BYTES} bytes",
            body.len()
        ));
    }
    if has_forbidden_body_control_char(body) {
        return Err(
            "stealth message body contains NUL or forbidden control characters".into(),
        );
    }
    Ok(decoded_reply)
}

struct StealthCommPlaintext {
    thread_id: [u8; 32],
    seq: u64,
    sent_at_unix: u64,
    kind: StealthMessageKind,
    reply_subaddress: Option<String>,
    body: String,
    sender_auth: SenderAuthProof,
    requested_bucket: Option<StealthBucket>,
}

struct SealedStealthEnvelope {
    envelope: Vec<u8>,
    bucket: StealthBucket,
    msg_audit_key: [u8; 32],
}

impl Drop for SealedStealthEnvelope {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.msg_audit_key);
    }
}

#[derive(Clone)]
struct OpenedStealthMessage {
    envelope_sha256: [u8; 32],
    bucket: StealthBucket,
    recipient_spend_pk: [u8; 33],
    recipient_view_pk: [u8; 33],
    thread_id: [u8; 32],
    seq: u64,
    sent_at_unix: u64,
    kind: StealthMessageKind,
    reply_subaddress: Option<String>,
    body: String,
    sender_auth: SenderAuthProof,
    reply_matches_sender_spend_pk: bool,
}

impl OpenedStealthMessage {
    fn to_json_fields(&self) -> String {
        let reply_json = match &self.reply_subaddress {
            Some(r) => format!("\"{}\"", json_escape(r)),
            None => "null".to_string(),
        };
        let sender_pk_json = match self.sender_auth.sender_pubkey() {
            Some(pk) => format!("\"{}\"", hex::encode(&pk)),
            None => "null".to_string(),
        };
        format!(
            concat!(
                "\"envelope_sha256_hex\":\"{}\",\"bucket_code\":{},\"bucket_bytes\":{},",
                "\"recipient_spend_pk_hex\":\"{}\",\"recipient_view_pk_hex\":\"{}\",",
                "\"thread_id_hex\":\"{}\",\"seq\":{},\"sent_at_unix\":{},\"kind\":\"{}\",",
                "\"reply_subaddress\":{},\"body\":\"{}\",\"auth_mode\":\"{}\",",
                "\"auth_verified\":true,\"sender_pubkey_hex\":{},\"reply_matches_sender_spend_pk\":{}"
            ),
            hex::encode(&self.envelope_sha256),
            self.bucket.code(),
            self.bucket.ciphertext_len(),
            hex::encode(&self.recipient_spend_pk),
            hex::encode(&self.recipient_view_pk),
            hex::encode(&self.thread_id),
            self.seq,
            self.sent_at_unix,
            self.kind.as_str(),
            reply_json,
            json_escape(&self.body),
            self.sender_auth.mode_str(),
            sender_pk_json,
            self.reply_matches_sender_spend_pk,
        )
    }
}

#[derive(Clone)]
struct InboxStealthMessage {
    matched_subaddress: SubaddressIndex,
    msg_audit_key: [u8; 32],
    opened: OpenedStealthMessage,
}

impl Drop for InboxStealthMessage {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.msg_audit_key);
    }
}

impl InboxStealthMessage {
    fn to_json(&self) -> String {
        format!(
            "{{\"matched_subaddress\":{{\"major\":{},\"minor\":{}}},\"msg_audit_key_hex\":\"{}\",{}}}",
            self.matched_subaddress.major,
            self.matched_subaddress.minor,
            hex::encode(&self.msg_audit_key),
            self.opened.to_json_fields(),
        )
    }
}

fn stealth_key_id(spend_pk: &[u8; 33]) -> [u8; STEALTH_KEY_ID_BYTES] {
    let mut buf = Vec::with_capacity(DOMAIN_KEY_ID.len() + 33);
    buf.extend_from_slice(DOMAIN_KEY_ID);
    buf.extend_from_slice(spend_pk);
    let h = sha3_256(&buf);
    [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]
}

fn stealth_key_id_pad(
    s_classical: &[u8; 33],
    r_pub: &[u8; 33],
) -> [u8; STEALTH_KEY_ID_BYTES] {
    let mut buf = Vec::with_capacity(DOMAIN_PAD.len() + 66);
    buf.extend_from_slice(DOMAIN_PAD);
    buf.extend_from_slice(s_classical);
    buf.extend_from_slice(r_pub);
    let h = sha3_256(&buf);
    zeroize_bytes(&mut buf);
    [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]
}

fn derive_stealth_hybrid_ss(
    bucket_code: u8,
    s_classical: &[u8; 33],
    ss_pq: &[u8; 32],
    r_pub: &[u8; 33],
    mlkem_ct: &[u8],
    spend_pk: &[u8; 33],
    view_pk: &[u8; 33],
) -> [u8; 32] {
    let mut buf =
        Vec::with_capacity(DOMAIN_HYBRID_SS.len() + 1 + 33 + 32 + 33 + mlkem_ct.len() + 66);
    buf.extend_from_slice(DOMAIN_HYBRID_SS);
    buf.push(bucket_code);
    buf.extend_from_slice(s_classical);
    buf.extend_from_slice(ss_pq);
    buf.extend_from_slice(r_pub);
    buf.extend_from_slice(mlkem_ct);
    buf.extend_from_slice(spend_pk);
    buf.extend_from_slice(view_pk);
    let out = sha3_256(&buf);
    zeroize_bytes(&mut buf);
    out
}

fn derive_msg_audit_key(ss_hybrid: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(DOMAIN_MSG_AUDIT_KEY.len() + 32);
    buf.extend_from_slice(DOMAIN_MSG_AUDIT_KEY);
    buf.extend_from_slice(ss_hybrid);
    let out = sha3_256(&buf);
    zeroize_bytes(&mut buf);
    out
}

fn derive_enc_stream(msg_audit_key: &[u8; 32], bucket_len: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_ENC.len() + 32);
    buf.extend_from_slice(DOMAIN_ENC);
    buf.extend_from_slice(msg_audit_key);
    let stream = shake256(&buf, bucket_len);
    zeroize_bytes(&mut buf);
    stream
}

fn derive_mac_key(msg_audit_key: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(DOMAIN_MAC_KEY.len() + 32);
    buf.extend_from_slice(DOMAIN_MAC_KEY);
    buf.extend_from_slice(msg_audit_key);
    let key = sha3_256(&buf);
    zeroize_bytes(&mut buf);
    key
}

fn compute_mscm1_mac(
    mac_key: &[u8; 32],
    header_without_mac: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut buf =
        Vec::with_capacity(DOMAIN_MAC.len() + 32 + header_without_mac.len() + ciphertext.len());
    buf.extend_from_slice(DOMAIN_MAC);
    buf.extend_from_slice(mac_key);
    buf.extend_from_slice(header_without_mac);
    buf.extend_from_slice(ciphertext);
    let mac = sha3_256(&buf);
    zeroize_bytes(&mut buf);
    mac
}

fn encode_plaintext_frame(
    recipient: &ShieldedSubaddress,
    msg: &StealthCommPlaintext,
) -> Result<(StealthBucket, Vec<u8>), String> {
    let _ = validate_message_fields(
        &msg.thread_id,
        msg.sent_at_unix,
        msg.reply_subaddress.as_deref(),
        &msg.body,
    )?;
    let auth_digest = compute_stealth_auth_digest(
        &recipient.spend_pk,
        &recipient.view_pk,
        &msg.thread_id,
        msg.seq,
        msg.sent_at_unix,
        msg.kind,
        msg.reply_subaddress.as_deref(),
        &msg.body,
    );
    msg.sender_auth
        .verify(&recipient.spend_pk, &recipient.view_pk, &auth_digest)?;

    let mut raw = Vec::with_capacity(256 + msg.body.len());
    raw.push(PLAINTEXT_FRAME_VERSION);
    raw.extend_from_slice(&recipient.spend_pk);
    raw.extend_from_slice(&recipient.view_pk);
    raw.extend_from_slice(&msg.thread_id);
    raw.extend_from_slice(&msg.seq.to_be_bytes());
    raw.extend_from_slice(&msg.sent_at_unix.to_be_bytes());
    raw.push(msg.kind as u8);
    match &msg.reply_subaddress {
        None => raw.push(0x00),
        Some(reply) => {
            let (net, reply_addr) = validate_subaddress_str(reply)?;
            let is_upper = reply.bytes().any(|b| b.is_ascii_uppercase());
            let net_code = match net {
                ShieldedNetwork::Mainnet => 0x01u8,
                ShieldedNetwork::Signet | ShieldedNetwork::Testnet => 0x02u8,
                ShieldedNetwork::Regtest => 0x03u8,
            } | if is_upper { 0x80u8 } else { 0x00u8 };
            raw.push(0x01);
            raw.push(net_code);
            raw.extend_from_slice(&reply_addr.spend_pk);
            raw.extend_from_slice(&reply_addr.view_pk);
            raw.extend_from_slice(&reply_addr.mlkem768_ek);
        }
    }
    let body_len = u32::try_from(msg.body.len())
        .map_err(|_| "body length overflows u32".to_string())?;
    raw.extend_from_slice(&body_len.to_be_bytes());
    raw.extend_from_slice(msg.body.as_bytes());

    match &msg.sender_auth {
        SenderAuthProof::Anonymous => raw.push(0x00),
        SenderAuthProof::SubaddressSpendKey {
            sender_spend_pk,
            schnorr_r,
            schnorr_s,
        } => {
            raw.push(0x01);
            raw.extend_from_slice(sender_spend_pk);
            raw.extend_from_slice(schnorr_r);
            raw.extend_from_slice(schnorr_s);
        }
        SenderAuthProof::SellerIdentityKey {
            identity_pubkey,
            der_sig,
        } => {
            let sig_len = u8::try_from(der_sig.len())
                .map_err(|_| "DER signature length overflows u8".to_string())?;
            raw.push(0x02);
            raw.extend_from_slice(identity_pubkey);
            raw.push(sig_len);
            raw.extend_from_slice(der_sig);
        }
    }

    let bucket = match msg.requested_bucket {
        Some(req) => {
            if raw.len() > req.ciphertext_len() {
                zeroize_bytes(&mut raw);
                return Err(format!(
                    "MSCM1 plaintext frame ({} bytes) exceeds requested {}-byte bucket",
                    raw.len(),
                    req.ciphertext_len()
                ));
            }
            req
        }
        None => match StealthBucket::select_for_frame_len(raw.len()) {
            Ok(b) => b,
            Err(e) => {
                zeroize_bytes(&mut raw);
                return Err(e);
            }
        },
    };

    raw.resize(bucket.ciphertext_len(), 0u8);
    Ok((bucket, raw))
}

fn decode_plaintext_frame(
    pt: &[u8],
    bucket: StealthBucket,
    envelope_sha256: [u8; 32],
) -> Result<OpenedStealthMessage, String> {
    if pt.len() != bucket.ciphertext_len() || pt.len() < 123 {
        return Err("MSCM1 plaintext buffer length invalid".into());
    }
    if pt[0] != PLAINTEXT_FRAME_VERSION {
        return Err(format!(
            "unsupported MSCM1 plaintext frame version {} (expected {PLAINTEXT_FRAME_VERSION})",
            pt[0]
        ));
    }
    let mut pos = 1usize;

    let recipient_spend_pk: [u8; 33] = pt[pos..pos + 33].try_into().unwrap();
    pos += 33;
    let recipient_view_pk: [u8; 33] = pt[pos..pos + 33].try_into().unwrap();
    pos += 33;
    validate_compressed_point(&recipient_spend_pk, "recipient_spend_pk")?;
    validate_compressed_point(&recipient_view_pk, "recipient_view_pk")?;

    let thread_id: [u8; 32] = pt[pos..pos + 32].try_into().unwrap();
    pos += 32;
    let seq = u64::from_be_bytes(pt[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let sent_at_unix = u64::from_be_bytes(pt[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let kind = StealthMessageKind::from_byte(pt[pos])?;
    pos += 1;

    let reply_tag = pt[pos];
    pos += 1;
    let reply_subaddress = match reply_tag {
        0x00 => None,
        0x01 => {
            let binary_len = 1 + 33 + 33 + MLKEM768_EK_BYTES;
            if pos + binary_len > pt.len() {
                return Err("truncated binary reply_subaddress in MSCM1 frame".into());
            }
            let net_code = pt[pos];
            pos += 1;
            let is_upper = (net_code & 0x80) != 0;
            let net = match net_code & 0x7f {
                0x01 => ShieldedNetwork::Mainnet,
                0x02 => ShieldedNetwork::Signet,
                0x03 => ShieldedNetwork::Regtest,
                other => {
                    return Err(format!(
                        "invalid reply_subaddress network code 0x{other:02x} in MSCM1 frame"
                    ));
                }
            };
            let spend_pk: [u8; 33] = pt[pos..pos + 33].try_into().unwrap();
            pos += 33;
            let view_pk: [u8; 33] = pt[pos..pos + 33].try_into().unwrap();
            pos += 33;
            let mlkem768_ek = pt[pos..pos + MLKEM768_EK_BYTES].to_vec();
            pos += MLKEM768_EK_BYTES;
            let addr = ShieldedSubaddress {
                spend_pk,
                view_pk,
                mlkem768_ek,
            };
            let mut encoded = addr.encode_unified_for_network(net)?;
            if is_upper {
                encoded.make_ascii_uppercase();
            }
            Some(encoded)
        }
        other => {
            return Err(format!(
                "invalid reply_subaddress presence tag 0x{other:02x} in MSCM1 frame"
            ));
        }
    };

    if pos + 4 > pt.len() {
        return Err("truncated body length in MSCM1 frame".into());
    }
    let body_len = u32::from_be_bytes(pt[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if body_len == 0 || body_len > MAX_STEALTH_BODY_BYTES || pos + body_len > pt.len() {
        return Err(format!(
            "MSCM1 body length {body_len} out of bounds 1..={MAX_STEALTH_BODY_BYTES}"
        ));
    }
    let body = std::str::from_utf8(&pt[pos..pos + body_len])
        .map_err(|_| "MSCM1 body is not valid UTF-8".to_string())?
        .to_string();
    pos += body_len;

    let decoded_reply =
        validate_message_fields(&thread_id, sent_at_unix, reply_subaddress.as_deref(), &body)?;

    if pos >= pt.len() {
        return Err("truncated sender_auth tag in MSCM1 frame".into());
    }
    let auth_tag = pt[pos];
    pos += 1;
    let sender_auth = match auth_tag {
        0x00 => SenderAuthProof::Anonymous,
        0x01 => {
            if pos + 98 > pt.len() {
                return Err("truncated SubaddressSpendKey proof in MSCM1 frame".into());
            }
            let sender_spend_pk: [u8; 33] = pt[pos..pos + 33].try_into().unwrap();
            pos += 33;
            let schnorr_r: [u8; 33] = pt[pos..pos + 33].try_into().unwrap();
            pos += 33;
            let schnorr_s: [u8; 32] = pt[pos..pos + 32].try_into().unwrap();
            pos += 32;
            SenderAuthProof::SubaddressSpendKey {
                sender_spend_pk,
                schnorr_r,
                schnorr_s,
            }
        }
        0x02 => {
            if pos + 34 > pt.len() {
                return Err("truncated SellerIdentityKey header in MSCM1 frame".into());
            }
            let identity_pubkey: [u8; 33] = pt[pos..pos + 33].try_into().unwrap();
            pos += 33;
            let sig_len = pt[pos] as usize;
            pos += 1;
            if sig_len == 0 || sig_len > MAX_DER_SIG_BYTES || pos + sig_len > pt.len() {
                return Err("SellerIdentityKey signature length out of bounds".into());
            }
            let der_sig = pt[pos..pos + sig_len].to_vec();
            pos += sig_len;
            SenderAuthProof::SellerIdentityKey {
                identity_pubkey,
                der_sig,
            }
        }
        other => {
            return Err(format!(
                "invalid sender_auth tag 0x{other:02x} in MSCM1 frame"
            ));
        }
    };

    let mut pad_or = 0u8;
    for &b in &pt[pos..] {
        pad_or |= b;
    }
    if core::hint::black_box(pad_or) != 0 {
        return Err("non-zero trailing padding byte detected in MSCM1 plaintext frame".into());
    }

    let auth_digest = compute_stealth_auth_digest(
        &recipient_spend_pk,
        &recipient_view_pk,
        &thread_id,
        seq,
        sent_at_unix,
        kind,
        reply_subaddress.as_deref(),
        &body,
    );
    sender_auth.verify(&recipient_spend_pk, &recipient_view_pk, &auth_digest)?;

    let reply_matches_sender_spend_pk = match (&decoded_reply, &sender_auth) {
        (
            Some(reply_addr),
            SenderAuthProof::SubaddressSpendKey {
                sender_spend_pk, ..
            },
        ) => ct_eq_bytes(&reply_addr.spend_pk, sender_spend_pk),
        _ => false,
    };

    Ok(OpenedStealthMessage {
        envelope_sha256,
        bucket,
        recipient_spend_pk,
        recipient_view_pk,
        thread_id,
        seq,
        sent_at_unix,
        kind,
        reply_subaddress,
        body,
        sender_auth,
        reply_matches_sender_spend_pk,
    })
}

struct ParsedMscm1Header<'a> {
    bucket: StealthBucket,
    r_pub: [u8; 33],
    r_pt: AffinePoint,
    masked_key_id: [u8; STEALTH_KEY_ID_BYTES],
    mlkem_ct: &'a [u8],
    mac: &'a [u8],
    header_without_mac: &'a [u8],
    ciphertext: &'a [u8],
}

fn parse_mscm1_wire(envelope: &[u8]) -> Result<ParsedMscm1Header<'_>, String> {
    if envelope.len() < MSCM1_HEADER_BYTES + StealthBucket::B2048.ciphertext_len() {
        return Err("MSCM1 envelope shorter than minimum 3216-byte bucket".into());
    }
    if &envelope[0..5] != MSCM1_MAGIC {
        return Err("invalid MSCM1 magic header".into());
    }
    if envelope[5] != MSCM1_VERSION {
        return Err(format!(
            "unsupported MSCM1 wire version {} (expected {MSCM1_VERSION})",
            envelope[5]
        ));
    }
    let bucket = StealthBucket::from_code(envelope[6])?;
    if envelope.len() != bucket.envelope_len() {
        return Err(format!(
            "MSCM1 envelope length {} != expected {}",
            envelope.len(),
            bucket.envelope_len()
        ));
    }
    let r_pub: [u8; 33] = envelope[7..40].try_into().unwrap();
    let r_pt = validate_compressed_point(&r_pub, "r_pub")?;
    let masked_key_id: [u8; STEALTH_KEY_ID_BYTES] = envelope[40..48].try_into().unwrap();
    let mlkem_ct = &envelope[48..48 + MLKEM768_CT_BYTES];
    let mac = &envelope[MSCM1_HEADER_WITHOUT_MAC_BYTES..MSCM1_HEADER_BYTES];
    let header_without_mac = &envelope[0..MSCM1_HEADER_WITHOUT_MAC_BYTES];
    let ciphertext = &envelope[MSCM1_HEADER_BYTES..];

    Ok(ParsedMscm1Header {
        bucket,
        r_pub,
        r_pt,
        masked_key_id,
        mlkem_ct,
        mac,
        header_without_mac,
        ciphertext,
    })
}

fn seal_stealth_message(
    recipient: &ShieldedSubaddress,
    msg: &StealthCommPlaintext,
) -> Result<SealedStealthEnvelope, String> {
    let mut r = random_scalar_from_urandom();
    if r == Scalar::ZERO {
        r = Scalar::ONE;
    }
    let mut mlkem_msg = [0u8; 32];
    fill_os_random(&mut mlkem_msg);

    let (d_pt, c_pt) = match recipient.validate() {
        Ok(pts) => pts,
        Err(e) => {
            zeroize_u64s(&mut r.0);
            zeroize_bytes(&mut mlkem_msg);
            return Err(e);
        }
    };
    let (bucket, mut pt) = match encode_plaintext_frame(recipient, msg) {
        Ok(pair) => pair,
        Err(e) => {
            zeroize_u64s(&mut r.0);
            zeroize_bytes(&mut mlkem_msg);
            return Err(e);
        }
    };

    let r_pt = scalar_mul_ct(r, d_pt);
    let s_pt = scalar_mul_ct(r, c_pt);
    zeroize_u64s(&mut r.0);
    if r_pt.infinity || s_pt.infinity {
        zeroize_bytes(&mut mlkem_msg);
        zeroize_bytes(&mut pt);
        return Err("ephemeral ECDH produced point at infinity".into());
    }
    let r_pub = r_pt.to_bytes();
    let mut s_classical = s_pt.to_bytes();

    let (mut ss_pq, mlkem_ct) = match mlkem768_encaps(&recipient.mlkem768_ek, &mlkem_msg) {
        Ok(pair) => pair,
        Err(e) => {
            zeroize_bytes(&mut mlkem_msg);
            zeroize_bytes(&mut s_classical);
            zeroize_bytes(&mut pt);
            return Err(e);
        }
    };
    zeroize_bytes(&mut mlkem_msg);

    let key_id = stealth_key_id(&recipient.spend_pk);
    let mut pad = stealth_key_id_pad(&s_classical, &r_pub);
    let mut masked_key_id = [0u8; STEALTH_KEY_ID_BYTES];
    for i in 0..STEALTH_KEY_ID_BYTES {
        masked_key_id[i] = key_id[i] ^ pad[i];
    }
    zeroize_bytes(&mut pad);

    let mut ss_hybrid = derive_stealth_hybrid_ss(
        bucket.code(),
        &s_classical,
        &ss_pq,
        &r_pub,
        &mlkem_ct,
        &recipient.spend_pk,
        &recipient.view_pk,
    );
    zeroize_bytes(&mut s_classical);
    zeroize_bytes(&mut ss_pq);

    let msg_audit_key = derive_msg_audit_key(&ss_hybrid);
    zeroize_bytes(&mut ss_hybrid);

    let mut enc_stream = derive_enc_stream(&msg_audit_key, bucket.ciphertext_len());
    let mut ciphertext = vec![0u8; bucket.ciphertext_len()];
    for i in 0..bucket.ciphertext_len() {
        ciphertext[i] = pt[i] ^ enc_stream[i];
    }
    zeroize_bytes(&mut enc_stream);
    zeroize_bytes(&mut pt);

    let mut header_without_mac = Vec::with_capacity(MSCM1_HEADER_WITHOUT_MAC_BYTES);
    header_without_mac.extend_from_slice(MSCM1_MAGIC);
    header_without_mac.push(MSCM1_VERSION);
    header_without_mac.push(bucket.code());
    header_without_mac.extend_from_slice(&r_pub);
    header_without_mac.extend_from_slice(&masked_key_id);
    header_without_mac.extend_from_slice(&mlkem_ct);

    let mut mac_key = derive_mac_key(&msg_audit_key);
    let mac = compute_mscm1_mac(&mac_key, &header_without_mac, &ciphertext);
    zeroize_bytes(&mut mac_key);

    let mut envelope = Vec::with_capacity(bucket.envelope_len());
    envelope.extend_from_slice(&header_without_mac);
    envelope.extend_from_slice(&mac);
    envelope.extend_from_slice(&ciphertext);

    Ok(SealedStealthEnvelope {
        envelope,
        bucket,
        msg_audit_key,
    })
}

fn verify_and_open_with_audit_key(
    envelope: &[u8],
    msg_audit_key: &[u8; 32],
) -> Result<OpenedStealthMessage, String> {
    if msg_audit_key.iter().all(|&b| b == 0) {
        return Err("msg_audit_key cannot be all zeros".into());
    }
    let parsed = parse_mscm1_wire(envelope)?;

    let mut mac_key = derive_mac_key(msg_audit_key);
    let expected_mac =
        compute_mscm1_mac(&mac_key, parsed.header_without_mac, parsed.ciphertext);
    zeroize_bytes(&mut mac_key);
    if !ct_eq_bytes(parsed.mac, &expected_mac) {
        return Err("MSCM1 MAC verification failed for provided msg_audit_key".into());
    }

    let mut enc_stream = derive_enc_stream(msg_audit_key, parsed.bucket.ciphertext_len());
    let mut pt = vec![0u8; parsed.bucket.ciphertext_len()];
    for i in 0..pt.len() {
        pt[i] = parsed.ciphertext[i] ^ enc_stream[i];
    }
    zeroize_bytes(&mut enc_stream);

    let env_hash = sha256(envelope);
    let res = decode_plaintext_frame(&pt, parsed.bucket, env_hash);
    zeroize_bytes(&mut pt);
    res
}

fn derive_subaddr_tweak(view_sk: &Scalar, index: SubaddressIndex) -> Scalar {
    let mut sk_bytes = view_sk.to_be_bytes();
    let maj = index.major.to_be_bytes();
    let min = index.minor.to_be_bytes();
    let t = hash_scalar(b"Mastercoin:SubaddrTweak:v1", &[&sk_bytes, &maj, &min]);
    zeroize_bytes(&mut sk_bytes);
    if t == Scalar::ZERO {
        Scalar::ONE
    } else {
        t
    }
}

fn derive_subaddr_mlkem768_keypair(
    view_prf_key: &[u8; 32],
    index: SubaddressIndex,
) -> (Vec<u8>, Vec<u8>) {
    let maj = index.major.to_be_bytes();
    let min = index.minor.to_be_bytes();

    let mut d_in = Vec::with_capacity(28 + 32 + 8);
    d_in.extend_from_slice(b"Mastercoin:SubaddrMLKEM:d:v1");
    d_in.extend_from_slice(view_prf_key);
    d_in.extend_from_slice(&maj);
    d_in.extend_from_slice(&min);
    let mut seed_d = sha3_256(&d_in);
    zeroize_bytes(&mut d_in);

    let mut z_in = Vec::with_capacity(28 + 32 + 8);
    z_in.extend_from_slice(b"Mastercoin:SubaddrMLKEM:z:v1");
    z_in.extend_from_slice(view_prf_key);
    z_in.extend_from_slice(&maj);
    z_in.extend_from_slice(&min);
    let mut seed_z = sha3_256(&z_in);
    zeroize_bytes(&mut z_in);

    let kp = mlkem768_keygen(&seed_d, &seed_z);
    zeroize_bytes(&mut seed_d);
    zeroize_bytes(&mut seed_z);
    kp
}

struct StealthCommInbox {
    spend_pk: [u8; 33],
    spend_pt: AffinePoint,
    view_sk: SecretScalar,
    view_prf_key: SecretBytes<32>,
    key_id_index: HashMap<[u8; STEALTH_KEY_ID_BYTES], Vec<SubaddressIndex>>,
    registered_count: usize,
    seen_ids: HashSet<[u8; 32]>,
    seen_order: VecDeque<[u8; 32]>,
    messages: VecDeque<InboxStealthMessage>,
    mlkem_decaps_count: u64,
}

impl StealthCommInbox {
    fn from_view_key_with_lookahead(
        vk: &SubaddressViewKey,
        major_count: u32,
        minor_count: u32,
    ) -> Result<Self, String> {
        let total = (major_count as usize)
            .checked_mul(minor_count as usize)
            .ok_or_else(|| "stealth lookahead dimensions overflow".to_string())?;
        if total > MAX_STEALTH_LOOKAHEAD {
            return Err(format!(
                "requested stealth lookahead {total} exceeds MAX_STEALTH_LOOKAHEAD ({MAX_STEALTH_LOOKAHEAD})"
            ));
        }

        let spend_pt = validate_compressed_point(&vk.spend_pk, "spend_pk")?;
        let mut raw_view_sk = vk.view_sk_bytes();
        let maybe_scalar = Scalar::from_be_bytes_exact(&raw_view_sk);
        zeroize_bytes(&mut raw_view_sk);
        let view_scalar = maybe_scalar
            .ok_or_else(|| "SubaddressViewKey view_sk is non-canonical".to_string())?;
        if view_scalar.is_zero() {
            return Err("SubaddressViewKey view_sk must be non-zero".into());
        }
        let prf_bytes = *vk.view_prf_key_bytes();
        if prf_bytes.iter().all(|&b| b == 0) {
            return Err("SubaddressViewKey view_prf_key cannot be all zeros".into());
        }

        let mut inbox = Self {
            spend_pk: vk.spend_pk,
            spend_pt,
            view_sk: SecretScalar::new(view_scalar),
            view_prf_key: SecretBytes::new(prf_bytes),
            key_id_index: HashMap::with_capacity(total),
            registered_count: 0,
            seen_ids: HashSet::new(),
            seen_order: VecDeque::new(),
            messages: VecDeque::new(),
            mlkem_decaps_count: 0,
        };
        for major in 0..major_count {
            for minor in 0..minor_count {
                inbox.register_index(SubaddressIndex::new(major, minor))?;
            }
        }
        Ok(inbox)
    }

    fn derive_curve_keys(&self, index: SubaddressIndex) -> Result<([u8; 33], [u8; 33]), String> {
        let mut m_i = derive_subaddr_tweak(self.view_sk.expose_ref(), index);
        let d_pt = point_add(self.spend_pt, mul_g_ct(m_i));
        zeroize_u64s(&mut m_i.0);
        if d_pt.infinity {
            return Err(format!("subaddress {index} produced spend point at infinity"));
        }
        let c_pt = scalar_mul_ct(*self.view_sk.expose_ref(), d_pt);
        if c_pt.infinity {
            return Err(format!("subaddress {index} produced view point at infinity"));
        }
        Ok((d_pt.to_bytes(), c_pt.to_bytes()))
    }

    fn register_index(&mut self, index: SubaddressIndex) -> Result<(), String> {
        let (d_bytes, _) = self.derive_curve_keys(index)?;
        let kid = stealth_key_id(&d_bytes);
        let already = self
            .key_id_index
            .get(&kid)
            .is_some_and(|b| b.contains(&index));
        if !already {
            if self.registered_count >= MAX_STEALTH_LOOKAHEAD {
                return Err(format!(
                    "stealth lookahead table reached max cap ({MAX_STEALTH_LOOKAHEAD})"
                ));
            }
            self.key_id_index.entry(kid).or_default().push(index);
            self.registered_count += 1;
        }
        Ok(())
    }

    fn record_seen_and_store(&mut self, env_id: [u8; 32], item: InboxStealthMessage) {
        if self.seen_ids.insert(env_id) {
            self.seen_order.push_back(env_id);
            while self.seen_order.len() > MAX_SEEN_ENVELOPE_IDS {
                if let Some(evicted_id) = self.seen_order.pop_front() {
                    self.seen_ids.remove(&evicted_id);
                }
            }
        }
        if self.messages.len() >= MAX_INBOX_MESSAGES {
            self.messages.pop_front();
        }
        self.messages.push_back(item);
    }

    fn scan_envelope_with_dup_flag(
        &mut self,
        envelope: &[u8],
    ) -> Result<(Option<InboxStealthMessage>, bool), String> {
        let parsed = parse_mscm1_wire(envelope)?;
        let env_id = sha256(envelope);
        if self.seen_ids.contains(&env_id) {
            return Ok((None, true));
        }

        let s_pt = scalar_mul_ct(*self.view_sk.expose_ref(), parsed.r_pt);
        if s_pt.infinity {
            return Err("MSCM1 ECDH shared point is infinity".into());
        }
        let mut s_classical = s_pt.to_bytes();

        let mut pad = stealth_key_id_pad(&s_classical, &parsed.r_pub);
        let mut candidate_kid = [0u8; STEALTH_KEY_ID_BYTES];
        for i in 0..STEALTH_KEY_ID_BYTES {
            candidate_kid[i] = parsed.masked_key_id[i] ^ pad[i];
        }
        zeroize_bytes(&mut pad);

        let Some(candidates) = self.key_id_index.get(&candidate_kid).cloned() else {
            zeroize_bytes(&mut s_classical);
            return Ok((None, false));
        };

        for idx in candidates {
            let (d_bytes, c_bytes) = self.derive_curve_keys(idx)?;
            let (_ek, mut dk) =
                derive_subaddr_mlkem768_keypair(self.view_prf_key.as_bytes(), idx);
            self.mlkem_decaps_count = self.mlkem_decaps_count.saturating_add(1);
            let decaps_res = mlkem768_decaps(&dk, parsed.mlkem_ct);
            zeroize_bytes(&mut dk);
            let mut ss_pq = match decaps_res {
                Ok(ss) => ss,
                Err(e) => {
                    zeroize_bytes(&mut s_classical);
                    return Err(e);
                }
            };

            let mut ss_hybrid = derive_stealth_hybrid_ss(
                parsed.bucket.code(),
                &s_classical,
                &ss_pq,
                &parsed.r_pub,
                parsed.mlkem_ct,
                &d_bytes,
                &c_bytes,
            );
            zeroize_bytes(&mut ss_pq);

            let mut msg_audit_key = derive_msg_audit_key(&ss_hybrid);
            zeroize_bytes(&mut ss_hybrid);

            let mut mac_key = derive_mac_key(&msg_audit_key);
            let expected_mac =
                compute_mscm1_mac(&mac_key, parsed.header_without_mac, parsed.ciphertext);
            zeroize_bytes(&mut mac_key);

            if !ct_eq_bytes(parsed.mac, &expected_mac) {
                zeroize_bytes(&mut msg_audit_key);
                continue;
            }

            zeroize_bytes(&mut s_classical);

            let mut enc_stream =
                derive_enc_stream(&msg_audit_key, parsed.bucket.ciphertext_len());
            let mut pt = vec![0u8; parsed.bucket.ciphertext_len()];
            for i in 0..pt.len() {
                pt[i] = parsed.ciphertext[i] ^ enc_stream[i];
            }
            zeroize_bytes(&mut enc_stream);

            let opened_res = decode_plaintext_frame(&pt, parsed.bucket, env_id);
            zeroize_bytes(&mut pt);
            let opened = match opened_res {
                Ok(m) => m,
                Err(e) => {
                    zeroize_bytes(&mut msg_audit_key);
                    return Err(e);
                }
            };

            if !ct_eq_bytes(&opened.recipient_spend_pk, &d_bytes)
                || !ct_eq_bytes(&opened.recipient_view_pk, &c_bytes)
            {
                zeroize_bytes(&mut msg_audit_key);
                return Err(
                    "MSCM1 inner recipient subaddress keys do not match outer hybrid KEM target"
                        .into(),
                );
            }

            let msg = InboxStealthMessage {
                matched_subaddress: idx,
                msg_audit_key,
                opened,
            };
            self.record_seen_and_store(env_id, msg.clone());
            return Ok((Some(msg), false));
        }

        zeroize_bytes(&mut s_classical);
        Err(
            "MSCM1 envelope matched owned key_id but failed constant-time MAC verification".into(),
        )
    }
}

// ===========================================================================
// Strict Zero-Dep JSON Parser (volatile-zeroizes all JVal::Str on Drop)
// ===========================================================================

enum JVal {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Array(Vec<JVal>),
    Object(Vec<(String, JVal)>),
}

impl Drop for JVal {
    fn drop(&mut self) {
        if let JVal::Str(ref mut s) = self {
            // SAFETY: writing ASCII zeroes preserves UTF-8 validity and scrubs secrets.
            unsafe {
                zeroize_bytes(s.as_bytes_mut());
            }
        }
    }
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
            return Err("truncated \\uXXXX escape in JSON".into());
        }
        let s = &self.src[self.pos..self.pos + 4];
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid hex in \\uXXXX JSON escape".into());
        }
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| "invalid \\uXXXX JSON escape".into())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err("expected '\"' starting JSON string".into());
        }
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return String::from_utf8(out)
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string());
            }
            if b < 0x20 {
                zeroize_bytes(&mut out);
                return Err("unescaped control character in JSON string".into());
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    zeroize_bytes(&mut out);
                    return Err("unterminated escape in JSON string".into());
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
                                zeroize_bytes(&mut out);
                                return Err("unpaired high surrogate in JSON string".into());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                zeroize_bytes(&mut out);
                                return Err("invalid low surrogate in JSON string".into());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            char::from_u32(cp).ok_or_else(|| "invalid Unicode scalar".to_string())?
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            zeroize_bytes(&mut out);
                            return Err("unpaired low surrogate in JSON string".into());
                        } else {
                            char::from_u32(code as u32)
                                .ok_or_else(|| "invalid Unicode scalar".to_string())?
                        };
                        let mut ubuf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut ubuf).as_bytes());
                    }
                    _ => {
                        zeroize_bytes(&mut out);
                        return Err("invalid escape sequence in JSON string".into());
                    }
                }
            } else {
                out.push(b);
                self.pos += 1;
            }
        }
        zeroize_bytes(&mut out);
        Err("unterminated JSON string".into())
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= self.bytes.len() {
            return Err("truncated JSON number".into());
        }
        match self.bytes[self.pos] {
            b'0' => {
                self.pos += 1;
                if self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    return Err("leading zero in JSON number".into());
                }
            }
            b'1'..=b'9' => {
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".into()),
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            let fstart = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == fstart {
                return Err("trailing decimal point in JSON number".into());
            }
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth limit exceeded".into());
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err("unexpected end of JSON".into());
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
            _ => Err("unexpected JSON token".into()),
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
                return Err("unterminated JSON array".into());
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Ok(JVal::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".into()),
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
                return Err(format!("duplicate JSON key '{key}'"));
            }
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                return Err("expected ':' after JSON key".into());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("unterminated JSON object".into());
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Ok(JVal::Object(entries));
                }
                _ => return Err("expected ',' or '}' in JSON object".into()),
            }
        }
    }
}

fn parse_json_obj(body: &str) -> Result<Vec<(String, JVal)>, String> {
    let mut p = JParser::new(body);
    let mut val = p.parse_value(1)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing characters after JSON object".into());
    }
    match &mut val {
        JVal::Object(entries) => Ok(std::mem::take(entries)),
        _ => Err("expected top-level JSON object".into()),
    }
}

fn obj_get<'a>(obj: &'a [(String, JVal)], key: &str) -> Option<&'a JVal> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn obj_str<'a>(obj: &'a [(String, JVal)], key: &str) -> Result<Option<&'a str>, String> {
    match obj_get(obj, key) {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Str(s)) => Ok(Some(s.as_str())),
        _ => Err(format!("'{key}' must be a string")),
    }
}

fn obj_req_str<'a>(obj: &'a [(String, JVal)], key: &str) -> Result<&'a str, String> {
    obj_str(obj, key)?.ok_or_else(|| format!("missing required field '{key}'"))
}

fn obj_u64(obj: &[(String, JVal)], key: &str) -> Result<Option<u64>, String> {
    match obj_get(obj, key) {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Num(s)) | Some(JVal::Str(s)) => {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("'{key}' must be a non-negative integer"));
            }
            s.parse::<u64>()
                .map(Some)
                .map_err(|_| format!("'{key}' overflows u64"))
        }
        _ => Err(format!("'{key}' must be an unsigned integer")),
    }
}

fn obj_bool(obj: &[(String, JVal)], key: &str) -> Result<Option<bool>, String> {
    match obj_get(obj, key) {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Bool(b)) => Ok(Some(*b)),
        _ => Err(format!("'{key}' must be a boolean")),
    }
}

fn decode_hex_exact_32(hex_str: &str, field: &str) -> Result<[u8; 32], String> {
    let t = hex_str.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{field} must be 64 hex characters (32 bytes)"));
    }
    let mut v = hex::decode(t).map_err(|_| format!("invalid hex in {field}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    zeroize_bytes(&mut v);
    Ok(out)
}

fn decode_hex_exact_33(hex_str: &str, field: &str) -> Result<[u8; 33], String> {
    let t = hex_str.trim();
    if t.len() != 66 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{field} must be 66 hex characters (33-byte compressed secp256k1 pubkey)"
        ));
    }
    let v = hex::decode(t).map_err(|_| format!("invalid hex in {field}"))?;
    let mut out = [0u8; 33];
    out.copy_from_slice(&v);
    validate_compressed_pubkey(&out).map_err(|e| format!("invalid {field}: {e}"))?;
    Ok(out)
}

fn decode_envelope_hex(hex_str: &str, field: &str) -> Result<Vec<u8>, String> {
    let t = hex_str.trim();
    let max_hex_len = StealthBucket::B16384.envelope_len() * 2;
    if t.is_empty() || t.len() > max_hex_len || t.len() % 2 != 0 {
        return Err(format!(
            "{field} hex length {} out of bounds (max {max_hex_len})",
            t.len()
        ));
    }
    if !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{field} contains non-hex characters"));
    }
    hex::decode(t).map_err(|e| format!("invalid {field}: {e}"))
}

// ===========================================================================
// C-ABI Implementation Entrypoints called from `mastercoin-mobile-ffi/src/lib.rs`
// ===========================================================================

pub(crate) fn stealth_comm_seal_impl(params_json: &str) -> Result<String, String> {
    let obj = parse_json_obj(params_json)?;
    let recipient_raw = obj_req_str(&obj, "recipient_subaddress")?;
    let (recipient_net, recipient) = validate_subaddress_str(recipient_raw)?;

    let thread_id = match obj_str(&obj, "thread_id_hex")? {
        Some(th) if !th.trim().is_empty() => decode_hex_exact_32(th, "thread_id_hex")?,
        _ => {
            let mut tid = [0u8; 32];
            fill_os_random(&mut tid);
            if tid.iter().all(|&b| b == 0) {
                tid[0] = 1;
            }
            tid
        }
    };
    let seq = obj_u64(&obj, "seq")?.unwrap_or(1);
    let sent_at_unix = obj_u64(&obj, "sent_at_unix")?.unwrap_or_else(current_unix_secs);
    let kind = match obj_str(&obj, "kind")? {
        Some(k) if !k.trim().is_empty() => StealthMessageKind::parse(k)?,
        _ => StealthMessageKind::Inquiry,
    };
    let reply_subaddress = match obj_str(&obj, "reply_subaddress")? {
        Some(r) if !r.trim().is_empty() => Some(r.trim().to_string()),
        _ => None,
    };
    let msg_body = obj_req_str(&obj, "body")?.to_string();
    let requested_bucket = match obj_u64(&obj, "bucket_bytes")? {
        Some(b) => Some(StealthBucket::from_ciphertext_len(
            usize::try_from(b).map_err(|_| "bucket_bytes out of range".to_string())?,
        )?),
        None => None,
    };

    let _ = validate_message_fields(
        &thread_id,
        sent_at_unix,
        reply_subaddress.as_deref(),
        &msg_body,
    )?;

    let auth_digest = compute_stealth_auth_digest(
        &recipient.spend_pk,
        &recipient.view_pk,
        &thread_id,
        seq,
        sent_at_unix,
        kind,
        reply_subaddress.as_deref(),
        &msg_body,
    );

    let auth_mode_raw = obj_str(&obj, "auth_mode")?.unwrap_or("anonymous");
    let sender_auth = match auth_mode_raw.trim().to_ascii_lowercase().as_str() {
        "anonymous" | "none" => SenderAuthProof::Anonymous,
        "subaddress_spend_key" | "spend_key" => {
            let mut seed =
                decode_hex_exact_32(obj_req_str(&obj, "wallet_seed_hex")?, "wallet_seed_hex")?;
            let major_u64 = obj_u64(&obj, "sender_account")?
                .or(obj_u64(&obj, "major")?)
                .unwrap_or(0);
            let minor_u64 = obj_u64(&obj, "sender_index")?
                .or(obj_u64(&obj, "minor")?)
                .unwrap_or(0);
            let major = match u32::try_from(major_u64) {
                Ok(v) => v,
                Err(_) => {
                    zeroize_bytes(&mut seed);
                    return Err("sender_account overflows u32".into());
                }
            };
            let minor = match u32::try_from(minor_u64) {
                Ok(v) => v,
                Err(_) => {
                    zeroize_bytes(&mut seed);
                    return Err("sender_index overflows u32".into());
                }
            };
            let res = SenderAuthProof::sign_with_subaddress_spend_key(
                &seed,
                SubaddressIndex::new(major, minor),
                &recipient,
                &auth_digest,
            );
            zeroize_bytes(&mut seed);
            res?
        }
        "seller_identity_key" | "identity_key" => {
            if let Some(sk_hex) = obj_str(&obj, "identity_sk_hex")? {
                if !sk_hex.trim().is_empty() {
                    let mut sk_bytes = decode_hex_exact_32(sk_hex, "identity_sk_hex")?;
                    let sk_res = SecretKey::from_bytes(sk_bytes, Network::Mainnet).map_err(|_| {
                        "identity_sk_hex is not a valid secp256k1 secret key".to_string()
                    });
                    zeroize_bytes(&mut sk_bytes);
                    let sk = sk_res?;
                    SenderAuthProof::sign_with_seller_identity_key(&sk, &recipient, &auth_digest)?
                } else {
                    return Err("identity_sk_hex cannot be empty".into());
                }
            } else {
                let identity_pubkey = decode_hex_exact_33(
                    obj_req_str(&obj, "identity_pubkey_hex")?,
                    "identity_pubkey_hex",
                )?;
                let sig_hex = obj_req_str(&obj, "der_sig_hex")?.trim();
                if sig_hex.is_empty()
                    || sig_hex.len() > MAX_DER_SIG_BYTES * 2
                    || !sig_hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err("invalid der_sig_hex".into());
                }
                let der_sig =
                    hex::decode(sig_hex).map_err(|_| "invalid der_sig_hex".to_string())?;
                let proof = SenderAuthProof::SellerIdentityKey {
                    identity_pubkey,
                    der_sig,
                };
                proof.verify(&recipient.spend_pk, &recipient.view_pk, &auth_digest)?;
                proof
            }
        }
        other => {
            return Err(format!(
                "unsupported auth_mode '{other}' (expected anonymous, subaddress_spend_key, or seller_identity_key)"
            ));
        }
    };

    let sender_pk_json = match sender_auth.sender_pubkey() {
        Some(pk) => format!("\"{}\"", hex::encode(&pk)),
        None => "null".to_string(),
    };
    let auth_mode_str = sender_auth.mode_str();

    let pt = StealthCommPlaintext {
        thread_id,
        seq,
        sent_at_unix,
        kind,
        reply_subaddress,
        body: msg_body,
        sender_auth,
        requested_bucket,
    };
    let sealed = seal_stealth_message(&recipient, &pt)?;

    Ok(format!(
        concat!(
            "{{\"ok\":true,\"protocol\":\"MSCM1\",\"version\":1,\"recipient_network\":\"{}\",",
            "\"bucket_code\":{},\"bucket_bytes\":{},\"envelope_bytes\":{},",
            "\"thread_id_hex\":\"{}\",\"seq\":{},\"sent_at_unix\":{},\"kind\":\"{}\",",
            "\"auth_mode\":\"{}\",\"sender_pubkey_hex\":{},",
            "\"envelope_hex\":\"{}\",\"msg_audit_key_hex\":\"{}\"}}"
        ),
        recipient_net.as_str(),
        sealed.bucket.code(),
        sealed.bucket.ciphertext_len(),
        sealed.envelope.len(),
        hex::encode(&thread_id),
        seq,
        sent_at_unix,
        kind.as_str(),
        auth_mode_str,
        sender_pk_json,
        hex::encode(&sealed.envelope),
        hex::encode(&sealed.msg_audit_key),
    ))
}

pub(crate) fn stealth_comm_scan_impl(params_json: &str) -> Result<String, String> {
    let obj = parse_json_obj(params_json)?;

    let major_lookahead = obj_u64(&obj, "major_lookahead")?
        .map(|v| u32::try_from(v).map_err(|_| "major_lookahead overflows u32".to_string()))
        .transpose()?
        .unwrap_or(DEFAULT_STEALTH_MAJOR_LOOKAHEAD);
    let minor_lookahead = obj_u64(&obj, "minor_lookahead")?
        .map(|v| u32::try_from(v).map_err(|_| "minor_lookahead overflows u32".to_string()))
        .transpose()?
        .unwrap_or(DEFAULT_STEALTH_MINOR_LOOKAHEAD);

    let vk = if let Some(seed_hex) = obj_str(&obj, "wallet_seed_hex")? {
        if !seed_hex.trim().is_empty() {
            let mut seed = decode_hex_exact_32(seed_hex, "wallet_seed_hex")?;
            let wallet_res = SubaddressWallet::from_seed(&seed);
            zeroize_bytes(&mut seed);
            let wallet = wallet_res?;
            wallet.export_view_key()?
        } else {
            return Err("wallet_seed_hex cannot be empty".into());
        }
    } else {
        let spend_pk = decode_hex_exact_33(obj_req_str(&obj, "spend_pk_hex")?, "spend_pk_hex")?;
        let mut view_sk_raw =
            decode_hex_exact_32(obj_req_str(&obj, "view_sk_hex")?, "view_sk_hex")?;
        let maybe_view_sk = Scalar::from_be_bytes_exact(&raw_view_sk_ref(&view_sk_raw));
        zeroize_bytes(&mut view_sk_raw);
        let mut view_sk = maybe_view_sk
            .ok_or_else(|| "view_sk_hex is not a canonical secp256k1 scalar".to_string())?;
        let mut prf_raw =
            decode_hex_exact_32(obj_req_str(&obj, "view_prf_key_hex")?, "view_prf_key_hex")?;
        let vk_res = SubaddressViewKey::from_parts(spend_pk, view_sk, prf_raw);
        zeroize_u64s(&mut view_sk.0);
        zeroize_bytes(&mut prf_raw);
        vk_res?
    };

    let mut inbox =
        StealthCommInbox::from_view_key_with_lookahead(&vk, major_lookahead, minor_lookahead)?;

    if let Some(extra_val) = obj_get(&obj, "extra_indices") {
        let JVal::Array(items) = extra_val else {
            return Err("'extra_indices' must be a JSON array".into());
        };
        if items.len() > 64 {
            return Err("extra_indices exceeds 64-entry cap".into());
        }
        for item in items {
            let JVal::Object(io) = item else {
                return Err("extra_indices entry must be a JSON object".into());
            };
            let maj = u32::try_from(
                obj_u64(io, "major")?.ok_or_else(|| "missing major in extra_indices".to_string())?,
            )
            .map_err(|_| "major overflows u32".to_string())?;
            let min = u32::try_from(
                obj_u64(io, "minor")?.ok_or_else(|| "missing minor in extra_indices".to_string())?,
            )
            .map_err(|_| "minor overflows u32".to_string())?;
            inbox.register_index(SubaddressIndex::new(maj, min))?;
        }
    }

    let mut raw_envelopes: Vec<Vec<u8>> = Vec::new();
    if let Some(arr_val) = obj_get(&obj, "envelopes_hex") {
        let JVal::Array(items) = arr_val else {
            return Err("'envelopes_hex' must be a JSON array of hex strings".into());
        };
        if items.is_empty() || items.len() > MAX_STEALTH_SCAN_BATCH {
            return Err(format!(
                "envelopes_hex length {} must be in 1..={MAX_STEALTH_SCAN_BATCH}",
                items.len()
            ));
        }
        for (idx, item) in items.iter().enumerate() {
            let JVal::Str(s) = item else {
                return Err(format!("envelopes_hex[{idx}] must be a hex string"));
            };
            raw_envelopes.push(decode_envelope_hex(s, "envelopes_hex")?);
        }
    } else if let Some(single) = obj_str(&obj, "envelope_hex")? {
        raw_envelopes.push(decode_envelope_hex(single, "envelope_hex")?);
    } else {
        return Err("missing 'envelope_hex' or 'envelopes_hex'".into());
    }

    let mut matched = Vec::new();
    let mut non_owned_skipped = 0usize;
    let mut duplicate_skipped = 0usize;
    for env in &raw_envelopes {
        let (opt, was_dup) = inbox.scan_envelope_with_dup_flag(env)?;
        match opt {
            Some(m) => matched.push(m),
            None if was_dup => duplicate_skipped += 1,
            None => non_owned_skipped += 1,
        }
    }

    let msgs_json: Vec<String> = matched.iter().map(|m| m.to_json()).collect();
    Ok(format!(
        concat!(
            "{{\"ok\":true,\"protocol\":\"MSCM1\",\"spend_pk_hex\":\"{}\",",
            "\"registered_subaddresses\":{},\"scanned_count\":{},\"matched_count\":{},",
            "\"non_owned_skipped\":{},\"duplicate_skipped\":{},\"mlkem_decaps_performed\":{},",
            "\"messages\":[{}]}}"
        ),
        hex::encode(&inbox.spend_pk),
        inbox.registered_count,
        raw_envelopes.len(),
        matched.len(),
        non_owned_skipped,
        duplicate_skipped,
        inbox.mlkem_decaps_count,
        msgs_json.join(","),
    ))
}

#[inline]
fn raw_view_sk_ref(b: &[u8; 32]) -> &[u8; 32] {
    b
}

pub(crate) fn stealth_comm_audit_open_impl(params_json: &str) -> Result<String, String> {
    let obj = parse_json_obj(params_json)?;
    let envelope = decode_envelope_hex(obj_req_str(&obj, "envelope_hex")?, "envelope_hex")?;
    let mut audit_key =
        decode_hex_exact_32(obj_req_str(&obj, "msg_audit_key_hex")?, "msg_audit_key_hex")?;
    let res = verify_and_open_with_audit_key(&envelope, &audit_key);
    zeroize_bytes(&mut audit_key);
    let opened = res?;

    Ok(format!(
        "{{\"ok\":true,\"protocol\":\"MSCM1\",\"disclosure_scope\":\"single_message_only\",{}}}",
        opened.to_json_fields()
    ))
}

pub(crate) fn privacy_dial_preview_impl(params_json: &str) -> Result<String, String> {
    let obj = parse_json_obj(params_json)?;
    let seller_pubkey =
        decode_hex_exact_33(obj_req_str(&obj, "seller_pubkey")?, "seller_pubkey")?;

    let mut disclosed_fields = Vec::new();
    let mut redacted_fields = vec!["txids".to_string(), "trade_amounts".to_string()];

    let audience_raw = obj_str(&obj, "audience")?.unwrap_or("public");
    let (
        audience_mode,
        circle_name,
        circle_key_commitment_hex,
        direct_buyer_subaddress,
        direct_buyer_network,
    ) = match audience_raw.trim().to_ascii_lowercase().as_str() {
        "public" => {
            disclosed_fields.push("public_listing_visibility".to_string());
            ("public", None, None, None, None)
        }
        "trusted_circle" | "circle" => {
            let cname = obj_req_str(&obj, "circle_name")?.trim();
            if cname.is_empty()
                || cname.len() > MAX_CIRCLE_NAME_BYTES
                || has_any_control_char(cname)
            {
                return Err(format!(
                    "circle_name must be 1..={MAX_CIRCLE_NAME_BYTES} printable bytes without control chars"
                ));
            }
            let mut key_bytes = decode_hex_exact_32(
                obj_req_str(&obj, "circle_key_hex")?,
                "circle_key_hex",
            )?;
            if key_bytes.iter().all(|&b| b == 0) {
                zeroize_bytes(&mut key_bytes);
                return Err("circle_key_hex cannot be all zeros".into());
            }
            let mut commit_in = Vec::with_capacity(DOMAIN_PRIVACY_CIRCLE.len() + 32);
            commit_in.extend_from_slice(DOMAIN_PRIVACY_CIRCLE);
            commit_in.extend_from_slice(&key_bytes);
            let commit = sha3_256(&commit_in);
            zeroize_bytes(&mut commit_in);
            zeroize_bytes(&mut key_bytes);

            disclosed_fields.push("circle_name".to_string());
            disclosed_fields.push("circle_key_commitment".to_string());
            redacted_fields.push("public_listing_visibility".to_string());
            redacted_fields.push("circle_key_secret".to_string());
            (
                "trusted_circle",
                Some(cname.to_string()),
                Some(hex::encode(&commit)),
                None,
                None,
            )
        }
        "direct_subaddress_only" | "direct_subaddress" | "direct" => {
            let bsub = obj_req_str(&obj, "buyer_subaddress")?;
            let (net, _) = validate_subaddress_str(bsub)?;
            disclosed_fields.push("direct_buyer_subaddress".to_string());
            redacted_fields.push("public_listing_visibility".to_string());
            redacted_fields.push("circle_membership".to_string());
            (
                "direct_subaddress_only",
                None,
                None,
                Some(bsub.to_string()),
                Some(net.as_str().to_string()),
            )
        }
        other => {
            return Err(format!(
                "unsupported audience '{other}' (expected public, trusted_circle, or direct_subaddress_only)"
            ));
        }
    };

    let contact_mode_raw = obj_str(&obj, "contact_mode")?.unwrap_or("stealth_subaddress_only");
    let contact_mode = match contact_mode_raw.trim().to_ascii_lowercase().as_str() {
        "stealth_subaddress_only" | "subaddress_only" | "stealth" => "stealth_subaddress_only",
        "stealth_plus_onion" | "onion" => "stealth_plus_onion",
        "arbiter_escrow_only" | "escrow_only" => "arbiter_escrow_only",
        other => {
            return Err(format!(
                "unsupported contact_mode '{other}' (expected stealth_subaddress_only, stealth_plus_onion, or arbiter_escrow_only)"
            ));
        }
    };

    let sanitized_badge = match obj_str(&obj, "l1_badge_tier")? {
        None => None,
        Some(b) => {
            let t = b.trim();
            if t.is_empty() {
                None
            } else {
                if t.len() > MAX_BADGE_TIER_BYTES || has_any_control_char(t) {
                    return Err(format!(
                        "l1_badge_tier must be 1..={MAX_BADGE_TIER_BYTES} printable chars without control chars"
                    ));
                }
                Some(t.to_string())
            }
        }
    };

    let mut comment_preimages: HashMap<[u8; 32], String> = HashMap::new();
    if let Some(rc_val) = obj_get(&obj, "review_comments") {
        let JVal::Array(items) = rc_val else {
            return Err("'review_comments' must be a JSON array".into());
        };
        if items.len() > MAX_CURATED_BLIND_REVIEWS {
            return Err("review_comments exceeds 64-entry cap".into());
        }
        for item in items {
            let JVal::Object(co) = item else {
                return Err("review_comments entry must be a JSON object".into());
            };
            let ch = decode_hex_exact_32(
                obj_req_str(co, "comment_hash_hex")?,
                "comment_hash_hex",
            )?;
            let text = obj_req_str(co, "comment")?.to_string();
            comment_preimages.insert(ch, text);
        }
    }

    let mut wot = WotGraph::new();
    if let Some(seeds_val) = obj_get(&obj, "trusted_seeds") {
        let JVal::Array(items) = seeds_val else {
            return Err("'trusted_seeds' must be a JSON array".into());
        };
        if items.len() > 64 {
            return Err("trusted_seeds exceeds 64-entry cap".into());
        }
        for item in items {
            let JVal::Str(pk_hex) = item else {
                return Err("trusted_seeds entry must be a 66-hex pubkey string".into());
            };
            let pk = decode_hex_exact_33(pk_hex, "trusted_seeds")?;
            wot.add_trusted_seed(pk, 100)?;
        }
    }
    if let Some(bundle_raw) = obj_str(&obj, "wot_bundle_json")? {
        if !bundle_raw.trim().is_empty() {
            ingest_bundle_or_artifact_json(&mut wot, bundle_raw)?;
        }
    }

    let eval = wot.evaluate(seller_pubkey, WotRole::Seller)?;
    let mut verified_reviews: Vec<AnonymousReview> = wot
        .reviews()
        .into_iter()
        .filter(|r| {
            r.token.subject_pubkey == seller_pubkey
                && r.token.subject_role == WotRole::Seller
                && r.token.issuer_pubkey != seller_pubkey
        })
        .collect();
    for rev in &verified_reviews {
        if !rev.verify()? {
            return Err("AnonymousReview failed cryptographic verification".into());
        }
    }
    verified_reviews.sort_by(|a, b| {
        b.issued_at
            .cmp(&a.issued_at)
            .then_with(|| a.token.token_id.cmp(&b.token.token_id))
    });

    let actual_avg_rating_milli: Option<u16> = if eval.wot_weighted_anon_reviews > 0 {
        Some(eval.anon_rating_avg_tenths.saturating_mul(100))
    } else if !verified_reviews.is_empty() {
        let sum_milli: u64 = verified_reviews
            .iter()
            .map(|r| (r.rating as u64) * 1_000)
            .sum();
        let avg = sum_milli / (verified_reviews.len() as u64);
        Some(u16::try_from(avg).unwrap_or(5_000))
    } else {
        None
    };

    let resolve_verified_comment = |comment_hash: &[u8; 32]| -> Result<Option<String>, String> {
        let Some(text) = comment_preimages.get(comment_hash) else {
            return Ok(None);
        };
        if text.is_empty()
            || text.len() > MAX_REVIEW_COMMENT_BYTES
            || has_forbidden_body_control_char(text)
        {
            return Err(format!(
                "review comment must be 1..={MAX_REVIEW_COMMENT_BYTES} valid chars without forbidden control characters"
            ));
        }
        let actual_hash = sha256(text.as_bytes());
        if !ct_eq_bytes(&actual_hash, comment_hash) {
            return Err("review comment preimage does not match AnonymousReview comment_hash".into());
        }
        Ok(Some(text.clone()))
    };

    let mut disclosed_identity_pubkey: Option<String> = None;
    let mut disclosed_display_name: Option<String> = None;
    let mut disclosed_onion_endpoint: Option<String> = None;
    let mut disclosed_wot_verdict: Option<String> = None;
    let mut disclosed_wot_score: Option<u8> = None;
    let mut disclosed_happy_trades: Option<usize> = None;
    let mut disclosed_avg_rating_milli: Option<u16> = None;
    let mut meets_min_happy_trades: Option<bool> = None;
    let mut meets_min_rating: Option<bool> = None;
    let mut disclosed_l1_badge: Option<String> = None;
    let mut reviews_json: Vec<String> = Vec::new();

    let opt_str = |v: &Option<String>| -> String {
        match v {
            Some(s) => format!("\"{}\"", json_escape(s)),
            None => "null".to_string(),
        }
    };

    let rep_raw = obj_str(&obj, "reputation")?.unwrap_or("threshold_only");
    let reputation_mode = match rep_raw.trim().to_ascii_lowercase().as_str() {
        "zero_history" | "zero" => {
            redacted_fields.extend([
                "identity_pubkey".to_string(),
                "display_name".to_string(),
                "onion_endpoint".to_string(),
                "wot_verdict".to_string(),
                "wot_score".to_string(),
                "happy_trade_count".to_string(),
                "avg_rating".to_string(),
                "reviews".to_string(),
                "review_comments".to_string(),
                "l1_badge".to_string(),
            ]);
            "zero_history"
        }
        "threshold_only" | "threshold" => {
            let min_happy_trades = u32::try_from(obj_u64(&obj, "min_happy_trades")?.unwrap_or(5))
                .map_err(|_| "min_happy_trades overflows u32".to_string())?;
            let min_avg_rating_milli =
                u16::try_from(obj_u64(&obj, "min_avg_rating_milli")?.unwrap_or(4_500))
                    .map_err(|_| "min_avg_rating_milli overflows u16".to_string())?;
            if min_avg_rating_milli > 5_000 {
                return Err("min_avg_rating_milli cannot exceed 5000".into());
            }
            let include_l1_badge = obj_bool(&obj, "include_l1_badge")?.unwrap_or(false);

            meets_min_happy_trades = Some(eval.happy_wot_receipts >= (min_happy_trades as usize));
            meets_min_rating = Some(if min_avg_rating_milli == 0 {
                true
            } else {
                actual_avg_rating_milli.is_some_and(|avg| avg >= min_avg_rating_milli)
            });
            disclosed_fields.push("meets_min_happy_trades".to_string());
            disclosed_fields.push("meets_min_rating".to_string());

            if include_l1_badge {
                if let Some(b) = sanitized_badge {
                    disclosed_l1_badge = Some(b);
                    disclosed_fields.push("l1_badge".to_string());
                } else {
                    redacted_fields.push("l1_badge".to_string());
                }
            } else {
                redacted_fields.push("l1_badge".to_string());
            }
            redacted_fields.extend([
                "identity_pubkey".to_string(),
                "display_name".to_string(),
                "onion_endpoint".to_string(),
                "exact_happy_trade_count".to_string(),
                "exact_avg_rating".to_string(),
                "reviews".to_string(),
                "review_comments".to_string(),
            ]);
            "threshold_only"
        }
        "curated_blind_reviews" | "curated_reviews" => {
            let max_reviews = usize::try_from(obj_u64(&obj, "max_reviews")?.unwrap_or(5))
                .map_err(|_| "max_reviews out of range".to_string())?;
            if max_reviews > MAX_CURATED_BLIND_REVIEWS {
                return Err(format!(
                    "max_reviews ({max_reviews}) exceeds MAX_CURATED_BLIND_REVIEWS ({MAX_CURATED_BLIND_REVIEWS})"
                ));
            }
            let include_comments = obj_bool(&obj, "include_comments")?.unwrap_or(false);
            for rev in verified_reviews.iter().take(max_reviews) {
                let comment = if include_comments {
                    resolve_verified_comment(&rev.comment_hash)?
                } else {
                    None
                };
                reviews_json.push(format!(
                    "{{\"token_id_hex\":\"{}\",\"rating\":{},\"issued_at\":{},\"comment_hash_hex\":\"{}\",\"comment\":{}}}",
                    hex::encode(&rev.token.token_id),
                    rev.rating,
                    rev.issued_at,
                    hex::encode(&rev.comment_hash),
                    opt_str(&comment),
                ));
            }
            disclosed_avg_rating_milli = actual_avg_rating_milli;
            disclosed_fields.push("curated_blind_reviews".to_string());
            if disclosed_avg_rating_milli.is_some() {
                disclosed_fields.push("avg_rating_milli".to_string());
            }
            if include_comments {
                disclosed_fields.push("review_comments".to_string());
            } else {
                redacted_fields.push("review_comments".to_string());
            }
            redacted_fields.extend([
                "identity_pubkey".to_string(),
                "display_name".to_string(),
                "onion_endpoint".to_string(),
                "exact_happy_trade_count".to_string(),
                "l1_badge".to_string(),
            ]);
            "curated_blind_reviews"
        }
        "full_passport" | "full" => {
            disclosed_identity_pubkey = Some(hex::encode(&seller_pubkey));
            disclosed_display_name = eval.card_display_name.clone();
            disclosed_wot_verdict = Some(eval.verdict.as_str().to_string());
            disclosed_wot_score = Some(eval.score);
            disclosed_happy_trades = Some(eval.happy_wot_receipts);
            disclosed_avg_rating_milli = actual_avg_rating_milli;
            disclosed_l1_badge = sanitized_badge;
            disclosed_fields.extend([
                "identity_pubkey".to_string(),
                "wot_verdict".to_string(),
                "wot_score".to_string(),
                "happy_trade_count".to_string(),
                "reviews".to_string(),
                "review_comments".to_string(),
            ]);
            if disclosed_display_name.is_some() {
                disclosed_fields.push("display_name".to_string());
            }
            if disclosed_avg_rating_milli.is_some() {
                disclosed_fields.push("avg_rating_milli".to_string());
            }
            if disclosed_l1_badge.is_some() {
                disclosed_fields.push("l1_badge".to_string());
            }
            if contact_mode == "stealth_plus_onion" {
                if let Some(onion) = eval.card_onion_endpoint {
                    disclosed_onion_endpoint = Some(onion);
                    disclosed_fields.push("onion_endpoint".to_string());
                } else {
                    redacted_fields.push("onion_endpoint".to_string());
                }
            } else {
                redacted_fields.push("onion_endpoint".to_string());
            }
            for rev in verified_reviews.iter().take(MAX_CURATED_BLIND_REVIEWS) {
                let comment = resolve_verified_comment(&rev.comment_hash)?;
                reviews_json.push(format!(
                    "{{\"token_id_hex\":\"{}\",\"rating\":{},\"issued_at\":{},\"comment_hash_hex\":\"{}\",\"comment\":{}}}",
                    hex::encode(&rev.token.token_id),
                    rev.rating,
                    rev.issued_at,
                    hex::encode(&rev.comment_hash),
                    opt_str(&comment),
                ));
            }
            "full_passport"
        }
        other => {
            return Err(format!(
                "unsupported reputation mode '{other}' (expected zero_history, threshold_only, curated_blind_reviews, or full_passport)"
            ));
        }
    };

    let list_str = |items: &[String]| -> String {
        let joined: Vec<String> = items
            .iter()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .collect();
        format!("[{}]", joined.join(","))
    };
    let opt_usize = |v: Option<usize>| v.map(|n| n.to_string()).unwrap_or_else(|| "null".into());
    let opt_u16 = |v: Option<u16>| v.map(|n| n.to_string()).unwrap_or_else(|| "null".into());
    let opt_u8 = |v: Option<u8>| v.map(|n| n.to_string()).unwrap_or_else(|| "null".into());
    let opt_bool = |v: Option<bool>| v.map(|b| b.to_string()).unwrap_or_else(|| "null".into());

    Ok(format!(
        concat!(
            "{{\"ok\":true,\"audience_mode\":\"{}\",\"reputation_mode\":\"{}\",\"contact_mode\":\"{}\",",
            "\"circle_name\":{},\"circle_key_commitment_hex\":{},",
            "\"direct_buyer_subaddress\":{},\"direct_buyer_network\":{},",
            "\"disclosed_fields\":{},\"redacted_fields\":{},",
            "\"disclosed_txids_count\":0,\"disclosed_amounts_count\":0,",
            "\"disclosed_identity_pubkey\":{},\"disclosed_display_name\":{},",
            "\"disclosed_onion_endpoint\":{},\"disclosed_wot_verdict\":{},\"disclosed_wot_score\":{},",
            "\"disclosed_happy_trades\":{},\"disclosed_avg_rating_milli\":{},",
            "\"meets_min_happy_trades\":{},\"meets_min_rating\":{},",
            "\"disclosed_l1_badge\":{},\"disclosed_reviews\":[{}]}}"
        ),
        audience_mode,
        reputation_mode,
        contact_mode,
        opt_str(&circle_name),
        opt_str(&circle_key_commitment_hex),
        opt_str(&direct_buyer_subaddress),
        opt_str(&direct_buyer_network),
        list_str(&disclosed_fields),
        list_str(&redacted_fields),
        opt_str(&disclosed_identity_pubkey),
        opt_str(&disclosed_display_name),
        opt_str(&disclosed_onion_endpoint),
        opt_str(&disclosed_wot_verdict),
        opt_u8(disclosed_wot_score),
        opt_usize(disclosed_happy_trades),
        opt_u16(disclosed_avg_rating_milli),
        opt_bool(meets_min_happy_trades),
        opt_bool(meets_min_rating),
        opt_str(&disclosed_l1_badge),
        reviews_json.join(","),
    ))
}
