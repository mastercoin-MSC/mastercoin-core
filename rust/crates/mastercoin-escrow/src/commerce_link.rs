//! Signed P2P Commerce Links (`mastercoin://pay` & `mastercoin://escrow`),
//! Zero-Dependency ISO/IEC 18004 QR Code Generator (Terminal UTF-8 + SVG),
//! and Zero-Config Sovereign Node Bootstrap (`commerce_link`).
//!
//! A `mastercoin://pay` link is a seller-signed direct-payment invoice. A
//! `mastercoin://escrow` link is only a seller-signed *advertisement of proposed
//! escrow terms* (arbiter, timeout, fee): it does not create an escrow, does not
//! lock any funds, and carries no buyer key, funding transaction, release path,
//! or pre-signed refund. Nothing in this module encrypts the link or any memo.
//! Before paying, the buyer must separately construct and verify an enforceable
//! escrow (for example via `crate::flow` funding plus a pre-signed `nLockTime`
//! refund) using their own keys and inputs. A buyer who pays on the strength of
//! the advertisement alone has no on-chain refund or release guarantee.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

const COMMERCE_LINK_DOMAIN: &[u8] = b"Mastercoin:CommerceLink:v1\0";
const COMMERCE_URI_CS_DOMAIN: &[u8] = b"Mastercoin:CommerceLinkCS:v1\0";

/// Minimum advertised escrow timeout, in Bitcoin blocks (about one hour).
/// Anything shorter leaves no realistic window to fund, deliver, or dispute.
pub const ESCROW_TIMEOUT_MIN_BLOCKS: u32 = 6;
/// Maximum advertised escrow timeout, in Bitcoin blocks (about 700 days).
/// Anything longer would lock a future escrow beyond a sane commerce horizon.
pub const ESCROW_TIMEOUT_MAX_BLOCKS: u32 = 100_800;

/// Hard upper bound on a commerce-link URI, in bytes. The longest URI
/// [`CommercePaymentLink::to_uri`] can produce from valid fields (16 rails,
/// memo, onion endpoint, escrow terms, maximal integers) is well under
/// half of this, so anything longer is rejected before any parsing work.
pub const MAX_URI_LEN: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommerceLinkKind {
    /// Direct P2P payment invoice (`mastercoin://pay?...`).
    DirectPay,
    /// Seller-signed advertisement of proposed escrow terms (`mastercoin://escrow?...`).
    /// This is not an escrow and creates no refund or release path by itself.
    EscrowTermsAdvertisement,
}

impl CommerceLinkKind {
    pub fn scheme_prefix(&self) -> &'static str {
        match self {
            Self::DirectPay => "mastercoin://pay?",
            Self::EscrowTermsAdvertisement => "mastercoin://escrow?",
        }
    }

    pub fn tag_byte(&self) -> u8 {
        match self {
            Self::DirectPay => 1,
            Self::EscrowTermsAdvertisement => 2,
        }
    }
}

/// Proposed escrow terms advertised inside a `mastercoin://escrow?...` link.
///
/// These fields are a seller's signed statement of terms they propose. They are
/// not binding on-chain: there is no buyer key, funding output, release script,
/// or pre-signed refund attached to them, and the arbiter named here has not
/// agreed to anything by virtue of being named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvertisedEscrowTerms {
    /// Compressed 33-byte `secp256k1` public key of the proposed escrow arbiter.
    pub arbiter_pubkey: [u8; 33],
    /// Proposed refund/dispute timeout in Bitcoin blocks, bounded to
    /// `ESCROW_TIMEOUT_MIN_BLOCKS..=ESCROW_TIMEOUT_MAX_BLOCKS`.
    pub timeout_blocks: u32,
    /// Advertised arbiter fee in basis points (100 = 1%).
    pub arbiter_fee_bps: u16,
}

/// Self-authenticating, seller-signed P2P invoice or escrow-terms advertisement link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommercePaymentLink {
    pub kind: CommerceLinkKind,
    /// Seller's 33-byte compressed `secp256k1` identity key (signs the link).
    pub seller_pubkey: [u8; 33],
    /// Target settlement asset (e.g. `"sUSDT"`, `"MSC"`, `"XMR"`, `"BTC"`).
    pub settle_asset: String,
    /// Exact requested settlement amount in atomic units.
    pub amount_atomic: u128,
    /// Network domain (`"mainnet"`, `"signet"`, `"regtest"`).
    pub network: String,
    /// Rails accepted from the buyer (e.g. `["btc-ln", "arb-usdc", "xmr", "msc-shielded"]`).
    pub accepted_rails: Vec<String>,
    /// Optional Tor v3 `.onion:port` private-link endpoint for follow-up negotiation.
    pub private_onion: Option<String>,
    /// Optional 32-byte hash commitment to a memo/order specification (hash only;
    /// this module performs no encryption).
    pub memo_hash: Option<[u8; 32]>,
    /// Unix timestamp after which this invoice expires.
    pub expires_at_unix: u64,
    /// Proposed escrow terms, present iff
    /// `kind == CommerceLinkKind::EscrowTermsAdvertisement`. Advertised terms
    /// only; they do not by themselves create an enforceable escrow.
    pub escrow_terms: Option<AdvertisedEscrowTerms>,
    /// DER-encoded ECDSA signature by `seller_pubkey` over [`Self::signing_digest`].
    pub signature: Vec<u8>,
}

fn valid_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// True iff `s` is the canonical decimal form of some unsigned integer:
/// digits only, no sign, and no leading zeros (except the value `0` itself).
fn is_canonical_decimal(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s.len() == 1 || !s.starts_with('0'))
}

/// Parse a canonical-decimal unsigned integer, rejecting `+`/leading zeros.
fn parse_canonical<T: std::str::FromStr>(s: &str, param: &str) -> Result<T, String> {
    if !is_canonical_decimal(s) {
        return Err(format!("non-canonical decimal in commerce URI param '{param}'"));
    }
    s.parse::<T>()
        .map_err(|_| format!("invalid {param} in commerce URI"))
}

/// Decode canonical lowercase hex (the only form [`hex::encode`] emits):
/// no `0x` prefix, no uppercase, no surrounding whitespace.
fn decode_canonical_hex(s: &str, param: &str) -> Result<Vec<u8>, String> {
    if s.is_empty()
        || s.len() % 2 != 0
        || !s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "non-canonical hex in commerce URI param '{param}'"
        ));
    }
    hex::decode(s).map_err(|e| format!("bad {param}: {e}"))
}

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
    stem.len() == 56
        && stem
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

impl CommercePaymentLink {
    pub fn validate_fields(&self) -> Result<(), String> {
        validate_compressed_pubkey(&self.seller_pubkey)
            .map_err(|e| format!("invalid seller_pubkey: {e}"))?;
        if !valid_token(&self.settle_asset, 32) {
            return Err("invalid settle_asset".into());
        }
        if self.amount_atomic == 0 {
            return Err("amount_atomic must be > 0".into());
        }
        if !matches!(self.network.as_str(), "mainnet" | "signet" | "regtest") {
            return Err(format!("unsupported network '{}'", self.network));
        }
        if self.accepted_rails.is_empty() || self.accepted_rails.len() > 16 {
            return Err("accepted_rails must contain 1..=16 entries".into());
        }
        for r in &self.accepted_rails {
            if !valid_token(r, 32) {
                return Err(format!("invalid rail slug '{r}'"));
            }
        }
        if let Some(ref ep) = self.private_onion {
            if !is_valid_v3_onion_ep(ep) {
                return Err(format!(
                    "private_onion must be a valid 56-char Tor v3 .onion:port, got '{ep}'"
                ));
            }
        }
        if self.expires_at_unix == 0 {
            return Err("expires_at_unix must be > 0".into());
        }
        match (self.kind, &self.escrow_terms) {
            (CommerceLinkKind::DirectPay, None) => {}
            (CommerceLinkKind::EscrowTermsAdvertisement, Some(e)) => {
                validate_compressed_pubkey(&e.arbiter_pubkey)
                    .map_err(|err| format!("invalid arbiter_pubkey: {err}"))?;
                if e.arbiter_pubkey == self.seller_pubkey {
                    return Err(
                        "advertised arbiter_pubkey must be distinct from seller_pubkey (self-arbitration)"
                            .into(),
                    );
                }
                if !(ESCROW_TIMEOUT_MIN_BLOCKS..=ESCROW_TIMEOUT_MAX_BLOCKS)
                    .contains(&e.timeout_blocks)
                {
                    return Err(format!(
                        "advertised escrow timeout_blocks {} outside {ESCROW_TIMEOUT_MIN_BLOCKS}..={ESCROW_TIMEOUT_MAX_BLOCKS}",
                        e.timeout_blocks
                    ));
                }
                if e.arbiter_fee_bps > 1_000 {
                    return Err("escrow arbiter_fee_bps exceeds 10% cap (1000 bps)".into());
                }
            }
            _ => {
                return Err("escrow terms presence must match CommerceLinkKind".into());
            }
        }
        Ok(())
    }

    /// Canonical domain-separated signing digest binding every field (excluding `signature`).
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(256);
        pre.extend_from_slice(COMMERCE_LINK_DOMAIN);
        pre.push(self.kind.tag_byte());
        pre.extend_from_slice(&self.seller_pubkey);
        pre.extend_from_slice(&(self.settle_asset.len() as u16).to_be_bytes());
        pre.extend_from_slice(self.settle_asset.as_bytes());
        pre.extend_from_slice(&self.amount_atomic.to_be_bytes());
        pre.extend_from_slice(&(self.network.len() as u16).to_be_bytes());
        pre.extend_from_slice(self.network.as_bytes());
        pre.extend_from_slice(&(self.accepted_rails.len() as u16).to_be_bytes());
        for r in &self.accepted_rails {
            pre.extend_from_slice(&(r.len() as u16).to_be_bytes());
            pre.extend_from_slice(r.as_bytes());
        }
        match &self.private_onion {
            Some(ep) => {
                pre.push(1);
                pre.extend_from_slice(&(ep.len() as u16).to_be_bytes());
                pre.extend_from_slice(ep.as_bytes());
            }
            None => pre.push(0),
        }
        match &self.memo_hash {
            Some(h) => {
                pre.push(1);
                pre.extend_from_slice(h);
            }
            None => pre.push(0),
        }
        pre.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        match &self.escrow_terms {
            Some(e) => {
                pre.push(1);
                pre.extend_from_slice(&e.arbiter_pubkey);
                pre.extend_from_slice(&e.timeout_blocks.to_be_bytes());
                pre.extend_from_slice(&e.arbiter_fee_bps.to_be_bytes());
            }
            None => pre.push(0),
        }
        sha256(&pre)
    }

    /// Sign this link using `seller_sk`, verifying `seller_sk` matches `self.seller_pubkey`.
    /// On any error `self` is left completely unchanged.
    pub fn sign(&mut self, seller_sk: &SecretKey) -> Result<(), String> {
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("seller_sk does not match seller_pubkey".into());
        }
        self.validate_fields()?;
        let digest = self.signing_digest();
        self.signature = seller_sk.sign_ecdsa_der(&digest);
        Ok(())
    }

    /// Verify field invariants, cryptographic ECDSA signature, and expiry at `now_unix`.
    pub fn verify_at(&self, now_unix: u64) -> Result<(), String> {
        self.validate_fields()?;
        if now_unix > self.expires_at_unix {
            return Err(format!(
                "commerce link expired (now={now_unix} > exp={})",
                self.expires_at_unix
            ));
        }
        let digest = self.signing_digest();
        let ok = verify_ecdsa_der(&self.seller_pubkey, &digest, &self.signature)
            .map_err(|e| format!("commerce link signature verification error: {e}"))?;
        if !ok {
            return Err("commerce link ECDSA signature invalid".into());
        }
        Ok(())
    }

    fn uri_checksum(payload_without_cs: &str) -> [u8; 4] {
        let mut pre = Vec::with_capacity(COMMERCE_URI_CS_DOMAIN.len() + payload_without_cs.len());
        pre.extend_from_slice(COMMERCE_URI_CS_DOMAIN);
        pre.extend_from_slice(payload_without_cs.as_bytes());
        let h = sha256(&pre);
        [h[0], h[1], h[2], h[3]]
    }

    /// Encode as a signed, checksummed `mastercoin://pay?...` or `mastercoin://escrow?...` URI.
    pub fn to_uri(&self) -> Result<String, String> {
        self.validate_fields()?;
        if self.signature.is_empty() {
            return Err("commerce link must be signed before URI encoding".into());
        }
        let mut body = format!(
            "{}pk={}&asset={}&amt={}&net={}&rails={}&exp={}",
            self.kind.scheme_prefix(),
            hex::encode(&self.seller_pubkey),
            self.settle_asset,
            self.amount_atomic,
            self.network,
            self.accepted_rails.join(","),
            self.expires_at_unix,
        );
        if let Some(ref ep) = self.private_onion {
            body.push_str(&format!("&onion={ep}"));
        }
        if let Some(ref mh) = self.memo_hash {
            body.push_str(&format!("&memo={}", hex::encode(mh)));
        }
        if let Some(ref e) = self.escrow_terms {
            body.push_str(&format!(
                "&arb={}&to={}&fee={}",
                hex::encode(&e.arbiter_pubkey),
                e.timeout_blocks,
                e.arbiter_fee_bps
            ));
        }
        body.push_str(&format!("&sig={}", hex::encode(&self.signature)));
        let cs = Self::uri_checksum(&body);
        Ok(format!("{body}&cs={}", hex::encode(&cs)))
    }

    /// Strictly parse, checksum-check, and signature-verify a `mastercoin://pay` or
    /// `mastercoin://escrow` URI at timestamp `now_unix`.
    pub fn parse_and_verify_uri(uri: &str, now_unix: u64) -> Result<Self, String> {
        if uri.len() > MAX_URI_LEN {
            return Err(format!(
                "commerce URI of {} bytes exceeds MAX_URI_LEN ({MAX_URI_LEN})",
                uri.len()
            ));
        }
        if !uri.is_ascii() || uri.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err("commerce URI must be printable ASCII with no whitespace".into());
        }
        let (kind, query) = if let Some(q) = uri.strip_prefix("mastercoin://pay?") {
            (CommerceLinkKind::DirectPay, q)
        } else if let Some(q) = uri.strip_prefix("mastercoin://escrow?") {
            (CommerceLinkKind::EscrowTermsAdvertisement, q)
        } else {
            return Err("URI must start with mastercoin://pay? or mastercoin://escrow?".into());
        };

        let (without_cs, cs_hex) = uri
            .rsplit_once("&cs=")
            .ok_or_else(|| "missing trailing &cs= checksum".to_string())?;
        let cs_bytes = decode_canonical_hex(cs_hex, "cs")?;
        if cs_bytes.len() != 4 || cs_bytes.as_slice() != Self::uri_checksum(without_cs) {
            return Err("commerce URI checksum mismatch (tampered or corrupted)".into());
        }

        let mut pk_hex = None;
        let mut asset = None;
        let mut amt = None;
        let mut net = None;
        let mut rails_csv = None;
        let mut exp = None;
        let mut onion = None;
        let mut memo_hex = None;
        let mut arb_hex = None;
        let mut timeout = None;
        let mut fee = None;
        let mut sig_hex = None;

        // Parameters must appear exactly once and in the canonical order
        // emitted by to_uri: pk, asset, amt, net, rails, exp, [onion],
        // [memo], [arb, to, fee], sig, cs.
        fn param_rank(k: &str) -> Option<usize> {
            Some(match k {
                "pk" => 0,
                "asset" => 1,
                "amt" => 2,
                "net" => 3,
                "rails" => 4,
                "exp" => 5,
                "onion" => 6,
                "memo" => 7,
                "arb" => 8,
                "to" => 9,
                "fee" => 10,
                "sig" => 11,
                "cs" => 12,
                _ => return None,
            })
        }
        let mut seen_keys: Vec<&str> = Vec::new();
        let mut last_rank: Option<usize> = None;
        for pair in query.split('&') {
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| "malformed query parameter".to_string())?;
            if v.is_empty() || v.contains('=') {
                return Err(format!("malformed value in commerce URI param '{k}'"));
            }
            if seen_keys.contains(&k) {
                return Err(format!("duplicate commerce URI param '{k}'"));
            }
            seen_keys.push(k);
            let rank = param_rank(k)
                .ok_or_else(|| format!("unknown commerce URI param '{k}'"))?;
            if last_rank.is_some_and(|prev| rank <= prev) {
                return Err("commerce URI params are not in canonical order".into());
            }
            last_rank = Some(rank);
            match k {
                "pk" => pk_hex = Some(v),
                "asset" => asset = Some(v.to_string()),
                "amt" => amt = Some(parse_canonical::<u128>(v, "amt")?),
                "net" => net = Some(v.to_string()),
                "rails" => rails_csv = Some(v),
                "exp" => exp = Some(parse_canonical::<u64>(v, "exp")?),
                "onion" => onion = Some(v.to_string()),
                "memo" => memo_hex = Some(v),
                "arb" => arb_hex = Some(v),
                "to" => timeout = Some(parse_canonical::<u32>(v, "to")?),
                "fee" => fee = Some(parse_canonical::<u16>(v, "fee")?),
                "sig" => sig_hex = Some(v),
                "cs" => {}
                _ => unreachable!("param_rank accepted only known keys"),
            }
        }
        if seen_keys.last() != Some(&"cs") {
            return Err("commerce URI checksum param 'cs' must be last".into());
        }

        let pk_v = decode_canonical_hex(pk_hex.ok_or("missing pk")?, "pk")?;
        if pk_v.len() != 33 {
            return Err("pk must be 33 bytes".into());
        }
        let seller_pubkey: [u8; 33] = pk_v.try_into().unwrap();

        let memo_hash = match memo_hex {
            Some(h) => {
                let b = decode_canonical_hex(h, "memo")?;
                if b.len() != 32 {
                    return Err("memo must be 32 bytes".into());
                }
                Some(b.try_into().unwrap())
            }
            None => None,
        };

        // Fail closed on cross-kind params: escrow-terms params have no meaning on a
        // direct-pay link and must never be silently discarded there (two distinct
        // URI strings would otherwise verify as the same signed link).
        let escrow_terms = if kind == CommerceLinkKind::EscrowTermsAdvertisement {
            let arb_v = decode_canonical_hex(arb_hex.ok_or("missing arb")?, "arb")?;
            if arb_v.len() != 33 {
                return Err("arb must be 33 bytes".into());
            }
            Some(AdvertisedEscrowTerms {
                arbiter_pubkey: arb_v.try_into().unwrap(),
                timeout_blocks: timeout.ok_or("missing to")?,
                arbiter_fee_bps: fee.ok_or("missing fee")?,
            })
        } else {
            if arb_hex.is_some() || timeout.is_some() || fee.is_some() {
                return Err(
                    "escrow-terms params (arb/to/fee) are not allowed on a mastercoin://pay link"
                        .into(),
                );
            }
            None
        };

        let signature = decode_canonical_hex(sig_hex.ok_or("missing sig")?, "sig")?;

        let rails_raw = rails_csv.ok_or("missing rails")?;
        let mut accepted_rails: Vec<String> = Vec::new();
        for segment in rails_raw.split(',') {
            if segment.is_empty() {
                return Err("empty segment in rails list".into());
            }
            accepted_rails.push(segment.to_string());
        }

        let link = Self {
            kind,
            seller_pubkey,
            settle_asset: asset.ok_or("missing asset")?,
            amount_atomic: amt.ok_or("missing amt")?,
            network: net.ok_or("missing net")?,
            accepted_rails,
            private_onion: onion,
            memo_hash,
            expires_at_unix: exp.ok_or("missing exp")?,
            escrow_terms,
            signature,
        };
        link.verify_at(now_unix)?;
        // Canonical-form invariant: exactly one URI string may verify as a
        // given signed link, the one to_uri emits. This catches any residual
        // spelling the field parsers above might have normalized away.
        if link.to_uri()? != uri {
            return Err("non-canonical commerce URI".into());
        }
        Ok(link)
    }
}

// ---------------------------------------------------------------------------
// Zero-Dependency ISO/IEC 18004 QR Code Generator (Byte Mode, Level M, V1..V22)
// ---------------------------------------------------------------------------

struct QrVersionSpec {
    version: u8,
    size: usize,
    /// Total data codewords at Error Correction Level M.
    data_cw: usize,
    /// EC codewords per block at Level M.
    ec_per_block: usize,
    /// (group1_blocks, group1_data_cw, group2_blocks, group2_data_cw).
    blocks: (usize, usize, usize, usize),
    /// Alignment pattern center coordinates (empty for V1).
    align: Vec<usize>,
}

/// Highest QR version [`QrCode::encode_byte_m`] will emit at Level M.
/// Capped at V22 (779 byte-mode bytes): every version in 1..=22 is
/// decode-verified, and 779 bytes covers commerce-link URIs (the largest
/// realistic fixture is under 500 bytes). Longer payloads fail with an
/// explicit capacity error rather than emitting an unverified symbol.
const QR_MAX_VERSION_M: u8 = 22;

/// ISO/IEC 18004 EC codewords per block at Level M, for Versions 1..=22.
const QR_EC_PER_BLOCK_M: [usize; 22] = [
    10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28,
];

/// ISO/IEC 18004 number of EC blocks at Level M, for Versions 1..=22.
const QR_NUM_BLOCKS_M: [usize; 22] = [
    1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17,
];

/// Total (data + EC) codewords that fit in a Version-`version` symbol: the
/// raw module count less function patterns (and version info from V7 up).
fn qr_raw_data_codewords(version: u8) -> usize {
    let v = version as usize;
    let mut result = (16 * v + 128) * v + 64;
    if v >= 2 {
        let num_align = v / 7 + 2;
        result -= (25 * num_align - 10) * num_align - 55;
        if v >= 7 {
            result -= 36;
        }
    }
    result / 8
}

/// Alignment pattern center coordinates for `version` (empty for V1).
fn qr_alignment_positions(version: u8) -> Vec<usize> {
    let v = version as usize;
    if v == 1 {
        return Vec::new();
    }
    let num = v / 7 + 2;
    let step = if v == 32 {
        26
    } else {
        (v * 4 + num * 2 + 1) / (num * 2 - 2) * 2
    };
    let size = 17 + 4 * v;
    let mut result = vec![0usize; num];
    result[0] = 6;
    let mut pos = size - 7;
    for i in (1..num).rev() {
        result[i] = pos;
        pos -= step;
    }
    result
}

fn qr_spec_m(version: u8) -> QrVersionSpec {
    let idx = (version - 1) as usize;
    let ec_per_block = QR_EC_PER_BLOCK_M[idx];
    let num_blocks = QR_NUM_BLOCKS_M[idx];
    let raw_cw = qr_raw_data_codewords(version);
    let data_cw = raw_cw - ec_per_block * num_blocks;
    let short_block_total = raw_cw / num_blocks;
    let num_short = num_blocks - raw_cw % num_blocks;
    let num_long = num_blocks - num_short;
    QrVersionSpec {
        version,
        size: 17 + 4 * (version as usize),
        data_cw,
        ec_per_block,
        blocks: (
            num_short,
            short_block_total - ec_per_block,
            num_long,
            if num_long == 0 {
                0
            } else {
                short_block_total + 1 - ec_per_block
            },
        ),
        align: qr_alignment_positions(version),
    }
}

/// Byte-mode payload capacity of `spec` at Level M, in bytes.
fn qr_byte_capacity_m(spec: &QrVersionSpec) -> usize {
    let count_bits = if spec.version <= 9 { 8 } else { 16 };
    (spec.data_cw * 8 - 4 - count_bits) / 8
}

fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1d; // x^8 + x^4 + x^3 + x^2 + 1
        }
        b >>= 1;
    }
    res
}

fn rs_generator_poly(degree: usize) -> Vec<u8> {
    let mut poly = vec![1u8];
    let mut root = 1u8;
    for _ in 0..degree {
        let mut next = vec![0u8; poly.len() + 1];
        for (i, &c) in poly.iter().enumerate() {
            next[i] ^= c;
            next[i + 1] ^= gf256_mul(c, root);
        }
        poly = next;
        root = gf256_mul(root, 2);
    }
    poly
}

fn rs_compute_ec(data: &[u8], ec_len: usize) -> Vec<u8> {
    let gen = rs_generator_poly(ec_len);
    let mut rem = vec![0u8; ec_len];
    for &b in data {
        let factor = b ^ rem[0];
        rem.remove(0);
        rem.push(0);
        for i in 0..ec_len {
            rem[i] ^= gf256_mul(gen[i + 1], factor);
        }
    }
    rem
}

/// BCH(15, 5) format bits for Level M (`ec_bits = 00`) and mask `0..=7`.
fn qr_format_bits_level_m(mask: u8) -> u16 {
    let data = (0u16 << 3) | (mask as u16 & 0x07); // Level M = 00
    let mut rem = data << 10;
    for i in (0..5).rev() {
        if (rem & (1 << (i + 10))) != 0 {
            rem ^= 0x537 << i;
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

/// Golay(18, 6) version info bits for Versions 7 and up.
fn qr_version_bits(version: u8) -> u32 {
    let mut rem = (version as u32) << 12;
    for i in (0..6).rev() {
        if (rem & (1 << (i + 12))) != 0 {
            rem ^= 0x1f25 << i;
        }
    }
    ((version as u32) << 12) | rem
}

/// Standards-compliant ISO/IEC 18004 QR Code matrix (`modules[y * size + x] == true` means dark).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrCode {
    pub version: u8,
    pub size: usize,
    pub mask: u8,
    pub modules: Vec<bool>,
}

impl QrCode {
    #[inline]
    pub fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }

    /// Encode arbitrary UTF-8 / binary bytes into a scannable Level-M QR Code
    /// (smallest fitting Version, 1 through [`QR_MAX_VERSION_M`]).
    pub fn encode_byte_m(payload: &[u8]) -> Result<Self, String> {
        let spec = (1..=QR_MAX_VERSION_M)
            .map(qr_spec_m)
            .find(|s| payload.len() <= qr_byte_capacity_m(s))
            .ok_or_else(|| {
                format!(
                    "payload of {} bytes exceeds QR V{QR_MAX_VERSION_M}-M capacity ({} bytes)",
                    payload.len(),
                    qr_byte_capacity_m(&qr_spec_m(QR_MAX_VERSION_M))
                )
            })?;

        // 1. Build bit stream (Mode 0100 = Byte, char count, payload, terminator, pad bytes)
        let mut bits: Vec<bool> = Vec::with_capacity(spec.data_cw * 8);
        let push_bits = |v: &mut Vec<bool>, val: u32, len: usize| {
            for i in (0..len).rev() {
                v.push(((val >> i) & 1) != 0);
            }
        };
        push_bits(&mut bits, 0b0100, 4);
        let count_bits = if spec.version <= 9 { 8 } else { 16 };
        push_bits(&mut bits, payload.len() as u32, count_bits);
        for &b in payload {
            push_bits(&mut bits, b as u32, 8);
        }
        let max_bits = spec.data_cw * 8;
        let term = (max_bits - bits.len()).min(4);
        push_bits(&mut bits, 0, term);
        while bits.len() % 8 != 0 {
            bits.push(false);
        }
        let mut data_bytes: Vec<u8> = bits
            .chunks(8)
            .map(|c| {
                let mut v = 0u8;
                for &bit in c {
                    v = (v << 1) | (bit as u8);
                }
                v
            })
            .collect();
        let pad_cycle = [0xec_u8, 0x11_u8];
        let mut pi = 0;
        while data_bytes.len() < spec.data_cw {
            data_bytes.push(pad_cycle[pi % 2]);
            pi += 1;
        }

        // 2. Split into RS blocks & interleave data + EC codewords
        let (g1_n, g1_len, g2_n, g2_len) = spec.blocks;
        let mut data_blocks: Vec<Vec<u8>> = Vec::with_capacity(g1_n + g2_n);
        let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(g1_n + g2_n);
        let mut cursor = 0;
        for _ in 0..g1_n {
            let blk = data_bytes[cursor..cursor + g1_len].to_vec();
            cursor += g1_len;
            ec_blocks.push(rs_compute_ec(&blk, spec.ec_per_block));
            data_blocks.push(blk);
        }
        for _ in 0..g2_n {
            let blk = data_bytes[cursor..cursor + g2_len].to_vec();
            cursor += g2_len;
            ec_blocks.push(rs_compute_ec(&blk, spec.ec_per_block));
            data_blocks.push(blk);
        }

        let max_dlen = g1_len.max(g2_len);
        let mut codewords = Vec::new();
        for i in 0..max_dlen {
            for blk in &data_blocks {
                if i < blk.len() {
                    codewords.push(blk[i]);
                }
            }
        }
        for i in 0..spec.ec_per_block {
            for ec in &ec_blocks {
                codewords.push(ec[i]);
            }
        }

        // 3. Place fixed function patterns (finders, separators, timing, alignment, reserved)
        let n = spec.size;
        let mut base = vec![false; n * n];
        let mut is_fn = vec![false; n * n];

        let set_fn = |grid: &mut [bool], mask_fn: &mut [bool], x: usize, y: usize, dark: bool| {
            grid[y * n + x] = dark;
            mask_fn[y * n + x] = true;
        };

        // Finder patterns + 1-module white separators
        for &(fx, fy) in &[(0usize, 0usize), (n - 7, 0), (0, n - 7)] {
            for dy in -1i32..=7 {
                for dx in -1i32..=7 {
                    let x = fx as i32 + dx;
                    let y = fy as i32 + dy;
                    if x < 0 || y < 0 || x >= n as i32 || y >= n as i32 {
                        continue;
                    }
                    let dist = (dx - 3).abs().max((dy - 3).abs());
                    let dark = dist != 2 && dist != 4;
                    set_fn(&mut base, &mut is_fn, x as usize, y as usize, dark);
                }
            }
        }

        // Timing patterns
        for i in 8..(n - 8) {
            let dark = i % 2 == 0;
            set_fn(&mut base, &mut is_fn, i, 6, dark);
            set_fn(&mut base, &mut is_fn, 6, i, dark);
        }

        // Alignment patterns
        for &ay in &spec.align {
            for &ax in &spec.align {
                // Skip if overlapping any of the 3 finder patterns
                if (ax <= 8 && ay <= 8)
                    || (ax >= n - 9 && ay <= 8)
                    || (ax <= 8 && ay >= n - 9)
                {
                    continue;
                }
                for dy in -2i32..=2 {
                    for dx in -2i32..=2 {
                        let dist = dx.abs().max(dy.abs());
                        let dark = dist != 1;
                        set_fn(
                            &mut base,
                            &mut is_fn,
                            (ax as i32 + dx) as usize,
                            (ay as i32 + dy) as usize,
                            dark,
                        );
                    }
                }
            }
        }

        // Reserve format info strips + fixed dark module
        for i in 0..9 {
            if i != 6 {
                set_fn(&mut base, &mut is_fn, 8, i, false);
                set_fn(&mut base, &mut is_fn, i, 8, false);
            }
        }
        for i in 0..8 {
            set_fn(&mut base, &mut is_fn, n - 1 - i, 8, false);
            set_fn(&mut base, &mut is_fn, 8, n - 1 - i, false);
        }
        set_fn(&mut base, &mut is_fn, 8, n - 8, true); // dark module

        // Version info blocks (V7 and up)
        if spec.version >= 7 {
            let vbits = qr_version_bits(spec.version);
            for i in 0..18 {
                let dark = ((vbits >> i) & 1) != 0;
                let a = n - 11 + (i % 3);
                let b = i / 3;
                set_fn(&mut base, &mut is_fn, a, b, dark);
                set_fn(&mut base, &mut is_fn, b, a, dark);
            }
        }

        // 4. Zigzag data placement
        let mut raw_bits = Vec::with_capacity(codewords.len() * 8);
        for &cw in &codewords {
            for b in (0..8).rev() {
                raw_bits.push(((cw >> b) & 1) != 0);
            }
        }
        let mut bit_idx = 0usize;
        let mut upward = true;
        let mut col = (n as i32) - 1;
        while col > 0 {
            if col == 6 {
                col -= 1; // skip vertical timing column
            }
            for step in 0..n {
                let row = if upward { n - 1 - step } else { step };
                for dx in 0..2 {
                    let x = (col - dx) as usize;
                    if !is_fn[row * n + x] {
                        let bit = raw_bits.get(bit_idx).copied().unwrap_or(false);
                        base[row * n + x] = bit;
                        bit_idx += 1;
                    }
                }
            }
            upward = !upward;
            col -= 2;
        }

        // 5. Evaluate all 8 ISO/IEC 18004 masks and pick the lowest-penalty grid
        let mut best_mask = 0u8;
        let mut best_penalty = usize::MAX;
        let mut best_grid = base.clone();

        for mask in 0u8..8 {
            let mut g = base.clone();
            for y in 0..n {
                for x in 0..n {
                    if !is_fn[y * n + x] {
                        let invert = match mask {
                            0 => (x + y) % 2 == 0,
                            1 => y % 2 == 0,
                            2 => x % 3 == 0,
                            3 => (x + y) % 3 == 0,
                            4 => ((y / 2) + (x / 3)) % 2 == 0,
                            5 => (x * y) % 2 + (x * y) % 3 == 0,
                            6 => ((x * y) % 2 + (x * y) % 3) % 2 == 0,
                            _ => (((x + y) % 2) + ((x * y) % 3)) % 2 == 0,
                        };
                        if invert {
                            g[y * n + x] = !g[y * n + x];
                        }
                    }
                }
            }
            // Write format bits for Level M + mask
            let fbits = qr_format_bits_level_m(mask);
            for i in 0..6 {
                let d = ((fbits >> i) & 1) != 0;
                g[i * n + 8] = d;
            }
            g[7 * n + 8] = ((fbits >> 6) & 1) != 0;
            g[8 * n + 8] = ((fbits >> 7) & 1) != 0;
            g[8 * n + 7] = ((fbits >> 8) & 1) != 0;
            for i in 9..15 {
                let d = ((fbits >> i) & 1) != 0;
                g[8 * n + (14 - i)] = d;
            }
            for i in 0..8 {
                let d = ((fbits >> i) & 1) != 0;
                g[8 * n + (n - 1 - i)] = d;
            }
            for i in 8..15 {
                let d = ((fbits >> i) & 1) != 0;
                g[(n - 15 + i) * n + 8] = d;
            }

            let pen = qr_penalty(&g, n);
            if pen < best_penalty {
                best_penalty = pen;
                best_mask = mask;
                best_grid = g;
            }
        }

        Ok(Self {
            version: spec.version,
            size: n,
            mask: best_mask,
            modules: best_grid,
        })
    }

    /// Render a compact, scannable UTF-8 half-block QR code for terminal display (with quiet zone).
    pub fn render_terminal_utf8(&self) -> String {
        let q = 2usize;
        let total = self.size + 2 * q;
        let dark_at = |x: usize, y: usize| -> bool {
            if x < q || y < q || x >= q + self.size || y >= q + self.size {
                false
            } else {
                self.get(x - q, y - q)
            }
        };
        let mut out = String::new();
        let mut y = 0;
        while y < total {
            for x in 0..total {
                let top = dark_at(x, y);
                let bot = if y + 1 < total {
                    dark_at(x, y + 1)
                } else {
                    false
                };
                out.push(match (top, bot) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                });
            }
            out.push('\n');
            y += 2;
        }
        out
    }

    /// Render a standalone crisp SVG QR code (4-module ISO quiet zone) for desktop/web wallets.
    pub fn render_svg(&self, module_px: usize) -> String {
        let m = module_px.max(1);
        let q = 4usize;
        let dim = (self.size + 2 * q) * m;
        let mut svg = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {dim} {dim}\" width=\"{dim}\" height=\"{dim}\" shape-rendering=\"crispEdges\"><rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>"
        );
        for y in 0..self.size {
            for x in 0..self.size {
                if self.get(x, y) {
                    let rx = (x + q) * m;
                    let ry = (y + q) * m;
                    svg.push_str(&format!(
                        "<rect x=\"{rx}\" y=\"{ry}\" width=\"{m}\" height=\"{m}\" fill=\"#000000\"/>"
                    ));
                }
            }
        }
        svg.push_str("</svg>");
        svg
    }
}

fn qr_penalty(g: &[bool], n: usize) -> usize {
    let mut pen = 0usize;
    // Rule 1: 5+ consecutive same-color modules in rows & cols
    for y in 0..n {
        let mut run = 1;
        for x in 1..n {
            if g[y * n + x] == g[y * n + x - 1] {
                run += 1;
            } else {
                if run >= 5 {
                    pen += 3 + (run - 5);
                }
                run = 1;
            }
        }
        if run >= 5 {
            pen += 3 + (run - 5);
        }
    }
    for x in 0..n {
        let mut run = 1;
        for y in 1..n {
            if g[y * n + x] == g[(y - 1) * n + x] {
                run += 1;
            } else {
                if run >= 5 {
                    pen += 3 + (run - 5);
                }
                run = 1;
            }
        }
        if run >= 5 {
            pen += 3 + (run - 5);
        }
    }
    // Rule 2: 2x2 same-color blocks
    for y in 0..(n - 1) {
        for x in 0..(n - 1) {
            let c = g[y * n + x];
            if c == g[y * n + x + 1] && c == g[(y + 1) * n + x] && c == g[(y + 1) * n + x + 1] {
                pen += 3;
            }
        }
    }
    // Rule 4: dark/light balance
    let dark = g.iter().filter(|&&b| b).count();
    let pct = (dark * 100) / (n * n);
    let diff = pct.abs_diff(50);
    pen += (diff / 5) * 10;
    pen
}

// ---------------------------------------------------------------------------
// Zero-Config Sovereign Node Bootstrap Helper
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SovereignBootstrapPlan {
    pub detected_tor_socks5: Option<String>,
    pub torrc_hidden_service_snippet: String,
    pub private_link_port: u16,
    pub upstream_loopback_port: u16,
}

/// Return true only if `addr` answers a SOCKS5 greeting.
///
/// Connects within `timeout_ms`, sends `0x05 0x01 0x00` (version 5, one method,
/// no-authentication) and requires the two-byte reply `0x05 0x00`. A bare TCP
/// listener that is not a SOCKS5 proxy never satisfies this check.
pub fn is_socks5_endpoint(addr: SocketAddr, timeout_ms: u64) -> bool {
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    if stream.set_read_timeout(Some(timeout)).is_err()
        || stream.set_write_timeout(Some(timeout)).is_err()
    {
        return false;
    }
    socks5_no_auth_handshake(&mut stream)
}

/// Send the SOCKS5 greeting on an already-connected stream and require the
/// `0x05 0x00` (version 5, no-authentication accepted) reply.
fn socks5_no_auth_handshake<S: Read + Write>(stream: &mut S) -> bool {
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return false;
    }
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).is_ok() && reply == [0x05, 0x00]
}

/// Reject a `data_dir` that could inject or corrupt `torrc` directives.
///
/// The value is interpolated unquoted into a `HiddenServiceDir` line, so any
/// control character (CR, LF, tab, ...), whitespace, quote, or comment marker
/// would let the caller smuggle in arbitrary further directives.
fn validate_torrc_data_dir(data_dir: &str) -> Result<(), String> {
    if data_dir.is_empty() {
        return Err("data_dir must not be empty".into());
    }
    if data_dir
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '#' | '\\'))
    {
        return Err(
            "data_dir contains characters that are unsafe in a torrc line (control, \
             whitespace, quote, '#', or backslash)"
                .into(),
        );
    }
    Ok(())
}

/// Non-destructively probe standard local Tor SOCKS5 ports (`9050` daemon, `9150` Tor Browser)
/// and generate a ready-to-paste `torrc` HiddenService configuration for `private-link-serve`.
///
/// The hidden service listens on `private_link_port` and forwards to the local
/// service at `127.0.0.1:upstream_loopback_port`. Fails closed if `data_dir`
/// could inject `torrc` directives or if either port is zero. A port is only
/// reported in `detected_tor_socks5` after it answers a SOCKS5 greeting.
pub fn generate_sovereign_bootstrap_plan(
    data_dir: &str,
    private_link_port: u16,
    upstream_loopback_port: u16,
    probe_timeout_ms: u64,
) -> Result<SovereignBootstrapPlan, String> {
    validate_torrc_data_dir(data_dir)?;
    if private_link_port == 0 {
        return Err("private_link_port must not be 0".into());
    }
    if upstream_loopback_port == 0 {
        return Err("upstream_loopback_port must not be 0".into());
    }
    let mut detected = None;
    for port in [9050u16, 9150u16] {
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        if is_socks5_endpoint(addr, probe_timeout_ms) {
            detected = Some(format!("127.0.0.1:{port}"));
            break;
        }
    }
    let torrc_hidden_service_snippet = format!(
        "HiddenServiceDir {data_dir}/tor_mastercoin_private_link\n\
HiddenServiceVersion 3\n\
HiddenServicePort {private_link_port} 127.0.0.1:{upstream_loopback_port}\n"
    );
    Ok(SovereignBootstrapPlan {
        detected_tor_socks5: detected,
        torrc_hidden_service_snippet,
        private_link_port,
        upstream_loopback_port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    /// In-memory stream that replays a fixed reply and records what was written,
    /// so the SOCKS5 greeting check can be exercised without binding a socket.
    struct MockStream {
        reply: Vec<u8>,
        pos: usize,
        written: Vec<u8>,
    }

    impl MockStream {
        fn new(reply: &[u8]) -> Self {
            Self { reply: reply.to_vec(), pos: 0, written: Vec::new() }
        }
    }

    impl Read for MockStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = (self.reply.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.reply[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    impl Write for MockStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn socks5_handshake_requires_a_real_socks5_reply() {
        // A genuine SOCKS5 no-auth acceptance passes, and the exact greeting
        // 0x05 0x01 0x00 must have been sent.
        let mut socks = MockStream::new(&[0x05, 0x00]);
        assert!(socks5_no_auth_handshake(&mut socks));
        assert_eq!(socks.written, vec![0x05, 0x01, 0x00]);

        // A non-SOCKS listener (here: an HTTP banner) must not be reported as
        // Tor SOCKS5 even though the TCP connection itself succeeded.
        let mut http = MockStream::new(b"HTTP/1.1 200 OK\r\n\r\n");
        assert!(!socks5_no_auth_handshake(&mut http));
        assert_eq!(http.written, vec![0x05, 0x01, 0x00]);

        // "No acceptable methods", truncated, and empty replies also fail.
        assert!(!socks5_no_auth_handshake(&mut MockStream::new(&[0x05, 0xff])));
        assert!(!socks5_no_auth_handshake(&mut MockStream::new(&[0x05])));
        assert!(!socks5_no_auth_handshake(&mut MockStream::new(&[])));
    }

    #[test]
    fn qr_computed_specs_match_legacy_v1_to_v10_table() {
        // (data_cw, ec_per_block, blocks, align) as in the original
        // hand-written V1..V10 table this computation replaced.
        let legacy: [(usize, usize, (usize, usize, usize, usize), &[usize]); 10] = [
            (16, 10, (1, 16, 0, 0), &[]),
            (28, 16, (1, 28, 0, 0), &[6, 18]),
            (44, 26, (1, 44, 0, 0), &[6, 22]),
            (64, 18, (2, 32, 0, 0), &[6, 26]),
            (86, 24, (2, 43, 0, 0), &[6, 30]),
            (108, 16, (4, 27, 0, 0), &[6, 34]),
            (124, 18, (4, 31, 0, 0), &[6, 22, 38]),
            (154, 22, (2, 38, 2, 39), &[6, 24, 42]),
            (182, 22, (3, 36, 2, 37), &[6, 26, 46]),
            (216, 26, (4, 43, 1, 44), &[6, 28, 50]),
        ];
        for (i, (data_cw, ec, blocks, align)) in legacy.iter().enumerate() {
            let spec = qr_spec_m((i + 1) as u8);
            assert_eq!(spec.data_cw, *data_cw, "V{} data_cw", i + 1);
            assert_eq!(spec.ec_per_block, *ec, "V{} ec_per_block", i + 1);
            assert_eq!(spec.blocks, *blocks, "V{} blocks", i + 1);
            assert_eq!(spec.align.as_slice(), *align, "V{} align", i + 1);
            assert_eq!(spec.size, 17 + 4 * (i + 1));
        }
        assert_eq!(qr_byte_capacity_m(&qr_spec_m(10)), 213);

        // Capacities grow monotonically and every block split accounts for
        // exactly the data codewords and the raw codeword total.
        let mut prev_capacity = 0;
        for v in 1..=QR_MAX_VERSION_M {
            let spec = qr_spec_m(v);
            let capacity = qr_byte_capacity_m(&spec);
            assert!(capacity > prev_capacity, "V{v} capacity must grow");
            prev_capacity = capacity;
            let (g1_n, g1_len, g2_n, g2_len) = spec.blocks;
            assert_eq!(g1_n * g1_len + g2_n * g2_len, spec.data_cw, "V{v} block split");
            assert_eq!(
                spec.data_cw + spec.ec_per_block * (g1_n + g2_n),
                qr_raw_data_codewords(v),
                "V{v} raw total"
            );
        }
        // V22-M holds 779 byte-mode bytes, well past real commerce URIs.
        assert_eq!(prev_capacity, 779, "V{QR_MAX_VERSION_M} capacity");
    }

    #[test]
    fn torrc_data_dir_rejects_injection_characters() {
        assert!(validate_torrc_data_dir("/var/lib/mastercoin").is_ok());
        for bad in [
            "/var/lib/x\nHiddenServicePort 1 127.0.0.1:1",
            "/var/lib/x\rHiddenServiceDir /tmp/evil",
            "/var/lib/x\ty",
            "/var/lib/master coin",
            "/var/lib/\"x",
            "/var/lib/x#y",
            "C:\\mastercoin",
            "",
        ] {
            assert!(validate_torrc_data_dir(bad).is_err(), "data_dir {bad:?} must be rejected");
        }
    }
}
