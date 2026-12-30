//! Mobile C-ABI bridge for Trust-Adaptive 1-Tap Checkout, Zero-Gas Pay-in-Anything Routing,
//! Instant Merchant POS Mode + Auto-Splits + ISO/IEC 18004 QR, E2EE `PrivateCommerceEnvelope`
//! Order Chat, and Offline Selective-Disclosure RFC 9162 Merkle Receipts.
//!
//! Zero external `crates.io` dependencies (`std` + workspace crates only).
//! All secret scalar buffers are volatile-zeroized across every success and error path.

use std::collections::{HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_escrow::commerce_link::{
    CommerceLinkKind, CommercePaymentLink, QrCode,
};
use mastercoin_escrow::privacy::{
    decrypt_commerce_memo, encrypt_commerce_memo, fill_os_random, random_envelope_nonce,
    PrivateCommerceEnvelope, MAX_COMMERCE_MEMO_BYTES,
};
use mastercoin_escrow::receipt_merkle::{
    sign_and_export_selective_receipt_proof, verify_offline_receipt_proof, JournalPostingInput,
    OrderedTrustManifest, SelectiveReceiptProof, SettlementJournal, SignedWitnessCheckpoint,
    WitnessKeyGeneration,
};
use mastercoin_escrow::reputation::{
    DirectTradeReceipt, ReceiptOutcome, TradeReceipt, TradeSettlementMode,
};
use mastercoin_escrow::wot::{TrustVerdict, WotGraph, WotRole};
use mastercoin_escrow::wot_store::ingest_bundle_or_artifact_json;
use mastercoin_shielded::zeroize::zeroize_bytes;
use mastercoin_swap::easy_exchange::{
    plan_easy_exchange, EasyExchangeRequest, ExchangePreset, DEFAULT_MAX_PRIVACY_OVERHEAD_BPS,
};
use mastercoin_swap::pay_intent::{NetworkClass, PaymentRail};
use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_bip340_schnorr, SecretKey};
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

use crate::json_escape;

const MAX_INT_8_BYTES: u64 = i64::MAX as u64;
const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;
const ATOMIC_SCALE_8: u64 = 100_000_000;
const DEFAULT_DIRECT_PAY_LIMIT_ATOMIC: u128 = 50_000_000_000;
const BUYER_PROTECTION_FEE_BPS: u16 = 50;
const BUYER_PROTECTION_AUTO_REFUND_BLOCKS: u32 = 1_008;
const MAX_SLIPPAGE_BPS_CAP: u16 = 1_000;
const DEFAULT_MAX_SLIPPAGE_BPS: u16 = 50;
const MIN_SELF_FUNDED_L1_GAS_SATS: u64 = 2_000;
const SPONSORED_L1_ESTIMATED_SATS: u64 = 1_883;
const SELF_FUNDED_L1_ESTIMATED_SATS: u64 = 1_970;
const MAX_POS_SPLIT_RULES: usize = 16;
const MAX_JSON_DEPTH: usize = 16;

const POS_INVOICE_MEMO_DOMAIN: &[u8] = b"Mastercoin:PosInvoiceMemo:v1\0";
const MOBILE_RECEIPT_ID_DOMAIN: &[u8] = b"Mastercoin:MobileSelectiveReceiptId:v1\0";
const MOBILE_POLICY_DOMAIN: &[u8] = b"Mastercoin:MobileCommercePolicy:v1\0";
const MOBILE_MEMO_DOMAIN: &[u8] = b"Mastercoin:MobileCommerceMemo:v1\0";
const L1_BADGE_DOMAIN: &[u8] = b"MCBG-L1-V1\x00";

const EXODUS_MAINNET_PKH: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];
const EXODUS_TESTNET_PKH: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_750_000_000)
        .max(1)
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn valid_ascii_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn push_len_prefixed_u32(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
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

fn decode_pubkey_33(hex_str: &str, field: &str) -> Result<[u8; 33], String> {
    let t = hex_str.trim();
    if t.len() != 66 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{field} must be a 66-hex compressed secp256k1 pubkey"));
    }
    let bytes = hex::decode(t).map_err(|e| format!("invalid {field}: {e}"))?;
    let pk: [u8; 33] = bytes
        .try_into()
        .map_err(|_| format!("{field} must be 33 bytes"))?;
    validate_compressed_pubkey(&pk).map_err(|e| format!("invalid {field}: {e}"))?;
    Ok(pk)
}

fn decode_hash_32(hex_str: &str, field: &str) -> Result<[u8; 32], String> {
    let t = hex_str.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{field} must be 64 hex chars"));
    }
    let bytes = hex::decode(t).map_err(|e| format!("invalid {field}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{field} must be 32 bytes"))
}

fn decode_sig_64(hex_str: &str, field: &str) -> Result<[u8; 64], String> {
    let t = hex_str.trim();
    if t.len() != 128 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{field} must be 128 hex chars"));
    }
    let bytes = hex::decode(t).map_err(|e| format!("invalid {field}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{field} must be 64 bytes"))
}

fn validate_xonly_pubkey(pk: &[u8; 32], field: &str) -> Result<(), String> {
    if pk.iter().all(|&b| b == 0) {
        return Err(format!("{field} must be non-zero"));
    }
    let mut compressed = [0u8; 33];
    compressed[0] = 0x02;
    compressed[1..33].copy_from_slice(pk);
    validate_compressed_pubkey(&compressed).map_err(|e| format!("invalid {field}: {e}"))
}

fn decode_secret_key_zeroizing(
    hex_str: &str,
    network: Network,
    field: &str,
) -> Result<SecretKey, String> {
    let t = hex_str.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{field} must be a 64-hex secret key"));
    }
    let mut vec_bytes = hex::decode(t).map_err(|_| format!("invalid hex in {field}"))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&vec_bytes);
    zeroize_bytes(&mut vec_bytes);
    let res = SecretKey::from_bytes(arr, network)
        .map_err(|_| format!("{field} is not a valid non-zero secp256k1 scalar"));
    zeroize_bytes(&mut arr);
    res
}

fn fresh_ephemeral_sk_with<F>(net: Network, mut rng: F) -> Result<SecretKey, String>
where
    F: FnMut(&mut [u8]) -> Result<(), String>,
{
    for _ in 0..8 {
        let mut rnd = [0u8; 32];
        if let Err(e) = rng(&mut rnd) {
            zeroize_bytes(&mut rnd);
            return Err(format!(
                "OS CSPRNG failure generating ephemeral signing key: {e}"
            ));
        }
        let res = SecretKey::from_bytes(rnd, net);
        zeroize_bytes(&mut rnd);
        if let Ok(sk) = res {
            return Ok(sk);
        }
    }
    Err("OS CSPRNG failed to produce a valid non-zero secp256k1 scalar".to_string())
}

fn fresh_ephemeral_sk(net: Network) -> Result<SecretKey, String> {
    fresh_ephemeral_sk_with(net, fill_os_random)
}

fn mul_div_ceil_u128(a: u128, b: u128, denom: u128) -> Result<u128, String> {
    if denom == 0 {
        return Err("division by zero".to_string());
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

fn parse_decimal_atomic_8(input: &str) -> Result<u64, String> {
    if input.is_empty() || input.len() > 32 {
        return Err("decimal amount must be 1..=32 ASCII chars".to_string());
    }
    let (whole_s, frac_s) = match input.split_once('.') {
        Some((w, f)) => {
            if w.is_empty() || f.is_empty() {
                return Err("decimal amount must have digits on both sides of '.'".to_string());
            }
            if f.len() > 8 {
                return Err("decimal amount exceeds 8 decimal places".to_string());
            }
            (w, f)
        }
        None => (input, ""),
    };
    if !whole_s.bytes().all(|b| b.is_ascii_digit()) || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("decimal amount must contain only ASCII digits and optional '.'".to_string());
    }
    let whole = whole_s
        .parse::<u64>()
        .map_err(|_| "decimal whole part overflow".to_string())?;
    let whole_atomic = whole
        .checked_mul(ATOMIC_SCALE_8)
        .ok_or_else(|| "decimal amount overflow".to_string())?;
    let mut frac_atomic = 0u64;
    if !frac_s.is_empty() {
        let mut padded = [b'0'; 8];
        padded[..frac_s.len()].copy_from_slice(frac_s.as_bytes());
        frac_atomic = std::str::from_utf8(&padded)
            .unwrap()
            .parse::<u64>()
            .map_err(|_| "decimal fractional part invalid".to_string())?;
    }
    let total = whole_atomic
        .checked_add(frac_atomic)
        .ok_or_else(|| "decimal amount overflow".to_string())?;
    if total == 0 || total > MAX_INT_8_BYTES {
        return Err(format!(
            "amount_atomic {total} must be in 1..={MAX_INT_8_BYTES}"
        ));
    }
    Ok(total)
}

fn format_atomic_8(amount: u64) -> String {
    format!("{}.{:08}", amount / ATOMIC_SCALE_8, amount % ATOMIC_SCALE_8)
}

fn validate_class_c_recipient_address(
    addr_str: &str,
    expected_network: Network,
) -> Result<Address, String> {
    let trimmed = addr_str.trim();
    let addr = Address::parse(trimmed)
        .map_err(|e| format!("invalid Bitcoin recipient address '{trimmed}': {e}"))?;
    if let AddressKind::P2pkh(pkh) = addr.kind {
        if pkh == EXODUS_MAINNET_PKH || pkh == EXODUS_TESTNET_PKH {
            return Err("ExodusAddress is forbidden as an Omni Class C recipient".to_string());
        }
    }
    match expected_network {
        Network::Mainnet => {
            if addr.network != Network::Mainnet {
                return Err(format!("recipient '{trimmed}' is not a Mainnet address"));
            }
            if matches!(
                addr.kind,
                AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_)
            ) {
                return Err(format!(
                    "native SegWit/Taproot recipient '{trimmed}' is rejected on Mainnet (Omni v0.12.0.1 Class C rule)"
                ));
            }
        }
        Network::Testnet => {
            if addr.network != Network::Testnet {
                return Err(format!(
                    "recipient '{trimmed}' does not match Signet/Testnet"
                ));
            }
        }
        Network::Regtest => {
            let is_wit = matches!(
                addr.kind,
                AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_)
            );
            if is_wit && addr.network != Network::Regtest {
                return Err(format!("witness recipient '{trimmed}' must use bcrt1..."));
            }
            if !is_wit && addr.network != Network::Testnet && addr.network != Network::Regtest {
                return Err(format!("recipient '{trimmed}' is not valid on Regtest"));
            }
        }
    }
    Ok(addr)
}

// ---------------------------------------------------------------------------
// Strict Zero-Dependency RFC 8259 JSON Object/Array Parser
// ---------------------------------------------------------------------------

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
                return String::from_utf8(out).map_err(|_| "invalid UTF-8 in string".to_string());
            }
            if b < 0x20 {
                return Err("unescaped control char in JSON string".to_string());
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated string escape".to_string());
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
                    _ => return Err("invalid JSON escape".to_string()),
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
            let fs = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == fs {
                return Err("trailing '.' in JSON number".to_string());
            }
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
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
                return Err(format!("duplicate JSON key '{key}'"));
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

fn parse_obj(raw: &str) -> Result<Vec<(String, JVal)>, String> {
    let mut p = JParser::new(raw);
    let val = p.parse_value(1)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing characters after JSON object".to_string());
    }
    match val {
        JVal::Object(o) => Ok(o),
        _ => Err("expected top-level JSON object".to_string()),
    }
}

fn oget<'a>(obj: &'a [(String, JVal)], key: &str) -> Option<&'a JVal> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn ostr<'a>(obj: &'a [(String, JVal)], key: &str) -> Result<Option<&'a str>, String> {
    match oget(obj, key) {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Str(s)) => Ok(Some(s.as_str())),
        _ => Err(format!("'{key}' must be a string")),
    }
}

fn oreq_str<'a>(obj: &'a [(String, JVal)], key: &str) -> Result<&'a str, String> {
    ostr(obj, key)?.ok_or_else(|| format!("missing required field '{key}'"))
}

fn ou64(obj: &[(String, JVal)], key: &str) -> Result<Option<u64>, String> {
    match oget(obj, key) {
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

fn ou128(obj: &[(String, JVal)], key: &str) -> Result<Option<u128>, String> {
    match oget(obj, key) {
        None | Some(JVal::Null) => Ok(None),
        Some(JVal::Num(s)) | Some(JVal::Str(s)) => {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("'{key}' must be a non-negative integer"));
            }
            s.parse::<u128>()
                .map(Some)
                .map_err(|_| format!("'{key}' overflows u128"))
        }
        _ => Err(format!("'{key}' must be an unsigned integer")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MobileBadgeTier {
    Spark,
    Holder,
    Steward,
    Veteran,
    Patron,
    Whale,
}

impl MobileBadgeTier {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "spark" | "0.01msc" => Ok(Self::Spark),
            "holder" | "1msc" => Ok(Self::Holder),
            "steward" | "10msc" => Ok(Self::Steward),
            "veteran" | "og" => Ok(Self::Veteran),
            "patron" | "100msc" => Ok(Self::Patron),
            "whale" | "1000msc" => Ok(Self::Whale),
            other => Err(format!("unsupported badge tier '{other}'")),
        }
    }

    fn short_name(self) -> &'static str {
        match self {
            Self::Spark => "Spark",
            Self::Holder => "Holder",
            Self::Steward => "Steward",
            Self::Veteran => "Veteran",
            Self::Patron => "Patron",
            Self::Whale => "Whale",
        }
    }

    fn display_pill(self) -> &'static str {
        match self {
            Self::Spark => "Spark [0.01+ MSC]",
            Self::Holder => "Holder [1+ MSC]",
            Self::Steward => "Steward [10+ MSC]",
            Self::Veteran => "Veteran [Long-Term MSC]",
            Self::Patron => "Patron [100+ MSC]",
            Self::Whale => "Whale [1,000+ MSC]",
        }
    }

    fn min_willets(self) -> u64 {
        match self {
            Self::Spark => 1_000_000,
            Self::Holder => ATOMIC_SCALE_8,
            Self::Steward | Self::Veteran => 10 * ATOMIC_SCALE_8,
            Self::Patron => 100 * ATOMIC_SCALE_8,
            Self::Whale => 1_000 * ATOMIC_SCALE_8,
        }
    }
}

struct SignedSellerL1Badge {
    network_tag: String,
    scope_id: String,
    epoch: u64,
    block_height: u32,
    min_age_blocks: u32,
    tier: MobileBadgeTier,
    handle: String,
    holder_pubkey_xonly: [u8; 32],
    posting_pubkey_xonly: [u8; 32],
    signature: [u8; 64],
}

impl SignedSellerL1Badge {
    fn verify_for_seller(
        &self,
        seller_pubkey: &[u8; 33],
        expected_network: &str,
        now_unix: u64,
    ) -> Result<MobileBadgeTier, String> {
        if now_unix == 0 {
            return Err("now_unix must be > 0 for badge verification".to_string());
        }
        validate_compressed_pubkey(seller_pubkey)?;
        if self.network_tag.is_empty()
            || self.network_tag.len() > 16
            || has_control_chars(&self.network_tag)
        {
            return Err("invalid badge network_tag".to_string());
        }
        let badge_net = parse_network_name(&self.network_tag)?;
        let expected_net = parse_network_name(expected_network)?;
        if badge_net != expected_net {
            return Err(format!(
                "signed badge network '{}' does not match checkout network '{}'",
                self.network_tag, expected_network
            ));
        }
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
        let seller_x = &seller_pubkey[1..33];
        if self.holder_pubkey_xonly.as_slice() != seller_x
            && self.posting_pubkey_xonly.as_slice() != seller_x
        {
            return Err("badge key does not match seller_pubkey x-coordinate".to_string());
        }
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
        let digest = sha256(&buf);
        let ok = verify_bip340_schnorr(&self.holder_pubkey_xonly, &digest, &self.signature)?;
        if !ok {
            return Err("invalid BIP-340 Schnorr signature on L1 MSC badge".to_string());
        }
        Ok(self.tier)
    }
}

fn parse_signed_seller_l1_badge(val: &JVal) -> Result<SignedSellerL1Badge, String> {
    let owned_obj;
    let o: &[(String, JVal)] = match val {
        JVal::Object(entries) => entries.as_slice(),
        JVal::Str(raw) => {
            if raw.len() > 8_192 {
                return Err("signed_badge JSON exceeds 8192 byte cap".to_string());
            }
            owned_obj = parse_obj(raw)?;
            owned_obj.as_slice()
        }
        _ => {
            return Err(
                "'signed_badge' must be a signed MCBG-L1-V1 JSON object (or JSON string)"
                    .to_string(),
            );
        }
    };
    let network_tag = oreq_str(o, "network_tag")?.to_string();
    let scope_id = oreq_str(o, "scope_id")?.to_string();
    let epoch = ou64(o, "epoch")?.ok_or_else(|| "missing badge 'epoch'".to_string())?;
    let block_height: u32 = ou64(o, "block_height")?
        .ok_or_else(|| "missing badge 'block_height'".to_string())?
        .try_into()
        .map_err(|_| "badge 'block_height' overflows u32".to_string())?;
    let min_age_blocks: u32 = ou64(o, "min_age_blocks")?
        .unwrap_or(0)
        .try_into()
        .map_err(|_| "badge 'min_age_blocks' overflows u32".to_string())?;
    let tier = MobileBadgeTier::parse(oreq_str(o, "tier")?)?;
    let handle = ostr(o, "handle")?.unwrap_or("").to_string();
    let holder_pubkey_xonly =
        decode_hash_32(oreq_str(o, "holder_pubkey_xonly")?, "holder_pubkey_xonly")?;
    let posting_pubkey_xonly = decode_hash_32(
        oreq_str(o, "posting_pubkey_xonly")?,
        "posting_pubkey_xonly",
    )?;
    let signature = decode_sig_64(oreq_str(o, "signature")?, "signature")?;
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

// ---------------------------------------------------------------------------
// 1. mastercoin_mobile_commerce_evaluate_checkout
// ---------------------------------------------------------------------------

pub fn commerce_evaluate_checkout_impl(params_json: &str) -> Result<String, String> {
    let obj = parse_obj(params_json)?;
    let uri = oreq_str(&obj, "uri")?;
    let now_unix = ou64(&obj, "now_unix")?.unwrap_or_else(current_unix_secs);
    let link = CommercePaymentLink::parse_and_verify_uri(uri, now_unix)?;

    let mut graph = WotGraph::new();
    if let Some(val) = oget(&obj, "trusted_seeds") {
        let JVal::Array(arr) = val else {
            return Err("'trusted_seeds' must be an array".to_string());
        };
        if arr.len() > 256 {
            return Err("trusted_seeds exceeds 256 cap".to_string());
        }
        for entry in arr {
            match entry {
                JVal::Str(pk_hex) => {
                    let pk = decode_pubkey_33(pk_hex, "trusted_seed")?;
                    graph.add_trusted_seed(pk, 100)?;
                }
                JVal::Object(so) => {
                    let pk = decode_pubkey_33(oreq_str(so, "pubkey")?, "trusted_seed.pubkey")?;
                    let w = ou64(so, "weight")?.unwrap_or(100);
                    if w == 0 || w > 100 {
                        return Err("trusted_seed weight must be in 1..=100".to_string());
                    }
                    graph.add_trusted_seed(pk, w as u8)?;
                }
                _ => return Err("trusted_seeds entry must be string or object".to_string()),
            }
        }
    }
    if let Some(bundle_str) = ostr(&obj, "wot_bundle_json")? {
        if !bundle_str.trim().is_empty() {
            let rep = ingest_bundle_or_artifact_json(&mut graph, bundle_str)?;
            if rep.rejected > 0 {
                return Err(format!(
                    "wot_bundle_json contained {} invalid/forged artifacts",
                    rep.rejected
                ));
            }
        }
    }

    let wot_eval = graph.evaluate(link.seller_pubkey, WotRole::Seller)?;

    // Audit direct receipts: require BOTH buyer + seller ECDSA signatures & HappyPath!
    let mut seen_trades: HashSet<([u8; 32], [u8; 32])> = HashSet::new();
    let mut dual_happy = 0usize;
    let mut dual_disputed = 0usize;
    let mut rejected_unsigned = 0usize;
    if let Some(val) = oget(&obj, "direct_receipts") {
        let JVal::Array(items) = val else {
            return Err("'direct_receipts' must be a JSON array".to_string());
        };
        if items.len() > 256 {
            return Err("direct_receipts exceeds 256 cap".to_string());
        }
        for item in items {
            let JVal::Object(ro) = item else {
                return Err("receipt entry must be an object".to_string());
            };
            let funding_txid = decode_hash_32(oreq_str(ro, "funding_txid")?, "funding_txid")?;
            let settlement_txid =
                decode_hash_32(oreq_str(ro, "settlement_txid")?, "settlement_txid")?;
            let property_id: u32 = ou64(ro, "property_id")?
                .ok_or_else(|| "missing receipt property_id".to_string())?
                .try_into()
                .map_err(|_| "receipt property_id overflow".to_string())?;
            let amount = ou64(ro, "amount")?.ok_or_else(|| "missing receipt amount".to_string())?;
            let buyer_pk = decode_pubkey_33(oreq_str(ro, "buyer_pubkey")?, "buyer_pubkey")?;
            let seller_pk = decode_pubkey_33(oreq_str(ro, "seller_pubkey")?, "seller_pubkey")?;
            let agent_pk = decode_pubkey_33(oreq_str(ro, "agent_pubkey")?, "agent_pubkey")?;
            let outcome = match ostr(ro, "outcome")?.unwrap_or("happy_path") {
                "happy_path" => ReceiptOutcome::HappyPath,
                "dispute_buyer" => ReceiptOutcome::DisputeBuyer,
                "dispute_seller" => ReceiptOutcome::DisputeSeller,
                "dispute_split" => ReceiptOutcome::DisputeSplit,
                "timeout_refund" => ReceiptOutcome::TimeoutRefund,
                other => return Err(format!("unknown receipt outcome '{other}'")),
            };
            let mut rec = TradeReceipt::new(
                funding_txid,
                settlement_txid,
                property_id,
                amount,
                buyer_pk,
                seller_pk,
                agent_pk,
                outcome,
            );
            if let Some(bs) = ostr(ro, "buyer_sig")? {
                if !bs.is_empty() {
                    rec.buyer_sig =
                        Some(hex::decode(bs).map_err(|_| "invalid buyer_sig".to_string())?);
                }
            }
            if let Some(ss) = ostr(ro, "seller_sig")? {
                if !ss.is_empty() {
                    rec.seller_sig =
                        Some(hex::decode(ss).map_err(|_| "invalid seller_sig".to_string())?);
                }
            }
            if rec.seller_pubkey != link.seller_pubkey {
                rejected_unsigned += 1;
                continue;
            }
            match rec.verify_signatures() {
                Ok((true, true, _)) => {
                    if !seen_trades.insert((rec.funding_txid, rec.settlement_txid)) {
                        continue;
                    }
                    if rec.outcome == ReceiptOutcome::HappyPath {
                        dual_happy += 1;
                    } else {
                        dual_disputed += 1;
                    }
                }
                _ => rejected_unsigned += 1,
            }
        }
    }

    // Fail closed if caller attempts to spoof an unverified bare `badge_tier` string!
    if let Some(raw_tier) = oget(&obj, "badge_tier") {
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

    let badge_opt = match oget(&obj, "signed_badge") {
        None | Some(JVal::Null) => None,
        Some(JVal::Str(s)) if s.trim().is_empty() => None,
        Some(val) => {
            let parsed = parse_signed_seller_l1_badge(val)?;
            let verified_tier =
                parsed.verify_for_seller(&link.seller_pubkey, &link.network, now_unix)?;
            Some((verified_tier.short_name(), verified_tier.display_pill()))
        }
    };
    let direct_limit =
        ou128(&obj, "direct_pay_limit_atomic")?.unwrap_or(DEFAULT_DIRECT_PAY_LIMIT_ATOMIC);

    let network_verifiers = wot_eval
        .hop1_vouch_count
        .saturating_add(wot_eval.hop2_vouch_count)
        .saturating_add(usize::from(wot_eval.is_trusted_seed));
    let verified_trades = wot_eval.happy_wot_receipts.saturating_add(dual_happy);
    let disputed_trades = wot_eval.disputed_wot_receipts.saturating_add(dual_disputed);

    let is_revoked = wot_eval.verdict == TrustVerdict::Revoked
        || wot_eval.revoked_by_seed
        || wot_eval.hop1_revoke_count > 0;

    let (rec_str, headline, prot_bps, prot_fee, auto_refund_blocks, allow_pay) = if is_revoked {
        (
            "blocked_revoked",
            "Warning: Revoked in your trust network — payment blocked by default".to_string(),
            0u16,
            0u128,
            0u32,
            false,
        )
    } else if wot_eval.verdict == TrustVerdict::Trusted && link.amount_atomic <= direct_limit {
        let base = format!(
            "Verified by {network_verifiers} people in your network · {verified_trades} verified trades — Pay Direct (0% fee, instant)"
        );
        let h = match badge_opt {
            Some((_, pill)) => format!("{base} · {pill}"),
            None => base,
        };
        ("pay_direct", h, 0u16, 0u128, 0u32, true)
    } else {
        let fee = mul_div_ceil_u128(link.amount_atomic, BUYER_PROTECTION_FEE_BPS as u128, 10_000)?;
        (
            "buyer_protection",
            "Add Buyer Protection (+0.5%, covered up to cap, auto-refunds if unshipped in 7 days)"
                .to_string(),
            BUYER_PROTECTION_FEE_BPS,
            fee,
            BUYER_PROTECTION_AUTO_REFUND_BLOCKS,
            true,
        )
    };

    // Plan Zero-Gas Pay-in-Anything rail
    let buyer_pay_asset = ostr(&obj, "buyer_pay_asset")?.unwrap_or(link.settle_asset.as_str());
    if !valid_ascii_token(buyer_pay_asset, 32) {
        return Err("invalid buyer_pay_asset".to_string());
    }
    let buyer_balance = ou128(&obj, "buyer_asset_balance_atomic")?
        .unwrap_or(link.amount_atomic.saturating_mul(2).max(1_000_000_000));
    let buyer_btc_gas = ou64(&obj, "buyer_btc_gas_sats")?.unwrap_or(0);
    if buyer_btc_gas > MAX_MONEY_SATS {
        return Err("buyer_btc_gas_sats exceeds MAX_MONEY_SATS".to_string());
    }
    let max_slippage_bps: u16 = ou64(&obj, "max_slippage_bps")?
        .unwrap_or(DEFAULT_MAX_SLIPPAGE_BPS as u64)
        .try_into()
        .map_err(|_| "max_slippage_bps out of range".to_string())?;
    if max_slippage_bps > MAX_SLIPPAGE_BPS_CAP {
        return Err("max_slippage_bps exceeds 1000 bps cap".to_string());
    }

    let total_settle = link
        .amount_atomic
        .checked_add(prot_fee)
        .ok_or_else(|| "settlement target overflow".to_string())?;
    let pay_low = buyer_pay_asset.to_ascii_lowercase();
    let settle_low = link.settle_asset.to_ascii_lowercase();
    let accepts_shielded = link.accepted_rails.iter().any(|r| {
        let rl = r.to_ascii_lowercase();
        rl == "msc-shielded" || rl == "shielded"
    });

    let (rail_str, req_pay, max_pay, user_btc_fee, sponsor_sats, is_cross, vin1_cosign, zero_vb) =
        if pay_low == "msc-shielded" && accepts_shielded {
            let req = match ou128(&obj, "swap_rate_pay_per_settle_e8")? {
                Some(rate) => {
                    if rate == 0 {
                        return Err("swap_rate_pay_per_settle_e8 must be > 0".to_string());
                    }
                    mul_div_ceil_u128(total_settle, rate, ATOMIC_SCALE_8 as u128)?
                }
                None => total_settle,
            };
            if buyer_balance < req {
                return Err("insufficient msc-shielded balance".to_string());
            }
            (
                "zero_fee_batcher_or_shielded_pool",
                req,
                req,
                0u64,
                0u64,
                false,
                false,
                true,
            )
        } else if pay_low == settle_low {
            if buyer_balance < total_settle {
                return Err(format!("insufficient {buyer_pay_asset} balance"));
            }
            if buyer_btc_gas < MIN_SELF_FUNDED_L1_GAS_SATS {
                (
                    "community_sponsor_zero_btc",
                    total_settle,
                    total_settle,
                    0u64,
                    SPONSORED_L1_ESTIMATED_SATS,
                    false,
                    true,
                    false,
                )
            } else {
                (
                    "self_funded_btc_l1",
                    total_settle,
                    total_settle,
                    SELF_FUNDED_L1_ESTIMATED_SATS,
                    0u64,
                    false,
                    false,
                    false,
                )
            }
        } else {
            let rate = ou128(&obj, "swap_rate_pay_per_settle_e8")?
                .ok_or_else(|| "cross-asset checkout requires swap_rate_pay_per_settle_e8".to_string())?;
            if rate == 0 {
                return Err("swap_rate_pay_per_settle_e8 must be > 0".to_string());
            }
            let req = mul_div_ceil_u128(total_settle, rate, ATOMIC_SCALE_8 as u128)?;
            let max_p =
                mul_div_ceil_u128(req, 10_000u128 + (max_slippage_bps as u128), 10_000u128)?;
            if buyer_balance < max_p {
                return Err("insufficient buyer asset balance including slippage guard".to_string());
            }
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
            let dest = mastercoin_wire::encode_unified_address(
                unified_net,
                &mastercoin_wire::UnifiedReceiver::ShieldedStarkV0 { pk_hash: [1u8; 32] },
            )
            .map_err(|e| format!("swap preflight destination error: {e}"))?;
            let zero_gas = buyer_btc_gas < MIN_SELF_FUNDED_L1_GAS_SATS;
            let preflight = plan_easy_exchange(
                &EasyExchangeRequest {
                    from_rail: PaymentRail::BitcoinL1,
                    from_asset: buyer_pay_asset.to_string(),
                    amount_atomic: req.max(1),
                    destination_input: dest,
                    source_network: net_class,
                    preset: ExchangePreset::LowestCostPrivate,
                    user_has_zero_native_gas: zero_gas,
                    tor_socks5_ready: true,
                    l1_fee_rate_sat_vb: 8,
                    batch_participants: 64,
                    max_privacy_overhead_bps: DEFAULT_MAX_PRIVACY_OVERHEAD_BPS,
                },
                &[],
            )
            .map_err(|e| format!("swap preflight failed: {e}"))?;
            let (ubtc, sp_sats) = if zero_gas {
                (0u64, SPONSORED_L1_ESTIMATED_SATS)
            } else {
                (preflight.estimated_network_fee_sats, 0u64)
            };
            (
                "cross_asset_sponsored_swap",
                req,
                max_p,
                ubtc,
                sp_sats,
                true,
                zero_gas,
                false,
            )
        };

    let badge_json = match badge_opt {
        Some((tier, label)) => format!(
            "{{\"tier\":\"{}\",\"label\":\"{}\",\"verified\":true}}",
            tier,
            json_escape(label)
        ),
        None => "null".to_string(),
    };

    Ok(format!(
        concat!(
            "{{\"ok\":true,",
            "\"trust_strip\":{{",
            "\"recommendation\":\"{}\",\"headline\":\"{}\",\"seller_pubkey\":\"{}\",",
            "\"wot_verdict\":\"{}\",\"wot_score\":{},\"network_verifiers\":{},",
            "\"verified_trades\":{},\"disputed_trades\":{},\"rejected_unsigned_receipts\":{},",
            "\"badge\":{},\"buyer_protection_fee_bps\":{},\"buyer_protection_fee_atomic\":\"{}\",",
            "\"auto_refund_blocks\":{},\"allow_one_tap_pay\":{}",
            "}},",
            "\"checkout_plan\":{{",
            "\"rail\":\"{}\",\"buyer_pay_asset\":\"{}\",\"settle_asset\":\"{}\",",
            "\"settle_amount_atomic\":\"{}\",\"total_settle_target_atomic\":\"{}\",",
            "\"required_pay_asset_atomic\":\"{}\",\"max_pay_with_slippage_atomic\":\"{}\",",
            "\"user_btc_miner_fee_sats\":{},\"sponsor_covered_btc_sats\":{},",
            "\"is_cross_asset\":{},\"sponsored_vin1_cosign\":{},\"zero_l1_vbytes\":{},",
            "\"protocol_fee_bps\":0",
            "}}}}"
        ),
        rec_str,
        json_escape(&headline),
        hex::encode(&link.seller_pubkey),
        wot_eval.verdict.as_str(),
        wot_eval.score,
        network_verifiers,
        verified_trades,
        disputed_trades,
        rejected_unsigned,
        badge_json,
        prot_bps,
        prot_fee,
        auto_refund_blocks,
        allow_pay,
        rail_str,
        json_escape(buyer_pay_asset),
        json_escape(&link.settle_asset),
        link.amount_atomic,
        total_settle,
        req_pay,
        max_pay,
        user_btc_fee,
        sponsor_sats,
        is_cross,
        vin1_cosign,
        zero_vb,
    ))
}

// ---------------------------------------------------------------------------
// 2. mastercoin_mobile_commerce_pos_invoice
// ---------------------------------------------------------------------------

pub fn commerce_pos_invoice_impl(params_json: &str) -> Result<String, String> {
    let obj = parse_obj(params_json)?;
    let net_str = ostr(&obj, "network")?.unwrap_or("mainnet");
    let network = parse_network_name(net_str)?;
    let merchant_sk = match ostr(&obj, "merchant_sk_hex")? {
        Some(sk_h) if !sk_h.trim().is_empty() => {
            decode_secret_key_zeroizing(sk_h, network, "merchant_sk_hex")?
        }
        _ => fresh_ephemeral_sk(network)?,
    };
    let settle_asset = ostr(&obj, "settle_asset")?.unwrap_or("sUSDT");
    if !valid_ascii_token(settle_asset, 32) {
        return Err("invalid settle_asset".to_string());
    }
    let amount_decimal = oreq_str(&obj, "amount_decimal")?;
    let total_amount_atomic = parse_decimal_atomic_8(amount_decimal)?;
    let invoice_label = ostr(&obj, "invoice_label")?.unwrap_or("Mobile POS");
    if invoice_label.trim().is_empty() || invoice_label.len() > 120 || has_control_chars(invoice_label)
    {
        return Err("invoice_label must be 1..=120 printable bytes".to_string());
    }
    let merchant_addr =
        validate_class_c_recipient_address(oreq_str(&obj, "merchant_payout_address")?, network)?
            .encode();

    let now_unix = ou64(&obj, "now_unix")?.unwrap_or_else(current_unix_secs);
    let expires_at_unix =
        ou64(&obj, "expires_at_unix")?.unwrap_or_else(|| now_unix.saturating_add(3_600));

    let mut accepted_rails = Vec::new();
    if let Some(val) = oget(&obj, "accepted_rails") {
        let JVal::Array(arr) = val else {
            return Err("'accepted_rails' must be an array".to_string());
        };
        if arr.len() > 16 {
            return Err("accepted_rails exceeds 16 entries".to_string());
        }
        for r in arr {
            let JVal::Str(rs) = r else {
                return Err("accepted_rails item must be a string".to_string());
            };
            accepted_rails.push(rs.clone());
        }
    }
    if accepted_rails.is_empty() {
        accepted_rails.push("msc-shielded".to_string());
        accepted_rails.push("btc-l1".to_string());
    }

    let mut total_bps = 0u16;
    let mut split_sum = 0u64;
    let mut split_jsons = Vec::new();
    let mut memo_pre = Vec::with_capacity(256);
    memo_pre.extend_from_slice(POS_INVOICE_MEMO_DOMAIN);
    memo_pre.extend_from_slice(&merchant_sk.compressed_pubkey());
    push_len_prefixed_u32(&mut memo_pre, invoice_label.as_bytes());
    push_len_prefixed_u32(&mut memo_pre, merchant_addr.as_bytes());
    memo_pre.extend_from_slice(&total_amount_atomic.to_be_bytes());

    let mut parsed_splits: Vec<(String, String, u16, u64)> = Vec::new();
    if let Some(val) = oget(&obj, "splits") {
        let JVal::Array(arr) = val else {
            return Err("'splits' must be a JSON array".to_string());
        };
        if arr.len() > MAX_POS_SPLIT_RULES {
            return Err("splits exceeds 16 cap".to_string());
        }
        for item in arr {
            let JVal::Object(so) = item else {
                return Err("split entry must be a JSON object".to_string());
            };
            let label = oreq_str(so, "label")?;
            if label.trim().is_empty() || label.len() > 64 || has_control_chars(label) {
                return Err("split label must be 1..=64 printable bytes".to_string());
            }
            let r_addr =
                validate_class_c_recipient_address(oreq_str(so, "recipient_address")?, network)?
                    .encode();
            let bps: u16 = ou64(so, "share_bps")?
                .ok_or_else(|| "missing split share_bps".to_string())?
                .try_into()
                .map_err(|_| "split share_bps overflow".to_string())?;
            if bps == 0 || bps > 10_000 {
                return Err("split share_bps must be in 1..=10000".to_string());
            }
            total_bps = total_bps
                .checked_add(bps)
                .ok_or_else(|| "split share_bps overflow".to_string())?;
            if total_bps > 10_000 {
                return Err("split share_bps sum exceeds 10000".to_string());
            }
            let leg_amt =
                ((total_amount_atomic as u128).checked_mul(bps as u128).unwrap() / 10_000) as u64;
            if leg_amt == 0 {
                return Err("split share rounds to 0 atomic units".to_string());
            }
            split_sum = split_sum
                .checked_add(leg_amt)
                .ok_or_else(|| "split amount sum overflow".to_string())?;
            parsed_splits.push((label.to_string(), r_addr, bps, leg_amt));
        }
    }

    let merchant_net_atomic = total_amount_atomic
        .checked_sub(split_sum)
        .ok_or_else(|| "split sum exceeded total_amount_atomic".to_string())?;
    let merchant_share_bps = 10_000u16.checked_sub(total_bps).unwrap();
    if split_sum.checked_add(merchant_net_atomic) != Some(total_amount_atomic) {
        return Err("POS split conservation invariant failed".to_string());
    }

    memo_pre.extend_from_slice(&merchant_net_atomic.to_be_bytes());
    memo_pre.extend_from_slice(&(parsed_splits.len() as u32).to_be_bytes());
    for (lbl, addr_s, bps, amt) in &parsed_splits {
        push_len_prefixed_u32(&mut memo_pre, lbl.as_bytes());
        push_len_prefixed_u32(&mut memo_pre, addr_s.as_bytes());
        memo_pre.extend_from_slice(&bps.to_be_bytes());
        memo_pre.extend_from_slice(&amt.to_be_bytes());
        split_jsons.push(format!(
            "{{\"label\":\"{}\",\"recipient_address\":\"{}\",\"share_bps\":{},\"amount_atomic\":{},\"amount_decimal\":\"{}\",\"btc_change_vout\":1,\"class_c_recipient_vout\":2}}",
            json_escape(lbl),
            json_escape(addr_s),
            bps,
            amt,
            format_atomic_8(*amt),
        ));
    }
    let memo_hash = sha256(&memo_pre);

    let mut link = CommercePaymentLink {
        kind: CommerceLinkKind::DirectPay,
        seller_pubkey: merchant_sk.compressed_pubkey(),
        settle_asset: settle_asset.to_string(),
        amount_atomic: total_amount_atomic as u128,
        network: canonical_network_slug(network).to_string(),
        accepted_rails,
        private_onion: None,
        memo_hash: Some(memo_hash),
        expires_at_unix,
        escrow_terms: None,
        signature: Vec::new(),
    };
    link.sign(&merchant_sk)?;
    let uri = link.to_uri()?;
    let qr = QrCode::encode_byte_m(uri.as_bytes())?;
    let qr_svg = qr.render_svg(4);
    let qr_utf8 = qr.render_terminal_utf8();

    Ok(format!(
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
            "\"merchant_btc_change_vout\":1,",
            "\"merchant_class_c_recipient_vout\":2,",
            "\"splits\":[{}],",
            "\"memo_hash\":\"{}\",",
            "\"qr_svg\":\"{}\",",
            "\"qr_utf8\":\"{}\"}}"
        ),
        json_escape(&uri),
        hex::encode(&link.seller_pubkey),
        link.network,
        json_escape(settle_asset),
        json_escape(invoice_label),
        total_amount_atomic,
        format_atomic_8(total_amount_atomic),
        json_escape(&merchant_addr),
        merchant_net_atomic,
        format_atomic_8(merchant_net_atomic),
        merchant_share_bps,
        split_jsons.join(","),
        hex::encode(&memo_hash),
        json_escape(&qr_svg),
        json_escape(&qr_utf8),
    ))
}

// ---------------------------------------------------------------------------
// 3 & 4. mastercoin_mobile_commerce_chat_seal & chat_open
// ---------------------------------------------------------------------------

pub fn commerce_chat_seal_impl(params_json: &str) -> Result<String, String> {
    let obj = parse_obj(params_json)?;
    let sender_sk = decode_secret_key_zeroizing(
        oreq_str(&obj, "sender_sk_hex")?,
        Network::Mainnet,
        "sender_sk_hex",
    )?;
    let recipient_pubkey = decode_pubkey_33(oreq_str(&obj, "recipient_pubkey")?, "recipient_pubkey")?;
    let plaintext = oreq_str(&obj, "plaintext")?;
    if plaintext.is_empty() || plaintext.len() > MAX_COMMERCE_MEMO_BYTES {
        return Err(format!(
            "plaintext must be 1..={MAX_COMMERCE_MEMO_BYTES} bytes"
        ));
    }
    let nonce: [u8; 16] = match ostr(&obj, "nonce_hex")? {
        Some(nh) if !nh.is_empty() => {
            if nh.len() != 32 || !nh.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("nonce_hex must be 32 hex chars (16 bytes)".to_string());
            }
            let b = hex::decode(nh).map_err(|_| "invalid nonce_hex".to_string())?;
            b.try_into().unwrap()
        }
        _ => random_envelope_nonce()?,
    };

    let env = encrypt_commerce_memo(&sender_sk, &recipient_pubkey, nonce, plaintext.as_bytes())?;
    Ok(format!(
        concat!(
            "{{\"ok\":true,\"version\":{},",
            "\"sender_pubkey\":\"{}\",\"recipient_pubkey\":\"{}\",",
            "\"nonce\":\"{}\",\"ciphertext_hex\":\"{}\",\"mac_hex\":\"{}\"}}"
        ),
        env.version,
        hex::encode(&env.sender_pubkey),
        hex::encode(&env.recipient_pubkey),
        hex::encode(&env.nonce),
        hex::encode(&env.ciphertext),
        hex::encode(&env.mac),
    ))
}

pub fn commerce_chat_open_impl(params_json: &str) -> Result<String, String> {
    let obj = parse_obj(params_json)?;
    let recipient_sk = decode_secret_key_zeroizing(
        oreq_str(&obj, "recipient_sk_hex")?,
        Network::Mainnet,
        "recipient_sk_hex",
    )?;
    let sender_pubkey = decode_pubkey_33(oreq_str(&obj, "sender_pubkey")?, "sender_pubkey")?;
    let recipient_pubkey =
        decode_pubkey_33(oreq_str(&obj, "recipient_pubkey")?, "recipient_pubkey")?;
    let nonce_str = oreq_str(&obj, "nonce")?;
    if nonce_str.len() != 32 || !nonce_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("nonce must be 32 hex chars (16 bytes)".to_string());
    }
    let nonce: [u8; 16] = hex::decode(nonce_str)
        .map_err(|_| "invalid nonce hex".to_string())?
        .try_into()
        .unwrap();
    let ct_hex = oreq_str(&obj, "ciphertext_hex")?;
    if ct_hex.is_empty()
        || ct_hex.len() % 2 != 0
        || ct_hex.len() / 2 > MAX_COMMERCE_MEMO_BYTES
        || !ct_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("invalid ciphertext_hex".to_string());
    }
    let ciphertext = hex::decode(ct_hex).map_err(|_| "invalid ciphertext_hex".to_string())?;
    let mac = decode_hash_32(oreq_str(&obj, "mac_hex")?, "mac_hex")?;

    let env = PrivateCommerceEnvelope {
        version: ou64(&obj, "version")?.unwrap_or(1) as u8,
        sender_pubkey,
        recipient_pubkey,
        nonce,
        ciphertext,
        mac,
    };
    let mut pt = decrypt_commerce_memo(&recipient_sk, &env)?;
    let text = String::from_utf8(pt.clone())
        .map_err(|_| "decrypted commerce chat plaintext is not valid UTF-8".to_string());
    zeroize_bytes(&mut pt);
    let text = text?;

    Ok(format!(
        "{{\"ok\":true,\"sender_pubkey\":\"{}\",\"recipient_pubkey\":\"{}\",\"plaintext\":\"{}\"}}",
        hex::encode(&sender_pubkey),
        hex::encode(&recipient_pubkey),
        json_escape(&text),
    ))
}

// ---------------------------------------------------------------------------
// 5. mastercoin_mobile_commerce_selective_receipt
// ---------------------------------------------------------------------------

fn verify_mobile_settlement_receipt(
    val: &JVal,
    funding_outpoint: &OutPoint,
    merchant_pubkey: &[u8; 33],
    property_id: u32,
    amount_atomic: u64,
) -> Result<(), String> {
    if funding_outpoint.txid == [0u8; 32] {
        return Err("funding_txid must be non-zero".to_string());
    }
    let JVal::Object(o) = val else {
        return Err("'settlement_receipt' must be a JSON object".to_string());
    };
    let kind = ostr(o, "kind")?;
    let is_escrow = kind == Some("escrow")
        || (kind.is_none()
            && oget(o, "funding_txid").is_some()
            && oget(o, "settlement_txid").is_some());

    if is_escrow {
        let funding_txid = decode_hash_32(oreq_str(o, "funding_txid")?, "funding_txid")?;
        let settlement_txid = decode_hash_32(oreq_str(o, "settlement_txid")?, "settlement_txid")?;
        let rec_prop: u32 = ou64(o, "property_id")?
            .ok_or_else(|| "missing settlement_receipt property_id".to_string())?
            .try_into()
            .map_err(|_| "settlement_receipt property_id overflow".to_string())?;
        let rec_amt =
            ou64(o, "amount")?.ok_or_else(|| "missing settlement_receipt amount".to_string())?;
        let buyer_pk = decode_pubkey_33(oreq_str(o, "buyer_pubkey")?, "buyer_pubkey")?;
        let seller_pk = decode_pubkey_33(oreq_str(o, "seller_pubkey")?, "seller_pubkey")?;
        let agent_pk = decode_pubkey_33(oreq_str(o, "agent_pubkey")?, "agent_pubkey")?;
        let outcome = match ostr(o, "outcome")?.unwrap_or("happy_path") {
            "happy_path" => ReceiptOutcome::HappyPath,
            "dispute_buyer" => ReceiptOutcome::DisputeBuyer,
            "dispute_seller" => ReceiptOutcome::DisputeSeller,
            "dispute_split" => ReceiptOutcome::DisputeSplit,
            "timeout_refund" => ReceiptOutcome::TimeoutRefund,
            other => return Err(format!("unknown settlement_receipt outcome '{other}'")),
        };
        let mut rec = TradeReceipt::new(
            funding_txid,
            settlement_txid,
            rec_prop,
            rec_amt,
            buyer_pk,
            seller_pk,
            agent_pk,
            outcome,
        );
        if let Some(bs) = ostr(o, "buyer_sig")? {
            if !bs.is_empty() {
                rec.buyer_sig =
                    Some(hex::decode(bs).map_err(|_| "invalid buyer_sig hex".to_string())?);
            }
        }
        if let Some(ss) = ostr(o, "seller_sig")? {
            if !ss.is_empty() {
                rec.seller_sig =
                    Some(hex::decode(ss).map_err(|_| "invalid seller_sig hex".to_string())?);
            }
        }
        if let Some(asig) = ostr(o, "agent_sig")? {
            if !asig.is_empty() {
                rec.agent_sig =
                    Some(hex::decode(asig).map_err(|_| "invalid agent_sig hex".to_string())?);
            }
        }
        match rec.verify_signatures()? {
            (true, true, _) => {}
            _ => {
                return Err(
                    "settlement_receipt requires valid buyer AND seller ECDSA signatures"
                        .to_string(),
                );
            }
        }
        if rec.funding_txid != funding_outpoint.txid
            || rec.seller_pubkey != *merchant_pubkey
            || rec.property_id != property_id
            || rec.amount != amount_atomic
            || rec.outcome != ReceiptOutcome::HappyPath
        {
            return Err(
                "TradeReceipt does not match funding_txid, merchant_pubkey, property_id, amount, or HappyPath"
                    .to_string(),
            );
        }
        Ok(())
    } else {
        let mode = match ostr(o, "mode")?.unwrap_or("direct_payment") {
            "direct_payment" => TradeSettlementMode::DirectPayment,
            "optional_insured_escrow" => TradeSettlementMode::OptionalInsuredEscrow,
            "free_sample" => TradeSettlementMode::FreeSample,
            other => return Err(format!("unknown DirectTradeReceipt mode '{other}'")),
        };
        if mode == TradeSettlementMode::FreeSample {
            return Err("FreeSample receipt cannot prove a paid settlement receipt".to_string());
        }
        let payment_txid = match ostr(o, "payment_txid")? {
            Some(h) if !h.trim().is_empty() => Some(decode_hash_32(h, "payment_txid")?),
            _ => None,
        };
        let rec_prop: u32 = ou64(o, "property_id")?
            .ok_or_else(|| "missing settlement_receipt property_id".to_string())?
            .try_into()
            .map_err(|_| "settlement_receipt property_id overflow".to_string())?;
        let rec_amt =
            ou64(o, "amount")?.ok_or_else(|| "missing settlement_receipt amount".to_string())?;
        let insurance_cap_willets = ou64(o, "insurance_cap_willets")?.unwrap_or(0);
        let buyer_pk = decode_pubkey_33(oreq_str(o, "buyer_pubkey")?, "buyer_pubkey")?;
        let seller_pk = decode_pubkey_33(oreq_str(o, "seller_pubkey")?, "seller_pubkey")?;
        let agent_pk = match ostr(o, "agent_pubkey")? {
            Some(pk) if !pk.trim().is_empty() => Some(decode_pubkey_33(pk, "agent_pubkey")?),
            _ => None,
        };
        let outcome = match ostr(o, "outcome")?.unwrap_or("happy_path") {
            "happy_path" => ReceiptOutcome::HappyPath,
            "dispute_buyer" => ReceiptOutcome::DisputeBuyer,
            "dispute_seller" => ReceiptOutcome::DisputeSeller,
            "dispute_split" => ReceiptOutcome::DisputeSplit,
            "timeout_refund" => ReceiptOutcome::TimeoutRefund,
            other => return Err(format!("unknown settlement_receipt outcome '{other}'")),
        };
        let buyer_sig = match ostr(o, "buyer_sig")? {
            Some(bs) if !bs.is_empty() => {
                Some(hex::decode(bs).map_err(|_| "invalid buyer_sig hex".to_string())?)
            }
            _ => None,
        };
        let seller_sig = match ostr(o, "seller_sig")? {
            Some(ss) if !ss.is_empty() => {
                Some(hex::decode(ss).map_err(|_| "invalid seller_sig hex".to_string())?)
            }
            _ => None,
        };
        let agent_sig = match ostr(o, "agent_sig")? {
            Some(asig) if !asig.is_empty() => {
                Some(hex::decode(asig).map_err(|_| "invalid agent_sig hex".to_string())?)
            }
            _ => None,
        };
        let rec = DirectTradeReceipt {
            version: ou64(o, "version")?.unwrap_or(1) as u8,
            mode,
            payment_txid,
            sample_reference: None,
            property_id: rec_prop,
            amount: rec_amt,
            insurance_cap_willets,
            buyer_pubkey: buyer_pk,
            seller_pubkey: seller_pk,
            agent_pubkey: agent_pk,
            outcome,
            buyer_sig,
            seller_sig,
            agent_sig,
        };
        rec.validate()?;
        match rec.verify_signatures()? {
            (true, true, _) => {}
            _ => {
                return Err(
                    "DirectTradeReceipt requires valid buyer AND seller ECDSA signatures"
                        .to_string(),
                );
            }
        }
        if rec.payment_txid != Some(funding_outpoint.txid)
            || rec.seller_pubkey != *merchant_pubkey
            || rec.property_id != property_id
            || rec.amount != amount_atomic
            || rec.outcome != ReceiptOutcome::HappyPath
        {
            return Err(
                "DirectTradeReceipt does not match funding_txid, merchant_pubkey, property_id, amount, or HappyPath"
                    .to_string(),
            );
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn format_selective_receipt_json(
    order_id: &str,
    merchant_label: &str,
    merchant_pubkey: &[u8; 33],
    asset_symbol: &str,
    amount_atomic: u64,
    captured_fee_atomic: u64,
    funding_outpoint: &OutPoint,
    receipt_id: &[u8; 32],
    total_entries: usize,
    trusted_witness_pubkey: &[u8; 33],
    proof: &SelectiveReceiptProof,
) -> Result<String, String> {
    let disclosed = proof
        .disclosed_entries
        .first()
        .ok_or_else(|| "SelectiveReceiptProof contains zero disclosed entries".to_string())?;
    let path_json: Vec<String> = disclosed
        .inclusion_path
        .iter()
        .map(|h| format!("\"{h}\""))
        .collect();
    let statement = format!(
        "Paid {} {} to {} ({})",
        format_atomic_8(amount_atomic),
        asset_symbol,
        merchant_label,
        hex::encode(merchant_pubkey)
    );

    Ok(format!(
        concat!(
            "{{\"ok\":true,",
            "\"order_id\":\"{}\",",
            "\"statement\":\"{}\",",
            "\"funding_txid\":\"{}\",",
            "\"funding_vout\":{},",
            "\"offline_verified\":true,",
            "\"wallet_balance_exposed\":false,",
            "\"total_journal_entries\":{},",
            "\"disclosed_entries_count\":{},",
            "\"sibling_orders_hidden\":{},",
            "\"journal_seq\":{},",
            "\"seller_payout_atomic\":{},",
            "\"captured_fee_atomic\":{},",
            "\"receipt_id\":\"{}\",",
            "\"merkle_root\":\"{}\",",
            "\"inclusion_path\":[{}],",
            "\"receipt_signer_pubkey\":\"{}\",",
            "\"trusted_witness_pubkey\":\"{}\",",
            "\"receipt_signature\":\"{}\"}}"
        ),
        json_escape(order_id),
        json_escape(&statement),
        hex::encode(&funding_outpoint.txid),
        funding_outpoint.vout,
        total_entries,
        proof.disclosed_entries.len(),
        total_entries.saturating_sub(proof.disclosed_entries.len()),
        disclosed.entry.seq,
        amount_atomic,
        captured_fee_atomic,
        hex::encode(receipt_id),
        hex::encode(&proof.checkpoint.merkle_root),
        path_json.join(","),
        hex::encode(&proof.receipt.signer_pubkey),
        hex::encode(trusted_witness_pubkey),
        hex::encode(&proof.receipt.signature),
    ))
}

pub fn commerce_selective_receipt_impl(params_json: &str) -> Result<String, String> {
    let obj = parse_obj(params_json)?;
    let order_id = ostr(&obj, "order_id")?.unwrap_or("ord-mobile-1");
    if !valid_ascii_token(order_id, 64) {
        return Err("invalid order_id".to_string());
    }
    let merchant_label = ostr(&obj, "merchant_label")?.unwrap_or("Merchant");
    if merchant_label.trim().is_empty()
        || merchant_label.len() > 120
        || has_control_chars(merchant_label)
    {
        return Err("merchant_label must be 1..=120 printable bytes".to_string());
    }
    let merchant_pubkey = decode_pubkey_33(oreq_str(&obj, "merchant_pubkey")?, "merchant_pubkey")?;
    let property_id: u32 = ou64(&obj, "property_id")?
        .unwrap_or(31)
        .try_into()
        .map_err(|_| "property_id overflow".to_string())?;
    if property_id == 0 {
        return Err("property_id must be >= 1".to_string());
    }
    let asset_symbol = ostr(&obj, "asset_symbol")?.unwrap_or("sUSDT");
    if !valid_ascii_token(asset_symbol, 32) {
        return Err("invalid asset_symbol".to_string());
    }
    let amount_atomic = match ou64(&obj, "amount_atomic")? {
        Some(a) => a,
        None => parse_decimal_atomic_8(oreq_str(&obj, "amount_decimal")?)?,
    };
    if amount_atomic == 0 || amount_atomic > MAX_INT_8_BYTES {
        return Err("amount_atomic must be in 1..=MAX_INT_8_BYTES".to_string());
    }
    let captured_fee_atomic = ou64(&obj, "captured_fee_atomic")?.unwrap_or(0);
    let total_amount = amount_atomic
        .checked_add(captured_fee_atomic)
        .ok_or_else(|| "amount + fee overflow".to_string())?;
    if total_amount > MAX_INT_8_BYTES {
        return Err("total_amount exceeds MAX_INT_8_BYTES".to_string());
    }
    let now_unix = ou64(&obj, "now_unix")?.unwrap_or_else(current_unix_secs);

    // Require real verified funding_outpoint + dual-signed settlement_receipt (NEVER fabricate!)
    let funding_txid = decode_hash_32(oreq_str(&obj, "funding_txid")?, "funding_txid")?;
    let funding_vout: u32 = ou64(&obj, "funding_vout")?
        .ok_or_else(|| "missing required field 'funding_vout'".to_string())?
        .try_into()
        .map_err(|_| "funding_vout overflows u32".to_string())?;
    let funding_outpoint = OutPoint {
        txid: funding_txid,
        vout: funding_vout,
    };
    let settlement_val = oget(&obj, "settlement_receipt")
        .ok_or_else(|| "missing required 'settlement_receipt' proof of payment".to_string())?;
    verify_mobile_settlement_receipt(
        settlement_val,
        &funding_outpoint,
        &merchant_pubkey,
        property_id,
        amount_atomic,
    )?;

    // Require explicit distinct witness & receipt-signer keys AND caller-pinned trust anchors!
    // NEVER mint throwaway keys or auto-trust self-minted keys as offline_verified!
    let witness_sk = decode_secret_key_zeroizing(
        oreq_str(&obj, "witness_sk_hex")?,
        Network::Mainnet,
        "witness_sk_hex",
    )?;
    let receipt_signer_sk = decode_secret_key_zeroizing(
        oreq_str(&obj, "receipt_signer_sk_hex")?,
        Network::Mainnet,
        "receipt_signer_sk_hex",
    )?;
    let trusted_witness_pubkey = decode_pubkey_33(
        oreq_str(&obj, "trusted_witness_pubkey")?,
        "trusted_witness_pubkey",
    )?;
    let trusted_signer_hex = match ostr(&obj, "trusted_receipt_signer_pubkey")? {
        Some(s) if !s.trim().is_empty() => s,
        _ => oreq_str(&obj, "expected_signer_pubkey")?,
    };
    let trusted_signer_pk =
        decode_pubkey_33(trusted_signer_hex, "trusted_receipt_signer_pubkey")?;

    if trusted_witness_pubkey == trusted_signer_pk {
        return Err(
            "trusted_witness_pubkey and trusted_receipt_signer_pubkey must be distinct".to_string(),
        );
    }
    if witness_sk.compressed_pubkey() == receipt_signer_sk.compressed_pubkey() {
        return Err("witness_sk_hex and receipt_signer_sk_hex must be distinct".to_string());
    }

    let manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
        key_id: "pinned-mobile-witness-v1".to_string(),
        generation: 1,
        pubkey: trusted_witness_pubkey,
    })
    .map_err(|e| format!("witness manifest error: {e}"))?;

    let mut journal = SettlementJournal::new();

    // Optional unrelated sibling orders in the local wallet journal (kept completely private!)
    if let Some(val) = oget(&obj, "sibling_amounts_atomic") {
        let JVal::Array(arr) = val else {
            return Err("'sibling_amounts_atomic' must be an array".to_string());
        };
        if arr.len() > 256 {
            return Err("sibling_amounts_atomic exceeds 256 cap".to_string());
        }
        for (idx, item) in arr.iter().enumerate() {
            let sib_amt = match item {
                JVal::Num(s) | JVal::Str(s) => s
                    .parse::<u64>()
                    .map_err(|_| "invalid sibling amount".to_string())?,
                _ => return Err("sibling amount must be integer".to_string()),
            };
            if sib_amt == 0 || sib_amt > MAX_INT_8_BYTES {
                return Err("sibling amount out of range".to_string());
            }
            let mut sib_pre = Vec::with_capacity(64);
            sib_pre.extend_from_slice(MOBILE_RECEIPT_ID_DOMAIN);
            sib_pre.extend_from_slice(b"sibling:");
            sib_pre.extend_from_slice(&(idx as u64).to_be_bytes());
            let mut sib_rid = sha256(&sib_pre);
            if sib_rid == [0u8; 32] {
                sib_rid[31] = 1;
            }
            journal
                .append_posting(JournalPostingInput {
                    receipt_id: sib_rid,
                    funding_outpoint: OutPoint {
                        txid: sha256(&sib_rid),
                        vout: 2,
                    },
                    property_id,
                    buyer_refund: 0,
                    seller_payout: sib_amt,
                    captured_fee: 0,
                    memo_hash: sha256(&sib_rid),
                })
                .map_err(|e| format!("sibling posting error: {e}"))?;
        }
    }

    let mut rid_pre = Vec::with_capacity(160);
    rid_pre.extend_from_slice(MOBILE_RECEIPT_ID_DOMAIN);
    push_len_prefixed_u32(&mut rid_pre, order_id.as_bytes());
    rid_pre.extend_from_slice(&merchant_pubkey);
    rid_pre.extend_from_slice(&funding_outpoint.txid);
    rid_pre.extend_from_slice(&funding_outpoint.vout.to_be_bytes());
    rid_pre.extend_from_slice(&amount_atomic.to_be_bytes());
    let mut receipt_id = sha256(&rid_pre);
    if receipt_id == [0u8; 32] {
        receipt_id[31] = 1;
    }

    let mut memo_pre = Vec::with_capacity(128);
    memo_pre.extend_from_slice(MOBILE_MEMO_DOMAIN);
    push_len_prefixed_u32(&mut memo_pre, order_id.as_bytes());
    push_len_prefixed_u32(&mut memo_pre, merchant_label.as_bytes());
    let memo_hash = sha256(&memo_pre);

    let target_entry = journal
        .append_posting(JournalPostingInput {
            receipt_id,
            funding_outpoint: funding_outpoint.clone(),
            property_id,
            buyer_refund: 0,
            seller_payout: amount_atomic,
            captured_fee: captured_fee_atomic,
            memo_hash,
        })
        .map_err(|e| format!("target journal posting failed: {e}"))?;

    let total_entries = journal.len();
    let checkpoint = SignedWitnessCheckpoint::sign_v1(&journal, total_entries, now_unix, &witness_sk)
        .map_err(|e| format!("witness checkpoint failed: {e}"))?;

    let mut pol_pre = Vec::with_capacity(128);
    pol_pre.extend_from_slice(MOBILE_POLICY_DOMAIN);
    push_len_prefixed_u32(&mut pol_pre, order_id.as_bytes());
    pol_pre.extend_from_slice(&merchant_pubkey);
    let mut policy_hash = sha256(&pol_pre);
    if policy_hash == [0u8; 32] {
        policy_hash[31] = 1;
    }

    let proof = sign_and_export_selective_receipt_proof(
        &journal,
        &checkpoint,
        &manifest,
        receipt_id,
        funding_outpoint.clone(),
        property_id,
        policy_hash,
        total_amount,
        0,
        amount_atomic,
        captured_fee_atomic,
        vec![target_entry.seq],
        now_unix,
        &receipt_signer_sk,
    )
    .map_err(|e| format!("selective receipt export failed: {e}"))?;

    verify_offline_receipt_proof(&proof, &[trusted_signer_pk], &manifest)
        .map_err(|e| format!("offline selective receipt verification failed: {e}"))?;

    format_selective_receipt_json(
        order_id,
        merchant_label,
        &merchant_pubkey,
        asset_symbol,
        amount_atomic,
        captured_fee_atomic,
        &funding_outpoint,
        &receipt_id,
        total_entries,
        &trusted_witness_pubkey,
        &proof,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regression_mobile_os_csprng_failure_fails_closed_without_fallback() {
        let err = fresh_ephemeral_sk_with(Network::Mainnet, |_| {
            Err("simulated CSPRNG failure".to_string())
        })
        .expect_err("CSPRNG failure must return Err with no deterministic fallback");
        assert!(err.contains("OS CSPRNG failure"));

        let err_zero = fresh_ephemeral_sk_with(Network::Mainnet, |buf| {
            buf.fill(0);
            Ok(())
        })
        .expect_err("all-zero CSPRNG output must fail closed");
        assert!(err_zero.contains("valid non-zero secp256k1 scalar"));
    }

    #[test]
    fn regression_mobile_empty_disclosed_entries_returns_err_without_panic() {
        let mut sk_w = [0u8; 32];
        sk_w[31] = 81;
        let witness_sk = SecretKey::from_bytes(sk_w, Network::Mainnet).unwrap();
        let mut sk_s = [0u8; 32];
        sk_s[31] = 82;
        let signer_sk = SecretKey::from_bytes(sk_s, Network::Mainnet).unwrap();
        let mut sk_m = [0u8; 32];
        sk_m[31] = 83;
        let merchant_sk = SecretKey::from_bytes(sk_m, Network::Mainnet).unwrap();

        let manifest = OrderedTrustManifest::new(WitnessKeyGeneration {
            key_id: "test-w".to_string(),
            generation: 1,
            pubkey: witness_sk.compressed_pubkey(),
        })
        .unwrap();
        let mut journal = SettlementJournal::new();
        let funding_outpoint = OutPoint {
            txid: [0xaa; 32],
            vout: 2,
        };
        let entry = journal
            .append_posting(JournalPostingInput {
                receipt_id: [0xbb; 32],
                funding_outpoint: funding_outpoint.clone(),
                property_id: 31,
                buyer_refund: 0,
                seller_payout: 100_000_000,
                captured_fee: 0,
                memo_hash: [0xcc; 32],
            })
            .unwrap();
        let checkpoint =
            SignedWitnessCheckpoint::sign_v1(&journal, 1, 1_765_000_000, &witness_sk).unwrap();
        let mut proof = sign_and_export_selective_receipt_proof(
            &journal,
            &checkpoint,
            &manifest,
            [0xbb; 32],
            funding_outpoint.clone(),
            31,
            [0xdd; 32],
            100_000_000,
            0,
            100_000_000,
            0,
            vec![entry.seq],
            1_765_000_000,
            &signer_sk,
        )
        .unwrap();

        proof.disclosed_entries.clear();
        let err = format_selective_receipt_json(
            "ord-empty",
            "Merchant",
            &merchant_sk.compressed_pubkey(),
            "sUSDT",
            100_000_000,
            0,
            &funding_outpoint,
            &[0xbb; 32],
            1,
            &witness_sk.compressed_pubkey(),
            &proof,
        )
        .expect_err("empty disclosed_entries must return Err, never panic");
        assert!(err.contains("zero disclosed entries"));
    }
}
