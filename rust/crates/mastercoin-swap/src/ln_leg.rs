//! Zero-dependency Lightning Network Submarine Swap adapter (`LightningSwapLeg`)
//! implementing [`SwapLeg`] (Issue #779 PR 3).
//!
//! Includes:
//! - Std-only BOLT-11 framing parser & Bech32 checksum verifier
//!   (network, exact `amount_msat`, 32-byte `payment_hash`, expiry).
//!   This parser verifies framing and checksum only; it does NOT verify
//!   the BOLT-11 secp256k1 signature, so it never authenticates a payee
//!   on its own. [`LightningSwapLeg::verify_lock`] instead binds the
//!   invoice to the local node's own lookup response (exact
//!   `payment_request`/`bolt11` string plus `payment_hash`) before
//!   crediting any lock.
//! - HTTP/1.1 (+ optional SOCKS5/Tor) `LightningRpcClient` supporting both
//!   LND REST (with `Grpc-Metadata-macaroon`) and Core Lightning (CLN) endpoints.
//!   RPC responses are parsed with a strict zero-dependency JSON parser:
//!   only exact object fields at the expected nesting level count, and
//!   the returned invoice must be bound to the queried `payment_hash`.
//! - `LightningSwapLeg`: hold-invoice lock verification (`ACCEPTED` only,
//!   with BOLT-11 expiry and incoming-HTLC CLTV safety-margin checks),
//!   preimage claim (`SHA256(preimage) == payment_hash`), secret extraction, and
//!   hold-invoice cancellation refund.

use std::io::{Read, Write};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::btc_rpc::connect_tcp_or_socks5_isolated;
use crate::network_gate::{ensure_ln_network_allowed_for_new_swap, verify_ln_rpc_network};
use crate::swap_leg::{ClaimArtifact, LockReceipt, RefundArtifact, SwapError, SwapLeg};

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LightningNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

/// Map an LND `getinfo` `chains[].network` value, or a CLN `getinfo`
/// `network` value (`bitcoin` is CLN's mainnet), to a network.
/// Unknown values map to `None` and fail closed at the caller.
pub fn ln_network_from_node_name(name: &str) -> Option<LightningNetwork> {
    match name {
        "mainnet" | "bitcoin" => Some(LightningNetwork::Mainnet),
        "testnet" => Some(LightningNetwork::Testnet),
        "signet" => Some(LightningNetwork::Signet),
        "regtest" => Some(LightningNetwork::Regtest),
        _ => None,
    }
}

impl LightningNetwork {
    pub fn hrp_prefix(&self) -> &'static str {
        match self {
            LightningNetwork::Mainnet => "lnbc",
            LightningNetwork::Testnet => "lntb",
            LightningNetwork::Signet => "lntbs",
            LightningNetwork::Regtest => "lnbcrt",
        }
    }
}

/// Parsed BOLT-11 Lightning invoice fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bolt11Invoice {
    pub network: LightningNetwork,
    pub amount_msat: Option<u64>,
    pub timestamp: u64,
    pub payment_hash: [u8; 32],
    pub expiry_secs: u64,
    pub raw: String,
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if ((b >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        v.push(b >> 5);
    }
    v.push(0);
    for b in hrp.bytes() {
        v.push(b & 31);
    }
    v
}

fn decode_5bit_to_bytes(words: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((words.len() * 5) / 8);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &w in words {
        acc = (acc << 5) | (w as u32);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    out
}

fn encode_bytes_to_5bit(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &b in bytes {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

/// Construct a valid Bech32-checksummed BOLT-11 invoice string (useful for testing and offline tooling).
pub fn build_bolt11_invoice(
    network: LightningNetwork,
    amount_sats: u64,
    timestamp: u64,
    payment_hash: &[u8; 32],
    expiry_secs: u64,
) -> String {
    // Encode amount in nano-BTC (`n`, 1 sat = 10 nBTC) for exact integer satoshi precision.
    let hrp = if amount_sats > 0 {
        let n_btc = amount_sats
            .checked_mul(10)
            .expect("BOLT-11 amount_sats overflow in build_bolt11_invoice");
        format!("{}{}n", network.hrp_prefix(), n_btc)
    } else {
        network.hrp_prefix().to_string()
    };

    let mut data: Vec<u8> = Vec::with_capacity(200);
    // 35-bit timestamp (7 x 5-bit words, big-endian)
    for shift in (0..7).rev() {
        data.push(((timestamp >> (shift * 5)) & 31) as u8);
    }
    // Tagged field 'p' (type = 1): 32-byte payment_hash (52 x 5-bit words)
    let p_words = encode_bytes_to_5bit(payment_hash);
    debug_assert_eq!(p_words.len(), 52);
    data.push(1); // 'p'
    data.push((p_words.len() >> 5) as u8);
    data.push((p_words.len() & 31) as u8);
    data.extend_from_slice(&p_words);

    // Tagged field 'x' (type = 6): expiry seconds
    let mut exp_words = Vec::new();
    let mut e = expiry_secs.max(1);
    while e > 0 {
        exp_words.push((e & 31) as u8);
        e >>= 5;
    }
    exp_words.reverse();
    data.push(6); // 'x'
    data.push((exp_words.len() >> 5) as u8);
    data.push((exp_words.len() & 31) as u8);
    data.extend_from_slice(&exp_words);

    // 65-byte dummy/placeholder signature (104 x 5-bit words) required by BOLT-11 framing
    data.extend_from_slice(&[0u8; 104]);

    let mut values = hrp_expand(&hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ 1; // BOLT-11 uses Bech32 (constant = 1)

    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(&hrp);
    out.push('1');
    for w in data {
        out.push(BECH32_CHARSET[w as usize] as char);
    }
    for i in 0..6 {
        let c = ((polymod >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[c] as char);
    }
    out
}

/// Parse BOLT-11 framing and verify the Bech32 checksum.
///
/// Duplicate singleton tagged fields (`p`, `x`, `d`, `s`, `n`, `h`, `c`),
/// trailing garbage words, and non-canonical `p` padding are rejected.
/// The 65-byte signature is NOT verified: this function proves nothing
/// about who issued the invoice. Callers crediting funds must bind the
/// invoice to a trusted source first (see [`LightningSwapLeg::verify_lock`],
/// which requires the local node's lookup response to return this exact
/// invoice string for the expected `payment_hash`).
pub fn parse_bolt11_invoice(invoice: &str) -> Result<Bolt11Invoice, SwapError> {
    let trimmed = invoice.trim();
    let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(SwapError::InvalidProof("BOLT-11 mixes upper and lower case".into()));
    }
    let lower = trimmed.to_ascii_lowercase();
    let Some(sep) = lower.rfind('1') else {
        return Err(SwapError::InvalidProof("BOLT-11 missing '1' separator".into()));
    };
    let hrp = &lower[..sep];
    let data_part = &lower[sep + 1..];
    if data_part.len() < 7 + 104 + 6 {
        return Err(SwapError::InvalidProof("BOLT-11 payload too short".into()));
    }

    let mut words = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let pos = BECH32_CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or_else(|| SwapError::InvalidProof("invalid Bech32 char in BOLT-11".into()))?;
        words.push(pos as u8);
    }

    let mut check_vals = hrp_expand(hrp);
    check_vals.extend_from_slice(&words);
    if bech32_polymod(&check_vals) != 1 {
        return Err(SwapError::InvalidProof("BOLT-11 Bech32 checksum failed".into()));
    }

    // Parse network prefix (check longest prefixes first!)
    let (network, amt_str) = if let Some(rest) = hrp.strip_prefix("lnbcrt") {
        (LightningNetwork::Regtest, rest)
    } else if let Some(rest) = hrp.strip_prefix("lntbs") {
        (LightningNetwork::Signet, rest)
    } else if let Some(rest) = hrp.strip_prefix("lnbc") {
        (LightningNetwork::Mainnet, rest)
    } else if let Some(rest) = hrp.strip_prefix("lntb") {
        (LightningNetwork::Testnet, rest)
    } else {
        return Err(SwapError::InvalidProof(format!("unknown BOLT-11 HRP '{hrp}'")));
    };

    let amount_msat = if amt_str.is_empty() {
        None
    } else {
        Some(parse_bolt11_amount_msat(amt_str)?)
    };

    // Strip 6-word checksum and 104-word 65-byte signature
    let payload = &words[..words.len() - 6 - 104];
    let mut timestamp = 0u64;
    for &w in &payload[0..7] {
        timestamp = (timestamp << 5) | (w as u64);
    }

    let mut pos = 7;
    let mut payment_hash: Option<[u8; 32]> = None;
    let mut expiry_secs = 3600u64;
    // BOLT #11 singleton tagged fields (Bech32 charset indices):
    // 'p'=1 payment_hash, 'x'=6 expiry, 'd'=13 description,
    // 's'=16 payment_secret, 'n'=19 payee, 'h'=23 description hash,
    // 'c'=24 min_final_cltv_expiry_delta. A duplicate of any of these is
    // rejected outright: last-wins vs first-wins ambiguity across parsers
    // is a wrong-destination payment risk, so parsing fails closed.
    let mut seen_singletons: Vec<u8> = Vec::new();
    while pos < payload.len() {
        if pos + 3 > payload.len() {
            return Err(SwapError::InvalidProof(
                "BOLT-11 trailing garbage words before signature".into(),
            ));
        }
        let tag = payload[pos];
        let len = ((payload[pos + 1] as usize) << 5) | (payload[pos + 2] as usize);
        pos += 3;
        if pos + len > payload.len() {
            return Err(SwapError::InvalidProof("BOLT-11 tagged field truncated".into()));
        }
        let field = &payload[pos..pos + len];
        pos += len;
        if matches!(tag, 1 | 6 | 13 | 16 | 19 | 23 | 24) {
            if seen_singletons.contains(&tag) {
                return Err(SwapError::InvalidProof(format!(
                    "duplicate BOLT-11 tagged field type {tag}"
                )));
            }
            seen_singletons.push(tag);
        }
        match tag {
            1 => {
                // 'p': 256-bit SHA-256 payment hash (52 x 5-bit words).
                // 52*5 = 260 bits, so the final word carries 1 data bit
                // and 4 padding bits, which must be zero (canonical form).
                if field.len() != 52 {
                    return Err(SwapError::InvalidProof("invalid BOLT-11 'p' field length".into()));
                }
                if field[51] & 0x0f != 0 {
                    return Err(SwapError::InvalidProof(
                        "non-zero padding bits in BOLT-11 'p' field".into(),
                    ));
                }
                let bytes = decode_5bit_to_bytes(field);
                if bytes.len() < 32 {
                    return Err(SwapError::InvalidProof("truncated BOLT-11 payment_hash".into()));
                }
                let mut h = [0u8; 32];
                h.copy_from_slice(&bytes[0..32]);
                payment_hash = Some(h);
            }
            6 => {
                // 'x': expiry in seconds. Accumulate in u128 so a long
                // field cannot silently truncate high bits.
                if field.is_empty() {
                    return Err(SwapError::InvalidProof("empty BOLT-11 'x' field".into()));
                }
                let mut exp: u128 = 0;
                for &w in field {
                    exp = (exp << 5) | (w as u128);
                    if exp > u64::MAX as u128 {
                        return Err(SwapError::InvalidProof("BOLT-11 'x' expiry overflow".into()));
                    }
                }
                expiry_secs = exp as u64;
            }
            _ => {}
        }
    }

    let payment_hash = payment_hash
        .ok_or_else(|| SwapError::InvalidProof("BOLT-11 invoice missing payment_hash ('p')".into()))?;

    Ok(Bolt11Invoice {
        network,
        amount_msat,
        timestamp,
        payment_hash,
        expiry_secs,
        raw: lower,
    })
}

fn parse_bolt11_amount_msat(s: &str) -> Result<u64, SwapError> {
    let last = s.chars().last().unwrap();
    let (digits, mult_msat, div): (&str, u128, u128) = match last {
        'm' => (&s[..s.len() - 1], 100_000_000, 1),     // 1 mBTC = 100,000,000 msat
        'u' => (&s[..s.len() - 1], 100_000, 1),         // 1 uBTC = 100,000 msat
        'n' => (&s[..s.len() - 1], 100, 1),             // 1 nBTC = 100 msat
        'p' => (&s[..s.len() - 1], 1, 10),              // 10 pBTC = 1 msat
        c if c.is_ascii_digit() => (s, 100_000_000_000, 1), // 1 BTC = 10^11 msat
        _ => return Err(SwapError::InvalidProof(format!("invalid BOLT-11 multiplier '{last}'"))),
    };
    // BOLT #11 amounts are a positive decimal integer with no sign and
    // no leading zeros; `str::parse` alone would accept a leading '+'.
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return Err(SwapError::InvalidProof(format!("invalid BOLT-11 amount '{s}'")));
    }
    let n: u128 = digits
        .parse()
        .map_err(|_| SwapError::InvalidProof(format!("invalid BOLT-11 amount '{s}'")))?;
    if n == 0 {
        return Err(SwapError::InvalidProof("BOLT-11 amount must be positive".into()));
    }
    let scaled = n
        .checked_mul(mult_msat)
        .ok_or_else(|| SwapError::InvalidProof("BOLT-11 amount overflow".into()))?;
    if scaled % div != 0 {
        return Err(SwapError::InvalidProof(
            "BOLT-11 amount is not a whole number of millisatoshis".into(),
        ));
    }
    let msat = scaled / div;
    u64::try_from(msat).map_err(|_| SwapError::InvalidProof("BOLT-11 msat exceeds u64".into()))
}

/// Hard cap on an LND/CLN HTTP response body (4 MiB). A hostile or
/// compromised LN endpoint must not exhaust memory via an unbounded
/// `read_to_end`; reads beyond this bound fail closed.
pub const MAX_LN_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Process-local counter mixed into per-session Tor isolation tokens.
static LN_SESSION_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Derive a fresh per-session Tor stream-isolation token (RFC 1929 password)
/// for one `LightningRpcClient` session. Std-only SHA-256 over the endpoint,
/// process id, wall-clock nanos and a process-local counter.
fn fresh_ln_session_token(endpoint: &str) -> String {
    let seq = LN_SESSION_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut pre = Vec::new();
    pre.extend_from_slice(b"mastercoin-lightning-tor-isolation-v1");
    pre.extend_from_slice(endpoint.as_bytes());
    pre.extend_from_slice(&std::process::id().to_le_bytes());
    pre.extend_from_slice(&nanos.to_le_bytes());
    pre.extend_from_slice(&seq.to_le_bytes());
    hex::encode(&sha256(&pre)[..16])
}

/// Read an HTTP response with a hard size bound: at most
/// `MAX_LN_RPC_RESPONSE_BYTES` accepted; one extra byte is read so an
/// oversized response fails closed instead of being silently truncated.
fn read_bounded_ln_response(stream: &mut impl Read) -> Result<Vec<u8>, SwapError> {
    let mut resp = Vec::new();
    stream
        .take(MAX_LN_RPC_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut resp)
        .map_err(|e| SwapError::Rpc(format!("ln rpc read: {e}")))?;
    if resp.len() > MAX_LN_RPC_RESPONSE_BYTES {
        return Err(SwapError::Rpc(format!(
            "ln rpc response exceeds {MAX_LN_RPC_RESPONSE_BYTES} byte limit"
        )));
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Strict zero-dependency JSON parser for LND/CLN RPC responses.
//
// RPC bodies are untrusted bytes for parsing purposes: a free-text field
// (memo, description, label) controlled by whoever created the invoice
// must never be readable as a neighbouring key or value. The only safe
// way to guarantee that with `std` alone is to actually parse the JSON
// grammar — string escapes, nesting, and token boundaries included —
// and then read exact fields from the exact object. Duplicate object
// keys are rejected so first-wins/last-wins ambiguity cannot be smuggled.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    /// Raw number token, grammar-validated; interpreted strictly by callers.
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
}

const MAX_JSON_DEPTH: usize = 32;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(text: &str) -> Result<Json, SwapError> {
    let mut p = JsonParser { bytes: text.as_bytes(), pos: 0 };
    let v = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(SwapError::Rpc("trailing data after JSON value in LN RPC response".into()));
    }
    Ok(v)
}

impl<'a> JsonParser<'a> {
    fn err(&self, what: &str) -> SwapError {
        SwapError::Rpc(format!("invalid JSON in LN RPC response: {what}"))
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }
    fn expect(&mut self, b: u8) -> Result<(), SwapError> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err("unexpected character"))
        }
    }
    fn parse_value(&mut self, depth: usize) -> Result<Json, SwapError> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        self.skip_ws();
        match self.peek().ok_or_else(|| self.err("unexpected end of input"))? {
            b'{' => self.parse_obj(depth),
            b'[' => self.parse_arr(depth),
            b'"' => Ok(Json::Str(self.parse_string()?)),
            b't' => self.parse_lit("true", Json::Bool(true)),
            b'f' => self.parse_lit("false", Json::Bool(false)),
            b'n' => self.parse_lit("null", Json::Null),
            b'-' | b'0'..=b'9' => self.parse_num(),
            _ => Err(self.err("unexpected character")),
        }
    }
    fn parse_lit(&mut self, lit: &str, val: Json) -> Result<Json, SwapError> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(self.err("invalid literal"))
        }
    }
    fn parse_obj(&mut self, depth: usize) -> Result<Json, SwapError> {
        self.expect(b'{')?;
        let mut fields: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(fields));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if fields.iter().any(|(k, _)| *k == key) {
                return Err(self.err("duplicate object key"));
            }
            self.skip_ws();
            self.expect(b':')?;
            let val = self.parse_value(depth + 1)?;
            fields.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(fields));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }
    fn parse_arr(&mut self, depth: usize) -> Result<Json, SwapError> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }
    fn parse_hex4(&mut self) -> Result<u32, SwapError> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let b = self.peek().ok_or_else(|| self.err("truncated \\u escape"))?;
            let d = (b as char).to_digit(16).ok_or_else(|| self.err("invalid \\u escape"))?;
            v = (v << 4) | d;
            self.pos += 1;
        }
        Ok(v)
    }
    fn parse_string(&mut self) -> Result<String, SwapError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.parse_hex4()?;
                            let cp = if (0xd800..0xdc00).contains(&hi) {
                                if self.peek() == Some(b'\\') {
                                    self.pos += 1;
                                } else {
                                    return Err(self.err("lone high surrogate"));
                                }
                                self.expect(b'u')?;
                                let lo = self.parse_hex4()?;
                                if !(0xdc00..0xe000).contains(&lo) {
                                    return Err(self.err("invalid low surrogate"));
                                }
                                0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
                            } else if (0xdc00..0xe000).contains(&hi) {
                                return Err(self.err("lone low surrogate"));
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp).ok_or_else(|| self.err("invalid code point"))?);
                        }
                        _ => return Err(self.err("invalid escape")),
                    }
                }
                0x00..=0x1f => return Err(self.err("raw control character in string")),
                _ => {
                    // Re-decode the UTF-8 sequence starting at the byte
                    // just consumed (input is &str, so sequences are valid).
                    let start = self.pos - 1;
                    let s = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| self.err("invalid UTF-8 in string"))?;
                    let ch = s.chars().next().ok_or_else(|| self.err("invalid UTF-8 in string"))?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
    }
    fn parse_num(&mut self) -> Result<Json, SwapError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("invalid number fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("invalid number exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let tok = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid number"))?
            .to_string();
        Ok(Json::Num(tok))
    }
}

/// Strict unsigned-integer interpretation of a JSON value: a JSON number
/// token of digits only, or a JSON string of digits only. Signs,
/// fractions, exponents, empty strings, and any suffix are rejected.
fn json_strict_u64(v: &Json, field: &str) -> Result<u64, SwapError> {
    let digits = match v {
        Json::Num(t) => t.as_str(),
        Json::Str(s) => s.as_str(),
        _ => {
            return Err(SwapError::Rpc(format!(
                "LN RPC field '{field}' is not an unsigned integer"
            )))
        }
    };
    parse_strict_u64_str(digits, field)
}

fn parse_strict_u64_str(digits: &str, field: &str) -> Result<u64, SwapError> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SwapError::Rpc(format!(
            "LN RPC field '{field}' is not a plain unsigned integer"
        )));
    }
    digits
        .parse::<u64>()
        .map_err(|_| SwapError::Rpc(format!("LN RPC field '{field}' exceeds u64")))
}

/// Strict CLN millisatoshi interpretation: digits, or digits with the
/// exact suffix `msat` (`"100000000msat"`). Any other suffix or unit is
/// rejected — silently dropping an unknown suffix could credit the
/// wrong unit.
fn json_strict_msat(v: &Json, field: &str) -> Result<u64, SwapError> {
    match v {
        Json::Str(s) => {
            let digits = s.strip_suffix("msat").unwrap_or(s.as_str());
            parse_strict_u64_str(digits, field)
        }
        _ => json_strict_u64(v, field),
    }
}

fn required_field<'j>(obj: &'j Json, key: &str) -> Result<&'j Json, SwapError> {
    obj.get(key).ok_or_else(|| {
        SwapError::Rpc(format!("missing '{key}' field in LN RPC response"))
    })
}

fn required_str_field(obj: &Json, key: &str) -> Result<String, SwapError> {
    required_field(obj, key)?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| SwapError::Rpc(format!("LN RPC field '{key}' is not a string")))
}

/// RFC 4648 standard Base64 encoding (with padding).
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Strict RFC 4648 standard Base64 decoding: canonical padding required,
/// no whitespace, no URL-safe alphabet substitution.
fn base64_decode_strict(s: &str) -> Result<Vec<u8>, SwapError> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(SwapError::Rpc("invalid Base64 length in LN RPC response".into()));
    }
    let pad = if bytes.ends_with(b"==") {
        2
    } else if bytes.ends_with(b"=") {
        1
    } else {
        0
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, chunk) in bytes.chunks(4).enumerate() {
        let is_last = (i + 1) * 4 == bytes.len();
        let mut acc: u32 = 0;
        for (j, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if !is_last || j < 4 - pad {
                    return Err(SwapError::Rpc("misplaced Base64 padding in LN RPC response".into()));
                }
                acc <<= 6;
            } else {
                let v = val(b).ok_or_else(|| {
                    SwapError::Rpc("invalid Base64 character in LN RPC response".into())
                })?;
                acc = (acc << 6) | v;
            }
        }
        out.push((acc >> 16) as u8);
        if !(is_last && pad == 2) {
            out.push((acc >> 8) as u8);
        }
        if !(is_last && pad >= 1) {
            out.push(acc as u8);
        }
    }
    Ok(out)
}

/// Detailed, hash-bound result of an invoice lookup against the local node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LnInvoiceLookup {
    pub state: LightningInvoiceState,
    /// Amount actually paid/received in sats (never the invoice face amount).
    pub paid_sats: u64,
    /// Minimum `expiry_height` across the invoice's incoming HTLCs, when
    /// the backend reports HTLCs. `None` means no HTLC expiry evidence.
    pub min_htlc_expiry_height: Option<u64>,
    /// The exact BOLT-11 string the node reports for this invoice
    /// (LND `payment_request`, CLN `bolt11`).
    pub payment_request: String,
}

/// Minimum `expiry_height` across an invoice object's `htlcs` array.
/// Absent `htlcs` yields `None`; a present-but-malformed array, element,
/// or `expiry_height` fails closed instead of being silently skipped.
fn min_htlc_expiry_height(invoice_obj: &Json) -> Result<Option<u64>, SwapError> {
    let Some(htlcs) = invoice_obj.get("htlcs") else {
        return Ok(None);
    };
    let Json::Arr(items) = htlcs else {
        return Err(SwapError::Rpc("LN RPC field 'htlcs' is not an array".into()));
    };
    let mut min: Option<u64> = None;
    for h in items {
        let exp = json_strict_u64(required_field(h, "expiry_height")?, "expiry_height")?;
        min = Some(min.map_or(exp, |m: u64| m.min(exp)));
    }
    Ok(min)
}

/// Parse an LND `GET /v1/invoice/{hash}` response, bound to
/// `expected_payment_hash`: the top-level object's `r_hash` (Base64,
/// 32 bytes) must equal it, `state` and `amt_paid_sat` are read from the
/// top-level object only (nested `htlcs[].state` never shadows them),
/// and `payment_request` must be present. Only `amt_paid_sat` counts as
/// paid; the face field `value` never substitutes.
fn parse_lnd_invoice_response(
    resp: &str,
    expected_payment_hash: &[u8; 32],
) -> Result<LnInvoiceLookup, SwapError> {
    let root = parse_json(resp)?;
    if !matches!(root, Json::Obj(_)) {
        return Err(SwapError::Rpc("LND invoice response is not a JSON object".into()));
    }
    let r_hash_b64 = required_str_field(&root, "r_hash")?;
    let r_hash = base64_decode_strict(&r_hash_b64)?;
    if r_hash.as_slice() != expected_payment_hash.as_slice() {
        return Err(SwapError::Rpc(
            "LND invoice response r_hash does not match the queried payment_hash".into(),
        ));
    }
    let state = match required_str_field(&root, "state")?.as_str() {
        "OPEN" => LightningInvoiceState::Open,
        "ACCEPTED" => LightningInvoiceState::Accepted,
        "SETTLED" => LightningInvoiceState::Settled,
        "CANCELED" => LightningInvoiceState::Canceled,
        other => return Err(SwapError::Rpc(format!("unknown LND invoice state '{other}'"))),
    };
    let paid_sats = json_strict_u64(required_field(&root, "amt_paid_sat")?, "amt_paid_sat")?;
    let payment_request = required_str_field(&root, "payment_request")?;
    Ok(LnInvoiceLookup {
        state,
        paid_sats,
        min_htlc_expiry_height: min_htlc_expiry_height(&root)?,
        payment_request,
    })
}

/// Parse a CLN `listinvoices` response, bound to
/// `expected_payment_hash`: `invoices` must contain exactly one invoice
/// (multi-invoice splicing fails closed), that invoice's `payment_hash`
/// (hex, 32 bytes) must equal the queried hash, and `status`,
/// `amount_received_msat`, and `bolt11` are read from that one invoice
/// object only. Only `amount_received_msat` counts as received; the face
/// field `amount_msat` never substitutes. Millisatoshis convert with a
/// checked divide by 1000, rounding down.
fn parse_cln_invoice_response(
    resp: &str,
    expected_payment_hash: &[u8; 32],
) -> Result<LnInvoiceLookup, SwapError> {
    let root = parse_json(resp)?;
    let invoices = required_field(&root, "invoices")?;
    let Json::Arr(items) = invoices else {
        return Err(SwapError::Rpc("CLN 'invoices' field is not an array".into()));
    };
    if items.len() != 1 {
        return Err(SwapError::Rpc(format!(
            "CLN listinvoices returned {} invoices for one payment_hash (expected exactly 1)",
            items.len()
        )));
    }
    let inv = &items[0];
    if !matches!(inv, Json::Obj(_)) {
        return Err(SwapError::Rpc("CLN invoice entry is not a JSON object".into()));
    }
    let hash_hex = required_str_field(inv, "payment_hash")?;
    let hash_bytes = hex::decode(&hash_hex)
        .map_err(|_| SwapError::Rpc("CLN invoice payment_hash is not valid hex".into()))?;
    if hash_bytes.as_slice() != expected_payment_hash.as_slice() {
        return Err(SwapError::Rpc(
            "CLN invoice payment_hash does not match the queried payment_hash".into(),
        ));
    }
    let state = match required_str_field(inv, "status")?.as_str() {
        "paid" => LightningInvoiceState::Settled,
        "accepted" => LightningInvoiceState::Accepted,
        "expired" => LightningInvoiceState::Canceled,
        "unpaid" => LightningInvoiceState::Open,
        other => return Err(SwapError::Rpc(format!("unknown CLN invoice status '{other}'"))),
    };
    let received_msat = json_strict_msat(
        required_field(inv, "amount_received_msat")?,
        "amount_received_msat",
    )?;
    let paid_sats = received_msat
        .checked_div(1000)
        .ok_or_else(|| SwapError::Rpc("CLN amount_received_msat conversion failed".into()))?;
    let payment_request = required_str_field(inv, "bolt11")?;
    Ok(LnInvoiceLookup {
        state,
        paid_sats,
        min_htlc_expiry_height: min_htlc_expiry_height(inv)?,
        payment_request,
    })
}

/// Current Unix time in seconds; a clock before the epoch fails closed.
fn now_unix_secs() -> Result<u64, SwapError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| SwapError::Rpc("system clock is before the Unix epoch".into()))
}

/// Reject an invoice whose BOLT-11 validity window has ended at `now`.
fn check_bolt11_not_expired(inv: &Bolt11Invoice, now: u64) -> Result<(), SwapError> {
    let expires_at = inv
        .timestamp
        .checked_add(inv.expiry_secs)
        .ok_or_else(|| SwapError::InvalidProof("BOLT-11 timestamp+expiry overflow".into()))?;
    if now >= expires_at {
        return Err(SwapError::InvalidProof(format!(
            "BOLT-11 invoice expired at {expires_at} (now {now})"
        )));
    }
    Ok(())
}

/// Reject an incoming-HTLC expiry that leaves fewer than `margin_blocks`
/// blocks between the current chain tip and HTLC timeout. The remaining
/// window is `min_expiry_height - chain_tip`; it must be at least the
/// margin so the counterparty leg can be claimed or refunded before the
/// HTLC auto-refunds to the payer.
fn check_htlc_expiry_margin(
    min_expiry_height: u64,
    chain_tip: u64,
    margin_blocks: u64,
) -> Result<(), SwapError> {
    let earliest_safe = chain_tip
        .checked_add(margin_blocks)
        .ok_or_else(|| SwapError::InvalidProof("HTLC expiry margin overflow".into()))?;
    if min_expiry_height < earliest_safe {
        return Err(SwapError::InvalidProof(format!(
            "incoming HTLC expiry_height {min_expiry_height} leaves less than the {margin_blocks}-block safety margin over chain tip {chain_tip}"
        )));
    }
    Ok(())
}

/// Overwrite a secret string's bytes in place, then clear it.
fn zeroize_secret_string(s: &mut String) {
    // SAFETY: as_bytes_mut only hands out the string's own buffer; every
    // byte is overwritten with 0 before the length is reset, and no
    // reference to the buffer escapes this function.
    unsafe {
        for b in s.as_bytes_mut() {
            *b = 0;
        }
    }
    s.clear();
}

// ---------------------------------------------------------------------------
// Zero-Dependency LND / CLN HTTP/1.1 (+ SOCKS5/Tor) Client
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LightningBackend {
    LndRest,
    ClnRest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LightningInvoiceState {
    Open,
    Accepted,
    Settled,
    Canceled,
}

#[derive(Clone)]
pub struct LightningRpcClient {
    pub endpoint: String,
    pub backend: LightningBackend,
    pub macaroon_hex: Option<String>,
    pub socks5_proxy: Option<String>,
    pub timeout_ms: u64,
    /// Explicit Tor stream-isolation token; when `None`, the per-session
    /// token generated at construction is used for proxied calls.
    pub isolation_token: Option<String>,
    /// Per-session isolation token generated at construction.
    pub session_token: String,
}

/// Redacted `Debug`: the macaroon is a bearer credential and must never
/// reach logs. It is always rendered as `"[redacted]"`.
impl std::fmt::Debug for LightningRpcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LightningRpcClient")
            .field("endpoint", &self.endpoint)
            .field("backend", &self.backend)
            .field(
                "macaroon_hex",
                &self.macaroon_hex.as_ref().map(|_| "[redacted]"),
            )
            .field("socks5_proxy", &self.socks5_proxy)
            .field("timeout_ms", &self.timeout_ms)
            .field(
                "isolation_token",
                &self.isolation_token.as_ref().map(|_| "[redacted]"),
            )
            .field("session_token", &"[redacted]")
            .finish()
    }
}

/// Zeroize the macaroon on drop so the credential does not linger in
/// freed heap memory.
impl Drop for LightningRpcClient {
    fn drop(&mut self) {
        if let Some(mac) = &mut self.macaroon_hex {
            zeroize_secret_string(mac);
        }
        if let Some(tok) = &mut self.isolation_token {
            zeroize_secret_string(tok);
        }
        zeroize_secret_string(&mut self.session_token);
    }
}

impl LightningRpcClient {
    pub fn lnd(endpoint: impl Into<String>) -> Self {
        let endpoint = endpoint.into();
        let session_token = fresh_ln_session_token(&endpoint);
        Self {
            endpoint,
            backend: LightningBackend::LndRest,
            macaroon_hex: None,
            socks5_proxy: None,
            timeout_ms: 30_000,
            isolation_token: None,
            session_token,
        }
    }

    pub fn cln(endpoint: impl Into<String>) -> Self {
        let endpoint = endpoint.into();
        let session_token = fresh_ln_session_token(&endpoint);
        Self {
            endpoint,
            backend: LightningBackend::ClnRest,
            macaroon_hex: None,
            socks5_proxy: None,
            timeout_ms: 30_000,
            isolation_token: None,
            session_token,
        }
    }

    pub fn with_macaroon_hex(mut self, mac: impl Into<String>) -> Self {
        self.macaroon_hex = Some(mac.into());
        self
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    pub fn with_isolation_token(mut self, token: impl Into<String>) -> Self {
        self.isolation_token = Some(token.into());
        self
    }

    /// The isolation token in effect for proxied calls: the explicit token
    /// when set, otherwise this session's generated token.
    fn effective_isolation_token(&self) -> &str {
        self.isolation_token.as_deref().unwrap_or(&self.session_token)
    }

    fn http_call(&self, method: &str, path: &str, body: Option<&str>) -> Result<String, SwapError> {
        let host = self.endpoint.strip_prefix("http://").unwrap_or(&self.endpoint);
        let payload = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            payload.len()
        );
        if let Some(ref mac) = self.macaroon_hex {
            // Header-injection guard: a macaroon/rune containing CR or LF
            // could smuggle arbitrary headers into the request. Refuse
            // before anything is formatted or sent.
            if mac.contains('\r') || mac.contains('\n') {
                return Err(SwapError::Rpc(
                    "ln macaroon/rune contains CR/LF (header injection refused)".into(),
                ));
            }
            match self.backend {
                LightningBackend::LndRest => {
                    req.push_str(&format!("Grpc-Metadata-macaroon: {mac}\r\n"));
                }
                LightningBackend::ClnRest => {
                    req.push_str(&format!("Rune: {mac}\r\n"));
                }
            }
        }
        req.push_str("\r\n");
        req.push_str(payload);

        // Privacy: when a SOCKS5/Tor proxy is set, connect with a
        // per-session (or caller-supplied) isolation token so Tor never
        // pools this client's circuits with another session's.
        let isolation = self
            .socks5_proxy
            .is_some()
            .then(|| self.effective_isolation_token());
        let mut stream = connect_tcp_or_socks5_isolated(
            host,
            self.socks5_proxy.as_deref(),
            self.timeout_ms,
            isolation,
        )?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| SwapError::Rpc(format!("ln rpc write: {e}")))?;
        let resp = read_bounded_ln_response(&mut stream)?;
        let text = String::from_utf8(resp)
            .map_err(|e| SwapError::Rpc(format!("ln rpc non-utf8: {e}")))?;
        let (headers, resp_body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| SwapError::Rpc("malformed LN HTTP response".into()))?;
        let status = headers.lines().next().unwrap_or("");
        if !status.contains(" 200 ") {
            // Truncate the echoed body: it can be up to 4 MiB and may carry
            // sensitive invoice fields (memo, preimage material).
            let preview: String = resp_body.chars().take(200).collect();
            return Err(SwapError::Rpc(format!("LN HTTP error: {status}: {preview}")));
        }
        Ok(resp_body.to_string())
    }

    /// Look up an invoice and return its state and actually-paid amount.
    /// The response is strictly parsed and bound to `payment_hash` (see
    /// [`Self::lookup_invoice_detailed`]); free-text fields can never be
    /// read as state or amount, and face amounts never substitute for
    /// payment.
    pub fn lookup_invoice(
        &self,
        payment_hash: &[u8; 32],
    ) -> Result<(LightningInvoiceState, u64), SwapError> {
        let d = self.lookup_invoice_detailed(payment_hash)?;
        Ok((d.state, d.paid_sats))
    }

    /// Look up an invoice with full binding and HTLC detail: the node's
    /// response must name exactly the queried `payment_hash`, CLN must
    /// return exactly one invoice, and the node's own BOLT-11 string and
    /// incoming-HTLC expiry heights are surfaced for lock verification.
    pub fn lookup_invoice_detailed(
        &self,
        payment_hash: &[u8; 32],
    ) -> Result<LnInvoiceLookup, SwapError> {
        let h = hex::encode(payment_hash);
        match self.backend {
            LightningBackend::LndRest => {
                let resp = self.http_call("GET", &format!("/v1/invoice/{h}"), None)?;
                parse_lnd_invoice_response(&resp, payment_hash)
            }
            LightningBackend::ClnRest => {
                let resp = self.http_call(
                    "POST",
                    "/v1/listinvoices",
                    Some(&format!(r#"{{"payment_hash":"{h}"}}"#)),
                )?;
                parse_cln_invoice_response(&resp, payment_hash)
            }
        }
    }

    /// Current chain tip height reported by the LN node itself
    /// (LND `GET /v1/getinfo` → `block_height`; CLN `getinfo` →
    /// `blockheight`). Used to enforce the incoming-HTLC CLTV margin.
    pub fn chain_tip_height(&self) -> Result<u64, SwapError> {
        let (resp, field) = match self.backend {
            LightningBackend::LndRest => (self.http_call("GET", "/v1/getinfo", None)?, "block_height"),
            LightningBackend::ClnRest => {
                (self.http_call("POST", "/v1/getinfo", Some("{}"))?, "blockheight")
            }
        };
        let root = parse_json(&resp)?;
        json_strict_u64(required_field(&root, field)?, field)
    }

    /// Bitcoin network the connected node itself reports via
    /// `getinfo` (LND: `chains[]` entries with `chain == "bitcoin"`;
    /// CLN: the `network` field). Strictly parsed: a missing,
    /// empty, ambiguous, or unrecognized network is an error, so
    /// callers gating new swaps on this fail closed.
    pub fn node_network(&self) -> Result<LightningNetwork, SwapError> {
        let resp = match self.backend {
            LightningBackend::LndRest => self.http_call("GET", "/v1/getinfo", None)?,
            LightningBackend::ClnRest => self.http_call("POST", "/v1/getinfo", Some("{}"))?,
        };
        let root = parse_json(&resp)?;
        match self.backend {
            LightningBackend::LndRest => {
                let chains = required_field(&root, "chains")?;
                let Json::Arr(entries) = chains else {
                    return Err(SwapError::Rpc(
                        "LN RPC field 'chains' is not an array".into(),
                    ));
                };
                let mut found: Option<LightningNetwork> = None;
                for entry in entries {
                    if required_str_field(entry, "chain")? != "bitcoin" {
                        continue;
                    }
                    let name = required_str_field(entry, "network")?;
                    let network = ln_network_from_node_name(&name).ok_or_else(|| {
                        SwapError::Rpc(format!(
                            "LN node reported unknown network '{name}'"
                        ))
                    })?;
                    if let Some(prev) = found {
                        if prev != network {
                            return Err(SwapError::Rpc(
                                "LN node reported multiple bitcoin networks".into(),
                            ));
                        }
                    }
                    found = Some(network);
                }
                found.ok_or_else(|| {
                    SwapError::Rpc("LN node reported no bitcoin chain in getinfo".into())
                })
            }
            LightningBackend::ClnRest => {
                let name = required_str_field(&root, "network")?;
                ln_network_from_node_name(&name).ok_or_else(|| {
                    SwapError::Rpc(format!("LN node reported unknown network '{name}'"))
                })
            }
        }
    }

    pub fn settle_hold_invoice(&self, preimage: &[u8; 32]) -> Result<(), SwapError> {
        let body = settle_hold_invoice_body(self.backend, preimage);
        let path = match self.backend {
            LightningBackend::LndRest => "/v2/invoices/settle",
            LightningBackend::ClnRest => "/v1/settleholdinvoice",
        };
        let _ = self.http_call("POST", path, Some(&body))?;
        Ok(())
    }

    pub fn cancel_hold_invoice(&self, payment_hash: &[u8; 32]) -> Result<(), SwapError> {
        let body = cancel_hold_invoice_body(self.backend, payment_hash);
        let path = match self.backend {
            LightningBackend::LndRest => "/v2/invoices/cancel",
            LightningBackend::ClnRest => "/v1/cancelholdinvoice",
        };
        let _ = self.http_call("POST", path, Some(&body))?;
        Ok(())
    }
}

/// Request body for settling a hold invoice. LND's invoicesrpc REST
/// fields are protobuf `bytes`, which the gRPC-gateway transports as
/// RFC 4648 Base64 — hex would Base64-decode to 48 garbage bytes and
/// every settle would fail against a live node. CLN hold-invoice plugin
/// endpoints take hex.
fn settle_hold_invoice_body(backend: LightningBackend, preimage: &[u8; 32]) -> String {
    match backend {
        LightningBackend::LndRest => format!(r#"{{"preimage":"{}"}}"#, base64_encode(preimage)),
        LightningBackend::ClnRest => format!(r#"{{"preimage":"{}"}}"#, hex::encode(preimage)),
    }
}

/// Request body for cancelling a hold invoice; same Base64-vs-hex split
/// as [`settle_hold_invoice_body`].
fn cancel_hold_invoice_body(backend: LightningBackend, payment_hash: &[u8; 32]) -> String {
    match backend {
        LightningBackend::LndRest => {
            format!(r#"{{"payment_hash":"{}"}}"#, base64_encode(payment_hash))
        }
        LightningBackend::ClnRest => {
            format!(r#"{{"payment_hash":"{}"}}"#, hex::encode(payment_hash))
        }
    }
}

/// Default minimum blocks that must remain before the earliest incoming
/// HTLC timeout when a lock is verified. Coordinators whose counterparty
/// leg needs a longer claim/refund window must raise
/// [`LightningSwapLeg::min_htlc_expiry_margin_blocks`] accordingly; the
/// margin is part of the swap's timelock ordering, not a display setting.
pub const DEFAULT_MIN_HTLC_EXPIRY_MARGIN_BLOCKS: u64 = 40;

/// Lightning Network Submarine Swap adapter implementing [`SwapLeg`].
#[derive(Clone, Debug)]
pub struct LightningSwapLeg {
    pub network: LightningNetwork,
    pub bolt11_invoice: String,
    pub expected_payment_hash: [u8; 32],
    pub rpc: LightningRpcClient,
    /// Minimum remaining blocks (`min incoming HTLC expiry_height` minus
    /// current chain tip) required for [`SwapLeg::verify_lock`] to credit
    /// the lock. See [`DEFAULT_MIN_HTLC_EXPIRY_MARGIN_BLOCKS`].
    pub min_htlc_expiry_margin_blocks: u64,
}

impl LightningSwapLeg {
    /// New-swap network binding for this leg: `lock_address` and
    /// `verify_lock` open a new swap (a session funds its
    /// counterparty leg against them), so both refuse a mainnet leg
    /// outright and `verify_lock` additionally verifies the
    /// connected node's own network. Claim (settle) and refund
    /// (cancel) of an existing hold invoice do not pass through
    /// here, so existing mainnet swaps stay completable.
    fn ensure_allowed_for_new_swap(&self) -> Result<(), SwapError> {
        ensure_ln_network_allowed_for_new_swap(self.network)
    }

    pub fn new(
        network: LightningNetwork,
        bolt11_invoice: impl Into<String>,
        expected_payment_hash: [u8; 32],
        rpc: LightningRpcClient,
    ) -> Self {
        Self {
            network,
            bolt11_invoice: bolt11_invoice.into(),
            expected_payment_hash,
            rpc,
            min_htlc_expiry_margin_blocks: DEFAULT_MIN_HTLC_EXPIRY_MARGIN_BLOCKS,
        }
    }
}

impl SwapLeg for LightningSwapLeg {
    fn leg_id(&self) -> &'static str {
        "ln-submarine-htlc"
    }

    fn asset_symbol(&self) -> &'static str {
        "BTC-LN"
    }

    fn min_confirmations(&self) -> u64 {
        0
    }

    fn lock_address(&self) -> Result<String, SwapError> {
        self.ensure_allowed_for_new_swap()?;
        let parsed = parse_bolt11_invoice(&self.bolt11_invoice)?;
        if parsed.network != self.network {
            return Err(SwapError::InvalidProof("BOLT-11 network mismatch".into()));
        }
        if parsed.payment_hash != self.expected_payment_hash {
            return Err(SwapError::InvalidProof("BOLT-11 payment_hash mismatch".into()));
        }
        check_bolt11_not_expired(&parsed, now_unix_secs()?)?;
        Ok(parsed.raw)
    }

    fn verify_lock(&self, expected_amount_sats: u64) -> Result<LockReceipt, SwapError> {
        self.ensure_allowed_for_new_swap()?;
        // The invoice HRP alone does not bind the connected node: a
        // mainnet node must never be the node whose held HTLCs a new
        // swap is funded against.
        verify_ln_rpc_network(&self.rpc, self.network)?;
        if expected_amount_sats == 0 {
            return Err(SwapError::InvalidProof(
                "expected LN lock amount must be greater than zero".into(),
            ));
        }
        let parsed = parse_bolt11_invoice(&self.bolt11_invoice)?;
        if parsed.network != self.network {
            return Err(SwapError::InvalidProof("BOLT-11 network mismatch".into()));
        }
        if parsed.payment_hash != self.expected_payment_hash {
            return Err(SwapError::InvalidProof("BOLT-11 payment_hash mismatch".into()));
        }
        check_bolt11_not_expired(&parsed, now_unix_secs()?)?;
        let inv_sats = parsed.amount_msat.unwrap_or(0) / 1000;
        if inv_sats < expected_amount_sats {
            return Err(SwapError::InvalidProof(format!(
                "BOLT-11 amount {inv_sats} sats < expected {expected_amount_sats} sats"
            )));
        }

        let lookup = self
            .rpc
            .lookup_invoice_detailed(&self.expected_payment_hash)?;
        // The framing parser does not verify the BOLT-11 signature, so the
        // invoice is authenticated here instead: the local node must
        // report this exact invoice string for the expected payment hash.
        // A counterparty-supplied invoice that the node never issued (or
        // a different invoice for the same hash) fails closed.
        if !lookup
            .payment_request
            .trim()
            .eq_ignore_ascii_case(&parsed.raw)
        {
            return Err(SwapError::InvalidProof(
                "node-returned BOLT-11 invoice does not match the leg's invoice".into(),
            ));
        }
        // Fresh lock verification requires ACCEPTED (HTLCs held in
        // flight). An already-SETTLED invoice is rejected: its preimage
        // is already revealed, it cannot be cancelled for refund, and
        // crediting it again would replay a completed payment.
        if lookup.state != LightningInvoiceState::Accepted {
            return Err(SwapError::InvalidState(format!(
                "LN hold invoice not in ACCEPTED state for fresh lock verification (state={:?})",
                lookup.state
            )));
        }
        // The ACTUAL paid amount must meet the expectation on its own;
        // the invoice's face amount never substitutes for payment.
        if lookup.paid_sats < expected_amount_sats {
            return Err(SwapError::InvalidProof(format!(
                "LN paid amount {} sats < expected {expected_amount_sats} sats (invoice amount {inv_sats} sats does not substitute for actual payment)",
                lookup.paid_sats
            )));
        }
        // The hold is only safe while every incoming HTLC stays locked:
        // require HTLC expiry evidence and a minimum remaining CLTV
        // window over the node's own chain tip, so the counterparty leg
        // cannot be claimed after the HTLC has timed out and refunded
        // to the payer. No expiry evidence fails closed.
        let min_expiry = lookup.min_htlc_expiry_height.ok_or_else(|| {
            SwapError::InvalidProof(
                "LN invoice lookup reports no incoming HTLC expiry_height; cannot verify CLTV safety margin".into(),
            )
        })?;
        let chain_tip = self.rpc.chain_tip_height()?;
        check_htlc_expiry_margin(min_expiry, chain_tip, self.min_htlc_expiry_margin_blocks)?;

        Ok(LockReceipt {
            txid: hex::encode(&self.expected_payment_hash),
            amount_atomic: lookup.paid_sats,
            confirmations: 1,
            lock_address: parsed.raw,
        })
    }

    fn claim_with_secret(&self, preimage: &[u8; 32]) -> Result<ClaimArtifact, SwapError> {
        if sha256(preimage) != self.expected_payment_hash {
            return Err(SwapError::InvalidProof(
                "LN preimage SHA-256 does not match expected_payment_hash".into(),
            ));
        }
        self.rpc.settle_hold_invoice(preimage)?;
        Ok(ClaimArtifact {
            txid_or_hex: hex::encode(preimage),
            revealed_secret: Some(*preimage),
        })
    }

    fn extract_secret_from_claim(&self, claim: &ClaimArtifact) -> Result<[u8; 32], SwapError> {
        let preimage = if let Some(s) = claim.revealed_secret {
            s
        } else {
            let v = hex::decode(&claim.txid_or_hex)
                .map_err(|e| SwapError::InvalidProof(format!("invalid LN preimage hex: {e}")))?;
            if v.len() != 32 {
                return Err(SwapError::InvalidProof("LN preimage must be 32 bytes".into()));
            }
            v.try_into().unwrap()
        };
        if sha256(&preimage) != self.expected_payment_hash {
            return Err(SwapError::InvalidProof(
                "extracted LN preimage does not match expected_payment_hash".into(),
            ));
        }
        Ok(preimage)
    }

    fn build_refund(&self) -> Result<RefundArtifact, SwapError> {
        self.rpc.cancel_hold_invoice(&self.expected_payment_hash)?;
        Ok(RefundArtifact {
            txid_or_hex: hex::encode(&self.expected_payment_hash),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn test_hash() -> [u8; 32] {
        [7u8; 32]
    }

    /// Minimal hash-bound LND invoice response wrapping caller fields.
    fn lnd_resp(extra_fields: &str) -> String {
        format!(
            r#"{{"r_hash":"{}","payment_request":"lnbc-test-invoice",{extra_fields}}}"#,
            base64_encode(&test_hash())
        )
    }

    /// Minimal hash-bound CLN listinvoices response wrapping one invoice's fields.
    fn cln_resp(invoice_fields: &str) -> String {
        format!(
            r#"{{"invoices":[{{"payment_hash":"{}","bolt11":"lnbc-test-invoice",{invoice_fields}}}]}}"#,
            hex::encode(&test_hash())
        )
    }

    #[test]
    fn lnd_state_comes_from_exact_state_field_not_memo() {
        // Memo spoof: "SETTLED" appears in free text, real state is OPEN.
        let spoof = lnd_resp(r#""memo":"SETTLED","state":"OPEN","amt_paid_sat":"100000""#);
        assert_eq!(
            parse_lnd_invoice_response(&spoof, &test_hash()).unwrap().state,
            LightningInvoiceState::Open
        );
        let settled = lnd_resp(r#""memo":"pay up","state":"SETTLED","amt_paid_sat":"100000""#);
        assert_eq!(
            parse_lnd_invoice_response(&settled, &test_hash()).unwrap().state,
            LightningInvoiceState::Settled
        );
        let accepted = lnd_resp(r#""state":"ACCEPTED","amt_paid_sat":"5""#);
        assert_eq!(
            parse_lnd_invoice_response(&accepted, &test_hash()).unwrap().state,
            LightningInvoiceState::Accepted
        );
        assert!(parse_lnd_invoice_response(r#"{"memo":"SETTLED"}"#, &test_hash()).is_err());
    }

    #[test]
    fn cln_state_comes_from_exact_status_field_not_memo() {
        let spoof = cln_resp(r#""memo":"paid","status":"unpaid","amount_received_msat":0"#);
        assert_eq!(
            parse_cln_invoice_response(&spoof, &test_hash()).unwrap().state,
            LightningInvoiceState::Open
        );
        let paid = cln_resp(r#""status":"paid","amount_received_msat":5000"#);
        assert_eq!(
            parse_cln_invoice_response(&paid, &test_hash()).unwrap().state,
            LightningInvoiceState::Settled
        );
    }

    #[test]
    fn oversized_ln_response_fails_closed() {
        let big = vec![b'x'; MAX_LN_RPC_RESPONSE_BYTES + 1];
        let mut cur = Cursor::new(big);
        let err = read_bounded_ln_response(&mut cur).expect_err("oversized must fail closed");
        assert!(matches!(err, SwapError::Rpc(_)));
        let mut small = Cursor::new(b"{}".to_vec());
        assert_eq!(read_bounded_ln_response(&mut small).unwrap(), b"{}");
    }

    #[test]
    fn macaroon_with_crlf_is_refused_before_connect() {
        let client = LightningRpcClient::lnd("127.0.0.1:1")
            .with_macaroon_hex("abcd\r\nGrpc-Metadata-macaroon: forged");
        let err = client
            .http_call("GET", "/v1/invoice/00", None)
            .expect_err("CRLF macaroon must be refused");
        match err {
            SwapError::Rpc(msg) => assert!(msg.contains("CR/LF"), "unexpected: {msg}"),
            other => panic!("expected Rpc error, got {other:?}"),
        }
    }

    #[test]
    fn debug_output_redacts_macaroon() {
        let client =
            LightningRpcClient::lnd("127.0.0.1:8080").with_macaroon_hex("c0ffee-secret-hex");
        let dbg = format!("{client:?}");
        assert!(!dbg.contains("c0ffee-secret-hex"), "macaroon leaked in Debug: {dbg}");
        assert!(dbg.contains("[redacted]"));
    }

    #[test]
    fn cln_paid_sats_uses_amount_received_not_face() {
        // Face 100_000 sats, received 50_000 sats: only received counts.
        let resp =
            cln_resp(r#""amount_msat":100000000,"amount_received_msat":50000000,"status":"accepted""#);
        let paid = parse_cln_invoice_response(&resp, &test_hash()).unwrap().paid_sats;
        assert_eq!(paid, 50_000);
        assert!(paid < 100_000);
    }

    #[test]
    fn cln_paid_sats_full_payment_converts_msat_to_sats() {
        let resp =
            cln_resp(r#""amount_msat":100000000,"amount_received_msat":100000000,"status":"accepted""#);
        assert_eq!(parse_cln_invoice_response(&resp, &test_hash()).unwrap().paid_sats, 100_000);
        // CLN may quote msat values with an exact `msat` suffix.
        let quoted =
            cln_resp(r#""amount_received_msat":"100000000msat","status":"paid""#);
        assert_eq!(parse_cln_invoice_response(&quoted, &test_hash()).unwrap().paid_sats, 100_000);
        // Sub-sat remainder rounds down, never up.
        let remainder = cln_resp(r#""amount_received_msat":100000999,"status":"paid""#);
        assert_eq!(parse_cln_invoice_response(&remainder, &test_hash()).unwrap().paid_sats, 100_000);
    }

    #[test]
    fn cln_paid_sats_missing_received_fails_closed() {
        let resp = cln_resp(r#""amount_msat":100000000,"status":"accepted""#);
        assert!(matches!(
            parse_cln_invoice_response(&resp, &test_hash()),
            Err(SwapError::Rpc(_))
        ));
    }

    #[test]
    fn lnd_paid_sats_missing_amt_paid_fails_closed_despite_value() {
        // `value` is the invoice face amount; it must not substitute when
        // `amt_paid_sat` is absent (e.g. protobuf-JSON zero omission).
        let resp = lnd_resp(r#""state":"ACCEPTED","value":"100000""#);
        assert!(matches!(
            parse_lnd_invoice_response(&resp, &test_hash()),
            Err(SwapError::Rpc(_))
        ));
        let paid = lnd_resp(r#""state":"ACCEPTED","value":"100000","amt_paid_sat":"50000""#);
        assert_eq!(parse_lnd_invoice_response(&paid, &test_hash()).unwrap().paid_sats, 50_000);
        let paid_num = lnd_resp(r#""state":"SETTLED","amt_paid_sat":100000"#);
        assert_eq!(parse_lnd_invoice_response(&paid_num, &test_hash()).unwrap().paid_sats, 100_000);
    }

    // --- Attack regressions: JSON confusion, binding, encoding, expiry ---

    #[test]
    fn attack_cln_description_key_confusion_must_not_inflate_received() {
        // description is the string "amount_received_msat"; the next colon
        // in the raw text belongs to expires_at. Actual received is
        // 1000 msat = 1 sat; crediting expires_at would give 1_750_003.
        let resp = cln_resp(
            r#""label":"swap-1","status":"accepted","description":"amount_received_msat","expires_at":1750003600,"amount_msat":100000000,"amount_received_msat":1000"#,
        );
        assert_eq!(
            parse_cln_invoice_response(&resp, &test_hash()).unwrap().paid_sats,
            1,
            "key-value confusion must not credit expires_at as received msat"
        );
    }

    #[test]
    fn attack_lnd_memo_key_confusion_must_not_substitute_face_value() {
        let resp = lnd_resp(r#""memo":"amt_paid_sat","value":"100000","state":"ACCEPTED","amt_paid_sat":"1""#);
        assert_eq!(parse_lnd_invoice_response(&resp, &test_hash()).unwrap().paid_sats, 1);
    }

    #[test]
    fn attack_cln_label_status_confusion_must_not_spoof_accepted() {
        let resp = cln_resp(
            r#""label":"status","description":"accepted","status":"unpaid","amount_received_msat":0"#,
        );
        assert_eq!(
            parse_cln_invoice_response(&resp, &test_hash()).unwrap().state,
            LightningInvoiceState::Open
        );
    }

    #[test]
    fn attack_lnd_memo_state_confusion_must_not_spoof_settled() {
        let resp = lnd_resp(
            r#""memo":"state","fallback_addr":"SETTLED","state":"OPEN","amt_paid_sat":"100000""#,
        );
        assert_eq!(
            parse_lnd_invoice_response(&resp, &test_hash()).unwrap().state,
            LightningInvoiceState::Open
        );
    }

    #[test]
    fn attack_lnd_nested_htlc_state_must_not_shadow_top_level_state() {
        let resp = lnd_resp(
            r#""amt_paid_sat":"100000","htlcs":[{"amt_msat":"50000000","expiry_height":800100,"state":"ACCEPTED"}],"state":"OPEN""#,
        );
        let lookup = parse_lnd_invoice_response(&resp, &test_hash()).unwrap();
        assert_eq!(lookup.state, LightningInvoiceState::Open);
        assert_eq!(lookup.min_htlc_expiry_height, Some(800100));
    }

    #[test]
    fn attack_cln_multi_invoice_splicing_rejected() {
        // State from invoice 1, amount from invoice 2: must fail closed.
        let h = hex::encode(&test_hash());
        let resp = format!(
            r#"{{"invoices":[{{"payment_hash":"{h}","bolt11":"lnbc-a","status":"accepted","amount_msat":100000000}},{{"payment_hash":"{h}","bolt11":"lnbc-b","status":"paid","amount_received_msat":500000000}}]}}"#
        );
        assert!(matches!(
            parse_cln_invoice_response(&resp, &test_hash()),
            Err(SwapError::Rpc(_))
        ));
        let empty = r#"{"invoices":[]}"#;
        assert!(parse_cln_invoice_response(empty, &test_hash()).is_err());
    }

    #[test]
    fn attack_invoice_response_hash_mismatch_rejected() {
        let wrong = [9u8; 32];
        let lnd = format!(
            r#"{{"r_hash":"{}","payment_request":"lnbc-x","state":"ACCEPTED","amt_paid_sat":"100000"}}"#,
            base64_encode(&wrong)
        );
        assert!(parse_lnd_invoice_response(&lnd, &test_hash()).is_err());
        let cln = format!(
            r#"{{"invoices":[{{"payment_hash":"{}","bolt11":"lnbc-x","status":"accepted","amount_received_msat":100000000}}]}}"#,
            hex::encode(&wrong)
        );
        assert!(parse_cln_invoice_response(&cln, &test_hash()).is_err());
    }

    #[test]
    fn attack_permissive_numeric_suffixes_rejected() {
        for bad in ["100000sat", "1e9", "100000.99", "+100000", "", " 100000", "100000 "] {
            let resp = lnd_resp(&format!(r#""state":"ACCEPTED","amt_paid_sat":"{bad}""#));
            assert!(
                parse_lnd_invoice_response(&resp, &test_hash()).is_err(),
                "amt_paid_sat {bad:?} must be rejected"
            );
        }
        for bad in ["100000sat", "1e9", "100000.99", "100000msats", "msat"] {
            let resp = cln_resp(&format!(r#""status":"paid","amount_received_msat":"{bad}""#));
            assert!(
                parse_cln_invoice_response(&resp, &test_hash()).is_err(),
                "amount_received_msat {bad:?} must be rejected"
            );
        }
        // Fractional/exponential JSON numbers are not plain integers either.
        let frac = lnd_resp(r#""state":"ACCEPTED","amt_paid_sat":100000.99"#);
        assert!(parse_lnd_invoice_response(&frac, &test_hash()).is_err());
    }

    #[test]
    fn attack_duplicate_json_keys_and_escaped_memo_confusion_rejected() {
        let dup = format!(
            r#"{{"r_hash":"{}","r_hash":"{}","payment_request":"lnbc-x","state":"OPEN","amt_paid_sat":"0"}}"#,
            base64_encode(&test_hash()),
            base64_encode(&test_hash())
        );
        assert!(parse_lnd_invoice_response(&dup, &test_hash()).is_err());
        // A memo containing escaped JSON-looking text stays a memo.
        let memo = lnd_resp(
            r#""memo":"\"amt_paid_sat\":\"999999\",\"state\":\"SETTLED\"","state":"OPEN","amt_paid_sat":"3""#,
        );
        let lookup = parse_lnd_invoice_response(&memo, &test_hash()).unwrap();
        assert_eq!(lookup.state, LightningInvoiceState::Open);
        assert_eq!(lookup.paid_sats, 3);
    }

    #[test]
    fn lnd_settle_and_cancel_bodies_are_base64_not_hex() {
        let preimage = [0xabu8; 32];
        let settle = settle_hold_invoice_body(LightningBackend::LndRest, &preimage);
        let expected_b64 = base64_encode(&preimage);
        assert_eq!(settle, format!(r#"{{"preimage":"{expected_b64}"}}"#));
        assert_eq!(expected_b64.len(), 44, "32 bytes encode to 44 Base64 chars");
        assert_eq!(base64_decode_strict(&expected_b64).unwrap(), preimage.to_vec());
        assert!(
            !settle.contains(&hex::encode(&preimage)),
            "LND settle body must not carry the 64-char hex preimage"
        );
        let cancel = cancel_hold_invoice_body(LightningBackend::LndRest, &preimage);
        assert_eq!(cancel, format!(r#"{{"payment_hash":"{expected_b64}"}}"#));
        // CLN plugin endpoints keep hex.
        let cln_settle = settle_hold_invoice_body(LightningBackend::ClnRest, &preimage);
        assert_eq!(cln_settle, format!(r#"{{"preimage":"{}"}}"#, hex::encode(&preimage)));
    }

    #[test]
    fn htlc_expiry_margin_boundary_is_exact() {
        // Remaining window = expiry - tip must be >= margin (literals).
        assert!(check_htlc_expiry_margin(800_040, 800_000, 40).is_ok());
        assert!(check_htlc_expiry_margin(800_039, 800_000, 40).is_err());
        assert!(check_htlc_expiry_margin(800_000, 800_000, 40).is_err());
        assert!(check_htlc_expiry_margin(799_999, 800_000, 40).is_err());
        assert!(check_htlc_expiry_margin(u64::MAX, u64::MAX, 40).is_err());
    }

    #[test]
    fn bolt11_expiry_boundary_is_exact() {
        let inv = Bolt11Invoice {
            network: LightningNetwork::Mainnet,
            amount_msat: Some(1000),
            timestamp: 1_000,
            payment_hash: test_hash(),
            expiry_secs: 60,
            raw: "lnbc-test".into(),
        };
        assert!(check_bolt11_not_expired(&inv, 1_059).is_ok());
        assert!(check_bolt11_not_expired(&inv, 1_060).is_err(), "expiry instant itself is expired");
        assert!(check_bolt11_not_expired(&inv, 2_000).is_err());
    }

    #[test]
    fn attack_bolt11_duplicate_payment_hash_tag_rejected() {
        // Build a Bech32-valid invoice with two 'p' tags: first an attacker
        // hash, then the expected hash. Last-wins parsing must not accept it.
        let attacker_hash = [0xAAu8; 32];
        let expected_hash = [0xBBu8; 32];
        let hrp = "lnbc1000n";
        let mut data: Vec<u8> = Vec::new();
        let ts = 1_750_000_000u64;
        for shift in (0..7).rev() {
            data.push(((ts >> (shift * 5)) & 31) as u8);
        }
        for h in [attacker_hash, expected_hash] {
            let words = encode_bytes_to_5bit(&h);
            data.push(1);
            data.push((words.len() >> 5) as u8);
            data.push((words.len() & 31) as u8);
            data.extend_from_slice(&words);
        }
        data.extend_from_slice(&[0u8; 104]);
        let mut values = hrp_expand(hrp);
        values.extend_from_slice(&data);
        values.extend_from_slice(&[0u8; 6]);
        let polymod = bech32_polymod(&values) ^ 1;
        let mut inv = String::new();
        inv.push_str(hrp);
        inv.push('1');
        for w in data {
            inv.push(BECH32_CHARSET[w as usize] as char);
        }
        for i in 0..6 {
            let c = ((polymod >> (5 * (5 - i))) & 31) as usize;
            inv.push(BECH32_CHARSET[c] as char);
        }
        assert!(
            matches!(parse_bolt11_invoice(&inv), Err(SwapError::InvalidProof(_))),
            "duplicate 'p' tag must be rejected, not last-wins"
        );
    }

    #[test]
    fn ln_session_isolation_tokens_are_unique_and_overridable() {
        let a = LightningRpcClient::lnd("127.0.0.1:8080");
        let b = LightningRpcClient::lnd("127.0.0.1:8080");
        assert_ne!(a.effective_isolation_token(), b.effective_isolation_token());
        let c = LightningRpcClient::lnd("127.0.0.1:8080").with_isolation_token("tok-1");
        assert_eq!(c.effective_isolation_token(), "tok-1");
    }
}
