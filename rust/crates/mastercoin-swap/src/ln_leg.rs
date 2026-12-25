//! Zero-dependency Lightning Network Submarine Swap adapter (`LightningSwapLeg`)
//! implementing [`SwapLeg`] (Issue #779 PR 3).
//!
//! Includes:
//! - Strict std-only BOLT-11 invoice parser & Bech32 checksum verifier
//!   (network, exact `amount_msat`, 32-byte `payment_hash`, expiry).
//! - HTTP/1.1 (+ optional SOCKS5/Tor) `LightningRpcClient` supporting both
//!   LND REST (with `Grpc-Metadata-macaroon`) and Core Lightning (CLN) endpoints.
//! - `LightningSwapLeg`: hold-invoice lock verification (`ACCEPTED`/`SETTLED`),
//!   preimage claim (`SHA256(preimage) == payment_hash`), secret extraction, and
//!   hold-invoice cancellation refund.

use std::io::{Read, Write};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::btc_rpc::connect_tcp_or_socks5_isolated;
use crate::swap_leg::{ClaimArtifact, LockReceipt, RefundArtifact, SwapError, SwapLeg};

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LightningNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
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
        format!("{}{}n", network.hrp_prefix(), amount_sats * 10)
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

/// Strictly parse and Bech32-verify a BOLT-11 Lightning invoice.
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
    while pos + 3 <= payload.len() {
        let tag = payload[pos];
        let len = ((payload[pos + 1] as usize) << 5) | (payload[pos + 2] as usize);
        pos += 3;
        if pos + len > payload.len() {
            return Err(SwapError::InvalidProof("BOLT-11 tagged field truncated".into()));
        }
        let field = &payload[pos..pos + len];
        pos += len;
        match tag {
            1 => {
                // 'p': 256-bit SHA-256 payment hash (52 x 5-bit words)
                if field.len() != 52 {
                    return Err(SwapError::InvalidProof("invalid BOLT-11 'p' field length".into()));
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
                // 'x': expiry in seconds
                let mut exp = 0u64;
                for &w in field {
                    exp = (exp << 5) | (w as u64);
                }
                expiry_secs = exp;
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
    let n: u128 = digits
        .parse()
        .map_err(|_| SwapError::InvalidProof(format!("invalid BOLT-11 amount '{s}'")))?;
    let msat = n
        .checked_mul(mult_msat)
        .ok_or_else(|| SwapError::InvalidProof("BOLT-11 amount overflow".into()))?
        / div;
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

/// Extract the string value of an exact top-level JSON string field
/// (`"key":"value"`), ignoring the same words anywhere else in the payload
/// (e.g. inside a memo). Returns `None` when the field is absent or not a
/// JSON string.
fn extract_json_str_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

/// Parse the invoice state from the exact LND `state` field ONLY. Free-text
/// fields (memo, etc.) are never consulted, so a memo containing "SETTLED"
/// cannot spoof a settled invoice.
fn parse_lnd_invoice_state(resp: &str) -> Result<LightningInvoiceState, SwapError> {
    match extract_json_str_field(resp, "state").as_deref() {
        Some("OPEN") => Ok(LightningInvoiceState::Open),
        Some("ACCEPTED") => Ok(LightningInvoiceState::Accepted),
        Some("SETTLED") => Ok(LightningInvoiceState::Settled),
        Some("CANCELED") => Ok(LightningInvoiceState::Canceled),
        Some(other) => Err(SwapError::Rpc(format!("unknown LND invoice state '{other}'"))),
        None => Err(SwapError::Rpc(format!(
            "missing LND invoice state field in response: {resp}"
        ))),
    }
}

/// Extract a single exact JSON u64 field (`"key":123`, `"key":"123"`, or a
/// CLN quoted millisatoshi string `"key":"123msat"`). Digits stop at the
/// first non-digit, so an `msat` suffix is dropped. Returns `None` when the
/// field is absent or carries no leading digits.
fn extract_u64_field(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start().trim_start_matches('"');
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

/// Amount actually paid on an LND invoice, in sats. Only `amt_paid_sat`
/// counts; the face field `value` must never substitute for payment (it is
/// present even on unpaid invoices, and `amt_paid_sat` may be omitted by
/// protobuf-JSON zero-omission). Absent `amt_paid_sat` fails closed.
fn parse_lnd_paid_sats(resp: &str) -> Result<u64, SwapError> {
    extract_u64_field(resp, "amt_paid_sat").ok_or_else(|| {
        SwapError::Rpc(format!(
            "missing LND amt_paid_sat field in response (face amount does not substitute for payment): {resp}"
        ))
    })
}

/// Amount actually received on a CLN invoice, in sats. Only
/// `amount_received_msat` counts; `amount_msat` is the invoice face amount
/// in millisatoshis and must never substitute for the received amount.
/// Millisatoshis are converted with a checked divide by 1000, rounding
/// down: a sub-sat remainder (<1000 msat) is not credited. Absent
/// `amount_received_msat` fails closed.
fn parse_cln_paid_sats(resp: &str) -> Result<u64, SwapError> {
    let received_msat = extract_u64_field(resp, "amount_received_msat").ok_or_else(|| {
        SwapError::Rpc(format!(
            "missing CLN amount_received_msat field in response (face amount does not substitute for payment): {resp}"
        ))
    })?;
    received_msat
        .checked_div(1000)
        .ok_or_else(|| SwapError::Rpc("CLN amount_received_msat conversion failed".into()))
}

/// Parse the invoice state from the exact CLN `status` field ONLY.
fn parse_cln_invoice_state(resp: &str) -> Result<LightningInvoiceState, SwapError> {
    match extract_json_str_field(resp, "status").as_deref() {
        Some("paid") => Ok(LightningInvoiceState::Settled),
        Some("accepted") => Ok(LightningInvoiceState::Accepted),
        Some("expired") => Ok(LightningInvoiceState::Canceled),
        Some("unpaid") => Ok(LightningInvoiceState::Open),
        Some(other) => Err(SwapError::Rpc(format!("unknown CLN invoice status '{other}'"))),
        None => Err(SwapError::Rpc(format!(
            "missing CLN invoice status field in response: {resp}"
        ))),
    }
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
            return Err(SwapError::Rpc(format!("LN HTTP error: {status}: {resp_body}")));
        }
        Ok(resp_body.to_string())
    }

    pub fn lookup_invoice(
        &self,
        payment_hash: &[u8; 32],
    ) -> Result<(LightningInvoiceState, u64), SwapError> {
        let h = hex::encode(payment_hash);
        let resp = match self.backend {
            LightningBackend::LndRest => self.http_call("GET", &format!("/v1/invoice/{h}"), None)?,
            LightningBackend::ClnRest => {
                self.http_call("POST", "/v1/listinvoices", Some(&format!(r#"{{"payment_hash":"{h}"}}"#)))?
            }
        };
        // State comes ONLY from the exact `state` (LND) / `status` (CLN)
        // JSON field — never from substring matches over the whole body,
        // which a memo or other free-text field could spoof.
        let state = match self.backend {
            LightningBackend::LndRest => parse_lnd_invoice_state(&resp)?,
            LightningBackend::ClnRest => parse_cln_invoice_state(&resp)?,
        };
        // Paid amount is per-backend and received-only: LND `amt_paid_sat`,
        // CLN `amount_received_msat`/1000. Face fields (`value`,
        // `amount_msat`) never substitute; a missing paid field fails closed.
        let paid_sats = match self.backend {
            LightningBackend::LndRest => parse_lnd_paid_sats(&resp)?,
            LightningBackend::ClnRest => parse_cln_paid_sats(&resp)?,
        };
        Ok((state, paid_sats))
    }

    pub fn settle_hold_invoice(&self, preimage: &[u8; 32]) -> Result<(), SwapError> {
        let body = format!(r#"{{"preimage":"{}"}}"#, hex::encode(preimage));
        let path = match self.backend {
            LightningBackend::LndRest => "/v2/invoices/settle",
            LightningBackend::ClnRest => "/v1/settleholdinvoice",
        };
        let _ = self.http_call("POST", path, Some(&body))?;
        Ok(())
    }

    pub fn cancel_hold_invoice(&self, payment_hash: &[u8; 32]) -> Result<(), SwapError> {
        let body = format!(r#"{{"payment_hash":"{}"}}"#, hex::encode(payment_hash));
        let path = match self.backend {
            LightningBackend::LndRest => "/v2/invoices/cancel",
            LightningBackend::ClnRest => "/v1/cancelholdinvoice",
        };
        let _ = self.http_call("POST", path, Some(&body))?;
        Ok(())
    }
}

/// Lightning Network Submarine Swap adapter implementing [`SwapLeg`].
#[derive(Clone, Debug)]
pub struct LightningSwapLeg {
    pub network: LightningNetwork,
    pub bolt11_invoice: String,
    pub expected_payment_hash: [u8; 32],
    pub rpc: LightningRpcClient,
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
        let parsed = parse_bolt11_invoice(&self.bolt11_invoice)?;
        if parsed.network != self.network {
            return Err(SwapError::InvalidProof("BOLT-11 network mismatch".into()));
        }
        if parsed.payment_hash != self.expected_payment_hash {
            return Err(SwapError::InvalidProof("BOLT-11 payment_hash mismatch".into()));
        }
        Ok(parsed.raw)
    }

    fn verify_lock(&self, expected_amount_sats: u64) -> Result<LockReceipt, SwapError> {
        let parsed = parse_bolt11_invoice(&self.bolt11_invoice)?;
        if parsed.network != self.network {
            return Err(SwapError::InvalidProof("BOLT-11 network mismatch".into()));
        }
        if parsed.payment_hash != self.expected_payment_hash {
            return Err(SwapError::InvalidProof("BOLT-11 payment_hash mismatch".into()));
        }
        let inv_sats = parsed.amount_msat.unwrap_or(0) / 1000;
        if inv_sats < expected_amount_sats {
            return Err(SwapError::InvalidProof(format!(
                "BOLT-11 amount {inv_sats} sats < expected {expected_amount_sats} sats"
            )));
        }

        let (state, paid_sats) = self.rpc.lookup_invoice(&self.expected_payment_hash)?;
        if !matches!(state, LightningInvoiceState::Accepted | LightningInvoiceState::Settled) {
            return Err(SwapError::InvalidState(format!(
                "LN hold invoice not yet accepted/locked (state={state:?})"
            )));
        }
        // B-1: the ACTUAL paid amount must meet the expectation on its
        // own. The invoice's face amount must never substitute for payment
        // (the previous `paid_sats.max(inv_sats)` let an underpaid invoice
        // verify as fully locked).
        if paid_sats < expected_amount_sats {
            return Err(SwapError::InvalidProof(format!(
                "LN paid amount {paid_sats} sats < expected {expected_amount_sats} sats (invoice amount {inv_sats} sats does not substitute for actual payment)"
            )));
        }

        Ok(LockReceipt {
            txid: hex::encode(&self.expected_payment_hash),
            amount_atomic: paid_sats,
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

    #[test]
    fn lnd_state_comes_from_exact_state_field_not_memo() {
        // Memo spoof: "SETTLED" appears in free text, real state is OPEN.
        let spoof = r#"{"memo":"SETTLED","state":"OPEN","amt_paid_sat":"100000"}"#;
        assert_eq!(parse_lnd_invoice_state(spoof).unwrap(), LightningInvoiceState::Open);
        let settled = r#"{"memo":"pay up","state":"SETTLED","amt_paid_sat":"100000"}"#;
        assert_eq!(parse_lnd_invoice_state(settled).unwrap(), LightningInvoiceState::Settled);
        let accepted = r#"{"state":"ACCEPTED"}"#;
        assert_eq!(parse_lnd_invoice_state(accepted).unwrap(), LightningInvoiceState::Accepted);
        assert!(parse_lnd_invoice_state(r#"{"memo":"SETTLED"}"#).is_err());
    }

    #[test]
    fn cln_state_comes_from_exact_status_field_not_memo() {
        let spoof = r#"{"invoices":[{"memo":"paid","status":"unpaid"}]}"#;
        assert_eq!(parse_cln_invoice_state(spoof).unwrap(), LightningInvoiceState::Open);
        let paid = r#"{"invoices":[{"status":"paid"}]}"#;
        assert_eq!(parse_cln_invoice_state(paid).unwrap(), LightningInvoiceState::Settled);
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
        // QA probe: face 100_000 sats, received 50_000 sats. Old code read
        // `amount_msat` as sats (100_000_000) and passed any expectation.
        let resp = r#"{"invoices":[{"amount_msat":100000000,"amount_received_msat":50000000,"status":"accepted"}]}"#;
        assert_eq!(parse_cln_paid_sats(resp).unwrap(), 50_000);
        assert!(parse_cln_paid_sats(resp).unwrap() < 100_000);
    }

    #[test]
    fn cln_paid_sats_full_payment_converts_msat_to_sats() {
        let resp = r#"{"invoices":[{"amount_msat":100000000,"amount_received_msat":100000000,"status":"accepted"}]}"#;
        assert_eq!(parse_cln_paid_sats(resp).unwrap(), 100_000);
        // CLN may quote msat values with an `msat` suffix.
        let quoted = r#"{"invoices":[{"amount_msat":"100000000msat","amount_received_msat":"100000000msat","status":"paid"}]}"#;
        assert_eq!(parse_cln_paid_sats(quoted).unwrap(), 100_000);
        // Sub-sat remainder rounds down, never up.
        let remainder = r#"{"invoices":[{"amount_received_msat":100000999,"status":"paid"}]}"#;
        assert_eq!(parse_cln_paid_sats(remainder).unwrap(), 100_000);
    }

    #[test]
    fn cln_paid_sats_missing_received_fails_closed() {
        let resp = r#"{"invoices":[{"amount_msat":100000000,"status":"accepted"}]}"#;
        assert!(matches!(parse_cln_paid_sats(resp), Err(SwapError::Rpc(_))));
    }

    #[test]
    fn lnd_paid_sats_missing_amt_paid_fails_closed_despite_value() {
        // `value` is the invoice face amount; it must not substitute when
        // `amt_paid_sat` is absent (e.g. protobuf-JSON zero omission).
        let resp = r#"{"state":"ACCEPTED","value":"100000"}"#;
        assert!(matches!(parse_lnd_paid_sats(resp), Err(SwapError::Rpc(_))));
        let paid = r#"{"state":"ACCEPTED","value":"100000","amt_paid_sat":"50000"}"#;
        assert_eq!(parse_lnd_paid_sats(paid).unwrap(), 50_000);
        let paid_num = r#"{"state":"SETTLED","amt_paid_sat":100000}"#;
        assert_eq!(parse_lnd_paid_sats(paid_num).unwrap(), 100_000);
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
