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

use crate::btc_rpc::connect_tcp_or_socks5;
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

#[derive(Clone, Debug)]
pub struct LightningRpcClient {
    pub endpoint: String,
    pub backend: LightningBackend,
    pub macaroon_hex: Option<String>,
    pub socks5_proxy: Option<String>,
    pub timeout_ms: u64,
}

impl LightningRpcClient {
    pub fn lnd(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            backend: LightningBackend::LndRest,
            macaroon_hex: None,
            socks5_proxy: None,
            timeout_ms: 30_000,
        }
    }

    pub fn cln(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            backend: LightningBackend::ClnRest,
            macaroon_hex: None,
            socks5_proxy: None,
            timeout_ms: 30_000,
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

    fn http_call(&self, method: &str, path: &str, body: Option<&str>) -> Result<String, SwapError> {
        let host = self.endpoint.strip_prefix("http://").unwrap_or(&self.endpoint);
        let payload = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            payload.len()
        );
        if let Some(ref mac) = self.macaroon_hex {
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

        let mut stream =
            connect_tcp_or_socks5(host, self.socks5_proxy.as_deref(), self.timeout_ms)?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| SwapError::Rpc(format!("ln rpc write: {e}")))?;
        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .map_err(|e| SwapError::Rpc(format!("ln rpc read: {e}")))?;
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
        let state = if resp.contains("SETTLED") || resp.contains(r#""status":"paid""#) {
            LightningInvoiceState::Settled
        } else if resp.contains("ACCEPTED") || resp.contains(r#""status":"accepted""#) {
            LightningInvoiceState::Accepted
        } else if resp.contains("CANCELED") || resp.contains(r#""status":"expired""#) {
            LightningInvoiceState::Canceled
        } else {
            LightningInvoiceState::Open
        };
        let value_sats = extract_u64_any(&resp, &["amt_paid_sat", "value", "amount_msat"])
            .unwrap_or(0);
        Ok((state, value_sats))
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
        let locked_sats = paid_sats.max(inv_sats);
        if locked_sats < expected_amount_sats {
            return Err(SwapError::InvalidProof(format!(
                "LN locked amount {locked_sats} sats < expected {expected_amount_sats} sats"
            )));
        }

        Ok(LockReceipt {
            txid: hex::encode(&self.expected_payment_hash),
            amount_atomic: locked_sats,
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

fn extract_u64_any(json: &str, keys: &[&str]) -> Option<u64> {
    for key in keys {
        let needle = format!(r#""{key}""#);
        let Some(idx) = json.find(&needle) else {
            continue;
        };
        let rest = &json[idx + needle.len()..];
        let Some(colon) = rest.find(':') else {
            continue;
        };
        let after = rest[colon + 1..].trim_start().trim_start_matches('"');
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(v) = digits.parse::<u64>() {
            return Some(v);
        }
    }
    None
}
