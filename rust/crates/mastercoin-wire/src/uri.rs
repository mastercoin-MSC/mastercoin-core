//! Universal Mastercoin Payment URI (`mastercoin:`) codec (`std`-only).
//!
//! Enables a single universal wallet address / QR code (`mscp1...` Plonky3
//! private address, `msc1...` Hybrid-PQ shielded address, `qs1...` QSB
//! address, or Bitcoin/Omni L1 address) to advertise accepted cross-chain
//! settlement rails (`btc`, `xmr`, `arb-usdt`, `eth`, `sol`, `ln`, `ltc`,
//! etc.) and an optional zero-custodian clearinghouse endpoint (`.onion` or
//! `host:port`).
//!
//! Security invariants (fail-closed):
//! - Rejects duplicate query parameters (prevents amount/asset UI spoofing).
//! - Rejects unknown query keys and BIP-21 `req-*` keys.
//! - Rejects `ExodusAddress` (`1EXoDus...` / `mpexoDu...`) as L1 recipient.
//! - Rejects cross-network URIs via `parse_for_network`.
//! - Rejects ASCII control characters, whitespace, fragments (`#`), and
//!   authority prefixes (`mastercoin://`).
//! - Caps URI length at `MAX_PAYMENT_URI_LEN` (4096 bytes) so untrusted QR
//!   or clipboard payloads cannot cause unbounded allocations.

use crate::address::{Address, Network};
use crate::qsb::decode_qsb_address;
use std::fmt;

/// Maximum accepted URI length in bytes (fits ~2,050-char Hybrid-PQ `msc1...`
/// addresses + query parameters while bounding untrusted QR/clipboard inputs).
pub const MAX_PAYMENT_URI_LEN: usize = 4096;
/// Maximum UTF-8 byte length of the decoded `label` parameter.
pub const MAX_URI_LABEL_BYTES: usize = 128;
/// Maximum UTF-8 byte length of the decoded `memo` parameter.
pub const MAX_URI_MEMO_BYTES: usize = 256;
/// Maximum number of accepted rails listed in `rails=`.
pub const MAX_URI_RAILS: usize = 16;

const EXODUS_MAINNET: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const EXODUS_TESTNET: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const STARK_ADDRESS_VERSION: u8 = 0x00;
const BABY_BEAR_P: u32 = 0x7800_0001;

/// Network class inferred from a URI recipient address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl UriNetwork {
    /// Checks whether this URI network is compatible with a wire `Network`.
    /// Note that `mastercoin_wire::Network::Testnet` covers Bitcoin testnet
    /// and signet for legacy/BIP-173 addresses (`tb1...`, `m/n/2...`), while
    /// Plonky3 `smscp1...` / `tmscp1...` distinguish them explicitly.
    pub fn matches_wire_network(self, net: Network) -> bool {
        match (self, net) {
            (UriNetwork::Mainnet, Network::Mainnet) => true,
            (UriNetwork::Testnet | UriNetwork::Signet, Network::Testnet) => true,
            (UriNetwork::Regtest, Network::Regtest) => true,
            _ => false,
        }
    }
}

/// Classification of the recipient address inside a `mastercoin:` URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientKind {
    /// Plonky3 STARK private transfer address (`mscp1` / `tmscp1` / `smscp1` / `rmscp1`).
    StarkPrivate,
    /// Hybrid-PQ shielded pool address (`msc1` / `tmsc1`).
    ShieldedHybridPq,
    /// Quantum-Safe Bitcoin L1 address (`qs1` / `qst1` / `qsrt1`).
    QsbL1,
    /// Standard Bitcoin / Omni L1 address (`1...`, `3...`, `bc1...`, etc.).
    BitcoinL1,
}

/// Canonical settlement rails advertised in `rails=...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PaymentRail {
    Btc,
    Msc,
    Shielded,
    Xmr,
    Ln,
    Eth,
    ArbUsdt,
    ArbEth,
    BaseUsdc,
    Sol,
    Ltc,
    Doge,
    Bch,
    Dash,
    Zec,
}

impl PaymentRail {
    pub fn as_str(self) -> &'static str {
        match self {
            PaymentRail::Btc => "btc",
            PaymentRail::Msc => "msc",
            PaymentRail::Shielded => "shielded",
            PaymentRail::Xmr => "xmr",
            PaymentRail::Ln => "ln",
            PaymentRail::Eth => "eth",
            PaymentRail::ArbUsdt => "arb-usdt",
            PaymentRail::ArbEth => "arb-eth",
            PaymentRail::BaseUsdc => "base-usdc",
            PaymentRail::Sol => "sol",
            PaymentRail::Ltc => "ltc",
            PaymentRail::Doge => "doge",
            PaymentRail::Bch => "bch",
            PaymentRail::Dash => "dash",
            PaymentRail::Zec => "zec",
        }
    }

    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "btc" => Some(PaymentRail::Btc),
            "msc" => Some(PaymentRail::Msc),
            "shielded" => Some(PaymentRail::Shielded),
            "xmr" => Some(PaymentRail::Xmr),
            "ln" => Some(PaymentRail::Ln),
            "eth" => Some(PaymentRail::Eth),
            "arb-usdt" => Some(PaymentRail::ArbUsdt),
            "arb-eth" => Some(PaymentRail::ArbEth),
            "base-usdc" => Some(PaymentRail::BaseUsdc),
            "sol" => Some(PaymentRail::Sol),
            "ltc" => Some(PaymentRail::Ltc),
            "doge" => Some(PaymentRail::Doge),
            "bch" => Some(PaymentRail::Bch),
            "dash" => Some(PaymentRail::Dash),
            "zec" => Some(PaymentRail::Zec),
            _ => None,
        }
    }
}

/// Errors produced when parsing or building a `mastercoin:` payment URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaymentUriError {
    Empty,
    TooLong,
    InvalidCharacters,
    InvalidScheme,
    ForbiddenAuthorityOrFragment,
    InvalidRecipient(String),
    ExodusRecipientForbidden,
    NetworkMismatch { expected: UriNetwork, actual: UriNetwork },
    DuplicateParameter(String),
    UnknownParameter(String),
    InvalidParameter { key: String, reason: String },
    NonOnionClearinghouse,
}

impl fmt::Display for PaymentUriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PaymentUriError::Empty => write!(f, "payment URI is empty"),
            PaymentUriError::TooLong => {
                write!(f, "payment URI exceeds {} bytes", MAX_PAYMENT_URI_LEN)
            }
            PaymentUriError::InvalidCharacters => {
                write!(f, "payment URI contains whitespace or control characters")
            }
            PaymentUriError::InvalidScheme => {
                write!(f, "payment URI must start with 'mastercoin:'")
            }
            PaymentUriError::ForbiddenAuthorityOrFragment => {
                write!(f, "payment URI must not contain '//' authority or '#' fragment")
            }
            PaymentUriError::InvalidRecipient(r) => write!(f, "invalid recipient address: {r}"),
            PaymentUriError::ExodusRecipientForbidden => {
                write!(f, "ExodusAddress is forbidden as a payment URI recipient")
            }
            PaymentUriError::NetworkMismatch { expected, actual } => {
                write!(f, "URI network mismatch: expected {expected:?}, got {actual:?}")
            }
            PaymentUriError::DuplicateParameter(k) => {
                write!(f, "duplicate query parameter '{k}'")
            }
            PaymentUriError::UnknownParameter(k) => {
                write!(f, "unknown or unsupported query parameter '{k}'")
            }
            PaymentUriError::InvalidParameter { key, reason } => {
                write!(f, "invalid query parameter '{key}': {reason}")
            }
            PaymentUriError::NonOnionClearinghouse => {
                write!(f, "clearinghouse endpoint must be a .onion address under strict Tor mode")
            }
        }
    }
}

impl std::error::Error for PaymentUriError {}

/// Parsed and validated Universal Mastercoin Payment URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MastercoinPaymentUri {
    pub recipient: String,
    pub recipient_kind: RecipientKind,
    pub network: UriNetwork,
    /// Mastercoin property ID (`0` = BTC/sBTC, `1` = MSC, `31` = USDT, etc.).
    pub asset_id: Option<u32>,
    /// Exact atomic amount (`10^8` base units for divisible assets, `<= i64::MAX`).
    pub amount_atomic: Option<u64>,
    /// Accepted settlement rails advertised by the receiver.
    pub rails: Vec<PaymentRail>,
    /// Optional zero-custodian clearinghouse endpoint (`host:port`, `.onion:port` recommended).
    pub clearinghouse: Option<String>,
    /// Optional Unix timestamp expiry (`exp=`).
    pub expires_at_unix: Option<u64>,
    /// Optional human-readable label (percent-decoded UTF-8).
    pub label: Option<String>,
    /// Optional human-readable memo (percent-decoded UTF-8).
    pub memo: Option<String>,
}

impl MastercoinPaymentUri {
    /// Parse and validate any `mastercoin:` URI.
    pub fn parse(raw: &str) -> Result<Self, PaymentUriError> {
        if raw.is_empty() {
            return Err(PaymentUriError::Empty);
        }
        if raw.len() > MAX_PAYMENT_URI_LEN {
            return Err(PaymentUriError::TooLong);
        }
        if raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err(PaymentUriError::InvalidCharacters);
        }
        if raw.contains('#') {
            return Err(PaymentUriError::ForbiddenAuthorityOrFragment);
        }
        let colon = raw.find(':').ok_or(PaymentUriError::InvalidScheme)?;
        if !raw[..colon].eq_ignore_ascii_case("mastercoin") {
            return Err(PaymentUriError::InvalidScheme);
        }
        let rest = &raw[colon + 1..];
        if rest.starts_with("//") {
            return Err(PaymentUriError::ForbiddenAuthorityOrFragment);
        }

        let (recipient_raw, query_opt) = match rest.split_once('?') {
            Some((r, q)) => (r, Some(q)),
            None => (rest, None),
        };
        if recipient_raw.is_empty() {
            return Err(PaymentUriError::InvalidRecipient("empty recipient".into()));
        }
        let (recipient_kind, network) = classify_and_validate_recipient(recipient_raw)?;

        let mut uri = MastercoinPaymentUri {
            recipient: recipient_raw.to_string(),
            recipient_kind,
            network,
            asset_id: None,
            amount_atomic: None,
            rails: Vec::new(),
            clearinghouse: None,
            expires_at_unix: None,
            label: None,
            memo: None,
        };

        if let Some(query) = query_opt {
            if query.is_empty() {
                return Err(PaymentUriError::InvalidParameter {
                    key: String::new(),
                    reason: "trailing '?' with empty query string".into(),
                });
            }
            let mut seen_keys: Vec<&str> = Vec::new();
            for pair in query.split('&') {
                let (key, val) = pair.split_once('=').ok_or_else(|| {
                    PaymentUriError::InvalidParameter {
                        key: pair.to_string(),
                        reason: "missing '=' in query pair".into(),
                    }
                })?;
                if key.is_empty() || val.is_empty() {
                    return Err(PaymentUriError::InvalidParameter {
                        key: key.to_string(),
                        reason: "empty query key or value".into(),
                    });
                }
                if seen_keys.iter().any(|&k| k.eq_ignore_ascii_case(key)) {
                    return Err(PaymentUriError::DuplicateParameter(key.to_string()));
                }
                seen_keys.push(key);

                match key {
                    "asset" => {
                        let id = parse_strict_u32(val).ok_or_else(|| {
                            PaymentUriError::InvalidParameter {
                                key: "asset".into(),
                                reason: "expected canonical unsigned 32-bit integer".into(),
                            }
                        })?;
                        uri.asset_id = Some(id);
                    }
                    "amount" => {
                        let amt = parse_strict_u64(val).ok_or_else(|| {
                            PaymentUriError::InvalidParameter {
                                key: "amount".into(),
                                reason: "expected canonical unsigned 64-bit atomic integer".into(),
                            }
                        })?;
                        if amt == 0 || amt > i64::MAX as u64 {
                            return Err(PaymentUriError::InvalidParameter {
                                key: "amount".into(),
                                reason: "amount must be in 1..=i64::MAX".into(),
                            });
                        }
                        uri.amount_atomic = Some(amt);
                    }
                    "rails" => {
                        let mut rails = Vec::new();
                        for tok in val.split(',') {
                            if rails.len() >= MAX_URI_RAILS {
                                return Err(PaymentUriError::InvalidParameter {
                                    key: "rails".into(),
                                    reason: format!("exceeds max {} rails", MAX_URI_RAILS),
                                });
                            }
                            let rail = PaymentRail::from_str_strict(tok).ok_or_else(|| {
                                PaymentUriError::InvalidParameter {
                                    key: "rails".into(),
                                    reason: format!("unsupported rail '{tok}'"),
                                }
                            })?;
                            if rails.contains(&rail) {
                                return Err(PaymentUriError::InvalidParameter {
                                    key: "rails".into(),
                                    reason: format!("duplicate rail '{tok}'"),
                                });
                            }
                            rails.push(rail);
                        }
                        uri.rails = rails;
                    }
                    "clearing" => {
                        let decoded = percent_decode_utf8(val, 255).map_err(|r| {
                            PaymentUriError::InvalidParameter {
                                key: "clearing".into(),
                                reason: r,
                            }
                        })?;
                        validate_host_port(&decoded).map_err(|r| {
                            PaymentUriError::InvalidParameter {
                                key: "clearing".into(),
                                reason: r,
                            }
                        })?;
                        uri.clearinghouse = Some(decoded);
                    }
                    "exp" => {
                        let exp = parse_strict_u64(val).ok_or_else(|| {
                            PaymentUriError::InvalidParameter {
                                key: "exp".into(),
                                reason: "expected canonical Unix timestamp".into(),
                            }
                        })?;
                        if exp == 0 {
                            return Err(PaymentUriError::InvalidParameter {
                                key: "exp".into(),
                                reason: "expiry timestamp must be > 0".into(),
                            });
                        }
                        uri.expires_at_unix = Some(exp);
                    }
                    "label" => {
                        let decoded =
                            percent_decode_utf8(val, MAX_URI_LABEL_BYTES).map_err(|r| {
                                PaymentUriError::InvalidParameter {
                                    key: "label".into(),
                                    reason: r,
                                }
                            })?;
                        uri.label = Some(decoded);
                    }
                    "memo" => {
                        let decoded =
                            percent_decode_utf8(val, MAX_URI_MEMO_BYTES).map_err(|r| {
                                PaymentUriError::InvalidParameter {
                                    key: "memo".into(),
                                    reason: r,
                                }
                            })?;
                        uri.memo = Some(decoded);
                    }
                    other => return Err(PaymentUriError::UnknownParameter(other.to_string())),
                }
            }
        }

        Ok(uri)
    }

    /// Parse and enforce that the URI belongs to `expected_network`.
    pub fn parse_for_network(
        raw: &str,
        expected_network: UriNetwork,
    ) -> Result<Self, PaymentUriError> {
        let uri = Self::parse(raw)?;
        if uri.network != expected_network {
            return Err(PaymentUriError::NetworkMismatch {
                expected: expected_network,
                actual: uri.network,
            });
        }
        Ok(uri)
    }

    /// Returns `true` if `clearinghouse` is a valid Tor `.onion` hidden service.
    pub fn clearing_is_onion(&self) -> bool {
        self.clearinghouse
            .as_deref()
            .and_then(|hp| {
                validate_host_port(hp).ok()?;
                hp.rsplit_once(':')
            })
            .map(|(host, _)| {
                let lower = host.to_ascii_lowercase();
                lower.len() > ".onion".len()
                    && lower.ends_with(".onion")
                    && !lower.starts_with('.')
                    && !lower.contains("..")
            })
            .unwrap_or(false)
    }

    /// Fail-closed privacy guard: rejects clearnet clearinghouse endpoints when
    /// Tor-only routing is required.
    pub fn require_tor_clearing(&self) -> Result<(), PaymentUriError> {
        if self.clearinghouse.is_some() && !self.clearing_is_onion() {
            return Err(PaymentUriError::NonOnionClearinghouse);
        }
        Ok(())
    }

    /// Returns `true` if `expires_at_unix` is set and `now_unix >= expires_at_unix`.
    pub fn is_expired(&self, now_unix: u64) -> bool {
        self.expires_at_unix.is_some_and(|exp| now_unix >= exp)
    }

    /// Serialize into canonical `mastercoin:<recipient>[?...]` form and verify
    /// that the resulting string obeys all length/format invariants.
    pub fn to_uri_string(&self) -> Result<String, PaymentUriError> {
        let (kind, net) = classify_and_validate_recipient(&self.recipient)?;
        if kind != self.recipient_kind || net != self.network {
            return Err(PaymentUriError::InvalidRecipient(
                "recipient metadata does not match address".into(),
            ));
        }
        let mut out = format!("mastercoin:{}", self.recipient);
        let mut params: Vec<String> = Vec::new();
        if let Some(asset) = self.asset_id {
            params.push(format!("asset={asset}"));
        }
        if let Some(amt) = self.amount_atomic {
            if amt == 0 || amt > i64::MAX as u64 {
                return Err(PaymentUriError::InvalidParameter {
                    key: "amount".into(),
                    reason: "amount must be in 1..=i64::MAX".into(),
                });
            }
            params.push(format!("amount={amt}"));
        }
        if !self.rails.is_empty() {
            if self.rails.len() > MAX_URI_RAILS {
                return Err(PaymentUriError::InvalidParameter {
                    key: "rails".into(),
                    reason: format!("exceeds max {} rails", MAX_URI_RAILS),
                });
            }
            for (i, rail) in self.rails.iter().enumerate() {
                if self.rails[..i].contains(rail) {
                    return Err(PaymentUriError::InvalidParameter {
                        key: "rails".into(),
                        reason: format!("duplicate rail '{}'", rail.as_str()),
                    });
                }
            }
            let joined: Vec<&str> = self.rails.iter().map(|r| r.as_str()).collect();
            params.push(format!("rails={}", joined.join(",")));
        }
        if let Some(ref clearing) = self.clearinghouse {
            validate_host_port(clearing).map_err(|r| PaymentUriError::InvalidParameter {
                key: "clearing".into(),
                reason: r,
            })?;
            params.push(format!("clearing={}", percent_encode(clearing)));
        }
        if let Some(exp) = self.expires_at_unix {
            if exp == 0 {
                return Err(PaymentUriError::InvalidParameter {
                    key: "exp".into(),
                    reason: "expiry timestamp must be > 0".into(),
                });
            }
            params.push(format!("exp={exp}"));
        }
        if let Some(ref label) = self.label {
            validate_text_field(label, MAX_URI_LABEL_BYTES).map_err(|r| {
                PaymentUriError::InvalidParameter {
                    key: "label".into(),
                    reason: r,
                }
            })?;
            params.push(format!("label={}", percent_encode(label)));
        }
        if let Some(ref memo) = self.memo {
            validate_text_field(memo, MAX_URI_MEMO_BYTES).map_err(|r| {
                PaymentUriError::InvalidParameter {
                    key: "memo".into(),
                    reason: r,
                }
            })?;
            params.push(format!("memo={}", percent_encode(memo)));
        }
        if !params.is_empty() {
            out.push('?');
            out.push_str(&params.join("&"));
        }
        if out.len() > MAX_PAYMENT_URI_LEN {
            return Err(PaymentUriError::TooLong);
        }
        Ok(out)
    }
}

fn classify_and_validate_recipient(
    addr: &str,
) -> Result<(RecipientKind, UriNetwork), PaymentUriError> {
    if addr == EXODUS_MAINNET || addr == EXODUS_TESTNET {
        return Err(PaymentUriError::ExodusRecipientForbidden);
    }
    let lower = addr.to_ascii_lowercase();

    // 1. Plonky3 STARK private transfer addresses (mscp1 / tmscp1 / smscp1 / rmscp1).
    if lower.starts_with("mscp1")
        || lower.starts_with("tmscp1")
        || lower.starts_with("smscp1")
        || lower.starts_with("rmscp1")
    {
        let net = validate_stark_bech32m_address(addr)?;
        return Ok((RecipientKind::StarkPrivate, net));
    }

    // 2. Hybrid-PQ shielded pool addresses (msc1 / tmsc1 / rmsc1).
    if lower.starts_with("msc1") || lower.starts_with("tmsc1") || lower.starts_with("rmsc1") {
        let net = validate_hybrid_shielded_address(addr)?;
        return Ok((RecipientKind::ShieldedHybridPq, net));
    }

    // 3. QSB Quantum-Safe Bitcoin addresses (qs1 / qst1 / qsrt1).
    if lower.starts_with("qs1") || lower.starts_with("qst1") || lower.starts_with("qsrt1") {
        let (net, _) = decode_qsb_address(addr)
            .map_err(|e| PaymentUriError::InvalidRecipient(format!("invalid QSB address: {e}")))?;
        let uri_net = match net {
            Network::Mainnet => UriNetwork::Mainnet,
            Network::Testnet => UriNetwork::Testnet,
            Network::Regtest => UriNetwork::Regtest,
        };
        return Ok((RecipientKind::QsbL1, uri_net));
    }

    // 4. Standard Bitcoin / Omni L1 addresses.
    let parsed = Address::parse(addr)
        .map_err(|e| PaymentUriError::InvalidRecipient(format!("{e}")))?;
    let uri_net = match parsed.network {
        Network::Mainnet => UriNetwork::Mainnet,
        Network::Testnet => UriNetwork::Testnet,
        Network::Regtest => UriNetwork::Regtest,
    };
    Ok((RecipientKind::BitcoinL1, uri_net))
}

/// Strict BIP-350 Bech32m check for Plonky3 `mscp1`/`tmscp1`/`smscp1`/`rmscp1` addresses
/// (`version(0x00) || pk_hash(32)` -> 33 bytes = 53 data words + 6 checksum words).
fn validate_stark_bech32m_address(addr: &str) -> Result<UriNetwork, PaymentUriError> {
    if addr.len() < 8 || addr.len() > 90 {
        return Err(PaymentUriError::InvalidRecipient("invalid STARK address length".into()));
    }
    let has_lower = addr.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = addr.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(PaymentUriError::InvalidRecipient("mixed-case Bech32m address".into()));
    }
    let lower = addr.to_ascii_lowercase();
    let sep = lower
        .rfind('1')
        .ok_or_else(|| PaymentUriError::InvalidRecipient("missing Bech32m separator".into()))?;
    let hrp = &lower[..sep];
    let net = match hrp {
        "mscp" => UriNetwork::Mainnet,
        "tmscp" => UriNetwork::Testnet,
        "smscp" => UriNetwork::Signet,
        "rmscp" => UriNetwork::Regtest,
        _ => {
            return Err(PaymentUriError::InvalidRecipient(format!(
                "unknown STARK HRP '{hrp}'"
            )))
        }
    };
    let data_part = &lower[sep + 1..];
    if data_part.len() != 59 {
        return Err(PaymentUriError::InvalidRecipient(
            "STARK address payload must be 53 data + 6 checksum chars".into(),
        ));
    }
    let mut data = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let idx = BECH32_CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or_else(|| PaymentUriError::InvalidRecipient("invalid Bech32m char".into()))?;
        data.push(idx as u32);
    }
    let mut values = Vec::with_capacity(hrp.len() * 2 + 1 + data.len());
    for b in hrp.bytes() {
        values.push(u32::from(b >> 5));
    }
    values.push(0);
    for b in hrp.bytes() {
        values.push(u32::from(b & 31));
    }
    values.extend_from_slice(&data);
    if bech32_polymod(&values) != BECH32M_CONST {
        return Err(PaymentUriError::InvalidRecipient("invalid Bech32m checksum".into()));
    }
    // Enforce strict 5-to-8 bit conversion (no non-zero trailing padding bit),
    // version byte == 0x00, and canonical BabyBear pk_hash words (< BABY_BEAR_P),
    // matching mastercoin-stark::address::decode_private_address.
    let payload_5bit = &data[..53];
    let mut payload = Vec::with_capacity(33);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &w in payload_5bit {
        acc = (acc << 5) | w;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            payload.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0 {
        return Err(PaymentUriError::InvalidRecipient(
            "non-canonical Bech32m padding in STARK address".into(),
        ));
    }
    if payload.len() != 33 {
        return Err(PaymentUriError::InvalidRecipient(
            "STARK address payload must decode to 33 bytes".into(),
        ));
    }
    if payload[0] != STARK_ADDRESS_VERSION {
        return Err(PaymentUriError::InvalidRecipient(format!(
            "unsupported STARK address version 0x{:02x}",
            payload[0]
        )));
    }
    for i in 0..8 {
        let word = u32::from_be_bytes([
            payload[1 + i * 4],
            payload[2 + i * 4],
            payload[3 + i * 4],
            payload[4 + i * 4],
        ]);
        if word >= BABY_BEAR_P {
            return Err(PaymentUriError::InvalidRecipient(
                "non-canonical BabyBear pk_hash in STARK address".into(),
            ));
        }
    }
    Ok(net)
}

/// Canonical check for Hybrid-PQ shielded pool addresses
/// (`msc1...` / `tmsc1...` / `rmsc1...`), matching the encoders in
/// `mastercoin-shielded` (`HybridShieldedAddress` v1 in `wallet_daemon.rs`
/// and `ShieldedSubaddress` v2 in `subaddress.rs`): the Bech32 alphabet
/// encodes `payload || checksum(4)` bytes directly (8->5, strict padding),
/// where the checksum is the first 4 bytes of SHA-256d (v1) or SHA3-256
/// (v2) over `domain || [hrp || ':'] || payload`. This is NOT BIP-350
/// Bech32m: there is no polymod checksum and no leading version word.
fn validate_hybrid_shielded_address(addr: &str) -> Result<UriNetwork, PaymentUriError> {
    if addr.len() < 40 || addr.len() > 2600 {
        return Err(PaymentUriError::InvalidRecipient(
            "invalid shielded address length".into(),
        ));
    }
    let has_lower = addr.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = addr.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(PaymentUriError::InvalidRecipient("mixed-case shielded address".into()));
    }
    let lower = addr.to_ascii_lowercase();
    let (net, hrp, payload) = if let Some(p) = lower.strip_prefix("rmsc1") {
        (UriNetwork::Regtest, "rmsc", p)
    } else if let Some(p) = lower.strip_prefix("tmsc1") {
        (UriNetwork::Testnet, "tmsc", p)
    } else if let Some(p) = lower.strip_prefix("msc1") {
        (UriNetwork::Mainnet, "msc", p)
    } else {
        return Err(PaymentUriError::InvalidRecipient("invalid shielded HRP".into()));
    };
    // Strict 5->8 decode of the whole data part (payload || 4-byte checksum).
    let mut decoded: Vec<u8> = Vec::with_capacity(payload.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in payload.bytes() {
        let v = BECH32_CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or_else(|| {
                PaymentUriError::InvalidRecipient("invalid Bech32 character in shielded address".into())
            })? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            decoded.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || (bits > 0 && (acc & ((1u32 << bits) - 1)) != 0) {
        return Err(PaymentUriError::InvalidRecipient(
            "non-canonical trailing padding in shielded address".into(),
        ));
    }
    // v1 payload: version(1) || spend_pk(33) || x25519_pk(32) || mlkem768_ek(1184) = 1250.
    // v2 payload: version(2) || spend_pk(33) || view_pk(33) || mlkem768_ek(1184) = 1251.
    let (payload_bytes, cksum): (&[u8], &[u8]) = match decoded.first() {
        Some(1) if decoded.len() == 1250 + 4 => decoded.split_at(1250),
        Some(2) if decoded.len() == 1251 + 4 => decoded.split_at(1251),
        Some(1) | Some(2) => {
            return Err(PaymentUriError::InvalidRecipient(
                "shielded address decoded length does not match its version".into(),
            ))
        }
        _ => {
            return Err(PaymentUriError::InvalidRecipient(
                "unsupported shielded address version".into(),
            ))
        }
    };
    let digest: [u8; 32] = match payload_bytes[0] {
        1 => {
            let mut pre = Vec::with_capacity(28 + 5 + payload_bytes.len());
            pre.extend_from_slice(b"Mastercoin:ShieldedAddr:v1:");
            if hrp != "msc" {
                pre.extend_from_slice(hrp.as_bytes());
                pre.push(b':');
            }
            pre.extend_from_slice(payload_bytes);
            crate::hash::sha256d(&pre)
        }
        _ => {
            let mut pre = Vec::with_capacity(30 + 5 + payload_bytes.len());
            pre.extend_from_slice(b"Mastercoin:ShieldedSubaddr:v2:");
            if hrp != "msc" {
                pre.extend_from_slice(hrp.as_bytes());
                pre.push(b':');
            }
            pre.extend_from_slice(payload_bytes);
            crate::hash::sha3_256(&pre)
        }
    };
    let mut diff = 0u8;
    for i in 0..4 {
        diff |= cksum[i] ^ digest[i];
    }
    if diff != 0 {
        return Err(PaymentUriError::InvalidRecipient(
            "invalid shielded address checksum".into(),
        ));
    }
    if payload_bytes[1] != 0x02 && payload_bytes[1] != 0x03 {
        return Err(PaymentUriError::InvalidRecipient(
            "shielded spend_pk must be a compressed secp256k1 point".into(),
        ));
    }
    if payload_bytes[0] == 1 {
        if payload_bytes[34..66].iter().all(|&b| b == 0) {
            return Err(PaymentUriError::InvalidRecipient(
                "shielded x25519_pk cannot be all zeros".into(),
            ));
        }
        if payload_bytes[66..].iter().all(|&b| b == 0) {
            return Err(PaymentUriError::InvalidRecipient(
                "shielded mlkem768_ek cannot be all zeros".into(),
            ));
        }
    } else {
        if payload_bytes[34] != 0x02 && payload_bytes[34] != 0x03 {
            return Err(PaymentUriError::InvalidRecipient(
                "shielded view_pk must be a compressed secp256k1 point".into(),
            ));
        }
        if payload_bytes[67..].iter().all(|&b| b == 0) {
            return Err(PaymentUriError::InvalidRecipient(
                "shielded mlkem768_ek cannot be all zeros".into(),
            ));
        }
    }
    Ok(net)
}

fn bech32_polymod(values: &[u32]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ v;
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn parse_strict_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u32>().ok()
}

fn parse_strict_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok()
}

fn validate_host_port(hp: &str) -> Result<(), String> {
    if hp.is_empty() || hp.len() > 255 {
        return Err("host:port length out of bounds".into());
    }
    if hp.contains("://") || hp.contains('/') || hp.contains('@') || hp.contains('?') {
        return Err("clearinghouse must be bare host:port without scheme, path, or userinfo".into());
    }
    let (host, port_str) = hp
        .rsplit_once(':')
        .ok_or_else(|| "clearinghouse must be host:port".to_string())?;
    if host.is_empty() || host.len() > 253 {
        return Err("clearinghouse host length out of bounds".into());
    }
    let port: u16 = parse_strict_u32(port_str)
        .and_then(|v| u16::try_from(v).ok())
        .filter(|&p| p > 0)
        .ok_or_else(|| "invalid clearinghouse port".to_string())?;
    let _ = port;
    // Strict RFC 1035/1123 host label validation: rejects ".onion", "..onion",
    // "a..b", "-bad.onion", "foo.", and oversized labels.
    let mut label_count = 0usize;
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid empty or oversized DNS label in clearinghouse host".into());
        }
        let lb = label.as_bytes();
        if !lb[0].is_ascii_alphanumeric() || !lb[lb.len() - 1].is_ascii_alphanumeric() {
            return Err("DNS label in clearinghouse host must start and end with alphanumeric".into());
        }
        if !lb.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
            return Err("invalid characters in clearinghouse host".into());
        }
        label_count += 1;
    }
    if label_count == 0 {
        return Err("empty clearinghouse host".into());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("clearinghouse host has an empty label".into());
    }
    Ok(())
}

fn validate_text_field(s: &str, max_bytes: usize) -> Result<(), String> {
    if s.is_empty() || s.len() > max_bytes {
        return Err(format!("must be 1..={} UTF-8 bytes", max_bytes));
    }
    // Reject ASCII controls, Unicode C1 controls, and Unicode Bidi override/isolate
    // characters (Trojan-Source UI spoofing in label/memo).
    if s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    }) {
        return Err("contains forbidden control or bidirectional override characters".into());
    }
    // Unicode bidi/format controls (U+202A-202E, U+2066-2069, U+200E/F,
    // U+FEFF, ...) can visually reorder a displayed label/memo and spoof
    // payment details; they have no legitimate place in these fields.
    if s.chars().any(|c| {
        matches!(c, '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{feff}')
    }) {
        return Err("contains forbidden Unicode bidi/format control characters".into());
    }
    Ok(())
}

fn percent_decode_utf8(input: &str, max_bytes: usize) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(max_bytes));
    let mut i = 0;
    while i < bytes.len() {
        if out.len() >= max_bytes {
            return Err(format!("decoded text exceeds {} bytes", max_bytes));
        }
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-encoding".into());
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or("invalid hex in percent-encoding")?;
            let lo = hex_nibble(bytes[i + 2]).ok_or("invalid hex in percent-encoding")?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out).map_err(|_| "decoded value is not valid UTF-8".to_string())?;
    validate_text_field(&s, max_bytes)?;
    Ok(s)
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_stark_signet_addr() -> String {
        // Construct a valid Bech32m smscp1... address (33-byte payload: 0x00 || 32 zero bytes).
        let hrp = "smscp";
        let data = vec![0u32; 53];
        let mut values = Vec::new();
        for b in hrp.bytes() {
            values.push(u32::from(b >> 5));
        }
        values.push(0);
        for b in hrp.bytes() {
            values.push(u32::from(b & 31));
        }
        values.extend_from_slice(&data);
        values.extend_from_slice(&[0; 6]);
        let pm = bech32_polymod(&values) ^ BECH32M_CONST;
        let mut out = format!("{hrp}1");
        for d in data {
            out.push(BECH32_CHARSET[d as usize] as char);
        }
        for i in 0..6 {
            let c = ((pm >> (5 * (5 - i))) & 31) as usize;
            out.push(BECH32_CHARSET[c] as char);
        }
        out
    }

    #[test]
    fn roundtrip_universal_stark_multi_rail_uri() {
        let addr = sample_stark_signet_addr();
        let uri = MastercoinPaymentUri {
            recipient: addr.clone(),
            recipient_kind: RecipientKind::StarkPrivate,
            network: UriNetwork::Signet,
            asset_id: Some(31),
            amount_atomic: Some(100_000_000),
            rails: vec![
                PaymentRail::Btc,
                PaymentRail::Xmr,
                PaymentRail::ArbUsdt,
                PaymentRail::Sol,
                PaymentRail::Ln,
            ],
            clearinghouse: Some("mastercoin7777777.onion:18800".to_string()),
            expires_at_unix: Some(1_800_000_000),
            label: Some("Coffee Shop".to_string()),
            memo: Some("Order #42".to_string()),
        };
        let encoded = uri.to_uri_string().expect("encode");
        assert!(encoded.starts_with(&format!("mastercoin:{addr}?asset=31&amount=100000000")));
        let decoded =
            MastercoinPaymentUri::parse_for_network(&encoded, UriNetwork::Signet).expect("decode");
        assert_eq!(decoded, uri);
        assert!(decoded.clearing_is_onion());
        assert!(decoded.require_tor_clearing().is_ok());
        assert!(!decoded.is_expired(1_799_999_999));
        assert!(decoded.is_expired(1_800_000_000));
    }

    #[test]
    fn rejects_exodus_cross_network_duplicates_and_injections() {
        // ExodusAddress forbidden
        assert_eq!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{EXODUS_MAINNET}?asset=1&amount=100")),
            Err(PaymentUriError::ExodusRecipientForbidden)
        );
        assert_eq!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{EXODUS_TESTNET}?asset=1&amount=100")),
            Err(PaymentUriError::ExodusRecipientForbidden)
        );

        // Cross-network mismatch refused
        let signet_addr = sample_stark_signet_addr();
        let signet_uri = format!("mastercoin:{signet_addr}?asset=1&amount=500");
        assert!(matches!(
            MastercoinPaymentUri::parse_for_network(&signet_uri, UriNetwork::Mainnet),
            Err(PaymentUriError::NetworkMismatch {
                expected: UriNetwork::Mainnet,
                actual: UriNetwork::Signet
            })
        ));

        // Duplicate parameter spoofing refused
        let dup = format!("mastercoin:{signet_addr}?amount=100&amount=999999999");
        assert!(matches!(
            MastercoinPaymentUri::parse(&dup),
            Err(PaymentUriError::DuplicateParameter(_))
        ));

        // Authority // and fragment # refused
        assert_eq!(
            MastercoinPaymentUri::parse(&format!("mastercoin://{signet_addr}")),
            Err(PaymentUriError::ForbiddenAuthorityOrFragment)
        );
        assert_eq!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{signet_addr}#frag")),
            Err(PaymentUriError::ForbiddenAuthorityOrFragment)
        );

        // Unknown / req-* parameter refused
        assert!(matches!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{signet_addr}?req-foo=1")),
            Err(PaymentUriError::UnknownParameter(_))
        ));

        // Control character injection via percent-encoding refused
        assert!(matches!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{signet_addr}?memo=hi%0Aevil")),
            Err(PaymentUriError::InvalidParameter { .. })
        ));

        // Clearnet clearinghouse rejected under strict Tor check
        let clearnet = MastercoinPaymentUri::parse(&format!(
            "mastercoin:{signet_addr}?clearing=swap.example.com:18800"
        ))
        .expect("parse clearnet");
        assert!(!clearnet.clearing_is_onion());
        assert_eq!(
            clearnet.require_tor_clearing(),
            Err(PaymentUriError::NonOnionClearinghouse)
        );
    }

    #[test]
    fn validates_l1_and_hybrid_shielded_recipients() {
        let l1 = MastercoinPaymentUri::parse(
            "mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?asset=1&amount=50000&rails=btc,xmr",
        )
        .expect("l1 mainnet");
        assert_eq!(l1.recipient_kind, RecipientKind::BitcoinL1);
        assert_eq!(l1.network, UriNetwork::Mainnet);
        assert!(l1.network.matches_wire_network(Network::Mainnet));

        let hybrid = MastercoinPaymentUri::parse(&format!(
            "mastercoin:{}?rails=shielded,xmr,arb-usdt",
            hybrid_addr("msc", 0x42)
        ))
        .expect("hybrid mainnet");
        assert_eq!(hybrid.recipient_kind, RecipientKind::ShieldedHybridPq);
        assert_eq!(hybrid.network, UriNetwork::Mainnet);

        // Tampered STARK Bech32m checksum rejected
        let mut bad_stark = sample_stark_signet_addr();
        let last = bad_stark.pop().unwrap();
        bad_stark.push(if last == 'q' { 'p' } else { 'q' });
        assert!(matches!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{bad_stark}")),
            Err(PaymentUriError::InvalidRecipient(_))
        ));
    }

    #[test]
    fn accepts_canonical_v2_subaddress_and_rejects_tampered_shielded() {
        let v2 = hybrid_addr_v("msc", 2, 0x42);
        let parsed = MastercoinPaymentUri::parse(&format!("mastercoin:{v2}"))
            .expect("canonical v2 subaddress");
        assert_eq!(parsed.recipient_kind, RecipientKind::ShieldedHybridPq);
        assert_eq!(parsed.network, UriNetwork::Mainnet);
        let v2_test = hybrid_addr_v("tmsc", 2, 0x42);
        let parsed_test = MastercoinPaymentUri::parse(&format!("mastercoin:{v2_test}"))
            .expect("canonical v2 testnet subaddress");
        assert_eq!(parsed_test.network, UriNetwork::Testnet);
        // Tampering with any character (payload or checksum) must fail.
        let v1 = hybrid_addr("msc", 0x42);
        for pos in [10, v1.len() / 2, v1.len() - 1] {
            let mut bad: Vec<u8> = v1.bytes().collect();
            bad[pos] = if bad[pos] == b'q' { b'p' } else { b'q' };
            let bad = String::from_utf8(bad).unwrap();
            assert!(
                MastercoinPaymentUri::parse(&format!("mastercoin:{bad}")).is_err(),
                "tampered shielded address at {pos} must be rejected"
            );
        }
        // Cross-network checksum: a mainnet payload re-labelled tmsc1 must fail
        // because the HRP is bound into the checksum for non-mainnet HRPs.
        let relabelled = format!("tmsc1{}", &v1[4..]);
        assert!(MastercoinPaymentUri::parse(&format!("mastercoin:{relabelled}")).is_err());
    }

    fn hybrid_addr(hrp: &str, fill: u8) -> String {
        hybrid_addr_v(hrp, 1, fill)
    }

    fn hybrid_addr_v(hrp: &str, version: u8, fill: u8) -> String {
        // Canonical shielded encoding (mirrors mastercoin-shielded):
        // payload || checksum(4), Bech32-alphabet 8->5 encoded.
        let payload_len = if version == 1 { 1250 } else { 1251 };
        let mut payload = vec![fill; payload_len];
        payload[0] = version;
        payload[1] = 0x02;
        if version == 2 {
            payload[34] = 0x03;
        }
        let digest: [u8; 32] = if version == 1 {
            let mut pre = Vec::new();
            pre.extend_from_slice(b"Mastercoin:ShieldedAddr:v1:");
            if hrp != "msc" {
                pre.extend_from_slice(hrp.as_bytes());
                pre.push(b':');
            }
            pre.extend_from_slice(&payload);
            crate::hash::sha256d(&pre)
        } else {
            let mut pre = Vec::new();
            pre.extend_from_slice(b"Mastercoin:ShieldedSubaddr:v2:");
            if hrp != "msc" {
                pre.extend_from_slice(hrp.as_bytes());
                pre.push(b':');
            }
            pre.extend_from_slice(&payload);
            crate::hash::sha3_256(&pre)
        };
        let mut wire = payload;
        wire.extend_from_slice(&digest[..4]);
        let mut out = format!("{hrp}1");
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        for &b in &wire {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(BECH32_CHARSET[((acc >> bits) & 31) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(BECH32_CHARSET[((acc << (5 - bits)) & 31) as usize] as char);
        }
        out
    }

    #[test]
    fn rejects_invalid_stark_payload_padding_version_and_noncanonical_field() {
        let encode_stark_raw = |hrp: &str, data5: &[u32]| -> String {
            let mut values = Vec::new();
            for b in hrp.bytes() {
                values.push(u32::from(b >> 5));
            }
            values.push(0);
            for b in hrp.bytes() {
                values.push(u32::from(b & 31));
            }
            values.extend_from_slice(data5);
            values.extend_from_slice(&[0; 6]);
            let pm = bech32_polymod(&values) ^ BECH32M_CONST;
            let mut out = format!("{hrp}1");
            for &d in data5 {
                out.push(BECH32_CHARSET[d as usize] as char);
            }
            for i in 0..6 {
                let c = ((pm >> (5 * (5 - i))) & 31) as usize;
                out.push(BECH32_CHARSET[c] as char);
            }
            out
        };

        // 1. Non-zero trailing padding bit (last 5-bit word has LSB = 1) with valid Bech32m checksum
        let mut bad_pad = vec![0u32; 53];
        bad_pad[52] = 1;
        let bad_pad_addr = encode_stark_raw("smscp", &bad_pad);
        assert!(matches!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{bad_pad_addr}")),
            Err(PaymentUriError::InvalidRecipient(_))
        ));

        // 2. Unsupported version byte (0x01 instead of 0x00) with valid Bech32m checksum
        let mut bad_ver = vec![0u32; 53];
        bad_ver[1] = 0b00100; // bit 7 of byte 0 -> version = 0x01
        let bad_ver_addr = encode_stark_raw("smscp", &bad_ver);
        assert!(matches!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{bad_ver_addr}")),
            Err(PaymentUriError::InvalidRecipient(_))
        ));

        // 3. Non-canonical BabyBear word (all 0xff in pk_hash >= 0x7800_0001)
        let mut raw_bytes = [0u8; 33];
        raw_bytes[0] = 0x00;
        raw_bytes[1..5].copy_from_slice(&BABY_BEAR_P.to_be_bytes());
        let mut data5 = Vec::new();
        let (mut acc, mut bits) = (0u32, 0u32);
        for &b in &raw_bytes {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                data5.push((acc >> bits) & 31);
            }
        }
        if bits > 0 {
            data5.push((acc << (5 - bits)) & 31);
        }
        let non_canon_addr = encode_stark_raw("smscp", &data5);
        assert!(matches!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{non_canon_addr}")),
            Err(PaymentUriError::InvalidRecipient(_))
        ));
    }

    #[test]
    fn rejects_malformed_onion_hosts_duplicate_rails_and_bidi_spoofing() {
        let addr = sample_stark_signet_addr();

        // Malformed .onion / DNS clearinghouse hosts must be rejected
        for bad_host in [
            ".onion:18800",
            "..onion:18800",
            "-bad.onion:18800",
            "bad-.onion:18800",
            "foo..bar.onion:18800",
            "foo.onion.:18800",
        ] {
            assert!(
                MastercoinPaymentUri::parse(&format!("mastercoin:{addr}?clearing={bad_host}"))
                    .is_err(),
                "malformed clearinghouse host '{bad_host}' must be rejected"
            );
        }

        // Direct struct with ".onion:18800" must NOT pass clearing_is_onion() or to_uri_string()
        let bogus_onion = MastercoinPaymentUri {
            recipient: addr.clone(),
            recipient_kind: RecipientKind::StarkPrivate,
            network: UriNetwork::Signet,
            asset_id: None,
            amount_atomic: None,
            rails: vec![],
            clearinghouse: Some(".onion:18800".to_string()),
            expires_at_unix: None,
            label: None,
            memo: None,
        };
        assert!(!bogus_onion.clearing_is_onion());
        assert!(bogus_onion.to_uri_string().is_err());

        // Duplicate rails in to_uri_string() must be rejected so serializer never emits unparseable URI
        let dup_rails = MastercoinPaymentUri {
            recipient: addr.clone(),
            recipient_kind: RecipientKind::StarkPrivate,
            network: UriNetwork::Signet,
            asset_id: None,
            amount_atomic: None,
            rails: vec![PaymentRail::Btc, PaymentRail::Btc],
            clearinghouse: None,
            expires_at_unix: None,
            label: None,
            memo: None,
        };
        assert!(dup_rails.to_uri_string().is_err());

        // Unicode Bidi RLO (U+202E = %E2%80%AE) and C1 control (U+0085 = %C2%85) rejected
        assert!(MastercoinPaymentUri::parse(&format!("mastercoin:{addr}?memo=pay%E2%80%AE100")).is_err());
        assert!(MastercoinPaymentUri::parse(&format!("mastercoin:{addr}?label=hi%C2%85bob")).is_err());

        // Regtest hybrid shielded address rmsc1... recognized cleanly (valid canonical checksum)
        let reg_addr = hybrid_addr("rmsc", 0x42);
        let reg_hybrid = MastercoinPaymentUri::parse(&format!(
            "mastercoin:{reg_addr}?rails=shielded"
        ))
        .expect("rmsc1 regtest");
        assert_eq!(reg_hybrid.recipient_kind, RecipientKind::ShieldedHybridPq);
        assert_eq!(reg_hybrid.network, UriNetwork::Regtest);
    }

    #[test]
    fn rejects_forged_hybrid_bidi_onion_and_stark_version() {
        // Forged hybrid shielded strings (no valid checksum) must refuse.
        assert!(MastercoinPaymentUri::parse(&format!(
            "mastercoin:msc1{}?asset=1&amount=100",
            "q".repeat(60)
        ))
        .is_err());
        let valid = hybrid_addr("msc", 0x42);
        let ok = MastercoinPaymentUri::parse(&format!("mastercoin:{valid}")).unwrap();
        assert_eq!(ok.network, UriNetwork::Mainnet);
        let mut bad = valid.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == 'q' { 'p' } else { 'q' });
        assert!(MastercoinPaymentUri::parse(&format!("mastercoin:{bad}")).is_err());
        // Regtest hybrid form classifies as Regtest, not a base58 failure.
        let rt = hybrid_addr("rmsc", 0x42);
        let ok_rt = MastercoinPaymentUri::parse(&format!("mastercoin:{rt}")).unwrap();
        assert_eq!(ok_rt.network, UriNetwork::Regtest);

        // STARK address with a non-zero version word must refuse.
        let mut values = Vec::new();
        for b in "smscp".bytes() {
            values.push(u32::from(b >> 5));
        }
        values.push(0);
        for b in "smscp".bytes() {
            values.push(u32::from(b & 31));
        }
        let mut data = vec![0u32; 53];
        data[0] = 31;
        values.extend_from_slice(&data);
        values.extend_from_slice(&[0; 6]);
        let pm = bech32_polymod(&values) ^ BECH32M_CONST;
        let mut bad_stark = "smscp1".to_string();
        for d in &data {
            bad_stark.push(BECH32_CHARSET[*d as usize] as char);
        }
        for i in 0..6 {
            bad_stark.push(BECH32_CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
        }
        assert!(MastercoinPaymentUri::parse(&format!("mastercoin:{bad_stark}")).is_err());

        // Bidi override in a decoded label must refuse.
        let l1 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        assert!(MastercoinPaymentUri::parse(&format!(
            "mastercoin:{l1}?label=%E2%80%AEevil"
        ))
        .is_err());
        // A bare ".onion" host is not a Tor hidden service: refused at
        // parse time, and never classified as onion if constructed.
        assert!(MastercoinPaymentUri::parse(&format!(
            "mastercoin:{l1}?clearing=.onion:1234"
        ))
        .is_err());
        let mut bare = MastercoinPaymentUri::parse(&format!("mastercoin:{l1}")).unwrap();
        bare.clearinghouse = Some(".onion:1234".to_string());
        assert!(!bare.clearing_is_onion());
        assert!(bare.require_tor_clearing().is_err());
    }
}
