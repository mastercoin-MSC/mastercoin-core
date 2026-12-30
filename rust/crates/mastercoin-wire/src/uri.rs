//! Universal Mastercoin Payment URI (`mastercoin:`) codec (`std`-only).
//!
//! Enables a single universal wallet address / QR code (canonical unified
//! `msc1...` / `smsc1...` / `tmsc1...` / `rmsc1...` v0 STARK or v1 MCQR
//! private receiver, `qs1...` QSB address, or Bitcoin/Omni L1 address) to
//! advertise accepted cross-chain settlement rails (`btc`, `xmr`,
//! `arb-usdt`, `eth`, `sol`, `ln`, `ltc`, etc.) and an optional
//! zero-custodian clearinghouse endpoint (`.onion` or `host:port`).
//!
//! Canonical private receivers are decoded only through
//! [`crate::unified_addr`], the same codec used by
//! [`crate::payment_uri`]. [`crate::payment_uri`] is the narrower
//! cross-rail `msc1` URI (`fallback` / `rfq`); this module is the
//! universal rails / clearinghouse URI. Retired `mscp1` / `smscp1` /
//! `tmscp1` / `rmscp1` / `mscq1` prefixes and internal `mscpool1`
//! pool-prototype prefixes fail closed.
//!
//! Unmigrated prototype callers still emit ~2,012-char Hybrid-PQ strings
//! on the historical `msc1` / `tmsc1` / `rmsc1` HRPs. [`MastercoinPaymentUri::parse`]
//! keeps those callers working. New code that must refuse the prototype
//! uses [`MastercoinPaymentUri::parse_canonical`]. Prototype callers that
//! want the compatibility path named explicitly use
//! [`MastercoinPaymentUri::parse_legacy_prototype`].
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
use crate::unified_addr::{decode_unified_address, UnifiedNetwork};
use std::fmt;

/// Maximum accepted URI length in bytes (fits canonical unified `v1`
/// addresses and the ~2,012-char legacy Hybrid-PQ prototype strings still
/// emitted by unmigrated callers, while bounding untrusted QR/clipboard inputs).
pub const MAX_PAYMENT_URI_LEN: usize = 4096;
/// Maximum UTF-8 byte length of the decoded `label` parameter.
pub const MAX_URI_LABEL_BYTES: usize = 128;
/// Maximum UTF-8 byte length of the decoded `memo` parameter.
pub const MAX_URI_MEMO_BYTES: usize = 256;
/// Maximum number of accepted rails listed in `rails=`.
pub const MAX_URI_RAILS: usize = 16;

const EXODUS_MAINNET: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const EXODUS_TESTNET: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Recipient policy for [`MastercoinPaymentUri`] parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecipientPolicy {
    /// Unified v0/v1, QSB, and Bitcoin L1 only.
    Canonical,
    /// Canonical recipients plus the named legacy Hybrid-PQ prototype path.
    Compat,
}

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
    /// unified `smsc1...` / `tmsc1...` distinguish them explicitly.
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
    /// Unified private receiver (`msc1` / `smsc1` / `tmsc1` / `rmsc1`, v0 or v1).
    StarkPrivate,
    /// Legacy Hybrid-PQ pool-prototype recipient still emitted by unmigrated
    /// callers on the historical `msc1` / `tmsc1` / `rmsc1` HRPs. Canonical
    /// parse refuses these strings. Internal `mscpool1` prefixes stay rejected.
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
    NetworkMismatch {
        expected: UriNetwork,
        actual: UriNetwork,
    },
    DuplicateParameter(String),
    UnknownParameter(String),
    InvalidParameter {
        key: String,
        reason: String,
    },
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
                write!(
                    f,
                    "payment URI must not contain '//' authority or '#' fragment"
                )
            }
            PaymentUriError::InvalidRecipient(r) => write!(f, "invalid recipient address: {r}"),
            PaymentUriError::ExodusRecipientForbidden => {
                write!(f, "ExodusAddress is forbidden as a payment URI recipient")
            }
            PaymentUriError::NetworkMismatch { expected, actual } => {
                write!(
                    f,
                    "URI network mismatch: expected {expected:?}, got {actual:?}"
                )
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
                write!(
                    f,
                    "clearinghouse endpoint must be a .onion address under strict Tor mode"
                )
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
    ///
    /// Canonical unified `msc1` receivers decode through [`crate::unified_addr`].
    /// Unmigrated prototype Hybrid-PQ strings on the historical `msc1` HRPs
    /// remain accepted so existing callers keep working. Use
    /// [`Self::parse_canonical`] to refuse those prototype strings.
    pub fn parse(raw: &str) -> Result<Self, PaymentUriError> {
        Self::parse_with_policy(raw, RecipientPolicy::Compat)
    }

    /// Parse a `mastercoin:` URI and refuse legacy Hybrid-PQ prototype recipients.
    pub fn parse_canonical(raw: &str) -> Result<Self, PaymentUriError> {
        Self::parse_with_policy(raw, RecipientPolicy::Canonical)
    }

    /// Parse a `mastercoin:` URI whose recipient is a legacy Hybrid-PQ prototype
    /// address still emitted by unmigrated callers.
    pub fn parse_legacy_prototype(raw: &str) -> Result<Self, PaymentUriError> {
        let uri = Self::parse_with_policy(raw, RecipientPolicy::Compat)?;
        if uri.recipient_kind != RecipientKind::ShieldedHybridPq {
            return Err(PaymentUriError::InvalidRecipient(
                "legacy prototype parse requires a Hybrid-PQ prototype recipient".into(),
            ));
        }
        Ok(uri)
    }

    fn parse_with_policy(raw: &str, policy: RecipientPolicy) -> Result<Self, PaymentUriError> {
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
        let (recipient_kind, network) = classify_and_validate_recipient(recipient_raw, policy)?;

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
                let (key, val) =
                    pair.split_once('=')
                        .ok_or_else(|| PaymentUriError::InvalidParameter {
                            key: pair.to_string(),
                            reason: "missing '=' in query pair".into(),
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
        Self::parse_for_network_with_policy(raw, expected_network, RecipientPolicy::Compat)
    }

    /// Canonical parse that also enforces `expected_network`.
    pub fn parse_canonical_for_network(
        raw: &str,
        expected_network: UriNetwork,
    ) -> Result<Self, PaymentUriError> {
        Self::parse_for_network_with_policy(raw, expected_network, RecipientPolicy::Canonical)
    }

    /// Legacy prototype parse that also enforces `expected_network`.
    pub fn parse_legacy_prototype_for_network(
        raw: &str,
        expected_network: UriNetwork,
    ) -> Result<Self, PaymentUriError> {
        let uri = Self::parse_legacy_prototype(raw)?;
        if uri.network != expected_network {
            return Err(PaymentUriError::NetworkMismatch {
                expected: expected_network,
                actual: uri.network,
            });
        }
        Ok(uri)
    }

    fn parse_for_network_with_policy(
        raw: &str,
        expected_network: UriNetwork,
        policy: RecipientPolicy,
    ) -> Result<Self, PaymentUriError> {
        let uri = Self::parse_with_policy(raw, policy)?;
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
        let (kind, net) =
            classify_and_validate_recipient(&self.recipient, RecipientPolicy::Compat)?;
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
    policy: RecipientPolicy,
) -> Result<(RecipientKind, UriNetwork), PaymentUriError> {
    if addr == EXODUS_MAINNET || addr == EXODUS_TESTNET {
        return Err(PaymentUriError::ExodusRecipientForbidden);
    }
    let lower = addr.to_ascii_lowercase();

    if is_retired_or_internal_prefix(&lower) {
        return Err(PaymentUriError::InvalidRecipient(format!(
            "retired or internal address prefix is not a payment URI recipient: {addr}"
        )));
    }

    // Canonical unified private receivers (msc1 / smsc1 / tmsc1 / rmsc1).
    if lower.starts_with("msc1")
        || lower.starts_with("smsc1")
        || lower.starts_with("tmsc1")
        || lower.starts_with("rmsc1")
    {
        match decode_unified_address(addr) {
            Ok(decoded) => {
                return Ok((
                    RecipientKind::StarkPrivate,
                    uri_network_from_unified(decoded.network),
                ));
            }
            Err(unified_err) => {
                if policy == RecipientPolicy::Compat && is_legacy_hybrid_candidate(&lower) {
                    let net = validate_legacy_hybrid_prototype_address(addr)?;
                    return Ok((RecipientKind::ShieldedHybridPq, net));
                }
                return Err(PaymentUriError::InvalidRecipient(format!(
                    "invalid unified address: {unified_err}"
                )));
            }
        }
    }

    // QSB Quantum-Safe Bitcoin addresses (qs1 / qst1 / qsrt1).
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

    // Standard Bitcoin / Omni L1 addresses, including #65 PQSB P2SH vaults.
    let parsed =
        Address::parse(addr).map_err(|e| PaymentUriError::InvalidRecipient(format!("{e}")))?;
    let uri_net = match parsed.network {
        Network::Mainnet => UriNetwork::Mainnet,
        Network::Testnet => UriNetwork::Testnet,
        Network::Regtest => UriNetwork::Regtest,
    };
    Ok((RecipientKind::BitcoinL1, uri_net))
}

fn uri_network_from_unified(net: UnifiedNetwork) -> UriNetwork {
    match net {
        UnifiedNetwork::Mainnet => UriNetwork::Mainnet,
        UnifiedNetwork::Signet => UriNetwork::Signet,
        UnifiedNetwork::Testnet => UriNetwork::Testnet,
        UnifiedNetwork::Regtest => UriNetwork::Regtest,
    }
}

fn is_retired_or_internal_prefix(lower: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "mscp1",
        "smscp1",
        "tmscp1",
        "rmscp1",
        "mscq1",
        "smscq1",
        "tmscq1",
        "rmscq1",
        "mscpool1",
        "smscpool1",
        "tmscpool1",
        "rmscpool1",
    ];
    PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn is_legacy_hybrid_candidate(lower: &str) -> bool {
    // Canonical unified addresses are at most 117 chars. Prototype Hybrid-PQ
    // strings are ~2,012 chars on the historical msc1 / tmsc1 / rmsc1 HRPs.
    lower.len() > crate::unified_addr::MAX_UNIFIED_BECH32M_LEN
        && (lower.starts_with("msc1") || lower.starts_with("tmsc1") || lower.starts_with("rmsc1"))
}

/// Named legacy validator for unmigrated Hybrid-PQ prototype addresses.
///
/// These strings still use the historical `msc1` / `tmsc1` / `rmsc1` HRPs and
/// the 4-byte SHA-256d / SHA3-256 checksums from `mastercoin-shielded`. They
/// are not canonical unified Bech32m addresses.
fn validate_legacy_hybrid_prototype_address(addr: &str) -> Result<UriNetwork, PaymentUriError> {
    if addr.len() < 40 || addr.len() > 2600 {
        return Err(PaymentUriError::InvalidRecipient(
            "invalid shielded address length".into(),
        ));
    }
    let has_lower = addr.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = addr.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(PaymentUriError::InvalidRecipient(
            "mixed-case shielded address".into(),
        ));
    }
    let lower = addr.to_ascii_lowercase();
    let (net, hrp, payload) = if let Some(p) = lower.strip_prefix("rmsc1") {
        (UriNetwork::Regtest, "rmsc", p)
    } else if let Some(p) = lower.strip_prefix("tmsc1") {
        (UriNetwork::Testnet, "tmsc", p)
    } else if let Some(p) = lower.strip_prefix("msc1") {
        (UriNetwork::Mainnet, "msc", p)
    } else {
        return Err(PaymentUriError::InvalidRecipient(
            "invalid shielded HRP".into(),
        ));
    };
    let mut decoded: Vec<u8> = Vec::with_capacity(payload.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in payload.bytes() {
        let v = BECH32_CHARSET.iter().position(|&c| c == b).ok_or_else(|| {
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
        return Err(
            "clearinghouse must be bare host:port without scheme, path, or userinfo".into(),
        );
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
            return Err(
                "DNS label in clearinghouse host must start and end with alphanumeric".into(),
            );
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

    const V0_SIGNET: &str = "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu";
    const V0_MAINNET: &str = "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6";
    const V1_MAINNET: &str = "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ul680km";
    const V0_REGTEST: &str = "rmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sjpr0e8";

    #[test]
    fn roundtrip_universal_stark_multi_rail_uri() {
        let addr = V0_SIGNET.to_string();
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
        assert_eq!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{EXODUS_MAINNET}?asset=1&amount=100")),
            Err(PaymentUriError::ExodusRecipientForbidden)
        );
        assert_eq!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{EXODUS_TESTNET}?asset=1&amount=100")),
            Err(PaymentUriError::ExodusRecipientForbidden)
        );

        let signet_addr = V0_SIGNET;
        let signet_uri = format!("mastercoin:{signet_addr}?asset=1&amount=500");
        assert!(matches!(
            MastercoinPaymentUri::parse_for_network(&signet_uri, UriNetwork::Mainnet),
            Err(PaymentUriError::NetworkMismatch {
                expected: UriNetwork::Mainnet,
                actual: UriNetwork::Signet
            })
        ));

        let dup = format!("mastercoin:{signet_addr}?amount=100&amount=999999999");
        assert!(matches!(
            MastercoinPaymentUri::parse(&dup),
            Err(PaymentUriError::DuplicateParameter(_))
        ));

        assert_eq!(
            MastercoinPaymentUri::parse(&format!("mastercoin://{signet_addr}")),
            Err(PaymentUriError::ForbiddenAuthorityOrFragment)
        );
        assert_eq!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{signet_addr}#frag")),
            Err(PaymentUriError::ForbiddenAuthorityOrFragment)
        );

        assert!(matches!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{signet_addr}?req-foo=1")),
            Err(PaymentUriError::UnknownParameter(_))
        ));

        assert!(matches!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{signet_addr}?memo=hi%0Aevil")),
            Err(PaymentUriError::InvalidParameter { .. })
        ));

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
    fn validates_l1_and_unified_private_recipients() {
        let l1 = MastercoinPaymentUri::parse(
            "mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?asset=1&amount=50000&rails=btc,xmr",
        )
        .expect("l1 mainnet");
        assert_eq!(l1.recipient_kind, RecipientKind::BitcoinL1);
        assert_eq!(l1.network, UriNetwork::Mainnet);
        assert!(l1.network.matches_wire_network(Network::Mainnet));

        let v0 = MastercoinPaymentUri::parse(&format!(
            "mastercoin:{V0_MAINNET}?rails=shielded,xmr,arb-usdt"
        ))
        .expect("unified v0 mainnet");
        assert_eq!(v0.recipient_kind, RecipientKind::StarkPrivate);
        assert_eq!(v0.network, UriNetwork::Mainnet);

        let v1 = MastercoinPaymentUri::parse(&format!("mastercoin:{V1_MAINNET}"))
            .expect("unified v1 mainnet");
        assert_eq!(v1.recipient_kind, RecipientKind::StarkPrivate);
        assert_eq!(v1.network, UriNetwork::Mainnet);

        let mut bad = V0_SIGNET.to_string();
        let last = bad.pop().unwrap();
        bad.push(if last == 'q' { 'p' } else { 'q' });
        assert!(matches!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{bad}")),
            Err(PaymentUriError::InvalidRecipient(_))
        ));
    }

    #[test]
    fn rejects_legacy_pool_and_malformed_unified_payloads() {
        for addr in [
            "mscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s4tsk07",
            "smscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s8ymq8z",
            "tmscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s22y4g4",
            "rmscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9stx38ck",
            "mscq1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uzy3yv0",
            "mscpool1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swgpkk9",
            "msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq09pgzh",
            "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfrq",
            "Msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6",
        ] {
            assert!(
                MastercoinPaymentUri::parse(&format!("mastercoin:{addr}")).is_err(),
                "must refuse {addr}"
            );
        }
        let parsed =
            MastercoinPaymentUri::parse(&format!("mastercoin:{V0_REGTEST}")).expect("v0 regtest");
        assert_eq!(parsed.network, UriNetwork::Regtest);
        assert_eq!(parsed.recipient_kind, RecipientKind::StarkPrivate);
    }

    #[test]
    fn rejects_malformed_onion_hosts_duplicate_rails_and_bidi_spoofing() {
        let addr = V0_SIGNET;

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

        let bogus_onion = MastercoinPaymentUri {
            recipient: addr.to_string(),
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

        let dup_rails = MastercoinPaymentUri {
            recipient: addr.to_string(),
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

        assert!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{addr}?memo=pay%E2%80%AE100"))
                .is_err()
        );
        assert!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{addr}?label=hi%C2%85bob")).is_err()
        );
    }

    #[test]
    fn rejects_forged_unified_bidi_and_onion() {
        assert!(MastercoinPaymentUri::parse(&format!(
            "mastercoin:msc1{}?asset=1&amount=100",
            "q".repeat(60)
        ))
        .is_err());

        let l1 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        assert!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{l1}?label=%E2%80%AEevil")).is_err()
        );
        assert!(
            MastercoinPaymentUri::parse(&format!("mastercoin:{l1}?clearing=.onion:1234")).is_err()
        );
        let mut bare = MastercoinPaymentUri::parse(&format!("mastercoin:{l1}")).unwrap();
        bare.clearinghouse = Some(".onion:1234".to_string());
        assert!(!bare.clearing_is_onion());
        assert!(bare.require_tor_clearing().is_err());
    }
}
