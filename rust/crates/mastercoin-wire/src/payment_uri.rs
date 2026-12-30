//! Cross-rail `mastercoin:` payment URI codec for unified `msc1...` destinations.
//!
//! Normative specification: `doc/mastercoin/CROSS-RAIL-MSC1-ROUTING-SPEC.md`.
//!
//! This is the narrow cross-rail subset (`fallback` / `rfq`). Universal
//! rails / clearinghouse URIs live in [`crate::uri`]. Both codecs decode
//! canonical private destinations only through [`crate::unified_addr`].
//! Legacy Hybrid-PQ prototype strings are not accepted here.
//!
//! Parses and encodes:
//! `mastercoin:<msc1_addr>?fallback=<l1_addr>&amount=<...>&asset=<...>&rfq=<...>`
//!
//! Fail-closed invariants:
//! - Primary destination MUST decode via [`crate::unified_addr`].
//! - Optional `fallback=` MUST be a P2PKH or P2SH address whose parsed network
//!   matches the primary unified HRP. Native witness fallbacks are rejected.
//! - Exodus `hash160` is rejected under P2PKH or P2SH.
//! - Duplicate, unknown, empty, or percent-encoded query fields are rejected.
//! - Non-ASCII, whitespace, control characters, fragments, and `mastercoin://` are rejected.
//! - The codec does not bind `rfq=` or `fallback=` to the primary recipient.

use std::fmt;

use crate::address::{Address, AddressKind, Network};
use crate::unified_addr::{decode_unified_address, UnifiedAddress, UnifiedNetwork};

/// Maximum accepted URI length in bytes.
pub const MAX_MSC1_PAYMENT_URI_LEN: usize = 512;
/// Minimum `rfq=` hex length (16 bytes).
pub const MIN_RFQ_HEX_LEN: usize = 32;
/// Maximum `rfq=` hex length (64 bytes).
pub const MAX_RFQ_HEX_LEN: usize = 128;

/// Mainnet Exodus `hash160` (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`).
const EXODUS_HASH160_MAINNET: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];
/// Testnet-family Exodus `hash160` (`mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`).
const EXODUS_HASH160_TESTNET: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];

/// Errors produced when parsing or encoding a cross-rail `mastercoin:` URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msc1UriError {
    Empty,
    TooLong,
    InvalidCharacters,
    InvalidScheme,
    ForbiddenAuthorityOrFragment,
    InvalidRecipient(String),
    InvalidFallback(String),
    WitnessFallbackForbidden,
    ExodusFallbackForbidden,
    NetworkMismatch {
        primary: UnifiedNetwork,
        fallback: String,
    },
    ExpectedNetworkMismatch {
        expected: UnifiedNetwork,
        actual: UnifiedNetwork,
    },
    DuplicateParameter(String),
    UnknownParameter(String),
    InvalidParameter {
        key: String,
        reason: String,
    },
}

impl fmt::Display for Msc1UriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "payment URI is empty"),
            Self::TooLong => write!(f, "payment URI exceeds {} bytes", MAX_MSC1_PAYMENT_URI_LEN),
            Self::InvalidCharacters => {
                write!(
                    f,
                    "payment URI contains whitespace, control, or non-ASCII characters"
                )
            }
            Self::InvalidScheme => write!(f, "payment URI must start with 'mastercoin:'"),
            Self::ForbiddenAuthorityOrFragment => {
                write!(
                    f,
                    "payment URI must not contain '//' authority or '#' fragment"
                )
            }
            Self::InvalidRecipient(r) => write!(f, "invalid unified recipient address: {r}"),
            Self::InvalidFallback(r) => write!(f, "invalid fallback L1 address: {r}"),
            Self::WitnessFallbackForbidden => write!(
                f,
                "native witness fallback addresses are forbidden; use P2PKH or P2SH"
            ),
            Self::ExodusFallbackForbidden => {
                write!(f, "Exodus hash160 is forbidden as a fallback L1 address")
            }
            Self::NetworkMismatch { primary, fallback } => write!(
                f,
                "fallback L1 address '{fallback}' does not match primary network {primary}"
            ),
            Self::ExpectedNetworkMismatch { expected, actual } => write!(
                f,
                "URI primary network {actual} does not match expected network {expected}"
            ),
            Self::DuplicateParameter(k) => write!(f, "duplicate query parameter '{k}'"),
            Self::UnknownParameter(k) => write!(f, "unknown or unsupported query parameter '{k}'"),
            Self::InvalidParameter { key, reason } => {
                write!(f, "invalid query parameter '{key}': {reason}")
            }
        }
    }
}

impl std::error::Error for Msc1UriError {}

/// Parsed and validated cross-rail payment URI targeting a unified `msc1...` address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentUri {
    /// Canonical lowercase unified recipient (`msc1` / `smsc1` / `tmsc1` / `rmsc1`).
    pub recipient: String,
    /// Decoded unified address (network + receiver payload).
    pub unified: UnifiedAddress,
    /// Optional classical P2PKH/P2SH L1 fallback for legacy wallets.
    pub fallback: Option<String>,
    /// Optional exact atomic amount (`1..=i64::MAX`).
    pub amount_atomic: Option<u64>,
    /// Optional Mastercoin property ID (`0` = BTC). `None` means unspecified.
    pub asset_id: Option<u32>,
    /// Optional opaque lowercase hex token. Not bound to a quote by this codec.
    pub rfq: Option<String>,
}

impl PaymentUri {
    /// Network of the primary unified recipient.
    pub fn network(&self) -> UnifiedNetwork {
        self.unified.network
    }
}

/// Parse and validate a `mastercoin:<msc1...>` URI.
pub fn parse_mastercoin_uri(raw: &str) -> Result<PaymentUri, Msc1UriError> {
    if raw.is_empty() {
        return Err(Msc1UriError::Empty);
    }
    if raw.len() > MAX_MSC1_PAYMENT_URI_LEN {
        return Err(Msc1UriError::TooLong);
    }
    if raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(Msc1UriError::InvalidCharacters);
    }
    if raw.contains('#') {
        return Err(Msc1UriError::ForbiddenAuthorityOrFragment);
    }
    let colon = raw.find(':').ok_or(Msc1UriError::InvalidScheme)?;
    if !raw[..colon].eq_ignore_ascii_case("mastercoin") {
        return Err(Msc1UriError::InvalidScheme);
    }
    let rest = &raw[colon + 1..];
    if rest.starts_with("//") {
        return Err(Msc1UriError::ForbiddenAuthorityOrFragment);
    }

    let (recipient_raw, query_opt) = match rest.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (rest, None),
    };
    if recipient_raw.is_empty() {
        return Err(Msc1UriError::InvalidRecipient("empty recipient".into()));
    }

    let unified = decode_unified_address(recipient_raw)
        .map_err(|e| Msc1UriError::InvalidRecipient(e.to_string()))?;
    let recipient = unified
        .encode()
        .map_err(|e| Msc1UriError::InvalidRecipient(e.to_string()))?;

    let mut uri = PaymentUri {
        recipient,
        unified,
        fallback: None,
        amount_atomic: None,
        asset_id: None,
        rfq: None,
    };

    if let Some(query) = query_opt {
        if query.is_empty() {
            return Err(Msc1UriError::InvalidParameter {
                key: String::new(),
                reason: "trailing '?' with empty query string".into(),
            });
        }
        if query.starts_with('&') || query.ends_with('&') || query.contains("&&") {
            return Err(Msc1UriError::InvalidParameter {
                key: String::new(),
                reason: "empty query pair".into(),
            });
        }
        let mut seen_keys: Vec<&str> = Vec::new();
        for pair in query.split('&') {
            let (key, val) =
                pair.split_once('=')
                    .ok_or_else(|| Msc1UriError::InvalidParameter {
                        key: pair.to_string(),
                        reason: "missing '=' in query pair".into(),
                    })?;
            if key.is_empty() || val.is_empty() {
                return Err(Msc1UriError::InvalidParameter {
                    key: key.to_string(),
                    reason: "empty query key or value".into(),
                });
            }
            if key.bytes().any(|b| !b.is_ascii_lowercase() && b != b'-') {
                return Err(Msc1UriError::InvalidParameter {
                    key: key.to_string(),
                    reason: "query keys must be lowercase ASCII".into(),
                });
            }
            if val.contains('%') {
                return Err(Msc1UriError::InvalidParameter {
                    key: key.to_string(),
                    reason: "percent-encoding is forbidden in this field".into(),
                });
            }
            if seen_keys.iter().any(|&k| k.eq_ignore_ascii_case(key)) {
                return Err(Msc1UriError::DuplicateParameter(key.to_string()));
            }
            seen_keys.push(key);

            match key {
                "fallback" => {
                    uri.fallback = Some(validate_fallback(val, uri.unified.network)?);
                }
                "amount" => {
                    let amt =
                        parse_strict_u64(val).ok_or_else(|| Msc1UriError::InvalidParameter {
                            key: "amount".into(),
                            reason: "expected canonical unsigned 64-bit atomic integer".into(),
                        })?;
                    if amt == 0 || amt > i64::MAX as u64 {
                        return Err(Msc1UriError::InvalidParameter {
                            key: "amount".into(),
                            reason: "amount must be in 1..=i64::MAX".into(),
                        });
                    }
                    uri.amount_atomic = Some(amt);
                }
                "asset" => {
                    let id =
                        parse_strict_u32(val).ok_or_else(|| Msc1UriError::InvalidParameter {
                            key: "asset".into(),
                            reason: "expected canonical unsigned 32-bit integer".into(),
                        })?;
                    uri.asset_id = Some(id);
                }
                "rfq" => {
                    uri.rfq = Some(validate_rfq(val)?);
                }
                other => return Err(Msc1UriError::UnknownParameter(other.to_string())),
            }
        }
    }

    Ok(uri)
}

/// Parse a URI and require that the primary unified address belongs to `expected`.
pub fn parse_mastercoin_uri_for(
    raw: &str,
    expected: UnifiedNetwork,
) -> Result<PaymentUri, Msc1UriError> {
    let uri = parse_mastercoin_uri(raw)?;
    if uri.unified.network != expected {
        return Err(Msc1UriError::ExpectedNetworkMismatch {
            expected,
            actual: uri.unified.network,
        });
    }
    Ok(uri)
}

/// Encode a [`PaymentUri`] into canonical `mastercoin:<recipient>[?...]` form.
pub fn encode_mastercoin_uri(uri: &PaymentUri) -> Result<String, Msc1UriError> {
    let decoded = decode_unified_address(&uri.recipient)
        .map_err(|e| Msc1UriError::InvalidRecipient(e.to_string()))?;
    if decoded != uri.unified {
        return Err(Msc1UriError::InvalidRecipient(
            "recipient metadata does not match address".into(),
        ));
    }
    let canonical = decoded
        .encode()
        .map_err(|e| Msc1UriError::InvalidRecipient(e.to_string()))?;

    let mut out = format!("mastercoin:{canonical}");
    let mut params: Vec<String> = Vec::new();
    if let Some(ref fallback) = uri.fallback {
        let validated = validate_fallback(fallback, decoded.network)?;
        params.push(format!("fallback={validated}"));
    }
    if let Some(amt) = uri.amount_atomic {
        if amt == 0 || amt > i64::MAX as u64 {
            return Err(Msc1UriError::InvalidParameter {
                key: "amount".into(),
                reason: "amount must be in 1..=i64::MAX".into(),
            });
        }
        params.push(format!("amount={amt}"));
    }
    if let Some(asset) = uri.asset_id {
        params.push(format!("asset={asset}"));
    }
    if let Some(ref rfq) = uri.rfq {
        let validated = validate_rfq(rfq)?;
        params.push(format!("rfq={validated}"));
    }
    if !params.is_empty() {
        out.push('?');
        out.push_str(&params.join("&"));
    }
    if out.len() > MAX_MSC1_PAYMENT_URI_LEN {
        return Err(Msc1UriError::TooLong);
    }
    Ok(out)
}

fn validate_fallback(addr: &str, primary: UnifiedNetwork) -> Result<String, Msc1UriError> {
    if addr.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(Msc1UriError::InvalidFallback(
            "fallback contains whitespace, control, or non-ASCII characters".into(),
        ));
    }
    let parsed = Address::parse(addr).map_err(|e| Msc1UriError::InvalidFallback(e.to_string()))?;
    if is_native_witness(&parsed) {
        return Err(Msc1UriError::WitnessFallbackForbidden);
    }
    if is_exodus_hash160(&parsed) {
        return Err(Msc1UriError::ExodusFallbackForbidden);
    }
    if !fallback_network_compatible(primary, parsed.network) {
        return Err(Msc1UriError::NetworkMismatch {
            primary,
            fallback: addr.to_string(),
        });
    }
    Ok(parsed.encode())
}

fn is_native_witness(parsed: &Address) -> bool {
    matches!(
        parsed.kind,
        AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_)
    )
}

fn address_hash160(parsed: &Address) -> Option<[u8; 20]> {
    match parsed.kind {
        AddressKind::P2pkh(h) | AddressKind::P2sh(h) | AddressKind::P2wpkh(h) => Some(h),
        AddressKind::P2wsh(_) | AddressKind::P2tr(_) => None,
    }
}

fn is_exodus_hash160(parsed: &Address) -> bool {
    match address_hash160(parsed) {
        Some(h) => h == EXODUS_HASH160_MAINNET || h == EXODUS_HASH160_TESTNET,
        None => false,
    }
}

fn fallback_network_compatible(primary: UnifiedNetwork, l1: Network) -> bool {
    match (primary, l1) {
        (UnifiedNetwork::Mainnet, Network::Mainnet) => true,
        (UnifiedNetwork::Signet | UnifiedNetwork::Testnet, Network::Testnet) => true,
        // Address::parse currently reports Regtest Base58 (`m`/`n`/`2`) as Testnet.
        (UnifiedNetwork::Regtest, Network::Testnet | Network::Regtest) => true,
        _ => false,
    }
}

fn validate_rfq(val: &str) -> Result<String, Msc1UriError> {
    if val.len() < MIN_RFQ_HEX_LEN || val.len() > MAX_RFQ_HEX_LEN || val.len() % 2 != 0 {
        return Err(Msc1UriError::InvalidParameter {
            key: "rfq".into(),
            reason: format!(
                "rfq must be lowercase hex of even length {MIN_RFQ_HEX_LEN}..={MAX_RFQ_HEX_LEN}"
            ),
        });
    }
    if !val.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Msc1UriError::InvalidParameter {
            key: "rfq".into(),
            reason: "rfq must be lowercase hex".into(),
        });
    }
    Ok(val.to_string())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::{Address, AddressKind, Network};
    use crate::unified_addr::{encode_unified_address, UnifiedNetwork, UnifiedReceiver};

    const V0_MAINNET: &str = "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6";
    const V0_SIGNET: &str = "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu";
    const V0_TESTNET: &str = "tmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sgclhu0";
    const V0_REGTEST: &str = "rmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sjpr0e8";
    const V1_MAINNET: &str = "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ul680km";
    const EXODUS_MAINNET: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
    const EXODUS_TESTNET: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";

    fn sample_pk() -> [u8; 33] {
        let mut pk = [0x02u8; 33];
        pk[32] = 0x01;
        pk
    }

    fn l1_p2pkh(network: Network) -> String {
        Address::p2pkh_from_pubkey(&sample_pk(), network).encode()
    }

    fn l1_p2sh(network: Network) -> String {
        Address::p2sh_p2wpkh_from_pubkey(&sample_pk(), network).encode()
    }

    fn l1_p2wpkh(network: Network) -> String {
        Address::p2wpkh_from_pubkey(&sample_pk(), network).encode()
    }

    fn l1_p2tr(network: Network) -> String {
        Address::p2tr_from_xonly(&[0x11u8; 32], network).encode()
    }

    fn sample_rfq() -> &'static str {
        "00112233445566778899aabbccddeeff"
    }

    #[test]
    fn roundtrip_bare_and_full_canonical_uri() {
        let parsed = parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}")).expect("bare");
        assert_eq!(parsed.recipient, V0_MAINNET);
        assert_eq!(parsed.network(), UnifiedNetwork::Mainnet);
        assert!(parsed.fallback.is_none());
        assert!(parsed.asset_id.is_none());
        assert_eq!(
            encode_mastercoin_uri(&parsed).unwrap(),
            format!("mastercoin:{V0_MAINNET}")
        );

        let fallback = l1_p2sh(Network::Mainnet);
        assert!(fallback.starts_with('3'));
        let raw = format!(
            "mastercoin:{V1_MAINNET}?fallback={fallback}&amount=100000000&asset=1&rfq={}",
            sample_rfq()
        );
        let full = parse_mastercoin_uri(&raw).expect("full");
        assert_eq!(full.fallback.as_deref(), Some(fallback.as_str()));
        assert_eq!(full.amount_atomic, Some(100_000_000));
        assert_eq!(full.asset_id, Some(1));
        assert_eq!(full.rfq.as_deref(), Some(sample_rfq()));
        let encoded = encode_mastercoin_uri(&full).unwrap();
        assert_eq!(encoded, raw);
        assert_eq!(parse_mastercoin_uri(&encoded).unwrap(), full);
    }

    #[test]
    fn accepts_same_network_p2pkh_p2sh_fallbacks_for_all_four_networks() {
        let cases = [
            (
                V0_MAINNET,
                l1_p2pkh(Network::Mainnet),
                UnifiedNetwork::Mainnet,
            ),
            (
                V0_MAINNET,
                l1_p2sh(Network::Mainnet),
                UnifiedNetwork::Mainnet,
            ),
            (V0_SIGNET, l1_p2sh(Network::Testnet), UnifiedNetwork::Signet),
            (
                V0_SIGNET,
                l1_p2pkh(Network::Testnet),
                UnifiedNetwork::Signet,
            ),
            (
                V0_TESTNET,
                l1_p2pkh(Network::Testnet),
                UnifiedNetwork::Testnet,
            ),
            (
                V0_REGTEST,
                l1_p2sh(Network::Testnet),
                UnifiedNetwork::Regtest,
            ),
            (
                V0_REGTEST,
                l1_p2pkh(Network::Testnet),
                UnifiedNetwork::Regtest,
            ),
        ];
        for (primary, fallback, net) in cases {
            let uri =
                parse_mastercoin_uri_for(&format!("mastercoin:{primary}?fallback={fallback}"), net)
                    .unwrap_or_else(|e| panic!("{primary} + {fallback} should parse: {e}"));
            assert_eq!(uri.fallback.as_deref(), Some(fallback.as_str()));
        }
    }

    #[test]
    fn rejects_native_witness_fallbacks_on_parse_and_encode() {
        let mainnet_p2wpkh = l1_p2wpkh(Network::Mainnet);
        let mainnet_p2tr = l1_p2tr(Network::Mainnet);
        let test_p2wpkh = l1_p2wpkh(Network::Testnet);
        let test_p2tr = l1_p2tr(Network::Testnet);
        let regtest_p2wpkh = l1_p2wpkh(Network::Regtest);
        let regtest_p2tr = l1_p2tr(Network::Regtest);

        let rejected = [
            format!("mastercoin:{V0_MAINNET}?fallback={mainnet_p2wpkh}&asset=1"),
            format!("mastercoin:{V0_MAINNET}?fallback={mainnet_p2tr}&asset=1"),
            format!("mastercoin:{V0_SIGNET}?fallback={test_p2wpkh}"),
            format!("mastercoin:{V0_SIGNET}?fallback={test_p2tr}"),
            format!("mastercoin:{V0_TESTNET}?fallback={test_p2wpkh}"),
            format!("mastercoin:{V0_REGTEST}?fallback={regtest_p2wpkh}"),
            format!("mastercoin:{V0_REGTEST}?fallback={regtest_p2tr}"),
        ];
        for raw in rejected {
            assert_eq!(
                parse_mastercoin_uri(&raw),
                Err(Msc1UriError::WitnessFallbackForbidden),
                "parse must reject witness fallback {raw}"
            );
        }

        let mut uri = parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?asset=1")).unwrap();
        uri.fallback = Some(mainnet_p2wpkh);
        assert_eq!(
            encode_mastercoin_uri(&uri),
            Err(Msc1UriError::WitnessFallbackForbidden)
        );
        uri.fallback = Some(mainnet_p2tr);
        assert_eq!(
            encode_mastercoin_uri(&uri),
            Err(Msc1UriError::WitnessFallbackForbidden)
        );
    }

    #[test]
    fn rejects_cross_network_fallback_mismatches() {
        let signet_p2sh = l1_p2sh(Network::Testnet);
        assert!(signet_p2sh.starts_with('2'));
        let mainnet_p2pkh = l1_p2pkh(Network::Mainnet);
        let mainnet_p2sh = l1_p2sh(Network::Mainnet);

        let mismatches = [
            format!("mastercoin:{V0_MAINNET}?fallback={signet_p2sh}"),
            format!("mastercoin:{V0_SIGNET}?fallback={mainnet_p2pkh}"),
            format!("mastercoin:{V0_SIGNET}?fallback={mainnet_p2sh}"),
            format!("mastercoin:{V0_TESTNET}?fallback={mainnet_p2pkh}"),
            format!("mastercoin:{V0_REGTEST}?fallback={mainnet_p2sh}"),
        ];
        for raw in mismatches {
            assert!(
                matches!(
                    parse_mastercoin_uri(&raw),
                    Err(Msc1UriError::NetworkMismatch { .. })
                ),
                "expected network mismatch for {raw}"
            );
        }
    }

    #[test]
    fn rejects_malformed_duplicate_unknown_and_non_ascii() {
        let fallback = l1_p2pkh(Network::Mainnet);

        assert_eq!(parse_mastercoin_uri(""), Err(Msc1UriError::Empty));
        assert!(matches!(
            parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?amount=1&amount=2")),
            Err(Msc1UriError::DuplicateParameter(_))
        ));
        assert!(matches!(
            parse_mastercoin_uri(&format!(
                "mastercoin:{V0_MAINNET}?fallback={fallback}&fallback={fallback}"
            )),
            Err(Msc1UriError::DuplicateParameter(_))
        ));
        assert!(matches!(
            parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?memo=hi")),
            Err(Msc1UriError::UnknownParameter(_))
        ));
        assert!(matches!(
            parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?req-foo=1")),
            Err(Msc1UriError::UnknownParameter(_))
        ));
        assert!(parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?amount=01")).is_err());
        assert!(parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?amount=0")).is_err());
        assert!(parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?asset=")).is_err());
        assert!(parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?")).is_err());
        assert!(parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?amount=1&")).is_err());
        assert!(parse_mastercoin_uri(&format!(" mastercoin:{V0_MAINNET}")).is_err());
        assert!(parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}\n")).is_err());
        assert!(parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?rfq=0011")).is_err());
        assert!(parse_mastercoin_uri(&format!(
            "mastercoin:{V0_MAINNET}?rfq=00112233445566778899AABBCCDDEEFF"
        ))
        .is_err());
        assert_eq!(
            parse_mastercoin_uri(&format!("mastercoin://{V0_MAINNET}")),
            Err(Msc1UriError::ForbiddenAuthorityOrFragment)
        );
        assert_eq!(
            parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}#frag")),
            Err(Msc1UriError::ForbiddenAuthorityOrFragment)
        );
        assert!(parse_mastercoin_uri(&format!("bitcoin:{V0_MAINNET}")).is_err());
        assert!(parse_mastercoin_uri("mastercoin:msc1qqqq").is_err());
        assert!(parse_mastercoin_uri(&format!(
            "mastercoin:{}",
            V0_MAINNET.to_ascii_uppercase().replacen('M', "m", 1)
        ))
        .is_err());
        assert_eq!(
            parse_mastercoin_uri(&format!(
                "mastercoin:{V0_MAINNET}?fallback={fallback}\u{00}"
            )),
            Err(Msc1UriError::InvalidCharacters)
        );
        assert_eq!(
            parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?\u{202e}amount=1")),
            Err(Msc1UriError::InvalidCharacters)
        );
        assert!(
            parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?fallback={}%20", fallback))
                .is_err()
        );
    }

    #[test]
    fn rejects_exodus_hash160_under_p2pkh_and_p2sh() {
        assert_eq!(
            parse_mastercoin_uri(&format!(
                "mastercoin:{V0_MAINNET}?fallback={EXODUS_MAINNET}"
            )),
            Err(Msc1UriError::ExodusFallbackForbidden)
        );
        assert_eq!(
            parse_mastercoin_uri(&format!("mastercoin:{V0_SIGNET}?fallback={EXODUS_TESTNET}")),
            Err(Msc1UriError::ExodusFallbackForbidden)
        );

        let exodus_p2sh_main = Address {
            network: Network::Mainnet,
            kind: AddressKind::P2sh(EXODUS_HASH160_MAINNET),
        }
        .encode();
        assert!(exodus_p2sh_main.starts_with('3'));
        assert_eq!(
            parse_mastercoin_uri(&format!(
                "mastercoin:{V0_MAINNET}?fallback={exodus_p2sh_main}"
            )),
            Err(Msc1UriError::ExodusFallbackForbidden)
        );

        let exodus_p2sh_test = Address {
            network: Network::Testnet,
            kind: AddressKind::P2sh(EXODUS_HASH160_TESTNET),
        }
        .encode();
        assert!(exodus_p2sh_test.starts_with('2'));
        assert_eq!(
            parse_mastercoin_uri(&format!(
                "mastercoin:{V0_SIGNET}?fallback={exodus_p2sh_test}"
            )),
            Err(Msc1UriError::ExodusFallbackForbidden)
        );

        let mut uri = parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}")).unwrap();
        uri.fallback = Some(exodus_p2sh_main);
        assert_eq!(
            encode_mastercoin_uri(&uri),
            Err(Msc1UriError::ExodusFallbackForbidden)
        );
    }

    #[test]
    fn rejects_legacy_prefixes_and_wrong_network_parse_for() {
        assert!(parse_mastercoin_uri(
            "mastercoin:mscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s4tsk07"
        )
        .is_err());
        assert!(
            parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?fallback={V0_MAINNET}"))
                .is_err()
        );

        assert_eq!(
            parse_mastercoin_uri_for(&format!("mastercoin:{V0_SIGNET}"), UnifiedNetwork::Mainnet),
            Err(Msc1UriError::ExpectedNetworkMismatch {
                expected: UnifiedNetwork::Mainnet,
                actual: UnifiedNetwork::Signet,
            })
        );
    }

    #[test]
    fn encode_rejects_tampered_metadata_and_cross_network_fallback() {
        let mut uri = parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}")).unwrap();
        uri.fallback = Some(l1_p2sh(Network::Testnet));
        assert!(encode_mastercoin_uri(&uri).is_err());

        let mut bad = parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}")).unwrap();
        bad.recipient = V0_SIGNET.to_string();
        assert!(encode_mastercoin_uri(&bad).is_err());

        let upper =
            parse_mastercoin_uri(&format!("mastercoin:{}", V0_MAINNET.to_ascii_uppercase()))
                .expect("uppercase QR parity");
        assert_eq!(
            encode_mastercoin_uri(&upper).unwrap(),
            format!("mastercoin:{V0_MAINNET}")
        );
    }

    #[test]
    fn query_parameter_order_is_accepted_and_canonicalized() {
        let fallback = l1_p2pkh(Network::Mainnet);
        let raw = format!(
            "MASTERCOIN:{V0_MAINNET}?rfq={}&asset=31&amount=50&fallback={fallback}",
            sample_rfq()
        );
        let parsed = parse_mastercoin_uri(&raw).expect("unordered");
        let encoded = encode_mastercoin_uri(&parsed).unwrap();
        assert_eq!(
            encoded,
            format!(
                "mastercoin:{V0_MAINNET}?fallback={fallback}&amount=50&asset=31&rfq={}",
                sample_rfq()
            )
        );
    }

    #[test]
    fn amount_bounds_and_uri_length_cap() {
        let min = parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?amount=1")).unwrap();
        assert_eq!(min.amount_atomic, Some(1));
        let max =
            parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}?amount={}", i64::MAX)).unwrap();
        assert_eq!(max.amount_atomic, Some(i64::MAX as u64));
        assert!(parse_mastercoin_uri(&format!(
            "mastercoin:{V0_MAINNET}?amount={}",
            (i64::MAX as u64) + 1
        ))
        .is_err());

        let mut over = parse_mastercoin_uri(&format!("mastercoin:{V0_MAINNET}")).unwrap();
        over.amount_atomic = Some(0);
        assert!(encode_mastercoin_uri(&over).is_err());
        over.amount_atomic = Some((i64::MAX as u64) + 1);
        assert!(encode_mastercoin_uri(&over).is_err());

        let too_long = format!(
            "mastercoin:{V0_MAINNET}{}",
            "a".repeat(MAX_MSC1_PAYMENT_URI_LEN)
        );
        assert!(too_long.len() > MAX_MSC1_PAYMENT_URI_LEN);
        assert_eq!(parse_mastercoin_uri(&too_long), Err(Msc1UriError::TooLong));

        let at_cap = "x".repeat(MAX_MSC1_PAYMENT_URI_LEN);
        assert_eq!(at_cap.len(), MAX_MSC1_PAYMENT_URI_LEN);
        assert_ne!(parse_mastercoin_uri(&at_cap), Err(Msc1UriError::TooLong));
        let over_cap = "x".repeat(MAX_MSC1_PAYMENT_URI_LEN + 1);
        assert_eq!(parse_mastercoin_uri(&over_cap), Err(Msc1UriError::TooLong));
    }

    #[test]
    fn v0_and_v1_unified_receivers_roundtrip_on_all_networks() {
        let pk_hash = {
            let mut out = [0u8; 32];
            for (i, limb) in [11u32, 22, 33, 44, 55, 66, 77, 88].into_iter().enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&limb.to_be_bytes());
            }
            out
        };
        for network in UnifiedNetwork::ALL {
            let addr =
                encode_unified_address(network, &UnifiedReceiver::ShieldedStarkV0 { pk_hash })
                    .unwrap();
            let parsed = parse_mastercoin_uri_for(&format!("mastercoin:{addr}"), network).unwrap();
            assert_eq!(parsed.recipient, addr);
        }
    }

    #[test]
    fn error_variants_implement_display_and_std_error() {
        let errors = [
            Msc1UriError::Empty,
            Msc1UriError::TooLong,
            Msc1UriError::InvalidCharacters,
            Msc1UriError::InvalidScheme,
            Msc1UriError::ForbiddenAuthorityOrFragment,
            Msc1UriError::InvalidRecipient("x".into()),
            Msc1UriError::InvalidFallback("x".into()),
            Msc1UriError::WitnessFallbackForbidden,
            Msc1UriError::ExodusFallbackForbidden,
            Msc1UriError::NetworkMismatch {
                primary: UnifiedNetwork::Mainnet,
                fallback: "2xxx".into(),
            },
            Msc1UriError::ExpectedNetworkMismatch {
                expected: UnifiedNetwork::Mainnet,
                actual: UnifiedNetwork::Signet,
            },
            Msc1UriError::DuplicateParameter("amount".into()),
            Msc1UriError::UnknownParameter("memo".into()),
            Msc1UriError::InvalidParameter {
                key: "amount".into(),
                reason: "bad".into(),
            },
        ];
        for err in errors {
            let msg = err.to_string();
            assert!(!msg.is_empty());
            let dyn_err: &dyn std::error::Error = &err;
            assert_eq!(dyn_err.to_string(), msg);
        }
    }
}
