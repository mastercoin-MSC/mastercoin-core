//! Typed rails, assets, and address-format validation.

use crate::error::RouterError;

/// Maximum address / invoice string length accepted by the router.
pub const MAX_ADDRESS_LEN: usize = 512;
/// Maximum asset symbol length.
pub const MAX_SYMBOL_LEN: usize = 32;

/// Settlement / receive rail.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rail {
    MastercoinShielded,
    BitcoinL1,
    BitcoinLightning,
    Monero,
    EthereumErc20,
    Aleo,
    Solana,
    /// Extensible rail identified by a stable numeric id (`>= 1`).
    Custom(u32),
}

impl Rail {
    /// Stable one-byte tag used in domain-separated derivation.
    pub fn tag(&self) -> u8 {
        match self {
            Self::MastercoinShielded => 0x01,
            Self::BitcoinL1 => 0x02,
            Self::BitcoinLightning => 0x03,
            Self::Monero => 0x04,
            Self::EthereumErc20 => 0x05,
            Self::Aleo => 0x06,
            Self::Solana => 0x07,
            Self::Custom(_) => 0xff,
        }
    }

    /// Custom rail id, or `0` for builtin rails.
    pub fn custom_id(&self) -> u32 {
        match self {
            Self::Custom(id) => *id,
            _ => 0,
        }
    }

    /// Canonical short name used in docs, JSON, and errors.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MastercoinShielded => "mastercoin-shielded",
            Self::BitcoinL1 => "bitcoin-l1",
            Self::BitcoinLightning => "bitcoin-lightning",
            Self::Monero => "monero",
            Self::EthereumErc20 => "ethereum-erc20",
            Self::Aleo => "aleo",
            Self::Solana => "solana",
            Self::Custom(_) => "custom",
        }
    }

    /// Native gas / settlement ticker for the rail.
    pub fn native_symbol(&self) -> &'static str {
        match self {
            Self::MastercoinShielded => "MSC",
            Self::BitcoinL1 | Self::BitcoinLightning => "BTC",
            Self::Monero => "XMR",
            Self::EthereumErc20 => "ETH",
            Self::Aleo => "ALEO",
            Self::Solana => "SOL",
            Self::Custom(_) => "CUSTOM",
        }
    }
}

/// Asset identifier bound to a rail.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetId {
    pub rail: Rail,
    pub symbol: String,
}

impl AssetId {
    /// Construct and validate an asset id.
    pub fn new(
        rail: Rail,
        symbol: impl Into<String>,
        trustless_only: bool,
    ) -> Result<Self, RouterError> {
        let symbol = symbol.into();
        let asset = Self { rail, symbol };
        asset.validate(trustless_only)?;
        Ok(asset)
    }

    /// Validate symbol charset and, when requested, reject wrapped shortcuts.
    pub fn validate(&self, trustless_only: bool) -> Result<(), RouterError> {
        if self.symbol.is_empty() || self.symbol.len() > MAX_SYMBOL_LEN {
            return Err(RouterError::InvalidAsset {
                reason: "symbol length out of range".to_string(),
            });
        }
        if !self
            .symbol
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
        {
            return Err(RouterError::InvalidAsset {
                reason: "symbol contains illegal characters".to_string(),
            });
        }
        if trustless_only && is_custodial_wrapped_symbol(&self.symbol) {
            return Err(RouterError::CustodialWrappedAsset {
                symbol: self.symbol.clone(),
            });
        }
        Ok(())
    }
}

/// Returns true when `symbol` names a custodial wrapped IOU.
pub fn is_custodial_wrapped_symbol(symbol: &str) -> bool {
    let upper = symbol.to_ascii_uppercase();
    if upper.contains("WRAPPED") || upper.contains("CUSTODIAL") {
        return true;
    }
    matches!(
        upper.as_str(),
        "WXMR"
            | "W-XMR"
            | "WBTC"
            | "W-BTC"
            | "WETH"
            | "W-ETH"
            | "RENBTC"
            | "HBTC"
            | "TBTC"
            | "RENZEC"
            | "WBNB"
            | "WSOL"
    )
}

/// Validated rail address or invoice.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RailAddress {
    pub rail: Rail,
    pub value: String,
}

impl RailAddress {
    /// Parse and validate `value` for `rail`.
    pub fn parse(
        rail: Rail,
        value: impl Into<String>,
        trustless_only: bool,
    ) -> Result<Self, RouterError> {
        let addr = Self {
            rail,
            value: value.into(),
        };
        addr.validate(trustless_only)?;
        Ok(addr)
    }

    /// Format-check the address. Wrapped tickers embedded in the string are
    /// rejected when `trustless_only` is set.
    pub fn validate(&self, trustless_only: bool) -> Result<(), RouterError> {
        if self.value.is_empty() || self.value.len() > MAX_ADDRESS_LEN {
            return Err(invalid(&self.rail, "empty or oversized address"));
        }
        if self
            .value
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20)
        {
            return Err(invalid(&self.rail, "whitespace or control character"));
        }
        if trustless_only {
            let upper = self.value.to_ascii_uppercase();
            if upper.contains("WXMR")
                || upper.contains("WRAPPED")
                || upper.contains("CUSTODIAL")
                || upper.starts_with("WBTC")
            {
                return Err(RouterError::CustodialWrappedAsset {
                    symbol: self.value.clone(),
                });
            }
        }
        match &self.rail {
            Rail::MastercoinShielded => validate_msc1(&self.value),
            Rail::BitcoinL1 => validate_btc(&self.value),
            Rail::BitcoinLightning => validate_lightning(&self.value),
            Rail::Monero => validate_xmr(&self.value),
            Rail::EthereumErc20 => validate_eth(&self.value),
            Rail::Aleo => validate_aleo(&self.value),
            Rail::Solana => validate_solana(&self.value),
            Rail::Custom(id) => {
                if *id == 0 {
                    return Err(invalid(&self.rail, "custom rail id must be >= 1"));
                }
                if self.value.len() < 4 {
                    return Err(invalid(&self.rail, "custom address too short"));
                }
                Ok(())
            }
        }
    }
}

fn invalid(rail: &Rail, reason: &str) -> RouterError {
    RouterError::InvalidAddress {
        rail: rail.as_str().to_string(),
        reason: reason.to_string(),
    }
}

fn is_bech32_charset(s: &str) -> bool {
    s.bytes().all(|b| {
        matches!(
            b,
            b'0'..=b'9'
                | b'a'
                | b'c'..=b'h'
                | b'j'
                | b'k'
                | b'm'
                | b'n'
                | b'p'..=b'z'
        )
    })
}

fn validate_msc1(value: &str) -> Result<(), RouterError> {
    let rail = Rail::MastercoinShielded;
    let lower = value.to_ascii_lowercase();
    if value != lower {
        return Err(invalid(&rail, "msc1 addresses must be lowercase"));
    }
    let rest = if let Some(r) = lower.strip_prefix("msc1") {
        r
    } else if let Some(r) = lower.strip_prefix("smsc1") {
        r
    } else if let Some(r) = lower.strip_prefix("tmsc1") {
        r
    } else if let Some(r) = lower.strip_prefix("rmsc1") {
        r
    } else {
        return Err(invalid(&rail, "expected msc1/smsc1/tmsc1/rmsc1 prefix"));
    };
    if rest.len() < 50 || rest.len() > 120 {
        return Err(invalid(&rail, "msc1 payload length out of range"));
    }
    if !is_bech32_charset(rest) {
        return Err(invalid(&rail, "msc1 payload is not Bech32 charset"));
    }
    Ok(())
}

fn validate_btc(value: &str) -> Result<(), RouterError> {
    let rail = Rail::BitcoinL1;
    if let Some(rest) = value.strip_prefix("bc1") {
        if rest.len() < 8 || rest.len() > 87 {
            return Err(invalid(&rail, "bc1 payload length out of range"));
        }
        if !is_bech32_charset(&rest.to_ascii_lowercase()) {
            return Err(invalid(&rail, "bc1 payload is not Bech32 charset"));
        }
        return Ok(());
    }
    if value.starts_with('1') || value.starts_with('3') {
        if value.len() < 26 || value.len() > 35 {
            return Err(invalid(&rail, "Base58 BTC address length out of range"));
        }
        if !is_base58(value) {
            return Err(invalid(&rail, "BTC address is not Base58"));
        }
        return Ok(());
    }
    Err(invalid(&rail, "expected bc1, 1, or 3 prefix"))
}

fn validate_lightning(value: &str) -> Result<(), RouterError> {
    let rail = Rail::BitcoinLightning;
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("lnbc") || lower.starts_with("lntb") || lower.starts_with("lnbcrt") {
        if lower.len() < 20 {
            return Err(invalid(&rail, "BOLT11 invoice too short"));
        }
        return Ok(());
    }
    if lower.starts_with("lnurl") {
        return Ok(());
    }
    Err(invalid(
        &rail,
        "expected BOLT11 (lnbc/lntb/lnbcrt) or lnurl",
    ))
}

fn validate_xmr(value: &str) -> Result<(), RouterError> {
    let rail = Rail::Monero;
    let prefix = value.as_bytes().first().copied().unwrap_or(0);
    if prefix != b'4' && prefix != b'8' {
        return Err(invalid(
            &rail,
            "expected Monero 4 (standard) or 8 (subaddress)",
        ));
    }
    let expected = if value.len() == 106 { 106 } else { 95 };
    if value.len() != expected {
        return Err(invalid(&rail, "Monero address length must be 95 or 106"));
    }
    if !is_base58(value) {
        return Err(invalid(&rail, "Monero address is not Base58"));
    }
    Ok(())
}

fn validate_eth(value: &str) -> Result<(), RouterError> {
    let rail = Rail::EthereumErc20;
    let hex = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .ok_or_else(|| invalid(&rail, "expected 0x prefix"))?;
    if hex.len() != 40 {
        return Err(invalid(&rail, "ETH address must be 40 hex digits"));
    }
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid(&rail, "ETH address is not hex"));
    }
    Ok(())
}

fn validate_aleo(value: &str) -> Result<(), RouterError> {
    let rail = Rail::Aleo;
    let rest = value
        .strip_prefix("aleo1")
        .ok_or_else(|| invalid(&rail, "expected aleo1 prefix"))?;
    if rest.len() < 50 || rest.len() > 80 {
        return Err(invalid(&rail, "aleo1 payload length out of range"));
    }
    if !is_bech32_charset(rest) {
        return Err(invalid(&rail, "aleo1 payload is not Bech32 charset"));
    }
    Ok(())
}

fn validate_solana(value: &str) -> Result<(), RouterError> {
    let rail = Rail::Solana;
    if value.len() < 32 || value.len() > 44 {
        return Err(invalid(&rail, "Solana address length must be 32..=44"));
    }
    if !is_base58(value) {
        return Err(invalid(&rail, "Solana address is not Base58"));
    }
    Ok(())
}

fn is_base58(s: &str) -> bool {
    s.bytes().all(|b| {
        matches!(
            b,
            b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
        )
    })
}

/// Required slashable bond: `ceil(notional * 125 / 100)` with overflow checks.
pub fn required_bond(notional: u128) -> Result<u128, RouterError> {
    if notional == 0 {
        return Err(RouterError::InvalidAmount {
            reason: "notional must be > 0".to_string(),
        });
    }
    let scaled = notional.checked_mul(125).ok_or(RouterError::Overflow)?;
    let q = scaled / 100;
    let r = scaled % 100;
    if r == 0 {
        Ok(q)
    } else {
        q.checked_add(1).ok_or(RouterError::Overflow)
    }
}

/// Fee in minor units: `ceil(amount * fee_bps / 10_000)`.
pub fn fee_amount(amount: u128, fee_bps: u32) -> Result<u128, RouterError> {
    if fee_bps > 10_000 {
        return Err(RouterError::FeeTooHigh {
            max_bps: 10_000,
            provided: fee_bps,
        });
    }
    let scaled = amount
        .checked_mul(u128::from(fee_bps))
        .ok_or(RouterError::Overflow)?;
    let q = scaled / 10_000;
    let r = scaled % 10_000;
    if r == 0 {
        Ok(q)
    } else {
        q.checked_add(1).ok_or(RouterError::Overflow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msc1_fixture() -> String {
        format!("msc1{}", "q".repeat(58))
    }

    fn xmr_fixture(prefix: char) -> String {
        format!("{prefix}{}", "A".repeat(94))
    }

    #[test]
    fn accepts_canonical_prefixes() {
        RailAddress::parse(Rail::MastercoinShielded, msc1_fixture(), true).unwrap();
        RailAddress::parse(
            Rail::MastercoinShielded,
            format!("smsc1{}", "q".repeat(58)),
            true,
        )
        .unwrap();
        RailAddress::parse(Rail::Monero, xmr_fixture('4'), true).unwrap();
        RailAddress::parse(Rail::Monero, xmr_fixture('8'), true).unwrap();
        RailAddress::parse(
            Rail::BitcoinL1,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            true,
        )
        .unwrap();
        RailAddress::parse(Rail::BitcoinL1, "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", true).unwrap();
        RailAddress::parse(
            Rail::EthereumErc20,
            "0x1111111111111111111111111111111111111111",
            true,
        )
        .unwrap();
        RailAddress::parse(Rail::Aleo, format!("aleo1{}", "q".repeat(58)), true).unwrap();
    }

    #[test]
    fn rejects_malformed_and_wrapped() {
        assert!(RailAddress::parse(Rail::MastercoinShielded, "mscp1qqqq", true).is_err());
        assert!(RailAddress::parse(Rail::Monero, xmr_fixture('5'), true).is_err());
        assert!(RailAddress::parse(Rail::EthereumErc20, "0x1234", true).is_err());
        assert!(AssetId::new(Rail::Monero, "wXMR", true).is_err());
        assert!(AssetId::new(Rail::Monero, "XMR", true).is_ok());
        assert!(AssetId::new(Rail::Monero, "wXMR", false).is_ok());
    }

    #[test]
    fn bond_and_fee_overflow() {
        assert_eq!(required_bond(100).unwrap(), 125);
        assert_eq!(required_bond(1).unwrap(), 2);
        assert!(required_bond(u128::MAX).is_err());
        assert!(fee_amount(u128::MAX, 2).is_err());
        assert_eq!(fee_amount(10_000, 25).unwrap(), 25);
    }
}
