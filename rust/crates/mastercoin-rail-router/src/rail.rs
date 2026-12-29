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
        if trustless_only && !rail_allows_symbol(&self.rail, &self.symbol) {
            return Err(RouterError::InvalidAsset {
                reason: format!(
                    "symbol {} is not on the trustless allowlist for {}",
                    self.symbol,
                    self.rail.as_str()
                ),
            });
        }
        Ok(())
    }
}

fn normalize_symbol(symbol: &str) -> String {
    symbol
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Returns true when `symbol` names a custodial wrapped IOU.
pub fn is_custodial_wrapped_symbol(symbol: &str) -> bool {
    let upper = symbol.to_ascii_uppercase();
    if upper.contains("WRAPPED") || upper.contains("CUSTODIAL") {
        return true;
    }
    let norm = normalize_symbol(symbol);
    if matches!(norm.as_str(), "RENBTC" | "HBTC" | "TBTC" | "RENZEC") {
        return true;
    }
    if let Some(rest) = norm.strip_prefix('W') {
        return matches!(
            rest,
            "XMR"
                | "BTC"
                | "ETH"
                | "BNB"
                | "SOL"
                | "USDC"
                | "USDT"
                | "USDCX"
                | "DAI"
                | "MSC"
                | "ALEO"
                | "ZEC"
        );
    }
    false
}

/// Native base assets only. Issuer-backed stables (`USDC`, `USDT`, `USDCx`,
/// `DAI`) and invented tickers (`SUSD`) are not trustless.
fn rail_allows_symbol(rail: &Rail, symbol: &str) -> bool {
    let norm = normalize_symbol(symbol);
    match rail {
        Rail::MastercoinShielded => norm == "MSC",
        Rail::BitcoinL1 | Rail::BitcoinLightning => norm == "BTC",
        Rail::Monero => norm == "XMR",
        Rail::EthereumErc20 => norm == "ETH",
        Rail::Aleo => norm == "ALEO",
        Rail::Solana => norm == "SOL",
        Rail::Custom(_) => false,
    }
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
            Rail::MastercoinShielded => crate::addr::validate_msc1(&self.value),
            Rail::BitcoinL1 => crate::addr::validate_btc(&self.value),
            Rail::BitcoinLightning => crate::addr::validate_lightning(&self.value),
            Rail::Monero => crate::addr::validate_xmr(&self.value),
            Rail::EthereumErc20 => validate_eth(&self.value),
            Rail::Aleo => crate::addr::validate_aleo(&self.value),
            Rail::Solana => crate::addr::validate_solana(&self.value),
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
        let mut pk = [0u8; 32];
        pk[0] = 1;
        mastercoin_wire::unified_addr::encode_unified_address(
            mastercoin_wire::unified_addr::UnifiedNetwork::Mainnet,
            &mastercoin_wire::unified_addr::UnifiedReceiver::ShieldedStarkV0 { pk_hash: pk },
        )
        .unwrap()
    }

    fn xmr_fixture(prefix: u8) -> String {
        crate::addr::encode_monero_address(prefix, &[0x11; 32], &[0x22; 32])
    }

    #[test]
    fn accepts_canonical_prefixes() {
        RailAddress::parse(Rail::MastercoinShielded, msc1_fixture(), true).unwrap();
        let mut pk = [0u8; 32];
        pk[0] = 1;
        let signet = mastercoin_wire::unified_addr::encode_unified_address(
            mastercoin_wire::unified_addr::UnifiedNetwork::Signet,
            &mastercoin_wire::unified_addr::UnifiedReceiver::ShieldedStarkV0 { pk_hash: pk },
        )
        .unwrap();
        RailAddress::parse(Rail::MastercoinShielded, signet, true).unwrap();
        RailAddress::parse(Rail::Monero, xmr_fixture(0x12), true).unwrap();
        RailAddress::parse(Rail::Monero, xmr_fixture(0x2a), true).unwrap();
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
        let aleo = crate::addr::encode_bech32m("aleo", &[0x11; 32]);
        RailAddress::parse(Rail::Aleo, aleo, true).unwrap();
    }

    #[test]
    fn rejects_malformed_and_wrapped() {
        assert!(RailAddress::parse(Rail::MastercoinShielded, "mscp1qqqq", true).is_err());
        assert!(RailAddress::parse(
            Rail::MastercoinShielded,
            format!("msc1{}", "q".repeat(58)),
            true
        )
        .is_err());
        assert!(RailAddress::parse(Rail::Monero, format!("5{}", "A".repeat(94)), true).is_err());
        assert!(RailAddress::parse(Rail::Monero, format!("8{}", "A".repeat(94)), true).is_err());
        assert!(RailAddress::parse(Rail::EthereumErc20, "0x1234", true).is_err());
        assert!(AssetId::new(Rail::Monero, "wXMR", true).is_err());
        assert!(AssetId::new(Rail::Monero, "XMR", true).is_ok());
        assert!(AssetId::new(Rail::Monero, "wXMR", false).is_ok());
        assert!(AssetId::new(Rail::EthereumErc20, "wUSDC", true).is_err());
        assert!(AssetId::new(Rail::EthereumErc20, "W-USDC", true).is_err());
        assert!(AssetId::new(Rail::EthereumErc20, "USDC", true).is_err());
        assert!(AssetId::new(Rail::EthereumErc20, "USDT", true).is_err());
        assert!(AssetId::new(Rail::Aleo, "USDCx", true).is_err());
        assert!(AssetId::new(Rail::MastercoinShielded, "SUSD", true).is_err());
        assert!(AssetId::new(Rail::MastercoinShielded, "MSC", true).is_ok());
        assert!(AssetId::new(Rail::EthereumErc20, "ETH", true).is_ok());
        assert!(AssetId::new(Rail::Aleo, "USDCx", false).is_ok());
        assert!(AssetId::new(Rail::MastercoinShielded, "SUSD", false).is_ok());
    }

    #[test]
    fn rejects_bad_checksums_and_loose_lightning() {
        assert!(RailAddress::parse(
            Rail::BitcoinLightning,
            format!("lnbc{}", "!".repeat(40)),
            true
        )
        .is_err());
        assert!(RailAddress::parse(Rail::BitcoinLightning, "lnurl!!!!", true).is_err());
        let mut bad = xmr_fixture(0x2a);
        bad.replace_range(10..11, "B");
        assert!(RailAddress::parse(Rail::Monero, bad, true).is_err());
        assert!(RailAddress::parse(
            Rail::BitcoinL1,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
            true
        )
        .is_err());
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
