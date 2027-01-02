//! Disclosed backing metadata and canonical EVM USDC/USDT reserve pointers
//! for `MCPR1` Proof-of-Reserve stablecoin issuers (zero external `crates.io` deps).
//!
//! Preserves 100% backwards compatibility with 72-byte `MCPR1` v1 L1 anchors and
//! `MC_ISSUER_POR_V1` attestations: this canonical JSON document is hashed into
//! `ReserveClaim::report_sha256` (`sha256(canonical_json_bytes)`), binding the
//! declared backing model, anti-impersonation label, and optional EVM vault pointer
//! directly under both the Issuer and Auditor BIP-340 Schnorr signatures.

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

/// Canonical schema version identifier for `mcpr1_reserve_report_v1`.
pub const RESERVE_REPORT_SCHEMA: &str = "mcpr1_reserve_report_v1";

/// Maximum accepted byte size for a reserve disclosure JSON file (`16 KiB`).
pub const MAX_RESERVE_REPORT_BYTES: usize = 16 * 1024;

/// Maximum byte length of `token_label`.
const MAX_TOKEN_LABEL_LEN: usize = 64;

/// Canonical Ethereum Mainnet (chain 1) USDT contract (6 decimals).
pub const ETHEREUM_USDT: [u8; 20] = [
    0xda, 0xc1, 0x7f, 0x95, 0x8d, 0x2e, 0xe5, 0x23, 0xa2, 0x20, 0x62, 0x06, 0x99, 0x45, 0x97, 0xc1,
    0x3d, 0x83, 0x1e, 0xc7,
];

/// Canonical Ethereum Mainnet (chain 1) USDC contract (6 decimals).
pub const ETHEREUM_USDC: [u8; 20] = [
    0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b, 0x36, 0xc1, 0xd1, 0x9d, 0x4a, 0x2e, 0x9e, 0xb0, 0xce,
    0x36, 0x06, 0xeb, 0x48,
];

/// Canonical Arbitrum One (chain 42161) USDT0/USDT contract (6 decimals).
pub const ARBITRUM_ONE_USDT: [u8; 20] = [
    0xfd, 0x08, 0x6b, 0xc7, 0xcd, 0x5c, 0x48, 0x1d, 0xcc, 0x9c, 0x85, 0xeb, 0xe4, 0x78, 0xa1, 0xc0,
    0xb6, 0x9f, 0xcb, 0xb9,
];

/// Canonical Arbitrum One (chain 42161) native USDC contract (6 decimals).
pub const ARBITRUM_ONE_USDC: [u8; 20] = [
    0xaf, 0x88, 0xd0, 0x65, 0xe7, 0x7c, 0x8c, 0xc2, 0x23, 0x93, 0x27, 0xc5, 0xed, 0xb3, 0xa4, 0x32,
    0x26, 0x8e, 0x58, 0x31,
];

/// Canonical Base (chain 8453) USDT contract (6 decimals).
pub const BASE_USDT: [u8; 20] = [
    0xfd, 0xe4, 0xc9, 0x6c, 0x85, 0x93, 0x53, 0x6e, 0x31, 0xf2, 0x29, 0xea, 0x8f, 0x37, 0xb2, 0xad,
    0xa2, 0x69, 0x9b, 0xb2,
];

/// Canonical Base (chain 8453) native USDC contract (6 decimals).
pub const BASE_USDC: [u8; 20] = [
    0x83, 0x35, 0x89, 0xfc, 0xd6, 0xed, 0xb6, 0xe0, 0x8f, 0x4c, 0x7c, 0x32, 0xd4, 0xf7, 0x1b, 0x54,
    0xbd, 0xa0, 0x29, 0x13,
];

/// Canonical Optimism (chain 10) USDT contract (6 decimals).
pub const OPTIMISM_USDT: [u8; 20] = [
    0x94, 0xb0, 0x08, 0xaa, 0x00, 0x57, 0x9c, 0x13, 0x07, 0xb0, 0xef, 0x2c, 0x49, 0x9a, 0xd9, 0x8a,
    0x8c, 0xe5, 0x8e, 0x58,
];

/// Canonical Optimism (chain 10) native USDC contract (6 decimals).
pub const OPTIMISM_USDC: [u8; 20] = [
    0x0b, 0x2c, 0x63, 0x9c, 0x53, 0x38, 0x13, 0xf4, 0xaa, 0x9d, 0x78, 0x37, 0xca, 0xf6, 0x26, 0x53,
    0xd0, 0x97, 0xff, 0x85,
];

/// Canonical Ethereum Mainnet (chain 1) Circle EURC contract (6 decimals).
pub const ETHEREUM_EURC: [u8; 20] = [
    0x1a, 0xba, 0xea, 0x1f, 0x7c, 0x83, 0x0b, 0xd8, 0x9a, 0xcc, 0x67, 0xec, 0x4a, 0xf5, 0x16, 0x28,
    0x4b, 0x1b, 0xc3, 0x3c,
];

/// Canonical Base (chain 8453) Circle EURC contract (6 decimals).
pub const BASE_EURC: [u8; 20] = [
    0x60, 0xa3, 0xe3, 0x5c, 0xc3, 0x02, 0xbf, 0xa4, 0x4c, 0xb2, 0x88, 0xbc, 0x5a, 0x4f, 0x31, 0x6f,
    0xdb, 0x1a, 0xdb, 0x42,
];

/// Canonical Ethereum Mainnet (chain 1) Paxos Gold (PAXG) contract (18 decimals).
pub const ETHEREUM_PAXG: [u8; 20] = [
    0x45, 0x80, 0x48, 0x80, 0xde, 0x22, 0x91, 0x3d, 0xaf, 0xe0, 0x9f, 0x49, 0x80, 0x84, 0x8e, 0xce,
    0x6e, 0xcb, 0xaf, 0x78,
];

/// Canonical Ethereum Mainnet (chain 1) Tether Gold (XAUt) contract (6 decimals).
pub const ETHEREUM_XAUT: [u8; 20] = [
    0x68, 0x74, 0x96, 0x65, 0xff, 0x8d, 0x2d, 0x11, 0x2f, 0xa8, 0x59, 0xaa, 0x29, 0x3f, 0x07, 0xa6,
    0x22, 0x78, 0x2f, 0x38,
];

/// Supported backing models for disclosed Mastercoin USD/EUR/Gold pegged properties.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackingModel {
    BankCustodyUsd,
    EvmUsdcBacked,
    EvmUsdtBacked,
    EvmEurcBacked,
    EvmPaxgBacked,
    EvmXautBacked,
    BanklessMbtcBond,
}

impl BackingModel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BankCustodyUsd => "bank_custody_usd",
            Self::EvmUsdcBacked => "evm_usdc_backed",
            Self::EvmUsdtBacked => "evm_usdt_backed",
            Self::EvmEurcBacked => "evm_eurc_backed",
            Self::EvmPaxgBacked => "evm_paxg_backed",
            Self::EvmXautBacked => "evm_xaut_backed",
            Self::BanklessMbtcBond => "bankless_mbtc_bond",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "bank_custody_usd" => Ok(Self::BankCustodyUsd),
            "evm_usdc_backed" => Ok(Self::EvmUsdcBacked),
            "evm_usdt_backed" => Ok(Self::EvmUsdtBacked),
            "evm_eurc_backed" => Ok(Self::EvmEurcBacked),
            "evm_paxg_backed" => Ok(Self::EvmPaxgBacked),
            "evm_xaut_backed" => Ok(Self::EvmXautBacked),
            "bankless_mbtc_bond" => Ok(Self::BanklessMbtcBond),
            other => Err(format!(
                "unsupported backing_model '{other}' (expected bank_custody_usd, evm_usdc_backed, evm_usdt_backed, evm_eurc_backed, evm_paxg_backed, evm_xaut_backed, or bankless_mbtc_bond)"
            )),
        }
    }

    pub fn expected_evm_asset(&self) -> Option<&'static str> {
        match self {
            Self::EvmUsdcBacked => Some("usdc"),
            Self::EvmUsdtBacked => Some("usdt"),
            Self::EvmEurcBacked => Some("eurc"),
            Self::EvmPaxgBacked => Some("paxg"),
            Self::EvmXautBacked => Some("xaut"),
            Self::BankCustodyUsd | Self::BanklessMbtcBond => None,
        }
    }
}

/// Custody control structure of an EVM reserve vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvmVaultKind {
    Multisig,
    ImmutableContract,
    CircleXReserve,
    EoaCustodian,
}

impl EvmVaultKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Multisig => "multisig",
            Self::ImmutableContract => "immutable_contract",
            Self::CircleXReserve => "circle_xreserve",
            Self::EoaCustodian => "eoa_custodian",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "multisig" => Ok(Self::Multisig),
            "immutable_contract" => Ok(Self::ImmutableContract),
            "circle_xreserve" => Ok(Self::CircleXReserve),
            "eoa_custodian" => Ok(Self::EoaCustodian),
            other => Err(format!(
                "unsupported vault_kind '{other}' (expected multisig, immutable_contract, circle_xreserve, or eoa_custodian)"
            )),
        }
    }
}

/// Deterministic, non-suppressible risk disclosure computed from `BackingModel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiskDisclosure {
    pub upstream_freeze_risk: bool,
    pub custody_model: &'static str,
    pub freeze_risk_summary: &'static str,
    pub shielding_note: &'static str,
}

impl RiskDisclosure {
    pub fn for_model(model: BackingModel) -> Self {
        match model {
            BackingModel::EvmUsdcBacked => Self {
                upstream_freeze_risk: true,
                custody_model: "EVM USDC Vault Proxy (Custodial/Contract Wrapper)",
                freeze_risk_summary: "Circle holds a global EVM blacklist/freeze switch over USDC; freezing the reserve vault freezes backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk.",
                shielding_note: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and prevents L1 Type 185 freezing of internal transfers), but does NOT remove Circle's upstream freeze power over the EVM vault or hide Shield/Unshield edge amounts.",
            },
            BackingModel::EvmUsdtBacked => Self {
                upstream_freeze_risk: true,
                custody_model: "EVM USDT Vault Proxy (Custodial/Contract Wrapper)",
                freeze_risk_summary: "Tether holds a global EVM blacklist/freeze switch over USDT; freezing the reserve vault freezes backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk.",
                shielding_note: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and prevents L1 Type 185 freezing of internal transfers), but does NOT remove Tether's upstream freeze power over the EVM vault or hide Shield/Unshield edge amounts.",
            },
            BackingModel::EvmEurcBacked => Self {
                upstream_freeze_risk: true,
                custody_model: "EVM EURC Euro Vault Proxy (Custodial/Contract Wrapper)",
                freeze_risk_summary: "Circle holds a global EVM blacklist/freeze switch over EURC; freezing the reserve vault freezes Euro backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk.",
                shielding_note: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and prevents L1 Type 185 freezing of internal transfers), but does NOT remove Circle's upstream freeze power over the EVM EURC vault or hide Shield/Unshield edge amounts.",
            },
            BackingModel::EvmPaxgBacked => Self {
                upstream_freeze_risk: true,
                custody_model: "EVM PAXG Gold Vault Proxy (Custodial/Contract Wrapper)",
                freeze_risk_summary: "Paxos holds a global EVM freeze/wipe switch over PAXG and custodies the underlying London Good Delivery gold bars; freezing the reserve vault freezes backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk.",
                shielding_note: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and prevents L1 Type 185 freezing of internal transfers), but does NOT remove Paxos's upstream freeze power over the EVM PAXG vault or hide Shield/Unshield edge amounts.",
            },
            BackingModel::EvmXautBacked => Self {
                upstream_freeze_risk: true,
                custody_model: "EVM XAUt Gold Vault Proxy (Custodial/Contract Wrapper)",
                freeze_risk_summary: "Tether Gold holds a global EVM freeze/blacklist switch over XAUt and custodies the underlying Swiss gold bars; freezing the reserve vault freezes backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk.",
                shielding_note: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and prevents L1 Type 185 freezing of internal transfers), but does NOT remove Tether's upstream freeze power over the EVM XAUt vault or hide Shield/Unshield edge amounts.",
            },
            BackingModel::BankCustodyUsd => Self {
                upstream_freeze_risk: true,
                custody_model: "Off-Chain Bank / T-Bill Custody (Dual-Signed MCPR1)",
                freeze_risk_summary: "Off-chain bank deposits and T-bills carry custodian insolvency, legal seizure, and issuer+auditor collusion risk. Bitcoin L1 cannot inspect bank vaults directly.",
                shielding_note: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and internal transfer amounts inside Plonky3 STARKs (blocking L1 Type 185 freezes on internal transfers), while transparent Shield/Unshield edges obey L1 freeze rules.",
            },
            BackingModel::BanklessMbtcBond => Self {
                upstream_freeze_risk: false,
                custody_model: "Protocol-Locked mBTC Bond (Feature 22 Phase B)",
                freeze_risk_summary: "Zero issuer freeze or arbitrary minting on Mastercoin L1. Residual risks: BTC volatility (>16.7% drop below 120% buffer triggers pro-rata haircuts), >50% oracle quorum capture (bounded by rolling circuit breaker), and underlying mBTC bridge vault security.",
                shielding_note: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and internal transfer amounts inside Plonky3 STARKs; transparent Shield/Unshield edges expose the property ID and boundary amounts.",
            },
        }
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"upstream_freeze_risk\":{},\"custody_model\":\"{}\",\"freeze_risk_summary\":\"{}\",\"shielding_note\":\"{}\"}}",
            if self.upstream_freeze_risk { "true" } else { "false" },
            self.custody_model,
            self.freeze_risk_summary,
            self.shielding_note,
        )
    }
}

/// Public EVM reserve pointer binding a Mastercoin pegged proxy to an on-chain ERC-20 vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmReservePointer {
    pub chain_id: u64,
    pub asset: String,
    pub token_contract: [u8; 20],
    pub canonical_token_pinned: bool,
    pub token_decimals: u8,
    pub vault_address: [u8; 20],
    pub vault_kind: EvmVaultKind,
    pub snapshot_block: Option<u64>,
    pub snapshot_balance_raw: Option<u128>,
}

/// Canonical pinned mainnet token contract `(contract, decimals)` for supported `(chain_id, asset)`.
pub fn canonical_evm_token(chain_id: u64, asset: &str) -> Option<([u8; 20], u8)> {
    match (chain_id, asset) {
        (1, "usdt") => Some((ETHEREUM_USDT, 6)),
        (1, "usdc") => Some((ETHEREUM_USDC, 6)),
        (1, "eurc") => Some((ETHEREUM_EURC, 6)),
        (1, "paxg") => Some((ETHEREUM_PAXG, 18)),
        (1, "xaut") => Some((ETHEREUM_XAUT, 6)),
        (10, "usdt") => Some((OPTIMISM_USDT, 6)),
        (10, "usdc") => Some((OPTIMISM_USDC, 6)),
        (42161, "usdt") => Some((ARBITRUM_ONE_USDT, 6)),
        (42161, "usdc") => Some((ARBITRUM_ONE_USDC, 6)),
        (8453, "usdt") => Some((BASE_USDT, 6)),
        (8453, "usdc") => Some((BASE_USDC, 6)),
        (8453, "eurc") => Some((BASE_EURC, 6)),
        _ => None,
    }
}

/// Return true if `chain_id` is a supported EVM mainnet chain.
pub fn is_supported_evm_mainnet_chain(chain_id: u64) -> bool {
    matches!(chain_id, 1 | 10 | 42161 | 8453)
}

/// Return true if `chain_id` is a supported EVM testnet chain.
pub fn is_evm_testnet_chain(chain_id: u64) -> bool {
    matches!(chain_id, 11155111 | 11155420 | 421614 | 84532)
}

/// Parse a `0x`-prefixed (42-char) 20-byte Ethereum address.
pub fn parse_evm_address(flag: &str, raw: &str) -> Result<[u8; 20], String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| format!("{flag} must start with 0x"))?;
    if hex_part.len() != 40 {
        return Err(format!("{flag} must be 0x followed by 40 hex characters"));
    }
    let decoded = hex::decode(hex_part).map_err(|_| format!("{flag} contains invalid hex"))?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Format a 20-byte EVM address as lowercase `0x`-prefixed hex.
pub fn format_evm_address(addr: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(addr))
}

/// Convert raw ERC-20 integer units into Mastercoin 8-decimal willets using exact integer math.
///
/// Floors when `evm_decimals > 8` so reserves are never rounded upward.
pub fn evm_balance_to_mastercoin_willets(raw_units: u128, evm_decimals: u8) -> Result<u64, String> {
    if evm_decimals > 18 {
        return Err(format!(
            "evm_decimals {evm_decimals} exceeds maximum supported 18"
        ));
    }
    let scaled = if evm_decimals <= 8 {
        let factor = 10u128.pow((8 - evm_decimals) as u32);
        raw_units
            .checked_mul(factor)
            .ok_or_else(|| "EVM balance overflows u128 during scaling to willets".to_string())?
    } else {
        let divisor = 10u128.pow((evm_decimals - 8) as u32);
        raw_units / divisor
    };
    u64::try_from(scaled)
        .map_err(|_| "normalized EVM reserve balance exceeds u64 willets limit".to_string())
}

fn validate_network_tag(tag: &str) -> Result<(), String> {
    if matches!(tag, "mainnet" | "testnet" | "signet" | "regtest") {
        Ok(())
    } else {
        Err(format!(
            "network_tag '{tag}' must be mainnet, testnet, signet, or regtest"
        ))
    }
}

fn is_forbidden_trademark_label(label: &str) -> bool {
    matches!(
        label.trim().to_ascii_lowercase().as_str(),
        "usdc"
            | "usdt"
            | "usd coin"
            | "tether"
            | "usdcx"
            | "eurc"
            | "euro coin"
            | "paxg"
            | "pax gold"
            | "paxos gold"
            | "xaut"
            | "tether gold"
    )
}

fn validate_token_label(label: &str, model: BackingModel) -> Result<(), String> {
    if label.is_empty() || label.len() > MAX_TOKEN_LABEL_LEN {
        return Err(format!(
            "token_label must be 1..={MAX_TOKEN_LABEL_LEN} printable ASCII characters"
        ));
    }
    if label != label.trim() {
        return Err("token_label must not have leading or trailing whitespace".to_string());
    }
    if !label
        .bytes()
        .all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
    {
        return Err(
            "token_label must be printable ASCII without quotes or backslashes".to_string(),
        );
    }
    if model.expected_evm_asset().is_some() && is_forbidden_trademark_label(label) {
        return Err(format!(
            "proxy token_label '{label}' must not impersonate native Circle/Tether/Paxos tokens (e.g. use 'mUSD (Arb USDC-backed)' or 'mEUR (Base EURC-backed)')"
        ));
    }
    Ok(())
}

/// Canonical off-chain reserve disclosure report bound into `MCPR1` via `report_sha256`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveDisclosureReport {
    pub schema: String,
    pub network_tag: String,
    pub property_id: u32,
    pub token_label: String,
    pub backing_model: BackingModel,
    pub l1_freeze_enabled: bool,
    pub evm_reserve: Option<EvmReservePointer>,
}

impl ReserveDisclosureReport {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != RESERVE_REPORT_SCHEMA {
            return Err(format!(
                "unsupported reserve report schema '{}' (expected '{RESERVE_REPORT_SCHEMA}')",
                self.schema
            ));
        }
        validate_network_tag(&self.network_tag)?;
        if self.property_id == 0 {
            return Err("property_id must be >= 1".to_string());
        }
        validate_token_label(&self.token_label, self.backing_model)?;

        match (self.backing_model.expected_evm_asset(), &self.evm_reserve) {
            (None, Some(_)) => {
                return Err(format!(
                    "backing_model '{}' must not include evm_reserve",
                    self.backing_model.as_str()
                ));
            }
            (None, None) => {
                if self.backing_model == BackingModel::BanklessMbtcBond && self.l1_freeze_enabled {
                    return Err(
                        "bankless_mbtc_bond cannot have l1_freeze_enabled=true (PEG-DESIGN.md §4.1)"
                            .to_string(),
                    );
                }
            }
            (Some(_), None) => {
                return Err(format!(
                    "backing_model '{}' requires evm_reserve pointer",
                    self.backing_model.as_str()
                ));
            }
            (Some(expected_asset), Some(ptr)) => {
                if ptr.asset != expected_asset {
                    return Err(format!(
                        "evm_reserve.asset '{}' does not match backing_model '{}' (expected '{expected_asset}')",
                        ptr.asset,
                        self.backing_model.as_str()
                    ));
                }
                if ptr.vault_kind == EvmVaultKind::CircleXReserve
                    && !matches!(
                        self.backing_model,
                        BackingModel::EvmUsdcBacked | BackingModel::EvmEurcBacked
                    )
                {
                    return Err(format!(
                        "evm_reserve.vault_kind 'circle_xreserve' is only valid for Circle-issued assets (evm_usdc_backed or evm_eurc_backed), not '{}'",
                        self.backing_model.as_str()
                    ));
                }
                if ptr.token_contract == [0u8; 20] {
                    return Err("evm_reserve.token_contract must be non-zero".to_string());
                }
                if ptr.vault_address == [0u8; 20] {
                    return Err("evm_reserve.vault_address must be non-zero".to_string());
                }
                if ptr.token_decimals > 18 {
                    return Err("evm_reserve.token_decimals must be <= 18".to_string());
                }
                if self.network_tag == "mainnet" && is_evm_testnet_chain(ptr.chain_id) {
                    return Err(format!(
                        "mainnet reserve report refuses EVM testnet chain_id {}",
                        ptr.chain_id
                    ));
                }
                if let Some((canon_addr, canon_dec)) =
                    canonical_evm_token(ptr.chain_id, &ptr.asset)
                {
                    if ptr.canonical_token_pinned {
                        if ptr.token_contract != canon_addr {
                            return Err(format!(
                                "evm_reserve.token_contract {} does not match pinned canonical {} on chain {} ({}); pass --allow-custom-erc20 only after manual contract audit",
                                format_evm_address(&ptr.token_contract),
                                ptr.asset.to_ascii_uppercase(),
                                ptr.chain_id,
                                format_evm_address(&canon_addr),
                            ));
                        }
                        if ptr.token_decimals != canon_dec {
                            return Err(format!(
                                "evm_reserve.token_decimals {} does not match canonical {} decimals ({canon_dec})",
                                ptr.token_decimals,
                                ptr.asset.to_ascii_uppercase()
                            ));
                        }
                    }
                } else if is_supported_evm_mainnet_chain(ptr.chain_id) {
                    if ptr.canonical_token_pinned {
                        return Err(format!(
                            "no canonical pinned {} contract on chain {}; use a chain with canonical {} or pass --allow-custom-erc20 with --evm-token-contract",
                            ptr.asset.to_ascii_uppercase(),
                            ptr.chain_id,
                            ptr.asset.to_ascii_uppercase(),
                        ));
                    }
                } else if is_evm_testnet_chain(ptr.chain_id) {
                    if self.network_tag == "mainnet" {
                        return Err("testnet EVM chain refused on mainnet".to_string());
                    }
                    if ptr.canonical_token_pinned {
                        return Err(format!(
                            "testnet EVM chain {} cannot set canonical_token_pinned=true",
                            ptr.chain_id
                        ));
                    }
                } else {
                    return Err(format!(
                        "unsupported evm_reserve.chain_id {} (expected 1, 10, 42161, 8453, or testnet 11155111/11155420/421614/84532 on non-mainnet)",
                        ptr.chain_id
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn risk_disclosure(&self) -> RiskDisclosure {
        RiskDisclosure::for_model(self.backing_model)
    }

    /// Serialize into canonical deterministic JSON bytes (fixed field order, zero whitespace).
    pub fn to_canonical_json(&self) -> Result<String, String> {
        self.validate()?;
        let evm_json = match &self.evm_reserve {
            None => "null".to_string(),
            Some(ptr) => {
                let snap_blk = match ptr.snapshot_block {
                    Some(b) => b.to_string(),
                    None => "null".to_string(),
                };
                let snap_bal = match ptr.snapshot_balance_raw {
                    Some(b) => format!("\"{b}\""),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"chain_id\":{},\"asset\":\"{}\",\"token_contract\":\"{}\",\"canonical_token_pinned\":{},\"token_decimals\":{},\"vault_address\":\"{}\",\"vault_kind\":\"{}\",\"snapshot_block\":{},\"snapshot_balance_raw\":{}}}",
                    ptr.chain_id,
                    ptr.asset,
                    format_evm_address(&ptr.token_contract),
                    if ptr.canonical_token_pinned {
                        "true"
                    } else {
                        "false"
                    },
                    ptr.token_decimals,
                    format_evm_address(&ptr.vault_address),
                    ptr.vault_kind.as_str(),
                    snap_blk,
                    snap_bal,
                )
            }
        };
        Ok(format!(
            "{{\"schema\":\"{}\",\"network_tag\":\"{}\",\"property_id\":{},\"token_label\":\"{}\",\"backing_model\":\"{}\",\"l1_freeze_enabled\":{},\"evm_reserve\":{}}}",
            self.schema,
            self.network_tag,
            self.property_id,
            self.token_label,
            self.backing_model.as_str(),
            if self.l1_freeze_enabled { "true" } else { "false" },
            evm_json,
        ))
    }

    /// Compute `SHA-256` of the exact canonical JSON representation.
    pub fn report_sha256(&self) -> Result<[u8; 32], String> {
        Ok(sha256(self.to_canonical_json()?.as_bytes()))
    }

    /// Strictly parse and validate a canonical `mcpr1_reserve_report_v1` JSON object.
    ///
    /// Rejects non-canonical whitespace/ordering, unknown/duplicate keys, escapes,
    /// leading zeros, floats, trailing data, and inputs exceeding `MAX_RESERVE_REPORT_BYTES`.
    pub fn from_canonical_json(body: &str) -> Result<Self, String> {
        if body.len() > MAX_RESERVE_REPORT_BYTES {
            return Err("reserve report JSON exceeds 16 KiB limit".to_string());
        }
        let mut p = JsonParser::new(body.as_bytes());
        let obj = p.parse_object(TOP_KEYS, 0)?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err("reserve report JSON has trailing data".to_string());
        }

        let schema = req_str(&obj, "schema")?.to_string();
        let network_tag = req_str(&obj, "network_tag")?.to_string();
        let property_id = u32::try_from(req_u64(&obj, "property_id")?)
            .map_err(|_| "reserve report property_id exceeds u32".to_string())?;
        let token_label = req_str(&obj, "token_label")?.to_string();
        let backing_model = BackingModel::parse(req_str(&obj, "backing_model")?)?;
        let l1_freeze_enabled = req_bool(&obj, "l1_freeze_enabled")?;

        let evm_reserve = match obj.iter().find(|(k, _)| k == "evm_reserve") {
            Some((_, JVal::Null)) => None,
            Some((_, JVal::Obj(eobj))) => {
                let chain_id = req_u64(eobj, "chain_id")?;
                let asset = req_str(eobj, "asset")?.to_string();
                let token_contract = parse_canonical_evm_hex(
                    "evm_reserve.token_contract",
                    req_str(eobj, "token_contract")?,
                )?;
                let canonical_token_pinned = req_bool(eobj, "canonical_token_pinned")?;
                let token_decimals = u8::try_from(req_u64(eobj, "token_decimals")?)
                    .map_err(|_| "evm_reserve.token_decimals exceeds u8".to_string())?;
                let vault_address = parse_canonical_evm_hex(
                    "evm_reserve.vault_address",
                    req_str(eobj, "vault_address")?,
                )?;
                let vault_kind = EvmVaultKind::parse(req_str(eobj, "vault_kind")?)?;
                let snapshot_block = opt_u64(eobj, "snapshot_block")?;
                let snapshot_balance_raw = match opt_str(eobj, "snapshot_balance_raw")? {
                    None => None,
                    Some(s) => Some(parse_canonical_u128_str("evm_reserve.snapshot_balance_raw", s)?),
                };
                Some(EvmReservePointer {
                    chain_id,
                    asset,
                    token_contract,
                    canonical_token_pinned,
                    token_decimals,
                    vault_address,
                    vault_kind,
                    snapshot_block,
                    snapshot_balance_raw,
                })
            }
            Some(_) => return Err("reserve report evm_reserve must be an object or null".to_string()),
            None => return Err("reserve report missing evm_reserve".to_string()),
        };

        let report = Self {
            schema,
            network_tag,
            property_id,
            token_label,
            backing_model,
            l1_freeze_enabled,
            evm_reserve,
        };
        let canonical = report.to_canonical_json()?;
        if body != canonical {
            return Err("reserve report JSON is not in exact canonical form".to_string());
        }
        Ok(report)
    }
}

const TOP_KEYS: &[&str] = &[
    "schema",
    "network_tag",
    "property_id",
    "token_label",
    "backing_model",
    "l1_freeze_enabled",
    "evm_reserve",
];

const EVM_KEYS: &[&str] = &[
    "chain_id",
    "asset",
    "token_contract",
    "canonical_token_pinned",
    "token_decimals",
    "vault_address",
    "vault_kind",
    "snapshot_block",
    "snapshot_balance_raw",
];

#[derive(Debug)]
enum JVal {
    Str(String),
    UInt(u64),
    Bool(bool),
    Null,
    Obj(Vec<(String, JVal)>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err("reserve report JSON expected a string".to_string());
        }
        self.pos += 1;
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "reserve report JSON string is not valid UTF-8".to_string())?
                    .to_string();
                self.pos += 1;
                return Ok(s);
            }
            if b == b'\\' || b < 0x20 {
                return Err("reserve report JSON rejects escapes and control characters".to_string());
            }
            self.pos += 1;
        }
        Err("reserve report JSON string is truncated".to_string())
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        let Some(&first) = self.bytes.get(self.pos) else {
            return Err("reserve report JSON expected an integer".to_string());
        };
        if !first.is_ascii_digit() {
            return Err("reserve report JSON expected an unsigned integer".to_string());
        }
        self.pos += 1;
        while self.bytes.get(self.pos).is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "reserve report JSON integer is invalid UTF-8".to_string())?;
        if raw.len() > 1 && raw.starts_with('0') {
            return Err("reserve report JSON rejects leading zeros".to_string());
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            return Err("reserve report JSON rejects floats and exponents".to_string());
        }
        raw.parse::<u64>()
            .map_err(|_| "reserve report JSON integer exceeds u64".to_string())
    }

    fn parse_object(&mut self, allowed: &[&str], depth: u8) -> Result<Vec<(String, JVal)>, String> {
        if depth > 1 {
            return Err("reserve report JSON exceeds maximum nesting depth".to_string());
        }
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'{') {
            return Err("reserve report JSON expected '{'".to_string());
        }
        self.pos += 1;
        let mut fields: Vec<(String, JVal)> = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(fields);
        }
        loop {
            self.skip_ws();
            let key = self.parse_str()?;
            if !allowed.contains(&key.as_str()) {
                return Err(format!("reserve report JSON has unknown key '{key}'"));
            }
            if fields.iter().any(|(k, _)| k == &key) {
                return Err(format!("reserve report JSON duplicates key '{key}'"));
            }
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err("reserve report JSON expected ':'".to_string());
            }
            self.pos += 1;
            self.skip_ws();
            let val = match self.bytes.get(self.pos) {
                Some(b'"') => JVal::Str(self.parse_str()?),
                Some(b'{') if depth == 0 && key == "evm_reserve" => {
                    JVal::Obj(self.parse_object(EVM_KEYS, depth + 1)?)
                }
                Some(b'{') | Some(b'[') => {
                    return Err(format!("reserve report JSON rejects nested value for '{key}'"))
                }
                Some(b't') if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") => {
                    self.pos += 4;
                    JVal::Bool(true)
                }
                Some(b'f') if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") => {
                    self.pos += 5;
                    JVal::Bool(false)
                }
                Some(b'n') if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") => {
                    self.pos += 4;
                    JVal::Null
                }
                Some(_) => JVal::UInt(self.parse_uint()?),
                None => return Err("reserve report JSON truncated".to_string()),
            };
            fields.push((key, val));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("reserve report JSON expected ',' or '}'".to_string()),
            }
        }
        Ok(fields)
    }
}

fn parse_canonical_evm_hex(field: &str, raw: &str) -> Result<[u8; 20], String> {
    if raw.len() != 42
        || !raw.starts_with("0x")
        || !raw[2..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("{field} must be lowercase 0x + 40 hex characters"));
    }
    parse_evm_address(field, raw)
}

fn parse_canonical_u128_str(field: &str, raw: &str) -> Result<u128, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{field} must be a non-empty ASCII decimal string"));
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(format!("{field} rejects leading zeros"));
    }
    raw.parse::<u128>()
        .map_err(|_| format!("{field} exceeds u128"))
}

fn req_str<'a>(fields: &'a [(String, JVal)], key: &str) -> Result<&'a str, String> {
    match fields.iter().find(|(k, _)| k == key) {
        Some((_, JVal::Str(s))) => Ok(s.as_str()),
        Some(_) => Err(format!("reserve report field '{key}' must be a string")),
        None => Err(format!("reserve report missing '{key}'")),
    }
}

fn req_u64(fields: &[(String, JVal)], key: &str) -> Result<u64, String> {
    match fields.iter().find(|(k, _)| k == key) {
        Some((_, JVal::UInt(n))) => Ok(*n),
        Some(_) => Err(format!("reserve report field '{key}' must be an integer")),
        None => Err(format!("reserve report missing '{key}'")),
    }
}

fn req_bool(fields: &[(String, JVal)], key: &str) -> Result<bool, String> {
    match fields.iter().find(|(k, _)| k == key) {
        Some((_, JVal::Bool(b))) => Ok(*b),
        Some(_) => Err(format!("reserve report field '{key}' must be a boolean")),
        None => Err(format!("reserve report missing '{key}'")),
    }
}

fn opt_u64(fields: &[(String, JVal)], key: &str) -> Result<Option<u64>, String> {
    match fields.iter().find(|(k, _)| k == key) {
        Some((_, JVal::Null)) => Ok(None),
        Some((_, JVal::UInt(n))) => Ok(Some(*n)),
        Some(_) => Err(format!("reserve report field '{key}' must be an integer or null")),
        None => Err(format!("reserve report missing '{key}'")),
    }
}

fn opt_str<'a>(fields: &'a [(String, JVal)], key: &str) -> Result<Option<&'a str>, String> {
    match fields.iter().find(|(k, _)| k == key) {
        Some((_, JVal::Null)) => Ok(None),
        Some((_, JVal::Str(s))) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("reserve report field '{key}' must be a string or null")),
        None => Err(format!("reserve report missing '{key}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_arb_usdc() -> ReserveDisclosureReport {
        ReserveDisclosureReport {
            schema: RESERVE_REPORT_SCHEMA.to_string(),
            network_tag: "signet".to_string(),
            property_id: 7,
            token_label: "mUSD (EVM USDC-backed)".to_string(),
            backing_model: BackingModel::EvmUsdcBacked,
            l1_freeze_enabled: true,
            evm_reserve: Some(EvmReservePointer {
                chain_id: 42161,
                asset: "usdc".to_string(),
                token_contract: ARBITRUM_ONE_USDC,
                canonical_token_pinned: true,
                token_decimals: 6,
                vault_address: [0x12; 20],
                vault_kind: EvmVaultKind::Multisig,
                snapshot_block: Some(290_000_000),
                snapshot_balance_raw: Some(105_000_000_000),
            }),
        }
    }

    #[test]
    fn canonical_roundtrip_and_all_models() {
        let arb = sample_arb_usdc();
        let json = arb.to_canonical_json().unwrap();
        let parsed = ReserveDisclosureReport::from_canonical_json(&json).unwrap();
        assert_eq!(parsed, arb);
        assert!(parsed.risk_disclosure().upstream_freeze_risk);
        assert!(parsed
            .risk_disclosure()
            .freeze_risk_summary
            .contains("Circle"));
        assert!(parsed
            .risk_disclosure()
            .shielding_note
            .contains("does NOT remove Circle"));

        for (model, freeze_ok, expected_risk) in [
            (BackingModel::BankCustodyUsd, true, true),
            (BackingModel::BanklessMbtcBond, false, false),
        ] {
            let r = ReserveDisclosureReport {
                schema: RESERVE_REPORT_SCHEMA.to_string(),
                network_tag: "mainnet".to_string(),
                property_id: 3,
                token_label: "mUSD".to_string(),
                backing_model: model,
                l1_freeze_enabled: freeze_ok,
                evm_reserve: None,
            };
            let j = r.to_canonical_json().unwrap();
            assert_eq!(ReserveDisclosureReport::from_canonical_json(&j).unwrap(), r);
            assert_eq!(r.risk_disclosure().upstream_freeze_risk, expected_risk);
        }

        let usdt_base = ReserveDisclosureReport {
            schema: RESERVE_REPORT_SCHEMA.to_string(),
            network_tag: "mainnet".to_string(),
            property_id: 42,
            token_label: "mUSD (Base USDT-backed)".to_string(),
            backing_model: BackingModel::EvmUsdtBacked,
            l1_freeze_enabled: false,
            evm_reserve: Some(EvmReservePointer {
                chain_id: 8453,
                asset: "usdt".to_string(),
                token_contract: BASE_USDT,
                canonical_token_pinned: true,
                token_decimals: 6,
                vault_address: [0x34; 20],
                vault_kind: EvmVaultKind::ImmutableContract,
                snapshot_block: None,
                snapshot_balance_raw: None,
            }),
        };
        let uj = usdt_base.to_canonical_json().unwrap();
        assert_eq!(
            ReserveDisclosureReport::from_canonical_json(&uj).unwrap(),
            usdt_base
        );
        assert!(usdt_base
            .risk_disclosure()
            .freeze_risk_summary
            .contains("Tether"));
    }

    #[test]
    fn rejects_impersonation_bad_pin_testnet_on_mainnet_and_tampered_json() {
        for bad_label in ["USDC", "usdt", "USD Coin", "Tether"] {
            let mut r = sample_arb_usdc();
            r.token_label = bad_label.to_string();
            assert!(r.validate().is_err(), "label {bad_label} must fail");
        }

        // Wrong contract while canonical_token_pinned=true
        let mut wrong_tok = sample_arb_usdc();
        wrong_tok.evm_reserve.as_mut().unwrap().token_contract = ARBITRUM_ONE_USDT;
        assert!(wrong_tok.validate().is_err());

        // Custom unpinned contract passes when canonical_token_pinned=false
        wrong_tok.evm_reserve.as_mut().unwrap().canonical_token_pinned = false;
        assert!(wrong_tok.validate().is_ok());

        // Testnet EVM chain rejected on mainnet
        let mut main_sep = sample_arb_usdc();
        main_sep.network_tag = "mainnet".to_string();
        main_sep.evm_reserve.as_mut().unwrap().chain_id = 11155111;
        main_sep.evm_reserve.as_mut().unwrap().canonical_token_pinned = false;
        assert!(main_sep.validate().is_err());

        // Bankless mBTC bond rejects l1_freeze_enabled=true
        let frozen_peg = ReserveDisclosureReport {
            schema: RESERVE_REPORT_SCHEMA.to_string(),
            network_tag: "regtest".to_string(),
            property_id: 5,
            token_label: "mUSD".to_string(),
            backing_model: BackingModel::BanklessMbtcBond,
            l1_freeze_enabled: true,
            evm_reserve: None,
        };
        assert!(frozen_peg.validate().is_err());

        // Non-canonical whitespace rejected
        let good = sample_arb_usdc().to_canonical_json().unwrap();
        assert!(ReserveDisclosureReport::from_canonical_json(&format!("{good} ")).is_err());
        assert!(ReserveDisclosureReport::from_canonical_json(&good.replace(',', ", ")).is_err());
    }

    #[test]
    fn exact_decimal_conversion_never_rounds_up() {
        assert_eq!(
            evm_balance_to_mastercoin_willets(105_000_000_000, 6).unwrap(),
            10_500_000_000_000
        );
        // 18 decimals floor (1.000000009999999999 -> 1.00000000 willets)
        assert_eq!(
            evm_balance_to_mastercoin_willets(1_000_000_009_999_999_999u128, 18).unwrap(),
            100_000_000
        );
        assert!(evm_balance_to_mastercoin_willets(1, 19).is_err());
        assert!(evm_balance_to_mastercoin_willets(u128::MAX, 6).is_err());
    }

    #[test]
    fn multicurrency_optimism_eurc_paxg_xaut_and_circle_xreserve_rules() {
        // Optimism USDC + circle_xreserve
        let op_usdc = ReserveDisclosureReport {
            schema: RESERVE_REPORT_SCHEMA.to_string(),
            network_tag: "mainnet".to_string(),
            property_id: 11,
            token_label: "mUSD (OP USDCx-backed)".to_string(),
            backing_model: BackingModel::EvmUsdcBacked,
            l1_freeze_enabled: true,
            evm_reserve: Some(EvmReservePointer {
                chain_id: 10,
                asset: "usdc".to_string(),
                token_contract: OPTIMISM_USDC,
                canonical_token_pinned: true,
                token_decimals: 6,
                vault_address: [0x22; 20],
                vault_kind: EvmVaultKind::CircleXReserve,
                snapshot_block: None,
                snapshot_balance_raw: None,
            }),
        };
        let j_op = op_usdc.to_canonical_json().unwrap();
        assert_eq!(ReserveDisclosureReport::from_canonical_json(&j_op).unwrap(), op_usdc);

        // Base EURC + circle_xreserve
        let base_eurc = ReserveDisclosureReport {
            schema: RESERVE_REPORT_SCHEMA.to_string(),
            network_tag: "mainnet".to_string(),
            property_id: 12,
            token_label: "mEUR (Base EURC-backed)".to_string(),
            backing_model: BackingModel::EvmEurcBacked,
            l1_freeze_enabled: true,
            evm_reserve: Some(EvmReservePointer {
                chain_id: 8453,
                asset: "eurc".to_string(),
                token_contract: BASE_EURC,
                canonical_token_pinned: true,
                token_decimals: 6,
                vault_address: [0x33; 20],
                vault_kind: EvmVaultKind::CircleXReserve,
                snapshot_block: None,
                snapshot_balance_raw: None,
            }),
        };
        let j_eur = base_eurc.to_canonical_json().unwrap();
        assert_eq!(ReserveDisclosureReport::from_canonical_json(&j_eur).unwrap(), base_eurc);
        assert!(base_eurc.risk_disclosure().freeze_risk_summary.contains("EURC"));

        // Ethereum PAXG (18 decimals) & XAUt (6 decimals)
        let eth_paxg = ReserveDisclosureReport {
            schema: RESERVE_REPORT_SCHEMA.to_string(),
            network_tag: "mainnet".to_string(),
            property_id: 13,
            token_label: "mXAU (Eth PAXG-backed)".to_string(),
            backing_model: BackingModel::EvmPaxgBacked,
            l1_freeze_enabled: true,
            evm_reserve: Some(EvmReservePointer {
                chain_id: 1,
                asset: "paxg".to_string(),
                token_contract: ETHEREUM_PAXG,
                canonical_token_pinned: true,
                token_decimals: 18,
                vault_address: [0x44; 20],
                vault_kind: EvmVaultKind::Multisig,
                snapshot_block: Some(22_000_000),
                snapshot_balance_raw: Some(2_500_000_009_999_999_999u128),
            }),
        };
        let j_paxg = eth_paxg.to_canonical_json().unwrap();
        assert_eq!(ReserveDisclosureReport::from_canonical_json(&j_paxg).unwrap(), eth_paxg);
        assert!(eth_paxg.risk_disclosure().freeze_risk_summary.contains("Paxos"));
        // 18-decimal PAXG floors cleanly to 8-decimal Mastercoin willets (2.50000000)
        assert_eq!(
            evm_balance_to_mastercoin_willets(2_500_000_009_999_999_999u128, 18).unwrap(),
            250_000_000
        );

        let eth_xaut = ReserveDisclosureReport {
            schema: RESERVE_REPORT_SCHEMA.to_string(),
            network_tag: "mainnet".to_string(),
            property_id: 14,
            token_label: "mXAU (Eth XAUt-backed)".to_string(),
            backing_model: BackingModel::EvmXautBacked,
            l1_freeze_enabled: false,
            evm_reserve: Some(EvmReservePointer {
                chain_id: 1,
                asset: "xaut".to_string(),
                token_contract: ETHEREUM_XAUT,
                canonical_token_pinned: true,
                token_decimals: 6,
                vault_address: [0x55; 20],
                vault_kind: EvmVaultKind::ImmutableContract,
                snapshot_block: None,
                snapshot_balance_raw: None,
            }),
        };
        let j_xaut = eth_xaut.to_canonical_json().unwrap();
        assert_eq!(ReserveDisclosureReport::from_canonical_json(&j_xaut).unwrap(), eth_xaut);
        assert!(eth_xaut.risk_disclosure().freeze_risk_summary.contains("Tether Gold"));

        // Negative: circle_xreserve rejected on USDT and PAXG
        let mut bad_xr = eth_paxg.clone();
        bad_xr.evm_reserve.as_mut().unwrap().vault_kind = EvmVaultKind::CircleXReserve;
        assert!(bad_xr.validate().is_err());

        // Negative: pinned EURC on Arbitrum (no canonical EURC there) fails closed
        let mut bad_pin = base_eurc.clone();
        bad_pin.evm_reserve.as_mut().unwrap().chain_id = 42161;
        assert!(bad_pin.validate().is_err());
        bad_pin.evm_reserve.as_mut().unwrap().canonical_token_pinned = false;
        assert!(bad_pin.validate().is_ok());

        // Negative: bare EURC/PAXG/XAUT/USDCx trademark labels refused
        for bad_label in ["EURC", "Euro Coin", "PAXG", "Paxos Gold", "XAUt", "Tether Gold", "USDCx"] {
            let mut r = base_eurc.clone();
            r.token_label = bad_label.to_string();
            assert!(r.validate().is_err(), "label {bad_label} must fail");
        }
    }
}
