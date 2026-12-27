//! Open Standardized RFQ + Anti-Griefing Maker Protocol (`v1`, Discussion #916).
//!
//! Strictly non-consensus, zero external `crates.io` dependencies (`std` +
//! `mastercoin-wire` + `secp340` only). Implements the schema, BIP-340 Schnorr
//! quote signing/verification, sliding-window anti-griefing controls, strict
//! testnet/mainnet network isolation, single-screen swap state machine
//! (`Quoted -> Locked -> Confirmed -> Claimed | Refunded`), and deterministic
//! JSON error codes (never prose) specified in `doc/mastercoin/RFQ-PROTOCOL.md`.

use std::collections::{HashMap, VecDeque};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::secp340::{bip340_sign, bip340_verify, mul_g_ct, Scalar};

/// Protocol version identifier advertised by `GET /v1/pairs`.
pub const RFQ_PROTOCOL_VERSION: &str = "rfq/v1";
/// Domain separation prefix for canonical BIP-340 quote signing digests.
pub const RFQ_QUOTE_DOMAIN: &[u8] = b"Mastercoin:RFQQuote:v1";
/// Domain separation prefix for deterministic quote IDs.
pub const RFQ_QUOTE_ID_DOMAIN: &[u8] = b"Mastercoin:RFQQuoteId:v1";
/// Domain separation prefix for deterministic swap IDs.
pub const RFQ_SWAP_ID_DOMAIN: &[u8] = b"Mastercoin:RFQSwapId:v1";
/// Hard protocol ceiling on firm-quote TTL (seconds) to cap free-option risk.
pub const MAX_PROTOCOL_FIRM_QUOTE_TTL_SECS: u64 = 120;
/// Default firm-quote TTL (seconds).
pub const DEFAULT_FIRM_QUOTE_TTL_SECS: u64 = 30;
/// Sliding rate-limit window duration (seconds).
pub const RATE_LIMIT_WINDOW_SECS: u64 = 60;
/// Maximum number of distinct IP or taker keys tracked in a rate-limiter table.
pub const MAX_TRACKED_RATE_LIMIT_KEYS: usize = 4_096;
/// Minimum asymmetric timelock safety margin on mainnet (`SWAP-INV-06`, 2 hours).
pub const MAINNET_MIN_TIMELOCK_MARGIN_SECS: u64 = 7_200;
/// Nominal Bitcoin block time (seconds) for conservative timelock checks.
pub const BTC_BLOCK_SECS: u64 = 600;
/// Mainnet minimum BTC confirmation floor (`SWAP-INV-03`).
pub const MAINNET_MIN_BTC_CONFS: u32 = 6;
/// Mainnet minimum BTC CSV blocks (`SWAP-INV-06`).
pub const MAINNET_MIN_BTC_CSV_BLOCKS: u32 = 24;

/// Bitcoin L1 network identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BtcNetwork {
    Mainnet,
    Signet,
    Testnet,
    Regtest,
}

impl BtcNetwork {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Signet => "signet",
            Self::Testnet => "testnet",
            Self::Regtest => "regtest",
        }
    }

    pub fn from_str_strict(s: &str) -> Result<Self, RfqError> {
        match s {
            "mainnet" => Ok(Self::Mainnet),
            "signet" => Ok(Self::Signet),
            "testnet" => Ok(Self::Testnet),
            "regtest" => Ok(Self::Regtest),
            _ => Err(RfqError::with_field(
                RfqErrorCode::ErrNetworkMismatch,
                "network",
            )),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Mainnet => 1,
            Self::Signet => 2,
            Self::Testnet => 3,
            Self::Regtest => 4,
        }
    }

    pub fn is_mainnet(self) -> bool {
        matches!(self, Self::Mainnet)
    }
}

/// Counter-chain network identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CounterNetwork {
    MoneroMainnet,
    MoneroStagenet,
    MoneroTestnet,
    ArbitrumOne,
    ArbitrumSepolia,
    EthereumMainnet,
    EthereumSepolia,
}

impl CounterNetwork {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MoneroMainnet => "monero_mainnet",
            Self::MoneroStagenet => "monero_stagenet",
            Self::MoneroTestnet => "monero_testnet",
            Self::ArbitrumOne => "arbitrum_one",
            Self::ArbitrumSepolia => "arbitrum_sepolia",
            Self::EthereumMainnet => "ethereum_mainnet",
            Self::EthereumSepolia => "ethereum_sepolia",
        }
    }

    pub fn from_str_strict(s: &str) -> Result<Self, RfqError> {
        match s {
            "monero_mainnet" => Ok(Self::MoneroMainnet),
            "monero_stagenet" => Ok(Self::MoneroStagenet),
            "monero_testnet" => Ok(Self::MoneroTestnet),
            "arbitrum_one" => Ok(Self::ArbitrumOne),
            "arbitrum_sepolia" => Ok(Self::ArbitrumSepolia),
            "ethereum_mainnet" => Ok(Self::EthereumMainnet),
            "ethereum_sepolia" => Ok(Self::EthereumSepolia),
            _ => Err(RfqError::with_field(
                RfqErrorCode::ErrNetworkMismatch,
                "counter_network",
            )),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::MoneroMainnet => 1,
            Self::MoneroStagenet => 2,
            Self::MoneroTestnet => 3,
            Self::ArbitrumOne => 4,
            Self::ArbitrumSepolia => 5,
            Self::EthereumMainnet => 6,
            Self::EthereumSepolia => 7,
        }
    }

    pub fn is_mainnet(self) -> bool {
        matches!(
            self,
            Self::MoneroMainnet | Self::ArbitrumOne | Self::EthereumMainnet
        )
    }
}

/// Enforce strict testnet/mainnet isolation (`RFQ-INV-03`).
///
/// Mainnet Bitcoin may ONLY pair with mainnet counter-chains, and non-mainnet
/// Bitcoin may ONLY pair with non-mainnet counter-chains.
pub fn validate_network_pair(btc: BtcNetwork, counter: CounterNetwork) -> Result<(), RfqError> {
    if btc.is_mainnet() != counter.is_mainnet() {
        return Err(RfqError::with_field(
            RfqErrorCode::ErrNetworkMismatch,
            "counter_network",
        ));
    }
    Ok(())
}

/// Quote binding class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuoteKind {
    Indicative,
    Firm,
}

impl QuoteKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Indicative => "indicative",
            Self::Firm => "firm",
        }
    }

    pub fn from_str_strict(s: &str) -> Result<Self, RfqError> {
        match s {
            "indicative" => Ok(Self::Indicative),
            "firm" => Ok(Self::Firm),
            _ => Err(RfqError::with_field(
                RfqErrorCode::ErrInvalidQuoteKind,
                "quote_kind",
            )),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Indicative => 0,
            Self::Firm => 1,
        }
    }
}

/// Single-screen swap state machine (`Quoted -> Locked -> Confirmed -> Claimed | Refunded`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapState {
    Quoted,
    Locked,
    Confirmed,
    Claimed,
    Refunded,
}

impl SwapState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quoted => "Quoted",
            Self::Locked => "Locked",
            Self::Confirmed => "Confirmed",
            Self::Claimed => "Claimed",
            Self::Refunded => "Refunded",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Claimed | Self::Refunded)
    }

    /// Strict forward-only transition table.
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Quoted, Self::Locked)
                | (Self::Locked, Self::Confirmed)
                | (Self::Confirmed, Self::Claimed)
                | (Self::Confirmed, Self::Refunded)
        )
    }
}

/// Lifecycle status of the optional refundable anti-griefing bond.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BondStatus {
    NotRequired,
    Held,
    Refunded,
    Forfeited,
}

impl BondStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotRequired => "NotRequired",
            Self::Held => "Held",
            Self::Refunded => "Refunded",
            Self::Forfeited => "Forfeited",
        }
    }
}

/// Deterministic machine-readable RFQ error codes (never prose).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RfqErrorCode {
    ErrInvalidRequest,
    ErrUnsupportedPair,
    ErrNetworkMismatch,
    ErrAmountOutOfRange,
    ErrZeroProtocolFeeViolation,
    ErrInvalidQuoteKind,
    ErrQuoteTtlExceeded,
    ErrQuoteNotFound,
    ErrQuoteExpired,
    ErrQuoteAlreadyAccepted,
    ErrInvalidSignature,
    ErrIndicativeQuoteNotAcceptable,
    ErrRateLimited,
    ErrMaxUnpaidLocksExceeded,
    ErrGlobalLockCapExceeded,
    ErrBondRequired,
    ErrBondInvalid,
    ErrSwapNotFound,
    ErrInvalidStateTransition,
    ErrTimelockSafetyViolation,
    ErrInternalOverflow,
}

impl RfqErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ErrInvalidRequest => "ERR_INVALID_REQUEST",
            Self::ErrUnsupportedPair => "ERR_UNSUPPORTED_PAIR",
            Self::ErrNetworkMismatch => "ERR_NETWORK_MISMATCH",
            Self::ErrAmountOutOfRange => "ERR_AMOUNT_OUT_OF_RANGE",
            Self::ErrZeroProtocolFeeViolation => "ERR_ZERO_PROTOCOL_FEE_VIOLATION",
            Self::ErrInvalidQuoteKind => "ERR_INVALID_QUOTE_KIND",
            Self::ErrQuoteTtlExceeded => "ERR_QUOTE_TTL_EXCEEDED",
            Self::ErrQuoteNotFound => "ERR_QUOTE_NOT_FOUND",
            Self::ErrQuoteExpired => "ERR_QUOTE_EXPIRED",
            Self::ErrQuoteAlreadyAccepted => "ERR_QUOTE_ALREADY_ACCEPTED",
            Self::ErrInvalidSignature => "ERR_INVALID_SIGNATURE",
            Self::ErrIndicativeQuoteNotAcceptable => "ERR_INDICATIVE_QUOTE_NOT_ACCEPTABLE",
            Self::ErrRateLimited => "ERR_RATE_LIMITED",
            Self::ErrMaxUnpaidLocksExceeded => "ERR_MAX_UNPAID_LOCKS_EXCEEDED",
            Self::ErrGlobalLockCapExceeded => "ERR_GLOBAL_LOCK_CAP_EXCEEDED",
            Self::ErrBondRequired => "ERR_BOND_REQUIRED",
            Self::ErrBondInvalid => "ERR_BOND_INVALID",
            Self::ErrSwapNotFound => "ERR_SWAP_NOT_FOUND",
            Self::ErrInvalidStateTransition => "ERR_INVALID_STATE_TRANSITION",
            Self::ErrTimelockSafetyViolation => "ERR_TIMELOCK_SAFETY_VIOLATION",
            Self::ErrInternalOverflow => "ERR_INTERNAL_OVERFLOW",
        }
    }

    pub fn http_status(self) -> u16 {
        match self {
            Self::ErrInvalidRequest
            | Self::ErrUnsupportedPair
            | Self::ErrNetworkMismatch
            | Self::ErrAmountOutOfRange
            | Self::ErrZeroProtocolFeeViolation
            | Self::ErrInvalidQuoteKind
            | Self::ErrQuoteTtlExceeded
            | Self::ErrInvalidSignature
            | Self::ErrIndicativeQuoteNotAcceptable
            | Self::ErrBondInvalid
            | Self::ErrTimelockSafetyViolation => 400,
            Self::ErrBondRequired => 402,
            Self::ErrQuoteNotFound | Self::ErrSwapNotFound => 404,
            Self::ErrQuoteAlreadyAccepted | Self::ErrInvalidStateTransition => 409,
            Self::ErrQuoteExpired => 410,
            Self::ErrRateLimited | Self::ErrMaxUnpaidLocksExceeded => 429,
            Self::ErrInternalOverflow => 500,
            Self::ErrGlobalLockCapExceeded => 503,
        }
    }
}

/// Structured, deterministic RFQ wire error (zero prose fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RfqError {
    pub code: RfqErrorCode,
    pub http_status: u16,
    pub retry_after_secs: Option<u64>,
    pub field: Option<&'static str>,
}

impl RfqError {
    pub fn new(code: RfqErrorCode) -> Self {
        Self {
            code,
            http_status: code.http_status(),
            retry_after_secs: None,
            field: None,
        }
    }

    pub fn with_field(code: RfqErrorCode, field: &'static str) -> Self {
        Self {
            code,
            http_status: code.http_status(),
            retry_after_secs: None,
            field: Some(field),
        }
    }

    pub fn rate_limited(retry_after_secs: u64, field: &'static str) -> Self {
        Self {
            code: RfqErrorCode::ErrRateLimited,
            http_status: RfqErrorCode::ErrRateLimited.http_status(),
            retry_after_secs: Some(retry_after_secs),
            field: Some(field),
        }
    }

    /// Serialize to canonical deterministic JSON with zero prose.
    pub fn to_json(&self) -> String {
        let retry = match self.retry_after_secs {
            Some(secs) => secs.to_string(),
            None => "null".to_string(),
        };
        let field = match self.field {
            Some(f) => format!("\"{}\"", escape_json_str(f)),
            None => "null".to_string(),
        };
        format!(
            "{{\"error\":{{\"code\":\"{}\",\"http_status\":{},\"retry_after_secs\":{},\"field\":{}}}}}",
            self.code.as_str(),
            self.http_status,
            retry,
            field
        )
    }
}

/// Exact L1/L2 miner/gas and spread breakdown for a quote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeBreakdown {
    pub l1_miner_fee_sats: u64,
    pub l2_gas_fee_atomic: u64,
    pub counter_chain_fee_atomic: u64,
    pub maker_spread_atomic: u64,
}

/// Worst-case refund cost and expiry height/timestamp terms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefundTerms {
    pub worst_case_refund_cost_sats: u64,
    pub worst_case_counter_refund_cost_atomic: u64,
    pub expiry_height: u32,
    pub expiry_timestamp: u64,
    pub btc_csv_blocks: u32,
    pub counter_timelock_secs: u64,
}

/// Optional refundable anti-griefing bond descriptor advertised on quotes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntiGriefingBond {
    pub required: bool,
    pub bond_amount_sats: u64,
    pub bond_asset: String,
    pub refund_condition: &'static str,
    pub forfeit_condition: &'static str,
}

impl AntiGriefingBond {
    pub fn disabled() -> Self {
        Self {
            required: false,
            bond_amount_sats: 0,
            bond_asset: "BTC".to_string(),
            refund_condition: "ON_LOCK_OR_CLAIM",
            forfeit_condition: "ON_UNPAID_EXPIRY",
        }
    }

    pub fn required_btc_sats(amount_sats: u64) -> Self {
        Self {
            required: true,
            bond_amount_sats: amount_sats,
            bond_asset: "BTC".to_string(),
            refund_condition: "ON_LOCK_OR_CLAIM",
            forfeit_condition: "ON_UNPAID_EXPIRY",
        }
    }
}

/// Anti-griefing policy configuration for an RFQ maker instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntiGriefingPolicy {
    pub read_rate_limit_per_min: u32,
    pub quote_rate_limit_per_min: u32,
    pub accept_rate_limit_per_min: u32,
    pub firm_quote_ttl_secs: u64,
    pub max_firm_quote_ttl_secs: u64,
    pub lock_deadline_secs: u64,
    pub max_concurrent_unpaid_locks_per_taker: usize,
    pub max_global_unpaid_locks: usize,
    pub bond_required: bool,
    pub bond_amount_sats: u64,
}

impl Default for AntiGriefingPolicy {
    fn default() -> Self {
        Self {
            read_rate_limit_per_min: 60,
            quote_rate_limit_per_min: 20,
            accept_rate_limit_per_min: 6,
            firm_quote_ttl_secs: DEFAULT_FIRM_QUOTE_TTL_SECS,
            max_firm_quote_ttl_secs: MAX_PROTOCOL_FIRM_QUOTE_TTL_SECS,
            lock_deadline_secs: 900,
            max_concurrent_unpaid_locks_per_taker: 2,
            max_global_unpaid_locks: 64,
            bond_required: false,
            bond_amount_sats: 0,
        }
    }
}

impl AntiGriefingPolicy {
    pub fn validate(&self) -> Result<(), RfqError> {
        if self.max_firm_quote_ttl_secs == 0
            || self.max_firm_quote_ttl_secs > MAX_PROTOCOL_FIRM_QUOTE_TTL_SECS
            || self.firm_quote_ttl_secs == 0
            || self.firm_quote_ttl_secs > self.max_firm_quote_ttl_secs
        {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrQuoteTtlExceeded,
                "firm_quote_ttl_secs",
            ));
        }
        if self.read_rate_limit_per_min == 0
            || self.quote_rate_limit_per_min == 0
            || self.accept_rate_limit_per_min == 0
            || self.lock_deadline_secs == 0
            || self.max_concurrent_unpaid_locks_per_taker == 0
            || self.max_global_unpaid_locks == 0
        {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrInvalidRequest,
                "anti_griefing",
            ));
        }
        if self.bond_required && self.bond_amount_sats == 0 {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrBondInvalid,
                "bond_amount_sats",
            ));
        }
        Ok(())
    }
}

/// Pair pricing and safety parameters advertised by `GET /v1/pairs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairConfig {
    pub pair_id: String,
    pub send_asset: String,
    pub receive_asset: String,
    pub min_send_atomic: u64,
    pub max_send_atomic: u64,
    /// Exact rational spot price: `receive_spot = send * spot_price_num / spot_price_den`.
    pub spot_price_num: u64,
    pub spot_price_den: u64,
    /// Spread in basis points (positive means taker receives slightly less than spot).
    pub spread_bps: i32,
    /// Protocol fee MUST always be 0 (`SWAP-INV-01`).
    pub protocol_fee_bps: u16,
    pub l1_miner_fee_sats: u64,
    pub l2_gas_fee_atomic: u64,
    pub counter_chain_fee_atomic: u64,
    pub worst_case_refund_cost_sats: u64,
    pub worst_case_counter_refund_cost_atomic: u64,
    pub btc_min_confs: u32,
    pub btc_csv_blocks: u32,
    pub counter_timelock_secs: u64,
    pub btc_locks_first: bool,
    pub eta_seconds: u32,
}

impl PairConfig {
    pub fn validate(&self, network: BtcNetwork) -> Result<(), RfqError> {
        if self.protocol_fee_bps != 0 {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrZeroProtocolFeeViolation,
                "protocol_fee_bps",
            ));
        }
        if self.pair_id.is_empty()
            || self.send_asset.is_empty()
            || self.receive_asset.is_empty()
            || self.min_send_atomic == 0
            || self.min_send_atomic > self.max_send_atomic
            || self.spot_price_num == 0
            || self.spot_price_den == 0
        {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrInvalidRequest,
                "pair_id",
            ));
        }
        if self.spread_bps < -5_000 || self.spread_bps > 5_000 {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrInvalidRequest,
                "spread_bps",
            ));
        }
        // SWAP-INV-03: confirmation floor (zero-conf prohibited everywhere; >= 6 on mainnet).
        let min_confs = if network.is_mainnet() {
            MAINNET_MIN_BTC_CONFS
        } else {
            1
        };
        if self.btc_min_confs < min_confs {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrTimelockSafetyViolation,
                "btc_min_confs",
            ));
        }
        // SWAP-INV-06: asymmetric timelock safety margin.
        if network.is_mainnet() && self.btc_csv_blocks < MAINNET_MIN_BTC_CSV_BLOCKS {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrTimelockSafetyViolation,
                "btc_csv_blocks",
            ));
        }
        let btc_window_secs = u64::from(self.btc_csv_blocks)
            .checked_mul(BTC_BLOCK_SECS)
            .ok_or_else(|| RfqError::new(RfqErrorCode::ErrInternalOverflow))?;
        let required_margin = if network.is_mainnet() {
            MAINNET_MIN_TIMELOCK_MARGIN_SECS
        } else {
            600
        };
        let margin_ok = if self.btc_locks_first {
            btc_window_secs >= self.counter_timelock_secs.saturating_add(required_margin)
        } else {
            self.counter_timelock_secs >= btc_window_secs.saturating_add(required_margin)
        };
        if !margin_ok {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrTimelockSafetyViolation,
                "counter_timelock_secs",
            ));
        }
        Ok(())
    }
}

/// `GET /v1/pairs` response payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairsResponse {
    pub protocol_version: &'static str,
    pub maker_xonly_pubkey: [u8; 32],
    pub network: BtcNetwork,
    pub counter_network: CounterNetwork,
    pub protocol_fee_bps: u16,
    pub anti_griefing: AntiGriefingPolicy,
    pub pairs: Vec<PairConfig>,
}

impl PairsResponse {
    pub fn to_json(&self) -> String {
        let mut pairs_json = String::from("[");
        for (idx, p) in self.pairs.iter().enumerate() {
            if idx > 0 {
                pairs_json.push(',');
            }
            pairs_json.push_str(&format!(
                "{{\"pair_id\":\"{}\",\"send_asset\":\"{}\",\"receive_asset\":\"{}\",\"min_send_atomic\":{},\"max_send_atomic\":{},\"btc_min_confs\":{},\"spread_bps\":{},\"protocol_fee_bps\":{},\"eta_seconds\":{}}}",
                escape_json_str(&p.pair_id),
                escape_json_str(&p.send_asset),
                escape_json_str(&p.receive_asset),
                p.min_send_atomic,
                p.max_send_atomic,
                p.btc_min_confs,
                p.spread_bps,
                p.protocol_fee_bps,
                p.eta_seconds
            ));
        }
        pairs_json.push(']');

        let ag = &self.anti_griefing;
        format!(
            "{{\"protocol_version\":\"{}\",\"maker_xonly_pubkey\":\"{}\",\"network\":\"{}\",\"counter_network\":\"{}\",\"protocol_fee_bps\":{},\"anti_griefing\":{{\"read_rate_limit_per_min\":{},\"quote_rate_limit_per_min\":{},\"accept_rate_limit_per_min\":{},\"firm_quote_ttl_secs\":{},\"max_firm_quote_ttl_secs\":{},\"lock_deadline_secs\":{},\"max_concurrent_unpaid_locks_per_taker\":{},\"max_global_unpaid_locks\":{},\"bond_required\":{},\"bond_amount_sats\":{}}},\"pairs\":{}}}",
            self.protocol_version,
            hex::encode(&self.maker_xonly_pubkey),
            self.network.as_str(),
            self.counter_network.as_str(),
            self.protocol_fee_bps,
            ag.read_rate_limit_per_min,
            ag.quote_rate_limit_per_min,
            ag.accept_rate_limit_per_min,
            ag.firm_quote_ttl_secs,
            ag.max_firm_quote_ttl_secs,
            ag.lock_deadline_secs,
            ag.max_concurrent_unpaid_locks_per_taker,
            ag.max_global_unpaid_locks,
            ag.bond_required,
            ag.bond_amount_sats,
            pairs_json
        )
    }
}

/// `POST /v1/quote` request payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuoteRequest {
    pub pair_id: String,
    pub network: BtcNetwork,
    pub counter_network: CounterNetwork,
    pub send_amount_atomic: u64,
    pub quote_kind: QuoteKind,
    pub taker_key: String,
    pub requested_ttl_secs: Option<u64>,
    pub client_nonce: String,
}

/// `POST /v1/quote` response payload (signed for `QuoteKind::Firm`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedQuote {
    pub quote_id: [u8; 32],
    pub quote_kind: QuoteKind,
    pub pair_id: String,
    pub network: BtcNetwork,
    pub counter_network: CounterNetwork,
    pub send_asset: String,
    pub receive_asset: String,
    pub send_amount_atomic: u64,
    pub receive_amount_atomic: u64,
    pub protocol_fee_bps: u16,
    pub spread_vs_spot_bps: i32,
    pub spot_price_num: u64,
    pub spot_price_den: u64,
    pub fee_breakdown: FeeBreakdown,
    pub eta_seconds: u32,
    pub refund_terms: RefundTerms,
    pub issued_at: u64,
    pub expires_at: u64,
    pub quote_ttl_secs: u64,
    pub anti_griefing_bond: AntiGriefingBond,
    pub maker_xonly_pubkey: [u8; 32],
    pub signature: Option<[u8; 64]>,
}

impl SignedQuote {
    pub fn to_json(&self) -> String {
        let sig_json = match &self.signature {
            Some(sig) => format!("\"{}\"", hex::encode(sig)),
            None => "null".to_string(),
        };
        let fb = &self.fee_breakdown;
        let rt = &self.refund_terms;
        let b = &self.anti_griefing_bond;
        format!(
            "{{\"quote_id\":\"{}\",\"quote_kind\":\"{}\",\"pair_id\":\"{}\",\"network\":\"{}\",\"counter_network\":\"{}\",\"send_asset\":\"{}\",\"receive_asset\":\"{}\",\"send_amount_atomic\":{},\"receive_amount_atomic\":{},\"protocol_fee_bps\":{},\"spread_vs_spot_bps\":{},\"spot_price_num\":{},\"spot_price_den\":{},\"fee_breakdown\":{{\"l1_miner_fee_sats\":{},\"l2_gas_fee_atomic\":{},\"counter_chain_fee_atomic\":{},\"maker_spread_atomic\":{}}},\"eta_seconds\":{},\"refund_terms\":{{\"worst_case_refund_cost_sats\":{},\"worst_case_counter_refund_cost_atomic\":{},\"expiry_height\":{},\"expiry_timestamp\":{},\"btc_csv_blocks\":{},\"counter_timelock_secs\":{}}},\"issued_at\":{},\"expires_at\":{},\"quote_ttl_secs\":{},\"anti_griefing_bond\":{{\"required\":{},\"bond_amount_sats\":{},\"bond_asset\":\"{}\",\"refund_condition\":\"{}\",\"forfeit_condition\":\"{}\"}},\"maker_xonly_pubkey\":\"{}\",\"signature\":{}}}",
            hex::encode(&self.quote_id),
            self.quote_kind.as_str(),
            escape_json_str(&self.pair_id),
            self.network.as_str(),
            self.counter_network.as_str(),
            escape_json_str(&self.send_asset),
            escape_json_str(&self.receive_asset),
            self.send_amount_atomic,
            self.receive_amount_atomic,
            self.protocol_fee_bps,
            self.spread_vs_spot_bps,
            self.spot_price_num,
            self.spot_price_den,
            fb.l1_miner_fee_sats,
            fb.l2_gas_fee_atomic,
            fb.counter_chain_fee_atomic,
            fb.maker_spread_atomic,
            self.eta_seconds,
            rt.worst_case_refund_cost_sats,
            rt.worst_case_counter_refund_cost_atomic,
            rt.expiry_height,
            rt.expiry_timestamp,
            rt.btc_csv_blocks,
            rt.counter_timelock_secs,
            self.issued_at,
            self.expires_at,
            self.quote_ttl_secs,
            b.required,
            b.bond_amount_sats,
            escape_json_str(&b.bond_asset),
            b.refund_condition,
            b.forfeit_condition,
            hex::encode(&self.maker_xonly_pubkey),
            sig_json
        )
    }
}

/// Optional refundable anti-griefing bond proof supplied in `POST /v1/accept`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BondProof {
    pub bond_id: [u8; 32],
    pub bond_amount_sats: u64,
    pub bond_commitment: [u8; 32],
}

/// `POST /v1/accept` request payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptRequest {
    pub quote_id: [u8; 32],
    pub network: BtcNetwork,
    pub counter_network: CounterNetwork,
    pub taker_key: String,
    pub swap_commitment: [u8; 32],
    pub bond_proof: Option<BondProof>,
}

/// `POST /v1/accept` response payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptResponse {
    pub swap_id: [u8; 32],
    pub quote_id: [u8; 32],
    pub state: SwapState,
    pub network: BtcNetwork,
    pub counter_network: CounterNetwork,
    pub lock_deadline_timestamp: u64,
    pub bond_status: BondStatus,
}

impl AcceptResponse {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"swap_id\":\"{}\",\"quote_id\":\"{}\",\"state\":\"{}\",\"network\":\"{}\",\"counter_network\":\"{}\",\"lock_deadline_timestamp\":{},\"bond_status\":\"{}\"}}",
            hex::encode(&self.swap_id),
            hex::encode(&self.quote_id),
            self.state.as_str(),
            self.network.as_str(),
            self.counter_network.as_str(),
            self.lock_deadline_timestamp,
            self.bond_status.as_str()
        )
    }
}

/// `GET /v1/swap/{id}` single-screen status payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapStatusView {
    pub swap_id: [u8; 32],
    pub quote_id: [u8; 32],
    pub pair_id: String,
    pub network: BtcNetwork,
    pub counter_network: CounterNetwork,
    pub state: SwapState,
    pub send_amount_atomic: u64,
    pub receive_amount_atomic: u64,
    pub lock_txid: Option<String>,
    pub settlement_txid: Option<String>,
    pub confirmations: u32,
    pub required_confirmations: u32,
    pub lock_deadline_timestamp: u64,
    pub expiry_height: u32,
    pub expiry_timestamp: u64,
    pub expired_unpaid: bool,
    pub bond_status: BondStatus,
    pub updated_at: u64,
}

impl SwapStatusView {
    pub fn to_json(&self) -> String {
        let lock_txid = match &self.lock_txid {
            Some(tx) => format!("\"{}\"", escape_json_str(tx)),
            None => "null".to_string(),
        };
        let settlement_txid = match &self.settlement_txid {
            Some(tx) => format!("\"{}\"", escape_json_str(tx)),
            None => "null".to_string(),
        };
        format!(
            "{{\"swap_id\":\"{}\",\"quote_id\":\"{}\",\"pair_id\":\"{}\",\"network\":\"{}\",\"counter_network\":\"{}\",\"state\":\"{}\",\"send_amount_atomic\":{},\"receive_amount_atomic\":{},\"lock_txid\":{},\"settlement_txid\":{},\"confirmations\":{},\"required_confirmations\":{},\"lock_deadline_timestamp\":{},\"expiry_height\":{},\"expiry_timestamp\":{},\"expired_unpaid\":{},\"bond_status\":\"{}\",\"updated_at\":{}}}",
            hex::encode(&self.swap_id),
            hex::encode(&self.quote_id),
            escape_json_str(&self.pair_id),
            self.network.as_str(),
            self.counter_network.as_str(),
            self.state.as_str(),
            self.send_amount_atomic,
            self.receive_amount_atomic,
            lock_txid,
            settlement_txid,
            self.confirmations,
            self.required_confirmations,
            self.lock_deadline_timestamp,
            self.expiry_height,
            self.expiry_timestamp,
            self.expired_unpaid,
            self.bond_status.as_str(),
            self.updated_at
        )
    }
}

/// Compute the canonical domain-separated 32-byte digest signed by the maker (`RFQ-INV-05`).
pub fn quote_signing_digest(quote: &SignedQuote) -> [u8; 32] {
    let pair_bytes = quote.pair_id.as_bytes();
    let mut preimage = Vec::with_capacity(256 + pair_bytes.len());
    preimage.extend_from_slice(RFQ_QUOTE_DOMAIN);
    preimage.extend_from_slice(&quote.quote_id);
    preimage.push(quote.quote_kind.to_u8());
    let pair_len = u16::try_from(pair_bytes.len()).unwrap_or(u16::MAX);
    preimage.extend_from_slice(&pair_len.to_be_bytes());
    preimage.extend_from_slice(&pair_bytes[..usize::from(pair_len)]);
    preimage.push(quote.network.to_u8());
    preimage.push(quote.counter_network.to_u8());
    preimage.extend_from_slice(&quote.send_amount_atomic.to_be_bytes());
    preimage.extend_from_slice(&quote.receive_amount_atomic.to_be_bytes());
    preimage.extend_from_slice(&quote.protocol_fee_bps.to_be_bytes());
    preimage.extend_from_slice(&quote.spread_vs_spot_bps.to_be_bytes());
    preimage.extend_from_slice(&quote.fee_breakdown.l1_miner_fee_sats.to_be_bytes());
    preimage.extend_from_slice(&quote.fee_breakdown.l2_gas_fee_atomic.to_be_bytes());
    preimage.extend_from_slice(&quote.fee_breakdown.counter_chain_fee_atomic.to_be_bytes());
    preimage.extend_from_slice(&quote.fee_breakdown.maker_spread_atomic.to_be_bytes());
    preimage.extend_from_slice(&quote.eta_seconds.to_be_bytes());
    preimage.extend_from_slice(&quote.refund_terms.worst_case_refund_cost_sats.to_be_bytes());
    preimage.extend_from_slice(
        &quote
            .refund_terms
            .worst_case_counter_refund_cost_atomic
            .to_be_bytes(),
    );
    preimage.extend_from_slice(&quote.refund_terms.expiry_height.to_be_bytes());
    preimage.extend_from_slice(&quote.refund_terms.expiry_timestamp.to_be_bytes());
    preimage.extend_from_slice(&quote.refund_terms.btc_csv_blocks.to_be_bytes());
    preimage.extend_from_slice(&quote.refund_terms.counter_timelock_secs.to_be_bytes());
    preimage.extend_from_slice(&quote.issued_at.to_be_bytes());
    preimage.extend_from_slice(&quote.expires_at.to_be_bytes());
    preimage.push(u8::from(quote.anti_griefing_bond.required));
    preimage.extend_from_slice(&quote.anti_griefing_bond.bond_amount_sats.to_be_bytes());
    preimage.extend_from_slice(&quote.maker_xonly_pubkey);
    sha256(&preimage)
}

/// Sign a quote using BIP-340 Schnorr (`secp340::bip340_sign`).
pub fn sign_quote(
    quote: &mut SignedQuote,
    maker_sk: Scalar,
    aux_rand: &[u8; 32],
) -> Result<(), RfqError> {
    let derived_xonly = mul_g_ct(maker_sk).x_only_bytes();
    if derived_xonly != quote.maker_xonly_pubkey {
        return Err(RfqError::with_field(
            RfqErrorCode::ErrInvalidSignature,
            "maker_xonly_pubkey",
        ));
    }
    let digest = quote_signing_digest(quote);
    let sig = bip340_sign(maker_sk, &digest, aux_rand)
        .map_err(|_| RfqError::with_field(RfqErrorCode::ErrInvalidSignature, "signature"))?;
    quote.signature = Some(sig);
    Ok(())
}

/// Verify a quote's BIP-340 Schnorr signature and core invariants.
pub fn verify_quote_signature(quote: &SignedQuote) -> Result<(), RfqError> {
    validate_network_pair(quote.network, quote.counter_network)?;
    if quote.protocol_fee_bps != 0 {
        return Err(RfqError::with_field(
            RfqErrorCode::ErrZeroProtocolFeeViolation,
            "protocol_fee_bps",
        ));
    }
    let sig = match quote.signature {
        Some(s) => s,
        None => {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrInvalidSignature,
                "signature",
            ));
        }
    };
    let digest = quote_signing_digest(quote);
    if !bip340_verify(&quote.maker_xonly_pubkey, &digest, &sig) {
        return Err(RfqError::with_field(
            RfqErrorCode::ErrInvalidSignature,
            "signature",
        ));
    }
    Ok(())
}

/// Rate-limit bucket category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RateBucket {
    Read,
    Quote,
    Accept,
}

/// Bounded sliding-window rate limiter keyed by IP or taker key.
#[derive(Debug)]
struct SlidingWindowLimiter {
    window_secs: u64,
    max_keys: usize,
    entries: HashMap<String, VecDeque<u64>>,
}

impl SlidingWindowLimiter {
    fn new(window_secs: u64, max_keys: usize) -> Self {
        Self {
            window_secs,
            max_keys,
            entries: HashMap::new(),
        }
    }

    fn check_and_record(
        &mut self,
        key: &str,
        limit: u32,
        now: u64,
        field: &'static str,
    ) -> Result<(), RfqError> {
        let cutoff = now.saturating_sub(self.window_secs);
        if !self.entries.contains_key(key) && self.entries.len() >= self.max_keys {
            // Reclaim stale keys first.
            self.entries.retain(|_, q| {
                while let Some(&ts) = q.front() {
                    if ts <= cutoff {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if self.entries.len() >= self.max_keys {
                return Err(RfqError::rate_limited(self.window_secs, field));
            }
        }

        let q = self.entries.entry(key.to_string()).or_default();
        while let Some(&ts) = q.front() {
            if ts <= cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= limit as usize {
            let oldest = *q.front().unwrap_or(&now);
            let retry_after = oldest
                .saturating_add(self.window_secs)
                .saturating_sub(now)
                .max(1);
            return Err(RfqError::rate_limited(retry_after, field));
        }
        q.push_back(now);
        Ok(())
    }
}

/// Configuration for [`RfqMakerEngine`].
#[derive(Clone, Debug)]
pub struct RfqMakerConfig {
    pub maker_sk: Scalar,
    pub network: BtcNetwork,
    pub counter_network: CounterNetwork,
    pub current_btc_height: u32,
    pub anti_griefing: AntiGriefingPolicy,
    pub pairs: Vec<PairConfig>,
}

#[derive(Clone, Debug)]
struct StoredQuote {
    quote: SignedQuote,
    accepted: bool,
    required_confirmations: u32,
}

#[derive(Clone, Debug)]
struct StoredSwap {
    view: SwapStatusView,
    taker_key: String,
    client_ip: String,
    counts_as_unpaid_lock: bool,
}

/// Stateful, zero-dependency RFQ v1 maker server engine.
pub struct RfqMakerEngine {
    maker_sk: Scalar,
    maker_xonly_pubkey: [u8; 32],
    network: BtcNetwork,
    counter_network: CounterNetwork,
    current_btc_height: u32,
    policy: AntiGriefingPolicy,
    pairs: HashMap<String, PairConfig>,
    pair_order: Vec<String>,
    quotes: HashMap<[u8; 32], StoredQuote>,
    swaps: HashMap<[u8; 32], StoredSwap>,
    ip_read_limiter: SlidingWindowLimiter,
    ip_quote_limiter: SlidingWindowLimiter,
    ip_accept_limiter: SlidingWindowLimiter,
    key_quote_limiter: SlidingWindowLimiter,
    key_accept_limiter: SlidingWindowLimiter,
    quote_seq: u64,
}

impl RfqMakerEngine {
    /// Construct and fail-closed validate a new RFQ maker engine.
    pub fn new(config: RfqMakerConfig) -> Result<Self, RfqError> {
        validate_network_pair(config.network, config.counter_network)?;
        config.anti_griefing.validate()?;
        if config.pairs.is_empty() {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrUnsupportedPair,
                "pairs",
            ));
        }
        let mut pairs = HashMap::new();
        let mut pair_order = Vec::with_capacity(config.pairs.len());
        for pair in config.pairs {
            pair.validate(config.network)?;
            if pairs.contains_key(&pair.pair_id) {
                return Err(RfqError::with_field(
                    RfqErrorCode::ErrInvalidRequest,
                    "pair_id",
                ));
            }
            pair_order.push(pair.pair_id.clone());
            pairs.insert(pair.pair_id.clone(), pair);
        }

        let maker_xonly_pubkey = mul_g_ct(config.maker_sk).x_only_bytes();
        Ok(Self {
            maker_sk: config.maker_sk,
            maker_xonly_pubkey,
            network: config.network,
            counter_network: config.counter_network,
            current_btc_height: config.current_btc_height,
            policy: config.anti_griefing,
            pairs,
            pair_order,
            quotes: HashMap::new(),
            swaps: HashMap::new(),
            ip_read_limiter: SlidingWindowLimiter::new(
                RATE_LIMIT_WINDOW_SECS,
                MAX_TRACKED_RATE_LIMIT_KEYS,
            ),
            ip_quote_limiter: SlidingWindowLimiter::new(
                RATE_LIMIT_WINDOW_SECS,
                MAX_TRACKED_RATE_LIMIT_KEYS,
            ),
            ip_accept_limiter: SlidingWindowLimiter::new(
                RATE_LIMIT_WINDOW_SECS,
                MAX_TRACKED_RATE_LIMIT_KEYS,
            ),
            key_quote_limiter: SlidingWindowLimiter::new(
                RATE_LIMIT_WINDOW_SECS,
                MAX_TRACKED_RATE_LIMIT_KEYS,
            ),
            key_accept_limiter: SlidingWindowLimiter::new(
                RATE_LIMIT_WINDOW_SECS,
                MAX_TRACKED_RATE_LIMIT_KEYS,
            ),
            quote_seq: 0,
        })
    }

    pub fn maker_xonly_pubkey(&self) -> [u8; 32] {
        self.maker_xonly_pubkey
    }

    pub fn set_current_btc_height(&mut self, height: u32) {
        self.current_btc_height = height;
    }

    fn enforce_rate_limit(
        &mut self,
        bucket: RateBucket,
        client_ip: &str,
        taker_key: Option<&str>,
        now: u64,
    ) -> Result<(), RfqError> {
        if client_ip.trim().is_empty() {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrInvalidRequest,
                "client_ip",
            ));
        }
        match bucket {
            RateBucket::Read => self.ip_read_limiter.check_and_record(
                client_ip,
                self.policy.read_rate_limit_per_min,
                now,
                "client_ip",
            ),
            RateBucket::Quote => {
                self.ip_quote_limiter.check_and_record(
                    client_ip,
                    self.policy.quote_rate_limit_per_min,
                    now,
                    "client_ip",
                )?;
                if let Some(tk) = taker_key {
                    if !tk.is_empty() {
                        self.key_quote_limiter.check_and_record(
                            tk,
                            self.policy.quote_rate_limit_per_min,
                            now,
                            "taker_key",
                        )?;
                    }
                }
                Ok(())
            }
            RateBucket::Accept => {
                self.ip_accept_limiter.check_and_record(
                    client_ip,
                    self.policy.accept_rate_limit_per_min,
                    now,
                    "client_ip",
                )?;
                if let Some(tk) = taker_key {
                    if !tk.is_empty() {
                        self.key_accept_limiter.check_and_record(
                            tk,
                            self.policy.accept_rate_limit_per_min,
                            now,
                            "taker_key",
                        )?;
                    }
                }
                Ok(())
            }
        }
    }

    /// Reclaim unpaid `Quoted` swaps whose `lock_deadline_timestamp` has elapsed.
    ///
    /// Returns the number of unpaid lock slots reclaimed. If an anti-griefing bond
    /// was held on an expired unpaid swap, its status transitions to `Forfeited`.
    pub fn reap_expired_unpaid_locks(&mut self, now: u64) -> usize {
        let mut reclaimed = 0usize;
        for swap in self.swaps.values_mut() {
            if swap.counts_as_unpaid_lock
                && swap.view.state == SwapState::Quoted
                && now > swap.view.lock_deadline_timestamp
            {
                swap.counts_as_unpaid_lock = false;
                swap.view.expired_unpaid = true;
                swap.view.updated_at = now;
                if swap.view.bond_status == BondStatus::Held {
                    swap.view.bond_status = BondStatus::Forfeited;
                }
                reclaimed += 1;
            }
        }
        reclaimed
    }

    fn count_unpaid_locks(&self, taker_key: &str, client_ip: &str) -> (usize, usize) {
        let mut taker_count = 0usize;
        let mut global_count = 0usize;
        for swap in self.swaps.values() {
            if swap.counts_as_unpaid_lock {
                global_count += 1;
                if swap.taker_key == taker_key || swap.client_ip == client_ip {
                    taker_count += 1;
                }
            }
        }
        (taker_count, global_count)
    }

    /// Handle `GET /v1/pairs`.
    pub fn handle_get_pairs(
        &mut self,
        client_ip: &str,
        now: u64,
    ) -> Result<PairsResponse, RfqError> {
        self.enforce_rate_limit(RateBucket::Read, client_ip, None, now)?;
        let pairs = self
            .pair_order
            .iter()
            .filter_map(|id| self.pairs.get(id).cloned())
            .collect();
        Ok(PairsResponse {
            protocol_version: RFQ_PROTOCOL_VERSION,
            maker_xonly_pubkey: self.maker_xonly_pubkey,
            network: self.network,
            counter_network: self.counter_network,
            protocol_fee_bps: 0,
            anti_griefing: self.policy.clone(),
            pairs,
        })
    }

    /// Handle `POST /v1/quote`.
    pub fn handle_post_quote(
        &mut self,
        client_ip: &str,
        req: &QuoteRequest,
        now: u64,
        aux_rand: &[u8; 32],
    ) -> Result<SignedQuote, RfqError> {
        self.enforce_rate_limit(
            RateBucket::Quote,
            client_ip,
            Some(req.taker_key.as_str()),
            now,
        )?;
        // Strict network isolation: request must match maker binding AND be valid.
        validate_network_pair(req.network, req.counter_network)?;
        if req.network != self.network || req.counter_network != self.counter_network {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrNetworkMismatch,
                "network",
            ));
        }
        let pair = self
            .pairs
            .get(&req.pair_id)
            .ok_or_else(|| RfqError::with_field(RfqErrorCode::ErrUnsupportedPair, "pair_id"))?
            .clone();

        if req.send_amount_atomic == 0
            || req.send_amount_atomic < pair.min_send_atomic
            || req.send_amount_atomic > pair.max_send_atomic
        {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrAmountOutOfRange,
                "send_amount_atomic",
            ));
        }

        let ttl = req
            .requested_ttl_secs
            .unwrap_or(self.policy.firm_quote_ttl_secs);
        if ttl == 0 || ttl > self.policy.max_firm_quote_ttl_secs {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrQuoteTtlExceeded,
                "requested_ttl_secs",
            ));
        }

        // Exact checked integer pricing: gross_spot = send * spot_price_num / spot_price_den
        let gross_spot_u128 = u128::from(req.send_amount_atomic)
            .checked_mul(u128::from(pair.spot_price_num))
            .ok_or_else(|| RfqError::new(RfqErrorCode::ErrInternalOverflow))?
            / u128::from(pair.spot_price_den);
        let gross_spot = u64::try_from(gross_spot_u128)
            .map_err(|_| RfqError::new(RfqErrorCode::ErrInternalOverflow))?;

        let (after_spread, maker_spread_atomic) = if pair.spread_bps >= 0 {
            let spread_u128 = u128::from(gross_spot)
                .checked_mul(pair.spread_bps as u128)
                .ok_or_else(|| RfqError::new(RfqErrorCode::ErrInternalOverflow))?
                / 10_000u128;
            let spread = u64::try_from(spread_u128)
                .map_err(|_| RfqError::new(RfqErrorCode::ErrInternalOverflow))?;
            (gross_spot.saturating_sub(spread), spread)
        } else {
            let bonus_u128 = u128::from(gross_spot)
                .checked_mul(pair.spread_bps.unsigned_abs() as u128)
                .ok_or_else(|| RfqError::new(RfqErrorCode::ErrInternalOverflow))?
                / 10_000u128;
            let bonus = u64::try_from(bonus_u128)
                .map_err(|_| RfqError::new(RfqErrorCode::ErrInternalOverflow))?;
            let total = gross_spot
                .checked_add(bonus)
                .ok_or_else(|| RfqError::new(RfqErrorCode::ErrInternalOverflow))?;
            (total, 0)
        };

        let total_counter_fees = pair
            .l2_gas_fee_atomic
            .checked_add(pair.counter_chain_fee_atomic)
            .ok_or_else(|| RfqError::new(RfqErrorCode::ErrInternalOverflow))?;
        let receive_amount_atomic = after_spread.saturating_sub(total_counter_fees);
        if receive_amount_atomic == 0 {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrAmountOutOfRange,
                "send_amount_atomic",
            ));
        }

        self.quote_seq = self
            .quote_seq
            .checked_add(1)
            .ok_or_else(|| RfqError::new(RfqErrorCode::ErrInternalOverflow))?;
        let mut id_preimage = Vec::with_capacity(128);
        id_preimage.extend_from_slice(RFQ_QUOTE_ID_DOMAIN);
        id_preimage.extend_from_slice(&self.maker_xonly_pubkey);
        id_preimage.extend_from_slice(&self.quote_seq.to_be_bytes());
        id_preimage.extend_from_slice(&now.to_be_bytes());
        id_preimage.extend_from_slice(req.pair_id.as_bytes());
        id_preimage.extend_from_slice(req.client_nonce.as_bytes());
        id_preimage.extend_from_slice(aux_rand);
        let quote_id = sha256(&id_preimage);

        let expires_at = now
            .checked_add(ttl)
            .ok_or_else(|| RfqError::new(RfqErrorCode::ErrInternalOverflow))?;
        let expiry_height = self
            .current_btc_height
            .checked_add(pair.btc_csv_blocks)
            .ok_or_else(|| RfqError::new(RfqErrorCode::ErrInternalOverflow))?;
        let btc_window_secs = u64::from(pair.btc_csv_blocks)
            .checked_mul(BTC_BLOCK_SECS)
            .ok_or_else(|| RfqError::new(RfqErrorCode::ErrInternalOverflow))?;
        let expiry_timestamp = now
            .checked_add(btc_window_secs.max(pair.counter_timelock_secs))
            .ok_or_else(|| RfqError::new(RfqErrorCode::ErrInternalOverflow))?;

        let anti_griefing_bond = if self.policy.bond_required {
            AntiGriefingBond::required_btc_sats(self.policy.bond_amount_sats)
        } else {
            AntiGriefingBond::disabled()
        };

        let mut quote = SignedQuote {
            quote_id,
            quote_kind: req.quote_kind,
            pair_id: pair.pair_id.clone(),
            network: self.network,
            counter_network: self.counter_network,
            send_asset: pair.send_asset.clone(),
            receive_asset: pair.receive_asset.clone(),
            send_amount_atomic: req.send_amount_atomic,
            receive_amount_atomic,
            protocol_fee_bps: 0,
            spread_vs_spot_bps: pair.spread_bps,
            spot_price_num: pair.spot_price_num,
            spot_price_den: pair.spot_price_den,
            fee_breakdown: FeeBreakdown {
                l1_miner_fee_sats: pair.l1_miner_fee_sats,
                l2_gas_fee_atomic: pair.l2_gas_fee_atomic,
                counter_chain_fee_atomic: pair.counter_chain_fee_atomic,
                maker_spread_atomic,
            },
            eta_seconds: pair.eta_seconds,
            refund_terms: RefundTerms {
                worst_case_refund_cost_sats: pair.worst_case_refund_cost_sats,
                worst_case_counter_refund_cost_atomic: pair.worst_case_counter_refund_cost_atomic,
                expiry_height,
                expiry_timestamp,
                btc_csv_blocks: pair.btc_csv_blocks,
                counter_timelock_secs: pair.counter_timelock_secs,
            },
            issued_at: now,
            expires_at,
            quote_ttl_secs: ttl,
            anti_griefing_bond,
            maker_xonly_pubkey: self.maker_xonly_pubkey,
            signature: None,
        };

        if req.quote_kind == QuoteKind::Firm {
            sign_quote(&mut quote, self.maker_sk, aux_rand)?;
        }

        self.quotes.insert(
            quote_id,
            StoredQuote {
                quote: quote.clone(),
                accepted: false,
                required_confirmations: pair.btc_min_confs,
            },
        );
        Ok(quote)
    }

    /// Handle `POST /v1/accept`.
    pub fn handle_post_accept(
        &mut self,
        client_ip: &str,
        req: &AcceptRequest,
        now: u64,
    ) -> Result<AcceptResponse, RfqError> {
        // Reclaim any expired unpaid locks before checking caps.
        self.reap_expired_unpaid_locks(now);

        if req.taker_key.trim().is_empty() {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrInvalidRequest,
                "taker_key",
            ));
        }
        if req.swap_commitment == [0u8; 32] {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrInvalidRequest,
                "swap_commitment",
            ));
        }

        self.enforce_rate_limit(
            RateBucket::Accept,
            client_ip,
            Some(req.taker_key.as_str()),
            now,
        )?;

        validate_network_pair(req.network, req.counter_network)?;
        if req.network != self.network || req.counter_network != self.counter_network {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrNetworkMismatch,
                "network",
            ));
        }

        let stored = self
            .quotes
            .get(&req.quote_id)
            .ok_or_else(|| RfqError::with_field(RfqErrorCode::ErrQuoteNotFound, "quote_id"))?;

        if stored.quote.quote_kind != QuoteKind::Firm {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrIndicativeQuoteNotAcceptable,
                "quote_kind",
            ));
        }
        if stored.accepted {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrQuoteAlreadyAccepted,
                "quote_id",
            ));
        }
        if now > stored.quote.expires_at {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrQuoteExpired,
                "quote_id",
            ));
        }
        verify_quote_signature(&stored.quote)?;

        // Anti-griefing concurrent unpaid lock caps (per-taker and global).
        let (taker_unpaid, global_unpaid) = self.count_unpaid_locks(&req.taker_key, client_ip);
        if taker_unpaid >= self.policy.max_concurrent_unpaid_locks_per_taker {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrMaxUnpaidLocksExceeded,
                "taker_key",
            ));
        }
        if global_unpaid >= self.policy.max_global_unpaid_locks {
            return Err(RfqError::new(RfqErrorCode::ErrGlobalLockCapExceeded));
        }

        // Optional refundable anti-griefing bond check.
        let bond_status = if stored.quote.anti_griefing_bond.required {
            let proof = req.bond_proof.as_ref().ok_or_else(|| {
                RfqError::with_field(RfqErrorCode::ErrBondRequired, "bond_proof")
            })?;
            if proof.bond_id == [0u8; 32]
                || proof.bond_commitment == [0u8; 32]
                || proof.bond_amount_sats < stored.quote.anti_griefing_bond.bond_amount_sats
            {
                return Err(RfqError::with_field(
                    RfqErrorCode::ErrBondInvalid,
                    "bond_proof",
                ));
            }
            BondStatus::Held
        } else {
            BondStatus::NotRequired
        };

        let quote_clone = stored.quote.clone();
        let required_confirmations = stored.required_confirmations;
        if let Some(entry) = self.quotes.get_mut(&req.quote_id) {
            entry.accepted = true;
        }

        let mut swap_preimage = Vec::with_capacity(128);
        swap_preimage.extend_from_slice(RFQ_SWAP_ID_DOMAIN);
        swap_preimage.extend_from_slice(&req.quote_id);
        swap_preimage.extend_from_slice(&req.swap_commitment);
        swap_preimage.extend_from_slice(req.taker_key.as_bytes());
        let swap_id = sha256(&swap_preimage);

        let lock_deadline_timestamp = now
            .checked_add(self.policy.lock_deadline_secs)
            .ok_or_else(|| RfqError::new(RfqErrorCode::ErrInternalOverflow))?;

        let view = SwapStatusView {
            swap_id,
            quote_id: req.quote_id,
            pair_id: quote_clone.pair_id,
            network: self.network,
            counter_network: self.counter_network,
            state: SwapState::Quoted,
            send_amount_atomic: quote_clone.send_amount_atomic,
            receive_amount_atomic: quote_clone.receive_amount_atomic,
            lock_txid: None,
            settlement_txid: None,
            confirmations: 0,
            required_confirmations,
            lock_deadline_timestamp,
            expiry_height: quote_clone.refund_terms.expiry_height,
            expiry_timestamp: quote_clone.refund_terms.expiry_timestamp,
            expired_unpaid: false,
            bond_status,
            updated_at: now,
        };

        self.swaps.insert(
            swap_id,
            StoredSwap {
                view,
                taker_key: req.taker_key.clone(),
                client_ip: client_ip.to_string(),
                counts_as_unpaid_lock: true,
            },
        );

        Ok(AcceptResponse {
            swap_id,
            quote_id: req.quote_id,
            state: SwapState::Quoted,
            network: self.network,
            counter_network: self.counter_network,
            lock_deadline_timestamp,
            bond_status,
        })
    }

    /// Handle `GET /v1/swap/{id}`.
    pub fn handle_get_swap(
        &mut self,
        client_ip: &str,
        swap_id: &[u8; 32],
        now: u64,
    ) -> Result<SwapStatusView, RfqError> {
        self.enforce_rate_limit(RateBucket::Read, client_ip, None, now)?;
        self.reap_expired_unpaid_locks(now);
        self.swaps
            .get(swap_id)
            .map(|s| s.view.clone())
            .ok_or_else(|| RfqError::with_field(RfqErrorCode::ErrSwapNotFound, "swap_id"))
    }

    /// Advance a swap along the single-screen state machine
    /// (`Quoted -> Locked -> Confirmed -> Claimed | Refunded`).
    pub fn advance_swap_state(
        &mut self,
        swap_id: &[u8; 32],
        next_state: SwapState,
        txid_hex: Option<String>,
        confirmations: u32,
        now: u64,
    ) -> Result<SwapStatusView, RfqError> {
        self.reap_expired_unpaid_locks(now);
        let swap = self
            .swaps
            .get_mut(swap_id)
            .ok_or_else(|| RfqError::with_field(RfqErrorCode::ErrSwapNotFound, "swap_id"))?;

        if swap.view.expired_unpaid || !swap.view.state.can_transition_to(next_state) {
            return Err(RfqError::with_field(
                RfqErrorCode::ErrInvalidStateTransition,
                "state",
            ));
        }

        match next_state {
            SwapState::Locked => {
                if txid_hex.as_deref().unwrap_or("").is_empty() {
                    return Err(RfqError::with_field(
                        RfqErrorCode::ErrInvalidRequest,
                        "lock_txid",
                    ));
                }
                swap.counts_as_unpaid_lock = false;
                swap.view.lock_txid = txid_hex;
                swap.view.confirmations = confirmations;
            }
            SwapState::Confirmed => {
                if confirmations < swap.view.required_confirmations {
                    return Err(RfqError::with_field(
                        RfqErrorCode::ErrTimelockSafetyViolation,
                        "confirmations",
                    ));
                }
                swap.view.confirmations = confirmations;
            }
            SwapState::Claimed => {
                if txid_hex.as_deref().unwrap_or("").is_empty() {
                    return Err(RfqError::with_field(
                        RfqErrorCode::ErrInvalidRequest,
                        "settlement_txid",
                    ));
                }
                swap.view.settlement_txid = txid_hex;
                if swap.view.bond_status == BondStatus::Held {
                    swap.view.bond_status = BondStatus::Refunded;
                }
            }
            SwapState::Refunded => {
                if txid_hex.as_deref().unwrap_or("").is_empty() {
                    return Err(RfqError::with_field(
                        RfqErrorCode::ErrInvalidRequest,
                        "settlement_txid",
                    ));
                }
                swap.view.settlement_txid = txid_hex;
                if swap.view.bond_status == BondStatus::Held {
                    swap.view.bond_status = BondStatus::Refunded;
                }
            }
            SwapState::Quoted => {
                return Err(RfqError::with_field(
                    RfqErrorCode::ErrInvalidStateTransition,
                    "state",
                ));
            }
        }

        swap.view.state = next_state;
        swap.view.updated_at = now;
        Ok(swap.view.clone())
    }
}

fn escape_json_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_maker_sk() -> Scalar {
        Scalar::from_be_bytes_mod_n(&sha256(b"rfq-test-maker-secret-key"))
    }

    fn signet_xmr_pair() -> PairConfig {
        PairConfig {
            pair_id: "BTC-XMR".to_string(),
            send_asset: "BTC".to_string(),
            receive_asset: "XMR".to_string(),
            min_send_atomic: 50_000,
            max_send_atomic: 5_000_000,
            spot_price_num: 500_000_000_000,
            spot_price_den: 100_000,
            spread_bps: 35,
            protocol_fee_bps: 0,
            l1_miner_fee_sats: 1_200,
            l2_gas_fee_atomic: 0,
            counter_chain_fee_atomic: 50_000_000,
            worst_case_refund_cost_sats: 1_800,
            worst_case_counter_refund_cost_atomic: 50_000_000,
            btc_min_confs: 1,
            btc_csv_blocks: 24,
            counter_timelock_secs: 7_200,
            btc_locks_first: true,
            eta_seconds: 900,
        }
    }

    fn mainnet_arb_usdt_pair() -> PairConfig {
        PairConfig {
            pair_id: "BTC-USDT_ARB".to_string(),
            send_asset: "BTC".to_string(),
            receive_asset: "USDT".to_string(),
            min_send_atomic: 100_000,
            max_send_atomic: 10_000_000,
            spot_price_num: 95_000_000,
            spot_price_den: 100_000,
            spread_bps: 25,
            protocol_fee_bps: 0,
            l1_miner_fee_sats: 2_500,
            l2_gas_fee_atomic: 50_000,
            counter_chain_fee_atomic: 0,
            worst_case_refund_cost_sats: 4_000,
            worst_case_counter_refund_cost_atomic: 100_000,
            btc_min_confs: 6,
            btc_csv_blocks: 24,
            counter_timelock_secs: 108_000,
            btc_locks_first: false,
            eta_seconds: 1_200,
        }
    }

    fn build_signet_engine(policy: AntiGriefingPolicy) -> RfqMakerEngine {
        RfqMakerEngine::new(RfqMakerConfig {
            maker_sk: test_maker_sk(),
            network: BtcNetwork::Signet,
            counter_network: CounterNetwork::MoneroStagenet,
            current_btc_height: 250_000,
            anti_griefing: policy,
            pairs: vec![signet_xmr_pair()],
        })
        .expect("valid signet engine")
    }

    fn firm_quote_req(taker: &str, nonce: &str) -> QuoteRequest {
        QuoteRequest {
            pair_id: "BTC-XMR".to_string(),
            network: BtcNetwork::Signet,
            counter_network: CounterNetwork::MoneroStagenet,
            send_amount_atomic: 100_000,
            quote_kind: QuoteKind::Firm,
            taker_key: taker.to_string(),
            requested_ttl_secs: Some(30),
            client_nonce: nonce.to_string(),
        }
    }

    #[test]
    fn test_quote_signing_verification_and_tamper_rejection() {
        let mut engine = build_signet_engine(AntiGriefingPolicy::default());
        let aux = sha256(b"aux-1");
        let quote = engine
            .handle_post_quote("127.0.0.1", &firm_quote_req("taker-a", "n1"), 1_798_380_000, &aux)
            .expect("firm quote");

        assert_eq!(quote.protocol_fee_bps, 0);
        assert!(quote.signature.is_some());
        verify_quote_signature(&quote).expect("valid BIP-340 quote signature");

        // Attack: tamper with receive_amount_atomic -> must fail signature verification.
        let mut tampered_amt = quote.clone();
        tampered_amt.receive_amount_atomic += 1;
        assert_eq!(
            verify_quote_signature(&tampered_amt).unwrap_err().code,
            RfqErrorCode::ErrInvalidSignature
        );

        // Attack: tamper with expires_at to extend free option -> must fail.
        let mut tampered_exp = quote.clone();
        tampered_exp.expires_at += 600;
        assert_eq!(
            verify_quote_signature(&tampered_exp).unwrap_err().code,
            RfqErrorCode::ErrInvalidSignature
        );

        // Attack: forge signature with different key -> must fail.
        let mut wrong_key = quote.clone();
        wrong_key.maker_xonly_pubkey[0] ^= 0x01;
        assert_eq!(
            verify_quote_signature(&wrong_key).unwrap_err().code,
            RfqErrorCode::ErrInvalidSignature
        );
    }

    #[test]
    fn test_indicative_quote_cannot_be_accepted() {
        let mut engine = build_signet_engine(AntiGriefingPolicy::default());
        let aux = sha256(b"aux-ind");
        let mut req = firm_quote_req("taker-a", "n-ind");
        req.quote_kind = QuoteKind::Indicative;
        let quote = engine
            .handle_post_quote("127.0.0.1", &req, 1_000, &aux)
            .expect("indicative quote");
        assert!(quote.signature.is_none());

        let err = engine
            .handle_post_accept(
                "127.0.0.1",
                &AcceptRequest {
                    quote_id: quote.quote_id,
                    network: BtcNetwork::Signet,
                    counter_network: CounterNetwork::MoneroStagenet,
                    taker_key: "taker-a".to_string(),
                    swap_commitment: [0x11; 32],
                    bond_proof: None,
                },
                1_005,
            )
            .unwrap_err();
        assert_eq!(err.code, RfqErrorCode::ErrIndicativeQuoteNotAcceptable);
        assert_eq!(err.http_status, 400);
    }

    #[test]
    fn test_expiry_enforcement_and_replay_rejection() {
        let mut engine = build_signet_engine(AntiGriefingPolicy::default());
        let aux = sha256(b"aux-exp");

        // Attack: request TTL above hard protocol ceiling -> rejected.
        let mut long_ttl = firm_quote_req("taker-a", "n-ttl");
        long_ttl.requested_ttl_secs = Some(MAX_PROTOCOL_FIRM_QUOTE_TTL_SECS + 1);
        let err = engine
            .handle_post_quote("127.0.0.1", &long_ttl, 1_000, &aux)
            .unwrap_err();
        assert_eq!(err.code, RfqErrorCode::ErrQuoteTtlExceeded);

        // Issue a 30s firm quote and attempt accept at t = 1031 (expired).
        let q1 = engine
            .handle_post_quote("127.0.0.1", &firm_quote_req("taker-a", "n-q1"), 1_000, &aux)
            .expect("q1");
        let err = engine
            .handle_post_accept(
                "127.0.0.1",
                &AcceptRequest {
                    quote_id: q1.quote_id,
                    network: BtcNetwork::Signet,
                    counter_network: CounterNetwork::MoneroStagenet,
                    taker_key: "taker-a".to_string(),
                    swap_commitment: [0x22; 32],
                    bond_proof: None,
                },
                1_031,
            )
            .unwrap_err();
        assert_eq!(err.code, RfqErrorCode::ErrQuoteExpired);
        assert_eq!(err.http_status, 410);

        // Issue a fresh quote, accept once, then replay accept -> must reject.
        let q2 = engine
            .handle_post_quote("127.0.0.1", &firm_quote_req("taker-a", "n-q2"), 1_050, &aux)
            .expect("q2");
        let acc = AcceptRequest {
            quote_id: q2.quote_id,
            network: BtcNetwork::Signet,
            counter_network: CounterNetwork::MoneroStagenet,
            taker_key: "taker-a".to_string(),
            swap_commitment: [0x33; 32],
            bond_proof: None,
        };
        engine.handle_post_accept("127.0.0.1", &acc, 1_060).expect("first accept");
        let replay_err = engine.handle_post_accept("127.0.0.1", &acc, 1_061).unwrap_err();
        assert_eq!(replay_err.code, RfqErrorCode::ErrQuoteAlreadyAccepted);
        assert_eq!(replay_err.http_status, 409);
    }

    #[test]
    fn test_anti_griefing_rate_limits_and_recovery() {
        let mut policy = AntiGriefingPolicy::default();
        policy.quote_rate_limit_per_min = 2;
        let mut engine = build_signet_engine(policy);
        let aux = sha256(b"aux-rl");

        engine
            .handle_post_quote("10.0.0.1", &firm_quote_req("taker-a", "1"), 2_000, &aux)
            .expect("1st quote");
        engine
            .handle_post_quote("10.0.0.1", &firm_quote_req("taker-a", "2"), 2_010, &aux)
            .expect("2nd quote");

        // 3rd quote within 60s from same IP -> ERR_RATE_LIMITED (429) with retry_after_secs.
        let err = engine
            .handle_post_quote("10.0.0.1", &firm_quote_req("taker-b", "3"), 2_020, &aux)
            .unwrap_err();
        assert_eq!(err.code, RfqErrorCode::ErrRateLimited);
        assert_eq!(err.http_status, 429);
        assert!(err.retry_after_secs.unwrap_or(0) > 0);

        // Same taker_key from a different IP is ALSO rate-limited by per-key bucket.
        let key_err = engine
            .handle_post_quote("10.0.0.2", &firm_quote_req("taker-a", "4"), 2_020, &aux)
            .unwrap_err();
        assert_eq!(key_err.code, RfqErrorCode::ErrRateLimited);
        assert_eq!(key_err.field, Some("taker_key"));

        // After sliding window expires (t = 2061), requests succeed again.
        engine
            .handle_post_quote("10.0.0.1", &firm_quote_req("taker-a", "5"), 2_061, &aux)
            .expect("recovered after window");
    }

    #[test]
    fn test_anti_griefing_unpaid_lock_caps_and_reclamation() {
        let mut policy = AntiGriefingPolicy::default();
        policy.max_concurrent_unpaid_locks_per_taker = 2;
        policy.max_global_unpaid_locks = 3;
        policy.lock_deadline_secs = 300;
        let mut engine = build_signet_engine(policy);
        let aux = sha256(b"aux-cap");

        let accept_for = |eng: &mut RfqMakerEngine, ip: &str, taker: &str, idx: u8, t: u64| {
            let q = eng
                .handle_post_quote(ip, &firm_quote_req(taker, &format!("n-{idx}")), t, &aux)
                .expect("quote");
            eng.handle_post_accept(
                ip,
                &AcceptRequest {
                    quote_id: q.quote_id,
                    network: BtcNetwork::Signet,
                    counter_network: CounterNetwork::MoneroStagenet,
                    taker_key: taker.to_string(),
                    swap_commitment: [idx + 1; 32],
                    bond_proof: None,
                },
                t + 1,
            )
        };

        let s1 = accept_for(&mut engine, "10.0.1.1", "griefer", 1, 5_000).expect("slot 1");
        let _s2 = accept_for(&mut engine, "10.0.1.1", "griefer", 2, 5_002).expect("slot 2");

        // 3rd unpaid lock for same taker -> ERR_MAX_UNPAID_LOCKS_EXCEEDED.
        let err = accept_for(&mut engine, "10.0.1.1", "griefer", 3, 5_004).unwrap_err();
        assert_eq!(err.code, RfqErrorCode::ErrMaxUnpaidLocksExceeded);
        assert_eq!(err.http_status, 429);

        // Honest taker takes 3rd global slot.
        let _s3 = accept_for(&mut engine, "10.0.1.2", "honest-1", 4, 5_006).expect("global slot 3");

        // 4th global unpaid lock -> ERR_GLOBAL_LOCK_CAP_EXCEEDED (503).
        let g_err = accept_for(&mut engine, "10.0.1.3", "honest-2", 5, 5_008).unwrap_err();
        assert_eq!(g_err.code, RfqErrorCode::ErrGlobalLockCapExceeded);
        assert_eq!(g_err.http_status, 503);

        // Once s1 transitions to Locked, its unpaid slot is freed immediately.
        engine
            .advance_swap_state(
                &s1.swap_id,
                SwapState::Locked,
                Some("aa".repeat(32)),
                0,
                5_020,
            )
            .expect("lock s1");
        let _s4 = accept_for(&mut engine, "10.0.1.3", "honest-2", 6, 5_025)
            .expect("freed global slot works");

        // Advancing past lock_deadline_timestamp reclaims remaining unpaid locks.
        let reclaimed = engine.reap_expired_unpaid_locks(5_400);
        assert_eq!(reclaimed, 3);
    }

    #[test]
    fn test_optional_refundable_bond_lifecycle() {
        let mut policy = AntiGriefingPolicy::default();
        policy.bond_required = true;
        policy.bond_amount_sats = 10_000;
        policy.lock_deadline_secs = 120;
        let mut engine = build_signet_engine(policy);
        let aux = sha256(b"aux-bond");

        let q1 = engine
            .handle_post_quote("10.0.2.1", &firm_quote_req("taker-bond", "b1"), 10_000, &aux)
            .expect("q1");
        assert!(q1.anti_griefing_bond.required);
        assert_eq!(q1.anti_griefing_bond.bond_amount_sats, 10_000);

        // Missing bond -> ERR_BOND_REQUIRED (402).
        let err = engine
            .handle_post_accept(
                "10.0.2.1",
                &AcceptRequest {
                    quote_id: q1.quote_id,
                    network: BtcNetwork::Signet,
                    counter_network: CounterNetwork::MoneroStagenet,
                    taker_key: "taker-bond".to_string(),
                    swap_commitment: [0x44; 32],
                    bond_proof: None,
                },
                10_005,
            )
            .unwrap_err();
        assert_eq!(err.code, RfqErrorCode::ErrBondRequired);
        assert_eq!(err.http_status, 402);

        // Underfunded bond -> ERR_BOND_INVALID (400).
        let err = engine
            .handle_post_accept(
                "10.0.2.1",
                &AcceptRequest {
                    quote_id: q1.quote_id,
                    network: BtcNetwork::Signet,
                    counter_network: CounterNetwork::MoneroStagenet,
                    taker_key: "taker-bond".to_string(),
                    swap_commitment: [0x44; 32],
                    bond_proof: Some(BondProof {
                        bond_id: [0xaa; 32],
                        bond_amount_sats: 9_999,
                        bond_commitment: [0xbb; 32],
                    }),
                },
                10_006,
            )
            .unwrap_err();
        assert_eq!(err.code, RfqErrorCode::ErrBondInvalid);

        // Valid bond -> Held -> Claimed -> Refunded.
        let acc = engine
            .handle_post_accept(
                "10.0.2.1",
                &AcceptRequest {
                    quote_id: q1.quote_id,
                    network: BtcNetwork::Signet,
                    counter_network: CounterNetwork::MoneroStagenet,
                    taker_key: "taker-bond".to_string(),
                    swap_commitment: [0x44; 32],
                    bond_proof: Some(BondProof {
                        bond_id: [0xaa; 32],
                        bond_amount_sats: 10_000,
                        bond_commitment: [0xbb; 32],
                    }),
                },
                10_007,
            )
            .expect("accepted with bond");
        assert_eq!(acc.bond_status, BondStatus::Held);

        engine
            .advance_swap_state(&acc.swap_id, SwapState::Locked, Some("11".repeat(32)), 0, 10_020)
            .expect("locked");
        engine
            .advance_swap_state(&acc.swap_id, SwapState::Confirmed, None, 1, 10_040)
            .expect("confirmed");
        let claimed = engine
            .advance_swap_state(&acc.swap_id, SwapState::Claimed, Some("22".repeat(32)), 1, 10_060)
            .expect("claimed");
        assert_eq!(claimed.bond_status, BondStatus::Refunded);

        // Second swap abandoned unpaid -> bond forfeited upon expiry.
        let q2 = engine
            .handle_post_quote("10.0.2.1", &firm_quote_req("taker-bond", "b2"), 10_100, &aux)
            .expect("q2");
        let acc2 = engine
            .handle_post_accept(
                "10.0.2.1",
                &AcceptRequest {
                    quote_id: q2.quote_id,
                    network: BtcNetwork::Signet,
                    counter_network: CounterNetwork::MoneroStagenet,
                    taker_key: "taker-bond".to_string(),
                    swap_commitment: [0x55; 32],
                    bond_proof: Some(BondProof {
                        bond_id: [0xcc; 32],
                        bond_amount_sats: 10_000,
                        bond_commitment: [0xdd; 32],
                    }),
                },
                10_105,
            )
            .expect("acc2");
        let status2 = engine
            .handle_get_swap("10.0.2.1", &acc2.swap_id, 10_300)
            .expect("status2");
        assert!(status2.expired_unpaid);
        assert_eq!(status2.bond_status, BondStatus::Forfeited);
    }

    #[test]
    fn test_strict_network_isolation_and_mainnet_arb_usdt() {
        // Mixed mainnet BTC + stagenet XMR must fail at config construction.
        let mixed = RfqMakerEngine::new(RfqMakerConfig {
            maker_sk: test_maker_sk(),
            network: BtcNetwork::Mainnet,
            counter_network: CounterNetwork::MoneroStagenet,
            current_btc_height: 900_000,
            anti_griefing: AntiGriefingPolicy::default(),
            pairs: vec![mainnet_arb_usdt_pair()],
        });
        assert_eq!(mixed.err().unwrap().code, RfqErrorCode::ErrNetworkMismatch);

        // Mixed signet BTC + Arbitrum One mainnet must fail.
        assert_eq!(
            validate_network_pair(BtcNetwork::Signet, CounterNetwork::ArbitrumOne)
                .unwrap_err()
                .code,
            RfqErrorCode::ErrNetworkMismatch
        );

        // Valid mainnet BTC <-> Arbitrum One USDT engine rejects testnet request.
        let mut engine = RfqMakerEngine::new(RfqMakerConfig {
            maker_sk: test_maker_sk(),
            network: BtcNetwork::Mainnet,
            counter_network: CounterNetwork::ArbitrumOne,
            current_btc_height: 900_000,
            anti_griefing: AntiGriefingPolicy::default(),
            pairs: vec![mainnet_arb_usdt_pair()],
        })
        .expect("valid mainnet engine");

        let aux = sha256(b"aux-net");
        let wrong_net_req = QuoteRequest {
            pair_id: "BTC-USDT_ARB".to_string(),
            network: BtcNetwork::Signet,
            counter_network: CounterNetwork::ArbitrumSepolia,
            send_amount_atomic: 100_000,
            quote_kind: QuoteKind::Firm,
            taker_key: "taker-net".to_string(),
            requested_ttl_secs: Some(30),
            client_nonce: "net1".to_string(),
        };
        assert_eq!(
            engine
                .handle_post_quote("127.0.0.1", &wrong_net_req, 1_000, &aux)
                .unwrap_err()
                .code,
            RfqErrorCode::ErrNetworkMismatch
        );
    }

    #[test]
    fn test_single_screen_state_machine_and_illegal_transitions() {
        let mut engine = build_signet_engine(AntiGriefingPolicy::default());
        let aux = sha256(b"aux-sm");
        let q = engine
            .handle_post_quote("127.0.0.1", &firm_quote_req("taker-sm", "sm1"), 1_000, &aux)
            .expect("q");
        let acc = engine
            .handle_post_accept(
                "127.0.0.1",
                &AcceptRequest {
                    quote_id: q.quote_id,
                    network: BtcNetwork::Signet,
                    counter_network: CounterNetwork::MoneroStagenet,
                    taker_key: "taker-sm".to_string(),
                    swap_commitment: [0x77; 32],
                    bond_proof: None,
                },
                1_005,
            )
            .expect("acc");

        // Attack: skip Locked and jump directly Quoted -> Claimed.
        assert_eq!(
            engine
                .advance_swap_state(&acc.swap_id, SwapState::Claimed, Some("aa".repeat(32)), 1, 1_010)
                .unwrap_err()
                .code,
            RfqErrorCode::ErrInvalidStateTransition
        );

        // Valid Quoted -> Locked -> Confirmed -> Refunded path.
        engine
            .advance_swap_state(&acc.swap_id, SwapState::Locked, Some("bb".repeat(32)), 0, 1_015)
            .expect("locked");
        // Zero-conf cannot advance to Confirmed.
        assert_eq!(
            engine
                .advance_swap_state(&acc.swap_id, SwapState::Confirmed, None, 0, 1_020)
                .unwrap_err()
                .code,
            RfqErrorCode::ErrTimelockSafetyViolation
        );
        engine
            .advance_swap_state(&acc.swap_id, SwapState::Confirmed, None, 1, 1_025)
            .expect("confirmed");
        let refunded = engine
            .advance_swap_state(&acc.swap_id, SwapState::Refunded, Some("cc".repeat(32)), 1, 1_030)
            .expect("refunded");
        assert_eq!(refunded.state, SwapState::Refunded);

        // Terminal state cannot transition to Claimed.
        assert_eq!(
            engine
                .advance_swap_state(&acc.swap_id, SwapState::Claimed, Some("dd".repeat(32)), 1, 1_035)
                .unwrap_err()
                .code,
            RfqErrorCode::ErrInvalidStateTransition
        );
    }

    #[test]
    fn test_zero_protocol_fee_and_deterministic_error_json() {
        let mut bad_pair = signet_xmr_pair();
        bad_pair.protocol_fee_bps = 5;
        let err = RfqMakerEngine::new(RfqMakerConfig {
            maker_sk: test_maker_sk(),
            network: BtcNetwork::Signet,
            counter_network: CounterNetwork::MoneroStagenet,
            current_btc_height: 250_000,
            anti_griefing: AntiGriefingPolicy::default(),
            pairs: vec![bad_pair],
        })
        .err()
        .unwrap();
        assert_eq!(err.code, RfqErrorCode::ErrZeroProtocolFeeViolation);

        // Verify deterministic JSON error format contains only exact keys (no prose).
        let json = err.to_json();
        assert_eq!(
            json,
            r#"{"error":{"code":"ERR_ZERO_PROTOCOL_FEE_VIOLATION","http_status":400,"retry_after_secs":null,"field":"protocol_fee_bps"}}"#
        );

        let rl_json = RfqError::rate_limited(42, "client_ip").to_json();
        assert_eq!(
            rl_json,
            r#"{"error":{"code":"ERR_RATE_LIMITED","http_status":429,"retry_after_secs":42,"field":"client_ip"}}"#
        );

        // Verify PairsResponse and SignedQuote deterministic JSON serialization.
        let mut engine = build_signet_engine(AntiGriefingPolicy::default());
        let pairs_json = engine.handle_get_pairs("127.0.0.1", 1_000).unwrap().to_json();
        assert!(pairs_json.contains("\"protocol_version\":\"rfq/v1\""));
        assert!(pairs_json.contains("\"protocol_fee_bps\":0"));
        assert!(pairs_json.contains("\"pair_id\":\"BTC-XMR\""));
    }
}
