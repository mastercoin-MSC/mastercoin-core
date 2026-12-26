//! `mastercoin-hyperliquid` — Zero-dependency, **zero-tollman** `std`-only Rust
//! Hyperliquid EIP-712 + MessagePack action builder, trade-only Agent Wallet,
//! risk policy fence, and private 2-hop funding planner.
//!
//! Design invariants:
//! 1. **Zero Tollman:** Never attaches any third-party `builder` fee or surcharge
//!    (`BUILDER_FEE_BPS == 0`). Users interact directly with Hyperliquid over Tor/HTTPS.
//! 2. **Trade-Only Agent Wallet:** Can construct & digest `order`, `cancel`, and
//!    `updateLeverage` actions — architecturally incapable of signing withdrawals
//!    (`withdraw3`, `usdSend`, `spotSend`).
//! 3. **Testnet by Default:** `TradeRiskPolicy::default()` pins `allow_mainnet = false`
//!    (`https://api.hyperliquid-testnet.xyz`) until explicitly opted in.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use mastercoin_swap::monero_leg::keccak256;
use mastercoin_wire::hex;

/// Zero-tollman invariant: Mastercoin never attaches a builder/rent-seeking fee.
pub const BUILDER_FEE_BPS: u32 = 0;

pub const HYPERLIQUID_MAINNET_API: &str = "https://api.hyperliquid.xyz";
pub const HYPERLIQUID_TESTNET_API: &str = "https://api.hyperliquid-testnet.xyz";

const MAX_DECIMAL_FRAC_DIGITS: usize = 18;
const MAX_TICKER_LEN: usize = 32;
/// Upper bound on cancel entries per batch to prevent unbounded allocation / oversized payloads.
pub const MAX_BATCH_CANCELS: usize = 64;

fn validate_ticker(raw: &str, label: &str) -> Result<String, String> {
    let sym = raw.trim().to_ascii_uppercase();
    if sym.is_empty()
        || sym.len() > MAX_TICKER_LEN
        || !sym
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "{label} must be 1..={MAX_TICKER_LEN} ASCII alphanumeric/'-'/'_' characters"
        ));
    }
    Ok(sym)
}

fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// Minimal canonical MessagePack encoder (zero external deps)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum MsgPack {
    Bool(bool),
    Uint(u64),
    Str(String),
    Array(Vec<MsgPack>),
    Map(Vec<(String, MsgPack)>),
}

impl MsgPack {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            MsgPack::Bool(false) => out.push(0xc2),
            MsgPack::Bool(true) => out.push(0xc3),
            MsgPack::Uint(v) => {
                if *v <= 0x7f {
                    out.push(*v as u8);
                } else if *v <= u8::MAX as u64 {
                    out.push(0xcc);
                    out.push(*v as u8);
                } else if *v <= u16::MAX as u64 {
                    out.push(0xcd);
                    out.extend_from_slice(&(*v as u16).to_be_bytes());
                } else if *v <= u32::MAX as u64 {
                    out.push(0xce);
                    out.extend_from_slice(&(*v as u32).to_be_bytes());
                } else {
                    out.push(0xcf);
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            MsgPack::Str(s) => encode_mp_str(s, out),
            MsgPack::Array(items) => {
                let len = items.len();
                if len <= 15 {
                    out.push(0x90 | (len as u8));
                } else if len <= u16::MAX as usize {
                    out.push(0xdc);
                    out.extend_from_slice(&(len as u16).to_be_bytes());
                } else {
                    out.push(0xdd);
                    out.extend_from_slice(&(len as u32).to_be_bytes());
                }
                for item in items {
                    item.encode_into(out);
                }
            }
            MsgPack::Map(entries) => {
                let len = entries.len();
                if len <= 15 {
                    out.push(0x80 | (len as u8));
                } else if len <= u16::MAX as usize {
                    out.push(0xde);
                    out.extend_from_slice(&(len as u16).to_be_bytes());
                } else {
                    out.push(0xdf);
                    out.extend_from_slice(&(len as u32).to_be_bytes());
                }
                for (k, v) in entries {
                    encode_mp_str(k, out);
                    v.encode_into(out);
                }
            }
        }
    }
}

fn encode_mp_str(s: &str, out: &mut Vec<u8>) {
    let bytes = s.as_bytes();
    let len = bytes.len();
    if len <= 31 {
        out.push(0xa0 | (len as u8));
    } else if len <= u8::MAX as usize {
        out.push(0xd9);
        out.push(len as u8);
    } else if len <= u16::MAX as usize {
        out.push(0xda);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0xdb);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(bytes);
}

// ---------------------------------------------------------------------------
// EIP-712 Typed Data & Hyperliquid L1 Phantom Agent Hashing
// ---------------------------------------------------------------------------

/// Hyperliquid L1 Exchange EIP-712 domain separator:
/// `EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)`
/// with `name = "Exchange"`, `version = "1"`, `chainId = 1337`, `verifyingContract = 0x0000...0000`.
pub fn hyperliquid_exchange_domain_separator() -> [u8; 32] {
    let type_hash = keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let name_hash = keccak256(b"Exchange");
    let version_hash = keccak256(b"1");
    let mut chain_id = [0u8; 32];
    chain_id[30..32].copy_from_slice(&1337u16.to_be_bytes());
    let verifying_contract = [0u8; 32];

    let mut buf = Vec::with_capacity(32 * 5);
    buf.extend_from_slice(&type_hash);
    buf.extend_from_slice(&name_hash);
    buf.extend_from_slice(&version_hash);
    buf.extend_from_slice(&chain_id);
    buf.extend_from_slice(&verifying_contract);
    keccak256(&buf)
}

/// Compute Hyperliquid `connectionId = keccak256(msgpack(action) || nonce_be8 || vault_flag [|| vault_addr_20])`.
pub fn hyperliquid_connection_id(
    action_msgpack: &[u8],
    nonce_ms: u64,
    vault_address_20: Option<[u8; 20]>,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(action_msgpack.len() + 8 + 1 + 20);
    buf.extend_from_slice(action_msgpack);
    buf.extend_from_slice(&nonce_ms.to_be_bytes());
    match vault_address_20 {
        None => buf.push(0x00),
        Some(addr) => {
            buf.push(0x01);
            buf.extend_from_slice(&addr);
        }
    }
    keccak256(&buf)
}

/// Compute Hyperliquid EIP-712 Phantom Agent signing digest:
/// `keccak256("\x19\x01" || domainSeparator || hashStruct(Agent(string source,bytes32 connectionId)))`
/// where `source = "a"` (mainnet) or `"b"` (testnet).
pub fn hyperliquid_phantom_agent_digest(
    connection_id: [u8; 32],
    is_mainnet: bool,
) -> [u8; 32] {
    let agent_type_hash = keccak256(b"Agent(string source,bytes32 connectionId)");
    let source_hash = keccak256(if is_mainnet { b"a" } else { b"b" });

    let mut struct_buf = Vec::with_capacity(32 * 3);
    struct_buf.extend_from_slice(&agent_type_hash);
    struct_buf.extend_from_slice(&source_hash);
    struct_buf.extend_from_slice(&connection_id);
    let struct_hash = keccak256(&struct_buf);

    let domain_sep = hyperliquid_exchange_domain_separator();
    let mut final_buf = Vec::with_capacity(2 + 32 + 32);
    final_buf.extend_from_slice(&[0x19, 0x01]);
    final_buf.extend_from_slice(&domain_sep);
    final_buf.extend_from_slice(&struct_hash);
    keccak256(&final_buf)
}

// ---------------------------------------------------------------------------
// Order, Cancel, Leverage Types & Risk Policy (Zero-Tollman, Trade-Only)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeInForce {
    Gtc,
    Ioc,
    Alo,
}

impl TimeInForce {
    pub fn as_str(&self) -> &'static str {
        match self {
            TimeInForce::Gtc => "Gtc",
            TimeInForce::Ioc => "Ioc",
            TimeInForce::Alo => "Alo",
        }
    }

    pub fn parse_strict(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "gtc" => Ok(TimeInForce::Gtc),
            "ioc" => Ok(TimeInForce::Ioc),
            "alo" | "post_only" => Ok(TimeInForce::Alo),
            other => Err(format!("unsupported tif '{other}' (use Gtc, Ioc, or Alo)")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OrderIntent {
    pub asset_index: u32,
    pub symbol: String,
    pub is_buy: bool,
    pub limit_px: String,
    pub size: String,
    pub reduce_only: bool,
    pub tif: TimeInForce,
    pub leverage: u32,
    pub nonce_ms: u64,
    pub is_mainnet: bool,
}

#[derive(Debug, Clone)]
pub struct TradeRiskPolicy {
    pub allow_mainnet: bool,
    pub max_notional_usd: f64,
    pub max_leverage: u32,
    pub allowed_symbols: Vec<String>,
    pub require_tor_socks5: bool,
}

impl Default for TradeRiskPolicy {
    fn default() -> Self {
        Self {
            allow_mainnet: false,
            max_notional_usd: 1_000.0,
            max_leverage: 5,
            allowed_symbols: vec![
                "BTC".to_string(),
                "ETH".to_string(),
                "SOL".to_string(),
                "XMR".to_string(),
            ],
            require_tor_socks5: true,
        }
    }
}

impl TradeRiskPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if !self.max_notional_usd.is_finite() || self.max_notional_usd <= 0.0 {
            return Err("TradeRiskPolicy.max_notional_usd must be finite and > 0".to_string());
        }
        if self.max_leverage == 0 {
            return Err("TradeRiskPolicy.max_leverage must be >= 1".to_string());
        }
        Ok(())
    }
}

/// Canonical formatted Hyperliquid order digest & wire payload (zero builder fee).
#[derive(Debug, Clone)]
pub struct BuiltOrderIntent {
    pub endpoint: &'static str,
    pub is_mainnet: bool,
    pub notional_usd: f64,
    pub builder_fee_bps: u32,
    pub msgpack_hex: String,
    pub connection_id_hex: String,
    pub eip712_digest_hex: String,
    pub action_json: String,
}

/// secp256k1 group order `n`: valid agent signing keys satisfy `1 <= key < n`.
const SECP256K1_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

fn is_valid_secp256k1_key(key: &[u8; 32]) -> bool {
    // Branch-accumulating (no per-byte early exit) check for `1 <= key < n`.
    let mut any_nonzero = 0u8;
    let mut less = 0u8;
    let mut greater = 0u8;
    for i in 0..32 {
        any_nonzero |= key[i];
        let undecided = (less ^ 1) & (greater ^ 1);
        less |= undecided & u8::from(key[i] < SECP256K1_ORDER[i]);
        greater |= undecided & u8::from(key[i] > SECP256K1_ORDER[i]);
    }
    std::hint::black_box(less == 1 && any_nonzero != 0)
}

/// Parse a positive decimal string into exact `(scaled_u128, scale, f64)` with
/// `scale <= 18`, rejecting malformed strings, multiple dots, non-positive values,
/// and integer overflow.
fn parse_positive_decimal_exact(s: &str, label: &str) -> Result<(u128, u32, f64), String> {
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return Err(format!("{label} must be a positive decimal string"));
    }
    let (raw_int, raw_frac) = match trimmed.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return Err(format!("{label} must contain at most one decimal point"));
            }
            (i, f)
        }
        None => (trimmed, ""),
    };
    if raw_int.is_empty() && raw_frac.is_empty() {
        return Err(format!("{label} must be a positive decimal string"));
    }
    let int_part = raw_int.trim_start_matches('0');
    let frac_part = raw_frac.trim_end_matches('0');
    if int_part.is_empty() && frac_part.is_empty() {
        return Err(format!("{label} must be > 0"));
    }
    if frac_part.len() > MAX_DECIMAL_FRAC_DIGITS {
        return Err(format!(
            "{label} exceeds maximum {MAX_DECIMAL_FRAC_DIGITS} fractional digits"
        ));
    }
    let mut scaled = 0u128;
    for b in int_part.bytes().chain(frac_part.bytes()) {
        let digit = (b - b'0') as u128;
        scaled = scaled
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or_else(|| format!("{label} overflows exact decimal precision"))?;
    }
    let v: f64 = trimmed
        .parse()
        .map_err(|_| format!("invalid decimal {label}"))?;
    if !v.is_finite() || v <= 0.0 {
        return Err(format!("{label} must be > 0"));
    }
    Ok((scaled, frac_part.len() as u32, v))
}

/// Exact mathematical comparison of `prod / 10^total_scale > limit` against any
/// finite positive `f64`, immune to `f64` rounding down near the cap boundary.
fn exact_scaled_exceeds_f64(prod: u128, total_scale: u32, limit: f64) -> bool {
    debug_assert!(limit.is_finite() && limit > 0.0);
    debug_assert!(total_scale <= (MAX_DECIMAL_FRAC_DIGITS * 2) as u32);
    let denom = 10u128.pow(total_scale);
    let quot = prod / denom;
    let rem = prod % denom;

    let limit_trunc = limit.trunc();
    if limit_trunc >= (u128::MAX as f64) {
        return false;
    }
    let limit_floor = limit_trunc as u128;
    if quot > limit_floor {
        return true;
    }
    if quot < limit_floor {
        return false;
    }
    let limit_frac = limit - limit_trunc;
    if limit_frac == 0.0 {
        return rem > 0;
    }
    let bits = limit_frac.to_bits();
    let raw_exp = ((bits >> 52) & 0x7ff) as i32;
    let (mantissa, exp) = if raw_exp == 0 {
        (bits & ((1u64 << 52) - 1), -1074i32)
    } else {
        (
            (bits & ((1u64 << 52) - 1)) | (1u64 << 52),
            raw_exp - 1023 - 52,
        )
    };
    let max_k = (-exp) as u32;
    let mut r = rem;
    for k in 1..=max_k {
        // `r < denom <= 10^36 < 2^120`, so `r * 2` cannot overflow `u128`.
        r <<= 1;
        let prod_bit = if r >= denom {
            r -= denom;
            1u64
        } else {
            0u64
        };
        let shift = max_k - k;
        let lim_bit = if shift >= 64 {
            0u64
        } else {
            (mantissa >> shift) & 1
        };
        if prod_bit > lim_bit {
            return true;
        }
        if prod_bit < lim_bit {
            return false;
        }
    }
    r > 0
}

/// Normalize decimal string per Hyperliquid canonical wire rules
/// (strip leading integer zeros and trailing fractional zeros; e.g. `".50"` -> `"0.5"`,
/// `"0095000.50"` -> `"95000.5"`, `"000"` -> `"0"`).
pub fn canonical_decimal(s: &str) -> String {
    let trimmed = s.trim();
    let (raw_int, raw_frac) = match trimmed.split_once('.') {
        Some((i, f)) => (i, f),
        None => (trimmed, ""),
    };
    let int_part = raw_int.trim_start_matches('0');
    let int_canon = if int_part.is_empty() { "0" } else { int_part };
    let frac_part = raw_frac.trim_end_matches('0');
    if frac_part.is_empty() {
        int_canon.to_string()
    } else {
        format!("{int_canon}.{frac_part}")
    }
}

/// Validate an order against `TradeRiskPolicy` and build the zero-tollman Hyperliquid
/// MessagePack + EIP-712 Phantom Agent digest.
pub fn build_order_intent(
    order: &OrderIntent,
    policy: &TradeRiskPolicy,
) -> Result<BuiltOrderIntent, String> {
    policy.validate()?;
    if order.is_mainnet && !policy.allow_mainnet {
        return Err(
            "mainnet Hyperliquid order refused: policy.allow_mainnet is false (default is testnet)"
                .to_string(),
        );
    }
    let sym = validate_ticker(&order.symbol, "symbol")?;
    if !policy.allowed_symbols.is_empty()
        && !policy
            .allowed_symbols
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&sym))
    {
        return Err(format!(
            "symbol '{sym}' is not in TradeRiskPolicy.allowed_symbols"
        ));
    }
    if order.leverage == 0 || order.leverage > policy.max_leverage {
        return Err(format!(
            "leverage {}x exceeds policy max_leverage ({}x)",
            order.leverage, policy.max_leverage
        ));
    }
    if order.nonce_ms == 0 {
        return Err("nonce_ms must be > 0".to_string());
    }

    let (px_scaled, px_scale, px_f64) = parse_positive_decimal_exact(&order.limit_px, "limit_px")?;
    let (sz_scaled, sz_scale, sz_f64) = parse_positive_decimal_exact(&order.size, "size")?;
    let notional_scaled = px_scaled
        .checked_mul(sz_scaled)
        .ok_or_else(|| "order notional overflows exact u128 decimal precision".to_string())?;
    let total_scale = px_scale + sz_scale;
    let notional_usd = px_f64 * sz_f64;
    if !notional_usd.is_finite()
        || exact_scaled_exceeds_f64(notional_scaled, total_scale, policy.max_notional_usd)
    {
        return Err(format!(
            "order notional ${:.2} exceeds policy max_notional_usd (${:.2})",
            notional_usd, policy.max_notional_usd
        ));
    }

    let px_canon = canonical_decimal(&order.limit_px);
    let sz_canon = canonical_decimal(&order.size);

    // Canonical Hyperliquid L1 order action (zero builder/tollman field!)
    let order_mp = MsgPack::Map(vec![
        ("a".to_string(), MsgPack::Uint(order.asset_index as u64)),
        ("b".to_string(), MsgPack::Bool(order.is_buy)),
        ("p".to_string(), MsgPack::Str(px_canon.clone())),
        ("s".to_string(), MsgPack::Str(sz_canon.clone())),
        ("r".to_string(), MsgPack::Bool(order.reduce_only)),
        (
            "t".to_string(),
            MsgPack::Map(vec![(
                "limit".to_string(),
                MsgPack::Map(vec![(
                    "tif".to_string(),
                    MsgPack::Str(order.tif.as_str().to_string()),
                )]),
            )]),
        ),
    ]);
    let action_mp = MsgPack::Map(vec![
        ("type".to_string(), MsgPack::Str("order".to_string())),
        ("orders".to_string(), MsgPack::Array(vec![order_mp])),
        ("grouping".to_string(), MsgPack::Str("na".to_string())),
    ]);

    let mp_bytes = action_mp.encode();
    let conn_id = hyperliquid_connection_id(&mp_bytes, order.nonce_ms, None);
    let digest = hyperliquid_phantom_agent_digest(conn_id, order.is_mainnet);

    let action_json = format!(
        r#"{{"type":"order","orders":[{{"a":{},"b":{},"p":"{}","s":"{}","r":{},"t":{{"limit":{{"tif":"{}"}}}}}}],"grouping":"na"}}"#,
        order.asset_index,
        order.is_buy,
        px_canon,
        sz_canon,
        order.reduce_only,
        order.tif.as_str(),
    );

    Ok(BuiltOrderIntent {
        endpoint: if order.is_mainnet {
            HYPERLIQUID_MAINNET_API
        } else {
            HYPERLIQUID_TESTNET_API
        },
        is_mainnet: order.is_mainnet,
        notional_usd,
        builder_fee_bps: BUILDER_FEE_BPS,
        msgpack_hex: hex::encode(&mp_bytes),
        connection_id_hex: hex::encode(&conn_id),
        eip712_digest_hex: hex::encode(&digest),
        action_json,
    })
}

/// Single `(asset_index, oid)` target inside a Hyperliquid `cancel` action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelTarget {
    pub asset_index: u32,
    pub symbol: String,
    pub oid: u64,
}

/// Trade-only Hyperliquid `cancel` / batch-cancel action intent.
#[derive(Debug, Clone)]
pub struct BatchCancelIntent {
    pub cancels: Vec<CancelTarget>,
    pub nonce_ms: u64,
    pub is_mainnet: bool,
}

/// Trade-only Hyperliquid `updateLeverage` action intent.
#[derive(Debug, Clone)]
pub struct UpdateLeverageIntent {
    pub asset_index: u32,
    pub symbol: String,
    pub is_cross: bool,
    pub leverage: u32,
    pub nonce_ms: u64,
    pub is_mainnet: bool,
}

/// Canonical formatted Hyperliquid trade-only action digest & wire payload
/// (`cancel` or `updateLeverage`, zero builder/tollman fee).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltTradeAction {
    pub action_type: &'static str,
    pub endpoint: &'static str,
    pub is_mainnet: bool,
    pub builder_fee_bps: u32,
    pub msgpack_hex: String,
    pub connection_id_hex: String,
    pub eip712_digest_hex: String,
    pub action_json: String,
}

fn check_symbol_against_policy(raw_symbol: &str, policy: &TradeRiskPolicy) -> Result<String, String> {
    let sym = validate_ticker(raw_symbol, "symbol")?;
    if !policy.allowed_symbols.is_empty()
        && !policy
            .allowed_symbols
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&sym))
    {
        return Err(format!(
            "symbol '{sym}' is not in TradeRiskPolicy.allowed_symbols"
        ));
    }
    Ok(sym)
}

/// Validate a batch cancel against `TradeRiskPolicy` and build the canonical
/// zero-tollman Hyperliquid `cancel` MessagePack + EIP-712 Phantom Agent digest.
pub fn build_cancel_intent(
    intent: &BatchCancelIntent,
    policy: &TradeRiskPolicy,
) -> Result<BuiltTradeAction, String> {
    policy.validate()?;
    if intent.is_mainnet && !policy.allow_mainnet {
        return Err(
            "mainnet Hyperliquid cancel refused: policy.allow_mainnet is false (default is testnet)"
                .to_string(),
        );
    }
    if intent.nonce_ms == 0 {
        return Err("nonce_ms must be > 0".to_string());
    }
    if intent.cancels.is_empty() || intent.cancels.len() > MAX_BATCH_CANCELS {
        return Err(format!(
            "cancels batch length {} outside 1..={MAX_BATCH_CANCELS}",
            intent.cancels.len()
        ));
    }

    let mut cancel_mps = Vec::with_capacity(intent.cancels.len());
    let mut cancel_jsons = Vec::with_capacity(intent.cancels.len());
    for target in &intent.cancels {
        check_symbol_against_policy(&target.symbol, policy)?;
        if target.oid == 0 {
            return Err("cancel oid must be > 0".to_string());
        }
        cancel_mps.push(MsgPack::Map(vec![
            ("a".to_string(), MsgPack::Uint(target.asset_index as u64)),
            ("o".to_string(), MsgPack::Uint(target.oid)),
        ]));
        cancel_jsons.push(format!(r#"{{"a":{},"o":{}}}"#, target.asset_index, target.oid));
    }

    let action_mp = MsgPack::Map(vec![
        ("type".to_string(), MsgPack::Str("cancel".to_string())),
        ("cancels".to_string(), MsgPack::Array(cancel_mps)),
    ]);
    let mp_bytes = action_mp.encode();
    let conn_id = hyperliquid_connection_id(&mp_bytes, intent.nonce_ms, None);
    let digest = hyperliquid_phantom_agent_digest(conn_id, intent.is_mainnet);
    let action_json = format!(r#"{{"type":"cancel","cancels":[{}]}}"#, cancel_jsons.join(","));

    Ok(BuiltTradeAction {
        action_type: "cancel",
        endpoint: if intent.is_mainnet {
            HYPERLIQUID_MAINNET_API
        } else {
            HYPERLIQUID_TESTNET_API
        },
        is_mainnet: intent.is_mainnet,
        builder_fee_bps: BUILDER_FEE_BPS,
        msgpack_hex: hex::encode(&mp_bytes),
        connection_id_hex: hex::encode(&conn_id),
        eip712_digest_hex: hex::encode(&digest),
        action_json,
    })
}

/// Validate a leverage update against `TradeRiskPolicy` and build the canonical
/// zero-tollman Hyperliquid `updateLeverage` MessagePack + EIP-712 Phantom Agent digest.
pub fn build_update_leverage_intent(
    intent: &UpdateLeverageIntent,
    policy: &TradeRiskPolicy,
) -> Result<BuiltTradeAction, String> {
    policy.validate()?;
    if intent.is_mainnet && !policy.allow_mainnet {
        return Err(
            "mainnet Hyperliquid updateLeverage refused: policy.allow_mainnet is false (default is testnet)"
                .to_string(),
        );
    }
    check_symbol_against_policy(&intent.symbol, policy)?;
    if intent.leverage == 0 || intent.leverage > policy.max_leverage {
        return Err(format!(
            "leverage {}x exceeds policy max_leverage ({}x)",
            intent.leverage, policy.max_leverage
        ));
    }
    if intent.nonce_ms == 0 {
        return Err("nonce_ms must be > 0".to_string());
    }

    let action_mp = MsgPack::Map(vec![
        ("type".to_string(), MsgPack::Str("updateLeverage".to_string())),
        ("asset".to_string(), MsgPack::Uint(intent.asset_index as u64)),
        ("isCross".to_string(), MsgPack::Bool(intent.is_cross)),
        ("leverage".to_string(), MsgPack::Uint(intent.leverage as u64)),
    ]);
    let mp_bytes = action_mp.encode();
    let conn_id = hyperliquid_connection_id(&mp_bytes, intent.nonce_ms, None);
    let digest = hyperliquid_phantom_agent_digest(conn_id, intent.is_mainnet);
    let action_json = format!(
        r#"{{"type":"updateLeverage","asset":{},"isCross":{},"leverage":{}}}"#,
        intent.asset_index, intent.is_cross, intent.leverage
    );

    Ok(BuiltTradeAction {
        action_type: "updateLeverage",
        endpoint: if intent.is_mainnet {
            HYPERLIQUID_MAINNET_API
        } else {
            HYPERLIQUID_TESTNET_API
        },
        is_mainnet: intent.is_mainnet,
        builder_fee_bps: BUILDER_FEE_BPS,
        msgpack_hex: hex::encode(&mp_bytes),
        connection_id_hex: hex::encode(&conn_id),
        eip712_digest_hex: hex::encode(&digest),
        action_json,
    })
}

/// Scoped, trade-only Hyperliquid API Agent Wallet.
///
/// Holds a 32-byte agent signing key (volatile-zeroized on `Drop`) and ONLY
/// authorizes trade actions (order/cancel/leverage) — it has no withdrawal API.
pub struct HyperliquidAgentWallet {
    agent_key: [u8; 32],
    policy: TradeRiskPolicy,
    /// Highest `nonce_ms` successfully prepared by this wallet. Hyperliquid
    /// nonces are replay tokens: reusing one replays (or collides with) the
    /// earlier signed action, so preparation must be strictly increasing.
    last_nonce_ms: AtomicU64,
}

impl fmt::Debug for HyperliquidAgentWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HyperliquidAgentWallet {{ agent_key: [redacted] }}")
    }
}

impl Drop for HyperliquidAgentWallet {
    fn drop(&mut self) {
        zeroize_slice(&mut self.agent_key);
    }
}

impl HyperliquidAgentWallet {
    pub fn from_key_bytes(mut agent_key: [u8; 32], policy: TradeRiskPolicy) -> Result<Self, String> {
        if !is_valid_secp256k1_key(&agent_key) {
            zeroize_slice(&mut agent_key);
            return Err(
                "agent_key must be a valid secp256k1 private key (1 <= key < curve order)"
                    .to_string(),
            );
        }
        if let Err(e) = policy.validate() {
            zeroize_slice(&mut agent_key);
            return Err(e);
        }
        let wallet = Self {
            agent_key,
            policy,
            last_nonce_ms: AtomicU64::new(0),
        };
        // Wipe the caller's by-value copy now that the wallet owns its copy.
        zeroize_slice(&mut agent_key);
        Ok(wallet)
    }

    pub fn policy(&self) -> &TradeRiskPolicy {
        &self.policy
    }

    fn claim_nonce(&self, nonce_ms: u64) -> Result<(), String> {
        // Claim the nonce only for a successfully built action, and only once:
        // a nonce at or below the last claimed one is a replay.
        let mut current = self.last_nonce_ms.load(Ordering::SeqCst);
        loop {
            if nonce_ms <= current {
                return Err(format!(
                    "nonce_ms {nonce_ms} is not greater than the last nonce used by this agent wallet ({current}); refusing to prepare a replayable action"
                ));
            }
            match self.last_nonce_ms.compare_exchange(
                current,
                nonce_ms,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => current = actual,
            }
        }
    }

    pub fn prepare_order(&self, order: &OrderIntent) -> Result<BuiltOrderIntent, String> {
        let built = build_order_intent(order, &self.policy)?;
        self.claim_nonce(order.nonce_ms)?;
        Ok(built)
    }

    pub fn prepare_cancel(&self, cancel: &BatchCancelIntent) -> Result<BuiltTradeAction, String> {
        let built = build_cancel_intent(cancel, &self.policy)?;
        self.claim_nonce(cancel.nonce_ms)?;
        Ok(built)
    }

    pub fn prepare_update_leverage(
        &self,
        update: &UpdateLeverageIntent,
    ) -> Result<BuiltTradeAction, String> {
        let built = build_update_leverage_intent(update, &self.policy)?;
        self.claim_nonce(update.nonce_ms)?;
        Ok(built)
    }

    /// Explicitly refuses any withdrawal action on a trade-only Agent Wallet.
    pub fn reject_withdrawal(&self, action_type: &str) -> Result<(), String> {
        Err(format!(
            "SECURITY BLOCK: trade-only HyperliquidAgentWallet cannot sign withdrawal action '{action_type}'"
        ))
    }
}

/// Privacy-preserving 2-hop funding/exit plan between Mastercoin Shielded / XMR / BTC
/// and Hyperliquid Arbitrum USDC (zero tollman, zero custodian).
#[derive(Debug, Clone)]
pub struct PrivateFundingPlan {
    pub direction: String,
    pub source_asset: String,
    pub destination_asset: String,
    pub amount_usd: f64,
    pub hops: Vec<String>,
    pub tor_onion_required: bool,
    pub zero_tollman: bool,
    pub custody_model: &'static str,
}

pub fn plan_private_funding(
    direction: &str,
    asset: &str,
    amount_usd: f64,
) -> Result<PrivateFundingPlan, String> {
    if !amount_usd.is_finite() || amount_usd <= 0.0 {
        return Err("amount_usd must be positive".to_string());
    }
    let dir = direction.trim().to_ascii_lowercase();
    let sym = validate_ticker(asset, "asset")?;
    match dir.as_str() {
        "deposit" => Ok(PrivateFundingPlan {
            direction: "deposit".to_string(),
            source_asset: sym.clone(),
            destination_asset: "ARB-USDC (Hyperliquid Margin)".to_string(),
            amount_usd,
            hops: vec![
                format!("Hop 1 (Privacy Break): {sym} -> XMR via zero-custodian atomic swap over Tor .onion"),
                "Hop 2 (Fresh Address): XMR -> Arbitrum USDC into a brand-new unlinked EVM address (0 builder/tollman fee)".to_string(),
                "Hop 3 (Direct Deposit): Deposit Arbitrum USDC to Hyperliquid Bridge2 & authorize trade-only API Agent Wallet".to_string(),
            ],
            tor_onion_required: true,
            zero_tollman: true,
            custody_model: "zero_custodian_2hop_atomic",
        }),
        "withdraw" => Ok(PrivateFundingPlan {
            direction: "withdraw".to_string(),
            source_asset: "ARB-USDC (Hyperliquid Margin)".to_string(),
            destination_asset: sym.clone(),
            amount_usd,
            hops: vec![
                "Hop 1 (Self-Custody Withdraw): Withdraw Arbitrum USDC from Hyperliquid to your fresh EVM address".to_string(),
                "Hop 2 (Privacy Break): Arbitrum USDC -> XMR via zero-custodian atomic swap over Tor .onion".to_string(),
                format!("Hop 3 (Consolidate): Sweep XMR -> {sym} (or Shielded msc1... vault) with 0 tollman fee"),
            ],
            tor_onion_required: true,
            zero_tollman: true,
            custody_model: "zero_custodian_2hop_atomic",
        }),
        other => Err(format!("direction must be 'deposit' or 'withdraw' (got '{other}')")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_eip712_domain_and_phantom_agent_digest_deterministic() {
        let dom = hyperliquid_exchange_domain_separator();
        assert_ne!(dom, [0u8; 32]);
        let conn = hyperliquid_connection_id(&[0x80], 1_700_000_000_000, None);
        let d_main = hyperliquid_phantom_agent_digest(conn, true);
        let d_test = hyperliquid_phantom_agent_digest(conn, false);
        assert_ne!(d_main, d_test, "mainnet ('a') and testnet ('b') digests must differ");
    }

    #[test]
    fn test_zero_tollman_order_intent_and_risk_guards() {
        let policy = TradeRiskPolicy::default();
        let wallet = HyperliquidAgentWallet::from_key_bytes([0x11u8; 32], policy).unwrap();

        // Valid testnet order succeeds with builder_fee_bps == 0
        let ok_order = OrderIntent {
            asset_index: 0,
            symbol: "BTC".to_string(),
            is_buy: true,
            limit_px: "95000.00".to_string(),
            size: "0.0100".to_string(),
            reduce_only: false,
            tif: TimeInForce::Gtc,
            leverage: 3,
            nonce_ms: 1_766_700_000_000,
            is_mainnet: false,
        };
        let built = wallet.prepare_order(&ok_order).unwrap();
        assert_eq!(built.builder_fee_bps, 0);
        assert_eq!(built.endpoint, HYPERLIQUID_TESTNET_API);
        assert!(!built.action_json.contains("builder"));
        assert!(built.action_json.contains("\"p\":\"95000\""));
        assert!(built.action_json.contains("\"s\":\"0.01\""));
        assert_eq!(built.eip712_digest_hex.len(), 64);

        // Mainnet blocked by default
        let mut mainnet_order = ok_order.clone();
        mainnet_order.is_mainnet = true;
        assert!(wallet.prepare_order(&mainnet_order).is_err());

        // Excessive notional blocked
        let mut whale_order = ok_order.clone();
        whale_order.size = "1.0".to_string();
        assert!(wallet.prepare_order(&whale_order).is_err());

        // Excessive leverage blocked
        let mut degen_order = ok_order.clone();
        degen_order.leverage = 50;
        assert!(wallet.prepare_order(&degen_order).is_err());

        // Disallowed symbol blocked
        let mut bad_sym = ok_order.clone();
        bad_sym.symbol = "SHIB".to_string();
        assert!(wallet.prepare_order(&bad_sym).is_err());

        // Trade-only agent wallet always blocks withdrawals
        assert!(wallet.reject_withdrawal("withdraw3").is_err());
    }

    #[test]
    fn test_private_funding_plan_deposit_and_withdraw() {
        let dep = plan_private_funding("deposit", "MSC", 500.0).unwrap();
        assert!(dep.zero_tollman && dep.tor_onion_required);
        assert_eq!(dep.hops.len(), 3);

        let wd = plan_private_funding("withdraw", "XMR", 1200.0).unwrap();
        assert!(wd.zero_tollman && wd.tor_onion_required);
        assert_eq!(wd.hops.len(), 3);

        assert!(plan_private_funding("invalid", "BTC", 100.0).is_err());
        assert!(plan_private_funding("deposit", "BTC", -10.0).is_err());
    }

    fn sample_order() -> OrderIntent {
        OrderIntent {
            asset_index: 0,
            symbol: "BTC".to_string(),
            is_buy: true,
            limit_px: "95000.00".to_string(),
            size: "0.0100".to_string(),
            reduce_only: false,
            tif: TimeInForce::Gtc,
            leverage: 3,
            nonce_ms: 1_766_700_000_000,
            is_mainnet: false,
        }
    }

    #[test]
    fn adversarial_nan_or_infinite_policy_must_not_disable_notional_cap() {
        for cap in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -1.0] {
            let mut policy = TradeRiskPolicy::default();
            policy.max_notional_usd = cap;
            assert!(
                build_order_intent(&sample_order(), &policy).is_err(),
                "max_notional_usd={cap} must fail closed, not disable the cap"
            );
        }
    }

    #[test]
    fn adversarial_agent_wallet_rejects_nonce_replay() {
        let wallet =
            HyperliquidAgentWallet::from_key_bytes([0x22u8; 32], TradeRiskPolicy::default())
                .unwrap();
        let order = sample_order();
        wallet.prepare_order(&order).unwrap();
        assert!(
            wallet.prepare_order(&order).is_err(),
            "re-preparing the same nonce must be refused (replay)"
        );
        let mut next = sample_order();
        next.nonce_ms += 1;
        wallet.prepare_order(&next).unwrap();
        let mut stale = sample_order();
        stale.nonce_ms = next.nonce_ms - 1;
        assert!(
            wallet.prepare_order(&stale).is_err(),
            "a nonce at or below the last used nonce must be refused"
        );
    }

    #[test]
    fn adversarial_agent_wallet_rejects_out_of_range_secp256k1_keys() {
        let decode = |s: &str| -> [u8; 32] {
            let v = hex::decode(s).unwrap();
            let mut a = [0u8; 32];
            a.copy_from_slice(&v);
            a
        };
        // secp256k1 group order n, n+... and 2^256-1 are not valid signing keys.
        let n = decode("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
        assert!(HyperliquidAgentWallet::from_key_bytes(n, TradeRiskPolicy::default()).is_err());
        assert!(
            HyperliquidAgentWallet::from_key_bytes([0xffu8; 32], TradeRiskPolicy::default())
                .is_err()
        );
        assert!(
            HyperliquidAgentWallet::from_key_bytes([0u8; 32], TradeRiskPolicy::default())
                .is_err()
        );
        // n-1 is the largest valid key and must still be accepted.
        let n_minus_1 =
            decode("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140");
        assert!(
            HyperliquidAgentWallet::from_key_bytes(n_minus_1, TradeRiskPolicy::default()).is_ok()
        );
    }

    #[test]
    fn adversarial_symbol_and_asset_injection_rejected() {
        let mut policy = TradeRiskPolicy::default();
        policy.allowed_symbols = Vec::new();
        for sym in ["BTC\r\nInjected: 1", "BTC\nInjected", "<BTC>", "BTC/USD", "BTC USD"] {
            let mut order = sample_order();
            order.symbol = sym.to_string();
            assert!(
                build_order_intent(&order, &policy).is_err(),
                "symbol {sym:?} must be refused"
            );
        }
        for asset in ["BTC\r\nInjected: 1", "BTC<script>", "BTC/USD", "BTC USD", ""] {
            assert!(
                plan_private_funding("deposit", asset, 100.0).is_err(),
                "funding asset {asset:?} must be refused"
            );
        }
    }

    #[test]
    fn adversarial_agent_wallet_debug_never_prints_key() {
        let wallet =
            HyperliquidAgentWallet::from_key_bytes([0xabu8; 32], TradeRiskPolicy::default())
                .unwrap();
        let dbg = format!("{wallet:?}");
        assert!(dbg.contains("[redacted]"), "debug: {dbg}");
        assert!(!dbg.contains("abab") && !dbg.contains("171"), "debug leaked key: {dbg}");
    }

    #[test]
    fn adversarial_decimal_strings_rejected() {
        let policy = TradeRiskPolicy::default();
        for bad in [
            "0", "0.0", "-1", "+1", "1e5", "1E5", "NaN", "inf", "Infinity", "1.2.3", ".", "",
            "  ", "9,500", "0x10",
        ] {
            let mut by_px = sample_order();
            by_px.limit_px = bad.to_string();
            assert!(
                build_order_intent(&by_px, &policy).is_err(),
                "limit_px {bad:?} must be refused"
            );
            let mut by_sz = sample_order();
            by_sz.size = bad.to_string();
            assert!(
                build_order_intent(&by_sz, &policy).is_err(),
                "size {bad:?} must be refused"
            );
        }
    }

    #[test]
    fn test_adversarial_policy_nan_precision_canonical_decimal_and_secp256k1_key_bounds() {
        // 1. canonical_decimal normalizes leading zeros and leading dots cleanly
        assert_eq!(canonical_decimal("0095000.5000"), "95000.5");
        assert_eq!(canonical_decimal(".50"), "0.5");
        assert_eq!(canonical_decimal("00.50"), "0.5");
        assert_eq!(canonical_decimal("000"), "0");
        assert_eq!(canonical_decimal("100."), "100");

        let base_order = OrderIntent {
            asset_index: 0,
            symbol: "BTC".to_string(),
            is_buy: true,
            limit_px: "0095000.00".to_string(),
            size: ".0100".to_string(),
            reduce_only: false,
            tif: TimeInForce::Gtc,
            leverage: 2,
            nonce_ms: 1_766_700_000_000,
            is_mainnet: false,
        };
        let built = build_order_intent(&base_order, &TradeRiskPolicy::default()).unwrap();
        assert!(built.action_json.contains("\"p\":\"95000\""));
        assert!(built.action_json.contains("\"s\":\"0.01\""));

        // 2. NaN / Infinity / <= 0 max_notional_usd MUST fail closed (no IEEE-754 NaN bypass!)
        for bad_cap in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -100.0] {
            let pol = TradeRiskPolicy {
                max_notional_usd: bad_cap,
                ..TradeRiskPolicy::default()
            };
            assert!(
                build_order_intent(&base_order, &pol).is_err(),
                "max_notional_usd={bad_cap} must fail closed"
            );
            assert!(HyperliquidAgentWallet::from_key_bytes([0x11u8; 32], pol).is_err());
        }

        // 3. Exact fixed-point notional check defeats f64 rounding bypass at boundary
        let boundary_bypass = OrderIntent {
            limit_px: "1000.00000000000001".to_string(),
            size: "1".to_string(),
            ..base_order.clone()
        };
        assert!(
            build_order_intent(&boundary_bypass, &TradeRiskPolicy::default()).is_err(),
            "1000.00000000000001 * 1 must exceed $1000.00 cap even though f64 rounds down"
        );
        let exact_at_cap = OrderIntent {
            limit_px: "1000.00".to_string(),
            size: "1.00".to_string(),
            ..base_order.clone()
        };
        assert!(build_order_intent(&exact_at_cap, &TradeRiskPolicy::default()).is_ok());

        // 4. Fractional max_notional_usd exact boundary check
        let frac_pol = TradeRiskPolicy {
            max_notional_usd: 100.5,
            ..TradeRiskPolicy::default()
        };
        let frac_over = OrderIntent {
            limit_px: "100.5000000000000001".to_string(),
            size: "1".to_string(),
            ..base_order.clone()
        };
        assert!(build_order_intent(&frac_over, &frac_pol).is_err());
        let frac_ok = OrderIntent {
            limit_px: "100.5".to_string(),
            size: "1".to_string(),
            ..base_order.clone()
        };
        assert!(build_order_intent(&frac_ok, &frac_pol).is_ok());

        // 5. Invalid secp256k1 private scalars (0, n, > n) rejected fail-closed
        assert!(HyperliquidAgentWallet::from_key_bytes([0u8; 32], TradeRiskPolicy::default()).is_err());
        assert!(HyperliquidAgentWallet::from_key_bytes(SECP256K1_ORDER, TradeRiskPolicy::default()).is_err());
        assert!(HyperliquidAgentWallet::from_key_bytes([0xFFu8; 32], TradeRiskPolicy::default()).is_err());

        // 6. Malformed ticker / symbol injection rejected even if allowed_symbols is empty
        let open_pol = TradeRiskPolicy {
            allowed_symbols: Vec::new(),
            ..TradeRiskPolicy::default()
        };
        let bad_sym = OrderIntent {
            symbol: "BTC\",\"evil\":1".to_string(),
            ..base_order
        };
        assert!(build_order_intent(&bad_sym, &open_pol).is_err());
        assert!(plan_private_funding("deposit", "BTC\nINJECT", 100.0).is_err());
    }

    #[test]
    fn test_batch_cancel_and_update_leverage_zero_tollman_and_guards() {
        let wallet =
            HyperliquidAgentWallet::from_key_bytes([0x33u8; 32], TradeRiskPolicy::default())
                .unwrap();

        let cancel = BatchCancelIntent {
            cancels: vec![
                CancelTarget {
                    asset_index: 0,
                    symbol: "BTC".to_string(),
                    oid: 1001,
                },
                CancelTarget {
                    asset_index: 1,
                    symbol: "ETH".to_string(),
                    oid: 2002,
                },
            ],
            nonce_ms: 1_766_700_000_100,
            is_mainnet: false,
        };
        let built_cancel = wallet.prepare_cancel(&cancel).unwrap();
        assert_eq!(built_cancel.action_type, "cancel");
        assert_eq!(built_cancel.builder_fee_bps, 0);
        assert_eq!(built_cancel.endpoint, HYPERLIQUID_TESTNET_API);
        assert_eq!(
            built_cancel.action_json,
            r#"{"type":"cancel","cancels":[{"a":0,"o":1001},{"a":1,"o":2002}]}"#
        );
        assert!(!built_cancel.action_json.contains("builder"));
        assert_eq!(built_cancel.eip712_digest_hex.len(), 64);

        // Cross-action nonce replay MUST be refused across cancel -> updateLeverage -> order
        let lev_replay = UpdateLeverageIntent {
            asset_index: 0,
            symbol: "BTC".to_string(),
            is_cross: true,
            leverage: 3,
            nonce_ms: cancel.nonce_ms,
            is_mainnet: false,
        };
        assert!(wallet.prepare_update_leverage(&lev_replay).is_err());

        let mut lev_ok = lev_replay.clone();
        lev_ok.nonce_ms = cancel.nonce_ms + 1;
        let built_lev = wallet.prepare_update_leverage(&lev_ok).unwrap();
        assert_eq!(built_lev.action_type, "updateLeverage");
        assert_eq!(built_lev.builder_fee_bps, 0);
        assert_eq!(
            built_lev.action_json,
            r#"{"type":"updateLeverage","asset":0,"isCross":true,"leverage":3}"#
        );

        // Order using stale nonce <= leverage nonce MUST also be refused
        let mut stale_order = sample_order();
        stale_order.nonce_ms = lev_ok.nonce_ms;
        assert!(wallet.prepare_order(&stale_order).is_err());
    }

    #[test]
    fn adversarial_cancel_and_leverage_bounds_fail_closed() {
        let policy = TradeRiskPolicy::default();

        // Empty batch or oversized batch (> MAX_BATCH_CANCELS) rejected
        assert!(build_cancel_intent(
            &BatchCancelIntent {
                cancels: vec![],
                nonce_ms: 100,
                is_mainnet: false,
            },
            &policy
        )
        .is_err());
        let huge_batch: Vec<CancelTarget> = (1..=(MAX_BATCH_CANCELS as u64 + 1))
            .map(|oid| CancelTarget {
                asset_index: 0,
                symbol: "BTC".to_string(),
                oid,
            })
            .collect();
        assert!(build_cancel_intent(
            &BatchCancelIntent {
                cancels: huge_batch,
                nonce_ms: 100,
                is_mainnet: false,
            },
            &policy
        )
        .is_err());

        // Zero oid, disallowed symbol, zero nonce, mainnet blocked by default
        assert!(build_cancel_intent(
            &BatchCancelIntent {
                cancels: vec![CancelTarget {
                    asset_index: 0,
                    symbol: "BTC".to_string(),
                    oid: 0,
                }],
                nonce_ms: 100,
                is_mainnet: false,
            },
            &policy
        )
        .is_err());
        assert!(build_cancel_intent(
            &BatchCancelIntent {
                cancels: vec![CancelTarget {
                    asset_index: 0,
                    symbol: "DOGE".to_string(),
                    oid: 1,
                }],
                nonce_ms: 100,
                is_mainnet: false,
            },
            &policy
        )
        .is_err());
        assert!(build_cancel_intent(
            &BatchCancelIntent {
                cancels: vec![CancelTarget {
                    asset_index: 0,
                    symbol: "BTC".to_string(),
                    oid: 1,
                }],
                nonce_ms: 100,
                is_mainnet: true,
            },
            &policy
        )
        .is_err());

        // updateLeverage: leverage 0, leverage > max_leverage, mainnet blocked, zero nonce
        for bad_lev in [0u32, policy.max_leverage + 1] {
            assert!(build_update_leverage_intent(
                &UpdateLeverageIntent {
                    asset_index: 0,
                    symbol: "BTC".to_string(),
                    is_cross: false,
                    leverage: bad_lev,
                    nonce_ms: 100,
                    is_mainnet: false,
                },
                &policy
            )
            .is_err());
        }
        assert!(build_update_leverage_intent(
            &UpdateLeverageIntent {
                asset_index: 0,
                symbol: "BTC".to_string(),
                is_cross: false,
                leverage: 2,
                nonce_ms: 100,
                is_mainnet: true,
            },
            &policy
        )
        .is_err());
        assert!(build_update_leverage_intent(
            &UpdateLeverageIntent {
                asset_index: 0,
                symbol: "BTC".to_string(),
                is_cross: false,
                leverage: 2,
                nonce_ms: 0,
                is_mainnet: false,
            },
            &policy
        )
        .is_err());
    }
}
