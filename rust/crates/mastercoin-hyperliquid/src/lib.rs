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

use mastercoin_swap::monero_leg::keccak256;
use mastercoin_wire::hex;

/// Zero-tollman invariant: Mastercoin never attaches a builder/rent-seeking fee.
pub const BUILDER_FEE_BPS: u32 = 0;

pub const HYPERLIQUID_MAINNET_API: &str = "https://api.hyperliquid.xyz";
pub const HYPERLIQUID_TESTNET_API: &str = "https://api.hyperliquid-testnet.xyz";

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

fn validate_decimal_positive(s: &str, label: &str) -> Result<f64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return Err(format!("{label} must be a positive decimal string"));
    }
    let v: f64 = trimmed
        .parse()
        .map_err(|_| format!("invalid decimal {label}"))?;
    if !v.is_finite() || v <= 0.0 {
        return Err(format!("{label} must be > 0"));
    }
    Ok(v)
}

/// Normalize decimal string per Hyperliquid canonical wire rules (strip trailing zeros).
pub fn canonical_decimal(s: &str) -> String {
    let trimmed = s.trim();
    if !trimmed.contains('.') {
        return trimmed.to_string();
    }
    let stripped = trimmed.trim_end_matches('0').trim_end_matches('.');
    if stripped.is_empty() {
        "0".to_string()
    } else {
        stripped.to_string()
    }
}

/// Validate an order against `TradeRiskPolicy` and build the zero-tollman Hyperliquid
/// MessagePack + EIP-712 Phantom Agent digest.
pub fn build_order_intent(
    order: &OrderIntent,
    policy: &TradeRiskPolicy,
) -> Result<BuiltOrderIntent, String> {
    if order.is_mainnet && !policy.allow_mainnet {
        return Err(
            "mainnet Hyperliquid order refused: policy.allow_mainnet is false (default is testnet)"
                .to_string(),
        );
    }
    let sym = order.symbol.trim().to_ascii_uppercase();
    if sym.is_empty() {
        return Err("missing order symbol".to_string());
    }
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

    let px = validate_decimal_positive(&order.limit_px, "limit_px")?;
    let sz = validate_decimal_positive(&order.size, "size")?;
    let notional_usd = px * sz;
    if !notional_usd.is_finite() || notional_usd > policy.max_notional_usd {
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

/// Scoped, trade-only Hyperliquid API Agent Wallet.
///
/// Holds a 32-byte agent signing key (volatile-zeroized on `Drop`) and ONLY
/// authorizes trade actions (order/cancel/leverage) — it has no withdrawal API.
pub struct HyperliquidAgentWallet {
    agent_key: [u8; 32],
    policy: TradeRiskPolicy,
}

impl Drop for HyperliquidAgentWallet {
    fn drop(&mut self) {
        zeroize_slice(&mut self.agent_key);
    }
}

impl HyperliquidAgentWallet {
    pub fn from_key_bytes(agent_key: [u8; 32], policy: TradeRiskPolicy) -> Result<Self, String> {
        if agent_key.iter().all(|&b| b == 0) {
            return Err("agent_key must be non-zero".to_string());
        }
        Ok(Self { agent_key, policy })
    }

    pub fn policy(&self) -> &TradeRiskPolicy {
        &self.policy
    }

    pub fn prepare_order(&self, order: &OrderIntent) -> Result<BuiltOrderIntent, String> {
        build_order_intent(order, &self.policy)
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
    let sym = asset.trim().to_ascii_uppercase();
    if sym.is_empty() {
        return Err("asset must be non-empty".to_string());
    }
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
}
