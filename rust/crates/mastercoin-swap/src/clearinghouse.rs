//! Unified Zero-Custodian Cross-Chain Clearinghouse & Decentralized RFQ Engine
//! (Issue #779 PR 5).
//!
//! Turns independent chain adapters (Bitcoin Taproot, Lightning, Mastercoin/Omni,
//! Mastercoin Shielded Pool, Monero, EVM, Solana, Litecoin Taproot, and Legacy
//! UTXO HTLC) into a **zero-custodian, zero-protocol-fee cross-chain clearinghouse**:
//!
//! - **Signed Maker RFQ Quotes (`SignedMakerQuote`)**: BIP-340 Schnorr-signed
//!   exact-rational quotes (`rate_num / rate_den`, zero float rounding, enforced
//!   `protocol_fee_bps == 0`) with Tor `.onion` / HTTP endpoints and WoT reputation.
//! - **Multi-Hop Atomic Router (`ClearinghouseOrderbook`)**: discovers optimal
//!   direct (1-hop) and 2-hop atomic clearing routes (`Chain A -> Hub -> Chain B`),
//!   including privacy-preserving routes through Monero or Mastercoin Shielded Pool
//!   with strictly staggered timelocks (`hop1_timelock > hop2_timelock + safety_margin`).
//! - **Zero-Custody Clearing Handshake (`ClearinghouseServer` / `ClearinghouseClient`)**:
//!   HTTP/1.1 (+ optional RFC 1928 SOCKS5/Tor) RFQ relay verifying 128-round
//!   `Mastercoin:CrossCurveDLEQ:v2` proofs outside the state mutex and issuing
//!   deterministic `ClearingTicket`s bound to `(T_secp, T_ed)` so Makers and Takers
//!   settle directly on-chain with zero pooled custody.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::btc_rpc::connect_tcp_or_socks5_isolated;
use crate::daemon::{decode_dleq_proof, encode_dleq_proof};
use crate::dleq::{fill_os_random, verify_cross_curve_dleq, CrossCurveDLEQProof};
use crate::secp340::{bip340_sign, bip340_verify, mul_g_ct, Scalar};
use crate::swap_leg::SwapError;

pub const MAX_BOOK_QUOTES: usize = 4096;
pub const MAX_CLEARING_TICKETS: usize = 1024;
pub const MAX_HTTP_HEADER_BYTES: usize = 16_384;
pub const MAX_HTTP_BODY_BYTES: usize = 128_000;
pub const MAX_CLIENT_HTTP_RESPONSE_BYTES: usize = MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES;
const MAX_CONCURRENT_CONNS: usize = 16;
const REQUEST_DEADLINE: Duration = Duration::from_secs(15);

/// Read an HTTP response from a clearinghouse peer with a strict byte cap (prevents OOM DoS).
pub fn read_bounded_clearinghouse_response<R: Read>(
    reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, SwapError> {
    let mut raw = Vec::new();
    reader
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| SwapError::Rpc(format!("clearinghouse read: {e}")))?;
    if raw.len() > max_bytes {
        return Err(SwapError::Rpc(format!(
            "clearinghouse HTTP response exceeded {max_bytes}-byte cap"
        )));
    }
    Ok(raw)
}

/// Minimum timelock stagger (seconds) between Hop 1 and Hop 2 in a 2-hop atomic route
/// so the intermediate Maker always has time to claim Hop 1 after Hop 2 reveals `t`.
pub const MIN_MULTI_HOP_TIMELOCK_STAGGER_SECS: u64 = 3_600;
pub const DEFAULT_BASE_TIMELOCK_SECS: u64 = 7_200;
/// Maximum permitted self-reported maker reputation score (`0..=10_000` bps scale).
pub const MAX_REPUTATION_SCORE: u32 = 10_000;

/// Supported settlement rail families across the Mastercoin cross-chain clearinghouse.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RailKind {
    BitcoinTaproot,
    MastercoinOmni,
    MastercoinShielded,
    Monero,
    Lightning,
    Evm { chain_id: u64 },
    Solana,
    UtxoTaproot,
    LegacyUtxoHtlc,
}

impl RailKind {
    pub fn is_privacy_rail(&self) -> bool {
        matches!(self, RailKind::Monero | RailKind::MastercoinShielded)
    }

    /// Minimum safe claim window (seconds) required for this settlement rail (RT-H6).
    /// EVM L2s require 26h (`93_600s`) to exceed Arbitrum's 24h forced-inclusion delay.
    pub fn min_claim_window_secs(&self) -> u64 {
        match self {
            RailKind::Evm { .. } => 93_600,
            RailKind::BitcoinTaproot
            | RailKind::MastercoinOmni
            | RailKind::UtxoTaproot
            | RailKind::LegacyUtxoHtlc => 14_400,
            RailKind::Monero
            | RailKind::MastercoinShielded
            | RailKind::Solana
            | RailKind::Lightning => 7_200,
        }
    }

    pub fn canonical_tag(&self) -> String {
        match self {
            RailKind::BitcoinTaproot => "btc-taproot".to_string(),
            RailKind::MastercoinOmni => "mastercoin-omni".to_string(),
            RailKind::MastercoinShielded => "mastercoin-shielded".to_string(),
            RailKind::Monero => "monero".to_string(),
            RailKind::Lightning => "lightning".to_string(),
            RailKind::Evm { chain_id } => format!("eip155:{chain_id}"),
            RailKind::Solana => "solana".to_string(),
            RailKind::UtxoTaproot => "utxo-taproot".to_string(),
            RailKind::LegacyUtxoHtlc => "utxo-htlc".to_string(),
        }
    }

    pub fn parse_tag(s: &str) -> Result<Self, SwapError> {
        if let Some(id_str) = s.strip_prefix("eip155:") {
            let chain_id = id_str
                .parse::<u64>()
                .map_err(|_| SwapError::InvalidProof(format!("invalid EVM rail tag '{s}'")))?;
            return Ok(RailKind::Evm { chain_id });
        }
        match s {
            "btc-taproot" => Ok(RailKind::BitcoinTaproot),
            "mastercoin-omni" => Ok(RailKind::MastercoinOmni),
            "mastercoin-shielded" => Ok(RailKind::MastercoinShielded),
            "monero" => Ok(RailKind::Monero),
            "lightning" => Ok(RailKind::Lightning),
            "solana" => Ok(RailKind::Solana),
            "utxo-taproot" => Ok(RailKind::UtxoTaproot),
            "utxo-htlc" => Ok(RailKind::LegacyUtxoHtlc),
            other => Err(SwapError::InvalidProof(format!("unknown rail tag '{other}'"))),
        }
    }
}

/// Canonical asset identifier across any settlement rail.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AssetRef {
    pub rail: RailKind,
    pub network: String,
    pub symbol: String,
}

impl AssetRef {
    pub fn new(
        rail: RailKind,
        network: impl Into<String>,
        symbol: impl Into<String>,
    ) -> Self {
        Self {
            rail,
            network: network.into(),
            symbol: symbol.into(),
        }
    }

    pub fn canonical_id(&self) -> String {
        format!(
            "{}:{}:{}",
            self.rail.canonical_tag(),
            self.network.to_ascii_lowercase(),
            self.symbol.to_ascii_uppercase()
        )
    }

    pub fn parse_canonical(s: &str) -> Result<Self, SwapError> {
        // Format: <rail_tag>:<network>:<SYMBOL>
        // Note that EVM rail tags themselves contain one colon (`eip155:<chain_id>`).
        let (rail_str, rest) = if let Some(after_eip) = s.strip_prefix("eip155:") {
            let (cid, rem) = after_eip
                .split_once(':')
                .ok_or_else(|| SwapError::InvalidProof(format!("invalid EVM AssetRef '{s}'")))?;
            (format!("eip155:{cid}"), rem)
        } else {
            let (r, rem) = s
                .split_once(':')
                .ok_or_else(|| SwapError::InvalidProof(format!("invalid AssetRef '{s}'")))?;
            (r.to_string(), rem)
        };
        let (net, sym) = rest
            .split_once(':')
            .ok_or_else(|| SwapError::InvalidProof(format!("AssetRef missing symbol '{s}'")))?;
        if net.is_empty() || sym.is_empty() {
            return Err(SwapError::InvalidProof(format!("empty AssetRef field '{s}'")));
        }
        Ok(Self {
            rail: RailKind::parse_tag(&rail_str)?,
            network: net.to_ascii_lowercase(),
            symbol: sym.to_ascii_uppercase(),
        })
    }
}

/// BIP-340 Schnorr-signed Maker RFQ quote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedMakerQuote {
    pub quote_id: [u8; 32],
    pub maker_xonly: [u8; 32],
    /// Maker direct HTTP or Tor `.onion:port` settlement endpoint.
    pub endpoint: String,
    pub from_asset: AssetRef,
    pub to_asset: AssetRef,
    pub min_from_atomic: u128,
    pub max_from_atomic: u128,
    /// Exact rational exchange rate: `to_atomic = from_atomic * rate_num / rate_den`.
    pub rate_num: u128,
    pub rate_den: u128,
    /// Protocol fee in basis points — MUST be `0` (Mastercoin zero-protocol-fee invariant).
    pub protocol_fee_bps: u16,
    /// WoT reputation score (0..=10_000) used as a secondary tie-breaker.
    pub reputation_score: u32,
    pub valid_until_unix: u64,
    pub bip340_sig: [u8; 64],
}

impl SignedMakerQuote {
    /// Compute canonical domain-separated digest for `quote_id` and BIP-340 signing.
    pub fn compute_digest(
        maker_xonly: &[u8; 32],
        endpoint: &str,
        from_asset: &AssetRef,
        to_asset: &AssetRef,
        min_from_atomic: u128,
        max_from_atomic: u128,
        rate_num: u128,
        rate_den: u128,
        protocol_fee_bps: u16,
        reputation_score: u32,
        valid_until_unix: u64,
    ) -> [u8; 32] {
        let mut pre = Vec::with_capacity(256);
        pre.extend_from_slice(b"Mastercoin:Clearinghouse:RFQ:v1:");
        pre.extend_from_slice(maker_xonly);
        pre.extend_from_slice(&(endpoint.len() as u32).to_be_bytes());
        pre.extend_from_slice(endpoint.as_bytes());
        let from_id = from_asset.canonical_id();
        let to_id = to_asset.canonical_id();
        pre.extend_from_slice(&(from_id.len() as u32).to_be_bytes());
        pre.extend_from_slice(from_id.as_bytes());
        pre.extend_from_slice(&(to_id.len() as u32).to_be_bytes());
        pre.extend_from_slice(to_id.as_bytes());
        pre.extend_from_slice(&min_from_atomic.to_be_bytes());
        pre.extend_from_slice(&max_from_atomic.to_be_bytes());
        pre.extend_from_slice(&rate_num.to_be_bytes());
        pre.extend_from_slice(&rate_den.to_be_bytes());
        pre.extend_from_slice(&protocol_fee_bps.to_be_bytes());
        pre.extend_from_slice(&reputation_score.to_be_bytes());
        pre.extend_from_slice(&valid_until_unix.to_be_bytes());
        sha256(&pre)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        maker_sk: Scalar,
        endpoint: impl Into<String>,
        from_asset: AssetRef,
        to_asset: AssetRef,
        min_from_atomic: u128,
        max_from_atomic: u128,
        rate_num: u128,
        rate_den: u128,
        reputation_score: u32,
        valid_until_unix: u64,
    ) -> Result<Self, SwapError> {
        let endpoint = endpoint.into();
        let maker_xonly = mul_g_ct(maker_sk).x_only_bytes();
        let quote_id = Self::compute_digest(
            &maker_xonly,
            &endpoint,
            &from_asset,
            &to_asset,
            min_from_atomic,
            max_from_atomic,
            rate_num,
            rate_den,
            0,
            reputation_score,
            valid_until_unix,
        );
        let aux = sha256(&quote_id);
        let bip340_sig = bip340_sign(maker_sk, &quote_id, &aux).map_err(SwapError::Crypto)?;
        let q = Self {
            quote_id,
            maker_xonly,
            endpoint,
            from_asset,
            to_asset,
            min_from_atomic,
            max_from_atomic,
            rate_num,
            rate_den,
            protocol_fee_bps: 0,
            reputation_score,
            valid_until_unix,
            bip340_sig,
        };
        q.verify_structural()?;
        Ok(q)
    }

    /// Structural + BIP-340 cryptographic verification (independent of wall-clock time).
    pub fn verify_structural(&self) -> Result<(), SwapError> {
        if self.protocol_fee_bps != 0 {
            return Err(SwapError::InvalidProof(format!(
                "protocol_fee_bps must be 0, got {}",
                self.protocol_fee_bps
            )));
        }
        if self.endpoint.is_empty() || self.endpoint.len() > 256 {
            return Err(SwapError::InvalidProof("invalid Maker endpoint length".into()));
        }
        if self.from_asset == self.to_asset {
            return Err(SwapError::InvalidProof("self-pair quote forbidden".into()));
        }
        if self.min_from_atomic == 0 || self.max_from_atomic < self.min_from_atomic {
            return Err(SwapError::InvalidProof("invalid quote min/max bounds".into()));
        }
        if self.rate_num == 0 || self.rate_den == 0 {
            return Err(SwapError::InvalidProof("quote rate must be non-zero".into()));
        }
        if self.reputation_score > MAX_REPUTATION_SCORE {
            return Err(SwapError::InvalidProof(format!(
                "reputation_score {} exceeds MAX_REPUTATION_SCORE ({MAX_REPUTATION_SCORE})",
                self.reputation_score
            )));
        }
        let expected_id = Self::compute_digest(
            &self.maker_xonly,
            &self.endpoint,
            &self.from_asset,
            &self.to_asset,
            self.min_from_atomic,
            self.max_from_atomic,
            self.rate_num,
            self.rate_den,
            self.protocol_fee_bps,
            self.reputation_score,
            self.valid_until_unix,
        );
        if self.quote_id != expected_id {
            return Err(SwapError::InvalidProof("quote_id digest mismatch".into()));
        }
        if !bip340_verify(&self.maker_xonly, &self.quote_id, &self.bip340_sig) {
            return Err(SwapError::InvalidProof(
                "invalid BIP-340 Maker signature on RFQ quote".into(),
            ));
        }
        Ok(())
    }

    /// Verify quote signature, bounds, zero-fee invariant, and expiry against `now_unix`.
    pub fn verify(&self, now_unix: u64) -> Result<(), SwapError> {
        self.verify_structural()?;
        if now_unix > self.valid_until_unix {
            return Err(SwapError::InvalidState(format!(
                "RFQ quote expired at {} (now={now_unix})",
                self.valid_until_unix
            )));
        }
        Ok(())
    }

    /// Compute exact integer output for `from_atomic` using checked `u128` arithmetic.
    pub fn quote_output_atomic(&self, from_atomic: u128) -> Result<u128, SwapError> {
        if from_atomic < self.min_from_atomic || from_atomic > self.max_from_atomic {
            return Err(SwapError::InvalidProof(format!(
                "amount {from_atomic} outside quote bounds [{}..={}]",
                self.min_from_atomic, self.max_from_atomic
            )));
        }
        let num = from_atomic
            .checked_mul(self.rate_num)
            .ok_or_else(|| SwapError::InvalidProof("quote output overflow".into()))?;
        let out = num / self.rate_den;
        if out == 0 {
            return Err(SwapError::InvalidProof("quote output rounds to zero".into()));
        }
        Ok(out)
    }

    pub fn to_json(&self) -> String {
        format!(
            r#"{{"quote_id":"{}","maker_xonly":"{}","endpoint":"{}","from_asset":"{}","to_asset":"{}","min_from_atomic":{},"max_from_atomic":{},"rate_num":{},"rate_den":{},"protocol_fee_bps":{},"reputation_score":{},"valid_until_unix":{},"bip340_sig":"{}"}}"#,
            hex::encode(&self.quote_id),
            hex::encode(&self.maker_xonly),
            json_escape(&self.endpoint),
            json_escape(&self.from_asset.canonical_id()),
            json_escape(&self.to_asset.canonical_id()),
            self.min_from_atomic,
            self.max_from_atomic,
            self.rate_num,
            self.rate_den,
            self.protocol_fee_bps,
            self.reputation_score,
            self.valid_until_unix,
            hex::encode(&self.bip340_sig),
        )
    }

    pub fn from_json(json: &str) -> Result<Self, SwapError> {
        let quote_id = parse_json_hex32(json, "quote_id")?;
        let maker_xonly = parse_json_hex32(json, "maker_xonly")?;
        let endpoint = extract_json_str(json, "endpoint")
            .ok_or_else(|| SwapError::Rpc("missing endpoint".into()))?;
        let from_s = extract_json_str(json, "from_asset")
            .ok_or_else(|| SwapError::Rpc("missing from_asset".into()))?;
        let to_s = extract_json_str(json, "to_asset")
            .ok_or_else(|| SwapError::Rpc("missing to_asset".into()))?;
        let from_asset = AssetRef::parse_canonical(&from_s)?;
        let to_asset = AssetRef::parse_canonical(&to_s)?;
        let min_from_atomic = extract_json_u128(json, "min_from_atomic")
            .ok_or_else(|| SwapError::Rpc("missing min_from_atomic".into()))?;
        let max_from_atomic = extract_json_u128(json, "max_from_atomic")
            .ok_or_else(|| SwapError::Rpc("missing max_from_atomic".into()))?;
        let rate_num = extract_json_u128(json, "rate_num")
            .ok_or_else(|| SwapError::Rpc("missing rate_num".into()))?;
        let rate_den = extract_json_u128(json, "rate_den")
            .ok_or_else(|| SwapError::Rpc("missing rate_den".into()))?;
        let protocol_fee_bps_u128 = extract_json_u128(json, "protocol_fee_bps")
            .ok_or_else(|| SwapError::Rpc("missing protocol_fee_bps".into()))?;
        let protocol_fee_bps = u16::try_from(protocol_fee_bps_u128)
            .map_err(|_| SwapError::InvalidProof("protocol_fee_bps overflows u16".into()))?;
        let reputation_score_u128 = extract_json_u128(json, "reputation_score")
            .ok_or_else(|| SwapError::Rpc("missing reputation_score".into()))?;
        let reputation_score = u32::try_from(reputation_score_u128)
            .map_err(|_| SwapError::InvalidProof("reputation_score overflows u32".into()))?;
        let valid_until_u128 = extract_json_u128(json, "valid_until_unix")
            .ok_or_else(|| SwapError::Rpc("missing valid_until_unix".into()))?;
        let valid_until_unix = u64::try_from(valid_until_u128)
            .map_err(|_| SwapError::InvalidProof("valid_until_unix overflows u64".into()))?;
        let bip340_sig = parse_json_hex64(json, "bip340_sig")?;

        Ok(Self {
            quote_id,
            maker_xonly,
            endpoint,
            from_asset,
            to_asset,
            min_from_atomic,
            max_from_atomic,
            rate_num,
            rate_den,
            protocol_fee_bps,
            reputation_score,
            valid_until_unix,
            bip340_sig,
        })
    }
}

/// One atomic hop in a clearinghouse route, with a staggered timelock window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteHop {
    pub quote: SignedMakerQuote,
    pub input_atomic: u128,
    pub output_atomic: u128,
    /// Relative timelock window in seconds (strictly descending across hops).
    pub timelock_secs: u64,
}

/// Ranked direct (1-hop) or multi-hop (2-hop) zero-custody atomic clearing route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicRoute {
    pub route_id: [u8; 32],
    pub hops: Vec<RouteHop>,
    pub input_atomic: u128,
    pub output_atomic: u128,
    /// True if any hop touches Monero or Mastercoin Shielded Pool (breaks cross-chain linkability).
    pub privacy_preserving: bool,
    /// Aggregate minimum WoT reputation score across hops.
    pub min_reputation: u32,
}

impl AtomicRoute {
    fn compute_route_id(hops: &[RouteHop]) -> [u8; 32] {
        let mut pre = Vec::with_capacity(32 + hops.len() * 64);
        pre.extend_from_slice(b"Mastercoin:Clearinghouse:Route:v1:");
        for h in hops {
            pre.extend_from_slice(&h.quote.quote_id);
            pre.extend_from_slice(&h.input_atomic.to_be_bytes());
            pre.extend_from_slice(&h.output_atomic.to_be_bytes());
            pre.extend_from_slice(&h.timelock_secs.to_be_bytes());
        }
        sha256(&pre)
    }

    pub fn dleq_context(&self) -> Vec<u8> {
        let mut ctx = Vec::with_capacity(64);
        ctx.extend_from_slice(b"Mastercoin:Clearinghouse:DLEQ:v1:");
        ctx.extend_from_slice(&self.route_id);
        ctx
    }
}

/// Zero-custody atomic clearing ticket issued once a Taker binds `(T_secp, T_ed)` + DLEQ
/// proof to a selected `AtomicRoute`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearingTicket {
    pub clearing_id: [u8; 32],
    pub route_id: [u8; 32],
    pub t_secp: [u8; 33],
    pub t_ed: [u8; 32],
    pub hop_quote_ids: Vec<[u8; 32]>,
    pub hop_endpoints: Vec<String>,
    pub hop_timelock_secs: Vec<u64>,
    pub total_input_atomic: u128,
    pub total_output_atomic: u128,
    pub privacy_preserving: bool,
    pub dleq_verified: bool,
    pub expires_at_unix: u64,
}

/// Decentralized, bounded in-memory RFQ orderbook & multi-hop atomic router.
#[derive(Default)]
pub struct ClearinghouseOrderbook {
    quotes: HashMap<[u8; 32], SignedMakerQuote>,
    tickets: HashMap<[u8; 32], ClearingTicket>,
}

impl ClearinghouseOrderbook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn quote_count(&self) -> usize {
        self.quotes.len()
    }

    pub fn ticket_count(&self) -> usize {
        self.tickets.len()
    }

    /// Prune all expired quotes as of `now_unix`.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let before = self.quotes.len();
        self.quotes.retain(|_, q| q.valid_until_unix >= now_unix);
        before - self.quotes.len()
    }

    /// Prune all expired clearing tickets as of `now_unix` so capacity cannot permanently wedge.
    pub fn prune_expired_tickets(&mut self, now_unix: u64) -> usize {
        let before = self.tickets.len();
        self.tickets.retain(|_, t| t.expires_at_unix >= now_unix);
        before - self.tickets.len()
    }

    /// Verify and insert a BIP-340 signed Maker RFQ quote.
    pub fn insert_quote(&mut self, quote: SignedMakerQuote, now_unix: u64) -> Result<(), SwapError> {
        quote.verify(now_unix)?;
        self.prune_expired(now_unix);
        if self.quotes.contains_key(&quote.quote_id) {
            return Err(SwapError::InvalidState("duplicate RFQ quote_id".into()));
        }
        if self.quotes.len() >= MAX_BOOK_QUOTES {
            return Err(SwapError::InvalidState(
                "clearinghouse quote capacity reached".into(),
            ));
        }
        self.quotes.insert(quote.quote_id, quote);
        Ok(())
    }

    pub fn active_quotes(&self, now_unix: u64) -> Vec<SignedMakerQuote> {
        self.quotes
            .values()
            .filter(|q| q.valid_until_unix >= now_unix)
            .cloned()
            .collect()
    }

    /// Find and rank the best direct (1-hop) and 2-hop atomic clearing routes from `from_asset`
    /// to `to_asset` for `from_amount` atomic units.
    ///
    /// Routes are ranked by:
    /// 1. Highest exact `output_atomic`
    /// 2. Fewer hops (tie-breaker)
    /// 3. Highest `min_reputation` (tie-breaker)
    pub fn find_best_routes(
        &self,
        from_asset: &AssetRef,
        to_asset: &AssetRef,
        from_amount: u128,
        now_unix: u64,
        require_privacy_hop: bool,
        allow_two_hop: bool,
    ) -> Result<Vec<AtomicRoute>, SwapError> {
        if from_asset == to_asset {
            return Err(SwapError::InvalidProof("from_asset and to_asset must differ".into()));
        }
        if from_amount == 0 {
            return Err(SwapError::InvalidProof("from_amount must be > 0".into()));
        }
        let active: Vec<&SignedMakerQuote> = self
            .quotes
            .values()
            .filter(|q| q.valid_until_unix >= now_unix)
            .collect();

        let mut routes: Vec<AtomicRoute> = Vec::new();

        // 1. Direct 1-hop routes
        for q in &active {
            if &q.from_asset == from_asset && &q.to_asset == to_asset {
                if let Ok(out) = q.quote_output_atomic(from_amount) {
                    let privacy = from_asset.rail.is_privacy_rail() || to_asset.rail.is_privacy_rail();
                    if require_privacy_hop && !privacy {
                        continue;
                    }
                    let hop_tl = DEFAULT_BASE_TIMELOCK_SECS
                        .max(q.from_asset.rail.min_claim_window_secs())
                        .max(q.to_asset.rail.min_claim_window_secs());
                    let hops = vec![RouteHop {
                        quote: (*q).clone(),
                        input_atomic: from_amount,
                        output_atomic: out,
                        timelock_secs: hop_tl,
                    }];
                    let route_id = AtomicRoute::compute_route_id(&hops);
                    routes.push(AtomicRoute {
                        route_id,
                        hops,
                        input_atomic: from_amount,
                        output_atomic: out,
                        privacy_preserving: privacy,
                        min_reputation: q.reputation_score,
                    });
                }
            }
        }

        // 2. 2-hop atomic clearing routes (Chain A -> Hub -> Chain B)
        if allow_two_hop {
            for q1 in &active {
                if &q1.from_asset != from_asset || &q1.to_asset == to_asset {
                    continue;
                }
                let Ok(mid_amt) = q1.quote_output_atomic(from_amount) else {
                    continue;
                };
                for q2 in &active {
                    if q2.from_asset != q1.to_asset || &q2.to_asset != to_asset {
                        continue;
                    }
                    let Ok(final_out) = q2.quote_output_atomic(mid_amt) else {
                        continue;
                    };
                    let privacy = from_asset.rail.is_privacy_rail()
                        || q1.to_asset.rail.is_privacy_rail()
                        || to_asset.rail.is_privacy_rail();
                    if require_privacy_hop && !privacy {
                        continue;
                    }
                    // Strictly staggered, rail-aware timelocks (RT-H6):
                    // Hop 2 meets its own rails' floors; Hop 1 meets its own rails' floors
                    // AND strictly exceeds Hop 2 + MIN_MULTI_HOP_TIMELOCK_STAGGER_SECS.
                    let hop2_tl = DEFAULT_BASE_TIMELOCK_SECS
                        .max(q2.from_asset.rail.min_claim_window_secs())
                        .max(q2.to_asset.rail.min_claim_window_secs());
                    let hop1_tl = q1
                        .from_asset
                        .rail
                        .min_claim_window_secs()
                        .max(q1.to_asset.rail.min_claim_window_secs())
                        .max(hop2_tl.saturating_add(MIN_MULTI_HOP_TIMELOCK_STAGGER_SECS));
                    let hops = vec![
                        RouteHop {
                            quote: (*q1).clone(),
                            input_atomic: from_amount,
                            output_atomic: mid_amt,
                            timelock_secs: hop1_tl,
                        },
                        RouteHop {
                            quote: (*q2).clone(),
                            input_atomic: mid_amt,
                            output_atomic: final_out,
                            timelock_secs: hop2_tl,
                        },
                    ];
                    let route_id = AtomicRoute::compute_route_id(&hops);
                    routes.push(AtomicRoute {
                        route_id,
                        hops,
                        input_atomic: from_amount,
                        output_atomic: final_out,
                        privacy_preserving: privacy,
                        min_reputation: q1.reputation_score.min(q2.reputation_score),
                    });
                }
            }
        }

        // Rank: highest exact output, then fewest hops, then highest reputation
        routes.sort_by(|a, b| {
            b.output_atomic
                .cmp(&a.output_atomic)
                .then_with(|| a.hops.len().cmp(&b.hops.len()))
                .then_with(|| b.min_reputation.cmp(&a.min_reputation))
        });
        Ok(routes)
    }

    /// Insert a `ClearingTicket` whose 128-round cross-curve DLEQ proof has ALREADY been
    /// verified outside the state mutex. Validates hop invariants, active quotes, replay,
    /// and prunes expired tickets before enforcing `MAX_CLEARING_TICKETS`.
    ///
    /// Note (RT-H6): for 2-hop routes binding a single shared `(t_secp, t_ed)` across both
    /// hops, `privacy_preserving` is forced to `false` because revealing the same scalar on
    /// both hops links Chain A to Chain B. Use [`Self::insert_verified_blinded_2hop_ticket`]
    /// with distinct per-hop adaptor points for unlinked 2-hop privacy routes.
    pub fn insert_verified_ticket(
        &mut self,
        route: &AtomicRoute,
        t_secp: [u8; 33],
        t_ed: [u8; 32],
        now_unix: u64,
    ) -> Result<ClearingTicket, SwapError> {
        if route.hops.is_empty() || route.hops.len() > 2 {
            return Err(SwapError::InvalidProof("route must have 1 or 2 hops".into()));
        }
        // Verify timelock stagger invariant on 2-hop routes
        if route.hops.len() == 2 {
            let h1 = route.hops[0].timelock_secs;
            let h2 = route.hops[1].timelock_secs;
            if h1 < h2.saturating_add(MIN_MULTI_HOP_TIMELOCK_STAGGER_SECS) {
                return Err(SwapError::InvalidProof(
                    "2-hop route violates minimum timelock stagger".into(),
                ));
            }
        }
        // Verify every referenced quote is still active & valid in our book
        let mut min_valid_until = u64::MAX;
        for hop in &route.hops {
            let stored = self.quotes.get(&hop.quote.quote_id).ok_or_else(|| {
                SwapError::InvalidState("referenced quote not found in clearinghouse book".into())
            })?;
            stored.verify(now_unix)?;
            min_valid_until = min_valid_until.min(stored.valid_until_unix);
        }

        let mut id_pre = Vec::with_capacity(97);
        id_pre.extend_from_slice(&route.route_id);
        id_pre.extend_from_slice(&t_secp);
        id_pre.extend_from_slice(&t_ed);
        let clearing_id = sha256(&id_pre);

        // Prune expired tickets first so 1,024 completed/expired clearings never wedge the server.
        self.prune_expired_tickets(now_unix);

        if self.tickets.contains_key(&clearing_id) {
            return Err(SwapError::InvalidState("duplicate clearing_id replay".into()));
        }
        if self.tickets.len() >= MAX_CLEARING_TICKETS {
            return Err(SwapError::InvalidState(
                "clearinghouse ticket capacity reached".into(),
            ));
        }

        // RT-H6: a single shared secret across 2 hops trivially correlates Hop 1 and Hop 2.
        let effective_privacy = if route.hops.len() == 2 {
            false
        } else {
            route.privacy_preserving
        };

        let ticket = ClearingTicket {
            clearing_id,
            route_id: route.route_id,
            t_secp,
            t_ed,
            hop_quote_ids: route.hops.iter().map(|h| h.quote.quote_id).collect(),
            hop_endpoints: route.hops.iter().map(|h| h.quote.endpoint.clone()).collect(),
            hop_timelock_secs: route.hops.iter().map(|h| h.timelock_secs).collect(),
            total_input_atomic: route.input_atomic,
            total_output_atomic: route.output_atomic,
            privacy_preserving: effective_privacy,
            dleq_verified: true,
            expires_at_unix: min_valid_until,
        };
        self.tickets.insert(clearing_id, ticket.clone());
        Ok(ticket)
    }

    /// Insert a 2-hop `ClearingTicket` bound to DISTINCT per-hop adaptor points
    /// `(hop1_t_secp, hop1_t_ed) != (hop2_t_secp, hop2_t_ed)` so Hop 1 and Hop 2 are
    /// cryptographically unlinkable on-chain (RT-H6). Preserves `route.privacy_preserving`.
    pub fn insert_verified_blinded_2hop_ticket(
        &mut self,
        route: &AtomicRoute,
        hop1_t_secp: [u8; 33],
        hop1_t_ed: [u8; 32],
        hop2_t_secp: [u8; 33],
        hop2_t_ed: [u8; 32],
        now_unix: u64,
    ) -> Result<ClearingTicket, SwapError> {
        if route.hops.len() != 2 {
            return Err(SwapError::InvalidProof(
                "blinded 2-hop ticket requires exactly 2 hops".into(),
            ));
        }
        if hop1_t_secp == hop2_t_secp || hop1_t_ed == hop2_t_ed {
            return Err(SwapError::InvalidProof(
                "blinded 2-hop ticket forbids reusing adaptor points across hops".into(),
            ));
        }
        let h1 = route.hops[0].timelock_secs;
        let h2 = route.hops[1].timelock_secs;
        if h1 < h2.saturating_add(MIN_MULTI_HOP_TIMELOCK_STAGGER_SECS) {
            return Err(SwapError::InvalidProof(
                "2-hop route violates minimum timelock stagger".into(),
            ));
        }
        let mut min_valid_until = u64::MAX;
        for hop in &route.hops {
            let stored = self.quotes.get(&hop.quote.quote_id).ok_or_else(|| {
                SwapError::InvalidState("referenced quote not found in clearinghouse book".into())
            })?;
            stored.verify(now_unix)?;
            min_valid_until = min_valid_until.min(stored.valid_until_unix);
        }

        let mut id_pre = Vec::with_capacity(32 + 65 + 65);
        id_pre.extend_from_slice(b"Mastercoin:Blinded2HopTicket:v1:");
        id_pre.extend_from_slice(&route.route_id);
        id_pre.extend_from_slice(&hop1_t_secp);
        id_pre.extend_from_slice(&hop1_t_ed);
        id_pre.extend_from_slice(&hop2_t_secp);
        id_pre.extend_from_slice(&hop2_t_ed);
        let clearing_id = sha256(&id_pre);

        self.prune_expired_tickets(now_unix);
        if self.tickets.contains_key(&clearing_id) {
            return Err(SwapError::InvalidState("duplicate clearing_id replay".into()));
        }
        if self.tickets.len() >= MAX_CLEARING_TICKETS {
            return Err(SwapError::InvalidState(
                "clearinghouse ticket capacity reached".into(),
            ));
        }

        let ticket = ClearingTicket {
            clearing_id,
            route_id: route.route_id,
            t_secp: hop1_t_secp,
            t_ed: hop1_t_ed,
            hop_quote_ids: route.hops.iter().map(|h| h.quote.quote_id).collect(),
            hop_endpoints: route.hops.iter().map(|h| h.quote.endpoint.clone()).collect(),
            hop_timelock_secs: route.hops.iter().map(|h| h.timelock_secs).collect(),
            total_input_atomic: route.input_atomic,
            total_output_atomic: route.output_atomic,
            privacy_preserving: route.privacy_preserving,
            dleq_verified: true,
            expires_at_unix: min_valid_until,
        };
        self.tickets.insert(clearing_id, ticket.clone());
        Ok(ticket)
    }

    /// Issue a deterministic zero-custody `ClearingTicket` for `route` after verifying
    /// `(T_secp, T_ed)` and its 128-round `Mastercoin:CrossCurveDLEQ:v2` proof.
    pub fn issue_clearing_ticket(
        &mut self,
        route: &AtomicRoute,
        t_secp: [u8; 33],
        t_ed: [u8; 32],
        dleq_proof: &CrossCurveDLEQProof,
        now_unix: u64,
    ) -> Result<ClearingTicket, SwapError> {
        // Verify 128-round cross-curve DLEQ proof bound to this exact route_id
        let ctx = route.dleq_context();
        if !verify_cross_curve_dleq(&t_secp, &t_ed, dleq_proof, &ctx) {
            return Err(SwapError::InvalidProof(
                "clearinghouse 128-round cross-curve DLEQ verification failed".into(),
            ));
        }
        self.insert_verified_ticket(route, t_secp, t_ed, now_unix)
    }
}

// ---------------------------------------------------------------------------
// Zero-Dependency HTTP/1.1 (+ SOCKS5/Tor) Clearinghouse RFQ Server & Client
// ---------------------------------------------------------------------------

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct ClearinghouseServer {
    pub bind_addr: String,
    pub book: Arc<Mutex<ClearinghouseOrderbook>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ClearinghouseServer {
    pub fn start(bind_addr: &str) -> Result<Self, SwapError> {
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| SwapError::Rpc(format!("bind {bind_addr}: {e}")))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| SwapError::Rpc(format!("local_addr: {e}")))?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| SwapError::Rpc(format!("set_nonblocking: {e}")))?;

        let book = Arc::new(Mutex::new(ClearinghouseOrderbook::new()));
        let bg_book = book.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let active_conns = Arc::new(AtomicUsize::new(0));

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_write_timeout(Some(REQUEST_DEADLINE));
                        if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_CONNS {
                            active_conns.fetch_sub(1, Ordering::AcqRel);
                            write_json(
                                &mut stream,
                                "503 Service Unavailable",
                                r#"{"error":"too many concurrent connections"}"#,
                            );
                            continue;
                        }
                        let bk = bg_book.clone();
                        let guard = ConnGuard(active_conns.clone());
                        thread::spawn(move || {
                            let _guard = guard;
                            handle_clearinghouse_http(&mut stream, &bk);
                        });
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            bind_addr: actual_addr,
            book,
            stop,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ClearinghouseServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_json(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn write_err(stream: &mut TcpStream, status: &str, msg: &str) {
    write_json(stream, status, &format!(r#"{{"error":"{}"}}"#, json_escape(msg)));
}

fn handle_clearinghouse_http(stream: &mut TcpStream, book: &Arc<Mutex<ClearinghouseOrderbook>>) {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            write_err(stream, "408 Request Timeout", "header read timed out");
            return;
        };
        let _ = stream.set_read_timeout(Some(rem));
        let Ok(n) = stream.read(&mut chunk) else {
            return;
        };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos > MAX_HTTP_HEADER_BYTES {
                write_err(stream, "431 Request Header Fields Too Large", "headers too large");
                return;
            }
            header_end = pos;
            break;
        }
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            write_err(stream, "431 Request Header Fields Too Large", "headers too large");
            return;
        }
    }
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let content_len: usize = headers
        .lines()
        .skip(1)
        .find_map(|l| {
            let lower = l.to_ascii_lowercase();
            lower
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        write_err(stream, "413 Payload Too Large", "body too large");
        return;
    }
    let body_start = header_end + 4;
    while raw.len() - body_start < content_len {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            write_err(stream, "408 Request Timeout", "body read timed out");
            return;
        };
        let _ = stream.set_read_timeout(Some(rem));
        let Ok(n) = stream.read(&mut chunk) else {
            write_err(stream, "400 Bad Request", "incomplete body");
            return;
        };
        if n == 0 {
            write_err(stream, "400 Bad Request", "truncated body");
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&raw[body_start..body_start + content_len]).to_string();
    let req_line = headers.lines().next().unwrap_or("");
    let now = unix_now();

    if req_line.starts_with("GET /rfq/quotes ") {
        let bk = book.lock().unwrap_or_else(|e| e.into_inner());
        let items: Vec<String> = bk.active_quotes(now).iter().map(|q| q.to_json()).collect();
        write_json(
            stream,
            "200 OK",
            &format!(r#"{{"protocol_fee_bps":0,"quotes":[{}]}}"#, items.join(",")),
        );
        return;
    }

    if req_line.starts_with("POST /rfq/publish ") {
        let quote = match SignedMakerQuote::from_json(&body) {
            Ok(q) => q,
            Err(e) => {
                write_err(stream, "400 Bad Request", &e.to_string());
                return;
            }
        };
        // Verify BIP-340 signature outside the mutex!
        if let Err(e) = quote.verify(now) {
            write_err(stream, "400 Bad Request", &e.to_string());
            return;
        }
        let qid = quote.quote_id;
        let mut bk = book.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = bk.insert_quote(quote, now) {
            write_err(stream, "409 Conflict", &e.to_string());
            return;
        }
        write_json(
            stream,
            "200 OK",
            &format!(r#"{{"ok":true,"quote_id":"{}"}}"#, hex::encode(&qid)),
        );
        return;
    }

    if req_line.starts_with("POST /rfq/route ") {
        let (Some(from_s), Some(to_s), Some(amt)) = (
            extract_json_str(&body, "from_asset"),
            extract_json_str(&body, "to_asset"),
            extract_json_u128(&body, "from_amount"),
        ) else {
            write_err(stream, "400 Bad Request", "missing route fields");
            return;
        };
        let req_priv = extract_json_bool(&body, "require_privacy_hop").unwrap_or(false);
        let allow_two = extract_json_bool(&body, "allow_two_hop").unwrap_or(true);
        let (Ok(from_a), Ok(to_a)) = (
            AssetRef::parse_canonical(&from_s),
            AssetRef::parse_canonical(&to_s),
        ) else {
            write_err(stream, "400 Bad Request", "invalid asset identifiers");
            return;
        };
        let bk = book.lock().unwrap_or_else(|e| e.into_inner());
        let routes = match bk.find_best_routes(&from_a, &to_a, amt, now, req_priv, allow_two) {
            Ok(r) => r,
            Err(e) => {
                write_err(stream, "400 Bad Request", &e.to_string());
                return;
            }
        };
        if let Some(best) = routes.first() {
            let hop_ids: Vec<String> = best
                .hops
                .iter()
                .map(|h| format!(r#""{}""#, hex::encode(&h.quote.quote_id)))
                .collect();
            let resp = format!(
                r#"{{"ok":true,"route_id":"{}","hops":{},"input_atomic":{},"output_atomic":{},"privacy_preserving":{},"hop_quote_ids":[{}]}}"#,
                hex::encode(&best.route_id),
                best.hops.len(),
                best.input_atomic,
                best.output_atomic,
                best.privacy_preserving,
                hop_ids.join(",")
            );
            write_json(stream, "200 OK", &resp);
        } else {
            write_err(stream, "404 Not Found", "no matching atomic route found");
        }
        return;
    }

    if req_line.starts_with("POST /rfq/clear ") {
        let (Some(from_s), Some(to_s), Some(amt), Some(ts_hex), Some(te_hex), Some(dleq_hex)) = (
            extract_json_str(&body, "from_asset"),
            extract_json_str(&body, "to_asset"),
            extract_json_u128(&body, "from_amount"),
            extract_json_str(&body, "t_secp"),
            extract_json_str(&body, "t_ed"),
            extract_json_str(&body, "dleq_hex"),
        ) else {
            write_err(stream, "400 Bad Request", "missing clear fields");
            return;
        };
        let req_priv = extract_json_bool(&body, "require_privacy_hop").unwrap_or(false);
        let (Ok(from_a), Ok(to_a), Ok(ts_v), Ok(te_v), Ok(dleq_v)) = (
            AssetRef::parse_canonical(&from_s),
            AssetRef::parse_canonical(&to_s),
            hex::decode(&ts_hex),
            hex::decode(&te_hex),
            hex::decode(&dleq_hex),
        ) else {
            write_err(stream, "400 Bad Request", "invalid hex or asset in clear");
            return;
        };
        if ts_v.len() != 33 || te_v.len() != 32 {
            write_err(stream, "400 Bad Request", "invalid t_secp/t_ed length");
            return;
        }
        let t_secp: [u8; 33] = ts_v.try_into().unwrap();
        let t_ed: [u8; 32] = te_v.try_into().unwrap();
        let proof = match decode_dleq_proof(&dleq_v) {
            Ok(p) => p,
            Err(e) => {
                write_err(stream, "400 Bad Request", &e.to_string());
                return;
            }
        };

        let pinned_route_id = match extract_json_str(&body, "route_id") {
            Some(rid_hex) => match hex::decode(&rid_hex) {
                Ok(v) if v.len() == 32 => Some(<[u8; 32]>::try_from(v).unwrap()),
                _ => {
                    write_err(stream, "400 Bad Request", "invalid route_id hex");
                    return;
                }
            },
            None => None,
        };

        // Select matching pinned route (or best route) under lock, then verify 128-round DLEQ
        // ONCE strictly OUTSIDE the mutex!
        let chosen_route = {
            let bk = book.lock().unwrap_or_else(|e| e.into_inner());
            match bk.find_best_routes(&from_a, &to_a, amt, now, req_priv, true) {
                Ok(mut rs) if !rs.is_empty() => {
                    if let Some(target_rid) = pinned_route_id {
                        match rs.into_iter().find(|r| r.route_id == target_rid) {
                            Some(found) => found,
                            None => {
                                write_err(
                                    stream,
                                    "404 Not Found",
                                    "pinned route_id no longer active",
                                );
                                return;
                            }
                        }
                    } else {
                        rs.remove(0)
                    }
                }
                _ => {
                    write_err(stream, "404 Not Found", "no matching atomic route");
                    return;
                }
            }
        };
        let ctx = chosen_route.dleq_context();
        if !verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &ctx) {
            write_err(stream, "400 Bad Request", "invalid 128-round cross-curve DLEQ proof");
            return;
        }

        // Insert pre-verified ticket under lock (does NOT re-run DLEQ under mutex!).
        let mut bk = book.lock().unwrap_or_else(|e| e.into_inner());
        let ticket = match bk.insert_verified_ticket(&chosen_route, t_secp, t_ed, now) {
            Ok(t) => t,
            Err(e) => {
                write_err(stream, "409 Conflict", &e.to_string());
                return;
            }
        };
        write_json(
            stream,
            "200 OK",
            &format!(
                r#"{{"ok":true,"clearing_id":"{}","route_id":"{}","hops":{},"output_atomic":{},"privacy_preserving":{},"dleq_verified":true}}"#,
                hex::encode(&ticket.clearing_id),
                hex::encode(&ticket.route_id),
                ticket.hop_quote_ids.len(),
                ticket.total_output_atomic,
                ticket.privacy_preserving
            ),
        );
        return;
    }

    write_err(stream, "404 Not Found", "not found");
}

/// HTTP/1.1 (+ optional SOCKS5/Tor) client for `ClearinghouseServer`.
#[derive(Clone, Debug)]
pub struct ClearinghouseClient {
    pub endpoint: String,
    pub socks5_proxy: Option<String>,
    pub isolation_token: String,
}

impl ClearinghouseClient {
    pub fn new(endpoint: impl Into<String>) -> Self {
        let mut tok = [0u8; 16];
        fill_os_random(&mut tok);
        Self {
            endpoint: endpoint.into(),
            socks5_proxy: None,
            isolation_token: format!("mc-ch-{}", hex::encode(&tok)),
        }
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    pub fn with_isolation_token(mut self, token: impl Into<String>) -> Self {
        self.isolation_token = token.into();
        self
    }

    fn http_call(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, String), SwapError> {
        let mut stream = connect_tcp_or_socks5_isolated(
            &self.endpoint,
            self.socks5_proxy.as_deref(),
            30_000,
            Some(&self.isolation_token),
        )?;
        let payload = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            self.endpoint,
            payload.len()
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|e| SwapError::Rpc(format!("clearinghouse write: {e}")))?;
        let raw = read_bounded_clearinghouse_response(&mut stream, MAX_CLIENT_HTTP_RESPONSE_BYTES)?;
        let text = String::from_utf8_lossy(&raw).to_string();
        let (hdr, resp_body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| SwapError::Rpc("malformed clearinghouse HTTP response".into()))?;
        let code = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        Ok((code, resp_body.to_string()))
    }

    pub fn publish_quote(&self, quote: &SignedMakerQuote) -> Result<[u8; 32], SwapError> {
        let (code, body) = self.http_call("POST", "/rfq/publish", Some(&quote.to_json()))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("publish HTTP {code}: {body}")));
        }
        parse_json_hex32(&body, "quote_id")
    }

    pub fn request_best_route(
        &self,
        from: &AssetRef,
        to: &AssetRef,
        from_amount: u128,
        require_privacy_hop: bool,
    ) -> Result<([u8; 32], usize, u128, bool), SwapError> {
        let req = format!(
            r#"{{"from_asset":"{}","to_asset":"{}","from_amount":{},"require_privacy_hop":{},"allow_two_hop":true}}"#,
            json_escape(&from.canonical_id()),
            json_escape(&to.canonical_id()),
            from_amount,
            require_privacy_hop
        );
        let (code, body) = self.http_call("POST", "/rfq/route", Some(&req))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("route HTTP {code}: {body}")));
        }
        let route_id = parse_json_hex32(&body, "route_id")?;
        let hops = extract_json_u128(&body, "hops").unwrap_or(0) as usize;
        let out = extract_json_u128(&body, "output_atomic").unwrap_or(0);
        let priv_flag = extract_json_bool(&body, "privacy_preserving").unwrap_or(false);
        Ok((route_id, hops, out, priv_flag))
    }

    pub fn clear_route(
        &self,
        from: &AssetRef,
        to: &AssetRef,
        from_amount: u128,
        require_privacy_hop: bool,
        t_secp: &[u8; 33],
        t_ed: &[u8; 32],
        proof: &CrossCurveDLEQProof,
    ) -> Result<[u8; 32], SwapError> {
        self.clear_pinned_route(
            from,
            to,
            from_amount,
            require_privacy_hop,
            None,
            t_secp,
            t_ed,
            proof,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn clear_pinned_route(
        &self,
        from: &AssetRef,
        to: &AssetRef,
        from_amount: u128,
        require_privacy_hop: bool,
        pinned_route_id: Option<&[u8; 32]>,
        t_secp: &[u8; 33],
        t_ed: &[u8; 32],
        proof: &CrossCurveDLEQProof,
    ) -> Result<[u8; 32], SwapError> {
        let dleq_bytes = encode_dleq_proof(proof)?;
        let rid_field = match pinned_route_id {
            Some(rid) => format!(r#","route_id":"{}""#, hex::encode(rid)),
            None => String::new(),
        };
        let req = format!(
            r#"{{"from_asset":"{}","to_asset":"{}","from_amount":{},"require_privacy_hop":{}{},"t_secp":"{}","t_ed":"{}","dleq_hex":"{}"}}"#,
            json_escape(&from.canonical_id()),
            json_escape(&to.canonical_id()),
            from_amount,
            require_privacy_hop,
            rid_field,
            hex::encode(t_secp),
            hex::encode(t_ed),
            hex::encode(&dleq_bytes)
        );
        let (code, body) = self.http_call("POST", "/rfq/clear", Some(&req))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("clear HTTP {code}: {body}")));
        }
        parse_json_hex32(&body, "clearing_id")
    }
}

// ---------------------------------------------------------------------------
// Minimal std-only JSON helpers
// ---------------------------------------------------------------------------

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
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

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let after = after_colon.trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                let esc = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    None
}

fn extract_json_u128(json: &str, key: &str) -> Option<u128> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let after = after_colon.trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u128>().ok()
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let val = after_colon.trim_start();
    if val.starts_with("true") {
        Some(true)
    } else if val.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn parse_json_hex32(json: &str, key: &str) -> Result<[u8; 32], SwapError> {
    let h = extract_json_str(json, key)
        .ok_or_else(|| SwapError::Rpc(format!("missing JSON field '{key}'")))?;
    let v = hex::decode(&h).map_err(|e| SwapError::Rpc(format!("invalid hex for '{key}': {e}")))?;
    if v.len() != 32 {
        return Err(SwapError::Rpc(format!("'{key}' must be 32 bytes")));
    }
    Ok(v.try_into().unwrap())
}

fn parse_json_hex64(json: &str, key: &str) -> Result<[u8; 64], SwapError> {
    let h = extract_json_str(json, key)
        .ok_or_else(|| SwapError::Rpc(format!("missing JSON field '{key}'")))?;
    let v = hex::decode(&h).map_err(|e| SwapError::Rpc(format!("invalid hex for '{key}': {e}")))?;
    if v.len() != 64 {
        return Err(SwapError::Rpc(format!("'{key}' must be 64 bytes")));
    }
    Ok(v.try_into().unwrap())
}
