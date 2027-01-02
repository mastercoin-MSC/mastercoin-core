//! Live Atomic Swap (BTC / Omni / Shielded <-> Monero) bridge for `mastercoin-desktop`.
//!
//! Security & privacy invariants:
//! - Fail-closed Tor isolation: `.onion` maker endpoints (and non-loopback clearnet makers)
//!   require a configured local `--socks5` proxy; direct connections are permitted ONLY to
//!   literal numeric loopback (`127.0.0.1`, `[::1]`) — never `"localhost"` hostnames — to
//!   block OS DNS leaks, DNS-rebinding, browser-to-LAN SSRF, and IP leakage.
//! - Zero secret exposure: `GET /api/v1/swap/list` reads crash-safe `SwapJournal` records
//!   and emits only public metadata & transaction IDs — private keys, view secrets, and
//!   adaptor scalars never leave the backend.
//! - Zero protocol fees: every live maker quote converted for Easy Exchange carries
//!   `protocol_fee_bps == 0`.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use mastercoin_swap::daemon::{MakerQuote, SwapAssetMode, TakerSwapClient};
use mastercoin_swap::easy_exchange::{compute_solo_l1_fee_sats, ExchangeCandidateQuote};
use mastercoin_swap::journal::SwapJournal;
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::omni_leg::validate_timeout_ordering;
use mastercoin_swap::pay_intent::PaymentRail;
use mastercoin_swap::shielded_leg::shielded_asset_symbol;
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hex;

use crate::DesktopConfig;

/// Maximum live maker endpoints fetched per Easy Exchange quote request (bounds latency/fanout).
pub const MAX_LIVE_MAKER_ENDPOINTS: usize = 8;

/// Dust floor for BTC Taproot swap quotes (matches standard P2TR/P2WPKH economic floor).
const MIN_BTC_SWAP_SATS: u64 = 546;
/// Maximum CSV relative timelock value representable in BIP-68 16-bit block count.
const MAX_CSV_REFUND_BLOCKS: u32 = 65_535;
/// Minimum Monero confirmation floor enforced when checking maker CSV timeout ordering.
const MIN_XMR_CONFS_FOR_QUOTE_CHECK: u64 = 10;
/// Maximum allowed length for untrusted text fields returned in a live maker quote.
const MAX_QUOTE_TEXT_LEN: usize = 256;

/// Validated maker endpoint classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedMakerEndpoint {
    pub endpoint: String,
    pub is_loopback: bool,
    pub is_tor_v3: bool,
    pub use_socks5: bool,
}

fn is_valid_tor_v3_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".onion") else {
        return false;
    };
    stem.len() == 56
        && stem
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

fn is_loopback_host(host: &str) -> bool {
    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        return inner
            .parse::<Ipv6Addr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    }
    if host.contains(':') {
        return false;
    }
    host.parse::<Ipv4Addr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn is_non_global_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || octets[0] >= 240
}

fn is_forbidden_local_or_private_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let stripped = lower.trim_end_matches('.');
    if stripped == "localhost"
        || stripped.ends_with(".localhost")
        || stripped.ends_with(".local")
        || stripped.ends_with(".internal")
        || stripped.ends_with(".home.arpa")
    {
        return true;
    }

    if host.contains(':') {
        if !(host.starts_with('[') && host.ends_with(']')) {
            // Unbracketed IPv6 literal (or ambiguous colon-bearing host).
            return true;
        }
        let inner = &host[1..host.len() - 1];
        if let Ok(ip) = inner.parse::<Ipv6Addr>() {
            let seg0 = ip.segments()[0];
            if ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
            {
                return true;
            }
            if let Some(v4) = ip.to_ipv4_mapped() {
                return is_non_global_v4(v4);
            }
        }
        return false;
    }

    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return is_non_global_v4(ip);
    }

    false
}

/// Validate a user-supplied maker `host:port` endpoint under Desktop's privacy & anti-SSRF policy.
pub fn validate_maker_endpoint(
    raw: &str,
    socks5_proxy: Option<SocketAddr>,
) -> Result<ValidatedMakerEndpoint, String> {
    let ep = raw.trim();
    if ep.is_empty() || ep.len() > 256 {
        return Err("maker_endpoint must be 1..=256 bytes".to_string());
    }
    if ep
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@'))
    {
        return Err("maker_endpoint contains forbidden characters (expected host:port)".to_string());
    }
    let Some((host, port_s)) = ep.rsplit_once(':') else {
        return Err("maker_endpoint must be in host:port format".to_string());
    };
    if host.is_empty() {
        return Err("maker_endpoint host must not be empty".to_string());
    }
    let port: u16 = port_s
        .parse()
        .map_err(|_| "maker_endpoint port must be a valid u16".to_string())?;
    if port == 0 {
        return Err("maker_endpoint port must be non-zero".to_string());
    }

    let lower_host = host.to_ascii_lowercase();
    if lower_host.ends_with(".onion") {
        if !is_valid_tor_v3_host(&lower_host) {
            return Err("invalid Tor v3 .onion maker host (expected 56 base32 chars + .onion)".to_string());
        }
        if socks5_proxy.is_none() {
            return Err(
                "refusing .onion maker_endpoint without local Tor --socks5 proxy (fail-closed)"
                    .to_string(),
            );
        }
        return Ok(ValidatedMakerEndpoint {
            endpoint: ep.to_string(),
            is_loopback: false,
            is_tor_v3: true,
            use_socks5: true,
        });
    }

    if is_loopback_host(host) {
        return Ok(ValidatedMakerEndpoint {
            endpoint: ep.to_string(),
            is_loopback: true,
            is_tor_v3: false,
            use_socks5: false,
        });
    }

    if is_forbidden_local_or_private_host(host) {
        return Err(
            "refusing non-loopback private/local maker_endpoint (SSRF & DNS-leak protection; use literal 127.0.0.1/[::1] for local daemons or Tor .onion)"
                .to_string(),
        );
    }

    // Non-loopback clearnet makers are only reachable when Tor SOCKS5 is configured so
    // Desktop never leaks user IP directly or allows unproxied LAN SSRF.
    if socks5_proxy.is_none() {
        return Err(
            "refusing non-loopback maker_endpoint without local Tor --socks5 proxy (configure --socks5 or use loopback/Tor .onion)"
                .to_string(),
        );
    }

    Ok(ValidatedMakerEndpoint {
        endpoint: ep.to_string(),
        is_loopback: false,
        is_tor_v3: false,
        use_socks5: true,
    })
}

/// Live verified quote card returned from a Maker daemon.
#[derive(Clone, Debug)]
pub struct LiveMakerQuoteCard {
    pub maker_endpoint: String,
    pub tor_routed: bool,
    pub is_tor_v3: bool,
    pub quote: MakerQuote,
}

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

fn btc_net_str(net: TaprootNetwork) -> &'static str {
    match net {
        TaprootNetwork::Mainnet => "mainnet",
        TaprootNetwork::Testnet => "testnet",
        TaprootNetwork::Signet => "signet",
        TaprootNetwork::Regtest => "regtest",
    }
}

fn xmr_net_str(net: MoneroNetwork) -> &'static str {
    match net {
        MoneroNetwork::Mainnet => "mainnet",
        MoneroNetwork::Testnet => "testnet",
        MoneroNetwork::Stagenet => "stagenet",
    }
}

impl LiveMakerQuoteCard {
    pub fn to_json(&self) -> String {
        let mode_extra = match &self.quote.asset_mode {
            SwapAssetMode::L1Btc => r#","asset_mode":"l1_btc""#.to_string(),
            SwapAssetMode::L1Omni {
                property_id,
                property_amount,
            } => format!(
                r#","asset_mode":"l1_omni","omni_property_id":{property_id},"omni_property_amount":{property_amount}"#
            ),
            SwapAssetMode::ShieldedPool {
                pool_addr,
                asset_id,
                shielded_amount,
                refund_epoch_delta,
            } => format!(
                r#","asset_mode":"shielded","shielded_pool_addr":"{}","shielded_asset_id":{asset_id},"shielded_asset_symbol":"{}","shielded_amount":{shielded_amount},"shielded_refund_epoch_delta":{refund_epoch_delta}"#,
                json_escape(pool_addr),
                shielded_asset_symbol(*asset_id),
            ),
        };
        format!(
            r#"{{"ok":true,"maker_endpoint":"{}","tor_routed":{},"is_tor_v3":{}{mode_extra},"btc_network":"{}","xmr_network":"{}","btc_amount_sats":{},"xmr_amount_piconero":{},"csv_refund_blocks":{},"protocol_fee_msc":0,"context":"{}"}}"#,
            json_escape(&self.maker_endpoint),
            self.tor_routed,
            self.is_tor_v3,
            btc_net_str(self.quote.btc_network),
            xmr_net_str(self.quote.xmr_network),
            self.quote.btc_amount_sats,
            self.quote.xmr_amount_piconero,
            self.quote.csv_refund_blocks,
            json_escape(&self.quote.context),
        )
    }

    /// Convert a live Maker quote into an [`ExchangeCandidateQuote`] for `plan_easy_exchange`.
    pub fn to_exchange_candidate(
        &self,
        index: usize,
        from_rail: PaymentRail,
        l1_fee_rate_sat_vb: u64,
    ) -> ExchangeCandidateQuote {
        let (label, uses_batch_crowd, estimated_secs, network_fee_sats, output_atomic) =
            match &self.quote.asset_mode {
                SwapAssetMode::ShieldedPool {
                    asset_id,
                    shielded_amount,
                    ..
                } => {
                    let sym = shielded_asset_symbol(*asset_id);
                    let out = if from_rail == PaymentRail::Monero {
                        *shielded_amount as u128
                    } else {
                        self.quote.xmr_amount_piconero as u128
                    };
                    (
                        format!("Live Maker ({sym} <-> XMR)"),
                        true,
                        1_200,
                        35,
                        out,
                    )
                }
                SwapAssetMode::L1Omni {
                    property_id,
                    property_amount,
                } => {
                    let out = if from_rail == PaymentRail::Monero {
                        *property_amount as u128
                    } else {
                        self.quote.xmr_amount_piconero as u128
                    };
                    (
                        format!("Live Maker (Omni #{property_id} <-> XMR)"),
                        false,
                        1_800,
                        compute_solo_l1_fee_sats(l1_fee_rate_sat_vb),
                        out,
                    )
                }
                SwapAssetMode::L1Btc => {
                    let out = if from_rail == PaymentRail::Monero {
                        self.quote.btc_amount_sats as u128
                    } else {
                        self.quote.xmr_amount_piconero as u128
                    };
                    (
                        "Live Maker (BTC Taproot <-> XMR)".to_string(),
                        false,
                        1_800,
                        compute_solo_l1_fee_sats(l1_fee_rate_sat_vb),
                        out,
                    )
                }
            };
        ExchangeCandidateQuote {
            quote_id: format!("live-maker-{index}"),
            label,
            maker_endpoint: self.maker_endpoint.clone(),
            output_atomic,
            network_fee_sats,
            protocol_fee_bps: 0,
            estimated_secs,
            privacy_preserving: true,
            uses_batch_crowd,
            is_tor_v3: self.is_tor_v3,
        }
    }
}

/// Validate untrusted live maker quote invariants against `cfg` before displaying or ranking.
pub fn validate_live_maker_quote(quote: &MakerQuote, cfg: &DesktopConfig) -> Result<(), String> {
    let btc_is_mainnet = matches!(quote.btc_network, TaprootNetwork::Mainnet);
    let xmr_is_mainnet = matches!(quote.xmr_network, MoneroNetwork::Mainnet);
    if btc_is_mainnet != xmr_is_mainnet {
        return Err(format!(
            "refusing mixed-network maker quote (btc_network={}, xmr_network={})",
            btc_net_str(quote.btc_network),
            xmr_net_str(quote.xmr_network),
        ));
    }

    let cfg_net = cfg.network.to_ascii_lowercase();
    let net_ok = match cfg_net.as_str() {
        "mainnet" | "main" => btc_is_mainnet && xmr_is_mainnet,
        "signet" => matches!(quote.btc_network, TaprootNetwork::Signet) && !xmr_is_mainnet,
        "testnet" | "testnet3" | "testnet4" => {
            matches!(quote.btc_network, TaprootNetwork::Testnet) && !xmr_is_mainnet
        }
        "regtest" => matches!(quote.btc_network, TaprootNetwork::Regtest) && !xmr_is_mainnet,
        _ => !btc_is_mainnet && !xmr_is_mainnet,
    };
    if !net_ok {
        return Err(format!(
            "refusing maker quote network mismatch (desktop={}, quote_btc={}, quote_xmr={})",
            cfg.network,
            btc_net_str(quote.btc_network),
            xmr_net_str(quote.xmr_network),
        ));
    }

    if quote.btc_amount_sats < MIN_BTC_SWAP_SATS {
        return Err(format!(
            "refusing maker quote with btc_amount_sats={} below dust floor {MIN_BTC_SWAP_SATS}",
            quote.btc_amount_sats
        ));
    }
    if quote.xmr_amount_piconero == 0 {
        return Err("refusing maker quote with zero xmr_amount_piconero".to_string());
    }
    if quote.csv_refund_blocks == 0 || quote.csv_refund_blocks > MAX_CSV_REFUND_BLOCKS {
        return Err(format!(
            "refusing maker quote with csv_refund_blocks={} outside 1..={MAX_CSV_REFUND_BLOCKS}",
            quote.csv_refund_blocks
        ));
    }
    validate_timeout_ordering(quote.csv_refund_blocks, MIN_XMR_CONFS_FOR_QUOTE_CHECK)
        .map_err(|e| format!("refusing maker quote with unsafe CSV timeout window: {e}"))?;

    match &quote.asset_mode {
        SwapAssetMode::L1Btc => {}
        SwapAssetMode::L1Omni {
            property_id,
            property_amount,
        } => {
            if *property_id == 0 || *property_amount == 0 {
                return Err(
                    "refusing maker quote with zero omni property_id or property_amount"
                        .to_string(),
                );
            }
        }
        SwapAssetMode::ShieldedPool {
            pool_addr,
            shielded_amount,
            refund_epoch_delta,
            ..
        } => {
            if pool_addr.trim().is_empty()
                || pool_addr.len() > MAX_QUOTE_TEXT_LEN
                || pool_addr.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err("refusing maker quote with invalid shielded pool_addr".to_string());
            }
            if *shielded_amount == 0 || *refund_epoch_delta == 0 {
                return Err(
                    "refusing maker quote with zero shielded_amount or refund_epoch_delta"
                        .to_string(),
                );
            }
        }
    }

    if quote.context.len() > MAX_QUOTE_TEXT_LEN
        || quote.context.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("refusing maker quote with oversized or control-char context".to_string());
    }

    Ok(())
}

/// Fetch a live `GET /swap/quote` from a validated Maker endpoint.
pub fn fetch_live_maker_quote(
    raw_endpoint: &str,
    cfg: &DesktopConfig,
) -> Result<LiveMakerQuoteCard, String> {
    let validated = validate_maker_endpoint(raw_endpoint, cfg.socks5_proxy)?;
    let mut client = TakerSwapClient::new(validated.endpoint.clone());
    if validated.use_socks5 {
        if let Some(socks5) = cfg.socks5_proxy {
            client = client.with_socks5_proxy(socks5.to_string());
        }
    }
    let quote = client
        .fetch_quote()
        .map_err(|e| format!("failed to fetch maker quote from {}: {e}", validated.endpoint))?;
    validate_live_maker_quote(&quote, cfg)?;
    Ok(LiveMakerQuoteCard {
        maker_endpoint: validated.endpoint,
        tor_routed: validated.use_socks5,
        is_tor_v3: validated.is_tor_v3,
        quote,
    })
}

/// Fetch up to [`MAX_LIVE_MAKER_ENDPOINTS`] live Maker quotes and convert them into
/// `ExchangeCandidateQuote` entries for `plan_easy_exchange`.
pub fn fetch_exchange_candidates(
    endpoints_csv: &str,
    cfg: &DesktopConfig,
    from_rail: PaymentRail,
    l1_fee_rate_sat_vb: u64,
) -> Result<Vec<ExchangeCandidateQuote>, String> {
    let eps: Vec<&str> = endpoints_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if eps.len() > MAX_LIVE_MAKER_ENDPOINTS {
        return Err(format!(
            "maker_endpoints count {} exceeds cap of {MAX_LIVE_MAKER_ENDPOINTS}",
            eps.len()
        ));
    }
    let mut seen = HashSet::with_capacity(eps.len());
    for ep in &eps {
        if !seen.insert(ep.to_ascii_lowercase()) {
            return Err(format!("duplicate maker_endpoint refused: {ep}"));
        }
    }
    let mut out = Vec::with_capacity(eps.len());
    for (idx, ep) in eps.into_iter().enumerate() {
        let card = fetch_live_maker_quote(ep, cfg)?;
        out.push(card.to_exchange_candidate(idx, from_rail, l1_fee_rate_sat_vb));
    }
    Ok(out)
}

/// Handle `POST /api/v1/swap/maker-quote` (`{"maker_endpoint": "<host:port>"}`).
pub fn handle_swap_maker_quote(body: &str, cfg: &DesktopConfig) -> Result<String, String> {
    let ep = crate::ux::extract_json_str(body, "maker_endpoint")
        .ok_or_else(|| "missing maker_endpoint".to_string())?;
    let card = fetch_live_maker_quote(&ep, cfg)?;
    Ok(card.to_json())
}

fn opt_json_str(val: Option<&str>) -> String {
    match val {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_string(),
    }
}

/// Handle `GET /api/v1/swap/list`: returns secret-redacted persisted swaps from `cfg.swap_journal_dir`.
pub fn handle_swap_list(cfg: &DesktopConfig) -> Result<String, String> {
    let Some(ref dir) = cfg.swap_journal_dir else {
        return Ok(r#"{"ok":true,"journal_configured":false,"swaps":[]}"#.to_string());
    };
    let journal = SwapJournal::open(dir).map_err(|e| format!("open swap journal: {e}"))?;
    let mut recs = journal.list().map_err(|e| format!("list swap journal: {e}"))?;
    recs.sort_by_key(|r| r.swap_id);
    let mut items = Vec::with_capacity(recs.len());
    for r in &recs {
        items.push(format!(
            r#"{{"swap_id":"{}","role":"{}","phase":"{}","is_terminal":{},"btc_network":"{}","xmr_network":"{}","btc_amount_sats":{},"xmr_amount_piconero":{},"csv_refund_blocks":{},"btc_p2tr_address":"{}","xmr_lock_address":"{}","btc_funding_txid":{},"xmr_lock_txid":{},"btc_claim_txid":{},"btc_refund_txid":{},"xmr_sweep_txid":{},"xmr_refund_sweep_txid":{}}}"#,
            hex::encode(&r.swap_id),
            r.role.as_str(),
            r.phase.as_str(),
            r.phase.is_terminal(),
            btc_net_str(r.btc_network),
            xmr_net_str(r.xmr_network),
            r.btc_amount_sats,
            r.xmr_amount_piconero,
            r.csv_refund_blocks,
            json_escape(&r.btc_p2tr_address),
            json_escape(&r.xmr_lock_address),
            opt_json_str(r.btc_funding_txid.as_deref()),
            opt_json_str(r.xmr_lock_txid.as_deref()),
            opt_json_str(r.btc_claim_txid.as_deref()),
            opt_json_str(r.btc_refund_txid.as_deref()),
            opt_json_str(r.xmr_sweep_txid.as_deref()),
            opt_json_str(r.xmr_refund_sweep_txid.as_deref()),
        ));
    }
    Ok(format!(
        r#"{{"ok":true,"journal_configured":true,"swaps":[{}]}}"#,
        items.join(",")
    ))
}
