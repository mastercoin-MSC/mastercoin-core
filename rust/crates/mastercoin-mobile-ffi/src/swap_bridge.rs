//! Mobile FFI bridge for experimental atomic swaps.
//!
//! Self-contained `std`-only planning and pre-flight safety validation. It
//! deliberately does not link the full `mastercoin-swap` daemon crate into the
//! mobile staticlib (that crate carries daemon/HTTP/live-network modules that
//! are unnecessary on iOS), but it mirrors its protocol math exactly:
//! - `easy_exchange.rs`: `solo = max(154, 200 * fee_rate)`,
//!   `amortized = ceil(solo / clamp(participants, 1, 2048))`, zero protocol fee.
//! - `btc_evm_swap.rs`: default BTC CSV `72` blocks, claim safety `12` blocks,
//!   Arbitrum gas floor `0.001` gwei.
//! - `safety_receipt.rs` / `clearinghouse.rs`: maker (first-locker) refund must
//!   strictly exceed taker refund by a safety margin (default `12` blocks).

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::{json_bool, json_escape, json_str, json_u64};

pub(crate) const EXPERIMENTAL_NOTICE: &str = "Swaps are experimental and unaudited. Test on Signet/Stagenet first before any mainnet use; do not fund a swap you cannot afford to lose.";

const SOLO_L1_ANCHOR_VBYTES: u64 = 200;
const MIN_L1_ANCHOR_FEE_SATS: u64 = 154;
const MAX_BATCH_PARTICIPANTS: u32 = 2_048;
const MAX_L1_FEE_RATE_SAT_VB: u64 = 10_000;
const DEFAULT_MIN_DELTA_BLOCKS: u64 = 12;
const DEFAULT_SAFETY_MARGIN_BLOCKS: u64 = 12;

fn solo_l1_fee_sats(rate: u64) -> u64 {
    SOLO_L1_ANCHOR_VBYTES
        .saturating_mul(rate.max(1))
        .max(MIN_L1_ANCHOR_FEE_SATS)
}

fn amortized_batch_fee_sats(rate: u64, participants: u32) -> u64 {
    let n = participants.clamp(1, MAX_BATCH_PARTICIPANTS) as u64;
    solo_l1_fee_sats(rate).div_ceil(n).max(1)
}

fn norm_asset(raw: &str) -> String {
    raw.trim().to_ascii_uppercase()
}

fn is_known_asset(a: &str) -> bool {
    matches!(
        a,
        "BTC" | "MSC" | "XMR" | "USDT_ARB" | "LTC" | "ZEC" | "ETH"
    )
}

#[derive(Clone, Copy)]
struct PairSpec {
    a: &'static str,
    b: &'static str,
    mechanism: &'static str,
    hops: u64,
    privacy_tier: &'static str,
    maker_refund_blocks: u64,
    taker_refund_blocks: u64,
    base_minutes: u64,
    description: &'static str,
}

const PAIRS: &[PairSpec] = &[
    PairSpec { a: "BTC", b: "XMR", mechanism: "taproot_ed25519_adaptor", hops: 2, privacy_tier: "high_monero", maker_refund_blocks: 144, taker_refund_blocks: 72, base_minutes: 180, description: "2-hop atomic swap: Monero Ed25519 adaptor linked to Bitcoin Taproot (BIP-340) adaptor via cross-curve DLEQ" },
    PairSpec { a: "BTC", b: "USDT_ARB", mechanism: "btc_evm_same_curve_adaptor", hops: 1, privacy_tier: "medium_l2", maker_refund_blocks: 72, taker_refund_blocks: 36, base_minutes: 45, description: "1-hop direct secp256k1 adaptor between Bitcoin Taproot and Arbitrum L2 escrow; 0.001 gwei gas floor" },
    PairSpec { a: "BTC", b: "MSC", mechanism: "shielded_pq_clearinghouse", hops: 1, privacy_tier: "high_pq", maker_refund_blocks: 96, taker_refund_blocks: 48, base_minutes: 60, description: "Zero-fee batcher / post-quantum shielded clearinghouse settlement with amortized L1 anchor" },
    PairSpec { a: "MSC", b: "XMR", mechanism: "private_link_adaptor", hops: 2, privacy_tier: "high_pq", maker_refund_blocks: 144, taker_refund_blocks: 72, base_minutes: 180, description: "Shielded post-quantum Mastercoin leg linked privately to a Monero Ed25519 adaptor leg" },
    PairSpec { a: "BTC", b: "LTC", mechanism: "cross_chain_adaptor_htlc", hops: 1, privacy_tier: "standard_l1", maker_refund_blocks: 144, taker_refund_blocks: 72, base_minutes: 90, description: "Cross-chain adaptor/HTLC swap between Bitcoin and Litecoin" },
    PairSpec { a: "BTC", b: "ZEC", mechanism: "cross_chain_adaptor_htlc", hops: 1, privacy_tier: "standard_l1", maker_refund_blocks: 144, taker_refund_blocks: 72, base_minutes: 90, description: "Cross-chain adaptor/HTLC swap between Bitcoin and Zcash" },
    PairSpec { a: "BTC", b: "ETH", mechanism: "cross_chain_adaptor_htlc", hops: 1, privacy_tier: "medium_l2", maker_refund_blocks: 72, taker_refund_blocks: 36, base_minutes: 60, description: "Cross-chain adaptor/HTLC swap between Bitcoin Taproot and Ethereum" },
];

fn find_pair(from: &str, to: &str) -> Option<&'static PairSpec> {
    PAIRS
        .iter()
        .find(|p| (p.a == from && p.b == to) || (p.a == to && p.b == from))
}

fn checklist_json(checks: &[(&str, bool, String)]) -> String {
    let items: Vec<String> = checks
        .iter()
        .map(|(id, passed, detail)| {
            format!(
                r#"{{"id":"{}","passed":{},"detail":"{}"}}"#,
                json_escape(id),
                passed,
                json_escape(detail)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn reasons_json(reasons: &[String]) -> String {
    let items: Vec<String> = reasons
        .iter()
        .map(|r| format!(r#""{}""#, json_escape(r)))
        .collect();
    format!("[{}]", items.join(","))
}

fn warnings_json(extra: &[&str]) -> String {
    let mut all: Vec<String> = vec![EXPERIMENTAL_NOTICE.to_string()];
    for e in extra {
        all.push((*e).to_string());
    }
    reasons_json(&all)
}

pub(crate) fn swap_supported_pairs_impl() -> Result<String, String> {
    let mut pair_jsons: Vec<String> = Vec::new();
    for p in PAIRS {
        let gas_floor = if p.b == "USDT_ARB" || p.a == "USDT_ARB" {
            r#","evm_gas_floor_gwei":0.001,"evm_chain":"arbitrum_one""#
        } else {
            ""
        };
        pair_jsons.push(format!(
            r#"{{"pair":"{}/{}","from_asset":"{}","to_asset":"{}","bidirectional":true,"mechanism":"{}","hops":{},"privacy_tier":"{}","maker_refund_blocks":{},"taker_refund_blocks":{},"protocol_fee_bps":0,"description":"{}"{}}}"#,
            p.a,
            p.b,
            p.a,
            p.b,
            p.mechanism,
            p.hops,
            p.privacy_tier,
            p.maker_refund_blocks,
            p.taker_refund_blocks,
            json_escape(p.description),
            gas_floor
        ));
    }
    Ok(format!(
        r#"{{"ok":true,"experimental":true,"experimental_notice":"{}","supported_assets":["BTC","MSC","XMR","USDT_ARB","LTC","ZEC","ETH"],"pairs":[{}],"warnings":{}}}"#,
        json_escape(EXPERIMENTAL_NOTICE),
        pair_jsons.join(","),
        warnings_json(&[])
    ))
}

pub(crate) fn swap_plan_impl(params_json: &str) -> Result<String, String> {
    let from_raw = json_str(params_json, "from_asset")
        .ok_or_else(|| "missing required 'from_asset'".to_string())?;
    let to_raw = json_str(params_json, "to_asset")
        .ok_or_else(|| "missing required 'to_asset'".to_string())?;
    let from = norm_asset(&from_raw);
    let to = norm_asset(&to_raw);
    if !is_known_asset(&from) {
        return Err(format!("unknown asset '{from}'"));
    }
    if !is_known_asset(&to) {
        return Err(format!("unknown asset '{to}'"));
    }
    if from == to {
        return Err(format!(
            "from_asset and to_asset must differ (both are '{from}')"
        ));
    }
    let amount = json_u64(params_json, "amount_atomic")
        .ok_or_else(|| "missing required 'amount_atomic' (u64 > 0)".to_string())?;
    if amount == 0 {
        return Err("amount_atomic must be > 0".to_string());
    }
    let preset_raw = json_str(params_json, "preset").unwrap_or_else(|| "balanced".to_string());
    let preset = preset_raw.trim().to_ascii_lowercase();
    if !matches!(
        preset.as_str(),
        "fastest" | "cheapest" | "most_private" | "balanced"
    ) {
        return Err(format!(
            "unknown preset '{preset_raw}' (expected fastest|cheapest|most_private|balanced)"
        ));
    }
    let fee_rate = json_u64(params_json, "l1_fee_rate_sat_vb").unwrap_or(10);
    if fee_rate > MAX_L1_FEE_RATE_SAT_VB {
        return Err(format!(
            "l1_fee_rate_sat_vb {fee_rate} exceeds maximum {MAX_L1_FEE_RATE_SAT_VB}"
        ));
    }
    let batch_raw = json_u64(params_json, "batch_participants").unwrap_or(32);
    let batch = u32::try_from(batch_raw)
        .unwrap_or(MAX_BATCH_PARTICIPANTS)
        .clamp(1, MAX_BATCH_PARTICIPANTS);
    let slippage = json_u64(params_json, "max_slippage_bps").unwrap_or(50);
    if slippage > 5000 {
        return Err(format!(
            "max_slippage_bps {slippage} exceeds maximum 5000 (50%)"
        ));
    }
    let pair = find_pair(&from, &to).ok_or_else(|| format!("unsupported swap pair {from}/{to}"))?;

    let solo = solo_l1_fee_sats(fee_rate);
    let amortized = amortized_batch_fee_sats(fee_rate, batch);
    let uses_batch = pair.mechanism == "shielded_pq_clearinghouse" || preset == "cheapest";
    let estimated_fee = if uses_batch { amortized } else { solo };
    let savings = solo.saturating_sub(estimated_fee);
    let safety_margin = pair
        .maker_refund_blocks
        .saturating_sub(pair.taker_refund_blocks);
    // Invariant mirrored from clearinghouse/safety_receipt: maker > taker + margin.
    debug_assert!(
        pair.maker_refund_blocks > pair.taker_refund_blocks + DEFAULT_SAFETY_MARGIN_BLOCKS
    );

    let estimated_minutes = match preset.as_str() {
        "fastest" => (pair.base_minutes * 2 / 3).max(5),
        "cheapest" => pair.base_minutes * 3 / 2,
        "most_private" => pair.base_minutes * 2,
        _ => pair.base_minutes,
    };

    // Route legs: one leg per hop, each leg names both assets/mechanism so UIs
    // need no pair-specific knowledge.
    let mut legs: Vec<String> = Vec::new();
    for hop in 1..=pair.hops {
        legs.push(format!(
            r#"{{"hop":{},"from_asset":"{}","to_asset":"{}","mechanism":"{}","privacy_tier":"{}"}}"#,
            hop, from, to, pair.mechanism, pair.privacy_tier
        ));
    }

    let checks: Vec<(&str, bool, String)> = vec![
        (
            "amount_positive",
            true,
            format!("amount_atomic={amount} > 0"),
        ),
        (
            "known_supported_pair",
            true,
            format!("{from}/{to} via {}", pair.mechanism),
        ),
        (
            "timelock_ordering",
            pair.maker_refund_blocks > pair.taker_refund_blocks + DEFAULT_SAFETY_MARGIN_BLOCKS,
            format!(
                "maker_refund_blocks={} > taker_refund_blocks={} + safety_margin={}",
                pair.maker_refund_blocks, pair.taker_refund_blocks, DEFAULT_SAFETY_MARGIN_BLOCKS
            ),
        ),
        (
            "slippage_within_limit",
            true,
            format!("max_slippage_bps={slippage} <= 5000"),
        ),
        (
            "zero_protocol_fee",
            true,
            "protocol_fee_bps=0 (Mastercoin charges no protocol fee)".to_string(),
        ),
        (
            "experimental_acknowledged",
            true,
            EXPERIMENTAL_NOTICE.to_string(),
        ),
    ];

    Ok(format!(
        r#"{{"ok":true,"experimental":true,"experimental_notice":"{}","from_asset":"{}","to_asset":"{}","amount_atomic":{},"preset":"{}","l1_fee_rate_sat_vb":{},"batch_participants":{},"max_slippage_bps":{},"mechanism":"{}","hops":{},"route_hops":[{}],"privacy_tier":"{}","protocol_fee_bps":0,"solo_l1_fee_sats":{},"amortized_batch_fee_sats":{},"estimated_network_fee_sats":{},"uses_batched_crowd":{},"savings_sats":{},"maker_refund_blocks":{},"taker_refund_blocks":{},"safety_margin_blocks":{},"estimated_minutes":{},"safety_checks":{},"warnings":{}}}"#,
        json_escape(EXPERIMENTAL_NOTICE),
        from,
        to,
        amount,
        json_escape(&preset),
        fee_rate.max(1),
        batch,
        slippage,
        pair.mechanism,
        pair.hops,
        legs.join(","),
        pair.privacy_tier,
        solo,
        amortized,
        estimated_fee,
        uses_batch,
        savings,
        pair.maker_refund_blocks,
        pair.taker_refund_blocks,
        safety_margin,
        estimated_minutes,
        checklist_json(&checks),
        warnings_json(&[
            "Verify counterparty terms with mastercoin_mobile_swap_safety_check before funding."
        ])
    ))
}

fn parse_adaptor_point(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_part.len() != 64 && hex_part.len() != 66 {
        return Err(format!(
            "adaptor_point_hex must be 64 or 66 hex chars (got {})",
            hex_part.len()
        ));
    }
    if !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("adaptor_point_hex is not valid hex".to_string());
    }
    let lower = hex_part.to_ascii_lowercase();
    if lower.bytes().all(|b| b == b'0') {
        return Err("adaptor_point_hex must not be all-zero".to_string());
    }
    if lower.len() == 66 && !(lower.starts_with("02") || lower.starts_with("03")) {
        return Err(
            "adaptor_point_hex compressed point (66 hex chars) must start with 02 or 03"
                .to_string(),
        );
    }
    // Decode to prove it is well-formed hex, not merely hex-looking.
    hex::decode(&lower).map_err(|_| "adaptor_point_hex is not valid hex".to_string())?;
    Ok(lower)
}

pub(crate) fn swap_safety_check_impl(params_json: &str) -> Result<String, String> {
    let mut reasons: Vec<String> = Vec::new();
    let mut checks: Vec<(&str, bool, String)> = Vec::new();

    let from = json_str(params_json, "from_asset")
        .map(|s| norm_asset(&s))
        .unwrap_or_default();
    let to = json_str(params_json, "to_asset")
        .map(|s| norm_asset(&s))
        .unwrap_or_default();
    let assets_ok = is_known_asset(&from) && is_known_asset(&to) && from != to;
    checks.push((
        "known_distinct_assets",
        assets_ok,
        format!("from_asset={from}, to_asset={to}"),
    ));
    if !assets_ok {
        reasons.push(format!(
            "unknown or identical assets (from_asset='{from}', to_asset='{to}')"
        ));
    } else if find_pair(&from, &to).is_none() {
        checks.push((
            "supported_pair",
            false,
            format!("unsupported swap pair {from}/{to}"),
        ));
        reasons.push(format!("unsupported swap pair {from}/{to}"));
    } else {
        checks.push((
            "supported_pair",
            true,
            format!("{from}/{to} is a supported pair"),
        ));
    }

    let amount = json_u64(params_json, "amount_atomic").unwrap_or(0);
    let amount_ok = amount > 0;
    checks.push((
        "amount_positive",
        amount_ok,
        format!("amount_atomic={amount}"),
    ));
    if !amount_ok {
        reasons.push("amount_atomic must be > 0".to_string());
    }

    let maker = json_u64(params_json, "maker_refund_blocks");
    let taker = json_u64(params_json, "taker_refund_blocks");
    let min_delta = json_u64(params_json, "min_delta_blocks").unwrap_or(DEFAULT_MIN_DELTA_BLOCKS);
    let (maker_v, taker_v) = (maker.unwrap_or(0), taker.unwrap_or(0));
    if maker.is_none() {
        reasons.push("missing required 'maker_refund_blocks'".to_string());
    }
    if taker.is_none() {
        reasons.push("missing required 'taker_refund_blocks'".to_string());
    }
    let ordering_ok = maker.is_some() && taker.is_some() && taker_v < maker_v;
    checks.push((
        "timelock_ordering",
        ordering_ok,
        format!("maker_refund_blocks={maker_v} must exceed taker_refund_blocks={taker_v}"),
    ));
    if maker.is_some() && taker.is_some() && taker_v >= maker_v {
        reasons.push(format!(
            "timelock inversion: taker_refund_blocks ({taker_v}) >= maker_refund_blocks ({maker_v}); maker must refund strictly later"
        ));
    }
    let delta = maker_v.saturating_sub(taker_v);
    let delta_ok = ordering_ok && delta >= min_delta;
    checks.push((
        "timelock_delta",
        delta_ok,
        format!("delta_blocks={delta}, min_delta_blocks={min_delta}"),
    ));
    if ordering_ok && delta < min_delta {
        reasons.push(format!(
            "timelock delta {delta} blocks < min_delta_blocks {min_delta}"
        ));
    }

    let adaptor_raw = json_str(params_json, "adaptor_point_hex").unwrap_or_default();
    let adaptor = parse_adaptor_point(&adaptor_raw);
    let (adaptor_ok, adaptor_norm) = match &adaptor {
        Ok(v) => (true, v.clone()),
        Err(e) => {
            reasons.push(e.clone());
            (false, String::new())
        }
    };
    checks.push((
        "adaptor_point_valid",
        adaptor_ok,
        if adaptor_ok {
            format!(
                "adaptor_point_hex is {} hex chars and non-zero",
                adaptor_norm.len()
            )
        } else {
            "adaptor_point_hex missing or invalid".to_string()
        },
    ));

    let safe = reasons.is_empty() && checks.iter().all(|(_, p, _)| *p);
    let receipt = if safe {
        let canonical = format!(
            "mastercoin-swap-safety-v1|{from}|{to}|{amount}|{maker_v}|{taker_v}|{min_delta}|{adaptor_norm}"
        );
        format!(r#""{}""#, hex::encode(&sha256(canonical.as_bytes())))
    } else {
        "null".to_string()
    };

    Ok(format!(
        r#"{{"ok":{},"safe":{},"experimental":true,"experimental_notice":"{}","from_asset":"{}","to_asset":"{}","amount_atomic":{},"maker_refund_blocks":{},"taker_refund_blocks":{},"min_delta_blocks":{},"delta_blocks":{},"safety_receipt_id":{},"checklist":{},"reasons":{},"warnings":{}}}"#,
        safe,
        safe,
        json_escape(EXPERIMENTAL_NOTICE),
        json_escape(&from),
        json_escape(&to),
        amount,
        maker_v,
        taker_v,
        min_delta,
        delta,
        receipt,
        checklist_json(&checks),
        reasons_json(&reasons),
        warnings_json(&[])
    ))
}

fn extract_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(
            "url must be non-empty and contain no whitespace/control characters".to_string(),
        );
    }
    let after_scheme = match trimmed.split_once("://") {
        Some((_, rest)) => rest,
        None => trimmed,
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() {
        return Err("url has no host".to_string());
    }
    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else if hostport.matches(':').count() == 1 {
        hostport
            .rsplit_once(':')
            .map(|(h, _)| h.to_string())
            .unwrap_or_else(|| hostport.to_string())
    } else {
        hostport.to_string()
    };
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return Err("url has no host".to_string());
    }
    Ok(clean)
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1" || host == "::1"
}

fn is_onion_host(host: &str) -> bool {
    host.ends_with(".onion")
}

pub(crate) fn swap_maker_url_check_impl(params_json: &str) -> Result<String, String> {
    let maker_url = json_str(params_json, "maker_url").unwrap_or_default();
    let socks5 = json_str(params_json, "socks5_proxy")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let allow_clearnet = json_bool(params_json, "allow_clearnet").unwrap_or(false);

    let mut reasons: Vec<String> = Vec::new();
    let mut extra_warnings: Vec<&str> = Vec::new();

    let host = match extract_host(&maker_url) {
        Ok(h) => h,
        Err(e) => {
            reasons.push(format!("invalid maker_url: {e}"));
            String::new()
        }
    };
    let is_onion = is_onion_host(&host);
    let is_loopback = is_loopback_host(&host);

    // Validate any supplied proxy: it must itself be loopback, otherwise it
    // becomes a privacy/SSRF liability rather than a Tor gateway.
    let mut socks5_ok = false;
    if let Some(ref proxy) = socks5 {
        match extract_host(proxy) {
            Ok(ph) if is_loopback_host(&ph) => socks5_ok = true,
            Ok(ph) => reasons.push(format!(
                "socks5_proxy host '{ph}' is not loopback; refusing non-loopback proxy"
            )),
            Err(e) => reasons.push(format!("invalid socks5_proxy: {e}")),
        }
    }

    let mut allowed = reasons.is_empty();
    if is_onion {
        if socks5.is_none() {
            allowed = false;
            reasons.push(
                ".onion maker requires a socks5_proxy (Tor) — refusing clearnet/DNS access to .onion (fail-closed)"
                    .to_string(),
            );
        } else if !socks5_ok {
            allowed = false;
        } else {
            extra_warnings.push("Maker is a Tor .onion service; all traffic must stay inside Tor via the loopback SOCKS5 proxy.");
        }
    } else if is_loopback {
        extra_warnings.push("Maker is loopback/local; ensure the local maker process is trusted and bound only to loopback.");
    } else if !host.is_empty() {
        if allow_clearnet {
            extra_warnings.push("Clearnet maker explicitly allowed via allow_clearnet=true; this exposes your IP address and swap intent to the maker and network observers.");
        } else {
            allowed = false;
            reasons.push(
                "clearnet maker blocked: set allow_clearnet=true only if you accept IP/privacy exposure, or use a loopback or .onion maker"
                    .to_string(),
            );
        }
    } else {
        allowed = false;
    }

    let requires_tor = is_onion;
    let uses_tor = is_onion && socks5_ok;
    Ok(format!(
        r#"{{"ok":{},"allowed":{},"safe":{},"experimental":true,"experimental_notice":"{}","maker_url":"{}","host":"{}","is_onion":{},"is_loopback":{},"is_clearnet":{},"requires_tor":{},"uses_tor":{},"has_socks5_proxy":{},"allow_clearnet":{},"reasons":{},"warnings":{}}}"#,
        allowed,
        allowed,
        allowed,
        json_escape(EXPERIMENTAL_NOTICE),
        json_escape(maker_url.trim()),
        json_escape(&host),
        is_onion,
        is_loopback,
        !is_onion && !is_loopback && !host.is_empty(),
        requires_tor,
        uses_tor,
        socks5.is_some(),
        allow_clearnet,
        reasons_json(&reasons),
        warnings_json(&extra_warnings.iter().copied().collect::<Vec<_>>())
    ))
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, CString};
    use std::os::raw::c_char;

    fn take(ptr: *mut c_char) -> String {
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        crate::mastercoin_mobile_free_string(ptr);
        s
    }

    fn call_plan(json: &str) -> String {
        let c = CString::new(json).unwrap();
        take(crate::mastercoin_mobile_swap_plan(c.as_ptr()))
    }
    fn call_safety(json: &str) -> String {
        let c = CString::new(json).unwrap();
        take(crate::mastercoin_mobile_swap_safety_check(c.as_ptr()))
    }
    fn call_url(json: &str) -> String {
        let c = CString::new(json).unwrap();
        take(crate::mastercoin_mobile_swap_maker_url_check(c.as_ptr()))
    }

    const PT64: &str = "1111111111111111111111111111111111111111111111111111111111111112";

    #[test]
    fn supported_pairs_c_abi_roundtrip_and_coverage() {
        let out = take(crate::mastercoin_mobile_swap_supported_pairs());
        assert!(out.contains(r#""ok":true"#), "{out}");
        assert!(out.contains(r#""experimental":true"#));
        assert!(out.contains("experimental and unaudited"));
        assert!(out.contains("Signet/Stagenet"));
        for needle in [
            "taproot_ed25519_adaptor",
            "btc_evm_same_curve_adaptor",
            "shielded_pq_clearinghouse",
            "private_link_adaptor",
            "\"BTC/XMR\"",
            "\"BTC/USDT_ARB\"",
            "\"BTC/MSC\"",
            "\"MSC/XMR\"",
            "\"BTC/LTC\"",
            "\"BTC/ZEC\"",
            "\"BTC/ETH\"",
            "0.001",
        ] {
            assert!(out.contains(needle), "missing {needle}: {out}");
        }
        // Null-free roundtrip via empty pairs fn again must not crash.
        crate::mastercoin_mobile_free_string(std::ptr::null_mut());
    }

    #[test]
    fn plan_valid_pairs_fees_timelocks_and_warnings() {
        // Defaults: fee_rate=10 => solo=max(154,200*10)=2000, amortized=ceil(2000/32)=63.
        let out = call_plan(
            r#"{"from_asset":"BTC","to_asset":"XMR","amount_atomic":100000,"preset":"balanced"}"#,
        );
        assert!(out.contains(r#""ok":true"#), "{out}");
        assert!(out.contains(r#""solo_l1_fee_sats":2000"#), "{out}");
        assert!(out.contains(r#""amortized_batch_fee_sats":63"#), "{out}");
        assert!(out.contains(r#""hops":2"#));
        assert!(out.contains("taproot_ed25519_adaptor"));
        assert!(out.contains(r#""privacy_tier":"high_monero"#));
        assert!(
            out.contains("experimental and unaudited"),
            "warnings always: {out}"
        );
        // maker > taker + safety margin (default 12)
        let maker = crate::json_u64(&out, "maker_refund_blocks").unwrap();
        let taker = crate::json_u64(&out, "taker_refund_blocks").unwrap();
        assert!(maker > taker + 12, "{maker} vs {taker}");

        let arb = call_plan(
            r#"{"from_asset":"BTC","to_asset":"USDT_ARB","amount_atomic":50000,"preset":"fastest"}"#,
        );
        assert!(arb.contains("btc_evm_same_curve_adaptor"), "{arb}");
        assert!(arb.contains(r#""hops":1"#));
        assert!(arb.contains(r#""privacy_tier":"medium_l2"#));

        let msc = call_plan(
            r#"{"from_asset":"MSC","to_asset":"BTC","amount_atomic":1000,"preset":"cheapest"}"#,
        );
        assert!(msc.contains("shielded_pq_clearinghouse"), "{msc}");
        assert!(msc.contains(r#""uses_batched_crowd":true"#));
        assert!(msc.contains(r#""estimated_network_fee_sats":63"#), "{msc}");
        assert!(msc.contains(r#""privacy_tier":"high_pq"#));

        let mx = call_plan(
            r#"{"from_asset":"MSC","to_asset":"XMR","amount_atomic":1000,"preset":"most_private"}"#,
        );
        assert!(
            mx.contains("private_link_adaptor") && mx.contains(r#""hops":2"#),
            "{mx}"
        );
        for a in ["LTC", "ZEC", "ETH"] {
            let o = call_plan(&format!(
                r#"{{"from_asset":"BTC","to_asset":"{a}","amount_atomic":1000}}"#
            ));
            assert!(o.contains(r#""ok":true"#), "{a}: {o}");
        }
    }

    #[test]
    fn plan_rejects_invalid_inputs() {
        for (json, needle) in [
            (
                r#"{"from_asset":"BTC","to_asset":"BTC","amount_atomic":1}"#,
                "must differ",
            ),
            (
                r#"{"from_asset":"BTC","to_asset":"XMR","amount_atomic":0}"#,
                "amount_atomic must be > 0",
            ),
            (
                r#"{"from_asset":"DOGE","to_asset":"XMR","amount_atomic":1}"#,
                "unknown asset",
            ),
            (
                r#"{"from_asset":"BTC","to_asset":"XMR","amount_atomic":1,"max_slippage_bps":5001}"#,
                "max_slippage_bps",
            ),
            (
                r#"{"from_asset":"XMR","to_asset":"LTC","amount_atomic":1}"#,
                "unsupported swap pair",
            ),
            (
                r#"{"from_asset":"BTC","to_asset":"XMR","amount_atomic":1,"preset":"yolo"}"#,
                "unknown preset",
            ),
        ] {
            let out = call_plan(json);
            assert!(out.contains(r#""ok":false"#), "{json} -> {out}");
            assert!(out.contains(needle), "{json} -> {out}");
        }
        // Null pointer must fail closed, not crash.
        let out = take(crate::mastercoin_mobile_swap_plan(std::ptr::null()));
        assert!(out.contains(r#""ok":false"#));
    }

    #[test]
    fn safety_check_valid_receipt_is_deterministic() {
        let json = format!(
            r#"{{"from_asset":"BTC","to_asset":"XMR","amount_atomic":1000,"maker_refund_blocks":144,"taker_refund_blocks":72,"adaptor_point_hex":"{PT64}"}}"#
        );
        let a = call_safety(&json);
        let b = call_safety(&json);
        assert!(a.contains(r#""safe":true"#), "{a}");
        assert!(a.contains(r#""safety_receipt_id":""#), "{a}");
        let ra = crate::json_str(&a, "safety_receipt_id").unwrap();
        let rb = crate::json_str(&b, "safety_receipt_id").unwrap();
        assert_eq!(ra, rb);
        assert_eq!(ra.len(), 64);
        assert!(ra.bytes().all(|c| c.is_ascii_hexdigit()));
        // 66-char compressed point also valid.
        let json66 = format!(
            r#"{{"from_asset":"BTC","to_asset":"USDT_ARB","amount_atomic":1,"maker_refund_blocks":72,"taker_refund_blocks":36,"adaptor_point_hex":"02{}"}}"#,
            "11".repeat(32)
        );
        assert!(call_safety(&json66).contains(r#""safe":true"#));
    }

    #[test]
    fn safety_check_rejects_timelock_inversion_delta_and_bad_adaptor() {
        let inv = call_safety(&format!(
            r#"{{"from_asset":"BTC","to_asset":"XMR","amount_atomic":1,"maker_refund_blocks":72,"taker_refund_blocks":144,"adaptor_point_hex":"{PT64}"}}"#
        ));
        assert!(
            inv.contains(r#""safe":false"#) && inv.contains("timelock inversion"),
            "{inv}"
        );
        assert!(inv.contains(r#""safety_receipt_id":null"#));

        let delta = call_safety(&format!(
            r#"{{"from_asset":"BTC","to_asset":"XMR","amount_atomic":1,"maker_refund_blocks":80,"taker_refund_blocks":72,"min_delta_blocks":12,"adaptor_point_hex":"{PT64}"}}"#
        ));
        assert!(
            delta.contains(r#""safe":false"#) && delta.contains("min_delta_blocks"),
            "{delta}"
        );

        let zero = call_safety(
            r#"{"from_asset":"BTC","to_asset":"XMR","amount_atomic":1,"maker_refund_blocks":144,"taker_refund_blocks":72,"adaptor_point_hex":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        );
        assert!(
            zero.contains(r#""safe":false"#) && zero.contains("all-zero"),
            "{zero}"
        );

        let badhex = call_safety(
            r#"{"from_asset":"BTC","to_asset":"XMR","amount_atomic":1,"maker_refund_blocks":144,"taker_refund_blocks":72,"adaptor_point_hex":"zzzz"}"#,
        );
        assert!(badhex.contains(r#""safe":false"#), "{badhex}");

        let zero_amt = call_safety(&format!(
            r#"{{"from_asset":"BTC","to_asset":"XMR","amount_atomic":0,"maker_refund_blocks":144,"taker_refund_blocks":72,"adaptor_point_hex":"{PT64}"}}"#
        ));
        assert!(
            zero_amt.contains(r#""safe":false"#) && zero_amt.contains("amount_atomic"),
            "{zero_amt}"
        );
    }

    #[test]
    fn maker_url_check_onion_loopback_and_clearnet_rules() {
        let onion_no_tor = call_url(
            r#"{"maker_url":"http://abcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcd1234.onion:8080"}"#,
        );
        assert!(
            onion_no_tor.contains(r#""allowed":false"#),
            "{onion_no_tor}"
        );
        assert!(onion_no_tor.contains("socks5_proxy"), "{onion_no_tor}");

        let onion_tor = call_url(
            r#"{"maker_url":"http://abcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcd1234.onion:8080","socks5_proxy":"127.0.0.1:9050"}"#,
        );
        assert!(onion_tor.contains(r#""allowed":true"#), "{onion_tor}");
        assert!(onion_tor.contains(r#""uses_tor":true"#));

        for local in [
            r#"{"maker_url":"http://127.0.0.1:8080"}"#,
            r#"{"maker_url":"http://localhost:8080"}"#,
            r#"{"maker_url":"http://[::1]:8080"}"#,
        ] {
            let out = call_url(local);
            assert!(out.contains(r#""allowed":true"#), "{local} -> {out}");
            assert!(out.contains(r#""is_loopback":true"#), "{out}");
        }

        let clearnet_blocked = call_url(r#"{"maker_url":"https://maker.example.com:8080"}"#);
        assert!(
            clearnet_blocked.contains(r#""allowed":false"#),
            "{clearnet_blocked}"
        );
        assert!(clearnet_blocked.contains("clearnet"), "{clearnet_blocked}");
        let clearnet_allowed =
            call_url(r#"{"maker_url":"https://maker.example.com:8080","allow_clearnet":true}"#);
        assert!(
            clearnet_allowed.contains(r#""allowed":true"#),
            "{clearnet_allowed}"
        );
        assert!(
            clearnet_allowed.contains("exposes your IP"),
            "{clearnet_allowed}"
        );
        // Every response carries the experimental warning.
        assert!(clearnet_allowed.contains("experimental and unaudited"));
        let null_out = take(crate::mastercoin_mobile_swap_maker_url_check(
            std::ptr::null(),
        ));
        assert!(null_out.contains(r#""ok":false"#));
    }
}
