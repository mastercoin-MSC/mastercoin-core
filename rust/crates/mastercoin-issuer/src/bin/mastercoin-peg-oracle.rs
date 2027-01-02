//! CLI for `mastercoin-peg-oracle` — pure-`std` Phase B Oracle Heartbeat & Vault-Solvency Attester
//! (`doc/mastercoin/PEG-DESIGN.md` §§5, 7, 8 & `doc/mastercoin/BITVM-WATCHER-DESIGN.md`, issues #38, #59).

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::process::ExitCode;

use mastercoin_issuer::peg_math::{
    check_backed_supply_tripwire, check_phase_b_graduated_issuance, compute_peg_regime,
    coverage_bps, graduated_floor_bps, phase_b_par_saturating, pro_rata_payout,
    PEG_DEFAULT_COVERAGE_BUFFER_BPS, PEG_DEFAULT_STALENESS_BLOCKS,
};
use mastercoin_issuer::peg_oracle::{
    aggregate_spot_quotes, build_oracle_heartbeat_tx, parse_bridge_profile_json, parse_quotes_json,
    BondBackingSource, BridgeBackingModeSpec, BridgeBackingProfile, BridgeShortfallPolicy,
    OracleHeartbeatRequest, QuoteAggregationPolicy, QuoteSample, MAX_ORACLE_JSON_BYTES,
};
use mastercoin_issuer::rpc_client::jsonrpc_has_error;
use mastercoin_issuer::{IssuerFunding, ProxyRpcClient};
use mastercoin_tx::{QuantumHygienePolicy, SecretKey, SpendingKind, UtxoInput};
use mastercoin_wire::{hex, Address, Network, OutPoint};

/// Pure-`std` `Drop` guard that overwrites secret CLI strings (WIF keys and API tokens)
/// on both normal exit and early-return `?` error paths.
struct ScrubString(String);

impl ScrubString {
    fn new(s: String) -> Self {
        Self(s)
    }

    fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Drop for ScrubString {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            let zeros = "0".repeat(self.0.len());
            self.0.replace_range(.., &zeros);
            std::hint::black_box(self.0.as_str());
            self.0.clear();
        }
    }
}

fn format_unknown_arg(arg: &str) -> String {
    if !arg.starts_with('-') {
        return "unexpected positional argument (value redacted)".to_string();
    }
    match arg.find('=') {
        Some(eq) => format!("unknown flag {:?} (value after '=' redacted)", &arg[..eq]),
        None => format!("unknown flag {:?}", arg),
    }
}

fn usage() {
    eprintln!(
        "mastercoin-peg-oracle — pure-std Phase B oracle heartbeat & vault-solvency attester

Usage:
  mastercoin-peg-oracle verify-quotes \\
      [--quote <venue:price_1e8:ts> ...] [--quotes-json <path>] \\
      --now <unix> [--min-sources <n>] [--max-age-secs <s>] [--max-spread-bps <bps>]

  mastercoin-peg-oracle attest-once \\
      --property <id> \\
      [--quote <venue:price_1e8:ts> ...] [--quotes-json <path>] \\
      --now <unix> [--min-sources <n>] [--max-age-secs <s>] [--max-spread-bps <bps>] \\
      --bond-kind <native|bridge> \\
      [--bond-property <id> --bridge-profile-json <path> --watcher-pubkey <64hex> [--peg-issuer-pubkey <64hex>] [--on-bridge-shortfall <halt-zero|refuse>]] \\
      [--authorized-oracle <addr> ...] \\
      --utxo <txid:vout:sats:kind[:wif|@wif_file]> [--fee-utxo <txid:vout:sats:kind[:wif|@wif_file]> ...] \\
      --change <address> [--rate <sat/vB>] [--allow-relaxed-hygiene] \\
      [--proxy <host:port> (--api-key <key> | --api-key-file <path>) --broadcast]

  mastercoin-peg-oracle evaluate-regime \\
      --bond-total <willets> --price <1e8> --supply <willets> \\
      [--bond-divisible <true|false>] [--peg-divisible <true|false>] \\
      [--coverage-bps <bps>] [--current-block <h> --last-attest-block <h> [--pending-block <h>] [--staleness-blocks <n>]] \\
      [--delta-supply <willets>] [--redeem-amount <willets>] \\
      [--bridge-bond --total-bond-supply <willets> --backed-supply <willets>]

  mastercoin-peg-oracle sign-bridge-profile \\
      --network <regtest|testnet> --property-id <id> --mode <bitvm2|federation> \\
      --vault-sats <sats> --supply-sats <sats> [--pending-pegouts-sats <sats>] \\
      [--stale-blocks <n>] [--max-stale-blocks <n>] [--freezing-enabled <true|false>] \\
      --issuer-pubkey <64hex> [--peg-issuer-pubkey <64hex>] (--watcher-wif <wif|@path> | --watcher-wif-file <path>) \\
      [--instance-id <64hex> --signers <n> --watchers <n> --tranche-sats <sats> --window-secs <s>] \\
      [--m <u16> --n <u16> --vault-addr <addr> --script-hash <64hex>] [--out <path>]

  mastercoin-peg-oracle derive-regtest-actor --index <1..250>
"
    );
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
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

fn format_str_array(items: &[String]) -> String {
    let joined: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect();
    format!("[{}]", joined.join(","))
}

fn parse_quote_spec(spec: &str) -> Result<QuoteSample, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 3 {
        return Err(format!(
            "invalid --quote {:?} (expected <venue:price_1e8:timestamp_unix>)",
            spec
        ));
    }
    let price_1e8 = parts[1]
        .parse::<u64>()
        .map_err(|_| format!("invalid price_1e8 in --quote {:?}", spec))?;
    let timestamp_unix = parts[2]
        .parse::<u64>()
        .map_err(|_| format!("invalid timestamp_unix in --quote {:?}", spec))?;
    Ok(QuoteSample {
        venue: parts[0].to_string(),
        price_1e8,
        timestamp_unix,
    })
}

fn read_bounded_file(path: &str) -> Result<String, String> {
    let file = fs::File::open(path).map_err(|e| format!("failed to open {:?}: {}", path, e))?;
    let mut buf = Vec::new();
    file.take((MAX_ORACLE_JSON_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {:?}: {}", path, e))?;
    if buf.len() > MAX_ORACLE_JSON_BYTES {
        return Err(format!("file {:?} exceeds 256 KiB cap", path));
    }
    String::from_utf8(buf).map_err(|_| format!("file {:?} is not valid UTF-8", path))
}

const MAX_SECRET_FILE_BYTES: usize = 512;

fn read_secret_file(path: &str, label: &str) -> Result<ScrubString, String> {
    if path.is_empty() {
        return Err(format!("{} file path must not be empty", label));
    }
    let file =
        fs::File::open(path).map_err(|e| format!("failed to open {} file: {}", label, e))?;
    let mut buf = Vec::new();
    file.take((MAX_SECRET_FILE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {} file: {}", label, e))?;
    if buf.len() > MAX_SECRET_FILE_BYTES {
        buf.fill(0);
        std::hint::black_box(buf.as_slice());
        return Err(format!("{} file exceeds {}-byte cap", label, MAX_SECRET_FILE_BYTES));
    }
    let raw = match String::from_utf8(buf) {
        Ok(s) => ScrubString::new(s),
        Err(e) => {
            let mut bad = e.into_bytes();
            bad.fill(0);
            std::hint::black_box(bad.as_slice());
            return Err(format!("{} file is not valid UTF-8", label));
        }
    };
    let trimmed = raw.as_str().trim().to_string();
    if trimmed.is_empty() {
        return Err(format!("{} file is empty", label));
    }
    Ok(ScrubString::new(trimmed))
}

fn secret_key_from_wif_or_at_file(spec: &str, err_msg: &'static str) -> Result<SecretKey, String> {
    if let Some(path) = spec.strip_prefix('@') {
        let wif = read_secret_file(path, "WIF")?;
        SecretKey::from_wif(wif.as_str()).map_err(|_| err_msg.to_string())
    } else {
        SecretKey::from_wif(spec).map_err(|_| err_msg.to_string())
    }
}

fn parse_utxo(spec: &str) -> Result<UtxoInput, String> {
    let parts: Vec<&str> = spec.splitn(5, ':').collect();
    if parts.len() != 4 && parts.len() != 5 {
        return Err(format!(
            "invalid --utxo format (expected <txid:vout:sats:kind[:wif|@wif_file]>, got {} fields)",
            parts.len()
        ));
    }
    if parts.len() == 5 && !parts[4].starts_with('@') && parts[4].contains(':') {
        return Err(
            "invalid --utxo format (expected <txid:vout:sats:kind[:wif|@wif_file]>)".into(),
        );
    }
    let outpoint = OutPoint::from_display_hex(
        parts[0],
        parts[1].parse::<u32>().map_err(|_| "invalid vout in --utxo")?,
    )
    .map_err(|e| e.to_string())?;
    let value_sats = parts[2].parse::<u64>().map_err(|_| "invalid sats in --utxo")?;
    let kind = SpendingKind::from_str_name(parts[3])?;
    let secret_key = if parts.len() == 5 && !parts[4].is_empty() {
        Some(secret_key_from_wif_or_at_file(
            parts[4],
            "invalid WIF secret key in --utxo",
        )?)
    } else {
        None
    };
    Ok(UtxoInput {
        outpoint,
        value_sats,
        kind,
        secret_key,
    })
}

fn parse_hex32(flag: &str, raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!("{} must be 64 hex chars", flag));
    }
    let bytes = hex::decode(raw).map_err(|_| format!("{} invalid hex", flag))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn cmd_verify_quotes(args: &[String]) -> Result<(), String> {
    let mut quotes: Vec<QuoteSample> = Vec::new();
    let mut quotes_json: Option<String> = None;
    let mut now_unix: Option<u64> = None;
    let mut policy = QuoteAggregationPolicy::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--quote" => {
                i += 1;
                quotes.push(parse_quote_spec(args.get(i).ok_or("missing --quote")?)?);
            }
            "--quotes-json" => {
                i += 1;
                quotes_json = Some(args.get(i).ok_or("missing --quotes-json")?.clone());
            }
            "--now" => {
                i += 1;
                now_unix = Some(
                    args.get(i)
                        .ok_or("missing --now")?
                        .parse()
                        .map_err(|_| "invalid --now")?,
                );
            }
            "--min-sources" => {
                i += 1;
                policy.min_sources = args
                    .get(i)
                    .ok_or("missing --min-sources")?
                    .parse()
                    .map_err(|_| "invalid --min-sources")?;
            }
            "--max-age-secs" => {
                i += 1;
                policy.max_quote_age_secs = args
                    .get(i)
                    .ok_or("missing --max-age-secs")?
                    .parse()
                    .map_err(|_| "invalid --max-age-secs")?;
            }
            "--max-spread-bps" => {
                i += 1;
                policy.max_quorum_spread_bps = args
                    .get(i)
                    .ok_or("missing --max-spread-bps")?
                    .parse()
                    .map_err(|_| "invalid --max-spread-bps")?;
            }
            other => return Err(format_unknown_arg(other)),
        }
        i += 1;
    }

    if let Some(path) = quotes_json {
        let raw = read_bounded_file(&path)?;
        quotes.extend(parse_quotes_json(&raw)?);
    }
    let now = now_unix.ok_or("--now <unix> is required")?;
    let agg = aggregate_spot_quotes(&quotes, &policy, now)?;
    println!(
        "{{\"ok\":true,\"price_1e8\":{},\"source_count\":{},\"quorum_spread_bps\":{},\"full_spread_bps\":{},\"outlier_venues\":{}}}",
        agg.price_1e8,
        agg.source_count,
        agg.quorum_spread_bps,
        agg.full_spread_bps,
        format_str_array(&agg.outlier_venues)
    );
    Ok(())
}

fn cmd_attest_once(args: &[String]) -> Result<(), String> {
    let mut property_id: Option<u32> = None;
    let mut quotes: Vec<QuoteSample> = Vec::new();
    let mut quotes_json: Option<String> = None;
    let mut now_unix: Option<u64> = None;
    let mut policy = QuoteAggregationPolicy::default();

    let mut bond_kind: Option<String> = None;
    let mut bond_property: Option<u32> = None;
    let mut bridge_profile_path: Option<String> = None;
    let mut watcher_pubkey: Option<[u8; 32]> = None;
    let mut peg_issuer_pubkey: Option<[u8; 32]> = None;
    let mut shortfall_policy = BridgeShortfallPolicy::HaltBackedSupplyZero;

    let mut authorized_oracles: Vec<String> = Vec::new();
    let mut utxos: Vec<UtxoInput> = Vec::new();
    let mut fee_utxos: Vec<UtxoInput> = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut rate_sat_vb: u64 = 10;
    let mut allow_relaxed_hygiene = false;

    let mut proxy: Option<SocketAddr> = None;
    let mut api_key: Option<ScrubString> = None;
    let mut api_key_file: Option<String> = None;
    let mut broadcast = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--property" => {
                i += 1;
                property_id = Some(
                    args.get(i)
                        .ok_or("missing --property")?
                        .parse()
                        .map_err(|_| "invalid --property")?,
                );
            }
            "--quote" => {
                i += 1;
                quotes.push(parse_quote_spec(args.get(i).ok_or("missing --quote")?)?);
            }
            "--quotes-json" => {
                i += 1;
                quotes_json = Some(args.get(i).ok_or("missing --quotes-json")?.clone());
            }
            "--now" => {
                i += 1;
                now_unix = Some(
                    args.get(i)
                        .ok_or("missing --now")?
                        .parse()
                        .map_err(|_| "invalid --now")?,
                );
            }
            "--min-sources" => {
                i += 1;
                policy.min_sources = args
                    .get(i)
                    .ok_or("missing --min-sources")?
                    .parse()
                    .map_err(|_| "invalid --min-sources")?;
            }
            "--max-age-secs" => {
                i += 1;
                policy.max_quote_age_secs = args
                    .get(i)
                    .ok_or("missing --max-age-secs")?
                    .parse()
                    .map_err(|_| "invalid --max-age-secs")?;
            }
            "--max-spread-bps" => {
                i += 1;
                policy.max_quorum_spread_bps = args
                    .get(i)
                    .ok_or("missing --max-spread-bps")?
                    .parse()
                    .map_err(|_| "invalid --max-spread-bps")?;
            }
            "--bond-kind" => {
                i += 1;
                bond_kind = Some(args.get(i).ok_or("missing --bond-kind")?.clone());
            }
            "--bond-property" => {
                i += 1;
                bond_property = Some(
                    args.get(i)
                        .ok_or("missing --bond-property")?
                        .parse()
                        .map_err(|_| "invalid --bond-property")?,
                );
            }
            "--bridge-profile-json" => {
                i += 1;
                bridge_profile_path =
                    Some(args.get(i).ok_or("missing --bridge-profile-json")?.clone());
            }
            "--watcher-pubkey" => {
                i += 1;
                watcher_pubkey = Some(parse_hex32(
                    "--watcher-pubkey",
                    args.get(i).ok_or("missing --watcher-pubkey")?,
                )?);
            }
            "--peg-issuer-pubkey" => {
                i += 1;
                peg_issuer_pubkey = Some(parse_hex32(
                    "--peg-issuer-pubkey",
                    args.get(i).ok_or("missing --peg-issuer-pubkey")?,
                )?);
            }
            "--on-bridge-shortfall" => {
                i += 1;
                shortfall_policy = match args.get(i).ok_or("missing --on-bridge-shortfall")?.as_str()
                {
                    "halt-zero" => BridgeShortfallPolicy::HaltBackedSupplyZero,
                    "refuse" => BridgeShortfallPolicy::Refuse,
                    other => {
                        return Err(format!(
                            "unknown --on-bridge-shortfall {:?} (expected halt-zero|refuse)",
                            other
                        ))
                    }
                };
            }
            "--authorized-oracle" => {
                i += 1;
                authorized_oracles.push(args.get(i).ok_or("missing --authorized-oracle")?.clone());
            }
            "--utxo" => {
                i += 1;
                utxos.push(parse_utxo(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_utxos.push(parse_utxo(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --change")?;
                change_addr =
                    Some(Address::parse(raw).map_err(|e| format!("invalid --change: {}", e))?);
            }
            "--rate" => {
                i += 1;
                rate_sat_vb = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            "--allow-relaxed-hygiene" => allow_relaxed_hygiene = true,
            "--proxy" => {
                i += 1;
                proxy = Some(
                    args.get(i)
                        .ok_or("missing --proxy")?
                        .parse()
                        .map_err(|_| "invalid --proxy SocketAddr")?,
                );
            }
            "--api-key" => {
                i += 1;
                api_key = Some(ScrubString::new(
                    args.get(i).ok_or("missing --api-key")?.clone(),
                ));
            }
            "--api-key-file" => {
                i += 1;
                api_key_file = Some(args.get(i).ok_or("missing --api-key-file")?.clone());
            }
            "--broadcast" => broadcast = true,
            other => return Err(format_unknown_arg(other)),
        }
        i += 1;
    }

    if api_key.is_some() && api_key_file.is_some() {
        return Err("specify only one of --api-key or --api-key-file".into());
    }
    if let Some(path) = api_key_file {
        api_key = Some(read_secret_file(&path, "API key")?);
    }

    if let Some(path) = quotes_json {
        let raw = read_bounded_file(&path)?;
        quotes.extend(parse_quotes_json(&raw)?);
    }

    let backing_source = match bond_kind
        .as_deref()
        .ok_or("--bond-kind <native|bridge> is required")?
    {
        "native" => {
            if bridge_profile_path.is_some()
                || bond_property.is_some()
                || watcher_pubkey.is_some()
                || peg_issuer_pubkey.is_some()
            {
                return Err(
                    "--bond-kind native must not pass --bridge-profile-json, --bond-property, --watcher-pubkey, or --peg-issuer-pubkey"
                        .into(),
                );
            }
            BondBackingSource::NativeL1
        }
        "bridge" => {
            let bp =
                bond_property.ok_or("--bond-property <id> is required for --bond-kind bridge")?;
            let path = bridge_profile_path
                .ok_or("--bridge-profile-json <path> is required for --bond-kind bridge")?;
            let wpk = watcher_pubkey
                .ok_or("--watcher-pubkey <64hex> is required for --bond-kind bridge")?;
            let raw = read_bounded_file(&path)?;
            let profile = parse_bridge_profile_json(&raw)?;
            BondBackingSource::BridgeMbtc {
                expected_bond_property_id: bp,
                expected_watcher_pubkey: wpk,
                expected_peg_issuer_pubkey: peg_issuer_pubkey,
                profile,
                on_shortfall: shortfall_policy,
            }
        }
        other => return Err(format!("unknown --bond-kind {:?} (expected native|bridge)", other)),
    };

    let hygiene = if allow_relaxed_hygiene {
        QuantumHygienePolicy::Permissive
    } else {
        QuantumHygienePolicy::StrictAtRest
    };
    let funding = IssuerFunding::new(
        utxos,
        fee_utxos,
        change_addr.ok_or("--change <address> is required")?,
        rate_sat_vb,
    )
    .with_quantum_hygiene(hygiene);

    let req = OracleHeartbeatRequest {
        property_id: property_id.ok_or("--property <id> is required")?,
        quotes,
        quote_policy: policy,
        now_unix: now_unix.ok_or("--now <unix> is required")?,
        backing_source,
        authorized_oracles,
        funding,
    };

    let out = build_oracle_heartbeat_tx(&req)?;
    let raw_hex = hex::encode(&out.built.tx.serialize());

    let broadcast_resp = if broadcast {
        if !out.built.signed {
            return Err("cannot --broadcast an unsigned transaction".into());
        }
        let addr = proxy.ok_or("--proxy is required with --broadcast")?;
        let key = api_key
            .as_ref()
            .ok_or("--api-key is required with --broadcast")?;
        let client = ProxyRpcClient::new(addr, key.as_str());
        let resp = client.send_raw_transaction(&raw_hex)?;
        if resp.status_code != 200 || jsonrpc_has_error(&resp.body) {
            return Err(format!(
                "broadcast rejected (HTTP {}): {}",
                resp.status_code,
                resp.body.trim()
            ));
        }
        Some(format!(
            "{{\"http_status\":{},\"body\":{}}}",
            resp.status_code,
            resp.body.trim()
        ))
    } else {
        None
    };

    println!(
        "{{\"ok\":true,\"txid\":\"{}\",\"signed\":{},\"sender\":\"{}\",\"property_id\":{},\"price_1e8\":{},\"backed_supply\":{},\"bridge_halted\":{},\"halt_reasons\":{},\"source_count\":{},\"quorum_spread_bps\":{},\"full_spread_bps\":{},\"outlier_venues\":{},\"payload_hex\":\"{}\",\"fee_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\",\"broadcast\":{}}}",
        out.built.tx.txid_hex(),
        out.built.signed,
        json_escape(&out.sender_address),
        req.property_id,
        out.quote.price_1e8,
        out.backing.backed_supply,
        out.backing.bridge_halted,
        format_str_array(&out.backing.halt_reasons),
        out.quote.source_count,
        out.quote.quorum_spread_bps,
        out.quote.full_spread_bps,
        format_str_array(&out.quote.outlier_venues),
        out.built.payload_hex,
        out.built.fee_sats,
        out.built.actual_vsize,
        raw_hex,
        broadcast_resp.as_deref().unwrap_or("null"),
    );
    Ok(())
}

fn cmd_evaluate_regime(args: &[String]) -> Result<(), String> {
    let mut bond_total: Option<u64> = None;
    let mut price_1e8: Option<u64> = None;
    let mut supply: Option<u64> = None;
    let mut bond_divisible = true;
    let mut peg_divisible = true;
    let mut coverage_buffer_bps: u16 = PEG_DEFAULT_COVERAGE_BUFFER_BPS;
    let mut current_block: u32 = 100;
    let mut last_attest_block: u32 = 100;
    let mut pending_block: u32 = 0;
    let mut staleness_blocks: u32 = PEG_DEFAULT_STALENESS_BLOCKS;
    let mut delta_supply: Option<u64> = None;
    let mut redeem_amount: Option<u64> = None;
    let mut is_bridge_bond = false;
    let mut total_bond_supply: Option<u64> = None;
    let mut backed_supply: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bond-total" => {
                i += 1;
                bond_total = Some(
                    args.get(i)
                        .ok_or("missing --bond-total")?
                        .parse()
                        .map_err(|_| "invalid --bond-total")?,
                );
            }
            "--price" => {
                i += 1;
                price_1e8 = Some(
                    args.get(i)
                        .ok_or("missing --price")?
                        .parse()
                        .map_err(|_| "invalid --price")?,
                );
            }
            "--supply" => {
                i += 1;
                supply = Some(
                    args.get(i)
                        .ok_or("missing --supply")?
                        .parse()
                        .map_err(|_| "invalid --supply")?,
                );
            }
            "--bond-divisible" => {
                i += 1;
                bond_divisible = match args.get(i).ok_or("missing --bond-divisible")?.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err("--bond-divisible must be true|false".into()),
                };
            }
            "--peg-divisible" => {
                i += 1;
                peg_divisible = match args.get(i).ok_or("missing --peg-divisible")?.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err("--peg-divisible must be true|false".into()),
                };
            }
            "--coverage-bps" => {
                i += 1;
                coverage_buffer_bps = args
                    .get(i)
                    .ok_or("missing --coverage-bps")?
                    .parse()
                    .map_err(|_| "invalid --coverage-bps")?;
            }
            "--current-block" => {
                i += 1;
                current_block = args
                    .get(i)
                    .ok_or("missing --current-block")?
                    .parse()
                    .map_err(|_| "invalid --current-block")?;
            }
            "--last-attest-block" => {
                i += 1;
                last_attest_block = args
                    .get(i)
                    .ok_or("missing --last-attest-block")?
                    .parse()
                    .map_err(|_| "invalid --last-attest-block")?;
            }
            "--pending-block" => {
                i += 1;
                pending_block = args
                    .get(i)
                    .ok_or("missing --pending-block")?
                    .parse()
                    .map_err(|_| "invalid --pending-block")?;
            }
            "--staleness-blocks" => {
                i += 1;
                staleness_blocks = args
                    .get(i)
                    .ok_or("missing --staleness-blocks")?
                    .parse()
                    .map_err(|_| "invalid --staleness-blocks")?;
            }
            "--delta-supply" => {
                i += 1;
                delta_supply = Some(
                    args.get(i)
                        .ok_or("missing --delta-supply")?
                        .parse()
                        .map_err(|_| "invalid --delta-supply")?,
                );
            }
            "--redeem-amount" => {
                i += 1;
                redeem_amount = Some(
                    args.get(i)
                        .ok_or("missing --redeem-amount")?
                        .parse()
                        .map_err(|_| "invalid --redeem-amount")?,
                );
            }
            "--bridge-bond" => is_bridge_bond = true,
            "--total-bond-supply" => {
                i += 1;
                total_bond_supply = Some(
                    args.get(i)
                        .ok_or("missing --total-bond-supply")?
                        .parse()
                        .map_err(|_| "invalid --total-bond-supply")?,
                );
            }
            "--backed-supply" => {
                i += 1;
                backed_supply = Some(
                    args.get(i)
                        .ok_or("missing --backed-supply")?
                        .parse()
                        .map_err(|_| "invalid --backed-supply")?,
                );
            }
            other => return Err(format_unknown_arg(other)),
        }
        i += 1;
    }

    let bt = bond_total.ok_or("--bond-total is required")?;
    let pr = price_1e8.ok_or("--price is required")?;
    if pr == 0 {
        return Err("--price must be > 0".into());
    }
    let sp = supply.ok_or("--supply is required")?;
    let (tbs, bks) = if is_bridge_bond {
        (
            total_bond_supply.ok_or("--total-bond-supply is required with --bridge-bond")?,
            backed_supply.ok_or("--backed-supply is required with --bridge-bond")?,
        )
    } else {
        if total_bond_supply.is_some() || backed_supply.is_some() {
            return Err("--total-bond-supply and --backed-supply require --bridge-bond".into());
        }
        (0, 0)
    };

    let (cov_json, regime) = if sp == 0 {
        let reg = compute_peg_regime(
            coverage_buffer_bps as u64,
            coverage_buffer_bps,
            current_block,
            last_attest_block,
            pending_block,
            staleness_blocks,
        );
        ("null".to_string(), reg)
    } else {
        let cov = coverage_bps(bt, bond_divisible, pr, sp, peg_divisible)?;
        let reg = compute_peg_regime(
            cov,
            coverage_buffer_bps,
            current_block,
            last_attest_block,
            pending_block,
            staleness_blocks,
        );
        (cov.to_string(), reg)
    };
    let tripwire_ok = check_backed_supply_tripwire(tbs, bks, is_bridge_bond);
    let heartbeat_fresh = last_attest_block > 0
        && current_block >= last_attest_block
        && (current_block - last_attest_block) <= staleness_blocks;

    let (grad_floor_json, issuance_ok_json) = match delta_supply {
        Some(ds) => {
            let fl = graduated_floor_bps(coverage_buffer_bps, sp, ds)?;
            let ok = check_phase_b_graduated_issuance(
                bt,
                bond_divisible,
                pr,
                sp,
                ds,
                peg_divisible,
                coverage_buffer_bps,
            )
            .is_ok()
                && tripwire_ok
                && heartbeat_fresh
                && regime != mastercoin_issuer::peg_math::PegRegime::StaleExit;
            (fl.to_string(), ok.to_string())
        }
        None => ("null".into(), "null".into()),
    };

    let (par_json, pro_rata_json) = match redeem_amount {
        Some(ra) => {
            let par = phase_b_par_saturating(ra, peg_divisible, pr, bond_divisible)?;
            let payout = pro_rata_payout(bt, ra, sp, par)?;
            (par.to_string(), payout.to_string())
        }
        None => ("null".into(), "null".into()),
    };

    println!(
        "{{\"ok\":true,\"regime\":\"{}\",\"coverage_bps\":{},\"coverage_buffer_bps\":{},\"backed_supply_tripwire_ok\":{},\"graduated_floor_bps\":{},\"issuance_allowed\":{},\"redeem_par_bond\":{},\"redeem_payout_bond\":{}}}",
        regime.as_str(),
        cov_json,
        coverage_buffer_bps,
        tripwire_ok,
        grad_floor_json,
        issuance_ok_json,
        par_json,
        pro_rata_json
    );
    Ok(())
}

fn cmd_derive_regtest_actor(args: &[String]) -> Result<(), String> {
    if args.len() != 2 || args[0] != "--index" {
        return Err("usage: derive-regtest-actor --index <1..250>".into());
    }
    let idx: u8 = args[1]
        .parse()
        .map_err(|_| "actor --index must be in 1..=250")?;
    if idx == 0 || idx > 250 {
        return Err("actor --index must be in 1..=250".into());
    }
    let mut seed = [0u8; 32];
    seed[0] = 0x50;
    seed[31] = idx;
    let sk = SecretKey::from_bytes(seed, Network::Regtest)?;
    let p2wpkh = Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), Network::Regtest).encode();
    let p2pkh = Address::p2pkh_from_pubkey(&sk.compressed_pubkey(), Network::Regtest).encode();
    let p2tr = Address::p2tr_from_xonly(&sk.taproot_output_xonly(), Network::Regtest).encode();
    println!(
        "{{\"index\":{},\"wif\":\"{}\",\"p2wpkh\":\"{}\",\"p2pkh\":\"{}\",\"p2tr\":\"{}\",\"xonly_pubkey\":\"{}\",\"spk_p2wpkh_hex\":\"{}\"}}",
        idx,
        sk.to_wif(),
        p2wpkh,
        p2pkh,
        p2tr,
        hex::encode(&sk.xonly_pubkey()),
        hex::encode(&Address::parse(&p2wpkh).unwrap().script_pubkey()),
    );
    Ok(())
}

fn cmd_sign_bridge_profile(args: &[String]) -> Result<(), String> {
    let mut network: Option<Network> = None;
    let mut network_label = "regtest".to_string();
    let mut property_id: Option<u32> = None;
    let mut mode: Option<String> = None;
    let mut vault_sats: Option<u64> = None;
    let mut supply_sats: Option<u64> = None;
    let mut pending_pegouts_sats: u64 = 0;
    let mut stale_blocks: u64 = 0;
    let mut max_stale_blocks: u64 = 12;
    let mut divisible = true;
    let mut freezing_enabled = false;
    let mut issuer_pk: Option<[u8; 32]> = None;
    let mut peg_issuer_pk: Option<[u8; 32]> = None;
    let mut watcher_wif: Option<ScrubString> = None;
    let mut watcher_wif_file: Option<String> = None;
    let mut instance_id: [u8; 32] = [0xAB; 32];
    let mut signers: u16 = 10;
    let mut watchers: u16 = 1;
    let mut tranche_sats: u64 = 1_000_000_000;
    let mut window_secs: u64 = 36 * 3600;
    let mut m: u16 = 2;
    let mut n: u16 = 3;
    let mut vault_addr: Option<String> = None;
    let mut script_hash: Option<[u8; 32]> = None;
    let mut out_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--network" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --network")?.to_ascii_lowercase();
                network = Some(match raw.as_str() {
                    "regtest" => Network::Regtest,
                    "testnet" | "signet" => Network::Testnet,
                    "mainnet" => {
                        return Err(
                            "sign-bridge-profile refuses mainnet (use dedicated watcher HSM signer)"
                                .into(),
                        )
                    }
                    other => return Err(format!("unknown --network {:?}", other)),
                });
                network_label = if raw == "signet" {
                    "testnet".into()
                } else {
                    raw
                };
            }
            "--property-id" => {
                i += 1;
                property_id = Some(
                    args.get(i)
                        .ok_or("missing --property-id")?
                        .parse()
                        .map_err(|_| "invalid --property-id")?,
                );
            }
            "--mode" => {
                i += 1;
                mode = Some(args.get(i).ok_or("missing --mode")?.clone());
            }
            "--vault-sats" => {
                i += 1;
                vault_sats = Some(
                    args.get(i)
                        .ok_or("missing --vault-sats")?
                        .parse()
                        .map_err(|_| "invalid --vault-sats")?,
                );
            }
            "--supply-sats" => {
                i += 1;
                supply_sats = Some(
                    args.get(i)
                        .ok_or("missing --supply-sats")?
                        .parse()
                        .map_err(|_| "invalid --supply-sats")?,
                );
            }
            "--pending-pegouts-sats" => {
                i += 1;
                pending_pegouts_sats = args
                    .get(i)
                    .ok_or("missing --pending-pegouts-sats")?
                    .parse()
                    .map_err(|_| "invalid --pending-pegouts-sats")?;
            }
            "--stale-blocks" => {
                i += 1;
                stale_blocks = args
                    .get(i)
                    .ok_or("missing --stale-blocks")?
                    .parse()
                    .map_err(|_| "invalid --stale-blocks")?;
            }
            "--max-stale-blocks" => {
                i += 1;
                max_stale_blocks = args
                    .get(i)
                    .ok_or("missing --max-stale-blocks")?
                    .parse()
                    .map_err(|_| "invalid --max-stale-blocks")?;
            }
            "--divisible" => {
                i += 1;
                divisible = match args.get(i).ok_or("missing --divisible")?.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err("--divisible must be true|false".into()),
                };
            }
            "--freezing-enabled" => {
                i += 1;
                freezing_enabled = match args.get(i).ok_or("missing --freezing-enabled")?.as_str()
                {
                    "true" => true,
                    "false" => false,
                    _ => return Err("--freezing-enabled must be true|false".into()),
                };
            }
            "--issuer-pubkey" => {
                i += 1;
                issuer_pk = Some(parse_hex32(
                    "--issuer-pubkey",
                    args.get(i).ok_or("missing --issuer-pubkey")?,
                )?);
            }
            "--peg-issuer-pubkey" => {
                i += 1;
                peg_issuer_pk = Some(parse_hex32(
                    "--peg-issuer-pubkey",
                    args.get(i).ok_or("missing --peg-issuer-pubkey")?,
                )?);
            }
            "--watcher-wif" => {
                i += 1;
                watcher_wif = Some(ScrubString::new(
                    args.get(i).ok_or("missing --watcher-wif")?.clone(),
                ));
            }
            "--watcher-wif-file" => {
                i += 1;
                watcher_wif_file = Some(args.get(i).ok_or("missing --watcher-wif-file")?.clone());
            }
            "--instance-id" => {
                i += 1;
                instance_id = parse_hex32(
                    "--instance-id",
                    args.get(i).ok_or("missing --instance-id")?,
                )?;
            }
            "--signers" => {
                i += 1;
                signers = args
                    .get(i)
                    .ok_or("missing --signers")?
                    .parse()
                    .map_err(|_| "invalid --signers")?;
            }
            "--watchers" => {
                i += 1;
                watchers = args
                    .get(i)
                    .ok_or("missing --watchers")?
                    .parse()
                    .map_err(|_| "invalid --watchers")?;
            }
            "--tranche-sats" => {
                i += 1;
                tranche_sats = args
                    .get(i)
                    .ok_or("missing --tranche-sats")?
                    .parse()
                    .map_err(|_| "invalid --tranche-sats")?;
            }
            "--window-secs" => {
                i += 1;
                window_secs = args
                    .get(i)
                    .ok_or("missing --window-secs")?
                    .parse()
                    .map_err(|_| "invalid --window-secs")?;
            }
            "--m" => {
                i += 1;
                m = args
                    .get(i)
                    .ok_or("missing --m")?
                    .parse()
                    .map_err(|_| "invalid --m")?;
            }
            "--n" => {
                i += 1;
                n = args
                    .get(i)
                    .ok_or("missing --n")?
                    .parse()
                    .map_err(|_| "invalid --n")?;
            }
            "--vault-addr" => {
                i += 1;
                vault_addr = Some(args.get(i).ok_or("missing --vault-addr")?.clone());
            }
            "--script-hash" => {
                i += 1;
                script_hash = Some(parse_hex32(
                    "--script-hash",
                    args.get(i).ok_or("missing --script-hash")?,
                )?);
            }
            "--out" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("missing --out")?.clone());
            }
            other => return Err(format_unknown_arg(other)),
        }
        i += 1;
    }

    let net = network.ok_or("--network <regtest|testnet> is required")?;
    if watcher_wif.is_some() && watcher_wif_file.is_some() {
        return Err("specify only one of --watcher-wif or --watcher-wif-file".into());
    }
    let watcher_sk = if let Some(path) = watcher_wif_file {
        let wif = read_secret_file(&path, "watcher WIF")?;
        SecretKey::from_wif(wif.as_str()).map_err(|_| "invalid --watcher-wif-file secret key")?
    } else {
        let wif = watcher_wif.ok_or("--watcher-wif or --watcher-wif-file is required")?;
        secret_key_from_wif_or_at_file(wif.as_str(), "invalid --watcher-wif secret key")?
    };
    if watcher_sk.network == Network::Mainnet {
        return Err("sign-bridge-profile refuses mainnet WIF keys".into());
    }
    let watcher_pk = watcher_sk.xonly_pubkey();

    let mode_str = mode.ok_or("--mode <bitvm2|federation> is required")?;
    let backing = match mode_str.as_str() {
        "bitvm2" => BridgeBackingModeSpec::BitVm2 {
            bridge_name: "Clementine-BitVM2".into(),
            instance_id,
            setup_signer_count: signers,
            tranche_sats,
            challenge_window_secs: window_secs,
            active_watcher_count: watchers,
            security_council_note: None,
            watcher_max_stale_blocks: max_stale_blocks,
        },
        "federation" => BridgeBackingModeSpec::FederationMultisig {
            bridge_name: "Mastercoin-Federation-mBTC".into(),
            threshold_m: m,
            total_n: n,
            bip67_vault_script_hash: script_hash.ok_or("--script-hash is required for federation")?,
            vault_address: vault_addr.ok_or("--vault-addr is required for federation")?,
            por_max_stale_blocks: max_stale_blocks,
        },
        other => return Err(format!("unknown --mode {:?}", other)),
    };

    let mut profile = BridgeBackingProfile {
        network: net,
        property_id: property_id.ok_or("--property-id is required")?,
        divisible,
        freezing_enabled,
        issuer_of_record_pubkey: issuer_pk.ok_or("--issuer-pubkey is required")?,
        peg_issuer_pubkey: peg_issuer_pk,
        watcher_attestation_pubkey: watcher_pk,
        verified_vault_btc_sats: vault_sats.ok_or("--vault-sats is required")?,
        total_mbtc_supply_sats: supply_sats.ok_or("--supply-sats is required")?,
        pending_pegouts_sats,
        blocks_since_last_attestation: stale_blocks,
        backing,
        watcher_signature: [0u8; 64],
    };
    let digest = profile.canonical_digest();
    profile.watcher_signature = watcher_sk.sign_bip340(&digest)?;

    let peg_pk_json = match profile.peg_issuer_pubkey {
        Some(pk) => format!("\"{}\"", hex::encode(&pk)),
        None => "null".into(),
    };
    let mode_fields = match &profile.backing {
        BridgeBackingModeSpec::BitVm2 {
            bridge_name,
            instance_id,
            setup_signer_count,
            tranche_sats,
            challenge_window_secs,
            active_watcher_count,
            watcher_max_stale_blocks,
            ..
        } => format!(
            "\"mode\":\"bitvm2\",\"bridge_name\":\"{}\",\"instance_id\":\"{}\",\"setup_signer_count\":{},\"tranche_sats\":{},\"challenge_window_secs\":{},\"active_watcher_count\":{},\"security_council_note\":null,\"max_stale_blocks\":{}",
            json_escape(bridge_name),
            hex::encode(instance_id),
            setup_signer_count,
            tranche_sats,
            challenge_window_secs,
            active_watcher_count,
            watcher_max_stale_blocks
        ),
        BridgeBackingModeSpec::FederationMultisig {
            bridge_name,
            threshold_m,
            total_n,
            bip67_vault_script_hash,
            vault_address,
            por_max_stale_blocks,
        } => format!(
            "\"mode\":\"federation\",\"bridge_name\":\"{}\",\"threshold_m\":{},\"total_n\":{},\"bip67_vault_script_hash\":\"{}\",\"vault_address\":\"{}\",\"max_stale_blocks\":{}",
            json_escape(bridge_name),
            threshold_m,
            total_n,
            hex::encode(bip67_vault_script_hash),
            json_escape(vault_address),
            por_max_stale_blocks
        ),
    };

    let json = format!(
        "{{\"network\":\"{}\",\"property_id\":{},\"divisible\":{},\"freezing_enabled\":{},\"issuer_of_record_pubkey\":\"{}\",\"peg_issuer_pubkey\":{},\"watcher_attestation_pubkey\":\"{}\",\"verified_vault_btc_sats\":{},\"total_mbtc_supply_sats\":{},\"pending_pegouts_sats\":{},\"blocks_since_last_attestation\":{},{},\"watcher_signature\":\"{}\"}}",
        network_label,
        profile.property_id,
        profile.divisible,
        profile.freezing_enabled,
        hex::encode(&profile.issuer_of_record_pubkey),
        peg_pk_json,
        hex::encode(&profile.watcher_attestation_pubkey),
        profile.verified_vault_btc_sats,
        profile.total_mbtc_supply_sats,
        profile.pending_pegouts_sats,
        profile.blocks_since_last_attestation,
        mode_fields,
        hex::encode(&profile.watcher_signature),
    );

    // Self-verify round-trip parse before emitting
    let parsed = parse_bridge_profile_json(&json)?;
    if parsed != profile {
        return Err("internal bridge profile JSON round-trip mismatch".into());
    }

    if let Some(path) = out_path {
        fs::write(&path, format!("{}\n", json))
            .map_err(|e| format!("failed to write {:?}: {}", path, e))?;
    }
    println!("{}", json);
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return ExitCode::FAILURE;
    }
    let res = match args[1].as_str() {
        "verify-quotes" => cmd_verify_quotes(&args[2..]),
        "attest-once" => cmd_attest_once(&args[2..]),
        "evaluate-regime" => cmd_evaluate_regime(&args[2..]),
        "sign-bridge-profile" => cmd_sign_bridge_profile(&args[2..]),
        "derive-regtest-actor" => cmd_derive_regtest_actor(&args[2..]),
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        other => Err(format!("unknown subcommand {:?}", other)),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_verify_quotes_evaluate_regime_secret_redaction_and_mainnet_refusal() {
        assert!(cmd_verify_quotes(&[
            "--quote".into(),
            "kraken:9600000000000:1700000000".into(),
            "--quote".into(),
            "coinbase:9602000000000:1700000001".into(),
            "--quote".into(),
            "bitstamp:9599000000000:1700000002".into(),
            "--now".into(),
            "1700000010".into(),
        ])
        .is_ok());

        // Normal supply + zero supply + par overflow saturation must all succeed
        assert!(cmd_evaluate_regime(&[
            "--bond-total".into(),
            "200000000".into(),
            "--price".into(),
            "9600000000000".into(),
            "--supply".into(),
            "15000000000000".into(),
            "--delta-supply".into(),
            "1000000000000".into(),
            "--redeem-amount".into(),
            "960000000000".into(),
        ])
        .is_ok());
        assert!(cmd_evaluate_regime(&[
            "--bond-total".into(),
            "200000000".into(),
            "--price".into(),
            "9600000000000".into(),
            "--supply".into(),
            "0".into(),
            "--delta-supply".into(),
            "1000000000000".into(),
        ])
        .is_ok());
        assert!(cmd_evaluate_regime(&[
            "--bond-total".into(),
            "200000000".into(),
            "--price".into(),
            "1".into(),
            "--supply".into(),
            "100000000000".into(),
            "--redeem-amount".into(),
            "100000000000".into(),
        ])
        .is_ok());

        // --bridge-bond requires explicit --total-bond-supply and --backed-supply
        assert!(cmd_evaluate_regime(&[
            "--bond-total".into(),
            "200000000".into(),
            "--price".into(),
            "9600000000000".into(),
            "--supply".into(),
            "15000000000000".into(),
            "--bridge-bond".into(),
        ])
        .is_err());

        // Secret redaction: malformed --utxo or --watcher-wif=<SECRET> must NEVER echo the secret
        let fake_secret = "cSuperSecretWifMaterialDoNotEcho12345";
        let utxo_err = parse_utxo(&format!("{}:0:10000:p2wpkh:{}:extra", "aa".repeat(32), fake_secret))
            .unwrap_err();
        assert!(!utxo_err.contains(fake_secret), "leaked WIF: {}", utxo_err);
        let flag_err = format_unknown_arg(&format!("--watcher-wif={}", fake_secret));
        assert!(!flag_err.contains(fake_secret), "leaked flag secret: {}", flag_err);
        let pos_err = format_unknown_arg(fake_secret);
        assert!(!pos_err.contains(fake_secret), "leaked positional secret: {}", pos_err);

        // sign-bridge-profile must refuse mainnet
        assert!(cmd_sign_bridge_profile(&[
            "--network".into(),
            "mainnet".into(),
        ])
        .is_err());

        // [L-1] --bond-divisible / --peg-divisible mixed divisibility on evaluate-regime
        assert!(cmd_evaluate_regime(&[
            "--bond-total".into(),
            "10".into(),
            "--bond-divisible".into(),
            "false".into(),
            "--peg-divisible".into(),
            "true".into(),
            "--price".into(),
            "9600000000000".into(),
            "--supply".into(),
            "50000000000000".into(),
            "--delta-supply".into(),
            "100000000000".into(),
            "--redeem-amount".into(),
            "9600000000000".into(),
        ])
        .is_ok());

        // [H-1 / H-3] Zero-argv --watcher-wif-file, @wif_file in --utxo, and --peg-issuer-pubkey pinning
        let tmp = std::env::temp_dir().join(format!("mc_peg_oracle_cli_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let watcher_sk = SecretKey::from_bytes([0x61; 32], Network::Regtest).unwrap();
        let oracle_sk = SecretKey::from_bytes([0x62; 32], Network::Regtest).unwrap();
        let change_sk = SecretKey::from_bytes([0x63; 32], Network::Regtest).unwrap();
        let bridge_issuer_pk = hex::encode(&SecretKey::from_bytes([0x64; 32], Network::Regtest).unwrap().xonly_pubkey());
        let peg_issuer_pk = hex::encode(&SecretKey::from_bytes([0x65; 32], Network::Regtest).unwrap().xonly_pubkey());
        let wrong_peg_pk = hex::encode(&SecretKey::from_bytes([0x66; 32], Network::Regtest).unwrap().xonly_pubkey());

        let watcher_wif_path = tmp.join("watcher.wif");
        let oracle_wif_path = tmp.join("oracle.wif");
        let profile_path = tmp.join("profile.json");
        fs::write(&watcher_wif_path, format!("{}\n", watcher_sk.to_wif())).unwrap();
        fs::write(&oracle_wif_path, format!("  {}  \n", oracle_sk.to_wif())).unwrap();

        cmd_sign_bridge_profile(&[
            "--network".into(),
            "regtest".into(),
            "--property-id".into(),
            "3".into(),
            "--mode".into(),
            "bitvm2".into(),
            "--vault-sats".into(),
            "200000000".into(),
            "--supply-sats".into(),
            "150000000".into(),
            "--issuer-pubkey".into(),
            bridge_issuer_pk,
            "--peg-issuer-pubkey".into(),
            peg_issuer_pk.clone(),
            "--watcher-wif-file".into(),
            watcher_wif_path.to_string_lossy().into_owned(),
            "--out".into(),
            profile_path.to_string_lossy().into_owned(),
        ])
        .expect("sign-bridge-profile with --watcher-wif-file");

        let change_addr =
            Address::p2wpkh_from_pubkey(&change_sk.compressed_pubkey(), Network::Regtest).encode();
        let utxo_at = format!(
            "{}:0:100000:p2wpkh:@{}",
            "ab".repeat(32),
            oracle_wif_path.to_string_lossy()
        );
        let base_attest = vec![
            "--property".into(),
            "5".into(),
            "--quote".into(),
            "kraken:9600000000000:1700000000".into(),
            "--quote".into(),
            "coinbase:9601000000000:1700000001".into(),
            "--quote".into(),
            "bitstamp:9599000000000:1700000002".into(),
            "--now".into(),
            "1700000005".into(),
            "--bond-kind".into(),
            "bridge".into(),
            "--bond-property".into(),
            "3".into(),
            "--bridge-profile-json".into(),
            profile_path.to_string_lossy().into_owned(),
            "--watcher-pubkey".into(),
            hex::encode(&watcher_sk.xonly_pubkey()),
            "--utxo".into(),
            utxo_at,
            "--change".into(),
            change_addr,
        ];

        let mut ok_attest = base_attest.clone();
        ok_attest.extend(["--peg-issuer-pubkey".into(), peg_issuer_pk]);
        cmd_attest_once(&ok_attest).expect("attest-once with @wif_file and matching --peg-issuer-pubkey");

        let mut bad_attest = base_attest;
        bad_attest.extend(["--peg-issuer-pubkey".into(), wrong_peg_pk]);
        assert!(
            cmd_attest_once(&bad_attest).is_err(),
            "mismatched --peg-issuer-pubkey must fail closed"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
