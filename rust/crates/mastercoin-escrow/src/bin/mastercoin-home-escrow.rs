//! `mastercoin-home-escrow` — plain-BTC 2-of-3 home-service escrow CLI
//! (Mastercoin home-services demo). Experimental, Signet only,
//! not audited, no real funds. Never broadcasts; outputs raw tx hex
//! for a wallet / regtest harness to broadcast.
//!
//! Keys are read only from files (`--*-key-file`, WIF or 64-hex).
//! An unsigned funding tx (`signed:false`) may be emitted when no
//! key file is given so an external wallet can sign it.

use std::collections::BTreeMap;
use std::path::Path;

use mastercoin_channel_escrow::{ArbiterSuretyProfile, SuretyAttestation};
use mastercoin_escrow::btc_escrow::{
    build_btc_funding_tx, build_btc_refund_tx, build_btc_release_tx, create_btc_escrow,
    finalize_btc_refund, finalize_btc_release, sign_btc_escrow_input, validate_btc_funding_tx,
    verify_arbiter_surety, BtcEscrow, BtcEscrowState, BtcEscrowTerms, BtcFundingRef,
    BtcSettlement,
};
use mastercoin_escrow::flow::txid_of;
use mastercoin_tx::builder::{SpendingKind, UtxoInput};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction};

const MAX_FILE_BYTES: usize = 1_000_000;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return;
    }
    let res = match args[0].as_str() {
        "escrow-create" => cmd_create(&args[1..]),
        "escrow-fund" => cmd_fund(&args[1..]),
        "escrow-release" => cmd_release(&args[1..]),
        "escrow-refund" => cmd_refund(&args[1..]),
        "escrow-verify-surety" => cmd_verify_surety(&args[1..]),
        "escrow-decode" => cmd_decode(&args[1..]),
        other => Err(format!("unknown subcommand '{other}' (run --help)")),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn print_usage() {
    println!(
        "mastercoin-home-escrow — Mastercoin home-services demo: plain-BTC 2-of-3 escrow\n\
         Experimental, Signet only, not audited, no real funds.\n\n\
         SUBCOMMANDS:\n\
         \x20 escrow-create --network signet|testnet|regtest --homeowner-pubkey-file <f>\n\
         \x20   --contractor-pubkey-file <f> --arbiter-pubkey-file <f>\n\
         \x20   --homeowner-address <a> --contractor-address <a> --amount-sats <n>\n\
         \x20   --refund-locktime <n> --job-digest <64hex> --out <escrow.json>\n\
         \x20 escrow-fund --escrow <f> --utxo <txid:vout:value:kind> [--utxo ...]\n\
         \x20   [--homeowner-key-file <f>] --change <a> [--fee-rate <n>] --out <escrow.json>\n\
         \x20 escrow-release --escrow <f> --signer-key-file <f> [--signer-key-file <f>]\n\
         \x20   [--fee-rate <n>] --out <escrow.json>\n\
         \x20 escrow-refund --escrow <f> --signer-key-file <f> [--signer-key-file <f>]\n\
         \x20   [--fee-rate <n>] --out <escrow.json>\n\
         \x20 escrow-verify-surety --escrow <f> --surety-profile-file <f>\n\
         \x20   [--now-unix <n>] [--reserved-sats <n>]\n\
         \x20 escrow-decode --escrow <f> [--tx-hex <hex>]"
    );
}

// ------------------------------------------------------------ flag helpers

fn parse_flags(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let key = args[i].as_str();
        if !key.starts_with("--") || !allowed.contains(&key) {
            return Err(format!("unknown option '{key}'"));
        }
        if i + 1 >= args.len() {
            return Err(format!("option '{key}' requires a value"));
        }
        map.entry(key.to_string()).or_default().push(args[i + 1].clone());
        i += 2;
    }
    Ok(map)
}

fn req<'a>(f: &'a BTreeMap<String, Vec<String>>, k: &str) -> Result<&'a str, String> {
    f.get(k)
        .and_then(|v| v.first())
        .map(String::as_str)
        .ok_or_else(|| format!("missing required option {k}"))
}

fn opt<'a>(f: &'a BTreeMap<String, Vec<String>>, k: &str) -> Option<&'a str> {
    f.get(k).and_then(|v| v.first()).map(String::as_str)
}

fn read_file(path: &str) -> Result<String, String> {
    let data = std::fs::read(Path::new(path))
        .map_err(|e| format!("failed to read '{path}': {e}"))?;
    if data.len() > MAX_FILE_BYTES {
        return Err(format!("'{path}' exceeds {MAX_FILE_BYTES} bytes"));
    }
    String::from_utf8(data).map_err(|_| format!("'{path}' is not valid UTF-8"))
}

fn write_file(path: &str, content: &str) -> Result<(), String> {
    std::fs::write(Path::new(path), content)
        .map_err(|e| format!("failed to write '{path}': {e}"))
}

fn parse_network(s: &str) -> Result<Network, String> {
    // mastercoin-wire maps "signet" to Network::Testnet.
    Network::from_str_name(s).map_err(|e| e.to_string())
}

fn network_label(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "signet",
        Network::Regtest => "regtest",
    }
}

fn hex32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("invalid {label}: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("{label} must be 32 bytes"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn hex33(s: &str, label: &str) -> Result<[u8; 33], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("invalid {label}: {e}"))?;
    if raw.len() != 33 {
        return Err(format!("{label} must be 33 bytes"));
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn load_pubkey_file(path: &str) -> Result<[u8; 33], String> {
    hex33(read_file(path)?.trim(), "pubkey file")
}

fn load_key_file(path: &str, network: Network) -> Result<SecretKey, String> {
    let txt = read_file(path)?;
    let txt = txt.trim();
    if txt.len() == 64 && txt.chars().all(|c| c.is_ascii_hexdigit()) {
        let raw = hex::decode(txt).map_err(|e| e.to_string())?;
        let mut b = [0u8; 32];
        b.copy_from_slice(&raw);
        SecretKey::from_bytes(b, network)
    } else {
        SecretKey::from_wif(txt)
    }
}

fn now_unix_default() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ------------------------------------------------- tiny JSON field readers

fn json_str(json: &str, key: &str) -> Result<String, String> {
    let pat = format!("\"{key}\"");
    let start = json.find(&pat).ok_or_else(|| format!("missing field '{key}'"))?;
    let rest = &json[start + pat.len()..];
    let rest = rest.trim_start();
    let rest = rest.strip_prefix(':').ok_or_else(|| format!("malformed field '{key}'"))?.trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"').ok_or_else(|| format!("unterminated field '{key}'"))?;
        Ok(stripped[..end].to_string())
    } else if rest.starts_with("null") {
        Err(format!("field '{key}' is null"))
    } else {
        // bare token (number/bool)
        let end = rest.find(|c: char| c == ',' || c == '}').unwrap_or(rest.len());
        Ok(rest[..end].trim().to_string())
    }
}

fn json_str_opt(json: &str, key: &str) -> Option<String> {
    json_str(json, key).ok()
}

fn json_u64(json: &str, key: &str) -> Result<u64, String> {
    json_str(json, key)?.parse::<u64>().map_err(|_| format!("field '{key}' is not a u64"))
}

fn json_u32(json: &str, key: &str) -> Result<u32, String> {
    let v = json_u64(json, key)?;
    u32::try_from(v).map_err(|_| format!("field '{key}' is out of range for u32"))
}

fn json_bool(json: &str, key: &str) -> bool {
    json_str(json, key).map(|v| v == "true").unwrap_or(false)
}

fn json_obj<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\"");
    let start = json.find(&pat)?;
    let rest = &json[start + pat.len()..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    if !rest.starts_with('{') {
        return None;
    }
    let mut depth = 0i32;
    for (i, c) in rest.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&rest[..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

// ---------------------------------------------------------- escrow file IO

fn escrow_state_json(e: &BtcEscrow) -> String {
    // Public JSON already carries the two payout addresses needed to
    // rebuild terms (and bound by escrow_id), so it is the file format.
    e.to_public_json()
}

fn load_escrow(path: &str) -> Result<BtcEscrow, String> {
    let json = read_file(path)?;
    let net_s = json_str(&json, "network")?;
    let network = parse_network(&net_s)?;
    let terms = BtcEscrowTerms {
        network,
        homeowner_pubkey: hex33(&json_str(&json, "homeowner_pubkey")?, "homeowner_pubkey")?,
        contractor_pubkey: hex33(&json_str(&json, "contractor_pubkey")?, "contractor_pubkey")?,
        arbiter_pubkey: hex33(&json_str(&json, "arbiter_pubkey")?, "arbiter_pubkey")?,
        homeowner_address: Address::parse(&json_str(&json, "homeowner_address")?)
            .map_err(|e| e.to_string())?,
        contractor_address: Address::parse(&json_str(&json, "contractor_address")?)
            .map_err(|e| e.to_string())?,
        amount_sats: json_u64(&json, "amount_sats")?,
        refund_locktime: json_u32(&json, "refund_locktime")?,
        job_digest: hex32(&json_str(&json, "job_digest")?, "job_digest")?,
    };
    let mut escrow = create_btc_escrow(terms)?;
    if let Some(f) = json_obj(&json, "funding") {
        escrow.funding = Some(BtcFundingRef {
            outpoint: OutPoint::from_display_hex(&json_str(f, "txid")?, json_u32(f, "vout")?)
                .map_err(|e| e.to_string())?,
            value_sats: json_u64(f, "value_sats")?,
        });
        escrow.state = BtcEscrowState::Funded;
    }
    if let Some(s) = json_obj(&json, "settlement") {
        escrow.settlement = Some(BtcSettlement {
            txid: json_str(s, "txid")?,
            kind: json_str(s, "kind")?,
        });
    }
    if let Ok(state) = json_str(&json, "state") {
        if let Ok(parsed) = BtcEscrowState::parse(&state) {
            // Keep funded state implied by a funding object unless settled.
            if escrow.funding.is_some() && parsed == BtcEscrowState::Created {
                escrow.state = BtcEscrowState::Funded;
            } else {
                escrow.state = parsed;
            }
        }
    }
    Ok(escrow)
}

fn parse_utxo(spec: &str, key: Option<&SecretKey>) -> Result<UtxoInput, String> {
    // txid:vout:value:kind
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 4 {
        return Err(format!("invalid --utxo '{spec}' (expected txid:vout:value:kind)"));
    }
    Ok(UtxoInput {
        outpoint: OutPoint::from_display_hex(parts[0], parts[1].parse().map_err(|_| "bad vout")?)
            .map_err(|e| e.to_string())?,
        value_sats: parts[2].parse().map_err(|_| "bad utxo value")?,
        kind: SpendingKind::from_str_name(parts[3])?,
        secret_key: key.cloned(),
    })
}

// -------------------------------------------------------------- subcommands

fn cmd_create(args: &[String]) -> Result<(), String> {
    let f = parse_flags(args, &[
        "--network", "--homeowner-pubkey-file", "--contractor-pubkey-file",
        "--arbiter-pubkey-file", "--homeowner-address", "--contractor-address",
        "--amount-sats", "--refund-locktime", "--job-digest", "--out",
    ])?;
    let network = parse_network(req(&f, "--network")?)?;
    let terms = BtcEscrowTerms {
        network,
        homeowner_pubkey: load_pubkey_file(req(&f, "--homeowner-pubkey-file")?)?,
        contractor_pubkey: load_pubkey_file(req(&f, "--contractor-pubkey-file")?)?,
        arbiter_pubkey: load_pubkey_file(req(&f, "--arbiter-pubkey-file")?)?,
        homeowner_address: Address::parse(req(&f, "--homeowner-address")?)
            .map_err(|e| e.to_string())?,
        contractor_address: Address::parse(req(&f, "--contractor-address")?)
            .map_err(|e| e.to_string())?,
        amount_sats: req(&f, "--amount-sats")?.parse().map_err(|_| "bad --amount-sats")?,
        refund_locktime: req(&f, "--refund-locktime")?.parse().map_err(|_| "bad --refund-locktime")?,
        job_digest: hex32(req(&f, "--job-digest")?, "job_digest")?,
    };
    let escrow = create_btc_escrow(terms)?;
    let _ = network_label(escrow.terms.network);
    write_file(req(&f, "--out")?, &escrow_state_json(&escrow))?;
    println!("{}", escrow.to_public_json());
    Ok(())
}

fn cmd_fund(args: &[String]) -> Result<(), String> {
    let f = parse_flags(args, &[
        "--escrow", "--utxo", "--homeowner-key-file", "--change", "--fee-rate", "--out",
        "--funding-tx-hex",
    ])?;
    let mut escrow = load_escrow(req(&f, "--escrow")?)?;
    if let Some(tx_hex) = opt(&f, "--funding-tx-hex") {
        // Externally signed funding: only the final serialization can
        // yield the real outpoint, so validate and persist from it.
        let raw = hex::decode(tx_hex).map_err(|e| e.to_string())?;
        let tx = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
        let validated = validate_btc_funding_tx(&tx, &escrow)?;
        escrow.funding = Some(validated.clone());
        escrow.state = BtcEscrowState::Funded;
        write_file(req(&f, "--out")?, &escrow_state_json(&escrow))?;
        println!(
            "{{\"escrow_id\":\"{}\",\"txid\":\"{}\",\"signed\":true,\"funding_persisted\":true,\"escrow_outpoint\":\"{}:{}\",\"escrow_value_sats\":{},\"homeowner_address\":\"{}\",\"contractor_address\":\"{}\"}}",
            escrow.escrow_id_hex(), tx.txid_hex(),
            validated.outpoint.display_txid(), validated.outpoint.vout, validated.value_sats,
            escrow.terms.homeowner_address.encode(), escrow.terms.contractor_address.encode()
        );
        return Ok(());
    }
    let key = match opt(&f, "--homeowner-key-file") {
        Some(p) => Some(load_key_file(p, escrow.terms.network)?),
        None => None,
    };
    let specs = f.get("--utxo").cloned().unwrap_or_default();
    if specs.is_empty() {
        return Err("at least one --utxo is required".to_string());
    }
    let mut inputs = Vec::new();
    for s in &specs {
        inputs.push(parse_utxo(s, key.as_ref())?);
    }
    let change = Address::parse(req(&f, "--change")?).map_err(|e| e.to_string())?;
    let fee_rate: u64 = opt(&f, "--fee-rate").unwrap_or("5").parse().map_err(|_| "bad --fee-rate")?;
    let res = build_btc_funding_tx(&escrow, inputs, change, fee_rate)?;
    if !res.signed {
        // Unsigned txid changes once an external wallet signs, so the
        // unsigned outpoint must never be persisted. Emit the raw tx
        // only; the caller signs it and re-runs with --funding-tx-hex.
        println!(
            "{{\"escrow_id\":\"{}\",\"txid\":\"{}\",\"raw_tx_hex\":\"{}\",\"signed\":false,\"funding_persisted\":false,\"escrow_outpoint\":null,\"fee_sats\":{},\"change_sats\":{},\"escrow_value_sats\":{},\"homeowner_address\":\"{}\",\"contractor_address\":\"{}\",\"note\":\"sign externally, then re-run escrow-fund with --funding-tx-hex <signed-hex> --out <escrow.json>\"}}",
            escrow.escrow_id_hex(), res.tx.txid_hex(), hex::encode(&res.tx.serialize()),
            res.fee_sats, res.change_sats, res.escrow_value_sats,
            escrow.terms.homeowner_address.encode(), escrow.terms.contractor_address.encode()
        );
        return Ok(());
    }
    let validated = validate_btc_funding_tx(&res.tx, &escrow)?;
    escrow.funding = Some(validated);
    escrow.state = BtcEscrowState::Funded;
    write_file(req(&f, "--out")?, &escrow_state_json(&escrow))?;
    println!(
        "{{\"escrow_id\":\"{}\",\"txid\":\"{}\",\"raw_tx_hex\":\"{}\",\"signed\":true,\"funding_persisted\":true,\"fee_sats\":{},\"change_sats\":{},\"escrow_outpoint\":\"{}:{}\",\"escrow_value_sats\":{},\"homeowner_address\":\"{}\",\"contractor_address\":\"{}\"}}",
        escrow.escrow_id_hex(), res.tx.txid_hex(), hex::encode(&res.tx.serialize()),
        res.fee_sats, res.change_sats,
        res.escrow_outpoint.display_txid(), res.escrow_outpoint.vout, res.escrow_value_sats,
        escrow.terms.homeowner_address.encode(), escrow.terms.contractor_address.encode()
    );
    Ok(())
}

fn spend_common(
    args: &[String],
    is_refund: bool,
) -> Result<(), String> {
    let f = parse_flags(args, &[
        "--escrow", "--signer-key-file", "--fee-rate", "--out",
    ])?;
    let mut escrow = load_escrow(req(&f, "--escrow")?)?;
    let funding = escrow
        .funding
        .clone()
        .ok_or_else(|| "escrow is not funded (no funding object)".to_string())?;
    let fee_rate: u64 = opt(&f, "--fee-rate").unwrap_or("5").parse().map_err(|_| "bad --fee-rate")?;
    let draft = if is_refund {
        build_btc_refund_tx(&escrow, funding.outpoint.clone(), funding.value_sats, None, fee_rate)?
    } else {
        build_btc_release_tx(&escrow, funding.outpoint.clone(), funding.value_sats, None, fee_rate)?
    };
    let signer_files = f.get("--signer-key-file").cloned().unwrap_or_default();
    if signer_files.is_empty() {
        // Unsigned draft output: a wallet can collect signatures externally.
        println!(
            "{{\"escrow_id\":\"{}\",\"kind\":\"{}\",\"raw_tx_hex\":\"{}\",\"signed\":false,\"lock_time\":{}}}",
            escrow.escrow_id_hex(),
            if is_refund { "refund" } else { "release" },
            hex::encode(&draft.tx.serialize()),
            draft.tx.lock_time
        );
        return Ok(());
    }
    let mut sigs = Vec::new();
    for p in &signer_files {
        let sk = load_key_file(p, escrow.terms.network)?;
        sigs.push(sign_btc_escrow_input(&draft, &sk)?);
    }
    let tx = if is_refund {
        finalize_btc_refund(&escrow, &draft, &sigs, None)?
    } else {
        finalize_btc_release(&escrow, &draft, &sigs, None)?
    };
    // Settlement + state are recorded only for a fully signed spend.
    let txid_hex = {
        let mut id = txid_of(&tx);
        id.reverse();
        hex::encode(&id)
    };
    if let Some(out) = opt(&f, "--out") {
        escrow.settlement = Some(BtcSettlement {
            txid: txid_hex.clone(),
            kind: if is_refund { "refund".into() } else { "release".into() },
        });
        escrow.state = if is_refund {
            BtcEscrowState::Refunded
        } else {
            BtcEscrowState::Released
        };
        write_file(out, &escrow_state_json(&escrow))?;
    }
    println!(
        "{{\"escrow_id\":\"{}\",\"kind\":\"{}\",\"txid\":\"{}\",\"raw_tx_hex\":\"{}\",\"signed\":true,\"lock_time\":{}}}",
        escrow.escrow_id_hex(),
        if is_refund { "refund" } else { "release" },
        txid_hex,
        hex::encode(&tx.serialize()),
        tx.lock_time
    );
    Ok(())
}

fn cmd_release(args: &[String]) -> Result<(), String> {
    spend_common(args, false)
}

fn cmd_refund(args: &[String]) -> Result<(), String> {
    spend_common(args, true)
}

fn load_surety_profile(path: &str) -> Result<ArbiterSuretyProfile, String> {
    let json = read_file(path)?;
    let bond_address = match json_str(&json, "bond_address") {
        Ok(v) if v != "null" => Some(v),
        _ => None,
    };
    Ok(ArbiterSuretyProfile {
        version: json_u64(&json, "version").unwrap_or(1) as u8,
        arbiter_pubkey: hex33(&json_str(&json, "arbiter_pubkey")?, "arbiter_pubkey")?,
        fee_bps: json_u64(&json, "fee_bps").unwrap_or(0) as u16,
        bond_ceiling_atomic: json_u64(&json, "bond_ceiling_sats")
            .or_else(|_| json_u64(&json, "bond_ceiling_atomic"))?,
        bond_address,
        attestation: SuretyAttestation {
            version: json_u64(&json, "version").unwrap_or(1) as u8,
            arbiter_pubkey: hex33(&json_str(&json, "arbiter_pubkey")?, "arbiter_pubkey")?,
            insurer_pubkey: hex33(&json_str(&json, "insurer_pubkey")?, "insurer_pubkey")?,
            bond_ceiling_atomic: json_u64(&json, "bond_ceiling_sats")
                .or_else(|_| json_u64(&json, "bond_ceiling_atomic"))?,
            attestation_ref: hex32(&json_str(&json, "attestation_ref")?, "attestation_ref")?,
            valid_from_unix: json_u64(&json, "valid_from_unix")?,
            valid_until_unix: json_u64(&json, "valid_until_unix")?,
            insurer_signature: hex::decode(&json_str(&json, "insurer_signature_hex")?)
                .map_err(|e| e.to_string())?,
            arbiter_signature: hex::decode(&json_str(&json, "arbiter_signature_hex")?)
                .map_err(|e| e.to_string())?,
        },
        revoked: json_bool(&json, "revoked"),
        profile_signature: hex::decode(&json_str(&json, "profile_signature_hex")?)
            .map_err(|e| e.to_string())?,
    })
}

fn cmd_verify_surety(args: &[String]) -> Result<(), String> {
    let f = parse_flags(args, &[
        "--escrow", "--surety-profile-file", "--now-unix", "--reserved-sats",
    ])?;
    let mut escrow = load_escrow(req(&f, "--escrow")?)?;
    let profile = load_surety_profile(req(&f, "--surety-profile-file")?)?;
    if profile.arbiter_pubkey != escrow.terms.arbiter_pubkey {
        return Err("surety profile arbiter_pubkey does not match escrow arbiter".to_string());
    }
    let now: u64 = match opt(&f, "--now-unix") {
        Some(v) => v.parse().map_err(|_| "bad --now-unix")?,
        None => now_unix_default(),
    };
    let reserved: u64 = opt(&f, "--reserved-sats").unwrap_or("0").parse().map_err(|_| "bad --reserved-sats")?;
    let surety = verify_arbiter_surety(&profile, escrow.terms.amount_sats, now, reserved)?;
    escrow.arbiter_surety = Some(surety);
    println!(
        "{{\"valid\":true,\"escrow_id\":\"{}\",\"arbiter_surety\":{{\"attestation_ref\":\"{}\",\"valid_until_unix\":{},\"bond_ceiling_sats\":{}}}}}",
        escrow.escrow_id_hex(),
        hex::encode(&escrow.arbiter_surety.as_ref().unwrap().attestation_ref),
        escrow.arbiter_surety.as_ref().unwrap().valid_until_unix,
        escrow.arbiter_surety.as_ref().unwrap().bond_ceiling_sats
    );
    Ok(())
}

fn cmd_decode(args: &[String]) -> Result<(), String> {
    let f = parse_flags(args, &["--escrow", "--tx-hex"])?;
    let escrow = load_escrow(req(&f, "--escrow")?)?;
    if let Some(tx_hex) = opt(&f, "--tx-hex") {
        let raw = hex::decode(tx_hex).map_err(|e| e.to_string())?;
        let tx = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
        let funding = validate_btc_funding_tx(&tx, &escrow)
            .map(|r| {
                format!(
                    "{{\"txid\":\"{}\",\"vout\":{},\"value_sats\":{}}}",
                    r.outpoint.display_txid(), r.outpoint.vout, r.value_sats
                )
            })
            .unwrap_or_else(|e| format!("null,\"funding_error\":\"{e}\""));
        // Note: funding JSON above is embedded without a key when valid;
        // keep output simple and explicit below.
        let _ = funding;
        match validate_btc_funding_tx(&tx, &escrow) {
            Ok(r) => println!(
                "{{\"escrow_id\":\"{}\",\"txid\":\"{}\",\"is_funding\":true,\"funding\":{{\"txid\":\"{}\",\"vout\":{},\"value_sats\":{}}},\"lock_time\":{},\"inputs\":{},\"outputs\":{}}}",
                escrow.escrow_id_hex(),
                tx.txid_hex(),
                r.outpoint.display_txid(),
                r.outpoint.vout,
                r.value_sats,
                tx.lock_time,
                tx.inputs.len(),
                tx.outputs.len()
            ),
            Err(e) => println!(
                "{{\"escrow_id\":\"{}\",\"txid\":\"{}\",\"is_funding\":false,\"funding_error\":\"{}\",\"lock_time\":{},\"inputs\":{},\"outputs\":{}}}",
                escrow.escrow_id_hex(),
                tx.txid_hex(),
                e,
                tx.lock_time,
                tx.inputs.len(),
                tx.outputs.len()
            ),
        }
        return Ok(());
    }
    let _ = json_str_opt;
    println!("{}", escrow.to_public_json());
    Ok(())
}
