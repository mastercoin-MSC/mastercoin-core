//! `mastercoin-shielded-exit` — Signet/Regtest BTC segregated-vault CLI for
//! Milestone #1216 (create, Ruling-5 verify, and seed-only unilateral exit
//! recovery to any external Bitcoin address with BIP-125 RBF fee bumping).
//!
//! Security rules:
//! - Strictly refuses `--network mainnet` on every subcommand.
//! - Never accepts seeds on `argv`; reads 64-char hex seed ONLY from
//!   `--seed-file <path>` or `--seed-stdin`, scrubbing buffers on drop.

use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use mastercoin_shielded::force_exit::Outpoint;
use mastercoin_shielded::signet_vault_drill::{
    build_and_sign_drill_exit, build_rbf_bumped_drill_exit, derive_drill_exit_preimage,
    derive_drill_holder_pubkey, recover_rehearsal_vaults_to_address, DrillCandidateUtxo,
    RehearsalVaultDescriptor, DRILL_EXIT_SEQUENCE, MAX_DRILL_SCAN_INDEX,
    SIGNET_REHEARSAL_CLTV_DELAY,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::zeroize::zeroize_bytes;
use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint as WireOutPoint;

fn usage() -> &'static str {
    "mastercoin-shielded-exit — Signet/Regtest Vault Rehearsal & Exit Recovery CLI (#1216)\n\n\
USAGE:\n\
  mastercoin-shielded-exit vault-create --network <signet|regtest>\n\
      (--seed-file <path> | --seed-stdin) [--index <u32>]\n\
      --quorum <pk1,pk2,pk3> --denomination <sats> --funding-height <u32>\n\
      [--cltv-delay <blocks>] (default: 6)\n\n\
  mastercoin-shielded-exit vault-verify --network <signet|regtest>\n\
      --address <tb1q...|bcrt1q...> --holder-pk <66hex> --quorum <pk1,pk2,pk3>\n\
      --denomination <sats> --funding-height <u32> --cltv-delay <blocks>\n\
      --preimage-hash <64hex>\n\n\
  mastercoin-shielded-exit exit-recover --network <signet|regtest>\n\
      (--seed-file <path> | --seed-stdin) --quorum <pk1,pk2,pk3>\n\
      --utxos-file <json_path> --payout-address <ANY tb1q/tb1p/bcrt1...>\n\
      [--anchor-address <tb1q/tb1p/bcrt1...>]\n\
      --at-height <u32> --fee-rate <sat_vb> [--rbf-fee-rate <sat_vb>]\n\
      [--cltv-delays <6,26208>] [--max-index <u32>]\n\n\
SAFETY: --network mainnet is strictly refused. Seeds are never accepted on argv.\n\
PINNING DEFENSE (BIP-125 Rule 3): Exit unilaterally to your own cold address first\n\
  (not a third-party/exchange address) so no third party can pin output 0 before conf.\n"
}

const MAX_UTXOS_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_UTXOS_JSON_ITEMS: usize = 10_000;

struct ZeroizingBytes(Vec<u8>);

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

struct ZeroizingSeed([u8; 32]);

impl Drop for ZeroizingSeed {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

fn parse_network(s: &str) -> Result<Network, String> {
    match s.to_ascii_lowercase().as_str() {
        "signet" | "testnet" => Ok(Network::Testnet),
        "regtest" => Ok(Network::Regtest),
        "mainnet" | "main" => Err("refused: --network mainnet is strictly forbidden for rehearsal CLI".into()),
        other => Err(format!("invalid --network '{other}' (expected signet or regtest)")),
    }
}

fn parse_u32(s: &str, flag: &str) -> Result<u32, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {flag} (expected unsigned integer)"));
    }
    s.parse::<u32>().map_err(|_| format!("{flag} out of range"))
}

fn parse_u64(s: &str, flag: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {flag} (expected unsigned integer)"));
    }
    s.parse::<u64>().map_err(|_| format!("{flag} out of range"))
}

fn parse_hex_32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = s.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid {label} (expected 64 hex chars)"));
    }
    let bytes = ZeroizingBytes(hex::decode(trimmed).map_err(|e| format!("invalid {label}: {e}"))?);
    if bytes.0.len() != 32 {
        return Err(format!("invalid {label} length"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes.0);
    Ok(out)
}

fn parse_hex_33(s: &str, label: &str) -> Result<[u8; 33], String> {
    let trimmed = s.trim();
    if trimmed.len() != 66 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid {label} (expected 66 hex chars)"));
    }
    let bytes = hex::decode(trimmed).map_err(|e| format!("invalid {label}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("invalid {label} length"))
}

fn parse_quorum(s: &str) -> Result<[[u8; 33]; 3], String> {
    let parts: Vec<&str> = s.split(',').map(str::trim).collect();
    if parts.len() != 3 {
        return Err("invalid --quorum (expected exactly 3 comma-separated 66-hex compressed pubkeys)".into());
    }
    Ok([
        parse_hex_33(parts[0], "quorum[0]")?,
        parse_hex_33(parts[1], "quorum[1]")?,
        parse_hex_33(parts[2], "quorum[2]")?,
    ])
}

fn read_seed(seed_file: Option<&str>, seed_stdin: bool) -> Result<ZeroizingSeed, String> {
    if seed_file.is_some() && seed_stdin {
        return Err("pass only one of --seed-file or --seed-stdin".into());
    }
    let mut raw = ZeroizingBytes(Vec::new());
    if let Some(path) = seed_file {
        fs::File::open(path)
            .map_err(|e| format!("failed to open --seed-file: {e}"))?
            .take(257)
            .read_to_end(&mut raw.0)
            .map_err(|e| format!("failed to read --seed-file: {e}"))?;
        if raw.0.len() > 256 {
            return Err("seed file unexpectedly large (>256 bytes)".into());
        }
    } else if seed_stdin {
        io::stdin()
            .take(257)
            .read_to_end(&mut raw.0)
            .map_err(|e| format!("failed to read --seed-stdin: {e}"))?;
        if raw.0.len() > 256 {
            return Err("seed stdin unexpectedly large (>256 bytes)".into());
        }
    } else {
        return Err("missing seed input: provide --seed-file <path> or --seed-stdin".into());
    }
    let s = std::str::from_utf8(&raw.0).map_err(|_| "seed input must be valid UTF-8 hex".to_string())?;
    let bytes = parse_hex_32(s, "seed")?;
    Ok(ZeroizingSeed(bytes))
}

fn take_val(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

// --- Minimal strict JSON parser for `--utxos-file` (zero external deps) ---

fn skip_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') {
        *i += 1;
    }
}

fn parse_json_str(b: &[u8], i: &mut usize) -> Result<String, String> {
    skip_ws(b, i);
    if b.get(*i) != Some(&b'"') {
        return Err("expected JSON string".into());
    }
    *i += 1;
    let mut out = String::new();
    while *i < b.len() {
        let ch = b[*i];
        *i += 1;
        if ch == b'"' {
            return Ok(out);
        }
        if ch == b'\\' {
            let esc = *b.get(*i).ok_or_else(|| "unterminated JSON escape".to_string())?;
            *i += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                _ => return Err("unsupported JSON escape in utxos file".into()),
            }
        } else if ch < 0x80 {
            out.push(ch as char);
        } else {
            return Err("non-ASCII byte in utxos JSON string".into());
        }
    }
    Err("unterminated JSON string".into())
}

fn parse_json_u64(b: &[u8], i: &mut usize) -> Result<u64, String> {
    skip_ws(b, i);
    let start = *i;
    while *i < b.len() && b[*i].is_ascii_digit() {
        *i += 1;
    }
    if *i == start {
        return Err("expected JSON unsigned integer".into());
    }
    let s = std::str::from_utf8(&b[start..*i]).map_err(|_| "invalid int".to_string())?;
    s.parse::<u64>().map_err(|_| "integer overflow in utxos JSON".into())
}

fn parse_utxos_json(text: &str) -> Result<Vec<DrillCandidateUtxo>, String> {
    let b = text.as_bytes();
    let mut i = 0;
    skip_ws(b, &mut i);
    if b.get(i) != Some(&b'[') {
        return Err("utxos JSON must be an array of objects".into());
    }
    i += 1;
    let mut out = Vec::new();
    loop {
        skip_ws(b, &mut i);
        if b.get(i) == Some(&b']') {
            i += 1;
            break;
        }
        if b.get(i) != Some(&b'{') {
            return Err("expected '{' for UTXO entry".into());
        }
        i += 1;
        let mut txid: Option<String> = None;
        let mut vout: Option<u32> = None;
        let mut value_sats: Option<u64> = None;
        let mut script_pubkey_hex: Option<String> = None;
        let mut funding_height: Option<u32> = None;
        loop {
            skip_ws(b, &mut i);
            if b.get(i) == Some(&b'}') {
                i += 1;
                break;
            }
            let key = parse_json_str(b, &mut i)?;
            skip_ws(b, &mut i);
            if b.get(i) != Some(&b':') {
                return Err("expected ':' after JSON key".into());
            }
            i += 1;
            match key.as_str() {
                "txid" => {
                    if txid.is_some() {
                        return Err("duplicate 'txid' field in utxos JSON".into());
                    }
                    txid = Some(parse_json_str(b, &mut i)?);
                }
                "vout" => {
                    if vout.is_some() {
                        return Err("duplicate 'vout' field in utxos JSON".into());
                    }
                    let v = parse_json_u64(b, &mut i)?;
                    vout = Some(u32::try_from(v).map_err(|_| "vout > u32::MAX")?);
                }
                "value_sats" => {
                    if value_sats.is_some() {
                        return Err("duplicate 'value_sats' field in utxos JSON".into());
                    }
                    value_sats = Some(parse_json_u64(b, &mut i)?);
                }
                "script_pubkey_hex" => {
                    if script_pubkey_hex.is_some() {
                        return Err("duplicate 'script_pubkey_hex' field in utxos JSON".into());
                    }
                    script_pubkey_hex = Some(parse_json_str(b, &mut i)?);
                }
                "funding_height" => {
                    if funding_height.is_some() {
                        return Err("duplicate 'funding_height' field in utxos JSON".into());
                    }
                    let h = parse_json_u64(b, &mut i)?;
                    funding_height = Some(u32::try_from(h).map_err(|_| "funding_height > u32::MAX")?);
                }
                other => return Err(format!("unknown field '{other}' in utxos JSON")),
            }
            skip_ws(b, &mut i);
            if b.get(i) == Some(&b',') {
                i += 1;
            } else if b.get(i) == Some(&b'}') {
                i += 1;
                break;
            } else {
                return Err("expected ',' or '}' in UTXO object".into());
            }
        }
        if out.len() >= MAX_UTXOS_JSON_ITEMS {
            return Err(format!("utxos JSON exceeds limit of {MAX_UTXOS_JSON_ITEMS} entries"));
        }
        let txid_s = txid.ok_or("missing txid in UTXO object")?;
        let vout_u = vout.ok_or("missing vout in UTXO object")?;
        let wire_op = WireOutPoint::from_display_hex(&txid_s, vout_u)
            .map_err(|e| format!("invalid txid '{txid_s}': {e}"))?;
        let spk_s = script_pubkey_hex.ok_or("missing script_pubkey_hex in UTXO object")?;
        let spk = hex::decode(spk_s.trim()).map_err(|e| format!("invalid script_pubkey_hex: {e}"))?;
        out.push(DrillCandidateUtxo {
            outpoint: Outpoint {
                tx_hash: wire_op.txid,
                vout: wire_op.vout,
            },
            value_sats: value_sats.ok_or("missing value_sats in UTXO object")?,
            script_pubkey: spk,
            funding_height: funding_height.ok_or("missing funding_height in UTXO object")?,
        });
        skip_ws(b, &mut i);
        if b.get(i) == Some(&b',') {
            i += 1;
        } else if b.get(i) == Some(&b']') {
            i += 1;
            break;
        } else {
            return Err("expected ',' or ']' in utxos JSON array".into());
        }
    }
    skip_ws(b, &mut i);
    if i != b.len() {
        return Err("trailing characters after utxos JSON array".into());
    }
    Ok(out)
}

fn cmd_vault_create(args: &[String]) -> Result<(), String> {
    let mut network: Option<Network> = None;
    let mut seed_file: Option<String> = None;
    let mut seed_stdin = false;
    let mut index: u32 = 0;
    let mut quorum: Option<[[u8; 33]; 3]> = None;
    let mut denomination: Option<u64> = None;
    let mut funding_height: Option<u32> = None;
    let mut cltv_delay: u32 = SIGNET_REHEARSAL_CLTV_DELAY;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--network" => network = Some(parse_network(&take_val(args, &mut i, "--network")?)?),
            "--seed-file" => seed_file = Some(take_val(args, &mut i, "--seed-file")?),
            "--seed-stdin" => seed_stdin = true,
            "--index" => index = parse_u32(&take_val(args, &mut i, "--index")?, "--index")?,
            "--quorum" => quorum = Some(parse_quorum(&take_val(args, &mut i, "--quorum")?)?),
            "--denomination" => denomination = Some(parse_u64(&take_val(args, &mut i, "--denomination")?, "--denomination")?),
            "--funding-height" => funding_height = Some(parse_u32(&take_val(args, &mut i, "--funding-height")?, "--funding-height")?),
            "--cltv-delay" => cltv_delay = parse_u32(&take_val(args, &mut i, "--cltv-delay")?, "--cltv-delay")?,
            "--seed-hex" => return Err("refused: --seed-hex on argv is disabled; use --seed-file or --seed-stdin".into()),
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    let network = network.ok_or("missing --network")?;
    let quorum = quorum.ok_or("missing --quorum")?;
    let denomination = denomination.ok_or("missing --denomination")?;
    let funding_height = funding_height.ok_or("missing --funding-height")?;
    let seed = read_seed(seed_file.as_deref(), seed_stdin)?;

    let holder_pk = derive_drill_holder_pubkey(&seed.0, index);
    let mut preimage = derive_drill_exit_preimage(&seed.0, index);
    let preimage_hash = sha256(&preimage);
    zeroize_bytes(&mut preimage);

    let vault = RehearsalVaultDescriptor::new(
        network,
        denomination,
        holder_pk,
        quorum,
        funding_height,
        cltv_delay,
        preimage_hash,
    )
    .map_err(|e| e.to_string())?;
    let ws = vault.witness_script();
    let wsh = vault.witness_script_hash();
    let spk = vault.script_pubkey();
    vault.verify_ruling5_and_script(&spk, &ws).map_err(|e| e.to_string())?;

    println!(
        "{{\"p2wsh_address\":\"{}\",\"script_pubkey_hex\":\"{}\",\"witness_script_hex\":\"{}\",\"witness_script_sha256\":\"{}\",\"cltv_height\":{},\"cltv_delay_blocks\":{},\"denomination_sats\":{},\"holder_pubkey_hex\":\"{}\",\"exit_preimage_hash_hex\":\"{}\",\"ruling5_verified\":true}}",
        json_escape(&vault.p2wsh_address().encode()),
        hex::encode(&spk),
        hex::encode(&ws),
        hex::encode(&wsh),
        vault.cltv_height(),
        vault.cltv_delay_blocks(),
        vault.denomination_sats(),
        hex::encode(&holder_pk),
        hex::encode(&preimage_hash),
    );
    Ok(())
}

fn cmd_vault_verify(args: &[String]) -> Result<(), String> {
    let mut network: Option<Network> = None;
    let mut address_s: Option<String> = None;
    let mut holder_pk: Option<[u8; 33]> = None;
    let mut quorum: Option<[[u8; 33]; 3]> = None;
    let mut denomination: Option<u64> = None;
    let mut funding_height: Option<u32> = None;
    let mut cltv_delay: Option<u32> = None;
    let mut preimage_hash: Option<[u8; 32]> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--network" => network = Some(parse_network(&take_val(args, &mut i, "--network")?)?),
            "--address" => address_s = Some(take_val(args, &mut i, "--address")?),
            "--holder-pk" => holder_pk = Some(parse_hex_33(&take_val(args, &mut i, "--holder-pk")?, "--holder-pk")?),
            "--quorum" => quorum = Some(parse_quorum(&take_val(args, &mut i, "--quorum")?)?),
            "--denomination" => denomination = Some(parse_u64(&take_val(args, &mut i, "--denomination")?, "--denomination")?),
            "--funding-height" => funding_height = Some(parse_u32(&take_val(args, &mut i, "--funding-height")?, "--funding-height")?),
            "--cltv-delay" => cltv_delay = Some(parse_u32(&take_val(args, &mut i, "--cltv-delay")?, "--cltv-delay")?),
            "--preimage-hash" => preimage_hash = Some(parse_hex_32(&take_val(args, &mut i, "--preimage-hash")?, "--preimage-hash")?),
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    let network = network.ok_or("missing --network")?;
    let address = Address::parse(&address_s.ok_or("missing --address")?)
        .map_err(|e| format!("invalid --address: {e}"))?;
    if address.network != network {
        return Err("address network does not match --network".into());
    }
    let vault = RehearsalVaultDescriptor::new(
        network,
        denomination.ok_or("missing --denomination")?,
        holder_pk.ok_or("missing --holder-pk")?,
        quorum.ok_or("missing --quorum")?,
        funding_height.ok_or("missing --funding-height")?,
        cltv_delay.ok_or("missing --cltv-delay")?,
        preimage_hash.ok_or("missing --preimage-hash")?,
    )
    .map_err(|e| e.to_string())?;
    let ws = vault.witness_script();
    vault
        .verify_ruling5_and_script(&address.script_pubkey(), &ws)
        .map_err(|e| e.to_string())?;
    println!(
        "{{\"verified\":true,\"p2wsh_address\":\"{}\",\"cltv_height\":{},\"witness_script_len\":{},\"ruling5_verified\":true}}",
        json_escape(&vault.p2wsh_address().encode()),
        vault.cltv_height(),
        ws.len(),
    );
    Ok(())
}

fn cmd_exit_recover(args: &[String]) -> Result<(), String> {
    let mut network: Option<Network> = None;
    let mut seed_file: Option<String> = None;
    let mut seed_stdin = false;
    let mut quorum: Option<[[u8; 33]; 3]> = None;
    let mut utxos_file: Option<String> = None;
    let mut payout_s: Option<String> = None;
    let mut anchor_s: Option<String> = None;
    let mut at_height: Option<u32> = None;
    let mut fee_rate: Option<u64> = None;
    let mut rbf_fee_rate: Option<u64> = None;
    let mut cltv_delays: Vec<u32> = vec![SIGNET_REHEARSAL_CLTV_DELAY, 26_208];
    let mut max_index: u32 = 16;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--network" => network = Some(parse_network(&take_val(args, &mut i, "--network")?)?),
            "--seed-file" => seed_file = Some(take_val(args, &mut i, "--seed-file")?),
            "--seed-stdin" => seed_stdin = true,
            "--quorum" => quorum = Some(parse_quorum(&take_val(args, &mut i, "--quorum")?)?),
            "--utxos-file" => utxos_file = Some(take_val(args, &mut i, "--utxos-file")?),
            "--payout-address" => payout_s = Some(take_val(args, &mut i, "--payout-address")?),
            "--anchor-address" => anchor_s = Some(take_val(args, &mut i, "--anchor-address")?),
            "--at-height" => at_height = Some(parse_u32(&take_val(args, &mut i, "--at-height")?, "--at-height")?),
            "--fee-rate" => fee_rate = Some(parse_u64(&take_val(args, &mut i, "--fee-rate")?, "--fee-rate")?),
            "--rbf-fee-rate" => rbf_fee_rate = Some(parse_u64(&take_val(args, &mut i, "--rbf-fee-rate")?, "--rbf-fee-rate")?),
            "--cltv-delays" => {
                let raw = take_val(args, &mut i, "--cltv-delays")?;
                let mut parsed = Vec::new();
                for part in raw.split(',') {
                    parsed.push(parse_u32(part.trim(), "--cltv-delays")?);
                }
                cltv_delays = parsed;
            }
            "--max-index" => {
                let idx = parse_u32(&take_val(args, &mut i, "--max-index")?, "--max-index")?;
                if idx > MAX_DRILL_SCAN_INDEX {
                    return Err(format!("--max-index exceeds {MAX_DRILL_SCAN_INDEX}"));
                }
                max_index = idx;
            }
            "--seed-hex" => return Err("refused: --seed-hex on argv is disabled; use --seed-file or --seed-stdin".into()),
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    let network = network.ok_or("missing --network")?;
    let quorum = quorum.ok_or("missing --quorum")?;
    let utxos_path = utxos_file.ok_or("missing --utxos-file")?;
    let mut utxos_buf = Vec::new();
    fs::File::open(&utxos_path)
        .map_err(|e| format!("failed to open --utxos-file: {e}"))?
        .take(MAX_UTXOS_FILE_BYTES + 1)
        .read_to_end(&mut utxos_buf)
        .map_err(|e| format!("failed to read --utxos-file: {e}"))?;
    if utxos_buf.len() as u64 > MAX_UTXOS_FILE_BYTES {
        return Err(format!(
            "--utxos-file exceeds maximum size ({MAX_UTXOS_FILE_BYTES} bytes)"
        ));
    }
    let utxos_text =
        String::from_utf8(utxos_buf).map_err(|_| "--utxos-file must be valid UTF-8".to_string())?;
    let utxos = parse_utxos_json(&utxos_text)?;
    let payout_addr = Address::parse(&payout_s.ok_or("missing --payout-address")?)
        .map_err(|e| format!("invalid --payout-address: {e}"))?;
    let anchor_addr = match anchor_s {
        Some(s) => Some(Address::parse(&s).map_err(|e| format!("invalid --anchor-address: {e}"))?),
        None => None,
    };
    let at_height = at_height.ok_or("missing --at-height")?;
    let fee_rate = fee_rate.ok_or("missing --fee-rate")?;
    let seed = read_seed(seed_file.as_deref(), seed_stdin)?;

    let recovered = recover_rehearsal_vaults_to_address(
        &seed.0,
        &quorum,
        &utxos,
        max_index,
        &cltv_delays,
        network,
        Some(&payout_addr),
        anchor_addr.as_ref(),
    )
    .map_err(|e| e.to_string())?;
    if recovered.is_empty() {
        return Err("no matching rehearsal vaults recovered".into());
    }

    let mut entries = Vec::new();
    for rec in &recovered {
        let holder_sec = ZeroizingSeed(rec.holder_secret(&seed.0));
        let initial = build_and_sign_drill_exit(rec, &holder_sec.0, fee_rate, at_height)
            .map_err(|e| e.to_string())?;
        let rbf_fields = match rbf_fee_rate {
            Some(rate) => {
                let bumped =
                    build_rbf_bumped_drill_exit(rec, &holder_sec.0, &initial, rate, at_height)
                        .map_err(|e| e.to_string())?;
                format!(
                    ",\"rbf_raw_tx_hex\":\"{}\",\"rbf_txid\":\"{}\",\"rbf_fee_sats\":{},\"rbf_payout_sats\":{}",
                    hex::encode(&bumped.raw),
                    json_escape(&bumped.txid_hex),
                    bumped.fee_sats,
                    bumped.payout_sats,
                )
            }
            None => String::new(),
        };
        entries.push(format!(
            "{{\"index\":{},\"cltv_delay_blocks\":{},\"cltv_height\":{},\"raw_tx_hex\":\"{}\",\"txid\":\"{}\",\"payout_address\":\"{}\",\"anchor_address\":\"{}\",\"payout_sats\":{},\"anchor_sats\":{},\"fee_sats\":{},\"sequence\":\"0x{:08x}\",\"nullifier_hex\":\"{}\"{}}}",
            rec.index,
            rec.cltv_delay_blocks,
            rec.vault.cltv_height(),
            hex::encode(&initial.raw),
            json_escape(&initial.txid_hex),
            json_escape(&initial.payout_address),
            json_escape(&initial.anchor_address),
            initial.payout_sats,
            initial.anchor_sats,
            initial.fee_sats,
            DRILL_EXIT_SEQUENCE,
            hex::encode(&initial.nullifier),
            rbf_fields,
        ));
    }

    println!("{{\"recovered\":[{}]}}", entries.join(","));
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("vault-create") => cmd_vault_create(&args[1..]),
        Some("vault-verify") => cmd_vault_verify(&args[1..]),
        Some("exit-recover") => cmd_exit_recover(&args[1..]),
        Some("--help") | Some("-h") | None => {
            print!("{}", usage());
            Ok(())
        }
        Some(other) => Err(format!("unknown subcommand '{other}'\n\n{}", usage())),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
