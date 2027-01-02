//! Universal Hardware Wallet (Ledger, Trezor, Coldcard, BitBox02, Jade, Keystone,
//! SeedSigner, Passport, Air-Gapped Android) BIP-174 PSBT builder, inspector, and
//! Watch-Only validator for `mastercoin-wasm`.
//!
//! Zero external `crates.io` dependencies (`std` + `mastercoin-wire` only).
//! Security invariants:
//! - Strict Class C output ordering: `OP_RETURN` at vout 0, optional BTC change at vout 1,
//!   recipient reference output ALWAYS highest vout (never misroutes tokens to change).
//! - Explicit refusal of `ExodusAddress` (`1EXoDus...` / `mpexoDu...`) as recipient or change.
//! - Watch-only validator strictly rejects private keys (`xprv`/`tprv`/WIF/BIP-39/`mscseed1`).
//! - Bounded PSBT decode (`MAX_PSBT_DECODED_BYTES = 262_144`).

use std::collections::BTreeSet;

use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::dust::{omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::hex::{decode as hex_decode, encode as hex_encode};
use mastercoin_wire::payload::OmniPayload;
use mastercoin_wire::script::{extract_tx_omni_class_c_payload, omni_class_c_script};
use mastercoin_wire::tx::{
    read_compact_size, write_compact_size, OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE,
    MAX_MONEY_SATS,
};

use crate::{json_escape, json_opt_str, json_opt_u64};

const PSBT_MAGIC: &[u8; 5] = b"psbt\xff";
const MAX_PSBT_DECODED_BYTES: usize = 262_144;
const MAX_PREV_TX_BYTES: usize = 100_000;
const MAX_PSBT_IO_COUNT: usize = 256;
const MAX_PSBT_MAP_ENTRIES: usize = 256;

fn is_native_segwit(spk: &[u8]) -> bool {
    (spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14) // P2WPKH
        || (spk.len() == 34 && spk[0] == 0x00 && spk[1] == 0x20) // P2WSH
        || (spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20) // P2TR
}

const EXODUS_MAINNET: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const EXODUS_TESTNET: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";

const ALLOWED_SIGNER_KINDS: &[&str] = &[
    "ledger",
    "trezor",
    "coldcard",
    "bitbox02",
    "jade",
    "keystone",
    "seedsigner",
    "passport",
    "android_airgap",
    "sparrow",
    "watch_only",
];

fn parse_network(raw: Option<String>) -> Result<(&'static str, Network), String> {
    let s = raw.unwrap_or_else(|| "mainnet".to_string());
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(("mainnet", Network::Mainnet)),
        "testnet" | "testnet3" => Ok(("testnet", Network::Testnet)),
        "signet" => Ok(("signet", Network::Testnet)),
        "regtest" => Ok(("regtest", Network::Regtest)),
        other => Err(format!(
            "unsupported network '{other}' (expected mainnet|testnet|signet|regtest)"
        )),
    }
}

fn looks_like_wif_key(token: &str) -> bool {
    let len = token.len();
    if !(len == 51 || len == 52) {
        return false;
    }
    let first = token.as_bytes()[0];
    let valid_prefix = (len == 51 && matches!(first, b'5' | b'9'))
        || (len == 52 && matches!(first, b'K' | b'L' | b'c'));
    if !valid_prefix {
        return false;
    }
    mastercoin_wire::base58::decode_check(token).is_ok()
}

pub fn reject_private_key_material(input: &str) -> Result<(), String> {
    let lower = input.to_ascii_lowercase();
    for forbidden in [
        "xprv", "yprv", "zprv", "tprv", "uprv", "vprv", "mscseed1", "mnemonic", "seed_hex",
    ] {
        if lower.contains(forbidden) {
            return Err(format!(
                "refusing private key material ('{forbidden}') in watch-only descriptor — export your public xpub/descriptor instead"
            ));
        }
    }
    for token in input.split(|c: char| {
        c.is_whitespace() || matches!(c, '(' | ')' | ',' | '[' | ']' | ':' | '"' | '\'' | '/')
    }) {
        if looks_like_wif_key(token) {
            return Err(
                "refusing raw WIF private key in watch-only descriptor — export your public xpub/descriptor instead"
                    .to_string(),
            );
        }
    }
    if mastercoin_wire::bip39::mnemonic_to_entropy(input.trim()).is_ok() {
        return Err(
            "refusing BIP-39 recovery phrase in watch-only descriptor — never paste seed words here"
                .to_string(),
        );
    }
    Ok(())
}

fn looks_like_public_descriptor_or_xpub(desc: &str) -> bool {
    let trimmed = desc.trim();
    for prefix in [
        "xpub", "ypub", "zpub", "tpub", "upub", "vpub", "wpkh(", "wsh(", "tr(", "sh(", "pkh(",
        "multi(", "sortedmulti(",
    ] {
        if trimmed.starts_with(prefix) || trimmed.contains(prefix) {
            return true;
        }
    }
    // Also allow a valid Bitcoin address as a single-address watch-only target.
    Address::parse(trimmed).is_ok()
}

/// Validate a hardware wallet watch-only registration payload (never accepts private keys).
pub fn validate_watch_only_impl(params_json: &str) -> Result<String, String> {
    let label = json_opt_str(params_json, "label")?
        .unwrap_or_else(|| "Hardware Wallet".to_string());
    let label = label.trim();
    if label.is_empty() || label.len() > 80 {
        return Err("label must be 1..=80 characters".to_string());
    }

    let signer_kind = json_opt_str(params_json, "signer_kind")?
        .unwrap_or_else(|| "watch_only".to_string())
        .trim()
        .to_ascii_lowercase();
    if !ALLOWED_SIGNER_KINDS.contains(&signer_kind.as_str()) {
        return Err(format!("unsupported signer_kind '{signer_kind}'"));
    }

    let fingerprint = json_opt_str(params_json, "fingerprint")?
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !fingerprint.is_empty()
        && (fingerprint.len() != 8 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(
            "fingerprint must be empty or 8 hex chars (e.g. d34db33f)".to_string(),
        );
    }

    let descriptor = json_opt_str(params_json, "descriptor")?
        .ok_or_else(|| "missing 'descriptor' field".to_string())?;
    let descriptor = descriptor.trim();
    if descriptor.is_empty() || descriptor.len() > 2048 {
        return Err("descriptor / xpub must be 1..=2048 characters".to_string());
    }
    reject_private_key_material(descriptor)?;
    if !looks_like_public_descriptor_or_xpub(descriptor) {
        return Err(
            "descriptor must be a public extended key (xpub/ypub/zpub/tpub), output descriptor (wpkh/tr/sh/pkh), or valid Bitcoin address"
                .to_string(),
        );
    }

    let (net_name, _) = parse_network(json_opt_str(params_json, "network")?)?;

    Ok(format!(
        "{{\"ok\":true,\"label\":\"{}\",\"signer_kind\":\"{}\",\"fingerprint\":\"{}\",\"descriptor\":\"{}\",\"network\":\"{}\",\"watch_only\":true}}",
        json_escape(label),
        json_escape(&signer_kind),
        json_escape(&fingerprint),
        json_escape(descriptor),
        net_name
    ))
}

fn check_not_exodus(addr: &str, role: &str) -> Result<(), String> {
    if addr == EXODUS_MAINNET || addr == EXODUS_TESTNET {
        return Err(format!(
            "SECURITY BLOCK: ExodusAddress ({addr}) cannot be used as {role} in Class C transactions"
        ));
    }
    Ok(())
}

fn parse_bip32_path(path: &str) -> Result<Vec<u32>, String> {
    let trimmed = path.trim();
    let rest = trimmed
        .strip_prefix("m/")
        .or_else(|| trimmed.strip_prefix("M/"))
        .unwrap_or(trimmed);
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in rest.split('/') {
        if out.len() >= 10 {
            return Err("derivation path exceeds max depth (10)".to_string());
        }
        let (num_str, hardened) = if let Some(s) = part
            .strip_suffix('\'')
            .or_else(|| part.strip_suffix('h'))
            .or_else(|| part.strip_suffix('H'))
        {
            (s, true)
        } else {
            (part, false)
        };
        let idx = num_str
            .parse::<u32>()
            .map_err(|_| format!("invalid BIP-32 path segment '{part}'"))?;
        if idx >= 0x8000_0000 {
            return Err(format!("BIP-32 index out of range: '{part}'"));
        }
        out.push(if hardened { idx | 0x8000_0000 } else { idx });
    }
    Ok(out)
}

fn write_psbt_kv(buf: &mut Vec<u8>, key: &[u8], val: &[u8]) {
    write_compact_size(buf, key.len());
    buf.extend_from_slice(key);
    write_compact_size(buf, val.len());
    buf.extend_from_slice(val);
}

fn encode_b64_standard(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if i + 1 < data.len() {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < data.len() {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn decode_b64_standard(input: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return Err("invalid base64 length".to_string());
    }
    let est_len = (clean.len() / 4) * 3;
    if est_len > max_bytes + 3 {
        return Err(format!("base64 payload exceeds {max_bytes} byte limit"));
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(est_len);
    for chunk in clean.chunks_exact(4) {
        let a = val(chunk[0]).ok_or_else(|| "invalid base64 character".to_string())?;
        let b = val(chunk[1]).ok_or_else(|| "invalid base64 character".to_string())?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]).ok_or_else(|| "invalid base64 character".to_string())?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]).ok_or_else(|| "invalid base64 character".to_string())?;
                out.push((c << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return Err("malformed base64 padding".to_string());
        }
        if out.len() > max_bytes {
            return Err(format!("decoded payload exceeds {max_bytes} byte limit"));
        }
    }
    Ok(out)
}

/// Build an unsigned BIP-174 PSBT for a Mastercoin Class C Simple Send compatible with
/// Ledger, Trezor, Coldcard, BitBox02, Jade, Keystone, SeedSigner, Passport, and air-gapped Android.
pub fn build_class_c_psbt_impl(params_json: &str) -> Result<String, String> {
    let (net_name, network) = parse_network(json_opt_str(params_json, "network")?)?;

    let property_id_u64 = json_opt_u64(params_json, "property_id")?
        .ok_or_else(|| "missing 'property_id'".to_string())?;
    let property_id = u32::try_from(property_id_u64)
        .map_err(|_| "property_id out of u32 range".to_string())?;
    if property_id == 0 {
        return Err("property_id must be > 0".to_string());
    }

    let amount_atomic = json_opt_u64(params_json, "amount_atomic")?
        .ok_or_else(|| "missing 'amount_atomic'".to_string())?;
    if amount_atomic == 0 {
        return Err("amount_atomic must be > 0".to_string());
    }

    let recipient_str = json_opt_str(params_json, "recipient")?
        .ok_or_else(|| "missing 'recipient'".to_string())?;
    let recipient_str = recipient_str.trim();
    check_not_exodus(recipient_str, "recipient")?;
    let recipient_addr = Address::parse(recipient_str)
        .map_err(|e| format!("invalid recipient address: {e}"))?;
    if recipient_addr.network != network {
        return Err(format!(
            "recipient address network mismatch (expected {net_name})"
        ));
    }
    let recipient_spk = recipient_addr.script_pubkey();
    let recipient_dust = omni_dust_threshold(&recipient_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
    let recipient_sats = json_opt_u64(params_json, "recipient_sats")?.unwrap_or(recipient_dust);
    if recipient_sats < recipient_dust {
        return Err(format!(
            "recipient_sats ({recipient_sats}) is below Omni dust threshold ({recipient_dust})"
        ));
    }

    let txid_hex = json_opt_str(params_json, "txid")?
        .ok_or_else(|| "missing 'txid'".to_string())?;
    let txid_bytes = hex_decode(txid_hex.trim()).map_err(|_| "invalid hex 'txid'".to_string())?;
    if txid_bytes.len() != 32 {
        return Err("txid must be 32 bytes (64 hex chars)".to_string());
    }
    // Display txid is big-endian; Bitcoin wire OutPoint is internal little-endian.
    let mut prev_hash = [0u8; 32];
    for i in 0..32 {
        prev_hash[i] = txid_bytes[31 - i];
    }

    let vout_u64 = json_opt_u64(params_json, "vout")?
        .ok_or_else(|| "missing 'vout'".to_string())?;
    let vout = u32::try_from(vout_u64).map_err(|_| "vout out of u32 range".to_string())?;

    let input_sats = json_opt_u64(params_json, "input_sats")?
        .ok_or_else(|| "missing 'input_sats'".to_string())?;
    if input_sats == 0 || input_sats > MAX_MONEY_SATS {
        return Err("input_sats out of valid Bitcoin range".to_string());
    }

    let input_spk = if let Some(addr_str) = json_opt_str(params_json, "input_address")? {
        let parsed = Address::parse(addr_str.trim())
            .map_err(|e| format!("invalid input_address: {e}"))?;
        if parsed.network != network {
            return Err(format!("input_address network mismatch (expected {net_name})"));
        }
        parsed.script_pubkey()
    } else if let Some(spk_hex) = json_opt_str(params_json, "input_script_pubkey_hex")? {
        let spk = hex_decode(spk_hex.trim())
            .map_err(|_| "invalid input_script_pubkey_hex".to_string())?;
        if spk.is_empty() || spk.len() > 100 {
            return Err("input_script_pubkey_hex length must be 1..=100 bytes".to_string());
        }
        spk
    } else {
        return Err("must provide either 'input_address' or 'input_script_pubkey_hex'".to_string());
    };

    let prev_tx_bytes: Option<Vec<u8>> = match json_opt_str(params_json, "prev_tx_hex")? {
        Some(raw_hex) => {
            let trimmed = raw_hex.trim();
            if trimmed.is_empty() {
                None
            } else {
                if trimmed.len() > MAX_PREV_TX_BYTES * 2 {
                    return Err(format!(
                        "prev_tx_hex exceeds {MAX_PREV_TX_BYTES} byte limit"
                    ));
                }
                let bytes = hex_decode(trimmed)
                    .map_err(|_| "invalid hex 'prev_tx_hex'".to_string())?;
                let prev_tx = Transaction::deserialize(&bytes)
                    .map_err(|e| format!("failed to parse prev_tx_hex: {e}"))?;
                if prev_tx.txid_hex() != txid_hex.trim().to_ascii_lowercase() {
                    return Err(
                        "prev_tx_hex txid does not match funding UTXO txid".to_string()
                    );
                }
                let prev_out = prev_tx
                    .outputs
                    .get(vout as usize)
                    .ok_or_else(|| "prev_tx_hex has no output at funding UTXO vout".to_string())?;
                if prev_out.value != input_sats || prev_out.script_pubkey != input_spk {
                    return Err(
                        "prev_tx_hex output value or script_pubkey does not match funding UTXO"
                            .to_string(),
                    );
                }
                Some(bytes)
            }
        }
        None => None,
    };

    let segwit = is_native_segwit(&input_spk);
    if !segwit && prev_tx_bytes.is_none() {
        return Err(
            "non-SegWit funding input (e.g. legacy P2PKH 1... or P2SH 3...) requires 'prev_tx_hex' (full previous transaction hex) for BIP-174 hardware-wallet safety (CVE-2020-14199)"
                .to_string(),
        );
    }

    let fee_sats = json_opt_u64(params_json, "fee_sats")?
        .ok_or_else(|| "missing 'fee_sats'".to_string())?;
    if fee_sats == 0 {
        return Err("fee_sats must be > 0".to_string());
    }

    let required = recipient_sats
        .checked_add(fee_sats)
        .ok_or_else(|| "recipient_sats + fee_sats overflow".to_string())?;
    if input_sats < required {
        return Err(format!(
            "insufficient input_sats ({input_sats}) for recipient ({recipient_sats}) + fee ({fee_sats})"
        ));
    }
    let change_sats_raw = input_sats - required;

    // Build Class C OP_RETURN payload (SimpleSend = type 0).
    let payload = OmniPayload::SimpleSend {
        property_id,
        amount: amount_atomic,
    };
    let op_return_script = omni_class_c_script(&payload.encode(), true)
        .map_err(|e| format!("failed to build Class C OP_RETURN script: {e}"))?;

    // CRITICAL CLASS C INVARIANT:
    // vout 0: OP_RETURN (0 sats)
    // vout 1: optional BTC change (if >= dust)
    // highest vout: recipient reference output (ALWAYS last!)
    let mut outputs = vec![TxOut {
        value: 0,
        script_pubkey: op_return_script,
    }];

    let mut actual_change_sats: u64 = 0;
    let mut actual_fee_sats: u64 = fee_sats;

    if let Some(chg_str) = json_opt_str(params_json, "change_address")? {
        let chg_str = chg_str.trim();
        if !chg_str.is_empty() && change_sats_raw > 0 {
            check_not_exodus(chg_str, "change_address")?;
            let chg_addr = Address::parse(chg_str)
                .map_err(|e| format!("invalid change_address: {e}"))?;
            if chg_addr.network != network {
                return Err(format!(
                    "change_address network mismatch (expected {net_name})"
                ));
            }
            let chg_spk = chg_addr.script_pubkey();
            let chg_dust = omni_dust_threshold(&chg_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
            if change_sats_raw >= chg_dust {
                outputs.push(TxOut {
                    value: change_sats_raw,
                    script_pubkey: chg_spk,
                });
                actual_change_sats = change_sats_raw;
            } else {
                actual_fee_sats = fee_sats.saturating_add(change_sats_raw);
            }
        } else {
            actual_fee_sats = fee_sats.saturating_add(change_sats_raw);
        }
    } else {
        actual_fee_sats = fee_sats.saturating_add(change_sats_raw);
    }

    let recipient_vout = outputs.len();
    outputs.push(TxOut {
        value: recipient_sats,
        script_pubkey: recipient_spk,
    });

    let unsigned_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: prev_hash,
                vout,
            },
            script_sig: Vec::new(),
            sequence: DEFAULT_SEQUENCE,
            witness: Vec::new(),
        }],
        outputs: outputs.clone(),
        lock_time: 0,
    };

    let unsigned_tx_bytes = unsigned_tx.serialize_legacy();
    let txid_unsigned = unsigned_tx.txid_hex();

    // Assemble BIP-174 PSBT
    let mut psbt = Vec::with_capacity(unsigned_tx_bytes.len() + 128);
    psbt.extend_from_slice(PSBT_MAGIC);
    // Global map: 0x00 = PSBT_GLOBAL_UNSIGNED_TX
    write_psbt_kv(&mut psbt, &[0x00], &unsigned_tx_bytes);
    psbt.push(0x00); // end global map

    // Input 0 map:
    // - 0x00 = PSBT_IN_NON_WITNESS_UTXO (required for non-SegWit inputs per BIP-174 / CVE-2020-14199)
    // - 0x01 = PSBT_IN_WITNESS_UTXO (native SegWit inputs only; never on legacy non-SegWit inputs)
    if let Some(ref prev_bytes) = prev_tx_bytes {
        write_psbt_kv(&mut psbt, &[0x00], prev_bytes);
    }
    if segwit {
        let mut witness_utxo = Vec::with_capacity(8 + 1 + input_spk.len());
        witness_utxo.extend_from_slice(&input_sats.to_le_bytes());
        write_compact_size(&mut witness_utxo, input_spk.len());
        witness_utxo.extend_from_slice(&input_spk);
        write_psbt_kv(&mut psbt, &[0x01], &witness_utxo);
    }

    // Optional BIP-32 derivation (0x06 || compressed_pubkey_33 -> fingerprint_4 || path_le32*)
    if let (Some(pk_hex), Some(fp_hex), Some(path_str)) = (
        json_opt_str(params_json, "input_pubkey_hex")?,
        json_opt_str(params_json, "master_fingerprint")?,
        json_opt_str(params_json, "derivation_path")?,
    ) {
        let pk = hex_decode(pk_hex.trim()).map_err(|_| "invalid input_pubkey_hex".to_string())?;
        let fp = hex_decode(fp_hex.trim()).map_err(|_| "invalid master_fingerprint".to_string())?;
        if pk.len() != 33 {
            return Err("input_pubkey_hex must be 33-byte compressed pubkey".to_string());
        }
        if fp.len() != 4 {
            return Err("master_fingerprint must be 4 bytes (8 hex chars)".to_string());
        }
        let path_indices = parse_bip32_path(&path_str)?;
        let mut key = Vec::with_capacity(34);
        key.push(0x06);
        key.extend_from_slice(&pk);
        let mut val = Vec::with_capacity(4 + path_indices.len() * 4);
        val.extend_from_slice(&fp);
        for idx in path_indices {
            val.extend_from_slice(&idx.to_le_bytes());
        }
        write_psbt_kv(&mut psbt, &key, &val);
    }

    psbt.push(0x00); // end input 0 map

    // Output maps (empty per BIP-174)
    for _ in &outputs {
        psbt.push(0x00);
    }

    let psbt_b64 = encode_b64_standard(&psbt);
    let psbt_hex = hex_encode(&psbt);

    Ok(format!(
        "{{\"ok\":true,\"network\":\"{net_name}\",\"property_id\":{property_id},\"amount_atomic\":{amount_atomic},\"txid_unsigned\":\"{txid_unsigned}\",\"recipient_vout\":{recipient_vout},\"output_count\":{},\"recipient_sats\":{recipient_sats},\"change_sats\":{actual_change_sats},\"fee_sats\":{actual_fee_sats},\"psbt_base64\":\"{psbt_b64}\",\"psbt_hex\":\"{psbt_hex}\"}}",
        outputs.len()
    ))
}

fn read_psbt_map(raw: &[u8], cursor: &mut usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let mut entries = Vec::new();
    let mut seen_keys = BTreeSet::new();
    loop {
        if *cursor >= raw.len() {
            return Err("unexpected EOF while parsing PSBT map".to_string());
        }
        let key_len = read_compact_size(raw, cursor).map_err(|e| format!("PSBT key_len: {e}"))? as usize;
        if key_len == 0 {
            break;
        }
        if entries.len() >= MAX_PSBT_MAP_ENTRIES {
            return Err("PSBT map exceeds 256 entry limit".to_string());
        }
        if *cursor + key_len > raw.len() {
            return Err("PSBT key truncated".to_string());
        }
        let key = raw[*cursor..*cursor + key_len].to_vec();
        *cursor += key_len;
        if !seen_keys.insert(key.clone()) {
            return Err("duplicate key in PSBT map".to_string());
        }

        let val_len = read_compact_size(raw, cursor).map_err(|e| format!("PSBT val_len: {e}"))? as usize;
        if *cursor + val_len > raw.len() {
            return Err("PSBT value truncated".to_string());
        }
        let val = raw[*cursor..*cursor + val_len].to_vec();
        *cursor += val_len;
        entries.push((key, val));
    }
    Ok(entries)
}

/// Inspect a BIP-174 PSBT (unsigned or hardware-signed), verify Mastercoin Class C payload
/// & output ordering, and report signature status.
pub fn inspect_psbt_impl(params_json: &str) -> Result<String, String> {
    let psbt_b64 = json_opt_str(params_json, "psbt_base64")?
        .ok_or_else(|| "missing 'psbt_base64'".to_string())?;
    let raw = decode_b64_standard(&psbt_b64, MAX_PSBT_DECODED_BYTES)?;
    if raw.len() < 5 || &raw[..5] != PSBT_MAGIC {
        return Err("invalid PSBT magic (expected 'psbt\\xff')".to_string());
    }
    let mut cursor = 5usize;
    let global = read_psbt_map(&raw, &mut cursor)?;
    let unsigned_tx_bytes = global
        .iter()
        .find(|(k, _)| k.as_slice() == [0x00])
        .map(|(_, v)| v.as_slice())
        .ok_or_else(|| "PSBT missing PSBT_GLOBAL_UNSIGNED_TX (0x00)".to_string())?;

    let tx = Transaction::deserialize(unsigned_tx_bytes)
        .map_err(|e| format!("failed to parse unsigned tx in PSBT: {e}"))?;
    if tx.inputs.len() > MAX_PSBT_IO_COUNT || tx.outputs.len() > MAX_PSBT_IO_COUNT {
        return Err("PSBT exceeds 256 inputs/outputs limit".to_string());
    }

    let mut partial_sig_count: usize = 0;
    let mut finalized_count: usize = 0;
    for _ in 0..tx.inputs.len() {
        let in_map = read_psbt_map(&raw, &mut cursor)?;
        let mut has_partial = false;
        let mut has_final = false;
        for (k, _) in &in_map {
            if let Some(&ktype) = k.first() {
                if ktype == 0x02 || ktype == 0x13 {
                    has_partial = true;
                } else if ktype == 0x07 || ktype == 0x08 {
                    has_final = true;
                }
            }
        }
        if has_partial {
            partial_sig_count += 1;
        }
        if has_final {
            finalized_count += 1;
        }
    }
    for _ in 0..tx.outputs.len() {
        let _ = read_psbt_map(&raw, &mut cursor)?;
    }
    if cursor != raw.len() {
        return Err(format!(
            "trailing unexpected bytes in PSBT ({} extra bytes)",
            raw.len() - cursor
        ));
    }

    let is_signed = !tx.inputs.is_empty() && (partial_sig_count > 0 || finalized_count > 0);
    let txid_unsigned = tx.txid_hex();

    // Extract Class C Omni payload if present.
    let mut class_c_detected = false;
    let mut property_id: u32 = 0;
    let mut amount_atomic: u64 = 0;
    if let Some((_op_vout, payload_bytes)) = extract_tx_omni_class_c_payload(&tx) {
        if let Ok(OmniPayload::SimpleSend {
            property_id: pid,
            amount,
        }) = OmniPayload::decode(&payload_bytes)
        {
            class_c_detected = true;
            property_id = pid;
            amount_atomic = amount;
        }
    }

    // Check highest spendable vout is not ExodusAddress.
    let exodus_main_spk = Address::parse(EXODUS_MAINNET).unwrap().script_pubkey();
    let exodus_test_spk = Address::parse(EXODUS_TESTNET).unwrap().script_pubkey();
    let mut recipient_vout: Option<usize> = None;
    let mut recipient_sats: u64 = 0;
    let mut exodus_safe = true;
    for (idx, out) in tx.outputs.iter().enumerate() {
        if out.script_pubkey == exodus_main_spk || out.script_pubkey == exodus_test_spk {
            exodus_safe = false;
        }
        if !out.script_pubkey.starts_with(&[0x6a]) {
            recipient_vout = Some(idx);
            recipient_sats = out.value;
        }
    }

    Ok(format!(
        "{{\"ok\":true,\"txid_unsigned\":\"{txid_unsigned}\",\"input_count\":{},\"output_count\":{},\"partial_sig_count\":{partial_sig_count},\"finalized_count\":{finalized_count},\"is_signed\":{is_signed},\"class_c_detected\":{class_c_detected},\"property_id\":{property_id},\"amount_atomic\":{amount_atomic},\"recipient_vout\":{},\"recipient_sats\":{recipient_sats},\"exodus_safe\":{exodus_safe}}}",
        tx.inputs.len(),
        tx.outputs.len(),
        recipient_vout.map(|v| v.to_string()).unwrap_or_else(|| "null".to_string())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_only_accepts_hw_xpub_and_refuses_secrets() {
        let ok = validate_watch_only_impl(
            r#"{"label":"My Ledger Flex","signer_kind":"ledger","fingerprint":"d34db33f","descriptor":"wpkh([d34db33f/84'/0'/0']xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj/0/*)","network":"mainnet"}"#,
        )
        .expect("valid ledger descriptor");
        assert!(ok.contains("\"watch_only\":true"));
        assert!(ok.contains("\"signer_kind\":\"ledger\""));

        // Android air-gapped signer accepted
        let android = validate_watch_only_impl(
            r#"{"label":"Old Pixel Airgap","signer_kind":"android_airgap","fingerprint":"a1b2c3d4","descriptor":"tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7wf1vwgmPyG2V2y11zY9e4P1T1s8u2Y1f8W4z5q6r7s8t9u0v1w2x3y4z5a6b7c8d9e0f1g2h3i4","network":"signet"}"#,
        )
        .expect("valid android_airgap");
        assert!(android.contains("\"signer_kind\":\"android_airgap\""));

        // Private keys MUST fail closed
        let err_xprv = validate_watch_only_impl(
            r#"{"label":"Bad","signer_kind":"trezor","descriptor":"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"}"#,
        )
        .unwrap_err();
        assert!(err_xprv.contains("refusing private key"), "got: {err_xprv}");

        let err_seed = validate_watch_only_impl(
            r#"{"label":"Bad","signer_kind":"ledger","descriptor":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"}"#,
        )
        .unwrap_err();
        assert!(err_seed.contains("BIP-39"), "got: {err_seed}");
    }

    #[test]
    fn class_c_psbt_roundtrip_enforces_highest_vout_and_blocks_exodus() {
        let txid = "1111111111111111111111111111111111111111111111111111111111111111";
        let built = build_class_c_psbt_impl(&format!(
            r#"{{"network":"mainnet","property_id":31,"amount_atomic":250000000,"recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","txid":"{txid}","vout":0,"input_sats":50000,"input_address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","change_address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","fee_sats":1200,"master_fingerprint":"d34db33f","derivation_path":"m/84'/0'/0'/0/0","input_pubkey_hex":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}}"#
        ))
        .expect("build psbt");
        assert!(built.contains("\"recipient_vout\":2"), "recipient must be highest vout: {built}");
        assert!(built.contains("\"output_count\":3"));

        let b64 = json_opt_str(&built, "psbt_base64").unwrap().unwrap();
        let inspected = inspect_psbt_impl(&format!(r#"{{"psbt_base64":"{b64}"}}"#))
            .expect("inspect psbt");
        assert!(inspected.contains("\"class_c_detected\":true"), "got: {inspected}");
        assert!(inspected.contains("\"property_id\":31"), "got: {inspected}");
        assert!(inspected.contains("\"amount_atomic\":250000000"), "got: {inspected}");
        assert!(inspected.contains("\"recipient_vout\":2"), "got: {inspected}");
        assert!(inspected.contains("\"exodus_safe\":true"), "got: {inspected}");
        assert!(inspected.contains("\"is_signed\":false"), "got: {inspected}");

        // ExodusAddress as recipient MUST be rejected!
        let exodus_err = build_class_c_psbt_impl(&format!(
            r#"{{"network":"mainnet","property_id":1,"amount_atomic":100000000,"recipient":"{EXODUS_MAINNET}","txid":"{txid}","vout":0,"input_sats":50000,"input_address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","fee_sats":1000}}"#
        ))
        .unwrap_err();
        assert!(exodus_err.contains("ExodusAddress"), "got: {exodus_err}");
    }

    #[test]
    fn legacy_p2pkh_enforces_non_witness_utxo_and_prev_tx_match() {
        let boat_prev_tx =
            "01000000011111111111111111111111111111111111111111111111111111111111111111ffffffff0111feffffff0120a10700000000001976a9147680adec8eabcabac676be9e83854ade0bd22cdb88ac00000000";
        let boat_txid = "b626a601da0f25d18e6f6651af5c324f4b0cdb1cc0606970ccf20a0803af6b4b";

        // Missing prev_tx_hex on legacy P2PKH MUST fail closed (CVE-2020-14199).
        let err = build_class_c_psbt_impl(&format!(
            r#"{{"network":"mainnet","property_id":31,"amount_atomic":100000000,"recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","txid":"{boat_txid}","vout":0,"input_sats":500000,"input_address":"1BoatSLRHtKNngkdXEeobR76b53LETtpyT","change_address":"1BoatSLRHtKNngkdXEeobR76b53LETtpyT","fee_sats":1000}}"#
        ))
        .unwrap_err();
        assert!(err.contains("prev_tx_hex") && err.contains("CVE-2020-14199"), "got: {err}");

        // Valid prev_tx_hex emits PSBT_IN_NON_WITNESS_UTXO (0x00) and NOT PSBT_IN_WITNESS_UTXO (0x01).
        let built = build_class_c_psbt_impl(&format!(
            r#"{{"network":"mainnet","property_id":31,"amount_atomic":100000000,"recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","txid":"{boat_txid}","vout":0,"input_sats":500000,"input_address":"1BoatSLRHtKNngkdXEeobR76b53LETtpyT","change_address":"1BoatSLRHtKNngkdXEeobR76b53LETtpyT","fee_sats":1000,"prev_tx_hex":"{boat_prev_tx}"}}"#
        ))
        .expect("legacy p2pkh with prev_tx_hex");
        let b64 = json_opt_str(&built, "psbt_base64").unwrap().unwrap();
        let raw = decode_b64_standard(&b64, MAX_PSBT_DECODED_BYTES).unwrap();
        let mut cur = 5usize;
        let _global = read_psbt_map(&raw, &mut cur).unwrap();
        let in0 = read_psbt_map(&raw, &mut cur).unwrap();
        assert!(in0.iter().any(|(k, _)| k.as_slice() == [0x00]), "missing NON_WITNESS_UTXO");
        assert!(!in0.iter().any(|(k, _)| k.as_slice() == [0x01]), "must not emit WITNESS_UTXO for legacy P2PKH");

        let inspected = inspect_psbt_impl(&format!(r#"{{"psbt_base64":"{b64}"}}"#)).unwrap();
        assert!(inspected.contains("\"recipient_vout\":2"), "got: {inspected}");

        // Wrong txid MUST be rejected.
        let wrong_txid = build_class_c_psbt_impl(&format!(
            r#"{{"network":"mainnet","property_id":31,"amount_atomic":100000000,"recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","txid":"{}","vout":0,"input_sats":500000,"input_address":"1BoatSLRHtKNngkdXEeobR76b53LETtpyT","fee_sats":1000,"prev_tx_hex":"{boat_prev_tx}"}}"#,
            "22".repeat(32)
        ))
        .unwrap_err();
        assert!(wrong_txid.contains("txid does not match"), "got: {wrong_txid}");

        // Wrong input_sats MUST be rejected.
        let wrong_sats = build_class_c_psbt_impl(&format!(
            r#"{{"network":"mainnet","property_id":31,"amount_atomic":100000000,"recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","txid":"{boat_txid}","vout":0,"input_sats":499999,"input_address":"1BoatSLRHtKNngkdXEeobR76b53LETtpyT","fee_sats":1000,"prev_tx_hex":"{boat_prev_tx}"}}"#
        ))
        .unwrap_err();
        assert!(wrong_sats.contains("does not match"), "got: {wrong_sats}");
    }

    #[test]
    fn inspect_rejects_trailing_bytes_and_duplicate_map_keys() {
        let txid = "1111111111111111111111111111111111111111111111111111111111111111";
        let built = build_class_c_psbt_impl(&format!(
            r#"{{"network":"mainnet","property_id":31,"amount_atomic":100000000,"recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","txid":"{txid}","vout":0,"input_sats":50000,"input_address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","fee_sats":1000}}"#
        ))
        .unwrap();
        let b64 = json_opt_str(&built, "psbt_base64").unwrap().unwrap();
        let raw = decode_b64_standard(&b64, MAX_PSBT_DECODED_BYTES).unwrap();

        // Append unexpected trailing byte.
        let mut with_trailing = raw.clone();
        with_trailing.push(0x00);
        let err = inspect_psbt_impl(&format!(
            r#"{{"psbt_base64":"{}"}}"#,
            encode_b64_standard(&with_trailing)
        ))
        .unwrap_err();
        assert!(err.contains("trailing unexpected bytes"), "got: {err}");

        // Duplicate global unsigned tx key (0x00).
        let mut cur = 5usize;
        let global = read_psbt_map(&raw, &mut cur).unwrap();
        let unsigned_tx = &global[0].1;
        let mut dup_psbt = Vec::new();
        dup_psbt.extend_from_slice(PSBT_MAGIC);
        write_psbt_kv(&mut dup_psbt, &[0x00], unsigned_tx);
        write_psbt_kv(&mut dup_psbt, &[0x00], unsigned_tx);
        dup_psbt.push(0x00);
        dup_psbt.extend_from_slice(&raw[cur..]);
        let dup_err = inspect_psbt_impl(&format!(
            r#"{{"psbt_base64":"{}"}}"#,
            encode_b64_standard(&dup_psbt)
        ))
        .unwrap_err();
        assert!(dup_err.contains("duplicate key"), "got: {dup_err}");
    }
}
