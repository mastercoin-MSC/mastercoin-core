//! Hardware Wallet (Trezor, Ledger, Coldcard, BitBox02, Jade, Keystone, SeedSigner, Passport)
//! and Universal Air-Gapped BIP-174 PSBT / Watch-Only support for `mastercoin-desktop`.
//!
//! Zero external crates (`std`-only). Security invariants:
//! - Strict Bitcoin Class C output ordering: `OP_RETURN` first, optional BTC change second,
//!   recipient reference output ALWAYS highest `vout` (never misroutes tokens to change).
//! - Explicit refusal of `ExodusAddress` (`1EXoDus...` / `mpexoDu...`) as recipient/change.
//! - Watch-Only store strictly rejects private keys (`xprv`/`tprv`/`mscseed1`/etc.).
//! - All `hwi` invocations use strict `Command` argv arrays (never a shell) with validated
//!   device types, 8-hex fingerprints, and pre-parsed BIP-174 PSBTs.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::dust::{omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::payload::OmniPayload;
use mastercoin_wire::script::{extract_tx_omni_class_c_payload, omni_class_c_script};
use mastercoin_wire::tx::{
    read_compact_size, write_compact_size, OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE,
    MAX_MONEY_SATS,
};

use crate::ux::{encode_b64_standard, escape_json};

const PSBT_MAGIC: &[u8; 5] = b"psbt\xff";
const MAX_PSBT_DECODED_BYTES: usize = 65_536;
const MAX_WATCH_ONLY_WALLETS: usize = 64;

const EXODUS_MAINNET: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const EXODUS_TESTNET: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";

/// Allowed HWI USB device type names (strict allowlist).
const ALLOWED_HWI_TYPES: &[&str] = &[
    "trezor",
    "ledger",
    "coldcard",
    "bitbox02",
    "jade",
    "keepkey",
    "digitalbitbox",
];

/// Supported hardware / external signer labels for Watch-Only wallets.
const ALLOWED_SIGNER_KINDS: &[&str] = &[
    "trezor",
    "ledger",
    "coldcard",
    "bitbox02",
    "jade",
    "keystone",
    "seedsigner",
    "passport",
    "sparrow",
    "watch_only",
];

/// A watch-only hardware wallet or descriptor entry (never stores private keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchOnlyWallet {
    pub id: String,
    pub label: String,
    pub signer_kind: String,
    pub fingerprint: String,
    pub descriptor: String,
    pub network: String,
}

/// Thread-safe Watch-Only / Hardware Wallet directory for the desktop session.
#[derive(Debug, Default)]
pub struct WatchOnlyStore {
    wallets: Mutex<Vec<WatchOnlyWallet>>,
}

impl WatchOnlyStore {
    pub fn new() -> Self {
        Self {
            wallets: Mutex::new(Vec::new()),
        }
    }

    pub fn list(&self) -> Vec<WatchOnlyWallet> {
        self.wallets
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn upsert(&self, entry: WatchOnlyWallet) -> Result<WatchOnlyWallet, String> {
        let label = entry.label.trim();
        if label.is_empty() || label.len() > 80 {
            return Err("wallet label must be 1..=80 characters".to_string());
        }
        let kind = entry.signer_kind.trim().to_ascii_lowercase();
        if !ALLOWED_SIGNER_KINDS.contains(&kind.as_str()) {
            return Err(format!("unsupported signer_kind '{}'", kind));
        }
        let fp = entry.fingerprint.trim().to_ascii_lowercase();
        if !fp.is_empty() && (fp.len() != 8 || !fp.bytes().all(|b| b.is_ascii_hexdigit())) {
            return Err("master fingerprint must be empty or 8 hex chars (e.g. d34db33f)".to_string());
        }
        let desc = entry.descriptor.trim();
        if desc.is_empty() || desc.len() > 2048 {
            return Err("descriptor / xpub must be 1..=2048 characters".to_string());
        }
        reject_private_key_material(desc)?;

        let net = crate::normalize_desktop_network(&entry.network)?.to_string();
        let id = if entry.id.trim().is_empty() {
            slug_id(label)
        } else {
            slug_id(&entry.id)
        };
        let norm = WatchOnlyWallet {
            id: id.clone(),
            label: label.to_string(),
            signer_kind: kind,
            fingerprint: fp,
            descriptor: desc.to_string(),
            network: net,
        };

        let mut guard = self
            .wallets
            .lock()
            .map_err(|_| "watch-only store lock poisoned".to_string())?;
        if guard.len() >= MAX_WATCH_ONLY_WALLETS && !guard.iter().any(|w| w.id == id) {
            return Err(format!("watch-only limit ({}) reached", MAX_WATCH_ONLY_WALLETS));
        }
        if let Some(existing) = guard.iter_mut().find(|w| w.id == id) {
            *existing = norm.clone();
        } else {
            guard.push(norm.clone());
        }
        Ok(norm)
    }

    pub fn delete(&self, id: &str) -> bool {
        let Ok(mut guard) = self.wallets.lock() else {
            return false;
        };
        let before = guard.len();
        guard.retain(|w| w.id != id);
        guard.len() < before
    }

    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .list()
            .into_iter()
            .map(|w| {
                format!(
                    "{{\"id\":\"{}\",\"label\":\"{}\",\"signer_kind\":\"{}\",\"fingerprint\":\"{}\",\"descriptor\":\"{}\",\"network\":\"{}\"}}",
                    escape_json(&w.id),
                    escape_json(&w.label),
                    escape_json(&w.signer_kind),
                    escape_json(&w.fingerprint),
                    escape_json(&w.descriptor),
                    escape_json(&w.network),
                )
            })
            .collect();
        format!("{{\"ok\":true,\"wallets\":[{}]}}", items.join(","))
    }
}

/// Refuses strings that look like private keys, WIF keys, or recovery seeds so watch-only inputs
/// never accidentally ingest secrets.
pub fn reject_private_key_material(input: &str) -> Result<(), String> {
    let lower = input.to_ascii_lowercase();
    for forbidden in [
        "xprv", "yprv", "zprv", "tprv", "uprv", "vprv", "mscseed1", "mnemonic", "seed_hex",
    ] {
        if lower.contains(forbidden) {
            return Err(format!(
                "refusing private key material ('{}') in watch-only descriptor — export your public xpub/descriptor instead",
                forbidden
            ));
        }
    }
    // Reject raw Base58 WIF private keys (uncompressed 51-char 5.../9... or compressed 52-char K.../L.../c...).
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
    // Reject valid 12/15/18/21/24-word BIP-39 recovery phrases.
    if mastercoin_wire::bip39::mnemonic_to_entropy(input).is_ok() {
        return Err(
            "refusing BIP-39 recovery phrase in watch-only descriptor — never paste seed words here"
                .to_string(),
        );
    }
    Ok(())
}

fn looks_like_wif_key(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    let wif_shape = match bytes.len() {
        51 => matches!(bytes[0], b'5' | b'9'),
        52 => matches!(bytes[0], b'K' | b'L' | b'c'),
        _ => false,
    };
    if !wif_shape {
        return false;
    }
    bytes.iter().all(|b| {
        matches!(
            b,
            b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
        )
    })
}

/// Validates that raw HWI stdout is a strictly well-formed JSON object (or array when
/// `expect_array` is true) with bounded nesting depth before splicing it into our JSON response.
pub fn validate_hwi_json_output(raw: &str, expect_array: bool) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 262_144 {
        return Err("HWI returned empty or oversized JSON output".to_string());
    }
    let bytes = trimmed.as_bytes();
    let expected_first = if expect_array { b'[' } else { b'{' };
    if bytes[0] != expected_first {
        return Err(format!(
            "HWI returned unexpected JSON root (expected '{}')",
            expected_first as char
        ));
    }
    let mut pos = 0usize;
    parse_json_value(bytes, &mut pos, 0)?;
    skip_json_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err("HWI returned trailing non-JSON data".to_string());
    }
    Ok(trimmed.to_string())
}

fn skip_json_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\r' | b'\n') {
        *pos += 1;
    }
}

fn parse_json_value(b: &[u8], pos: &mut usize, depth: usize) -> Result<(), String> {
    if depth > 32 {
        return Err("HWI JSON nesting too deep".to_string());
    }
    skip_json_ws(b, pos);
    if *pos >= b.len() {
        return Err("unexpected end of HWI JSON".to_string());
    }
    match b[*pos] {
        b'{' => {
            *pos += 1;
            skip_json_ws(b, pos);
            if *pos < b.len() && b[*pos] == b'}' {
                *pos += 1;
                return Ok(());
            }
            loop {
                skip_json_ws(b, pos);
                parse_json_string(b, pos)?;
                skip_json_ws(b, pos);
                if *pos >= b.len() || b[*pos] != b':' {
                    return Err("expected ':' in HWI JSON object".to_string());
                }
                *pos += 1;
                parse_json_value(b, pos, depth + 1)?;
                skip_json_ws(b, pos);
                if *pos < b.len() && b[*pos] == b',' {
                    *pos += 1;
                } else if *pos < b.len() && b[*pos] == b'}' {
                    *pos += 1;
                    return Ok(());
                } else {
                    return Err("expected ',' or '}' in HWI JSON object".to_string());
                }
            }
        }
        b'[' => {
            *pos += 1;
            skip_json_ws(b, pos);
            if *pos < b.len() && b[*pos] == b']' {
                *pos += 1;
                return Ok(());
            }
            loop {
                parse_json_value(b, pos, depth + 1)?;
                skip_json_ws(b, pos);
                if *pos < b.len() && b[*pos] == b',' {
                    *pos += 1;
                } else if *pos < b.len() && b[*pos] == b']' {
                    *pos += 1;
                    return Ok(());
                } else {
                    return Err("expected ',' or ']' in HWI JSON array".to_string());
                }
            }
        }
        b'"' => parse_json_string(b, pos),
        b't' => {
            if b[*pos..].starts_with(b"true") {
                *pos += 4;
                Ok(())
            } else {
                Err("invalid literal in HWI JSON".to_string())
            }
        }
        b'f' => {
            if b[*pos..].starts_with(b"false") {
                *pos += 5;
                Ok(())
            } else {
                Err("invalid literal in HWI JSON".to_string())
            }
        }
        b'n' => {
            if b[*pos..].starts_with(b"null") {
                *pos += 4;
                Ok(())
            } else {
                Err("invalid literal in HWI JSON".to_string())
            }
        }
        b'-' | b'0'..=b'9' => parse_json_number(b, pos),
        _ => Err("unexpected token in HWI JSON".to_string()),
    }
}

fn parse_json_string(b: &[u8], pos: &mut usize) -> Result<(), String> {
    if *pos >= b.len() || b[*pos] != b'"' {
        return Err("expected '\"' in HWI JSON".to_string());
    }
    *pos += 1;
    while *pos < b.len() {
        match b[*pos] {
            b'"' => {
                *pos += 1;
                return Ok(());
            }
            b'\\' => {
                *pos += 1;
                if *pos >= b.len() {
                    return Err("unterminated escape in HWI JSON string".to_string());
                }
                match b[*pos] {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => *pos += 1,
                    b'u' => {
                        if *pos + 5 > b.len()
                            || !b[*pos + 1..*pos + 5].iter().all(|c| c.is_ascii_hexdigit())
                        {
                            return Err("invalid \\u escape in HWI JSON string".to_string());
                        }
                        *pos += 5;
                    }
                    _ => return Err("invalid escape in HWI JSON string".to_string()),
                }
            }
            0x00..=0x1f => return Err("unescaped control byte in HWI JSON string".to_string()),
            _ => *pos += 1,
        }
    }
    Err("unterminated HWI JSON string".to_string())
}

fn parse_json_number(b: &[u8], pos: &mut usize) -> Result<(), String> {
    if *pos < b.len() && b[*pos] == b'-' {
        *pos += 1;
    }
    if *pos >= b.len() || !b[*pos].is_ascii_digit() {
        return Err("invalid number in HWI JSON".to_string());
    }
    if b[*pos] == b'0' {
        *pos += 1;
    } else {
        while *pos < b.len() && b[*pos].is_ascii_digit() {
            *pos += 1;
        }
    }
    if *pos < b.len() && b[*pos] == b'.' {
        *pos += 1;
        if *pos >= b.len() || !b[*pos].is_ascii_digit() {
            return Err("invalid fraction in HWI JSON number".to_string());
        }
        while *pos < b.len() && b[*pos].is_ascii_digit() {
            *pos += 1;
        }
    }
    if *pos < b.len() && matches!(b[*pos], b'e' | b'E') {
        *pos += 1;
        if *pos < b.len() && matches!(b[*pos], b'+' | b'-') {
            *pos += 1;
        }
        if *pos >= b.len() || !b[*pos].is_ascii_digit() {
            return Err("invalid exponent in HWI JSON number".to_string());
        }
        while *pos < b.len() && b[*pos].is_ascii_digit() {
            *pos += 1;
        }
    }
    Ok(())
}

fn slug_id(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == '-' || ch == '_' || ch == ' ') && !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "hw-wallet".to_string()
    } else {
        trimmed
    }
}

/// Locates Bitcoin Core's `hwi` CLI (`PATH`, Homebrew on macOS, or `~/.local/bin/hwi`).
pub fn find_hwi_binary() -> Option<PathBuf> {
    #[cfg(windows)]
    let bin_name = "hwi.exe";
    #[cfg(not(windows))]
    let bin_name = "hwi";

    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    #[cfg(unix)]
    {
        for p in ["/opt/homebrew/bin/hwi", "/usr/local/bin/hwi", "/usr/bin/hwi"] {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Some(path);
            }
        }
        if let Some(home) = crate::supervisor::user_home_dir() {
            let local_bin = home.join(".local").join("bin").join("hwi");
            if local_bin.is_file() {
                return Some(local_bin);
            }
        }
    }

    #[cfg(windows)]
    {
        if let Some(home) = crate::supervisor::user_home_dir() {
            for rel in [
                ".local\\bin\\hwi.exe",
                "AppData\\Roaming\\Python\\Scripts\\hwi.exe",
            ] {
                let p = home.join(rel);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn hwi_chain_arg(network: &str) -> &'static str {
    match network.to_ascii_lowercase().as_str() {
        "mainnet" | "main" => "main",
        "signet" => "signet",
        "testnet" | "test" => "test",
        _ => "regtest",
    }
}

pub fn validate_hwi_device_type(dev_type: &str) -> Result<String, String> {
    let lower = dev_type.trim().to_ascii_lowercase();
    if !ALLOWED_HWI_TYPES.contains(&lower.as_str()) {
        return Err(format!(
            "unsupported hardware wallet type '{}' (supported USB types: trezor, ledger, coldcard, bitbox02, jade, keepkey)",
            dev_type
        ));
    }
    Ok(lower)
}

pub fn validate_fingerprint_hex(fp: &str) -> Result<String, String> {
    let lower = fp.trim().to_ascii_lowercase();
    if lower.len() != 8 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("fingerprint must be exactly 8 hex characters".to_string());
    }
    Ok(lower)
}

/// Enumerates connected USB hardware wallets via `hwi enumerate`.
pub fn enumerate_hwi_devices(network: &str) -> Result<(bool, String), String> {
    let Some(hwi_bin) = find_hwi_binary() else {
        return Ok((false, "[]".to_string()));
    };
    let chain = hwi_chain_arg(network);
    let out = Command::new(&hwi_bin)
        .args(["--chain", chain, "enumerate"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("failed to run hwi enumerate: {}", e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("hwi enumerate failed: {}", stderr.trim()));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let validated = validate_hwi_json_output(&stdout, true)?;
    Ok((true, validated))
}

/// Requests watch-only descriptors from a plugged-in USB hardware wallet via `hwi getdescriptors`.
pub fn hwi_get_descriptors(
    network: &str,
    device_type: &str,
    fingerprint: &str,
) -> Result<String, String> {
    let Some(hwi_bin) = find_hwi_binary() else {
        return Err("HWI CLI is not installed (install with: pipx install hwi)".to_string());
    };
    let dev = validate_hwi_device_type(device_type)?;
    let fp = validate_fingerprint_hex(fingerprint)?;
    let chain = hwi_chain_arg(network);
    let out = Command::new(&hwi_bin)
        .args(["--chain", chain, "-t", &dev, "-f", &fp, "getdescriptors"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("failed to run hwi getdescriptors: {}", e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("hwi getdescriptors failed: {}", stderr.trim()));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    validate_hwi_json_output(&stdout, false)
}

/// Signs a validated BIP-174 PSBT using a plugged-in USB hardware wallet via `hwi --stdin`
/// (passes `signtx <psbt>` over stdin instead of CLI argv to keep PSBTs out of `ps` and OS ARG_MAX).
pub fn hwi_sign_psbt(
    network: &str,
    device_type: &str,
    fingerprint: &str,
    psbt_base64: &str,
) -> Result<String, String> {
    let Some(hwi_bin) = find_hwi_binary() else {
        return Err(
            "HWI CLI is not installed — use Air-Gapped PSBT Export (.psbt / QR) or install HWI (pipx install hwi)"
                .to_string(),
        );
    };
    let dev = validate_hwi_device_type(device_type)?;
    let fp = validate_fingerprint_hex(fingerprint)?;
    let psbt_clean = psbt_base64.trim();
    if psbt_clean.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return Err("PSBT must not contain whitespace or control characters".to_string());
    }
    // Always validate PSBT structure before passing to hardware signer.
    let _ = inspect_psbt_base64(psbt_clean)?;
    let chain = hwi_chain_arg(network);
    let mut child = Command::new(&hwi_bin)
        .args(["--chain", chain, "-t", &dev, "-f", &fp, "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch hwi signtx: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        let line = format!("signtx {}\n", psbt_clean);
        stdin
            .write_all(line.as_bytes())
            .map_err(|e| format!("failed to write PSBT to hwi stdin: {}", e))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed to wait on hwi signtx: {}", e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("hwi signtx failed: {}", stderr.trim()));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    validate_hwi_json_output(&stdout, false)
}

/// Parameters for building an unsigned Mastercoin Class C BIP-174 PSBT.
#[derive(Debug, Clone)]
pub struct ClassCPsbtBuildRequest {
    pub network: String,
    pub input_txid: String,
    pub input_vout: u32,
    pub input_value_sats: u64,
    pub input_address: String,
    pub recipient_address: String,
    pub change_address: String,
    pub property_id: u32,
    pub amount_atomic: u64,
    pub fee_sats: u64,
}

/// Result of building an unsigned Mastercoin Class C BIP-174 PSBT.
#[derive(Debug, Clone)]
pub struct ClassCPsbtBuilt {
    pub psbt_base64: String,
    pub unsigned_tx_hex: String,
    pub recipient_vout: usize,
    pub recipient_dust_sats: u64,
    pub change_sats: u64,
    pub fee_sats: u64,
    pub op_return_hex: String,
}

fn is_exodus_address(addr: &str) -> bool {
    let trimmed = addr.trim();
    trimmed == EXODUS_MAINNET || trimmed == EXODUS_TESTNET
}

fn expected_wire_network(desktop_network: &str) -> Result<Network, String> {
    Network::from_str_name(desktop_network).map_err(|e| format!("invalid network: {}", e))
}

fn write_psbt_kv(out: &mut Vec<u8>, key: &[u8], val: &[u8]) {
    write_compact_size(out, key.len());
    out.extend_from_slice(key);
    write_compact_size(out, val.len());
    out.extend_from_slice(val);
}

/// Builds a spec-compliant BIP-174 unsigned PSBT carrying an Omni/Mastercoin Class C Simple Send.
///
/// Guarantees:
/// - `vout 0` = `OP_RETURN` Class C payload (0 sats)
/// - `vout 1` (optional) = BTC change output
/// - **highest `vout`** = Recipient dust output (so `omnicored` never misroutes tokens to change)
/// - Refuses `ExodusAddress` and cross-network addresses
/// - Populates `PSBT_IN_WITNESS_UTXO` (key `0x01`) so Trezor/Ledger/Coldcard/SeedSigner can verify fee & input value
pub fn build_class_c_simple_send_psbt(
    req: &ClassCPsbtBuildRequest,
) -> Result<ClassCPsbtBuilt, String> {
    let expected_net = expected_wire_network(&req.network)?;
    if req.property_id == 0 {
        return Err("property_id must be >= 1 (e.g. 1 for MSC)".to_string());
    }
    if req.amount_atomic == 0 || req.amount_atomic > i64::MAX as u64 {
        return Err("amount_atomic must be in 1..=i64::MAX".to_string());
    }
    if req.input_value_sats == 0 || req.input_value_sats > MAX_MONEY_SATS {
        return Err("input_value_sats out of range".to_string());
    }
    if req.fee_sats == 0 || req.fee_sats >= req.input_value_sats {
        return Err("fee_sats must be > 0 and less than input_value_sats".to_string());
    }
    if is_exodus_address(&req.recipient_address) {
        return Err("refusing ExodusAddress as Class C recipient (would misroute tokens)".to_string());
    }
    if is_exodus_address(&req.change_address) {
        return Err("refusing ExodusAddress as change address".to_string());
    }

    let outpoint = OutPoint::from_display_hex(req.input_txid.trim(), req.input_vout)
        .map_err(|e| format!("invalid input_txid: {}", e))?;
    let input_addr = Address::parse(req.input_address.trim())
        .map_err(|e| format!("invalid input_address: {}", e))?;
    let recip_addr = Address::parse(req.recipient_address.trim())
        .map_err(|e| format!("invalid recipient_address: {}", e))?;
    let change_addr = Address::parse(req.change_address.trim())
        .map_err(|e| format!("invalid change_address: {}", e))?;

    for (label, parsed) in [
        ("input_address", &input_addr),
        ("recipient_address", &recip_addr),
        ("change_address", &change_addr),
    ] {
        if parsed.network != expected_net {
            return Err(format!(
                "{} network mismatch: expected {:?} for desktop --network {}",
                label, expected_net, req.network
            ));
        }
    }

    let payload = OmniPayload::SimpleSend {
        property_id: req.property_id,
        amount: req.amount_atomic,
    };
    let op_return_spk = omni_class_c_script(&payload.encode(), true)
        .map_err(|e| format!("failed to build Class C OP_RETURN: {}", e))?;
    let recip_spk = recip_addr.script_pubkey();
    let change_spk = change_addr.script_pubkey();
    let input_spk = input_addr.script_pubkey();

    let recip_dust = omni_dust_threshold(&recip_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
    let change_dust = omni_dust_threshold(&change_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);

    let needed = recip_dust
        .checked_add(req.fee_sats)
        .ok_or_else(|| "fee + dust overflow".to_string())?;
    if req.input_value_sats < needed {
        return Err(format!(
            "input UTXO ({} sats) is smaller than recipient dust ({} sats) + fee ({} sats)",
            req.input_value_sats, recip_dust, req.fee_sats
        ));
    }

    let raw_change = req.input_value_sats - needed;
    let (change_sats, effective_fee) = if raw_change >= change_dust {
        (raw_change, req.fee_sats)
    } else {
        // Absorb sub-dust remainder into miner fee rather than creating an unspendable dust output.
        (0, req.fee_sats + raw_change)
    };

    // CRITICAL Class C invariant: OP_RETURN first, optional change second, recipient ALWAYS LAST (highest vout).
    let mut outputs = Vec::with_capacity(3);
    outputs.push(TxOut {
        value: 0,
        script_pubkey: op_return_spk.clone(),
    });
    if change_sats > 0 {
        outputs.push(TxOut {
            value: change_sats,
            script_pubkey: change_spk,
        });
    }
    let recipient_vout = outputs.len();
    outputs.push(TxOut {
        value: recip_dust,
        script_pubkey: recip_spk,
    });

    let unsigned_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: outpoint,
            script_sig: Vec::new(),
            sequence: DEFAULT_SEQUENCE,
            witness: Vec::new(),
        }],
        outputs,
        lock_time: 0,
    };
    let unsigned_tx_bytes = unsigned_tx.serialize_legacy();

    // Serialize BIP-174 PSBT v0:
    // magic ("psbt\xff")
    // global map: key 0x00 = unsigned tx, terminator 0x00
    // input[0] map: key 0x01 = witness_utxo (8-byte LE value + compact_size + scriptPubKey), terminator 0x00
    // output[i] maps: empty, terminator 0x00 each
    let mut psbt = Vec::with_capacity(unsigned_tx_bytes.len() + 128);
    psbt.extend_from_slice(PSBT_MAGIC);

    // Global map
    write_psbt_kv(&mut psbt, &[0x00], &unsigned_tx_bytes);
    psbt.push(0x00);

    // Input 0 map: PSBT_IN_WITNESS_UTXO (0x01)
    let mut witness_utxo = Vec::with_capacity(8 + 5 + input_spk.len());
    witness_utxo.extend_from_slice(&req.input_value_sats.to_le_bytes());
    write_compact_size(&mut witness_utxo, input_spk.len());
    witness_utxo.extend_from_slice(&input_spk);
    write_psbt_kv(&mut psbt, &[0x01], &witness_utxo);
    psbt.push(0x00);

    // Output maps (one empty map per output)
    for _ in 0..unsigned_tx.outputs.len() {
        psbt.push(0x00);
    }

    Ok(ClassCPsbtBuilt {
        psbt_base64: encode_b64_standard(&psbt),
        unsigned_tx_hex: mastercoin_wire::hex::encode(&unsigned_tx_bytes),
        recipient_vout,
        recipient_dust_sats: recip_dust,
        change_sats,
        fee_sats: effective_fee,
        op_return_hex: mastercoin_wire::hex::encode(&op_return_spk),
    })
}

/// Summary of an inspected BIP-174 PSBT (unsigned or signed by a hardware wallet).
#[derive(Debug, Clone)]
pub struct PsbtInspection {
    pub txid: String,
    pub total_inputs: usize,
    pub signed_inputs: usize,
    pub finalized_inputs: usize,
    pub is_fully_signed: bool,
    pub output_count: usize,
    pub total_output_sats: u64,
    pub omni_summary: String,
    pub omni_property_id: Option<u32>,
    pub omni_amount_atomic: Option<u64>,
    pub recipient_vout: Option<usize>,
    pub warnings: Vec<String>,
}

/// Decodes standard Base64 (ignoring ASCII whitespace) with a strict byte cap.
pub fn decode_b64_standard(input: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut cleaned = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        cleaned.push(b);
    }
    if cleaned.is_empty() || cleaned.len() % 4 != 0 {
        return Err("invalid base64 length".to_string());
    }
    let est = (cleaned.len() / 4) * 3;
    if est > max_bytes + 3 {
        return Err(format!("base64 payload exceeds {} byte cap", max_bytes));
    }
    let val = |c: u8| -> Result<u8, String> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 character".to_string()),
        }
    };
    let mut out = Vec::with_capacity(est);
    for (idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let last = idx + 1 == cleaned.len() / 4;
        let pad = if chunk[3] == b'=' {
            if chunk[2] == b'=' { 2 } else { 1 }
        } else {
            0
        };
        if pad > 0 && !last {
            return Err("unexpected base64 padding before end".to_string());
        }
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if pad == 2 { 0 } else { val(chunk[2])? };
        let d = if pad >= 1 { 0 } else { val(chunk[3])? };
        out.push((a << 2) | (b >> 4));
        if pad < 2 {
            out.push((b << 4) | (c >> 2));
        }
        if pad == 0 {
            out.push((c << 6) | d);
        }
        if out.len() > max_bytes {
            return Err(format!("decoded payload exceeds {} byte cap", max_bytes));
        }
    }
    Ok(out)
}

fn read_psbt_map(data: &[u8], pos: &mut usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let mut entries = Vec::new();
    loop {
        if *pos >= data.len() {
            return Err("unexpected EOF while reading PSBT map".to_string());
        }
        let key_len = read_compact_size(data, pos).map_err(|e| format!("PSBT key len: {}", e))?;
        if key_len == 0 {
            break;
        }
        if entries.len() >= 1024 || key_len > MAX_PSBT_DECODED_BYTES {
            return Err("PSBT map exceeds entry/key limit".to_string());
        }
        let key_end = pos.checked_add(key_len).ok_or("PSBT offset overflow")?;
        if key_end > data.len() {
            return Err("PSBT key truncated".to_string());
        }
        let key = data[*pos..key_end].to_vec();
        *pos = key_end;

        let val_len = read_compact_size(data, pos).map_err(|e| format!("PSBT val len: {}", e))?;
        if val_len > MAX_PSBT_DECODED_BYTES {
            return Err("PSBT value exceeds size limit".to_string());
        }
        let val_end = pos.checked_add(val_len).ok_or("PSBT offset overflow")?;
        if val_end > data.len() {
            return Err("PSBT value truncated".to_string());
        }
        let val = data[*pos..val_end].to_vec();
        *pos = val_end;
        entries.push((key, val));
    }
    Ok(entries)
}

/// Parses and audits any BIP-174 PSBT (base64), verifying structure, signature progress,
/// and any embedded Omni/Mastercoin Class C payload.
pub fn inspect_psbt_base64(psbt_b64: &str) -> Result<PsbtInspection, String> {
    let raw = decode_b64_standard(psbt_b64, MAX_PSBT_DECODED_BYTES)?;
    if raw.len() < PSBT_MAGIC.len() || &raw[..5] != PSBT_MAGIC {
        return Err("invalid PSBT magic header (expected BIP-174 base64 starting with 'cHNidP8')".to_string());
    }
    let mut pos = 5usize;
    let global_map = read_psbt_map(&raw, &mut pos)?;
    let unsigned_tx_bytes = global_map
        .iter()
        .find(|(k, _)| k.as_slice() == [0x00])
        .map(|(_, v)| v.as_slice())
        .ok_or_else(|| "PSBT missing global unsigned transaction (key 0x00)".to_string())?;

    let tx = Transaction::deserialize(unsigned_tx_bytes)
        .map_err(|e| format!("invalid unsigned transaction inside PSBT: {}", e))?;

    let mut signed_inputs = 0usize;
    let mut finalized_inputs = 0usize;
    for _ in 0..tx.inputs.len() {
        let in_map = read_psbt_map(&raw, &mut pos)?;
        let has_final = in_map
            .iter()
            .any(|(k, _)| k.first() == Some(&0x07) || k.first() == Some(&0x08));
        let has_sig = has_final
            || in_map
                .iter()
                .any(|(k, _)| k.first() == Some(&0x02) || k.first() == Some(&0x13));
        if has_final {
            finalized_inputs += 1;
        }
        if has_sig {
            signed_inputs += 1;
        }
    }
    for _ in 0..tx.outputs.len() {
        let _ = read_psbt_map(&raw, &mut pos)?;
    }

    let mut warnings = Vec::new();
    let total_output_sats: u64 = tx.outputs.iter().map(|o| o.value).sum();

    // Find highest-vout spendable output (Class C recipient rule)
    let recipient_vout = tx
        .outputs
        .iter()
        .enumerate()
        .rev()
        .find(|(_, o)| !o.script_pubkey.is_empty() && o.script_pubkey[0] != 0x6a)
        .map(|(i, _)| i);

    let (omni_summary, omni_property_id, omni_amount_atomic) =
        match extract_tx_omni_class_c_payload(&tx) {
            Some((_vout, payload_bytes)) => match OmniPayload::decode(&payload_bytes) {
                Ok(OmniPayload::SimpleSend {
                    property_id,
                    amount,
                }) => (
                    format!(
                        "Mastercoin Class C Simple Send: property #{} amount {} base units",
                        property_id, amount
                    ),
                    Some(property_id),
                    Some(amount),
                ),
                Ok(other) => (
                    format!("Mastercoin Class C payload: {:?}", other),
                    None,
                    None,
                ),
                Err(_) => (
                    format!("Mastercoin Class C raw payload ({} bytes)", payload_bytes.len()),
                    None,
                    None,
                ),
            },
            None => ("Standard Bitcoin PSBT (no Mastercoin OP_RETURN detected)".to_string(), None, None),
        };

    if tx.outputs.len() >= 2 && recipient_vout != Some(tx.outputs.len() - 1) {
        warnings.push(
            "Highest-vout output is OP_RETURN — verify Class C recipient ordering before signing."
                .to_string(),
        );
    }

    let total_inputs = tx.inputs.len();
    Ok(PsbtInspection {
        txid: tx.txid_hex(),
        total_inputs,
        signed_inputs,
        finalized_inputs,
        is_fully_signed: total_inputs > 0 && signed_inputs == total_inputs,
        output_count: tx.outputs.len(),
        total_output_sats,
        omni_summary,
        omni_property_id,
        omni_amount_atomic,
        recipient_vout,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_inspect_class_c_psbt_places_recipient_at_highest_vout() {
        // Testnet/Signet P2WPKH addresses
        let in_addr = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
        let recip_addr = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7";
        let change_addr = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

        let req = ClassCPsbtBuildRequest {
            network: "signet".to_string(),
            input_txid: "11".repeat(32),
            input_vout: 0,
            input_value_sats: 100_000,
            input_address: in_addr.to_string(),
            recipient_address: recip_addr.to_string(),
            change_address: change_addr.to_string(),
            property_id: 1,
            amount_atomic: 250_000_000,
            fee_sats: 1_000,
        };
        let built = build_class_c_simple_send_psbt(&req).unwrap();
        assert!(built.psbt_base64.starts_with("cHNidP8"));
        // Output 0 = OP_RETURN, Output 1 = change, Output 2 = recipient (highest vout!)
        assert_eq!(built.recipient_vout, 2);
        assert!(built.change_sats > 0);

        let info = inspect_psbt_base64(&built.psbt_base64).unwrap();
        assert_eq!(info.total_inputs, 1);
        assert_eq!(info.signed_inputs, 0);
        assert!(!info.is_fully_signed);
        assert_eq!(info.output_count, 3);
        assert_eq!(info.omni_property_id, Some(1));
        assert_eq!(info.omni_amount_atomic, Some(250_000_000));
        assert_eq!(info.recipient_vout, Some(2));
        assert!(info.warnings.is_empty());
    }

    #[test]
    fn class_c_psbt_rejects_exodus_and_cross_network() {
        let base = ClassCPsbtBuildRequest {
            network: "mainnet".to_string(),
            input_txid: "22".repeat(32),
            input_vout: 1,
            input_value_sats: 50_000,
            input_address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
            recipient_address: EXODUS_MAINNET.to_string(),
            change_address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
            property_id: 1,
            amount_atomic: 100_000_000,
            fee_sats: 500,
        };
        assert!(build_class_c_simple_send_psbt(&base)
            .unwrap_err()
            .contains("ExodusAddress"));

        let mut wrong_net = base.clone();
        wrong_net.recipient_address =
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string();
        assert!(build_class_c_simple_send_psbt(&wrong_net)
            .unwrap_err()
            .contains("network mismatch"));
    }

    #[test]
    fn watch_only_store_rejects_private_keys_and_roundtrips_xpub() {
        let store = WatchOnlyStore::new();
        let bad = WatchOnlyWallet {
            id: String::new(),
            label: "Bad".to_string(),
            signer_kind: "trezor".to_string(),
            fingerprint: "d34db33f".to_string(),
            descriptor: "wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/84h/0h/0h/0/*)".to_string(),
            network: "mainnet".to_string(),
        };
        assert!(store.upsert(bad).unwrap_err().contains("xprv"));

        let good = WatchOnlyWallet {
            id: String::new(),
            label: "My Trezor Safe 5".to_string(),
            signer_kind: "trezor".to_string(),
            fingerprint: "d34db33f".to_string(),
            descriptor: "wpkh([d34db33f/84h/1h/0h]tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp/0/*)".to_string(),
            network: "signet".to_string(),
        };
        let saved = store.upsert(good).unwrap();
        assert_eq!(saved.id, "my-trezor-safe-5");
        assert!(store.to_json().contains("My Trezor Safe 5"));
        assert!(store.delete("my-trezor-safe-5"));
        assert!(store.list().is_empty());
    }

    #[test]
    fn psbt_inspector_rejects_bad_magic_and_garbage() {
        assert!(inspect_psbt_base64("not-valid-base64!!!").is_err());
        assert!(inspect_psbt_base64(&encode_b64_standard(b"hello world")).is_err());
    }

    #[test]
    fn watch_only_rejects_wif_keys_and_bip39_phrases() {
        // Mainnet compressed WIF (K...) and uncompressed WIF (5...)
        assert!(reject_private_key_material(
            "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
        )
        .unwrap_err()
        .contains("WIF"));
        assert!(reject_private_key_material(
            "wpkh(5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ)"
        )
        .unwrap_err()
        .contains("WIF"));
        // Valid 12-word BIP-39 phrase
        assert!(reject_private_key_material(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        )
        .unwrap_err()
        .contains("BIP-39"));
        // Normal xpub/tpub descriptors still pass
        assert!(reject_private_key_material(
            "wpkh([d34db33f/84h/0h/0h]xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)"
        )
        .is_ok());
    }

    #[test]
    fn hwi_json_validator_accepts_valid_and_rejects_injection() {
        assert!(validate_hwi_json_output(r#"{"psbt":"cHNidP8=","signed":true}"#, false).is_ok());
        assert!(validate_hwi_json_output(r#"[{"type":"trezor","fingerprint":"d34db33f"}]"#, true).is_ok());
        // Wrong root type
        assert!(validate_hwi_json_output(r#"[{"type":"trezor"}]"#, false).is_err());
        assert!(validate_hwi_json_output(r#"{"type":"trezor"}"#, true).is_err());
        // Trailing JSON injection attempt
        assert!(validate_hwi_json_output(r#"{"a":1},"injected":true"#, false).is_err());
        // Malformed / non-JSON stdout
        assert!(validate_hwi_json_output("Error: device disconnected", false).is_err());
    }
}
