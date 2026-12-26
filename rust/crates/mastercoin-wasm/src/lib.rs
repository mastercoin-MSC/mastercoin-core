//! `mastercoin-wasm` — Zero-dependency `std`-only Rust WebAssembly core for
//! the Mastercoin Standalone PWA Webapp Wallet (runs in any browser on macOS,
//! Linux, Windows, Android, and iOS with zero external `crates.io` deps).
//!
//! ABI contract (linear memory, zero wasm-bindgen needed):
//! - Host allocates input UTF-8 JSON bytes with `wasm_alloc(len)` and frees
//!   with `wasm_free(ptr, len)` (volatile-zeroized on release).
//! - Every entrypoint returns a pointer to a NUL-terminated UTF-8 JSON string
//!   (`{"ok":true,...}` or `{"ok":false,"error":"..."}`).
//! - Host frees every returned string with `wasm_free_string(ptr)` (volatile-
//!   zeroized on release).
//! - CSPRNG entropy (`entropy_hex` = 64 hex chars, `salt_hex` = 32 hex chars)
//!   is supplied by the browser's `crypto.getRandomValues` so no OS `/dev/urandom`
//!   syscall is ever invoked inside the browser WASM sandbox.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, OnceLock};

use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::subaddress::{ShieldedSubaddress, SubaddressIndex, SubaddressWallet};
use mastercoin_shielded::wallet_daemon::{HybridShieldedAddress, ShieldedWallet};
use mastercoin_shielded::wallet_store::{
    decode_base64, decode_recovery_code, decrypt_wallet_bytes, encode_base64, encode_recovery_code,
    encrypt_wallet_bytes_with_salt, seed_fingerprint_hex, DEFAULT_KDF_ROUNDS, MAX_KDF_ROUNDS,
    MAX_WALLET_FILE_BYTES, MIN_BACKUP_PASSPHRASE_LEN,
};
use mastercoin_shielded::zeroize::{zeroize_bytes, SecretBytes};
use mastercoin_wire::{bip39, decode_qsb_address, hex, Address, AddressKind, MastercoinPaymentUri, Network, PaymentRail};

const ABI_VERSION: u32 = 1;
const MAX_WASM_INPUT_BYTES: usize = 256 * 1024;
const MAX_OPEN_SESSIONS: usize = 16;
const MIN_WASM_KDF_ROUNDS: u32 = 1_000;
const MAX_POOL_ADDR_BYTES: usize = 256;

/// RAII wrapper that volatile-zeroizes sensitive UTF-8 buffers on drop
/// (covering early returns, validation errors, and panic unwinds).
struct ZeroizingString(String);

impl ZeroizingString {
    fn new(s: String) -> Self {
        Self(s)
    }
}

impl std::ops::Deref for ZeroizingString {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        // SAFETY: writing ASCII zero bytes preserves valid UTF-8 and scrubs backing memory.
        unsafe { zeroize_bytes(self.0.as_bytes_mut()) };
        self.0.clear();
    }
}

struct WasmWalletSession {
    root_seed: SecretBytes<32>,
}

static SESSIONS: OnceLock<Mutex<BTreeMap<u32, WasmWalletSession>>> = OnceLock::new();
static NEXT_HANDLE: OnceLock<Mutex<u32>> = OnceLock::new();

fn sessions() -> &'static Mutex<BTreeMap<u32, WasmWalletSession>> {
    SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn next_handle() -> Result<u32, String> {
    let m = NEXT_HANDLE.get_or_init(|| Mutex::new(1));
    let mut g = m
        .lock()
        .map_err(|_| "WASM session handle lock poisoned".to_string())?;
    let id = *g;
    *g = id.wrapping_add(1).max(1);
    Ok(id)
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

fn err_json(msg: &str) -> String {
    format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(msg))
}

fn to_c_string(mut s: String) -> *mut c_char {
    let sanitized = if s.as_bytes().contains(&0) {
        let cleaned = s.replace('\0', "");
        unsafe { zeroize_bytes(s.as_bytes_mut()) };
        s.clear();
        cleaned
    } else {
        s
    };
    match CString::new(sanitized) {
        Ok(cs) => cs.into_raw(),
        Err(_) => CString::new(r#"{"ok":false,"error":"internal CString error"}"#)
            .unwrap()
            .into_raw(),
    }
}

fn read_c_str<'a>(ptr: *const c_char, label: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("{label} pointer must not be null"));
    }
    // SAFETY: Host passes a valid NUL-terminated UTF-8 string allocated via `wasm_alloc`.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    let bytes = cstr.to_bytes();
    if bytes.len() > MAX_WASM_INPUT_BYTES {
        return Err(format!(
            "{label} exceeds maximum size ({MAX_WASM_INPUT_BYTES} bytes)"
        ));
    }
    std::str::from_utf8(bytes).map_err(|_| format!("{label} must be valid UTF-8"))
}

fn wasm_guard<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> Result<String, String>,
{
    let out = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(json)) => json,
        Ok(Err(e)) => err_json(&e),
        Err(_) => err_json("internal panic prevented across WASM boundary"),
    };
    to_c_string(out)
}

// ---------------------------------------------------------------------------
// Minimal strict JSON helpers (zero external deps, rejects duplicate keys
// and fails closed on wrong types or integer overflow)
// ---------------------------------------------------------------------------

fn find_json_key_value_strict<'a>(json: &'a str, key: &str) -> Result<Option<&'a str>, String> {
    let trimmed = json.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("params_json must be a JSON object".to_string());
    }
    let bytes = trimmed.as_bytes();
    let needle = format!(r#""{key}""#);
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;
    let mut found: Option<&'a str> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                if depth < 0 {
                    return Err("malformed JSON nesting".to_string());
                }
                i += 1;
            }
            b'"' => {
                if depth == 1 && trimmed[i..].starts_with(&needle) {
                    let after_key = &trimmed[i + needle.len()..];
                    if let Some(after_colon) = after_key.trim_start().strip_prefix(':') {
                        if found.is_some() {
                            return Err(format!("duplicate JSON key '{key}'"));
                        }
                        found = Some(after_colon.trim_start());
                    }
                }
                in_str = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    if in_str || depth != 0 {
        return Err("unterminated JSON object".to_string());
    }
    Ok(found)
}

fn is_json_null(val: &str) -> bool {
    val.starts_with("null")
        && val[4..]
            .chars()
            .next()
            .map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n'))
}

fn json_opt_str(json: &str, key: &str) -> Result<Option<String>, String> {
    let Some(val) = find_json_key_value_strict(json, key)? else {
        return Ok(None);
    };
    if is_json_null(val) {
        return Ok(None);
    }
    if !val.starts_with('"') {
        return Err(format!("'{key}' must be a JSON string"));
    }
    let mut out = String::new();
    let mut chars = val[1..].chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Ok(Some(out)),
            '\\' => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000C}'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('u') => {
                    let mut hex4 = String::with_capacity(4);
                    for _ in 0..4 {
                        hex4.push(
                            chars
                                .next()
                                .ok_or_else(|| format!("truncated \\u escape in '{key}'"))?,
                        );
                    }
                    let cp = u32::from_str_radix(&hex4, 16)
                        .map_err(|_| format!("invalid \\u escape in '{key}'"))?;
                    out.push(
                        char::from_u32(cp)
                            .ok_or_else(|| format!("invalid Unicode scalar in '{key}'"))?,
                    );
                }
                _ => return Err(format!("invalid escape sequence in '{key}'")),
            },
            c => out.push(c),
        }
    }
    Err(format!("unterminated JSON string for '{key}'"))
}

fn json_opt_u64(json: &str, key: &str) -> Result<Option<u64>, String> {
    let Some(val) = find_json_key_value_strict(json, key)? else {
        return Ok(None);
    };
    if is_json_null(val) {
        return Ok(None);
    }
    let digits: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return Err(format!("'{key}' must be a non-negative integer"));
    }
    if let Some(next) = val[digits.len()..].chars().next() {
        if !matches!(next, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n') {
            return Err(format!("'{key}' must be a valid integer"));
        }
    }
    digits
        .parse::<u64>()
        .map(Some)
        .map_err(|_| format!("'{key}' exceeds u64 range"))
}

fn json_opt_bool(json: &str, key: &str) -> Result<Option<bool>, String> {
    let Some(val) = find_json_key_value_strict(json, key)? else {
        return Ok(None);
    };
    if is_json_null(val) {
        return Ok(None);
    }
    if val.starts_with("true")
        && val[4..]
            .chars()
            .next()
            .map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n'))
    {
        return Ok(Some(true));
    }
    if val.starts_with("false")
        && val[5..]
            .chars()
            .next()
            .map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n'))
    {
        return Ok(Some(false));
    }
    Err(format!("'{key}' must be a JSON boolean"))
}

#[cfg(test)]
fn json_str(json: &str, key: &str) -> Option<String> {
    json_opt_str(json, key).ok().flatten()
}

#[cfg(test)]
fn json_u64(json: &str, key: &str) -> Option<u64> {
    json_opt_u64(json, key).ok().flatten()
}

fn parse_nonzero_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let trimmed = s.trim();
    if trimmed.len() != N * 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be exactly {} hex characters", N * 2));
    }
    let mut raw = hex::decode(trimmed).map_err(|_| format!("invalid {label}"))?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(&raw);
    zeroize_bytes(&mut raw);
    if arr.iter().all(|&b| b == 0) {
        return Err(format!(
            "{label} must not be all zeros (CSPRNG entropy required)"
        ));
    }
    Ok(arr)
}

fn parse_kdf_rounds(params_json: &str) -> Result<u32, String> {
    match json_opt_u64(params_json, "kdf_rounds")? {
        None => Ok(DEFAULT_KDF_ROUNDS),
        Some(v) => {
            let rounds = u32::try_from(v).map_err(|_| {
                format!("kdf_rounds must be in {MIN_WASM_KDF_ROUNDS}..={MAX_KDF_ROUNDS}")
            })?;
            if rounds < MIN_WASM_KDF_ROUNDS || rounds > MAX_KDF_ROUNDS {
                return Err(format!(
                    "kdf_rounds must be in {MIN_WASM_KDF_ROUNDS}..={MAX_KDF_ROUNDS}"
                ));
            }
            Ok(rounds)
        }
    }
}

fn validate_pool_addr(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("pool_addr must not contain control characters".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_POOL_ADDR_BYTES
        || trimmed.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'/' || b == b'@')
    {
        return Err("pool_addr must be a valid host:port (1..=256 printable non-whitespace chars)".to_string());
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (v6, after) = rest
            .split_once(']')
            .ok_or_else(|| "invalid IPv6 bracket syntax in pool_addr".to_string())?;
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| "pool_addr must include :port".to_string())?;
        (v6, port_str)
    } else {
        trimmed
            .rsplit_once(':')
            .ok_or_else(|| "pool_addr must include :port".to_string())?
    };
    if host.is_empty() {
        return Err("pool_addr host must not be empty".to_string());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "pool_addr port must be 1..=65535".to_string())?;
    if port == 0 {
        return Err("pool_addr port must be 1..=65535".to_string());
    }
    Ok(trimmed.to_string())
}

fn insert_session(root_seed: SecretBytes<32>, pool_addr: String) -> Result<(u32, String, String), String> {
    let wallet = ShieldedWallet::from_seed(root_seed.as_bytes(), pool_addr);
    let unified = wallet.address().encode_unified()?;
    let fp = seed_fingerprint_hex(root_seed.as_bytes());
    let mut guard = sessions()
        .lock()
        .map_err(|_| "WASM session lock poisoned".to_string())?;
    if guard.len() >= MAX_OPEN_SESSIONS {
        return Err(format!(
            "maximum open webapp sessions ({MAX_OPEN_SESSIONS}) reached; lock an existing session first"
        ));
    }
    let mut handle = next_handle()?;
    while guard.contains_key(&handle) {
        handle = handle.wrapping_add(1).max(1);
    }
    guard.insert(handle, WasmWalletSession { root_seed });
    Ok((handle, unified, fp))
}

// ---------------------------------------------------------------------------
// Core WASM implementations (testable natively AND inside wasm32)
// ---------------------------------------------------------------------------

pub fn version_impl() -> String {
    format!(
        r#"{{"ok":true,"abi_version":{},"crate_version":"{}","target":"wasm32","capabilities":["shielded_v1_msc1","subaddress_v2_msc1","bip39_24word","mcw1_backup","mscseed1_recovery","universal_payment_uri","send_studio_estimator","qsb_bundle_auditor"]}}"#,
        ABI_VERSION,
        env!("CARGO_PKG_VERSION")
    )
}

pub fn wallet_create_impl(params_json: &str) -> Result<String, String> {
    let passphrase = ZeroizingString::new(
        json_opt_str(params_json, "passphrase")?
            .ok_or_else(|| "missing required 'passphrase'".to_string())?,
    );
    if passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN || passphrase.len() > 512 {
        return Err(format!(
            "passphrase must be {}..=512 characters",
            MIN_BACKUP_PASSPHRASE_LEN
        ));
    }
    let entropy_hex = ZeroizingString::new(
        json_opt_str(params_json, "entropy_hex")?.ok_or_else(|| {
            "missing required 'entropy_hex' (64 hex chars from crypto.getRandomValues)".to_string()
        })?,
    );
    let salt_hex = ZeroizingString::new(
        json_opt_str(params_json, "salt_hex")?.ok_or_else(|| {
            "missing required 'salt_hex' (32 hex chars from crypto.getRandomValues)".to_string()
        })?,
    );
    let mut seed_raw = parse_nonzero_hex_fixed::<32>(&entropy_hex, "entropy_hex")?;
    let root_seed = SecretBytes::new(seed_raw);
    zeroize_bytes(&mut seed_raw);
    let mut salt = parse_nonzero_hex_fixed::<16>(&salt_hex, "salt_hex")?;
    let kdf_rounds = parse_kdf_rounds(params_json)?;
    let pool_addr = match json_opt_str(params_json, "pool_addr")?.filter(|s| !s.trim().is_empty()) {
        Some(raw) => validate_pool_addr(&raw)?,
        None => "127.0.0.1:18700".to_string(),
    };

    let mcw_bytes = encrypt_wallet_bytes_with_salt(
        root_seed.as_bytes(),
        &pool_addr,
        &passphrase,
        kdf_rounds,
        salt,
    )?;
    zeroize_bytes(&mut salt);
    let mcw_b64 = encode_base64(&mcw_bytes);
    let mcw_sha = hex::encode(&sha256(&mcw_bytes));
    let recovery_code = ZeroizingString::new(encode_recovery_code(root_seed.as_bytes()));
    let mnemonic = ZeroizingString::new(bip39::seed32_to_mnemonic24(root_seed.as_bytes()));

    let (handle, unified, fp) = insert_session(root_seed, pool_addr.clone())?;

    Ok(format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","mnemonic":"{}","recovery_code":"{}","seed_fingerprint":"{fp}","mcw_base64":"{mcw_b64}","mcw_sha256":"{mcw_sha}","mcw_bytes":{},"pool_addr":"{}"}}"#,
        json_escape(&unified),
        json_escape(&mnemonic),
        json_escape(&recovery_code),
        mcw_bytes.len(),
        json_escape(&pool_addr)
    ))
}

pub fn wallet_unlock_mcw_impl(params_json: &str) -> Result<String, String> {
    let mcw_b64 = json_opt_str(params_json, "mcw_base64")?
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing required 'mcw_base64'".to_string())?;
    let passphrase = ZeroizingString::new(
        json_opt_str(params_json, "passphrase")?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required 'passphrase'".to_string())?,
    );
    let raw = decode_base64(&mcw_b64, MAX_WALLET_FILE_BYTES)?;
    let stored = decrypt_wallet_bytes(&raw, &passphrase)?;
    let pool_addr = match json_opt_str(params_json, "pool_addr")?.filter(|s| !s.trim().is_empty()) {
        Some(raw) => validate_pool_addr(&raw)?,
        None => validate_pool_addr(&stored.pool_addr)?,
    };
    let (handle, unified, fp) = insert_session(stored.seed, pool_addr.clone())?;
    Ok(format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","seed_fingerprint":"{fp}","pool_addr":"{}"}}"#,
        json_escape(&unified),
        json_escape(&pool_addr)
    ))
}

pub fn wallet_restore_impl(params_json: &str) -> Result<String, String> {
    let passphrase = ZeroizingString::new(
        json_opt_str(params_json, "passphrase")?
            .ok_or_else(|| "missing required 'passphrase' to seal MCW1 vault".to_string())?,
    );
    if passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN || passphrase.len() > 512 {
        return Err(format!(
            "passphrase must be {}..=512 characters",
            MIN_BACKUP_PASSPHRASE_LEN
        ));
    }
    let salt_hex = ZeroizingString::new(
        json_opt_str(params_json, "salt_hex")?
            .ok_or_else(|| "missing required 'salt_hex' (32 hex chars)".to_string())?,
    );
    let mut salt = parse_nonzero_hex_fixed::<16>(&salt_hex, "salt_hex")?;
    let kdf_rounds = parse_kdf_rounds(params_json)?;
    let pool_addr = match json_opt_str(params_json, "pool_addr")?.filter(|s| !s.trim().is_empty()) {
        Some(raw) => validate_pool_addr(&raw)?,
        None => "127.0.0.1:18700".to_string(),
    };

    let phrase_opt = json_opt_str(params_json, "mnemonic")?
        .filter(|s| !s.trim().is_empty())
        .map(ZeroizingString::new);
    let code_opt = json_opt_str(params_json, "recovery_code")?
        .filter(|s| !s.trim().is_empty())
        .map(ZeroizingString::new);

    let root_seed = match (phrase_opt, code_opt) {
        (Some(_), Some(_)) => {
            zeroize_bytes(&mut salt);
            return Err("provide only one of 'mnemonic' or 'recovery_code', not both".to_string());
        }
        (Some(phrase), None) => {
            let mut arr = bip39::mnemonic_to_seed32(&phrase)?;
            let sb = SecretBytes::new(arr);
            zeroize_bytes(&mut arr);
            sb
        }
        (None, Some(code)) => decode_recovery_code(&code)?,
        (None, None) => {
            zeroize_bytes(&mut salt);
            return Err(
                "provide either 'mnemonic' (12/24-word BIP-39) or 'recovery_code' (mscseed1...)"
                    .to_string(),
            );
        }
    };

    let mcw_bytes = encrypt_wallet_bytes_with_salt(
        root_seed.as_bytes(),
        &pool_addr,
        &passphrase,
        kdf_rounds,
        salt,
    )?;
    zeroize_bytes(&mut salt);
    let mcw_b64 = encode_base64(&mcw_bytes);
    let mcw_sha = hex::encode(&sha256(&mcw_bytes));
    let (handle, unified, fp) = insert_session(root_seed, pool_addr.clone())?;

    Ok(format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","seed_fingerprint":"{fp}","mcw_base64":"{mcw_b64}","mcw_sha256":"{mcw_sha}","mcw_bytes":{},"pool_addr":"{}"}}"#,
        json_escape(&unified),
        mcw_bytes.len(),
        json_escape(&pool_addr)
    ))
}

pub fn wallet_lock_impl(handle: u32) -> Result<String, String> {
    let mut guard = sessions()
        .lock()
        .map_err(|_| "WASM session lock poisoned".to_string())?;
    let removed = guard.remove(&handle).is_some();
    Ok(format!(r#"{{"ok":true,"locked":{removed}}}"#))
}

pub fn wallet_subaddress_impl(handle: u32, account: u32, index: u32) -> Result<String, String> {
    let guard = sessions()
        .lock()
        .map_err(|_| "WASM session lock poisoned".to_string())?;
    let sess = guard
        .get(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let idx = SubaddressIndex::new(account, index);
    let sub = SubaddressWallet::derive_subaddress_from_seed(sess.root_seed.as_bytes(), idx)?;
    let encoded = sub.encode_unified()?;
    Ok(format!(
        r#"{{"ok":true,"version":2,"account":{account},"index":{index},"address":"{}","spend_pk":"{}","view_pk":"{}"}}"#,
        json_escape(&encoded),
        hex::encode(&sub.spend_pk),
        hex::encode(&sub.view_pk)
    ))
}

pub fn validate_address_impl(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2400 {
        return Ok(r#"{"ok":true,"valid":false,"kind":"invalid","error":"empty or oversized address"}"#.to_string());
    }
    if HybridShieldedAddress::decode_unified(trimmed).is_ok() {
        return Ok(r#"{"ok":true,"valid":true,"kind":"shielded_msc1_v1","recommended_rail":"shielded_pq","private":true,"quantum_safe":true,"label":"Shielded Hybrid-PQ Unified Address (msc1...)"}"#.to_string());
    }
    if ShieldedSubaddress::decode_unified(trimmed).is_ok() {
        return Ok(r#"{"ok":true,"valid":true,"kind":"shielded_subaddress_v2","recommended_rail":"shielded_pq","private":true,"quantum_safe":true,"label":"Shielded PQ Subaddress (msc1... v2)"}"#.to_string());
    }
    if let Ok((net, _)) = decode_qsb_address(trimmed) {
        let net_name = match net {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
            Network::Regtest => "regtest",
        };
        return Ok(format!(
            r#"{{"ok":true,"valid":true,"kind":"qsb_address","network":"{net_name}","recommended_rail":"qsb_l1","private":false,"quantum_safe":true,"label":"Quantum-Safe Bitcoin QSB Address ({net_name})"}}"#
        ));
    }
    if let Ok(addr) = Address::parse(trimmed) {
        let net_name = match addr.network {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet_or_signet",
            Network::Regtest => "regtest",
        };
        let script_kind = match addr.kind {
            AddressKind::P2pkh(_) => "p2pkh",
            AddressKind::P2sh(_) => "p2sh",
            AddressKind::P2wpkh(_) => "p2wpkh",
            AddressKind::P2wsh(_) => "p2wsh",
            AddressKind::P2tr(_) => "p2tr",
        };
        return Ok(format!(
            r#"{{"ok":true,"valid":true,"kind":"l1_bitcoin","script_kind":"{script_kind}","network":"{net_name}","recommended_rail":"public_l1","private":false,"quantum_safe":false,"label":"Public Bitcoin / Mastercoin L1 ({script_kind}, {net_name})"}}"#
        ));
    }
    Ok(r#"{"ok":true,"valid":false,"kind":"invalid","error":"unrecognized or invalid checksummed Mastercoin/Bitcoin address"}"#.to_string())
}

pub fn build_payment_uri_impl(params_json: &str) -> Result<String, String> {
    let recipient = json_opt_str(params_json, "recipient")?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing required 'recipient'".to_string())?;
    if recipient
        .bytes()
        .any(|b| b <= b' ' || b == 0x7f || b == b'?' || b == b'#')
    {
        return Err("recipient must be a bare address without query/fragment or whitespace".to_string());
    }
    let base = MastercoinPaymentUri::parse(&format!("mastercoin:{recipient}"))
        .map_err(|e| e.to_string())?;
    let asset_id = json_opt_u64(params_json, "asset_id")?
        .map(|v| u32::try_from(v).map_err(|_| "asset_id exceeds u32".to_string()))
        .transpose()?;
    let amount_atomic = json_opt_u64(params_json, "amount_atomic")?;
    let mut rails = Vec::new();
    if let Some(csv) = json_opt_str(params_json, "rails")?.filter(|s| !s.trim().is_empty()) {
        for tok in csv.split(',') {
            let r = PaymentRail::from_str_strict(tok.trim())
                .ok_or_else(|| format!("unsupported rail '{}'", tok.trim()))?;
            if !rails.contains(&r) {
                rails.push(r);
            }
        }
    }
    let uri = MastercoinPaymentUri {
        recipient: base.recipient,
        recipient_kind: base.recipient_kind,
        network: base.network,
        asset_id,
        amount_atomic,
        rails,
        clearinghouse: json_opt_str(params_json, "clearinghouse")?.filter(|s| !s.trim().is_empty()),
        expires_at_unix: json_opt_u64(params_json, "expires_at_unix")?,
        label: json_opt_str(params_json, "label")?.filter(|s| !s.trim().is_empty()),
        memo: json_opt_str(params_json, "memo")?.filter(|s| !s.trim().is_empty()),
    };
    let encoded = uri.to_uri_string().map_err(|e| e.to_string())?;
    Ok(format!(
        r#"{{"ok":true,"uri":"{}"}}"#,
        json_escape(&encoded)
    ))
}

pub fn estimate_send_impl(params_json: &str) -> Result<String, String> {
    let rail = json_opt_str(params_json, "rail")?
        .unwrap_or_else(|| "shielded_pq".to_string())
        .to_ascii_lowercase();
    let fee_rate = match json_opt_u64(params_json, "fee_rate_sat_vb")? {
        None => 5,
        Some(0) => return Err("fee_rate_sat_vb must be >= 1".to_string()),
        Some(v) => v.clamp(1, 5_000),
    };
    let require_qs = json_opt_bool(params_json, "require_quantum_safe")?.unwrap_or(false);
    let from_shielded = json_opt_bool(params_json, "source_is_shielded")?.unwrap_or(true);
    let (privacy_level, quantum_safe, vsize_vb, dust_sats, fee_sats) = match rail.as_str() {
        "shielded_pq" => ("MAXIMUM (Hidden sender, receiver, amount, asset & timing)", true, 0u64, 0u64, 0u64),
        "qsb_l1" => ("PUBLIC ON BITCOIN L1", true, 2_650, 0, 2_650u64.saturating_mul(fee_rate)),
        "gasless_sponsor" => ("PUBLIC ON BITCOIN L1 (Sponsor pays BTC fee)", false, 197, 0, 0),
        "public_l1" => ("PUBLIC ON BITCOIN L1", false, 197, 546, 197u64.saturating_mul(fee_rate)),
        other => return Err(format!("unsupported rail '{other}'")),
    };
    let blocked_by_quantum_guard = require_qs && !quantum_safe;
    let privacy_downgrade_warning = from_shielded && rail != "shielded_pq";
    Ok(format!(
        r#"{{"ok":true,"rail":"{}","privacy_level":"{}","quantum_safe":{quantum_safe},"vsize_vb":{vsize_vb},"estimated_fee_sats":{fee_sats},"dust_sats":{dust_sats},"blocked_by_quantum_guard":{blocked_by_quantum_guard},"privacy_downgrade_warning":{privacy_downgrade_warning}}}"#,
        json_escape(&rail),
        json_escape(privacy_level),
    ))
}

// ---------------------------------------------------------------------------
// Exported WASM Linear-Memory Entrypoints
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_WASM_INPUT_BYTES + 1 {
        return std::ptr::null_mut();
    }
    let mut buf = vec![0u8; len].into_boxed_slice();
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub extern "C" fn wasm_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 || len > MAX_WASM_INPUT_BYTES + 1 {
        return;
    }
    let mut slice = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
    zeroize_bytes(&mut slice);
}

#[no_mangle]
pub extern "C" fn wasm_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let mut bytes = unsafe { CString::from_raw(ptr) }.into_bytes_with_nul();
    zeroize_bytes(&mut bytes);
}

#[no_mangle]
pub extern "C" fn wasm_version() -> *mut c_char {
    wasm_guard(|| Ok(version_impl()))
}

#[no_mangle]
pub extern "C" fn wasm_wallet_create(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| wallet_create_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_wallet_unlock_mcw(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| wallet_unlock_mcw_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_wallet_restore(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| wallet_restore_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_wallet_lock(handle: u32) -> *mut c_char {
    wasm_guard(|| wallet_lock_impl(handle))
}

#[no_mangle]
pub extern "C" fn wasm_wallet_subaddress(handle: u32, account: u32, index: u32) -> *mut c_char {
    wasm_guard(|| wallet_subaddress_impl(handle, account, index))
}

#[no_mangle]
pub extern "C" fn wasm_validate_address(address: *const c_char) -> *mut c_char {
    wasm_guard(|| validate_address_impl(read_c_str(address, "address")?))
}

#[no_mangle]
pub extern "C" fn wasm_build_payment_uri(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| build_payment_uri_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_estimate_send(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| estimate_send_impl(read_c_str(params_json, "params_json")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take(ptr: *mut c_char) -> String {
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        wasm_free_string(ptr);
        s
    }

    #[test]
    fn wasm_wallet_create_subaddress_mcw_unlock_and_bip39_restore() {
        let ver = take(wasm_version());
        assert!(ver.contains("\"target\":\"wasm32\""), "ver: {ver}");

        let req = CString::new(format!(
            r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{}","kdf_rounds":1000}}"#,
            "42".repeat(32),
            "11".repeat(16)
        ))
        .unwrap();
        let created = take(wasm_wallet_create(req.as_ptr()));
        assert!(created.contains("\"ok\":true"), "created: {created}");
        let handle = json_u64(&created, "handle").unwrap() as u32;
        let addr = json_str(&created, "address").unwrap();
        let mnemonic = json_str(&created, "mnemonic").unwrap();
        let mcw_b64 = json_str(&created, "mcw_base64").unwrap();
        assert!(addr.starts_with("msc1"));
        assert_eq!(mnemonic.split_whitespace().count(), 24);

        let sub = take(wasm_wallet_subaddress(handle, 0, 1));
        assert!(sub.contains("\"ok\":true"), "sub: {sub}");
        let sub_addr = json_str(&sub, "address").unwrap();
        assert_ne!(sub_addr, addr);

        let val = take(wasm_validate_address(CString::new(sub_addr).unwrap().as_ptr()));
        assert!(val.contains("\"kind\":\"shielded_subaddress_v2\""), "val: {val}");

        let locked = take(wasm_wallet_lock(handle));
        assert!(locked.contains("\"locked\":true"));

        // Unlock from MCW1
        let unlock_req = CString::new(format!(
            r#"{{"mcw_base64":"{mcw_b64}","passphrase":"strong-browser-pass"}}"#
        ))
        .unwrap();
        let unlocked = take(wasm_wallet_unlock_mcw(unlock_req.as_ptr()));
        assert_eq!(json_str(&unlocked, "address").unwrap(), addr);
        let h2 = json_u64(&unlocked, "handle").unwrap() as u32;
        let _ = take(wasm_wallet_lock(h2));

        // Restore from 24-word BIP-39 mnemonic produces exact same address
        let rest_req = CString::new(format!(
            r#"{{"mnemonic":"{mnemonic}","passphrase":"new-vault-passphrase","salt_hex":"{}","kdf_rounds":1000}}"#,
            "22".repeat(16)
        ))
        .unwrap();
        let restored = take(wasm_wallet_restore(rest_req.as_ptr()));
        assert_eq!(json_str(&restored, "address").unwrap(), addr);
        let h3 = json_u64(&restored, "handle").unwrap() as u32;
        let _ = take(wasm_wallet_lock(h3));
    }

    #[test]
    fn wasm_adversarial_entropy_kdf_json_uri_and_pool_addr_guards() {
        let ok_ent = "42".repeat(32);
        let ok_salt = "11".repeat(16);

        // 1. All-zero entropy and all-zero salt must fail closed
        assert!(wallet_create_impl(&format!(
            r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{ok_salt}","kdf_rounds":1000}}"#,
            "00".repeat(32)
        ))
        .is_err());
        assert!(wallet_create_impl(&format!(
            r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{ok_ent}","salt_hex":"{}","kdf_rounds":1000}}"#,
            "00".repeat(16)
        ))
        .is_err());

        // 2. Weak (< 1000), overflowing, or wrong-type kdf_rounds must fail closed
        for bad_rounds in ["0", "1", "999", "5000001", "99999999999999999999", "-1", "\"1000\""] {
            assert!(
                wallet_create_impl(&format!(
                    r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{ok_ent}","salt_hex":"{ok_salt}","kdf_rounds":{bad_rounds}}}"#
                ))
                .is_err(),
                "kdf_rounds={bad_rounds} must be rejected"
            );
        }

        // 3. Duplicate top-level JSON keys must fail closed
        assert!(wallet_create_impl(&format!(
            r#"{{"passphrase":"strong-browser-pass","passphrase":"attacker-pass","entropy_hex":"{ok_ent}","salt_hex":"{ok_salt}","kdf_rounds":1000}}"#
        ))
        .is_err());

        // 4. Malformed pool_addr must fail closed
        for bad_pool in ["not-a-host-port", "127.0.0.1:0", "127.0.0.1:99999", "127.0.0.1:18700/evil", "127.0.0.1:18700\r\n"] {
            assert!(
                wallet_create_impl(&format!(
                    r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{ok_ent}","salt_hex":"{ok_salt}","kdf_rounds":1000,"pool_addr":"{}"}}"#,
                    json_escape(bad_pool)
                ))
                .is_err(),
                "pool_addr={bad_pool:?} must be rejected"
            );
        }

        // 5. Dual-source restore (both mnemonic and recovery_code) must fail closed
        assert!(wallet_restore_impl(&format!(
            r#"{{"passphrase":"strong-browser-pass","salt_hex":"{ok_salt}","kdf_rounds":1000,"mnemonic":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about","recovery_code":"mscseed1qqqq"}}"#
        ))
        .is_err());

        // 6. Payment URI parameter injection via recipient and silent overflow/type drops must fail closed
        assert!(build_payment_uri_impl(
            r#"{"recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=999999999"}"#
        )
        .is_err());
        assert!(build_payment_uri_impl(
            r#"{"recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","amount_atomic":-100}"#
        )
        .is_err());
        assert!(build_payment_uri_impl(
            r#"{"recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","amount_atomic":99999999999999999999999}"#
        )
        .is_err());
        assert!(build_payment_uri_impl(
            r#"{"recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","asset_id":"1"}"#
        )
        .is_err());
        assert!(build_payment_uri_impl(
            r#"{"recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"}"#
        )
        .is_err());

        // 7. Wrong-type require_quantum_safe must fail closed rather than silently disabling guard
        assert!(estimate_send_impl(
            r#"{"rail":"public_l1","require_quantum_safe":"true"}"#
        )
        .is_err());
        assert!(estimate_send_impl(r#"{"rail":"public_l1","fee_rate_sat_vb":0}"#).is_err());
    }
}
