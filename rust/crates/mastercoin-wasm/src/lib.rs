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
    encrypt_wallet_bytes_with_salt, seed_fingerprint_hex, DEFAULT_KDF_ROUNDS,
    MAX_KDF_ROUNDS, MAX_WALLET_FILE_BYTES, MIN_BACKUP_PASSPHRASE_LEN,
};
use mastercoin_shielded::zeroize::{zeroize_bytes, SecretBytes};
use mastercoin_wire::{bip39, decode_qsb_address, hex, Address, AddressKind, MastercoinPaymentUri, Network, PaymentRail};

const ABI_VERSION: u32 = 1;
const MAX_WASM_INPUT_BYTES: usize = 256 * 1024;
const MAX_OPEN_SESSIONS: usize = 16;
/// Floor for KDF rounds on *newly sealed* vaults. Accepting a caller-chosen
/// `kdf_rounds: 1` would make an exported MCW1 backup trivially brute-forceable.
const MIN_NEW_VAULT_KDF_ROUNDS: u32 = 1_000;

struct WasmWalletSession {
    root_seed: SecretBytes<32>,
}

static SESSIONS: OnceLock<Mutex<BTreeMap<u32, WasmWalletSession>>> = OnceLock::new();
static NEXT_HANDLE: OnceLock<Mutex<u32>> = OnceLock::new();

fn sessions() -> &'static Mutex<BTreeMap<u32, WasmWalletSession>> {
    SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn next_handle() -> u32 {
    let m = NEXT_HANDLE.get_or_init(|| Mutex::new(1));
    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
    let id = *g;
    *g = id.wrapping_add(1).max(1);
    id
}

/// Volatile-wipe the heap bytes backing a secret-bearing `String`.
fn wipe_string(s: &mut String) {
    // SAFETY: zero bytes are valid UTF-8 (NUL), so the `String` invariant
    // holds while wiping; the caller then clears or drops the buffer.
    let bytes = unsafe { s.as_mut_vec() };
    zeroize_bytes(bytes);
}

/// A secret-bearing string (passphrase, entropy hex, mnemonic, recovery
/// code) that volatile-wipes its heap buffer on drop, including on early
/// `?` returns that plain `String` would leave in freed memory.
struct SensitiveString(String);

impl SensitiveString {
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for SensitiveString {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for SensitiveString {
    fn drop(&mut self) {
        wipe_string(&mut self.0);
        self.0.clear();
    }
}

// Registries that let the C ABI refuse double frees and length-mismatched
// frees instead of reconstructing a `Box` from a hostile pointer/length pair
// (which is heap corruption), and that bound `read_c_str` scans for buffers
// the host really allocated with `wasm_alloc`.
static ALLOCATIONS: OnceLock<Mutex<BTreeMap<usize, usize>>> = OnceLock::new();
static RETURNED_STRINGS: OnceLock<Mutex<BTreeMap<usize, ()>>> = OnceLock::new();

fn allocations() -> &'static Mutex<BTreeMap<usize, usize>> {
    ALLOCATIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn returned_strings() -> &'static Mutex<BTreeMap<usize, ()>> {
    RETURNED_STRINGS.get_or_init(|| Mutex::new(BTreeMap::new()))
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
    // Copy into the `CString` first, then volatile-wipe the source buffer:
    // wallet results can carry a mnemonic/recovery code and a plain drop
    // would leave that copy in freed heap memory.
    let ptr = match CString::new(s.as_str()) {
        Ok(cs) => cs.into_raw(),
        Err(_) => CString::new(r#"{"ok":false,"error":"internal CString error"}"#)
            .unwrap()
            .into_raw(),
    };
    wipe_string(&mut s);
    returned_strings()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(ptr as usize, ());
    ptr
}

fn read_c_str<'a>(ptr: *const c_char, label: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("{label} pointer must not be null"));
    }
    let alloc_len = allocations()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&(ptr as usize))
        .copied();
    let bytes: &[u8] = if let Some(len) = alloc_len {
        // SAFETY: `ptr`/`len` are a live `wasm_alloc` allocation, so the scan
        // for the NUL terminator is bounded by the allocation itself. A host
        // buffer with no NUL inside its allocation is refused here instead of
        // being over-read by an unbounded `CStr::from_ptr` scan.
        let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
        CStr::from_bytes_until_nul(slice)
            .map_err(|_| {
                format!("{label} must be NUL-terminated within its wasm_alloc allocation")
            })?
            .to_bytes()
    } else {
        // SAFETY: Host passes a valid NUL-terminated UTF-8 string (the ABI
        // contract); unregistered pointers keep the legacy unbounded scan.
        unsafe { CStr::from_ptr(ptr) }.to_bytes()
    };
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
// Minimal strict JSON helpers (zero external deps)
// ---------------------------------------------------------------------------

/// Parse the JSON string token starting at `quote_idx`, returning the
/// decoded string and the index just past the closing quote. Rejects raw
/// control characters, bad escapes and lone surrogates; combines valid
/// `\uD800-\uDBFF` + `\uDC00-\uDFFF` surrogate pairs.
fn parse_json_string_token(json: &str, quote_idx: usize) -> Option<(String, usize)> {
    let bytes = json.as_bytes();
    if bytes.get(quote_idx) != Some(&b'"') {
        return None;
    }
    let parse_hex4 = |start: usize| -> Option<u32> {
        let text = json.get(start..start + 4)?;
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(text, 16).ok()
    };
    let mut out: Vec<u8> = Vec::new();
    let mut i = quote_idx + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return String::from_utf8(out).ok().map(|s| (s, i + 1)),
            b'\\' => {
                i += 1;
                let decoded = match *bytes.get(i)? {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{0008}',
                    b'f' => '\u{000C}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let cp = parse_hex4(i + 1)?;
                        i += 4;
                        let scalar = if (0xD800..0xDC00).contains(&cp) {
                            // High surrogate: a `\uDC00..=\uDFFF` must follow.
                            if bytes.get(i + 1) != Some(&b'\\')
                                || bytes.get(i + 2) != Some(&b'u')
                            {
                                return None;
                            }
                            let lo = parse_hex4(i + 3)?;
                            if !(0xDC00..0xE000).contains(&lo) {
                                return None;
                            }
                            i += 6;
                            0x1_0000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                        } else if (0xDC00..0xE000).contains(&cp) {
                            return None; // lone low surrogate
                        } else {
                            cp
                        };
                        char::from_u32(scalar)?
                    }
                    _ => return None,
                };
                let mut buf = [0u8; 4];
                out.extend_from_slice(decoded.encode_utf8(&mut buf).as_bytes());
            }
            0x00..=0x1F => return None,
            b => out.push(b),
        }
        i += 1;
    }
    None
}

#[derive(Clone, Copy)]
struct JsonCtx {
    is_object: bool,
    expecting_key: bool,
}

const MAX_POOL_ADDR_BYTES: usize = 256;

fn find_json_key_value_checked<'a>(json: &'a str, key: &str) -> Result<Option<&'a str>, String> {
    let trimmed = json.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("params_json must be a JSON object".to_string());
    }
    let bytes = trimmed.as_bytes();
    let mut stack: Vec<JsonCtx> = Vec::new();
    let mut found: Option<usize> = None;
    let mut matches = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let is_key = stack
                    .last()
                    .map(|c| c.is_object && c.expecting_key)
                    .unwrap_or(false);
                let Some((decoded, end)) = parse_json_string_token(trimmed, i) else {
                    return Err(format!("malformed JSON string while reading '{key}'"));
                };
                if is_key {
                    if let Some(top) = stack.last_mut() {
                        top.expecting_key = false;
                    }
                    if stack.len() == 1 && decoded == key {
                        matches += 1;
                        if matches > 1 {
                            return Err(format!("duplicate JSON key '{key}'"));
                        }
                        let mut j = end;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if bytes.get(j) != Some(&b':') {
                            return Err(format!("malformed JSON key/value for '{key}'"));
                        }
                        j += 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        found = Some(j);
                    }
                }
                i = end;
                continue;
            }
            b'{' => stack.push(JsonCtx {
                is_object: true,
                expecting_key: true,
            }),
            b'[' => stack.push(JsonCtx {
                is_object: false,
                expecting_key: false,
            }),
            b'}' | b']' => {
                if stack.pop().is_none() {
                    return Err("malformed JSON nesting".to_string());
                }
            }
            b':' => {
                if let Some(top) = stack.last_mut() {
                    if top.is_object {
                        top.expecting_key = false;
                    }
                }
            }
            b',' => {
                if let Some(top) = stack.last_mut() {
                    if top.is_object {
                        top.expecting_key = true;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    if !stack.is_empty() {
        return Err("unterminated JSON object".to_string());
    }
    Ok(found.map(|idx| &trimmed[idx..]))
}

fn is_json_null(val: &str) -> bool {
    val.starts_with("null")
        && val[4..]
            .chars()
            .next()
            .map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n'))
}

fn json_opt_str(json: &str, key: &str) -> Result<Option<String>, String> {
    let Some(val) = find_json_key_value_checked(json, key)? else {
        return Ok(None);
    };
    if is_json_null(val) {
        return Ok(None);
    }
    if !val.starts_with('"') {
        return Err(format!("'{key}' must be a JSON string"));
    }
    parse_json_string_token(val, 0)
        .map(|(decoded, _)| Some(decoded))
        .ok_or_else(|| format!("invalid JSON string for '{key}'"))
}

fn json_opt_u64(json: &str, key: &str) -> Result<Option<u64>, String> {
    let Some(val) = find_json_key_value_checked(json, key)? else {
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
            return Err(format!("'{key}' must be a non-negative integer"));
        }
    }
    digits
        .parse::<u64>()
        .map(Some)
        .map_err(|_| format!("'{key}' integer out of u64 range"))
}

fn json_opt_bool(json: &str, key: &str) -> Result<Option<bool>, String> {
    let Some(val) = find_json_key_value_checked(json, key)? else {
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

#[cfg(test)]
fn json_bool(json: &str, key: &str) -> Option<bool> {
    json_opt_bool(json, key).ok().flatten()
}

fn parse_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let trimmed = s.trim();
    if trimmed.len() != N * 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be exactly {} hex characters", N * 2));
    }
    let mut raw = hex::decode(trimmed).map_err(|_| format!("invalid {label}"))?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(&raw);
    zeroize_bytes(&mut raw);
    Ok(arr)
}

fn parse_nonzero_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let mut arr = parse_hex_fixed::<N>(s, label)?;
    if arr.iter().all(|&b| b == 0) {
        zeroize_bytes(&mut arr);
        return Err(format!(
            "{label} must not be all zero (check the crypto.getRandomValues entropy source)"
        ));
    }
    Ok(arr)
}

fn validate_pool_addr(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("pool_addr must not contain control characters".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_POOL_ADDR_BYTES
        || trimmed
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b == b'/' || b == b'@')
    {
        return Err(
            "pool_addr must be a valid host:port (1..=256 printable non-whitespace chars)"
                .to_string(),
        );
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

/// KDF rounds for sealing a *new* vault (create/restore). An explicit but
/// out-of-range request is refused rather than silently downgraded (or
/// upgraded) to the default.
fn parse_new_vault_kdf_rounds(params_json: &str) -> Result<u32, String> {
    match json_opt_u64(params_json, "kdf_rounds")? {
        None => Ok(DEFAULT_KDF_ROUNDS),
        Some(v) => {
            let rounds = u32::try_from(v).map_err(|_| {
                format!(
                    "kdf_rounds must be in {MIN_NEW_VAULT_KDF_ROUNDS}..={MAX_KDF_ROUNDS}"
                )
            })?;
            if rounds < MIN_NEW_VAULT_KDF_ROUNDS || rounds > MAX_KDF_ROUNDS {
                return Err(format!(
                    "kdf_rounds must be in {MIN_NEW_VAULT_KDF_ROUNDS}..={MAX_KDF_ROUNDS} for a new vault"
                ));
            }
            Ok(rounds)
        }
    }
}

/// Derive an unpredictable session handle from the (secret) root seed and a
/// monotonic counter. Sequential handles (`1, 2, 3, ...`) are guessable by
/// any script that can reach the WASM exports, and a handle is the only
/// credential `wallet_subaddress`/`wallet_lock` check.
fn derive_session_handle(root_seed: &[u8; 32], counter: u32) -> u32 {
    let mut pre = Vec::with_capacity(32 + 32 + 4);
    pre.extend_from_slice(b"Mastercoin:WasmSessionHandle:v1:");
    pre.extend_from_slice(root_seed);
    pre.extend_from_slice(&counter.to_be_bytes());
    let digest = sha256(&pre);
    zeroize_bytes(&mut pre);
    u32::from_be_bytes(digest[..4].try_into().expect("sha256 is 32 bytes"))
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
    let mut counter = next_handle();
    let mut handle = derive_session_handle(root_seed.as_bytes(), counter);
    while handle == 0 || guard.contains_key(&handle) {
        counter = counter.wrapping_add(1).max(1);
        handle = derive_session_handle(root_seed.as_bytes(), counter);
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
    let passphrase = SensitiveString(
        json_opt_str(params_json, "passphrase")?
            .ok_or_else(|| "missing required 'passphrase'".to_string())?,
    );
    if passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN || passphrase.len() > 512 {
        return Err(format!(
            "passphrase must be {}..=512 characters",
            MIN_BACKUP_PASSPHRASE_LEN
        ));
    }
    let entropy_hex = SensitiveString(
        json_opt_str(params_json, "entropy_hex")?.ok_or_else(|| {
            "missing required 'entropy_hex' (64 hex chars from crypto.getRandomValues)"
                .to_string()
        })?,
    );
    let salt_hex = SensitiveString(
        json_opt_str(params_json, "salt_hex")?.ok_or_else(|| {
            "missing required 'salt_hex' (32 hex chars from crypto.getRandomValues)".to_string()
        })?,
    );
    let mut seed = parse_nonzero_hex_fixed::<32>(entropy_hex.as_str(), "entropy_hex")?;
    let mut salt = parse_nonzero_hex_fixed::<16>(salt_hex.as_str(), "salt_hex")?;
    let kdf_rounds = parse_new_vault_kdf_rounds(params_json)?;
    let pool_addr = match json_opt_str(params_json, "pool_addr")?.filter(|s| !s.trim().is_empty()) {
        Some(raw) => validate_pool_addr(&raw)?,
        None => "127.0.0.1:18700".to_string(),
    };

    let mcw_bytes =
        encrypt_wallet_bytes_with_salt(&seed, &pool_addr, passphrase.as_str(), kdf_rounds, salt)?;
    zeroize_bytes(&mut salt);
    let mut mcw_b64 = encode_base64(&mcw_bytes);
    let mcw_sha = hex::encode(&sha256(&mcw_bytes));
    let recovery_code = SensitiveString(encode_recovery_code(&seed));
    let mnemonic = SensitiveString(bip39::seed32_to_mnemonic24(&seed));

    let root_seed = SecretBytes::new(seed);
    zeroize_bytes(&mut seed);
    let (handle, unified, fp) = insert_session(root_seed, pool_addr.clone())?;

    let out = format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","mnemonic":"{}","recovery_code":"{}","seed_fingerprint":"{fp}","mcw_base64":"{mcw_b64}","mcw_sha256":"{mcw_sha}","mcw_bytes":{},"pool_addr":"{}"}}"#,
        json_escape(&unified),
        json_escape(mnemonic.as_str()),
        json_escape(recovery_code.as_str()),
        mcw_bytes.len(),
        json_escape(&pool_addr)
    );
    wipe_string(&mut mcw_b64);
    Ok(out)
}

pub fn wallet_unlock_mcw_impl(params_json: &str) -> Result<String, String> {
    let mcw_b64 = SensitiveString(
        json_opt_str(params_json, "mcw_base64")?
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "missing required 'mcw_base64'".to_string())?,
    );
    let passphrase = SensitiveString(
        json_opt_str(params_json, "passphrase")?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required 'passphrase'".to_string())?,
    );
    let mut raw = decode_base64(mcw_b64.as_str(), MAX_WALLET_FILE_BYTES)?;
    let stored = decrypt_wallet_bytes(&raw, passphrase.as_str());
    zeroize_bytes(&mut raw);
    let stored = stored?;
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
    let passphrase = SensitiveString(
        json_opt_str(params_json, "passphrase")?
            .ok_or_else(|| "missing required 'passphrase' to seal MCW1 vault".to_string())?,
    );
    if passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN || passphrase.len() > 512 {
        return Err(format!(
            "passphrase must be {}..=512 characters",
            MIN_BACKUP_PASSPHRASE_LEN
        ));
    }
    let salt_hex = SensitiveString(
        json_opt_str(params_json, "salt_hex")?
            .ok_or_else(|| "missing required 'salt_hex' (32 hex chars)".to_string())?,
    );
    let mut salt = parse_nonzero_hex_fixed::<16>(salt_hex.as_str(), "salt_hex")?;
    let kdf_rounds = parse_new_vault_kdf_rounds(params_json)?;
    let pool_addr = match json_opt_str(params_json, "pool_addr")?.filter(|s| !s.trim().is_empty()) {
        Some(raw) => validate_pool_addr(&raw)?,
        None => "127.0.0.1:18700".to_string(),
    };

    let mnemonic_opt = json_opt_str(params_json, "mnemonic")?
        .filter(|s| !s.trim().is_empty())
        .map(SensitiveString);
    let recovery_opt = json_opt_str(params_json, "recovery_code")?
        .filter(|s| !s.trim().is_empty())
        .map(SensitiveString);
    if mnemonic_opt.is_some() && recovery_opt.is_some() {
        zeroize_bytes(&mut salt);
        return Err(
            "provide only one of 'mnemonic' or 'recovery_code', not both".to_string(),
        );
    }

    let root_seed = if let Some(phrase) = mnemonic_opt {
        let mut arr = bip39::mnemonic_to_seed32(phrase.as_str())?;
        let sb = SecretBytes::new(arr);
        zeroize_bytes(&mut arr);
        sb
    } else if let Some(code) = recovery_opt {
        decode_recovery_code(code.as_str())?
    } else {
        zeroize_bytes(&mut salt);
        return Err("provide either 'mnemonic' (12/24-word BIP-39) or 'recovery_code' (mscseed1...)".to_string());
    };

    let mcw_bytes = encrypt_wallet_bytes_with_salt(
        root_seed.as_bytes(),
        &pool_addr,
        passphrase.as_str(),
        kdf_rounds,
        salt,
    )?;
    zeroize_bytes(&mut salt);
    let mut mcw_b64 = encode_base64(&mcw_bytes);
    let mcw_sha = hex::encode(&sha256(&mcw_bytes));
    let (handle, unified, fp) = insert_session(root_seed, pool_addr.clone())?;

    let out = format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","seed_fingerprint":"{fp}","mcw_base64":"{mcw_b64}","mcw_sha256":"{mcw_sha}","mcw_bytes":{},"pool_addr":"{}"}}"#,
        json_escape(&unified),
        mcw_bytes.len(),
        json_escape(&pool_addr)
    );
    wipe_string(&mut mcw_b64);
    Ok(out)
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
        return Err(
            "recipient must be a bare address without query/fragment or whitespace".to_string(),
        );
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
    allocations()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(ptr as usize, len);
    ptr
}

#[no_mangle]
pub extern "C" fn wasm_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    // Only free a live, registered allocation at its exact allocation
    // length. A mismatched length, an unknown pointer or a second free is
    // refused (the allocation leaks) rather than reconstructing a `Box`
    // with a hostile layout, which would corrupt the heap.
    let registered = {
        let mut guard = allocations().lock().unwrap_or_else(|e| e.into_inner());
        match guard.get(&(ptr as usize)) {
            Some(&alloc_len) if alloc_len == len => {
                guard.remove(&(ptr as usize));
                true
            }
            _ => false,
        }
    };
    if !registered {
        return;
    }
    // SAFETY: `ptr`/`len` are a live `wasm_alloc` allocation (checked above)
    // and it has been removed from the registry, so this is its only free.
    let mut slice = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
    zeroize_bytes(&mut slice);
}

#[no_mangle]
pub extern "C" fn wasm_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // Only free strings this module handed out, and only once: a foreign or
    // already-freed pointer is refused instead of being double-freed.
    let registered = returned_strings()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(ptr as usize))
        .is_some();
    if !registered {
        return;
    }
    // SAFETY: `ptr` came from `to_c_string`'s `CString::into_raw` (checked
    // above) and has been removed from the registry, so this is its only free.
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

fn unwrap_omni_anydata_script(script_bytes: &[u8]) -> Result<&[u8], String> {
    if script_bytes.len() > 83 {
        return Err(format!(
            "OP_RETURN script length {} exceeds 83-byte MAX_OP_RETURN_RELAY",
            script_bytes.len()
        ));
    }
    if script_bytes.len() < 2 || script_bytes[0] != 0x6a {
        return Err("scriptPubKey must start with OP_RETURN (0x6a)".to_string());
    }
    let (push_len, offset) = match script_bytes[1] {
        op @ 1..=75 => (op as usize, 2usize),
        0x4c => {
            if script_bytes.len() < 3 {
                return Err("truncated OP_PUSHDATA1 in OP_RETURN".to_string());
            }
            let len = script_bytes[2] as usize;
            if len <= 75 {
                return Err("non-minimal OP_PUSHDATA1 encoding".to_string());
            }
            (len, 3usize)
        }
        op => {
            return Err(format!("unsupported OP_RETURN push opcode 0x{op:02x}"));
        }
    };
    if offset + push_len != script_bytes.len() {
        return Err("OP_RETURN push length mismatch".to_string());
    }
    let pushed = &script_bytes[offset..];
    if pushed.len() < 8 || &pushed[0..4] != b"omni" {
        return Err("OP_RETURN push missing 'omni' Class C prefix".to_string());
    }
    if &pushed[4..8] != &[0x00, 0x00, 0x00, 0xc8] {
        return Err("expected Omni AnyData header (ver=0, type=200)".to_string());
    }
    Ok(&pushed[8..])
}

/// Decode and verify an `MCPP1` (76B), `MCPR1` (72B), or `DCAN` (65B) Bitcoin L1
/// `OP_RETURN` anchor (or full Class C `OP_RETURN` AnyData `scriptPubKey`) from hex.
///
/// Accepts either a bare hex string or a JSON object `{"payload_hex":"...","now_unix":...}`.
pub fn verify_l1_anchor_impl(raw_input: &str) -> Result<String, String> {
    let trimmed = raw_input.trim();
    let (payload_hex, now_unix) = if trimmed.starts_with('{') {
        let hex_str = json_opt_str(trimmed, "payload_hex")?
            .ok_or_else(|| "missing required 'payload_hex'".to_string())?;
        let now = json_opt_u64(trimmed, "now_unix")?;
        (hex_str, now)
    } else {
        (trimmed.to_string(), None)
    };

    let clean = payload_hex
        .trim()
        .strip_prefix("0x")
        .or_else(|| payload_hex.trim().strip_prefix("0X"))
        .unwrap_or(payload_hex.trim());
    if clean.is_empty() || clean.len() > 512 || clean.len() % 2 != 0 {
        return Err("payload_hex must be non-empty even-length hex <= 256 bytes".to_string());
    }
    let decoded = hex::decode(clean).map_err(|e| format!("invalid payload_hex: {e}"))?;
    let (body, unwrapped_class_c) = if decoded.len() >= 10 && decoded[0] == 0x6a {
        (unwrap_omni_anydata_script(&decoded)?, true)
    } else {
        (decoded.as_slice(), false)
    };

    // 1. MCPP1 (76 bytes): Mastercoin Private Perps Solvency Checkpoint
    if body.len() == 76 && &body[0..5] == b"MCPP1" {
        let version = body[5];
        if version != 1 {
            return Err(format!("unsupported MCPP1 version {version}"));
        }
        let epoch = u64::from_be_bytes(body[6..14].try_into().unwrap());
        let state_root = &body[14..46];
        let mark_price = u64::from_be_bytes(body[46..54].try_into().unwrap());
        let vault_reserves = u64::from_be_bytes(body[54..62].try_into().unwrap());
        let insurance_fund = u64::from_be_bytes(body[62..70].try_into().unwrap());
        let account_count = u32::from_be_bytes(body[70..74].try_into().unwrap());
        let protocol_fee_bps = u16::from_be_bytes(body[74..76].try_into().unwrap());

        if epoch == 0 {
            return Err("MCPP1 epoch must be >= 1".to_string());
        }
        if state_root.iter().all(|&b| b == 0) {
            return Err("MCPP1 state_root must be non-zero".to_string());
        }
        if mark_price == 0 {
            return Err("MCPP1 mark_price must be > 0".to_string());
        }
        if protocol_fee_bps != 0 {
            return Err(format!(
                "MCPP1 zero-tollman violation: protocol_fee_bps={protocol_fee_bps} != 0"
            ));
        }
        if insurance_fund > vault_reserves {
            return Err("MCPP1 insurance_fund exceeds vault_reserves".to_string());
        }
        return Ok(format!(
            r#"{{"ok":true,"kind":"MCPP1","version":1,"unwrapped_class_c":{unwrapped_class_c},"epoch":"{epoch}","state_root_hex":"{}","mark_price":"{mark_price}","vault_reserves_atomic":"{vault_reserves}","insurance_fund_atomic":"{insurance_fund}","account_count":{account_count},"protocol_fee_bps":0}}"#,
            hex::encode(state_root)
        ));
    }

    // 2. MCPR1 (72 bytes): Mastercoin Issuer Proof-of-Reserve Anchor
    if body.len() == 72 && &body[0..5] == b"MCPR1" {
        let version = body[5];
        if version != 1 {
            return Err(format!("unsupported MCPR1 version {version}"));
        }
        let property_id = u32::from_be_bytes(body[6..10].try_into().unwrap());
        let epoch = u64::from_be_bytes(body[10..18].try_into().unwrap());
        let l1_circulating = u64::from_be_bytes(body[18..26].try_into().unwrap());
        let offchain_reserves = u64::from_be_bytes(body[26..34].try_into().unwrap());
        let mut exp_bytes = [0u8; 8];
        exp_bytes[2..8].copy_from_slice(&body[34..40]);
        let expiry_unix = u64::from_be_bytes(exp_bytes);
        let digest = &body[40..72];

        if property_id == 0 {
            return Err("MCPR1 property_id must be >= 1".to_string());
        }
        if epoch == 0 {
            return Err("MCPR1 epoch must be >= 1".to_string());
        }
        if offchain_reserves < l1_circulating {
            return Err(
                "MCPR1 under-collateralized: offchain_reserves < l1_circulating".to_string(),
            );
        }
        if expiry_unix == 0 {
            return Err("MCPR1 expiry_unix must be >= 1".to_string());
        }
        if digest.iter().all(|&b| b == 0) {
            return Err("MCPR1 attestation_digest must be non-zero".to_string());
        }
        if let Some(now) = now_unix {
            if now > expiry_unix {
                return Err(format!(
                    "MCPR1 attestation expired: now_unix ({now}) > expiry_unix ({expiry_unix})"
                ));
            }
        }
        let surplus = offchain_reserves - l1_circulating;
        return Ok(format!(
            r#"{{"ok":true,"kind":"MCPR1","version":1,"unwrapped_class_c":{unwrapped_class_c},"property_id":{property_id},"epoch":"{epoch}","l1_circulating_atomic":"{l1_circulating}","offchain_reserves_atomic":"{offchain_reserves}","reserve_surplus_atomic":"{surplus}","expiry_unix":"{expiry_unix}","attestation_digest_hex":"{}"}}"#,
            hex::encode(digest)
        ));
    }

    // 3. DCAN (65 bytes): Ductor RFC 9162 STH Witness Anchor
    if body.len() == 65 && &body[0..4] == b"DCAN" {
        let version = body[4];
        if version != 1 {
            return Err(format!("unsupported DCAN version {version}"));
        }
        let epoch_seq = u64::from_be_bytes(body[5..13].try_into().unwrap());
        let entry_count = u32::from_be_bytes(body[13..17].try_into().unwrap());
        let merkle_root = &body[17..49];
        let profile_digest = &body[49..65];

        if epoch_seq == 0 {
            return Err("DCAN epoch_seq must be >= 1".to_string());
        }
        if entry_count == 0 || entry_count > 50_000 {
            return Err(format!("DCAN entry_count {entry_count} outside 1..=50000"));
        }
        if merkle_root.iter().all(|&b| b == 0) {
            return Err("DCAN merkle_root must be non-zero".to_string());
        }
        if profile_digest.iter().all(|&b| b == 0) {
            return Err("DCAN profile_digest must be non-zero".to_string());
        }
        return Ok(format!(
            r#"{{"ok":true,"kind":"DCAN","version":1,"unwrapped_class_c":{unwrapped_class_c},"epoch_seq":"{epoch_seq}","entry_count":{entry_count},"merkle_root_hex":"{}","profile_digest_hex":"{}"}}"#,
            hex::encode(merkle_root),
            hex::encode(profile_digest)
        ));
    }

    Err(
        "unrecognized or malformed Bitcoin L1 anchor payload (expected MCPP1 76B, MCPR1 72B, or DCAN 65B)"
            .to_string(),
    )
}

#[no_mangle]
pub extern "C" fn wasm_estimate_send(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| estimate_send_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_verify_l1_anchor(input: *const c_char) -> *mut c_char {
    wasm_guard(|| verify_l1_anchor_impl(read_c_str(input, "input")?))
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
    fn adversarial_json_value_as_key_spoof_and_duplicates() {
        // A top-level string *value* equal to the key name, followed by a
        // colon (malformed JSON), must not shadow the real key.
        assert_eq!(
            json_str(
                r#"{"x":"passphrase" : "SPOOFED","passphrase":"real-pass"}"#,
                "passphrase"
            )
            .as_deref(),
            Some("real-pass")
        );
        // Nested-object and in-string spoofs must not shadow the real key.
        assert_eq!(
            json_str(
                r#"{"outer":{"passphrase":"evil"},"passphrase":"real-pass"}"#,
                "passphrase"
            )
            .as_deref(),
            Some("real-pass")
        );
        assert_eq!(
            json_str(
                r#"{"note":"\"passphrase\":\"evil\"","passphrase":"real-pass"}"#,
                "passphrase"
            )
            .as_deref(),
            Some("real-pass")
        );
        // Duplicate top-level keys are a parser differential: fail closed.
        assert_eq!(
            json_str(
                r#"{"passphrase":"first","passphrase":"second"}"#,
                "passphrase"
            ),
            None
        );
        // A unicode-escaped key is the same key after JSON decoding.
        assert_eq!(
            json_str(r#"{"\u0070assphrase":"escaped-key"}"#, "passphrase").as_deref(),
            Some("escaped-key")
        );
    }

    #[test]
    fn adversarial_json_surrogate_pairs_and_control_chars() {
        assert_eq!(
            json_str(r#"{"passphrase":"a\uD83D\uDE00b"}"#, "passphrase").as_deref(),
            Some("a\u{1F600}b")
        );
        // Lone surrogates are not valid scalar values.
        assert_eq!(
            json_str(r#"{"passphrase":"a\uD83Db"}"#, "passphrase"),
            None
        );
        assert_eq!(
            json_str(r#"{"passphrase":"a\uDE00b"}"#, "passphrase"),
            None
        );
        // Raw (unescaped) control characters inside a string are invalid JSON.
        assert_eq!(
            json_str("{\"passphrase\":\"a\nb\"}", "passphrase"),
            None
        );
    }

    #[test]
    fn adversarial_wallet_create_rejects_zero_entropy_and_weak_kdf() {
        let zero_entropy = format!(
            r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{}","kdf_rounds":1000}}"#,
            "00".repeat(32),
            "11".repeat(16)
        );
        assert!(
            wallet_create_impl(&zero_entropy).is_err(),
            "all-zero (uninitialised) entropy must be refused"
        );
        for rounds in ["1", "999", "4294967296", "5000001"] {
            let weak = format!(
                r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{}","kdf_rounds":{rounds}}}"#,
                "42".repeat(32),
                "11".repeat(16)
            );
            if let Ok(created) = wallet_create_impl(&weak) {
                if let Some(h) = json_u64(&created, "handle") {
                    let _ = wallet_lock_impl(h as u32);
                }
                panic!("kdf_rounds={rounds} must be refused for a new vault");
            }
        }
    }

    #[test]
    fn adversarial_session_handles_are_not_a_predictable_sequence() {
        let mk = |entropy: &str| {
            let req = format!(
                r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{}","kdf_rounds":1000}}"#,
                entropy,
                "11".repeat(16)
            );
            let created = wallet_create_impl(&req).expect("create wallet");
            json_u64(&created, "handle").expect("handle") as u32
        };
        let h1 = mk(&"42".repeat(32));
        let h2 = mk(&"43".repeat(32));
        let _ = wallet_lock_impl(h1);
        let _ = wallet_lock_impl(h2);
        assert_ne!(h1, 0);
        assert_ne!(h2, 0);
        assert_ne!(h1, h2);
        assert_ne!(
            h2,
            h1.wrapping_add(1),
            "session handles must not be a guessable +1 sequence (got {h1}, {h2})"
        );
        assert_ne!(h1, 1, "first session handle must not be the guessable 1");
    }

    #[test]
    fn adversarial_sensitive_string_wipe_zeroes_buffer() {
        let mut s = String::from("correct horse battery staple");
        wipe_string(&mut s);
        assert!(s.as_bytes().iter().all(|&b| b == 0));
        let sensitive = SensitiveString(String::from("hunter2-hunter2"));
        assert_eq!(sensitive.as_str(), "hunter2-hunter2");
        assert_eq!(&*sensitive, "hunter2-hunter2");
    }

    #[test]
    fn adversarial_wasm_free_rejects_mismatched_len_and_double_free() {
        let ptr = wasm_alloc(16);
        assert!(!ptr.is_null());
        // SAFETY: `ptr` is a live 16-byte `wasm_alloc` allocation.
        unsafe { std::ptr::write(ptr, 0xA5) };
        wasm_free(ptr, 8);
        // SAFETY: the mismatched free above must have been refused, so the
        // allocation is still live and readable.
        assert_eq!(unsafe { std::ptr::read(ptr) }, 0xA5);
        wasm_free(ptr, 16);
        wasm_free(ptr, 16);

        let str_ptr = wasm_version();
        let text = take(str_ptr);
        assert!(text.contains("\"ok\":true"), "text: {text}");
        wasm_free_string(str_ptr);
    }

    #[test]
    fn adversarial_unterminated_wasm_alloc_input_is_bounded() {
        let ptr = wasm_alloc(8);
        assert!(!ptr.is_null());
        // SAFETY: `ptr` is a live 8-byte `wasm_alloc` allocation; fill it
        // with no NUL terminator at all.
        unsafe { std::ptr::copy_nonoverlapping(b"AAAAAAAA".as_ptr(), ptr, 8) };
        let out = take(wasm_validate_address(ptr as *const c_char));
        assert!(out.contains("\"ok\":false"), "out: {out}");
        wasm_free(ptr, 8);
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

    #[test]
    fn wasm_verify_l1_anchor_mcpp1_mcpr1_dcan_and_adversarial() {
        let wrap_class_c = |body: &[u8]| -> Vec<u8> {
            let mut pushed = Vec::with_capacity(8 + body.len());
            pushed.extend_from_slice(b"omni");
            pushed.extend_from_slice(&[0x00, 0x00, 0x00, 0xc8]);
            pushed.extend_from_slice(body);
            let mut script = Vec::with_capacity(3 + pushed.len());
            script.push(0x6a);
            if pushed.len() <= 75 {
                script.push(pushed.len() as u8);
            } else {
                script.push(0x4c);
                script.push(pushed.len() as u8);
            }
            script.extend_from_slice(&pushed);
            script
        };

        // 1. Valid MCPP1 (76B)
        let mut mcpp = Vec::with_capacity(76);
        mcpp.extend_from_slice(b"MCPP1");
        mcpp.push(1);
        mcpp.extend_from_slice(&42u64.to_be_bytes());
        mcpp.extend_from_slice(&[0xaa; 32]);
        mcpp.extend_from_slice(&95_000_000_000u64.to_be_bytes());
        mcpp.extend_from_slice(&500_000_000u64.to_be_bytes());
        mcpp.extend_from_slice(&25_000_000u64.to_be_bytes());
        mcpp.extend_from_slice(&128u32.to_be_bytes());
        mcpp.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(mcpp.len(), 76);

        let mcpp_out = take(wasm_verify_l1_anchor(
            CString::new(format!("0x{}", hex::encode(&mcpp))).unwrap().as_ptr(),
        ));
        assert!(mcpp_out.contains("\"ok\":true"), "mcpp_out: {mcpp_out}");
        assert!(mcpp_out.contains("\"kind\":\"MCPP1\""));
        assert!(mcpp_out.contains("\"protocol_fee_bps\":0"));

        // Zero-tollman violation rejected
        let mut bad_toll = mcpp.clone();
        bad_toll[75] = 1;
        let bad_toll_out = take(wasm_verify_l1_anchor(
            CString::new(hex::encode(&bad_toll)).unwrap().as_ptr(),
        ));
        assert!(bad_toll_out.contains("\"ok\":false"));
        assert!(bad_toll_out.contains("zero-tollman"));

        // 2. Valid MCPR1 (72B) wrapped in exact 83B Class C OP_RETURN + expiry check via JSON input
        let mut mcpr = Vec::with_capacity(72);
        mcpr.extend_from_slice(b"MCPR1");
        mcpr.push(1);
        mcpr.extend_from_slice(&31u32.to_be_bytes());
        mcpr.extend_from_slice(&7u64.to_be_bytes());
        mcpr.extend_from_slice(&1_000_000_000u64.to_be_bytes());
        mcpr.extend_from_slice(&1_050_000_000u64.to_be_bytes());
        mcpr.extend_from_slice(&1_800_000_000u64.to_be_bytes()[2..8]);
        mcpr.extend_from_slice(&[0xbb; 32]);
        assert_eq!(mcpr.len(), 72);
        let mcpr_script = wrap_class_c(&mcpr);
        assert_eq!(mcpr_script.len(), 83);

        let mcpr_json_ok = format!(
            r#"{{"payload_hex":"{}","now_unix":1799999999}}"#,
            hex::encode(&mcpr_script)
        );
        let mcpr_out = take(wasm_verify_l1_anchor(
            CString::new(mcpr_json_ok).unwrap().as_ptr(),
        ));
        assert!(mcpr_out.contains("\"ok\":true"), "mcpr_out: {mcpr_out}");
        assert!(mcpr_out.contains("\"kind\":\"MCPR1\""));
        assert!(mcpr_out.contains("\"unwrapped_class_c\":true"));
        assert!(mcpr_out.contains("\"reserve_surplus_atomic\":\"50000000\""));

        // Expired MCPR1 fails closed
        let mcpr_json_exp = format!(
            r#"{{"payload_hex":"{}","now_unix":1800000001}}"#,
            hex::encode(&mcpr_script)
        );
        let exp_out = take(wasm_verify_l1_anchor(
            CString::new(mcpr_json_exp).unwrap().as_ptr(),
        ));
        assert!(exp_out.contains("\"ok\":false"));
        assert!(exp_out.contains("expired"));

        // 3. Valid DCAN (65B) wrapped in 75B Class C OP_RETURN
        let mut dcan = Vec::with_capacity(65);
        dcan.extend_from_slice(b"DCAN");
        dcan.push(1);
        dcan.extend_from_slice(&9u64.to_be_bytes());
        dcan.extend_from_slice(&1024u32.to_be_bytes());
        dcan.extend_from_slice(&[0xcc; 32]);
        dcan.extend_from_slice(&[0xdd; 16]);
        assert_eq!(dcan.len(), 65);
        let dcan_script = wrap_class_c(&dcan);
        assert_eq!(dcan_script.len(), 75);
        let dcan_out = take(wasm_verify_l1_anchor(
            CString::new(hex::encode(&dcan_script)).unwrap().as_ptr(),
        ));
        assert!(dcan_out.contains("\"ok\":true"), "dcan_out: {dcan_out}");
        assert!(dcan_out.contains("\"kind\":\"DCAN\""));
        assert!(dcan_out.contains("\"unwrapped_class_c\":true"));

        // Non-minimal OP_PUSHDATA1 rejected
        let mut non_min = vec![0x6a, 0x4c, 73];
        non_min.extend_from_slice(b"omni");
        non_min.extend_from_slice(&[0, 0, 0, 0xc8]);
        non_min.extend_from_slice(&dcan);
        let non_min_out = take(wasm_verify_l1_anchor(
            CString::new(hex::encode(&non_min)).unwrap().as_ptr(),
        ));
        assert!(non_min_out.contains("\"ok\":false"));
        assert!(non_min_out.contains("non-minimal"));
    }
}
