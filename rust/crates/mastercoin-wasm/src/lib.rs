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

pub mod cold_backup;

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, OnceLock};

use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_private_view::{
    classify_unified_address, parse_network_for_view, PrivateViewState,
};
use mastercoin_shielded::keccak::{sha3_256, shake256};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::subaddress::{ShieldedSubaddress, SubaddressIndex, SubaddressWallet};
use mastercoin_shielded::wallet_daemon::{HybridShieldedAddress, ShieldedWallet};
use mastercoin_shielded::wallet_store::{
    decode_base64, decode_recovery_code, decrypt_wallet_bytes, encode_base64, encode_recovery_code,
    encrypt_wallet_bytes_with_salt, seed_fingerprint_hex, DEFAULT_KDF_ROUNDS,
    MAX_KDF_ROUNDS, MAX_WALLET_FILE_BYTES, MIN_BACKUP_PASSPHRASE_LEN,
};
use mastercoin_shielded::zeroize::{ct_eq_bytes, zeroize_bytes, SecretBytes};
use mastercoin_wire::{bip39, decode_qsb_address, hex, Address, AddressKind, MastercoinPaymentUri, Network, PaymentRail};

mod l1_anchor_verify;
pub mod signet_send;

const ABI_VERSION: u32 = 1;
const MAX_WASM_INPUT_BYTES: usize = 2 * 1024 * 1024;
const NOTES_MAGIC: [u8; 4] = *b"MCN1";
const NOTES_VERSION: u8 = 1;
const MAX_NOTES_BLOB_BYTES: usize = 2 * 1024 * 1024;
const MAX_OPEN_SESSIONS: usize = 16;
/// Floor for KDF rounds on *newly sealed* vaults. Accepting a caller-chosen
/// `kdf_rounds: 1` would make an exported MCW1 backup trivially brute-forceable.
const MIN_NEW_VAULT_KDF_ROUNDS: u32 = 1_000;

struct WasmWalletSession {
    root_seed: SecretBytes<32>,
    private_view: PrivateViewState,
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
static RETURNED_STRINGS: OnceLock<Mutex<BTreeMap<usize, (usize, usize)>>> = OnceLock::new();

fn allocations() -> &'static Mutex<BTreeMap<usize, usize>> {
    ALLOCATIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn returned_strings() -> &'static Mutex<BTreeMap<usize, (usize, usize)>> {
    RETURNED_STRINGS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(crate) fn json_escape(s: &str) -> String {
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
    // Wallet results can carry a mnemonic/recovery code, so the source
    // buffer is volatile-wiped once its bytes are copied out.
    if s.as_bytes().contains(&0) {
        s = r#"{"ok":false,"error":"internal CString error"}"#.to_string();
    }
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    wipe_string(&mut s);
    // Record the exact (length, capacity) of the leaked allocation so
    // `wasm_free_string` can reconstruct it WITHOUT calling strlen on the
    // buffer: a host that zeroes the string before freeing it (the old
    // web wallet `_readAndFree` did exactly that) must not change the
    // deallocation size -- strlen on a zeroed buffer returns 0 and the
    // allocator aborts on the size mismatch.
    let len = bytes.len();
    let cap = bytes.capacity();
    let ptr = bytes.as_mut_ptr() as *mut c_char;
    std::mem::forget(bytes);
    returned_strings()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(ptr as usize, (len, cap));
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
        return Err(format!(
            "{label} pointer must be allocated via wasm_alloc (unregistered pointer refused)"
        ));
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
pub(crate) fn parse_json_string_token(json: &str, quote_idx: usize) -> Option<(String, usize)> {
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

pub(crate) fn find_json_key_value_checked<'a>(json: &'a str, key: &str) -> Result<Option<&'a str>, String> {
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

pub(crate) fn is_json_null(val: &str) -> bool {
    val.starts_with("null")
        && val[4..]
            .chars()
            .next()
            .map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n'))
}

pub(crate) fn json_opt_str(json: &str, key: &str) -> Result<Option<String>, String> {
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

pub(crate) fn json_opt_u64(json: &str, key: &str) -> Result<Option<u64>, String> {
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

pub(crate) fn json_opt_bool(json: &str, key: &str) -> Result<Option<bool>, String> {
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

fn skip_json_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn json_value_span_end(val: &str, open: u8, close: u8) -> Result<usize, String> {
    let bytes = val.as_bytes();
    if bytes.first() != Some(&open) {
        return Err("JSON value has unexpected opening delimiter".to_string());
    }
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let Some((_, end)) = parse_json_string_token(val, i) else {
                    return Err("malformed JSON string inside nested value".to_string());
                };
                i = end;
                continue;
            }
            b if b == open => depth += 1,
            b if b == close => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Err("unterminated nested JSON value".to_string())
}

pub(crate) fn json_opt_object<'a>(json: &'a str, key: &str) -> Result<Option<&'a str>, String> {
    let Some(val) = find_json_key_value_checked(json, key)? else {
        return Ok(None);
    };
    if is_json_null(val) {
        return Ok(None);
    }
    if !val.starts_with('{') {
        return Err(format!("'{key}' must be a JSON object"));
    }
    let end = json_value_span_end(val, b'{', b'}')?;
    Ok(Some(&val[..end]))
}

pub(crate) fn json_opt_str_array(json: &str, key: &str) -> Result<Option<Vec<String>>, String> {
    let Some(val) = find_json_key_value_checked(json, key)? else {
        return Ok(None);
    };
    if is_json_null(val) {
        return Ok(None);
    }
    if !val.starts_with('[') {
        return Err(format!("'{key}' must be a JSON array of strings"));
    }
    let end = json_value_span_end(val, b'[', b']')?;
    let arr = &val[..end];
    let bytes = arr.as_bytes();
    let mut i = skip_json_ws(bytes, 1);
    let mut out = Vec::new();
    if bytes.get(i) == Some(&b']') {
        return Ok(Some(out));
    }
    loop {
        if out.len() >= 64 {
            return Err(format!("'{key}' exceeds maximum of 64 entries"));
        }
        if bytes.get(i) != Some(&b'"') {
            return Err(format!("'{key}' entries must be JSON strings"));
        }
        let Some((decoded, next)) = parse_json_string_token(arr, i) else {
            return Err(format!("invalid JSON string in '{key}'"));
        };
        out.push(decoded);
        i = skip_json_ws(bytes, next);
        match bytes.get(i) {
            Some(&b',') => {
                i = skip_json_ws(bytes, i + 1);
            }
            Some(&b']') => return Ok(Some(out)),
            _ => return Err(format!("malformed JSON array for '{key}'")),
        }
    }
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
#[allow(dead_code)]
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
    let private_view = PrivateViewState::from_seed(LedgerNetwork::Signet, *root_seed.as_bytes())
        .map_err(|e| format!("signet private view: {e}"))?;
    guard.insert(
        handle,
        WasmWalletSession {
            root_seed,
            private_view,
        },
    );
    Ok((handle, unified, fp))
}

// ---------------------------------------------------------------------------
// Core WASM implementations (testable natively AND inside wasm32)
// ---------------------------------------------------------------------------

pub fn version_impl() -> String {
    format!(
        r#"{{"ok":true,"abi_version":{},"crate_version":"{}","target":"wasm32","capabilities":["shielded_v1_msc1","subaddress_v2_msc1","bip39_24word","mcw1_backup","mscseed1_recovery","universal_payment_uri","send_studio_estimator","qsb_bundle_auditor","l1_dcan_salted_inclusion","signet_smsc1_private_view","signet_send_experimental"]}}"#,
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
    if let Some((network, v1)) = classify_unified_address(trimmed) {
        let net_name = match network {
            LedgerNetwork::Mainnet => "mainnet",
            LedgerNetwork::Testnet => "testnet",
            LedgerNetwork::Signet => "signet",
            LedgerNetwork::Regtest => "regtest",
        };
        let ver = if v1 { "v1" } else { "v0" };
        return Ok(format!(
            r#"{{"ok":true,"valid":true,"kind":"unified_private_{ver}","network":"{net_name}","recommended_rail":"stark_private","private":true,"quantum_safe":true,"label":"Canonical private STARK address ({net_name}, {ver})"}}"#
        ));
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

fn network_label(network: LedgerNetwork) -> &'static str {
    match network {
        LedgerNetwork::Mainnet => "mainnet",
        LedgerNetwork::Testnet => "testnet",
        LedgerNetwork::Signet => "signet",
        LedgerNetwork::Regtest => "regtest",
    }
}

fn asset_label(asset: u32) -> String {
    if asset == 1 {
        "MSC".to_string()
    } else {
        format!("property {asset}")
    }
}

fn notes_kdf(seed: &[u8; 32], salt: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let mut pre = Vec::with_capacity(32 + 32 + 16);
    pre.extend_from_slice(b"Mastercoin:WebPrivateNotes:v1:");
    pre.extend_from_slice(seed);
    pre.extend_from_slice(salt);
    let master = sha3_256(&pre);
    zeroize_bytes(&mut pre);
    let mut enc_in = [0u8; 36];
    enc_in[..32].copy_from_slice(&master);
    enc_in[32..].copy_from_slice(b"ENC1");
    let enc = sha3_256(&enc_in);
    let mut mac_in = [0u8; 36];
    mac_in[..32].copy_from_slice(&master);
    mac_in[32..].copy_from_slice(b"MAC1");
    let mac = sha3_256(&mac_in);
    zeroize_bytes(&mut enc_in);
    zeroize_bytes(&mut mac_in);
    (enc, mac)
}

fn seal_notes_blob(seed: &[u8; 32], plaintext: &[u8], salt: [u8; 16]) -> Result<Vec<u8>, String> {
    if plaintext.len() > MAX_NOTES_BLOB_BYTES {
        return Err("notes record is too large".into());
    }
    let (mut enc_key, mut mac_key) = notes_kdf(seed, &salt);
    let mut ks_in = [0u8; 48];
    ks_in[..32].copy_from_slice(&enc_key);
    ks_in[32..].copy_from_slice(&salt);
    let mut keystream = shake256(&ks_in, plaintext.len());
    let mut ct = vec![0u8; plaintext.len()];
    for i in 0..plaintext.len() {
        ct[i] = plaintext[i] ^ keystream[i];
    }
    let mut mac_buf = Vec::with_capacity(32 + 4 + 1 + 16 + ct.len());
    mac_buf.extend_from_slice(&mac_key);
    mac_buf.extend_from_slice(&NOTES_MAGIC);
    mac_buf.push(NOTES_VERSION);
    mac_buf.extend_from_slice(&salt);
    mac_buf.extend_from_slice(&ct);
    let mac = sha3_256(&mac_buf);
    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut ks_in);
    zeroize_bytes(&mut keystream);
    zeroize_bytes(&mut mac_buf);
    let mut out = Vec::with_capacity(4 + 1 + 16 + 32 + ct.len());
    out.extend_from_slice(&NOTES_MAGIC);
    out.push(NOTES_VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_notes_blob(seed: &[u8; 32], data: &[u8]) -> Result<String, String> {
    if data.len() > MAX_NOTES_BLOB_BYTES + 53 {
        return Err("encrypted notes exceed maximum size".into());
    }
    if data.len() < 4 + 1 + 16 + 32 {
        return Err("encrypted notes too short".into());
    }
    if data[0..4] != NOTES_MAGIC {
        return Err("invalid encrypted notes magic".into());
    }
    if data[4] != NOTES_VERSION {
        return Err("unsupported encrypted notes version".into());
    }
    let salt: [u8; 16] = data[5..21].try_into().unwrap();
    let mac_stored = &data[21..53];
    let ct = &data[53..];
    let (mut enc_key, mut mac_key) = notes_kdf(seed, &salt);
    let mut mac_buf = Vec::with_capacity(32 + 4 + 1 + 16 + ct.len());
    mac_buf.extend_from_slice(&mac_key);
    mac_buf.extend_from_slice(&NOTES_MAGIC);
    mac_buf.push(NOTES_VERSION);
    mac_buf.extend_from_slice(&salt);
    mac_buf.extend_from_slice(ct);
    let mac_expected = sha3_256(&mac_buf);
    let mac_ok = ct_eq_bytes(mac_stored, &mac_expected);
    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut mac_buf);
    if !mac_ok {
        zeroize_bytes(&mut enc_key);
        return Err("encrypted notes failed authentication".into());
    }
    let mut ks_in = [0u8; 48];
    ks_in[..32].copy_from_slice(&enc_key);
    ks_in[32..].copy_from_slice(&salt);
    let mut keystream = shake256(&ks_in, ct.len());
    let mut pt = vec![0u8; ct.len()];
    for i in 0..ct.len() {
        pt[i] = ct[i] ^ keystream[i];
    }
    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut ks_in);
    zeroize_bytes(&mut keystream);
    let text = String::from_utf8(pt).map_err(|_| "encrypted notes are not valid UTF-8".to_string())?;
    Ok(text)
}

fn session_mut(handle: u32) -> Result<std::sync::MutexGuard<'static, BTreeMap<u32, WasmWalletSession>>, String> {
    sessions()
        .lock()
        .map_err(|_| "WASM session lock poisoned".to_string())
        .and_then(|g| {
            if g.contains_key(&handle) {
                Ok(g)
            } else {
                Err("invalid or locked wallet handle".to_string())
            }
        })
}

pub fn private_address_impl(handle: u32, network: &str) -> Result<String, String> {
    let net = parse_network_for_view(network)?;
    let mut guard = session_mut(handle)?;
    let sess = guard.get_mut(&handle).unwrap();
    if sess.private_view.network != net {
        sess.private_view = PrivateViewState::from_seed(net, *sess.root_seed.as_bytes())?;
    }
    let addr = sess.private_view.private_address();
    Ok(format!(
        r#"{{"ok":true,"network":"{}","address":"{}"}}"#,
        network_label(net),
        json_escape(&addr)
    ))
}

pub fn private_import_note_impl(params_json: &str) -> Result<String, String> {
    let handle = json_opt_u64(params_json, "handle")?
        .ok_or_else(|| "missing required 'handle'".to_string())? as u32;
    let packet = json_opt_str(params_json, "packet")?
        .ok_or_else(|| "missing required 'packet'".to_string())?;
    let mut guard = session_mut(handle)?;
    let sess = guard.get_mut(&handle).unwrap();
    let outcome = sess.private_view.import_packet(&packet, true)?;
    Ok(format!(
        r#"{{"ok":true,"imported":{},"asset":{},"amount":{},"leaf":{},"wal_checked":{}}}"#,
        outcome.imported, outcome.asset, outcome.amount, outcome.leaf, sess.private_view.wal_checked
    ))
}

pub fn private_sync_wal_impl(params_json: &str) -> Result<String, String> {
    let handle = json_opt_u64(params_json, "handle")?
        .ok_or_else(|| "missing required 'handle'".to_string())? as u32;
    let wal_hex = json_opt_str(params_json, "wal_hex")?;
    let wal_text = json_opt_str(params_json, "wal")?;
    let wal_bytes = if let Some(hx) = wal_hex.filter(|s| !s.trim().is_empty()) {
        hex::decode(hx.trim()).map_err(|_| "wal_hex must be valid hex".to_string())?
    } else if let Some(text) = wal_text {
        text.into_bytes()
    } else {
        return Err("missing required 'wal' or 'wal_hex'".to_string());
    };
    let mut guard = session_mut(handle)?;
    let sess = guard.get_mut(&handle).unwrap();
    let summary = sess.private_view.sync_from_wal_file(&wal_bytes)?;
    Ok(format!(
        r#"{{"ok":true,"leaf_count":{},"unspent_notes":{},"newly_marked_spent":{},"exit_only_mode":{},"terminal_drain_mode":{},"wal_checked":true}}"#,
        summary.leaf_count,
        summary.unspent_notes,
        summary.newly_marked_spent,
        summary.exit_only_mode,
        summary.terminal_drain_mode
    ))
}

pub fn private_balance_impl(handle: u32) -> Result<String, String> {
    let guard = session_mut(handle)?;
    let sess = guard.get(&handle).unwrap();
    let view = &sess.private_view;
    let wal_checked = view.wal_checked;
    let status = if wal_checked {
        "checked_against_imported_wal"
    } else {
        "from_imported_notes_only"
    };
    let mut assets = String::from("[");
    for (i, (asset, amount)) in view.unspent_by_asset().iter().enumerate() {
        if i > 0 {
            assets.push(',');
        }
        assets.push_str(&format!(
            r#"{{"asset":{asset},"name":"{}","unspent_atomic":"{amount}","status":"{status}"}}"#,
            json_escape(&asset_label(*asset))
        ));
    }
    assets.push(']');
    Ok(format!(
        r#"{{"ok":true,"network":"{}","address":"{}","wal_checked":{wal_checked},"status":"{status}","note_count":{},"assets":{assets}}}"#,
        network_label(view.network),
        json_escape(&view.private_address()),
        view.notes.len()
    ))
}

pub fn private_notes_seal_impl(params_json: &str) -> Result<String, String> {
    let handle = json_opt_u64(params_json, "handle")?
        .ok_or_else(|| "missing required 'handle'".to_string())? as u32;
    let salt_hex = json_opt_str(params_json, "salt_hex")?
        .ok_or_else(|| "missing required 'salt_hex'".to_string())?;
    let salt = parse_nonzero_hex_fixed::<16>(&salt_hex, "salt_hex")?;
    let guard = session_mut(handle)?;
    let sess = guard.get(&handle).unwrap();
    let mut plaintext = sess.private_view.serialize_notes().into_bytes();
    let blob = seal_notes_blob(sess.root_seed.as_bytes(), &plaintext, salt)?;
    zeroize_bytes(&mut plaintext);
    Ok(format!(
        r#"{{"ok":true,"notes_base64":"{}"}}"#,
        encode_base64(&blob)
    ))
}

pub fn private_notes_open_impl(params_json: &str) -> Result<String, String> {
    let handle = json_opt_u64(params_json, "handle")?
        .ok_or_else(|| "missing required 'handle'".to_string())? as u32;
    let blob_b64 = json_opt_str(params_json, "notes_base64")?
        .ok_or_else(|| "missing required 'notes_base64'".to_string())?;
    let raw = decode_base64(&blob_b64, MAX_NOTES_BLOB_BYTES + 53)?;
    let mut guard = session_mut(handle)?;
    let sess = guard.get_mut(&handle).unwrap();
    let text = open_notes_blob(sess.root_seed.as_bytes(), &raw)?;
    sess.private_view.restore_notes(&text)?;
    Ok(r#"{"ok":true,"restored":true}"#.to_string())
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
    let alloc = returned_strings()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(ptr as usize));
    let Some((len, cap)) = alloc else {
        return;
    };
    // SAFETY: `ptr` came from `to_c_string`'s leaked `Vec<u8>` with exactly
    // this (len, cap) (checked above) and has been removed from the
    // registry, so this is its only free. The reconstruction never reads
    // the buffer contents, so a host that already zeroed the string cannot
    // corrupt the deallocation size.
    let mut bytes = unsafe { Vec::from_raw_parts(ptr as *mut u8, len, cap) };
    zeroize_bytes(&mut bytes);
    drop(bytes);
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

/// Read-only rollover inspect. New export; does not overlap `wasm_verify_l1_anchor`.
pub fn assess_address_exposure_impl(params_json: &str) -> Result<String, String> {
    mastercoin_tx::assess_address_exposure_json(params_json)
}

/// Unsigned Send-All-then-BTC rollover plan + BIP-174 PSBT. New export.
pub fn build_rollover_plan_impl(params_json: &str) -> Result<String, String> {
    mastercoin_tx::build_rollover_plan_json(params_json)
}

#[no_mangle]
pub extern "C" fn wasm_assess_address_exposure(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| assess_address_exposure_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_build_rollover_plan(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| build_rollover_plan_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_verify_l1_anchor(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| l1_anchor_verify::verify_l1_anchor_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_private_address(handle: u32, network: *const c_char) -> *mut c_char {
    wasm_guard(|| private_address_impl(handle, read_c_str(network, "network")?))
}

#[no_mangle]
pub extern "C" fn wasm_private_import_note(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| private_import_note_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_private_sync_wal(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| private_sync_wal_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_private_balance(handle: u32) -> *mut c_char {
    wasm_guard(|| private_balance_impl(handle))
}

#[no_mangle]
pub extern "C" fn wasm_private_notes_seal(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| private_notes_seal_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_private_notes_open(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| private_notes_open_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_backup_split_shares(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| cold_backup::split_shares_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_backup_combine_shares(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| cold_backup::combine_shares_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_backup_verify_mcw(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| cold_backup::verify_mcw_backup_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_signet_build_send(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| signet_send::signet_build_send_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_signet_sign_send(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| signet_send::signet_sign_send_impl(read_c_str(params_json, "params_json")?))
}

#[no_mangle]
pub extern "C" fn wasm_signet_wallet_addresses(params_json: *const c_char) -> *mut c_char {
    wasm_guard(|| signet_send::signet_wallet_addresses_impl(read_c_str(params_json, "params_json")?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn take(ptr: *mut c_char) -> String {
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        wasm_free_string(ptr);
        s
    }

    fn call_wasm_str(s: &str, f: extern "C" fn(*const c_char) -> *mut c_char) -> String {
        let bytes = s.as_bytes();
        let len = bytes.len() + 1;
        let ptr = wasm_alloc(len);
        assert!(!ptr.is_null());
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            *ptr.add(bytes.len()) = 0;
        }
        let out = take(f(ptr as *const c_char));
        wasm_free(ptr, len);
        out
    }

    #[test]
    fn wasm_wallet_create_subaddress_mcw_unlock_and_bip39_restore() {
        let ver = take(wasm_version());
        assert!(ver.contains("\"target\":\"wasm32\""), "ver: {ver}");

        // Wave 8B W-01: unregistered raw pointers outside wasm_alloc MUST fail closed.
        let unregistered = CString::new("{}").unwrap();
        let refused = take(wasm_wallet_create(unregistered.as_ptr()));
        assert!(
            refused.contains("must be allocated via wasm_alloc"),
            "expected W-01 refusal for unregistered pointer, got: {refused}"
        );

        let req = format!(
            r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{}","kdf_rounds":1000}}"#,
            "42".repeat(32),
            "11".repeat(16)
        );
        let created = call_wasm_str(&req, wasm_wallet_create);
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

        let val = call_wasm_str(&sub_addr, wasm_validate_address);
        assert!(val.contains("\"kind\":\"shielded_subaddress_v2\""), "val: {val}");

        let locked = take(wasm_wallet_lock(handle));
        assert!(locked.contains("\"locked\":true"));

        // Unlock from MCW1
        let unlock_req = format!(
            r#"{{"mcw_base64":"{mcw_b64}","passphrase":"strong-browser-pass"}}"#
        );
        let unlocked = call_wasm_str(&unlock_req, wasm_wallet_unlock_mcw);
        assert_eq!(json_str(&unlocked, "address").unwrap(), addr);
        let h2 = json_u64(&unlocked, "handle").unwrap() as u32;
        let _ = take(wasm_wallet_lock(h2));

        // Restore from 24-word BIP-39 mnemonic produces exact same address
        let rest_req = format!(
            r#"{{"mnemonic":"{mnemonic}","passphrase":"new-vault-passphrase","salt_hex":"{}","kdf_rounds":1000}}"#,
            "22".repeat(16)
        );
        let restored = call_wasm_str(&rest_req, wasm_wallet_restore);
        assert_eq!(json_str(&restored, "address").unwrap(), addr);
        let h3 = json_u64(&restored, "handle").unwrap() as u32;
        let _ = take(wasm_wallet_lock(h3));
    }

    #[test]
    fn payment_uri_accepts_own_shielded_v1_and_v2_addresses() {
        let req = format!(
            r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{}","kdf_rounds":1000}}"#,
            "42".repeat(32),
            "11".repeat(16)
        );
        let created = wallet_create_impl(&req).expect("create wallet");
        let addr = json_str(&created, "address").unwrap();
        let handle = json_u64(&created, "handle").unwrap() as u32;
        let uri = build_payment_uri_impl(&format!(
            r#"{{"recipient":"{addr}","asset_id":31,"amount_atomic":100000000,"rails":"btc,xmr,arb-usdt"}}"#
        ))
        .expect("payment URI for own v1 address");
        assert!(uri.contains("\"uri\":\"mastercoin:msc1"), "uri: {uri}");
        let sub = wallet_subaddress_impl(handle, 0, 1).expect("subaddress");
        let sub_addr = json_str(&sub, "address").unwrap();
        let sub_uri = build_payment_uri_impl(&format!(
            r#"{{"recipient":"{sub_addr}","asset_id":31,"amount_atomic":100000000}}"#
        ))
        .expect("payment URI for own v2 subaddress");
        assert!(sub_uri.contains("\"uri\":\"mastercoin:msc1"), "uri: {sub_uri}");
        let mut bad = addr.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == 'q' { 'p' } else { 'q' });
        assert!(
            build_payment_uri_impl(&format!(r#"{{"recipient":"{bad}"}}"#)).is_err(),
            "tampered shielded address must be rejected"
        );
        let _ = wallet_lock_impl(handle);
    }

    #[test]
    fn payment_uri_build_preserves_canonical_stark_private_network() {
        let addr = "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu";
        let uri = build_payment_uri_impl(&format!(
            r#"{{"recipient":"{addr}","asset_id":1,"amount_atomic":100000000}}"#
        ))
        .expect("canonical Signet StarkPrivate URI");
        assert!(uri.contains(&format!("mastercoin:{addr}")), "uri: {uri}");
        let parsed = MastercoinPaymentUri::parse(&format!("mastercoin:{addr}")).unwrap();
        assert_eq!(
            parsed.recipient_kind,
            mastercoin_wire::RecipientKind::StarkPrivate
        );
        assert_eq!(parsed.network, mastercoin_wire::UriNetwork::Signet);
        let val = validate_address_impl(addr).unwrap();
        assert!(val.contains("\"ok\":true"), "val: {val}");
        assert!(val.contains("\"valid\":true"), "val: {val}");
        assert!(
            val.contains("\"kind\":\"unified_private_v0\""),
            "val: {val}"
        );
        assert!(val.contains("\"network\":\"signet\""), "val: {val}");
        assert!(
            val.contains("\"recommended_rail\":\"stark_private\""),
            "val: {val}"
        );
        assert!(val.contains("\"private\":true"), "val: {val}");
    }

    #[test]
    fn unified_private_v0_v1_vectors_validate_and_preserve_in_payment_uri() {
        // Canonical vectors from UNIFIED-MSC1-ADDRESS-SPEC.md section 6.1.
        let vectors: [(&str, &str, &str, mastercoin_wire::UriNetwork); 8] = [
            (
                "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6",
                "unified_private_v0",
                "mainnet",
                mastercoin_wire::UriNetwork::Mainnet,
            ),
            (
                "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu",
                "unified_private_v0",
                "signet",
                mastercoin_wire::UriNetwork::Signet,
            ),
            (
                "tmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sgclhu0",
                "unified_private_v0",
                "testnet",
                mastercoin_wire::UriNetwork::Testnet,
            ),
            (
                "rmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sjpr0e8",
                "unified_private_v0",
                "regtest",
                mastercoin_wire::UriNetwork::Regtest,
            ),
            (
                "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ul680km",
                "unified_private_v1",
                "mainnet",
                mastercoin_wire::UriNetwork::Mainnet,
            ),
            (
                "smsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9u0hpdln",
                "unified_private_v1",
                "signet",
                mastercoin_wire::UriNetwork::Signet,
            ),
            (
                "tmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ue4ujr3",
                "unified_private_v1",
                "testnet",
                mastercoin_wire::UriNetwork::Testnet,
            ),
            (
                "rmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uxyc8mq",
                "unified_private_v1",
                "regtest",
                mastercoin_wire::UriNetwork::Regtest,
            ),
        ];
        for (addr, kind, network, uri_network) in vectors {
            let val = validate_address_impl(addr).unwrap();
            assert!(val.contains("\"ok\":true"), "{addr} val: {val}");
            assert!(val.contains("\"valid\":true"), "{addr} val: {val}");
            assert!(
                val.contains(&format!("\"kind\":\"{kind}\"")),
                "{addr} val: {val}"
            );
            assert!(
                val.contains(&format!("\"network\":\"{network}\"")),
                "{addr} val: {val}"
            );
            assert!(
                val.contains("\"recommended_rail\":\"stark_private\""),
                "{addr} val: {val}"
            );
            assert!(val.contains("\"private\":true"), "{addr} val: {val}");

            let uri = build_payment_uri_impl(&format!(
                r#"{{"recipient":"{addr}","asset_id":1,"amount_atomic":100000000}}"#
            ))
            .unwrap_or_else(|e| panic!("payment URI for {addr}: {e}"));
            assert!(
                uri.contains(&format!("mastercoin:{addr}")),
                "{addr} uri: {uri}"
            );
            let parsed = MastercoinPaymentUri::parse(&format!("mastercoin:{addr}")).unwrap();
            assert_eq!(parsed.recipient, addr, "{addr}");
            assert_eq!(
                parsed.recipient_kind,
                mastercoin_wire::RecipientKind::StarkPrivate,
                "{addr}"
            );
            assert_eq!(parsed.network, uri_network, "{addr}");
        }
    }

    #[test]
    fn unified_private_adversarial_vectors_are_refused() {
        // Adversarial vectors from UNIFIED-MSC1-ADDRESS-SPEC.md section 6.2:
        // bad checksum, plain Bech32, truncated/trailing payloads, and the
        // retired mscp1/smscp1/tmscp1/rmscp1/mscq1 prefixes.
        let refused = [
            // ADV_BAD_CHECKSUM
            "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfrq",
            // ADV_PLAIN_BECH32
            "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sktt9xc",
            // ADV_V0_TRUNCATED_32B
            "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqqq54qyxv",
            // ADV_V0_TRAILING_34B
            "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqqrh2ljw",
            // ADV_V1_TRUNCATED_65B
            "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfwr5h608",
            // ADV_V1_TRAILING_67B
            "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uqqraar9p",
            // ADV_LEGACY_HRP_MSCP / SMSCP / TMSCP / RMSCP / MSCQ
            "mscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s4tsk07",
            "smscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s8ymq8z",
            "tmscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s22y4g4",
            "rmscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9stx38ck",
            "mscq1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uzy3yv0",
        ];
        for addr in refused {
            let val = validate_address_impl(addr).unwrap();
            assert!(val.contains("\"valid\":false"), "{addr} val: {val}");
            assert!(
                !val.contains("unified_private_v0"),
                "{addr} val: {val}"
            );
            assert!(
                !val.contains("unified_private_v1"),
                "{addr} val: {val}"
            );
            assert!(
                build_payment_uri_impl(&format!(r#"{{"recipient":"{addr}"}}"#)).is_err(),
                "payment URI must refuse {addr}"
            );
        }

        // ADV_POOL_HRP_REJECTED: the internal mscpool1 vector must never be
        // classified as a unified private receiver, and URI building refuses it.
        let pool = "mscpool1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swgpkk9";
        let val = validate_address_impl(pool).unwrap();
        assert!(
            !val.contains("unified_private_v0"),
            "pool val: {val}"
        );
        assert!(
            !val.contains("unified_private_v1"),
            "pool val: {val}"
        );
        assert!(
            build_payment_uri_impl(&format!(r#"{{"recipient":"{pool}"}}"#)).is_err(),
            "payment URI must refuse internal mscpool1 vector"
        );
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
    fn wasm_verify_l1_anchor_c_abi_roundtrip_and_free() {
        let out = call_wasm_str("{", wasm_verify_l1_anchor);
        assert!(out.contains("\"valid\":false"), "out: {out}");
        assert!(out.contains("\"error\":"), "out: {out}");
        let ver = take(wasm_version());
        assert!(ver.contains("l1_dcan_salted_inclusion"), "ver: {ver}");
    }

    #[test]
    fn free_string_survives_host_zeroing_buffer_first() {
        // Regression for the live wallet.mastercoin.org panic: the old JS
        // `_readAndFree` zeroed the returned string in linear memory BEFORE
        // calling `wasm_free_string`, so a strlen-based reconstruction saw
        // length 0 and the allocator aborted on the size mismatch.
        let ptr = wasm_version();
        assert!(!ptr.is_null());
        let len = unsafe { CStr::from_ptr(ptr) }.to_bytes_with_nul().len();
        // SAFETY: `ptr` is a live string this module handed out; simulate
        // the hostile/buggy host wiping every byte before the free.
        unsafe { std::ptr::write_bytes(ptr as *mut u8, 0, len) };
        wasm_free_string(ptr);
        // The allocator must still be healthy afterwards.
        let text = take(wasm_version());
        assert!(text.contains("\"ok\":true"), "text: {text}");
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
    fn signet_private_view_derives_smsc1_and_rejects_foreign_packets() {
        let req = format!(
            r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{}","kdf_rounds":1000}}"#,
            "42".repeat(32),
            "11".repeat(16)
        );
        let created = wallet_create_impl(&req).expect("create wallet");
        let handle = json_u64(&created, "handle").unwrap() as u32;
        let addr = private_address_impl(handle, "signet").expect("smsc1");
        let smsc1 = json_str(&addr, "address").unwrap();
        assert!(smsc1.starts_with("smsc1"), "{smsc1}");
        assert_eq!(smsc1.len(), 64);
        assert!(private_address_impl(handle, "mainnet").is_err());

        let other_req = format!(
            r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{}","kdf_rounds":1000}}"#,
            "43".repeat(32),
            "11".repeat(16)
        );
        let other = wallet_create_impl(&other_req).expect("other wallet");
        let other_handle = json_u64(&other, "handle").unwrap() as u32;
        let other_addr = json_str(
            &private_address_impl(other_handle, "signet").unwrap(),
            "address",
        )
        .unwrap();
        assert_ne!(other_addr, smsc1);

        let bal = private_balance_impl(handle).unwrap();
        assert!(bal.contains("\"status\":\"from_imported_notes_only\""), "{bal}");
        assert!(bal.contains("\"wal_checked\":false"), "{bal}");
        assert!(!bal.contains("\"verified\""), "{bal}");

        let bad = private_import_note_impl(&format!(
            r#"{{"handle":{handle},"packet":"version=1\nnetwork=2\nasset=1\namount=1\nsalt={}\ncommitment={}\nleaf={}\n"}}"#,
            "11".repeat(32),
            "22".repeat(32),
            "22".repeat(32)
        ));
        assert!(bad.is_err(), "tampered/foreign packet must fail: {bad:?}");

        let sealed = private_notes_seal_impl(&format!(
            r#"{{"handle":{handle},"salt_hex":"{}"}}"#,
            "33".repeat(16)
        ))
        .unwrap();
        let notes_b64 = json_str(&sealed, "notes_base64").unwrap();
        private_notes_open_impl(&format!(
            r#"{{"handle":{handle},"notes_base64":"{notes_b64}"}}"#
        ))
        .unwrap();
        let restored = private_balance_impl(handle).unwrap();
        assert!(
            restored.contains("\"wal_checked\":false"),
            "restored notes must not be trusted as WAL-checked: {restored}"
        );
        assert!(
            restored.contains("\"status\":\"from_imported_notes_only\""),
            "{restored}"
        );

        let _ = wallet_lock_impl(handle);
        let _ = wallet_lock_impl(other_handle);
    }

    #[test]
    fn wasm_rollover_inspect_plan_and_secret_reject() {
        let src = {
            let sk = mastercoin_tx::crypto::SecretKey::from_bytes([0x42; 32], Network::Mainnet).unwrap();
            Address::p2pkh_from_pubkey(&sk.compressed_pubkey(), Network::Mainnet).encode()
        };
        let dst = {
            let sk = mastercoin_tx::crypto::SecretKey::from_bytes([0x43; 32], Network::Mainnet).unwrap();
            Address::p2pkh_from_pubkey(&sk.compressed_pubkey(), Network::Mainnet).encode()
        };
        let source = Address::parse(&src).unwrap();
        let prev = mastercoin_wire::tx::Transaction {
            version: 1,
            inputs: vec![mastercoin_wire::tx::TxIn {
                previous_output: mastercoin_wire::tx::OutPoint {
                    txid: [0x11; 32],
                    vout: 0xffff_ffff,
                },
                script_sig: vec![0x11],
                sequence: mastercoin_wire::tx::DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![mastercoin_wire::tx::TxOut {
                value: 500_000,
                script_pubkey: source.script_pubkey(),
            }],
            lock_time: 0,
        };
        let prev_txid = prev.txid_hex();
        let prev_hex = mastercoin_wire::hex::encode(&prev.serialize_legacy());
        let inspect = format!(
            r#"{{"address":"{src}","spent_from":true,"utxos":[{{"txid":"{prev_txid}","vout":0,"sats":500000}}],"properties":[{{"property_id":1,"balance":1000}}]}}"#
        );
        let report = call_wasm_str(&inspect, wasm_assess_address_exposure);
        assert!(report.contains("\"ok\":true"), "{report}");
        assert!(report.contains("\"pubkey_exposed\":true"), "{report}");
        assert!(report.contains("\"legacy_p2pkh\":true"), "{report}");

        let secret = format!(r#"{{"address":"{src}","wif":"not-a-real-wif","utxos":[]}}"#);
        let rejected = call_wasm_str(&secret, wasm_assess_address_exposure);
        assert!(rejected.contains("\"ok\":false"), "{rejected}");
        assert!(rejected.contains("secret field"), "{rejected}");

        let plan_req = format!(
            r#"{{"address":"{src}","spent_from":true,"utxos":[{{"txid":"{prev_txid}","vout":0,"sats":500000,"prev_tx_hex":"{prev_hex}"}}],"properties":[{{"property_id":1,"balance":1000}},{{"property_id":31,"balance":9}}],"l1_destination":"{dst}","order":"send_all_then_btc"}}"#
        );
        let plan = call_wasm_str(&plan_req, wasm_build_rollover_plan);
        assert!(plan.contains("\"ok\":true"), "{plan}");
        assert!(plan.contains("send_all_ecosystem_1"), "{plan}");
        assert!(plan.contains("btc_sweep"), "{plan}");
        assert!(plan.contains("cHNidP8"), "{plan}");

        let trap = format!(
            r#"{{"address":"{src}","utxos":[{{"txid":"{prev_txid}","vout":0,"sats":500000,"prev_tx_hex":"{prev_hex}"}}],"properties":[{{"property_id":1,"balance":1}}],"l1_destination":"{dst}","order":"btc_first"}}"#
        );
        let trap_out = call_wasm_str(&trap, wasm_build_rollover_plan);
        assert!(trap_out.contains("\"ok\":false"), "{trap_out}");
        assert!(trap_out.contains("BTC-before-MSC"), "{trap_out}");

        let frozen = format!(
            r#"{{"address":"{src}","utxos":[{{"txid":"{prev_txid}","vout":0,"sats":500000,"prev_tx_hex":"{prev_hex}"}}],"properties":[{{"property_id":1,"balance":1,"frozen":true}}],"l1_destination":"{dst}"}}"#
        );
        let frozen_out = call_wasm_str(&frozen, wasm_build_rollover_plan);
        assert!(frozen_out.contains("\"ok\":false"), "{frozen_out}");
        assert!(frozen_out.contains("frozen"), "{frozen_out}");

        let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
        let spk = mastercoin_wire::hex::encode(&source.script_pubkey());
        for (field, value) in [
            ("script_hex", wif),
            ("redeem_script_hex", wif),
            ("prev_tx_hex", wif),
            ("script_hex", &format!(" {spk} ")),
            ("prev_tx_hex", &format!(" {prev_hex} ")),
        ] {
            let inspect_bad = format!(
                r#"{{"address":"{src}","utxos":[{{"txid":"{prev_txid}","vout":0,"sats":500000,"{field}":"{value}"}}]}}"#
            );
            let inspect_out = call_wasm_str(&inspect_bad, wasm_assess_address_exposure);
            assert!(inspect_out.contains("\"ok\":false"), "{field}={value}: {inspect_out}");

            let plan_bad = format!(
                r#"{{"address":"{src}","utxos":[{{"txid":"{prev_txid}","vout":0,"sats":500000,"prev_tx_hex":"{prev_hex}","{field}":"{value}"}}],"l1_destination":"{dst}"}}"#
            );
            let plan_out = call_wasm_str(&plan_bad, wasm_build_rollover_plan);
            assert!(plan_out.contains("\"ok\":false"), "{field}={value}: {plan_out}");
        }
    }
}
