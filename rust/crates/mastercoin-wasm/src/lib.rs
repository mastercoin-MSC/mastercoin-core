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
    MAX_WALLET_FILE_BYTES, MIN_BACKUP_PASSPHRASE_LEN,
};
use mastercoin_shielded::zeroize::{zeroize_bytes, SecretBytes};
use mastercoin_wire::{bip39, decode_qsb_address, hex, Address, AddressKind, MastercoinPaymentUri, Network, PaymentRail};

const ABI_VERSION: u32 = 1;
const MAX_WASM_INPUT_BYTES: usize = 256 * 1024;
const MAX_OPEN_SESSIONS: usize = 16;
const MIN_WASM_KDF_ROUNDS: u32 = 1_000;

struct ZeroizingString(String);

impl ZeroizingString {
    fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        // SAFETY: Overwriting every byte with ASCII NUL (0x00) preserves UTF-8 validity.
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

fn next_handle() -> u32 {
    let m = NEXT_HANDLE.get_or_init(|| Mutex::new(1));
    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
    let id = *g;
    *g = id.wrapping_add(1).max(1);
    id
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

fn to_c_string(s: String) -> *mut c_char {
    let sanitized = if s.as_bytes().contains(&0) {
        s.replace('\0', "")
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
// Minimal strict JSON helpers (zero external deps)
// ---------------------------------------------------------------------------

fn find_json_key_value<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let bytes = json.as_bytes();
    let needle = format!(r#""{key}""#);
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;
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
                i += 1;
            }
            b'"' => {
                if depth == 1 && json[i..].starts_with(&needle) {
                    let after_key = &json[i + needle.len()..];
                    if let Some(after_colon) = after_key.trim_start().strip_prefix(':') {
                        return Some(after_colon.trim_start());
                    }
                }
                in_str = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn json_str(json: &str, key: &str) -> Option<String> {
    let val = find_json_key_value(json, key)?;
    if !val.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = val[1..].chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000C}'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex4 = String::with_capacity(4);
                    for _ in 0..4 {
                        hex4.push(chars.next()?);
                    }
                    let cp = u32::from_str_radix(&hex4, 16).ok()?;
                    out.push(char::from_u32(cp)?);
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    None
}

fn json_u64(json: &str, key: &str) -> Option<u64> {
    let val = find_json_key_value(json, key)?;
    let digits: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    if let Some(next) = val[digits.len()..].chars().next() {
        if !matches!(next, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n') {
            return None;
        }
    }
    digits.parse::<u64>().ok()
}

fn json_bool(json: &str, key: &str) -> Option<bool> {
    let val = find_json_key_value(json, key)?;
    if val.starts_with("true") {
        let next = val[4..].chars().next();
        if next.map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n')) {
            return Some(true);
        }
    } else if val.starts_with("false") {
        let next = val[5..].chars().next();
        if next.map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n')) {
            return Some(false);
        }
    }
    None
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

fn insert_session(root_seed: SecretBytes<32>, pool_addr: String) -> Result<(u32, String, String), String> {
    let wallet = ShieldedWallet::from_seed(root_seed.as_bytes(), pool_addr);
    let unified = wallet.address().encode_unified()?;
    let fp = seed_fingerprint_hex(root_seed.as_bytes());
    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_OPEN_SESSIONS {
        return Err(format!(
            "maximum open webapp sessions ({MAX_OPEN_SESSIONS}) reached; lock an existing session first"
        ));
    }
    let mut handle = next_handle();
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
    let passphrase = ZeroizingString(
        json_str(params_json, "passphrase")
            .ok_or_else(|| "missing required 'passphrase'".to_string())?,
    );
    if passphrase.as_str().len() < MIN_BACKUP_PASSPHRASE_LEN || passphrase.as_str().len() > 512 {
        return Err(format!(
            "passphrase must be {}..=512 characters",
            MIN_BACKUP_PASSPHRASE_LEN
        ));
    }
    let entropy_hex = ZeroizingString(
        json_str(params_json, "entropy_hex")
            .ok_or_else(|| {
                "missing required 'entropy_hex' (64 hex chars from crypto.getRandomValues)"
                    .to_string()
            })?,
    );
    let salt_hex = ZeroizingString(
        json_str(params_json, "salt_hex")
            .ok_or_else(|| {
                "missing required 'salt_hex' (32 hex chars from crypto.getRandomValues)".to_string()
            })?,
    );
    let mut seed = parse_hex_fixed::<32>(entropy_hex.as_str(), "entropy_hex")?;
    if seed.iter().all(|&b| b == 0) {
        return Err("entropy_hex must not be all zeros".to_string());
    }
    let mut salt = parse_hex_fixed::<16>(salt_hex.as_str(), "salt_hex")?;
    if salt.iter().all(|&b| b == 0) {
        zeroize_bytes(&mut seed);
        return Err("salt_hex must not be all zeros".to_string());
    }
    let kdf_rounds = match json_u64(params_json, "kdf_rounds") {
        Some(v) => {
            let r = u32::try_from(v).map_err(|_| {
                zeroize_bytes(&mut seed);
                zeroize_bytes(&mut salt);
                "kdf_rounds exceeds u32".to_string()
            })?;
            if r < MIN_WASM_KDF_ROUNDS {
                zeroize_bytes(&mut seed);
                zeroize_bytes(&mut salt);
                return Err(format!(
                    "kdf_rounds must be >= {MIN_WASM_KDF_ROUNDS}, got {r}"
                ));
            }
            r
        }
        None => DEFAULT_KDF_ROUNDS,
    };
    let pool_addr = json_str(params_json, "pool_addr")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:18700".to_string());

    let mcw_bytes = match encrypt_wallet_bytes_with_salt(
        &seed,
        &pool_addr,
        passphrase.as_str(),
        kdf_rounds,
        salt,
    ) {
        Ok(b) => b,
        Err(e) => {
            zeroize_bytes(&mut seed);
            zeroize_bytes(&mut salt);
            return Err(e);
        }
    };
    zeroize_bytes(&mut salt);
    let mcw_b64 = encode_base64(&mcw_bytes);
    let mcw_sha = hex::encode(&sha256(&mcw_bytes));
    let recovery_code = ZeroizingString(encode_recovery_code(&seed));
    let mnemonic = ZeroizingString(bip39::seed32_to_mnemonic24(&seed));

    let root_seed = SecretBytes::new(seed);
    zeroize_bytes(&mut seed);
    let (handle, unified, fp) = insert_session(root_seed, pool_addr.clone())?;

    Ok(format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","mnemonic":"{}","recovery_code":"{}","seed_fingerprint":"{fp}","mcw_base64":"{mcw_b64}","mcw_sha256":"{mcw_sha}","mcw_bytes":{},"pool_addr":"{}"}}"#,
        json_escape(&unified),
        json_escape(mnemonic.as_str()),
        json_escape(recovery_code.as_str()),
        mcw_bytes.len(),
        json_escape(&pool_addr)
    ))
}

pub fn wallet_unlock_mcw_impl(params_json: &str) -> Result<String, String> {
    let mcw_b64 = json_str(params_json, "mcw_base64")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing required 'mcw_base64'".to_string())?;
    let passphrase = ZeroizingString(
        json_str(params_json, "passphrase")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required 'passphrase'".to_string())?,
    );
    let raw = decode_base64(&mcw_b64, MAX_WALLET_FILE_BYTES)?;
    let stored = decrypt_wallet_bytes(&raw, passphrase.as_str())?;
    let pool_addr = json_str(params_json, "pool_addr")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(stored.pool_addr);
    let (handle, unified, fp) = insert_session(stored.seed, pool_addr.clone())?;
    Ok(format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","seed_fingerprint":"{fp}","pool_addr":"{}"}}"#,
        json_escape(&unified),
        json_escape(&pool_addr)
    ))
}

pub fn wallet_restore_impl(params_json: &str) -> Result<String, String> {
    let passphrase = ZeroizingString(
        json_str(params_json, "passphrase")
            .ok_or_else(|| "missing required 'passphrase' to seal MCW1 vault".to_string())?,
    );
    if passphrase.as_str().len() < MIN_BACKUP_PASSPHRASE_LEN || passphrase.as_str().len() > 512 {
        return Err(format!(
            "passphrase must be {}..=512 characters",
            MIN_BACKUP_PASSPHRASE_LEN
        ));
    }
    let salt_hex = ZeroizingString(
        json_str(params_json, "salt_hex")
            .ok_or_else(|| "missing required 'salt_hex' (32 hex chars)".to_string())?,
    );
    let mut salt = parse_hex_fixed::<16>(salt_hex.as_str(), "salt_hex")?;
    if salt.iter().all(|&b| b == 0) {
        return Err("salt_hex must not be all zeros".to_string());
    }
    let kdf_rounds = match json_u64(params_json, "kdf_rounds") {
        Some(v) => {
            let r = u32::try_from(v).map_err(|_| {
                zeroize_bytes(&mut salt);
                "kdf_rounds exceeds u32".to_string()
            })?;
            if r < MIN_WASM_KDF_ROUNDS {
                zeroize_bytes(&mut salt);
                return Err(format!(
                    "kdf_rounds must be >= {MIN_WASM_KDF_ROUNDS}, got {r}"
                ));
            }
            r
        }
        None => DEFAULT_KDF_ROUNDS,
    };
    let pool_addr = json_str(params_json, "pool_addr")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:18700".to_string());

    let root_seed = if let Some(phrase) =
        json_str(params_json, "mnemonic").filter(|s| !s.trim().is_empty())
    {
        let phrase = ZeroizingString(phrase);
        let mut arr = bip39::mnemonic_to_seed32(phrase.as_str())?;
        let sb = SecretBytes::new(arr);
        zeroize_bytes(&mut arr);
        sb
    } else if let Some(code) =
        json_str(params_json, "recovery_code").filter(|s| !s.trim().is_empty())
    {
        let code = ZeroizingString(code);
        decode_recovery_code(code.as_str())?
    } else {
        zeroize_bytes(&mut salt);
        return Err(
            "provide either 'mnemonic' (12/24-word BIP-39) or 'recovery_code' (mscseed1...)"
                .to_string(),
        );
    };

    let mcw_bytes = encrypt_wallet_bytes_with_salt(
        root_seed.as_bytes(),
        &pool_addr,
        passphrase.as_str(),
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
    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let removed = guard.remove(&handle).is_some();
    Ok(format!(r#"{{"ok":true,"locked":{removed}}}"#))
}

pub fn wallet_subaddress_impl(handle: u32, account: u32, index: u32) -> Result<String, String> {
    let guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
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
    let recipient = json_str(params_json, "recipient")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing required 'recipient'".to_string())?;
    let base = MastercoinPaymentUri::parse(&format!("mastercoin:{recipient}"))
        .map_err(|e| e.to_string())?;
    let asset_id = json_u64(params_json, "asset_id")
        .map(|v| u32::try_from(v).map_err(|_| "asset_id exceeds u32".to_string()))
        .transpose()?;
    let amount_atomic = json_u64(params_json, "amount_atomic");
    let mut rails = Vec::new();
    if let Some(csv) = json_str(params_json, "rails").filter(|s| !s.trim().is_empty()) {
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
        clearinghouse: json_str(params_json, "clearinghouse").filter(|s| !s.trim().is_empty()),
        expires_at_unix: json_u64(params_json, "expires_at_unix"),
        label: json_str(params_json, "label").filter(|s| !s.trim().is_empty()),
        memo: json_str(params_json, "memo").filter(|s| !s.trim().is_empty()),
    };
    let encoded = uri.to_uri_string().map_err(|e| e.to_string())?;
    Ok(format!(
        r#"{{"ok":true,"uri":"{}"}}"#,
        json_escape(&encoded)
    ))
}

pub fn estimate_send_impl(params_json: &str) -> Result<String, String> {
    let rail = json_str(params_json, "rail")
        .unwrap_or_else(|| "shielded_pq".to_string())
        .to_ascii_lowercase();
    let fee_rate = json_u64(params_json, "fee_rate_sat_vb").unwrap_or(5).clamp(1, 5_000);
    let require_qs = json_bool(params_json, "require_quantum_safe").unwrap_or(false);
    let from_shielded = json_bool(params_json, "source_is_shielded").unwrap_or(true);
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

        // Adversarial: zero entropy, zero salt, and weak kdf_rounds (< 1000) MUST fail closed
        let zero_ent = CString::new(format!(
            r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{}","kdf_rounds":1000}}"#,
            "00".repeat(32),
            "11".repeat(16)
        ))
        .unwrap();
        assert!(take(wasm_wallet_create(zero_ent.as_ptr())).contains("\"ok\":false"));

        let zero_salt = CString::new(format!(
            r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{}","kdf_rounds":1000}}"#,
            "42".repeat(32),
            "00".repeat(16)
        ))
        .unwrap();
        assert!(take(wasm_wallet_create(zero_salt.as_ptr())).contains("\"ok\":false"));

        let weak_kdf = CString::new(format!(
            r#"{{"passphrase":"strong-browser-pass","entropy_hex":"{}","salt_hex":"{}","kdf_rounds":1}}"#,
            "42".repeat(32),
            "11".repeat(16)
        ))
        .unwrap();
        assert!(take(wasm_wallet_create(weak_kdf.as_ptr())).contains("\"ok\":false"));
    }
}
