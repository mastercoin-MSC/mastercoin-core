//! `mastercoin-mobile-ffi` — Zero-dependency `std`-only Rust C-ABI core for
//! Mastercoin Mobile (iOS XCFramework / Android JNI / Flutter `dart:ffi`).
//!
//! Wraps the audited Mastercoin Rust workspace crates (`mastercoin-wire`,
//! `mastercoin-tx`, `mastercoin-shielded`, `mastercoin-escrow`) behind a
//! panic-safe, UTF-8 JSON C-ABI (`include/mastercoin_mobile.h`) so iOS and
//! Android share 100% of Mastercoin's post-quantum cryptography, L1 Class C
//! rules, encrypted `MCW1` backups, and QSB zero-secret auditing without
//! rewriting a single cryptographic primitive in Dart, Swift, or Kotlin.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, OnceLock};

use mastercoin_shielded::secp256k1::fill_os_random;
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::subaddress::{ShieldedSubaddress, SubaddressIndex};
use mastercoin_shielded::wallet_daemon::{
    HybridShieldedAddress, ShieldedRecipient, ShieldedWallet,
};
use mastercoin_shielded::wallet_store::{
    decode_base64, decode_recovery_code, decrypt_wallet_bytes, encode_base64, encode_recovery_code,
    encrypt_wallet_bytes, encrypt_wallet_bytes_with_state, seed_fingerprint_hex,
    WalletSubaddressState, DEFAULT_KDF_ROUNDS, MAX_WALLET_FILE_BYTES, MIN_BACKUP_PASSPHRASE_LEN,
};
use mastercoin_shielded::zeroize::{zeroize_bytes, SecretBytes};
use mastercoin_tx::{
    build_simple_send, BuildSimpleSendRequest, SecretKey, SpendingKind, UtxoInput,
};
use mastercoin_wire::hex;
use mastercoin_wire::{decode_qsb_address, Address, AddressKind, Network, OutPoint};

mod batcher_bridge;
mod commerce_bridge;
mod stealth_comm_bridge;

const ABI_VERSION: u32 = 1;
const MAX_FFI_INPUT_BYTES: usize = 256 * 1024;
const MAX_BATCHER_FFI_INPUT_BYTES: usize = 512 * 1024;
const MAX_OPEN_SESSIONS: usize = 16;

struct MobileWalletSession {
    wallet: ShieldedWallet,
}

static SESSIONS: OnceLock<Mutex<BTreeMap<u64, MobileWalletSession>>> = OnceLock::new();

fn sessions() -> &'static Mutex<BTreeMap<u64, MobileWalletSession>> {
    SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn generate_session_handle() -> u64 {
    let mut buf = [0u8; 8];
    fill_os_random(&mut buf);
    // Keep handle within 52 bits (<= 2^52 - 1) so JSON parsers in Dart, JS,
    // Swift, and Kotlin never lose precision or overflow signed 64-bit ints.
    let mut id = u64::from_le_bytes(buf) & ((1u64 << 52) - 1);
    if id == 0 {
        id = 1;
    }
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

fn read_c_str_with_limit<'a>(
    ptr: *const c_char,
    label: &str,
    limit: usize,
) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("{label} pointer must not be null"));
    }
    // SAFETY: Caller passes a valid NUL-terminated C string per C-ABI contract.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    let bytes = cstr.to_bytes();
    if bytes.len() > limit {
        return Err(format!("{label} exceeds maximum size ({limit} bytes)"));
    }
    std::str::from_utf8(bytes).map_err(|_| format!("{label} must be valid UTF-8"))
}

fn read_c_str<'a>(ptr: *const c_char, label: &str) -> Result<&'a str, String> {
    read_c_str_with_limit(ptr, label, MAX_FFI_INPUT_BYTES)
}

fn ffi_guard<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> Result<String, String>,
{
    let out = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(json)) => json,
        Ok(Err(e)) => err_json(&e),
        Err(_) => err_json("internal panic prevented across FFI boundary"),
    };
    to_c_string(out)
}

// ---------------------------------------------------------------------------
// Minimal strict JSON object helpers (zero external deps, escape-aware)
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

fn validate_host_port(addr: &str, label: &str) -> Result<String, String> {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return Err(format!("invalid {label} (expected host:port)"));
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(format!("invalid {label} '{trimmed}' (expected host:port)"));
    };
    if host.is_empty() {
        return Err(format!("empty host in {label}"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in {label} '{trimmed}'"))?;
    if port == 0 {
        return Err(format!("port 0 is not allowed in {label}"));
    }
    Ok(trimmed.to_string())
}

fn is_onion_host_port(addr: &str) -> bool {
    let Some((host, _)) = addr.trim().rsplit_once(':') else {
        return false;
    };
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    clean.ends_with(".onion")
}

fn balances_json(w: &ShieldedWallet) -> String {
    let bals = w.balances();
    let entries: Vec<String> = bals
        .iter()
        .map(|(aid, amt)| format!(r#""{}":{}"#, aid, amt))
        .collect();
    format!("{{{}}}", entries.join(","))
}

// ---------------------------------------------------------------------------
// Core Rust implementations (also directly testable without unsafe CStr)
// ---------------------------------------------------------------------------

pub fn version_json() -> String {
    format!(
        r#"{{"ok":true,"abi_version":{},"crate_version":"{}","capabilities":["shielded_v1_msc1","subaddress_v2_msc1","mcw1_backup","bip39_recovery_phrase","mscseed1_recovery","universal_payment_uri","universal_wallet_import","l1_class_c_simple_send","gasless_sponsor_estimate","qsb_cloud_gpu_delegate","tor_socks5"]}}"#,
        ABI_VERSION,
        env!("CARGO_PKG_VERSION")
    )
}

pub fn wallet_create_impl(params_json: &str) -> Result<String, String> {
    let passphrase = json_str(params_json, "passphrase")
        .ok_or_else(|| "missing required 'passphrase' (min 8 characters)".to_string())?;
    if passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN || passphrase.len() > 512 {
        return Err(format!(
            "passphrase must be {}..=512 characters",
            MIN_BACKUP_PASSPHRASE_LEN
        ));
    }
    let pool_raw = json_str(params_json, "pool_addr")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:18700".to_string());
    let pool_addr = validate_host_port(&pool_raw, "pool_addr")?;
    let socks5_opt = match json_str(params_json, "socks5_proxy").filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(validate_host_port(&s, "socks5_proxy")?),
        None => None,
    };
    if is_onion_host_port(&pool_addr) && socks5_opt.is_none() {
        return Err("refusing .onion pool_addr without socks5_proxy (fail-closed RFC 7686)".into());
    }

    let mut seed = [0u8; 32];
    fill_os_random(&mut seed);
    let mcw_bytes = encrypt_wallet_bytes(&seed, &pool_addr, &passphrase, DEFAULT_KDF_ROUNDS)?;
    let mcw_b64 = encode_base64(&mcw_bytes);
    let mcw_sha = hex::encode(&sha256(&mcw_bytes));
    let recovery_phrase = mastercoin_wire::bip39::seed32_to_mnemonic24(&seed);
    let recovery_code = encode_recovery_code(&seed);
    let fp = seed_fingerprint_hex(&seed);

    let mut wallet = ShieldedWallet::from_seed(&seed, pool_addr.clone());
    if let Some(ref s5) = socks5_opt {
        wallet = wallet.with_socks5_proxy(s5.clone());
        let iso = json_str(params_json, "isolation_token")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                let mut rnd = [0u8; 8];
                fill_os_random(&mut rnd);
                format!("mobile-{}", hex::encode(&rnd))
            });
        wallet = wallet.with_isolation_token(iso);
    }
    let unified = wallet.address().encode_unified()?;
    zeroize_bytes(&mut seed);

    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_OPEN_SESSIONS {
        return Err(format!(
            "maximum open mobile wallet sessions ({MAX_OPEN_SESSIONS}) reached; lock an existing session first"
        ));
    }
    let mut handle = generate_session_handle();
    while guard.contains_key(&handle) {
        handle = handle.wrapping_add(1).max(1);
    }
    guard.insert(handle, MobileWalletSession { wallet });

    Ok(format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","recovery_phrase":"{recovery_phrase}","recovery_code":"{recovery_code}","seed_fingerprint":"{fp}","mcw_base64":"{mcw_b64}","mcw_sha256":"{mcw_sha}","mcw_bytes":{},"pool_addr":"{}"}}"#,
        json_escape(&unified),
        mcw_bytes.len(),
        json_escape(&pool_addr)
    ))
}

pub fn wallet_unlock_impl(params_json: &str) -> Result<String, String> {
    let mcw_b64 = json_str(params_json, "mcw_base64").filter(|s| !s.trim().is_empty());
    let rec_phrase = json_str(params_json, "recovery_phrase").filter(|s| !s.trim().is_empty());
    let rec_code = json_str(params_json, "recovery_code").filter(|s| !s.trim().is_empty());
    let seed_hex = json_str(params_json, "seed_hex").filter(|s| !s.trim().is_empty());
    let supplied = [
        mcw_b64.is_some(),
        rec_phrase.is_some(),
        rec_code.is_some(),
        seed_hex.is_some(),
    ]
    .iter()
    .filter(|&&b| b)
    .count();
    if supplied != 1 {
        return Err(
            "provide exactly one of 'mcw_base64', 'recovery_phrase', 'recovery_code', or 'seed_hex'"
                .into(),
        );
    }

    let (root_seed, stored_pool, subaddress_state) = if let Some(b64) = mcw_b64 {
        let pass = json_str(params_json, "passphrase")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "unlocking mcw_base64 requires 'passphrase'".to_string())?;
        let raw = decode_base64(&b64, MAX_WALLET_FILE_BYTES)?;
        let stored = decrypt_wallet_bytes(&raw, &pass)?;
        (stored.seed, Some(stored.pool_addr), stored.subaddress_state)
    } else if let Some(phrase) = rec_phrase {
        let mut arr = mastercoin_wire::bip39::mnemonic_to_seed32(&phrase)?;
        let secret = SecretBytes::new(arr);
        zeroize_bytes(&mut arr);
        (secret, None, WalletSubaddressState::default())
    } else if let Some(code) = rec_code {
        (decode_recovery_code(&code)?, None, WalletSubaddressState::default())
    } else {
        let sh = seed_hex.unwrap();
        let trimmed = sh.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("seed_hex must be exactly 64 hex characters".into());
        }
        let mut raw = hex::decode(trimmed).map_err(|_| "invalid seed_hex".to_string())?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        zeroize_bytes(&mut raw);
        let secret = SecretBytes::new(arr);
        zeroize_bytes(&mut arr);
        (secret, None, WalletSubaddressState::default())
    };

    let pool_raw = json_str(params_json, "pool_addr")
        .filter(|s| !s.trim().is_empty())
        .or(stored_pool)
        .unwrap_or_else(|| "127.0.0.1:18700".to_string());
    let pool_addr = validate_host_port(&pool_raw, "pool_addr")?;
    let socks5_opt = match json_str(params_json, "socks5_proxy").filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(validate_host_port(&s, "socks5_proxy")?),
        None => None,
    };
    if is_onion_host_port(&pool_addr) && socks5_opt.is_none() {
        return Err("refusing .onion pool_addr without socks5_proxy (fail-closed RFC 7686)".into());
    }

    let mut wallet = ShieldedWallet::from_seed(root_seed.as_bytes(), pool_addr.clone());
    // Restore the MCW backup's issued-subaddress range so payments past
    // the default lookahead remain visible in this session.
    wallet.restore_subaddress_persistence(&subaddress_state)?;
    if let Some(ref s5) = socks5_opt {
        wallet = wallet.with_socks5_proxy(s5.clone());
        let iso = json_str(params_json, "isolation_token")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                let mut rnd = [0u8; 8];
                fill_os_random(&mut rnd);
                format!("mobile-{}", hex::encode(&rnd))
            });
        wallet = wallet.with_isolation_token(iso);
    }
    let unified = wallet.address().encode_unified()?;
    let fp = seed_fingerprint_hex(root_seed.as_bytes());

    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_OPEN_SESSIONS {
        return Err(format!(
            "maximum open mobile wallet sessions ({MAX_OPEN_SESSIONS}) reached"
        ));
    }
    let mut handle = generate_session_handle();
    while guard.contains_key(&handle) {
        handle = handle.wrapping_add(1).max(1);
    }
    guard.insert(handle, MobileWalletSession { wallet });

    Ok(format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","seed_fingerprint":"{fp}","pool_addr":"{}"}}"#,
        json_escape(&unified),
        json_escape(&pool_addr)
    ))
}

pub fn wallet_lock_impl(handle: u64) -> Result<String, String> {
    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let removed = guard.remove(&handle).is_some();
    Ok(format!(r#"{{"ok":true,"locked":{removed}}}"#))
}

pub fn wallet_status_impl(handle: u64) -> Result<String, String> {
    let guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let unified = sess.wallet.address().encode_unified()?;
    let fp = sess.wallet.seed_fingerprint();
    let s5 = sess.wallet.socks5_proxy.as_deref().unwrap_or("");
    Ok(format!(
        r#"{{"ok":true,"handle":{handle},"address":"{}","seed_fingerprint":"{fp}","pool_addr":"{}","socks5_proxy":"{}","balances":{},"owned_note_count":{},"synced_note_count":{}}}"#,
        json_escape(&unified),
        json_escape(&sess.wallet.pool_addr),
        json_escape(s5),
        balances_json(&sess.wallet),
        sess.wallet.owned_notes.len(),
        sess.wallet.synced_note_count
    ))
}

pub fn wallet_subaddress_impl(handle: u64, account: u32, index: u32) -> Result<String, String> {
    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get_mut(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let idx = SubaddressIndex::new(account, index);
    // MSC-MED-09: derive through `sess.wallet.subaddress(idx)` so the subaddress is registered
    // in the wallet's lookahead scanner table and incoming notes are detected during sync.
    let sub = sess.wallet.subaddress(idx)?;
    let encoded = sub.encode_unified()?;
    Ok(format!(
        r#"{{"ok":true,"version":2,"account":{account},"index":{index},"address":"{}","spend_pk":"{}","view_pk":"{}"}}"#,
        json_escape(&encoded),
        hex::encode(&sub.spend_pk),
        hex::encode(&sub.view_pk)
    ))
}

pub fn wallet_backup_mcw_impl(handle: u64, params_json: &str) -> Result<String, String> {
    if json_bool(params_json, "confirm") != Some(true) {
        return Err("backup requires explicit confirm=true".into());
    }
    let passphrase = json_str(params_json, "passphrase")
        .ok_or_else(|| "missing required 'passphrase'".to_string())?;
    if passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN || passphrase.len() > 512 {
        return Err(format!(
            "passphrase must be {}..=512 characters",
            MIN_BACKUP_PASSPHRASE_LEN
        ));
    }
    let guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let raw = sess.wallet.export_encrypted_backup_bytes(&passphrase)?;
    let b64 = encode_base64(&raw);
    let sha = hex::encode(&sha256(&raw));
    let fp = sess.wallet.seed_fingerprint();
    Ok(format!(
        r#"{{"ok":true,"format":"MCW1","filename":"mastercoin-shielded-{fp}.mcw","mcw_base64":"{b64}","bytes":{},"sha256":"{sha}","seed_fingerprint":"{fp}"}}"#,
        raw.len()
    ))
}

pub fn wallet_export_recovery_impl(handle: u64, params_json: &str) -> Result<String, String> {
    if json_bool(params_json, "confirm_reveal_secret") != Some(true) {
        return Err("export recovery code requires explicit confirm_reveal_secret=true".into());
    }
    let guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let code = sess.wallet.recovery_code();
    let phrase = sess.wallet.recovery_phrase();
    let fp = sess.wallet.seed_fingerprint();
    Ok(format!(
        r#"{{"ok":true,"recovery_phrase":"{phrase}","recovery_code":"{code}","seed_fingerprint":"{fp}","warning":"KEEP OFFLINE — anyone with this 24-word recovery phrase or recovery code can spend all your shielded funds."}}"#
    ))
}

pub fn wallet_sync_impl(handle: u64) -> Result<String, String> {
    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get_mut(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let new_notes = sess.wallet.sync_from_pool()?;
    Ok(format!(
        r#"{{"ok":true,"new_notes":{new_notes},"balances":{},"owned_note_count":{},"synced_note_count":{}}}"#,
        balances_json(&sess.wallet),
        sess.wallet.owned_notes.len(),
        sess.wallet.synced_note_count
    ))
}

pub fn wallet_send_shielded_impl(handle: u64, params_json: &str) -> Result<String, String> {
    let addr_str = json_str(params_json, "address")
        .ok_or_else(|| "missing required recipient 'address' (msc1...)".to_string())?;
    let aid_u64 = json_u64(params_json, "asset_id").unwrap_or(1);
    let aid = u32::try_from(aid_u64).map_err(|_| "asset_id exceeds u32::MAX".to_string())?;
    let amount = json_u64(params_json, "amount")
        .ok_or_else(|| "missing required 'amount'".to_string())?;
    if amount == 0 {
        return Err("amount must be > 0".into());
    }
    let memo = json_str(params_json, "memo").unwrap_or_default();
    let batched = json_bool(params_json, "batched").unwrap_or(true);
    // MSC-MED-09: accept both v2 PQ-safe subaddresses and v1 primary unified addresses.
    let recipient = ShieldedRecipient::decode_unified(&addr_str)?;

    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get_mut(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let digest = sess
        .wallet
        .send_private_recipient(&recipient, aid, amount, memo.as_bytes(), batched)?;
    Ok(format!(
        r#"{{"ok":true,"tx_digest":"{}","batched":{batched}}}"#,
        json_escape(&digest)
    ))
}

pub fn wallet_send_cover_impl(handle: u64, asset_id: u32) -> Result<String, String> {
    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get_mut(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let digest = sess.wallet.send_cover_traffic(asset_id)?;
    Ok(format!(
        r#"{{"ok":true,"tx_digest":"{}","cover":true,"batched":true}}"#,
        json_escape(&digest)
    ))
}

pub fn wallet_export_audit_key_impl(handle: u64, params_json: &str) -> Result<String, String> {
    if json_bool(params_json, "confirm") != Some(true) {
        return Err("export audit key requires explicit confirm=true".into());
    }
    let guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    let sess = guard
        .get(&handle)
        .ok_or_else(|| "invalid or locked wallet handle".to_string())?;
    let ak = sess.wallet.export_auditor_view_key();
    Ok(format!(
        r#"{{"ok":true,"spend_pk":"{}","x25519_sk":"{}","mlkem768_dk":"{}"}}"#,
        hex::encode(&ak.spend_pk),
        hex::encode(ak.x25519_sk_bytes()),
        hex::encode(ak.mlkem768_dk_bytes())
    ))
}

pub fn validate_address_impl(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2400 {
        return Ok(
            r#"{"ok":true,"valid":false,"kind":"invalid","error":"empty or oversized address"}"#
                .to_string(),
        );
    }

    // 1. Universal Shielded Hybrid-PQ unified address (msc1... / tmsc1... / rmsc1... v1)
    if let Ok((net, _)) = HybridShieldedAddress::decode_unified_any(trimmed) {
        return Ok(format!(
            r#"{{"ok":true,"valid":true,"kind":"shielded_msc1_v1","network":"{}","recommended_rail":"shielded_pq","private":true,"quantum_safe":true,"label":"Shielded Hybrid-PQ Unified Address ({}...)"}}"#,
            net.as_str(),
            net.prefix()
        ));
    }

    // 2. PQ-safe Monero-style Shielded Subaddress (msc1... / tmsc1... / rmsc1... v2)
    if let Ok((net, _)) = ShieldedSubaddress::decode_unified_any(trimmed) {
        return Ok(format!(
            r#"{{"ok":true,"valid":true,"kind":"shielded_subaddress_v2","network":"{}","recommended_rail":"shielded_pq","private":true,"quantum_safe":true,"label":"Shielded PQ Subaddress ({}... v2)"}}"#,
            net.as_str(),
            net.prefix()
        ));
    }

    // 3. QSB Config A short address (qs1... / qst1...)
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

    // 4. QSB Shareable Payment Code (qsb1... / qsbt1...)
    let lower = trimmed.to_ascii_lowercase();
    let has_mixed = trimmed.bytes().any(|b| b.is_ascii_lowercase())
        && trimmed.bytes().any(|b| b.is_ascii_uppercase());
    if !has_mixed
        && (lower.starts_with("qsb1") || lower.starts_with("qsbt1"))
        && lower.len() >= 32
        && lower.len() <= 2400
    {
        let net = if lower.starts_with("qsbt1") {
            "testnet_or_signet"
        } else {
            "mainnet"
        };
        const BECH32_CHARS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let data = lower
            .strip_prefix("qsbt1")
            .or_else(|| lower.strip_prefix("qsb1"))
            .unwrap_or("");
        if !data.is_empty() && data.bytes().all(|b| BECH32_CHARS.contains(&b)) {
            return Ok(format!(
                r#"{{"ok":true,"valid":true,"kind":"qsb_payment_code","network":"{net}","recommended_rail":"qsb_l1","private":false,"quantum_safe":true,"label":"Quantum-Safe QSB Payment Code ({net})"}}"#
            ));
        }
    }

    // 5. Public Bitcoin / Mastercoin L1 address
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

pub fn estimate_send_impl(params_json: &str) -> Result<String, String> {
    let rail = json_str(params_json, "rail")
        .unwrap_or_else(|| "shielded_pq".to_string())
        .to_ascii_lowercase();
    let fee_rate = json_u64(params_json, "fee_rate_sat_vb").unwrap_or(5).clamp(1, 5_000);
    let require_qs = json_bool(params_json, "require_quantum_safe").unwrap_or(false);
    let from_shielded = json_bool(params_json, "source_is_shielded").unwrap_or(true);

    let (privacy_level, quantum_safe, vsize_vb, dust_sats, fee_sats, gpu_note, summary) =
        match rail.as_str() {
            "shielded_pq" => (
                "MAXIMUM (Hidden sender, receiver, amount, asset, memo & timing)",
                true,
                0u64,
                0u64,
                0u64,
                "0 GPU needed — instant ML-KEM-768 + X25519 + 64-bit Bulletproof + Triptych on-device",
                "Private Hybrid-PQ transfer inside Shuffled Epoch Batch (0 vB on Bitcoin L1).",
            ),
            "qsb_l1" => (
                "PUBLIC ON BITCOIN L1 (Amount & addresses visible on-chain)",
                true,
                2_650u64,
                0u64,
                2_650u64.saturating_mul(fee_rate),
                "Delegates public-only nonce search (~6.1e13 hashes) to Cloud/Local GPU (~$0.15-$5); private HORS keys stay on-device",
                "Quantum-Safe Bitcoin L1 (QSB Config A HORS) authorization.",
            ),
            "gasless_sponsor" => (
                "PUBLIC ON BITCOIN L1 (Sponsor pays BTC fee)",
                false,
                197u64,
                0u64,
                0u64,
                "0 GPU — classical ECDSA (0 sat user BTC; sponsor covers L1 fee + dust)",
                "Gasless Mastercoin L1 transfer via mastercoin-sponsor relay.",
            ),
            "public_l1" => (
                "PUBLIC ON BITCOIN L1 (Amount, asset & addresses visible on-chain)",
                false,
                197u64,
                546u64,
                197u64.saturating_mul(fee_rate),
                "0 GPU — classical ECDSA Mastercoin Class C Simple Send",
                "Standard Bitcoin L1 Mastercoin Class C transaction.",
            ),
            other => {
                return Err(format!(
                    "unsupported rail '{other}' (use shielded_pq, qsb_l1, gasless_sponsor, or public_l1)"
                ));
            }
        };

    let blocked_by_quantum_guard = require_qs && !quantum_safe;
    let privacy_downgrade_warning = from_shielded && rail != "shielded_pq";

    Ok(format!(
        r#"{{"ok":true,"rail":"{}","privacy_level":"{}","quantum_safe":{quantum_safe},"vsize_vb":{vsize_vb},"estimated_fee_sats":{fee_sats},"dust_sats":{dust_sats},"blocked_by_quantum_guard":{blocked_by_quantum_guard},"privacy_downgrade_warning":{privacy_downgrade_warning},"gpu_note":"{}","summary":"{}"}}"#,
        json_escape(&rail),
        json_escape(privacy_level),
        json_escape(gpu_note),
        json_escape(summary)
    ))
}

pub fn build_l1_simple_send_impl(params_json: &str) -> Result<String, String> {
    let net_str = json_str(params_json, "network").unwrap_or_else(|| "signet".to_string());
    let network = match net_str.to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Network::Mainnet,
        "testnet" | "signet" | "test" => Network::Testnet,
        "regtest" => Network::Regtest,
        other => return Err(format!("invalid network '{other}'")),
    };

    let property_id_u64 = json_u64(params_json, "property_id")
        .ok_or_else(|| "missing required 'property_id'".to_string())?;
    let property_id =
        u32::try_from(property_id_u64).map_err(|_| "property_id exceeds u32::MAX".to_string())?;
    let amount = json_u64(params_json, "amount")
        .ok_or_else(|| "missing required 'amount'".to_string())?;
    let recipient_str = json_str(params_json, "recipient")
        .ok_or_else(|| "missing required 'recipient'".to_string())?;
    let change_str = json_str(params_json, "change_address")
        .ok_or_else(|| "missing required 'change_address'".to_string())?;
    let txid_hex = json_str(params_json, "utxo_txid")
        .ok_or_else(|| "missing required 'utxo_txid'".to_string())?;
    let vout_u64 = json_u64(params_json, "utxo_vout")
        .ok_or_else(|| "missing required 'utxo_vout'".to_string())?;
    let vout = u32::try_from(vout_u64).map_err(|_| "utxo_vout exceeds u32::MAX".to_string())?;
    let value_sats = json_u64(params_json, "utxo_value_sats")
        .ok_or_else(|| "missing required 'utxo_value_sats'".to_string())?;
    let kind_str =
        json_str(params_json, "utxo_kind").unwrap_or_else(|| "p2wpkh".to_string());
    let fee_rate = json_u64(params_json, "fee_rate_sat_vb").unwrap_or(5).clamp(1, 5_000);

    let recipient = Address::parse(&recipient_str).map_err(|e| format!("recipient: {e}"))?;
    let change_address =
        Address::parse(&change_str).map_err(|e| format!("change_address: {e}"))?;
    let outpoint =
        OutPoint::from_display_hex(&txid_hex, vout).map_err(|e| format!("utxo_txid: {e}"))?;
    let kind = SpendingKind::from_str_name(&kind_str)?;

    let secret_key = match json_str(params_json, "privkey_hex").filter(|s| !s.trim().is_empty()) {
        Some(pk_hex) => {
            let trimmed = pk_hex.trim();
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("privkey_hex must be 64 hex characters".into());
            }
            let mut raw = hex::decode(trimmed).map_err(|_| "invalid privkey_hex".to_string())?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw);
            zeroize_bytes(&mut raw);
            let sk = SecretKey::from_bytes(arr, network)?;
            zeroize_bytes(&mut arr);
            Some(sk)
        }
        None => None,
    };

    let req = BuildSimpleSendRequest {
        property_id,
        amount,
        recipient,
        sender_inputs: vec![UtxoInput {
            outpoint,
            value_sats,
            kind,
            secret_key,
        }],
        fee_inputs: Vec::new(),
        change_address,
        fee_rate_sat_vb: fee_rate,
        min_relay_fee_sat_kvb: BuildSimpleSendRequest::default_min_relay_fee(),
        reference_amount_sats: None,
    };

    let built = build_simple_send(&req)?;
    let raw_hex = hex::encode(&built.tx.serialize());
    let txid = built.tx.txid_hex();
    Ok(format!(
        r#"{{"ok":true,"txid":"{txid}","raw_tx_hex":"{raw_hex}","payload_hex":"{}","signed":{},"vsize_vb":{},"fee_sats":{},"reference_sats":{},"change_sats":{}}}"#,
        built.payload_hex,
        built.signed,
        built.actual_vsize,
        built.fee_sats,
        built.reference_sats,
        built.change_sats
    ))
}

pub fn audit_qsb_bundle_impl(params_json: &str) -> Result<String, String> {
    let bundle = json_str(params_json, "bundle_json")
        .ok_or_else(|| "missing required 'bundle_json'".to_string())?;
    let provider = json_str(params_json, "provider")
        .unwrap_or_else(|| "morpheus".to_string())
        .to_ascii_lowercase();

    let trimmed = bundle.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("bundle_json must be a JSON object from exportqsbgrind".into());
    }

    let lower = trimmed.to_ascii_lowercase();
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    if json_bool(&lower, "contains_preimages") == Some(true)
        || compact.contains("\"contains_preimages\":true")
    {
        return Err("SECURITY BLOCK: bundle declares contains_preimages=true! Never send secrets to a GPU.".into());
    }
    // Strip benign public exportqsbgrind field names before scanning for secret keywords.
    let scrubbed = lower
        .replace("txin0_preimage_hex", "")
        .replace("contains_preimages", "");
    const FORBIDDEN: &[&str] = &[
        "preimage",
        "privkey",
        "private_key",
        "secret",
        "mnemonic",
        "seed",
        "mscseed1",
        "xprv",
        "wif",
        "passphrase",
    ];
    for kw in FORBIDDEN {
        if scrubbed.contains(kw) {
            return Err(format!(
                "SECURITY BLOCK: bundle contains forbidden secret indicator '{kw}' — refusing GPU delegation"
            ));
        }
    }

    for required in ["funding_txid", "dest_address", "pin_sig", "sig_r1", "sig_r2"] {
        if !trimmed.contains(&format!("\"{required}\"")) {
            return Err(format!(
                "incomplete QSB grind bundle: missing public field '{required}'"
            ));
        }
    }

    let (provider_label, gpu_command, est_cost) = match provider.as_str() {
        "morpheus" => (
            "Morpheus / Lumerin (Decentralized GPU — High Privacy)",
            "python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider morpheus",
            "~$0.15-$2 · ~45m-2h",
        ),
        "runpod" => (
            "RunPod / Vast.ai (Ephemeral Cloud GPU)",
            "python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider runpod",
            "~$2-$5 · ~45m-2h",
        ),
        "colab" => (
            "Google Colab (1-Click Notebook)",
            "python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py export-paste --bundle grind_bundle.json --provider colab",
            "A100 ~7-17h · L4 ~14-34h",
        ),
        "local_gpu" => (
            "Local Desktop NVIDIA GPU ($0 Offline)",
            "python3 contrib/mastercoin/qsb/qsb_cloud_gpu.py run-local --bundle grind_bundle.json",
            "$0 · RTX 4090 ~6-12h / 4060 ~1-3d",
        ),
        other => {
            return Err(format!(
                "unsupported provider '{other}' (use morpheus, runpod, colab, or local_gpu)"
            ));
        }
    };

    Ok(format!(
        r#"{{"ok":true,"safe_public_only":true,"provider":"{}","provider_label":"{}","estimated_cost":"{}","gpu_command":"{}","note":"Zero private keys or HORS preimages detected. Safe to delegate to GPU; keep wallet offline until GPU returns locktime + HORS indices."}}"#,
        json_escape(&provider),
        json_escape(provider_label),
        json_escape(est_cost),
        json_escape(gpu_command)
    ))
}

// ---------------------------------------------------------------------------
// Exported C-ABI Entrypoints (include/mastercoin_mobile.h)
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn mastercoin_mobile_alloc_bytes(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_FFI_INPUT_BYTES + 1 {
        return std::ptr::null_mut();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut buf = vec![0u8; len].into_boxed_slice();
        let ptr = buf.as_mut_ptr();
        std::mem::forget(buf);
        ptr
    })) {
        Ok(ptr) => ptr,
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_free_bytes(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 || len > MAX_FFI_INPUT_BYTES + 1 {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `ptr` and `len` were returned by `mastercoin_mobile_alloc_bytes`.
        let mut slice = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
        zeroize_bytes(&mut slice);
    }));
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `ptr` was created by `CString::into_raw()` in this library.
        let mut bytes = unsafe { CString::from_raw(ptr) }.into_bytes_with_nul();
        zeroize_bytes(&mut bytes);
    }));
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_version() -> *mut c_char {
    ffi_guard(|| Ok(version_json()))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_create(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_create_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_unlock(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_unlock_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_lock(handle: u64) -> *mut c_char {
    ffi_guard(|| wallet_lock_impl(handle))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_status(handle: u64) -> *mut c_char {
    ffi_guard(|| wallet_status_impl(handle))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_subaddress(
    handle: u64,
    account: u32,
    index: u32,
) -> *mut c_char {
    ffi_guard(|| wallet_subaddress_impl(handle, account, index))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_backup_mcw(
    handle: u64,
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_backup_mcw_impl(handle, s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_export_recovery(
    handle: u64,
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_export_recovery_impl(handle, s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_sync(handle: u64) -> *mut c_char {
    ffi_guard(|| wallet_sync_impl(handle))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_send_shielded(
    handle: u64,
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_send_shielded_impl(handle, s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_send_cover(handle: u64, asset_id: u32) -> *mut c_char {
    ffi_guard(|| wallet_send_cover_impl(handle, asset_id))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_export_audit_key(
    handle: u64,
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_export_audit_key_impl(handle, s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_validate_address(address: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(address, "address")?;
        validate_address_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_estimate_send(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        estimate_send_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_build_l1_simple_send(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        build_l1_simple_send_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_audit_qsb_bundle(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        audit_qsb_bundle_impl(s)
    })
}

fn parse_uri_network_name(s: &str) -> Result<mastercoin_wire::UriNetwork, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(mastercoin_wire::UriNetwork::Mainnet),
        "testnet" | "test" => Ok(mastercoin_wire::UriNetwork::Testnet),
        "signet" => Ok(mastercoin_wire::UriNetwork::Signet),
        "regtest" => Ok(mastercoin_wire::UriNetwork::Regtest),
        other => Err(format!("unsupported network '{other}'")),
    }
}

fn uri_network_name(n: mastercoin_wire::UriNetwork) -> &'static str {
    match n {
        mastercoin_wire::UriNetwork::Mainnet => "mainnet",
        mastercoin_wire::UriNetwork::Testnet => "testnet",
        mastercoin_wire::UriNetwork::Signet => "signet",
        mastercoin_wire::UriNetwork::Regtest => "regtest",
    }
}

fn recipient_kind_name(k: mastercoin_wire::RecipientKind) -> &'static str {
    match k {
        mastercoin_wire::RecipientKind::StarkPrivate => "stark_private",
        mastercoin_wire::RecipientKind::ShieldedHybridPq => "shielded_hybrid_pq",
        mastercoin_wire::RecipientKind::QsbL1 => "qsb_l1",
        mastercoin_wire::RecipientKind::BitcoinL1 => "bitcoin_l1",
    }
}

pub fn parse_payment_uri_impl(params_json: &str) -> Result<String, String> {
    let raw = json_str(params_json, "uri")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing required 'uri'".to_string())?;
    let expected_net = match json_str(params_json, "expected_network")
        .filter(|s| !s.trim().is_empty())
    {
        Some(n) => Some(parse_uri_network_name(&n)?),
        None => None,
    };
    let require_tor = params_json.contains("\"require_tor_clearing\":true")
        || params_json.contains("\"require_tor_clearing\": true");

    let parsed = match expected_net {
        Some(net) => mastercoin_wire::MastercoinPaymentUri::parse_for_network(&raw, net),
        None => mastercoin_wire::MastercoinPaymentUri::parse(&raw),
    }
    .map_err(|e| e.to_string())?;
    if require_tor {
        parsed.require_tor_clearing().map_err(|e| e.to_string())?;
    }

    let rails_json: Vec<String> = parsed
        .rails
        .iter()
        .map(|r| format!("\"{}\"", r.as_str()))
        .collect();
    let asset_json = parsed
        .asset_id
        .map(|v| v.to_string())
        .unwrap_or_else(|| "null".to_string());
    let amt_json = parsed
        .amount_atomic
        .map(|v| v.to_string())
        .unwrap_or_else(|| "null".to_string());
    let exp_json = parsed
        .expires_at_unix
        .map(|v| v.to_string())
        .unwrap_or_else(|| "null".to_string());
    let clearing_json = parsed
        .clearinghouse
        .as_deref()
        .map(|c| format!("\"{}\"", json_escape(c)))
        .unwrap_or_else(|| "null".to_string());
    let label_json = parsed
        .label
        .as_deref()
        .map(|l| format!("\"{}\"", json_escape(l)))
        .unwrap_or_else(|| "null".to_string());
    let memo_json = parsed
        .memo
        .as_deref()
        .map(|m| format!("\"{}\"", json_escape(m)))
        .unwrap_or_else(|| "null".to_string());

    Ok(format!(
        r#"{{"ok":true,"recipient":"{}","recipient_kind":"{}","network":"{}","asset_id":{asset_json},"amount_atomic":{amt_json},"rails":[{}],"clearinghouse":{clearing_json},"clearing_is_onion":{},"expires_at_unix":{exp_json},"label":{label_json},"memo":{memo_json}}}"#,
        json_escape(&parsed.recipient),
        recipient_kind_name(parsed.recipient_kind),
        uri_network_name(parsed.network),
        rails_json.join(","),
        parsed.clearing_is_onion(),
    ))
}

pub fn build_payment_uri_impl(params_json: &str) -> Result<String, String> {
    let recipient = json_str(params_json, "recipient")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing required 'recipient'".to_string())?;
    let base = mastercoin_wire::MastercoinPaymentUri::parse(&format!("mastercoin:{recipient}"))
        .map_err(|e| e.to_string())?;
    let asset_id = json_u64(params_json, "asset_id")
        .map(|v| u32::try_from(v).map_err(|_| "asset_id exceeds u32".to_string()))
        .transpose()?;
    let amount_atomic = json_u64(params_json, "amount_atomic");
    let expires_at_unix = json_u64(params_json, "expires_at_unix");
    let clearinghouse = json_str(params_json, "clearinghouse").filter(|s| !s.trim().is_empty());
    let label = json_str(params_json, "label").filter(|s| !s.trim().is_empty());
    let memo = json_str(params_json, "memo").filter(|s| !s.trim().is_empty());
    let mut rails = Vec::new();
    if let Some(rails_csv) = json_str(params_json, "rails").filter(|s| !s.trim().is_empty()) {
        for tok in rails_csv.split(',') {
            let r = mastercoin_wire::PaymentRail::from_str_strict(tok.trim())
                .ok_or_else(|| format!("unsupported rail '{}'", tok.trim()))?;
            if !rails.contains(&r) {
                rails.push(r);
            }
        }
    }
    let uri = mastercoin_wire::MastercoinPaymentUri {
        recipient: base.recipient,
        recipient_kind: base.recipient_kind,
        network: base.network,
        asset_id,
        amount_atomic,
        rails,
        clearinghouse,
        expires_at_unix,
        label,
        memo,
    };
    let encoded = uri.to_uri_string().map_err(|e| e.to_string())?;
    Ok(format!(
        r#"{{"ok":true,"uri":"{}","recipient_kind":"{}","network":"{}"}}"#,
        json_escape(&encoded),
        recipient_kind_name(uri.recipient_kind),
        uri_network_name(uri.network),
    ))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_parse_payment_uri(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        parse_payment_uri_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_build_payment_uri(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        build_payment_uri_impl(s)
    })
}

fn network_opt_str(n: Option<Network>) -> &'static str {
    match n {
        Some(Network::Mainnet) => "mainnet",
        Some(Network::Testnet) => "testnet_or_signet",
        Some(Network::Regtest) => "regtest",
        None => "any",
    }
}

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

/// Zero-secret auto-detection for any supported wallet import format.
pub fn wallet_detect_import_impl(params_json: &str) -> Result<String, String> {
    let input = ZeroizingString(
        json_str(params_json, "input")
            .ok_or_else(|| "missing required 'input'".to_string())?,
    );
    let insp = mastercoin_wire::inspect_wallet_import(input.as_str())?;
    Ok(format!(
        r#"{{"ok":true,"format":"{}","can_spend":{},"watch_only":{},"network_hint":"{}","script_hint":"{}","requires_passphrase":{},"supports_optional_passphrase":{},"summary":"{}"}}"#,
        insp.format.kind_name(),
        insp.can_spend,
        insp.watch_only,
        network_opt_str(insp.network_hint),
        json_escape(&insp.script_hint),
        insp.requires_passphrase,
        insp.supports_optional_passphrase,
        json_escape(&insp.summary),
    ))
}

/// Universal wallet import: auto-detects BIP-39 (12/15/18/21/24 words + optional passphrase),
/// WIF, xprv/yprv/zprv/tprv/uprv/vprv, xpub/ypub/zpub/tpub/upub/vpub, BIP-380 descriptors,
/// Bitcoin Core dumpwallet, MCW1, mscseed1, or raw 64-hex seed and seals spendable imports
/// into a single encrypted `MCW1` Mastercoin vault + active session handle.
pub fn wallet_import_impl(params_json: &str) -> Result<String, String> {
    let input = ZeroizingString(
        json_str(params_json, "input")
            .ok_or_else(|| "missing required 'input'".to_string())?,
    );
    let bip39_pass = json_str(params_json, "bip39_passphrase").map(ZeroizingString);
    let pool_raw = json_str(params_json, "pool_addr")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:18700".to_string());
    let pool_addr = validate_host_port(&pool_raw, "pool_addr")?;
    let socks5_opt = match json_str(params_json, "socks5_proxy").filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(validate_host_port(&s, "socks5_proxy")?),
        None => None,
    };
    let isolation_token = json_str(params_json, "isolation_token").filter(|s| !s.trim().is_empty());
    if is_onion_host_port(&pool_addr) && socks5_opt.is_none() {
        return Err("refusing .onion pool_addr without socks5_proxy (fail-closed RFC 7686)".into());
    }

    let normalized = mastercoin_wire::normalize_wallet_import(
        input.as_str(),
        bip39_pass.as_ref().map(ZeroizingString::as_str),
    )?;

    match &normalized {
        mastercoin_wire::NormalizedWalletImport::WatchOnly {
            inspection,
            descriptor_or_xpub,
        } => Ok(format!(
            r#"{{"ok":true,"watch_only":true,"format":"{}","network_hint":"{}","script_hint":"{}","watch_only_descriptor":"{}","summary":"{}"}}"#,
            inspection.format.kind_name(),
            network_opt_str(inspection.network_hint),
            json_escape(&inspection.script_hint),
            json_escape(descriptor_or_xpub),
            json_escape(&inspection.summary),
        )),
        mastercoin_wire::NormalizedWalletImport::EncryptedMcw {
            inspection,
            mcw_base64,
        } => {
            let pass = ZeroizingString(
                json_str(params_json, "vault_passphrase")
                    .or_else(|| json_str(params_json, "passphrase"))
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "unlocking MCW1 backup requires 'vault_passphrase' or 'passphrase'"
                            .to_string()
                    })?,
            );
            let raw = decode_base64(mcw_base64, MAX_WALLET_FILE_BYTES)?;
            let stored = decrypt_wallet_bytes(&raw, pass.as_str())?;
            let effective_pool = json_str(params_json, "pool_addr")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(stored.pool_addr);
            let effective_pool = validate_host_port(&effective_pool, "pool_addr")?;
            if is_onion_host_port(&effective_pool) && socks5_opt.is_none() {
                return Err("refusing .onion pool_addr without socks5_proxy (fail-closed RFC 7686)".into());
            }
            seal_imported_seed(
                stored.seed,
                inspection,
                pass.as_str(),
                effective_pool,
                socks5_opt,
                isolation_token,
                Some(mcw_base64.clone()),
                stored.subaddress_state,
            )
        }
        mastercoin_wire::NormalizedWalletImport::MastercoinRecovery {
            inspection,
            recovery_code,
        } => {
            let vault_pass = ZeroizingString(
                json_str(params_json, "vault_passphrase")
                    .or_else(|| json_str(params_json, "passphrase"))
                    .ok_or_else(|| {
                        "importing requires 'vault_passphrase' (min 8 chars) to seal MCW1 vault"
                            .to_string()
                    })?,
            );
            let root_seed = decode_recovery_code(recovery_code)?;
            seal_imported_seed(
                root_seed,
                inspection,
                vault_pass.as_str(),
                pool_addr,
                socks5_opt,
                isolation_token,
                None,
                WalletSubaddressState::default(),
            )
        }
        mastercoin_wire::NormalizedWalletImport::Spendable {
            inspection,
            root_seed_32,
            ..
        } => {
            // Stop-loss: WIF / xprv / dumpwallet / private descriptors currently
            // normalize to a domain-hash substitute. Sealing that hash would
            // report success without taking custody of the imported keys.
            match &inspection.format {
                mastercoin_wire::ImportedWalletFormat::WifPrivateKey { .. }
                | mastercoin_wire::ImportedWalletFormat::ExtendedPrivateKey { .. }
                | mastercoin_wire::ImportedWalletFormat::BitcoinCoreDumpWallet { .. }
                | mastercoin_wire::ImportedWalletFormat::OutputDescriptor {
                    watch_only: false, ..
                } => {
                    return Err(
                        "format detected but BTC custody not yet supported; your keys were NOT imported"
                            .to_string(),
                    );
                }
                _ => {}
            }
            let vault_pass = ZeroizingString(
                json_str(params_json, "vault_passphrase")
                    .or_else(|| json_str(params_json, "passphrase"))
                    .ok_or_else(|| {
                        "importing requires 'vault_passphrase' (min 8 chars) to seal MCW1 vault"
                            .to_string()
                    })?,
            );
            let root_seed = SecretBytes::new(*root_seed_32);
            seal_imported_seed(
                root_seed,
                inspection,
                vault_pass.as_str(),
                pool_addr,
                socks5_opt,
                isolation_token,
                None,
                WalletSubaddressState::default(),
            )
        }
    }
}

fn seal_imported_seed(
    root_seed: SecretBytes<32>,
    inspection: &mastercoin_wire::WalletImportInspection,
    vault_passphrase: &str,
    pool_addr: String,
    socks5_opt: Option<String>,
    isolation_token: Option<String>,
    existing_mcw_b64: Option<String>,
    subaddress_state: WalletSubaddressState,
) -> Result<String, String> {
    if vault_passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN || vault_passphrase.len() > 512 {
        return Err(format!(
            "vault_passphrase must be {}..=512 characters",
            MIN_BACKUP_PASSPHRASE_LEN
        ));
    }

    let (mcw_b64, mcw_sha, mcw_len) = match existing_mcw_b64 {
        Some(b64) => {
            let raw = decode_base64(&b64, MAX_WALLET_FILE_BYTES)?;
            let sha = hex::encode(&sha256(&raw));
            (b64, sha, raw.len())
        }
        None => {
            let mcw_bytes = encrypt_wallet_bytes_with_state(
                root_seed.as_bytes(),
                &pool_addr,
                vault_passphrase,
                DEFAULT_KDF_ROUNDS,
                &subaddress_state,
            )?;
            let b64 = encode_base64(&mcw_bytes);
            let sha = hex::encode(&sha256(&mcw_bytes));
            (b64, sha, mcw_bytes.len())
        }
    };

    let fp = seed_fingerprint_hex(root_seed.as_bytes());
    let mut wallet = ShieldedWallet::from_seed(root_seed.as_bytes(), pool_addr.clone());
    wallet.restore_subaddress_persistence(&subaddress_state)?;
    if let Some(ref s5) = socks5_opt {
        wallet = wallet.with_socks5_proxy(s5.clone());
        let iso = isolation_token.unwrap_or_else(|| {
            let mut rnd = [0u8; 8];
            fill_os_random(&mut rnd);
            format!("mobile-{}", hex::encode(&rnd))
        });
        wallet = wallet.with_isolation_token(iso);
    }
    let unified = wallet.address().encode_unified()?;

    let mut guard = sessions().lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_OPEN_SESSIONS {
        return Err(format!(
            "maximum open mobile wallet sessions ({MAX_OPEN_SESSIONS}) reached; lock an existing session first"
        ));
    }
    let mut handle = generate_session_handle();
    while guard.contains_key(&handle) {
        handle = handle.wrapping_add(1).max(1);
    }
    guard.insert(handle, MobileWalletSession { wallet });

    Ok(format!(
        r#"{{"ok":true,"watch_only":false,"handle":{handle},"format":"{}","network_hint":"{}","script_hint":"{}","address":"{}","seed_fingerprint":"{fp}","mcw_base64":"{mcw_b64}","mcw_sha256":"{mcw_sha}","mcw_bytes":{mcw_len},"pool_addr":"{}","summary":"{}"}}"#,
        inspection.format.kind_name(),
        network_opt_str(inspection.network_hint),
        json_escape(&inspection.script_hint),
        json_escape(&unified),
        json_escape(&pool_addr),
        json_escape(&inspection.summary),
    ))
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_detect_import(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_detect_import_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_wallet_import(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        wallet_import_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_batcher_status(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        batcher_bridge::batcher_status_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_batcher_submit_zero_fee(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str_with_limit(params_json, "params_json", MAX_BATCHER_FFI_INPUT_BYTES)?;
        batcher_bridge::batcher_submit_zero_fee_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_batcher_settle_now(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        batcher_bridge::batcher_settle_now_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_batcher_receipt(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        batcher_bridge::batcher_receipt_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_batcher_escape(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        batcher_bridge::batcher_escape_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_mcpm2_seal(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        batcher_bridge::mcpm2_seal_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_mcpm2_scan(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        batcher_bridge::mcpm2_scan_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_mcpm2_verify_tvk(params_json: *const c_char) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        batcher_bridge::mcpm2_verify_tvk_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_batcher_auto_split_plan(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        batcher_bridge::batcher_auto_split_plan_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_commerce_evaluate_checkout(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        commerce_bridge::commerce_evaluate_checkout_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_commerce_pos_invoice(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        commerce_bridge::commerce_pos_invoice_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_commerce_chat_seal(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        commerce_bridge::commerce_chat_seal_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_commerce_chat_open(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        commerce_bridge::commerce_chat_open_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_commerce_selective_receipt(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        commerce_bridge::commerce_selective_receipt_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_stealth_comm_seal(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        stealth_comm_bridge::stealth_comm_seal_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_stealth_comm_scan(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str_with_limit(params_json, "params_json", 2_621_440)?;
        stealth_comm_bridge::stealth_comm_scan_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_stealth_comm_audit_open(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        stealth_comm_bridge::stealth_comm_audit_open_impl(s)
    })
}

#[no_mangle]
pub extern "C" fn mastercoin_mobile_privacy_dial_preview(
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(|| {
        let s = read_c_str(params_json, "params_json")?;
        stealth_comm_bridge::privacy_dial_preview_impl(s)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take_c_str(ptr: *mut c_char) -> String {
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        mastercoin_mobile_free_string(ptr);
        s
    }

    #[test]
    fn c_abi_version_and_null_pointer_safety() {
        let ver = take_c_str(mastercoin_mobile_version());
        assert!(ver.contains("\"ok\":true"), "ver: {ver}");
        assert!(ver.contains("\"abi_version\":1"));
        assert!(ver.contains("shielded_v1_msc1"));
        assert!(ver.contains("subaddress_v2_msc1"));

        // Null pointer inputs must return clean JSON errors, never crash
        let err = take_c_str(mastercoin_mobile_wallet_create(std::ptr::null()));
        assert!(err.contains("\"ok\":false"), "err: {err}");
        let err2 = take_c_str(mastercoin_mobile_validate_address(std::ptr::null()));
        assert!(err2.contains("\"ok\":false"), "err2: {err2}");
        // Freeing null must be a safe no-op
        mastercoin_mobile_free_string(std::ptr::null_mut());
    }

    #[test]
    fn c_abi_wallet_lifecycle_create_subaddress_backup_unlock_and_lock() {
        // Short passphrase rejected fail-closed
        let bad = CString::new(r#"{"passphrase":"short"}"#).unwrap();
        let bad_resp = take_c_str(mastercoin_mobile_wallet_create(bad.as_ptr()));
        assert!(bad_resp.contains("\"ok\":false"), "bad: {bad_resp}");

        // .onion pool without socks5 rejected fail-closed
        let bad_tor = CString::new(
            r#"{"passphrase":"strong-mobile-pass","pool_addr":"mastercointest123456.onion:18700"}"#,
        )
        .unwrap();
        let tor_resp = take_c_str(mastercoin_mobile_wallet_create(bad_tor.as_ptr()));
        assert!(tor_resp.contains("\"ok\":false"), "tor: {tor_resp}");

        // Create real wallet
        let req = CString::new(
            r#"{"passphrase":"strong-mobile-pass","pool_addr":"127.0.0.1:18700"}"#,
        )
        .unwrap();
        let created = take_c_str(mastercoin_mobile_wallet_create(req.as_ptr()));
        assert!(created.contains("\"ok\":true"), "created: {created}");
        let handle = json_u64(&created, "handle").unwrap();
        assert!(handle > 0 && handle < (1u64 << 52), "handle must be 52-bit JSON-safe: {handle}");
        let addr = json_str(&created, "address").unwrap();
        let rec_code = json_str(&created, "recovery_code").unwrap();
        let fp = json_str(&created, "seed_fingerprint").unwrap();
        let mcw_b64 = json_str(&created, "mcw_base64").unwrap();
        assert!(addr.starts_with("msc1"), "addr: {addr}");
        assert!(rec_code.starts_with("mscseed1"), "rec_code: {rec_code}");

        // Derive PQ subaddress (0, 1) and verify it classifies as shielded_subaddress_v2
        let sub = take_c_str(mastercoin_mobile_wallet_subaddress(handle, 0, 1));
        assert!(sub.contains("\"ok\":true"), "sub: {sub}");
        let sub_addr = json_str(&sub, "address").unwrap();
        assert!(sub_addr.starts_with("msc1"));
        assert_ne!(sub_addr, addr);

        let sub_c = CString::new(sub_addr).unwrap();
        let val_sub = take_c_str(mastercoin_mobile_validate_address(sub_c.as_ptr()));
        assert!(val_sub.contains("\"kind\":\"shielded_subaddress_v2\""), "val_sub: {val_sub}");

        // Primary address classifies as shielded_msc1_v1
        let prim_c = CString::new(addr.clone()).unwrap();
        let val_prim = take_c_str(mastercoin_mobile_validate_address(prim_c.as_ptr()));
        assert!(val_prim.contains("\"kind\":\"shielded_msc1_v1\""), "val_prim: {val_prim}");

        // Backup requires confirm=true
        let bak_no = CString::new(r#"{"passphrase":"backup-pass-2026"}"#).unwrap();
        assert!(take_c_str(mastercoin_mobile_wallet_backup_mcw(handle, bak_no.as_ptr()))
            .contains("\"ok\":false"));
        let bak_ok =
            CString::new(r#"{"passphrase":"backup-pass-2026","confirm":true}"#).unwrap();
        let bak_resp = take_c_str(mastercoin_mobile_wallet_backup_mcw(handle, bak_ok.as_ptr()));
        assert!(bak_resp.contains("\"format\":\"MCW1\""), "bak: {bak_resp}");

        // Recovery export requires confirm_reveal_secret=true
        let exp_no = CString::new("{}").unwrap();
        assert!(
            take_c_str(mastercoin_mobile_wallet_export_recovery(handle, exp_no.as_ptr()))
                .contains("\"ok\":false")
        );
        let exp_ok = CString::new(r#"{"confirm_reveal_secret":true}"#).unwrap();
        let exp_resp =
            take_c_str(mastercoin_mobile_wallet_export_recovery(handle, exp_ok.as_ptr()));
        assert!(exp_resp.contains(&rec_code), "exp: {exp_resp}");

        // Auditor view key export requires confirm=true and never exposes spend_sk
        let ak_ok = CString::new(r#"{"confirm":true}"#).unwrap();
        let ak_resp =
            take_c_str(mastercoin_mobile_wallet_export_audit_key(handle, ak_ok.as_ptr()));
        assert!(ak_resp.contains("\"ok\":true") && ak_resp.contains("mlkem768_dk"));
        assert!(!ak_resp.contains("spend_sk"));

        // Lock handle -> status fails
        let locked = take_c_str(mastercoin_mobile_wallet_lock(handle));
        assert!(locked.contains("\"locked\":true"));
        let after_lock = take_c_str(mastercoin_mobile_wallet_status(handle));
        assert!(after_lock.contains("\"ok\":false"));

        // Unlock from encrypted MCW1 blob with wrong passphrase fails, correct succeeds
        let wrong_u = CString::new(format!(
            r#"{{"mcw_base64":"{mcw_b64}","passphrase":"wrong-password"}}"#
        ))
        .unwrap();
        assert!(take_c_str(mastercoin_mobile_wallet_unlock(wrong_u.as_ptr()))
            .contains("\"ok\":false"));

        let ok_u = CString::new(format!(
            r#"{{"mcw_base64":"{mcw_b64}","passphrase":"strong-mobile-pass"}}"#
        ))
        .unwrap();
        let u_resp = take_c_str(mastercoin_mobile_wallet_unlock(ok_u.as_ptr()));
        assert!(u_resp.contains("\"ok\":true"), "u_resp: {u_resp}");
        assert_eq!(json_str(&u_resp, "address").unwrap(), addr);
        assert_eq!(json_str(&u_resp, "seed_fingerprint").unwrap(), fp);
        let h2 = json_u64(&u_resp, "handle").unwrap();
        let _ = take_c_str(mastercoin_mobile_wallet_lock(h2));

        // Unlock from mscseed1... recovery code restores identical wallet
        let rc_u = CString::new(format!(r#"{{"recovery_code":"{rec_code}"}}"#)).unwrap();
        let rc_resp = take_c_str(mastercoin_mobile_wallet_unlock(rc_u.as_ptr()));
        assert!(rc_resp.contains("\"ok\":true"), "rc_resp: {rc_resp}");
        assert_eq!(json_str(&rc_resp, "address").unwrap(), addr);
        let h3 = json_u64(&rc_resp, "handle").unwrap();
        let _ = take_c_str(mastercoin_mobile_wallet_lock(h3));

        // Unlock from 24-word BIP-39 recovery phrase restores identical wallet
        let rec_phrase = json_str(&exp_resp, "recovery_phrase").unwrap();
        assert_eq!(rec_phrase.split_whitespace().count(), 24);
        let rp_u = CString::new(format!(r#"{{"recovery_phrase":"{rec_phrase}"}}"#)).unwrap();
        let rp_resp = take_c_str(mastercoin_mobile_wallet_unlock(rp_u.as_ptr()));
        assert!(rp_resp.contains("\"ok\":true"), "rp_resp: {rp_resp}");
        assert_eq!(json_str(&rp_resp, "address").unwrap(), addr);
        assert_eq!(json_str(&rp_resp, "seed_fingerprint").unwrap(), fp);
        let h4 = json_u64(&rp_resp, "handle").unwrap();
        let _ = take_c_str(mastercoin_mobile_wallet_lock(h4));

        // Unlock from valid 12-word BIP-39 phrase works; invalid checksum fails
        let m12_u = CString::new(
            r#"{"recovery_phrase":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"}"#,
        )
        .unwrap();
        let m12_resp = take_c_str(mastercoin_mobile_wallet_unlock(m12_u.as_ptr()));
        assert!(m12_resp.contains("\"ok\":true"), "m12_resp: {m12_resp}");
        let h5 = json_u64(&m12_resp, "handle").unwrap();
        let _ = take_c_str(mastercoin_mobile_wallet_lock(h5));

        let bad_u = CString::new(
            r#"{"recovery_phrase":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon zoo"}"#,
        )
        .unwrap();
        assert!(take_c_str(mastercoin_mobile_wallet_unlock(bad_u.as_ptr()))
            .contains("\"ok\":false"));
    }

    #[test]
    fn address_classifier_estimator_l1_builder_and_qsb_audit() {
        // Estimate Send Studio guardrails
        let est = estimate_send_impl(
            r#"{"rail":"public_l1","fee_rate_sat_vb":10,"require_quantum_safe":true,"source_is_shielded":true}"#,
        )
        .unwrap();
        assert!(est.contains("\"blocked_by_quantum_guard\":true"));
        assert!(est.contains("\"privacy_downgrade_warning\":true"));
        assert!(est.contains("\"estimated_fee_sats\":1970"));

        let est_pq = estimate_send_impl(
            r#"{"rail":"shielded_pq","fee_rate_sat_vb":10,"require_quantum_safe":true,"source_is_shielded":true}"#,
        )
        .unwrap();
        assert!(est_pq.contains("\"blocked_by_quantum_guard\":false"));
        assert!(est_pq.contains("\"privacy_downgrade_warning\":false"));
        assert!(est_pq.contains("\"estimated_fee_sats\":0"));

        // L1 Bitcoin & QSB address classification
        let l1 = validate_address_impl("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P").unwrap();
        assert!(l1.contains("\"kind\":\"l1_bitcoin\""), "l1: {l1}");
        let qsb_pc = validate_address_impl("qsbt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq").unwrap();
        assert!(qsb_pc.contains("\"kind\":\"qsb_payment_code\""), "qsb: {qsb_pc}");
        let bad = validate_address_impl("msc1:legacy_desktop_junk").unwrap();
        assert!(bad.contains("\"valid\":false"), "bad: {bad}");

        // Non-custodial L1 Class C Simple Send builds & signs offline and rejects Exodus recipient
        let sk_hex = "01".repeat(32);
        let sk = SecretKey::from_bytes([1u8; 32], Network::Testnet).unwrap();
        let pkh = mastercoin_wire::hash::hash160(&sk.compressed_pubkey());
        let sender_addr = Address {
            network: Network::Testnet,
            kind: AddressKind::P2wpkh(pkh),
        }
        .encode();
        let recip_addr = Address {
            network: Network::Testnet,
            kind: AddressKind::P2wpkh([0x22u8; 20]),
        }
        .encode();
        let l1_req = format!(
            r#"{{"network":"signet","property_id":1,"amount":100000000,"recipient":"{recip_addr}","change_address":"{sender_addr}","utxo_txid":"{}","utxo_vout":0,"utxo_value_sats":50000,"utxo_kind":"p2wpkh","privkey_hex":"{sk_hex}","fee_rate_sat_vb":5}}"#,
            "ab".repeat(32)
        );
        let built = build_l1_simple_send_impl(&l1_req).unwrap();
        assert!(built.contains("\"signed\":true"), "built: {built}");
        assert!(built.contains("\"raw_tx_hex\":\""), "built: {built}");

        // Exodus recipient must be rejected by mastercoin-tx Class C safety rule
        let exodus_req = format!(
            r#"{{"network":"testnet","property_id":1,"amount":100000000,"recipient":"mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv","change_address":"{sender_addr}","utxo_txid":"{}","utxo_vout":0,"utxo_value_sats":50000,"utxo_kind":"p2wpkh","privkey_hex":"{sk_hex}"}}"#,
            "ab".repeat(32)
        );
        assert!(build_l1_simple_send_impl(&exodus_req).is_err());

        // QSB zero-secret bundle audit: accepts public bundle, blocks secrets
        let safe_bundle = r#"{"bundle_json":"{\"funding_txid\":\"aa\",\"dest_address\":\"tb1q\",\"pin_sig\":\"30\",\"sig_r1\":\"30\",\"sig_r2\":\"30\",\"txin0_preimage_hex\":\"0102\",\"contains_preimages\":false}","provider":"morpheus"}"#;
        let audited = audit_qsb_bundle_impl(safe_bundle).unwrap();
        assert!(audited.contains("\"safe_public_only\":true"), "audited: {audited}");

        let leaky_bundle = r#"{"bundle_json":"{\"funding_txid\":\"aa\",\"dest_address\":\"tb1q\",\"pin_sig\":\"30\",\"sig_r1\":\"30\",\"sig_r2\":\"30\",\"hors_preimages\":[\"deadbeef\"]}","provider":"colab"}"#;
        assert!(audit_qsb_bundle_impl(leaky_bundle).is_err());

        // Whitespace-padded contains_preimages : true must still be blocked
        let spaced_preimages = r#"{"bundle_json":"{\"funding_txid\":\"aa\",\"dest_address\":\"tb1q\",\"pin_sig\":\"30\",\"sig_r1\":\"30\",\"sig_r2\":\"30\",\"contains_preimages\" : true}","provider":"morpheus"}"#;
        assert!(audit_qsb_bundle_impl(spaced_preimages).is_err());

        // Trailing-dot .onion. host without socks5_proxy must fail closed
        assert!(wallet_create_impl(
            r#"{"passphrase":"strong-mobile-pass","pool_addr":"mastercointest123456.onion.:18700"}"#,
        )
        .is_err());

        // Universal Payment URI build + parse roundtrip via C ABI
        let build_req = CString::new(
            r#"{"recipient":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","asset_id":31,"amount_atomic":100000000,"rails":"btc,xmr,arb-usdt","clearinghouse":"mastercoin7777777.onion:18800","label":"Alice"}"#,
        )
        .unwrap();
        let built_uri_resp = take_c_str(mastercoin_mobile_build_payment_uri(build_req.as_ptr()));
        assert!(built_uri_resp.contains("\"ok\":true"), "built_uri: {built_uri_resp}");
        let uri_str = json_str(&built_uri_resp, "uri").unwrap();
        let parse_req = CString::new(format!(
            r#"{{"uri":"{uri_str}","expected_network":"mainnet","require_tor_clearing":true}}"#
        ))
        .unwrap();
        let parsed_uri_resp = take_c_str(mastercoin_mobile_parse_payment_uri(parse_req.as_ptr()));
        assert!(parsed_uri_resp.contains("\"ok\":true"), "parsed_uri: {parsed_uri_resp}");
        assert!(parsed_uri_resp.contains("\"clearing_is_onion\":true"));

        // Exodus recipient in URI must fail closed
        let bad_exodus = CString::new(
            r#"{"uri":"mastercoin:1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P?asset=1&amount=100"}"#,
        )
        .unwrap();
        assert!(take_c_str(mastercoin_mobile_parse_payment_uri(bad_exodus.as_ptr()))
            .contains("\"ok\":false"));

        let signet_ok = parse_payment_uri_impl(
            r#"{"uri":"mastercoin:smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu","expected_network":"signet"}"#,
        )
        .expect("Signet StarkPrivate URI");
        assert!(
            signet_ok.contains("\"recipient_kind\":\"stark_private\""),
            "{signet_ok}"
        );
        assert!(signet_ok.contains("\"network\":\"signet\""), "{signet_ok}");
        assert!(parse_payment_uri_impl(
            r#"{"uri":"mastercoin:tmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sgclhu0","expected_network":"signet"}"#,
        )
        .is_err());
    }

    #[test]
    fn c_abi_universal_wallet_detect_and_import() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let det_req = CString::new(format!(r#"{{"input":"{mnemonic}"}}"#)).unwrap();
        let det_resp = take_c_str(mastercoin_mobile_wallet_detect_import(det_req.as_ptr()));
        assert!(det_resp.contains("\"ok\":true"), "det: {det_resp}");
        assert!(det_resp.contains("\"format\":\"bip39_mnemonic\""), "det: {det_resp}");
        assert!(det_resp.contains("\"can_spend\":true"), "det: {det_resp}");
        // Zero-secret invariant: detect response must never echo the mnemonic words
        assert!(!det_resp.contains("abandon"), "detect must not echo secret: {det_resp}");

        // Import BIP-39 into encrypted MCW1 vault + active session handle
        let imp_req = CString::new(format!(
            r#"{{"input":"{mnemonic}","vault_passphrase":"strong-vault-pass","bip39_passphrase":"TREZOR"}}"#
        ))
        .unwrap();
        let imp_resp = take_c_str(mastercoin_mobile_wallet_import(imp_req.as_ptr()));
        assert!(imp_resp.contains("\"ok\":true"), "imp: {imp_resp}");
        assert!(imp_resp.contains("\"watch_only\":false"), "imp: {imp_resp}");
        assert!(imp_resp.contains("\"format\":\"bip39_mnemonic\""), "imp: {imp_resp}");
        let handle = json_u64(&imp_resp, "handle").unwrap();
        let mcw_b64 = json_str(&imp_resp, "mcw_base64").unwrap();
        assert!(!mcw_b64.is_empty());
        let _ = take_c_str(mastercoin_mobile_wallet_lock(handle));

        // Watch-only xpub import returns watch_only=true without requiring a vault_passphrase
        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
        let xpub_req = CString::new(format!(r#"{{"input":"{xpub}"}}"#)).unwrap();
        let xpub_resp = take_c_str(mastercoin_mobile_wallet_import(xpub_req.as_ptr()));
        assert!(xpub_resp.contains("\"ok\":true"), "xpub: {xpub_resp}");
        assert!(xpub_resp.contains("\"watch_only\":true"), "xpub: {xpub_resp}");

        // WIF-bearing BIP-380 descriptor MUST be treated as private (requires vault_passphrase,
        // NEVER echoed as watch_only_descriptor!)
        let mut wif_payload = vec![0x80u8];
        wif_payload.extend_from_slice(&[0x44u8; 32]);
        wif_payload.push(0x01);
        let wif = mastercoin_wire::base58::encode_check(&wif_payload);
        let wif_desc_no_pass = CString::new(format!(r#"{{"input":"wpkh({wif})"}}"#)).unwrap();
        let wif_no_pass_resp = take_c_str(mastercoin_mobile_wallet_import(wif_desc_no_pass.as_ptr()));
        assert!(
            wif_no_pass_resp.contains("\"ok\":false"),
            "private WIF descriptor without vault_passphrase must fail: {wif_no_pass_resp}"
        );
        assert!(
            !wif_no_pass_resp.contains(&wif),
            "error must never echo WIF: {wif_no_pass_resp}"
        );

        let wif_desc_with_pass = CString::new(format!(
            r#"{{"input":"wpkh({wif})","vault_passphrase":"strong-vault-pass"}}"#
        ))
        .unwrap();
        let wif_imp_resp = take_c_str(mastercoin_mobile_wallet_import(wif_desc_with_pass.as_ptr()));
        assert!(
            wif_imp_resp.contains("\"ok\":false"),
            "private WIF descriptor must be refused until real custody lands: {wif_imp_resp}"
        );
        assert!(
            wif_imp_resp.contains("keys were NOT imported"),
            "refusal must say keys were not imported: {wif_imp_resp}"
        );
        assert!(!wif_imp_resp.contains(&wif), "vault response must never echo raw WIF");

        // Bare WIF import must also refuse rather than seal a hash substitute.
        let wif_req = CString::new(format!(
            r#"{{"input":"{wif}","vault_passphrase":"strong-vault-pass"}}"#
        ))
        .unwrap();
        let wif_bare = take_c_str(mastercoin_mobile_wallet_import(wif_req.as_ptr()));
        assert!(wif_bare.contains("\"ok\":false"), "wif bare: {wif_bare}");
        assert!(wif_bare.contains("keys were NOT imported"), "wif bare: {wif_bare}");
        assert!(!wif_bare.contains(&wif), "error must never echo WIF: {wif_bare}");

        // Invalid input fails closed
        let bad_req = CString::new(r#"{"input":"not-a-wallet"}"#).unwrap();
        assert!(take_c_str(mastercoin_mobile_wallet_detect_import(bad_req.as_ptr()))
            .contains("\"ok\":false"));
    }

    #[test]
    fn test_msc_med_09_subaddress_registration_tor_isolation_and_v2_send() {
        // 1. Tor stream isolation token is automatically attached when socks5_proxy is set
        let created = wallet_create_impl(
            r#"{"passphrase":"strong-mobile-pass-123","pool_addr":"127.0.0.1:18700","socks5_proxy":"127.0.0.1:9050"}"#,
        )
        .expect("wallet_create with socks5");
        let handle = json_u64(&created, "handle").expect("handle");
        {
            let guard = sessions().lock().unwrap();
            let sess = guard.get(&handle).expect("session");
            let tok = sess
                .wallet
                .isolation_token
                .as_deref()
                .expect("isolation_token must be set when socks5_proxy is configured");
            assert!(tok.starts_with("mobile-"), "unexpected token: {tok}");
        }

        // 1b. Universal wallet_import_impl also attaches Tor stream isolation token with socks5_proxy
        let imported = wallet_import_impl(
            r#"{"input":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about","vault_passphrase":"strong-vault-pass","pool_addr":"127.0.0.1:18700","socks5_proxy":"127.0.0.1:9050"}"#,
        )
        .expect("wallet_import with socks5");
        let imp_handle = json_u64(&imported, "handle").expect("imported handle");
        {
            let guard = sessions().lock().unwrap();
            let sess = guard.get(&imp_handle).expect("imported session");
            let tok = sess
                .wallet
                .isolation_token
                .as_deref()
                .expect("isolation_token must be set on imported session when socks5_proxy is configured");
            assert!(tok.starts_with("mobile-"), "unexpected imported token: {tok}");
        }
        let _ = wallet_lock_impl(imp_handle);

        // 2. wallet_subaddress_impl registers the subaddress in sess.wallet's scanner table
        let sub_resp = wallet_subaddress_impl(handle, 0, 7).expect("derive subaddress (0,7)");
        let sub_addr = json_str(&sub_resp, "address").expect("subaddress string");
        let _sub_decoded = ShieldedSubaddress::decode_unified(&sub_addr).expect("valid v2 subaddr");
        {
            let guard = sessions().lock().unwrap();
            let sess = guard.get(&handle).expect("session");
            assert!(
                sess.wallet
                    .issued_subaddresses()
                    .iter()
                    .any(|(idx, addr)| *idx == SubaddressIndex::new(0, 7) && addr == &sub_addr),
                "derived subaddress (0, 7) must be registered on ShieldedWallet"
            );
        }

        // 3. wallet_send_shielded_impl accepts v2 subaddress recipients (fails on balance/pool,
        //    NOT on address decoding)
        let send_err = wallet_send_shielded_impl(
            handle,
            &format!(r#"{{"address":"{sub_addr}","asset_id":1,"amount":1000,"batched":true}}"#),
        )
        .unwrap_err();
        assert!(
            !send_err.contains("address") && !send_err.contains("decode"),
            "v2 subaddress should decode cleanly; got: {send_err}"
        );

        let _ = wallet_lock_impl(handle);
    }

    #[test]
    fn c_abi_commerce_pos_checkout_trust_zero_gas_e2ee_chat_and_selective_receipt() {
        use mastercoin_escrow::reputation::{ReceiptOutcome, TradeReceipt};
        use mastercoin_escrow::wot::{AttestationKind, WotAttestation, WotRole};

        // Null pointer & malformed JSON negative cases across all 5 C-ABI entrypoints
        for f in [
            mastercoin_mobile_commerce_evaluate_checkout
                as extern "C" fn(*const c_char) -> *mut c_char,
            mastercoin_mobile_commerce_pos_invoice,
            mastercoin_mobile_commerce_chat_seal,
            mastercoin_mobile_commerce_chat_open,
            mastercoin_mobile_commerce_selective_receipt,
        ] {
            let null_resp = take_c_str(f(std::ptr::null()));
            assert!(null_resp.contains("\"ok\":false"), "null_resp: {null_resp}");
            let bad_json = CString::new("{malformed-json").unwrap();
            let bad_resp = take_c_str(f(bad_json.as_ptr()));
            assert!(bad_resp.contains("\"ok\":false"), "bad_resp: {bad_resp}");
        }

        let sk = |seed: u8| -> SecretKey {
            let mut b = [0u8; 32];
            b[31] = seed;
            SecretKey::from_bytes(b, Network::Mainnet).unwrap()
        };
        let sk_hex = |seed: u8| -> String {
            let mut b = [0u8; 32];
            b[31] = seed;
            hex::encode(&b)
        };

        let seed_sk = sk(11);
        let merchant_sk = sk(22);
        let buyer_sk = sk(33);
        let agent_sk = sk(44);
        let split_sk = sk(55);
        let now = 1_765_000_000u64;

        let merchant_p2pkh =
            Address::p2pkh_from_pubkey(&merchant_sk.compressed_pubkey(), Network::Mainnet).encode();
        let split_p2sh =
            Address::p2sh_p2wpkh_from_pubkey(&split_sk.compressed_pubkey(), Network::Mainnet)
                .encode();
        let mainnet_wpkh =
            Address::p2wpkh_from_pubkey(&split_sk.compressed_pubkey(), Network::Mainnet).encode();

        // 1. Mobile POS Invoice + SVG QR + Split Conservation + Class C Recipient Safety
        let pos_req = CString::new(format!(
            r#"{{
                "merchant_sk_hex": "{}",
                "network": "mainnet",
                "settle_asset": "sUSDT",
                "amount_decimal": "125.50",
                "invoice_label": "Mobile POS Counter",
                "merchant_payout_address": "{}",
                "now_unix": {},
                "splits": [
                    {{"label": "Tip 10%", "recipient_address": "{}", "share_bps": 1000}}
                ]
            }}"#,
            sk_hex(22),
            merchant_p2pkh,
            now,
            split_p2sh
        ))
        .unwrap();
        let pos_resp = take_c_str(mastercoin_mobile_commerce_pos_invoice(pos_req.as_ptr()));
        assert!(pos_resp.contains("\"ok\":true"), "pos_resp: {pos_resp}");
        assert!(pos_resp.contains("\"total_amount_atomic\":12550000000"));
        assert!(pos_resp.contains("\"merchant_net_atomic\":11295000000"));
        assert!(pos_resp.contains("\"amount_atomic\":1255000000"));
        assert!(pos_resp.contains("<svg "));
        assert!(!pos_resp.contains(&sk_hex(22)), "POS response must never leak merchant_sk_hex");
        let uri = json_str(&pos_resp, "uri").unwrap();
        assert!(uri.starts_with("mastercoin://pay?"));

        // POS adversarial: ExodusAddress & Mainnet native witness rejected
        let bad_ex = CString::new(format!(
            r#"{{"amount_decimal":"10.00","merchant_payout_address":"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P","now_unix":{now}}}"#
        ))
        .unwrap();
        assert!(take_c_str(mastercoin_mobile_commerce_pos_invoice(bad_ex.as_ptr()))
            .contains("\"ok\":false"));

        let bad_wit = CString::new(format!(
            r#"{{"amount_decimal":"10.00","merchant_payout_address":"{mainnet_wpkh}","now_unix":{now}}}"#
        ))
        .unwrap();
        assert!(take_c_str(mastercoin_mobile_commerce_pos_invoice(bad_wit.as_ptr()))
            .contains("\"ok\":false"));

        // 2. Mobile Checkout Evaluation: Unknown -> BuyerProtection, Trusted + dual-signed -> PayDirect,
        // Revoked -> BlockedRevoked, Tampered URI signature -> Error!
        let chk_unknown = CString::new(format!(
            r#"{{"uri":"{uri}","now_unix":{now},"buyer_pay_asset":"sUSDT","buyer_btc_gas_sats":0}}"#
        ))
        .unwrap();
        let chk1 = take_c_str(mastercoin_mobile_commerce_evaluate_checkout(
            chk_unknown.as_ptr(),
        ));
        assert!(chk1.contains("\"ok\":true"), "chk1: {chk1}");
        assert!(chk1.contains("\"recommendation\":\"buyer_protection\""));
        assert!(chk1.contains("\"rail\":\"community_sponsor_zero_btc\""));
        assert!(chk1.contains("\"user_btc_miner_fee_sats\":0"));

        let vouch = WotAttestation::create_signed(
            &seed_sk,
            merchant_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 90 },
            now,
            [0x11; 32],
        )
        .unwrap();

        let mut dual_rec = TradeReceipt::new(
            [0xa1; 32],
            [0xa2; 32],
            31,
            1_000_000_000,
            buyer_sk.compressed_pubkey(),
            merchant_sk.compressed_pubkey(),
            agent_sk.compressed_pubkey(),
            ReceiptOutcome::HappyPath,
        );
        dual_rec.sign_as_buyer(&buyer_sk).unwrap();
        dual_rec.sign_as_seller(&merchant_sk).unwrap();

        let mut seller_only_rec = TradeReceipt::new(
            [0xb1; 32],
            [0xb2; 32],
            31,
            1_000_000_000,
            buyer_sk.compressed_pubkey(),
            merchant_sk.compressed_pubkey(),
            agent_sk.compressed_pubkey(),
            ReceiptOutcome::HappyPath,
        );
        seller_only_rec.sign_as_seller(&merchant_sk).unwrap();

        let make_signed_badge_json = |holder_sk: &SecretKey,
                                      net_tag: &str,
                                      tier: &str,
                                      min_willets: u64,
                                      posting_x: [u8; 32]|
         -> String {
            let scope = "commerce:seller-badge";
            let epoch = 1u64;
            let block_height = 890_500u32;
            let min_age = 1_008u32;
            let handle = "verified_vendor";
            let holder_x = holder_sk.xonly_pubkey();
            let mut buf = Vec::new();
            buf.extend_from_slice(b"MCBG-L1-V1\x00");
            buf.extend_from_slice(&(net_tag.len() as u16).to_be_bytes());
            buf.extend_from_slice(net_tag.as_bytes());
            buf.extend_from_slice(&(scope.len() as u16).to_be_bytes());
            buf.extend_from_slice(scope.as_bytes());
            buf.extend_from_slice(&epoch.to_be_bytes());
            buf.extend_from_slice(&block_height.to_be_bytes());
            buf.extend_from_slice(&min_age.to_be_bytes());
            buf.extend_from_slice(&min_willets.to_be_bytes());
            buf.extend_from_slice(&(handle.len() as u16).to_be_bytes());
            buf.extend_from_slice(handle.as_bytes());
            buf.extend_from_slice(&posting_x);
            buf.extend_from_slice(&holder_x);
            let sig = holder_sk.sign_bip340(&sha256(&buf)).unwrap();
            format!(
                r#"{{"network_tag":"{net_tag}","scope_id":"{scope}","epoch":{epoch},"block_height":{block_height},"min_age_blocks":{min_age},"tier":"{tier}","handle":"{handle}","holder_pubkey_xonly":"{}","posting_pubkey_xonly":"{}","signature":"{}"}}"#,
                hex::encode(&holder_x),
                hex::encode(&posting_x),
                hex::encode(&sig)
            )
        };

        // Adversarial: bare unverified `badge_tier` string MUST fail closed!
        let chk_bare_badge = CString::new(format!(
            r#"{{"uri":"{uri}","now_unix":{now},"badge_tier":"Whale"}}"#
        ))
        .unwrap();
        assert!(
            take_c_str(mastercoin_mobile_commerce_evaluate_checkout(
                chk_bare_badge.as_ptr()
            ))
            .contains("\"ok\":false"),
            "bare badge_tier must be rejected fail-closed"
        );

        // Adversarial: forged `signed_badge` signed by another key MUST fail closed!
        let forged_badge_json = make_signed_badge_json(
            &agent_sk,
            "mainnet",
            "Whale",
            1_000 * 100_000_000,
            agent_sk.xonly_pubkey(),
        );
        let chk_forged_badge = CString::new(format!(
            r#"{{"uri":"{uri}","now_unix":{now},"signed_badge":{forged_badge_json}}}"#
        ))
        .unwrap();
        assert!(
            take_c_str(mastercoin_mobile_commerce_evaluate_checkout(
                chk_forged_badge.as_ptr()
            ))
            .contains("\"ok\":false"),
            "forged signed_badge must be rejected fail-closed"
        );

        // Genuine BIP-340 Schnorr signed Veteran badge for `merchant_sk` verifies!
        let genuine_badge_json = make_signed_badge_json(
            &merchant_sk,
            "mainnet",
            "Veteran",
            10 * 100_000_000,
            merchant_sk.xonly_pubkey(),
        );

        let chk_trusted = CString::new(format!(
            r#"{{
                "uri": "{}",
                "now_unix": {},
                "signed_badge": {},
                "buyer_pay_asset": "msc-shielded",
                "buyer_asset_balance_atomic": "50000000000",
                "buyer_btc_gas_sats": 0,
                "trusted_seeds": ["{}"],
                "wot_bundle_json": "{}",
                "direct_receipts": [
                    {{
                        "funding_txid": "{}",
                        "settlement_txid": "{}",
                        "property_id": 31,
                        "amount": 1000000000,
                        "buyer_pubkey": "{}",
                        "seller_pubkey": "{}",
                        "agent_pubkey": "{}",
                        "outcome": "happy_path",
                        "buyer_sig": "{}",
                        "seller_sig": "{}"
                    }},
                    {{
                        "funding_txid": "{}",
                        "settlement_txid": "{}",
                        "property_id": 31,
                        "amount": 1000000000,
                        "buyer_pubkey": "{}",
                        "seller_pubkey": "{}",
                        "agent_pubkey": "{}",
                        "outcome": "happy_path",
                        "seller_sig": "{}"
                    }}
                ]
            }}"#,
            uri,
            now,
            genuine_badge_json,
            hex::encode(&seed_sk.compressed_pubkey()),
            json_escape(&vouch.to_json()),
            hex::encode(&dual_rec.funding_txid),
            hex::encode(&dual_rec.settlement_txid),
            hex::encode(&buyer_sk.compressed_pubkey()),
            hex::encode(&merchant_sk.compressed_pubkey()),
            hex::encode(&agent_sk.compressed_pubkey()),
            hex::encode(dual_rec.buyer_sig.as_ref().unwrap()),
            hex::encode(dual_rec.seller_sig.as_ref().unwrap()),
            hex::encode(&seller_only_rec.funding_txid),
            hex::encode(&seller_only_rec.settlement_txid),
            hex::encode(&buyer_sk.compressed_pubkey()),
            hex::encode(&merchant_sk.compressed_pubkey()),
            hex::encode(&agent_sk.compressed_pubkey()),
            hex::encode(seller_only_rec.seller_sig.as_ref().unwrap()),
        ))
        .unwrap();
        let chk2 = take_c_str(mastercoin_mobile_commerce_evaluate_checkout(
            chk_trusted.as_ptr(),
        ));
        assert!(chk2.contains("\"ok\":true"), "chk2: {chk2}");
        assert!(chk2.contains("\"recommendation\":\"pay_direct\""));
        assert!(chk2.contains("\"verified\":true"));
        assert!(chk2.contains("Veteran [Long-Term MSC]"));
        assert!(chk2.contains("\"verified_trades\":1"));
        assert!(chk2.contains("\"rejected_unsigned_receipts\":1"));
        assert!(chk2.contains("\"rail\":\"zero_fee_batcher_or_shielded_pool\""));

        // Tampered URI checksum/amount rejected fail-closed!
        let tampered_uri = uri.replacen("amt=12550000000", "amt=100", 1);
        let chk_bad_uri =
            CString::new(format!(r#"{{"uri":"{tampered_uri}","now_unix":{now}}}"#)).unwrap();
        assert!(take_c_str(mastercoin_mobile_commerce_evaluate_checkout(
            chk_bad_uri.as_ptr()
        ))
        .contains("\"ok\":false"));

        // 3 & 4. Mobile E2EE Order Chat seal & open + wrong key & tampered MAC rejection
        let seal_req = CString::new(format!(
            r#"{{
                "sender_sk_hex": "{}",
                "recipient_pubkey": "{}",
                "plaintext": "Tracking #MSC-9942-XYZ · Leave at side gate"
            }}"#,
            sk_hex(33),
            hex::encode(&merchant_sk.compressed_pubkey())
        ))
        .unwrap();
        let sealed = take_c_str(mastercoin_mobile_commerce_chat_seal(seal_req.as_ptr()));
        assert!(sealed.contains("\"ok\":true"), "sealed: {sealed}");
        assert!(!sealed.contains("Leave at side gate"));
        assert!(!sealed.contains(&sk_hex(33)));

        let nonce = json_str(&sealed, "nonce").unwrap();
        let ct_hex = json_str(&sealed, "ciphertext_hex").unwrap();
        let mac_hex = json_str(&sealed, "mac_hex").unwrap();

        let open_req = CString::new(format!(
            r#"{{
                "recipient_sk_hex": "{}",
                "sender_pubkey": "{}",
                "recipient_pubkey": "{}",
                "nonce": "{}",
                "ciphertext_hex": "{}",
                "mac_hex": "{}"
            }}"#,
            sk_hex(22),
            hex::encode(&buyer_sk.compressed_pubkey()),
            hex::encode(&merchant_sk.compressed_pubkey()),
            nonce,
            ct_hex,
            mac_hex
        ))
        .unwrap();
        let opened = take_c_str(mastercoin_mobile_commerce_chat_open(open_req.as_ptr()));
        assert!(opened.contains("\"ok\":true"), "opened: {opened}");
        assert_eq!(
            json_str(&opened, "plaintext").unwrap(),
            "Tracking #MSC-9942-XYZ · Leave at side gate"
        );

        // Wrong recipient key fails closed
        let wrong_key_open = CString::new(format!(
            r#"{{
                "recipient_sk_hex": "{}",
                "sender_pubkey": "{}",
                "recipient_pubkey": "{}",
                "nonce": "{}",
                "ciphertext_hex": "{}",
                "mac_hex": "{}"
            }}"#,
            sk_hex(44),
            hex::encode(&buyer_sk.compressed_pubkey()),
            hex::encode(&merchant_sk.compressed_pubkey()),
            nonce,
            ct_hex,
            mac_hex
        ))
        .unwrap();
        assert!(
            take_c_str(mastercoin_mobile_commerce_chat_open(wrong_key_open.as_ptr()))
                .contains("\"ok\":false")
        );

        // Tampered MAC fails constant-time verification
        let bad_mac = format!(
            "{:02x}{}",
            u8::from_str_radix(&mac_hex[0..2], 16).unwrap() ^ 0xff,
            &mac_hex[2..]
        );
        let tampered_open = CString::new(format!(
            r#"{{
                "recipient_sk_hex": "{}",
                "sender_pubkey": "{}",
                "recipient_pubkey": "{}",
                "nonce": "{}",
                "ciphertext_hex": "{}",
                "mac_hex": "{}"
            }}"#,
            sk_hex(22),
            hex::encode(&buyer_sk.compressed_pubkey()),
            hex::encode(&merchant_sk.compressed_pubkey()),
            nonce,
            ct_hex,
            bad_mac
        ))
        .unwrap();
        assert!(
            take_c_str(mastercoin_mobile_commerce_chat_open(tampered_open.as_ptr()))
                .contains("\"ok\":false")
        );

        // 5. Mobile Selective-Disclosure Merkle Warranty/Tax Receipt Proof:
        //    MUST fail closed without real funding_outpoint + dual-signed settlement_receipt +
        //    explicit caller-pinned witness & receipt-signer keys!
        let sr_unpaid = CString::new(format!(
            r#"{{
                "order_id": "ord-warranty-77",
                "merchant_label": "Sovereign Audio Lab",
                "merchant_pubkey": "{}",
                "property_id": 31,
                "asset_symbol": "sUSDT",
                "amount_decimal": "399.00",
                "now_unix": {}
            }}"#,
            hex::encode(&merchant_sk.compressed_pubkey()),
            now
        ))
        .unwrap();
        assert!(
            take_c_str(mastercoin_mobile_commerce_selective_receipt(sr_unpaid.as_ptr()))
                .contains("\"ok\":false"),
            "receipt without funding/settlement proof and pinned witness must fail closed"
        );

        let witness_sk = sk(66);
        let signer_sk = sk(77);
        let funding_txid = [0x5au8; 32];
        let mut direct_paid = mastercoin_escrow::reputation::DirectTradeReceipt::new_direct_payment(
            funding_txid,
            31,
            39_900_000_000,
            buyer_sk.compressed_pubkey(),
            merchant_sk.compressed_pubkey(),
        );
        direct_paid.sign_as_seller(&merchant_sk).unwrap();

        // Seller-only (missing buyer sig) settlement_receipt MUST fail closed!
        let sr_unsigned_buyer = CString::new(format!(
            r#"{{
                "order_id": "ord-warranty-77",
                "merchant_label": "Sovereign Audio Lab",
                "merchant_pubkey": "{}",
                "property_id": 31,
                "asset_symbol": "sUSDT",
                "amount_decimal": "399.00",
                "funding_txid": "{}",
                "funding_vout": 2,
                "witness_sk_hex": "{}",
                "receipt_signer_sk_hex": "{}",
                "trusted_witness_pubkey": "{}",
                "trusted_receipt_signer_pubkey": "{}",
                "settlement_receipt": {{
                    "mode": "direct_payment",
                    "payment_txid": "{}",
                    "property_id": 31,
                    "amount": 39900000000,
                    "buyer_pubkey": "{}",
                    "seller_pubkey": "{}",
                    "outcome": "happy_path",
                    "seller_sig": "{}"
                }},
                "now_unix": {}
            }}"#,
            hex::encode(&merchant_sk.compressed_pubkey()),
            hex::encode(&funding_txid),
            sk_hex(66),
            sk_hex(77),
            hex::encode(&witness_sk.compressed_pubkey()),
            hex::encode(&signer_sk.compressed_pubkey()),
            hex::encode(&funding_txid),
            hex::encode(&buyer_sk.compressed_pubkey()),
            hex::encode(&merchant_sk.compressed_pubkey()),
            hex::encode(direct_paid.seller_sig.as_ref().unwrap()),
            now
        ))
        .unwrap();
        assert!(take_c_str(mastercoin_mobile_commerce_selective_receipt(
            sr_unsigned_buyer.as_ptr()
        ))
        .contains("\"ok\":false"));

        // Now add buyer signature -> genuine dual-signed settlement receipt!
        direct_paid.sign_as_buyer(&buyer_sk).unwrap();
        let valid_settlement_json = format!(
            r#"{{
                "mode": "direct_payment",
                "payment_txid": "{}",
                "property_id": 31,
                "amount": 39900000000,
                "buyer_pubkey": "{}",
                "seller_pubkey": "{}",
                "outcome": "happy_path",
                "buyer_sig": "{}",
                "seller_sig": "{}"
            }}"#,
            hex::encode(&funding_txid),
            hex::encode(&buyer_sk.compressed_pubkey()),
            hex::encode(&merchant_sk.compressed_pubkey()),
            hex::encode(direct_paid.buyer_sig.as_ref().unwrap()),
            hex::encode(direct_paid.seller_sig.as_ref().unwrap()),
        );

        let sr_req = CString::new(format!(
            r#"{{
                "order_id": "ord-warranty-77",
                "merchant_label": "Sovereign Audio Lab",
                "merchant_pubkey": "{}",
                "property_id": 31,
                "asset_symbol": "sUSDT",
                "amount_decimal": "399.00",
                "captured_fee_atomic": 199500000,
                "funding_txid": "{}",
                "funding_vout": 2,
                "witness_sk_hex": "{}",
                "receipt_signer_sk_hex": "{}",
                "trusted_witness_pubkey": "{}",
                "trusted_receipt_signer_pubkey": "{}",
                "settlement_receipt": {},
                "sibling_amounts_atomic": [100000000, 250000000, 900000000],
                "now_unix": {}
            }}"#,
            hex::encode(&merchant_sk.compressed_pubkey()),
            hex::encode(&funding_txid),
            sk_hex(66),
            sk_hex(77),
            hex::encode(&witness_sk.compressed_pubkey()),
            hex::encode(&signer_sk.compressed_pubkey()),
            valid_settlement_json,
            now
        ))
        .unwrap();
        let sr_resp =
            take_c_str(mastercoin_mobile_commerce_selective_receipt(sr_req.as_ptr()));
        assert!(sr_resp.contains("\"ok\":true"), "sr_resp: {sr_resp}");
        assert!(sr_resp.contains("\"offline_verified\":true"));
        assert!(sr_resp.contains("\"wallet_balance_exposed\":false"));
        assert!(sr_resp.contains("\"total_journal_entries\":4"));
        assert!(sr_resp.contains("\"disclosed_entries_count\":1"));
        assert!(sr_resp.contains("\"sibling_orders_hidden\":3"));
        assert!(sr_resp.contains(&format!("\"funding_txid\":\"{}\"", hex::encode(&funding_txid))));
        assert!(sr_resp.contains("Paid 399.00000000 sUSDT to Sovereign Audio Lab"));

        // Mismatched caller-pinned trusted_witness_pubkey fails offline verification!
        let sr_bad_witness = CString::new(format!(
            r#"{{
                "order_id": "ord-warranty-77",
                "merchant_label": "Sovereign Audio Lab",
                "merchant_pubkey": "{}",
                "property_id": 31,
                "amount_decimal": "399.00",
                "funding_txid": "{}",
                "funding_vout": 2,
                "witness_sk_hex": "{}",
                "receipt_signer_sk_hex": "{}",
                "trusted_witness_pubkey": "{}",
                "trusted_receipt_signer_pubkey": "{}",
                "settlement_receipt": {},
                "now_unix": {}
            }}"#,
            hex::encode(&merchant_sk.compressed_pubkey()),
            hex::encode(&funding_txid),
            sk_hex(66),
            sk_hex(77),
            hex::encode(&agent_sk.compressed_pubkey()),
            hex::encode(&signer_sk.compressed_pubkey()),
            valid_settlement_json,
            now
        ))
        .unwrap();
        assert!(take_c_str(mastercoin_mobile_commerce_selective_receipt(
            sr_bad_witness.as_ptr()
        ))
        .contains("\"ok\":false"));

        // Mismatched expected_signer_pubkey fails offline verification!
        let sr_bad_signer = CString::new(format!(
            r#"{{
                "order_id": "ord-warranty-77",
                "merchant_label": "Sovereign Audio Lab",
                "merchant_pubkey": "{}",
                "property_id": 31,
                "amount_decimal": "399.00",
                "funding_txid": "{}",
                "funding_vout": 2,
                "witness_sk_hex": "{}",
                "receipt_signer_sk_hex": "{}",
                "trusted_witness_pubkey": "{}",
                "expected_signer_pubkey": "{}",
                "settlement_receipt": {},
                "now_unix": {}
            }}"#,
            hex::encode(&merchant_sk.compressed_pubkey()),
            hex::encode(&funding_txid),
            sk_hex(66),
            sk_hex(77),
            hex::encode(&witness_sk.compressed_pubkey()),
            hex::encode(&agent_sk.compressed_pubkey()),
            valid_settlement_json,
            now
        ))
        .unwrap();
        assert!(take_c_str(mastercoin_mobile_commerce_selective_receipt(
            sr_bad_signer.as_ptr()
        ))
        .contains("\"ok\":false"));
    }

    #[test]
    fn c_abi_stealth_comm_mscm1_seal_o1_scan_audit_open_and_privacy_dial() {
        use mastercoin_escrow::reputation::ReceiptOutcome;
        use mastercoin_escrow::wot::{
            AnonymousReview, AttestationKind, BlindReviewToken, BlindedTradeProof, IdentityCard,
            WotAttestation, WotRole,
        };
        use mastercoin_shielded::subaddress::{ShieldedNetwork, SubaddressWallet};

        // 1. Null-pointer, malformed-JSON, and input-ceiling enforcement on all 4 entrypoints
        let oversized_256k =
            CString::new(format!(r#"{{"pad":"{}"}}"#, "a".repeat(MAX_FFI_INPUT_BYTES + 16)))
                .unwrap();
        let oversized_scan =
            CString::new(format!(r#"{{"pad":"{}"}}"#, "a".repeat(2_621_440 + 16))).unwrap();
        for (f, over_payload) in [
            (
                mastercoin_mobile_stealth_comm_seal as extern "C" fn(*const c_char) -> *mut c_char,
                &oversized_256k,
            ),
            (mastercoin_mobile_stealth_comm_scan, &oversized_scan),
            (mastercoin_mobile_stealth_comm_audit_open, &oversized_256k),
            (mastercoin_mobile_privacy_dial_preview, &oversized_256k),
        ] {
            let null_resp = take_c_str(f(std::ptr::null()));
            assert!(null_resp.contains("\"ok\":false"), "null_resp: {null_resp}");

            let bad_json = CString::new("{unterminated").unwrap();
            let bad_resp = take_c_str(f(bad_json.as_ptr()));
            assert!(bad_resp.contains("\"ok\":false"), "bad_resp: {bad_resp}");

            let over_resp = take_c_str(f(over_payload.as_ptr()));
            assert!(
                over_resp.contains("\"ok\":false") && over_resp.contains("exceeds maximum size"),
                "over_resp: {over_resp}"
            );
        }

        // 2. Derive buyer & seller PQ subaddresses + exported read-only SubaddressViewKey
        let buyer_seed = [0x37u8; 32];
        let seller_seed = [0x48u8; 32];
        let stranger_seed = [0x59u8; 32];

        let mut buyer_wallet = SubaddressWallet::from_seed(&buyer_seed).unwrap();
        let mut seller_wallet = SubaddressWallet::from_seed(&seller_seed).unwrap();
        let stranger_wallet = SubaddressWallet::from_seed(&stranger_seed).unwrap();

        let buyer_reply = buyer_wallet
            .subaddress(SubaddressIndex::new(0, 2))
            .unwrap()
            .encode_unified_for_network(ShieldedNetwork::Mainnet)
            .unwrap();
        let seller_sub = seller_wallet
            .subaddress(SubaddressIndex::new(1, 5))
            .unwrap()
            .encode_unified_for_network(ShieldedNetwork::Signet)
            .unwrap();
        let stranger_sub = stranger_wallet
            .primary_subaddress()
            .unwrap()
            .encode_unified_for_network(ShieldedNetwork::Regtest)
            .unwrap();

        let thread_hex = hex::encode(&[0xABu8; 32]);

        // Seal message #1 to seller_sub (tmsc1...) authenticated with buyer's SubaddressSpendKey (0, 2)
        let seal1_req = CString::new(format!(
            r#"{{
                "recipient_subaddress": "{}",
                "thread_id_hex": "{}",
                "seq": 1,
                "sent_at_unix": 1765000100,
                "kind": "inquiry",
                "reply_subaddress": "{}",
                "body": "Mobile Freebay inquiry:\n\tDo you have 4 units ready to ship?",
                "bucket_bytes": 2048,
                "auth_mode": "subaddress_spend_key",
                "wallet_seed_hex": "{}",
                "sender_account": 0,
                "sender_index": 2
            }}"#,
            seller_sub,
            thread_hex,
            buyer_reply,
            hex::encode(&buyer_seed),
        ))
        .unwrap();
        let seal1_resp = take_c_str(mastercoin_mobile_stealth_comm_seal(seal1_req.as_ptr()));
        assert!(seal1_resp.contains("\"ok\":true"), "seal1_resp: {seal1_resp}");
        assert!(seal1_resp.contains("\"bucket_bytes\":2048"));
        assert!(seal1_resp.contains("\"recipient_network\":\"signet\""));
        assert!(
            !seal1_resp.contains(&hex::encode(&buyer_seed)),
            "seal response must NEVER leak wallet_seed_hex"
        );
        let env1_hex = json_str(&seal1_resp, "envelope_hex").unwrap();
        let audit1_hex = json_str(&seal1_resp, "msg_audit_key_hex").unwrap();

        // Seal message #2 to stranger_sub (non-owned relative to seller!)
        let seal_foreign_req = CString::new(format!(
            r#"{{
                "recipient_subaddress": "{}",
                "thread_id_hex": "{}",
                "seq": 2,
                "sent_at_unix": 1765000200,
                "kind": "order_chat",
                "body": "Foreign message for stranger",
                "auth_mode": "anonymous"
            }}"#,
            stranger_sub, thread_hex,
        ))
        .unwrap();
        let seal_foreign_resp =
            take_c_str(mastercoin_mobile_stealth_comm_seal(seal_foreign_req.as_ptr()));
        assert!(seal_foreign_resp.contains("\"ok\":true"));
        let env_foreign_hex = json_str(&seal_foreign_resp, "envelope_hex").unwrap();

        // 3. O(1) batch scan using ONLY exported SubaddressViewKey (never passing seller_seed!)
        let seller_vk = seller_wallet.export_view_key().unwrap();
        let scan_req = CString::new(format!(
            r#"{{
                "spend_pk_hex": "{}",
                "view_sk_hex": "{}",
                "view_prf_key_hex": "{}",
                "envelopes_hex": ["{}", "{}", "{}"]
            }}"#,
            hex::encode(&seller_vk.spend_pk),
            hex::encode(&seller_vk.view_sk_bytes()),
            hex::encode(seller_vk.view_prf_key_bytes()),
            env_foreign_hex,
            env1_hex,
            env1_hex,
        ))
        .unwrap();
        let scan_resp = take_c_str(mastercoin_mobile_stealth_comm_scan(scan_req.as_ptr()));
        assert!(scan_resp.contains("\"ok\":true"), "scan_resp: {scan_resp}");
        assert!(scan_resp.contains("\"scanned_count\":3"));
        assert!(scan_resp.contains("\"matched_count\":1"));
        assert!(scan_resp.contains("\"non_owned_skipped\":1"));
        assert!(scan_resp.contains("\"duplicate_skipped\":1"));
        assert!(
            scan_resp.contains("\"mlkem_decaps_performed\":1"),
            "only the 1 owned non-duplicate envelope may trigger ML-KEM-768 decaps: {scan_resp}"
        );
        assert!(scan_resp.contains("\"reply_matches_sender_spend_pk\":true"));
        assert!(!scan_resp.contains(&hex::encode(&seller_vk.view_sk_bytes())));

        // 4. Single-message arbiter audit-open unlocks env1, fails closed on env_foreign & tampered env1
        let audit_ok_req = CString::new(format!(
            r#"{{"envelope_hex":"{}","msg_audit_key_hex":"{}"}}"#,
            env1_hex, audit1_hex
        ))
        .unwrap();
        let audit_ok = take_c_str(mastercoin_mobile_stealth_comm_audit_open(
            audit_ok_req.as_ptr(),
        ));
        assert!(audit_ok.contains("\"ok\":true"), "audit_ok: {audit_ok}");
        assert!(audit_ok.contains("\"disclosure_scope\":\"single_message_only\""));
        assert!(audit_ok.contains("Do you have 4 units ready to ship?"));

        let audit_other_req = CString::new(format!(
            r#"{{"envelope_hex":"{}","msg_audit_key_hex":"{}"}}"#,
            env_foreign_hex, audit1_hex
        ))
        .unwrap();
        assert!(
            take_c_str(mastercoin_mobile_stealth_comm_audit_open(
                audit_other_req.as_ptr()
            ))
            .contains("\"ok\":false"),
            "audit key must NOT unlock any other message"
        );

        // 1-bit tamper on ciphertext fails closed!
        let mut tampered_bytes = hex::decode(&env1_hex).unwrap();
        let last = tampered_bytes.len() - 1;
        tampered_bytes[last] ^= 0x01;
        let tampered_req = CString::new(format!(
            r#"{{"envelope_hex":"{}","msg_audit_key_hex":"{}"}}"#,
            hex::encode(&tampered_bytes),
            audit1_hex
        ))
        .unwrap();
        assert!(take_c_str(mastercoin_mobile_stealth_comm_audit_open(
            tampered_req.as_ptr()
        ))
        .contains("\"ok\":false"));

        // 5. Mobile 3-Axis Privacy Dial Preview (ThresholdOnly + CuratedBlindReviews + ZeroHistory)
        let sk = |b: u8| -> SecretKey {
            let mut arr = [0u8; 32];
            arr[31] = b;
            SecretKey::from_bytes(arr, Network::Mainnet).unwrap()
        };
        let seed_sk = sk(10);
        let seller_id_sk = sk(20);
        let buyer_id_sk = sk(30);
        let arbiter_sk = sk(40);
        let nonce_sk = sk(61);
        let reviewer_sk = sk(71);
        let now = 1_765_000_000u64;

        let card = IdentityCard::create_signed(
            &seller_id_sk,
            WotRole::Seller,
            "Mobile Craft Studio".to_string(),
            Some("mobilecraftxyz.onion:9000".to_string()),
            None,
            0,
            None,
            now,
        )
        .unwrap();
        let vouch_seller = WotAttestation::create_signed(
            &seed_sk,
            seller_id_sk.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 90 },
            now,
            [0x11; 32],
        )
        .unwrap();
        let vouch_buyer = WotAttestation::create_signed(
            &seed_sk,
            buyer_id_sk.compressed_pubkey(),
            WotRole::Arbiter,
            AttestationKind::Vouch { weight: 80 },
            now,
            [0x12; 32],
        )
        .unwrap();
        let vouch_arb = WotAttestation::create_signed(
            &seed_sk,
            arbiter_sk.compressed_pubkey(),
            WotRole::Arbiter,
            AttestationKind::Vouch { weight: 85 },
            now,
            [0x13; 32],
        )
        .unwrap();
        let tp = BlindedTradeProof::create_signed(
            &buyer_id_sk,
            seller_id_sk.compressed_pubkey(),
            WotRole::Seller,
            [0x99; 32],
            1,
            ReceiptOutcome::HappyPath,
            now,
        )
        .unwrap();

        let token_id = [0xAA; 32];
        let mut alpha = [0u8; 32];
        alpha[31] = 7;
        let mut beta = [0u8; 32];
        beta[31] = 8;
        let (r_prime, blinded_c) = BlindReviewToken::prepare_blind_request(
            &arbiter_sk.compressed_pubkey(),
            &seller_id_sk.compressed_pubkey(),
            WotRole::Seller,
            &token_id,
            &reviewer_sk.compressed_pubkey(),
            &nonce_sk.compressed_pubkey(),
            &alpha,
            &beta,
        )
        .unwrap();
        let blind_s =
            BlindReviewToken::issue_blind_signature(&arbiter_sk, nonce_sk, &blinded_c).unwrap();
        let tok = BlindReviewToken::finalize_unblinded(
            arbiter_sk.compressed_pubkey(),
            seller_id_sk.compressed_pubkey(),
            WotRole::Seller,
            token_id,
            reviewer_sk.compressed_pubkey(),
            r_prime,
            &blind_s,
            &alpha,
        )
        .unwrap();
        let comment_text = "Super fast mobile stealth checkout";
        let comment_hash = sha256(comment_text.as_bytes());
        let rev = AnonymousReview::create_signed(&reviewer_sk, tok, 5, comment_hash, now).unwrap();

        let bundle = format!(
            r#"{{"schema":"mastercoin-wot-bundle-v1","artifacts":[{},{},{},{},{},{}]}}"#,
            card.to_json(),
            vouch_seller.to_json(),
            vouch_buyer.to_json(),
            vouch_arb.to_json(),
            tp.to_json(),
            rev.to_json(),
        );

        let dial_req = CString::new(format!(
            r#"{{
                "seller_pubkey": "{}",
                "audience": "trusted_circle",
                "circle_name": "Signal Circle",
                "circle_key_hex": "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
                "reputation": "threshold_only",
                "min_happy_trades": 1,
                "min_avg_rating_milli": 4800,
                "include_l1_badge": true,
                "l1_badge_tier": "Veteran",
                "trusted_seeds": ["{}"],
                "wot_bundle_json": "{}"
            }}"#,
            hex::encode(&seller_id_sk.compressed_pubkey()),
            hex::encode(&seed_sk.compressed_pubkey()),
            json_escape(&bundle),
        ))
        .unwrap();
        let dial_resp = take_c_str(mastercoin_mobile_privacy_dial_preview(dial_req.as_ptr()));
        assert!(dial_resp.contains("\"ok\":true"), "dial_resp: {dial_resp}");
        assert!(dial_resp.contains("\"meets_min_happy_trades\":true"));
        assert!(dial_resp.contains("\"meets_min_rating\":true"));
        assert!(dial_resp.contains("\"disclosed_txids_count\":0"));
        assert!(dial_resp.contains("\"disclosed_amounts_count\":0"));
        assert!(dial_resp.contains("\"disclosed_reviews\":[]"));
        assert!(
            !dial_resp.contains("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"),
            "circle_key_hex secret must never appear in dial preview"
        );
    }
}
