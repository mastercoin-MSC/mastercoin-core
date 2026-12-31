//! Encrypted on-disk shielded wallet persistence & deterministic recovery (`wallet_store.rs`).
//!
//! File format (`MCW1`):
//!   `magic ("MCW1", 4 B) || version (1 B) || kdf_rounds (u32 BE, 4 B) || salt (16 B) || mac (32 B) || ciphertext`
//!   Version 2 plaintext additionally carries the issued subaddress range and
//!   per-account next minor index so subaddresses past the default lookahead
//!   survive a restart; version 1 files remain decryptable (empty state).
//!   Version 3 plaintext carries the issued subaddresses as compact
//!   `(major, start_minor, end_minor)` ranges instead of one entry per
//!   address, so a sequential wallet with tens of thousands of issued
//!   subaddresses still fits the bounded wallet file. Sparse issued indices
//!   become single-entry ranges, across any number of accounts.
//!   Wallets are always written at the lowest version that losslessly
//!   represents their state (version 1 for no subaddress state, version 2
//!   while the expanded issued list fits its cap, version 3 beyond that),
//!   so older importers keep accepting ordinary new backups, while legacy
//!   files are upgraded on save once they outgrow the older format.
//!   Legacy version 2 files written before issuance failed closed at the
//!   version 2 cap may retain only the most recent issued indices; on load,
//!   a contiguous issued suffix ending at `next_minor - 1` proves the whole
//!   sequential prefix below it was issued (sequential counters only ever
//!   advance past issued indices), so the missing prefix is restored rather
//!   than silently dropped. A single sparse high index proves no such
//!   prefix and restores exactly as before.
//!
//! - Key derivation: iterated domain-separated SHA3-256 (`kdf_rounds`, default 100,000)
//!   deriving independent 32-byte encryption and MAC keys.
//! - Authenticated encryption: SHAKE-256 keystream XOR + constant-time SHA3-256 MAC over
//!   `(magic || version || kdf_rounds || salt || ciphertext)`.
//! - Atomic persistence: writes to `<path>.tmp` with `0600` Unix permissions, calls
//!   `sync_all()`, and atomically renames over `<path>`.
//! - All derived keys and plaintext seed buffers are scrubbed with volatile `zeroize_bytes`.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use crate::keccak::{sha3_256, shake256};
use crate::secp256k1::fill_os_random;
use crate::zeroize::{ct_eq_bytes, zeroize_bytes, SecretBytes};

pub const WALLET_FILE_MAGIC: [u8; 4] = *b"MCW1";
pub const WALLET_FILE_VERSION: u8 = 2;
pub const WALLET_FILE_VERSION_V1: u8 = 1;
/// Range-encoded issued-subaddress state (`(major, start, end)` ranges).
pub const WALLET_FILE_VERSION_V3: u8 = 3;
/// Upper bounds on persisted subaddress metadata (DoS guards on untrusted files).
pub const MAX_PERSISTED_SUBADDRESS_ACCOUNTS: usize = 1_024;
/// Cap on the expanded per-address issued list a version 2 file can carry.
/// States beyond this are written as version 3 ranges instead of failing.
pub const MAX_PERSISTED_ISSUED_SUBADDRESSES: usize = 4_096;
/// Cap on the number of `(major, start_minor, end_minor)` ranges in a
/// version 3 file (12 bytes each, so the trailer keeps the whole file
/// inside [`MAX_WALLET_FILE_BYTES`] together with the account table).
pub const MAX_PERSISTED_ISSUED_RANGES: usize = 4_096;
/// Cap on the total issued subaddresses after expanding version 3 ranges
/// (or restoring a legacy truncated sequential prefix). This is the scan
/// table ceiling `MAX_LOOKAHEAD_ENTRIES` (100_000) in `subaddress.rs`
/// minus the 200 default-lookahead entries (4 accounts x 50 minors) a
/// fresh `SubaddressViewKey` always registers, so every state accepted
/// here can also be restored into the scan table.
pub const MAX_EXPANDED_ISSUED_SUBADDRESSES: usize = 99_800;
/// Minimum contiguous retained suffix (ending at `next_minor - 1`) that
/// can prove a legacy sequential prefix was truncated. Legacy writers
/// retained at least 1,024 entries (the old display cap; the v2 format
/// cap retained 4,096), so a shorter suffix -- e.g. two adjacent sparse
/// indices -- is ambiguous and proves nothing.
pub const MIN_LEGACY_TRUNCATED_SUFFIX: u32 = 1_024;
pub const DEFAULT_KDF_ROUNDS: u32 = 100_000;
/// Upper bound on KDF iterations accepted when decrypting untrusted `.mcw` files (CPU DoS guard).
pub const MAX_KDF_ROUNDS: u32 = 5_000_000;
/// Upper bound on `.mcw` payload bytes accepted from disk or HTTP backup/restore requests.
pub const MAX_WALLET_FILE_BYTES: usize = 64 * 1024;
/// Minimum passphrase length enforced for new UI/API encrypted backups.
pub const MIN_BACKUP_PASSPHRASE_LEN: usize = 8;

const SEED_BECH32_ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const RECOVERY_CODE_HRP: &str = "mscseed";
const RECOVERY_CODE_VERSION: u8 = 1;
const RECOVERY_CODE_DOMAIN: &[u8] = b"Mastercoin:ShieldedSeed:v1:";
const SEED_FP_DOMAIN: &[u8] = b"Mastercoin:ShieldedSeedFP:v1:";

/// Issued-subaddress state persisted inside version-2 wallet files so a
/// restart restores the full scanned range and never reissues an index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletSubaddressState {
    /// `(major account, next minor to issue)` entries.
    pub next_minor_by_account: Vec<(u32, u32)>,
    /// Explicitly issued `(major, minor)` subaddresses (including sparse
    /// indices outside the contiguous `0..next_minor` range).
    pub issued: Vec<(u32, u32)>,
}

/// Collapse a sorted, deduplicated issued list into canonical
/// `(major, start_minor, end_minor)` ranges (inclusive ends, ascending,
/// non-overlapping, non-adjacent).
fn issued_to_ranges(issued: &[(u32, u32)]) -> Vec<(u32, u32, u32)> {
    let mut ranges: Vec<(u32, u32, u32)> = Vec::new();
    for &(major, minor) in issued {
        if let Some(last) = ranges.last_mut() {
            if last.0 == major && last.2.checked_add(1) == Some(minor) {
                last.2 = minor;
                continue;
            }
        }
        ranges.push((major, minor, minor));
    }
    ranges
}

/// Ranges of sequential minors a legacy (pre-version-3) wallet proves it
/// issued but could not record: per account, if the retained `issued`
/// list ends in a contiguous suffix of at least two minors finishing
/// exactly at `next_minor - 1` with a gap below it, the sequential
/// counter can only have advanced past every minor below the suffix by
/// issuing it, so `[1, suffix_start)` was truncated by the legacy cap,
/// not skipped. A lone sparse index at `next_minor - 1` (the historical
/// counter-drag shape) proves no prefix and yields nothing, so sparse
/// wallets never pay O(minor) derivation or mark unissued indices issued.
/// Returned ranges may overlap sporadically-retained issued minors below
/// the gap; callers deduplicate against the issued set. The total length
/// of the returned ranges is not bounded here — callers must bound it
/// (checked arithmetic) before materializing individual minors.
pub(crate) fn legacy_sequential_missing_ranges(
    next_minor_by_account: &[(u32, u32)],
    issued: &[(u32, u32)],
) -> Vec<(u32, u32, u32)> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut next_by_major: BTreeMap<u32, u32> = BTreeMap::new();
    for &(major, next) in next_minor_by_account {
        let entry = next_by_major.entry(major).or_insert(0);
        *entry = (*entry).max(next);
    }
    let mut minors_by_major: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    for &(major, minor) in issued {
        minors_by_major.entry(major).or_default().insert(minor);
    }
    let mut missing = Vec::new();
    for (major, next) in next_by_major {
        if next < 4 {
            continue;
        }
        let Some(minors) = minors_by_major.get(&major) else {
            continue;
        };
        if !minors.contains(&(next - 1)) {
            continue;
        }
        let mut start = next - 1;
        while start > 0 && minors.contains(&(start - 1)) {
            start -= 1;
        }
        let suffix_len = next - start;
        if suffix_len < MIN_LEGACY_TRUNCATED_SUFFIX || start <= 1 {
            continue;
        }
        missing.push((major, 1, start - 1));
    }
    missing
}

fn ranges_total_len(ranges: &[(u32, u32, u32)]) -> Option<u64> {
    let mut total: u64 = 0;
    for &(_, start, end) in ranges {
        total = total.checked_add((end as u64).checked_sub(start as u64)?.checked_add(1)?)?;
    }
    Some(total)
}

/// Expand a legacy state with the sequential prefix it provably issued
/// (see [`legacy_sequential_missing_ranges`]). If the inferred total
/// would exceed [`MAX_EXPANDED_ISSUED_SUBADDRESSES`], the recorded
/// issued set is kept as-is instead of failing: an oversized or
/// ambiguous inference must never make a wallet undecryptable. The
/// tradeoff is that a genuinely truncated wallet past the cap opens
/// with only its recorded indices rather than the full prefix.
fn expand_legacy_sequential_state(
    state: &WalletSubaddressState,
) -> Result<WalletSubaddressState, String> {
    let missing = legacy_sequential_missing_ranges(&state.next_minor_by_account, &state.issued);
    if missing.is_empty() {
        return Ok(state.clone());
    }
    let missing_len = ranges_total_len(&missing)
        .ok_or_else(|| "corrupted wallet subaddress state".to_string())?;
    if (state.issued.len() as u64).saturating_add(missing_len)
        > MAX_EXPANDED_ISSUED_SUBADDRESSES as u64
    {
        return Ok(state.clone());
    }
    let mut issued: std::collections::BTreeSet<(u32, u32)> =
        state.issued.iter().copied().collect();
    for (major, start, end) in missing {
        for minor in start..=end {
            issued.insert((major, minor));
        }
    }
    Ok(WalletSubaddressState {
        next_minor_by_account: state.next_minor_by_account.clone(),
        issued: issued.into_iter().collect(),
    })
}

fn normalize_subaddress_state(
    state: &WalletSubaddressState,
) -> Result<WalletSubaddressState, String> {
    if state.next_minor_by_account.len() > MAX_PERSISTED_SUBADDRESS_ACCOUNTS {
        return Err("too many persisted subaddress accounts".to_string());
    }
    if state.issued.len() > MAX_EXPANDED_ISSUED_SUBADDRESSES {
        return Err("too many persisted issued subaddresses".to_string());
    }
    let mut next = state.next_minor_by_account.clone();
    for &(_, minor) in &next {
        if minor == 0 {
            return Err("persisted next minor must be >= 1".to_string());
        }
    }
    next.sort_unstable();
    let mut merged_next: Vec<(u32, u32)> = Vec::with_capacity(next.len());
    for (major, minor) in next {
        if let Some(last) = merged_next.last_mut() {
            if last.0 == major {
                last.1 = last.1.max(minor);
                continue;
            }
        }
        merged_next.push((major, minor));
    }
    let mut issued = state.issued.clone();
    issued.sort_unstable();
    issued.dedup();
    if issued_to_ranges(&issued).len() > MAX_PERSISTED_ISSUED_RANGES {
        return Err("too many persisted issued subaddress ranges".to_string());
    }
    Ok(WalletSubaddressState {
        next_minor_by_account: merged_next,
        issued,
    })
}

/// Validate that `state` can be persisted losslessly (account, expanded
/// issued-count and range-count caps). Issuance paths call this on their
/// candidate state so an address that could not survive a restart is
/// refused up front instead of issued and then dropped on save.
pub fn validate_persistable_subaddress_state(
    state: &WalletSubaddressState,
) -> Result<(), String> {
    normalize_subaddress_state(state).map(|_| ())
}

/// Decrypted wallet seed + configuration loaded from an encrypted wallet file.
pub struct StoredWalletSeed {
    pub seed: SecretBytes<32>,
    pub pool_addr: String,
    pub subaddress_state: WalletSubaddressState,
}

impl std::fmt::Debug for StoredWalletSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredWalletSeed")
            .field("seed", &"[redacted]")
            .field("pool_addr", &self.pool_addr)
            .finish()
    }
}

fn read_os_random_16() -> [u8; 16] {
    let mut buf = [0u8; 16];
    fill_os_random(&mut buf);
    buf
}

fn derive_keys(passphrase: &[u8], salt: &[u8; 16], rounds: u32) -> ([u8; 32], [u8; 32]) {
    let mut state_in = Vec::with_capacity(32 + 16 + passphrase.len());
    state_in.extend_from_slice(b"Mastercoin:WalletKDF:v1");
    state_in.extend_from_slice(salt);
    state_in.extend_from_slice(passphrase);
    let mut cur = sha3_256(&state_in);
    zeroize_bytes(&mut state_in);

    let iters = rounds.max(1);
    let mut step = [0u8; 32 + 16 + 4];
    for i in 0..iters {
        step[0..32].copy_from_slice(&cur);
        step[32..48].copy_from_slice(salt);
        step[48..52].copy_from_slice(&i.to_be_bytes());
        cur = sha3_256(&step);
    }
    zeroize_bytes(&mut step);

    let mut enc_in = [0u8; 32 + 4];
    enc_in[0..32].copy_from_slice(&cur);
    enc_in[32..36].copy_from_slice(b"ENC1");
    let enc_key = sha3_256(&enc_in);

    let mut mac_in = [0u8; 32 + 4];
    mac_in[0..32].copy_from_slice(&cur);
    mac_in[32..36].copy_from_slice(b"MAC1");
    let mac_key = sha3_256(&mac_in);

    zeroize_bytes(&mut cur);
    zeroize_bytes(&mut enc_in);
    zeroize_bytes(&mut mac_in);
    (enc_key, mac_key)
}

fn compute_wallet_mac(
    mac_key: &[u8; 32],
    version: u8,
    rounds: u32,
    salt: &[u8; 16],
    ct: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 + 4 + 1 + 4 + 16 + ct.len());
    buf.extend_from_slice(mac_key);
    buf.extend_from_slice(&WALLET_FILE_MAGIC);
    buf.push(version);
    buf.extend_from_slice(&rounds.to_be_bytes());
    buf.extend_from_slice(salt);
    buf.extend_from_slice(ct);
    let mac = sha3_256(&buf);
    zeroize_bytes(&mut buf);
    mac
}

/// Encrypt `(seed, pool_addr)` with `passphrase` into authenticated `MCW1` binary bytes.
pub fn encrypt_wallet_bytes(
    seed: &[u8; 32],
    pool_addr: &str,
    passphrase: &str,
    kdf_rounds: u32,
) -> Result<Vec<u8>, String> {
    let salt = read_os_random_16();
    encrypt_wallet_bytes_with_salt(seed, pool_addr, passphrase, kdf_rounds, salt)
}

/// Encrypt `(seed, pool_addr, subaddress_state)` — use this so issued
/// subaddresses past the default lookahead survive a restart.
pub fn encrypt_wallet_bytes_with_state(
    seed: &[u8; 32],
    pool_addr: &str,
    passphrase: &str,
    kdf_rounds: u32,
    subaddress_state: &WalletSubaddressState,
) -> Result<Vec<u8>, String> {
    let salt = read_os_random_16();
    encrypt_wallet_bytes_with_salt_and_state(
        seed,
        pool_addr,
        passphrase,
        kdf_rounds,
        salt,
        subaddress_state,
    )
}

/// Encrypt `(seed, pool_addr)` with caller-supplied 16-byte CSPRNG `salt` (for browser WASM `crypto.getRandomValues`).
pub fn encrypt_wallet_bytes_with_salt(
    seed: &[u8; 32],
    pool_addr: &str,
    passphrase: &str,
    kdf_rounds: u32,
    salt: [u8; 16],
) -> Result<Vec<u8>, String> {
    encrypt_wallet_bytes_with_salt_and_state(
        seed,
        pool_addr,
        passphrase,
        kdf_rounds,
        salt,
        &WalletSubaddressState::default(),
    )
}

/// Like [`encrypt_wallet_bytes_with_state`] but without the new-backup
/// passphrase minimum, for re-saving a wallet file that already exists
/// under its incumbent passphrase (e.g. a legacy version-1 file created
/// before the minimum existed). Refusing would brick such wallets on
/// every state update; re-encrypting under the same passphrase does not
/// weaken protection below what the file already has. Never use this to
/// create a new backup or to set a new passphrase.
pub(crate) fn encrypt_wallet_bytes_with_state_incumbent(
    seed: &[u8; 32],
    pool_addr: &str,
    passphrase: &str,
    kdf_rounds: u32,
    subaddress_state: &WalletSubaddressState,
) -> Result<Vec<u8>, String> {
    let salt = read_os_random_16();
    encrypt_wallet_bytes_with_salt_and_state_inner(
        seed,
        pool_addr,
        passphrase,
        kdf_rounds,
        salt,
        subaddress_state,
        false,
    )
}

/// Core encryption with caller-supplied salt and persisted subaddress state.
pub fn encrypt_wallet_bytes_with_salt_and_state(
    seed: &[u8; 32],
    pool_addr: &str,
    passphrase: &str,
    kdf_rounds: u32,
    salt: [u8; 16],
    subaddress_state: &WalletSubaddressState,
) -> Result<Vec<u8>, String> {
    encrypt_wallet_bytes_with_salt_and_state_inner(
        seed,
        pool_addr,
        passphrase,
        kdf_rounds,
        salt,
        subaddress_state,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn encrypt_wallet_bytes_with_salt_and_state_inner(
    seed: &[u8; 32],
    pool_addr: &str,
    passphrase: &str,
    kdf_rounds: u32,
    salt: [u8; 16],
    subaddress_state: &WalletSubaddressState,
    enforce_min_passphrase: bool,
) -> Result<Vec<u8>, String> {
    // Unconditional: no valid legacy file was ever encrypted under "", so
    // the incumbent-passphrase path must not accept it either.
    if passphrase.is_empty() {
        return Err("passphrase must be non-empty".to_string());
    }
    if enforce_min_passphrase && passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN {
        return Err(format!(
            "passphrase must be at least {MIN_BACKUP_PASSPHRASE_LEN} characters"
        ));
    }
    if kdf_rounds == 0 || kdf_rounds > MAX_KDF_ROUNDS {
        return Err(format!(
            "kdf_rounds must be in 1..={MAX_KDF_ROUNDS}"
        ));
    }
    let addr_bytes = pool_addr.as_bytes();
    if addr_bytes.len() > 4096 {
        return Err("pool_addr too long".to_string());
    }
    let state = normalize_subaddress_state(subaddress_state)?;

    let (mut enc_key, mut mac_key) = derive_keys(passphrase.as_bytes(), &salt, kdf_rounds);

    // Emit the lowest version that losslessly represents the state:
    // empty-state wallets stay byte-compatible with version-1 importers,
    // and ordinary state stays version 2. v1 plaintext: seed(32) ||
    // pool_len(u16) || pool. v2 additionally appends: next_count(u16) ||
    //   (major u32, next_minor u32)*count || issued_count(u16) ||
    //   (major u32, minor u32)*count.
    // v3 appends instead: next_count(u16) ||
    //   (major u32, next_minor u32)*count || range_count(u32) ||
    //   (major u32, start_minor u32, end_minor u32)*count, with canonical
    //   (ascending, non-overlapping, non-adjacent) inclusive ranges.
    let has_state = !state.next_minor_by_account.is_empty() || !state.issued.is_empty();
    let ranges = if state.issued.len() > MAX_PERSISTED_ISSUED_SUBADDRESSES {
        issued_to_ranges(&state.issued)
    } else {
        Vec::new()
    };
    let version = if !has_state {
        WALLET_FILE_VERSION_V1
    } else if ranges.is_empty() {
        WALLET_FILE_VERSION
    } else {
        WALLET_FILE_VERSION_V3
    };
    let mut pt = Vec::with_capacity(
        32 + 2 + addr_bytes.len() + 2 + state.next_minor_by_account.len() * 8 + 4
            + state.issued.len() * 8 + ranges.len() * 12,
    );
    pt.extend_from_slice(seed);
    pt.extend_from_slice(&(addr_bytes.len() as u16).to_be_bytes());
    pt.extend_from_slice(addr_bytes);
    if version == WALLET_FILE_VERSION {
        pt.extend_from_slice(&(state.next_minor_by_account.len() as u16).to_be_bytes());
        for (major, next_minor) in &state.next_minor_by_account {
            pt.extend_from_slice(&major.to_be_bytes());
            pt.extend_from_slice(&next_minor.to_be_bytes());
        }
        pt.extend_from_slice(&(state.issued.len() as u16).to_be_bytes());
        for (major, minor) in &state.issued {
            pt.extend_from_slice(&major.to_be_bytes());
            pt.extend_from_slice(&minor.to_be_bytes());
        }
    } else if version == WALLET_FILE_VERSION_V3 {
        pt.extend_from_slice(&(state.next_minor_by_account.len() as u16).to_be_bytes());
        for (major, next_minor) in &state.next_minor_by_account {
            pt.extend_from_slice(&major.to_be_bytes());
            pt.extend_from_slice(&next_minor.to_be_bytes());
        }
        pt.extend_from_slice(&(ranges.len() as u32).to_be_bytes());
        for (major, start, end) in &ranges {
            pt.extend_from_slice(&major.to_be_bytes());
            pt.extend_from_slice(&start.to_be_bytes());
            pt.extend_from_slice(&end.to_be_bytes());
        }
    }

    let mut ks_in = [0u8; 32 + 16];
    ks_in[0..32].copy_from_slice(&enc_key);
    ks_in[32..48].copy_from_slice(&salt);
    let mut keystream = shake256(&ks_in, pt.len());
    let mut ct = vec![0u8; pt.len()];
    for i in 0..pt.len() {
        ct[i] = pt[i] ^ keystream[i];
    }

    let mac = compute_wallet_mac(&mac_key, version, kdf_rounds, &salt, &ct);

    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut ks_in);
    zeroize_bytes(&mut keystream);
    zeroize_bytes(&mut pt);

    let mut file_bytes = Vec::with_capacity(4 + 1 + 4 + 16 + 32 + ct.len());
    file_bytes.extend_from_slice(&WALLET_FILE_MAGIC);
    file_bytes.push(version);
    file_bytes.extend_from_slice(&kdf_rounds.to_be_bytes());
    file_bytes.extend_from_slice(&salt);
    file_bytes.extend_from_slice(&mac);
    file_bytes.extend_from_slice(&ct);
    if file_bytes.len() > MAX_WALLET_FILE_BYTES {
        return Err(format!(
            "wallet file would exceed maximum size ({MAX_WALLET_FILE_BYTES} bytes)"
        ));
    }
    Ok(file_bytes)
}

/// Decrypt authenticated `MCW1` binary bytes using `passphrase`.
pub fn decrypt_wallet_bytes(data: &[u8], passphrase: &str) -> Result<StoredWalletSeed, String> {
    if data.len() > MAX_WALLET_FILE_BYTES {
        return Err(format!(
            "wallet file exceeds maximum size ({MAX_WALLET_FILE_BYTES} bytes)"
        ));
    }
    if data.len() < 4 + 1 + 4 + 16 + 32 + 34 {
        return Err("wallet file too short".to_string());
    }
    if data[0..4] != WALLET_FILE_MAGIC {
        return Err("invalid wallet file magic (expected MCW1)".to_string());
    }
    let version = data[4];
    if version != WALLET_FILE_VERSION
        && version != WALLET_FILE_VERSION_V1
        && version != WALLET_FILE_VERSION_V3
    {
        return Err(format!("unsupported wallet file version {version}"));
    }
    let rounds = u32::from_be_bytes(data[5..9].try_into().unwrap());
    if rounds == 0 || rounds > MAX_KDF_ROUNDS {
        return Err(format!(
            "unsupported wallet KDF rounds {rounds} (must be 1..={MAX_KDF_ROUNDS})"
        ));
    }
    let salt: [u8; 16] = data[9..25].try_into().unwrap();
    let mac_stored = &data[25..57];
    let ct = &data[57..];

    let (mut enc_key, mut mac_key) = derive_keys(passphrase.as_bytes(), &salt, rounds);
    let mac_expected = compute_wallet_mac(&mac_key, version, rounds, &salt, ct);
    let mac_ok = ct_eq_bytes(mac_stored, &mac_expected);
    zeroize_bytes(&mut mac_key);
    if !mac_ok {
        zeroize_bytes(&mut enc_key);
        return Err("wrong passphrase or corrupted wallet file (MAC mismatch)".to_string());
    }

    let mut ks_in = [0u8; 32 + 16];
    ks_in[0..32].copy_from_slice(&enc_key);
    ks_in[32..48].copy_from_slice(&salt);
    let mut keystream = shake256(&ks_in, ct.len());
    let mut pt = vec![0u8; ct.len()];
    for i in 0..ct.len() {
        pt[i] = ct[i] ^ keystream[i];
    }

    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut ks_in);
    zeroize_bytes(&mut keystream);

    if pt.len() < 34 {
        zeroize_bytes(&mut pt);
        return Err("corrupted wallet plaintext".to_string());
    }
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(&pt[0..32]);
    let addr_len = u16::from_be_bytes(pt[32..34].try_into().unwrap()) as usize;
    let pool_end = 34 + addr_len;
    if pool_end > pt.len() || (version == WALLET_FILE_VERSION_V1 && pool_end != pt.len()) {
        zeroize_bytes(&mut seed_arr);
        zeroize_bytes(&mut pt);
        return Err("corrupted wallet pool_addr length".to_string());
    }
    let pool_addr = match String::from_utf8(pt[34..pool_end].to_vec()) {
        Ok(s) => s,
        Err(_) => {
            zeroize_bytes(&mut seed_arr);
            zeroize_bytes(&mut pt);
            return Err("invalid utf8 pool_addr".to_string());
        }
    };
    // Version 2: strict exact-length subaddress-state trailer.
    let mut subaddress_state = WalletSubaddressState::default();
    if version == WALLET_FILE_VERSION {
        let parse_res = (|| -> Result<WalletSubaddressState, String> {
            let mut off = pool_end;
            let take = |pt: &[u8], off: &mut usize, n: usize| -> Result<Vec<u8>, String> {
                let end = off
                    .checked_add(n)
                    .ok_or_else(|| "corrupted wallet subaddress state".to_string())?;
                if end > pt.len() {
                    return Err("corrupted wallet subaddress state".to_string());
                }
                let out = pt[*off..end].to_vec();
                *off = end;
                Ok(out)
            };
            let read_u16 = |pt: &[u8], off: &mut usize| -> Result<u16, String> {
                let b = take(pt, off, 2)?;
                Ok(u16::from_be_bytes(b.try_into().unwrap()))
            };
            let read_u32 = |pt: &[u8], off: &mut usize| -> Result<u32, String> {
                let b = take(pt, off, 4)?;
                Ok(u32::from_be_bytes(b.try_into().unwrap()))
            };
            let next_count = read_u16(&pt, &mut off)? as usize;
            if next_count > MAX_PERSISTED_SUBADDRESS_ACCOUNTS {
                return Err("corrupted wallet subaddress state".to_string());
            }
            let mut next = Vec::with_capacity(next_count);
            for _ in 0..next_count {
                let major = read_u32(&pt, &mut off)?;
                let minor = read_u32(&pt, &mut off)?;
                if minor == 0 {
                    return Err("corrupted wallet subaddress state".to_string());
                }
                next.push((major, minor));
            }
            let issued_count = read_u16(&pt, &mut off)? as usize;
            if issued_count > MAX_PERSISTED_ISSUED_SUBADDRESSES {
                return Err("corrupted wallet subaddress state".to_string());
            }
            let mut issued = Vec::with_capacity(issued_count);
            for _ in 0..issued_count {
                let major = read_u32(&pt, &mut off)?;
                let minor = read_u32(&pt, &mut off)?;
                issued.push((major, minor));
            }
            if off != pt.len() {
                return Err("corrupted wallet subaddress state".to_string());
            }
            // Reject duplicate majors / duplicate issued indices outright.
            let mut sorted_next = next.clone();
            sorted_next.sort_unstable();
            if sorted_next.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err("corrupted wallet subaddress state".to_string());
            }
            let mut sorted_issued = issued.clone();
            sorted_issued.sort_unstable();
            if sorted_issued.windows(2).any(|w| w[0] == w[1]) {
                return Err("corrupted wallet subaddress state".to_string());
            }
            Ok(WalletSubaddressState {
                next_minor_by_account: next,
                issued,
            })
        })();
        match parse_res.and_then(|s| expand_legacy_sequential_state(&s)) {
            Ok(s) => subaddress_state = s,
            Err(e) => {
                zeroize_bytes(&mut seed_arr);
                zeroize_bytes(&mut pt);
                return Err(e);
            }
        }
    }
    // Version 3: strict exact-length trailer with canonical issued ranges.
    // Every bound is checked with overflow-safe arithmetic before any
    // minor is materialized, so malformed/overlapping/reversed ranges or
    // an out-of-range expanded total reject the whole file.
    if version == WALLET_FILE_VERSION_V3 {
        let parse_res = (|| -> Result<WalletSubaddressState, String> {
            let mut off = pool_end;
            let take = |pt: &[u8], off: &mut usize, n: usize| -> Result<Vec<u8>, String> {
                let end = off
                    .checked_add(n)
                    .ok_or_else(|| "corrupted wallet subaddress state".to_string())?;
                if end > pt.len() {
                    return Err("corrupted wallet subaddress state".to_string());
                }
                let out = pt[*off..end].to_vec();
                *off = end;
                Ok(out)
            };
            let read_u16 = |pt: &[u8], off: &mut usize| -> Result<u16, String> {
                let b = take(pt, off, 2)?;
                Ok(u16::from_be_bytes(b.try_into().unwrap()))
            };
            let read_u32 = |pt: &[u8], off: &mut usize| -> Result<u32, String> {
                let b = take(pt, off, 4)?;
                Ok(u32::from_be_bytes(b.try_into().unwrap()))
            };
            let next_count = read_u16(&pt, &mut off)? as usize;
            if next_count > MAX_PERSISTED_SUBADDRESS_ACCOUNTS {
                return Err("corrupted wallet subaddress state".to_string());
            }
            let mut next = Vec::with_capacity(next_count);
            for _ in 0..next_count {
                let major = read_u32(&pt, &mut off)?;
                let minor = read_u32(&pt, &mut off)?;
                if minor == 0 {
                    return Err("corrupted wallet subaddress state".to_string());
                }
                next.push((major, minor));
            }
            let range_count = read_u32(&pt, &mut off)? as usize;
            if range_count > MAX_PERSISTED_ISSUED_RANGES {
                return Err("corrupted wallet subaddress state".to_string());
            }
            let mut ranges: Vec<(u32, u32, u32)> = Vec::with_capacity(range_count);
            for _ in 0..range_count {
                let major = read_u32(&pt, &mut off)?;
                let start = read_u32(&pt, &mut off)?;
                let end = read_u32(&pt, &mut off)?;
                if start > end {
                    return Err("corrupted wallet subaddress state".to_string());
                }
                if let Some(&(prev_major, _, prev_end)) = ranges.last() {
                    // Canonical ascending order across accounts, and no
                    // overlap or duplicate minor within an account.
                    if major < prev_major || (major == prev_major && start <= prev_end) {
                        return Err("corrupted wallet subaddress state".to_string());
                    }
                }
                ranges.push((major, start, end));
            }
            if off != pt.len() {
                return Err("corrupted wallet subaddress state".to_string());
            }
            let mut sorted_next = next.clone();
            sorted_next.sort_unstable();
            if sorted_next.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err("corrupted wallet subaddress state".to_string());
            }
            let total = ranges_total_len(&ranges)
                .ok_or_else(|| "corrupted wallet subaddress state".to_string())?;
            if total > MAX_EXPANDED_ISSUED_SUBADDRESSES as u64 {
                return Err("corrupted wallet subaddress state".to_string());
            }
            let mut issued = Vec::with_capacity(total as usize);
            for (major, start, end) in ranges {
                for minor in start..=end {
                    issued.push((major, minor));
                }
            }
            Ok(WalletSubaddressState {
                next_minor_by_account: next,
                issued,
            })
        })();
        match parse_res {
            Ok(s) => subaddress_state = s,
            Err(e) => {
                zeroize_bytes(&mut seed_arr);
                zeroize_bytes(&mut pt);
                return Err(e);
            }
        }
    }
    zeroize_bytes(&mut pt);
    let secret_seed = SecretBytes::new(seed_arr);
    zeroize_bytes(&mut seed_arr);

    Ok(StoredWalletSeed {
        seed: secret_seed,
        pool_addr,
        subaddress_state,
    })
}

/// Flush the parent directory metadata after atomic file creation/rename on POSIX filesystems.
fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(dir_file) = fs::File::open(parent) {
            let _ = dir_file.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Encrypt `(seed, pool_addr)` with `passphrase` and write atomically to `path` (`0600` perms,
/// unique CSPRNG temp filename, file `sync_all`, atomic rename, and POSIX parent-dir `fsync`).
pub fn save_encrypted_wallet(
    path: &Path,
    seed: &[u8; 32],
    pool_addr: &str,
    passphrase: &str,
    kdf_rounds: u32,
) -> Result<(), String> {
    save_encrypted_wallet_with_state(
        path,
        seed,
        pool_addr,
        passphrase,
        kdf_rounds,
        &WalletSubaddressState::default(),
    )
}

/// Like [`save_encrypted_wallet_with_state`] but preserves the incumbent
/// passphrase of an already-existing wallet file (see
/// [`encrypt_wallet_bytes_with_state_incumbent`]). Crate-internal: used by
/// the daemon's auto-persist of newly issued subaddresses.
pub(crate) fn save_encrypted_wallet_with_state_incumbent(
    path: &Path,
    seed: &[u8; 32],
    pool_addr: &str,
    passphrase: &str,
    kdf_rounds: u32,
    subaddress_state: &WalletSubaddressState,
) -> Result<(), String> {
    let file_bytes = encrypt_wallet_bytes_with_state_incumbent(
        seed,
        pool_addr,
        passphrase,
        kdf_rounds,
        subaddress_state,
    )?;
    write_wallet_file_atomic(path, &file_bytes)
}

/// Like [`save_encrypted_wallet`] but persists issued-subaddress state.
pub fn save_encrypted_wallet_with_state(
    path: &Path,
    seed: &[u8; 32],
    pool_addr: &str,
    passphrase: &str,
    kdf_rounds: u32,
    subaddress_state: &WalletSubaddressState,
) -> Result<(), String> {
    let file_bytes =
        encrypt_wallet_bytes_with_state(seed, pool_addr, passphrase, kdf_rounds, subaddress_state)?;
    write_wallet_file_atomic(path, &file_bytes)
}

fn write_wallet_file_atomic(path: &Path, file_bytes: &[u8]) -> Result<(), String> {

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create wallet dir {}: {e}", parent.display()))?;
        }
    }

    let nonce = u64::from_le_bytes(read_os_random_16()[..8].try_into().unwrap());
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{:016x}", std::process::id(), nonce));
    let tmp_path = std::path::PathBuf::from(tmp_os);

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("open {}: {e}", tmp_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("chmod 0600 {}: {e}", tmp_path.display()));
        }
    }
    if let Err(e) = f.write_all(&file_bytes).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write {}: {e}", tmp_path.display()));
    }
    drop(f);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("rename wallet file: {e}"));
    }
    sync_parent_dir(path);
    Ok(())
}

/// Decrypt and load an encrypted wallet file (`MCW1`) using `passphrase`.
/// Uses a bounded `take()` read to avoid metadata-to-read TOCTOU OOM races.
pub fn load_encrypted_wallet(path: &Path, passphrase: &str) -> Result<StoredWalletSeed, String> {
    let file = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut data = Vec::new();
    file.take(MAX_WALLET_FILE_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if data.len() > MAX_WALLET_FILE_BYTES {
        return Err(format!(
            "wallet file exceeds maximum size ({MAX_WALLET_FILE_BYTES} bytes)"
        ));
    }
    decrypt_wallet_bytes(&data, passphrase)
}

/// Compute a non-secret 16-hex-char fingerprint for a 32-byte shielded root seed so users can
/// verify a backup matches their active wallet without exposing key material.
pub fn seed_fingerprint_hex(seed: &[u8; 32]) -> String {
    let mut pre = [0u8; 29 + 32];
    pre[..29].copy_from_slice(SEED_FP_DOMAIN);
    pre[29..].copy_from_slice(seed);
    let h = crate::sha256::sha256(&pre);
    zeroize_bytes(&mut pre);
    let mut out = String::with_capacity(16);
    for b in &h[..8] {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn recovery_code_checksum(payload: &[u8]) -> [u8; 4] {
    let mut pre = Vec::with_capacity(RECOVERY_CODE_DOMAIN.len() + payload.len());
    pre.extend_from_slice(RECOVERY_CODE_DOMAIN);
    pre.extend_from_slice(payload);
    let h1 = crate::sha256::sha256(&pre);
    let h2 = crate::sha256::sha256(&h1);
    zeroize_bytes(&mut pre);
    [h2[0], h2[1], h2[2], h2[3]]
}

/// Encode a 32-byte deterministic shielded wallet seed as a single typo-resistant checksummed
/// `mscseed1...` recovery code (Bech32 alphabet + 4-byte double-SHA-256 checksum).
pub fn encode_recovery_code(seed: &[u8; 32]) -> String {
    let mut wire = [0u8; 1 + 32 + 4];
    wire[0] = RECOVERY_CODE_VERSION;
    wire[1..33].copy_from_slice(seed);
    let cksum = recovery_code_checksum(&wire[..33]);
    wire[33..37].copy_from_slice(&cksum);

    let mut out = String::with_capacity(RECOVERY_CODE_HRP.len() + 1 + 60);
    out.push_str(RECOVERY_CODE_HRP);
    out.push('1');
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in &wire {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(SEED_BECH32_ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(SEED_BECH32_ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    zeroize_bytes(&mut wire);
    out
}

/// Decode and checksum-verify a `mscseed1...` shielded wallet recovery code.
pub fn decode_recovery_code(raw: &str) -> Result<SecretBytes<32>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("invalid recovery code length".to_string());
    }
    let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err("recovery code must not mix uppercase and lowercase".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    let Some(data) = lower.strip_prefix("mscseed1") else {
        return Err("recovery code must start with 'mscseed1'".to_string());
    };
    if data.is_empty() {
        return Err("recovery code payload is empty".to_string());
    }

    let mut rev = [-1i8; 128];
    for (i, &c) in SEED_BECH32_ALPHABET.iter().enumerate() {
        rev[c as usize] = i as i8;
    }
    let mut wire = Vec::with_capacity((data.len() * 5) / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in data.bytes() {
        if b >= 128 || rev[b as usize] < 0 {
            zeroize_bytes(&mut wire);
            return Err("invalid character in recovery code".to_string());
        }
        acc = (acc << 5) | (rev[b as usize] as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            wire.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || (acc & ((1u32 << bits) - 1)) != 0 {
        zeroize_bytes(&mut wire);
        return Err("non-canonical trailing padding in recovery code".to_string());
    }
    if wire.len() != 37 {
        zeroize_bytes(&mut wire);
        return Err("recovery code has invalid payload length".to_string());
    }
    if wire[0] != RECOVERY_CODE_VERSION {
        zeroize_bytes(&mut wire);
        return Err("unsupported recovery code version".to_string());
    }
    let expected = recovery_code_checksum(&wire[..33]);
    if !ct_eq_bytes(&wire[33..37], &expected) {
        zeroize_bytes(&mut wire);
        return Err("recovery code checksum mismatch (check for typos)".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&wire[1..33]);
    zeroize_bytes(&mut wire);
    let out = SecretBytes::new(seed);
    zeroize_bytes(&mut seed);
    Ok(out)
}

/// Standard RFC 4648 Base64 encoder (zero external deps).
pub fn encode_base64(raw: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((raw.len() + 2) / 3) * 4);
    let mut i = 0;
    while i < raw.len() {
        let b0 = raw[i] as u32;
        let b1 = if i + 1 < raw.len() { raw[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < raw.len() { raw[i + 2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if i + 1 < raw.len() {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < raw.len() {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Strict RFC 4648 Base64 decoder with upper bound (zero external deps).
pub fn decode_base64(input: &str, max_decoded_bytes: usize) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() || cleaned.len() % 4 != 0 {
        return Err("invalid base64 length".to_string());
    }
    let max_out = (cleaned.len() / 4) * 3;
    if max_out > max_decoded_bytes + 3 {
        return Err("base64 payload exceeds maximum allowed size".to_string());
    }
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(max_out);
    for (chunk_idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let is_last = (chunk_idx + 1) * 4 == cleaned.len();
        let c0 = val(chunk[0]).ok_or_else(|| "invalid base64 character".to_string())?;
        let c1 = val(chunk[1]).ok_or_else(|| "invalid base64 character".to_string())?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("invalid base64 padding".to_string());
            }
            if (c1 & 0x0f) != 0 {
                return Err("non-canonical base64 padding bits".to_string());
            }
            out.push(((c0 << 2) | (c1 >> 4)) as u8);
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err("invalid base64 padding".to_string());
            }
            let c2 = val(chunk[2]).ok_or_else(|| "invalid base64 character".to_string())?;
            if (c2 & 0x03) != 0 {
                return Err("non-canonical base64 padding bits".to_string());
            }
            out.push(((c0 << 2) | (c1 >> 4)) as u8);
            out.push((((c1 & 0x0f) << 4) | (c2 >> 2)) as u8);
        } else {
            let c2 = val(chunk[2]).ok_or_else(|| "invalid base64 character".to_string())?;
            let c3 = val(chunk[3]).ok_or_else(|| "invalid base64 character".to_string())?;
            out.push(((c0 << 2) | (c1 >> 4)) as u8);
            out.push((((c1 & 0x0f) << 4) | (c2 >> 2)) as u8);
            out.push((((c2 & 0x03) << 6) | c3) as u8);
        }
    }
    if out.len() > max_decoded_bytes {
        return Err("decoded base64 payload exceeds maximum allowed size".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incumbent_save_rejects_empty_passphrase_but_keeps_legacy_short() {
        let seed = [0x43u8; 32];
        let state = WalletSubaddressState::default();
        assert!(
            encrypt_wallet_bytes_with_state_incumbent(&seed, "127.0.0.1:18700", "", 100, &state)
                .is_err(),
            "incumbent path must reject empty passphrase"
        );
        assert!(
            encrypt_wallet_bytes_with_state_incumbent(&seed, "127.0.0.1:18700", "short", 100, &state)
                .is_ok(),
            "legacy short incumbent passphrase must keep re-saving"
        );
    }

    #[test]
    fn mcw1_bytes_roundtrip_and_rejects_wrong_passphrase_tamper_and_dos_rounds() {
        let seed = [0x42u8; 32];
        let raw = encrypt_wallet_bytes(&seed, "127.0.0.1:18700", "correct-horse-battery", 1_000)
            .unwrap();
        assert_eq!(&raw[0..4], b"MCW1");

        let loaded = decrypt_wallet_bytes(&raw, "correct-horse-battery").unwrap();
        assert_eq!(loaded.seed.as_bytes(), &seed);
        assert_eq!(loaded.pool_addr, "127.0.0.1:18700");

        assert!(decrypt_wallet_bytes(&raw, "wrong-passphrase").is_err());

        let mut tampered = raw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_wallet_bytes(&tampered, "correct-horse-battery").is_err());

        // Hostile kdf_rounds = u32::MAX must fail immediately without hanging
        let mut dos = raw.clone();
        dos[5..9].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decrypt_wallet_bytes(&dos, "correct-horse-battery").is_err());
    }

    #[test]
    fn recovery_code_roundtrip_checksum_and_fingerprint() {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let code = encode_recovery_code(&seed);
        assert!(code.starts_with("mscseed1"));
        assert_eq!(code.len(), 68);

        let dec = decode_recovery_code(&code).unwrap();
        assert_eq!(dec.as_bytes(), &seed);
        let dec_upper = decode_recovery_code(&code.to_ascii_uppercase()).unwrap();
        assert_eq!(dec_upper.as_bytes(), &seed);

        // Single-char typo rejected
        let mut typo = code.clone().into_bytes();
        let idx = typo.len() - 1;
        typo[idx] = if typo[idx] == b'q' { b'p' } else { b'q' };
        assert!(decode_recovery_code(&String::from_utf8(typo).unwrap()).is_err());

        // Mixed-case & wrong prefix rejected
        assert!(decode_recovery_code(&code.replacen("mscseed1", "Mscseed1", 1)).is_err());
        assert!(decode_recovery_code(&code.replacen("mscseed1", "msc1", 1)).is_err());

        let fp1 = seed_fingerprint_hex(&seed);
        let fp2 = seed_fingerprint_hex(&seed);
        assert_eq!(fp1.len(), 16);
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, seed_fingerprint_hex(&[0x99u8; 32]));
    }

    #[test]
    fn base64_roundtrip_and_rejects_malformed() {
        for payload in [
            b"M".as_slice(),
            b"MC".as_slice(),
            b"MCW".as_slice(),
            b"MCW1-test-payload-0123456789".as_slice(),
        ] {
            let enc = encode_base64(payload);
            let dec = decode_base64(&enc, 1024).unwrap();
            assert_eq!(dec, payload);
        }
        assert!(decode_base64("", 1024).is_err());
        assert!(decode_base64("abc", 1024).is_err());
        assert!(decode_base64("!!!!", 1024).is_err());
        assert!(decode_base64("QUFB", 2).is_err());
    }

    #[test]
    fn mcw_v2_roundtrips_subaddress_state_and_rejects_short_passphrase() {
        let seed = [0x42u8; 32];
        assert!(encrypt_wallet_bytes(&seed, "127.0.0.1:18700", "short", 100).is_err());
        assert!(encrypt_wallet_bytes(&seed, "127.0.0.1:18700", "", 100).is_err());
        let state = WalletSubaddressState {
            next_minor_by_account: vec![(0, 61), (2, 3)],
            issued: vec![(0, 60), (0, 1), (2, 2), (0, 60)],
        };
        let raw = encrypt_wallet_bytes_with_state(
            &seed,
            "127.0.0.1:18700",
            "correct-horse-battery",
            100,
            &state,
        )
        .unwrap();
        assert_eq!(raw[4], WALLET_FILE_VERSION);
        let loaded = decrypt_wallet_bytes(&raw, "correct-horse-battery").unwrap();
        assert_eq!(loaded.subaddress_state.next_minor_by_account, vec![(0, 61), (2, 3)]);
        assert_eq!(loaded.subaddress_state.issued, vec![(0, 1), (0, 60), (2, 2)]);
    }

    fn hand_build_v3(seed: &[u8; 32], pool: &str, pass: &[u8], trailer: &[u8]) -> Vec<u8> {
        let salt = [7u8; 16];
        let (mut enc_key, mut mac_key) = derive_keys(pass, &salt, 100);
        let mut pt = Vec::new();
        pt.extend_from_slice(seed);
        pt.extend_from_slice(&(pool.len() as u16).to_be_bytes());
        pt.extend_from_slice(pool.as_bytes());
        pt.extend_from_slice(trailer);
        let mut ks_in = [0u8; 48];
        ks_in[0..32].copy_from_slice(&enc_key);
        ks_in[32..48].copy_from_slice(&salt);
        let ks = shake256(&ks_in, pt.len());
        let ct: Vec<u8> = pt.iter().zip(&ks).map(|(a, b)| a ^ b).collect();
        let mac = compute_wallet_mac(&mac_key, WALLET_FILE_VERSION_V3, 100, &salt, &ct);
        zeroize_bytes(&mut enc_key);
        zeroize_bytes(&mut mac_key);
        let mut raw = Vec::new();
        raw.extend_from_slice(&WALLET_FILE_MAGIC);
        raw.push(WALLET_FILE_VERSION_V3);
        raw.extend_from_slice(&100u32.to_be_bytes());
        raw.extend_from_slice(&salt);
        raw.extend_from_slice(&mac);
        raw.extend_from_slice(&ct);
        raw
    }

    fn v3_trailer(next: &[(u32, u32)], ranges: &[(u32, u32, u32)], extra: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&(next.len() as u16).to_be_bytes());
        for (a, b) in next {
            t.extend_from_slice(&a.to_be_bytes());
            t.extend_from_slice(&b.to_be_bytes());
        }
        t.extend_from_slice(&(ranges.len() as u32).to_be_bytes());
        for (a, b, c) in ranges {
            t.extend_from_slice(&a.to_be_bytes());
            t.extend_from_slice(&b.to_be_bytes());
            t.extend_from_slice(&c.to_be_bytes());
        }
        t.extend_from_slice(extra);
        t
    }

    #[test]
    fn mcw_v3_rejects_malformed_ranges_and_accepts_canonical() {
        let seed = [0x42u8; 32];
        let pool = "127.0.0.1:18700";
        let pass = "correct-horse-1";
        let good = hand_build_v3(
            &seed,
            pool,
            pass.as_bytes(),
            &v3_trailer(&[(0, 13001), (3, 13)], &[(0, 1, 13000), (0, 500_000, 500_000), (3, 7, 12)], &[]),
        );
        let loaded = decrypt_wallet_bytes(&good, pass).unwrap();
        assert_eq!(loaded.subaddress_state.issued.len(), 13000 + 1 + 6);
        assert!(loaded.subaddress_state.issued.contains(&(0, 500_000)));
        assert!(loaded.subaddress_state.issued.contains(&(3, 12)));
        for (name, trailer) in [
            ("reversed", v3_trailer(&[], &[(0, 10, 5)], &[])),
            ("overlapping", v3_trailer(&[], &[(0, 1, 10), (0, 10, 20)], &[])),
            ("duplicate minor", v3_trailer(&[], &[(0, 1, 1), (0, 1, 1)], &[])),
            ("unsorted majors", v3_trailer(&[], &[(1, 1, 2), (0, 1, 2)], &[])),
            ("expanded over cap", v3_trailer(&[], &[(0, 0, 200_000)], &[])),
            ("trailing bytes", v3_trailer(&[], &[(0, 1, 2)], &[9])),
            ("next minor zero", v3_trailer(&[(0, 0)], &[(0, 1, 2)], &[])),
            ("duplicate next major", v3_trailer(&[(0, 5), (0, 9)], &[(0, 1, 2)], &[])),
        ] {
            let raw = hand_build_v3(&seed, pool, pass.as_bytes(), &trailer);
            assert!(
                decrypt_wallet_bytes(&raw, pass).is_err(),
                "malformed v3 trailer '{name}' must fail closed"
            );
        }
    }

    #[test]
    fn two_sparse_suffix_does_not_fabricate_prefix_or_brick_decrypt() {
        // DeepSeek regression: next=200001, issued={(0,200000),(0,199999)}.
        let seed = [0x91u8; 32];
        let state = WalletSubaddressState {
            next_minor_by_account: vec![(0, 200_001)],
            issued: vec![(0, 200_000), (0, 199_999)],
        };
        let raw = encrypt_wallet_bytes_with_state(&seed, "127.0.0.1:18700", "correct-horse-1", 100, &state).unwrap();
        let loaded = decrypt_wallet_bytes(&raw, "correct-horse-1")
            .expect("two-element sparse suffix must not brick decryption");
        assert_eq!(loaded.subaddress_state.issued, vec![(0, 199_999), (0, 200_000)]);
        assert_eq!(loaded.subaddress_state.next_minor_by_account, vec![(0, 200_001)]);
        assert_eq!(MAX_EXPANDED_ISSUED_SUBADDRESSES + 200, 100_000);
    }

    #[test]
    fn mcw_v1_files_still_decrypt_with_empty_subaddress_state() {
        // Hand-build a legacy v1 file exactly as the pre-v2 encoder did.
        let seed = [0x7u8; 32];
        let pool = "127.0.0.1:18700";
        let salt = [3u8; 16];
        let (mut enc_key, mut mac_key) = derive_keys(b"legacy-v1-pass", &salt, 100);
        let mut pt = Vec::new();
        pt.extend_from_slice(&seed);
        pt.extend_from_slice(&(pool.len() as u16).to_be_bytes());
        pt.extend_from_slice(pool.as_bytes());
        let mut ks_in = [0u8; 48];
        ks_in[0..32].copy_from_slice(&enc_key);
        ks_in[32..48].copy_from_slice(&salt);
        let ks = shake256(&ks_in, pt.len());
        let ct: Vec<u8> = pt.iter().zip(&ks).map(|(a, b)| a ^ b).collect();
        let mac = compute_wallet_mac(&mac_key, WALLET_FILE_VERSION_V1, 100, &salt, &ct);
        zeroize_bytes(&mut enc_key);
        zeroize_bytes(&mut mac_key);
        let mut raw = Vec::new();
        raw.extend_from_slice(&WALLET_FILE_MAGIC);
        raw.push(WALLET_FILE_VERSION_V1);
        raw.extend_from_slice(&100u32.to_be_bytes());
        raw.extend_from_slice(&salt);
        raw.extend_from_slice(&mac);
        raw.extend_from_slice(&ct);
        let loaded = decrypt_wallet_bytes(&raw, "legacy-v1-pass").unwrap();
        assert_eq!(loaded.seed.as_bytes(), &seed);
        assert_eq!(loaded.pool_addr, pool);
        assert_eq!(loaded.subaddress_state, WalletSubaddressState::default());
    }

    #[test]
    fn save_encrypted_wallet_atomic_overwrite_leaves_no_temp_files_and_sets_0600() {
        let dir = std::env::temp_dir().join(format!(
            "mcw_atomic_test_{}_{}",
            std::process::id(),
            u64::from_le_bytes(read_os_random_16()[..8].try_into().unwrap())
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wpath = dir.join("wallet.mcw");

        let seed1 = [0x11u8; 32];
        let seed2 = [0x22u8; 32];
        save_encrypted_wallet(&wpath, &seed1, "127.0.0.1:18700", "correct-horse-1", 1_000).unwrap();
        save_encrypted_wallet(&wpath, &seed2, "127.0.0.1:18701", "correct-horse-2", 1_000).unwrap();

        let loaded = load_encrypted_wallet(&wpath, "correct-horse-2").unwrap();
        assert_eq!(loaded.seed.as_bytes(), &seed2);
        assert_eq!(loaded.pool_addr, "127.0.0.1:18701");

        // Zero leftover .tmp.* files in directory
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec!["wallet.mcw".to_string()]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&wpath).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "wallet file must have strict 0600 permissions");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
