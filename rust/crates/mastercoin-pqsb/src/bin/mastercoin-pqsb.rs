//! `mastercoin-pqsb` — clean-room `PQSB-SegWit` (`P2SH-P2WSH`) CLI for
//! Gate 1 regtest verification and Signet rehearsal (issue #65).
//!
//! SECURITY NOTICE (`doc/mastercoin/PQSB-SEGWIT-DESIGN.md` §0):
//! PQSB-SegWit provides **80-96 bits of classical forgery resistance while a
//! spend is unconfirmed in the mempool** (~150-bit classical security at rest).
//! Config A QSB remains Mastercoin's high-assurance treasury line.
//! Mainnet spending is refused by default: it may proceed only through the
//! guarded opt-in in `mastercoin_pqsb::mainnet_guard` (explicit
//! `--enable-mainnet` flag plus typed `--mainnet-confirmation`, `bits80`+
//! profile, existing lock registry, classical P2PKH/P2SH outputs for
//! `spend-class-c` or standard P2PKH/P2SH/P2WPKH/P2WSH/P2TR non-Exodus outputs
//! for `spend-btc`, bounded fee) — see
//! `doc/mastercoin/PQSB-SIGNET-REHEARSAL-65.md` section 4. This CLI never
//! broadcasts; it only builds transaction hex.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process;

use mastercoin_pqsb::params::POSITIONS_H;
use mastercoin_pqsb::script::count_ops;
use mastercoin_pqsb::template::{
    validate_btc_recipient_address, validate_prevout_against_raw_tx, validate_recipient_address,
};
use mastercoin_pqsb::{
    build_btc_template, build_class_c_template, burn_lock_once, create_lock_registry,
    default_grind_threads, finalize_segwit_btc_spend, finalize_segwit_spend,
    grind_segwit_transaction_with_options, lock_registry_path, nonce_at, open_lock_registry,
    persist_hit_record, validate_existing_lock_registry, validate_mainnet_btc_spend,
    validate_mainnet_grind_nonce_space, validate_mainnet_omni_payload, validate_mainnet_spend,
    verify_segwit_spend, BtcTemplateArgs, ClassCTemplateArgs, MainnetSpendRequest, OneTimeLock,
    PqsbParams, PreparedBip143Chain, SecurityProfile, SegwitGrindOptions, SegwitKeyMaterial,
    SegwitProver, ThresholdSchedule, MAINNET_CONFIRMATION_PHRASE,
};
use mastercoin_wire::dust::{get_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::hex;
use mastercoin_wire::script::{omni_class_c_script, p2pkh_script_pubkey};
use mastercoin_wire::tx::{OutPoint, MAX_MONEY_SATS};
use mastercoin_wire::Network;

const SECURITY_BANNER: &str =
    "[PQSB-SegWit NOTICE] 80-96-bit classical in-flight mempool window (~150-bit at rest); Config A QSB remains Mastercoin's high-assurance treasury line.";

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    process::exit(1);
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn zeroize_seed(seed: &mut [u8; 32]) {
    zeroize_bytes(seed);
}

/// Volatile-scrub a heap string that held secret text, then drop its
/// length. Scrubbing cannot undo OS-level `argv` or shell-history
/// exposure — that is why `--seed-hex` is refused on mainnet — but it
/// stops the `Vec<String>` copy in `main` from holding the seed for
/// the whole multi-hour grind.
fn scrub_secret_string(s: &mut String) {
    // SAFETY: writing zero bytes keeps the buffer valid UTF-8.
    unsafe { zeroize_bytes(s.as_bytes_mut()) };
    s.clear();
}

fn parse_seed32(hex_str: &str) -> [u8; 32] {
    let mut bytes =
        hex::decode(hex_str).unwrap_or_else(|e| die(&format!("invalid seed hex: {e}")));
    if bytes.len() != 32 {
        let got = bytes.len();
        zeroize_bytes(&mut bytes);
        die(&format!("seed must decode to 32 bytes, got {got}"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    zeroize_bytes(&mut bytes);
    out
}

/// Read a 32-byte seed from a file: either exactly 32 raw bytes or
/// 64 hex characters (surrounding ASCII whitespace allowed). The
/// read is bounded and the heap buffer is volatile-zeroized on
/// every path, including errors.
fn read_seed_file(path: &str) -> [u8; 32] {
    let file = std::fs::File::open(path)
        .unwrap_or_else(|e| die(&format!("cannot open --seed-file '{path}': {e}")));
    let mut buf: Vec<u8> = Vec::new();
    // One byte past the cap so an oversized file is detected, not
    // silently truncated into a valid-looking seed.
    file.take(4097)
        .read_to_end(&mut buf)
        .unwrap_or_else(|e| die(&format!("cannot read --seed-file '{path}': {e}")));
    if buf.len() > 4096 {
        zeroize_bytes(&mut buf);
        die("--seed-file is too large (expected 32 raw bytes or 64 hex characters)");
    }
    if buf.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&buf);
        zeroize_bytes(&mut buf);
        return out;
    }
    let start = buf.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(buf.len());
    let end = buf
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map(|i| i + 1)
        .unwrap_or(start);
    let trimmed_len = end.saturating_sub(start);
    let out = if trimmed_len == 64 {
        let decoded = match std::str::from_utf8(&buf[start..end]) {
            Ok(text) => hex::decode(text),
            Err(_) => {
                zeroize_bytes(&mut buf);
                die("--seed-file hex content is not valid UTF-8")
            }
        };
        match decoded {
            Ok(mut bytes) if bytes.len() == 32 => {
                let mut out = [0u8; 32];
                out.copy_from_slice(&bytes);
                zeroize_bytes(&mut bytes);
                out
            }
            Ok(mut bytes) => {
                let got = bytes.len();
                zeroize_bytes(&mut bytes);
                zeroize_bytes(&mut buf);
                die(&format!("seed must decode to 32 bytes, got {got}"))
            }
            Err(e) => {
                zeroize_bytes(&mut buf);
                die(&format!("invalid seed hex in --seed-file: {e}"))
            }
        }
    } else {
        zeroize_bytes(&mut buf);
        die(&format!(
            "--seed-file must contain 32 raw bytes or 64 hex characters, got {trimmed_len} bytes"
        ))
    };
    zeroize_bytes(&mut buf);
    out
}

/// The single, canonical parse of one subcommand's arguments.
///
/// There is exactly one token grammar for the whole CLI: valueless
/// switches and `--key <value>` pairs are recognized only at flag
/// positions in one left-to-right pass, and a flag-like token in a
/// value position is refused. Every later decision (network, seed
/// source, mainnet opt-in) reads this parse and nothing re-scans
/// `args` with a second grammar, so no interleaving of switches or
/// flag-shaped values can desync a guard from the values it guards.
struct ParsedCli {
    /// Owned `--key -> value` map. The `--seed-hex` value is never
    /// cloned into it; its entry is an empty presence marker and the
    /// secret stays only at `seed_hex_value_index` in `args`, where
    /// `extract_seed` scrubs it in place.
    flags: BTreeMap<String, String>,
    switches: BTreeSet<String>,
    seed_hex_value_index: Option<usize>,
}

fn die_scrubbing_seed(args: &mut [String], seed_hex_value_index: Option<usize>, msg: &str) -> ! {
    if let Some(i) = seed_hex_value_index {
        if let Some(arg) = args.get_mut(i) {
            scrub_secret_string(arg);
        }
    }
    die(msg)
}

fn parse_cli_args(args: &mut [String], allowed: &[&str], switches: &[&str]) -> ParsedCli {
    let mut flags: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_switches: BTreeSet<String> = BTreeSet::new();
    let mut seed_hex_value_index: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        let key = args[i].clone();
        if switches.contains(&key.as_str()) {
            if !seen_switches.insert(key.clone()) {
                die_scrubbing_seed(
                    args,
                    seed_hex_value_index,
                    &format!("duplicate flag '{key}'"),
                );
            }
            i += 1;
            continue;
        }
        if !allowed.contains(&key.as_str()) {
            let mut all: Vec<&str> = allowed.to_vec();
            all.extend_from_slice(switches);
            die_scrubbing_seed(
                args,
                seed_hex_value_index,
                &format!(
                    "unknown or unsupported flag '{key}' (allowed: {})",
                    all.join(", ")
                ),
            );
        }
        if flags.contains_key(&key) {
            if key == "--seed-hex" {
                if let Some(dup) = args.get_mut(i + 1) {
                    scrub_secret_string(dup);
                }
            }
            die_scrubbing_seed(
                args,
                seed_hex_value_index,
                &format!("duplicate flag '{key}'"),
            );
        }
        let Some(val_ref) = args.get(i + 1) else {
            die_scrubbing_seed(
                args,
                seed_hex_value_index,
                &format!("dangling CLI argument '{key}' (expected --flag <value> pairs)"),
            );
        };
        if val_ref.starts_with("--") {
            let bad = val_ref.clone();
            die_scrubbing_seed(
                args,
                seed_hex_value_index,
                &format!(
                    "flag '{key}' must be followed by a value, not flag/switch '{bad}'"
                ),
            );
        }
        if key == "--seed-hex" {
            seed_hex_value_index = Some(i + 1);
            flags.insert(key, String::new());
        } else {
            flags.insert(key, val_ref.clone());
        }
        i += 2;
    }
    ParsedCli {
        flags,
        switches: seen_switches,
        seed_hex_value_index,
    }
}

/// Resolve the seed from the canonical parse, scrubbing any
/// `--seed-hex` value from the caller's `args` in place. On mainnet
/// `--seed-hex` is refused outright: a plaintext seed on `argv` is
/// visible in process listings and shell history for the whole
/// grind, so a real mainnet seed may only arrive via `--seed-file`.
/// The mainnet determination reads `--network` from the same parse
/// every other decision uses. `--seed-hex` remains available for
/// regtest/testnet/signet and bench fixtures only (grind-bench has
/// no `--network` flag and always runs regtest-shaped fixtures).
/// Returns `None` when neither seed flag is present.
fn extract_seed(args: &mut [String], parsed: &ParsedCli) -> Option<[u8; 32]> {
    let file_path = parsed.flags.get("--seed-file").cloned();
    if parsed.seed_hex_value_index.is_some() && file_path.is_some() {
        die_scrubbing_seed(
            args,
            parsed.seed_hex_value_index,
            "pass only one of --seed-file or --seed-hex",
        );
    }
    if let Some(path) = file_path {
        return Some(read_seed_file(&path));
    }
    if let Some(i) = parsed.seed_hex_value_index {
        let mainnet = parsed
            .flags
            .get("--network")
            .map(|n| n == "mainnet")
            .unwrap_or(false);
        if mainnet {
            die_scrubbing_seed(
                args,
                parsed.seed_hex_value_index,
                "--seed-hex is refused on mainnet (the seed would be exposed in process \
                 listings and shell history); store it in a file and pass --seed-file <path> instead",
            );
        }
        let seed = parse_seed32(&args[i]);
        scrub_secret_string(&mut args[i]);
        return Some(seed);
    }
    None
}

fn opt_flag<'a>(flags: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    flags.get(key).map(String::as_str)
}

/// True when two paths name the same filesystem object: canonical
/// path equality when both resolve (covers symlinks and `.`/`..`
/// spellings), plus same device+inode on Unix (covers hardlinks,
/// whose canonical paths differ).
fn paths_alias(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        if ca == cb {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                return true;
            }
        }
    }
    false
}

fn is_windows_device_path(path: &Path) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let stem = name.trim_end_matches(['.', ' ']);
    let stem = stem.split('.').next().unwrap_or(stem);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "NUL" | "CON" | "PRN" | "AUX" | "CONIN$" | "CONOUT$"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    )
}

/// Open and fully validate `--hit-out` *before* the one-time lock is
/// burned. The file must be (or become) a regular, seekable file —
/// a bare `open()` also succeeds on character devices such as `NUL`
/// or `/dev/null`, which then fail to rewind/truncate/fsync after a
/// multi-hour grind, after the burn. It must also not alias the
/// lock's WAL registry or the seed file, either of which the
/// post-grind truncate+write would destroy. Opening with
/// create+write but *without* truncate keeps an earlier saved hit
/// record intact if a later pre-burn check refuses the spend.
const MAX_PREV_TX_FILE_BYTES: u64 = 4 * 1024 * 1024;

fn try_extract_prev_tx_raw(
    flags: &BTreeMap<String, String>,
) -> Result<(Vec<u8>, Option<PathBuf>), String> {
    let hex_opt = opt_flag(flags, "--prev-tx-hex");
    let file_opt = opt_flag(flags, "--prev-tx-file");
    match (hex_opt, file_opt) {
        (Some(_), Some(_)) => Err("pass only one of --prev-tx-hex or --prev-tx-file".into()),
        (None, None) => Err(
            "missing required --prev-tx-hex or --prev-tx-file: pass exactly one of \
             --prev-tx-hex or --prev-tx-file (the raw funding transaction must be verified \
             against --prev-txid/--prev-vout/--prev-sats and the derived lock scriptPubKey \
             before the one-time lock is burned)"
                .into(),
        ),
        (Some(h), None) => {
            let trimmed = h.trim();
            if trimmed.is_empty() {
                return Err("--prev-tx-hex must not be empty".into());
            }
            let raw = hex::decode(trimmed)
                .map_err(|e| format!("invalid --prev-tx-hex: {e}"))?;
            Ok((raw, None))
        }
        (None, Some(path)) => {
            let file = File::open(path)
                .map_err(|e| format!("cannot open --prev-tx-file '{path}': {e}"))?;
            let mut buf = Vec::new();
            file.take(MAX_PREV_TX_FILE_BYTES + 1)
                .read_to_end(&mut buf)
                .map_err(|e| format!("cannot read --prev-tx-file '{path}': {e}"))?;
            if (buf.len() as u64) > MAX_PREV_TX_FILE_BYTES {
                return Err(format!(
                    "--prev-tx-file '{path}' exceeds {MAX_PREV_TX_FILE_BYTES} bytes cap"
                ));
            }
            let text = std::str::from_utf8(&buf)
                .map_err(|_| format!("--prev-tx-file '{path}' is not valid UTF-8 hex"))?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Err(format!("--prev-tx-file '{path}' is empty"));
            }
            let raw = hex::decode(trimmed)
                .map_err(|e| format!("invalid hex in --prev-tx-file '{path}': {e}"))?;
            Ok((raw, Some(PathBuf::from(path))))
        }
    }
}

fn try_parse_threads(flags: &BTreeMap<String, String>) -> Result<usize, String> {
    match opt_flag(flags, "--threads") {
        None => Ok(default_grind_threads()),
        Some(raw) => {
            let n: usize = raw
                .parse()
                .map_err(|e| format!("invalid --threads '{raw}': {e}"))?;
            if n > 256 {
                return Err("--threads must be in 0..=256 (0 = auto-detect CPU cores)".into());
            }
            Ok(if n == 0 { default_grind_threads() } else { n })
        }
    }
}

fn try_open_hit_out_pre_burn(
    hit_out_path: &Path,
    registry_path: &Path,
    seed_file_path: Option<&Path>,
    prev_tx_file_path: Option<&Path>,
) -> Result<File, String> {
    let shown = hit_out_path.display();
    if is_windows_device_path(hit_out_path) {
        return Err(format!(
            "--hit-out path '{shown}' is not a regular file (devices, pipes and directories are refused before the lock is burned)"
        ));
    }
    if let Ok(md) = std::fs::metadata(hit_out_path) {
        if !md.is_file() {
            return Err(format!(
                "--hit-out path '{shown}' is not a regular file (devices, pipes and directories are refused before the lock is burned)"
            ));
        }
    }
    if paths_alias(hit_out_path, registry_path) {
        return Err(format!(
            "--hit-out must not be the one-time lock registry file '{}' (the post-grind hit record would overwrite the single-use state)",
            registry_path.display()
        ));
    }
    if let Some(seed_path) = seed_file_path {
        if paths_alias(hit_out_path, seed_path) {
            return Err(format!(
                "--hit-out must not overwrite the --seed-file '{}' (the post-grind hit record would destroy the seed)",
                seed_path.display()
            ));
        }
    }
    if let Some(prev_path) = prev_tx_file_path {
        if paths_alias(hit_out_path, prev_path) {
            return Err(format!(
                "--hit-out must not overwrite --prev-tx-file '{}'",
                prev_path.display()
            ));
        }
    }
    let mut hit_file = OpenOptions::new()
        .create(true)
        .write(true)
        .open(hit_out_path)
        .map_err(|e| format!("--hit-out path '{shown}' is not writable: {e}"))?;
    match hit_file.metadata() {
        Ok(md) if md.is_file() => {}
        Ok(_) => return Err(format!(
            "--hit-out path '{shown}' is not a regular file (devices, pipes and directories are refused before the lock is burned)"
        )),
        Err(e) => return Err(format!(
            "--hit-out path '{shown}' is not a regular file (cannot stat the opened file: {e})"
        )),
    }
    // Probe seekability without modifying any existing content: the
    // post-grind persist rewinds before it writes, so a target that
    // cannot seek must be refused now, while the lock is unburned.
    hit_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("--hit-out path '{shown}' is not a regular file (not seekable: {e})"))?;
    // The create above may have materialized the file (or followed a
    // symlink); re-check collisions now that it certainly exists.
    if paths_alias(hit_out_path, registry_path) {
        return Err(format!(
            "--hit-out must not be the one-time lock registry file '{}' (the post-grind hit record would overwrite the single-use state)",
            registry_path.display()
        ));
    }
    if let Some(seed_path) = seed_file_path {
        if paths_alias(hit_out_path, seed_path) {
            return Err(format!(
                "--hit-out must not overwrite the --seed-file '{}' (the post-grind hit record would destroy the seed)",
                seed_path.display()
            ));
        }
    }
    if let Some(prev_path) = prev_tx_file_path {
        if paths_alias(hit_out_path, prev_path) {
            return Err(format!(
                "--hit-out must not overwrite --prev-tx-file '{}'",
                prev_path.display()
            ));
        }
    }
    Ok(hit_file)
}

/// Truncate, rewind, write and fsync the hit record, returning any
/// failure to the caller. This runs *after* the burn and the grind,
/// so its failures must be reported, never fatal: the caller warns
/// loudly and still emits the finalized `tx_hex`, the only spend
/// the burned lock will ever authorize.
fn try_persist_hit_record(hit_file: &mut File, record: &[u8]) -> std::io::Result<()> {
    hit_file.set_len(0)?;
    hit_file.seek(SeekFrom::Start(0))?;
    persist_hit_record(hit_file, record)?;
    hit_file.sync_all()
}

/// Crash-atomic hit-record persistence: stages `record` into a sibling
/// `.tmp.<pid>.<nanos>` file created with `create_new(true)`, calls
/// `sync_all()` (`fsync`), drops the pre-opened `hit_file` handle (so
/// Windows holds no sharing lock on `target_path`), and atomically
/// renames over `target_path`. Falls back to in-place `try_persist_hit_record`
/// if sibling staging/rename is unavailable (e.g. read-only parent directory
/// with writable pre-existing target file).
fn try_persist_hit_record_atomic(
    mut hit_file: File,
    hit_out_path: &Path,
    record: &[u8],
) -> std::io::Result<()> {
    let target_path = std::fs::canonicalize(hit_out_path).unwrap_or_else(|_| hit_out_path.to_path_buf());
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pqsb-hit.json");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(".{file_name}.tmp.{}.{nanos}", process::id());
    let tmp_path = match target_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(&tmp_name),
        _ => PathBuf::from(&tmp_name),
    };

    let staged = (|| -> std::io::Result<()> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let res = (|| {
            persist_hit_record(&mut tmp_file, record)?;
            tmp_file.sync_all()
        })();
        drop(tmp_file);
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        res
    })();

    if staged.is_ok() {
        // Release the Windows handle on `target_path` before atomic rename.
        drop(hit_file);
        match std::fs::rename(&tmp_path, &target_path) {
            Ok(()) => {
                #[cfg(unix)]
                if let Some(parent) = target_path.parent() {
                    if let Ok(dir) = File::open(parent) {
                        let _ = dir.sync_all();
                    }
                }
                return Ok(());
            }
            Err(_) => {
                let _ = std::fs::remove_file(&tmp_path);
                let mut reopened = OpenOptions::new().write(true).open(&target_path)?;
                return try_persist_hit_record(&mut reopened, record);
            }
        }
    }

    try_persist_hit_record(&mut hit_file, record)
}

fn try_parse_network(s: &str) -> Result<Network, String> {
    match s {
        "regtest" => Ok(Network::Regtest),
        "testnet" | "signet" => Ok(Network::Testnet),
        "mainnet" => Ok(Network::Mainnet),
        other => Err(format!(
            "unsupported --network '{other}' (expected regtest|testnet|signet|mainnet)"
        )),
    }
}

fn try_parse_schedule(
    s: &str,
) -> Result<(&'static str, ThresholdSchedule, SecurityProfile), String> {
    match s {
        "rehearsal56" => Ok((
            "rehearsal56",
            ThresholdSchedule::rehearsal_56(),
            SecurityProfile::Bits80,
        )),
        "bits80" => Ok((
            "bits80",
            ThresholdSchedule::from_profile(SecurityProfile::Bits80),
            SecurityProfile::Bits80,
        )),
        "bits88" => Ok((
            "bits88",
            ThresholdSchedule::from_profile(SecurityProfile::Bits88),
            SecurityProfile::Bits88,
        )),
        "bits95" => Ok((
            "bits95",
            ThresholdSchedule::from_profile(SecurityProfile::Bits95),
            SecurityProfile::Bits95,
        )),
        "bits96" => Ok((
            "bits96",
            ThresholdSchedule::from_profile(SecurityProfile::Bits96),
            SecurityProfile::Bits96,
        )),
        other => Err(format!(
            "unsupported --profile '{other}' (expected rehearsal56|bits80|bits88|bits95|bits96)"
        )),
    }
}

fn cmd_lock_info(args: &mut [String]) {
    // `--create-lock-registry` is a valueless explicit-create switch (the only
    // path that creates a lock's SingleUseStore registry), recognized only at
    // a flag position by the single-pass parser. Without it, lock-info opens
    // the existing registry and refuses a missing one, so lock-info can never
    // silently resurrect a deleted (possibly burned) registry.
    let parsed = parse_cli_args(
        args,
        &["--seed-hex", "--seed-file", "--network", "--profile"],
        &["--create-lock-registry"],
    );
    let create_registry = parsed.switches.contains("--create-lock-registry");
    // Resolve (and, for --seed-hex, scrub) the seed from that same
    // parse: on mainnet --seed-hex is refused here, before any
    // registry is touched.
    let mut seed = extract_seed(args, &parsed)
        .unwrap_or_else(|| die("missing required flag --seed-file (or --seed-hex off mainnet)"));
    let flags = &parsed.flags;
    let Some(net_str) = opt_flag(flags, "--network") else {
        zeroize_seed(&mut seed);
        die("missing required flag --network");
    };
    let net = try_parse_network(net_str).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&e)
    });
    let Some(prof_raw) = opt_flag(flags, "--profile") else {
        zeroize_seed(&mut seed);
        die("missing required flag --profile");
    };
    let (prof_name, schedule, _) = try_parse_schedule(prof_raw).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&e)
    });
    if net == Network::Mainnet && schedule.is_rehearsal() {
        // Refuse before touching any registry state: a rehearsal lock
        // can never exist on mainnet (library enforces the same rule).
        zeroize_seed(&mut seed);
        die("rehearsal profile (rehearsal56) is always refused on mainnet; use bits80 or stronger");
    }

    let keys_res = SegwitKeyMaterial::from_seed_105(&seed, net);
    zeroize_seed(&mut seed);
    let keys = keys_res.unwrap_or_else(|e| die(&format!("keygen failed: {e}")));
    let cosigner_pubkey = *keys.cosigner_pubkey();
    let registry_path = lock_registry_path(&cosigner_pubkey)
        .unwrap_or_else(|e| die(&format!("lock registry path failed: {e}")));
    let _registry = if create_registry {
        create_lock_registry(cosigner_pubkey)
    } else {
        open_lock_registry(cosigner_pubkey)
    }
    .unwrap_or_else(|e| {
        die(&format!(
            "one-time lock registry refused: {e} (a new lock needs lock-info --create-lock-registry)"
        ))
    });
    let lock = keys
        .public_lock(schedule)
        .unwrap_or_else(|e| die(&format!("lock build failed: {e}")));
    let ops = count_ops(&lock.witness_script).unwrap_or(0);

    println!("{{");
    println!("  \"security_notice\": \"{SECURITY_BANNER}\",");
    println!("  \"network\": \"{net_str}\",");
    println!("  \"profile\": \"{prof_name}\",");
    println!("  \"is_rehearsal\": {},", schedule.is_rehearsal());
    println!(
        "  \"nominal_in_flight_bits\": {},",
        schedule.nominal_in_flight_bits()
    );
    println!("  \"at_rest_bits_approx\": 150,");
    println!("  \"p2sh_address\": \"{}\",", lock.p2sh_address);
    println!(
        "  \"script_pubkey_hex\": \"{}\",",
        hex::encode(&lock.wrapper.script_pubkey)
    );
    println!(
        "  \"redeem_script_hex\": \"{}\",",
        hex::encode(&lock.wrapper.redeem_script)
    );
    println!(
        "  \"witness_program_hex\": \"{}\",",
        hex::encode(&lock.wrapper.witness_program)
    );
    println!(
        "  \"cosigner_pubkey_hex\": \"{}\",",
        hex::encode(&lock.cosigner_pubkey)
    );
    println!(
        "  \"witness_script_hex\": \"{}\",",
        hex::encode(&lock.witness_script)
    );
    println!("  \"witness_script_len\": {},", lock.witness_script.len());
    println!("  \"witness_script_ops\": {ops},");
    println!(
        "  \"lock_registry_path\": \"{}\"",
        registry_path.display().to_string().replace('\\', "\\\\")
    );
    println!("}}");
}

fn try_validate_classical_addr_for_network(addr: &str, net: Network) -> Result<Vec<u8>, String> {
    validate_recipient_address(addr, net)
        .map_err(|e| format!("invalid classical address '{addr}': {e}"))
}

fn try_cmd_spend_class_c(args: &mut [String]) -> Result<(), String> {
    // `--enable-mainnet` and `--accept-undersized-max-trials` are
    // valueless explicit opt-in switches, recognized only at flag
    // positions by the single-pass parser (which also refuses their
    // duplicates). Mainnet stays refused by default: without the
    // opt-in switch and the exact confirmation phrase, the guard
    // below returns an error in Phase 1, before the lock is burned.
    let parsed = parse_cli_args(
        args,
        &[
            "--seed-hex",
            "--seed-file",
            "--hit-out",
            "--network",
            "--profile",
            "--prev-txid",
            "--prev-vout",
            "--prev-sats",
            "--prev-tx-hex",
            "--prev-tx-file",
            "--recipient",
            "--recipient-sats",
            "--change",
            "--change-sats",
            "--omni-payload-hex",
            "--mtp",
            "--max-trials",
            "--threads",
            "--mainnet-confirmation",
        ],
        &["--enable-mainnet", "--accept-undersized-max-trials"],
    );
    let enable_mainnet = parsed.switches.contains("--enable-mainnet");
    let accept_undersized_max_trials = parsed.switches.contains("--accept-undersized-max-trials");
    let mut seed_guard = SeedGuard(
        extract_seed(args, &parsed)
            .ok_or_else(|| "missing required flag --seed-file (or --seed-hex off mainnet)".to_string())?,
    );
    let flags = &parsed.flags;

    // --- Phase 1: Complete ALL stateless input validation BEFORE burning the lock ---
    let net_str = try_req_flag(flags, "--network")?;
    let net = try_parse_network(net_str)?;

    let (prof_name, schedule, lock_profile) =
        try_parse_schedule(try_req_flag(flags, "--profile")?)?;
    let hit_out_path = PathBuf::from(try_req_flag(flags, "--hit-out")?);
    let seed_file_path = opt_flag(flags, "--seed-file").map(PathBuf::from);
    let threads = try_parse_threads(flags)?;

    let prev_txid = try_req_flag(flags, "--prev-txid")?;
    let prev_vout: u32 = try_req_flag(flags, "--prev-vout")?
        .parse()
        .map_err(|e| format!("invalid --prev-vout: {e}"))?;
    let prev_sats: u64 = try_req_flag(flags, "--prev-sats")?
        .parse()
        .map_err(|e| format!("invalid --prev-sats: {e}"))?;
    let prevout = OutPoint::from_display_hex(prev_txid, prev_vout)
        .map_err(|e| format!("invalid --prev-txid: {e}"))?;

    let (raw_prev_tx, prev_tx_file_path) = try_extract_prev_tx_raw(flags)?;
    validate_prevout_against_raw_tx(&raw_prev_tx, &prevout, prev_sats, None)
        .map_err(|e| format!("{e}"))?;

    let recipient_addr = try_req_flag(flags, "--recipient")?;
    let recipient_spk = try_validate_classical_addr_for_network(recipient_addr, net)?;
    let recipient_sats: u64 = try_req_flag(flags, "--recipient-sats")?
        .parse()
        .map_err(|e| format!("invalid --recipient-sats: {e}"))?;
    if recipient_sats == 0 {
        return Err("--recipient-sats must be greater than zero".into());
    }

    let change = match (opt_flag(flags, "--change"), opt_flag(flags, "--change-sats")) {
        (Some(c_addr), Some(c_sats_str)) => {
            let c_spk = try_validate_classical_addr_for_network(c_addr, net)?;
            let c_sats: u64 = c_sats_str
                .parse()
                .map_err(|e| format!("invalid --change-sats: {e}"))?;
            if c_sats == 0 {
                return Err("--change-sats must be greater than zero; omit --change instead".into());
            }
            Some((c_spk, c_sats))
        }
        (None, None) => None,
        _ => return Err("--change and --change-sats must be provided together".into()),
    };

    let change_sats_val = change.as_ref().map(|c| c.1).unwrap_or(0);
    let total_out = recipient_sats
        .checked_add(change_sats_val)
        .ok_or_else(|| "output value overflow".to_string())?;
    if total_out >= prev_sats {
        return Err(format!(
            "outputs ({total_out} sats) must be strictly less than prevout ({prev_sats} sats) to pay miner fee"
        ));
    }
    let fee_sats = prev_sats - total_out;

    let max_trials: u64 = opt_flag(flags, "--max-trials")
        .unwrap_or("100000")
        .parse()
        .map_err(|e| format!("invalid --max-trials: {e}"))?;

    let omni_payload = hex::decode(try_req_flag(flags, "--omni-payload-hex")?)
        .map_err(|e| format!("invalid --omni-payload-hex: {e}"))?;
    let _ = omni_class_c_script(&omni_payload, true)
        .map_err(|e| format!("invalid --omni-payload-hex for Class C OP_RETURN: {e}"))?;
    if net == Network::Mainnet {
        validate_mainnet_omni_payload(&omni_payload).map_err(|e| format!("{e}"))?;
    }

    let mtp: u32 = try_req_flag(flags, "--mtp")?
        .parse()
        .map_err(|e| format!("invalid --mtp: {e}"))?;
    let _ = nonce_at(mtp, 0).map_err(|e| format!("invalid --mtp {mtp}: {e}"))?;
    validate_mainnet_grind_nonce_space(mtp, max_trials).map_err(|e| format!("{e}"))?;

    validate_mainnet_spend(
        &MainnetSpendRequest {
            network: net,
            schedule,
            enable_mainnet,
            confirmation: opt_flag(flags, "--mainnet-confirmation"),
            recipient_script_pubkey: &recipient_spk,
            change_script_pubkey: change.as_ref().map(|c| c.0.as_slice()),
            lock_script_pubkey: None,
            omni_payload: Some(&omni_payload),
            prev_sats,
            recipient_sats,
            change_sats: change_sats_val,
            max_trials: Some(max_trials),
            accept_undersized_max_trials,
            mtp: Some(mtp),
        },
        None,
    )
    .map_err(|e| format!("{e}"))?;

    let mem_params =
        PqsbParams::new(lock_profile, net).map_err(|e| format!("invalid params: {e}"))?;

    // --- Phase 2: Derive lock identity, verify pre-burn invariants, burn-first ---
    let keys_res = SegwitKeyMaterial::from_seed_105(&seed_guard.0, net);
    zeroize_seed(&mut seed_guard.0);
    let keys = keys_res.map_err(|e| format!("keygen failed: {e}"))?;
    let cosigner_pubkey = *keys.cosigner_pubkey();
    let preburn_pub_lock = keys
        .public_lock(schedule)
        .map_err(|e| format!("public lock failed: {e}"))?;
    validate_prevout_against_raw_tx(
        &raw_prev_tx,
        &prevout,
        prev_sats,
        Some(preburn_pub_lock.wrapper.script_pubkey.as_slice()),
    )
    .map_err(|e| format!("{e}"))?;
    if net == Network::Mainnet {
        validate_mainnet_spend(
            &MainnetSpendRequest {
                network: net,
                schedule,
                enable_mainnet,
                confirmation: opt_flag(flags, "--mainnet-confirmation"),
                recipient_script_pubkey: &recipient_spk,
                change_script_pubkey: change.as_ref().map(|c| c.0.as_slice()),
                lock_script_pubkey: Some(preburn_pub_lock.wrapper.script_pubkey.as_slice()),
                omni_payload: Some(&omni_payload),
                prev_sats,
                recipient_sats,
                change_sats: change_sats_val,
                max_trials: Some(max_trials),
                accept_undersized_max_trials,
                mtp: Some(mtp),
            },
            None,
        )
        .map_err(|e| format!("{e}"))?;
    } else {
        if recipient_spk == preburn_pub_lock.wrapper.script_pubkey {
            return Err("recipient cannot be the retiring one-time PQSB lock itself (HORS single-use retirement rule)".into());
        }
        if let Some((c_spk, _)) = &change {
            if *c_spk == preburn_pub_lock.wrapper.script_pubkey {
                return Err("change output cannot pay back into the retiring one-time PQSB lock".into());
            }
        }
    }
    let registry_path = lock_registry_path(&cosigner_pubkey)
        .map_err(|e| format!("lock registry path failed: {e}"))?;
    if net == Network::Mainnet {
        validate_existing_lock_registry(registry_path.exists()).map_err(|e| format!("{e}"))?;
    }
    let registry = open_lock_registry(cosigner_pubkey)
        .map_err(|e| format!("one-time lock guard refused spend: {e}"))?;
    let hit_file = try_open_hit_out_pre_burn(
        &hit_out_path,
        &registry_path,
        seed_file_path.as_deref(),
        prev_tx_file_path.as_deref(),
    )?;
    burn_lock_once(&registry, &cosigner_pubkey)
        .map_err(|e| format!("one-time lock guard refused spend: {e}"))?;
    let prover = SegwitProver::new(keys, schedule)
        .map_err(|e| format!("prover init failed (lock remains burned): {e}"))?;
    let pub_lock = prover
        .public_lock()
        .map_err(|e| format!("public lock failed (lock remains burned): {e}"))?;

    let mut mem_lock = OneTimeLock::new(mem_params);

    let template = build_class_c_template(
        &ClassCTemplateArgs {
            lock_prevout: prevout,
            wrapper: pub_lock.wrapper.clone(),
            recipient_script_pubkey: recipient_spk,
            recipient_value_sats: recipient_sats,
            omni_payload,
            change,
        },
        mtp,
    )
    .map_err(|e| format!("template failed (lock remains burned): {e}"))?;

    let hit = grind_segwit_transaction_with_options(
        &template,
        0,
        &pub_lock.witness_script,
        prev_sats,
        &prover,
        mtp,
        max_trials,
        SegwitGrindOptions {
            threads,
            stderr_progress_interval: Some(std::time::Duration::from_secs(5)),
        },
    )
    .map_err(|e| format!("grind failed (lock remains burned): {e}"))?;

    let witness = prover
        .prove_and_assemble_with_lock(&mut mem_lock, &hit.digests)
        .map_err(|e| format!("witness assembly failed (lock remains burned): {e}"))?;

    let ok = verify_segwit_spend(&pub_lock, &hit.digests, &witness)
        .map_err(|e| format!("off-chain mirror error: {e}"))?;
    if !ok {
        return Err("off-chain verifier mirror rejected assembled witness".into());
    }

    let tx = finalize_segwit_spend(&hit, &witness, &pub_lock.witness_script)
        .map_err(|e| format!("finalize failed: {e}"))?;
    let raw_bytes = tx.serialize();
    let mut wtxid = mastercoin_wire::hash::sha256d(&raw_bytes);
    wtxid.reverse();
    let wtxid_hex = hex::encode(&wtxid);
    let tx_hex = hex::encode(&raw_bytes);

    let hit_json = format!(
        "{{\"prevout\":\"{prev_txid}:{prev_vout}\",\"profile\":\"{prof_name}\",\"locktime\":{},\"sequence\":{},\"trials\":{},\"mu\":{},\"txid\":\"{}\",\"tx_hex\":\"{tx_hex}\"}}\n",
        hit.nonce.locktime,
        hit.nonce.sequence_vin0,
        hit.trials,
        hit.selection.mu,
        tx.txid_hex()
    );
    let hit_out_persisted =
        match try_persist_hit_record_atomic(hit_file, &hit_out_path, hit_json.as_bytes()) {
            Ok(()) => true,
            Err(e) => {
                eprintln!(
                    "warning: failed to persist --hit-out record to '{}': {e}; the one-time lock \
                     is already burned, so save the complete tx_hex JSON printed to stdout -- \
                     it is the only copy of the only spend this lock will ever authorize",
                    hit_out_path.display()
                );
                false
            }
        };

    println!("{{");
    println!("  \"security_notice\": \"{SECURITY_BANNER}\",");
    println!("  \"network\": \"{net_str}\",");
    println!("  \"profile\": \"{prof_name}\",");
    println!("  \"is_rehearsal\": {},", schedule.is_rehearsal());
    println!(
        "  \"nominal_in_flight_bits\": {},",
        schedule.nominal_in_flight_bits()
    );
    println!("  \"p2sh_sender_address\": \"{}\",", pub_lock.p2sh_address);
    println!("  \"prevout_verified_against_raw_tx\": true,");
    println!("  \"threads\": {threads},");
    println!("  \"txid\": \"{}\",", tx.txid_hex());
    println!("  \"wtxid\": \"{wtxid_hex}\",");
    println!("  \"vsize\": {},", tx.vsize());
    println!("  \"weight\": {},", tx.weight());
    println!("  \"serialized_bytes\": {},", raw_bytes.len());
    println!("  \"fee_sats\": {fee_sats},");
    println!("  \"broadcast\": false,");
    println!("  \"locktime\": {},", hit.nonce.locktime);
    println!("  \"sequence_vin0\": {},", hit.nonce.sequence_vin0);
    println!("  \"trials\": {},", hit.trials);
    println!("  \"mu\": {},", hit.selection.mu);
    println!("  \"witness_items_before_script\": {},", witness.items.len());
    println!("  \"witness_script_len\": {},", pub_lock.witness_script.len());
    println!(
        "  \"witness_script_ops\": {},",
        count_ops(&pub_lock.witness_script).unwrap_or(0)
    );
    println!("  \"hit_out_persisted\": {hit_out_persisted},");
    println!("  \"tx_hex\": \"{tx_hex}\"");
    println!("}}");
    Ok(())
}

fn cmd_spend_class_c(args: &mut [String]) {
    if let Err(msg) = try_cmd_spend_class_c(args) {
        die(&msg);
    }
}

/// Grind throughput measurement only (rehearsal doc section 4.4).
///
/// Runs the production deterministic multi-core grind loop
/// (`PreparedBip143Chain` block-0 midstate -> tail-first `D=58` `z_8, z_7`
/// early-exit -> `SolverTable::has_catch_in_band` across `std::thread::scope`)
/// over a fictional regtest template and reports trials/sec on this host.
/// Creates no registry, burns no lock, releases no witness, and broadcasts nothing.
fn cmd_grind_bench(args: &mut [String]) {
    use std::sync::atomic::{AtomicU64, Ordering};

    let parsed = parse_cli_args(
        args,
        &["--profile", "--trials", "--threads", "--seed-hex", "--seed-file"],
        &[],
    );
    let mut seed = extract_seed(args, &parsed).unwrap_or([0x51u8; 32]);
    let flags = &parsed.flags;
    let (prof_name, schedule, _) =
        try_parse_schedule(opt_flag(flags, "--profile").unwrap_or("bits80")).unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&e)
        });
    let trials: u64 = opt_flag(flags, "--trials")
        .unwrap_or("200000")
        .parse()
        .unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("invalid --trials: {e}"))
        });
    if trials == 0 || trials > 200_000_000 {
        zeroize_seed(&mut seed);
        die("--trials must be in 1..=200000000");
    }
    let threads = try_parse_threads(flags).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&e)
    });
    // Bench runs on regtest only; an explicit --seed-file/--seed-hex
    // was already resolved (and scrubbed) by extract_seed above.
    let _ = opt_flag(flags, "--seed-hex");
    let _ = opt_flag(flags, "--seed-file");
    let keys_res = SegwitKeyMaterial::from_seed_105(&seed, Network::Regtest);
    zeroize_seed(&mut seed);
    let keys = keys_res.unwrap_or_else(|e| die(&format!("keygen failed: {e}")));
    let prover = SegwitProver::new(keys, schedule)
        .unwrap_or_else(|e| die(&format!("prover init failed: {e}")));
    let pub_lock = prover
        .public_lock()
        .unwrap_or_else(|e| die(&format!("public lock failed: {e}")));

    const BENCH_MTP: u32 = 1_796_000_000;
    const BENCH_PREV_SATS: u64 = 100_000;
    let template = build_class_c_template(
        &ClassCTemplateArgs {
            lock_prevout: OutPoint {
                txid: [0x11; 32],
                vout: 0,
            },
            wrapper: pub_lock.wrapper.clone(),
            recipient_script_pubkey: p2pkh_script_pubkey(&[0x66; 20]),
            recipient_value_sats: 546,
            omni_payload: vec![0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0x98, 0x96, 0x80, 0],
            change: Some((p2pkh_script_pubkey(&[0x77; 20]), 90_000)),
        },
        BENCH_MTP,
    )
    .unwrap_or_else(|e| die(&format!("bench template failed: {e}")));

    let prepared_chain = PreparedBip143Chain::new(
        &template,
        0,
        &pub_lock.witness_script,
        BENCH_PREV_SATS,
        POSITIONS_H,
    )
    .unwrap_or_else(|e| die(&format!("bench chain prep failed: {e}")));
    let bands = prover
        .precompute_bands()
        .unwrap_or_else(|e| die(&format!("bench band prep failed: {e}")));

    const CHUNK: u64 = 4_096;
    let next_trial = AtomicU64::new(0);
    let hits_total = AtomicU64::new(0);
    let started = std::time::Instant::now();

    let worker = || {
        let mut local_hits = 0u64;
        loop {
            let start = next_trial.fetch_add(CHUNK, Ordering::Relaxed);
            if start >= trials {
                break;
            }
            let end = start.saturating_add(CHUNK).min(trials);
            for trial in start..end {
                let nonce =
                    nonce_at(BENCH_MTP, trial).unwrap_or_else(|e| die(&format!("bench nonce: {e}")));
                if prover
                    .probe_trial_fast(&prepared_chain, &bands, nonce)
                    .unwrap_or_else(|e| die(&format!("bench probe: {e}")))
                    .is_some()
                {
                    local_hits += 1;
                }
            }
        }
        if local_hits > 0 {
            hits_total.fetch_add(local_hits, Ordering::Relaxed);
        }
    };

    if threads <= 1 {
        worker();
    } else {
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(worker);
            }
        });
    }

    let hits = hits_total.load(Ordering::Relaxed);
    let elapsed_secs = started.elapsed().as_secs_f64();
    if elapsed_secs <= 0.0 {
        die("bench elapsed time did not advance; increase --trials");
    }
    let trials_per_sec = trials as f64 / elapsed_secs;
    let log2_expected = schedule.log2_expected_owner_trials();
    let expected_trials = schedule.expected_owner_trials();
    let projected_secs = expected_trials / trials_per_sec;

    println!("{{");
    println!("  \"security_notice\": \"{SECURITY_BANNER}\",");
    println!("  \"bench_only\": true,");
    println!("  \"lock_burned\": false,");
    println!("  \"broadcast\": false,");
    println!("  \"profile\": \"{prof_name}\",");
    println!("  \"is_rehearsal\": {},", schedule.is_rehearsal());
    println!(
        "  \"nominal_in_flight_bits\": {},",
        schedule.nominal_in_flight_bits()
    );
    println!("  \"threads\": {threads},");
    println!("  \"trials\": {trials},");
    println!("  \"hits\": {hits},");
    println!("  \"elapsed_secs\": {elapsed_secs:.6},");
    println!("  \"trials_per_sec\": {trials_per_sec:.2},");
    println!("  \"log2_expected_owner_trials\": {log2_expected:.2},");
    println!("  \"expected_owner_trials\": {expected_trials:.6e},");
    println!("  \"projected_expected_seconds_at_measured_rate\": {projected_secs:.6e}");
    println!("}}");
}

struct SeedGuard([u8; 32]);

impl Drop for SeedGuard {
    fn drop(&mut self) {
        zeroize_seed(&mut self.0);
    }
}

fn try_req_flag<'a>(flags: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, String> {
    flags
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required flag {key}"))
}

fn try_validate_btc_addr_for_network(addr: &str, network: Network) -> Result<Vec<u8>, String> {
    validate_btc_recipient_address(addr, network)
        .map_err(|e| format!("invalid BTC recipient/change address '{addr}': {e}"))
}

fn try_cmd_spend_btc(args: &mut [String]) -> Result<(), String> {
    let parsed = parse_cli_args(
        args,
        &[
            "--seed-hex",
            "--seed-file",
            "--hit-out",
            "--network",
            "--profile",
            "--prev-txid",
            "--prev-vout",
            "--prev-sats",
            "--prev-tx-hex",
            "--prev-tx-file",
            "--recipient",
            "--recipient-sats",
            "--change",
            "--change-sats",
            "--mtp",
            "--max-trials",
            "--threads",
            "--mainnet-confirmation",
        ],
        &["--enable-mainnet", "--accept-undersized-max-trials"],
    );
    let enable_mainnet = parsed.switches.contains("--enable-mainnet");
    let accept_undersized_max_trials = parsed.switches.contains("--accept-undersized-max-trials");
    let mut seed_guard = SeedGuard(
        extract_seed(args, &parsed)
            .ok_or_else(|| "missing required flag --seed-file (or --seed-hex off mainnet)".to_string())?,
    );
    let flags = &parsed.flags;

    // --- Phase 1: Complete ALL stateless input validation BEFORE burning the lock ---
    let net_str = try_req_flag(flags, "--network")?;
    let net = try_parse_network(net_str)?;

    let (prof_name, schedule, lock_profile) =
        try_parse_schedule(try_req_flag(flags, "--profile")?)?;
    let hit_out_path = PathBuf::from(try_req_flag(flags, "--hit-out")?);
    let seed_file_path = opt_flag(flags, "--seed-file").map(PathBuf::from);
    let threads = try_parse_threads(flags)?;

    let prev_txid = try_req_flag(flags, "--prev-txid")?;
    let prev_vout: u32 = try_req_flag(flags, "--prev-vout")?
        .parse()
        .map_err(|e| format!("invalid --prev-vout: {e}"))?;
    let prev_sats: u64 = try_req_flag(flags, "--prev-sats")?
        .parse()
        .map_err(|e| format!("invalid --prev-sats: {e}"))?;
    let prevout = OutPoint::from_display_hex(prev_txid, prev_vout)
        .map_err(|e| format!("invalid --prev-txid: {e}"))?;

    let (raw_prev_tx, prev_tx_file_path) = try_extract_prev_tx_raw(flags)?;
    validate_prevout_against_raw_tx(&raw_prev_tx, &prevout, prev_sats, None)
        .map_err(|e| format!("{e}"))?;

    let recipient_addr = try_req_flag(flags, "--recipient")?;
    let recipient_spk = try_validate_btc_addr_for_network(recipient_addr, net)?;
    let recipient_sats: u64 = try_req_flag(flags, "--recipient-sats")?
        .parse()
        .map_err(|e| format!("invalid --recipient-sats: {e}"))?;
    if recipient_sats == 0 {
        return Err("--recipient-sats must be greater than zero".into());
    }

    let change = match (opt_flag(flags, "--change"), opt_flag(flags, "--change-sats")) {
        (Some(c_addr), Some(c_sats_str)) => {
            let c_spk = try_validate_btc_addr_for_network(c_addr, net)?;
            let c_sats: u64 = c_sats_str
                .parse()
                .map_err(|e| format!("invalid --change-sats: {e}"))?;
            if c_sats == 0 {
                return Err("--change-sats must be greater than zero; omit --change instead".into());
            }
            Some((c_spk, c_sats))
        }
        (None, None) => None,
        _ => return Err("--change and --change-sats must be provided together".into()),
    };

    let change_sats_val = change.as_ref().map(|c| c.1).unwrap_or(0);
    let total_out = recipient_sats
        .checked_add(change_sats_val)
        .ok_or_else(|| "output value overflow".to_string())?;
    for (label, sats) in [
        ("prev_sats", prev_sats),
        ("recipient_sats", recipient_sats),
        ("change_sats", change_sats_val),
    ] {
        if sats > MAX_MONEY_SATS {
            return Err(format!(
                "{label} ({sats} sats) exceeds Bitcoin MAX_MONEY ({MAX_MONEY_SATS} sats)"
            ));
        }
    }
    if total_out > MAX_MONEY_SATS {
        return Err(format!(
            "total outputs ({total_out} sats) exceed Bitcoin MAX_MONEY ({MAX_MONEY_SATS} sats)"
        ));
    }
    if total_out >= prev_sats {
        return Err(format!(
            "outputs ({total_out} sats) must be strictly less than prevout ({prev_sats} sats) to pay miner fee"
        ));
    }
    let fee_sats = prev_sats - total_out;

    // Enforce Bitcoin Core standard relay dust threshold across all networks pre-burn
    // (mainnet_guard enforces the stricter uniform 546-sat floor on mainnet below).
    let rec_dust = get_dust_threshold(&recipient_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
    if recipient_sats < rec_dust {
        return Err(format!(
            "recipient_sats ({recipient_sats}) is below standard Bitcoin dust threshold ({rec_dust} sats)"
        ));
    }
    if let Some((c_spk, c_sats)) = &change {
        let chg_dust = get_dust_threshold(c_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
        if *c_sats < chg_dust {
            return Err(format!(
                "change_sats ({c_sats}) is below standard Bitcoin dust threshold ({chg_dust} sats)"
            ));
        }
    }

    let max_trials: u64 = opt_flag(flags, "--max-trials")
        .unwrap_or("100000")
        .parse()
        .map_err(|e| format!("invalid --max-trials: {e}"))?;

    let mtp: u32 = try_req_flag(flags, "--mtp")?
        .parse()
        .map_err(|e| format!("invalid --mtp: {e}"))?;
    let _ = nonce_at(mtp, 0).map_err(|e| format!("invalid --mtp {mtp}: {e}"))?;
    // Pre-burn nonce-space bound across all networks: never burn a lock if --mtp
    // cannot cover the requested --max-trials enumeration.
    validate_mainnet_grind_nonce_space(mtp, max_trials).map_err(|e| format!("{e}"))?;

    validate_mainnet_btc_spend(
        &MainnetSpendRequest {
            network: net,
            schedule,
            enable_mainnet,
            confirmation: opt_flag(flags, "--mainnet-confirmation"),
            recipient_script_pubkey: &recipient_spk,
            change_script_pubkey: change.as_ref().map(|c| c.0.as_slice()),
            lock_script_pubkey: None,
            omni_payload: None,
            prev_sats,
            recipient_sats,
            change_sats: change_sats_val,
            max_trials: Some(max_trials),
            accept_undersized_max_trials,
            mtp: Some(mtp),
        },
        None,
    )
    .map_err(|e| format!("{e}"))?;

    let mem_params = PqsbParams::new(lock_profile, net).map_err(|e| format!("invalid params: {e}"))?;

    // --- Phase 2: Derive lock identity, verify pre-burn invariants, burn-first ---
    let keys_res = SegwitKeyMaterial::from_seed_105(&seed_guard.0, net);
    zeroize_seed(&mut seed_guard.0);
    let keys = keys_res.map_err(|e| format!("keygen failed: {e}"))?;
    let cosigner_pubkey = *keys.cosigner_pubkey();
    let preburn_pub_lock = keys
        .public_lock(schedule)
        .map_err(|e| format!("public lock failed: {e}"))?;
    validate_prevout_against_raw_tx(
        &raw_prev_tx,
        &prevout,
        prev_sats,
        Some(preburn_pub_lock.wrapper.script_pubkey.as_slice()),
    )
    .map_err(|e| format!("{e}"))?;
    if net == Network::Mainnet {
        validate_mainnet_btc_spend(
            &MainnetSpendRequest {
                network: net,
                schedule,
                enable_mainnet,
                confirmation: opt_flag(flags, "--mainnet-confirmation"),
                recipient_script_pubkey: &recipient_spk,
                change_script_pubkey: change.as_ref().map(|c| c.0.as_slice()),
                lock_script_pubkey: Some(preburn_pub_lock.wrapper.script_pubkey.as_slice()),
                omni_payload: None,
                prev_sats,
                recipient_sats,
                change_sats: change_sats_val,
                max_trials: Some(max_trials),
                accept_undersized_max_trials,
                mtp: Some(mtp),
            },
            None,
        )
        .map_err(|e| format!("{e}"))?;
    } else {
        if recipient_spk == preburn_pub_lock.wrapper.script_pubkey {
            return Err("recipient cannot be the retiring one-time PQSB lock itself (HORS single-use retirement rule)".into());
        }
        if let Some((c_spk, _)) = &change {
            if *c_spk == preburn_pub_lock.wrapper.script_pubkey {
                return Err("change output cannot pay back into the retiring one-time PQSB lock".into());
            }
        }
    }
    let registry_path = lock_registry_path(&cosigner_pubkey)
        .map_err(|e| format!("lock registry path failed: {e}"))?;
    if net == Network::Mainnet {
        validate_existing_lock_registry(registry_path.exists()).map_err(|e| format!("{e}"))?;
    }
    let registry = open_lock_registry(cosigner_pubkey)
        .map_err(|e| format!("one-time lock guard refused spend: {e}"))?;
    let hit_file = try_open_hit_out_pre_burn(
        &hit_out_path,
        &registry_path,
        seed_file_path.as_deref(),
        prev_tx_file_path.as_deref(),
    )?;
    burn_lock_once(&registry, &cosigner_pubkey)
        .map_err(|e| format!("one-time lock guard refused spend: {e}"))?;
    let prover = SegwitProver::new(keys, schedule)
        .map_err(|e| format!("prover init failed (lock remains burned): {e}"))?;
    let pub_lock = prover
        .public_lock()
        .map_err(|e| format!("public lock failed (lock remains burned): {e}"))?;

    let mut mem_lock = OneTimeLock::new(mem_params);

    let template = build_btc_template(
        &BtcTemplateArgs {
            lock_prevout: prevout,
            wrapper: pub_lock.wrapper.clone(),
            recipient_script_pubkey: recipient_spk,
            recipient_value_sats: recipient_sats,
            change,
        },
        mtp,
    )
    .map_err(|e| format!("template failed (lock remains burned): {e}"))?;

    let hit = grind_segwit_transaction_with_options(
        &template,
        0,
        &pub_lock.witness_script,
        prev_sats,
        &prover,
        mtp,
        max_trials,
        SegwitGrindOptions {
            threads,
            stderr_progress_interval: Some(std::time::Duration::from_secs(5)),
        },
    )
    .map_err(|e| format!("grind failed (lock remains burned): {e}"))?;

    let witness = prover
        .prove_and_assemble_with_lock(&mut mem_lock, &hit.digests)
        .map_err(|e| format!("witness assembly failed (lock remains burned): {e}"))?;

    let ok = verify_segwit_spend(&pub_lock, &hit.digests, &witness)
        .map_err(|e| format!("off-chain mirror error: {e}"))?;
    if !ok {
        return Err("off-chain verifier mirror rejected assembled witness".into());
    }

    let tx = finalize_segwit_btc_spend(&hit, &witness, &pub_lock.witness_script)
        .map_err(|e| format!("finalize failed: {e}"))?;
    let raw_bytes = tx.serialize();
    let mut wtxid = mastercoin_wire::hash::sha256d(&raw_bytes);
    wtxid.reverse();
    let wtxid_hex = hex::encode(&wtxid);
    let tx_hex = hex::encode(&raw_bytes);

    let hit_json = format!(
        "{{\"spend_mode\":\"btc_only\",\"prevout\":\"{prev_txid}:{prev_vout}\",\"profile\":\"{prof_name}\",\"locktime\":{},\"sequence\":{},\"trials\":{},\"mu\":{},\"txid\":\"{}\",\"tx_hex\":\"{tx_hex}\"}}\n",
        hit.nonce.locktime,
        hit.nonce.sequence_vin0,
        hit.trials,
        hit.selection.mu,
        tx.txid_hex()
    );
    let hit_out_persisted =
        match try_persist_hit_record_atomic(hit_file, &hit_out_path, hit_json.as_bytes()) {
            Ok(()) => true,
            Err(e) => {
                eprintln!(
                    "warning: failed to persist --hit-out record to '{}': {e}; the one-time lock \
                     is already burned, so save the complete tx_hex JSON printed to stdout -- \
                     it is the only copy of the only spend this lock will ever authorize",
                    hit_out_path.display()
                );
                false
            }
        };

    println!("{{");
    println!("  \"security_notice\": \"{SECURITY_BANNER}\",");
    println!("  \"spend_mode\": \"btc_only\",");
    println!("  \"op_return_outputs\": 0,");
    println!("  \"network\": \"{net_str}\",");
    println!("  \"profile\": \"{prof_name}\",");
    println!("  \"is_rehearsal\": {},", schedule.is_rehearsal());
    println!(
        "  \"nominal_in_flight_bits\": {},",
        schedule.nominal_in_flight_bits()
    );
    println!("  \"p2sh_sender_address\": \"{}\",", pub_lock.p2sh_address);
    println!("  \"prevout_verified_against_raw_tx\": true,");
    println!("  \"threads\": {threads},");
    println!("  \"txid\": \"{}\",", tx.txid_hex());
    println!("  \"wtxid\": \"{wtxid_hex}\",");
    println!("  \"vsize\": {},", tx.vsize());
    println!("  \"weight\": {},", tx.weight());
    println!("  \"serialized_bytes\": {},", raw_bytes.len());
    println!("  \"fee_sats\": {fee_sats},");
    println!("  \"broadcast\": false,");
    println!("  \"locktime\": {},", hit.nonce.locktime);
    println!("  \"sequence_vin0\": {},", hit.nonce.sequence_vin0);
    println!("  \"trials\": {},", hit.trials);
    println!("  \"mu\": {},", hit.selection.mu);
    println!("  \"witness_items_before_script\": {},", witness.items.len());
    println!("  \"witness_script_len\": {},", pub_lock.witness_script.len());
    println!(
        "  \"witness_script_ops\": {},",
        count_ops(&pub_lock.witness_script).unwrap_or(0)
    );
    println!("  \"hit_out_persisted\": {hit_out_persisted},");
    println!("  \"tx_hex\": \"{tx_hex}\"");
    println!("}}");
    Ok(())
}

/// Pure BTC-only PQSB-SegWit spend (zero OP_RETURN, standard Bitcoin recipient
/// P2PKH/P2SH/P2WPKH/P2WSH/P2TR, same one-time burn & mainnet safety guardrails).
fn cmd_spend_btc(args: &mut [String]) {
    if let Err(msg) = try_cmd_spend_btc(args) {
        die(&msg);
    }
}

fn main() {
    eprintln!("{SECURITY_BANNER}");
    let mut args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        die(&format!(
            "usage: mastercoin-pqsb <lock-info|spend-class-c|spend-btc|grind-bench> [flags...] \
             (mainnet spend-class-c/spend-btc additionally requires --enable-mainnet and \
             --mainnet-confirmation '{MAINNET_CONFIRMATION_PHRASE}'; this CLI never broadcasts)"
        ));
    }
    // Clone the subcommand so the seed-scrubbing `&mut` borrows of
    // the remaining args do not conflict with it.
    let subcommand = args[1].clone();
    match subcommand.as_str() {
        "lock-info" => cmd_lock_info(&mut args[2..]),
        "spend-class-c" => cmd_spend_class_c(&mut args[2..]),
        "spend-btc" => cmd_spend_btc(&mut args[2..]),
        "grind-bench" => cmd_grind_bench(&mut args[2..]),
        other => die(&format!(
            "unknown subcommand '{other}' (expected lock-info, spend-class-c, spend-btc, or grind-bench)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The post-burn persist step must surface I/O failures as a
    // returned error the caller can warn about, never as a process
    // exit before the finalized tx hex is emitted. A character
    // device cannot be truncated/rewound, so it deterministically
    // fails here while the caller-side policy stays non-fatal.
    #[test]
    fn hit_record_persist_failure_is_returned_not_fatal() {
        let device = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let mut file = OpenOptions::new().write(true).open(device).unwrap();
        assert!(try_persist_hit_record(&mut file, b"{}\n").is_err());
    }

    #[test]
    fn hit_record_persist_truncates_rewinds_and_roundtrips() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir()
            .join(format!("mastercoin-pqsb-hit-test-{}-{nanos}", process::id()));
        std::fs::write(&path, b"stale longer previous record").unwrap();
        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        try_persist_hit_record(&mut file, b"{}\n").unwrap();
        drop(file);
        assert_eq!(std::fs::read(&path).unwrap(), b"{}\n");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn hit_record_atomic_persist_replaces_existing_file_without_leftover_tmp() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mastercoin-pqsb-atomic-hit-test-{}-{nanos}",
            process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hit.json");
        std::fs::write(&path, b"stale longer previous record").unwrap();
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        try_persist_hit_record_atomic(file, &path, b"{\"ok\":true}\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"ok\":true}\n");
        let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert_eq!(entries.len(), 1, "expected zero leftover .tmp files");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prev_tx_extraction_fails_closed_without_exactly_one_source() {
        // Missing both sources must fail closed: reverting this to an
        // optional guard would let a spend burn the one-time lock
        // against an unverified --prev-sats.
        let flags: BTreeMap<String, String> = BTreeMap::new();
        let err = try_extract_prev_tx_raw(&flags).unwrap_err();
        assert!(
            err.contains("missing required --prev-tx-hex or --prev-tx-file"),
            "{err}"
        );

        let mut flags: BTreeMap<String, String> = BTreeMap::new();
        flags.insert("--prev-tx-hex".into(), "00".into());
        flags.insert("--prev-tx-file".into(), "funding.hex".into());
        let err = try_extract_prev_tx_raw(&flags).unwrap_err();
        assert!(
            err.contains("pass only one of --prev-tx-hex or --prev-tx-file"),
            "{err}"
        );

        let mut flags: BTreeMap<String, String> = BTreeMap::new();
        flags.insert("--prev-tx-hex".into(), "deadbeef".into());
        let (raw, path) = try_extract_prev_tx_raw(&flags).unwrap();
        assert_eq!(raw, vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(path.is_none());
    }

    #[test]
    fn paths_alias_covers_same_and_distinct_files() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir()
            .join(format!("mastercoin-pqsb-alias-test-{}-{nanos}", process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.bin");
        let b = dir.join("b.bin");
        std::fs::write(&a, b"a").unwrap();
        std::fs::write(&b, b"b").unwrap();
        assert!(paths_alias(&a, &a));
        assert!(paths_alias(&a, &dir.join("./a.bin")));
        assert!(!paths_alias(&a, &b));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
