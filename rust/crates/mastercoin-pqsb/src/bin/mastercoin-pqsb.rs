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

use mastercoin_pqsb::grinder::stamp_nonce;
use mastercoin_pqsb::params::POSITIONS_H;
use mastercoin_pqsb::script::count_ops;
use mastercoin_pqsb::template::{validate_btc_recipient_address, validate_recipient_address};
use mastercoin_pqsb::{
    build_btc_template, build_class_c_template, burn_lock_once, chained_bip143_digests,
    create_lock_registry, finalize_segwit_btc_spend, finalize_segwit_spend,
    grind_segwit_transaction, lock_registry_path, nonce_at, open_lock_registry,
    persist_hit_record, validate_existing_lock_registry, validate_mainnet_btc_spend,
    validate_mainnet_grind_nonce_space, validate_mainnet_omni_payload, validate_mainnet_spend,
    verify_segwit_spend, BtcTemplateArgs, ClassCTemplateArgs, MainnetSpendRequest,
    OneTimeLock, PqsbParams, SecurityProfile, SegwitKeyMaterial, SegwitProver, ThresholdSchedule,
    MAINNET_CONFIRMATION_PHRASE,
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
        let Some(val) = args.get(i + 1).cloned() else {
            die_scrubbing_seed(
                args,
                seed_hex_value_index,
                &format!("dangling CLI argument '{key}' (expected --flag <value> pairs)"),
            );
        };
        if val.starts_with("--") {
            die_scrubbing_seed(
                args,
                seed_hex_value_index,
                &format!(
                    "flag '{key}' must be followed by a value, not flag/switch '{val}'"
                ),
            );
        }
        if key == "--seed-hex" {
            seed_hex_value_index = Some(i + 1);
            flags.insert(key, String::new());
        } else {
            flags.insert(key, val);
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

fn req_flag<'a>(flags: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    flags
        .get(key)
        .map(String::as_str)
        .unwrap_or_else(|| die(&format!("missing required flag {key}")))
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
fn try_open_hit_out_pre_burn(
    hit_out_path: &Path,
    registry_path: &Path,
    seed_file_path: Option<&Path>,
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
    Ok(hit_file)
}

fn open_hit_out_pre_burn(
    hit_out_path: &Path,
    registry_path: &Path,
    seed_file_path: Option<&Path>,
) -> File {
    try_open_hit_out_pre_burn(hit_out_path, registry_path, seed_file_path)
        .unwrap_or_else(|e| die(&e))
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

fn parse_network(s: &str) -> Network {
    try_parse_network(s).unwrap_or_else(|e| die(&e))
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

fn parse_schedule(s: &str) -> (&'static str, ThresholdSchedule, SecurityProfile) {
    try_parse_schedule(s).unwrap_or_else(|e| die(&e))
}

fn validate_addr_for_network(
    addr: &str,
    net: Network,
    seed: Option<&mut [u8; 32]>,
) -> Vec<u8> {
    // Network enforcement lives in the library validator (it reads
    // `parsed.network` against the active chain); the CLI must not re-derive
    // or skip it. On refusal the seed is zeroized before exit, like
    // every other post-seed error path in the spend command.
    match validate_recipient_address(addr, net) {
        Ok(spk) => spk,
        Err(e) => {
            if let Some(seed) = seed {
                zeroize_seed(seed);
            }
            die(&format!("invalid classical address '{addr}': {e}"))
        }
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
    let net_str = req_flag(flags, "--network");
    let net = parse_network(net_str);
    let (prof_name, schedule, _) = parse_schedule(req_flag(flags, "--profile"));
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

fn cmd_spend_class_c(args: &mut [String]) {
    // `--enable-mainnet` and `--accept-undersized-max-trials` are
    // valueless explicit opt-in switches, recognized only at flag
    // positions by the single-pass parser (which also refuses their
    // duplicates). Mainnet stays refused by default: without the
    // opt-in switch and the exact confirmation phrase, the guard
    // below dies in Phase 1, before the lock is burned.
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
            "--recipient",
            "--recipient-sats",
            "--change",
            "--change-sats",
            "--omni-payload-hex",
            "--mtp",
            "--max-trials",
            "--mainnet-confirmation",
        ],
        &["--enable-mainnet", "--accept-undersized-max-trials"],
    );
    let enable_mainnet = parsed.switches.contains("--enable-mainnet");
    let accept_undersized_max_trials =
        parsed.switches.contains("--accept-undersized-max-trials");
    // Resolve (and, for --seed-hex, scrub) the seed from that same
    // parse: on mainnet --seed-hex is refused here, before any lock
    // state is touched.
    let mut seed = extract_seed(args, &parsed)
        .unwrap_or_else(|| die("missing required flag --seed-file (or --seed-hex off mainnet)"));
    let flags = &parsed.flags;

    // --- Phase 1: Complete ALL stateless input validation BEFORE burning the lock ---
    let net_str = req_flag(flags, "--network");
    let net = parse_network(net_str);

    let (prof_name, schedule, lock_profile) = parse_schedule(req_flag(flags, "--profile"));
    let hit_out_path = PathBuf::from(req_flag(flags, "--hit-out"));
    let seed_file_path = opt_flag(flags, "--seed-file").map(PathBuf::from);

    let prev_txid = req_flag(flags, "--prev-txid");
    let prev_vout: u32 = req_flag(flags, "--prev-vout")
        .parse()
        .unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("invalid --prev-vout: {e}"));
        });
    let prev_sats: u64 = req_flag(flags, "--prev-sats")
        .parse()
        .unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("invalid --prev-sats: {e}"));
        });
    let prevout = OutPoint::from_display_hex(prev_txid, prev_vout).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("invalid --prev-txid: {e}"));
    });

    let recipient_addr = req_flag(flags, "--recipient");
    let recipient_spk = validate_addr_for_network(recipient_addr, net, Some(&mut seed));
    let recipient_sats: u64 = req_flag(flags, "--recipient-sats")
        .parse()
        .unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("invalid --recipient-sats: {e}"));
        });
    if recipient_sats == 0 {
        zeroize_seed(&mut seed);
        die("--recipient-sats must be greater than zero");
    }

    let change = match (opt_flag(flags, "--change"), opt_flag(flags, "--change-sats")) {
        (Some(c_addr), Some(c_sats_str)) => {
            let c_spk = validate_addr_for_network(c_addr, net, Some(&mut seed));
            let c_sats: u64 = c_sats_str.parse().unwrap_or_else(|e| {
                zeroize_seed(&mut seed);
                die(&format!("invalid --change-sats: {e}"));
            });
            if c_sats == 0 {
                zeroize_seed(&mut seed);
                die("--change-sats must be greater than zero; omit --change instead");
            }
            Some((c_spk, c_sats))
        }
        (None, None) => None,
        _ => {
            zeroize_seed(&mut seed);
            die("--change and --change-sats must be provided together");
        }
    };

    let total_out = recipient_sats
        .checked_add(change.as_ref().map(|c| c.1).unwrap_or(0))
        .unwrap_or_else(|| {
            zeroize_seed(&mut seed);
            die("output value overflow");
        });
    if total_out >= prev_sats {
        zeroize_seed(&mut seed);
        die(&format!(
            "outputs ({total_out} sats) must be strictly less than prevout ({prev_sats} sats) to pay miner fee"
        ));
    }
    let fee_sats = prev_sats - total_out;

    let max_trials: u64 = opt_flag(flags, "--max-trials")
        .unwrap_or("100000")
        .parse()
        .unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("invalid --max-trials: {e}"));
        });

    // Decode and pre-validate the Omni payload *before* the mainnet
    // guard: the guard sizes its minimum relay-fee floor from the
    // actual serialized spend, which includes this payload's
    // OP_RETURN script, so it must see the real payload bytes.
    let omni_payload = hex::decode(req_flag(flags, "--omni-payload-hex")).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("invalid --omni-payload-hex: {e}"));
    });
    // Pre-validate Omni Class C OP_RETURN framing length before touching lock state.
    let _ = omni_class_c_script(&omni_payload, true).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("invalid --omni-payload-hex for Class C OP_RETURN: {e}"));
    });
    // Pre-burn mainnet payload validation (Phase 1): the payload
    // must decode as a recognized Omni payload (never Unknown),
    // and a Simple Send must be a well-formed 16-byte payload.
    // `validate_mainnet_spend` below applies the same check; this
    // direct call keeps the refusal on the CLI path even before
    // the guard's fee sizing runs.
    if net == Network::Mainnet {
        validate_mainnet_omni_payload(&omni_payload).unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("{e}"));
        });
    }

    let mtp: u32 = req_flag(flags, "--mtp").parse().unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("invalid --mtp: {e}"));
    });
    // Pre-validate BIP 113 timestamp-form MTP floor before touching lock state.
    let _ = nonce_at(mtp, 0).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("invalid --mtp {mtp}: {e}"));
    });
    // Pre-burn grind nonce-space bound (Phase 1, mainnet): the
    // space reachable from --mtp must cover --max-trials. This
    // bound is never overridden by --accept-undersized-max-trials;
    // `validate_mainnet_spend` below applies it again via `mtp`.
    if net == Network::Mainnet {
        validate_mainnet_grind_nonce_space(mtp, max_trials).unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("{e}"));
        });
    }

    // Mainnet guard (still Phase 1, before any lock state): mainnet is
    // refused by default and proceeds only with --enable-mainnet plus
    // the exact typed confirmation, a bits80+ (never rehearsal)
    // profile, classical recipient/change scripts, and a bounded fee.
    // The existing-registry and lock-self halves of the guard run in
    // Phase 2, once the co-signer pubkey / public lock are known —
    // still strictly pre-burn.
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
            change_sats: change.as_ref().map(|c| c.1).unwrap_or(0),
            max_trials: Some(max_trials),
            accept_undersized_max_trials,
            mtp: Some(mtp),
        },
        None,
    )
    .unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("{e}"));
    });

    let mem_params = PqsbParams::new(lock_profile, net).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("invalid params: {e}"));
    });

    // --hit-out is opened and validated in Phase 2, after the lock
    // identity (and therefore the registry path it must not alias)
    // is known and after every other pre-burn refusal, so a refused
    // spend never leaves a stray hit file behind — still strictly
    // before the burn.

    // --- Phase 2: Derive the lock identity, then burn-first in its canonical
    // SingleUseStore registry BEFORE any grind/prove path releases witness
    // material. The spend path only ever *opens* the existing registry (created
    // explicitly by `lock-info --create-lock-registry` when the lock was made):
    // a deleted registry therefore refuses the spend instead of resurrecting
    // the pool, and there is no caller-supplied lock/registry path to repoint.
    let keys_res = SegwitKeyMaterial::from_seed_105(&seed, net);
    zeroize_seed(&mut seed);
    let keys = keys_res.unwrap_or_else(|e| die(&format!("keygen failed: {e}")));
    let cosigner_pubkey = *keys.cosigner_pubkey();
    // Derive the lock's public (retiring) P2SH script BEFORE any burn
    // so a self-recipient/self-change attempt is refused while the
    // one-time lock is still spendable. Public material only, as in
    // lock-info.
    let preburn_pub_lock = keys
        .public_lock(schedule)
        .unwrap_or_else(|e| die(&format!("public lock failed: {e}")));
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
                change_sats: change.as_ref().map(|c| c.1).unwrap_or(0),
                max_trials: Some(max_trials),
                accept_undersized_max_trials,
                mtp: Some(mtp),
            },
            None,
        )
        .unwrap_or_else(|e| die(&format!("{e}")));
    } else {
        // Same lock-self discipline off mainnet, also pre-burn.
        if recipient_spk == preburn_pub_lock.wrapper.script_pubkey {
            die("recipient cannot be the retiring one-time PQSB lock itself (HORS single-use retirement rule)");
        }
        if let Some((c_spk, _)) = &change {
            if *c_spk == preburn_pub_lock.wrapper.script_pubkey {
                die("change output cannot pay back into the retiring one-time PQSB lock");
            }
        }
    }
    let registry_path = lock_registry_path(&cosigner_pubkey)
        .unwrap_or_else(|e| die(&format!("lock registry path failed: {e}")));
    if net == Network::Mainnet {
        // Existing-registry half of the mainnet guard: the registry
        // must already exist (created at lock creation). Checked here,
        // after the co-signer pubkey is known and strictly before the
        // burn; open_lock_registry below enforces the same rule for
        // every network by never creating on the spend path.
        validate_existing_lock_registry(registry_path.exists())
            .unwrap_or_else(|e| die(&format!("{e}")));
    }
    let registry = open_lock_registry(cosigner_pubkey)
        .unwrap_or_else(|e| die(&format!("one-time lock guard refused spend: {e}")));
    // Last pre-burn validation: --hit-out must be a regular,
    // seekable file that aliases neither this lock's registry nor
    // the seed file. Only now is the file created/opened, so every
    // refusal above leaves no stray hit file, and every hit-out
    // refusal here leaves the lock unburned.
    let mut hit_file = open_hit_out_pre_burn(
        &hit_out_path,
        &registry_path,
        seed_file_path.as_deref(),
    );
    burn_lock_once(&registry, &cosigner_pubkey)
        .unwrap_or_else(|e| die(&format!("one-time lock guard refused spend: {e}")));
    let prover = SegwitProver::new(keys, schedule)
        .unwrap_or_else(|e| die(&format!("prover init failed (lock remains burned): {e}")));
    let pub_lock = prover
        .public_lock()
        .unwrap_or_else(|e| die(&format!("public lock failed (lock remains burned): {e}")));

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
    .unwrap_or_else(|e| die(&format!("template failed (lock remains burned): {e}")));

    let hit = grind_segwit_transaction(
        &template,
        0,
        &pub_lock.witness_script,
        prev_sats,
        &prover,
        mtp,
        max_trials,
    )
    .unwrap_or_else(|e| die(&format!("grind failed (lock remains burned): {e}")));

    // The lock is burned and the grind has succeeded: from here no
    // I/O failure may exit before the witness is assembled and the
    // finalized tx hex is emitted. Hit-record persistence therefore
    // happens after finalization, below, as a best-effort write.
    let witness = prover
        .prove_and_assemble_with_lock(&mut mem_lock, &hit.digests)
        .unwrap_or_else(|e| die(&format!("witness assembly failed (lock remains burned): {e}")));

    // Independent off-chain verification mirror before emitting raw tx hex.
    let ok = verify_segwit_spend(&pub_lock, &hit.digests, &witness)
        .unwrap_or_else(|e| die(&format!("off-chain mirror error: {e}")));
    if !ok {
        die("off-chain verifier mirror rejected assembled witness");
    }

    let tx = finalize_segwit_spend(&hit, &witness, &pub_lock.witness_script)
        .unwrap_or_else(|e| die(&format!("finalize failed: {e}")));
    let raw_bytes = tx.serialize();
    let mut wtxid = mastercoin_wire::hash::sha256d(&raw_bytes);
    wtxid.reverse();
    let wtxid_hex = hex::encode(&wtxid);
    let tx_hex = hex::encode(&raw_bytes);

    // Best-effort durable copy of the one authorized spend,
    // including the finalized tx hex itself. A failure here (disk
    // full after hours of grinding, media removed) must not strand
    // the spend: warn loudly on stderr and still emit the complete
    // tx_hex JSON on stdout so the operator can save it.
    let hit_json = format!(
        "{{\"prevout\":\"{prev_txid}:{prev_vout}\",\"profile\":\"{prof_name}\",\"locktime\":{},\"sequence\":{},\"trials\":{},\"mu\":{},\"txid\":\"{}\",\"tx_hex\":\"{tx_hex}\"}}\n",
        hit.nonce.locktime,
        hit.nonce.sequence_vin0,
        hit.trials,
        hit.selection.mu,
        tx.txid_hex()
    );
    let hit_out_persisted = match try_persist_hit_record(&mut hit_file, hit_json.as_bytes()) {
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
}

/// Grind throughput measurement only (rehearsal doc section 4.4).
///
/// Runs the real per-trial grind loop (`nonce_at` -> `stamp_nonce` ->
/// chained BIP 143 digests -> `select_for_digests`) over a fictional
/// regtest template and reports trials/sec on this host. It creates
/// no registry, burns no lock, releases no witness, and broadcasts
/// nothing; the default seed is the public regtest fixture that
/// protects nothing. Projected times are `expected_trials / measured
/// rate` — projections, not measurements.
fn cmd_grind_bench(args: &mut [String]) {
    let parsed = parse_cli_args(
        args,
        &["--profile", "--trials", "--seed-hex", "--seed-file"],
        &[],
    );
    let bench_seed = extract_seed(args, &parsed);
    let flags = &parsed.flags;
    let (prof_name, schedule, _) =
        parse_schedule(opt_flag(flags, "--profile").unwrap_or("bits80"));
    let trials: u64 = opt_flag(flags, "--trials")
        .unwrap_or("2000")
        .parse()
        .unwrap_or_else(|e| die(&format!("invalid --trials: {e}")));
    if trials == 0 || trials > 10_000_000 {
        die("--trials must be in 1..=10000000");
    }
    // Bench runs on regtest only; an explicit --seed-file/--seed-hex
    // was already resolved (and scrubbed) by extract_seed above.
    let _ = opt_flag(flags, "--seed-hex");
    let _ = opt_flag(flags, "--seed-file");
    let mut seed = bench_seed.unwrap_or([0x51u8; 32]);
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

    let started = std::time::Instant::now();
    let mut hits: u64 = 0;
    for trial in 0..trials {
        let nonce = nonce_at(BENCH_MTP, trial).unwrap_or_else(|e| die(&format!("bench nonce: {e}")));
        let candidate =
            stamp_nonce(&template, nonce).unwrap_or_else(|e| die(&format!("bench stamp: {e}")));
        let digest_vec = chained_bip143_digests(
            &candidate,
            0,
            &pub_lock.witness_script,
            BENCH_PREV_SATS,
            POSITIONS_H,
        )
        .unwrap_or_else(|e| die(&format!("bench digests: {e}")));
        let mut digests = [[0u8; 32]; POSITIONS_H + 1];
        digests.copy_from_slice(&digest_vec);
        if prover
            .select_for_digests(&digests)
            .unwrap_or_else(|e| die(&format!("bench select: {e}")))
            .is_some()
        {
            hits += 1;
        }
    }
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
            "--recipient",
            "--recipient-sats",
            "--change",
            "--change-sats",
            "--mtp",
            "--max-trials",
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

    let prev_txid = try_req_flag(flags, "--prev-txid")?;
    let prev_vout: u32 = try_req_flag(flags, "--prev-vout")?
        .parse()
        .map_err(|e| format!("invalid --prev-vout: {e}"))?;
    let prev_sats: u64 = try_req_flag(flags, "--prev-sats")?
        .parse()
        .map_err(|e| format!("invalid --prev-sats: {e}"))?;
    let prevout = OutPoint::from_display_hex(prev_txid, prev_vout)
        .map_err(|e| format!("invalid --prev-txid: {e}"))?;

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
    let mut hit_file =
        try_open_hit_out_pre_burn(&hit_out_path, &registry_path, seed_file_path.as_deref())?;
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

    let hit = grind_segwit_transaction(
        &template,
        0,
        &pub_lock.witness_script,
        prev_sats,
        &prover,
        mtp,
        max_trials,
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
    let hit_out_persisted = match try_persist_hit_record(&mut hit_file, hit_json.as_bytes()) {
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
