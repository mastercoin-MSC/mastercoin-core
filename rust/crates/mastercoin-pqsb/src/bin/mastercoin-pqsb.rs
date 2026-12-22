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
//! profile, existing lock registry, classical P2PKH/P2SH destination and
//! change, bounded fee) — see `doc/mastercoin/PQSB-SIGNET-REHEARSAL-65.md`
//! section 4. This CLI never broadcasts; it only builds transaction hex.

use std::collections::BTreeMap;
use std::env;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::process;

use mastercoin_pqsb::grinder::stamp_nonce;
use mastercoin_pqsb::params::POSITIONS_H;
use mastercoin_pqsb::script::count_ops;
use mastercoin_pqsb::template::validate_recipient_address;
use mastercoin_pqsb::{
    build_class_c_template, burn_lock_once, chained_bip143_digests, create_lock_registry,
    finalize_segwit_spend, grind_segwit_transaction, lock_registry_path, nonce_at,
    open_lock_registry, persist_hit_record, validate_existing_lock_registry,
    validate_mainnet_spend, verify_segwit_spend, ClassCTemplateArgs, MainnetSpendRequest,
    OneTimeLock, PqsbParams, SecurityProfile, SegwitKeyMaterial, SegwitProver, ThresholdSchedule,
    MAINNET_CONFIRMATION_PHRASE,
};
use mastercoin_wire::hex;
use mastercoin_wire::script::{omni_class_c_script, p2pkh_script_pubkey};
use mastercoin_wire::tx::OutPoint;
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

fn flag_value_indices(args: &[String], flag: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == flag {
            out.push(i + 1);
        }
        i += 1;
    }
    out
}

/// Resolve the seed from `--seed-file` or `--seed-hex` before the
/// long-lived flag map is built, scrubbing any `--seed-hex` value
/// from the caller's `args` in place. On mainnet `--seed-hex` is
/// refused outright: a plaintext seed on `argv` is visible in
/// process listings and shell history for the whole grind, so a
/// real mainnet seed may only arrive via `--seed-file`.
/// `--seed-hex` remains available for regtest/testnet/signet and
/// bench fixtures only. Returns `None` when neither flag is present.
fn extract_seed(args: &mut [String]) -> Option<[u8; 32]> {
    let hex_values = flag_value_indices(args, "--seed-hex");
    let file_values = flag_value_indices(args, "--seed-file");
    if hex_values.len() > 1 {
        for &i in &hex_values {
            scrub_secret_string(&mut args[i]);
        }
        die("duplicate flag '--seed-hex'");
    }
    if file_values.len() > 1 {
        die("duplicate flag '--seed-file'");
    }
    if !hex_values.is_empty() && !file_values.is_empty() {
        scrub_secret_string(&mut args[hex_values[0]]);
        die("pass only one of --seed-file or --seed-hex");
    }
    if let Some(&i) = file_values.first() {
        let path = args[i].clone();
        return Some(read_seed_file(&path));
    }
    if let Some(&i) = hex_values.first() {
        let mainnet = flag_value_indices(args, "--network")
            .first()
            .map(|&n| args[n] == "mainnet")
            .unwrap_or(false);
        if mainnet {
            scrub_secret_string(&mut args[i]);
            die(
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

/// Strictly parse `--key value` pairs against an explicit allowlist, refusing
/// unknown/typoed flags, duplicate flags, or dangling tokens before any lock
/// state is touched.
fn parse_strict_flags<'a>(
    args: &'a [String],
    allowed: &[&str],
) -> BTreeMap<&'a str, &'a str> {
    if args.len() % 2 != 0 {
        die(&format!(
            "dangling CLI argument '{}' (expected --flag <value> pairs)",
            args.last().map(String::as_str).unwrap_or("")
        ));
    }
    let mut out = BTreeMap::new();
    for pair in args.chunks_exact(2) {
        let key = pair[0].as_str();
        let val = pair[1].as_str();
        if !key.starts_with("--") || !allowed.contains(&key) {
            die(&format!(
                "unknown or unsupported flag '{key}' (allowed: {})",
                allowed.join(", ")
            ));
        }
        if out.insert(key, val).is_some() {
            die(&format!("duplicate flag '{key}'"));
        }
    }
    out
}

fn req_flag<'a>(flags: &BTreeMap<&'a str, &'a str>, key: &str) -> &'a str {
    flags
        .get(key)
        .copied()
        .unwrap_or_else(|| die(&format!("missing required flag {key}")))
}

fn parse_network(s: &str) -> Network {
    match s {
        "regtest" => Network::Regtest,
        "testnet" | "signet" => Network::Testnet,
        "mainnet" => Network::Mainnet,
        other => die(&format!(
            "unsupported --network '{other}' (expected regtest|testnet|signet|mainnet)"
        )),
    }
}

fn parse_schedule(s: &str) -> (&'static str, ThresholdSchedule, SecurityProfile) {
    match s {
        "rehearsal56" => (
            "rehearsal56",
            ThresholdSchedule::rehearsal_56(),
            SecurityProfile::Bits80,
        ),
        "bits80" => (
            "bits80",
            ThresholdSchedule::from_profile(SecurityProfile::Bits80),
            SecurityProfile::Bits80,
        ),
        "bits88" => (
            "bits88",
            ThresholdSchedule::from_profile(SecurityProfile::Bits88),
            SecurityProfile::Bits88,
        ),
        "bits95" => (
            "bits95",
            ThresholdSchedule::from_profile(SecurityProfile::Bits95),
            SecurityProfile::Bits95,
        ),
        "bits96" => (
            "bits96",
            ThresholdSchedule::from_profile(SecurityProfile::Bits96),
            SecurityProfile::Bits96,
        ),
        other => die(&format!(
            "unsupported --profile '{other}' (expected rehearsal56|bits80|bits88|bits95|bits96)"
        )),
    }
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
    // path that creates a lock's SingleUseStore registry); strip it before the
    // value-taking flag parser runs. Without it, lock-info opens the existing
    // registry and refuses a missing one, so lock-info can never silently
    // resurrect a deleted (possibly burned) registry.
    let create_registry = args.iter().any(|a| a == "--create-lock-registry");
    // Resolve (and, for --seed-hex, scrub) the seed first: on mainnet
    // --seed-hex is refused here, before any registry is touched.
    let mut seed =
        extract_seed(args).unwrap_or_else(|| die("missing required flag --seed-file (or --seed-hex off mainnet)"));
    let filtered: Vec<String> = args
        .iter()
        .filter(|a| a.as_str() != "--create-lock-registry")
        .cloned()
        .collect();
    let flags = parse_strict_flags(
        &filtered,
        &["--seed-hex", "--seed-file", "--network", "--profile"],
    );
    let net_str = req_flag(&flags, "--network");
    let net = parse_network(net_str);
    let (prof_name, schedule, _) = parse_schedule(req_flag(&flags, "--profile"));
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
    // `--enable-mainnet` is a valueless explicit opt-in switch (the
    // mainnet guard also demands the typed `--mainnet-confirmation`);
    // strip it before the value-taking flag parser runs, refusing
    // duplicates. Mainnet stays refused by default: without this
    // switch and the exact confirmation phrase, the guard below dies
    // in Phase 1, before the lock is burned.
    let enable_mainnet_count = args.iter().filter(|a| a.as_str() == "--enable-mainnet").count();
    if enable_mainnet_count > 1 {
        die("duplicate flag '--enable-mainnet'");
    }
    let enable_mainnet = enable_mainnet_count == 1;
    let accept_undersized_count = args
        .iter()
        .filter(|a| a.as_str() == "--accept-undersized-max-trials")
        .count();
    if accept_undersized_count > 1 {
        die("duplicate flag '--accept-undersized-max-trials'");
    }
    let accept_undersized_max_trials = accept_undersized_count == 1;
    // Resolve (and, for --seed-hex, scrub) the seed before cloning
    // `args` into the long-lived flag map: on mainnet --seed-hex is
    // refused here, before any lock state is touched.
    let mut seed =
        extract_seed(args).unwrap_or_else(|| die("missing required flag --seed-file (or --seed-hex off mainnet)"));
    let filtered: Vec<String> = args
        .iter()
        .filter(|a| {
            a.as_str() != "--enable-mainnet" && a.as_str() != "--accept-undersized-max-trials"
        })
        .cloned()
        .collect();
    let flags = parse_strict_flags(
        &filtered,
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
    );

    // --- Phase 1: Complete ALL stateless input & path validation BEFORE burning the lock ---
    let net_str = req_flag(&flags, "--network");
    let net = parse_network(net_str);

    let (prof_name, schedule, lock_profile) = parse_schedule(req_flag(&flags, "--profile"));
    let hit_out_path = PathBuf::from(req_flag(&flags, "--hit-out"));

    let prev_txid = req_flag(&flags, "--prev-txid");
    let prev_vout: u32 = req_flag(&flags, "--prev-vout")
        .parse()
        .unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("invalid --prev-vout: {e}"));
        });
    let prev_sats: u64 = req_flag(&flags, "--prev-sats")
        .parse()
        .unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("invalid --prev-sats: {e}"));
        });
    let prevout = OutPoint::from_display_hex(prev_txid, prev_vout).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("invalid --prev-txid: {e}"));
    });

    let recipient_addr = req_flag(&flags, "--recipient");
    let recipient_spk = validate_addr_for_network(recipient_addr, net, Some(&mut seed));
    let recipient_sats: u64 = req_flag(&flags, "--recipient-sats")
        .parse()
        .unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("invalid --recipient-sats: {e}"));
        });
    if recipient_sats == 0 {
        zeroize_seed(&mut seed);
        die("--recipient-sats must be greater than zero");
    }

    let change = match (flags.get("--change").copied(), flags.get("--change-sats").copied()) {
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

    let max_trials: u64 = flags
        .get("--max-trials")
        .copied()
        .unwrap_or("100000")
        .parse()
        .unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("invalid --max-trials: {e}"));
        });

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
            confirmation: flags.get("--mainnet-confirmation").copied(),
            recipient_script_pubkey: &recipient_spk,
            change_script_pubkey: change.as_ref().map(|c| c.0.as_slice()),
            lock_script_pubkey: None,
            prev_sats,
            recipient_sats,
            change_sats: change.as_ref().map(|c| c.1).unwrap_or(0),
            max_trials: Some(max_trials),
            accept_undersized_max_trials,
        },
        None,
    )
    .unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("{e}"));
    });

    let omni_payload = hex::decode(req_flag(&flags, "--omni-payload-hex")).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("invalid --omni-payload-hex: {e}"));
    });
    // Pre-validate Omni Class C OP_RETURN framing length before touching lock state.
    let _ = omni_class_c_script(&omni_payload, true).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("invalid --omni-payload-hex for Class C OP_RETURN: {e}"));
    });

    let mtp: u32 = req_flag(&flags, "--mtp").parse().unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("invalid --mtp: {e}"));
    });
    // Pre-validate BIP 113 timestamp-form MTP floor before touching lock state.
    let _ = nonce_at(mtp, 0).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("invalid --mtp {mtp}: {e}"));
    });

    let mem_params = PqsbParams::new(lock_profile, net).unwrap_or_else(|e| {
        zeroize_seed(&mut seed);
        die(&format!("invalid params: {e}"));
    });

    // Verify --hit-out path is openable/writable *without* truncating any existing file yet
    // (so a refused replay attempt never clobbers an earlier saved hit record, and a missing
    // parent directory fails cleanly before burning the lock).
    let mut hit_file = OpenOptions::new()
        .create(true)
        .write(true)
        .open(&hit_out_path)
        .unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("--hit-out path '{}' is not writable: {e}", hit_out_path.display()));
        });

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
                confirmation: flags.get("--mainnet-confirmation").copied(),
                recipient_script_pubkey: &recipient_spk,
                change_script_pubkey: change.as_ref().map(|c| c.0.as_slice()),
                lock_script_pubkey: Some(preburn_pub_lock.wrapper.script_pubkey.as_slice()),
                prev_sats,
                recipient_sats,
                change_sats: change.as_ref().map(|c| c.1).unwrap_or(0),
                max_trials: Some(max_trials),
                accept_undersized_max_trials,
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
    if net == Network::Mainnet {
        // Existing-registry half of the mainnet guard: the registry
        // must already exist (created at lock creation). Checked here,
        // after the co-signer pubkey is known and strictly before the
        // burn; open_lock_registry below enforces the same rule for
        // every network by never creating on the spend path.
        let registry_path = lock_registry_path(&cosigner_pubkey)
            .unwrap_or_else(|e| die(&format!("lock registry path failed: {e}")));
        validate_existing_lock_registry(registry_path.exists())
            .unwrap_or_else(|e| die(&format!("{e}")));
    }
    let registry = open_lock_registry(cosigner_pubkey)
        .unwrap_or_else(|e| die(&format!("one-time lock guard refused spend: {e}")));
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

    // Flush-before-cleanup rule: synchronously truncate, write & fsync hit record before assembling or exiting.
    {
        let hit_json = format!(
            "{{\"prevout\":\"{prev_txid}:{prev_vout}\",\"profile\":\"{prof_name}\",\"locktime\":{},\"sequence\":{},\"trials\":{},\"mu\":{}}}\n",
            hit.nonce.locktime, hit.nonce.sequence_vin0, hit.trials, hit.selection.mu
        );
        hit_file
            .set_len(0)
            .and_then(|()| hit_file.seek(SeekFrom::Start(0)))
            .unwrap_or_else(|e| die(&format!("failed to rewind --hit-out: {e}")));
        persist_hit_record(&mut hit_file, hit_json.as_bytes())
            .unwrap_or_else(|e| die(&format!("failed to flush --hit-out: {e}")));
        hit_file
            .sync_all()
            .unwrap_or_else(|e| die(&format!("failed to fsync --hit-out: {e}")));
    }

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
    println!("  \"tx_hex\": \"{}\"", hex::encode(&raw_bytes));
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
    let bench_seed = extract_seed(args);
    let flags = parse_strict_flags(args, &["--profile", "--trials", "--seed-hex", "--seed-file"]);
    let (prof_name, schedule, _) =
        parse_schedule(flags.get("--profile").copied().unwrap_or("bits80"));
    let trials: u64 = flags
        .get("--trials")
        .copied()
        .unwrap_or("2000")
        .parse()
        .unwrap_or_else(|e| die(&format!("invalid --trials: {e}")));
    if trials == 0 || trials > 10_000_000 {
        die("--trials must be in 1..=10000000");
    }
    // Bench runs on regtest only; an explicit --seed-file/--seed-hex
    // was already resolved (and scrubbed) by extract_seed above.
    let _ = flags.get("--seed-hex").copied();
    let _ = flags.get("--seed-file").copied();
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

fn main() {
    eprintln!("{SECURITY_BANNER}");
    let mut args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        die(&format!(
            "usage: mastercoin-pqsb <lock-info|spend-class-c|grind-bench> [flags...] \
             (mainnet spend-class-c additionally requires --enable-mainnet and \
             --mainnet-confirmation '{MAINNET_CONFIRMATION_PHRASE}'; this CLI never broadcasts)"
        ));
    }
    // Clone the subcommand so the seed-scrubbing `&mut` borrows of
    // the remaining args do not conflict with it.
    let subcommand = args[1].clone();
    match subcommand.as_str() {
        "lock-info" => cmd_lock_info(&mut args[2..]),
        "spend-class-c" => cmd_spend_class_c(&mut args[2..]),
        "grind-bench" => cmd_grind_bench(&mut args[2..]),
        other => die(&format!(
            "unknown subcommand '{other}' (expected lock-info, spend-class-c, or grind-bench)"
        )),
    }
}
