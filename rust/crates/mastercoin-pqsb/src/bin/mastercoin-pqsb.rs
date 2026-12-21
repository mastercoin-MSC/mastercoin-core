//! `mastercoin-pqsb` — clean-room `PQSB-SegWit` (`P2SH-P2WSH`) CLI for
//! Gate 1 regtest verification and Signet rehearsal (issue #65).
//!
//! SECURITY NOTICE (`doc/mastercoin/PQSB-SEGWIT-DESIGN.md` §0):
//! PQSB-SegWit provides **80-96 bits of classical forgery resistance while a
//! spend is unconfirmed in the mempool** (~150-bit classical security at rest).
//! Config A QSB remains Mastercoin's high-assurance treasury line.
//! Mainnet spending is disabled in this prototype CLI.

use std::collections::BTreeMap;
use std::env;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom};
use std::path::PathBuf;
use std::process;

use mastercoin_pqsb::script::count_ops;
use mastercoin_pqsb::template::validate_recipient_address;
use mastercoin_pqsb::{
    build_class_c_template, burn_lock_once, create_lock_registry, finalize_segwit_spend,
    grind_segwit_transaction, lock_registry_path, nonce_at, open_lock_registry,
    persist_hit_record, verify_segwit_spend, ClassCTemplateArgs, OneTimeLock, PqsbParams,
    SecurityProfile, SegwitKeyMaterial, SegwitProver, ThresholdSchedule,
};
use mastercoin_wire::hex;
use mastercoin_wire::script::omni_class_c_script;
use mastercoin_wire::tx::OutPoint;
use mastercoin_wire::Network;

const SECURITY_BANNER: &str =
    "[PQSB-SegWit NOTICE] 80-96-bit classical in-flight mempool window (~150-bit at rest); Config A QSB remains Mastercoin's high-assurance treasury line.";

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    process::exit(1);
}

fn zeroize_seed(seed: &mut [u8; 32]) {
    for b in seed {
        // SAFETY: `b` is a valid, aligned mutable reference to `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn parse_seed32(hex_str: &str) -> [u8; 32] {
    let mut bytes =
        hex::decode(hex_str).unwrap_or_else(|e| die(&format!("invalid --seed-hex: {e}")));
    if bytes.len() != 32 {
        die(&format!(
            "--seed-hex must decode to 32 bytes, got {}",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    for b in &mut bytes {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    out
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

fn validate_addr_for_network(addr: &str, net: Network) -> Vec<u8> {
    // Network enforcement lives in the library validator (it reads
    // `parsed.network` against the active chain); the CLI must not re-derive
    // or skip it.
    validate_recipient_address(addr, net)
        .unwrap_or_else(|e| die(&format!("invalid classical address '{addr}': {e}")))
}

fn cmd_lock_info(args: &[String]) {
    // `--create-lock-registry` is a valueless explicit-create switch (the only
    // path that creates a lock's SingleUseStore registry); strip it before the
    // value-taking flag parser runs. Without it, lock-info opens the existing
    // registry and refuses a missing one, so lock-info can never silently
    // resurrect a deleted (possibly burned) registry.
    let create_registry = args.iter().any(|a| a == "--create-lock-registry");
    let filtered: Vec<String> = args
        .iter()
        .filter(|a| a.as_str() != "--create-lock-registry")
        .cloned()
        .collect();
    let flags = parse_strict_flags(&filtered, &["--seed-hex", "--network", "--profile"]);
    let mut seed = parse_seed32(req_flag(&flags, "--seed-hex"));
    let net_str = req_flag(&flags, "--network");
    let net = parse_network(net_str);
    let (prof_name, schedule, _) = parse_schedule(req_flag(&flags, "--profile"));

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

fn cmd_spend_class_c(args: &[String]) {
    let flags = parse_strict_flags(
        args,
        &[
            "--seed-hex",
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
        ],
    );

    // --- Phase 1: Complete ALL stateless input & path validation BEFORE burning the lock ---
    let net_str = req_flag(&flags, "--network");
    let net = parse_network(net_str);
    if net == Network::Mainnet {
        die("mainnet spending is disabled in this prototype CLI; Config A QSB remains the treasury line");
    }

    let mut seed = parse_seed32(req_flag(&flags, "--seed-hex"));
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
    let recipient_spk = validate_addr_for_network(recipient_addr, net);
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
            let c_spk = validate_addr_for_network(c_addr, net);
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

    let max_trials: u64 = flags
        .get("--max-trials")
        .copied()
        .unwrap_or("100000")
        .parse()
        .unwrap_or_else(|e| {
            zeroize_seed(&mut seed);
            die(&format!("invalid --max-trials: {e}"));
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

fn main() {
    eprintln!("{SECURITY_BANNER}");
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        die("usage: mastercoin-pqsb <lock-info|spend-class-c> [flags...]");
    }
    match args[1].as_str() {
        "lock-info" => cmd_lock_info(&args[2..]),
        "spend-class-c" => cmd_spend_class_c(&args[2..]),
        other => die(&format!(
            "unknown subcommand '{other}' (expected lock-info or spend-class-c)"
        )),
    }
}
