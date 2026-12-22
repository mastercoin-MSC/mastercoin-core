//! `mastercoin-stark-rehearsal` — offline Signet rehearsal CLI for
//! the Plonky3 private-transfer engine (issue #751).
//!
//! Subcommands: `keygen`, `prove`, `verify`, `rehearse`. The tool
//! never connects to a node, never broadcasts, never prints a
//! secret key, and refuses `--network mainnet` outright: mainnet
//! private transfers stay disabled. Rehearsal only; nothing here
//! activates anything. Exit codes: 0 success / ACCEPT, 1 refusal
//! or proving failure, 2 usage / IO / parse error.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
use std::process;

use mastercoin_ledger_core::{LedgerError, LedgerNetwork, MAX_STARK_PROOF_BYTES};
use mastercoin_stark::rehearsal::{
    bytes_to_hex, decode_statement, decode_witness, encode_statement, hex_to_32, network_name,
    parse_network_name, run_rehearsal,
};
use mastercoin_stark::{encode_private_address, keypair_from_seed, prove_private_transfer, verify_stark_proof};

struct CliError {
    code: i32,
    msg: String,
}

fn usage(msg: impl Into<String>) -> CliError {
    CliError { code: 2, msg: msg.into() }
}

fn fail(msg: impl Into<String>) -> CliError {
    CliError { code: 1, msg: msg.into() }
}

const USAGE: &str = "\
mastercoin-stark-rehearsal — offline Plonky3 STARK Signet rehearsal (no node, no broadcast)

Usage:
  mastercoin-stark-rehearsal keygen --network <signet|regtest|testnet> [--seed-file <file>]
  mastercoin-stark-rehearsal prove --network <...> --witness <file> --proof-out <file> --public-inputs-out <file>
  mastercoin-stark-rehearsal verify --network <...> --proof <file> --public-inputs <file>
  mastercoin-stark-rehearsal rehearse [--network <...>]   (default: signet)

keygen derives a keypair from a 32-byte seed (seed file: 64 hex chars or
32 raw bytes; otherwise stdin hex) and prints the private address only —
the secret key is never printed. prove reads a key=value witness file
(SECRET: it holds spending keys), writes raw proof bytes plus the
statement/public-inputs file, and prints the proof size. verify prints
ACCEPT, or REFUSED with the reason, exiting non-zero on refusal.
rehearse runs a local end-to-end dry run: honest transfer, then flipped
proof byte, wrong-network replay, and oversized proof refusals.
--network mainnet is refused outright; mainnet stays disabled.
Witness/statement format: one key=value per line, '#' comments allowed;
see mastercoin_stark::rehearsal and doc/mastercoin/STARK-SIGNET-REHEARSAL-CLI.md.
";

/// Parse `--flag value` pairs against an allowlist (pqsb CLI pattern).
fn parse_flags<'a>(
    args: &'a [String],
    allowed: &[&str],
) -> Result<BTreeMap<&'a str, &'a str>, CliError> {
    if args.len() % 2 != 0 {
        return Err(usage(format!(
            "dangling argument '{}' (expected --flag <value> pairs)",
            args.last().map(String::as_str).unwrap_or("")
        )));
    }
    let mut out = BTreeMap::new();
    for pair in args.chunks_exact(2) {
        let (key, val) = (pair[0].as_str(), pair[1].as_str());
        if !allowed.contains(&key) {
            return Err(usage(format!(
                "unknown or unsupported flag '{key}' (allowed: {})",
                allowed.join(", ")
            )));
        }
        if out.insert(key, val).is_some() {
            return Err(usage(format!("duplicate flag '{key}'")));
        }
    }
    Ok(out)
}

fn req_flag<'a>(flags: &BTreeMap<&'a str, &'a str>, key: &str) -> Result<&'a str, CliError> {
    flags
        .get(key)
        .copied()
        .ok_or_else(|| usage(format!("missing required flag {key}")))
}

fn net_flag(flags: &BTreeMap<&str, &str>) -> Result<LedgerNetwork, CliError> {
    parse_network_name(req_flag(flags, "--network")?).map_err(|e| usage(e.0))
}

/// Cap for witness/statement text files (a few KiB honestly).
const MAX_TEXT_BYTES: usize = 1 << 20;
/// Cap for seed material (64 hex chars or 32 raw bytes honestly).
const MAX_SEED_BYTES: usize = 4096;

/// Read at most `cap + 1` bytes, so an oversized or special
/// file (`/dev/zero`) can never force an unbounded allocation
/// before a cap check runs (B-3). A result longer than `cap`
/// means "too large"; the caller decides how to report it.
fn read_capped(path: &str, what: &str, cap: usize) -> Result<Vec<u8>, CliError> {
    let file =
        fs::File::open(path).map_err(|e| usage(format!("cannot read {what} '{path}': {e}")))?;
    let mut buf = Vec::new();
    file.take(cap as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| usage(format!("cannot read {what} '{path}': {e}")))?;
    Ok(buf)
}

fn read_text(path: &str, what: &str) -> Result<String, CliError> {
    let bytes = read_capped(path, what, MAX_TEXT_BYTES)?;
    if bytes.len() > MAX_TEXT_BYTES {
        return Err(usage(format!(
            "{what} '{path}' exceeds {MAX_TEXT_BYTES} bytes"
        )));
    }
    String::from_utf8(bytes)
        .map_err(|_| usage(format!("{what} '{path}' is not valid UTF-8")))
}

fn read_bytes(path: &str, what: &str) -> Result<Vec<u8>, CliError> {
    read_capped(path, what, MAX_STARK_PROOF_BYTES)
}

/// Overwrite secret bytes so the stores survive optimization:
/// plain `*b = 0` on a dead buffer is dead-store-eliminated
/// under LTO (B-3).
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a live, aligned `u8` in `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn write_file(path: &str, data: &[u8], what: &str) -> Result<(), CliError> {
    fs::write(path, data).map_err(|e| usage(format!("cannot write {what} '{path}': {e}")))
}

/// Seed bytes from `--seed-file` or stdin hex. Secrets are
/// never accepted on `argv` (spec §5): there is no `--seed-hex`
/// flag, because `argv` leaks via process listings and shell
/// history (B-3). Error messages report lengths only, never
/// seed material; intermediate buffers are zeroized.
fn load_seed(flags: &BTreeMap<&str, &str>) -> Result<[u8; 32], CliError> {
    if flags.contains_key("--seed-hex") {
        return Err(usage(
            "--seed-hex is refused: secrets must not appear on the command line \
             (visible in process listings and shell history); use --seed-file or stdin",
        ));
    }
    if let Some(path) = flags.get("--seed-file") {
        let mut raw = read_capped(path, "seed file", MAX_SEED_BYTES)?;
        let result = (|| {
            if raw.len() > MAX_SEED_BYTES {
                return Err(usage(format!(
                    "seed file exceeds {MAX_SEED_BYTES} bytes"
                )));
            }
            if let Ok(text) = std::str::from_utf8(&raw) {
                let t = text.trim();
                if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return hex_to_32(t)
                        .map_err(|e| usage(format!("invalid seed file hex: {}", e.0)));
                }
            }
            if raw.len() == 32 {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&raw);
                return Ok(seed);
            }
            Err(usage(format!(
                "seed file must hold 64 hex chars or 32 raw bytes, got {} bytes",
                raw.len()
            )))
        })();
        zeroize_bytes(&mut raw);
        return result;
    }
    let mut raw = Vec::new();
    std::io::stdin()
        .take(MAX_SEED_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| usage(format!("cannot read seed hex from stdin: {e}")))?;
    let result = (|| {
        if raw.len() > MAX_SEED_BYTES {
            return Err(usage(format!(
                "seed hex on stdin exceeds {MAX_SEED_BYTES} bytes"
            )));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| usage("seed hex on stdin is not valid UTF-8"))?;
        hex_to_32(text.trim()).map_err(|e| usage(format!("invalid seed hex on stdin: {}", e.0)))
    })();
    zeroize_bytes(&mut raw);
    result
}

fn cmd_keygen(args: &[String]) -> Result<i32, CliError> {
    // `--seed-hex` stays in the allowlist only so `load_seed`
    // can refuse it by name (spec §5); it is never honored.
    let flags = parse_flags(args, &["--network", "--seed-file", "--seed-hex"])?;
    let network = net_flag(&flags)?;
    let mut seed = load_seed(&flags)?;
    // Only the public half leaves this function; the secret key is
    // derived inside keypair_from_seed and never printed.
    let (mut secret_key, pk_hash) = keypair_from_seed(network, &seed);
    zeroize_bytes(&mut seed);
    for lane in secret_key.0.iter_mut() {
        // SAFETY: `lane` is a live, aligned `u32`.
        unsafe { std::ptr::write_volatile(lane, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    println!("network: {}", network_name(network));
    println!("private_address: {}", encode_private_address(network, &pk_hash));
    println!("pk_hash: {}", bytes_to_hex(&pk_hash.to_bytes()));
    Ok(0)
}

fn cmd_prove(args: &[String]) -> Result<i32, CliError> {
    let flags = parse_flags(args, &["--network", "--witness", "--proof-out", "--public-inputs-out"])?;
    let network = net_flag(&flags)?;
    let witness_path = req_flag(&flags, "--witness")?;
    let proof_path = req_flag(&flags, "--proof-out")?;
    let inputs_path = req_flag(&flags, "--public-inputs-out")?;
    let text = read_text(witness_path, "witness file")?;
    let r = decode_witness(&text).map_err(|e| usage(format!("invalid witness file: {}", e.0)))?;
    let (statement, proof) = prove_private_transfer(
        network,
        r.asset,
        r.mode,
        r.delta_amount,
        r.bound_account,
        r.merkle_root,
        &r.witness,
    )
    .map_err(|e| fail(format!("prove refused: {e}")))?;
    write_file(proof_path, &proof, "proof file")?;
    write_file(inputs_path, encode_statement(&statement).as_bytes(), "public inputs file")?;
    println!("network: {}", network_name(network));
    println!("proof size: {} bytes (cap {})", proof.len(), MAX_STARK_PROOF_BYTES);
    println!("proof file: {proof_path}");
    println!("public inputs file: {inputs_path}");
    Ok(0)
}

fn cmd_verify(args: &[String]) -> Result<i32, CliError> {
    let flags = parse_flags(args, &["--network", "--proof", "--public-inputs"])?;
    let network = net_flag(&flags)?;
    let proof = read_bytes(req_flag(&flags, "--proof")?, "proof file")?;
    let text = read_text(req_flag(&flags, "--public-inputs")?, "public inputs file")?;
    let statement =
        decode_statement(&text).map_err(|e| usage(format!("invalid public inputs file: {}", e.0)))?;
    println!("network: {}", network_name(network));
    println!("proof size: {} bytes (cap {})", proof.len(), MAX_STARK_PROOF_BYTES);
    // `read_bytes` stopped at cap+1, so an oversized file is a
    // clean REFUSED here instead of an unbounded allocation
    // (B-3); the verifier enforces the same cap for API callers.
    if proof.len() > MAX_STARK_PROOF_BYTES {
        println!("REFUSED: {}", LedgerError::ProofTooLarge);
        return Ok(1);
    }
    match verify_stark_proof(network, &statement, &proof) {
        Ok(()) => {
            println!("ACCEPT");
            Ok(0)
        }
        Err(e) => {
            println!("REFUSED: {e}");
            Ok(1)
        }
    }
}

fn cmd_rehearse(args: &[String]) -> Result<i32, CliError> {
    let flags = parse_flags(args, &["--network"])?;
    let network = match flags.get("--network") {
        Some(name) => parse_network_name(name).map_err(|e| usage(e.0))?,
        None => LedgerNetwork::Signet,
    };
    let report = run_rehearsal(network).map_err(|e| fail(format!("rehearse failed: {}", e.0)))?;
    print!("{}", report.transcript());
    Ok(if report.all_passed() { 0 } else { 1 })
}

fn run() -> Result<i32, CliError> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        return Err(usage("missing subcommand (keygen|prove|verify|rehearse)"));
    };
    match cmd.as_str() {
        "keygen" => cmd_keygen(rest),
        "prove" => cmd_prove(rest),
        "verify" => cmd_verify(rest),
        "rehearse" => cmd_rehearse(rest),
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(0)
        }
        other => Err(usage(format!(
            "unknown subcommand '{other}' (expected keygen|prove|verify|rehearse)"
        ))),
    }
}

fn main() {
    process::exit(match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {}", e.msg);
            if e.code == 2 {
                eprintln!("\n{USAGE}");
            }
            e.code
        }
    });
}
