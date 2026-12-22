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

use mastercoin_ledger_core::{LedgerNetwork, MAX_STARK_PROOF_BYTES};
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
  mastercoin-stark-rehearsal keygen --network <signet|regtest|testnet> [--seed-file <file> | --seed-hex <64 hex chars>]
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

fn read_text(path: &str, what: &str) -> Result<String, CliError> {
    fs::read_to_string(path).map_err(|e| usage(format!("cannot read {what} '{path}': {e}")))
}

fn read_bytes(path: &str, what: &str) -> Result<Vec<u8>, CliError> {
    fs::read(path).map_err(|e| usage(format!("cannot read {what} '{path}': {e}")))
}

fn write_file(path: &str, data: &[u8], what: &str) -> Result<(), CliError> {
    fs::write(path, data).map_err(|e| usage(format!("cannot write {what} '{path}': {e}")))
}

/// Seed bytes from `--seed-hex`, `--seed-file`, or stdin hex.
/// Error messages report lengths only, never seed material.
fn load_seed(flags: &BTreeMap<&str, &str>) -> Result<[u8; 32], CliError> {
    if flags.contains_key("--seed-hex") && flags.contains_key("--seed-file") {
        return Err(usage("pass only one of --seed-hex / --seed-file"));
    }
    if let Some(hex) = flags.get("--seed-hex") {
        return hex_to_32(hex).map_err(|e| usage(format!("invalid --seed-hex: {}", e.0)));
    }
    if let Some(path) = flags.get("--seed-file") {
        let raw = read_bytes(path, "seed file")?;
        if let Ok(text) = std::str::from_utf8(&raw) {
            let t = text.trim();
            if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
                return hex_to_32(t).map_err(|e| usage(format!("invalid seed file hex: {}", e.0)));
            }
        }
        if raw.len() == 32 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&raw);
            return Ok(seed);
        }
        return Err(usage(format!(
            "seed file must hold 64 hex chars or 32 raw bytes, got {} bytes",
            raw.len()
        )));
    }
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|e| usage(format!("cannot read seed hex from stdin: {e}")))?;
    hex_to_32(text.trim()).map_err(|e| usage(format!("invalid seed hex on stdin: {}", e.0)))
}

fn cmd_keygen(args: &[String]) -> Result<i32, CliError> {
    let flags = parse_flags(args, &["--network", "--seed-file", "--seed-hex"])?;
    let network = net_flag(&flags)?;
    let mut seed = load_seed(&flags)?;
    // Only the public half leaves this function; the secret key is
    // derived inside keypair_from_seed and never printed.
    let (_secret_key, pk_hash) = keypair_from_seed(network, &seed);
    seed.iter_mut().for_each(|b| *b = 0);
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
