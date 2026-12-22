//! `mastercoin-stark-rehearsal [signet|testnet|regtest] [seed-hex]`
//!
//! Runs the #751 end-to-end private-transfer rehearsal (shield ->
//! private transfer -> replay refusal -> unshield -> WAL replay)
//! and prints the verifiable transcript as JSON. Re-running with
//! the same network and seed reproduces every proof hash. Mainnet
//! is refused: Slice B activation is signet/regtest class only.

use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_stark::rehearsal::run_rehearsal;
use mastercoin_stark::sha256::sha256;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let network_arg = args.get(1).map(|s| s.as_str()).unwrap_or("signet");
    let network = match network_arg {
        "signet" => LedgerNetwork::Signet,
        "testnet" => LedgerNetwork::Testnet,
        "regtest" => LedgerNetwork::Regtest,
        "mainnet" => {
            eprintln!("mainnet is disabled in Slice B (gated behind #306 + Slice C audit)");
            std::process::exit(2);
        }
        other => {
            eprintln!("unknown network '{other}' (expected signet|testnet|regtest)");
            std::process::exit(2);
        }
    };
    let seed = match args.get(2) {
        Some(hex_seed) => parse_seed(hex_seed).unwrap_or_else(|| {
            eprintln!("seed must be 64 hex characters");
            std::process::exit(2);
        }),
        None => sha256(b"mastercoin-stark-rehearsal-v1"),
    };
    match run_rehearsal(network, seed) {
        Ok(transcript) => {
            print!("{}", transcript.to_json());
        }
        Err(e) => {
            eprintln!("rehearsal failed: {e:?}");
            std::process::exit(1);
        }
    }
}

fn parse_seed(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}
