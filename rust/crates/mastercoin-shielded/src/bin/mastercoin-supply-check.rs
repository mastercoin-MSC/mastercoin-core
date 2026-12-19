//! `mastercoin-supply-check` — read-only public supply check for
//! vaulted shielded BTC notes (see `doc/mastercoin/design/SUPPLY-CHECK.md`).
//!
//! Input is public data only, in the supply-check public view v1 text
//! format: Bitcoin chain extracts (vault UTXOs, confirmed exits) plus
//! published epoch anchors (MSC1 checkpoint payloads, quorum signer
//! pubkeys, binding leaves). The tool holds no keys, contacts no
//! operator, and mutates nothing; exit code 0 means PASS, 1 means
//! FAIL, 2 means the view could not be parsed.
//!
//! USAGE:
//!   mastercoin-supply-check <public-view-file> [--network-tag <u8>]
//!   mastercoin-supply-check - [--network-tag <u8>]   (read stdin)

use std::io::Read;
use std::process::ExitCode;

use mastercoin_shielded::supply_check::{check_supply, parse_public_view};

fn usage() -> &'static str {
    "mastercoin-supply-check — public supply check (SUPPLY-CHECK.md)\n\n\
USAGE:\n\
  mastercoin-supply-check <public-view-file> [--network-tag <u8>]\n\
  mastercoin-supply-check - [--network-tag <u8>]   (read stdin)\n"
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        eprint!("{}", usage());
        return ExitCode::from(2);
    }
    let mut path: Option<String> = None;
    let mut network_tag: u8 = 0;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--network-tag" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<u8>().ok()) {
                    Some(v) => network_tag = v,
                    None => {
                        eprintln!("error: --network-tag needs a u8 value");
                        return ExitCode::from(2);
                    }
                }
            }
            other => {
                if path.is_some() {
                    eprintln!("error: unexpected extra argument '{other}'");
                    eprint!("{}", usage());
                    return ExitCode::from(2);
                }
                path = Some(other.to_string());
            }
        }
        i += 1;
    }
    let Some(path) = path else {
        eprint!("{}", usage());
        return ExitCode::from(2);
    };
    let text = if path == "-" {
        let mut buf = String::new();
        match std::io::stdin().read_to_string(&mut buf) {
            Ok(_) => buf,
            Err(e) => {
                eprintln!("error: reading stdin: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("error: reading {path}: {e}");
                return ExitCode::from(2);
            }
        }
    };
    let view = match parse_public_view(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: invalid public view: {e}");
            return ExitCode::from(2);
        }
    };
    let report = check_supply(&view, network_tag);
    print!("{}", report.render());
    if report.passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
