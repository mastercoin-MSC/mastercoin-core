//! Generate supply-check public views for the regtest-style scenario
//! in SUPPLY-CHECK.md section 6 (peg in, transfer, exit) and for the
//! negative under-backed variant. Synthetic keys only; no live system.
//!
//! USAGE:
//!   cargo run --example supply_scenario -- positive > pass.view
//!   cargo run --example supply_scenario -- negative > fail.view
//!   cargo run --bin mastercoin-supply-check -- pass.view   # PASS, exit 0
//!   cargo run --bin mastercoin-supply-check -- fail.view   # FAIL, exit 1

use mastercoin_shielded::supply_check::harness::{build_negative_scenario, build_positive_scenario};
use mastercoin_shielded::supply_check::render_public_view;

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "positive".to_string());
    let sc = match mode.as_str() {
        "positive" => build_positive_scenario(),
        "negative" => build_negative_scenario(),
        other => {
            eprintln!("unknown mode '{other}' (expected positive|negative)");
            std::process::exit(2);
        }
    };
    eprintln!("# scenario: {}", sc.description);
    print!("{}", render_public_view(&sc.view));
}
