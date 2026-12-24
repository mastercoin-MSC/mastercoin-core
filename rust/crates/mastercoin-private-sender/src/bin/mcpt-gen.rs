//! Test helper for test/functional/omni_privatetransfer.py.
//! Thin wrapper over mastercoin-private-sender with a scenario
//! sequence (shield -> transfer -> unshield, plus three refusals).
//! Prints raw transaction hex only on stdout; never broadcasts.
use std::path::PathBuf;

use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_private_sender::*;
use mastercoin_wire::hex;

fn fail(msg: String) -> ! { eprintln!("error: {msg}"); std::process::exit(1) }
fn get(a: &[String], f: &str) -> Option<String> { a.windows(2).find(|w| w[0] == f).map(|w| w[1].clone()) }
fn main() {
    if let Err(e) = run(std::env::args().skip(1).collect()) { fail(e); }
}
fn run(args: Vec<String>) -> SResult<()> {
    let cmd = args.first().cloned().unwrap_or_default();
    let rest = &args[1.min(args.len())..];
    let state = PathBuf::from(get(rest, "--state").ok_or("missing --state")?);
    match cmd.as_str() {
        "init" => {
            if state.exists() { return Err("state already exists".into()); }
            let w = Wallet::generate(LedgerNetwork::Regtest); w.save(&state)?;
            println!("shield_address={}", w.shield_address()?);
            println!("carrier_address={}", w.carrier_address()?);
            println!("private_address={}", w.private_address());
        }
        "scenario" => {
            let name = get(rest, "--name").ok_or("missing --name")?;
            let amount: u64 = get(rest, "--amount").ok_or("missing --amount")?.parse().map_err(|_| "bad amount")?;
            let utxos_path = get(rest, "--utxos").ok_or("missing --utxos")?;
            let mut w = Wallet::load(&state)?;
            let lastwire = state.with_extension("lastwire");
            let (wire, apply) = match name.as_str() {
                "shield" => { let p = w.prepare_shield(ASSET_MSC, amount, None)?; let b = wire_of(w.network, &p.pt); w.apply_prepared(&p); (b, true) }
                "transfer" => { let p = w.prepare_transfer(ASSET_MSC, amount / 2, w.stark_keypair().1)?;
                    let b = wire_of(w.network, &p.pt); w.apply_prepared(&p); (b, true) }
                // The refusal scenarios below are Unshields on
                // purpose: an accepted Unshield credits MSC on L1,
                // so the functional test's balance-unchanged
                // assertion actually binds (an accepted Transfer
                // would move no MSC and pass it vacuously).
                "unshield" => { let p = w.prepare_unshield(ASSET_MSC, amount / 4, w.btc_key()?.compressed_pubkey())?;
                    let b = wire_of(w.network, &p.pt); std::fs::write(&lastwire, hex::encode(&b)).map_err(|e| e.to_string())?;
                    w.apply_prepared(&p); (b, true) }
                "bad-proof" => { let p = w.prepare_unshield(ASSET_MSC, amount / 4, w.btc_key()?.compressed_pubkey())?;
                    let mut b = wire_of(w.network, &p.pt); let n = b.len(); b[n - 1] ^= 1; (b, false) }
                "reused-nullifier" => { let h = std::fs::read_to_string(&lastwire).map_err(|_| "run unshield first")?;
                    (hex::decode(h.trim()).map_err(|_| "bad lastwire")?, false) }
                // An honest over-reserve Unshield cannot be proved
                // (conservation caps delta at the spent notes, which
                // are already in the pool), so this scenario edits
                // the wire delta past the pool supply; the node must
                // refuse it on its turnstile check before the FFI.
                "over-reserve-unshield" => { let p = w.prepare_unshield(ASSET_MSC, amount / 4, w.btc_key()?.compressed_pubkey())?;
                    let mut b = wire_of(w.network, &p.pt);
                    b[11..19].copy_from_slice(&(amount * 2).to_be_bytes()); (b, false) }
                other => return Err(format!("unknown scenario {other}")),
            };
            if apply { w.save(&state)?; }
            let text = std::fs::read_to_string(&utxos_path).map_err(|e| e.to_string())?;
            let lines: Vec<String> = text.lines().filter(|l| !l.trim().is_empty()).map(str::to_string).collect();
            let utxos: Vec<CarrierUtxo> = lines.iter().map(|l| parse_utxo(l)).collect::<SResult<Vec<_>>>()?;
            let (commit, reveal, used) = build_carrier_txs(&wire, &utxos, &w.btc_key()?, 2)?;
            std::fs::write(&utxos_path, lines[used..].join("\n") + "\n").map_err(|e| e.to_string())?;
            println!("commit={}", hex::encode(&commit.serialize()));
            println!("reveal={}", hex::encode(&reveal.serialize()));
        }
        _ => { eprintln!("usage: mcpt-gen init --state <file>\n       mcpt-gen scenario --state <file> --name <scenario> --amount <units> --utxos <file>"); std::process::exit(2); }
    }
    Ok(())
}
