//! User CLI for private MSC transfers (spec section 5 surface).
//! Builds raw transactions only; it never broadcasts and never
//! prints seeds or private keys. Secrets never come from argv.
use std::path::PathBuf;
use std::process::exit;

use mastercoin_private_sender::*;
use mastercoin_wire::hex;

fn fail(msg: String) -> ! { eprintln!("error: {msg}"); exit(1) }
fn main() {
    if let Err(e) = run(std::env::args().skip(1).collect()) { fail(e); }
}
fn get(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}
fn req(args: &[String], flag: &str) -> SResult<String> { get(args, flag).ok_or(format!("missing {flag}")) }
fn run(args: Vec<String>) -> SResult<()> {
    let cmd = args.first().cloned().unwrap_or_default();
    let rest = &args[1.min(args.len())..];
    match cmd.as_str() {
        "pq-shielded-keygen" => {
            let net = parse_network(&req(rest, "--network")?)?;
            let path = PathBuf::from(req(rest, "--wallet")?);
            if path.exists() { return Err("wallet file already exists; refusing to overwrite".into()); }
            let w = Wallet::generate(net); w.save(&path)?;
            println!("private_address={}", w.private_address());
            println!("shield_address={}", w.shield_address()?);
            println!("carrier_address={}", w.carrier_address()?);
        }
        "pq-shielded-receive" => {
            let w = Wallet::load(&PathBuf::from(req(rest, "--wallet")?))?;
            if let Some(n) = get(rest, "--network") { if parse_network(&n)? != w.network { return Err("network does not match wallet".into()); } }
            println!("private_address={}", w.private_address());
        }
        "pq-shielded-send" | "send" => return send(args, cmd == "send"),
        "pq-shielded-import-note" => {
            let path = PathBuf::from(req(rest, "--wallet")?);
            let mut w = Wallet::load(&path)?;
            let text = std::fs::read_to_string(req(rest, "--packet")?).map_err(|e| e.to_string())?;
            w.import_packet(&text)?; w.save(&path)?;
            println!("imported");
        }
        "pq-shielded-notes" => {
            let w = Wallet::load(&PathBuf::from(req(rest, "--wallet")?))?;
            for n in &w.notes { println!("asset={} amount={} leaf={} spent={}", n.asset, n.amount, n.leaf, n.spent); }
        }
        "pq-shielded-sync" => {
            let path = PathBuf::from(req(rest, "--wallet")?);
            let mut w = Wallet::load(&path)?;
            let wal_path = PathBuf::from(req(rest, "--wal")?);
            let wal_raw = std::fs::read(&wal_path).map_err(|e| format!("read wal: {e}"))?;
            // Accept either raw binary WAL bytes or hex-encoded privatepool-*.dat lines.
            let wal_bytes = if let Ok(s) = std::str::from_utf8(&wal_raw) {
                let trimmed = s.trim();
                if trimmed == "-" || trimmed.is_empty() {
                    Vec::new()
                } else if trimmed.len() % 2 == 0 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                    hex::decode(trimmed).map_err(|_| "bad WAL hex")?
                } else {
                    wal_raw
                }
            } else {
                wal_raw
            };
            let summary = w.sync_from_wal(&wal_bytes)?;
            w.save(&path)?;
            println!(
                "synced leaves={} unspent_notes={} newly_spent={} exit_only_mode={} terminal_drain_mode={}",
                summary.leaf_count,
                summary.unspent_notes,
                summary.newly_marked_spent,
                summary.exit_only_mode,
                summary.terminal_drain_mode,
            );
        }
        "pq-shielded-drain-exit" => {
            let path = PathBuf::from(req(rest, "--wallet")?);
            let mut w = Wallet::load(&path)?;
            if let Some(n) = get(rest, "--network") {
                if parse_network(&n)? != w.network {
                    return Err("network does not match wallet".into());
                }
            }
            let asset: u32 = get(rest, "--asset").unwrap_or_else(|| "1".into()).parse().map_err(|_| "bad --asset")?;
            let to = parse_pubkey33(&req(rest, "--unshield-to")?)?;
            let rate: u64 = get(rest, "--fee-rate").unwrap_or_else(|| "2".into()).parse().map_err(|_| "bad --fee-rate")?;
            let utxo_text = std::fs::read_to_string(req(rest, "--utxos")?).map_err(|e| e.to_string())?;
            let mut utxos: Vec<CarrierUtxo> = utxo_text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(parse_utxo)
                .collect::<SResult<Vec<_>>>()?;
            let batches = w.prepare_full_drain_unshields(asset, to)?;
            let mut out = String::new();
            let key = w.btc_key()?;
            for (idx, p) in batches.iter().enumerate() {
                let wire = wire_of(w.network, &p.pt);
                let (commit, reveal, used) = build_carrier_txs(&wire, &utxos, &key, rate)?;
                utxos.drain(..used);
                // Chain commit change (vout 1) and reveal change (vout 0) for subsequent batches.
                if commit.outputs.len() > 1 && commit.outputs[1].value > 0 {
                    utxos.push(CarrierUtxo {
                        outpoint: mastercoin_wire::tx::OutPoint { txid: commit.txid_bytes(), vout: 1 },
                        sats: commit.outputs[1].value,
                    });
                }
                if !reveal.outputs.is_empty() && reveal.outputs[0].value > 0 {
                    utxos.push(CarrierUtxo {
                        outpoint: mastercoin_wire::tx::OutPoint { txid: reveal.txid_bytes(), vout: 0 },
                        sats: reveal.outputs[0].value,
                    });
                }
                out.push_str(&format!(
                    "batch={} delta={} commit_tx={}\nbatch={} delta={} reveal_tx={}\n",
                    idx,
                    p.pt.statement.delta_amount,
                    hex::encode(&commit.serialize()),
                    idx,
                    p.pt.statement.delta_amount,
                    hex::encode(&reveal.serialize()),
                ));
                w.apply_prepared(p);
            }
            if let Some(f) = get(rest, "--out-tx") {
                std::fs::write(f, &out).map_err(|e| e.to_string())?;
            }
            w.save(&path)?;
            eprintln!("drain_batches={} total_remaining_unspent={}", batches.len(), w.unspent_balance(asset));
            print!("{out}");
        }
        _ => {
            eprintln!("usage:\n  pq-shielded-keygen --network <signet|regtest|testnet> --wallet <path>\n  pq-shielded-receive --wallet <path>\n  pq-shielded-send (alias: send --private) --wallet <path> --asset 1 --amount <base units> \\\n    (--shield [--to <private address>] | --to <private address> | --unshield-to <pubkey33 hex>) \\\n    --utxos <file of txid:vout:satoshis lines> [--change <btc address>] [--fee-rate <sat/vb>] [--out <packet> ] [--out-tx <file>]\n  pq-shielded-sync --wallet <path> --wal <privatepool-wal-file>\n  pq-shielded-drain-exit --wallet <path> --asset 1 --unshield-to <pubkey33 hex> --utxos <file> [--fee-rate <sat/vb>] [--out-tx <file>]\n  pq-shielded-import-note --wallet <path> --packet <file>\n  pq-shielded-notes --wallet <path>\nMainnet is refused. The raw transaction is printed, never broadcast.");
            exit(2);
        }
    }
    Ok(())
}
fn send(args: Vec<String>, via_alias: bool) -> SResult<()> {
    let rest = &args[1..];
    if via_alias && !rest.iter().any(|a| a == "--private") { return Err("alias form is: send --private ...".into()); }
    let path = PathBuf::from(req(rest, "--wallet")?);
    let mut w = Wallet::load(&path)?;
    if let Some(n) = get(rest, "--network") { if parse_network(&n)? != w.network { return Err("network does not match wallet".into()); } }
    let asset: u32 = get(rest, "--asset").unwrap_or_else(|| "1".into()).parse().map_err(|_| "bad --asset")?;
    let amount: u64 = req(rest, "--amount")?.parse().map_err(|_| "bad --amount (base units)")?;
    let shield = rest.iter().any(|a| a == "--shield");
    let p = if shield {
        let to = get(rest, "--to").map(|a| decode_recipient(w.network, &a)).transpose()?;
        w.prepare_shield(asset, amount, to)?
    } else if let Some(pk) = get(rest, "--unshield-to") {
        w.prepare_unshield(asset, amount, parse_pubkey33(&pk)?)?
    } else {
        w.prepare_transfer(asset, amount, decode_recipient(w.network, &req(rest, "--to")?)?)?
    };
    let wire = wire_of(w.network, &p.pt);
    let utxo_text = std::fs::read_to_string(req(rest, "--utxos")?).map_err(|e| e.to_string())?;
    let utxos: Vec<CarrierUtxo> = utxo_text.lines().filter(|l| !l.trim().is_empty()).map(parse_utxo).collect::<SResult<Vec<_>>>()?;
    if get(rest, "--change").is_some() {
        return Err("--change is no longer supported: carrier change returns to the wallet funding script".into());
    }
    let rate: u64 = get(rest, "--fee-rate").unwrap_or_else(|| "2".into()).parse().map_err(|_| "bad --fee-rate")?;
    let (commit, reveal, used) = build_carrier_txs(&wire, &utxos, &w.btc_key()?, rate)?;
    let tx_hex = format!("commit_tx={}\nreveal_tx={}\n",
                         hex::encode(&commit.serialize()), hex::encode(&reveal.serialize()));
    if let Some(f) = get(rest, "--out-tx") { std::fs::write(f, &tx_hex).map_err(|e| e.to_string())?; }
    if let Some(f) = get(rest, "--out") { std::fs::write(f, w.packet(&p)?).map_err(|e| e.to_string())?; }
    w.apply_prepared(&p); w.save(&path)?;
    eprintln!("consumed_utxos={used} wire_bytes={} commit_txid={} reveal_txid={} (not broadcast; send commit first, wait for confirmation, then reveal)",
              wire.len(), commit.txid_hex(), reveal.txid_hex());
    print!("{tx_hex}");
    Ok(())
}
