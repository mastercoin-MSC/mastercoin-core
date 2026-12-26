//! User CLI for private MSC transfers (spec section 5 surface).
//! Builds raw transactions only; it never broadcasts and never
//! prints seeds or private keys. Secrets never come from argv.
use std::path::PathBuf;
use std::process::exit;

use mastercoin_ledger_core::{LedgerNetwork, PrivateDeltaMode};
use mastercoin_private_sender::batch::{
    build_self_batch, encode_batch_wire, parse_batch_spec_json, shield_auths_for_artifact,
    validate_batch_size, WalletBatchSpec, COMMIT_VBYTES, V1_TOTAL_VBYTES,
};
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
        "pq-shielded-batch-send" | "batch-send" => return batch_send(args),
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
        _ => {
            eprintln!("usage:\n  pq-shielded-keygen --network <signet|regtest|testnet> --wallet <path>\n  pq-shielded-receive --wallet <path>\n  pq-shielded-send (alias: send --private) --wallet <path> --asset 1 --amount <base units> \\\n    (--shield [--to <private address>] | --to <private address> | --unshield-to <pubkey33 hex>) \\\n    --utxos <file of txid:vout:satoshis lines> [--change <btc address>] [--fee-rate <sat/vb>] [--out <packet> ] [--out-tx <file>]\n  pq-shielded-batch-send (alias: batch-send) --wallet <path> [--network <regtest|signet|testnet>] \\\n    (--batch-size <N> [--amount <base units>] [--batch-mode <shield|transfer|unshield>] | --batch-spec <spec.json>) \\\n    [--asset 1] [--verify-only] [--forbid-foreign-sk] [--fee-rate <sat/vb>] [--utxos <file>] [--out-tx <file>]\n  pq-shielded-import-note --wallet <path> --packet <file>\n  pq-shielded-notes --wallet <path>\nMainnet is refused. Self-batches prove only the wallet's own notes (--forbid-foreign-sk, default on). The raw transaction is printed, never broadcast.");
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
fn batch_send(args: Vec<String>) -> SResult<()> {
    let rest = &args[1..];
    // Self-owned invariant: foreign spending keys are never accepted.
    // `--forbid-foreign-sk` is accepted for explicitness (it is the
    // default); any attempt to clear it from the CLI is refused.
    if rest.iter().any(|a| a == "--allow-foreign-sk" || a == "--no-forbid-foreign-sk") {
        return Err("refusing --allow-foreign-sk: self-batches may only prove the wallet's own notes (--forbid-foreign-sk)".into());
    }
    let path = PathBuf::from(req(rest, "--wallet")?);
    let w = Wallet::load(&path)?;
    if w.network == LedgerNetwork::Mainnet {
        return Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".into());
    }
    if let Some(n) = get(rest, "--network") {
        // parse_network refuses mainnet with a clear message.
        if parse_network(&n)? != w.network { return Err("network does not match wallet".into()); }
    }
    let verify_only = rest.iter().any(|a| a == "--verify-only");
    let asset_flag = get(rest, "--asset");
    let asset: u32 = asset_flag
        .as_deref()
        .unwrap_or("1")
        .parse()
        .map_err(|_| "bad --asset")?;
    let specs: Vec<WalletBatchSpec> = if let Some(spec_path) = get(rest, "--batch-spec") {
        let text = std::fs::read_to_string(&spec_path).map_err(|e| e.to_string())?;
        let (_spec_asset, mut parsed) = parse_batch_spec_json(w.network, &text)?;
        for spec in &mut parsed {
            if asset_flag.is_some() {
                spec.asset = asset;
            }
            if spec.mode == PrivateDeltaMode::Unshield && spec.unshield_to.is_none() {
                spec.unshield_to = Some(w.btc_key()?.compressed_pubkey());
            }
        }
        parsed
    } else {
        let batch_size_raw: usize = get(rest, "--batch-size")
            .unwrap_or_else(|| "1".into())
            .parse()
            .map_err(|_| "bad --batch-size")?;
        let batch_size = validate_batch_size(batch_size_raw)?;
        let amount: u64 = get(rest, "--amount")
            .unwrap_or_else(|| "1000".into())
            .parse()
            .map_err(|_| "bad --amount (base units)")?;
        let mode = match get(rest, "--batch-mode").unwrap_or_else(|| "shield".into()).as_str() {
            "shield" => PrivateDeltaMode::Shield,
            "transfer" => PrivateDeltaMode::Transfer,
            "unshield" => PrivateDeltaMode::Unshield,
            other => return Err(format!("bad --batch-mode {other}")),
        };
        let unshield_to = if mode == PrivateDeltaMode::Unshield {
            Some(w.btc_key()?.compressed_pubkey())
        } else { None };
        (0..batch_size).map(|_| WalletBatchSpec {
            mode,
            asset,
            amount,
            to_pk: None,
            unshield_to,
        }).collect()
    };
    let mut request = w.build_self_batch_request(&specs)?;
    request.forbid_foreign_sk = true;
    let artifact = build_self_batch(&request)?;
    artifact.verify()?;
    println!("network={}", network_name(w.network));
    println!("batch_transfers={} shield={} transfer={} unshield={}", artifact.num_transfers, artifact.shield_count, artifact.transfer_count, artifact.unshield_count);
    println!("proof_format=P3B2 proof_bytes={}", artifact.proof_len());
    println!("wire_bytes={}", artifact.wire_bytes);
    println!("reveal_vbytes={} reveal_weight_wu={} percent_of_standardness_cap={:.2}%", artifact.reveal_vbytes, artifact.reveal_weight, artifact.percent_of_standardness_cap());
    println!("commit_vbytes={COMMIT_VBYTES} total_vbytes={}", artifact.total_vbytes);
    println!("amortized_vbytes_per_tx={:.1}", artifact.amortized_vbytes_per_tx());
    println!("savings_vs_v1={:.1}x v1_total_vbytes={V1_TOTAL_VBYTES} v1_reveal_vbytes=60203", artifact.savings_vs_v1());
    println!("forbid_foreign_sk=true");
    if verify_only {
        println!("verify_only=true verified=true");
        return Ok(());
    }
    let auths = shield_auths_for_artifact(&w, &artifact)?;
    let wire = encode_batch_wire(&artifact, &auths)?;
    let utxo_text = std::fs::read_to_string(req(rest, "--utxos")?).map_err(|e| e.to_string())?;
    let utxos: Vec<CarrierUtxo> = utxo_text.lines().filter(|l| !l.trim().is_empty()).map(parse_utxo).collect::<SResult<Vec<_>>>()?;
    let rate: u64 = get(rest, "--fee-rate").unwrap_or_else(|| "2".into()).parse().map_err(|_| "bad --fee-rate")?;
    let (commit, reveal, used) = build_carrier_txs(&wire, &utxos, &w.btc_key()?, rate)?;
    let tx_hex = format!("commit_tx={}\nreveal_tx={}\n", hex::encode(&commit.serialize()), hex::encode(&reveal.serialize()));
    if let Some(f) = get(rest, "--out-tx") { std::fs::write(f, &tx_hex).map_err(|e| e.to_string())?; }
    eprintln!("consumed_utxos={used} batch_wire_bytes={} commit_txid={} reveal_txid={} reveal_vsize={} (not broadcast; wallet not advanced for batch — apply after confirmation)", wire.len(), commit.txid_hex(), reveal.txid_hex(), reveal.vsize());
    print!("{tx_hex}");
    Ok(())
}
