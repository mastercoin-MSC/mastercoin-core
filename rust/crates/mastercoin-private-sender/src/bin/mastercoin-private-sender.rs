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
fn opt(args: &[String], flag: &str) -> SResult<Option<String>> {
    match args.iter().position(|a| a == flag) {
        None => Ok(None),
        Some(i) => match args.get(i + 1) {
            Some(v) if !v.starts_with("--") => Ok(Some(v.clone())),
            _ => Err(format!("missing value for {flag}")),
        },
    }
}
fn req(args: &[String], flag: &str) -> SResult<String> {
    opt(args, flag)?.ok_or_else(|| format!("missing {flag}"))
}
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
            if let Some(n) = opt(rest, "--network")? { if parse_network(&n)? != w.network { return Err("network does not match wallet".into()); } }
            println!("private_address={}", w.private_address());
        }
        "pq-shielded-send" | "send" => return send(args, cmd == "send"),
        "pq-shielded-batch-send" | "batch-send" => return batch_send(args),
        "pq-shielded-import-note" => {
            let path = PathBuf::from(req(rest, "--wallet")?);
            let mut w = Wallet::load(&path)?;
            let text = std::fs::read_to_string(req(rest, "--packet")?).map_err(|e| e.to_string())?;
            let before_notes = w.notes.len();
            let before_leaves = w.leaves.len();
            w.import_packet(&text)?;
            if w.notes.len() != before_notes || w.leaves.len() != before_leaves {
                w.save(&path)?;
            }
            if w.notes.len() > before_notes {
                println!("imported");
            } else {
                println!("already imported");
            }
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
            let wal_bytes = exit_recovery::parse_private_pool_wal_input(&wal_raw)?;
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
            if let Some(n) = opt(rest, "--network")? {
                if parse_network(&n)? != w.network {
                    return Err("network does not match wallet".into());
                }
            }
            let asset: u32 = opt(rest, "--asset")?.unwrap_or_else(|| "1".into()).parse().map_err(|_| "bad --asset")?;
            let to = parse_pubkey33(&req(rest, "--unshield-to")?)?;
            let rate: u64 = opt(rest, "--fee-rate")?.unwrap_or_else(|| "2".into()).parse().map_err(|_| "bad --fee-rate")?;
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
            if let Some(f) = opt(rest, "--out-tx")? {
                std::fs::write(f, &out).map_err(|e| e.to_string())?;
            }
            w.save(&path)?;
            eprintln!("drain_batches={} total_remaining_unspent={}", batches.len(), w.unspent_balance(asset));
            print!("{out}");
        }
        _ => {
            eprintln!("usage:\n  pq-shielded-keygen --network <signet|regtest|testnet> --wallet <path>\n  pq-shielded-receive --wallet <path> [--network <signet|regtest|testnet>]\n  pq-shielded-send (alias: send --private) --wallet <path> [--network <signet|regtest|testnet>] --asset 1 --amount <base units> \\\n    (--shield [--to <private address>] | --to <private address> | --unshield-to <pubkey33 hex>) \\\n    --utxos <file of txid:vout:satoshis lines> [--fee-rate <sat/vb>] [--out <packet>] [--out-tx <file>]\n  pq-shielded-batch-send (alias: batch-send) --wallet <path> [--network <regtest|signet|testnet>] \\\n    (--batch-size <N> [--amount <base units>] [--batch-mode <shield|transfer|unshield>] | --batch-spec <spec.json>) \\\n    [--asset 1] [--verify-only] [--forbid-foreign-sk] [--fee-rate <sat/vb>] [--utxos <file>] [--out-tx <file>]\n  pq-shielded-sync --wallet <path> --wal <privatepool-wal-file>\n  pq-shielded-drain-exit --wallet <path> --asset 1 --unshield-to <pubkey33 hex> --utxos <file> [--fee-rate <sat/vb>] [--out-tx <file>]\n  pq-shielded-import-note --wallet <path> --packet <file>\n  pq-shielded-notes --wallet <path>\nMainnet is refused. Self-batches prove only the wallet's own notes (--forbid-foreign-sk, default on). The raw transaction is printed, never broadcast.");
            exit(2);
        }
    }
    Ok(())
}
fn send(args: Vec<String>, via_alias: bool) -> SResult<()> {
    let rest = &args[1..];
    if via_alias && !rest.iter().any(|a| a == "--private") { return Err("alias form is: send --private ...".into()); }
    if rest.iter().any(|a| a == "--change") {
        return Err("--change is no longer supported: carrier change returns to the wallet funding script".into());
    }
    let path = PathBuf::from(req(rest, "--wallet")?);
    let mut w = Wallet::load(&path)?;
    if let Some(n) = opt(rest, "--network")? { if parse_network(&n)? != w.network { return Err("network does not match wallet".into()); } }
    let asset: u32 = opt(rest, "--asset")?.unwrap_or_else(|| "1".into()).parse().map_err(|_| "bad --asset")?;
    let amount: u64 = req(rest, "--amount")?.parse().map_err(|_| "bad --amount (base units)")?;
    let rate: u64 = opt(rest, "--fee-rate")?.unwrap_or_else(|| "2".into()).parse().map_err(|_| "bad --fee-rate")?;
    let shield = rest.iter().any(|a| a == "--shield");
    let unshield_arg = opt(rest, "--unshield-to")?;
    if shield && unshield_arg.is_some() {
        return Err("--shield and --unshield-to cannot be combined".into());
    }
    let to_arg = opt(rest, "--to")?;
    let out_packet = opt(rest, "--out")?.map(PathBuf::from);
    let out_tx = opt(rest, "--out-tx")?.map(PathBuf::from);

    let my_pk = w.stark_keypair().1;
    enum SendKind {
        Shield(Option<mastercoin_stark::digest::StarkDigest>),
        Unshield([u8; 33]),
        Transfer(mastercoin_stark::digest::StarkDigest),
    }
    let (kind, has_recipient_note) = if shield {
        let to = to_arg.map(|a| decode_recipient(w.network, &a)).transpose()?;
        let has_recipient = to.map(|pk| pk != my_pk).unwrap_or(false);
        (SendKind::Shield(to), has_recipient)
    } else if let Some(pk) = unshield_arg {
        (SendKind::Unshield(parse_pubkey33(&pk)?), false)
    } else {
        let to_str = to_arg.ok_or_else(|| "missing --to".to_string())?;
        let to = decode_recipient(w.network, &to_str)?;
        (SendKind::Transfer(to), to != my_pk)
    };

    // Validate output flags and paths BEFORE running STARK proving.
    validate_packet_out(has_recipient_note, out_packet.as_deref())?;
    if let Some(p) = out_tx.as_deref() {
        validate_writable_output_path("--out-tx", p)?;
    }

    let utxo_text = std::fs::read_to_string(req(rest, "--utxos")?).map_err(|e| e.to_string())?;
    let utxos: Vec<CarrierUtxo> = utxo_text.lines().filter(|l| !l.trim().is_empty()).map(parse_utxo).collect::<SResult<Vec<_>>>()?;

    let p = match kind {
        SendKind::Shield(to) => w.prepare_shield(asset, amount, to)?,
        SendKind::Unshield(pk) => w.prepare_unshield(asset, amount, pk)?,
        SendKind::Transfer(to) => w.prepare_transfer(asset, amount, to)?,
    };
    let wire = wire_of(w.network, &p.pt);
    let (commit, reveal, used) = build_carrier_txs(&wire, &utxos, &w.btc_key()?, rate)?;
    let tx_hex = format!("commit_tx={}\nreveal_tx={}\n",
                         hex::encode(&commit.serialize()), hex::encode(&reveal.serialize()));
    // Build the packet before publishing anything: if export fails, no
    // --out-tx (whose salts live only in the saved wallet) may escape.
    let packet_text = match &out_packet {
        Some(_) => Some(w.packet(&p)?),
        None => None,
    };
    // Save the wallet before publishing outputs, so a later write failure
    // cannot leave an --out-tx whose salts were never saved.
    w.apply_prepared(&p); w.save(&path)?;
    if let (Some(f), Some(text)) = (&out_packet, &packet_text) { std::fs::write(f, text).map_err(|e| e.to_string())?; }
    if let Some(f) = &out_tx { std::fs::write(f, &tx_hex).map_err(|e| e.to_string())?; }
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
    if let Some(n) = opt(rest, "--network")? {
        // parse_network refuses mainnet with a clear message.
        if parse_network(&n)? != w.network { return Err("network does not match wallet".into()); }
    }
    let verify_only = rest.iter().any(|a| a == "--verify-only");
    let asset_flag = opt(rest, "--asset")?;
    let asset: u32 = asset_flag
        .as_deref()
        .unwrap_or("1")
        .parse()
        .map_err(|_| "bad --asset")?;
    let specs: Vec<WalletBatchSpec> = if let Some(spec_path) = opt(rest, "--batch-spec")? {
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
        let batch_size_raw: usize = opt(rest, "--batch-size")?
            .unwrap_or_else(|| "1".into())
            .parse()
            .map_err(|_| "bad --batch-size")?;
        let batch_size = validate_batch_size(batch_size_raw)?;
        let amount: u64 = opt(rest, "--amount")?
            .unwrap_or_else(|| "1000".into())
            .parse()
            .map_err(|_| "bad --amount (base units)")?;
        let mode = match opt(rest, "--batch-mode")?.unwrap_or_else(|| "shield".into()).as_str() {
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
    let rate: u64 = opt(rest, "--fee-rate")?.unwrap_or_else(|| "2".into()).parse().map_err(|_| "bad --fee-rate")?;
    let (commit, reveal, used) = build_carrier_txs(&wire, &utxos, &w.btc_key()?, rate)?;
    let tx_hex = format!("commit_tx={}\nreveal_tx={}\n", hex::encode(&commit.serialize()), hex::encode(&reveal.serialize()));
    if let Some(f) = opt(rest, "--out-tx")? { std::fs::write(f, &tx_hex).map_err(|e| e.to_string())?; }
    eprintln!("consumed_utxos={used} batch_wire_bytes={} commit_txid={} reveal_txid={} reveal_vsize={} (not broadcast; wallet not advanced for batch — apply after confirmation)", wire.len(), commit.txid_hex(), reveal.txid_hex(), reveal.vsize());
    print!("{tx_hex}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_ledger_core::LedgerNetwork;
    use mastercoin_stark::OutputNoteWitness;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let mut nonce = [0u8; 8];
        fill_os_random(&mut nonce);
        let dir = std::env::temp_dir().join(format!(
            "mcpt-cli-{tag}-{}-{}",
            std::process::id(),
            hex::encode(&nonce)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn s(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn send_validates_out_flags_before_proving() {
        let dir = make_temp_dir("send-out");
        let alice_path = dir.join("alice.wallet");
        let alice = Wallet::generate(LedgerNetwork::Signet);
        alice.save(&alice_path).unwrap();
        let alice_before = std::fs::read(&alice_path).unwrap();

        let bob = Wallet::generate(LedgerNetwork::Signet);
        let utxos_path = dir.join("utxos.txt");
        std::fs::write(&utxos_path, format!("{:064x}:0:600000\n", 1)).unwrap();

        let a_path = alice_path.to_str().unwrap();
        let u_path = utxos_path.to_str().unwrap();
        let valid_out = dir.join("out.packet");
        let valid_out_s = valid_out.to_str().unwrap();

        // 1. Self-shield with --out fails fast before proving.
        let err = run(s(&[
            "pq-shielded-send", "--wallet", a_path, "--amount", "1000", "--shield",
            "--utxos", u_path, "--out", valid_out_s,
        ]))
        .unwrap_err();
        assert!(err.contains("no recipient note to export"), "unexpected err: {err}");

        // 1b. Regression (Gemini job 20261224-1355): self-shield with
        // --shield --out --out-tx must not leave a valid-looking --out-tx
        // whose random salts were never saved to the wallet.
        let orphan_tx = dir.join("orphan.tx");
        let err = run(s(&[
            "pq-shielded-send", "--wallet", a_path, "--amount", "1000", "--shield",
            "--utxos", u_path, "--out", valid_out_s, "--out-tx", orphan_tx.to_str().unwrap(),
        ]))
        .unwrap_err();
        assert!(err.contains("no recipient note to export"), "unexpected err: {err}");
        assert!(!orphan_tx.exists(), "--out-tx must not be created when --out export is rejected");
        assert!(!valid_out.exists(), "packet file must not be created when --out export is rejected");
        assert_eq!(std::fs::read(&alice_path).unwrap(), alice_before, "wallet bytes must be unchanged");

        // 2. Self-transfer with --out fails fast before proving (even with 0 notes).
        let alice_priv = alice.private_address();
        let err = run(s(&[
            "pq-shielded-send", "--wallet", a_path, "--amount", "1000", "--to", &alice_priv,
            "--utxos", u_path, "--out", valid_out_s,
        ]))
        .unwrap_err();
        assert!(err.contains("no recipient note to export"), "unexpected err: {err}");

        // 3. Unshield with --out fails fast before proving.
        let pk33 = hex::encode(&alice.btc_key().unwrap().compressed_pubkey());
        let err = run(s(&[
            "pq-shielded-send", "--wallet", a_path, "--amount", "1000", "--unshield-to", &pk33,
            "--utxos", u_path, "--out", valid_out_s,
        ]))
        .unwrap_err();
        assert!(err.contains("no recipient note to export"), "unexpected err: {err}");

        // 4. Shield to another recipient with missing parent dir on --out fails fast before proving.
        let bob_priv = bob.private_address();
        let bad_out = dir.join("no-such-dir").join("out.packet");
        let err = run(s(&[
            "pq-shielded-send", "--wallet", a_path, "--amount", "1000", "--shield",
            "--to", &bob_priv, "--utxos", u_path, "--out", bad_out.to_str().unwrap(),
        ]))
        .unwrap_err();
        assert!(err.contains("invalid --out path"), "unexpected err: {err}");

        // 5. Shield to another recipient with directory as --out fails fast before proving.
        let err = run(s(&[
            "pq-shielded-send", "--wallet", a_path, "--amount", "1000", "--shield",
            "--to", &bob_priv, "--utxos", u_path, "--out", dir.to_str().unwrap(),
        ]))
        .unwrap_err();
        assert!(err.contains("is a directory"), "unexpected err: {err}");

        // 6. Trailing --out without a value fails fast before proving.
        let err = run(s(&[
            "pq-shielded-send", "--wallet", a_path, "--amount", "1000", "--shield",
            "--to", &bob_priv, "--utxos", u_path, "--out",
        ]))
        .unwrap_err();
        assert!(err.contains("missing value for --out"), "unexpected err: {err}");

        // 7. Shield to another recipient WITHOUT --out fails closed
        // before proving: the recipient salt would be dropped and
        // the sent funds permanently burned.
        let err = run(s(&[
            "pq-shielded-send", "--wallet", a_path, "--amount", "1000", "--shield",
            "--to", &bob_priv, "--utxos", u_path,
        ]))
        .unwrap_err();
        assert!(err.contains("requires --out"), "unexpected err: {err}");

        // 8. Private transfer to another recipient WITHOUT --out
        // fails closed the same way (checked before note selection,
        // so it fires even with an empty wallet).
        let err = run(s(&[
            "pq-shielded-send", "--wallet", a_path, "--amount", "1000", "--to", &bob_priv,
            "--utxos", u_path,
        ]))
        .unwrap_err();
        assert!(err.contains("requires --out"), "unexpected err: {err}");

        // None of the fast-failing calls mutated the wallet or created the packet file.
        assert_eq!(std::fs::read(&alice_path).unwrap(), alice_before);
        assert!(!valid_out.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_import_note_is_idempotent() {
        let dir = make_temp_dir("cli-import");
        let bob_path = dir.join("bob.wallet");
        let bob = Wallet::generate(LedgerNetwork::Signet);
        bob.save(&bob_path).unwrap();

        let mut seed = [0u8; 32];
        fill_os_random(&mut seed);
        let salt = mastercoin_stark::poseidon2::derive_secret_key(LedgerNetwork::Signet, &seed);
        let cm = OutputNoteWitness {
            amount: 50_000_000,
            pk_hash: bob.stark_keypair().1,
            salt,
        }
        .commitment(LedgerNetwork::Signet, ASSET_MSC)
        .to_bytes();
        let pkt = format!(
            "version=1\nnetwork={}\nasset={ASSET_MSC}\namount=50000000\nsalt={}\ncommitment={}\nleaf={}\n",
            LedgerNetwork::Signet.tag_byte(),
            hex::encode(&salt.to_bytes()),
            hex::encode(&cm),
            hex::encode(&cm),
        );
        let pkt_path = dir.join("note.packet");
        std::fs::write(&pkt_path, &pkt).unwrap();

        let args = s(&[
            "pq-shielded-import-note",
            "--wallet", bob_path.to_str().unwrap(),
            "--packet", pkt_path.to_str().unwrap(),
        ]);
        run(args.clone()).expect("first cli import");
        run(args).expect("second cli import must be idempotent");

        let reloaded = Wallet::load(&bob_path).unwrap();
        assert_eq!(reloaded.notes.len(), 1, "duplicate CLI import must not add a second note");
        assert_eq!(reloaded.notes[0].amount, 50_000_000);
        assert_eq!(reloaded.leaves.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
