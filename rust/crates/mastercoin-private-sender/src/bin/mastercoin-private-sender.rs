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
fn validate_flags(
    args: &[String],
    value_flags: &[&str],
    bool_flags: &[&str],
    repeatable_value_flags: &[&str],
) -> SResult<()> {
    use std::collections::BTreeSet;
    let mut seen = BTreeSet::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a.starts_with("--") && a.contains('=') {
            return Err(format!("invalid flag syntax '{a}': use '--flag value' instead of '--flag=value'"));
        }
        if bool_flags.contains(&a) {
            if !seen.insert(a) {
                return Err(format!("duplicate flag '{a}'"));
            }
            i += 1;
            continue;
        }
        let is_val = value_flags.contains(&a);
        let is_rep = repeatable_value_flags.contains(&a);
        if is_val || is_rep {
            if is_val && !seen.insert(a) {
                return Err(format!("duplicate flag '{a}'"));
            }
            match args.get(i + 1) {
                Some(v) if !v.starts_with("--") => i += 2,
                _ => return Err(format!("missing value for {a}")),
            }
            continue;
        }
        return Err(format!("unknown or unexpected argument '{a}'"));
    }
    Ok(())
}
fn canonical_target_path(path: &std::path::Path) -> SResult<PathBuf> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| format!("invalid file path '{}'", path.display()))?;
    let canon_parent = std::fs::canonicalize(parent)
        .map_err(|e| format!("canonicalize parent '{}': {e}", parent.display()))?;
    Ok(canon_parent.join(name))
}
fn check_distinct_paths(items: &[(&str, &std::path::Path)]) -> SResult<()> {
    let mut resolved: Vec<(&str, PathBuf)> = Vec::with_capacity(items.len());
    for &(label, p) in items {
        let canon = canonical_target_path(p)?;
        if let Some((prev_label, _)) = resolved.iter().find(|(_, prev)| *prev == canon) {
            return Err(format!(
                "path collision: {label} and {prev_label} resolve to the same file '{}'",
                canon.display()
            ));
        }
        resolved.push((label, canon));
    }
    Ok(())
}
fn read_bounded_utf8(path: &std::path::Path, max_bytes: usize, label: &str) -> SResult<String> {
    use std::io::Read;
    let f = open_nofollow_read(path).map_err(|e| format!("{label}: {e}"))?;
    let mut buf = Vec::new();
    f.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {label}: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("{label} size exceeds cap {max_bytes}"));
    }
    String::from_utf8(buf).map_err(|_| format!("{label} is not valid UTF-8"))
}
fn parse_hex_fixed<const N: usize>(s: &str, label: &str) -> SResult<[u8; N]> {
    if s.len() != N * 2 {
        return Err(format!("bad {label}: expected {} hex chars", N * 2));
    }
    let bytes = hex::decode(s).map_err(|_| format!("bad {label}: invalid hex"))?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| format!("bad {label}: wrong length"))
}
fn collect_repeated_opt(args: &[String], flag: &str) -> SResult<Vec<String>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == flag {
            match args.get(i + 1) {
                Some(v) if !v.starts_with("--") => {
                    out.push(v.clone());
                    i += 2;
                    continue;
                }
                _ => return Err(format!("missing value for {flag}")),
            }
        }
        i += 1;
    }
    Ok(out)
}
fn load_onchain_wire(
    rest: &[String],
) -> SResult<(mastercoin_ledger_core::LedgerNetwork, mastercoin_ledger_core::PrivateTransfer)> {
    use std::io::Read;
    const MAX_WIRE_READ: usize = 2 * 1024 * 1024;
    let file_arg = opt(rest, "--onchain-wire")?;
    let hex_arg = opt(rest, "--onchain-wire-hex")?;
    let bytes = match (file_arg, hex_arg) {
        (Some(_), Some(_)) => {
            return Err("--onchain-wire and --onchain-wire-hex cannot be combined".into());
        }
        (None, None) => {
            return Err("missing --onchain-wire <file> or --onchain-wire-hex <hex|->".into());
        }
        (Some(f), None) => {
            let p = PathBuf::from(f);
            let file = open_nofollow_read(&p).map_err(|e| format!("--onchain-wire: {e}"))?;
            let mut raw = Vec::new();
            file.take((MAX_WIRE_READ as u64) + 1)
                .read_to_end(&mut raw)
                .map_err(|e| format!("read --onchain-wire: {e}"))?;
            if raw.len() > MAX_WIRE_READ {
                return Err(format!("--onchain-wire size exceeds cap {MAX_WIRE_READ}"));
            }
            if raw.starts_with(b"MCPT") {
                raw
            } else {
                let s = std::str::from_utf8(&raw)
                    .map_err(|_| "--onchain-wire is neither binary MCPT nor valid UTF-8 hex")?;
                hex::decode(s.trim()).map_err(|_| "invalid hex in --onchain-wire")?
            }
        }
        (None, Some(h)) if h == "-" => {
            let mut raw = Vec::new();
            std::io::stdin()
                .take((MAX_WIRE_READ as u64) + 1)
                .read_to_end(&mut raw)
                .map_err(|e| format!("read --onchain-wire-hex stdin: {e}"))?;
            if raw.len() > MAX_WIRE_READ {
                return Err(format!("--onchain-wire-hex stdin exceeds cap {MAX_WIRE_READ}"));
            }
            let s = std::str::from_utf8(&raw)
                .map_err(|_| "--onchain-wire-hex stdin is not valid UTF-8")?;
            hex::decode(s.trim()).map_err(|_| "invalid hex on --onchain-wire-hex stdin")?
        }
        (None, Some(h)) => hex::decode(h.trim()).map_err(|_| "invalid --onchain-wire-hex")?,
    };
    mastercoin_consensus_ffi::wire::decode(&bytes)
        .map_err(|e| format!("failed to decode on-chain MCPT wire: {e:?}"))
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
        "pq-asp-keygen" => {
            validate_flags(rest, &["--network", "--out-wif"], &[], &[])?;
            let net = parse_network(&req(rest, "--network")?)?;
            let out_wif = PathBuf::from(req(rest, "--out-wif")?);
            let sk = innocence::generate_asp_key(net)?;
            let pubkey_hex = hex::encode(&sk.xonly_pubkey());
            let mut wif_bytes = sk.to_wif().into_bytes();
            let res = write_secret_file_new(&out_wif, &[&wif_bytes, b"\n"]);
            mastercoin_shielded::zeroize::zeroize_bytes(&mut wif_bytes);
            res?;
            println!("asp_pubkey_xonly={pubkey_hex}");
        }
        "pq-asp-create" => {
            validate_flags(
                rest,
                &[
                    "--network",
                    "--asset",
                    "--asp-id",
                    "--epoch",
                    "--issued-at",
                    "--expiry",
                    "--commitments-file",
                    "--asp-wif-file",
                    "--out",
                ],
                &[],
                &["--commitment"],
            )?;
            let net = parse_network(&req(rest, "--network")?)?;
            let asset: u32 = req(rest, "--asset")?.parse().map_err(|_| "bad --asset")?;
            if asset == 0 {
                return Err("asset must be >= 1".into());
            }
            let asp_id = req(rest, "--asp-id")?;
            innocence::validate_asp_id(&asp_id)?;
            let epoch: u64 = req(rest, "--epoch")?.parse().map_err(|_| "bad --epoch")?;
            if epoch == 0 {
                return Err("epoch must be >= 1".into());
            }
            let issued_at: u64 = req(rest, "--issued-at")?.parse().map_err(|_| "bad --issued-at")?;
            let expiry: u64 = req(rest, "--expiry")?.parse().map_err(|_| "bad --expiry")?;
            if issued_at == 0 || expiry <= issued_at {
                return Err("invalid time window: require 0 < --issued-at < --expiry".into());
            }
            let wif_path = PathBuf::from(req(rest, "--asp-wif-file")?);
            let out_path = PathBuf::from(req(rest, "--out")?);
            validate_writable_output_path("--out", &out_path)?;
            check_distinct_paths(&[("--asp-wif-file", &wif_path), ("--out", &out_path)])?;
            let cm_file = opt(rest, "--commitments-file")?;
            let cm_args = collect_repeated_opt(rest, "--commitment")?;
            if cm_file.is_some() && !cm_args.is_empty() {
                return Err("--commitments-file and --commitment cannot be combined".into());
            }
            let mut commitments = Vec::new();
            if let Some(f) = cm_file {
                let text = read_bounded_utf8(
                    &PathBuf::from(f),
                    innocence::MAX_ASP_MANIFEST_BYTES,
                    "--commitments-file",
                )?;
                for line in text.lines() {
                    let t = line.trim();
                    if t.is_empty() || t.starts_with('#') {
                        continue;
                    }
                    if commitments.len() >= innocence::MAX_ASP_COMMITMENTS {
                        return Err(format!(
                            "commitment count exceeds cap {}",
                            innocence::MAX_ASP_COMMITMENTS
                        ));
                    }
                    commitments.push(parse_hex_fixed::<32>(t, "commitment")?);
                }
            } else if !cm_args.is_empty() {
                if cm_args.len() > innocence::MAX_ASP_COMMITMENTS {
                    return Err(format!(
                        "commitment count exceeds cap {}",
                        innocence::MAX_ASP_COMMITMENTS
                    ));
                }
                for c in cm_args {
                    commitments.push(parse_hex_fixed::<32>(&c, "--commitment")?);
                }
            } else {
                return Err("missing --commitments-file <file> or --commitment <64hex>".into());
            }
            let sk = innocence::load_asp_wif_file(&wif_path)?;
            let manifest = innocence::sign_asp_manifest(
                net,
                asset,
                &asp_id,
                epoch,
                issued_at,
                expiry,
                commitments,
                &sk,
            )?;
            let json = manifest.to_canonical_json()?;
            atomic_write_file(&out_path, json.as_bytes())?;
            println!(
                "asp_merkle_root={} leaves={} asp_pubkey_xonly={}",
                hex::encode(&manifest.asp_merkle_root),
                manifest.clean_commitments.len(),
                hex::encode(&manifest.asp_pubkey_xonly),
            );
        }
        "pq-asp-verify" => {
            validate_flags(
                rest,
                &["--manifest", "--asp-pubkey", "--network", "--asset", "--now"],
                &[],
                &[],
            )?;
            let net = parse_network(&req(rest, "--network")?)?;
            let asset: u32 = req(rest, "--asset")?.parse().map_err(|_| "bad --asset")?;
            let asp_pubkey = parse_hex_fixed::<32>(&req(rest, "--asp-pubkey")?, "--asp-pubkey")?;
            let now_unix: u64 = req(rest, "--now")?.parse().map_err(|_| "bad --now")?;
            let text = read_bounded_utf8(
                &PathBuf::from(req(rest, "--manifest")?),
                innocence::MAX_ASP_MANIFEST_BYTES,
                "--manifest",
            )?;
            let manifest = innocence::AssociationSetManifest::from_json(&text)?;
            innocence::verify_asp_manifest(&manifest, net, asset, &asp_pubkey, now_unix)?;
            println!(
                "valid asp_id={} epoch={} leaves={} asp_merkle_root={}",
                manifest.asp_id,
                manifest.epoch,
                manifest.clean_commitments.len(),
                hex::encode(&manifest.asp_merkle_root),
            );
        }
        "pq-poi-verify" => {
            validate_flags(
                rest,
                &[
                    "--manifest",
                    "--poi",
                    "--asp-pubkey",
                    "--onchain-wire",
                    "--onchain-wire-hex",
                    "--network",
                    "--now",
                    "--asset",
                    "--expected-bound-account",
                ],
                &[],
                &[],
            )?;
            let net = parse_network(&req(rest, "--network")?)?;
            let asp_pubkey = parse_hex_fixed::<32>(&req(rest, "--asp-pubkey")?, "--asp-pubkey")?;
            let now_unix: u64 = req(rest, "--now")?.parse().map_err(|_| "bad --now")?;
            let expected_asset: Option<u32> = opt(rest, "--asset")?
                .map(|v| v.parse::<u32>().map_err(|_| "bad --asset"))
                .transpose()?;
            let expected_bound: Option<[u8; 33]> = opt(rest, "--expected-bound-account")?
                .map(|v| parse_pubkey33(&v))
                .transpose()?;
            let manifest_text = read_bounded_utf8(
                &PathBuf::from(req(rest, "--manifest")?),
                innocence::MAX_ASP_MANIFEST_BYTES,
                "--manifest",
            )?;
            let poi_text = read_bounded_utf8(
                &PathBuf::from(req(rest, "--poi")?),
                innocence::MAX_POI_JSON_BYTES,
                "--poi",
            )?;
            let manifest = innocence::AssociationSetManifest::from_json(&manifest_text)?;
            let poi = innocence::ProofOfInnocence::from_json(&poi_text)?;
            let (wire_net, pt) = load_onchain_wire(rest)?;
            if wire_net != net {
                return Err("on-chain wire network does not match --network".into());
            }
            if let Some(a) = expected_asset {
                if pt.statement.asset != a {
                    return Err(format!(
                        "asset mismatch: wire has {}, expected {a}",
                        pt.statement.asset
                    ));
                }
            }
            if let Some(exp_pk) = expected_bound {
                if pt.statement.bound_account != Some(exp_pk) {
                    return Err("bound_account does not match --expected-bound-account".into());
                }
            }
            innocence::verify_proof_of_innocence_against_transfer(
                net,
                &manifest,
                &asp_pubkey,
                &pt,
                &poi,
                now_unix,
            )?;
            let mode_s = match pt.statement.mode {
                mastercoin_ledger_core::PrivateDeltaMode::Unshield => "unshield",
                mastercoin_ledger_core::PrivateDeltaMode::Transfer => "transfer",
                mastercoin_ledger_core::PrivateDeltaMode::Shield => {
                    return Err("Shield statements cannot carry Proof-of-Innocence".into())
                }
            };
            let bound_s = match pt.statement.bound_account {
                Some(pk) => hex::encode(&pk),
                None => "none".to_string(),
            };
            println!(
                "valid mode={mode_s} asset={} delta={} asp_id={} epoch={} bound_account={bound_s} onchain_root={}",
                pt.statement.asset,
                pt.statement.delta_amount,
                manifest.asp_id,
                manifest.epoch,
                hex::encode(&pt.statement.merkle_root),
            );
        }
        "pq-asp-admit-spend" => {
            validate_flags(
                rest,
                &[
                    "--network",
                    "--manifest",
                    "--poi",
                    "--onchain-wire",
                    "--onchain-wire-hex",
                    "--asp-wif-file",
                    "--issued-at",
                    "--expiry",
                    "--now",
                    "--out",
                ],
                &[],
                &[],
            )?;
            let net = parse_network(&req(rest, "--network")?)?;
            let issued_at: u64 = req(rest, "--issued-at")?.parse().map_err(|_| "bad --issued-at")?;
            let expiry: u64 = req(rest, "--expiry")?.parse().map_err(|_| "bad --expiry")?;
            let now_unix: u64 = req(rest, "--now")?.parse().map_err(|_| "bad --now")?;
            let wif_path = PathBuf::from(req(rest, "--asp-wif-file")?);
            let out_path = PathBuf::from(req(rest, "--out")?);
            validate_writable_output_path("--out", &out_path)?;
            check_distinct_paths(&[("--asp-wif-file", &wif_path), ("--out", &out_path)])?;
            let manifest_text = read_bounded_utf8(
                &PathBuf::from(req(rest, "--manifest")?),
                innocence::MAX_ASP_MANIFEST_BYTES,
                "--manifest",
            )?;
            let poi_text = read_bounded_utf8(
                &PathBuf::from(req(rest, "--poi")?),
                innocence::MAX_POI_JSON_BYTES,
                "--poi",
            )?;
            let manifest = innocence::AssociationSetManifest::from_json(&manifest_text)?;
            if manifest.network != net {
                return Err("manifest network does not match --network".into());
            }
            let poi = innocence::ProofOfInnocence::from_json(&poi_text)?;
            let (wire_net, pt) = load_onchain_wire(rest)?;
            if wire_net != net {
                return Err("on-chain wire network does not match --network".into());
            }
            let sk = innocence::load_asp_wif_file(&wif_path)?;
            let next = innocence::asp_admit_spend(
                &manifest, &sk, &pt, &poi, issued_at, expiry, now_unix,
            )?;
            let json = next.to_canonical_json()?;
            atomic_write_file(&out_path, json.as_bytes())?;
            println!(
                "admitted epoch={} leaves={} asp_merkle_root={}",
                next.epoch,
                next.clean_commitments.len(),
                hex::encode(&next.asp_merkle_root),
            );
        }
        _ => {
            eprintln!("usage:\n  pq-shielded-keygen --network <signet|regtest|testnet> --wallet <path>\n  pq-shielded-receive --wallet <path> [--network <signet|regtest|testnet>]\n  pq-shielded-send (alias: send --private) --wallet <path> [--network <signet|regtest|testnet>] --asset 1 --amount <base units> \\\n    (--shield [--to <smsc1|tmsc1|rmsc1 v0/v1 address>] | --to <smsc1|tmsc1|rmsc1 v0/v1 address> | --unshield-to <pubkey33 hex>) \\\n    --utxos <file of txid:vout:satoshis lines> [--fee-rate <sat/vb>] [--out <packet>] [--out-tx <file>] [--out-wire <file>] \\\n    [--asp-manifest <asp.json> --asp-pubkey <64hex> --poi-out <poi.json> --now <unix>]\n  pq-shielded-sync --wallet <path> --wal <privatepool-wal-file>\n  pq-shielded-drain-exit --wallet <path> --asset 1 --unshield-to <pubkey33 hex> --utxos <file> [--fee-rate <sat/vb>] [--out-tx <file>]\n  pq-shielded-import-note --wallet <path> --packet <file>\n  pq-shielded-notes --wallet <path>\n  pq-asp-keygen --network <signet|regtest|testnet> --out-wif <path>\n  pq-asp-create --network <signet|regtest|testnet> --asset <id> --asp-id <id> --epoch <n> --issued-at <unix> --expiry <unix> \\\n    (--commitments-file <file> | --commitment <64hex>...) --asp-wif-file <path> --out <asp.json>\n  pq-asp-verify --manifest <asp.json> --asp-pubkey <64hex> --network <signet|regtest|testnet> --asset <id> --now <unix>\n  pq-poi-verify --manifest <asp.json> --poi <poi.json> --asp-pubkey <64hex> (--onchain-wire <file> | --onchain-wire-hex <hex|->) --network <signet|regtest|testnet> --now <unix> [--asset <id>] [--expected-bound-account <pubkey33>]\n  pq-asp-admit-spend --network <signet|regtest|testnet> --manifest <asp.json> --poi <poi.json> (--onchain-wire <file> | --onchain-wire-hex <hex|->) --asp-wif-file <path> --issued-at <unix> --expiry <unix> --now <unix> --out <asp_next.json>\nMainnet is refused. The raw transaction is printed, never broadcast.");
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
    validate_flags(
        rest,
        &[
            "--wallet",
            "--network",
            "--asset",
            "--amount",
            "--fee-rate",
            "--to",
            "--unshield-to",
            "--utxos",
            "--out",
            "--out-tx",
            "--out-wire",
            "--asp-manifest",
            "--asp-pubkey",
            "--poi-out",
            "--now",
        ],
        &["--shield", "--private"],
        &[],
    )?;
    let path = PathBuf::from(req(rest, "--wallet")?);
    let mut w = Wallet::load(&path)?;
    if let Some(n) = opt(rest, "--network")? { if parse_network(&n)? != w.network { return Err("network does not match wallet".into()); } }
    let asset: u32 = opt(rest, "--asset")?.unwrap_or_else(|| "1".into()).parse().map_err(|_| "bad --asset")?;
    let amount: u64 = req(rest, "--amount")?.parse().map_err(|_| "bad --amount (base units)")?;
    let rate: u64 = opt(rest, "--fee-rate")?.unwrap_or_else(|| "2".into()).parse().map_err(|_| "bad --fee-rate")?;
    let shield = rest.iter().any(|a| a == "--shield");
    let unshield_arg = opt(rest, "--unshield-to")?;
    let to_arg = opt(rest, "--to")?;
    if shield && unshield_arg.is_some() {
        return Err("--shield and --unshield-to cannot be combined".into());
    }
    if to_arg.is_some() && unshield_arg.is_some() {
        return Err("--to and --unshield-to cannot be combined".into());
    }
    let out_packet = opt(rest, "--out")?.map(PathBuf::from);
    let out_tx = opt(rest, "--out-tx")?.map(PathBuf::from);
    let out_wire = opt(rest, "--out-wire")?.map(PathBuf::from);
    let asp_manifest_arg = opt(rest, "--asp-manifest")?;
    let asp_pubkey_arg = opt(rest, "--asp-pubkey")?;
    let poi_out_arg = opt(rest, "--poi-out")?.map(PathBuf::from);
    let now_arg = opt(rest, "--now")?;
    let has_any_poi_flag = asp_manifest_arg.is_some()
        || asp_pubkey_arg.is_some()
        || poi_out_arg.is_some()
        || now_arg.is_some();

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

    // Validate output flags, POI flags, paths, and pairwise distinctness BEFORE proving.
    validate_packet_out(has_recipient_note, out_packet.as_deref())?;
    if let Some(p) = out_tx.as_deref() {
        validate_writable_output_path("--out-tx", p)?;
    }
    if let Some(p) = out_wire.as_deref() {
        validate_writable_output_path("--out-wire", p)?;
    }
    let poi_cfg = if has_any_poi_flag {
        if shield {
            return Err("--asp-manifest cannot be used with --shield".into());
        }
        let manifest_path = PathBuf::from(
            asp_manifest_arg.ok_or("POI mode requires --asp-manifest, --asp-pubkey, --poi-out, and --now")?,
        );
        let asp_pubkey = parse_hex_fixed::<32>(
            &asp_pubkey_arg.ok_or("POI mode requires --asp-manifest, --asp-pubkey, --poi-out, and --now")?,
            "--asp-pubkey",
        )?;
        let poi_out = poi_out_arg
            .ok_or("POI mode requires --asp-manifest, --asp-pubkey, --poi-out, and --now")?;
        let now_unix: u64 = now_arg
            .ok_or("POI mode requires --asp-manifest, --asp-pubkey, --poi-out, and --now")?
            .parse()
            .map_err(|_| "bad --now")?;
        validate_writable_output_path("--poi-out", &poi_out)?;
        let manifest_text = read_bounded_utf8(
            &manifest_path,
            innocence::MAX_ASP_MANIFEST_BYTES,
            "--asp-manifest",
        )?;
        let manifest = innocence::AssociationSetManifest::from_json(&manifest_text)?;
        Some((manifest, asp_pubkey, poi_out, now_unix))
    } else {
        None
    };

    let mut path_checks: Vec<(&str, &std::path::Path)> = vec![("--wallet", &path)];
    if let Some(p) = out_packet.as_deref() { path_checks.push(("--out", p)); }
    if let Some(p) = out_tx.as_deref() { path_checks.push(("--out-tx", p)); }
    if let Some(p) = out_wire.as_deref() { path_checks.push(("--out-wire", p)); }
    if let Some((_, _, ref poi_out, _)) = poi_cfg { path_checks.push(("--poi-out", poi_out)); }
    check_distinct_paths(&path_checks)?;

    let utxo_text = std::fs::read_to_string(req(rest, "--utxos")?).map_err(|e| e.to_string())?;
    let utxos: Vec<CarrierUtxo> = utxo_text.lines().filter(|l| !l.trim().is_empty()).map(parse_utxo).collect::<SResult<Vec<_>>>()?;

    let (p, poi_opt) = match (kind, poi_cfg) {
        (SendKind::Shield(to), None) => (w.prepare_shield(asset, amount, to)?, None),
        (SendKind::Shield(_), Some(_)) => return Err("--asp-manifest cannot be used with --shield".into()),
        (SendKind::Unshield(pk), None) => (w.prepare_unshield(asset, amount, pk)?, None),
        (SendKind::Unshield(pk), Some((manifest, asp_pk, poi_out, now_unix))) => {
            let (prep, poi) = w.prepare_unshield_with_poi(asset, amount, pk, &manifest, &asp_pk, now_unix)?;
            (prep, Some((poi_out, poi.to_canonical_json()?)))
        }
        (SendKind::Transfer(to), None) => (w.prepare_transfer(asset, amount, to)?, None),
        (SendKind::Transfer(to), Some((manifest, asp_pk, poi_out, now_unix))) => {
            let (prep, poi) = w.prepare_transfer_with_poi(asset, amount, to, &manifest, &asp_pk, now_unix)?;
            (prep, Some((poi_out, poi.to_canonical_json()?)))
        }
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
    // Stage all requested outputs (create_new + O_NOFOLLOW + sync_all) BEFORE
    // mutating and saving the wallet, so disk-full/permission failures leave
    // the wallet untouched.
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
    let stage_result: SResult<()> = (|| {
        if let (Some(f), Some(text)) = (&out_packet, &packet_text) {
            staged.push((stage_output_file(f, text.as_bytes())?, f.clone()));
        }
        if let Some(f) = &out_tx {
            staged.push((stage_output_file(f, tx_hex.as_bytes())?, f.clone()));
        }
        if let Some(f) = &out_wire {
            staged.push((stage_output_file(f, &wire)?, f.clone()));
        }
        if let Some((f, json)) = &poi_opt {
            staged.push((stage_output_file(f, json.as_bytes())?, f.clone()));
        }
        Ok(())
    })();
    if let Err(e) = stage_result {
        for (tmp, _) in staged { let _ = std::fs::remove_file(&tmp); }
        return Err(e);
    }
    // Commit wallet BEFORE renaming staged outputs into place, so no --out-tx
    // escapes with unsaved salts.
    w.apply_prepared(&p);
    if let Err(e) = w.save(&path) {
        for (tmp, _) in staged { let _ = std::fs::remove_file(&tmp); }
        return Err(e);
    }
    let mut rename_err: Option<String> = None;
    for (tmp, dest) in staged {
        if let Err(e) = std::fs::rename(&tmp, &dest) {
            let _ = std::fs::remove_file(&tmp);
            if rename_err.is_none() {
                rename_err = Some(format!("rename {} into place: {e}", dest.display()));
            }
        }
    }
    if let Some(e) = rename_err {
        return Err(e);
    }
    eprintln!("consumed_utxos={used} wire_bytes={} commit_txid={} reveal_txid={} (not broadcast; send commit first, wait for confirmation, then reveal)",
              wire.len(), commit.txid_hex(), reveal.txid_hex());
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

    #[test]
    fn send_to_accepts_v0_and_v1_unified_addresses_and_refuses_legacy_and_cross_network() {
        let dir = make_temp_dir("send-to-v0-v1");
        let alice_path = dir.join("alice.wallet");
        let alice = Wallet::generate(LedgerNetwork::Signet);
        alice.save(&alice_path).unwrap();

        let bob = Wallet::generate(LedgerNetwork::Signet);
        let bob_v0 = bob.private_address();
        assert!(bob_v0.starts_with("smsc1"));
        assert_eq!(bob_v0.len(), 64);

        let bob_v1 = mastercoin_stark::encode_private_mcqr_address(
            LedgerNetwork::Signet,
            &bob.stark_keypair().1,
            mastercoin_stark::McqrScheme::HashMerkleWotsSha256,
            &[0x77u8; 32],
        )
        .expect("encode bob v1");
        assert!(bob_v1.starts_with("smsc1"));
        assert_eq!(bob_v1.len(), 117);

        let alice_v1 = mastercoin_stark::encode_private_mcqr_address(
            LedgerNetwork::Signet,
            &alice.stark_keypair().1,
            mastercoin_stark::McqrScheme::HashMerkleWotsSha256,
            &[0x88u8; 32],
        )
        .expect("encode alice v1");
        assert!(alice_v1.starts_with("smsc1"));
        assert_eq!(alice_v1.len(), 117);

        let utxos_path = dir.join("utxos.txt");
        std::fs::write(&utxos_path, format!("{:064x}:0:600000\n", 1)).unwrap();
        let a_path = alice_path.to_str().unwrap();
        let u_path = utxos_path.to_str().unwrap();
        let out_pkt = dir.join("out.packet");
        let out_pkt_s = out_pkt.to_str().unwrap();

        // Both v0 and v1 for Bob decode cleanly and reach the --out check (not bad private address).
        for (label, addr) in [("v0", &bob_v0), ("v1", &bob_v1)] {
            let err = run(s(&[
                "pq-shielded-send", "--wallet", a_path, "--amount", "1000", "--to", addr,
                "--utxos", u_path,
            ]))
            .unwrap_err();
            assert!(
                err.contains("requires --out"),
                "{label} unified address should decode cleanly and hit --out check, got: {err}"
            );
        }

        // Self-transfer via v1 unified address recognizes own pk_hash identically to v0.
        let err = run(s(&[
            "pq-shielded-send", "--wallet", a_path, "--amount", "1000", "--to", &alice_v1,
            "--utxos", u_path, "--out", out_pkt_s,
        ]))
        .unwrap_err();
        assert!(
            err.contains("no recipient note to export"),
            "self-transfer to own v1 unified address must match own pk_hash, got: {err}"
        );

        // Cross-network (testnet tmsc1 and mainnet msc1) and legacy smscp1 fail closed at --to.
        let testnet_v0 = Wallet::generate(LedgerNetwork::Testnet).private_address();
        let mainnet_v1 = mastercoin_stark::encode_private_mcqr_address(
            LedgerNetwork::Mainnet,
            &bob.stark_keypair().1,
            mastercoin_stark::McqrScheme::QsbScriptSha256,
            &[0x99u8; 32],
        )
        .expect("encode mainnet v1");
        let legacy_smscp1 = format!("smscp1{}", "q".repeat(59));
        for bad in [&testnet_v0, &mainnet_v1, &legacy_smscp1] {
            let err = run(s(&[
                "pq-shielded-send", "--wallet", a_path, "--amount", "1000", "--to", bad,
                "--utxos", u_path, "--out", out_pkt_s,
            ]))
            .unwrap_err();
            assert!(
                err.contains("bad private address"),
                "expected bad private address for {bad}, got: {err}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_e2e_privacy_pools_poi_workflow() {
        let dir = make_temp_dir("poi-cli-e2e");
        let asp_wif = dir.join("asp.wif");
        let asp_v1 = dir.join("asp_v1.json");
        let asp_v2 = dir.join("asp_v2.json");
        let cms_file = dir.join("clean_cms.txt");
        let alice_path = dir.join("alice.wallet");
        let bob_path = dir.join("bob.wallet");
        let utxos_path = dir.join("utxos.txt");
        let out_pkt = dir.join("t1.packet");
        let out_wire = dir.join("t1.mcpt");
        let out_poi = dir.join("t1.poi.json");
        let exit_wire = dir.join("exit.mcpt");
        let exit_poi = dir.join("exit.poi.json");
        let out_tx = dir.join("t1.tx");

        let t0 = 1_767_300_000u64;
        let t_now = 1_767_300_100u64;
        let t_exp = 1_767_386_400u64;
        let t_exp2 = 1_767_390_000u64;
        let asset_s = "2147483651";

        // 1. Keygen ASP key and refuse overwriting it.
        run(s(&[
            "pq-asp-keygen",
            "--network", "signet",
            "--out-wif", asp_wif.to_str().unwrap(),
        ]))
        .expect("pq-asp-keygen");
        assert!(asp_wif.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&asp_wif).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "ASP WIF must be created 0600");
        }
        let sk = innocence::load_asp_wif_file(&asp_wif).unwrap();
        let asp_pk_hex = hex::encode(&sk.xonly_pubkey());
        assert!(run(s(&[
            "pq-asp-keygen",
            "--network", "signet",
            "--out-wif", asp_wif.to_str().unwrap(),
        ]))
        .is_err());

        // 2. Alice shields clean funds; Bob has a wallet.
        let mut alice = Wallet::generate(LedgerNetwork::Signet);
        let shield = alice.prepare_shield(2_147_483_651, 100_000, None).unwrap();
        let alice_cm_hex = hex::encode(&shield.pt.statement.new_commitments[0]);
        alice.apply_prepared(&shield);
        alice.save(&alice_path).unwrap();

        let mut bob = Wallet::generate(LedgerNetwork::Signet);
        bob.leaves.extend_from_slice(&shield.pt.statement.new_commitments);
        bob.save(&bob_path).unwrap();
        let bob_priv = bob.private_address();

        std::fs::write(&utxos_path, format!("{:064x}:0:600000\n", 1)).unwrap();
        std::fs::write(&cms_file, format!("# clean commitments\n{alice_cm_hex}\n")).unwrap();

        // 3. Create & verify asp_v1.
        run(s(&[
            "pq-asp-create",
            "--network", "signet",
            "--asset", asset_s,
            "--asp-id", "cli-asp-1",
            "--epoch", "1",
            "--issued-at", &t0.to_string(),
            "--expiry", &t_exp.to_string(),
            "--commitments-file", cms_file.to_str().unwrap(),
            "--asp-wif-file", asp_wif.to_str().unwrap(),
            "--out", asp_v1.to_str().unwrap(),
        ]))
        .expect("pq-asp-create");

        run(s(&[
            "pq-asp-verify",
            "--manifest", asp_v1.to_str().unwrap(),
            "--asp-pubkey", &asp_pk_hex,
            "--network", "signet",
            "--asset", asset_s,
            "--now", &t_now.to_string(),
        ]))
        .expect("pq-asp-verify");

        // 4. Fast-fail checks: --shield + --asp-manifest, partial POI flags, mainnet.
        let err_shield = run(s(&[
            "pq-shielded-send",
            "--wallet", alice_path.to_str().unwrap(),
            "--asset", asset_s,
            "--amount", "1000",
            "--shield",
            "--utxos", utxos_path.to_str().unwrap(),
            "--asp-manifest", asp_v1.to_str().unwrap(),
            "--asp-pubkey", &asp_pk_hex,
            "--poi-out", out_poi.to_str().unwrap(),
            "--now", &t_now.to_string(),
        ]))
        .unwrap_err();
        assert!(err_shield.contains("cannot be used with --shield"), "err={err_shield}");

        let err_partial = run(s(&[
            "pq-shielded-send",
            "--wallet", alice_path.to_str().unwrap(),
            "--asset", asset_s,
            "--amount", "1000",
            "--to", &bob_priv,
            "--utxos", utxos_path.to_str().unwrap(),
            "--out", out_pkt.to_str().unwrap(),
            "--asp-manifest", asp_v1.to_str().unwrap(),
        ]))
        .unwrap_err();
        assert!(err_partial.contains("POI mode requires"), "err={err_partial}");

        // 5. Alice sends clean private transfer to Bob with POI + --out-wire.
        run(s(&[
            "pq-shielded-send",
            "--wallet", alice_path.to_str().unwrap(),
            "--network", "signet",
            "--asset", asset_s,
            "--amount", "60000",
            "--to", &bob_priv,
            "--utxos", utxos_path.to_str().unwrap(),
            "--out", out_pkt.to_str().unwrap(),
            "--out-tx", out_tx.to_str().unwrap(),
            "--out-wire", out_wire.to_str().unwrap(),
            "--asp-manifest", asp_v1.to_str().unwrap(),
            "--asp-pubkey", &asp_pk_hex,
            "--poi-out", out_poi.to_str().unwrap(),
            "--now", &t_now.to_string(),
        ]))
        .expect("alice private transfer with POI");
        assert!(out_wire.exists() && out_poi.exists() && out_pkt.exists());

        // 6. Verify POI via binary wire file AND hex string.
        run(s(&[
            "pq-poi-verify",
            "--manifest", asp_v1.to_str().unwrap(),
            "--poi", out_poi.to_str().unwrap(),
            "--asp-pubkey", &asp_pk_hex,
            "--onchain-wire", out_wire.to_str().unwrap(),
            "--network", "signet",
            "--now", &t_now.to_string(),
        ]))
        .expect("pq-poi-verify file");

        let wire_hex = hex::encode(&std::fs::read(&out_wire).unwrap());
        run(s(&[
            "pq-poi-verify",
            "--manifest", asp_v1.to_str().unwrap(),
            "--poi", out_poi.to_str().unwrap(),
            "--asp-pubkey", &asp_pk_hex,
            "--onchain-wire-hex", &wire_hex,
            "--network", "signet",
            "--now", &t_now.to_string(),
        ]))
        .expect("pq-poi-verify hex");

        // 7. ASP admits transfer T1 into asp_v2 (now requires --network).
        run(s(&[
            "pq-asp-admit-spend",
            "--network", "signet",
            "--manifest", asp_v1.to_str().unwrap(),
            "--poi", out_poi.to_str().unwrap(),
            "--onchain-wire", out_wire.to_str().unwrap(),
            "--asp-wif-file", asp_wif.to_str().unwrap(),
            "--issued-at", &t_now.to_string(),
            "--expiry", &t_exp2.to_string(),
            "--now", &t_now.to_string(),
            "--out", asp_v2.to_str().unwrap(),
        ]))
        .expect("pq-asp-admit-spend");

        // 8. Bob imports packet and unshields against asp_v2 with POI, then desk verifies.
        run(s(&[
            "pq-shielded-import-note",
            "--wallet", bob_path.to_str().unwrap(),
            "--packet", out_pkt.to_str().unwrap(),
        ]))
        .expect("bob import packet");

        let desk_pk_hex = hex::encode(&sk.compressed_pubkey());
        // Red-team CLI checks: path collision, --to + --unshield-to, duplicate flag, --flag=value.
        assert!(run(s(&[
            "pq-shielded-send",
            "--wallet", bob_path.to_str().unwrap(),
            "--network", "signet",
            "--asset", asset_s,
            "--amount", "60000",
            "--unshield-to", &desk_pk_hex,
            "--utxos", utxos_path.to_str().unwrap(),
            "--out-wire", bob_path.to_str().unwrap(),
        ]))
        .unwrap_err()
        .contains("path collision"));
        assert!(run(s(&[
            "pq-shielded-send",
            "--wallet", bob_path.to_str().unwrap(),
            "--network", "signet",
            "--asset", asset_s,
            "--amount", "60000",
            "--to", &bob_priv,
            "--unshield-to", &desk_pk_hex,
            "--utxos", utxos_path.to_str().unwrap(),
        ]))
        .unwrap_err()
        .contains("--to and --unshield-to"));
        assert!(run(s(&[
            "pq-shielded-send",
            "--wallet", bob_path.to_str().unwrap(),
            "--network=mainnet",
            "--amount", "60000",
            "--unshield-to", &desk_pk_hex,
            "--utxos", utxos_path.to_str().unwrap(),
        ]))
        .unwrap_err()
        .contains("--flag=value"));
        assert!(run(s(&[
            "pq-shielded-send",
            "--wallet", bob_path.to_str().unwrap(),
            "--network", "signet",
            "--network", "regtest",
            "--amount", "60000",
            "--unshield-to", &desk_pk_hex,
            "--utxos", utxos_path.to_str().unwrap(),
        ]))
        .unwrap_err()
        .contains("duplicate flag"));

        run(s(&[
            "pq-shielded-send",
            "--wallet", bob_path.to_str().unwrap(),
            "--network", "signet",
            "--asset", asset_s,
            "--amount", "60000",
            "--unshield-to", &desk_pk_hex,
            "--utxos", utxos_path.to_str().unwrap(),
            "--out-wire", exit_wire.to_str().unwrap(),
            "--asp-manifest", asp_v2.to_str().unwrap(),
            "--asp-pubkey", &asp_pk_hex,
            "--poi-out", exit_poi.to_str().unwrap(),
            "--now", &t_now.to_string(),
        ]))
        .expect("bob unshield with POI against asp_v2");

        run(s(&[
            "pq-poi-verify",
            "--manifest", asp_v2.to_str().unwrap(),
            "--poi", exit_poi.to_str().unwrap(),
            "--asp-pubkey", &asp_pk_hex,
            "--onchain-wire", exit_wire.to_str().unwrap(),
            "--network", "signet",
            "--now", &t_now.to_string(),
            "--asset", asset_s,
            "--expected-bound-account", &desk_pk_hex,
        ]))
        .expect("redemption desk verifies Bob POI with bound account");

        // Mismatched --expected-bound-account or --asset must fail closed.
        let other_pk_hex = hex::encode(&alice.btc_key().unwrap().compressed_pubkey());
        assert!(run(s(&[
            "pq-poi-verify",
            "--manifest", asp_v2.to_str().unwrap(),
            "--poi", exit_poi.to_str().unwrap(),
            "--asp-pubkey", &asp_pk_hex,
            "--onchain-wire", exit_wire.to_str().unwrap(),
            "--network", "signet",
            "--now", &t_now.to_string(),
            "--expected-bound-account", &other_pk_hex,
        ]))
        .is_err());
        assert!(run(s(&[
            "pq-poi-verify",
            "--manifest", asp_v2.to_str().unwrap(),
            "--poi", exit_poi.to_str().unwrap(),
            "--asp-pubkey", &asp_pk_hex,
            "--onchain-wire", exit_wire.to_str().unwrap(),
            "--network", "signet",
            "--now", &t_now.to_string(),
            "--asset", "1",
        ]))
        .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
