//! Regtest-only CLI for the one-way transparent Omni -> Bitcoin UTXO-bound
//! asset prototype (`mastercoin-output-assets`).
//!
//! Refuses `mainnet`, `testnet`, and `signet`. Never accepts, prints, logs, or
//! stores private keys or seeds; emits unsigned raw transactions and accepts
//! signed transactions produced by a disposable regtest node wallet
//! (`signrawtransactionwithwallet`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use mastercoin_output_assets::claim_store::MintClaimStore;
use mastercoin_output_assets::rpc_verify::{
    finalize_mint, finalize_transfer, prepare_mint, prepare_transfer, verify_proof, ChainBackend,
    NodeRpcBackend, VerifyPolicy,
};
use mastercoin_output_assets::{
    build_unsigned_lock_tx, derive_lock_descriptor, extract_p2wpkh_hash, AssetNetwork, AssetProof,
    OutputAssetError, DEFAULT_INITIAL_CARRIER_SATS, DEFAULT_LOCK_CONFIRMATIONS,
    DEFAULT_MAX_MINT_SCAN_BLOCKS,
};
use mastercoin_shielded::l1_bridge::OmniRpcClient;
use mastercoin_tx::builder::SpendingKind;
use mastercoin_wire::address::{Address, AddressKind};
use mastercoin_wire::hex;
use mastercoin_wire::single_use::{parse_vout_canonical, CanonicalOutpoint};
use mastercoin_wire::tx::Transaction;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Err(err) = run(&args) {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

fn usage() -> &'static str {
    "\
mastercoin-output-assets (EXPERIMENTAL, REGTEST ONLY)

Subcommands:
  derive-lock       --rpc-url <host:port> [--rpc-cookie-file <p> | --rpc-user <u> --rpc-pass <p>]
                    --property-id <u32> --owner-address <bcrt1q...>

  build-lock        --rpc-url <host:port> [--rpc-cookie-file <p> | --rpc-user <u> --rpc-pass <p>]
                    --property-id <u32> --amount-atomic <u64> --owner-address <bcrt1q...>
                    --sender-utxo <txid:vout:sats:kind> --change-address <addr>
                    [--fee-rate-sat-vb <u64>]

  build-mint        --rpc-url <host:port> [--rpc-cookie-file <p> | --rpc-user <u> --rpc-pass <p>]
                    --state <claims.wal> --lock-outpoint <txid:vout>
                    --property-id <u32> --amount-atomic <u64> --owner-address <bcrt1q...>
                    --funding-utxo <owner_txid:vout:sats> --change-address <addr>
                    [--carrier-sats <u64>] [--fee-sats <u64>]
                    [--min-confirmations <u32>] [--max-scan-blocks <u32>]

  finalize-mint     --rpc-url <host:port> [--rpc-cookie-file <p> | --rpc-user <u> --rpc-pass <p>]
                    --lock-outpoint <txid:vout> --property-id <u32> --amount-atomic <u64>
                    --owner-address <bcrt1q...> --signed-tx-hex <hex>
                    --mint-block-height <u32> --proof-out <proof.bin>
                    [--min-confirmations <u32>] [--max-scan-blocks <u32>]

  build-transfer    --rpc-url <host:port> [--rpc-cookie-file <p> | --rpc-user <u> --rpc-pass <p>]
                    --proof <proof.bin> --to-address <bcrt1q...>
                    [--fee-sats <u64>] [--min-confirmations <u32>] [--max-scan-blocks <u32>]

  finalize-transfer --rpc-url <host:port> [--rpc-cookie-file <p> | --rpc-user <u> --rpc-pass <p>]
                    --proof <prev_proof.bin> --signed-tx-hex <hex>
                    --transfer-block-height <u32> --proof-out <next_proof.bin>
                    [--min-confirmations <u32>] [--max-scan-blocks <u32>]

  verify            --rpc-url <host:port> [--rpc-cookie-file <p> | --rpc-user <u> --rpc-pass <p>]
                    --proof <proof.bin>
                    [--min-confirmations <u32>] [--max-scan-blocks <u32>]

  inspect-proof     --proof <proof.bin>
"
}

fn flag_val<'a>(args: &'a [String], name: &str) -> Result<Option<&'a str>, String> {
    let mut found: Option<&'a str> = None;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == name {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("missing value for {name}"))?;
            if found.is_some() {
                return Err(format!("duplicate flag {name}"));
            }
            found = Some(val.as_str());
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok(found)
}

fn req_flag<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    flag_val(args, name)?.ok_or_else(|| format!("missing required flag {name}"))
}

fn reject_unknown_flags(args: &[String], allowed: &[&str]) -> Result<(), String> {
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if !tok.starts_with("--") {
            return Err(format!("unexpected positional argument {tok:?}"));
        }
        if !allowed.contains(&tok) {
            return Err(format!("unknown flag {tok:?}"));
        }
        if i + 1 >= args.len() {
            return Err(format!("missing value for flag {tok}"));
        }
        i += 2;
    }
    Ok(())
}

fn parse_u32_flag(args: &[String], name: &str, default: Option<u32>) -> Result<u32, String> {
    match flag_val(args, name)? {
        Some(s) => parse_vout_canonical(s).map_err(|e| format!("invalid {name}: {e}")),
        None => default.ok_or_else(|| format!("missing required flag {name}")),
    }
}

fn parse_u64_flag(args: &[String], name: &str, default: Option<u64>) -> Result<u64, String> {
    match flag_val(args, name)? {
        Some(s) => {
            if s.is_empty()
                || (s.len() > 1 && s.starts_with('0'))
                || !s.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(format!("invalid canonical u64 for {name}: {s:?}"));
            }
            s.parse::<u64>()
                .map_err(|_| format!("u64 overflow for {name}: {s:?}"))
        }
        None => default.ok_or_else(|| format!("missing required flag {name}")),
    }
}

fn build_regtest_backend(args: &[String]) -> Result<NodeRpcBackend, String> {
    if let Some(net_arg) = flag_val(args, "--network")? {
        if net_arg != "regtest" {
            return Err(OutputAssetError::RegtestOnly(net_arg.to_string()).to_string());
        }
    }
    let raw_url = req_flag(args, "--rpc-url")?;
    let endpoint = raw_url
        .strip_prefix("http://")
        .unwrap_or(raw_url)
        .trim_end_matches('/');
    if endpoint.is_empty() || endpoint.contains('/') {
        return Err(format!(
            "invalid --rpc-url {raw_url:?} (expected host:port or http://host:port)"
        ));
    }

    let mut client = OmniRpcClient::new(endpoint.to_string());
    let cookie = flag_val(args, "--rpc-cookie-file")?;
    let user = flag_val(args, "--rpc-user")?;
    let pass = flag_val(args, "--rpc-pass")?;

    match (cookie, user, pass) {
        (Some(cookie_path), None, None) => {
            let content = fs::read_to_string(cookie_path)
                .map_err(|e| format!("failed to read RPC cookie file: {e}"))?;
            let trimmed = content.trim();
            let (u, p) = trimmed
                .split_once(':')
                .ok_or_else(|| "malformed RPC cookie file".to_string())?;
            client = client.with_basic_auth(u.to_string(), p.to_string());
        }
        (None, Some(u), Some(p)) => {
            client = client.with_basic_auth(u.to_string(), p.to_string());
        }
        (None, None, None) => {}
        _ => {
            return Err(
                "specify either --rpc-cookie-file OR both --rpc-user and --rpc-pass (not both)"
                    .to_string(),
            );
        }
    }

    let backend = NodeRpcBackend::new(client);
    let node_net = backend.chain_network().map_err(|e| e.to_string())?;
    if node_net != AssetNetwork::Regtest {
        return Err(OutputAssetError::RegtestOnly(node_net.canonical_tag().to_string()).to_string());
    }
    Ok(backend)
}

fn parse_policy(args: &[String]) -> Result<VerifyPolicy, String> {
    let min_lock_confirmations = parse_u32_flag(
        args,
        "--min-confirmations",
        Some(DEFAULT_LOCK_CONFIRMATIONS),
    )?;
    let max_scan_blocks = parse_u32_flag(
        args,
        "--max-scan-blocks",
        Some(DEFAULT_MAX_MINT_SCAN_BLOCKS),
    )?;
    let policy = VerifyPolicy {
        min_lock_confirmations,
        max_scan_blocks,
    };
    policy.validate().map_err(|e| e.to_string())?;
    Ok(policy)
}

fn parse_utxo_3(spec: &str) -> Result<(CanonicalOutpoint, u64), String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 3 {
        return Err(format!(
            "expected <txid:vout:sats>, got {spec:?}"
        ));
    }
    let op = CanonicalOutpoint::parse_str(&format!("{}:{}", parts[0], parts[1]))
        .map_err(|e| e.to_string())?;
    if parts[2].is_empty()
        || (parts[2].len() > 1 && parts[2].starts_with('0'))
        || !parts[2].bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid canonical satoshis in {spec:?}"));
    }
    let sats = parts[2]
        .parse::<u64>()
        .map_err(|_| format!("satoshis overflow in {spec:?}"))?;
    Ok((op, sats))
}

fn parse_utxo_4(spec: &str) -> Result<(CanonicalOutpoint, u64, SpendingKind), String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 4 {
        return Err(format!(
            "expected <txid:vout:sats:kind>, got {spec:?}"
        ));
    }
    let (op, sats) = parse_utxo_3(&format!("{}:{}:{}", parts[0], parts[1], parts[2]))?;
    let kind = SpendingKind::from_str_name(parts[3])?;
    Ok((op, sats, kind))
}

fn parse_signed_tx(hex_str: &str) -> Result<Transaction, String> {
    if hex_str.is_empty()
        || hex_str.len() > 512_000
        || hex_str.len() % 2 != 0
        || !hex_str.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("invalid --signed-tx-hex".to_string());
    }
    let raw = hex::decode(hex_str).map_err(|e| format!("hex decode failed: {e}"))?;
    Transaction::deserialize(&raw).map_err(|e| format!("tx deserialize failed: {e}"))
}

fn run(args: &[String]) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("{}", usage());
        return Err("missing subcommand".to_string());
    };
    if cmd == "--help" || cmd == "-h" || cmd == "help" {
        print!("{}", usage());
        return Ok(());
    }

    match cmd.as_str() {
        "derive-lock" => {
            reject_unknown_flags(
                rest,
                &[
                    "--rpc-url",
                    "--rpc-cookie-file",
                    "--rpc-user",
                    "--rpc-pass",
                    "--network",
                    "--property-id",
                    "--owner-address",
                ],
            )?;
            let backend = build_regtest_backend(rest)?;
            let genesis = backend.genesis_hash().map_err(|e| e.to_string())?;
            let property_id = parse_u32_flag(rest, "--property-id", None)?;
            let owner_addr = req_flag(rest, "--owner-address")?;
            let (_, owner_spk) = AssetNetwork::Regtest
                .parse_p2wpkh_address(owner_addr)
                .map_err(|e| e.to_string())?;
            let desc = derive_lock_descriptor(
                AssetNetwork::Regtest,
                &genesis,
                property_id,
                &owner_spk,
            )
            .map_err(|e| e.to_string())?;

            println!("network={}", desc.network.canonical_tag());
            println!("genesis_hash={}", hex::encode(&desc.genesis_hash));
            println!("property_id={}", desc.property_id);
            println!("owner_script_pubkey={}", hex::encode(&desc.initial_owner_script_pubkey));
            println!("redeem_script={}", hex::encode(&desc.redeem_script));
            println!("lock_script_pubkey={}", hex::encode(&desc.lock_script_pubkey));
            println!("lock_address={}", desc.lock_address.encode());
            Ok(())
        }
        "build-lock" => {
            reject_unknown_flags(
                rest,
                &[
                    "--rpc-url",
                    "--rpc-cookie-file",
                    "--rpc-user",
                    "--rpc-pass",
                    "--network",
                    "--property-id",
                    "--amount-atomic",
                    "--owner-address",
                    "--sender-utxo",
                    "--change-address",
                    "--fee-rate-sat-vb",
                ],
            )?;
            let backend = build_regtest_backend(rest)?;
            let genesis = backend.genesis_hash().map_err(|e| e.to_string())?;
            let property_id = parse_u32_flag(rest, "--property-id", None)?;
            let _ = backend
                .omni_property_info(property_id)
                .map_err(|e| e.to_string())?;
            let amount = parse_u64_flag(rest, "--amount-atomic", None)?;
            let owner_addr = req_flag(rest, "--owner-address")?;
            let (_, owner_spk) = AssetNetwork::Regtest
                .parse_p2wpkh_address(owner_addr)
                .map_err(|e| e.to_string())?;
            let (sender_op, sender_sats, sender_kind) =
                parse_utxo_4(req_flag(rest, "--sender-utxo")?)?;
            let change_addr = AssetNetwork::Regtest
                .parse_address(req_flag(rest, "--change-address")?)
                .map_err(|e| e.to_string())?;
            let fee_rate = parse_u64_flag(rest, "--fee-rate-sat-vb", Some(2))?;

            let desc = derive_lock_descriptor(
                AssetNetwork::Regtest,
                &genesis,
                property_id,
                &owner_spk,
            )
            .map_err(|e| e.to_string())?;
            let built = build_unsigned_lock_tx(
                &desc,
                amount,
                sender_op,
                sender_sats,
                sender_kind,
                change_addr,
                fee_rate,
            )
            .map_err(|e| e.to_string())?;
            let lock_vout = built.tx.outputs.len() - 1;
            println!("lock_address={}", desc.lock_address.encode());
            println!("lock_script_pubkey={}", hex::encode(&desc.lock_script_pubkey));
            println!("redeem_script={}", hex::encode(&desc.redeem_script));
            println!("lock_vout={lock_vout}");
            println!("unsigned_tx_hex={}", hex::encode(&built.tx.serialize()));
            Ok(())
        }
        "build-mint" => {
            reject_unknown_flags(
                rest,
                &[
                    "--rpc-url",
                    "--rpc-cookie-file",
                    "--rpc-user",
                    "--rpc-pass",
                    "--network",
                    "--state",
                    "--lock-outpoint",
                    "--property-id",
                    "--amount-atomic",
                    "--owner-address",
                    "--funding-utxo",
                    "--change-address",
                    "--carrier-sats",
                    "--fee-sats",
                    "--min-confirmations",
                    "--max-scan-blocks",
                ],
            )?;
            let backend = build_regtest_backend(rest)?;
            let policy = parse_policy(rest)?;
            let store = MintClaimStore::open_or_create(PathBuf::from(req_flag(rest, "--state")?))
                .map_err(|e| e.to_string())?;
            let lock_op = CanonicalOutpoint::parse_str(req_flag(rest, "--lock-outpoint")?)
                .map_err(|e| e.to_string())?;
            let property_id = parse_u32_flag(rest, "--property-id", None)?;
            let amount = parse_u64_flag(rest, "--amount-atomic", None)?;
            let (_, owner_spk) = AssetNetwork::Regtest
                .parse_p2wpkh_address(req_flag(rest, "--owner-address")?)
                .map_err(|e| e.to_string())?;
            let (fund_op, fund_sats) = parse_utxo_3(req_flag(rest, "--funding-utxo")?)?;
            let change_addr = AssetNetwork::Regtest
                .parse_address(req_flag(rest, "--change-address")?)
                .map_err(|e| e.to_string())?;
            let carrier_sats =
                parse_u64_flag(rest, "--carrier-sats", Some(DEFAULT_INITIAL_CARRIER_SATS))?;
            let fee_sats = parse_u64_flag(rest, "--fee-sats", Some(1_000))?;

            let prep = prepare_mint(
                &backend,
                &store,
                lock_op,
                property_id,
                amount,
                &owner_spk,
                fund_op,
                fund_sats,
                carrier_sats,
                fee_sats,
                &change_addr.script_pubkey(),
                policy,
            )
            .map_err(|e| e.to_string())?;

            println!("lock_address={}", prep.descriptor.lock_address.encode());
            println!("lock_block_height={}", prep.lock_block_height);
            println!("lock_block_hash={}", hex::encode(&prep.lock_block_hash));
            println!("auth_block_height={}", prep.auth_block_height);
            println!("carrier_sats={carrier_sats}");
            println!("commitment={}", hex::encode(&prep.commitment));
            println!("unsigned_tx_hex={}", hex::encode(&prep.unsigned_tx.serialize()));
            Ok(())
        }
        "finalize-mint" => {
            reject_unknown_flags(
                rest,
                &[
                    "--rpc-url",
                    "--rpc-cookie-file",
                    "--rpc-user",
                    "--rpc-pass",
                    "--network",
                    "--lock-outpoint",
                    "--property-id",
                    "--amount-atomic",
                    "--owner-address",
                    "--signed-tx-hex",
                    "--mint-block-height",
                    "--proof-out",
                    "--min-confirmations",
                    "--max-scan-blocks",
                ],
            )?;
            let backend = build_regtest_backend(rest)?;
            let policy = parse_policy(rest)?;
            let lock_op = CanonicalOutpoint::parse_str(req_flag(rest, "--lock-outpoint")?)
                .map_err(|e| e.to_string())?;
            let property_id = parse_u32_flag(rest, "--property-id", None)?;
            let amount = parse_u64_flag(rest, "--amount-atomic", None)?;
            let (_, owner_spk) = AssetNetwork::Regtest
                .parse_p2wpkh_address(req_flag(rest, "--owner-address")?)
                .map_err(|e| e.to_string())?;
            let signed_tx = parse_signed_tx(req_flag(rest, "--signed-tx-hex")?)?;
            let mint_height = parse_u32_flag(rest, "--mint-block-height", None)?;
            let proof_out = Path::new(req_flag(rest, "--proof-out")?);

            let proof = finalize_mint(
                &backend,
                lock_op,
                property_id,
                amount,
                &owner_spk,
                &signed_tx,
                mint_height,
                policy,
            )
            .map_err(|e| e.to_string())?;
            proof.write_to_file(proof_out).map_err(|e| e.to_string())?;
            let step = proof.current_step().map_err(|e| e.to_string())?;
            println!("mint_txid={}", hex::encode(&step.txid));
            println!("carrier_outpoint={}", step.carrier_outpoint.to_canonical_string());
            println!("commitment={}", hex::encode(&step.commitment));
            println!("proof_out={}", proof_out.display());
            Ok(())
        }
        "build-transfer" => {
            reject_unknown_flags(
                rest,
                &[
                    "--rpc-url",
                    "--rpc-cookie-file",
                    "--rpc-user",
                    "--rpc-pass",
                    "--network",
                    "--proof",
                    "--to-address",
                    "--fee-sats",
                    "--min-confirmations",
                    "--max-scan-blocks",
                ],
            )?;
            let backend = build_regtest_backend(rest)?;
            let policy = parse_policy(rest)?;
            let proof = AssetProof::read_from_file(Path::new(req_flag(rest, "--proof")?))
                .map_err(|e| e.to_string())?;
            let (_, to_spk) = AssetNetwork::Regtest
                .parse_p2wpkh_address(req_flag(rest, "--to-address")?)
                .map_err(|e| e.to_string())?;
            let fee_sats = parse_u64_flag(rest, "--fee-sats", Some(500))?;

            let (unsigned_tx, new_sats, commitment) =
                prepare_transfer(&backend, &proof, &to_spk, fee_sats, policy)
                    .map_err(|e| e.to_string())?;
            println!("new_carrier_sats={new_sats}");
            println!("commitment={}", hex::encode(&commitment));
            println!("unsigned_tx_hex={}", hex::encode(&unsigned_tx.serialize()));
            Ok(())
        }
        "finalize-transfer" => {
            reject_unknown_flags(
                rest,
                &[
                    "--rpc-url",
                    "--rpc-cookie-file",
                    "--rpc-user",
                    "--rpc-pass",
                    "--network",
                    "--proof",
                    "--signed-tx-hex",
                    "--transfer-block-height",
                    "--proof-out",
                    "--min-confirmations",
                    "--max-scan-blocks",
                ],
            )?;
            let backend = build_regtest_backend(rest)?;
            let policy = parse_policy(rest)?;
            let prev_proof = AssetProof::read_from_file(Path::new(req_flag(rest, "--proof")?))
                .map_err(|e| e.to_string())?;
            let signed_tx = parse_signed_tx(req_flag(rest, "--signed-tx-hex")?)?;
            let xfer_height = parse_u32_flag(rest, "--transfer-block-height", None)?;
            let proof_out = Path::new(req_flag(rest, "--proof-out")?);

            let next_proof = finalize_transfer(
                &backend,
                &prev_proof,
                &signed_tx,
                xfer_height,
                policy,
            )
            .map_err(|e| e.to_string())?;
            next_proof
                .write_to_file(proof_out)
                .map_err(|e| e.to_string())?;
            let step = next_proof.current_step().map_err(|e| e.to_string())?;
            println!("transfer_txid={}", hex::encode(&step.txid));
            println!("carrier_outpoint={}", step.carrier_outpoint.to_canonical_string());
            println!("commitment={}", hex::encode(&step.commitment));
            println!("steps={}", next_proof.steps.len());
            println!("proof_out={}", proof_out.display());
            Ok(())
        }
        "verify" => {
            reject_unknown_flags(
                rest,
                &[
                    "--rpc-url",
                    "--rpc-cookie-file",
                    "--rpc-user",
                    "--rpc-pass",
                    "--network",
                    "--proof",
                    "--min-confirmations",
                    "--max-scan-blocks",
                ],
            )?;
            let backend = build_regtest_backend(rest)?;
            let policy = parse_policy(rest)?;
            let proof = AssetProof::read_from_file(Path::new(req_flag(rest, "--proof")?))
                .map_err(|e| e.to_string())?;

            let verified = verify_proof(&backend, &proof, policy).map_err(|e| e.to_string())?;
            println!("verified=true");
            println!("network={}", verified.network.canonical_tag());
            println!("genesis_hash={}", hex::encode(&verified.genesis_hash));
            println!("lock_address={}", verified.lock_address);
            println!("lock_outpoint={}", verified.lock_outpoint.to_canonical_string());
            println!("property_id={}", verified.property_id);
            println!("amount_atomic={}", verified.amount);
            println!(
                "current_carrier={}",
                verified.current_carrier_outpoint.to_canonical_string()
            );
            println!(
                "current_carrier_sats={}",
                verified.current_carrier_value_sats
            );
            println!("current_owner_address={}", verified.current_owner_address);
            println!(
                "current_commitment={}",
                hex::encode(&verified.current_commitment)
            );
            println!("steps={}", verified.step_count);
            println!("pinned_tip_height={}", verified.pinned_tip_height);
            println!("pinned_tip_hash={}", hex::encode(&verified.pinned_tip_hash));
            Ok(())
        }
        "inspect-proof" => {
            reject_unknown_flags(rest, &["--proof", "--network"])?;
            if let Some(net_arg) = flag_val(rest, "--network")? {
                if net_arg != "regtest" {
                    return Err(OutputAssetError::RegtestOnly(net_arg.to_string()).to_string());
                }
            }
            let proof = AssetProof::read_from_file(Path::new(req_flag(rest, "--proof")?))
                .map_err(|e| e.to_string())?;
            if proof.network != AssetNetwork::Regtest {
                return Err(
                    OutputAssetError::RegtestOnly(proof.network.canonical_tag().to_string())
                        .to_string(),
                );
            }
            let step = proof.current_step().map_err(|e| e.to_string())?;
            let owner_pkh = extract_p2wpkh_hash(&step.carrier_script_pubkey)
                .map_err(|e| e.to_string())?;
            let owner_addr = Address {
                network: proof.network.to_wire_network(),
                kind: AddressKind::P2wpkh(owner_pkh),
            }
            .encode();
            println!("version={}", proof.version);
            println!("network={}", proof.network.canonical_tag());
            println!("genesis_hash={}", hex::encode(&proof.genesis_hash));
            println!("lock_outpoint={}", proof.lock_outpoint.to_canonical_string());
            println!("lock_block_height={}", proof.lock_block_height);
            println!("property_id={}", proof.property_id);
            println!("amount_atomic={}", proof.amount);
            println!("steps={}", proof.steps.len());
            println!(
                "current_carrier={}",
                step.carrier_outpoint.to_canonical_string()
            );
            println!("current_carrier_sats={}", step.carrier_value_sats);
            println!("current_owner_address={owner_addr}");
            println!("current_commitment={}", hex::encode(&step.commitment));
            Ok(())
        }
        other => {
            eprintln!("{}", usage());
            Err(format!("unknown subcommand {other:?}"))
        }
    }
}
