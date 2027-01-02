//! CLI for `mastercoin-tx` — offline Class C payload builder, fee estimator,
//! transaction assembler/signer, and decoder (`OMNILAB-EVAL.md` §2(b)).

use std::env;
use std::process::ExitCode;

use mastercoin_tx::{
    audit_tx_quantum_exposure, build_class_c_tx, build_class_c_tx_with_min_fee, build_dex_pay_tx,
    build_ductor_anchor_tx, build_pq_recovery_bind_tx, build_send_to_many_with_hygiene,
    build_simple_send_with_hygiene, sign_p2pkh_input, sign_p2sh_p2wpkh_input,
    sign_p2tr_keypath_input, sign_p2wpkh_input, BuildClassCRequest, BuildDExPayRequest,
    BuildSendToManyRequest, BuildSimpleSendRequest, BuiltTransaction, PrevOut,
    QuantumHygienePolicy, SecretKey, SendToManyRecipient, SpendingKind, UtxoInput,
};
use mastercoin_wire::ductor_anchor::{
    ductor_profile_digest, is_canonical_chain_hash, DuctorL1Anchor, DUCTOR_BATCH_PROFILE_V1,
};
use mastercoin_wire::dust::{omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::pq_hash::{
    mcqr_claim_digest_with_network_tag, verify_hash_merkle_signature, HashMerkleKeypair,
    HashMerkleSignature, McqrBinding, McqrScheme, ZeroizingSeed,
};
use mastercoin_wire::script::{extract_tx_omni_class_c_payload, omni_class_c_script, p2tr_script_pubkey};
use mastercoin_wire::single_use::{SingleUseStore, WotsLeafKey};
use mastercoin_wire::tx::MAX_MONEY_SATS;
use mastercoin_wire::vsize::{estimate_vsize, fee_sats, op_return_output_size, InputType, OutputType};
use mastercoin_wire::vote::{
    offchain_ballot_digest, proposal_id_from_hex, McvtMessage, ProposalCreate, ProposalVote,
    FLAG_ALLOW_OFFCHAIN_BALLOTS, FLAG_INCLUDE_RESERVES,
};
use mastercoin_wire::{hex, Address, AddressKind, Network, OmniPayload, OutPoint, Transaction};

fn usage() {
    eprintln!(
        "mastercoin-tx — offline Mastercoin Class C transaction builder & signer

Usage:
  mastercoin-tx derive-address (--wif <wif|@path> | --wif-file <path>) [--network <mainnet|testnet|regtest>]
  mastercoin-tx payload simple-send --property <id> --amount <willets>
  mastercoin-tx payload dex-sell --property <id> [--action <new|update|cancel>] [--amount <willets>] [--btc-desired <sats>] [--time-limit <1..255>] [--min-fee <sats>]
  mastercoin-tx payload dex-accept --property <id> --amount <willets>
  mastercoin-tx payload proposal-create --property <id> --snapshot-height <h> --close-height <h> --options <2..16> --quorum-bps <0..10000> --threshold-bps <5001..10000> --proposal-hash <64hex> [--allow-offchain] [--include-reserves] [--min-proposer-bps <0..10000>]
  mastercoin-tx payload proposal-vote --proposal-id <64hex> --choice <0..16>
  mastercoin-tx payload offchain-vote-digest --network <mainnet|testnet|signet|regtest> --proposal-id <64hex> --voter <address> --choice <0..16> --nonce <u64>
  mastercoin-tx payload decode <payload_hex>
  mastercoin-tx estimate-fee --inputs <p2wpkh|p2sh-p2wpkh|p2pkh[,...]> --rate <sat/vB> [--payload-bytes <n>]
  mastercoin-tx build-send \\
      --property <id> --amount <willets> --to <address> \\
      --utxo <txid:vout:sats:kind[:wif|@wif_file]> [--utxo ...] \\
      [--fee-utxo <txid:vout:sats:kind[:wif|@wif_file]>] \\
      --change <address> --rate <sat/vB> [--min-relay-kvb <3000>] [--ref-sats <n>] [--quantum-safe-hygiene]
  mastercoin-tx build-send-to-many \\
      --property <id> --to <address:willets> [--to <address:willets> ...] \\
      --utxo <txid:vout:sats:kind[:wif]> [--fee-utxo <...>] \\
      --change <address> --rate <sat/vB> [--min-relay-kvb <3000>] [--allow-large-op-return] [--quantum-safe-hygiene]
  mastercoin-tx build-add-delegate --property <id> --delegate <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-remove-delegate --property <id> --delegate <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-grant --property <id> --amount <willets> [--info <str>] [--to <address>] --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-revoke --property <id> --amount <willets> [--memo <str>] --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-freeze --property <id> --amount <willets> --address <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-unfreeze --property <id> --amount <willets> --address <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-close-crowdsale --property <id> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx payload grant --property <id> --amount <willets> [--info <str>] [--to <address>]
  mastercoin-tx payload revoke --property <id> --amount <willets> [--memo <str>]
  mastercoin-tx payload freeze|unfreeze --property <id> --amount <willets> --address <address>
  mastercoin-tx payload close-crowdsale --property <id>
  mastercoin-tx build-send-nft --property <id> --start <u64> --end <u64> --to <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-set-nft-data --property <id> --start <u64> --end <u64> --issuer-data <true|false> --data <str> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-dex-sell --property <id> [--action <new|update|cancel>] [--amount <willets>] [--btc-desired <sats>] [--time-limit <1..255>] [--min-fee <sats>] --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB> [--min-relay-kvb <3000>]
  mastercoin-tx build-dex-accept --property <id> --amount <willets> --seller <address> [--min-fee-sats <sats>] --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB> [--min-relay-kvb <3000>] [--ref-sats <n>]
  mastercoin-tx build-dex-pay --seller <address> --amount-sats <sats> [--expected-seller <address>] [--expected-amount-sats <sats>] --utxo <...> [--utxo ...] --change <address> --rate <sat/vB> [--min-relay-kvb <3000>]
  mastercoin-tx build-swap ...
  mastercoin-tx build-activate-feature --feature <id> --activation-block <h> [--min-version <v>] --utxo <...> --change <address> --rate <sat/vB>
  mastercoin-tx build-proposal-create --property <id> --snapshot-height <h> --close-height <h> --options <2..16> --quorum-bps <0..10000> --threshold-bps <5001..10000> --proposal-hash <64hex> [--allow-offchain] [--include-reserves] [--min-proposer-bps <0..10000>] --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-proposal-vote --proposal-id <64hex> --choice <0..16> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-ductor-anchor --epoch-seq <u64> --entry-count <1..50000> --merkle-root <64hex> [--profile <str> | --profile-digest <32hex>] --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB> [--min-relay-kvb <3000>] [--quantum-safe-hygiene]
  mastercoin-tx verify-ductor-anchor (--tx <raw_tx_hex> | --op-return <script_hex>) [--expected-epoch <u64>] [--expected-count <u32>] [--expected-profile <str> | --expected-profile-digest <32hex>] [--index <usize> --chain-hash <64hex> (--path <hex1,hex2,...> | --sibling <64hex> ...)]
  mastercoin-tx pq-keygen (--seed-file <path> | --seed-hex <64hex>) [--height <1..10>] [--leaf-registry <path>] [--create-leaf-registry]
  mastercoin-tx pq-sign (--seed-file <path> | --seed-hex <64hex>) [--height <1..10>] --leaf <idx> --msg-hash <64hex> [--leaf-registry <path>] [--create-leaf-registry]
  mastercoin-tx pq-verify --root <64hex> --msg-hash <64hex> --sig <hex>
  mastercoin-tx pq-sign-claim (--seed-file <path> | --seed-hex <64hex>) [--height <1..10>] --leaf <idx> --network <mainnet|testnet|signet|regtest> --sender <address> --cutoff-height <h> --destination <pq_address> [--leaf-registry <path>] [--create-leaf-registry]
  mastercoin-tx pq-verify-claim --root <64hex> --network <mainnet|testnet|signet|regtest> --sender <address> --cutoff-height <h> --destination <pq_address> --sig <hex>
  mastercoin-tx build-pq-recovery-bind --pq-root <64hex> [--scheme <wots-merkle|slh-dsa|qsb-sha256>] --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx audit-quantum --tx <raw_tx_hex>
  mastercoin-tx audit-wallet-quantum --import <file> [--format json|text]
  mastercoin-tx plan-wallet-migration --import <file> --destination <address> [--format json|text]  (UNSIGNED migration plan: sweep skeletons for exposed entries to the user-supplied hashed-at-rest destination + MCQR bind plan for unbound hashed entries; never signs, never broadcasts, no network)  (read-only wallet scan: no keys/WIF/seeds accepted, no network, never signs or broadcasts; import = JSON array / CSV with header / plain address list; fields: address,txid,vout,sats,spent_from,first_reveal_txid,mcqr_bound,script_hex)
  mastercoin-tx sign-input --tx <hex> --index <n> --kind <p2pkh|p2sh-p2wpkh|p2wpkh|p2tr> [--sats <n>] (--wif <wif|@path> | --wif-file <path>)
  mastercoin-tx decode-tx <raw_tx_hex>
"
    );
}

const MAX_WIF_FILE_BYTES: usize = 256;

fn scrub_string_buf(s: &mut String) {
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    s.clear();
}

fn read_trimmed_wif_file(path: &str) -> Result<String, String> {
    use std::io::Read;
    if path.is_empty() {
        return Err("WIF file path must not be empty".to_string());
    }
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot open WIF secret file: {}", e))?;
    let mut buf = Vec::new();
    file.take((MAX_WIF_FILE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read WIF secret file: {}", e))?;
    if buf.len() > MAX_WIF_FILE_BYTES {
        for b in &mut buf {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        return Err("WIF secret file exceeds 256-byte limit".to_string());
    }
    let mut raw = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => {
            let mut bad = e.into_bytes();
            for b in &mut bad {
                unsafe { std::ptr::write_volatile(b, 0) };
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            return Err("WIF secret file is not valid UTF-8".to_string());
        }
    };
    let trimmed = raw.trim().to_string();
    scrub_string_buf(&mut raw);
    if trimmed.is_empty() {
        return Err("WIF secret file is empty".to_string());
    }
    Ok(trimmed)
}

fn secret_key_from_wif_or_at_file(spec: &str) -> Result<SecretKey, String> {
    if let Some(path) = spec.strip_prefix('@') {
        let mut wif = read_trimmed_wif_file(path)?;
        let res = SecretKey::from_wif(&wif);
        scrub_string_buf(&mut wif);
        res
    } else {
        SecretKey::from_wif(spec)
    }
}

fn load_cli_wif(inline: Option<String>, file: Option<String>) -> Result<SecretKey, String> {
    if inline.is_some() && file.is_some() {
        if let Some(mut s) = inline {
            scrub_string_buf(&mut s);
        }
        return Err("specify only one of --wif or --wif-file".to_string());
    }
    if let Some(path) = file {
        let mut wif = read_trimmed_wif_file(&path)?;
        let res = SecretKey::from_wif(&wif);
        scrub_string_buf(&mut wif);
        res
    } else if let Some(mut w) = inline {
        let res = secret_key_from_wif_or_at_file(&w);
        scrub_string_buf(&mut w);
        res
    } else {
        Err("--wif or --wif-file is required".to_string())
    }
}

fn format_unknown_flag(other: &str) -> String {
    if !other.starts_with('-') {
        return "unexpected positional argument '<redacted>'".to_string();
    }
    match other.split_once('=') {
        Some((flag, _)) => format!("unknown flag '{}=<redacted>'", flag),
        None => format!("unknown flag '{}'", other),
    }
}

fn parse_utxo_spec(spec: &str) -> Result<UtxoInput, String> {
    let parts: Vec<&str> = spec.splitn(5, ':').collect();
    if parts.len() != 4 && parts.len() != 5 {
        // Never echo the spec: the optional 5th field is a WIF secret.
        return Err(
            "invalid --utxo (expected txid:vout:sats:kind[:wif|@wif_file])".to_string(),
        );
    }
    if parts.len() == 5 && !parts[4].starts_with('@') && parts[4].contains(':') {
        return Err(
            "invalid --utxo (expected txid:vout:sats:kind[:wif|@wif_file])".to_string(),
        );
    }
    let outpoint = OutPoint::from_display_hex(
        parts[0],
        parts[1]
            .parse::<u32>()
            .map_err(|_| format!("invalid vout '{}'", parts[1]))?,
    )
    .map_err(|e| e.to_string())?;
    let value_sats = parts[2]
        .parse::<u64>()
        .map_err(|_| format!("invalid sats '{}'", parts[2]))?;
    let kind = SpendingKind::from_str_name(parts[3])?;
    let secret_key = if parts.len() == 5 && !parts[4].is_empty() {
        Some(secret_key_from_wif_or_at_file(parts[4])?)
    } else {
        None
    };
    Ok(UtxoInput {
        outpoint,
        value_sats,
        kind,
        secret_key,
    })
}

fn cmd_payload(args: &[String]) -> Result<(), String> {
    match args.first().map(|s| s.as_str()) {
        Some("grant") | Some("revoke") | Some("freeze") | Some("unfreeze")
        | Some("close-crowdsale") => {
            let sub = args[0].clone();
            cmd_payload_managed(&sub, &args[1..])
        }
        Some("simple-send") => {
            let mut prop: Option<u32> = None;
            let mut amount: Option<u64> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--property" => {
                        i += 1;
                        prop = Some(
                            args.get(i)
                                .ok_or("missing --property value")?
                                .parse()
                                .map_err(|_| "invalid --property u32")?,
                        );
                    }
                    "--amount" => {
                        i += 1;
                        amount = Some(
                            args.get(i)
                                .ok_or("missing --amount value")?
                                .parse()
                                .map_err(|_| "invalid --amount u64")?,
                        );
                    }
                    other => return Err(format_unknown_flag(other)),
                }
                i += 1;
            }
            let payload = OmniPayload::SimpleSend {
                property_id: prop.ok_or("--property is required")?,
                amount: amount.ok_or("--amount is required")?,
            };
            let raw = payload.encode();
            let spk = omni_class_c_script(&raw, true).map_err(|e| e.to_string())?;
            println!(
                "{{\"payload_hex\":\"{}\",\"op_return_script_hex\":\"{}\",\"script_bytes\":{}}}",
                hex::encode(&raw),
                hex::encode(&spk),
                spk.len()
            );
            Ok(())
        }
        Some("dex-sell") => {
            let payload = parse_dex_sell_payload(&args[1..])?;
            let raw = payload.encode();
            let spk = omni_class_c_script(&raw, true).map_err(|e| e.to_string())?;
            println!(
                "{{\"payload_hex\":\"{}\",\"op_return_script_hex\":\"{}\",\"script_bytes\":{}}}",
                hex::encode(&raw),
                hex::encode(&spk),
                spk.len()
            );
            Ok(())
        }
        Some("dex-accept") => {
            let payload = parse_dex_accept_payload(&args[1..])?;
            let raw = payload.encode();
            let spk = omni_class_c_script(&raw, true).map_err(|e| e.to_string())?;
            println!(
                "{{\"payload_hex\":\"{}\",\"op_return_script_hex\":\"{}\",\"script_bytes\":{}}}",
                hex::encode(&raw),
                hex::encode(&spk),
                spk.len()
            );
            Ok(())
        }
        Some("proposal-create") => {
            let (payload, _) = parse_proposal_create_args(&args[1..], false)?;
            let raw = payload.encode();
            let spk = omni_class_c_script(&raw, true).map_err(|e| e.to_string())?;
            println!(
                "{{\"payload_hex\":\"{}\",\"op_return_script_hex\":\"{}\",\"script_bytes\":{}}}",
                hex::encode(&raw),
                hex::encode(&spk),
                spk.len()
            );
            Ok(())
        }
        Some("proposal-vote") => {
            let (payload, _) = parse_proposal_vote_args(&args[1..], false)?;
            let raw = payload.encode();
            let spk = omni_class_c_script(&raw, true).map_err(|e| e.to_string())?;
            println!(
                "{{\"payload_hex\":\"{}\",\"op_return_script_hex\":\"{}\",\"script_bytes\":{}}}",
                hex::encode(&raw),
                hex::encode(&spk),
                spk.len()
            );
            Ok(())
        }
        Some("offchain-vote-digest") => {
            let digest = compute_offchain_vote_digest_from_args(&args[1..])?;
            println!("{{\"ballot_digest_hex\":\"{}\"}}", hex::encode(&digest));
            Ok(())
        }
        Some("decode") => {
            let h = args.get(1).ok_or("missing payload hex")?;
            let bytes = hex::decode(h).map_err(|e| e.to_string())?;
            let decoded = OmniPayload::decode(&bytes).map_err(|e| e.to_string())?;
            if let Some(mcvt_res) = McvtMessage::from_anydata_payload(&decoded) {
                println!("{:?} | mcvt={:?}", decoded, mcvt_res);
            } else {
                println!("{:?}", decoded);
            }
            Ok(())
        }
        _ => Err(
            "usage: mastercoin-tx payload <simple-send | dex-sell | dex-accept | proposal-create | proposal-vote | offchain-vote-digest | decode> ..."
                .to_string(),
        ),
    }
}

fn cmd_estimate_fee(args: &[String]) -> Result<(), String> {
    let mut inputs_str = "p2sh-p2wpkh".to_string();
    let mut rate: u64 = 10;
    let mut payload_bytes: usize = 16; // Simple Send default
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--inputs" => {
                i += 1;
                inputs_str = args.get(i).ok_or("missing --inputs")?.clone();
            }
            "--rate" => {
                i += 1;
                rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            "--payload-bytes" => {
                i += 1;
                payload_bytes = args
                    .get(i)
                    .ok_or("missing --payload-bytes")?
                    .parse()
                    .map_err(|_| "invalid --payload-bytes")?;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }
    let mut inputs = Vec::new();
    for tok in inputs_str.split(',') {
        let it = match tok.trim().to_ascii_lowercase().as_str() {
            "p2sh-p2wpkh" => InputType::P2shP2wpkh,
            "p2pkh" => InputType::P2pkh,
            "p2sh-p2pkh" => InputType::P2shP2pkh,
            "p2wpkh" => InputType::P2wpkh,
            "p2tr" => InputType::P2tr,
            other => return Err(format!("unknown input type '{}'", other)),
        };
        inputs.push(it);
    }
    let out_type = if inputs.iter().all(|&x| x == InputType::P2pkh) {
        OutputType::P2pkh
    } else {
        OutputType::P2shP2wpkh
    };
    if payload_bytes > 1_000_000 {
        return Err("invalid --payload-bytes (exceeds 1000000)".to_string());
    }
    let op_ret_size = op_return_output_size(
        4usize
            .checked_add(payload_bytes)
            .ok_or("invalid --payload-bytes (size overflow)")?,
    );
    let vsize = estimate_vsize(
        &inputs,
        &[op_ret_size, out_type.serialized_size(), out_type.serialized_size()],
    )
    .map_err(|e| e.to_string())?;
    let fee = fee_sats(vsize, rate);
    println!(
        "{{\"vsize\":{},\"rate_sat_vb\":{},\"fee_sats\":{},\"op_return_out_bytes\":{}}}",
        vsize, rate, fee, op_ret_size
    );
    Ok(())
}

fn cmd_build_send(args: &[String]) -> Result<(), String> {
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut recipient: Option<Address> = None;
    let mut change_address: Option<Address> = None;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut rate: u64 = 10;
    let mut min_relay_kvb: u64 = DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;
    let mut ref_sats: Option<u64> = None;
    let mut hygiene_policy = QuantumHygienePolicy::Permissive;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--property" => {
                i += 1;
                property_id = Some(
                    args.get(i)
                        .ok_or("missing --property")?
                        .parse()
                        .map_err(|_| "invalid --property")?,
                );
            }
            "--amount" => {
                i += 1;
                amount = Some(
                    args.get(i)
                        .ok_or("missing --amount")?
                        .parse()
                        .map_err(|_| "invalid --amount")?,
                );
            }
            "--to" => {
                i += 1;
                let s = args.get(i).ok_or("missing --to")?;
                recipient = Some(Address::parse(s).map_err(|e| e.to_string())?);
            }
            "--change" => {
                i += 1;
                let s = args.get(i).ok_or("missing --change")?;
                change_address = Some(Address::parse(s).map_err(|e| e.to_string())?);
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--rate" => {
                i += 1;
                rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            "--min-relay-kvb" => {
                i += 1;
                min_relay_kvb = args
                    .get(i)
                    .ok_or("missing --min-relay-kvb")?
                    .parse()
                    .map_err(|_| "invalid --min-relay-kvb")?;
            }
            "--ref-sats" => {
                i += 1;
                ref_sats = Some(
                    args.get(i)
                        .ok_or("missing --ref-sats")?
                        .parse()
                        .map_err(|_| "invalid --ref-sats")?,
                );
            }
            "--quantum-safe-hygiene" => {
                hygiene_policy = QuantumHygienePolicy::StrictAtRest;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let recipient = recipient.ok_or("--to is required")?;
    let change_address = change_address.ok_or("--change is required")?;
    // Recipient, change, and every signing key must agree on the network
    // family; scripts are network-free, so without this check a mainnet
    // WIF would happily sign a testnet-encoded payment (and vice versa).
    if recipient.network != change_address.network {
        return Err(format!(
            "network mismatch: --to is {:?} but --change is {:?}",
            recipient.network, change_address.network
        ));
    }
    let want_mainnet = recipient.network == Network::Mainnet;
    for u in sender_inputs.iter().chain(fee_inputs.iter()) {
        if let Some(sk) = &u.secret_key {
            if (sk.network == Network::Mainnet) != want_mainnet {
                return Err(
                    "network mismatch: a --utxo/--fee-utxo WIF belongs to a different network family than --to/--change"
                        .to_string(),
                );
            }
        }
    }
    let req = BuildSimpleSendRequest {
        property_id: property_id.ok_or("--property is required")?,
        amount: amount.ok_or("--amount is required")?,
        recipient,
        sender_inputs,
        fee_inputs,
        change_address,
        fee_rate_sat_vb: rate,
        min_relay_fee_sat_kvb: min_relay_kvb,
        reference_amount_sats: ref_sats,
    };

    let built = build_simple_send_with_hygiene(&req, hygiene_policy)?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"reference_sats\":{},\"change_sats\":{},\"fee_sats\":{},\"modeled_vsize\":{},\"actual_vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.reference_sats,
        built.change_sats,
        built.fee_sats,
        built.modeled_vsize,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_decode_tx(args: &[String]) -> Result<(), String> {
    let raw_hex = args.first().ok_or("missing raw_tx_hex")?;
    let raw = hex::decode(raw_hex).map_err(|e| e.to_string())?;
    let tx = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
    let omni_payload = match extract_tx_omni_class_c_payload(&tx) {
        Some((idx, p)) => {
            let decoded = OmniPayload::decode(&p).map_err(|e| e.to_string())?;
            Some((idx, hex::encode(&p), format!("{:?}", decoded)))
        }
        None => None,
    };
    let dust_info: Vec<u64> = tx
        .outputs
        .iter()
        .map(|o| omni_dust_threshold(&o.script_pubkey, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB))
        .collect();
    println!(
        "{{\"txid\":\"{}\",\"inputs\":{},\"outputs\":{},\"weight\":{},\"vsize\":{},\"omni_dust_thresholds_3000\":{:?},\"omni_payload\":{}}}",
        tx.txid_hex(),
        tx.inputs.len(),
        tx.outputs.len(),
        tx.weight(),
        tx.vsize(),
        dust_info,
        match omni_payload {
            Some((vout, phex, desc)) => format!(
                "{{\"vout\":{},\"hex\":\"{}\",\"decoded\":{:?}}}",
                vout, phex, desc
            ),
            None => "null".to_string(),
        }
    );
    Ok(())
}

fn cmd_sign_input(args: &[String]) -> Result<(), String> {
    let mut tx_hex: Option<String> = None;
    let mut index: usize = 0;
    let mut kind = SpendingKind::P2pkh;
    let mut sats: u64 = 0;
    let mut wif: Option<String> = None;
    let mut wif_file: Option<String> = None;
    let mut prevouts_arg: Vec<PrevOut> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tx" => {
                i += 1;
                tx_hex = Some(args.get(i).ok_or("missing --tx")?.clone());
            }
            "--index" => {
                i += 1;
                index = args
                    .get(i)
                    .ok_or("missing --index")?
                    .parse()
                    .map_err(|_| "invalid --index")?;
            }
            "--kind" => {
                i += 1;
                kind = SpendingKind::from_str_name(args.get(i).ok_or("missing --kind")?)?;
            }
            "--sats" => {
                i += 1;
                sats = args
                    .get(i)
                    .ok_or("missing --sats")?
                    .parse()
                    .map_err(|_| "invalid --sats")?;
            }
            "--prevout" => {
                i += 1;
                let spec = args.get(i).ok_or("missing --prevout")?;
                let (sats_str, addr_str) = spec
                    .split_once(':')
                    .ok_or_else(|| format!("invalid --prevout '{}' (expected sats:address)", spec))?;
                let value_sats = sats_str
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --prevout sats '{}'", sats_str))?;
                let addr = Address::parse(addr_str).map_err(|e| e.to_string())?;
                prevouts_arg.push(PrevOut {
                    value_sats,
                    script_pubkey: addr.script_pubkey(),
                });
            }
            "--wif" => {
                i += 1;
                wif = Some(args.get(i).ok_or("missing --wif")?.clone());
            }
            "--wif-file" => {
                i += 1;
                let p = args.get(i).ok_or("missing --wif-file")?;
                if p.starts_with("--") {
                    return Err("missing --wif-file".to_string());
                }
                wif_file = Some(p.clone());
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let raw = hex::decode(&tx_hex.ok_or("--tx is required")?).map_err(|e| e.to_string())?;
    let mut tx = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
    if index >= tx.inputs.len() {
        return Err(format!("input index {} out of range", index));
    }
    let sk = load_cli_wif(wif, wif_file)?;
    match kind {
        SpendingKind::P2pkh => sign_p2pkh_input(&mut tx, index, &sk)?,
        SpendingKind::P2shP2wpkh => {
            if sats == 0 {
                return Err("--sats is required for p2sh-p2wpkh signing".to_string());
            }
            sign_p2sh_p2wpkh_input(&mut tx, index, sats, &sk)?;
        }
        SpendingKind::P2wpkh => {
            if sats == 0 {
                return Err("--sats is required for p2wpkh signing".to_string());
            }
            sign_p2wpkh_input(&mut tx, index, sats, &sk)?;
        }
        SpendingKind::P2tr => {
            let prevouts = if !prevouts_arg.is_empty() {
                prevouts_arg
            } else if tx.inputs.len() == 1 && sats > 0 {
                vec![PrevOut {
                    value_sats: sats,
                    script_pubkey: p2tr_script_pubkey(&sk.taproot_output_xonly()),
                }]
            } else {
                return Err(
                    "p2tr signing requires --prevout <sats:address> for every input (or --sats for single-input tx)"
                        .to_string(),
                );
            };
            sign_p2tr_keypath_input(&mut tx, index, &prevouts, &sk)?;
        }
    }
    let signed_hex = hex::encode(&tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed_input\":{},\"raw_tx_hex\":\"{}\"}}",
        tx.txid_hex(),
        index,
        signed_hex
    );
    Ok(())
}

fn parse_dex_sell_action(s: &str) -> Result<u8, String> {
    match s.to_ascii_lowercase().as_str() {
        "new" | "1" => Ok(1),
        "update" | "2" => Ok(2),
        "cancel" | "3" => Ok(3),
        other => Err(format!(
            "invalid --action '{}' (expected new|update|cancel or 1|2|3)",
            other
        )),
    }
}

fn parse_dex_sell_payload(args: &[String]) -> Result<OmniPayload, String> {
    let mut property_id: Option<u32> = None;
    let mut sub_action: u8 = 1;
    let mut amount_for_sale: u64 = 0;
    let mut amount_desired: u64 = 0;
    let mut time_limit: Option<u8> = None;
    let mut min_fee: u64 = 0;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--property" => {
                i += 1;
                property_id = Some(
                    args.get(i)
                        .ok_or("missing --property")?
                        .parse()
                        .map_err(|_| "invalid --property u32")?,
                );
            }
            "--action" => {
                i += 1;
                sub_action = parse_dex_sell_action(args.get(i).ok_or("missing --action")?)?;
            }
            "--amount" => {
                i += 1;
                amount_for_sale = args
                    .get(i)
                    .ok_or("missing --amount")?
                    .parse()
                    .map_err(|_| "invalid --amount u64")?;
            }
            "--btc-desired" => {
                i += 1;
                amount_desired = args
                    .get(i)
                    .ok_or("missing --btc-desired")?
                    .parse()
                    .map_err(|_| "invalid --btc-desired u64")?;
            }
            "--time-limit" => {
                i += 1;
                time_limit = Some(
                    args.get(i)
                        .ok_or("missing --time-limit")?
                        .parse()
                        .map_err(|_| "invalid --time-limit u8")?,
                );
            }
            "--min-fee" => {
                i += 1;
                min_fee = args
                    .get(i)
                    .ok_or("missing --min-fee")?
                    .parse()
                    .map_err(|_| "invalid --min-fee u64")?;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let property_id = property_id.ok_or("--property is required")?;
    if property_id == 0 {
        return Err("--property must be >= 1".to_string());
    }
    let resolved_time_limit = if sub_action == 3 {
        if amount_for_sale != 0 || amount_desired != 0 || min_fee != 0 || time_limit.unwrap_or(0) != 0
        {
            return Err(
                "cancel action requires --amount, --btc-desired, --time-limit, and --min-fee to be 0 or omitted"
                    .to_string(),
            );
        }
        0
    } else {
        let tl = time_limit.unwrap_or(10);
        if amount_for_sale == 0 || amount_for_sale > i64::MAX as u64 {
            return Err(
                "--amount must be in 1..=9223372036854775807 (i64::MAX) for new/update"
                    .to_string(),
            );
        }
        if amount_desired == 0 || amount_desired > MAX_MONEY_SATS {
            return Err(format!(
                "--btc-desired must be in 1..={} sats for new/update",
                MAX_MONEY_SATS
            ));
        }
        if tl == 0 {
            return Err("--time-limit must be in 1..=255 blocks for new/update".to_string());
        }
        if min_fee > MAX_MONEY_SATS {
            return Err(format!("--min-fee must be <= {} sats", MAX_MONEY_SATS));
        }
        tl
    };

    Ok(OmniPayload::DexSell {
        property_id,
        amount_for_sale,
        amount_desired,
        time_limit: resolved_time_limit,
        min_fee,
        sub_action,
    })
}

fn parse_dex_accept_payload(args: &[String]) -> Result<OmniPayload, String> {
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--property" => {
                i += 1;
                property_id = Some(
                    args.get(i)
                        .ok_or("missing --property")?
                        .parse()
                        .map_err(|_| "invalid --property u32")?,
                );
            }
            "--amount" => {
                i += 1;
                amount = Some(
                    args.get(i)
                        .ok_or("missing --amount")?
                        .parse()
                        .map_err(|_| "invalid --amount u64")?,
                );
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }
    let property_id = property_id.ok_or("--property is required")?;
    let amount = amount.ok_or("--amount is required")?;
    if property_id == 0 {
        return Err("--property must be >= 1".to_string());
    }
    if amount == 0 || amount > i64::MAX as u64 {
        return Err("--amount must be in 1..=9223372036854775807 (i64::MAX)".to_string());
    }
    Ok(OmniPayload::DexAccept {
        property_id,
        amount,
    })
}

fn build_dex_sell_json(args: &[String]) -> Result<String, String> {
    let mut payload_args = Vec::new();
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: Option<u64> = None;
    let mut min_relay_kvb: u64 = DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = Some(
                    args.get(i)
                        .ok_or("missing --rate")?
                        .parse()
                        .map_err(|_| "invalid --rate")?,
                );
            }
            "--min-relay-kvb" => {
                i += 1;
                min_relay_kvb = args
                    .get(i)
                    .ok_or("missing --min-relay-kvb")?
                    .parse()
                    .map_err(|_| "invalid --min-relay-kvb")?;
            }
            other @ ("--property" | "--action" | "--amount" | "--btc-desired" | "--time-limit"
            | "--min-fee") => {
                payload_args.push(other.to_string());
                i += 1;
                payload_args.push(
                    args.get(i)
                        .ok_or_else(|| format!("missing {} value", other))?
                        .clone(),
                );
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let payload = parse_dex_sell_payload(&payload_args)?;
    let built = build_class_c_tx(&BuildClassCRequest {
        payload,
        recipient: None,
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate.ok_or("--rate is required")?,
        min_relay_fee_sat_kvb: min_relay_kvb,
        reference_amount_sats: None,
    })?;

    let raw_hex = hex::encode(&built.tx.serialize());
    Ok(format!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    ))
}

fn cmd_build_dex_sell(args: &[String]) -> Result<(), String> {
    println!("{}", build_dex_sell_json(args)?);
    Ok(())
}

fn build_dex_accept_json(args: &[String]) -> Result<String, String> {
    let mut payload_args = Vec::new();
    let mut seller: Option<Address> = None;
    let mut min_fee_sats: u64 = 0;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: Option<u64> = None;
    let mut min_relay_kvb: u64 = DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;
    let mut ref_sats: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seller" => {
                i += 1;
                seller = Some(
                    Address::parse(args.get(i).ok_or("missing --seller")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--min-fee-sats" => {
                i += 1;
                min_fee_sats = args
                    .get(i)
                    .ok_or("missing --min-fee-sats")?
                    .parse()
                    .map_err(|_| "invalid --min-fee-sats u64")?;
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = Some(
                    args.get(i)
                        .ok_or("missing --rate")?
                        .parse()
                        .map_err(|_| "invalid --rate")?,
                );
            }
            "--min-relay-kvb" => {
                i += 1;
                min_relay_kvb = args
                    .get(i)
                    .ok_or("missing --min-relay-kvb")?
                    .parse()
                    .map_err(|_| "invalid --min-relay-kvb")?;
            }
            "--ref-sats" => {
                i += 1;
                ref_sats = Some(
                    args.get(i)
                        .ok_or("missing --ref-sats")?
                        .parse()
                        .map_err(|_| "invalid --ref-sats")?,
                );
            }
            other @ ("--property" | "--amount") => {
                payload_args.push(other.to_string());
                i += 1;
                payload_args.push(
                    args.get(i)
                        .ok_or_else(|| format!("missing {} value", other))?
                        .clone(),
                );
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    if min_fee_sats > MAX_MONEY_SATS {
        return Err(format!("--min-fee-sats must be <= {} sats", MAX_MONEY_SATS));
    }
    let payload = parse_dex_accept_payload(&payload_args)?;
    let built = build_class_c_tx_with_min_fee(
        &BuildClassCRequest {
            payload,
            recipient: Some(seller.ok_or("--seller is required")?),
            sender_inputs,
            fee_inputs,
            change_address: change_addr.ok_or("--change is required")?,
            fee_rate_sat_vb: fee_rate.ok_or("--rate is required")?,
            min_relay_fee_sat_kvb: min_relay_kvb,
            reference_amount_sats: ref_sats,
        },
        min_fee_sats,
    )?;

    let raw_hex = hex::encode(&built.tx.serialize());
    Ok(format!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"reference_sats\":{},\"min_fee_sats\":{},\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.reference_sats,
        min_fee_sats,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    ))
}

fn cmd_build_dex_accept(args: &[String]) -> Result<(), String> {
    println!("{}", build_dex_accept_json(args)?);
    Ok(())
}

fn build_dex_pay_json(args: &[String]) -> Result<String, String> {
    let mut seller: Option<Address> = None;
    let mut amount_sats: Option<u64> = None;
    let mut expected_seller: Option<Address> = None;
    let mut expected_amount_sats: Option<u64> = None;
    let mut buyer_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: Option<u64> = None;
    let mut min_relay_kvb: u64 = DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seller" => {
                i += 1;
                seller = Some(
                    Address::parse(args.get(i).ok_or("missing --seller")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--amount-sats" => {
                i += 1;
                amount_sats = Some(
                    args.get(i)
                        .ok_or("missing --amount-sats")?
                        .parse()
                        .map_err(|_| "invalid --amount-sats u64")?,
                );
            }
            "--expected-seller" => {
                i += 1;
                expected_seller = Some(
                    Address::parse(args.get(i).ok_or("missing --expected-seller")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--expected-amount-sats" => {
                i += 1;
                expected_amount_sats = Some(
                    args.get(i)
                        .ok_or("missing --expected-amount-sats")?
                        .parse()
                        .map_err(|_| "invalid --expected-amount-sats u64")?,
                );
            }
            "--utxo" => {
                i += 1;
                buyer_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = Some(
                    args.get(i)
                        .ok_or("missing --rate")?
                        .parse()
                        .map_err(|_| "invalid --rate")?,
                );
            }
            "--min-relay-kvb" => {
                i += 1;
                min_relay_kvb = args
                    .get(i)
                    .ok_or("missing --min-relay-kvb")?
                    .parse()
                    .map_err(|_| "invalid --min-relay-kvb")?;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let seller_addr = seller.ok_or("--seller is required")?;
    let pay_sats = amount_sats.ok_or("--amount-sats is required")?;
    if let Some(exp_seller) = expected_seller {
        if seller_addr.script_pubkey() != exp_seller.script_pubkey()
            || seller_addr.network != exp_seller.network
        {
            return Err(format!(
                "seller address {} does not match --expected-seller {}",
                seller_addr.encode(),
                exp_seller.encode()
            ));
        }
    }
    if let Some(exp_sats) = expected_amount_sats {
        if pay_sats != exp_sats {
            return Err(format!(
                "amount {} sat does not match --expected-amount-sats {} sat",
                pay_sats, exp_sats
            ));
        }
    }

    let built = build_dex_pay_tx(&BuildDExPayRequest {
        seller: seller_addr,
        amount_sats: pay_sats,
        buyer_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate.ok_or("--rate is required")?,
        min_relay_fee_sat_kvb: min_relay_kvb,
    })?;

    let exodus_sats = built.tx.outputs.first().map(|o| o.value).unwrap_or(0);
    let raw_hex = hex::encode(&built.tx.serialize());
    Ok(format!(
        "{{\"txid\":\"{}\",\"signed\":{},\"exodus_sats\":{},\"payment_sats\":{},\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        exodus_sats,
        built.reference_sats,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    ))
}

fn cmd_build_dex_pay(args: &[String]) -> Result<(), String> {
    println!("{}", build_dex_pay_json(args)?);
    Ok(())
}

fn cmd_build_swap(args: &[String]) -> Result<(), String> {
    let mut sell_prop: Option<u32> = None;
    let mut sell_amount: u64 = 0;
    let mut buy_prop: Option<u32> = None;
    let mut buy_amount: u64 = 0;
    let mut cancel_pair = false;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sell-property" => {
                i += 1;
                sell_prop = Some(
                    args.get(i)
                        .ok_or("missing --sell-property")?
                        .parse()
                        .map_err(|_| "invalid --sell-property")?,
                );
            }
            "--sell-amount" => {
                i += 1;
                sell_amount = args
                    .get(i)
                    .ok_or("missing --sell-amount")?
                    .parse()
                    .map_err(|_| "invalid --sell-amount")?;
            }
            "--buy-property" => {
                i += 1;
                buy_prop = Some(
                    args.get(i)
                        .ok_or("missing --buy-property")?
                        .parse()
                        .map_err(|_| "invalid --buy-property")?,
                );
            }
            "--buy-amount" => {
                i += 1;
                buy_amount = args
                    .get(i)
                    .ok_or("missing --buy-amount")?
                    .parse()
                    .map_err(|_| "invalid --buy-amount")?;
            }
            "--cancel-pair" => {
                cancel_pair = true;
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = Some(
                    args.get(i)
                        .ok_or("missing --rate")?
                        .parse()
                        .map_err(|_| "invalid --rate")?,
                );
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let sp = sell_prop.ok_or("--sell-property is required")?;
    let bp = buy_prop.ok_or("--buy-property is required")?;
    let payload = if cancel_pair {
        OmniPayload::MetaDexCancelPair {
            property_for_sale: sp,
            property_desired: bp,
        }
    } else {
        if sell_amount == 0 || buy_amount == 0 {
            return Err("--sell-amount and --buy-amount must be > 0".to_string());
        }
        OmniPayload::MetaDexTrade {
            property_for_sale: sp,
            amount_for_sale: sell_amount,
            property_desired: bp,
            amount_desired: buy_amount,
        }
    };

    let built = build_class_c_tx(&BuildClassCRequest {
        payload,
        recipient: None,
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate.ok_or("--rate is required")?,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })?;

    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_build_activate_feature(args: &[String]) -> Result<(), String> {
    let mut feature_id: Option<u16> = None;
    let mut activation_block: Option<u32> = None;
    let mut min_client_version: u32 = 999;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--feature" => {
                i += 1;
                feature_id = Some(
                    args.get(i)
                        .ok_or("missing --feature")?
                        .parse()
                        .map_err(|_| "invalid --feature")?,
                );
            }
            "--activation-block" => {
                i += 1;
                activation_block = Some(
                    args.get(i)
                        .ok_or("missing --activation-block")?
                        .parse()
                        .map_err(|_| "invalid --activation-block")?,
                );
            }
            "--min-version" => {
                i += 1;
                min_client_version = args
                    .get(i)
                    .ok_or("missing --min-version")?
                    .parse()
                    .map_err(|_| "invalid --min-version")?;
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = Some(
                    args.get(i)
                        .ok_or("missing --rate")?
                        .parse()
                        .map_err(|_| "invalid --rate")?,
                );
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let built = build_class_c_tx(&BuildClassCRequest {
        payload: OmniPayload::ActivateFeature {
            feature_id: feature_id.ok_or("--feature is required")?,
            activation_block: activation_block.ok_or("--activation-block is required")?,
            min_client_version,
        },
        recipient: None,
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate.ok_or("--rate is required")?,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })?;

    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_derive_address(args: &[String]) -> Result<(), String> {
    let mut wif: Option<String> = None;
    let mut wif_file: Option<String> = None;
    let mut net_override: Option<Network> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--wif" => {
                i += 1;
                wif = Some(args.get(i).ok_or("missing --wif")?.clone());
            }
            "--wif-file" => {
                i += 1;
                let p = args.get(i).ok_or("missing --wif-file")?;
                if p.starts_with("--") {
                    return Err("missing --wif-file".to_string());
                }
                wif_file = Some(p.clone());
            }
            "--network" => {
                i += 1;
                let s = args.get(i).ok_or("missing --network")?;
                net_override = Some(match s.to_ascii_lowercase().as_str() {
                    "mainnet" | "main" => Network::Mainnet,
                    "testnet" | "test" => Network::Testnet,
                    "regtest" | "reg" => Network::Regtest,
                    other => {
                        return Err(format!(
                            "unknown --network '{}' (use mainnet, testnet, or regtest)",
                            other
                        ))
                    }
                });
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let sk = load_cli_wif(wif, wif_file)?;
    if !sk.compressed {
        return Err(
            "derive-address requires a compressed WIF (SegWit requires compressed public keys)"
                .to_string(),
        );
    }
    let network = net_override.unwrap_or(sk.network);
    let pk = sk.compressed_pubkey();
    let p2pkh = Address::p2pkh_from_pubkey(&pk, network).encode();
    let p2sh_p2wpkh = Address::p2sh_p2wpkh_from_pubkey(&pk, network).encode();
    let p2wpkh = Address::p2wpkh_from_pubkey(&pk, network).encode();
    let p2tr = Address::p2tr_from_xonly(&sk.taproot_output_xonly(), network).encode();
    println!(
        "{{\"p2pkh\":\"{}\",\"p2sh_p2wpkh\":\"{}\",\"p2wpkh\":\"{}\",\"p2tr\":\"{}\",\"pubkey_hex\":\"{}\"}}",
        p2pkh,
        p2sh_p2wpkh,
        p2wpkh,
        p2tr,
        hex::encode(&pk)
    );
    Ok(())
}

fn cmd_build_send_to_many(args: &[String]) -> Result<(), String> {
    let mut property_id: Option<u32> = None;
    let mut recipients: Vec<SendToManyRecipient> = Vec::new();
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_address: Option<Address> = None;
    let mut rate: u64 = 10;
    let mut min_relay_kvb: u64 = DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;
    let mut allow_large_op_return = false;
    let mut hygiene_policy = QuantumHygienePolicy::Permissive;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--property" => {
                i += 1;
                property_id = Some(
                    args.get(i)
                        .ok_or("missing --property")?
                        .parse()
                        .map_err(|_| "invalid --property")?,
                );
            }
            "--to" => {
                i += 1;
                let spec = args.get(i).ok_or("missing --to")?;
                let (addr_str, amt_str) = spec
                    .split_once(':')
                    .ok_or_else(|| format!("invalid --to '{}' (expected address:willets)", spec))?;
                let address = Address::parse(addr_str).map_err(|e| e.to_string())?;
                let amount = amt_str
                    .parse::<u64>()
                    .map_err(|_| format!("invalid willets amount '{}'", amt_str))?;
                recipients.push(SendToManyRecipient {
                    address,
                    amount,
                    reference_amount_sats: None,
                });
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_address = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            "--min-relay-kvb" => {
                i += 1;
                min_relay_kvb = args
                    .get(i)
                    .ok_or("missing --min-relay-kvb")?
                    .parse()
                    .map_err(|_| "invalid --min-relay-kvb")?;
            }
            "--allow-large-op-return" => {
                allow_large_op_return = true;
            }
            "--quantum-safe-hygiene" => {
                hygiene_policy = QuantumHygienePolicy::StrictAtRest;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let req = BuildSendToManyRequest {
        property_id: property_id.ok_or("--property is required")?,
        recipients,
        sender_inputs,
        fee_inputs,
        change_address: change_address.ok_or("--change is required")?,
        fee_rate_sat_vb: rate,
        min_relay_fee_sat_kvb: min_relay_kvb,
        allow_large_op_return,
    };
    let built = build_send_to_many_with_hygiene(&req, hygiene_policy)?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"recipients\":{},\"reference_sats\":{},\"change_sats\":{},\"fee_sats\":{},\"modeled_vsize\":{},\"actual_vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        req.recipients.len(),
        built.reference_sats,
        built.change_sats,
        built.fee_sats,
        built.modeled_vsize,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_build_delegate(args: &[String], add: bool) -> Result<(), String> {
    let mut property_id: Option<u32> = None;
    let mut delegate: Option<Address> = None;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: u64 = 10;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--property" => {
                i += 1;
                property_id = Some(
                    args.get(i)
                        .ok_or("missing --property")?
                        .parse()
                        .map_err(|_| "invalid --property")?,
                );
            }
            "--delegate" => {
                i += 1;
                delegate = Some(
                    Address::parse(args.get(i).ok_or("missing --delegate")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let pid = property_id.ok_or("--property is required")?;
    let payload = if add {
        OmniPayload::AddDelegate { property_id: pid }
    } else {
        OmniPayload::RemoveDelegate { property_id: pid }
    };
    let built = build_class_c_tx(&BuildClassCRequest {
        payload,
        recipient: Some(delegate.ok_or("--delegate is required")?),
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"reference_sats\":{},\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.reference_sats,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

// ---- Managed property ops (issue #245): grant / revoke / freeze / unfreeze / close-crowdsale ----

struct ManagedOpArgs {
    payload: OmniPayload,
    to: Option<Address>,
    target: Option<Address>,
    sender_inputs: Vec<UtxoInput>,
    fee_inputs: Vec<UtxoInput>,
    change_addr: Option<Address>,
    fee_rate: u64,
}

/// Omni freeze/unfreeze payload address encoding: 33-byte witness form for
/// P2WSH/P2TR, otherwise the 21-byte `[version || hash160]` form.
fn omni_freeze_address_bytes(addr: &Address) -> Vec<u8> {
    if let Some(w) = addr.to_omni_witness_address_bytes() {
        w.to_vec()
    } else {
        addr.to_omni_address_bytes().to_vec()
    }
}

fn parse_managed_op(sub: &str, args: &[String]) -> Result<ManagedOpArgs, String> {
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut info: String = String::new();
    let mut memo: String = String::new();
    let mut to: Option<Address> = None;
    let mut target: Option<Address> = None;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: u64 = 10;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--property" => {
                i += 1;
                property_id = Some(
                    args.get(i)
                        .ok_or("missing --property")?
                        .parse()
                        .map_err(|_| "invalid --property")?,
                );
            }
            "--amount" => {
                i += 1;
                amount = Some(
                    args.get(i)
                        .ok_or("missing --amount")?
                        .parse()
                        .map_err(|_| "invalid --amount")?,
                );
            }
            "--info" => {
                i += 1;
                info = args.get(i).ok_or("missing --info")?.clone();
            }
            "--memo" => {
                i += 1;
                memo = args.get(i).ok_or("missing --memo")?.clone();
            }
            "--to" => {
                i += 1;
                to = Some(
                    Address::parse(args.get(i).ok_or("missing --to")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--address" => {
                i += 1;
                target = Some(
                    Address::parse(args.get(i).ok_or("missing --address")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let pid = property_id.ok_or("--property is required")?;
    let freeze_bytes = target.as_ref().map(omni_freeze_address_bytes);
    let payload = match sub {
        "grant" => OmniPayload::Grant {
            property_id: pid,
            amount: amount.ok_or("--amount is required")?,
            info,
        },
        "revoke" => OmniPayload::Revoke {
            property_id: pid,
            amount: amount.ok_or("--amount is required")?,
            memo,
        },
        "freeze" => OmniPayload::FreezeTokens {
            property_id: pid,
            amount: amount.ok_or("--amount is required")?,
            address_bytes: freeze_bytes.ok_or("--address is required")?,
        },
        "unfreeze" => OmniPayload::UnfreezeTokens {
            property_id: pid,
            amount: amount.ok_or("--amount is required")?,
            address_bytes: freeze_bytes.ok_or("--address is required")?,
        },
        "close-crowdsale" => OmniPayload::CloseCrowdsale { property_id: pid },
        other => return Err(format!("unknown managed op '{}'", other)),
    };
    Ok(ManagedOpArgs {
        payload,
        to,
        target,
        sender_inputs,
        fee_inputs,
        change_addr,
        fee_rate,
    })
}

fn cmd_payload_managed(sub: &str, args: &[String]) -> Result<(), String> {
    let parsed = parse_managed_op(sub, args)?;
    let raw = parsed.payload.encode();
    let spk = omni_class_c_script(&raw, true).map_err(|e| e.to_string())?;
    println!(
        "{{\"payload_hex\":\"{}\",\"op_return_script_hex\":\"{}\",\"script_bytes\":{}}}",
        hex::encode(&raw),
        hex::encode(&spk),
        spk.len()
    );
    Ok(())
}

/// Derive the sender address from the first sender UTXO, matching
/// `omnicore.cpp` Class C sender selection (`vin[0]`, not the first keyed
/// input). Returns `None` when that first input carries no key, because its
/// address cannot be determined from the `--utxo` spec alone.
/// Comparison is by scriptPubKey elsewhere, so the WIF network (testnet for
/// regtest keys) does not affect the result.
fn sender_address_from_inputs(inputs: &[UtxoInput]) -> Option<Address> {
    let first = inputs.first()?;
    let sk = first.secret_key.as_ref()?;
    let addr = match first.kind {
        SpendingKind::P2pkh => Address {
            network: sk.network,
            kind: AddressKind::P2pkh(mastercoin_wire::hash::hash160(&sk.sec1_pubkey_bytes())),
        },
        SpendingKind::P2shP2wpkh => {
            Address::p2sh_p2wpkh_from_pubkey(&sk.compressed_pubkey(), sk.network)
        }
        SpendingKind::P2wpkh => {
            Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), sk.network)
        }
        SpendingKind::P2tr => Address::p2tr_from_xonly(&sk.taproot_output_xonly(), sk.network),
    };
    Some(addr)
}

fn script_pubkey_to_address(spk: &[u8], network: Network) -> Option<Address> {
    use mastercoin_wire::script::{OP_0, OP_1, OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160};
    if spk.len() == 25 && spk[0] == OP_DUP && spk[1] == OP_HASH160 && spk[2] == 20 && spk[23] == OP_EQUALVERIFY && spk[24] == OP_CHECKSIG {
        let mut h = [0u8; 20]; h.copy_from_slice(&spk[3..23]);
        return Some(Address { network, kind: AddressKind::P2pkh(h) });
    }
    if spk.len() == 23 && spk[0] == OP_HASH160 && spk[1] == 20 && spk[22] == OP_EQUAL {
        let mut h = [0u8; 20]; h.copy_from_slice(&spk[2..22]);
        return Some(Address { network, kind: AddressKind::P2sh(h) });
    }
    if spk.len() == 22 && spk[0] == OP_0 && spk[1] == 20 {
        let mut h = [0u8; 20]; h.copy_from_slice(&spk[2..22]);
        return Some(Address { network, kind: AddressKind::P2wpkh(h) });
    }
    if spk.len() == 34 && spk[0] == OP_0 && spk[1] == 32 {
        let mut h = [0u8; 32]; h.copy_from_slice(&spk[2..34]);
        return Some(Address { network, kind: AddressKind::P2wsh(h) });
    }
    if spk.len() == 34 && spk[0] == OP_1 && spk[1] == 32 {
        let mut x = [0u8; 32]; x.copy_from_slice(&spk[2..34]);
        return Some(Address { network, kind: AddressKind::P2tr(x) });
    }
    None
}

fn is_exodus_script_address(addr: &Address) -> bool {
    const EXODUS_MAINNET_PKH: [u8; 20] = [0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b, 0x23, 0x39, 0xd2, 0x42];
    const EXODUS_TESTNET_PKH: [u8; 20] = [0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93, 0x62, 0xef, 0x18, 0xe5];
    matches!(addr.kind, AddressKind::P2pkh(h) if h == EXODUS_MAINNET_PKH || h == EXODUS_TESTNET_PKH)
}

/// Which output `parse_class_c_tx` / omnicore.cpp will pick as the reference:
/// highest-vout non-Exodus spendable output, skipping the first output that
/// pays the sender. On mainnet witness outputs are never activated in
/// omnicore (WITNESS_V0/V1_BLOCK = NEVER_ACTIVATED), so they are ignored there.
fn parser_reference_address(tx: &Transaction, sender_spk: Option<&[u8]>, network: Network) -> Option<Address> {
    let mut candidates: Vec<Address> = Vec::new();
    for txo in &tx.outputs {
        if let Some(addr) = script_pubkey_to_address(&txo.script_pubkey, network) {
            if is_exodus_script_address(&addr) { continue; }
            if network == Network::Mainnet && addr.is_witness() { continue; }
            candidates.push(addr);
        }
    }
    if candidates.len() <= 1 {
        return candidates.into_iter().next();
    }
    let mut change_removed = false;
    let mut selected: Option<Address> = None;
    for addr in candidates {
        if !change_removed {
            if let Some(spk) = sender_spk {
                if addr.script_pubkey() == spk {
                    change_removed = true;
                    continue;
                }
            }
        }
        selected = Some(addr);
    }
    selected
}

fn build_managed_tx(sub: &str, args: &[String]) -> Result<BuiltTransaction, String> {
    let parsed = parse_managed_op(sub, args)?;
    let change = parsed.change_addr.clone().ok_or("--change is required")?;
    let sender = sender_address_from_inputs(&parsed.sender_inputs);
    let recipient = match sub {
        "grant" => Some(parsed.to.clone().unwrap_or_else(|| change.clone())),
        "freeze" | "unfreeze" => Some(parsed.target.clone().ok_or("--address is required")?),
        _ => None,
    };
    // Intended recipient: --to for a grant, the sender for a self-grant,
    // the target for freeze/unfreeze. A self-grant fails closed when the
    // sender cannot be determined (the first sender UTXO carries no key):
    // falling back to the change address would silently accept a grant
    // that credits --change instead of the sender.
    // Revoke and close-crowdsale debit/act on the sender and imply no recipient.
    let intended: Option<Address> = match sub {
        "grant" => Some(match &parsed.to {
            Some(to) => to.clone(),
            None => sender.clone().ok_or_else(|| {
                "refusing grant: cannot determine the sender address for a self-grant because the first --utxo carries no key (no :wif); add the sender key to the first --utxo or pass an explicit --to recipient".to_string()
            })?,
        }),
        "freeze" | "unfreeze" => recipient.clone(),
        _ => None,
    };
    // Refuse witness recipients on mainnet explicitly: omnicore never
    // activates witness outputs there, so such a reference would be ignored
    // and the tokens would be credited to the change/sponsor output instead.
    for addr in [&intended, &recipient].into_iter().flatten() {
        if addr.network == Network::Mainnet && addr.is_witness() {
            return Err(format!(
                "refusing {}: witness recipient {} cannot be a Class C reference on mainnet (witness outputs are ignored there and the tokens would be credited to another output)",
                sub, addr.encode()
            ));
        }
    }
    let built = build_class_c_tx(&BuildClassCRequest {
        payload: parsed.payload,
        recipient,
        sender_inputs: parsed.sender_inputs,
        fee_inputs: parsed.fee_inputs,
        change_address: change.clone(),
        fee_rate_sat_vb: parsed.fee_rate,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })?;
    // Never hand out a signed transaction whose parsed-back reference differs
    // from the intended recipient.
    if let Some(intended_addr) = &intended {
        let sender_spk = sender.as_ref().map(|a| a.script_pubkey());
        let network = intended_addr.network;
        // Regtest/testnet encodings share scripts; script comparison below is
        // network-insensitive, so the choice of network here only affects the
        // mainnet witness filter, which the pre-check already handled.
        let parsed_ref = parser_reference_address(&built.tx, sender_spk.as_deref(), network);
        let matches = parsed_ref.as_ref().map(|a| a.script_pubkey()) == Some(intended_addr.script_pubkey());
        if !matches {
            let got = parsed_ref.as_ref().map(|a| a.encode()).unwrap_or_else(|| "<none>".to_string());
            return Err(format!(
                "refusing {}: the reference output the parser will pick is {} instead of the intended recipient {}; the built transaction was discarded and not signed for broadcast",
                sub, got, intended_addr.encode()
            ));
        }
    }
    Ok(built)
}

fn cmd_build_managed(sub: &str, args: &[String]) -> Result<(), String> {
    let built = build_managed_tx(sub, args)?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"reference_sats\":{},\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.reference_sats,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_build_send_nft(args: &[String]) -> Result<(), String> {
    let mut property_id: Option<u32> = None;
    let mut token_start: Option<u64> = None;
    let mut token_end: Option<u64> = None;
    let mut recipient: Option<Address> = None;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: u64 = 10;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--property" => {
                i += 1;
                property_id = Some(
                    args.get(i)
                        .ok_or("missing --property")?
                        .parse()
                        .map_err(|_| "invalid --property")?,
                );
            }
            "--start" => {
                i += 1;
                token_start = Some(
                    args.get(i)
                        .ok_or("missing --start")?
                        .parse()
                        .map_err(|_| "invalid --start")?,
                );
            }
            "--end" => {
                i += 1;
                token_end = Some(
                    args.get(i)
                        .ok_or("missing --end")?
                        .parse()
                        .map_err(|_| "invalid --end")?,
                );
            }
            "--to" => {
                i += 1;
                recipient = Some(
                    Address::parse(args.get(i).ok_or("missing --to")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let start = token_start.ok_or("--start is required")?;
    let end = token_end.ok_or("--end is required")?;
    if start == 0 || end < start || end > i64::MAX as u64 {
        return Err(format!(
            "NFT token range requires 1 <= start <= end <= {}",
            i64::MAX
        ));
    }
    let built = build_class_c_tx(&BuildClassCRequest {
        payload: OmniPayload::SendNonFungible {
            property_id: property_id.ok_or("--property is required")?,
            token_start: start,
            token_end: end,
        },
        recipient: Some(recipient.ok_or("--to is required")?),
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"reference_sats\":{},\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.reference_sats,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_build_set_nft_data(args: &[String]) -> Result<(), String> {
    let mut property_id: Option<u32> = None;
    let mut token_start: Option<u64> = None;
    let mut token_end: Option<u64> = None;
    let mut issuer_data: Option<bool> = None;
    let mut data: Option<String> = None;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut fee_rate: u64 = 10;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--property" => {
                i += 1;
                property_id = Some(
                    args.get(i)
                        .ok_or("missing --property")?
                        .parse()
                        .map_err(|_| "invalid --property")?,
                );
            }
            "--start" => {
                i += 1;
                token_start = Some(
                    args.get(i)
                        .ok_or("missing --start")?
                        .parse()
                        .map_err(|_| "invalid --start")?,
                );
            }
            "--end" => {
                i += 1;
                token_end = Some(
                    args.get(i)
                        .ok_or("missing --end")?
                        .parse()
                        .map_err(|_| "invalid --end")?,
                );
            }
            "--issuer-data" => {
                i += 1;
                let s = args.get(i).ok_or("missing --issuer-data")?;
                issuer_data = Some(match s.to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" => true,
                    "false" | "0" | "no" => false,
                    other => {
                        return Err(format!(
                            "invalid --issuer-data '{}' (use true or false)",
                            other
                        ))
                    }
                });
            }
            "--data" => {
                i += 1;
                data = Some(args.get(i).ok_or("missing --data")?.clone());
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                fee_rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate")?;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let start = token_start.ok_or("--start is required")?;
    let end = token_end.ok_or("--end is required")?;
    if start == 0 || end < start || end > i64::MAX as u64 {
        return Err(format!(
            "NFT token range requires 1 <= start <= end <= {}",
            i64::MAX
        ));
    }
    let data_str = data.ok_or("--data is required")?;
    if data_str.contains('\0') {
        return Err("--data cannot contain NUL bytes".to_string());
    }
    let built = build_class_c_tx(&BuildClassCRequest {
        payload: OmniPayload::SetNonFungibleData {
            property_id: property_id.ok_or("--property is required")?,
            token_start: start,
            token_end: end,
            issuer: if issuer_data.ok_or("--issuer-data is required")? {
                1
            } else {
                0
            },
            data: data_str,
        },
        recipient: None,
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

struct ProposalTxFlags {
    sender_inputs: Vec<UtxoInput>,
    fee_inputs: Vec<UtxoInput>,
    change_addr: Option<Address>,
    fee_rate: u64,
}

impl Default for ProposalTxFlags {
    fn default() -> Self {
        Self {
            sender_inputs: Vec::new(),
            fee_inputs: Vec::new(),
            change_addr: None,
            fee_rate: 10,
        }
    }
}

fn parse_32_byte_hex_flag(val: &str, flag_name: &str) -> Result<[u8; 32], String> {
    proposal_id_from_hex(val)
        .map_err(|_| format!("invalid {}: expected 64 hex chars (32 bytes)", flag_name))
}

fn compute_offchain_vote_digest_from_args(args: &[String]) -> Result<[u8; 32], String> {
    let mut network_tag: Option<String> = None;
    let mut proposal_id: Option<[u8; 32]> = None;
    let mut voter: Option<String> = None;
    let mut choice: Option<u8> = None;
    let mut nonce: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--network" => {
                i += 1;
                network_tag = Some(args.get(i).ok_or("missing --network value")?.clone());
            }
            "--proposal-id" => {
                i += 1;
                let s = args.get(i).ok_or("missing --proposal-id value")?;
                proposal_id = Some(parse_32_byte_hex_flag(s, "--proposal-id")?);
            }
            "--voter" => {
                i += 1;
                let s = args.get(i).ok_or("missing --voter value")?;
                if s.starts_with("--") {
                    return Err("missing --voter value".to_string());
                }
                voter = Some(s.clone());
            }
            "--choice" => {
                i += 1;
                choice = Some(
                    args.get(i)
                        .ok_or("missing --choice value")?
                        .parse()
                        .map_err(|_| "invalid --choice u8")?,
                );
            }
            "--nonce" => {
                i += 1;
                nonce = Some(
                    args.get(i)
                        .ok_or("missing --nonce value")?
                        .parse()
                        .map_err(|_| "invalid --nonce u64")?,
                );
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }
    offchain_ballot_digest(
        network_tag.as_deref().ok_or("--network is required")?,
        &proposal_id.ok_or("--proposal-id is required")?,
        voter.as_deref().ok_or("--voter is required")?,
        choice.ok_or("--choice is required")?,
        nonce.ok_or("--nonce is required")?,
    )
    .map_err(|e| e.to_string())
}

fn parse_proposal_create_args(
    args: &[String],
    allow_tx_flags: bool,
) -> Result<(OmniPayload, ProposalTxFlags), String> {
    let mut property_id: Option<u32> = None;
    let mut snapshot_height: Option<u32> = None;
    let mut close_height: Option<u32> = None;
    let mut options_count: Option<u8> = None;
    let mut quorum_bps: Option<u16> = None;
    let mut threshold_bps: Option<u16> = None;
    let mut proposal_hash: Option<[u8; 32]> = None;
    let mut flags: u8 = 0;
    let mut min_proposer_bps: u16 = 0;
    let mut tx_flags = ProposalTxFlags::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--property" => {
                i += 1;
                property_id = Some(
                    args.get(i)
                        .ok_or("missing --property")?
                        .parse()
                        .map_err(|_| "invalid --property u32")?,
                );
            }
            "--snapshot-height" => {
                i += 1;
                snapshot_height = Some(
                    args.get(i)
                        .ok_or("missing --snapshot-height")?
                        .parse()
                        .map_err(|_| "invalid --snapshot-height u32")?,
                );
            }
            "--close-height" => {
                i += 1;
                close_height = Some(
                    args.get(i)
                        .ok_or("missing --close-height")?
                        .parse()
                        .map_err(|_| "invalid --close-height u32")?,
                );
            }
            "--options" => {
                i += 1;
                options_count = Some(
                    args.get(i)
                        .ok_or("missing --options")?
                        .parse()
                        .map_err(|_| "invalid --options u8")?,
                );
            }
            "--quorum-bps" => {
                i += 1;
                quorum_bps = Some(
                    args.get(i)
                        .ok_or("missing --quorum-bps")?
                        .parse()
                        .map_err(|_| "invalid --quorum-bps u16")?,
                );
            }
            "--threshold-bps" => {
                i += 1;
                threshold_bps = Some(
                    args.get(i)
                        .ok_or("missing --threshold-bps")?
                        .parse()
                        .map_err(|_| "invalid --threshold-bps u16")?,
                );
            }
            "--proposal-hash" => {
                i += 1;
                let s = args.get(i).ok_or("missing --proposal-hash")?;
                proposal_hash = Some(parse_32_byte_hex_flag(s, "--proposal-hash")?);
            }
            "--allow-offchain" => {
                flags |= FLAG_ALLOW_OFFCHAIN_BALLOTS;
            }
            "--include-reserves" => {
                flags |= FLAG_INCLUDE_RESERVES;
            }
            "--min-proposer-bps" => {
                i += 1;
                min_proposer_bps = args
                    .get(i)
                    .ok_or("missing --min-proposer-bps")?
                    .parse()
                    .map_err(|_| "invalid --min-proposer-bps u16")?;
            }
            "--utxo" if allow_tx_flags => {
                i += 1;
                tx_flags
                    .sender_inputs
                    .push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" if allow_tx_flags => {
                i += 1;
                tx_flags
                    .fee_inputs
                    .push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" if allow_tx_flags => {
                i += 1;
                tx_flags.change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" if allow_tx_flags => {
                i += 1;
                tx_flags.fee_rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate u64")?;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }
    let msg = McvtMessage::ProposalCreate(ProposalCreate {
        property_id: property_id.ok_or("--property is required")?,
        snapshot_height: snapshot_height.ok_or("--snapshot-height is required")?,
        close_height: close_height.ok_or("--close-height is required")?,
        options_count: options_count.ok_or("--options is required")?,
        quorum_bps: quorum_bps.ok_or("--quorum-bps is required")?,
        threshold_bps: threshold_bps.ok_or("--threshold-bps is required")?,
        flags,
        proposal_hash: proposal_hash.ok_or("--proposal-hash is required")?,
        min_proposer_bps,
    });
    Ok((msg.to_anydata_payload().map_err(|e| e.to_string())?, tx_flags))
}

fn parse_proposal_vote_args(
    args: &[String],
    allow_tx_flags: bool,
) -> Result<(OmniPayload, ProposalTxFlags), String> {
    let mut proposal_id: Option<[u8; 32]> = None;
    let mut choice: Option<u8> = None;
    let mut tx_flags = ProposalTxFlags::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--proposal-id" => {
                i += 1;
                let s = args.get(i).ok_or("missing --proposal-id")?;
                proposal_id = Some(parse_32_byte_hex_flag(s, "--proposal-id")?);
            }
            "--choice" => {
                i += 1;
                choice = Some(
                    args.get(i)
                        .ok_or("missing --choice")?
                        .parse()
                        .map_err(|_| "invalid --choice u8")?,
                );
            }
            "--utxo" if allow_tx_flags => {
                i += 1;
                tx_flags
                    .sender_inputs
                    .push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" if allow_tx_flags => {
                i += 1;
                tx_flags
                    .fee_inputs
                    .push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" if allow_tx_flags => {
                i += 1;
                tx_flags.change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" if allow_tx_flags => {
                i += 1;
                tx_flags.fee_rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate u64")?;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }
    let msg = McvtMessage::ProposalVote(ProposalVote {
        proposal_id: proposal_id.ok_or("--proposal-id is required")?,
        choice: choice.ok_or("--choice is required")?,
    });
    Ok((msg.to_anydata_payload().map_err(|e| e.to_string())?, tx_flags))
}

fn cmd_build_proposal(args: &[String], is_create: bool) -> Result<(), String> {
    let (payload, tx_flags) = if is_create {
        parse_proposal_create_args(args, true)?
    } else {
        parse_proposal_vote_args(args, true)?
    };
    let built = build_class_c_tx(&BuildClassCRequest {
        payload,
        recipient: None,
        sender_inputs: tx_flags.sender_inputs,
        fee_inputs: tx_flags.fee_inputs,
        change_address: tx_flags.change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: tx_flags.fee_rate,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn parse_mcqr_scheme_flag(s: &str) -> Result<McqrScheme, String> {
    match s.to_ascii_lowercase().as_str() {
        "wots-merkle" | "hash-merkle" | "1" => Ok(McqrScheme::HashMerkleWotsSha256),
        "slh-dsa" | "slh-dsa-sha2-128s" | "2" => Ok(McqrScheme::SlhDsaSha2_128s),
        "qsb-sha256" | "qsb" | "3" => Ok(McqrScheme::QsbScriptSha256),
        other => Err(format!(
            "unknown --scheme '{}' (expected wots-merkle, slh-dsa, or qsb-sha256)",
            other
        )),
    }
}

/// Canonical leaf registry for a seed file: `wots-leaf-registry-<pq_root>.wal`
/// in the seed file's directory, derived from the root — never the seed filename —
/// so a copied/renamed seed in that same directory resolves to the same registry
/// (#482 SR-2). A copy in another directory is a different path and does not
/// share this registry.
fn canonical_leaf_registry(seed_file: &str, kp: &HashMerkleKeypair) -> std::path::PathBuf {
    let dir = std::path::Path::new(seed_file)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    SingleUseStore::wots_leaf_registry_path(dir, &kp.root())
}

fn resolve_leaf_registry(
    explicit: Option<&str>,
    seed_file: Option<&str>,
    kp: &HashMerkleKeypair,
) -> Result<std::path::PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(std::path::PathBuf::from(p));
    }
    if let Some(s) = seed_file {
        return Ok(canonical_leaf_registry(s, kp));
    }
    Err("--leaf-registry <path> is required when --seed-hex is inline (WOTS+ leaf pin must persist across restarts)".to_string())
}

/// Open the leaf registry bound to `kp.root()`. A missing registry is created only
/// when `create` is set by an explicit `--create-leaf-registry`; signing and
/// keygen otherwise refuse to recreate an empty registry.
fn open_leaf_store(
    path: &std::path::Path,
    kp: &HashMerkleKeypair,
    create: bool,
) -> Result<SingleUseStore, String> {
    let root = kp.root();
    if create && !path.exists() {
        SingleUseStore::create_for_pq_root(path, root)
    } else {
        SingleUseStore::open_for_pq_root(path, root)
    }
    .map_err(|e| e.to_string())
}

fn pin_pq_leaf_before_sign(
    explicit: Option<&str>,
    seed_file: Option<&str>,
    kp: &HashMerkleKeypair,
    leaf: u32,
    digest: &[u8; 32],
    create: bool,
) -> Result<(), String> {
    let registry = resolve_leaf_registry(explicit, seed_file, kp)?;
    let store = open_leaf_store(&registry, kp, create)?;
    store
        .claim_pin_digest(WotsLeafKey::new(kp.root(), leaf), *digest)
        .map_err(|e| e.to_string())
}

fn cmd_pq_keygen(args: &[String]) -> Result<(), String> {
    let mut seed: Option<ZeroizingSeed> = None;
    let mut seed_file: Option<String> = None;
    let mut leaf_registry: Option<String> = None;
    let mut create_leaf_registry = false;
    let mut saw_seed_flag = false;
    let mut height: u8 = 6;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--create-leaf-registry" => {
                create_leaf_registry = true;
            }
            "--leaf-registry" => {
                i += 1;
                let s = args.get(i).ok_or("missing --leaf-registry")?;
                if s.starts_with("--") {
                    return Err("missing --leaf-registry path".to_string());
                }
                leaf_registry = Some(s.clone());
            }
            "--seed-file" => {
                if saw_seed_flag {
                    return Err("specify only one of --seed-file or --seed-hex".to_string());
                }
                saw_seed_flag = true;
                i += 1;
                let s = args.get(i).ok_or("missing --seed-file")?;
                if s.starts_with("--") {
                    return Err("missing --seed-file path".to_string());
                }
                seed_file = Some(s.clone());
                seed = Some(
                    ZeroizingSeed::from_file(std::path::Path::new(s))
                        .map_err(|e| format!("invalid --seed-file: {}", e))?,
                );
            }
            "--seed-hex" => {
                if saw_seed_flag {
                    return Err("specify only one of --seed-file or --seed-hex".to_string());
                }
                saw_seed_flag = true;
                i += 1;
                let s = args.get(i).ok_or("missing --seed-hex")?;
                seed = Some(
                    ZeroizingSeed::from_hex_str(s)
                        .map_err(|e| format!("invalid --seed-hex: {}", e))?,
                );
            }
            "--height" => {
                i += 1;
                height = args
                    .get(i)
                    .ok_or("missing --height")?
                    .parse()
                    .map_err(|_| "invalid --height u8")?;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }
    let seed = seed.ok_or("--seed-file or --seed-hex is required")?;
    let kp = HashMerkleKeypair::from_zeroizing_seed(&seed, height).map_err(|e| e.to_string())?;
    drop(seed);
    // Keygen never creates a leaf registry unless `--create-leaf-registry` is
    // given. Re-running keygen must not resurrect leaves for a key that already
    // signed. Without the flag, an existing registry is opened and verified.
    if create_leaf_registry || seed_file.is_some() || leaf_registry.is_some() {
        let registry = resolve_leaf_registry(leaf_registry.as_deref(), seed_file.as_deref(), &kp)?;
        if create_leaf_registry {
            eprintln!(
                "warning: --create-leaf-registry creates an empty WOTS+ leaf registry; \
                 doing this for a key that has already signed resurrects its leaves"
            );
            let _ = open_leaf_store(&registry, &kp, true)?;
        } else if registry.exists() {
            let _ = open_leaf_store(&registry, &kp, false)?;
        }
    }
    let binding = McqrBinding::new(McqrScheme::HashMerkleWotsSha256, kp.root())
        .map_err(|e| e.to_string())?;
    let payload_hex = hex::encode(&binding.to_omni_payload().map_err(|e| e.to_string())?.encode());
    println!(
        "{{\"scheme\":\"wots-merkle-sha256\",\"height\":{},\"max_signatures\":{},\"pq_root\":\"{}\",\"pub_seed\":\"{}\",\"mcqr_payload_hex\":\"{}\"}}",
        kp.height(),
        kp.max_signatures(),
        hex::encode(&kp.root()),
        hex::encode(&kp.pub_seed()),
        payload_hex
    );
    Ok(())
}

fn cmd_pq_sign(args: &[String]) -> Result<(), String> {
    let mut seed: Option<ZeroizingSeed> = None;
    let mut seed_file: Option<String> = None;
    let mut leaf_registry: Option<String> = None;
    let mut create_leaf_registry = false;
    let mut saw_seed_flag = false;
    let mut height: u8 = 6;
    let mut leaf: Option<u32> = None;
    let mut msg_hash: Option<[u8; 32]> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seed-file" => {
                if saw_seed_flag {
                    return Err("specify only one of --seed-file or --seed-hex".to_string());
                }
                saw_seed_flag = true;
                i += 1;
                let s = args.get(i).ok_or("missing --seed-file")?;
                if s.starts_with("--") {
                    return Err("missing --seed-file path".to_string());
                }
                seed_file = Some(s.clone());
                seed = Some(
                    ZeroizingSeed::from_file(std::path::Path::new(s))
                        .map_err(|e| format!("invalid --seed-file: {}", e))?,
                );
            }
            "--seed-hex" => {
                if saw_seed_flag {
                    return Err("specify only one of --seed-file or --seed-hex".to_string());
                }
                saw_seed_flag = true;
                i += 1;
                let s = args.get(i).ok_or("missing --seed-hex")?;
                seed = Some(
                    ZeroizingSeed::from_hex_str(s)
                        .map_err(|e| format!("invalid --seed-hex: {}", e))?,
                );
            }
            "--height" => {
                i += 1;
                height = args
                    .get(i)
                    .ok_or("missing --height")?
                    .parse()
                    .map_err(|_| "invalid --height u8")?;
            }
            "--leaf" => {
                i += 1;
                leaf = Some(
                    args.get(i)
                        .ok_or("missing --leaf")?
                        .parse()
                        .map_err(|_| "invalid --leaf u32")?,
                );
            }
            "--msg-hash" => {
                i += 1;
                let s = args.get(i).ok_or("missing --msg-hash")?;
                msg_hash = Some(parse_32_byte_hex_flag(s, "--msg-hash")?);
            }
            "--leaf-registry" => {
                i += 1;
                let s = args.get(i).ok_or("missing --leaf-registry")?;
                if s.starts_with("--") {
                    return Err("missing --leaf-registry path".to_string());
                }
                leaf_registry = Some(s.clone());
            }
            "--create-leaf-registry" => {
                create_leaf_registry = true;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }
    let seed = seed.ok_or("--seed-file or --seed-hex is required")?;
    let leaf_idx = leaf.ok_or("--leaf is required")?;
    let mh = msg_hash.ok_or("--msg-hash is required")?;
    let kp = HashMerkleKeypair::from_zeroizing_seed(&seed, height).map_err(|e| e.to_string())?;
    drop(seed);
    if leaf_idx >= kp.max_signatures() {
        return Err(format!(
            "--leaf {leaf_idx} is out of range for height {} (max {})",
            kp.height(),
            kp.max_signatures()
        ));
    }
    pin_pq_leaf_before_sign(
        leaf_registry.as_deref(),
        seed_file.as_deref(),
        &kp,
        leaf_idx,
        &mh,
        create_leaf_registry,
    )?;
    let sig = kp.sign_at_leaf(leaf_idx, &mh).map_err(|e| e.to_string())?;
    let sig_bytes = sig.to_bytes();
    println!(
        "{{\"pq_root\":\"{}\",\"height\":{},\"leaf\":{},\"sig_bytes\":{},\"sig_hex\":\"{}\"}}",
        hex::encode(&kp.root()),
        kp.height(),
        leaf_idx,
        sig_bytes.len(),
        hex::encode(&sig_bytes)
    );
    Ok(())
}

fn cmd_pq_verify(args: &[String]) -> Result<(), String> {
    let mut root: Option<[u8; 32]> = None;
    let mut msg_hash: Option<[u8; 32]> = None;
    let mut sig_hex: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                let s = args.get(i).ok_or("missing --root")?;
                root = Some(parse_32_byte_hex_flag(s, "--root")?);
            }
            "--msg-hash" => {
                i += 1;
                let s = args.get(i).ok_or("missing --msg-hash")?;
                msg_hash = Some(parse_32_byte_hex_flag(s, "--msg-hash")?);
            }
            "--sig" => {
                i += 1;
                let s = args.get(i).ok_or("missing --sig")?;
                if s.starts_with("--") {
                    return Err("missing --sig value".to_string());
                }
                sig_hex = Some(s.clone());
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }
    let root = root.ok_or("--root is required")?;
    let mh = msg_hash.ok_or("--msg-hash is required")?;
    let sig_raw = hex::decode(&sig_hex.ok_or("--sig is required")?).map_err(|e| e.to_string())?;
    let sig = HashMerkleSignature::from_bytes(&sig_raw).map_err(|e| e.to_string())?;
    if !verify_hash_merkle_signature(&root, &mh, &sig) {
        return Err("HashMerkle WOTS+-SHA256 signature verification FAILED".to_string());
    }
    println!(
        "{{\"verified\":true,\"height\":{},\"leaf\":{},\"pq_root\":\"{}\"}}",
        sig.height,
        sig.leaf_index,
        hex::encode(&root)
    );
    Ok(())
}

const MAX_CLI_PQ_CLAIM_SIG_HEX_LEN: usize = 8_192;
const EXODUS_MAINNET_STR: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const EXODUS_TESTNET_STR: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn validate_mcqr_claim_inputs<'a>(
    raw_network: &'a str,
    raw_sender: &'a str,
    cutoff_height: u32,
    raw_dest: &'a str,
) -> Result<(&'static str, &'a str, &'a str, [u8; 32]), String> {
    let net_trimmed = raw_network.trim();
    if net_trimmed.is_empty() || net_trimmed.len() > 32 {
        return Err("--network must be 1..=32 ASCII characters".to_string());
    }
    let canonical_net = match net_trimmed.to_ascii_lowercase().as_str() {
        "mainnet" | "main" => "mainnet",
        "testnet" | "test" => "testnet",
        "signet" => "signet",
        "regtest" | "reg" => "regtest",
        other => {
            return Err(format!(
                "unknown --network '{}' (expected mainnet, testnet, signet, or regtest)",
                other
            ))
        }
    };
    let sender = raw_sender.trim();
    if sender.is_empty() || sender.len() > 128 || !sender.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err("--sender must be 1..=128 printable non-space ASCII characters".to_string());
    }
    if sender == EXODUS_MAINNET_STR || sender == EXODUS_TESTNET_STR {
        return Err("Exodus burn address cannot submit MCQR recovery claims".to_string());
    }
    let dest = raw_dest.trim();
    if dest.is_empty() || dest.len() > 256 || !dest.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(
            "--destination must be 1..=256 printable non-space ASCII characters".to_string(),
        );
    }
    let digest = mcqr_claim_digest_with_network_tag(canonical_net, sender, cutoff_height, dest)
        .map_err(|e| e.to_string())?;
    Ok((canonical_net, sender, dest, digest))
}

fn build_pq_sign_claim_json(args: &[String]) -> Result<String, String> {
    let mut seed: Option<ZeroizingSeed> = None;
    let mut seed_file: Option<String> = None;
    let mut leaf_registry: Option<String> = None;
    let mut create_leaf_registry = false;
    let mut saw_seed_flag = false;
    let mut height: u8 = 6;
    let mut leaf: Option<u32> = None;
    let mut network: Option<String> = None;
    let mut sender: Option<String> = None;
    let mut cutoff_height: Option<u32> = None;
    let mut destination: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--leaf-registry" => {
                i += 1;
                let s = args.get(i).ok_or("missing --leaf-registry")?;
                if s.starts_with("--") {
                    return Err("missing --leaf-registry path".to_string());
                }
                leaf_registry = Some(s.clone());
            }
            "--create-leaf-registry" => {
                create_leaf_registry = true;
            }
            "--seed-file" => {
                if saw_seed_flag {
                    return Err("specify only one of --seed-file or --seed-hex".to_string());
                }
                saw_seed_flag = true;
                i += 1;
                let s = args.get(i).ok_or("missing --seed-file")?;
                if s.starts_with("--") {
                    return Err("missing --seed-file path".to_string());
                }
                seed_file = Some(s.clone());
                seed = Some(
                    ZeroizingSeed::from_file(std::path::Path::new(s))
                        .map_err(|e| format!("invalid --seed-file: {}", e))?,
                );
            }
            "--seed-hex" => {
                if saw_seed_flag {
                    return Err("specify only one of --seed-file or --seed-hex".to_string());
                }
                saw_seed_flag = true;
                i += 1;
                let s = args.get(i).ok_or("missing --seed-hex")?;
                seed = Some(
                    ZeroizingSeed::from_hex_str(s)
                        .map_err(|e| format!("invalid --seed-hex: {}", e))?,
                );
            }
            "--height" => {
                i += 1;
                height = args
                    .get(i)
                    .ok_or("missing --height")?
                    .parse()
                    .map_err(|_| "invalid --height u8")?;
            }
            "--leaf" => {
                i += 1;
                leaf = Some(
                    args.get(i)
                        .ok_or("missing --leaf")?
                        .parse()
                        .map_err(|_| "invalid --leaf u32")?,
                );
            }
            "--network" => {
                i += 1;
                let s = args.get(i).ok_or("missing --network")?;
                if s.starts_with("--") {
                    return Err("missing --network value".to_string());
                }
                network = Some(s.clone());
            }
            "--sender" => {
                i += 1;
                let s = args.get(i).ok_or("missing --sender")?;
                if s.starts_with("--") {
                    return Err("missing --sender value".to_string());
                }
                sender = Some(s.clone());
            }
            "--cutoff-height" => {
                i += 1;
                cutoff_height = Some(
                    args.get(i)
                        .ok_or("missing --cutoff-height")?
                        .parse()
                        .map_err(|_| "invalid --cutoff-height u32")?,
                );
            }
            "--destination" => {
                i += 1;
                let s = args.get(i).ok_or("missing --destination")?;
                if s.starts_with("--") {
                    return Err("missing --destination value".to_string());
                }
                destination = Some(s.clone());
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let seed = seed.ok_or("--seed-file or --seed-hex is required")?;
    let leaf_idx = leaf.ok_or("--leaf is required")?;
    let net_str = network.ok_or("--network is required")?;
    let sender_str = sender.ok_or("--sender is required")?;
    let cutoff = cutoff_height.ok_or("--cutoff-height is required")?;
    let dest_str = destination.ok_or("--destination is required")?;

    let (canonical_net, clean_sender, clean_dest, claim_digest) =
        validate_mcqr_claim_inputs(&net_str, &sender_str, cutoff, &dest_str)?;
    let kp = HashMerkleKeypair::from_zeroizing_seed(&seed, height).map_err(|e| e.to_string())?;
    drop(seed);
    if leaf_idx >= kp.max_signatures() {
        return Err(format!(
            "--leaf {leaf_idx} is out of range for height {} (max {})",
            kp.height(),
            kp.max_signatures()
        ));
    }
    pin_pq_leaf_before_sign(
        leaf_registry.as_deref(),
        seed_file.as_deref(),
        &kp,
        leaf_idx,
        &claim_digest,
        create_leaf_registry,
    )?;
    let sig = kp
        .sign_at_leaf(leaf_idx, &claim_digest)
        .map_err(|e| e.to_string())?;
    if !verify_hash_merkle_signature(&kp.root(), &claim_digest, &sig) {
        return Err("internal self-verify failed on MCQR emergency claim signature".to_string());
    }
    let sig_bytes = sig.to_bytes();
    let sig_hex = hex::encode(&sig_bytes);
    let esc_sender = escape_json_str(clean_sender);
    let esc_dest = escape_json_str(clean_dest);
    Ok(format!(
        "{{\"network\":\"{}\",\"sender\":\"{}\",\"cutoff_height\":{},\"destination\":\"{}\",\"claim_digest\":\"{}\",\"pq_root\":\"{}\",\"height\":{},\"leaf\":{},\"sig_bytes\":{},\"sig_hex\":\"{}\",\"rpc_method\":\"omni_verifypqclaim\",\"rpc_params\":[\"{}\",{},\"{}\",\"{}\",\"{}\"]}}",
        canonical_net,
        esc_sender,
        cutoff,
        esc_dest,
        hex::encode(&claim_digest),
        hex::encode(&kp.root()),
        kp.height(),
        leaf_idx,
        sig_bytes.len(),
        sig_hex,
        esc_sender,
        cutoff,
        esc_dest,
        sig_hex,
        canonical_net,
    ))
}

fn cmd_pq_sign_claim(args: &[String]) -> Result<(), String> {
    let json = build_pq_sign_claim_json(args)?;
    println!("{}", json);
    Ok(())
}

fn build_pq_verify_claim_json(args: &[String]) -> Result<String, String> {
    let mut root: Option<[u8; 32]> = None;
    let mut network: Option<String> = None;
    let mut sender: Option<String> = None;
    let mut cutoff_height: Option<u32> = None;
    let mut destination: Option<String> = None;
    let mut sig_hex: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                let s = args.get(i).ok_or("missing --root")?;
                root = Some(parse_32_byte_hex_flag(s, "--root")?);
            }
            "--network" => {
                i += 1;
                let s = args.get(i).ok_or("missing --network")?;
                if s.starts_with("--") {
                    return Err("missing --network value".to_string());
                }
                network = Some(s.clone());
            }
            "--sender" => {
                i += 1;
                let s = args.get(i).ok_or("missing --sender")?;
                if s.starts_with("--") {
                    return Err("missing --sender value".to_string());
                }
                sender = Some(s.clone());
            }
            "--cutoff-height" => {
                i += 1;
                cutoff_height = Some(
                    args.get(i)
                        .ok_or("missing --cutoff-height")?
                        .parse()
                        .map_err(|_| "invalid --cutoff-height u32")?,
                );
            }
            "--destination" => {
                i += 1;
                let s = args.get(i).ok_or("missing --destination")?;
                if s.starts_with("--") {
                    return Err("missing --destination value".to_string());
                }
                destination = Some(s.clone());
            }
            "--sig" => {
                i += 1;
                let s = args.get(i).ok_or("missing --sig")?;
                if s.starts_with("--") {
                    return Err("missing --sig value".to_string());
                }
                sig_hex = Some(s.clone());
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let root = root.ok_or("--root is required")?;
    if root == [0u8; 32] {
        return Err("--root must not be all-zero".to_string());
    }
    let net_str = network.ok_or("--network is required")?;
    let sender_str = sender.ok_or("--sender is required")?;
    let cutoff = cutoff_height.ok_or("--cutoff-height is required")?;
    let dest_str = destination.ok_or("--destination is required")?;
    let raw_sig_str = sig_hex.ok_or("--sig is required")?;
    let sig_trimmed = raw_sig_str.trim();
    if sig_trimmed.is_empty() || sig_trimmed.len() > MAX_CLI_PQ_CLAIM_SIG_HEX_LEN {
        return Err(format!(
            "--sig length must be in 1..={} hex chars",
            MAX_CLI_PQ_CLAIM_SIG_HEX_LEN
        ));
    }
    let sig_raw = hex::decode(sig_trimmed).map_err(|_| "--sig is not valid hexadecimal".to_string())?;
    let (canonical_net, clean_sender, clean_dest, claim_digest) =
        validate_mcqr_claim_inputs(&net_str, &sender_str, cutoff, &dest_str)?;
    let sig = HashMerkleSignature::from_bytes(&sig_raw).map_err(|e| e.to_string())?;
    if !verify_hash_merkle_signature(&root, &claim_digest, &sig) {
        return Err("MCQR HashMerkle WOTS+-SHA256 claim signature verification FAILED".to_string());
    }
    Ok(format!(
        "{{\"verified\":true,\"network\":\"{}\",\"sender\":\"{}\",\"cutoff_height\":{},\"destination\":\"{}\",\"claim_digest\":\"{}\",\"pq_root\":\"{}\",\"height\":{},\"leaf\":{}}}",
        canonical_net,
        escape_json_str(clean_sender),
        cutoff,
        escape_json_str(clean_dest),
        hex::encode(&claim_digest),
        hex::encode(&root),
        sig.height,
        sig.leaf_index,
    ))
}

fn cmd_pq_verify_claim(args: &[String]) -> Result<(), String> {
    let json = build_pq_verify_claim_json(args)?;
    println!("{}", json);
    Ok(())
}

fn cmd_build_pq_recovery_bind(args: &[String]) -> Result<(), String> {
    let mut pq_root: Option<[u8; 32]> = None;
    let mut scheme = McqrScheme::HashMerkleWotsSha256;
    let mut sender_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut rate: u64 = 10;
    let mut min_relay_kvb: u64 = DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pq-root" => {
                i += 1;
                let s = args.get(i).ok_or("missing --pq-root")?;
                pq_root = Some(parse_32_byte_hex_flag(s, "--pq-root")?);
            }
            "--scheme" => {
                i += 1;
                let s = args.get(i).ok_or("missing --scheme")?;
                scheme = parse_mcqr_scheme_flag(s)?;
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate u64")?;
            }
            "--min-relay-kvb" => {
                i += 1;
                min_relay_kvb = args
                    .get(i)
                    .ok_or("missing --min-relay-kvb")?
                    .parse()
                    .map_err(|_| "invalid --min-relay-kvb u64")?;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    let root = pq_root.ok_or("--pq-root is required")?;
    let binding = McqrBinding::new(scheme, root).map_err(|e| e.to_string())?;
    let built = build_pq_recovery_bind_tx(
        &binding,
        sender_inputs,
        fee_inputs,
        change_addr.ok_or("--change is required")?,
        rate,
        min_relay_kvb,
    )?;
    let raw_hex = hex::encode(&built.tx.serialize());
    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"pq_root\":\"{}\",\"payload_hex\":\"{}\",\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        hex::encode(&root),
        built.payload_hex,
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    );
    Ok(())
}

fn cmd_audit_quantum(args: &[String]) -> Result<(), String> {
    let mut tx_hex: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tx" => {
                i += 1;
                let s = args.get(i).ok_or("missing --tx")?;
                if s.starts_with("--") {
                    return Err("missing --tx value".to_string());
                }
                tx_hex = Some(s.clone());
            }
            other if i == 0 && !other.starts_with("--") => {
                tx_hex = Some(other.to_string());
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }
    let raw = hex::decode(&tx_hex.ok_or("--tx <raw_tx_hex> is required")?)
        .map_err(|e| e.to_string())?;
    let tx = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
    let rep = audit_tx_quantum_exposure(&tx);
    let postures_json: Vec<String> = rep
        .output_postures
        .iter()
        .map(|p| format!("\"{}\"", p.as_str()))
        .collect();
    let mcqr_json = match rep.mcqr_binding {
        Some((sc, root_hex)) => format!(
            "{{\"scheme\":{},\"pq_root\":\"{}\"}}",
            sc as u8, root_hex
        ),
        None => "null".to_string(),
    };
    println!(
        "{{\"txid\":\"{}\",\"tier1_at_rest_clean\":{},\"exposed_key_at_rest_vouts\":{:?},\"reused_input_key_vouts\":{:?},\"taproot_keypath_vins\":{:?},\"qsb_hash_only_vouts\":{:?},\"output_postures\":[{}],\"mcqr_binding\":{}}}",
        rep.txid,
        rep.tier1_at_rest_clean,
        rep.exposed_key_at_rest_vouts,
        rep.reused_input_key_vouts,
        rep.taproot_keypath_vins,
        rep.qsb_hash_only_vouts,
        postures_json.join(","),
        mcqr_json
    );
    Ok(())
}


const MAX_WALLET_IMPORT_BYTES: u64 = 4 * 1024 * 1024;

fn read_wallet_import_file(path: &str) -> Result<String, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| format!("read {}: {}", path, e))?;
    let mut raw = Vec::new();
    file.take(MAX_WALLET_IMPORT_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {}: {}", path, e))?;
    if (raw.len() as u64) > MAX_WALLET_IMPORT_BYTES {
        return Err(format!(
            "wallet import {} exceeds {} bytes",
            path, MAX_WALLET_IMPORT_BYTES
        ));
    }
    String::from_utf8(raw).map_err(|e| format!("read {}: invalid UTF-8 ({})", path, e))
}

fn cmd_audit_wallet_quantum(args: &[String]) -> Result<(), String> {
    let mut import_path: Option<String> = None;
    let mut format = "json".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--import" => {
                i += 1;
                import_path = Some(args.get(i).ok_or("missing --import value")?.clone());
            }
            "--format" => {
                i += 1;
                format = args.get(i).ok_or("missing --format value")?.clone();
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }
    let path = import_path.ok_or("--import <file> is required")?;
    let text = read_wallet_import_file(&path)?;
    let rep = mastercoin_tx::scan_wallet_import(&text)?;
    match format.as_str() {
        "json" => println!("{}", rep.to_json()),
        "text" => print!("{}", rep.to_text()),
        other => return Err(format!("unknown --format '{}' (json|text)", other)),
    }
    Ok(())
}


fn cmd_plan_wallet_migration(args: &[String]) -> Result<(), String> {
    let mut import_path: Option<String> = None;
    let mut destination: Option<String> = None;
    let mut format = "json".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--import" => {
                i += 1;
                import_path = Some(args.get(i).ok_or("missing --import value")?.clone());
            }
            "--destination" => {
                i += 1;
                destination = Some(args.get(i).ok_or("missing --destination value")?.clone());
            }
            "--format" => {
                i += 1;
                format = args.get(i).ok_or("missing --format value")?.clone();
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }
    let path = import_path.ok_or("--import <file> is required")?;
    let dest = destination.ok_or("--destination <address> is required (user-supplied, hashed-at-rest)")?;
    let text = read_wallet_import_file(&path)?;
    let plan = mastercoin_tx::plan_wallet_migration_import(&text, &dest)?;
    match format.as_str() {
        "json" => println!("{}", plan.to_json()),
        "text" => print!("{}", plan.to_text()),
        other => return Err(format!("unknown --format '{}' (json|text)", other)),
    }
    Ok(())
}

fn parse_profile_digest_32hex(s: &str) -> Result<[u8; 16], String> {
    if s.len() != 32 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("profile digest must be 32 lowercase hex characters".to_string());
    }
    let bytes = hex::decode(s).map_err(|e| e.to_string())?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn build_ductor_anchor_json(args: &[String]) -> Result<String, String> {
    let mut epoch_seq: Option<u64> = None;
    let mut entry_count: Option<u32> = None;
    let mut merkle_root: Option<[u8; 32]> = None;
    let mut profile: Option<String> = None;
    let mut profile_digest: Option<[u8; 16]> = None;
    let mut sender_inputs: Vec<UtxoInput> = Vec::new();
    let mut fee_inputs: Vec<UtxoInput> = Vec::new();
    let mut change_addr: Option<Address> = None;
    let mut rate: u64 = 0;
    let mut min_relay_kvb: u64 = DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;
    let mut quantum_hygiene = QuantumHygienePolicy::Permissive;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--epoch-seq" => {
                i += 1;
                epoch_seq = Some(
                    args.get(i)
                        .ok_or("missing --epoch-seq")?
                        .parse()
                        .map_err(|_| "invalid --epoch-seq u64")?,
                );
            }
            "--entry-count" => {
                i += 1;
                entry_count = Some(
                    args.get(i)
                        .ok_or("missing --entry-count")?
                        .parse()
                        .map_err(|_| "invalid --entry-count u32")?,
                );
            }
            "--merkle-root" => {
                i += 1;
                let s = args.get(i).ok_or("missing --merkle-root")?;
                if !is_canonical_chain_hash(s) {
                    return Err(
                        "--merkle-root must be 64 lowercase hex characters".to_string(),
                    );
                }
                let bytes = hex::decode(s).map_err(|e| e.to_string())?;
                let mut root = [0u8; 32];
                root.copy_from_slice(&bytes);
                merkle_root = Some(root);
            }
            "--profile" => {
                i += 1;
                let p = args.get(i).ok_or("missing --profile")?;
                if p.is_empty() || p.len() > 256 {
                    return Err("--profile must be 1..=256 bytes".to_string());
                }
                profile = Some(p.clone());
            }
            "--profile-digest" => {
                i += 1;
                let s = args.get(i).ok_or("missing --profile-digest")?;
                profile_digest = Some(parse_profile_digest_32hex(s)?);
            }
            "--utxo" => {
                i += 1;
                sender_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo_spec(args.get(i).ok_or("missing --fee-utxo")?)?);
            }
            "--change" => {
                i += 1;
                change_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --change")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--rate" => {
                i += 1;
                rate = args
                    .get(i)
                    .ok_or("missing --rate")?
                    .parse()
                    .map_err(|_| "invalid --rate u64")?;
            }
            "--min-relay-kvb" => {
                i += 1;
                min_relay_kvb = args
                    .get(i)
                    .ok_or("missing --min-relay-kvb")?
                    .parse()
                    .map_err(|_| "invalid --min-relay-kvb u64")?;
            }
            "--quantum-safe-hygiene" => {
                quantum_hygiene = QuantumHygienePolicy::StrictAtRest;
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    if profile.is_some() && profile_digest.is_some() {
        return Err("pass at most one of --profile or --profile-digest".to_string());
    }
    let digest = match (profile, profile_digest) {
        (Some(p), None) => ductor_profile_digest(&p),
        (None, Some(d)) => d,
        (None, None) => ductor_profile_digest(DUCTOR_BATCH_PROFILE_V1),
        (Some(_), Some(_)) => unreachable!(),
    };

    let anchor = DuctorL1Anchor {
        epoch_seq: epoch_seq.ok_or("--epoch-seq is required")?,
        entry_count: entry_count.ok_or("--entry-count is required")?,
        merkle_root: merkle_root.ok_or("--merkle-root is required")?,
        profile_digest: digest,
    };
    anchor.validate().map_err(|e| e.to_string())?;
    let op_return_script = anchor.to_op_return_script().map_err(|e| e.to_string())?;

    let built = build_ductor_anchor_tx(
        &anchor,
        sender_inputs,
        fee_inputs,
        change_addr.ok_or("--change is required")?,
        rate,
        min_relay_kvb,
        quantum_hygiene,
    )?;
    let raw_hex = hex::encode(&built.tx.serialize());
    Ok(format!(
        "{{\"txid\":\"{}\",\"signed\":{},\"epoch_seq\":{},\"entry_count\":{},\"merkle_root\":\"{}\",\"profile_digest\":\"{}\",\"payload_hex\":\"{}\",\"op_return_script_hex\":\"{}\",\"script_bytes\":{},\"fee_sats\":{},\"change_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\"}}",
        built.tx.txid_hex(),
        built.signed,
        anchor.epoch_seq,
        anchor.entry_count,
        hex::encode(&anchor.merkle_root),
        hex::encode(&anchor.profile_digest),
        built.payload_hex,
        hex::encode(&op_return_script),
        op_return_script.len(),
        built.fee_sats,
        built.change_sats,
        built.actual_vsize,
        raw_hex
    ))
}

fn cmd_build_ductor_anchor(args: &[String]) -> Result<(), String> {
    println!("{}", build_ductor_anchor_json(args)?);
    Ok(())
}

fn verify_ductor_anchor_json(args: &[String]) -> Result<String, String> {
    const MAX_TX_HEX_LEN: usize = 2_000_000;
    const MAX_SCRIPT_HEX_LEN: usize = 512;

    let mut tx_hex: Option<String> = None;
    let mut op_return_hex: Option<String> = None;
    let mut expected_epoch: Option<u64> = None;
    let mut expected_count: Option<u32> = None;
    let mut expected_profile: Option<String> = None;
    let mut expected_profile_digest: Option<[u8; 16]> = None;
    let mut index: Option<usize> = None;
    let mut chain_hash: Option<String> = None;
    let mut siblings: Vec<String> = Vec::new();
    let mut saw_sibling_flag = false;
    let mut path_csv: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tx" => {
                i += 1;
                tx_hex = Some(args.get(i).ok_or("missing --tx")?.clone());
            }
            "--op-return" => {
                i += 1;
                op_return_hex = Some(args.get(i).ok_or("missing --op-return")?.clone());
            }
            "--expected-epoch" => {
                i += 1;
                expected_epoch = Some(
                    args.get(i)
                        .ok_or("missing --expected-epoch")?
                        .parse()
                        .map_err(|_| "invalid --expected-epoch u64")?,
                );
            }
            "--expected-count" => {
                i += 1;
                expected_count = Some(
                    args.get(i)
                        .ok_or("missing --expected-count")?
                        .parse()
                        .map_err(|_| "invalid --expected-count u32")?,
                );
            }
            "--expected-profile" => {
                i += 1;
                let p = args.get(i).ok_or("missing --expected-profile")?;
                if p.is_empty() || p.len() > 256 {
                    return Err("--expected-profile must be 1..=256 bytes".to_string());
                }
                expected_profile = Some(p.clone());
            }
            "--expected-profile-digest" => {
                i += 1;
                expected_profile_digest = Some(parse_profile_digest_32hex(
                    args.get(i).ok_or("missing --expected-profile-digest")?,
                )?);
            }
            "--index" => {
                i += 1;
                index = Some(
                    args.get(i)
                        .ok_or("missing --index")?
                        .parse()
                        .map_err(|_| "invalid --index usize")?,
                );
            }
            "--chain-hash" => {
                i += 1;
                chain_hash = Some(args.get(i).ok_or("missing --chain-hash")?.clone());
            }
            "--sibling" => {
                i += 1;
                saw_sibling_flag = true;
                siblings.push(args.get(i).ok_or("missing --sibling")?.clone());
            }
            "--path" => {
                i += 1;
                path_csv = Some(args.get(i).ok_or("missing --path")?.clone());
            }
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    if expected_profile.is_some() && expected_profile_digest.is_some() {
        return Err(
            "pass at most one of --expected-profile or --expected-profile-digest".to_string(),
        );
    }
    if saw_sibling_flag && path_csv.is_some() {
        return Err("cannot mix --path and --sibling flags".to_string());
    }

    let anchor = match (tx_hex, op_return_hex) {
        (Some(raw_hex), None) => {
            if raw_hex.len() > MAX_TX_HEX_LEN {
                return Err("--tx exceeds maximum allowed hex length".to_string());
            }
            let raw = hex::decode(&raw_hex).map_err(|e| e.to_string())?;
            let tx = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
            DuctorL1Anchor::from_transaction(&tx)
                .ok_or_else(|| "transaction does not contain a DCAN AnyData anchor".to_string())?
                .map_err(|e| e.to_string())?
        }
        (None, Some(script_hex)) => {
            if script_hex.len() > MAX_SCRIPT_HEX_LEN {
                return Err("--op-return exceeds maximum allowed hex length".to_string());
            }
            let script = hex::decode(&script_hex).map_err(|e| e.to_string())?;
            DuctorL1Anchor::from_op_return_script(&script).map_err(|e| e.to_string())?
        }
        (Some(_), Some(_)) => {
            return Err("pass exactly one of --tx or --op-return".to_string());
        }
        (None, None) => {
            return Err("either --tx or --op-return is required".to_string());
        }
    };

    if let Some(exp) = expected_epoch {
        if anchor.epoch_seq != exp {
            return Err(format!(
                "anchor epoch_seq {} does not match expected {}",
                anchor.epoch_seq, exp
            ));
        }
    }
    if let Some(exp) = expected_count {
        if anchor.entry_count != exp {
            return Err(format!(
                "anchor entry_count {} does not match expected {}",
                anchor.entry_count, exp
            ));
        }
    }
    if let Some(ref prof) = expected_profile {
        let exp_digest = ductor_profile_digest(prof);
        if anchor.profile_digest != exp_digest {
            return Err(format!(
                "anchor profile_digest {} does not match expected {} for profile '{}'",
                hex::encode(&anchor.profile_digest),
                hex::encode(&exp_digest),
                prof
            ));
        }
    }
    if let Some(exp_digest) = expected_profile_digest {
        if anchor.profile_digest != exp_digest {
            return Err(format!(
                "anchor profile_digest {} does not match expected {}",
                hex::encode(&anchor.profile_digest),
                hex::encode(&exp_digest)
            ));
        }
    }

    let wants_inclusion =
        index.is_some() || chain_hash.is_some() || saw_sibling_flag || path_csv.is_some();
    let (inclusion_verified, verified_index_json) = if wants_inclusion {
        let idx = index.ok_or("--index is required when verifying entry inclusion")?;
        let ch = chain_hash.ok_or("--chain-hash is required when verifying entry inclusion")?;
        let path_vec: Vec<String> = if let Some(csv) = path_csv {
            if csv.is_empty() {
                Vec::new()
            } else {
                csv.split(',').map(str::to_string).collect()
            }
        } else {
            siblings
        };
        let path_refs: Vec<&str> = path_vec.iter().map(String::as_str).collect();
        anchor
            .verify_entry_inclusion(idx, &ch, &path_refs)
            .map_err(|e| e.to_string())?;
        (true, idx.to_string())
    } else {
        (false, "null".to_string())
    };

    Ok(format!(
        "{{\"verified\":true,\"epoch_seq\":{},\"entry_count\":{},\"merkle_root\":\"{}\",\"profile_digest\":\"{}\",\"inclusion_verified\":{},\"index\":{}}}",
        anchor.epoch_seq,
        anchor.entry_count,
        hex::encode(&anchor.merkle_root),
        hex::encode(&anchor.profile_digest),
        inclusion_verified,
        verified_index_json
    ))
}

fn cmd_verify_ductor_anchor(args: &[String]) -> Result<(), String> {
    println!("{}", verify_ductor_anchor_json(args)?);
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return ExitCode::FAILURE;
    }
    let res = match args[1].as_str() {
        "derive-address" => cmd_derive_address(&args[2..]),
        "payload" => cmd_payload(&args[2..]),
        "estimate-fee" => cmd_estimate_fee(&args[2..]),
        "build-send" => cmd_build_send(&args[2..]),
        "build-send-to-many" => cmd_build_send_to_many(&args[2..]),
        "build-add-delegate" => cmd_build_delegate(&args[2..], true),
        "build-remove-delegate" => cmd_build_delegate(&args[2..], false),
        "build-grant" => cmd_build_managed("grant", &args[2..]),
        "build-revoke" => cmd_build_managed("revoke", &args[2..]),
        "build-freeze" => cmd_build_managed("freeze", &args[2..]),
        "build-unfreeze" => cmd_build_managed("unfreeze", &args[2..]),
        "build-close-crowdsale" => cmd_build_managed("close-crowdsale", &args[2..]),
        "build-send-nft" => cmd_build_send_nft(&args[2..]),
        "build-set-nft-data" => cmd_build_set_nft_data(&args[2..]),
        "build-dex-sell" => cmd_build_dex_sell(&args[2..]),
        "build-dex-accept" => cmd_build_dex_accept(&args[2..]),
        "build-dex-pay" => cmd_build_dex_pay(&args[2..]),
        "build-swap" => cmd_build_swap(&args[2..]),
        "build-activate-feature" => cmd_build_activate_feature(&args[2..]),
        "build-proposal-create" => cmd_build_proposal(&args[2..], true),
        "build-proposal-vote" => cmd_build_proposal(&args[2..], false),
        "build-ductor-anchor" => cmd_build_ductor_anchor(&args[2..]),
        "verify-ductor-anchor" => cmd_verify_ductor_anchor(&args[2..]),
        "pq-keygen" => cmd_pq_keygen(&args[2..]),
        "pq-sign" => cmd_pq_sign(&args[2..]),
        "pq-verify" => cmd_pq_verify(&args[2..]),
        "pq-sign-claim" => cmd_pq_sign_claim(&args[2..]),
        "pq-verify-claim" => cmd_pq_verify_claim(&args[2..]),
        "build-pq-recovery-bind" => cmd_build_pq_recovery_bind(&args[2..]),
        "audit-quantum" => cmd_audit_quantum(&args[2..]),
        "audit-wallet-quantum" => cmd_audit_wallet_quantum(&args[2..]),
        "plan-wallet-migration" => cmd_plan_wallet_migration(&args[2..]),
        "sign-input" => cmd_sign_input(&args[2..]),
        "decode-tx" => cmd_decode_tx(&args[2..]),
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        other => match other.split_once('=') {
            Some((k, _)) => Err(format!("unknown subcommand '{}=<redacted>'", k)),
            None => Err(format!("unknown subcommand '{}'", other)),
        },
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attack_utxo_error_redacts_wif_fee_overflow_and_network_confusion() {
        let sk = SecretKey::from_bytes([0x22; 32], Network::Regtest).unwrap();
        let wif = sk.to_wif();
        // A 6-field spec must be refused without echoing the WIF into logs.
        let spec = format!("{}:0:100:p2wpkh:{}:extra", "33".repeat(32), wif);
        let err = parse_utxo_spec(&spec).unwrap_err();
        assert!(!err.contains(&wif), "error leaked the WIF: {err}");
        // Absurd payload sizes must error, not wrap the size arithmetic.
        let args: Vec<String> = ["--payload-bytes", "18446744073709551615", "--rate", "10"]
            .iter()
            .map(|x| x.to_string())
            .collect();
        assert!(cmd_estimate_fee(&args).is_err());
        // Cross-network recipient/change/WIF mixing must refuse in build-send.
        let main_sk = SecretKey::from_bytes([0x23; 32], Network::Mainnet).unwrap();
        let main_addr = Address::p2wpkh_from_pubkey(&main_sk.compressed_pubkey(), Network::Mainnet);
        let test_addr = Address::p2wpkh_from_pubkey(&main_sk.compressed_pubkey(), Network::Testnet);
        let utxo = format!("{}:0:100000:p2wpkh:{}", "44".repeat(32), main_sk.to_wif());
        let args: Vec<String> = [
            "--property", "1", "--amount", "5", "--to", &test_addr.encode(), "--change",
            &main_addr.encode(), "--utxo", &utxo, "--rate", "10",
        ]
        .iter()
        .map(|x| x.to_string())
        .collect();
        assert!(cmd_build_send(&args).is_err(), "testnet recipient with mainnet change/WIF must refuse");

        // Zero-argv @wif_file in --utxo, --wif-file / --wif @path on derive-address & sign-input,
        // and --flag=SECRET redaction across unknown-flag errors.
        let wif_path = std::env::temp_dir().join(format!(
            "mc_tx_wif_file_{}_{}.key",
            std::process::id(),
            hex::encode(&[0x9a, 0xbc])
        ));
        std::fs::write(&wif_path, format!("  {}\n", wif)).unwrap();
        let wif_path_s = wif_path.to_string_lossy().into_owned();

        let parsed_at = parse_utxo_spec(&format!("{}:0:50000:p2wpkh:@{}", "33".repeat(32), wif_path_s))
            .expect("parse --utxo with @wif_file");
        assert_eq!(
            parsed_at.secret_key.as_ref().unwrap().compressed_pubkey(),
            sk.compressed_pubkey()
        );

        cmd_derive_address(&["--wif-file".into(), wif_path_s.clone()]).expect("--wif-file");
        cmd_derive_address(&["--wif".into(), format!("@{wif_path_s}")]).expect("--wif @path");
        assert!(
            cmd_derive_address(&[
                "--wif".into(),
                wif.clone(),
                "--wif-file".into(),
                wif_path_s.clone()
            ])
            .is_err(),
            "passing both --wif and --wif-file must fail closed"
        );

        // sign-input with --wif-file
        let unsigned = build_class_c_tx(&BuildClassCRequest {
            payload: OmniPayload::CloseCrowdsale { property_id: 2 },
            recipient: None,
            sender_inputs: vec![UtxoInput {
                outpoint: OutPoint::from_display_hex(&"33".repeat(32), 0).unwrap(),
                value_sats: 50_000,
                kind: SpendingKind::P2wpkh,
                secret_key: None,
            }],
            fee_inputs: vec![],
            change_address: Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), Network::Regtest),
            fee_rate_sat_vb: 5,
            min_relay_fee_sat_kvb: 3_000,
            reference_amount_sats: None,
        })
        .unwrap();
        let unsigned_hex = hex::encode(&unsigned.tx.serialize());
        cmd_sign_input(&[
            "--tx".into(),
            unsigned_hex,
            "--index".into(),
            "0".into(),
            "--kind".into(),
            "p2wpkh".into(),
            "--sats".into(),
            "50000".into(),
            "--wif-file".into(),
            wif_path_s,
        ])
        .expect("sign-input --wif-file");
        let _ = std::fs::remove_file(&wif_path);

        // --flag=SECRET must be redacted to --flag=<redacted> and never echo SECRET
        let secret_val = "cTopSecretWifShouldNeverBeEchoed999";
        for err in [
            cmd_derive_address(&[format!("--wif={secret_val}")]).unwrap_err(),
            cmd_sign_input(&[format!("--wif={secret_val}")]).unwrap_err(),
            cmd_build_send(&[format!("--utxo={secret_val}")]).unwrap_err(),
            cmd_derive_address(&[secret_val.to_string()]).unwrap_err(),
        ] {
            assert!(!err.contains(secret_val), "leaked secret in error: {err}");
            assert!(err.contains("<redacted>"), "missing redaction marker: {err}");
        }
    }

    #[test]
    fn test_managed_ops_cli_roundtrip_and_refusals() {
        let sk = SecretKey::from_bytes([0x22; 32], Network::Regtest).unwrap();
        let addr = Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), Network::Regtest);
        let addr_str = addr.encode();
        let utxo_spec = format!("{}:0:100000:p2wpkh:{}", "33".repeat(32), sk.to_wif());

        let build_and_decode = |sub: &str, args: &[String]| -> OmniPayload {
            let parsed = parse_managed_op(sub, args).unwrap();
            let change = parsed.change_addr.clone().expect("change");
            let recipient = match sub {
                "grant" => Some(parsed.to.clone().unwrap_or_else(|| change.clone())),
                "freeze" | "unfreeze" => parsed.target.clone(),
                _ => None,
            };
            let built = build_class_c_tx(&BuildClassCRequest {
                payload: parsed.payload,
                recipient,
                sender_inputs: parsed.sender_inputs,
                fee_inputs: parsed.fee_inputs,
                change_address: change,
                fee_rate_sat_vb: parsed.fee_rate,
                min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
                reference_amount_sats: None,
            })
            .unwrap();
            let (_idx, raw) = extract_tx_omni_class_c_payload(&built.tx).expect("class c payload");
            OmniPayload::decode(&raw).unwrap()
        };
        let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| x.to_string()).collect() };

        // grant with explicit --to and info
        let args = s(&[
            "--property", "3", "--amount", "500", "--info", "seed round",
            "--to", &addr_str, "--utxo", &utxo_spec, "--change", &addr_str, "--rate", "5",
        ]);
        assert_eq!(
            build_and_decode("grant", &args),
            OmniPayload::Grant { property_id: 3, amount: 500, info: "seed round".to_string() }
        );
        // grant without --to (self-grant to change address) still builds + round-trips
        let args = s(&[
            "--property", "3", "--amount", "7",
            "--utxo", &utxo_spec, "--change", &addr_str, "--rate", "5",
        ]);
        assert_eq!(
            build_and_decode("grant", &args),
            OmniPayload::Grant { property_id: 3, amount: 7, info: String::new() }
        );
        // revoke with memo
        let args = s(&[
            "--property", "3", "--amount", "200", "--memo", "recall",
            "--utxo", &utxo_spec, "--change", &addr_str, "--rate", "5",
        ]);
        assert_eq!(
            build_and_decode("revoke", &args),
            OmniPayload::Revoke { property_id: 3, amount: 200, memo: "recall".to_string() }
        );
        // freeze / unfreeze against the p2wpkh target (21-byte omni form)
        let expect_bytes = addr.to_omni_address_bytes().to_vec();
        assert_eq!(expect_bytes.len(), 21);
        for sub in ["freeze", "unfreeze"] {
            let args = s(&[
                "--property", "3", "--amount", "100", "--address", &addr_str,
                "--utxo", &utxo_spec, "--change", &addr_str, "--rate", "5",
            ]);
            let decoded = build_and_decode(sub, &args);
            let want = if sub == "freeze" {
                OmniPayload::FreezeTokens { property_id: 3, amount: 100, address_bytes: expect_bytes.clone() }
            } else {
                OmniPayload::UnfreezeTokens { property_id: 3, amount: 100, address_bytes: expect_bytes.clone() }
            };
            assert_eq!(decoded, want);
        }
        // close-crowdsale
        let args = s(&[
            "--property", "3",
            "--utxo", &utxo_spec, "--change", &addr_str, "--rate", "5",
        ]);
        assert_eq!(
            build_and_decode("close-crowdsale", &args),
            OmniPayload::CloseCrowdsale { property_id: 3 }
        );
        // payload-only subcommand path parses identically
        let parsed = parse_managed_op("grant", &s(&["--property", "9", "--amount", "1"])).unwrap();
        assert_eq!(
            parsed.payload,
            OmniPayload::Grant { property_id: 9, amount: 1, info: String::new() }
        );
        // refusals: missing --amount, missing --address, unknown flag, missing flag value
        assert!(parse_managed_op("grant", &s(&["--property", "3"])).is_err());
        assert!(parse_managed_op("freeze", &s(&["--property", "3", "--amount", "1"])).is_err());
        assert!(parse_managed_op("revoke", &s(&["--property", "3", "--amount", "1", "--bogus", "x"])).is_err());
        assert!(parse_managed_op("grant", &s(&["--property"])).is_err());
        // refusal: ExodusAddress as grant recipient is rejected by the builder
        let exodus_args = s(&[
            "--property", "3", "--amount", "1", "--to", "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
            "--utxo", &utxo_spec, "--change", &addr_str, "--rate", "5",
        ]);
        assert!(cmd_build_managed("grant", &exodus_args).is_err());
    }


    #[test]
    fn test_managed_grant_recipient_divergence_table() {
        use mastercoin_indexer::parse_class_c_tx;
        let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| x.to_string()).collect() };
        let issuer_sk = SecretKey::from_bytes([0x31; 32], Network::Regtest).unwrap();
        let other_sk = SecretKey::from_bytes([0x32; 32], Network::Regtest).unwrap();
        let sponsor_sk = SecretKey::from_bytes([0x33; 32], Network::Regtest).unwrap();
        let other2_sk = SecretKey::from_bytes([0x34; 32], Network::Regtest).unwrap();
        let issuer = Address::p2pkh_from_pubkey(&issuer_sk.compressed_pubkey(), Network::Regtest);
        let other = Address::p2pkh_from_pubkey(&other_sk.compressed_pubkey(), Network::Regtest);
        let sponsor = Address::p2pkh_from_pubkey(&sponsor_sk.compressed_pubkey(), Network::Regtest);
        let other2 = Address::p2pkh_from_pubkey(&other2_sk.compressed_pubkey(), Network::Regtest);
        let (issuer_s, other_s, sponsor_s, other2_s) = (issuer.encode(), other.encode(), sponsor.encode(), other2.encode());
        let sender_utxo = format!("{}:0:200000:p2pkh:{}", "aa".repeat(32), issuer_sk.to_wif());
        let fee_utxo = format!("{}:0:200000:p2pkh:{}", "bb".repeat(32), sponsor_sk.to_wif());
        let receiver = |built: &BuiltTransaction| -> String {
            parse_class_c_tx(&built.tx, issuer_s.clone(), Network::Regtest, 0)
                .unwrap().expect("class c tx").reference.expect("reference")
        };
        // Row: no --to, --change <issuer> -> credits issuer
        let a = s(&["--property", "3", "--amount", "10", "--utxo", &sender_utxo, "--change", &issuer_s, "--rate", "5"]);
        let built = build_managed_tx("grant", &a).unwrap();
        assert_eq!(receiver(&built), issuer_s);
        // Row: no --to, --change <other> -> must refuse (would credit change)
        let a = s(&["--property", "3", "--amount", "10", "--utxo", &sender_utxo, "--change", &other_s, "--rate", "5"]);
        assert!(build_managed_tx("grant", &a).is_err(), "self-grant to other change must refuse");
        assert!(cmd_build_managed("grant", &a).is_err());
        // Row: --to <issuer> --change <other> -> must refuse (would credit change)
        let a = s(&["--property", "3", "--amount", "10", "--to", &issuer_s, "--utxo", &sender_utxo, "--change", &other_s, "--rate", "5"]);
        assert!(build_managed_tx("grant", &a).is_err(), "grant to issuer with other change must refuse");
        // Row: --to <issuer> --fee-utxo <sponsor> --change <sponsor> -> must refuse (would credit sponsor)
        let a = s(&["--property", "3", "--amount", "10", "--to", &issuer_s, "--utxo", &sender_utxo, "--fee-utxo", &fee_utxo, "--change", &sponsor_s, "--rate", "5"]);
        assert!(build_managed_tx("grant", &a).is_err(), "grant to issuer with sponsor change must refuse");
        // Row: no --to, --fee-utxo <sponsor> --change <sponsor> -> must refuse
        let a = s(&["--property", "3", "--amount", "10", "--utxo", &sender_utxo, "--fee-utxo", &fee_utxo, "--change", &sponsor_s, "--rate", "5"]);
        assert!(build_managed_tx("grant", &a).is_err());
        // Row: --to <issuer> --fee-utxo <sponsor> --change <issuer> -> credits issuer
        let a = s(&["--property", "3", "--amount", "10", "--to", &issuer_s, "--utxo", &sender_utxo, "--fee-utxo", &fee_utxo, "--change", &issuer_s, "--rate", "5"]);
        let built = build_managed_tx("grant", &a).unwrap();
        assert_eq!(receiver(&built), issuer_s);
        // Row: --to <other legacy>, any change -> credits that address
        for change in [&issuer_s, &other2_s, &sponsor_s] {
            let a = s(&["--property", "3", "--amount", "10", "--to", &other_s, "--utxo", &sender_utxo, "--change", change, "--rate", "5"]);
            let built = build_managed_tx("grant", &a).unwrap();
            assert_eq!(receiver(&built), other_s, "change={change}");
            let parsed = parse_class_c_tx(&built.tx, issuer_s.clone(), Network::Regtest, 0).unwrap().unwrap();
            assert!(matches!(parsed.payload, OmniPayload::Grant { property_id: 3, amount: 10, .. }));
        }
        // Mainnet witness rows: --to bc1q... must refuse explicitly
        let m_issuer_sk = SecretKey::from_bytes([0x41; 32], Network::Mainnet).unwrap();
        let m_other_sk = SecretKey::from_bytes([0x42; 32], Network::Mainnet).unwrap();
        let m_sponsor_sk = SecretKey::from_bytes([0x43; 32], Network::Mainnet).unwrap();
        let m_issuer = Address::p2pkh_from_pubkey(&m_issuer_sk.compressed_pubkey(), Network::Mainnet);
        let m_sponsor = Address::p2pkh_from_pubkey(&m_sponsor_sk.compressed_pubkey(), Network::Mainnet);
        let m_witness = Address::p2wpkh_from_pubkey(&m_other_sk.compressed_pubkey(), Network::Mainnet);
        assert!(m_witness.encode().starts_with("bc1q"));
        let m_sender_utxo = format!("{}:0:200000:p2pkh:{}", "cc".repeat(32), m_issuer_sk.to_wif());
        let m_fee_utxo = format!("{}:0:200000:p2pkh:{}", "dd".repeat(32), m_sponsor_sk.to_wif());
        let (mi, mw, ms) = (m_issuer.encode(), m_witness.encode(), m_sponsor.encode());
        let a = s(&["--property", "3", "--amount", "10", "--to", &mw, "--utxo", &m_sender_utxo, "--change", &mi, "--rate", "5"]);
        let err = build_managed_tx("grant", &a).unwrap_err();
        assert!(err.contains("mainnet") && err.contains("witness"), "got: {err}");
        let a = s(&["--property", "3", "--amount", "10", "--to", &mw, "--utxo", &m_sender_utxo, "--fee-utxo", &m_fee_utxo, "--change", &ms, "--rate", "5"]);
        assert!(build_managed_tx("grant", &a).is_err());
        // Freeze/unfreeze: same reference shape. Target == sender with other change must refuse.
        let a = s(&["--property", "3", "--amount", "10", "--address", &issuer_s, "--utxo", &sender_utxo, "--change", &other_s, "--rate", "5"]);
        assert!(build_managed_tx("freeze", &a).is_err(), "freeze of sender with other change must refuse");
        assert!(build_managed_tx("unfreeze", &a).is_err());
        // Freeze of other with issuer change credits/parses to the target.
        let a = s(&["--property", "3", "--amount", "10", "--address", &other_s, "--utxo", &sender_utxo, "--change", &issuer_s, "--rate", "5"]);
        let built = build_managed_tx("freeze", &a).unwrap();
        assert_eq!(receiver(&built), other_s);
        // Revoke / close-crowdsale imply no recipient: a distinct change must not block them.
        let a = s(&["--property", "3", "--amount", "10", "--utxo", &sender_utxo, "--change", &other_s, "--rate", "5"]);
        assert!(build_managed_tx("revoke", &a).is_ok());
        let a = s(&["--property", "3", "--utxo", &sender_utxo, "--change", &other_s, "--rate", "5"]);
        assert!(build_managed_tx("close-crowdsale", &a).is_ok());
    }

    #[test]
    fn test_managed_grant_unkeyed_and_mixed_sender_refusals() {
        // 456-1 / 456-2 regression: sender is the first input (omnicore.cpp
        // vin[0]), not the first keyed input, and an undeterminable sender
        // must fail closed for a self-grant instead of crediting --change.
        let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| x.to_string()).collect() };
        let issuer_sk = SecretKey::from_bytes([0x31; 32], Network::Regtest).unwrap();
        let other_sk = SecretKey::from_bytes([0x32; 32], Network::Regtest).unwrap();
        let issuer = Address::p2pkh_from_pubkey(&issuer_sk.compressed_pubkey(), Network::Regtest);
        let other = Address::p2pkh_from_pubkey(&other_sk.compressed_pubkey(), Network::Regtest);
        let (issuer_s, other_s) = (issuer.encode(), other.encode());
        let unkeyed = format!("{}:0:200000:p2pkh", "aa".repeat(32));
        let keyed_other = format!("{}:0:200000:p2pkh:{}", "bb".repeat(32), other_sk.to_wif());

        // Sender derivation follows the first input only.
        let mixed = vec![parse_utxo_spec(&unkeyed).unwrap(), parse_utxo_spec(&keyed_other).unwrap()];
        assert_eq!(sender_address_from_inputs(&mixed), None);
        let first_keyed = vec![parse_utxo_spec(&keyed_other).unwrap(), parse_utxo_spec(&unkeyed).unwrap()];
        assert_eq!(sender_address_from_inputs(&first_keyed).map(|a| a.encode()), Some(other_s.clone()));

        // 456-1: unkeyed self-grant must refuse with a clear error, even
        // when --change is some other address the old guard would credit.
        let a = s(&["--property", "3", "--amount", "10", "--utxo", &unkeyed, "--change", &other_s, "--rate", "5"]);
        let err = build_managed_tx("grant", &a).unwrap_err();
        assert!(err.contains("sender"), "error must name the undeterminable sender: {err}");
        // Same refusal when the change address happens to look benign.
        let a = s(&["--property", "3", "--amount", "10", "--utxo", &unkeyed, "--change", &issuer_s, "--rate", "5"]);
        assert!(build_managed_tx("grant", &a).is_err());

        // 456-2: first input unkeyed + later keyed input at another address
        // must not let the later key pose as the sender for a self-grant.
        let a = s(&["--property", "3", "--amount", "10", "--utxo", &unkeyed, "--utxo", &keyed_other, "--change", &other_s, "--rate", "5"]);
        assert!(build_managed_tx("grant", &a).is_err(), "mixed-address unkeyed-first self-grant must refuse");

        // An explicit --to grant does not need the sender to name its
        // recipient, so the unkeyed (unsigned) build still works there.
        let a = s(&["--property", "3", "--amount", "10", "--to", &other_s, "--utxo", &unkeyed, "--change", &issuer_s, "--rate", "5"]);
        assert!(build_managed_tx("grant", &a).is_ok(), "explicit-recipient unkeyed grant should still build");
    }

    #[test]
    fn test_proposal_create_and_vote_cli_payload_parsing_and_tx_build() {
        let sk = SecretKey::from_bytes([0x11; 32], Network::Regtest).unwrap();
        let addr = Address::p2wpkh_from_pubkey(&sk.compressed_pubkey(), Network::Regtest);
        let addr_str = addr.encode();
        let utxo_spec = format!("{}:0:100000:p2wpkh:{}", "22".repeat(32), sk.to_wif());

        let create_args: Vec<String> = [
            "--property", "3",
            "--snapshot-height", "100",
            "--close-height", "200",
            "--options", "2",
            "--quorum-bps", "2500",
            "--threshold-bps", "6667",
            "--proposal-hash", &"ab".repeat(32),
            "--allow-offchain",
            "--include-reserves",
            "--min-proposer-bps", "100",
            "--utxo", &utxo_spec,
            "--change", &addr_str,
            "--rate", "5",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let (create_payload, tx_flags) = parse_proposal_create_args(&create_args, true).unwrap();
        assert_eq!(tx_flags.fee_rate, 5);
        assert_eq!(tx_flags.sender_inputs.len(), 1);
        assert_eq!(tx_flags.change_addr.as_ref(), Some(&addr));
        let mcvt = McvtMessage::from_anydata_payload(&create_payload)
            .unwrap()
            .unwrap();
        match mcvt {
            McvtMessage::ProposalCreate(c) => {
                assert_eq!(c.property_id, 3);
                assert_eq!(c.snapshot_height, 100);
                assert_eq!(c.close_height, 200);
                assert_eq!(c.flags, FLAG_ALLOW_OFFCHAIN_BALLOTS | FLAG_INCLUDE_RESERVES);
                assert_eq!(c.min_proposer_bps, 100);
            }
            _ => panic!("expected ProposalCreate"),
        }

        // Build a signed Class C tx for PROPOSAL_VOTE via single-pass arg parser & verify extraction
        let vote_args: Vec<String> = [
            "--proposal-id", &"cd".repeat(32),
            "--choice", "1",
            "--utxo", &utxo_spec,
            "--change", &addr_str,
            "--rate", "5",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let (vote_payload, vote_tx_flags) = parse_proposal_vote_args(&vote_args, true).unwrap();
        let built = build_class_c_tx(&BuildClassCRequest {
            payload: vote_payload,
            recipient: None,
            sender_inputs: vote_tx_flags.sender_inputs,
            fee_inputs: vote_tx_flags.fee_inputs,
            change_address: vote_tx_flags.change_addr.unwrap(),
            fee_rate_sat_vb: vote_tx_flags.fee_rate,
            min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
            reference_amount_sats: None,
        })
        .unwrap();
        assert!(built.signed);
        let (_, extracted) = extract_tx_omni_class_c_payload(&built.tx).unwrap();
        let dec = OmniPayload::decode(&extracted).unwrap();
        assert_eq!(
            McvtMessage::from_anydata_payload(&dec).unwrap().unwrap(),
            McvtMessage::ProposalVote(ProposalVote {
                proposal_id: [0xcd; 32],
                choice: 1,
            })
        );

        // Regression test for QA finding: malformed flag splicing (--choice --rate 5 1) MUST error!
        let spliced_vote: Vec<String> = [
            "--choice", "--rate", "5", "1",
            "--proposal-id", &"cd".repeat(32),
            "--utxo", &utxo_spec,
            "--change", &addr_str,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert!(parse_proposal_vote_args(&spliced_vote, true).is_err());

        let spliced_create: Vec<String> = [
            "--property", "--rate", "5", "3",
            "--snapshot-height", "100",
            "--close-height", "200",
            "--options", "2",
            "--quorum-bps", "2500",
            "--threshold-bps", "6667",
            "--proposal-hash", &"ab".repeat(32),
            "--utxo", &utxo_spec,
            "--change", &addr_str,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert!(parse_proposal_create_args(&spliced_create, true).is_err());

        // Bad --proposal-hash emits clear --proposal-hash error message
        let bad_hash: Vec<String> = [
            "--property", "3",
            "--snapshot-height", "100",
            "--close-height", "200",
            "--options", "2",
            "--quorum-bps", "2500",
            "--threshold-bps", "6667",
            "--proposal-hash", "deadbeef",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let hash_err = match parse_proposal_create_args(&bad_hash, false) {
            Ok(_) => panic!("expected --proposal-hash error"),
            Err(e) => e,
        };
        assert!(hash_err.contains("--proposal-hash"), "got: {hash_err}");

        // offchain-vote-digest CLI parser matches wire offchain_ballot_digest and rejects --voter footguns
        let digest_args: Vec<String> = [
            "--network", "signet",
            "--proposal-id", &"cd".repeat(32),
            "--voter", &addr_str,
            "--choice", "1",
            "--nonce", "42",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let d = compute_offchain_vote_digest_from_args(&digest_args).unwrap();
        assert_eq!(
            d,
            offchain_ballot_digest("signet", &[0xcd; 32], &addr_str, 1, 42).unwrap()
        );

        let bad_voter: Vec<String> = [
            "--network", "signet",
            "--proposal-id", &"cd".repeat(32),
            "--voter", "--choice", "1",
            "--nonce", "42",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert!(compute_offchain_vote_digest_from_args(&bad_voter).is_err());
    }

    #[test]
    fn test_pq_cli_subcommands_and_quantum_hygiene_flags() {
        let sender_sk = SecretKey::from_bytes([0x21; 32], Network::Regtest).unwrap();
        let change_sk = SecretKey::from_bytes([0x22; 32], Network::Regtest).unwrap();
        let recip_sk = SecretKey::from_bytes([0x23; 32], Network::Regtest).unwrap();

        let sender_addr =
            Address::p2wpkh_from_pubkey(&sender_sk.compressed_pubkey(), Network::Regtest).encode();
        let fresh_change_addr =
            Address::p2wpkh_from_pubkey(&change_sk.compressed_pubkey(), Network::Regtest).encode();
        let recip_p2tr_addr =
            Address::p2tr_from_xonly(&recip_sk.taproot_output_xonly(), Network::Regtest).encode();
        let utxo_spec = format!("{}:0:80000:p2wpkh:{}", "33".repeat(32), sender_sk.to_wif());

        let seed_hex = "55".repeat(32);
        let msg_hex = "aa".repeat(32);

        // 1. pq-keygen + pq-sign + pq-verify roundtrip (both --seed-hex and --seed-file)
        cmd_pq_keygen(&[
            "--seed-hex".into(),
            seed_hex.clone(),
            "--height".into(),
            "2".into(),
        ])
        .unwrap();

        let seed_file = std::env::temp_dir().join(format!("mc_tx_cli_seed_{}.key", std::process::id()));
        std::fs::write(&seed_file, [0x55u8; 32]).unwrap();
        let seed_file_str = seed_file.to_string_lossy().into_owned();
        cmd_pq_keygen(&[
            "--seed-file".into(),
            seed_file_str.clone(),
            "--height".into(),
            "2".into(),
            "--create-leaf-registry".into(),
        ])
        .unwrap();
        cmd_pq_sign(&[
            "--seed-file".into(),
            seed_file_str.clone(),
            "--height".into(),
            "2".into(),
            "--leaf".into(),
            "1".into(),
            "--msg-hash".into(),
            msg_hex.clone(),
        ])
        .unwrap();
        // Passing both --seed-file and --seed-hex MUST fail closed
        assert!(cmd_pq_keygen(&[
            "--seed-file".into(),
            seed_file_str,
            "--seed-hex".into(),
            seed_hex,
        ])
        .is_err());
        let _ = std::fs::remove_file(&seed_file);

        let kp = HashMerkleKeypair::from_seed([0x55; 32], 2).unwrap();
        let root_hex = hex::encode(&kp.root());
        let sig_hex = hex::encode(&kp.sign_at_leaf(1, &[0xaa; 32]).unwrap().to_bytes());

        cmd_pq_verify(&[
            "--root".into(),
            root_hex.clone(),
            "--msg-hash".into(),
            msg_hex.clone(),
            "--sig".into(),
            sig_hex.clone(),
        ])
        .unwrap();

        // Tampered msg_hash fails pq-verify
        assert!(cmd_pq_verify(&[
            "--root".into(),
            root_hex.clone(),
            "--msg-hash".into(),
            "bb".repeat(32),
            "--sig".into(),
            sig_hex,
        ])
        .is_err());

        // 2. build-pq-recovery-bind rejects reused sender change AND unsigned UTXOs, succeeds with fresh change
        let unsigned_utxo_spec = format!("{}:0:80000:p2wpkh", "33".repeat(32));
        assert!(cmd_build_pq_recovery_bind(&[
            "--pq-root".into(),
            root_hex.clone(),
            "--utxo".into(),
            unsigned_utxo_spec,
            "--change".into(),
            fresh_change_addr.clone(),
            "--rate".into(),
            "4".into(),
        ])
        .is_err());

        assert!(cmd_build_pq_recovery_bind(&[
            "--pq-root".into(),
            root_hex.clone(),
            "--utxo".into(),
            utxo_spec.clone(),
            "--change".into(),
            sender_addr.clone(),
            "--rate".into(),
            "4".into(),
        ])
        .is_err());

        cmd_build_pq_recovery_bind(&[
            "--pq-root".into(),
            root_hex,
            "--utxo".into(),
            utxo_spec.clone(),
            "--change".into(),
            fresh_change_addr.clone(),
            "--rate".into(),
            "4".into(),
        ])
        .unwrap();

        // 3. build-send --quantum-safe-hygiene rejects P2TR recipient
        assert!(cmd_build_send(&[
            "--property".into(),
            "1".into(),
            "--amount".into(),
            "50000".into(),
            "--to".into(),
            recip_p2tr_addr,
            "--utxo".into(),
            utxo_spec,
            "--change".into(),
            fresh_change_addr,
            "--rate".into(),
            "4".into(),
            "--quantum-safe-hygiene".into(),
        ])
        .is_err());

        // 4. pq-sign-claim & pq-verify-claim end-to-end offline emergency recovery claim flow
        // Leaf 2: leaf 1 was pinned to a different digest by pq-sign above (#482 SR-2).
        std::fs::write(&seed_file, format!("{}\n", "55".repeat(32))).unwrap();
        let claim_json = build_pq_sign_claim_json(&[
            "--seed-file".into(),
            seed_file.to_string_lossy().into_owned(),
            "--height".into(),
            "2".into(),
            "--leaf".into(),
            "2".into(),
            "--network".into(),
            "signet".into(),
            "--sender".into(),
            sender_addr.clone(),
            "--cutoff-height".into(),
            "850000".into(),
            "--destination".into(),
            "qs1_emergency_vault_dest_01".into(),
        ])
        .unwrap();
        let _ = std::fs::remove_file(&seed_file);
        assert!(claim_json.contains("\"rpc_method\":\"omni_verifypqclaim\""));
        assert!(claim_json.contains("\"network\":\"signet\""));

        let extract_str = |key: &str| -> String {
            let needle = format!("\"{}\":\"", key);
            let start = claim_json.find(&needle).unwrap() + needle.len();
            let end = claim_json[start..].find('"').unwrap() + start;
            claim_json[start..end].to_string()
        };
        let claim_root = extract_str("pq_root");
        let claim_sig = extract_str("sig_hex");

        let ver_json = build_pq_verify_claim_json(&[
            "--root".into(),
            claim_root.clone(),
            "--network".into(),
            "signet".into(),
            "--sender".into(),
            sender_addr.clone(),
            "--cutoff-height".into(),
            "850000".into(),
            "--destination".into(),
            "qs1_emergency_vault_dest_01".into(),
            "--sig".into(),
            claim_sig.clone(),
        ])
        .unwrap();
        assert!(ver_json.contains("\"verified\":true"));

        // Wrong network ("regtest" vs "signet"), wrong cutoff, Exodus sender, or oversized sig MUST fail
        assert!(build_pq_verify_claim_json(&[
            "--root".into(),
            claim_root.clone(),
            "--network".into(),
            "regtest".into(),
            "--sender".into(),
            sender_addr.clone(),
            "--cutoff-height".into(),
            "850000".into(),
            "--destination".into(),
            "qs1_emergency_vault_dest_01".into(),
            "--sig".into(),
            claim_sig.clone(),
        ])
        .is_err());

        assert!(build_pq_verify_claim_json(&[
            "--root".into(),
            claim_root.clone(),
            "--network".into(),
            "signet".into(),
            "--sender".into(),
            EXODUS_MAINNET_STR.into(),
            "--cutoff-height".into(),
            "850000".into(),
            "--destination".into(),
            "qs1_emergency_vault_dest_01".into(),
            "--sig".into(),
            claim_sig,
        ])
        .is_err());

        assert!(build_pq_verify_claim_json(&[
            "--root".into(),
            claim_root,
            "--network".into(),
            "signet".into(),
            "--sender".into(),
            sender_addr,
            "--cutoff-height".into(),
            "850000".into(),
            "--destination".into(),
            "qs1_emergency_vault_dest_01".into(),
            "--sig".into(),
            "a".repeat(9_000),
        ])
        .is_err());
    }

    #[test]
    fn test_ductor_l1_anchor_cli_roundtrip_v13_and_adversarial_refusals() {
        let sk = SecretKey::from_bytes([0x44; 32], Network::Regtest).unwrap();
        let change_sk = SecretKey::from_bytes([0x45; 32], Network::Regtest).unwrap();
        let change_addr_str =
            Address::p2wpkh_from_pubkey(&change_sk.compressed_pubkey(), Network::Regtest).encode();
        let utxo_spec = format!("{}:0:100000:p2wpkh:{}", "77".repeat(32), sk.to_wif());

        let v13_root = "0d7be24cc222790f9c2a6dc1ee4d1a2991fdab65a52f7e43421dbfa6b26f93cf";
        let receipt_hash = "75407d112c9c3499f1d0f98e61356e719baf4fe4c032fdd70120752f2bfb2ab2";
        let receipt_path_csv = concat!(
            "04dfbe64e97ccf940c7d5a8c7e4531c4bd3efc6ccf92fd25c73f63e32399a518,",
            "c6c43145e8367abba42557e14baf799dc170da75e73e116fea2828d7048c9c9d,",
            "083e1f3571f5976e1031fe22de557c138df1fbf40a34e36f3b990418543e9736"
        );
        let anchor_hash = "6c4e7b3e0cadc32b17a33eb75c2cf4e85b2eb25948465406ee7739fb3433100d";
        let anchor_sib = "cc37ed245136b28dd09e4cc4f404ed5d19bc051c4de716ce8002006aafacc951";

        let built_json = build_ductor_anchor_json(&[
            "--epoch-seq".into(),
            "7".into(),
            "--entry-count".into(),
            "5".into(),
            "--merkle-root".into(),
            v13_root.into(),
            "--profile".into(),
            "ledger-selective-receipt-v1".into(),
            "--utxo".into(),
            utxo_spec.clone(),
            "--change".into(),
            change_addr_str.clone(),
            "--rate".into(),
            "5".into(),
            "--quantum-safe-hygiene".into(),
        ])
        .expect("build signed DCAN L1 tx");
        assert!(built_json.contains("\"signed\":true"));
        assert!(built_json.contains("\"script_bytes\":75"));

        let extract_str = |json: &str, key: &str| -> String {
            let needle = format!("\"{}\":\"", key);
            let start = json.find(&needle).unwrap() + needle.len();
            let end = json[start..].find('"').unwrap() + start;
            json[start..end].to_string()
        };
        let raw_tx_hex = extract_str(&built_json, "raw_tx_hex");
        let spk_hex = extract_str(&built_json, "op_return_script_hex");

        // Verify V13 receipt head (index 3) via --tx + --path + metadata pins
        let v_receipt = verify_ductor_anchor_json(&[
            "--tx".into(),
            raw_tx_hex.clone(),
            "--expected-epoch".into(),
            "7".into(),
            "--expected-count".into(),
            "5".into(),
            "--expected-profile".into(),
            "ledger-selective-receipt-v1".into(),
            "--index".into(),
            "3".into(),
            "--chain-hash".into(),
            receipt_hash.into(),
            "--path".into(),
            receipt_path_csv.into(),
        ])
        .expect("V13 receipt_path must verify against Bitcoin L1 tx");
        assert!(v_receipt.contains("\"verified\":true"));
        assert!(v_receipt.contains("\"inclusion_verified\":true"));
        assert!(v_receipt.contains("\"index\":3"));

        // Verify V13 anchor head (index 4) via --op-return + --sibling
        let v_anchor = verify_ductor_anchor_json(&[
            "--op-return".into(),
            spk_hex,
            "--index".into(),
            "4".into(),
            "--chain-hash".into(),
            anchor_hash.into(),
            "--sibling".into(),
            anchor_sib.into(),
        ])
        .expect("V13 anchor_path must verify against OP_RETURN script");
        assert!(v_anchor.contains("\"inclusion_verified\":true"));
        assert!(v_anchor.contains("\"index\":4"));

        // Negative: V14 tampered sibling must fail
        let bad_csv = concat!(
            "0000000000000000000000000000000000000000000000000000000000000000,",
            "c6c43145e8367abba42557e14baf799dc170da75e73e116fea2828d7048c9c9d,",
            "083e1f3571f5976e1031fe22de557c138df1fbf40a34e36f3b990418543e9736"
        );
        assert!(verify_ductor_anchor_json(&[
            "--tx".into(),
            raw_tx_hex.clone(),
            "--index".into(),
            "3".into(),
            "--chain-hash".into(),
            receipt_hash.into(),
            "--path".into(),
            bad_csv.into(),
        ])
        .is_err());

        // Negative: V15 empty anchor path must fail
        assert!(verify_ductor_anchor_json(&[
            "--tx".into(),
            raw_tx_hex.clone(),
            "--index".into(),
            "4".into(),
            "--chain-hash".into(),
            anchor_hash.into(),
            "--path".into(),
            "".into(),
        ])
        .is_err());

        // Negative: partial inclusion flags must fail closed
        assert!(verify_ductor_anchor_json(&[
            "--tx".into(),
            raw_tx_hex.clone(),
            "--index".into(),
            "4".into(),
        ])
        .is_err());

        // Negative: mixing --path and --sibling must fail
        assert!(verify_ductor_anchor_json(&[
            "--tx".into(),
            raw_tx_hex.clone(),
            "--index".into(),
            "4".into(),
            "--chain-hash".into(),
            anchor_hash.into(),
            "--path".into(),
            anchor_sib.into(),
            "--sibling".into(),
            anchor_sib.into(),
        ])
        .is_err());

        // Negative: wrong expected profile must fail
        assert!(verify_ductor_anchor_json(&[
            "--tx".into(),
            raw_tx_hex,
            "--expected-profile".into(),
            "receipt-batch/v1".into(),
        ])
        .is_err());

        // Negative: uppercase merkle root rejected on build
        assert!(build_ductor_anchor_json(&[
            "--epoch-seq".into(),
            "1".into(),
            "--entry-count".into(),
            "5".into(),
            "--merkle-root".into(),
            v13_root.to_ascii_uppercase(),
            "--utxo".into(),
            utxo_spec,
            "--change".into(),
            change_addr_str,
            "--rate".into(),
            "5".into(),
        ])
        .is_err());
    }

    #[test]
    fn dex_cli_golden_payloads_and_bounds_tests() {
        let seller_sk = SecretKey::from_bytes([0x41u8; 32], Network::Testnet).unwrap();
        let buyer_sk = SecretKey::from_bytes([0x42u8; 32], Network::Testnet).unwrap();
        let seller_addr = Address::p2wpkh_from_pubkey(&seller_sk.compressed_pubkey(), Network::Testnet).encode();
        let buyer_addr = Address::p2wpkh_from_pubkey(&buyer_sk.compressed_pubkey(), Network::Testnet).encode();
        let seller_utxo = format!("{}:0:100000:p2wpkh:{}", hex::encode(&[0xd1u8; 32]), seller_sk.to_wif());
        let buyer_utxo = format!("{}:0:100000:p2wpkh:{}", hex::encode(&[0xd2u8; 32]), buyer_sk.to_wif());

        // 1. Golden Type 20 DexSell (new) matches payload.rs vector byte-for-byte.
        let sell_json = build_dex_sell_json(&[
            "--property".into(), "1".into(),
            "--action".into(), "new".into(),
            "--amount".into(), "100000000".into(),
            "--btc-desired".into(), "20000000".into(),
            "--time-limit".into(), "10".into(),
            "--min-fee".into(), "10000".into(),
            "--utxo".into(), seller_utxo.clone(),
            "--change".into(), seller_addr.clone(),
            "--rate".into(), "2".into(),
        ])
        .unwrap();
        assert!(
            sell_json.contains(
                "\"payload_hex\":\"00010014000000010000000005f5e1000000000001312d000a000000000000271001\""
            ),
            "unexpected sell_json: {sell_json}"
        );
        assert!(sell_json.contains("\"signed\":true"), "got: {sell_json}");

        // Cancel action produces sub_action=3 with zero fields.
        let cancel_p = parse_dex_sell_payload(&[
            "--property".into(), "8".into(),
            "--action".into(), "cancel".into(),
        ])
        .unwrap();
        assert_eq!(
            cancel_p,
            OmniPayload::DexSell {
                property_id: 8,
                amount_for_sale: 0,
                amount_desired: 0,
                time_limit: 0,
                min_fee: 0,
                sub_action: 3,
            }
        );

        // Update action parses cleanly.
        let update_p = parse_dex_sell_payload(&[
            "--property".into(), "8".into(),
            "--action".into(), "update".into(),
            "--amount".into(), "500".into(),
            "--btc-desired".into(), "1000".into(),
            "--time-limit".into(), "20".into(),
            "--min-fee".into(), "500".into(),
        ])
        .unwrap();
        assert_eq!(
            update_p,
            OmniPayload::DexSell {
                property_id: 8,
                amount_for_sale: 500,
                amount_desired: 1000,
                time_limit: 20,
                min_fee: 500,
                sub_action: 2,
            }
        );

        // Negative bounds checks for dex-sell.
        assert!(parse_dex_sell_payload(&[
            "--property".into(), "0".into(),
            "--amount".into(), "100".into(),
            "--btc-desired".into(), "1000".into(),
        ]).is_err());
        assert!(parse_dex_sell_payload(&[
            "--property".into(), "8".into(),
            "--amount".into(), "0".into(),
            "--btc-desired".into(), "1000".into(),
        ]).is_err());
        assert!(parse_dex_sell_payload(&[
            "--property".into(), "8".into(),
            "--amount".into(), (i64::MAX as u64 + 1).to_string(),
            "--btc-desired".into(), "1000".into(),
        ]).is_err());
        assert!(parse_dex_sell_payload(&[
            "--property".into(), "8".into(),
            "--amount".into(), "100".into(),
            "--btc-desired".into(), "1000".into(),
            "--time-limit".into(), "0".into(),
        ]).is_err());
        assert!(parse_dex_sell_payload(&[
            "--property".into(), "8".into(),
            "--action".into(), "cancel".into(),
            "--amount".into(), "1".into(),
        ]).is_err());

        // 2. Golden Type 22 DexAccept matches payload.rs vector and enforces --min-fee-sats.
        let accept_json = build_dex_accept_json(&[
            "--property".into(), "1".into(),
            "--amount".into(), "130000000".into(),
            "--seller".into(), seller_addr.clone(),
            "--min-fee-sats".into(), "10000".into(),
            "--utxo".into(), buyer_utxo.clone(),
            "--change".into(), buyer_addr.clone(),
            "--rate".into(), "1".into(),
        ])
        .unwrap();
        assert!(
            accept_json.contains("\"payload_hex\":\"00000016000000010000000007bfa480\""),
            "unexpected accept_json: {accept_json}"
        );
        assert!(accept_json.contains("\"fee_sats\":10000"), "got: {accept_json}");
        assert!(accept_json.contains("\"min_fee_sats\":10000"), "got: {accept_json}");
        assert!(parse_dex_accept_payload(&[
            "--property".into(), "1".into(),
            "--amount".into(), (i64::MAX as u64 + 1).to_string(),
        ]).is_err());

        // 3. Class A build-dex-pay JSON carries exodus_sats=546 and payment_sats=20000.
        let pay_json = build_dex_pay_json(&[
            "--seller".into(), seller_addr.clone(),
            "--amount-sats".into(), "20000".into(),
            "--expected-seller".into(), seller_addr.clone(),
            "--expected-amount-sats".into(), "20000".into(),
            "--utxo".into(), buyer_utxo.clone(),
            "--change".into(), buyer_addr.clone(),
            "--rate".into(), "2".into(),
        ])
        .unwrap();
        assert!(pay_json.contains("\"signed\":true"), "got: {pay_json}");
        assert!(pay_json.contains("\"exodus_sats\":546"), "got: {pay_json}");
        assert!(pay_json.contains("\"payment_sats\":20000"), "got: {pay_json}");

        // 4. B-2 / B-3 CLI attack refusals:
        let wrong_seller = Address::p2wpkh_from_pubkey(
            &SecretKey::from_bytes([0x43u8; 32], Network::Testnet).unwrap().compressed_pubkey(),
            Network::Testnet,
        )
        .encode();
        let err_exp_seller = build_dex_pay_json(&[
            "--seller".into(), seller_addr.clone(),
            "--amount-sats".into(), "20000".into(),
            "--expected-seller".into(), wrong_seller,
            "--utxo".into(), buyer_utxo.clone(),
            "--change".into(), buyer_addr.clone(),
            "--rate".into(), "2".into(),
        ])
        .unwrap_err();
        assert!(err_exp_seller.contains("--expected-seller"), "got: {err_exp_seller}");

        let err_exp_amt = build_dex_pay_json(&[
            "--seller".into(), seller_addr.clone(),
            "--amount-sats".into(), "20001".into(),
            "--expected-amount-sats".into(), "20000".into(),
            "--utxo".into(), buyer_utxo.clone(),
            "--change".into(), buyer_addr.clone(),
            "--rate".into(), "2".into(),
        ])
        .unwrap_err();
        assert!(err_exp_amt.contains("--expected-amount-sats"), "got: {err_exp_amt}");

        // Dust, MAX_MONEY+1, underfunded, and mixed-address inputs fail closed on CLI.
        for bad_amt in ["0", "293", "2100000000000001", "99900"] {
            assert!(
                build_dex_pay_json(&[
                    "--seller".into(), seller_addr.clone(),
                    "--amount-sats".into(), bad_amt.into(),
                    "--utxo".into(), buyer_utxo.clone(),
                    "--change".into(), buyer_addr.clone(),
                    "--rate".into(), "2".into(),
                ])
                .is_err(),
                "dex-pay amount {bad_amt} must fail closed"
            );
        }
        assert!(build_dex_pay_json(&[
            "--seller".into(), seller_addr.clone(),
            "--amount-sats".into(), "20000".into(),
            "--utxo".into(), buyer_utxo.clone(),
            "--utxo".into(), seller_utxo,
            "--change".into(), buyer_addr,
            "--rate".into(), "2".into(),
        ])
        .is_err());

        // build-dex-accept refuses --change == --seller.
        assert!(build_dex_accept_json(&[
            "--property".into(), "1".into(),
            "--amount".into(), "100000".into(),
            "--seller".into(), seller_addr.clone(),
            "--min-fee-sats".into(), "1000".into(),
            "--utxo".into(), buyer_utxo,
            "--change".into(), seller_addr,
            "--rate".into(), "2".into(),
        ])
        .is_err());
    }
}
