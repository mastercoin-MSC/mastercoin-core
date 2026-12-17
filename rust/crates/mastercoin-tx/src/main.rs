//! CLI for `mastercoin-tx` — offline Class C payload builder, fee estimator,
//! transaction assembler/signer, and decoder (`OMNILAB-EVAL.md` §2(b)).

use std::env;
use std::process::ExitCode;

use mastercoin_tx::{
    audit_tx_quantum_exposure, build_class_c_tx, build_pq_recovery_bind_tx,
    build_send_to_many_with_hygiene, build_simple_send_with_hygiene, sign_p2pkh_input,
    sign_p2sh_p2wpkh_input, sign_p2tr_keypath_input, sign_p2wpkh_input, BuildClassCRequest,
    BuildSendToManyRequest, BuildSimpleSendRequest, BuiltTransaction, PrevOut,
    parser_reference_address,
    QuantumHygienePolicy, SecretKey, SendToManyRecipient, SpendingKind, UtxoInput,
};
use mastercoin_wire::dust::{omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::pq_hash::{
    mcqr_claim_digest_with_network_tag, verify_hash_merkle_signature, HashMerkleKeypair,
    HashMerkleSignature, McqrBinding, McqrScheme, ZeroizingSeed,
};
use mastercoin_wire::script::{extract_tx_omni_class_c_payload, omni_class_c_script, p2tr_script_pubkey};
use mastercoin_wire::vsize::{estimate_vsize, fee_sats, op_return_output_size, InputType, OutputType};
use mastercoin_wire::vote::{
    offchain_ballot_digest, proposal_id_from_hex, McvtMessage, ProposalCreate, ProposalVote,
    FLAG_ALLOW_OFFCHAIN_BALLOTS, FLAG_INCLUDE_RESERVES,
};
use mastercoin_wire::{hex, Address, Network, OmniPayload, OutPoint, Transaction};

fn usage() {
    eprintln!(
        "mastercoin-tx — offline Mastercoin Class C transaction builder & signer

Usage:
  mastercoin-tx derive-address --wif <wif> [--network <mainnet|testnet|regtest>]
  mastercoin-tx payload simple-send --property <id> --amount <willets>
  mastercoin-tx payload grant --property <id> --amount <willets> [--memo <str>]
  mastercoin-tx payload revoke --property <id> --amount <willets> [--memo <str>]
  mastercoin-tx payload freeze --property <id> --amount <willets> --to <address>
  mastercoin-tx payload unfreeze --property <id> --amount <willets> --to <address>
  mastercoin-tx payload close-crowdsale --property <id>
  mastercoin-tx payload proposal-create --property <id> --snapshot-height <h> --close-height <h> --options <2..16> --quorum-bps <0..10000> --threshold-bps <5001..10000> --proposal-hash <64hex> [--allow-offchain] [--include-reserves] [--min-proposer-bps <0..10000>]
  mastercoin-tx payload proposal-vote --proposal-id <64hex> --choice <0..16>
  mastercoin-tx payload offchain-vote-digest --network <mainnet|testnet|signet|regtest> --proposal-id <64hex> --voter <address> --choice <0..16> --nonce <u64>
  mastercoin-tx payload decode <payload_hex>
  mastercoin-tx estimate-fee --inputs <p2wpkh|p2sh-p2wpkh|p2pkh[,...]> --rate <sat/vB> [--payload-bytes <n>]
  mastercoin-tx build-send \\
      --property <id> --amount <willets> --to <address> \\
      --utxo <txid:vout:sats:kind[:wif[:address]]> [--utxo ...] \\
      [--fee-utxo <txid:vout:sats:kind[:wif[:address]]>] \\
      --change <address> --rate <sat/vB> [--min-relay-kvb <3000>] [--ref-sats <n>] [--quantum-safe-hygiene]
  mastercoin-tx build-send-to-many \\
      --property <id> --to <address:willets> [--to <address:willets> ...] \\
      --utxo <txid:vout:sats:kind[:wif[:address]]> [--fee-utxo <...>] \\
      --change <address> --rate <sat/vB> [--min-relay-kvb <3000>] [--allow-large-op-return] [--quantum-safe-hygiene]
  mastercoin-tx build-add-delegate --property <id> --delegate <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-remove-delegate --property <id> --delegate <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-grant --property <id> --amount <willets> [--memo <str>] [--to <address>] --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-revoke --property <id> --amount <willets> [--memo <str>] --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-freeze --property <id> --amount <willets> --to <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-unfreeze --property <id> --amount <willets> --to <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-close-crowdsale --property <id> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-send-nft --property <id> --start <u64> --end <u64> --to <address> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-set-nft-data --property <id> --start <u64> --end <u64> --issuer-data <true|false> --data <str> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-swap ...
  mastercoin-tx build-activate-feature --feature <id> --activation-block <h> [--min-version <v>] --utxo <...> --change <address> --rate <sat/vB>
  mastercoin-tx build-proposal-create --property <id> --snapshot-height <h> --close-height <h> --options <2..16> --quorum-bps <0..10000> --threshold-bps <5001..10000> --proposal-hash <64hex> [--allow-offchain] [--include-reserves] [--min-proposer-bps <0..10000>] --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx build-proposal-vote --proposal-id <64hex> --choice <0..16> --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx pq-keygen (--seed-file <path> | --seed-hex <64hex>) [--height <1..10>]
  mastercoin-tx pq-sign (--seed-file <path> | --seed-hex <64hex>) [--height <1..10>] --leaf <idx> --msg-hash <64hex>
  mastercoin-tx pq-verify --root <64hex> --msg-hash <64hex> --sig <hex>
  mastercoin-tx pq-sign-claim (--seed-file <path> | --seed-hex <64hex>) [--height <1..10>] --leaf <idx> --network <mainnet|testnet|signet|regtest> --sender <address> --cutoff-height <h> --destination <pq_address>
  mastercoin-tx pq-verify-claim --root <64hex> --network <mainnet|testnet|signet|regtest> --sender <address> --cutoff-height <h> --destination <pq_address> --sig <hex>
  mastercoin-tx build-pq-recovery-bind --pq-root <64hex> [--scheme <wots-merkle|slh-dsa|qsb-sha256>] --utxo <...> [--fee-utxo <...>] --change <address> --rate <sat/vB>
  mastercoin-tx audit-quantum --tx <raw_tx_hex>
  mastercoin-tx sign-input --tx <hex> --index <n> --kind <p2pkh|p2sh-p2wpkh|p2wpkh> [--sats <n>] --wif <wif>
  mastercoin-tx decode-tx <raw_tx_hex>
"
    );
}

fn parse_utxo_spec(spec: &str) -> Result<UtxoInput, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() < 4 || parts.len() > 6 {
        return Err(format!(
            "invalid --utxo '{}' (expected txid:vout:sats:kind[:wif[:address]])",
            spec
        ));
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
    let secret_key = if parts.len() >= 5 && !parts[4].is_empty() {
        Some(SecretKey::from_wif(parts[4])?)
    } else {
        None
    };
    // Optional prevout address (`txid:vout:sats:kind::address` when no WIF).
    // For the first sender UTXO this identifies the Omni sender on unsigned
    // builds so the Class C reference check can mirror the parser's
    // sender-based change skipping instead of degrading or failing closed.
    let address = if parts.len() == 6 && !parts[5].is_empty() {
        Some(Address::parse(parts[5]).map_err(|e| e.to_string())?)
    } else {
        None
    };
    Ok(UtxoInput {
        outpoint,
        value_sats,
        kind,
        secret_key,
        address,
    })
}

fn cmd_payload(args: &[String]) -> Result<(), String> {
    match args.first().map(|s| s.as_str()) {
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
                    other => return Err(format!("unknown flag '{}'", other)),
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
        Some("grant") => {
            let payload = parse_grant_payload_args(&args[1..])?;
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
        Some("revoke") => {
            let payload = parse_revoke_payload_args(&args[1..])?;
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
        Some("freeze") => {
            let payload = parse_freeze_payload_args(&args[1..], true)?;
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
        Some("unfreeze") => {
            let payload = parse_freeze_payload_args(&args[1..], false)?;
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
        Some("close-crowdsale") => {
            let payload = parse_close_crowdsale_payload_args(&args[1..])?;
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
            "usage: mastercoin-tx payload <simple-send | grant | revoke | freeze | unfreeze | close-crowdsale | proposal-create | proposal-vote | offchain-vote-digest | decode> ..."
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
            other => return Err(format!("unknown flag '{}'", other)),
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
    let op_ret_size = op_return_output_size(4 + payload_bytes);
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
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let recipient = recipient.ok_or("--to is required")?;
    let change_address = change_address.ok_or("--change is required")?;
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
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let raw = hex::decode(&tx_hex.ok_or("--tx is required")?).map_err(|e| e.to_string())?;
    let mut tx = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
    if index >= tx.inputs.len() {
        return Err(format!("input index {} out of range", index));
    }
    let sk = SecretKey::from_wif(&wif.ok_or("--wif is required")?)?;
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
            other => return Err(format!("unknown flag '{}'", other)),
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
            other => return Err(format!("unknown flag '{}'", other)),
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
    let mut net_override: Option<Network> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--wif" => {
                i += 1;
                wif = Some(args.get(i).ok_or("missing --wif")?.clone());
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
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let sk = SecretKey::from_wif(&wif.ok_or("--wif is required")?)?;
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
            other => return Err(format!("unknown flag '{}'", other)),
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
            other => return Err(format!("unknown flag '{}'", other)),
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

/// Consensus range checks shared by the Grant (Type 55) / Revoke (Type 56) CLI paths,
/// matching `src/omnicore/tx.cpp` (`logicMath_GrantTokens` / `logicMath_RevokeTokens`).
fn validate_managed_token_args(
    op: &str,
    property_id: u32,
    amount: u64,
    memo: &str,
) -> Result<(), String> {
    if property_id == 0 {
        return Err(format!("{} property_id must be >= 1", op));
    }
    if amount == 0 || amount > i64::MAX as u64 {
        return Err(format!("{} amount must be in 1..={}", op, i64::MAX));
    }
    if memo.contains('\0') {
        return Err(format!("{} --memo cannot contain NUL bytes", op));
    }
    Ok(())
}

fn parse_grant_payload_args(args: &[String]) -> Result<OmniPayload, String> {
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut memo = String::new();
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
            "--memo" => {
                i += 1;
                memo = args.get(i).ok_or("missing --memo")?.clone();
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }
    let property_id = property_id.ok_or("--property is required")?;
    let amount = amount.ok_or("--amount is required")?;
    validate_managed_token_args("grant", property_id, amount, &memo)?;
    Ok(OmniPayload::Grant {
        property_id,
        amount,
        info: memo,
    })
}

fn parse_revoke_payload_args(args: &[String]) -> Result<OmniPayload, String> {
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut memo = String::new();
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
            "--memo" => {
                i += 1;
                memo = args.get(i).ok_or("missing --memo")?.clone();
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }
    let property_id = property_id.ok_or("--property is required")?;
    let amount = amount.ok_or("--amount is required")?;
    validate_managed_token_args("revoke", property_id, amount, &memo)?;
    Ok(OmniPayload::Revoke {
        property_id,
        amount,
        memo,
    })
}

/// Type 55 Grant builder. `--to` omitted means self-grant (no reference output;
/// `interpret_GrantTokens` in `src/omnicore/tx.cpp` grants to the sender when the
/// receiver is empty). With `--fee-utxo` sponsorship an explicit `--to` is required
/// so sponsor change is never selected as `strReference`.
fn build_grant_tx(args: &[String]) -> Result<BuiltTransaction, String> {
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut memo = String::new();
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
            "--amount" => {
                i += 1;
                amount = Some(
                    args.get(i)
                        .ok_or("missing --amount")?
                        .parse()
                        .map_err(|_| "invalid --amount")?,
                );
            }
            "--memo" => {
                i += 1;
                memo = args.get(i).ok_or("missing --memo")?.clone();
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
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let property_id = property_id.ok_or("--property is required")?;
    let amount = amount.ok_or("--amount is required")?;
    validate_managed_token_args("grant", property_id, amount, &memo)?;
    build_class_c_tx(&BuildClassCRequest {
        payload: OmniPayload::Grant {
            property_id,
            amount,
            info: memo,
        },
        recipient,
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })
}

fn cmd_build_grant(args: &[String]) -> Result<(), String> {
    let built = build_grant_tx(args)?;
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

/// Type 56 Revoke builder. Revoked tokens always burn from the sender, so there is
/// no reference output and no `--to` flag.
fn build_revoke_tx(args: &[String]) -> Result<BuiltTransaction, String> {
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut memo = String::new();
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
            "--memo" => {
                i += 1;
                memo = args.get(i).ok_or("missing --memo")?.clone();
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
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let property_id = property_id.ok_or("--property is required")?;
    let amount = amount.ok_or("--amount is required")?;
    validate_managed_token_args("revoke", property_id, amount, &memo)?;
    build_class_c_tx(&BuildClassCRequest {
        payload: OmniPayload::Revoke {
            property_id,
            amount,
            memo,
        },
        recipient: None,
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })
}

fn cmd_build_revoke(args: &[String]) -> Result<(), String> {
    let built = build_revoke_tx(args)?;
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

/// Consensus range checks for the Freeze (Type 185) / Unfreeze (Type 186) CLI paths.
/// Unlike Grant/Revoke (`validate_managed_token_args`), `amount` may be zero: Core
/// documents it as currently unused (`rpctx.cpp` `omni_sendfreeze`, whose own example
/// passes `"0"`), and `logicMath_FreezeTokens` in `src/omnicore/tx.cpp` performs no
/// amount bounds check.
fn validate_freeze_args(op: &str, property_id: u32, amount: u64) -> Result<(), String> {
    if property_id == 0 {
        return Err(format!("{} property_id must be >= 1", op));
    }
    if amount > i64::MAX as u64 {
        return Err(format!("{} amount must be in 0..={}", op, i64::MAX));
    }
    Ok(())
}

/// Build a Type 185/186 payload for `--to <address>`, failing closed when the target
/// is the Exodus burn marker (either network): freezing the protocol burn address is
/// never meaningful, mirroring the fail-closed Exodus guard on Class C reference outputs.
fn freeze_payload_for_target(
    freeze: bool,
    property_id: u32,
    amount: u64,
    to: &str,
) -> Result<OmniPayload, String> {
    let op = if freeze { "freeze" } else { "unfreeze" };
    validate_freeze_args(op, property_id, amount)?;
    if to == EXODUS_MAINNET_STR || to == EXODUS_TESTNET_STR {
        return Err(format!(
            "Exodus burn address cannot be the {} target (freezing the protocol burn marker is never meaningful)",
            op
        ));
    }
    if freeze {
        OmniPayload::freeze_tokens_for_address(property_id, amount, to).map_err(|e| e.to_string())
    } else {
        OmniPayload::unfreeze_tokens_for_address(property_id, amount, to)
            .map_err(|e| e.to_string())
    }
}

fn parse_freeze_payload_args(args: &[String], freeze: bool) -> Result<OmniPayload, String> {
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut to: Option<String> = None;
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
            "--to" => {
                i += 1;
                to = Some(args.get(i).ok_or("missing --to")?.clone());
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }
    freeze_payload_for_target(
        freeze,
        property_id.ok_or("--property is required")?,
        amount.ok_or("--amount is required")?,
        &to.ok_or("--to is required")?,
    )
}

fn parse_close_crowdsale_payload_args(args: &[String]) -> Result<OmniPayload, String> {
    let mut property_id: Option<u32> = None;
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
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }
    let property_id = property_id.ok_or("--property is required")?;
    if property_id == 0 {
        return Err("close-crowdsale property_id must be >= 1".to_string());
    }
    Ok(OmniPayload::CloseCrowdsale { property_id })
}

/// Type 185/186 Freeze/Unfreeze builder. These are virtual-reference types: the target
/// address is embedded in the payload and `interpret_FreezeTokens` in `src/omnicore/tx.cpp`
/// explicitly ignores reference outputs, so — like Core's `omni_sendfreeze`
/// (`rpctx.cpp`: "no ref address is sent to WalletTxBuilder as the ref address is
/// contained within the payload") — no reference output is created and `--fee-utxo`
/// sponsor change can never be misread as `strReference` (MASTERCOIN-SPEC.md §3.4).
fn build_freeze_tx(args: &[String], freeze: bool) -> Result<BuiltTransaction, String> {
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut to: Option<String> = None;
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
            "--to" => {
                i += 1;
                to = Some(args.get(i).ok_or("missing --to")?.clone());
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
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let payload = freeze_payload_for_target(
        freeze,
        property_id.ok_or("--property is required")?,
        amount.ok_or("--amount is required")?,
        &to.ok_or("--to is required")?,
    )?;
    build_class_c_tx(&BuildClassCRequest {
        payload,
        recipient: None,
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })
}

fn cmd_build_freeze(args: &[String], freeze: bool) -> Result<(), String> {
    let built = build_freeze_tx(args, freeze)?;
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

/// Type 53 CloseCrowdsale builder. The crowdsale issuer closes their own sale, so there
/// is no reference output and no `--to` flag (like Revoke).
fn build_close_crowdsale_tx(args: &[String]) -> Result<BuiltTransaction, String> {
    let mut property_id: Option<u32> = None;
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
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let property_id = property_id.ok_or("--property is required")?;
    if property_id == 0 {
        return Err("close-crowdsale property_id must be >= 1".to_string());
    }
    build_class_c_tx(&BuildClassCRequest {
        payload: OmniPayload::CloseCrowdsale { property_id },
        recipient: None,
        sender_inputs,
        fee_inputs,
        change_address: change_addr.ok_or("--change is required")?,
        fee_rate_sat_vb: fee_rate,
        min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
        reference_amount_sats: None,
    })
}

fn cmd_build_close_crowdsale(args: &[String]) -> Result<(), String> {
    let built = build_close_crowdsale_tx(args)?;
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
            other => return Err(format!("unknown flag '{}'", other)),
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
            other => return Err(format!("unknown flag '{}'", other)),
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
            other => return Err(format!("unknown flag '{}'", other)),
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
            other => return Err(format!("unknown flag '{}'", other)),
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
            other => return Err(format!("unknown flag '{}'", other)),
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

fn cmd_pq_keygen(args: &[String]) -> Result<(), String> {
    let mut seed: Option<ZeroizingSeed> = None;
    let mut saw_seed_flag = false;
    let mut height: u8 = 6;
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
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }
    let seed = seed.ok_or("--seed-file or --seed-hex is required")?;
    let kp = HashMerkleKeypair::from_zeroizing_seed(&seed, height).map_err(|e| e.to_string())?;
    drop(seed);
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
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }
    let seed = seed.ok_or("--seed-file or --seed-hex is required")?;
    let leaf_idx = leaf.ok_or("--leaf is required")?;
    let mh = msg_hash.ok_or("--msg-hash is required")?;
    let kp = HashMerkleKeypair::from_zeroizing_seed(&seed, height).map_err(|e| e.to_string())?;
    drop(seed);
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
            other => return Err(format!("unknown flag '{}'", other)),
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
            other => return Err(format!("unknown flag '{}'", other)),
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
            other => return Err(format!("unknown flag '{}'", other)),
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
            other => return Err(format!("unknown flag '{}'", other)),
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
            other => return Err(format!("unknown flag '{}'", other)),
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
        "build-grant" => cmd_build_grant(&args[2..]),
        "build-revoke" => cmd_build_revoke(&args[2..]),
        "build-freeze" => cmd_build_freeze(&args[2..], true),
        "build-unfreeze" => cmd_build_freeze(&args[2..], false),
        "build-close-crowdsale" => cmd_build_close_crowdsale(&args[2..]),
        "build-send-nft" => cmd_build_send_nft(&args[2..]),
        "build-set-nft-data" => cmd_build_set_nft_data(&args[2..]),
        "build-swap" => cmd_build_swap(&args[2..]),
        "build-activate-feature" => cmd_build_activate_feature(&args[2..]),
        "build-proposal-create" => cmd_build_proposal(&args[2..], true),
        "build-proposal-vote" => cmd_build_proposal(&args[2..], false),
        "pq-keygen" => cmd_pq_keygen(&args[2..]),
        "pq-sign" => cmd_pq_sign(&args[2..]),
        "pq-verify" => cmd_pq_verify(&args[2..]),
        "pq-sign-claim" => cmd_pq_sign_claim(&args[2..]),
        "pq-verify-claim" => cmd_pq_verify_claim(&args[2..]),
        "build-pq-recovery-bind" => cmd_build_pq_recovery_bind(&args[2..]),
        "audit-quantum" => cmd_audit_quantum(&args[2..]),
        "sign-input" => cmd_sign_input(&args[2..]),
        "decode-tx" => cmd_decode_tx(&args[2..]),
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        other => Err(format!("unknown subcommand '{}'", other)),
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
        std::fs::write(&seed_file, format!("{}\n", "55".repeat(32))).unwrap();
        let claim_json = build_pq_sign_claim_json(&[
            "--seed-file".into(),
            seed_file.to_string_lossy().into_owned(),
            "--height".into(),
            "2".into(),
            "--leaf".into(),
            "1".into(),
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
    fn test_grant_mainnet_witness_recipient_rejected() {
        // PR #338 review: on mainnet the parser ignores witness outputs
        // (WITNESS_V0/V1 are NEVER_ACTIVATED_BLOCK), so a bc1q/bc1p --to
        // would silently credit the issuer/sponsor instead. Regtest bech32
        // recipients stay allowed.
        let issuer_sk = SecretKey::from_bytes([0x41; 32], Network::Mainnet).unwrap();
        let recip_sk = SecretKey::from_bytes([0x42; 32], Network::Mainnet).unwrap();
        let issuer_addr =
            Address::p2sh_p2wpkh_from_pubkey(&issuer_sk.compressed_pubkey(), Network::Mainnet);
        let bc1q = Address::p2wpkh_from_pubkey(&recip_sk.compressed_pubkey(), Network::Mainnet);
        let bc1p = Address::p2tr_from_xonly(&recip_sk.taproot_output_xonly(), Network::Mainnet);
        let utxo = format!("{}:0:200000:p2sh-p2wpkh:{}", "46".repeat(32), issuer_sk.to_wif());
        let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| x.to_string()).collect() };
        for to in [bc1q.encode(), bc1p.encode()] {
            let err = build_grant_tx(&s(&[
                "--property", "7", "--amount", "1000", "--to", &to, "--utxo", &utxo,
                "--change", &issuer_addr.encode(), "--rate", "5",
            ]))
            .unwrap_err();
            assert!(err.contains("reference check failed"), "got: {err}");
        }
        let r_issuer = SecretKey::from_bytes([0x41; 32], Network::Regtest).unwrap();
        let r_recip = SecretKey::from_bytes([0x42; 32], Network::Regtest).unwrap();
        let r_issuer_addr =
            Address::p2wpkh_from_pubkey(&r_issuer.compressed_pubkey(), Network::Regtest);
        let r_recip_addr =
            Address::p2wpkh_from_pubkey(&r_recip.compressed_pubkey(), Network::Regtest);
        let r_utxo = format!("{}:0:200000:p2wpkh:{}", "47".repeat(32), r_issuer.to_wif());
        let built = build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--to", &r_recip_addr.encode(), "--utxo",
            &r_utxo, "--change", &r_issuer_addr.encode(), "--rate", "5",
        ]))
        .unwrap();
        assert_eq!(
            parser_reference_address(&built.tx.outputs, Some(&r_issuer_addr), Network::Regtest),
            Some(r_recip_addr)
        );
    }

    #[test]
    fn test_unsigned_grant_and_send_attacks_refused() {
        // PR #338 QA (b5387c0b0f FAIL) U1/U4/U6 at the CLI layer: an unsigned
        // build whose --to is the sender must not silently credit --change.
        // The sender is declared via the UTXO spec address part
        // (`txid:vout:sats:kind::address`); with no WIF and no address,
        // ambiguous reference builds fail closed.
        let issuer_sk = SecretKey::from_bytes([0x51; 32], Network::Mainnet).unwrap();
        let other_sk = SecretKey::from_bytes([0x52; 32], Network::Mainnet).unwrap();
        let issuer_addr =
            Address::p2sh_p2wpkh_from_pubkey(&issuer_sk.compressed_pubkey(), Network::Mainnet);
        let other_addr =
            Address::p2sh_p2wpkh_from_pubkey(&other_sk.compressed_pubkey(), Network::Mainnet);
        let issuer_str = issuer_addr.encode();
        let other_str = other_addr.encode();
        let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| x.to_string()).collect() };
        let unsigned4 = format!("{}:0:200000:p2sh-p2wpkh", "51".repeat(32));
        let declared6 = format!("{}:0:200000:p2sh-p2wpkh::{}", "51".repeat(32), issuer_str);
        // parse_utxo_spec: the address part is carried onto the input.
        let parsed = parse_utxo_spec(&declared6).unwrap();
        assert!(parsed.secret_key.is_none());
        assert_eq!(parsed.address, Some(issuer_addr.clone()));
        // U1 (no sender info): refused instead of crediting --change.
        let err = build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--to", &issuer_str, "--utxo", &unsigned4,
            "--change", &other_str, "--rate", "5",
        ])).unwrap_err();
        assert!(err.contains("reference check failed"), "got: {err}");
        // U1 (sender declared): refused, naming the change address.
        let err = build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--to", &issuer_str, "--utxo", &declared6,
            "--change", &other_str, "--rate", "5",
        ])).unwrap_err();
        assert!(err.contains("reference check failed") && err.contains(&other_str), "got: {err}");
        // U4: unsigned build-send --to sender --change other: refused.
        assert!(cmd_build_send(&s(&[
            "--property", "7", "--amount", "1000", "--to", &issuer_str, "--utxo", &declared6,
            "--change", &other_str, "--rate", "5",
        ])).is_err());
        // U6 (regtest): grant --to issuer with sponsor fee UTXO and sponsor change.
        let r_issuer_sk = SecretKey::from_bytes([0x53; 32], Network::Regtest).unwrap();
        let r_sponsor_sk = SecretKey::from_bytes([0x54; 32], Network::Regtest).unwrap();
        let r_issuer =
            Address::p2sh_p2wpkh_from_pubkey(&r_issuer_sk.compressed_pubkey(), Network::Regtest);
        let r_sponsor =
            Address::p2sh_p2wpkh_from_pubkey(&r_sponsor_sk.compressed_pubkey(), Network::Regtest);
        let r_declared = format!("{}:0:200000:p2sh-p2wpkh::{}", "53".repeat(32), r_issuer.encode());
        let r_fee = format!("{}:1:200000:p2sh-p2wpkh", "54".repeat(32));
        let err = build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--to", &r_issuer.encode(), "--utxo",
            &r_declared, "--fee-utxo", &r_fee, "--change", &r_sponsor.encode(), "--rate", "5",
        ])).unwrap_err();
        assert!(err.contains("reference check failed") && err.contains(&r_sponsor.encode()), "got: {err}");
        // Legitimate unsigned grant to a third party, change to the sender.
        let built = build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--to", &other_str, "--utxo", &declared6,
            "--change", &issuer_str, "--rate", "5",
        ])).unwrap();
        assert!(!built.signed);
        assert_eq!(
            parser_reference_address(&built.tx.outputs, Some(&issuer_addr), Network::Mainnet),
            Some(other_addr)
        );
        // Legitimate unsigned self-grant, change to the issuer.
        let built = build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--utxo", &declared6, "--change",
            &issuer_str, "--rate", "5",
        ])).unwrap();
        assert!(!built.signed);
        assert_eq!(built.reference_sats, 0);
    }

    #[test]
    fn test_grant_and_revoke_cli_builders() {
        let issuer_sk = SecretKey::from_bytes([0x31; 32], Network::Regtest).unwrap();
        let recip_sk = SecretKey::from_bytes([0x32; 32], Network::Regtest).unwrap();
        let change_sk = SecretKey::from_bytes([0x33; 32], Network::Regtest).unwrap();
        let sponsor_sk = SecretKey::from_bytes([0x34; 32], Network::Regtest).unwrap();
        let recip_addr =
            Address::p2wpkh_from_pubkey(&recip_sk.compressed_pubkey(), Network::Regtest);
        let change_addr =
            Address::p2wpkh_from_pubkey(&change_sk.compressed_pubkey(), Network::Regtest);
        let recip_str = recip_addr.encode();
        let change_str = change_addr.encode();
        let issuer_addr =
            Address::p2wpkh_from_pubkey(&issuer_sk.compressed_pubkey(), Network::Regtest);
        let issuer_str = issuer_addr.encode();
        let issuer_utxo = format!("{}:0:200000:p2wpkh:{}", "44".repeat(32), issuer_sk.to_wif());
        let sponsor_utxo =
            format!("{}:1:200000:p2wpkh:{}", "45".repeat(32), sponsor_sk.to_wif());
        let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| x.to_string()).collect() };

        // 1. `payload grant` / `payload revoke` encode Type 55 / 56 and decode round-trip.
        let grant_payload = parse_grant_payload_args(&s(&[
            "--property", "7", "--amount", "1000", "--memo", "grant note",
        ]))
        .unwrap();
        assert_eq!(
            grant_payload,
            OmniPayload::Grant {
                property_id: 7,
                amount: 1000,
                info: "grant note".to_string(),
            }
        );
        let grant_enc = grant_payload.encode();
        assert_eq!(&grant_enc[0..4], &[0x00, 0x00, 0x00, 0x37]);
        assert_eq!(OmniPayload::decode(&grant_enc).unwrap(), grant_payload);
        cmd_payload(&s(&[
            "grant", "--property", "7", "--amount", "1000", "--memo", "grant note",
        ]))
        .unwrap();

        let revoke_payload =
            parse_revoke_payload_args(&s(&["--property", "7", "--amount", "250"])).unwrap();
        assert_eq!(
            revoke_payload,
            OmniPayload::Revoke {
                property_id: 7,
                amount: 250,
                memo: String::new(),
            }
        );
        let revoke_enc = revoke_payload.encode();
        assert_eq!(&revoke_enc[0..4], &[0x00, 0x00, 0x00, 0x38]);
        assert_eq!(OmniPayload::decode(&revoke_enc).unwrap(), revoke_payload);
        cmd_payload(&s(&["revoke", "--property", "7", "--amount", "250"])).unwrap();

        // 2. `build-grant --to`: signed tx, payload round-trips, recipient is the
        //    highest vout with BTC change at a lower vout (MASTERCOIN-SPEC.md §3.4).
        let built = build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--memo", "grant note", "--to",
            &recip_str, "--utxo", &issuer_utxo, "--change", &change_str, "--rate", "5",
        ]))
        .unwrap();
        assert!(built.signed);
        assert!(built.reference_sats > 0);
        assert_eq!(built.tx.outputs.len(), 3);
        assert_eq!(built.tx.outputs[1].script_pubkey, change_addr.script_pubkey());
        assert_eq!(built.tx.outputs[2].script_pubkey, recip_addr.script_pubkey());
        let (opret_vout, extracted) = extract_tx_omni_class_c_payload(&built.tx).unwrap();
        assert_eq!(opret_vout, 0);
        assert_eq!(OmniPayload::decode(&extracted).unwrap(), grant_payload);
        cmd_build_grant(&s(&[
            "--property", "7", "--amount", "1000", "--to", &recip_str, "--utxo", &issuer_utxo,
            "--change", &change_str, "--rate", "5",
        ]))
        .unwrap();

        // 3. Self-grant (`--to` omitted) with --change to a DIFFERENT address
        //    is now rejected: the parser's single reference candidate would be
        //    the change address, so it would receive the grant (PR #338 review).
        let err = build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--utxo", &issuer_utxo, "--change",
            &change_str, "--rate", "5",
        ]))
        .unwrap_err();
        assert!(err.contains("reference check failed"), "got: {err}");
        assert!(err.contains(&change_str), "got: {err}");
        //    Self-grant with --change back to the issuer: OP_RETURN + change
        //    only, and the parser reference is the issuer itself.
        let self_grant = build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--utxo", &issuer_utxo, "--change",
            &issuer_str, "--rate", "5",
        ]))
        .unwrap();
        assert!(self_grant.signed);
        assert_eq!(self_grant.reference_sats, 0);
        assert_eq!(self_grant.tx.outputs.len(), 2);
        assert_eq!(
            self_grant.tx.outputs[1].script_pubkey,
            issuer_addr.script_pubkey()
        );
        assert_eq!(
            parser_reference_address(&self_grant.tx.outputs, Some(&issuer_addr), Network::Regtest),
            Some(issuer_addr.clone())
        );
        let (_, self_extracted) = extract_tx_omni_class_c_payload(&self_grant.tx).unwrap();
        assert_eq!(
            OmniPayload::decode(&self_extracted).unwrap(),
            OmniPayload::Grant {
                property_id: 7,
                amount: 1000,
                info: String::new(),
            }
        );

        // 4. `build-revoke`: OP_RETURN + change only, Type 56 payload round-trips.
        let revoked = build_revoke_tx(&s(&[
            "--property", "7", "--amount", "250", "--memo", "burn", "--utxo", &issuer_utxo,
            "--change", &change_str, "--rate", "5",
        ]))
        .unwrap();
        assert!(revoked.signed);
        assert_eq!(revoked.reference_sats, 0);
        assert_eq!(revoked.tx.outputs.len(), 2);
        assert_eq!(revoked.tx.outputs[1].script_pubkey, change_addr.script_pubkey());
        let (_, revoke_extracted) = extract_tx_omni_class_c_payload(&revoked.tx).unwrap();
        assert_eq!(
            OmniPayload::decode(&revoke_extracted).unwrap(),
            OmniPayload::Revoke {
                property_id: 7,
                amount: 250,
                memo: "burn".to_string(),
            }
        );
        cmd_build_revoke(&s(&[
            "--property", "7", "--amount", "250", "--utxo", &issuer_utxo, "--change",
            &change_str, "--rate", "5",
        ]))
        .unwrap();

        // 5. Gasless sponsorship: explicit `--to` + `--fee-utxo` keeps the recipient
        //    last; self-grant + `--fee-utxo` is rejected so sponsor change is never
        //    misread as `strReference`.
        let sponsored = build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--to", &recip_str, "--utxo", &issuer_utxo,
            "--fee-utxo", &sponsor_utxo, "--change", &change_str, "--rate", "5",
        ]))
        .unwrap();
        assert!(sponsored.signed);
        assert_eq!(sponsored.tx.outputs.len(), 3);
        assert_eq!(
            sponsored.tx.outputs[2].script_pubkey,
            recip_addr.script_pubkey()
        );
        let sponsored_revoke = build_revoke_tx(&s(&[
            "--property", "7", "--amount", "250", "--utxo", &issuer_utxo, "--fee-utxo",
            &sponsor_utxo, "--change", &change_str, "--rate", "5",
        ]))
        .unwrap();
        assert!(sponsored_revoke.signed);
        assert!(build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--utxo", &issuer_utxo, "--fee-utxo",
            &sponsor_utxo, "--change", &change_str, "--rate", "5",
        ]))
        .is_err());

        // 6. Exodus cannot be a Class C reference recipient (both networks).
        for exodus in [EXODUS_MAINNET_STR, EXODUS_TESTNET_STR] {
            let err = build_grant_tx(&s(&[
                "--property", "7", "--amount", "1000", "--to", exodus, "--utxo", &issuer_utxo,
                "--change", &change_str, "--rate", "5",
            ]))
            .unwrap_err();
            assert!(err.contains("Exodus"), "got: {err}");
        }

        // 7. Unknown flags, missing values, `--to` on revoke, and consensus range
        //    violations all fail closed with clear errors.
        assert!(build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--bogus", "1", "--utxo", &issuer_utxo,
            "--change", &change_str, "--rate", "5",
        ]))
        .is_err());
        assert!(build_revoke_tx(&s(&[
            "--property", "7", "--amount", "250", "--to", &recip_str, "--utxo", &issuer_utxo,
            "--change", &change_str, "--rate", "5",
        ]))
        .is_err());
        assert!(cmd_payload(&s(&["grant", "--property", "7", "--bogus"])).is_err());
        assert!(parse_grant_payload_args(&s(&["--property"])).is_err());
        assert!(parse_revoke_payload_args(&s(&["--property", "7", "--amount"])).is_err());
        assert!(build_grant_tx(&s(&[
            "--property",
            "7",
            "--amount",
            "1000",
            "--memo",
            "with\0nul",
            "--utxo",
            &issuer_utxo,
            "--change",
            &change_str,
            "--rate",
            "5",
        ]))
        .is_err());
        assert!(build_grant_tx(&s(&[
            "--property",
            "0",
            "--amount",
            "1000",
            "--utxo",
            &issuer_utxo,
            "--change",
            &change_str,
            "--rate",
            "5",
        ]))
        .is_err());
        assert!(build_revoke_tx(&s(&[
            "--property", "7", "--amount", "0", "--utxo", &issuer_utxo, "--change", &change_str,
            "--rate", "5",
        ]))
        .is_err());
        // Oversize memo exceeds the Class C OP_RETURN relay limit.
        assert!(build_grant_tx(&s(&[
            "--property", "7", "--amount", "1000", "--memo", &"m".repeat(200), "--utxo",
            &issuer_utxo, "--change", &change_str, "--rate", "5",
        ]))
        .is_err());
    }

    #[test]
    fn test_freeze_unfreeze_close_crowdsale_cli_builders() {
        let issuer_sk = SecretKey::from_bytes([0x41; 32], Network::Regtest).unwrap();
        let target_sk = SecretKey::from_bytes([0x42; 32], Network::Regtest).unwrap();
        let change_sk = SecretKey::from_bytes([0x43; 32], Network::Regtest).unwrap();
        let sponsor_sk = SecretKey::from_bytes([0x44; 32], Network::Regtest).unwrap();
        let target_addr =
            Address::p2wpkh_from_pubkey(&target_sk.compressed_pubkey(), Network::Regtest);
        let change_addr =
            Address::p2wpkh_from_pubkey(&change_sk.compressed_pubkey(), Network::Regtest);
        let target_str = target_addr.encode();
        let change_str = change_addr.encode();
        // Mainnet P2PKH target exercises the legacy 21-byte `[version || hash160]` path.
        let legacy_target = "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh";
        let issuer_utxo = format!("{}:0:200000:p2wpkh:{}", "55".repeat(32), issuer_sk.to_wif());
        let sponsor_utxo =
            format!("{}:1:200000:p2wpkh:{}", "56".repeat(32), sponsor_sk.to_wif());
        let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| x.to_string()).collect() };

        // 1. `payload freeze` / `payload unfreeze` encode Types 185/186 and decode round-trip.
        let freeze_payload = parse_freeze_payload_args(
            &s(&["--property", "7", "--amount", "1000", "--to", &target_str]),
            true,
        )
        .unwrap();
        match &freeze_payload {
            OmniPayload::FreezeTokens {
                property_id,
                amount,
                address_bytes,
            } => {
                assert_eq!(*property_id, 7);
                assert_eq!(*amount, 1000);
                assert_eq!(
                    *address_bytes,
                    target_addr.to_omni_address_bytes().to_vec()
                );
            }
            other => panic!("expected FreezeTokens, got {:?}", other),
        }
        let freeze_enc = freeze_payload.encode();
        assert_eq!(&freeze_enc[0..4], &[0x00, 0x00, 0x00, 0xB9]);
        assert_eq!(OmniPayload::decode(&freeze_enc).unwrap(), freeze_payload);
        cmd_payload(&s(&[
            "freeze", "--property", "7", "--amount", "1000", "--to", &target_str,
        ]))
        .unwrap();

        // Legacy P2PKH target: 21-byte `[0x00 || hash160]` encoding.
        let legacy_freeze = parse_freeze_payload_args(
            &s(&["--property", "7", "--amount", "0", "--to", legacy_target]),
            true,
        )
        .unwrap();
        match &legacy_freeze {
            OmniPayload::FreezeTokens {
                amount,
                address_bytes,
                ..
            } => {
                assert_eq!(*amount, 0);
                assert_eq!(address_bytes.len(), 21);
                assert_eq!(address_bytes[0], 0x00);
            }
            other => panic!("expected FreezeTokens, got {:?}", other),
        }
        assert_eq!(
            OmniPayload::decode(&legacy_freeze.encode()).unwrap(),
            legacy_freeze
        );

        let unfreeze_payload = parse_freeze_payload_args(
            &s(&["--property", "7", "--amount", "1000", "--to", &target_str]),
            false,
        )
        .unwrap();
        assert!(matches!(
            unfreeze_payload,
            OmniPayload::UnfreezeTokens {
                property_id: 7,
                amount: 1000,
                ..
            }
        ));
        let unfreeze_enc = unfreeze_payload.encode();
        assert_eq!(&unfreeze_enc[0..4], &[0x00, 0x00, 0x00, 0xBA]);
        assert_eq!(
            OmniPayload::decode(&unfreeze_enc).unwrap(),
            unfreeze_payload
        );
        cmd_payload(&s(&[
            "unfreeze", "--property", "7", "--amount", "1000", "--to", &target_str,
        ]))
        .unwrap();

        // 2. `payload close-crowdsale` encodes Type 53 and decodes round-trip.
        let close_payload = parse_close_crowdsale_payload_args(&s(&["--property", "9"])).unwrap();
        assert_eq!(
            close_payload,
            OmniPayload::CloseCrowdsale { property_id: 9 }
        );
        let close_enc = close_payload.encode();
        assert_eq!(close_enc, hex::decode("0000003500000009").unwrap());
        assert_eq!(OmniPayload::decode(&close_enc).unwrap(), close_payload);
        cmd_payload(&s(&["close-crowdsale", "--property", "9"])).unwrap();

        // 3. `build-freeze`: signed tx, OP_RETURN + change only (no reference output:
        //    Types 185/186 are virtual-reference, target lives in the payload), so the
        //    change output at vout 1 can never be misread as `strReference` (§3.4).
        let built = build_freeze_tx(
            &s(&[
                "--property", "7", "--amount", "1000", "--to", &target_str, "--utxo",
                &issuer_utxo, "--change", &change_str, "--rate", "5",
            ]),
            true,
        )
        .unwrap();
        assert!(built.signed);
        assert_eq!(built.reference_sats, 0);
        assert_eq!(built.tx.outputs.len(), 2);
        assert_eq!(built.tx.outputs[0].value, 0);
        assert_eq!(
            built.tx.outputs[1].script_pubkey,
            change_addr.script_pubkey()
        );
        let (opret_vout, extracted) = extract_tx_omni_class_c_payload(&built.tx).unwrap();
        assert_eq!(opret_vout, 0);
        assert_eq!(OmniPayload::decode(&extracted).unwrap(), freeze_payload);
        cmd_build_freeze(
            &s(&[
                "--property", "7", "--amount", "1000", "--to", &target_str, "--utxo",
                &issuer_utxo, "--change", &change_str, "--rate", "5",
            ]),
            true,
        )
        .unwrap();

        // 4. `build-unfreeze` with `--fee-utxo` sponsorship: both inputs signed,
        //    still OP_RETURN + change only.
        let sponsored = build_freeze_tx(
            &s(&[
                "--property", "7", "--amount", "1000", "--to", &target_str, "--utxo",
                &issuer_utxo, "--fee-utxo", &sponsor_utxo, "--change", &change_str,
                "--rate", "5",
            ]),
            false,
        )
        .unwrap();
        assert!(sponsored.signed);
        assert_eq!(sponsored.tx.inputs.len(), 2);
        assert_eq!(sponsored.reference_sats, 0);
        assert_eq!(sponsored.tx.outputs.len(), 2);
        assert_eq!(
            sponsored.tx.outputs[1].script_pubkey,
            change_addr.script_pubkey()
        );
        let (_, sponsored_extracted) = extract_tx_omni_class_c_payload(&sponsored.tx).unwrap();
        assert_eq!(
            OmniPayload::decode(&sponsored_extracted).unwrap(),
            unfreeze_payload
        );
        cmd_build_freeze(
            &s(&[
                "--property", "7", "--amount", "1000", "--to", &target_str, "--utxo",
                &issuer_utxo, "--change", &change_str, "--rate", "5",
            ]),
            false,
        )
        .unwrap();

        // 5. `build-close-crowdsale`: OP_RETURN + change only, Type 53 round-trips.
        let closed = build_close_crowdsale_tx(&s(&[
            "--property", "9", "--utxo", &issuer_utxo, "--change", &change_str, "--rate",
            "5",
        ]))
        .unwrap();
        assert!(closed.signed);
        assert_eq!(closed.reference_sats, 0);
        assert_eq!(closed.tx.outputs.len(), 2);
        assert_eq!(closed.tx.outputs[1].script_pubkey, change_addr.script_pubkey());
        let (_, closed_extracted) = extract_tx_omni_class_c_payload(&closed.tx).unwrap();
        assert_eq!(
            OmniPayload::decode(&closed_extracted).unwrap(),
            close_payload
        );
        cmd_build_close_crowdsale(&s(&[
            "--property", "9", "--utxo", &issuer_utxo, "--change", &change_str, "--rate",
            "5",
        ]))
        .unwrap();

        // 6. Exodus can never be a freeze/unfreeze target (both networks).
        for exodus in [EXODUS_MAINNET_STR, EXODUS_TESTNET_STR] {
            for freeze in [true, false] {
                let err = build_freeze_tx(
                    &s(&[
                        "--property", "7", "--amount", "1000", "--to", exodus, "--utxo",
                        &issuer_utxo, "--change", &change_str, "--rate", "5",
                    ]),
                    freeze,
                )
                .unwrap_err();
                assert!(err.contains("Exodus"), "got: {err}");
                assert!(parse_freeze_payload_args(
                    &s(&["--property", "7", "--amount", "1000", "--to", exodus]),
                    freeze,
                )
                .is_err());
            }
        }

        // 7. Unknown flags, missing values, `--to` on close-crowdsale, invalid
        //    addresses, and consensus range violations all fail closed.
        assert!(build_freeze_tx(
            &s(&[
                "--property", "7", "--amount", "1000", "--to", &target_str, "--bogus", "1",
                "--utxo", &issuer_utxo, "--change", &change_str, "--rate", "5",
            ]),
            true,
        )
        .is_err());
        assert!(build_close_crowdsale_tx(&s(&[
            "--property", "9", "--to", &target_str, "--utxo", &issuer_utxo, "--change",
            &change_str, "--rate", "5",
        ]))
        .is_err());
        assert!(cmd_payload(&s(&["freeze", "--property", "7", "--bogus"])).is_err());
        assert!(cmd_payload(&s(&["close-crowdsale", "--property", "9", "--to", "x"])).is_err());
        assert!(parse_freeze_payload_args(&s(&["--property", "7", "--amount", "1000"]), true)
            .is_err());
        assert!(parse_freeze_payload_args(&s(&["--property", "7", "--to", &target_str]), true)
            .is_err());
        assert!(parse_close_crowdsale_payload_args(&s(&["--property"])).is_err());
        assert!(build_freeze_tx(
            &s(&[
                "--property", "7", "--amount", "1000", "--to", "not-an-address", "--utxo",
                &issuer_utxo, "--change", &change_str, "--rate", "5",
            ]),
            false,
        )
        .is_err());
        assert!(build_freeze_tx(
            &s(&[
                "--property", "0", "--amount", "1000", "--to", &target_str, "--utxo",
                &issuer_utxo, "--change", &change_str, "--rate", "5",
            ]),
            true,
        )
        .is_err());
        assert!(build_close_crowdsale_tx(&s(&[
            "--property", "0", "--utxo", &issuer_utxo, "--change", &change_str, "--rate",
            "5",
        ]))
        .is_err());
        assert!(build_freeze_tx(
            &s(&[
                "--property",
                "7",
                "--amount",
                &format!("{}", u64::MAX),
                "--to",
                &target_str,
                "--utxo",
                &issuer_utxo,
                "--change",
                &change_str,
                "--rate",
                "5",
            ]),
            true,
        )
        .is_err());

        // 8. Zero amount is accepted (Core documents the freeze amount as unused).
        let zero_amt = build_freeze_tx(
            &s(&[
                "--property", "7", "--amount", "0", "--to", &target_str, "--utxo",
                &issuer_utxo, "--change", &change_str, "--rate", "5",
            ]),
            true,
        )
        .unwrap();
        assert!(zero_amt.signed);
    }
}
