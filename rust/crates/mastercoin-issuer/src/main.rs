//! CLI for `mastercoin-issuer` (Phase 5 #11 — Managed-Property / Private Stablecoin Issuer Tooling).

mod por_cli;

use std::env;
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;

use mastercoin_issuer::poi_gate::{
    check_and_record_redemption_nullifiers, check_redemption_nullifiers_unused,
    evaluate_redemption_poi, read_bounded_utf8_file, verify_poi_via_sender_bin,
    AssociationSetManifest, PoiNetwork, ProofOfInnocence, RedemptionPoiPolicy,
    MAX_ASP_MANIFEST_BYTES, MAX_POI_JSON_BYTES,
};
use mastercoin_issuer::rpc_client::jsonrpc_has_error;
use mastercoin_issuer::{
    add_delegate, anchor_reserve_attestation, attest_price, batch_send_to_many, bind_pq_recovery,
    burn_revoke, change_issuer, deposit_bond, disable_freezing, enable_freezing,
    fetch_compliance_report, freeze_address, issue_against_bond, issue_managed_property,
    issue_pegged_property, mint_grant, redeem_request, remove_delegate, unfreeze_address,
    update_oracle_set, withdraw_bond, IssuerFunding, ProxyRpcClient,
};
use mastercoin_tx::{
    validate_compressed_pubkey, BuiltTransaction, QuantumHygienePolicy, SecretKey,
    SendToManyRecipient, SpendingKind, UtxoInput,
};
use mastercoin_wire::pq_hash::McqrScheme;
use mastercoin_wire::{hex, Address, BondWithdrawAction, OutPoint, PegConfig, PegMode};
use por_cli::{
    attestation_for_anchor, decode_mcpr1_json, parse_hex32, parse_hex64, por_sign_json,
    reject_inapplicable_por_flags, verify_mcpr1_against_fields, verify_now, PorCliFields,
};

fn usage() {
    eprintln!(
        "mastercoin-issuer — operational CLI for managed-property / private stablecoin issuers

Usage:
  mastercoin-issuer report --proxy <host:port> --api-key <key> --property <id> [--auditor-view-key <id>]
  mastercoin-issuer por-sign --network-tag <tag> --property <id> --epoch <n> --l1-circulating <willets> --offchain-reserves <willets> [--l2-shielded <willets>] [--issuer-wif <wif>|--issuer-wif-file <path>] [--auditor-wif <wif>|--auditor-wif-file <path>] [--issuer-pubkey <64hex>] [--auditor-pubkey <64hex>] [--issuer-sig <128hex>] --report-sha256 <64hex> [--attestation-uri-sha256 <64hex>] --timestamp <unix> --expiry <unix> [--now <unix>]
  mastercoin-issuer por-decode --mcpr1-hex <144hex> [--now <unix>]
  mastercoin-issuer por-verify --issuer-pubkey <64hex> --auditor-pubkey <64hex> --network-tag <tag> [--mcpr1-hex <144hex>] [--attestation-file <path>] [--issuer-sig <128hex> --auditor-sig <128hex> --property <id> --epoch <n> --l1-circulating <willets> --offchain-reserves <willets> --report-sha256 <64hex> --timestamp <unix> --expiry <unix>] [--now <unix>]
  mastercoin-issuer poi-check --manifest <asp.json> --poi <poi.json> --asp-pubkey <64hex> --network <signet|regtest|testnet> --property <id> --desk-pubkey <66hex> --now <unix> [--min-redeem <willets>] [--expected-amount <willets>] [--spent-nullifiers <file>] [--sender-bin <path> --onchain-wire <file> | --policy-only]
  mastercoin-issuer anchor-por --issuer-pubkey <64hex> --auditor-pubkey <64hex> --network-tag <tag> [--attestation-file <path>] [--property <id> --epoch <n> --l1-circulating <willets> --offchain-reserves <willets> [--issuer-wif <wif>|--issuer-wif-file <path>] [--auditor-wif <wif>|--auditor-wif-file <path>] --report-sha256 <64hex> --timestamp <unix> --expiry <unix>] [--now <unix>] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer issue-managed --name <name> [--category <c>] [--subcategory <s>] [--url <u>] [--data <d>] [--ecosystem 1] [--divisible] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer enable-freezing --property <id> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer disable-freezing --property <id> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer mint --property <id> --amount <willets> [--to <addr>] [--memo <text>] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer burn --property <id> --amount <willets> [--memo <text>] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer freeze --property <id> --target <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer unfreeze --property <id> --target <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer change-issuer --property <id> --new-issuer <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer add-delegate --property <id> --delegate <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer remove-delegate --property <id> --delegate <addr> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer bind-pq-recovery --pq-root <64hex> [--scheme <wots-merkle|slh-dsa|qsb-sha256>] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer batch-pay --property <id> --pay <addr:willets> [--pay <addr:willets> ...] [--allow-large-op-return] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer issue-pegged --name <name> --peg-mode <phase-a|phase-b> --bond-property <id> [--ratio-num <n> --ratio-den <d>] [--coverage-bps <bps>] --epoch-blocks <n> --min-redeem <willets> --withdraw-delay <n> [--oracle-threshold <t> --oracle <addr> ...] <funding-flags> [<broadcast-flags>]
  mastercoin-issuer deposit-bond --property <id> --amount <willets> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer issue-against-bond --property <id> --amount <willets> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer redeem-request --property <id> --amount <willets> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer withdraw-bond --property <id> --amount <willets> --action <request|execute|cancel> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer attest-price --property <id> --price <1e8> --backed-supply <willets> <funding-flags> [<broadcast-flags>]
  mastercoin-issuer update-oracles --property <id> --oracle-threshold <t> --oracle <addr> [--oracle <addr> ...] <funding-flags> [<broadcast-flags>]

Funding flags:
  --utxo <txid:vout:sats:kind[:wif]>       Issuer UTXO (repeatable; kind: p2tr|p2wpkh|p2sh-p2wpkh|p2pkh)
  --fee-utxo <txid:vout:sats:kind[:wif]>   Optional fee-sponsor UTXO (repeatable)
  --change <address>                       Change address
  --rate <sat/vB>                          Target fee rate (default: 10)
  --quantum-safe-hygiene                   Enforce StrictAtRest hygiene (reject P2TR & key reuse)

Optional broadcast flags (omit for air-gapped dry-run):
  --proxy <host:port> --api-key <key> --broadcast
"
    );
}

fn parse_utxo(spec: &str) -> Result<UtxoInput, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 4 && parts.len() != 5 {
        return Err("invalid --utxo (expected txid:vout:sats:kind[:wif])".to_string());
    }
    let outpoint = OutPoint::from_display_hex(
        parts[0],
        parts[1].parse::<u32>().map_err(|_| "invalid vout")?,
    )
    .map_err(|e| e.to_string())?;
    let value_sats = parts[2].parse::<u64>().map_err(|_| "invalid sats")?;
    let kind = SpendingKind::from_str_name(parts[3])?;
    let secret_key = if parts.len() == 5 && !parts[4].is_empty() {
        Some(SecretKey::from_wif(parts[4])?)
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

struct CommonFlags {
    funding: IssuerFunding,
    proxy: Option<SocketAddr>,
    api_key: Option<String>,
    broadcast: bool,
}

impl std::fmt::Debug for CommonFlags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommonFlags")
            .field("funding", &self.funding)
            .field("proxy", &self.proxy)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("broadcast", &self.broadcast)
            .finish()
    }
}

impl Drop for CommonFlags {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.api_key {
            // SAFETY: writing ASCII zeroes preserves valid UTF-8 and scrubs the bearer key.
            unsafe {
                for b in key.as_bytes_mut() {
                    std::ptr::write_volatile(b, 0);
                }
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            key.clear();
        }
    }
}

fn finish_tx(built: &BuiltTransaction, flags: &CommonFlags) -> Result<(), String> {
    let raw_hex = hex::encode(&built.tx.serialize());
    let broadcast_resp = if flags.broadcast {
        if !built.signed {
            return Err("cannot --broadcast an unsigned transaction".to_string());
        }
        let addr = flags.proxy.ok_or("--proxy is required with --broadcast")?;
        let key = flags
            .api_key
            .as_deref()
            .ok_or("--api-key is required with --broadcast")?;
        let client = ProxyRpcClient::new(addr, key);
        let resp = client.send_raw_transaction(&raw_hex)?;
        if resp.status_code != 200 || jsonrpc_has_error(&resp.body) {
            return Err(format!(
                "broadcast rejected (HTTP {}): {}",
                resp.status_code,
                resp.body.trim()
            ));
        }
        Some(format!(
            "{{\"http_status\":{},\"body\":{}}}",
            resp.status_code,
            resp.body.trim()
        ))
    } else {
        None
    };

    println!(
        "{{\"txid\":\"{}\",\"signed\":{},\"payload_hex\":\"{}\",\"fee_sats\":{},\"vsize\":{},\"raw_tx_hex\":\"{}\",\"broadcast\":{}}}",
        built.tx.txid_hex(),
        built.signed,
        built.payload_hex,
        built.fee_sats,
        built.actual_vsize,
        raw_hex,
        broadcast_resp.as_deref().unwrap_or("null")
    );
    Ok(())
}

fn parse_pq_root_hex(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err("--pq-root must be exactly 64 hex characters (32 bytes)".to_string());
    }
    let decoded = hex::decode(trimmed).map_err(|_| "--pq-root is not valid hexadecimal".to_string())?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&decoded);
    if arr == [0u8; 32] {
        return Err("--pq-root must not be all-zero".to_string());
    }
    Ok(arr)
}

fn parse_mcqr_scheme(raw: &str) -> Result<McqrScheme, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err("--scheme must be 1..=32 characters".to_string());
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "wots-merkle" | "wots-merkle-sha256" | "hash-merkle" | "1" => {
            Ok(McqrScheme::HashMerkleWotsSha256)
        }
        "slh-dsa" | "slh-dsa-sha2-128s" | "2" => Ok(McqrScheme::SlhDsaSha2_128s),
        "qsb-sha256" | "qsb-script-sha256" | "qsb" | "3" => Ok(McqrScheme::QsbScriptSha256),
        other => Err(format!(
            "unknown --scheme '{}' (expected wots-merkle, slh-dsa, or qsb-sha256)",
            other
        )),
    }
}

fn set_once<T>(slot: &mut Option<T>, flag: &str, value: T) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate flag '{flag}'"));
    }
    *slot = Some(value);
    Ok(())
}

fn parse_cli_u64(flag: &str, raw: &str) -> Result<u64, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {flag} (expected unsigned integer)"));
    }
    raw.parse::<u64>()
        .map_err(|_| format!("invalid {flag} (overflows u64)"))
}

fn parse_cli_u32(flag: &str, raw: &str) -> Result<u32, String> {
    let v = parse_cli_u64(flag, raw)?;
    u32::try_from(v).map_err(|_| format!("invalid {flag} (overflows u32)"))
}

fn parse_desk_pubkey33(raw: &str) -> Result<[u8; 33], String> {
    let trimmed = raw.trim();
    if trimmed.len() != 66 {
        return Err("--desk-pubkey must be exactly 66 hex characters (33 bytes)".to_string());
    }
    let decoded =
        hex::decode(trimmed).map_err(|_| "--desk-pubkey is not valid hexadecimal".to_string())?;
    let mut pk = [0u8; 33];
    pk.copy_from_slice(&decoded);
    validate_compressed_pubkey(&pk).map_err(|e| format!("invalid --desk-pubkey: {e}"))?;
    Ok(pk)
}

fn run_poi_check_cli(args: &[String]) -> Result<String, String> {
    let mut manifest_path: Option<String> = None;
    let mut poi_path: Option<String> = None;
    let mut asp_pubkey: Option<[u8; 32]> = None;
    let mut network: Option<PoiNetwork> = None;
    let mut property_id: Option<u32> = None;
    let mut desk_pubkey: Option<[u8; 33]> = None;
    let mut now_unix: Option<u64> = None;
    let mut min_redeem: Option<u64> = None;
    let mut expected_amount: Option<u64> = None;
    let mut spent_nullifiers_path: Option<String> = None;
    let mut sender_bin: Option<String> = None;
    let mut onchain_wire: Option<String> = None;
    let mut policy_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" => {
                i += 1;
                let v = args.get(i).ok_or("missing --manifest")?.clone();
                set_once(&mut manifest_path, "--manifest", v)?;
            }
            "--poi" => {
                i += 1;
                let v = args.get(i).ok_or("missing --poi")?.clone();
                set_once(&mut poi_path, "--poi", v)?;
            }
            "--asp-pubkey" => {
                i += 1;
                let v = parse_hex32("--asp-pubkey", args.get(i).ok_or("missing --asp-pubkey")?)?;
                set_once(&mut asp_pubkey, "--asp-pubkey", v)?;
            }
            "--network" => {
                i += 1;
                let v = PoiNetwork::parse(args.get(i).ok_or("missing --network")?)?;
                set_once(&mut network, "--network", v)?;
            }
            "--property" => {
                i += 1;
                let v = parse_cli_u32("--property", args.get(i).ok_or("missing --property")?)?;
                set_once(&mut property_id, "--property", v)?;
            }
            "--desk-pubkey" => {
                i += 1;
                let v = parse_desk_pubkey33(args.get(i).ok_or("missing --desk-pubkey")?)?;
                set_once(&mut desk_pubkey, "--desk-pubkey", v)?;
            }
            "--now" => {
                i += 1;
                let v = parse_cli_u64("--now", args.get(i).ok_or("missing --now")?)?;
                set_once(&mut now_unix, "--now", v)?;
            }
            "--min-redeem" => {
                i += 1;
                let v = parse_cli_u64("--min-redeem", args.get(i).ok_or("missing --min-redeem")?)?;
                set_once(&mut min_redeem, "--min-redeem", v)?;
            }
            "--expected-amount" => {
                i += 1;
                let v = parse_cli_u64(
                    "--expected-amount",
                    args.get(i).ok_or("missing --expected-amount")?,
                )?;
                set_once(&mut expected_amount, "--expected-amount", v)?;
            }
            "--spent-nullifiers" => {
                i += 1;
                let v = args.get(i).ok_or("missing --spent-nullifiers")?.clone();
                set_once(&mut spent_nullifiers_path, "--spent-nullifiers", v)?;
            }
            "--sender-bin" => {
                i += 1;
                let v = args.get(i).ok_or("missing --sender-bin")?.clone();
                set_once(&mut sender_bin, "--sender-bin", v)?;
            }
            "--onchain-wire" => {
                i += 1;
                let v = args.get(i).ok_or("missing --onchain-wire")?.clone();
                set_once(&mut onchain_wire, "--onchain-wire", v)?;
            }
            "--policy-only" => {
                if policy_only {
                    return Err("duplicate flag '--policy-only'".to_string());
                }
                policy_only = true;
            }
            "--broadcast" | "--utxo" | "--fee-utxo" | "--change" => {
                return Err(
                    "poi-check is read-only and rejects --broadcast/--utxo/--fee-utxo/--change"
                        .to_string(),
                );
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    if policy_only && (sender_bin.is_some() || onchain_wire.is_some()) {
        return Err("--policy-only cannot be combined with --sender-bin or --onchain-wire".to_string());
    }
    if !policy_only {
        match (sender_bin.as_ref(), onchain_wire.as_ref()) {
            (Some(_), Some(_)) => {}
            _ => {
                return Err(
                    "poi-check requires both --sender-bin and --onchain-wire, or explicit --policy-only"
                        .to_string(),
                );
            }
        }
    }

    let manifest_file = manifest_path.ok_or("--manifest is required")?;
    let poi_file = poi_path.ok_or("--poi is required")?;
    let policy = RedemptionPoiPolicy {
        network: network.ok_or("--network is required")?,
        property_id: property_id.ok_or("--property is required")?,
        asp_pubkey_xonly: asp_pubkey.ok_or("--asp-pubkey is required")?,
        redemption_desk_pubkey33: desk_pubkey.ok_or("--desk-pubkey is required")?,
        min_redeem_willets: min_redeem.unwrap_or(0),
        expected_amount,
    };
    let now = now_unix.ok_or("--now is required")?;

    let manifest_raw =
        read_bounded_utf8_file(Path::new(&manifest_file), MAX_ASP_MANIFEST_BYTES, "--manifest")?;
    let poi_raw = read_bounded_utf8_file(Path::new(&poi_file), MAX_POI_JSON_BYTES, "--poi")?;
    let manifest = AssociationSetManifest::from_json(&manifest_raw)?;
    let poi = ProofOfInnocence::from_json(&poi_raw)?;

    let decision = evaluate_redemption_poi(&manifest, &poi, &policy, now)?;

    if let Some(ref nf_file) = spent_nullifiers_path {
        check_redemption_nullifiers_unused(Path::new(nf_file), &decision.nullifiers)?;
    }

    let stark_verified = if policy_only {
        false
    } else {
        let bin = sender_bin.as_deref().ok_or("--sender-bin is required")?;
        let wire = onchain_wire.as_deref().ok_or("--onchain-wire is required")?;
        let asp_pk_hex = hex::encode(&policy.asp_pubkey_xonly);
        verify_poi_via_sender_bin(
            Path::new(bin),
            Path::new(&manifest_file),
            Path::new(&poi_file),
            Path::new(wire),
            &asp_pk_hex,
            policy.network,
            now,
        )?;
        true
    };

    let recorded = if let Some(ref nf_file) = spent_nullifiers_path {
        check_and_record_redemption_nullifiers(Path::new(nf_file), &decision.nullifiers)?;
        true
    } else {
        false
    };

    Ok(decision.to_json(stark_verified, recorded))
}

fn parse_common_and_build(
    cmd: &str,
    args: &[String],
) -> Result<Option<(BuiltTransaction, CommonFlags)>, String> {
    if cmd == "poi-check" {
        println!("{}", run_poi_check_cli(args)?);
        return Ok(None);
    }
    let mut property_id: Option<u32> = None;
    let mut amount: Option<u64> = None;
    let mut to_addr: Option<Address> = None;
    let mut new_issuer_addr: Option<Address> = None;
    let mut delegate_addr: Option<Address> = None;
    let mut target_addr: Option<String> = None;
    let mut pq_root: Option<[u8; 32]> = None;
    let mut pq_scheme = McqrScheme::HashMerkleWotsSha256;
    let mut quantum_safe_hygiene = false;
    let mut batch_recipients: Vec<SendToManyRecipient> = Vec::new();
    let mut allow_large_op_return = false;
    let mut peg_mode: Option<PegMode> = None;
    let mut bond_property: Option<u32> = None;
    let mut ratio_num: u64 = 0;
    let mut ratio_den: u64 = 0;
    let mut coverage_bps: u16 = 0;
    let mut epoch_blocks: Option<u16> = None;
    let mut min_redeem: Option<u64> = None;
    let mut withdraw_delay: Option<u16> = None;
    let mut oracle_threshold: u8 = 0;
    let mut oracles: Vec<String> = Vec::new();
    let mut withdraw_action: Option<BondWithdrawAction> = None;
    let mut price_1e8: Option<u64> = None;
    let mut backed_supply: Option<u64> = None;
    let mut memo = String::new();
    let mut name = String::new();
    let mut category = String::new();
    let mut subcategory = String::new();
    let mut url = String::new();
    let mut data = String::new();
    let mut ecosystem: u8 = 1;
    let mut property_type: u16 = 2; // divisible by default for stablecoins
    let mut auditor_vk: Option<String> = None;
    let mut por = PorCliFields::default();

    let mut issuer_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_address: Option<Address> = None;
    let mut rate: u64 = 10;
    let mut proxy: Option<SocketAddr> = None;
    let mut api_key: Option<String> = None;
    let mut broadcast = false;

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
                to_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --to")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--new-issuer" => {
                i += 1;
                new_issuer_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --new-issuer")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--delegate" => {
                i += 1;
                delegate_addr = Some(
                    Address::parse(args.get(i).ok_or("missing --delegate")?)
                        .map_err(|e| e.to_string())?,
                );
            }
            "--pq-root" => {
                i += 1;
                pq_root = Some(parse_pq_root_hex(args.get(i).ok_or("missing --pq-root")?)?);
            }
            "--scheme" => {
                i += 1;
                pq_scheme = parse_mcqr_scheme(args.get(i).ok_or("missing --scheme")?)?;
            }
            "--quantum-safe-hygiene" => quantum_safe_hygiene = true,
            "--pay" => {
                i += 1;
                let spec = args.get(i).ok_or("missing --pay")?;
                let (addr_str, amt_str) = spec
                    .split_once(':')
                    .ok_or_else(|| format!("invalid --pay '{}' (expected addr:willets)", spec))?;
                let address = Address::parse(addr_str).map_err(|e| e.to_string())?;
                let amt = amt_str
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --pay amount '{}'", amt_str))?;
                batch_recipients.push(SendToManyRecipient {
                    address,
                    amount: amt,
                    reference_amount_sats: None,
                });
            }
            "--allow-large-op-return" => allow_large_op_return = true,
            "--peg-mode" => {
                i += 1;
                peg_mode = Some(match args
                    .get(i)
                    .ok_or("missing --peg-mode")?
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "phase-a" | "phase_a" | "a" | "1" => PegMode::PhaseA,
                    "phase-b" | "phase_b" | "b" | "2" => PegMode::PhaseB,
                    other => {
                        return Err(format!(
                            "invalid --peg-mode '{}' (use phase-a or phase-b)",
                            other
                        ))
                    }
                });
            }
            "--bond-property" => {
                i += 1;
                bond_property = Some(
                    args.get(i)
                        .ok_or("missing --bond-property")?
                        .parse()
                        .map_err(|_| "invalid --bond-property")?,
                );
            }
            "--ratio-num" => {
                i += 1;
                ratio_num = args
                    .get(i)
                    .ok_or("missing --ratio-num")?
                    .parse()
                    .map_err(|_| "invalid --ratio-num")?;
            }
            "--ratio-den" => {
                i += 1;
                ratio_den = args
                    .get(i)
                    .ok_or("missing --ratio-den")?
                    .parse()
                    .map_err(|_| "invalid --ratio-den")?;
            }
            "--coverage-bps" => {
                i += 1;
                coverage_bps = args
                    .get(i)
                    .ok_or("missing --coverage-bps")?
                    .parse()
                    .map_err(|_| "invalid --coverage-bps")?;
            }
            "--epoch-blocks" => {
                i += 1;
                epoch_blocks = Some(
                    args.get(i)
                        .ok_or("missing --epoch-blocks")?
                        .parse()
                        .map_err(|_| "invalid --epoch-blocks")?,
                );
            }
            "--min-redeem" => {
                i += 1;
                min_redeem = Some(
                    args.get(i)
                        .ok_or("missing --min-redeem")?
                        .parse()
                        .map_err(|_| "invalid --min-redeem")?,
                );
            }
            "--withdraw-delay" => {
                i += 1;
                withdraw_delay = Some(
                    args.get(i)
                        .ok_or("missing --withdraw-delay")?
                        .parse()
                        .map_err(|_| "invalid --withdraw-delay")?,
                );
            }
            "--oracle-threshold" => {
                i += 1;
                oracle_threshold = args
                    .get(i)
                    .ok_or("missing --oracle-threshold")?
                    .parse()
                    .map_err(|_| "invalid --oracle-threshold")?;
            }
            "--oracle" => {
                i += 1;
                let addr = args.get(i).ok_or("missing --oracle")?;
                Address::parse(addr).map_err(|e| format!("invalid --oracle '{}': {}", addr, e))?;
                oracles.push(addr.clone());
            }
            "--action" => {
                i += 1;
                withdraw_action = Some(match args
                    .get(i)
                    .ok_or("missing --action")?
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "request" | "0" => BondWithdrawAction::Request,
                    "execute" | "1" => BondWithdrawAction::Execute,
                    "cancel" | "2" => BondWithdrawAction::Cancel,
                    other => {
                        return Err(format!(
                            "invalid --action '{}' (use request, execute, or cancel)",
                            other
                        ))
                    }
                });
            }
            "--price" => {
                i += 1;
                price_1e8 = Some(
                    args.get(i)
                        .ok_or("missing --price")?
                        .parse()
                        .map_err(|_| "invalid --price")?,
                );
            }
            "--backed-supply" => {
                i += 1;
                backed_supply = Some(
                    args.get(i)
                        .ok_or("missing --backed-supply")?
                        .parse()
                        .map_err(|_| "invalid --backed-supply")?,
                );
            }
            "--target" => {
                i += 1;
                target_addr = Some(args.get(i).ok_or("missing --target")?.clone());
            }
            "--memo" => {
                i += 1;
                memo = args.get(i).ok_or("missing --memo")?.clone();
            }
            "--name" => {
                i += 1;
                name = args.get(i).ok_or("missing --name")?.clone();
            }
            "--category" => {
                i += 1;
                category = args.get(i).ok_or("missing --category")?.clone();
            }
            "--subcategory" => {
                i += 1;
                subcategory = args.get(i).ok_or("missing --subcategory")?.clone();
            }
            "--url" => {
                i += 1;
                url = args.get(i).ok_or("missing --url")?.clone();
            }
            "--data" => {
                i += 1;
                data = args.get(i).ok_or("missing --data")?.clone();
            }
            "--ecosystem" => {
                i += 1;
                ecosystem = args
                    .get(i)
                    .ok_or("missing --ecosystem")?
                    .parse()
                    .map_err(|_| "invalid --ecosystem")?;
            }
            "--indivisible" => property_type = 1,
            "--divisible" => property_type = 2,
            "--auditor-view-key" => {
                i += 1;
                auditor_vk = Some(args.get(i).ok_or("missing --auditor-view-key")?.clone());
            }
            "--network-tag" => {
                i += 1;
                por.network_tag = Some(args.get(i).ok_or("missing --network-tag")?.clone());
            }
            "--epoch" => {
                i += 1;
                por.epoch = Some(
                    args.get(i)
                        .ok_or("missing --epoch")?
                        .parse()
                        .map_err(|_| "invalid --epoch")?,
                );
            }
            "--l1-circulating" => {
                i += 1;
                por.l1_circulating_atomic = Some(
                    args.get(i)
                        .ok_or("missing --l1-circulating")?
                        .parse()
                        .map_err(|_| "invalid --l1-circulating")?,
                );
            }
            "--l2-shielded" => {
                i += 1;
                por.l2_shielded_locked_atomic = Some(
                    args.get(i)
                        .ok_or("missing --l2-shielded")?
                        .parse()
                        .map_err(|_| "invalid --l2-shielded")?,
                );
            }
            "--offchain-reserves" => {
                i += 1;
                por.offchain_reserves_atomic = Some(
                    args.get(i)
                        .ok_or("missing --offchain-reserves")?
                        .parse()
                        .map_err(|_| "invalid --offchain-reserves")?,
                );
            }
            "--issuer-wif" => {
                i += 1;
                por.issuer_wif = Some(args.get(i).ok_or("missing --issuer-wif")?.clone());
            }
            "--auditor-wif" => {
                i += 1;
                por.auditor_wif = Some(args.get(i).ok_or("missing --auditor-wif")?.clone());
            }
            "--issuer-wif-file" => {
                i += 1;
                por.issuer_wif_file = Some(args.get(i).ok_or("missing --issuer-wif-file")?.clone());
            }
            "--auditor-wif-file" => {
                i += 1;
                por.auditor_wif_file =
                    Some(args.get(i).ok_or("missing --auditor-wif-file")?.clone());
            }
            "--issuer-pubkey" => {
                i += 1;
                por.issuer_pubkey = Some(parse_hex32(
                    "--issuer-pubkey",
                    args.get(i).ok_or("missing --issuer-pubkey")?,
                )?);
            }
            "--auditor-pubkey" => {
                i += 1;
                por.auditor_pubkey = Some(parse_hex32(
                    "--auditor-pubkey",
                    args.get(i).ok_or("missing --auditor-pubkey")?,
                )?);
            }
            "--issuer-sig" => {
                i += 1;
                por.issuer_sig = Some(parse_hex64(
                    "--issuer-sig",
                    args.get(i).ok_or("missing --issuer-sig")?,
                )?);
            }
            "--auditor-sig" => {
                i += 1;
                por.auditor_sig = Some(parse_hex64(
                    "--auditor-sig",
                    args.get(i).ok_or("missing --auditor-sig")?,
                )?);
            }
            "--attestation-file" => {
                i += 1;
                por.attestation_file =
                    Some(args.get(i).ok_or("missing --attestation-file")?.clone());
            }
            "--report-sha256" => {
                i += 1;
                por.report_sha256 = Some(parse_hex32(
                    "--report-sha256",
                    args.get(i).ok_or("missing --report-sha256")?,
                )?);
            }
            "--attestation-uri-sha256" => {
                i += 1;
                por.attestation_uri_sha256 = Some(parse_hex32(
                    "--attestation-uri-sha256",
                    args.get(i).ok_or("missing --attestation-uri-sha256")?,
                )?);
            }
            "--timestamp" => {
                i += 1;
                por.timestamp_unix = Some(
                    args.get(i)
                        .ok_or("missing --timestamp")?
                        .parse()
                        .map_err(|_| "invalid --timestamp")?,
                );
            }
            "--expiry" => {
                i += 1;
                por.expiry_unix = Some(
                    args.get(i)
                        .ok_or("missing --expiry")?
                        .parse()
                        .map_err(|_| "invalid --expiry")?,
                );
            }
            "--now" => {
                i += 1;
                por.now_unix = Some(
                    args.get(i)
                        .ok_or("missing --now")?
                        .parse()
                        .map_err(|_| "invalid --now")?,
                );
            }
            "--mcpr1-hex" => {
                i += 1;
                por.mcpr1_hex = Some(args.get(i).ok_or("missing --mcpr1-hex")?.clone());
            }
            "--utxo" => {
                i += 1;
                issuer_inputs.push(parse_utxo(args.get(i).ok_or("missing --utxo")?)?);
            }
            "--fee-utxo" => {
                i += 1;
                fee_inputs.push(parse_utxo(args.get(i).ok_or("missing --fee-utxo")?)?);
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
            "--proxy" => {
                i += 1;
                proxy = Some(
                    args.get(i)
                        .ok_or("missing --proxy")?
                        .parse()
                        .map_err(|_| "invalid --proxy SocketAddr")?,
                );
            }
            "--api-key" => {
                i += 1;
                api_key = Some(args.get(i).ok_or("missing --api-key")?.clone());
            }
            "--broadcast" => broadcast = true,
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    if matches!(cmd, "report" | "por-sign" | "por-decode" | "por-verify")
        && (broadcast
            || !issuer_inputs.is_empty()
            || !fee_inputs.is_empty()
            || change_address.is_some())
    {
        return Err(format!(
            "{cmd} is read-only and rejects --broadcast/--utxo/--fee-utxo/--change"
        ));
    }

    if matches!(cmd, "por-sign" | "por-decode" | "por-verify" | "anchor-por") {
        por.property_id = property_id;
        reject_inapplicable_por_flags(cmd, &por)?;
    } else {
        reject_inapplicable_por_flags(cmd, &por)?;
    }

    if cmd == "report" {
        let addr = proxy.ok_or("--proxy is required")?;
        let key = api_key.ok_or("--api-key is required")?;
        let pid = property_id.ok_or("--property is required")?;
        let client = ProxyRpcClient::new(addr, key);
        let rep = fetch_compliance_report(&client, pid, auditor_vk)?;
        println!("{}", rep.to_json());
        return Ok(None);
    }

    if cmd == "por-sign" {
        println!("{}", por_sign_json(&por)?);
        return Ok(None);
    }
    if cmd == "por-decode" {
        let raw = por.mcpr1_hex.as_deref().ok_or("--mcpr1-hex is required")?;
        println!("{}", decode_mcpr1_json(raw, por.now_unix)?);
        return Ok(None);
    }
    if cmd == "por-verify" {
        println!("{}", verify_mcpr1_against_fields(&por)?);
        return Ok(None);
    }

    let change = change_address.ok_or("--change is required")?;
    let policy = if quantum_safe_hygiene {
        QuantumHygienePolicy::StrictAtRest
    } else {
        QuantumHygienePolicy::Permissive
    };
    let common = CommonFlags {
        funding: IssuerFunding::new(issuer_inputs, fee_inputs, change, rate)
            .with_quantum_hygiene(policy),
        proxy,
        api_key,
        broadcast,
    };

    let built = match cmd {
        "anchor-por" => {
            let att = attestation_for_anchor(&por)?;
            let now = verify_now(&por)?;
            anchor_reserve_attestation(&att, now, &common.funding)?
        }
        "issue-managed" => issue_managed_property(
            ecosystem,
            property_type,
            &category,
            &subcategory,
            &name,
            &url,
            &data,
            &common.funding,
        )?,
        "enable-freezing" => {
            enable_freezing(property_id.ok_or("--property is required")?, &common.funding)?
        }
        "disable-freezing" => {
            disable_freezing(property_id.ok_or("--property is required")?, &common.funding)?
        }
        "mint" => mint_grant(
            property_id.ok_or("--property is required")?,
            amount.ok_or("--amount is required")?,
            &memo,
            to_addr,
            &common.funding,
        )?,
        "burn" => burn_revoke(
            property_id.ok_or("--property is required")?,
            amount.ok_or("--amount is required")?,
            &memo,
            &common.funding,
        )?,
        "freeze" => freeze_address(
            property_id.ok_or("--property is required")?,
            &target_addr.ok_or("--target is required")?,
            &common.funding,
        )?,
        "unfreeze" => unfreeze_address(
            property_id.ok_or("--property is required")?,
            &target_addr.ok_or("--target is required")?,
            &common.funding,
        )?,
        "change-issuer" => change_issuer(
            property_id.ok_or("--property is required")?,
            new_issuer_addr.ok_or("--new-issuer is required")?,
            &common.funding,
        )?,
        "add-delegate" => add_delegate(
            property_id.ok_or("--property is required")?,
            delegate_addr.ok_or("--delegate is required")?,
            &common.funding,
        )?,
        "remove-delegate" => remove_delegate(
            property_id.ok_or("--property is required")?,
            delegate_addr.ok_or("--delegate is required")?,
            &common.funding,
        )?,
        "bind-pq-recovery" => bind_pq_recovery(
            pq_scheme,
            pq_root.ok_or("--pq-root is required")?,
            &common.funding,
        )?,
        "batch-pay" => batch_send_to_many(
            property_id.ok_or("--property is required")?,
            batch_recipients,
            allow_large_op_return,
            &common.funding,
        )?,
        "issue-pegged" => {
            let peg = PegConfig {
                mode: peg_mode.ok_or("--peg-mode is required")?,
                bond_property: bond_property.ok_or("--bond-property is required")?,
                ratio_num,
                ratio_den,
                coverage_buffer_bps: coverage_bps,
                epoch_blocks: epoch_blocks.ok_or("--epoch-blocks is required")?,
                min_redeem: min_redeem.ok_or("--min-redeem is required")?,
                withdraw_delay_blocks: withdraw_delay.ok_or("--withdraw-delay is required")?,
                oracle_threshold,
                oracles,
            };
            issue_pegged_property(
                ecosystem,
                property_type,
                &category,
                &subcategory,
                &name,
                &url,
                &data,
                peg,
                &common.funding,
            )?
        }
        "deposit-bond" => deposit_bond(
            property_id.ok_or("--property is required")?,
            amount.ok_or("--amount is required")?,
            &common.funding,
        )?,
        "issue-against-bond" => issue_against_bond(
            property_id.ok_or("--property is required")?,
            amount.ok_or("--amount is required")?,
            &common.funding,
        )?,
        "redeem-request" => redeem_request(
            property_id.ok_or("--property is required")?,
            amount.ok_or("--amount is required")?,
            &common.funding,
        )?,
        "withdraw-bond" => withdraw_bond(
            property_id.ok_or("--property is required")?,
            amount.ok_or("--amount is required")?,
            withdraw_action.ok_or("--action is required")?,
            &common.funding,
        )?,
        "attest-price" => attest_price(
            property_id.ok_or("--property is required")?,
            price_1e8.ok_or("--price is required")?,
            backed_supply.ok_or("--backed-supply is required")?,
            &common.funding,
        )?,
        "update-oracles" => update_oracle_set(
            property_id.ok_or("--property is required")?,
            oracle_threshold,
            oracles,
            &common.funding,
        )?,
        other => return Err(format!("unknown subcommand '{}'", other)),
    };

    Ok(Some((built, common)))
}

fn parse_common_and_run(cmd: &str, args: &[String]) -> Result<(), String> {
    if let Some((built, common)) = parse_common_and_build(cmd, args)? {
        finish_tx(&built, &common)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return ExitCode::FAILURE;
    }
    let cmd = args[1].clone();
    if matches!(cmd.as_str(), "-h" | "--help" | "help") {
        usage();
        return ExitCode::SUCCESS;
    }
    let result = parse_common_and_run(&cmd, &args[2..]);
    for arg in &mut args {
        por_cli::scrub_string(arg);
    }
    match result {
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
    use mastercoin_wire::{Network, OmniPayload};

    #[test]
    fn test_cli_quantum_hygiene_change_issuer_and_bind_pq_recovery() {
        let issuer_sk = SecretKey::from_bytes([0x21; 32], Network::Regtest).unwrap();
        let change_sk = SecretKey::from_bytes([0x22; 32], Network::Regtest).unwrap();
        let next_sk = SecretKey::from_bytes([0x23; 32], Network::Regtest).unwrap();
        let p2tr_sk = SecretKey::from_bytes([0x24; 32], Network::Regtest).unwrap();

        let issuer_addr =
            Address::p2wpkh_from_pubkey(&issuer_sk.compressed_pubkey(), Network::Regtest).encode();
        let change_addr =
            Address::p2wpkh_from_pubkey(&change_sk.compressed_pubkey(), Network::Regtest).encode();
        let next_addr =
            Address::p2wpkh_from_pubkey(&next_sk.compressed_pubkey(), Network::Regtest).encode();
        let p2tr_addr =
            Address::p2tr_from_xonly(&p2tr_sk.taproot_output_xonly(), Network::Regtest).encode();
        let utxo_spec = format!("{}:0:100000:p2wpkh:{}", "aa".repeat(32), issuer_sk.to_wif());

        // 1. change-issuer with --quantum-safe-hygiene rejects sender-to-change reuse & P2TR new_issuer
        assert!(parse_common_and_build(
            "change-issuer",
            &[
                "--property".into(),
                "3".into(),
                "--new-issuer".into(),
                next_addr.clone(),
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                issuer_addr,
                "--quantum-safe-hygiene".into(),
            ]
        )
        .is_err());

        assert!(parse_common_and_build(
            "change-issuer",
            &[
                "--property".into(),
                "3".into(),
                "--new-issuer".into(),
                p2tr_addr,
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                change_addr.clone(),
                "--quantum-safe-hygiene".into(),
            ]
        )
        .is_err());

        // 2. change-issuer with fresh change + hashed-at-rest new_issuer succeeds
        let (rot_tx, _) = parse_common_and_build(
            "change-issuer",
            &[
                "--property".into(),
                "3".into(),
                "--new-issuer".into(),
                next_addr,
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                change_addr.clone(),
                "--quantum-safe-hygiene".into(),
            ],
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            OmniPayload::decode(&hex::decode(&rot_tx.payload_hex).unwrap()).unwrap(),
            OmniPayload::ChangeIssuer { property_id: 3 }
        );

        // 3. bind-pq-recovery commits 38B MCQR v1 payload and rejects all-zero root
        assert!(parse_common_and_build(
            "bind-pq-recovery",
            &[
                "--pq-root".into(),
                "00".repeat(32),
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                change_addr.clone(),
            ]
        )
        .is_err());

        let (bind_tx, _) = parse_common_and_build(
            "bind-pq-recovery",
            &[
                "--pq-root".into(),
                "55".repeat(32),
                "--scheme".into(),
                "wots-merkle".into(),
                "--utxo".into(),
                utxo_spec,
                "--change".into(),
                change_addr,
            ],
        )
        .unwrap()
        .unwrap();
        assert!(bind_tx.signed);
        assert!(matches!(
            OmniPayload::decode(&hex::decode(&bind_tx.payload_hex).unwrap()).unwrap(),
            OmniPayload::AnyData { ref data } if data.len() == 38 && &data[..4] == b"MCQR"
        ));
    }

    #[test]
    fn test_cli_disable_freezing_dry_run_and_rejections() {
        let issuer_sk = SecretKey::from_bytes([0x21; 32], Network::Regtest).unwrap();
        let change_sk = SecretKey::from_bytes([0x22; 32], Network::Regtest).unwrap();
        let change_addr =
            Address::p2wpkh_from_pubkey(&change_sk.compressed_pubkey(), Network::Regtest).encode();
        let utxo_spec = format!("{}:0:100000:p2wpkh:{}", "aa".repeat(32), issuer_sk.to_wif());

        // 1. Dry-run (no --broadcast) builds a Type 72 DisableFreezing payload
        let (built, common) = parse_common_and_build(
            "disable-freezing",
            &[
                "--property".into(),
                "42".into(),
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                change_addr.clone(),
            ],
        )
        .unwrap()
        .unwrap();
        assert!(!common.broadcast);
        assert_eq!(
            OmniPayload::decode(&hex::decode(&built.payload_hex).unwrap()).unwrap(),
            OmniPayload::DisableFreezing { property_id: 42 }
        );

        // 2. Missing --property is rejected, mirroring enable-freezing
        let err = parse_common_and_build(
            "disable-freezing",
            &[
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                change_addr.clone(),
            ],
        )
        .unwrap_err();
        assert_eq!(err, "--property is required");

        // 3. Property 0 is rejected
        assert!(parse_common_and_build(
            "disable-freezing",
            &[
                "--property".into(),
                "0".into(),
                "--utxo".into(),
                utxo_spec.clone(),
                "--change".into(),
                change_addr.clone(),
            ]
        )
        .is_err());

        // 4. Unknown flags are rejected
        let err = parse_common_and_build(
            "disable-freezing",
            &[
                "--property".into(),
                "42".into(),
                "--frobnicate".into(),
                "--utxo".into(),
                utxo_spec,
                "--change".into(),
                change_addr,
            ],
        )
        .unwrap_err();
        assert_eq!(err, "unknown flag '--frobnicate'");
    }

    #[test]
    fn test_cli_por_sign_decode_verify_and_anchor_dry_run() {
        use mastercoin_issuer::{ReserveL1Anchor, MCPR1_WIRE_BYTES};
        use mastercoin_wire::hash::sha256;
        use mastercoin_wire::script::parse_omni_class_c_script;

        let issuer_sk = SecretKey::from_bytes([0x31; 32], Network::Regtest).unwrap();
        let auditor_sk = SecretKey::from_bytes([0x32; 32], Network::Regtest).unwrap();
        let change_sk = SecretKey::from_bytes([0x33; 32], Network::Regtest).unwrap();
        let change_addr =
            Address::p2wpkh_from_pubkey(&change_sk.compressed_pubkey(), Network::Regtest).encode();
        let report_hex = mastercoin_wire::hex::encode(&sha256(b"cli-por-report"));
        let utxo_spec = format!("{}:0:100000:p2wpkh:{}", "aa".repeat(32), issuer_sk.to_wif());

        let por_flags = vec![
            "--network-tag".into(),
            "regtest".into(),
            "--property".into(),
            "7".into(),
            "--epoch".into(),
            "2".into(),
            "--l1-circulating".into(),
            "1000000000".into(),
            "--offchain-reserves".into(),
            "1100000000".into(),
            "--issuer-wif".into(),
            issuer_sk.to_wif(),
            "--auditor-wif".into(),
            auditor_sk.to_wif(),
            "--report-sha256".into(),
            report_hex,
            "--timestamp".into(),
            "1767000000".into(),
            "--expiry".into(),
            "1767086400".into(),
            "--now".into(),
            "1767000030".into(),
        ];

        // por-sign / por-decode / por-verify are read-only and return no transaction.
        assert!(parse_common_and_build("por-sign", &por_flags)
            .unwrap()
            .is_none());

        let att = por_cli::attestation_for_anchor(&{
            let mut f = PorCliFields::default();
            f.network_tag = Some("regtest".into());
            f.property_id = Some(7);
            f.epoch = Some(2);
            f.l1_circulating_atomic = Some(1_000_000_000);
            f.offchain_reserves_atomic = Some(1_100_000_000);
            f.issuer_wif = Some(issuer_sk.to_wif());
            f.auditor_wif = Some(auditor_sk.to_wif());
            f.issuer_pubkey = Some(issuer_sk.xonly_pubkey());
            f.auditor_pubkey = Some(auditor_sk.xonly_pubkey());
            f.report_sha256 = Some(sha256(b"cli-por-report"));
            f.timestamp_unix = Some(1_767_000_000);
            f.expiry_unix = Some(1_767_086_400);
            f
        })
        .unwrap();
        let mcpr1_hex =
            mastercoin_wire::hex::encode(&att.to_l1_anchor().unwrap().encode().unwrap());
        assert!(
            parse_common_and_build("por-decode", &["--mcpr1-hex".into(), mcpr1_hex.clone()])
                .unwrap()
                .is_none()
        );
        assert!(parse_common_and_build(
            "por-decode",
            &[
                "--mcpr1-hex".into(),
                mcpr1_hex.clone(),
                "--now".into(),
                "1900000000".into()
            ]
        )
        .is_err());

        let verify_flags = vec![
            "--mcpr1-hex".into(),
            mcpr1_hex,
            "--network-tag".into(),
            "regtest".into(),
            "--property".into(),
            "7".into(),
            "--epoch".into(),
            "2".into(),
            "--l1-circulating".into(),
            "1000000000".into(),
            "--offchain-reserves".into(),
            "1100000000".into(),
            "--issuer-pubkey".into(),
            mastercoin_wire::hex::encode(&att.claim.issuer_pubkey),
            "--auditor-pubkey".into(),
            mastercoin_wire::hex::encode(&att.claim.auditor_pubkey),
            "--issuer-sig".into(),
            mastercoin_wire::hex::encode(&att.issuer_sig),
            "--auditor-sig".into(),
            mastercoin_wire::hex::encode(&att.auditor_sig),
            "--report-sha256".into(),
            mastercoin_wire::hex::encode(&sha256(b"cli-por-report")),
            "--timestamp".into(),
            "1767000000".into(),
            "--expiry".into(),
            "1767086400".into(),
            "--now".into(),
            "1767000030".into(),
        ];
        assert!(parse_common_and_build("por-verify", &verify_flags)
            .unwrap()
            .is_none());
        assert!(parse_common_and_build("por-verify", &por_flags).is_err());
        assert!(parse_common_and_build(
            "por-sign",
            &[por_flags.clone(), vec!["--broadcast".into()]].concat()
        )
        .is_err());

        let mut anchor_flags = por_flags;
        anchor_flags.extend([
            "--issuer-pubkey".into(),
            mastercoin_wire::hex::encode(&att.claim.issuer_pubkey),
            "--auditor-pubkey".into(),
            mastercoin_wire::hex::encode(&att.claim.auditor_pubkey),
            "--utxo".into(),
            utxo_spec,
            "--change".into(),
            change_addr,
        ]);
        let mut wrong_pin = anchor_flags.clone();
        if let Some(i) = wrong_pin.iter().position(|s| s == "--issuer-pubkey") {
            wrong_pin[i + 1] = mastercoin_wire::hex::encode(&att.claim.auditor_pubkey);
        }
        assert!(parse_common_and_build("anchor-por", &wrong_pin).is_err());
        let (built, common) = parse_common_and_build("anchor-por", &anchor_flags)
            .unwrap()
            .unwrap();
        assert!(built.signed);
        assert!(!common.broadcast);
        let payload = parse_omni_class_c_script(&built.tx.outputs[0].script_pubkey).unwrap();
        match OmniPayload::decode(payload).unwrap() {
            OmniPayload::AnyData { data } => {
                assert_eq!(data.len(), MCPR1_WIRE_BYTES);
                let anchor = ReserveL1Anchor::decode(&data).unwrap();
                assert_eq!(anchor.property_id, 7);
                assert_eq!(anchor.epoch, 2);
                assert_eq!(built.tx.outputs[0].script_pubkey.len(), 83);
            }
            other => panic!("expected AnyData MCPR1 payload, got {other:?}"),
        }

        // Self-audit and under-collateralized claims fail closed before a tx is built.
        let mut bad = anchor_flags.clone();
        if let Some(i) = bad.iter().position(|s| s == "--auditor-wif") {
            bad[i + 1] = issuer_sk.to_wif();
        }
        assert!(parse_common_and_build("anchor-por", &bad).is_err());
    }

    #[test]
    fn test_cli_poi_check_policy_only_subprocess_and_nullifiers() {
        use mastercoin_issuer::poi_gate::{
            asp_manifest_signing_digest, load_spent_nullifiers, PoiMode, ASP_SCHEMA_V1,
            POI_SCHEMA_V1,
        };
        use std::fs;

        let asp_sk = SecretKey::from_bytes([0x61; 32], Network::Testnet).unwrap();
        let desk_sk = SecretKey::from_bytes([0x62; 32], Network::Testnet).unwrap();
        let asp_pk = asp_sk.xonly_pubkey();
        let desk_pk = desk_sk.compressed_pubkey();

        let mut manifest = AssociationSetManifest {
            schema: ASP_SCHEMA_V1.to_string(),
            network: PoiNetwork::Signet,
            asset: 77,
            asp_id: "asp.cli.test".to_string(),
            epoch: 2,
            issued_at_unix: 1_767_300_000,
            expiry_unix: 1_767_386_400,
            asp_merkle_root: [0x11; 32],
            clean_commitments: vec![[0x12; 32]],
            asp_pubkey_xonly: asp_pk,
            asp_sig: [0u8; 64],
        };
        manifest.asp_sig = asp_sk
            .sign_bip340(&asp_manifest_signing_digest(&manifest))
            .unwrap();

        let poi = ProofOfInnocence {
            schema: POI_SCHEMA_V1.to_string(),
            network: PoiNetwork::Signet,
            asp_id: manifest.asp_id.clone(),
            asp_epoch: manifest.epoch,
            asp_merkle_root: manifest.asp_merkle_root,
            asp_pubkey_xonly: asp_pk,
            onchain_merkle_root: [0x21; 32],
            asset: 77,
            mode: PoiMode::Unshield,
            delta_amount: 50_000,
            bound_account: Some(desk_pk),
            nullifiers: [[0x31; 32], [0x32; 32]],
            new_commitments: [[0x41; 32], [0x42; 32]],
            poi_stark_proof: vec![0xab; 16],
        };

        let dir = std::env::temp_dir().join(format!("mc-issuer-cli-poi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let m_path = dir.join("asp.json");
        let p_path = dir.join("poi.json");
        let w_path = dir.join("wire.mcpt");
        let nf_path = dir.join("spent.txt");
        fs::write(&m_path, manifest.to_canonical_json().unwrap()).unwrap();
        fs::write(&p_path, poi.to_canonical_json().unwrap()).unwrap();
        fs::write(&w_path, "MCPT").unwrap();

        let base = vec![
            "--manifest".into(),
            m_path.to_str().unwrap().to_string(),
            "--poi".into(),
            p_path.to_str().unwrap().to_string(),
            "--asp-pubkey".into(),
            hex::encode(&asp_pk),
            "--network".into(),
            "signet".into(),
            "--property".into(),
            "77".into(),
            "--desk-pubkey".into(),
            hex::encode(&desk_pk),
            "--now".into(),
            "1767300100".into(),
            "--min-redeem".into(),
            "10000".into(),
            "--expected-amount".into(),
            "50000".into(),
        ];

        // Fail closed if neither --policy-only nor (--sender-bin + --onchain-wire) is supplied.
        assert!(run_poi_check_cli(&base).is_err());

        // Reject combining --policy-only with --sender-bin or --onchain-wire.
        let mut combo = base.clone();
        combo.extend([
            "--policy-only".into(),
            "--sender-bin".into(),
            "/bin/true".into(),
        ]);
        assert!(run_poi_check_cli(&combo).is_err());
        let mut combo2 = base.clone();
        combo2.extend([
            "--policy-only".into(),
            "--onchain-wire".into(),
            w_path.to_str().unwrap().to_string(),
        ]);
        assert!(run_poi_check_cli(&combo2).is_err());

        // Reject half-specified --sender-bin without --onchain-wire.
        let mut half = base.clone();
        half.extend(["--sender-bin".into(), "/bin/true".into()]);
        assert!(run_poi_check_cli(&half).is_err());

        // Reject mutating/funding flags and duplicate flags.
        let mut bad_mut = base.clone();
        bad_mut.extend(["--policy-only".into(), "--broadcast".into()]);
        assert!(run_poi_check_cli(&bad_mut).is_err());
        let mut dup_flag = base.clone();
        dup_flag.extend(["--policy-only".into(), "--property".into(), "77".into()]);
        assert!(run_poi_check_cli(&dup_flag).is_err());
        let mut signed_int = base.clone();
        signed_int.extend(["--policy-only".into()]);
        if let Some(i) = signed_int.iter().position(|s| s == "--now") {
            signed_int[i + 1] = "+1767300100".into();
        }
        assert!(run_poi_check_cli(&signed_int).is_err());

        // Policy-only via parse_common_and_build returns Ok(None) and emits expected JSON.
        let mut policy_only_args = base.clone();
        policy_only_args.push("--policy-only".into());
        let out = run_poi_check_cli(&policy_only_args).unwrap();
        assert!(out.contains("\"ok\":true"));
        assert!(out.contains("\"stark_verified\":false"));
        assert!(out.contains("\"asp_id\":\"asp.cli.test\""));
        assert!(out.contains("\"epoch\":2"));
        assert!(out.contains("\"property\":77"));
        assert!(out.contains("\"delta_amount\":50000"));
        assert!(out.contains("\"spent_nullifiers_recorded\":false"));
        assert!(parse_common_and_build("poi-check", &policy_only_args)
            .unwrap()
            .is_none());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // Failed subprocess must NOT record nullifiers.
            let fail_stub = dir.join("fail.sh");
            fs::write(&fail_stub, "#!/bin/sh\necho 'stark fail' >&2\nexit 1\n").unwrap();
            fs::set_permissions(&fail_stub, fs::Permissions::from_mode(0o700)).unwrap();
            let mut fail_args = base.clone();
            fail_args.extend([
                "--sender-bin".into(),
                fail_stub.to_str().unwrap().to_string(),
                "--onchain-wire".into(),
                w_path.to_str().unwrap().to_string(),
                "--spent-nullifiers".into(),
                nf_path.to_str().unwrap().to_string(),
            ]);
            assert!(run_poi_check_cli(&fail_args).is_err());
            assert!(!nf_path.exists(), "failed STARK check must not record nullifiers");

            // Successful subprocess records both nullifiers and blocks immediate replay.
            let ok_stub = dir.join("ok.sh");
            fs::write(
                &ok_stub,
                "#!/bin/sh\nprintf 'valid mode=unshield asset=77 delta=50000 asp_id=asp.cli.test epoch=2\\n'\nexit 0\n",
            )
            .unwrap();
            fs::set_permissions(&ok_stub, fs::Permissions::from_mode(0o700)).unwrap();
            let mut ok_args = base;
            ok_args.extend([
                "--sender-bin".into(),
                ok_stub.to_str().unwrap().to_string(),
                "--onchain-wire".into(),
                w_path.to_str().unwrap().to_string(),
                "--spent-nullifiers".into(),
                nf_path.to_str().unwrap().to_string(),
            ]);
            let out_ok = run_poi_check_cli(&ok_args).unwrap();
            assert!(out_ok.contains("\"stark_verified\":true"));
            assert!(out_ok.contains("\"spent_nullifiers_recorded\":true"));
            assert_eq!(load_spent_nullifiers(&nf_path).unwrap().len(), 2);

            // Replaying the same redemption fails closed.
            let replay_err = run_poi_check_cli(&ok_args).unwrap_err();
            assert!(replay_err.contains("double-redemption"), "err={replay_err}");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
