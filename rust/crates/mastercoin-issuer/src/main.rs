//! CLI for `mastercoin-issuer` (Phase 5 #11 — Managed-Property / Private Stablecoin Issuer Tooling).

mod por_cli;

use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;

use mastercoin_issuer::evm_reserve::{
    canonical_evm_token, parse_evm_address, BackingModel, EvmReservePointer, EvmVaultKind,
    ReserveDisclosureReport, RESERVE_REPORT_SCHEMA,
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
    BuiltTransaction, QuantumHygienePolicy, SecretKey, SendToManyRecipient, SpendingKind, UtxoInput,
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
  mastercoin-issuer reserve-report --backing-model <bank_custody_usd|evm_usdc_backed|evm_usdt_backed|evm_eurc_backed|evm_paxg_backed|evm_xaut_backed|bankless_mbtc_bond> --network-tag <tag> --property <id> --token-label <label> [--l1-freeze-enabled <true|false>] [--evm-chain-id <id> --evm-vault <0x40hex> [--evm-vault-kind <multisig|immutable_contract|circle_xreserve|eoa_custodian>] [--evm-token-contract <0x40hex>] [--evm-decimals <u8>] [--allow-custom-erc20] [--evm-block-number <n>] [--evm-observed-balance <u128>]] [--out <path>]
  mastercoin-issuer por-sign --network-tag <tag> --property <id> --epoch <n> --l1-circulating <willets> --offchain-reserves <willets> [--l2-shielded <willets>] [--issuer-wif <wif>|--issuer-wif-file <path>] [--auditor-wif <wif>|--auditor-wif-file <path>] [--issuer-pubkey <64hex>] [--auditor-pubkey <64hex>] [--issuer-sig <128hex>] (--report-sha256 <64hex> | --report-file <path>) [--attestation-uri-sha256 <64hex>] --timestamp <unix> --expiry <unix> [--now <unix>]
  mastercoin-issuer por-decode --mcpr1-hex <144hex> [--now <unix>]
  mastercoin-issuer por-verify --issuer-pubkey <64hex> --auditor-pubkey <64hex> --network-tag <tag> [--mcpr1-hex <144hex>] [--attestation-file <path>] [--report-file <path>] [--issuer-sig <128hex> --auditor-sig <128hex> --property <id> --epoch <n> --l1-circulating <willets> --offchain-reserves <willets> --report-sha256 <64hex> --timestamp <unix> --expiry <unix>] [--now <unix>]
  mastercoin-issuer anchor-por --issuer-pubkey <64hex> --auditor-pubkey <64hex> --network-tag <tag> [--attestation-file <path>] [--report-file <path>] [--property <id> --epoch <n> --l1-circulating <willets> --offchain-reserves <willets> [--issuer-wif <wif>|--issuer-wif-file <path>] [--auditor-wif <wif>|--auditor-wif-file <path>] (--report-sha256 <64hex> | --report-file <path>) --timestamp <unix> --expiry <unix>] [--now <unix>] <funding-flags> [<broadcast-flags>]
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
  --utxo <txid:vout:sats:kind[:wif|@wif_file]>     Issuer UTXO (repeatable; kind: p2tr|p2wpkh|p2sh-p2wpkh|p2pkh)
  --fee-utxo <txid:vout:sats:kind[:wif|@wif_file]> Optional fee-sponsor UTXO (repeatable)
  --change <address>                               Change address
  --rate <sat/vB>                                  Target fee rate (default: 10)
  --quantum-safe-hygiene                           Enforce StrictAtRest hygiene (reject P2TR & key reuse)

Optional broadcast flags (omit for air-gapped dry-run):
  --proxy <host:port> (--api-key <key> | --api-key-file <path>) --broadcast
"
    );
}

const MAX_CLI_SECRET_FILE_BYTES: usize = 512;

fn read_cli_secret_file(path: &str, label: &str) -> Result<String, String> {
    use std::io::Read;
    if path.is_empty() {
        return Err(format!("{label} file path must not be empty"));
    }
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot open {label} file: {e}"))?;
    let mut buf = Vec::new();
    file.take((MAX_CLI_SECRET_FILE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {label} file: {e}"))?;
    if buf.len() > MAX_CLI_SECRET_FILE_BYTES {
        for b in &mut buf {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        return Err(format!(
            "{label} file exceeds {MAX_CLI_SECRET_FILE_BYTES}-byte limit"
        ));
    }
    let mut raw = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => {
            let mut bad = e.into_bytes();
            for b in &mut bad {
                unsafe { std::ptr::write_volatile(b, 0) };
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            return Err(format!("{label} file is not valid UTF-8"));
        }
    };
    let trimmed = raw.trim().to_string();
    por_cli::scrub_string(&mut raw);
    if trimmed.is_empty() {
        return Err(format!("{label} file is empty"));
    }
    Ok(trimmed)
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

fn parse_utxo(spec: &str) -> Result<UtxoInput, String> {
    let parts: Vec<&str> = spec.splitn(5, ':').collect();
    if parts.len() != 4 && parts.len() != 5 {
        return Err("invalid --utxo (expected txid:vout:sats:kind[:wif|@wif_file])".to_string());
    }
    if parts.len() == 5 && !parts[4].starts_with('@') && parts[4].contains(':') {
        return Err("invalid --utxo (expected txid:vout:sats:kind[:wif|@wif_file])".to_string());
    }
    let outpoint = OutPoint::from_display_hex(
        parts[0],
        parts[1].parse::<u32>().map_err(|_| "invalid vout")?,
    )
    .map_err(|e| e.to_string())?;
    let value_sats = parts[2].parse::<u64>().map_err(|_| "invalid sats")?;
    let kind = SpendingKind::from_str_name(parts[3])?;
    let secret_key = if parts.len() == 5 && !parts[4].is_empty() {
        if let Some(path) = parts[4].strip_prefix('@') {
            let mut wif = read_cli_secret_file(path, "WIF")?;
            let res = SecretKey::from_wif(&wif);
            por_cli::scrub_string(&mut wif);
            Some(res?)
        } else {
            Some(SecretKey::from_wif(parts[4])?)
        }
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

fn parse_common_and_build(
    cmd: &str,
    args: &[String],
) -> Result<Option<(BuiltTransaction, CommonFlags)>, String> {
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
    let mut backing_model: Option<BackingModel> = None;
    let mut token_label: Option<String> = None;
    let mut l1_freeze_enabled = false;
    let mut evm_chain_id: Option<u64> = None;
    let mut evm_vault: Option<[u8; 20]> = None;
    let mut evm_vault_kind: Option<EvmVaultKind> = None;
    let mut evm_token_contract: Option<[u8; 20]> = None;
    let mut evm_decimals: Option<u8> = None;
    let mut allow_custom_erc20 = false;
    let mut evm_block_number: Option<u64> = None;
    let mut evm_observed_balance: Option<u128> = None;
    let mut out_path: Option<String> = None;

    let mut issuer_inputs = Vec::new();
    let mut fee_inputs = Vec::new();
    let mut change_address: Option<Address> = None;
    let mut rate: u64 = 10;
    let mut proxy: Option<SocketAddr> = None;
    let mut api_key: Option<String> = None;
    let mut api_key_file: Option<String> = None;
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
            "--report-file" => {
                i += 1;
                por.report_file = Some(args.get(i).ok_or("missing --report-file")?.clone());
            }
            "--backing-model" => {
                i += 1;
                backing_model = Some(BackingModel::parse(
                    args.get(i).ok_or("missing --backing-model")?,
                )?);
            }
            "--token-label" => {
                i += 1;
                token_label = Some(args.get(i).ok_or("missing --token-label")?.clone());
            }
            "--l1-freeze-enabled" => {
                i += 1;
                l1_freeze_enabled = match args
                    .get(i)
                    .ok_or("missing --l1-freeze-enabled")?
                    .trim()
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "true" | "1" | "yes" => true,
                    "false" | "0" | "no" => false,
                    _ => return Err("--l1-freeze-enabled must be true or false".to_string()),
                };
            }
            "--evm-chain-id" => {
                i += 1;
                evm_chain_id = Some(
                    args.get(i)
                        .ok_or("missing --evm-chain-id")?
                        .parse()
                        .map_err(|_| "invalid --evm-chain-id")?,
                );
            }
            "--evm-vault" => {
                i += 1;
                evm_vault = Some(parse_evm_address(
                    "--evm-vault",
                    args.get(i).ok_or("missing --evm-vault")?,
                )?);
            }
            "--evm-vault-kind" => {
                i += 1;
                evm_vault_kind = Some(EvmVaultKind::parse(
                    args.get(i).ok_or("missing --evm-vault-kind")?,
                )?);
            }
            "--evm-token-contract" => {
                i += 1;
                evm_token_contract = Some(parse_evm_address(
                    "--evm-token-contract",
                    args.get(i).ok_or("missing --evm-token-contract")?,
                )?);
            }
            "--evm-decimals" => {
                i += 1;
                evm_decimals = Some(
                    args.get(i)
                        .ok_or("missing --evm-decimals")?
                        .parse()
                        .map_err(|_| "invalid --evm-decimals")?,
                );
            }
            "--allow-custom-erc20" => allow_custom_erc20 = true,
            "--evm-block-number" => {
                i += 1;
                evm_block_number = Some(
                    args.get(i)
                        .ok_or("missing --evm-block-number")?
                        .parse()
                        .map_err(|_| "invalid --evm-block-number")?,
                );
            }
            "--evm-observed-balance" => {
                i += 1;
                evm_observed_balance = Some(
                    args.get(i)
                        .ok_or("missing --evm-observed-balance")?
                        .parse()
                        .map_err(|_| "invalid --evm-observed-balance")?,
                );
            }
            "--out" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("missing --out")?.clone());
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
            "--api-key-file" => {
                i += 1;
                api_key_file = Some(args.get(i).ok_or("missing --api-key-file")?.clone());
            }
            "--broadcast" => broadcast = true,
            other => return Err(format_unknown_flag(other)),
        }
        i += 1;
    }

    if api_key.is_some() && api_key_file.is_some() {
        if let Some(mut k) = api_key {
            por_cli::scrub_string(&mut k);
        }
        return Err("specify only one of --api-key or --api-key-file".to_string());
    }
    if let Some(path) = api_key_file {
        api_key = Some(read_cli_secret_file(&path, "API key")?);
    }

    if matches!(cmd, "report" | "reserve-report" | "por-sign" | "por-decode" | "por-verify")
        && (broadcast
            || !issuer_inputs.is_empty()
            || !fee_inputs.is_empty()
            || change_address.is_some())
    {
        if let Some(mut k) = api_key {
            por_cli::scrub_string(&mut k);
        }
        return Err(format!(
            "{cmd} is read-only and rejects --broadcast/--utxo/--fee-utxo/--change"
        ));
    }

    let reserve_report_flags_set = backing_model.is_some()
        || token_label.is_some()
        || l1_freeze_enabled
        || evm_chain_id.is_some()
        || evm_vault.is_some()
        || evm_vault_kind.is_some()
        || evm_token_contract.is_some()
        || evm_decimals.is_some()
        || allow_custom_erc20
        || evm_block_number.is_some()
        || evm_observed_balance.is_some()
        || out_path.is_some();
    if cmd != "reserve-report" && reserve_report_flags_set {
        return Err(format!("{cmd} refuses reserve-report flags"));
    }

    if cmd == "reserve-report" {
        if por.epoch.is_some()
            || por.l1_circulating_atomic.is_some()
            || por.l2_shielded_locked_atomic.is_some()
            || por.offchain_reserves_atomic.is_some()
            || por.issuer_wif.is_some()
            || por.auditor_wif.is_some()
            || por.issuer_wif_file.is_some()
            || por.auditor_wif_file.is_some()
            || por.issuer_pubkey.is_some()
            || por.auditor_pubkey.is_some()
            || por.issuer_sig.is_some()
            || por.auditor_sig.is_some()
            || por.attestation_file.is_some()
            || por.report_file.is_some()
            || por.report_sha256.is_some()
            || por.attestation_uri_sha256.is_some()
            || por.timestamp_unix.is_some()
            || por.expiry_unix.is_some()
            || por.now_unix.is_some()
            || por.mcpr1_hex.is_some()
        {
            return Err("reserve-report only accepts --backing-model, --network-tag, --property, --token-label, --l1-freeze-enabled, --evm-*, --allow-custom-erc20, and --out".to_string());
        }
        let model = backing_model.ok_or("--backing-model is required")?;
        let network_tag = por
            .network_tag
            .clone()
            .ok_or("--network-tag is required")?;
        let pid = property_id.ok_or("--property is required")?;
        let label = token_label.ok_or("--token-label is required")?;

        let evm_reserve = if let Some(asset) = model.expected_evm_asset() {
            let chain_id = evm_chain_id.ok_or("--evm-chain-id is required for EVM-backed models")?;
            let vault_address = evm_vault.ok_or("--evm-vault is required for EVM-backed models")?;
            let vault_kind = evm_vault_kind.unwrap_or(EvmVaultKind::Multisig);
            let (token_contract, token_decimals, canonical_token_pinned) =
                if let Some((canon_addr, canon_dec)) = canonical_evm_token(chain_id, asset) {
                    if allow_custom_erc20 {
                        let tok = evm_token_contract.unwrap_or(canon_addr);
                        let dec = evm_decimals.unwrap_or(canon_dec);
                        (tok, dec, false)
                    } else {
                        let tok = evm_token_contract.unwrap_or(canon_addr);
                        let dec = evm_decimals.unwrap_or(canon_dec);
                        (tok, dec, true)
                    }
                } else {
                    let tok = evm_token_contract.ok_or(
                        "--evm-token-contract is required for testnet/non-canonical EVM chain/asset pairs",
                    )?;
                    let default_dec = if asset == "paxg" { 18 } else { 6 };
                    let dec = evm_decimals.unwrap_or(default_dec);
                    (tok, dec, false)
                };
            Some(EvmReservePointer {
                chain_id,
                asset: asset.to_string(),
                token_contract,
                canonical_token_pinned,
                token_decimals,
                vault_address,
                vault_kind,
                snapshot_block: evm_block_number,
                snapshot_balance_raw: evm_observed_balance,
            })
        } else {
            if evm_chain_id.is_some()
                || evm_vault.is_some()
                || evm_vault_kind.is_some()
                || evm_token_contract.is_some()
                || evm_decimals.is_some()
                || allow_custom_erc20
                || evm_block_number.is_some()
                || evm_observed_balance.is_some()
            {
                return Err(format!(
                    "--evm-* flags are not allowed for backing_model '{}'",
                    model.as_str()
                ));
            }
            None
        };

        let report = ReserveDisclosureReport {
            schema: RESERVE_REPORT_SCHEMA.to_string(),
            network_tag,
            property_id: pid,
            token_label: label,
            backing_model: model,
            l1_freeze_enabled,
            evm_reserve,
        };
        let canonical = report.to_canonical_json()?;
        let digest_hex = hex::encode(&report.report_sha256()?);
        let risk = report.risk_disclosure();
        if let Some(ref p) = out_path {
            std::fs::write(p, canonical.as_bytes())
                .map_err(|e| format!("cannot write --out file: {e}"))?;
            println!(
                "{{\"ok\":true,\"report_sha256\":\"{}\",\"out_path\":\"{}\",\"backing_model\":\"{}\",\"risk_disclosure\":{},\"report\":{}}}",
                digest_hex,
                mastercoin_issuer::rpc_client::escape_json_str(p),
                report.backing_model.as_str(),
                risk.to_json(),
                canonical,
            );
        } else {
            println!(
                "{{\"ok\":true,\"report_sha256\":\"{}\",\"backing_model\":\"{}\",\"risk_disclosure\":{},\"canonical_json\":\"{}\",\"report\":{}}}",
                digest_hex,
                report.backing_model.as_str(),
                risk.to_json(),
                mastercoin_issuer::rpc_client::escape_json_str(&canonical),
                canonical,
            );
        }
        return Ok(None);
    }

    if matches!(cmd, "por-sign" | "por-decode" | "por-verify" | "anchor-por") {
        por.property_id = property_id;
        reject_inapplicable_por_flags(cmd, &por)?;
    } else {
        reject_inapplicable_por_flags(cmd, &por)?;
    }

    if cmd == "report" {
        let addr = proxy.ok_or("--proxy is required")?;
        let mut key = api_key.ok_or("--api-key or --api-key-file is required")?;
        let pid = property_id.ok_or("--property is required")?;
        let client = ProxyRpcClient::new(addr, &key);
        por_cli::scrub_string(&mut key);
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

        // [H-3] @wif_file in --utxo, --api-key-file, and --flag=SECRET redaction
        let tmp = std::env::temp_dir().join(format!("mc_issuer_cli_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let wif_file = tmp.join("issuer.wif");
        let key_file = tmp.join("proxy.key");
        std::fs::write(&wif_file, format!("  {}\n", issuer_sk.to_wif())).unwrap();
        std::fs::write(&key_file, "  bearer-secret-token-123  \n").unwrap();

        let change_s =
            Address::p2wpkh_from_pubkey(&change_sk.compressed_pubkey(), Network::Regtest).encode();
        let (built_at, common_at) = parse_common_and_build(
            "enable-freezing",
            &[
                "--property".into(),
                "42".into(),
                "--utxo".into(),
                format!("{}:0:100000:p2wpkh:@{}", "aa".repeat(32), wif_file.to_string_lossy()),
                "--change".into(),
                change_s.clone(),
                "--api-key-file".into(),
                key_file.to_string_lossy().into_owned(),
            ],
        )
        .unwrap()
        .unwrap();
        assert!(built_at.signed);
        assert_eq!(common_at.api_key.as_deref(), Some("bearer-secret-token-123"));

        // Passing both --api-key and --api-key-file must fail closed
        assert!(parse_common_and_build(
            "enable-freezing",
            &[
                "--property".into(),
                "42".into(),
                "--utxo".into(),
                format!("{}:0:100000:p2wpkh:@{}", "aa".repeat(32), wif_file.to_string_lossy()),
                "--change".into(),
                change_s,
                "--api-key".into(),
                "inline".into(),
                "--api-key-file".into(),
                key_file.to_string_lossy().into_owned(),
            ]
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&tmp);

        let secret = "cSuperSecretIssuerWifOrApiKey999";
        for err in [
            parse_common_and_build("enable-freezing", &[format!("--issuer-wif={secret}")]).unwrap_err(),
            parse_common_and_build("enable-freezing", &[format!("--api-key={secret}")]).unwrap_err(),
            parse_common_and_build("enable-freezing", &[secret.to_string()]).unwrap_err(),
        ] {
            assert!(!err.contains(secret), "leaked secret: {err}");
            assert!(err.contains("<redacted>"), "missing redaction marker: {err}");
        }
    }
}
