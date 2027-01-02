//! Zero-dependency CLI for Mastercoin's BitVM2 Watcher/Challenger & `mBTC` Bridge Verifier.
//!
//! Exit codes:
//! - `0`: Healthy / verified (`SAFE_FOR_MSCP1` or drill passed)
//! - `2`: Fail-closed refusal (undercollateralized, freezing enabled, stale attestation, invalid args)

#![forbid(unsafe_code)]

use mastercoin_bitvm_watcher::{
    destination_script, escape_json, honest_assert_bundle, BridgeInstanceId, BundleProvenance,
    CapitalLedger, ClaimId, ClaimPublicInputs, ClementineBitVm2Adapter, ClementineClaimPayload,
    DataEscalationStage, FederationMbtcController, FeeRelayPolicy, KeyDomainConfig,
    MbtcBackingMode, MbtcPropertyProfile, MinerRelayPath, NonStandardRelay, OperatorId,
    PegOutRecord, WatcherEngine, BUMP_INTERVAL_BLOCKS, CLEMENTINE_CHALLENGE_WINDOW_SECS,
    CLEMENTINE_DEFAULT_TRANCHE_SATS, CLEMENTINE_FIXED_CHUNK_COUNT, DEFAULT_DISPUTE_BUDGET_SATS,
};
use mastercoin_tx::crypto::{verify_bip340_schnorr, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex::{decode as hex_decode, encode as hex_encode};
use mastercoin_wire::Network;
use std::collections::BTreeMap;
use std::env;
use std::process::ExitCode;

struct SimRelay;
impl NonStandardRelay for SimRelay {
    fn submit(&mut self, _path: &MinerRelayPath, raw_tx: &[u8]) -> Result<[u8; 32], String> {
        Ok(sha256(raw_tx))
    }
}

fn usage() {
    eprintln!(
        "mastercoin-bitvm-watcher — BitVM2 Watcher/Challenger & mBTC Bridge Verifier\n\n\
         Subcommands:\n\
           drill          Run self-contained BitVM2 fraud-challenge, withheld-data escalation,\n\
                          and Federation mBTC solvency/exit drill (outputs signed status JSON)\n\
           verify-mbtc    Verify an mBTC L1 property's eligibility & backing before shielding\n\
                          into mscp1... (exit 0 = SAFE_FOR_MSCP1, exit 2 = REFUSE)\n\n\
         verify-mbtc flags (strict; unknown flags and --flag=value are refused):\n\
           --mode <bitvm2|federation>\n\
           --network <mainnet|testnet|regtest>\n\
           --property-id <u32>\n\
           --vault-sats <u64>\n\
           --supply-sats <u64>\n\
           --pending-pegouts-sats <u64>\n\
           --divisible <true|false>\n\
           --issuer-pubkey <64-hex>\n\
           --watcher-pubkey <64-hex>\n\
           --attestation-sig <128-hex>   BIP-340 signature over the canonical profile digest\n\
           --stale-blocks <u64>\n\
           --max-stale-blocks <u64>\n\
           [--freezing-enabled <true|false>]\n\
           [--peg-issuer-pubkey <64-hex>]\n\
           [--m <u16> --n <u16> --vault-addr <addr> --script-hash <64-hex>]  (federation)\n\
           [--instance-id <64-hex> --signers <u16> --watchers <u16> --tranche-sats <u64>] (bitvm2)\n\
           [--council-note <text>]\n"
    );
}

fn parse_hex32(s: &str, field: &str) -> Result<[u8; 32], String> {
    let raw = hex_decode(s).map_err(|e| format!("invalid hex for {field}: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("{field} must be 32 bytes (64 hex chars)"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_hex64(s: &str, field: &str) -> Result<[u8; 64], String> {
    let raw = hex_decode(s).map_err(|e| format!("invalid hex for {field}: {e}"))?;
    if raw.len() != 64 {
        return Err(format!("{field} must be 64 bytes (128 hex chars)"));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_network(s: &str) -> Result<Network, String> {
    match s.to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(Network::Mainnet),
        "testnet" | "signet" => Ok(Network::Testnet),
        "regtest" => Ok(Network::Regtest),
        other => Err(format!("unknown network {other:?}")),
    }
}

fn parse_bool(s: &str, field: &str) -> Result<bool, String> {
    match s {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!("{field} must be true or false, got {other:?}")),
    }
}

const VERIFY_FLAGS: &[&str] = &[
    "--mode",
    "--network",
    "--property-id",
    "--vault-sats",
    "--supply-sats",
    "--pending-pegouts-sats",
    "--divisible",
    "--issuer-pubkey",
    "--watcher-pubkey",
    "--attestation-sig",
    "--stale-blocks",
    "--max-stale-blocks",
    "--freezing-enabled",
    "--peg-issuer-pubkey",
    "--m",
    "--n",
    "--vault-addr",
    "--script-hash",
    "--instance-id",
    "--signers",
    "--watchers",
    "--tranche-sats",
    "--council-note",
];

fn parse_verify_flags(args: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let flag = &args[i];
        if flag.contains('=') {
            return Err(format!(
                "refusing --flag=value syntax ({flag}); use --flag value"
            ));
        }
        if !flag.starts_with("--") {
            return Err(format!("unexpected positional argument {flag:?}"));
        }
        if !VERIFY_FLAGS.contains(&flag.as_str()) {
            return Err(format!("unknown flag {flag}"));
        }
        if map.contains_key(flag) {
            return Err(format!("duplicate flag {flag}"));
        }
        let value = args
            .get(i + 1)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if value.starts_with("--") {
            return Err(format!("missing value for {flag}"));
        }
        map.insert(flag.clone(), value.clone());
        i += 2;
    }
    Ok(map)
}

fn req<'a>(flags: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, String> {
    flags
        .get(name)
        .map(|s| s.as_str())
        .ok_or_else(|| format!("missing {name}"))
}

fn opt<'a>(flags: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    flags.get(name).map(|s| s.as_str())
}

fn run_drill() -> Result<(), String> {
    let dispute_sk = SecretKey::from_bytes([0x11; 32], Network::Regtest)?;
    let attest_sk = SecretKey::from_bytes([0x22; 32], Network::Regtest)?;
    let issuer_sk = SecretKey::from_bytes([0x33; 32], Network::Regtest)?;

    let keys = KeyDomainConfig {
        network: Network::Regtest,
        dispute_pubkey: dispute_sk.xonly_pubkey(),
        attestation_pubkey: attest_sk.xonly_pubkey(),
        issuer_of_record_pubkey: issuer_sk.xonly_pubkey(),
    };
    let policy = FeeRelayPolicy {
        initial_fee_sats: 5_000_000,
        bump_step_sats: 3_000_000,
        per_dispute_fee_ceiling_sats: DEFAULT_DISPUTE_BUDGET_SATS,
        bump_interval_blocks: BUMP_INTERVAL_BLOCKS,
        relay_paths: vec![
            MinerRelayPath {
                name: "pool-alpha".into(),
                endpoint: "https://relay-a.example".into(),
            },
            MinerRelayPath {
                name: "pool-beta".into(),
                endpoint: "https://relay-b.example".into(),
            },
            MinerRelayPath {
                name: "pool-gamma".into(),
                endpoint: "https://relay-c.example".into(),
            },
        ],
    };
    let adapter = ClementineBitVm2Adapter::clementine_reference(Network::Regtest, 100);
    let mut engine = WatcherEngine::new(
        adapter,
        keys,
        policy,
        CapitalLedger::bitvm2_default(50_000_000),
        true,
        25_000,
    )
    .map_err(|e| e.to_string())?;

    let instance_id = BridgeInstanceId([0xAB; 32]);
    let operator = OperatorId([0xCD; 32]);
    let burn_txid = [0x44; 32];
    let dest = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    engine
        .record_l1_peg_out(PegOutRecord {
            burn_txid,
            property_id: 100,
            amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            btc_destination: dest.into(),
            l1_height: 500,
            confirmations: 12,
        })
        .map_err(|e| e.to_string())?;

    let public = ClaimPublicInputs {
        network: Network::Regtest,
        property_id: 100,
        instance_id,
        burn_txid,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        dest_script: destination_script(dest, Network::Regtest).map_err(|e| e.to_string())?,
    };
    let mut bad_bundle =
        honest_assert_bundle(&public, CLEMENTINE_FIXED_CHUNK_COUNT).map_err(|e| e.to_string())?;
    bad_bundle.chunks[1].output_state = [0xEE; 32];
    let bad_claim = ClementineClaimPayload {
        network: Network::Regtest,
        instance_id,
        operator,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        asserted_burn_txid: burn_txid,
        asserted_btc_destination: dest.into(),
        assert_root: bad_bundle.compute_assert_root(),
    };
    let claim_id = ClaimId([0x99; 32]);
    engine
        .observe_claim(
            claim_id,
            &bad_claim.encode().map_err(|e| e.to_string())?,
            520,
            1_700_000_000,
        )
        .map_err(|e| e.to_string())?;
    engine
        .pin_claim_bundle(
            claim_id,
            bad_bundle.encode().map_err(|e| e.to_string())?,
            None,
            BundleProvenance::IndependentSource,
            1_700_000_600,
            true,
        )
        .map_err(|e| e.to_string())?;
    let (verdict, _) = engine
        .verify_and_prepare_disproof(claim_id, 1_700_001_200)
        .map_err(|e| e.to_string())?;
    let mut relay = SimRelay;
    let relay_rep = engine
        .broadcast_disproof(claim_id, true, 0, &mut relay, 1_700_001_800)
        .map_err(|e| e.to_string())?;
    engine
        .resolve_dispute(claim_id, true, 14_900_000, 100_000_000, 1_700_020_000)
        .map_err(|e| e.to_string())?;

    let withheld_id = ClaimId([0xAA; 32]);
    engine
        .observe_claim(
            withheld_id,
            &bad_claim.encode().map_err(|e| e.to_string())?,
            525,
            1_700_025_000,
        )
        .map_err(|e| e.to_string())?;
    engine
        .escalate_missing_data(
            withheld_id,
            DataEscalationStage::PublicDataUnavailable,
            "assert bundle unavailable from primary & independent mirrors",
            1_700_039_400,
        )
        .map_err(|e| e.to_string())?;

    let vault_hash = sha256(b"drill-federation-vault-script");
    let vault_addr = p2wsh_address(Network::Mainnet, &vault_hash)?;
    let mut fed = FederationMbtcController::new(
        Network::Mainnet,
        100,
        "Mastercoin-Fed-mBTC",
        2,
        3,
        vault_hash,
        vault_addr,
        6,
    )
    .map_err(|e| e.to_string())?;
    fed.register_pegin_deposit(
        [0x12; 32],
        0,
        50_000_000,
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        6,
    )
    .map_err(|e| e.to_string())?;
    fed.register_pegout_burn(
        [0x34; 32],
        20_000_000,
        "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297",
        6,
    )
    .map_err(|e| e.to_string())?;
    fed.mark_pegout_broadcast([0x34; 32], [0x56; 32], 20_000_000)
        .map_err(|e| e.to_string())?;
    let por = fed.export_por_snapshot(900_000);

    let report = engine
        .sign_epoch_status(&attest_sk, 1_700_040_000)
        .map_err(|e| e.to_string())?;
    report.verify().map_err(|e| e.to_string())?;

    println!(
        "{{\"drill\":\"PASS\",\"bitvm2_verdict\":\"{}\",\"accepted_relay_paths\":{},\"federation_por_ratio_bps\":{},\"federation_por_hash\":\"{}\",\"signed_status\":{}}}",
        escape_json(&format!("{verdict:?}")),
        relay_rep.accepted_paths.len(),
        por.reserve_ratio_bps,
        hex_encode(&por.snapshot_hash),
        report
            .payload
            .to_json(&report.attestation_pubkey, &report.signature)
    );
    Ok(())
}

fn p2wsh_address(network: Network, script_hash: &[u8; 32]) -> Result<String, String> {
    use mastercoin_wire::address::{Address, AddressKind};
    Ok(Address {
        network,
        kind: AddressKind::P2wsh(*script_hash),
    }
    .encode())
}

fn run_verify_mbtc(args: &[String]) -> Result<bool, String> {
    let flags = parse_verify_flags(args)?;
    let mode = req(&flags, "--mode")?.to_string();
    let network = parse_network(opt(&flags, "--network").unwrap_or("mainnet"))?;
    let property_id: u32 = req(&flags, "--property-id")?
        .parse()
        .map_err(|_| "invalid --property-id")?;
    let vault_sats: u64 = req(&flags, "--vault-sats")?
        .parse()
        .map_err(|_| "invalid --vault-sats")?;
    let supply_sats: u64 = req(&flags, "--supply-sats")?
        .parse()
        .map_err(|_| "invalid --supply-sats")?;
    let pending_pegouts_sats: u64 = req(&flags, "--pending-pegouts-sats")?
        .parse()
        .map_err(|_| "invalid --pending-pegouts-sats")?;
    let divisible = parse_bool(req(&flags, "--divisible")?, "--divisible")?;
    let issuer_pk = parse_hex32(req(&flags, "--issuer-pubkey")?, "issuer-pubkey")?;
    let watcher_pk = parse_hex32(req(&flags, "--watcher-pubkey")?, "watcher-pubkey")?;
    let attestation_sig = parse_hex64(req(&flags, "--attestation-sig")?, "attestation-sig")?;
    let stale_blocks: u64 = opt(&flags, "--stale-blocks")
        .unwrap_or("0")
        .parse()
        .map_err(|_| "invalid --stale-blocks")?;
    let max_stale_blocks: u64 = opt(&flags, "--max-stale-blocks")
        .unwrap_or("12")
        .parse()
        .map_err(|_| "invalid --max-stale-blocks")?;
    let freezing_enabled = match opt(&flags, "--freezing-enabled") {
        None => false,
        Some(v) => parse_bool(v, "--freezing-enabled")?,
    };
    let peg_issuer_pubkey = match opt(&flags, "--peg-issuer-pubkey") {
        None => None,
        Some(v) => Some(parse_hex32(v, "peg-issuer-pubkey")?),
    };

    let backing = match mode.as_str() {
        "federation" => {
            let m: u16 = opt(&flags, "--m")
                .unwrap_or("2")
                .parse()
                .map_err(|_| "invalid --m")?;
            let n: u16 = opt(&flags, "--n")
                .unwrap_or("3")
                .parse()
                .map_err(|_| "invalid --n")?;
            let vault_addr = req(&flags, "--vault-addr")?.to_string();
            let script_hash = parse_hex32(req(&flags, "--script-hash")?, "script-hash")?;
            MbtcBackingMode::FederationMultisig {
                bridge_name: "Mastercoin-Federation-mBTC".into(),
                threshold_m: m,
                total_n: n,
                bip67_vault_script_hash: script_hash,
                vault_address: vault_addr,
                por_max_stale_blocks: max_stale_blocks,
            }
        }
        "bitvm2" => {
            let inst = parse_hex32(req(&flags, "--instance-id")?, "instance-id")?;
            let signers: u16 = opt(&flags, "--signers")
                .unwrap_or("10")
                .parse()
                .map_err(|_| "invalid --signers")?;
            let watchers: u16 = opt(&flags, "--watchers")
                .unwrap_or("1")
                .parse()
                .map_err(|_| "invalid --watchers")?;
            let tranche: u64 = opt(&flags, "--tranche-sats")
                .unwrap_or(&CLEMENTINE_DEFAULT_TRANCHE_SATS.to_string())
                .parse()
                .map_err(|_| "invalid --tranche-sats")?;
            MbtcBackingMode::BitVm2 {
                bridge_name: "Clementine-BitVM2".into(),
                instance_id: BridgeInstanceId(inst),
                setup_signer_count: signers,
                tranche_sats: tranche,
                challenge_window_secs: CLEMENTINE_CHALLENGE_WINDOW_SECS,
                active_watcher_count: watchers,
                security_council_note: opt(&flags, "--council-note").map(|s| s.to_string()),
                watcher_max_stale_blocks: max_stale_blocks,
            }
        }
        other => {
            return Err(format!(
                "unknown --mode {other:?} (expected bitvm2 or federation)"
            ))
        }
    };

    let profile = MbtcPropertyProfile {
        network,
        property_id,
        divisible,
        freezing_enabled,
        issuer_of_record_pubkey: issuer_pk,
        peg_issuer_pubkey,
        watcher_attestation_pubkey: watcher_pk,
        verified_vault_btc_sats: vault_sats,
        total_mbtc_supply_sats: supply_sats,
        pending_pegouts_sats,
        blocks_since_last_attestation: stale_blocks,
        backing,
    };
    let digest = profile.canonical_digest();
    let sig_ok = verify_bip340_schnorr(&watcher_pk, &digest, &attestation_sig)
        .map_err(|e| format!("attestation verify error: {e}"))?;
    if !sig_ok {
        return Err("watcher attestation signature rejected".into());
    }
    let receipt = profile.verify();
    let verdict = if receipt.safe_for_mscp1 {
        "SAFE_FOR_MSCP1"
    } else {
        "REFUSE"
    };
    let failures: Vec<String> = receipt
        .failure_reasons
        .iter()
        .map(|r| format!("\"{}\"", escape_json(r)))
        .collect();
    println!(
        "{{\"verdict\":\"{verdict}\",\"property_id\":{},\"reserve_ratio_bps\":{},\"trust_disclosure\":\"{}\",\"failures\":[{}]}}",
        receipt.property_id,
        receipt.reserve_ratio_bps,
        escape_json(&receipt.trust_disclosure.summary_line()),
        failures.join(",")
    );
    Ok(receipt.safe_for_mscp1)
}

fn run_cli(args: &[String]) -> ExitCode {
    if args.is_empty() {
        usage();
        return ExitCode::from(2);
    }
    if args[0] == "-h" || args[0] == "--help" {
        usage();
        return ExitCode::SUCCESS;
    }
    match args[0].as_str() {
        "drill" => match run_drill() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("drill error: {e}");
                ExitCode::from(2)
            }
        },
        "verify-mbtc" => match run_verify_mbtc(&args[1..]) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::from(2),
            Err(e) => {
                eprintln!("verify-mbtc error: {e}");
                ExitCode::from(2)
            }
        },
        other => {
            eprintln!("unknown subcommand: {other}");
            usage();
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    run_cli(&args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_args_fails_closed_while_help_succeeds() {
        assert_eq!(run_cli(&[]), ExitCode::from(2));
        assert_eq!(run_cli(&["-h".into()]), ExitCode::SUCCESS);
        assert_eq!(run_cli(&["--help".into()]), ExitCode::SUCCESS);
        assert_eq!(run_cli(&["nonexistent".into()]), ExitCode::from(2));
    }
}
