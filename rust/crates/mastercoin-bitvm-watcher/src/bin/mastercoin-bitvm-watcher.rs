//! Zero-dependency CLI for Mastercoin's BitVM2 Watcher/Challenger & `mBTC` Bridge Verifier.
//!
//! Exit codes:
//! - `0`: Healthy / verified (`SAFE_FOR_MSCP1` or drill passed)
//! - `2`: Fail-closed refusal (undercollateralized, freezing enabled, stale attestation, invalid args)

#![forbid(unsafe_code)]

use mastercoin_bitvm_watcher::{
    BitVm2AssertChunk, BridgeInstanceId, BundleProvenance, CapitalLedger, ClaimId,
    ClementineAssertBundle, ClementineBitVm2Adapter, ClementineClaimPayload,
    DataEscalationStage, FeeRelayPolicy, FederationMbtcController, KeyDomainConfig,
    MbtcBackingMode, MbtcPropertyProfile, MinerRelayPath, NonStandardRelay, OperatorId,
    PegOutRecord, WatcherEngine, BUMP_INTERVAL_BLOCKS, CLEMENTINE_CHALLENGE_WINDOW_SECS,
    CLEMENTINE_DEFAULT_TRANCHE_SATS, DEFAULT_DISPUTE_BUDGET_SATS,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex::{decode as hex_decode, encode as hex_encode};
use mastercoin_wire::Network;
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
         verify-mbtc flags:\n\
           --mode <bitvm2|federation>\n\
           --network <mainnet|testnet|regtest>\n\
           --property-id <u32>\n\
           --vault-sats <u64>\n\
           --supply-sats <u64>\n\
           --issuer-pubkey <64-hex>\n\
           --watcher-pubkey <64-hex>\n\
           --stale-blocks <u64>\n\
           --max-stale-blocks <u64>\n\
           [--freezing-enabled]                 (fail-closed test flag)\n\
           [--m <u16> --n <u16> --vault-addr <addr> --script-hash <64-hex>]  (federation)\n\
           [--instance-id <64-hex> --signers <u16> --watchers <u16> --tranche-sats <u64>] (bitvm2)\n"
    );
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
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

fn parse_network(s: &str) -> Result<Network, String> {
    match s.to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(Network::Mainnet),
        "testnet" | "signet" => Ok(Network::Testnet),
        "regtest" => Ok(Network::Regtest),
        other => Err(format!("unknown network {other:?}")),
    }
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
    let adapter = ClementineBitVm2Adapter::clementine_reference(100);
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
    engine.record_l1_peg_out(PegOutRecord {
        burn_txid,
        property_id: 100,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        btc_destination: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".into(),
        l1_height: 500,
        confirmations: 12,
    });

    // 1. Fraudulent operator claim with invalid Groth16 chunk #1 -> caught, re-checked, disputed.
    let bad_bundle = ClementineAssertBundle {
        instance_id,
        chunks: vec![
            BitVm2AssertChunk {
                chunk_index: 0,
                input_state: [0x01; 32],
                output_state: [0x02; 32],
                expected_output_state: [0x02; 32],
            },
            BitVm2AssertChunk {
                chunk_index: 1,
                input_state: [0x02; 32],
                output_state: [0xEE; 32], // forged intermediate state
                expected_output_state: [0x03; 32],
            },
        ],
    };
    let bad_claim = ClementineClaimPayload {
        instance_id,
        operator,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        asserted_burn_txid: burn_txid,
        asserted_btc_destination: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".into(),
        assert_root: bad_bundle.compute_assert_root(),
    };
    let claim_id = ClaimId([0x99; 32]);
    engine
        .observe_claim(claim_id, &bad_claim.encode(), 520, 1_700_000_000)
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

    // 2. Withheld-data claim -> escalated loudly while window is open.
    let withheld_id = ClaimId([0xAA; 32]);
    engine
        .observe_claim(withheld_id, &bad_claim.encode(), 525, 1_700_025_000)
        .map_err(|e| e.to_string())?;
    engine
        .escalate_missing_data(
            withheld_id,
            DataEscalationStage::PublicDataUnavailable,
            "assert bundle unavailable from primary & independent mirrors",
            1_700_039_400,
        )
        .map_err(|e| e.to_string())?;

    // 3. Federation mBTC drill (pegin -> Grant -> burn -> P2TR exit -> PoR snapshot).
    let mut fed = FederationMbtcController::new(
        Network::Mainnet,
        100,
        "Mastercoin-Fed-mBTC",
        2,
        3,
        [0x77; 32],
        "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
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

    let verdict_escaped = format!("{verdict:?}").replace('\\', "\\\\").replace('"', "\\\"");
    println!(
        "{{\"drill\":\"PASS\",\"bitvm2_verdict\":\"{verdict_escaped}\",\"accepted_relay_paths\":{},\"federation_por_ratio_bps\":{},\"federation_por_hash\":\"{}\",\"signed_status\":{}}}",
        relay_rep.accepted_paths.len(),
        por.reserve_ratio_bps,
        hex_encode(&por.snapshot_hash),
        report
            .payload
            .to_json(&report.attestation_pubkey, &report.signature)
    );
    Ok(())
}

fn run_verify_mbtc(args: &[String]) -> Result<bool, String> {
    let mode = flag_val(args, "--mode").ok_or("missing --mode <bitvm2|federation>")?;
    let network = parse_network(&flag_val(args, "--network").unwrap_or_else(|| "mainnet".into()))?;
    let property_id: u32 = flag_val(args, "--property-id")
        .ok_or("missing --property-id")?
        .parse()
        .map_err(|_| "invalid --property-id")?;
    let vault_sats: u64 = flag_val(args, "--vault-sats")
        .ok_or("missing --vault-sats")?
        .parse()
        .map_err(|_| "invalid --vault-sats")?;
    let supply_sats: u64 = flag_val(args, "--supply-sats")
        .ok_or("missing --supply-sats")?
        .parse()
        .map_err(|_| "invalid --supply-sats")?;
    let issuer_pk = parse_hex32(
        &flag_val(args, "--issuer-pubkey").ok_or("missing --issuer-pubkey")?,
        "issuer-pubkey",
    )?;
    let watcher_pk = parse_hex32(
        &flag_val(args, "--watcher-pubkey").ok_or("missing --watcher-pubkey")?,
        "watcher-pubkey",
    )?;
    let stale_blocks: u64 = flag_val(args, "--stale-blocks")
        .unwrap_or_else(|| "0".into())
        .parse()
        .map_err(|_| "invalid --stale-blocks")?;
    let max_stale_blocks: u64 = flag_val(args, "--max-stale-blocks")
        .unwrap_or_else(|| "12".into())
        .parse()
        .map_err(|_| "invalid --max-stale-blocks")?;
    let freezing_enabled = args.iter().any(|a| a == "--freezing-enabled");

    let backing = match mode.as_str() {
        "federation" => {
            let m: u16 = flag_val(args, "--m")
                .unwrap_or_else(|| "2".into())
                .parse()
                .map_err(|_| "invalid --m")?;
            let n: u16 = flag_val(args, "--n")
                .unwrap_or_else(|| "3".into())
                .parse()
                .map_err(|_| "invalid --n")?;
            let vault_addr = flag_val(args, "--vault-addr").ok_or("missing --vault-addr")?;
            let script_hash = parse_hex32(
                &flag_val(args, "--script-hash").ok_or("missing --script-hash")?,
                "script-hash",
            )?;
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
            let inst = parse_hex32(
                &flag_val(args, "--instance-id").ok_or("missing --instance-id")?,
                "instance-id",
            )?;
            let signers: u16 = flag_val(args, "--signers")
                .unwrap_or_else(|| "10".into())
                .parse()
                .map_err(|_| "invalid --signers")?;
            let watchers: u16 = flag_val(args, "--watchers")
                .unwrap_or_else(|| "1".into())
                .parse()
                .map_err(|_| "invalid --watchers")?;
            let tranche: u64 = flag_val(args, "--tranche-sats")
                .unwrap_or_else(|| CLEMENTINE_DEFAULT_TRANCHE_SATS.to_string())
                .parse()
                .map_err(|_| "invalid --tranche-sats")?;
            MbtcBackingMode::BitVm2 {
                bridge_name: "Clementine-BitVM2".into(),
                instance_id: BridgeInstanceId(inst),
                setup_signer_count: signers,
                tranche_sats: tranche,
                challenge_window_secs: CLEMENTINE_CHALLENGE_WINDOW_SECS,
                active_watcher_count: watchers,
                security_council_note: flag_val(args, "--council-note"),
                watcher_max_stale_blocks: max_stale_blocks,
            }
        }
        other => return Err(format!("unknown --mode {other:?} (expected bitvm2 or federation)")),
    };

    let profile = MbtcPropertyProfile {
        network,
        property_id,
        divisible: true,
        freezing_enabled,
        issuer_of_record_pubkey: issuer_pk,
        peg_issuer_pubkey: None,
        watcher_attestation_pubkey: watcher_pk,
        verified_vault_btc_sats: vault_sats,
        total_mbtc_supply_sats: supply_sats,
        blocks_since_last_attestation: stale_blocks,
        backing,
    };
    let receipt = profile.verify();
    let verdict = if receipt.safe_for_mscp1 {
        "SAFE_FOR_MSCP1"
    } else {
        "REFUSE"
    };
    println!(
        "{{\"verdict\":\"{verdict}\",\"property_id\":{},\"reserve_ratio_bps\":{},\"trust_disclosure\":\"{}\",\"failures\":{:?}}}",
        receipt.property_id,
        receipt.reserve_ratio_bps,
        receipt.trust_disclosure.summary_line().replace('"', "\\\""),
        receipt.failure_reasons
    );
    Ok(receipt.safe_for_mscp1)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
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
