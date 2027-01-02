//! CLI daemon for `mastercoin-batcher` — Zero-Fee Off-Chain Mastercoin Sequencer & STARK Aggregator.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_batcher::{
    scan_confirmed_l1_mcpt_blocks, spawn_batcher_server, BatcherConfig, ZeroFeeSequencer,
    DEFAULT_L1_MIN_CONFIRMATIONS, MAX_L1_SCAN_BLOCKS_PER_PASS,
};
use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_shielded::exit_l1::RpcChainView;
use mastercoin_shielded::l1_bridge::OmniRpcClient;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "mastercoin-batcher — Zero-Fee Off-Chain Mastercoin Sequencer & STARK Batch Aggregator\n\
             Usage: mastercoin-batcher [--listen 127.0.0.1:18900] [--network signet|regtest|mainnet] \
             [--pow-bits 12] [--target-batch 64] [--admin-token <secret>] [--state-file <path>] \
             [--l1-rpc-url <host:port>] [--l1-rpc-user <user>] [--l1-rpc-pass <pass>] \
             [--l1-min-confs 6] [--l1-start-height 0] [--l1-poll-secs 15]"
        );
        return;
    }

    let listen = flag_val(&args, "--listen").unwrap_or_else(|| "127.0.0.1:18900".to_string());
    let network = match flag_val(&args, "--network").as_deref() {
        Some("mainnet") => LedgerNetwork::Mainnet,
        Some("regtest") => LedgerNetwork::Regtest,
        _ => LedgerNetwork::Signet,
    };
    let pow_bits = flag_val(&args, "--pow-bits")
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(12);
    let target_batch = flag_val(&args, "--target-batch")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(64);
    let admin_token = flag_val(&args, "--admin-token");
    let state_file = flag_val(&args, "--state-file").map(PathBuf::from);
    let l1_rpc_url = flag_val(&args, "--l1-rpc-url");
    let l1_rpc_user = flag_val(&args, "--l1-rpc-user");
    let l1_rpc_pass = flag_val(&args, "--l1-rpc-pass");
    let l1_min_confs = flag_val(&args, "--l1-min-confs")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(DEFAULT_L1_MIN_CONFIRMATIONS)
        .max(1);
    let l1_start_height = flag_val(&args, "--l1-start-height")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let l1_poll_secs = flag_val(&args, "--l1-poll-secs")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(15)
        .max(1);

    let cfg = BatcherConfig {
        network,
        pow_difficulty_bits: pow_bits,
        target_batch_size: target_batch,
        ..BatcherConfig::default()
    };
    // Fail closed when the state file is missing but an interrupted
    // snapshot temp exists: recover a valid temp snapshot into place, and
    // refuse to boot empty over an unreadable one.
    let mut seq = if let Some(ref p) = state_file {
        ZeroFeeSequencer::load_snapshot_or_new(p, cfg).expect("reload batcher snapshot")
    } else {
        ZeroFeeSequencer::new(cfg).expect("valid batcher config")
    };
    // When a state file is configured, fsync every accepted submit (and
    // settlement / L1 reconciliation batch) before returning; without
    // `--state-file` the daemon stays ephemeral.
    seq.set_state_path(state_file.clone());

    let admin_status = if admin_token.as_deref().map_or(true, str::is_empty) {
        "DISABLED (fail-closed; pass --admin-token to enable admin routes)"
    } else {
        "ENABLED (constant-time x-batcher-admin auth)"
    };

    let seq_arc = Arc::new(Mutex::new(seq));
    if let Some(rpc_url) = l1_rpc_url.clone() {
        let seq_l1 = seq_arc.clone();
        let mut rpc = OmniRpcClient::new(rpc_url.clone());
        if let (Some(u), Some(p)) = (l1_rpc_user, l1_rpc_pass) {
            rpc = rpc.with_basic_auth(&u, &p);
        }
        let chain = RpcChainView::new(rpc);
        thread::spawn(move || loop {
            let cursor = match seq_l1.lock() {
                Ok(g) => {
                    if g.poisoned_reason().is_some() {
                        break;
                    }
                    g.l1_reconcile_cursor()
                }
                Err(_) => break,
            };
            // Off-lock RPC fetch + block Merkle verification + Plonky3 STARK verification.
            match scan_confirmed_l1_mcpt_blocks(
                &chain,
                network,
                l1_min_confs,
                cursor,
                l1_start_height,
                MAX_L1_SCAN_BLOCKS_PER_PASS,
            ) {
                Ok(batch) if batch.blocks_scanned > 0 => {
                    if let Ok(mut g) = seq_l1.lock() {
                        match g.apply_l1_reconcile_batch(batch) {
                            Ok(rep) => {
                                if rep.new_conflicts_recorded > 0 {
                                    eprintln!(
                                        "[mastercoin-batcher] CRITICAL: L1 nullifier conflict detected (conflicts={}, sequencer halted)",
                                        rep.new_conflicts_recorded
                                    );
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "[mastercoin-batcher] warning: failed to commit L1 reconcile batch: {e}"
                                );
                            }
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("[mastercoin-batcher] warning: L1 nullifier scan failed: {e}");
                }
            }
            thread::sleep(Duration::from_secs(l1_poll_secs));
        });
    }

    let l1_status = match &l1_rpc_url {
        Some(url) => format!("ENABLED (rpc={url}, min_confs={l1_min_confs}, poll={l1_poll_secs}s)"),
        None => "DISABLED (pass --l1-rpc-url to enable automatic L1 nullifier reconciliation)".to_string(),
    };

    let srv = spawn_batcher_server(&listen, seq_arc.clone(), admin_token)
        .expect("start mastercoin-batcher HTTP server");
    println!(
        "[mastercoin-batcher] listening on http://{} (network={:?}, user_fee_sats=0, pow_bits={}, admin={}, l1_reconcile={})",
        srv.addr, network, pow_bits, admin_status, l1_status
    );
    loop {
        thread::sleep(Duration::from_secs(30));
        if let Some(ref p) = state_file {
            if let Ok(guard) = seq_arc.lock() {
                if let Err(e) = guard.save_snapshot_atomic(p) {
                    eprintln!("[mastercoin-batcher] warning: snapshot save failed: {e}");
                }
            }
        }
    }
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}
