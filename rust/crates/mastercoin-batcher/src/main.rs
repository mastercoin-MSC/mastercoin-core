//! CLI daemon for `mastercoin-batcher` — Zero-Fee Off-Chain Mastercoin Sequencer & STARK Aggregator.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_batcher::{spawn_batcher_server, BatcherConfig, ZeroFeeSequencer};
use mastercoin_ledger_core::LedgerNetwork;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "mastercoin-batcher — Zero-Fee Off-Chain Mastercoin Sequencer & STARK Batch Aggregator\n\
             Usage: mastercoin-batcher [--listen 127.0.0.1:18900] [--network signet|regtest|mainnet] \
             [--pow-bits 12] [--target-batch 64] [--admin-token <secret>] [--state-file <path>]"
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
    // settlement) before its receipt is issued, so a crash never loses an
    // accepted payment; without `--state-file` the daemon stays ephemeral.
    // The 30s loop below remains as a snapshot backstop.
    seq.set_state_path(state_file.clone());

    let admin_status = if admin_token.as_deref().map_or(true, str::is_empty) {
        "DISABLED (fail-closed; pass --admin-token to enable admin routes)"
    } else {
        "ENABLED (constant-time x-batcher-admin auth)"
    };

    let seq_arc = Arc::new(Mutex::new(seq));
    let srv = spawn_batcher_server(&listen, seq_arc.clone(), admin_token)
        .expect("start mastercoin-batcher HTTP server");
    println!(
        "[mastercoin-batcher] listening on http://{} (network={:?}, user_fee_sats=0, pow_bits={}, admin={})",
        srv.addr, network, pow_bits, admin_status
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
