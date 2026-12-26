//! CLI daemon for `mastercoin-batcher` — Zero-Fee Off-Chain Mastercoin Sequencer & STARK Aggregator.

#![forbid(unsafe_code)]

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
             [--pow-bits 12] [--target-batch 64] [--admin-token <secret>]"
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

    let cfg = BatcherConfig {
        network,
        pow_difficulty_bits: pow_bits,
        target_batch_size: target_batch,
        ..BatcherConfig::default()
    };
    let seq = ZeroFeeSequencer::new(cfg).expect("valid batcher config");
    let srv = spawn_batcher_server(&listen, Arc::new(Mutex::new(seq)), admin_token)
        .expect("start mastercoin-batcher HTTP server");
    println!(
        "[mastercoin-batcher] listening on http://{} (network={:?}, user_fee_sats=0, pow_bits={})",
        srv.addr, network, pow_bits
    );
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}
