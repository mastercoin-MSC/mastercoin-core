//! Loopback-only HTTP/1.1 JSON matching server binary for Mastercoin Private Perps.
//!
//! Usage:
//!   mastercoin-perps-server \
//!     --bind 127.0.0.1:8787 \
//!     --symbol BTC-USD-PERP \
//!     --initial-mark 10000000000000 \
//!     --oracle-pubkey <64-hex-xonly> \
//!     --oracle-threshold 2 \
//!     --require-session-auth

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_perps::oracle::{OracleQuorumConfig, OracleQuorumVerifier, DEFAULT_NETWORK_TAG};
use mastercoin_perps::server::{spawn_loopback_server, PerpEngineState};
use mastercoin_perps::{MarketParams, PerpMarket, PROTOCOL_FEE_BPS, SCALE};
use mastercoin_wire::hex::decode as hex_decode;

fn usage() {
    eprintln!(
        "mastercoin-perps-server — Zero-tollman (fee={} bps) loopback perpetuals matching engine\n\
         \n\
         Options:\n\
           --bind <127.0.0.1:PORT>         Loopback bind address (default: 127.0.0.1:8787)\n\
           --network <TAG>                 Network domain tag (default: mainnet)\n\
           --symbol <SYM>                  Market symbol (default: BTC-USD-PERP)\n\
           --initial-mark <1e8_UNITS>      Initial mark price in 1e8 quote units (default: 10000000000000)\n\
           --oracle-pubkey <64-HEX>        Authorized BIP-340 x-only oracle pubkey (repeatable)\n\
           --oracle-threshold <T>          Required quorum threshold (default: 1)\n\
           --admin-token <TOKEN>           Admin bearer token for X-Perps-Admin on /deposit (or env MASTERCOIN_PERPS_ADMIN_TOKEN)\n\
           --require-session-auth          Require BIP-340 signed trade-only session keys on /order & /cancel\n\
           --help                          Show this help message",
        PROTOCOL_FEE_BPS
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut bind_str = "127.0.0.1:8787".to_string();
    let mut network_tag = DEFAULT_NETWORK_TAG.to_string();
    let mut symbol = "BTC-USD-PERP".to_string();
    let mut initial_mark: u64 = 100_000 * SCALE as u64;
    let mut oracle_pubkeys: Vec<[u8; 32]> = Vec::new();
    let mut oracle_threshold: usize = 1;
    let mut require_session_auth = false;
    let mut admin_token: Option<String> = std::env::var("MASTERCOIN_PERPS_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                usage();
                return;
            }
            "--bind" => {
                i += 1;
                bind_str = args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("--bind requires an address");
                    std::process::exit(2);
                });
            }
            "--network" => {
                i += 1;
                network_tag = args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("--network requires a tag");
                    std::process::exit(2);
                });
            }
            "--admin-token" => {
                i += 1;
                let tok = args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("--admin-token requires a non-empty token");
                    std::process::exit(2);
                });
                if tok.is_empty() {
                    eprintln!("--admin-token cannot be empty");
                    std::process::exit(2);
                }
                admin_token = Some(tok);
            }
            "--symbol" => {
                i += 1;
                symbol = args.get(i).cloned().unwrap_or_else(|| {
                    eprintln!("--symbol requires a value");
                    std::process::exit(2);
                });
            }
            "--initial-mark" => {
                i += 1;
                initial_mark = args
                    .get(i)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or_else(|| {
                        eprintln!("--initial-mark requires a positive u64");
                        std::process::exit(2);
                    });
            }
            "--oracle-pubkey" => {
                i += 1;
                let hex_str = args.get(i).unwrap_or_else(|| {
                    eprintln!("--oracle-pubkey requires 64 hex chars");
                    std::process::exit(2);
                });
                let raw = hex_decode(hex_str).unwrap_or_else(|_| {
                    eprintln!("invalid hex for --oracle-pubkey");
                    std::process::exit(2);
                });
                if raw.len() != 32 {
                    eprintln!("--oracle-pubkey must be 32 bytes (64 hex chars)");
                    std::process::exit(2);
                }
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&raw);
                oracle_pubkeys.push(pk);
            }
            "--oracle-threshold" => {
                i += 1;
                oracle_threshold = args
                    .get(i)
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or_else(|| {
                        eprintln!("--oracle-threshold requires a usize");
                        std::process::exit(2);
                    });
            }
            "--require-session-auth" => {
                require_session_auth = true;
            }
            other => {
                eprintln!("unknown argument: {other}");
                usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let bind_addr: SocketAddr = bind_str.parse().unwrap_or_else(|e| {
        eprintln!("invalid --bind address '{bind_str}': {e}");
        std::process::exit(2);
    });

    let params = MarketParams {
        symbol: symbol.clone(),
        initial_margin_bps: 1_000,
        maintenance_margin_bps: 500,
        tick_size: SCALE as u64,
        lot_size: 1_000_000,
    };
    let market = PerpMarket::new(params, initial_mark).unwrap_or_else(|e| {
        eprintln!("failed to initialize market: {e}");
        std::process::exit(1);
    });

    let oracle = if oracle_pubkeys.is_empty() {
        None
    } else {
        let cfg = OracleQuorumConfig::new_for_network(
            network_tag.clone(),
            symbol.clone(),
            oracle_threshold,
            oracle_pubkeys,
        )
        .unwrap_or_else(|e| {
            eprintln!("invalid oracle quorum config: {e}");
            std::process::exit(1);
        });
        Some(OracleQuorumVerifier::new(cfg).unwrap_or_else(|e| {
            eprintln!("failed to initialize oracle verifier: {e}");
            std::process::exit(1);
        }))
    };

    let mut engine = PerpEngineState::new_for_network(
        network_tag.clone(),
        market,
        oracle,
        require_session_auth,
    )
    .unwrap_or_else(|e| {
        eprintln!("failed to initialize engine state: {e}");
        std::process::exit(1);
    });
    let admin_deposit_enabled = admin_token.is_some();
    if let Some(tok) = admin_token {
        engine = engine.with_admin_token(tok);
    }
    let state = Arc::new(Mutex::new(engine));
    let handle = spawn_loopback_server(bind_addr, state).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });

    println!(
        "mastercoin-perps-server listening on http://{} (network={}, market={}, protocol_fee_bps={}, require_session_auth={}, admin_deposit_enabled={})",
        handle.local_addr(),
        network_tag,
        symbol,
        PROTOCOL_FEE_BPS,
        require_session_auth,
        admin_deposit_enabled
    );

    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}
