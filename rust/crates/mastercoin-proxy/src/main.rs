//! CLI entrypoint for `mastercoin-proxy` (Phase 2a hardened RPC/ZMQ proxy).

use std::env;
use std::fs;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mastercoin_proxy::auth::hash_api_key;
use mastercoin_proxy::{
    spawn_server, BroadcastConfig, KeyEntry, LimitsConfig, ProxyConfig, ProxyState,
};

fn usage() {
    eprintln!(
        "mastercoin-proxy — hardened read+broadcast JSON-RPC proxy for Mastercoin Core

Usage:
  mastercoin-proxy hash-key <raw_api_key>
  mastercoin-proxy serve \\
      --listen 127.0.0.1:8332 [--behind-tls-proxy] \\
      --backend 127.0.0.1:18332 \\
      --rpc-auth-file /path/to/backend.rpcauth   (or env OMNIPROXY_BACKEND_AUTH=user:pass) \\
      --key <id:sha256hex:read|broadcast|read,broadcast[:read_pm:bcast_pm]> [--key ...] \\
      [--max-request-bytes 1048576] [--max-response-bytes 8388608] \\
      [--deadline-ms 10000] [--max-inflight 64] [--max-tx-bytes 100000]
"
    );
}

fn parse_key_flag(spec: &str) -> Result<KeyEntry, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 3 && parts.len() != 5 {
        return Err(format!(
            "invalid --key '{}' (expected id:sha256hex:classes[:read_pm:bcast_pm])",
            spec
        ));
    }
    let id = parts[0];
    let hash_hex = parts[1];
    let mut allow_read = false;
    let mut allow_broadcast = false;
    for cls in parts[2].split(',') {
        match cls.trim().to_ascii_lowercase().as_str() {
            "read" => allow_read = true,
            "broadcast" => allow_broadcast = true,
            other => return Err(format!("unknown key class '{}'", other)),
        }
    }
    let read_pm = if parts.len() == 5 {
        parts[3].parse::<u32>().map_err(|_| "invalid read_pm")?
    } else {
        600
    };
    let bcast_pm = if parts.len() == 5 {
        parts[4].parse::<u32>().map_err(|_| "invalid bcast_pm")?
    } else {
        30
    };
    KeyEntry::from_hash_hex(id, hash_hex, allow_read, allow_broadcast, read_pm, bcast_pm)
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut listen_addr: SocketAddr = "127.0.0.1:8332".parse().unwrap();
    let mut behind_tls_proxy = false;
    let mut backend_addr: SocketAddr = "127.0.0.1:18332".parse().unwrap();
    let mut rpc_auth_file: Option<String> = None;
    let mut keys = Vec::new();
    let mut limits = LimitsConfig::default();
    let mut broadcast = BroadcastConfig::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                i += 1;
                listen_addr = args
                    .get(i)
                    .ok_or("missing --listen")?
                    .parse()
                    .map_err(|_| "invalid --listen SocketAddr")?;
            }
            "--behind-tls-proxy" => {
                behind_tls_proxy = true;
            }
            "--backend" => {
                i += 1;
                backend_addr = args
                    .get(i)
                    .ok_or("missing --backend")?
                    .parse()
                    .map_err(|_| "invalid --backend SocketAddr")?;
            }
            "--rpc-auth-file" => {
                i += 1;
                rpc_auth_file = Some(args.get(i).ok_or("missing --rpc-auth-file")?.clone());
            }
            "--key" => {
                i += 1;
                keys.push(parse_key_flag(args.get(i).ok_or("missing --key")?)?);
            }
            "--max-request-bytes" => {
                i += 1;
                limits.request_bytes = args
                    .get(i)
                    .ok_or("missing --max-request-bytes")?
                    .parse()
                    .map_err(|_| "invalid --max-request-bytes")?;
            }
            "--max-response-bytes" => {
                i += 1;
                limits.response_bytes = args
                    .get(i)
                    .ok_or("missing --max-response-bytes")?
                    .parse()
                    .map_err(|_| "invalid --max-response-bytes")?;
            }
            "--deadline-ms" => {
                i += 1;
                limits.deadline_ms = args
                    .get(i)
                    .ok_or("missing --deadline-ms")?
                    .parse()
                    .map_err(|_| "invalid --deadline-ms")?;
            }
            "--max-inflight" => {
                i += 1;
                limits.max_inflight = args
                    .get(i)
                    .ok_or("missing --max-inflight")?
                    .parse()
                    .map_err(|_| "invalid --max-inflight")?;
            }
            "--max-tx-bytes" => {
                i += 1;
                broadcast.max_tx_bytes = args
                    .get(i)
                    .ok_or("missing --max-tx-bytes")?
                    .parse()
                    .map_err(|_| "invalid --max-tx-bytes")?;
            }
            other => return Err(format!("unknown flag '{}'", other)),
        }
        i += 1;
    }

    let backend_rpc_auth = if let Some(path) = rpc_auth_file {
        fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {}", path, e))?
            .trim()
            .to_string()
    } else if let Ok(v) = env::var("OMNIPROXY_BACKEND_AUTH") {
        v.trim().to_string()
    } else {
        return Err(
            "backend credentials required via --rpc-auth-file or OMNIPROXY_BACKEND_AUTH"
                .to_string(),
        );
    };

    let cfg = ProxyConfig {
        listen_addr,
        behind_tls_proxy,
        backend_addr,
        backend_rpc_auth,
        keys,
        limits,
        broadcast,
        zmq: None,
    };

    let state = Arc::new(ProxyState::new(cfg)?);
    let running = spawn_server(state)?;
    eprintln!(
        "mastercoin-proxy listening on {} -> backend {}",
        running.local_addr, backend_addr
    );
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return ExitCode::FAILURE;
    }
    let res = match args[1].as_str() {
        "hash-key" => match args.get(2) {
            Some(k) => {
                println!("{}", hash_api_key(k));
                Ok(())
            }
            None => Err("usage: mastercoin-proxy hash-key <raw_api_key>".to_string()),
        },
        "serve" => cmd_serve(&args[2..]),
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
