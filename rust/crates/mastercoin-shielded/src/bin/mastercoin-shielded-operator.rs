//! `mastercoin-shielded-operator` — Zero-dependency Rust federation operator signer daemon.
//!
//! Retires CPython (`poc/operator_node.py`) from live secret-handling paths (P4-F8).

use std::env;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use mastercoin_shielded::l1_bridge::OmniRpcClient;
use mastercoin_shielded::operator::{OperatorSigner, OperatorSignerServer};
use mastercoin_shielded::secp256k1::{random_scalar_from_urandom, Scalar};
use mastercoin_shielded::timing::{OperatorTimingPolicy, DEFAULT_OPERATOR_SIGN_PAD_MS};
use mastercoin_wire::hex;

fn usage() -> &'static str {
    "mastercoin-shielded-operator — Rust Federation Operator Signer (P4-F8 / #772)\n\n\
USAGE:\n\
  mastercoin-shielded-operator --operator-id <id> --bind <127.0.0.1:port> --token-hex <64hex> [--sk-hex <64hex>]\n\
                               [--pool-id <64hex>] [--require-accounting] [--accounting-token-hex <64hex>]\n\
                               [--rpc-url <host:port> [--rpc-user <u> --rpc-pass <p>] [--min-confirmations <N>]]\n\
                               [--response-pad-ms <MS>] [--response-tick-ms <MS>]\n\
  mastercoin-shielded-operator --help\n"
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

/// A value-flag given without a value (trailing, or followed by another
/// flag) must fail loudly instead of being silently dropped (#795 NB-2).
const VALUE_FLAGS: &[&str] = &[
    "--operator-id",
    "--bind",
    "--token-hex",
    "--accounting-token-hex",
    "--sk-hex",
    "--pool-id",
    "--rpc-url",
    "--rpc-user",
    "--rpc-pass",
    "--min-confirmations",
    "--response-pad-ms",
    "--response-tick-ms",
];

fn missing_flag_value(args: &[String]) -> Option<&'static str> {
    VALUE_FLAGS.iter().copied().find(|flag| {
        args.iter().any(|a| a == flag)
            && match flag_val(args, flag) {
                None => true,
                Some(v) => v.starts_with("--"),
            }
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() <= 1 || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }

    if let Some(flag) = missing_flag_value(&args) {
        eprintln!("error: {flag} requires a value");
        return ExitCode::FAILURE;
    }
    let Some(op_id) = flag_val(&args, "--operator-id") else {
        eprintln!("error: missing --operator-id");
        return ExitCode::FAILURE;
    };
    let bind = flag_val(&args, "--bind").unwrap_or_else(|| "127.0.0.1:18701".to_string());
    let Some(token_hex) = flag_val(&args, "--token-hex") else {
        eprintln!("error: missing --token-hex <64hex>");
        return ExitCode::FAILURE;
    };
    let Ok(tok_vec) = hex::decode(&token_hex) else {
        eprintln!("error: invalid --token-hex");
        return ExitCode::FAILURE;
    };
    if tok_vec.len() != 32 {
        eprintln!("error: --token-hex must be 32 bytes (64 hex chars)");
        return ExitCode::FAILURE;
    }
    let token: [u8; 32] = tok_vec.try_into().unwrap();

    let sk = match flag_val(&args, "--sk-hex") {
        Some(h) => match hex::decode(&h).ok().and_then(|v| {
            let arr: [u8; 32] = v.try_into().ok()?;
            Scalar::from_be_bytes_exact(&arr)
        }) {
            Some(s) => s,
            None => {
                eprintln!("error: invalid --sk-hex");
                return ExitCode::FAILURE;
            }
        },
        None => random_scalar_from_urandom(),
    };

    let sign_pad_ms: u64 = match flag_val(&args, "--response-pad-ms") {
        Some(s) => match s.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("error: invalid --response-pad-ms integer '{s}'");
                return ExitCode::FAILURE;
            }
        },
        None => DEFAULT_OPERATOR_SIGN_PAD_MS,
    };
    let tick_ms: u64 = match flag_val(&args, "--response-tick-ms") {
        Some(s) => match s.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("error: invalid --response-tick-ms integer '{s}'");
                return ExitCode::FAILURE;
            }
        },
        None => 0,
    };
    let timing = OperatorTimingPolicy {
        sign_pad_ms,
        tick_ms,
    };

    let mut signer = match OperatorSigner::new(op_id, sk, token) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(pool_hex) = flag_val(&args, "--pool-id") {
        let Ok(pv) = hex::decode(&pool_hex) else {
            eprintln!("error: invalid --pool-id hex");
            return ExitCode::FAILURE;
        };
        let Ok(pool_id): Result<[u8; 32], _> = pv.try_into() else {
            eprintln!("error: --pool-id must be 32 bytes (64 hex chars)");
            return ExitCode::FAILURE;
        };
        signer = signer.with_pinned_pool_id(pool_id);
    }
    // An L1 RPC client only makes sense with per-block accounting, so
    // --rpc-url implies --require-accounting (#795 NB-2).
    if args.iter().any(|a| a == "--require-accounting") || flag_val(&args, "--rpc-url").is_some() {
        signer = signer.with_require_accounting(true);
    }
    if let Some(acct_hex) = flag_val(&args, "--accounting-token-hex") {
        let Ok(av) = hex::decode(&acct_hex) else {
            eprintln!("error: invalid --accounting-token-hex");
            return ExitCode::FAILURE;
        };
        let Ok(acct_tok): Result<[u8; 32], _> = av.try_into() else {
            eprintln!("error: --accounting-token-hex must be 32 bytes (64 hex chars)");
            return ExitCode::FAILURE;
        };
        if acct_tok == token {
            eprintln!("error: --accounting-token-hex must differ from --token-hex");
            return ExitCode::FAILURE;
        }
        signer = signer.with_accounting_token(acct_tok);
    } else if signer.require_accounting() {
        eprintln!(
            "warning: accounting required but no --accounting-token-hex set; \
             /accounting/* endpoints are disabled and no block can be confirmed over HTTP"
        );
    }
    if let Some(rpc_url) = flag_val(&args, "--rpc-url") {
        let mut rpc = OmniRpcClient::new(rpc_url);
        if let (Some(u), Some(p)) = (flag_val(&args, "--rpc-user"), flag_val(&args, "--rpc-pass")) {
            rpc = rpc.with_basic_auth(u, p);
        }
        let min_confs: u64 = match flag_val(&args, "--min-confirmations") {
            Some(s) => match s.parse::<u64>() {
                Ok(v) if v >= 1 => v,
                _ => {
                    eprintln!("error: --min-confirmations must be an integer >= 1");
                    return ExitCode::FAILURE;
                }
            },
            None => 1,
        };
        signer = signer.with_l1_rpc(rpc, min_confs);
    }
    let server = match OperatorSignerServer::start_with_timing(&bind, signer, timing) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "{{\"status\":\"listening\",\"operator_id\":\"{}\",\"bind\":\"{}\",\"pubkey\":\"{}\",\"response_pad_ms\":{},\"response_tick_ms\":{}}}",
        server.operator_id,
        server.bind_addr,
        hex::encode(&server.pubkey_bytes),
        timing.sign_pad_ms,
        timing.tick_ms
    );
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
