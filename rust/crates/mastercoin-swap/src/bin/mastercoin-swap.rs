//! `mastercoin-swap` — Pair-agnostic Maker/Taker CLI for trustless atomic swaps
//! (BTC Taproot / Omni Property <-> Monero Stagenet/Mainnet, with optional SOCKS5/Tor).
//!
//! Zero external dependencies; ready for Issue #30 Stage D live Signet <-> Stagenet execution.

use std::env;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use std::thread;
use std::time::Duration;

use mastercoin_shielded::wallet_daemon::{ShieldedRecipient, ShieldedWallet};
use mastercoin_swap::adapter::evm::{chain_by_id, resolve_evm_asset_address, EvmFinalityTag};
use mastercoin_swap::adapter::evm_rpc::{parse_eth_address, EvmRpcClient};
use mastercoin_swap::btc_evm_swap::{
    btc_evm_timelocks_for, derive_btc_evm_lock_bundle, BtcEvmSwapTerms, DEFAULT_BTC_EVM_CSV_BLOCKS,
};
use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::daemon::{
    maker_operator_token_hash, LiveBtcXmrTakerParams, MakerConfig, MakerLiveBackend,
    MakerSwapServer, SwapAssetMode, TakerSwapClient,
};
use mastercoin_swap::dleq::{
    ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, fill_os_random, generate_adaptor_secret,
    prove_cross_curve_dleq, verify_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS, U256,
};
use mastercoin_swap::journal::{ShieldedJournalMeta, SwapJournal, SwapRole};
use mastercoin_swap::live::{resume_swap_from_journal, DEFAULT_BTC_SWEEP_MIN_CONFS};
use mastercoin_swap::monero_leg::{
    encode_monero_standard_address, MoneroNetwork, MoneroWalletRpcClient,
};
use mastercoin_swap::network_gate::{
    ensure_evm_chain_allowed_for_new_swap, ensure_new_swap_networks_allowed, parse_btc_network,
    parse_xmr_network, shielded_network_for_btc, NEW_MAINNET_SWAP_REFUSAL,
};
use mastercoin_swap::private_link::{
    load_or_create_identity_key, xonly_pubkey_from_scalar, MastercoinConnectLink,
    PrivacyTransportPolicy, PrivateLinkClient, PrivateLinkServer,
};
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::shielded_leg::{execute_2party_shielded_dex_swap, shielded_asset_symbol};
use mastercoin_swap::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};
use mastercoin_swap::watchtower::{LiveWatchtowerBackend, SwapWatchtower, WatchtowerPolicy};
use mastercoin_wire::address::{Address as WireAddress, Network as WireNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

const EXPERIMENTAL_DISCLAIMER: &str =
    "EXPERIMENTAL / UNAUDITED SOFTWARE: Atomic swaps have NOT undergone an external third-party\n\
     security audit yet. Test on Signet/Stagenet/Sepolia/Devnet first, never risk funds you cannot\n\
     afford to lose, and please report test results or bugs at:\n\
     https://github.com/mastercoin-MSC/mastercoin-core/issues";

fn print_experimental_swap_notice(cmd: &str) {
    if matches!(
        cmd,
        "maker-serve"
            | "taker-swap"
            | "shielded-dex-swap"
            | "resume"
            | "refund"
            | "watchtower"
            | "btc-evm-plan"
    ) {
        eprintln!("warning: {}", EXPERIMENTAL_DISCLAIMER.replace('\n', " "));
    }
}

fn usage() -> &'static str {
    "mastercoin-swap — Pair-agnostic Atomic Swap CLI (L1 BTC, L1 Omni/MSC, Shielded sBTC/sMSC/sUSDT <-> XMR & Shielded DEX)\n\n\
WARNING (EXPERIMENTAL / UNAUDITED — TESTERS WANTED):\n\
  Atomic swaps are experimental and have NOT received an external third-party audit yet.\n\
  Test on Signet / Stagenet / Arbitrum Sepolia / Devnet first and never risk funds you cannot\n\
  afford to lose. Please report test runs & bugs at https://github.com/mastercoin-MSC/mastercoin-core/issues\n\n\
USAGE:\n\
  mastercoin-swap privacy-check --socks5 <host:port>\n\
      Probe a SOCKS5 proxy for NO-AUTH + RFC 1929 (Tor stream isolation) support and verify\n\
      .onion targets are refused fail-closed without a proxy. Prints a JSON summary.\n\n\
  mastercoin-swap private-link-gen --endpoint <56char.onion:port|127.0.0.1:port>\n\
                                   [--network mainnet|signet|regtest] [--caps clearinghouse,swap,private-transfer]\n\
                                   [--mode tor-strict|loopback-only] [--key-file <path>]\n\
      Generate/load a secp256k1 peer identity key (0600) and print a self-authenticating mastercoin://link URI.\n\n\
  mastercoin-swap private-link-verify --uri <mastercoin://link?...> [--socks5 127.0.0.1:9050]\n\
      Checksum-verify a mastercoin://link URI and validate its fail-closed PrivacyTransportPolicy route.\n\n\
  mastercoin-swap private-link-serve --bind <127.0.0.1:18900> --upstream-http <127.0.0.1:18800>\n\
                                     [--key-file <path>] [--advertised-endpoint <56char.onion:18900>]\n\
                                     [--network mainnet|signet|regtest] [--caps clearinghouse,swap,private-transfer]\n\
                                     [--mode tor-strict|loopback-only]\n\
      Run an E2EE ChaCha20-Poly1305 + fixed-bucket padded PrivateLinkServer reverse-tunneling\n\
      strictly to a local loopback Mastercoin daemon (Clearinghouse, Maker, or Shielded Pool).\n\n\
  mastercoin-swap private-link-call --uri <mastercoin://link?...> --path </swap/quote|/v1/route|...>\n\
                                    [--method GET|POST] [--body <json>] [--socks5 127.0.0.1:9050]\n\
      Send an E2EE, peer-pinned, fixed-bucket padded HTTP request over a fail-closed privacy transport.\n\n\
  mastercoin-swap keygen [--network signet|mainnet|regtest] [--xmr-network stagenet|mainnet|testnet] [--context <str>]\n\
      Generate a fresh 192-bit cross-curve adaptor secret (T_secp, T_ed), run and verify a\n\
      128-round Mastercoin:CrossCurveDLEQ:v2 proof, and print deterministic P2TR + Monero lock info.\n\n\
  mastercoin-swap derive-taproot --internal-xonly <64hex> --refund-xonly <64hex> --csv-blocks <u32> [--network signet|mainnet|regtest]\n\
      Derive a deterministic BIP-341 P2TR Taproot adaptor-lock address, scriptPubKey, and control block.\n\n\
  mastercoin-swap maker-serve [--bind 127.0.0.1:18800] [--btc-sats 100000] [--xmr-piconero 500000000000]\n\
                              [--omni-property-id <u32> --omni-amount <u64>]\n\
                              [--shielded-pool <host:port> --shielded-asset-id <u32> --shielded-amount <u64>\n\
                               (--shielded-seed-file <path> | --shielded-seed-env <VAR> | --shielded-seed-hex <64hex>)\n\
                               [--shielded-refund-epochs 4]]\n\
                              [--csv-blocks 144] [--network signet|mainnet|regtest] [--xmr-network stagenet|mainnet|testnet]\n\
                              [--journal-dir <dir>] [--btc-rpc <host:port>] [--btc-auth <u:p>]\n\
                              [--xmr-rpc <host:port>] [--xmr-auth <u:p>] [--xmr-claim-dest <addr>]\n\
                              [--btc-min-confs 6] [--xmr-min-confs 10] [--socks5 <host:port>] [--recovery-only]\n\
                              [--operator-token-file <path> | --operator-token-env <VAR>]\n\
      Start an interactive Maker coordination daemon for L1 BTC <-> XMR, L1 Omni/MSC <-> XMR, or\n\
      Shielded Asset (0=sBTC, 1=sMSC, 31=sUSDT, #N=Smart Property) <-> XMR. New mainnet swaps are\n\
      refused until external audit; --recovery-only runs only to complete or refund existing swaps.\n\
      An operator API token (64 hex chars) is required: supply it via --operator-token-file,\n\
      --operator-token-env, or the MASTERCOIN_SWAP_OPERATOR_TOKEN environment variable (never as a\n\
      bare command-line value). Only its hash is kept in memory.\n\n\
  mastercoin-swap quote --maker <host:port> [--socks5 <127.0.0.1:9050>]\n\
      Fetch and display a Maker's live BTC/Omni/Shielded <-> XMR quote (protocol_fee_msc: 0).\n\n\
  mastercoin-swap taker-swap --maker <host:port> [--socks5 <127.0.0.1:9050>] [--journal-dir <dir>]\n\
                             [--operator-token-file <path> | --operator-token-env <VAR>]\n\
                             [--btc-rpc <host:port> [--btc-auth <u:p>] --btc-claim-dest <btc_addr>\n\
                              --xmr-rpc <host:port> [--xmr-auth <u:p>] [--xmr-refund-dest <xmr_addr>]\n\
                              [--btc-min-confs 1] [--xmr-min-confs 10] [--fee-sats 500]\n\
                              [--poll-secs 2] [--timeout-secs 3600]]\n\
                             [--shielded-pool <host:port> --expected-pool-id <64hex>\n\
                              (--shielded-seed-file <path> | --shielded-seed-env <VAR> | --shielded-seed-hex <64hex>)\n\
                              [--xmr-rpc <host:port>] [--xmr-auth <u:p>] [--subaddress-account <u32>]]\n\
      Auto-detect quote mode (l1_btc | l1_omni | shielded). When --btc-rpc, --xmr-rpc,\n\
      --btc-claim-dest, and --journal-dir are provided for l1_btc, executes a live on-chain\n\
      crash-safe BTC <-> XMR swap; without RPC flags, runs Stage-D negotiation dry-run.\n\n\
  mastercoin-swap watchtower --journal-dir <dir> --btc-rpc <host:port> [--btc-auth <u:p>]\n\
                             [--xmr-rpc <host:port>] [--xmr-auth <u:p>] [--socks5 <host:port>]\n\
                             [--interval-secs 30] [--warning-blocks 12] [--once]\n\
      Monitor persisted swaps in <dir>, auto-sweeping revealed secrets and auto-refunding expired CSV locks.\n\n\
  mastercoin-swap shielded-dex-swap --pool <host:port> --maker-asset-id <u32> --maker-amount <u64>\n\
                                    (--maker-seed-file <path> | --maker-seed-env <VAR> | --maker-seed-hex <64hex>)\n\
                                    --taker-asset-id <u32> --taker-amount <u64>\n\
                                    (--taker-seed-file <path> | --taker-seed-env <VAR> | --taker-seed-hex <64hex>)\n\
                                    [--network signet|mainnet|regtest] [--batched] [--socks5 <host:port>]\n\
      Execute a non-custodial 2-party in-pool Shielded <-> Shielded atomic swap (e.g. sBTC=0 <-> sMSC=1 / sUSDT=31).\n\n\
  mastercoin-swap resume --journal-dir <dir> --swap-id <64hex> --btc-rpc <host:port> [--btc-auth <u:p>]\n\
                         [--xmr-rpc <host:port>] [--xmr-auth <u:p>] [--socks5 <host:port>]\n\
      Resume a persisted swap after crash/restart (extract adaptor secret & sweep XMR across L1 BTC, L1 Omni, or Shielded).\n\n\
  mastercoin-swap refund --journal-dir <dir> --swap-id <64hex> --btc-rpc <host:port> [--btc-auth <u:p>] [--socks5 <host:port>]\n\
      Execute timeout refund (BIP-68 CSV Tapscript or Shielded Pool epoch refund) for a persisted swap.\n\n\
  mastercoin-swap list-swaps --journal-dir <dir>\n\
      List all persisted swaps and their phases from a crash-safe swap journal directory.\n\n\
  mastercoin-swap btc-status --rpc <host:port> [--auth <user:pass>] [--socks5 <host:port>]\n\
      Check bitcoind/omnicored block height (optionally via SOCKS5/Tor proxy).\n\n\
  mastercoin-swap xmr-status --rpc <host:port> [--auth <user:pass>] [--socks5 <host:port>]\n\
      Check monero-wallet-rpc height and primary address (optionally via SOCKS5/Tor proxy).\n\n\
  mastercoin-swap evm-status --rpc <http://host:port> [--chain-id 42161] [--socks5 <host:port>]\n\
      Check Arbitrum/EVM JSON-RPC chain_id and finalized/safe block height & timestamp.\n\n\
  mastercoin-swap btc-evm-plan --chain-id <42161|421614|...> --asset <usdt|usdc|eth|0x...> --escrow <0x...>\n\
                               --btc-sats <u64> --evm-amount <u128> --depositor <0x...> --recipient <0x...>\n\
                               --btc-internal-xonly <64hex> --btc-refund-xonly <64hex>\n\
                               [--csv-blocks 72] [--network mainnet|signet|regtest]\n\
      Derive a verified 1-hop same-curve secp256k1 BTC Taproot <-> Arbitrum/EVM swap lock plan.\n"
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

fn cli_json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Load the maker operator API token without ever taking it from a
/// bare command-line value: `--operator-token-file <path>` or
/// `--operator-token-env <VAR>`. The default
/// `MASTERCOIN_SWAP_OPERATOR_TOKEN` environment variable is honored
/// only when `use_default_env` is set (maker-serve, configuring this
/// operator's own daemon); taker flows must opt in explicitly so an
/// ambient operator token is never sent to a remote maker.
fn load_operator_token(args: &[String], use_default_env: bool) -> Result<Option<String>, String> {
    let raw = if let Some(path) = flag_value(args, "--operator-token-file") {
        Some(
            std::fs::read_to_string(&path)
                .map_err(|e| format!("read --operator-token-file '{path}': {e}"))?,
        )
    } else if let Some(var_name) = flag_value(args, "--operator-token-env") {
        Some(env::var(&var_name).map_err(|e| {
            format!("read env var '{var_name}' (--operator-token-env): {e}")
        })?)
    } else if use_default_env {
        env::var("MASTERCOIN_SWAP_OPERATOR_TOKEN").ok()
    } else {
        None
    };
    Ok(raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
}

fn scrub_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn load_seed_from_flags(
    args: &[String],
    file_flag: &str,
    env_flag: &str,
    hex_flag: &str,
    role_desc: &str,
) -> Result<[u8; 32], String> {
    let mut raw_hex = if let Some(path) = flag_value(args, file_flag) {
        std::fs::read_to_string(&path)
            .map_err(|e| format!("read {file_flag} '{path}': {e}"))?
    } else if let Some(var_name) = flag_value(args, env_flag) {
        env::var(&var_name)
            .map_err(|e| format!("read env var '{var_name}' ({env_flag}): {e}"))?
    } else if let Some(h) = flag_value(args, hex_flag) {
        h
    } else {
        return Err(format!(
            "missing persistent wallet seed for {role_desc} (provide {file_flag} <path>, {env_flag} <VAR>, or {hex_flag} <64hex>)"
        ));
    };
    let res = parse_hex32(raw_hex.trim(), role_desc);
    unsafe {
        scrub_bytes(raw_hex.as_bytes_mut());
    }
    res
}

fn parse_btc_net(s: Option<&str>) -> Result<TaprootNetwork, String> {
    // Strict parsing: unknown --network values are an error, never a
    // silent fallback to signet.
    parse_btc_network(s.unwrap_or("signet")).map_err(|e| e.to_string())
}

fn parse_xmr_net(s: Option<&str>) -> Result<MoneroNetwork, String> {
    // Strict parsing: unknown --xmr-network values are an error, never
    // a silent fallback to stagenet.
    parse_xmr_network(s.unwrap_or("stagenet")).map_err(|e| e.to_string())
}

fn parse_hex32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s).map_err(|e| format!("invalid hex for {label}: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("{label} must be 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => {
                out.push('\u{5c}');
                out.push('"');
            }
            '\u{5c}' => {
                out.push('\u{5c}');
                out.push('\u{5c}');
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.get(1).map(|s| s.as_str()) else {
        print!("{}", usage());
        return Ok(());
    };
    let rest = &args[2..];
    print_experimental_swap_notice(cmd);

    match cmd {
        "-h" | "--help" | "help" => {
            print!("{}", usage());
            Ok(())
        }
        "keygen" => {
            let btc_net = parse_btc_net(flag_value(rest, "--network").as_deref())?;
            let xmr_net = parse_xmr_net(flag_value(rest, "--xmr-network").as_deref())?;
            let ctx = flag_value(rest, "--context")
                .unwrap_or_else(|| "mastercoin-swap:stage-d:signet-stagenet".to_string());

            let (secret, t_secp, t_ed) = generate_adaptor_secret();
            let (p_secp, p_ed, proof) =
                prove_cross_curve_dleq(&secret, ctx.as_bytes(), DEFAULT_DLEQ_ROUNDS)
                    .map_err(|e| e.to_string())?;
            assert_eq!(p_secp, t_secp);
            assert_eq!(p_ed, t_ed);
            if !verify_cross_curve_dleq(&t_secp, &t_ed, &proof, ctx.as_bytes()) {
                return Err("self-verification of cross-curve DLEQ proof failed".to_string());
            }

            let internal_x = mul_g_ct(secret.to_secp_scalar()).x_only_bytes();
            let refund_x = mul_g_ct(
                mastercoin_swap::secp340::Scalar::from_be_bytes_mod_n(&sha256(&t_secp)),
            )
            .x_only_bytes();
            let desc = TaprootLockDescriptor::derive(btc_net, internal_x, refund_x, 144)
                .map_err(|e| e.to_string())?;
            let view_pk = ed_point_to_bytes(mastercoin_swap::dleq::ed_mul_g_ct(
                mastercoin_swap::dleq::U256::from_be_bytes(&sha256(&t_ed)),
            ));
            let xmr_addr = encode_monero_standard_address(xmr_net, &t_ed, &view_pk);

            println!(
                "{{\n  \"dleq_verified\": true,\n  \"dleq_rounds\": {},\n  \"context\": \"{}\",\n  \"t_secp_compressed\": \"{}\",\n  \"t_ed_compressed\": \"{}\",\n  \"btc_p2tr_address\": \"{}\",\n  \"xmr_lock_address\": \"{}\"\n}}",
                proof.rounds,
                cli_json_escape(&ctx),
                hex::encode(&t_secp),
                hex::encode(&t_ed),
                cli_json_escape(&desc.address),
                cli_json_escape(&xmr_addr)
            );
            Ok(())
        }
        "derive-taproot" => {
            let internal_hex = flag_value(rest, "--internal-xonly")
                .ok_or("missing --internal-xonly <64hex>")?;
            let refund_hex =
                flag_value(rest, "--refund-xonly").ok_or("missing --refund-xonly <64hex>")?;
            let csv_blocks: u32 = flag_value(rest, "--csv-blocks")
                .ok_or("missing --csv-blocks <u32>")?
                .parse()
                .map_err(|_| "invalid --csv-blocks integer")?;
            let net = parse_btc_net(flag_value(rest, "--network").as_deref())?;

            let internal_x = parse_hex32(&internal_hex, "--internal-xonly")?;
            let refund_x = parse_hex32(&refund_hex, "--refund-xonly")?;
            let desc = TaprootLockDescriptor::derive(net, internal_x, refund_x, csv_blocks)
                .map_err(|e| e.to_string())?;

            println!(
                "{{\n  \"address\": \"{}\",\n  \"output_xonly\": \"{}\",\n  \"script_pubkey\": \"{}\",\n  \"control_block\": \"{}\",\n  \"merkle_root\": \"{}\"\n}}",
                cli_json_escape(&desc.address),
                hex::encode(&desc.output_xonly),
                hex::encode(&desc.script_pubkey),
                hex::encode(&desc.control_block),
                hex::encode(&desc.merkle_root),
            );
            Ok(())
        }
        "btc-status" => {
            let rpc_ep = flag_value(rest, "--rpc").ok_or("missing --rpc <host:port>")?;
            let mut client = BitcoinRpcClient::new(rpc_ep);
            if let Some(auth) = flag_value(rest, "--auth") {
                if let Some((u, p)) = auth.split_once(':') {
                    client = client.with_basic_auth(u, p);
                }
            }
            if let Some(proxy) = flag_value(rest, "--socks5") {
                client = client.with_socks5_proxy(proxy);
            }
            let height = client.get_block_count().map_err(|e| e.to_string())?;
            println!("{{\"btc_block_count\": {height}}}");
            Ok(())
        }
        "xmr-status" => {
            let rpc_ep = flag_value(rest, "--rpc").ok_or("missing --rpc <host:port>")?;
            let mut client = MoneroWalletRpcClient::new(rpc_ep);
            if let Some(auth) = flag_value(rest, "--auth") {
                if let Some((u, p)) = auth.split_once(':') {
                    client = client.with_basic_auth(u, p);
                }
            }
            if let Some(proxy) = flag_value(rest, "--socks5") {
                client = client.with_socks5_proxy(proxy);
            }
            let height = client.get_height().map_err(|e| e.to_string())?;
            let addr = client.get_address().map_err(|e| e.to_string())?;
            println!(
                "{{\"xmr_height\": {height}, \"xmr_address\": \"{}\"}}",
                cli_json_escape(&addr)
            );
            Ok(())
        }
        "evm-status" => {
            let rpc_url = flag_value(rest, "--rpc").ok_or("missing --rpc <http://host:port>")?;
            let mut client = EvmRpcClient::new(rpc_url);
            if let Some(proxy) = flag_value(rest, "--socks5") {
                client = client.with_socks5_proxy(proxy);
            }
            let chain_id = client.eth_chain_id().map_err(|e| e.to_string())?;
            if let Some(expected_s) = flag_value(rest, "--chain-id") {
                let expected: u64 = expected_s
                    .parse()
                    .map_err(|_| "invalid --chain-id integer")?;
                if chain_id != expected {
                    return Err(format!(
                        "RPC eth_chainId {chain_id} != expected --chain-id {expected}"
                    ));
                }
            }
            let tag = match chain_by_id(chain_id).map(|c| c.finality) {
                Some(EvmFinalityTag::Finalized) => "finalized",
                _ => "safe",
            };
            let blk = client
                .eth_get_block_by_tag(tag)
                .map_err(|e| e.to_string())?;
            let chain_name = chain_by_id(chain_id).map(|c| c.name).unwrap_or("unknown");
            println!(
                "{{\"evm_chain_id\": {chain_id}, \"chain_name\": \"{chain_name}\", \"finality_tag\": \"{tag}\", \"block_number\": {}, \"block_timestamp\": {}}}",
                blk.number, blk.timestamp
            );
            Ok(())
        }
        "btc-evm-plan" => {
            let chain_id: u64 = flag_value(rest, "--chain-id")
                .ok_or("missing --chain-id <42161|421614|...>")?
                .parse()
                .map_err(|_| "invalid --chain-id integer")?;
            let chain = chain_by_id(chain_id)
                .ok_or_else(|| format!("unsupported EVM chain_id {chain_id}"))?;
            // Refuse new mainnet swaps until external audit: a lock
            // plan for a mainnet chain or mainnet BTC is the opening
            // step of a live swap, so it is refused here (every later
            // funding primitive re-checks as well).
            ensure_evm_chain_allowed_for_new_swap(chain_id).map_err(|e| e.to_string())?;
            {
                let planned_btc_network =
                    parse_btc_net(flag_value(rest, "--network").as_deref())?;
                if planned_btc_network == TaprootNetwork::Mainnet {
                    return Err(format!(
                        "{NEW_MAINNET_SWAP_REFUSAL}: BTC network is mainnet"
                    ));
                }
            }
            let asset_spec =
                flag_value(rest, "--asset").ok_or("missing --asset <usdt|usdc|eth|0x...>")?;
            let evm_asset =
                resolve_evm_asset_address(chain_id, &asset_spec).map_err(|e| e.to_string())?;
            let escrow = parse_eth_address(
                &flag_value(rest, "--escrow").ok_or("missing --escrow <0x...>")?,
            )
            .map_err(|e| e.to_string())?;
            let depositor = parse_eth_address(
                &flag_value(rest, "--depositor").ok_or("missing --depositor <0x...>")?,
            )
            .map_err(|e| e.to_string())?;
            let recipient = parse_eth_address(
                &flag_value(rest, "--recipient").ok_or("missing --recipient <0x...>")?,
            )
            .map_err(|e| e.to_string())?;
            let btc_amount_sats: u64 = flag_value(rest, "--btc-sats")
                .ok_or("missing --btc-sats <u64>")?
                .parse()
                .map_err(|_| "invalid --btc-sats integer")?;
            let evm_amount_atomic: u128 = flag_value(rest, "--evm-amount")
                .ok_or("missing --evm-amount <u128>")?
                .parse()
                .map_err(|_| "invalid --evm-amount integer")?;
            let btc_locker_internal_pubkey = if let Some(pk_hex) = flag_value(rest, "--btc-internal-pubkey") {
                let raw = hex::decode(pk_hex.strip_prefix("0x").unwrap_or(&pk_hex))
                    .map_err(|e| format!("invalid --btc-internal-pubkey hex: {e}"))?;
                if raw.len() != 33 {
                    return Err("--btc-internal-pubkey must be 33 bytes (66 hex chars)".into());
                }
                let mut out = [0u8; 33];
                out.copy_from_slice(&raw);
                out
            } else {
                let x = parse_hex32(
                    &flag_value(rest, "--btc-internal-xonly")
                        .ok_or("missing --btc-internal-pubkey <66hex> or --btc-internal-xonly <64hex>")?,
                    "--btc-internal-xonly",
                )?;
                let mut out = [0u8; 33];
                out[0] = 0x02;
                out[1..33].copy_from_slice(&x);
                out
            };
            let btc_refund_xonly = parse_hex32(
                &flag_value(rest, "--btc-refund-xonly")
                    .ok_or("missing --btc-refund-xonly <64hex>")?,
                "--btc-refund-xonly",
            )?;
            let csv_btc_blocks: u32 = match flag_value(rest, "--csv-blocks") {
                Some(s) => s.parse().map_err(|_| "invalid --csv-blocks integer")?,
                None => DEFAULT_BTC_EVM_CSV_BLOCKS,
            };
            let btc_network = parse_btc_net(flag_value(rest, "--network").as_deref())?;
            // No fallback clock: a broken local SystemTime must fail
            // closed, never silently plan timelocks from a constant.
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .map_err(|e| {
                    format!("local wall-clock is mandatory for btc-evm-plan but SystemTime is unavailable ({e}); refusing to plan timelocks from a fallback constant")
                })?;
            let (t0_unix, t1_unix) = btc_evm_timelocks_for(chain, csv_btc_blocks, now_unix);

            let mut t_seed = [0u8; 32];
            let mut r_seed = [0u8; 32];
            let mut a_seed = [0u8; 32];
            let mut q_nonce = [0u8; 32];
            fill_os_random(&mut t_seed);
            fill_os_random(&mut r_seed);
            fill_os_random(&mut a_seed);
            fill_os_random(&mut q_nonce);
            let mut t_sk = Scalar::from_be_bytes_mod_n(&t_seed);
            let mut r_sk = Scalar::from_be_bytes_mod_n(&r_seed);
            let mut a_sk = Scalar::from_be_bytes_mod_n(&a_seed);
            scrub_bytes(&mut t_seed);
            scrub_bytes(&mut r_seed);
            scrub_bytes(&mut a_seed);
            let t_pt = mul_g_ct(t_sk);
            let r_pt = mul_g_ct(r_sk);
            let default_taker_pk = mul_g_ct(a_sk).to_compressed_bytes();
            t_sk.zeroize();
            r_sk.zeroize();
            a_sk.zeroize();

            let btc_taker_claim_pubkey = if let Some(pk_hex) = flag_value(rest, "--btc-taker-pubkey") {
                let raw = hex::decode(pk_hex.strip_prefix("0x").unwrap_or(&pk_hex))
                    .map_err(|e| format!("invalid --btc-taker-pubkey hex: {e}"))?;
                if raw.len() != 33 {
                    return Err("--btc-taker-pubkey must be 33 bytes (66 hex chars)".into());
                }
                let mut out = [0u8; 33];
                out.copy_from_slice(&raw);
                out
            } else {
                default_taker_pk
            };

            let terms = BtcEvmSwapTerms {
                btc_network,
                evm_chain_id: chain_id,
                escrow,
                evm_asset,
                btc_amount_sats,
                evm_amount_atomic,
                csv_btc_blocks,
                evm_depositor: depositor,
                evm_recipient: recipient,
                btc_locker_internal_pubkey,
                btc_taker_claim_pubkey,
                btc_locker_refund_xonly: btc_refund_xonly,
                t0_unix,
                t1_unix,
                quote_nonce: q_nonce,
            };
            let allow_custom_erc20 = rest.iter().any(|a| a == "--allow-custom-erc20");
            if chain.mainnet
                && evm_asset != [0u8; 20]
                && mastercoin_swap::adapter::evm::canonical_evm_asset(chain_id, &evm_asset).is_none()
                && !allow_custom_erc20
            {
                return Err(format!(
                    "mastercoin-preflight REFUSE_TO_SIGN: asset 0x{} is not a pinned canonical mainnet USDT/USDC/ETH on chain_id {chain_id} (pass --allow-custom-erc20 only after manual contract audit)",
                    hex::encode(&evm_asset)
                ));
            }
            let bundle = derive_btc_evm_lock_bundle(&terms, t_pt, r_pt)
                .map_err(|e| e.to_string())?;
            if let Some(evm_rpc_url) = flag_value(rest, "--evm-rpc") {
                let socks5 = flag_value(rest, "--socks5");
                let mut adapter = mastercoin_swap::adapter::evm::EvmAdapter::new(
                    chain_id,
                    evm_rpc_url,
                    escrow,
                )
                .map_err(|e| e.to_string())?;
                if let Some(px) = socks5 {
                    adapter = adapter.with_socks5_proxy(px);
                }
                if let Some(pin_hex) = flag_value(rest, "--expected-code-hash") {
                    let pin = parse_hex32(
                        pin_hex.strip_prefix("0x").unwrap_or(&pin_hex),
                        "--expected-code-hash",
                    )?;
                    adapter = adapter.with_expected_escrow_code_hash(pin);
                }
                adapter.verify_escrow_bytecode("latest").map_err(|e| e.to_string())?;
                if evm_asset != [0u8; 20] {
                    adapter
                        .check_token_freeze_and_pause(
                            &evm_asset, &depositor, &recipient, &escrow, "latest",
                        )
                        .map_err(|e| e.to_string())?;
                }
            }
            println!(
                "{{\n  \"mode\": \"direct_1hop_secp256k1_musig2\",\n  \"dry_run_ephemeral_secrets_discarded\": true,\n  \"evm_chain_id\": {chain_id},\n  \"evm_chain_name\": \"{}\",\n  \"evm_asset\": \"0x{}\",\n  \"escrow\": \"0x{}\",\n  \"btc_amount_sats\": {btc_amount_sats},\n  \"evm_amount_atomic\": \"{evm_amount_atomic}\",\n  \"csv_btc_blocks\": {csv_btc_blocks},\n  \"evm_t0_unix\": {t0_unix},\n  \"evm_t1_unix\": {t1_unix},\n  \"min_remaining_to_t1_secs\": {},\n  \"btc_p2tr_address\": \"{}\",\n  \"btc_output_xonly\": \"{}\",\n  \"claim_commitment\": \"0x{}\",\n  \"refund_commitment\": \"0x{}\",\n  \"protocol_fee_msc\": 0\n}}",
                chain.name,
                hex::encode(&evm_asset),
                hex::encode(&escrow),
                bundle.min_remaining_to_t1_secs,
                cli_json_escape(&bundle.taproot_descriptor.address),
                hex::encode(&bundle.taproot_descriptor.output_xonly),
                hex::encode(&bundle.evm_params.claim_commitment),
                hex::encode(&bundle.evm_params.refund_commitment),
            );
            Ok(())
        }
        "maker-serve" => {
            let bind = flag_value(rest, "--bind").unwrap_or_else(|| "127.0.0.1:18800".to_string());
            let mut btc_sats: u64 = match flag_value(rest, "--btc-sats") {
                Some(s) => s.parse().map_err(|_| "invalid --btc-sats integer")?,
                None => 100_000,
            };
            let mut xmr_piconero: u64 = match flag_value(rest, "--xmr-piconero") {
                Some(s) => s.parse().map_err(|_| "invalid --xmr-piconero integer")?,
                None => 500_000_000_000,
            };
            let mut csv_blocks: u32 = match flag_value(rest, "--csv-blocks") {
                Some(s) => s.parse().map_err(|_| "invalid --csv-blocks integer")?,
                None => 144,
            };
            let mut btc_network = parse_btc_net(flag_value(rest, "--network").as_deref())?;
            let mut xmr_network = parse_xmr_net(flag_value(rest, "--xmr-network").as_deref())?;
            // Refuse new mainnet swaps until external audit. With
            // --recovery-only the daemon runs only to complete or
            // refund existing swaps and cannot open new ones.
            let recovery_only = rest.iter().any(|a| a == "--recovery-only");
            if !recovery_only {
                ensure_new_swap_networks_allowed(btc_network, xmr_network)
                    .map_err(|e| e.to_string())?;
            }
            let context = flag_value(rest, "--context")
                .unwrap_or_else(|| "mastercoin-swap:stage-d:v1".to_string());

            let journal_dir = flag_value(rest, "--journal-dir");
            // Recovery-only must serve the swaps that already exist, so
            // its keys, networks, and amounts come from the journal —
            // never from fresh randomness, which could not settle or
            // refund any of them. Fail closed when the journal holds no
            // funded maker swap with the secrets recovery needs. The
            // selected record only supplies daemon-level defaults: the
            // daemon restores every journaled swap with its own saved
            // terms and keys, so several swaps can be recovered at once
            // without mixing their amounts, fees, or destinations.
            let mut recovery_defaults: Option<mastercoin_swap::journal::SwapJournalRecord> =
                None;
            let mut live_refund_sk: Option<Scalar> = None;
            let (internal_sk, mut refund_sk, refund_xonly, view_sk_le, xmr_view_pk) =
                if recovery_only {
                    let dir = journal_dir.clone().ok_or(
                        "maker-serve --recovery-only requires --journal-dir <dir> holding the existing swaps to complete or refund",
                    )?;
                    let journal = SwapJournal::open(&dir).map_err(|e| e.to_string())?;
                    let records = journal.list().map_err(|e| e.to_string())?;
                    // Only swaps with funds already locked have anything
                    // to recover. An abandoned unfunded proposal must
                    // never win selection over a funded swap, and a
                    // journal with nothing funded fails closed.
                    let funded: Vec<_> = records
                        .iter()
                        .filter(|r| {
                            r.role == SwapRole::Maker
                                && !r.phase.is_terminal()
                                && (r.secrets.btc_internal_sk_be.is_some()
                                    || r.secrets.xmr_spend_share_le.is_some())
                                && (r.btc_funding_txid.is_some()
                                    || r.xmr_lock_txid.is_some()
                                    || r.shielded_swap
                                        .as_ref()
                                        .is_some_and(ShieldedJournalMeta::is_locked))
                        })
                        .collect();
                    let rec = funded.first().ok_or(
                        "maker-serve --recovery-only: journal contains no funded maker swap with persisted recovery secrets",
                    )?;
                    // One daemon serves one pair of connected nodes, so
                    // funded swaps on different networks cannot share a
                    // recovery process; refuse rather than strand some.
                    if funded.iter().any(|r| {
                        r.btc_network != rec.btc_network || r.xmr_network != rec.xmr_network
                    }) {
                        return Err(
                            "maker-serve --recovery-only: journal holds funded maker swaps on different BTC/XMR networks; recover each network separately"
                                .to_string(),
                        );
                    }
                    recovery_defaults = Some((**rec).clone());
                    if flag_value(rest, "--network").is_some() && btc_network != rec.btc_network {
                        return Err(format!(
                            "maker-serve --recovery-only: --network does not match the journaled swaps' BTC network {:?}",
                            rec.btc_network
                        ));
                    }
                    if flag_value(rest, "--xmr-network").is_some()
                        && xmr_network != rec.xmr_network
                    {
                        return Err(format!(
                            "maker-serve --recovery-only: --xmr-network does not match the journaled swaps' XMR network {:?}",
                            rec.xmr_network
                        ));
                    }
                    btc_network = rec.btc_network;
                    xmr_network = rec.xmr_network;
                    btc_sats = rec.btc_amount_sats;
                    xmr_piconero = rec.xmr_amount_piconero;
                    csv_blocks = rec.csv_refund_blocks;
                    let internal_sk = match funded
                        .iter()
                        .find_map(|r| r.secrets.btc_internal_sk_be)
                    {
                        Some(sk_be) => Scalar::from_be_bytes_mod_n(&sk_be),
                        None => {
                            let mut seed = [0u8; 32];
                            fill_os_random(&mut seed);
                            let s = Scalar::from_be_bytes_mod_n(&seed);
                            scrub_bytes(&mut seed);
                            if s.is_zero() {
                                Scalar::ONE
                            } else {
                                s
                            }
                        }
                    };
                    let mut first_valid_refund: Option<(Scalar, [u8; 32])> = None;
                    for r in &funded {
                        if let Some(sk_be) = r.secrets.btc_refund_sk_be {
                            let sk = Scalar::from_be_bytes_mod_n(&sk_be);
                            let xonly = mul_g_ct(sk).x_only_bytes();
                            if xonly != r.btc_refund_xonly {
                                return Err(
                                    "maker-serve --recovery-only: persisted refund secret does not match the journaled refund key"
                                        .to_string(),
                                );
                            }
                            if first_valid_refund.is_none() {
                                first_valid_refund = Some((sk, xonly));
                            }
                        }
                    }
                    let (refund_sk, refund_xonly) = match first_valid_refund {
                        Some((sk, xonly)) => {
                            live_refund_sk = Some(sk);
                            (sk, xonly)
                        }
                        None => {
                            let mut seed = [0u8; 32];
                            fill_os_random(&mut seed);
                            let sk = Scalar::from_be_bytes_mod_n(&seed);
                            scrub_bytes(&mut seed);
                            let sk = if sk.is_zero() { Scalar::ONE } else { sk };
                            (sk, mul_g_ct(sk).x_only_bytes())
                        }
                    };
                    // The master view secret is never journaled; the
                    // daemon recovers each swap's per-swap view secret
                    // from its journal record instead.
                    (
                        internal_sk,
                        refund_sk,
                        refund_xonly,
                        None,
                        rec.xmr_lock_view_pk,
                    )
                } else {
                    let mut seed1 = [0u8; 32];
                    let mut seed2 = [0u8; 32];
                    let mut seed3 = [0u8; 32];
                    fill_os_random(&mut seed1);
                    fill_os_random(&mut seed2);
                    fill_os_random(&mut seed3);
                    let internal_sk = Scalar::from_be_bytes_mod_n(&seed1);
                    let refund_sk = Scalar::from_be_bytes_mod_n(&seed2);
                    let refund_xonly = mul_g_ct(refund_sk).x_only_bytes();
                    let view_sk_scalar = ed_reduce_mod_l(U256::from_be_bytes(&seed3));
                    let view_sk_le = view_sk_scalar.to_le_bytes();
                    let xmr_view_pk = ed_point_to_bytes(ed_mul_g_ct(view_sk_scalar));
                    for buf in [&mut seed1, &mut seed2, &mut seed3] {
                        scrub_bytes(buf);
                    }
                    live_refund_sk = Some(refund_sk);
                    (internal_sk, refund_sk, refund_xonly, Some(view_sk_le), xmr_view_pk)
                };
            let btc_rpc_ep = flag_value(rest, "--btc-rpc");
            let xmr_rpc_ep = flag_value(rest, "--xmr-rpc");
            let socks5 = flag_value(rest, "--socks5");
            // In recovery-only mode, saved per-swap values are the
            // defaults whenever a flag is omitted for fee/confirmation
            // floors. Never promote one swap's `xmr_claim_dest_address`
            // into a daemon-wide fallback or payouts bleed across swaps!
            let xmr_claim_dest = flag_value(rest, "--xmr-claim-dest");
            let btc_min_confs: u64 = match flag_value(rest, "--btc-min-confs") {
                Some(s) => s.parse().map_err(|_| "invalid --btc-min-confs integer")?,
                None => recovery_defaults
                    .as_ref()
                    .map(|r| r.btc_min_confs)
                    .unwrap_or(DEFAULT_BTC_SWEEP_MIN_CONFS),
            };
            let xmr_min_confs: u64 = match flag_value(rest, "--xmr-min-confs") {
                Some(s) => s.parse().map_err(|_| "invalid --xmr-min-confs integer")?,
                None => recovery_defaults
                    .as_ref()
                    .map(|r| r.xmr_min_confs)
                    .unwrap_or(10),
            };

            let btc_fee_sats: u64 = match flag_value(rest, "--btc-fee-sats") {
                Some(s) => s.parse().map_err(|_| "invalid --btc-fee-sats integer")?,
                None => recovery_defaults
                    .as_ref()
                    .map(|r| r.btc_fee_sats)
                    .unwrap_or(500),
            };

            let omni_pid_opt: Option<u32> = match flag_value(rest, "--omni-property-id") {
                Some(s) => Some(s.parse().map_err(|_| "invalid --omni-property-id integer")?),
                None => None,
            };
            let omni_amt_opt: Option<u64> = match flag_value(rest, "--omni-amount") {
                Some(s) => Some(s.parse().map_err(|_| "invalid --omni-amount integer")?),
                None => None,
            };
            let shielded_pool_opt = flag_value(rest, "--shielded-pool");

            let (asset_mode, maker_shielded_wallet) = if let Some(pool_addr) = shielded_pool_opt {
                if omni_pid_opt.is_some() || omni_amt_opt.is_some() {
                    return Err("cannot combine --shielded-pool with --omni-property-id".into());
                }
                if xmr_rpc_ep.is_none() {
                    return Err(
                        "shielded maker-serve requires --xmr-rpc <host:port> so Maker verifies confirmed XMR funding before locking shielded funds"
                            .into(),
                    );
                }
                let asset_id: u32 = flag_value(rest, "--shielded-asset-id")
                    .ok_or("missing --shielded-asset-id <u32> (0=sBTC, 1=sMSC, 31=sUSDT, ...)")?
                    .parse()
                    .map_err(|_| "invalid --shielded-asset-id integer")?;
                let shielded_amount: u64 = flag_value(rest, "--shielded-amount")
                    .ok_or("missing --shielded-amount <u64>")?
                    .parse()
                    .map_err(|_| "invalid --shielded-amount integer")?;
                let refund_epoch_delta: u32 = match flag_value(rest, "--shielded-refund-epochs") {
                    Some(s) => s.parse().map_err(|_| "invalid --shielded-refund-epochs integer")?,
                    None => 4,
                };
                let mut w_seed = load_seed_from_flags(
                    rest,
                    "--shielded-seed-file",
                    "--shielded-seed-env",
                    "--shielded-seed-hex",
                    "shielded maker wallet",
                )?;
                let mut wallet = ShieldedWallet::from_seed(&w_seed, pool_addr.clone())
                    .with_network(shielded_network_for_btc(btc_network));
                scrub_bytes(&mut w_seed);
                if let Some(ref px) = socks5 {
                    wallet = wallet.with_socks5_proxy(px.clone());
                }
                (
                    SwapAssetMode::ShieldedPool {
                        pool_addr,
                        asset_id,
                        shielded_amount,
                        refund_epoch_delta,
                    },
                    Some(Arc::new(Mutex::new(wallet))),
                )
            } else if let Some(property_id) = omni_pid_opt {
                let property_amount = omni_amt_opt
                    .ok_or("missing --omni-amount <u64> when --omni-property-id is set")?;
                (
                    SwapAssetMode::L1Omni {
                        property_id,
                        property_amount,
                    },
                    None,
                )
            } else if let Some(meta) = recovery_defaults
                .as_ref()
                .and_then(|r| r.shielded_swap.as_ref())
            {
                // Recovery of a shielded swap whose pool flags were not
                // re-supplied: serve it from its saved metadata. No
                // wallet is attached, so no new shielded lock can be
                // opened; settlement reads the pool directly.
                (
                    SwapAssetMode::ShieldedPool {
                        pool_addr: meta.pool_addr.clone(),
                        asset_id: meta.asset_id,
                        shielded_amount: meta.shielded_amount,
                        refund_epoch_delta: 0,
                    },
                    None,
                )
            } else if let Some(om) = recovery_defaults
                .as_ref()
                .and_then(|r| r.omni_property.as_ref())
            {
                (
                    SwapAssetMode::L1Omni {
                        property_id: om.property_id,
                        property_amount: om.property_amount,
                    },
                    None,
                )
            } else {
                (SwapAssetMode::L1Btc, None)
            };

            // Operator authentication is mandatory for maker-serve and
            // is loaded from a file or the environment, never argv.
            let mut operator_token = load_operator_token(rest, true)?.ok_or(
                "maker-serve requires an operator API token (64 hex chars): set MASTERCOIN_SWAP_OPERATOR_TOKEN or pass --operator-token-file <path> / --operator-token-env <VAR>",
            )?;
            let operator_token_hash =
                maker_operator_token_hash(&operator_token).map_err(|e| e.to_string());
            unsafe {
                scrub_bytes(operator_token.as_bytes_mut());
            }
            let operator_token_hash = operator_token_hash?;

            let cfg = MakerConfig {
                internal_sk,
                refund_xonly,
                xmr_view_pk,
                // Conveyed to the taker in the propose response so it can sweep
                // an XMR refund after a maker abort; never logged.
                xmr_lock_view_sk_le: view_sk_le,
                btc_network,
                xmr_network,
                btc_amount_sats: btc_sats,
                xmr_amount_piconero: xmr_piconero,
                csv_refund_blocks: csv_blocks,
                context,
                operator_token_hash: Some(operator_token_hash),
            };

            let live_opt = if journal_dir.is_some() || btc_rpc_ep.is_some() || xmr_rpc_ep.is_some() {
                let journal = match journal_dir {
                    Some(dir) => Some(SwapJournal::open(&dir).map_err(|e| e.to_string())?),
                    None => None,
                };
                let btc_rpc = btc_rpc_ep.map(|ep| {
                    let mut c = BitcoinRpcClient::new(ep);
                    if let Some(auth) = flag_value(rest, "--btc-auth") {
                        if let Some((u, p)) = auth.split_once(':') {
                            c = c.with_basic_auth(u, p);
                        }
                    }
                    if let Some(ref px) = socks5 {
                        c = c.with_socks5_proxy(px.clone());
                    }
                    c
                });
                let xmr_rpc = xmr_rpc_ep.map(|ep| {
                    let mut c = MoneroWalletRpcClient::new(ep);
                    if let Some(auth) = flag_value(rest, "--xmr-auth") {
                        if let Some((u, p)) = auth.split_once(':') {
                            c = c.with_basic_auth(u, p);
                        }
                    }
                    if let Some(ref px) = socks5 {
                        c = c.with_socks5_proxy(px.clone());
                    }
                    c
                });
                Some(MakerLiveBackend {
                    journal,
                    btc_rpc,
                    xmr_rpc,
                    refund_sk: live_refund_sk,
                    xmr_view_sk_le: view_sk_le,
                    xmr_claim_dest_address: xmr_claim_dest,
                    btc_min_confs,
                    xmr_min_confs,
                    btc_fee_sats,
                })
            } else {
                refund_sk.zeroize();
                if let Some(sk) = live_refund_sk.as_mut() {
                    sk.zeroize();
                }
                None
            };

            let server = if recovery_only {
                MakerSwapServer::start_recovery_only(
                    &bind,
                    cfg,
                    asset_mode,
                    live_opt,
                    maker_shielded_wallet,
                )
            } else {
                MakerSwapServer::start_with_mode(
                    &bind,
                    cfg,
                    asset_mode,
                    live_opt,
                    maker_shielded_wallet,
                )
            }
            .map_err(|e| e.to_string())?;            println!(
                "{{\"status\":\"listening\",\"bind\":\"{}\",\"protocol_fee_msc\":0}}",
                cli_json_escape(&server.bind_addr)
            );
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        }
        "quote" => {
            let maker = flag_value(rest, "--maker").ok_or("missing --maker <host:port>")?;
            let socks5 = flag_value(rest, "--socks5");
            let mut client = TakerSwapClient::new(maker.clone());
            if let Some(ref proxy) = socks5 {
                client = client.with_socks5_proxy(proxy.clone());
            }
            let quote = client.fetch_quote().map_err(|e| e.to_string())?;
            let btc_net_s = match quote.btc_network {
                TaprootNetwork::Mainnet => "mainnet",
                TaprootNetwork::Testnet => "testnet",
                TaprootNetwork::Signet => "signet",
                TaprootNetwork::Regtest => "regtest",
            };
            let xmr_net_s = match quote.xmr_network {
                MoneroNetwork::Mainnet => "mainnet",
                MoneroNetwork::Testnet => "testnet",
                MoneroNetwork::Stagenet => "stagenet",
            };
            let mode_extra = match &quote.asset_mode {
                SwapAssetMode::L1Btc => "  \"asset_mode\": \"l1_btc\",\n".to_string(),
                SwapAssetMode::L1Omni {
                    property_id,
                    property_amount,
                } => format!(
                    "  \"asset_mode\": \"l1_omni\",\n  \"omni_property_id\": {property_id},\n  \"omni_property_amount\": {property_amount},\n"
                ),
                SwapAssetMode::ShieldedPool {
                    pool_addr,
                    asset_id,
                    shielded_amount,
                    refund_epoch_delta,
                } => format!(
                    "  \"asset_mode\": \"shielded\",\n  \"shielded_pool_addr\": \"{}\",\n  \"shielded_asset_id\": {asset_id},\n  \"shielded_asset_symbol\": \"{}\",\n  \"shielded_amount\": {shielded_amount},\n  \"shielded_refund_epoch_delta\": {refund_epoch_delta},\n",
                    cli_json_escape(pool_addr),
                    shielded_asset_symbol(*asset_id),
                ),
            };
            println!(
                "{{\n  \"maker\": \"{}\",\n  \"tor_routed\": {},\n{mode_extra}  \"btc_network\": \"{btc_net_s}\",\n  \"xmr_network\": \"{xmr_net_s}\",\n  \"btc_amount_sats\": {},\n  \"xmr_amount_piconero\": {},\n  \"csv_refund_blocks\": {},\n  \"protocol_fee_msc\": 0,\n  \"context\": \"{}\"\n}}",
                cli_json_escape(&maker),
                socks5.is_some(),
                quote.btc_amount_sats,
                quote.xmr_amount_piconero,
                quote.csv_refund_blocks,
                cli_json_escape(&quote.context),
            );
            Ok(())
        }
        "taker-swap" => {
            let maker = flag_value(rest, "--maker").ok_or("missing --maker <host:port>")?;
            let socks5 = flag_value(rest, "--socks5");
            let mut client = TakerSwapClient::new(maker);
            if let Some(ref proxy) = socks5 {
                client = client.with_socks5_proxy(proxy.clone());
            }
            // Optional operator credential for operator-run flows that
            // prepare/broadcast maker BTC funding; per-swap participant
            // tokens are handled automatically by the client. Loaded
            // from a file or the environment, never from argv values.
            if let Some(mut operator_token) = load_operator_token(rest, false)? {
                client = client.with_operator_token(operator_token.clone());
                unsafe {
                    scrub_bytes(operator_token.as_bytes_mut());
                }
            }
            let preview_quote = client.fetch_quote().map_err(|e| e.to_string())?;
            // Refuse new mainnet swaps until external audit.
            ensure_new_swap_networks_allowed(
                preview_quote.btc_network,
                preview_quote.xmr_network,
            )
            .map_err(|e| e.to_string())?;
            if let SwapAssetMode::ShieldedPool { .. } = preview_quote.asset_mode {
                // Fail closed unless Taker explicitly pins their trusted `--shielded-pool` + `--expected-pool-id`
                // AND supplies a persistent wallet seed (never generating an unsaved ephemeral seed!).
                let trusted_pool_addr = flag_value(rest, "--shielded-pool").ok_or(
                    "shielded taker-swap requires --shielded-pool <host:port> (never trusting Maker-supplied pool URLs)",
                )?;
                let expected_pool_hex = flag_value(rest, "--expected-pool-id").ok_or(
                    "shielded taker-swap requires --expected-pool-id <64hex> to prevent fake-pool substitution",
                )?;
                let expected_pool_id = parse_hex32(&expected_pool_hex, "--expected-pool-id")?;
                let mut w_seed = load_seed_from_flags(
                    rest,
                    "--shielded-seed-file",
                    "--shielded-seed-env",
                    "--shielded-seed-hex",
                    "shielded taker wallet (persistent seed required so claimed funds are never burned)",
                )?;
                let sub_acct: Option<u32> = match flag_value(rest, "--subaddress-account") {
                    Some(s) => Some(s.parse().map_err(|_| "invalid --subaddress-account integer")?),
                    None => None,
                };
                let mut wallet = ShieldedWallet::from_seed(&w_seed, trusted_pool_addr)
                    .with_network(shielded_network_for_btc(preview_quote.btc_network));
                scrub_bytes(&mut w_seed);
                if let Some(ref px) = socks5 {
                    wallet = wallet.with_socks5_proxy(px.clone());
                }
                let taker_xmr_rpc = flag_value(rest, "--xmr-rpc").map(|ep| {
                    let mut c = MoneroWalletRpcClient::new(ep);
                    if let Some(auth) = flag_value(rest, "--xmr-auth") {
                        if let Some((u, p)) = auth.split_once(':') {
                            c = c.with_basic_auth(u, p);
                        }
                    }
                    if let Some(ref px) = socks5 {
                        c = c.with_socks5_proxy(px.clone());
                    }
                    c
                });
                let (quote, proposal, lock_resp, settlement) = client
                    .execute_shielded_negotiation(
                        Arc::new(Mutex::new(wallet)),
                        expected_pool_id,
                        taker_xmr_rpc.as_ref(),
                        sub_acct,
                    )
                    .map_err(|e| e.to_string())?;
                println!(
                    "{{\n  \"asset_mode\": \"shielded\",\n  \"status\": \"{}\",\n  \"proposal_id\": \"{}\",\n  \"swap_id\": \"{}\",\n  \"shielded_pool_addr\": \"{}\",\n  \"expected_pool_id\": \"{}\",\n  \"shielded_asset_id\": {},\n  \"shielded_asset_symbol\": \"{}\",\n  \"shielded_amount\": {},\n  \"refund_epoch\": {},\n  \"xmr_lock_address\": \"{}\",\n  \"xmr_amount_piconero\": {},\n  \"cross_curve_secret_verified\": {}\n}}",
                    cli_json_escape(&settlement.status),
                    hex::encode(&proposal.proposal_id),
                    hex::encode(&lock_resp.shielded_swap_id),
                    cli_json_escape(&proposal.shielded_pool_addr),
                    hex::encode(&lock_resp.expected_pool_id),
                    proposal.shielded_asset_id,
                    shielded_asset_symbol(proposal.shielded_asset_id),
                    proposal.shielded_amount,
                    lock_resp.refund_epoch,
                    cli_json_escape(&proposal.xmr_lock_address),
                    quote.xmr_amount_piconero,
                    settlement.cross_curve_secret_verified
                );
                return Ok(());
            }

            let btc_rpc_opt = flag_value(rest, "--btc-rpc");
            let xmr_rpc_opt = flag_value(rest, "--xmr-rpc");
            let btc_claim_dest_opt = flag_value(rest, "--btc-claim-dest");
            let btc_claim_dest_spk_opt = flag_value(rest, "--btc-claim-dest-spk");
            let journal_dir_opt = flag_value(rest, "--journal-dir");

            let any_live_flag = btc_rpc_opt.is_some()
                || xmr_rpc_opt.is_some()
                || btc_claim_dest_opt.is_some()
                || btc_claim_dest_spk_opt.is_some()
                || journal_dir_opt.is_some();

            if any_live_flag {
                if !matches!(preview_quote.asset_mode, SwapAssetMode::L1Btc) {
                    return Err(
                        "live taker-swap RPC flags are currently supported for l1_btc quotes (use --shielded-pool for shielded quotes)"
                            .to_string(),
                    );
                }
                let btc_ep = btc_rpc_opt.ok_or(
                    "live BTC <-> XMR taker-swap requires --btc-rpc <host:port> (fail-closed: never falling back to dry-run)",
                )?;
                let xmr_ep = xmr_rpc_opt.ok_or(
                    "live BTC <-> XMR taker-swap requires --xmr-rpc <host:port>",
                )?;
                let journal_dir = journal_dir_opt.ok_or(
                    "live BTC <-> XMR taker-swap requires --journal-dir <dir> for crash-safe recovery",
                )?;
                let btc_claim_dest_spk = if let Some(addr_str) = btc_claim_dest_opt {
                    let parsed = WireAddress::parse(&addr_str)
                        .map_err(|e| format!("invalid --btc-claim-dest address '{addr_str}': {e}"))?;
                    let net_ok = matches!(
                        (preview_quote.btc_network, parsed.network),
                        (TaprootNetwork::Mainnet, WireNetwork::Mainnet)
                            | (TaprootNetwork::Testnet, WireNetwork::Testnet)
                            | (TaprootNetwork::Signet, WireNetwork::Testnet)
                            | (TaprootNetwork::Regtest, WireNetwork::Regtest)
                    );
                    if !net_ok {
                        return Err(format!(
                            "--btc-claim-dest address network ({:?}) does not match Maker quote btc_network ({:?})",
                            parsed.network, preview_quote.btc_network
                        ));
                    }
                    parsed.script_pubkey()
                } else if let Some(spk_hex) = btc_claim_dest_spk_opt {
                    hex::decode(&spk_hex)
                        .map_err(|e| format!("invalid --btc-claim-dest-spk hex: {e}"))?
                } else {
                    return Err(
                        "live BTC <-> XMR taker-swap requires --btc-claim-dest <btc_address> (or --btc-claim-dest-spk <hex>)"
                            .to_string(),
                    );
                };

                let mut btc_rpc = BitcoinRpcClient::new(btc_ep);
                if let Some(auth) = flag_value(rest, "--btc-auth") {
                    if let Some((u, p)) = auth.split_once(':') {
                        btc_rpc = btc_rpc.with_basic_auth(u, p);
                    }
                }
                if let Some(ref px) = socks5 {
                    btc_rpc = btc_rpc.with_socks5_proxy(px.clone());
                }

                let mut xmr_rpc = MoneroWalletRpcClient::new(xmr_ep);
                if let Some(auth) = flag_value(rest, "--xmr-auth") {
                    if let Some((u, p)) = auth.split_once(':') {
                        xmr_rpc = xmr_rpc.with_basic_auth(u, p);
                    }
                }
                if let Some(ref px) = socks5 {
                    xmr_rpc = xmr_rpc.with_socks5_proxy(px.clone());
                }

                let btc_min_confs: u64 = match flag_value(rest, "--btc-min-confs") {
                    Some(s) => s.parse().map_err(|_| "invalid --btc-min-confs integer")?,
                    None => 1,
                };
                let xmr_min_confs: u64 = match flag_value(rest, "--xmr-min-confs") {
                    Some(s) => s.parse().map_err(|_| "invalid --xmr-min-confs integer")?,
                    None => 10,
                };
                let btc_fee_sats: u64 = match flag_value(rest, "--fee-sats") {
                    Some(s) => s.parse().map_err(|_| "invalid --fee-sats integer")?,
                    None => 500,
                };
                let maker_refund_fee_sats: u64 = match flag_value(rest, "--maker-refund-fee-sats") {
                    Some(s) => s
                        .parse()
                        .map_err(|_| "invalid --maker-refund-fee-sats integer")?,
                    None => 500,
                };
                let poll_secs: u64 = match flag_value(rest, "--poll-secs") {
                    Some(s) => s.parse().map_err(|_| "invalid --poll-secs integer")?,
                    None => 2,
                };
                let timeout_secs: u64 = match flag_value(rest, "--timeout-secs") {
                    Some(s) => s.parse().map_err(|_| "invalid --timeout-secs integer")?,
                    None => 3_600,
                };
                let xmr_refund_dest_address = flag_value(rest, "--xmr-refund-dest");

                let journal = SwapJournal::open(&journal_dir).map_err(|e| e.to_string())?;
                let params = LiveBtcXmrTakerParams {
                    btc_rpc,
                    xmr_rpc,
                    journal,
                    btc_claim_dest_spk,
                    xmr_refund_dest_address,
                    btc_min_confs,
                    xmr_min_confs,
                    btc_fee_sats,
                    maker_refund_fee_sats,
                    poll_interval: Duration::from_secs(poll_secs.max(1)),
                    timeout: Duration::from_secs(timeout_secs.max(1)),
                };
                let outcome = client
                    .execute_live_btc_xmr_swap(&params)
                    .map_err(|e| e.to_string())?;
                println!(
                    "{{\n  \"mode\": \"live\",\n  \"asset_mode\": \"l1_btc\",\n  \"status\": \"btc_claimed\",\n  \"swap_id\": \"{}\",\n  \"btc_p2tr_address\": \"{}\",\n  \"xmr_lock_address\": \"{}\",\n  \"btc_amount_sats\": {},\n  \"xmr_amount_piconero\": {},\n  \"btc_funding_txid\": \"{}\",\n  \"btc_funding_vout\": {},\n  \"xmr_lock_txid\": \"{}\",\n  \"xmr_restore_height\": {},\n  \"btc_claim_txid\": \"{}\",\n  \"maker_notified\": {},\n  \"journal_dir\": \"{}\"\n}}",
                    hex::encode(&outcome.swap_id),
                    cli_json_escape(&outcome.btc_p2tr_address),
                    cli_json_escape(&outcome.xmr_lock_address),
                    outcome.btc_amount_sats,
                    outcome.xmr_amount_piconero,
                    cli_json_escape(&outcome.btc_funding_txid),
                    outcome.btc_funding_vout,
                    cli_json_escape(&outcome.xmr_lock_txid),
                    outcome.xmr_restore_height,
                    cli_json_escape(&outcome.btc_claim_txid),
                    outcome.maker_notified,
                    cli_json_escape(&journal_dir),
                );
                return Ok(());
            }

            let mut sh_seed = [0u8; 32];
            fill_os_random(&mut sh_seed);
            let sighash = sha256(&sh_seed);
            scrub_bytes(&mut sh_seed);
            let (quote, proposal, settlement) = client
                .execute_full_negotiation(sighash)
                .map_err(|e| e.to_string())?;
            let mode_extra = match quote.asset_mode {
                SwapAssetMode::L1Omni {
                    property_id,
                    property_amount,
                } => format!(
                    "  \"asset_mode\": \"l1_omni\",\n  \"omni_property_id\": {property_id},\n  \"omni_property_amount\": {property_amount},\n"
                ),
                _ => "  \"asset_mode\": \"l1_btc\",\n".to_string(),
            };
            println!(
                "{{\n  \"mode\": \"dry_run_negotiation\",\n{mode_extra}  \"status\": \"{}\",\n  \"swap_id\": \"{}\",\n  \"btc_p2tr_address\": \"{}\",\n  \"xmr_lock_address\": \"{}\",\n  \"btc_amount_sats\": {},\n  \"xmr_amount_piconero\": {},\n  \"cross_curve_secret_verified\": {}\n}}",
                cli_json_escape(&settlement.status),
                hex::encode(&proposal.swap_id),
                cli_json_escape(&proposal.btc_p2tr_address),
                cli_json_escape(&proposal.xmr_lock_address),
                quote.btc_amount_sats,
                quote.xmr_amount_piconero,
                settlement.cross_curve_secret_verified
            );
            Ok(())
        }
        "shielded-dex-swap" => {
            // Refuse new mainnet swaps until external audit — and only
            // mainnet ones: signet, regtest, and testnet behave exactly
            // as before. The shielded network is taken from `--network`
            // (default signet, like the other commands) and bound into
            // both wallets, whose HRP network the library gate checks
            // again before any pool traffic.
            let dex_btc_network = parse_btc_net(flag_value(rest, "--network").as_deref())?;
            if dex_btc_network == TaprootNetwork::Mainnet {
                return Err(format!(
                    "{NEW_MAINNET_SWAP_REFUSAL}: shielded-dex-swap opens a new live swap and --network is mainnet"
                ));
            }
            let dex_shielded_network = shielded_network_for_btc(dex_btc_network);
            let pool = flag_value(rest, "--pool").ok_or("missing --pool <host:port>")?;
            let maker_asset_id: u32 = flag_value(rest, "--maker-asset-id")
                .ok_or("missing --maker-asset-id <u32>")?
                .parse()
                .map_err(|_| "invalid --maker-asset-id integer")?;
            let maker_amount: u64 = flag_value(rest, "--maker-amount")
                .ok_or("missing --maker-amount <u64>")?
                .parse()
                .map_err(|_| "invalid --maker-amount integer")?;
            let taker_asset_id: u32 = flag_value(rest, "--taker-asset-id")
                .ok_or("missing --taker-asset-id <u32>")?
                .parse()
                .map_err(|_| "invalid --taker-asset-id integer")?;
            let taker_amount: u64 = flag_value(rest, "--taker-amount")
                .ok_or("missing --taker-amount <u64>")?
                .parse()
                .map_err(|_| "invalid --taker-amount integer")?;
            let batched = rest.iter().any(|a| a == "--batched");
            let socks5 = flag_value(rest, "--socks5");

            let mut m_seed = load_seed_from_flags(
                rest,
                "--maker-seed-file",
                "--maker-seed-env",
                "--maker-seed-hex",
                "DEX maker wallet",
            )?;
            let mut t_seed = load_seed_from_flags(
                rest,
                "--taker-seed-file",
                "--taker-seed-env",
                "--taker-seed-hex",
                "DEX taker wallet",
            )?;
            let mut maker_w = ShieldedWallet::from_seed(&m_seed, pool.clone())
                .with_network(dex_shielded_network);
            let mut taker_w =
                ShieldedWallet::from_seed(&t_seed, pool).with_network(dex_shielded_network);
            scrub_bytes(&mut m_seed);
            scrub_bytes(&mut t_seed);
            if let Some(ref px) = socks5 {
                maker_w = maker_w.with_socks5_proxy(px.clone());
                taker_w = taker_w.with_socks5_proxy(px.clone());
            }

            let (_, maker_sub) = maker_w.next_receiving_subaddress(0)?;
            let (_, taker_sub) = taker_w.next_receiving_subaddress(0)?;
            let digest = execute_2party_shielded_dex_swap(
                &mut maker_w,
                &ShieldedRecipient::Subaddress(maker_sub),
                maker_asset_id,
                maker_amount,
                &mut taker_w,
                &ShieldedRecipient::Subaddress(taker_sub),
                taker_asset_id,
                taker_amount,
                batched,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "{{\n  \"ok\": true,\n  \"tx_digest\": \"{}\",\n  \"maker_sent_asset\": \"{}\",\n  \"maker_sent_amount\": {},\n  \"taker_sent_asset\": \"{}\",\n  \"taker_sent_amount\": {},\n  \"batched\": {}\n}}",
                hex::encode(&digest),
                shielded_asset_symbol(maker_asset_id),
                maker_amount,
                shielded_asset_symbol(taker_asset_id),
                taker_amount,
                batched
            );
            Ok(())
        }        "resume" | "refund" => {
            let force_refund = cmd == "refund";
            let journal_dir = flag_value(rest, "--journal-dir")
                .ok_or("missing --journal-dir <dir>")?;
            let swap_id_hex = flag_value(rest, "--swap-id")
                .ok_or("missing --swap-id <64hex>")?;
            let swap_id = parse_hex32(&swap_id_hex, "--swap-id")?;
            let btc_ep = flag_value(rest, "--btc-rpc")
                .ok_or("missing --btc-rpc <host:port>")?;            let socks5 = flag_value(rest, "--socks5");

            let mut btc_rpc = BitcoinRpcClient::new(btc_ep);
            if let Some(auth) = flag_value(rest, "--btc-auth") {
                if let Some((u, p)) = auth.split_once(':') {
                    btc_rpc = btc_rpc.with_basic_auth(u, p);
                }
            }
            if let Some(ref px) = socks5 {
                btc_rpc = btc_rpc.with_socks5_proxy(px.clone());
            }

            let xmr_rpc = flag_value(rest, "--xmr-rpc").map(|ep| {
                let mut c = MoneroWalletRpcClient::new(ep);
                if let Some(auth) = flag_value(rest, "--xmr-auth") {
                    if let Some((u, p)) = auth.split_once(':') {
                        c = c.with_basic_auth(u, p);
                    }
                }
                if let Some(ref px) = socks5 {
                    c = c.with_socks5_proxy(px.clone());
                }
                c
            });

            let journal = SwapJournal::open(&journal_dir).map_err(|e| e.to_string())?;
            let updated = resume_swap_from_journal(
                &journal,
                &swap_id,
                &btc_rpc,
                xmr_rpc.as_ref(),
                force_refund,
                Duration::from_secs(2),
                Duration::from_secs(600),
            )
            .map_err(|e| e.to_string())?;
            println!(
                "{{\n  \"swap_id\": \"{}\",\n  \"phase\": \"{}\",\n  \"btc_claim_txid\": {},\n  \"btc_refund_txid\": {},\n  \"xmr_sweep_txid\": {}\n}}",
                hex::encode(&updated.swap_id),
                updated.phase.as_str(),
                updated.btc_claim_txid.as_deref().map(|s| format!("\"{}\"", cli_json_escape(s))).unwrap_or_else(|| "null".to_string()),
                updated.btc_refund_txid.as_deref().map(|s| format!("\"{}\"", cli_json_escape(s))).unwrap_or_else(|| "null".to_string()),
                updated.xmr_sweep_txid.as_deref().map(|s| format!("\"{}\"", cli_json_escape(s))).unwrap_or_else(|| "null".to_string()),            );
            Ok(())
        }
        "watchtower" => {
            let journal_dir = flag_value(rest, "--journal-dir")
                .ok_or("missing --journal-dir <dir>")?;
            let btc_ep = flag_value(rest, "--btc-rpc")
                .ok_or("missing --btc-rpc <host:port>")?;
            let socks5 = flag_value(rest, "--socks5");
            let interval_secs: u64 = match flag_value(rest, "--interval-secs") {
                Some(s) => s.parse().map_err(|_| "invalid --interval-secs integer")?,
                None => 30,
            };
            let warning_lead_blocks: u64 = match flag_value(rest, "--warning-blocks") {
                Some(s) => s.parse().map_err(|_| "invalid --warning-blocks integer")?,
                None => 12,
            };
            let once = rest.iter().any(|a| a == "--once");

            let mut btc_rpc = BitcoinRpcClient::new(btc_ep);
            if let Some(auth) = flag_value(rest, "--btc-auth") {
                if let Some((u, p)) = auth.split_once(':') {
                    btc_rpc = btc_rpc.with_basic_auth(u, p);
                }
            }
            if let Some(ref px) = socks5 {
                btc_rpc = btc_rpc.with_socks5_proxy(px.clone());
            }

            let xmr_rpc = flag_value(rest, "--xmr-rpc").map(|ep| {
                let mut c = MoneroWalletRpcClient::new(ep);
                if let Some(auth) = flag_value(rest, "--xmr-auth") {
                    if let Some((u, p)) = auth.split_once(':') {
                        c = c.with_basic_auth(u, p);
                    }
                }
                if let Some(ref px) = socks5 {
                    c = c.with_socks5_proxy(px.clone());
                }
                c
            });

            let journal = SwapJournal::open(&journal_dir).map_err(|e| e.to_string())?;
            let policy = WatchtowerPolicy {
                poll_interval: Duration::from_secs(interval_secs.max(1)),
                warning_lead_blocks,
                ..WatchtowerPolicy::default()
            };
            let wt = SwapWatchtower::new(
                journal,
                LiveWatchtowerBackend { btc_rpc, xmr_rpc },
                policy,
            );

            loop {
                let report = wt.sweep_once().map_err(|e| e.to_string())?;
                println!(
                    "{{\"btc_height\":{},\"total_records\":{},\"terminal_skipped\":{},\"claims_attempted\":{},\"refunds_triggered\":{},\"warnings_emitted\":{},\"errors\":{}}}",
                    report.btc_height,
                    report.total_records,
                    report.terminal_skipped,
                    report.claims_attempted,
                    report.refunds_triggered,
                    report.warnings_emitted,
                    report.errors
                );
                if once {
                    return Ok(());
                }
                thread::sleep(Duration::from_secs(interval_secs.max(1)));
            }
        }
        "list-swaps" => {
            let journal_dir = flag_value(rest, "--journal-dir")
                .ok_or("missing --journal-dir <dir>")?;
            let journal = SwapJournal::open(&journal_dir).map_err(|e| e.to_string())?;
            let recs = journal.list().map_err(|e| e.to_string())?;
            println!("[");
            for (idx, r) in recs.iter().enumerate() {
                let comma = if idx + 1 < recs.len() { "," } else { "" };
                println!(
                    "  {{\"swap_id\":\"{}\",\"role\":\"{}\",\"phase\":\"{}\",\"btc_p2tr_address\":\"{}\",\"xmr_lock_address\":\"{}\"}}{}",
                    hex::encode(&r.swap_id),
                    r.role.as_str(),
                    r.phase.as_str(),
                    cli_json_escape(&r.btc_p2tr_address),
                    cli_json_escape(&r.xmr_lock_address),                    comma
                );
            }
            println!("]");
            Ok(())
        }
        "privacy-check" => {
            let Some(proxy) = flag_value(rest, "--socks5") else {
                return Err("privacy-check requires --socks5 <host:port>".to_string());
            };
            let probe = mastercoin_swap::btc_rpc::probe_socks5(&proxy, 5_000);
            // Fail-closed check: an .onion target with no proxy must be
            // refused locally, before any DNS resolution is attempted.
            let onion_fail_closed = match mastercoin_swap::btc_rpc::connect_tcp_or_socks5(
                "privacycheck.onion:8332",
                None,
                500,
            ) {
                Err(e) => format!("{e}").contains(".onion"),
                Ok(_) => false,
            };
            let isolation_ready = probe.reachable && probe.rfc1929_supported;
            println!(
                "{{\"socks5_proxy\":\"{}\",\"reachable\":{},\"no_auth_supported\":{},\"rfc1929_supported\":{},\"stream_isolation_ready\":{},\"onion_fail_closed\":{},\"error\":{}}}",
                proxy,
                probe.reachable,
                probe.no_auth_supported,
                probe.rfc1929_supported,
                isolation_ready,
                onion_fail_closed,
                match &probe.error {
                    Some(e) => format!("\"{}\"", json_escape(e)),
                    None => "null".to_string(),
                }
            );
            if probe.reachable {
                Ok(())
            } else {
                Err(format!(
                    "SOCKS5 proxy {proxy} unreachable: {}",
                    probe.error.unwrap_or_else(|| "unknown error".to_string())
                ))
            }
        }
        "private-link-gen" => {
            let endpoint = flag_value(rest, "--endpoint")
                .ok_or("missing --endpoint <56char.onion:port|127.0.0.1:port>")?;
            let network = flag_value(rest, "--network").unwrap_or_else(|| "mainnet".to_string());
            let mode = flag_value(rest, "--mode").unwrap_or_else(|| "tor-strict".to_string());
            let caps_csv = flag_value(rest, "--caps")
                .unwrap_or_else(|| "clearinghouse,swap,private-transfer".to_string());
            let capabilities: Vec<String> = if caps_csv.is_empty() {
                Vec::new()
            } else {
                caps_csv.split(',').map(|s| s.trim().to_string()).collect()
            };

            let sk = if let Some(key_file) = flag_value(rest, "--key-file") {
                load_or_create_identity_key(Path::new(&key_file)).map_err(|e| e.to_string())?
            } else {
                let mut seed = [0u8; 32];
                fill_os_random(&mut seed);
                let s = Scalar::from_be_bytes_mod_n(&seed);
                scrub_bytes(&mut seed);
                if s.is_zero() {
                    Scalar::ONE
                } else {
                    s
                }
            };
            let peer_xonly_pk = xonly_pubkey_from_scalar(sk).map_err(|e| e.to_string())?;
            let link = MastercoinConnectLink {
                endpoint,
                peer_xonly_pk,
                network,
                capabilities,
                mode,
            };
            let uri = link.to_uri().map_err(|e| e.to_string())?;
            println!(
                "{{\n  \"uri\": \"{}\",\n  \"endpoint\": \"{}\",\n  \"peer_xonly_pk\": \"{}\",\n  \"network\": \"{}\",\n  \"mode\": \"{}\"\n}}",
                cli_json_escape(&uri),
                cli_json_escape(&link.endpoint),
                hex::encode(&link.peer_xonly_pk),
                cli_json_escape(&link.network),
                cli_json_escape(&link.mode),
            );
            Ok(())
        }
        "private-link-verify" => {
            let uri = flag_value(rest, "--uri").ok_or("missing --uri <mastercoin://link?...>")?;
            let socks5 = flag_value(rest, "--socks5").unwrap_or_else(|| "127.0.0.1:9050".to_string());
            let link = MastercoinConnectLink::parse_uri(&uri).map_err(|e| e.to_string())?;
            let policy = if link.mode == "tor-strict" {
                PrivacyTransportPolicy::tor_strict(socks5)
            } else {
                PrivacyTransportPolicy::LoopbackOnly
            };
            let route = policy.resolve_route(&link.endpoint).map_err(|e| e.to_string())?;
            println!(
                "{{\n  \"valid\": true,\n  \"endpoint\": \"{}\",\n  \"peer_xonly_pk\": \"{}\",\n  \"network\": \"{}\",\n  \"mode\": \"{}\",\n  \"socks5_route\": {}\n}}",
                cli_json_escape(&link.endpoint),
                hex::encode(&link.peer_xonly_pk),
                cli_json_escape(&link.network),
                cli_json_escape(&link.mode),
                route
                    .map(|p| format!("\"{}\"", cli_json_escape(p)))
                    .unwrap_or_else(|| "null".to_string()),
            );
            Ok(())
        }
        "private-link-serve" => {
            let bind = flag_value(rest, "--bind").unwrap_or_else(|| "127.0.0.1:18900".to_string());
            let upstream = flag_value(rest, "--upstream-http")
                .ok_or("missing --upstream-http <127.0.0.1:port>")?;
            let advertised = flag_value(rest, "--advertised-endpoint");
            let network = flag_value(rest, "--network").unwrap_or_else(|| "mainnet".to_string());
            let mode = flag_value(rest, "--mode").unwrap_or_else(|| {
                if advertised.is_some() {
                    "tor-strict".to_string()
                } else {
                    "loopback-only".to_string()
                }
            });
            let caps_csv = flag_value(rest, "--caps")
                .unwrap_or_else(|| "clearinghouse,swap,private-transfer".to_string());
            let capabilities: Vec<String> = if caps_csv.is_empty() {
                Vec::new()
            } else {
                caps_csv.split(',').map(|s| s.trim().to_string()).collect()
            };

            let sk = if let Some(key_file) = flag_value(rest, "--key-file") {
                load_or_create_identity_key(Path::new(&key_file)).map_err(|e| e.to_string())?
            } else {
                let mut seed = [0u8; 32];
                fill_os_random(&mut seed);
                let s = Scalar::from_be_bytes_mod_n(&seed);
                scrub_bytes(&mut seed);
                if s.is_zero() {
                    Scalar::ONE
                } else {
                    s
                }
            };

            let server = PrivateLinkServer::start_loopback_http_tunnel(
                &bind,
                sk,
                upstream.clone(),
                network,
                capabilities,
                mode,
                advertised,
            )
            .map_err(|e| e.to_string())?;
            let uri = server.connect_link.to_uri().map_err(|e| e.to_string())?;
            println!(
                "{{\"status\":\"listening\",\"bind\":\"{}\",\"upstream_http\":\"{}\",\"uri\":\"{}\"}}",
                cli_json_escape(&server.bind_addr),
                cli_json_escape(&upstream),
                cli_json_escape(&uri),
            );
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        }
        "private-link-call" => {
            let uri = flag_value(rest, "--uri").ok_or("missing --uri <mastercoin://link?...>")?;
            let method = flag_value(rest, "--method").unwrap_or_else(|| "GET".to_string());
            let path = flag_value(rest, "--path").ok_or("missing --path </quote|/v1/route|...>")?;
            let body = flag_value(rest, "--body").unwrap_or_default();
            let socks5 = flag_value(rest, "--socks5").unwrap_or_else(|| "127.0.0.1:9050".to_string());

            let parsed = MastercoinConnectLink::parse_uri(&uri).map_err(|e| e.to_string())?;
            let policy = if parsed.mode == "tor-strict" {
                PrivacyTransportPolicy::tor_strict(socks5)
            } else {
                PrivacyTransportPolicy::LoopbackOnly
            };
            let client = PrivateLinkClient::from_uri(&uri, policy).map_err(|e| e.to_string())?;
            let resp = client
                .call_http(&method, &path, body.as_bytes())
                .map_err(|e| e.to_string())?;
            let body_text = String::from_utf8_lossy(&resp.body);
            println!(
                "{{\"status\":{},\"body\":\"{}\"}}",
                resp.status,
                cli_json_escape(&body_text),
            );
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}'. Run with --help.")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
