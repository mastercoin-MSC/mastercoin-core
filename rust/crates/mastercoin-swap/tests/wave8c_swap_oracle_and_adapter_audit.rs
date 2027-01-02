//! Wave 8C Adversarial Security Audit Regression Suite (`mastercoin-swap`).
//!
//! Live exploit reproductions:
//! 1. CRITICAL F-01: `POST /swap/propose` signing-oracle BTC theft —
//!    - Replaying `(t_secp, t_ed)` with a second `claim_sighash` is refused with 409 Conflict.
//!    - On a live daemon (`st.live.is_some()`, including without `--btc-rpc`), passing any raw BIP-341
//!      `claim_sighash` != `SHA256("Mastercoin:LivePropose:v1" || t_secp || t_ed)` is refused
//!      with 400 Bad Request, blocking pre-XMR BIP-341 signature extraction completely.
//! 2. HIGH DLEQ: `map_secp_adaptor_secret_to_ed_scalar` fails closed (`None`) on mid-range
//!    secp256k1 scalars instead of silently reducing modulo `ED_L` (wrong-curve corruption).
//! 3. CRITICAL F-04: `EvmAdapter::validate_params` enforces `MAINNET_CLAIM_WINDOW_SECS` on
//!    mainnet chains (blocks 300s claim-window downgrade), and `verify_lock_finalized` rejects
//!    paused tokens, EIP-1167 proxies, and underfunded escrows.
//! 4. CRITICAL F-05: `SolanaAdapter::validate_params` rejects Ed25519 torsion / low-order points;
//!    `verify_ed25519_secret_matches_pk` rejects non-canonical scalars `>= ED_L`;
//!    `verify_lock_finalized` rejects System-Program-owned spoofed escrow accounts.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_shielded::wallet_daemon::ShieldedWallet;
use mastercoin_swap::adapter::evm::{
    commitment_from_secp_point, EvmAdapter, EvmLockHandle, EvmLockParams, MAINNET_CLAIM_WINDOW_SECS,
};
use mastercoin_swap::adapter::evm_rpc::{abi_selector, compute_evm_swap_id, EvmSwapTuple};
use mastercoin_swap::adapter::solana::{
    base64_encode, compute_solana_swap_id, derive_solana_escrow_pda,
    verify_ed25519_secret_matches_pk, SolanaAdapter, SolanaCluster, SolanaEscrowAccount,
    SolanaEscrowStage, SolanaLockHandle, SolanaLockParams,
};
use mastercoin_swap::adapter::CounterpartySettlementAdapter;
use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::daemon::{
    compute_swap_id, maker_operator_token_hash, MakerConfig, MakerLiveBackend, MakerSwapServer,
    SwapAssetMode, TakerSwapClient,
};
use mastercoin_swap::dleq::{
    ed_reduce_mod_l, generate_adaptor_secret, map_secp_adaptor_secret_to_ed_scalar,
    prove_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS, ED_L, U256,
};
use mastercoin_swap::journal::SwapJournal;
use mastercoin_swap::monero_leg::{
    monero_public_from_secret_le, MoneroNetwork, MoneroWalletRpcClient,
};
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

const TEST_OPERATOR_TOKEN: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Winsock-safe HTTP request reader (mirrors `tests/evm_adapter_slice3_e2e.rs:58-87`):
/// drains full headers (`\r\n\r\n`) and exact `Content-Length` body before responding
/// so dropping `TcpStream` never leaves unread request bytes that trigger Winsock RST
/// (`WSAECONNABORTED`, `os error 10053`).
fn read_full_http_request(stream: &mut TcpStream) -> String {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut data = Vec::with_capacity(1024);
    let mut buf = [0u8; 8192];
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                if let Some(hdr_end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdrs = String::from_utf8_lossy(&data[..hdr_end]);
                    let content_len = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    if data.len() >= hdr_end + 4 + content_len {
                        break;
                    }
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                thread::sleep(Duration::from_millis(1));
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&data).to_string()
}

fn write_http_json_response(stream: &mut TcpStream, resp_body: &str) {
    let http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(http.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

fn maker_config() -> MakerConfig {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"wave8c-maker-internal-sk"));
    let refund_xonly = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"wave8c-refund"))).x_only_bytes();
    let xmr_view_sk_le =
        ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"wave8c-xmr-view"))).to_le_bytes();
    MakerConfig {
        internal_sk,
        refund_xonly,
        xmr_view_pk: monero_public_from_secret_le(&xmr_view_sk_le),
        xmr_lock_view_sk_le: Some(xmr_view_sk_le),
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 1_000_000_000_000,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:wave8c:test".to_string(),
        operator_token_hash: maker_operator_token_hash(TEST_OPERATOR_TOKEN).ok(),
    }
}

#[test]
fn wave8c_f01_blocks_propose_signing_oracle_replay_and_live_raw_sighash() {
    // 1. Offline daemon: replaying `(t_secp, t_ed)` with a DIFFERENT `claim_sighash`
    //    (e.g., real BIP-341 sighash of funded UTXO) MUST be refused with 409 Conflict.
    let server = MakerSwapServer::start("127.0.0.1:0", maker_config()).expect("start offline");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let quote = client.fetch_quote().expect("quote");

    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_, _, proof) =
        prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    let taker_refund_xonly =
        mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"wave8c-taker-refund"))).x_only_bytes();

    let sh1 = sha256(b"swap-1-dummy-sighash");
    let id1 = compute_swap_id(&t_secp, &t_ed, &sh1);
    client
        .propose_swap(&id1, &t_secp, &t_ed, &proof, &sh1, &taker_refund_xonly)
        .expect("first proposal succeeds");

    // Attack: reuse exact `(t_secp, t_ed)` with a new BIP-341 theft sighash!
    let sh_theft = sha256(b"swap-1-REAL-BIP341-THEFT-SIGHASH");
    let id_theft = compute_swap_id(&t_secp, &t_ed, &sh_theft);
    assert_ne!(id1, id_theft);
    let err = client
        .propose_swap(&id_theft, &t_secp, &t_ed, &proof, &sh_theft, &taker_refund_xonly)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("409") && err.contains("adaptor point"),
        "CRITICAL F-01: expected 409 adaptor point reuse refusal, got: {err}"
    );

    // 2. Live BTC-funding daemon (`live.btc_rpc.is_some()`): even on the VERY FIRST
    //    proposal with a fresh `(t_secp, t_ed)`, passing a raw BIP-341 sighash MUST be
    //    refused with 400 Bad Request; only `Mastercoin:LivePropose:v1` placeholder passes.
    let live = MakerLiveBackend {
        journal: None,
        btc_rpc: Some(BitcoinRpcClient::new("127.0.0.1:9")),
        xmr_rpc: None,
        refund_sk: None,
        xmr_view_sk_le: None,
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let live_srv =
        MakerSwapServer::start_with_live("127.0.0.1:0", maker_config(), live).expect("start live");
    let live_client = TakerSwapClient::new(live_srv.bind_addr.clone());

    let (s2, t_secp2, t_ed2) = generate_adaptor_secret();
    let (_, _, proof2) =
        prove_cross_curve_dleq(&s2, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    let raw_bip341_sighash = sha256(b"arbitrary-bip341-spend-sighash");
    let id_raw = compute_swap_id(&t_secp2, &t_ed2, &raw_bip341_sighash);
    let live_err = live_client
        .propose_swap(&id_raw, &t_secp2, &t_ed2, &proof2, &raw_bip341_sighash, &taker_refund_xonly)
        .unwrap_err()
        .to_string();
    assert!(
        live_err.contains("400") && live_err.contains("Mastercoin:LivePropose:v1"),
        "CRITICAL F-01: live BTC daemon must reject arbitrary sighash on /swap/propose, got: {live_err}"
    );

    // Control: valid `Mastercoin:LivePropose:v1` placeholder succeeds on live daemon.
    let mut pre = Vec::with_capacity(91);
    pre.extend_from_slice(b"Mastercoin:LivePropose:v1");
    pre.extend_from_slice(&t_secp2);
    pre.extend_from_slice(&t_ed2);
    let placeholder = sha256(&pre);
    let id_ok = compute_swap_id(&t_secp2, &t_ed2, &placeholder);
    live_client
        .propose_swap(&id_ok, &t_secp2, &t_ed2, &proof2, &placeholder, &taker_refund_xonly)
        .expect("domain-separated live placeholder must be accepted");
}

#[test]
fn wave8c_dleq_midrange_secp_scalar_returns_none_not_wrong_curve_fallback() {
    // 2^252 + 1 is strictly between `max_s` (~2^250) and `N_secp - max_s`, so it cannot
    // represent any valid positive or negative cross-curve DLEQ witness.
    let mut midrange = [0u8; 32];
    midrange[0] = 0x10;
    midrange[31] = 0x01;
    assert!(
        map_secp_adaptor_secret_to_ed_scalar(&midrange).is_none(),
        "HIGH DLEQ: mid-range secp256k1 scalar must return None rather than silently reducing mod ED_L"
    );
}

#[test]
fn wave8c_f04_evm_mainnet_claim_window_and_proxy_bytecode_rejection() {
    let (_sa, sa_secp, sa_ed) = generate_adaptor_secret();
    let (_sb, sb_secp, sb_ed) = generate_adaptor_secret();
    let refund_commitment =
        commitment_from_secp_point(mul_g_ct(_sa.to_secp_scalar())).unwrap();
    let claim_commitment =
        commitment_from_secp_point(mul_g_ct(_sb.to_secp_scalar())).unwrap();

    // 1. Mainnet Arbitrum (42161) MUST reject 300-second claim window in validate_params.
    let short_params = EvmLockParams {
        chain_id: 42161,
        escrow: [0xEE; 20],
        asset: [0xFD; 20],
        amount_atomic: 1_000_000,
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 1_000_000_000,
        depositor: [0x11; 20],
        recipient: [0x22; 20],
        claim_commitment,
        refund_commitment,
        t0: 1_750_003_600,
        t1: 1_750_003_600 + 300, // Only 5 min on mainnet!
        quote_nonce: [0x33; 32],
    };
    let adapter = EvmAdapter::new(42161, "http://127.0.0.1:1".into(), [0xEE; 20]).unwrap();
    let err = adapter.validate_params(&short_params).unwrap_err().to_string();
    assert!(
        err.contains(&MAINNET_CLAIM_WINDOW_SECS.to_string()),
        "CRITICAL F-04: mainnet validate_params must enforce MAINNET_CLAIM_WINDOW_SECS, got: {err}"
    );

    // 2. EIP-1167 minimal proxy escrow bytecode MUST fail `verify_lock_finalized`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let jh = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let req = read_full_http_request(&mut s);
                let resp_body = if req.contains("eth_chainId") {
                    r#"{"jsonrpc":"2.0","id":1,"result":"0xa4b1"}"#.to_string()
                } else if req.contains("eth_getCode") {
                    // EIP-1167 minimal proxy runtime prefix (DELEGATECALL)
                    r#"{"jsonrpc":"2.0","id":1,"result":"0x363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3"}"#.to_string()
                } else {
                    r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#.to_string()
                };
                write_http_json_response(&mut s, &resp_body);
            } else {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });

    let mut good_params = short_params;
    good_params.t1 = good_params.t0 + MAINNET_CLAIM_WINDOW_SECS;
    let swap_id = compute_evm_swap_id(
        42161,
        &[0xEE; 20],
        &mastercoin_swap::adapter::evm_rpc::EvmSwapTuple {
            depositor: good_params.depositor,
            recipient: good_params.recipient,
            asset: good_params.asset,
            amount: good_params.amount_atomic,
            claim_commitment: good_params.claim_commitment,
            refund_commitment: good_params.refund_commitment,
            t0: good_params.t0,
            t1: good_params.t1,
            nonce: 1,
        },
    );
    let handle = EvmLockHandle {
        swap_id,
        nonce: 1,
        lock_tx_hash: "0x01".into(),
        lock_block: 100,
    };
    let live_evm = EvmAdapter::new(42161, format!("http://{addr}"), [0xEE; 20]).unwrap();
    let proxy_err = live_evm
        .verify_lock_finalized(&good_params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .unwrap_err()
        .to_string();
    stop.store(true, Ordering::Relaxed);
    let _ = jh.join();
    assert!(
        proxy_err.to_ascii_lowercase().contains("proxy")
            || proxy_err.to_ascii_lowercase().contains("delegatecall"),
        "CRITICAL F-04: verify_lock_finalized must reject EIP-1167 proxy escrow, got: {proxy_err}"
    );
}

#[test]
fn wave8c_f05_solana_rejects_torsion_keys_noncanonical_secret_and_spoofed_owner() {
    let program_id = sha256(b"wave8c-sol-program");
    let (_, _, sa_ed) = generate_adaptor_secret();
    let (sb, _, sb_ed) = generate_adaptor_secret();

    // 1. Low-order Ed25519 torsion point (order 4: y = 0, sign = 0 -> [0x00; 32] is zero;
    //    order 2 point: y = -1 mod p -> [0xec, 0xff, ..., 0x7f]) MUST fail validate_params!
    let mut order2_pt = [0xFFu8; 32];
    order2_pt[0] = 0xEC;
    order2_pt[31] = 0x7F;
    let torsion_params = SolanaLockParams {
        cluster: SolanaCluster::MainnetBeta,
        program_id,
        mint: [0u8; 32],
        amount_atomic: 1_000_000,
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 1_000_000_000,
        depositor: [0x11; 32],
        recipient: [0x22; 32],
        claim_pk_ed: order2_pt,
        refund_pk_ed: sa_ed,
        t0: 1_750_003_600,
        t1: 1_750_007_200,
        quote_nonce: [0x44; 32],
    };
    let adapter = SolanaAdapter::new(SolanaCluster::MainnetBeta, "http://127.0.0.1:1".into(), program_id);
    assert!(
        adapter.validate_params(&torsion_params).is_err(),
        "CRITICAL F-05: SolanaAdapter must reject order-2 torsion Ed25519 point"
    );

    // 2. Non-canonical scalar `sb + ED_L` MUST fail `verify_ed25519_secret_matches_pk`.
    let (aliased, _) = sb.to_u256().add(ED_L);
    assert!(
        verify_ed25519_secret_matches_pk(&aliased.to_be_bytes(), &sb_ed).is_err(),
        "CRITICAL F-05: aliased scalar >= ED_L must be rejected"
    );

    // 3. Spoofed account owned by System Program (`11111111111111111111111111111111`) with
    //    matching serialized `SolanaEscrowAccount` bytes MUST fail `verify_lock_finalized`.
    let mut good_params = torsion_params;
    good_params.claim_pk_ed = sb_ed;
    let swap_id = compute_solana_swap_id(&good_params);
    let escrow_pda = derive_solana_escrow_pda(&program_id, &swap_id);
    let forged_acc = SolanaEscrowAccount {
        stage: SolanaEscrowStage::Pending,
        swap_id,
        depositor: good_params.depositor,
        recipient: good_params.recipient,
        mint: good_params.mint,
        amount_atomic: good_params.amount_atomic,
        claim_pk_ed: sb_ed,
        refund_pk_ed: sa_ed,
        t0: good_params.t0,
        t1: good_params.t1,
        revealed_secret: [0u8; 32],
    };
    let b64 = base64_encode(&forged_acc.encode());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let jh = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let req = read_full_http_request(&mut s);
                let resp_body = if req.contains("getSlot") {
                    r#"{"jsonrpc":"2.0","id":1,"result":310000000}"#.to_string()
                } else if req.contains("getBlockTime") {
                    r#"{"jsonrpc":"2.0","id":1,"result":1750000000}"#.to_string()
                } else if req.contains("getAccountInfo") {
                    format!(
                        r#"{{"jsonrpc":"2.0","id":1,"result":{{"value":{{"owner":"11111111111111111111111111111111","lamports":10000000,"data":["{b64}","base64"]}}}}}}"#
                    )
                } else {
                    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}"#.to_string()
                };
                write_http_json_response(&mut s, &resp_body);
            } else {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });

    let live_sol = SolanaAdapter::new(SolanaCluster::MainnetBeta, format!("http://{addr}"), program_id);
    let handle = SolanaLockHandle {
        swap_id,
        escrow_pda,
        lock_signature: "5FakeSig".into(),
        lock_slot: 309_999_999,
    };
    let owner_err = live_sol
        .verify_lock_finalized(&good_params, &handle, None, &sa_ed, None, &sb_ed)
        .unwrap_err()
        .to_string();
    stop.store(true, Ordering::Relaxed);
    let _ = jh.join();
    assert!(
        owner_err.contains("owner"),
        "CRITICAL F-05: verify_lock_finalized must reject System-Program-owned spoofed escrow account, got: {owner_err}"
    );
}

#[test]
fn wave8c_f05_solana_inspect_settlement_rejects_spoofed_owner() {
    let program_id = sha256(b"wave8c-sol-inspect-program");
    let (_, _, sa_ed) = generate_adaptor_secret();
    let (sb, _, sb_ed) = generate_adaptor_secret();
    let sb_be = sb.to_secp_scalar().to_be_bytes();

    let params = SolanaLockParams {
        cluster: SolanaCluster::MainnetBeta,
        program_id,
        mint: [0u8; 32],
        amount_atomic: 1_000_000,
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 1_000_000_000,
        depositor: [0x11; 32],
        recipient: [0x22; 32],
        claim_pk_ed: sb_ed,
        refund_pk_ed: sa_ed,
        t0: 1_750_003_600,
        t1: 1_750_007_200,
        quote_nonce: [0x55; 32],
    };
    let swap_id = compute_solana_swap_id(&params);
    let escrow_pda = derive_solana_escrow_pda(&program_id, &swap_id);
    // Forge a Claimed account with a valid revealed secret, owned by System Program instead of program_id.
    let forged_claimed = SolanaEscrowAccount {
        stage: SolanaEscrowStage::Claimed,
        swap_id,
        depositor: params.depositor,
        recipient: params.recipient,
        mint: params.mint,
        amount_atomic: params.amount_atomic,
        claim_pk_ed: sb_ed,
        refund_pk_ed: sa_ed,
        t0: params.t0,
        t1: params.t1,
        revealed_secret: sb_be,
    };
    let b64 = base64_encode(&forged_claimed.encode());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let jh = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let req = read_full_http_request(&mut s);
                let resp_body = if req.contains("getSlot") {
                    r#"{"jsonrpc":"2.0","id":1,"result":310000005}"#.to_string()
                } else if req.contains("getBlockTime") {
                    r#"{"jsonrpc":"2.0","id":1,"result":1750004000}"#.to_string()
                } else if req.contains("getAccountInfo") {
                    format!(
                        r#"{{"jsonrpc":"2.0","id":1,"result":{{"value":{{"owner":"11111111111111111111111111111111","lamports":10000000,"data":["{b64}","base64"]}}}}}}"#
                    )
                } else {
                    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}"#.to_string()
                };
                write_http_json_response(&mut s, &resp_body);
            } else {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });

    let live_sol =
        SolanaAdapter::new(SolanaCluster::MainnetBeta, format!("http://{addr}"), program_id);
    let handle = SolanaLockHandle {
        swap_id,
        escrow_pda,
        lock_signature: "5FakeInspectSig".into(),
        lock_slot: 310_000_000,
    };
    let inspect_err = live_sol
        .inspect_settlement(&params, &handle)
        .unwrap_err()
        .to_string();
    stop.store(true, Ordering::Relaxed);
    let _ = jh.join();
    assert!(
        inspect_err.contains("owner"),
        "inspect_settlement must fail closed on spoofed/wrong-owner Solana account, got: {inspect_err}"
    );
}

#[test]
fn wave8c_f05_solana_validate_params_rejects_u64_max_zero_claim_window() {
    let program_id = sha256(b"wave8c-sol-u64max-program");
    let (_, _, sa_ed) = generate_adaptor_secret();
    let (_, _, sb_ed) = generate_adaptor_secret();
    let adapter =
        SolanaAdapter::new(SolanaCluster::MainnetBeta, "http://127.0.0.1:1".into(), program_id);

    let make_params = |t0: u64, t1: u64| SolanaLockParams {
        cluster: SolanaCluster::MainnetBeta,
        program_id,
        mint: [0u8; 32],
        amount_atomic: 1_000_000,
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 1_000_000_000,
        depositor: [0x11; 32],
        recipient: [0x22; 32],
        claim_pk_ed: sb_ed,
        refund_pk_ed: sa_ed,
        t0,
        t1,
        quote_nonce: [0x66; 32],
    };

    for (t0, t1, label) in [
        (u64::MAX, u64::MAX, "t0 == t1 == u64::MAX (zero claim window)"),
        (u64::MAX - 10, u64::MAX, "t0 == u64::MAX - 10, t1 == u64::MAX (10s window)"),
        (u64::MAX - 299, u64::MAX, "t0 == u64::MAX - 299, t1 == u64::MAX (299s window)"),
        (2_000, 1_000, "t1 < t0 inverted window"),
    ] {
        let err = adapter
            .validate_params(&make_params(t0, t1))
            .expect_err(&format!("Solana validate_params must reject {label}"))
            .to_string();
        assert!(
            err.contains("300"),
            "expected timeout delta error for {label}, got: {err}"
        );
    }

    // Exact boundary at u64::MAX - 300 .. u64::MAX must still succeed.
    adapter
        .validate_params(&make_params(u64::MAX - 300, u64::MAX))
        .expect("exact 300s claim window ending at u64::MAX must be accepted");
}

#[test]
fn wave8c_f01_propose_and_propose_shielded_share_durable_adaptor_registry() {
    let journal_dir = std::env::temp_dir().join(format!(
        "mc_wave8c_cross_mode_adaptor_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&journal_dir);
    let journal = SwapJournal::open(&journal_dir).expect("open temp swap journal");

    let maker_wallet = ShieldedWallet::from_seed(&sha256(b"wave8c-maker-shielded"), "127.0.0.1:9");
    let taker_wallet_1 =
        ShieldedWallet::from_seed(&sha256(b"wave8c-taker-shielded-1"), "127.0.0.1:9");
    let taker_wallet_2 =
        ShieldedWallet::from_seed(&sha256(b"wave8c-taker-shielded-2"), "127.0.0.1:9");
    let taker_msc1 = taker_wallet_1
        .address()
        .encode_unified()
        .expect("encode taker msc1");
    let taker_msc1_alt = taker_wallet_2
        .address()
        .encode_unified()
        .expect("encode alt taker msc1");

    let mode = SwapAssetMode::ShieldedPool {
        pool_addr: "127.0.0.1:9".to_string(),
        asset_id: 0,
        shielded_amount: 50_000,
        refund_epoch_delta: 3,
    };
    let live = MakerLiveBackend {
        journal: Some(journal),
        btc_rpc: None,
        xmr_rpc: None,
        refund_sk: None,
        xmr_view_sk_le: None,
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let mut server = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        maker_config(),
        mode.clone(),
        Some(live),
        Some(Arc::new(Mutex::new(maker_wallet))),
    )
    .expect("start shielded+journal maker");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let quote = client.fetch_quote().expect("quote");
    let taker_refund_xonly =
        mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"wave8c-cross-refund"))).x_only_bytes();

    // 1. Propose via `POST /swap/propose_shielded`, then try reusing `(t_secp1, t_ed1)`
    //    via `POST /swap/propose` -> MUST fail closed with 409 Conflict.
    let (s1, t_secp1, t_ed1) = generate_adaptor_secret();
    let (_, _, proof1) =
        prove_cross_curve_dleq(&s1, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    client
        .propose_shielded_swap(&t_secp1, &t_ed1, &proof1, &taker_msc1)
        .expect("initial propose_shielded succeeds");

    let sh_cross1 = sha256(b"wave8c-cross-mode-l1-sighash");
    let id_cross1 = compute_swap_id(&t_secp1, &t_ed1, &sh_cross1);
    let err_sh_to_l1 = client
        .propose_swap(&id_cross1, &t_secp1, &t_ed1, &proof1, &sh_cross1, &taker_refund_xonly)
        .unwrap_err()
        .to_string();
    assert!(
        err_sh_to_l1.contains("409") && err_sh_to_l1.contains("adaptor point"),
        "propose after propose_shielded with same adaptor point must return 409, got: {err_sh_to_l1}"
    );

    // 2. Propose via `POST /swap/propose`, then try reusing `(t_secp2, t_ed2)`
    //    via `POST /swap/propose_shielded` -> MUST fail closed with 409 Conflict.
    let (s2, t_secp2, t_ed2) = generate_adaptor_secret();
    let (_, _, proof2) =
        prove_cross_curve_dleq(&s2, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    let mut sh2_pre = Vec::with_capacity(91);
    sh2_pre.extend_from_slice(b"Mastercoin:LivePropose:v1");
    sh2_pre.extend_from_slice(&t_secp2);
    sh2_pre.extend_from_slice(&t_ed2);
    let sh2 = sha256(&sh2_pre);
    let id2 = compute_swap_id(&t_secp2, &t_ed2, &sh2);
    client
        .propose_swap(&id2, &t_secp2, &t_ed2, &proof2, &sh2, &taker_refund_xonly)
        .expect("initial L1 propose succeeds");

    let err_l1_to_sh = client
        .propose_shielded_swap(&t_secp2, &t_ed2, &proof2, &taker_msc1)
        .unwrap_err()
        .to_string();
    assert!(
        err_l1_to_sh.contains("409") && err_l1_to_sh.contains("adaptor point"),
        "propose_shielded after propose with same adaptor point must return 409, got: {err_l1_to_sh}"
    );

    // 3. Restart the daemon with the same journal (in-memory `st.records` is now empty):
    //    `POST /swap/propose_shielded` MUST still reject both `(t_secp1, t_ed1)` and
    //    `(t_secp2, t_ed2)` even when paired with a fresh `taker_msc1_alt` address!
    server.stop();
    let journal_reopened = SwapJournal::open(&journal_dir).expect("reopen swap journal");
    let maker_wallet_2 =
        ShieldedWallet::from_seed(&sha256(b"wave8c-maker-shielded"), "127.0.0.1:9");
    let live_reopened = MakerLiveBackend {
        journal: Some(journal_reopened),
        btc_rpc: None,
        xmr_rpc: None,
        refund_sk: None,
        xmr_view_sk_le: None,
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let mut server2 = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        maker_config(),
        mode,
        Some(live_reopened),
        Some(Arc::new(Mutex::new(maker_wallet_2))),
    )
    .expect("restart shielded+journal maker");
    let client2 = TakerSwapClient::new(server2.bind_addr.clone());

    let err_restart_1 = client2
        .propose_shielded_swap(&t_secp1, &t_ed1, &proof1, &taker_msc1_alt)
        .unwrap_err()
        .to_string();
    assert!(
        err_restart_1.contains("409") && err_restart_1.contains("adaptor point"),
        "post-restart propose_shielded reuse of shielded adaptor must return 409, got: {err_restart_1}"
    );

    let err_restart_2 = client2
        .propose_shielded_swap(&t_secp2, &t_ed2, &proof2, &taker_msc1_alt)
        .unwrap_err()
        .to_string();
    assert!(
        err_restart_2.contains("409") && err_restart_2.contains("adaptor point"),
        "post-restart propose_shielded reuse of L1 adaptor must return 409, got: {err_restart_2}"
    );

    server2.stop();
    let _ = std::fs::remove_dir_all(&journal_dir);
}

#[derive(Clone, Copy)]
struct EvmLockMockConfig {
    chain_id: u64,
    block_number: u64,
    block_timestamp: u64,
    stage: u64,
    paused: bool,
    blacklisted_usdt_addr: Option<[u8; 20]>,
    blacklisted_usdc_addr: Option<[u8; 20]>,
    escrow_balance: u128,
}

fn run_evm_verify_lock_finalized_case(
    cfg: EvmLockMockConfig,
    params: &EvmLockParams,
    handle: &EvmLockHandle,
    sa_secp: &[u8; 33],
    sa_ed: &[u8; 32],
    sb_secp: &[u8; 33],
    sb_ed: &[u8; 32],
) -> Result<mastercoin_swap::adapter::VerifiedCounterpartyLock, mastercoin_swap::swap_leg::SwapError> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    let swaps_sel = hex::encode(&abi_selector("swaps(bytes32)"));
    let paused_sel = hex::encode(&abi_selector("paused()"));
    let bl_usdt_sel = hex::encode(&abi_selector("isBlackListed(address)"));
    let bl_usdc_sel = hex::encode(&abi_selector("isBlacklisted(address)"));
    let bal_sel = hex::encode(&abi_selector("balanceOf(address)"));
    let dec_sel = hex::encode(&abi_selector("decimals()"));
    let bl_usdt_hex = cfg.blacklisted_usdt_addr.map(|a| hex::encode(&a));
    let bl_usdc_hex = cfg.blacklisted_usdc_addr.map(|a| hex::encode(&a));

    let jh = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let req = read_full_http_request(&mut s);
                let req_lc = req.to_ascii_lowercase();
                let resp_body = if req.contains("eth_chainId") {
                    format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:x}"}}"#, cfg.chain_id)
                } else if req.contains("eth_getCode") {
                    // Valid non-proxy minimal runtime bytecode.
                    r#"{"jsonrpc":"2.0","id":1,"result":"0x6080604052"}"#.to_string()
                } else if req.contains("eth_getBlockByNumber") {
                    format!(
                        r#"{{"jsonrpc":"2.0","id":1,"result":{{"number":"0x{:x}","timestamp":"0x{:x}"}}}}"#,
                        cfg.block_number, cfg.block_timestamp
                    )
                } else if req.contains("eth_call") {
                    if req_lc.contains(&swaps_sel) {
                        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:064x}"}}"#, cfg.stage)
                    } else if req_lc.contains(&paused_sel) {
                        format!(
                            r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:064x}"}}"#,
                            u64::from(cfg.paused)
                        )
                    } else if req_lc.contains(&bl_usdt_sel) {
                        let flagged = bl_usdt_hex
                            .as_ref()
                            .is_some_and(|h| req_lc.contains(h));
                        format!(
                            r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:064x}"}}"#,
                            u64::from(flagged)
                        )
                    } else if req_lc.contains(&bl_usdc_sel) {
                        let flagged = bl_usdc_hex
                            .as_ref()
                            .is_some_and(|h| req_lc.contains(h));
                        format!(
                            r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:064x}"}}"#,
                            u64::from(flagged)
                        )
                    } else if req_lc.contains(&bal_sel) {
                        format!(
                            r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:064x}"}}"#,
                            cfg.escrow_balance
                        )
                    } else if req_lc.contains(&dec_sel) {
                        format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:064x}"}}"#, 6u64)
                    } else {
                        r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#.to_string()
                    }
                } else {
                    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}"#
                        .to_string()
                };
                write_http_json_response(&mut s, &resp_body);
            } else {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });

    let live_evm = EvmAdapter::new(cfg.chain_id, format!("http://{addr}"), params.escrow).unwrap();
    let res = <EvmAdapter as CounterpartySettlementAdapter>::verify_lock_finalized(
        &live_evm,
        params,
        handle,
        Some(sa_secp),
        sa_ed,
        Some(sb_secp),
        sb_ed,
    );
    stop.store(true, Ordering::Relaxed);
    let _ = jh.join();
    res
}

fn make_valid_mainnet_evm_lock() -> (
    EvmLockParams,
    EvmLockHandle,
    [u8; 33],
    [u8; 32],
    [u8; 33],
    [u8; 32],
    u64,
) {
    let (sa, sa_secp, sa_ed) = generate_adaptor_secret();
    let (sb, sb_secp, sb_ed) = generate_adaptor_secret();
    let refund_commitment = commitment_from_secp_point(mul_g_ct(sa.to_secp_scalar())).unwrap();
    let claim_commitment = commitment_from_secp_point(mul_g_ct(sb.to_secp_scalar())).unwrap();
    let finalized_ts = 1_750_000_000u64;
    let params = EvmLockParams {
        chain_id: 42161,
        escrow: [0xEE; 20],
        asset: [0xFD; 20],
        amount_atomic: 1_000_000,
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 1_000_000_000,
        depositor: [0x11; 20],
        recipient: [0x22; 20],
        claim_commitment,
        refund_commitment,
        t0: finalized_ts + 3_600,
        t1: finalized_ts + 3_600 + MAINNET_CLAIM_WINDOW_SECS,
        quote_nonce: [0x77; 32],
    };
    let swap_id = compute_evm_swap_id(
        params.chain_id,
        &params.escrow,
        &EvmSwapTuple {
            depositor: params.depositor,
            recipient: params.recipient,
            asset: params.asset,
            amount: params.amount_atomic,
            claim_commitment: params.claim_commitment,
            refund_commitment: params.refund_commitment,
            t0: params.t0,
            t1: params.t1,
            nonce: 1,
        },
    );
    let handle = EvmLockHandle {
        swap_id,
        nonce: 1,
        lock_tx_hash: "0x02".into(),
        lock_block: 100,
    };
    (params, handle, sa_secp, sa_ed, sb_secp, sb_ed, finalized_ts)
}

#[test]
fn wave8c_f04_evm_verify_lock_finalized_rejects_paused_erc20() {
    let (params, handle, sa_secp, sa_ed, sb_secp, sb_ed, finalized_ts) =
        make_valid_mainnet_evm_lock();
    let base = EvmLockMockConfig {
        chain_id: params.chain_id,
        block_number: 100,
        block_timestamp: finalized_ts,
        stage: 1, // EvmSwapStage::Pending
        paused: false,
        blacklisted_usdt_addr: None,
        blacklisted_usdc_addr: None,
        escrow_balance: params.amount_atomic,
    };

    // Positive control proves the mock accepts a healthy ERC-20 lock on verify_lock_finalized.
    let ok = run_evm_verify_lock_finalized_case(
        base, &params, &handle, &sa_secp, &sa_ed, &sb_secp, &sb_ed,
    )
    .expect("healthy ERC-20 lock must pass verify_lock_finalized");
    assert_eq!(ok.amount_atomic, params.amount_atomic);

    // Negative case (a): paused() == true MUST fail closed (fails if evm.rs:1322-1331 is reverted).
    let paused_cfg = EvmLockMockConfig { paused: true, ..base };
    let err = run_evm_verify_lock_finalized_case(
        paused_cfg, &params, &handle, &sa_secp, &sa_ed, &sb_secp, &sb_ed,
    )
    .expect_err("paused ERC-20 must be rejected by verify_lock_finalized")
    .to_string();
    assert!(
        err.contains("PAUSED"),
        "expected PAUSED rejection from verify_lock_finalized, got: {err}"
    );
}

#[test]
fn wave8c_f04_evm_verify_lock_finalized_rejects_blacklisted_escrow() {
    let (params, handle, sa_secp, sa_ed, sb_secp, sb_ed, finalized_ts) =
        make_valid_mainnet_evm_lock();
    let base = EvmLockMockConfig {
        chain_id: params.chain_id,
        block_number: 100,
        block_timestamp: finalized_ts,
        stage: 1, // EvmSwapStage::Pending
        paused: false,
        blacklisted_usdt_addr: None,
        blacklisted_usdc_addr: None,
        escrow_balance: params.amount_atomic,
    };

    // Negative case (b1): USDT isBlackListed(escrow) == true MUST fail closed.
    let usdt_bl_cfg = EvmLockMockConfig {
        blacklisted_usdt_addr: Some(params.escrow),
        ..base
    };
    let err_usdt = run_evm_verify_lock_finalized_case(
        usdt_bl_cfg, &params, &handle, &sa_secp, &sa_ed, &sb_secp, &sb_ed,
    )
    .expect_err("USDT-blacklisted escrow must be rejected by verify_lock_finalized")
    .to_string();
    assert!(
        err_usdt.contains("BLACKLISTED") && err_usdt.contains("escrow"),
        "expected BLACKLISTED escrow rejection (USDT selector), got: {err_usdt}"
    );

    // Negative case (b2): USDC isBlacklisted(escrow) == true MUST fail closed.
    let usdc_bl_cfg = EvmLockMockConfig {
        blacklisted_usdc_addr: Some(params.escrow),
        ..base
    };
    let err_usdc = run_evm_verify_lock_finalized_case(
        usdc_bl_cfg, &params, &handle, &sa_secp, &sa_ed, &sb_secp, &sb_ed,
    )
    .expect_err("USDC-blacklisted escrow must be rejected by verify_lock_finalized")
    .to_string();
    assert!(
        err_usdc.contains("BLACKLISTED") && err_usdc.contains("escrow"),
        "expected BLACKLISTED escrow rejection (USDC selector), got: {err_usdc}"
    );
}

#[test]
fn wave8c_f04_evm_verify_lock_finalized_rejects_underfunded_erc20() {
    let (params, handle, sa_secp, sa_ed, sb_secp, sb_ed, finalized_ts) =
        make_valid_mainnet_evm_lock();
    let underfunded_cfg = EvmLockMockConfig {
        chain_id: params.chain_id,
        block_number: 100,
        block_timestamp: finalized_ts,
        stage: 1, // EvmSwapStage::Pending
        paused: false,
        blacklisted_usdt_addr: None,
        blacklisted_usdc_addr: None,
        escrow_balance: params.amount_atomic - 1,
    };

    // Negative case (c): balanceOf(escrow) < amount_atomic MUST fail closed
    // (fails if evm.rs:1322-1331 is reverted).
    let err = run_evm_verify_lock_finalized_case(
        underfunded_cfg, &params, &handle, &sa_secp, &sa_ed, &sb_secp, &sb_ed,
    )
    .expect_err("underfunded ERC-20 escrow must be rejected by verify_lock_finalized")
    .to_string();
    assert!(
        err.contains("balanceOf") && err.contains("underfunded"),
        "expected balanceOf underfunded rejection from verify_lock_finalized, got: {err}"
    );
}

#[test]
fn wave8c_f05_solana_verify_lock_finalized_rejects_underfunded_native_sol_lamports() {
    let program_id = sha256(b"wave8c-sol-native-lamports-program");
    let expected_owner_b58 = mastercoin_wire::base58::encode(&program_id);
    let (_, _, sa_ed) = generate_adaptor_secret();
    let (_, _, sb_ed) = generate_adaptor_secret();

    let params = SolanaLockParams {
        cluster: SolanaCluster::MainnetBeta,
        program_id,
        mint: [0u8; 32], // native SOL
        amount_atomic: 1_000_000,
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 1_000_000_000,
        depositor: [0x11; 32],
        recipient: [0x22; 32],
        claim_pk_ed: sb_ed,
        refund_pk_ed: sa_ed,
        t0: 1_750_003_600,
        t1: 1_750_007_200,
        quote_nonce: [0x88; 32],
    };
    let swap_id = compute_solana_swap_id(&params);
    let escrow_pda = derive_solana_escrow_pda(&program_id, &swap_id);
    let acc = SolanaEscrowAccount {
        stage: SolanaEscrowStage::Pending,
        swap_id,
        depositor: params.depositor,
        recipient: params.recipient,
        mint: params.mint,
        amount_atomic: params.amount_atomic,
        claim_pk_ed: sb_ed,
        refund_pk_ed: sa_ed,
        t0: params.t0,
        t1: params.t1,
        revealed_secret: [0u8; 32],
    };
    let b64 = base64_encode(&acc.encode());
    let handle = SolanaLockHandle {
        swap_id,
        escrow_pda,
        lock_signature: "5NativeSolSig".into(),
        lock_slot: 309_999_999,
    };

    let run_case = |lamports: u64| {
        let owner = expected_owner_b58.clone();
        let data_b64 = b64.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let jh = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                if let Ok((mut s, _)) = listener.accept() {
                    let req = read_full_http_request(&mut s);
                    let resp_body = if req.contains("getSlot") {
                        r#"{"jsonrpc":"2.0","id":1,"result":310000000}"#.to_string()
                    } else if req.contains("getBlockTime") {
                        r#"{"jsonrpc":"2.0","id":1,"result":1750000000}"#.to_string()
                    } else if req.contains("getAccountInfo") {
                        format!(
                            r#"{{"jsonrpc":"2.0","id":1,"result":{{"value":{{"owner":"{owner}","lamports":{lamports},"data":["{data_b64}","base64"]}}}}}}"#
                        )
                    } else {
                        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}"#
                            .to_string()
                    };
                    write_http_json_response(&mut s, &resp_body);
                } else {
                    thread::sleep(Duration::from_millis(2));
                }
            }
        });
        let live_sol =
            SolanaAdapter::new(SolanaCluster::MainnetBeta, format!("http://{addr}"), program_id);
        let res = live_sol.verify_lock_finalized(&params, &handle, None, &sa_ed, None, &sb_ed);
        stop.store(true, Ordering::Relaxed);
        let _ = jh.join();
        res
    };

    // Positive control: exact lamports == amount_atomic succeeds.
    let ok = run_case(params.amount_atomic)
        .expect("native SOL escrow with exact lamports must pass verify_lock_finalized");
    assert_eq!(ok.amount_atomic, params.amount_atomic as u128);

    // Negative case: lamports < amount_atomic MUST fail closed
    // (fails if solana.rs:604-610 is reverted).
    let err = run_case(params.amount_atomic - 1)
        .expect_err("underfunded native SOL escrow must be rejected by verify_lock_finalized")
        .to_string();
    assert!(
        err.contains("lamports"),
        "expected lamports underfunding rejection from SolanaAdapter::verify_lock_finalized, got: {err}"
    );
}

#[test]
fn wave8c_f01_live_mode_without_btc_rpc_rejects_raw_sighash() {
    let journal_dir = std::env::temp_dir().join(format!(
        "mc_wave8c_live_no_btcrpc_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&journal_dir);
    let journal = SwapJournal::open(&journal_dir).expect("open temp swap journal");

    // Live daemon configured with --journal-dir and --xmr-rpc, WITHOUT --btc-rpc.
    let live = MakerLiveBackend {
        journal: Some(journal),
        btc_rpc: None,
        xmr_rpc: Some(MoneroWalletRpcClient::new("127.0.0.1:9".to_string())),
        refund_sk: None,
        xmr_view_sk_le: None,
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let mut server =
        MakerSwapServer::start_with_live("127.0.0.1:0", maker_config(), live).expect("start live");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let quote = client.fetch_quote().expect("quote");

    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_, _, proof) =
        prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    let taker_refund_xonly =
        mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"wave8c-no-btc-refund"))).x_only_bytes();

    let raw_sighash = sha256(b"attacker-chosen-raw-bip341-sighash-no-btcrpc");
    let id_raw = compute_swap_id(&t_secp, &t_ed, &raw_sighash);
    let err = client
        .propose_swap(&id_raw, &t_secp, &t_ed, &proof, &raw_sighash, &taker_refund_xonly)
        .expect_err("live daemon without --btc-rpc must reject raw sighash")
        .to_string();
    assert!(
        err.contains("400") && err.contains("Mastercoin:LivePropose:v1"),
        "expected 400 placeholder enforcement error without --btc-rpc, got: {err}"
    );

    // Control: domain-separated placeholder succeeds on the same daemon.
    let mut pre = Vec::with_capacity(91);
    pre.extend_from_slice(b"Mastercoin:LivePropose:v1");
    pre.extend_from_slice(&t_secp);
    pre.extend_from_slice(&t_ed);
    let placeholder = sha256(&pre);
    let id_ok = compute_swap_id(&t_secp, &t_ed, &placeholder);
    client
        .propose_swap(&id_ok, &t_secp, &t_ed, &proof, &placeholder, &taker_refund_xonly)
        .expect("Mastercoin:LivePropose:v1 placeholder must be accepted without --btc-rpc");

    server.stop();
    let _ = std::fs::remove_dir_all(&journal_dir);
}
