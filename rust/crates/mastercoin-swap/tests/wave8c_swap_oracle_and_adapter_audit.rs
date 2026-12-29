//! Wave 8C Adversarial Security Audit Regression Suite (`mastercoin-swap`).
//!
//! Live exploit reproductions:
//! 1. CRITICAL F-01: `POST /swap/propose` signing-oracle BTC theft —
//!    - Replaying `(t_secp, t_ed)` with a second `claim_sighash` is refused with 409 Conflict.
//!    - On a live BTC-funding daemon (`live.btc_rpc.is_some()`), passing any raw BIP-341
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
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mastercoin_swap::adapter::evm::{
    commitment_from_secp_point, EvmAdapter, EvmLockHandle, EvmLockParams, MAINNET_CLAIM_WINDOW_SECS,
};
use mastercoin_swap::adapter::evm_rpc::compute_evm_swap_id;
use mastercoin_swap::adapter::solana::{
    base64_encode, compute_solana_swap_id, derive_solana_escrow_pda,
    verify_ed25519_secret_matches_pk, SolanaAdapter, SolanaCluster, SolanaEscrowAccount,
    SolanaEscrowStage, SolanaLockHandle, SolanaLockParams,
};
use mastercoin_swap::adapter::CounterpartySettlementAdapter;
use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::daemon::{
    compute_swap_id, MakerConfig, MakerLiveBackend, MakerSwapServer, TakerSwapClient,
};
use mastercoin_swap::dleq::{
    ed_reduce_mod_l, generate_adaptor_secret, map_secp_adaptor_secret_to_ed_scalar,
    prove_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS, ED_L, U256,
};
use mastercoin_swap::monero_leg::{monero_public_from_secret_le, MoneroNetwork};
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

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
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp_body = if req.contains("eth_chainId") {
                    r#"{"jsonrpc":"2.0","id":1,"result":"0xa4b1"}"#.to_string()
                } else if req.contains("eth_getCode") {
                    // EIP-1167 minimal proxy runtime prefix (DELEGATECALL)
                    r#"{"jsonrpc":"2.0","id":1,"result":"0x363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3"}"#.to_string()
                } else {
                    r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#.to_string()
                };
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = s.write_all(http.as_bytes());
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
    let proxy_code = hex::decode("363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3").unwrap();
    let live_evm = EvmAdapter::new(42161, format!("http://{addr}"), [0xEE; 20])
        .unwrap()
        .with_expected_escrow_code_hash(mastercoin_swap::monero_leg::keccak256(&proxy_code));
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
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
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
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = s.write_all(http.as_bytes());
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
