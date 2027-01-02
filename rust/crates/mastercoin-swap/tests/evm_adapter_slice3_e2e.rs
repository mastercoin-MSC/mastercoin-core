//! Issue #779 / MULTICHAIN-XMR-SWAP-SPEC Slice 3 — EvmAdapter end-to-end & adversarial tests.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_swap::adapter::evm::{
    commitment_from_secp_point, timelocks_for, chain_by_id, EvmAdapter, EvmLockHandle,
    EvmLockParams, ARBITRUM_ONE_USDT, EVM_SECRET_REVEAL_SAFETY_MARGIN_SECS,
    MAINNET_CLAIM_WINDOW_SECS, MAX_EVM_RPC_TIMESTAMP_AHEAD_SECS, MAX_EVM_SEQUENCER_STALL_SECS,
    TESTNET_CLAIM_WINDOW_SECS,
};
use mastercoin_swap::adapter::evm_rpc::{
    abi_selector, compute_evm_swap_id, read_bounded_evm_response, swap_locked_event_topic,
    Eip1559Tx, EvmRpcClient, EvmSwapStage, EvmSwapTuple,
};
use mastercoin_swap::adapter::{CounterpartySettlementAdapter, CounterpartySettlementStatus};
use mastercoin_swap::dleq::generate_adaptor_secret;
use mastercoin_swap::monero_leg::{
    combine_monero_spend_keys, keccak256, monero_public_from_secret_le, MoneroNetwork,
};
use mastercoin_swap::secp340::{
    ecdsa_sign_recoverable, ecdsa_verify_secp256k1, mul_g_ct, Scalar,
};
use mastercoin_swap::swap_leg::SwapError;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

struct MockEvmState {
    chain_id: u64,
    block_number: u64,
    block_timestamp: u64,
    escrow_next_nonce: u64,
    stage: u8, // 0=Invalid, 1=Pending, 2=Ready, 3=Claimed, 4=Refunded
    escrow_code_hex: String,
    revealed_secret: [u8; 32],
    sent_txs: Vec<String>,
    // RT-C4: make claim()/refund() eth_call dry-runs revert.
    dry_run_revert: bool,
    // QA #1092 blocker 3: every eth_call body carrying a claim/refund
    // selector, recorded so tests can assert no secret ever reaches one.
    secret_eth_call_bodies: Vec<String>,
    // RT-H10.3: 0 = receipt pending, 1 = mined with mismatched swap_id, 2 = reverted.
    receipt_mode: u8,
    escrow_hex: String,
    // B-1 / B-2 asset health & balance fields
    escrow_token_balance: u128,
    eth_balance: u128,
    token_decimals: u8,
    token_paused: bool,
    blacklisted: Vec<[u8; 20]>,
    eth_call_bodies: Vec<String>,
}

impl MockEvmState {
    fn base(chain_id: u64, block_timestamp: u64, escrow_next_nonce: u64, stage: u8, escrow: [u8; 20]) -> Self {
        Self {
            chain_id,
            block_number: 300_000_000,
            block_timestamp,
            escrow_next_nonce,
            stage,
            escrow_code_hex: "0x6080604052".to_string(),
            revealed_secret: [0u8; 32],
            sent_txs: Vec::new(),
            dry_run_revert: false,
            secret_eth_call_bodies: Vec::new(),
            receipt_mode: 0,
            escrow_hex: format!("0x{}", hex::encode(&escrow)),
            escrow_token_balance: 1_000_000_000,
            eth_balance: 1_000_000_000_000_000_000,
            token_decimals: 6,
            token_paused: false,
            blacklisted: Vec::new(),
            eth_call_bodies: Vec::new(),
        }
    }
}

fn mock_code_hash() -> [u8; 32] {
    keccak256(&hex::decode("6080604052").unwrap())
}

struct MockEvmServer {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockEvmServer {
    fn start(state: Arc<Mutex<MockEvmState>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock evm");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut data = Vec::with_capacity(1024);
                        let mut buf = [0u8; 8192];
                        let deadline = std::time::Instant::now() + Duration::from_secs(2);
                        while std::time::Instant::now() < deadline {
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
                                                k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                                            })
                                            .unwrap_or(0);
                                        if data.len() >= hdr_end + 4 + content_len {
                                            break;
                                        }
                                    }
                                }
                                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::Interrupted => {
                                    thread::sleep(Duration::from_millis(1));
                                }
                                Err(_) => break,
                            }
                        }
                        let req = String::from_utf8_lossy(&data).to_string();
                        let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        let resp_body = handle_evm_rpc(body, &state);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url: format!("http://{addr}"),
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockEvmServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_evm_rpc(body: &str, state: &Arc<Mutex<MockEvmState>>) -> String {
    let mut st = state.lock().unwrap();
    if body.contains(r#""method":"eth_chainId""#) {
        return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:x}"}}"#, st.chain_id);
    }
    if body.contains(r#""method":"eth_getBlockByNumber""#) {
        return format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"number":"0x{:x}","timestamp":"0x{:x}"}}}}"#,
            st.block_number, st.block_timestamp
        );
    }
    if body.contains(r#""method":"eth_getCode""#) {
        return format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":"{}"}}"#,
            st.escrow_code_hex
        );
    }
    if body.contains(r#""method":"eth_getTransactionCount""#) {
        return format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:x}"}}"#,
            st.sent_txs.len()
        );
    }
    if body.contains(r#""method":"eth_gasPrice""#) {
        return r#"{"jsonrpc":"2.0","id":1,"result":"0x3b9aca00"}"#.to_string();
    }
    if body.contains(r#""method":"eth_sendRawTransaction""#) {
        let tx_hash = format!("0x{}", hex::encode(&sha256(body.as_bytes())));
        st.sent_txs.push(body.to_string());
        return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{tx_hash}"}}"#);
    }
    if body.contains(r#""method":"eth_getTransactionReceipt""#) {
        match st.receipt_mode {
            0 => return r#"{"jsonrpc":"2.0","id":1,"result":null}"#.to_string(),
            2 => {
                return format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"blockNumber":"0x{:x}","status":"0x0","logs":[]}}}}"#,
                    st.block_number
                );
            }
            _ => {
                // Mined, status ok, but SwapLocked swap_id is not the canonical one.
                let mut data = vec![0u8; 288];
                data[280..288].copy_from_slice(&st.escrow_next_nonce.to_be_bytes());
                return format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"blockNumber":"0x{:x}","status":"0x1","logs":[{{"address":"{}","topics":["0x{}","0x{}"],"data":"0x{}"}}]}}}}"#,
                    st.block_number,
                    st.escrow_hex,
                    hex::encode(&swap_locked_event_topic()),
                    hex::encode(&[0xFFu8; 32]),
                    hex::encode(&data)
                );
            }
        }
    }
    if body.contains(r#""method":"eth_getBalance""#) {
        return format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:x}"}}"#,
            st.eth_balance
        );
    }
    if body.contains(r#""method":"eth_call""#) {
        st.eth_call_bodies.push(body.to_string());
        let next_nonce_sel = hex::encode(&abi_selector("nextNonce()"));
        let swaps_sel = hex::encode(&abi_selector("swaps(bytes32)"));
        let revealed_sel = hex::encode(&abi_selector("revealedSecret(bytes32)"));
        let balance_of_sel = hex::encode(&abi_selector("balanceOf(address)"));
        let decimals_sel = hex::encode(&abi_selector("decimals()"));
        let paused_sel = hex::encode(&abi_selector("paused()"));
        let bl_usdt_sel = hex::encode(&abi_selector("isBlackListed(address)"));
        let bl_usdc_sel = hex::encode(&abi_selector("isBlacklisted(address)"));
        let claim_sel = hex::encode(&abi_selector(
            "claim((address,address,address,uint256,address,address,uint64,uint64,uint256),bytes32,address)",
        ));
        let refund_sel = hex::encode(&abi_selector(
            "refund((address,address,address,uint256,address,address,uint64,uint64,uint256),bytes32,address)",
        ));
        if body.contains(&claim_sel) || body.contains(&refund_sel) {
            st.secret_eth_call_bodies.push(body.to_string());
            if st.dry_run_revert {
                return r#"{"jsonrpc":"2.0","id":1,"error":{"code":3,"message":"execution reverted"}}"#
                    .to_string();
            }
            return r#"{"jsonrpc":"2.0","id":1,"result":"0x"}"#.to_string();
        }
        if body.contains(&next_nonce_sel) {
            return format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:064x}"}}"#,
                st.escrow_next_nonce
            );
        }
        if body.contains(&swaps_sel) {
            return format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:064x}"}}"#,
                st.stage
            );
        }
        if body.contains(&revealed_sel) {
            return format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#,
                hex::encode(&st.revealed_secret)
            );
        }
        if body.contains(&balance_of_sel) {
            let mut w = [0u8; 32];
            w[16..32].copy_from_slice(&st.escrow_token_balance.to_be_bytes());
            return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
        }
        if body.contains(&decimals_sel) {
            let mut w = [0u8; 32];
            w[31] = st.token_decimals;
            return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
        }
        if body.contains(&paused_sel) {
            let mut w = [0u8; 32];
            w[31] = u8::from(st.token_paused);
            return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
        }
        for sel in [&bl_usdt_sel, &bl_usdc_sel] {
            if let Some(pos) = body.find(sel) {
                let arg_hex = body.get(pos + 8 + 24..pos + 8 + 64).unwrap_or("");
                let is_bl = hex::decode(arg_hex)
                    .ok()
                    .and_then(|b| <[u8; 20]>::try_from(b).ok())
                    .map(|addr| st.blacklisted.contains(&addr))
                    .unwrap_or(false);
                let mut w = [0u8; 32];
                w[31] = u8::from(is_bl);
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
        }
    }
    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}"#.to_string()
}

#[test]
fn test_ecdsa_sign_verify_and_eip1559_raw_tx() {
    let sk = Scalar::from_be_bytes_mod_n(&sha256(b"evm-slice3-signer-key"));
    let pk = mul_g_ct(sk);
    let msg = sha256(b"eip1559-digest");
    let (r, s, y_parity) = ecdsa_sign_recoverable(sk, &msg).expect("sign");
    assert!(y_parity <= 1);
    assert!(ecdsa_verify_secp256k1(pk, &msg, &r, &s));
    let mut bad_msg = msg;
    bad_msg[0] ^= 1;
    assert!(!ecdsa_verify_secp256k1(pk, &bad_msg, &r, &s));

    let tx = Eip1559Tx {
        chain_id: 42161,
        nonce: 7,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 2_000_000_000,
        gas_limit: 200_000,
        to: [0xEE; 20],
        value: 0,
        data: vec![0xaa, 0xbb, 0xcc, 0xdd],
    };
    let raw = tx.sign(sk).expect("sign eip1559");
    assert_eq!(raw[0], 0x02, "EIP-1559 type prefix must be 0x02");
    assert!(raw.len() > 90);
}

#[test]
fn test_evm_adapter_slice3_full_arbitrum_xmr_lifecycle_and_adversarial_guards() {
    let depositor_sk = Scalar::from_be_bytes_mod_n(&sha256(b"alice-arbitrum-sk"));
    let depositor_addr = commitment_from_secp_point(mul_g_ct(depositor_sk)).unwrap();
    let recipient_sk = Scalar::from_be_bytes_mod_n(&sha256(b"bob-arbitrum-sk"));
    let recipient_addr = commitment_from_secp_point(mul_g_ct(recipient_sk)).unwrap();
    let escrow = [0xEE; 20];
    let usdt = ARBITRUM_ONE_USDT;

    let (secret_a, sa_secp, sa_ed) = generate_adaptor_secret();
    let (secret_b, sb_secp, sb_ed) = generate_adaptor_secret();
    let sa_be = secret_a.to_secp_scalar().to_be_bytes();
    let sb_be = secret_b.to_secp_scalar().to_be_bytes();

    let refund_commitment = commitment_from_secp_point(mul_g_ct(secret_a.to_secp_scalar())).unwrap();
    let claim_commitment = commitment_from_secp_point(mul_g_ct(secret_b.to_secp_scalar())).unwrap();

    let arb = chain_by_id(42161).unwrap();
    let lock_unix = 1_750_000_000u64;
    let (t0, t1) = timelocks_for(arb, lock_unix);

    let params = EvmLockParams {
        chain_id: 42161,
        escrow,
        asset: usdt,
        amount_atomic: 1_000_000_000, // 1,000 USDT (6 decimals)
        monero_network: MoneroNetwork::Stagenet,
        xmr_amount_piconero: 500_000_000_000,
        depositor: depositor_addr,
        recipient: recipient_addr,
        claim_commitment,
        refund_commitment,
        t0,
        t1,
        quote_nonce: sha256(b"arb-usdt-xmr-quote"),
    };

    let st = Arc::new(Mutex::new(MockEvmState::base(
        42161,
        lock_unix + 60,
        42,
        1, // Pending
        escrow,
    )));
    let srv = MockEvmServer::start(st.clone());

    let code_hash = mock_code_hash();
    let alice = EvmAdapter::new(42161, srv.url.clone(), escrow)
        .unwrap()
        .with_signer_sk(depositor_sk)
        .with_expected_escrow_code_hash(code_hash);
    let bob = EvmAdapter::new(42161, srv.url.clone(), escrow)
        .unwrap()
        .with_signer_sk(recipient_sk)
        .with_expected_escrow_code_hash(code_hash);

    // 1. Alice locks USDT on Arbitrum
    let (handle, env) = alice.fund_counterparty_lock(&params).expect("fund lock");
    assert_eq!(handle.nonce, 42);
    let expected_id = compute_evm_swap_id(
        42161,
        &escrow,
        &EvmSwapTuple {
            depositor: depositor_addr,
            recipient: recipient_addr,
            asset: usdt,
            amount: params.amount_atomic,
            claim_commitment,
            refund_commitment,
            t0,
            t1,
            nonce: 42,
        },
    );
    assert_eq!(handle.swap_id, expected_id);
    assert_eq!(alice.rebuild_from_journal(&env).unwrap().1, handle);

    // 2. Bob verifies finalized lock before funding Monero
    let verified = bob
        .verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect("verify lock finalized");
    assert_eq!(verified.chain_domain_id, "eip155:42161");
    assert_eq!(verified.amount_atomic, 1_000_000_000);

    // Adversarial: insufficient lead time before t0 MUST be rejected
    st.lock().unwrap().block_timestamp = t0 - 1_000;
    assert!(bob
        .verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .is_err());
    st.lock().unwrap().block_timestamp = lock_unix + 120;

    // Adversarial: wrong DLEQ point MUST be rejected
    assert!(matches!(
        bob.verify_lock_finalized(&params, &handle, Some(&sb_secp), &sa_ed, Some(&sb_secp), &sb_ed),
        Err(SwapError::InvalidProof(_))
    ));

    // 3. Alice signals fast-path ready after 10 XMR confs
    let ready_tx = alice.signal_xmr_locked_ready(&params, &handle).expect("setReady");
    assert!(ready_tx.is_some());
    st.lock().unwrap().stage = 2; // Ready
    assert!(matches!(
        alice.inspect_settlement(&params, &handle).unwrap(),
        CounterpartySettlementStatus::ClaimWindowOpen { .. }
    ));

    // 4. Adversarial: Bob cannot claim with wrong secret
    let mut bad_sb = sb_be;
    bad_sb[31] ^= 1;
    assert!(matches!(
        bob.claim_with_secret_s_b_at_time(&params, &handle, &bad_sb, None, lock_unix + 120),
        Err(SwapError::InvalidProof(_))
    ));

    // 5. Bob claims USDT by revealing s_b on-chain
    let _claim_tx = bob
        .claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, lock_unix + 120)
        .expect("claim");
    {
        let mut s = st.lock().unwrap();
        s.stage = 3; // Claimed
        s.revealed_secret = sb_be;
    }

    // 6. Alice inspects settlement via O(1) eth_call, recovers s_b, and derives 2-of-2 XMR spend key
    let status = alice.inspect_settlement(&params, &handle).expect("inspect claimed");
    let CounterpartySettlementStatus::Claimed { revealed_s_b_be, .. } = status else {
        panic!("expected Claimed, got {status:?}");
    };
    assert_eq!(revealed_s_b_be, sb_be);
    let sa_ed_le = mastercoin_swap::dleq::ed_reduce_mod_l(
        mastercoin_swap::dleq::U256::from_be_bytes(&sa_be),
    )
    .to_le_bytes();
    let combined_xmr_sk =
        combine_monero_spend_keys(Some(&sa_ed_le), &revealed_s_b_be)
            .expect("combine 2-of-2 xmr spend key");
    assert_ne!(monero_public_from_secret_le(&combined_xmr_sk), [0u8; 32]);

    // 7. Refund path: Alice reveals s_a, Bob inspects and recovers s_a.
    // RT-C4: refund is only safe from Pending before t0 (or at/after
    // t1); reset the mock to that early-abort state — revealing s_a
    // against the Claimed stage above must now fail closed.
    st.lock().unwrap().stage = 1; // Pending, block_timestamp << t0
    let _refund_tx = alice
        .refund_with_secret_s_a_at_time(&params, &handle, &sa_be, None, lock_unix + 120)
        .expect("refund");
    {
        let mut s = st.lock().unwrap();
        s.stage = 4; // Refunded
        s.revealed_secret = sa_be;
    }
    let refund_status = bob.inspect_settlement(&params, &handle).expect("inspect refunded");
    assert!(matches!(
        refund_status,
        CounterpartySettlementStatus::Refunded { revealed_s_a_be, .. } if revealed_s_a_be == sa_be
    ));
}

/// Live end-to-end proof running our zero-dependency Rust `EvmAdapter` (RLP + EIP-1559 ECDSA +
/// Solidity ABI + HTTP/1.1 JSON-RPC) against the REAL compiled `contracts/evm/MastercoinXmrEvmSwap.sol`
/// deployed on a real EVM (`anvil --chain-id 421614 --port 18545` or Arbitrum Sepolia RPC).
///
/// Run with:
/// `ANVIL_RPC=http://127.0.0.1:18545 ANVIL_ESCROW=0x... cargo test --release -p mastercoin-swap --test evm_adapter_slice3_e2e -- --ignored --nocapture`
#[test]
#[ignore]
fn test_evm_adapter_live_anvil_real_solidity_escrow() {
    use mastercoin_swap::adapter::evm_rpc::{parse_eth_address, EvmRpcClient};
    use mastercoin_swap::dleq::{
        ed_reduce_mod_l, prove_cross_curve_dleq, verify_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS, U256,
    };

    let rpc_url = std::env::var("ANVIL_RPC").unwrap_or_else(|_| "http://127.0.0.1:18545".into());
    let escrow_hex = std::env::var("ANVIL_ESCROW").expect("ANVIL_ESCROW=0x... required");
    let escrow = parse_eth_address(&escrow_hex).expect("parse ANVIL_ESCROW");

    // Standard Anvil test accounts #0 (Alice) and #1 (Bob)
    let alice_sk_bytes: [u8; 32] =
        hex::decode("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
            .unwrap()
            .try_into()
            .unwrap();
    let bob_sk_bytes: [u8; 32] =
        hex::decode("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
            .unwrap()
            .try_into()
            .unwrap();
    let alice_sk = Scalar::from_be_bytes_exact(&alice_sk_bytes).unwrap();
    let bob_sk = Scalar::from_be_bytes_exact(&bob_sk_bytes).unwrap();
    let alice_addr = commitment_from_secp_point(mul_g_ct(alice_sk)).unwrap();
    let bob_addr = commitment_from_secp_point(mul_g_ct(bob_sk)).unwrap();

    let rpc = EvmRpcClient::new(rpc_url.clone());
    let latest_blk = rpc.eth_get_block_by_tag("latest").expect("latest block");
    let arb_sep = chain_by_id(421614).unwrap();
    let (t0, t1) = timelocks_for(arb_sep, latest_blk.timestamp);

    let alice = EvmAdapter::new(421614, rpc_url.clone(), escrow)
        .unwrap()
        .with_signer_sk(alice_sk);
    let bob = EvmAdapter::new(421614, rpc_url.clone(), escrow)
        .unwrap()
        .with_signer_sk(bob_sk);

    // -----------------------------------------------------------------------
    // SWAP 1: HAPPY PATH (Native ETH lock -> verify -> setReady -> claim s_b -> O(1) extract)
    // -----------------------------------------------------------------------
    let (secret_a, sa_secp, sa_ed) = generate_adaptor_secret();
    let (secret_b, sb_secp, sb_ed) = generate_adaptor_secret();
    let sa_be = secret_a.to_secp_scalar().to_be_bytes();
    let sb_be = secret_b.to_secp_scalar().to_be_bytes();

    let refund_commitment = commitment_from_secp_point(mul_g_ct(secret_a.to_secp_scalar())).unwrap();
    let claim_commitment = commitment_from_secp_point(mul_g_ct(secret_b.to_secp_scalar())).unwrap();

    let params = EvmLockParams {
        chain_id: 421614,
        escrow,
        asset: [0u8; 20], // Native ETH
        amount_atomic: 100_000_000_000_000_000, // 0.1 ETH
        monero_network: MoneroNetwork::Stagenet,
        xmr_amount_piconero: 50_000_000_000,
        depositor: alice_addr,
        recipient: bob_addr,
        claim_commitment,
        refund_commitment,
        t0,
        t1,
        quote_nonce: sha256(b"live-anvil-happy-swap-v1"),
    };

    // Prove & verify 128-round cross-curve DLEQ bound to EvmAdapter domain context
    let ctx_b = bob.dleq_domain_context(&params, b"recipient");
    let (p_secp, p_ed, dleq_b) =
        prove_cross_curve_dleq(&secret_b, &ctx_b, DEFAULT_DLEQ_ROUNDS).expect("prove DLEQ");
    assert_eq!(p_secp, sb_secp);
    assert_eq!(p_ed, sb_ed);
    assert!(verify_cross_curve_dleq(&sb_secp, &sb_ed, &dleq_b, &ctx_b));

    let (handle, _env) = alice.fund_counterparty_lock(&params).expect("live anvil lock()");
    println!(
        "[LIVE-ANVIL-EVM] Swap 1 locked: tx={} swap_id=0x{} nonce={}",
        handle.lock_tx_hash,
        hex::encode(&handle.swap_id),
        handle.nonce
    );

    // Advance Anvil blocks so the "safe" finality head includes lock_block
    let _ = rpc.call_raw("anvil_mine", "[32]");

    let verified = bob
        .verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect("live anvil verify_lock_finalized");
    println!(
        "[LIVE-ANVIL-EVM] Swap 1 verified finalized at block={}",
        verified.finalized_at_height_or_slot
    );

    let ready_tx = alice
        .signal_xmr_locked_ready(&params, &handle)
        .expect("live anvil setReady()")
        .unwrap();
    println!("[LIVE-ANVIL-EVM] Swap 1 setReady tx={ready_tx}");

    let claim_tx = bob
        .claim_with_secret_s_b(&params, &handle, &sb_be, None)
        .expect("live anvil claim() with real EVM ecrecover!");
    println!("[LIVE-ANVIL-EVM] Swap 1 claim tx={claim_tx}");
    let _ = rpc.call_raw("anvil_mine", "[32]");

    let status = alice
        .inspect_settlement(&params, &handle)
        .expect("live anvil inspect_settlement");
    let CounterpartySettlementStatus::Claimed { revealed_s_b_be, .. } = status else {
        panic!("expected Claimed on real anvil, got {status:?}");
    };
    assert_eq!(revealed_s_b_be, sb_be);
    let sa_ed_le = ed_reduce_mod_l(U256::from_be_bytes(&sa_be)).to_le_bytes();
    let combined_xmr = combine_monero_spend_keys(Some(&sa_ed_le), &revealed_s_b_be).unwrap();
    println!(
        "[LIVE-ANVIL-EVM] Swap 1 O(1) revealedSecret verified -> 2-of-2 Monero spend pk={}",
        hex::encode(&monero_public_from_secret_le(&combined_xmr))
    );

    // -----------------------------------------------------------------------
    // SWAP 2: EARLY-ABORT REFUND PATH (lock -> refund with s_a -> Bob recovers s_a)
    // -----------------------------------------------------------------------
    let mut params2 = params.clone();
    params2.quote_nonce = sha256(b"live-anvil-refund-swap-v1");
    let (handle2, _) = alice
        .fund_counterparty_lock(&params2)
        .expect("live anvil lock() swap 2");
    let refund_tx = alice
        .refund_with_secret_s_a(&params2, &handle2, &sa_be, None)
        .expect("live anvil refund() with real EVM ecrecover!");
    println!("[LIVE-ANVIL-EVM] Swap 2 early-abort refund tx={refund_tx}");
    let _ = rpc.call_raw("anvil_mine", "[32]");

    let refund_status = bob
        .inspect_settlement(&params2, &handle2)
        .expect("live anvil inspect refund");
    assert!(matches!(
        refund_status,
        CounterpartySettlementStatus::Refunded { revealed_s_a_be, .. } if revealed_s_a_be == sa_be
    ));
    println!("[LIVE-ANVIL-EVM] Swap 2 O(1) revealedSecret s_a recovered by Bob! ALL PASS!");
}

#[test]
fn test_evm_rpc_security_bounds_abi_strictness_chunked_reject_and_tor_isolation() {
    // 1. B-1 regression: bounded response reader accepts <= cap and fails closed above cap
    let ok_data = vec![b'x'; 256];
    assert_eq!(
        read_bounded_evm_response(&ok_data[..], 256).unwrap().len(),
        256
    );
    let oversized = vec![b'x'; 257];
    assert!(
        read_bounded_evm_response(&oversized[..], 256).is_err(),
        "oversized EVM RPC response must fail closed"
    );

    // 2. Strict ABI uint8 Stage word decoding (must be exactly 32 bytes with zero upper 31 bytes)
    let mut valid_word = [0u8; 32];
    valid_word[31] = 2;
    assert_eq!(
        EvmSwapStage::from_abi_word(&valid_word).unwrap(),
        EvmSwapStage::Ready
    );
    let mut dirty_upper = [0u8; 32];
    dirty_upper[0] = 1;
    dirty_upper[31] = 2;
    assert!(EvmSwapStage::from_abi_word(&dirty_upper).is_err());
    let mut trailing = vec![0u8; 33];
    trailing[31] = 2;
    assert!(EvmSwapStage::from_abi_word(&trailing).is_err());

    // 3. Reject HTTP Transfer-Encoding: chunked responses fail-closed
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut req = [0u8; 4096];
            let _ = s.read(&mut req);
            let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let rpc = EvmRpcClient::new(format!("http://{addr}"));
    let err = rpc.eth_chain_id().expect_err("chunked response must fail closed");
    assert!(err.to_string().contains("chunked"));
    let _ = srv.join();

    // 4. Unique per-session Tor stream isolation tokens + explicit override
    let c1 = EvmRpcClient::new("http://127.0.0.1:8545");
    let c2 = EvmRpcClient::new("http://127.0.0.1:8545");
    assert_ne!(c1.isolation_token, c2.isolation_token);
    let c3 = c1.with_isolation_token("custom-swap-42");
    assert_eq!(c3.isolation_token, "custom-swap-42");
}

/// RT-C3 attack: a fake escrow / EOA that answers `swaps()` with
/// `Stage::Ready` (and holds zero USDT) must never trick Bob into
/// locking real XMR. `verify_lock_finalized` (and `inspect_settlement`)
/// must pin the escrow runtime bytecode at the finalized tag, and a
/// mainnet `t1` shorter than the 26 h claim window must fail closed.
#[test]
fn attack_rt_c3_verify_lock_refuses_empty_or_unpinned_bytecode_and_short_mainnet_t1() {
    // Literal pins (not the constants under test), so weakening either
    // window constant fails here.
    assert_eq!(MAINNET_CLAIM_WINDOW_SECS, 93_600);
    assert_eq!(TESTNET_CLAIM_WINDOW_SECS, 3_600);

    let depositor_sk = Scalar::from_be_bytes_mod_n(&sha256(b"alice-rt-c3-sk"));
    let depositor_addr = commitment_from_secp_point(mul_g_ct(depositor_sk)).unwrap();
    let recipient_sk = Scalar::from_be_bytes_mod_n(&sha256(b"bob-rt-c3-sk"));
    let recipient_addr = commitment_from_secp_point(mul_g_ct(recipient_sk)).unwrap();
    let escrow = [0xEE; 20];
    let usdt = ARBITRUM_ONE_USDT;

    let (secret_a, sa_secp, sa_ed) = generate_adaptor_secret();
    let (secret_b, sb_secp, sb_ed) = generate_adaptor_secret();
    let refund_commitment =
        commitment_from_secp_point(mul_g_ct(secret_a.to_secp_scalar())).unwrap();
    let claim_commitment =
        commitment_from_secp_point(mul_g_ct(secret_b.to_secp_scalar())).unwrap();

    let arb = chain_by_id(42161).unwrap();
    let lock_unix = 1_750_000_000u64;
    let (t0, t1) = timelocks_for(arb, lock_unix);
    let params = EvmLockParams {
        chain_id: 42161,
        escrow,
        asset: usdt,
        amount_atomic: 1_000_000_000,
        monero_network: MoneroNetwork::Stagenet,
        xmr_amount_piconero: 500_000_000_000,
        depositor: depositor_addr,
        recipient: recipient_addr,
        claim_commitment,
        refund_commitment,
        t0,
        t1,
        quote_nonce: sha256(b"rt-c3-quote"),
    };

    let st = Arc::new(Mutex::new(MockEvmState::base(
        42161,
        lock_unix + 60,
        7,
        2, // Ready, as a fake escrow would report
        escrow,
    )));
    let srv = MockEvmServer::start(st.clone());
    let code_hash = mock_code_hash();
    let alice = EvmAdapter::new(42161, srv.url.clone(), escrow)
        .unwrap()
        .with_signer_sk(depositor_sk)
        .with_expected_escrow_code_hash(code_hash);
    let bob_unpinned = EvmAdapter::new(42161, srv.url.clone(), escrow)
        .unwrap()
        .with_signer_sk(recipient_sk);
    let (handle, _env) = alice.fund_counterparty_lock(&params).expect("fund lock");

    // B-2: unpinned mainnet adapter must fail closed even on valid non-empty bytecode.
    let err = bob_unpinned
        .verify_escrow_bytecode("safe")
        .expect_err("unpinned mainnet bytecode must refuse")
        .to_string();
    assert!(err.contains("expected_escrow_code_hash"), "got: {err}");
    let err = bob_unpinned
        .verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect_err("unpinned mainnet verify_lock_finalized must refuse")
        .to_string();
    assert!(err.contains("expected_escrow_code_hash"), "got: {err}");

    // Positive control: the same lock verifies when the bytecode pin
    // matches the deployed code, so the refusals below are caused by
    // the bytecode/window guards and not by a broken mock.
    let bob = EvmAdapter::new(42161, srv.url.clone(), escrow)
        .unwrap()
        .with_signer_sk(recipient_sk)
        .with_expected_escrow_code_hash(code_hash);
    assert_eq!(bob.verify_escrow_bytecode("safe").expect("code hash"), code_hash);
    assert!(
        bob.verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
            .is_ok(),
        "honest escrow with matching pinned bytecode must verify"
    );

    // Attack 1: EOA / undeployed escrow (`eth_getCode == "0x"`) that
    // still answers Stage::Ready must fail closed before any XMR lock.
    st.lock().unwrap().escrow_code_hex = "0x".to_string();
    let err = bob
        .verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect_err("empty escrow bytecode must refuse")
        .to_string();
    assert!(err.contains("empty runtime bytecode"), "got: {err}");
    let err = bob
        .inspect_settlement(&params, &handle)
        .expect_err("inspect_settlement must also pin bytecode")
        .to_string();
    assert!(err.contains("empty runtime bytecode"), "got: {err}");
    st.lock().unwrap().escrow_code_hex = "0x6080604052".to_string();

    // Attack 2: deployed bytecode whose hash differs from Bob's pin
    // (fake escrow contract) must fail closed.
    let bob_wrong_pin = EvmAdapter::new(42161, srv.url.clone(), escrow)
        .unwrap()
        .with_signer_sk(recipient_sk)
        .with_expected_escrow_code_hash([0xFF; 32]);
    let err = bob_wrong_pin
        .verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect_err("unpinned escrow bytecode must refuse")
        .to_string();
    assert!(err.contains("pinned expected"), "got: {err}");

    // Attack 3: counterparty-shortened mainnet t1 (t0 + 300 s) on
    // Arbitrum One must fail closed, at params validation and so
    // before Bob locks XMR.
    let mut short = params.clone();
    short.t1 = short.t0 + 300;
    let err = bob
        .verify_lock_finalized(&short, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect_err("t1 = t0 + 300 on mainnet must refuse")
        .to_string();
    assert!(err.contains("t1 must be >= t0 + 93600"), "got: {err}");

    // Claim-window boundaries: min - 1 refused, min accepted, on both
    // Arbitrum One (42161, 93_600 s) and Arbitrum Sepolia (421614, 3_600 s).
    let mut edge = params.clone();
    edge.t1 = edge.t0 + 93_599;
    assert!(bob.validate_params(&edge).is_err(), "mainnet window 93599 must refuse");
    edge.t1 = edge.t0 + 93_600;
    assert!(bob.validate_params(&edge).is_ok(), "mainnet window 93600 must pass");
    let bob_sep = EvmAdapter::new(421614, srv.url.clone(), escrow).unwrap();
    let mut sep = params.clone();
    sep.chain_id = 421614;
    sep.t1 = sep.t0 + 3_599;
    assert!(bob_sep.validate_params(&sep).is_err(), "testnet window 3599 must refuse");
    sep.t1 = sep.t0 + 3_600;
    assert!(bob_sep.validate_params(&sep).is_ok(), "testnet window 3600 must pass");

    // A Ready swap whose remaining window at the finalized head is
    // already below the chain minimum must refuse, even though the
    // overall t1 - t0 window was valid when the swap was created.
    st.lock().unwrap().block_timestamp = t0 + 1;
    let err = bob
        .verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect_err("Ready swap with < min window left must refuse")
        .to_string();
    assert!(err.contains("claim window"), "got: {err}");
    st.lock().unwrap().block_timestamp = lock_unix + 120;

    // inspect_settlement must not report a confirmation for a lock
    // block the finalized head has not reached yet.
    st.lock().unwrap().block_number = handle.lock_block - 1;
    assert!(matches!(
        bob.inspect_settlement(&params, &handle),
        Err(SwapError::InsufficientConfirmations { have, need })
            if have == handle.lock_block - 1 && need == handle.lock_block
    ));
    st.lock().unwrap().block_number = handle.lock_block;
    assert!(matches!(
        bob.inspect_settlement(&params, &handle).unwrap(),
        CounterpartySettlementStatus::ClaimWindowOpen { confirmations: 1 }
    ));
}

/// RT-C4 + RT-H10.3: claim (`s_b`) and refund (`s_a`) must never sign or
/// broadcast a secret while the latest stage/timelock makes the reveal
/// unsafe. QA #1092 blocker 3: the pre-broadcast dry-run is LOCAL ONLY -
/// a reverting secret `eth_call` at the RPC must not block a safe reveal,
/// and no secret bytes may ever appear in an `eth_call` request.
#[test]
fn attack_rt_c4_claim_and_refund_never_broadcast_secret_when_stage_or_timelock_unsafe() {
    // Literal pin, so weakening the default margin fails here.
    assert_eq!(EVM_SECRET_REVEAL_SAFETY_MARGIN_SECS, 120);
    let margin = 120u64;

    let depositor_sk = Scalar::from_be_bytes_mod_n(&sha256(b"alice-rt-c4-sk"));
    let depositor_addr = commitment_from_secp_point(mul_g_ct(depositor_sk)).unwrap();
    let recipient_sk = Scalar::from_be_bytes_mod_n(&sha256(b"bob-rt-c4-sk"));
    let recipient_addr = commitment_from_secp_point(mul_g_ct(recipient_sk)).unwrap();
    let escrow = [0xEE; 20];
    let usdt = ARBITRUM_ONE_USDT;

    let (secret_a, _, _) = generate_adaptor_secret();
    let (secret_b, _, _) = generate_adaptor_secret();
    let sa_be = secret_a.to_secp_scalar().to_be_bytes();
    let sb_be = secret_b.to_secp_scalar().to_be_bytes();
    let refund_commitment =
        commitment_from_secp_point(mul_g_ct(secret_a.to_secp_scalar())).unwrap();
    let claim_commitment =
        commitment_from_secp_point(mul_g_ct(secret_b.to_secp_scalar())).unwrap();

    let arb = chain_by_id(42161).unwrap();
    let lock_unix = 1_750_000_000u64;
    let (t0, t1) = timelocks_for(arb, lock_unix);
    let params = EvmLockParams {
        chain_id: 42161,
        escrow,
        asset: usdt,
        amount_atomic: 1_000_000_000,
        monero_network: MoneroNetwork::Stagenet,
        xmr_amount_piconero: 500_000_000_000,
        depositor: depositor_addr,
        recipient: recipient_addr,
        claim_commitment,
        refund_commitment,
        t0,
        t1,
        quote_nonce: sha256(b"rt-c4-quote"),
    };
    let nonce = 9u64;
    let tuple = EvmSwapTuple {
        depositor: depositor_addr,
        recipient: recipient_addr,
        asset: usdt,
        amount: params.amount_atomic,
        claim_commitment,
        refund_commitment,
        t0,
        t1,
        nonce,
    };
    let handle = EvmLockHandle {
        swap_id: compute_evm_swap_id(42161, &escrow, &tuple),
        nonce,
        lock_tx_hash: format!("0x{}", "11".repeat(32)),
        lock_block: 300_000_000,
    };

    let st = Arc::new(Mutex::new(MockEvmState::base(
        42161,
        lock_unix + 60,
        42,
        1,
        escrow,
    )));
    let srv = MockEvmServer::start(st.clone());
    let code_hash = mock_code_hash();
    let alice = EvmAdapter::new(42161, srv.url.clone(), escrow)
        .unwrap()
        .with_signer_sk(depositor_sk)
        .with_expected_escrow_code_hash(code_hash);
    let bob = EvmAdapter::new(42161, srv.url.clone(), escrow)
        .unwrap()
        .with_signer_sk(recipient_sk)
        .with_expected_escrow_code_hash(code_hash);
    let broadcast_count = |st: &Arc<Mutex<MockEvmState>>| st.lock().unwrap().sent_txs.len();
    let set = |st: &Arc<Mutex<MockEvmState>>, stage: u8, ts: u64| {
        let mut s = st.lock().unwrap();
        s.stage = stage;
        s.block_timestamp = ts;
    };

    // Claim attack 1: Pending && now < t0 (counterparty could still refund).
    set(&st, 1, t0 - 1);
    assert!(bob.claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0 - 1).is_err(),
        "claim at Pending before t0 must refuse");
    assert_eq!(broadcast_count(&st), 0);

    // Claim attack 2: now + margin >= t1 (Ready, boundary and past it).
    set(&st, 2, t1 - margin);
    assert!(bob.claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t1 - margin).is_err(),
        "claim with now+margin == t1 must refuse");
    assert_eq!(broadcast_count(&st), 0);
    set(&st, 2, t1);
    assert!(bob.claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t1).is_err());
    assert_eq!(broadcast_count(&st), 0);

    // Claim attack 3 (QA #1092 blocker 3, inverted): safe stage/window,
    // and the RPC would revert a secret eth_call - but the dry-run is
    // local-only now (plus secret-free viability eth_calls), so the claim
    // must still broadcast exactly once, and the secret must never have
    // reached any eth_call request.
    set(&st, 2, t0);
    st.lock().unwrap().dry_run_revert = true;
    bob.claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0)
        .expect("local dry-run must not depend on RPC eth_call");
    assert_eq!(broadcast_count(&st), 1);
    assert!(
        st.lock().unwrap().secret_eth_call_bodies.is_empty(),
        "no claim/refund eth_call may reach the RPC in dry-run: {:?}",
        st.lock().unwrap().secret_eth_call_bodies
    );
    st.lock().unwrap().dry_run_revert = false;

    // Claim attack 4: handle swap_id does not match the canonical tuple.
    let mut bad_handle = handle.clone();
    bad_handle.swap_id = [0xFF; 32];
    assert!(bob.claim_with_secret_s_b_at_time(&params, &bad_handle, &sb_be, None, t0).is_err(),
        "mismatched swap_id must refuse");
    assert_eq!(broadcast_count(&st), 1);

    // Refund attack 1: Ready && now < t1 (claim window belongs to Bob).
    set(&st, 2, t0);
    assert!(alice.refund_with_secret_s_a_at_time(&params, &handle, &sa_be, None, t0).is_err(),
        "refund during Ready before t1 must refuse");
    assert_eq!(broadcast_count(&st), 1);

    // Refund attack 2: Pending && t0 <= now < t1, and Pending inside the
    // margin before t0 (now + margin >= t0).
    set(&st, 1, t0);
    assert!(alice.refund_with_secret_s_a_at_time(&params, &handle, &sa_be, None, t0).is_err(),
        "refund at Pending in [t0, t1) must refuse");
    assert_eq!(broadcast_count(&st), 1);
    set(&st, 1, t0 - margin);
    assert!(alice.refund_with_secret_s_a_at_time(&params, &handle, &sa_be, None, t0 - margin).is_err(),
        "refund with now+margin == t0 must refuse");
    assert_eq!(broadcast_count(&st), 1);

    // Refund attack 3 (QA #1092 blocker 3, inverted): safe early-abort
    // window, RPC would revert a secret eth_call - local dry-run must
    // still let the refund broadcast, with no secret in any eth_call.
    set(&st, 1, t0 - margin - 1);
    st.lock().unwrap().dry_run_revert = true;
    alice.refund_with_secret_s_a_at_time(&params, &handle, &sa_be, None, t0 - margin - 1)
        .expect("local dry-run must not depend on RPC eth_call");
    assert_eq!(broadcast_count(&st), 2);
    assert!(
        st.lock().unwrap().secret_eth_call_bodies.is_empty(),
        "no claim/refund eth_call may reach the RPC in dry-run"
    );
    st.lock().unwrap().dry_run_revert = false;

    // Positive controls: each safe reveal broadcasts exactly once.
    set(&st, 2, t0);
    bob.claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0).expect("Ready claim");
    assert_eq!(broadcast_count(&st), 3);
    set(&st, 1, t0);
    bob.claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0).expect("Pending>=t0 claim");
    assert_eq!(broadcast_count(&st), 4);
    set(&st, 2, t1 - margin - 1);
    bob.claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t1 - margin - 1).expect("claim just inside margin");
    assert_eq!(broadcast_count(&st), 5);
    set(&st, 1, t0 - margin - 1);
    alice.refund_with_secret_s_a_at_time(&params, &handle, &sa_be, None, t0 - margin - 1).expect("early refund");
    assert_eq!(broadcast_count(&st), 6);
    set(&st, 2, t1);
    alice.refund_with_secret_s_a_at_time(&params, &handle, &sa_be, None, t1).expect("post-t1 refund");
    assert_eq!(broadcast_count(&st), 7);
    // Final sweep: after every reveal above, no secret ever reached an
    // eth_call (neither selector nor raw secret bytes).
    let sb_hex = hex::encode(&sb_be);
    let sa_hex = hex::encode(&sa_be);
    {
        let s = st.lock().unwrap();
        assert!(
            s.secret_eth_call_bodies.is_empty(),
            "secret bytes must never leave the process via eth_call dry-run"
        );
        for body in &s.eth_call_bodies {
            let lower = body.to_ascii_lowercase();
            assert!(!lower.contains(&sb_hex), "s_b leaked in eth_call: {body}");
            assert!(!lower.contains(&sa_hex), "s_a leaked in eth_call: {body}");
        }
    }

    // RT-H10.3: a mined lock receipt with a mismatched swap_id propagates.
    st.lock().unwrap().receipt_mode = 1;
    let err = alice.fund_counterparty_lock(&params)
        .expect_err("mismatched mined receipt must propagate").to_string();
    assert!(err.contains("SwapLocked swap_id"), "got: {err}");
    // A reverted lock receipt propagates too.
    st.lock().unwrap().receipt_mode = 2;
    let err = alice.fund_counterparty_lock(&params)
        .expect_err("reverted receipt must propagate").to_string();
    assert!(err.contains("reverted"), "got: {err}");
    // Only a pending receipt falls back to the pre-computed handle.
    st.lock().unwrap().receipt_mode = 0;
    let (funded, _env) = alice.fund_counterparty_lock(&params).expect("pending falls back");
    assert_eq!(funded.nonce, 42);
    let fallback_tuple = EvmSwapTuple { nonce: 42, ..tuple.clone() };
    assert_eq!(funded.swap_id, compute_evm_swap_id(42161, &escrow, &fallback_tuple));
    assert_eq!(funded.lock_block, 300_000_000);
}

/// QA #1109 B-1 negative regression: secret-free pre-broadcast viability check
/// must refuse underfunded escrow, paused token, blacklisted escrow/payout,
/// unauthorized payout override, wrong RPC chain id, stale/future RPC timestamps,
/// and clock-straddle boundaries with zero broadcasts and zero secret eth_calls,
/// while still permitting a legitimate mid-swap blacklist rescue payout override.
#[test]
fn attack_b1_secret_reveal_pre_broadcast_viability_and_clock_drift_guards() {
    let margin = EVM_SECRET_REVEAL_SAFETY_MARGIN_SECS;
    let depositor_sk = Scalar::from_be_bytes_mod_n(&sha256(b"alice-b1-sk"));
    let depositor_addr = commitment_from_secp_point(mul_g_ct(depositor_sk)).unwrap();
    let recipient_sk = Scalar::from_be_bytes_mod_n(&sha256(b"bob-b1-sk"));
    let recipient_addr = commitment_from_secp_point(mul_g_ct(recipient_sk)).unwrap();
    let rescue_addr = [0x99; 20];
    let escrow = [0xEE; 20];

    let (secret_a, _, _) = generate_adaptor_secret();
    let (secret_b, _, _) = generate_adaptor_secret();
    let sa_be = secret_a.to_secp_scalar().to_be_bytes();
    let sb_be = secret_b.to_secp_scalar().to_be_bytes();
    let refund_commitment =
        commitment_from_secp_point(mul_g_ct(secret_a.to_secp_scalar())).unwrap();
    let claim_commitment =
        commitment_from_secp_point(mul_g_ct(secret_b.to_secp_scalar())).unwrap();

    let arb = chain_by_id(42161).unwrap();
    let lock_unix = 1_750_000_000u64;
    let (t0, t1) = timelocks_for(arb, lock_unix);
    let params = EvmLockParams {
        chain_id: 42161,
        escrow,
        asset: ARBITRUM_ONE_USDT,
        amount_atomic: 1_000_000_000,
        monero_network: MoneroNetwork::Stagenet,
        xmr_amount_piconero: 500_000_000_000,
        depositor: depositor_addr,
        recipient: recipient_addr,
        claim_commitment,
        refund_commitment,
        t0,
        t1,
        quote_nonce: sha256(b"b1-viability-quote"),
    };
    let nonce = 11u64;
    let tuple = EvmSwapTuple {
        depositor: depositor_addr,
        recipient: recipient_addr,
        asset: ARBITRUM_ONE_USDT,
        amount: params.amount_atomic,
        claim_commitment,
        refund_commitment,
        t0,
        t1,
        nonce,
    };
    let handle = EvmLockHandle {
        swap_id: compute_evm_swap_id(42161, &escrow, &tuple),
        nonce,
        lock_tx_hash: format!("0x{}", "22".repeat(32)),
        lock_block: 300_000_000,
    };

    let st = Arc::new(Mutex::new(MockEvmState::base(42161, t0, 12, 2, escrow)));
    let srv = MockEvmServer::start(st.clone());
    let code_hash = mock_code_hash();
    let alice = EvmAdapter::new(42161, srv.url.clone(), escrow)
        .unwrap()
        .with_signer_sk(depositor_sk)
        .with_expected_escrow_code_hash(code_hash);
    let bob = EvmAdapter::new(42161, srv.url.clone(), escrow)
        .unwrap()
        .with_signer_sk(recipient_sk)
        .with_expected_escrow_code_hash(code_hash);

    let assert_no_secret_leak = |st: &Arc<Mutex<MockEvmState>>| {
        let s = st.lock().unwrap();
        assert!(s.secret_eth_call_bodies.is_empty());
        let sb_hex = hex::encode(&sb_be);
        let sa_hex = hex::encode(&sa_be);
        for body in &s.eth_call_bodies {
            let lower = body.to_ascii_lowercase();
            assert!(!lower.contains(&sb_hex), "s_b leaked in eth_call");
            assert!(!lower.contains(&sa_hex), "s_a leaked in eth_call");
        }
    };

    // 1. Underfunded ERC-20 escrow blocks both claim and refund.
    st.lock().unwrap().escrow_token_balance = params.amount_atomic - 1;
    let err = bob
        .claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0)
        .expect_err("underfunded escrow must block claim")
        .to_string();
    assert!(err.contains("balanceOf"), "got: {err}");
    st.lock().unwrap().stage = 1;
    st.lock().unwrap().block_timestamp = t0 - margin - 1;
    let err = alice
        .refund_with_secret_s_a_at_time(&params, &handle, &sa_be, None, t0 - margin - 1)
        .expect_err("underfunded escrow must block refund")
        .to_string();
    assert!(err.contains("balanceOf"), "got: {err}");
    assert_eq!(st.lock().unwrap().sent_txs.len(), 0);
    st.lock().unwrap().escrow_token_balance = params.amount_atomic;

    // 2. Paused token blocks claim and refund.
    st.lock().unwrap().token_paused = true;
    let err = alice
        .refund_with_secret_s_a_at_time(&params, &handle, &sa_be, None, t0 - margin - 1)
        .expect_err("paused token must block refund")
        .to_string();
    assert!(err.contains("PAUSED"), "got: {err}");
    st.lock().unwrap().stage = 2;
    st.lock().unwrap().block_timestamp = t0;
    let err = bob
        .claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0)
        .expect_err("paused token must block claim")
        .to_string();
    assert!(err.contains("PAUSED"), "got: {err}");
    assert_eq!(st.lock().unwrap().sent_txs.len(), 0);
    st.lock().unwrap().token_paused = false;

    // 3. Wrong decimals blocks claim.
    st.lock().unwrap().token_decimals = 18;
    let err = bob
        .claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0)
        .expect_err("wrong decimals must block claim")
        .to_string();
    assert!(err.contains("decimals()"), "got: {err}");
    assert_eq!(st.lock().unwrap().sent_txs.len(), 0);
    st.lock().unwrap().token_decimals = 6;

    // 4. Blacklisted escrow blocks claim and refund.
    st.lock().unwrap().blacklisted = vec![escrow];
    let err = bob
        .claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0)
        .expect_err("blacklisted escrow must block claim")
        .to_string();
    assert!(err.contains("BLACKLISTED escrow"), "got: {err}");
    assert_eq!(st.lock().unwrap().sent_txs.len(), 0);

    // 5. Blacklisted recipient blocks default claim, but clean rescue override succeeds.
    st.lock().unwrap().blacklisted = vec![recipient_addr];
    let err = bob
        .claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0)
        .expect_err("blacklisted default payout must block claim")
        .to_string();
    assert!(err.contains("BLACKLISTED payout"), "got: {err}");
    assert_eq!(st.lock().unwrap().sent_txs.len(), 0);
    // Unauthorized override by non-recipient fails before reveal.
    let err = alice
        .claim_with_secret_s_b_at_time(&params, &handle, &sb_be, Some(&format!("0x{}", hex::encode(&rescue_addr))), t0)
        .expect_err("unauthorized payout override must block claim")
        .to_string();
    assert!(err.contains("unauthorized payout override"), "got: {err}");
    assert_eq!(st.lock().unwrap().sent_txs.len(), 0);
    // Legitimate rescue override by recipient succeeds.
    bob.claim_with_secret_s_b_at_time(&params, &handle, &sb_be, Some(&format!("0x{}", hex::encode(&rescue_addr))), t0)
        .expect("clean rescue payout override by recipient must succeed");
    assert_eq!(st.lock().unwrap().sent_txs.len(), 1);
    st.lock().unwrap().blacklisted.clear();

    // 6. Wrong RPC chain_id blocks reveal.
    st.lock().unwrap().chain_id = 1;
    let err = bob
        .claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0)
        .expect_err("chain_id mismatch must block claim")
        .to_string();
    assert!(err.contains("chain_id"), "got: {err}");
    assert_eq!(st.lock().unwrap().sent_txs.len(), 1);
    st.lock().unwrap().chain_id = 42161;

    // 7. Stale / future RPC latest timestamp beyond drift bounds blocks reveal.
    st.lock().unwrap().block_timestamp = t0 - MAX_EVM_SEQUENCER_STALL_SECS - 1;
    let err = bob
        .claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0)
        .expect_err("stalled RPC latest timestamp must block claim")
        .to_string();
    assert!(err.contains("sequencer stall"), "got: {err}");
    st.lock().unwrap().block_timestamp = t0 + MAX_EVM_RPC_TIMESTAMP_AHEAD_SECS + 1;
    let err = bob
        .claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0)
        .expect_err("future RPC latest timestamp must block claim")
        .to_string();
    assert!(err.contains("implausibly ahead"), "got: {err}");
    assert_eq!(st.lock().unwrap().sent_txs.len(), 1);

    // 8. Clock straddle within drift bound must still fail closed.
    // Pending claim: RPC pretends t0+10 while local clock is t0-10.
    st.lock().unwrap().stage = 1;
    st.lock().unwrap().block_timestamp = t0 + 10;
    assert!(
        bob.claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t0 - 10).is_err(),
        "lying RPC past t0 while local clock < t0 must refuse Pending claim"
    );
    // Ready claim: RPC lags at t1-margin-10 while local clock is t1-margin.
    st.lock().unwrap().stage = 2;
    st.lock().unwrap().block_timestamp = t1 - margin - 10;
    assert!(
        bob.claim_with_secret_s_b_at_time(&params, &handle, &sb_be, None, t1 - margin).is_err(),
        "lagging RPC behind t1-margin while local clock at boundary must refuse claim"
    );
    // Pending early refund: RPC lags at t0-margin-10 while local clock is t0-margin.
    st.lock().unwrap().stage = 1;
    st.lock().unwrap().block_timestamp = t0 - margin - 10;
    assert!(
        alice.refund_with_secret_s_a_at_time(&params, &handle, &sa_be, None, t0 - margin).is_err(),
        "lagging RPC behind t0-margin while local clock at boundary must refuse early refund"
    );
    // Post-t1 refund: RPC jumps to t1+10 while local clock is t1-10.
    st.lock().unwrap().stage = 2;
    st.lock().unwrap().block_timestamp = t1 + 10;
    assert!(
        alice.refund_with_secret_s_a_at_time(&params, &handle, &sa_be, None, t1 - 10).is_err(),
        "lying RPC past t1 while local clock < t1 must refuse refund"
    );
    assert_eq!(st.lock().unwrap().sent_txs.len(), 1);

    // 9. Production trait entry samples real SystemTime and refuses a stalled mock head.
    st.lock().unwrap().block_timestamp = t0;
    let err = bob
        .claim_with_secret_s_b(&params, &handle, &sb_be, None)
        .expect_err("production claim entry must reject stale head against SystemTime")
        .to_string();
    assert!(err.contains("sequencer stall"), "got: {err}");
    assert_eq!(st.lock().unwrap().sent_txs.len(), 1);

    // 10. Native ETH underfunded escrow blocks claim.
    let mut eth_params = params.clone();
    eth_params.asset = [0u8; 20];
    let eth_tuple = EvmSwapTuple { asset: [0u8; 20], ..tuple.clone() };
    let eth_handle = EvmLockHandle {
        swap_id: compute_evm_swap_id(42161, &escrow, &eth_tuple),
        ..handle.clone()
    };
    st.lock().unwrap().eth_balance = eth_params.amount_atomic - 1;
    let err = bob
        .claim_with_secret_s_b_at_time(&eth_params, &eth_handle, &sb_be, None, t0)
        .expect_err("underfunded native ETH escrow must block claim")
        .to_string();
    assert!(err.contains("native ETH escrow"), "got: {err}");
    assert_eq!(st.lock().unwrap().sent_txs.len(), 1);

    // Confirm secret-free eth_calls actually executed, and zero secret bytes leaked.
    let balance_of_sel = hex::encode(&abi_selector("balanceOf(address)"));
    let paused_sel = hex::encode(&abi_selector("paused()"));
    {
        let s = st.lock().unwrap();
        assert!(s.eth_call_bodies.iter().any(|b| b.contains(&balance_of_sel)));
        assert!(s.eth_call_bodies.iter().any(|b| b.contains(&paused_sel)));
    }
    assert_no_secret_leak(&st);
}

/// QA #1109 B-2 negative regression: `verify_lock_finalized` must fail closed
/// on unpinned mainnet escrow bytecode, non-canonical mainnet ERC-20 assets,
/// paused/blacklisted/wrong-decimals tokens, and underfunded ERC-20 or native
/// ETH escrow balances (while leaving unpinned testnet functioning).
#[test]
fn attack_b2_verify_lock_finalized_requires_mainnet_pin_canonical_asset_health_and_balance() {
    let depositor_sk = Scalar::from_be_bytes_mod_n(&sha256(b"alice-b2-sk"));
    let depositor_addr = commitment_from_secp_point(mul_g_ct(depositor_sk)).unwrap();
    let recipient_sk = Scalar::from_be_bytes_mod_n(&sha256(b"bob-b2-sk"));
    let recipient_addr = commitment_from_secp_point(mul_g_ct(recipient_sk)).unwrap();
    let escrow = [0xEE; 20];

    let (secret_a, sa_secp, sa_ed) = generate_adaptor_secret();
    let (secret_b, sb_secp, sb_ed) = generate_adaptor_secret();
    let refund_commitment =
        commitment_from_secp_point(mul_g_ct(secret_a.to_secp_scalar())).unwrap();
    let claim_commitment =
        commitment_from_secp_point(mul_g_ct(secret_b.to_secp_scalar())).unwrap();

    let arb = chain_by_id(42161).unwrap();
    let lock_unix = 1_750_000_000u64;
    let (t0, t1) = timelocks_for(arb, lock_unix);
    let params = EvmLockParams {
        chain_id: 42161,
        escrow,
        asset: ARBITRUM_ONE_USDT,
        amount_atomic: 1_000_000_000,
        monero_network: MoneroNetwork::Stagenet,
        xmr_amount_piconero: 500_000_000_000,
        depositor: depositor_addr,
        recipient: recipient_addr,
        claim_commitment,
        refund_commitment,
        t0,
        t1,
        quote_nonce: sha256(b"b2-verify-quote"),
    };
    let nonce = 5u64;
    let tuple = EvmSwapTuple {
        depositor: depositor_addr,
        recipient: recipient_addr,
        asset: ARBITRUM_ONE_USDT,
        amount: params.amount_atomic,
        claim_commitment,
        refund_commitment,
        t0,
        t1,
        nonce,
    };
    let handle = EvmLockHandle {
        swap_id: compute_evm_swap_id(42161, &escrow, &tuple),
        nonce,
        lock_tx_hash: format!("0x{}", "33".repeat(32)),
        lock_block: 300_000_000,
    };

    let st = Arc::new(Mutex::new(MockEvmState::base(42161, lock_unix + 60, 6, 2, escrow)));
    let srv = MockEvmServer::start(st.clone());
    let code_hash = mock_code_hash();
    let bob = EvmAdapter::new(42161, srv.url.clone(), escrow)
        .unwrap()
        .with_expected_escrow_code_hash(code_hash);

    // Positive control passes.
    bob.verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect("canonical pinned funded healthy mainnet lock must verify");

    // 1. Unpinned mainnet refuses verify_escrow_bytecode & verify_lock_finalized.
    let bob_unpinned = EvmAdapter::new(42161, srv.url.clone(), escrow).unwrap();
    let err = bob_unpinned
        .verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect_err("unpinned mainnet must refuse verify_lock_finalized")
        .to_string();
    assert!(err.contains("expected_escrow_code_hash"), "got: {err}");

    // 2. Non-canonical ERC-20 asset on mainnet fails closed.
    let fake_token = [0xFD; 20];
    let mut bad_asset = params.clone();
    bad_asset.asset = fake_token;
    let bad_tuple = EvmSwapTuple { asset: fake_token, ..tuple.clone() };
    let bad_handle = EvmLockHandle {
        swap_id: compute_evm_swap_id(42161, &escrow, &bad_tuple),
        ..handle.clone()
    };
    let err = bob
        .verify_lock_finalized(&bad_asset, &bad_handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect_err("non-canonical mainnet asset must refuse")
        .to_string();
    assert!(err.contains("non-canonical ERC-20 asset"), "got: {err}");

    // 3. Paused token refuses.
    st.lock().unwrap().token_paused = true;
    let err = bob
        .verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect_err("paused token must refuse")
        .to_string();
    assert!(err.contains("PAUSED"), "got: {err}");
    st.lock().unwrap().token_paused = false;

    // 4. Blacklisted depositor, recipient, and escrow each refuse.
    for (role, addr) in [
        ("depositor", depositor_addr),
        ("recipient", recipient_addr),
        ("escrow", escrow),
    ] {
        st.lock().unwrap().blacklisted = vec![addr];
        let err = bob
            .verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
            .expect_err("blacklisted party must refuse")
            .to_string();
        assert!(err.contains("BLACKLISTED") && err.contains(role), "role={role} got: {err}");
    }
    st.lock().unwrap().blacklisted.clear();

    // 5. Wrong canonical decimals() refuses.
    st.lock().unwrap().token_decimals = 18;
    let err = bob
        .verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect_err("wrong decimals must refuse")
        .to_string();
    assert!(err.contains("decimals()"), "got: {err}");
    st.lock().unwrap().token_decimals = 6;

    // 6. Underfunded ERC-20 escrow balanceOf refuses.
    st.lock().unwrap().escrow_token_balance = params.amount_atomic - 1;
    let err = bob
        .verify_lock_finalized(&params, &handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect_err("underfunded ERC-20 escrow must refuse")
        .to_string();
    assert!(err.contains("balanceOf"), "got: {err}");
    st.lock().unwrap().escrow_token_balance = params.amount_atomic;

    // 7. Underfunded native ETH escrow eth_getBalance refuses.
    let mut eth_params = params.clone();
    eth_params.asset = [0u8; 20];
    let eth_tuple = EvmSwapTuple { asset: [0u8; 20], ..tuple.clone() };
    let eth_handle = EvmLockHandle {
        swap_id: compute_evm_swap_id(42161, &escrow, &eth_tuple),
        ..handle.clone()
    };
    st.lock().unwrap().eth_balance = eth_params.amount_atomic - 1;
    let err = bob
        .verify_lock_finalized(&eth_params, &eth_handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect_err("underfunded native ETH escrow must refuse")
        .to_string();
    assert!(err.contains("native ETH escrow"), "got: {err}");

    // 8. Testnet (421614) without explicit pin remains allowed.
    st.lock().unwrap().chain_id = 421614;
    let bob_testnet = EvmAdapter::new(421614, srv.url.clone(), escrow).unwrap();
    let sep = chain_by_id(421614).unwrap();
    let (sep_t0, sep_t1) = timelocks_for(sep, lock_unix);
    let sep_params = EvmLockParams {
        chain_id: 421614,
        t0: sep_t0,
        t1: sep_t1,
        ..params.clone()
    };
    let sep_tuple = EvmSwapTuple { t0: sep_t0, t1: sep_t1, ..tuple };
    let sep_handle = EvmLockHandle {
        swap_id: compute_evm_swap_id(421614, &escrow, &sep_tuple),
        ..handle
    };
    bob_testnet
        .verify_lock_finalized(&sep_params, &sep_handle, Some(&sa_secp), &sa_ed, Some(&sb_secp), &sb_ed)
        .expect("unpinned testnet verify_lock_finalized should stay permitted");
}
