//! Adversarial Security Test Suite for Trustless BTC <-> EVM USDT & USDC Atomic Swaps
//! (#885 / #891).
//!
//! Negative tests proving fail-closed refusal for every cross-chain stablecoin & adaptor-sig
//! failure mode:
//! 1. Canonical USDT & USDC pinning + decimals per chain (Arbitrum, Base, Ethereum)
//! 2. Fake / upgradeable proxy escrow bytecode (EIP-1167, DELEGATECALL, CALLCODE, SELFDESTRUCT, hash mismatch)
//! 3. USDT non-standard missing-bool return (`SafeERC20` semantics) vs `false` / malformed returns
//! 4. Fee-on-transfer / rebasing short deposit (`balanceOf` delta mismatch & underfunded escrow)
//! 5. Blacklisted recipient / depositor / escrow (`isBlackListed` / `isBlacklisted`) & `paused()`
//! 6. L2 sequencer outage / stale finalized head (`> 30 min` lag)
//! 7. Timelock asymmetry (`>= 26h` post-BTC-CSV margin) & BTC reorg / near-expiry claim window (CSV & CLTV)
//! 8. Rogue-key & mempool RBF key-path double-spend theft attempts
//! 9. Mandatory `mastercoin-preflight` fail-closed gate before signing or funding

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_swap::adapter::evm::{
    canonical_evm_asset, chain_by_id, commitment_from_secp_point, detect_proxy_or_mutable_opcodes,
    resolve_evm_asset_address, timelocks_for, EvmAdapter, EvmLockParams, ARBITRUM_ONE_USDC,
    ARBITRUM_ONE_USDT, BASE_USDC, BASE_USDT, ETHEREUM_USDC, ETHEREUM_USDT,
    MAX_EVM_SEQUENCER_STALL_SECS,
};
use mastercoin_swap::adapter::evm_rpc::{
    abi_encode_erc20_transfer, abi_selector, decode_safe_erc20_return, EvmSwapStage,
};
use mastercoin_swap::btc_evm_swap::{
    btc_evm_timelocks_for, btc_locker_extract_and_claim_evm, btc_locker_verify_and_presign_claim_at_time,
    btc_locker_verify_evm_and_fund_btc, btc_locker_verify_evm_and_fund_btc_at_time,
    derive_btc_evm_lock_bundle_at_time, ensure_evm_sequencer_fresh_at_time, ensure_safe_btc_claim_window,
    ensure_safe_cltv_claim_window, evm_depositor_lock_asset_at_time, evm_depositor_mark_ready,
    evm_depositor_partial_sign_claim, evm_depositor_verify_and_claim_btc, musig2_generate_nonce,
    run_btc_evm_mandatory_preflight, run_btc_evm_mandatory_preflight_at_time,
    validate_btc_evm_timelocks_at_time, BtcEvmSwapTerms, DEFAULT_BTC_CLAIM_SAFETY_BLOCKS,
    DEFAULT_BTC_EVM_CSV_BLOCKS, MAINNET_POST_BTC_EVM_MARGIN_SECS,
};
use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::monero_leg::{keccak256, MoneroNetwork};
use mastercoin_swap::safety_receipt::{
    fetch_live_evm_escrow_state_for_swap, verify_btc_usdt_arb_preflight_at_time, verify_btc_xmr_preflight,
    BtcUsdtArbPreflightInput, ObservedEvmEscrowState,
};
use mastercoin_swap::secp340::{
    bip340_sign, bip340_verify, mul_g_ct, taproot_tweak_seckey, Scalar,
};
use mastercoin_swap::taproot_leg::{BitcoinTaprootLeg, TaprootNetwork};
use mastercoin_wire::address::{Address, AddressKind, Network as WireNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

struct MockRpcServer {
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockRpcServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rpc");
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handler = Arc::new(handler);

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
                        let resp_body = handler(body);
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
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockRpcServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[derive(Default)]
struct AdversarialEvmState {
    chain_id: u64,
    block_number: u64,
    block_timestamp: u64,
    escrow_code: Vec<u8>,
    stage: u8,
    token_decimals: u8,
    token_paused: bool,
    /// Addresses blacklisted via USDT `isBlackListed(address)`.
    usdt_blacklisted: HashSet<String>,
    /// Addresses blacklisted via USDC `isBlacklisted(address)`.
    usdc_blacklisted: HashSet<String>,
    /// Simulated fee-on-transfer deduction in basis points (e.g. 100 = 1% fee).
    fee_on_transfer_bps: u128,
    escrow_token_balance: u128,
    allowance: u128,
    /// Raw return bytes for `transfer(address,uint256)` eth_call dry-runs (empty = legacy USDT).
    transfer_call_return: Vec<u8>,
    raw_txs_sent: usize,
}

fn spawn_adversarial_evm(state: Arc<Mutex<AdversarialEvmState>>) -> MockRpcServer {
    let sel_allowance = hex::encode(&abi_selector("allowance(address,address)"));
    let sel_balance_of = hex::encode(&abi_selector("balanceOf(address)"));
    let sel_decimals = hex::encode(&abi_selector("decimals()"));
    let sel_paused = hex::encode(&abi_selector("paused()"));
    let sel_bl_usdt = hex::encode(&abi_selector("isBlackListed(address)"));
    let sel_bl_usdc = hex::encode(&abi_selector("isBlacklisted(address)"));
    let sel_transfer = hex::encode(&abi_selector("transfer(address,uint256)"));
    let sel_next_nonce = hex::encode(&abi_selector("nextNonce()"));
    let sel_swaps = hex::encode(&abi_selector("swaps(bytes32)"));
    let sel_lock = hex::encode(&abi_selector(
        "lock(address,address,uint256,address,address,uint64,uint64)",
    ));
    let sel_set_ready = hex::encode(&abi_selector(
        "setReady((address,address,address,uint256,address,address,uint64,uint64,uint256))",
    ));

    MockRpcServer::start(move |body| {
        let mut st = state.lock().unwrap();
        if body.contains(r#""method":"eth_chainId""#) {
            return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:x}"}}"#, st.chain_id);
        }
        if body.contains(r#""method":"eth_gasPrice""#) {
            return r#"{"jsonrpc":"2.0","id":1,"result":"0x1312d00"}"#.to_string();
        }
        if body.contains(r#""method":"eth_getTransactionCount""#) {
            return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:x}"}}"#, st.raw_txs_sent);
        }
        if body.contains(r#""method":"eth_getCode""#) {
            return format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#,
                hex::encode(&st.escrow_code)
            );
        }
        if body.contains(r#""method":"eth_getBlockByNumber""#) {
            return format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"number":"0x{:x}","timestamp":"0x{:x}"}}}}"#,
                st.block_number, st.block_timestamp
            );
        }
        if body.contains(r#""method":"eth_call""#) {
            if body.contains(&sel_paused) {
                let mut w = [0u8; 32];
                w[31] = u8::from(st.token_paused);
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            if let Some(pos) = body.find(&sel_bl_usdt) {
                let arg_hex = body.get(pos + 8 + 24..pos + 8 + 64).unwrap_or("").to_ascii_lowercase();
                let mut w = [0u8; 32];
                w[31] = u8::from(st.usdt_blacklisted.contains(&arg_hex));
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            if let Some(pos) = body.find(&sel_bl_usdc) {
                let arg_hex = body.get(pos + 8 + 24..pos + 8 + 64).unwrap_or("").to_ascii_lowercase();
                let mut w = [0u8; 32];
                w[31] = u8::from(st.usdc_blacklisted.contains(&arg_hex));
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            if body.contains(&sel_decimals) {
                let mut w = [0u8; 32];
                w[31] = st.token_decimals;
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            if body.contains(&sel_balance_of) {
                let mut w = [0u8; 32];
                w[16..32].copy_from_slice(&st.escrow_token_balance.to_be_bytes());
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            if body.contains(&sel_allowance) {
                let mut w = [0u8; 32];
                w[16..32].copy_from_slice(&st.allowance.to_be_bytes());
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            if body.contains(&sel_transfer) {
                return format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#,
                    hex::encode(&st.transfer_call_return)
                );
            }
            if body.contains(&sel_next_nonce) {
                let mut w = [0u8; 32];
                w[31] = 1;
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            if body.contains(&sel_swaps) {
                let mut w = [0u8; 32];
                w[31] = st.stage;
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&[0u8; 32]));
        }
        if body.contains(r#""method":"eth_sendRawTransaction""#) {
            st.raw_txs_sent += 1;
            if let Some(pos) = body.find(&sel_lock) {
                if let Some(amt_hex) = body.get(pos + 8 + 128..pos + 8 + 192) {
                    if let Ok(b) = hex::decode(amt_hex) {
                        if b.len() == 32 {
                            let amt = u128::from_be_bytes(b[16..32].try_into().unwrap());
                            let fee = amt.saturating_mul(st.fee_on_transfer_bps) / 10_000;
                            st.escrow_token_balance =
                                st.escrow_token_balance.saturating_add(amt.saturating_sub(fee));
                        }
                    }
                }
                st.stage = 1;
                st.block_number += 1;
            } else if body.contains(&sel_set_ready) {
                st.stage = 2;
                st.block_number += 1;
            }
            let h = hex::encode(&sha256(&st.raw_txs_sent.to_be_bytes()));
            return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{h}"}}"#);
        }
        r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#.to_string()
    })
}

fn make_btc_evm_fixture(
    chain_id: u64,
    asset: [u8; 20],
    now_unix: u64,
) -> (
    Scalar,
    Scalar,
    Scalar,
    Scalar,
    Scalar,
    Scalar,
    BtcEvmSwapTerms,
) {
    let alice_evm_sk = Scalar::from_be_bytes_mod_n(&sha256(b"adv-alice-evm"));
    let bob_evm_sk = Scalar::from_be_bytes_mod_n(&sha256(b"adv-bob-evm"));
    let bob_btc_sk = Scalar::from_be_bytes_mod_n(&sha256(b"adv-bob-btc-internal"));
    let alice_btc_sk = Scalar::from_be_bytes_mod_n(&sha256(b"adv-alice-btc-claim"));
    let bob_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"adv-bob-btc-refund"));
    let t_sk = Scalar::from_be_bytes_mod_n(&sha256(b"adv-adaptor-t"));

    let alice_addr = commitment_from_secp_point(mul_g_ct(alice_evm_sk)).unwrap();
    let bob_addr = commitment_from_secp_point(mul_g_ct(bob_evm_sk)).unwrap();
    let chain = chain_by_id(chain_id).unwrap();
    let (t0, t1) = btc_evm_timelocks_for(chain, DEFAULT_BTC_EVM_CSV_BLOCKS, now_unix);

    let terms = BtcEvmSwapTerms {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: chain_id,
        escrow: [0xEE; 20],
        evm_asset: asset,
        btc_amount_sats: 150_000,
        evm_amount_atomic: 100_000_000, // 100.000000 USDT/USDC (6 decimals)
        csv_btc_blocks: DEFAULT_BTC_EVM_CSV_BLOCKS,
        evm_depositor: alice_addr,
        evm_recipient: bob_addr,
        btc_locker_internal_pubkey: mul_g_ct(bob_btc_sk).to_compressed_bytes(),
        btc_taker_claim_pubkey: mul_g_ct(alice_btc_sk).to_compressed_bytes(),
        btc_locker_refund_xonly: mul_g_ct(bob_refund_sk).x_only_bytes(),
        t0_unix: t0,
        t1_unix: t1,
        quote_nonce: sha256(b"adv-quote-nonce"),
    };
    (
        alice_evm_sk,
        bob_evm_sk,
        bob_btc_sk,
        alice_btc_sk,
        bob_refund_sk,
        t_sk,
        terms,
    )
}

#[test]
fn test_canonical_usdt_usdc_pinning_and_decimals_across_arbitrum_base_ethereum() {
    // Canonical addresses + 6-decimal pinning across Arbitrum (42161), Base (8453), Ethereum (1)
    let cases = [
        (42161u64, "usdt", ARBITRUM_ONE_USDT, "USDT", 6u8),
        (42161, "usdc", ARBITRUM_ONE_USDC, "USDC", 6),
        (8453, "usdt", BASE_USDT, "USDT", 6),
        (8453, "usdc", BASE_USDC, "USDC", 6),
        (1, "usdt", ETHEREUM_USDT, "USDT", 6),
        (1, "usdc", ETHEREUM_USDC, "USDC", 6),
    ];
    for (chain_id, spec, expected_addr, expected_sym, expected_dec) in cases {
        let resolved = resolve_evm_asset_address(chain_id, spec).expect("canonical resolution");
        assert_eq!(resolved, expected_addr, "chain {chain_id} {spec} address mismatch");
        let meta = canonical_evm_asset(chain_id, &resolved).expect("canonical metadata");
        assert_eq!(meta.symbol, expected_sym);
        assert_eq!(meta.decimals, expected_dec);
    }

    // Wrong decimals() on-chain (e.g. spoofed 18-decimal token pretending to be 6-decimal USDT) -> REFUSE
    let now = 1_800_000_000u64;
    let evm_state = Arc::new(Mutex::new(AdversarialEvmState {
        chain_id: 8453,
        block_number: 20_000_000,
        block_timestamp: now,
        escrow_code: b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:immutable".to_vec(),
        stage: 2,
        token_decimals: 18, // WRONG! Base USDC must be 6 decimals
        escrow_token_balance: 100_000_000,
        allowance: 100_000_000,
        ..Default::default()
    }));
    let evm_srv = spawn_adversarial_evm(evm_state.clone());
    let (alice_sk, _, _, _, _, t_sk, terms) = make_btc_evm_fixture(8453, BASE_USDC, now);
    let t_pt = mul_g_ct(t_sk);
    let r_pt = mul_g_ct(Scalar::from_u64(9999));
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now).unwrap();
    let code_hash = keccak256(&evm_state.lock().unwrap().escrow_code);
    let adapter = EvmAdapter::new(8453, format!("http://{}", evm_srv.addr), [0xEE; 20])
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_expected_escrow_code_hash(code_hash);
    // The read-only token-health probe still refuses the spoofed
    // decimals() directly; the fund-moving lock on this mainnet
    // fixture is refused even earlier, because new mainnet swaps are
    // refused until external audit. Zero transactions either way.
    let dec_err = adapter
        .check_token_freeze_and_pause(
            &terms.evm_asset,
            &terms.evm_depositor,
            &terms.evm_recipient,
            &[0xEE; 20],
            "latest",
        )
        .expect_err("wrong on-chain decimals() must fail closed");
    assert!(dec_err.to_string().contains("decimals()"), "got: {dec_err}");
    let err = evm_depositor_lock_asset_at_time(&adapter, &bundle, now)
        .expect_err("mainnet lock must refuse before any broadcast");
    assert!(
        err.to_string()
            .contains("refuse new mainnet swaps until external audit"),
        "got: {err}"
    );
    assert_eq!(evm_state.lock().unwrap().raw_txs_sent, 0);

    // Unpinned non-canonical mainnet ERC-20 must fail closed on Alice lock
    let mut bad_terms = terms.clone();
    bad_terms.evm_asset = [0x42; 20];
    let bad_bundle = derive_btc_evm_lock_bundle_at_time(&bad_terms, t_pt, r_pt, now).unwrap();
    let err2 = evm_depositor_lock_asset_at_time(&adapter, &bad_bundle, now)
        .expect_err("unpinned mainnet ERC-20 must fail closed");
    assert!(err2.to_string().contains("non-canonical"), "got: {err2}");
}

#[test]
fn test_fake_and_upgradeable_proxy_escrow_bytecode_refused_fail_closed() {
    // 1. EIP-1167 minimal proxy clone bytecode -> REFUSED even without hash pin
    let eip1167_proxy: Vec<u8> = hex::decode(
        "363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3",
    )
    .unwrap();
    let err = detect_proxy_or_mutable_opcodes(&eip1167_proxy)
        .expect_err("EIP-1167 minimal proxy must be refused");
    assert!(err.to_string().contains("EIP-1167"), "got: {err}");

    // 2. Arbitrary upgradeable proxy containing DELEGATECALL (0xf4) -> REFUSED
    let delegatecall_proxy = vec![0x60, 0x00, 0x35, 0xf4, 0x00];
    let err = detect_proxy_or_mutable_opcodes(&delegatecall_proxy)
        .expect_err("DELEGATECALL proxy must be refused");
    assert!(err.to_string().contains("DELEGATECALL"), "got: {err}");

    // 3. Mutable escrow containing SELFDESTRUCT (0xff) -> REFUSED
    let selfdestruct_code = vec![0x60, 0x00, 0xff];
    let err = detect_proxy_or_mutable_opcodes(&selfdestruct_code)
        .expect_err("SELFDESTRUCT escrow must be refused");
    assert!(err.to_string().contains("SELFDESTRUCT"), "got: {err}");

    // 4. Immutable escrow where 0xf4/0xff appear ONLY inside PUSH32 immediate data -> ALLOWED
    let mut immutable_with_push_data = vec![0x7f]; // PUSH32
    immutable_with_push_data.extend_from_slice(&[0xf4; 16]);
    immutable_with_push_data.extend_from_slice(&[0xff; 16]);
    immutable_with_push_data.push(0x00); // STOP
    assert!(
        detect_proxy_or_mutable_opcodes(&immutable_with_push_data).is_ok(),
        "PUSH32 immediate bytes must not trigger false-positive proxy detection"
    );

    // 5. Live adapter & preflight refuse DELEGATECALL proxy even if hash matches the proxy!
    let now = 1_800_000_000u64;
    let evm_state = Arc::new(Mutex::new(AdversarialEvmState {
        chain_id: 42161,
        block_number: 290_000_000,
        block_timestamp: now,
        escrow_code: eip1167_proxy.clone(),
        stage: 2,
        token_decimals: 6,
        escrow_token_balance: 100_000_000,
        allowance: 100_000_000,
        ..Default::default()
    }));
    let evm_srv = spawn_adversarial_evm(evm_state.clone());
    let (alice_sk, _, _, _, _, t_sk, terms) = make_btc_evm_fixture(42161, ARBITRUM_ONE_USDT, now);
    let t_pt = mul_g_ct(t_sk);
    let r_pt = mul_g_ct(Scalar::from_u64(8888));
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now).unwrap();
    let proxy_hash = keccak256(&eip1167_proxy);
    let adapter = EvmAdapter::new(42161, format!("http://{}", evm_srv.addr), [0xEE; 20])
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_expected_escrow_code_hash(proxy_hash);
    // The read-only bytecode probe still refuses the proxy escrow
    // directly, even though its hash matches the pin; the fund-moving
    // lock on this mainnet fixture is refused even earlier, because
    // new mainnet swaps are refused until external audit.
    let code_err = adapter
        .verify_escrow_bytecode("latest")
        .expect_err("proxy escrow must be refused even when code hash matches");
    assert!(code_err.to_string().contains("proxy"), "got: {code_err}");
    let lock_err = evm_depositor_lock_asset_at_time(&adapter, &bundle, now)
        .expect_err("mainnet lock must refuse before any broadcast");
    assert!(
        lock_err
            .to_string()
            .contains("refuse new mainnet swaps until external audit"),
        "got: {lock_err}"
    );
    assert_eq!(evm_state.lock().unwrap().raw_txs_sent, 0);

    // Preflight receipt also fails closed on proxy bytecode
    let obs = fetch_live_evm_escrow_state_for_swap(
        &format!("http://{}", evm_srv.addr),
        None,
        42161,
        &[0xEE; 20],
        &ARBITRUM_ONE_USDT,
        &terms.evm_depositor,
        &terms.evm_recipient,
        &[0xAA; 32],
    )
    .expect("fetch obs");
    assert!(obs.escrow_has_proxy_or_mutable_opcodes);
    let btc_refund_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2tr(terms.btc_locker_refund_xonly),
    }
    .encode();
    let receipt = verify_btc_usdt_arb_preflight_at_time(&BtcUsdtArbPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xEE; 20],
        evm_asset: ARBITRUM_ONE_USDT,
        allow_custom_erc20: false,
        btc_amount_sats: terms.btc_amount_sats,
        btc_fee_sats: 1_000,
        evm_amount_atomic: terms.evm_amount_atomic,
        planned_erc20_approve_amount: terms.evm_amount_atomic,
        csv_btc_blocks: terms.csv_btc_blocks,
        evm_depositor: terms.evm_depositor,
        evm_recipient: terms.evm_recipient,
        btc_locker_pubkey: terms.btc_locker_internal_pubkey,
        evm_depositor_btc_pubkey: terms.btc_taker_claim_pubkey,
        btc_locker_refund_xonly: terms.btc_locker_refund_xonly,
        btc_refund_dest_address: btc_refund_addr,
        expected_btc_p2tr_address: None,
        adaptor_point_t: t_pt,
        evm_refund_point_r: r_pt,
        t0_unix: terms.t0_unix,
        t1_unix: terms.t1_unix,
        escrow_nonce: 1,
        expected_escrow_code_hash: Some(proxy_hash),
        observed_evm_state: Some(obs),
    }, now);
    assert!(!receipt.verdict_safe_to_sign);
    assert!(receipt.failed_checks().iter().any(|c| c.id == "immutable_escrow_bytecode_pin"));
}

#[test]
fn test_usdt_missing_bool_return_and_fee_on_transfer_short_deposit() {
    // 1. SafeERC20 return-value semantics:
    //    - Legacy USDT empty return [] -> OK
    assert!(decode_safe_erc20_return(&[]).is_ok());
    //    - Standard ERC-20 ABI true -> OK
    let mut abi_true = [0u8; 32];
    abi_true[31] = 1;
    assert!(decode_safe_erc20_return(&abi_true).is_ok());
    //    - Standard ERC-20 ABI false -> FAIL CLOSED
    let abi_false = [0u8; 32];
    assert!(decode_safe_erc20_return(&abi_false).is_err());
    //    - Malformed / truncated / non-boolean word -> FAIL CLOSED
    assert!(decode_safe_erc20_return(&[0x01]).is_err());
    let mut abi_two = [0u8; 32];
    abi_two[31] = 2;
    assert!(decode_safe_erc20_return(&abi_two).is_err());

    // 2. Live simulate_safe_erc20_call against mock USDT returning empty bytes vs false
    let now = 1_800_000_000u64;
    let evm_state = Arc::new(Mutex::new(AdversarialEvmState {
        chain_id: 1,
        block_number: 21_000_000,
        block_timestamp: now,
        escrow_code: b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:immutable".to_vec(),
        stage: 2,
        token_decimals: 6,
        fee_on_transfer_bps: 100, // 1% fee-on-transfer trap!
        allowance: 100_000_000,
        transfer_call_return: Vec::new(), // Legacy USDT missing-bool return!
        ..Default::default()
    }));
    let evm_srv = spawn_adversarial_evm(evm_state.clone());
    let (alice_sk, _, _, _, _, t_sk, terms) = make_btc_evm_fixture(1, ETHEREUM_USDT, now);
    let t_pt = mul_g_ct(t_sk);
    let r_pt = mul_g_ct(Scalar::from_u64(5555));
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now).unwrap();
    let code_hash = keccak256(&evm_state.lock().unwrap().escrow_code);
    let adapter = EvmAdapter::new(1, format!("http://{}", evm_srv.addr), [0xEE; 20])
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_expected_escrow_code_hash(code_hash);

    // Empty return (legacy Ethereum USDT) succeeds under SafeERC20 simulation
    adapter
        .simulate_safe_erc20_call(
            &ETHEREUM_USDT,
            &abi_encode_erc20_transfer(&[0xEE; 20], 100_000_000),
            "latest",
        )
        .expect("legacy USDT empty return must be accepted by SafeERC20");

    // Returning ABI `false` fails closed
    evm_state.lock().unwrap().transfer_call_return = abi_false.to_vec();
    assert!(adapter
        .simulate_safe_erc20_call(
            &ETHEREUM_USDT,
            &abi_encode_erc20_transfer(&[0xEE; 20], 100_000_000),
            "latest",
        )
        .is_err());

    // 3a. Dedicated mainnet assertion: the Ethereum-mainnet lock
    //     above is refused at the new-mainnet-swap gate before any
    //     approve/lock broadcast. Zero transactions may be sent.
    let raw_before = evm_state.lock().unwrap().raw_txs_sent;
    let fot_err = evm_depositor_lock_asset_at_time(&adapter, &bundle, now)
        .expect_err("mainnet lock must refuse before any broadcast");
    assert!(
        fot_err
            .to_string()
            .contains("refuse new mainnet swaps until external audit"),
        "got: {fot_err}"
    );
    assert_eq!(evm_state.lock().unwrap().raw_txs_sent, raw_before);

    // 3b. The same 1% fee-on-transfer trap on Ethereum Sepolia
    //     (11155111) with a signet BTC leg, so the lock actually
    //     broadcasts and the exact post-lock balanceOf-delta check
    //     (`verify_erc20_balance_delta`) is what refuses the short
    //     deposit: 99_000_000 arrived, 100_000_000 was promised.
    let evm_state = Arc::new(Mutex::new(AdversarialEvmState {
        chain_id: 11155111,
        block_number: 21_000_000,
        block_timestamp: now,
        escrow_code: b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:immutable".to_vec(),
        stage: 2,
        token_decimals: 6,
        fee_on_transfer_bps: 100, // 1% fee-on-transfer trap!
        allowance: 100_000_000,
        transfer_call_return: Vec::new(),
        ..Default::default()
    }));
    let evm_srv = spawn_adversarial_evm(evm_state.clone());
    let (alice_sk, _, _, _, _, t_sk, mut terms) =
        make_btc_evm_fixture(11155111, ETHEREUM_USDT, now);
    terms.btc_network = TaprootNetwork::Signet;
    let t_pt = mul_g_ct(t_sk);
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now).unwrap();
    let code_hash = keccak256(&evm_state.lock().unwrap().escrow_code);
    let adapter = EvmAdapter::new(11155111, format!("http://{}", evm_srv.addr), [0xEE; 20])
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_expected_escrow_code_hash(code_hash);
    let raw_before = evm_state.lock().unwrap().raw_txs_sent;
    let fot_err = evm_depositor_lock_asset_at_time(&adapter, &bundle, now)
        .expect_err("fee-on-transfer short deposit must refuse at the balanceOf-delta check");
    let fot_err = fot_err.to_string();
    assert!(
        fot_err.contains("fee-on-transfer") && fot_err.contains("balanceOf delta"),
        "short deposit must fail at verify_erc20_balance_delta, got: {fot_err}"
    );
    assert!(
        !fot_err.contains("refuse new mainnet swaps"),
        "Sepolia lock must reach the delta check, not the mainnet gate: {fot_err}"
    );
    // The lock broadcast happened (the delta check is post-lock by
    // construction) and the mock escrow really holds only 99%.
    assert!(evm_state.lock().unwrap().raw_txs_sent > raw_before);
    assert_eq!(evm_state.lock().unwrap().escrow_token_balance, 99_000_000);

    // 4. Bob's side also refuses to fund BTC against an underfunded escrow (99M < 100M) -> 0 BTC sent!
    let btc_sends = Arc::new(Mutex::new(0usize));
    let btc_sends_bg = btc_sends.clone();
    let btc_srv = MockRpcServer::start(move |_| {
        *btc_sends_bg.lock().unwrap() += 1;
        r#"{"result":null,"error":null,"id":"mc"}"#.to_string()
    });
    let btc_rpc = BitcoinRpcClient::new(btc_srv.addr.clone());
    let fake_handle = mastercoin_swap::adapter::evm::EvmLockHandle {
        swap_id: mastercoin_swap::adapter::evm_rpc::compute_evm_swap_id(
            11155111,
            &[0xEE; 20],
            &mastercoin_swap::adapter::evm_rpc::EvmSwapTuple {
                depositor: bundle.evm_params.depositor,
                recipient: bundle.evm_params.recipient,
                asset: bundle.evm_params.asset,
                amount: bundle.evm_params.amount_atomic,
                claim_commitment: bundle.evm_params.claim_commitment,
                refund_commitment: bundle.evm_params.refund_commitment,
                t0: bundle.evm_params.t0,
                t1: bundle.evm_params.t1,
                nonce: 1,
            },
        ),
        nonce: 1,
        lock_tx_hash: format!("0x{}", hex::encode(&[0x11; 32])),
        lock_block: 21_000_000,
    };
    evm_state.lock().unwrap().stage = 2; // Ready, but escrow_token_balance == 99_000_000 < 100_000_000!
    let bob_err = btc_locker_verify_evm_and_fund_btc_at_time(
        &adapter,
        &btc_rpc,
        &bundle,
        &fake_handle,
        t_pt,
        r_pt,
        terms.btc_amount_sats,
        now,
    )
    .expect_err("Bob must refuse to fund BTC against short-deposited escrow");
    assert!(bob_err.to_string().contains("balanceOf"), "got: {bob_err}");
    assert_eq!(*btc_sends.lock().unwrap(), 0, "0 BTC RPC calls allowed on short deposit");
}

#[test]
fn test_blacklisted_recipient_escrow_depositor_and_paused_token_refused() {
    let now = 1_800_000_000u64;
    let evm_state = Arc::new(Mutex::new(AdversarialEvmState {
        chain_id: 42161,
        block_number: 290_000_000,
        block_timestamp: now,
        escrow_code: b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:immutable".to_vec(),
        stage: 2,
        token_decimals: 6,
        escrow_token_balance: 100_000_000,
        allowance: 100_000_000,
        ..Default::default()
    }));
    let evm_srv = spawn_adversarial_evm(evm_state.clone());
    let (alice_sk, _, _, _, _, t_sk, terms) = make_btc_evm_fixture(42161, ARBITRUM_ONE_USDT, now);
    let t_pt = mul_g_ct(t_sk);
    let r_pt = mul_g_ct(Scalar::from_u64(4444));
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now).unwrap();
    let code_hash = keccak256(&evm_state.lock().unwrap().escrow_code);
    let adapter = EvmAdapter::new(42161, format!("http://{}", evm_srv.addr), [0xEE; 20])
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_expected_escrow_code_hash(code_hash);
    let btc_sends = Arc::new(Mutex::new(0usize));
    let btc_sends_bg = btc_sends.clone();
    let btc_srv = MockRpcServer::start(move |_| {
        *btc_sends_bg.lock().unwrap() += 1;
        r#"{"result":null,"error":null,"id":"mc"}"#.to_string()
    });
    let btc_rpc = BitcoinRpcClient::new(btc_srv.addr.clone());

    let handle = mastercoin_swap::adapter::evm::EvmLockHandle {
        swap_id: mastercoin_swap::adapter::evm_rpc::compute_evm_swap_id(
            42161,
            &[0xEE; 20],
            &mastercoin_swap::adapter::evm_rpc::EvmSwapTuple {
                depositor: bundle.evm_params.depositor,
                recipient: bundle.evm_params.recipient,
                asset: bundle.evm_params.asset,
                amount: bundle.evm_params.amount_atomic,
                claim_commitment: bundle.evm_params.claim_commitment,
                refund_commitment: bundle.evm_params.refund_commitment,
                t0: bundle.evm_params.t0,
                t1: bundle.evm_params.t1,
                nonce: 1,
            },
        ),
        nonce: 1,
        lock_tx_hash: format!("0x{}", hex::encode(&[0x22; 32])),
        lock_block: 290_000_000,
    };

    // 1. USDT isBlackListed(recipient) == true -> REFUSE both Alice lock & Bob BTC funding
    evm_state
        .lock()
        .unwrap()
        .usdt_blacklisted
        .insert(hex::encode(&terms.evm_recipient));
    let err = btc_locker_verify_evm_and_fund_btc_at_time(
        &adapter,
        &btc_rpc,
        &bundle,
        &handle,
        t_pt,
        r_pt,
        terms.btc_amount_sats,
        now,
    )
    .expect_err("blacklisted recipient must refuse BTC funding");
    assert!(err.to_string().contains("BLACKLISTED recipient"), "got: {err}");
    assert_eq!(*btc_sends.lock().unwrap(), 0);
    evm_state.lock().unwrap().usdt_blacklisted.clear();

    // 2. USDC isBlacklisted(escrow) == true -> REFUSE both Alice lock & Bob BTC funding
    evm_state
        .lock()
        .unwrap()
        .usdc_blacklisted
        .insert(hex::encode(&[0xEE; 20]));
    // The read-only token-health probe still refuses the blacklisted
    // escrow directly; the fund-moving lock on this mainnet fixture
    // is refused even earlier, because new mainnet swaps are refused
    // until external audit. Zero transactions either way.
    let bl_err = adapter
        .check_token_freeze_and_pause(
            &terms.evm_asset,
            &terms.evm_depositor,
            &terms.evm_recipient,
            &[0xEE; 20],
            "latest",
        )
        .expect_err("blacklisted escrow must refuse EVM lock");
    assert!(bl_err.to_string().contains("BLACKLISTED escrow"), "got: {bl_err}");
    let err = evm_depositor_lock_asset_at_time(&adapter, &bundle, now)
        .expect_err("mainnet lock must refuse before any broadcast");
    assert!(
        err.to_string()
            .contains("refuse new mainnet swaps until external audit"),
        "got: {err}"
    );
    assert_eq!(evm_state.lock().unwrap().raw_txs_sent, 0);

    // 2b. mastercoin-preflight CLI exits with code 2 (REFUSE_TO_SIGN) against blacklisted escrow!
    let bin = env!("CARGO_BIN_EXE_mastercoin-preflight");
    let btc_refund_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2tr(terms.btc_locker_refund_xonly),
    }
    .encode();
    let cli_out = Command::new(bin)
        .args([
            "btc-usdt-arb",
            "--btc-network",
            "mainnet",
            "--chain-id",
            "42161",
            "--asset",
            "usdt",
            "--escrow",
            "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "--btc-sats",
            &terms.btc_amount_sats.to_string(),
            "--evm-amount",
            &terms.evm_amount_atomic.to_string(),
            "--csv-blocks",
            &terms.csv_btc_blocks.to_string(),
            "--depositor",
            &format!("0x{}", hex::encode(&terms.evm_depositor)),
            "--recipient",
            &format!("0x{}", hex::encode(&terms.evm_recipient)),
            "--btc-locker-pubkey",
            &hex::encode(&terms.btc_locker_internal_pubkey),
            "--evm-depositor-btc-pubkey",
            &hex::encode(&terms.btc_taker_claim_pubkey),
            "--btc-refund-xonly",
            &hex::encode(&terms.btc_locker_refund_xonly),
            "--btc-refund-dest",
            &btc_refund_addr,
            "--adaptor-point",
            &hex::encode(&t_pt.to_compressed_bytes()),
            "--evm-refund-point",
            &hex::encode(&r_pt.to_compressed_bytes()),
            "--t0-unix",
            &terms.t0_unix.to_string(),
            "--t1-unix",
            &terms.t1_unix.to_string(),
            "--escrow-nonce",
            "1",
            "--expected-code-hash",
            &hex::encode(&code_hash),
            "--evm-rpc",
            &format!("http://{}", evm_srv.addr),
            "--json",
        ])
        .output()
        .expect("run mastercoin-preflight");
    assert_eq!(cli_out.status.code(), Some(2), "blacklisted escrow must exit 2");
    assert!(
        String::from_utf8_lossy(&cli_out.stdout).contains("stablecoin_blacklist_pause_and_balance")
    );
    evm_state.lock().unwrap().usdc_blacklisted.clear();

    // 3. paused() == true -> REFUSE
    evm_state.lock().unwrap().token_paused = true;
    // As above: the read-only probe refuses the paused token
    // directly, and the mainnet lock refuses even earlier.
    let paused_err = adapter
        .check_token_freeze_and_pause(
            &terms.evm_asset,
            &terms.evm_depositor,
            &terms.evm_recipient,
            &[0xEE; 20],
            "latest",
        )
        .expect_err("paused ERC-20 must refuse EVM lock");
    assert!(paused_err.to_string().contains("PAUSED"), "got: {paused_err}");
    let err = evm_depositor_lock_asset_at_time(&adapter, &bundle, now)
        .expect_err("mainnet lock must refuse before any broadcast");
    assert!(
        err.to_string()
            .contains("refuse new mainnet swaps until external audit"),
        "got: {err}"
    );
    assert_eq!(evm_state.lock().unwrap().raw_txs_sent, 0);
}

#[test]
fn test_l2_sequencer_stall_and_timelock_asymmetry_refused() {
    let now = 1_800_000_000u64;
    let arb = chain_by_id(42161).unwrap();

    // 1. Strict >= 26h post-BTC-CSV asymmetry check
    assert_eq!(MAINNET_POST_BTC_EVM_MARGIN_SECS, 26 * 3600);
    let t0 = now + 2_700;
    let short_t1 = t0 + 72 * 600 + 25 * 3600; // 25h margin (< 26h required) -> REFUSE
    assert!(
        validate_btc_evm_timelocks_at_time(TaprootNetwork::Mainnet, arb, 72, now, t0, short_t1).is_err()
    );

    // 2. L2 sequencer stall: finalized block timestamp lags wall-clock by 31 minutes (> 30 min max)
    let stale_ts = now - (MAX_EVM_SEQUENCER_STALL_SECS + 60);
    assert!(ensure_evm_sequencer_fresh_at_time(stale_ts, now).is_err());

    let evm_state = Arc::new(Mutex::new(AdversarialEvmState {
        chain_id: 42161,
        block_number: 290_000_000,
        block_timestamp: stale_ts,
        escrow_code: b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:immutable".to_vec(),
        stage: 2,
        token_decimals: 6,
        escrow_token_balance: 100_000_000,
        allowance: 100_000_000,
        ..Default::default()
    }));
    let evm_srv = spawn_adversarial_evm(evm_state.clone());
    let (alice_sk, _, _, _, _, t_sk, terms) = make_btc_evm_fixture(42161, ARBITRUM_ONE_USDT, now);
    let t_pt = mul_g_ct(t_sk);
    let r_pt = mul_g_ct(Scalar::from_u64(3333));
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now).unwrap();
    let code_hash = keccak256(&evm_state.lock().unwrap().escrow_code);
    let adapter = EvmAdapter::new(42161, format!("http://{}", evm_srv.addr), [0xEE; 20])
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_expected_escrow_code_hash(code_hash);
    let btc_sends = Arc::new(Mutex::new(0usize));
    let btc_sends_bg = btc_sends.clone();
    let btc_srv = MockRpcServer::start(move |_| {
        *btc_sends_bg.lock().unwrap() += 1;
        r#"{"result":null,"error":null,"id":"mc"}"#.to_string()
    });
    let btc_rpc = BitcoinRpcClient::new(btc_srv.addr.clone());

    let handle = mastercoin_swap::adapter::evm::EvmLockHandle {
        swap_id: mastercoin_swap::adapter::evm_rpc::compute_evm_swap_id(
            42161,
            &[0xEE; 20],
            &mastercoin_swap::adapter::evm_rpc::EvmSwapTuple {
                depositor: bundle.evm_params.depositor,
                recipient: bundle.evm_params.recipient,
                asset: bundle.evm_params.asset,
                amount: bundle.evm_params.amount_atomic,
                claim_commitment: bundle.evm_params.claim_commitment,
                refund_commitment: bundle.evm_params.refund_commitment,
                t0: bundle.evm_params.t0,
                t1: bundle.evm_params.t1,
                nonce: 1,
            },
        ),
        nonce: 1,
        lock_tx_hash: format!("0x{}", hex::encode(&[0x33; 32])),
        lock_block: 290_000_000,
    };

    let stall_err = btc_locker_verify_evm_and_fund_btc_at_time(
        &adapter,
        &btc_rpc,
        &bundle,
        &handle,
        t_pt,
        r_pt,
        terms.btc_amount_sats,
        now,
    )
    .expect_err("L2 sequencer stall must refuse BTC funding");
    assert!(stall_err.to_string().contains("sequencer stall"), "got: {stall_err}");
    assert_eq!(*btc_sends.lock().unwrap(), 0);

    // Pending lock check: finalized == t0 but local_now < t0 must refuse (PR #1049).
    evm_state.lock().unwrap().stage = 1;
    evm_state.lock().unwrap().block_timestamp = terms.t0_unix;
    let pending_lock_err = btc_locker_verify_evm_and_fund_btc_at_time(&adapter, &btc_rpc, &bundle, &handle, t_pt, r_pt, terms.btc_amount_sats, terms.t0_unix - 100).expect_err("Pending with local_now < t0 must refuse");
    assert!(pending_lock_err.to_string().contains("not irrevocably"), "got: {pending_lock_err}");
    assert_eq!(*btc_sends.lock().unwrap(), 0);
    evm_state.lock().unwrap().stage = 2;
    evm_state.lock().unwrap().block_timestamp = stale_ts;

    // Preflight receipt also flags `l2_sequencer_freshness` FAIL
    let btc_refund_addr = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2tr(terms.btc_locker_refund_xonly),
    }
    .encode();
    let obs = ObservedEvmEscrowState::clean_immutable(
        42161,
        290_000_000,
        stale_ts,
        EvmSwapStage::Ready,
        code_hash,
        true,
    );
    let receipt = verify_btc_usdt_arb_preflight_at_time(&BtcUsdtArbPreflightInput {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xEE; 20],
        evm_asset: ARBITRUM_ONE_USDT,
        allow_custom_erc20: false,
        btc_amount_sats: terms.btc_amount_sats,
        btc_fee_sats: 1_000,
        evm_amount_atomic: terms.evm_amount_atomic,
        planned_erc20_approve_amount: terms.evm_amount_atomic,
        csv_btc_blocks: terms.csv_btc_blocks,
        evm_depositor: terms.evm_depositor,
        evm_recipient: terms.evm_recipient,
        btc_locker_pubkey: terms.btc_locker_internal_pubkey,
        evm_depositor_btc_pubkey: terms.btc_taker_claim_pubkey,
        btc_locker_refund_xonly: terms.btc_locker_refund_xonly,
        btc_refund_dest_address: btc_refund_addr,
        expected_btc_p2tr_address: None,
        adaptor_point_t: t_pt,
        evm_refund_point_r: r_pt,
        t0_unix: terms.t0_unix,
        t1_unix: terms.t1_unix,
        escrow_nonce: 1,
        expected_escrow_code_hash: Some(code_hash),
        observed_evm_state: Some(obs),
    }, now);
    assert!(!receipt.verdict_safe_to_sign);
    assert!(receipt.failed_checks().iter().any(|c| c.id == "l2_sequencer_freshness"));
}

#[test]
fn test_btc_evm_fake_injected_clocks_refuse_before_any_rpc() {
    // Socket-free attack test for fake clocks (findings 1/3/4): a
    // constant `0`/`1`, a seconds value divided by 1000, or a
    // millisecond timestamp must be refused as a non-wall-clock BEFORE
    // any EVM/BTC RPC, so this uses deliberately unreachable RPC
    // endpoints. On the pinned head every call below proceeded into RPC
    // (connect error here; BTC funding RPC against a live mock). The
    // production entry points take no clock at all; only this crate's
    // `test-clock` seam accepts an injected value, and it must validate
    // it.
    let now = 1_800_000_000u64;
    let (alice_sk, _, _, _, _, t_sk, terms) = make_btc_evm_fixture(42161, ARBITRUM_ONE_USDT, now);
    let t_pt = mul_g_ct(t_sk);
    let r_pt = mul_g_ct(Scalar::from_u64(6666));
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now).unwrap();
    let adapter = EvmAdapter::new(42161, "http://127.0.0.1:9".to_string(), [0xEE; 20])
        .unwrap()
        .with_signer_sk(alice_sk);
    let btc_rpc = BitcoinRpcClient::new("127.0.0.1:9".to_string());
    let handle = mastercoin_swap::adapter::evm::EvmLockHandle {
        swap_id: mastercoin_swap::adapter::evm_rpc::compute_evm_swap_id(
            42161,
            &[0xEE; 20],
            &mastercoin_swap::adapter::evm_rpc::EvmSwapTuple {
                depositor: bundle.evm_params.depositor,
                recipient: bundle.evm_params.recipient,
                asset: bundle.evm_params.asset,
                amount: bundle.evm_params.amount_atomic,
                claim_commitment: bundle.evm_params.claim_commitment,
                refund_commitment: bundle.evm_params.refund_commitment,
                t0: bundle.evm_params.t0,
                t1: bundle.evm_params.t1,
                nonce: 1,
            },
        ),
        nonce: 1,
        lock_tx_hash: format!("0x{}", hex::encode(&[0x55; 32])),
        lock_block: 290_000_000,
    };

    for fake in [0u64, 1, now / 1000, now * 1000] {
        for (label, err) in [
            (
                "fund_at_time(fake)",
                btc_locker_verify_evm_and_fund_btc_at_time(
                    &adapter, &btc_rpc, &bundle, &handle, t_pt, r_pt, terms.btc_amount_sats,
                    fake,
                )
                .expect_err("fake local clock must refuse BTC funding")
                .to_string(),
            ),
            (
                "mandatory_preflight_at_time(fake)",
                run_btc_evm_mandatory_preflight_at_time(
                    &adapter, &bundle, &handle, t_pt, r_pt, terms.btc_amount_sats, fake,
                )
                .expect_err("mandatory preflight must refuse a fake local clock")
                .to_string(),
            ),
            (
                "verify_lock_at_time(fake)",
                adapter
                    .verify_lock_finalized_same_curve_at_time(
                        &bundle.evm_params,
                        &handle,
                        t_pt,
                        r_pt,
                        bundle.min_remaining_to_t1_secs,
                        fake,
                    )
                    .expect_err("EVM lock verification must refuse a fake local clock")
                    .to_string(),
            ),
        ] {
            assert!(
                err.contains("not a plausible unix-seconds wall-clock"),
                "{label} fake={fake}: expected specific fake-clock refusal before RPC, got: {err}"
            );
        }
    }
}

#[test]
fn test_btc_evm_funding_refuses_fake_clock_stalled_short_window_and_future_rpc() {
    // Attacks (findings 1-4): (a) a fake caller clock (`0`, `1`, a
    // millisecond mixup) at/behind the RPC head hides a sequencer stall;
    // (b) a stale head hides that the remaining claim window to t1 has
    // shrunk below the required minimum; (c) a lying RPC timestamp far
    // in the future fakes freshness. Each must be refused with zero BTC
    // RPC calls. (The production entries take no clock at all — see
    // `test_btc_evm_default_entry_refuses_stalled_head_with_zero_btc_funding`
    // — so an RPC-copied timestamp cannot be supplied there; these
    // calls exercise the `test-clock` seam, which must still validate.)
    let now = 1_800_000_000u64;
    let evm_state = Arc::new(Mutex::new(AdversarialEvmState {
        chain_id: 42161,
        block_number: 290_000_000,
        block_timestamp: now,
        escrow_code: b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:immutable".to_vec(),
        stage: 2, // Ready (irrevocable)
        token_decimals: 6,
        escrow_token_balance: 100_000_000,
        allowance: 100_000_000,
        ..Default::default()
    }));
    let evm_srv = spawn_adversarial_evm(evm_state.clone());
    let (alice_sk, _, _, _, _, t_sk, terms) = make_btc_evm_fixture(42161, ARBITRUM_ONE_USDT, now);
    let t_pt = mul_g_ct(t_sk);
    let r_pt = mul_g_ct(Scalar::from_u64(5555));
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now).unwrap();
    let code_hash = keccak256(&evm_state.lock().unwrap().escrow_code);
    let adapter = EvmAdapter::new(42161, format!("http://{}", evm_srv.addr), [0xEE; 20])
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_expected_escrow_code_hash(code_hash);
    let btc_sends = Arc::new(Mutex::new(0usize));
    let btc_sends_bg = btc_sends.clone();
    let btc_srv = MockRpcServer::start(move |_| {
        *btc_sends_bg.lock().unwrap() += 1;
        r#"{"result":null,"error":null,"id":"mc"}"#.to_string()
    });
    let btc_rpc = BitcoinRpcClient::new(btc_srv.addr.clone());
    let handle = mastercoin_swap::adapter::evm::EvmLockHandle {
        swap_id: mastercoin_swap::adapter::evm_rpc::compute_evm_swap_id(
            42161,
            &[0xEE; 20],
            &mastercoin_swap::adapter::evm_rpc::EvmSwapTuple {
                depositor: bundle.evm_params.depositor,
                recipient: bundle.evm_params.recipient,
                asset: bundle.evm_params.asset,
                amount: bundle.evm_params.amount_atomic,
                claim_commitment: bundle.evm_params.claim_commitment,
                refund_commitment: bundle.evm_params.refund_commitment,
                t0: bundle.evm_params.t0,
                t1: bundle.evm_params.t1,
                nonce: 1,
            },
        ),
        nonce: 1,
        lock_tx_hash: format!("0x{}", hex::encode(&[0x44; 32])),
        lock_block: 290_000_000,
    };

    // 1. Fake clocks on funding + preflight -> REFUSE, 0 BTC sent.
    //    (Otherwise-clean Ready/fresh escrow: only the clock is wrong.
    //    On the pinned head `Some(0)` reached BTC `getblockcount`.)
    for fake in [0u64, 1, now / 1000, now * 1000] {
        let fake_err = btc_locker_verify_evm_and_fund_btc_at_time(
            &adapter, &btc_rpc, &bundle, &handle, t_pt, r_pt, terms.btc_amount_sats, fake,
        )
        .expect_err("fake local clock must refuse BTC funding")
        .to_string();
        assert!(
            fake_err.contains("not a plausible unix-seconds wall-clock"),
            "fake={fake}: got: {fake_err}"
        );
        assert_eq!(*btc_sends.lock().unwrap(), 0, "0 BTC RPC calls allowed on a fake clock");

        let preflight_err = run_btc_evm_mandatory_preflight_at_time(
            &adapter, &bundle, &handle, t_pt, r_pt, terms.btc_amount_sats, fake,
        )
        .expect_err("mandatory preflight must refuse a fake local clock")
        .to_string();
        assert!(
            preflight_err.contains("not a plausible unix-seconds wall-clock"),
            "preflight fake={fake}: got: {preflight_err}"
        );
    }

    // 2. Stalled sequencer at the honest local clock -> REFUSE.
    //    Finalized head lags local time by > MAX_EVM_SEQUENCER_STALL_SECS.
    evm_state.lock().unwrap().block_timestamp = now - (MAX_EVM_SEQUENCER_STALL_SECS + 60);
    let stalled_err = btc_locker_verify_evm_and_fund_btc_at_time(
        &adapter, &btc_rpc, &bundle, &handle, t_pt, r_pt, terms.btc_amount_sats, now,
    )
    .expect_err("stalled sequencer must refuse BTC funding");
    assert!(stalled_err.to_string().contains("sequencer stall"), "got: {stalled_err}");
    assert_eq!(*btc_sends.lock().unwrap(), 0, "0 BTC RPC calls allowed on sequencer stall");

    let stalled_preflight_err = run_btc_evm_mandatory_preflight_at_time(
        &adapter, &bundle, &handle, t_pt, r_pt, terms.btc_amount_sats, now,
    )
    .expect_err("stalled sequencer must refuse mandatory preflight");
    assert!(
        stalled_preflight_err.to_string().contains("sequencer stall"),
        "got: {stalled_preflight_err}"
    );

    // 3. Short remaining window hidden behind a fresher-looking RPC head.
    //    Fixture slack is t0-now = 2700s beyond min_remaining_to_t1_secs.
    //    RPC head at now+1000 still looks fundable, but the real local
    //    clock at now+2800 (lag exactly at the stall bound, so the stall
    //    check itself passes) leaves too little window before t1.
    evm_state.lock().unwrap().block_timestamp = now + 1_000;
    let local_now = now + 1_000 + MAX_EVM_SEQUENCER_STALL_SECS; // now+2800
    let short_err = btc_locker_verify_evm_and_fund_btc_at_time(
        &adapter, &btc_rpc, &bundle, &handle, t_pt, r_pt, terms.btc_amount_sats, local_now,
    )
    .expect_err("too-short remaining claim window must refuse BTC funding");
    assert!(
        short_err.to_string().contains("insufficient EVM claim window"),
        "got: {short_err}"
    );
    assert_eq!(*btc_sends.lock().unwrap(), 0, "0 BTC RPC calls allowed on short window");

    // 4. Lying RPC timestamp implausibly ahead of the local clock (and
    //    its millisecond form) -> REFUSE funding and preflight, 0 BTC.
    for future_ts in [now + 10_000, now * 1000] {
        evm_state.lock().unwrap().block_timestamp = future_ts;
        let future_err = btc_locker_verify_evm_and_fund_btc_at_time(
            &adapter, &btc_rpc, &bundle, &handle, t_pt, r_pt, terms.btc_amount_sats, now,
        )
        .expect_err("future RPC timestamp must refuse BTC funding")
        .to_string();
        assert!(
            future_err.contains("implausibly ahead"),
            "future_ts={future_ts}: got: {future_err}"
        );
        assert_eq!(*btc_sends.lock().unwrap(), 0, "0 BTC RPC calls allowed on future RPC ts");

        let future_preflight_err = run_btc_evm_mandatory_preflight_at_time(
            &adapter, &bundle, &handle, t_pt, r_pt, terms.btc_amount_sats, now,
        )
        .expect_err("future RPC timestamp must refuse mandatory preflight")
        .to_string();
        assert!(
            future_preflight_err.contains("implausibly ahead"),
            "preflight future_ts={future_ts}: got: {future_preflight_err}"
        );
    }
}

#[test]
fn test_btc_reorg_near_claim_window_and_cltv_csv_guards() {
    // 1. CSV & CLTV boundary math: refuse whenever confs/height + safety_margin >= refund
    assert!(ensure_safe_btc_claim_window(60, 72, 12).is_err());
    assert!(ensure_safe_btc_claim_window(59, 72, 12).is_ok());
    assert!(ensure_safe_cltv_claim_window(890_060, 12, 890_072).is_err());
    assert!(ensure_safe_cltv_claim_window(890_059, 12, 890_072).is_ok());

    let now = 1_800_000_000u64;
    let (_, _, bob_btc_sk, alice_btc_sk, _, t_sk, terms) =
        make_btc_evm_fixture(42161, ARBITRUM_ONE_USDT, now);
    let t_pt = mul_g_ct(t_sk);
    let r_pt = mul_g_ct(Scalar::from_u64(2222));
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now).unwrap();

    let spk_hex = hex::encode(&bundle.taproot_descriptor.script_pubkey);
    let funding_txid = hex::encode(&sha256(b"reorg-funding-tx"));
    let live_confs = Arc::new(Mutex::new(Some(60u64))); // 60 + 12 >= 72!
    let live_confs_bg = live_confs.clone();
    let spk_bg = spk_hex.clone();
    let broadcast_count = Arc::new(Mutex::new(0usize));
    let broadcast_bg = broadcast_count.clone();

    let btc_srv = MockRpcServer::start(move |body| {
        if body.contains(r#""method":"gettxout""#) {
            if let Some(confs) = *live_confs_bg.lock().unwrap() {
                return format!(
                    r#"{{"result":{{"confirmations":{confs},"value":0.00150000,"scriptPubKey":{{"hex":"{spk_bg}"}}}},"error":null,"id":"mc"}}"#
                );
            }
            return r#"{"result":null,"error":null,"id":"mc"}"#.to_string();
        }
        if body.contains(r#""method":"sendrawtransaction""#) {
            *broadcast_bg.lock().unwrap() += 1;
            return format!(r#"{{"result":"{}","error":null,"id":"mc"}}"#, hex::encode(&[0xaa; 32]));
        }
        if body.contains(r#""method":"getrawtransaction""#) {
            // Simulate BTC claim tx dropped to 3 confs (< 6 mainnet reorg floor)
            return r#"{"result":{"txid":"deadbeef","confirmations":3},"error":null,"id":"mc"}"#
                .to_string();
        }
        r#"{"result":null,"error":null,"id":"mc"}"#.to_string()
    });
    let btc_rpc = BitcoinRpcClient::new(btc_srv.addr.clone());

    let claim_dest = Address {
        network: WireNetwork::Mainnet,
        kind: AddressKind::P2tr(mul_g_ct(alice_btc_sk).x_only_bytes()),
    }
    .script_pubkey();
    let mut leg = BitcoinTaprootLeg {
        descriptor: bundle.taproot_descriptor.clone(),
        funding_outpoint: OutPoint::from_display_hex(&funding_txid, 0).unwrap(),
        funding_amount_sats: terms.btc_amount_sats,
        funding_confirmations: 10, // Stale caller-cached value (must be ignored in favor of live gettxout!)
        min_confs: 6,
        claim_dest_script_pubkey: claim_dest,
        refund_dest_script_pubkey: Vec::new(),
        fee_sats: 1_000,
        adaptor_point: t_pt,
        adaptor_presig: mastercoin_swap::secp340::Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: None,
        agg_internal_claim: false,
    };

    // Valid MuSig2 presig so the ONLY reason to refuse is the live gettxout / confirmation checks
    let claim_sighash = leg.claim_sighash().unwrap();
    let bob_nonce = musig2_generate_nonce(
        bob_btc_sk,
        &leg.descriptor.output_xonly,
        &claim_sighash,
        t_pt,
        &sha256(b"reorg-bob-n"),
    )
    .unwrap();
    let alice_nonce = musig2_generate_nonce(
        alice_btc_sk,
        &leg.descriptor.output_xonly,
        &claim_sighash,
        t_pt,
        &sha256(b"reorg-alice-n"),
    )
    .unwrap();
    let alice_pub_n = alice_nonce.public;
    let (_, s_alice) =
        evm_depositor_partial_sign_claim(alice_btc_sk, &bundle, &leg, t_pt, alice_nonce, bob_nonce.public)
            .unwrap();
    let (_, presig) = btc_locker_verify_and_presign_claim_at_time(
        bob_btc_sk,
        &bundle,
        &leg,
        t_pt,
        bob_nonce,
        alice_pub_n,
        s_alice,
        now,
    )
    .unwrap();
    leg.adaptor_presig = presig.clone();

    // 2. Live gettxout = 60 confs (60 + 12 >= 72) -> REFUSE broadcast despite stale cached confs=10!
    let near_err = evm_depositor_verify_and_claim_btc(
        &btc_rpc,
        &leg,
        &t_sk.to_be_bytes(),
        DEFAULT_BTC_CLAIM_SAFETY_BLOCKS,
    )
    .expect_err("live gettxout 60 + 12 >= 72 must refuse claim broadcast");
    assert!(near_err.to_string().contains("safety margin"), "got: {near_err}");
    assert_eq!(*broadcast_count.lock().unwrap(), 0);

    // 3. Reorg drops funding UTXO below 6-conf mainnet floor (confs = 5) -> REFUSE broadcast!
    *live_confs.lock().unwrap() = Some(5);
    let reorg_low_err = evm_depositor_verify_and_claim_btc(
        &btc_rpc,
        &leg,
        &t_sk.to_be_bytes(),
        DEFAULT_BTC_CLAIM_SAFETY_BLOCKS,
    )
    .expect_err("5 confs < 6 mainnet floor must refuse claim broadcast");
    assert!(reorg_low_err.to_string().contains("confirmations"), "got: {reorg_low_err}");
    assert_eq!(*broadcast_count.lock().unwrap(), 0);

    // 4. Reorg / double-spend removes funding UTXO (gettxout == null) -> REFUSE broadcast!
    *live_confs.lock().unwrap() = None;
    let reorg_gone_err = evm_depositor_verify_and_claim_btc(
        &btc_rpc,
        &leg,
        &t_sk.to_be_bytes(),
        DEFAULT_BTC_CLAIM_SAFETY_BLOCKS,
    )
    .expect_err("missing/spent funding UTXO must refuse claim broadcast");
    assert!(reorg_gone_err.to_string().contains("missing or already spent"), "got: {reorg_gone_err}");
    assert_eq!(*broadcast_count.lock().unwrap(), 0);

    // 5. Bob extracting `t` from a reorged BTC claim tx with only 3 confs (< 6 floor) -> REFUSE!
    let evm_adapter = EvmAdapter::new(42161, "http://127.0.0.1:9".into(), [0xEE; 20]).unwrap();
    let dummy_handle = mastercoin_swap::adapter::evm::EvmLockHandle {
        swap_id: [0xaa; 32],
        nonce: 1,
        lock_tx_hash: format!("0x{}", hex::encode(&[0x11; 32])),
        lock_block: 1,
    };
    let extract_err = btc_locker_extract_and_claim_evm(
        &btc_rpc,
        &evm_adapter,
        &bundle,
        &dummy_handle,
        &hex::encode(&[0xbb; 32]),
        None,
        &claim_sighash,
        &presig,
        t_pt,
        6,
        Duration::from_millis(5),
        Duration::from_millis(25),
        None,
    )
    .expect_err("Bob must refuse to extract/claim EVM when BTC claim has < 6 confirmations");
    assert!(extract_err.to_string().contains("confirmations"), "got: {extract_err}");
}

#[test]
fn test_rogue_key_and_mempool_rbf_theft_refused_plus_preflight_gate() {
    let now = 1_800_000_000u64;
    let (_, _, bob_btc_sk, alice_btc_sk, _, t_sk, terms) =
        make_btc_evm_fixture(42161, ARBITRUM_ONE_USDT, now);
    let t_pt = mul_g_ct(t_sk);
    let r_pt = mul_g_ct(Scalar::from_u64(1111));

    // 1. Rogue-key attempt: reuse adaptor point T as Alice's Taproot key -> REFUSED
    let mut rogue_terms = terms.clone();
    rogue_terms.btc_taker_claim_pubkey = t_pt.to_compressed_bytes();
    assert!(derive_btc_evm_lock_bundle_at_time(&rogue_terms, t_pt, r_pt, now).is_err());

    // 2. Mempool RBF key-path double-spend theft attempt:
    //    Suppose Bob observes `t` in the mempool and knows BOTH `bob_btc_sk` and `t_sk`,
    //    but NOT `alice_btc_sk`. Any single-party or (bob + t) signature against a conflicting
    //    RBF sighash MUST FAIL BIP-340 verification against the 2-of-2 MuSig2 Taproot output!
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now).unwrap();
    let rbf_sighash = sha256(b"bob-conflicting-rbf-theft-tx-paying-bob");
    let (_, tweak, _) = mastercoin_swap::secp340::taproot_tweak_pubkey(
        &bundle.agg_internal_xonly,
        Some(&bundle.taproot_descriptor.merkle_root),
    )
    .unwrap();
    let bob_plus_t = bob_btc_sk.add(t_sk);
    let forged_sk = taproot_tweak_seckey(
        bob_plus_t,
        Some(&bundle.taproot_descriptor.merkle_root),
    )
    .map(|(sk, _)| sk)
    .unwrap_or_else(|_| bob_plus_t.add(tweak));
    let forged_sig = bip340_sign(forged_sk, &rbf_sighash, &sha256(b"rbf-aux")).unwrap();
    assert!(
        !bip340_verify(&bundle.taproot_descriptor.output_xonly, &rbf_sighash, &forged_sig),
        "Bob knowing d_bob + t (without d_alice) MUST NOT be able to forge a valid RBF key-path sig"
    );

    // 3. Vulnerable agg_internal_claim=true MUST be refused fail-closed in BTC claim path
    let bad_leg = BitcoinTaprootLeg {
        descriptor: bundle.taproot_descriptor.clone(),
        funding_outpoint: OutPoint { txid: [1u8; 32], vout: 0 },
        funding_amount_sats: terms.btc_amount_sats,
        funding_confirmations: 6,
        min_confs: 6,
        claim_dest_script_pubkey: vec![0x51, 0x20],
        refund_dest_script_pubkey: Vec::new(),
        fee_sats: 1_000,
        adaptor_point: t_pt,
        adaptor_presig: mastercoin_swap::secp340::Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: None,
        agg_internal_claim: true,
    };
    let dummy_btc_rpc = BitcoinRpcClient::new("127.0.0.1:9");
    assert!(
        evm_depositor_verify_and_claim_btc(&dummy_btc_rpc, &bad_leg, &t_sk.to_be_bytes(), 12)
            .is_err()
    );

    // 4. Mandatory mastercoin-preflight gate blocks unpinned mainnet escrow bytecode in
    //    `btc_locker_verify_evm_and_fund_btc_at_time` (0 BTC sent!)
    let evm_state = Arc::new(Mutex::new(AdversarialEvmState {
        chain_id: 42161,
        block_number: 290_000_000,
        block_timestamp: now,
        escrow_code: b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:immutable".to_vec(),
        stage: 2,
        token_decimals: 6,
        escrow_token_balance: 100_000_000,
        allowance: 100_000_000,
        ..Default::default()
    }));
    let evm_srv = spawn_adversarial_evm(evm_state.clone());
    let unpinned_adapter = EvmAdapter::new(42161, format!("http://{}", evm_srv.addr), [0xEE; 20])
        .unwrap(); // Notice: NO .with_expected_escrow_code_hash(...) on mainnet!
    let btc_sends = Arc::new(Mutex::new(0usize));
    let btc_sends_bg = btc_sends.clone();
    let btc_srv = MockRpcServer::start(move |_| {
        *btc_sends_bg.lock().unwrap() += 1;
        r#"{"result":null,"error":null,"id":"mc"}"#.to_string()
    });
    let btc_rpc = BitcoinRpcClient::new(btc_srv.addr.clone());
    let handle = mastercoin_swap::adapter::evm::EvmLockHandle {
        swap_id: mastercoin_swap::adapter::evm_rpc::compute_evm_swap_id(
            42161,
            &[0xEE; 20],
            &mastercoin_swap::adapter::evm_rpc::EvmSwapTuple {
                depositor: bundle.evm_params.depositor,
                recipient: bundle.evm_params.recipient,
                asset: bundle.evm_params.asset,
                amount: bundle.evm_params.amount_atomic,
                claim_commitment: bundle.evm_params.claim_commitment,
                refund_commitment: bundle.evm_params.refund_commitment,
                t0: bundle.evm_params.t0,
                t1: bundle.evm_params.t1,
                nonce: 1,
            },
        ),
        nonce: 1,
        lock_tx_hash: format!("0x{}", hex::encode(&[0x44; 32])),
        lock_block: 290_000_000,
    };
    let gate_err = btc_locker_verify_evm_and_fund_btc_at_time(
        &unpinned_adapter,
        &btc_rpc,
        &bundle,
        &handle,
        t_pt,
        r_pt,
        terms.btc_amount_sats,
        now,
    )
    .expect_err("mandatory preflight gate must refuse unpinned mainnet escrow bytecode");
    assert!(
        gate_err.to_string().contains("mastercoin-preflight REFUSE_TO_SIGN")
            && gate_err.to_string().contains("immutable_escrow_bytecode_pin"),
        "got: {gate_err}"
    );
    assert_eq!(*btc_sends.lock().unwrap(), 0);

    // 5. Daemon BTC<->XMR preflight gate rejects cross-network Mainnet BTC <-> Stagenet XMR
    let xmr_gate = verify_btc_xmr_preflight(
        TaprootNetwork::Mainnet,
        MoneroNetwork::Stagenet,
        100_000,
        1_000,
        72,
        &mul_g_ct(bob_btc_sk).x_only_bytes(),
        &mul_g_ct(alice_btc_sk).x_only_bytes(),
        t_pt,
    );
    assert!(!xmr_gate.verdict_safe_to_sign);
    assert!(xmr_gate.enforce_safe_to_sign().is_err());

    // Keep unused import warning away while exercising evm_depositor_mark_ready signature
    let _ = evm_depositor_mark_ready;
}

#[test]
fn test_btc_evm_default_entry_refuses_stalled_head_with_zero_btc_funding() {
    // Finding 2 regression on the PRODUCTION (default) entries, which
    // take no clock argument at all: the RPC head sits at
    // `fixture_now` and would look fresh if that same RPC timestamp
    // were (as on the pinned head) copied into `local_now_unix`. The
    // default entries sample this machine's real `SystemTime`, so a
    // head stalled by > MAX_EVM_SEQUENCER_STALL_SECS relative to real
    // time must refuse with the SPECIFIC stall error (not a generic
    // clock/"mandatory" error) and zero BTC funding calls.
    let real_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs();
    let fixture_now = real_now - (MAX_EVM_SEQUENCER_STALL_SECS + 60);
    let evm_state = Arc::new(Mutex::new(AdversarialEvmState {
        chain_id: 42161,
        block_number: 290_000_000,
        block_timestamp: fixture_now,
        escrow_code: b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:immutable".to_vec(),
        stage: 2, // Ready (irrevocable)
        token_decimals: 6,
        escrow_token_balance: 100_000_000,
        allowance: 100_000_000,
        ..Default::default()
    }));
    let evm_srv = spawn_adversarial_evm(evm_state.clone());
    let (alice_sk, _, _, _, _, t_sk, terms) =
        make_btc_evm_fixture(42161, ARBITRUM_ONE_USDT, fixture_now);
    let t_pt = mul_g_ct(t_sk);
    let r_pt = mul_g_ct(Scalar::from_u64(7777));
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, fixture_now).unwrap();
    let code_hash = keccak256(&evm_state.lock().unwrap().escrow_code);
    let adapter = EvmAdapter::new(42161, format!("http://{}", evm_srv.addr), [0xEE; 20])
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_expected_escrow_code_hash(code_hash);
    let btc_sends = Arc::new(Mutex::new(0usize));
    let btc_sends_bg = btc_sends.clone();
    let btc_srv = MockRpcServer::start(move |_| {
        *btc_sends_bg.lock().unwrap() += 1;
        r#"{"result":null,"error":null,"id":"mc"}"#.to_string()
    });
    let btc_rpc = BitcoinRpcClient::new(btc_srv.addr.clone());
    let handle = mastercoin_swap::adapter::evm::EvmLockHandle {
        swap_id: mastercoin_swap::adapter::evm_rpc::compute_evm_swap_id(
            42161,
            &[0xEE; 20],
            &mastercoin_swap::adapter::evm_rpc::EvmSwapTuple {
                depositor: bundle.evm_params.depositor,
                recipient: bundle.evm_params.recipient,
                asset: bundle.evm_params.asset,
                amount: bundle.evm_params.amount_atomic,
                claim_commitment: bundle.evm_params.claim_commitment,
                refund_commitment: bundle.evm_params.refund_commitment,
                t0: bundle.evm_params.t0,
                t1: bundle.evm_params.t1,
                nonce: 1,
            },
        ),
        nonce: 1,
        lock_tx_hash: format!("0x{}", hex::encode(&[0x66; 32])),
        lock_block: 290_000_000,
    };

    let fund_err = btc_locker_verify_evm_and_fund_btc(
        &adapter, &btc_rpc, &bundle, &handle, t_pt, r_pt, terms.btc_amount_sats,
    )
    .expect_err("default funding entry must refuse a stalled head")
    .to_string();
    assert!(
        fund_err.contains("sequencer stall"),
        "expected specific stall error from default funding entry, got: {fund_err}"
    );
    assert_eq!(*btc_sends.lock().unwrap(), 0, "0 BTC RPC calls allowed on stalled head");

    let preflight_err = run_btc_evm_mandatory_preflight(
        &adapter, &bundle, &handle, t_pt, r_pt, terms.btc_amount_sats,
    )
    .expect_err("default preflight entry must refuse a stalled head")
    .to_string();
    assert!(
        preflight_err.contains("sequencer stall"),
        "expected specific stall error from default preflight entry, got: {preflight_err}"
    );

    let verify_err = adapter
        .verify_lock_finalized_same_curve(
            &bundle.evm_params,
            &handle,
            t_pt,
            r_pt,
            bundle.min_remaining_to_t1_secs,
        )
        .expect_err("default verify entry must refuse a stalled head")
        .to_string();
    assert!(
        verify_err.contains("sequencer stall"),
        "expected specific stall error from default verify entry, got: {verify_err}"
    );
    assert_eq!(*btc_sends.lock().unwrap(), 0);
}

// Mutation-killing coverage for the `check_token_freeze_and_pause`
// call inside `fund_erc20_lock_with_approve` itself. The mainnet
// fixtures above are refused by the new-mainnet-swap gate no matter
// what the token-health check does, so deleting that call survived
// them. Here the fund-moving call runs on Arbitrum Sepolia, where
// no mainnet gate can mask it: a paused or blacklisted token must
// be refused with the specific token-health error and zero
// broadcasts, and the healthy control must actually lock (proving
// the refusal comes from the health check, not the fixture). The
// mainnet wrong-decimals case calls the adapter directly, where
// the health check runs before the mainnet gate, so its specific
// `decimals()` error is likewise unmaskable.
#[test]
fn test_fund_lock_token_freeze_pause_mutation_killing_on_sepolia() {
    let now = 1_800_000_000u64;
    let escrow = [0xEE; 20];
    let asset = [0xFD; 20];
    let alice_sk = Scalar::from_be_bytes_mod_n(&sha256(b"adv-sepolia-alice-evm"));
    let bob_sk = Scalar::from_be_bytes_mod_n(&sha256(b"adv-sepolia-bob-evm"));
    let depositor = commitment_from_secp_point(mul_g_ct(alice_sk)).unwrap();
    let recipient = commitment_from_secp_point(mul_g_ct(bob_sk)).unwrap();
    let (t0, t1) = timelocks_for(chain_by_id(421614).unwrap(), now);
    let params = EvmLockParams {
        chain_id: 421614,
        escrow,
        asset,
        amount_atomic: 100_000_000,
        monero_network: MoneroNetwork::Stagenet,
        xmr_amount_piconero: 500_000_000_000,
        depositor,
        recipient,
        claim_commitment: commitment_from_secp_point(mul_g_ct(Scalar::from_u64(4242))).unwrap(),
        refund_commitment: commitment_from_secp_point(mul_g_ct(Scalar::from_u64(4343))).unwrap(),
        t0,
        t1,
        quote_nonce: sha256(b"adv-sepolia-freeze-quote"),
    };

    let evm_state = Arc::new(Mutex::new(AdversarialEvmState {
        chain_id: 421614,
        block_number: 30_000_000,
        block_timestamp: now,
        escrow_code: b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:immutable".to_vec(),
        stage: 0,
        token_decimals: 6,
        escrow_token_balance: 0,
        allowance: 100_000_000,
        ..Default::default()
    }));
    let evm_srv = spawn_adversarial_evm(evm_state.clone());
    let code_hash = keccak256(&evm_state.lock().unwrap().escrow_code);
    let adapter = EvmAdapter::new(421614, format!("http://{}", evm_srv.addr), escrow)
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_expected_escrow_code_hash(code_hash);

    // Paused token: refused by name, nothing broadcast.
    evm_state.lock().unwrap().token_paused = true;
    let err = adapter
        .fund_erc20_lock_with_approve(&params)
        .expect_err("paused token must refuse the Sepolia lock");
    assert!(err.to_string().contains("PAUSED"), "got: {err}");
    assert_eq!(evm_state.lock().unwrap().raw_txs_sent, 0);
    evm_state.lock().unwrap().token_paused = false;

    // Blacklisted recipient: refused by name, nothing broadcast.
    evm_state
        .lock()
        .unwrap()
        .usdc_blacklisted
        .insert(hex::encode(&recipient));
    let err = adapter
        .fund_erc20_lock_with_approve(&params)
        .expect_err("blacklisted recipient must refuse the Sepolia lock");
    assert!(err.to_string().contains("BLACKLISTED recipient"), "got: {err}");
    assert_eq!(evm_state.lock().unwrap().raw_txs_sent, 0);
    evm_state.lock().unwrap().usdc_blacklisted.clear();

    // Healthy control: the same call locks successfully, so the
    // refusals above come from the token-health check itself.
    let (_approval_txs, _handle, _env) = adapter
        .fund_erc20_lock_with_approve(&params)
        .expect("healthy Sepolia lock must succeed");
    assert!(evm_state.lock().unwrap().raw_txs_sent >= 1);

    // Wrong decimals on a canonical mainnet asset, via the adapter
    // directly: the health check runs before the mainnet gate
    // inside `fund_erc20_lock_with_approve`, so the specific
    // decimals error (not the gate message) must surface.
    let main_state = Arc::new(Mutex::new(AdversarialEvmState {
        chain_id: 8453,
        block_number: 20_000_000,
        block_timestamp: now,
        escrow_code: b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:immutable".to_vec(),
        stage: 0,
        token_decimals: 18,
        escrow_token_balance: 0,
        allowance: 100_000_000,
        ..Default::default()
    }));
    let main_srv = spawn_adversarial_evm(main_state.clone());
    let main_hash = keccak256(&main_state.lock().unwrap().escrow_code);
    let main_adapter = EvmAdapter::new(8453, format!("http://{}", main_srv.addr), escrow)
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_expected_escrow_code_hash(main_hash);
    let (mt0, mt1) = timelocks_for(chain_by_id(8453).unwrap(), now);
    let main_params = EvmLockParams {
        chain_id: 8453,
        asset: BASE_USDC,
        monero_network: MoneroNetwork::Mainnet,
        t0: mt0,
        t1: mt1,
        ..params.clone()
    };
    let err = main_adapter
        .fund_erc20_lock_with_approve(&main_params)
        .expect_err("wrong canonical decimals must refuse before the mainnet gate");
    assert!(err.to_string().contains("decimals()"), "got: {err}");
    assert_eq!(main_state.lock().unwrap().raw_txs_sent, 0);
}
