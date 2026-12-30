//! End-to-end integration tests for direct 1-hop **Bitcoin Taproot (`BTC`) <-> Arbitrum One `USDT`**
//! atomic swaps (`btc_evm_swap.rs` + `adapter/evm.rs` + `adapter/evm_rpc.rs`):
//! - Canonical Arbitrum One USDT (`0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9`) resolution
//! - USDT-safe non-zero-to-higher allowance zero-reset (`approve(0)` -> `approve(amount)` -> `lock`)
//! - Arbitrum L2 gas fee sanity (no 1 gwei floor overpayment)
//! - Happy path: Alice locks Arbitrum USDT -> Bob verifies `safe` finality & locks BTC Taproot ->
//!   Bob signs BIP-340 aggregate pre-sig -> Alice broadcasts real Taproot claim -> Bob extracts `t`
//!   from confirmed Bitcoin witness (`>= 6` confs) -> Bob claims Arbitrum USDT (~3k gas)
//! - Adversarial guards: mempool-reveal + CSV-refund race guard, symmetric rogue-key collapse,
//!   Arbitrum 26h timelock margin enforcement, EVM RPC CRLF/method-injection refusal, and abort refunds
//! - CLI smoke tests: `mastercoin-swap evm-status` and `mastercoin-swap btc-evm-plan`

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_swap::adapter::evm::{
    chain_by_id, commitment_from_secp_point, resolve_evm_asset_address, EvmAdapter,
    ARBITRUM_ONE_USDT,
};
use mastercoin_swap::adapter::evm_rpc::{
    abi_selector, compute_evm_swap_id, swap_locked_event_topic, EvmRpcClient, EvmSwapTuple,
};
use mastercoin_swap::btc_evm_swap::{
    btc_evm_timelocks_for, btc_locker_extract_and_claim_evm, btc_locker_refund_btc,
    btc_locker_verify_and_presign_claim_at_time, btc_locker_verify_evm_and_fund_btc_at_time,
    derive_btc_evm_lock_bundle_at_time, ensure_safe_btc_claim_window, evm_depositor_lock_asset_at_time,
    evm_depositor_mark_ready_at_time, evm_depositor_partial_sign_claim, evm_depositor_refund_asset,
    evm_depositor_verify_and_claim_btc, musig2_generate_nonce, validate_btc_evm_timelocks_at_time,
    BtcEvmLockBundle, BtcEvmSwapTerms, Musig2PubNonce, Musig2SecNonce,
    DEFAULT_BTC_CLAIM_SAFETY_BLOCKS, DEFAULT_BTC_EVM_CSV_BLOCKS,
};
use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::monero_leg::keccak256;
use mastercoin_swap::secp340::{bip340_sign, bip340_verify, mul_g_ct, taproot_tweak_seckey, Scalar};
use mastercoin_swap::taproot_leg::{BitcoinTaprootLeg, TaprootNetwork};
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};

struct MockHttpServer {
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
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

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn json_str_arg(body: &str, idx: usize) -> Option<String> {
    let p = body.find(r#""params":["#)?;
    let slice = &body[p + 10..];
    let mut cur = 0usize;
    let mut i = 0usize;
    let bytes = slice.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'"' {
                end += 1;
            }
            if cur == idx {
                return Some(slice[start..end].to_string());
            }
            cur += 1;
            i = end + 1;
        } else {
            i += 1;
        }
    }
    None
}

#[derive(Default)]
struct MockArbitrumState {
    chain_id: u64,
    block_number: u64,
    block_timestamp: u64,
    next_nonce: u64,
    tx_nonces: HashMap<String, u64>,
    /// Simulated ERC-20 allowance; starts non-zero (< required) to exercise USDT zero-reset!
    usdt_allowance: u128,
    approve_amounts_seen: Vec<u128>,
    lock_tx_count: usize,
    set_ready_tx_count: usize,
    claim_tx_count: usize,
    refund_tx_count: usize,
    stage: u8, // 0=Invalid, 1=Pending, 2=Ready, 3=Claimed, 4=Refunded
    raw_txs: Vec<Vec<u8>>,
    raw_tx_nonces_seen: Vec<u64>,
    /// Runtime bytecode returned by `eth_getCode` for the escrow contract.
    escrow_code: Vec<u8>,
    /// Optional canned receipt JSON for `eth_getTransactionReceipt`.
    canned_receipt_json: Option<String>,
    /// Simulated ERC-20 balance held by the escrow contract (incremented on `lock()`).
    escrow_token_balance: u128,
    /// Simulated ERC-20 `decimals()` return value (default 6 for USDT/USDC).
    token_decimals: u8,
}

/// Minimal EIP-1559 (type 0x02) RLP decoder extracting the 2nd list element (`nonce`).
fn decode_eip1559_tx_nonce(raw: &[u8]) -> Option<u64> {
    if raw.first().copied()? != 0x02 {
        return None;
    }
    let body = &raw[1..];
    let b0 = *body.first()?;
    let list_start = if (0xc0..=0xf7).contains(&b0) {
        1
    } else if b0 > 0xf7 {
        1 + (b0 - 0xf7) as usize
    } else {
        return None;
    };
    let read_item = |buf: &[u8], off: usize| -> Option<(Vec<u8>, usize)> {
        let lead = *buf.get(off)?;
        if lead < 0x80 {
            Some((vec![lead], off + 1))
        } else if lead <= 0xb7 {
            let len = (lead - 0x80) as usize;
            Some((buf.get(off + 1..off + 1 + len)?.to_vec(), off + 1 + len))
        } else if lead <= 0xbf {
            let ll = (lead - 0xb7) as usize;
            let len_bytes = buf.get(off + 1..off + 1 + ll)?;
            let mut len = 0usize;
            for &x in len_bytes {
                len = (len << 8) | (x as usize);
            }
            Some((
                buf.get(off + 1 + ll..off + 1 + ll + len)?.to_vec(),
                off + 1 + ll + len,
            ))
        } else {
            None
        }
    };
    // Element 0: chain_id, Element 1: nonce
    let (_, after_chain) = read_item(body, list_start)?;
    let (nonce_bytes, _) = read_item(body, after_chain)?;
    let mut n = 0u64;
    for b in nonce_bytes {
        n = (n << 8) | (b as u64);
    }
    Some(n)
}

#[derive(Default)]
struct MockBtcState {
    utxos: HashMap<String, (String, u64, bool, u64, String)>, // txid -> (spk, sats, spent, confs, raw_hex)
    claim_txs: HashMap<String, (String, u64)>,
    send_count: usize,
}

fn spawn_mock_arbitrum_and_btc(
    chain_id: u64,
    now_unix: u64,
    btc_amount_sats: u64,
    initial_usdt_allowance: u128,
) -> (
    MockHttpServer,
    MockHttpServer,
    Arc<Mutex<MockArbitrumState>>,
    Arc<Mutex<MockBtcState>>,
) {
    let arb_state = Arc::new(Mutex::new(MockArbitrumState {
        chain_id,
        block_number: 290_000_000,
        block_timestamp: now_unix,
        next_nonce: 7,
        usdt_allowance: initial_usdt_allowance,
        escrow_code: b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:runtime".to_vec(),
        token_decimals: 6,
        ..Default::default()
    }));
    let btc_state = Arc::new(Mutex::new(MockBtcState::default()));

    let sel_allowance = hex::encode(&abi_selector("allowance(address,address)"));
    let sel_approve = hex::encode(&abi_selector("approve(address,uint256)"));
    let sel_balance_of = hex::encode(&abi_selector("balanceOf(address)"));
    let sel_decimals = hex::encode(&abi_selector("decimals()"));
    let sel_next_nonce = hex::encode(&abi_selector("nextNonce()"));
    let sel_swaps = hex::encode(&abi_selector("swaps(bytes32)"));
    let sel_lock = hex::encode(&abi_selector(
        "lock(address,address,uint256,address,address,uint64,uint64)",
    ));
    let sel_set_ready = hex::encode(&abi_selector(
        "setReady((address,address,address,uint256,address,address,uint64,uint64,uint256))",
    ));
    let sel_claim = hex::encode(&abi_selector(
        "claim((address,address,address,uint256,address,address,uint64,uint64,uint256),bytes32,address)",
    ));
    let sel_refund = hex::encode(&abi_selector(
        "refund((address,address,address,uint256,address,address,uint64,uint64,uint256),bytes32,address)",
    ));

    let arb_bg = arb_state.clone();
    let arb_server = MockHttpServer::start(move |body| {
        let mut st = arb_bg.lock().unwrap();
        if body.contains(r#""method":"eth_chainId""#) {
            return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:x}"}}"#, st.chain_id);
        }
        if body.contains(r#""method":"eth_gasPrice""#) {
            // Typical Arbitrum One L2 gas price: 0.02 gwei (20_000_000 wei)
            return r#"{"jsonrpc":"2.0","id":1,"result":"0x1312d00"}"#.to_string();
        }
        if body.contains(r#""method":"eth_getCode""#) {
            return format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#,
                hex::encode(&st.escrow_code)
            );
        }
        if body.contains(r#""method":"eth_getTransactionReceipt""#) {
            if let Some(ref canned) = st.canned_receipt_json {
                return canned.clone();
            }
            return r#"{"jsonrpc":"2.0","id":1,"result":null}"#.to_string();
        }
        if body.contains(r#""method":"eth_getTransactionCount""#) {
            let addr = json_str_arg(body, 0).unwrap_or_default().to_ascii_lowercase();
            let n = *st.tx_nonces.get(&addr).unwrap_or(&0);
            return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:x}"}}"#, n);
        }
        if body.contains(r#""method":"eth_getBlockByNumber""#) {
            return format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"number":"0x{:x}","timestamp":"0x{:x}"}}}}"#,
                st.block_number, st.block_timestamp
            );
        }
        if body.contains(r#""method":"eth_call""#) {
            if body.contains(&sel_allowance) {
                let mut w = [0u8; 32];
                w[16..32].copy_from_slice(&st.usdt_allowance.to_be_bytes());
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            if body.contains(&sel_balance_of) {
                let mut w = [0u8; 32];
                w[16..32].copy_from_slice(&st.escrow_token_balance.to_be_bytes());
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            if body.contains(&sel_decimals) {
                let mut w = [0u8; 32];
                w[31] = st.token_decimals;
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            if body.contains(&sel_next_nonce) {
                let mut w = [0u8; 32];
                w[24..32].copy_from_slice(&st.next_nonce.to_be_bytes());
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            if body.contains(&sel_swaps) {
                let mut w = [0u8; 32];
                w[31] = st.stage;
                return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#, hex::encode(&w));
            }
            return format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":"0x{}"}}"#,
                hex::encode(&[0u8; 32])
            );
        }
        if body.contains(r#""method":"eth_sendRawTransaction""#) {
            let raw_hex = json_str_arg(body, 0).unwrap_or_default();
            let raw_clean = raw_hex.strip_prefix("0x").unwrap_or(&raw_hex);
            let raw_bytes = hex::decode(raw_clean).expect("valid raw evm tx hex");
            let tx_hash = hex::encode(&sha256(&raw_bytes));
            if let Some(n) = decode_eip1559_tx_nonce(&raw_bytes) {
                st.raw_tx_nonces_seen.push(n);
            }
            st.raw_txs.push(raw_bytes);

            if raw_clean.contains(&sel_approve) {
                // Extract the uint256 approve amount (last 32 bytes of 68-byte calldata)
                if let Some(pos) = raw_clean.find(&sel_approve) {
                    let amt_hex = &raw_clean[pos + 8 + 64..pos + 8 + 128];
                    let amt_bytes = hex::decode(amt_hex).unwrap();
                    let amt = u128::from_be_bytes(amt_bytes[16..32].try_into().unwrap());
                    st.approve_amounts_seen.push(amt);
                    st.usdt_allowance = amt;
                }
            } else if raw_clean.contains(&sel_lock) {
                if let Some(pos) = raw_clean.find(&sel_lock) {
                    // lock(recipient, asset, amount, ...) -> amount is 3rd 32-byte word (offset 8 + 128..192)
                    if pos + 8 + 192 <= raw_clean.len() {
                        let amt_hex = &raw_clean[pos + 8 + 128..pos + 8 + 192];
                        if let Ok(amt_bytes) = hex::decode(amt_hex) {
                            if amt_bytes.len() == 32 {
                                let amt = u128::from_be_bytes(amt_bytes[16..32].try_into().unwrap());
                                st.escrow_token_balance = st.escrow_token_balance.saturating_add(amt);
                            }
                        }
                    }
                }
                st.lock_tx_count += 1;
                st.next_nonce += 1;
                st.stage = 1; // Pending
                st.block_number += 1;
            } else if raw_clean.contains(&sel_set_ready) {
                st.set_ready_tx_count += 1;
                st.stage = 2; // Ready
                st.block_number += 1;
            } else if raw_clean.contains(&sel_claim) {
                st.claim_tx_count += 1;
                st.stage = 3; // Claimed
            } else if raw_clean.contains(&sel_refund) {
                st.refund_tx_count += 1;
                st.stage = 4; // Refunded
            }
            return format!(r#"{{"jsonrpc":"2.0","id":1,"result":"0x{tx_hash}"}}"#);
        }
        r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#.to_string()
    });

    let btc_bg = btc_state.clone();
    let btc_server = MockHttpServer::start(move |body| {
        let mut st = btc_bg.lock().unwrap();
        if body.contains(r#""method":"getblockchaininfo""#) {
            // The live funding gate verifies the connected node's actual
            // chain; this mock node is a signet node.
            return r#"{"result":{"chain":"signet","blocks":880000},"error":null,"id":"mastercoin-swap"}"#.to_string();
        }
        if body.contains(r#""method":"getblockcount""#) {
            return r#"{"result":880000,"error":null,"id":"mastercoin-swap"}"#.to_string();
        }
        if body.contains(r#""method":"sendtoaddress""#) {
            let addr_str = json_str_arg(body, 0).expect("sendtoaddress addr");
            let parsed = Address::parse(&addr_str).expect("valid P2TR addr");
            let spk = parsed.script_pubkey();
            let spk_hex = hex::encode(&spk);
            st.send_count += 1;
            let prev_txid = sha256(format!("arb-btc-in-{}-{}", st.send_count, addr_str).as_bytes());
            let fund_tx = Transaction {
                version: 2,
                inputs: vec![TxIn {
                    previous_output: OutPoint {
                        txid: prev_txid,
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffe,
                    witness: Vec::new(),
                }],
                outputs: vec![TxOut {
                    value: btc_amount_sats,
                    script_pubkey: spk,
                }],
                lock_time: 0,
            };
            let raw_hex = hex::encode(&fund_tx.serialize_legacy());
            let txid = fund_tx.txid_hex();
            st.utxos
                .insert(txid.clone(), (spk_hex, btc_amount_sats, false, 2, raw_hex));
            return format!(r#"{{"result":"{txid}","error":null,"id":"mastercoin-swap"}}"#);
        }
        if body.contains(r#""method":"gettxout""#) {
            let txid = json_str_arg(body, 0).unwrap_or_default();
            if let Some((spk_hex, sats, spent, confs, _)) = st.utxos.get(&txid).cloned() {
                if !spent {
                    let btc_str = format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000);
                    return format!(
                        r#"{{"result":{{"confirmations":{confs},"value":{btc_str},"scriptPubKey":{{"hex":"{spk_hex}"}}}},"error":null,"id":"mastercoin-swap"}}"#
                    );
                }
            }
            return r#"{"result":null,"error":null,"id":"mastercoin-swap"}"#.to_string();
        }
        if body.contains(r#""method":"sendrawtransaction""#) {
            let raw_hex = json_str_arg(body, 0).expect("raw tx hex");
            let raw_bytes = hex::decode(&raw_hex).expect("valid raw tx hex");
            let tx = Transaction::deserialize(&raw_bytes).expect("valid bitcoin tx");
            let txid = tx.txid_hex();
            if let Some(inp) = tx.inputs.first() {
                let spent_txid = inp.previous_output.display_txid();
                if let Some(entry) = st.utxos.get_mut(&spent_txid) {
                    entry.2 = true;
                }
            }
            st.claim_txs.insert(txid.clone(), (raw_hex, 6));
            return format!(r#"{{"result":"{txid}","error":null,"id":"mastercoin-swap"}}"#);
        }
        if body.contains(r#""method":"getrawtransaction""#) {
            let txid = json_str_arg(body, 0).unwrap_or_default();
            if let Some((raw_hex, confs)) = st.claim_txs.get(&txid).cloned() {
                if body.contains(",true") {
                    return format!(
                        r#"{{"result":{{"txid":"{txid}","confirmations":{confs}}},"error":null,"id":"mastercoin-swap"}}"#
                    );
                }
                return format!(r#"{{"result":"{raw_hex}","error":null,"id":"mastercoin-swap"}}"#);
            }
            if let Some((_, _, _, confs, raw_hex)) = st.utxos.get(&txid).cloned() {
                if body.contains(",true") {
                    return format!(
                        r#"{{"result":{{"txid":"{txid}","confirmations":{confs}}},"error":null,"id":"mastercoin-swap"}}"#
                    );
                }
                return format!(r#"{{"result":"{raw_hex}","error":null,"id":"mastercoin-swap"}}"#);
            }
            return r#"{"result":null,"error":{"code":-5,"message":"unknown tx"},"id":"mastercoin-swap"}"#.to_string();
        }
        r#"{"result":null,"error":null,"id":"mastercoin-swap"}"#.to_string()
    });

    (arb_server, btc_server, arb_state, btc_state)
}

#[test]
fn test_direct_btc_taproot_to_arbitrum_one_usdt_atomic_swap_e2e() {
    // 1. Canonical Arbitrum One USDT resolution
    let usdt_addr = resolve_evm_asset_address(42161, "usdt").expect("arbitrum one usdt");
    assert_eq!(usdt_addr, ARBITRUM_ONE_USDT);

    let now_unix = 1_800_000_000u64;
    let btc_amount_sats = 100_000u64; // 0.001 BTC
    let usdt_amount_atomic = 100_000_000u128; // 100.000000 USDT (6 decimals)

    // Seed initial USDT allowance = 50 USDT (< 100 USDT) to verify USDT zero-reset approve(0) -> approve(100)!
    // The live flow runs on Arbitrum Sepolia + Signet: new mainnet swaps
    // are refused until external audit, so fund-moving steps are
    // exercised on test networks (mainnet parameter guards stay covered
    // by the pure timelock/pinning tests below).
    let (arb_mock, btc_mock, arb_state, btc_state) =
        spawn_mock_arbitrum_and_btc(421614, now_unix, btc_amount_sats, 50_000_000);

    let escrow = [0xEEu8; 20];
    let alice_evm_sk = Scalar::from_be_bytes_mod_n(&sha256(b"alice-arb-usdt-depositor"));
    let bob_evm_sk = Scalar::from_be_bytes_mod_n(&sha256(b"bob-arb-usdt-claimer"));
    let alice_evm_addr = commitment_from_secp_point(mul_g_ct(alice_evm_sk)).unwrap();
    let bob_evm_addr = commitment_from_secp_point(mul_g_ct(bob_evm_sk)).unwrap();

    let bob_btc_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"bob-btc-internal"));
    let alice_btc_claim_sk = Scalar::from_be_bytes_mod_n(&sha256(b"alice-btc-claim-independent"));
    let bob_btc_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"bob-btc-refund"));
    let bob_btc_internal_pk = mul_g_ct(bob_btc_internal_sk).to_compressed_bytes();
    let alice_btc_claim_pk = mul_g_ct(alice_btc_claim_sk).to_compressed_bytes();
    let bob_btc_refund_x = mul_g_ct(bob_btc_refund_sk).x_only_bytes();

    let alice_secret_t = Scalar::from_be_bytes_mod_n(&sha256(b"alice-claim-secret-t"));
    let alice_refund_r = Scalar::from_be_bytes_mod_n(&sha256(b"alice-refund-secret-r"));
    let t_pt = mul_g_ct(alice_secret_t);
    let r_pt = mul_g_ct(alice_refund_r);

    let chain = chain_by_id(421614).unwrap();
    let (t0_unix, t1_unix) = btc_evm_timelocks_for(chain, DEFAULT_BTC_EVM_CSV_BLOCKS, now_unix);
    let terms = BtcEvmSwapTerms {
        btc_network: TaprootNetwork::Signet,
        evm_chain_id: 421614,
        escrow,
        evm_asset: usdt_addr,
        btc_amount_sats,
        evm_amount_atomic: usdt_amount_atomic,
        csv_btc_blocks: DEFAULT_BTC_EVM_CSV_BLOCKS, // 72 blocks (~12h) + 26h Arbitrum force-inclusion margin = 38h
        evm_depositor: alice_evm_addr,
        evm_recipient: bob_evm_addr,
        btc_locker_internal_pubkey: bob_btc_internal_pk,
        btc_taker_claim_pubkey: alice_btc_claim_pk,
        btc_locker_refund_xonly: bob_btc_refund_x,
        t0_unix,
        t1_unix,
        quote_nonce: sha256(b"arb-usdt-btc-quote-1"),
    };
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now_unix)
        .expect("derive BTC <-> Arbitrum USDT 2-of-2 MuSig2 lock bundle");
    assert!(bundle.taproot_descriptor.address.starts_with("tb1p"));

    let expected_code_hash = keccak256(&arb_state.lock().unwrap().escrow_code);
    let alice_arb = EvmAdapter::new(421614, format!("http://{}", arb_mock.addr), escrow)
        .unwrap()
        .with_signer_sk(alice_evm_sk)
        .with_expected_escrow_code_hash(expected_code_hash);
    let bob_arb = EvmAdapter::new(421614, format!("http://{}", arb_mock.addr), escrow)
        .unwrap()
        .with_signer_sk(bob_evm_sk)
        .with_expected_escrow_code_hash(expected_code_hash);
    let btc_rpc = BitcoinRpcClient::new(btc_mock.addr.clone());

    // Step 1: Alice approves USDT (with zero-reset!) and locks 100 USDT on Arbitrum One
    let lock_receipt = evm_depositor_lock_asset_at_time(&alice_arb, &bundle, now_unix)
        .expect("Alice USDT approve + lock must succeed");
    assert_eq!(
        lock_receipt.approval_tx_hashes.len(),
        2,
        "USDT non-zero partial allowance must emit approve(0) then approve(amount)"
    );
    {
        let st = arb_state.lock().unwrap();
        assert_eq!(st.approve_amounts_seen, vec![0, usdt_amount_atomic]);
        assert_eq!(st.lock_tx_count, 1);
        assert_eq!(
            st.raw_tx_nonces_seen,
            vec![0, 1, 2],
            "approve(0), approve(amount), and lock() MUST use strictly sequential nonces"
        );
    }

    // Verify canonical computeSwapId parity
    let expected_tuple = EvmSwapTuple {
        depositor: alice_evm_addr,
        recipient: bob_evm_addr,
        asset: usdt_addr,
        amount: usdt_amount_atomic,
        claim_commitment: bundle.evm_params.claim_commitment,
        refund_commitment: bundle.evm_params.refund_commitment,
        t0: t0_unix,
        t1: t1_unix,
        nonce: lock_receipt.evm_handle.nonce,
    };
    assert_eq!(
        lock_receipt.evm_handle.swap_id,
        compute_evm_swap_id(421614, &escrow, &expected_tuple)
    );

    // CRITICAL security invariant: while Arbitrum escrow is still Stage.Pending and timestamp < t0,
    // Alice could early-abort `refund()` on Arbitrum while sweeping Bob's BTC. Bob MUST fail closed!
    let pending_err = btc_locker_verify_evm_and_fund_btc_at_time(
        &bob_arb,
        &btc_rpc,
        &bundle,
        &lock_receipt.evm_handle,
        t_pt,
        r_pt,
        btc_amount_sats,
        now_unix,
    )
    .expect_err("Bob MUST refuse to lock BTC while EVM escrow is Pending before t0");
    assert!(
        pending_err.to_string().contains("Pending") || pending_err.to_string().contains("setReady"),
        "expected Pending/setReady error, got: {pending_err}"
    );
    assert_eq!(
        btc_state.lock().unwrap().send_count,
        0,
        "no BTC may be sent before EVM escrow is irrevocable"
    );

    // Step 1b: Alice calls `setReady(swap)` to irrevocably commit the Arbitrum escrow (Stage.Ready)
    let ready_tx = evm_depositor_mark_ready_at_time(&alice_arb, &bundle, &lock_receipt.evm_handle, now_unix)
        .expect("Alice setReady must succeed");
    assert!(ready_tx.starts_with("0x"));
    assert_eq!(arb_state.lock().unwrap().set_ready_tx_count, 1);
    assert_eq!(arb_state.lock().unwrap().stage, 2);

    // Step 2: Bob verifies Alice's irrevocable Arbitrum USDT lock at `safe` finality tag and locks BTC Taproot
    let btc_fund = btc_locker_verify_evm_and_fund_btc_at_time(
        &bob_arb,
        &btc_rpc,
        &bundle,
        &lock_receipt.evm_handle,
        t_pt,
        r_pt,
        btc_amount_sats,
        now_unix,
    )
    .expect("Bob verifies Arbitrum USDT lock & funds BTC");

    let alice_btc_dest_x = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"alice-btc-dest"))).x_only_bytes();
    let alice_btc_dest_spk = Address {
        network: Network::Testnet,
        kind: AddressKind::P2tr(alice_btc_dest_x),
    }
    .script_pubkey();
    let bob_btc_refund_spk = Address {
        network: Network::Testnet,
        kind: AddressKind::P2tr(bob_btc_refund_x),
    }
    .script_pubkey();

    let mut leg = BitcoinTaprootLeg {
        descriptor: bundle.taproot_descriptor.clone(),
        funding_outpoint: OutPoint::from_display_hex(&btc_fund.txid, btc_fund.vout).unwrap(),
        funding_amount_sats: btc_amount_sats,
        funding_confirmations: 2,
        // Keep the 6-confirmation floor under test on signet by
        // configuring it explicitly (mainnet applies it automatically).
        min_confs: 6,
        claim_dest_script_pubkey: alice_btc_dest_spk,
        refund_dest_script_pubkey: bob_btc_refund_spk,
        fee_sats: 500,
        adaptor_point: t_pt,
        adaptor_presig: mastercoin_swap::secp340::Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: Some(bob_btc_refund_sk),
        agg_internal_claim: false, // 2-of-2 BIP-327 MuSig2 key path (separate P_alice and T)
    };
    let expected_sighash = leg.claim_sighash().unwrap();

    // Step 2a: BIP-327 MuSig2 Round 1 — Alice and Bob generate fresh 2-nonce pairs
    let alice_nonce = musig2_generate_nonce(
        alice_btc_claim_sk,
        &bundle.taproot_descriptor.output_xonly,
        &expected_sighash,
        t_pt,
        &sha256(b"alice-musig2-nonce-1"),
    )
    .expect("Alice MuSig2 nonce");
    let bob_nonce = musig2_generate_nonce(
        bob_btc_internal_sk,
        &bundle.taproot_descriptor.output_xonly,
        &expected_sighash,
        t_pt,
        &sha256(b"bob-musig2-nonce-1"),
    )
    .expect("Bob MuSig2 nonce");
    let alice_pub_nonce = alice_nonce.public;
    let bob_pub_nonce = bob_nonce.public;

    // Step 2b: Alice signs her partial MuSig2 share bound strictly to her claim tx (NEVER reveals d_alice)
    let (sh_a, alice_partial_sig) = evm_depositor_partial_sign_claim(
        alice_btc_claim_sk,
        &bundle,
        &leg,
        t_pt,
        alice_nonce,
        bob_pub_nonce,
    )
    .expect("Alice MuSig2 partial sig");
    assert_eq!(sh_a, expected_sighash);

    // Forged Alice partial sig MUST be rejected by Bob!
    let bob_bad_nonce = musig2_generate_nonce(
        bob_btc_internal_sk,
        &bundle.taproot_descriptor.output_xonly,
        &expected_sighash,
        t_pt,
        &sha256(b"bob-musig2-nonce-1"),
    )
    .unwrap();
    assert!(
        btc_locker_verify_and_presign_claim_at_time(
            bob_btc_internal_sk,
            &bundle,
            &leg,
            t_pt,
            bob_bad_nonce,
            alice_pub_nonce,
            alice_partial_sig.add(Scalar::from_u64(1)),
            now_unix,
        )
        .is_err(),
        "Bob MUST reject forged Alice MuSig2 partial signature"
    );

    // Step 2c: Bob verifies Alice's partial sig and returns combined BIP-340 adaptor pre-signature
    let (claim_sighash, presig) = btc_locker_verify_and_presign_claim_at_time(
        bob_btc_internal_sk,
        &bundle,
        &leg,
        t_pt,
        bob_nonce,
        alice_pub_nonce,
        alice_partial_sig,
        now_unix,
    )
    .expect("Bob verifies Alice partial sig & produces combined MuSig2 adaptor presig");
    assert_eq!(claim_sighash, expected_sighash);
    leg.adaptor_presig = presig.clone();

    // Step 3: Live `gettxout` UTXO verification transitions — never trust caller-cached confs!
    let t_be = alice_secret_t.to_be_bytes();
    // 3a. 0 confs on live Bitcoin RPC -> FAIL CLOSED
    btc_state.lock().unwrap().utxos.get_mut(&btc_fund.txid).unwrap().3 = 0;
    assert!(
        evm_depositor_verify_and_claim_btc(&btc_rpc, &leg, &t_be, DEFAULT_BTC_CLAIM_SAFETY_BLOCKS).is_err(),
        "live 0-conf UTXO MUST fail closed"
    );
    // 3b. 2 confs (< 6 configured floor) on live Bitcoin RPC -> FAIL CLOSED
    btc_state.lock().unwrap().utxos.get_mut(&btc_fund.txid).unwrap().3 = 2;
    assert!(
        evm_depositor_verify_and_claim_btc(&btc_rpc, &leg, &t_be, DEFAULT_BTC_CLAIM_SAFETY_BLOCKS).is_err(),
        "live 2-conf UTXO below the 6-conf floor MUST fail closed"
    );
    // 3c. 60 confs (60 + 12 >= 72 CSV danger zone) on live Bitcoin RPC -> FAIL CLOSED
    btc_state.lock().unwrap().utxos.get_mut(&btc_fund.txid).unwrap().3 = 60;
    assert!(
        evm_depositor_verify_and_claim_btc(&btc_rpc, &leg, &t_be, DEFAULT_BTC_CLAIM_SAFETY_BLOCKS).is_err(),
        "live 60-conf UTXO in CSV danger zone MUST fail closed"
    );
    // 3d. Mismatched scriptPubKey or underfunded UTXO on live Bitcoin RPC -> FAIL CLOSED
    btc_state.lock().unwrap().utxos.get_mut(&btc_fund.txid).unwrap().3 = 6;
    let orig_sats = btc_state.lock().unwrap().utxos[&btc_fund.txid].1;
    btc_state.lock().unwrap().utxos.get_mut(&btc_fund.txid).unwrap().1 = orig_sats - 1;
    assert!(
        evm_depositor_verify_and_claim_btc(&btc_rpc, &leg, &t_be, DEFAULT_BTC_CLAIM_SAFETY_BLOCKS).is_err(),
        "underfunded live UTXO MUST fail closed"
    );
    btc_state.lock().unwrap().utxos.get_mut(&btc_fund.txid).unwrap().1 = orig_sats;
    assert!(!btc_state.lock().unwrap().utxos[&btc_fund.txid].2);

    // 3e. Live 6 confs with matching scriptPubKey and full value -> Alice broadcasts claim!
    let btc_claim = evm_depositor_verify_and_claim_btc(
        &btc_rpc,
        &leg,
        &t_be,
        DEFAULT_BTC_CLAIM_SAFETY_BLOCKS,
    )
    .expect("Alice broadcasts MuSig2 BTC Taproot claim at live 6 confs");
    assert_eq!(btc_claim.txid.len(), 64);
    assert!(btc_state.lock().unwrap().utxos[&btc_fund.txid].2);

    // CRITICAL MEMPOOL RBF THEFT IMPOSSIBILITY PROOF:
    // Even after Bob learns `t` (from the mempool witness!) alongside `bob_btc_internal_sk`,
    // Bob still lacks `alice_btc_claim_sk` and CANNOT derive a Taproot key for a conflicting RBF spend!
    let conflicting_rbf_sighash = sha256(b"bob-evil-rbf-steal-btc-to-bob");
    let evil_candidates = [
        bob_btc_internal_sk,
        bob_btc_internal_sk.add(alice_secret_t),
        bob_btc_internal_sk.sub(alice_secret_t),
        bundle.musig2_key_agg.a_bob.mul(bob_btc_internal_sk).add(alice_secret_t),
        bundle.musig2_key_agg.a_bob.mul(bob_btc_internal_sk).sub(alice_secret_t),
    ];
    for cand in evil_candidates {
        if let Ok((tweaked_sk, _)) = taproot_tweak_seckey(cand, Some(&bundle.taproot_descriptor.merkle_root)) {
            if let Ok(sig) = bip340_sign(tweaked_sk, &conflicting_rbf_sighash, &sha256(b"rbf-aux")) {
                assert!(
                    !bip340_verify(&bundle.taproot_descriptor.output_xonly, &conflicting_rbf_sighash, &sig),
                    "Bob MUST NOT be able to sign a conflicting RBF spend after learning t!"
                );
            }
        }
    }

    // Step 4: Bob extracts `t` from confirmed Bitcoin witness (>= 6 confs) and claims Arbitrum USDT!
    let evm_claim = btc_locker_extract_and_claim_evm(
        &btc_rpc,
        &bob_arb,
        &bundle,
        &lock_receipt.evm_handle,
        &btc_claim.txid,
        None,
        &claim_sighash,
        &presig,
        t_pt,
        6,
        Duration::from_millis(10),
        Duration::from_secs(2),
        None,
    )
    .expect("Bob extracts t from BTC and claims Arbitrum USDT");
    assert_eq!(evm_claim.verified_commitment, bundle.evm_params.claim_commitment);
    assert!(evm_claim.evm_claim_tx_hash.starts_with("0x"));
    {
        let st = arb_state.lock().unwrap();
        assert_eq!(st.claim_tx_count, 1);
        assert_eq!(st.stage, 3, "Arbitrum escrow must reach Claimed stage");
    }
}

#[test]
fn test_btc_arbitrum_usdt_adversarial_guards_and_abort_refunds() {
    let now_unix = 1_800_000_000u64;
    let arb_one = chain_by_id(42161).unwrap();

    // 1. Timelock ordering guards
    assert!(
        validate_btc_evm_timelocks_at_time(
            TaprootNetwork::Mainnet,
            arb_one,
            12, // < 24 mainnet min
            now_unix,
            now_unix + 2700,
            now_unix + 2700 + 93_600
        )
        .is_err(),
        "mainnet csv_btc < 24 must be rejected"
    );
    assert!(
        validate_btc_evm_timelocks_at_time(
            TaprootNetwork::Mainnet,
            arb_one,
            72,
            now_unix,
            now_unix + 2700,
            now_unix + 2700 + 3600 // < 26h Arbitrum mainnet window
        )
        .is_err(),
        "Arbitrum mainnet window < 26h must be rejected"
    );
    assert!(
        validate_btc_evm_timelocks_at_time(
            TaprootNetwork::Mainnet,
            arb_one,
            72, // 12h BTC CSV + 26h Arbitrum force-inclusion margin = 38h > 26.75h Monero window
            now_unix,
            now_unix + 2700,
            now_unix + 2700 + 93_600
        )
        .is_err(),
        "72-block BTC CSV with only a 26h Arbitrum window leaves <24h post-BTC force-inclusion margin and must be rejected"
    );

    // 2. Mempool-reveal + CSV-refund double-theft race guard
    assert!(
        ensure_safe_btc_claim_window(60, 72, 12).is_err(),
        "confs(60) + safety(12) >= csv(72) must refuse BTC claim broadcast"
    );
    assert!(
        ensure_safe_btc_claim_window(59, 72, 12).is_ok(),
        "confs(59) + safety(12) < csv(72) must be allowed"
    );

    // 3. MuSig2 key-independence & anti-rogue-key guards (forbid P_bob == P_alice and T == P_bob/P_alice)
    let bob_pk = mul_g_ct(Scalar::from_u64(0xA11CE)).to_compressed_bytes();
    let alice_pk = mul_g_ct(Scalar::from_u64(0xCAFE)).to_compressed_bytes();
    let t_reuse_bob = mul_g_ct(Scalar::from_u64(0xA11CE));
    let t_reuse_alice = mul_g_ct(Scalar::from_u64(0xCAFE));
    let r_pt = mul_g_ct(Scalar::from_u64(9999));
    let (t0, t1) = btc_evm_timelocks_for(arb_one, 72, now_unix);
    let terms = BtcEvmSwapTerms {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xEE; 20],
        evm_asset: ARBITRUM_ONE_USDT,
        btc_amount_sats: 100_000,
        evm_amount_atomic: 100_000_000,
        csv_btc_blocks: 72,
        evm_depositor: [0x11; 20],
        evm_recipient: [0x22; 20],
        btc_locker_internal_pubkey: bob_pk,
        btc_taker_claim_pubkey: alice_pk,
        btc_locker_refund_xonly: mul_g_ct(Scalar::from_u64(0xBEEF)).x_only_bytes(),
        t0_unix: t0,
        t1_unix: t1,
        quote_nonce: [7u8; 32],
    };
    assert!(
        derive_btc_evm_lock_bundle_at_time(&terms, t_reuse_bob, r_pt, now_unix).is_err(),
        "reusing Bob's Taproot key as adaptor point T must be refused"
    );
    assert!(
        derive_btc_evm_lock_bundle_at_time(&terms, t_reuse_alice, r_pt, now_unix).is_err(),
        "reusing Alice's Taproot key as adaptor point T must be refused (prevents RBF theft)"
    );
    let mut dup_musig = terms.clone();
    dup_musig.btc_taker_claim_pubkey = dup_musig.btc_locker_internal_pubkey;
    assert!(
        derive_btc_evm_lock_bundle_at_time(&dup_musig, mul_g_ct(Scalar::from_u64(4242)), r_pt, now_unix).is_err(),
        "duplicate Bob/Alice MuSig2 keys must be refused"
    );

    // 3a. Zero / equal EVM address validation in derive_btc_evm_lock_bundle
    let good_t = mul_g_ct(Scalar::from_u64(4242));
    let mut zero_escrow = terms.clone();
    zero_escrow.escrow = [0u8; 20];
    assert!(derive_btc_evm_lock_bundle_at_time(&zero_escrow, good_t, r_pt, now_unix).is_err());
    let mut same_party = terms.clone();
    same_party.evm_recipient = same_party.evm_depositor;
    assert!(derive_btc_evm_lock_bundle_at_time(&same_party, good_t, r_pt, now_unix).is_err());

    // 3b. Cross-network pairing guard (Mainnet BTC + Testnet EVM, or Testnet BTC + Mainnet EVM)
    let mut mixed_btc_main_evm_test = terms.clone();
    mixed_btc_main_evm_test.evm_chain_id = 421614; // Arbitrum Sepolia (testnet) with Mainnet BTC
    let mix1 = derive_btc_evm_lock_bundle_at_time(&mixed_btc_main_evm_test, good_t, r_pt, now_unix)
        .expect_err("Mainnet BTC + Arbitrum Sepolia must be refused");
    assert!(mix1.to_string().contains("cross-network"), "got: {mix1}");

    let mut mixed_btc_test_evm_main = terms.clone();
    mixed_btc_test_evm_main.btc_network = TaprootNetwork::Signet; // Signet BTC with Arbitrum One
    let mix2 = derive_btc_evm_lock_bundle_at_time(&mixed_btc_test_evm_main, good_t, r_pt, now_unix)
        .expect_err("Signet BTC + Arbitrum One mainnet must be refused");
    assert!(mix2.to_string().contains("cross-network"), "got: {mix2}");

    // 4. EVM RPC CRLF & method injection guards
    let bad_url_rpc = EvmRpcClient::new("http://127.0.0.1:8545\r\nX-Injected: 1");
    assert!(bad_url_rpc.eth_chain_id().is_err());
    let ok_url_rpc = EvmRpcClient::new("http://127.0.0.1:9");
    let inj_err = ok_url_rpc
        .call_raw("eth_chainId\",\"extra\":\"", "[]")
        .expect_err("method quote injection must be refused");
    assert!(inj_err.to_string().contains("invalid characters"));

    // 5. Abort / refund path on BOTH chains (BTC CSV refund + Arbitrum USDT refund)
    // Fund-moving steps run on Arbitrum Sepolia + Signet (new mainnet
    // swaps are refused until external audit); the refund mechanics
    // under test are network-agnostic.
    let (arb_mock, btc_mock, arb_state, btc_state) =
        spawn_mock_arbitrum_and_btc(421614, now_unix, 100_000, 100_000_000);
    let (t0_abort, t1_abort) =
        btc_evm_timelocks_for(chain_by_id(421614).unwrap(), 72, now_unix);
    let alice_sk = Scalar::from_be_bytes_mod_n(&sha256(b"abort-alice-sk"));
    let bob_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"abort-bob-internal"));
    let alice_claim_sk = Scalar::from_be_bytes_mod_n(&sha256(b"abort-alice-claim"));
    let bob_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"abort-bob-refund"));
    let alice_addr = commitment_from_secp_point(mul_g_ct(alice_sk)).unwrap();
    let t_pt = mul_g_ct(Scalar::from_u64(12345));
    let r_sk = Scalar::from_u64(67890);
    let r_pt = mul_g_ct(r_sk);
    let abort_terms = BtcEvmSwapTerms {
        btc_network: TaprootNetwork::Signet,
        evm_chain_id: 421614,
        t0_unix: t0_abort,
        t1_unix: t1_abort,
        evm_depositor: alice_addr,
        btc_locker_internal_pubkey: mul_g_ct(bob_internal_sk).to_compressed_bytes(),
        btc_taker_claim_pubkey: mul_g_ct(alice_claim_sk).to_compressed_bytes(),
        btc_locker_refund_xonly: mul_g_ct(bob_refund_sk).x_only_bytes(),
        ..terms
    };
    let bundle = derive_btc_evm_lock_bundle_at_time(&abort_terms, t_pt, r_pt, now_unix).unwrap();
    let expected_abort_code_hash = keccak256(&arb_state.lock().unwrap().escrow_code);
    let alice_arb = EvmAdapter::new(421614, format!("http://{}", arb_mock.addr), [0xEE; 20])
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_expected_escrow_code_hash(expected_abort_code_hash);
    let btc_rpc = BitcoinRpcClient::new(btc_mock.addr.clone());

    let lock_rcpt = evm_depositor_lock_asset_at_time(&alice_arb, &bundle, now_unix).unwrap();
    // Advance finalized Arbitrum block timestamp to t0 so Stage.Pending is now irrevocable
    // (early-abort refund window closed on-chain) and Bob may safely lock BTC.
    arb_state.lock().unwrap().block_timestamp = t0_abort;
    let btc_fund = btc_locker_verify_evm_and_fund_btc_at_time(
        &alice_arb,
        &btc_rpc,
        &bundle,
        &lock_rcpt.evm_handle,
        t_pt,
        r_pt,
        100_000,
        t0,
    )
    .unwrap();

    // Advance BTC UTXO confirmations to csv_btc_blocks (72) so Bob can reclaim BTC via CSV refund
    btc_state.lock().unwrap().utxos.get_mut(&btc_fund.txid).unwrap().3 = 72;
    let leg = BitcoinTaprootLeg {
        descriptor: bundle.taproot_descriptor.clone(),
        funding_outpoint: OutPoint::from_display_hex(&btc_fund.txid, btc_fund.vout).unwrap(),
        funding_amount_sats: 100_000,
        funding_confirmations: 72,
        min_confs: 1,
        claim_dest_script_pubkey: Vec::new(),
        refund_dest_script_pubkey: Address {
            network: Network::Testnet,
            kind: AddressKind::P2tr(mul_g_ct(bob_refund_sk).x_only_bytes()),
        }
        .script_pubkey(),
        fee_sats: 500,
        adaptor_point: t_pt,
        adaptor_presig: mastercoin_swap::secp340::Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: Some(bob_refund_sk),
        agg_internal_claim: false,
    };
    let btc_ref = btc_locker_refund_btc(
        &btc_rpc,
        &leg,
        false,
        Duration::from_millis(5),
        Duration::from_secs(1),
    )
    .expect("Bob CSV BTC refund must succeed at 72 confs");
    assert_eq!(btc_ref.txid.len(), 64);

    let arb_ref = evm_depositor_refund_asset(
        &alice_arb,
        &bundle,
        &lock_rcpt.evm_handle,
        &r_sk.to_be_bytes(),
        None,
    )
    .expect("Alice Arbitrum USDT refund must succeed");
    assert!(arb_ref.starts_with("0x"));
    assert_eq!(arb_state.lock().unwrap().refund_tx_count, 1);

    // 6. CLI binary smoke test for `evm-status` and `btc-evm-plan`
    let bin = env!("CARGO_BIN_EXE_mastercoin-swap");
    let st_out = Command::new(bin)
        .args([
            "evm-status",
            "--rpc",
            &format!("http://{}", arb_mock.addr),
            "--chain-id",
            "421614",
        ])
        .output()
        .expect("run evm-status");
    assert!(
        st_out.status.success(),
        "evm-status failed: {}",
        String::from_utf8_lossy(&st_out.stderr)
    );
    let st_stdout = String::from_utf8_lossy(&st_out.stdout);
    assert!(st_stdout.contains(r#""evm_chain_id": 421614"#), "got: {st_stdout}");
    assert!(st_stdout.contains(r#""chain_name": "arbitrum-sepolia""#), "got: {st_stdout}");

    // btc-evm-plan on a testnet chain (mainnet plans are refused as new
    // mainnet swaps); the token is passed by explicit address because
    // Sepolia has no canonical USDT pin.
    let plan_out = Command::new(bin)
        .args([
            "btc-evm-plan",
            "--chain-id",
            "421614",
            "--asset",
            "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9",
            "--escrow",
            "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "--btc-sats",
            "100000",
            "--evm-amount",
            "100000000",
            "--depositor",
            &format!("0x{}", hex::encode(&alice_addr)),
            "--recipient",
            "0x2222222222222222222222222222222222222222",
            "--btc-internal-pubkey",
            &hex::encode(&mul_g_ct(bob_internal_sk).to_compressed_bytes()),
            "--btc-taker-pubkey",
            &hex::encode(&mul_g_ct(alice_claim_sk).to_compressed_bytes()),
            "--btc-refund-xonly",
            &hex::encode(&mul_g_ct(bob_refund_sk).x_only_bytes()),
            "--network",
            "signet",
        ])
        .output()
        .expect("run btc-evm-plan");
    assert!(
        plan_out.status.success(),
        "btc-evm-plan failed: {}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_stdout = String::from_utf8_lossy(&plan_out.stdout);
    assert!(
        plan_stdout.contains(r#""mode": "direct_1hop_secp256k1_musig2""#),
        "got: {plan_stdout}"
    );
    assert!(
        plan_stdout.contains(r#""dry_run_ephemeral_secrets_discarded": true"#),
        "expected dry-run ephemeral secret warning, got: {plan_stdout}"
    );
    assert!(
        plan_stdout.contains("0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9"),
        "expected the explicitly passed USDT token address, got: {plan_stdout}"
    );
    assert!(plan_stdout.contains(r#""protocol_fee_msc": 0"#), "got: {plan_stdout}");
}

#[test]
fn test_btc_arbitrum_usdt_bytecode_pin_and_receipt_nonce_recovery() {
    let now_unix = 1_800_000_000u64;
    // Fund-moving steps run on Arbitrum Sepolia + Signet (new mainnet
    // swaps are refused until external audit); bytecode pinning is
    // enforced identically on test networks when a pin is configured.
    let arb_one = chain_by_id(421614).unwrap();
    let escrow = [0xEEu8; 20];
    let (arb_mock, btc_mock, arb_state, btc_state) =
        spawn_mock_arbitrum_and_btc(421614, now_unix, 100_000, 100_000_000);

    let alice_sk = Scalar::from_be_bytes_mod_n(&sha256(b"pin-alice"));
    let bob_sk = Scalar::from_be_bytes_mod_n(&sha256(b"pin-bob"));
    let alice_addr = commitment_from_secp_point(mul_g_ct(alice_sk)).unwrap();
    let bob_addr = commitment_from_secp_point(mul_g_ct(bob_sk)).unwrap();
    let t_pt = mul_g_ct(Scalar::from_u64(7777));
    let r_pt = mul_g_ct(Scalar::from_u64(8888));
    let (t0, t1) = btc_evm_timelocks_for(arb_one, 72, now_unix);

    let terms = BtcEvmSwapTerms {
        btc_network: TaprootNetwork::Signet,
        evm_chain_id: 421614,
        escrow,
        evm_asset: ARBITRUM_ONE_USDT,
        btc_amount_sats: 100_000,
        evm_amount_atomic: 100_000_000,
        csv_btc_blocks: 72,
        evm_depositor: alice_addr,
        evm_recipient: bob_addr,
        btc_locker_internal_pubkey: mul_g_ct(Scalar::from_u64(1111)).to_compressed_bytes(),
        btc_taker_claim_pubkey: mul_g_ct(Scalar::from_u64(3333)).to_compressed_bytes(),
        btc_locker_refund_xonly: mul_g_ct(Scalar::from_u64(2222)).x_only_bytes(),
        t0_unix: t0,
        t1_unix: t1,
        quote_nonce: [9u8; 32],
    };
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now_unix).unwrap();
    let btc_rpc = BitcoinRpcClient::new(btc_mock.addr.clone());

    let alice_arb = EvmAdapter::new(421614, format!("http://{}", arb_mock.addr), escrow)
        .unwrap()
        .with_signer_sk(alice_sk);
    let lock_rcpt = evm_depositor_lock_asset_at_time(&alice_arb, &bundle, now_unix).unwrap();
    evm_depositor_mark_ready_at_time(&alice_arb, &bundle, &lock_rcpt.evm_handle, now_unix).unwrap();

    // 1. Pinned wrong runtime bytecode hash MUST fail closed (blocks fake/proxy escrow contracts).
    let wrong_pin = [0xAAu8; 32];
    let bob_wrong_pin = EvmAdapter::new(421614, format!("http://{}", arb_mock.addr), escrow)
        .unwrap()
        .with_expected_escrow_code_hash(wrong_pin);
    let pin_err = btc_locker_verify_evm_and_fund_btc_at_time(
        &bob_wrong_pin,
        &btc_rpc,
        &bundle,
        &lock_rcpt.evm_handle,
        t_pt,
        r_pt,
        100_000,
        now_unix,
    )
    .expect_err("mismatched escrow runtime bytecode hash must refuse to fund BTC");
    assert!(pin_err.to_string().contains("bytecode hash"), "got: {pin_err}");
    assert_eq!(btc_state.lock().unwrap().send_count, 0);

    // 2. Empty runtime bytecode (EOA / undeployed address) MUST fail closed even without explicit pin.
    let saved_code = arb_state.lock().unwrap().escrow_code.clone();
    arb_state.lock().unwrap().escrow_code.clear();
    let bob_unpinned = EvmAdapter::new(421614, format!("http://{}", arb_mock.addr), escrow).unwrap();
    let empty_err = btc_locker_verify_evm_and_fund_btc_at_time(
        &bob_unpinned,
        &btc_rpc,
        &bundle,
        &lock_rcpt.evm_handle,
        t_pt,
        r_pt,
        100_000,
        now_unix,
    )
    .expect_err("empty eth_getCode at escrow must refuse to fund BTC");
    assert!(empty_err.to_string().contains("empty runtime bytecode"), "got: {empty_err}");
    assert_eq!(btc_state.lock().unwrap().send_count, 0);
    arb_state.lock().unwrap().escrow_code = saved_code;

    // 3. Concurrent nextNonce() race recovery: simulate another user taking nonces 7..9 so Alice's
    //    lock tx actually received on-chain nonce = 10 in the mined SwapLocked event!
    let actual_nonce = 10u64;
    let actual_tuple = EvmSwapTuple {
        depositor: alice_addr,
        recipient: bob_addr,
        asset: ARBITRUM_ONE_USDT,
        amount: 100_000_000,
        claim_commitment: bundle.evm_params.claim_commitment,
        refund_commitment: bundle.evm_params.refund_commitment,
        t0,
        t1,
        nonce: actual_nonce,
    };
    let actual_swap_id = compute_evm_swap_id(421614, &escrow, &actual_tuple);
    let mut event_data = vec![0u8; 9 * 32];
    event_data[8 * 32 + 24..9 * 32].copy_from_slice(&actual_nonce.to_be_bytes());
    let topic0 = hex::encode(&swap_locked_event_topic());
    let receipt_json = format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"blockNumber":"0x11491205","status":"0x1","logs":[{{"address":"0x{}","topics":["0x{}","0x{}"],"data":"0x{}"}}]}}}}"#,
        hex::encode(&escrow),
        topic0,
        hex::encode(&actual_swap_id),
        hex::encode(&event_data),
    );
    arb_state.lock().unwrap().canned_receipt_json = Some(receipt_json);

    let recovered = alice_arb
        .resolve_locked_swap_from_receipt(&bundle.evm_params, &lock_rcpt.evm_handle.lock_tx_hash)
        .expect("resolve_locked_swap_from_receipt")
        .expect("mined receipt must produce authoritative handle");
    assert_eq!(recovered.nonce, actual_nonce);
    assert_eq!(recovered.swap_id, actual_swap_id);
    assert_eq!(recovered.lock_block, 0x1149_1205);

    // 4. Forged SwapLocked event with mismatched swapId MUST fail closed!
    let forged_swap_id = [0x42u8; 32];
    let forged_receipt = format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"blockNumber":"0x11491205","status":"0x1","logs":[{{"address":"0x{}","topics":["0x{}","0x{}"],"data":"0x{}"}}]}}}}"#,
        hex::encode(&escrow),
        topic0,
        hex::encode(&forged_swap_id),
        hex::encode(&event_data),
    );
    arb_state.lock().unwrap().canned_receipt_json = Some(forged_receipt);
    let forge_err = alice_arb
        .resolve_locked_swap_from_receipt(&bundle.evm_params, &lock_rcpt.evm_handle.lock_tx_hash)
        .expect_err("mismatched SwapLocked swapId must fail closed");
    assert!(forge_err.to_string().contains("recomputed canonical swap_id"), "got: {forge_err}");

    // 5. Zero escrow address MUST be refused by EvmAdapter::new
    assert!(EvmAdapter::new(421614, format!("http://{}", arb_mock.addr), [0u8; 20]).is_err());

    // 6. Alice-side approve() / lock() bytecode pin enforcement: ZERO approve or lock txs
    //    may be broadcast if escrow runtime bytecode is empty (EOA) or mismatches pinned hash!
    let tx_count_before = arb_state.lock().unwrap().raw_txs.len();
    let alice_wrong_pin = EvmAdapter::new(421614, format!("http://{}", arb_mock.addr), escrow)
        .unwrap()
        .with_signer_sk(alice_sk)
        .with_expected_escrow_code_hash([0xeeu8; 32]);
    let alice_pin_err = evm_depositor_lock_asset_at_time(&alice_wrong_pin, &bundle, now_unix)
        .expect_err("Alice must refuse approve/lock when escrow bytecode hash mismatches pin");
    assert!(alice_pin_err.to_string().contains("bytecode hash"), "got: {alice_pin_err}");
    assert_eq!(
        arb_state.lock().unwrap().raw_txs.len(),
        tx_count_before,
        "zero approve/lock txs may be broadcast on bytecode pin mismatch"
    );

    let saved_code2 = arb_state.lock().unwrap().escrow_code.clone();
    arb_state.lock().unwrap().escrow_code.clear();
    let alice_empty_err = evm_depositor_lock_asset_at_time(&alice_arb, &bundle, now_unix)
        .expect_err("Alice must refuse approve/lock when escrow has empty bytecode (EOA)");
    assert!(alice_empty_err.to_string().contains("empty runtime bytecode"), "got: {alice_empty_err}");
    assert_eq!(
        arb_state.lock().unwrap().raw_txs.len(),
        tx_count_before,
        "zero approve/lock txs may be broadcast to an EOA / undeployed escrow"
    );
    arb_state.lock().unwrap().escrow_code = saved_code2;

    // 7. ensure_safe_btc_claim_window MUST reject 0 confirmations fail-closed
    assert!(
        ensure_safe_btc_claim_window(0, 72, 12).is_err(),
        "0-conf funding UTXO must fail closed in ensure_safe_btc_claim_window"
    );
}

// ---------------------------------------------------------------------------
// Local-clock attack tests for the remaining BTC-EVM signing/funding paths:
// Bob's MuSig2 claim presign, bundle derivation, Alice's EVM lock, and the
// irrevocable setReady. Each attack is attempted and must be refused with
// zero signatures released and zero transactions broadcast.
// ---------------------------------------------------------------------------

struct BtcEvmClockFixture {
    terms: BtcEvmSwapTerms,
    bundle: BtcEvmLockBundle,
    leg: BitcoinTaprootLeg,
    bob_btc_sk: Scalar,
    alice_btc_sk: Scalar,
    t_pt: mastercoin_swap::secp340::AffinePoint,
}

fn make_btc_evm_clock_fixture(now_unix: u64, tag: &[u8]) -> BtcEvmClockFixture {
    let bob_btc_sk = Scalar::from_be_bytes_mod_n(&sha256(tag));
    let alice_btc_sk = Scalar::from_be_bytes_mod_n(&sha256(b"bf-clock-alice-btc"));
    let bob_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"bf-clock-bob-refund"));
    let t_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"bf-clock-t")));
    let r_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"bf-clock-r")));
    let chain = chain_by_id(42161).unwrap();
    let (t0_unix, t1_unix) = btc_evm_timelocks_for(chain, 72, now_unix);
    let terms = BtcEvmSwapTerms {
        btc_network: TaprootNetwork::Mainnet,
        evm_chain_id: 42161,
        escrow: [0xEE; 20],
        evm_asset: ARBITRUM_ONE_USDT,
        btc_amount_sats: 100_000,
        evm_amount_atomic: 100_000_000,
        csv_btc_blocks: 72,
        evm_depositor: [0x11; 20],
        evm_recipient: [0x22; 20],
        btc_locker_internal_pubkey: mul_g_ct(bob_btc_sk).to_compressed_bytes(),
        btc_taker_claim_pubkey: mul_g_ct(alice_btc_sk).to_compressed_bytes(),
        btc_locker_refund_xonly: mul_g_ct(bob_refund_sk).x_only_bytes(),
        t0_unix,
        t1_unix,
        quote_nonce: sha256(b"bf-clock-quote"),
    };
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now_unix)
        .expect("clock fixture bundle");
    let leg = BitcoinTaprootLeg {
        descriptor: bundle.taproot_descriptor.clone(),
        funding_outpoint: OutPoint {
            txid: sha256(b"bf-clock-outpoint"),
            vout: 0,
        },
        funding_amount_sats: terms.btc_amount_sats,
        funding_confirmations: 6,
        min_confs: 6,
        claim_dest_script_pubkey: Address {
            network: Network::Mainnet,
            kind: AddressKind::P2tr(mul_g_ct(alice_btc_sk).x_only_bytes()),
        }
        .script_pubkey(),
        refund_dest_script_pubkey: Address {
            network: Network::Mainnet,
            kind: AddressKind::P2tr(mul_g_ct(bob_refund_sk).x_only_bytes()),
        }
        .script_pubkey(),
        fee_sats: 500,
        adaptor_point: t_pt,
        adaptor_presig: mastercoin_swap::secp340::Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: None,
        agg_internal_claim: false,
    };
    BtcEvmClockFixture {
        terms,
        bundle,
        leg,
        bob_btc_sk,
        alice_btc_sk,
        t_pt,
    }
}

/// Fresh MuSig2 round inputs for one presign attempt: Bob's secret nonce,
/// Alice's public nonce, and Alice's valid partial signature.
fn presign_attempt_inputs(
    fx: &BtcEvmClockFixture,
    tag: &[u8],
) -> (Musig2SecNonce, Musig2PubNonce, Scalar) {
    let sighash = fx.leg.claim_sighash().expect("claim sighash");
    let bob_nonce = musig2_generate_nonce(
        fx.bob_btc_sk,
        &fx.bundle.taproot_descriptor.output_xonly,
        &sighash,
        fx.t_pt,
        &sha256(tag),
    )
    .expect("bob nonce");
    let alice_nonce = musig2_generate_nonce(
        fx.alice_btc_sk,
        &fx.bundle.taproot_descriptor.output_xonly,
        &sighash,
        fx.t_pt,
        &sha256(&[tag, b"-alice"].concat()),
    )
    .expect("alice nonce");
    let alice_pub_nonce = alice_nonce.public;
    let (_, alice_partial_sig) = evm_depositor_partial_sign_claim(
        fx.alice_btc_sk,
        &fx.bundle,
        &fx.leg,
        fx.t_pt,
        alice_nonce,
        bob_nonce.public,
    )
    .expect("alice partial sig");
    (bob_nonce, alice_pub_nonce, alice_partial_sig)
}

#[test]
fn test_bf1_presign_refused_once_t1_margin_collapses_or_expires() {
    let now_unix = 1_800_000_000u64;
    let fx = make_btc_evm_clock_fixture(now_unix, b"bf1-bob-btc");
    let t1 = fx.bundle.evm_params.t1;
    // Literal margin for csv=72 on Arbitrum One: 72*600 + 93_600 = 136_800s.
    assert_eq!(fx.bundle.min_remaining_to_t1_secs, 136_800);

    // Attack 1: Alice waits until after t1 (her EVM refund is open / taken)
    // and only then asks Bob to presign her BTC claim. Bob MUST refuse:
    // signing would let her keep the refunded EVM asset AND sweep his BTC
    // while his CSV refund is still unspendable.
    let (bob_nonce, alice_pub, s_alice) = presign_attempt_inputs(&fx, b"bf1-after-t1");
    let err = btc_locker_verify_and_presign_claim_at_time(
        fx.bob_btc_sk,
        &fx.bundle,
        &fx.leg,
        fx.t_pt,
        bob_nonce,
        alice_pub,
        s_alice,
        t1 + 1,
    )
    .expect_err("presign after t1 must be refused")
    .to_string();
    assert!(err.contains("refusing to presign"), "got: {err}");

    // Attack 2: Alice delays Round 2 until 1s inside the required margin,
    // collapsing Bob's Arbitrum L1 force-inclusion window. MUST refuse.
    let (bob_nonce, alice_pub, s_alice) = presign_attempt_inputs(&fx, b"bf1-margin-collapse");
    let err = btc_locker_verify_and_presign_claim_at_time(
        fx.bob_btc_sk,
        &fx.bundle,
        &fx.leg,
        fx.t_pt,
        bob_nonce,
        alice_pub,
        s_alice,
        t1 - 136_800 + 1,
    )
    .expect_err("presign with 136_799s to t1 must be refused")
    .to_string();
    assert!(err.contains("refusing to presign"), "got: {err}");

    // Attack 3: zero and millisecond-mixed-up clocks must be refused as
    // implausible wall-clock readings, never treated as "long ago".
    for (tag, fake_now) in [(b"bf1-zero".as_slice(), 0u64), (b"bf1-ms".as_slice(), now_unix / 1000)] {
        let (bob_nonce, alice_pub, s_alice) = presign_attempt_inputs(&fx, tag);
        let err = btc_locker_verify_and_presign_claim_at_time(
            fx.bob_btc_sk,
            &fx.bundle,
            &fx.leg,
            fx.t_pt,
            bob_nonce,
            alice_pub,
            s_alice,
            fake_now,
        )
        .expect_err("fake clock presign must be refused")
        .to_string();
        assert!(err.contains("plausible"), "fake_now={fake_now} got: {err}");
    }

    // Control at the exact boundary: with exactly 136_800s remaining to t1
    // the same valid Round-2 inputs MUST still presign successfully.
    let (bob_nonce, alice_pub, s_alice) = presign_attempt_inputs(&fx, b"bf1-boundary-ok");
    let (sighash, _presig) = btc_locker_verify_and_presign_claim_at_time(
        fx.bob_btc_sk,
        &fx.bundle,
        &fx.leg,
        fx.t_pt,
        bob_nonce,
        alice_pub,
        s_alice,
        t1 - 136_800,
    )
    .expect("presign with exactly 136_800s to t1 must succeed");
    assert_eq!(sighash, fx.leg.claim_sighash().unwrap());

    // Attack 4 (production entry, real SystemTime): a bundle whose t1 is
    // already in the real past must be refused by the production presign,
    // which takes no clock argument at all.
    let real_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs();
    let stale_fx = make_btc_evm_clock_fixture(real_now - 200_000, b"bf1-stale-bob-btc");
    assert!(stale_fx.bundle.evm_params.t1 < real_now);
    let (bob_nonce, alice_pub, s_alice) = presign_attempt_inputs(&stale_fx, b"bf1-stale-attempt");
    let err = mastercoin_swap::btc_evm_swap::btc_locker_verify_and_presign_claim(
        stale_fx.bob_btc_sk,
        &stale_fx.bundle,
        &stale_fx.leg,
        stale_fx.t_pt,
        bob_nonce,
        alice_pub,
        s_alice,
    )
    .expect_err("production presign must refuse a bundle expired in real time")
    .to_string();
    assert!(err.contains("refusing to presign"), "got: {err}");
}

#[test]
fn test_bf2_bundle_derivation_refuses_fake_clocks_and_doa_windows() {
    let now_unix = 1_800_000_000u64;
    let arb_one = chain_by_id(42161).unwrap();
    let fx = make_btc_evm_clock_fixture(now_unix, b"bf2-bob-btc");
    let t_pt = fx.t_pt;
    let r_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"bf-clock-r")));
    let (t0, t1) = (fx.terms.t0_unix, fx.terms.t1_unix);

    // Attack 1: fake clocks (0, milliseconds-as-seconds) must be refused
    // outright instead of making `t1 - now` astronomically large.
    for fake_now in [0u64, 1, now_unix / 1000] {
        let err = validate_btc_evm_timelocks_at_time(
            TaprootNetwork::Mainnet,
            arb_one,
            72,
            fake_now,
            t0,
            t1,
        )
        .expect_err("fake clock must be refused")
        .to_string();
        assert!(err.contains("plausible"), "fake_now={fake_now} got: {err}");
        let err = derive_btc_evm_lock_bundle_at_time(&fx.terms, t_pt, r_pt, fake_now)
            .expect_err("fake-clock bundle derivation must be refused")
            .to_string();
        assert!(err.contains("plausible"), "fake_now={fake_now} got: {err}");
    }

    // Attack 2: dead-on-arrival window — t0 = now+600, t1 = t0+93_600
    // leaves only 94_200s from now (< the literal 136_800s required for
    // csv=72). It must be refused at the honest clock, and a zero clock
    // must not smuggle it through.
    let doa_t0 = now_unix + 600;
    let doa_t1 = doa_t0 + 93_600;
    let err = validate_btc_evm_timelocks_at_time(
        TaprootNetwork::Mainnet,
        arb_one,
        72,
        now_unix,
        doa_t0,
        doa_t1,
    )
    .expect_err("DOA window must be refused")
    .to_string();
    assert!(err.contains("remaining"), "got: {err}");
    let mut doa_terms = fx.terms.clone();
    doa_terms.t0_unix = doa_t0;
    doa_terms.t1_unix = doa_t1;
    assert!(derive_btc_evm_lock_bundle_at_time(&doa_terms, t_pt, r_pt, now_unix).is_err());
    let err = derive_btc_evm_lock_bundle_at_time(&doa_terms, t_pt, r_pt, 0)
        .expect_err("zero clock must not approve a DOA bundle")
        .to_string();
    assert!(err.contains("plausible"), "got: {err}");

    // Literal remaining-window boundary for csv=72: exactly 136_800s
    // remaining passes, 136_799s fails.
    assert_eq!(
        validate_btc_evm_timelocks_at_time(
            TaprootNetwork::Mainnet,
            arb_one,
            72,
            now_unix,
            now_unix + 600,
            now_unix + 136_800,
        )
        .expect("exactly 136_800s remaining must pass"),
        136_800
    );
    assert!(validate_btc_evm_timelocks_at_time(
        TaprootNetwork::Mainnet,
        arb_one,
        72,
        now_unix,
        now_unix + 600,
        now_unix + 136_799,
    )
    .is_err());

    // Boundary values at the top of the u64 range: a zero-length window
    // at t0 == t1 == u64::MAX must be refused (saturating-add would
    // have waved it through), as must t1 = t0 + 299.
    let err = validate_btc_evm_timelocks_at_time(
        TaprootNetwork::Mainnet,
        arb_one,
        72,
        now_unix,
        u64::MAX,
        u64::MAX,
    )
    .expect_err("u64::MAX zero window must be refused")
    .to_string();
    assert!(err.contains("t1 must be >= t0 + 300"), "got: {err}");
    assert!(validate_btc_evm_timelocks_at_time(
        TaprootNetwork::Mainnet,
        arb_one,
        72,
        now_unix,
        now_unix + 600,
        now_unix + 600 + 299,
    )
    .is_err());

    // Attack 3 (production entries, real SystemTime): timelocks anchored
    // in Nov 2023 (the old CLI fallback era) are long expired in real
    // time and must be refused by the production validate/derive, which
    // take no clock argument at all.
    let mut stale_terms = fx.terms.clone();
    stale_terms.t0_unix = 1_700_000_000 + 2_700;
    stale_terms.t1_unix = stale_terms.t0_unix + 136_800;
    let err = mastercoin_swap::btc_evm_swap::validate_btc_evm_timelocks(
        TaprootNetwork::Mainnet,
        arb_one,
        72,
        stale_terms.t0_unix,
        stale_terms.t1_unix,
    )
    .expect_err("production validate must refuse real-time-expired timelocks")
    .to_string();
    assert!(err.contains("remaining"), "got: {err}");
    let err = mastercoin_swap::btc_evm_swap::derive_btc_evm_lock_bundle(&stale_terms, t_pt, r_pt)
        .expect_err("production derive must refuse real-time-expired timelocks")
        .to_string();
    assert!(err.contains("remaining"), "got: {err}");
}

#[test]
fn test_bf2_lock_and_set_ready_refuse_stalled_sequencer_and_short_t1() {
    let now_unix = 1_800_000_000u64;
    let escrow = [0xEEu8; 20];
    // Arbitrum Sepolia + Signet: the lock/setReady steps under test
    // move funds, and new mainnet swaps are refused until external
    // audit before the stall/margin checks can even run. The stall,
    // t0-lead, and t1-margin refusals are exercised on test networks
    // with the testnet margin (72 * 600 + 600 = 43_800s for csv=72);
    // the literal mainnet margin stays covered by the pure
    // derivation/presign tests above, which move no funds.
    let (arb_mock, _btc_mock, arb_state, _btc_state) =
        spawn_mock_arbitrum_and_btc(421614, now_unix, 100_000, 100_000_000);

    let alice_evm_sk = Scalar::from_be_bytes_mod_n(&sha256(b"bf2-alice-evm"));
    let bob_evm_sk = Scalar::from_be_bytes_mod_n(&sha256(b"bf2-bob-evm"));
    let alice_addr = commitment_from_secp_point(mul_g_ct(alice_evm_sk)).unwrap();
    let bob_addr = commitment_from_secp_point(mul_g_ct(bob_evm_sk)).unwrap();
    let t_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"bf-clock-t")));
    let r_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"bf-clock-r")));

    let chain = chain_by_id(421614).unwrap();
    let (t0, t1) = btc_evm_timelocks_for(chain, 72, now_unix);
    assert_eq!(t0, now_unix + 2_700);
    // Testnet window for csv=72: 72 * 600 + 600 = 43_800s.
    assert_eq!(t1, t0 + 43_800);
    let terms = BtcEvmSwapTerms {
        btc_network: TaprootNetwork::Signet,
        evm_chain_id: 421614,
        escrow,
        evm_asset: ARBITRUM_ONE_USDT,
        btc_amount_sats: 100_000,
        evm_amount_atomic: 100_000_000,
        csv_btc_blocks: 72,
        evm_depositor: alice_addr,
        evm_recipient: bob_addr,
        btc_locker_internal_pubkey: mul_g_ct(Scalar::from_u64(1111)).to_compressed_bytes(),
        btc_taker_claim_pubkey: mul_g_ct(Scalar::from_u64(3333)).to_compressed_bytes(),
        btc_locker_refund_xonly: mul_g_ct(Scalar::from_u64(2222)).x_only_bytes(),
        t0_unix: t0,
        t1_unix: t1,
        quote_nonce: sha256(b"bf2-quote"),
    };
    let bundle = derive_btc_evm_lock_bundle_at_time(&terms, t_pt, r_pt, now_unix).unwrap();
    let code_hash = keccak256(&arb_state.lock().unwrap().escrow_code);
    let alice_arb = EvmAdapter::new(421614, format!("http://{}", arb_mock.addr), escrow)
        .unwrap()
        .with_signer_sk(alice_evm_sk)
        .with_expected_escrow_code_hash(code_hash);

    // Attack 1: 1-hour-stalled L2 sequencer. Alice MUST NOT lock real
    // funds against a head Bob's funding path will unconditionally
    // refuse — zero approve/lock transactions may be broadcast.
    arb_state.lock().unwrap().block_timestamp = now_unix - 3_600;
    let err = evm_depositor_lock_asset_at_time(&alice_arb, &bundle, now_unix)
        .expect_err("lock against a stalled sequencer must be refused")
        .to_string();
    assert!(err.contains("sequencer stall"), "got: {err}");
    {
        let st = arb_state.lock().unwrap();
        assert_eq!(st.lock_tx_count, 0);
        assert!(st.approve_amounts_seen.is_empty());
        assert!(st.raw_txs.is_empty());
    }

    // Attack 2: counterparty-shortened t1 (t0 + 40_000s, leaving only
    // 42_700s from now, short of the literal 43_800s testnet margin).
    // The t0 lead still passes, so only the t1 margin can refuse this
    // lock.
    arb_state.lock().unwrap().block_timestamp = now_unix;
    let mut short_bundle = bundle.clone();
    short_bundle.evm_params.t1 = t0 + 40_000;
    let err = evm_depositor_lock_asset_at_time(&alice_arb, &short_bundle, now_unix)
        .expect_err("lock with a shortened t1 must be refused")
        .to_string();
    assert!(err.contains("refusing to lock EVM asset"), "got: {err}");
    assert_eq!(arb_state.lock().unwrap().lock_tx_count, 0);
    assert!(arb_state.lock().unwrap().raw_txs.is_empty());

    // Attack 3: aged bundle executed 100s before t0 — inside the literal
    // 300s minimum lock lead. MUST refuse; at exactly t0-300 the same
    // lock MUST still succeed (boundary control).
    arb_state.lock().unwrap().block_timestamp = t0 - 100;
    let err = evm_depositor_lock_asset_at_time(&alice_arb, &bundle, t0 - 100)
        .expect_err("lock 100s before t0 must be refused")
        .to_string();
    assert!(err.contains("lead before t0"), "got: {err}");
    assert_eq!(arb_state.lock().unwrap().lock_tx_count, 0);

    arb_state.lock().unwrap().block_timestamp = t0 - 300;
    let lock_rcpt = evm_depositor_lock_asset_at_time(&alice_arb, &bundle, t0 - 300)
        .expect("lock exactly 300s before t0 (with full t1 margin) must succeed");
    assert_eq!(arb_state.lock().unwrap().lock_tx_count, 1);
    assert_eq!(arb_state.lock().unwrap().stage, 1, "Stage::Pending after lock");

    // Attack 4: stalled sequencer at setReady time. Alice MUST NOT give
    // up her pre-t0 early-abort refund against a stalled head.
    arb_state.lock().unwrap().block_timestamp = (t0 - 300) - 3_600;
    let err = evm_depositor_mark_ready_at_time(
        &alice_arb,
        &bundle,
        &lock_rcpt.evm_handle,
        t0 - 300,
    )
    .expect_err("setReady against a stalled sequencer must be refused")
    .to_string();
    assert!(err.contains("sequencer stall"), "got: {err}");
    assert_eq!(arb_state.lock().unwrap().set_ready_tx_count, 0);
    assert_eq!(arb_state.lock().unwrap().stage, 1);

    // Attack 5: shortened t1 at setReady time — making this swap
    // irrevocable would strand Alice's funds on terms Bob can never
    // fund. MUST refuse with zero setReady broadcasts.
    arb_state.lock().unwrap().block_timestamp = t0 - 300;
    let err = evm_depositor_mark_ready_at_time(
        &alice_arb,
        &short_bundle,
        &lock_rcpt.evm_handle,
        t0 - 300,
    )
    .expect_err("setReady with a shortened t1 must be refused")
    .to_string();
    assert!(err.contains("refusing to mark EVM swap Ready"), "got: {err}");
    assert_eq!(arb_state.lock().unwrap().set_ready_tx_count, 0);
    assert_eq!(arb_state.lock().unwrap().stage, 1);

    // Attack 6: setReady at t0 itself is no longer the step that closes
    // the early-abort refund (Pending is irrevocable from t0 on-chain),
    // so the local entry refuses rather than broadcasting blindly.
    arb_state.lock().unwrap().block_timestamp = t0;
    let err = evm_depositor_mark_ready_at_time(&alice_arb, &bundle, &lock_rcpt.evm_handle, t0)
        .expect_err("setReady at t0 must be refused")
        .to_string();
    assert!(err.contains("already at or past t0"), "got: {err}");
    assert_eq!(arb_state.lock().unwrap().set_ready_tx_count, 0);

    // Control: fresh head, before t0, full margin — setReady MUST succeed.
    arb_state.lock().unwrap().block_timestamp = t0 - 300;
    let ready_tx = evm_depositor_mark_ready_at_time(
        &alice_arb,
        &bundle,
        &lock_rcpt.evm_handle,
        t0 - 300,
    )
    .expect("setReady before t0 with fresh head and full margin must succeed");
    assert!(ready_tx.starts_with("0x"));
    assert_eq!(arb_state.lock().unwrap().set_ready_tx_count, 1);
    assert_eq!(arb_state.lock().unwrap().stage, 2, "Stage::Ready after control setReady");
}
