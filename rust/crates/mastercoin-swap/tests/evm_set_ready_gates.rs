//! setReady verification refuses a stale sequencer and a short window before t1.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_swap::adapter::evm::{EvmAdapter, EvmLockHandle, EvmLockParams, MAX_EVM_SEQUENCER_STALL_SECS};
use mastercoin_swap::monero_leg::{keccak256, MoneroNetwork};
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_wire::hex;

struct Mock {
    timestamp: u64,
    stage: u8,
}

fn spawn(state: Arc<Mutex<Mock>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = vec![0u8; 65536];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
                    let st = state.lock().unwrap();
                    let result = if body.contains("eth_chainId") {
                        "\"0xa4b1\"".to_string()
                    } else if body.contains("eth_getBlockByNumber") {
                        format!(
                            "{{\"number\":\"0x10\",\"timestamp\":\"0x{:x}\"}}",
                            st.timestamp
                        )
                    } else if body.contains("eth_getCode") {
                        format!("\"0x{}\"", hex::encode(b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:immutable"))
                    } else if body.contains("eth_getBalance") {
                        "\"0x0\"".to_string()
                    } else if body.contains("eth_call") {
                        // balanceOf returns the funded amount; swaps() returns the stage word.
                        if body.contains("70a08231") {
                            format!("\"0x{:064x}\"", 1_000_000u64)
                        } else {
                            format!("\"0x{:064x}\"", st.stage)
                        }
                    } else {
                        "\"0x0\"".to_string()
                    };
                    let resp_body = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{result}}}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });
    addr
}

fn params(t1: u64) -> EvmLockParams {
    EvmLockParams {
        chain_id: 42161,
        escrow: [0xEE; 20],
        asset: [0xAA; 20],
        amount_atomic: 1_000_000,
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 150_000_000_000,
        depositor: [0x11; 20],
        recipient: [0x22; 20],
        claim_commitment: [0x33; 20],
        refund_commitment: [0x44; 20],
        t0: 1_800_000_000,
        t1,
        quote_nonce: [7u8; 32],
    }
}

#[test]
fn set_ready_refuses_sequencer_stall_and_short_t1_window() {
    let now = 1_800_000_100u64;
    let state = Arc::new(Mutex::new(Mock {
        timestamp: now - (MAX_EVM_SEQUENCER_STALL_SECS + 5),
        stage: 1,
    }));
    let addr = spawn(state.clone());
    let code = b"\x60\x80\x60\x40\x52MastercoinXmrEvmSwap:v1:immutable";
    let adapter = EvmAdapter::new(42161, format!("http://{addr}"), [0xEE; 20])
        .unwrap()
        .with_expected_escrow_code_hash(keccak256(code));
    let p = params(1_800_000_000 + 200_000);
    let tuple = mastercoin_swap::adapter::evm_rpc::EvmSwapTuple {
        depositor: p.depositor,
        recipient: p.recipient,
        asset: p.asset,
        amount: p.amount_atomic,
        claim_commitment: p.claim_commitment,
        refund_commitment: p.refund_commitment,
        t0: p.t0,
        t1: p.t1,
        nonce: 0,
    };
    let handle = EvmLockHandle {
        swap_id: mastercoin_swap::adapter::evm_rpc::compute_evm_swap_id(42161, &p.escrow, &tuple),
        nonce: 0,
        lock_tx_hash: "0xabc".into(),
        lock_block: 1,
    };
    let claim_pt = mul_g_ct(Scalar::from_u64(3));
    let refund_pt = mul_g_ct(Scalar::from_u64(5));
    // Commitments in params are dummy; this test only reaches the stall/t1 gates
    // if commitment checks pass. Use matching commitments.
    let mut p = p;
    p.claim_commitment =
        mastercoin_swap::adapter::evm::commitment_from_secp_point(claim_pt).unwrap();
    p.refund_commitment =
        mastercoin_swap::adapter::evm::commitment_from_secp_point(refund_pt).unwrap();
    let tuple = mastercoin_swap::adapter::evm_rpc::EvmSwapTuple {
        depositor: p.depositor,
        recipient: p.recipient,
        asset: p.asset,
        amount: p.amount_atomic,
        claim_commitment: p.claim_commitment,
        refund_commitment: p.refund_commitment,
        t0: p.t0,
        t1: p.t1,
        nonce: 0,
    };
    let handle = EvmLockHandle {
        swap_id: mastercoin_swap::adapter::evm_rpc::compute_evm_swap_id(42161, &p.escrow, &tuple),
        nonce: 0,
        lock_tx_hash: handle.lock_tx_hash,
        lock_block: 1,
    };

    let stall = adapter
        .verify_lock_funded_for_ready(&p, &handle, claim_pt, refund_pt, 300, Some(now))
        .expect_err("stale sequencer must refuse setReady");
    assert!(
        stall.to_string().contains("sequencer stall"),
        "got: {stall}"
    );

    let near_t1 = p.t1 - 50;
    state.lock().unwrap().timestamp = near_t1;
    let mut short = p.clone();
    short.t1 = p.t1;
    let tuple = mastercoin_swap::adapter::evm_rpc::EvmSwapTuple {
        depositor: short.depositor,
        recipient: short.recipient,
        asset: short.asset,
        amount: short.amount_atomic,
        claim_commitment: short.claim_commitment,
        refund_commitment: short.refund_commitment,
        t0: short.t0,
        t1: short.t1,
        nonce: 0,
    };
    let handle = EvmLockHandle {
        swap_id: mastercoin_swap::adapter::evm_rpc::compute_evm_swap_id(42161, &short.escrow, &tuple),
        nonce: 0,
        lock_tx_hash: "0xabc".into(),
        lock_block: 1,
    };
    let window = adapter
        .verify_lock_funded_for_ready(&short, &handle, claim_pt, refund_pt, 300, Some(near_t1))
        .expect_err("short t1 window must refuse setReady");
    assert!(
        window.to_string().contains("insufficient EVM claim window"),
        "got: {window}"
    );
}
