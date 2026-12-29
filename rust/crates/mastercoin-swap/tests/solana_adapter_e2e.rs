//! Issue #779 — SolanaAdapter native same-curve Ed25519 end-to-end & adversarial tests.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_swap::adapter::solana::{
    base64_encode, compute_solana_swap_id, derive_solana_escrow_pda, SolanaAdapter, SolanaCluster,
    SolanaEscrowAccount, SolanaEscrowStage, SolanaLockParams,
};
use mastercoin_swap::adapter::{
    CounterpartyCurve, CounterpartySettlementAdapter, CounterpartySettlementStatus,
};
use mastercoin_swap::dleq::{ed_reduce_mod_l, generate_adaptor_secret, U256};
use mastercoin_swap::monero_leg::{
    combine_monero_spend_keys, monero_public_from_secret_le, MoneroNetwork,
};
use mastercoin_swap::swap_leg::SwapError;
use mastercoin_wire::hash::sha256;

struct MockSolState {
    slot: u64,
    block_time: u64,
    owner_b58: String,
    lamports: u64,
    account: SolanaEscrowAccount,
}

struct MockSolServer {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockSolServer {
    fn start(state: Arc<Mutex<MockSolState>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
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
                        let mut buf = vec![0u8; 65536];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        let resp_body = handle_sol_rpc(body, &state);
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
        Self {
            url: format!("http://{addr}"),
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockSolServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_sol_rpc(body: &str, state: &Arc<Mutex<MockSolState>>) -> String {
    let st = state.lock().unwrap();
    if body.contains(r#""method":"getSlot""#) {
        return format!(r#"{{"jsonrpc":"2.0","id":1,"result":{}}}"#, st.slot);
    }
    if body.contains(r#""method":"getBlockTime""#) {
        return format!(r#"{{"jsonrpc":"2.0","id":1,"result":{}}}"#, st.block_time);
    }
    if body.contains(r#""method":"getLatestBlockhash""#) {
        return r#"{"jsonrpc":"2.0","id":1,"result":{"value":{"blockhash":"11111111111111111111111111111111"}}}"#.to_string();
    }
    if body.contains(r#""method":"getAccountInfo""#) {
        let b64 = base64_encode(&st.account.encode());
        return format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"value":{{"owner":"{}","lamports":{},"data":["{b64}","base64"]}}}}}}"#,
            st.owner_b58, st.lamports
        );
    }
    if body.contains(r#""method":"sendTransaction""#) {
        return r#"{"jsonrpc":"2.0","id":1,"result":"5SolanaTxSigMock1111111111111111111111111111111"}"#.to_string();
    }
    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}"#.to_string()
}

#[test]
fn test_solana_adapter_full_usdc_xmr_lifecycle_and_adversarial() {
    let program_id = sha256(b"mastercoin-solana-escrow-program");
    let usdc_mint = sha256(b"solana-usdc-mint");
    let depositor = sha256(b"alice-sol-pk");
    let recipient = sha256(b"bob-sol-pk");

    let (secret_a, _sa_secp, sa_ed) = generate_adaptor_secret();
    let (secret_b, _sb_secp, sb_ed) = generate_adaptor_secret();
    let sa_be = secret_a.to_secp_scalar().to_be_bytes();
    let sb_be = secret_b.to_secp_scalar().to_be_bytes();

    let now = 1_750_000_000u64;
    let params = SolanaLockParams {
        cluster: SolanaCluster::MainnetBeta,
        program_id,
        mint: usdc_mint,
        amount_atomic: 500_000_000, // 500 USDC
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 250_000_000_000,
        depositor,
        recipient,
        claim_pk_ed: sb_ed,
        refund_pk_ed: sa_ed,
        t0: now + 2_700,
        t1: now + 2_700 + 3_600,
        quote_nonce: sha256(b"sol-usdc-xmr-quote"),
    };
    let swap_id = compute_solana_swap_id(&params);
    let escrow_pda = derive_solana_escrow_pda(&program_id, &swap_id);

    let st = Arc::new(Mutex::new(MockSolState {
        slot: 310_000_000,
        block_time: now + 60,
        owner_b58: mastercoin_wire::base58::encode(&program_id),
        lamports: 1_000_000_000,
        account: SolanaEscrowAccount {
            stage: SolanaEscrowStage::Pending,
            swap_id,
            depositor,
            recipient,
            mint: usdc_mint,
            amount_atomic: params.amount_atomic,
            claim_pk_ed: sb_ed,
            refund_pk_ed: sa_ed,
            t0: params.t0,
            t1: params.t1,
            revealed_secret: [0u8; 32],
        },
    }));
    let srv = MockSolServer::start(st.clone());
    let adapter = SolanaAdapter::new(SolanaCluster::MainnetBeta, srv.url.clone(), program_id);
    assert_eq!(adapter.curve_mode(), CounterpartyCurve::Ed25519NativeSameCurve);

    // 1. Fund lock & verify journal envelope roundtrip
    let (handle, env) = adapter.fund_counterparty_lock(&params).expect("fund sol lock");
    assert_eq!(handle.swap_id, swap_id);
    assert_eq!(handle.escrow_pda, escrow_pda);
    assert_eq!(adapter.rebuild_from_journal(&env).unwrap(), (params.clone(), handle.clone()));

    // 2. Verify finalized lock
    let verified = adapter
        .verify_lock_finalized(&params, &handle, None, &sa_ed, None, &sb_ed)
        .expect("verify finalized");
    assert_eq!(verified.chain_domain_id(), "solana:mainnet-beta");
    assert_eq!(verified.amount_atomic(), 500_000_000);

    // Adversarial: wrong Ed25519 key rejected
    assert!(matches!(
        adapter.verify_lock_finalized(&params, &handle, None, &sb_ed, None, &sb_ed),
        Err(SwapError::InvalidProof(_))
    ));

    // Adversarial: insufficient lead time before t0 rejected
    st.lock().unwrap().block_time = params.t0 - 1_000;
    assert!(adapter
        .verify_lock_finalized(&params, &handle, None, &sa_ed, None, &sb_ed)
        .is_err());
    st.lock().unwrap().block_time = now + 120;

    // 3. Ready fast-path + Claim with s_b
    assert!(adapter
        .signal_xmr_locked_ready(&verified, &params, &handle)
        .unwrap()
        .is_some());
    st.lock().unwrap().account.stage = SolanaEscrowStage::Ready;
    let mut bad_sb = sb_be;
    bad_sb[31] ^= 1;
    assert!(matches!(
        adapter.claim_with_secret_s_b(&verified, &params, &handle, &bad_sb, None),
        Err(SwapError::InvalidProof(_))
    ));
    let _sig = adapter
        .claim_with_secret_s_b(&verified, &params, &handle, &sb_be, None)
        .expect("claim");
    {
        let mut s = st.lock().unwrap();
        s.account.stage = SolanaEscrowStage::Claimed;
        s.account.revealed_secret = sb_be;
    }

    // 4. Inspect settlement -> recover s_b -> derive 2-of-2 Monero spend key directly on Ed25519!
    let status = adapter.inspect_settlement(&params, &handle).expect("inspect claimed");
    let CounterpartySettlementStatus::Claimed { revealed_s_b_be, .. } = status else {
        panic!("expected Claimed");
    };
    assert_eq!(revealed_s_b_be, sb_be);
    let sa_le = ed_reduce_mod_l(U256::from_be_bytes(&sa_be)).to_le_bytes();
    let combined = combine_monero_spend_keys(Some(&sa_le), &revealed_s_b_be).unwrap();
    assert_ne!(monero_public_from_secret_le(&combined), [0u8; 32]);

    // 5. Refund path with s_a
    {
        let mut s = st.lock().unwrap();
        s.account.stage = SolanaEscrowStage::Pending;
        s.block_time = now + 120;
    }
    let refund_lock = adapter
        .verify_refund_ready(&params, &handle)
        .expect("refund ready");
    let _rsig = adapter
        .refund_with_secret_s_a(&refund_lock, &params, &handle, &sa_be, None)
        .expect("refund");
    {
        let mut s = st.lock().unwrap();
        s.account.stage = SolanaEscrowStage::Refunded;
        s.account.revealed_secret = sa_be;
    }
    assert!(matches!(
        adapter.inspect_settlement(&params, &handle).unwrap(),
        CounterpartySettlementStatus::Refunded { revealed_s_a_be, .. } if revealed_s_a_be == sa_be
    ));
}
