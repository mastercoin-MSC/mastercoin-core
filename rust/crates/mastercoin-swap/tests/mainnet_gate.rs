//! Refuse new mainnet swaps until external audit: negative tests for the
//! library constructors and CLI, plus recovery of an existing mainnet swap.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::daemon::{
    maker_operator_token_hash, LiveBtcXmrTakerParams, MakerConfig, MakerLiveBackend,
    MakerSwapServer, SwapAssetMode, TakerSwapClient,
};
use mastercoin_swap::dleq::{ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, U256};
use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
    JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::live::resume_swap_from_journal;
use mastercoin_swap::monero_leg::{
    encode_monero_standard_address, MoneroNetwork, MoneroWalletRpcClient,
};
use mastercoin_swap::secp340::{mul_g_ct, Bip340AdaptorPreSig, Scalar};
use mastercoin_swap::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

const REFUSAL: &str = "refuse new mainnet swaps until external audit";

/// Throwaway operator credential so these tests exercise the network
/// gate itself, past the maker API authentication gate.
const OPERATOR_TOKEN: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct MockHttpServer {
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    /// Handler receives the full HTTP request text and returns the JSON body.
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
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
                        // Read the WHOLE request (headers + Content-Length
                        // body) before answering. A single short read left
                        // unread request bytes in the socket when the
                        // stream dropped, which Winsock turns into an RST
                        // (os error 10053 WSAECONNABORTED) that surfaced
                        // inside the client's later RPCs.
                        let mut raw: Vec<u8> = Vec::new();
                        let mut chunk = [0u8; 8192];
                        let mut want_total: Option<usize> = None;
                        while want_total.map(|w| raw.len() < w).unwrap_or(true) {
                            match stream.read(&mut chunk) {
                                Ok(0) => break,
                                Ok(n) => {
                                    raw.extend_from_slice(&chunk[..n]);
                                    if want_total.is_none() {
                                        let text = String::from_utf8_lossy(&raw);
                                        if let Some(hdr_end) = text.find("\r\n\r\n") {
                                            let mut body_len = 0usize;
                                            for line in text[..hdr_end].lines() {
                                                if let Some(v) = line
                                                    .to_ascii_lowercase()
                                                    .strip_prefix("content-length:")
                                                {
                                                    body_len =
                                                        v.trim().parse().unwrap_or(0);
                                                }
                                            }
                                            want_total = Some(hdr_end + 4 + body_len);
                                        }
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let req = String::from_utf8_lossy(&raw).to_string();
                        let resp_body = handler(&req);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        // Half-close and drain so the client sees a clean
                        // FIN after the response, never an RST.
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut sink = [0u8; 1024];
                        while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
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

fn mock_btc_node(chain: &'static str) -> MockHttpServer {
    MockHttpServer::start(move |req| {
        if req.contains(r#""method":"getblockchaininfo""#) {
            return format!(
                r#"{{"result":{{"chain":"{chain}","blocks":100}},"error":null,"id":"mastercoin-swap"}}"#
            );
        }
        if req.contains(r#""method":"getblockcount""#) {
            return r#"{"result":100,"error":null,"id":"mastercoin-swap"}"#.to_string();
        }
        if req.contains(r#""method":"getrawtransaction""#) {
            return r#"{"result":{"txid":"00","confirmations":6},"error":null,"id":"mastercoin-swap"}"#
                .to_string();
        }
        r#"{"result":null,"error":null,"id":"mastercoin-swap"}"#.to_string()
    })
}

fn mock_btc_node_unverifiable() -> MockHttpServer {
    MockHttpServer::start(|_req| {
        r#"{"result":null,"error":null,"id":"mastercoin-swap"}"#.to_string()
    })
}

fn mock_xmr_node(network: MoneroNetwork) -> MockHttpServer {
    let address = encode_monero_standard_address(network, &[0x11; 32], &[0x22; 32]);
    MockHttpServer::start(move |req| {
        if req.contains(r#""get_address""#) {
            return format!(
                r#"{{"id":"0","jsonrpc":"2.0","result":{{"address":"{address}"}}}}"#
            );
        }
        if req.contains(r#""get_height""#) {
            return r#"{"id":"0","jsonrpc":"2.0","result":{"height":100}}"#.to_string();
        }
        r#"{"id":"0","jsonrpc":"2.0","result":{}}"#.to_string()
    })
}

fn maker_config(btc_network: TaprootNetwork, xmr_network: MoneroNetwork) -> MakerConfig {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-maker-internal"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-maker-refund"));
    let view_sk = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"mainnet-gate-maker-view")));
    MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk: ed_point_to_bytes(ed_mul_g_ct(view_sk)),
        xmr_lock_view_sk_le: Some(view_sk.to_le_bytes()),
        btc_network,
        xmr_network,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:mainnet-gate-test:v1".to_string(),
        operator_token_hash: maker_operator_token_hash(OPERATOR_TOKEN).ok(),
    }
}

fn live_backend(btc_rpc: Option<BitcoinRpcClient>, xmr_rpc: Option<MoneroWalletRpcClient>) -> MakerLiveBackend {
    MakerLiveBackend {
        journal: None,
        btc_rpc,
        xmr_rpc,
        refund_sk: None,
        xmr_view_sk_le: None,
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    }
}

#[test]
fn maker_server_start_refuses_btc_mainnet() {
    let err = match MakerSwapServer::start(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Mainnet, MoneroNetwork::Stagenet),
    ) {
        Ok(mut s) => {
            s.stop();
            panic!("mainnet BTC maker must refuse to start");
        }
        Err(e) => e.to_string(),
    };
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
}

#[test]
fn maker_server_start_refuses_xmr_mainnet() {
    let err = match MakerSwapServer::start(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Mainnet),
    ) {
        Ok(mut s) => {
            s.stop();
            panic!("mainnet XMR maker must refuse to start");
        }
        Err(e) => e.to_string(),
    };
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
}

#[test]
fn maker_server_start_refuses_connected_mainnet_btc_node() {
    // Config claims signet, but the connected node reports chain "main".
    let btc_mock = mock_btc_node("main");
    let backend = live_backend(Some(BitcoinRpcClient::new(btc_mock.addr.clone())), None);
    let err = match MakerSwapServer::start_with_live(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet),
        backend,
    ) {
        Ok(mut s) => {
            s.stop();
            panic!("maker on a connected mainnet BTC node must refuse to start");
        }
        Err(e) => e.to_string(),
    };
    // Specific, not just the shared prefix: this wording only occurs
    // after the mock's `chain` was actually parsed as mainnet (the
    // unverifiable-node failure says "cannot verify" instead).
    assert!(
        err.contains(&format!(
            "connected BTC node at {} is on mainnet",
            btc_mock.addr
        )),
        "unexpected error: {err}"
    );
}

#[test]
fn maker_server_start_refuses_unverifiable_btc_node() {
    let btc_mock = mock_btc_node_unverifiable();
    let backend = live_backend(Some(BitcoinRpcClient::new(btc_mock.addr.clone())), None);
    let res = MakerSwapServer::start_with_live(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet),
        backend,
    );
    match res {
        Ok(mut s) => {
            s.stop();
            panic!("maker must fail closed when the connected BTC chain cannot be verified");
        }
        Err(e) => {
            assert!(
                e.to_string().contains(REFUSAL),
                "unexpected error: {e}"
            );
        }
    }
}

#[test]
fn maker_server_start_refuses_connected_mainnet_xmr_node() {
    let xmr_mock = mock_xmr_node(MoneroNetwork::Mainnet);
    let backend = live_backend(None, Some(MoneroWalletRpcClient::new(xmr_mock.addr.clone())));
    let err = match MakerSwapServer::start_with_live(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet),
        backend,
    ) {
        Ok(mut s) => {
            s.stop();
            panic!("maker on a connected mainnet XMR node must refuse to start");
        }
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains(&format!(
            "connected XMR node at {} is on mainnet",
            xmr_mock.addr
        )),
        "unexpected error: {err}"
    );
}

#[test]
fn signet_maker_still_serves_quote() {
    let mut maker = MakerSwapServer::start(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet),
    )
    .expect("signet/stagenet maker must start");
    let client = TakerSwapClient::new(maker.bind_addr.clone());
    let quote = client.fetch_quote().expect("quote must succeed on test networks");
    assert_eq!(quote.btc_network, TaprootNetwork::Signet);
    assert_eq!(quote.xmr_network, MoneroNetwork::Stagenet);
    maker.stop();
}

/// Fake maker HTTP endpoint answering only `GET /swap/quote`.
fn mock_maker_quote(btc_network: &'static str, xmr_network: &'static str) -> MockHttpServer {
    MockHttpServer::start(move |req| {
        if req.starts_with("GET /swap/quote ") {
            return format!(
                r#"{{"asset_mode":"l1_btc","maker_internal_xonly":"{}","maker_refund_xonly":"{}","maker_xmr_spend_pk":"{}","maker_xmr_view_pk":"{}","btc_network":"{btc_network}","xmr_network":"{xmr_network}","btc_amount_sats":100000,"xmr_amount_piconero":500000000000,"csv_refund_blocks":144,"context":"mastercoin-swap:mainnet-gate-test:v1","protocol_fee_msc":0}}"#,
                "11".repeat(32),
                "22".repeat(32),
                "33".repeat(32),
                "44".repeat(32),
            );
        }
        r#"{"error":"not found"}"#.to_string()
    })
}

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn taker_params(btc_addr: String, xmr_addr: String) -> LiveBtcXmrTakerParams {
    let journal = SwapJournal::open(unique_temp_dir("mc-mainnet-gate-taker")).expect("journal");
    let mut btc_claim_dest_spk = vec![0x51, 0x20];
    btc_claim_dest_spk.extend_from_slice(&[0xaau8; 32]);
    LiveBtcXmrTakerParams {
        btc_rpc: BitcoinRpcClient::new(btc_addr),
        xmr_rpc: MoneroWalletRpcClient::new(xmr_addr),
        journal,
        btc_claim_dest_spk,
        xmr_refund_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
        maker_refund_fee_sats: 500,
        poll_interval: Duration::from_millis(10),
        timeout: Duration::from_secs(2),
    }
}

#[test]
fn taker_live_refuses_mainnet_quote() {
    let maker = mock_maker_quote("mainnet", "stagenet");
    let btc_mock = mock_btc_node("signet");
    let xmr_mock = mock_xmr_node(MoneroNetwork::Stagenet);
    let client = TakerSwapClient::new(maker.addr.clone());
    let params = taker_params(btc_mock.addr.clone(), xmr_mock.addr.clone());
    let err = client
        .execute_live_btc_xmr_swap(&params)
        .expect_err("live taker swap against a mainnet quote must refuse")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
}

#[test]
fn taker_live_refuses_xmr_mainnet_quote() {
    let maker = mock_maker_quote("signet", "mainnet");
    let btc_mock = mock_btc_node("signet");
    let xmr_mock = mock_xmr_node(MoneroNetwork::Stagenet);
    let client = TakerSwapClient::new(maker.addr.clone());
    let params = taker_params(btc_mock.addr.clone(), xmr_mock.addr.clone());
    let err = client
        .execute_live_btc_xmr_swap(&params)
        .expect_err("live taker swap against an XMR mainnet quote must refuse")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
}

#[test]
fn taker_live_refuses_connected_mainnet_btc_node_despite_signet_quote() {
    let maker = mock_maker_quote("signet", "stagenet");
    let btc_mock = mock_btc_node("main");
    let xmr_mock = mock_xmr_node(MoneroNetwork::Stagenet);
    let client = TakerSwapClient::new(maker.addr.clone());
    let params = taker_params(btc_mock.addr.clone(), xmr_mock.addr.clone());
    let err = client
        .execute_live_btc_xmr_swap(&params)
        .expect_err("live taker swap via a connected mainnet BTC node must refuse")
        .to_string();
    assert!(
        err.contains(&format!(
            "connected BTC node at {} is on mainnet",
            btc_mock.addr
        )),
        "unexpected error: {err}"
    );
}

#[test]
fn taker_live_refuses_connected_mainnet_xmr_node_despite_stagenet_quote() {
    let maker = mock_maker_quote("signet", "stagenet");
    let btc_mock = mock_btc_node("signet");
    let xmr_mock = mock_xmr_node(MoneroNetwork::Mainnet);
    let client = TakerSwapClient::new(maker.addr.clone());
    let params = taker_params(btc_mock.addr.clone(), xmr_mock.addr.clone());
    let err = client
        .execute_live_btc_xmr_swap(&params)
        .expect_err("live taker swap via a connected mainnet XMR node must refuse")
        .to_string();
    assert!(
        err.contains(&format!(
            "connected XMR node at {} is on mainnet",
            xmr_mock.addr
        )),
        "unexpected error: {err}"
    );
}

#[test]
fn taker_live_refuses_unverifiable_btc_node() {
    let maker = mock_maker_quote("signet", "stagenet");
    let btc_mock = mock_btc_node_unverifiable();
    let xmr_mock = mock_xmr_node(MoneroNetwork::Stagenet);
    let client = TakerSwapClient::new(maker.addr.clone());
    let params = taker_params(btc_mock.addr.clone(), xmr_mock.addr.clone());
    let err = client
        .execute_live_btc_xmr_swap(&params)
        .expect_err("live taker swap must fail closed when the BTC chain cannot be verified")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
}

/// Run the CLI expecting it to exit on its own (a refused maker-serve must
/// not keep listening). Kills and fails the test if it is still running
/// after `wait`.
fn run_cli_expect_exit(args: &[&str], wait: Duration) -> (bool, String) {
    let bin = env!("CARGO_BIN_EXE_mastercoin-swap");
    let mut child = Command::new(bin)
        .args(args)
        .env("MASTERCOIN_SWAP_OPERATOR_TOKEN", OPERATOR_TOKEN)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mastercoin-swap");
    let deadline = Instant::now() + wait;
    loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => {
                let out = child.wait_with_output().expect("collect cli output");
                let mut text = String::from_utf8_lossy(&out.stdout).to_string();
                text.push_str(&String::from_utf8_lossy(&out.stderr));
                return (status.success(), text);
            }
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("CLI {args:?} did not exit within {wait:?} (still running)");
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

#[test]
fn cli_maker_serve_refuses_mainnet_networks() {
    for args in [
        vec!["maker-serve", "--network", "mainnet"],
        vec!["maker-serve", "--xmr-network", "mainnet"],
        vec!["maker-serve", "--network", "mainnet", "--xmr-network", "mainnet"],
    ] {
        let (success, text) = run_cli_expect_exit(&args, Duration::from_secs(10));
        assert!(!success, "CLI {args:?} must fail, output: {text}");
        assert!(text.contains(REFUSAL), "CLI {args:?} output: {text}");
    }
}

#[test]
fn cli_refuses_unknown_network_values() {
    for args in [
        vec!["maker-serve", "--network", "bogusnet"],
        vec!["maker-serve", "--xmr-network", "bogusnet"],
        vec!["keygen", "--network", "bogusnet"],
        vec!["keygen", "--xmr-network", "bogusnet"],
    ] {
        let (success, text) = run_cli_expect_exit(&args, Duration::from_secs(10));
        assert!(!success, "CLI {args:?} must fail, output: {text}");
        assert!(text.contains("unknown"), "CLI {args:?} output: {text}");
    }
}

#[test]
fn cli_maker_serve_refuses_connected_mainnet_btc_node() {
    let btc_mock = mock_btc_node("main");
    let (success, text) = run_cli_expect_exit(
        &[
            "maker-serve",
            "--network",
            "signet",
            "--btc-rpc",
            &btc_mock.addr,
            "--bind",
            "127.0.0.1:0",
        ],
        Duration::from_secs(15),
    );
    assert!(!success, "maker-serve on a mainnet BTC node must fail: {text}");
    assert!(
        text.contains(&format!(
            "connected BTC node at {} is on mainnet",
            btc_mock.addr
        )),
        "output: {text}"
    );
}

/// A real on-curve x-only pubkey from a fixed seed. Dummy repeated-byte
/// keys like `[0x24; 32]` are not curve points, and any code path that
/// lifts them fails for a reason unrelated to the gate under test.
fn valid_xonly(seed: &[u8]) -> [u8; 32] {
    mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(seed))).x_only_bytes()
}

fn valid_compressed(seed: &[u8]) -> [u8; 33] {
    mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(seed))).to_compressed_bytes()
}

fn mainnet_journal_record() -> SwapJournalRecord {
    // Derive the lock descriptor from the same keys the record carries,
    // so journal-rebuild checks (descriptor reproduction) see a
    // self-consistent record instead of a hand-written address string.
    let desc = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Mainnet,
        valid_xonly(b"mainnet-gate-internal-xonly"),
        valid_xonly(b"mainnet-gate-refund-xonly"),
        valid_xonly(b"mainnet-gate-taker-refund-xonly"),
        144,
    )
    .expect("derive fixture descriptor");
    SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Maker,
        swap_id: sha256(b"mainnet-gate-recovery-swap"),
        phase: SwapPhase::BtcRefundBroadcast,
        btc_network: TaprootNetwork::Mainnet,
        xmr_network: MoneroNetwork::Mainnet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_internal_xonly: valid_xonly(b"mainnet-gate-internal-xonly"),
        btc_refund_xonly: valid_xonly(b"mainnet-gate-refund-xonly"),
        btc_p2tr_address: desc.address.clone(),
        btc_output_xonly: desc.output_xonly,
        xmr_lock_spend_pk: ed_point_to_bytes(ed_mul_g_ct(ed_reduce_mod_l(U256::from_be_bytes(
            &sha256(b"mainnet-gate-lock-spend"),
        )))),
        xmr_lock_view_pk: ed_point_to_bytes(ed_mul_g_ct(ed_reduce_mod_l(U256::from_be_bytes(
            &sha256(b"mainnet-gate-lock-view"),
        )))),
        xmr_lock_address: "4".repeat(95),
        t_secp: valid_compressed(b"mainnet-gate-t-secp"),
        t_ed: ed_point_to_bytes(ed_mul_g_ct(ed_reduce_mod_l(U256::from_be_bytes(
            &sha256(b"mainnet-gate-t-ed"),
        )))),
        claim_sighash: [0x77; 32],
        presig: Some(Bip340AdaptorPreSig {
            r_compressed: valid_compressed(b"mainnet-gate-presig-r"),
            s_hat: Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-presig-s")).to_be_bytes(),
            negated_t: false,
        }),
        live_claim_presig_issued: false,
        btc_claim_fee_sats: None,
        btc_funding_txid: Some("aa".repeat(32)),
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: Some(800_000),
        btc_fee_sats: 500,
        btc_claim_dest_spk: None,
        btc_refund_dest_spk: Some(vec![0x51, 0x20]),
        btc_claim_txid: None,
        btc_refund_txid: Some(hex::encode(&sha256(b"mainnet-gate-refund-tx"))),
        xmr_lock_txid: None,
        xmr_restore_height: None,
        xmr_claim_dest_address: None,
        xmr_sweep_txid: None,
        taker_refund_xonly: Some(valid_xonly(b"mainnet-gate-taker-refund-xonly")),
        refund_presig: None,
        maker_share_secp: None,
        maker_xmr_spend_pk: None,
        agg_internal_claim: true,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: None,
        omni_property: None,
        shielded_swap: None,
        participant_token_hash: None,
        secrets: SwapJournalSecrets::default(),
    }
}

#[test]
fn recovery_resume_existing_mainnet_swap_still_runs() {
    // An existing mainnet swap whose CSV refund was already broadcast must
    // still be recoverable: resume observes the confirmed refund spend and
    // settles the record to BtcRefunded.
    let journal = SwapJournal::open(unique_temp_dir("mc-mainnet-gate-recovery")).expect("journal");
    let rec = mainnet_journal_record();
    journal.save(&rec).expect("save mainnet record");

    let btc_mock = mock_btc_node("main");
    let btc_rpc = BitcoinRpcClient::new(btc_mock.addr.clone());
    let updated = resume_swap_from_journal(
        &journal,
        &rec.swap_id,
        &btc_rpc,
        None,
        false,
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("resume of an existing mainnet swap must keep working");
    assert_eq!(updated.phase, SwapPhase::BtcRefunded);
}

fn raw_http(addr: &str, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect maker");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    resp
}

#[test]
fn recovery_only_maker_runs_on_mainnet_but_cannot_open_or_fund_new_swaps() {
    // A recovery-only maker may start with mainnet networks (to watch
    // existing swaps) but every endpoint that opens, proposes, or
    // newly funds a swap is refused, while completion endpoints for
    // existing swaps are not gated. The daemon is started over a
    // journal holding one existing mainnet maker swap whose persisted
    // internal secret matches this daemon's config, exactly as a
    // restarted production daemon would find it.
    let journal =
        SwapJournal::open(unique_temp_dir("mc-mainnet-gate-recovery-only")).expect("journal");
    let mut rec = mainnet_journal_record();
    rec.phase = SwapPhase::Proposed;
    rec.secrets.btc_internal_sk_be =
        Some(Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-maker-internal")).to_be_bytes());
    let existing_swap_id = rec.swap_id;
    journal.save(&rec).expect("save existing mainnet swap");
    let mut backend = live_backend(None, None);
    backend.journal = Some(journal);
    let mut server = MakerSwapServer::start_recovery_only(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Mainnet, MoneroNetwork::Mainnet),
        SwapAssetMode::L1Btc,
        Some(backend),
        None,
    )
    .expect("recovery-only maker must start on mainnet");
    // The existing swap must be hydrated from the journal at startup:
    // with an empty in-memory map every completion call below would
    // 404 and the swap could never settle or refund.
    {
        let st = server.state.lock().unwrap();
        assert_eq!(
            st.active_swap_count(),
            1,
            "recovery-only daemon must hydrate the journaled swap"
        );
    }
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let quote_err = client
        .fetch_quote()
        .expect_err("recovery-only maker must not quote new swaps")
        .to_string();
    assert!(quote_err.contains(REFUSAL), "unexpected error: {quote_err}");

    // Authenticated as the operator, so each request passes the maker
    // API authentication gate and it is the new-swap gate that refuses.
    for (path, body) in [
        ("/swap/propose", "{}".to_string()),
        ("/swap/prepare_btc_funding", "{}".to_string()),
        ("/swap/fund_btc", "{}".to_string()),
        (
            "/swap/lock_shielded",
            format!(r#"{{"proposal_id":"{}"}}"#, "00".repeat(32)),
        ),
    ] {
        let resp = raw_http(
            &server.bind_addr,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {OPERATOR_TOKEN}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                server.bind_addr,
                body.len()
            ),
        );
        assert!(
            resp.contains("403") && resp.contains(REFUSAL),
            "POST {path} must be refused in recovery-only mode, got: {resp}"
        );
    }

    // Completing the existing swap reaches the real record: a settle
    // naming the hydrated swap_id with a junk signature is rejected
    // for the signature (400), proving the record was found — never
    // 404 unknown swap_id and never the 403 new-swap gate. An unknown
    // swap_id still 404s, so the two outcomes are distinguishable.
    let settle_body = format!(
        r#"{{"swap_id":"{}","bip340_sig":"{}"}}"#,
        hex::encode(&existing_swap_id),
        "00".repeat(64)
    );
    let settle_resp = raw_http(
        &server.bind_addr,
        &format!(
            "POST /swap/settle HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {OPERATOR_TOKEN}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            server.bind_addr,
            settle_body.len(),
            settle_body
        ),
    );
    assert!(
        settle_resp.contains("invalid BIP-340 claim signature"),
        "settle must reach signature verification for the hydrated swap, got: {settle_resp}"
    );
    let unknown_body = format!(
        r#"{{"swap_id":"{}","bip340_sig":"{}"}}"#,
        "ff".repeat(32),
        "00".repeat(64)
    );
    let unknown_resp = raw_http(
        &server.bind_addr,
        &format!(
            "POST /swap/settle HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {OPERATOR_TOKEN}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            server.bind_addr,
            unknown_body.len(),
            unknown_body
        ),
    );
    assert!(
        unknown_resp.contains("404") && unknown_resp.contains("unknown swap_id"),
        "unknown swap_id must still 404, got: {unknown_resp}"
    );
    server.stop();
}

#[test]
fn cli_shielded_dex_swap_refuses_mainnet_but_not_test_networks() {
    // Mainnet is refused as a new mainnet swap...
    let (success, text) = run_cli_expect_exit(
        &[
            "shielded-dex-swap",
            "--pool",
            "127.0.0.1:1",
            "--network",
            "mainnet",
        ],
        Duration::from_secs(10),
    );
    assert!(!success, "mainnet shielded-dex-swap must fail, output: {text}");
    assert!(text.contains(REFUSAL), "output: {text}");

    // ...while regtest/signet behavior is unchanged: the command gets
    // past the network gate and fails only on the next missing
    // argument, exactly as it did before the gate existed. This is
    // the path `verify-mastercoin drive atomic-swap` drives on
    // regtest (it passes no --network, i.e. the signet default).
    for net_args in [
        vec!["shielded-dex-swap", "--pool", "127.0.0.1:1"],
        vec!["shielded-dex-swap", "--pool", "127.0.0.1:1", "--network", "regtest"],
        vec!["shielded-dex-swap", "--pool", "127.0.0.1:1", "--network", "signet"],
    ] {
        let (success, text) = run_cli_expect_exit(&net_args, Duration::from_secs(10));
        assert!(!success, "CLI {net_args:?} must fail, output: {text}");
        assert!(
            !text.contains(REFUSAL),
            "test-network shielded-dex-swap must not hit the mainnet gate, output: {text}"
        );
        assert!(
            text.contains("--maker-asset-id"),
            "test-network shielded-dex-swap must reach normal argument validation, output: {text}"
        );
    }
}

#[test]
fn cli_taker_swap_refuses_mainnet_maker_quote() {
    let maker = mock_maker_quote("mainnet", "mainnet");
    let (success, text) = run_cli_expect_exit(
        &["taker-swap", "--maker", &maker.addr],
        Duration::from_secs(15),
    );
    assert!(!success, "taker-swap against a mainnet maker must fail: {text}");
    assert!(text.contains(REFUSAL), "output: {text}");
}

// ---------------------------------------------------------------------------
// Attack tests for the previously ungated live funding paths. Each one
// drives the real public entry point with mainnet parameters and an
// unreachable endpoint: the refusal must happen before any RPC, so the
// error is the gate's, never a connection error.
// ---------------------------------------------------------------------------

#[test]
fn fund_taproot_lock_refuses_mainnet_descriptor_before_any_rpc() {
    use mastercoin_swap::live::fund_taproot_lock;

    let desc = TaprootLockDescriptor::derive(
        TaprootNetwork::Mainnet,
        valid_xonly(b"attack-fund-internal"),
        valid_xonly(b"attack-fund-refund"),
        144,
    )
    .expect("derive mainnet descriptor");
    let rpc = BitcoinRpcClient::new("127.0.0.1:1".to_string());
    let err = fund_taproot_lock(&rpc, &desc, 100_000)
        .expect_err("funding a mainnet Taproot lock must refuse")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
    assert!(err.contains("BTC network is mainnet"), "unexpected error: {err}");
}

#[test]
fn fund_monero_lock_refuses_mainnet_and_unknown_addresses_before_any_rpc() {
    use mastercoin_swap::live::fund_monero_lock;

    let rpc = MoneroWalletRpcClient::new("127.0.0.1:1".to_string());
    let mainnet_addr =
        encode_monero_standard_address(MoneroNetwork::Mainnet, &[0x11; 32], &[0x22; 32]);
    let err = fund_monero_lock(&rpc, &mainnet_addr, 500_000_000_000)
        .expect_err("funding a mainnet Monero lock must refuse")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
    assert!(err.contains("XMR network is mainnet"), "unexpected error: {err}");

    // An address whose network cannot be decoded fails closed too.
    let err = fund_monero_lock(&rpc, "not-a-monero-address", 500_000_000_000)
        .expect_err("funding an unknown-network Monero lock must refuse")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
    assert!(err.contains("unknown network"), "unexpected error: {err}");
}

#[test]
fn evm_adapter_funders_refuse_mainnet_chains_before_any_rpc() {
    use mastercoin_swap::adapter::evm::{EvmAdapter, EvmLockParams};
    use mastercoin_swap::adapter::CounterpartySettlementAdapter;

    for mainnet_id in [42161u64, 8453, 1] {
        let adapter = EvmAdapter::new(mainnet_id, "http://127.0.0.1:1".to_string(), [7u8; 20])
            .expect("mainnet adapter constructs");
        let params = EvmLockParams {
            chain_id: mainnet_id,
            escrow: [7u8; 20],
            asset: [0u8; 20],
            amount_atomic: 1_000_000,
            monero_network: MoneroNetwork::Stagenet,
            xmr_amount_piconero: 1,
            depositor: [1u8; 20],
            recipient: [2u8; 20],
            claim_commitment: [3u8; 20],
            refund_commitment: [4u8; 20],
            t0: 1_700_000_000,
            t1: 1_700_100_000,
            quote_nonce: [5u8; 32],
        };
        // The trait funder is the choke point under the approve+lock
        // funder as well; it refuses before any RPC. (The approve+lock
        // wrapper additionally gates after its read-only bytecode and
        // token-health checks, before broadcasting an approve.)
        let err = adapter
            .fund_counterparty_lock(&params)
            .expect_err("trait lock funder on a mainnet EVM chain must refuse")
            .to_string();
        assert!(err.contains(REFUSAL), "chain {mainnet_id}: {err}");
        assert!(err.contains("is mainnet"), "chain {mainnet_id}: {err}");
    }

    // A testnet chain paired with a mainnet Monero leg is refused too:
    // the swap is a mainnet swap on its other leg.
    let adapter = EvmAdapter::new(421614, "http://127.0.0.1:1".to_string(), [7u8; 20])
        .expect("testnet adapter constructs");
    let mut params = EvmLockParams {
        chain_id: 421614,
        escrow: [7u8; 20],
        asset: [0u8; 20],
        amount_atomic: 1_000_000,
        monero_network: MoneroNetwork::Mainnet,
        xmr_amount_piconero: 1,
        depositor: [1u8; 20],
        recipient: [2u8; 20],
        claim_commitment: [3u8; 20],
        refund_commitment: [4u8; 20],
        t0: 1_700_000_000,
        t1: 1_700_100_000,
        quote_nonce: [5u8; 32],
    };
    let err = adapter
        .fund_counterparty_lock(&params)
        .expect_err("testnet EVM lock with a mainnet XMR leg must refuse")
        .to_string();
    assert!(err.contains("XMR network is mainnet"), "unexpected error: {err}");
    params.monero_network = MoneroNetwork::Stagenet;
    params.chain_id = 999_999;
    let err = adapter
        .fund_counterparty_lock(&params)
        .expect_err("unknown EVM chain must fail closed")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
}

#[test]
fn solana_adapter_funder_refuses_mainnet_beta_before_any_rpc() {
    use mastercoin_swap::adapter::solana::{SolanaAdapter, SolanaCluster, SolanaLockParams};
    use mastercoin_swap::adapter::CounterpartySettlementAdapter;

    let adapter = SolanaAdapter::new(
        SolanaCluster::MainnetBeta,
        "http://127.0.0.1:1".to_string(),
        [9u8; 32],
    );
    let params = SolanaLockParams {
        cluster: SolanaCluster::MainnetBeta,
        program_id: [9u8; 32],
        mint: [0u8; 32],
        amount_atomic: 1_000_000,
        monero_network: MoneroNetwork::Stagenet,
        xmr_amount_piconero: 1,
        depositor: [1u8; 32],
        recipient: [2u8; 32],
        claim_pk_ed: [3u8; 32],
        refund_pk_ed: [4u8; 32],
        t0: 1_700_000_000,
        t1: 1_700_100_000,
        quote_nonce: [5u8; 32],
    };
    let err = adapter
        .fund_counterparty_lock(&params)
        .expect_err("funding a mainnet-beta Solana lock must refuse")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
    assert!(err.contains("mainnet-beta"), "unexpected error: {err}");
}

#[test]
fn shielded_dex_swap_library_refuses_mainnet_wallets_before_pool_traffic() {
    use mastercoin_shielded::subaddress::ShieldedNetwork;
    use mastercoin_shielded::wallet_daemon::{ShieldedRecipient, ShieldedWallet};
    use mastercoin_swap::shielded_leg::execute_2party_shielded_dex_swap;

    // Default-constructed wallets are bound to the mainnet shielded
    // network; the swap must refuse before contacting the (unreachable)
    // pool.
    let mut maker_w = ShieldedWallet::from_seed(&[1u8; 32], "127.0.0.1:1");
    let mut taker_w = ShieldedWallet::from_seed(&[2u8; 32], "127.0.0.1:1");
    let (_, maker_sub) = maker_w.next_receiving_subaddress(0).expect("maker subaddress");
    let (_, taker_sub) = taker_w.next_receiving_subaddress(0).expect("taker subaddress");
    let err = execute_2party_shielded_dex_swap(
        &mut maker_w,
        &ShieldedRecipient::Subaddress(maker_sub),
        0,
        100_000,
        &mut taker_w,
        &ShieldedRecipient::Subaddress(taker_sub),
        1,
        100_000,
        false,
    )
    .expect_err("mainnet shielded DEX swap must refuse")
    .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
    assert!(err.contains("shielded wallet network is mainnet"), "unexpected error: {err}");

    // Cross-network pair (signet maker, regtest taker) is refused as a
    // mismatch, not silently settled across networks.
    let mut maker_w = ShieldedWallet::from_seed(&[1u8; 32], "127.0.0.1:1")
        .with_network(ShieldedNetwork::Signet);
    let mut taker_w = ShieldedWallet::from_seed(&[2u8; 32], "127.0.0.1:1")
        .with_network(ShieldedNetwork::Regtest);
    let (_, maker_sub) = maker_w.next_receiving_subaddress(0).expect("maker subaddress");
    let (_, taker_sub) = taker_w.next_receiving_subaddress(0).expect("taker subaddress");
    let err = execute_2party_shielded_dex_swap(
        &mut maker_w,
        &ShieldedRecipient::Subaddress(maker_sub),
        0,
        100_000,
        &mut taker_w,
        &ShieldedRecipient::Subaddress(taker_sub),
        1,
        100_000,
        false,
    )
    .expect_err("cross-network shielded DEX swap must refuse")
    .to_string();
    assert!(err.contains("network mismatch"), "unexpected error: {err}");
}

#[test]
fn cli_btc_evm_plan_refuses_mainnet_but_not_testnets() {
    for args in [
        vec!["btc-evm-plan", "--chain-id", "42161"],
        vec!["btc-evm-plan", "--chain-id", "8453"],
        vec!["btc-evm-plan", "--chain-id", "421614", "--network", "mainnet"],
    ] {
        let (success, text) = run_cli_expect_exit(&args, Duration::from_secs(10));
        assert!(!success, "CLI {args:?} must fail, output: {text}");
        assert!(text.contains(REFUSAL), "CLI {args:?} output: {text}");
    }
    // Testnet planning reaches normal argument validation instead.
    let (success, text) = run_cli_expect_exit(
        &["btc-evm-plan", "--chain-id", "421614"],
        Duration::from_secs(10),
    );
    assert!(!success, "incomplete testnet plan must fail, output: {text}");
    assert!(!text.contains(REFUSAL), "output: {text}");
    assert!(text.contains("--asset"), "output: {text}");
}

#[test]
fn cli_maker_serve_recovery_only_requires_a_journal_with_existing_swaps() {
    // No --journal-dir at all: recovery has nothing to recover and
    // must fail closed instead of generating fresh random keys.
    let (success, text) = run_cli_expect_exit(
        &[
            "maker-serve",
            "--recovery-only",
            "--network",
            "mainnet",
            "--xmr-network",
            "mainnet",
            "--bind",
            "127.0.0.1:0",
        ],
        Duration::from_secs(10),
    );
    assert!(!success, "recovery-only without a journal must fail: {text}");
    assert!(text.contains("--journal-dir"), "output: {text}");

    // An empty journal directory holds no maker swap with recovery
    // secrets and must also fail closed.
    let dir = unique_temp_dir("mc-mainnet-gate-empty-journal");
    std::fs::create_dir_all(&dir).expect("create empty journal dir");
    let (success, text) = run_cli_expect_exit(
        &[
            "maker-serve",
            "--recovery-only",
            "--journal-dir",
            dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
        ],
        Duration::from_secs(10),
    );
    assert!(!success, "recovery-only with an empty journal must fail: {text}");
    assert!(
        text.contains("no funded maker swap with persisted recovery secrets"),
        "output: {text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Mock `monero-wallet-rpc` with NO wallet open: `get_address` returns
/// the real daemon's `-13: No wallet file` error, while wallet-less
/// methods still answer.
fn mock_xmr_node_no_wallet_open() -> MockHttpServer {
    MockHttpServer::start(|req| {
        if req.contains(r#""get_address""#) {
            return r#"{"id":"0","jsonrpc":"2.0","error":{"code":-13,"message":"No wallet file"}}"#
                .to_string();
        }
        if req.contains(r#""get_languages""#) {
            return r#"{"id":"0","jsonrpc":"2.0","result":{"languages":["English"]}}"#.to_string();
        }
        r#"{"id":"0","jsonrpc":"2.0","result":{}}"#.to_string()
    })
}

#[test]
fn maker_server_starts_on_test_network_with_no_wallet_open_xmr_rpc() {
    // A `--wallet-dir` monero-wallet-rpc has no wallet open at startup
    // (and again after every close_wallet); that must not brick
    // stagenet/testnet maker startup. The maker starts, and quote
    // serving on test networks is unaffected.
    let xmr_mock = mock_xmr_node_no_wallet_open();
    let backend = live_backend(None, Some(MoneroWalletRpcClient::new(xmr_mock.addr.clone())));
    let mut maker = MakerSwapServer::start_with_live(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet),
        backend,
    )
    .expect("stagenet maker must start when no XMR wallet is open yet");
    let client = TakerSwapClient::new(maker.bind_addr.clone());
    let quote = client.fetch_quote().expect("quote must succeed on test networks");
    assert_eq!(quote.xmr_network, MoneroNetwork::Stagenet);
    maker.stop();
}
