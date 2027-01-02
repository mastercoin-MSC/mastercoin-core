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
    OmniJournalMeta, ShieldedJournalMeta, SwapJournal, SwapJournalRecord, SwapJournalSecrets,
    SwapPhase, SwapRole, JOURNAL_SCHEMA_VERSION,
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

// ---------------------------------------------------------------------------
// Per-swap asset-mode dispatch and post-restart claim immutability.
// A restarted / recovery-only daemon restores every journaled swap with
// its own terms; completion routes must dispatch on the record's own
// metadata, never on the single daemon-wide mode a later process was
// started with (recovery selects that mode from the first funded swap).
// ---------------------------------------------------------------------------

fn post_operator(addr: &str, path: &str, body: &str) -> String {
    raw_http(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {OPERATOR_TOKEN}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn recovery_server_with_records(
    tag: &str,
    records: Vec<SwapJournalRecord>,
    mode: SwapAssetMode,
) -> MakerSwapServer {
    let journal = SwapJournal::open(unique_temp_dir(tag)).expect("journal");
    for rec in &records {
        journal.save(rec).expect("save journaled swap");
    }
    let mut backend = live_backend(None, None);
    backend.journal = Some(journal);
    let server = MakerSwapServer::start_recovery_only(
        "127.0.0.1:0",
        maker_config(records[0].btc_network, records[0].xmr_network),
        mode,
        Some(backend),
        None,
    )
    .expect("recovery-only maker must start on mainnet");
    assert_eq!(
        server.state.lock().unwrap().active_swap_count(),
        records.len(),
        "every journaled swap must hydrate at startup"
    );
    server
}

/// Existing mainnet L1Btc swap whose live claim pre-signature was
/// already issued over `dest_spk` and a 777-sat fee before the restart.
fn claim_issued_btc_record(swap_id: [u8; 32], dest_spk: Vec<u8>) -> SwapJournalRecord {
    let mut rec = mainnet_journal_record();
    rec.swap_id = swap_id;
    rec.phase = SwapPhase::Proposed;
    rec.live_claim_presig_issued = true;
    rec.btc_claim_dest_spk = Some(dest_spk);
    rec.btc_claim_fee_sats = Some(777);
    rec.secrets.btc_internal_sk_be =
        Some(Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-maker-internal")).to_be_bytes());
    rec
}

fn p2tr_spk(byte: u8) -> Vec<u8> {
    let mut spk = vec![0x51, 0x20];
    spk.extend_from_slice(&[byte; 32]);
    spk
}

#[test]
fn recovery_only_claim_presig_immutability_survives_restart() {
    let dest_spk = p2tr_spk(0xaa);
    let rec = claim_issued_btc_record(sha256(b"claim-issued-restart-swap"), dest_spk.clone());
    let swap_id = rec.swap_id;
    let presig_r = hex::encode(&rec.presig.as_ref().unwrap().r_compressed);
    let mut server = recovery_server_with_records(
        "mc-mainnet-gate-claim-restart",
        vec![rec],
        SwapAssetMode::L1Btc,
    );
    let id_hex = hex::encode(&swap_id);
    let claim = |body: String| post_operator(&server.bind_addr, "/swap/claim_presig", &body);

    // Unauthenticated calls are refused before any of this (401).
    let body = format!(
        r#"{{"swap_id":"{id_hex}","btc_claim_dest_spk":"{}"}}"#,
        hex::encode(&dest_spk)
    );
    let unauth = raw_http(
        &server.bind_addr,
        &format!(
            "POST /swap/claim_presig HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            server.bind_addr,
            body.len()
        ),
    );
    assert!(unauth.contains("401"), "unauthenticated claim must 401: {unauth}");

    // Altered destination after restart: refused, never re-issued.
    let resp = claim(format!(
        r#"{{"swap_id":"{id_hex}","btc_claim_dest_spk":"{}","btc_fee_sats":777}}"#,
        hex::encode(&p2tr_spk(0xbb))
    ));
    assert!(
        resp.contains("409") && resp.contains("already issued"),
        "altered destination must 409 after restart: {resp}"
    );
    // Altered fee after restart: refused too.
    let resp = claim(format!(
        r#"{{"swap_id":"{id_hex}","btc_claim_dest_spk":"{}","btc_fee_sats":778}}"#,
        hex::encode(&dest_spk)
    ));
    assert!(
        resp.contains("409") && resp.contains("already issued"),
        "altered fee must 409 after restart: {resp}"
    );
    // Identical retry that omits the fee re-serves the ORIGINAL
    // pre-signature (the restarted daemon's default fee is 500, so
    // this only matches because the journaled 777-sat fee is used).
    let resp = claim(body);
    assert!(
        resp.contains("200") && resp.contains(&presig_r) && resp.contains(&"77".repeat(32)),
        "identical retry must re-serve the original presig: {resp}"
    );
    server.stop();
}

fn shielded_journal_record(swap_id: [u8; 32]) -> SwapJournalRecord {
    let mut rec = mainnet_journal_record();
    rec.swap_id = swap_id;
    rec.phase = SwapPhase::Proposed;
    rec.agg_internal_claim = false;
    rec.taker_refund_xonly = None;
    rec.secrets.btc_internal_sk_be =
        Some(Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-maker-internal")).to_be_bytes());
    rec.shielded_swap = Some(ShieldedJournalMeta {
        pool_addr: "127.0.0.1:1".to_string(),
        expected_pool_id: [9u8; 32],
        shielded_swap_id: sha256(b"mixed-mode-shielded-swap-id"),
        asset_id: 31,
        shielded_amount: 123_456,
        refund_epoch: 10,
        taker_msc1_address: "msc1mixedmode".to_string(),
    });
    rec
}

#[test]
fn recovery_only_mixed_mode_records_dispatch_on_per_swap_metadata() {
    // One journal, two asset modes. Whichever single mode the
    // recovery daemon happens to start in, BOTH records' completion
    // routes must reach their own per-swap logic.
    for (tag, mode) in [
        (
            "mc-mainnet-gate-mixed-shielded-first",
            SwapAssetMode::ShieldedPool {
                pool_addr: "127.0.0.1:1".to_string(),
                asset_id: 31,
                shielded_amount: 123_456,
                refund_epoch_delta: 4,
            },
        ),
        ("mc-mainnet-gate-mixed-btc-first", SwapAssetMode::L1Btc),
    ] {
        let dest_spk = p2tr_spk(0xaa);
        let btc_rec =
            claim_issued_btc_record(sha256(b"mixed-mode-btc-swap"), dest_spk.clone());
        let btc_presig_r = hex::encode(&btc_rec.presig.as_ref().unwrap().r_compressed);
        let sh_rec = shielded_journal_record(sha256(b"mixed-mode-shielded-swap"));
        let mut server =
            recovery_server_with_records(tag, vec![btc_rec, sh_rec.clone()], mode);

        // The L1Btc record's issued claim is re-served even when the
        // daemon-wide mode is ShieldedPool.
        let resp = post_operator(
            &server.bind_addr,
            "/swap/claim_presig",
            &format!(
                r#"{{"swap_id":"{}","btc_claim_dest_spk":"{}"}}"#,
                hex::encode(&sha256(b"mixed-mode-btc-swap")),
                hex::encode(&dest_spk)
            ),
        );
        assert!(
            resp.contains("200") && resp.contains(&btc_presig_r),
            "L1Btc claim retry must dispatch per-swap: {resp}"
        );
        assert!(!resp.contains("not in l1_btc"), "daemon-mode leak: {resp}");

        // The shielded record's settle reaches the (unreachable) pool
        // read even when the daemon-wide mode is L1Btc: it may fail
        // on the pool, never on "maker is not in shielded swap mode".
        let resp = post_operator(
            &server.bind_addr,
            "/swap/settle_shielded",
            &format!(
                r#"{{"proposal_id":"{}"}}"#,
                hex::encode(&sh_rec.swap_id)
            ),
        );
        assert!(
            !resp.contains("maker is not in shielded swap mode"),
            "shielded settle must dispatch per-swap: {resp}"
        );
        assert!(resp.contains("400"), "unreachable pool must 400: {resp}");
        server.stop();
    }
}

#[test]
fn recovery_only_omni_refund_presig_verified_against_per_swap_omni_sighash() {
    use mastercoin_swap::omni_leg::OmniPropertyLeg;
    use mastercoin_swap::taproot_leg::{presign_refund_adaptor, BitcoinTaprootLeg};
    use mastercoin_wire::tx::OutPoint;

    // Known scalars behind the fixture's x-only keys (valid_xonly is
    // mul_g of exactly these), so a genuine taker refund pre-signature
    // can be produced for the journaled record.
    let internal_xonly = valid_xonly(b"mainnet-gate-internal-xonly");
    let maker_refund_xonly = valid_xonly(b"mainnet-gate-refund-xonly");
    let taker_refund_sk =
        Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-taker-refund-xonly"));
    let taker_refund_xonly = valid_xonly(b"mainnet-gate-taker-refund-xonly");
    let t_scalar = Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-t-secp"));
    // Per-swap maker spend share journaled with the swap; the daemon
    // derives the adaptor point by reversing it to big-endian.
    let share_scalar = Scalar::from_be_bytes_mod_n(&sha256(b"mixed-mode-maker-share"));
    let mut share_le = share_scalar.to_be_bytes();
    share_le.reverse();
    let share_point = mul_g_ct(share_scalar);

    // The Omni P2TR+CSV leg refuses its own mainnet form by design,
    // so this leg is exercised on signet, as in production proposals.
    let desc = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Signet,
        internal_xonly,
        maker_refund_xonly,
        taker_refund_xonly,
        144,
    )
    .expect("derive omni fixture descriptor");
    let desc_address = desc.address.clone();
    let desc_output_xonly = desc.output_xonly;
    let funding_outpoint = OutPoint::from_display_hex(&"aa".repeat(32), 0).unwrap();
    let refund_dest = p2tr_spk_from(maker_refund_xonly);
    let dummy_presig = Bip340AdaptorPreSig {
        r_compressed: valid_compressed(b"mainnet-gate-presig-r"),
        s_hat: Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-presig-s")).to_be_bytes(),
        negated_t: false,
    };
    let omni_leg = OmniPropertyLeg {
        property_id: 31,
        property_amount: 250_00000000,
        descriptor: desc.clone(),
        funding_outpoint: funding_outpoint.clone(),
        funding_btc_sats: 100_000,
        funding_confirmations: 0,
        min_confs: 1,
        claim_dest_script_pubkey: Vec::new(),
        refund_dest_script_pubkey: refund_dest.clone(),
        fee_sats: 500,
        adaptor_point: mul_g_ct(t_scalar),
        adaptor_presig: dummy_presig.clone(),
        maker_refund_sk: None,
        agg_internal_claim: true,
    };
    let btc_leg = BitcoinTaprootLeg {
        descriptor: desc,
        funding_outpoint,
        funding_amount_sats: 100_000,
        funding_confirmations: 0,
        min_confs: 1,
        claim_dest_script_pubkey: Vec::new(),
        refund_dest_script_pubkey: refund_dest,
        fee_sats: 500,
        adaptor_point: mul_g_ct(t_scalar),
        adaptor_presig: dummy_presig,
        maker_refund_sk: None,
        agg_internal_claim: true,
    };
    assert_ne!(
        omni_leg.refund_sighash().unwrap(),
        btc_leg.refund_sighash().unwrap(),
        "fixture must distinguish the Omni and BTC refund templates"
    );

    let mut rec = mainnet_journal_record();
    rec.swap_id = sha256(b"mixed-mode-omni-swap");
    rec.phase = SwapPhase::Proposed;
    rec.btc_network = TaprootNetwork::Signet;
    rec.xmr_network = MoneroNetwork::Stagenet;
    rec.btc_p2tr_address = desc_address;
    rec.btc_output_xonly = desc_output_xonly;
    rec.omni_property = Some(OmniJournalMeta {
        property_id: 31,
        property_amount: 250_00000000,
    });
    rec.secrets.btc_internal_sk_be =
        Some(Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-maker-internal")).to_be_bytes());
    rec.secrets.xmr_spend_share_le = Some(share_le);
    // Daemon-wide mode is L1Btc: dispatch must still use property 31.
    let mut server = recovery_server_with_records(
        "mc-mainnet-gate-mixed-omni",
        vec![rec],
        SwapAssetMode::L1Btc,
    );
    let id_hex = hex::encode(&sha256(b"mixed-mode-omni-swap"));
    let submit = |pre: &Bip340AdaptorPreSig| {
        post_operator(
            &server.bind_addr,
            "/swap/refund_presig",
            &format!(
                r#"{{"swap_id":"{id_hex}","taker_refund_xonly":"{}","refund_presig_r":"{}","refund_presig_s_hat":"{}","refund_presig_negated_t":{}}}"#,
                hex::encode(&taker_refund_xonly),
                hex::encode(&pre.r_compressed),
                hex::encode(&pre.s_hat),
                pre.negated_t
            ),
        )
    };
    // Attack: a genuine taker pre-signature over the plain-BTC refund
    // sighash must NOT verify for this Omni swap.
    let btc_sighash_presig = presign_refund_adaptor(
        taker_refund_sk,
        share_point,
        &btc_leg.refund_sighash().unwrap(),
        &sha256(b"mixed-omni-btc-sighash-nonce"),
    )
    .unwrap();
    let resp = submit(&btc_sighash_presig);
    assert!(
        resp.contains("400") && resp.contains("pre-verification"),
        "BTC-template presig must refuse for an Omni swap: {resp}"
    );
    // The valid Omni-template pre-signature is accepted.
    let omni_presig = presign_refund_adaptor(
        taker_refund_sk,
        share_point,
        &omni_leg.refund_sighash().unwrap(),
        &sha256(b"mixed-omni-valid-nonce"),
    )
    .unwrap();
    let resp = submit(&omni_presig);
    assert!(
        resp.contains("200") && resp.contains("refund_presig_registered"),
        "valid Omni refund presig must register under an L1Btc daemon: {resp}"
    );
    server.stop();
}

fn p2tr_spk_from(xonly: [u8; 32]) -> Vec<u8> {
    let mut spk = vec![0x51, 0x20];
    spk.extend_from_slice(&xonly);
    spk
}

// ---------------------------------------------------------------------------
// Attack tests: public new-swap / funding entry points that must carry
// the same mainnet refusal as the lock funders, before any RPC or
// broadcast. Claim/refund of existing swaps stays open (proven by the
// non-gate error each claim/refund probe still reaches).
// ---------------------------------------------------------------------------

#[test]
fn evm_allowance_and_signal_ready_refuse_mainnet_before_any_rpc() {
    use mastercoin_swap::adapter::evm::{EvmAdapter, EvmLockHandle, EvmLockParams};
    use mastercoin_swap::adapter::CounterpartySettlementAdapter;

    let params = |chain_id: u64, monero_network: MoneroNetwork| EvmLockParams {
        chain_id,
        escrow: [7u8; 20],
        asset: [8u8; 20],
        amount_atomic: 1_000_000,
        monero_network,
        xmr_amount_piconero: 1,
        depositor: [1u8; 20],
        recipient: [2u8; 20],
        claim_commitment: [3u8; 20],
        refund_commitment: [4u8; 20],
        t0: 1_700_000_000,
        t1: 1_700_100_000,
        quote_nonce: [5u8; 32],
    };
    let handle = EvmLockHandle {
        swap_id: [6u8; 32],
        nonce: 1,
        lock_tx_hash: "0x00".to_string(),
        lock_block: 1,
    };

    // approve() funding helper on a mainnet adapter: refused by the
    // gate, never by the unreachable RPC or a missing signer.
    for mainnet_id in [42161u64, 1] {
        let adapter = EvmAdapter::new(mainnet_id, "http://127.0.0.1:1".to_string(), [7u8; 20])
            .expect("mainnet adapter constructs for existing-swap claim/refund");
        let err = adapter
            .ensure_erc20_allowance(&[8u8; 20], 1_000_000)
            .expect_err("mainnet approve must refuse")
            .to_string();
        assert!(err.contains(REFUSAL) && err.contains("is mainnet"), "chain {mainnet_id}: {err}");
        // setReady() signalling on the same adapter: refused too.
        let err = adapter
            .signal_xmr_locked_ready(&params(mainnet_id, MoneroNetwork::Stagenet), &handle)
            .expect_err("mainnet setReady must refuse")
            .to_string();
        assert!(err.contains(REFUSAL) && err.contains("is mainnet"), "chain {mainnet_id}: {err}");
    }

    // A testnet adapter carrying mainnet params, and testnet params
    // carrying a mainnet Monero leg, are new mainnet swaps too.
    let adapter = EvmAdapter::new(421614, "http://127.0.0.1:1".to_string(), [7u8; 20])
        .expect("testnet adapter constructs");
    let err = adapter
        .signal_xmr_locked_ready(&params(42161, MoneroNetwork::Stagenet), &handle)
        .expect_err("mainnet params on a testnet adapter must refuse")
        .to_string();
    assert!(err.contains("is mainnet"), "unexpected error: {err}");
    let err = adapter
        .signal_xmr_locked_ready(&params(421614, MoneroNetwork::Mainnet), &handle)
        .expect_err("mainnet XMR leg must refuse")
        .to_string();
    assert!(err.contains("XMR network is mainnet"), "unexpected error: {err}");

    // Connected-node verification: a testnet adapter whose RPC node
    // actually reports Ethereum mainnet (eth_chainId 0x1) is refused
    // before any approve/setReady broadcast.
    let mainnet_node = MockHttpServer::start(|req| {
        if req.contains(r#""method":"eth_chainId""#) {
            return r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#.to_string();
        }
        r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#.to_string()
    });
    let adapter =
        EvmAdapter::new(421614, format!("http://{}", mainnet_node.addr), [7u8; 20]).unwrap();
    let err = adapter
        .ensure_erc20_allowance(&[8u8; 20], 1_000_000)
        .expect_err("approve via a connected mainnet node must refuse")
        .to_string();
    assert!(
        err.contains("connected EVM node") && err.contains("mainnet"),
        "unexpected error: {err}"
    );
    let err = adapter
        .signal_xmr_locked_ready(&params(421614, MoneroNetwork::Stagenet), &handle)
        .expect_err("setReady via a connected mainnet node must refuse")
        .to_string();
    assert!(
        err.contains("connected EVM node") && err.contains("mainnet"),
        "unexpected error: {err}"
    );

    // Claim of an EXISTING mainnet lock is not gated: it still reaches
    // secret/commitment verification (and fails there), not the gate.
    let adapter = EvmAdapter::new(1, "http://127.0.0.1:1".to_string(), [7u8; 20]).unwrap();
    let err = adapter
        .claim_with_secret_s_b(&params(1, MoneroNetwork::Mainnet), &handle, &[9u8; 32], None)
        .expect_err("wrong claim secret must refuse")
        .to_string();
    assert!(!err.contains(REFUSAL), "existing-swap claim must stay open: {err}");
}

#[test]
fn solana_signal_ready_refuses_mainnet_params_before_any_rpc() {
    use mastercoin_swap::adapter::solana::{
        SolanaAdapter, SolanaCluster, SolanaLockHandle, SolanaLockParams,
    };
    use mastercoin_swap::adapter::CounterpartySettlementAdapter;

    let params = |cluster: SolanaCluster, monero_network: MoneroNetwork| SolanaLockParams {
        cluster,
        program_id: [9u8; 32],
        mint: [8u8; 32],
        amount_atomic: 1_000_000,
        monero_network,
        xmr_amount_piconero: 1,
        depositor: [1u8; 32],
        recipient: [2u8; 32],
        claim_pk_ed: [3u8; 32],
        refund_pk_ed: [4u8; 32],
        t0: 1_700_000_000,
        t1: 1_700_100_000,
        quote_nonce: [5u8; 32],
    };
    let handle = SolanaLockHandle {
        swap_id: [6u8; 32],
        escrow_pda: [7u8; 32],
        lock_signature: "sig".to_string(),
        lock_slot: 1,
    };
    let adapter = SolanaAdapter::new(
        SolanaCluster::Devnet,
        "http://127.0.0.1:1".to_string(),
        [9u8; 32],
    );
    // Params naming mainnet-beta refuse even on a devnet adapter.
    let err = adapter
        .signal_xmr_locked_ready(
            &params(SolanaCluster::MainnetBeta, MoneroNetwork::Stagenet),
            &handle,
        )
        .expect_err("mainnet-beta ready signal must refuse")
        .to_string();
    assert!(err.contains("mainnet-beta"), "unexpected error: {err}");
    // Devnet params carrying a mainnet Monero leg refuse as an XMR
    // mainnet swap — before the genesis RPC is even attempted.
    let err = adapter
        .signal_xmr_locked_ready(&params(SolanaCluster::Devnet, MoneroNetwork::Mainnet), &handle)
        .expect_err("mainnet XMR ready signal must refuse")
        .to_string();
    assert!(err.contains("XMR network is mainnet"), "unexpected error: {err}");
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn lightning_leg_lock_opening_refuses_mainnet_and_connected_mainnet_node() {
    use mastercoin_swap::ln_leg::{
        build_bolt11_invoice, LightningNetwork, LightningRpcClient, LightningSwapLeg,
    };
    use mastercoin_swap::swap_leg::SwapLeg;

    let payment_hash = sha256(b"mainnet-gate-ln-preimage");
    let mainnet_inv =
        build_bolt11_invoice(LightningNetwork::Mainnet, 100_000, now_unix_secs(), &payment_hash, 3600);
    let leg = LightningSwapLeg::new(
        LightningNetwork::Mainnet,
        mainnet_inv,
        payment_hash,
        LightningRpcClient::lnd("127.0.0.1:1"),
    );
    let err = leg
        .lock_address()
        .expect_err("mainnet LN lock address must refuse")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
    let err = leg
        .verify_lock(100_000)
        .expect_err("mainnet LN lock verification must refuse")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
    // Claim of an existing mainnet hold invoice stays open: a wrong
    // preimage is still refused on its hash, before any RPC.
    let err = leg
        .claim_with_secret(&[9u8; 32])
        .expect_err("wrong LN preimage must refuse")
        .to_string();
    assert!(!err.contains(REFUSAL), "existing-swap LN claim must stay open: {err}");

    // A signet leg whose connected LND reports mainnet refuses at
    // node verification, before any invoice lookup is credited.
    let signet_inv =
        build_bolt11_invoice(LightningNetwork::Signet, 100_000, now_unix_secs(), &payment_hash, 3600);
    let mainnet_node = MockHttpServer::start(|req| {
        if req.contains("/v1/getinfo") {
            return r#"{"block_height":800000,"chains":[{"chain":"bitcoin","network":"mainnet"}]}"#
                .to_string();
        }
        "{}".to_string()
    });
    let leg = LightningSwapLeg::new(
        LightningNetwork::Signet,
        signet_inv.clone(),
        payment_hash,
        LightningRpcClient::lnd(mainnet_node.addr.clone()),
    );
    let err = leg
        .verify_lock(100_000)
        .expect_err("LN lock via a connected mainnet node must refuse")
        .to_string();
    assert!(
        err.contains("connected LN node") && err.contains("mainnet"),
        "unexpected error: {err}"
    );

    // The same signet leg against a signet node passes the gate and
    // fails only later, on the (empty) invoice lookup.
    let signet_node = MockHttpServer::start(|req| {
        if req.contains("/v1/getinfo") {
            return r#"{"block_height":800000,"chains":[{"chain":"bitcoin","network":"signet"}]}"#
                .to_string();
        }
        "{}".to_string()
    });
    let leg = LightningSwapLeg::new(
        LightningNetwork::Signet,
        signet_inv,
        payment_hash,
        LightningRpcClient::lnd(signet_node.addr.clone()),
    );
    let err = leg
        .verify_lock(100_000)
        .expect_err("empty invoice lookup must refuse")
        .to_string();
    assert!(!err.contains(REFUSAL), "signet LN lock must pass the gate: {err}");
}

#[test]
fn monero_leg_lock_opening_refuses_mainnet_before_any_rpc() {
    use mastercoin_swap::monero_leg::MoneroAdapterLeg;
    use mastercoin_swap::swap_leg::SwapLeg;

    let leg = MoneroAdapterLeg {
        network: MoneroNetwork::Mainnet,
        lock_spend_pk: [1u8; 32],
        lock_view_pk: [2u8; 32],
        local_spend_share: None,
        claim_wallet_provision: None,
        claim_dest_address: "dest".to_string(),
        refund_dest_address: "refund".to_string(),
        refund_provision: None,
        min_confs: 10,
        rpc: MoneroWalletRpcClient::new("127.0.0.1:1".to_string()),
    };
    let err = leg
        .lock_address()
        .expect_err("mainnet XMR lock address must refuse")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
    let err = leg
        .verify_lock(1_000_000)
        .expect_err("mainnet XMR lock verification must refuse")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
    // Claim of an existing mainnet lock stays open: a secret that
    // does not reconstruct the lock key still fails on that check.
    let err = leg
        .claim_with_secret(&[9u8; 32])
        .expect_err("wrong XMR claim secret must refuse")
        .to_string();
    assert!(!err.contains(REFUSAL), "existing-swap XMR claim must stay open: {err}");
    // Refund of an existing mainnet lock stays open too: without the
    // revealed maker share it fails closed on that, not on the gate.
    let err = leg
        .build_refund()
        .expect_err("XMR refund without revealed share must refuse")
        .to_string();
    assert!(!err.contains(REFUSAL), "existing-swap XMR refund must stay open: {err}");
}

// ---------------------------------------------------------------------------
// Attack tests: restored unfunded records carrying a mainnet leg must
// not be newly funded through BTC funding or shielded locking routes
// on a normal-mode test-network daemon. The daemon-wide gate only
// sees the configured test networks, so these routes must also apply
// the per-swap check over the networks stored with the record.
// ---------------------------------------------------------------------------

/// Journaled maker swap with no funds locked on any leg, on the given
/// networks, ready to be restored by a restarted daemon.
fn unfunded_journal_record(
    swap_id: [u8; 32],
    btc_network: TaprootNetwork,
    xmr_network: MoneroNetwork,
) -> SwapJournalRecord {
    let desc = TaprootLockDescriptor::derive_dual_refund(
        btc_network,
        valid_xonly(b"mainnet-gate-internal-xonly"),
        valid_xonly(b"mainnet-gate-refund-xonly"),
        valid_xonly(b"mainnet-gate-taker-refund-xonly"),
        144,
    )
    .expect("derive unfunded fixture descriptor");
    let mut rec = mainnet_journal_record();
    rec.swap_id = swap_id;
    rec.phase = SwapPhase::Proposed;
    rec.btc_network = btc_network;
    rec.xmr_network = xmr_network;
    rec.btc_p2tr_address = desc.address.clone();
    rec.btc_output_xonly = desc.output_xonly;
    rec.btc_funding_txid = None;
    rec.btc_funding_vout = None;
    rec.btc_funding_sats = None;
    rec.btc_funding_height = None;
    rec.btc_refund_txid = None;
    rec.xmr_lock_txid = None;
    // A registered refund presig, so only the per-swap network gate
    // (not the refund-presig safety gate) can stop fund_btc.
    rec.refund_presig = Some(Bip340AdaptorPreSig {
        r_compressed: valid_compressed(b"mainnet-gate-refund-presig-r"),
        s_hat: Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-refund-presig-s")).to_be_bytes(),
        negated_t: false,
    });
    rec.secrets.btc_internal_sk_be =
        Some(Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-maker-internal")).to_be_bytes());
    rec
}

#[test]
fn normal_mode_testnet_daemon_refuses_btc_funding_of_restored_unfunded_mainnet_swap() {
    // Attack: a normal signet/stagenet daemon restarts over a journal
    // holding an unfunded mainnet swap. prepare_btc_funding must not
    // sign a funding transaction and fund_btc must not broadcast one
    // for that record; the same routes stay open for a test-network
    // record in the same journal.
    let sign_calls = Arc::new(AtomicU64::new(0));
    let sign_calls_bg = sign_calls.clone();
    let btc_mock = MockHttpServer::start(move |req| {
        for method in [
            "createrawtransaction",
            "fundrawtransaction",
            "signrawtransactionwithwallet",
            "sendrawtransaction",
            "sendtoaddress",
        ] {
            if req.contains(method) {
                sign_calls_bg.fetch_add(1, Ordering::SeqCst);
            }
        }
        if req.contains(r#""method":"getblockchaininfo""#) {
            return r#"{"result":{"chain":"signet","blocks":100},"error":null,"id":"mastercoin-swap"}"#
                .to_string();
        }
        if req.contains(r#""method":"getblockcount""#) {
            return r#"{"result":100,"error":null,"id":"mastercoin-swap"}"#.to_string();
        }
        r#"{"result":null,"error":null,"id":"mastercoin-swap"}"#.to_string()
    });
    let xmr_mock = mock_xmr_node(MoneroNetwork::Stagenet);
    let journal =
        SwapJournal::open(unique_temp_dir("mc-mainnet-gate-restored-btc-funding")).expect("journal");
    let mainnet_id = sha256(b"restored-unfunded-mainnet-btc-swap");
    let signet_id = sha256(b"restored-unfunded-signet-btc-swap");
    journal
        .save(&unfunded_journal_record(
            mainnet_id,
            TaprootNetwork::Mainnet,
            MoneroNetwork::Mainnet,
        ))
        .expect("save unfunded mainnet swap");
    journal
        .save(&unfunded_journal_record(
            signet_id,
            TaprootNetwork::Signet,
            MoneroNetwork::Stagenet,
        ))
        .expect("save unfunded signet swap");
    let mut backend = live_backend(
        Some(BitcoinRpcClient::new(btc_mock.addr.clone())),
        Some(MoneroWalletRpcClient::new(xmr_mock.addr.clone())),
    );
    backend.journal = Some(journal);
    let mut server = MakerSwapServer::start_with_live(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet),
        backend,
    )
    .expect("signet/stagenet maker must start over a mixed journal");
    assert_eq!(server.state.lock().unwrap().active_swap_count(), 2);

    for path in ["/swap/prepare_btc_funding", "/swap/fund_btc"] {
        let resp = post_operator(
            &server.bind_addr,
            path,
            &format!(r#"{{"swap_id":"{}"}}"#, hex::encode(&mainnet_id)),
        );
        assert!(
            resp.contains("403") && resp.contains(REFUSAL),
            "POST {path} for a restored unfunded mainnet swap must 403, got: {resp}"
        );
    }
    assert_eq!(
        sign_calls.load(Ordering::SeqCst),
        0,
        "no funding transaction may be created, signed, or broadcast for the mainnet swap"
    );

    // Positive control: the signet record in the same journal is not
    // refused by the gate. It reaches the BTC RPC signing attempt
    // (and fails there on the mock's empty result), never with 403.
    let resp = post_operator(
        &server.bind_addr,
        "/swap/prepare_btc_funding",
        &format!(r#"{{"swap_id":"{}"}}"#, hex::encode(&signet_id)),
    );
    assert!(
        !resp.contains("403") && !resp.contains(REFUSAL),
        "signet swap funding must pass the per-swap gate, got: {resp}"
    );
    assert!(
        sign_calls.load(Ordering::SeqCst) > 0,
        "signet swap funding must reach the BTC RPC"
    );
    server.stop();
}

#[test]
fn normal_mode_testnet_daemon_refuses_shielded_lock_of_restored_unfunded_mainnet_swap() {
    use mastercoin_shielded::subaddress::ShieldedNetwork;
    use mastercoin_shielded::wallet_daemon::ShieldedWallet;

    // Attack: as above, but through the shielded route. lock_shielded
    // must refuse before provisioning a Monero watch-wallet
    // (generate_from_keys) for the mainnet-leg record.
    let watch_calls = Arc::new(AtomicU64::new(0));
    let watch_calls_bg = watch_calls.clone();
    let stagenet_addr =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &[0x11; 32], &[0x22; 32]);
    let xmr_mock = MockHttpServer::start(move |req| {
        if req.contains(r#""generate_from_keys""#) {
            watch_calls_bg.fetch_add(1, Ordering::SeqCst);
        }
        if req.contains(r#""get_address""#) {
            return format!(
                r#"{{"id":"0","jsonrpc":"2.0","result":{{"address":"{stagenet_addr}"}}}}"#
            );
        }
        r#"{"id":"0","jsonrpc":"2.0","result":{}}"#.to_string()
    });
    let journal = SwapJournal::open(unique_temp_dir("mc-mainnet-gate-restored-shielded-lock"))
        .expect("journal");
    let mainnet_id = sha256(b"restored-unfunded-mainnet-shielded-swap");
    let mut rec = unfunded_journal_record(
        mainnet_id,
        TaprootNetwork::Mainnet,
        MoneroNetwork::Mainnet,
    );
    rec.refund_presig = None;
    // A shielded proposal has no Taproot claim leg and has not locked any
    // shielded funds yet. Keep it unfunded so the per-swap mainnet gate is
    // the check that refuses /swap/lock_shielded.
    rec.agg_internal_claim = false;
    rec.taker_refund_xonly = None;
    journal.save(&rec).expect("save unfunded mainnet shielded swap");

    // Also verify a restored unfunded mainnet record with a non-ShieldedPool
    // effective_asset_mode (L1Omni) still gets 403 Forbidden (not 400 Bad
    // Request) on /swap/lock_shielded, proving funding_refusal runs before
    // mode validation.
    let mainnet_non_shielded_id = sha256(b"restored-unfunded-mainnet-non-shielded-swap");
    let mut rec_non_shielded = unfunded_journal_record(
        mainnet_non_shielded_id,
        TaprootNetwork::Mainnet,
        MoneroNetwork::Mainnet,
    );
    rec_non_shielded.refund_presig = None;
    rec_non_shielded.agg_internal_claim = false;
    rec_non_shielded.taker_refund_xonly = None;
    rec_non_shielded.omni_property = Some(OmniJournalMeta {
        property_id: 31,
        property_amount: 250_00000000,
    });
    journal
        .save(&rec_non_shielded)
        .expect("save unfunded mainnet non-shielded swap");

    let mut backend = live_backend(
        None,
        Some(MoneroWalletRpcClient::new(xmr_mock.addr.clone())),
    );
    backend.journal = Some(journal);
    let wallet = ShieldedWallet::from_seed(&[7u8; 32], "127.0.0.1:1")
        .with_network(ShieldedNetwork::Signet);
    let mut server = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet),
        SwapAssetMode::ShieldedPool {
            pool_addr: "127.0.0.1:1".to_string(),
            asset_id: 31,
            shielded_amount: 123_456,
            refund_epoch_delta: 4,
        },
        Some(backend),
        Some(Arc::new(std::sync::Mutex::new(wallet))),
    )
    .expect("signet/stagenet shielded maker must start over a mixed journal");
    assert_eq!(server.state.lock().unwrap().active_swap_count(), 2);

    let resp = post_operator(
        &server.bind_addr,
        "/swap/lock_shielded",
        &format!(r#"{{"proposal_id":"{}"}}"#, hex::encode(&mainnet_id)),
    );
    assert!(
        resp.contains("403") && resp.contains(REFUSAL),
        "lock_shielded for a restored unfunded mainnet ShieldedPool swap must 403, got: {resp}"
    );
    let resp_non_shielded = post_operator(
        &server.bind_addr,
        "/swap/lock_shielded",
        &format!(
            r#"{{"proposal_id":"{}"}}"#,
            hex::encode(&mainnet_non_shielded_id)
        ),
    );
    assert!(
        resp_non_shielded.contains("403") && resp_non_shielded.contains(REFUSAL),
        "lock_shielded for a restored unfunded mainnet non-shielded swap must 403 before 400, got: {resp_non_shielded}"
    );
    assert_eq!(
        watch_calls.load(Ordering::SeqCst),
        0,
        "no Monero watch-wallet may be provisioned for the mainnet swap"
    );
    server.stop();
}

#[test]
fn shielded_wallet_prepare_dex_swap_refuses_mainnet_before_pool_traffic() {
    use mastercoin_shielded::subaddress::ShieldedNetwork;
    use mastercoin_shielded::wallet_daemon::{ShieldedRecipient, ShieldedWallet};

    // Attack: the public 2-party DEX preparation helpers must refuse
    // on a mainnet-bound wallet (the from_seed default) before any
    // pool request, exactly like lock_adaptor_swap does.
    let mut maker_w = ShieldedWallet::from_seed(&[1u8; 32], "127.0.0.1:1");
    let mut taker_w = ShieldedWallet::from_seed(&[2u8; 32], "127.0.0.1:1");
    let (_, taker_sub) = taker_w.next_receiving_subaddress(0).expect("taker subaddress");
    let counterparty = ShieldedRecipient::Subaddress(taker_sub);

    let err = maker_w
        .prepare_dex_swap_inputs_and_outputs(&counterparty, 0, 100_000, b"dex:test")
        .expect_err("mainnet DEX swap preparation must refuse")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
    assert!(err.contains("shielded wallet network is mainnet"), "unexpected error: {err}");

    let err = maker_w
        .prepare_dex_swap_on_snapshot(
            [0u8; 32],
            &[0],
            1,
            &[],
            &counterparty,
            0,
            100_000,
            b"dex:test",
        )
        .expect_err("mainnet DEX snapshot preparation must refuse")
        .to_string();
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
    assert!(err.contains("shielded wallet network is mainnet"), "unexpected error: {err}");

    // Positive control: a signet wallet passes the gate and fails
    // only on the unreachable pool.
    let mut signet_w = ShieldedWallet::from_seed(&[1u8; 32], "127.0.0.1:1")
        .with_network(ShieldedNetwork::Signet);
    let err = signet_w
        .prepare_dex_swap_inputs_and_outputs(&counterparty, 0, 100_000, b"dex:test")
        .expect_err("unreachable pool must refuse")
        .to_string();
    assert!(!err.contains(REFUSAL), "signet DEX preparation must pass the gate: {err}");
}

#[test]
fn propose_shielded_persists_terms_across_restart_and_refuses_unfunded_in_recovery_only() {
    use mastercoin_shielded::subaddress::ShieldedNetwork;
    use mastercoin_shielded::wallet_daemon::ShieldedWallet;
    use mastercoin_swap::dleq::{generate_adaptor_secret, prove_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS};
    use mastercoin_swap::shielded_leg::ShieldedPoolLeg;
    use mastercoin_swap::daemon::maker_operator_token_hash;
    use std::sync::atomic::AtomicUsize;

    let _ = maker_operator_token_hash;
    let dir = unique_temp_dir("mc-mg-b1-propose-restart");
    let _ = std::fs::create_dir_all(&dir);
    let journal = SwapJournal::open(&dir).expect("open journal");

    let maker_view_sk = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"b1-maker-view-sk")));
    let maker_view_pk = ed_point_to_bytes(ed_mul_g_ct(maker_view_sk));
    let mut cfg = maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet);
    cfg.xmr_view_pk = maker_view_pk;
    cfg.xmr_lock_view_sk_le = Some(maker_view_sk.to_le_bytes());

    let taker_wallet =
        ShieldedWallet::from_seed(&sha256(b"b1-taker-seed"), "127.0.0.1:1")
            .with_network(ShieldedNetwork::Signet);
    let taker_msc1 = taker_wallet
        .address()
        .encode_unified_for_network(ShieldedNetwork::Signet)
        .expect("encode tmsc1");

    let maker_wallet = Arc::new(std::sync::Mutex::new(
        ShieldedWallet::from_seed(&sha256(b"b1-maker-seed"), "127.0.0.1:1")
            .with_network(ShieldedNetwork::Signet),
    ));

    let mut srv1 = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        cfg.clone(),
        SwapAssetMode::ShieldedPool {
            pool_addr: "127.0.0.1:44444".to_string(),
            asset_id: 31,
            shielded_amount: 777_000,
            refund_epoch_delta: 4,
        },
        Some(MakerLiveBackend {
            journal: Some(journal.clone()),
            btc_rpc: None,
            xmr_rpc: None,
            refund_sk: None,
            xmr_view_sk_le: Some(maker_view_sk.to_le_bytes()),
            xmr_claim_dest_address: None,
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_fee_sats: 500,
        }),
        Some(maker_wallet.clone()),
    )
    .expect("start srv1");

    let (secret, _, _) = generate_adaptor_secret();
    let (t_secp, t_ed, proof) =
        prove_cross_curve_dleq(&secret, cfg.context.as_bytes(), DEFAULT_DLEQ_ROUNDS)
            .expect("dleq");
    let proof_bytes =
        mastercoin_swap::daemon::encode_dleq_proof(&proof).expect("encode dleq");
    let propose_body = format!(
        r#"{{"t_secp":"{}","t_ed":"{}","dleq_hex":"{}","taker_msc1_address":"{}"}}"#,
        hex::encode(&t_secp),
        hex::encode(&t_ed),
        hex::encode(&proof_bytes),
        taker_msc1
    );
    let prop_resp = raw_http(
        &srv1.bind_addr,
        &format!(
            "POST /swap/propose_shielded HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{propose_body}",
            srv1.bind_addr,
            propose_body.len()
        ),
    );
    assert!(prop_resp.contains("200 OK"), "propose_shielded failed: {prop_resp}");
    let prop_id_key = r#""proposal_id":""#;
    let pstart = prop_resp.find(prop_id_key).expect("proposal_id") + prop_id_key.len();
    let proposal_id_hex = &prop_resp[pstart..pstart + 64];
    let proposal_id: [u8; 32] = hex::decode(proposal_id_hex).unwrap().try_into().unwrap();
    srv1.stop();

    // Verify journal persisted the proposed terms without faking a locked swap.
    let saved = journal.load(&proposal_id).expect("load proposed record");
    let meta = saved.shielded_swap.expect("shielded_swap metadata persisted");
    assert!(!meta.is_locked(), "proposed-only metadata must NOT report is_locked()");
    assert_eq!(meta.taker_msc1_address, taker_msc1);
    assert_eq!(meta.asset_id, 31);
    assert_eq!(meta.shielded_amount, 777_000);
    assert_eq!(meta.pool_addr, "127.0.0.1:44444");

    // Restart under L1Btc mode in recovery-only: proposed-only shielded swap is treated as unfunded (403).
    let xmr_calls = Arc::new(AtomicUsize::new(0));
    let xmr_calls_bg = xmr_calls.clone();
    let xmr_mock = MockHttpServer::start(move |_| {
        xmr_calls_bg.fetch_add(1, Ordering::SeqCst);
        r#"{"jsonrpc":"2.0","id":"0","result":{"height":100}}"#.to_string()
    });
    let mut cfg2 = maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet);
    cfg2.xmr_view_pk = maker_view_pk;
    cfg2.xmr_lock_view_sk_le = None;
    let mut srv_rec = MakerSwapServer::start_recovery_only(
        "127.0.0.1:0",
        cfg2,
        SwapAssetMode::L1Btc,
        Some(MakerLiveBackend {
            journal: Some(journal.clone()),
            btc_rpc: None,
            xmr_rpc: Some(MoneroWalletRpcClient::new(xmr_mock.addr.clone())),
            refund_sk: None,
            xmr_view_sk_le: None,
            xmr_claim_dest_address: None,
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_fee_sats: 500,
        }),
        None,
    )
    .expect("start recovery srv");
    let lock_resp = post_operator(
        &srv_rec.bind_addr,
        "/swap/lock_shielded",
        &format!(r#"{{"proposal_id":"{proposal_id_hex}"}}"#),
    );
    assert!(
        lock_resp.contains("403 Forbidden") && lock_resp.contains(REFUSAL),
        "recovery-only must refuse locking restored proposed-only shielded swap: {lock_resp}"
    );
    assert_eq!(xmr_calls.load(Ordering::SeqCst), 0);
    srv_rec.stop();

    // Restart normally under L1Btc mode (different daemon default) with a shielded wallet:
    // per-swap terms win so lock_shielded proceeds past mode validation and taker_msc1 check
    // (failing only on the unreachable XMR RPC / watch-wallet provisioning, NOT missing mode/address).
    let mut cfg3 = maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet);
    cfg3.xmr_view_pk = maker_view_pk;
    cfg3.xmr_lock_view_sk_le = None;
    let mut srv_norm = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        cfg3,
        SwapAssetMode::L1Btc,
        Some(MakerLiveBackend {
            journal: Some(journal),
            btc_rpc: None,
            xmr_rpc: None,
            refund_sk: None,
            xmr_view_sk_le: None,
            xmr_claim_dest_address: None,
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_fee_sats: 500,
        }),
        Some(maker_wallet),
    )
    .expect("start normal srv under L1Btc");
    let lock_norm = post_operator(
        &srv_norm.bind_addr,
        "/swap/lock_shielded",
        &format!(r#"{{"proposal_id":"{proposal_id_hex}"}}"#),
    );
    assert!(
        !lock_norm.contains("not in shielded swap mode")
            && !lock_norm.contains("already locked")
            && !lock_norm.contains("missing taker"),
        "restored proposed shielded terms must win over L1Btc default mode: {lock_norm}"
    );
    srv_norm.stop();
    let _ = ShieldedPoolLeg::fetch_trusted_pool_id;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn settle_shielded_missing_xmr_config_fails_closed_retains_secret_and_retries() {
    let dir = unique_temp_dir("mc-mg-b2-settle-shielded");
    let _ = std::fs::create_dir_all(&dir);
    let journal = SwapJournal::open(&dir).expect("open journal");

    let swap_id = sha256(b"b2-settle-shielded-swap");
    let mut rec = shielded_journal_record(swap_id);
    rec.btc_network = TaprootNetwork::Signet;
    rec.xmr_network = MoneroNetwork::Stagenet;
    rec.phase = SwapPhase::XmrFunded;
    rec.xmr_claim_dest_address = None;
    use mastercoin_swap::dleq::generate_adaptor_secret;
    use mastercoin_swap::monero_leg::{combine_monero_spend_keys, monero_public_from_secret_le};
    let (b2_secret, b2_t_secp, b2_t_ed) = generate_adaptor_secret();
    let saved_secret = b2_secret.to_secp_scalar().to_be_bytes();
    let maker_share_le = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"b2-maker-xmr-share"))).to_le_bytes();
    let combined_le = combine_monero_spend_keys(Some(&maker_share_le), &saved_secret).expect("combine");
    rec.secrets.xmr_spend_share_le = Some(maker_share_le);
    rec.xmr_lock_spend_pk = monero_public_from_secret_le(&combined_le);
    rec.t_secp = b2_t_secp;
    rec.t_ed = b2_t_ed;
    rec.secrets.adaptor_secret_be = Some(saved_secret);
    rec.xmr_sweep_txid = None;
    let view_sk = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"b2-view-sk")));
    let view_sk_le = view_sk.to_le_bytes();
    let view_pk = ed_point_to_bytes(ed_mul_g_ct(view_sk));
    rec.secrets.xmr_view_sk_le = Some(view_sk_le);
    rec.xmr_lock_view_pk = view_pk;
    rec.xmr_lock_address = encode_monero_standard_address(
        MoneroNetwork::Stagenet,
        &rec.xmr_lock_spend_pk,
        &view_pk,
    );
    let dest_addr =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &[0x21u8; 32], &[0x22u8; 32]);
    let lock_addr = rec.xmr_lock_address.clone();
    journal.save(&rec).expect("save rec");

    let xmr_mock = MockHttpServer::start(move |req| {
        if req.contains(r#""method":"generate_from_keys""#) || req.contains(r#""method":"open_wallet""#) {
            format!(r#"{{"jsonrpc":"2.0","id":"0","result":{{"address":"{lock_addr}","info":"ok"}}}}"#)
        } else if req.contains(r#""method":"refresh""#) {
            r#"{"jsonrpc":"2.0","id":"0","result":{"blocks_fetched":1}}"#.to_string()
        } else if req.contains(r#""method":"sweep_all""#) {
            format!(r#"{{"jsonrpc":"2.0","id":"0","result":{{"tx_hash_list":["{}"]}}}}"#, "f".repeat(64))
        } else if req.contains(r#""method":"get_transfers""#) {
            format!(
                r#"{{"jsonrpc":"2.0","id":"0","result":{{"in":[{{"txid":"{}","amount":100000000000,"confirmations":12,"address":"{lock_addr}","unlock_time":0,"locked":false,"double_spend_seen":false}}]}}}}"#,
                "a".repeat(64)
            )
        } else {
            r#"{"jsonrpc":"2.0","id":"0","result":{"height":100}}"#.to_string()
        }
    });

    // 1. Missing xmr_claim_dest_address -> 503, claimed == false, adaptor_secret_be retained.
    let mut srv1 = MakerSwapServer::start_recovery_only(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet),
        SwapAssetMode::L1Btc,
        Some(MakerLiveBackend {
            journal: Some(journal.clone()),
            btc_rpc: None,
            xmr_rpc: Some(MoneroWalletRpcClient::new(xmr_mock.addr.clone())),
            refund_sk: None,
            xmr_view_sk_le: Some(view_sk_le),
            xmr_claim_dest_address: None,
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_fee_sats: 500,
        }),
        None,
    )
    .expect("start srv1");
    let resp1 = post_operator(
        &srv1.bind_addr,
        "/swap/settle_shielded",
        &format!(r#"{{"proposal_id":"{}"}}"#, hex::encode(&swap_id)),
    );
    assert!(resp1.contains("503 Service Unavailable"), "missing xmr_claim_dest must 503: {resp1}");
    assert!(!srv1.state.lock().unwrap().is_claimed(&swap_id), "must not mark claimed when xmr_claim_dest missing");
    let after1 = journal.load(&swap_id).expect("reload after1");
    assert_eq!(after1.phase, SwapPhase::BtcClaimed);
    assert_eq!(after1.secrets.adaptor_secret_be, Some(saved_secret));
    srv1.stop();

    // 2. Missing xmr_rpc -> 503, claimed == false, adaptor_secret_be retained.
    let mut srv2 = MakerSwapServer::start_recovery_only(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet),
        SwapAssetMode::L1Btc,
        Some(MakerLiveBackend {
            journal: Some(journal.clone()),
            btc_rpc: None,
            xmr_rpc: None,
            refund_sk: None,
            xmr_view_sk_le: Some(view_sk_le),
            xmr_claim_dest_address: Some(dest_addr.clone()),
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_fee_sats: 500,
        }),
        None,
    )
    .expect("start srv2");
    let resp2 = post_operator(
        &srv2.bind_addr,
        "/swap/settle_shielded",
        &format!(r#"{{"proposal_id":"{}"}}"#, hex::encode(&swap_id)),
    );
    assert!(resp2.contains("503 Service Unavailable"), "missing xmr_rpc must 503: {resp2}");
    assert!(!srv2.state.lock().unwrap().is_claimed(&swap_id), "must not mark claimed when xmr_rpc missing");
    assert_eq!(
        journal.load(&swap_id).unwrap().secrets.adaptor_secret_be,
        Some(saved_secret)
    );
    srv2.stop();

    // 3. Retry with BOTH xmr_rpc and xmr_claim_dest_address -> 200 + XmrSwept + secret scrubbed.
    let mut srv3 = MakerSwapServer::start_recovery_only(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet),
        SwapAssetMode::L1Btc,
        Some(MakerLiveBackend {
            journal: Some(journal.clone()),
            btc_rpc: None,
            xmr_rpc: Some(MoneroWalletRpcClient::new(xmr_mock.addr.clone())),
            refund_sk: None,
            xmr_view_sk_le: Some(view_sk_le),
            xmr_claim_dest_address: Some(dest_addr),
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_fee_sats: 500,
        }),
        None,
    )
    .expect("start srv3");
    let resp3 = post_operator(
        &srv3.bind_addr,
        "/swap/settle_shielded",
        &format!(r#"{{"proposal_id":"{}"}}"#, hex::encode(&swap_id)),
    );
    assert!(
        resp3.contains("200 OK") && resp3.contains(&"f".repeat(64)),
        "retry with full config must sweep and return 200: {resp3}"
    );
    assert!(srv3.state.lock().unwrap().is_claimed(&swap_id));
    let done = journal.load(&swap_id).expect("load final");
    assert_eq!(done.phase, SwapPhase::XmrSwept);
    assert_eq!(done.secrets.adaptor_secret_be, None);
    srv3.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_maker_serve_recovery_only_handles_missing_btc_refund_key_and_isolates_payouts() {
    use std::sync::atomic::AtomicUsize;

    let dir = unique_temp_dir("mc-mg-b3-cli-recovery");
    let _ = std::fs::create_dir_all(&dir);
    let journal = SwapJournal::open(&dir).expect("open journal");
    let dest_a =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &[0x41u8; 32], &[0x42u8; 32]);

    // Swap 1: funded shielded swap with NO BTC refund key and payout dest_a.
    let swap1_id = [0x01u8; 32];
    let mut s1 = shielded_journal_record(swap1_id);
    s1.btc_network = TaprootNetwork::Signet;
    s1.xmr_network = MoneroNetwork::Stagenet;
    s1.secrets.btc_refund_sk_be = None;
    s1.xmr_claim_dest_address = Some(dest_a.clone());
    journal.save(&s1).expect("save s1");

    // Swap 2: funded BTC swap with a valid adaptor presig + completed BIP-340 claim signature
    // and NO xmr_claim_dest_address of its own.
    use mastercoin_swap::dleq::generate_adaptor_secret;
    use mastercoin_swap::secp340::{
        bip340_adaptor_complete, bip340_adaptor_presign, tapleaf_hash, taproot_tweak_seckey,
    };
    let swap2_id = [0x02u8; 32];
    let s2_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"b3-s2-internal"));
    let s2_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"b3-s2-refund"));
    let s2_desc = TaprootLockDescriptor::derive(
        TaprootNetwork::Signet,
        mul_g_ct(s2_internal_sk).x_only_bytes(),
        mul_g_ct(s2_refund_sk).x_only_bytes(),
        144,
    )
    .expect("s2 desc");
    let s2_leaf = tapleaf_hash(&s2_desc.refund_script);
    let (s2_q_sk, _) = taproot_tweak_seckey(s2_internal_sk, Some(&s2_leaf)).expect("tweak");
    let (s2_secret, s2_t_secp, s2_t_ed) = generate_adaptor_secret();
    let s2_sighash = sha256(b"b3-swap2-sighash");
    let s2_presig = bip340_adaptor_presign(
        s2_q_sk,
        mul_g_ct(s2_secret.to_secp_scalar()),
        &s2_sighash,
        &sha256(b"b3-aux"),
    )
    .expect("s2 presig");
    let s2_sig = bip340_adaptor_complete(
        &s2_presig,
        s2_secret.to_secp_scalar(),
        mul_g_ct(s2_secret.to_secp_scalar()),
    )
    .expect("s2 sig");
    let s2_view_sk = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"b3-s2-view-sk")));
    let s2_view_pk = ed_point_to_bytes(ed_mul_g_ct(s2_view_sk));
    let mut s2 = claim_issued_btc_record(swap2_id, p2tr_spk(0xbb));
    s2.btc_network = TaprootNetwork::Signet;
    s2.xmr_network = MoneroNetwork::Stagenet;
    s2.agg_internal_claim = false;
    s2.btc_internal_xonly = mul_g_ct(s2_internal_sk).x_only_bytes();
    s2.btc_refund_xonly = mul_g_ct(s2_refund_sk).x_only_bytes();
    s2.btc_output_xonly = s2_desc.output_xonly;
    s2.btc_p2tr_address = s2_desc.address.clone();
    s2.claim_sighash = s2_sighash;
    s2.t_secp = s2_t_secp;
    s2.t_ed = s2_t_ed;
    s2.presig = Some(s2_presig);
    s2.secrets.btc_internal_sk_be = Some(s2_internal_sk.to_be_bytes());
    s2.secrets.btc_refund_sk_be = Some(s2_refund_sk.to_be_bytes());
    s2.secrets.xmr_view_sk_le = Some(s2_view_sk.to_le_bytes());
    s2.xmr_lock_view_pk = s2_view_pk;
    s2.xmr_lock_address =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &s2.xmr_lock_spend_pk, &s2_view_pk);
    s2.phase = SwapPhase::XmrFunded;
    s2.xmr_claim_dest_address = None;
    journal.save(&s2).expect("save s2");

    let token_path = dir.join("op.tok");
    std::fs::write(&token_path, OPERATOR_TOKEN).expect("write token");

    let sweep_calls = Arc::new(AtomicUsize::new(0));
    let sweep_calls_bg = sweep_calls.clone();
    let xmr_mock = MockHttpServer::start(move |req| {
        if req.contains(r#""method":"sweep_all""#) {
            sweep_calls_bg.fetch_add(1, Ordering::SeqCst);
        }
        r#"{"jsonrpc":"2.0","id":"0","result":{"height":100}}"#.to_string()
    });

    let probe = TcpListener::bind("127.0.0.1:0").expect("pick port");
    let bind_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let bin = env!("CARGO_BIN_EXE_mastercoin-swap");
    let mut child = Command::new(bin)
        .args([
            "maker-serve",
            "--recovery-only",
            "--journal-dir",
            dir.to_str().unwrap(),
            "--bind",
            &bind_addr,
            "--operator-token-file",
            token_path.to_str().unwrap(),
            "--xmr-rpc",
            &xmr_mock.addr,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn maker-serve --recovery-only");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            let out = child.wait_with_output().unwrap();
            panic!(
                "maker-serve --recovery-only exited early ({status}): stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if TcpStream::connect(&bind_addr).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "maker-serve --recovery-only never bound {bind_addr}");

    // Swap 2 has no xmr_claim_dest_address of its own; Swap 1's dest_a must NOT leak onto it.
    let resp = post_operator(
        &bind_addr,
        "/swap/settle",
        &format!(
            r#"{{"swap_id":"{}","bip340_sig":"{}"}}"#,
            hex::encode(&swap2_id),
            hex::encode(&s2_sig)
        ),
    );
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        resp.contains("503 Service Unavailable"),
        "swap2 settle without its own xmr_claim_dest must 503 (no dest_a bleed): {resp}"
    );
    assert_eq!(
        sweep_calls.load(Ordering::SeqCst),
        0,
        "dest_a from swap1 must never trigger a sweep for swap2"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn evm_adapter_refuses_connected_mainnet_rpc_despite_testnet_chain_config() {
    use mastercoin_swap::adapter::evm::{EvmAdapter, EvmLockHandle, EvmLockParams};
    use mastercoin_swap::adapter::CounterpartySettlementAdapter;

    let rpc = MockHttpServer::start(|req| {
        if req.contains("eth_chainId") {
            r#"{"jsonrpc":"2.0","id":1,"result":"0xa4b1"}"#.to_string() // Arbitrum One (mainnet)
        } else {
            r#"{"jsonrpc":"2.0","id":1,"result":"0x6000"}"#.to_string()
        }
    });
    let adapter = EvmAdapter::new(421614, format!("http://{}", rpc.addr), [7u8; 20])
        .expect("testnet adapter constructs")
        .with_signer_sk(Scalar::from_be_bytes_mod_n(&sha256(b"mg-evm-signer")));
    let params = EvmLockParams {
        chain_id: 421614,
        escrow: [7u8; 20],
        asset: [0u8; 20],
        amount_atomic: 1_000_000,
        monero_network: MoneroNetwork::Stagenet,
        xmr_amount_piconero: 1,
        depositor: hex::decode("c0925c3b174bd53e1d2c0c5070dac9b28fb008f0").unwrap().try_into().unwrap(),
        recipient: [2u8; 20],
        claim_commitment: [3u8; 20],
        refund_commitment: [4u8; 20],
        t0: 1_700_000_000,
        t1: 1_700_100_000,
        quote_nonce: [5u8; 32],
    };
    let err1 = adapter
        .fund_counterparty_lock(&params)
        .expect_err("must refuse connected Arbitrum One mainnet RPC")
        .to_string();
    assert!(err1.contains(REFUSAL), "unexpected fund error: {err1}");

    let handle = EvmLockHandle {
        swap_id: [0xaa; 32],
        nonce: 0,
        lock_tx_hash: "0x01".into(),
        lock_block: 1,
    };
    let err2 = adapter
        .signal_xmr_locked_ready(&params, &handle)
        .expect_err("signal_ready must refuse connected mainnet RPC")
        .to_string();
    assert!(err2.contains(REFUSAL), "unexpected signal_ready error: {err2}");
}

#[test]
fn solana_adapter_refuses_connected_mainnet_rpc_despite_devnet_cluster_config() {
    use mastercoin_swap::adapter::solana::{
        SolanaAdapter, SolanaCluster, SolanaLockHandle, SolanaLockParams,
    };
    use mastercoin_swap::adapter::CounterpartySettlementAdapter;

    let rpc = MockHttpServer::start(|req| {
        if req.contains("getGenesisHash") {
            r#"{"jsonrpc":"2.0","id":1,"result":"5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"}"#.to_string()
        } else {
            r#"{"jsonrpc":"2.0","id":1,"result":1}"#.to_string()
        }
    });
    let adapter = SolanaAdapter::new(
        SolanaCluster::Devnet,
        format!("http://{}", rpc.addr),
        [9u8; 32],
    );
    let params = SolanaLockParams {
        cluster: SolanaCluster::Devnet,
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
    let err1 = adapter
        .fund_counterparty_lock(&params)
        .expect_err("must refuse connected Solana MainnetBeta genesis hash")
        .to_string();
    assert!(err1.contains(REFUSAL), "unexpected fund error: {err1}");

    let handle = SolanaLockHandle {
        swap_id: [0xbb; 32],
        escrow_pda: [0xcc; 32],
        lock_signature: "sig".into(),
        lock_slot: 1,
    };
    let err2 = adapter
        .signal_xmr_locked_ready(&params, &handle)
        .expect_err("signal_ready must refuse connected Solana MainnetBeta genesis hash")
        .to_string();
    assert!(err2.contains(REFUSAL), "unexpected signal_ready error: {err2}");
}

#[test]
fn shielded_pool_leg_refuses_mainnet_unknown_address_and_mainnet_wallet() {
    use mastercoin_shielded::subaddress::ShieldedNetwork;
    use mastercoin_shielded::wallet_daemon::ShieldedWallet;
    use mastercoin_swap::shielded_leg::ShieldedPoolLeg;
    use mastercoin_swap::swap_leg::SwapLeg;
    use std::sync::atomic::AtomicUsize;

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_bg = calls.clone();
    let pool = MockHttpServer::start(move |_| {
        calls_bg.fetch_add(1, Ordering::SeqCst);
        "{}".to_string()
    });

    let signet_wallet = Arc::new(std::sync::Mutex::new(
        ShieldedWallet::from_seed(&sha256(b"mg-s-w"), pool.addr.clone())
            .with_network(ShieldedNetwork::Signet),
    ));
    let signet_addr = signet_wallet
        .lock()
        .unwrap()
        .address()
        .encode_unified_for_network(ShieldedNetwork::Signet)
        .unwrap();
    let mainnet_wallet = Arc::new(std::sync::Mutex::new(
        ShieldedWallet::from_seed(&sha256(b"mg-m-w"), pool.addr.clone())
            .with_network(ShieldedNetwork::Mainnet),
    ));
    let mainnet_addr = mainnet_wallet.lock().unwrap().address().encode_unified().unwrap();

    for (label, addr, w_opt) in [
        ("mainnet taker addr", mainnet_addr, Some(signet_wallet.clone())),
        ("unknown taker addr", "bogus1qqqq".to_string(), Some(signet_wallet)),
        ("mainnet maker wallet", signet_addr, Some(mainnet_wallet)),
    ] {
        let leg = ShieldedPoolLeg {
            pool_addr: pool.addr.clone(),
            expected_pool_id: [1u8; 32],
            socks5_proxy: None,
            swap_id: [2u8; 32],
            asset_id: 31,
            expected_amount: 1000,
            t_secp: valid_compressed(b"mg-sh-t"),
            expected_t_ed: None,
            taker_msc1_address: addr,
            taker_wallet: None,
            maker_wallet: w_opt,
        };
        assert!(
            leg.lock_address().unwrap_err().to_string().contains(REFUSAL),
            "{label}: lock_address must refuse with mainnet gate"
        );
        assert!(
            leg.verify_lock(1000).unwrap_err().to_string().contains(REFUSAL),
            "{label}: verify_lock must refuse with mainnet gate"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no pool traffic allowed");
}

#[test]
fn recovery_only_persist_does_not_bleed_btc_refund_sk_across_swaps() {
    use mastercoin_swap::dleq::generate_adaptor_secret;
    use mastercoin_swap::secp340::{
        bip340_adaptor_complete, bip340_adaptor_presign, tapleaf_hash, taproot_tweak_seckey,
    };

    let dir = unique_temp_dir("mc-mg-d1-refund-sk-bleed");
    let _ = std::fs::create_dir_all(&dir);
    let journal = SwapJournal::open(&dir).expect("open journal");

    // Swap 1 carries refund key r1_sk; Swap 2 carries refund pubkey for r2_sk with no persisted secret.
    let s1_id = [0x11u8; 32];
    let s1_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"d1-s1-internal"));
    let r1_sk = Scalar::from_be_bytes_mod_n(&sha256(b"d1-s1-refund-sk"));
    let mut s1 = claim_issued_btc_record(s1_id, p2tr_spk(0x11));
    s1.btc_network = TaprootNetwork::Signet;
    s1.xmr_network = MoneroNetwork::Stagenet;
    s1.btc_internal_xonly = mul_g_ct(s1_internal_sk).x_only_bytes();
    s1.btc_refund_xonly = mul_g_ct(r1_sk).x_only_bytes();
    s1.secrets.btc_internal_sk_be = Some(s1_internal_sk.to_be_bytes());
    s1.secrets.btc_refund_sk_be = Some(r1_sk.to_be_bytes());
    journal.save(&s1).expect("save s1");

    let s2_id = [0x22u8; 32];
    let s2_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"d1-s2-internal"));
    let r2_sk = Scalar::from_be_bytes_mod_n(&sha256(b"d1-s2-refund-sk"));
    let s2_desc = TaprootLockDescriptor::derive(
        TaprootNetwork::Signet,
        mul_g_ct(s2_internal_sk).x_only_bytes(),
        mul_g_ct(r2_sk).x_only_bytes(),
        144,
    )
    .expect("s2 desc");
    let s2_leaf = tapleaf_hash(&s2_desc.refund_script);
    let (s2_q_sk, _) = taproot_tweak_seckey(s2_internal_sk, Some(&s2_leaf)).expect("tweak");
    let (s2_secret, s2_t_secp, s2_t_ed) = generate_adaptor_secret();
    let s2_sighash = sha256(b"d1-s2-sighash");
    let s2_presig = bip340_adaptor_presign(
        s2_q_sk,
        mul_g_ct(s2_secret.to_secp_scalar()),
        &s2_sighash,
        &sha256(b"d1-s2-aux"),
    )
    .expect("s2 presig");
    let s2_sig = bip340_adaptor_complete(
        &s2_presig,
        s2_secret.to_secp_scalar(),
        mul_g_ct(s2_secret.to_secp_scalar()),
    )
    .expect("s2 sig");
    let mut s2 = claim_issued_btc_record(s2_id, p2tr_spk(0x22));
    s2.btc_network = TaprootNetwork::Signet;
    s2.xmr_network = MoneroNetwork::Stagenet;
    s2.agg_internal_claim = false;
    s2.btc_internal_xonly = mul_g_ct(s2_internal_sk).x_only_bytes();
    s2.btc_refund_xonly = mul_g_ct(r2_sk).x_only_bytes();
    s2.btc_output_xonly = s2_desc.output_xonly;
    s2.btc_p2tr_address = s2_desc.address.clone();
    s2.claim_sighash = s2_sighash;
    s2.t_secp = s2_t_secp;
    s2.t_ed = s2_t_ed;
    s2.presig = Some(s2_presig);
    s2.secrets.btc_internal_sk_be = Some(s2_internal_sk.to_be_bytes());
    s2.secrets.btc_refund_sk_be = None;
    s2.phase = SwapPhase::XmrFunded;
    s2.xmr_claim_dest_address = None;
    journal.save(&s2).expect("save s2");

    // (a) Direct persist_record guard: even when live.refund_sk holds r1_sk, settling s2 must NOT
    //     stamp r1_sk onto s2's journal record.
    let mut srv = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet),
        SwapAssetMode::L1Btc,
        Some(MakerLiveBackend {
            journal: Some(journal.clone()),
            btc_rpc: None,
            xmr_rpc: None,
            refund_sk: Some(r1_sk),
            xmr_view_sk_le: None,
            xmr_claim_dest_address: None,
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_fee_sats: 500,
        }),
        None,
    )
    .expect("start srv");
    let settle_resp = post_operator(
        &srv.bind_addr,
        "/swap/settle",
        &format!(
            r#"{{"swap_id":"{}","bip340_sig":"{}"}}"#,
            hex::encode(&s2_id),
            hex::encode(&s2_sig)
        ),
    );
    srv.stop();
    assert!(
        settle_resp.contains("200 OK"),
        "settle without xmr_rpc must persist BtcClaimed and return 200 OK: {settle_resp}"
    );
    let s2_after = journal.load(&s2_id).expect("reload s2");
    assert_eq!(s2_after.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        s2_after.secrets.btc_refund_sk_be, None,
        "mismatched live.refund_sk (r1_sk) must never bleed onto s2"
    );

    // (b) CLI maker-serve --recovery-only must likewise never promote r1_sk onto s2.
    journal.save(&s2).expect("reset s2 before cli recovery-only");
    let token_path = dir.join("op.tok");
    std::fs::write(&token_path, OPERATOR_TOKEN).expect("write token");
    let probe = TcpListener::bind("127.0.0.1:0").expect("pick port");
    let bind_addr = probe.local_addr().unwrap().to_string();
    drop(probe);
    let mut child = Command::new(env!("CARGO_BIN_EXE_mastercoin-swap"))
        .args([
            "maker-serve",
            "--recovery-only",
            "--journal-dir",
            dir.to_str().unwrap(),
            "--bind",
            &bind_addr,
            "--operator-token-file",
            token_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn maker-serve --recovery-only");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            let out = child.wait_with_output().unwrap();
            panic!(
                "maker-serve --recovery-only exited early ({status}): {} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if TcpStream::connect(&bind_addr).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "maker-serve --recovery-only never bound {bind_addr}");
    let cli_resp = post_operator(
        &bind_addr,
        "/swap/settle",
        &format!(
            r#"{{"swap_id":"{}","bip340_sig":"{}"}}"#,
            hex::encode(&s2_id),
            hex::encode(&s2_sig)
        ),
    );
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        cli_resp.contains("503 Service Unavailable"),
        "recovery-only settle without xmr_rpc must return 503 Service Unavailable: {cli_resp}"
    );
    let s2_cli_after = journal.load(&s2_id).expect("reload s2 after cli");
    assert_eq!(s2_cli_after.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        s2_cli_after.secrets.btc_refund_sk_be, None,
        "recovery-only CLI must never bleed s1's refund key onto s2"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn resume_swap_from_journal_shielded_refuses_unlocked_and_reuses_persisted_secret() {
    use mastercoin_swap::dleq::generate_adaptor_secret;
    use mastercoin_swap::live::resume_swap_from_journal;
    use mastercoin_swap::monero_leg::{combine_monero_spend_keys, monero_public_from_secret_le};
    use std::sync::atomic::AtomicUsize;

    let dir = unique_temp_dir("mc-mg-d2-shielded-resume");
    let _ = std::fs::create_dir_all(&dir);
    let journal = SwapJournal::open(&dir).expect("open journal");
    let btc_rpc = BitcoinRpcClient::new("127.0.0.1:1");

    // (a) Unlocked shielded proposal (!is_locked()) must fail closed for both claim & refund resume.
    let unlocked_id = sha256(b"d2-unlocked-shielded");
    let mut unlocked = shielded_journal_record(unlocked_id);
    unlocked.btc_network = TaprootNetwork::Signet;
    unlocked.xmr_network = MoneroNetwork::Stagenet;
    unlocked.phase = SwapPhase::Proposed;
    unlocked.shielded_swap = Some(ShieldedJournalMeta {
        pool_addr: "127.0.0.1:1".to_string(),
        expected_pool_id: [0u8; 32],
        shielded_swap_id: [0u8; 32],
        asset_id: 31,
        shielded_amount: 500_000,
        refund_epoch: 5,
        taker_msc1_address: "smsc1unlocked".to_string(),
    });
    journal.save(&unlocked).expect("save unlocked");
    for force_refund in [false, true] {
        let err = resume_swap_from_journal(
            &journal,
            &unlocked_id,
            &btc_rpc,
            None,
            force_refund,
            Duration::from_millis(10),
            Duration::from_millis(50),
        )
        .expect_err("unlocked shielded proposal must refuse resume")
        .to_string();
        assert!(
            err.contains("only proposed"),
            "unexpected error for unlocked shielded resume (force_refund={force_refund}): {err}"
        );
    }

    // (b) Locked BtcClaimed shielded record with persisted valid adaptor_secret_be sweeps XMR
    //     directly even when pool_addr is unreachable (127.0.0.1:1).
    let locked_id = sha256(b"d2-locked-shielded");
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let secret_be = secret.to_secp_scalar().to_be_bytes();
    let maker_share_le =
        ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"d2-maker-xmr-share"))).to_le_bytes();
    let combined_le =
        combine_monero_spend_keys(Some(&maker_share_le), &secret_be).expect("combine");
    let lock_spend_pk = monero_public_from_secret_le(&combined_le);
    let view_sk = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"d2-view-sk")));
    let view_sk_le = view_sk.to_le_bytes();
    let view_pk = ed_point_to_bytes(ed_mul_g_ct(view_sk));
    let lock_addr =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &lock_spend_pk, &view_pk);
    let dest_addr =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &[0x51u8; 32], &[0x52u8; 32]);

    let mut locked = shielded_journal_record(locked_id);
    locked.btc_network = TaprootNetwork::Signet;
    locked.xmr_network = MoneroNetwork::Stagenet;
    locked.phase = SwapPhase::BtcClaimed;
    locked.t_secp = t_secp;
    locked.t_ed = t_ed;
    locked.secrets.adaptor_secret_be = Some(secret_be);
    locked.secrets.xmr_spend_share_le = Some(maker_share_le);
    locked.secrets.xmr_view_sk_le = Some(view_sk_le);
    locked.xmr_lock_spend_pk = lock_spend_pk;
    locked.xmr_lock_view_pk = view_pk;
    locked.xmr_lock_address = lock_addr.clone();
    locked.xmr_claim_dest_address = Some(dest_addr);
    journal.save(&locked).expect("save locked");

    let sweep_calls = Arc::new(AtomicUsize::new(0));
    let sweep_calls_bg = sweep_calls.clone();
    let xmr_mock = MockHttpServer::start(move |req| {
        if req.contains(r#""method":"generate_from_keys""#)
            || req.contains(r#""method":"open_wallet""#)
        {
            format!(
                r#"{{"jsonrpc":"2.0","id":"0","result":{{"address":"{lock_addr}","info":"ok"}}}}"#
            )
        } else if req.contains(r#""method":"refresh""#) {
            r#"{"jsonrpc":"2.0","id":"0","result":{"blocks_fetched":1}}"#.to_string()
        } else if req.contains(r#""method":"get_balance""#) {
            r#"{"jsonrpc":"2.0","id":"0","result":{"balance":100000000000,"unlocked_balance":100000000000}}"#.to_string()
        } else if req.contains(r#""method":"sweep_all""#) {
            sweep_calls_bg.fetch_add(1, Ordering::SeqCst);
            format!(
                r#"{{"jsonrpc":"2.0","id":"0","result":{{"tx_hash_list":["{}"]}}}}"#,
                "e".repeat(64)
            )
        } else if req.contains(r#""method":"get_transfers""#) {
            format!(
                r#"{{"jsonrpc":"2.0","id":"0","result":{{"in":[{{"txid":"{}","amount":100000000000,"confirmations":12,"address":"{lock_addr}","unlock_time":0,"locked":false,"double_spend_seen":false}}]}}}}"#,
                "b".repeat(64)
            )
        } else {
            r#"{"jsonrpc":"2.0","id":"0","result":{"height":100}}"#.to_string()
        }
    });
    let xmr_rpc = MoneroWalletRpcClient::new(xmr_mock.addr.clone());
    let done = resume_swap_from_journal(
        &journal,
        &locked_id,
        &btc_rpc,
        Some(&xmr_rpc),
        false,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .expect("resume locked shielded swap from persisted adaptor_secret_be");
    assert_eq!(done.phase, SwapPhase::XmrSwept);
    assert_eq!(done.secrets.adaptor_secret_be, None);
    assert_eq!(sweep_calls.load(Ordering::SeqCst), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unlocked_shielded_proposals_do_not_collide_on_zero_swap_id_token_hash() {
    use mastercoin_swap::daemon::maker_participant_token_hash;

    let dir = unique_temp_dir("mc-mg-d3-zero-alias-tok");
    let _ = std::fs::create_dir_all(&dir);
    let journal = SwapJournal::open(&dir).expect("open journal");

    let tok1 = "11".repeat(32);
    let tok2 = "22".repeat(32);
    let p1_id = sha256(b"d3-unlocked-p1");
    let p2_id = sha256(b"d3-unlocked-p2");
    for (id, tok_hex) in [(p1_id, &tok1), (p2_id, &tok2)] {
        let mut rec = shielded_journal_record(id);
        rec.btc_network = TaprootNetwork::Signet;
        rec.xmr_network = MoneroNetwork::Stagenet;
        rec.phase = SwapPhase::Proposed;
        rec.t_secp = valid_compressed(if id == p1_id { b"d3-t1" } else { b"d3-t2" });
        rec.participant_token_hash = maker_participant_token_hash(tok_hex);
        rec.shielded_swap = Some(ShieldedJournalMeta {
            pool_addr: "127.0.0.1:44444".to_string(),
            expected_pool_id: [0u8; 32],
            shielded_swap_id: [0u8; 32],
            asset_id: 31,
            shielded_amount: 500_000,
            refund_epoch: 6,
            taker_msc1_address: "smsc1alias".to_string(),
        });
        journal.save(&rec).expect("save unlocked proposal");
    }

    let mut srv = MakerSwapServer::start_recovery_only(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet),
        SwapAssetMode::L1Btc,
        Some(MakerLiveBackend {
            journal: Some(journal),
            btc_rpc: None,
            xmr_rpc: None,
            refund_sk: None,
            xmr_view_sk_le: None,
            xmr_claim_dest_address: None,
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_fee_sats: 500,
        }),
        None,
    )
    .expect("start srv");
    let post_tok = |path: &str, tok: &str, body: &str| {
        raw_http(
            &srv.bind_addr,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {tok}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                srv.bind_addr,
                body.len()
            ),
        )
    };

    let p1_body = format!(r#"{{"proposal_id":"{}"}}"#, hex::encode(&p1_id));
    let p2_body = format!(r#"{{"proposal_id":"{}"}}"#, hex::encode(&p2_id));
    let zero_body = format!(r#"{{"swap_id":"{}"}}"#, "00".repeat(32));

    assert!(
        !post_tok("/swap/lock_shielded", &tok1, &p1_body).contains("401"),
        "p1 must accept its own participant token"
    );
    assert!(
        post_tok("/swap/lock_shielded", &tok2, &p1_body).contains("401"),
        "p1 must reject p2's participant token"
    );
    assert!(
        !post_tok("/swap/lock_shielded", &tok2, &p2_body).contains("401"),
        "p2 must accept its own participant token"
    );
    assert!(
        post_tok("/swap/lock_shielded", &tok1, &p2_body).contains("401"),
        "p2 must reject p1's participant token"
    );
    assert!(
        post_tok("/swap/settle_shielded", &tok1, &zero_body).contains("401"),
        "zero placeholder swap_id must not alias tok1"
    );
    assert!(
        post_tok("/swap/settle_shielded", &tok2, &zero_body).contains("401"),
        "zero placeholder swap_id must not alias tok2"
    );
    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reload_recovers_legacy_prelock_shielded_taker_and_persists_proposed_refund_delta() {
    use mastercoin_shielded::subaddress::ShieldedNetwork;
    use mastercoin_shielded::wallet_daemon::ShieldedWallet;
    use mastercoin_swap::dleq::{generate_adaptor_secret, prove_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS};
    use mastercoin_swap::monero_leg::monero_public_from_secret_le;

    let dir = unique_temp_dir("mc-mg-d4-legacy-and-delta");
    let _ = std::fs::create_dir_all(&dir);
    let journal = SwapJournal::open(&dir).expect("open journal");

    let maker_view_sk = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"d4-maker-view-sk")));
    let maker_view_pk = ed_point_to_bytes(ed_mul_g_ct(maker_view_sk));
    let mut cfg = maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet);
    cfg.xmr_view_pk = maker_view_pk;
    cfg.xmr_lock_view_sk_le = Some(maker_view_sk.to_le_bytes());

    let taker_wallet =
        ShieldedWallet::from_seed(&sha256(b"d4-taker-seed"), "127.0.0.1:1")
            .with_network(ShieldedNetwork::Signet);
    let taker_msc1 = taker_wallet
        .address()
        .encode_unified_for_network(ShieldedNetwork::Signet)
        .expect("encode signet msc1");
    let maker_wallet = Arc::new(std::sync::Mutex::new(
        ShieldedWallet::from_seed(&sha256(b"d4-maker-seed"), "127.0.0.1:1")
            .with_network(ShieldedNetwork::Signet),
    ));

    // (a) POST /swap/propose_shielded persists refund_epoch_delta=7 while remaining !is_locked().
    let mut srv1 = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        cfg.clone(),
        SwapAssetMode::ShieldedPool {
            pool_addr: "127.0.0.1:44444".to_string(),
            asset_id: 31,
            shielded_amount: 555_000,
            refund_epoch_delta: 7,
        },
        Some(MakerLiveBackend {
            journal: Some(journal.clone()),
            btc_rpc: None,
            xmr_rpc: None,
            refund_sk: None,
            xmr_view_sk_le: Some(maker_view_sk.to_le_bytes()),
            xmr_claim_dest_address: None,
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_fee_sats: 500,
        }),
        Some(maker_wallet.clone()),
    )
    .expect("start srv1");
    let (secret, _, _) = generate_adaptor_secret();
    let (t_secp, t_ed, proof) =
        prove_cross_curve_dleq(&secret, cfg.context.as_bytes(), DEFAULT_DLEQ_ROUNDS)
            .expect("dleq");
    let proof_bytes = mastercoin_swap::daemon::encode_dleq_proof(&proof).expect("encode dleq");
    let propose_body = format!(
        r#"{{"t_secp":"{}","t_ed":"{}","dleq_hex":"{}","taker_msc1_address":"{}"}}"#,
        hex::encode(&t_secp),
        hex::encode(&t_ed),
        hex::encode(&proof_bytes),
        taker_msc1
    );
    let prop_resp = raw_http(
        &srv1.bind_addr,
        &format!(
            "POST /swap/propose_shielded HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{propose_body}",
            srv1.bind_addr,
            propose_body.len()
        ),
    );
    assert!(prop_resp.contains("200 OK"), "propose_shielded failed: {prop_resp}");
    let prop_id_key = r#""proposal_id":""#;
    let pstart = prop_resp.find(prop_id_key).expect("proposal_id") + prop_id_key.len();
    let proposal_id_hex = &prop_resp[pstart..pstart + 64];
    let proposal_id: [u8; 32] = hex::decode(proposal_id_hex).unwrap().try_into().unwrap();
    srv1.stop();

    let saved = journal.load(&proposal_id).expect("load proposed");
    let meta = saved.shielded_swap.expect("meta saved");
    assert!(!meta.is_locked(), "unlocked proposal must keep is_locked() == false");
    assert_eq!(meta.refund_epoch, 7, "proposed refund_epoch_delta must be persisted");

    // (b) Legacy record with shielded_swap == None recovers taker_msc1_address from btc_p2tr_address.
    let legacy_id = sha256(b"d4-legacy-prelock-shielded");
    let mut legacy = mainnet_journal_record();
    legacy.swap_id = legacy_id;
    legacy.btc_network = TaprootNetwork::Signet;
    legacy.xmr_network = MoneroNetwork::Stagenet;
    legacy.phase = SwapPhase::Proposed;
    legacy.omni_property = None;
    legacy.agg_internal_claim = false;
    legacy.btc_output_xonly = [0u8; 32];
    legacy.btc_p2tr_address = taker_msc1.clone();
    legacy.btc_funding_txid = None;
    legacy.btc_funding_vout = None;
    legacy.btc_funding_sats = None;
    legacy.btc_funding_height = None;
    legacy.btc_refund_txid = None;
    legacy.xmr_lock_txid = None;
    legacy.shielded_swap = None;
    legacy.t_secp = valid_compressed(b"d4-legacy-t-secp");
    legacy.secrets.btc_internal_sk_be =
        Some(Scalar::from_be_bytes_mod_n(&sha256(b"mainnet-gate-maker-internal")).to_be_bytes());
    legacy.secrets.xmr_view_sk_le = Some(maker_view_sk.to_le_bytes());
    legacy.xmr_lock_view_pk = monero_public_from_secret_le(&maker_view_sk.to_le_bytes());
    legacy.xmr_lock_address = encode_monero_standard_address(
        MoneroNetwork::Stagenet,
        &legacy.xmr_lock_spend_pk,
        &legacy.xmr_lock_view_pk,
    );
    let legacy_lock_addr = legacy.xmr_lock_address.clone();
    journal.save(&legacy).expect("save legacy");

    let xmr_mock = MockHttpServer::start(move |req| {
        if req.contains(r#""method":"generate_from_keys""#)
            || req.contains(r#""method":"open_wallet""#)
            || req.contains(r#""method":"get_address""#)
        {
            format!(
                r#"{{"jsonrpc":"2.0","id":"0","result":{{"address":"{legacy_lock_addr}","info":"ok"}}}}"#
            )
        } else if req.contains(r#""method":"refresh""#) {
            r#"{"jsonrpc":"2.0","id":"0","result":{"blocks_fetched":1}}"#.to_string()
        } else if req.contains(r#""method":"get_transfers""#) {
            format!(
                r#"{{"jsonrpc":"2.0","id":"0","result":{{"in":[{{"txid":"{}","amount":500000000000,"confirmations":12,"address":"{legacy_lock_addr}","unlock_time":0,"locked":false,"double_spend_seen":false}}]}}}}"#,
                "c".repeat(64)
            )
        } else {
            r#"{"jsonrpc":"2.0","id":"0","result":{"height":100}}"#.to_string()
        }
    });
    let pool_mock = MockHttpServer::start(move |req| {
        if req.starts_with("GET /v2/status ") {
            format!(r#"{{"pool_id":"{}","epoch":10}}"#, "ab".repeat(32))
        } else {
            r#"{"error":"mock stop after taker_msc1 check"}"#.to_string()
        }
    });

    let mut cfg2 = maker_config(TaprootNetwork::Signet, MoneroNetwork::Stagenet);
    cfg2.xmr_view_pk = maker_view_pk;
    cfg2.xmr_lock_view_sk_le = Some(maker_view_sk.to_le_bytes());
    let mut srv2 = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        cfg2,
        SwapAssetMode::ShieldedPool {
            pool_addr: pool_mock.addr.clone(),
            asset_id: 31,
            shielded_amount: 555_000,
            refund_epoch_delta: 4,
        },
        Some(MakerLiveBackend {
            journal: Some(journal),
            btc_rpc: None,
            xmr_rpc: Some(MoneroWalletRpcClient::new(xmr_mock.addr.clone())),
            refund_sk: None,
            xmr_view_sk_le: Some(maker_view_sk.to_le_bytes()),
            xmr_claim_dest_address: None,
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_fee_sats: 500,
        }),
        Some(maker_wallet),
    )
    .expect("start srv2");
    let lock_legacy = post_operator(
        &srv2.bind_addr,
        "/swap/lock_shielded",
        &format!(r#"{{"proposal_id":"{}"}}"#, hex::encode(&legacy_id)),
    );
    srv2.stop();
    assert!(
        !lock_legacy.contains("missing taker_msc1_address"),
        "legacy pre-lock shielded record must recover taker_msc1_address: {lock_legacy}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}


