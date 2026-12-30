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
    LiveBtcXmrTakerParams, MakerConfig, MakerLiveBackend, MakerSwapServer, SwapAssetMode,
    TakerSwapClient,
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
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

const REFUSAL: &str = "refuse new mainnet swaps until external audit";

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
                        let mut buf = vec![0u8; 65536];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let resp_body = handler(&req);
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
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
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
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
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
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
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
    assert!(err.contains(REFUSAL), "unexpected error: {err}");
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
    assert!(text.contains(REFUSAL), "output: {text}");
}

fn mainnet_journal_record() -> SwapJournalRecord {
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
        btc_internal_xonly: [0x11; 32],
        btc_refund_xonly: [0x22; 32],
        btc_p2tr_address: "bc1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqm20s6z".to_string(),
        btc_output_xonly: [0x33; 32],
        xmr_lock_spend_pk: [0x44; 32],
        xmr_lock_view_pk: [0x55; 32],
        xmr_lock_address: "4".repeat(95),
        t_secp: [0x02; 33],
        t_ed: [0x66; 32],
        claim_sighash: [0x77; 32],
        presig: None,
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
        taker_refund_xonly: Some([0x24; 32]),
        refund_presig: None,
        maker_share_secp: None,
        maker_xmr_spend_pk: None,
        agg_internal_claim: true,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: None,
        omni_property: None,
        shielded_swap: None,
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
    // existing swaps are not gated.
    let mut server = MakerSwapServer::start_recovery_only(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Mainnet, MoneroNetwork::Mainnet),
        SwapAssetMode::L1Btc,
        None,
        None,
    )
    .expect("recovery-only maker must start on mainnet");
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let quote_err = client
        .fetch_quote()
        .expect_err("recovery-only maker must not quote new swaps")
        .to_string();
    assert!(quote_err.contains(REFUSAL), "unexpected error: {quote_err}");

    for path in ["/swap/propose", "/swap/prepare_btc_funding", "/swap/fund_btc", "/swap/lock_shielded"] {
        let resp = raw_http(
            &server.bind_addr,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                server.bind_addr
            ),
        );
        assert!(
            resp.contains("403") && resp.contains(REFUSAL),
            "POST {path} must be refused in recovery-only mode, got: {resp}"
        );
    }

    // Completing an existing swap is not gated: settle reaches normal
    // request validation (400 for the empty body), never the 403 gate.
    let settle_resp = raw_http(
        &server.bind_addr,
        &format!(
            "POST /swap/settle HTTP/1.1\r\nHost: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            server.bind_addr
        ),
    );
    assert!(
        !settle_resp.contains("403"),
        "settle for an existing swap must not be gated, got: {settle_resp}"
    );
    server.stop();
}

#[test]
fn cli_shielded_dex_swap_refuses_to_open_new_swap() {
    let (success, text) = run_cli_expect_exit(
        &["shielded-dex-swap", "--pool", "127.0.0.1:1"],
        Duration::from_secs(10),
    );
    assert!(!success, "shielded-dex-swap must fail, output: {text}");
    assert!(text.contains(REFUSAL), "output: {text}");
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
