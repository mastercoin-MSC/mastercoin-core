//! Live BTC <-> XMR swap through the production maker daemon and taker CLI.
//!
//! The test starts `mastercoin-swap maker-serve`, drives happy-path settlement
//! with `taker-swap`, and drives the refund path with `taker-swap --hold-before-claim`,
//! maker `refund`, and taker `resume`. It mines blocks and reads balances. It does
//! not build journal records or pass secrets between the parties.

use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::daemon::{
    compute_swap_id, MakerConfig, MakerSwapServer, TakerSwapClient,
};
use mastercoin_swap::dleq::{
    generate_adaptor_secret, prove_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS,
};
use mastercoin_swap::journal::{SwapJournal, SwapPhase, SwapRole};
use mastercoin_swap::monero_leg::{MoneroNetwork, MoneroWalletRpcClient};
use mastercoin_swap::omni_leg::validate_timeout_ordering;
use mastercoin_swap::safety_receipt::verify_btc_xmr_preflight;
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

const BTC_SATS: u64 = 100_000;
const XMR_PICONERO: u64 = 50_000_000_000;
const CSV_BLOCKS: u32 = 144;

fn live_enabled() -> bool {
    std::env::var("MASTERCOIN_LIVE_SLICE").ok().as_deref() == Some("1")
}

fn btc() -> BitcoinRpcClient {
    let endpoint = std::env::var("MASTERCOIN_LIVE_BTC_RPC").unwrap_or_else(|_| "127.0.0.1:18443".into());
    let mut c = BitcoinRpcClient::new(endpoint);
    if let Ok(auth) = std::env::var("MASTERCOIN_LIVE_BTC_AUTH") {
        if let Some((u, p)) = auth.split_once(':') {
            c = c.with_basic_auth(u, p);
        }
    }
    c
}

fn cli() -> &'static str {
    env!("CARGO_BIN_EXE_mastercoin-swap")
}

fn mine_btc(btc: &BitcoinRpcClient, blocks: u32) {
    let addr = btc.get_new_address("miner", "bech32").expect("btc miner address");
    btc.call_raw("generatetoaddress", &format!(r#"[{blocks},"{addr}"]"#))
        .expect("mine btc");
}

fn xmr_daemon_rpc(method_body: &str) -> String {
    let daemon = std::env::var("MASTERCOIN_LIVE_XMR_DAEMON").unwrap_or_else(|_| "127.0.0.1:38281".into());
    let out = Command::new("curl")
        .args(["-sf", &format!("http://{daemon}{method_body}")])
        .output()
        .expect("monerod rpc");
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn start_xmr_mining(addr: &str) {
    let daemon = std::env::var("MASTERCOIN_LIVE_XMR_DAEMON").unwrap_or_else(|_| "127.0.0.1:38281".into());
    let body = format!(
        "{{\"miner_address\":\"{addr}\",\"threads_count\":1,\"do_background_mining\":false,\"ignore_battery\":true}}"
    );
    let _ = Command::new("curl")
        .args([
            "-sf",
            &format!("http://{daemon}/start_mining"),
            "-H",
            "Content-Type: application/json",
            "-d",
            &body,
        ])
        .output();
}

fn spawn_miner(stop: Arc<AtomicBool>, btc_addr: String, xmr_addr: String) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let btc = btc();
        while !stop.load(Ordering::Relaxed) {
            let _ = btc.call_raw("generatetoaddress", &format!(r#"[1,"{btc_addr}"]"#));
            start_xmr_mining(&xmr_addr);
            thread::sleep(Duration::from_millis(400));
        }
    })
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        thread::sleep(Duration::from_millis(300));
    }
    panic!("condition not reached before timeout");
}

fn run_cli(args: &[&str]) -> String {
    let out = Command::new(cli()).args(args).output().expect("run mastercoin-swap");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "mastercoin-swap {:?} failed\nstdout={stdout}\nstderr={stderr}",
        args
    );
    stdout
}

fn json_field(body: &str, key: &str) -> String {
    let needle = format!("\"{key}\"");
    let idx = body.find(&needle).unwrap_or_else(|| panic!("missing {key} in {body}"));
    let rest = &body[idx + needle.len()..];
    let rest = rest.trim_start_matches([' ', ':', '\n']);
    if let Some(stripped) = rest.strip_prefix('"') {
        stripped.split('"').next().unwrap().to_string()
    } else {
        rest.split(|c: char| c == ',' || c == '\n' || c == '}')
            .next()
            .unwrap()
            .trim()
            .to_string()
    }
}

fn maker_config(btc: TaprootNetwork, xmr: MoneroNetwork, csv: u32, tag: &[u8]) -> MakerConfig {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(&[tag, b"-internal"].concat()));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(&[tag, b"-refund"].concat()));
    let view = mastercoin_swap::dleq::ed_reduce_mod_l(mastercoin_swap::dleq::U256::from_be_bytes(
        &sha256(&[tag, b"-view"].concat()),
    ));
    MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk: mastercoin_swap::dleq::ed_point_to_bytes(mastercoin_swap::dleq::ed_mul_g_ct(view)),
        xmr_lock_view_sk_le: Some(view.to_le_bytes()),
        btc_network: btc,
        xmr_network: xmr,
        btc_amount_sats: BTC_SATS,
        xmr_amount_piconero: XMR_PICONERO,
        csv_refund_blocks: csv,
        context: format!("mastercoin-swap:live:{}", String::from_utf8_lossy(tag)),
    }
}

fn assert_production_record(
    journal: &SwapJournal,
    swap_id: &[u8; 32],
    role: SwapRole,
) -> mastercoin_swap::journal::SwapJournalRecord {
    let rec = journal.load(swap_id).expect("daemon journal record");
    assert_eq!(rec.role, role);
    assert!(
        rec.agg_internal_claim,
        "production records must use the aggregate maker+T claim form"
    );
    assert!(rec.taker_refund_xonly.is_some());
    rec
}

#[test]
#[ignore]
fn live_btc_xmr_daemon_happy_refund_and_adversarial() {
    if !live_enabled() {
        panic!("set MASTERCOIN_LIVE_SLICE=1; this test talks to local bitcoind and monerod only");
    }

    let btc = btc();
    let _ = btc.call_raw("createwallet", r#"["maker"]"#);
    let _ = btc.call_raw("loadwallet", r#"["maker"]"#);
    if btc.get_block_count().unwrap_or(0) < 101 {
        mine_btc(&btc, 101);
    }
    let claim_dest = btc.get_new_address("claim", "bech32").expect("claim dest");
    let btc_miner = btc.get_new_address("bg", "bech32").expect("bg miner");

    let maker_xmr_ep = std::env::var("MASTERCOIN_LIVE_XMR_MAKER_RPC").expect("maker xmr rpc");
    let taker_xmr_ep = std::env::var("MASTERCOIN_LIVE_XMR_TAKER_RPC").expect("taker xmr rpc");
    let maker_xmr = MoneroWalletRpcClient::new(maker_xmr_ep.clone());
    let taker_xmr = MoneroWalletRpcClient::new(taker_xmr_ep.clone());
    let maker_xmr_dest = maker_xmr.get_address().expect("maker xmr dest");
    let taker_xmr_refund = taker_xmr.get_address().expect("taker xmr refund dest");
    let xmr_miner = maker_xmr_dest.clone();

    // ----- Adversarial: timeout ordering, checked where production checks it -----
    let order_err = validate_timeout_ordering(6, 10).expect_err("csv 6 cannot clear the XMR refund window");
    assert!(
        order_err.to_string().contains("swap timeout ordering refused"),
        "got: {order_err}"
    );
    let short = MakerSwapServer::start("127.0.0.1:0", maker_config(TaprootNetwork::Regtest, MoneroNetwork::Stagenet, 6, b"short-csv"))
        .expect("short csv maker");
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_p1, _p2, proof) = prove_cross_curve_dleq(&secret, short_context().as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    let mut pre = Vec::new();
    pre.extend_from_slice(b"Mastercoin:LivePropose:v1");
    pre.extend_from_slice(&t_secp);
    pre.extend_from_slice(&t_ed);
    let sighash = sha256(&pre);
    let commitment = compute_swap_id(&t_secp, &t_ed, &sighash);
    let refund_x = mul_g_ct(Scalar::from_u64(9)).x_only_bytes();
    let propose_err = TakerSwapClient::new(short.bind_addr.clone())
        .propose_swap(&commitment, &t_secp, &t_ed, &proof, &sighash, &refund_x)
        .expect_err("maker must refuse a proposal whose CSV expires too soon");
    assert!(
        propose_err.to_string().contains("swap timeout ordering refused"),
        "got: {propose_err}"
    );

    // ----- Adversarial: network parity stays fail-closed -----
    let mixed = MakerSwapServer::start(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Regtest, MoneroNetwork::Mainnet, CSV_BLOCKS, b"mixed-net"),
    )
    .expect("mixed maker");
    let mixed_quote = TakerSwapClient::new(mixed.bind_addr.clone()).fetch_quote().unwrap();
    let mixed_receipt = verify_btc_xmr_preflight(
        mixed_quote.btc_network,
        mixed_quote.xmr_network,
        mixed_quote.btc_amount_sats,
        500,
        mixed_quote.csv_refund_blocks,
        &mixed_quote.maker_internal_xonly,
        &mixed_quote.maker_refund_xonly,
        mul_g_ct(secret.to_secp_scalar()),
    );
    let mixed_err = mixed_receipt
        .enforce_safe_to_sign()
        .expect_err("regtest BTC must not pair with mainnet XMR");
    assert!(
        mixed_err.to_string().contains("cross-network mismatch")
            || mixed_err.to_string().contains("network_parity"),
        "got: {mixed_err}"
    );

    // ----- Adversarial: cross-curve DLEQ mismatch -----
    let honest = MakerSwapServer::start(
        "127.0.0.1:0",
        maker_config(TaprootNetwork::Regtest, MoneroNetwork::Stagenet, CSV_BLOCKS, b"dleq"),
    )
    .expect("dleq maker");
    let quote = TakerSwapClient::new(honest.bind_addr.clone()).fetch_quote().unwrap();
    let (other, _, _) = generate_adaptor_secret();
    let (_a, _b, bad_proof) =
        prove_cross_curve_dleq(&other, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS).unwrap();
    let dleq_err = TakerSwapClient::new(honest.bind_addr.clone())
        .propose_swap(&commitment, &t_secp, &t_ed, &bad_proof, &sighash, &refund_x)
        .expect_err("proof for a different adaptor secret must be refused");
    assert!(
        dleq_err.to_string().contains("invalid cross-curve DLEQ proof"),
        "got: {dleq_err}"
    );

    // ----- Happy path through maker-serve and taker-swap -----
    let maker_journal = tempfile_dir("maker-happy");
    let taker_journal = tempfile_dir("taker-happy");
    let _ = Command::new("pkill").args(["-f", "mastercoin-swap maker-serve"]).status();
    let mut maker = Command::new(cli())
        .args([
            "maker-serve",
            "--bind",
            "127.0.0.1:18841",
            "--btc-sats",
            &BTC_SATS.to_string(),
            "--xmr-piconero",
            &XMR_PICONERO.to_string(),
            "--csv-blocks",
            &CSV_BLOCKS.to_string(),
            "--network",
            "regtest",
            "--xmr-network",
            "stagenet",
            "--journal-dir",
            &maker_journal,
            "--btc-rpc",
            &std::env::var("MASTERCOIN_LIVE_BTC_RPC").unwrap(),
            "--btc-auth",
            &std::env::var("MASTERCOIN_LIVE_BTC_AUTH").unwrap(),
            "--xmr-rpc",
            &maker_xmr_ep,
            "--xmr-claim-dest",
            &maker_xmr_dest,
            "--btc-min-confs",
            "6",
            "--xmr-min-confs",
            "10",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::from(std::fs::File::create("/tmp/mc-live-maker-happy.err").unwrap()))
        .spawn()
        .expect("start maker-serve");
    wait_maker("127.0.0.1:18841");
    assert!(
        maker.try_wait().unwrap().is_none(),
        "maker-serve exited early: {}",
        std::fs::read_to_string("/tmp/mc-live-maker-happy.err").unwrap_or_default()
    );

    let stop = Arc::new(AtomicBool::new(false));
    let miner = spawn_miner(stop.clone(), btc_miner.clone(), xmr_miner.clone());

    let happy = run_cli(&[
        "taker-swap",
        "--maker",
        "127.0.0.1:18841",
        "--journal-dir",
        &taker_journal,
        "--btc-rpc",
        &std::env::var("MASTERCOIN_LIVE_BTC_RPC").unwrap(),
        "--btc-auth",
        &std::env::var("MASTERCOIN_LIVE_BTC_AUTH").unwrap(),
        "--btc-claim-dest",
        &claim_dest,
        "--xmr-rpc",
        &taker_xmr_ep,
        "--xmr-refund-dest",
        &taker_xmr_refund,
        "--btc-min-confs",
        "6",
        "--xmr-min-confs",
        "10",
        "--fee-sats",
        "500",
        "--poll-secs",
        "1",
        "--timeout-secs",
        "300",
    ]);
    let swap_id_hex = json_field(&happy, "swap_id");
    let funding_txid = json_field(&happy, "btc_funding_txid");
    let funding_vout: u32 = json_field(&happy, "btc_funding_vout").parse().unwrap();
    let xmr_lock_txid = json_field(&happy, "xmr_lock_txid");
    let claim_txid = json_field(&happy, "btc_claim_txid");
    assert_eq!(json_field(&happy, "btc_amount_sats"), BTC_SATS.to_string());
    assert_eq!(json_field(&happy, "xmr_amount_piconero"), XMR_PICONERO.to_string());

    let swap_id = parse_id(&swap_id_hex);
    let maker_j = SwapJournal::open(&maker_journal).unwrap();
    let taker_j = SwapJournal::open(&taker_journal).unwrap();
    let maker_rec = assert_production_record(&maker_j, &swap_id, SwapRole::Maker);
    let taker_rec = assert_production_record(&taker_j, &swap_id, SwapRole::Taker);
    assert_eq!(maker_rec.xmr_network, MoneroNetwork::Stagenet);
    assert_eq!(taker_rec.btc_network, TaprootNetwork::Regtest);

    wait_until(Duration::from_secs(120), || {
        maker_j
            .load(&swap_id)
            .ok()
            .map(|r| r.phase == SwapPhase::XmrSwept && r.xmr_sweep_txid.is_some())
            .unwrap_or(false)
    });
    let swept = maker_j.load(&swap_id).unwrap();
    assert_eq!(swept.phase, SwapPhase::XmrSwept);
    let sweep_txid = swept.xmr_sweep_txid.clone().expect("maker sweep txid");
    let received = confirm_received(&maker_xmr, "maker", &sweep_txid);
    let sweep_fee = daemon_tx_fee(&sweep_txid);
    println!(
        "[LIVE-SLICE] happy funding={funding_txid}:{funding_vout} xmr_lock={xmr_lock_txid} claim={claim_txid} sweep={sweep_txid} maker_received={}",
        received.0
    );
    assert_btc_payout(
        &btc,
        &claim_txid,
        99_500,
        &btc.get_address_script_pubkey(&claim_dest).unwrap(),
    );
    assert_eq!(
        received.0 + sweep_fee,
        XMR_PICONERO,
        "maker sweep receipt amount {} daemon fee {}",
        received.0,
        sweep_fee
    );

    let replay = TakerSwapClient::new("127.0.0.1:18841")
        .request_claim_presig(&swap_id, &btc.get_address_script_pubkey(&claim_dest).unwrap(), 500)
        .expect_err("settled swap must refuse a replayed claim_presig");
    assert!(replay.to_string().contains("409"), "got: {replay}");
    assert!(
        btc.get_tx_out(&funding_txid, funding_vout).unwrap().is_none(),
        "claimed funding output must be spent"
    );

    let _ = maker.kill();
    let _ = maker.wait();
    // Confirm the maker wallet's change before the second funding spend.
    mine_btc(&btc, 1);

    // ----- Refund path -----
    let maker_journal_r = tempfile_dir("maker-refund");
    let taker_journal_r = tempfile_dir("taker-refund");
    let mut maker_r = Command::new(cli())
        .args([
            "maker-serve",
            "--bind",
            "127.0.0.1:18842",
            "--btc-sats",
            &BTC_SATS.to_string(),
            "--xmr-piconero",
            &XMR_PICONERO.to_string(),
            "--csv-blocks",
            &CSV_BLOCKS.to_string(),
            "--network",
            "regtest",
            "--xmr-network",
            "stagenet",
            "--journal-dir",
            &maker_journal_r,
            "--btc-rpc",
            &std::env::var("MASTERCOIN_LIVE_BTC_RPC").unwrap(),
            "--btc-auth",
            &std::env::var("MASTERCOIN_LIVE_BTC_AUTH").unwrap(),
            "--xmr-rpc",
            &maker_xmr_ep,
            "--xmr-claim-dest",
            &maker_xmr_dest,
            "--btc-min-confs",
            "6",
            "--xmr-min-confs",
            "10",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start refund maker");
    wait_maker("127.0.0.1:18842");

    let held = run_cli(&[
        "taker-swap",
        "--maker",
        "127.0.0.1:18842",
        "--journal-dir",
        &taker_journal_r,
        "--btc-rpc",
        &std::env::var("MASTERCOIN_LIVE_BTC_RPC").unwrap(),
        "--btc-auth",
        &std::env::var("MASTERCOIN_LIVE_BTC_AUTH").unwrap(),
        "--btc-claim-dest",
        &claim_dest,
        "--xmr-rpc",
        &taker_xmr_ep,
        "--xmr-refund-dest",
        &taker_xmr_refund,
        "--btc-min-confs",
        "6",
        "--xmr-min-confs",
        "10",
        "--fee-sats",
        "500",
        "--poll-secs",
        "1",
        "--timeout-secs",
        "300",
        "--hold-before-claim",
    ]);
    assert_eq!(json_field(&held, "status"), "xmr_funded");
    let r_swap = json_field(&held, "swap_id");
    let r_id = parse_id(&r_swap);
    let maker_rj = SwapJournal::open(&maker_journal_r).unwrap();
    let taker_rj = SwapJournal::open(&taker_journal_r).unwrap();
    assert_production_record(&maker_rj, &r_id, SwapRole::Maker);
    let taker_held = assert_production_record(&taker_rj, &r_id, SwapRole::Taker);
    assert_eq!(taker_held.phase, SwapPhase::XmrFunded);
    assert!(
        !taker_held.secrets.is_empty(),
        "held taker journal must retain recovery secrets before any claim"
    );

    mine_btc(&btc, CSV_BLOCKS);
    let refund_out = run_cli(&[
        "refund",
        "--journal-dir",
        &maker_journal_r,
        "--swap-id",
        &r_swap,
        "--btc-rpc",
        &std::env::var("MASTERCOIN_LIVE_BTC_RPC").unwrap(),
        "--btc-auth",
        &std::env::var("MASTERCOIN_LIVE_BTC_AUTH").unwrap(),
        "--xmr-rpc",
        &maker_xmr_ep,
    ]);
    let refund_txid = json_field(&refund_out, "btc_refund_txid");
    assert!(!refund_txid.is_empty() && refund_txid != "null");
    mine_btc(&btc, 6);
    let maker_refunded = run_cli(&[
        "resume",
        "--journal-dir",
        &maker_journal_r,
        "--swap-id",
        &r_swap,
        "--btc-rpc",
        &std::env::var("MASTERCOIN_LIVE_BTC_RPC").unwrap(),
        "--btc-auth",
        &std::env::var("MASTERCOIN_LIVE_BTC_AUTH").unwrap(),
        "--xmr-rpc",
        &maker_xmr_ep,
    ]);
    let maker_done = maker_rj.load(&r_id).unwrap();
    assert_eq!(
        maker_done.phase,
        SwapPhase::BtcRefunded,
        "maker refund must reach its terminal journal state, resume output: {maker_refunded}"
    );
    assert_btc_payout(
        &btc,
        &claim_txid,
        99_500,
        &btc.get_address_script_pubkey(&claim_dest).unwrap(),
    );
    let refund_dest = maker_done
        .btc_refund_dest_spk
        .clone()
        .expect("maker journal records the refund destination");
    assert_btc_payout(&btc, &refund_txid, 99_500, &refund_dest);
    let resumed = run_cli(&[
        "resume",
        "--journal-dir",
        &taker_journal_r,
        "--swap-id",
        &r_swap,
        "--btc-rpc",
        &std::env::var("MASTERCOIN_LIVE_BTC_RPC").unwrap(),
        "--btc-auth",
        &std::env::var("MASTERCOIN_LIVE_BTC_AUTH").unwrap(),
        "--xmr-rpc",
        &taker_xmr_ep,
    ]);
    let taker_done = taker_rj.load(&r_id).unwrap();
    assert_eq!(taker_done.phase, SwapPhase::XmrRefunded, "resume output: {resumed}");
    let refund_sweep = taker_done
        .xmr_refund_sweep_txid
        .clone()
        .expect("taker refund sweep txid");
    let refund_received = confirm_received(&taker_xmr, "taker", &refund_sweep);
    let refund_fee = daemon_tx_fee(&refund_sweep);
    assert_eq!(refund_received.0 + refund_fee, XMR_PICONERO);
    println!(
        "[LIVE-SLICE] refund swap={r_swap} btc_refund={refund_txid} xmr_refund_sweep={refund_sweep} taker_received={}",
        refund_received.0
    );

    stop.store(true, Ordering::Relaxed);
    let _ = miner.join();
    let _ = maker_r.kill();
    let _ = maker_r.wait();
    let _ = xmr_daemon_rpc("/get_info");
    println!("[LIVE-SLICE] daemon happy, refund, and adversarial cases PASS");
}

fn short_context() -> String {
    "mastercoin-swap:live:short-csv".to_string()
}

fn tempfile_dir(tag: &str) -> String {
    let dir = std::env::temp_dir().join(format!("mc-live-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.to_string_lossy().to_string()
}

fn wait_maker(addr: &str) {
    let client = TakerSwapClient::new(addr);
    wait_until(Duration::from_secs(20), || client.fetch_quote().is_ok());
}

fn parse_id(hex_id: &str) -> [u8; 32] {
    let raw = hex::decode(hex_id).unwrap();
    raw.try_into().unwrap()
}

fn run_cli_allow_fail(args: &[&str]) -> String {
    let out = Command::new(cli()).args(args).output().expect("cli");
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn confirm_received(wallet: &MoneroWalletRpcClient, filename: &str, txid: &str) -> (u64, u64) {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        wallet.open_wallet(filename, "").expect("reopen destination wallet");
        let _ = wallet.refresh();
        if let Ok(resp) = wallet.call_raw("get_transfer_by_txid", &format!(r#"{{"txid":"{txid}"}}"#)) {
            if resp.contains("\"type\":\"in\"") || resp.contains("\"type\": \"in\"") {
                let amount = json_u64(&resp, "amount");
                let confs = json_u64(&resp, "confirmations");
                if confs >= 1 && amount > 0 {
                    return (amount, 0);
                }
            }
        }
        if Instant::now() >= deadline {
            panic!("wallet never confirmed incoming tx {txid}");
        }
        thread::sleep(Duration::from_millis(400));
    }
}

fn daemon_tx_fee(txid: &str) -> u64 {
    let daemon = std::env::var("MASTERCOIN_LIVE_XMR_DAEMON").unwrap();
    let body = format!(
        "{{\"txs_hashes\":[\"{txid}\"],\"decode_as_json\":true}}"
    );
    let out = Command::new("curl")
        .args([
            "-sf",
            &format!("http://{daemon}/get_transactions"),
            "-H",
            "Content-Type: application/json",
            "-d",
            &body,
        ])
        .output()
        .expect("get_transactions");
    let text = String::from_utf8_lossy(&out.stdout);
    let json = text
        .split("\"as_json\": \"")
        .nth(1)
        .unwrap_or("")
        .split("\",")
        .next()
        .unwrap_or("")
        .replace("\\n", " ")
        .replace("\\\"", "\"");
    let vin = json.split("\"vin\"").nth(1).unwrap_or("").split("\"vout\"").next().unwrap_or("");
    let vout = json.split("\"vout\"").nth(1).unwrap_or("");
    let sum_amounts = |section: &str| -> u64 {
        section
            .split("\"amount\":")
            .skip(1)
            .map(|part| {
                part.trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse::<u64>()
                    .unwrap_or(0)
            })
            .sum()
    };
    let fee = sum_amounts(vin).saturating_sub(sum_amounts(vout));
    assert!(fee > 0 && fee < XMR_PICONERO, "daemon fee for {txid}: {text}");
    fee
}

fn assert_btc_payout(btc: &BitcoinRpcClient, txid: &str, sats: u64, dest_spk: &[u8]) {
    let raw = btc
        .call_raw("getrawtransaction", &format!(r#"["{txid}",true]"#))
        .expect("getrawtransaction");
    let value_btc = sats as f64 / 100_000_000.0;
    let value_text = format!("{value_btc:.8}");
    assert!(
        raw.contains(&value_text) || raw.contains(&format!("\"value\":{value_btc}")),
        "payout {txid} must pay exactly {sats} sats, got {raw}"
    );
    let spk = mastercoin_wire::hex::encode(dest_spk);
    assert!(
        raw.contains(&spk),
        "payout {txid} must pay the expected destination script {spk}"
    );
}

fn json_u64(body: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\":");
    let Some(rest) = body.split(&needle).nth(1) else {
        return 0;
    };
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().unwrap_or(0)
}
