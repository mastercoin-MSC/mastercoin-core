//! Recovery tests for halted bridges: a Bitcoin L1 reorg that orphans an already-minted peg-in must
//! not leave the bridge paying out against an unbacked shielded note.
//!
//! The mock node serves one native-BTC deposit at block 300. Setting
//! `fork_from` rewrites block hashes at and above that height (a reorg);
//! when the fork reaches block 300 the deposit is gone from the active chain.
//! Because shielded exits are unlinkable to their peg-ins, the bridge cannot
//! block only the orphaned note's exit: it must halt all payouts.

use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mastercoin_shielded::l1_bridge::{
    L1BridgeWatcher, OmniRpcClient, BTC_ASSET_ID,
};
use mastercoin_shielded::timing::{
    read_http_request_with_deadline, write_http_json_graceful, HttpReadOutcome,
};
use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wallet_daemon::ShieldedWallet;
use mastercoin_wire::hex;

const DEPOSIT_HEIGHT: u64 = 300;
const BTC_DEPOSIT_ADDR: &str = "tb1qreorgdeposit";
const PEG_ADDR: &str = "tb1qreorgpeg";

struct MockNode {
    addr: String,
    tip: Arc<AtomicU64>,
    fork_from: Arc<AtomicU64>,
    deposit_height: Arc<AtomicU64>,
    second_deposit_height: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockNode {
    fn start(initial_tip: u64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let tip = Arc::new(AtomicU64::new(initial_tip));
        let fork_from = Arc::new(AtomicU64::new(u64::MAX));
        let deposit_height = Arc::new(AtomicU64::new(DEPOSIT_HEIGHT));
        let second_deposit_height = Arc::new(AtomicU64::new(u64::MAX));
        let stop = Arc::new(AtomicBool::new(false));
        let (tip_c, fork_c, stop_c, dep_c, dep2_c) = (
            tip.clone(),
            fork_from.clone(),
            stop.clone(),
            deposit_height.clone(),
            second_deposit_height.clone(),
        );
        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        // M-2: crate graceful helpers drain the request and
                        // half-close with FIN, avoiding Windows abort 10053.
                        let _ = s.set_nonblocking(false);
                        let req = match read_http_request_with_deadline(
                            &mut s,
                            Duration::from_secs(5),
                            Duration::from_secs(5),
                            65536,
                        ) {
                            HttpReadOutcome::Ok { headers, body } => {
                                format!("{headers}\r\n\r\n{body}")
                            }
                            _ => continue,
                        };
                        let body = respond(
                            &req,
                            tip_c.load(Ordering::SeqCst),
                            fork_c.load(Ordering::SeqCst),
                            dep_c.load(Ordering::SeqCst),
                            dep2_c.load(Ordering::SeqCst),
                        );
                        write_http_json_graceful(&mut s, "200 OK", "", &body);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self { addr, tip, fork_from, deposit_height, second_deposit_height, stop, handle: Some(handle) }
    }

    fn set_tip(&self, h: u64) {
        self.tip.store(h, Ordering::SeqCst);
    }

    /// Reorg: blocks at and above `h` are replaced on the active chain.
    fn fork_from(&self, h: u64) {
        self.fork_from.store(h, Ordering::SeqCst);
    }
    fn unfork(&self) {
        self.fork_from.store(u64::MAX, Ordering::SeqCst);
    }
    fn set_deposit_height(&self, h: u64) {
        self.deposit_height.store(h, Ordering::SeqCst);
    }
    fn set_second_deposit_height(&self, h: u64) {
        self.second_deposit_height.store(h, Ordering::SeqCst);
    }
}

impl Drop for MockNode {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn first_param(req: &str) -> &str {
    let start = req.find(r#""params":["#).map(|i| i + 10).unwrap_or(req.len());
    let rest = &req[start..];
    let end = rest.find([',', ']']).unwrap_or(rest.len());
    rest[..end].trim_matches('"')
}

fn block_hash(h: u64, fork_from: u64) -> String {
    // Forked blocks get a disjoint hash range so stored and active hashes differ.
    let v = if h >= fork_from { h + (1u64 << 40) } else { h };
    format!("{v:064x}")
}

fn hash_to_height(hash: &str) -> u64 {
    let v = u64::from_str_radix(hash, 16).unwrap();
    if v >= (1u64 << 40) { v - (1u64 << 40) } else { v }
}

fn respond(req: &str, tip: u64, fork_from: u64, deposit_height: u64, second_deposit_height: u64) -> String {
    if req.contains(r#""method":"getblockcount""#) {
        format!(r#"{{"result":{tip},"error":null}}"#)
    } else if req.contains(r#""method":"getblockhash""#) {
        let h: u64 = first_param(req).parse().unwrap();
        assert!(h <= tip, "bridge asked for block {h} above tip {tip}");
        format!(r#"{{"result":"{}","error":null}}"#, block_hash(h, fork_from))
    } else if req.contains(r#""method":"getblock""#) {
        let h = hash_to_height(first_param(req));
        let mut tx_list: Vec<String> = Vec::new();
        if h == deposit_height && fork_from > deposit_height {
            tx_list.push(format!(
                r#"{{"txid":"{}","vin":[{{"txid":"{}","vout":0}}],"vout":[{{"value":0.00100000,"n":0,"scriptPubKey":{{"address":"{BTC_DEPOSIT_ADDR}"}}}}]}}"#,
                "d".repeat(64),
                "9".repeat(64)
            ));
        }
        if h == second_deposit_height && fork_from > second_deposit_height {
            tx_list.push(format!(
                r#"{{"txid":"{}","vin":[{{"txid":"{}","vout":0}}],"vout":[{{"value":0.00100000,"n":0,"scriptPubKey":{{"address":"{BTC_DEPOSIT_ADDR}"}}}}]}}"#,
                "b".repeat(64),
                "8".repeat(64)
            ));
        }
        let txs = format!("[{}]", tx_list.join(","));
        format!(
            r#"{{"result":{{"hash":"{}","height":{h},"tx":{txs}}},"error":null}}"#,
            block_hash(h, fork_from)
        )
    } else {
        r#"{"result":null,"error":{"code":-32601,"message":"unknown"}}"#.to_string()
    }
}

struct Setup {
    node: MockNode,
    watcher: L1BridgeWatcher,
    _pool: ShieldedPoolServer,
}

fn setup(min_conf: u64, initial_tip: u64) -> Setup {
    let admin = sha256(b"reorg-halt-admin");
    let state =
        ShieldedPoolState::new(sha256(b"reorg-halt-pool"), vec![BTC_ASSET_ID], 4, None).unwrap();
    let pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin, None).unwrap();
    let node = MockNode::start(initial_tip);
    let user = ShieldedWallet::from_seed(&sha256(b"reorg-halt-user"), pool.bind_addr.clone());
    let mut watcher = L1BridgeWatcher::new(
        OmniRpcClient::new(node.addr.clone()),
        pool.bind_addr.clone(),
        hex::encode(&admin),
        PEG_ADDR,
        &[BTC_ASSET_ID],
        min_conf,
    );
    watcher.register_btc_deposit_address(BTC_DEPOSIT_ADDR, user.address());
    Setup { node, watcher, _pool: pool }
}


use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

fn temp_state(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "mc-reconcile-{tag}-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn key() -> String {
    format!("btc:{}:0", "d".repeat(64))
}

fn write_legacy(path: &std::path::Path, cursor: Option<u64>, with_hash: bool) {
    let c = cursor.map_or("null".to_string(), |c| c.to_string());
    let hashes = match cursor {
        Some(c) if with_hash => format!(r#""{}":"{}""#, c, block_hash(c, u64::MAX)),
        _ => String::new(),
    };
    let payload = format!(
        r#"{{"schema":"mastercoin-bridge-state-v1","last_scanned_height":{},"block_hashes":{{{}}},"minted_txids":["{}"],"pending_pegouts":[],"threshold_pegout_settlements":[],"in_flight_pegout":null}}"#,
        c,
        hashes,
        key()
    );
    let digest = hex::encode(&sha256(payload.as_bytes()));
    std::fs::write(
        path,
        format!("{{\"integrity_sha256\":\"{digest}\",\"state\":{payload}}}\n"),
    )
    .unwrap();
}

fn load(s: &Setup, path: &std::path::Path, min_conf: u64) -> L1BridgeWatcher {
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(s.node.addr.clone()),
        s.watcher.pool_addr.clone(),
        s.watcher.pool_admin_token_hex.clone(),
        PEG_ADDR,
        &[BTC_ASSET_ID],
        min_conf,
    );
    w.register_btc_deposit_address(
        BTC_DEPOSIT_ADDR,
        s.watcher.btc_deposit_intents.get(BTC_DEPOSIT_ADDR).unwrap().clone(),
    );
    w.with_state_file(path).unwrap()
}

fn cli(s: &Setup, path: &std::path::Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_mastercoin-shielded-bridge"))
        .args([
            "clear-halt",
            "--state-file",
            path.to_str().unwrap(),
            "--omni-rpc",
            &s.node.addr,
            "--network",
            "regtest",
            "--min-conf",
            "6",
        ])
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn legacy_recovery_survives_restart_and_default_confirmations() {
    let s = setup(6, DEPOSIT_HEIGHT + 5);
    for (tag, cursor) in [
        ("below", Some(DEPOSIT_HEIGHT + 2)),
        ("above", Some(DEPOSIT_HEIGHT - 1)),
        ("null", None),
    ] {
        s.node.set_tip(DEPOSIT_HEIGHT + 5);
        let path = temp_state(tag);
        write_legacy(&path, cursor, true);
        let w = load(&s, &path, 6);
        assert!(w.payouts_halted(), "{tag}: legacy state must halt");
        drop(w);

        let out = cli(&s, &path, &[]);
        assert!(
            out.status.success(),
            "{tag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let mut w = load(&s, &path, 6);
        assert!(!w.payouts_halted(), "{tag}: clear must survive restart");
        assert_eq!(w.minted_heights.get(&key()), Some(&DEPOSIT_HEIGHT));
        assert_eq!(
            w.block_hashes.get(&DEPOSIT_HEIGHT),
            Some(&block_hash(DEPOSIT_HEIGHT, u64::MAX))
        );
        for _ in 0..2 {
            let (minted, reorg) = w.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
            assert_eq!(minted, 0);
            assert!(!reorg, "{tag}: no phantom reorg");
            assert!(!w.payouts_halted(), "{tag}: repeated poll");
        }
        s.node.set_tip(DEPOSIT_HEIGHT + 8);
        w.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
        assert!(!w.payouts_halted());
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn reorg_after_clearing_legacy_state_halts_across_restart() {
    let s = setup(6, DEPOSIT_HEIGHT + 5);
    for (tag, cursor) in [
        ("above-reorg", Some(DEPOSIT_HEIGHT - 1)),
        ("null-reorg", None),
    ] {
        s.node.unfork();
        s.node.set_tip(DEPOSIT_HEIGHT + 5);
        let path = temp_state(tag);
        write_legacy(&path, cursor, true);
        let mut w = load(&s, &path, 6);
        assert_eq!(w.clear_reorg_halt().unwrap(), 1);
        drop(w);

        s.node.fork_from(DEPOSIT_HEIGHT);
        s.node.set_tip(DEPOSIT_HEIGHT + 12);
        let mut w = load(&s, &path, 6);
        let (_, reorg) = w.scan_and_mint_pegins(DEPOSIT_HEIGHT + 12).unwrap();
        assert!(reorg, "{tag}");
        assert!(w.payouts_halted(), "{tag}: orphaned legacy mint must halt");
        assert!(w.reversed_minted_txids.contains(&key()));

        // Missing deposit: refusal must not change the durable state.
        let before = std::fs::read(&path).unwrap();
        let out = cli(&s, &path, &[]);
        assert!(!out.status.success());
        assert_eq!(std::fs::read(&path).unwrap(), before);

        // Explicit write-off survives restart and never permits a second mint.
        let k = key();
        let out = cli(&s, &path, &["--write-off", &k]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut w = load(&s, &path, 6);
        assert!(!w.payouts_halted());
        assert!(w.written_off_minted_txids.contains(&k));
        s.node.unfork();
        s.node.set_deposit_height(DEPOSIT_HEIGHT + 13);
        s.node.set_tip(DEPOSIT_HEIGHT + 18);
        w.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
        assert!(w.minted_txids.contains(&k));
        assert_eq!(s._pool.state.lock().unwrap().notes.len(), 0);
        s.node.set_deposit_height(DEPOSIT_HEIGHT);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn insufficient_confirmations_and_wrong_location_leave_halt() {
    let s = setup(6, DEPOSIT_HEIGHT + 2);
    let path = temp_state("immature");
    write_legacy(&path, Some(DEPOSIT_HEIGHT), true);
    let mut w = load(&s, &path, 6);
    let err = w.clear_reorg_halt().unwrap_err();
    assert!(err.contains("confirmations"), "{err}");
    assert!(w.payouts_halted());

    s.node.set_tip(DEPOSIT_HEIGHT + 5);
    let wrong = BTreeMap::from([(key(), DEPOSIT_HEIGHT - 1)]);
    assert!(w.reconcile_reorg_halt(&BTreeSet::new(), &wrong).is_err());
    assert!(w.payouts_halted());
    let unknown = BTreeSet::from(["unknown".to_string()]);
    assert!(w
        .reconcile_reorg_halt(&unknown, &BTreeMap::new())
        .is_err());
    assert!(w.payouts_halted());

    let right = BTreeMap::from([(key(), DEPOSIT_HEIGHT)]);
    assert_eq!(
        w.reconcile_reorg_halt(&BTreeSet::new(), &right).unwrap(),
        1
    );
    assert!(!w.payouts_halted());

    let missing = temp_state("missing");
    let out = cli(&s, &missing, &[]);
    assert!(!out.status.success());
    assert!(!missing.exists(), "clear-halt must not create a state file");
    std::fs::remove_file(path).unwrap();
}

#[test]
fn reincluded_omni_transaction_must_still_be_a_valid_omni_deposit() {
    use std::sync::atomic::AtomicU8;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    listener.set_nonblocking(true).unwrap();
    // 0 = invalid Omni tx, 1 = valid but reported at another height, 2 = valid.
    let mode = Arc::new(AtomicU8::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (mode_c, stop_c) = (mode.clone(), stop.clone());
    let txid = "c".repeat(64);
    let tx_c = txid.clone();
    let server = thread::spawn(move || {
        while !stop_c.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let body = match read_http_request_with_deadline(
                        &mut stream,
                        Duration::from_secs(5),
                        Duration::from_secs(5),
                        65536,
                    ) {
                        HttpReadOutcome::Ok { body, .. } => body,
                        _ => continue,
                    };
                    let response = if body.contains(r#""method":"getblockcount""#) {
                        r#"{"result":105,"error":null}"#.to_string()
                    } else if body.contains(r#""method":"getblockhash""#) {
                        let h: u64 = first_param(&body).parse().unwrap();
                        format!(r#"{{"result":"{h:064x}","error":null}}"#)
                    } else if body.contains(r#""method":"getblock""#) {
                        let hash = first_param(&body);
                        let h = hash_to_height(hash);
                        let txs = if h == 100 {
                            format!(r#"["{tx_c}"]"#)
                        } else {
                            "[]".to_string()
                        };
                        format!(r#"{{"result":{{"hash":"{hash}","height":{h},"tx":{txs}}},"error":null}}"#)
                    } else if body.contains(r#""method":"omni_gettransaction""#) {
                        let m = mode_c.load(Ordering::SeqCst);
                        let valid = if m == 0 { "false" } else { "true" };
                        let block = if m == 1 { 101 } else { 100 };
                        let types = match m {
                            3 => r#""type_int":4"#,
                            4 => r#""type":"unknown""#,
                            _ => r#""type_int":0"#,
                        };
                        format!(
                            r#"{{"result":{{{types},"sendingaddress":"sender","referenceaddress":"{PEG_ADDR}","propertyid":1,"amount":"1.00000000","valid":{valid},"confirmations":6,"block":{block}}},"error":null}}"#
                        )
                    } else {
                        r#"{"result":null,"error":{"code":-32601,"message":"unknown"}}"#.to_string()
                    };
                    write_http_json_graceful(&mut stream, "200 OK", "", &response);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("mock RPC accept failed: {e}"),
            }
        }
    });

    let path = temp_state("omni-invalid");
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(addr),
        "127.0.0.1:1",
        "00",
        PEG_ADDR,
        &[1],
        6,
    );
    w.record_minted_deposit(txid.clone(), 100);
    w.block_hashes.insert(100, "f".repeat(64));
    w.last_scanned_height = Some(100);
    w.reversed_minted_txids.insert(txid.clone());
    let mut w = w.with_state_file(&path).unwrap();

    for m in [0, 1, 3, 4] {
        mode.store(m, Ordering::SeqCst);
        let before = std::fs::read(&path).unwrap();
        let err = w.clear_reorg_halt().unwrap_err();
        assert!(err.contains("remains halted"), "{err}");
        assert!(w.payouts_halted());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    mode.store(2, Ordering::SeqCst);
    assert_eq!(w.clear_reorg_halt().unwrap(), 1);
    assert!(!w.payouts_halted());
    assert_eq!(w.minted_heights.get(&txid), Some(&100));

    stop.store(true, Ordering::SeqCst);
    server.join().unwrap();
    std::fs::remove_file(path).unwrap();
}

#[test]
fn clear_survives_restart_when_deposit_is_reincluded_far_above_cursor() {
    let s = setup(6, 3000);
    let node = &s.node;
    node.set_deposit_height(2800);
    let path = temp_state("wide-window");
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(node.addr.clone()),
        s.watcher.pool_addr.clone(),
        s.watcher.pool_admin_token_hex.clone(),
        PEG_ADDR,
        &[BTC_ASSET_ID],
        6,
    );
    let old = "a".repeat(64);
    w.record_minted_deposit(old, 400);
    w.record_minted_deposit(key(), 450);
    w.block_hashes.insert(400, block_hash(400, u64::MAX));
    w.block_hashes.insert(500, block_hash(500, u64::MAX));
    w.last_scanned_height = Some(500);
    w.reversed_minted_txids.insert(key());
    let mut w = w.with_state_file(&path).unwrap();

    let locations = BTreeMap::from([(key(), 2800)]);
    assert_eq!(w.reconcile_reorg_halt(&BTreeSet::new(), &locations).unwrap(), 1);
    assert!(!w.payouts_halted());

    let mut reloaded = load(&s, &path, 6);
    assert!(!reloaded.payouts_halted(), "clear must survive restart");
    assert_eq!(reloaded.last_scanned_height, Some(500));
    assert_eq!(reloaded.block_hashes.get(&400), Some(&block_hash(400, u64::MAX)));
    assert_eq!(reloaded.block_hashes.get(&500), Some(&block_hash(500, u64::MAX)));
    assert_eq!(reloaded.minted_heights.get(&key()), Some(&2800));

    // Scan only block 501 while the chain tip remains at 3000.
    reloaded.min_confirmations = 3000 - 501 + 1;
    reloaded.scan_and_mint_pegins(0).unwrap();
    assert_eq!(reloaded.last_scanned_height, Some(501));
    assert!(!reloaded.payouts_halted());
    let again = load(&s, &path, 6);
    assert!(!again.payouts_halted(), "catch-up scan must retain required mint hashes");
    assert_eq!(again.block_hashes.get(&400), Some(&block_hash(400, u64::MAX)));

    std::fs::remove_file(path).unwrap();
}

#[test]
fn rollback_above_cursor_keeps_cursor_for_unscanned_deposits() {
    let s = setup(6, 320);
    s.node.set_deposit_height(310);
    let path = temp_state("rollback-ahead");
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(s.node.addr.clone()),
        s.watcher.pool_addr.clone(),
        s.watcher.pool_admin_token_hex.clone(),
        PEG_ADDR,
        &[BTC_ASSET_ID],
        6,
    );
    w.record_minted_deposit(key(), 300);
    w.block_hashes.insert(299, block_hash(299, u64::MAX));
    w.last_scanned_height = Some(299);
    w.reversed_minted_txids.insert(key());
    let mut w = w.with_state_file(&path).unwrap();
    assert_eq!(w.clear_reorg_halt().unwrap(), 1);
    assert_eq!(w.last_scanned_height, Some(299));

    s.node.fork_from(310);
    w.scan_and_mint_pegins(0).unwrap();
    assert!(w.payouts_halted());
    assert_eq!(w.last_scanned_height, Some(299));
    assert_eq!(load(&s, &path, 6).last_scanned_height, Some(299));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn clearing_without_common_ancestor_rescans_replacement_blocks() {
    let s = setup(6, 310);
    s.node.set_deposit_height(302);
    let path = temp_state("no-common");
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(s.node.addr.clone()),
        s.watcher.pool_addr.clone(),
        s.watcher.pool_admin_token_hex.clone(),
        PEG_ADDR,
        &[BTC_ASSET_ID],
        6,
    );
    let orphan = format!("btc:{}:0", "e".repeat(64));
    w.record_minted_deposit(orphan.clone(), 301);
    for h in 300..=303 {
        w.block_hashes.insert(h, block_hash(h, 0));
    }
    w.last_scanned_height = Some(303);
    w.reversed_minted_txids.insert(orphan.clone());
    let mut w = w.with_state_file(&path).unwrap();

    let writes = BTreeSet::from([orphan]);
    assert_eq!(w.reconcile_reorg_halt(&writes, &BTreeMap::new()).unwrap(), 1);
    drop(w);
    let mut w = load(&s, &path, 6);
    assert!(!w.payouts_halted());
    assert_eq!(w.last_scanned_height, Some(299));
    let (minted, _) = w.scan_and_mint_pegins(0).unwrap();
    assert_eq!(minted, 1, "deposit in replacement block must be minted");
    assert_eq!(s._pool.state.lock().unwrap().notes.len(), 1);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn reorg_of_first_scanned_block_without_mints_rescans_replacement() {
    let s = setup(1, 300);
    s.node.set_deposit_height(999);
    let path = temp_state("zero-mint-reorg");
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(s.node.addr.clone()),
        s.watcher.pool_addr.clone(),
        s.watcher.pool_admin_token_hex.clone(),
        PEG_ADDR,
        &[BTC_ASSET_ID],
        1,
    ).with_state_file(&path).unwrap();
    assert_eq!(w.scan_and_mint_pegins(300).unwrap(), (0, false));
    drop(w);

    s.node.fork_from(300);
    let mut w = load(&s, &path, 1);
    assert_eq!(w.scan_and_mint_pegins(300).unwrap(), (0, true));
    assert_eq!(w.last_scanned_height, Some(300));
    assert_eq!(w.block_hashes.get(&300), Some(&block_hash(300, 300)));

    s.node.set_tip(301);
    s.node.set_deposit_height(301);
    s.node.fork_from(302);
    // Block 300 returned to its original hash; recover and mint block 301.
    let (minted, reorg) = w.scan_and_mint_pegins(300).unwrap();
    assert_eq!(minted, 1);
    assert!(reorg);
    assert_eq!(w.scan_and_mint_pegins(300).unwrap(), (0, false));
    assert!(!load(&s, &path, 1).payouts_halted());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn missing_hash_without_mints_rescans_the_cursor_block() {
    let s = setup(1, 300);
    s.node.set_deposit_height(999);
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(s.node.addr.clone()),
        s.watcher.pool_addr.clone(),
        s.watcher.pool_admin_token_hex.clone(),
        PEG_ADDR,
        &[BTC_ASSET_ID],
        1,
    );
    w.register_btc_deposit_address(
        BTC_DEPOSIT_ADDR,
        s.watcher.btc_deposit_intents.get(BTC_DEPOSIT_ADDR).unwrap().clone(),
    );
    w.last_scanned_height = Some(300);
    s.node.set_deposit_height(300);
    assert_eq!(w.scan_and_mint_pegins(300).unwrap(), (1, true));
    assert_eq!(w.scan_and_mint_pegins(300).unwrap(), (0, false));
}

#[test]
fn null_cursor_reconcile_keeps_null_and_rescans_unscanned_blocks() {
    // Defect 1: mint at 300 persisted before the end-of-block cursor update
    // (cursor still null), reorged, then re-included at 305. Clearing the
    // halt must not set the cursor to 304, which would skip Bob at 300.
    let s = setup(1, 310);
    s.node.set_deposit_height(305);
    s.node.set_second_deposit_height(300);
    let path = temp_state("null-cursor");
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(s.node.addr.clone()),
        s.watcher.pool_addr.clone(),
        s.watcher.pool_admin_token_hex.clone(),
        PEG_ADDR,
        &[BTC_ASSET_ID],
        1,
    );
    w.register_btc_deposit_address(
        BTC_DEPOSIT_ADDR,
        s.watcher.btc_deposit_intents.get(BTC_DEPOSIT_ADDR).unwrap().clone(),
    );
    w.record_minted_deposit(key(), 300);
    w.block_hashes.insert(300, "f".repeat(64));
    w.reversed_minted_txids.insert(key());
    let mut w = w.with_state_file(&path).unwrap();
    assert_eq!(w.clear_reorg_halt().unwrap(), 1);
    assert_eq!(w.last_scanned_height, None, "null cursor must stay null");
    assert_eq!(w.minted_heights.get(&key()), Some(&305));
    assert_eq!(w.block_hashes.get(&305), Some(&block_hash(305, u64::MAX)));
    drop(w);
    let mut w = load(&s, &path, 1);
    assert!(!w.payouts_halted(), "clear must survive restart");
    assert_eq!(w.last_scanned_height, None, "null cursor must survive restart");
    assert_eq!(w.minted_heights.get(&key()), Some(&305));
    assert_eq!(w.scan_and_mint_pegins(300).unwrap(), (1, false));
    assert!(w.minted_txids.contains(&format!("btc:{}:0", "b".repeat(64))));
    assert_eq!(s._pool.state.lock().unwrap().notes.len(), 1);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn written_off_only_bridge_with_missing_hash_rescans_cursor_block() {
    // Defect 2: every mint is written off, so no active credit needs the
    // fail-closed halt; a missing stored hash must rewind and rescan.
    let s = setup(1, 300);
    s.node.set_deposit_height(300);
    let path = temp_state("written-off-rescan");
    let orphan = format!("btc:{}:0", "e".repeat(64));
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(s.node.addr.clone()),
        s.watcher.pool_addr.clone(),
        s.watcher.pool_admin_token_hex.clone(),
        PEG_ADDR,
        &[BTC_ASSET_ID],
        1,
    );
    w.register_btc_deposit_address(
        BTC_DEPOSIT_ADDR,
        s.watcher.btc_deposit_intents.get(BTC_DEPOSIT_ADDR).unwrap().clone(),
    );
    w.last_scanned_height = Some(300);
    w.minted_txids.insert(orphan.clone());
    w.written_off_minted_txids.insert(orphan.clone());
    let mut w = w.with_state_file(&path).unwrap();
    assert_eq!(w.scan_and_mint_pegins(300).unwrap(), (1, true));
    assert!(!w.payouts_halted());
    assert!(w.written_off_minted_txids.contains(&orphan), "written-off key kept forever");
    assert!(w.minted_txids.contains(&orphan));
    assert!(w.minted_txids.contains(&key()), "replacement-block deposit must mint");
    assert_eq!(w.last_scanned_height, Some(300));
    assert_eq!(w.scan_and_mint_pegins(300).unwrap(), (0, false));
    assert_eq!(s._pool.state.lock().unwrap().notes.len(), 1);
    let w2 = load(&s, &path, 1);
    assert!(!w2.payouts_halted());
    assert!(w2.written_off_minted_txids.contains(&orphan), "written-off must survive restart");
    assert_eq!(w2.minted_heights.get(&key()), Some(&300));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn active_mint_with_missing_hash_still_halts_fail_closed() {
    // Negative: an active (not written-off) mint with no verifiable hash
    // must still halt and must not rewind the cursor.
    let s = setup(1, 300);
    s.node.set_deposit_height(300);
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(s.node.addr.clone()),
        s.watcher.pool_addr.clone(),
        s.watcher.pool_admin_token_hex.clone(),
        PEG_ADDR,
        &[BTC_ASSET_ID],
        1,
    );
    w.register_btc_deposit_address(
        BTC_DEPOSIT_ADDR,
        s.watcher.btc_deposit_intents.get(BTC_DEPOSIT_ADDR).unwrap().clone(),
    );
    w.last_scanned_height = Some(300);
    w.record_minted_deposit(key(), 300);
    assert_eq!(w.scan_and_mint_pegins(300).unwrap(), (0, true));
    assert!(w.payouts_halted(), "active mint must fail closed");
    assert!(w.reversed_minted_txids.contains(&key()));
    assert_eq!(w.last_scanned_height, Some(300));
    assert_eq!(s._pool.state.lock().unwrap().notes.len(), 0);
}
