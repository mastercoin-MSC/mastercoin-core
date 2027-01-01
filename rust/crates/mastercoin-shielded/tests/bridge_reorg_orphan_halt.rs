//! Attack tests: a Bitcoin L1 reorg that orphans an already-minted peg-in must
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
    L1BridgeWatcher, OmniRpcClient, PendingPegout, BTC_ASSET_ID,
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
const EXIT_ADDR: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

struct MockNode {
    addr: String,
    tip: Arc<AtomicU64>,
    fork_from: Arc<AtomicU64>,
    deposit_height: Arc<AtomicU64>,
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
        let stop = Arc::new(AtomicBool::new(false));
        let (tip_c, fork_c, stop_c, dep_c) =
            (tip.clone(), fork_from.clone(), stop.clone(), deposit_height.clone());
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
        Self { addr, tip, fork_from, deposit_height, stop, handle: Some(handle) }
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

fn respond(req: &str, tip: u64, fork_from: u64, deposit_height: u64) -> String {
    if req.contains(r#""method":"getblockcount""#) {
        format!(r#"{{"result":{tip},"error":null}}"#)
    } else if req.contains(r#""method":"getblockhash""#) {
        let h: u64 = first_param(req).parse().unwrap();
        assert!(h <= tip, "bridge asked for block {h} above tip {tip}");
        format!(r#"{{"result":"{}","error":null}}"#, block_hash(h, fork_from))
    } else if req.contains(r#""method":"getblock""#) {
        let h = hash_to_height(first_param(req));
        let txs = if h == deposit_height && fork_from > deposit_height {
            format!(
                r#"[{{"txid":"{}","vin":[{{"txid":"{}","vout":0}}],"vout":[{{"value":0.00100000,"n":0,"scriptPubKey":{{"address":"{BTC_DEPOSIT_ADDR}"}}}}]}}]"#,
                "d".repeat(64),
                "9".repeat(64)
            )
        } else {
            "[]".to_string()
        };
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

fn queue_one_pegout(w: &mut L1BridgeWatcher) {
    w.queue_pegout(PendingPegout {
        asset_id: BTC_ASSET_ID,
        amount_atomic: 100_000,
        exit_address: EXIT_ADDR.to_string(),
        release_after_epoch: 0,
        canonical_split_done: false,
        pegout_uid: String::new(),
    })
    .expect("queue peg-out");
}

/// Attack: deposit mints a shielded note at 1 confirmation (the old default),
/// then a reorg orphans the deposit block. The attacker still holds the live
/// note and tries to exit it. The bridge must refuse the payout as halted —
/// not broadcast it — and keep the peg-out queued for operator review.
#[test]
fn reorg_orphaning_minted_deposit_halts_payouts() {
    let mut s = setup(1, DEPOSIT_HEIGHT);
    let (minted, reorged) = s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
    assert_eq!(minted, 1, "deposit must mint at 1 confirmation");
    assert!(!reorged);
    assert_eq!(s.watcher.minted_txids.len(), 1);

    queue_one_pegout(&mut s.watcher);

    // Reorg replaces the deposit block; the deposit is not re-included.
    s.node.fork_from(DEPOSIT_HEIGHT);
    s.node.set_tip(DEPOSIT_HEIGHT + 1);
    let (minted, reorged) = s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
    assert!(reorged, "scan must report the reorg");
    assert_eq!(minted, 0, "orphaned deposit must never re-mint");
    assert_eq!(
        s.watcher.minted_txids.len(),
        1,
        "minted key must stay recorded so it cannot be minted twice"
    );

    // The exit attempt is refused because the bridge is halted.
    let err = s
        .watcher
        .flush_pegouts_for_epoch(0)
        .expect_err("payout against an orphaned minted deposit must be refused");
    assert!(
        err.contains("halt"),
        "flush must fail as halted after an orphaned mint, got: {err}"
    );
    assert_eq!(
        s.watcher.pending_pegouts.len(),
        1,
        "halted flush must keep the peg-out queued, not drop or pay it"
    );
}

/// A reorg deeper than the old 1-confirmation default but shallower than the
/// new 6-confirmation mint depth must not halt the bridge: the minted deposit
/// block is still on the active chain, so payouts remain governed by the
/// normal path (here, the mock node refuses the L1 send itself).
#[test]
fn reorg_deeper_than_old_default_but_above_minted_block_does_not_halt() {
    let mut s = setup(6, DEPOSIT_HEIGHT + 5);
    // Six confirmations at tip 305: mint exactly once, cursor at 300.
    let (minted, _) = s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
    assert_eq!(minted, 1);
    assert_eq!(s.watcher.last_scanned_height, Some(DEPOSIT_HEIGHT));

    queue_one_pegout(&mut s.watcher);

    // Depth-3 reorg (blocks 303..=305 replaced): deeper than the old default
    // of 1, but the mint at block 300 keeps 6 confirmations on the new chain.
    s.node.fork_from(DEPOSIT_HEIGHT + 3);
    let (_minted, _reorged) = s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();

    let err = s
        .watcher
        .flush_pegouts_for_epoch(0)
        .expect_err("mock node refuses the L1 send; flush must still error");
    assert!(
        !err.contains("halt"),
        "a reorg that keeps the minted block must not halt payouts, got: {err}"
    );
    assert_eq!(s.watcher.pending_pegouts.len(), 1);
}

/// Even with the raised confirmation depth, a reorg deep enough to orphan the
/// minted block itself halts payouts instead of paying out unbacked notes.
#[test]
fn deep_reorg_past_raised_confirmation_depth_still_halts() {
    let mut s = setup(6, DEPOSIT_HEIGHT + 5);
    let (minted, _) = s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
    assert_eq!(minted, 1);

    queue_one_pegout(&mut s.watcher);

    // Depth-7 reorg from tip 306 orphans the minted block 300 (fork at 300).
    s.node.fork_from(DEPOSIT_HEIGHT);
    s.node.set_tip(DEPOSIT_HEIGHT + 6);
    let (_minted, reorged) = s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
    assert!(reorged);

    let err = s
        .watcher
        .flush_pegouts_for_epoch(0)
        .expect_err("payout must be refused after a deep orphaning reorg");
    assert!(err.contains("halt"), "expected halt refusal, got: {err}");
    assert_eq!(s.watcher.pending_pegouts.len(), 1);
}

/// B-1: mint persisted mid-block at 300, cursor 299, no hash for 300 must halt on load.
#[test]
fn minted_height_without_block_hash_halts_on_load() {
    let path = std::env::temp_dir().join(format!("mc-b1-{}-{}.json", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    let _ = std::fs::remove_file(&path);
    let mut s = setup(1, DEPOSIT_HEIGHT);
    let key = format!("btc:{}:0", "d".repeat(64));
    s.watcher.record_minted_deposit(key.clone(), DEPOSIT_HEIGHT);
    s.watcher.block_hashes.insert(299, format!("{:064x}", 299u64));
    s.watcher.last_scanned_height = Some(299);
    s.watcher.state_path = Some(path.clone());
    s.watcher.save_state().unwrap();
    let w2 = L1BridgeWatcher::new(OmniRpcClient::new("127.0.0.1:1"), "127.0.0.1:1", "00", PEG_ADDR, &[BTC_ASSET_ID], 1).with_state_file(&path).unwrap();
    assert!(w2.payouts_halted(), "minted height with no tracked hash must halt on load");
    assert!(w2.reversed_minted_txids.contains(&key));
    let _ = std::fs::remove_file(&path);
}

/// B-2: re-confirmed deposit refreshes height without re-minting; second reorg halts.
#[test]
fn reconfirmed_deposit_refreshes_height_and_second_reorg_halts() {
    let mut s = setup(1, DEPOSIT_HEIGHT);
    assert_eq!(s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap().0, 1);
    let key = s.watcher.minted_txids.iter().next().unwrap().clone();
    s.node.fork_from(DEPOSIT_HEIGHT);
    s.node.set_tip(DEPOSIT_HEIGHT + 1);
    assert!(s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap().1);
    assert!(s.watcher.payouts_halted());
    // The deposit is still absent: clearing must fail and leave the halt.
    assert!(s.watcher.clear_reorg_halt().unwrap_err().contains("remains halted"));
    assert!(s.watcher.payouts_halted());
    s.node.unfork();
    s.node.set_deposit_height(DEPOSIT_HEIGHT + 1);
    s.node.set_tip(DEPOSIT_HEIGHT + 2);
    assert_eq!(s.watcher.clear_reorg_halt().unwrap(), 1);
    assert_eq!(s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap().0, 0);
    assert_eq!(s.watcher.minted_heights.get(&key), Some(&(DEPOSIT_HEIGHT + 1)));
    queue_one_pegout(&mut s.watcher);
    s.node.fork_from(DEPOSIT_HEIGHT + 1);
    let _ = s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
    assert!(s.watcher.payouts_halted(), "second reorg orphaning re-confirmed height must halt");
    assert!(s.watcher.flush_pegouts_for_epoch(0).unwrap_err().contains("halt"));
}

/// M-1: cursor with no stored hash fails closed.
#[test]
fn missing_stored_hash_for_cursor_fails_closed() {
    let mut s = setup(1, DEPOSIT_HEIGHT);
    assert_eq!(s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap().0, 1);
    s.watcher.block_hashes.clear();
    let _ = s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
    assert!(s.watcher.payouts_halted(), "unverifiable cursor must halt");
}
