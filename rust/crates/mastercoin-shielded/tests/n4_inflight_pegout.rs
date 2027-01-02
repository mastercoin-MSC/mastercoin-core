//! N4: flush peg-outs bind a signed raw transaction and txid before broadcast.
//! Recovery uses that identity only. Address-and-amount wallet matching is unsound.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_shielded::l1_bridge::{
    InFlightPegout, L1BridgeWatcher, OmniRpcClient, PendingPegout,
};
use mastercoin_wire::Transaction;

const EXIT: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
const OLD_TXID: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("mc-n4-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn pending(asset_id: u32, amount: u64) -> PendingPegout {
    PendingPegout {
        asset_id,
        amount_atomic: amount,
        exit_address: EXIT.to_string(),
        release_after_epoch: 0,
        canonical_split_done: false,
        pegout_uid: String::new(),
    }
}

fn signed_tx(nonce: u32) -> (String, String) {
    let mut raw = Vec::new();
    raw.extend_from_slice(&1i32.to_le_bytes());
    raw.push(1);
    raw.extend_from_slice(&[0u8; 32]);
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.push(0);
    raw.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    raw.push(1);
    raw.extend_from_slice(&2_000u64.to_le_bytes());
    raw.push(0);
    raw.extend_from_slice(&nonce.to_le_bytes());
    let tx = Transaction::deserialize(&raw).expect("minimal tx");
    (mastercoin_wire::hex::encode(&raw), tx.txid_hex())
}

struct RpcState {
    prepares: AtomicUsize,
    sends: AtomicUsize,
    known: Mutex<BTreeSet<String>>,
    last_hex: Mutex<String>,
    last_omni_amount: Mutex<String>,
    timeout_after_accept: bool,
    hide_from_recent_history: bool,
    seed_old_same_amount_send: bool,
    conflicted: bool,
    omni_invalid: bool,
    omni_lookup_error: bool,
    omni_balance_short: bool,
    confirmed: AtomicBool,
    evicted: AtomicBool,
}

fn extract_quoted_amount(req: &str) -> Option<String> {
    let idx = req.find("omni_createpayload_simplesend")?;
    let rest = &req[idx..];
    let params = rest.find("\"params\"")?;
    let after = &rest[params + 8..];
    let q1 = after.find('"')?;
    let inner = &after[q1 + 1..];
    let q2 = inner.find('"')?;
    Some(inner[..q2].to_string())
}

fn extract_raw_hex(req: &str) -> Option<String> {
    let key = "sendrawtransaction";
    let idx = req.find(key)?;
    let rest = &req[idx..];
    let start = rest.find('[')?;
    let after = &rest[start + 1..];
    let q1 = after.find('"')?;
    let inner = &after[q1 + 1..];
    let q2 = inner.find('"')?;
    Some(inner[..q2].to_string())
}

fn spawn_rpc(state: Arc<RpcState>) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 16384];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = rpc_body(&req, &state);
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(http.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, handle)
}

fn rpc_body(req: &str, state: &RpcState) -> String {
    if req.contains("walletcreatefundedpsbt") || req.contains("walletprocesspsbt") {
        return r#"{"result":{"psbt":"cHNidP8BAA==","complete":true},"error":null}"#.to_string();
    }
    if req.contains("finalizepsbt") || req.contains("signrawtransactionwithwallet") {
        let n = state.prepares.fetch_add(1, Ordering::SeqCst) as u32 + 1;
        let (hex, _) = signed_tx(n);
        *state.last_hex.lock().unwrap() = hex.clone();
        return format!(r#"{{"result":{{"hex":"{hex}","complete":true}},"error":null}}"#);
    }
    if req.contains("omni_getbalance") {
        if state.omni_balance_short {
            return r#"{"result":{"balance":"0.00000000","reserved":"0.00000000","frozen":"0.00000000"},"error":null}"#.to_string();
        }
        return r#"{"result":{"balance":"1000.00000000","reserved":"0.00000000","frozen":"0.00000000"},"error":null}"#.to_string();
    }
    if req.contains("omni_gettransaction") {
        if state.omni_lookup_error {
            return r#"{"result":null,"error":{"code":-18,"message":"No wallet is loaded"}}"#.to_string();
        }
        let amount = state.last_omni_amount.lock().unwrap().clone();
        if !state.confirmed.load(Ordering::SeqCst) {
            return format!(
                r#"{{"result":{{"txid":"00","type_int":0,"sendingaddress":"tb1qpeg","referenceaddress":"{EXIT}","propertyid":1,"amount":"{amount}","confirmations":0}},"error":null}}"#
            );
        }
        let valid = if state.omni_invalid { "false" } else { "true" };
        return format!(
            r#"{{"result":{{"txid":"00","type_int":0,"sendingaddress":"tb1qpeg","referenceaddress":"{EXIT}","propertyid":1,"amount":"{amount}","valid":{valid},"confirmations":1}},"error":null}}"#
        );
    }
    if req.contains("listunspent") {
        return r#"{"result":[{"txid":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","vout":0,"scriptPubKey":"0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","amount":1.00000000}],"error":null}"#.to_string();
    }
    if req.contains("omni_createpayload_simplesend") {
        if let Some(amount) = extract_quoted_amount(req) {
            *state.last_omni_amount.lock().unwrap() = amount;
        }
        return r#"{"result":"00000000000000010000000000000001","error":null}"#.to_string();
    }
    if req.contains("createrawtransaction") || req.contains("omni_createrawtx_") {
        let hex = state.last_hex.lock().unwrap().clone();
        let hex = if hex.is_empty() {
            signed_tx(0).0
        } else {
            hex
        };
        return format!(r#"{{"result":"{hex}","error":null}}"#);
    }
    if req.contains("sendrawtransaction") {
        state.sends.fetch_add(1, Ordering::SeqCst);
        let hex = extract_raw_hex(req).unwrap_or_else(|| state.last_hex.lock().unwrap().clone());
        let txid = Transaction::deserialize(&mastercoin_wire::hex::decode(&hex).unwrap())
            .unwrap()
            .txid_hex();
        state.known.lock().unwrap().insert(txid.clone());
        state.evicted.store(false, Ordering::SeqCst);
        if state.timeout_after_accept {
            return r#"{"result":null,"error":{"code":-28,"message":"RPC timeout after accept"}}"#
                .to_string();
        }
        return format!(r#"{{"result":"{txid}","error":null}}"#);
    }
    if req.contains("getmempoolentry") {
        if state.evicted.load(Ordering::SeqCst) || state.confirmed.load(Ordering::SeqCst) {
            return r#"{"result":null,"error":{"code":-5,"message":"Transaction not in mempool"}}"#
                .to_string();
        }
        return r#"{"result":{"vsize":100},"error":null}"#.to_string();
    }
    if req.contains("gettransaction") {
        let known = state.known.lock().unwrap();
        if known.iter().any(|txid| req.contains(txid)) {
            let txid = known.iter().find(|txid| req.contains(*txid)).unwrap();
            if state.conflicted {
                return format!(
                    r#"{{"result":{{"txid":"{txid}","confirmations":-1,"walletconflicts":["dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"],"details":[{{"category":"send","abandoned":false}}]}},"error":null}}"#
                );
            }
            let confs = if state.confirmed.load(Ordering::SeqCst) { 1 } else { 0 };
            return format!(
                r#"{{"result":{{"txid":"{txid}","confirmations":{confs},"walletconflicts":[],"details":[{{"category":"send","abandoned":false}}]}},"error":null}}"#
            );
        }
        return r#"{"result":null,"error":{"code":-5,"message":"Invalid or non-wallet transaction id"}}"#
            .to_string();
    }
    if req.contains("generatetoaddress") {
        state.confirmed.store(true, Ordering::SeqCst);
        return r#"{"result":["aa"],"error":null}"#.to_string();
    }
    if req.contains("listtransactions") || req.contains("omni_listtransactions") {
        // Deliberately useless for recovery: either empty or an older same-amount send.
        if state.hide_from_recent_history {
            return r#"{"result":[],"error":null}"#.to_string();
        }
        if state.seed_old_same_amount_send {
            return format!(
                r#"{{"result":[{{"address":"{EXIT}","referenceaddress":"{EXIT}","category":"send","propertyid":1,"amount":"-10.00000000","txid":"{OLD_TXID}"}}],"error":null}}"#
            );
        }
        return r#"{"result":[],"error":null}"#.to_string();
    }
    r#"{"result":null,"error":null}"#.to_string()
}

fn confirm(rpc: &str) {
    OmniRpcClient::new(rpc)
        .call_raw("generatetoaddress", "[1]")
        .expect("confirm mock block");
}

fn watcher(rpc: &str, path: &std::path::Path, assets: &[u32]) -> L1BridgeWatcher {
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(rpc),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        assets,
        1,
    )
    .with_state_file(path)
    .expect("state file");
    w.require_threshold_for_btc_pegouts = false;
    w
}

fn base_state() -> RpcState {
    RpcState {
        prepares: AtomicUsize::new(0),
        sends: AtomicUsize::new(0),
        known: Mutex::new(BTreeSet::new()),
        last_hex: Mutex::new(String::new()),
        last_omni_amount: Mutex::new("10.00000000".to_string()),
        timeout_after_accept: false,
        hide_from_recent_history: false,
        seed_old_same_amount_send: false,
        conflicted: false,
        omni_invalid: false,
        omni_lookup_error: false,
        omni_balance_short: false,
        confirmed: AtomicBool::new(false),
        evicted: AtomicBool::new(false),
    }
}

#[test]
fn n4_crash_between_inflight_save_and_rpc_does_not_lose_item() {
    let dir = unique_dir("crash");
    let path = dir.join("bridge-state.json");
    let state = Arc::new(base_state());
    let (rpc, stop, handle) = spawn_rpc(state.clone());

    let (raw, txid) = signed_tx(7);
    let mut w = watcher(&rpc, &path, &[0, 1]);
    w.queue_pegout(pending(0, 2_000)).unwrap();
    let queued = w.pending_pegouts[0].clone();
    w.pending_pegouts.clear();
    w.in_flight_pegout = Some(InFlightPegout {
        pegout: queued,
        txid,
        raw_tx_hex: raw,
    });
    w.save_state().unwrap();
    drop(w);

    let mut w2 = watcher(&rpc, &path, &[0, 1]);
    assert!(w2.pending_pegouts.is_empty());
    assert!(
        w2.in_flight_pegout.is_some(),
        "crash must not lose the in-flight item"
    );
    let (_sent, blocked) = w2.flush_pegouts_for_epoch(0).expect("reconcile and pay");
    assert!(blocked.is_empty());
    assert_eq!(
        state.sends.load(Ordering::SeqCst),
        1,
        "crash recovery must broadcast the bound transaction exactly once"
    );
    assert!(w2.pending_pegouts.is_empty());
    assert!(w2.in_flight_pegout.is_none());

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn n4_rpc_timeout_after_accept_does_not_pay_twice() {
    let dir = unique_dir("timeout");
    let path = dir.join("bridge-state.json");
    let mut cfg = base_state();
    cfg.timeout_after_accept = true;
    cfg.hide_from_recent_history = true;
    let state = Arc::new(cfg);
    let (rpc, stop, handle) = spawn_rpc(state.clone());

    let mut w = watcher(&rpc, &path, &[0, 1]);
    w.queue_pegout(pending(0, 2_000)).unwrap();
    let err = w.flush_pegouts_for_epoch(0).unwrap_err();
    assert!(
        err.contains("timeout") || err.contains("omni rpc"),
        "timeout must surface, got: {err}"
    );
    assert_eq!(state.sends.load(Ordering::SeqCst), 1);
    assert!(w.in_flight_pegout.is_some());
    assert!(w.pending_pegouts.is_empty());
    drop(w);

    let mut w2 = watcher(&rpc, &path, &[0, 1]);
    let (sent, _) = w2
        .flush_pegouts_for_epoch(0)
        .expect("timeout reconcile must treat the accepted txid as settled");
    assert!(
        sent.is_empty(),
        "reconcile must not broadcast a second payment"
    );
    assert_eq!(
        state.sends.load(Ordering::SeqCst),
        1,
        "RPC timeout after accept must not pay twice even when history is empty"
    );
    assert!(w2.in_flight_pegout.is_none());
    assert!(w2.pending_pegouts.is_empty());

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn n4_second_equal_split_chunk_is_not_matched_to_the_first_send() {
    let dir = unique_dir("split");
    let path = dir.join("bridge-state.json");
    let mut cfg = base_state();
    cfg.seed_old_same_amount_send = true;
    let state = Arc::new(cfg);
    let (rpc, stop, handle) = spawn_rpc(state.clone());

    let mut w = watcher(&rpc, &path, &[0, 1]);
    w.canonical_split_enabled = true;
    // 25 MSC splits into 10 + 10 + 5. Pay the first chunk, then crash on the second 10.
    w.queue_pegout(pending(1, 25_0000_0000)).unwrap();
    let (sent, _) = w.flush_pegouts_for_epoch(0).expect("first chunk broadcast");
    assert!(sent.is_empty(), "unconfirmed Omni payout stays pending");
    assert!(w.in_flight_pegout.is_some());
    assert_eq!(state.sends.load(Ordering::SeqCst), 1);
    confirm(&rpc);
    let (sent_confirmed, _) = w.flush_pegouts_for_epoch(0).expect("confirm first chunk");
    assert_eq!(sent_confirmed.len(), 0, "settlement does not rebroadcast");
    assert!(w.in_flight_pegout.is_none());
    assert_eq!(state.sends.load(Ordering::SeqCst), 1);
    let pending_after_first = w.pending_pegouts.len();
    assert!(
        pending_after_first >= 2,
        "split must leave later chunks queued"
    );

    let second = w
        .pending_pegouts
        .iter()
        .find(|p| p.release_after_epoch <= 1 && p.amount_atomic == 10_0000_0000)
        .cloned()
        .expect("second 10 MSC chunk");
    let (raw, txid) = signed_tx(99);
    w.pending_pegouts.retain(|p| p.pegout_uid != second.pegout_uid);
    w.in_flight_pegout = Some(InFlightPegout {
        pegout: second,
        txid,
        raw_tx_hex: raw,
    });
    w.save_state().unwrap();
    drop(w);

    let mut w2 = watcher(&rpc, &path, &[0, 1]);
    w2.canonical_split_enabled = true;
    state.confirmed.store(false, Ordering::SeqCst);
    let (_sent2, _) = w2
        .flush_pegouts_for_epoch(1)
        .expect("second chunk must still be broadcast");
    assert_eq!(
        state.sends.load(Ordering::SeqCst),
        2,
        "the second 10 MSC chunk must broadcast its own bound tx, not match the first send"
    );
    assert!(w2.in_flight_pegout.is_some());
    confirm(&rpc);
    w2.flush_pegouts_for_epoch(1)
        .expect("confirmed second chunk settles");
    assert!(w2.in_flight_pegout.is_none());
    assert_eq!(state.sends.load(Ordering::SeqCst), 2);
    assert_eq!(
        w2.pending_pegouts.len(),
        pending_after_first - 1,
        "paying the second chunk must not drop the other deferred chunks"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn n4_older_same_amount_send_does_not_drop_a_new_exit() {
    let dir = unique_dir("older");
    let path = dir.join("bridge-state.json");
    let mut cfg = base_state();
    cfg.seed_old_same_amount_send = true;
    let state = Arc::new(cfg);
    let (rpc, stop, handle) = spawn_rpc(state.clone());

    let (raw, txid) = signed_tx(3);
    let mut w = watcher(&rpc, &path, &[0, 1]);
    w.queue_pegout(pending(1, 10_0000_0000)).unwrap();
    let queued = w.pending_pegouts[0].clone();
    w.pending_pegouts.clear();
    w.in_flight_pegout = Some(InFlightPegout {
        pegout: queued,
        txid,
        raw_tx_hex: raw,
    });
    w.save_state().unwrap();
    drop(w);

    let mut w2 = watcher(&rpc, &path, &[0, 1]);
    w2.flush_pegouts_for_epoch(0)
        .expect("new exit must still be broadcast");
    assert_eq!(
        state.sends.load(Ordering::SeqCst),
        1,
        "an older same-amount wallet send must not settle a new exit"
    );
    assert!(w2.in_flight_pegout.is_some());
    confirm(&rpc);
    w2.flush_pegouts_for_epoch(0)
        .expect("confirmed exit settles once");
    assert!(w2.in_flight_pegout.is_none());
    assert!(w2.pending_pegouts.is_empty());
    assert_eq!(state.sends.load(Ordering::SeqCst), 1);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn n4_conflicted_wallet_payout_keeps_journal_and_halts() {
    let dir = unique_dir("conflict");
    let path = dir.join("bridge-state.json");
    let mut cfg = base_state();
    cfg.conflicted = true;
    let state = Arc::new(cfg);
    let (rpc, stop, handle) = spawn_rpc(state.clone());

    let (raw, txid) = signed_tx(5);
    state.known.lock().unwrap().insert(txid.clone());
    let mut w = watcher(&rpc, &path, &[0, 1]);
    w.queue_pegout(pending(0, 2_000)).unwrap();
    let queued = w.pending_pegouts[0].clone();
    w.pending_pegouts.clear();
    w.in_flight_pegout = Some(InFlightPegout {
        pegout: queued,
        txid,
        raw_tx_hex: raw,
    });
    w.save_state().unwrap();
    drop(w);

    let mut w2 = watcher(&rpc, &path, &[0, 1]);
    let err = w2
        .flush_pegouts_for_epoch(0)
        .expect_err("conflicted payout must halt");
    assert!(
        err.contains("conflicted") || err.contains("operator review"),
        "got: {err}"
    );
    assert!(
        w2.in_flight_pegout.is_some(),
        "conflicted payout must keep the journal"
    );
    assert_eq!(state.sends.load(Ordering::SeqCst), 0);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn n4_omni_invalid_payout_is_not_settled() {
    let dir = unique_dir("omni-invalid");
    let path = dir.join("bridge-state.json");
    let mut cfg = base_state();
    cfg.omni_invalid = true;
    let state = Arc::new(cfg);
    let (rpc, stop, handle) = spawn_rpc(state.clone());

    let mut w = watcher(&rpc, &path, &[0, 1]);
    w.queue_pegout(pending(1, 10_0000_0000)).unwrap();
    let (sent, _) = w
        .flush_pegouts_for_epoch(0)
        .expect("unconfirmed Omni payout stays pending");
    assert!(sent.is_empty());
    assert_eq!(state.sends.load(Ordering::SeqCst), 1);
    assert!(w.in_flight_pegout.is_some());
    confirm(&rpc);
    let err = w
        .flush_pegouts_for_epoch(0)
        .expect_err("confirmed invalid Omni payout must halt");
    assert!(
        err.contains("invalid") || err.contains("operator review"),
        "got: {err}"
    );
    assert!(
        w.in_flight_pegout.is_some(),
        "Omni-invalid payout must keep the journal"
    );
    assert_eq!(state.sends.load(Ordering::SeqCst), 1);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn n4_omni_pending_then_confirmed_settles_exactly_once() {
    let dir = unique_dir("pending");
    let path = dir.join("bridge-state.json");
    let state = Arc::new(base_state());
    let (rpc, stop, handle) = spawn_rpc(state.clone());

    let mut w = watcher(&rpc, &path, &[0, 1]);
    w.queue_pegout(pending(1, 10_0000_0000)).unwrap();
    w.queue_pegout(pending(1, 20_0000_0000)).unwrap();
    let (sent, _) = w.flush_pegouts_for_epoch(0).expect("broadcast stays pending");
    assert!(sent.is_empty());
    assert_eq!(state.sends.load(Ordering::SeqCst), 1);
    assert!(w.in_flight_pegout.is_some());
    assert_eq!(
        w.pending_pegouts.len(),
        1,
        "unsent exit must stay queued while the payout is pending"
    );

    let (sent_again, _) = w
        .flush_pegouts_for_epoch(0)
        .expect("pending payout returns normally");
    assert!(sent_again.is_empty());
    assert_eq!(state.sends.load(Ordering::SeqCst), 1);
    assert!(w.in_flight_pegout.is_some());
    assert_eq!(w.pending_pegouts.len(), 1);

    confirm(&rpc);
    w.flush_pegouts_for_epoch(0)
        .expect("confirmed payout settles");
    assert_eq!(
        state.sends.load(Ordering::SeqCst),
        2,
        "settling the first payout must not rebroadcast it; the preserved exit may broadcast next"
    );
    w.flush_pegouts_for_epoch(0)
        .expect("repeat flush must not pay the settled exit again");
    assert_eq!(state.sends.load(Ordering::SeqCst), 2);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn n4_load_rejects_the_same_exit_in_pending_and_in_flight() {
    let dir = unique_dir("dup");
    let path = dir.join("bridge-state.json");
    let state = Arc::new(base_state());
    let (rpc, stop, handle) = spawn_rpc(state.clone());

    let (raw, txid) = signed_tx(4);
    let mut w = watcher(&rpc, &path, &[0, 1]);
    w.queue_pegout(pending(0, 2_000)).unwrap();
    let queued = w.pending_pegouts[0].clone();
    w.in_flight_pegout = Some(InFlightPegout {
        pegout: queued,
        txid,
        raw_tx_hex: raw,
    });
    // Leave the same exit in pending_pegouts as well.
    w.save_state().unwrap();
    drop(w);

    let loaded = L1BridgeWatcher::new(
        OmniRpcClient::new(&rpc),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[0, 1],
        1,
    )
    .with_state_file(&path);
    let err = match loaded {
        Ok(_) => panic!("duplicate pending+in-flight exit must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.contains("pending_pegouts and in_flight_pegout"),
        "got: {err}"
    );
    assert_eq!(state.sends.load(Ordering::SeqCst), 0);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn n4_evicted_zero_conf_payout_is_rebroadcast_not_settled() {
    let dir = unique_dir("evicted");
    let path = dir.join("bridge-state.json");
    let cfg = base_state();
    cfg.evicted.store(true, Ordering::SeqCst);
    let state = Arc::new(cfg);
    let (rpc, stop, handle) = spawn_rpc(state.clone());

    let (raw, txid) = signed_tx(8);
    state.known.lock().unwrap().insert(txid.clone());
    let mut w = watcher(&rpc, &path, &[0, 1]);
    w.queue_pegout(pending(0, 2_000)).unwrap();
    let queued = w.pending_pegouts[0].clone();
    w.pending_pegouts.clear();
    w.in_flight_pegout = Some(InFlightPegout {
        pegout: queued,
        txid,
        raw_tx_hex: raw,
    });
    w.save_state().unwrap();
    drop(w);

    let mut w2 = watcher(&rpc, &path, &[0, 1]);
    w2.flush_pegouts_for_epoch(0)
        .expect("evicted payout must be rebroadcast");
    assert_eq!(
        state.sends.load(Ordering::SeqCst),
        1,
        "an evicted 0-conf wallet tx must be rebroadcast"
    );
    assert!(w2.in_flight_pegout.is_none());

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn n4_omni_rejects_exodus_peg_and_cross_network_destinations() {
    let dir = unique_dir("dest");
    let path = dir.join("bridge-state.json");
    let state = Arc::new(base_state());
    let (rpc, stop, handle) = spawn_rpc(state.clone());
    let mut w = watcher(&rpc, &path, &[0, 1]);

    for bad in [
        "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
        "tb1qpeg",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    ] {
        let err = w
            .queue_pegout(PendingPegout {
                asset_id: 1,
                amount_atomic: 10_0000_0000,
                exit_address: bad.to_string(),
                release_after_epoch: 0,
                canonical_split_done: false,
                pegout_uid: String::new(),
            })
            .expect_err(bad);
        assert!(!err.is_empty(), "{bad}");
    }
    assert!(w.pending_pegouts.is_empty());
    assert_eq!(state.sends.load(Ordering::SeqCst), 0);

    let peg_bcrt = mastercoin_wire::Address::p2wpkh_from_pubkey(&[7u8; 33], mastercoin_wire::Network::Regtest)
        .encode();
    let legacy = mastercoin_wire::Address::p2pkh_from_pubkey(&[8u8; 33], mastercoin_wire::Network::Testnet)
        .encode();
    let mut regtest = watcher(&rpc, &path, &[0, 1]);
    regtest.peg_address = peg_bcrt;
    regtest.network = mastercoin_wire::Network::Regtest;
    regtest
        .queue_pegout(PendingPegout {
            asset_id: 0,
            amount_atomic: 70_000,
            exit_address: legacy.clone(),
            release_after_epoch: 0,
            canonical_split_done: false,
            pegout_uid: String::new(),
        })
        .expect("regtest legacy exit under a bcrt peg");
    let bcrt_exit = mastercoin_wire::Address::p2wpkh_from_pubkey(&[9u8; 33], mastercoin_wire::Network::Regtest)
        .encode();
    regtest
        .queue_pegout(PendingPegout {
            asset_id: 1,
            amount_atomic: 10_0000_0000,
            exit_address: bcrt_exit,
            release_after_epoch: 0,
            canonical_split_done: false,
            pegout_uid: String::new(),
        })
        .expect("regtest witness Omni exit");

    w.network = mastercoin_wire::Network::Mainnet;
    let err = w
        .queue_pegout(PendingPegout {
            asset_id: 1,
            amount_atomic: 10_0000_0000,
            exit_address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
            release_after_epoch: 0,
            canonical_split_done: false,
            pegout_uid: String::new(),
        })
        .expect_err("mainnet Omni witness destination");
    assert!(err.contains("P2PKH") || err.contains("P2SH"), "got: {err}");

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}
