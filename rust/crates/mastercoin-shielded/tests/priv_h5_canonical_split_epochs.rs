//! PRIV-H5: canonical peg-out chunks must be spread over successive epochs,
//! retained durably, and never re-split.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_shielded::l1_bridge::{
    split_canonical_denominations, L1BridgeWatcher, OmniRpcClient, PendingPegout,
};

const EXIT: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
const AMT_25_MSC: u64 = 25_0000_0000;

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("mc-priv-h5-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn spawn_ok_rpc() -> (
    String,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
    Arc<AtomicBool>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let sends = Arc::new(AtomicUsize::new(0));
    let sends_c = sends.clone();
    let amount = Arc::new(Mutex::new("10.00000000".to_string()));
    let amount_c = amount.clone();
    let confirmed = Arc::new(AtomicBool::new(false));
    let confirmed_c = confirmed.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = mock_flush_rpc(&req, &sends_c, &amount_c, &confirmed_c);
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
    (addr, sends, stop, handle, confirmed)
}

fn settle_pending(rpc: &str, confirmed: &AtomicBool, w: &mut L1BridgeWatcher, epoch: u32) {
    confirmed.store(false, Ordering::SeqCst);
    OmniRpcClient::new(rpc)
        .call_raw("generatetoaddress", "[1]")
        .expect("confirm");
    let (_sent, _) = w
        .flush_pegouts_for_epoch(epoch)
        .expect("settle confirmed payout");
    confirmed.store(false, Ordering::SeqCst);
}

fn mock_signed_tx(nonce: u32) -> (String, String) {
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
    let tx = mastercoin_wire::Transaction::deserialize(&raw).expect("minimal tx");
    (mastercoin_wire::hex::encode(&raw), tx.txid_hex())
}

fn mock_flush_rpc(
    req: &str,
    sends: &AtomicUsize,
    amount: &Mutex<String>,
    confirmed: &AtomicBool,
) -> String {
    if req.contains("walletcreatefundedpsbt") || req.contains("walletprocesspsbt") {
        return r#"{"result":{"psbt":"cHNidP8BAA==","complete":true},"error":null}"#.to_string();
    }
    if req.contains("finalizepsbt") || req.contains("signrawtransactionwithwallet") {
        let n = sends.load(Ordering::SeqCst) as u32 + 1;
        let (hex, _) = mock_signed_tx(n);
        return format!(r#"{{"result":{{"hex":"{hex}","complete":true}},"error":null}}"#);
    }
    if req.contains("omni_getbalance") {
        return r#"{"result":{"balance":"1000.00000000","reserved":"0.00000000","frozen":"0.00000000"},"error":null}"#.to_string();
    }
    if req.contains("omni_gettransaction") {
        if !confirmed.load(Ordering::SeqCst) {
            return format!(
                r#"{{"result":{{"type_int":0,"sendingaddress":"tb1qpeg","referenceaddress":"{}","propertyid":1,"amount":"{}","confirmations":0}},"error":null}}"#,
                EXIT,
                amount.lock().unwrap()
            );
        }
        return format!(
            r#"{{"result":{{"type_int":0,"sendingaddress":"tb1qpeg","referenceaddress":"{}","propertyid":1,"amount":"{}","valid":true,"confirmations":1}},"error":null}}"#,
            EXIT,
            amount.lock().unwrap()
        );
    }
    if req.contains("generatetoaddress") {
        confirmed.store(true, Ordering::SeqCst);
        return r#"{"result":["aa"],"error":null}"#.to_string();
    }
    if req.contains("listunspent") {
        return r#"{"result":[{"txid":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","vout":0,"scriptPubKey":"0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","amount":1.00000000}],"error":null}"#.to_string();
    }
    if req.contains("omni_createpayload_simplesend") {
        if let Some(params) = req.find("\"params\"") {
            let after = &req[params + 8..];
            if let Some(q1) = after.find('"') {
                let inner = &after[q1 + 1..];
                if let Some(q2) = inner.find('"') {
                    *amount.lock().unwrap() = inner[..q2].to_string();
                }
            }
        }
        return r#"{"result":"00000000000000010000000000000001","error":null}"#.to_string();
    }
    if req.contains("createrawtransaction") || req.contains("omni_createrawtx_") {
        let (hex, _) = mock_signed_tx(0);
        return format!(r#"{{"result":"{hex}","error":null}}"#);
    }
    if req.contains("sendrawtransaction") {
        let n = sends.fetch_add(1, Ordering::SeqCst) as u32 + 1;
        let (_, txid) = mock_signed_tx(n);
        return format!(r#"{{"result":"{txid}","error":null}}"#);
    }
    if req.contains("getmempoolentry") {
        if confirmed.load(Ordering::SeqCst) {
            return r#"{"result":null,"error":{"code":-5,"message":"Transaction not in mempool"}}"#
                .to_string();
        }
        return r#"{"result":{"vsize":100},"error":null}"#.to_string();
    }
    if req.contains("gettransaction") {
        let confs = if confirmed.load(Ordering::SeqCst) { 1 } else { 0 };
        return format!(
            r#"{{"result":{{"confirmations":{confs},"walletconflicts":[],"details":[{{"category":"send","abandoned":false}}]}},"error":null}}"#
        );
    }
    r#"{"result":null,"error":null}"#.to_string()
}

fn watcher(rpc: &str, state: Option<&std::path::Path>) -> L1BridgeWatcher {
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(rpc),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[1],
        1,
    );
    w.canonical_split_enabled = true;
    if let Some(path) = state {
        w = w.with_state_file(path).expect("state file");
        w.canonical_split_enabled = true;
    }
    w
}

fn queue_25(w: &mut L1BridgeWatcher) {
    w.queue_pegout(PendingPegout {
        asset_id: 1,
        amount_atomic: AMT_25_MSC,
        exit_address: EXIT.to_string(),
        release_after_epoch: 0,
        canonical_split_done: false,
        pegout_uid: String::new(),
    })
    .unwrap();
}

#[test]
fn priv_h5_spreads_chunks_across_successive_epochs_and_conserves_value() {
    let chunks = split_canonical_denominations(AMT_25_MSC, 6);
    assert_eq!(chunks.len(), 6);
    assert_eq!(chunks.iter().sum::<u64>(), AMT_25_MSC);

    let (rpc, sends, stop, handle, confirmed) = spawn_ok_rpc();
    let mut w = watcher(&rpc, None);
    queue_25(&mut w);

    let mut released_sum = 0u64;
    for epoch in 0..6u32 {
        let before_sum: u64 = if epoch == 0 {
            AMT_25_MSC
        } else {
            w.pending_pegouts.iter().map(|p| p.amount_atomic).sum()
        };
        let (sent, blocked) = w.flush_pegouts_for_epoch(epoch).unwrap();
        assert!(blocked.is_empty());
        assert!(sent.is_empty(), "epoch {epoch} broadcast stays pending");
        assert!(w.in_flight_pegout.is_some());
        settle_pending(&rpc, &confirmed, &mut w, epoch);
        assert_eq!(w.pending_pegouts.len(), (5 - epoch) as usize);
        assert!(w.pending_pegouts.iter().all(|p| p.canonical_split_done));
        let pending_sum: u64 = w.pending_pegouts.iter().map(|p| p.amount_atomic).sum();
        released_sum += before_sum - pending_sum;
        assert_eq!(pending_sum + released_sum, AMT_25_MSC);
    }
    assert!(w.pending_pegouts.is_empty());
    assert_eq!(sends.load(Ordering::SeqCst), 6);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn priv_h5_deferred_chunks_survive_restart_and_are_never_resplit() {
    let dir = unique_dir("persist");
    let path = dir.join("bridge-state.json");
    let (rpc, sends, stop, handle, confirmed) = spawn_ok_rpc();

    let mut w = watcher(&rpc, Some(&path));
    queue_25(&mut w);
    let (sent, _) = w.flush_pegouts_for_epoch(0).unwrap();
    assert!(sent.is_empty());
    settle_pending(&rpc, &confirmed, &mut w, 0);
    assert_eq!(w.pending_pegouts.len(), 5);
    let saved: Vec<(u64, u32, bool)> = w
        .pending_pegouts
        .iter()
        .map(|p| {
            (
                p.amount_atomic,
                p.release_after_epoch,
                p.canonical_split_done,
            )
        })
        .collect();
    drop(w);

    let mut w2 = watcher(&rpc, Some(&path));
    assert_eq!(w2.pending_pegouts.len(), 5);
    let reloaded: Vec<(u64, u32, bool)> = w2
        .pending_pegouts
        .iter()
        .map(|p| {
            (
                p.amount_atomic,
                p.release_after_epoch,
                p.canonical_split_done,
            )
        })
        .collect();
    assert_eq!(reloaded, saved);
    assert!(w2.pending_pegouts.iter().all(|p| p.canonical_split_done));

    // A remainder-sized deferred chunk must not be split again on the next epoch.
    let before: Vec<u64> = w2.pending_pegouts.iter().map(|p| p.amount_atomic).collect();
    let (sent2, _) = w2.flush_pegouts_for_epoch(1).unwrap();
    assert!(sent2.is_empty());
    settle_pending(&rpc, &confirmed, &mut w2, 1);
    assert_eq!(w2.pending_pegouts.len(), 4);
    for p in &w2.pending_pegouts {
        assert!(p.canonical_split_done);
        assert!(before.contains(&p.amount_atomic));
        assert_eq!(
            split_canonical_denominations(p.amount_atomic, 6).len() >= 1,
            true
        );
    }
    let pending_sum: u64 = w2.pending_pegouts.iter().map(|p| p.amount_atomic).sum();
    assert!(pending_sum < AMT_25_MSC);
    assert_eq!(sends.load(Ordering::SeqCst), 2);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn priv_h5_single_chunk_exit_releases_in_one_epoch() {
    let (rpc, sends, stop, handle, confirmed) = spawn_ok_rpc();
    let mut w = watcher(&rpc, None);
    w.queue_pegout(PendingPegout {
        asset_id: 1,
        amount_atomic: 1_000_000_000, // 10 MSC -> one canonical chunk
        exit_address: EXIT.to_string(),
        release_after_epoch: 0,
        canonical_split_done: false,
        pegout_uid: String::new(),
    })
    .unwrap();
    let chunks = split_canonical_denominations(1_000_000_000, 6);
    assert_eq!(chunks, vec![1_000_000_000]);

    let (sent, blocked) = w.flush_pegouts_for_epoch(0).unwrap();
    assert!(blocked.is_empty());
    assert!(sent.is_empty());
    settle_pending(&rpc, &confirmed, &mut w, 0);
    assert!(w.pending_pegouts.is_empty());
    assert_eq!(sends.load(Ordering::SeqCst), 1);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn priv_h5_immediate_flush_wrapper_releases_one_chunk_and_retains_the_rest() {
    let (rpc, sends, stop, handle, confirmed) = spawn_ok_rpc();
    let mut w = watcher(&rpc, None);
    queue_25(&mut w);

    let (sent, _) = w.flush_pegouts().unwrap();
    assert!(sent.is_empty());
    assert!(w.in_flight_pegout.is_some());
    assert_eq!(w.pending_pegouts.len(), 5);
    settle_pending(&rpc, &confirmed, &mut w, u32::MAX);
    // The mock stays confirmed for that flush, so the next chunk can settle too.
    assert!(w.pending_pegouts.len() <= 4);
    assert!(w.pending_pegouts.iter().all(|p| p.canonical_split_done));
    assert!(sends.load(Ordering::SeqCst) >= 1);
    assert!(sends.load(Ordering::SeqCst) <= 2);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn priv_h5_frozen_exit_is_not_split_and_partial_failure_conserves_value() {
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new("127.0.0.1:1"),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[1],
        1,
    );
    w.canonical_split_enabled = true;
    w.frozen_exit_addresses.insert(EXIT.to_string());
    queue_25(&mut w);
    let (sent, blocked) = w.flush_pegouts_for_epoch(0).unwrap();
    assert!(sent.is_empty());
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].amount_atomic, AMT_25_MSC);
    assert!(!blocked[0].canonical_split_done);

    let mut w_fail = L1BridgeWatcher::new(
        OmniRpcClient::new("127.0.0.1:1"),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[1],
        1,
    );
    w_fail.canonical_split_enabled = true;
    queue_25(&mut w_fail);
    assert!(w_fail.flush_pegouts_for_epoch(0).is_err());
    let mut total: u64 = w_fail.pending_pegouts.iter().map(|p| p.amount_atomic).sum();
    if let Some(flight) = &w_fail.in_flight_pegout {
        total += flight.pegout.amount_atomic;
        assert!(flight.pegout.canonical_split_done);
    }
    assert_eq!(total, AMT_25_MSC, "failed split flush must conserve value");
    assert!(
        w_fail
            .pending_pegouts
            .iter()
            .all(|p| p.canonical_split_done),
        "failed chunks must stay marked split so a retry cannot re-split them"
    );
}
