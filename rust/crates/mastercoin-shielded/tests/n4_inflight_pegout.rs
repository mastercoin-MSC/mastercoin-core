//! N4: flush peg-outs must survive a crash between the in-flight save and the
//! RPC, and an RPC timeout after the node accepted the payment must not pay twice.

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

const EXIT: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
const TXID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("mc-n4-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn pending(amount: u64) -> PendingPegout {
    PendingPegout {
        asset_id: 0,
        amount_atomic: amount,
        exit_address: EXIT.to_string(),
        release_after_epoch: 0,
        canonical_split_done: false,
    }
}

struct RpcState {
    sends: AtomicUsize,
    accepted: Mutex<bool>,
    timeout_after_accept: bool,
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
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("sendtoaddress") {
                        state.sends.fetch_add(1, Ordering::SeqCst);
                        *state.accepted.lock().unwrap() = true;
                        if state.timeout_after_accept {
                            r#"{"result":null,"error":{"code":-28,"message":"RPC timeout after accept"}}"#
                                .to_string()
                        } else {
                            format!(r#"{{"result":"{TXID}","error":null}}"#)
                        }
                    } else if req.contains("listtransactions") {
                        if *state.accepted.lock().unwrap() {
                            format!(
                                r#"{{"result":[{{"address":"{EXIT}","category":"send","amount":-0.00002000,"txid":"{TXID}"}}],"error":null}}"#
                            )
                        } else {
                            r#"{"result":[],"error":null}"#.to_string()
                        }
                    } else if req.contains("gettransaction") {
                        if *state.accepted.lock().unwrap() {
                            format!(r#"{{"result":{{"txid":"{TXID}"}},"error":null}}"#)
                        } else {
                            r#"{"result":null,"error":{"code":-5,"message":"Invalid or non-wallet transaction id"}}"#
                                .to_string()
                        }
                    } else {
                        r#"{"result":null,"error":null}"#.to_string()
                    };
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

fn watcher(rpc: &str, path: &std::path::Path) -> L1BridgeWatcher {
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(rpc),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[0, 1],
        1,
    )
    .with_state_file(path)
    .expect("state file");
    w.require_threshold_for_btc_pegouts = false;
    w
}

#[test]
fn n4_crash_between_inflight_save_and_rpc_does_not_lose_item() {
    let dir = unique_dir("crash");
    let path = dir.join("bridge-state.json");
    let state = Arc::new(RpcState {
        sends: AtomicUsize::new(0),
        accepted: Mutex::new(false),
        timeout_after_accept: false,
    });
    let (rpc, stop, handle) = spawn_rpc(state.clone());

    let mut w = watcher(&rpc, &path);
    w.queue_pegout(pending(2_000)).unwrap();
    // Simulate the persisted state that exists after the in-flight save and
    // before the RPC call: the item is gone from pending_pegouts and recorded
    // as in-flight with no txid yet.
    w.pending_pegouts.clear();
    w.in_flight_pegout = Some(InFlightPegout {
        pegout: pending(2_000),
        txid: None,
    });
    w.save_state().unwrap();
    drop(w);

    let mut w2 = watcher(&rpc, &path);
    assert!(w2.pending_pegouts.is_empty());
    assert!(
        w2.in_flight_pegout.is_some(),
        "crash must not lose the in-flight item"
    );
    let (sent, blocked) = w2.flush_pegouts_for_epoch(0).expect("reconcile and pay");
    assert!(blocked.is_empty());
    assert_eq!(sent.len(), 1);
    assert_eq!(
        state.sends.load(Ordering::SeqCst),
        1,
        "crash recovery must pay exactly once"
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
    let state = Arc::new(RpcState {
        sends: AtomicUsize::new(0),
        accepted: Mutex::new(false),
        timeout_after_accept: true,
    });
    let (rpc, stop, handle) = spawn_rpc(state.clone());

    let mut w = watcher(&rpc, &path);
    w.queue_pegout(pending(2_000)).unwrap();
    let err = w.flush_pegouts_for_epoch(0).unwrap_err();
    assert!(
        err.contains("timeout") || err.contains("omni rpc"),
        "timeout must surface, got: {err}"
    );
    assert_eq!(state.sends.load(Ordering::SeqCst), 1);
    assert!(w.in_flight_pegout.is_some());
    assert!(w.pending_pegouts.is_empty());
    drop(w);

    let mut w2 = watcher(&rpc, &path);
    let (sent, _) = w2
        .flush_pegouts_for_epoch(0)
        .expect("timeout reconcile must treat the accepted payment as settled");
    assert!(
        sent.is_empty(),
        "reconcile must not broadcast a second payment"
    );
    assert_eq!(
        state.sends.load(Ordering::SeqCst),
        1,
        "RPC timeout after accept must not pay twice"
    );
    assert!(w2.in_flight_pegout.is_none());
    assert!(w2.pending_pegouts.is_empty());

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}
