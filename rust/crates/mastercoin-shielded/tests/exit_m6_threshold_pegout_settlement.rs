//! EXIT-M6: threshold BTC peg-out settlement must be durable before broadcast.
//!
//! A restart, persistence failure, ambiguous RPC error, or repeat submission
//! must reuse the same signed transaction and must never double-pay.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_shielded::l1_bridge::{
    build_btc_threshold_pegout, sign_btc_threshold_pegout, BtcMultisigVaultConfig, BtcVaultUtxo,
    L1BridgeWatcher, OmniRpcClient, PendingPegout, BTC_ASSET_ID,
};
use mastercoin_tx::SecretKey;
use mastercoin_wire::{hex, Address, Network, OutPoint, Transaction};

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("mc-exit-m6-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

struct SignedPegout {
    vault: BtcMultisigVaultConfig,
    proposal: mastercoin_shielded::l1_bridge::BtcThresholdPegoutProposal,
    bundles: Vec<mastercoin_shielded::l1_bridge::BtcPegoutOperatorBundle>,
    exit_addr: String,
}

fn signed_pegout() -> SignedPegout {
    let sk1 = SecretKey::from_bytes([0x11u8; 32], Network::Testnet).unwrap();
    let sk2 = SecretKey::from_bytes([0x22u8; 32], Network::Testnet).unwrap();
    let sk3 = SecretKey::from_bytes([0x33u8; 32], Network::Testnet).unwrap();
    let vault = BtcMultisigVaultConfig::new(
        2,
        vec![
            sk1.compressed_pubkey(),
            sk2.compressed_pubkey(),
            sk3.compressed_pubkey(),
        ],
        Network::Testnet,
    )
    .unwrap();
    let exit_addr =
        Address::p2wpkh_from_pubkey(&sk3.compressed_pubkey(), Network::Testnet).encode();
    let utxos = vec![BtcVaultUtxo {
        outpoint: OutPoint::from_display_hex(&"dd".repeat(32), 0).unwrap(),
        amount_sat: 120_000,
    }];
    let proposal =
        build_btc_threshold_pegout(&vault, utxos, &exit_addr, 70_000, 1_000, 3).expect("proposal");
    let bundles = vec![
        sign_btc_threshold_pegout(&vault, &proposal, &sk1).unwrap(),
        sign_btc_threshold_pegout(&vault, &proposal, &sk2).unwrap(),
    ];
    SignedPegout {
        vault,
        proposal,
        bundles,
        exit_addr,
    }
}

enum RpcMode {
    Accept,
    Fail,
}

fn spawn_rawtx_rpc(
    mode: Arc<Mutex<RpcMode>>,
) -> (
    String,
    Arc<Mutex<Vec<String>>>,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = vec![0u8; 256 * 1024];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = if req.contains("sendrawtransaction") {
                        calls_c.fetch_add(1, Ordering::SeqCst);
                        let raw = extract_raw_hex(&req).unwrap_or_default();
                        seen_c.lock().unwrap().push(raw.clone());
                        match *mode.lock().unwrap() {
                            RpcMode::Fail => {
                                r#"{"result":null,"error":{"code":-26,"message":"connection dropped after submit"}}"#
                                    .to_string()
                            }
                            RpcMode::Accept => {
                                let txid = Transaction::deserialize(&hex::decode(&raw).unwrap())
                                    .unwrap()
                                    .txid_hex();
                                format!(r#"{{"result":"{txid}","error":null}}"#)
                            }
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
    (addr, seen, calls, stop, handle)
}

#[cfg(unix)]
fn spawn_rawtx_rpc_chmod(
    mode: Arc<Mutex<RpcMode>>,
    dir: std::path::PathBuf,
) -> (
    String,
    Arc<Mutex<Vec<String>>>,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = vec![0u8; 256 * 1024];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = if req.contains("sendrawtransaction") {
                        calls_c.fetch_add(1, Ordering::SeqCst);
                        let raw = extract_raw_hex(&req).unwrap_or_default();
                        seen_c.lock().unwrap().push(raw.clone());
                        if calls_c.load(Ordering::SeqCst) == 1 {
                            set_mode(&dir, 0o555);
                        }
                        let txid = Transaction::deserialize(&hex::decode(&raw).unwrap())
                            .unwrap()
                            .txid_hex();
                        let _ = mode;
                        format!(r#"{{"result":"{txid}","error":null}}"#)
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
    (addr, seen, calls, stop, handle)
}

fn extract_raw_hex(req: &str) -> Option<String> {
    let marker = r#""params":[""#;
    let start = req.find(marker)? + marker.len();
    let rest = &req[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn watcher_with_state(
    rpc_addr: &str,
    vault: BtcMultisigVaultConfig,
    state_path: &std::path::Path,
    exit_addr: &str,
) -> L1BridgeWatcher {
    let mut w = L1BridgeWatcher::new(
        OmniRpcClient::new(rpc_addr),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[0, 1],
        1,
    )
    .with_btc_threshold_vault(vault, true)
    .with_state_file(state_path)
    .expect("attach durable state file");
    if w.pending_pegouts.is_empty() {
        w.queue_pegout(PendingPegout {
            asset_id: BTC_ASSET_ID,
            amount_atomic: 70_000,
            exit_address: exit_addr.to_string(),
            release_after_epoch: 0,
            canonical_split_done: false,
            pegout_uid: String::new(),
        })
        .unwrap();
    }
    w
}

#[test]
fn exit_m6_success_records_settlement_and_dequeues_pending() {
    let dir = unique_dir("success");
    let path = dir.join("bridge-state.json");
    let signed = signed_pegout();
    let mode = Arc::new(Mutex::new(RpcMode::Accept));
    let (rpc_addr, seen, calls, stop, handle) = spawn_rawtx_rpc(mode);

    let mut w = watcher_with_state(&rpc_addr, signed.vault.clone(), &path, &signed.exit_addr);
    let fin = w
        .broadcast_btc_threshold_pegout(&signed.proposal, &signed.bundles)
        .expect("broadcast");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(seen.lock().unwrap().as_slice(), &[fin.raw_tx_hex.clone()]);
    assert!(
        w.pending_pegouts.is_empty(),
        "successful settlement must dequeue"
    );
    assert_eq!(w.threshold_pegout_settlements.len(), 1);
    assert!(w.threshold_pegout_settlements[0].broadcast);
    assert_eq!(w.threshold_pegout_settlements[0].txid, fin.txid);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn exit_m6_persistence_failure_never_broadcasts() {
    let dir = unique_dir("persist-fail");
    let path = dir.join("bridge-state.json");
    let signed = signed_pegout();
    let mode = Arc::new(Mutex::new(RpcMode::Accept));
    let (rpc_addr, seen, calls, stop, handle) = spawn_rawtx_rpc(mode);

    let mut w = watcher_with_state(&rpc_addr, signed.vault.clone(), &path, &signed.exit_addr);
    set_mode(&dir, 0o555);
    let err = w
        .broadcast_btc_threshold_pegout(&signed.proposal, &signed.bundles)
        .unwrap_err();
    set_mode(&dir, 0o755);
    assert!(
        err.contains("bridge state")
            || err.contains("Permission denied")
            || err.contains("os error"),
        "persistence failure must surface, got: {err}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "must not broadcast when settlement intent cannot be persisted"
    );
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(w.pending_pegouts.len(), 1);
    assert!(w.threshold_pegout_settlements.is_empty());

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exit_m6_restart_between_save_and_broadcast_reuses_same_tx() {
    let dir = unique_dir("restart");
    let path = dir.join("bridge-state.json");
    let signed = signed_pegout();
    let mode = Arc::new(Mutex::new(RpcMode::Fail));
    let (rpc_addr, seen, calls, stop, handle) = spawn_rawtx_rpc(mode.clone());

    let mut w = watcher_with_state(&rpc_addr, signed.vault.clone(), &path, &signed.exit_addr);
    let err = w
        .broadcast_btc_threshold_pegout(&signed.proposal, &signed.bundles)
        .unwrap_err();
    assert!(
        err.contains("omni rpc") || err.contains("connection dropped"),
        "first broadcast should fail after persist, got: {err}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(w.threshold_pegout_settlements.len(), 1);
    assert!(
        !w.threshold_pegout_settlements[0].broadcast,
        "failed broadcast must leave the durable intent unconfirmed"
    );
    let saved_raw = w.threshold_pegout_settlements[0].raw_tx_hex.clone();
    let saved_txid = w.threshold_pegout_settlements[0].txid.clone();
    assert_eq!(
        w.pending_pegouts.len(),
        1,
        "unconfirmed settlement must keep the exit queued"
    );
    drop(w);

    *mode.lock().unwrap() = RpcMode::Accept;
    let mut w2 = L1BridgeWatcher::new(
        OmniRpcClient::new(rpc_addr),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[0, 1],
        1,
    )
    .with_btc_threshold_vault(signed.vault.clone(), true)
    .with_state_file(&path)
    .expect("reload persisted settlement intent");
    assert_eq!(w2.threshold_pegout_settlements.len(), 1);
    assert!(!w2.threshold_pegout_settlements[0].broadcast);
    assert_eq!(w2.threshold_pegout_settlements[0].raw_tx_hex, saved_raw);

    let fin = w2
        .broadcast_btc_threshold_pegout(&signed.proposal, &signed.bundles)
        .expect("restart reconciliation");
    assert_eq!(fin.txid, saved_txid);
    assert_eq!(fin.raw_tx_hex, saved_raw);
    let seen_now = seen.lock().unwrap().clone();
    assert_eq!(seen_now.len(), 2);
    assert_eq!(seen_now[0], saved_raw);
    assert_eq!(
        seen_now[1], saved_raw,
        "restart must reuse the same signed transaction"
    );
    assert!(w2.pending_pegouts.is_empty());
    assert!(w2.threshold_pegout_settlements[0].broadcast);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exit_m6_repeated_submission_does_not_double_pay() {
    let dir = unique_dir("repeat");
    let path = dir.join("bridge-state.json");
    let signed = signed_pegout();
    let mode = Arc::new(Mutex::new(RpcMode::Accept));
    let (rpc_addr, seen, calls, stop, handle) = spawn_rawtx_rpc(mode);

    let mut w = watcher_with_state(&rpc_addr, signed.vault.clone(), &path, &signed.exit_addr);
    let first = w
        .broadcast_btc_threshold_pegout(&signed.proposal, &signed.bundles)
        .expect("first broadcast");
    let second = w
        .broadcast_btc_threshold_pegout(&signed.proposal, &signed.bundles)
        .expect("repeat submission");
    assert_eq!(first.txid, second.txid);
    assert_eq!(first.raw_tx_hex, second.raw_tx_hex);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "repeat submission after settlement must not broadcast a second payment"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);

    // Frozen-address authorization still applies on a fresh unpaid proposal path.
    let mut frozen = watcher_with_state(
        &rpc_addr,
        signed.vault.clone(),
        &dir.join("frozen.json"),
        &signed.exit_addr,
    );
    frozen
        .frozen_exit_addresses
        .insert(signed.exit_addr.clone());
    assert!(frozen
        .broadcast_btc_threshold_pegout(&signed.proposal, &signed.bundles)
        .is_err());

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exit_m6_equal_amount_retry_does_not_drop_the_second_exit() {
    let dir = unique_dir("equal");
    let path = dir.join("bridge-state.json");
    let first = signed_pegout();
    let mode = Arc::new(Mutex::new(RpcMode::Accept));
    let (rpc_addr, _seen, calls, stop, handle) = spawn_rawtx_rpc(mode);

    let mut w = watcher_with_state(&rpc_addr, first.vault.clone(), &path, &first.exit_addr);
    w.queue_pegout(PendingPegout {
        asset_id: BTC_ASSET_ID,
        amount_atomic: 70_000,
        exit_address: first.exit_addr.clone(),
        release_after_epoch: 0,
        canonical_split_done: false,
        pegout_uid: String::new(),
    })
    .unwrap();
    assert_eq!(w.pending_pegouts.len(), 2);

    w.broadcast_btc_threshold_pegout(&first.proposal, &first.bundles)
        .expect("first payout");
    assert_eq!(w.pending_pegouts.len(), 1, "only the claimed exit is dequeued");
    let remaining = w.pending_pegouts[0].pegout_uid.clone();

    w.broadcast_btc_threshold_pegout(&first.proposal, &first.bundles)
        .expect("repeat of the same proposal");
    assert_eq!(w.pending_pegouts.len(), 1);
    assert_eq!(w.pending_pegouts[0].pegout_uid, remaining);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let proposal2 = build_btc_threshold_pegout(
        &first.vault,
        vec![BtcVaultUtxo {
            outpoint: OutPoint::from_display_hex(&"ee".repeat(32), 1).unwrap(),
            amount_sat: 120_000,
        }],
        &first.exit_addr,
        70_000,
        1_000,
        4,
    )
    .unwrap();
    let sk1 = SecretKey::from_bytes([0x11u8; 32], Network::Testnet).unwrap();
    let sk2 = SecretKey::from_bytes([0x22u8; 32], Network::Testnet).unwrap();
    let bundles2 = vec![
        sign_btc_threshold_pegout(&first.vault, &proposal2, &sk1).unwrap(),
        sign_btc_threshold_pegout(&first.vault, &proposal2, &sk2).unwrap(),
    ];
    let paid = w
        .broadcast_btc_threshold_pegout(&proposal2, &bundles2)
        .expect("second equal-amount exit must be paid");
    assert_ne!(paid.txid, w.threshold_pegout_settlements[0].txid);
    assert!(w.pending_pegouts.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn exit_m6_post_broadcast_save_failure_retry_persists() {
    let dir = unique_dir("post-save");
    let path = dir.join("bridge-state.json");
    let signed = signed_pegout();
    let mode = Arc::new(Mutex::new(RpcMode::Accept));
    let (rpc_addr, _seen, calls, stop, handle) = spawn_rawtx_rpc_chmod(mode, dir.clone());

    let mut w = watcher_with_state(&rpc_addr, signed.vault.clone(), &path, &signed.exit_addr);
    let err = w
        .broadcast_btc_threshold_pegout(&signed.proposal, &signed.bundles)
        .expect_err("post-broadcast save must fail closed");
    set_mode(&dir, 0o755);
    assert!(
        err.contains("bridge state")
            || err.contains("Permission denied")
            || err.contains("os error"),
        "got: {err}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let fin = w
        .broadcast_btc_threshold_pegout(&signed.proposal, &signed.bundles)
        .expect("retry persists settlement");
    drop(w);

    let reloaded = L1BridgeWatcher::new(
        OmniRpcClient::new(&rpc_addr),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[0, 1],
        1,
    )
    .with_btc_threshold_vault(signed.vault.clone(), true)
    .with_state_file(&path)
    .expect("reload");
    assert!(
        reloaded.pending_pegouts.is_empty(),
        "disk must show the exit dequeued"
    );
    assert!(reloaded.threshold_pegout_settlements[0].broadcast);
    assert_eq!(reloaded.threshold_pegout_settlements[0].txid, fin.txid);

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exit_m6_threshold_builder_accepts_regtest_family_and_rejects_vault_self_pay() {
    let sk1 = SecretKey::from_bytes([0x11u8; 32], Network::Regtest).unwrap();
    let sk2 = SecretKey::from_bytes([0x22u8; 32], Network::Regtest).unwrap();
    let sk3 = SecretKey::from_bytes([0x33u8; 32], Network::Regtest).unwrap();
    let vault = BtcMultisigVaultConfig::new(
        2,
        vec![
            sk1.compressed_pubkey(),
            sk2.compressed_pubkey(),
            sk3.compressed_pubkey(),
        ],
        Network::Regtest,
    )
    .unwrap();
    let utxos = vec![BtcVaultUtxo {
        outpoint: OutPoint::from_display_hex(&"dd".repeat(32), 0).unwrap(),
        amount_sat: 120_000,
    }];
    let legacy = Address::p2pkh_from_pubkey(&sk3.compressed_pubkey(), Network::Testnet).encode();
    build_btc_threshold_pegout(&vault, utxos.clone(), &legacy, 70_000, 1_000, 3)
        .expect("regtest vault must pay a legacy regtest exit");

    let tb_vault = BtcMultisigVaultConfig::new(
        2,
        vec![
            sk1.compressed_pubkey(),
            sk2.compressed_pubkey(),
            sk3.compressed_pubkey(),
        ],
        Network::Testnet,
    )
    .unwrap();
    let bcrt = Address::p2wpkh_from_pubkey(&sk3.compressed_pubkey(), Network::Regtest).encode();
    build_btc_threshold_pegout(&tb_vault, utxos.clone(), &bcrt, 70_000, 1_000, 3)
        .expect("testnet vault must pay a bcrt exit");

    let err = build_btc_threshold_pegout(&vault, utxos, &vault.deposit_address(), 70_000, 1_000, 3)
        .expect_err("vault self-pay must be rejected");
    assert!(err.contains("vault"), "got: {err}");
}
