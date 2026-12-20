//! Daemon-level end-to-end for the #306 production wiring.
//!
//! Two tests:
//! 1. `daemon_vault_pegin_transfer_and_parked_gates` — pool,
//!    wallet and bridge over their real HTTP surfaces with a
//!    mock L1 node: atomic vault peg-in, binding proof,
//!    in-layer transfer (recipient provably exit-uncovered —
//!    the named rotation gap), parked-pool byte-identical
//!    behaviour, fail-closed refusals, WAL replay.
//! 2. `regtest_daemon_vault_exit_e2e` — the full job flow
//!    against a real `omnicored -regtest`: deposit via node
//!    RPC into wallet-built vaults, bridge mint + bind, wallet
//!    finalize, in-layer transfer via wallet RPC, operator
//!    set killed, unilateral exit via wallet RPC with exact
//!    amounts, evidence produced by #495's scanner and
//!    imported through the pool's RPC. Env-gated like
//!    `exit_l1_regtest_e2e` (`OMNICORED`,
//!    `REQUIRE_EXIT_DAEMON_REGTEST=1`).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_shielded::exit_wiring::ForceExitConfig;
use mastercoin_shielded::force_exit::{binding_leaf, Outpoint};
use mastercoin_shielded::l1_bridge::{
    L1BridgeWatcher, OmniRpcClient, VaultDepositIntent, BTC_ASSET_ID,
};
use mastercoin_shielded::merkle::{verify_merkle_proof, MerkleProof, MERKLE_DEPTH};
use mastercoin_shielded::operator::{OperatorSigner, OperatorSignerServer};
use mastercoin_shielded::pool_server::{
    EpochFlushPolicy, ShieldedPoolServer, ShieldedPoolState,
};
use mastercoin_shielded::secp256k1::random_scalar_from_urandom;
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::subaddress::ShieldedNetwork;
use mastercoin_shielded::timing::{PoolTimingPolicy, WalletTimingPolicy};
use mastercoin_shielded::wallet_daemon::{
    http_request, ShieldedWallet, ShieldedWalletServer,
};
use mastercoin_wire::hex;

fn json_str(resp: &str, key: &str) -> Option<String> {
    let marker = format!("\"{key}\":\"");
    let s = resp.find(&marker)? + marker.len();
    let e = resp[s..].find('"')? + s;
    Some(resp[s..e].to_string())
}

fn json_str_all(resp: &str, key: &str) -> Vec<String> {
    let marker = format!("\"{key}\":\"");
    let mut out = Vec::new();
    let mut rest = resp;
    while let Some(s) = rest.find(&marker) {
        let v = &rest[s + marker.len()..];
        match v.find('"') {
            Some(e) => out.push(v[..e].to_string()),
            None => break,
        }
        rest = &v[v.find('"').unwrap()..];
    }
    out
}

fn json_num(resp: &str, key: &str) -> Option<u64> {
    let marker = format!("\"{key}\":");
    let s = resp.find(&marker)? + marker.len();
    let digits: String = resp[s..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn hex33(s: &str) -> [u8; 33] {
    hex::decode(s).unwrap().try_into().unwrap()
}
fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

struct Operators {
    _servers: Vec<OperatorSignerServer>,
    pubkeys: [[u8; 33]; 3],
}

fn start_operators() -> Operators {
    let mut servers = Vec::new();
    let mut pubkeys = [[0u8; 33]; 3];
    for (i, slot) in pubkeys.iter_mut().enumerate() {
        let srv = OperatorSignerServer::start(
            "127.0.0.1:0",
            OperatorSigner::new(
                &format!("op{}", i + 1),
                random_scalar_from_urandom(),
                sha256(format!("op-tok-{i}").as_bytes()),
            )
            .unwrap(),
        )
        .unwrap();
        *slot = srv.pubkey_bytes;
        servers.push(srv);
    }
    Operators {
        _servers: servers,
        pubkeys,
    }
}

/// Stateful mock `omnicored`: block JSON per height + tip cursor.
struct MockNode {
    addr: String,
    tip: Arc<AtomicU64>,
    blocks: Arc<Mutex<BTreeMap<u64, (String, String)>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockNode {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let tip = Arc::new(AtomicU64::new(0));
        let blocks: Arc<Mutex<BTreeMap<u64, (String, String)>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (tip_c, blocks_c, stop_c) = (tip.clone(), blocks.clone(), stop.clone());
        let handle = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let mut buf = [0u8; 16384];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let body = if req.contains("\"method\":\"getblockcount\"") {
                            format!(
                                r#"{{"result":{},"error":null}}"#,
                                tip_c.load(Ordering::Relaxed)
                            )
                        } else if req.contains("\"method\":\"getblockhash\"") {
                            // params: [height]
                            let h: u64 = req
                                .split("\"params\":[")
                                .nth(1)
                                .and_then(|t| {
                                    t.chars()
                                        .take_while(|c| c.is_ascii_digit())
                                        .collect::<String>()
                                        .parse()
                                        .ok()
                                })
                                .unwrap_or(0);
                            let hash = blocks_c
                                .lock()
                                .unwrap()
                                .get(&h)
                                .map(|(h, _)| h.clone())
                                .unwrap_or_else(|| "0".repeat(64));
                            format!(r#"{{"result":"{hash}","error":null}}"#)
                        } else if req.contains("\"method\":\"getblock\"") {
                            let map = blocks_c.lock().unwrap();
                            let hash = req
                                .split("\"params\":[\"")
                                .nth(1)
                                .and_then(|t| t.split('"').next())
                                .unwrap_or("")
                                .to_string();
                            map.values()
                                .find(|(h, _)| *h == hash)
                                .map(|(_, j)| j.clone())
                                .unwrap_or_else(|| r#"{"result":null,"error":"nope"}"#.into())
                        } else {
                            r#"{"result":[],"error":null}"#.to_string()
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
        Self {
            addr,
            tip,
            blocks,
            stop,
            handle: Some(handle),
        }
    }

    fn add_block(&self, height: u64, hash: &str, txs_json: String) {
        let json = format!(
            r#"{{"result":{{"hash":"{hash}","height":{height},"tx":{txs_json}}},"error":null}}"#
        );
        self.blocks
            .lock()
            .unwrap()
            .insert(height, (hash.to_string(), json));
        self.tip.store(height, Ordering::Relaxed);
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

fn deposit_tx(txid: &str, outs: &[(u32, &str, &str)]) -> String {
    // outs: (vout, btc decimal, address)
    let vouts: Vec<String> = outs
        .iter()
        .map(|(n, v, a)| {
            format!(
                r#"{{"value":{v},"n":{n},"scriptPubKey":{{"address":"{a}"}}}}"#
            )
        })
        .collect();
    format!(
        r#"{{"txid":"{txid}","vin":[{{"txid":"{}","vout":0}}],"vout":[{}]}}"#,
        "9".repeat(64),
        vouts.join(",")
    )
}

#[test]
fn daemon_vault_pegin_transfer_and_parked_gates() {
    let ops = start_operators();
    let cfg = ForceExitConfig {
        operator_pubkeys: ops.pubkeys,
        network_tag: 0,
    };

    // --- Pool with the vault path configured (WAL-backed) ---
    let pool_id = sha256(b"force-exit-daemon-e2e-pool");
    let wal_path = std::env::temp_dir().join("force_exit_daemon_e2e.wal");
    let _ = std::fs::remove_file(&wal_path);
    let admin_token = sha256(b"daemon-e2e-admin");
    let admin_hex = hex::encode(&admin_token);
    let mut state = ShieldedPoolState::new(
        pool_id,
        vec![BTC_ASSET_ID],
        4,
        Some(wal_path.clone()),
    )
    .unwrap();
    state.enable_force_exit(cfg.clone());
    let pool = ShieldedPoolServer::start_with_policies(
        "127.0.0.1:0",
        state,
        admin_token,
        None,
        EpochFlushPolicy::default(),
        PoolTimingPolicy {
            transfer_pad_ms: 0,
            admin_pad_ms: 0,
            tick_ms: 0,
        },
    )
    .unwrap();

    // --- Holder + recipient wallet daemons (regtest) ---
    let a_tok = sha256(b"alice-tok");
    let b_tok = sha256(b"bob-tok");
    let a_tok_hex = hex::encode(&a_tok);
    let b_tok_hex = hex::encode(&b_tok);
    let alice = ShieldedWallet::from_seed(&sha256(b"alice-daemon-e2e"), pool.bind_addr.clone())
        .with_network(ShieldedNetwork::Regtest);
    let bob = ShieldedWallet::from_seed(&sha256(b"bob-daemon-e2e"), pool.bind_addr.clone())
        .with_network(ShieldedNetwork::Regtest);
    let alice_dest = alice.address();
    let bob_addr = bob.address();
    let alice_srv = ShieldedWalletServer::start_with_timing(
        "127.0.0.1:0",
        alice,
        a_tok,
        WalletTimingPolicy::disabled(),
    )
    .unwrap();
    let bob_srv = ShieldedWalletServer::start_with_timing(
        "127.0.0.1:0",
        bob,
        b_tok,
        WalletTimingPolicy::disabled(),
    )
    .unwrap();
    let decoy1 = ShieldedWallet::from_seed(&sha256(b"decoy-d1"), pool.bind_addr.clone());
    let decoy2 = ShieldedWallet::from_seed(&sha256(b"decoy-d2"), pool.bind_addr.clone());

    // --- Non-expressible amount refused before any plan ---
    let bad = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/force-exit/prepare",
        Some(&a_tok_hex),
        Some(&format!(
            r#"{{"amount_sats":155000,"funding_height":300,"operator_pubkey_0":"{}","operator_pubkey_1":"{}","operator_pubkey_2":"{}"}}"#,
            hex::encode(&ops.pubkeys[0]),
            hex::encode(&ops.pubkeys[1]),
            hex::encode(&ops.pubkeys[2])
        )),
    );
    let err = bad.expect_err("155,000 leaves 5,000 sats uncovered and must refuse");
    assert!(err.contains("exit-uncovered"), "got: {err}");

    // --- Prepare 200,000 sats = two 100,000 vaults ---
    let prep = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/force-exit/prepare",
        Some(&a_tok_hex),
        Some(&format!(
            r#"{{"amount_sats":200000,"funding_height":300,"operator_pubkey_0":"{}","operator_pubkey_1":"{}","operator_pubkey_2":"{}"}}"#,
            hex::encode(&ops.pubkeys[0]),
            hex::encode(&ops.pubkeys[1]),
            hex::encode(&ops.pubkeys[2])
        )),
    )
    .expect("prepare ok");
    let vault_addrs = json_str_all(&prep, "vault_address");
    assert_eq!(vault_addrs.len(), 2, "prep: {prep}");
    assert!(vault_addrs.iter().all(|a| a.starts_with("bcrt1q")));
    let holder_pk = hex33(&json_str(&prep, "holder_pubkey").unwrap());
    let pre_hashes: Vec<[u8; 32]> = json_str_all(&prep, "exit_preimage_hash")
        .iter()
        .map(|s| hex32(s))
        .collect();

    // --- Bridge registers the intents; mock node confirms ---
    let node = MockNode::start();
    let funding_txid = "a".repeat(64);
    node.add_block(
        300,
        &"3".repeat(64),
        format!(
            "[{}]",
            deposit_tx(
                &funding_txid,
                &[
                    (0, "0.00100000", &vault_addrs[0]),
                    (1, "0.00100000", &vault_addrs[1]),
                    (2, "0.00050000", "tb1qdecoy1"),
                    (3, "0.00050000", "tb1qdecoy2"),
                ]
            )
        ),
    );
    let mut watcher = L1BridgeWatcher::new(
        OmniRpcClient::new(node.addr.clone()),
        pool.bind_addr.clone(),
        admin_hex.clone(),
        "tb1qpeg",
        &[BTC_ASSET_ID],
        1,
    );
    for (i, addr) in vault_addrs.iter().enumerate() {
        watcher
            .register_btc_vault_intent(
                addr.clone(),
                VaultDepositIntent {
                    shielded_dest: alice_dest.clone(),
                    denomination_sats: 100_000,
                    funding_height: 300,
                    holder_pubkey: holder_pk,
                    operator_pubkeys: ops.pubkeys,
                    exit_preimage_hash: pre_hashes[i],
                },
            )
            .expect("intent registers");
    }
    watcher.register_btc_deposit_address("tb1qdecoy1", decoy1.address());
    watcher.register_btc_deposit_address("tb1qdecoy2", decoy2.address());

    let (minted, reorged) = watcher.scan_and_mint_pegins(300).expect("scan ok");
    assert_eq!((minted, reorged), (4, false));

    // Pool reports exactly two bindings.
    let status = http_request(&pool.bind_addr, "GET", "/v2/force-exit/status", None, None)
        .expect("force-exit status");
    assert_eq!(json_num(&status, "binding_count"), Some(2), "{status}");

    // Alice syncs over wallet HTTP and owns 200,000 sats.
    let sync = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&a_tok_hex),
        Some("{}"),
    )
    .expect("alice sync");
    assert!(sync.contains(r#""0":200000"#), "sync: {sync}");

    // Finalize both exit packages against the real outpoints.
    let notes = http_request(&pool.bind_addr, "GET", "/v2/notes", None, None).expect("notes");
    let commitments = json_str_all(&notes, "commitment");
    assert_eq!(commitments.len(), 4);
    for i in 0..2 {
        let fin = http_request(
            &alice_srv.bind_addr,
            "POST",
            "/wallet/force-exit/finalize",
            Some(&a_tok_hex),
            Some(&format!(
                r#"{{"plan_index":{i},"vault_txid":"{funding_txid}","vault_vout":{i},"commitment":"{}"}}"#,
                commitments[i]
            )),
        )
        .expect("finalize ok");
        assert_eq!(json_num(&fin, "cltv_height"), Some(300 + 26_208), "{fin}");
    }

    // Binding proof verifies against the pool's root.
    let binding = http_request(
        &pool.bind_addr,
        "GET",
        &format!("/v2/force-exit/binding?commitment={}", commitments[0]),
        None,
        None,
    )
    .expect("binding proof");
    let root = hex32(&json_str(&binding, "binding_root").unwrap());
    let idx = json_num(&binding, "binding_index").unwrap();
    let sib_strs = json_str_all(&binding, "siblings");
    // siblings is a JSON array; parse hex strings after "siblings":[
    let sib_part = binding.split("\"siblings\":[").nth(1).unwrap();
    let sibs: Vec<[u8; 32]> = sib_part
        .split('"')
        .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|s| hex32(&s.to_string()))
        .collect();
    assert_eq!(sibs.len(), MERKLE_DEPTH, "{binding}");
    let _ = sib_strs;
    let mut siblings = [[0u8; 32]; MERKLE_DEPTH];
    siblings.copy_from_slice(&sibs);
    let outpoint =
        mastercoin_shielded::exit_l1::outpoint_from_display_txid(&funding_txid, 0).unwrap();
    let leaf = binding_leaf(&hex33(&commitments[0]), &outpoint, 100_000, 0);
    assert!(verify_merkle_proof(
        leaf,
        &MerkleProof { index: idx, siblings },
        &root
    ));
    let _ = Outpoint {
        tx_hash: outpoint.tx_hash,
        vout: 0,
    };

    // Atomicity: bad operator set / bad denomination mint nothing.
    let (c, p, env) = mastercoin_shielded::wallet_daemon::build_hybrid_pegin_note(
        &alice_dest,
        BTC_ASSET_ID,
        100_000,
        b"atomicity-probe",
    )
    .unwrap();
    let rogue = mastercoin_shielded::force_exit::synthetic_pubkey(b"rogue-op");
    for (op0, denom) in [
        (hex::encode(&rogue), 100_000u64),
        (hex::encode(&ops.pubkeys[0]), 50_000u64),
    ] {
        let body = format!(
            r#"{{"commitment":"{}","note_pk":"{}","envelope_hex":"{}","denomination_sats":{denom},"funding_height":300,"holder_pubkey":"{}","operator_pubkey_0":"{op0}","operator_pubkey_1":"{}","operator_pubkey_2":"{}","exit_preimage_hash":"{}","vault_txid":"{}","vault_vout":9}}"#,
            hex::encode(&c),
            hex::encode(&p),
            hex::encode(&env),
            hex::encode(&holder_pk),
            hex::encode(&ops.pubkeys[1]),
            hex::encode(&ops.pubkeys[2]),
            hex::encode(&pre_hashes[0]),
            "b".repeat(64),
        );
        assert!(
            http_request(&pool.bind_addr, "POST", "/v2/pegin-vault", Some(&admin_hex), Some(&body))
                .is_err(),
            "invalid claim must refuse"
        );
    }
    let status2 = http_request(&pool.bind_addr, "GET", "/v2/status", None, None).unwrap();
    assert_eq!(json_num(&status2, "note_count"), Some(4), "{status2}");

    // Wrong-amount vault deposit: 530-F5 quarantines it — the
    // scan succeeds, mints nothing for it, records the mint key
    // as handled, and later blocks are never wedged by it.
    node.add_block(
        301,
        &"4".repeat(64),
        format!(
            "[{}]",
            deposit_tx(&"c".repeat(64), &[(0, "0.00090000", &vault_addrs[0])])
        ),
    );
    let (minted2, reorged2) = watcher
        .scan_and_mint_pegins(300)
        .expect("90k into a 100k vault is quarantined, never fatal (530-F5)");
    assert_eq!((minted2, reorged2), (0, false));
    // A rescan stays clean: the quarantined deposit never mints
    // and never re-aborts the bridge.
    let (minted3, _) = watcher.scan_and_mint_pegins(300).expect("rescan ok");
    assert_eq!(minted3, 0);
    let status_q = http_request(&pool.bind_addr, "GET", "/v2/status", None, None).unwrap();
    assert_eq!(json_num(&status_q, "note_count"), Some(4), "{status_q}");

    // --- In-layer transfer Alice -> Bob over wallet HTTP ---
    let send_body = format!(
        r#"{{"spend_pk":"{}","x25519_pk":"{}","mlkem768_ek":"{}","asset_id":0,"amount":100000,"memo":"daemon-e2e-transfer"}}"#,
        hex::encode(&bob_addr.spend_pk),
        hex::encode(&bob_addr.x25519_pk),
        hex::encode(&bob_addr.mlkem768_ek),
    );
    let send = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/send",
        Some(&a_tok_hex),
        Some(&send_body),
    )
    .expect("alice send");
    assert!(send.contains(r#""ok":true"#), "{send}");
    let sync_b = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&b_tok_hex),
        Some("{}"),
    )
    .expect("bob sync");
    assert!(sync_b.contains(r#""0":100000"#), "{sync_b}");
    let sync_a2 = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&a_tok_hex),
        Some("{}"),
    )
    .expect("alice resync");
    assert!(sync_a2.contains(r#""0":100000"#), "{sync_a2}");

    // THE GAP, observed: Bob's received note has no binding and
    // Bob holds no exit package. Circulation needs the rotation
    // wiring (cooperative vault spend), which does not exist yet.
    let bob_pkgs = http_request(
        &bob_srv.bind_addr,
        "GET",
        "/wallet/force-exit/packages",
        Some(&b_tok_hex),
        None,
    )
    .expect("bob packages");
    assert!(bob_pkgs.contains(r#""packages":[]"#), "{bob_pkgs}");
    let notes2 = http_request(&pool.bind_addr, "GET", "/v2/notes", None, None).unwrap();
    let all_commitments = json_str_all(&notes2, "commitment");
    let bob_note = all_commitments.last().unwrap();
    assert!(http_request(
        &pool.bind_addr,
        "GET",
        &format!("/v2/force-exit/binding?commitment={bob_note}"),
        None,
        None
    )
    .is_err());

    // --- Parked pool: byte-identical old behaviour ---
    let parked_status_root = {
        let mut parked = ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID], 4, None).unwrap();
        let mut enabled =
            ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID], 4, None).unwrap();
        enabled.enable_force_exit(cfg.clone());
        let (pc, pp, penv) = mastercoin_shielded::wallet_daemon::build_hybrid_pegin_note(
            &alice_dest,
            BTC_ASSET_ID,
            50_000,
            b"parked-parity",
        )
        .unwrap();
        parked.peg_in(pc, pp, penv.clone()).unwrap();
        enabled.peg_in(pc, pp, penv).unwrap();
        assert_eq!(parked.state_root(), enabled.state_root());
        parked.state_root()
    };
    let _ = parked_status_root;
    let parked_state = ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID], 4, None).unwrap();
    let parked_pool = ShieldedPoolServer::start_with_policies(
        "127.0.0.1:0",
        parked_state,
        admin_token,
        None,
        EpochFlushPolicy::default(),
        PoolTimingPolicy {
            transfer_pad_ms: 0,
            admin_pad_ms: 0,
            tick_ms: 0,
        },
    )
    .unwrap();
    let parked_err = http_request(
        &parked_pool.bind_addr,
        "GET",
        "/v2/force-exit/status",
        None,
        None,
    )
    .expect_err("parked pool must not answer force-exit routes");
    assert!(parked_err.contains("404"), "{parked_err}");
    assert!(parked_err.contains("not found"), "{parked_err}");

    // --- WAL replay: bindings survive; unconfigured replay fails closed ---
    drop(pool);
    let (replayed, _) = ShieldedPoolState::replay_from_wal_with_force_exit(
        pool_id,
        vec![BTC_ASSET_ID],
        4,
        &wal_path,
        Some(cfg.clone()),
    )
    .expect("replay with config");
    assert_eq!(
        replayed.force_exit.as_ref().unwrap().registry.leaf_count(),
        2
    );
    assert!(
        ShieldedPoolState::replay_from_wal(pool_id, vec![BTC_ASSET_ID], 4, &wal_path).is_err()
    );
    let _ = std::fs::remove_file(&wal_path);
}

// ------------------------------------------------------------------
// Real-node regtest end-to-end (env-gated like exit_l1_regtest_e2e)
// ------------------------------------------------------------------

fn find_omnicored() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("OMNICORED") {
        let pb = std::path::PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let candidate = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("src")
        .join("omnicored");
    candidate.is_file().then_some(candidate)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .unwrap()
        .port()
}

fn find_vout_for_address(raw_tx_json: &str, address: &str) -> u32 {
    let needle = format!("\"address\":\"{address}\"");
    let pos = raw_tx_json
        .find(&needle)
        .unwrap_or_else(|| panic!("address {address} not in tx: {raw_tx_json}"));
    let before = &raw_tx_json[..pos];
    let npos = before.rfind("\"n\":").expect("vout n field");
    before[npos + 4..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap()
}

#[test]
fn regtest_daemon_vault_exit_e2e() {
    let Some(binary) = find_omnicored() else {
        assert!(
            std::env::var_os("REQUIRE_EXIT_DAEMON_REGTEST").is_none(),
            "REQUIRE_EXIT_DAEMON_REGTEST set but no omnicored binary found"
        );
        eprintln!("skipping: no omnicored binary (set OMNICORED)");
        return;
    };
    let mut ev: Vec<String> = Vec::new();
    let mut log = |line: String| {
        println!("EVIDENCE {line}");
        ev.push(line);
    };

    // --- Real isolated omnicored regtest node ---
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let datadir = std::env::temp_dir().join(format!(
        "force-exit-daemon-regtest-{ts}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&datadir).unwrap();
    let rpc_port = free_port();
    let p2p_port = free_port();
    let mut node_child = std::process::Command::new(&binary)
        .args([
            "-regtest",
            &format!("-datadir={}", datadir.display()),
            "-server=1",
            "-txindex=1",
            "-fallbackfee=0.0002",
            &format!("-rpcport={rpc_port}"),
            &format!("-port={p2p_port}"),
            "-rpcuser=daemon306",
            "-rpcpassword=daemon-306-regtest-pass",
            "-rpcallowip=127.0.0.1",
            "-listen=0",
            "-dnsseed=0",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn omnicored");
    let mut rpc = OmniRpcClient::new(format!("127.0.0.1:{rpc_port}"))
        .with_basic_auth("daemon306", "daemon-306-regtest-pass");
    rpc.timeout_secs = 600;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        if rpc.get_block_count().is_ok() {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "node RPC timeout");
        thread::sleep(Duration::from_millis(250));
    }
    let call = |rpc: &OmniRpcClient, m: &str, p: &str| -> String {
        rpc.call_raw(m, p)
            .unwrap_or_else(|e| panic!("rpc {m} {p}: {e}"))
    };
    call(&rpc, "createwallet", r#"["w1"]"#);
    let wallet_addr = json_str(&call(&rpc, "getnewaddress", "[]"), "result")
        .expect("node wallet address");
    let decoy_l1_a = json_str(&call(&rpc, "getnewaddress", "[]"), "result").unwrap();
    let decoy_l1_b = json_str(&call(&rpc, "getnewaddress", "[]"), "result").unwrap();
    let mine = |rpc: &OmniRpcClient, n: u32, addr: &str| {
        let mut left = n;
        while left > 0 {
            let chunk = left.min(1_000);
            call(rpc, "generatetoaddress", &format!(r#"[{chunk},"{addr}"]"#));
            left -= chunk;
        }
    };
    mine(&rpc, 110, &wallet_addr);
    let tip = rpc.get_block_count().unwrap() as u32;
    log(format!("node_up tip={tip} datadir={}", datadir.display()));

    // --- Daemons: operators, pool (WAL), wallets Alice + Bob ---
    let mut ops = start_operators();
    let cfg = ForceExitConfig {
        operator_pubkeys: ops.pubkeys,
        network_tag: 0,
    };
    let pool_id = sha256(b"force-exit-regtest-pool");
    let wal_path = datadir.join("pool.wal");
    let admin_token = sha256(b"regtest-admin");
    let admin_hex = hex::encode(&admin_token);
    let mut pstate = ShieldedPoolState::new(
        pool_id,
        vec![BTC_ASSET_ID],
        4,
        Some(wal_path.clone()),
    )
    .unwrap();
    pstate.enable_force_exit(cfg.clone());
    let mut pool = ShieldedPoolServer::start_with_policies(
        "127.0.0.1:0",
        pstate,
        admin_token,
        None,
        EpochFlushPolicy::default(),
        PoolTimingPolicy {
            transfer_pad_ms: 0,
            admin_pad_ms: 0,
            tick_ms: 0,
        },
    )
    .unwrap();

    let a_tok = sha256(b"alice-regtest-tok");
    let b_tok = sha256(b"bob-regtest-tok");
    let (a_hex, b_hex) = (hex::encode(&a_tok), hex::encode(&b_tok));
    let alice_wallet_file = datadir.join("alice.wallet");
    let alice = ShieldedWallet::from_seed(&sha256(b"alice-regtest-306"), pool.bind_addr.clone())
        .with_network(ShieldedNetwork::Regtest)
        .with_wallet_file(alice_wallet_file.clone())
        .with_l1_rpc(rpc.clone());
    let bob = ShieldedWallet::from_seed(&sha256(b"bob-regtest-306"), pool.bind_addr.clone())
        .with_network(ShieldedNetwork::Regtest);
    let alice_dest = alice.address();
    let bob_addr = bob.address();
    let alice_srv = ShieldedWalletServer::start_with_timing(
        "127.0.0.1:0",
        alice,
        a_tok,
        WalletTimingPolicy::disabled(),
    )
    .unwrap();
    let bob_srv = ShieldedWalletServer::start_with_timing(
        "127.0.0.1:0",
        bob,
        b_tok,
        WalletTimingPolicy::disabled(),
    )
    .unwrap();
    let decoy1 = ShieldedWallet::from_seed(&sha256(b"regtest-decoy-1"), pool.bind_addr.clone());
    let decoy2 = ShieldedWallet::from_seed(&sha256(b"regtest-decoy-2"), pool.bind_addr.clone());

    // --- Alice prepares two 100k vaults via wallet RPC ---
    let prep = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/force-exit/prepare",
        Some(&a_hex),
        Some(&format!(
            r#"{{"amount_sats":200000,"funding_height":{tip},"operator_pubkey_0":"{}","operator_pubkey_1":"{}","operator_pubkey_2":"{}"}}"#,
            hex::encode(&ops.pubkeys[0]),
            hex::encode(&ops.pubkeys[1]),
            hex::encode(&ops.pubkeys[2])
        )),
    )
    .expect("prepare");
    let vault_addrs = json_str_all(&prep, "vault_address");
    assert_eq!(vault_addrs.len(), 2);
    let holder_pk = hex33(&json_str(&prep, "holder_pubkey").unwrap());
    let pre_hashes: Vec<[u8; 32]> = json_str_all(&prep, "exit_preimage_hash")
        .iter()
        .map(|s| hex32(s))
        .collect();
    log(format!(
        "vaults_prepared funding_height={tip} addrs={}",
        vault_addrs.join(",")
    ));

    // --- Deposit via DAEMON RPC: node wallet funds the vaults ---
    let mut funding: Vec<(String, u32)> = Vec::new();
    for addr in &vault_addrs {
        let txid = rpc.send_to_address_btc(addr, 100_000).expect("fund vault");
        let raw = call(&rpc, "getrawtransaction", &format!(r#"["{txid}",true]"#));
        funding.push((txid, find_vout_for_address(&raw, addr)));
    }
    for addr in [&decoy_l1_a, &decoy_l1_b] {
        rpc.send_to_address_btc(addr, 50_000).expect("fund decoy");
    }
    mine(&rpc, 1, &wallet_addr);
    let deposit_height = rpc.get_block_count().unwrap();
    log(format!(
        "deposits_confirmed height={deposit_height} vault_txs={}",
        funding
            .iter()
            .map(|(t, v)| format!("{t}:{v}"))
            .collect::<Vec<_>>()
            .join(",")
    ));

    // --- Bridge watcher mints notes + bindings atomically ---
    let mut watcher = L1BridgeWatcher::new(
        rpc.clone(),
        pool.bind_addr.clone(),
        admin_hex.clone(),
        wallet_addr.clone(),
        &[BTC_ASSET_ID],
        1,
    );
    for (i, addr) in vault_addrs.iter().enumerate() {
        watcher
            .register_btc_vault_intent(
                addr.clone(),
                VaultDepositIntent {
                    shielded_dest: alice_dest.clone(),
                    denomination_sats: 100_000,
                    funding_height: tip,
                    holder_pubkey: holder_pk,
                    operator_pubkeys: ops.pubkeys,
                    exit_preimage_hash: pre_hashes[i],
                },
            )
            .unwrap();
    }
    watcher.register_btc_deposit_address(decoy_l1_a.clone(), decoy1.address());
    watcher.register_btc_deposit_address(decoy_l1_b.clone(), decoy2.address());
    let (minted, _) = watcher
        .scan_and_mint_pegins(deposit_height)
        .expect("bridge scan");
    assert_eq!(minted, 4);
    log("bridge_minted=4 (2 vault-bound + 2 ordinary decoys)".to_string());

    // --- Alice syncs + finalizes exit packages via wallet RPC ---
    let sync = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&a_hex),
        Some("{}"),
    )
    .unwrap();
    assert!(sync.contains(r#""0":200000"#), "{sync}");
    // Alice's note commitments: pool notes in scan order. Match
    // them to her owned notes by pool index (test introspection
    // of the in-process wallet server state).
    let notes_json =
        http_request(&pool.bind_addr, "GET", "/v2/notes", None, None).unwrap();
    let all_commitments = json_str_all(&notes_json, "commitment");
    let alice_indices: Vec<usize> = {
        let w = alice_srv.wallet.lock().unwrap();
        w.owned_notes.iter().map(|n| n.pool_index).collect()
    };
    assert_eq!(alice_indices.len(), 2);
    // Match each note to its vault through the pool's binding
    // record (never by assumed ordering): the binding names the
    // exact funding outpoint the bridge observed on L1.
    let mut commitment_funding: Vec<(String, usize)> = Vec::new();
    for &note_idx in &alice_indices {
        let binding = http_request(
            &pool.bind_addr,
            "GET",
            &format!(
                "/v2/force-exit/binding?commitment={}",
                all_commitments[note_idx]
            ),
            None,
            None,
        )
        .expect("binding for alice note");
        let bound_txid = json_str(&binding, "vault_txid").unwrap();
        let plan_i = funding
            .iter()
            .position(|(t, _)| *t == bound_txid)
            .expect("bound txid is one of the funded vaults");
        let (txid, vout) = &funding[plan_i];
        let fin = http_request(
            &alice_srv.bind_addr,
            "POST",
            "/wallet/force-exit/finalize",
            Some(&a_hex),
            Some(&format!(
                r#"{{"plan_index":{plan_i},"vault_txid":"{txid}","vault_vout":{vout},"commitment":"{}"}}"#,
                all_commitments[note_idx]
            )),
        )
        .expect("finalize");
        assert!(fin.contains(r#""ok":true"#), "{fin}");
        commitment_funding.push((all_commitments[note_idx].clone(), plan_i));
    }
    assert!(
        alice_wallet_file.with_extension("wallet.force-exit").exists()
            || std::path::PathBuf::from(format!(
                "{}.force-exit",
                alice_wallet_file.display()
            ))
            .exists(),
        "sidecar persisted"
    );
    log("exit_packages_finalized=2 sidecar=written".to_string());

    // --- In-layer transfer: Alice -> Bob 100,000 via wallet RPC ---
    let send_body = format!(
        r#"{{"spend_pk":"{}","x25519_pk":"{}","mlkem768_ek":"{}","asset_id":0,"amount":100000,"memo":"regtest-306-transfer"}}"#,
        hex::encode(&bob_addr.spend_pk),
        hex::encode(&bob_addr.x25519_pk),
        hex::encode(&bob_addr.mlkem768_ek),
    );
    let send = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/send",
        Some(&a_hex),
        Some(&send_body),
    )
    .expect("transfer");
    assert!(send.contains(r#""ok":true"#), "{send}");
    http_request(&bob_srv.bind_addr, "POST", "/wallet/sync", Some(&b_hex), Some("{}")).unwrap();
    http_request(&alice_srv.bind_addr, "POST", "/wallet/sync", Some(&a_hex), Some("{}")).unwrap();
    // Which vault note does Alice still own?
    let remaining_commitment = {
        let w = alice_srv.wallet.lock().unwrap();
        let owned: Vec<&mastercoin_shielded::wallet_daemon::OwnedNote> = w
            .owned_notes
            .iter()
            .filter(|n| !n.spent && n.amount == 100_000)
            .collect();
        assert_eq!(owned.len(), 1, "alice keeps exactly one 100k note");
        all_commitments[owned[0].pool_index].clone()
    };
    let remaining_plan = commitment_funding
        .iter()
        .find(|(c, _)| *c == remaining_commitment)
        .map(|(_, i)| *i)
        .expect("remaining note has a finalized vault");
    log(format!(
        "transfer_done remaining_vault={}:{}",
        funding[remaining_plan].0, funding[remaining_plan].1
    ));

    // --- Kill the operator set: pool + operator signers stop ---
    pool.stop();
    ops._servers.clear();
    drop(watcher);
    assert!(
        http_request(&pool.bind_addr, "GET", "/v2/status", None, None).is_err(),
        "pool must be unreachable after kill"
    );
    log("operator_set_killed pool=unreachable".to_string());

    // --- Mine out the CLTV timelock ---
    let cltv = tip + 26_208;
    let now = rpc.get_block_count().unwrap() as u32;
    mine(&rpc, cltv - now, &wallet_addr);
    assert_eq!(rpc.get_block_count().unwrap() as u32, cltv);
    log(format!("cltv_matured height={cltv}"));

    // --- Unilateral exit via WALLET RPC only (pool dead) ---
    let payout_addr =
        json_str(&call(&rpc, "getnewaddress", "[]"), "result").unwrap();
    let exit_resp = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/force-exit/exit",
        Some(&a_hex),
        Some(&format!(
            r#"{{"commitment":"{remaining_commitment}","payout_address":"{payout_addr}","fee_rate_sat_per_vb":2}}"#
        )),
    )
    .expect("unilateral exit via wallet daemon");
    let exit_txid = json_str(&exit_resp, "txid").unwrap();
    assert_eq!(json_num(&exit_resp, "payout_sats"), Some(98_640), "{exit_resp}");
    assert_eq!(json_num(&exit_resp, "anchor_sats"), Some(1_000));
    assert_eq!(json_num(&exit_resp, "fee_sats"), Some(360));
    // Exact reconciliation: 100,000 in = 98,640 + 1,000 + 360 out.
    assert_eq!(98_640 + 1_000 + 360, 100_000);
    log(format!(
        "unilateral_exit txid={exit_txid} payout=98640 anchor=1000 fee=360"
    ));

    mine(&rpc, 6, &wallet_addr);
    let exit_height = cltv + 1;
    let txout = call(
        &rpc,
        "gettxout",
        &format!(
            r#"["{}",{}]"#,
            funding[remaining_plan].0, funding[remaining_plan].1
        ),
    );
    assert!(txout.contains("\"result\":null"), "vault spent: {txout}");
    let exit_raw = call(
        &rpc,
        "getrawtransaction",
        &format!(r#"["{exit_txid}",true]"#),
    );
    assert!(exit_raw.contains(&payout_addr), "payout present");
    assert!(exit_raw.contains("0.0009864"), "payout amount on chain");
    log("vault_utxo_spent=true payout_on_chain=0.00098640".to_string());

    // --- Evidence: #495 producer scans the real block, pool
    // (restarted from WAL) imports through its RPC surface ---
    let (mut restarted, _) = ShieldedPoolState::replay_from_wal_with_force_exit(
        pool_id,
        vec![BTC_ASSET_ID],
        4,
        &wal_path,
        Some(cfg.clone()),
    )
    .expect("pool WAL replay");
    let registry = restarted.force_exit.take().unwrap().registry;
    let chain = mastercoin_shielded::exit_l1::RpcChainView::new(rpc.clone());
    let scan = mastercoin_shielded::exit_l1::scan_block_at_height(
        &chain, exit_height, &registry, 6,
    )
    .expect("evidence scan");
    assert_eq!(scan.exits.len(), 1, "exactly one scanned exit");
    let scanned = &scan.exits[0];
    assert_eq!(scanned.txid_hex(), exit_txid);
    log(format!(
        "evidence_produced block_height={} confs={}",
        scanned.block_height, scanned.confirmations_at_scan
    ));
    // Rebuild bindings from a second replay (registry was moved
    // out above for the scan; replaying again is the production
    // restart path anyway).
    let (restarted, _) = ShieldedPoolState::replay_from_wal_with_force_exit(
        pool_id,
        vec![BTC_ASSET_ID],
        4,
        &wal_path,
        Some(cfg.clone()),
    )
    .expect("pool WAL replay 2");
    let pool2 = ShieldedPoolServer::start_with_policies(
        "127.0.0.1:0",
        restarted,
        admin_token,
        None,
        EpochFlushPolicy::default(),
        PoolTimingPolicy {
            transfer_pad_ms: 0,
            admin_pad_ms: 0,
            tick_ms: 0,
        },
    )
    .unwrap();
    let import_body = format!(
        r#"{{"vault_txid":"{}","vault_vout":{},"nullifier":"{}"}}"#,
        funding[remaining_plan].0,
        funding[remaining_plan].1,
        hex::encode(&scanned.evidence.nullifier)
    );
    let imported = http_request(
        &pool2.bind_addr,
        "POST",
        "/v2/force-exit/import-exit",
        Some(&admin_hex),
        Some(&import_body),
    )
    .expect("import exit");
    assert!(imported.contains(r#""note_spent":true"#), "{imported}");
    let double = http_request(
        &pool2.bind_addr,
        "POST",
        "/v2/force-exit/import-exit",
        Some(&admin_hex),
        Some(&import_body),
    );
    assert!(double.is_err(), "double import must refuse");
    log("evidence_imported=true double_import=refused".to_string());

    if let Ok(path) = std::env::var("EXIT_DAEMON_EVIDENCE_FILE") {
        let _ = std::fs::write(path, ev.join("\n") + "\n");
    }
    let _ = node_child.kill();
    let _ = node_child.wait();
    if std::env::var_os("EXIT_DAEMON_KEEP_DATADIR").is_none() {
        let _ = std::fs::remove_dir_all(&datadir);
    } else {
        println!("EVIDENCE datadir_preserved={}", datadir.display());
    }
}
