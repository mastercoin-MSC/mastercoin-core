//! End-to-End Integration & Adversarial Tests for Native Bitcoin / Signet sBTC
//! (`BTC_ASSET_ID = 0`) Shielded Peg-In, Private Hybrid-PQ Transfer (`mscs1...`),
//! Reorg Safety, Coinbase Rejection, and Native `sendtoaddress` Peg-Out.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use mastercoin_shielded::l1_bridge::{
    parse_btc_decimal_to_sats, parse_native_btc_deposits, L1BridgeWatcher, OmniRpcClient,
    PendingPegout, BTC_ASSET_ID,
};
use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wallet_daemon::{HybridShieldedAddress, ShieldedWallet};
use mastercoin_wire::hex;

#[test]
fn parse_btc_decimal_to_sats_handles_exact_decimals_scientific_and_rejects_bad_inputs() {
    assert_eq!(parse_btc_decimal_to_sats("0"), Some(0));
    assert_eq!(parse_btc_decimal_to_sats("0.00000001"), Some(1));
    assert_eq!(parse_btc_decimal_to_sats("0.00100000"), Some(100_000));
    assert_eq!(parse_btc_decimal_to_sats("0.001"), Some(100_000));
    assert_eq!(parse_btc_decimal_to_sats("1"), Some(100_000_000));
    assert_eq!(parse_btc_decimal_to_sats("21000000"), Some(2_100_000_000_000_000));
    assert_eq!(parse_btc_decimal_to_sats("1e-5"), Some(1_000));
    assert_eq!(parse_btc_decimal_to_sats("2.5E-4"), Some(25_000));
    assert_eq!(parse_btc_decimal_to_sats("1e-8"), Some(1));

    // Reject negatives, sub-satoshi fractions, overflow (>21M BTC), and malformed strings
    assert_eq!(parse_btc_decimal_to_sats("-0.001"), None);
    assert_eq!(parse_btc_decimal_to_sats("0.000000001"), None);
    assert_eq!(parse_btc_decimal_to_sats("1e-9"), None);
    assert_eq!(parse_btc_decimal_to_sats("21000000.00000001"), None);
    assert_eq!(parse_btc_decimal_to_sats("NaN"), None);
    assert_eq!(parse_btc_decimal_to_sats(""), None);
    assert_eq!(parse_btc_decimal_to_sats("1.2.3"), None);
}

#[test]
fn parse_native_btc_deposits_skips_coinbase_and_extracts_qsb_and_legacy_outputs() {
    let coinbase_txid = "0".repeat(64);
    let qsb_spend_txid = "a".repeat(64);
    let legacy_txid = "b".repeat(64);
    let block_json = format!(
        r#"{{
          "result": {{
            "hash": "{h}",
            "height": 500,
            "tx": [
              {{
                "txid": "{cb}",
                "vin": [{{"coinbase": "03f40100"}}],
                "vout": [
                  {{"value": 6.25, "n": 0, "scriptPubKey": {{"address": "tb1qdaviddeposit"}}}}
                ]
              }},
              {{
                "txid": "{qsb}",
                "vin": [
                  {{"txid": "{prev1}", "vout": 0}},
                  {{"txid": "{prev2}", "vout": 1, "scriptSig": {{"asm": "qsb_bare_hors_witness"}}}}
                ],
                "vout": [
                  {{"value": 0.00100000, "n": 0, "scriptPubKey": {{"address": "tb1qdaviddeposit"}}}},
                  {{"value": 1e-5, "n": 1, "scriptPubKey": {{"address": "tb1qunrelated"}}}},
                  {{"value": 0.00050000, "n": 2, "scriptPubKey": {{"address": "tb1qantonydeposit"}}}}
                ]
              }},
              {{
                "txid": "{leg}",
                "vin": [{{"txid": "{prev1}", "vout": 2}}],
                "vout": [
                  {{"value": 0.0025, "n": 0, "scriptPubKey": {{"addresses": ["tb1qdaviddeposit"]}}}}
                ]
              }}
            ]
          }},
          "error": null
        }}"#,
        h = "f".repeat(64),
        cb = coinbase_txid,
        qsb = qsb_spend_txid,
        leg = legacy_txid,
        prev1 = "1".repeat(64),
        prev2 = "2".repeat(64),
    );

    let mut addrs = BTreeSet::new();
    addrs.insert("tb1qdaviddeposit".to_string());
    addrs.insert("tb1qantonydeposit".to_string());

    let deps = parse_native_btc_deposits(&block_json, &addrs, 500).unwrap();
    assert_eq!(deps.len(), 3, "coinbase must be skipped, 3 user deposits extracted");
    assert_eq!(deps[0].txid, qsb_spend_txid);
    assert_eq!(deps[0].vout, 0);
    assert_eq!(deps[0].deposit_address, "tb1qdaviddeposit");
    assert_eq!(deps[0].amount_sat, 100_000);
    assert_eq!(deps[1].txid, qsb_spend_txid);
    assert_eq!(deps[1].vout, 2);
    assert_eq!(deps[1].deposit_address, "tb1qantonydeposit");
    assert_eq!(deps[1].amount_sat, 50_000);
    assert_eq!(deps[2].txid, legacy_txid);
    assert_eq!(deps[2].amount_sat, 250_000);
}

#[test]
fn qsb_sbtc_l1_pegin_private_mscs1_transfer_and_native_btc_pegout_e2e() {
    // 1. Start ShieldedPoolServer supporting native BTC/sBTC (asset_id = 0) + MSC (1)
    let pool_id = sha256(b"signet-sbtc-qsb-shielded-pool");
    let admin_token = sha256(b"signet-sbtc-admin-token");
    let admin_hex = hex::encode(&admin_token);
    let state = ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID, 1], 4, None).unwrap();
    let pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, None).unwrap();

    // 2. Create David (sender), Antony (receiver), and 3 decoy wallets (ring_size = 4)
    let mut david = ShieldedWallet::from_seed(&sha256(b"david-signet-sbtc"), pool.bind_addr.clone());
    let mut antony =
        ShieldedWallet::from_seed(&sha256(b"antony-signet-sbtc"), pool.bind_addr.clone());
    let antony_msc1 = antony.address().encode_unified().unwrap();
    assert!(antony_msc1.starts_with("msc1"));
    let decoded_antony = HybridShieldedAddress::decode_unified(&antony_msc1).unwrap();

    let decoy1 = ShieldedWallet::from_seed(&sha256(b"decoy-sbtc-1"), pool.bind_addr.clone());
    let decoy2 = ShieldedWallet::from_seed(&sha256(b"decoy-sbtc-2"), pool.bind_addr.clone());
    let decoy3 = ShieldedWallet::from_seed(&sha256(b"decoy-sbtc-3"), pool.bind_addr.clone());

    // 3. Mock Signet pruned mastercoind RPC (getblockcount, getblockhash, getblock verbosity=2, sendtoaddress)
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let sent_btc_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sent_btc_c = sent_btc_calls.clone();

    let qsb_txid = "d".repeat(64);
    let block_300_hash = "3".repeat(64);
    let block_300_json = format!(
        r#"{{"result":{{"hash":"{h}","height":300,"tx":[{{"txid":"{tx}","vin":[{{"txid":"{p}","vout":0}}],"vout":[{{"value":0.00100000,"n":0,"scriptPubKey":{{"address":"tb1qdavidbridge"}}}},{{"value":0.00050000,"n":1,"scriptPubKey":{{"address":"tb1qdecoy1"}}}},{{"value":0.00050000,"n":2,"scriptPubKey":{{"address":"tb1qdecoy2"}}}},{{"value":0.00050000,"n":3,"scriptPubKey":{{"address":"tb1qdecoy3"}}}}]}}]}},"error":null}}"#,
        h = block_300_hash,
        tx = qsb_txid,
        p = "9".repeat(64),
    );
    let b300_h_c = block_300_hash.clone();
    let b300_j_c = block_300_json.clone();

    let rpc_thread = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp_body = if req.contains(r#""method":"getblockcount""#) {
                        r#"{"result":300,"error":null}"#.to_string()
                    } else if req.contains(r#""method":"getblockhash""#) {
                        format!(r#"{{"result":"{}","error":null}}"#, b300_h_c)
                    } else if req.contains(r#""method":"getblock""#) {
                        b300_j_c.clone()
                    } else if req.contains(r#""method":"sendtoaddress""#) {
                        sent_btc_c.lock().unwrap().push(req.to_string());
                        r#"{"result":"e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0","error":null}"#.to_string()
                    } else {
                        r#"{"result":[],"error":null}"#.to_string()
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = s.write_all(http.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // 4. L1BridgeWatcher configured for native BTC/sBTC ONLY (no omni_listblocktransactions needed!)
    let rpc = OmniRpcClient::new(rpc_addr);
    let mut watcher = L1BridgeWatcher::new(
        rpc,
        pool.bind_addr.clone(),
        admin_hex,
        "tb1qbridgepeg",
        &[BTC_ASSET_ID],
        1,
    );
    watcher.register_btc_deposit_address("tb1qdavidbridge", david.address());
    watcher.register_btc_deposit_address("tb1qdecoy1", decoy1.address());
    watcher.register_btc_deposit_address("tb1qdecoy2", decoy2.address());
    watcher.register_btc_deposit_address("tb1qdecoy3", decoy3.address());

    // 5. Bridge scans Signet block 300 -> mints David's 100,000 sat QSB sBTC deposit + 3 decoys!
    let (minted, reorged) = watcher.scan_and_mint_pegins(300).unwrap();
    assert_eq!(minted, 4);
    assert!(!reorged);

    // Idempotent rescan mints 0 duplicates
    let (minted_again, _) = watcher.scan_and_mint_pegins(300).unwrap();
    assert_eq!(minted_again, 0);

    // 6. David syncs and sees 100,000 sats of Shielded sBTC (asset_id = 0)
    assert_eq!(david.sync_from_pool().unwrap(), 1);
    assert_eq!(david.balances().get(&BTC_ASSET_ID).copied(), Some(100_000));

    // 7. David sends 60,000 sats of Shielded Quantum-Safe sBTC to Antony's mscs1... address!
    let _txid = david
        .send_private(&decoded_antony, BTC_ASSET_ID, 60_000, b"qsb-shielded-sbtc-for-antony")
        .unwrap();

    // 8. Antony syncs -> receives 60,000 sats of Shielded Quantum-Safe sBTC (asset_id = 0)
    //    and David keeps 40,000 sats shielded change!
    assert_eq!(antony.sync_from_pool().unwrap(), 1);
    assert_eq!(antony.balances().get(&BTC_ASSET_ID).copied(), Some(60_000));
    assert_eq!(david.sync_from_pool().unwrap(), 1);
    assert_eq!(david.balances().get(&BTC_ASSET_ID).copied(), Some(40_000));

    // 9. Native BTC/sBTC peg-out dispatches via `sendtoaddress` (respecting freeze list!)
    watcher.frozen_exit_addresses.insert("tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr".to_string());
    watcher.queue_pegout(PendingPegout {
        asset_id: BTC_ASSET_ID,
        amount_atomic: 60_000,
        exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
        release_after_epoch: 0,
    }).unwrap();
    watcher.queue_pegout(PendingPegout {
        asset_id: BTC_ASSET_ID,
        amount_atomic: 10_000,
        exit_address: "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr".to_string(),
        release_after_epoch: 0,
    }).unwrap();
    let (sent, blocked) = watcher.flush_pegouts().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].exit_address, "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr");
    // Census C8 attack regression: the frozen exit must still be QUEUED
    // after the flush (not dequeued-and-dropped), and must pay out once
    // the freeze is lifted — a holder's exit cannot be lost by a freeze.
    assert_eq!(watcher.pending_pegouts.len(), 1);
    assert_eq!(watcher.pending_pegouts[0].exit_address, "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr");
    assert_eq!(watcher.pending_pegouts[0].amount_atomic, 10_000);
    watcher.frozen_exit_addresses.clear();
    let (sent2, blocked2) = watcher.flush_pegouts().unwrap();
    assert_eq!(sent2.len(), 1);
    assert!(blocked2.is_empty());
    assert!(watcher.pending_pegouts.is_empty());
    let calls = sent_btc_calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert!(calls[0].contains(r#"["tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx","0.00060000"]"#), "got: {}", calls[0]);
    assert!(calls[1].contains(r#"["tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr","0.00010000"]"#), "got: {}", calls[1]);

    stop.store(true, Ordering::Relaxed);
    let _ = rpc_thread.join();
}

/// Census C1 attack: a network peg-in without a well-formed deposit id,
/// a verbatim replay of a minted peg-in, and a second mint reusing the
/// same deposit id with a fresh commitment are all refused.
#[test]
fn census_c1_pegin_deposit_binding_and_replay_refused() {
    use mastercoin_shielded::pool_server::validate_pegin_deposit_id;
    use mastercoin_shielded::wallet_daemon::build_hybrid_pegin_note;
    assert!(validate_pegin_deposit_id("not-a-txid").is_err());
    assert!(validate_pegin_deposit_id(&"a".repeat(63)).is_err());
    assert!(validate_pegin_deposit_id(&"a".repeat(64)).is_ok());
    // Canonical native-BTC form (the bridge's `minted_txids` key).
    assert!(validate_pegin_deposit_id(&format!("btc:{}:3", "b".repeat(64))).is_ok());
    assert!(validate_pegin_deposit_id(&format!("btc:{}:0", "b".repeat(64))).is_ok());
    assert!(validate_pegin_deposit_id(&format!("btc:{}:4294967295", "b".repeat(64))).is_ok());
    // Attack: every malformed shape is refused.
    assert!(validate_pegin_deposit_id(&format!("btc:{}:x", "b".repeat(64))).is_err(), "non-digit vout");
    assert!(validate_pegin_deposit_id(&format!("btc:{}", "b".repeat(64))).is_err(), "btc: missing vout");
    assert!(validate_pegin_deposit_id(&format!("btc:{}:", "b".repeat(64))).is_err(), "btc: empty vout");
    assert!(validate_pegin_deposit_id("btc:not-a-txid:3").is_err(), "btc: non-hex txid");
    assert!(validate_pegin_deposit_id(&format!("btc:{}:3", "b".repeat(63))).is_err(), "btc: short txid");
    assert!(validate_pegin_deposit_id(&format!("btc:{}:3", "g".repeat(64))).is_err(), "btc: non-hex txid chars");
    assert!(validate_pegin_deposit_id(&format!("btc:{}:4294967296", "b".repeat(64))).is_err(), "vout > u32::MAX");
    assert!(validate_pegin_deposit_id(&format!("btc:{}:03", "b".repeat(64))).is_err(), "non-canonical leading-zero vout");
    assert!(validate_pegin_deposit_id(&format!("btc:{}:3:1", "b".repeat(64))).is_err(), "extra colon");
    assert!(validate_pegin_deposit_id(&format!("{}:3", "b".repeat(64))).is_err(), "bare <txid>:<vout> is not canonical");
    assert!(validate_pegin_deposit_id(&"a".repeat(65)).is_err(), "long hex");
    assert!(validate_pegin_deposit_id("").is_err(), "empty");

    let mut st = ShieldedPoolState::new(sha256(b"c1-pool"), vec![1], 4, None).unwrap();
    let w = ShieldedWallet::from_seed(&sha256(b"c1-wallet"), "127.0.0.1:0");
    let dep = "c".repeat(64);
    let (c, p, env) = build_hybrid_pegin_note(&w.address(), 1, 5000, b"c1").unwrap();
    assert!(st.peg_in_bound(c, p, env.clone(), &dep).is_ok());
    // Verbatim replay (same commitment + deposit) refused.
    assert!(st.peg_in_bound(c, p, env, &dep).is_err());
    // Same deposit id, fresh commitment: still refused.
    let (c2, p2, env2) = build_hybrid_pegin_note(&w.address(), 1, 6000, b"c1b").unwrap();
    assert!(st.peg_in_bound(c2, p2, env2.clone(), &dep).is_err());
    // Fresh deposit id mints.
    assert!(st.peg_in_bound(c2, p2, env2, &"d".repeat(64)).is_ok());
    assert_eq!(st.notes.len(), 2);
    // Regression (#626 build-fix): an epoch flush stages a clone of the
    // pool; the flush must not lose the consumed-deposit set, so a
    // deposit minted before the flush is still replay-refused after it.
    let (_cp, _opret) = st.flush_epoch(None).expect("flush after peg-ins");
    assert!(st.pegin_deposit_ids.contains(&dep));
    assert!(st.pegin_deposit_ids.contains(&"d".repeat(64)));
    let (c3, p3, env3) = build_hybrid_pegin_note(&w.address(), 1, 7000, b"c1c").unwrap();
    assert!(st.peg_in_bound(c3, p3, env3.clone(), &dep).is_err());
    assert_eq!(st.notes.len(), 2);
    // A genuinely fresh deposit still mints after the flush.
    assert!(st.peg_in_bound(c3, p3, env3, &"e".repeat(64)).is_ok());
    assert_eq!(st.notes.len(), 3);
}

fn census_c1_temp_wal(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "msc-c1-pegin-wal-{tag}-{}-{}.wal",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ))
}

/// Census C1 attack across crash + WAL replay (PR #639 residue, PR #660
/// verify pack): a deposit id consumed before a restart must STILL be
/// replay-refused after `replay_from_wal`, even with a fresh commitment
/// (so the commitment-duplicate check cannot mask a missing restore),
/// while a genuinely fresh deposit id still mints — and that post-replay
/// mint is itself persisted across a second restart. Mutation check:
/// dropping the persisted restore in the `WAL_REC_PEGIN_BOUND` replay
/// arm (or writing legacy `WAL_REC_PEGIN` from `peg_in_bound`) makes
/// the post-replay replay attempt below mint, failing this test.
#[test]
fn census_c1_pegin_deposit_guard_survives_wal_replay() {
    use mastercoin_shielded::wallet_daemon::build_hybrid_pegin_note;
    let wal_path = census_c1_temp_wal("replay");
    let _ = std::fs::remove_file(&wal_path);
    let pool_id = sha256(b"c1-wal-replay-pool");
    let w = ShieldedWallet::from_seed(&sha256(b"c1-wal-wallet"), "127.0.0.1:0");
    let dep = "a".repeat(64);
    let dep_vout = format!("btc:{}:3", "b".repeat(64));

    let (root_before_crash, notes_before_crash) = {
        let mut st = ShieldedPoolState::new(
            pool_id,
            vec![1],
            4,
            Some(wal_path.clone()),
        )
        .unwrap();
        let (c, p, env) = build_hybrid_pegin_note(&w.address(), 1, 5000, b"c1w").unwrap();
        assert!(st.peg_in_bound(c, p, env, &dep).is_ok());
        // Double-consume without a restart stays refused (fresh
        // commitment, same deposit id).
        let (c_dup, p_dup, env_dup) =
            build_hybrid_pegin_note(&w.address(), 1, 5100, b"c1wdup").unwrap();
        assert!(st.peg_in_bound(c_dup, p_dup, env_dup, &dep).is_err());
        assert_eq!(st.notes.len(), 1);
        // A `:<vout>`-suffixed deposit id must persist too.
        let (c2, p2, env2) = build_hybrid_pegin_note(&w.address(), 1, 6000, b"c1wv").unwrap();
        assert!(st.peg_in_bound(c2, p2, env2, &dep_vout).is_ok());
        assert_eq!(st.notes.len(), 2);
        (st.state_root(), st.notes.len())
        // `st` drops here: simulated crash / process restart. Only the
        // WAL file survives.
    };

    let (mut st, torn) =
        ShieldedPoolState::replay_from_wal(pool_id, vec![1], 4, &wal_path).unwrap();
    assert_eq!(torn, 0);
    assert_eq!(st.notes.len(), notes_before_crash);
    assert_eq!(st.state_root(), root_before_crash);
    assert!(st.pegin_deposit_ids.contains(&dep), "WAL replay must restore the consumed deposit id");
    assert!(st.pegin_deposit_ids.contains(&dep_vout));

    // ATTACK: replay a pre-crash deposit id after restart, with a FRESH
    // commitment so only the restored deposit guard can refuse it.
    let (c3, p3, env3) = build_hybrid_pegin_note(&w.address(), 1, 7000, b"c1wr").unwrap();
    assert!(
        st.peg_in_bound(c3, p3, env3.clone(), &dep).is_err(),
        "deposit id consumed before WAL replay must stay refused after it"
    );
    assert!(
        st.peg_in_bound(c3, p3, env3.clone(), &dep_vout).is_err(),
        "vout-suffixed deposit id consumed before WAL replay must stay refused"
    );
    assert_eq!(st.notes.len(), notes_before_crash, "refused replays must not mint");

    // A fresh deposit id after replay still mints (same fresh
    // commitment: the refused attempts above must not have consumed it).
    let fresh_dep = "e".repeat(64);
    assert!(st.peg_in_bound(c3, p3, env3, &fresh_dep).is_ok());
    assert_eq!(st.notes.len(), notes_before_crash + 1);
    drop(st);

    // Second restart: the post-replay mint must also have been
    // persisted, so its deposit id is now replay-refused as well.
    let (mut st2, torn2) =
        ShieldedPoolState::replay_from_wal(pool_id, vec![1], 4, &wal_path).unwrap();
    assert_eq!(torn2, 0);
    assert_eq!(st2.notes.len(), notes_before_crash + 1);
    assert!(st2.pegin_deposit_ids.contains(&dep));
    assert!(st2.pegin_deposit_ids.contains(&fresh_dep));
    let (c4, p4, env4) = build_hybrid_pegin_note(&w.address(), 1, 8000, b"c1wr2").unwrap();
    assert!(st2.peg_in_bound(c4, p4, env4.clone(), &fresh_dep).is_err());
    assert!(st2.peg_in_bound(c4, p4, env4, &"f".repeat(64)).is_ok());

    let _ = std::fs::remove_file(&wal_path);
}

/// Backward compatibility: a WAL written before bound records existed
/// (legacy unbound `peg_in`, tag `0x01`) still replays its notes, and
/// the recovered pool still accepts a bound peg-in afterwards.
#[test]
fn census_c1_wal_replay_legacy_unbound_pegin_still_restores_notes() {
    use mastercoin_shielded::wallet_daemon::build_hybrid_pegin_note;
    let wal_path = census_c1_temp_wal("legacy");
    let _ = std::fs::remove_file(&wal_path);
    let pool_id = sha256(b"c1-legacy-pool");
    let w = ShieldedWallet::from_seed(&sha256(b"c1-legacy-wallet"), "127.0.0.1:0");
    {
        let mut st =
            ShieldedPoolState::new(pool_id, vec![1], 4, Some(wal_path.clone())).unwrap();
        let (c, p, env) = build_hybrid_pegin_note(&w.address(), 1, 4000, b"c1leg").unwrap();
        assert!(st.peg_in(c, p, env).is_ok());
    }
    let (mut st, torn) =
        ShieldedPoolState::replay_from_wal(pool_id, vec![1], 4, &wal_path).unwrap();
    assert_eq!(torn, 0);
    assert_eq!(st.notes.len(), 1);
    assert!(st.pegin_deposit_ids.is_empty());
    let (c2, p2, env2) = build_hybrid_pegin_note(&w.address(), 1, 4500, b"c1leg2").unwrap();
    assert!(st.peg_in_bound(c2, p2, env2, &"9".repeat(64)).is_ok());
    let _ = std::fs::remove_file(&wal_path);
}

/// Attack (PR #667 upgrade residue): with deposit-id binding required,
/// an un-keyed mint is refused live, and a WAL carrying a legacy `0x01`
/// frame fails replay closed — the frame has no deposit id, so
/// restoring it would resurrect a note the replay guard cannot key.
/// The same WAL still replays with binding off (migration path), and a
/// bound-only WAL replays fine with binding on. Mutation check:
/// deleting the `require_pegin_deposit_binding` check in
/// `apply_pegin_inner_with_deposit` makes both refusals mint/restore,
/// failing this test.
#[test]
fn census_c1_binding_required_refuses_unbound_and_legacy_0x01() {
    use mastercoin_shielded::wallet_daemon::build_hybrid_pegin_note;
    let wal_path = census_c1_temp_wal("binding-required");
    let _ = std::fs::remove_file(&wal_path);
    let pool_id = sha256(b"c1-binding-required-pool");
    let w = ShieldedWallet::from_seed(&sha256(b"c1-binding-wallet"), "127.0.0.1:0");

    // Live: unbound `peg_in` refused, malformed bound ids refused
    // without consuming the commitment, canonical bound mint succeeds.
    {
        let mut st = ShieldedPoolState::new(pool_id, vec![1], 4, Some(wal_path.clone()))
            .unwrap()
            .with_require_pegin_deposit_binding(true);
        let (c, p, env) = build_hybrid_pegin_note(&w.address(), 1, 4000, b"c1bind").unwrap();
        assert!(st.peg_in(c, p, env.clone()).is_err(), "un-keyed mint must be refused");
        assert_eq!(st.notes.len(), 0);
        for bad in [
            "btc:not-a-txid:0".to_string(),
            format!("btc:{}", "b".repeat(64)),
            "a".repeat(63),
        ] {
            assert!(st.peg_in_bound(c, p, env.clone(), &bad).is_err(), "malformed {bad}");
        }
        assert_eq!(st.notes.len(), 0, "refused mints must not consume the commitment");
        assert!(st.peg_in_bound(c, p, env, &format!("btc:{}:1", "b".repeat(64))).is_ok());
        assert_eq!(st.notes.len(), 1);
    }
    // Bound-only WAL replays with binding on.
    let (st, torn) = ShieldedPoolState::replay_from_wal_with_deposit_binding(
        pool_id,
        vec![1],
        4,
        &wal_path,
        true,
    )
    .unwrap();
    assert_eq!(torn, 0);
    assert_eq!(st.notes.len(), 1);
    assert!(st.require_pegin_deposit_binding);
    drop(st);

    // Legacy WAL: a pre-binding `peg_in` wrote only a 0x01 frame.
    let legacy_path = census_c1_temp_wal("binding-legacy");
    let _ = std::fs::remove_file(&legacy_path);
    {
        let mut st =
            ShieldedPoolState::new(pool_id, vec![1], 4, Some(legacy_path.clone())).unwrap();
        let (c, p, env) = build_hybrid_pegin_note(&w.address(), 1, 4100, b"c1bindleg").unwrap();
        assert!(st.peg_in(c, p, env).is_ok(), "binding off: legacy mint still works");
    }
    let err = ShieldedPoolState::replay_from_wal_with_deposit_binding(
        pool_id,
        vec![1],
        4,
        &legacy_path,
        true,
    )
    .map(|_| ())
    .unwrap_err();
    assert!(err.contains("deposit-id binding is enabled"), "got: {err}");
    // The migration path is untouched: binding off still restores it.
    let (st, _) = ShieldedPoolState::replay_from_wal(pool_id, vec![1], 4, &legacy_path).unwrap();
    assert_eq!(st.notes.len(), 1);

    let _ = std::fs::remove_file(&wal_path);
    let _ = std::fs::remove_file(&legacy_path);
}

/// Census C6 attack (in-layer): the bridge RPC client refuses, BEFORE
/// issuing any RPC, a zero-amount send, a property-0 omni_send, and any
/// peg-out to the Exodus or a malformed destination.
#[test]
fn census_c6_reserve_send_guards_refuse_before_rpc() {
    let rpc = OmniRpcClient::new("127.0.0.1:1");
    let ok_addr = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    let peg = "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr";
    assert!(rpc.omni_send(peg, ok_addr, 1, 0).is_err());
    assert!(rpc.omni_send(peg, ok_addr, 0, 100).is_err());
    assert!(rpc.omni_send(peg, "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", 1, 100).is_err());
    assert!(rpc.omni_send(peg, "not-an-address", 1, 100).is_err());
    assert!(rpc.send_to_address_btc("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", 100).is_err());
    assert!(rpc.send_to_address_btc("not-an-address", 100).is_err());
    assert!(rpc.send_to_address_btc(ok_addr, 0).is_err());
}
