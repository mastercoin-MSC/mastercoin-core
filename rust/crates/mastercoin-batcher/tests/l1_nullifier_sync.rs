//! Integration & adversarial regression tests for `mastercoin-batcher` L1 nullifier sync
//! and unilateral escape consistency (Issues #381, #751, #1171).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use mastercoin_batcher::server::{spawn_batcher_server_with_timing, BatcherHttpTiming};
use mastercoin_batcher::{
    extract_nullifiers_from_l1_wal, verify_zero_fee_submission_offlock, ApprovedL1Deposit,
    BatcherConfig, Plonky3IndividualBackend, ReceiptStatus, ZeroFeeSequencer,
    MAX_L1_INGEST_BATCH,
};
use mastercoin_consensus_ffi::{wire, Pool, MCPT_OK};
use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_private_sender::{Wallet, ASSET_MSC};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

fn test_cfg() -> BatcherConfig {
    BatcherConfig {
        network: LedgerNetwork::Regtest,
        pow_difficulty_bits: 0,
        rate_limit_window_secs: 60,
        max_txs_per_window: 50,
        target_batch_size: 1,
        max_pending_batch: 32,
        target_l1_fee_sats: 500,
    }
}

fn approve_shield(seq: &mut ZeroFeeSequencer, dep_id: [u8; 36], wire_bytes: &[u8]) {
    let (_, pt) = wire::decode(wire_bytes).expect("decode shield wire");
    seq.approve_l1_shield_deposit(
        dep_id,
        ApprovedL1Deposit {
            account: pt.statement.bound_account.expect("shield bound_account"),
            asset: pt.statement.asset,
            amount: pt.statement.delta_amount,
        },
    )
    .expect("approve L1 shield deposit");
}

fn http_call(addr: std::net::SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect batcher HTTP");
    stream.write_all(req.as_bytes()).expect("write request");
    stream.flush().expect("flush");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read response");
    resp
}

fn temp_snap_path(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "mastercoin_batcher_l1_sync_{}_{}.bin",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_file(&p);
    p
}

/// Test 1: Note unshielded/spent on L1 -> ingested via `ingest_l1_confirmed_nullifiers` ->
/// subsequent `submit_zero_fee` AND direct `commit_preverified_zero_fee` fail closed BEFORE
/// any `Pool` mutation.
#[test]
fn l1_spent_nullifier_rejects_submit_and_toctou_commit_before_pool_mutation() {
    let net = LedgerNetwork::Regtest;
    let mut seq = ZeroFeeSequencer::new(test_cfg()).expect("new sequencer");

    let mut alice = Wallet::generate(net);
    let bob = Wallet::generate(net);
    let (_, bob_pk) = bob.stark_keypair();

    // 1. Alice shields 100M MSC and sequencer accepts it.
    let shield = alice
        .prepare_shield(ASSET_MSC, 100_000_000, None)
        .expect("prepare shield");
    let shield_wire = wire::encode(net, &shield.pt);
    let dep = [0x11u8; 36];
    approve_shield(&mut seq, dep, &shield_wire);
    seq.submit_zero_fee(&shield_wire, Some(dep), "127.0.0.1", 0, 1_000)
        .expect("submit shield");
    alice.apply_prepared(&shield);

    // 2. Alice unilaterally unshields on Bitcoin L1 (spending her note's nullifier) AND
    //    simultaneously constructs a conflicting off-chain transfer to Bob spending the same note!
    let alice_l1_pk = shield.pt.statement.bound_account.unwrap();
    let l1_unshield = alice
        .prepare_unshield(ASSET_MSC, 100_000_000, alice_l1_pk)
        .expect("prepare L1 unshield");
    let double_spend = alice
        .prepare_transfer(ASSET_MSC, 50_000_000, bob_pk)
        .expect("prepare conflicting off-chain transfer");
    let ds_wire = wire::encode(net, &double_spend.pt);

    // Confirm both txs spend the same real note nullifier.
    let shared_nf = l1_unshield
        .pt
        .statement
        .nullifiers
        .iter()
        .find(|nf| double_spend.pt.statement.nullifiers.contains(nf))
        .copied()
        .expect("L1 unshield and conflicting transfer must share the spent note nullifier");

    // 3. Sequencer ingests L1 confirmed nullifiers from block 850_000.
    let report = seq
        .ingest_l1_confirmed_nullifiers(850_000, &l1_unshield.pt.statement.nullifiers)
        .expect("ingest L1 nullifiers");
    assert_eq!(report.block_height, 850_000);
    assert_eq!(report.added_nullifiers, 2);
    assert_eq!(report.duplicate_nullifiers, 0);
    assert_eq!(report.evicted_pending_transfers, 0);
    assert_eq!(report.settled_conflict_alerts, 0);
    assert_eq!(report.total_tracked_nullifiers, 2);
    assert!(seq.l1_sync().is_spent_on_l1(&shared_nf));

    let cp_before = seq.pool().checkpoint();
    let wal_before = seq.pool().snapshot();
    let pending_before = seq.status().pending_count;

    // 4. `submit_zero_fee` (Phase 1 precheck) fails closed BEFORE Pool mutation!
    let err = seq
        .submit_zero_fee(&ds_wire, None, "127.0.0.1", 0, 1_005)
        .unwrap_err();
    assert!(
        err.contains("already spent or unshielded on Bitcoin L1"),
        "unexpected error: {err}"
    );
    assert_eq!(seq.pool().checkpoint(), cp_before);
    assert_eq!(seq.pool().snapshot(), wal_before);
    assert_eq!(seq.status().pending_count, pending_before);

    // 5. Direct `commit_preverified_zero_fee` (simulating TOCTOU where L1 sync arrived
    //    while Phase 2 STARK verification ran off-lock) ALSO fails closed before Pool mutation!
    let preverified = verify_zero_fee_submission_offlock(net, 0, &ds_wire, 0).expect("preverify");
    let err = seq
        .commit_preverified_zero_fee(preverified, None, 1_006)
        .unwrap_err();
    assert!(
        err.contains("already spent or unshielded on Bitcoin L1"),
        "unexpected TOCTOU commit error: {err}"
    );
    assert_eq!(seq.pool().checkpoint(), cp_before);
    assert_eq!(seq.pool().snapshot(), wal_before);
    assert_eq!(seq.status().pending_count, pending_before);
}

/// Test 2: Pending off-chain transfer whose input nullifier arrives via L1 ingestion is
/// evicted cleanly before settlement, Pool is rolled back & non-conflicting pending transfers
/// survive and settle cleanly without the evicted transfer.
#[test]
fn pending_transfer_evicted_on_l1_conflict_keeps_pool_consistent_for_settlement() {
    let net = LedgerNetwork::Regtest;
    let mut seq = ZeroFeeSequencer::new(test_cfg()).expect("new sequencer");
    seq.fund_sponsor_pot(5_000).expect("fund sponsor");

    let mut alice = Wallet::generate(net);
    let mut bob = Wallet::generate(net);
    let carol = Wallet::generate(net);
    let (_, bob_pk) = bob.stark_keypair();
    let (_, carol_pk) = carol.stark_keypair();

    // 1. Alice shields 100M MSC and Bob shields 40M MSC; settle batch 1 so both have confirmed notes.
    let a_shield = alice
        .prepare_shield(ASSET_MSC, 100_000_000, None)
        .expect("alice shield");
    let a_shield_wire = wire::encode(net, &a_shield.pt);
    let dep_a = [0x21u8; 36];
    approve_shield(&mut seq, dep_a, &a_shield_wire);
    seq.submit_zero_fee(&a_shield_wire, Some(dep_a), "127.0.0.1", 0, 2_000)
        .expect("submit alice shield");
    alice.apply_prepared(&a_shield);

    // Sync bob's wallet with the WAL so Bob's shield uses the current tree root.
    bob.sync_from_wal(&seq.pool().snapshot()).expect("sync bob");
    let b_shield = bob
        .prepare_shield(ASSET_MSC, 40_000_000, None)
        .expect("bob shield");
    let b_shield_wire = wire::encode(net, &b_shield.pt);
    let dep_b = [0x22u8; 36];
    approve_shield(&mut seq, dep_b, &b_shield_wire);
    seq.submit_zero_fee(&b_shield_wire, Some(dep_b), "127.0.0.1", 0, 2_001)
        .expect("submit bob shield");
    bob.apply_prepared(&b_shield);
    alice
        .sync_from_wal(&seq.pool().snapshot())
        .expect("sync alice");

    let utxo1 = OutPoint::from_display_hex(&"aa".repeat(32), 0).unwrap();
    seq.settle_batch(
        &Plonky3IndividualBackend,
        utxo1,
        50_000,
        vec![0x51, 0x20, 0x01],
        500,
        2_005,
    )
    .expect("settle batch 1");

    // 2. Pending batch 2:
    //    - P0: Alice sends 30M MSC to Bob (will conflict with Alice's L1 escape!)
    //    - P1: Bob independently sends 10M MSC of his OWN shielded note to Carol (no conflict!)
    let alice_l1_pk = a_shield.pt.statement.bound_account.unwrap();
    let alice_l1_escape = alice
        .prepare_unshield(ASSET_MSC, 100_000_000, alice_l1_pk)
        .expect("prepare alice L1 escape");
    let p0 = alice
        .prepare_transfer(ASSET_MSC, 30_000_000, bob_pk)
        .expect("prepare P0");
    let p0_wire = wire::encode(net, &p0.pt);
    let p0_digest = sha256(&p0_wire);
    seq.submit_zero_fee(&p0_wire, None, "127.0.0.1", 0, 2_010)
        .expect("submit P0");

    // Bob's transfer was prepared against the settled Merkle root (before P0), so it does
    // NOT depend on P0's note or root and must survive P0's eviction cleanly!
    let p1 = bob
        .prepare_transfer(ASSET_MSC, 10_000_000, carol_pk)
        .expect("prepare P1");
    let p1_wire = wire::encode(net, &p1.pt);
    let p1_digest = sha256(&p1_wire);
    seq.submit_zero_fee(&p1_wire, None, "127.0.0.1", 0, 2_011)
        .expect("submit P1");
    assert_eq!(seq.status().pending_count, 2);

    // 3. Alice's L1 unshield confirms at height 850_010 -> ingest its nullifiers!
    let rep = seq
        .ingest_l1_confirmed_nullifiers(850_010, &alice_l1_escape.pt.statement.nullifiers)
        .expect("ingest alice L1 escape");
    assert_eq!(rep.block_height, 850_010);
    assert_eq!(rep.added_nullifiers, 2);
    assert_eq!(rep.evicted_pending_transfers, 1);
    assert_eq!(rep.settled_conflict_alerts, 0);

    // P0 is evicted and marked EvictedL1Conflict; P1 survives at seq_index 0!
    assert_eq!(seq.status().pending_count, 1);
    assert_eq!(
        seq.receipt(&p0_digest).map(|r| &r.status),
        Some(&ReceiptStatus::EvictedL1Conflict {
            l1_block_height: 850_010
        })
    );
    let p1_rec = seq.receipt(&p1_digest).expect("P1 receipt preserved");
    assert_eq!(p1_rec.status, ReceiptStatus::SequencedOffChain);
    assert_eq!(p1_rec.seq_index, 0);

    // 4. Batch 2 settles cleanly with ONLY P1 (tx_count == 1), never settling evicted P0!
    let utxo2 = OutPoint::from_display_hex(&"bb".repeat(32), 0).unwrap();
    let batch2 = seq
        .settle_batch(
            &Plonky3IndividualBackend,
            utxo2,
            50_000,
            vec![0x51, 0x20, 0x01],
            500,
            2_020,
        )
        .expect("settle batch 2 after eviction");
    assert_eq!(batch2.batch_id, 2);
    assert_eq!(batch2.tx_count, 1);
    assert!(matches!(
        seq.receipt(&p1_digest).map(|r| &r.status),
        Some(ReceiptStatus::SettledOnBitcoin { batch_id: 2, .. })
    ));
    assert_eq!(
        seq.receipt(&p0_digest).map(|r| &r.status),
        Some(&ReceiptStatus::EvictedL1Conflict {
            l1_block_height: 850_010
        })
    );
}

/// Test 3: `ingest_l1_wal_snapshot` extracts nullifiers from a real `Pool` WAL snapshot
/// and fails closed on corrupted, truncated, or wrong-network WALs.
#[test]
fn ingest_l1_wal_snapshot_extracts_real_pool_nullifiers_and_rejects_corrupt_wal() {
    let net = LedgerNetwork::Regtest;
    let mut l1_pool = Pool::new(net);
    let mut alice = Wallet::generate(net);

    // Build a real L1 WAL with a Shield + an Unshield.
    let shield = alice
        .prepare_shield(ASSET_MSC, 80_000_000, None)
        .expect("shield");
    let shield_wire = wire::encode(net, &shield.pt);
    assert_eq!(l1_pool.apply_wire(&shield_wire, Some([0x31; 36])), MCPT_OK);
    alice.apply_prepared(&shield);

    let alice_l1_pk = shield.pt.statement.bound_account.unwrap();
    let unshield = alice
        .prepare_unshield(ASSET_MSC, 80_000_000, alice_l1_pk)
        .expect("unshield");
    let unshield_wire = wire::encode(net, &unshield.pt);
    assert_eq!(l1_pool.apply_wire(&unshield_wire, None), MCPT_OK);

    let l1_wal = l1_pool.snapshot();
    assert!(!l1_wal.is_empty());

    // Direct extraction returns all 4 spent nullifiers (2 from shield + 2 from unshield).
    let extracted = extract_nullifiers_from_l1_wal(net, &l1_wal).expect("extract L1 WAL");
    assert_eq!(extracted.len(), 4);
    for nf in shield
        .pt
        .statement
        .nullifiers
        .iter()
        .chain(unshield.pt.statement.nullifiers.iter())
    {
        assert!(extracted.contains(nf), "missing L1 nullifier from WAL");
    }

    // Ingesting into sequencer succeeds and updates status.
    let mut seq = ZeroFeeSequencer::new(test_cfg()).expect("new sequencer");
    let rep = seq
        .ingest_l1_wal_snapshot(900_000, &l1_wal)
        .expect("ingest L1 WAL");
    assert_eq!(rep.block_height, 900_000);
    assert_eq!(rep.added_nullifiers, 4);
    assert_eq!(seq.status().l1_synced_height, 900_000);
    assert_eq!(seq.status().l1_nullifiers_tracked, 4);

    // Corrupted WAL (flipped byte) fails closed without mutating height/state.
    let mut corrupted = l1_wal.clone();
    let mid = corrupted.len() / 2;
    corrupted[mid] ^= 0xFF;
    let err = seq
        .ingest_l1_wal_snapshot(900_001, &corrupted)
        .unwrap_err();
    assert!(err.contains("invalid L1 WAL"), "{err}");
    assert_eq!(seq.status().l1_synced_height, 900_000);

    // Truncated WAL fails closed.
    let truncated = &l1_wal[..l1_wal.len() - 5];
    assert!(seq.ingest_l1_wal_snapshot(900_001, truncated).is_err());
    assert_eq!(seq.status().l1_synced_height, 900_000);

    // Wrong-network WAL fails closed (Regtest WAL replayed as Signet).
    let err = extract_nullifiers_from_l1_wal(LedgerNetwork::Signet, &l1_wal).unwrap_err();
    assert!(err.contains("invalid L1 WAL"), "{err}");
}

/// Test 4: Atomic snapshot save + reload preserves `l1_synced_height`, `l1_spent_nullifiers`,
/// `l1_conflict_count`, and `EvictedL1Conflict` receipts across restart, and still rejects
/// re-submission of L1-spent nullifiers after reload.
#[test]
fn atomic_snapshot_reload_preserves_l1_sync_conflicts_and_rejects_resubmission() {
    let net = LedgerNetwork::Regtest;
    let path = temp_snap_path("persist_l1_sync");
    let mut seq = ZeroFeeSequencer::new(test_cfg()).expect("new sequencer");
    seq.set_state_path(Some(path.clone()));
    seq.fund_sponsor_pot(5_000).expect("fund sponsor");

    let mut alice = Wallet::generate(net);
    let bob = Wallet::generate(net);
    let (_, bob_pk) = bob.stark_keypair();

    // Shield + transfer settled in batch 1.
    let shield = alice
        .prepare_shield(ASSET_MSC, 100_000_000, None)
        .expect("shield");
    let shield_wire = wire::encode(net, &shield.pt);
    let dep = [0x41u8; 36];
    approve_shield(&mut seq, dep, &shield_wire);
    seq.submit_zero_fee(&shield_wire, Some(dep), "127.0.0.1", 0, 3_000)
        .expect("submit shield");
    alice.apply_prepared(&shield);

    // Prepare both a transfer (settled off-chain) AND a conflicting L1 escape spending the same note.
    let alice_l1_pk = shield.pt.statement.bound_account.unwrap();
    let l1_escape = alice
        .prepare_unshield(ASSET_MSC, 100_000_000, alice_l1_pk)
        .expect("l1 escape");
    let offchain_xfer = alice
        .prepare_transfer(ASSET_MSC, 25_000_000, bob_pk)
        .expect("offchain transfer");
    let xfer_wire = wire::encode(net, &offchain_xfer.pt);
    let xfer_digest = sha256(&xfer_wire);
    seq.submit_zero_fee(&xfer_wire, None, "127.0.0.1", 0, 3_001)
        .expect("submit transfer");

    let utxo = OutPoint::from_display_hex(&"cc".repeat(32), 0).unwrap();
    seq.settle_batch(
        &Plonky3IndividualBackend,
        utxo,
        50_000,
        vec![0x51, 0x20, 0x01],
        500,
        3_005,
    )
    .expect("settle batch 1");

    // Now L1 confirms Alice's independent unshield -> already-settled off-chain transfer raises conflict alert!
    let rep = seq
        .ingest_l1_confirmed_nullifiers(850_100, &l1_escape.pt.statement.nullifiers)
        .expect("ingest L1 escape after settle");
    assert_eq!(rep.settled_conflict_alerts, 1);
    assert_eq!(seq.status().l1_synced_height, 850_100);
    assert_eq!(seq.status().l1_nullifiers_tracked, 2);
    assert_eq!(seq.status().l1_conflict_count, 1);
    assert_eq!(seq.l1_sync().conflicted_transfer_digests(), &[xfer_digest]);

    // Re-ingesting the same L1 nullifiers is idempotent and must NOT double-count conflict alerts.
    let rep_dup = seq
        .ingest_l1_confirmed_nullifiers(850_100, &l1_escape.pt.statement.nullifiers)
        .expect("idempotent re-ingest");
    assert_eq!(rep_dup.added_nullifiers, 0);
    assert_eq!(rep_dup.duplicate_nullifiers, 2);
    assert_eq!(rep_dup.settled_conflict_alerts, 0);
    assert_eq!(seq.status().l1_conflict_count, 1);

    // Prepare a second conflicting off-chain transfer (different salt/digest, same L1-spent input note)
    // to test post-restart rejection!
    let post_restart_attempt = alice
        .prepare_transfer(ASSET_MSC, 15_000_000, bob_pk)
        .expect("post-restart double-spend attempt");
    let attempt_wire = wire::encode(net, &post_restart_attempt.pt);

    drop(seq);

    // Reload from disk snapshot.
    let mut reloaded = ZeroFeeSequencer::load_snapshot(&path, test_cfg()).expect("reload v5");
    assert_eq!(reloaded.status().l1_synced_height, 850_100);
    assert_eq!(reloaded.status().l1_nullifiers_tracked, 2);
    assert_eq!(reloaded.status().l1_conflict_count, 1);
    assert_eq!(
        reloaded.l1_sync().conflicted_transfer_digests(),
        &[xfer_digest]
    );
    for nf in &l1_escape.pt.statement.nullifiers {
        assert!(reloaded.l1_sync().is_spent_on_l1(nf));
    }

    // Re-submitting any transfer consuming the L1-spent nullifier MUST still fail closed after restart!
    let cp_before = reloaded.pool().checkpoint();
    let err = reloaded
        .submit_zero_fee(&attempt_wire, None, "127.0.0.1", 0, 3_020)
        .unwrap_err();
    assert!(
        err.contains("already spent or unshielded on Bitcoin L1"),
        "{err}"
    );
    assert_eq!(reloaded.pool().checkpoint(), cp_before);

    // Tampered v5 snapshot with unsorted/duplicate L1 nullifiers (re-signed checksum) must fail closed!
    let orig = std::fs::read(&path).expect("read snapshot");
    let mut body = orig[..orig.len() - 32].to_vec();
    // Swap the two 32-byte L1 nullifiers right before conflict_digest_count (4 + 32 bytes from end).
    let nfs_end = body.len() - (4 + 32);
    let nf0 = body[nfs_end - 64..nfs_end - 32].to_vec();
    let nf1 = body[nfs_end - 32..nfs_end].to_vec();
    body[nfs_end - 64..nfs_end - 32].copy_from_slice(&nf1);
    body[nfs_end - 32..nfs_end].copy_from_slice(&nf0);
    let sum = sha256(&body);
    body.extend_from_slice(&sum);
    std::fs::write(&path, &body).unwrap();
    let err = match ZeroFeeSequencer::load_snapshot(&path, test_cfg()) {
        Ok(_) => panic!("unsorted L1 nullifiers in v5 snapshot must fail closed"),
        Err(e) => e,
    };
    assert!(err.contains("sorted"), "{err}");

    let _ = std::fs::remove_file(&path);
}

/// Test 5: Bounds & negative checks — height regression, all-zero nullifier, oversized batch,
/// and HTTP `POST /v1/l1/sync-nullifiers` fail-closed auth & validation + `GET /v1/status`.
#[test]
fn bounds_negative_checks_and_http_sync_nullifiers_auth() {
    let net = LedgerNetwork::Regtest;

    // Part A: Direct sequencer bounds & negative checks.
    let mut seq = ZeroFeeSequencer::new(test_cfg()).expect("new sequencer");
    let nf_a = [0xAAu8; 32];
    let nf_b = [0xBBu8; 32];
    seq.ingest_l1_confirmed_nullifiers(500, &[nf_a])
        .expect("initial sync");

    // Height regression rejected.
    let err = seq
        .ingest_l1_confirmed_nullifiers(499, &[nf_b])
        .unwrap_err();
    assert!(err.contains("regression"), "{err}");
    assert!(!seq.l1_sync().is_spent_on_l1(&nf_b));

    // All-zero nullifier rejected atomically.
    let err = seq
        .ingest_l1_confirmed_nullifiers(501, &[nf_b, [0u8; 32]])
        .unwrap_err();
    assert!(err.contains("all-zero"), "{err}");
    assert!(!seq.l1_sync().is_spent_on_l1(&nf_b));
    assert_eq!(seq.status().l1_synced_height, 500);

    // Oversized batch rejected.
    let oversized = vec![nf_b; MAX_L1_INGEST_BATCH + 1];
    let err = seq
        .ingest_l1_confirmed_nullifiers(501, &oversized)
        .unwrap_err();
    assert!(err.contains("MAX_L1_INGEST_BATCH"), "{err}");
    assert_eq!(seq.status().l1_synced_height, 500);

    // Part B: HTTP server with NO admin token -> 403 Forbidden (fail closed).
    let seq_no_admin = Arc::new(Mutex::new(ZeroFeeSequencer::new(test_cfg()).unwrap()));
    let mut srv_no_admin = spawn_batcher_server_with_timing(
        "127.0.0.1:0",
        seq_no_admin,
        None,
        BatcherHttpTiming::disabled(),
    )
    .expect("spawn no-admin server");
    let sync_body = format!(
        r#"{{"block_height":700,"nullifiers_hex":["{}"]}}"#,
        hex::encode(&nf_a)
    );
    let resp_403 = http_call(
        srv_no_admin.addr,
        &format!(
            "POST /v1/l1/sync-nullifiers HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Batcher-Admin: anything\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            sync_body.len(),
            sync_body
        ),
    );
    assert!(
        resp_403.contains("403 Forbidden"),
        "expected 403 when admin disabled, got: {resp_403}"
    );
    srv_no_admin.stop();

    // Part C: HTTP server WITH admin token -> 401 on missing/wrong token, 200 on valid token,
    //         400 on malformed/conflicting payloads, and GET /v1/status reflects L1 sync telemetry!
    let seq_arc = Arc::new(Mutex::new(ZeroFeeSequencer::new(test_cfg()).unwrap()));
    let mut srv = spawn_batcher_server_with_timing(
        "127.0.0.1:0",
        seq_arc.clone(),
        Some("sync-admin-secret".to_string()),
        BatcherHttpTiming::disabled(),
    )
    .expect("spawn admin server");

    // Missing token -> 401 Unauthorized.
    let resp_401_missing = http_call(
        srv.addr,
        &format!(
            "POST /v1/l1/sync-nullifiers HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            sync_body.len(),
            sync_body
        ),
    );
    assert!(
        resp_401_missing.contains("401 Unauthorized"),
        "expected 401 without header, got: {resp_401_missing}"
    );

    // Wrong token -> 401 Unauthorized.
    let resp_401_wrong = http_call(
        srv.addr,
        &format!(
            "POST /v1/l1/sync-nullifiers HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Batcher-Admin: wrong\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            sync_body.len(),
            sync_body
        ),
    );
    assert!(
        resp_401_wrong.contains("401 Unauthorized"),
        "expected 401 with wrong header, got: {resp_401_wrong}"
    );

    // Authorized nullifiers_hex ingestion -> 200 OK.
    let resp_ok = http_call(
        srv.addr,
        &format!(
            "POST /v1/l1/sync-nullifiers HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Batcher-Admin: sync-admin-secret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            sync_body.len(),
            sync_body
        ),
    );
    assert!(resp_ok.contains("200 OK"), "got: {resp_ok}");
    assert!(resp_ok.contains("\"added_nullifiers\":1"), "got: {resp_ok}");
    assert!(resp_ok.contains("\"block_height\":700"), "got: {resp_ok}");

    // GET /v1/status reports l1_synced_height, l1_nullifiers_tracked, l1_conflict_count!
    let status_resp = http_call(
        srv.addr,
        "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert!(status_resp.contains("200 OK"), "got: {status_resp}");
    assert!(
        status_resp.contains("\"l1_synced_height\":700"),
        "got: {status_resp}"
    );
    assert!(
        status_resp.contains("\"l1_nullifiers_tracked\":1"),
        "got: {status_resp}"
    );
    assert!(
        status_resp.contains("\"l1_conflict_count\":0"),
        "got: {status_resp}"
    );

    // Height regression over HTTP -> 400 Bad Request.
    let regress_body = format!(
        r#"{{"block_height":699,"nullifiers_hex":["{}"]}}"#,
        hex::encode(&nf_b)
    );
    let resp_regress = http_call(
        srv.addr,
        &format!(
            "POST /v1/l1/sync-nullifiers HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Batcher-Admin: sync-admin-secret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            regress_body.len(),
            regress_body
        ),
    );
    assert!(
        resp_regress.contains("400 Bad Request"),
        "got: {resp_regress}"
    );

    // Both nullifiers_hex and wal_hex supplied -> 400 Bad Request.
    let both_body = format!(
        r#"{{"block_height":701,"nullifiers_hex":["{}"],"wal_hex":""}}"#,
        hex::encode(&nf_b)
    );
    let resp_both = http_call(
        srv.addr,
        &format!(
            "POST /v1/l1/sync-nullifiers HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Batcher-Admin: sync-admin-secret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            both_body.len(),
            both_body
        ),
    );
    assert!(resp_both.contains("400 Bad Request"), "got: {resp_both}");

    // Authorized wal_hex ingestion with real Pool WAL -> 200 OK.
    let mut l1_pool = Pool::new(net);
    let alice = Wallet::generate(net);
    let shield = alice.prepare_shield(ASSET_MSC, 10_000_000, None).unwrap();
    assert_eq!(
        l1_pool.apply_wire(&wire::encode(net, &shield.pt), Some([0x55; 36])),
        MCPT_OK
    );
    let wal_body = format!(
        r#"{{"block_height":702,"wal_hex":"{}"}}"#,
        hex::encode(&l1_pool.snapshot())
    );
    let resp_wal = http_call(
        srv.addr,
        &format!(
            "POST /v1/l1/sync-nullifiers HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Batcher-Admin: sync-admin-secret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            wal_body.len(),
            wal_body
        ),
    );
    assert!(resp_wal.contains("200 OK"), "got: {resp_wal}");
    assert!(resp_wal.contains("\"added_nullifiers\":2"), "got: {resp_wal}");
    assert!(
        resp_wal.contains("\"total_tracked_nullifiers\":3"),
        "got: {resp_wal}"
    );

    srv.stop();
}
