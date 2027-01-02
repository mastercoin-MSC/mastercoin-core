//! Adversarial integration tests for automatic Bitcoin L1 `MCPT` nullifier ingestion
//! and L1↔L2 double-spend reconciliation in `mastercoin-batcher`.
//!
//! Covers:
//! 1. Confirmed L1 `MCPT` escape mined first -> ingested via Plonky3-STARK-verified block scan
//!    -> persists across Snapshot v5 restart -> refuses later off-chain double-spend.
//! 2. Anti-DoS / anti-poisoning: malformed `MCPT` Taproot witness, corrupted Plonky3 STARK
//!    proof naming a victim's real nullifier, and cross-network replay on L1 are all ignored
//!    without poisoning the victim's note.
//! 3. Benign self-escape (user pushes their own already-sequenced escape carrier to L1) does
//!    NOT trigger conflict halt, whereas a conflicting L1 escape (different digest, same
//!    nullifier) latches a persistent conflict halt, survives Snapshot v5 reload, surfaces on
//!    HTTP `GET /v1/status`, and returns `503 Service Unavailable` on mutation endpoints.
//! 4. Chain reorganization at the reconciled cursor fails closed (`ReorgDetected`), and
//!    `reset_l1_cursor_after_reorg` preserves all previously ingested L1 nullifiers monotonically.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

use mastercoin_batcher::{
    encode_mcpt_tapscript_leaf, spawn_batcher_server, ApprovedL1Deposit, BatcherConfig,
    ZeroFeeSequencer,
};
use mastercoin_consensus_ffi::wire;
use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_private_sender::{Wallet, ASSET_MSC};
use mastercoin_shielded::exit_l1::{BlockHeader, ConfirmedChainView};
use mastercoin_wire::hash::sha256d;
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};

fn compact_size(n: usize) -> Vec<u8> {
    if n < 0xfd {
        vec![n as u8]
    } else if n <= 0xffff {
        let mut v = vec![0xfd];
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v
    } else {
        let mut v = vec![0xfe];
        v.extend_from_slice(&(n as u32).to_le_bytes());
        v
    }
}

fn merkle_root(txids: &[[u8; 32]]) -> [u8; 32] {
    let mut layer = txids.to_vec();
    while layer.len() > 1 {
        if layer.len() % 2 == 1 {
            let last = *layer.last().unwrap();
            layer.push(last);
        }
        let mut next = Vec::with_capacity(layer.len() / 2);
        for pair in layer.chunks(2) {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&pair[0]);
            buf[32..].copy_from_slice(&pair[1]);
            next.push(sha256d(&buf));
        }
        layer = next;
    }
    layer[0]
}

fn coinbase_tx(height: u32) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: [0u8; 32],
                vout: 0xffff_ffff,
            },
            script_sig: height.to_le_bytes().to_vec(),
            sequence: 0xffff_ffff,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 5_000_000_000,
            script_pubkey: vec![0x51],
        }],
        lock_time: 0,
    }
}

fn mcpt_reveal_tx(wire_bytes: &[u8], tag: u8) -> Transaction {
    let xonly = [tag; 32];
    let leaf = encode_mcpt_tapscript_leaf(wire_bytes, &xonly).expect("encode tapscript leaf");
    let mut ctrl = vec![0xc0u8];
    ctrl.extend_from_slice(&xonly);
    Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: [tag; 32],
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: vec![vec![tag; 64], leaf, ctrl],
        }],
        outputs: vec![TxOut {
            value: 100_000,
            script_pubkey: vec![0x51],
        }],
        lock_time: 0,
    }
}

fn build_raw_block(prev_hash: [u8; 32], height: u32, extra_txs: Vec<Transaction>) -> ([u8; 32], Vec<u8>) {
    let mut txs = Vec::with_capacity(1 + extra_txs.len());
    txs.push(coinbase_tx(height));
    txs.extend(extra_txs);
    let txids: Vec<[u8; 32]> = txs.iter().map(|t| t.txid_bytes()).collect();
    let header = BlockHeader {
        version: 0x2000_0000,
        prev_block_hash: prev_hash,
        merkle_root: merkle_root(&txids),
        time: 1_700_000_000 + height,
        bits: 0x207f_ffff,
        nonce: height,
    };
    let hash = header.block_hash();
    let mut raw = header.serialize().to_vec();
    raw.extend_from_slice(&compact_size(txs.len()));
    for tx in &txs {
        raw.extend_from_slice(&tx.serialize());
    }
    (hash, raw)
}

#[derive(Default)]
struct MockChain {
    hashes: BTreeMap<u32, [u8; 32]>,
    blocks: BTreeMap<[u8; 32], Vec<u8>>,
    tip: u32,
}

impl MockChain {
    fn mine_block(&mut self, extra_txs: Vec<Transaction>) -> (u32, [u8; 32]) {
        let next_h = if self.hashes.is_empty() { 0 } else { self.tip + 1 };
        let prev = if next_h == 0 {
            [0u8; 32]
        } else {
            self.hashes[&(next_h - 1)]
        };
        let (h, raw) = build_raw_block(prev, next_h, extra_txs);
        self.hashes.insert(next_h, h);
        self.blocks.insert(h, raw);
        self.tip = next_h;
        (next_h, h)
    }

    fn mine_empty(&mut self, count: u32) {
        for _ in 0..count {
            self.mine_block(Vec::new());
        }
    }

    fn replace_block_at(&mut self, height: u32, extra_txs: Vec<Transaction>, nonce_salt: u32) -> [u8; 32] {
        let prev = if height == 0 {
            [0u8; 32]
        } else {
            self.hashes[&(height - 1)]
        };
        let mut txs = vec![coinbase_tx(height.wrapping_add(nonce_salt))];
        txs.extend(extra_txs);
        let txids: Vec<[u8; 32]> = txs.iter().map(|t| t.txid_bytes()).collect();
        let header = BlockHeader {
            version: 0x2000_0000,
            prev_block_hash: prev,
            merkle_root: merkle_root(&txids),
            time: 1_700_000_000 + height + nonce_salt,
            bits: 0x207f_ffff,
            nonce: height.wrapping_add(nonce_salt),
        };
        let hash = header.block_hash();
        let mut raw = header.serialize().to_vec();
        raw.extend_from_slice(&compact_size(txs.len()));
        for tx in &txs {
            raw.extend_from_slice(&tx.serialize());
        }
        self.hashes.insert(height, hash);
        self.blocks.insert(hash, raw);
        hash
    }
}

impl ConfirmedChainView for MockChain {
    fn tip_height(&self) -> Result<u32, String> {
        Ok(self.tip)
    }
    fn block_hash_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        Ok(self.hashes.get(&height).copied())
    }
    fn raw_block(&self, block_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        Ok(self.blocks.get(block_hash).cloned())
    }
}

fn test_cfg(net: LedgerNetwork) -> BatcherConfig {
    BatcherConfig {
        network: net,
        pow_difficulty_bits: 0,
        rate_limit_window_secs: 60,
        max_txs_per_window: 100,
        target_batch_size: 4,
        max_pending_batch: 32,
        target_l1_fee_sats: 500,
    }
}

fn unique_tmp_path(tag: &str) -> std::path::PathBuf {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "batcher-l1-reconcile-{tag}-{}-{ts}.snap",
        std::process::id()
    ))
}

fn http_call(addr: std::net::SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect batcher HTTP");
    stream.write_all(req.as_bytes()).expect("write request");
    stream.flush().expect("flush");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read response");
    resp
}

#[test]
fn l1_escape_ingests_nullifier_blocks_offchain_doublespend_and_survives_v5_restart() {
    let net = LedgerNetwork::Regtest;
    let snap_path = unique_tmp_path("escape-first");
    let mut seq = ZeroFeeSequencer::new(test_cfg(net)).unwrap();
    seq.set_state_path(Some(snap_path.clone()));

    let mut alice = Wallet::generate(net);
    let bob = Wallet::generate(net);
    let carol = Wallet::generate(net);

    // Shield 100M MSC into sequencer so Alice holds a real note in Pool.
    let shield = alice.prepare_shield(ASSET_MSC, 100_000_000, None).unwrap();
    let shield_wire = wire::encode(net, &shield.pt);
    let dep_id = [0x11u8; 36];
    seq.approve_l1_shield_deposit(
        dep_id,
        ApprovedL1Deposit {
            account: shield.pt.statement.bound_account.unwrap(),
            asset: shield.pt.statement.asset,
            amount: shield.pt.statement.delta_amount,
        },
    )
    .unwrap();
    seq.submit_zero_fee(&shield_wire, Some(dep_id), "alice", 0, 1_000)
        .unwrap();
    alice.apply_prepared(&shield);

    // Alice prepares TWO conflicting spends of the exact same shielded note:
    // - `l1_escape` (to Bob) is broadcast directly on Bitcoin L1
    // - `offchain_attempt` (to Carol) tries to double-spend into the sequencer.
    let (_, bob_pk) = bob.stark_keypair();
    let (_, carol_pk) = carol.stark_keypair();
    let l1_escape = alice.prepare_transfer(ASSET_MSC, 40_000_000, bob_pk).unwrap();
    let offchain_attempt = alice
        .prepare_transfer(ASSET_MSC, 40_000_000, carol_pk)
        .unwrap();
    let l1_wire = wire::encode(net, &l1_escape.pt);
    let offchain_wire = wire::encode(net, &offchain_attempt.pt);
    let shared_nf = l1_escape.pt.statement.nullifiers[0];
    assert_ne!(shared_nf, [0u8; 32]);
    assert_eq!(shared_nf, offchain_attempt.pt.statement.nullifiers[0]);

    // Mine the L1 escape at height 1, initially only 1 confirmation (< min_confirmations=6).
    let mut chain = MockChain::default();
    chain.mine_empty(1); // height 0
    chain.mine_block(vec![mcpt_reveal_tx(&l1_wire, 0x21)]); // height 1

    // With min_confirmations=6 and tip=1, nothing confirmed yet -> 0 blocks scanned.
    let rep0 = seq.reconcile_l1_blocks(&chain, 6, 0, 64).unwrap();
    assert_eq!(rep0.blocks_scanned, 0);
    assert!(!seq.is_l1_nullifier_ingested(&shared_nf));

    // Confirm block 1 to 6 confirmations (tip = 6) -> height 1 is now reconciled!
    chain.mine_empty(5);
    let rep1 = seq.reconcile_l1_blocks(&chain, 6, 0, 64).unwrap();
    assert_eq!(rep1.blocks_scanned, 2); // heights 0 and 1
    assert_eq!(rep1.reconciled_height, Some(1));
    assert_eq!(rep1.new_nullifiers_ingested, 2); // real + dummy input slots both carry non-zero Poseidon2 nullifiers
    assert_eq!(rep1.new_conflicts_recorded, 0);
    assert!(!rep1.conflict_halted);
    assert!(seq.is_l1_nullifier_ingested(&shared_nf));

    // Off-chain double-spend MUST be rejected immediately!
    let err = seq
        .submit_zero_fee(&offchain_wire, None, "alice", 0, 1_005)
        .unwrap_err();
    assert!(
        err.contains("already spent on Bitcoin L1"),
        "expected L1 nullifier rejection, got: {err}"
    );

    // Reload Snapshot v5 from disk: cursor and L1 nullifier MUST survive intact.
    let mut reloaded = ZeroFeeSequencer::load_snapshot(&snap_path, test_cfg(net)).unwrap();
    assert_eq!(reloaded.status().l1_reconciled_height, Some(1));
    assert_eq!(reloaded.status().l1_ingested_nullifier_count, 2);
    assert!(reloaded.is_l1_nullifier_ingested(&shared_nf));
    let err_reloaded = reloaded
        .submit_zero_fee(&offchain_wire, None, "alice", 0, 1_010)
        .unwrap_err();
    assert!(err_reloaded.contains("already spent on Bitcoin L1"));

    let _ = std::fs::remove_file(&snap_path);
}

#[test]
fn forged_stark_and_wrong_network_l1_carriers_never_poison_victim_nullifiers() {
    let net = LedgerNetwork::Signet;
    let mut seq = ZeroFeeSequencer::new(test_cfg(net)).unwrap();

    let mut victim = Wallet::generate(net);
    let bob = Wallet::generate(net);
    let shield = victim.prepare_shield(ASSET_MSC, 50_000_000, None).unwrap();
    let shield_wire = wire::encode(net, &shield.pt);
    let dep_id = [0x33u8; 36];
    seq.approve_l1_shield_deposit(
        dep_id,
        ApprovedL1Deposit {
            account: shield.pt.statement.bound_account.unwrap(),
            asset: shield.pt.statement.asset,
            amount: shield.pt.statement.delta_amount,
        },
    )
    .unwrap();
    seq.submit_zero_fee(&shield_wire, Some(dep_id), "victim", 0, 1_000)
        .unwrap();
    victim.apply_prepared(&shield);

    let (_, bob_pk) = bob.stark_keypair();
    let legit_tx = victim
        .prepare_transfer(ASSET_MSC, 20_000_000, bob_pk)
        .unwrap();
    let legit_wire = wire::encode(net, &legit_tx.pt);
    let victim_nf = legit_tx.pt.statement.nullifiers[0];

    // 1. Attacker corrupts the STARK proof bytes inside a valid Taproot MCPT carrier
    //    carrying victim's real nullifier -> must be ignored!
    let mut forged_wire = legit_wire.clone();
    let last = forged_wire.len() - 1;
    forged_wire[last] ^= 0xff;

    // 2. Attacker mines a genuinely proved REGTEST transfer on Signet L1 -> wrong network -> ignored!
    let mut reg_wallet = Wallet::generate(LedgerNetwork::Regtest);
    let reg_bob = Wallet::generate(LedgerNetwork::Regtest);
    let reg_shield = reg_wallet
        .prepare_shield(ASSET_MSC, 10_000_000, None)
        .unwrap();
    reg_wallet.apply_prepared(&reg_shield);
    let (_, reg_bob_pk) = reg_bob.stark_keypair();
    let reg_tx = reg_wallet
        .prepare_transfer(ASSET_MSC, 5_000_000, reg_bob_pk)
        .unwrap();
    let reg_wire = wire::encode(LedgerNetwork::Regtest, &reg_tx.pt);

    let mut chain = MockChain::default();
    chain.mine_empty(1); // height 0
    chain.mine_block(vec![
        mcpt_reveal_tx(&forged_wire, 0x41),
        mcpt_reveal_tx(&reg_wire, 0x42),
    ]);

    let rep = seq.reconcile_l1_blocks(&chain, 1, 0, 64).unwrap();
    assert_eq!(rep.blocks_scanned, 2);
    assert_eq!(rep.new_nullifiers_ingested, 0);
    assert!(!seq.is_l1_nullifier_ingested(&victim_nf));

    // Victim's genuine off-chain transfer MUST still succeed cleanly!
    let rec = seq
        .submit_zero_fee(&legit_wire, None, "victim", 0, 1_005)
        .expect("victim transfer must not be poisoned by forged L1 spam");
    assert_eq!(rec.user_fee_sats, 0);
}

#[test]
fn benign_self_escape_succeeds_while_conflicting_l1_escape_halts_sequencer_and_http_503() {
    let net = LedgerNetwork::Regtest;
    let snap_path = unique_tmp_path("conflict-halt");
    let mut seq = ZeroFeeSequencer::new(test_cfg(net)).unwrap();
    seq.set_state_path(Some(snap_path.clone()));

    let mut alice = Wallet::generate(net);
    let bob = Wallet::generate(net);
    let carol = Wallet::generate(net);

    // Shield two independent notes for Alice so we can test benign self-escape on Note 1
    // and conflicting double-spend on Note 2.
    let s1 = alice.prepare_shield(ASSET_MSC, 60_000_000, None).unwrap();
    let s1_wire = wire::encode(net, &s1.pt);
    let d1 = [0x51u8; 36];
    seq.approve_l1_shield_deposit(
        d1,
        ApprovedL1Deposit {
            account: s1.pt.statement.bound_account.unwrap(),
            asset: s1.pt.statement.asset,
            amount: s1.pt.statement.delta_amount,
        },
    )
    .unwrap();
    seq.submit_zero_fee(&s1_wire, Some(d1), "alice", 0, 1_000)
        .unwrap();
    alice.apply_prepared(&s1);

    // Snapshot alice BEFORE spending Note 1 so we can also build a benign self-escape,
    // then spend Note 1 cleanly off-chain.
    let (_, bob_pk) = bob.stark_keypair();
    let (_, carol_pk) = carol.stark_keypair();
    let tx1 = alice.prepare_transfer(ASSET_MSC, 25_000_000, bob_pk).unwrap();
    let tx1_wire = wire::encode(net, &tx1.pt);
    let rec1 = seq
        .submit_zero_fee(&tx1_wire, None, "alice", 0, 1_002)
        .unwrap();
    alice.apply_prepared(&tx1);

    // User exports their own escape carrier for tx1 and mines THAT EXACT wire on L1.
    let exported = seq
        .export_unilateral_escape_carrier(&rec1.transfer_digest)
        .unwrap()
        .to_vec();
    let mut chain = MockChain::default();
    chain.mine_empty(1); // height 0
    chain.mine_block(vec![mcpt_reveal_tx(&exported, 0x61)]); // height 1

    let rep_benign = seq.reconcile_l1_blocks(&chain, 1, 0, 64).unwrap();
    assert_eq!(rep_benign.benign_self_escapes, 2);
    assert_eq!(rep_benign.new_conflicts_recorded, 0);
    assert!(!seq.is_l1_conflict_halted());

    // Now Alice creates TWO conflicting spends of her remaining change note:
    // `tx2_offchain` goes to sequencer; `tx2_l1_conflict` (different recipient/digest!) hits L1.
    let tx2_offchain = alice.prepare_transfer(ASSET_MSC, 10_000_000, bob_pk).unwrap();
    let tx2_l1_conflict = alice
        .prepare_transfer(ASSET_MSC, 10_000_000, carol_pk)
        .unwrap();
    let tx2_offchain_wire = wire::encode(net, &tx2_offchain.pt);
    let tx2_l1_wire = wire::encode(net, &tx2_l1_conflict.pt);
    assert_ne!(tx2_offchain_wire, tx2_l1_wire);
    assert_eq!(
        tx2_offchain.pt.statement.nullifiers[0],
        tx2_l1_conflict.pt.statement.nullifiers[0]
    );

    seq.submit_zero_fee(&tx2_offchain_wire, None, "alice", 0, 1_005)
        .unwrap();
    chain.mine_block(vec![mcpt_reveal_tx(&tx2_l1_wire, 0x62)]); // height 2

    let rep_conflict = seq.reconcile_l1_blocks(&chain, 1, 0, 64).unwrap();
    assert_eq!(rep_conflict.new_conflicts_recorded, 1);
    assert!(rep_conflict.conflict_halted);
    assert!(seq.is_l1_conflict_halted());
    assert_eq!(seq.l1_conflicts().len(), 1);
    assert!(seq.fund_sponsor_pot(10_000).is_err());
    assert!(seq.prepare_settlement_snapshot(500).is_err());

    // Snapshot v5 reload MUST preserve the conflict halt deterministically!
    let reloaded = ZeroFeeSequencer::load_snapshot(&snap_path, test_cfg(net)).unwrap();
    assert!(reloaded.is_l1_conflict_halted());
    assert_eq!(reloaded.l1_conflicts().len(), 1);

    // Live HTTP server MUST surface conflict halt on /v1/status and return 503 on mutations!
    let seq_arc = Arc::new(Mutex::new(reloaded));
    let mut srv = spawn_batcher_server("127.0.0.1:0", seq_arc, Some("adm".to_string())).unwrap();
    let status_resp = http_call(
        srv.addr,
        "GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        status_resp.contains(r#""l1_conflict_halted":true"#)
            && status_resp.contains(r#""l1_conflict_count":1"#)
            && status_resp.contains(r#""l1_reconciled_height":2"#),
        "unexpected /v1/status: {status_resp}"
    );
    let submit_body = format!(r#"{{"wire_hex":"{}","pow_nonce":0}}"#, hex::encode(&tx2_l1_wire));
    let submit_req = format!(
        "POST /v1/submit HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        submit_body.len(),
        submit_body
    );
    let submit_resp = http_call(srv.addr, &submit_req);
    assert!(
        submit_resp.starts_with("HTTP/1.1 503 Service Unavailable"),
        "halted batcher must return 503 on /v1/submit, got: {submit_resp}"
    );
    let fund_body = r#"{"sats":5000}"#;
    let fund_req = format!(
        "POST /v1/sponsor/fund HTTP/1.1\r\nHost: localhost\r\nx-batcher-admin: adm\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        fund_body.len(),
        fund_body
    );
    let fund_resp = http_call(srv.addr, &fund_req);
    assert!(
        fund_resp.starts_with("HTTP/1.1 503 Service Unavailable"),
        "halted batcher must return 503 on /v1/sponsor/fund, got: {fund_resp}"
    );
    srv.stop();

    let _ = std::fs::remove_file(&snap_path);
}

#[test]
fn l1_reorg_fails_closed_and_cursor_reset_keeps_ingested_nullifiers_monotonic() {
    let net = LedgerNetwork::Regtest;
    let mut seq = ZeroFeeSequencer::new(test_cfg(net)).unwrap();

    let mut alice = Wallet::generate(net);
    let bob = Wallet::generate(net);
    let shield = alice.prepare_shield(ASSET_MSC, 25_000_000, None).unwrap();
    alice.apply_prepared(&shield);
    let (_, bob_pk) = bob.stark_keypair();
    let tx = alice.prepare_transfer(ASSET_MSC, 10_000_000, bob_pk).unwrap();
    let tx_wire = wire::encode(net, &tx.pt);
    let nf = tx.pt.statement.nullifiers[0];

    let mut chain = MockChain::default();
    let (_, h0) = chain.mine_block(Vec::new()); // height 0
    chain.mine_block(vec![mcpt_reveal_tx(&tx_wire, 0x71)]); // height 1

    let rep = seq.reconcile_l1_blocks(&chain, 1, 0, 64).unwrap();
    assert_eq!(rep.reconciled_height, Some(1));
    assert!(seq.is_l1_nullifier_ingested(&nf));

    // Reorg block 1 to an empty replacement block -> reconcile MUST fail closed!
    let _new_h1 = chain.replace_block_at(1, Vec::new(), 999);
    let err = seq.reconcile_l1_blocks(&chain, 1, 0, 64).unwrap_err();
    assert!(err.contains("reorg detected"), "expected reorg error, got: {err}");

    // Reset cursor to common ancestor (height 0): previously ingested nullifier MUST stay spent!
    seq.reset_l1_cursor_after_reorg(Some((0, h0))).unwrap();
    assert!(seq.is_l1_nullifier_ingested(&nf));

    // Rescanning on the new fork advances cleanly to height 1 while keeping `nf` spent.
    let rep2 = seq.reconcile_l1_blocks(&chain, 1, 0, 64).unwrap();
    assert_eq!(rep2.blocks_scanned, 1);
    assert_eq!(rep2.reconciled_height, Some(1));
    assert!(seq.is_l1_nullifier_ingested(&nf));
}
