//! End-to-end tests for `mastercoin-batcher`:
//! 1. Real Plonky3 STARK zero-fee off-chain sequencing + micro-PoW anti-spam + rate limiting.
//! 2. Sponsored Bitcoin L1 settlement anchor (`user_fee_sats == 0`, `OP_RETURN MCB1 || commitment32`)
//!    with verified per-transfer Merkle inclusion proofs.
//! 3. On-demand unilateral Bitcoin L1 escape hatch (works without sequencer cooperation).
//! 4. Live HTTP/1.1 daemon E2E (`GET /v1/status`, `POST /v1/submit`, `GET /v1/escape/<digest>`,
//!    `POST /v1/sponsor/fund`, `POST /v1/settle-now`, `GET /v1/receipt/<digest>`).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

use mastercoin_batcher::{
    solve_pow, spawn_batcher_server, BatcherConfig, Plonky3IndividualBackend, ReceiptStatus,
    ZeroFeeSequencer, L1_ANCHOR_OP_RETURN_MAGIC,
};
use mastercoin_consensus_ffi::{wire, Pool, MCPT_OK};
use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_private_sender::{Wallet, ASSET_MSC};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

fn http_call(addr: std::net::SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect batcher HTTP");
    stream.write_all(req.as_bytes()).expect("write request");
    stream.flush().expect("flush");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read response");
    resp
}

#[test]
fn test_zero_fee_stark_sequencing_antispam_sponsored_l1_anchor_and_escape_hatch() {
    let net = LedgerNetwork::Regtest;
    let cfg = BatcherConfig {
        network: net,
        pow_difficulty_bits: 8,
        rate_limit_window_secs: 60,
        max_txs_per_window: 5,
        target_batch_size: 3,
        max_pending_batch: 32,
        target_l1_fee_sats: 500,
    };
    let mut seq = ZeroFeeSequencer::new(cfg).expect("new sequencer");

    let mut alice = Wallet::generate(net);
    let bob = Wallet::generate(net);
    let carol = Wallet::generate(net);

    // 1. Alice prepares a real Plonky3 Shield (100M MSC)
    let shield = alice
        .prepare_shield(ASSET_MSC, 100_000_000, None)
        .expect("prepare shield");
    let shield_wire = wire::encode(net, &shield.pt);
    let shield_digest = sha256(&shield_wire);
    let funding_id = [0x11u8; 36];

    // Adversarial: invalid PoW nonce must be refused before STARK verification
    let bad_nonce = (0u64..10_000)
        .find(|&n| !mastercoin_batcher::verify_pow(net.tag_byte(), &shield_digest, n, 8))
        .unwrap();
    let err = seq
        .submit_zero_fee(&shield_wire, Some(funding_id), "alice", bad_nonce, 1_000)
        .unwrap_err();
    assert!(err.contains("micro-PoW"), "unexpected err: {err}");

    // Valid PoW -> accepted at 0 satoshis!
    let shield_nonce = solve_pow(net.tag_byte(), &shield_digest, 8, 1_000_000).unwrap();
    let r0 = seq
        .submit_zero_fee(&shield_wire, Some(funding_id), "alice", shield_nonce, 1_000)
        .expect("submit shield zero-fee");
    assert_eq!(r0.user_fee_sats, 0);
    assert_eq!(r0.seq_index, 0);
    assert_eq!(r0.status, ReceiptStatus::SequencedOffChain);
    alice.apply_prepared(&shield);

    // Adversarial: duplicate submission must be rejected
    assert!(seq
        .submit_zero_fee(&shield_wire, Some(funding_id), "alice", shield_nonce, 1_001)
        .is_err());

    // 2. Alice sends 30M MSC privately to Bob at 0 satoshis (no BTC needed!)
    let (_, bob_pk) = bob.stark_keypair();
    let tx1 = alice
        .prepare_transfer(ASSET_MSC, 30_000_000, bob_pk)
        .expect("prepare tx1");
    let tx1_wire = wire::encode(net, &tx1.pt);
    let tx1_digest = sha256(&tx1_wire);
    let tx1_nonce = solve_pow(net.tag_byte(), &tx1_digest, 8, 1_000_000).unwrap();
    let r1 = seq
        .submit_zero_fee(&tx1_wire, None, "alice", tx1_nonce, 1_002)
        .expect("submit tx1 zero-fee");
    assert_eq!(r1.user_fee_sats, 0);
    assert_eq!(r1.seq_index, 1);
    alice.apply_prepared(&tx1);

    // 3. Alice sends 20M MSC privately to Carol at 0 satoshis
    let (_, carol_pk) = carol.stark_keypair();
    let tx2 = alice
        .prepare_transfer(ASSET_MSC, 20_000_000, carol_pk)
        .expect("prepare tx2");
    let tx2_wire = wire::encode(net, &tx2.pt);
    let tx2_digest = sha256(&tx2_wire);
    let tx2_nonce = solve_pow(net.tag_byte(), &tx2_digest, 8, 1_000_000).unwrap();
    let r2 = seq
        .submit_zero_fee(&tx2_wire, None, "alice", tx2_nonce, 1_003)
        .expect("submit tx2 zero-fee");
    assert_eq!(r2.user_fee_sats, 0);
    assert_eq!(r2.seq_index, 2);
    alice.apply_prepared(&tx2);

    // 4. Unilateral escape hatch: before batch settlement, export raw wire bytes
    //    and prove they apply cleanly to an independent standalone consensus Pool!
    let mut independent_pool = Pool::new(net);
    let esc0 = seq.export_unilateral_escape_carrier(&shield_digest).unwrap();
    let esc1 = seq.export_unilateral_escape_carrier(&tx1_digest).unwrap();
    let esc2 = seq.export_unilateral_escape_carrier(&tx2_digest).unwrap();
    assert_eq!(independent_pool.apply_wire(esc0, Some(funding_id)), MCPT_OK);
    assert_eq!(independent_pool.apply_wire(esc1, None), MCPT_OK);
    assert_eq!(independent_pool.apply_wire(esc2, None), MCPT_OK);
    assert_eq!(independent_pool.shielded_supply(ASSET_MSC), 100_000_000);

    // 5. Settlement fails closed if sponsor fee pot is empty
    let sponsor_utxo = OutPoint::from_display_hex(&"aa".repeat(32), 0).unwrap();
    let change_spk = vec![0x51, 0x20, 0x01, 0x02, 0x03];
    assert!(seq
        .settle_batch(
            &Plonky3IndividualBackend,
            sponsor_utxo.clone(),
            50_000,
            change_spk.clone(),
            500,
            1_010,
        )
        .is_err());

    // 6. Sponsor funds the fee pot -> settle all 3 zero-fee transfers in ONE Bitcoin anchor tx!
    assert_eq!(seq.fund_sponsor_pot(2_000).unwrap(), 2_000);
    assert!(seq.status().ready_to_settle);

    let settled = seq
        .settle_batch(
            &Plonky3IndividualBackend,
            sponsor_utxo,
            50_000,
            change_spk,
            500,
            1_010,
        )
        .expect("settle batch");
    assert_eq!(settled.batch_id, 1);
    assert_eq!(settled.tx_count, 3);
    assert_eq!(settled.anchor_tx.user_fee_sats, 0);
    assert_eq!(settled.anchor_tx.sponsor_fee_sats, 500);
    assert_eq!(
        &settled.anchor_tx.op_return_script[2..6],
        &L1_ANCHOR_OP_RETURN_MAGIC
    );
    assert_eq!(seq.status().pending_count, 0);
    assert_eq!(seq.status().sponsor_pot_sats, 1_500);

    // 7. Every transfer's receipt is upgraded to SettledOnBitcoin with a valid Merkle inclusion proof
    for digest in [shield_digest, tx1_digest, tx2_digest] {
        let rec = seq.receipt(&digest).expect("receipt");
        assert_eq!(rec.user_fee_sats, 0);
        assert!(matches!(
            rec.status,
            ReceiptStatus::SettledOnBitcoin { batch_id: 1, .. }
        ));
        let proof = rec.inclusion_proof.as_ref().expect("Merkle inclusion proof");
        assert!(proof.verify(&settled.batch_root));
    }
}

#[test]
fn test_zero_fee_batcher_http_server_e2e() {
    let net = LedgerNetwork::Regtest;
    let cfg = BatcherConfig {
        network: net,
        pow_difficulty_bits: 6,
        target_batch_size: 1,
        ..BatcherConfig::default()
    };
    let seq = Arc::new(Mutex::new(ZeroFeeSequencer::new(cfg).unwrap()));
    let mut srv =
        spawn_batcher_server("127.0.0.1:0", seq, Some("secret-admin-tok".to_string())).unwrap();

    // 1. GET /v1/status
    let status = http_call(
        srv.addr,
        "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert!(status.contains("200 OK"), "status: {status}");
    assert!(status.contains("\"user_fee_sats\":0"));

    // 2. POST /v1/sponsor/fund
    let fund_body = r#"{"sats":5000}"#;
    let fund = http_call(
        srv.addr,
        &format!(
            "POST /v1/sponsor/fund HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            fund_body.len(),
            fund_body
        ),
    );
    assert!(fund.contains("\"sponsor_pot_sats\":5000"), "fund: {fund}");

    // 3. POST /v1/submit (real Plonky3 Shield at 0 satoshis!)
    let alice = Wallet::generate(net);
    let shield = alice
        .prepare_shield(ASSET_MSC, 50_000_000, None)
        .unwrap();
    let shield_wire = wire::encode(net, &shield.pt);
    let digest = sha256(&shield_wire);
    let nonce = solve_pow(net.tag_byte(), &digest, 6, 100_000).unwrap();
    let submit_body = format!(
        r#"{{"wire_hex":"{}","sender_tag":"alice","pow_nonce":{nonce},"funding_deposit_id_hex":"{}"}}"#,
        hex::encode(&shield_wire),
        "22".repeat(36)
    );
    let submit = http_call(
        srv.addr,
        &format!(
            "POST /v1/submit HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            submit_body.len(),
            submit_body
        ),
    );
    assert!(submit.contains("200 OK"), "submit: {submit}");
    assert!(submit.contains("\"user_fee_sats\":0"));

    // 4. GET /v1/escape/<digest> returns exact wire_hex
    let digest_hex = hex::encode(&digest);
    let esc = http_call(
        srv.addr,
        &format!("GET /v1/escape/{digest_hex} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    );
    assert!(esc.contains(&hex::encode(&shield_wire)), "escape: {esc}");

    // 5. POST /v1/settle-now refuses missing/wrong admin token (401), accepts valid token (200)
    let settle_body = format!(
        r#"{{"sponsor_txid":"{}","sponsor_vout":0,"sponsor_value_sats":20000,"sponsor_change_spk_hex":"5120010203","fee_sats":500}}"#,
        "bb".repeat(32)
    );
    let unauth = http_call(
        srv.addr,
        &format!(
            "POST /v1/settle-now HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Batcher-Admin: wrong\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            settle_body.len(),
            settle_body
        ),
    );
    assert!(unauth.contains("401 Unauthorized"), "unauth: {unauth}");

    let settled = http_call(
        srv.addr,
        &format!(
            "POST /v1/settle-now HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Batcher-Admin: secret-admin-tok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            settle_body.len(),
            settle_body
        ),
    );
    assert!(settled.contains("200 OK"), "settled: {settled}");
    assert!(settled.contains("\"tx_count\":1"));
    assert!(settled.contains("\"user_fee_sats\":0"));

    // 6. GET /v1/receipt/<digest> shows settled_on_bitcoin + inclusion proof
    let rec = http_call(
        srv.addr,
        &format!("GET /v1/receipt/{digest_hex} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    );
    assert!(rec.contains("\"status\":\"settled_on_bitcoin\""), "rec: {rec}");
    assert!(rec.contains("\"has_inclusion_proof\":true"));

    srv.stop();
}
