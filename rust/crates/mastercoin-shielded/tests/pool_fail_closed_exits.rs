//! Fail-closed regressions: vault-bound in-pool spends and unpaid M2 public exits.
//!
//! - A vault-bound note spent in-pool creates an unbound successor; a later
//!   L1 force-exit of the original vault would leave that successor live
//!   (double value). Until successor vault rotation exists, any M2 transfer
//!   whose ring contains a vault-bound note must be refused.
//! - An M2 transfer carrying public exits (`tx.exits`) burns the exited
//!   amount in-pool, but the pool creates no L1 payout. Until payout exists,
//!   any M2 transfer with non-empty exits must be refused.
//! - Normal paths still work: plain (non-vault, no-exit) transfers commit,
//!   and a vault-bound note that was never spent in-pool can still be
//!   force-exited on L1 via `import_confirmed_l1_exit`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use mastercoin_shielded::force_exit::{
    derive_nullifier, ConfirmedExitEvidence, Outpoint, VaultDescriptor, VaultOuterForm,
    EXIT_MARKER,
};
use mastercoin_shielded::pool_server::{EpochFlushPolicy, ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::secp256k1::{asset_generator, mul_g_ct, point_add, scalar_mul_ct, Scalar};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::shielded_v2::ShieldedExitV2;
use mastercoin_wire::hex;

fn secret_bytes(tag: u8) -> [u8; 32] {
    let mut buf = b"pool-fail-closed-seed:".to_vec();
    buf.push(tag);
    sha256(&buf)
}

fn pubkey_for(tag: u8) -> [u8; 33] {
    mul_g_ct(Scalar::from_be_bytes_mod_n(&secret_bytes(tag))).to_bytes()
}

struct TestNote {
    commitment: [u8; 33],
    note_pk: [u8; 33],
    blinding: Scalar,
    note_sk: Scalar,
    amount: u64,
    asset_id: u32,
}

fn make_note(asset_id: u32, amount: u64, seed: u8) -> TestNote {
    let note_sk = Scalar::from_be_bytes_mod_n(&secret_bytes(seed));
    let blinding = Scalar::from_be_bytes_mod_n(&secret_bytes(seed.wrapping_add(100)));
    let cm = point_add(
        scalar_mul_ct(Scalar::from_u64(amount), asset_generator(asset_id)),
        mul_g_ct(blinding),
    );
    TestNote {
        commitment: cm.to_bytes(),
        note_pk: mul_g_ct(note_sk).to_bytes(),
        blinding,
        note_sk,
        amount,
        asset_id,
    }
}

fn witness(note: &TestNote, ring: Vec<u32>, pos: usize) -> DecoyInputWitnessM2 {
    DecoyInputWitnessM2 {
        ring_indices: ring,
        secret_pos_in_ring: pos,
        amount: note.amount,
        asset_id: note.asset_id,
        blinding: note.blinding,
        note_sk: note.note_sk,
    }
}

fn out_spec(amount: u64, pk_seed: u8) -> BlindedOutputSpecM2 {
    BlindedOutputSpecM2 {
        amount,
        asset_id: 0,
        note_pk: pubkey_for(pk_seed),
        envelope_bytes: vec![0xEE; 16],
        r_a: None,
        r_v: None,
    }
}

fn http_post_json(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect pool server");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("timeout");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write request");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read response");
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp)
}

#[test]
fn vault_bound_inpool_spend_refused_and_normal_l1_exit_still_works() {
    let pool_id = sha256(b"fail-closed-vault-pool");
    let allowed = vec![0u32, 1u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();
    let operators = [pubkey_for(51), pubkey_for(52), pubkey_for(53)];

    let mut notes = Vec::new();
    let mut outpoints = Vec::new();
    for i in 0..4u8 {
        let note = make_note(0, 10_000, 70 + i);
        let op = Outpoint {
            tx_hash: secret_bytes(180 + i),
            vout: 0,
        };
        let vault = VaultDescriptor::new(
            VaultOuterForm::default_form(),
            10_000,
            pubkey_for(61 + i),
            operators,
            200_000,
            secret_bytes(190 + i),
        )
        .unwrap();
        pool.peg_in_vault_backed(note.commitment, note.note_pk, vec![0xAB; 32], op, vault, 2)
            .unwrap();
        notes.push(note);
        outpoints.push(op);
    }

    // Attack: spend vault-bound note 0 in-pool, creating an unbound successor.
    let ring_pts = pool.ring_points().unwrap();
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[0], vec![0, 1, 2, 3], 0)],
        &[out_spec(10_000, 91)],
        &[],
    )
    .unwrap();
    let tx_bytes = tx.serialize();
    let root_before = pool.state_root();

    let err = pool
        .submit_transfer_m2(&tx_bytes)
        .expect_err("vault-bound in-pool spend must be refused (immediate)");
    assert!(err.contains("vault-bound"), "got: {err}");
    let err = pool
        .queue_transfer_m2(&tx_bytes)
        .expect_err("vault-bound in-pool spend must be refused (queued)");
    assert!(err.contains("vault-bound"), "got: {err}");
    assert_eq!(pool.state_root(), root_before, "refused spend must not mutate state");
    assert_eq!(pool.notes.len(), 4, "no successor note may be minted");
    assert!(pool.pending_epoch_txs.is_empty());

    // Normal exit still works: the unspent vault-bound note force-exits on L1.
    let nf0 = derive_nullifier(&notes[0].commitment, &outpoints[0]);
    let mut opret = Vec::from(EXIT_MARKER.as_slice());
    opret.extend_from_slice(&nf0);
    let ev = ConfirmedExitEvidence {
        vault_outpoint: outpoints[0],
        nullifier: nf0,
        nullifier_opreturn: opret,
    };
    assert!(pool.import_confirmed_l1_exit(&ev).unwrap());
    assert_eq!(pool.unexited_note_indices(), vec![1, 2, 3]);
}

#[test]
fn m2_public_exit_refused_and_normal_transfer_still_works() {
    let pool_id = sha256(b"fail-closed-public-exit-pool");
    let allowed = vec![0u32, 1u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();

    let mut notes = Vec::new();
    for i in 0..4u8 {
        let note = make_note(0, 10_000, 10 + i);
        pool.peg_in(note.commitment, note.note_pk, vec![0xAB; 16]).unwrap();
        notes.push(note);
    }
    let ring_pts = pool.ring_points().unwrap();

    // Attack: public exit of 4_000 to an L1 address; the pool pays nobody.
    let exits = vec![ShieldedExitV2 {
        asset_id: 0,
        amount: 4_000,
        exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
    }];
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[0], vec![0, 1, 2, 3], 0)],
        &[out_spec(6_000, 92)],
        &exits,
    )
    .unwrap();
    let tx_bytes = tx.serialize();
    let root_before = pool.state_root();

    let err = pool
        .submit_transfer_m2(&tx_bytes)
        .expect_err("unpaid M2 public exit must be refused (immediate)");
    assert!(err.contains("public exit"), "got: {err}");
    let err = pool
        .queue_transfer_m2(&tx_bytes)
        .expect_err("unpaid M2 public exit must be refused (queued)");
    assert!(err.contains("public exit"), "got: {err}");
    assert_eq!(pool.state_root(), root_before, "refused exit must not mutate state");
    assert_eq!(pool.notes.len(), 4);
    assert!(pool.pending_epoch_txs.is_empty());

    // Normal in-pool transfer (no public exit) still commits.
    let (ok_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[0], vec![0, 1, 2, 3], 0)],
        &[out_spec(10_000, 93)],
        &[],
    )
    .unwrap();
    pool.submit_transfer_m2(&ok_tx.serialize())
        .expect("normal transfer must still work");
    assert_eq!(pool.notes.len(), 5);
}

#[test]
fn http_transfer_and_epoch_submit_refuse_public_exit_and_vault_bound_ring() {
    // Public-exit refusal over HTTP (plain notes).
    let pool_id = sha256(b"fail-closed-http-pool");
    let allowed = vec![0u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();
    let mut notes = Vec::new();
    for i in 0..4u8 {
        let note = make_note(0, 10_000, 30 + i);
        pool.peg_in(note.commitment, note.note_pk, vec![0xAB; 16]).unwrap();
        notes.push(note);
    }
    let ring_pts = pool.ring_points().unwrap();
    let exits = vec![ShieldedExitV2 {
        asset_id: 0,
        amount: 10_000,
        exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
    }];
    let (exit_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[0], vec![0, 1, 2, 3], 0)],
        &[],
        &exits,
    )
    .unwrap();
    let (ok_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[1], vec![0, 1, 2, 3], 1)],
        &[out_spec(10_000, 94)],
        &[],
    )
    .unwrap();

    let mut server = ShieldedPoolServer::start_with_policy(
        "127.0.0.1:0",
        pool,
        [0x55u8; 32],
        None,
        EpochFlushPolicy::default(),
    )
    .expect("start pool server");
    let addr = server.bind_addr.clone();

    let payload = format!(r#"{{"tx_hex":"{}"}}"#, hex::encode(&exit_tx.serialize()));
    let (st, body) = http_post_json(&addr, "/v2/transfer", &payload);
    assert_eq!(st, 400, "HTTP transfer must refuse public exit: {body}");
    assert!(body.contains("public exit"), "got: {body}");
    let (st, body) = http_post_json(&addr, "/v2/epoch/submit", &payload);
    assert_eq!(st, 400, "HTTP epoch submit must refuse public exit: {body}");
    assert!(body.contains("public exit"), "got: {body}");

    let payload = format!(r#"{{"tx_hex":"{}"}}"#, hex::encode(&ok_tx.serialize()));
    let (st, body) = http_post_json(&addr, "/v2/transfer", &payload);
    assert_eq!(st, 200, "normal HTTP transfer must still work: {body}");
    server.stop();

    // Vault-bound refusal over HTTP.
    let pool_id2 = sha256(b"fail-closed-http-vault-pool");
    let allowed2 = vec![0u32];
    let mut pool2 = ShieldedPoolState::new(pool_id2, allowed2.clone(), 4, None).unwrap();
    let operators = [pubkey_for(41), pubkey_for(42), pubkey_for(43)];
    let mut vnotes = Vec::new();
    for i in 0..4u8 {
        let note = make_note(0, 10_000, 50 + i);
        let op = Outpoint {
            tx_hash: secret_bytes(200 + i),
            vout: 0,
        };
        let vault = VaultDescriptor::new(
            VaultOuterForm::default_form(),
            10_000,
            pubkey_for(45 + i),
            operators,
            200_000,
            secret_bytes(210 + i),
        )
        .unwrap();
        pool2
            .peg_in_vault_backed(note.commitment, note.note_pk, vec![0xAB; 16], op, vault, 2)
            .unwrap();
        vnotes.push(note);
    }
    let ring2 = pool2.ring_points().unwrap();
    let (vtx, _) = prove_transfer_m2(
        &ring2,
        pool_id2,
        &allowed2,
        &[witness(&vnotes[0], vec![0, 1, 2, 3], 0)],
        &[out_spec(10_000, 95)],
        &[],
    )
    .unwrap();
    let mut server2 = ShieldedPoolServer::start_with_policy(
        "127.0.0.1:0",
        pool2,
        [0x55u8; 32],
        None,
        EpochFlushPolicy::default(),
    )
    .expect("start vault pool server");
    let addr2 = server2.bind_addr.clone();
    let payload = format!(r#"{{"tx_hex":"{}"}}"#, hex::encode(&vtx.serialize()));
    let (st, body) = http_post_json(&addr2, "/v2/transfer", &payload);
    assert_eq!(st, 400, "HTTP transfer must refuse vault-bound ring: {body}");
    assert!(body.contains("vault-bound"), "got: {body}");
    let (st, body) = http_post_json(&addr2, "/v2/epoch/submit", &payload);
    assert_eq!(st, 400, "HTTP epoch submit must refuse vault-bound ring: {body}");
    assert!(body.contains("vault-bound"), "got: {body}");
    server2.stop();
}
