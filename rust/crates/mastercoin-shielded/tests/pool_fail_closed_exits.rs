//! Fail-closed regressions: unpaid M2 public exits, plus main's canonical
//! spent-registry contract for vault-bound notes (#306/#1064).
//!
//! - The first in-pool spend of a vault-bound note succeeds: the canonical
//!   pin marks that note pool-spent in the one spent registry. A later L1
//!   force-exit of that same note is then refused for the registry reason
//!   (`SpentError::NoteSpent` / `DoubleClaim`).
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
use mastercoin_shielded::secp256k1::{
    asset_generator, mul_g_ct, point_add, scalar_mul_ct, AffinePoint, Scalar,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded::SchnorrProof;
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2, ShieldedTransferM2,
};
use mastercoin_shielded::shielded_v2::ShieldedExitV2;
use mastercoin_shielded::swap_lock::{
    complete_adaptor_balance_sig, prove_transfer_m2_adaptor, ShieldedAdaptorLockM2,
};
use mastercoin_shielded::wal::append_wal_record;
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

fn add_vault_note(pool: &mut ShieldedPoolState, note: &TestNote, tag: u8) -> Outpoint {
    let operators = [pubkey_for(51), pubkey_for(52), pubkey_for(53)];
    let op = Outpoint {
        tx_hash: secret_bytes(tag),
        vout: 0,
    };
    let vault = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        10_000,
        pubkey_for(tag.wrapping_add(1)),
        operators,
        200_000,
        secret_bytes(tag.wrapping_add(2)),
    )
    .unwrap();
    let (pin_j, pin_proof, vproof) = vault_pin(&pool.pool_id, &op, note);
    pool.peg_in_vault_backed(note.commitment, note.note_pk, vec![0xAB; 16], op, vault, 2, pin_j, &pin_proof, &vproof)
        .unwrap();
    op
}


use mastercoin_shielded::spent_registry::{prove_canonical_nullifier, prove_vault_value_opening, vault_value_proof_context, CanonicalNullifierProof, SpentError};
fn vault_pin(
    pool_id: &[u8; 32],
    op: &Outpoint,
    note: &TestNote,
) -> ([u8; 33], CanonicalNullifierProof, mastercoin_shielded::shielded::SchnorrProof) {
    let (j, proof) = prove_canonical_nullifier(note.note_sk, &note.commitment);
    let ctx = vault_value_proof_context(pool_id, 2, &op.tx_hash, op.vout, 10_000, &note.commitment, &note.note_pk, &j);
    (j, proof, prove_vault_value_opening(note.blinding, &ctx))
}

fn exit_evidence(note: &TestNote, op: &Outpoint) -> ConfirmedExitEvidence {
    let nf = derive_nullifier(&note.commitment, op);
    let mut opret = Vec::from(EXIT_MARKER.as_slice());
    opret.extend_from_slice(&nf);
    ConfirmedExitEvidence {
        vault_outpoint: *op,
        nullifier: nf,
        nullifier_opreturn: opret,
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
fn vault_bound_first_inpool_spend_succeeds_and_later_l1_exit_refused_by_registry() {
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
        let (pin_j, pin_proof, vproof) = vault_pin(&pool.pool_id, &op, &note);
        pool.peg_in_vault_backed(note.commitment, note.note_pk, vec![0xAB; 32], op, vault, 2, pin_j, &pin_proof, &vproof)
            .unwrap();
        notes.push(note);
        outpoints.push(op);
    }

    // Main's contract (#306/#1064): the FIRST in-pool spend of a
    // vault-bound note succeeds, even on an all-vault-bound ring. The
    // canonical pin marks the note pool-spent in the one spent registry.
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
    pool.submit_transfer_m2(&tx_bytes)
        .expect("first in-pool spend of a vault-bound note must succeed (immediate)");
    assert_eq!(pool.notes.len(), 5, "the spend must mint its successor note");
    assert!(
        pool.spent_registry().is_note_spent(&notes[0].commitment),
        "pool spend of a pinned vault-bound note must mark it spent in the one registry"
    );

    // A queued first spend of another vault-bound note also succeeds.
    let (tx1, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[1], vec![0, 1, 2, 3], 1)],
        &[out_spec(10_000, 91)],
        &[],
    )
    .unwrap();
    pool.queue_transfer_m2(&tx1.serialize())
        .expect("first in-pool spend of a vault-bound note must succeed (queued)");
    assert_eq!(pool.pending_epoch_txs.len(), 1);
    let (cp, _) = pool.flush_epoch(None).expect("queued vault-bound spend must flush");
    assert_eq!(cp.epoch, 1);
    assert_eq!(pool.notes.len(), 6);
    assert!(pool.spent_registry().is_note_spent(&notes[1].commitment));

    // The later L1 exit of a pool-spent note is refused FOR THE REGISTRY
    // REASON, at both the registry and the pool API.
    let nf0 = derive_nullifier(&notes[0].commitment, &outpoints[0]);
    assert_eq!(
        pool.spent_registry().check_exit(&notes[0].commitment, &nf0),
        Err(SpentError::NoteSpent),
        "exit must be refused for the registry reason: note already spent"
    );
    let ev0 = exit_evidence(&notes[0], &outpoints[0]);
    let err = pool
        .import_confirmed_l1_exit(&ev0)
        .expect_err("L1 exit of a pool-spent vault-bound note must be refused");
    assert!(err.contains("DoubleClaim"), "got: {err}");

    // Normal exit still works: a vault-bound note that was never spent
    // in-pool (note 2) can still be force-exited on L1.
    let ev2 = exit_evidence(&notes[2], &outpoints[2]);
    assert!(pool.import_confirmed_l1_exit(&ev2).unwrap());
    assert!(!pool.unexited_note_indices().contains(&2));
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
fn http_transfer_and_epoch_submit_refuse_public_exit_and_allow_vault_bound_ring() {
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

    // Vault-bound spends over HTTP follow main's contract: they succeed.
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
        let (pin_j, pin_proof, vproof) = vault_pin(&pool2.pool_id, &op, &note);
        pool2
            .peg_in_vault_backed(note.commitment, note.note_pk, vec![0xAB; 16], op, vault, 2, pin_j, &pin_proof, &vproof)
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
    let (vtx2, _) = prove_transfer_m2(
        &ring2,
        pool_id2,
        &allowed2,
        &[witness(&vnotes[1], vec![0, 1, 2, 3], 1)],
        &[out_spec(10_000, 95)],
        &[],
    )
    .unwrap();
    let cm0 = vnotes[0].commitment;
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
    assert_eq!(st, 200, "HTTP transfer of a vault-bound ring must succeed: {body}");
    let payload = format!(r#"{{"tx_hex":"{}"}}"#, hex::encode(&vtx2.serialize()));
    let (st, body) = http_post_json(&addr2, "/v2/epoch/submit", &payload);
    assert_eq!(st, 200, "HTTP epoch submit of a vault-bound ring must succeed: {body}");
    {
        let st = server2.state.lock().unwrap();
        assert!(st.spent_registry().is_note_spent(&cm0), "HTTP vault-bound spend must mark the pinned note spent");
        assert_eq!(st.pending_epoch_txs.len(), 1);
    }
    server2.stop();
}

#[test]
fn mixed_pool_vault_decoy_at_last_pos_and_second_input_succeed() {
    // Layout: 4 plain notes (0..3) + 1 vault-bound note (4) in ONE pool
    // with a non-empty exit registry. Under main's contract a pool-spent
    // (or unspent) vault-bound note stays a valid decoy at any ring
    // position and in any input, so every spend below must succeed.
    let pool_id = sha256(b"fail-closed-mixed-pool");
    let allowed = vec![0u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();
    let mut notes = Vec::new();
    for i in 0..4u8 {
        let note = make_note(0, 10_000, 10 + i);
        pool.peg_in(note.commitment, note.note_pk, vec![0xAB; 16]).unwrap();
        notes.push(note);
    }
    let vault_note = make_note(0, 10_000, 14);
    add_vault_note(&mut pool, &vault_note, 160);
    assert_eq!(pool.notes.len(), 5);
    let ring_pts = pool.ring_points().unwrap();

    // Vault note is a decoy at ring position 3 (not 0), real spend is plain.
    let (decoy_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[1], vec![1, 2, 3, 4], 0)],
        &[out_spec(10_000, 96)],
        &[],
    )
    .unwrap();
    // Vault note appears only in inputs[1]'s ring.
    let (second_input_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[
            witness(&notes[2], vec![0, 1, 2, 3], 2),
            witness(&notes[3], vec![1, 2, 3, 4], 2),
        ],
        &[out_spec(20_000, 97)],
        &[],
    )
    .unwrap();
    // Plain-only ring in the same mixed pool.
    let (plain_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[0], vec![0, 1, 2, 3], 0)],
        &[out_spec(10_000, 98)],
        &[],
    )
    .unwrap();

    // Vault note as a decoy at ring position 3 (not 0), real spend plain.
    pool.submit_transfer_m2(&decoy_tx.serialize())
        .expect("vault decoy at ring position 3 must be a valid decoy (immediate)");
    assert_eq!(pool.notes.len(), 6);
    // Vault note appears only in inputs[1]'s ring: also a valid decoy.
    pool.queue_transfer_m2(&second_input_tx.serialize())
        .expect("vault member in inputs[1] must be a valid decoy (queued)");
    assert_eq!(pool.pending_epoch_txs.len(), 1);

    // The plain-only spend still commits despite leaf_count() > 0.
    pool.submit_transfer_m2(&plain_tx.serialize())
        .expect("plain-only ring in mixed pool must succeed");
    assert_eq!(pool.notes.len(), 7);
}

#[test]
fn adaptor_swap_vault_bound_succeeds_on_lock_http_claim_and_refund() {
    // Main's contract: a vault-bound note may be spent in-pool through a
    // swap; the canonical registry marks it spent, so a later L1 exit of
    // the same note is refused (asserted in the registry test above).
    let pool_id = sha256(b"fail-closed-swap-pool");
    let allowed = vec![0u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();
    let mut notes = Vec::new();
    for i in 0..4u8 {
        let note = make_note(0, 10_000, 20 + i);
        add_vault_note(&mut pool, &note, 170 + i * 4);
        notes.push(note);
    }
    let ring_pts = pool.ring_points().unwrap();
    let t_scalar = Scalar::from_be_bytes_mod_n(&secret_bytes(200));
    let t_be = t_scalar.to_be_bytes();
    let t_pt = mul_g_ct(t_scalar);
    let w = witness(&notes[0], vec![0, 1, 2, 3], 0);
    let (claim_tx, presig, _) = prove_transfer_m2_adaptor(
        &ring_pts,
        pool_id,
        &allowed,
        &[w.clone()],
        &[out_spec(10_000, 99)],
        &[],
        t_pt,
    )
    .unwrap();
    let (refund_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[w],
        &[out_spec(10_000, 100)],
        &[],
    )
    .unwrap();
    let lock = ShieldedAdaptorLockM2::new(
        &ring_pts,
        t_pt.to_bytes(),
        1,
        presig.clone(),
        claim_tx,
        refund_tx,
    )
    .unwrap();
    let lock_bytes = lock.serialize();
    let completed_sig =
        complete_adaptor_balance_sig(&presig, &t_be, &t_pt.to_bytes()).unwrap();

    // Lock, claim: the vault-bound swap settles under main's contract.
    let swap_id = pool
        .lock_adaptor_swap(&lock_bytes)
        .expect("vault-bound swap lock must succeed (Rust API)");
    assert_eq!(pool.swaps.len(), 1);
    pool.claim_adaptor_swap(&swap_id, completed_sig)
        .expect("vault-bound swap claim must succeed");
    assert_eq!(pool.notes.len(), 5, "claim must mint its successor note");
    assert!(pool.spent_registry().is_note_spent(&notes[0].commitment));

    // Refund branch: a second vault-bound swap (note 1) refunds at epoch 1.
    let w1 = witness(&notes[1], vec![0, 1, 2, 3], 1);
    let (claim1, presig1, _) = prove_transfer_m2_adaptor(
        &ring_pts, pool_id, &allowed, &[w1.clone()], &[out_spec(10_000, 99)], &[], t_pt,
    )
    .unwrap();
    let (refund1, _) = prove_transfer_m2(
        &ring_pts, pool_id, &allowed, &[w1], &[out_spec(10_000, 100)], &[],
    )
    .unwrap();
    let lock1 = ShieldedAdaptorLockM2::new(&ring_pts, t_pt.to_bytes(), 1, presig1, claim1, refund1).unwrap();
    let swap1 = pool.lock_adaptor_swap(&lock1.serialize()).expect("second vault-bound lock must succeed");
    pool.epoch = 1;
    pool.refund_adaptor_swap(&swap1).expect("vault-bound swap refund must succeed");
    assert_eq!(pool.notes.len(), 6, "refund must mint its successor note");
    pool.epoch = 0;

    // HTTP lock: a third vault-bound swap (note 2) locks over HTTP.
    let w2 = witness(&notes[2], vec![0, 1, 2, 3], 2);
    let (claim2, presig2, _) = prove_transfer_m2_adaptor(
        &ring_pts, pool_id, &allowed, &[w2.clone()], &[out_spec(10_000, 99)], &[], t_pt,
    )
    .unwrap();
    let (refund2, _) = prove_transfer_m2(
        &ring_pts, pool_id, &allowed, &[w2], &[out_spec(10_000, 100)], &[],
    )
    .unwrap();
    let lock2 = ShieldedAdaptorLockM2::new(&ring_pts, t_pt.to_bytes(), 1, presig2, claim2, refund2).unwrap();
    let lock2_bytes = lock2.serialize();
    let mut server = ShieldedPoolServer::start_with_policy(
        "127.0.0.1:0",
        pool,
        [0x55u8; 32],
        None,
        EpochFlushPolicy::default(),
    )
    .expect("start pool server");
    let addr = server.bind_addr.clone();
    let payload = format!(r#"{{"lock_hex":"{}"}}"#, hex::encode(&lock2_bytes));
    let (st, body) = http_post_json(&addr, "/v2/swap/lock", &payload);
    assert_eq!(st, 200, "HTTP swap lock of a vault-bound ring must succeed: {body}");
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.swaps.len(), 3, "HTTP lock must be stored");
        assert_eq!(st.notes.len(), 6);
    }
    server.stop();
}

#[test]
fn duplicate_commitment_cannot_retroactively_freeze_plain_note_or_wedge_flush() {
    // B-2 attack: vault peg-in reusing a plain note's public commitment
    // would retroactively make that plain note "vault-bound" and poison
    // every queued ring referencing it, wedging flush_epoch forever.
    let pool_id = sha256(b"fail-closed-duplicate-pool");
    let allowed = vec![0u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();
    let mut notes = Vec::new();
    for i in 0..4u8 {
        let note = make_note(0, 10_000, 30 + i);
        pool.peg_in(note.commitment, note.note_pk, vec![0xAB; 16]).unwrap();
        notes.push(note);
    }
    // Queue a valid plain transfer BEFORE the colliding peg-in attempt.
    let ring_pts = pool.ring_points().unwrap();
    let (queued_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[0], vec![0, 1, 2, 3], 0)],
        &[out_spec(10_000, 101)],
        &[],
    )
    .unwrap();
    pool.queue_transfer_m2(&queued_tx.serialize()).unwrap();

    let err = pool
        .peg_in(notes[1].commitment, pubkey_for(140), vec![0xAB; 16])
        .expect_err("duplicate plain peg-in must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    let operators = [pubkey_for(51), pubkey_for(52), pubkey_for(53)];
    let vault = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        10_000,
        pubkey_for(141),
        operators,
        200_000,
        secret_bytes(190),
    )
    .unwrap();
    let (pin_j, pin_proof, vproof) = vault_pin(&pool_id, &Outpoint { tx_hash: secret_bytes(191), vout: 0 }, &notes[0]);
    let err = pool
        .peg_in_vault_backed(
            notes[1].commitment,
            pubkey_for(142),
            vec![0xAB; 16],
            Outpoint {
                tx_hash: secret_bytes(191),
                vout: 0,
            },
            vault,
            2,
            pin_j,
            &pin_proof,
            &vproof,
        )
        .expect_err("colliding vault peg-in must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    assert_eq!(pool.notes.len(), 4);
    assert_eq!(pool.exit_registry.leaf_count(), 0);

    // A fresh vault peg-in still works, and its commitment is then also
    // protected against a later plain duplicate.
    let fresh = make_note(0, 10_000, 34);
    add_vault_note(&mut pool, &fresh, 192);
    let err = pool
        .peg_in(fresh.commitment, pubkey_for(143), vec![0xAB; 16])
        .expect_err("plain duplicate of a vault note must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    assert_eq!(pool.notes.len(), 5);

    // The previously queued plain transfer flushes cleanly: no wedge.
    let (cp, _) = pool.flush_epoch(None).expect("flush must not be wedged");
    assert_eq!(cp.epoch, 1);
    assert_eq!(pool.notes.len(), 6);
    assert!(pool.pending_epoch_txs.is_empty());
}

#[test]
fn flush_epoch_commits_vault_bound_pending_entry() {
    // A vault-bound entry in pending_epoch_txs flushes under main's
    // contract: the first in-pool spend succeeds at flush time.
    let pool_id = sha256(b"fail-closed-flush-pool");
    let allowed = vec![0u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();
    let mut notes = Vec::new();
    for i in 0..4u8 {
        let note = make_note(0, 10_000, 40 + i);
        add_vault_note(&mut pool, &note, 200 + i * 4);
        notes.push(note);
    }
    let ring_pts = pool.ring_points().unwrap();
    let (vault_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[0], vec![0, 1, 2, 3], 0)],
        &[out_spec(10_000, 102)],
        &[],
    )
    .unwrap();
    pool.pending_epoch_txs.push(vault_tx.serialize());
    let (cp, _) = pool.flush_epoch(None).expect("flush of vault-bound pending entry must succeed");
    assert_eq!(cp.epoch, 1);
    assert_eq!(pool.notes.len(), 5);
    assert!(pool.pending_epoch_txs.is_empty());
    assert!(pool.spent_registry().is_note_spent(&notes[0].commitment));
}

#[test]
fn wal_replay_allows_vault_bound_transfer_epoch_swap_and_refuses_public_exit() {
    // WAL record tags mirror pool_server's WAL_REC_* constants.
    const WAL_REC_TRANSFER_M2: u8 = 0x02;
    const WAL_REC_EPOCH: u8 = 0x03;
    const WAL_REC_SWAP_LOCK: u8 = 0x04;
    let tmp = std::env::temp_dir().join(format!(
        "msc-fail-closed-wal-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&tmp);
    let base_wal = tmp.join("base.wal");
    let _ = std::fs::remove_file(&base_wal);

    let pool_id = sha256(b"fail-closed-wal-pool");
    let allowed = vec![0u32];
    let mut pool =
        ShieldedPoolState::new(pool_id, allowed.clone(), 4, Some(base_wal.clone())).unwrap();
    let mut notes = Vec::new();
    for i in 0..4u8 {
        let note = make_note(0, 10_000, 50 + i);
        add_vault_note(&mut pool, &note, 210 + i * 4);
        notes.push(note);
    }
    let ring_pts = pool.ring_points().unwrap();
    let w = witness(&notes[0], vec![0, 1, 2, 3], 0);
    let (vault_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[w.clone()],
        &[out_spec(10_000, 103)],
        &[],
    )
    .unwrap();
    let exits = vec![ShieldedExitV2 {
        asset_id: 0,
        amount: 10_000,
        exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
    }];
    let (exit_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[1], vec![0, 1, 2, 3], 1)],
        &[],
        &exits,
    )
    .unwrap();
    let t_pt = mul_g_ct(Scalar::from_u64(777));
    let (claim_tx, presig, _) = prove_transfer_m2_adaptor(
        &ring_pts,
        pool_id,
        &allowed,
        &[w.clone()],
        &[out_spec(10_000, 104)],
        &[],
        t_pt,
    )
    .unwrap();
    let (refund_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[w],
        &[out_spec(10_000, 105)],
        &[],
    )
    .unwrap();
    let lock = ShieldedAdaptorLockM2::new(&ring_pts, t_pt.to_bytes(), 5, presig, claim_tx, refund_tx)
        .unwrap();

    // Clean base WAL (vault peg-ins only) replays to the exact state root.
    let base_root = pool.state_root();
    let (replayed, torn) =
        ShieldedPoolState::replay_from_wal(pool_id, allowed.clone(), 4, &base_wal).unwrap();
    assert_eq!(torn, 0);
    assert_eq!(replayed.state_root(), base_root);
    assert_eq!(replayed.notes.len(), 4);
    let base_bytes = std::fs::read(&base_wal).unwrap();

    let vault_tx_bytes = vault_tx.serialize();
    // The epoch checkpoint must carry the root replay computes after
    // applying the batch, so derive it by replaying the base WAL into a
    // scratch pool and applying the same vault-bound transfer there.
    let epoch_root_path = tmp.join("epoch-root.wal");
    std::fs::write(&epoch_root_path, &base_bytes).unwrap();
    let (mut epoch_pool, epoch_torn) =
        ShieldedPoolState::replay_from_wal(pool_id, allowed.clone(), 4, &epoch_root_path).unwrap();
    assert_eq!(epoch_torn, 0);
    epoch_pool.submit_transfer_m2(&vault_tx_bytes).unwrap();
    assert_eq!(epoch_pool.notes.len(), 5);
    let epoch_root = epoch_pool.state_root();
    let mut epoch_rec = vec![WAL_REC_EPOCH];
    epoch_rec.extend_from_slice(&1u32.to_be_bytes());
    epoch_rec.extend_from_slice(&epoch_root);
    epoch_rec.extend_from_slice(&1u32.to_be_bytes());
    epoch_rec.extend_from_slice(&(vault_tx_bytes.len() as u32).to_be_bytes());
    epoch_rec.extend_from_slice(&vault_tx_bytes);
    epoch_rec.extend_from_slice(&0u16.to_be_bytes());

    // Public exits still fail closed on replay.
    let path = tmp.join("public-exit.wal");
    std::fs::write(&path, &base_bytes).unwrap();
    append_wal_record(&path, &[&[WAL_REC_TRANSFER_M2][..], &exit_tx.serialize()].concat()).unwrap();
    let err = ShieldedPoolState::replay_from_wal(pool_id, allowed.clone(), 4, &path)
        .err()
        .expect("public-exit WAL case must fail closed on replay");
    assert!(err.contains("public exit"), "got: {err}");
    // Vault-bound transfer / epoch / swap-lock records replay successfully.
    let ok_cases: Vec<(&str, Vec<u8>, usize, usize)> = vec![
        ("transfer", [&[WAL_REC_TRANSFER_M2][..], &vault_tx_bytes].concat(), 5, 0),
        ("swap-lock", [&[WAL_REC_SWAP_LOCK][..], &lock.serialize()].concat(), 4, 1),
        ("epoch", epoch_rec, 5, 0),
    ];
    for (label, rec, want_notes, want_swaps) in ok_cases {
        let path = tmp.join(format!("{label}.wal"));
        std::fs::write(&path, &base_bytes).unwrap();
        append_wal_record(&path, &rec).unwrap();
        let (st, torn) = ShieldedPoolState::replay_from_wal(pool_id, allowed.clone(), 4, &path)
            .unwrap_or_else(|e| panic!("WAL case '{label}' must replay: {e}"));
        assert_eq!(torn, 0, "case '{label}'");
        assert_eq!(st.notes.len(), want_notes, "case '{label}'");
        assert_eq!(st.swaps.len(), want_swaps, "case '{label}'");
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn l1_exit_import_evicts_legacy_queued_ring_and_keeps_clean_entry() {
    // Queue-eviction coverage: a legacy queued entry (inserted directly,
    // as pre-gate state would hold it) whose ring includes the newly
    // L1-exited note is evicted, while a clean queued entry survives.
    let pool_id = sha256(b"fail-closed-eviction-pool");
    let allowed = vec![0u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();
    let mut notes = Vec::new();
    for i in 0..4u8 {
        let note = make_note(0, 10_000, 60 + i);
        pool.peg_in(note.commitment, note.note_pk, vec![0xAB; 16]).unwrap();
        notes.push(note);
    }
    let vault_note = make_note(0, 10_000, 64);
    let vault_op = add_vault_note(&mut pool, &vault_note, 230);
    let ring_pts = pool.ring_points().unwrap();

    let (clean_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[0], vec![0, 1, 2, 3], 0)],
        &[out_spec(10_000, 106)],
        &[],
    )
    .unwrap();
    pool.queue_transfer_m2(&clean_tx.serialize()).unwrap();
    let (legacy_tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[witness(&notes[1], vec![1, 2, 3, 4], 0)],
        &[out_spec(10_000, 107)],
        &[],
    )
    .unwrap();
    pool.pending_epoch_txs.push(legacy_tx.serialize());
    assert_eq!(pool.pending_epoch_txs.len(), 2);

    let ev = exit_evidence(&vault_note, &vault_op);
    assert!(pool.import_confirmed_l1_exit(&ev).unwrap());
    assert_eq!(
        pool.pending_epoch_txs.len(),
        1,
        "entry referencing the exited note must be evicted"
    );
    assert_eq!(pool.pending_epoch_txs[0], clean_tx.serialize());

    let (cp, _) = pool.flush_epoch(None).expect("clean survivor flushes");
    assert_eq!(cp.epoch, 1);
    assert_eq!(pool.notes.len(), 6);
}

// ---------------------------------------------------------------------------
// Duplicate-commitment reservations across notes / pending epoch / locked
// swaps (PR #1047 follow-up blockers B-1/B-2/B-3). A forced output spec
// (`r_a = 0`, caller-chosen `r_v`) makes the output commitment a pure
// function of `(amount, asset, r_v)`, so two independently valid transfers
// can be made to mint the exact same commitment — the collision every
// attack below needs. Each test asserts the collision is real first, so a
// refusal can never pass vacuously.
// ---------------------------------------------------------------------------

fn forced_spec(amount: u64, pk_seed: u8, rv_tag: u8) -> BlindedOutputSpecM2 {
    BlindedOutputSpecM2 {
        amount,
        asset_id: 0,
        note_pk: pubkey_for(pk_seed),
        envelope_bytes: vec![0xEE; 16],
        r_a: Some(Scalar::ZERO),
        r_v: Some(Scalar::from_be_bytes_mod_n(&secret_bytes(rv_tag))),
    }
}

fn forced_tx(
    ring_pts: &[(AffinePoint, AffinePoint)],
    pool_id: [u8; 32],
    allowed: &[u32],
    note: &TestNote,
    pos: usize,
    specs: &[BlindedOutputSpecM2],
) -> ShieldedTransferM2 {
    let (tx, _) = prove_transfer_m2(
        ring_pts,
        pool_id,
        allowed,
        &[witness(note, vec![0, 1, 2, 3], pos)],
        specs,
        &[],
    )
    .unwrap();
    tx
}

fn plain_pool(
    pool_name: &[u8],
    seed_base: u8,
) -> ([u8; 32], Vec<u32>, ShieldedPoolState, Vec<TestNote>) {
    let pool_id = sha256(pool_name);
    let allowed = vec![0u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();
    let mut notes = Vec::new();
    for i in 0..4u8 {
        let note = make_note(0, 10_000, seed_base + i);
        pool.peg_in(note.commitment, note.note_pk, vec![0xAB; 16]).unwrap();
        notes.push(note);
    }
    (pool_id, allowed, pool, notes)
}

#[allow(clippy::too_many_arguments)]
fn build_swap(
    ring_pts: &[(AffinePoint, AffinePoint)],
    pool_id: [u8; 32],
    allowed: &[u32],
    note: &TestNote,
    pos: usize,
    claim_spec: BlindedOutputSpecM2,
    refund_spec: BlindedOutputSpecM2,
    refund_epoch: u32,
    t_tag: u8,
) -> (Vec<u8>, SchnorrProof, [u8; 33], [u8; 33]) {
    let t_scalar = Scalar::from_be_bytes_mod_n(&secret_bytes(t_tag));
    let t_be = t_scalar.to_be_bytes();
    let t_pt = mul_g_ct(t_scalar);
    let (claim_tx, presig, _) = prove_transfer_m2_adaptor(
        ring_pts,
        pool_id,
        allowed,
        &[witness(note, vec![0, 1, 2, 3], pos)],
        &[claim_spec],
        &[],
        t_pt,
    )
    .unwrap();
    let claim_cm = claim_tx.outputs[0].commitment;
    let (refund_tx, _) = prove_transfer_m2(
        ring_pts,
        pool_id,
        allowed,
        &[witness(note, vec![0, 1, 2, 3], pos)],
        &[refund_spec],
        &[],
    )
    .unwrap();
    let refund_cm = refund_tx.outputs[0].commitment;
    let completed_sig = complete_adaptor_balance_sig(&presig, &t_be, &t_pt.to_bytes()).unwrap();
    let lock = ShieldedAdaptorLockM2::new(
        ring_pts,
        t_pt.to_bytes(),
        refund_epoch,
        presig,
        claim_tx,
        refund_tx,
    )
    .unwrap();
    (lock.serialize(), completed_sig, claim_cm, refund_cm)
}

#[test]
fn pending_epoch_output_cannot_be_poisoned_by_immediate_queued_or_pegin_mints() {
    // B-2 attack: queue tx_A minting C_poison, then mint C_poison through
    // an immediate transfer (or peg-in) so every later flush_epoch fails
    // forever with the poisoned entry retained in pending_epoch_txs.
    let (pool_id, allowed, mut pool, notes) = plain_pool(b"dup-pending-wedge-pool", 110);
    let ring_pts = pool.ring_points().unwrap();

    let tx_a = forced_tx(&ring_pts, pool_id, &allowed, &notes[0], 0, &[forced_spec(10_000, 150, 160)]);
    let c_poison = tx_a.outputs[0].commitment;
    pool.queue_transfer_m2(&tx_a.serialize()).unwrap();
    assert_eq!(pool.pending_epoch_txs.len(), 1);

    // Queue-vs-queue collision (same forced output, different input).
    let tx_q = forced_tx(&ring_pts, pool_id, &allowed, &notes[2], 2, &[forced_spec(10_000, 151, 160)]);
    assert_eq!(tx_q.outputs[0].commitment, c_poison, "collision must be real");
    let err = pool
        .queue_transfer_m2(&tx_q.serialize())
        .expect_err("second queued transfer minting the pending commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");

    // Immediate transfer minting the pending commitment: the wedge itself.
    let tx_b = forced_tx(&ring_pts, pool_id, &allowed, &notes[1], 1, &[forced_spec(10_000, 152, 160)]);
    assert_eq!(tx_b.outputs[0].commitment, c_poison, "collision must be real");
    let root_before = pool.state_root();
    let err = pool
        .submit_transfer_m2(&tx_b.serialize())
        .expect_err("immediate transfer minting a pending commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    assert_eq!(pool.state_root(), root_before);
    assert_eq!(pool.notes.len(), 4);
    assert_eq!(pool.pending_epoch_txs.len(), 1);

    // Plain and vault peg-ins of the pending commitment wedge identically.
    let err = pool
        .peg_in(c_poison, pubkey_for(153), vec![0xAB; 16])
        .expect_err("peg-in of a pending commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    let operators = [pubkey_for(51), pubkey_for(52), pubkey_for(53)];
    let vault = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        10_000,
        pubkey_for(154),
        operators,
        200_000,
        secret_bytes(161),
    )
    .unwrap();
    let (pin_j, pin_proof, vproof) = vault_pin(&pool_id, &Outpoint { tx_hash: secret_bytes(162), vout: 0 }, &notes[0]);
    let err = pool
        .peg_in_vault_backed(
            c_poison,
            pubkey_for(155),
            vec![0xAB; 16],
            Outpoint { tx_hash: secret_bytes(162), vout: 0 },
            vault,
            2,
            pin_j,
            &pin_proof,
            &vproof,
        )
        .expect_err("vault peg-in of a pending commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    assert_eq!(pool.notes.len(), 4);
    assert_eq!(pool.exit_registry.leaf_count(), 0);

    // No wedge: the queued entry flushes, the epoch advances.
    let (cp, _) = pool.flush_epoch(None).expect("flush must not be wedged");
    assert_eq!(cp.epoch, 1);
    assert_eq!(pool.notes.len(), 5);
    assert!(pool.pending_epoch_txs.is_empty());

    // C_poison is now a live note: an immediate or queued re-mint is refused.
    let tx_c = forced_tx(&ring_pts, pool_id, &allowed, &notes[1], 1, &[forced_spec(10_000, 156, 160)]);
    assert_eq!(tx_c.outputs[0].commitment, c_poison);
    let err = pool
        .submit_transfer_m2(&tx_c.serialize())
        .expect_err("immediate re-mint of a live commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    let err = pool
        .queue_transfer_m2(&tx_c.serialize())
        .expect_err("queued re-mint of a live commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    assert_eq!(pool.notes.len(), 5);

    // Within one transfer, two outputs carrying the same commitment (with
    // distinct note pubkeys, so proof verification itself accepts) refuse.
    let dup_tx = forced_tx(
        &ring_pts,
        pool_id,
        &allowed,
        &notes[3],
        3,
        &[forced_spec(5_000, 157, 163), forced_spec(5_000, 158, 163)],
    );
    assert_eq!(dup_tx.outputs[0].commitment, dup_tx.outputs[1].commitment);
    assert_ne!(dup_tx.outputs[0].note_pk, dup_tx.outputs[1].note_pk);
    let err = pool
        .submit_transfer_m2(&dup_tx.serialize())
        .expect_err("within-tx duplicate outputs must be refused (immediate)");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    let err = pool
        .queue_transfer_m2(&dup_tx.serialize())
        .expect_err("within-tx duplicate outputs must be refused (queued)");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    assert_eq!(pool.notes.len(), 5);
    assert!(pool.pending_epoch_txs.is_empty());
}

#[test]
fn locked_swap_outputs_are_reserved_against_maker_poisoning_and_cross_swap_collision() {
    // B-1 attack: Maker knows the openings of their own lock's claim
    // outputs, so after Taker locks the counter-leg Maker re-mints the
    // claim commitment through an unrelated spend. Taker's claim then
    // fails forever while Maker's refund branch still settles.
    let (pool_id, allowed, mut pool, notes) = plain_pool(b"dup-swap-reserve-pool", 120);
    let ring_pts = pool.ring_points().unwrap();

    let (lock1, sig1, c_claim, c_refund) = build_swap(
        &ring_pts, pool_id, &allowed, &notes[0], 0,
        forced_spec(10_000, 170, 180), forced_spec(10_000, 171, 181), 3, 182,
    );
    let swap1 = pool.lock_adaptor_swap(&lock1).expect("clean lock must succeed");
    assert_eq!(pool.notes.len(), 4);

    // Maker poisoning via immediate and queued transfers (both branches).
    let poison_claim = forced_tx(&ring_pts, pool_id, &allowed, &notes[1], 1, &[forced_spec(10_000, 172, 180)]);
    assert_eq!(poison_claim.outputs[0].commitment, c_claim, "collision must be real");
    let root_before = pool.state_root();
    let err = pool
        .submit_transfer_m2(&poison_claim.serialize())
        .expect_err("immediate mint of a locked swap claim commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    let err = pool
        .queue_transfer_m2(&poison_claim.serialize())
        .expect_err("queued mint of a locked swap claim commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    let poison_refund = forced_tx(&ring_pts, pool_id, &allowed, &notes[1], 1, &[forced_spec(10_000, 173, 181)]);
    assert_eq!(poison_refund.outputs[0].commitment, c_refund, "collision must be real");
    let err = pool
        .submit_transfer_m2(&poison_refund.serialize())
        .expect_err("immediate mint of a locked swap refund commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");

    // Maker poisoning via plain and vault peg-ins.
    let err = pool
        .peg_in(c_claim, pubkey_for(174), vec![0xAB; 16])
        .expect_err("peg-in of a locked swap claim commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    let operators = [pubkey_for(51), pubkey_for(52), pubkey_for(53)];
    let vault = VaultDescriptor::new(
        VaultOuterForm::default_form(), 10_000, pubkey_for(175), operators, 200_000,
        secret_bytes(183),
    )
    .unwrap();
    let (pin_j, pin_proof, vproof) = vault_pin(&pool_id, &Outpoint { tx_hash: secret_bytes(184), vout: 0 }, &notes[0]);
    let err = pool
        .peg_in_vault_backed(
            c_refund, pubkey_for(176), vec![0xAB; 16],
            Outpoint { tx_hash: secret_bytes(184), vout: 0 }, vault, 2, pin_j, &pin_proof, &vproof,
        )
        .expect_err("vault peg-in of a locked swap refund commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    assert_eq!(pool.state_root(), root_before);
    assert_eq!(pool.notes.len(), 4);
    assert!(pool.pending_epoch_txs.is_empty());

    // Cross-swap collision: a second lock reusing S1's claim commitment
    // on either of its own branches must refuse at lock time.
    let (lock2, _, c2, _) = build_swap(
        &ring_pts, pool_id, &allowed, &notes[2], 2,
        forced_spec(10_000, 177, 180), forced_spec(10_000, 178, 185), 3, 186,
    );
    assert_eq!(c2, c_claim, "collision must be real");
    let err = pool
        .lock_adaptor_swap(&lock2)
        .expect_err("swap lock whose claim output collides with a locked swap must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    let (lock3, _, _, r3) = build_swap(
        &ring_pts, pool_id, &allowed, &notes[2], 2,
        forced_spec(10_000, 179, 187), forced_spec(10_000, 188, 180), 3, 189,
    );
    assert_eq!(r3, c_claim, "collision must be real");
    let err = pool
        .lock_adaptor_swap(&lock3)
        .expect_err("swap lock whose refund output collides with a locked swap must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    assert_eq!(pool.swaps.len(), 1, "refused locks must not be stored");
    assert_eq!(pool.notes.len(), 4);

    // Taker's claim still settles exactly once.
    pool.claim_adaptor_swap(&swap1, sig1).expect("taker claim must still succeed");
    assert_eq!(pool.notes.len(), 5);
    assert_eq!(pool.notes[4].commitment, c_claim);

    // Settlement releases the losing branch's reservation: the refund
    // commitment was never minted, so an unrelated spend may use it now.
    pool.submit_transfer_m2(&poison_refund.serialize())
        .expect("refund commitment must be reusable after the swap claimed");
    assert_eq!(pool.notes.len(), 6);
    assert_eq!(pool.notes[5].commitment, c_refund);
}

#[test]
fn swap_lock_claim_and_refund_refuse_commitments_taken_by_pending_epoch_then_notes() {
    // Settlement-time guards: a lock (or a legacy Locked record settling)
    // must refuse outputs already taken by a queued epoch transfer, and
    // again once that queue has flushed into live notes. The Locked
    // record is transplanted from a plain twin pool — the same technique
    // the vault-bound swap test uses — because a correctly guarded pool
    // can no longer reach this state through its public API alone.
    let (pool_id, allowed, mut pool, notes) = plain_pool(b"dup-swap-settle-pool", 130);
    let ring_pts = pool.ring_points().unwrap();

    let (lock_bytes, sig, c_claim, c_refund) = build_swap(
        &ring_pts, pool_id, &allowed, &notes[0], 0,
        forced_spec(10_000, 190, 200), forced_spec(10_000, 191, 201), 5, 202,
    );

    // Queue transfers minting exactly the swap's branch commitments.
    let q_claim = forced_tx(&ring_pts, pool_id, &allowed, &notes[1], 1, &[forced_spec(10_000, 192, 200)]);
    let q_refund = forced_tx(&ring_pts, pool_id, &allowed, &notes[2], 2, &[forced_spec(10_000, 193, 201)]);
    assert_eq!(q_claim.outputs[0].commitment, c_claim, "collision must be real");
    assert_eq!(q_refund.outputs[0].commitment, c_refund, "collision must be real");
    pool.queue_transfer_m2(&q_claim.serialize()).unwrap();
    pool.queue_transfer_m2(&q_refund.serialize()).unwrap();

    // Locking over pending outputs refuses (either branch poisons flush).
    let err = pool
        .lock_adaptor_swap(&lock_bytes)
        .expect_err("swap lock over pending epoch outputs must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    assert!(pool.swaps.is_empty());

    // Twin-pool record transplanted over the pending queue.
    let mut twin = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();
    for note in &notes {
        twin.peg_in(note.commitment, note.note_pk, vec![0xAB; 16]).unwrap();
    }
    let swap_id = twin.lock_adaptor_swap(&lock_bytes).expect("twin lock must succeed");
    let record = twin.swaps.get(&swap_id).cloned().unwrap();
    pool.swaps.insert(swap_id, record);

    let err = pool
        .claim_adaptor_swap(&swap_id, sig.clone())
        .expect_err("swap claim minting a pending commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    pool.epoch = 5;
    let err = pool
        .refund_adaptor_swap(&swap_id)
        .expect_err("swap refund minting a pending commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    pool.epoch = 0;
    assert_eq!(pool.notes.len(), 4, "refused settlements must mint nothing");

    // With the transplanted legacy record removed, the queue it collided
    // with still flushes cleanly (no wedge left behind by the refusals).
    let record = pool.swaps.remove(&swap_id).unwrap();
    let (cp, _) = pool.flush_epoch(None).expect("pending queue must still flush");
    assert_eq!(cp.epoch, 1);
    assert_eq!(pool.notes.len(), 6);
    assert!(pool.pending_epoch_txs.is_empty());
    pool.swaps.insert(swap_id, record);

    // Now the same settlements collide with live notes instead of pending.
    let err = pool
        .claim_adaptor_swap(&swap_id, sig)
        .expect_err("swap claim minting a live commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    pool.epoch = 5;
    let err = pool
        .refund_adaptor_swap(&swap_id)
        .expect_err("swap refund minting a live commitment must be refused");
    assert!(err.contains("duplicate note commitment"), "got: {err}");
    assert_eq!(pool.notes.len(), 6, "refused settlements must mint nothing");
}

#[test]
fn http_paths_refuse_pending_and_locked_swap_commitment_collisions() {
    // Same B-1/B-2 attacks through the public HTTP handlers, whose
    // phase-3 (under-lock) checks are separate code from the Rust API.
    let (pool_id, allowed, pool, notes) = plain_pool(b"dup-http-pool", 140);
    let ring_pts = pool.ring_points().unwrap();

    let tx_a = forced_tx(&ring_pts, pool_id, &allowed, &notes[0], 0, &[forced_spec(10_000, 210, 220)]);
    let c_pending = tx_a.outputs[0].commitment;
    let tx_b = forced_tx(&ring_pts, pool_id, &allowed, &notes[1], 1, &[forced_spec(10_000, 211, 220)]);
    assert_eq!(tx_b.outputs[0].commitment, c_pending, "collision must be real");
    let (lock_bytes, sig, c_claim, _) = build_swap(
        &ring_pts, pool_id, &allowed, &notes[2], 2,
        forced_spec(10_000, 212, 221), forced_spec(10_000, 213, 222), 5, 223,
    );
    let poison = forced_tx(&ring_pts, pool_id, &allowed, &notes[3], 3, &[forced_spec(10_000, 214, 221)]);
    assert_eq!(poison.outputs[0].commitment, c_claim, "collision must be real");

    let mut server = ShieldedPoolServer::start_with_policy(
        "127.0.0.1:0", pool, [0x55u8; 32], None, EpochFlushPolicy::default(),
    )
    .expect("start pool server");
    let addr = server.bind_addr.clone();

    let payload_a = format!(r#"{{"tx_hex":"{}"}}"#, hex::encode(&tx_a.serialize()));
    let (st, body) = http_post_json(&addr, "/v2/epoch/submit", &payload_a);
    assert_eq!(st, 200, "clean epoch submit must queue: {body}");

    let payload_b = format!(r#"{{"tx_hex":"{}"}}"#, hex::encode(&tx_b.serialize()));
    let (st, body) = http_post_json(&addr, "/v2/transfer", &payload_b);
    assert_eq!(st, 400, "HTTP transfer minting a pending commitment must refuse: {body}");
    assert!(body.contains("duplicate note commitment"), "got: {body}");
    let (st, body) = http_post_json(&addr, "/v2/epoch/submit", &payload_b);
    assert_eq!(st, 400, "HTTP epoch submit minting a pending commitment must refuse: {body}");
    assert!(body.contains("duplicate note commitment"), "got: {body}");

    let payload_lock = format!(r#"{{"lock_hex":"{}"}}"#, hex::encode(&lock_bytes));
    let (st, body) = http_post_json(&addr, "/v2/swap/lock", &payload_lock);
    assert_eq!(st, 200, "clean HTTP swap lock must succeed: {body}");
    let swap_id_hex = body
        .split("\"swap_id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("lock response carries swap_id")
        .to_string();

    let payload_p = format!(r#"{{"tx_hex":"{}"}}"#, hex::encode(&poison.serialize()));
    let (st, body) = http_post_json(&addr, "/v2/transfer", &payload_p);
    assert_eq!(st, 400, "HTTP transfer minting a locked swap commitment must refuse: {body}");
    assert!(body.contains("duplicate note commitment"), "got: {body}");
    let (st, body) = http_post_json(&addr, "/v2/epoch/submit", &payload_p);
    assert_eq!(st, 400, "HTTP epoch submit minting a locked swap commitment must refuse: {body}");
    assert!(body.contains("duplicate note commitment"), "got: {body}");

    // Taker claim over HTTP still settles.
    let payload_claim = format!(
        r#"{{"swap_id":"{}","r_point":"{}","s":"{}"}}"#,
        swap_id_hex,
        hex::encode(&sig.r_point),
        hex::encode(&sig.s.to_be_bytes()),
    );
    let (st, body) = http_post_json(&addr, "/v2/swap/claim", &payload_claim);
    assert_eq!(st, 200, "HTTP swap claim must still succeed: {body}");

    // The claim commitment is a live note now: re-minting it over HTTP
    // refuses on both handlers, and the queued epoch entry still flushes.
    let (st, body) = http_post_json(&addr, "/v2/transfer", &payload_p);
    assert_eq!(st, 400, "HTTP transfer re-minting a live commitment must refuse: {body}");
    assert!(body.contains("duplicate note commitment"), "got: {body}");
    let (st, body) = http_post_json(&addr, "/v2/epoch/submit", &payload_p);
    assert_eq!(st, 400, "HTTP epoch submit re-minting a live commitment must refuse: {body}");
    assert!(body.contains("duplicate note commitment"), "got: {body}");
    {
        let mut st = server.state.lock().unwrap();
        assert_eq!(st.pending_epoch_txs.len(), 1);
        let (cp, _) = st.flush_epoch(None).expect("queued entry must still flush");
        assert_eq!(cp.epoch, 1);
        assert_eq!(st.notes.len(), 6, "4 initial + swap claim + flushed entry");
    }
    server.stop();
}
