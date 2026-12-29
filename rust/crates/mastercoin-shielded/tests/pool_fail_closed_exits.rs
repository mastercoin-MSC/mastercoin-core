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
    pool.peg_in_vault_backed(note.commitment, note.note_pk, vec![0xAB; 16], op, vault, 2)
        .unwrap();
    op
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

#[test]
fn mixed_pool_plain_ring_succeeds_and_vault_decoy_at_last_pos_and_second_input_refused() {
    // Mutation-killing layout: 4 plain notes (0..3) + 1 vault-bound note (4)
    // in ONE pool with a non-empty exit registry. A check degraded to
    // `leaf_count() > 0`, to ring position 0 only, or to input 0 only must
    // fail this test.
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

    let root_before = pool.state_root();
    let err = pool
        .submit_transfer_m2(&decoy_tx.serialize())
        .expect_err("vault decoy at ring position 3 must be refused");
    assert!(err.contains("vault-bound"), "got: {err}");
    assert!(err.contains("ring member 4"), "got: {err}");
    let err = pool
        .queue_transfer_m2(&decoy_tx.serialize())
        .expect_err("vault decoy at ring position 3 must be refused (queued)");
    assert!(err.contains("vault-bound"), "got: {err}");
    let err = pool
        .submit_transfer_m2(&second_input_tx.serialize())
        .expect_err("vault member in inputs[1] must be refused");
    assert!(err.contains("vault-bound"), "got: {err}");
    assert!(err.contains("input 1"), "got: {err}");
    assert_eq!(pool.state_root(), root_before);
    assert_eq!(pool.notes.len(), 5);
    assert!(pool.pending_epoch_txs.is_empty());

    // The plain-only spend still commits despite leaf_count() > 0.
    pool.submit_transfer_m2(&plain_tx.serialize())
        .expect("plain-only ring in mixed pool must succeed");
    assert_eq!(pool.notes.len(), 6);
}

#[test]
fn adaptor_swap_vault_bound_refused_on_lock_http_claim_and_refund() {
    // B-1 attack: self-swap a vault-bound note, claim/refund into an
    // unbound successor, then force-exit the L1 vault for 2x value.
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

    let root_before = pool.state_root();
    let err = pool
        .lock_adaptor_swap(&lock_bytes)
        .expect_err("vault-bound swap lock must be refused (Rust API)");
    assert!(err.contains("vault-bound"), "got: {err}");
    assert!(pool.swaps.is_empty());
    assert_eq!(pool.state_root(), root_before);
    assert_eq!(pool.notes.len(), 4);

    // The identical lock is valid in a plain twin pool; transplant its
    // Locked record to prove claim/refund also refuse vault-bound rings.
    let mut twin = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).unwrap();
    for note in &notes {
        twin.peg_in(note.commitment, note.note_pk, vec![0xAB; 16]).unwrap();
    }
    let swap_id = twin
        .lock_adaptor_swap(&lock_bytes)
        .expect("same lock must succeed against plain notes");
    let record = twin.swaps.get(&swap_id).cloned().unwrap();
    pool.swaps.insert(swap_id, record);
    let err = pool
        .claim_adaptor_swap(&swap_id, completed_sig)
        .expect_err("vault-bound swap claim must be refused");
    assert!(err.contains("vault-bound"), "got: {err}");
    assert_eq!(pool.notes.len(), 4, "refused claim must mint nothing");
    pool.epoch = 1;
    let err = pool
        .refund_adaptor_swap(&swap_id)
        .expect_err("vault-bound swap refund must be refused");
    assert!(err.contains("vault-bound"), "got: {err}");
    assert_eq!(pool.notes.len(), 4, "refused refund must mint nothing");
    pool.swaps.clear();
    pool.epoch = 0;

    let mut server = ShieldedPoolServer::start_with_policy(
        "127.0.0.1:0",
        pool,
        [0x55u8; 32],
        None,
        EpochFlushPolicy::default(),
    )
    .expect("start pool server");
    let addr = server.bind_addr.clone();
    let payload = format!(r#"{{"lock_hex":"{}"}}"#, hex::encode(&lock_bytes));
    let (st, body) = http_post_json(&addr, "/v2/swap/lock", &payload);
    assert_eq!(st, 400, "HTTP swap lock must refuse vault-bound ring: {body}");
    assert!(body.contains("vault-bound"), "got: {body}");
    {
        let st = server.state.lock().unwrap();
        assert!(st.swaps.is_empty(), "refused HTTP lock must not be stored");
        assert_eq!(st.notes.len(), 4);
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
fn flush_epoch_refuses_poisoned_pending_entry_without_mutating_state() {
    // A forbidden entry that somehow reaches pending_epoch_txs (queued
    // before the gate existed) must fail the flush closed and atomically.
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
    let root_before = pool.state_root();
    let err = match pool.flush_epoch(None) {
        Ok(_) => panic!("flush of vault-bound pending entry must be refused"),
        Err(e) => e,
    };
    assert!(err.contains("vault-bound"), "got: {err}");
    assert_eq!(pool.epoch, 0);
    assert_eq!(pool.notes.len(), 4);
    assert_eq!(pool.state_root(), root_before);
    assert_eq!(pool.pending_epoch_txs.len(), 1, "entry retained, not silently dropped");
}

#[test]
fn wal_replay_refuses_vault_bound_transfer_epoch_swap_and_public_exit() {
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
    let mut epoch_rec = vec![WAL_REC_EPOCH];
    epoch_rec.extend_from_slice(&1u32.to_be_bytes());
    epoch_rec.extend_from_slice(&[0u8; 32]);
    epoch_rec.extend_from_slice(&1u32.to_be_bytes());
    epoch_rec.extend_from_slice(&(vault_tx_bytes.len() as u32).to_be_bytes());
    epoch_rec.extend_from_slice(&vault_tx_bytes);
    epoch_rec.extend_from_slice(&0u16.to_be_bytes());

    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "transfer",
            [&[WAL_REC_TRANSFER_M2][..], &vault_tx_bytes].concat(),
            "vault-bound",
        ),
        (
            "public-exit",
            [&[WAL_REC_TRANSFER_M2][..], &exit_tx.serialize()].concat(),
            "public exit",
        ),
        (
            "swap-lock",
            [&[WAL_REC_SWAP_LOCK][..], &lock.serialize()].concat(),
            "vault-bound",
        ),
        ("epoch", epoch_rec, "vault-bound"),
    ];
    for (label, bad_rec, needle) in cases {
        let path = tmp.join(format!("{label}.wal"));
        std::fs::write(&path, &base_bytes).unwrap();
        append_wal_record(&path, &bad_rec).unwrap();
        let err = ShieldedPoolState::replay_from_wal(pool_id, allowed.clone(), 4, &path)
            .err()
            .unwrap_or_else(|| panic!("WAL case '{label}' must fail closed on replay"));
        assert!(err.contains(needle), "case '{label}': got: {err}");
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
    assert!(pool.queue_transfer_m2(&legacy_tx.serialize()).is_err());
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
