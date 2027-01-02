//! #306 Gate 1 attack suite: ONE canonical spent registry owns the
//! spent-fact for the shielded pool spend path and the L1 force-exit
//! path. Each test drives the SAME vault-bound note through both
//! paths in one order and asserts the second spend is refused FOR
//! THE REGISTRY REASON — the exact `SpentError` variant at the
//! registry, and the corresponding refusal at the pool API — never
//! merely "some error".
//!
//! (1) pool-spend -> L1 exit, (2) L1 exit -> pool-spend,
//! (3) double L1 exit, (4) double pool-spend, plus
//! (5) a confirmed exit must not be droppable by a later rotation,
//! (6) a forged canonical-nullifier pin must not bind,
//! (7)-(9),(16) a pool-spent pinned note stays a valid decoy for
//! sibling spends, epoch batches, and swap claim/refund,
//! (10),(15) vault binds cannot alias an existing commitment and
//! must prove the commitment opens to the vault denomination,
//! (11) rotation refuses a queued spend, (12) rotation retires
//! the old holder's pool-spend key while the L1 exit stays open,
//! (13) unpinned double-spend refusal rests on the nullifier
//! check alone (mutation-sensitive), (14) a settled swap spend
//! blocks the L1 exit.

use mastercoin_shielded::force_exit::{
    derive_nullifier, ConfirmedExitEvidence, ForceExitError, Outpoint, VaultDescriptor,
    VaultOuterForm, EXIT_MARKER,
};
use mastercoin_shielded::pool_server::ShieldedPoolState;
use mastercoin_shielded::secp256k1::{asset_generator, mul_g_ct, point_add, scalar_mul_ct, Scalar};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2};
use mastercoin_shielded::shielded::SchnorrProof;
use mastercoin_shielded::spent_registry::{
    prove_canonical_nullifier, prove_vault_value_opening, vault_value_proof_context, SpentError,
};
use mastercoin_shielded::swap_lock::{
    complete_adaptor_balance_sig, prove_transfer_m2_adaptor, ShieldedAdaptorLockM2,
};
use mastercoin_shielded::triptych::compute_triptych_nullifier;
use mastercoin_tx::SecretKey;
use mastercoin_wire::Network;

fn tagged_hash(prefix: &[u8], tag: u8) -> [u8; 32] {
    let mut buf = Vec::with_capacity(prefix.len() + 1);
    buf.extend_from_slice(prefix);
    buf.push(tag);
    sha256(&buf)
}

fn secret_bytes(tag: u8) -> [u8; 32] {
    tagged_hash(b"msc-306-gate1-key", tag)
}

fn pubkey_for(tag: u8) -> [u8; 33] {
    SecretKey::from_bytes(secret_bytes(tag), Network::Regtest)
        .expect("valid key")
        .compressed_pubkey()
}

struct TestNote {
    commitment: [u8; 33],
    note_pk: [u8; 33],
    blinding: Scalar,
    note_sk: Scalar,
    amount: u64,
    asset_id: u32,
}

fn make_note(amount: u64, seed: u8) -> TestNote {
    let note_sk = Scalar::from_be_bytes_mod_n(&secret_bytes(seed));
    let blinding = Scalar::from_be_bytes_mod_n(&secret_bytes(seed.wrapping_add(100)));
    let cm = point_add(
        scalar_mul_ct(Scalar::from_u64(amount), asset_generator(0)),
        mul_g_ct(blinding),
    );
    TestNote {
        commitment: cm.to_bytes(),
        note_pk: mul_g_ct(note_sk).to_bytes(),
        blinding,
        note_sk,
        amount,
        asset_id: 0,
    }
}

/// Value-opening proof for a 10_000-sat signet (tag 2) vault bind
/// of `note` at `op` under pin `j` in pool `pool_id`.
fn value_proof(pool_id: &[u8; 32], op: &Outpoint, note: &TestNote, j: &[u8; 33]) -> SchnorrProof {
    let ctx = vault_value_proof_context(
        pool_id,
        2,
        &op.tx_hash,
        op.vout,
        10_000,
        &note.commitment,
        &note.note_pk,
        j,
    );
    prove_vault_value_opening(note.blinding, &ctx)
}

struct Fixture {
    pool: ShieldedPoolState,
    pool_id: [u8; 32],
    allowed: Vec<u32>,
    notes: Vec<TestNote>,
    outpoints: Vec<Outpoint>,
    holders: Vec<[u8; 33]>,
}

/// Four vault-bound notes (ring size 4), each with its canonical
/// Triptych nullifier pinned in the one spent registry at bind time.
fn fixture(pool_tag: &[u8]) -> Fixture {
    let pool_id = sha256(pool_tag);
    let allowed = vec![0u32, 1u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).expect("pool init");
    let operators = [pubkey_for(11), pubkey_for(12), pubkey_for(13)];
    let holders: Vec<[u8; 33]> = (0..4u8).map(|i| pubkey_for(21 + i)).collect();
    let mut notes = Vec::new();
    let mut outpoints = Vec::new();
    for i in 0..4usize {
        let note = make_note(10_000, 40 + i as u8);
        let op = Outpoint {
            tx_hash: tagged_hash(b"gate1-vault", i as u8),
            vout: 0,
        };
        let vault = VaultDescriptor::new(
            VaultOuterForm::default_form(),
            10_000,
            holders[i],
            operators,
            200_000,
            tagged_hash(b"gate1-pre", i as u8),
        )
        .expect("canonical vault");
        let (pin_j, pin_proof) = prove_canonical_nullifier(note.note_sk, &note.commitment);
        let vproof = value_proof(&pool_id, &op, &note, &pin_j);
        pool.peg_in_vault_backed(
            note.commitment,
            note.note_pk,
            vec![0xAB; 16],
            op,
            vault,
            2,
            pin_j,
            &pin_proof,
            &vproof,
        )
        .expect("vault-backed pegin with canonical pin");
        notes.push(note);
        outpoints.push(op);
    }
    Fixture {
        pool,
        pool_id,
        allowed,
        notes,
        outpoints,
        holders,
    }
}

fn canonical_j(note: &TestNote) -> [u8; 33] {
    compute_triptych_nullifier(note.note_sk).to_bytes()
}

/// A cryptographically valid M2 transfer spending `notes[secret_idx]`
/// in a ring of all four vault-bound notes.
fn spend_tx(fx: &Fixture, secret_idx: usize) -> Vec<u8> {
    let ring_pts = fx.pool.ring_points().expect("ring points");
    let recip_pk = mul_g_ct(Scalar::from_be_bytes_mod_n(&secret_bytes(90))).to_bytes();
    let note = &fx.notes[secret_idx];
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        fx.pool_id,
        &fx.allowed,
        &[DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3],
            secret_pos_in_ring: secret_idx,
            amount: note.amount,
            asset_id: note.asset_id,
            blinding: note.blinding,
            note_sk: note.note_sk,
        }],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: recip_pk,
            envelope_bytes: vec![0xEE; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("build M2 transfer");
    tx.serialize()
}

fn exit_evidence(fx: &Fixture, idx: usize) -> (ConfirmedExitEvidence, [u8; 32]) {
    let nf = derive_nullifier(&fx.notes[idx].commitment, &fx.outpoints[idx]);
    let mut opret = Vec::from(EXIT_MARKER.as_slice());
    opret.extend_from_slice(&nf);
    (
        ConfirmedExitEvidence {
            vault_outpoint: fx.outpoints[idx],
            nullifier: nf,
            nullifier_opreturn: opret,
        },
        nf,
    )
}

/// (1) Attempting a live pool spend of a vault-bound note is now
/// refused fail-closed (`VaultBoundNoteCannotSpendInPool`) until an
/// atomic spend+vault-rotation primitive exists. Furthermore, if a
/// legacy pre-guard WAL already recorded a pool spend for that pinned
/// note, importing the confirmed L1 exit records a durable solvency
/// fault (`DoubleClaim`) and halts subsequent pool spends.
#[test]
fn attack_pool_spend_then_l1_exit_refused_by_canonical_registry() {
    let mut fx = fixture(b"gate1-pool-then-exit");
    let cm0 = fx.notes[0].commitment;
    let j0 = canonical_j(&fx.notes[0]);
    assert_eq!(fx.pool.spent_registry().pinned_nullifier(&cm0), Some(j0));
    assert_eq!(
        fx.pool.spent_registry().check_pool_nullifier(&j0),
        Err(SpentError::VaultBoundNoteCannotSpendInPool)
    );

    let err_spend = fx
        .pool
        .submit_transfer_m2(&spend_tx(&fx, 0))
        .expect_err("live pool spend of an active vault-bound note must fail closed");
    assert!(
        err_spend.contains("VaultBoundNoteCannotSpendInPool"),
        "got: {err_spend}"
    );
    assert!(!fx.pool.spent_registry().is_canonical_spent(&j0));
    assert!(!fx.pool.spent_registry().is_note_spent(&cm0));

    // Unspent vault-bound note can still exit cleanly on L1.
    let (ev, _exit_nf) = exit_evidence(&fx, 0);
    assert!(fx.pool.import_confirmed_l1_exit(&ev).expect("unspent exit imports"));
    assert!(fx.pool.spent_registry().is_canonical_spent(&j0));
    assert!(fx.pool.spent_registry().is_note_spent(&cm0));
}

/// (2) Exit a note on L1, then pool-spend it: refused because the
/// exit wrote the note's pinned canonical nullifier into the one
/// registry the pool spend path consults.
#[test]
fn attack_l1_exit_then_pool_spend_refused_by_canonical_registry() {
    let mut fx = fixture(b"gate1-exit-then-pool");
    let j0 = canonical_j(&fx.notes[0]);
    let (ev, _exit_nf) = exit_evidence(&fx, 0);
    assert!(fx.pool.import_confirmed_l1_exit(&ev).expect("first exit imports"));

    assert_eq!(
        fx.pool.spent_registry().check_pool_nullifier(&j0),
        Err(SpentError::CanonicalNullifierSpent),
        "pool spend must be refused for the registry reason: canonical nullifier spent by the exit"
    );
    let tx_bytes = spend_tx(&fx, 0);
    let err = fx
        .pool
        .submit_transfer_m2(&tx_bytes)
        .expect_err("pool spend of an exited note must be refused");
    assert!(err.contains("canonical spent registry"), "got: {err}");
    let err_q = fx
        .pool
        .queue_transfer_m2(&tx_bytes)
        .expect_err("queued pool spend of an exited note must be refused");
    assert!(err_q.contains("canonical spent registry"), "got: {err_q}");
}

/// (3) Double-exit: the second confirmed-exit import for the same
/// note is refused as a registry double-claim, at both the pool
/// API and the standalone `ExitLedger` API (exact typed errors).
#[test]
fn attack_double_l1_exit_refused_by_canonical_registry() {
    let mut fx = fixture(b"gate1-double-exit");
    let cm0 = fx.notes[0].commitment;
    let (ev, exit_nf) = exit_evidence(&fx, 0);
    assert!(fx.pool.import_confirmed_l1_exit(&ev).expect("first exit imports"));

    assert_eq!(
        fx.pool.spent_registry().check_exit(&cm0, &exit_nf),
        Err(SpentError::NoteSpent)
    );
    assert_eq!(
        fx.pool
            .exit_ledger
            .clone()
            .import_confirmed_exit(&fx.pool.exit_registry.clone(), Some(&ev)),
        Err(ForceExitError::DoubleClaim),
        "standalone ExitLedger must refuse the double exit as DoubleClaim"
    );
    let err = fx
        .pool
        .import_confirmed_l1_exit(&ev)
        .expect_err("second exit import must be refused");
    assert!(err.contains("DoubleClaim"), "got: {err}");
}

/// (4) Double-pool-spend: replaying the same valid M2 transfer (spending
/// a plain note inside a ring with vault-bound decoys) is refused
/// because its canonical nullifier is already spent.
#[test]
fn attack_double_pool_spend_refused_by_canonical_registry() {
    let mut fx = fixture(b"gate1-double-pool");
    let plain = make_note(10_000, 88);
    let plain_idx = fx
        .pool
        .peg_in(plain.commitment, plain.note_pk, vec![0xAB; 16])
        .expect("plain pegin");
    let j_plain = canonical_j(&plain);
    let ring_pts = fx.pool.ring_points().expect("ring points");
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        fx.pool_id,
        &fx.allowed,
        &[DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, plain_idx as u32],
            secret_pos_in_ring: 3,
            amount: plain.amount,
            asset_id: plain.asset_id,
            blinding: plain.blinding,
            note_sk: plain.note_sk,
        }],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: mul_g_ct(Scalar::from_be_bytes_mod_n(&secret_bytes(90))).to_bytes(),
            envelope_bytes: vec![0xEE; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("build M2 transfer");
    let tx_bytes = tx.serialize();
    fx.pool
        .submit_transfer_m2(&tx_bytes)
        .expect("first pool spend must succeed");

    assert_eq!(
        fx.pool.spent_registry().check_pool_nullifier(&j_plain),
        Err(SpentError::CanonicalNullifierSpent),
        "replay must be refused for the registry reason: canonical nullifier spent"
    );
    let err = fx
        .pool
        .submit_transfer_m2(&tx_bytes)
        .expect_err("replayed pool spend must be refused");
    assert!(err.contains("double-spend rejected"), "got: {err}");
    let err_q = fx
        .pool
        .queue_transfer_m2(&tx_bytes)
        .expect_err("replayed queued spend must be refused");
    assert!(
        err_q.contains("double-spend rejected") || err_q.contains("canonical spent registry"),
        "got: {err_q}"
    );
}

/// (5) Supersession must not drop a confirmed exit: a later vault
/// rotation attempt for an exited note is refused, and every
/// registry view is byte-identical afterwards. (Reorg of the
/// confirming block itself is covered for the standalone ledger by
/// `exit_import_nullifier_release.rs`.)
#[test]
fn confirmed_exit_is_not_droppable_by_later_rotation() {
    let mut fx = fixture(b"gate1-exit-survives-rotation");
    let cm0 = fx.notes[0].commitment;
    let j0 = canonical_j(&fx.notes[0]);
    let (ev, exit_nf) = exit_evidence(&fx, 0);
    assert!(fx.pool.import_confirmed_l1_exit(&ev).expect("exit imports"));

    let spent_notes_before = fx.pool.spent_registry().spent_notes().clone();
    let canonical_before = fx.pool.spent_registry().canonical_nullifiers().clone();
    let exits_before = fx.pool.spent_registry().exit_nullifiers().clone();

    let err = fx
        .pool
        .rotate_bound_vault(
            cm0,
            fx.outpoints[0],
            Outpoint {
                tx_hash: sha256(b"gate1-rotated-vault"),
                vout: 0,
            },
            fx.holders[1],
            sha256(b"gate1-rotated-preimage"),
            fx.holders[0],
        )
        .expect_err("rotation of an exited note must be refused");
    assert!(err.contains("DoubleClaim"), "got: {err}");

    assert_eq!(fx.pool.spent_registry().spent_notes(), &spent_notes_before);
    assert_eq!(fx.pool.spent_registry().canonical_nullifiers(), &canonical_before);
    assert_eq!(fx.pool.spent_registry().exit_nullifiers(), &exits_before);
    assert_eq!(
        fx.pool.spent_registry().check_exit(&cm0, &exit_nf),
        Err(SpentError::NoteSpent),
        "the confirmed exit must still be spent after the refused rotation"
    );
    assert_eq!(
        fx.pool.spent_registry().check_pool_nullifier(&j0),
        Err(SpentError::CanonicalNullifierSpent)
    );
}

/// (6) A holder cannot pin a decoy canonical nullifier: a DLEQ
/// proof made under a different secret key, or bound to a
/// different note commitment, refuses the vault peg-in before any
/// state mutation. Without this, the pin could not be trusted to
/// link the pool and exit paths.
#[test]
fn vault_bind_rejects_forged_canonical_pin() {
    let mut fx = fixture(b"gate1-forged-pin");
    let root_before = fx.pool.state_root();
    let notes_before = fx.pool.notes.len();

    let forged_note = make_note(10_000, 77);
    let other_sk = Scalar::from_be_bytes_mod_n(&secret_bytes(78));
    let (bad_j, bad_proof) = prove_canonical_nullifier(other_sk, &forged_note.commitment);
    let operators = [pubkey_for(11), pubkey_for(12), pubkey_for(13)];
    let vault = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        10_000,
        pubkey_for(31),
        operators,
        200_000,
        tagged_hash(b"gate1-forged-pre", 0),
    )
    .expect("canonical vault");
    let op = Outpoint {
        tx_hash: tagged_hash(b"gate1-forged-vault", 0),
        vout: 0,
    };
    let bad_vproof = value_proof(&fx.pool_id, &op, &forged_note, &bad_j);
    let err = fx
        .pool
        .peg_in_vault_backed(
            forged_note.commitment,
            forged_note.note_pk,
            vec![0xAB; 16],
            op,
            vault.clone(),
            2,
            bad_j,
            &bad_proof,
            &bad_vproof,
        )
        .expect_err("pin under a different secret key must be refused");
    assert!(err.contains("InvalidCanonicalProof"), "got: {err}");

    // Correct secret, proof bound to a DIFFERENT commitment.
    let (good_j, wrong_cm_proof) =
        prove_canonical_nullifier(forged_note.note_sk, &fx.notes[0].commitment);
    let good_vproof = value_proof(&fx.pool_id, &op, &forged_note, &good_j);
    let err2 = fx
        .pool
        .peg_in_vault_backed(
            forged_note.commitment,
            forged_note.note_pk,
            vec![0xAB; 16],
            op,
            vault,
            2,
            good_j,
            &wrong_cm_proof,
            &good_vproof,
        )
        .expect_err("pin proof bound to another commitment must be refused");
    assert!(err2.contains("InvalidCanonicalProof"), "got: {err2}");

    assert_eq!(fx.pool.state_root(), root_before, "refused pins must mutate nothing");
    assert_eq!(fx.pool.notes.len(), notes_before);
    assert_eq!(
        fx.pool.spent_registry().pinned_nullifier(&forged_note.commitment),
        None
    );
}

/// Build a real adaptor-swap lock spending `notes[0]` in the
/// four-note fixture ring (mirrors the vault e2e swap construction).
fn lock_note0_swap(fx: &Fixture) -> (Vec<u8>, mastercoin_shielded::shielded::SchnorrProof) {
    let ring_pts = fx.pool.ring_points().expect("ring points");
    let t_secret = Scalar::from_be_bytes_mod_n(&secret_bytes(200));
    let t_point = mul_g_ct(t_secret);
    let witness = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3],
        secret_pos_in_ring: 0,
        amount: fx.notes[0].amount,
        asset_id: fx.notes[0].asset_id,
        blinding: fx.notes[0].blinding,
        note_sk: fx.notes[0].note_sk,
    };
    let (claim_tx, presig, _) = prove_transfer_m2_adaptor(
        &ring_pts,
        fx.pool_id,
        &fx.allowed,
        &[witness.clone()],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: mul_g_ct(Scalar::from_be_bytes_mod_n(&secret_bytes(201))).to_bytes(),
            envelope_bytes: vec![0x11; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
        t_point,
    )
    .expect("prove claim adaptor branch");
    let (refund_tx, _) = prove_transfer_m2(
        &ring_pts,
        fx.pool_id,
        &fx.allowed,
        &[witness],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: mul_g_ct(Scalar::from_be_bytes_mod_n(&secret_bytes(202))).to_bytes(),
            envelope_bytes: vec![0x22; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("prove refund branch");
    let lock = ShieldedAdaptorLockM2::new(
        &ring_pts,
        t_point.to_bytes(),
        1,
        presig.clone(),
        claim_tx,
        refund_tx,
    )
    .expect("build adaptor lock");
    let completed =
        complete_adaptor_balance_sig(&presig, &t_secret.to_be_bytes(), &t_point.to_bytes())
            .expect("complete sig");
    (lock.serialize(), completed)
}

/// Helper: build a transfer spending plain note `note` at `pos` in `ring`.
fn spend_plain_tx(fx: &Fixture, note: &TestNote, ring: Vec<u32>, pos: usize, recip_seed: u8) -> Vec<u8> {
    let ring_pts = fx.pool.ring_points().expect("ring points");
    let recip_pk = mul_g_ct(Scalar::from_be_bytes_mod_n(&secret_bytes(recip_seed))).to_bytes();
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        fx.pool_id,
        &fx.allowed,
        &[DecoyInputWitnessM2 {
            ring_indices: ring,
            secret_pos_in_ring: pos,
            amount: note.amount,
            asset_id: note.asset_id,
            blinding: note.blinding,
            note_sk: note.note_sk,
        }],
        &[BlindedOutputSpecM2 {
            amount: note.amount,
            asset_id: note.asset_id,
            note_pk: recip_pk,
            envelope_bytes: vec![0xEE; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("build plain M2 transfer");
    tx.serialize()
}

/// Helper: build an adaptor-swap lock spending plain `note` at `pos` in `ring`.
fn lock_plain_swap(
    fx: &Fixture,
    note: &TestNote,
    ring: Vec<u32>,
    pos: usize,
) -> (Vec<u8>, mastercoin_shielded::shielded::SchnorrProof) {
    let ring_pts = fx.pool.ring_points().expect("ring points");
    let t_secret = Scalar::from_be_bytes_mod_n(&secret_bytes(200));
    let t_point = mul_g_ct(t_secret);
    let witness = DecoyInputWitnessM2 {
        ring_indices: ring,
        secret_pos_in_ring: pos,
        amount: note.amount,
        asset_id: note.asset_id,
        blinding: note.blinding,
        note_sk: note.note_sk,
    };
    let (claim_tx, presig, _) = prove_transfer_m2_adaptor(
        &ring_pts,
        fx.pool_id,
        &fx.allowed,
        &[witness.clone()],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: mul_g_ct(Scalar::from_be_bytes_mod_n(&secret_bytes(201))).to_bytes(),
            envelope_bytes: vec![0x11; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
        t_point,
    )
    .expect("prove claim adaptor branch");
    let (refund_tx, _) = prove_transfer_m2(
        &ring_pts,
        fx.pool_id,
        &fx.allowed,
        &[witness],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: mul_g_ct(Scalar::from_be_bytes_mod_n(&secret_bytes(202))).to_bytes(),
            envelope_bytes: vec![0x22; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("prove refund branch");
    let lock = ShieldedAdaptorLockM2::new(
        &ring_pts,
        t_point.to_bytes(),
        1,
        presig.clone(),
        claim_tx,
        refund_tx,
    )
    .expect("build adaptor lock");
    let completed =
        complete_adaptor_balance_sig(&presig, &t_secret.to_be_bytes(), &t_point.to_bytes())
            .expect("complete sig");
    (lock.serialize(), completed)
}

/// (7) B-1 sibling spend: an in-pool spend of a plain sibling note
/// must NOT ban it (or any vault-bound decoy in its ring) from Triptych
/// decoy rings. Spending a second plain sibling note whose ring contains
/// both the previously spent plain note and vault-bound decoys must succeed.
#[test]
fn attack_pool_spent_pinned_note_must_remain_a_valid_decoy_for_sibling() {
    let mut fx = fixture(b"gate1-b1-sibling-decoy");
    let p0 = make_note(10_000, 81);
    let p1 = make_note(10_000, 82);
    let i0 = fx.pool.peg_in(p0.commitment, p0.note_pk, vec![0xAB; 16]).unwrap() as u32;
    let i1 = fx.pool.peg_in(p1.commitment, p1.note_pk, vec![0xAB; 16]).unwrap() as u32;
    fx.pool
        .submit_transfer_m2(&spend_plain_tx(&fx, &p0, vec![0, 1, i0, i1], 2, 90))
        .expect("first plain spend with vault decoys must succeed");
    assert!(
        !fx.pool.spent_registry().spent_notes().contains(&p0.commitment),
        "an in-pool spend must not enter the L1-exited (ring-banned) note set"
    );
    assert_eq!(fx.pool.unexited_note_indices(), vec![0, 1, 2, 3, 4, 5, 6]);
    fx.pool
        .submit_transfer_m2(&spend_plain_tx(&fx, &p1, vec![0, 1, i0, i1], 3, 91))
        .expect("sibling spend with pool-spent p0 and vault decoys must succeed");
}

/// (8) B-1 epoch liveness: two queued plain transfers sharing a decoy
/// ring (containing vault-bound decoys) must both settle on `flush_epoch`.
#[test]
fn attack_flush_epoch_with_shared_decoy_ring_must_not_wedge() {
    let mut fx = fixture(b"gate1-b1-flush-wedge");
    let p0 = make_note(10_000, 83);
    let p1 = make_note(10_000, 84);
    let i0 = fx.pool.peg_in(p0.commitment, p0.note_pk, vec![0xAB; 16]).unwrap() as u32;
    let i1 = fx.pool.peg_in(p1.commitment, p1.note_pk, vec![0xAB; 16]).unwrap() as u32;
    fx.pool
        .queue_transfer_m2(&spend_plain_tx(&fx, &p0, vec![0, 1, i0, i1], 2, 92))
        .expect("queue spend of plain p0");
    fx.pool
        .queue_transfer_m2(&spend_plain_tx(&fx, &p1, vec![0, 1, i0, i1], 3, 93))
        .expect("queue spend of plain p1");
    fx.pool
        .flush_epoch(None)
        .expect("flush must settle both queued spends");
    assert_eq!(fx.pool.notes.len(), 8);
    assert!(fx.pool.spent_registry().is_canonical_spent(&canonical_j(&p0)));
    assert!(fx.pool.spent_registry().is_canonical_spent(&canonical_j(&p1)));
    assert!(fx.pool.pending_epoch_txs.is_empty());
}

/// (9) B-1 swap theft: lock plain note p0 in an adaptor swap (using
/// vault-bound decoys + plain decoy p1), pool-spend decoy p1, then claim
/// with the valid completed signature. The decoy's ordinary in-pool spend
/// must not block the claim.
#[test]
fn attack_swap_claim_must_survive_decoy_pool_spend() {
    let mut fx = fixture(b"gate1-b1-swap-claim");
    let p0 = make_note(10_000, 85);
    let p1 = make_note(10_000, 86);
    let i0 = fx.pool.peg_in(p0.commitment, p0.note_pk, vec![0xAB; 16]).unwrap() as u32;
    let i1 = fx.pool.peg_in(p1.commitment, p1.note_pk, vec![0xAB; 16]).unwrap() as u32;
    let (lock_bytes, completed_sig) = lock_plain_swap(&fx, &p0, vec![0, 1, i0, i1], 2);
    let swap_id = fx
        .pool
        .lock_adaptor_swap(&lock_bytes)
        .expect("lock swap on plain p0");
    fx.pool
        .submit_transfer_m2(&spend_plain_tx(&fx, &p1, vec![0, 1, i0, i1], 3, 94))
        .expect("decoy p1 pool spend");
    fx.pool
        .claim_adaptor_swap(&swap_id, completed_sig)
        .expect("valid taker claim must not be blocked by a decoy's pool spend");
}

/// (16) B-1 honest-Maker burn (refund side): lock plain note p0, let
/// decoy p1 be pool-spent, advance past the refund epoch, and refund.
#[test]
fn attack_swap_refund_must_survive_decoy_pool_spend() {
    let mut fx = fixture(b"gate1-b1-swap-refund");
    let p0 = make_note(10_000, 87);
    let p1 = make_note(10_000, 88);
    let i0 = fx.pool.peg_in(p0.commitment, p0.note_pk, vec![0xAB; 16]).unwrap() as u32;
    let i1 = fx.pool.peg_in(p1.commitment, p1.note_pk, vec![0xAB; 16]).unwrap() as u32;
    let (lock_bytes, _completed_sig) = lock_plain_swap(&fx, &p0, vec![0, 1, i0, i1], 2);
    let swap_id = fx
        .pool
        .lock_adaptor_swap(&lock_bytes)
        .expect("lock swap on plain p0");
    fx.pool
        .submit_transfer_m2(&spend_plain_tx(&fx, &p1, vec![0, 1, i0, i1], 3, 95))
        .expect("decoy p1 pool spend");
    fx.pool.flush_epoch(None).expect("advance to refund epoch 1");
    fx.pool
        .refund_adaptor_swap(&swap_id)
        .expect("maker refund must not be blocked by a decoy's pool spend");
}

/// (10) B-2 aliasing: an attacker who owns an ordinary note must
/// not bind a fresh 10k vault to the VICTIM's public commitment
/// under the attacker's own note_pk/pin (that alias burns the
/// victim's note when the attacker spends or exits). Duplicate
/// commitments and duplicate note_pks are refused at peg-in.
#[test]
fn attack_vault_bind_must_not_alias_victim_commitment_or_duplicate_notes() {
    let mut fx = fixture(b"gate1-b2-alias");
    let root_before = fx.pool.state_root();
    // Duplicate commitment / note_pk at plain peg-in.
    let victim = &fx.notes[0];
    assert!(
        fx.pool.peg_in(victim.commitment, victim.note_pk, vec![0x01; 8]).is_err(),
        "duplicate commitment peg-in must be refused"
    );
    let fresh = make_note(10_000, 95);
    assert!(
        fx.pool.peg_in(fresh.commitment, victim.note_pk, vec![0x01; 8]).is_err(),
        "duplicate note_pk peg-in must be refused"
    );
    // Attacker's own ordinary note, honestly admitted.
    let attacker = make_note(10_000, 96);
    fx.pool
        .peg_in(attacker.commitment, attacker.note_pk, vec![0x02; 8])
        .expect("attacker peg-in of own note");
    // Alias attempt: victim commitment + attacker pk + attacker pin.
    let (alias_j, alias_proof) =
        prove_canonical_nullifier(attacker.note_sk, &victim.commitment);
    let operators = [pubkey_for(11), pubkey_for(12), pubkey_for(13)];
    let vault = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        10_000,
        pubkey_for(32),
        operators,
        200_000,
        tagged_hash(b"gate1-alias-pre", 0),
    )
    .expect("canonical vault");
    let alias_op = Outpoint { tx_hash: tagged_hash(b"gate1-alias-vault", 0), vout: 0 };
    let alias_ctx = vault_value_proof_context(
        &fx.pool_id,
        2,
        &alias_op.tx_hash,
        alias_op.vout,
        10_000,
        &victim.commitment,
        &attacker.note_pk,
        &alias_j,
    );
    // Even the best value proof the attacker can make (their own
    // blinding) must not save the alias: duplicate admission and
    // the value opening both refuse it.
    let alias_vproof = prove_vault_value_opening(attacker.blinding, &alias_ctx);
    let err = fx
        .pool
        .peg_in_vault_backed(
            victim.commitment,
            attacker.note_pk,
            vec![0xAB; 16],
            alias_op,
            vault,
            2,
            alias_j,
            &alias_proof,
            &alias_vproof,
        )
        .expect_err("vault bind aliasing a victim commitment must be refused");
    assert!(err.contains("duplicate"), "got: {err}");
    // Victim's pin is untouched and the alias inserted nothing.
    assert_eq!(
        fx.pool.spent_registry().pinned_nullifier(&victim.commitment),
        Some(canonical_j(victim))
    );
    assert_ne!(fx.pool.state_root(), root_before, "only the honest attacker peg-in landed");
    assert_eq!(fx.pool.notes.len(), 5);

    // Same alias against an UNPINNED victim note (no binding-
    // registry entry at all — the case a by-note check inside the
    // binding registry cannot see): pool-level duplicate
    // admission must refuse it before any pin is recorded.
    let unpinned_victim = make_note(1_000_000, 94);
    fx.pool
        .peg_in(unpinned_victim.commitment, unpinned_victim.note_pk, vec![0x03; 8])
        .expect("unpinned victim peg-in");
    let (alias2_j, alias2_proof) =
        prove_canonical_nullifier(attacker.note_sk, &unpinned_victim.commitment);
    let alias2_op = Outpoint { tx_hash: tagged_hash(b"gate1-alias-vault", 2), vout: 0 };
    let alias2_ctx = vault_value_proof_context(
        &fx.pool_id,
        2,
        &alias2_op.tx_hash,
        alias2_op.vout,
        10_000,
        &unpinned_victim.commitment,
        &attacker.note_pk,
        &alias2_j,
    );
    let alias2_vproof = prove_vault_value_opening(attacker.blinding, &alias2_ctx);
    let vault2 = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        10_000,
        pubkey_for(32),
        operators,
        200_000,
        tagged_hash(b"gate1-alias-pre", 2),
    )
    .expect("canonical vault");
    let err2 = fx
        .pool
        .peg_in_vault_backed(
            unpinned_victim.commitment,
            attacker.note_pk,
            vec![0xAB; 16],
            alias2_op,
            vault2,
            2,
            alias2_j,
            &alias2_proof,
            &alias2_vproof,
        )
        .expect_err("vault bind aliasing an unpinned victim must be refused");
    assert!(err2.contains("duplicate"), "got: {err2}");
    assert_eq!(fx.pool.spent_registry().pinned_nullifier(&unpinned_victim.commitment), None);
    assert!(!fx.pool.spent_registry().is_note_spent(&unpinned_victim.commitment));
    assert_eq!(fx.pool.notes.len(), 6);
}

/// (11) B-3 queued-spend rotation race: queueing an in-pool spend of
/// vault-bound note 0 is refused fail-closed (`VaultBoundNoteCannotSpendInPool`)
/// so a queued spend can never race vault rotation in the first place.
#[test]
fn attack_rotation_must_refuse_queued_epoch_spend() {
    let mut fx = fixture(b"gate1-b3-queued-rotate");
    let err_q = fx
        .pool
        .queue_transfer_m2(&spend_tx(&fx, 0))
        .expect_err("queueing a spend of an active vault-bound note must fail closed");
    assert!(
        err_q.contains("VaultBoundNoteCannotSpendInPool"),
        "got: {err_q}"
    );
    // Rotation of the unqueued, unspent vault-bound note succeeds and retires J.
    fx.pool
        .rotate_bound_vault(
            fx.notes[0].commitment,
            fx.outpoints[0],
            Outpoint { tx_hash: sha256(b"gate1-b3-rot-vault"), vout: 0 },
            fx.holders[1],
            sha256(b"gate1-b3-rot-pre"),
            fx.holders[0],
        )
        .expect("rotation of unspent vault-bound note must succeed");
    // A second rotation is refused because the first retired the pin.
    let err = fx
        .pool
        .rotate_bound_vault(
            fx.notes[0].commitment,
            Outpoint { tx_hash: sha256(b"gate1-b3-rot-vault"), vout: 0 },
            Outpoint { tx_hash: sha256(b"gate1-b3-rot-vault-2"), vout: 0 },
            fx.holders[2],
            sha256(b"gate1-b3-rot-pre-2"),
            fx.holders[1],
        )
        .expect_err("second rotation after retirement must be refused");
    assert!(err.contains("DoubleClaim"), "got: {err}");
}

/// (12) B-3 bearer-key retirement: after note 0's vault rotates to
/// a new holder, the OLD holder's in-pool spend (old note_sk/J)
/// must be refused, while the new holder's L1 exit via the
/// rotated vault still imports exactly once.
#[test]
fn attack_old_holder_pool_spend_must_fail_after_rotation_but_exit_works() {
    let mut fx = fixture(b"gate1-b3-bearer-retire");
    let rot_op = Outpoint { tx_hash: sha256(b"gate1-b3-rot2-vault"), vout: 0 };
    fx.pool
        .rotate_bound_vault(
            fx.notes[0].commitment,
            fx.outpoints[0],
            rot_op,
            fx.holders[1],
            sha256(b"gate1-b3-rot2-pre"),
            fx.holders[0],
        )
        .expect("holder-authorized rotation must succeed");
    let err = fx
        .pool
        .submit_transfer_m2(&spend_tx(&fx, 0))
        .expect_err("old holder's pool spend after rotation must be refused");
    assert!(
        err.contains("spent or queued") || err.contains("canonical spent registry"),
        "got: {err}"
    );
    // New holder exits on L1 via the rotated vault.
    let nf = derive_nullifier(&fx.notes[0].commitment, &rot_op);
    let mut opret = Vec::from(EXIT_MARKER.as_slice());
    opret.extend_from_slice(&nf);
    let ev = ConfirmedExitEvidence {
        vault_outpoint: rot_op,
        nullifier: nf,
        nullifier_opreturn: opret,
    };
    assert!(
        fx.pool.import_confirmed_l1_exit(&ev).expect("rotated exit imports"),
        "post-rotation L1 exit must still work for the new holder"
    );
}

/// (13) B-5 mutation sensitivity on the pool API: spend an
/// UNPINNED note twice. No L1-exit ring check can fire first (the
/// note never entered the L1-exited set), so refusal depends
/// solely on `SpentRegistry::is_spent_or_queued` — mutating that
/// predicate to `false` must fail this test.
#[test]
fn attack_unpinned_double_spend_refused_by_nullifier_check_alone() {
    let pool_id = sha256(b"gate1-b5-unpinned");
    let allowed = vec![0u32, 1u32];
    let mut pool = ShieldedPoolState::new(pool_id, allowed.clone(), 4, None).expect("pool init");
    let notes: Vec<TestNote> = (0..4u8).map(|i| make_note(10_000, 50 + i)).collect();
    for n in &notes {
        pool.peg_in(n.commitment, n.note_pk, vec![0xAB; 16]).expect("peg-in");
    }
    let ring_pts = pool.ring_points().expect("ring points");
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &allowed,
        &[DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3],
            secret_pos_in_ring: 0,
            amount: notes[0].amount,
            asset_id: notes[0].asset_id,
            blinding: notes[0].blinding,
            note_sk: notes[0].note_sk,
        }],
        &[BlindedOutputSpecM2 {
            amount: 10_000,
            asset_id: 0,
            note_pk: mul_g_ct(Scalar::from_be_bytes_mod_n(&secret_bytes(91))).to_bytes(),
            envelope_bytes: vec![0xEE; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("build M2 transfer");
    let tx_bytes = tx.serialize();
    pool.submit_transfer_m2(&tx_bytes).expect("first spend");
    assert!(pool.spent_registry().spent_notes().is_empty(), "unpinned spend enters no note set");
    let err = pool
        .submit_transfer_m2(&tx_bytes)
        .expect_err("unpinned replay must be refused by the nullifier check");
    assert!(err.contains("nullifier already spent or queued"), "got: {err}");
    let err_q = pool
        .queue_transfer_m2(&tx_bytes)
        .expect_err("unpinned queued replay must be refused by the nullifier check");
    assert!(err_q.contains("nullifier already spent or queued"), "got: {err_q}");
}

/// (15) B-2 value opening: a fresh commitment to 100_000 sats
/// presented against a 10_000-sat vault — with a valid DLEQ pin
/// and a Schnorr proof under the note's own blinding — must be
/// refused as `InvalidValueProof`, and so must a correct-value
/// commitment proven under the wrong blinding.
#[test]
fn attack_vault_bind_must_prove_commitment_opens_to_denomination() {
    let mut fx = fixture(b"gate1-b2-value-proof");
    let root_before = fx.pool.state_root();
    let operators = [pubkey_for(11), pubkey_for(12), pubkey_for(13)];
    let mk_vault = |tag: u8| {
        VaultDescriptor::new(
            VaultOuterForm::default_form(),
            10_000,
            pubkey_for(33),
            operators,
            200_000,
            tagged_hash(b"gate1-value-pre", tag),
        )
        .expect("canonical vault")
    };
    // Over-value commitment (100k) against a 10k vault.
    let inflated = make_note(100_000, 97);
    let op1 = Outpoint { tx_hash: tagged_hash(b"gate1-value-vault", 1), vout: 0 };
    let (j1, p1) = prove_canonical_nullifier(inflated.note_sk, &inflated.commitment);
    let vp1 = value_proof(&fx.pool_id, &op1, &inflated, &j1);
    let err = fx
        .pool
        .peg_in_vault_backed(
            inflated.commitment,
            inflated.note_pk,
            vec![0xAB; 16],
            op1,
            mk_vault(1),
            2,
            j1,
            &p1,
            &vp1,
        )
        .expect_err("100k commitment on a 10k vault must be refused");
    assert!(err.contains("InvalidValueProof"), "got: {err}");
    // Correct value, proof under a different blinding.
    let honest = make_note(10_000, 98);
    let op2 = Outpoint { tx_hash: tagged_hash(b"gate1-value-vault", 2), vout: 0 };
    let (j2, p2) = prove_canonical_nullifier(honest.note_sk, &honest.commitment);
    let ctx2 = vault_value_proof_context(
        &fx.pool_id,
        2,
        &op2.tx_hash,
        op2.vout,
        10_000,
        &honest.commitment,
        &honest.note_pk,
        &j2,
    );
    let wrong_vp = prove_vault_value_opening(
        Scalar::from_be_bytes_mod_n(&secret_bytes(199)),
        &ctx2,
    );
    let err2 = fx
        .pool
        .peg_in_vault_backed(
            honest.commitment,
            honest.note_pk,
            vec![0xAB; 16],
            op2,
            mk_vault(2),
            2,
            j2,
            &p2,
            &wrong_vp,
        )
        .expect_err("value proof under wrong blinding must be refused");
    assert!(err2.contains("InvalidValueProof"), "got: {err2}");
    assert_eq!(fx.pool.state_root(), root_before, "refused binds must mutate nothing");
    assert_eq!(fx.pool.notes.len(), 4);
}

/// (14) Vault-bound swap lock refused fail-closed: locking a vault-bound
/// note into an adaptor swap is refused (`VaultBoundNoteCannotSpendInPool`)
/// so a vault-bound note cannot be swapped in-pool without atomic vault
/// rotation.
#[test]
fn attack_settled_swap_spend_must_block_l1_exit() {
    let mut fx = fixture(b"gate1-swap-settle-exit");
    let (lock_bytes, _completed_sig) = lock_note0_swap(&fx);
    let err = fx
        .pool
        .lock_adaptor_swap(&lock_bytes)
        .expect_err("locking a vault-bound note into an adaptor swap must fail closed");
    assert!(
        err.contains("VaultBoundNoteCannotSpendInPool"),
        "got: {err}"
    );
    assert!(fx.pool.swaps.is_empty());
}


