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
//! (6) a forged canonical-nullifier pin must not bind.

use mastercoin_shielded::force_exit::{
    derive_nullifier, ConfirmedExitEvidence, ForceExitError, Outpoint, VaultDescriptor,
    VaultOuterForm, EXIT_MARKER,
};
use mastercoin_shielded::pool_server::ShieldedPoolState;
use mastercoin_shielded::secp256k1::{asset_generator, mul_g_ct, point_add, scalar_mul_ct, Scalar};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2};
use mastercoin_shielded::spent_registry::{prove_canonical_nullifier, SpentError};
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
        pool.peg_in_vault_backed(
            note.commitment,
            note.note_pk,
            vec![0xAB; 16],
            op,
            vault,
            2,
            pin_j,
            &pin_proof,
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

/// (1) Pool-spend a note, then exit it on L1: refused because the
/// canonical registry already spent the note. This direction was
/// open before Gate 1 (the pool's Triptych set and the exit
/// ledger's pair-derived set shared no writer or nullifier).
#[test]
fn attack_pool_spend_then_l1_exit_refused_by_canonical_registry() {
    let mut fx = fixture(b"gate1-pool-then-exit");
    let cm0 = fx.notes[0].commitment;
    let j0 = canonical_j(&fx.notes[0]);
    assert_eq!(fx.pool.spent_registry().pinned_nullifier(&cm0), Some(j0));

    fx.pool
        .submit_transfer_m2(&spend_tx(&fx, 0))
        .expect("first pool spend must succeed");
    assert!(fx.pool.spent_registry().is_canonical_spent(&j0));
    assert!(
        fx.pool.spent_registry().is_note_spent(&cm0),
        "pool spend of a pinned note must mark it spent in the one registry"
    );

    let (ev, exit_nf) = exit_evidence(&fx, 0);
    assert_eq!(
        fx.pool.spent_registry().check_exit(&cm0, &exit_nf),
        Err(SpentError::NoteSpent),
        "exit must be refused for the registry reason: note already spent"
    );
    let err = fx
        .pool
        .import_confirmed_l1_exit(&ev)
        .expect_err("L1 exit of a pool-spent note must be refused");
    assert!(err.contains("DoubleClaim"), "got: {err}");
    assert!(
        !fx.pool.spent_registry().is_exit_nullifier_spent(&exit_nf),
        "a refused exit import must spend nothing"
    );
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

/// (4) Double-pool-spend: replaying the same valid M2 transfer is
/// refused because its canonical nullifier is already spent.
#[test]
fn attack_double_pool_spend_refused_by_canonical_registry() {
    let mut fx = fixture(b"gate1-double-pool");
    let j0 = canonical_j(&fx.notes[0]);
    let tx_bytes = spend_tx(&fx, 0);
    fx.pool
        .submit_transfer_m2(&tx_bytes)
        .expect("first pool spend must succeed");

    assert_eq!(
        fx.pool.spent_registry().check_pool_nullifier(&j0),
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
    assert!(err_q.contains("double-spend rejected") || err_q.contains("canonical spent registry"), "got: {err_q}");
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
        )
        .expect_err("pin under a different secret key must be refused");
    assert!(err.contains("InvalidCanonicalProof"), "got: {err}");

    // Correct secret, proof bound to a DIFFERENT commitment.
    let (good_j, wrong_cm_proof) =
        prove_canonical_nullifier(forged_note.note_sk, &fx.notes[0].commitment);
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


