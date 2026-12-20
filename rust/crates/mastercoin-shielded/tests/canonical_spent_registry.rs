//! Canonical spent-registry attack tests (#306, plan sections 5.1
//! and 6 Job 1 — the smallest first mergeable slice).
//!
//! History: this file was written BEFORE the fix against the
//! pre-registry pool, using only `ExitLedger::import_confirmed_exit`
//! + `submit_transfer_m2`. On that code the pool never consulted
//! `ExitLedger`, so Direction A below demonstrated the missing
//! refusal (the in-pool spend of an L1-exited note succeeded). The
//! harness CAN express the attack in-process — no live `omnicored`
//! needed — because `BindingRegistry::bind` accepts the pool note's
//! own Pedersen commitment, making the pair-nullifier, the key
//! image and the pool note all name the same note.
//!
//! With slice 1 landed the same sequences must be REFUSED:
//! - Direction A: L1 exit first -> in-pool spend refused (submit
//!   AND queue), pool state unchanged by the refusals.
//! - Direction B (mirror): in-pool spend first -> L1 exit import
//!   refused, and the refusal mutates neither registry nor ledger.
//! - Slice-1 registration negatives (the only rotation-adjacent
//!   variants Job 1 can express; DB-1 reserve/confirm/abort and
//!   stale-generation rotation are Job 4, plan sections 5.2-5.5):
//!   a spent lineage/token can never be (re-)registered, and an
//!   ordinary UNBOUND note still spends normally (plan 2.8) but
//!   its spent key image can never be bound retroactively.
//!
//! Mutation check (security rule B.12): deleting the
//! `is_key_image_spent_or_reserved` registry check in
//! `queue_transfer_m2`/`apply_transfer_m2_inner`, or the
//! `check_l1_exit_unspent` pre-check in `import_confirmed_l1_exit`,
//! makes Direction A / Direction B respectively fail.

use mastercoin_shielded::force_exit::{
    derive_nullifier, BindingRegistry, ConfirmedExitEvidence, ExitLedger, Outpoint,
    EXIT_MARKER,
};
use mastercoin_shielded::pool_server::{
    key_image_link_token, LineageState, ShieldedPoolState, SpentHow,
};
use mastercoin_shielded::secp256k1::{mul_g_ct, pedersen_commit_asset, Scalar};
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::triptych::compute_triptych_nullifier;

const POOL_ID: [u8; 32] = [0x30u8; 32];
const ASSET: u32 = 3;
const EXIT_HEIGHT: u32 = 850_000;

fn evidence(vault: Outpoint, nullifier: [u8; 32]) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&nullifier);
    ConfirmedExitEvidence::from_l1_observation(vault, payload).unwrap()
}

struct Fixture {
    pool: ShieldedPoolState,
    /// (blinding, note_sk) per pegged note.
    meta: Vec<(Scalar, Scalar)>,
    commitments: Vec<[u8; 33]>,
}

fn fixture() -> Fixture {
    let mut pool = ShieldedPoolState::new(POOL_ID, vec![ASSET], 4, None).unwrap();
    let mut meta = Vec::new();
    let mut commitments = Vec::new();
    for i in 0..4u64 {
        let blind = Scalar::from_u64((i + 1) * 97 + 13);
        let sk = Scalar::from_u64((i + 1) * 131 + 29);
        let c = pedersen_commit_asset(100, blind, ASSET).to_bytes();
        let p = mul_g_ct(sk).to_bytes();
        pool.peg_in(c, p, vec![0xAA; 16]).unwrap();
        meta.push((blind, sk));
        commitments.push(c);
    }
    Fixture { pool, meta, commitments }
}

/// Build a valid M2 transfer spending note `pos`, and pin that the
/// transfer's key image is exactly the holder-computable Triptych
/// nullifier the wallet registered as a link token.
fn spend_bytes(f: &Fixture, pos: usize) -> Vec<u8> {
    let ring_pts = f.pool.ring_points().unwrap();
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        POOL_ID,
        &[ASSET],
        &[DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3],
            secret_pos_in_ring: pos,
            amount: 100,
            asset_id: ASSET,
            blinding: f.meta[pos].0,
            note_sk: f.meta[pos].1,
        }],
        &[BlindedOutputSpecM2 {
            amount: 100,
            asset_id: ASSET,
            note_pk: mul_g_ct(Scalar::from_u64(9001 + pos as u64)).to_bytes(),
            envelope_bytes: vec![0xBB; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    assert_eq!(
        tx.inputs[0].nullifier,
        key_image_of(f, pos),
        "fixture drift: transfer key image must be the registered one"
    );
    tx.serialize()
}

fn key_image_of(f: &Fixture, pos: usize) -> [u8; 33] {
    compute_triptych_nullifier(f.meta[pos].1).to_bytes()
}

/// Bind note 0 to a vault AND register its link token — the peg-in
/// bind of plan section 2.3, at library level. Returns everything
/// an exit import needs.
fn bind_note0(
    f: &mut Fixture,
) -> (BindingRegistry, ExitLedger, Outpoint, [u8; 32]) {
    let vault = Outpoint { tx_hash: [0xE1; 32], vout: 0 };
    let mut binding = BindingRegistry::new(0);
    binding.bind(&f.commitments[0], &vault, 100_000).unwrap();
    let token = key_image_link_token(&key_image_of(f, 0));
    f.pool.register_bound_note(&f.commitments[0], token).unwrap();
    let pair_nf = derive_nullifier(&f.commitments[0], &vault);
    (binding, ExitLedger::new(), vault, pair_nf)
}

/// THE canonical attack, Direction A: exit on L1, then spend the
/// same note in-pool. Both the immediate and the queued pool paths
/// must refuse, and the refusals must not move any pool state.
#[test]
fn l1_exited_note_must_not_spend_in_pool() {
    let mut f = fixture();
    let (binding, mut ledger, vault, pair_nf) = bind_note0(&mut f);
    let bytes = spend_bytes(&f, 0);

    // The confirmed L1 exit lands in the canonical registry.
    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&f.commitments[0]));
    assert!(f.pool.spent_registry.is_note_spent(&f.commitments[0]));
    assert!(f.pool.spent_registry.is_pair_nullifier_spent(&pair_nf));
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().state,
        LineageState::Spent { how: SpentHow::L1Exit, height: EXIT_HEIGHT }
    );
    // A second import of the same exit is a double claim.
    assert!(f
        .pool
        .import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        )
        .is_err());

    // ATTACK: submit and queue the in-pool spend of the exited note.
    let root_before = f.pool.state_root();
    let notes_before = f.pool.notes.len();
    let submit_err = f
        .pool
        .submit_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED: L1-exited note spent in-pool");
    assert!(submit_err.contains("already spent"), "got: {submit_err}");
    let queue_err = f
        .pool
        .queue_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED via queue: L1-exited note queued in-pool");
    assert!(queue_err.contains("already spent"), "got: {queue_err}");
    assert_eq!(f.pool.notes.len(), notes_before, "refusals must not mint outputs");
    assert_eq!(f.pool.pending_epoch_txs.len(), 0, "refusals must not queue");
    assert_eq!(f.pool.state_root(), root_before, "refusals must not move state");
}

/// Mirror direction: pool-spend first, then the L1 exit import must
/// be refused — and the refused import must not burn anything in
/// the exit ledger either (no partial writes).
#[test]
fn pool_spent_note_must_not_exit_on_l1() {
    let mut f = fixture();
    let (binding, mut ledger, vault, pair_nf) = bind_note0(&mut f);
    let bytes = spend_bytes(&f, 0);

    f.pool.submit_transfer_m2(&bytes).expect("first spend is legitimate");
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().state,
        LineageState::Spent { how: SpentHow::PoolSpend, height: 0 }
    );

    // ATTACK: now exit the same note on L1.
    let err = f
        .pool
        .import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        )
        .expect_err("ATTACK SUCCEEDED: pool-spent note exited on L1");
    assert!(err.contains("already spent"), "got: {err}");
    assert!(
        !ledger.is_note_spent(&f.commitments[0]),
        "refused import must not write the exit ledger"
    );
    assert!(!f.pool.spent_registry.is_pair_nullifier_spent(&pair_nf));
}

/// Slice-1 registration negatives + the bound/unbound boundary
/// (plan 2.8). DB-1 rotation states proper are Job 4.
#[test]
fn registration_refusals_and_unbound_spend_still_works() {
    let mut f = fixture();
    let (binding, mut ledger, vault, pair_nf) = bind_note0(&mut f);

    // Duplicate lineage and token-reuse registrations are refused.
    let token0 = key_image_link_token(&key_image_of(&f, 0));
    assert!(f.pool.register_bound_note(&f.commitments[0], token0).is_err());
    assert!(
        f.pool.register_bound_note(&f.commitments[1], token0).is_err(),
        "one key image, one lineage"
    );

    // An ordinary UNBOUND note (note 1, never registered) still
    // spends exactly as before the registry existed.
    let unbound_bytes = spend_bytes(&f, 1);
    f.pool
        .submit_transfer_m2(&unbound_bytes)
        .expect("unbound spend must keep working (plan 2.8)");
    // ...but its now-spent key image can never be bound-and-exited
    // retroactively.
    let token1 = key_image_link_token(&key_image_of(&f, 1));
    assert!(f.pool.register_bound_note(&f.commitments[1], token1).is_err());

    // After note 0 exits on L1, its lineage can never be
    // re-registered (the slice-1 form of "no rotation of a spent
    // note"; signed rotation itself is Jobs 2+4).
    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );
    assert!(f.pool.register_bound_note(&f.commitments[0], token0).is_err());
}
