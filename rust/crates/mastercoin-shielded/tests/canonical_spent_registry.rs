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
//! Slice 2 adds the durability + queue-race halves of the same
//! attack (the registry wired through WAL replay and reservations):
//! - Direction A across restart: L1 exit -> `replay_from_wal` ->
//!   in-pool spend refused, replayed state root identical.
//! - Direction B across restart: in-pool spend -> replay -> L1
//!   exit import refused even against a FRESH exit ledger (the
//!   pool registry alone carries the spent fact).
//! - Queued-spend race: a queued (reserved) in-pool spend blocks
//!   the L1 exit import, and the refused import neither writes
//!   the ledger nor bricks the pending epoch flush.
//!
//! Slice 3 adds the reorg half (security rule B.3) for the
//! exit-side registry entry:
//! - Exit reorged out -> per-exit rollback un-spends the note on
//!   BOTH the exit ledger and the canonical registry: the note may
//!   then spend in-pool ONCE, after which the same exit and any
//!   exit-side rollback are both refused.
//! - Or, after the rollback, the same exit may re-import when it
//!   re-confirms, and the in-pool spend is refused again.
//! - The rollback itself is WAL-recorded: replay after a rollback
//!   keeps the note unspent (a rollback that lived only in memory
//!   would resurrect the spent mark on restart).
//! - Rollbacks of a never-exited note, and with evidence naming
//!   the wrong pair-nullifier, are refused and mutate nothing.
//!
//! Mutation check (security rule B.12): deleting the
//! `is_key_image_spent_or_reserved` registry check in
//! `queue_transfer_m2`/`apply_transfer_m2_inner`, or the
//! `check_l1_exit_unspent` pre-check in `import_confirmed_l1_exit`,
//! makes Direction A / Direction B respectively fail. Deleting the
//! WAL append in `register_bound_note`/`import_confirmed_l1_exit`
//! (or either replay arm) makes the across-restart tests fail;
//! deleting the reserved-token check makes the queue-race test fail.
//! Deleting `check_l1_exit_rollback`'s pair-present gate alone
//! fails the no-pool-lineage rollback test below: with no lineage
//! registered, no lineage-state branch can refuse a forged-pair
//! (or replayed) rollback, so only the pair gate stops it from
//! un-spending the commitment (#625 verify pack F2). Deleting the
//! rollback WAL append or its replay arm makes the
//! rollback-across-restart test fail.
//!
//! The #650 D1/D10 tests at the end of this file repeat the
//! canonical attack in BOTH orders against a note pegged in ONLY
//! through the production `peg_in_bound` entry point — no
//! `register_bound_note` call anywhere in their setup. Mutation
//! check for D1: deleting the `register_bound_note` call inside
//! `peg_in_with_link_token` must make BOTH of those tests fail
//! (the second spend stops being refused), while the older
//! manually-registered tests above keep passing.
//!
//! The #306 N1 tests after them attack the holder-supplied link
//! token itself: a lineage registered under a forged token (not
//! `key_image_link_token` of the note's real key image) or a
//! swapped token (another note's). The fail-closed gates in
//! `SpentRegistry::check_key_image_link_binding` refuse every
//! spend the registry can DEFINITELY attribute as inconsistent:
//! a ring containing an L1-exited commitment (exit-first, in any
//! ring), an unmatched token in an all-bound ring (pool-first
//! where no unbound ring member could explain the spend), and a
//! token registered to a lineage outside the spend's ring
//! (swapped). Mutation check for N1: deleting the exit-spent-ring
//! gate fails `forged_link_token_exit_first_pool_spend_refused`
//! and its WAL-replay twin; deleting the all-bound-ring gate
//! fails `forged_link_token_all_bound_ring_pool_spend_refused_*`
//! and the replay/rollback test; deleting the outside-ring gate
//! fails `swapped_link_token_rejected`. What no registry gate
//! can refuse without a registration-time proof — a forged
//! token whose note spends in-pool FIRST through a ring that
//! also contains unbound notes, which is indistinguishable from
//! an honest unbound decoy spend (plan 2.8) — is documented on
//! `check_key_image_link_binding` itself and stays open pending
//! a maintainer decision on that proof.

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

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempWalGuard(PathBuf);

impl TempWalGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Self(std::env::temp_dir().join(format!(
            "msc-spent-registry-{label}-{}-{nanos}.wal",
            std::process::id()
        )))
    }
}

impl Drop for TempWalGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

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
    fixture_with_wal(None)
}

fn fixture_with_wal(wal_path: Option<PathBuf>) -> Fixture {
    let mut pool = ShieldedPoolState::new(POOL_ID, vec![ASSET], 4, wal_path).unwrap();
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

/// Double-spend inside the pool alone (#306 consolidation,
/// acceptance 3): the same note submitted twice — and queued
/// after being spent — is refused by the canonical registry,
/// with no state movement. Mutation check: dropping the
/// registry spent-check on the submit/queue paths lets the
/// second spend mint fresh outputs and fails this test.
#[test]
fn pool_note_cannot_be_spent_twice_in_pool() {
    let mut f = fixture();
    let (_binding, _ledger, _vault, _pair_nf) = bind_note0(&mut f);
    let bytes = spend_bytes(&f, 0);

    f.pool.submit_transfer_m2(&bytes).expect("first spend is legitimate");
    assert!(f.pool.spent_registry.is_note_spent(&f.commitments[0]));

    // ATTACK: spend the same note in-pool a second time, on both
    // the immediate and the queued path.
    let root_before = f.pool.state_root();
    let notes_before = f.pool.notes.len();
    let submit_err = f
        .pool
        .submit_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED: note spent twice in-pool");
    assert!(submit_err.contains("already spent"), "got: {submit_err}");
    let queue_err = f
        .pool
        .queue_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED via queue: note queued twice in-pool");
    assert!(queue_err.contains("already spent"), "got: {queue_err}");
    assert_eq!(f.pool.notes.len(), notes_before, "refusals must not mint outputs");
    assert_eq!(f.pool.pending_epoch_txs.len(), 0, "refusals must not queue");
    assert_eq!(f.pool.state_root(), root_before, "refusals must not move state");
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

/// Direction A across a restart (slice 2): the L1-exit spent mark
/// and the lineage registration are WAL facts, so a pool rebuilt
/// by `replay_from_wal` still refuses the exited note in-pool and
/// reproduces the exact pre-restart state root.
#[test]
fn l1_exit_survives_wal_replay_then_pool_spend_refused() {
    let guard = TempWalGuard::new("exit-then-restart");
    let mut f = fixture_with_wal(Some(guard.0.clone()));
    let (binding, mut ledger, vault, pair_nf) = bind_note0(&mut f);
    let bytes = spend_bytes(&f, 0);

    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );
    let root_before_restart = f.pool.state_root();
    let commitment0 = f.commitments[0];
    drop(f);

    let (mut replayed, torn) =
        ShieldedPoolState::replay_from_wal(POOL_ID, vec![ASSET], 4, &guard.0).unwrap();
    assert_eq!(torn, 0);
    assert_eq!(replayed.state_root(), root_before_restart);
    assert_eq!(
        replayed.spent_registry.lineage(&commitment0).unwrap().state,
        LineageState::Spent { how: SpentHow::L1Exit, height: EXIT_HEIGHT }
    );

    // ATTACK: spend the exited note in-pool on the restarted pool.
    let submit_err = replayed
        .submit_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED after restart: L1-exited note spent in-pool");
    assert!(submit_err.contains("already spent"), "got: {submit_err}");
    let queue_err = replayed
        .queue_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED after restart via queue");
    assert!(queue_err.contains("already spent"), "got: {queue_err}");
    assert_eq!(replayed.state_root(), root_before_restart);
}

/// Direction B across a restart (slice 2): replay re-runs the pool
/// spend through the restored lineage, so the registry — not the
/// (fresh, empty) exit ledger — refuses the later L1 exit import.
#[test]
fn pool_spend_survives_wal_replay_then_l1_exit_refused() {
    let guard = TempWalGuard::new("spend-then-restart");
    let mut f = fixture_with_wal(Some(guard.0.clone()));
    let (_binding, _ledger, vault, pair_nf) = bind_note0(&mut f);
    let bytes = spend_bytes(&f, 0);
    let commitment0 = f.commitments[0];

    f.pool.submit_transfer_m2(&bytes).expect("first spend is legitimate");
    drop(f);

    let (mut replayed, torn) =
        ShieldedPoolState::replay_from_wal(POOL_ID, vec![ASSET], 4, &guard.0).unwrap();
    assert_eq!(torn, 0);
    assert_eq!(
        replayed.spent_registry.lineage(&commitment0).unwrap().state,
        LineageState::Spent { how: SpentHow::PoolSpend, height: 0 }
    );

    // Operator rescan rebuilds binding + ledger from L1: both are
    // fresh and know nothing of the in-pool spend.
    let mut fresh_binding = BindingRegistry::new(0);
    fresh_binding.bind(&commitment0, &vault, 100_000).unwrap();
    let mut fresh_ledger = ExitLedger::new();

    // ATTACK: exit the pool-spent note on L1 after the restart.
    let err = replayed
        .import_confirmed_l1_exit(
            &mut fresh_ledger,
            &fresh_binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        )
        .expect_err("ATTACK SUCCEEDED after restart: pool-spent note exited on L1");
    assert!(err.contains("already spent"), "got: {err}");
    assert!(
        !fresh_ledger.is_note_spent(&commitment0),
        "refused import must not write the fresh exit ledger"
    );
    assert!(!replayed.spent_registry.is_pair_nullifier_spent(&pair_nf));
}

/// Queue race (slice 2): a queued-but-unflushed in-pool spend of a
/// bound note blocks the L1 exit import, and the refusal leaves
/// the pending batch flushable instead of bricking the epoch.
#[test]
fn queued_pool_spend_blocks_l1_exit_import() {
    let mut f = fixture();
    let (binding, mut ledger, vault, pair_nf) = bind_note0(&mut f);
    let bytes = spend_bytes(&f, 0);

    f.pool.queue_transfer_m2(&bytes).expect("queueing the first spend is legitimate");

    // ATTACK: exit the queued note on L1 before the epoch flushes.
    let err = f
        .pool
        .import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        )
        .expect_err("ATTACK SUCCEEDED: queued note exited on L1");
    assert!(err.contains("already queued"), "got: {err}");
    assert!(!ledger.is_note_spent(&f.commitments[0]));
    assert!(!f.pool.spent_registry.is_pair_nullifier_spent(&pair_nf));

    // The refusal did not brick the batch: the queued spend still
    // flushes, after which the exit is refused as spent.
    f.pool.flush_epoch(None).expect("pending batch must still flush");
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().state,
        LineageState::Spent { how: SpentHow::PoolSpend, height: 0 }
    );
    let err = f
        .pool
        .import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        )
        .expect_err("ATTACK SUCCEEDED after flush: pool-spent note exited on L1");
    assert!(err.contains("already spent"), "got: {err}");
    assert!(!ledger.is_note_spent(&f.commitments[0]));
}

/// Reorg rollback (slice 3): an L1 exit whose block left the best
/// chain un-spends on BOTH sides, so the note can spend in-pool
/// exactly once — after which the same exit can neither re-import
/// nor be "rolled back" again to resurrect a second spend.
#[test]
fn l1_exit_reorg_rollback_then_pool_spend_succeeds() {
    let mut f = fixture();
    let (binding, mut ledger, vault, pair_nf) = bind_note0(&mut f);
    let bytes = spend_bytes(&f, 0);

    // Rollback negatives first: nothing to roll back yet. A bogus
    // rollback is refused, `None` is a no-op, and neither mutates.
    let root_fresh = f.pool.state_root();
    let err = f
        .pool
        .rollback_confirmed_l1_exit(&mut ledger, &binding, Some(&evidence(vault, pair_nf)))
        .expect_err("rollback of a never-exited note must be refused");
    assert!(err.contains("rollback refused"), "got: {err}");
    assert_eq!(
        f.pool.rollback_confirmed_l1_exit(&mut ledger, &binding, None),
        Ok(false)
    );
    assert_eq!(f.pool.state_root(), root_fresh);
    assert!(!ledger.is_note_spent(&f.commitments[0]));

    // The exit confirms, then its block reorgs out.
    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );
    // A rollback naming a DIFFERENT pair-nullifier for the bound
    // vault does not verify and un-spends nothing.
    let err = f
        .pool
        .rollback_confirmed_l1_exit(&mut ledger, &binding, Some(&evidence(vault, [0x9E; 32])))
        .expect_err("rollback with wrong pair-nullifier must be refused");
    assert!(err.contains("BindingMismatch"), "got: {err}");
    assert!(f.pool.spent_registry.is_note_spent(&f.commitments[0]));
    assert!(ledger.is_note_spent(&f.commitments[0]));

    // REORG: roll the verified exit back on both sides.
    assert_eq!(
        f.pool
            .rollback_confirmed_l1_exit(&mut ledger, &binding, Some(&evidence(vault, pair_nf))),
        Ok(true)
    );
    assert!(!ledger.is_note_spent(&f.commitments[0]), "ledger must un-spend");
    assert!(!ledger.is_nullifier_spent(&pair_nf), "ledger must un-spend");
    assert!(!f.pool.spent_registry.is_note_spent(&f.commitments[0]));
    assert!(!f.pool.spent_registry.is_pair_nullifier_spent(&pair_nf));
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().state,
        LineageState::Unspent,
        "lineage stays registered and becomes spendable on one path again"
    );

    // The note now spends in-pool — once.
    f.pool
        .submit_transfer_m2(&bytes)
        .expect("note un-spent by reorg rollback must spend in-pool");
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().state,
        LineageState::Spent { how: SpentHow::PoolSpend, height: 0 }
    );

    // ATTACK 1: re-import the (still unconfirmed) exit anyway.
    let err = f
        .pool
        .import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        )
        .expect_err("ATTACK SUCCEEDED: rolled-back exit re-imported over a pool spend");
    assert!(err.contains("already spent"), "got: {err}");
    // ATTACK 2: roll back again to resurrect the pool-spent note.
    let err = f
        .pool
        .rollback_confirmed_l1_exit(&mut ledger, &binding, Some(&evidence(vault, pair_nf)))
        .expect_err("ATTACK SUCCEEDED: exit-side rollback resurrected a pool spend");
    assert!(err.contains("rollback refused"), "got: {err}");
    assert!(f.pool.spent_registry.is_note_spent(&f.commitments[0]));
    // And the in-pool spend itself cannot replay either.
    assert!(f.pool.submit_transfer_m2(&bytes).is_err());
}

/// Reorg rollback, re-confirm branch (slice 3): after the rollback
/// the same exit may legitimately re-import (it re-confirmed on
/// the new fork), and the in-pool spend is refused again.
#[test]
fn l1_exit_reorg_rollback_then_re_exit_succeeds() {
    let mut f = fixture();
    let (binding, mut ledger, vault, pair_nf) = bind_note0(&mut f);
    let bytes = spend_bytes(&f, 0);

    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );
    assert_eq!(
        f.pool
            .rollback_confirmed_l1_exit(&mut ledger, &binding, Some(&evidence(vault, pair_nf))),
        Ok(true)
    );
    // Same exit re-confirms at a new height on the winning fork.
    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT + 3,
        ),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&f.commitments[0]));
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().state,
        LineageState::Spent { how: SpentHow::L1Exit, height: EXIT_HEIGHT + 3 }
    );
    let root_after = f.pool.state_root();
    let err = f
        .pool
        .submit_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED: re-exited note spent in-pool");
    assert!(err.contains("already spent"), "got: {err}");
    assert_eq!(f.pool.state_root(), root_after);
}

/// Rollback durability (slice 3): the rollback is a WAL record, so
/// a pool rebuilt by `replay_from_wal` after exit-then-rollback
/// keeps the note unspent — it spends in-pool on the restarted
/// pool — instead of resurrecting the reorged-out exit's mark.
#[test]
fn l1_exit_rollback_survives_wal_replay() {
    let guard = TempWalGuard::new("exit-rollback-restart");
    let mut f = fixture_with_wal(Some(guard.0.clone()));
    let (binding, mut ledger, vault, pair_nf) = bind_note0(&mut f);
    let bytes = spend_bytes(&f, 0);
    let commitment0 = f.commitments[0];

    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );
    assert_eq!(
        f.pool
            .rollback_confirmed_l1_exit(&mut ledger, &binding, Some(&evidence(vault, pair_nf))),
        Ok(true)
    );
    let root_before_restart = f.pool.state_root();
    drop(f);

    let (mut replayed, torn) =
        ShieldedPoolState::replay_from_wal(POOL_ID, vec![ASSET], 4, &guard.0).unwrap();
    assert_eq!(torn, 0);
    assert_eq!(replayed.state_root(), root_before_restart);
    assert_eq!(
        replayed.spent_registry.lineage(&commitment0).unwrap().state,
        LineageState::Unspent,
        "replayed rollback must keep the lineage unspent"
    );
    assert!(!replayed.spent_registry.is_pair_nullifier_spent(&pair_nf));

    replayed
        .submit_transfer_m2(&bytes)
        .expect("rolled-back note must spend in-pool after restart");
}

/// F2 regression (#625 verify pack): an exit imported for a note
/// with NO pool lineage (bound in the `BindingRegistry`, but
/// `register_bound_note` was never called) still records the
/// pair + commitment in the canonical registry, and its reorg
/// rollback is gated ONLY by `check_l1_exit_rollback`'s
/// pair-present gate — there is no lineage-state branch to refuse
/// a forged-pair or replayed rollback. Deleting that gate alone
/// makes this test fail (the forged rollback below would succeed
/// and un-spend the commitment).
#[test]
fn l1_exit_rollback_without_pool_lineage_pair_gate() {
    let mut f = fixture();
    // Bind note 0 to a vault WITHOUT registering a pool lineage:
    // `bind_note0` minus its `register_bound_note` call.
    let vault = Outpoint { tx_hash: [0xE1; 32], vout: 0 };
    let mut binding = BindingRegistry::new(0);
    binding.bind(&f.commitments[0], &vault, 100_000).unwrap();
    let pair_nf = derive_nullifier(&f.commitments[0], &vault);
    let mut ledger = ExitLedger::new();
    assert!(
        f.pool.spent_registry.lineage(&f.commitments[0]).is_none(),
        "fixture must have no pool lineage for note 0"
    );

    // The exit imports on pair + commitment alone; no lineage is
    // created by the import, and the note can no longer be bound.
    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );
    assert!(f.pool.spent_registry.is_pair_nullifier_spent(&pair_nf));
    assert!(f.pool.spent_registry.is_note_spent(&f.commitments[0]));
    assert!(f.pool.spent_registry.lineage(&f.commitments[0]).is_none());
    assert!(ledger.is_nullifier_spent(&pair_nf));
    let token = key_image_link_token(&key_image_of(&f, 0));
    assert!(
        f.pool.register_bound_note(&f.commitments[0], token).is_err(),
        "an exited note must not become bindable afterwards"
    );

    // ATTACK: a rollback naming a forged pair-nullifier must be
    // refused by the pair-present gate itself (registry level,
    // where no ledger evidence check can mask it), mutating
    // nothing.
    let root_after_exit = f.pool.state_root();
    let err = f
        .pool
        .spent_registry
        .rollback_l1_exit_spent(&f.commitments[0], &[0x9E; 32])
        .expect_err("ATTACK SUCCEEDED: forged-pair rollback un-spent a no-lineage exit");
    assert!(err.contains("rollback refused"), "got: {err}");
    assert!(f.pool.spent_registry.is_pair_nullifier_spent(&pair_nf));
    assert!(f.pool.spent_registry.is_note_spent(&f.commitments[0]));
    assert_eq!(f.pool.state_root(), root_after_exit);

    // The genuine reorg rollback un-spends pair + commitment on
    // both sides, still without any lineage.
    assert_eq!(
        f.pool
            .rollback_confirmed_l1_exit(&mut ledger, &binding, Some(&evidence(vault, pair_nf))),
        Ok(true)
    );
    assert!(!f.pool.spent_registry.is_pair_nullifier_spent(&pair_nf));
    assert!(!f.pool.spent_registry.is_note_spent(&f.commitments[0]));
    assert!(f.pool.spent_registry.lineage(&f.commitments[0]).is_none());
    assert!(!ledger.is_nullifier_spent(&pair_nf), "ledger must un-spend");

    // REPLAY: the same rollback a second time reaches the registry
    // with the pair now absent and no lineage branch to refuse it;
    // only the pair-present gate refuses, mutating nothing.
    let root_after_rollback = f.pool.state_root();
    let err = f
        .pool
        .rollback_confirmed_l1_exit(&mut ledger, &binding, Some(&evidence(vault, pair_nf)))
        .expect_err("ATTACK SUCCEEDED: replayed rollback accepted for a no-lineage note");
    assert!(err.contains("rollback refused"), "got: {err}");
    assert!(!f.pool.spent_registry.is_note_spent(&f.commitments[0]));
    assert_eq!(f.pool.state_root(), root_after_rollback);
}

// --- #650 D1/D10: the same attack through the PRODUCTION peg-in ---

/// Peg note 0 in through `peg_in_bound` ONLY: the vault bind and
/// the lineage registration both happen inside that one call.
/// There is deliberately no `register_bound_note` (and no
/// `BindingRegistry::bind`) anywhere in this setup — before the
/// D1 fix, a note pegged in this way had no lineage at all and
/// both attacks below succeeded.
fn bound_fixture() -> (Fixture, BindingRegistry, ExitLedger, Outpoint, [u8; 32]) {
    let mut pool = ShieldedPoolState::new(POOL_ID, vec![ASSET], 4, None).unwrap();
    let mut binding = BindingRegistry::new(0);
    let vault = Outpoint { tx_hash: [0xE2; 32], vout: 0 };
    let mut meta = Vec::new();
    let mut commitments = Vec::new();
    for i in 0..4u64 {
        let blind = Scalar::from_u64((i + 1) * 97 + 13);
        let sk = Scalar::from_u64((i + 1) * 131 + 29);
        let c = pedersen_commit_asset(100, blind, ASSET).to_bytes();
        let p = mul_g_ct(sk).to_bytes();
        if i == 0 {
            // The holder's wallet computes the link token from its
            // own key image; the peg-in call does the rest.
            let token = key_image_link_token(&compute_triptych_nullifier(sk).to_bytes());
            let (note_idx, bind_idx) = pool
                .peg_in_bound(&mut binding, c, p, vec![0xAA; 16], &vault, 100_000, token)
                .unwrap();
            assert_eq!((note_idx, bind_idx), (0, 0));
        } else {
            pool.peg_in(c, p, vec![0xAA; 16]).unwrap();
        }
        meta.push((blind, sk));
        commitments.push(c);
    }
    let pair_nf = derive_nullifier(&commitments[0], &vault);
    (
        Fixture { pool, meta, commitments },
        binding,
        ExitLedger::new(),
        vault,
        pair_nf,
    )
}

/// D1, exit first: a note pegged in ONLY via `peg_in_bound` must
/// be refused in-pool after its L1 exit, with no manual lineage
/// registration anywhere. Fails if `peg_in_with_link_token` stops
/// registering the lineage (the D1 mutation check).
#[test]
fn pegin_bound_note_cannot_double_spend_exit_first() {
    let (mut f, binding, mut ledger, vault, pair_nf) = bound_fixture();

    // Auto-registration happened inside the peg-in: the lineage
    // and the vault binding both exist before any spend.
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().state,
        LineageState::Unspent,
        "peg_in_bound must auto-register the lineage (#650 D1)"
    );
    assert_eq!(binding.bound_note_for_vault(&vault), Some(f.commitments[0]));

    // Re-pegging the same bound commitment (fresh vault, same
    // token) is refused and mints nothing.
    let notes_before = f.pool.notes.len();
    let token0 = key_image_link_token(&key_image_of(&f, 0));
    let mut binding2 = BindingRegistry::new(0);
    let vault2 = Outpoint { tx_hash: [0xE3; 32], vout: 0 };
    let (_, sk0) = f.meta[0];
    assert!(f
        .pool
        .peg_in_bound(
            &mut binding2,
            f.commitments[0],
            mul_g_ct(sk0).to_bytes(),
            vec![0xAA; 16],
            &vault2,
            100_000,
            token0,
        )
        .is_err());
    assert_eq!(f.pool.notes.len(), notes_before);
    assert_eq!(binding2.bound_note_for_vault(&vault2), None);

    let bytes = spend_bytes(&f, 0);
    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );

    // ATTACK: spend the exited note in-pool (immediate + queued).
    let root_before = f.pool.state_root();
    let submit_err = f
        .pool
        .submit_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED: peg_in_bound note exited, then spent in-pool");
    assert!(submit_err.contains("already spent"), "got: {submit_err}");
    let queue_err = f
        .pool
        .queue_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED via queue: peg_in_bound note exited, then queued");
    assert!(queue_err.contains("already spent"), "got: {queue_err}");
    assert_eq!(f.pool.notes.len(), notes_before, "refusals must not mint outputs");
    assert_eq!(f.pool.pending_epoch_txs.len(), 0, "refusals must not queue");
    assert_eq!(f.pool.state_root(), root_before, "refusals must not move state");
}

/// D1, pool spend first (mirror): the later L1 exit import must
/// be refused for a `peg_in_bound` note, mutating neither side.
#[test]
fn pegin_bound_note_cannot_double_spend_pool_first() {
    let (mut f, binding, mut ledger, vault, pair_nf) = bound_fixture();
    let bytes = spend_bytes(&f, 0);

    f.pool.submit_transfer_m2(&bytes).expect("first spend is legitimate");
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().state,
        LineageState::Spent { how: SpentHow::PoolSpend, height: 0 },
        "the auto-registered lineage must carry the pool-spend fact (#650 D1)"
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
        .expect_err("ATTACK SUCCEEDED: peg_in_bound note spent in-pool, then exited on L1");
    assert!(err.contains("already spent"), "got: {err}");
    assert!(
        !ledger.is_note_spent(&f.commitments[0]),
        "refused import must not write the exit ledger"
    );
    assert!(!f.pool.spent_registry.is_pair_nullifier_spent(&pair_nf));
}

// --- #306 N1: the holder-supplied link token itself is forged ---

/// A link token for a key image that belongs to NO pool note:
/// well-formed (it really is `key_image_link_token` of some key
/// image), but not of the note it gets registered against.
fn forged_token() -> [u8; 32] {
    key_image_link_token(&compute_triptych_nullifier(Scalar::from_u64(777_777)).to_bytes())
}

/// `bind_note0` with a caller-chosen (forged or swapped) token.
fn bind_note0_with_token(
    f: &mut Fixture,
    token: [u8; 32],
) -> (BindingRegistry, ExitLedger, Outpoint, [u8; 32]) {
    let vault = Outpoint { tx_hash: [0xE1; 32], vout: 0 };
    let mut binding = BindingRegistry::new(0);
    binding.bind(&f.commitments[0], &vault, 100_000).unwrap();
    f.pool.register_bound_note(&f.commitments[0], token).unwrap();
    let pair_nf = derive_nullifier(&f.commitments[0], &vault);
    (binding, ExitLedger::new(), vault, pair_nf)
}

/// Register honest lineages for notes 1..4 so the fixture's ring
/// `[0, 1, 2, 3]` is all-bound.
fn register_honest_lineages_1_to_3(f: &mut Fixture) {
    for i in 1..4 {
        let token = key_image_link_token(&key_image_of(f, i));
        f.pool.register_bound_note(&f.commitments[i], token).unwrap();
    }
}

fn fixture8_with_wal(wal_path: Option<PathBuf>) -> Fixture {
    let mut pool = ShieldedPoolState::new(POOL_ID, vec![ASSET], 4, wal_path).unwrap();
    let mut meta = Vec::new();
    let mut commitments = Vec::new();
    for i in 0..8u64 {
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

/// `spend_bytes` over a caller-chosen ring; `secret_pos` is the
/// position of note `pos` inside `ring`.
fn spend_bytes_with_ring(
    f: &Fixture,
    pos: usize,
    ring: Vec<u32>,
    secret_pos: usize,
) -> Vec<u8> {
    let ring_pts = f.pool.ring_points().unwrap();
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        POOL_ID,
        &[ASSET],
        &[DecoyInputWitnessM2 {
            ring_indices: ring,
            secret_pos_in_ring: secret_pos,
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
    assert_eq!(tx.inputs[0].nullifier, key_image_of(f, pos));
    tx.serialize()
}

/// N1, exit first: note 0's lineage carries a forged token, so
/// the exit burns a token the note's real key image will never
/// present. Before the N1 gates the in-pool spend below
/// succeeded (the spent-token index missed the real key image);
/// now every ring that could spend the note contains its
/// exit-spent commitment and is refused. Mutation check:
/// deleting the exit-spent-ring gate in
/// `check_key_image_link_binding` makes this test fail.
#[test]
fn forged_link_token_exit_first_pool_spend_refused() {
    let mut f = fixture();
    let (binding, mut ledger, vault, pair_nf) = bind_note0_with_token(&mut f, forged_token());
    assert_ne!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().live_link_token,
        key_image_link_token(&key_image_of(&f, 0)),
        "fixture drift: lineage token must be forged"
    );
    let bytes = spend_bytes(&f, 0);

    // The exit path alone cannot see the forgery (no key image is
    // revealed on L1), so the exit lands — the binding is
    // enforced where the key image IS revealed, the pool spend.
    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().state,
        LineageState::Spent { how: SpentHow::L1Exit, height: EXIT_HEIGHT }
    );

    // ATTACK: spend the same note in-pool under its real key
    // image, whose token was never marked spent.
    let root_before = f.pool.state_root();
    let notes_before = f.pool.notes.len();
    let submit_err = f
        .pool
        .submit_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED (N1): forged-token note exited, then spent in-pool");
    assert!(submit_err.contains("already spent"), "got: {submit_err}");
    let queue_err = f
        .pool
        .queue_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED (N1) via queue: forged-token note exited, then queued");
    assert!(queue_err.contains("already spent"), "got: {queue_err}");
    assert_eq!(f.pool.notes.len(), notes_before, "refusals must not mint outputs");
    assert_eq!(f.pool.pending_epoch_txs.len(), 0, "refusals must not queue");
    assert_eq!(f.pool.state_root(), root_before, "refusals must not move state");
}

/// N1, pool spend first, in the ring where attribution is
/// definite: every ring member is a bound lineage, so a spend
/// whose token matches none of them can only be a bound note
/// under a forged token. It is refused at submit AND queue
/// time, the honest bound note in the same ring still spends,
/// and the forged-lineage note can then spend exactly once —
/// via its L1 exit. Mutation check: deleting the all-bound-ring
/// gate in `check_key_image_link_binding` makes this test fail.
#[test]
fn forged_link_token_all_bound_ring_pool_spend_refused_then_exit_consistent() {
    let mut f = fixture();
    let (binding, mut ledger, vault, pair_nf) = bind_note0_with_token(&mut f, forged_token());
    register_honest_lineages_1_to_3(&mut f);
    let bytes0 = spend_bytes(&f, 0);

    // ATTACK: spend note 0 in-pool first, under its real key
    // image, hoping the later exit checks only the forged token.
    let root_before = f.pool.state_root();
    let submit_err = f
        .pool
        .submit_transfer_m2(&bytes0)
        .expect_err("ATTACK SUCCEEDED (N1): forged-token note spent in-pool (all-bound ring)");
    assert!(submit_err.contains("link token does not match"), "got: {submit_err}");
    let queue_err = f
        .pool
        .queue_transfer_m2(&bytes0)
        .expect_err("ATTACK SUCCEEDED (N1) via queue: forged-token note queued (all-bound ring)");
    assert!(queue_err.contains("link token does not match"), "got: {queue_err}");
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().state,
        LineageState::Unspent,
        "refused spends must not move the lineage"
    );
    assert_eq!(f.pool.state_root(), root_before, "refusals must not move state");

    // The honest-token bound note in the SAME all-bound ring
    // still spends exactly as before.
    let bytes1 = spend_bytes(&f, 1);
    f.pool
        .submit_transfer_m2(&bytes1)
        .expect("honest bound note must still spend in an all-bound ring");
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[1]).unwrap().state,
        LineageState::Spent { how: SpentHow::PoolSpend, height: 0 }
    );

    // And note 0 spends exactly once: via its exit, after which
    // the pool spend is refused as spent.
    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );
    let err = f
        .pool
        .submit_transfer_m2(&bytes0)
        .expect_err("ATTACK SUCCEEDED (N1): forged-token note exited, then spent in-pool");
    assert!(err.contains("already spent"), "got: {err}");
}

/// N1, swapped token: note 0's lineage carries NOTE 1's link
/// token. A spend presenting that token from a ring that does
/// not even contain note 0 is refused (the token's lineage is
/// outside the ring — the spend cannot be the lineage's note);
/// presenting it from a ring WITH note 0 burns note 0's lineage
/// in the same mutation, so note 0's exit is then refused and
/// the swapped pair can never both spend. Registering the swap
/// against an already-registered lineage is refused outright.
/// Mutation check: deleting the outside-ring gate in
/// `check_key_image_link_binding` fails the first half.
#[test]
fn swapped_link_token_rejected() {
    // Registration-time swap against a live lineage:
    let mut f0 = fixture();
    let (_b, _l, _v, _p) = bind_note0(&mut f0);
    let token0 = key_image_link_token(&key_image_of(&f0, 0));
    assert!(
        f0.pool.register_bound_note(&f0.commitments[1], token0).is_err(),
        "one key image, one lineage: swapped duplicate token must be refused"
    );

    // swapped token registered while its real owner is unbound:
    let mut f = fixture8_with_wal(None);
    let token1 = key_image_link_token(&key_image_of(&f, 1));
    let (binding, mut ledger, vault, pair_nf) = bind_note0_with_token(&mut f, token1);

    // ATTACK 1: spend note 1 from a ring that excludes note 0 —
    // its token names note 0's lineage, which is not in the ring.
    let bytes_outside = spend_bytes_with_ring(&f, 1, vec![1, 2, 3, 4], 0);
    let root_before = f.pool.state_root();
    let submit_err = f
        .pool
        .submit_transfer_m2(&bytes_outside)
        .expect_err("ATTACK SUCCEEDED (N1): swapped token spent outside its lineage's ring");
    assert!(submit_err.contains("outside the spend ring"), "got: {submit_err}");
    let queue_err = f
        .pool
        .queue_transfer_m2(&bytes_outside)
        .expect_err("ATTACK SUCCEEDED (N1) via queue: swapped token outside its lineage's ring");
    assert!(queue_err.contains("outside the spend ring"), "got: {queue_err}");
    assert_eq!(f.pool.state_root(), root_before, "refusals must not move state");
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().state,
        LineageState::Unspent
    );

    // Spending note 1 from a ring WITH note 0 burns note 0's
    // lineage under the swapped token in the same mutation, so
    // note 0's L1 exit is refused afterwards and mutates nothing.
    let bytes_inside = spend_bytes_with_ring(&f, 1, vec![0, 1, 2, 3], 1);
    f.pool
        .submit_transfer_m2(&bytes_inside)
        .expect("the swapped token's one spend lands against its registered lineage");
    assert!(f.pool.spent_registry.is_note_spent(&f.commitments[0]));
    let err = f
        .pool
        .import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        )
        .expect_err("ATTACK SUCCEEDED (N1): swapped-token note exited after its token spent");
    assert!(err.contains("already spent"), "got: {err}");
    assert!(!ledger.is_note_spent(&f.commitments[0]));
    assert!(!f.pool.spent_registry.is_pair_nullifier_spent(&pair_nf));
}

/// N1 across a restart, exit first: WAL replay re-runs the same
/// binding gate, so a forged-token lineage restored from the
/// WAL still cannot spend in-pool after its exit. Mutation
/// check: deleting the exit-spent-ring gate (or exempting the
/// replay path from it) makes this test fail.
#[test]
fn forged_link_token_exit_first_survives_wal_replay() {
    let guard = TempWalGuard::new("n1-forged-exit-restart");
    let mut f = fixture_with_wal(Some(guard.0.clone()));
    let (binding, mut ledger, vault, pair_nf) = bind_note0_with_token(&mut f, forged_token());
    let bytes = spend_bytes(&f, 0);
    let commitment0 = f.commitments[0];

    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );
    let root_before_restart = f.pool.state_root();
    drop(f);

    let (mut replayed, torn) =
        ShieldedPoolState::replay_from_wal(POOL_ID, vec![ASSET], 4, &guard.0).unwrap();
    assert_eq!(torn, 0);
    assert_eq!(replayed.state_root(), root_before_restart);
    assert_eq!(
        replayed.spent_registry.lineage(&commitment0).unwrap().state,
        LineageState::Spent { how: SpentHow::L1Exit, height: EXIT_HEIGHT }
    );

    let submit_err = replayed
        .submit_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED (N1) after restart: forged-token note spent in-pool");
    assert!(submit_err.contains("already spent"), "got: {submit_err}");
    let queue_err = replayed
        .queue_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED (N1) after restart via queue");
    assert!(queue_err.contains("already spent"), "got: {queue_err}");
    assert_eq!(replayed.state_root(), root_before_restart);
}

/// N1 across reorg rollback AND a restart: a forged-token note's
/// exit rolls back (the lineage is unspent again on both sides),
/// the rollback replays from the WAL, and the note still cannot
/// spend in-pool under its real key image in the all-bound ring
/// — it can only re-exit, once, after which the pool spend is
/// refused as spent. An honest bound note spends on the
/// replayed pool throughout. Mutation check: deleting either
/// the all-bound-ring or the exit-spent-ring gate, or the
/// rollback's replay arm, makes this test fail.
#[test]
fn forged_link_token_rollback_and_replay_still_refuse_pool_spend() {
    let guard = TempWalGuard::new("n1-forged-rollback-restart");
    let mut f = fixture_with_wal(Some(guard.0.clone()));
    let (binding, mut ledger, vault, pair_nf) = bind_note0_with_token(&mut f, forged_token());
    register_honest_lineages_1_to_3(&mut f);
    let bytes0 = spend_bytes(&f, 0);
    let bytes1 = spend_bytes(&f, 1);
    let commitment0 = f.commitments[0];

    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );
    assert_eq!(
        f.pool
            .rollback_confirmed_l1_exit(&mut ledger, &binding, Some(&evidence(vault, pair_nf))),
        Ok(true)
    );
    assert_eq!(
        f.pool.spent_registry.lineage(&commitment0).unwrap().state,
        LineageState::Unspent,
        "rollback must un-spend the forged-token lineage on the registry too"
    );
    let root_before_restart = f.pool.state_root();
    drop(f);

    let (mut replayed, torn) =
        ShieldedPoolState::replay_from_wal(POOL_ID, vec![ASSET], 4, &guard.0).unwrap();
    assert_eq!(torn, 0);
    assert_eq!(replayed.state_root(), root_before_restart);
    assert_eq!(
        replayed.spent_registry.lineage(&commitment0).unwrap().state,
        LineageState::Unspent,
        "replayed rollback must keep the lineage unspent"
    );

    // ATTACK: spend the rolled-back note in-pool on the replayed
    // pool. Every ring member is bound and the presented token
    // matches none of them, so the forgery is definite.
    let err = replayed
        .submit_transfer_m2(&bytes0)
        .expect_err("ATTACK SUCCEEDED (N1): forged-token note spent in-pool after rollback+replay");
    assert!(err.contains("link token does not match"), "got: {err}");

    // The honest bound note still spends on the replayed pool.
    replayed
        .submit_transfer_m2(&bytes1)
        .expect("honest bound note must still spend after replay");

    // The rolled-back exit re-confirms against a fresh binding
    // registry and ledger (rebuilt from L1, knowing nothing of
    // the pool rollback): the note's one spend, via the exit.
    let mut fresh_binding = BindingRegistry::new(0);
    fresh_binding.bind(&commitment0, &vault, 100_000).unwrap();
    let mut fresh_ledger = ExitLedger::new();
    assert_eq!(
        replayed.import_confirmed_l1_exit(
            &mut fresh_ledger,
            &fresh_binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT + 3,
        ),
        Ok(true)
    );
    let err = replayed
        .submit_transfer_m2(&bytes0)
        .expect_err("ATTACK SUCCEEDED (N1): re-exited forged-token note spent in-pool");
    assert!(err.contains("already spent"), "got: {err}");
}
