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
//! check for D1: deleting the `register_lineage` call inside
//! `peg_in_with_link_token` must make BOTH of those tests fail
//! (the second spend stops being refused), while the older
//! manually-registered tests above keep passing.

use mastercoin_shielded::force_exit::{
    derive_nullifier, BindingRegistry, ConfirmedExitEvidence, ExitLedger, Outpoint,
    EXIT_MARKER,
};
use mastercoin_shielded::pool_server::{
    key_image_link_token, link_token_binding_for_sk, prove_link_token_binding,
    verify_link_token_binding, LineageState, LinkTokenBindingProof, ShieldedPoolServer,
    ShieldedPoolState, SpentHow,
};
use mastercoin_shielded::secp256k1::{mul_g_ct, pedersen_commit_asset, Scalar};
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::triptych::compute_triptych_nullifier;
use mastercoin_shielded::wal::append_wal_record;
use mastercoin_shielded::wallet_daemon::http_request;
use mastercoin_wire::hex;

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

/// B-3: the holder-side `(link_token, DLEQ proof, note_pk)` for
/// fixture note `pos`, exactly as a wallet presents them.
fn binding_for(f: &Fixture, pos: usize) -> ([u8; 32], LinkTokenBindingProof, [u8; 33]) {
    let sk = f.meta[pos].1;
    let (token, proof) = link_token_binding_for_sk(sk, &f.commitments[pos]);
    (token, proof, mul_g_ct(sk).to_bytes())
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
    let (token, proof, note_pk) = binding_for(f, 0);
    f.pool
        .register_bound_note(&f.commitments[0], &note_pk, token, &proof)
        .unwrap();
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
    let (token0, proof0, pk0) = binding_for(&f, 0);
    assert!(
        f.pool
            .register_bound_note(&f.commitments[0], &pk0, token0, &proof0)
            .is_err()
    );
    // A proof valid for commitment 1 but carrying note 0's key
    // image still refuses at the token-reuse gate.
    let proof0_for_c1 = prove_link_token_binding(f.meta[0].1, &f.commitments[1]);
    assert!(
        f.pool
            .register_bound_note(&f.commitments[1], &pk0, token0, &proof0_for_c1)
            .is_err(),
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
    let (token1, proof1, pk1) = binding_for(&f, 1);
    assert!(
        f.pool
            .register_bound_note(&f.commitments[1], &pk1, token1, &proof1)
            .is_err()
    );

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
    assert!(
        f.pool
            .register_bound_note(&f.commitments[0], &pk0, token0, &proof0)
            .is_err()
    );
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
    let (token, proof, note_pk) = binding_for(&f, 0);
    assert!(
        f.pool
            .register_bound_note(&f.commitments[0], &note_pk, token, &proof)
            .is_err(),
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
            let (token, proof) = link_token_binding_for_sk(sk, &c);
            let (note_idx, bind_idx) = pool
                .peg_in_bound(
                    &mut binding,
                    c,
                    p,
                    vec![0xAA; 16],
                    &vault,
                    100_000,
                    token,
                    &proof,
                )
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
    let (token0, proof0, _) = binding_for(&f, 0);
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
            &proof0,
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

// --- #759 round 2: Gemini red-team blockers B-1..B-5 ---
//
// Mutation map (which deleted check fails which test):
// - B-1: reverting pool import to `verify_confirmed_exit` /
//   non-idempotent ledger import fails
//   `b1_prepopulated_exit_ledger_cannot_veto_canonical_import`.
// - B-2: dropping the `l1_exit_records` tuple check in
//   `check_l1_exit_rollback_at` (or the commitment binding in
//   `check_l1_exit_rollback`) fails
//   `b2_rollback_requires_exact_recorded_tuple`.
// - B-3: dropping `verify_link_token_binding` from
//   `peg_in_with_link_token`/`register_bound_note` fails
//   `b3_forged_swapped_tampered_replayed_tokens_rejected`.
// - B-4: dropping the duplicate/spent/registered refusals in
//   `apply_pegin_inner`/`peg_in` fails
//   `b4_unbound_pegin_refuses_duplicate_registered_spent`;
//   reverting bound peg-in to two WAL frames fails
//   `b4_bound_pegin_is_one_atomic_wal_frame` (replay would need
//   the old 0x07+0x01 pair this test never writes).
// - B-5: `rotation_binding::queued_spend_blocks_rotation_b5`.

/// B-1: an ExitLedger that already recorded the exit through
/// its PUBLIC import must not veto the canonical import with
/// DoubleClaim, leaving the note spendable in-pool.
#[test]
fn b1_prepopulated_exit_ledger_cannot_veto_canonical_import() {
    let mut f = fixture();
    let (binding, mut ledger, vault, pair_nf) = bind_note0(&mut f);
    let bytes = spend_bytes(&f, 0);
    let ev = evidence(vault, pair_nf);

    // The ledger learns the exit FIRST (standalone watcher /
    // post-restart rescan), without the pool.
    assert_eq!(ledger.import_confirmed_exit(&binding, Some(&ev)), Ok(true));
    assert!(ledger.is_note_spent(&f.commitments[0]));
    assert!(!f.pool.spent_registry.is_note_spent(&f.commitments[0]));

    // ATTACK SETUP: on the old code this import now failed with
    // DoubleClaim and the spend below succeeded. It must
    // succeed and mark the canonical registry.
    assert_eq!(
        f.pool
            .import_confirmed_l1_exit(&mut ledger, &binding, Some(&ev), EXIT_HEIGHT),
        Ok(true),
        "B-1: pre-populated ExitLedger vetoed the canonical import"
    );
    assert!(f.pool.spent_registry.is_note_spent(&f.commitments[0]));
    assert!(f
        .pool
        .submit_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED (B-1): exited note spent in-pool")
        .contains("already spent"));
}

/// B-2 (registry level): rollback must name the exact recorded
/// (commitment, pair, block_hash, height); cross-note pairs and
/// stale/forged block tuples are refused.
#[test]
fn b2_rollback_requires_exact_recorded_tuple() {
    let mut f = fixture();
    let (binding, mut ledger, vault, pair_nf) = bind_note0(&mut f);
    let block_hash = [0xB2u8; 32];
    assert_eq!(
        f.pool.import_confirmed_l1_exit_at(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
            block_hash,
        ),
        Ok(true)
    );
    let c0 = f.commitments[0];
    let c1 = f.commitments[1];
    let reg = &mut f.pool.spent_registry;
    // Cross-note: note 1's commitment with note 0's pair.
    assert!(
        reg.rollback_l1_exit_spent_at(&c1, &pair_nf, &block_hash, EXIT_HEIGHT)
            .is_err(),
        "B-2: cross-note pair rollback accepted"
    );
    // Forged block hash / wrong height.
    assert!(
        reg.rollback_l1_exit_spent_at(&c0, &pair_nf, &[0xFF; 32], EXIT_HEIGHT)
            .is_err(),
        "B-2: forged block_hash rollback accepted"
    );
    assert!(
        reg.rollback_l1_exit_spent_at(&c0, &pair_nf, &block_hash, EXIT_HEIGHT + 1)
            .is_err(),
        "B-2: wrong-height rollback accepted"
    );
    assert!(reg.is_note_spent(&c0), "refusals must not un-spend");
    // The exact tuple rolls back.
    reg.rollback_l1_exit_spent_at(&c0, &pair_nf, &block_hash, EXIT_HEIGHT)
        .unwrap();
    assert!(!reg.is_note_spent(&c0));
}

/// B-3: forged, swapped, tampered and replayed link tokens are
/// refused at registration. This is also the #761 closure: the
/// forged-token note can never enter the pool bound, so the
/// "spend in-pool first inside an unbound-decoy ring, then
/// exit" order has no bound note to attack with. The honest
/// bound note still spends in a ring of unbound decoys
/// (`pegin_bound_note_cannot_double_spend_pool_first` above).
#[test]
fn b3_forged_swapped_tampered_replayed_tokens_rejected() {
    let mut f = fixture();
    let (token0, proof0, pk0) = binding_for(&f, 0);
    let (token1, proof1, pk1) = binding_for(&f, 1);
    let c0 = f.commitments[0];
    let c1 = f.commitments[1];

    // Honest proof verifies in isolation.
    assert!(verify_link_token_binding(&c0, &pk0, &token0, &proof0).is_ok());
    // Forged dummy token with the honest proof.
    assert!(verify_link_token_binding(&c0, &pk0, &[0xFA; 32], &proof0).is_err());
    assert!(f
        .pool
        .register_bound_note(&c0, &pk0, [0xFA; 32], &proof0)
        .is_err());
    // Swapped: note 1's token+proof presented for note 0.
    assert!(f
        .pool
        .register_bound_note(&c0, &pk1, token1, &proof1)
        .is_err());
    // Gemini round 3 B-1: the assertion above alone is vacuous
    // (`proof1` hashed `c1`). A proof computed FOR `c0` under
    // note 1's secret verifies standalone against `pk1`, so only
    // the pool-note `note_pk` check in `register_bound_note` can
    // refuse it. Deleting that check makes this fail (and
    // re-opens the RT-01 double-spend in both directions).
    let proof1_for_c0 = prove_link_token_binding(f.meta[1].1, &c0);
    assert!(
        verify_link_token_binding(&c0, &pk1, &token1, &proof1_for_c0).is_ok(),
        "fixture drift: swapped-key proof for c0 must verify standalone"
    );
    assert!(
        f.pool
            .register_bound_note(&c0, &pk1, token1, &proof1_for_c0)
            .expect_err("ATTACK SUCCEEDED (B-1): note 0 bound to note 1's key image")
            .contains("note_pk")
    );
    // Tampered z.
    let mut tampered = proof0;
    tampered.z[0] ^= 1;
    assert!(f
        .pool
        .register_bound_note(&c0, &pk0, token0, &tampered)
        .is_err());
    // Replayed: note 0's proof replayed onto commitment 1.
    assert!(verify_link_token_binding(&c1, &pk0, &token0, &proof0).is_err());
    assert!(f
        .pool
        .register_bound_note(&c1, &pk0, token0, &proof0)
        .is_err());
    // Nothing registered by any refusal; the honest one works.
    assert!(f.pool.spent_registry.lineage(&c0).is_none());
    assert!(f.pool.spent_registry.lineage(&c1).is_none());
    f.pool.register_bound_note(&c0, &pk0, token0, &proof0).unwrap();

    // #761 order: a forged-token bound peg-in is refused at the
    // door, so there is no bound note to spend-then-exit.
    let mut pool2 = ShieldedPoolState::new(POOL_ID, vec![ASSET], 4, None).unwrap();
    assert!(pool2
        .peg_in_with_link_token(c1, pk1, vec![0xAA; 16], [0xFA; 32], &proof1)
        .is_err());
    assert_eq!(pool2.notes.len(), 0);
    assert!(pool2.spent_registry.lineage(&c1).is_none());
}

/// B-4 (unbound half): `peg_in` refuses duplicate, registered
/// and spent commitments instead of silently accepting them.
#[test]
fn b4_unbound_pegin_refuses_duplicate_registered_spent() {
    let mut f = fixture();
    let (_, _, pk0) = binding_for(&f, 0);
    // Duplicate of an in-pool commitment.
    assert!(f.pool.peg_in(f.commitments[0], pk0, vec![0xAA; 16]).is_err());
    // Registered lineage cannot be re-pegged unbound.
    let (binding, mut ledger, vault, pair_nf) = bind_note0(&mut f);
    assert!(f.pool.peg_in(f.commitments[0], pk0, vec![0xAA; 16]).is_err());
    // Spent (L1-exited) commitment cannot be pegged back in.
    assert_eq!(
        f.pool.import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        ),
        Ok(true)
    );
    assert!(f.pool.peg_in(f.commitments[0], pk0, vec![0xAA; 16]).is_err());
    assert_eq!(f.pool.notes.len(), 4, "refusals must not mint notes");
}

/// B-4 (atomic half) + B-3/B-2 durability: a bound peg-in is a
/// single WAL frame. After restart the note AND its lineage
/// are both present (never a bricked lineage-only state), a
/// retry is a clean duplicate refusal with the note usable,
/// and an L1 exit recorded with its block hash still blocks
/// the in-pool spend after replay.
#[test]
fn b4_bound_pegin_is_one_atomic_wal_frame() {
    let guard = TempWalGuard::new("bound-atomic");
    let mut pool =
        ShieldedPoolState::new(POOL_ID, vec![ASSET], 4, Some(guard.0.clone())).unwrap();
    let mut binding = BindingRegistry::new(0);
    let vault = Outpoint { tx_hash: [0xE4; 32], vout: 0 };
    let mut meta = Vec::new();
    let mut commitments = Vec::new();
    for i in 0..4u64 {
        let blind = Scalar::from_u64((i + 1) * 97 + 13);
        let sk = Scalar::from_u64((i + 1) * 131 + 29);
        let c = pedersen_commit_asset(100, blind, ASSET).to_bytes();
        let p = mul_g_ct(sk).to_bytes();
        if i == 0 {
            let (token, proof) = link_token_binding_for_sk(sk, &c);
            pool.peg_in_bound(
                &mut binding,
                c,
                p,
                vec![0xAA; 16],
                &vault,
                100_000,
                token,
                &proof,
            )
            .unwrap();
        } else {
            pool.peg_in(c, p, vec![0xAA; 16]).unwrap();
        }
        meta.push((blind, sk));
        commitments.push(c);
    }
    let pair_nf = derive_nullifier(&commitments[0], &vault);
    let mut f = Fixture { pool, meta, commitments };
    let bytes = spend_bytes(&f, 0);
    let block_hash = [0xB4u8; 32];
    let mut ledger = ExitLedger::new();
    assert_eq!(
        f.pool.import_confirmed_l1_exit_at(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
            block_hash,
        ),
        Ok(true)
    );
    let root_before = f.pool.state_root();
    let c0 = f.commitments[0];
    let sk0 = f.meta[0].1;

    // Restart: bound peg-in + block-bound exit both replay.
    let (mut replayed, _torn) =
        ShieldedPoolState::replay_from_wal(POOL_ID, vec![ASSET], 4, &guard.0).unwrap();
    assert_eq!(replayed.state_root(), root_before);
    assert_eq!(replayed.notes.len(), 4);
    assert!(replayed.spent_registry.lineage(&c0).is_some());
    assert_eq!(
        replayed.spent_registry.l1_exit_record(&pair_nf),
        Some((c0, block_hash, EXIT_HEIGHT))
    );
    assert!(replayed
        .submit_transfer_m2(&bytes)
        .expect_err("ATTACK SUCCEEDED: exited bound note spent after WAL replay")
        .contains("already spent"));

    // Retry of the same bound peg-in after restart: refused as
    // a duplicate (the note exists), never wedged in a
    // lineage-only state.
    let (token0, proof0) = link_token_binding_for_sk(sk0, &c0);
    assert!(replayed
        .peg_in_with_link_token(c0, mul_g_ct(sk0).to_bytes(), vec![0xAA; 16], token0, &proof0)
        .is_err());
    assert_eq!(replayed.notes.len(), 4);
}

/// N-1: the epoch-submit (queued) and immediate paths for a
/// PROOF-BOUND note. Honest queue succeeds once; re-queue and
/// immediate submit of the same spend are refused while
/// reserved, an L1 exit import is refused while queued, and
/// after flush the exit stays refused. These are the LIBRARY
/// entry points; the HTTP handlers (`process_epoch_submit` /
/// `process_transfer`) duplicate verify/commit logic inline
/// rather than delegating here, so they are covered separately
/// by the HTTP attack test at the end of this file (Gemini
/// round 3 B-4).
#[test]
fn n1_bound_note_queue_and_submit_paths() {
    let (mut f, binding, mut ledger, vault, pair_nf) = bound_fixture();
    let bytes = spend_bytes(&f, 0);
    f.pool.queue_transfer_m2(&bytes).expect("honest bound queue");
    assert!(f.pool.queue_transfer_m2(&bytes).is_err(), "double queue accepted");
    assert!(f.pool.submit_transfer_m2(&bytes).is_err(), "submit while queued accepted");
    assert!(
        f.pool
            .import_confirmed_l1_exit(
                &mut ledger,
                &binding,
                Some(&evidence(vault, pair_nf)),
                EXIT_HEIGHT,
            )
            .is_err(),
        "exit while queued accepted"
    );
    f.pool.flush_epoch(None).expect("flush queued bound spend");
    assert_eq!(
        f.pool.spent_registry.lineage(&f.commitments[0]).unwrap().state,
        LineageState::Spent { how: SpentHow::PoolSpend, height: 0 }
    );
    assert!(f
        .pool
        .import_confirmed_l1_exit(
            &mut ledger,
            &binding,
            Some(&evidence(vault, pair_nf)),
            EXIT_HEIGHT,
        )
        .is_err());
}

// --- Gemini round 3 (#759): B-1 / B-3 / B-4 attack tests ---

/// Gemini round 3 B-1: an unrelated secret's DLEQ proof for a
/// POOL note must not register. The proof verifies standalone
/// (it is a valid Chaum-Pedersen proof — for the WRONG key), so
/// only binding `note_pk` to the stored pool note refuses it.
/// Before the fix this registered `H(J_fake)` and the real key
/// image spent on both paths. Mutation: deleting the pool-note
/// `note_pk` check in `register_bound_note` fails this test in
/// both spend directions below.
#[test]
fn gemini_b1_unrelated_key_cannot_register_pool_note() {
    let mut f = fixture();
    let c0 = f.commitments[0];
    let sk_fake = Scalar::from_u64(31_337);
    let pk_fake = mul_g_ct(sk_fake).to_bytes();
    let (token_fake, proof_fake) = link_token_binding_for_sk(sk_fake, &c0);
    assert!(
        verify_link_token_binding(&c0, &pk_fake, &token_fake, &proof_fake).is_ok(),
        "fixture drift: fake-key proof must verify standalone"
    );
    let err = f
        .pool
        .register_bound_note(&c0, &pk_fake, token_fake, &proof_fake)
        .expect_err("ATTACK SUCCEEDED (B-1): pool note bound to an unrelated key");
    assert!(err.contains("note_pk"), "got: {err}");
    assert!(f.pool.spent_registry.lineage(&c0).is_none());

    // A commitment that is not a pool note at all is refused
    // too (no pre-registration bricks or shadows a future note).
    let c_unknown = pedersen_commit_asset(100, Scalar::from_u64(777), ASSET).to_bytes();
    let (token_u, proof_u) = link_token_binding_for_sk(Scalar::from_u64(888), &c_unknown);
    assert!(f
        .pool
        .register_bound_note(
            &c_unknown,
            &mul_g_ct(Scalar::from_u64(888)).to_bytes(),
            token_u,
            &proof_u,
        )
        .expect_err("ATTACK SUCCEEDED (B-1): lineage for a non-pool commitment")
        .contains("not in pool"));

    // Direction A with the honest binding: exit, then pool spend.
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
    assert!(f.pool.submit_transfer_m2(&bytes).is_err());
    assert!(f.pool.queue_transfer_m2(&bytes).is_err());

    // Direction B on a fresh pool: pool spend, then exit.
    let mut f2 = fixture();
    let (binding2, mut ledger2, vault2, pair_nf2) = bind_note0(&mut f2);
    let bytes2 = spend_bytes(&f2, 0);
    f2.pool.submit_transfer_m2(&bytes2).unwrap();
    assert!(f2
        .pool
        .import_confirmed_l1_exit(
            &mut ledger2,
            &binding2,
            Some(&evidence(vault2, pair_nf2)),
            EXIT_HEIGHT,
        )
        .is_err());
}

/// Gemini round 3 B-1 (WAL half): a forged
/// `WAL_REC_REGISTER_LINEAGE` frame (tag `0x07`) binding a pool
/// note to an unrelated key must fail `replay_from_wal` closed.
/// Before the fix replay restored the fake lineage and the
/// double-spend survived restart. Mutation: deleting the
/// pool-note `note_pk` check in the replay arm fails this test.
#[test]
fn gemini_b1_wal_replay_rejects_fake_note_pk() {
    let guard = TempWalGuard::new("gemini-b1-wal");
    let f = fixture_with_wal(Some(guard.0.clone()));
    let c0 = f.commitments[0];
    let sk_fake = Scalar::from_u64(31_337);
    let pk_fake = mul_g_ct(sk_fake).to_bytes();
    let (token_fake, proof_fake) = link_token_binding_for_sk(sk_fake, &c0);

    // Hand-append the forged registration frame, exactly as a
    // pre-fix `register_bound_note` call would have persisted it.
    let mut rec = vec![0x07u8];
    rec.extend_from_slice(&c0);
    rec.extend_from_slice(&pk_fake);
    rec.extend_from_slice(&token_fake);
    rec.extend_from_slice(&proof_fake.to_bytes());
    append_wal_record(&guard.0, &rec).unwrap();

    let err = ShieldedPoolState::replay_from_wal(POOL_ID, vec![ASSET], 4, &guard.0)
        .err()
        .unwrap_or_else(|| {
            panic!("ATTACK SUCCEEDED (B-1): WAL replay restored a fake-key lineage")
        });
    assert!(err.contains("note_pk"), "got: {err}");
}

/// Gemini round 3 B-3: a divergent `ExitLedger` audit mirror
/// (note spent, pair-nullifier not — the rotation/rescan shape)
/// must NOT veto the canonical import. Before the fix
/// `import_confirmed_l1_exit_at` refused here and the confirmed
/// L1 exit stayed spendable in-pool. Mutation: restoring the
/// divergent-mirror pre-check (or the strict mirror) fails
/// this test: the import errors and the spend succeeds.
#[test]
fn gemini_b3_divergent_ledger_does_not_veto_canonical_import() {
    let mut f = fixture();
    let c0 = f.commitments[0];
    // Vault V0 binding + honest pool lineage for note 0.
    let vault0 = Outpoint { tx_hash: [0xE1; 32], vout: 0 };
    let mut binding0 = BindingRegistry::new(0);
    binding0.bind(&c0, &vault0, 100_000).unwrap();
    let (token, proof, note_pk) = binding_for(&f, 0);
    f.pool.register_bound_note(&c0, &note_pk, token, &proof).unwrap();
    let nf0 = derive_nullifier(&c0, &vault0);

    // A ledger-only watcher imports the V0 exit: the ledger
    // marks (note, nf0) spent while the canonical registry
    // stays clean (the rescan-divergence precondition).
    let mut ledger = ExitLedger::new();
    assert!(ledger
        .import_confirmed_exit(&binding0, Some(&evidence(vault0, nf0)))
        .unwrap());
    assert!(!f.pool.spent_registry.is_note_spent(&c0));

    // Post-rotation registry view: the same note bound to V1,
    // which then exits on L1 (nf1 != nf0).
    let vault1 = Outpoint { tx_hash: [0xE9; 32], vout: 0 };
    let mut binding1 = BindingRegistry::new(0);
    binding1.bind(&c0, &vault1, 100_000).unwrap();
    let nf1 = derive_nullifier(&c0, &vault1);
    assert_ne!(nf1, nf0);
    assert!(
        ledger.is_note_spent(&c0) && !ledger.is_nullifier_spent(&nf1),
        "fixture drift: ledger must be divergent for (note, nf1)"
    );

    // The canonical import lands despite the divergent mirror,
    // and the mirror is repaired (nf1 recorded, nf0 history kept).
    assert_eq!(
        f.pool.import_confirmed_l1_exit_at(
            &mut ledger,
            &binding1,
            Some(&evidence(vault1, nf1)),
            EXIT_HEIGHT,
            [0xB3; 32],
        ),
        Ok(true),
        "ATTACK SUCCEEDED (B-3): divergent mirror vetoed the canonical import"
    );
    assert!(f.pool.spent_registry.is_note_spent(&c0));
    assert!(f.pool.spent_registry.is_pair_nullifier_spent(&nf1));
    assert!(ledger.is_nullifier_spent(&nf1), "mirror must be repaired");
    assert!(ledger.is_nullifier_spent(&nf0), "mirror history must be kept");

    // And the exited note cannot spend in-pool.
    let bytes = spend_bytes(&f, 0);
    assert!(f.pool.submit_transfer_m2(&bytes).is_err());
    assert!(f.pool.queue_transfer_m2(&bytes).is_err());
}

/// (blinding, note_sk, commitment, note_pk) for the HTTP test's
/// four notes — the fixture scalars, without a library pool.
fn http_note_material() -> Vec<(Scalar, Scalar, [u8; 33], [u8; 33])> {
    (0..4u64)
        .map(|i| {
            let blind = Scalar::from_u64((i + 1) * 97 + 13);
            let sk = Scalar::from_u64((i + 1) * 131 + 29);
            (
                blind,
                sk,
                pedersen_commit_asset(100, blind, ASSET).to_bytes(),
                mul_g_ct(sk).to_bytes(),
            )
        })
        .collect()
}

fn http_pegin_body(c: &[u8; 33], p: &[u8; 33], extra: &str) -> String {
    format!(
        r#"{{"commitment":"{}","note_pk":"{}","envelope_hex":"{}"{extra}}}"#,
        hex::encode(c),
        hex::encode(p),
        hex::encode(&[0xAAu8; 16])
    )
}

/// A valid M2 spend of note 0 against the LIVE server's ring.
fn http_spend_bytes(
    pool: &ShieldedPoolServer,
    material: &[(Scalar, Scalar, [u8; 33], [u8; 33])],
) -> Vec<u8> {
    let ring_pts = {
        let st = pool.state.lock().unwrap();
        st.ring_points().unwrap()
    };
    let (tx, _) = prove_transfer_m2(
        &ring_pts,
        POOL_ID,
        &[ASSET],
        &[DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3],
            secret_pos_in_ring: 0,
            amount: 100,
            asset_id: ASSET,
            blinding: material[0].0,
            note_sk: material[0].1,
        }],
        &[BlindedOutputSpecM2 {
            amount: 100,
            asset_id: ASSET,
            note_pk: mul_g_ct(Scalar::from_u64(9001)).to_bytes(),
            envelope_bytes: vec![0xBB; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .unwrap();
    assert_eq!(
        tx.inputs[0].nullifier,
        compute_triptych_nullifier(material[0].1).to_bytes()
    );
    tx.serialize()
}

/// Gemini round 3 B-4: `POST /v2/pegin` must fail closed on
/// partial/non-string bound payloads instead of silently
/// downgrading to an unbound peg-in, and the bound note's HTTP
/// spend paths (`/v2/transfer`, `/v2/epoch/submit`) must honor
/// the canonical registry in both RT-01 directions. Before the
/// fix, the proof-without-token and non-string-token bodies
/// below returned `200 OK` with NO lineage registered.
/// Mutation: restoring the `(None, _) => None` downgrade in
/// `process_pegin` fails the first block of this test.
#[test]
fn gemini_b4_http_bound_pegin_fails_closed() {
    let material = http_note_material();
    let (c0, pk0) = (material[0].2, material[0].3);
    let (token0, proof0) = link_token_binding_for_sk(material[0].1, &c0);
    let token_hex = hex::encode(&token0);
    let proof_hex = hex::encode(&proof0.to_bytes());
    let admin = [0xA5; 32];
    let admin_hex = hex::encode(&admin);

    let state = ShieldedPoolState::new(POOL_ID, vec![ASSET], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin, None).unwrap();
    let pegin = |pool: &ShieldedPoolServer, body: &str| {
        http_request(&pool.bind_addr, "POST", "/v2/pegin", Some(&admin_hex), Some(body))
    };

    // Every partial/malformed BOUND shape is a 400, never a
    // silent unbound peg-in.
    let mut tampered = proof0.to_bytes();
    tampered[130] ^= 1;
    let bad_bodies = [
        // proof without token
        http_pegin_body(&c0, &pk0, &format!(r#","link_token_proof":"{proof_hex}""#)),
        // non-string token (with proof)
        http_pegin_body(
            &c0,
            &pk0,
            &format!(r#","link_token":123,"link_token_proof":"{proof_hex}""#),
        ),
        // null token (with proof)
        http_pegin_body(
            &c0,
            &pk0,
            &format!(r#","link_token":null,"link_token_proof":"{proof_hex}""#),
        ),
        // token without proof
        http_pegin_body(&c0, &pk0, &format!(r#","link_token":"{token_hex}""#)),
        // non-string proof
        http_pegin_body(
            &c0,
            &pk0,
            &format!(r#","link_token":"{token_hex}","link_token_proof":false"#),
        ),
        // duplicate token key (smuggled second value)
        http_pegin_body(
            &c0,
            &pk0,
            &format!(
                r#","link_token":123,"link_token":"{token_hex}","link_token_proof":"{proof_hex}""#
            ),
        ),
        // tampered DLEQ proof
        http_pegin_body(
            &c0,
            &pk0,
            &format!(
                r#","link_token":"{token_hex}","link_token_proof":"{}""#,
                hex::encode(&tampered)
            ),
        ),
    ];
    for body in &bad_bodies {
        let err = pegin(&pool, body)
            .expect_err("ATTACK SUCCEEDED (B-4): malformed bound pegin accepted");
        assert!(err.contains("400"), "got: {err}");
    }
    {
        let st = pool.state.lock().unwrap();
        assert_eq!(st.notes.len(), 0, "refused pegins must mint nothing");
        assert!(st.spent_registry.lineage(&c0).is_none());
    }

    // Valid bound peg-in over HTTP registers the lineage in the
    // same request; the decoys peg in unbound as before.
    let bound = http_pegin_body(
        &c0,
        &pk0,
        &format!(r#","link_token":"{token_hex}","link_token_proof":"{proof_hex}""#),
    );
    assert!(pegin(&pool, &bound).expect("valid bound pegin").contains(r#""ok":true"#));
    for m in &material[1..] {
        assert!(pegin(&pool, &http_pegin_body(&m.2, &m.3, ""))
            .expect("unbound decoy pegin")
            .contains(r#""ok":true"#));
    }
    {
        let st = pool.state.lock().unwrap();
        assert_eq!(st.notes.len(), 4);
        assert!(st.spent_registry.lineage(&c0).is_some(), "HTTP bound pegin must register");
    }

    // Direction B over HTTP: the bound note spends via
    // /v2/transfer once; the replay and the L1 exit are refused.
    let bytes = http_spend_bytes(&pool, &material);
    let tx_body = format!(r#"{{"tx_hex":"{}"}}"#, hex::encode(&bytes));
    assert!(http_request(&pool.bind_addr, "POST", "/v2/transfer", None, Some(&tx_body))
        .expect("honest bound HTTP transfer")
        .contains(r#""ok":true"#));
    assert!(http_request(&pool.bind_addr, "POST", "/v2/transfer", None, Some(&tx_body))
        .expect_err("ATTACK SUCCEEDED: bound note spent twice over HTTP")
        .contains("400"));
    assert!(http_request(&pool.bind_addr, "POST", "/v2/epoch/submit", None, Some(&tx_body))
        .expect_err("ATTACK SUCCEEDED: spent bound note queued over HTTP")
        .contains("400"));
    let vault = Outpoint { tx_hash: [0xE7; 32], vout: 0 };
    let mut binding = BindingRegistry::new(0);
    binding.bind(&c0, &vault, 100_000).unwrap();
    let pair_nf = derive_nullifier(&c0, &vault);
    {
        let mut st = pool.state.lock().unwrap();
        let mut ledger = ExitLedger::new();
        assert!(st
            .import_confirmed_l1_exit(&mut ledger, &binding, Some(&evidence(vault, pair_nf)), EXIT_HEIGHT)
            .is_err());
    }
    pool.stop();

    // Direction A over HTTP on a fresh server: exit first, then
    // both HTTP spend paths refuse the bound note.
    let state2 = ShieldedPoolState::new(POOL_ID, vec![ASSET], 4, None).unwrap();
    let mut pool2 = ShieldedPoolServer::start("127.0.0.1:0", state2, admin, None).unwrap();
    assert!(pegin(&pool2, &bound).expect("valid bound pegin").contains(r#""ok":true"#));
    for m in &material[1..] {
        assert!(pegin(&pool2, &http_pegin_body(&m.2, &m.3, ""))
            .expect("unbound decoy pegin")
            .contains(r#""ok":true"#));
    }
    let bytes2 = http_spend_bytes(&pool2, &material);
    {
        let mut st = pool2.state.lock().unwrap();
        let mut ledger = ExitLedger::new();
        assert_eq!(
            st.import_confirmed_l1_exit(
                &mut ledger,
                &binding,
                Some(&evidence(vault, pair_nf)),
                EXIT_HEIGHT,
            ),
            Ok(true)
        );
    }
    let tx_body2 = format!(r#"{{"tx_hex":"{}"}}"#, hex::encode(&bytes2));
    assert!(http_request(&pool2.bind_addr, "POST", "/v2/transfer", None, Some(&tx_body2))
        .expect_err("ATTACK SUCCEEDED: exited bound note spent via /v2/transfer")
        .contains("400"));
    assert!(http_request(&pool2.bind_addr, "POST", "/v2/epoch/submit", None, Some(&tx_body2))
        .expect_err("ATTACK SUCCEEDED: exited bound note queued via /v2/epoch/submit")
        .contains("400"));
    pool2.stop();
}
