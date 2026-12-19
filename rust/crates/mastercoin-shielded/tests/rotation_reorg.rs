//! Reorg adversarial tests for #306 rotation re-binding (follow-on
//! to PR #539, seat job 20261219-1531).
//!
//! PR #539 records a rotation only in `BindingRegistry`'s in-memory
//! live binding plus its `superseded` audit list, with no block
//! height, no journal entry and no undo path, and `ExitLedger`'s
//! spent sets are append-only. These tests pin the rollback rule
//! this crate now enforces via the height-indexed journal
//! (`wal::ReorgJournal` over a `(BindingRegistry, ExitLedger)`
//! snapshot): every re-bind, accepted root and spent mark rolls
//! back atomically with its journal checkpoint, or the reorg is
//! refused explicitly when it reaches past the journal horizon.
//!
//! (a) rotation + re-bound exit, then a reorg unwinding both: the
//!     orphaned exit must not survive as a second spendable right;
//! (b) a reorg unwinding the rotation before any exit leaves the
//!     position exitable against the restored pre-rotation vault;
//! (c) a reorg deeper than the journal horizon is refused and
//!     leaves all state untouched, never silently accepted.

use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::wal::ReorgJournal;

fn ops() -> [[u8; 33]; 3] {
    [synthetic_pubkey(b"op1"), synthetic_pubkey(b"op2"), synthetic_pubkey(b"op3")]
}
fn holder_a() -> [u8; 33] { synthetic_pubkey(b"holder-A") }
fn holder_b() -> [u8; 33] { synthetic_pubkey(b"holder-B") }

fn op(byte: u8, vout: u32) -> Outpoint {
    Outpoint { tx_hash: [byte; 32], vout }
}
fn block(byte: u8) -> [u8; 32] { [byte; 32] }

fn evidence(vault: Outpoint, nullifier: [u8; 32]) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&nullifier);
    ConfirmedExitEvidence::from_l1_observation(vault, payload).unwrap()
}

// Journal heights sit above both vaults' CLTV heights (funding at
// 800_000: old CLTV 826_208, rotated CLTV 825_200), so the harness
// can mine exits at the same heights the journal checkpoints.
const H_PRE: u32 = 826_300;
const H_ROT: u32 = 826_310;
const H_EXIT: u32 = 826_320;

struct Fixture {
    plan: PeginPlan,
    reg: BindingRegistry,
    ledger: ExitLedger,
    new_op: Outpoint,
}

fn fixture() -> Fixture {
    let plan = plan_direct_pegin(100_000, holder_a(), ops(), 800_000, &[97u8; 32]).unwrap();
    assert_pegin_mints_exit_alongside(&plan).unwrap();
    let pkg = &plan.exit_packages[0];
    let mut reg = BindingRegistry::new(0);
    reg.bind(&pkg.note_commitment, &pkg.vault_outpoint, pkg.vault.denomination_sats()).unwrap();
    Fixture { plan, reg, ledger: ExitLedger::new(), new_op: op(0xD1, 0) }
}

fn rotate(f: &mut Fixture) -> NoteRotation {
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    plan_note_rotation(
        &mut f.reg,
        &f.ledger,
        &old_pkg.note_commitment,
        &(old_op, old_vault),
        f.new_op,
        holder_b(),
        [98u8; 32],
        &holder_a(),
    )
    .unwrap()
}

/// (a) Rotation happens, the pre-rotation position re-binds and
/// exits against the rotated vault, then a deep reorg unwinds the
/// rotation (and with it the exit block). After journal rollback
/// the orphaned exit confers no surviving right: its evidence no
/// longer imports, its package cannot mine, and exactly one exit
/// — against the restored pre-rotation vault — succeeds in total.
#[test]
fn reorg_unwinding_rotation_and_exit_leaves_no_double_spendable_right() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let pre_root = f.reg.root();

    let mut journal: ForceExitJournal = ReorgJournal::new(100);
    journal_checkpoint(&mut journal, H_PRE, block(0xA0), &f.reg, &f.ledger).unwrap();

    // Rotation on the soon-to-be-orphaned fork.
    let nr = rotate(&mut f);
    let new_pkg = nr.new_exit_package.clone();
    journal_checkpoint(&mut journal, H_ROT, block(0xA1), &f.reg, &f.ledger).unwrap();

    // The re-bound position exits against the rotated vault: the
    // exit mines on that fork and its evidence imports.
    let mut orphan_chain = L1Harness::new(H_EXIT);
    orphan_chain.fund_vault(f.new_op, nr.rotation.new_vault.clone());
    let exit_tx = orphan_chain.mine_unilateral_exit(&new_pkg, 2).unwrap();
    assert_eq!(
        f.ledger.import_confirmed_exit(
            &f.reg,
            Some(&evidence(f.new_op, exit_tx.nullifier)),
        ),
        Ok(true)
    );
    assert!(f.ledger.is_note_spent(&old_pkg.note_commitment));
    journal_checkpoint(&mut journal, H_EXIT, block(0xA2), &f.reg, &f.ledger).unwrap();

    // Deep reorg: the rotation and exit blocks are orphaned; the
    // surviving chain still has the pre-rotation vault unspent.
    rollback_force_exit(&mut journal, &mut f.reg, &mut f.ledger, H_PRE, &block(0xA0))
        .unwrap();
    assert_eq!(f.reg.root(), pre_root);
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    assert!(!f.reg.is_superseded_vault(&old_op));
    assert!(!f.ledger.is_note_spent(&old_pkg.note_commitment));
    assert!(!f.ledger.is_nullifier_spent(&new_pkg.nullifier));

    // The orphaned exit is not a surviving right: replaying its
    // evidence against the restored registry imports nothing.
    assert_eq!(
        f.ledger.import_confirmed_exit(
            &f.reg,
            Some(&evidence(f.new_op, exit_tx.nullifier)),
        ),
        Err(ForceExitError::BindingMismatch)
    );
    assert!(!f.ledger.is_note_spent(&old_pkg.note_commitment));

    // On the surviving chain the rotated vault does not exist, so
    // the re-bound package cannot mine; the original package exits
    // exactly once and every second claim is a double claim.
    let mut surviving = L1Harness::new(H_EXIT);
    surviving.fund_vault(old_op, old_vault.clone());
    surviving.ledger = f.ledger.clone();
    assert_eq!(
        surviving.mine_unilateral_exit(&new_pkg, 2),
        Err(ForceExitError::BackingSpent)
    );
    let restored_tx = surviving.mine_unilateral_exit(&old_pkg, 2).unwrap();
    assert_eq!(
        surviving.mine_unilateral_exit(&old_pkg, 2),
        Err(ForceExitError::DoubleClaim)
    );
    assert_eq!(
        surviving.ledger.import_confirmed_exit(
            &f.reg,
            Some(&evidence(old_op, restored_tx.nullifier)),
        ),
        Err(ForceExitError::DoubleClaim)
    );
    assert_eq!(
        surviving.ledger.import_confirmed_exit(
            &f.reg,
            Some(&evidence(f.new_op, exit_tx.nullifier)),
        ),
        Err(ForceExitError::BindingMismatch)
    );
}

/// (b) A reorg unwinds the rotation before any exit. PR #539's
/// `superseded` ban would leave the position stuck forever (the
/// pre-rotation vault could never be re-bound in that registry);
/// journal rollback restores the pre-rotation live binding, root
/// and superseded set, and the position exits against the
/// restored vault.
#[test]
fn reorg_unwinding_rotation_before_exit_restores_pre_rotation_vault() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let pre_root = f.reg.root();

    let mut journal: ForceExitJournal = ReorgJournal::new(100);
    journal_checkpoint(&mut journal, H_PRE, block(0xB0), &f.reg, &f.ledger).unwrap();
    let nr = rotate(&mut f);
    journal_checkpoint(&mut journal, H_ROT, block(0xB1), &f.reg, &f.ledger).unwrap();
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(f.new_op));
    assert!(f.reg.is_superseded_vault(&old_op));

    rollback_force_exit(&mut journal, &mut f.reg, &mut f.ledger, H_PRE, &block(0xB0))
        .unwrap();
    assert_eq!(f.reg.root(), pre_root);
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    assert_eq!(f.reg.bound_note_for_vault(&f.new_op), None);
    assert!(!f.reg.is_superseded_vault(&old_op));
    assert!(f.reg.superseded_bindings().is_empty());
    assert!(f.reg.audit().is_ok());

    // Exitable against the restored vault, exactly once; the
    // orphaned rotation's package and evidence are dead.
    let mut surviving = L1Harness::new(H_EXIT);
    surviving.fund_vault(old_op, old_vault);
    surviving.ledger = f.ledger.clone();
    assert_eq!(
        surviving.mine_unilateral_exit(&nr.new_exit_package, 2),
        Err(ForceExitError::BackingSpent)
    );
    assert!(surviving.mine_unilateral_exit(&old_pkg, 2).is_ok());
    assert_eq!(
        surviving.mine_unilateral_exit(&old_pkg, 2),
        Err(ForceExitError::DoubleClaim)
    );
}

/// (c) A reorg deeper than the journal horizon — and every other
/// unjournaled reorg shape — is refused explicitly and leaves the
/// registry, the ledger and the journal exactly as they were.
#[test]
fn reorg_beyond_journal_horizon_is_refused_and_changes_nothing() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();

    // Horizon of 10 blocks; checkpoints span 100 blocks.
    let mut journal: ForceExitJournal = ReorgJournal::new(10);
    journal_checkpoint(&mut journal, H_PRE, block(0xC0), &f.reg, &f.ledger).unwrap();
    let _nr = rotate(&mut f);
    journal_checkpoint(&mut journal, H_ROT, block(0xC1), &f.reg, &f.ledger).unwrap();
    journal_checkpoint(&mut journal, H_PRE + 100, block(0xC2), &f.reg, &f.ledger).unwrap();

    let root_before = f.reg.root();
    let tip_before = journal.tip_height();

    // Depth 100 > horizon 10: refused, nothing moves.
    assert_eq!(
        rollback_force_exit(&mut journal, &mut f.reg, &mut f.ledger, H_PRE, &block(0xC0)),
        Err(ForceExitError::ReorgTooDeep)
    );
    // A height with no checkpoint at all: refused.
    assert_eq!(
        rollback_force_exit(
            &mut journal, &mut f.reg, &mut f.ledger, H_PRE + 95, &block(0xC9),
        ),
        Err(ForceExitError::ReorgTooDeep)
    );
    // A height above the tip is not a reorg: refused.
    assert_eq!(
        rollback_force_exit(
            &mut journal, &mut f.reg, &mut f.ledger, H_PRE + 101, &block(0xC3),
        ),
        Err(ForceExitError::JournalOutOfOrder)
    );
    // The surviving hash at the target height must be the
    // journaled one; a different hash means the target itself was
    // reorged and there is no surviving checkpoint to restore.
    assert_eq!(
        rollback_force_exit(
            &mut journal, &mut f.reg, &mut f.ledger, H_PRE + 100, &block(0xFF),
        ),
        Err(ForceExitError::ReorgHashMismatch)
    );

    assert_eq!(f.reg.root(), root_before);
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(f.new_op));
    assert!(!f.ledger.is_note_spent(&old_pkg.note_commitment));
    assert_eq!(journal.tip_height(), tip_before);

    // Checkpoints must be strictly increasing; rewinding the
    // journal by recording over history is refused too.
    assert_eq!(
        journal_checkpoint(&mut journal, H_PRE, block(0xC0), &f.reg, &f.ledger),
        Err(ForceExitError::JournalOutOfOrder)
    );
    assert_eq!(journal.tip_height(), tip_before);
}
