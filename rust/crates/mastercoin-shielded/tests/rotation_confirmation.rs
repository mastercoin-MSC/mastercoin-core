//! #306 rotation-confirmation safety (Gemini red-team follow-on).
//!
//! Two shapes are pinned here:
//!
//! 1. Planning a rotation must NOT retire the old vault. The old
//!    binding stays live — and the old vault stays spendable —
//!    until the rotation transaction reaches
//!    `ROTATION_CONFIRMATIONS`. A rotation that never confirms
//!    therefore strands nothing.
//! 2. A confirmed exit can never be silently dropped. Presenting
//!    one for dropping is an explicit, logged error
//!    (`ConfirmedExitDropRefused` plus an entry in the ledger's
//!    refused-drop audit log), and the exit remains importable.

use mastercoin_shielded::force_exit::*;

fn ops() -> [[u8; 33]; 3] {
    [synthetic_pubkey(b"op1"), synthetic_pubkey(b"op2"), synthetic_pubkey(b"op3")]
}
fn holder_a() -> [u8; 33] { synthetic_pubkey(b"holder-A") }
fn holder_b() -> [u8; 33] { synthetic_pubkey(b"holder-B") }

fn evidence(vault: Outpoint, nullifier: [u8; 32]) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&nullifier);
    ConfirmedExitEvidence::from_l1_observation(vault, payload).unwrap()
}

fn op(byte: u8, vout: u32) -> Outpoint {
    Outpoint { tx_hash: [byte; 32], vout }
}

struct Fixture {
    plan: PeginPlan,
    reg: BindingRegistry,
}

fn fixture() -> Fixture {
    let plan = plan_direct_pegin(100_000, holder_a(), ops(), 800_000, &[43u8; 32]).unwrap();
    assert_pegin_mints_exit_alongside(&plan).unwrap();
    let pkg = &plan.exit_packages[0];
    let mut reg = BindingRegistry::new(0);
    reg.bind(&pkg.note_commitment, &pkg.vault_outpoint, pkg.vault.denomination_sats())
        .unwrap();
    Fixture { plan, reg }
}

fn plan_rotation(f: &mut Fixture, ledger: &ExitLedger, new_op: Outpoint) -> NoteRotation {
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    plan_note_rotation(
        &mut f.reg,
        ledger,
        &old_pkg.note_commitment,
        &(old_op, old_vault),
        new_op,
        holder_b(),
        [71u8; 32],
        &holder_a(),
    )
    .unwrap()
}

/// Attack/regression: a rotation that never confirms leaves the
/// old vault spendable. Planning alone retires nothing, an
/// under-confirmed rotation retires nothing, and the holder's
/// original exit package still exits through the old vault.
#[test]
fn rotation_that_never_confirms_leaves_old_vault_spendable() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let root_before = f.reg.root();
    let mut ledger = ExitLedger::new();

    let new_op = op(0x71, 0);
    let nr = plan_rotation(&mut f, &ledger, new_op);

    // Planned only: old binding still live, root unchanged, old
    // vault not superseded, new vault not bound yet.
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    assert_eq!(f.reg.bound_note_for_vault(&old_op), Some(old_pkg.note_commitment));
    assert_eq!(f.reg.bound_note_for_vault(&new_op), None);
    assert!(!f.reg.is_superseded_vault(&old_op));
    assert!(f.reg.superseded_bindings().is_empty());
    assert_eq!(f.reg.root(), root_before);
    assert!(f.reg.pending_rotation_for_note(&old_pkg.note_commitment).is_some());
    assert!(f.reg.audit().is_ok());

    // Seen in a block or two is not confirmed: finalizing early
    // is refused and still retires nothing.
    for confs in [0u32, 1, ROTATION_CONFIRMATIONS - 1] {
        assert_eq!(
            confirm_note_rotation(&mut f.reg, &ledger, &nr, confs),
            Err(ForceExitError::RotationNotConfirmed),
            "{confs} confirmations must not retire the old vault"
        );
        assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    }

    // The rotation tx is now dropped / never mined. The old exit
    // package must still mine against the old vault.
    let mut l1 = L1Harness::new(800_000);
    l1.fund_vault(old_op, old_vault.clone());
    l1.kill_all_operators();
    l1.advance_to(old_vault.cltv_height());
    let tx = l1.mine_unilateral_exit(&old_pkg, 2).unwrap();
    assert!(tx.payout_sats > 0);

    // And the old pair still imports as a confirmed exit.
    assert_eq!(
        ledger.import_confirmed_exit(&f.reg, Some(&evidence(old_op, old_pkg.nullifier))),
        Ok(true)
    );

    // Exit won the race: a late "confirmation" of the rotation
    // can no longer move a spent note.
    assert_eq!(
        confirm_note_rotation(&mut f.reg, &ledger, &nr, ROTATION_CONFIRMATIONS),
        Err(ForceExitError::DoubleClaim)
    );
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
}

/// Happy path under the new rule: only at finality does the live
/// binding move and the old vault retire.
#[test]
fn confirmed_rotation_retires_old_vault_only_at_finality() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, _old_vault) = f.plan.vaults[0].clone();
    let mut ledger = ExitLedger::new();

    let new_op = op(0x72, 0);
    let nr = plan_rotation(&mut f, &ledger, new_op);
    let new_pkg = nr.new_exit_package.clone();

    // New pair does not import before confirmation.
    assert!(ledger
        .import_confirmed_exit(&f.reg, Some(&evidence(new_op, new_pkg.nullifier)))
        .is_err());
    assert!(!ledger.is_note_spent(&old_pkg.note_commitment));

    assert!(confirm_note_rotation(&mut f.reg, &ledger, &nr, ROTATION_CONFIRMATIONS).is_ok());
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(new_op));
    assert!(f.reg.is_superseded_vault(&old_op));
    assert!(f.reg.pending_rotation_for_note(&old_pkg.note_commitment).is_none());
    assert!(f.reg.audit().is_ok());

    // After finality the old exit is refused and the new imports once.
    assert!(ledger
        .import_confirmed_exit(&f.reg, Some(&evidence(old_op, old_pkg.nullifier)))
        .is_err());
    assert_eq!(
        ledger.import_confirmed_exit(&f.reg, Some(&evidence(new_op, new_pkg.nullifier))),
        Ok(true)
    );
}

/// Aborting an unconfirmed rotation frees the note for a fresh
/// rotation attempt; confirming with nothing pending is refused.
#[test]
fn abort_unconfirmed_rotation_leaves_old_vault_live() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, _old_vault) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();

    let nr = plan_rotation(&mut f, &ledger, op(0x73, 0));
    let aborted = f.reg.abort_rotation(&old_pkg.note_commitment).unwrap();
    assert_eq!(aborted.new_vault_outpoint, op(0x73, 0));
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    assert!(f.reg.superseded_bindings().is_empty());

    assert_eq!(
        confirm_note_rotation(&mut f.reg, &ledger, &nr, ROTATION_CONFIRMATIONS),
        Err(ForceExitError::BindingMismatch),
        "an aborted rotation must not confirm later"
    );
    // A fresh rotation to another vault can be staged and confirmed.
    let nr2 = plan_rotation(&mut f, &ledger, op(0x74, 0));
    assert!(confirm_note_rotation(&mut f.reg, &ledger, &nr2, ROTATION_CONFIRMATIONS).is_ok());
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(op(0x74, 0)));
}

/// Attack: while a rotation is pending, a second staging attempt
/// for the same note (e.g. repointing it at an attacker vault)
/// is refused and the original pending rotation is untouched.
#[test]
fn second_pending_rotation_for_same_note_is_refused() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();

    let _nr = plan_rotation(&mut f, &ledger, op(0x75, 0));
    assert!(plan_note_rotation(
        &mut f.reg,
        &ledger,
        &old_pkg.note_commitment,
        &(old_op, old_vault),
        op(0x76, 0),
        synthetic_pubkey(b"mallory"),
        [72u8; 32],
        &holder_a(),
    )
    .is_err());
    let pending = f.reg.pending_rotation_for_note(&old_pkg.note_commitment).unwrap();
    assert_eq!(pending.new_vault_outpoint, op(0x75, 0));
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
}

/// Attack/regression: a confirmed exit presented for dropping is
/// refused loudly, the refusal is logged, nothing is spent or
/// lost, and the same exit still imports afterwards.
#[test]
fn confirmed_exit_presented_for_dropping_is_refused_and_logged() {
    let f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, _old_vault) = f.plan.vaults[0].clone();
    let mut ledger = ExitLedger::new();
    let ev = evidence(old_op, old_pkg.nullifier);

    assert_eq!(
        ledger.drop_confirmed_exit(&f.reg, &ev),
        Err(ForceExitError::ConfirmedExitDropRefused)
    );
    assert_eq!(ledger.refused_drops().len(), 1);
    assert_eq!(ledger.refused_drops()[0].vault_outpoint, old_op);
    assert_eq!(ledger.refused_drops()[0].nullifier, old_pkg.nullifier);
    assert_eq!(ledger.refused_drops()[0].note_commitment, old_pkg.note_commitment);
    // The refused drop spent nothing and lost nothing.
    assert!(!ledger.is_note_spent(&old_pkg.note_commitment));
    assert_eq!(ledger.import_confirmed_exit(&f.reg, Some(&ev)), Ok(true));

    // Even after import, dropping the confirmed exit stays a
    // refused, logged error — never a silent Ok.
    assert_eq!(
        ledger.drop_confirmed_exit(&f.reg, &ev),
        Err(ForceExitError::ConfirmedExitDropRefused)
    );
    assert_eq!(ledger.refused_drops().len(), 2);

    // Garbage evidence is not a confirmed exit: refused as a
    // mismatch, and not recorded as a refused confirmed drop.
    let bogus = evidence(old_op, [0xEEu8; 32]);
    assert_eq!(
        ledger.drop_confirmed_exit(&f.reg, &bogus),
        Err(ForceExitError::BindingMismatch)
    );
    assert_eq!(ledger.refused_drops().len(), 2);
}
