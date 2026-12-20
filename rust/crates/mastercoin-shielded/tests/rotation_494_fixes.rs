//! Adversarial tests for the PR #494 follow-up HIGH findings
//! (second-lineage review, rotation binding):
//!
//! - 494-F1 (reorg): `BindingRegistry` had no rollback/undo and
//!   no persistence codec. A rotation reorged out of the chain
//!   left the note bound to a never-funded vault while the old
//!   vault was unspent and exitable again — pool-reserve loss /
//!   double-spend. These tests show the journal rollback (and
//!   the codec that carries it across a restart) refusing that
//!   outcome, plus `ExitLedger` un-spending with the same rules.
//! - 494-F2 (pre-confirmation): the live binding moved (and a
//!   preimage-bearing exit package was handed out) before the L1
//!   rotation confirmed, so the previous holder could still
//!   spend the old vault solo. Binding moves now require
//!   `ROTATION_CONFIRMATIONS` (`RotationNotFinal` below that).
//! - 494-F3 (off-curve burn): a rotation to an off-curve
//!   `new_holder` built a vault no signature can ever spend.
//!   Off-curve/invalid holder and operator keys are now refused
//!   (`InvalidPubkey`) on every construction path, before any
//!   L1 output exists. Deleting the on-curve check in
//!   `validate_quorum` makes the F3 tests fail (mutation check).

use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::sha256::sha256;

fn ops() -> [[u8; 33]; 3] {
    [synthetic_pubkey(b"op1"), synthetic_pubkey(b"op2"), synthetic_pubkey(b"op3")]
}
fn holder_a() -> [u8; 33] { synthetic_pubkey(b"holder-A") }
fn holder_b() -> [u8; 33] { synthetic_pubkey(b"holder-B") }

fn op(byte: u8, vout: u32) -> Outpoint {
    Outpoint { tx_hash: [byte; 32], vout }
}

fn evidence(vault: Outpoint, nullifier: [u8; 32]) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&nullifier);
    ConfirmedExitEvidence::from_l1_observation(vault, payload).unwrap()
}

/// One bound note/vault plus its registry, ready to rotate.
struct Fixture {
    plan: PeginPlan,
    reg: BindingRegistry,
}

fn fixture() -> Fixture {
    let plan = plan_direct_pegin(100_000, holder_a(), ops(), 800_000, &[41u8; 32]).unwrap();
    assert_pegin_mints_exit_alongside(&plan).unwrap();
    let pkg = &plan.exit_packages[0];
    let mut reg = BindingRegistry::new(0);
    reg.bind(&pkg.note_commitment, &pkg.vault_outpoint, pkg.vault.denomination_sats())
        .unwrap();
    Fixture { plan, reg }
}

/// Deterministic off-curve / invalid compressed keys (494-F3).
fn off_curve_keys() -> Vec<(&'static str, [u8; 33])> {
    // x = 0: y^2 = 7 is a quadratic non-residue mod p.
    let mut x0 = [0u8; 33];
    x0[0] = 0x02;
    // x = 5: y^2 = 132 is a quadratic non-residue mod p.
    let mut x5 = [0u8; 33];
    x5[0] = 0x02;
    x5[32] = 5;
    // The pre-fix synthetic form for a label whose hash is off-curve.
    let mut legacy = [0u8; 33];
    legacy[0] = 0x02;
    legacy[1..].copy_from_slice(&sha256(b"op1"));
    // x >= p (out of field range).
    let mut too_big = [0xffu8; 33];
    too_big[0] = 0x02;
    // Bad prefix on an otherwise valid x.
    let mut bad_prefix = holder_a();
    bad_prefix[0] = 0x04;
    vec![
        ("x=0 off-curve", x0),
        ("x=5 off-curve", x5),
        ("legacy 0x02||sha256 off-curve", legacy),
        ("x >= p", too_big),
        ("bad prefix 0x04", bad_prefix),
        ("all-zero (infinity)", [0u8; 33]),
    ]
}

// --- 494-F3: off-curve keys can never reach an L1 output ---

#[test]
fn f3_off_curve_keys_fail_validation_and_synthetic_keys_are_on_curve() {
    for label in [&b"op1"[..], b"op2", b"op3", b"holder-A", b"holder-B", b"holder-C", b"mallory"] {
        assert!(
            is_valid_compressed_pubkey(&synthetic_pubkey(label)),
            "synthetic_pubkey({label:?}) must be on-curve after the F3 fix"
        );
    }
    for (label, key) in off_curve_keys() {
        assert!(!is_valid_compressed_pubkey(&key), "{label} must be rejected");
    }
}

#[test]
fn f3_vault_construction_refuses_off_curve_holder_or_operator() {
    for (label, bad) in off_curve_keys() {
        assert_eq!(
            VaultDescriptor::new(
                VaultOuterForm::P2wsh, 100_000, bad, ops(), 800_000, sha256(&[9u8; 32]),
            ),
            Err(ForceExitError::InvalidPubkey),
            "off-curve holder ({label}) must not construct a vault"
        );
        // Distinct, non-holder operator slot carrying the bad key.
        let mut bad_ops = ops();
        if bad != bad_ops[0] && bad != bad_ops[1] {
            bad_ops[2] = bad;
            assert_eq!(
                VaultDescriptor::new(
                    VaultOuterForm::P2wsh, 100_000, holder_a(), bad_ops, 800_000,
                    sha256(&[9u8; 32]),
                ),
                Err(ForceExitError::InvalidPubkey),
                "off-curve operator ({label}) must not construct a vault"
            );
        }
    }
    // Peg-in planning builds L1 vault outputs: refused up front too.
    let (_, bad) = off_curve_keys().into_iter().next().unwrap();
    assert_eq!(
        plan_direct_pegin(100_000, bad, ops(), 800_000, &[42u8; 32]),
        Err(ForceExitError::InvalidPubkey)
    );
}

#[test]
fn f3_rotation_to_off_curve_new_holder_is_refused_and_moves_nothing() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();
    let root_before = f.reg.root();
    let journal_before = f.reg.journal_len();

    for (label, bad) in off_curve_keys() {
        // The L1 half itself refuses: no rotated vault descriptor.
        assert_eq!(
            old_vault.rebind(bad, sha256(&[71u8; 32])),
            Err(ForceExitError::InvalidPubkey),
            "rebind to {label} must refuse"
        );
        assert_eq!(
            plan_rotation(&(old_op, old_vault.clone()), op(0x71, 0), bad, sha256(&[71u8; 32])),
            Err(ForceExitError::InvalidPubkey),
            "plan_rotation to {label} must refuse"
        );
        // And therefore the full note rotation refuses before the
        // registry is touched — no L1 output naming `bad` exists.
        assert_eq!(
            plan_note_rotation(
                &mut f.reg, &ledger, &old_pkg.note_commitment,
                &(old_op, old_vault.clone()), op(0x71, 0), bad, [71u8; 32],
                &holder_a(), ROTATION_CONFIRMATIONS,
            ),
            Err(ForceExitError::InvalidPubkey),
            "plan_note_rotation to {label} must refuse"
        );
    }
    assert_eq!(f.reg.root(), root_before);
    assert_eq!(f.reg.journal_len(), journal_before);
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    assert!(f.reg.superseded_bindings().is_empty());
    assert!(f.reg.audit().is_ok());
}

// --- 494-F2: no binding move (and no exit package) pre-finality ---

#[test]
fn f2_pre_confirmation_rotation_is_refused_and_moves_nothing() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();
    let root_before = f.reg.root();
    let journal_before = f.reg.journal_len();
    let new_op = op(0x72, 0);

    // The solo pre-confirmation attack: the previous holder (or a
    // caller driving things on their behalf) tries to move the
    // binding while the rotation transaction is unconfirmed, at
    // every depth below finality. Each attempt must refuse BEFORE
    // the preimage-bearing exit package is minted or any binding
    // moves — the old vault remains the note's one live backing.
    for confirmations in [0u32, 1, ROTATION_CONFIRMATIONS - 1] {
        assert_eq!(
            plan_note_rotation(
                &mut f.reg, &ledger, &old_pkg.note_commitment,
                &(old_op, old_vault.clone()), new_op, holder_b(), [72u8; 32],
                &holder_a(), confirmations,
            ),
            Err(ForceExitError::RotationNotFinal),
            "{confirmations} confirmations must not move the binding"
        );
        // The registry-level gate cannot be bypassed either: the
        // same rotation attempted directly through `rotate` with
        // an otherwise perfectly valid rotated vault refuses.
        let new_vault = old_vault.rebind(holder_b(), sha256(&[72u8; 32])).unwrap();
        assert_eq!(
            f.reg.rotate(
                &old_pkg.note_commitment, &old_op, &old_vault, &new_op, &new_vault,
                &holder_b(), &holder_a(), &ledger, confirmations,
            ),
            Err(ForceExitError::RotationNotFinal),
            "rotate at {confirmations} confirmations must refuse"
        );
    }
    assert_eq!(f.reg.root(), root_before);
    assert_eq!(f.reg.journal_len(), journal_before);
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    assert_eq!(f.reg.bound_note_for_vault(&new_op), None);
    assert!(f.reg.superseded_bindings().is_empty());

    // While unconfirmed, there is no exit against the would-be
    // new vault (nothing is bound there); the old vault's exit is
    // still the only one that can import — exactly once.
    let mut import_ledger = ExitLedger::new();
    let new_nullifier = derive_nullifier(&old_pkg.note_commitment, &new_op);
    assert!(import_ledger
        .import_confirmed_exit(&f.reg, Some(&evidence(new_op, new_nullifier)))
        .is_err());
    assert!(!import_ledger.is_note_spent(&old_pkg.note_commitment));
    assert_eq!(
        import_ledger.import_confirmed_exit(
            &f.reg, Some(&evidence(old_op, old_pkg.nullifier))),
        Ok(true)
    );
}

#[test]
fn f2_rotation_at_exact_finality_boundary_succeeds() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();

    assert!(!rotation_is_final(ROTATION_CONFIRMATIONS - 1));
    assert!(rotation_is_final(ROTATION_CONFIRMATIONS));
    let nr = plan_note_rotation(
        &mut f.reg, &ledger, &old_pkg.note_commitment,
        &(old_op, old_vault.clone()), op(0x73, 0), holder_b(), [73u8; 32],
        &holder_a(), ROTATION_CONFIRMATIONS,
    )
    .unwrap();
    assert_eq!(
        f.reg.bound_vault_for_note(&old_pkg.note_commitment),
        Some(op(0x73, 0))
    );
    assert_eq!(nr.new_exit_package.vault_outpoint, op(0x73, 0));
    assert!(f.reg.is_superseded_vault(&old_op));
}

// --- 494-F1: reorg rollback restores the exact earlier state ---

#[test]
fn f1_reorg_rollback_of_a_rotation_restores_the_old_live_binding() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();
    let root_before = f.reg.root();
    // Checkpoint at the fork point (as the sync layer does per block).
    let fork = f.reg.journal_checkpoint();

    let new_op = op(0x74, 0);
    let nr = plan_note_rotation(
        &mut f.reg, &ledger, &old_pkg.note_commitment,
        &(old_op, old_vault.clone()), new_op, holder_b(), [74u8; 32],
        &holder_a(), ROTATION_CONFIRMATIONS,
    )
    .unwrap();
    let new_pkg = nr.new_exit_package.clone();
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(new_op));
    assert_ne!(f.reg.root(), root_before);

    // REORG: the block carrying the rotation leaves the best
    // chain. The old vault UTXO is unspent again; the rotated
    // vault was never funded. Rolling the registry back to the
    // fork checkpoint must restore the pre-rotation state
    // exactly — before this fix there was no way back at all.
    f.reg.rollback_to(fork).unwrap();
    assert_eq!(f.reg.root(), root_before, "root must return to the fork state");
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    assert_eq!(f.reg.bound_note_for_vault(&old_op), Some(old_pkg.note_commitment));
    assert_eq!(f.reg.bound_note_for_vault(&new_op), None);
    assert!(!f.reg.is_superseded_vault(&old_op));
    assert!(f.reg.superseded_bindings().is_empty());
    assert!(f.reg.audit().is_ok());

    // The double-spend the missing rollback allowed is refused:
    // no exit can import against the reorged-out new vault, and
    // the restored old-vault exit imports exactly once.
    let mut import_ledger = ExitLedger::new();
    assert!(import_ledger
        .import_confirmed_exit(&f.reg, Some(&evidence(new_op, new_pkg.nullifier)))
        .is_err());
    assert!(!import_ledger.is_note_spent(&old_pkg.note_commitment));
    assert_eq!(
        import_ledger.import_confirmed_exit(
            &f.reg, Some(&evidence(old_op, old_pkg.nullifier))),
        Ok(true)
    );
    assert_eq!(
        import_ledger.import_confirmed_exit(
            &f.reg, Some(&evidence(old_op, old_pkg.nullifier))),
        Err(ForceExitError::DoubleClaim)
    );

    // A checkpoint from the future is not a rollback target.
    assert_eq!(
        f.reg.rollback_to(f.reg.journal_len() + 1),
        Err(ForceExitError::BindingMismatch)
    );
}

#[test]
fn f1_rollback_of_binds_and_double_rotation_unwinds_in_reverse() {
    let plan = plan_direct_pegin(200_000, holder_a(), ops(), 800_000, &[43u8; 32]).unwrap();
    assert_eq!(plan.exit_packages.len(), 2);
    let mut reg = BindingRegistry::new(0);
    let empty_root = reg.root();
    let pkg0 = plan.exit_packages[0].clone();
    let pkg1 = plan.exit_packages[1].clone();
    reg.bind(&pkg0.note_commitment, &pkg0.vault_outpoint, pkg0.vault.denomination_sats())
        .unwrap();
    let after_first_bind = reg.journal_checkpoint();
    reg.bind(&pkg1.note_commitment, &pkg1.vault_outpoint, pkg1.vault.denomination_sats())
        .unwrap();
    assert_eq!(reg.leaf_count(), 2);

    // Undo just the second bind: its leaf is gone, the first is
    // untouched, and the freed note/vault can bind again (the
    // surviving fork may contain that funding transaction).
    reg.rollback_to(after_first_bind).unwrap();
    assert_eq!(reg.leaf_count(), 1);
    assert_eq!(reg.binding_index_for_note(&pkg1.note_commitment), None);
    assert_eq!(reg.bound_note_for_vault(&pkg0.vault_outpoint), Some(pkg0.note_commitment));
    reg.bind(&pkg1.note_commitment, &pkg1.vault_outpoint, pkg1.vault.denomination_sats())
        .unwrap();

    // Two rotations of note 0, then a full unwind to empty:
    // every intermediate state must audit clean.
    let ledger = ExitLedger::new();
    let (op_a, vault_a) = plan.vaults[0].clone();
    let first = plan_note_rotation(
        &mut reg, &ledger, &pkg0.note_commitment,
        &(op_a, vault_a.clone()), op(0x75, 0), holder_b(), [75u8; 32],
        &holder_a(), ROTATION_CONFIRMATIONS,
    )
    .unwrap();
    let after_first_rotation = reg.journal_checkpoint();
    plan_note_rotation(
        &mut reg, &ledger, &pkg0.note_commitment,
        &(op(0x75, 0), first.rotation.new_vault.clone()), op(0x76, 0),
        holder_a(), [76u8; 32], &holder_b(), ROTATION_CONFIRMATIONS,
    )
    .unwrap();
    assert_eq!(reg.bound_vault_for_note(&pkg0.note_commitment), Some(op(0x76, 0)));
    assert_eq!(reg.superseded_bindings().len(), 2);

    reg.rollback_to(after_first_rotation).unwrap();
    assert_eq!(reg.bound_vault_for_note(&pkg0.note_commitment), Some(op(0x75, 0)));
    assert_eq!(reg.superseded_bindings().len(), 1);
    assert!(reg.audit().is_ok());

    reg.rollback_to(0).unwrap();
    assert_eq!(reg.leaf_count(), 0);
    assert_eq!(reg.root(), empty_root);
    assert!(reg.superseded_bindings().is_empty());
    assert_eq!(reg.journal_len(), 0);
    assert!(reg.audit().is_ok());
}

#[test]
fn f1_exit_ledger_rollback_unspends_a_reorged_out_exit() {
    let f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, _) = f.plan.vaults[0].clone();
    let mut ledger = ExitLedger::new();
    let fork = ledger.journal_checkpoint();

    assert_eq!(
        ledger.import_confirmed_exit(&f.reg, Some(&evidence(old_op, old_pkg.nullifier))),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&old_pkg.note_commitment));

    // The confirming block is reorged out: the vault is unspent
    // again, so the spent marks must roll back with the chain —
    // otherwise the note is burned in the ledger while its BTC
    // sits in the vault (reserve loss in the other direction).
    ledger.rollback_to(fork).unwrap();
    assert!(!ledger.is_note_spent(&old_pkg.note_commitment));
    assert!(!ledger.is_nullifier_spent(&old_pkg.nullifier));
    assert!(ledger.first_spent_by().is_empty());

    // The exit can now import under the surviving chain — once.
    assert_eq!(
        ledger.import_confirmed_exit(&f.reg, Some(&evidence(old_op, old_pkg.nullifier))),
        Ok(true)
    );
    assert_eq!(
        ledger.rollback_to(ledger.journal_checkpoint() + 1),
        Err(ForceExitError::BindingMismatch)
    );
}

#[test]
fn f1_persistence_codec_round_trips_and_rollback_survives_restart() {
    let mut f = fixture();
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();
    let root_before = f.reg.root();
    let fork = f.reg.journal_checkpoint();
    plan_note_rotation(
        &mut f.reg, &ledger, &old_pkg.note_commitment,
        &(old_op, old_vault.clone()), op(0x77, 0), holder_b(), [77u8; 32],
        &holder_a(), ROTATION_CONFIRMATIONS,
    )
    .unwrap();

    // Restart: decode the persisted registry and confirm it is
    // the same state — same root, indexes, history, journal.
    let bytes = f.reg.encode();
    let mut restored = BindingRegistry::decode(&bytes).unwrap();
    assert_eq!(restored.root(), f.reg.root());
    assert_eq!(restored.leaves(), f.reg.leaves());
    assert_eq!(restored.superseded_bindings(), f.reg.superseded_bindings());
    assert_eq!(restored.journal_len(), f.reg.journal_len());
    assert_eq!(restored.network_tag(), f.reg.network_tag());
    assert!(restored.audit().is_ok());
    assert_eq!(restored.encode(), bytes, "codec must be deterministic");

    // The journal survived the restart: a reorg detected after
    // reboot still rolls the rotation back to the fork state.
    restored.rollback_to(fork).unwrap();
    assert_eq!(restored.root(), root_before);
    assert_eq!(restored.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    assert!(restored.audit().is_ok());

    // An empty registry round-trips too.
    let empty = BindingRegistry::new(7);
    let decoded_empty = BindingRegistry::decode(&empty.encode()).unwrap();
    assert_eq!(decoded_empty.leaf_count(), 0);
    assert_eq!(decoded_empty.network_tag(), 7);
    assert_eq!(decoded_empty.root(), empty.root());
}

#[test]
fn f1_persistence_codec_fails_closed_on_corrupt_or_hostile_bytes() {
    let plan = plan_direct_pegin(200_000, holder_a(), ops(), 800_000, &[44u8; 32]).unwrap();
    let mut reg = BindingRegistry::new(0);
    for pkg in &plan.exit_packages {
        reg.bind(&pkg.note_commitment, &pkg.vault_outpoint, pkg.vault.denomination_sats())
            .unwrap();
    }
    let bytes = reg.encode();

    // Truncation and trailing garbage.
    assert!(BindingRegistry::decode(&bytes[..bytes.len() - 1]).is_err());
    assert!(BindingRegistry::decode(&bytes[..4]).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        BindingRegistry::decode(&trailing).unwrap_err(),
        ForceExitError::BindingMismatch
    );
    // Wrong magic / version.
    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert!(BindingRegistry::decode(&bad_magic).is_err());
    let mut bad_version = bytes.clone();
    bad_version[4] = 0xff;
    assert!(BindingRegistry::decode(&bad_version).is_err());
    // Hostile count: must be capped before it sizes anything.
    let mut hostile_count = bytes.clone();
    hostile_count[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        BindingRegistry::decode(&hostile_count).unwrap_err(),
        ForceExitError::CountTooLarge
    );
    // Duplicate note across two live bindings (the F1 double-
    // binding shape smuggled through the store instead of bind):
    // overwrite the second binding's note with the first's.
    let mut dup_note = bytes.clone();
    let first_note: Vec<u8> = dup_note[10..43].to_vec();
    dup_note[87..120].copy_from_slice(&first_note);
    assert_eq!(
        BindingRegistry::decode(&dup_note).unwrap_err(),
        ForceExitError::DoubleClaim
    );
}
