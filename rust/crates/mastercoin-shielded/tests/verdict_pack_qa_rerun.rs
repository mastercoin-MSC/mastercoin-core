//! Verdict-pack delta re-QA round two (job 20261219-0400): the tier-(c)
//! QA seat's original fresh-attack probes Q1-Q10 (job 20261218-1548,
//! `qa_fresh_attacks.rs`, run against head 79ecbb2cd0) re-run against
//! PR #416's pinned head c8ffc66d40a6e24107f383996c47becc4fd0feec.
//!
//! Each test preserves its Q-probe's attack exactly (same seeds, same
//! vaults/notes, same mutations) but asserts the FIXED outcome
//! (attack refused / property holds), so a green Actions run means
//! the probe PASSES on the pinned head. The verbatim 1548 file no
//! longer compiles here (private registry/vault/ledger state and
//! changed arities removed the attack surfaces); these adaptations
//! use only the pinned head's public APIs and say so per test.
//! Test-only: no library code is changed by this file.

use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::sha256::sha256;

fn ops() -> [[u8; 33]; 3] {
    [synthetic_pubkey(b"op1"), synthetic_pubkey(b"op2"), synthetic_pubkey(b"op3")]
}
fn holder() -> [u8; 33] { synthetic_pubkey(b"holder-A") }
fn note(seed: u8) -> [u8; 33] {
    let mut n = [0u8; 33]; n[0] = 0x02;
    n[1..].copy_from_slice(&sha256(&[seed; 32])); n
}
fn quorum(pool: &[u8; 32], epoch: u32, reg: &BindingRegistry) -> QuorumCheckpoint {
    quorum_checkpoint(pool, epoch, reg, vec![ops()[0], ops()[1]])
}
fn evidence(vault: Outpoint, nullifier: [u8; 32]) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&nullifier);
    ConfirmedExitEvidence::from_l1_observation(vault, payload).unwrap()
}

/// Q1 (blocking Q1/F3): cross-vault nullifier burn. Verbatim attack:
/// exit attacker vault B publishing victim A's nullifier. Pinned
/// head must refuse at construction, build, mine, and import, burn
/// nothing, and leave the victim's genuine exit usable once.
#[test]
fn vp_q1_cross_vault_burn_refused() {
    let plan = plan_direct_pegin(200_000, holder(), ops(), 800_000, &[31u8; 32]).unwrap();
    let victim = plan.exit_packages[0].clone();
    let attacker = plan.exit_packages[1].clone();
    let attacker_real_nf = attacker.nullifier;
    // Construction refuses the foreign nullifier (either note choice).
    assert_eq!(
        ExitPackage::new(attacker.vault_outpoint, attacker.vault.clone(),
            attacker.preimage, victim.nullifier, attacker.note_commitment),
        Err(ForceExitError::BindingMismatch));
    assert_eq!(
        ExitPackage::new(attacker.vault_outpoint, attacker.vault.clone(),
            attacker.preimage, victim.nullifier, victim.note_commitment),
        Err(ForceExitError::BindingMismatch));
    // The verbatim post-construction mutation still fails at build/mine.
    let mut forged = attacker.clone();
    forged.nullifier = victim.nullifier;
    assert_eq!(
        build_unilateral_exit(&forged, 2, plan.vaults[1].1.cltv_height()),
        Err(ForceExitError::BindingMismatch));
    let mut l1 = L1Harness::new(800_000);
    for (op, v) in &plan.vaults { l1.fund_vault(*op, v.clone()); }
    l1.advance_to(plan.vaults[0].1.cltv_height());
    assert_eq!(l1.mine_unilateral_exit(&forged, 2), Err(ForceExitError::BindingMismatch));
    assert!(l1.is_unspent(&attacker.vault_outpoint), "refused exit consumes nothing");
    assert!(l1.is_unspent(&victim.vault_outpoint));
    assert!(!l1.ledger.is_nullifier_spent(&victim.nullifier), "victim unburned");
    assert!(!l1.ledger.is_nullifier_spent(&attacker_real_nf));
    // Import side (verbatim final step, evidence API): the attacker's
    // real nullifier against the victim's vault does not match the
    // registry's bound pair for that vault.
    let mut reg = BindingRegistry::new(0);
    reg.bind(&victim.note_commitment, &victim.vault_outpoint, 100_000).unwrap();
    let mut ledger = ExitLedger::new();
    assert_eq!(
        ledger.import_confirmed_exit(&reg, Some(&evidence(victim.vault_outpoint, attacker_real_nf))),
        Err(ForceExitError::BindingMismatch));
    assert!(!ledger.is_nullifier_spent(&attacker_real_nf));
    // Victim's genuine exit succeeds exactly once; attacker's still works.
    assert!(l1.mine_unilateral_exit(&victim, 2).unwrap().payout_sats > 0);
    assert_eq!(l1.mine_unilateral_exit(&victim, 2), Err(ForceExitError::DoubleClaim));
    assert!(l1.mine_unilateral_exit(&attacker, 2).is_ok());
}

/// Q2 (F5): F1 resurrection via pub fields. Verbatim attack pushed
/// two leaves for one note without bind(). On the pinned head the
/// fields are private, so that construction does not compile; this
/// test asserts the only remaining public path (bind) refuses the
/// second binding and only one proof verifies under one checkpoint.
#[test]
fn vp_q2_double_binding_refused() {
    let mut reg = BindingRegistry::new(0);
    let n = note(7);
    let va = Outpoint { tx_hash: [0xA1; 32], vout: 0 };
    let vb = Outpoint { tx_hash: [0xB2; 32], vout: 1 };
    let idx = reg.bind(&n, &va, 100_000).unwrap();
    assert_eq!(reg.bind(&n, &vb, 100_000), Err(ForceExitError::DoubleClaim),
        "same note, second vault");
    assert_eq!(reg.bind(&note(8), &va, 100_000), Err(ForceExitError::DoubleClaim),
        "same vault, second note");
    assert_eq!(reg.leaf_count(), 1);
    assert!(reg.audit().is_ok());
    let pool = [42u8; 32];
    let cp = quorum(&pool, 1, &reg);
    let proof_a = BindingProof { note_commitment: n, vault_outpoint: va,
        denomination_sats: 100_000, network_tag: 0, merkle: reg.prove(idx).unwrap() };
    assert!(wallet_verify_binding(&proof_a, &cp, &pool, &ops(), 1).is_ok());
    let proof_b = BindingProof { note_commitment: n, vault_outpoint: vb,
        denomination_sats: 100_000, network_tag: 0, merkle: reg.prove(idx).unwrap() };
    assert_eq!(wallet_verify_binding(&proof_b, &cp, &pool, &ops(), 1),
        Err(ForceExitError::BindingMismatch), "second-vault proof must not verify");
}

/// Q3 (M1): degenerate quorum keys. Verbatim attack built a
/// [k,k,k] holder==operators vault via ::new. Pinned head refuses
/// at ::new, and (round two) at rebind; VaultDescriptor fields are
/// private so the struct-literal variant no longer compiles.
#[test]
fn vp_q3_degenerate_keys_refused() {
    let k = synthetic_pubkey(b"op1");
    assert_eq!(
        VaultDescriptor::new(VaultOuterForm::P2wsh, 100_000, k, [k, k, k], 800_000, sha256(&[9u8; 32])),
        Err(ForceExitError::DegenerateQuorum));
    assert_eq!(
        VaultDescriptor::new(VaultOuterForm::P2wsh, 100_000, holder(), [k, k, ops()[2]], 800_000, sha256(&[9u8; 32])),
        Err(ForceExitError::DegenerateQuorum), "one duplicate pair is enough");
    assert_eq!(
        VaultDescriptor::new(VaultOuterForm::P2wsh, 100_000, k, ops(), 800_000, sha256(&[9u8; 32])),
        Err(ForceExitError::DegenerateQuorum), "holder-as-operator");
    let good = VaultDescriptor::new(
        VaultOuterForm::P2wsh, 100_000, holder(), ops(), 800_000, sha256(&[9u8; 32])).unwrap();
    assert!(good.validate().is_ok());
    assert_eq!(good.rebind(ops()[0], sha256(&[7u8; 32])),
        Err(ForceExitError::DegenerateQuorum), "rebind to an operator key");
    assert!(verify_spend(&good, 0,
        &SpendAttempt::Cooperative { holder_signs: true, operator_signers: 2 }).is_ok(),
        "honest control still spends");
}

/// Q4 (F4): rotation to the old holder passes the output check.
/// Verbatim sneaky rotation (old holder + old preimage hash) must
/// now be refused unless that IS the named recipient.
#[test]
fn vp_q4_rotation_recipient_bound() {
    let plan = plan_direct_pegin(100_000, holder(), ops(), 800_000, &[3u8; 32]).unwrap();
    let old = &plan.vaults[0].1;
    let recipient = synthetic_pubkey(b"holder-B");
    let recipient_hash = sha256(&[42u8; 32]);
    let good = old.rebind(recipient, recipient_hash).unwrap();
    assert!(verify_rotation_outputs(old, &good, &recipient, &recipient_hash).is_ok());
    let sneaky = old.rebind(*old.holder_pubkey(), *old.exit_preimage_hash()).unwrap();
    assert_eq!(verify_rotation_outputs(old, &sneaky, &recipient, &recipient_hash),
        Err(ForceExitError::ScriptMismatch), "Q4 verbatim: old holder + old hash");
    assert_eq!(verify_rotation_outputs(old, &good, &recipient, &sha256(&[1u8; 32])),
        Err(ForceExitError::ScriptMismatch), "right holder, wrong hash");
    let wrong_holder = old.rebind(synthetic_pubkey(b"holder-C"), recipient_hash).unwrap();
    assert_eq!(verify_rotation_outputs(old, &wrong_holder, &recipient, &recipient_hash),
        Err(ForceExitError::ScriptMismatch), "wrong holder, right hash");
}

/// Q5 (held property): script shape + cross-vault preimage. Verbatim
/// expectations unchanged: holder key on exactly both paths, one
/// CHECKMULTISIG, one OP_IF/OP_ELSE, wrong preimage refused.
#[test]
fn vp_q5_script_shape_holds() {
    let v = VaultDescriptor::new(VaultOuterForm::P2wsh, 100_000, holder(), ops(), 800_000, sha256(&[9u8; 32])).unwrap();
    let ws = v.witness_script();
    assert_eq!(ws.windows(33).filter(|w| *w == holder()).count(), 2,
        "holder key appears on exactly both paths");
    assert_eq!(ws.iter().filter(|&&b| b == 0xae).count(), 1, "one CHECKMULTISIG");
    let (mut i, mut ifs, mut elses) = (0usize, 0usize, 0usize);
    while i < ws.len() {
        let b = ws[i];
        if (1..0x4c).contains(&b) { i += 1 + b as usize; continue; }
        if b == 0x63 { ifs += 1; }
        if b == 0x67 { elses += 1; }
        i += 1;
    }
    assert_eq!((ifs, elses), (1, 1), "one OP_IF / one OP_ELSE (two paths total)");
    let other = VaultDescriptor::new(VaultOuterForm::P2wsh, 100_000, holder(), ops(), 800_000, sha256(&[8u8; 32])).unwrap();
    assert_eq!(verify_spend(&other, other.cltv_height(),
        &SpendAttempt::UnilateralExit { holder_signs: true, preimage: Some([9u8; 32]) }),
        Err(ForceExitError::BadPreimage));
    for signers in [0usize, 1, 2, 3, 99] {
        assert!(verify_spend(&v, u32::MAX,
            &SpendAttempt::OperatorOnly { operator_signers: signers }).is_err(),
            "operator-only sweep refused at {signers} signers");
    }
}

/// Q6 (F6): stale-epoch anchor verifies. Verbatim attack presented
/// an epoch-1 anchor while epoch 99 existed. Pinned head requires a
/// quorum checkpoint at exactly the expected epoch.
#[test]
fn vp_q6_stale_and_bare_anchor_refused() {
    let mut reg = BindingRegistry::new(0);
    let op = Outpoint { tx_hash: [9u8; 32], vout: 0 };
    let idx = reg.bind(&note(5), &op, 100_000).unwrap();
    let pool = [42u8; 32];
    let proof = BindingProof { note_commitment: note(5), vault_outpoint: op,
        denomination_sats: 100_000, network_tag: 0, merkle: reg.prove(idx).unwrap() };
    // Bare / under-attested anchors over the correct root.
    for signers in [vec![], vec![ops()[0]], vec![ops()[0], ops()[0]],
                    vec![synthetic_pubkey(b"mallory"), synthetic_pubkey(b"eve")]] {
        let forged = quorum_checkpoint(&pool, 1, &reg, signers);
        assert_eq!(wallet_verify_binding(&proof, &forged, &pool, &ops(), 1),
            Err(ForceExitError::CheckpointNotAuthenticated));
    }
    // Q6 verbatim: stale epoch (checkpoint at 1, wallet expects 99).
    assert_eq!(wallet_verify_binding(&proof, &quorum(&pool, 1, &reg), &pool, &ops(), 99),
        Err(ForceExitError::StaleCheckpoint), "stale epoch must be refused");
    assert_eq!(wallet_verify_binding(&proof, &quorum(&pool, 99, &reg), &pool, &ops(), 1),
        Err(ForceExitError::StaleCheckpoint), "future epoch must be refused");
    assert_eq!(wallet_verify_binding(&proof, &quorum(&pool, 1, &reg), &[99u8; 32], &ops(), 1),
        Err(ForceExitError::BindingMismatch), "wrong pool");
    assert!(wallet_verify_binding(&proof, &quorum(&pool, 99, &reg), &pool, &ops(), 99).is_ok(),
        "honest control verifies at the current epoch");
}

/// Q7 (held property): rebind ladder count. Verbatim expectation:
/// 23 successful rebinds, floor at funding + floor-delay + one step.
#[test]
fn vp_q7_ladder_count() {
    let mut v = VaultDescriptor::new(VaultOuterForm::P2wsh, 10_000, holder(), ops(), 800_000, sha256(&[2u8; 32])).unwrap();
    let mut n = 0;
    while let Ok(nv) = v.rebind(holder(), sha256(&[2u8; 32])) { v = nv; n += 1; }
    assert_eq!(n, 23, "successful rebinds before floor refusal");
    assert_eq!(v.cltv_height(), 800_000 + CLTV_FLOOR_DELAY + CLTV_DECREMENT_STEP);
    assert_eq!(v.rebind_count(), 23);
}

/// Q8 (M2): zero-payout exit builds. Verbatim numbers: 10k vault at
/// 50 sat/vB pays 0. Pinned head must refuse ZeroAmount (and
/// Overflow beyond it).
#[test]
fn vp_q8_zero_payout_refused() {
    let plan = plan_direct_pegin(10_000, holder(), ops(), 800_000, &[8u8; 32]).unwrap();
    assert_eq!(
        build_unilateral_exit(&plan.exit_packages[0], 50, plan.vaults[0].1.cltv_height()),
        Err(ForceExitError::ZeroAmount), "Q8 verbatim: 10k - 180*50 - 1000 = 0");
    assert_eq!(
        build_unilateral_exit(&plan.exit_packages[0], 60, plan.vaults[0].1.cltv_height()),
        Err(ForceExitError::Overflow), "negative payout likewise refused");
}

/// Q9 (M3): equivocation detector ignores pool identity. Verbatim:
/// different pools at epoch 7. Pinned head must report None there
/// and Some for the same pool with different roots.
#[test]
fn vp_q9_equivocation_per_pool() {
    let mut r1 = BindingRegistry::new(0);
    r1.bind(&note(1), &Outpoint { tx_hash: [1u8; 32], vout: 0 }, 100_000).unwrap();
    let a = anchor_binding_root(&[1u8; 32], 7, &r1);
    let b = anchor_binding_root(&[2u8; 32], 7, &BindingRegistry::new(0));
    assert!(detect_equivocation(&a, &b).is_none(),
        "Q9 verbatim flipped: different pools are not equivocation");
    let c = anchor_binding_root(&[1u8; 32], 7, &BindingRegistry::new(0));
    assert!(detect_equivocation(&a, &c).is_some(),
        "same pool + epoch, different roots still is");
}

/// Q10 (held property): Merkle root/prove consistency for odd leaf
/// counts 1/3/5/7. Verbatim, adapted only to quorum checkpoints.
#[test]
fn vp_q10_merkle_odd_leaf_counts() {
    for count in [1u8, 3, 5, 7] {
        let mut reg = BindingRegistry::new(0);
        let pool = [42u8; 32];
        let mut idxs = Vec::new();
        for i in 0..count {
            let op = Outpoint { tx_hash: [i + 1; 32], vout: i as u32 };
            idxs.push((reg.bind(&note(i + 1), &op, 100_000).unwrap(), op));
        }
        let cp = quorum(&pool, 1, &reg);
        for (j, (idx, op)) in idxs.iter().enumerate() {
            let p = BindingProof { note_commitment: note(j as u8 + 1), vault_outpoint: *op,
                denomination_sats: 100_000, network_tag: 0, merkle: reg.prove(*idx).unwrap() };
            assert!(wallet_verify_binding(&p, &cp, &pool, &ops(), 1).is_ok(), "count={count} idx={j}");
        }
    }
}

/// M5 (no Q probe; included so the finding has Actions evidence):
/// every built exit carries nSequence = EXIT_SEQUENCE.
#[test]
fn vp_m5_sequence_carried() {
    let plan = plan_direct_pegin(100_000, holder(), ops(), 800_000, &[8u8; 32]).unwrap();
    let tx = build_unilateral_exit(&plan.exit_packages[0], 2, plan.vaults[0].1.cltv_height()).unwrap();
    assert_eq!(tx.sequence, EXIT_SEQUENCE);
    assert_eq!(tx.sequence, 0xFFFF_FFFE);
}
