//! End-to-end proof for the public supply check (SUPPLY-CHECK.md):
//! a regtest-style peg-in -> transfer (rotation) -> exit scenario built
//! with the force-exit harness (synthetic keys, no live system) must
//! PASS through the real `mastercoin-supply-check` binary, and an
//! artificially under-backed anchored state must FAIL.
//!
//! The bitcoind functional harness on PR #439
//! (`test/functional/omni_forceexit_drill.py`) is not present on this
//! base (it lives on a divergent branch and needs a built omnicored),
//! so the scenario runs on `force_exit::L1Harness`, the in-crate
//! regtest-style UTXO harness, exactly as the force-exit unit tests do.

use std::io::Write;
use std::process::{Command, Stdio};

use mastercoin_shielded::supply_check::harness::{build_negative_scenario, build_positive_scenario};
use mastercoin_shielded::supply_check::{check_supply, parse_public_view, render_public_view};

fn run_tool(view_text: &str) -> (String, Option<i32>) {
    let bin = env!("CARGO_BIN_EXE_mastercoin-supply-check");
    let mut child = Command::new(bin)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn mastercoin-supply-check");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(view_text.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (String::from_utf8_lossy(&out.stdout).to_string(), out.status.code())
}

#[test]
fn peg_in_transfer_exit_passes_through_tool() {
    let sc = build_positive_scenario();
    // Library-level check.
    let report = check_supply(&sc.view, 0);
    assert!(report.passed(), "{}", report.render());
    assert_eq!(report.total_locked_live_sats, 110_000);
    assert_eq!(report.total_bound_live_sats, 110_000);
    assert_eq!(report.total_exited_backed_sats, 100_000);
    assert_eq!(report.exit_reports.len(), 1);
    assert!(report.exit_reports[0].failures.is_empty());

    // Tool-level check: the rendered public view through the real bin.
    let text = render_public_view(&sc.view);
    let parsed = parse_public_view(&text).unwrap();
    assert_eq!(parsed, sc.view);
    let (stdout, code) = run_tool(&text);
    assert_eq!(code, Some(0), "tool must exit 0 on backed view:\n{stdout}");
    assert!(stdout.contains("SUPPLY CHECK: PASS"), "{stdout}");
    assert!(stdout.contains("locked_live=110000"), "{stdout}");
}

#[test]
fn under_backed_anchored_state_fails_through_tool() {
    let sc = build_negative_scenario();
    let report = check_supply(&sc.view, 0);
    assert!(!report.passed(), "under-backed view must FAIL:\n{}", report.render());
    assert!(
        report
            .epoch_reports
            .iter()
            .flat_map(|e| &e.failures)
            .any(|f| f.contains("under-backed")),
        "{}",
        report.render()
    );

    let text = render_public_view(&sc.view);
    let (stdout, code) = run_tool(&text);
    assert_eq!(code, Some(1), "tool must exit 1 on under-backed view:\n{stdout}");
    assert!(stdout.contains("SUPPLY CHECK: FAIL"), "{stdout}");
    assert!(stdout.contains("under-backed"), "{stdout}");
}

#[test]
fn vanished_backing_fails_e6() {
    // Attack: spend a bound vault with no exit and no successor. The
    // spent vault's own denomination must not pair-cover itself.
    let mut sc = build_positive_scenario();
    let target = sc
        .view
        .bindings
        .iter()
        .find(|b| b.denomination_sats == 10_000)
        .unwrap()
        .vault_outpoint;
    for u in sc.view.utxos.iter_mut().filter(|u| u.outpoint == target) {
        u.unspent = false;
    }
    let report = check_supply(&sc.view, 0);
    assert!(!report.passed(), "vanished backing must FAIL:\n{}", report.render());
    assert!(
        report.global_failures.iter().any(|f| f.contains("backing vanished")),
        "{}",
        report.render()
    );
}

#[test]
fn tampered_nullifier_fails_pairing() {
    // Attack: present an exit whose nullifier is not the one derived
    // for its (note, vault) pair. X1 must refuse it as a pair.
    let mut sc = build_positive_scenario();
    sc.view.exits[0].nullifier[0] ^= 0xff;
    let report = check_supply(&sc.view, 0);
    assert!(!report.passed(), "tampered nullifier must FAIL:\n{}", report.render());
    assert!(
        report
            .exit_reports
            .iter()
            .flat_map(|x| &x.failures)
            .any(|f| f.contains("(vault, nullifier) pair")),
        "{}",
        report.render()
    );
}

#[test]
fn double_bound_vault_fails() {
    // One vault backing two notes: dilute the positive view by binding a
    // second note to a live vault and re-anchoring (colluding quorum).
    // The one-note-one-vault check must refuse it.
    let mut sc = build_positive_scenario();
    let pool_id = sc.view.pool_id.unwrap();
    let live = sc
        .view
        .bindings
        .iter()
        .find(|b| b.denomination_sats == 10_000)
        .cloned()
        .unwrap();
    let mut fake_note = live.note_commitment;
    fake_note[1] ^= 0xff;
    // Rebuild the registry honestly over epoch 1, then try to add the
    // double binding at epoch 2 with a manually computed root.
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    for b in &sc.view.bindings {
        if b.epoch <= 2 {
            leaves.push(mastercoin_shielded::force_exit::binding_leaf(
                &b.note_commitment,
                &b.vault_outpoint,
                b.denomination_sats,
                0,
            ));
        }
    }
    leaves.push(mastercoin_shielded::force_exit::binding_leaf(
        &fake_note,
        &live.vault_outpoint,
        live.denomination_sats,
        0,
    ));
    // Root over leaves with the registry's padding rule.
    let root = {
        let mut level = leaves.clone();
        for lvl in 0..mastercoin_shielded::merkle::MERKLE_DEPTH {
            let z = mastercoin_shielded::merkle::zero_hashes()[lvl];
            let mut next = Vec::new();
            let mut i = 0;
            while i < level.len() {
                let l = level[i];
                let r = if i + 1 < level.len() { level[i + 1] } else { z };
                next.push(mastercoin_shielded::merkle::hash_node(&l, &r));
                i += 2;
            }
            level = next;
        }
        level[0]
    };
    sc.view.bindings.push(mastercoin_shielded::supply_check::PublicBinding {
        epoch: 2,
        note_commitment: fake_note,
        vault_outpoint: live.vault_outpoint,
        denomination_sats: live.denomination_sats,
    });
    let payload = mastercoin_shielded::wal::encode_checkpoint_opreturn(&pool_id, 2, &root).to_vec();
    for cp in sc.view.checkpoints.iter_mut().filter(|c| c.epoch == 2) {
        cp.payload = payload.clone();
    }
    let report = check_supply(&sc.view, 0);
    assert!(!report.passed(), "double-bound vault must FAIL:\n{}", report.render());
    assert!(
        report
            .epoch_reports
            .iter()
            .flat_map(|e| &e.failures)
            .any(|f| f.contains("one note one vault")),
        "{}",
        report.render()
    );
}
