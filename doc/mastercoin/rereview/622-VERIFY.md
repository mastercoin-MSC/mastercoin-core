# PR #622 — verification pack (rotation vault-retirement fix)

- PR: #622 `fix(shielded): #306 rotation vault retirement and confirmed-exit drop safety`
- PR branch: `muse/2131-306-rotation-vault-retirement`
- PR head (re-pinned via `origin/pr/622` / `refs/pull/622/head` on 19 Dec 2026): `d2cbc669da707c90f4df22af770f51e6ece3e994`
- Base: `origin/main` at `084df34991e1f84fb86fc325f4e3667ef629813e`
- This verification branch: `muse/20261219-2229-mcb-verify-621-622-rerun-verify-621-622-rerun` (docs only; no code changed)
- Scope of the PR (4 files, +614/−35): `rust/crates/mastercoin-shielded/src/force_exit.rs` (staged rotations, `drop_confirmed_exit`), `rust/crates/mastercoin-shielded/src/exit_l1.rs` (`ConfirmedExitForUnboundVault`), `rust/crates/mastercoin-shielded/tests/rotation_binding.rs` (updated), `rust/crates/mastercoin-shielded/tests/rotation_confirmation.rs` (new)

This pack reports what the code does and which tests exist. It makes no audit or red-team claim. Verdicts are left to Muse QA.

## Claims under test

1. The old vault is not retired before the rotation confirms.
2. A confirmed exit cannot be silently dropped.

## What the code actually does

- `plan_note_rotation` now calls `BindingRegistry::begin_rotation`, which only records a `PendingRotation` and reserves the destination vault. The live binding, both live indexes, the leaves, and `root()` are untouched, so the old vault stays the note's single live, spendable binding. `BindingRegistry::rotate` is kept as a compatibility alias that now also only stages (see defect 5).
- `confirm_note_rotation` / `BindingRegistry::confirm_rotation` finalize only when `rotation_is_final(confirmations)` holds (`ROTATION_CONFIRMATIONS = 6`); below that they return `RotationNotConfirmed` and move nothing. At finality the leaf is replaced in place at the same index, the old vault moves to `superseded` history, and the pending record is removed. Spent exclusion is re-checked at confirmation, so an exit that wins the race keeps the note spent (`DoubleClaim`). `abort_rotation` clears a pending record and frees the note. Claim 1 holds in the registry logic.
- `ExitLedger::drop_confirmed_exit` verifies the evidence (registry live-or-superseded (note, vault) pair, pair-derived nullifier, exact `EXIT_MARKER || nullifier` OP_RETURN), then appends a `RefusedExitDrop` to the `refused_drops` audit log and always returns `Err(ConfirmedExitDropRefused)`. There is no `Ok` path. Unverifiable evidence returns `BindingMismatch` without a log entry.
- `extract_exits` in `exit_l1.rs` now records an `IgnoredSpend` with the new `IgnoredReason::ConfirmedExitForUnboundVault` when an MCEX-bearing tx spends a vault that is superseded or is a pending rotation's destination but has no live binding, instead of the previous bare `continue`.

## Defects and gaps (reported, not fixed)

1. **The new scan branch has no test.** No test on the PR head constructs a superseded-vault or pending-destination MCEX spend and asserts `ConfirmedExitForUnboundVault` (grep of `tests/` finds no occurrence). The `exit_l1` suite passes, but it does not exercise this branch, so the "not silently dropped in scan" half of claim 2 is unverified by the PR's own tests.
2. **`drop_confirmed_exit` is dead code in production.** Its only callers are in `rotation_confirmation.rs`. Claim 2 is therefore enforced at the scan layer only by the new `IgnoredSpend` recording (defect 1), and silent skips remain in `extract_exits`: a marker-free spend of a superseded vault, and any spend of a completely unknown vault (with or without a marker), still hit the bare `continue` with nothing recorded. Whether those shapes can carry a real exit is exactly what a test should pin down.
3. **`drop_confirmed_exit` does not recognize pending-destination vaults.** Its note lookup falls back from live bindings to `superseded_note_for_vault` only. Evidence against a pending rotation's new vault returns `BindingMismatch` with no audit-log entry, while the scan layer treats that same vault as a known confirmed-exit case — the two halves of claim 2 disagree about the pending state.
4. **Finalization is not bound to a specific L1 transaction.** `PendingRotation` stores no rotation txid, and `confirm_rotation` trusts the caller-supplied `confirmations` count (the same caller-asserted pattern already used by `rotation_is_final` on `main`). Any caller can finalize with a fabricated depth, and a reorg that later drops the rotation below 6 has no rollback path once the binding has moved.
5. **`rotate()` silently changed meaning.** Existing in-repo tests were updated to call `confirm_note_rotation` after `plan_note_rotation`, so the suite is consistent; but any caller written against the old contract ("`rotate`/`plan_note_rotation` moves the binding") now gets a staged rotation that never finalizes unless it also learns to call `confirm_note_rotation`. The alias's doc comment states this, but the signature gives no signal. Downstream/out-of-tree callers are the risk.
6. **Pending state is in-memory only.** `BindingRegistry.pending` has no persistence (the registry has no serialization on `main` either, so this is not a regression); a crash loses the destination reservation while the old binding stays live — the fail-safe direction — but a restarted caller could stage a second rotation to a different vault for the same note. `abort_rotation` also requires no holder authorization at the API level (same `&mut registry` trust model as the rest of the registry).

Merge note: PR #621 and this PR both branch from the same `main` commit and both edit `force_exit.rs` (different regions). Merging both will need a conflict resolution in that file; the changes are semantically complementary (surfacing vs. staging) but not textually independent.

## Tests run by this verification (PR head, foreground)

Command: `cargo test --manifest-path rust/Cargo.toml -p mastercoin-shielded --test rotation_confirmation --test rotation_binding`, plus `--lib force_exit` and `--test exit_l1`.

- `rotation_confirmation` — **ok, 5/5**: never-confirmed rotation leaves the old vault spendable (including a real `L1Harness::mine_unilateral_exit` through the old vault and a successful old-pair import, after which late confirmation is `DoubleClaim`); retirement only at finality; abort frees the note and an aborted rotation cannot confirm later; a second pending rotation for the same note is refused; a confirmed exit presented for dropping is refused, logged (twice), spends nothing, and still imports afterwards, while garbage evidence is `BindingMismatch` and unlogged.
- `rotation_binding` — **ok, 6/6** (updated to confirm rotations before asserting the move).
- `force_exit` lib tests — **ok, 7/7**.
- `exit_l1` — **ok, 12/12**, but see defect 1: none of these tests the new `ConfirmedExitForUnboundVault` branch.
- Mutation probes (verification-only, reverted): neutering the `rotation_is_final` check in `confirm_rotation` failed `rotation_that_never_confirms_leaves_old_vault_spendable`; making `drop_confirmed_exit` return `Ok(())` failed `confirmed_exit_presented_for_dropping_is_refused_and_logged`. Both critical gates are genuinely pinned by tests.

## Security checklist (item by item)

| # | Item | Result | Reason |
|---|------|--------|--------|
| 1 | Balances belong to addresses not coins; absolute CLTV not CSV | N/A | No vault script or CLTV logic changed; the new vault is built by the pre-existing rotation path. |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only; reject Exodus/lock/empty | N/A | No Omni parsing touched (Rust shielded crate only). |
| 3 | Reorg/rollback of every credit | FAIL | Finalization trusts a caller-supplied confirmation count with no txid binding (defect 4) and there is no un-confirm path after finality, so a reorged-out rotation cannot be rolled back in the registry. |
| 4 | Replay of deposits/bundles/leaves | PASS | Spent-note/nullifier exclusion is re-checked at `confirm_rotation`; a second pending rotation and re-binding a reserved destination are refused (`DoubleClaim`); covered by tests. |
| 5 | Nullifiers/seeds bound to the note | PASS | `drop_confirmed_exit`, import, and confirm all re-derive `derive_nullifier(note, vault)` from the registry pair and refuse mismatches. |
| 6 | Anchors checked against real roots | PASS | `root()` is unchanged until finality and `audit()` was extended to validate pending records against live bindings; tests assert the root is unchanged while staged. No L1 anchor is checked (defect 4). |
| 7 | Network bound and compared | N/A | No network-tag handling changed; staging inherits the registry's existing checks. |
| 8 | Untrusted counts capped before allocating | N/A | `confirmations` is a scalar comparison; `pending` grows by one record per bound note, never sized by an untrusted count. |
| 9 | Crash consistency; reserve before broadcast | FAIL | The destination reservation exists only in memory (defect 6); nothing is durably reserved before a rotation tx would be broadcast. Fail-safe direction (old vault stays live), but the reservation itself is not crash-consistent. |
| 10 | Bounds at 0xffff / i64::MAX / zero | PASS | Confirmation gate tested at 0, 1, 5 (`ROTATION_CONFIRMATIONS − 1`), and 6; plain `u32` comparison, no overflow-prone arithmetic. |
| 11 | Exact script push encodings; OP_FALSE empty push; pinned preimage sizes | N/A | No script construction changed; `drop_confirmed_exit` does compare the exact `EXIT_MARKER \|\| nullifier` OP_RETURN bytes. |
| 12 | Mutation check: deleting a critical increment fails a test | PASS | Verified above for both the confirmation gate and the drop refusal. |

## Bottom line for QA

Claim 1 holds: planning/staging retires nothing, early confirmation is refused, and the old vault demonstrably still exits. Claim 2 holds at the ledger API (`drop_confirmed_exit` can never succeed silently) but is only partially held at the scan layer, where the new loud-recording branch is untested and other skip shapes remain silent (defects 1–3). Defects are reported here per instructions; no code was changed on this branch.
