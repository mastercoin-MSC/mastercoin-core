# Verify pack — PR #590 (#539 rotation re-binding rebase)

- **QA verdict:** PENDING — Muse owns QA verdicts. This pack is evidence
  only; it does not declare a QA pass.
- **Job:** `20261219-1923-mcb-rebase-539-rotation-rebinding` (author seat,
  Lenovo, 19 Dec 2026); verified by job `20261219-2062-mcb-verify-534-506-539`
  (Mac seat, 19 Dec 2026). Docs only — no PR branch was modified.
- **This pack's branch:** `muse/20261219-2062-verify-534-506-539` from
  `origin/main` `084df34991e1f84fb86fc325f4e3667ef629813e`.

## 1. Pinned head and diff (rebase cleanliness)

| Item | Value |
|---|---|
| PR | [#590](https://github.com/mastercoin-MSC/mastercoin-core/pull/590), draft, OPEN, MERGEABLE |
| Branch | `muse/20261219-1923-539-rotation-rebinding-rebase` |
| Pinned head | `0a494a39620d8e52fe267b63093db6279ee38bc0` (matches `origin/...` and PR `headRefOid` at fetch) |
| Head subject | `test(shielded): exact-peg, forged and double-exit rotation cases (#306)` |
| Merge-base | `084df34991...` = fetched `origin/main` (ahead 1, behind 0) |
| Diff | 2 files, +187 / −0 |

The PR title claims the duplicate #494 commit was dropped in the rebase.
Structurally verified: exactly **one** commit ahead of `origin/main`, and
the entire diff is (a) a 19-line doc comment on `plan_note_rotation` in
`rust/crates/mastercoin-shielded/src/force_exit.rs`, and (b) 168 lines of
new tests in `rust/crates/mastercoin-shielded/tests/rotation_binding.rs`.
No other files, no production-code behavior change. Nothing from a second
(duplicate) commit is present in the diff.

New tests (labels as written in the test comments):

- (a) `rebound_exit_pays_exactly_the_pegged_amount` — pre-rotation
  position exits the current vault for exactly 100,000 sats:
  `payout + fee (360 = 180 vB × 2) + anchor (CPFP_ANCHOR_SATS) == 100_000`.
- (c) `forged_rebinding_never_deposited_or_inflated_is_refused` —
  never-deposited note → `BindingMismatch`; inflated 1,000,000-sat
  re-bind of a 100,000-sat position → `InvalidDenomination`; registry
  root, live binding, and empty superseded history unchanged.
- (d) `double_exit_across_rotation_boundary_second_order_is_refused` —
  old-vault exit first, then hand-crafted second exit against a would-be
  rotated vault (fresh pair nullifier) → `DoubleClaim` at mining, crafted
  backing left unspent; registry `plan_note_rotation` on the spent note
  → `DoubleClaim`.

Label (b) does not appear in the new tests; its case (exit against the
old vault refused after rotation, new vault works) already exists on
`main` (`exit_against_old_vault_refused_after_rotation_new_vault_works`).

## 2. CI status (visible via PR checks at fetch)

All 7 checks pass on the pinned head:

- Shielded Layer poc-rs (ubuntu-latest) pass 27s; (windows-latest) pass 1m2s
  — run `50559908969`
- Workspace (macos-latest) pass 22m37s; (ubuntu-latest) pass 22m46s;
  (windows-latest) pass 24m26s — run `50559908969`
- build-and-test-qt pass 1m32s — run `50559908938`
- shielded-tests pass 1m37s — run `50559908879`

## 3. Targeted tests run on this seat (Mac)

Checkout of the pinned head, then:

- `cargo test --manifest-path rust/Cargo.toml -p mastercoin-shielded --test rotation_binding`
  → **9 passed, 0 failed** (6 pre-existing on `main` + the 3 new above).

Pre-existing `pool_server.rs` unused-import warnings on this base;
untouched by this PR. Full suites not run locally per job rules.

## 4. Doc-comment accuracy spot-checks (the only production-file change)

- Ordering claim ("vault + exit package fully constructed and verified
  BEFORE the registry is touched"): **verified** in `plan_note_rotation`
  — `plan_rotation`, then `ExitPackage::new`, then `registry.rotate`.
- Finality pointers: `rotation_is_final` and `ROTATION_CONFIRMATIONS = 6`
  exist as cited. **Verified.**
- Stranding mechanics: old vault lands in `superseded_bindings`;
  live-only resolution means `import_confirmed_exit` on the old vault
  returns `BindingMismatch` (`bound_note_for_vault` → `None` →
  `BindingMismatch`, `force_exit.rs:1593ff`); `bind`/`rotate` refuse
  re-binding a superseded pair with `DoubleClaim`. **Verified.**
- Framing honesty: text states plainly there is **no rollback**, the
  loss is liveness (not safety), it "does not heal itself", and recovery
  is separate follow-up 494-F1. Wording nuance: "no genuine
  confirmed-exit evidence for it can be imported" — `import_confirmed_exit`
  gates on registry binding + nullifier + `MCEX` opreturn, not on UTXO
  presence; the sentence is accurate for *genuine* (mined) evidence
  since the new vault has no UTXO on the surviving tip to mine. Minor
  precision note only; no code behavior involved.

## 5. Security checklist (item by item)

Rule A (attack tests): **PASS.** Forged re-bindings (never-deposited and
inflated-peg) and a second-order double exit across the rotation
boundary are each shown refused, with state-unchanged assertions (root
unchanged, crafted backing untouched).

- B1 balances/CLTV: **PASS** — exit only at/after the absolute script
  CLTV height (test advances chain to `cltv_height()`); rotation ladder
  decrement is pre-existing `plan_rotation` behavior, exercised here.
- B2 witness outputs: **N/A** — no script/output change; pre-existing
  vault forms only.
- B3 reorgs/journal: **FAIL (known, documented)** — a reorg unwinding a
  recorded rotation strands the position in the registry instance; no
  rollback/rebuild exists (follow-up 494-F1, correctly named in the doc
  comment). Liveness loss only, per §4. This is the one open checklist
  failure in this PR, accepted by design in the text under review.
- B4 replay: **PASS** — second exit across the boundary refused
  (`DoubleClaim`, per-note spent set, not just pair nullifier).
- B5 nullifiers bound to note: **PASS** — crafted package uses the
  correctly derived pair nullifier and is still refused per-note.
- B6 anchors vs real roots: **N/A** — no anchor/checkpoint change; test
  asserts registry root stability under attack.
- B7 network bound: **N/A** — no binding-leaf/network change.
- B8 untrusted counts capped: **PASS (unchanged)** — registry
  `MAX_BINDING_COUNT = 65_535` pre-existing; diff adds no allocation
  surface.
- B9 reserve before broadcast: **N/A** — no broadcast path changed.
- B10 bounds: **PASS** — exact-peg conservation asserted to the sat;
  inflated denomination refused (`InvalidDenomination`).
- B11 exact script pushes: **N/A** — no script construction change.
- B12 mutation check: **PASS** — forged/mutated re-bindings refused and
  move nothing (root/binding/history asserts).
- Rule C audit claims: **PASS** — no audited/certified claim in diff.
- Quarantine: **PASS** — `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX`
  verified unchanged on this branch (`force_exit.rs:130`); no
  EVM/Arbitrum, QSB, #38/#294, or covenant-prototype content. (Tests
  reference task #306 in comments only, as on `main`.)

## 6. Remaining defects / residuals (report only; no code changed here)

1. **B3 / 494-F1 remains open** (§5): no reorg rollback or
   rebuild-from-tip for `BindingRegistry`. The doc comment now states
   this accurately; the follow-up itself is not in this PR.
2. **Minor doc precision** (§4 last bullet): import-evidence sentence
   relies on "genuine" doing the work; acceptable, worth tightening if
   the comment is next edited.
3. Cosmetic: new-test labels skip (b) because that case pre-exists on
   `main` (§1); harmless.
