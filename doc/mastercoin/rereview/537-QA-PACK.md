# QA evidence pack — PR #537 (shielded test-suite root-cause analysis)

- **Verdict:** **PASS** — the report's central diagnosis (no single shared cause;
  #345 inherited stale-base drift, #391 and #413 each introduced their own tools-step
  failure, `main` green on all three decisive tests) was independently reproduced
  base-vs-head in this QA job, including all three scratch-fix flips. No contradiction
  was found in the PR diff. Two bounds apply and are stated plainly: **no GitHub CI
  result and no cargo run for the pinned head is present in this sandbox** (see §5),
  and **this PASS covers only the #537 report itself** — it is not a QA verdict on
  #345, #391, or #413, whose branch-local fixes and (for #391/#413) cargo-step
  verification still remain outstanding (§6).
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA pack; did not author
  PR #537, its branch, or any file it changes. Nothing was posted on PR #537; this
  file is the verdict of record for this job. Docs only — PR #537 and its branch
  were not modified.
- **Job:** `20261219-1610-muse-mastercoin-537-qa-pack` (seat cap job for PR #537,
  opened by seat job `20261219-1511`).
- **Branch/workspace:** branch `muse/20261219-1610-537-qa-pack` (based on
  `origin/main` at `39a1c6d154`); this file is the only change.

---

## 1. Pinned head and change set

| Item | Value |
|---|---|
| PR | #537, `muse/20261219-1511-shielded-tests-rootcause` → `main`, opened by seat job `20261219-1511` |
| Pinned head (exact) | `561c895377dbf6c6437f2f3557a74114ab6d0cbb` (`origin/muse/20261219-1511-shielded-tests-rootcause`) |
| Head subject | `docs(rereview): root-cause shielded-tests failures on #345/#391/#413` |
| Head parent / PR base | `53b113058359c8475429d6c1fd13649643166210` (merge of PR #460, 2026-12-19) |
| Commits in PR | 1 (single commit `561c895377`, DCO `Signed-off-by` present in its message) |
| Diff (base → head) | 1 file, **+258 / −0**: `doc/mastercoin/rereview/shielded-tests-rootcause-345-391-413.md` only |
| State on fetched `main` | `origin/main` = `39a1c6d154` (merge of PR #541) does **not** contain `561c895377`; the added file is absent from `main`. PR base `53b1130583` is 2 commits behind fetched `main` (PR #541's merge + pack commit, different filename in the same directory) — no file overlap, clean merge expected |

Change set by area:

| Area | Files |
|---|---|
| Docs / re-review record | `doc/mastercoin/rereview/shielded-tests-rootcause-345-391-413.md` (new, 258 lines) |
| Code (`src/`, `rust/`, `contrib/`) | none |
| Tests | none added or changed |
| CI / release config | none |

The complete PR diff is the new report file quoted and checked claim-by-claim in
§2. There is no other change under review.

**PR-body availability (limit).** This sandbox cannot reach github.com and has no
`gh`, so the GitHub PR-body text itself could not be read here. What was checked
is the full local PR record for the pinned head: the commit message (subject +
body) and the added report file, which together carry every substantive claim.
If the GitHub body says anything beyond those two, it is unverified by this pack.

## 2. Claim-by-claim check

Method: each substantive claim in the report was checked against the trees at
`main`, the three examined heads, and their merge-bases (local `origin/*` refs),
and — for every decisive run claim — re-executed in detached scratch worktrees
inside this workspace (worktrees removed afterwards; no PR branch touched).
Results: **confirmed** = independently reproduced or read directly at the cited
tree; **consistent** = headline independently reproduced, fine detail (e.g.
per-test ID lists) taken from the report; **inferred in report** = the report
itself labels it inferred/NOT TESTED and this pack agrees with that labelling.

| # | Claim (report §) | Verdict | Evidence |
|---|---|---|---|
| C1 | No single shared root cause; same CI job, different tests/provenance (Verdict) | **confirmed** | Base-vs-head toggles reproduced for all three PRs (§3): #345 fails at base already, #391/#413 pass at base and fail at head introducing commits `61443ae755` / `8c0a07d6af` |
| C2 | Shared class: generated/mirrored artifact not updated with its source edit; tools step caught it | **confirmed** | #345/#391: `OPERATOR-CONFIG.md` / `FEATURE-GATES.md` drift vs generators (`contrib/mastercoin/tools/operator_config_inventory.py:1838`, `feature_gate_inventory.py:654`); #413: `secp256k1.rs` mirror drift vs `contrib/mastercoin/tools/check_shielded_mirror.py:46` |
| C3 | `main` green on all three tests; no fix on `main` needed | **confirmed** | On `origin/main` (`39a1c6d154`): decisive trio `Ran 3 tests ... OK`. Full tools step: `Ran 101 tests ... FAILED (errors=1, skipped=2)` where the single error is the Windows symlink artifact only (C8) |
| C4 | `shielded-tests` runs the 5 listed commands; steps identical on all three heads and `main` apart from trigger/action versions | **confirmed** (test steps) | `.github/workflows/shielded-ci.yml:35-36` cargo test poc-rs, `:38-39` cargo build, `:41-42` poc discover, `:44-45` tools discover, `:47-51` three bench commands — identical strings at `8d70b36114`, `2cc9bbb816`, `fdfb758fbb`, `main`, and pinned head `561c895377` (`git diff` of the workflow head-vs-main empty). Nit: the report's list omits the two setup steps (Checkout `:26`, Install Python cryptography `:29`); the five test steps it lists are exact |
| C5 | All failures found locally are in step 4 (tools); a step-4 failure is the reported CI failure only if steps 1–3 passed in CI | **confirmed as scoped** | Report explicitly conditions the claim on sequential CI execution and labels steps 1/2/5 NOT TESTED. Consistent with workflow order in C4. This pack likewise cannot observe CI step order outcomes (§5) |
| C6 | NOT TESTED steps 1, 2, 5: no Rust toolchain in sandbox (`Get-Command cargo` finds nothing) | **confirmed** | `Get-Command cargo` in this sandbox: not found. Same limit applies to this pack |
| C7 | Step 3 locally: 23 of 77 error (12× `FileNotFoundError` poc-rs binary, 11× `PermissionError [WinError 10013]`), 0 assertion failures; failing-ID set byte-identical main vs heads | **consistent** | Reproduced headlines: `main` `Ran 77 ... FAILED (errors=23)` with 12× FileNotFound + 11× PermissionError grouped from output, no assertion failures; #345 head `Ran 77 ... (errors=23)`, #413 head `Ran 77 ... (errors=23)`, #391 head `Ran 81 ... (errors=23)`. The byte-identical ID-set comparison itself was **not** re-diffed test-by-test in this pack; counts/error totals are consistent with it |
| C8 | `test_symlinked_copy_fails` errors locally with `WinError 1314` (symlink privilege); not a CI failure (ubuntu-24.04) | **confirmed** | Reproduced on `main`, #391 head, #413 head tools runs: sole error `OSError: [WinError 1314]` at `contrib/mastercoin/tools/tests/test_shielded_mirror.py:108`. CI runner is `ubuntu-24.04` (`.github/workflows/shielded-ci.yml:23`) |
| C9 | #345 head: tools `Ran 84 ... FAILED (failures=2, skipped=2)`; FEATURE-GATES drift is pure `rules.h` line movement (e.g. `AMOUNTBOUNDS_FEATURE_BLOCK :190→:192`, `AUTHORITY_ROTATION_BLOCK :196→:202`); OPERATOR drift 3 hunks incl. `OmniRpcClient` 87→88…90→91 | **confirmed** (counts + direction) | Full tools discover at `8d70b36114` reproduced: `Ran 84 tests ... FAILED (failures=2, skipped=2)`. Base doc at `9173494e5f` lists `src/omnicore/rules.h:190` / `:196` and `l1_bridge.rs:86` (fields :87–:90); at #345 head `OmniRpcClient` sits at :87, matching the report's +1 field shift. Exact hunk counts at the head were not re-enumerated; the two failing tests and their drift nature were |
| C10 | #345 both tests already fail at merge-base `9173494e5f`; #345 touches neither `rules.h`/`FEATURE-GATES.md` nor `contrib/` (8 files, `rust/crates/mastercoin-shielded/` + 1 doc); drift fixed on mainline by `f5f011d1b0`, ancestor of #391/#413 bases, not of `9173494e5f` | **confirmed** | Decisive pair at `9173494e5f`: `Ran 2 ... FAILED (failures=2)` (reproduced). `git diff 9173494e5f..8d70b36114` = 8 files listed in §3, no `rules.h`, no `FEATURE-GATES.md`, `contrib/` diff empty. `git merge-base --is-ancestor f5f011d1b0 …`: NO for `9173494e5f`, YES for `e5cecd076b` and `560d5d07ef` |
| C11 | #345 secondary: own `l1_bridge.rs` rewrite (`c14fef1ea8`…`42f7ee8728`) shifts `OmniRpcClient`, so `OPERATOR-CONFIG.md` needs regen even after inheriting the mainline fix; regenerating both docs at head made both tests pass | **confirmed** | `OmniRpcClient` at :86 (base) → :87 (head). Scratch regen of both docs at `8d70b36114` flipped the pair to `Ran 2 ... OK` (this pack; diff FEATURE-GATES 67 lines, OPERATOR-CONFIG 24 lines — larger than the base drift because the stale base accumulates mainline movement, as the report's rebase-first fix anticipates) |
| C12 | #345 inferred: steps 1/2/5 unaffected (`contrib/` diff empty), NOT TESTED with cargo | **confirmed as labelled inference** | `git diff 9173494e5f..8d70b36114 -- contrib/` empty (reproduced). Cargo steps remain NOT TESTED here too |
| C13 | #391 head: tools `Ran 101 ... FAILED (failures=1, errors=1, skipped=2)`; OPERATOR drift exactly 1 hunk, `OmniRpcClient :86` (fields :87–:90) → `:93` (fields :94–:97) via `61443ae755`; FEATURE-GATES in sync; mirror parity passes (both `shielded_v2.rs`/`shielded_m2.rs` copies edited identically) | **confirmed** | Full tools at `2cc9bbb816`: `Ran 101 ... FAILED (failures=1, errors=1, skipped=2)` (reproduced). Decisive diff reproduced verbatim: single hunk `l1_bridge.rs:86→:93`, fields `:87→:94` … `:90→:97`. `OmniRpcClient` line computed :86 at `e5cecd076b`, :93 at head. Blob hashes at head identical across mirror pairs (`shielded_v2.rs` `6eb672cc…`, `shielded_m2.rs` `48ad08ff…` both sides) |
| C14 | #391 at merge-base both inventory tests pass → introduced by #391; regenerating `OPERATOR-CONFIG.md` at head made the test pass | **confirmed** | Inventory pair at `e5cecd076b`: `Ran 2 ... OK` (reproduced). Scratch in-process regen at head: diff 1 hunk (5+/5−, the `OmniRpcClient` block only), test flipped to `Ran 1 ... OK` (reproduced). Note: naive captured-bytes regen under PowerShell mangled UTF-8 in this pack's first attempt — corroborating the report's "write via Python, avoid `>`" warning; the in-process render path is the reliable form |
| C15 | #391 is the only one of the three changing poc-rs + Python poc (+4 tests: 81 vs 77); steps 1/2/5 + binary-dependent step 3 NOT TESTED | **confirmed** | #391 diff touches `contrib/mastercoin/poc-rs/src/shielded_v2.rs`, `shielded_m2.rs`, `contrib/mastercoin/poc/v2.py`, `dex_relay.py` (17 files total, §3). Poc discover at head: `Ran 81 ... (errors=23)` vs `Ran 77` on `main` (both reproduced) |
| C16 | #413 head: tools `Ran 101 ... FAILED (failures=1, errors=1, skipped=2)`; mirror test fails with first differing line 36, hashes `ad5222c343cd` vs `87a3e7814172` | **confirmed** | Full tools at `fdfb758fbb`: `Ran 101 ... FAILED (failures=1, errors=1, skipped=2)` (reproduced). Decisive assertion reproduced character-for-character incl. both hashes and line 36 |
| C17 | Introducing commit `8c0a07d6af` edits only crate `secp256k1.rs:36-38`; `secp256k1.rs` is one of twelve mirrored modules; poc copy not updated; both inventory tests pass on head | **confirmed** | `git show 8c0a07d6af --stat`: 1 file, `rust/crates/mastercoin-shielded/src/secp256k1.rs` (+3/−2 comment). `secp256k1.rs` listed at `contrib/mastercoin/tools/check_shielded_mirror.py:51` in `MIRRORED` (`:46`). At `fdfb758fbb` crate copy carries the new 3-line comment, poc copy still the old 2-line form (read at head tree). #413 touches no inventoried source, consistent with inventory tests passing |
| C18 | #413 at merge-base mirror + inventory tests pass (`Ran 3 ... OK`) → introduced; copying crate over poc made the test pass | **confirmed** | Mirror test at `560d5d07ef`: `Ran 1 ... OK` (reproduced; inventory pair at same base covered by C14-method run at `e5cecd076b` + #413 head full-tools showing no inventory failure). Scratch copy at head: diff only the comment hunk (5 lines), test flipped to `Ran 1 ... OK` (reproduced) |
| C19 | #413 inferred: steps 1/2/5 unaffected (`contrib/` diff empty), NOT TESTED | **confirmed as labelled inference** | `git diff 560d5d07ef..fdfb758fbb -- contrib/` empty (reproduced) |
| C20 | Fix instructions: generators `--markdown` prints, `--check` exits 1 on drift (`operator_config_inventory.py:1838-1869`); write UTF-8/LF via Python, not PowerShell `>` | **confirmed** | `--check` block at `contrib/mastercoin/tools/operator_config_inventory.py:1838-1866` (returns 1 with unified diff on drift, 0 in-sync, 2 unreadable), `--markdown` emit at `:1868-1869`; `def main` at `:1806`. `feature_gate_inventory.py` `def main` at `:654` with `--markdown`/`--check` modes. Encoding hazard corroborated by C14 note |
| C21 | #345 fix: rebase onto current `main` inherits `f5f011d1b0` (clears FEATURE drift), tools grows 84→101+, mirror should pass; regen OPERATOR; verify both `--check` exit 0; full tools + `mastercoin-shielded` crate tests incl. `reserve_turnstile_regressions.rs` | **consistent** | Premises verified (C10/C11; `main` tools = 101; `reserve_turnstile_regressions.rs` is the new file in #345's diff). The rebase itself was not performed (out of scope: PR branches untouched); steps are correctly ordered and each precondition checked |
| C22 | #391 fix: regen OPERATOR (expect only :86→:93 block); verify; run NOT TESTED steps in CI order with cargo; rebase advisable (148 commits behind) | **confirmed premises** | Regen expectation matched exactly (C14). Behind-count: 150 commits `e5cecd076b..origin/main` at QA time (report's 148 was exact at writing; `main` advanced 2 commits since) — immaterial staleness, flagged here so the follow-up job rebases onto current `main` and re-checks |
| C23 | #413 fix: sync comment to poc copy (copy crate file, diff = comment hunk only); verify `check_shielded_mirror.py` exit 0 + full tools; WOTS+ nonce change not implicated; per rule A still needs adversarial review, report makes no QA/audit claim | **confirmed** | Copy method reproduced (C18). Substantive #413 change is `rust/crates/mastercoin-escrow/src/bin/mastercoin-wot.rs` + `wot_cli_e2e.rs` (179+99 lines) — untouched by the mirror failure. Disclaimer present verbatim in report |
| C24 | Security checklist in report: B1–B11 N/A (no code), B12 PASS-in-spirit via scratch flips | **confirmed with §4 refinement** | Independently assessed in §4 table; B12 evidence strengthened (all three flips now reproduced by QA as well) |
| C25 | "Changed: only this report file… Ran locally (targeted only)…" run inventory | **confirmed** | Diff is the single report file (§1). Run headlines quoted in the report (84/101/101 tools; 77/81 poc; decisive base/head pairs) each reproduced in this pack |

No claim was found contradicted. The two precision notes (C4 setup-step omission,
C22 behind-count drift) do not affect any diagnosis link or fix instruction.

## 3. Per-PR change sets and decisive-test provenance

Heads examined (report table, independently re-derived from local `origin/*` refs):

| PR | Branch | Head | Merge-base with `main` |
|---|---|---|---|
| #345 | `muse/20261215-0948-271-turnstile` | `8d70b36114` | `9173494e5f` |
| #391 | `muse/20261216-1044-encrypt-shielded-exits` | `2cc9bbb816` | `e5cecd076b` |
| #413 | `muse/20261217-1707-nonce-low1-fix` | `fdfb758fbb` | `560d5d07ef` |

Full diffs vs merge-base (re-derived; `contrib/` column is the step-1/2/5 risk split):

- **#345 (8 files):** `doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md`;
  `rust/crates/mastercoin-shielded/src/{bin/mastercoin-shielded-bridge.rs,l1_bridge.rs}`;
  tests `adversarial_fuzz_harness.rs`, `bridge_durable_state_e2e.rs`,
  `native_btc_sbtc_bridge_e2e.rs`, `privacy_full_stack_e2e.rs` (modified),
  `reserve_turnstile_regressions.rs` (new). `contrib/` diff empty.
- **#391 (17 files):** poc-rs `shielded_v2.rs`, `shielded_m2.rs`; Python poc
  `v2.py`, `dex_relay.py`, `test_v2_foundation.py`; crate `l1_bridge.rs`,
  `shielded_v2.rs`, `shielded_m2.rs`, `swap_lock.rs`, `wallet_daemon.rs`; tests
  incl. new `encrypted_shielded_exits.rs`; `doc/mastercoin/PRIVACY-FOUNDATION.md`;
  swap e2e. Only PR of the three touching `contrib/`.
- **#413 (3 files):** `rust/crates/mastercoin-escrow/src/bin/mastercoin-wot.rs`,
  `rust/crates/mastercoin-escrow/tests/wot_cli_e2e.rs`,
  `rust/crates/mastercoin-shielded/src/secp256k1.rs`. `contrib/` diff empty.

Provenance summary (all rows reproduced in this pack; scratch worktrees removed):

| PR | Decisive test(s) | At merge-base | At head | Scratch fix |
|---|---|---|---|---|
| #345 | FEATURE + OPERATOR inventory sync | FAIL (2) at `9173494e5f` | FAIL (2) at `8d70b36114`; full tools `Ran 84, failures=2, skipped=2` | Regen both docs → OK |
| #391 | OPERATOR inventory sync | PASS at `e5cecd076b` | FAIL (1 hunk :86→:93); full tools `Ran 101, failures=1, errors=1*` | Regen OPERATOR → OK |
| #413 | shielded mirror parity | PASS at `560d5d07ef` | FAIL (line 36 drift); full tools `Ran 101, failures=1, errors=1*` | Copy crate→poc → OK |

\* single error = Windows `WinError 1314` symlink artifact (C8), expected PASS on
ubuntu-24.04. Test definitions on `main`: FEATURE at
`contrib/mastercoin/tools/tests/test_feature_gate_inventory.py:142`, OPERATOR at
`contrib/mastercoin/tools/tests/test_operator_config_inventory.py:383`, mirror at
`contrib/mastercoin/tools/tests/test_shielded_mirror.py:177` — all exact as cited
(report correctly scopes each ":N on main"; at older bases lines differ, e.g.
OPERATOR test at `:469` in the `9173494e5f` tree per traceback, mirror at `:179`
in the #413-head tree).

### What each decisive test actually exercises (attack-test accounting)

**PR #537 adds no tests at all** (single `.md` file, §1), so SECURITY-CHECKLIST
rule A requires no new attack test for this change (§4). For the record, the
tests the report relies on are drift/integrity checks, **none of which counts as
an attack test** (none attempts a concrete funds/consensus attack and shows the
code refusing it; each feeds the live repo or a tampered copy and compares
generated artifacts):

| Test | Canonical failure exercised | Attack test? |
|---|---|---|
| `test_live_repo_has_zero_unparsed_and_doc_in_sync` (`test_feature_gate_inventory.py:142`) | `FEATURE-GATES.md` stale vs generated inventory after `rules.h` line moves; also asserts zero unparsed gates | No — doc-drift check over real repo files |
| `test_live_repo_zero_unparsed_invariants_and_doc_in_sync` (`test_operator_config_inventory.py:383`) | `OPERATOR-CONFIG.md` stale vs generated inventory after flag/field line moves; zero-unparsed + redaction invariants | No — doc-drift check over real repo files |
| `test_repo_mirror_in_parity` (`test_shielded_mirror.py:177`) | One-sided edit to a byte-mirrored shielded module (poc ad5222c343cd vs crate 87a3e7814172 at line 36) | No — cross-tree byte-parity check |
| `test_symlinked_copy_fails` (`test_shielded_mirror.py:108`) | Mirror checker must refuse a symlinked copy posing as a mirrored file | No — input-handling/integrity check (closest to adversarial input, but protects tree integrity, not funds) |

This accounting does not weaken the report: its conclusions need drift detection,
not attack refusal. It matters only as a boundary — green decisive tests on
`main` say nothing about attack resistance of #345/#391/#413 code (§6).

## 4. Security checklist (SECURITY-CHECKLIST.md)

Scope: PR #537's own change set (one diagnosis document, no code). The report's
own §"Security checklist (rule B)" is assessed line-by-line; A and C applied per
"How jobs use this file" (QA jobs apply A + every B item + C check).

**Rule A (attack tests): N/A for this PR — PASS by correct non-applicability.**
The change touches no funds, consensus, bridge, shielded-pool, HTLC/swap, reserve,
or indexer-state code, so no attack test is required and none was added. The report
correctly refuses to extend coverage claims to other PRs: it flags #413's WOTS+
nonce change as still needing adversarial review and #391's poc-rs steps as
NOT TESTED, and states "this report makes no QA or audit claim" for #413. QA
concurs — see §3 accounting table.

**Rule C (no audit claims): PASS.** Commit body claims only diagnosis + "main is
green on all three tests" (verified, C3); no audit/red-team result is claimed.
The single "nonce audit LOW-3" occurrence quotes `8c0a07d6af`'s subject as
provenance, and the report explicitly disclaims audit claims. No overclaim found.

**Rule B items:**

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Address balances / absolute CLTV | N/A | No tx, balance, or timelock logic in diff |
| 2 | Destination types / Exodus / lock / empty scripts | N/A | No script or address logic in diff |
| 3 | Reorg journal rollback | N/A | No state logic in diff |
| 4 | Replay deficits (deposits/bundles/leaves) | N/A | No deposit/bundle/leaf code in diff |
| 5 | Nullifier/seed note binding | N/A | No shielded note logic in diff (report only describes a comment sync for #413) |
| 6 | Anchors vs real roots | N/A | No anchor logic in diff |
| 7 | Network binding | N/A | No network handling in diff |
| 8 | Untrusted-count caps before alloc | N/A | No parsing of untrusted bytes in diff |
| 9 | Crash consistency before broadcast | N/A | No reserve/record writes in diff |
| 10 | Bounds (0xffff / i64::MAX / zero / property 0) | N/A | No arithmetic or bounds logic in diff |
| 11 | Exact script push encodings | N/A | No script construction in diff |
| 12 | Mutation check | PASS | Diagnosis-level: each decisive test flips FAIL↔PASS across base/head/scratch-fix states (all three flips reproduced by QA, §3). Deleting the drift/parity check itself is covered negatively — without the check none of the three failures would surface, which is precisely why the tools step caught them. Report's "PASS in spirit" hedge is fair; QA upgrades it to PASS scoped to this docs-only change |

No B item FAILs. Items 1–11 are N/A because the diff is a single Markdown report;
the follow-up jobs in §6 that touch code must re-run B in full against their own
diffs (notably #413's already-written nonce change, item 5-adjacent, and #391's
encrypted-exit changes).

## 5. CI state for the pinned head

**Could not be verified locally (explicit):** actual GitHub check runs, pass/fail
outcomes, PR review/mergeable state, and the GitHub PR-body text. This sandbox
has no network route to github.com and no `gh`; git refs carry no CI status.
Nothing below asserts an observed CI result.

What local refs do establish — expected checks by trigger configuration at the
pinned head (`561c895377`, workflow file byte-identical to `main`):

| Workflow | Trigger relevant to a docs-only PR diff | Expected for #537 head | Observed locally |
|---|---|---|---|
| `shielded-ci.yml` (`shielded-tests`) | `pull_request` with **no paths filter** | **Triggered.** Steps 1–5 (C4). Expected green by tree identity: head tree = base `53b1130583` tree + the report `.md`, which no tools test reads (grep: no `rereview` reference under `contrib/mastercoin/tools/tests/`), poc-rs untouched, inventories untouched | NOT OBSERVED — needs GitHub confirmation at merge time |
| `gui-ci.yml` | `pull_request` with no paths filter | Triggered (Qt build/test) | NOT OBSERVED |
| `linux-ci.yml` | `pull_request` paths: `src/**`, `test/**`, `configure.ac`, `Makefile.am`, `build-aux/**`, workflow | **Not triggered** (diff touches none) — absence is correct, not missing | N/A by configuration |
| `rust-crates.yml` | `pull_request` paths: `rust/**`, `contrib/mastercoin/poc-rs/**`, workflow | **Not triggered** (diff touches none) | N/A by configuration |
| `guix-verify.yml`, `release.yml` | dispatch/tag-oriented | Not PR-triggered for this diff | N/A |

Local functional evidence for the expected `shielded-tests` outcome: tools step
on the head-equivalent tree (`main` + inert doc) passes except the Windows-only
symlink error (C3/C8), which cannot occur on ubuntu-24.04; cargo steps 1/2/5 run
over trees identical to base (poc-rs untouched by #537) but were **not executed
here** (C6) — identical-tree inference is strong for a docs-only diff, yet the
merge gate remains a green GitHub `shielded-tests` run on `561c895377` (AGENTS.md:
docs merge on green CI + independent QA). This pack supplies the QA half.

## 6. Verdict and follow-ups

**Recommended verdict for PR #537: PASS.** The report is accurate on every
decisive link (§2–§3 independently reproduced), minimal and docs-only, carries
DCO sign-off, makes no audit claim (rule C), correctly scopes its NOT TESTED /
inferred labels, and instructs fixes that this pack validated end-to-end in
scratch worktrees without touching any PR branch. Merge condition (standard,
not a report defect): confirm green `shielded-tests` (+ `gui-ci` if required by
branch policy) on GitHub for pinned head `561c895377` — unobservable from this
sandbox (§5).

No follow-up fix is required **in #537**. For the record, the following
branch-local jobs remain required before #345/#391/#413 themselves can merge.
Each is self-contained and mirrors the report's (QA-validated) fix instructions;
none should "fix" the tests — generators only:

1. **Fix #345 inventory drift (branch `muse/20261215-0948-271-turnstile`).**
   Rebase onto current `origin/main` (inherits `f5f011d1b0`); regenerate
   `doc/mastercoin/OPERATOR-CONFIG.md` via
   `contrib/mastercoin/tools/operator_config_inventory.py --markdown` written
   UTF-8/LF through Python; verify both `--check`s exit 0; run full tools step;
   run `cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded`
   (incl. `reserve_turnstile_regressions.rs`).
2. **Fix #391 OPERATOR drift + verify cargo steps (branch
   `muse/20261216-1044-encrypt-shielded-exits`).** Rebase onto current `main`
   first (150 commits behind at QA time; re-check drift after rebase), regenerate
   `OPERATOR-CONFIG.md` as above (expect only `OmniRpcClient` line block at
   minimum), verify `--check` + full tools step, then in a cargo environment run
   CI order: poc-rs cargo test, poc-rs cargo build, Python poc suite,
   `mastercoin-shielded` crate tests (incl. `encrypted_shielded_exits.rs`), and
   the three bench commands. Full B-checklist + rule-A attack-test review applies
   to the encrypted-exit code itself before it counts as reviewed.
3. **Fix #413 mirror parity (branch `muse/20261217-1707-nonce-low1-fix`).** Copy
   `rust/crates/mastercoin-shielded/src/secp256k1.rs` over
   `contrib/mastercoin/poc-rs/src/secp256k1.rs` (diff must show only the
   `random_scalar_from_urandom` comment hunk at lines 36–38); verify
   `contrib/mastercoin/tools/check_shielded_mirror.py` exits 0 + full tools step.
   Separately, the WOTS+ single-use nonce change (`mastercoin-wot.rs`,
   `wot_cli_e2e.rs`) still needs its own adversarial attack-test review (rule A)
   — neither #537 nor this pack reviews it.

## 7. What this job changed and verified

- Changed: this pack only (`doc/mastercoin/rereview/537-QA-PACK.md`, new file).
  Docs only; PR #537, its branch, and all examined PR branches untouched
  (detached scratch worktrees, removed afterwards).
- Verified by execution in this sandbox: decisive trio on `main` (OK); full
  tools step on `main` (101, symlink-error only), #345 head (84/2F), #391 head
  (101/1F/1E), #413 head (101/1F/1E); decisive pairs at `9173494e5f` (FAIL 2),
  `e5cecd076b` (OK), `560d5d07ef` mirror (OK), #391 head OPERATOR diff verbatim,
  #413 head mirror assertion verbatim; poc headlines on `main`/all heads
  (77/23E, 81/23E for #391) with main error split 12+11; scratch-fix flips for
  all three PRs; ancestry (`f5f011d1b0`), empty-`contrib/` diffs, mirror blob
  hashes, workflow identity, generator/test line citations, DCO, `cargo` absence.
- NOT TESTED (sandbox limits, labelled wherever relied on): cargo steps 1/2/5
  anywhere; binary-dependent poc tests; byte-identical poc failing-ID-set diff
  (headlines only); GitHub CI/PR-body/review state for any PR (§5); #345 rebase
  itself (premises verified, rebase not performed).
