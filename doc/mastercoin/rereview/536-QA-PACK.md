# QA evidence pack — PR #536 (#517 signet end-to-end; #306 rotation binding + signet e2e)

- **Verdict:** **NEEDS-WORK** — every code claim in the PR record checks out
  against the pinned tree (§2), the always-on attack tests are genuine (§3),
  and no security-checklist item fails (§4). The blocker is evidence, not
  logic: the headline signet end-to-end is dormant by design and **no executed
  run of it exists in the PR record** — CI cannot supply one either (§5). Two
  small evidence jobs (§6, J1–J2) close it; no code redesign is indicated.
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA pack; did not
  author PR #536, its branch, or any file it changes. Nothing was posted on
  PR #536; this file is the verdict of record for this job.
- **Job:** `20261219-1609-muse-mastercoin-536-qa-pack`.
- **Branch/workspace:** branch `muse/20261219-1609-536-qa-pack` (based on
  `origin/main` at `39a1c6d154`); this file is the only change. Docs only —
  PR #536 and its branch were not modified.
- **Claim-source limitation (material):** the sandbox cannot reach
  github.com and `gh` was not used, so the GitHub PR body itself was not
  fetchable here. Claims below are taken from the two commit messages on the
  pinned head (`b6b3c043c5`, `c90c10837f`), which are the substantive record
  present in the local refs. If the GitHub PR body states anything beyond
  those messages, it is **unverified by this pack** and should be checked by
  whoever posts the verdict. The security-checklist C check (§4) is likewise
  applied to the commit messages.

---

## 1. Pinned head and diff

| Item | Value |
|---|---|
| PR | #536 (issue #517), `muse/20261219-1510-signet-e2e-517-fix` → `main`, opened by seat job `20261219-1510` |
| Pinned head (exact) | `c90c10837f13bab4f369785bc9f6295c940dcc08` (`origin/muse/20261219-1510-signet-e2e-517-fix`) |
| Head subject | `test(shielded): signet end-to-end for the #306 production exit path` |
| Commits in PR | 2: `b6b3c043c5` (rotation binding, cherry-picked from #494) + `c90c10837f` (signet e2e). DCO `Signed-off-by` present on both |
| PR base (merge-base with then-main) | `357b51d7b0a24a91672e2b4cfb7b99af0bb7ef3f` — which **is** the head of `origin/muse/20261219-0521-306-l1-serialization` (PR #495), verified by `git rev-parse` |
| Diff (base → head) | 6 files, **+1587 / −1** (see by-area list below) |
| Divergence today | Head is **151 commits behind** fetched `origin/main` (`39a1c6d154`). `git merge-tree --write-tree origin/main c90c10837f` completes clean (single tree, no conflicts) |

Change set by area (`git diff --numstat 357b51d7b0a2 c90c10837f13`):

- **Shielded library (`rust/crates/mastercoin-shielded/src/force_exit.rs`, +262/−1):**
  new `BindingRegistry::rotate`, `plan_note_rotation`/`NoteRotation`,
  `superseded_bindings` history, `bind` refusal for superseded vaults,
  `audit()` superseded-live check, module-doc rotation section.
- **Shielded tests, always-on (`tests/rotation_binding.rs`, +440, new):** 6 tests.
- **Shielded tests, opt-in (`tests/exit_l1_signet_e2e.rs`, +757, new):** 1 test,
  skips unless `REQUIRE_EXIT_L1_SIGNET=1`.
- **Functional driver (`test/functional/omni_forceexit_signet.py`, +114, new)** and
  **`test/functional/test_runner.py` (+1):** driver added to `EXTENDED_SCRIPTS`,
  skips unless `REQUIRE_EXIT_L1_SIGNET=1`.
- **Design doc (`doc/mastercoin/design/FORCE-EXIT.md`, +13):** rotation-binding
  paragraph after the import-evidence text (diff hunk `@@ -255,6 +255,19 @@`).

No `src/` (L1 consensus) file, consensus parameter, CI workflow, or
`contrib/mastercoin/poc-rs` mirrored module is touched. `force_exit.rs` is not
on the mirrored-module list in `AGENTS.md`, so no mirror-parity obligation
arises. Since the base, fetched `main` has **not** changed `force_exit.rs`,
`exit_l1.rs`, or `FORCE-EXIT.md` at all (`git diff --stat 357b51d7b0a2
origin/main -- <paths>` is empty for all three); its only overlapping change
is +2 unrelated `BASE_SCRIPTS` lines in `test_runner.py` (`omni_crowdsale.py`,
`omni_forceexit_drill.py`, hunk `@@ -375,6 +375,8 @@`, far from the PR's
EXTENDED_SCRIPTS line). The #495 serializer (`exit_l1.rs`, 965 lines at base)
is already on `main` unchanged — PR #536 adds no serializer, it consumes one.

---

## 2. Claim-by-claim audit (commit messages = PR record available locally)

Cited locations are at pinned head `c90c10837f13` unless marked "base"
(`357b51d7b0a2`). Verdicts: **True** / **Partly true** / **Unverified here**.

**From `b6b3c043c5` (rotation binding):**

- **C1 — "registry was append-only; `bind` refused with `DoubleClaim`;
  `plan_rotation` returned only the L1 rotation … circulation was not
  implementable." True.** At base, `bind` (`force_exit.rs:958` base) refuses on
  `by_vault` (`:969` base) and `by_note` (`:976` base), both `DoubleClaim`, with
  no move operation anywhere; `plan_rotation` (`:763` base) takes/returns only
  `(Outpoint, VaultDescriptor)` pairs — no note, no registry, no exit package
  (head lines 802–810 unchanged). FORCE-EXIT.md §9.4 ("Supersession under
  malice: rotation beats ladders", head `FORCE-EXIT.md:573`) is the circulation
  requirement the base code could not serve.
- **C2 — "`rotate` moves the live binding by replacing its leaf in place
  (same index) in one check-then-mutate operation; one live binding at all
  times." True.** `force_exit.rs:1162–1246`: spent/authority/shape/destination
  checks at `:1177–1228` all precede mutation; `:1239` replaces
  `leaves[idx]`, `:1240–1244` swaps the vault index, binding tuple, and
  appends history. `by_note` and leaf count never change.
- **C3 — "superseded pair retained as audit-only history, never live, never
  importable; a superseded vault can never be bound again." True.**
  Field `force_exit.rs:995`, accessor `:1014–1016`; `bind` refusal `:1111–1113`;
  `rotate` destination refusal `:1224–1228`; `audit()` live-superseded check
  `:1088–1092`; import resolves notes only via the live index
  (`bound_note_for_vault` `:1032–1035` → `import_confirmed_exit` `:1584–1586`),
  so a superseded vault's evidence is `BindingMismatch`.
- **C4 — "rotation consults the per-note spent set; spent-before stays spent;
  old-vault exit refused after rotation; new pair imports/exits exactly once."
  True** (and slightly understated: `rotate` also checks the *new* pair's
  nullifier, `:1177–1182`). Import-once is `mark_spent` per-note +
  per-nullifier exclusion (`:1543–1546`).
- **C5 — "rotation requires the old holder's authority … and a new vault that
  names the stated holder and is exactly one verified re-binding step."
  True, with one precision note.** Holder equality `:1202–1205`;
  `verify_rotation_outputs` (`:910–943`) pins denomination, stated holder,
  operators, funding height, `rebind_count+1`, and exactly −1,008 CLTV.
  Precision note (minor, §2.1 F-a): `rotate` passes the new vault's *own*
  preimage hash as the expected hash (`:1213`), so the hash leg is vacuous at
  the registry layer; `plan_note_rotation` pins it by construction
  (hash of the caller-supplied preimage, `:871`).
- **C6 — "`plan_note_rotation` mints the fresh package before touching the
  registry (failed rotation moves nothing); `plan_rotation` stays the pure
  L1 half." True.** `:860–899`: `plan_rotation` (`:871`) → `ExitPackage::new`
  (`:875–881`, verifies preimage + pair nullifier) → `registry.rotate`
  (`:883–892`). Failure at either step leaves the live binding untouched;
  tests assert unchanged roots on refusal (`rotation_binding.rs:246–249`,
  `:286–288`, `:361–363`).
- **C7 — "Six tests … happy path plus adversarial cases." True** — see §3
  classification (5 attack tests + 1 happy path).
- **C8 — "Full mastercoin-shielded suite green outside the seat sandbox (two
  pre-existing wallet_daemon socket-bind failures inside it)." Unverified
  here.** No `cargo` exists in this sandbox (`Get-Command cargo` empty,
  `~/.cargo/bin/cargo.exe` absent) and no `src/omnicored(.exe)` exists, so
  neither the suite nor the two-failure attribution could be reproduced.
  This is author attestation; §5 records what CI would cover instead.

**From `c90c10837f` (signet e2e):**

- **C9 — "deposit through the production peg-in plan, circulation via on-chain
  rotations + #494 rebind, operator keys destroyed, CLTV waited out by mining,
  exit alone through the #495 serializer, evidence imported exactly once."
  True as a description of harness behaviour, with two disclosed
  qualifications.** Peg-in: `exit_l1_signet_e2e.rs:456` (`plan_direct_pegin`),
  package re-minted against the real funding outpoint after confirmation
  (`:501–510`, disclosed at `:42–49`). Circulation: cooperative spends built by
  a **test-local** builder (`:223–305`, disclosed `:223–229`) because no
  production cooperative serializer exists, then `plan_note_rotation` rebind
  (`:590–600`). Keys: file deleted + arrays zeroed (`:655–661`) — but secrets
  are deterministically derived from public label strings (`:390–402`, `:571`),
  so "destroyed" means removed from disk/memory, not unrecomputable (§2.1 F-c).
  Wait-out: real mining to `cltv+1` (`:669–680`). Exit: `#495`
  `build_and_serialize_exit` (`:684`; `exit_l1.rs` at base/main carries
  `serialize_exit_tx`/`BadHolderKey`/`import_scanned_exit`). Import-once:
  scan + import + replay `DoubleClaim` (`:718–740`).
- **C10 — "Every broadcast is proven mempool-standard with
  `testmempoolaccept` first." True.** Single funnel `broadcast_standard`
  (`:153–168`: `testmempoolaccept` allowed-check `:155–159` before
  `sendrawtransaction` `:160`); the file's only `sendrawtransaction` site is
  inside it; call sites funding `:487`, rotations `:586`, exit `:686`.
- **C11 — "DB-1 probes: unrotated recipient and rotated-away holder both
  refused `BadHolderKey`." True, and stronger than stated.** Probe 1
  (`:523–547`): recipient B holding note materials without rotation refused
  `BadHolderKey` (`:533–536`); original holder pre-CLTV refused
  `CltvNotMature` (`:543–546`). Probe 2 (`:637–653`): non-current holder vs
  rotated vault refused `BadHolderKey` (`:646–649`). Exact error variants
  asserted, behaviour logged not engineered around (`:34–40`).
- **C12 — "functional driver `omni_forceexit_signet.py`, EXTENDED, opt-in via
  `REQUIRE_EXIT_L1_SIGNET=1`." True.** `test_runner.py` hunk `@@ -83,6 +83,7 @@`;
  driver skip `omni_forceexit_signet.py:50–58`, `num_nodes = 0` (`:47`), cargo
  invocation `:75–94`, evidence-marker assertions `:98–109`. Python AST parses
  clean (re-run here); `git diff --check` flags only one nit: blank line at
  EOF, `exit_l1_signet_e2e.rs:757`.
- **C13 — "Stacked on #495 … with the #494 commit cherry-picked; #495 does not
  itself contain #494." True.** Merge-base equals #495 head (§1);
  `git cherry origin/muse/20261219-0520-306-rotation-binding c90c10837f`
  marks `b6b3c043c5` `-` (patch-equivalent already upstream on the #494
  branch); base `force_exit.rs` contains no `rotate`.
- **Implicit headline — the signet run *was executed*. Not in evidence.**
  Nothing in either commit message claims a completed run (no txids, heights,
  or timings are quoted — correctly, none are fabricated), and no evidence log
  is committed. The harness skips by default (§5). The e2e is therefore
  **code-reviewed here, not run-verified anywhere in the available record**.

### 2.1 Minor findings from adversarial reading (none blocking alone)

- **F-a (precision):** `rotate`'s call to `verify_rotation_outputs` passes
  `&new_vault.exit_preimage_hash` as the expected hash (`force_exit.rs:1213`).
  A direct `rotate()` caller is therefore not pinned to an independently
  stated preimage hash — only the stated holder and the one-step shape are
  pinned. `plan_note_rotation` closes this by construction (`:871`). Fix is
  documentation or an explicit parameter (§6, J3); holder authority is still
  required, so impact is low.
- **F-b (atomicity edge):** mutation block `:1239–1244` is infallible except
  `superseded.push` allocation (`:1244`); an OOM panic there would leave the
  live binding moved without its history entry. `audit()` checks superseded
  entries are not live (`:1088–1092`) but cannot detect a *missing* entry.
  Library-grade edge only; no test obligation beyond noting it.
- **F-c (harness honesty):** operator/holder secrets derive from public
  strings (`exit_l1_signet_e2e.rs:390–402`, rotation preimages `:571`), so
  "keys destroyed" (`:655–661`, incl. the no-op `let _ = op_secrets;` at
  `:660`) cannot mean unrecomputable — anyone can re-derive them from source.
  Proportionate for faucet-funded ephemeral signet with no real value at
  risk, but the evidence log line (`:662–667`) overstates erasure (§6, J4).
- **F-d (test-only parsing):** `json_num_sats` rounds via `f64`
  (`:193–201`) and the payout equality check (`:710–714`) compares against
  the serializer's own payout — adequate at 0.001 BTC scale, not a production
  parser and not presented as one.
- **F-e (coverage shape):** double-rotation L1 legs run against the in-memory
  `L1Harness` UTXO model (`rotation_binding.rs:434–439`), not a real chain;
  the signet e2e covers the real-chain path once. Combined coverage is
  adequate for this PR's scope; a real-chain *replay-after-rotation* probe on
  signet would strengthen it but is not required (§6, J1 runs what exists).

---

## 3. Test classification — attack test vs happy path vs invalid input

Per the checklist (§4A), a test counts as an attack test only if it attempts
the canonical attack and asserts the code rejects it. Feeding invalid inputs
without an attacker goal does not count.

**`rotation_binding.rs` (always-on; runs in the default suite):**

| Test (line) | Canonical attack / failure exercised | Class |
|---|---|---|
| `rotation_moves_the_one_live_binding_and_mints_a_fresh_exit` (`:63`) | Happy-path rotation; then stale-binding *proof replay* (old-pair proof vs new root, `:123–127`) and double-bind attempts (`:132–144`) | Happy path + 2 refusal probes |
| `exit_against_old_vault_refused_after_rotation_new_vault_works` (`:152`) | **Stale-exit replay:** rotated-away holder exits against old vault — refused at import (`:173–181`), at mining/UTXO (`:190–194`); second exit under either pair refused (`:200–201`); new-pair import replay refused (`:209–212`) | **Attack test** |
| `rotate_a_spent_note_is_refused_and_moves_nothing` (`:222`) | **Spent-note resurrection:** rotate a note already exit-spent → `DoubleClaim`, root unchanged (`:233–252`) | **Attack test** |
| `rotate_without_the_old_holders_authority_is_refused` (`:259`) | **Unauthorized rebinding (privilege escalation):** operator key, recipient-alone key, stranger key each refused `MissingHolderSig`, nothing moves (`:266–288`) | **Attack test** |
| `rotate_to_a_vault_the_holder_does_not_control_is_refused` (`:298`) | **Vault substitution:** attacker-named vault vs stated holder → `ScriptMismatch` (`:307–323`); degenerate operator-as-recipient vault refused (`:326–336`); wrong-old-vault/unknown-note confusion (`:340–360`) | **Attack test** (first leg; rest are confusion probes) |
| `rotate_twice_in_sequence_only_the_latest_binding_is_live` (`:371`) | **Stale-exit replay across two hops + rotate-back reuse:** exits vs vaults A/B refused, rotate-back onto retired/live vaults refused (`:412–418`), latest imports once (`:420–439`) | **Attack test** |

**`exit_l1_signet_e2e.rs` (opt-in, dormant by default `:312–315`):**

| Probe | Canonical attack / failure exercised | Class |
|---|---|---|
| DB-1 probe 1 (`:523–547`) | **Holder impersonation without rotation:** note recipient B attempts production exit → `BadHolderKey`; holder A pre-CLTV → `CltvNotMature` | **Attack probe** (dormant) |
| DB-1 probe 2 (`:637–653`) | **Former-holder exit after rotation:** non-current holder vs rotated vault → `BadHolderKey` | **Attack probe** (dormant) |
| Exit + import tail (`:682–740`) | Happy-path unilateral exit after operator death; **evidence replay:** second `import_scanned_exit` → `DoubleClaim` (`:736–739`) | Happy path + attack probe (dormant) |

**Assessment:** the PR satisfies the attack-test requirement at the library
layer with always-on tests. The signet attack probes are genuine but execute
only on an opt-in ~35-minute run that has no recorded execution (§5) — that
dormancy, not test quality, is the evidence gap.

---

## 4. SECURITY-CHECKLIST application

Checklist: `C:\Users\lucky\AI\muse-code-jobs\SECURITY-CHECKLIST.md` (A/B/C).
This change-set touches shielded-pool code, so A and all B items apply unless
marked N/A with reason. C is checked against the commit messages (the local
PR record; §header limitation).

**A. Attack tests — PASS (with dormancy caveat).** Always-on attack tests
exist for every new refusal (§3). The signet-level attack probes (DB-1 ×2,
import replay) are real attempts with asserted refusals but dormant without
`REQUIRE_EXIT_L1_SIGNET=1`; their non-execution is tracked as J1 (§6), not
scored as an A failure because the library-layer attacks run by default.

| # | Item | Verdict | Reason (one line) |
|---|---|---|---|
| B1 | Address balances, not coins (absolute CLTV) | PASS | No timelock added; rotation preserves the absolute-CLTV ladder (−1,008/step, `verify_rotation_outputs` `force_exit.rs:938–940`) |
| B2 | Destination address types (reject Exodus/witness/empty) | N/A | No Omni token-destination path in change set; vault destinations are P2WSH-only via `VaultOuterForm::P2wsh` (`force_exit.rs:241–244`), Taproot/covenant fail closed |
| B3 | Reorgs/rollbacks fail closed | N/A | No journaled/durable state added; registry+ledger remain in-memory as at base — rollback semantics unchanged, harness-layer concern outside this diff |
| B4 | Replay and single use | PASS | Spent-note rotation refused (`:1177–1182`), superseded vault never rebindable (`:1111–1113`, `:1224–1228`), import-once (`:1543–1546`); all attack-tested (§3) |
| B5 | Nullifiers/seeds bound to note | PASS | `derive_nullifier(note, vault)` pair-bound (`:557–563`); rotation mints a fresh preimage+nullifier pair (`:871–881`), old pair unimportable post-move |
| B6 | Anchors vs real tree/registry roots | PASS | Leaf replaced in place; old-pair proof vs new root refused — tested (`rotation_binding.rs:111–127`); `wallet_verify_binding` unchanged |
| B7 | Network binding | PASS | `network_tag` committed in every leaf incl. rotated leaf (`force_exit.rs:965`, `:1233–1238`); e2e runs a single-tag (0) custom signet — signet/testnet separation not exercised live, noted not failed |
| B8 | Untrusted counts capped before alloc | PASS | No untrusted parsing added; `MAX_BINDING_COUNT` enforced in `bind` (`:1101–1103`); `rotate` replaces in place (zero growth) |
| B9 | Crash consistency (record before broadcast) | PASS | Library scope: package minted before registry mutation (`:875–892`), checks-before-mutate (`:1177–1244`), refusals move nothing (tested roots); durable-write ordering is pre-existing harness scope, unchanged |
| B10 | Bounds, no overflow/wrap; literal boundaries | PASS | No new unchecked arithmetic (index/denom copied; ladder uses checked ops `:365–372`); rotation tests use literal `100_000` (`rotation_binding.rs:43`), not the constant under test |
| B11 | Exact script encodings, pinned preimage sizes | PASS | No new witness scripts; reuse of canonical `witness_script` (P2WSH `OP_0‖hash`, `EXIT_PREIMAGE_LEN=32` `:141`); test-local rotation witness follows NULLDUMMY/MINIMALIF (`exit_l1_signet_e2e.rs:290–297`) |
| B12 | Mutation check (deleting a check fails a test) | PASS (by inspection) | Delete spent check → `rotate_a_spent…` fails; delete holder equality (`:1203`) → `rotate_without…` fails; delete superseded-bind refusal (`:1111`) → `:136–140` fails; append-instead-of-replace → `leaf_count==1` fails. No mutation run executed (no cargo here — §5) |
| C | No audit claims in PR description | PASS | Commit messages describe tests and one suite-green attestation; no audit/red-team/"Low findings" language found in the local record (GitHub body itself unverified — header) |

No FAIL items. Test-only hardcoded RPC password (`exit_l1_signet_e2e.rs:83`)
is bound to a loopback-only ephemeral node (`-listen=0`, `127.0.0.1` allowlist,
`:352–354`) with a throwaway datadir — standard practice, not a finding.

---

## 5. CI state for pinned head `c90c10837f13` — what is/isn't verifiable

**Could not be verified locally (stated plainly):** whether any check ran,
passed, or is missing on the pinned head. The sandbox cannot reach github.com
(`git ls-remote` fails with `SEC_E_NO_CREDENTIALS`), `gh` was not used per
job guardrails, and no check-run records exist in the local refs. **No CI
conclusion — green or red — is confirmed by this pack.** Also unverifiable
here: compilation of the new test files (no `cargo` in sandbox), the
author-attested shielded-suite result (C8), the two `wallet_daemon`
socket-bind failures' pre-existing status, and any executed signet run.

**What the workflows at the pinned head would do** (read at `c90c10837f13`):

- **Rust Crates CI** (`.github/workflows/rust-crates.yml`): triggers on PRs to
  `main` touching `rust/**` — this PR qualifies. Runs
  `cargo test --manifest-path rust/Cargo.toml` (debug profile) on Ubuntu +
  Windows. This executes all 6 `rotation_binding` tests and compiles
  `exit_l1_signet_e2e`, which then **skips** (no `REQUIRE_EXIT_L1_SIGNET`).
  A green result here evidences the library half only.
- **Shielded Layer CI** (`.github/workflows/shielded-ci.yml`): no path filter;
  runs on every PR to `main` but exercises `contrib/mastercoin/poc-rs` + Python
  suites — files this PR does not touch. Its result says nothing about
  `rust/crates/mastercoin-shielded`.
- **Linux CI** (`.github/workflows/linux-ci.yml`): triggers on PR paths
  `src/**`/`test/**` — this PR qualifies via `test/**`. Its functional step
  invokes `test_runner.py` with an explicit test list and no `--extended`;
  even under `--extended`, `omni_forceexit_signet.py` SkipTests without
  `REQUIRE_EXIT_L1_SIGNET=1` (`omni_forceexit_signet.py:50–54`). The signet
  path **cannot** turn red or green in CI as wired.
- GUI/Guix/release workflows: path-gated away from `rust/**`+`test/**` as
  relevant here; no conclusion available locally in any case.

**Net:** by construction, CI can only ever evidence the rotation-binding
half of this PR. The signet half's evidence must come from a deliberate
opt-in run whose `EVIDENCE` log is attached to the PR record (§6, J1).
`git diff --check` is clean except the EOF blank line (§2, C12); the Python
driver AST-parses; `git merge-tree` onto current `main` is conflict-free.

---

## 6. Recommended verdict

**NEEDS-WORK** for PR #536 at pinned head
`c90c10837f13bab4f369785bc9f6295c940dcc08`. The code is sound and honestly
described (§2–§4); what is missing is executed evidence for the PR's headline
deliverable. `rust/`-class merge needs green CI + independent QA
(`AGENTS.md`); this pack is the QA half, and the two-verdict rule does not
apply (no consensus surface — `force_exit.rs:42–46`, parked at
`FORCE_EXIT_ACTIVATION_BLOCK` `:130`). Required follow-ups, each a
self-contained job:

- **J1 (required) — Execute the signet e2e once and attach the evidence.**
  On the rebased head (J2), run
  `OMNICORED=<built omnicored> REQUIRE_EXIT_L1_SIGNET=1 cargo test --release -p mastercoin-shielded --test exit_l1_signet_e2e -- --nocapture`
  to completion (~35 min, several thousand blocks) and post the full
  `EVIDENCE` output (faucet/deposit/rotation txids, both `db1_…=BadHolderKey`
  lines, `operators_killed=true`, `exit_mempool_accepted=true`, `import=ok`,
  `reconcile`, `DONE`) on PR #536. **Done when:** a complete log ending in
  `DONE` is attached; any failure is reported with its failing stage, not
  trimmed. *This is the single most important finding of this pack: as
  recorded, nobody can tell whether the signet path has ever run.*
- **J2 (required) — Rebase onto current `main`, tidy, re-verify.**
  Rebase `muse/20261219-1510-signet-e2e-517-fix` onto `origin/main`
  (151 commits ahead; merge-tree verified conflict-free, §1/§5; the #495
  serializer dependency is already on `main` unchanged). Remove the blank
  line at EOF (`exit_l1_signet_e2e.rs:757`). Re-run
  `cargo test --release -p mastercoin-shielded` (incl. the 6
  `rotation_binding` tests) on the rebased tree and confirm Rust Crates CI
  green on the new head; record the check names/conclusions on the PR.
  **Done when:** new head SHA posted with green Rust Crates CI; J1 then runs
  against that SHA.
- **J3 (minor, fold into J2) — Pin or document the preimage-hash expectation
  in `rotate`.** Either thread an `expected_new_preimage_hash` parameter
  through `BindingRegistry::rotate` (mirroring `expected_new_holder`), or
  state in the `rotate` doc comment that the hash leg is satisfied by
  construction in `plan_note_rotation` only (§2.1 F-a). **Done when:** one of
  the two is in the rebased diff with tests still green.
- **J4 (minor, fold into J2) — Correct the key-destruction log wording.**
  The signet harness derives secrets from public labels
  (`exit_l1_signet_e2e.rs:390–402`); soften the `operators_killed` evidence
  line (`:662–667`) to "key file deleted; in-memory copies zeroed (test
  secrets are deterministic and re-derivable — no value at risk on ephemeral
  signet)" and drop the no-op `let _ = op_secrets;` (`:660`). **Done when:**
  log text matches actual erasure strength.

With J1–J2 complete (J3–J4 folded in), this pack's verdict converts to
**PASS** without re-review of the logic: §2–§4 already establish cause,
scope, and attack coverage. PR #536 and its branch were not modified by
this job; this file is the only change on
`muse/20261219-1609-536-qa-pack`.
