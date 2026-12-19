# QA evidence pack — PR #551 (#306 reorg-unwinds-rotation / re-binding)

- **Verdict: NEEDS-WORK (do not merge on this pack alone).** The modelled
  rollback logic is sound under line-by-line inspection (§4–§5) and no
  double-spend path was found in the code as written, but (1) **nothing was
  built or executed in this sandbox** — there is no cargo/rustc and no C++
  toolchain here, and the job guardrails forbid WSL and GitHub access (§3);
  (2) the PR **duplicates PR #539's `rotate`/`plan_note_rotation`** on a
  `main` base and states in its own commit that it "MUST be reconciled
  with #539 before either merges" (§2/D1); and (3) the canonical
  resurrect-a-spent-vault attack is only half-modelled (§5/G1). A PASS
  needs the host-runner cargo results in §7 plus a named #539/#551
  reconciliation. This is a `rust/`-class change (no `src/` touched), so
  under `AGENTS.md` it merges on green suites + independent QA once those
  exist; neither exists on this record yet.
- **Reviewer:** Muse lane, independent QA pack; did not author PR #551,
  PR #539, or any file they change. Nothing was posted on PR #551; this
  file is the verdict of record for this job. No code in PR #551 was
  modified or "fixed" here — defects are reported, per the job.
- **Job / branch:** job `20261219-1715-muse-mastercoin-551-qa-pack`,
  branch `muse/20261219-1715-551-qa-pack`, stacked directly on the PR
  head (this file is the only intended change).

---

## 0. Defects and blockers, plainly (read this first)

**D1 — BLOCKER: duplicate implementation of PR #539, reconciliation
undefined.** PR #551 (one commit, §1) adds `BindingRegistry::rotate`,
`superseded` bookkeeping and `plan_note_rotation`/`NoteRotation` as a
"minimal port" of PR #539 (`muse/20261219-1531-306-rotation-rebinding`,
head `2ef8289ad0` in fetched refs) plus the new journal. I diffed the
two `force_exit.rs` versions directly
(`git diff origin/muse/20261219-1531-306-rotation-rebinding HEAD --
rust/crates/mastercoin-shielded/src/force_exit.rs`): the `rotate` body
is semantically identical (same checks, same order, same in-place leaf
move; only comments were trimmed), and everything else in #551 is
additive (journal + errors). So there is no semantic fork *today* —
but both PRs cannot merge as-is: the second to land will conflict on
every shared hunk, and #539's own QA verdict is NEEDS-WORK (fetched
`doc/mastercoin/rereview/539-QA-PACK.md` on
`origin/muse/20261219-1605-539-qa-pack`, items C5/B3). #551 answers
#539's B3 (reorg) but inherits C5 unchanged (holder "authority" is
pubkey-identity presentation, `force_exit.rs:1162`, modelled as
elsewhere in this module — not re-litigated here). Reproduction:
`git merge-tree` / attempt to merge both heads onto `main`; or simply
read #551's commit body: "Must be reconciled with PR #539 before
either merges." Until a maintainer picks one base (recommendation in
§8), there is no mergeable head to approve.

**D2 — Title/scope mismatch.** The job titles PR #551
"`test(shielded)`: #306 reorg-unwinds-rotation adversarial tests", but
the pinned commit is `feat(shielded): reorg journal rollback for
rotation re-binding (#306)` and ships production code: a new public
journal type, three new public error variants, a new registry field
and two new public functions (§1). Review and verdict must be sized
as a feature, not a test-only change. (If the GitHub PR title differs
from the commit subject, re-read this item against it; the sandbox
has no GitHub access.)

**D3 — Minor: `rollback_force_exit` can truncate the journal on a
path its docs call a no-op refusal.** `force_exit.rs:1611-1624` calls
`journal.rollback_to(...)` first — which on success clones the
snapshot **and truncates** all checkpoints above the target
(`wal.rs:368-370`) — and only then runs `restored_registry.audit()?`.
If that audit ever returned `Err`, the function returns `Err` with
`registry`/`ledger` untouched but the journal already truncated,
contradicting "On any refusal … both are left exactly as they were"
(the journal is a third party to that promise). Today this is
unreachable through the public API (`audit` guards private-state
invariants and `journal_checkpoint` audits before recording,
`force_exit.rs:1601`), so it is a latent/doc defect, not an exploitable
one. Fix when convenient: audit a cloned snapshot before committing
the truncation, or document the exception. No test covers it.

Gaps G1–G5 (coverage, §5) are not code defects; they bound what the
tests prove. The largest is **G1: no test funds both vaults on the
surviving chain or rolls back only the exit (to the rotation height),
so "reorg resurrects a spent vault" is proved at the ledger-import
layer, not as a UTXO race.**

---

## 1. Pinned head and change set

| Item | Value |
|---|---|
| PR | #551, `muse/20261219-1611-306-reorg-rebinding` → `main` |
| Pinned head (exact, verified) | `86170a07c95cbed85a66391c15b7e919f9c3c227` — `git rev-parse HEAD` and `origin/muse/20261219-1611-306-reorg-rebinding` both resolve to it; this job's branch sits on it with no intermediate commits |
| Head subject | `feat(shielded): reorg journal rollback for rotation re-binding (#306)` |
| Parent / base | `39a1c6d1544f59f6279cd823ffbdcb9e48ab308b` (merge of PR #541); also the merge-base with fetched `origin/main` |
| Commits in PR | 1, DCO `Signed-off-by: Antony Vo <…>` present |
| True PR diff (`HEAD~1..HEAD`) | 4 files, **+828 / −1** (below). A naive `origin/main..HEAD` diff shows unrelated deletions because fetched `main` and this base have diverged in the local clone; `HEAD~1..HEAD` is the PR. |

Files:

- `rust/crates/mastercoin-shielded/src/wal.rs` (+148): new
  `ReorgJournal<S>` — height+hash-indexed snapshot vec, horizon
  pruning, `JournalError::{ReorgTooDeep, OutOfOrderHeight,
  NoCheckpoint, HashMismatch}`, `DEFAULT_JOURNAL_HORIZON_BLOCKS = 100`,
  plus one unit test (§6).
- `contrib/mastercoin/poc-rs/src/wal.rs` (+148): byte-identical mirror
  (verified §3). Note: in `poc-rs` nothing outside `wal.rs`'s own test
  references `ReorgJournal` (searched); there it is currently dead
  weight carried for mirror parity — correct per the mirror rule, but
  reviewers should not read its presence as poc-side adoption.
- `rust/crates/mastercoin-shielded/src/force_exit.rs` (+261/−1):
  `ForceExitError::{ReorgTooDeep, JournalOutOfOrder,
  ReorgHashMismatch}` + `From<JournalError>`; `BindingRegistry::
  rotate` + `superseded` field/accessors + superseded guards in
  `bind`/`audit`; `plan_note_rotation`/`NoteRotation`;
  `ForceExitJournal` alias + `journal_checkpoint` /
  `rollback_force_exit`; module docs.
- `rust/crates/mastercoin-shielded/tests/rotation_reorg.rs` (new,
  272 lines, 3 tests): §5.

Not touched: any `src/` file (C++ L1, consensus, `omnicored` —
`git show HEAD --stat` confirms), any `Cargo.toml`/`Cargo.lock`
(zero new dependencies, std-only preserved), CI workflows, and every
activation parameter: `FORCE_EXIT_ACTIVATION_BLOCK` remains
`i32::MAX` (`force_exit.rs:119`, asserted at `:1796`), mirroring
`NEVER_ACTIVATED_BLOCK` in `src/omnicore/rules.h:15`. `AGENTS.md`
rule 1 (consensus compatibility on `main`) is satisfied trivially:
there is no consensus surface in this diff.

## 2. Relationship to PR #539 (the reconciliation D1 needs)

#539 introduced rotation re-binding (`rotate` replaces the live leaf
in place; the old pair is kept only in `superseded`). Its QA pack
(fetched ref above) returned NEEDS-WORK with B3: the claimed reorg
behaviour — "exits fail closed, rebuild from the surviving tip" —
had neither a test nor a defined rebuild procedure. #551 is the
follow-on that defines the procedure: journal `(BindingRegistry,
ExitLedger)` snapshots per block and restore atomically on reorg,
or refuse explicitly past the horizon. On the merits that is the
right shape (§4). The problem is purely mechanical: #551 re-ports
#539's code instead of stacking on it, so the repo now has two
copies of the same feature under review. Options for the maintainer
are in §8; this pack does not pick one, because picking changes
which head the run-evidence in §7 must be produced for.

One more inherited caveat, stated so it is on #551's face too:
`rotate`'s holder check (`force_exit.rs:1162`) compares pubkeys; it
is the module's documented identity-possession model (same as
`SpendAttempt`/`QuorumCheckpoint`), not signature authentication.
Production wiring must substitute real signature verification, as
the module docs already say for checkpoints (`force_exit.rs:1255-1258`).

## 3. Build result — NOT BUILT HERE (verbatim)

The task asked for `omnicored` + test binaries via the linux-ci
guest if the host tree is unsuitable. The host tree is unsuitable
and the guest is unreachable from this sandbox: the router
guardrails forbid starting WSL and forbid reaching github.com /
using `gh`, and no `host_build` block was supplied with this job.
What was actually observed:

```text
$ cargo --version; rustc --version
cargo : The term 'cargo' is not recognized as the name of a cmdlet, function, script file, or operable program…
rustc : The term 'rustc' is not recognized …
$ Test-Path $env:USERPROFILE\.cargo\bin\cargo.exe  → False;  where.exe cargo → "INFO: Could not find files…"
$ Test-Path src/omnicored.exe, src/test/test_omnicore.exe, test/config.ini  → False, False, False
$ Get-Command gcc,g++,cl,make  → (none found)
```

Consequences, stated plainly:

- **No Rust test in §5–§6 was executed for this pack.** Every
  pass/fail statement about `rotation_reorg.rs`, the `wal.rs` unit
  test, and the affected shielded/force-exit suites is a code-reading
  prediction (§4–§6 give the trace), labelled UNVERIFIED in §6.
- **No C++ build was attempted or needed for correctness of the
  diff** (no `src/` change), but `make check` / functional suites
  are likewise UNVERIFIED here; the linux-ci workflow
  (`.github/workflows/linux-ci.yml`) does not even trigger on
  `rust/**`-only PRs, so a green linux-ci run would prove nothing
  about this PR. The workflows that do cover it are
  `.github/workflows/rust-crates.yml` (`cargo test
  --manifest-path rust/Cargo.toml` on ubuntu/windows/macos +
  poc-rs release tests) and `.github/workflows/shielded-ci.yml`
  (poc-rs release tests + Python suites). Their results for the
  pinned head could not be inspected from here.
- Compile-level risks a reader cannot fully exclude (unused-import
  or dead-code warnings-as-errors, a typo in test-only paths) remain
  open until §7 is run. I specifically re-checked the obvious ones
  by eye: all symbols used by `rotation_reorg.rs`
  (`plan_direct_pegin`, `assert_pegin_mints_exit_alongside`,
  `plan_note_rotation`, `journal_checkpoint`, `rollback_force_exit`,
  `ForceExitJournal`, `ConfirmedExitEvidence::from_l1_observation`,
  `L1Harness::{fund_vault, mine_unilateral_exit}`, `EXIT_MARKER`)
  exist with matching signatures in `force_exit.rs` at the pinned
  head, and `ReorgJournal` is exported from `crate::wal`.

Checks that *were* run in this sandbox, with outcomes:

| # | Check | Outcome (observed) |
|---|---|---|
| 1 | Head pin: `git rev-parse HEAD` = `origin/muse/20261219-1611-306-reorg-rebinding` = `86170a07c9…` | PASS |
| 2 | `python contrib/mastercoin/tools/check_shielded_mirror.py` | PASS — `OK: 12 mirrored shielded modules in byte-for-byte parity` |
| 3 | Same, `--json` | PASS — `ok: true`, `wal.rs` in checked set, no drift/missing/unregistered |
| 4 | `fc.exe /b` + SHA256 of the two `wal.rs` copies | PASS — identical, hash `DB2238F4…A3D3B` both sides |
| 5 | `git diff --check HEAD~1..HEAD` | PASS (exit 0, no whitespace errors) |
| 6 | DCO on PR commit | PASS — `Signed-off-by` present |
| 7 | Activation untouched (`FORCE_EXIT_ACTIVATION_BLOCK`, `rules.h`) | PASS (§1) |
| 8 | `python -m unittest discover -s contrib/mastercoin/tools/tests` (101 tests) | 100 pass / 2 skipped / **1 error, environmental**: `test_shielded_mirror.py::test_symlinked_copy_fails` → `OSError: [WinError 1314] A required privilege is not held` on `symlink_to` (Windows sandbox cannot create symlinks; unrelated to #551, and check #2 covers the mirror directly) |
| 9 | `cargo test …` (any target) | **NOT RUN — no toolchain (above)** |
| 10 | C++ build / `make check` / functional tests | **NOT RUN — no toolchain, no built binaries** |

## 4. Mechanism review — does the code enforce the claimed rule?

Claim (commit + `force_exit.rs:99-107`): every re-bind and spent
mark lives only in the `(BindingRegistry, ExitLedger)` snapshot
journaled at its block height; a reorg restores both atomically
from the surviving checkpoint, or is refused with state untouched.

Traced at the pinned head; each link holds as written:

1. **Snapshot is complete for the two state machines it names.**
   `BindingRegistry` is `Clone` with all state in five private
   fields (`leaves`, `by_vault`, `by_note`, `bindings`,
   `superseded`, + `network_tag`; `force_exit.rs:975-995`), so a
   clone captures the live binding, both indexes, the derivable
   root, and the superseded ban. `ExitLedger` is likewise fully
   captured (`spent_nullifiers`, `spent_notes`, `first_spent_by`;
   `:1452-1462`). There is no hidden global/static spent or binding
   state in the module (searched; all mutation goes through
   `bind`/`rotate`/`mark_spent`).
2. **Restore is atomic across the pair.**
   `rollback_force_exit` (`:1611-1624`) obtains the cloned pair
   from the journal and assigns both or (on journal refusal)
   neither — modulo D3's audit-after-truncate quirk, which cannot
   split registry from ledger. Restoring only one half is exactly
   the double-right / burned-note failure the module comment at
   `:1577-1585` describes, and the code structure prevents it.
3. **Refusals are explicit and non-mutating at the journal layer.**
   `ReorgJournal::rollback_to` (`wal.rs:348-371`) checks, in order:
   empty → `NoCheckpoint`; target above tip → `OutOfOrderHeight`;
   depth `tip − height > horizon` → `ReorgTooDeep`; no checkpoint
   at that exact height → `ReorgTooDeep`; hash mismatch →
   `HashMismatch`. Only after all pass does it clone + truncate.
   `record` (`:326-341`) requires strictly increasing heights and
   prunes `< height − horizon`, which is consistent with the
   rollback bound (a target at exactly `tip − horizon` is retained
   and allowed; the `wal.rs` unit test exercises this boundary).
   Error mapping to `ForceExitError` (`force_exit.rs:183-193`) is
   total over `JournalError`'s four variants.
4. **Post-rollback, the pre-rotation binding really governs.**
   After restore, `bound_note_for_vault(new_vault)` is `None`, so
   orphaned-fork evidence fails in `import_confirmed_exit` at the
   first check (`:1531-1533` → `BindingMismatch`) before any spent
   marking; `bound_note_for_vault(old_vault)` resolves again and
   the pair-derived nullifier check (`:1534`) admits exactly the
   pre-rotation exit. Per-note spent exclusion (`mark_spent`,
   `:1490-1494`; harness pre-check `:1703-1707`) then refuses any
   second claim under either vault. `bind` also refuses superseded
   vaults (`:1104-1106`), and rollback restores `superseded` with
   everything else, so the ban lifts exactly when the rotation
   itself is unwound — the behaviour test (b) asserts.
5. **What the journal does *not* capture (scope limit, not a bug
   in the pair logic).** Wallet-side acceptance state is outside
   the snapshot: `wallet_verify_binding`/`accept_note`
   (`:1284-1384`) are stateless functions over a caller-supplied
   `QuorumCheckpoint` + `expected_epoch`. A checkpoint anchored on
   the orphaned fork (committing to the rotated root) still
   verifies cryptographically after rollback if a caller retained
   its payload and keeps presenting it; the journal gives that
   caller no revocation. In a real deployment the anchor tx is on
   the orphaned fork and an L1 rescan drops it — but that rescan
   discipline is caller-side and untested here (G2/G4). The module
   doc phrase "every … accepted root … rolls back" (`:99-105`)
   overstates this: the *registry's* root rolls back; *acceptance*
   of an anchored root is not journaled state. Worth a doc trim
   during reconciliation.

## 5. Adversarial assessment of the three new tests

All in `rust/crates/mastercoin-shielded/tests/rotation_reorg.rs`.
Heights: funding 800_000, checkpoints `H_PRE` 826_300, `H_ROT`
826_310, `H_EXIT` 826_320 (above both CLTVs, so exits can mine at
checkpoint heights). Direct answers to the job's three questions
first, then the per-test trace and gaps.

**Q1 — Does a test actually unwind a rotation on reorg and prove
the pre-reorg binding governs? YES, within the model.** Tests (a)
and (b) checkpoint pre-rotation state, rotate for real through
`plan_note_rotation` (registry leaf moves, old vault superseded),
then `rollback_force_exit` to `H_PRE` and assert root, live bound
vault, `superseded` emptiness and `audit()` all return to the
pre-rotation values — and, decisively, that the *original* exit
package then mines successfully against the restored vault. That
last step is what separates "state looks restored" from "the
pre-reorg binding governs", and it is present in both tests.

**Q2 — Is a double-exit attempt after a reorg refused? YES, at
two layers.** In (a): replaying the orphaned exit's evidence into
the restored ledger → `BindingMismatch`; mining the original
package twice → second is `DoubleClaim`; importing its evidence
after the harness already recorded it → `DoubleClaim`; importing
the orphan evidence after the restored exit → `BindingMismatch`.
In (b): second mine of the restored package → `DoubleClaim`. No
path in either test yields two successful exits for the note.

**Q3 — Is the canonical attack (reorg resurrects a spent vault)
tried, or only happy paths? HALF.** These are genuinely
adversarial tests, not happy paths: they spend on the doomed fork
first and then try to spend again. But the resurrection is modelled
by *constructing a fresh `L1Harness` and funding only the old
vault* — the Bitcoin UTXO set never actually resurrects anything,
and the rotated package's failure on the surviving chain is
`BackingSpent` because the harness simply never funded the rotated
vault (test (a) line 143-146, (b) line 202-205). The stronger
form — both vaults live UTXOs on the surviving chain, attacker
races both exit packages — is refused by the code (§4 link 4:
registry admits one bound pair; ledger admits one spend per note)
but **no test sets that state up**. See G1.

Per-test detail:

- **(a) `reorg_unwinding_rotation_and_exit_leaves_no_double_spendable_right`
  (lines 87-166).** Strongest of the three. Checkpoints at all
  three heights, exit genuinely imported on the orphan fork
  (`Ok(true)`, note spent), rollback, then four distinct refusal
  assertions plus exactly-one-success. One modelling split to note:
  after rollback the test clones `f.ledger` into a *separate*
  harness ledger (`surviving.ledger = f.ledger.clone()`) and
  asserts the final `DoubleClaim`/`BindingMismatch` imports against
  that clone, while `f.ledger` itself is left unspent. Production
  has one ledger; the test proves the property on a faithful clone
  of the rolled-back state, which is adequate but worth knowing
  when reading "exactly one exit in total" — it holds per-ledger,
  and the two ledgers in the test are never merged.
- **(b) `reorg_unwinding_rotation_before_exit_restores_pre_rotation_vault`
  (lines 175-211).** Pins the #539 stuck-position failure: without
  rollback the superseded ban would strand the note; with it, the
  restored vault exits exactly once. Asserts `superseded` empty and
  `bound_note_for_vault(new_vault) = None` — the two facts a
  partial-restore bug would most likely miss.
- **(c) `reorg_beyond_journal_horizon_is_refused_and_changes_nothing`
  (lines 217-272).** Horizon 10, span 100. Covers five refusals:
  too-deep, uncheckpointed height, above-tip, wrong surviving hash,
  and out-of-order re-checkpoint — each followed by state-untouched
  assertions (root, binding, unspent, tip). This is the
  fail-closed half of the contract and it is properly tested at
  this layer.

**Gaps (state as gaps; none is a found defect):**

- **G1 (largest).** No both-vaults-funded race (Q3 above), and no
  *partial* rollback: every test rolls back to `H_PRE`. The mirror
  case — rotation on the surviving chain, only the exit block
  orphaned (rollback to `H_ROT`) — is untested: there the rotated
  vault is the resurrected spent vault, re-exit against it must
  succeed exactly once, and the old-vault package must stay dead.
  The snapshot mechanism obviously supports it, but "obviously" is
  what the missing test would replace.
- **G2. Journal discipline is opt-in and unenforced.** Nothing
  forces a caller to `journal_checkpoint` per block or to roll back
  before importing from a new fork; an unjournaled `rotate`/
  `import_confirmed_exit` simply cannot be undone, silently. No
  production caller exists yet (the journal is exercised only by
  these tests), there is no `omnicored` block-disconnect wiring,
  and `ReorgJournal` is an in-memory `Vec` despite living in
  `wal.rs` next to the durable WAL — a crash loses the horizon.
  Acceptable for a library slice, but the PR's protection is
  exactly as strong as future caller discipline. No test covers
  restart/replay or record-after-rollback (new fork re-using
  heights above the truncated tip with different hashes — allowed
  by `record`, untested end-to-end), double rollback, or
  re-rotation after rollback.
- **G3. Single-note world.** All fixtures bind one note. Multi-note
  isolation — rollback must not unspend a second note whose exit
  confirmed *before* the fork point, nor restore a binding another
  note rotated in the surviving segment — follows from whole-state
  snapshots but is untested.
- **G4. Anchored-root acceptance not exercised.** No test anchors
  the rotated root (`anchor_binding_root`/`quorum_checkpoint`),
  accepts a note against it, reorgs, and shows acceptance now
  failing (or being the caller's problem, §4 link 5). The binding
  *proof* layer (`prove`/`wallet_verify_binding`) is untouched by
  these tests.
- **G5. No real-chain evidence.** No regtest/`omnicored` reorg, no
  `invalidateblock`, no L1 serialization of rotation/exit txs, no
  fee/CLTV interaction with reorg depth (e.g. rotation's
  `ROTATION_CONFIRMATIONS = 6` vs horizon 100 is asserted nowhere).
  This matches the PR's library scope; it bounds the claim to
  "the derived-state machine rolls back correctly *when driven
  correctly*".

## 6. Test inventory — predicted outcomes (NONE executed here)

Every row is UNVERIFIED (§3). "Predicted" = traced line-by-line
against the implementation at the pinned head; it is not a result.
Any failing output would have been quoted verbatim; there is none
to quote because no test ran. Failing-check output that *was*
produced in this sandbox is quoted in §3 check #8 (environmental).

**New in this PR:**

| Test | Location | Predicted |
|---|---|---|
| `reorg_unwinding_rotation_and_exit_leaves_no_double_spendable_right` | `tests/rotation_reorg.rs:87` | pass — §5 trace; every asserted `Err` matches the first refusing check on its path (§4 link 4) |
| `reorg_unwinding_rotation_before_exit_restores_pre_rotation_vault` | `tests/rotation_reorg.rs:175` | pass — same restore path, subset of (a)'s assertions |
| `reorg_beyond_journal_horizon_is_refused_and_changes_nothing` | `tests/rotation_reorg.rs:217` | pass — each refusal matches `rollback_to`'s check order (`wal.rs:353-367`); note the "uncheckpointed height" case returns `ReorgTooDeep` via the `.ok_or` at `wal.rs:364`, as asserted |
| `test_reorg_journal_rollback_horizon_and_refusals` | `src/wal.rs:450` (×2 mirrored copies) | pass — includes the exact-horizon boundary (`rollback_to(100)` at depth 10 = horizon → `Ok`) and post-prune refusal |

**Affected existing suites (regression surface):** the diff is
additive to `force_exit.rs` except for the new `superseded` field
(initialised empty in `new`; `#[derive(Default)]` still valid) and
two new refusal branches in `bind`/`audit` that only fire when
`superseded` is non-empty — impossible without calling the new
`rotate`. Existing force-exit unit tests (7 `#[test]` in
`force_exit.rs`, e.g. `e2e_exit_with_all_operators_absent`) and the
shielded integration suites that exercise this module
(`tests/exit_l1.rs`, `tests/qa_findings_fix.rs`,
`tests/qa_round2_fix.rs`, `tests/pool_and_wallet_e2e.rs`, …) are
therefore predicted unchanged — but prediction is not evidence:
a compile break anywhere in the crate would fail all of them at
once, which is precisely what §7 must exclude. `wal.rs`'s two
pre-existing tests (WAL replay, MSC1 codec) are untouched by the
appended journal code.

## 7. What the host runner must run (exact commands)

On the pinned head `86170a07c95cbed85a66391c15b7e919f9c3c227`
(order per `AGENTS.md`; `--release` so the pure-Rust crypto runs
in seconds):

```sh
git checkout 86170a07c95cbed85a66391c15b7e919f9c3c227
# New + affected, targeted first:
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded --test rotation_reorg
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded test_reorg_journal
# Whole affected crate, then workspace, then mirrored poc-rs:
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded
cargo test --release --manifest-path rust/Cargo.toml
cargo build  --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml
cargo test   --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml
python3 contrib/mastercoin/tools/check_shielded_mirror.py
```

Attach per-test pass/fail counts (and any failing output verbatim)
to PR #551. A C++ build (`./autogen.sh && ./configure … && make
check`) is *not* evidence for or against this PR (no `src/`
change); run it only as a general tree-health check on the
stacked branch, and don't let its absence block this verdict
either way.

## 8. Recommended verdict and follow-ups

**NEEDS-WORK — do not merge PR #551 yet.** The design and the
modelled tests are right; the record is incomplete. To flip this
to PASS, in order:

1. **F1 (run evidence).** Host/CI results for §7 on the exact
   pinned head (or its reconciled successor), posted on the PR
   with suite counts.
2. **F2 (#539 reconciliation, D1).** Pick one: (i) land #539 first
   (after its own NEEDS-WORK items) and rebase #551 to contain
   only the journal delta + `rotation_reorg.rs`; (ii) land #551 as
   the superseding branch and close #539 in its favour, carrying
   over #539's fuller `rotate` docs and its
   `rotation_binding.rs` tests (which #551 does not include —
   dropping them would *lose* coverage); or (iii) a maintainer
   merges the two manually. (i) is cleanest. Either way the final
   head needs F1 re-run after reconciliation.
3. **F3 (gap tests, small).** Add the G1 mirror case (rollback to
   `H_ROT`: rotated vault resurrected, re-exit once, old package
   dead) and, if cheap, the both-vaults-funded race; consider G3
   multi-note isolation in the same file.
4. **F4 (minors, fold into reconciliation).** D3 audit ordering or
   doc fix; trim the "accepted root rolls back" phrasing (§4
   link 5); align the PR title with `feat(...)` scope (D2).

Not blockers for this slice, recorded so they aren't rediscovered:
journal persistence/production wiring (G2), anchored-root
revocation discipline (G4), real-chain reorg E2E (G5). They belong
to the production-wiring follow-ons, and the merge note for this
PR should say so explicitly rather than letting "reorg-safe"
stand unqualified.

**What remains unverified after this pack:** compilation of all
four changed files; execution of every test in §6; CI conclusions
for the pinned head; behaviour under a real Bitcoin reorg;
interaction with PR #539's final form. What *is* verified here:
the exact head and diff (§1), mirror parity, DCO, parked
activation (§3), the rollback mechanism and test traces by
line-by-line reading (§4–§5), and semantic identity of the ported
`rotate` with #539's (§0/D1).
