# QA evidence pack — PR #535 (shielded turnstile reorg auto-resume, Design B; rebase of #411)

- **Verdict: HOLD — do not merge on this pack.** Three independent reasons,
  each sufficient: (1) **no build or test was executed** — this sandbox has
  no Rust toolchain, so every suite count below is `NOT RUN`, not green;
  (2) **defect D1** — the Design B halt does not survive a process restart,
  and restart is also the only recovery from a genuine halt, so the
  "paused until exact-match heal" guarantee fails open on restart;
  (3) **scope** — the branch merges the full #345 turnstile stack (7 extra
  commits) in addition to #411's Design B commit, and it no longer merges
  cleanly into current `main` (doc-only conflict). The rebase itself is
  faithful (§2) and the heal logic is sound as far as static review can
  establish (§3); the hold is on evidence and on D1/scope disposition, not
  on a rebase-fidelity failure.
- **Reviewer:** Muse lane (`muse-wonder-full-1.0`), independent QA pack;
  did not author PR #535, #411, #345, or any file they change. This file
  is the verdict of record for this job. Nothing was posted on PR #535.
- **Job:** `20261219-1716-muse-mastercoin-535-qa-pack` (replaces the
  failed `1647` pack attempt; no artifact of that attempt is used here —
  every result below was produced in this session).
- **Branch/workspace:** this pack is committed on
  `muse/20261219-1716-535-qa-pack`, stacked directly on the PR branch
  head. This file is the only change. PR #535's branch and code were not
  modified; no defect was fixed in this job, per instructions.

## Defects and blockers (stated plainly, up top)

### D1 — Design B halt is lost on restart; restart silently bypasses the heal check (fail-open)

`reorg_halted` and `pre_reorg_snapshot`
(`rust/crates/mastercoin-shielded/src/l1_bridge.rs:501-503`, initialised
`false`/`None` at `:544-545`) are **not persisted**: the state serializer
(`serialize_state_payload`, `:688-756`) writes `last_scanned_height`,
`block_hashes`, `minted_txids`, `pending_pegouts`, `inflight_pegouts`,
`reserve_credited`, `exits_dispatched`, `reserve_credits`, and
`pegouts_halted` — but neither Design B field — and
`load_state_from_path` (`:643-686`) therefore cannot restore them. There
is also **no operator command** that clears `reorg_halted`:
`clear-shortfall` (`src/bin/mastercoin-shielded-bridge.rs:118-164`) clears
only the per-asset `pegouts_halted` set. The only assignments are
`new()` → `false`, reorg detection → `true` (`:876-879`), and a passed
heal → `false` (`:1108`).

Consequence: after a genuine `Halt(diffs)` (ledger really changed), the
only way to resume peg-outs is to restart the bridge — and the restart
discards both the halt and the pre-reorg snapshot. The post-restart scan
re-detects the (already rolled-back) chain state, snapshots the
*post-rollback* ledger, and trivially "heals" against it. The
exact-match-against-pre-reorg-ledger guarantee is therefore in force
only within one process lifetime. Funds safety still holds — the amount
turnstile (`check_turnstile`, `:1188-1204`) blocks any payout above the
*current* credited reserve regardless — but the composition pause that
Design B exists to provide (e.g. same totals, different deposit set) is
silently dropped, with no log line recording the bypass.

Reproduction (code-level; **not executed** — no toolchain, §4): build a
state-file watcher, `credit_reserve` + `queue_pegout`, snapshot and set
`reorg_halted = true`, add a differing credit so `evaluate_heal()`
returns `Halt`, `save_state()`, then construct a fresh watcher via
`with_state_file` on the same path. Expected if the guarantee held:
`reorg_halted == true` and `queue_pegout` refused. Actual by
construction: `reorg_halted == false`, `pre_reorg_snapshot == None`,
`queue_pegout` judged only by the amount check.

Provenance: **inherited from #411, not introduced by the rebase.** #411's
Design B diff (1 file, +207) touches no serializer code either (§2); the
rebase preserves the behaviour faithfully. Recommended disposition
before merge (maintainer's call, not made here): persist
`reorg_halted` + `pre_reorg_snapshot` in the state envelope and add an
explicit operator resume path, or explicitly accept and document the
restart semantics in the PR description.

### D2 — Rebase-new heal behaviour has no test; no scan-level heal test exists

The one piece of genuinely new logic in the rebase — clearing transient
`pegouts_halted` entries inside `evaluate_heal` on a heal
(`l1_bridge.rs:1110-1127`, §2 delta 1) — is exercised by **no test**:
none of the six `reorg_heal_*` tests (`:3678-3757`) ever populates
`pegouts_halted` (verified by line scan; `pegouts_halted` appears in
tests only at `:3552-3618`, the #345 re-review tests). More broadly, no
test drives the heal end-to-end through `scan_and_mint_pegins` with a
mock chain: the heal tests call `evaluate_heal()` on hand-mutated
fields, and `reorg_heal_a_exact_match_auto_resumes` mutates nothing
between snapshot and check (identity case). The one mock-RPC test that
does drive reorg-out/reorg-back through the scanner
(`tests/bridge_durable_state_e2e.rs:175-200`) predates Design B
assertions and never checks `reorg_halted` or post-heal queueing; no
file under `tests/` mentions `reorg_halted` or `evaluate_heal`
(verified: zero matches). The heal path is therefore covered only at
unit level, and its newest branch not at all.

### S1 — Scope: merging #535 also merges #345 (must be acknowledged, not discovered later)

#411's branch (`origin/muse/20261217-1035-turnstile-reorg-autoresume`,
tip `a12bb9686b`) contains exactly two commits above its base: the
original turnstile (`c14fef1ea8`) and Design B (`a12bb9686b`). PR #535
contains **nine** commits above its base: the same original turnstile,
then **seven #345 commits** (reorg credit rollback, itemised
`reserve_credits` loader rules, strict ledger load, regression tests,
re-review fixes incl. the `clear-shortfall` CLI, doc correction,
independent regression tests), then Design B adapted onto that ledger.
None of the #345 stack is on `main` (`git cherry` reports all eight
pre-Design-B commits as `+`, i.e. no equivalent upstream). Reviewing
#535 as "the #411 rebase" understates the merge by ~2,470 insertions:
#411-over-base is +487/−13 in 6 files; #535-over-base is +2,955/−50 in
8 files. This may well be the right way to land Design B (its tests
need the #345 `credit_reserve` signature and ledger), but the merge
decision is a #345+#411 decision and the PR description should say so.

### M1 — Branch no longer merges cleanly into current `main` (doc-only, mechanical)

The PR base is `53b1130583` (merge of PR #460); fetched `origin/main`
is `704abf771a`, 8 commits ahead. `git merge-tree --write-tree
origin/main f4a9ff38ec` exits 1 with exactly one conflict:
`doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md` — the PR rewrites the
soundness table row while `main` (PR #347, `cd68df73de`) rewrote the
adjacent escrow row. No code conflicts; `rust/crates/mastercoin-shielded/`
has zero drift on `main` since the PR base. Per the repo lifecycle the
branch needs a rebase onto `origin/main` and re-verification before
merge; expect a trivial adjacent-row doc resolution. (Consequently the
`git diff origin/main..head` "deletions" in escrow/swap/`src/omnicore`
are main-side additions the branch predates, **not** PR changes; all
fidelity numbers below are taken against the PR's own merge-base.)

---

## 1. Pinned head, checkout, and build

| Item | Value |
|---|---|
| PR | #535, `muse/20261219-1512-turnstile-411-rebase` → `main` |
| Pinned head (exact) | `f4a9ff38ec00361b3473c8c1cc25e2c393027920` |
| Head subject | `shielded: turnstile reorg auto-resume on exact-match heal (Design B)` |
| Checkout state | Job branch `muse/20261219-1716-535-qa-pack` starts exactly at the pinned head: `git rev-parse HEAD` = `git rev-parse origin/muse/20261219-1512-turnstile-411-rebase` = `f4a9ff38ec…` (verified this session; working tree clean except pre-existing untracked dotfiles, untouched) |
| PR merge-base vs `main` | `53b113058359c8475429d6c1fd13649643166210` (merge of PR #460) |
| Fetched `origin/main` | `704abf771ac3b2dff118adabe42efa794727ff8e` (8 commits past the PR base; see M1) |
| Commits in PR | 9 (§2); every commit carries at least one DCO `Signed-off-by` (head carries two) |
| Diff (merge-base → head) | 8 files, **+2,955 / −50**, all under `rust/crates/mastercoin-shielded/` plus 2 lines in `doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md`. No `src/` (C++/consensus) file, no `Cargo.toml`/`Cargo.lock`, no CI file is touched |
| #411 branch | `origin/muse/20261217-1035-turnstile-reorg-autoresume`, tip `a12bb9686bb21e963b377f7bc9fa3b9b5a6c0741`, merge-base `9173494e5f…`, 2 commits |
| #345 branch | `origin/muse/20261215-0948-271-turnstile`, tip `8d70b36114…` (merge of PR #398 test branch), 8 commits + merge |

**Build: NOT RUN.** This sandbox has no Rust toolchain: `cargo` and
`rustc` are absent from `PATH`, `~/.cargo` and `~/.rustup` do not exist,
and a depth-4 search of the user profile found no `cargo.exe`. There is
no prebuilt `rust/target/`. Installing a toolchain would require a
network download this sandbox cannot perform. Verbatim:

```text
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded reorg_heal

cargo : The term 'cargo' is not recognized as the name of a cmdlet, function, script file, or operable program. Check
the spelling of the name, or if a path was included, verify that the path is correct and try again.
At line:2 char:1
+ cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-sh ...
+ ~~~~~
    + CategoryInfo          : ObjectNotFound: (cargo:String) [], CommandNotFoundException
    + FullyQualifiedErrorId : CommandNotFoundException
```

Because the diff touches only Rust + docs, no `omnicored` (C++) build is
needed to evaluate this PR; the missing evidence is exactly the Rust
build + suites, whose commands are listed in §4 for the host runner /
CI. Steps 1 and 3 of the job ("build", "run the turnstile tests") are
therefore discharged as: checkout pinned and verified; build/test
**blocked by environment**, with static verification (§2–§3) and every
runnable check (§4) performed instead. Any green counts must come from
the host build or CI on this exact head — they are not claimed here.

## 2. Rebase fidelity: #535 vs #411 (and the #345 stack it carries)

Method: pairwise `git patch-id --stable` per commit (stable patch hash
ignores line numbers), `git cherry` against `main`, full meta-diff of
the two non-matching patches, and `git diff --stat/--name-status`
against each branch's own merge-base.

### 2.1 Commit map

| # | PR #535 commit | Original | Patch-id result |
|---|---|---|---|
| 1 | `592ecd8bf0` fail-closed turnstile (#271) | `c14fef1ea8` (#411 & #345) | **match** `fa58509c…` = `fa58509c…` |
| 2 | `fcb8e77e90` count exits pre-broadcast (#345) | `6de7a0f2ba` (#345 only) | **match** `c6382e75…` |
| 3 | `372013a3df` parse `reserve_credits` (#345) | `465a94f822` (#345 only) | **match** `cf9d5195…` |
| 4 | `c5cff9c4b2` strict ledger load (#345) | `f3b43e8402` (#345 only) | **match** `76e68e50…` |
| 5 | `97f62eb8cc` regression tests 1–6 (#345) | `b4e8d9e6b1` (#345 only) | **match** `ad5fdc11…` |
| 6 | `9a7330a49d` re-review fixes (#345) | `42f7ee8728` (#345 only) | **differ** `8cb7f78c…` vs `a9d37bff…` — context-only, see below |
| 7 | `50be04e488` doc correction (#345) | `20d98c8354` (#345 only) | **match** `453d992f…` |
| 8 | `db336c3b28` independent regressions (#345) | `9268510d52` (#345/#398) | **match** `d735149c…` |
| 9 | `f4a9ff38ec` Design B auto-resume (**#411**) | `a12bb9686b` (#411) | **differ** `fe939f36…` vs `18cc4fc5…` — adaptations, §2.2 |

Commit 6 investigation: identical subject/body/author/date and
identical stat (3 files, +1,007/−90). A line-level meta-diff of the two
patches shows **zero** differing added/removed content lines (the only
`++`/`--` lines are the two file headers); all differences are hunk
offsets and context lines, e.g. the `--network` usage line that exists
on the newer base. Conclusion: clean rebase conflict-context shift, no
semantic delta.

### 2.2 Design B commit delta (#411 `a12bb9686b` → #535 `f4a9ff38ec`), itemised

Same file (`l1_bridge.rs` only), same author/date/subject; +207 → +226
lines. Every delta, nothing else differs beyond hunk offsets/context:

1. **New behaviour (+18 lines incl. comment, `l1_bridge.rs:1110-1127`):**
   on `Healed`, `evaluate_heal` additionally removes every
   `pegouts_halted` entry whose `exits_dispatched ≤ reserve_credited`.
   Necessary on the #345 ledger (the rollback can raise a sticky
   shortfall halt that would otherwise block the resumed queue forever),
   and conservative (a genuine shortfall, dispatched > reserve, stays
   halted; the amount turnstile still guards every payout). Sound on
   review; **untested** (D2).
2. **Test call-site adaptation (2 sites):** `credit_reserve(1, 20)` →
   `credit_reserve(1, "deposit-txid-20", 100, 20)` and
   `credit_reserve(1, 1)` → `credit_reserve(1, "rescan-extra-credit",
   101, 1)` — the #345 itemised-credit signature. No assertion changed.
3. **Cosmetic:** doc comment gains "(Design B)"; one trailing blank
   line before the final test's closing brace.
4. **Trailer:** second `Signed-off-by: Antony Vo` added by the rebase.

### 2.3 File-level fidelity

| File | #411 over its base | #535 over its base | Note |
|---|---|---|---|
| `doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md` | 2 lines | 2 lines (vs base) | same row-edit lineage |
| `…/mastercoin-shielded/src/l1_bridge.rs` | +484 | +2,014 | #345 ledger + Design B |
| `…/src/bin/mastercoin-shielded-bridge.rs` | — | 78 lines | #345 `clear-shortfall` CLI |
| `…/tests/adversarial_fuzz_harness.rs` | 4 lines | 4 lines | |
| `…/tests/bridge_durable_state_e2e.rs` | 2 lines | 114 lines | #345 re-credit assertions |
| `…/tests/native_btc_sbtc_bridge_e2e.rs` | 4 lines | 4 lines | |
| `…/tests/privacy_full_stack_e2e.rs` | 4 lines | 26 lines | #345 |
| `…/tests/reserve_turnstile_regressions.rs` | — | **763 (new file)** | #345/#398 independent regressions |

**Fidelity conclusion:** no silent drops — every #411 semantic change
is present (Design B structures, gates, and all six heal tests); no
silent additions *within* the ported commits beyond §2.2; the one
material addition is at branch level (the seven #345 commits, S1),
each of which is itself a faithful port (7/8 patch-id-identical, 1
context-only).

## 3. Exact-match heal path — static trace (reorg out → halt → reorg back → resume)

All references to `rust/crates/mastercoin-shielded/src/l1_bridge.rs` at
the pinned head. This is a code trace, **not** an executed run (§4);
each step was read, and the adversarial cases after the trace were
checked against the guarding code.

1. **Detection + snapshot before mutation.** `scan_and_mint_pegins_inner`
   (`:870`) compares `last_scanned_height` against the tip and the
   stored block hash (`:875`). On mismatch, *before* any rollback, it
   captures `pre_reorg_snapshot = capture_ledger_snapshot()` and sets
   `reorg_halted = true` (`:876-879`), guarded by `!reorg_halted` so a
   second reorg while halted keeps the *original* snapshot — a chain
   that later reorgs back to the original fork can still heal against
   it. An RPC error in the probe is treated as "no mismatch" here, but
   the walk-back loop below re-queries with `?` (`:887`), so an RPC
   failure aborts the scan with `Err` rather than proceeding un-halted.
2. **Rollback (reorg out).** `rollback_to_height` (`:800-815`) prunes
   `block_hashes` and itemised `reserve_credits` above the fork point,
   recomputes `reserve_credited`, and raises sticky shortfall halts via
   `update_shortfall_halts` (`:820-826`). It deliberately does **not**
   touch `minted_txids` (mint idempotence), `pending_pegouts`, or
   `exits_dispatched`. State is persisted (`:899-901`).
3. **While halted, both payout doors are shut.** `check_turnstile`
   rejects every new queue with the Design B pause error (`:1178-1180`),
   reached via both `queue_pegout` and `queue_pegout_at_epoch`;
   `flush_pegouts_for_epoch` returns `Ok(([], []))` leaving the queue
   untouched (`:1243-1251`), and `flush_pegouts` delegates to it
   (`:1430-1432`) — so pre-reorg queued exits, which bypass the queue
   check, cannot broadcast either. All paths take `&mut self`, so no
   concurrent caller can race a queue/flush between snapshot and heal.
4. **Rescan (reorg back).** Credits at/above `scan_from` are dropped
   (`:913-919`) so a half-scanned credit cannot survive; re-mined
   deposits are re-credited without re-minting (the #345 re-review
   behaviour), restoring `reserve_credited` totals.
5. **Heal evaluation.** Only if `reorg_detected && reorg_halted`
   (`:1082`) — a mid-scan `Err` skips evaluation and the halt persists
   (fail-closed). `evaluate_heal` (`:1102-1130`) runs the pure
   `heal_check` (`:416-433`): SHA-256 over `canonical_ledger_string`
   (`:395-410`) must match the snapshot's `integrity_sha256`, then
   `minted_txids` (symmetric difference), `reserve_credited`,
   `exits_dispatched` (per-asset, both directions), and
   `pending_pegouts` (entry-for-entry) must be exactly equal, else
   `Halt(diffs)` names every differing entry. Missing snapshot →
   `Halt` (`:1103-1104`). On `Healed`: halt clears, snapshot drops,
   transient shortfall halts clear (§2.2 item 1), state saves
   (`:1087`, best-effort).
6. **Resume.** With `reorg_halted == false`, queue/flush proceed under
   the ordinary amount turnstile; the surviving pre-reorg queue flushes
   normally. On `Halt`, the operator log line prints the diffs
   (`:1085`) and everything stays paused — with the D1 caveat that the
   pause survives only until a restart.

Adversarial checks against the trace:

- **Equal-total deposit swap** (txid A out, txid B in, same amount):
  `minted_txids` symmetric difference names both keys → `Halt`. ✓
- **Snapshot tampering:** digest mismatch → `Halt` before any
  comparison (`:418-420`); covered by `reorg_heal_e`. ✓ (In-memory
  snapshot; the digest guards corruption, not a hostile process.)
- **Same deposit re-mined at a different height:** heals — the snapshot
  compares aggregate `reserve_credited` + the mint set, not itemised
  `reserve_credits` heights. This matches the #345 intent
  (`deposit_mined_again_one_block_later_keeps_its_reserve`); post-heal
  credits carry the new heights consistently for future rollbacks.
  Reviewed and accepted as intended, recorded here for the maintainer.
- **In-flight batch during reorg:** `inflight_pegouts` is not in the
  snapshot, but in-flight exits are already counted in
  `exits_dispatched` before broadcast (#345), which *is* compared;
  scan and flush are serialised through `&mut self`, so no broadcast
  can interleave with the scan. No gap found.
- **Adaptation over-clearing (§2.2 item 1):** the clear predicate is
  `dispatched ≤ reserve`, ignoring pending. Worst case is a halt
  cleared while `dispatched + pending > reserve` — the flush path
  still re-checks whole exits against reserve before broadcast, so
  over-issue remains impossible; only the *pause* lifts early.
  Acceptable, but it is exactly the branch D2 asks a test for.
- **Consensus:** untouched — no `src/` change, no activation
  parameter, Rust workspace remains `std`-only (no `Cargo.toml` diff).

## 4. Checks and tests — what ran, what did not

### 4.1 Executed in this sandbox (this session)

| Check | Command | Outcome |
|---|---|---|
| Pinned head | `git rev-parse HEAD` vs `origin/muse/20261219-1512-turnstile-411-rebase` | **PASS** — both `f4a9ff38ec00361b3473c8c1cc25e2c393027920` |
| Shielded mirror parity | `python contrib/mastercoin/tools/check_shielded_mirror.py` | **PASS** — `OK: 12 mirrored shielded modules in byte-for-byte parity` (exit 0). `l1_bridge.rs` is not itself a mirrored module; this certifies the crate's mirrored set is undisturbed |
| Whitespace/conflict markers | `git diff --check 53b1130583..f4a9ff38ec` | **PASS** — no output, exit 0 |
| Rebase fidelity | `git patch-id --stable` per commit; meta-diffs; `git cherry` | **PASS with S1** — §2 |
| Mergeability probe | `git merge-tree --write-tree origin/main f4a9ff38ec` | **CONFLICT (doc only)** — exit 1, `HASH-ONLY-CRYPTO-RESILIENCE.md` (M1) |
| DCO | `Signed-off-by` scan of all 9 PR commits | **PASS** — ≥1 per commit |
| Build (`cargo`) | §1 | **NOT RUN** — no toolchain (verbatim error in §1) |

### 4.2 NOT RUN — turnstile and affected shielded suites (counts are test functions present, not results)

Every test below is recorded **NOT RUN (no Rust toolchain in sandbox)**.
No pass/fail is claimed for any of them; there is no failing output to
quote because nothing executed. Inventories were counted from
`#[test]` attributes at the pinned head.

| Suite | Test fns | Includes | Result |
|---|---|---|---|
| `src/l1_bridge.rs` unit tests (`turnstile_tests` et al.) | 35 | heal a–f: `reorg_heal_a_exact_match_auto_resumes`, `…_b_changed_credit_halts`, `…_c_deposit_not_remined_halts`, `…_d_payout_during_rescan_refused`, `…_f_flush_blocked_while_halted`, `…_e_corrupted_snapshot_halts`; 10 `rereview_*`; `turnstile_blocked_exits_stay_queued_across_restart` | **NOT RUN** |
| `tests/reserve_turnstile_regressions.rs` (#345/#398) | 23 | restart/reorg credit cases incl. `orphaned_deposit_loses_its_credit_after_restart_too`, `credit_from_a_half_scanned_block_does_not_survive_its_reorg`, `deposit_mined_again_*` — the reorg-out/reorg-back reserve behaviour under the heal | **NOT RUN** |
| `tests/bridge_durable_state_e2e.rs` | 3 | persisted-state reorg detection + re-credit without re-mint; tamper/truncation fail-closed | **NOT RUN** |
| `tests/bridge_min_conf_rescan.rs` | 6 | confirmation-depth rescan behaviour | **NOT RUN** |
| `tests/native_btc_sbtc_bridge_e2e.rs` (PR-touched) | 3 | BTC peg-in/peg-out bridge flow | **NOT RUN** |
| `tests/privacy_full_stack_e2e.rs` (PR-touched) | 3 | full-stack shielded flow | **NOT RUN** |
| `tests/adversarial_fuzz_harness.rs` (PR-touched) | 3 | adversarial bridge inputs | **NOT RUN** |
| Remaining `mastercoin-shielded` suites (15 files: `crypto_reference_kats`, `exit_l1`, `subaddress_e2e`, `network_timing_equalization`, …) | — | crate-wide regression safety | **NOT RUN** |
| Full Rust workspace; `contrib/mastercoin/poc-rs`; Python PoC; live regtest E2E; C++ `make check` / functional | — | per `AGENTS.md` build order | **NOT RUN** (C++/functional unaffected by diff, still unexecuted) |

Exact commands for the host runner / CI (from `AGENTS.md`; `--release`
matters for the pure-Rust crypto suites):

```sh
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded reorg_heal
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded --test reserve_turnstile_regressions
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded --test bridge_durable_state_e2e
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded --test bridge_min_conf_rescan
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded   # whole crate
cargo test --release --manifest-path rust/Cargo.toml                          # workspace
```

## 5. What remains unverified, and merge conditions

Unverified here: **all** compilation and test behaviour at the pinned
head (including whether the six heal tests pass as written, Windows vs
Linux path behaviour in the state-file tests, and the
`reorg_heal_f` dummy-RPC `connect` assertion under CI networking);
clippy/fmt gates if configured; live `omnicored` regtest behaviour
(no binary built); behaviour after the M1 rebase onto current `main`
(doc conflict resolution changes no code, but the rebased head still
needs its own green run). D1's reproduction is a code-level
construction, not an executed failing test.

For a PASS verdict from a future pack (or this pack's host-build
appendix), all of: (a) the §4.2 commands green on the exact head that
will merge, counts posted on the PR; (b) D1 fixed (persist halt +
snapshot, operator resume path) or explicitly accepted in writing by a
maintainer; (c) a test for the §2.2 `pegouts_halted`-clearing branch
and ideally one mock-RPC scan-level heal test (D2); (d) PR description
acknowledging the #345 scope (S1); (e) rebase onto `origin/main`
resolving M1, re-verified after rebase. Per `AGENTS.md`, this
`rust/`-only PR merges on green CI + independent QA; this pack is one
QA verdict and it is **HOLD** — a second lineage's verdict is still
required only if a maintainer classifies the turnstile as
cryptographic/consensus-adjacent under the two-verdict rule.

*Method note:* all git objects were already present locally (host
fetched beforehand); nothing was fetched, pushed, or posted from this
sandbox, `gh` was not used, and the PR branch was never checked out for
modification — the job branch only adds this file on top of the pinned
head. Scratch patch files used for the §2 meta-diffs were deleted
before commit.


