# QA evidence pack — PR #527 (ci: fix the OmniJ RPC test workflow failure on PR #489)

- **Recommended verdict:** **NEEDS-WORK** — the `rpc.cpp` change is small,
  consensus-neutral, and aimed at a real race that code reading confirms
  (see §3). But the PR's headline claim is not established by any evidence
  in hand: the OmniJ suite **never executed** on the pinned head (its CI job
  failed at Gradle plugin resolution, §5), PR #489's own CI artifact shows
  failures of a different kind than the ones this fix targets (§5), and the
  new unit test does not exercise the race the fix closes (§4). Do not merge
  on the current claim; the follow-ups in §8 are job-sized and keep the fix.
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA pack; did not
  author PR #527, PR #489, or any file they change. Nothing was posted on
  PR #527 or #489; this file is the verdict of record for this job. As
  instructed, this pack does **not** declare its own work QA-passed.
- **Job:** `20261219-1651-muse-mastercoin-527-qa-pack`.
- **Branch/workspace:** branch `muse/20261219-1651-muse-mastercoin-527-qa-pack`
  (from `origin/main` at `39a1c6d154`); this file is the only change. Docs
  only — PR #527, PR #489, and their branches were not modified.
- **Citation basis:** all `file:line` references are to the tree at the
  pinned PR #527 head `169b4cc399` unless a section says otherwise.

---

## 1. Pinned head and change set

| Item | Value |
|---|---|
| PR | [#527](https://github.com/mastercoin-MSC/mastercoin-core/pull/527) `muse/20261219-1339-489-omnij-ci-fix` → `main`, OPEN draft, 0 comments, 0 reviews |
| Pinned head (exact) | `169b4cc3991ec123055d1b8ba75d2fcb9e1fda51` (`omnicore: sync validation queue in omni_getactivations (#431)`, Antony Vo, 2026-12-19T11:31:32-05:00) |
| Parent | `84c0a7cb8ad75565300858bd21429c6908ea170b` — verbatim PR [#489](https://github.com/mastercoin-MSC/mastercoin-core/pull/489)'s head (`ci: add OmniJ RPC test workflow (issue #431)`) |
| Merge-base with `origin/main` | `ba4258bc23258e1c7a882ded966c46ccba868f83` (merge of PR #340) |
| PR base as recorded by GitHub | `53b113058359c8475429d6c1fd13649643166210` (merge of PR #460) |
| Fetched `origin/main` at QA time | `39a1c6d1544f59f6279cd823ffbdcb9e48ab308b` (merge of PR #541); 28 commits past the merge-base. Three-dot diff `origin/main...pr-527` is still exactly the 3 files below, and `omni_getactivations` is unchanged on current `main` (`src/omnicore/rpc.cpp:2930` there, no sync present) — clean to rebase, but CI ran against the old base (§6) |

Commits unique to PR #527 (2):

- `84c0a7cb8a` ci: add OmniJ RPC test workflow (issue #431) — inherited from PR #489
- `169b4cc399` omnicore: sync validation queue in omni_getactivations (#431) — the fix

Full change set (merge-base → pinned head), by area — 3 files, +165/−0:

| Area | File | Change |
|---|---|---|
| CI workflow | `.github/workflows/omnij-ci.yml` | New, +113: runs `test/pull-tester/omnicore-rpc-tests.sh` (Java OmniJ regTest suite) |
| RPC (node) | `src/omnicore/rpc.cpp` | +12 in `omni_getactivations`: sync validation queue, then re-check live activations under `cs_tally` before listing |
| Unit test | `src/omnicore/test/activation_tests.cpp` | +40: `pending_activation_completes_at_activation_block` |

Diff `84c0a7cb..pr-527` is only the `rpc.cpp` + test hunks (52 insertions);
the workflow file is byte-identical between PR #489 and PR #527. No
consensus parameters, activation heights, shielded/QSB code, wallet code,
or test harness scripts are touched. Quarantine respected: no EVM/Arbitrum,
no QSB mainnet activation, nothing for #38/#294/#306, and
`AUTHORITY_ROTATION_BLOCK` / parked-activation defaults are untouched.

## 2. Every substantive claim in the PR, checked

PR #527's body is thin (commit list + diffstat only); the substantive claims
live in its title, the two commit messages, and the workflow header the PR
inherits from #489. Each is checked against the pinned tree:

| # | Claim (source) | Verdict | Evidence |
|---|---|---|---|
| C1 | "fix the OmniJ RPC test workflow failure on PR #489" (title) | **Not supported** | §5: suite never ran on this head; #489's observed failures are untouched by the fix |
| C2 | Commits/files/diffstat as listed (body) | Supported | Matches `gh api pulls/527/files` and local diff exactly: 3 files, +165/−0 |
| C3 | Pending→completed happens in `CheckLiveActivations` from `BlockConnected` (fix commit) | Supported, refined | `src/omnicore/validationinterface.cpp:320` (in `BeginProcessTx`), called from `:427-433`; queue is async (`src/validationinterface.cpp:223-228`) |
| C4 | `omni_getactivations` could report pending after its block connected (fix commit) | Supported | Pre-fix handler read the lists with no queue sync; callback is enqueued, not inline (§3) |
| C5 | Sync + re-check before reading fixes the read (fix commit) | Supported for already-queued blocks | `src/omnicore/rpc.cpp:2977-2982`; lock order correct; residual micro-window + undisclosed shutdown side effect (§3) |
| C6 | "unit regression test covering completion at the activation block for features 8 and 9" (fix commit) | **Misleading as a regression test for this bug** | Test exists (`activation_tests.cpp:146-184`) but calls `CheckLiveActivations` directly; it never touches the RPC/sync path and passes with the fix reverted (§4) |
| C7 | JDK 21 rationale; separate workflow; own timeout/concurrency; deliberately red; nothing skipped/pinned/weakened (#489 body, workflow header `:9-19`) | Supported as configuration | `omnij-ci.yml:20-60`; OmniJ HEAD `74f8ac37` confirms JDK 11+ / `--release 11` / Gradle 8.14.4 / JDK17+21 module gates. But the stated red signature is wrong for CI (§5) |
| C8 | "No other workflow runs this suite" (workflow header `:5-7`) | Supported | Only `omnij-ci.yml` references `omnicore-rpc-tests.sh`; `linux-ci.yml` runs `make check` + Python `omni_*.py` |
| C9 | Workflow builds "exactly as linux-ci.yml" (#489 body) | Mostly | apt deps, `<cstdint>` guard, ccache, configure flags match `linux-ci.yml`; JDK setup, 180-min timeout (vs 150), and artifact upload are the stated additions |

## 3. The `rpc.cpp` fix — what code reading proves, and its edges

The race is real. Bitcoin-level block connection only *enqueues* Omni work:
`CMainSignals::BlockConnected` (`src/validationinterface.cpp:223-228`)
posts the callback to the validation-interface queue. When it runs,
`COmniValidationInterface::BlockConnected`
(`src/omnicore/validationinterface.cpp:427-433`) takes `cs_tally`, calls
`BeginProcessTx`, which calls `CheckLiveActivations(pindex->nHeight)`
(`:320`); only afterwards does it `chain.SetTip(pindex)` (`:435`).
`CheckLiveActivations` (`src/omnicore/activation.cpp:106-122`) is the sole
pending→completed mover on this path (plus the initial-load replay at
`src/omnicore/omnicore.cpp:1492`). Pre-fix `omni_getactivations` therefore
read stale lists whenever the RPC arrived after Bitcoin connected the
activation block but before the queued callback ran. C3/C4 hold.

The fix (`src/omnicore/rpc.cpp:2970-2982`, include at `:44`) is correctly
ordered:

- `SyncWithValidationInterfaceQueue()` (`src/validationinterface.cpp:163-170`,
  declared `LOCKS_EXCLUDED(cs_main)` at `src/validationinterface.h:59`)
  runs **before** `LOCK(cs_tally)`. This matters: the queued
  `BlockConnected` needs `cs_tally` (`:429`), so syncing under the lock
  would deadlock. The handler holds no `cs_main` at the sync point,
  satisfying the sync's assertion. Precedent: the
  `syncwithvalidationinterfacequeue` RPC (`src/rpc/blockchain.cpp:399`)
  uses the same primitive from an RPC thread.
- Under `cs_tally`, `CheckLiveActivations(GetHeight())` re-runs the mover.
  `GetHeight()` is the Omni chain tip (`src/omnicore/utilsbitcoin.cpp:31-34`
  → `LastBlockHeight()`, `src/omnicore/validationinterface.cpp:588-592`),
  which — after the sync drains already-queued callbacks — equals the last
  processed block height, matching the validation thread's
  `pindex->nHeight` semantics. Both paths serialize on `cs_tally`, and
  completion is idempotent (`PendingActivationCompleted` deletes by id
  then appends, `src/omnicore/activation.cpp:76-81`), so a double-run
  cannot duplicate or lose entries. Lock nesting `cs_tally → cs_chain`
  (via `GetHeight`) matches the validation thread's order
  (`SetTip` under `cs_tally`); no inversion was found.

Two edges the PR does not disclose:

1. **Residual micro-window.** A block whose `BlockConnected` is enqueued
   *after* the sync promise runs can still be unprocessed when the RPC
   reads the lists (sync-return → lock/read is not atomic with the queue).
   If that callback starts first, the RPC waits on `cs_tally` and then sees
   completed state at the new tip; if not, it returns the pre-block lists
   for a block connected moments earlier. Narrow and unavoidable without
   holding the lock across the sync (deadlock, above), but "fixed" should
   be read as "queued work drained", not "linearizable with tip".
2. **A read RPC that can shut the node down.** `CheckLiveActivations`
   aborts the node when `OMNICORE_VERSION < minClientVersion`
   (`src/omnicore/activation.cpp:114-119` → `MayAbortNode`,
   `src/omnicore/utilsbitcoin.cpp:56-63`: deletes `MP_persist`, then
   `AbortNode`). Pre-fix only the validation thread and initial load could
   trigger this; now any `omni_getactivations` call at/after such a
   feature's block can. The eventual outcome is the same (the next
   `BlockConnected` would abort anyway), but the trigger source and timing
   change, and a nominally read-only RPC now mutates global state
   (also fires `uiInterface.OmniStateChanged()`). Acceptable if deliberate;
   it is currently undocumented in the PR body. Minor related note:
   `GetHeight()` throws `std::logic_error` if the validation interface is
   uninitialized (`src/omnicore/utilsbitcoin.cpp:23-34`) — other RPCs
   already call `GetHeight()` the same way, so this adds no new exposure
   class.

Verdict on the code change itself: sound, minimal (+12/−0), no consensus
impact (`IsFeatureActivated`, `src/omnicore/rules.cpp:857`, derives
activation from consensus-parameter heights, not these lists; the lists
are RPC/UI reporting state rebuilt on restart). Keep it — with the claim
and test corrections in §8.

## 4. The new test — canonical failure actually exercised

`pending_activation_completes_at_activation_block`
(`src/omnicore/test/activation_tests.cpp:146-184`; suite registered via
`src/Makefile.omnitest.include:5`) seeds feature 8
(`FEATURE_TRADEALLPAIRS`, `src/omnicore/rules.h:37`) at height 112 and
feature 9 (`FEATURE_FEES`, `rules.h:39`) at 135, then asserts:
pending-before (167-169), completed-at (173-176), and no duplication on
re-check at +1 (179-181), clearing state at both ends (152, 183).

- **Canonical failure it does exercise:** the height-boundary state
  transition of `CheckLiveActivations` (strict `activationBlock >
  blockHeight` continue at `src/omnicore/activation.cpp:111-113`) plus
  idempotence. This is a legitimate boundary/state-machine test of a
  pre-existing function.
- **Canonical failure it does not exercise:** the bug being fixed —
  validation-queue lag between Bitcoin block connection and the
  `BlockConnected` callback reaching `omni_getactivations`. The test
  never calls `omni_getactivations`, `SyncWithValidationInterfaceQueue`,
  or `GetHeight()`; reverting the entire `rpc.cpp` hunk leaves this test
  untouched and passing. It is therefore not a regression test for the
  race (§3), and CI's green `build-and-test` on this head proves only
  that `CheckLiveActivations` behaves as it already did.
- It is not an attack test (no adversary-controlled input); that is fine
  for this bug class, but the needed coverage is a functional/RPC-level
  test that mines an activation block and immediately reads
  `omni_getactivations` without a test-side queue flush (§8, F4).

## 5. What CI actually shows — the headline claim fails on evidence

Two different recorded failures are being conflated under "the OmniJ
failure". Separating them is decisive for C1/C7:

**PR #489 head (`84c0a7cb`), run 50471326272 — suite ran, 3 failures, none
of them the claimed signature.** The job built the node, cloned OmniJ
(master, `74f8ac37fe0758d30060cdd5079f27211f68a5cb` — still upstream HEAD,
verified by shallow clone for this pack), and executed
`:omnij-rpc:regTest`. Parsing the uploaded artifact's JUnit XML
(323 tests, 3 failures, 37 skipped) gives:

- `SendToManySpec` ×2 — "8 receivers do not fit into an OP_RETURN output
  with `-datacarriersize=83`. Send at most 7 receivers…" (and the
  101-receiver case). This is the wallet builder's guard
  (`src/omnicore/rpctx.cpp:578-580`; default `MAX_OP_RETURN_RELAY = 83`,
  `src/script/standard.h:39`). `omnicore-rpc-tests.sh:37,40` starts the
  regtest node with no `-datacarriersize` override, and PR #527 does not
  touch the script. Unrelated to activations; untouched by this PR.
- `SendToOwnersTestPlanRawSpec` ×1 — "Sender does not have sufficient MSC
  for STO amount + transfer fee": a balance assertion reads `0.0` where
  `1.0` is expected (`assertBalance`, after `generateBlocks(1)`). The
  artifact alone cannot distinguish validation-queue lag on a
  balance read (the same bug class as §3, but on `omni_getbalance`-family
  RPCs this PR does **not** sync) from a funding/fee-rule rejection.
  Either way, this PR does not address it.
- Activation specs in the same artifact **pass**: `AllPairDExActivationSpec`
  16/16, `MetaDExFeesActivationSpec` 3/3, `GracePeriodSpec` 13/13,
  `OverOfferDeactivationSpec` 5/5.

So #489's "2 known failures around pending feature activations (32 tests,
2 failed, 8 skipped in the manual reproduction)" does not describe the
#489 CI run (323 tests, different failures, activation specs green). The
manual population is unreconciled in the PRs; a timing race can also pass
in one run and fail in another, which cuts both ways — but on the only
CI evidence available, the fix targets failures that did not occur while
the failures that did occur remain.

**PR #527 head (`169b4cc399`), run 50525281628 — suite never ran.** The
OmniJ job failed in 12 s of Gradle configuration: plugin
`org.ajoberstar.git-publish` version `6.0.0` (OmniJ `build.gradle:9`)
"was not found … could not resolve plugin artifact" from the Gradle
Central Plugin Repository. Zero OmniJ tests executed, so the
`rpc.cpp` fix was exercised by no OmniJ test on this head. The workflow
file is identical to #489's (§1) and the same OmniJ HEAD resolved fine
hours earlier in run 50471326272; the plugin POM resolves again now
(probed for this pack: portal returns 303 → Maven Central). Inference,
labelled as such: transient plugin-portal/network failure at
2026-12-19T18:45Z, not caused by this diff — but it also means a re-run
is required before anyone can claim the workflow failure is fixed. The
root exposure is structural: `omnicore-rpc-tests.sh:24-28` clones
unpinned OmniJ `master` every run, so upstream portal/build drift can
mask or mimic node failures (§8, F1–F2).

## 6. CI state for the pinned head, and verification limits

Recorded conclusions for `169b4cc399` (via GitHub API/logs; **local git
refs carry no CI state at all** — nothing below could be verified from
the clone alone):

| Check | Run | Conclusion |
|---|---|---|
| OmniJ RPC tests | [50525281628](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/50525281628) | FAILURE (plugin resolution, §5; no tests ran) |
| build-and-test | [50525281718](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/50525281718) | SUCCESS |
| build-and-test-qt | [50525281640](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/50525281640) | SUCCESS |
| shielded-tests | [50525281634](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/50525281634) | SUCCESS |

Caveats: (a) these runs tested the PR-base tree (`53b1130583`), not
current `main` (`39a1c6d154`, +28 commits from merge-base) — retest after
update-branch/rebase; (b) `build-and-test` SUCCESS implies the new unit
test compiled and passed under `make check` there (inferred from the
job's steps in `linux-ci.yml`, not locally executed); (c) branch
protection / required-check context could not be read from here, so
whether a red OmniJ job would block merge on `main` is unverified —
material, since merging this workflow makes its result a `main` signal.

**Targeted checks run for this pack (Mac, no suites):** clone + ref/merge-base
triangulation; full-diff read; code tracing of the queue, mover, tip, and
rewind paths at the pinned head; JUnit XML parse of the downloaded #489
artifact; shallow OmniJ clone reads (`build.gradle`, `settings.gradle`,
wrapper properties, STO/send-to-many specs); Gradle portal probe;
`gh` PR/check/run queries. **Not run:** `make check`, unit/functional
tests, the OmniJ Gradle suite, or any node build (per Mac seat rules).

## 7. Omni-pitfalls checklist

Scope = the 3-file diff at the pinned head. "Pre-existing" = the gap exists
in the touched subsystem but this PR neither introduces nor worsens it.

| Checklist item | Verdict | Reason |
|---|---|---|
| Balances belong to addresses not coins / absolute CLTV | N/A | No balances, coins, or CLTV logic in the diff; only global feature-list reporting |
| Mainnet destinations P2PKH or P2SH only | N/A | No destination or script construction touched |
| Reorg rollback completeness | **FAIL (pre-existing)** | `BlockDisconnected` (`src/omnicore/validationinterface.cpp:530-586`) never touches the activation vectors, and the incremental `RewindDBsState` path (`:175-199`) plus `SyncToTip` replay never clears them — only the full-wipe branch via `clear_all_state()` (`src/omnicore/omnicore.cpp:1396-1412`) rebuilds via `ProcessActivations` (`:1469-1492`). A completed entry therefore survives an incremental reorg below its activation height (RPC/UI reporting only; consensus uses `IsFeatureActivated` heights, `src/omnicore/rules.cpp:857`). Forward-only `CheckLiveActivations` (§3) cannot un-complete it. Not introduced by #527; fix separately (F7) |
| Replay binding | N/A | No transaction construction, signing, or relay path touched; listing output carries no spendable value |
| Nullifier–note binding | N/A | No shielded/note code touched (quarantine also respected) |
| Anchor checks | N/A | No Merkle/anchor verification in the diff |
| Network binding | PASS | Height comes from the node's own active-chain tip for its configured network (`GetHeight`, §3); no cross-network data is consumed |
| Capped counts before allocation | PASS | Vectors hold ≤1 pending entry per feature id (`DeletePendingActivation` before push, `src/omnicore/activation.cpp:88-98`) over a small fixed feature-id space; no wire-controlled count drives allocation. Sync allocates one promise |
| Crash consistency | PASS | Lists are memory-only globals (`src/omnicore/activation.cpp:51-53`), rebuilt deterministically on startup/wipe (§3); the mover writes no DB state, and forced-shutdown wipes `MP_persist` to force reparse (`src/omnicore/utilsbitcoin.cpp:58-60`) — no half-persisted activation state |
| Amount bounds | N/A | No amounts parsed or computed |
| Exact script push encodings | N/A | No script building/parsing touched |
| Mutation check | N/A (pass) | No serialization/deserialization or txid handling touched. The one new mutation — RPC-path completion/abort side effect — is analysed in §3 and tracked as F6, not a tx-mutation surface |

## 8. Recommended verdict and follow-up fixes

**Recommended verdict: NEEDS-WORK.** Not PASS: the title claim (C1) has no
supporting evidence and is contradicted on observed failures (§5), the
regression test does not cover the race (C6, §4), and CI predates current
`main` (§6). Not FAIL: the code change is minimal, correctly locked, and
consensus-neutral (§3), and the inherited workflow configuration is sound
(C7–C9) — the defect is in claims/evidence/coverage, not in the fix's
direction. Job-sized, self-contained follow-ups (in order):

- **F1 — Rebase + actually run the suite.** Update the PR branch onto
  current `main`, trigger the OmniJ workflow (`workflow_dispatch` or PR
  sync), and record executed test counts + every failing spec by name.
  Done when: a run on the rebased head reaches `:omnij-rpc:regTest`
  execution (Gradle plugin resolution passes) and its failures are
  enumerated in the PR body. No claim of "fixed" before this exists.
- **F2 — Make OmniJ runs reproducible.** Pin what `omnicore-rpc-tests.sh`
  clones (recorded OmniJ commit, e.g. `74f8ac37…`, checked out explicitly
  instead of floating `master` at `:24-28`) and/or retry Gradle plugin
  resolution, so portal drift cannot mask node results as in run
  50525281628. Owner call: the workflow header's "do not pin" targets
  skipping/weakening tests; pinning the revision under test is
  reproducibility, not weakening — confirm wording when landing.
- **F3 — Dispose of the datacarrier failures.** Either start the regtest
  node in `omnicore-rpc-tests.sh` with a raised `-datacarriersize`
  (regtest relay policy only; cf. `src/omnicore/rpctx.cpp:571-580`) so
  `SendToManySpec` 8/101-receiver cases can pass, or record them as
  owner-accepted known failures in the workflow header/PR body with
  counts. Done when: both cases pass in F1's run or are explicitly waived.
- **F4 — Add RPC-level regression coverage for the race.** Functional test
  (Python `omni_*.py` pattern): schedule/activate a feature, mine its
  activation block, immediately assert `omni_getactivations` shows it
  completed with **no** test-side `syncwithvalidationinterfacequeue`
  flush. Keep the unit test, but rename/re-scope its claim to the
  `CheckLiveActivations` boundary. Done when: the functional test fails
  with the `rpc.cpp` hunk reverted and passes with it.
- **F5 — Root-cause the STO balance failure.** From run 50471326272's
  `SendToOwnersTestPlanRawSpec` failure (§5): reproduce, then either sync
  the relevant tally/balance-reading RPCs like §3 (audit which reads lag)
  or fix the funding/fee cause if that is what it is. Done when: the spec
  passes repeatedly and the cause is stated with evidence. Do not fold
  this silently into #527's activation claim.
- **F6 — Rewrite the PR body to match reality.** Replace the commit-list
  body with: pinned head, the §3 mechanism incl. residual micro-window
  and the `MayAbortNode` RPC side effect (deliberate? document in code
  comment too), F1 run link with exact residual failures, and the
  expected-red list with real counts. Owner decisions recorded there:
  required-check status for the new workflow on `main`, and closing #489
  as superseded by #527 (identical workflow file; §1) once landed.
- **F7 — (Separate job, pre-existing) Reorg activation rollback.** On the
  incremental rewind path (§7), restore pending/remove completed entries
  when disconnecting below an activation height, or force the
  clear-and-rescan branch when a reorg crosses one. Done when: a
  reorg-across-activation test shows `omni_getactivations` returning the
  feature to pending. Not a #527 merge blocker by itself; do not claim
  §7 row 3 passes until it lands.

**PASS bar:** F1 evidence on a rebased head + F4 coverage + F6 body, with
F2/F3/F5 either landed or explicitly waived by the owner as tracked
known-red items. Until then: **NEEDS-WORK**.

---

## Appendix — evidence commands (reproduction sketch)

```bash
git clone https://github.com/mastercoin-MSC/mastercoin-core.git repo
git fetch origin 'pull/527/head:pr-527' 'pull/489/head:pr-489'
git rev-parse pr-527                      # 169b4cc399…
git merge-base origin/main pr-527         # ba4258bc23…
git diff --stat ba4258bc23..pr-527        # 3 files, +165
git diff --stat 84c0a7cb8a..pr-527        # rpc.cpp + test only
gh pr view 527 --json title,body,headRefOid,baseRefOid,statusCheckRollup
gh api repos/mastercoin-MSC/mastercoin-core/commits/169b4cc399…/check-runs
gh run view 50525281628 --log-failed      # §5 plugin failure (527)
gh run download 50471326272 -n omnij-rpc-test-reports -D /tmp/omnij489
# parse TEST-*.xml: totals 323 tests / 3 failures / 37 skipped (§5)
```
