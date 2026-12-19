# QA evidence pack — PR #552 (fix pending-activation race in omni_getactivations, #431)

- **Verdict:** **NEEDS-WORK** — the RPC fix itself is correct, minimal, and
  consensus-neutral (proved in §2–§3), but the PR's new test does not test
  the fix: it exercises the pre-existing `CheckLiveActivations()` primitive
  directly and would still pass with the `omni_getactivations` hunk reverted
  (SECURITY-CHECKLIST B.12 FAIL, §2.3). A second, smaller gap is an overstated
  in-code rationale plus a narrow residual race window (§2.2, claim C6).
  Required follow-ups are listed as job-sized items in §5; none requires
  redesigning the fix.
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA pack; did not
  author PR #552, its branch, or any file it changes. Nothing was posted on
  PR #552; this file is the verdict of record for this job. This is **one**
  verdict lineage only: per `AGENTS.md`, a `src/` change still needs a second
  independent verdict and maintainer approval before merge.
- **Job:** `20261219-1645-muse-mastercoin-552-qa-pack`.
- **Branch/workspace:** branch `muse/20261219-1645-muse-mastercoin-552-qa-pack`
  (based on `origin/main` at `39a1c6d154`); this file is the only change.
  Docs only — PR #552 and its branch were not modified.

**Most important finding:** the new unit test never calls `omni_getactivations`
or `SyncWithValidationInterfaceQueue()` (`src/omnicore/test/activation_tests.cpp:170,176,182`
call `CheckLiveActivations()` directly, in a file the PR leaves unchanged), so
deleting the RPC fix fails no test. The fix is currently verified by code
reasoning and by the external OmniJ suite only — that suite is not part of
this PR or branch (§4).

---

## 1. Pinned head and change set

Pinning method: the sandbox cannot reach GitHub. PR #552 is identified by the
packet facts (fixes #431, opened by Mac seat job `20261219-1613`). Exactly one
fetched origin ref matches all three: `origin/muse/20261219-1613-431-omnij-activations`.
If the PR head moved on GitHub after the host fetch, this pin is stale and the
maintainer must re-pin before acting on the verdict (§4).

| Item | Value |
|---|---|
| PR | #552 → `main`, fixes #431, seat job `20261219-1613` |
| Pinned head (exact) | `33778c408a5d8ddd33a09a8bbcdf8dda751442d4` (`origin/muse/20261219-1613-431-omnij-activations`) |
| Head subject | `omnicore: sync validation queue in omni_getactivations (#431)` |
| Head author / date | Antony Vo, 2026-12-19 16:18:48 -0500; DCO `Signed-off-by` present |
| Head parent / PR base | `39a1c6d1544f59f6279cd823ffbdcb9e48ab308b` = fetched `origin/main` tip; base is current, no rebase needed |
| Commits in PR | 1 (single commit `33778c408a5d`) |
| Diff (base → head) | 2 files, **+58 / −0** (whole diff below) |

Change set by area:

| Area | File | Lines | What |
|---|---|---|---|
| RPC / reporting (`src/`) | `src/omnicore/rpc.cpp` | +15 | `#include <validationinterface.h>` (`:44`); sync + re-check in `omni_getactivations` (`:2970-2983`) |
| Unit tests (`src/`) | `src/omnicore/test/activation_tests.cpp` | +43 | New case `pending_activation_completes_at_activation_block` (`:146-187`) |

Explicitly **not** changed: consensus parameters, `src/omnicore/activation.cpp/.h`,
`src/omnicore/rules.cpp/.h`, wallet, Rust workspace, CI workflows, docs.
`git diff origin/main...<head>` touches only the two files above.

Sibling-branch hygiene note (not a defect in this head): two other fetched
branches carry near-identical versions of the same commit —
`origin/muse/20261219-1132-431-pending-activations` (`9dc5f713e6`, +52) and
`origin/muse/20261219-1339-489-omnij-ci-fix` (`169b4cc399`, +52). The pinned
1613 head differs only in comment wording and test variable naming. The
maintainer should keep exactly one of these as the PR #552 head.

The complete PR diff (the whole change under review):

```diff
--- a/src/omnicore/rpc.cpp
+++ b/src/omnicore/rpc.cpp
@@ -41,6 +41,8 @@
 #include <omnicore/walletfetchtxs.h>
 #include <omnicore/walletutils.h>

+#include <validationinterface.h>
+
 #include <consensus/amount.h>
 #include <base58.h>
 #include <chainparams.h>
@@ -2965,7 +2967,20 @@ static UniValue omni_getactivations(const JSONRPCRequest& request)

     UniValue response(UniValue::VOBJ);

+    // Pending activations move to the completed list in
+    // CheckLiveActivations(), called from BlockConnected on the
+    // validation-interface thread. Drain that queue first so a feature
+    // whose activation block is already the chain tip is not still
+    // reported as pending (issue #431). This must run before taking
+    // cs_tally: BlockConnected takes cs_tally, so syncing while holding
+    // it could deadlock.
+    SyncWithValidationInterfaceQueue();
+
     LOCK(cs_tally);
+    // Re-check at the current tip in case the tip advanced through a
+    // path that did not go through BlockConnected. Idempotent: a
+    // completed activation is no longer in the pending list.
+    CheckLiveActivations(GetHeight());
     UniValue arrayPendingActivations(UniValue::VARR);
     std::vector<FeatureActivation> vecPendingActivations = GetPendingActivations();
```
(the test hunk is §2.3 below.)

---

## 2. Claims checked against the code

**Source limitation:** the PR body is not present in local refs (no GitHub
access in this sandbox). Claims below are taken verbatim from the pinned
commit message and the in-code comments the PR adds — everything checkable
locally. Anything the GitHub PR body may add beyond that text is **not**
covered by this pack and must be eyeballed by the maintainer (§4).

Commit-message claims:

> Pending activations move to completed in `CheckLiveActivations` from
> `BlockConnected` on the validation interface thread, so
> `omni_getactivations` could report a feature as still pending after its
> activation block was connected. Sync with the validation interface queue
> and re-check live activations before reading the lists, and add a unit
> regression test covering completion at the activation block for features
> 8 and 9.

### 2.1 Claim-by-claim verdicts

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| C1 | Root cause: completion happens in `CheckLiveActivations` from `BlockConnected` on the validation-interface thread, so the RPC can report stale pending | **Supported** | `src/omnicore/validationinterface.cpp:427-433` — `COmniValidationInterface::BlockConnected` takes `LOCK(cs_tally)` then calls `BeginProcessTx(pindex)`, which calls `CheckLiveActivations(pindex->nHeight)` at `:320`. Callbacks run on the validation-interface queue thread: `src/validationinterface.cpp:223-230` enqueues via `ENQUEUE_AND_LOG_EVENT`. Pre-fix RPC read the vectors under `cs_tally` with no queue drain (diff context at `rpc.cpp:2979`). |
| C2 | Fix: sync the queue and re-check before reading the lists | **Supported as implemented** | `src/omnicore/rpc.cpp:2977` `SyncWithValidationInterfaceQueue()` runs before the pre-existing `LOCK(cs_tally)` at `:2979`; re-check `CheckLiveActivations(GetHeight())` at `:2983` runs under `cs_tally` before list reads at `:2985` (pending) and `:2997` (completed). Sync semantics: `src/validationinterface.cpp:163-172` posts a promise to the same FIFO scheduler queue and waits, so all callbacks enqueued before the sync call have executed — including any `BlockConnected` for the activation block. The enqueue itself is synchronous during block connection (`src/validation.cpp:3028` `GetMainSignals().BlockConnected(...)`), so in the OmniJ mine-then-query pattern the callback is already queued when the RPC starts and is drained by the sync. |
| C3 | Sync must precede `cs_tally` or it could deadlock | **Supported** | `BlockConnected` holds `cs_tally` for its whole body (`validationinterface.cpp:429`), and that body is what the sync waits for (`validationinterface.cpp:168-171`). Syncing while holding `cs_tally` would self-deadlock. The PR orders them correctly (`rpc.cpp:2977` before `:2979`). Also `SyncWithValidationInterfaceQueue()` asserts `cs_main` is not held (`src/validationinterface.cpp:165`; `LOCKS_EXCLUDED(cs_main)` at `src/validationinterface.h:59`) — the RPC holds no locks at `:2977` (only `RPCHelpMan::Check` ran before it, `rpc.cpp:2966`). Standard Core precedent: `src/rpc/blockchain.cpp:399`. |
| C4 | "add a unit regression test covering completion at the activation block for features 8 and 9" | **Partially supported; overstated as a regression test for the fix** | Feature IDs are correct: `FEATURE_TRADEALLPAIRS = 8` (`src/omnicore/rules.h:37`), `FEATURE_FEES = 9` (`:39`), and the test does pin completion at exactly the activation block (§2.3). But it never calls the RPC or the sync, and `src/omnicore/activation.cpp` is unchanged by the PR — the test passes on unpatched `main` logic. See §2.3. |
| C5 | (code comment, `rpc.cpp:2980-2982`) The re-check is idempotent | **Supported** | `CheckLiveActivations` iterates only the pending list (`src/omnicore/activation.cpp:108`) and completion deletes from pending (`DeletePendingActivation`, `:78`, called by `PendingActivationCompleted`, `:76-81`). A completed feature is no longer pending, so a second check cannot re-push it. Locking is also sound: both the RPC path (`rpc.cpp:2979`) and `BlockConnected` (`validationinterface.cpp:429`) mutate/read the vectors (`activation.cpp:51-53`) only under `cs_tally`, so RPC-thread and validation-thread completions cannot race each other. |
| C6 | (code comment, `rpc.cpp:2980-2981`) Re-check covers "the tip advanced through a path that did not go through `BlockConnected`" | **Not supported as stated** | `GetHeight()` returns the Omni validation interface's own tip copy (`src/omnicore/utilsbitcoin.cpp:31-34` → `LastBlockHeight()`, `validationinterface.cpp:588-592`). That tip is set inside `BlockConnected` (`:435`), at `Init` (`:305`), and on disconnect-rewind (`:314`) — `UpdatedBlockTip` notably does **not** set it (`:412-415`). A tip advance that bypassed `BlockConnected` would therefore not move `GetHeight()` either, so the re-check cannot see it. In practice the re-check is harmless belt-and-braces (it covers tip/pending desync after a drained queue), but it does not do what the comment says, and a narrow residual window remains: a block connecting **after** the sync snapshot but before `GetHeight()` is read is invisible to both mechanisms, so the reply can still show pending for `tip == activationBlock`. Sequential mine-then-query (the #431/OmniJ pattern) is fully covered by C2; only a concurrent connect during the RPC is not. |
| C7 | (implicit) No consensus behaviour change | **Supported** | Feature gating never reads the pending/completed vectors: `IsFeatureActivated()` computes purely from consensus params and the transaction block (`src/omnicore/rules.cpp:857-925`, return at `:924`). Completion (`activation.cpp:76-81`) only moves reporting vectors and fires a UI signal; it does not call `ActivateFeature`. The one side effect RPC-thread completion can newly trigger is the minimum-client-version abort (`activation.cpp:114-118`, `MayAbortNode`) — which `BlockConnected` would trigger at the same height anyway, so no new outcome is introduced. The PR changes no activation-block values and no params. `AGENTS.md` rule 1 (consensus compatibility on `main`) is respected. |
| C8 | (implicit) The OmniJ specs `AllPairDExActivationSpec` / `MetaDExFeesActivationSpec` now pass | **Unverifiable locally** | The OmniJ suite is not in this branch (`origin/main` and the pinned head have no `.github/workflows/omnij-ci.yml`; that workflow exists only on the sibling branch commit `84c0a7cb8a`). No OmniJ run output is in local refs. The code chain in C2 does cover the described failure pattern, but a green OmniJ run on the pinned head is not evidenced here (§4). |

Two further code facts the maintainer should have on record:

- **Custom (tx-scheduled) activations:** `AddPendingActivation` is called from
  activation-tx processing (`src/omnicore/rules.cpp:721`), which runs inside
  the `BlockConnected` tx loop under `cs_tally`
  (`validationinterface.cpp:429,443-450`). RPC-thread completion therefore
  only ever completes entries the validation thread itself created, at a
  height the drained queue has already reached. No new trust in RPC-supplied
  data is introduced.
- **Reorg behaviour (pre-existing, marginally widened):** completed entries
  never roll back — `BlockDisconnected` (`validationinterface.cpp:530+`)
  does not touch the activation vectors, and `ClearActivations()` runs only
  on full state clear (`src/omnicore/omnicore.cpp:1409`, under
  `LOCK2(cs_tally, cs_pending)` at `:1399`). The RPC path can complete a
  feature one callback earlier than before, so if that block then reorgs out
  before Omni processes it, the feature stays listed as completed until
  restart/reparse. This is reporting-only (C7) and the same class as the
  pre-existing `BlockConnected` behaviour; noted for completeness, not a
  blocker introduced by this PR.

### 2.2 Residual race window (detail for C6)

After the sync returns, the RPC holds no lock during `LOCK(cs_tally)`
acquisition (`rpc.cpp:2977-2979`). A block connected in that gap — or between
the `GetHeight()` read (`:2983`) and the list copies (`:2985`, `:2997`) — has
its `BlockConnected` enqueued but not yet run (it also blocks on the
`cs_tally` the RPC now holds), and `GetHeight()` still reports the pre-block
Omni tip. The reply then shows the feature as pending although the active
chain tip has reached its activation block. This needs a block to connect
concurrently with this specific RPC call; the reported #431 failure (mine to
the activation block, *then* query) cannot hit it, because the synchronous
enqueue at `src/validation.cpp:3028` precedes the query and the sync drains it.
Closing even this window would require re-checking against the active chain
tip under `cs_main` rather than the Omni tip copy — follow-up F2 (§5) leaves
that choice to the maintainer.

### 2.3 What the added test actually exercises

New test: `pending_activation_completes_at_activation_block`
(`src/omnicore/test/activation_tests.cpp:146-187`, appended after
`activation_manual_sources_across_rotation`; suite hygiene is fine —
`ClearActivations()` at entry `:154` and exit `:186`, no params mutated).

The canonical failure each assertion exercises, precisely:

| Assertion site | Failure exercised |
|---|---|
| `:170-172` — at `activationBlock - 1`, feature 8 still pending, not completed | Early completion: a feature must not complete before its activation block (`activation.cpp:111` skip condition). |
| `:176-179` — at `activationBlock`, feature 8 completed and no longer pending; feature 9 (at `+23`) still pending | Late/no completion at the exact boundary height — the height semantics underlying #431. |
| `:182-184` — re-check at `activationBlock + 1` leaves exactly one completed entry | Duplicate completion on repeated checks (idempotency, C5). |

What it does **not** exercise — i.e. why it is not an attack/regression test
for this fix:

- It calls `CheckLiveActivations()` directly (`:170,176,182`). It never calls
  `omni_getactivations` (a `static` function in `rpc.cpp`, unreachable from
  the unit test), never calls `SyncWithValidationInterfaceQueue()`, never
  connects a block, and never involves the validation-interface thread. The
  #431 failure is a *threading/timing* race between block connection and the
  RPC read; none of that machinery is present in the test.
- `src/omnicore/activation.cpp` is unchanged by this PR, and every API the
  test uses (`AddPendingActivation`, `CheckLiveActivations`,
  `GetPendingActivations`, `GetCompletedActivations`, `ClearActivations`)
  already exists on `main` (`src/omnicore/activation.h:34-42`). The test
  therefore passes on unpatched `main` logic.
- **Mutation check (fails):** reverting only the `rpc.cpp` hunk
  (`rpc.cpp:2977,2983`) leaves this test — and every other in-repo test —
  green. No test in the repo fails when the fix is deleted, because no
  in-repo test performs the mine-then-immediately-query sequence through the
  RPC. Existing functional callers of `omni_getactivations`
  (`test/functional/omni_deactivation.py:61`, `omni_dexversionsspec.py:54`,
  `omni_feecache.py:116`, `omni_freedexspec.py:58`, `omni_freeze.py:179`,
  `omni_metadexphase3.py:76`, `omni_stov1.py:99`) all run on `main` today
  despite the bug, i.e. their harnesses mine/sync in ways that mask the race.
- Untested branches touched by the fix: the `minClientVersion` abort path
  (`activation.cpp:114-118`, test passes `0` at `:157` so it never fires), the
  sync itself, and concurrent `BlockConnected` during the RPC.

The test is a useful boundary characterization of `CheckLiveActivations`
and should stay — but it must not be counted as regression coverage for the
RPC race. That gap drives the NEEDS-WORK verdict (follow-up F1).

---

## 3. SECURITY-CHECKLIST results

Checklist: `SECURITY-CHECKLIST.md` (approved 16 Dec 2026). §A (attack tests)
applies because the PR touches `src/omnicore` activation state on the
consensus-adjacent reporting path; §B items are reported one by one; §C
(no audit claims) is checked against the commit message — the only PR text
available locally (§2 source limitation).

**§A Attack tests — FAIL.** No test attempts the canonical #431 failure
(mine/connect the activation block, then immediately query
`omni_getactivations` before the validation queue drains) and shows the
correct report. The added unit test feeds only valid, direct calls to the
completion primitive (§2.3); by the checklist's own rule, a test that does
not attempt the attack does not count (here: no invalid-input theatre either
— the test simply never reaches the racy code path). The external OmniJ
specs would be the attack-level test, but they are not in this PR/branch and
no run is evidenced (C8).

| # | Item | Result | Reason |
|---|---|---|---|
| B.1 | Address balances, absolute deadlines | N/A | No funds, timelocks, or refund paths in the change set. |
| B.2 | Destination address types | N/A | No address handling changed; RPC takes no address arguments. |
| B.3 | Reorgs and rollbacks | PASS | No credit/anchor/nullifier state touched. The reporting vectors' non-rollback on reorg is pre-existing (`validationinterface.cpp:530+`, clearing only at `omnicore.cpp:1409`); consensus gating is params-only (`rules.cpp:857-925`), so a stale "completed" listing cannot fail open. Caveat recorded in §2.1. |
| B.4 | Replay and single use | N/A | No deposits, bundles, or signature leaves. Completion itself is single-use by construction (`activation.cpp:78`), covered under B.12. |
| B.5 | Nullifiers and seeds | N/A | No notes, nullifiers, or PRF seeds in scope. |
| B.6 | Anchors | N/A | No anchor/root checking in scope. |
| B.7 | Network binding | N/A | No network-specific data crosses a boundary; `GetHeight()` is chain-local. |
| B.8 | Untrusted counts capped before allocating | N/A | No counts read from untrusted bytes; pending list is populated from validated activation txs/params (`rules.cpp:721`). |
| B.9 | Crash consistency | N/A | In-memory reporting state only, deterministically rebuilt from activation txs on restart/reparse; nothing is broadcast or recorded by this change. |
| B.10 | Bounds / no overflow at boundaries | PASS | Completion boundary is a single `>` comparison (`activation.cpp:111`); no arithmetic on untrusted values is added. The test pins the boundary with literal heights (`112`, `+23` offsets) rather than deriving expectations from the code under test. |
| B.11 | Exact script encodings | N/A | No scripts or pushes in scope. |
| B.12 | Mutation check | **FAIL** | Deleting the critical lines (`rpc.cpp:2977` sync, `:2983` re-check) fails no test: the new test calls only unchanged pre-existing functions (§2.3). The tests therefore do not cover the fix. |
| C | No audit claims in PR description | PASS | Commit message makes no audit/red-team claim; it states only what the test checks. (The word "regression" overstates coverage — handled as B.12/§A, not a §C violation. GitHub PR-body text beyond the commit message was not available locally to check.) |

---

## 4. CI state for the pinned head

**Bottom line: CI state could not be verified locally at all beyond "the
branch was pushed before the host fetch".** No test was run in this sandbox
(Windows workspace; WSL/build unavailable per job guardrails), and no
check-run data exists in git objects.

What local refs do show:

- Pinned head `33778c408a5d` exists on `origin/muse/20261219-1613-431-omnij-activations`,
  so it was pushed at or before the host fetch preceding this job. Commit
  time 2026-12-19 16:18:48 -0500; this job is timestamped 16:45 the same
  day, so CI may not even have finished when the pack was requested.
- Workflows present at the pinned head (identical to `main` — the PR changes
  no workflow): `.github/workflows/gui-ci.yml`, `guix-verify.yml`,
  `linux-ci.yml`, `release.yml`, `rust-crates.yml`, `shielded-ci.yml`.
  For a `src/` change the gating-relevant runs are `linux-ci.yml` (build +
  `test_omnicore` unit suite + functional tests) and `gui-ci.yml`;
  `rust-crates.yml` / `shielded-ci.yml` do not cover this diff.
- There is **no** `omnij-ci.yml` at the pinned head (see C8).

What could **not** be verified locally (each item explicitly unverified):

- Green/red/missing status of every check run on `33778c408a5d` — check runs
  are GitHub-side state; the sandbox cannot reach GitHub and `gh` is out of
  scope for this job. Local git notes on the head commit are empty.
- That `pending_activation_completes_at_activation_block` compiles and passes
  (header inspection says it should: `std::vector` via
  `src/omnicore/activation.h:6`, APIs at `:34-42`, `GetFeatureName` at
  `src/omnicore/rules.h:300` — but no build was run).
- That the pinned head is still the GitHub PR head (see §1 pinning caveat),
  and any claim in the GitHub PR body beyond the commit message (§2).
- Any OmniJ suite run against this head (C8/F3).

The NEEDS-WORK verdict rests on code evidence (§2–§3), not on CI counts.
F3 (§5) is the mechanism to close the CI gap before merge.

---

## 5. Verdict and required follow-ups

**Recommended verdict: NEEDS-WORK.**

The `rpc.cpp` fix is sound — correct lock ordering, idempotent re-check,
consensus-neutral (§2, C1–C3, C5, C7) — and needs no redesign. What blocks a
PASS is evidence, not mechanism: no in-repo test covers the fix
(B.12/§A FAIL), one comment overstates what the re-check does (C6), and CI
on the pinned head is unevidenced (§4). Each follow-up below is a
self-contained, job-sized item; F1 and F2 can land on the PR #552 branch
itself, F3 is verification-only.

- **F1 — Add a functional regression test that actually exercises the race
  (required).** Add a functional test (new `test/functional/omni_activation_race.py`,
  or extend `omni_dexversionsspec.py`) that, on regtest: schedules/mines to
  an activation block (feature 8 pattern, cf. `omni_dexversionsspec.py:54`),
  then **immediately** calls `omni_getactivations` — without
  `syncwithvalidationinterfacequeue` and without mining further blocks — and
  asserts feature 8 is in `completedactivations` and absent from
  `pendingactivations` while the tip equals its activation block. Prove the
  mutation property before submitting: with the `rpc.cpp:2977,2983` hunk
  reverted the new test must fail (repeat the mine/query a bounded number of
  times if needed to beat queue-drain timing, and say so in the test), and
  with the hunk present it must pass. Keep the existing unit test.
  *Closes: §A FAIL, B.12 FAIL, C4 overstatement.*

- **F2 — Fix the re-check comment; maintainer decides the residual window
  (required, small).** In `src/omnicore/rpc.cpp:2980-2982`, replace the
  "path that did not go through `BlockConnected`" rationale with an accurate
  one (the sync is the load-bearing step; the re-check covers tip/pending
  desync after a drained queue), and either (a) document the residual
  concurrent-connect window (§2.2) as accepted, or (b) re-check against the
  active chain tip under `cs_main` (e.g. `::ChainActive().Height()`) so even
  a block connected after the sync snapshot is reflected. If (b), F1's test
  should attempt the concurrent case as far as the functional harness allows
  and state any remaining harness limitation plainly.
  *Closes: C6.*

- **F3 — Produce CI/test evidence on the re-pinned head (required before
  merge, verification only).** On the final PR #552 head: (i) confirm the
  GitHub head still equals the pinned SHA (re-pin this pack if it moved);
  (ii) `linux-ci` green, including `make -C src test/test_omnicore` with the
  new case, and the activation-related functional tests (`omni_dexversionsspec`,
  `omni_freedexspec`, `omni_deactivation`, `omni_stov1`, `omni_freeze`,
  `omni_feecache`, `omni_metadexphase3`); (iii) run the OmniJ specs
  `AllPairDExActivationSpec` / `MetaDExFeesActivationSpec` against a node
  built from the pinned head (sibling workflow branch commit `84c0a7cb8a`
  shows the intended invocation) and post suite counts on the PR. This pack
  is one QA lineage; obtain the second independent verdict and maintainer
  approval required for `src/` changes.
  *Closes: §4 gaps, C8.*

If F1–F3 land as described, this reviewer's verdict converts to PASS without
re-opening the fix design: re-verify only that the F1 test fails under
mutation and that F2's chosen option matches the shipped comment.

### Verification performed for this pack

Code-only verification against the pinned head (file:line citations above,
all read at `33778c408a5d` via local origin refs). No build, unit test,
functional test, or CI check was executed in this sandbox, and no GitHub
state was consulted (§4). Changed by this job: this file only, committed
locally on `muse/20261219-1645-muse-mastercoin-552-qa-pack`.


