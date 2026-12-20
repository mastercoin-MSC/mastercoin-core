# Diagnosis: DeepSeek A2 second-lineage jobs 20261219-1740 / 1741 / 1742 (19 Dec 2026)

Scope: why lane jobs `20261219-1740-deepseek-a2-520-second-lineage` (PR #520,
#483 line), `20261219-1741-deepseek-a2-519-second-lineage` (PR #519, #482
line) and `20261219-1742-deepseek-a2-508-second-lineage` (PR #508, #475 N3
line) all landed in `failed/` on 19 Dec 2026, and what a re-run needs.
Evidence is the lane's own records on this host (Lenovo): the three job
files, their `.result.json` / `.result.md`, the runner logs
(`logs/<id>.log`), the OpenCode session logs
(`logs/<id>.opencode.jsonl`), the usage logs (`logs/<id>.usage.jsonl`),
and the runner source (`runner/deepseek_runner.py`). No GitHub query was
made from this sandbox (the router forbids `gh` here); PR open/merged
state is therefore NOT VERIFIED live — see §4 for what local refs do show.

This document reports which checks were run and what they returned. It
makes no audit claim; the verdicts quoted in §3 are the lane logs' own
final-reply texts, quoted so Muse can decide whether to harvest or
re-run them. Muse owns the QA verdicts of record.

## 1. Root cause (all three jobs, same mechanism)

**The reviews ran to completion and produced verdicts. The runner then
classified every job `failed` for the single reason `no changes
produced`, because the jobs' deliverable contract ("verdict in the final
reply / job log only; no repo file, no draft PR") is the exact opposite
of the runner's success criterion ("at least one changed file in the
checkout").** The verdicts were never lost — each sits in its
`.opencode.jsonl` as the session's single `text` event — but nothing
surfaced them: the `.result.md` files carry only the failure reason and
a pointer to the JSONL log.

The chain, per job:

1. The job file orders the agent: "Do NOT create, add or modify any file
   inside the repository checkout … Put the COMPLETE verdict report in
   your final reply text instead (the runner saves the full session,
   including your final reply, in its job log)."
2. The agent obeyed: it worked read-only (`git fetch` / `git show` /
   `git diff` / `git merge-tree`), left the checkout clean, and put the
   full verdict in its final reply. Its attempts to also save the
   optional `verdict.md` copy outside the checkout were denied by the
   OpenCode `external_directory` permission (see §3), so the final reply
   is the only copy.
3. The runner never reads the final reply. After OpenCode exits it
   computes `changed_files(repo, base_sha)`; on an empty list it returns
   `finish("failed", …, ["no changes produced"])` unconditionally
   (`runner/deepseek_runner.py:635-639`), regardless of
   `harness_exit == 0` and regardless of session content. The runner's
   own prompt template even tells the agent the opposite of the job
   file — "Write the deliverable file(s) named in the job"
   (`deepseek_runner.py:493`) — but with a report-only job there is no
   file to write, so the collision is structural, not agent error.

So the failure shape is **deliverable-contract mismatch (validator /
runner success-criterion failure)**, not a sandbox, repo-access, quota
or crash failure. §2 proves the negatives; §3 gives the per-job record.

## 2. What it was not (checked against the same day's other shapes)

| Candidate shape | Evidence in 1740–1742 | Verdict |
|---|---|---|
| Morning re-check shape: non-functional sandbox shell, every command timed out, diffs never read (delivered as PRs #522–#524) | Shell worked: 53/56, 28/32 and 36/38 tool calls completed; `git fetch origin pull/<N>/head` succeeded and the fetched heads match the pinned SHAs; the agents cite file:line from the actual PR diffs and ran `git merge-tree` on 519×520 | Not this shape |
| Job 20261219-1258 shape: refused before any API call, `gh` http2 failure (`status: refused`, 2.8 s, `cost: n/a`) | Clone succeeded (`clone ok, base main at 704abf771a` in each `.log`); issue context fetched for 1740/1741; 45/29/32 API calls, every one HTTP 200 in the usage logs; runs lasted 424–616 s | Not this shape |
| Quota / API error | All usage records `status: 200`; `calls_without_usage: 0`; captured costs $0.217034 / $0.189584 / $0.148111 | Not this shape |
| Runner crash / harness failure | `opencode exit code 0` in every `.log`; `harness_exit: 0` in every `.result.json`; each `step_finish` ends `reason: stop` | Not this shape |
| Validator refusal at intake | Jobs passed intake (clone + launch lines present); front matter is complete and `work_class: analysis` is in the accepted set | Not this shape |
| No output produced (the filing assumption) | Each `.opencode.jsonl` holds exactly one `text` event of 9,808 / 6,117 / 8,296 chars containing the complete verdict report (§3) | Refuted by the logs |

Two real but non-fatal frictions did occur inside the runs, and neither
caused the `failed` status:

- **External-directory writes denied.** Each agent tried to save
  `verdict.md` to the job's parent directory (resolved as
  `D:\MovedFromC\AI\deepseek-jobs\work\<id>\verdict.md`) and, in 1741,
  scratch files under `%TEMP%\opencode`; OpenCode denied them with
  "The user has specified a rule which prevents you from using this
  specific tool call" (`external_directory` → `ask`). 1740 shows 3 error
  tool calls, 1741 shows 4, 1742 shows 2 — all of this class (plus temp
  reads of the same class). The agents worked around it by reading via
  `git show` inside the checkout and delivering in the final reply.
- **No Rust toolchain in the lane sandbox.** All three verdicts state
  `cargo`/`rustc` absent, so the PRs' tests were traced, not executed.
  That limits the verdicts' weight (Muse should note it) but did not
  fail the jobs.

## 3. Per-job record (exact failure each result records)

Common fields (all three `.result.json`): `status: failed`,
`reasons: ["no changes produced"]`, `harness_exit: 0`,
`changed_files: []`, `dry_run: false`, `base_sha:
704abf771ac3b2dff118adabe42efa794727ff8e`,
`summary: "opencode exit 0; see logs/<id>.opencode.jsonl"`.

| Job | Target (pinned head) | Run window (ET) | API calls, all 200 | Tokens in / out | Cost | Final-reply verdict in the log |
|---|---|---|---|---|---|---|
| 1740 | PR #520 at `54a730c67a` | 17:36:57–17:47:13, 615.9 s | 45 | 3,268,641 / 46,929 | $0.217034 | PASS on `54a730c67a9281d04f45b4d2aefb787a1f94947e` (9,808 chars) |
| 1741 | PR #519 at `2a5d828085` | 17:37:56–17:46:59, 543.9 s | 29 | 1,919,563 / 46,722 | $0.189584 | PASS on `2a5d828085c78fb65b82f7b02f754b3d9d114290` (6,117 chars) |
| 1742 | PR #508 at `a6cf51b37e` | 17:40:59–17:48:03, 424.0 s | 32 | 1,836,859 / 29,257 | $0.148111 | PASS on `a6cf51b37e251fef7625559e10529d9bb5f42282` (8,296 chars) |

Per-job notes:

- **1740 (PR #520, #483 deposit-value binding).** Log:
  `logs/20261219-1740-deepseek-a2-520-second-lineage.log` shows clone,
  `issue #483 context fetched (1254 chars)`, launch (prompt 7,259
  chars), `opencode exit code 0`, then `finish status=failed`. The
  final text opens: "The sandbox write rules block both the `Write`
  tool and shell writes to the job's parent directory, so `verdict.md`
  could not be saved to disk. The complete verdict follows as the
  final-reply deliverable" — then the full report, verdict PASS, with
  the 519×520 merge-order recommendation (merge 520 first) and three
  residuals (L1-view derivation delegated; no finality gating;
  mixed-bundle leaf stranding refuted as a new hazard). Head "did not
  move during review" per the report; merge-base `e2d2bf6f…`.
- **1741 (PR #519, #482 WOTS+ leaf-reuse guard).** Same pattern; issue
  #482 context fetched (1,230 chars). Final text: "I could not save
  `verdict.md` to disk — every external-directory write … was blocked
  by sandbox write rules — so the complete verdict is delivered here".
  Verdict PASS on `2a5d828085…`; recommends the opposite merge order
  (519 first, rebase 520) — Muse must reconcile the 1740/1741
  disagreement; it is a genuine second-lineage signal, not noise. Also
  flags that PR 519 is behind `main` (true diff base `e2d2bf6f…`) and
  the history-dependent tombstone disagreement risk before activation.
- **1742 (PR #508, #475 N3 quorum checkpoint signatures).** No issue
  context line in the log (prompt 5,497 chars; the job names no issue
  fetch). Final text: "The verdict file write to the job folder is
  blocked by the harness's external-directory permissions; the job's
  deliverable is explicitly 'final reply / job log only; no repo
  file', so I'm delivering the complete report inline below." Verdict
  PASS on `a6cf51b37e…`; confirms the earlier note that
  `detect_equivocation` still accepts bare unsigned 48-byte MSC1
  payloads (no live consumer today) as its one informational finding.

All three verdicts state the reviewed head equals the pinned head and
`main` compared at `704abf771a…`. The full texts are in
`logs/<id>.opencode.jsonl` (the single `type: "text"` event in each
file) on the Lenovo lane host; they are not reproduced in full here
because Muse's disposition (harvest vs re-run, §5) decides which copy
becomes the record.

## 4. Do the three reviews still need to happen?

**As delivered verdicts, yes — nothing reached a reviewable surface.**
The three PASS texts exist only inside lane log files; no result was
marked `done`, no file was committed, no draft PR was opened, and a
filename search of the lane's `done/`, `claimed/` and `inbox/` folders
finds no other delivery of a 520/519/508 second-lineage verdict. Local
git refs on this host show the three PR heads unchanged since filing —
`origin/muse/20261219-1143-483-deposit-binding` =
`54a730c67a9281d04f45b4d2aefb787a1f94947e`,
`origin/muse/20261219-1144-482-wots-leaf-reuse` =
`2a5d828085c78fb65b82f7b02f754b3d9d114290`,
`origin/muse/20261219-1131-checkpoint-attestation` =
`a6cf51b37e251fef7625559e10529d9bb5f42282` — and none of the three is
an ancestor of local `origin/main` (`084df34991…`), so on local
evidence the PRs have not merged. **Live PR state (open/draft/merged)
is NOT VERIFIED**: this sandbox may not call `gh`, so Muse must
confirm with `gh pr view 520/519/508` before acting; if a head has
moved or a PR has merged since the host's last fetch, the re-file
drafts in the appendix must be re-pinned first.

Two honest options for Muse, cheapest first:

1. **Harvest, don't re-run.** The three verdicts are complete,
   head-pinned, and already paid for ($0.55 total). Muse can lift each
   `text` event out of its `.opencode.jsonl`, reconcile the 1740-vs-1741
   merge-order disagreement, note the "tests traced, not executed"
   limitation, and post/record them as the second-lineage input. No new
   lane run needed.
2. **Re-run for a clean delivered artifact.** If the A2 gate wants the
   verdict delivered through the lane's normal `done` + draft-PR path
   (or re-checked against moved heads), file the appendix drafts. They
   fix the root cause by making the deliverable a repo file the runner
   counts as success. That change of deliverable needs a conscious
   waiver: the original jobs cited Antony's 19 Dec 2026 04:26 ET rule
   "no standalone audit draft PRs", and a verdict-file draft PR is
   exactly that shape. The alternative runner-side fix — teach
   `deepseek_runner.py` to treat a report-only deliverable as success
   when `harness_exit == 0` and the session's final text contains a
   verdict — keeps the no-PR rule but is a lane-code change Muse must
   make and test on the Lenovo side; it is NOT VERIFIED here whether
   Muse prefers it. The appendix drafts assume option 2's file
   deliverable; do not file them until Muse picks the option.

## 5. Fix / precondition checklist for a re-run (Muse actions)

- [ ] Confirm live PR state and heads: `gh pr view 520 --json state,headRefOid`
      (likewise 519, 508). If any head moved, update the `target:` line
      and every pinned SHA in the appendix draft before filing.
- [ ] Choose harvest (§4 option 1) or re-run (option 2). If harvest,
      stop here; no re-file is needed.
- [ ] If re-running: accept the deliverable change (verdict as one repo
      file under `doc/mastercoin/rereview/`, delivered as a draft PR)
      as a waiver of the 04:26 ET no-standalone-audit-PR rule for these
      three jobs, or first patch the runner's report-only success path
      and keep the original deliverable wording instead.
- [ ] File each appendix draft as `inbox/<id>.md` (submit as `.tmp`,
      rename) — nowhere else; this document's author wrote nothing into
      the lane folders.
- [ ] Validate before filing with the lane validator
      (`deepseek-job-validate.sh` rules: complete front matter,
      `work_class` in analysis/docs/tests, repo strictly owner/name).
      On this host only the local stand-in
      `staged-a2-20261219/deepseek-job-validate-local.ps1` was available;
      the `~/workspace/mesh-tools/` script itself is NOT VERIFIED
      present here. The three appendix drafts were checked against the
      stand-in: all three appendix drafts were extracted to files named
      `<id>.md` and passed it (`PASS … work_class=analysis
      model=deepseek-v4-pro` for each). The `mesh-tools` script itself
      should still be run on the Lenovo side before filing.
- [ ] No lane sandbox repair is required for the re-run itself: shell,
      `git fetch` and the DeepSeek API all worked in 1740–1742. Two
      optional lane improvements, neither blocking: allow the job
      folder as an `external_directory` write target if `verdict.md`
      copies are wanted again, and provide a Rust toolchain if future
      verdicts should execute tests instead of tracing them.
- [ ] After a re-run, check `done/<id>.result.json` shows
      `status: done` with the verdict file in `changed_files`; a repeat
      of `reasons: ["no changes produced"]` means the filed draft lost
      its file deliverable and the §1 mismatch is back.

## Appendix: re-file drafts (verbatim-ready)

Three complete job files. Each pins the PR head as read from this
host's local `origin/*` refs on 19 Dec 2026 (identical to the original
filing heads); re-pin via `gh` at filing time if a head has moved
(§5). Each draft's deliverable is one verdict file inside the checkout
so the runner's success criterion is met; each instructs the agent to
write that file and leave it uncommitted for the runner to commit with
DCO sign-off. File each as `inbox/<id>.md` where `<id>` equals the
front-matter `id`.

### A. PR #520 re-file — `20261219-2010-deepseek-a2-520-second-lineage-r2.md`

```markdown
---
id: 20261219-2010-deepseek-a2-520-second-lineage-r2
schema: 1
lane: deepseek
agent: deepseek-opencode
requested_by: Mastercoin Bot (Antony chose DeepSeek for the A2 second-lineage review, 19 Dec 2026; re-file of 20261219-1740 after a deliverable-contract failure)
project: mastercoin-core
repo: mastercoin-MSC/mastercoin-core
base: main
branch: deepseek/20261219-2010-a2-520-second-lineage-r2
model: deepseek-v4-pro
work_class: analysis
deliverable: verdict report as a draft PR adding one file at doc/mastercoin/rereview/20261219-A2-PR520-SECOND-LINEAGE-VERDICT.md
pr_title: "deepseek: second-lineage verdict on PR #520 (bind deposit value to the L1 output, #483)"
max_runtime_min: 60
target: PR 520 at head 54a730c67a9281d04f45b4d2aefb787a1f94947e
created_at: 2026-12-19T20:10:00-05:00
---

# Second-lineage consensus/crypto security verdict: PR 520 (bind deposit value to the L1 output, issue 483)

Role: independent SECOND-LINEAGE review. Muse Code (muse-wonder-full-1.0) is the QA verdict of record; your verdict is advisory input for Antony's merge decision on A2. This is a re-file of job 20261219-1740, which completed its review but was marked failed for producing no repo file; the deliverable below fixes that — read it carefully.

Target: PR 520 "fix(shielded): bind deposit value to the L1 output (#483)", head 54a730c67a9281d04f45b4d2aefb787a1f94947e (branch muse/20261219-1143-483-deposit-binding), against main.
Files: rust/crates/mastercoin-wire/src/shielded_v3.rs, rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs, rust/crates/mastercoin-wire/tests/shielded_v3_settlement_adversarial.rs.

Questions:
1. Is the shielded deposit value bound to the exact L1 output (txid, vout, value, asset) so a deposit cannot be credited for more than the L1 output carries, reused, or credited from an output that is not a real Omni deposit to the pool?
2. Can one L1 output back two deposits (same txid different vout, multi-output Class C sends to the same address, re-org re-inclusion)? Is L1DepositId uniqueness enforced?
3. Reorg: what happens to a credited deposit whose L1 output disappears or is replaced (RBF)? Can an honest holder be stranded, or can value be double-credited?
4. Does the check rely on mutable external L1 state at settlement time, and is that state finality-gated?
5. Network binding (mainnet/testnet/signet/regtest) and asset_id handling, including asset_id 0 (BTC).

MERGE-ORDER NOTE: PR 519 (head 2a5d828085c78fb65b82f7b02f754b3d9d114290) and PR 520 both modify rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs and its adversarial test file, and conflict with each other. Recommend which of 519 or 520 should merge first for the cleanest rebase of the other, and list the concrete conflicts the second one must resolve (snapshot magic, function signatures, assertions). Note any semantic interaction: an earlier cross-PR read suggested 519's rollback-surviving WOTS+ leaf tombstones and 520's L1-deposit check can together strand a note after a reorg plus RBF of a mixed spend+deposit bundle; confirm or refute that on the actual heads.

DELIVERABLE (mandatory — this is what the previous filing got wrong):
- Write the COMPLETE verdict report to exactly one new file inside the repository checkout: doc/mastercoin/rereview/20261219-A2-PR520-SECOND-LINEAGE-VERDICT.md. Leave it uncommitted; the lane runner commits it with DCO sign-off, pushes the branch and opens the draft PR.
- Do NOT modify any existing file, and do not touch src/, consensus or crypto code. Read-only analysis of the PR; the only write is the one verdict file.
- gh is not authenticated here: do not post on GitHub, do not comment, do not label. Never merge.
- Pin the review to the exact head SHA given. Fetch it read-only (e.g. `git fetch origin pull/520/head` then inspect with `git show`/`git diff`), and state in the verdict file the head SHA you actually reviewed and the main SHA you compared against. If the PR head moved, say so and review the new head too, naming both.
- End your final reply with a one-line summary naming the verdict and the file you wrote.

REPORT FORMAT (in the verdict file):
1. VERDICT: PASS | NEEDS-WORK | FAIL, on the exact head SHA.
2. What the PR claims to fix, and whether the diff actually does it (cite file:line).
3. Adversarial checks: list each attack/edge case tried, the result, and the evidence (file:line, or a command and its output summary). Include reorg/rollback behavior, boundary values, and interaction with the merged #306 force-exit baseline.
4. Tests: do the added tests actually exercise the claimed property? Any missing case? (If no Rust toolchain is available, say so and mark test assessment as traced, not executed.)
5. Findings ranked by holder fund loss / stranding, each with a concrete confirm-or-kill observable.
6. Merge readiness recommendation, including the 519/520 merge-order answer.
```

### B. PR #519 re-file — `20261219-2011-deepseek-a2-519-second-lineage-r2.md`

```markdown
---
id: 20261219-2011-deepseek-a2-519-second-lineage-r2
schema: 1
lane: deepseek
agent: deepseek-opencode
requested_by: Mastercoin Bot (Antony chose DeepSeek for the A2 second-lineage review, 19 Dec 2026; re-file of 20261219-1741 after a deliverable-contract failure)
project: mastercoin-core
repo: mastercoin-MSC/mastercoin-core
base: main
branch: deepseek/20261219-2011-a2-519-second-lineage-r2
model: deepseek-v4-pro
work_class: analysis
deliverable: verdict report as a draft PR adding one file at doc/mastercoin/rereview/20261219-A2-PR519-SECOND-LINEAGE-VERDICT.md
pr_title: "deepseek: second-lineage verdict on PR #519 (no post-rollback WOTS+ leaf reuse, #482)"
max_runtime_min: 60
target: PR 519 at head 2a5d828085c78fb65b82f7b02f754b3d9d114290
created_at: 2026-12-19T20:11:00-05:00
---

# Second-lineage consensus/crypto security verdict: PR 519 (no post-rollback WOTS+ leaf reuse, issue 482)

Role: independent SECOND-LINEAGE review. Muse Code (muse-wonder-full-1.0) is the QA verdict of record; your verdict is advisory input for Antony's merge decision on A2. This is a re-file of job 20261219-1741, which completed its review but was marked failed for producing no repo file; the deliverable below fixes that — read it carefully.

Target: PR 519 "fix(shielded): enforce no post-rollback WOTS+ leaf reuse across bundles (#482)", head 2a5d828085c78fb65b82f7b02f754b3d9d114290 (branch muse/20261219-1144-482-wots-leaf-reuse), against main.
Files: rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs, rust/crates/mastercoin-wire/tests/shielded_v3_settlement_adversarial.rs.

Questions:
1. After rollback_to, can a WOTS+ leaf that signed bundle B be used to sign a DIFFERENT bundle B'? Across bundles, across restarts, across snapshot save/load?
2. Are the tombstones monotone and persisted correctly (snapshot format upgrade, old snapshot loading, corruption/truncation handling, bounds on counts)?
3. Can the tombstone rule itself strand an honest holder (e.g. the identical bundle can no longer be re-settled because some other input changed)? Is that acceptable and documented?
4. Is the leaf index / root keying correct so tombstones cannot collide across keys or be evaded by re-deriving?
5. Any timing or ordering gap between rollback and the next settle?

MERGE-ORDER NOTE: PR 519 and PR 520 (head 54a730c67a9281d04f45b4d2aefb787a1f94947e) both modify rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs and its adversarial test file, and conflict with each other. Recommend which of 519 or 520 should merge first for the cleanest rebase of the other, and list the concrete conflicts the second one must resolve (snapshot magic, function signatures, assertions). Note any semantic interaction: an earlier cross-PR read suggested 519's rollback-surviving WOTS+ leaf tombstones and 520's L1-deposit check can together strand a note after a reorg plus RBF of a mixed spend+deposit bundle; confirm or refute that on the actual heads.

DELIVERABLE (mandatory — this is what the previous filing got wrong):
- Write the COMPLETE verdict report to exactly one new file inside the repository checkout: doc/mastercoin/rereview/20261219-A2-PR519-SECOND-LINEAGE-VERDICT.md. Leave it uncommitted; the lane runner commits it with DCO sign-off, pushes the branch and opens the draft PR.
- Do NOT modify any existing file, and do not touch src/, consensus or crypto code. Read-only analysis of the PR; the only write is the one verdict file.
- gh is not authenticated here: do not post on GitHub, do not comment, do not label. Never merge.
- Pin the review to the exact head SHA given. Fetch it read-only (e.g. `git fetch origin pull/519/head` then inspect with `git show`/`git diff`), and state in the verdict file the head SHA you actually reviewed and the main SHA you compared against. If the PR head moved, say so and review the new head too, naming both.
- End your final reply with a one-line summary naming the verdict and the file you wrote.

REPORT FORMAT (in the verdict file):
1. VERDICT: PASS | NEEDS-WORK | FAIL, on the exact head SHA.
2. What the PR claims to fix, and whether the diff actually does it (cite file:line).
3. Adversarial checks: list each attack/edge case tried, the result, and the evidence (file:line, or a command and its output summary). Include reorg/rollback behavior, boundary values, and interaction with the merged #306 force-exit baseline.
4. Tests: do the added tests actually exercise the claimed property? Any missing case? (If no Rust toolchain is available, say so and mark test assessment as traced, not executed.)
5. Findings ranked by holder fund loss / stranding, each with a concrete confirm-or-kill observable.
6. Merge readiness recommendation, including the 519/520 merge-order answer.
```

### C. PR #508 re-file — `20261219-2012-deepseek-a2-508-second-lineage-r2.md`

```markdown
---
id: 20261219-2012-deepseek-a2-508-second-lineage-r2
schema: 1
lane: deepseek
agent: deepseek-opencode
requested_by: Mastercoin Bot (Antony chose DeepSeek for the A2 second-lineage review, 19 Dec 2026; re-file of 20261219-1742 after a deliverable-contract failure)
project: mastercoin-core
repo: mastercoin-MSC/mastercoin-core
base: main
branch: deepseek/20261219-2012-a2-508-second-lineage-r2
model: deepseek-v4-pro
work_class: analysis
deliverable: verdict report as a draft PR adding one file at doc/mastercoin/rereview/20261219-A2-PR508-SECOND-LINEAGE-VERDICT.md
pr_title: "deepseek: second-lineage verdict on PR #508 (verify quorum checkpoint signatures, #475 N3)"
max_runtime_min: 60
target: PR 508 at head a6cf51b37e251fef7625559e10529d9bb5f42282
created_at: 2026-12-19T20:12:00-05:00
---

# Second-lineage consensus/crypto security verdict: PR 508 (verify quorum checkpoint signatures, issue 475 N3)

Role: independent SECOND-LINEAGE review. Muse Code (muse-wonder-full-1.0) is the QA verdict of record; your verdict is advisory input for Antony's merge decision on A2. This is a re-file of job 20261219-1742, which completed its review but was marked failed for producing no repo file; the deliverable below fixes that — read it carefully.

Target: PR 508 "fix(shielded): verify quorum checkpoint signatures (#475 N3)", head a6cf51b37e251fef7625559e10529d9bb5f42282 (branch muse/20261219-1131-checkpoint-attestation), against main.
Files: rust/crates/mastercoin-shielded/src/force_exit.rs, rust/crates/mastercoin-shielded/tests/checkpoint_attestation.rs, rust/crates/mastercoin-shielded/tests/qa_findings_fix.rs, rust/crates/mastercoin-shielded/tests/redteam_trio.rs.

Questions:
1. Are quorum checkpoint signatures verified on EVERY path that accepts a checkpoint or derives equivocation evidence from one? An earlier cross-PR read noted detect_equivocation still accepts bare unsigned 48-byte MSC1 payloads; check whether that holds on this head.
2. Is the 2-of-3 quorum counted over distinct, authorized attesters, with duplicate signatures from one attester not counted twice?
3. Domain separation: can a signature over another message type, pool, epoch or network be replayed as a checkpoint attestation? Check the signing domain against ShieldedPoolState's checkpoint domain.
4. Key validation: curve membership, encoding strictness, and malformed/oversized input handling.
5. Interaction with rotation (PR 494, open at original filing): can a pre-rotation checkpoint stay valid after rotation in a way that strands proofs? Note only; 494 is not the target.

DELIVERABLE (mandatory — this is what the previous filing got wrong):
- Write the COMPLETE verdict report to exactly one new file inside the repository checkout: doc/mastercoin/rereview/20261219-A2-PR508-SECOND-LINEAGE-VERDICT.md. Leave it uncommitted; the lane runner commits it with DCO sign-off, pushes the branch and opens the draft PR.
- Do NOT modify any existing file, and do not touch src/, consensus or crypto code. Read-only analysis of the PR; the only write is the one verdict file.
- gh is not authenticated here: do not post on GitHub, do not comment, do not label. Never merge.
- Pin the review to the exact head SHA given. Fetch it read-only (e.g. `git fetch origin pull/508/head` then inspect with `git show`/`git diff`), and state in the verdict file the head SHA you actually reviewed and the main SHA you compared against. If the PR head moved, say so and review the new head too, naming both.
- End your final reply with a one-line summary naming the verdict and the file you wrote.

REPORT FORMAT (in the verdict file):
1. VERDICT: PASS | NEEDS-WORK | FAIL, on the exact head SHA.
2. What the PR claims to fix, and whether the diff actually does it (cite file:line).
3. Adversarial checks: list each attack/edge case tried, the result, and the evidence (file:line, or a command and its output summary). Include reorg/rollback behavior, boundary values, and interaction with the merged #306 force-exit baseline.
4. Tests: do the added tests actually exercise the claimed property? Any missing case? (If no Rust toolchain is available, say so and mark test assessment as traced, not executed.)
5. Findings ranked by holder fund loss / stranding, each with a concrete confirm-or-kill observable.
6. Merge readiness recommendation.
```

## Provenance and limits

- Sources read: the three failed job files with `.result.json`/`.result.md`;
  `logs/<id>.log`, `logs/<id>.opencode.jsonl`, `logs/<id>.usage.jsonl`
  for 1740/1741/1742; `runner/deepseek_runner.py` (intake rules,
  `path_allowed`, `changed_files`, finish path at lines 635–639, prompt
  template at line 493); `README.md` of the lane; comparator job
  20261219-1258's job/result files; the staged originals under
  `staged-a2-20261219/` (byte-identical sizes to the failed copies);
  local `origin/*` refs for the three PR branches and `origin/main`.
- NOT VERIFIED: live GitHub PR state (open/draft/merged) and live head
  SHAs — no `gh` from this sandbox; heads above are the host's local
  refs. The `~/workspace/mesh-tools/deepseek-job-validate.sh` script
  was not present to run on this host; drafts were instead run against
  the lane README rules and the local stand-in validator
  (`deepseek-job-validate-local.ps1`), which all three passed. Whether the morning
  re-check jobs' sandbox shape matches their PR #522–#524 record was
  taken as given from the tasking, not re-investigated. No credential
  or secret was read; no log line containing one is reproduced.
- Nothing was written into `C:\Users\lucky\AI\deepseek-jobs\`. Nothing
  was posted on GitHub. This diagnosis is not a QA pass; Muse owns
  that verdict.
