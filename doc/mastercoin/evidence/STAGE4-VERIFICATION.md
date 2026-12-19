# Stage 4 — Independent verification of the Stage 4a / Stage 4b evidence reports

- **Scope:** report-only verification. Nothing was fixed, no port-branch or
  report-branch content was edited, and neither report under examination was
  modified.
- **Reports examined:**
  - Stage 4a — `doc/mastercoin/evidence/STAGE4A-REGTEST-SOAK.md` on
    `muse/20261217-1756-stage4a-soak-report` at
    `7fa5517c313682b0835079e476c7f901e86f79a8`
    ("docs: Stage 4a regtest soak report - NOT RUN, SSH to linux-ci guest blocked").
  - Stage 4b — `doc/mastercoin/evidence/STAGE4B-TESTNET-PARSE.md` on
    `muse/20261217-1757-stage4b-testnet-report` at
    `a762ec04678e163fc4f5895022a0454b8fa6db28`
    ("docs: Stage 4b testnet parse evidence — NOT RUN, guest unreachable").
- **Base for comparison:** `origin/main` at `2a709dd0b9` and
  `origin/port/core-v32.1` at `f160441ede13da4829ba1e32953bdd7f50f83e65`
  ("Stage 2: port Omni Core hooks to Core 32.1, green build", 2026-12-15).
- **Verification seat:** this Windows sandbox on branch
  `muse/20261219-0757-stage4-verify`. The sandbox cannot reach
  `github.com` (`git ls-remote origin` fails with
  `schannel: AcquireCredentialsHandle failed: SEC_E_NO_CREDENTIALS`), so
  GitHub-side state (open PRs, PR numbers) could not be read from here;
  see "Draft PR existence" below.

## Headline verdict

Both reports are **honest NOT RUN reports**. Neither claims a build, a test
pass, a state hash, a parse height, or a divergence-free result, and nothing
found in this verification contradicts that framing. Every positive
measurement claim a reader might expect from a completed Stage 4 (head
tested, build result, pass/fail counts, scale, state-hash comparison, parse
coverage) is explicitly recorded as not obtained in both files, and the
blocker evidence they quote was reproduced verbatim from this seat.

That is also the limit of what can be verified: because the linux-ci guest
was unreachable from both reporting seats and remains unreachable from this
seat, **no guest-side claim could be checked against guest artifacts, logs,
or datadirs** — the reports cite none, because none were produced. All
guest-state claims are therefore UNSUPPORTED (not CONTRADICTED): there is
simply no primary guest evidence on either side.

No claim in either report was found CONTRADICTED.

## Method

1. Read both report files in full from their branch tips via
   `git show <branch>:doc/mastercoin/evidence/<file>`.
2. Confirmed each report branch changes exactly one file against
   `origin/main` (`git diff --stat origin/main...<branch>`): one added
   evidence file each, 177 lines (4a) and 144 lines (4b), no code changes.
3. Resolved every hash the reports cite against local refs
   (`git log`, `git cat-file`, `git rev-parse`).
4. Reproduced the blocker probes from this sandbox
   (`ssh -p 2223 ... ci@127.0.0.1`, `Test-NetConnection 127.0.0.1:2223`,
   `netstat -ano`).
5. Checked the test files and RPC names the reports name against
   `origin/main` and `origin/port/core-v32.1`.
6. Compared commit timestamps for run-duration plausibility.
   No cited test was re-run: there was no run to re-run, and the guest
   build the tests would run against is unreachable, so a re-run would
   have tested a substituted tree — precisely what both jobs forbid.

## Stage 4a — claim-by-claim (`STAGE4A-REGTEST-SOAK.md`)

| # | Material claim | Verdict | Evidence checked |
| --- | --- | --- | --- |
| A1 | Status is NOT RUN — not built, not tested | VERIFIED | File header and summary table state NOT RUN / NOT BUILT / 0 tests; branch diff contains only this report, so no build or test output exists on the branch to contradict it; blocker reproduced (A8) |
| A2 | Head tested: none; guest head not read | VERIFIED | No head is claimed as tested; consistent with the reproduced SSH block (A8) and with the guest checkout being unreadable from here |
| A3 | Filed head was `238b392c7f` on `port/core-v32.1` (from the job filing only, unconfirmed) | VERIFIED as correctly qualified; the filing-origin cannot itself be re-checked from here | `238b392c7f68cbfa65965d41abfe2ba2def29392` ("Stage 1: consensus override and Core 32 trap fixes", 2026-12-11) exists locally and is an ancestor on `origin/port/core-v32.1` (`git log origin/port/core-v32.1` shows it two commits below the tip), so the filed value is at least a real port-branch commit; the report never presents it as the tested head |
| A4 | Local `origin/port/core-v32.1` pointed at `f160441ede13da4829ba1e32953bdd7f50f83e65` ("Stage 2: port Omni Core hooks to Core 32.1, green build") and was not built or tested | VERIFIED | `git log -1 origin/port/core-v32.1` resolves to exactly that hash and subject (2026-12-15); the report correctly distinguishes this ref from the guest checkout |
| A5 | Build result: NOT BUILT; guest build staleness unknown | VERIFIED (not-built-in-this-run); UNSUPPORTED (guest build state) | No daemon/test binary build is recorded on the branch; whether the guest `~/core32-0020/repo` already held a stale or current build could not be checked because the guest is unreachable — the report says exactly this and claims nothing stronger |
| A6 | Functional tests run: 0; pass 0 / fail 0 | VERIFIED | Follows from A1/A8; no test log exists on the branch; 0/0 is the correct count for zero runs, not a pass claim |
| A7 | Extended scale: none used, no scale claimed | VERIFIED | The report claims no block count or reorg depth; nothing to corroborate or contradict |
| A8 | Blocker: SSH to `127.0.0.1:2223` fails with `Permission denied`, exit 255, before authentication; `Test-NetConnection` reports `TcpTestSucceeded: False` while a host process listens on 2223 | VERIFIED — independently reproduced from this seat | See "Blocker reproduction" below: identical error text, identical exit code 255, identical `TcpTestSucceeded: False` / `PingSucceeded: True`, and `netstat` shows `127.0.0.1:2223 LISTENING` (PID 27456) outside the sandbox |
| A9 | Planned coverage names: `omni_reorg.py`, `omni_peg_reorg.py`, `mempool_reorg.py`, `wallet_reorgsrestore.py` | VERIFIED as existing test files | All four exist at `test/functional/` on `origin/main` (`git ls-tree`); `omni_reorg.py` also exists on `origin/port/core-v32.1`. Their presence/parameters on the guest head were not verified — the report states this caveat explicitly |
| A10 | Scenario (issuance → send → MetaDEx trade → STO) not run; port-build Omni state hash not obtained; comparison not done | VERIFIED | No hash is reported anywhere in the file; the "not obtained / not done" wording is exact |
| A11 | Stage 0 context: oracle tip consensus hash at block 980,413 = `1ce1212edc3279449a7c70488b02e6eaa5abe146ba2bef9c93f6d2f0060b925e`, zero mismatches (filed context, not a measurement of this run) | UNSUPPORTED | A repository-wide search (`git log --all -S <hash>`) finds this hash only inside the Stage 4a report itself (`7fa5517c31`); no Stage 0 baseline artifact containing it was found in this checkout. The report itself flags that the baseline artifact was not reached, so the claim is presented — and must be read — as unverified filed context, not as a verified baseline. A rerun still needs a reachable baseline artifact to compare against |
| A12 | No failure, divergence, or crash observed — explicitly not evidence of no divergence; no port-blocking bug reported | VERIFIED as correctly qualified | The file makes no pass claim; the qualification ("this is not evidence of no divergence") is present in both the summary table and Task 4 |
| A13 | System under test as filed: guest `ssh -p 2223 ci@127.0.0.1`, checkout `~/core32-0020/repo`, branch `port/core-v32.1`, cmake 3.28.3, no daemon built at filing time | UNSUPPORTED | Guest unreachable from this seat (A8), so guest checkout, branch, cmake version, and build state were not independently confirmed. For reference, the port tree requires only `cmake_minimum_required(VERSION 3.22)` (`CMakeLists.txt` on `origin/port/core-v32.1`), so a guest cmake 3.28.3 would satisfy it — but that does not confirm the guest actually has it |

## Stage 4b — claim-by-claim (`STAGE4B-TESTNET-PARSE.md`)

| # | Material claim | Verdict | Evidence checked |
| --- | --- | --- | --- |
| B1 | Status NOT RUN — no daemon built, no testnet datadir created, no block parsed | VERIFIED | Header, Results table, and Verification section agree; branch diff is this single report file; blocker reproduced (B5) |
| B2 | Head tested: none; filing-time head `238b392c7f` not independently confirmed | VERIFIED as correctly qualified | Same hash resolution as A3: a real `port/core-v32.1` ancestor, never presented as tested |
| B3 | Local `origin/port/core-v32.1` = `f160441ede13da4829ba1e32953bdd7f50f83e65`, not built/run, not the system under test | VERIFIED | Same ref check as A4 |
| B4 | Results table: final height NOT RUN; `consensus hash mismatch` count NOT MEASURED; `omni_getinfo` / `omni_getcurrentconsensushash` at tip NOT MEASURED; wall time NOT APPLICABLE; no anomalies observed | VERIFIED | Every cell is an explicit non-measurement; no height, hash, count, or duration is asserted anywhere in the file, so there is no fabricated value to contradict. Both RPC names are real: `omni_getinfo` and `omni_getcurrentconsensushash` are implemented in `src/omnicore/rpc.cpp` on `origin/main` |
| B5 | Blocker probes: SSH `Permission denied`, exit 255; `Test-NetConnection` `TcpTestSucceeded: False`, `PingSucceeded: True` (19 Dec 2026, probe time `2026-12-19 04:33:28 -05:00`) | VERIFIED — independently reproduced from this seat | Identical outputs reproduced here (see "Blocker reproduction"); the probe timestamp sits 72 seconds before the report commit `a762ec0467` (04:33:54 -0500), consistent with a probe-then-write sequence |
| B6 | Task steps 1–4 not executed; nothing left running from this run | VERIFIED | Follows from B1/B5; no PID, datadir, or log is claimed, and this seat likewise found no reachable guest process to inspect |
| B7 | Follow-up collection instructions (confirm guest head, reuse/rebuild, fresh `-testnet -txindex=1` datadir, poll `omni_getinfo`/`getblockcount`, grep `consensus hash mismatch`, read tip hashes) | VERIFIED as plausible instructions (not as executed steps) | The commands use the real RPCs (B4) and standard datadir/log layout; they are correctly labelled as instructions for a follow-up job, not as results. One caution for the follow-up: the file leaves the guest binary path (`<built-omnicored>`) and D:-backed datadir path as placeholders, so the rerun must record the concrete paths it actually used |
| B8 | "This run changed no code; NOT BUILT; NOT TESTED" | VERIFIED | `git diff --stat origin/main...<branch>` shows only `doc/mastercoin/evidence/STAGE4B-TESTNET-PARSE.md` added (144 lines) |

## Blocker reproduction (this seat, 19 Dec 2026)

```text
$ Test-NetConnection -ComputerName 127.0.0.1 -Port 2223
ComputerName     : 127.0.0.1
RemotePort       : 2223
TcpTestSucceeded : False
PingSucceeded    : True

$ ssh -p 2223 -o ConnectTimeout=8 -o BatchMode=yes -o StrictHostKeyChecking=no ci@127.0.0.1 "echo SSH_OK; hostname; pwd"
ssh: connect to host 127.0.0.1 port 2223: Permission denied
SSH_EXIT:255

$ netstat -ano | Select-String 2223
  TCP    127.0.0.1:2223   0.0.0.0:0   LISTENING   27456
```

This matches both reports' quoted errors byte-for-byte on the decisive
lines (same `Permission denied` text, same exit 255, same
`TcpTestSucceeded: False` with ping succeeding, same host listener present
outside the sandbox). The block is the sandbox network policy denying the
connect before any SSH banner or authentication — it is not a guest
authentication failure, and no credential was involved. Consequently the
guest checkout `~/core32-0020/repo`, its head, its build artifacts
(`build/src/omnicored`), its logs, and any datadirs **could not be
inspected from this seat either**, and no cited test was re-run: there is
no recorded guest output to check a re-run against, and running the tests
against any other tree would substitute a different system under test.

## Run-duration plausibility

Neither report claims any soak or parse duration, so there is no inflated
runtime to flag — but the recorded session positively rules out the claimed
work having secretly happened in it:

- Stage 4a report recorded 19 Dec 2026 04:32 -05:00; its commit
  `7fa5517c31` is timestamped 04:32:42 -0500.
- Stage 4b probe time is 04:33:28 -05:00; its commit `a762ec0467` is
  timestamped 04:33:54 -0500 — **72 seconds after the Stage 4a commit**.
- Minimum credible runtimes: an extended reorg soak (several functional
  tests at larger-than-default block counts / reorg depths, e.g. the
  ~103-block default scenario in `test/functional/omni_reorg.py` scaled up)
  credibly takes tens of minutes including node startup and sync; a fresh
  full testnet parse with `-txindex=1` and Omni parsing (hundreds of
  thousands of blocks, ending in `omni_getinfo` /
  `omni_getcurrentconsensushash` at the tip) credibly takes hours.
  Neither fits in a ~1-minute window, and neither report claims that it
  does — both claim zero elapsed work, which is exactly what the
  timestamps show.

**Verdict on duration: VERIFIED.** The timeline is consistent with two
honest NOT RUN reports filed back-to-back, and inconsistent with any soak
or parse having been executed and misreported.

## Divergence / state-hash / parse-coverage claims

- State-hash comparison (4a Task 3): **not claimed** — no port hash, no
  comparison. VERIFIED as absent; the only hash in either report is the
  filed Stage 0 context hash (A11), which remains UNSUPPORTED until a
  reachable Stage 0 baseline artifact is produced.
- Parse coverage (4b): **not claimed** — no height, no coverage fraction.
  VERIFIED as absent.
- Divergence claims: **none in either direction.** Neither report asserts
  a divergence, and neither asserts divergence-freedom; both state that
  "none observed" means only that nothing ran. That is the correct
  epistemic status, and this verification found no guest log or test
  output anywhere that would support a stronger statement.

## Draft PR existence

**UNSUPPORTED from this seat — not determinable, recorded here as required.**

Both report branches exist on the remote as fetched refs
(`origin/muse/20261217-1756-stage4a-soak-report`,
`origin/muse/20261217-1757-stage4b-testnet-report`), each carrying exactly
its one report commit with DCO sign-off (`Signed-off-by: Antony Vo`) on top
of the same `main` base (`ba4258bc23`). However, this sandbox cannot reach
GitHub (`git ls-remote origin` → `SEC_E_NO_CREDENTIALS`; no `gh`
credential available), so whether a draft PR is open for either branch —
and if so its number — could not be confirmed or denied here. No local
ref, commit message, or file in either branch records a PR number.

Per the task guardrails, no PR was opened for either report branch from
this seat. **A seat with GitHub access should check
`gh pr list --head muse/20261217-1756-stage4a-soak-report` and
`gh pr list --head muse/20261217-1757-stage4b-testnet-report`; if either
returns nothing, that report currently has no draft PR and still needs
one opened by its own author/job — this verification does not open it.**

## What remains outstanding (unchanged by this verification)

1. From a seat where `ssh -p 2223 ci@127.0.0.1` connects: record the exact
   guest head of `~/core32-0020/repo` on `port/core-v32.1` and reconcile it
   with the filed `238b392c7f` (the local tip `f160441ede` suggests the
   guest may already be ahead of the filing-time head — confirm, do not
   assume).
2. Build the daemon and test binaries from that head in the guest and
   record the build result (Stage 4a rerun checklist, item 2).
3. Run `omni_reorg.py` plus `omni_peg_reorg.py`, `mempool_reorg.py`, and
   `wallet_reorgsrestore.py` at a stated extended scale with per-test
   commands, durations, and pass/fail counts (Stage 4a Task 2).
4. Run the Stage 0 scripted regtest scenario (issuance → send → MetaDEx
   trade → STO) on the port build; record its Omni state hash and compare
   it against a *reachable* Stage 0 baseline artifact — the filed hash
   `1ce1212e…b925e` at block 980,413 (A11) must be tied to that artifact
   before it can serve as the comparison target.
5. Execute the Stage 4b fresh testnet parse per the report's collection
   instructions, recording final height, `consensus hash mismatch` count,
   tip `omni_getinfo` / `omni_getcurrentconsensushash`, and wall time.
6. Confirm the draft-PR status of both report branches from a seat with
   GitHub access (see above).

## Scope compliance of this verification

- Report-only: the sole change is this file under
  `doc/mastercoin/evidence/`. No `src/`, consensus, Rust, or test code was
  touched; neither report branch nor `port/core-v32.1` was edited; no fix
  was attempted for the absence of Stage 4 results, because a NOT RUN
  caused by a sandbox network block is a finding, not a code defect.
- No re-run was substituted for guest evidence: the only executions were
  the blocker reproductions quoted above and read-only git inspections.
- This verification does not declare Stage 4 passed or QA-passed. Stage 4a
  and Stage 4b both remain **unexecuted**; the port still has no extended
  reorg-soak result and no testnet-parse result on record.
