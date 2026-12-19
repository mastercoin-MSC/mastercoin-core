# Stage 4a — Extended Regtest Reorg Soak (Core 32.1 Port Build)

- **Status: NOT RUN — NOT BUILT, NOT TESTED.**
- Job filed: 17 Dec 2026; re-filed to this seat 19 Dec 2026.
- This report recorded: 19 Dec 2026, 04:32 -05:00 (host clock at time of the SSH attempts).
- System under test (as filed, not verified from here): linux-ci guest reached by
  `ssh -p 2223 ci@127.0.0.1`, checkout `~/core32-0020/repo`, branch
  `port/core-v32.1`, cmake 3.28.3, no daemon built yet at filing time.
- No other tree was substituted. No guest file was read, no guest build was
  started, no regtest node was started, and no mainnet datadir was used.

## Summary

SSH from this sandbox to the linux-ci guest was blocked before authentication.
Because the job states that a blocked SSH means "NOT RUN, with the exact error"
instead of substituting any other tree, none of Tasks 1–3 could be executed.
This file is the complete deliverable for this run: it records the block, the
exact errors, and the coverage that remains outstanding. It does **not** claim
a pass, a divergence, or a clean soak.

| Item | Result |
| --- | --- |
| Head tested | None — guest head not read |
| Build result | NOT BUILT |
| Functional tests run | 0 |
| Pass / fail counts | 0 pass / 0 fail (0 run) |
| Extended scale used | None — no run, no scale claimed |
| Scenario state hash (port build) | Not obtained |
| Comparison to Stage 0 baseline | Not done — baseline not reached, no port hash to compare |
| Divergence / crash observed | None observed, because nothing ran; this is not evidence of no divergence |

## Task 1 — Head tested and build result

**Head tested: none (NOT RUN).**

The filed head at filing time was `238b392c7f` on `port/core-v32.1` in the
guest checkout `~/core32-0020/repo`. That value comes from the job filing
only; it was not confirmed in the guest in this run, and it is not recorded
here as the head tested.

A local `origin/port/core-v32.1` ref exists in this report-only checkout and
pointed at `f160441ede13da4829ba1e32953bdd7f50f83e65` ("Stage 2: port Omni
Core hooks to Core 32.1, green build", 2026-12-15) when checked. That ref is
**not** the guest checkout, was not built, and was not tested, per the job
instruction not to substitute any other tree. It is named here only so a
reader does not mistake it for the head tested.

**Build result: NOT BUILT.** No daemon and no test binaries were built in
the guest in this run, because the guest could not be reached. Whether the
guest build was stale is therefore unknown from here.

## Task 2 — Omni functional reorg coverage at extended scale

**Tests run: 0. Pass: 0. Fail: 0.**

No functional test was executed. The extended scale (larger block counts /
deeper reorgs than the default parameters) was therefore **not used**, and
no scale value is claimed.

Planned coverage that remains outstanding (names located in this
report-only checkout's `test/functional/` listing; their presence and
parameters on the guest's port head were **not** verified, because the
guest was unreachable):

- `omni_reorg.py` — the primary Omni reorg coverage named in the job.
- `omni_peg_reorg.py` — reorg-adjacent Omni coverage.
- `mempool_reorg.py` — reorg-adjacent Bitcoin Core coverage.
- `wallet_reorgsrestore.py` — reorg-adjacent wallet coverage.

A rerun still needs to state, per test: the exact command, the block
counts / reorg depths actually used versus the defaults, the duration,
and the pass/fail result with log excerpts for any failure.

## Task 3 — Stage 0 scripted regtest scenario

**Status: NOT RUN. Port-build Omni state hash: not obtained. Comparison: not done.**

The scenario (issuance → send → MetaDEx trade → STO) was not run on the
port build, so no port-build Omni state hash exists from this run.

Filed Stage 0 context, for the rerun's comparison target only (not a
measurement from this run): Stage 0 completed 17 Dec 2026 with an oracle
tip consensus hash at block 980,413 of
`1ce1212edc3279449a7c70488b02e6eaa5abe146ba2bef9c93f6d2f0060b925e` and zero
consensus mismatches over the full mainnet history. The Stage 0 baseline
artifact for the scripted regtest scenario was not reached from this seat
(a search of this report-only checkout did not surface that hash in a
Stage 0 baseline artifact), and the guest — the place the comparison was
to be made — was unreachable. A rerun must either reach the baseline
artifact from the guest or record the port build's hash and say the
baseline was not reachable, exactly as the job provides.

## Task 4 — Failures, divergences, crashes

No test failure, divergence, or crash was observed, because no test ran.
Nothing in this report is evidence that the port build passes the soak;
equally, nothing here is a consensus-relevant divergence, and no
port-blocking bug is reported from this run. Do not attempt a fix on the
basis of this report: there is no failing case to fix.

## Blocker evidence (exact)

Three independent checks from this sandbox, 19 Dec 2026:

1. SSH attempt (sandboxed shell):

```text
$ ssh -p 2223 -o ConnectTimeout=10 -o BatchMode=yes -o StrictHostKeyChecking=no ci@127.0.0.1 "echo SSH_OK; hostname; pwd"
ssh: connect to host 127.0.0.1 port 2223: Permission denied
EXIT:255
```

2. Verbose SSH attempt (same result, with the listener visible from the host):

```text
debug1: Connecting to 127.0.0.1 [127.0.0.1] port 2223.
debug1: connect to address 127.0.0.1 port 2223: Permission denied
ssh: connect to host 127.0.0.1 port 2223: Permission denied

  TCP    127.0.0.1:2223         0.0.0.0:0              LISTENING       27456
```

   The `LISTENING` line shows a process on the host does listen on
   127.0.0.1:2223, so the guest forward appears present outside the
   sandbox; the sandbox itself denies the connect.

3. Independent TCP probe corroborating the SSH result:

```text
$ Test-NetConnection -ComputerName 127.0.0.1 -Port 2223
ComputerName RemotePort TcpTestSucceeded PingSucceeded
------------ ---------- ---------------- -------------
127.0.0.1          2223            False          True
```

An attempt to run the SSH command outside the sandbox was also refused by
the session's approval configuration:

```text
tool denied: unsandboxed execution requires human approval, but approval prompts are disabled
```

So the block is this sandbox's network/approval policy, not a guest
authentication failure: the connection was denied before any SSH banner
or login. No credential was read or used.

## What remains (rerun checklist)

1. From a seat where `ssh -p 2223 ci@127.0.0.1` connects, record the exact
   guest head (`git -C ~/core32-0020/repo rev-parse HEAD` and branch) and
   confirm it against the filed `238b392c7f`.
2. Build the daemon and test binaries from that head in the guest
   (CMake line, `-DENABLE_IPC=OFF` unless Cap'n Proto ≥ 1.0 is present)
   and record the build result.
3. Run `omni_reorg.py` plus the reorg-adjacent tests above at a stated
   extended scale (block counts / reorg depths vs. defaults), regtest
   only, and record pass/fail counts and durations.
4. Run the Stage 0 scripted regtest scenario (issuance → send → MetaDEx
   trade → STO) on the port build; record its Omni state hash and the
   comparison against the Stage 0 baseline artifact if reachable from
   the guest, or state that it was not reachable.
5. On any failure, divergence, or crash, capture the exact test,
   parameters, and log excerpt in this file. A consensus-relevant
   divergence is a port-blocking bug by definition; report it, do not
   fix it in that job.

## Scope compliance

- Report-only change: this file under `doc/mastercoin/evidence/`. No
  `src/`, consensus, Rust, or test code was changed, so no adversarial
  attack tests are added by this job and the Omni-pitfalls security
  checklist items are N/A here (no funds, consensus, bridge, shielded,
  HTLC/swap, reserve, or indexer code is touched; items would apply to
  the rerun's test design, in particular reorg/rollback item 3).
- No pushes, no PRs, no GitHub comments, no tags, no branch deletions
  were made from this seat. No mainnet datadir was pointed at anything.
- This report does not declare the work QA-passed.
