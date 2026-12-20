# Verify pack — PR #632 (Stage 4 differential slice 2, successor to #627)

- **Job:** `20261219-2260-mcb-verify-632-633` (Muse seat, Mac). Docs only;
  this file changes no code.
- **Purpose:** verdict-ready evidence for Muse's QA decision on PR #632.
  This pack audits every claim in PR #632 against the output behind it.
  It makes no audit or red-team claim and declares no QA verdict — Muse
  owns verdicts.
- **Date:** 19 Dec 2026. **Build status: NOT BUILT. Test status: NOT
  TESTED** (guest dynamic checks); local static checks ran as recorded
  below. No daemon was started and no guest was reached from this seat.
- **Subject under review:** PR #632, branch
  `muse/2227-stage4-differential-slice2`, head
  `0ed93f367a4f02966e73a7668cfe8dd4c081ff25`, one docs-only commit adding
  `doc/mastercoin/evidence/STAGE4-DIFFERENTIAL-SLICE2.md` (295 lines).
  Successor evidence to PR #627 (`muse/2157-stage4-clean-rebuild`,
  head `eb0d1e1afbdd6a7a00db618008e3c1143540a7a9`, adding
  `STAGE4-CLEAN-REBUILD.md`, 252 lines). Both diffs re-verified with
  `git diff --stat origin/main..<head>` in this run.

## 1. Claim-by-claim audit (PR #632 §Summary + §3)

All numbers below were spot-checked from local `origin/*` refs in this
run; the command behind each is named so the check can be re-run.

| #632 claim | This run | Result |
|---|---|---|
| Report base `084df34991e1…` == `origin/main` head | `git rev-parse origin/main` → `084df34991e1f84fb86fc325f4e3667ef629813e` | REPRODUCES |
| Port / freeze head `f160441ede13…` (`origin/port/core-v32.1`) | `git rev-parse origin/port/core-v32.1` → `f160441ede13da4829ba1e32953bdd7f50f83e65` | REPRODUCES |
| Freeze manifest commit `a7652ff0f0` (`muse/20261218-port-freeze-manifest`) | `git rev-parse` → `a7652ff0f001500131577809faf971f9db4494cb` | REPRODUCES |
| §3.2 port delta: 4 commits, `186 files changed, 55178 insertions(+)` over `f0de87f040` | `git log --oneline f0de87f040..origin/port/core-v32.1` (4 commits) + `git diff --shortstat` → `186 files changed, 55178 insertions(+)` | REPRODUCES |
| §3.3 Omni files `main` 206 vs port 167; diff `144 files, 2710+/23727−` | `git ls-tree -r --name-only <ref> -- src/omnicore/` → 206 / 167; `git diff --shortstat … -- src/omnicore/` → identical | REPRODUCES |
| §3.3 `omni_*` functional tests `main` 32 vs port 15 | `git ls-tree --name-only <ref> test/functional/` → 32 / 15; port list matches §3.4's 15 names exactly | REPRODUCES |
| §3.3 activation heights match (`249498, 290630, 297110, 323230, 400000, 395000`); `NEVER_ACTIVATED_BLOCK` on `main` only | `rules.cpp` values identical on both refs; `NEVER_ACTIVATED_BLOCK` present in `rules.h` on `main`, absent on port | REPRODUCES |
| §3.3 port-only files: `CMakeLists.txt`, `test/script_safeaddress_tests.cpp`, `test/test_fees.sh`; `main`-only incl. `peg.*`, `exoduscrowdsale.*`, `doc/*`, `qsb/` | Set difference of the two `ls-tree` listings → exactly those 3 port-only files; named `main`-only files present | REPRODUCES |
| §3.4 `omni_reorg.py` present on port; `omni_peg_reorg.py` `main`-only | Port reorg set `{mempool_reorg, omni_reorg, wallet_reorgsrestore}`; `main` adds `omni_peg_reorg.py` | REPRODUCES |
| §3.5 tip RPCs `omni_getinfo`, `omni_getcurrentconsensushash` on port head | Both strings present in port `src/omnicore/rpc.cpp` | REPRODUCES |
| §3.1 freeze recomputation: 172 manifest rows, 167 tree files, `mismatches=0`, `set_equal True` | Independent SHA-256 recomputation over committed blobs at `f160441e…` vs `FREEZE-MANIFEST.md` at `a7652ff0…` — see §2 | SEE §2 |
| §2 Stage 0 oracle hash `1ce1212e…` has no baseline artifact in checkout (“filed context only”) | `git grep -l <hash> origin/main origin/port/core-v32.1` → no matches; per-file recomputation run also grepped both refs with no hits | REPRODUCES (as an absence claim; no PASS rests on it) |

No number in §3 that this job checked failed to reproduce.

## 2. Freeze-manifest recomputation (§3.1)

Recomputed independently in this run, two ways that agree:
(1) per-file `git show f160441e…:<path>` + SHA-256 against every row
parsed from `FREEZE-MANIFEST.md` at `a7652ff0…`, and (2) bulk
`git archive f160441e… src/omnicore` extraction hashed the same way.
Both give:

```text
manifest rows (parsed)  172
unique paths            167
tree files at f160441e  167
mismatches              0
set_equal               True
```

**REPRODUCES.** The 172-vs-167 gap is the manifest's parser/`rules.cpp`
subset listed a second time after the 167-file full set, exactly as
PR #632 describes; the frozen set equals the tree set and no frozen
file has moved, so the mechanical restart rule is not triggered. This
is a hash check over committed blobs, not an audit verdict. The §3.1
PASS is therefore earned by output that exists; it is the only PASS
in the pack (see §4).

## 3. NOT RUN audit — every item names its blocker

PR #632 marks seven guest items NOT RUN / NOT BUILT / NOT MEASURED.
Each names the same blocker — the linux-ci guest at
`ssh -p 2223 ci@127.0.0.1` unreachable from the author's sandbox — with
three corroborating probes (§1): SSH `Permission denied` (exit 255,
before any banner), `Test-NetConnection … TcpTestSucceeded: False`,
and a host-side `netstat` showing `127.0.0.1:2223 LISTENING` (PID
26456) with live `ESTABLISHED` sessions. The inference “sandbox
network policy, not guest-down” follows from those three together.

- **Blocker named for every NOT RUN: YES.** Guest head, clean rebuild,
  `test_bitcoin`, `omni_reorg.py` at scale, reorg-adjacent tests,
  Stage 0 scenario + hash comparison, testnet parse + tip RPCs, and
  both clean-build artifacts each carry NOT RUN/NOT BUILT/NOT
  MEASURED with the §1 blocker. None is silently skipped.
- **Probe evidence present: YES, as filed output.** The three probe
  transcripts are quoted verbatim in §1 with timestamps.
- **Reproducibility from this seat: NOT REPRODUCED — and not
  expected to be.** The probes ran in the author's Windows sandbox
  (OpenSSH `C:\WINDOWS\System32\OpenSSH\ssh.exe`, PowerShell
  cmdlets); this Mac seat cannot re-run them against the same guest.
  As a same-class probe, this run attempted
  `ssh -p 2223 -o ConnectTimeout=5 -o BatchMode=yes ci@127.0.0.1`
  from the Mac sandbox and got
  `ssh: connect to host 127.0.0.1 port 2223: Operation not permitted`
  — the same “denied before banner” failure mode, corroborating that
  sandboxed seats are blocked, without confirming the Lenovo host's
  listener state (PID 26456, `ESTABLISHED` sessions remain
  **UNVERIFIED** from here). The guest head `f160441e…` is likewise
  “neither confirmed nor contradicted in the guest,” as §2 states.
- **Local-rebuild substitution correctly refused:** §1 notes no
  `cmake` on the author's PATH and no WSL; building a different tree
  on a different toolchain would not measure the guest's CMake 3.28.3
  line. From this seat `cmake` *is* present (4.5.1), which changes
  nothing: the system under test is the guest checkout
  (`~/core32-0020/repo`, `port/core-v32.1`), not any local tree, so no
  local build was substituted here either. **NOT BUILT** stands.

## 4. No pass claimed for anything not run

- The only PASS in PR #632 is §3.1's mechanical freeze-manifest hash
  recomputation — a static check that did run. §5 states this
  explicitly (“a hash check, not an audit verdict”).
- “Divergence / crash observed: None observed, because nothing ran”
  is correctly *not* presented as evidence of no divergence.
- The Stage 2 commit message's historical green build (989/990,
  15 Dec 2026) is labelled “a recorded claim … not a result of this
  run” and not counted as a pass. Correct.
- Follow-up commands (§4) are labelled as collection instructions for
  a future seat, not as results. Correct.
- New slice-2 findings that *reduce* the filed plan (e.g.
  `omni_peg_reorg.py` absent on the port head, so Stage 4a cannot run
  verbatim) are reported as findings, not hidden. Correct.

## 5. Security checklist (job items 1–12) — for PR #632 as filed

PR #632 changes one documentation file; no `src/`, consensus, Rust, or
test code. N/A item by item (PR #632 §5 reaches the same conclusion;
items 3 and 8 govern the *design* of the §4 follow-up guest run, not
this report, as §5 also notes).

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses not coins; absolute CLTV not CSV | N/A | Docs-only; no balance/address/timelock code changed. |
| 2 | Mainnet Omni ignores witness outputs (P2PKH/P2SH only; reject Exodus/lock/empty) | N/A | Docs-only; no output parsing changed. |
| 3 | Reorg/rollback of every credit | N/A | Docs-only. Governs the §4 follow-up reorg soak design; no credit or rollback code touched or run. |
| 4 | Replay of deposits/bundles/leaves | N/A | Docs-only; no replay path changed or run. |
| 5 | Nullifiers/seeds bound to the note | N/A | Docs-only; no shielded-pool code touched. |
| 6 | Anchors checked against real roots | N/A | Docs-only; no anchor/root code touched. |
| 7 | Network bound and compared | N/A | Docs-only; no network code touched. |
| 8 | Untrusted counts capped before allocating | N/A | Docs-only. Governs the §4 follow-up fresh-parse design; no count handling changed. |
| 9 | Crash consistency — reserve before broadcast | N/A | Docs-only; no broadcast or persistence path touched. |
| 10 | Bounds at 0xffff / i64::MAX / zero | N/A | Docs-only; no bound/amount code touched. |
| 11 | Exact script push encodings; OP_FALSE empty push; pinned preimage sizes | N/A | Docs-only; no script encoding touched. |
| 12 | Mutation check — deleting a critical increment fails a test | N/A | Docs-only; no test added, changed, or run. |

No audit or red-team claim is made in this pack. Guest dynamic checks:
**NOT RUN / NOT BUILT / NOT TESTED** (guest unreachable, §3). Local
static checks: ran as recorded in §1–§2.

## 6. Bottom line for the QA decision

- Every §3 static number spot-checked reproduces from `origin/*`
  refs; pins reproduce. The sole PASS (freeze hashes) is scoped to
  what ran — see §2 for this job's independent recomputation.
- Every NOT RUN names its blocker with quoted probe evidence; no
  pass is claimed for anything not run. The Lenovo-side probe details
  (listener PID, established sessions) are UNVERIFIED from this Mac
  seat; the blocker *class* (sandbox denies pre-banner) was
  corroborated locally.
- Residual risk is exactly what PR #632 says it is: the guest clean
  rebuild and all dynamic differentials remain outstanding until a
  seat with guest access runs §4. This pack declares no QA verdict;
  Muse owns the verdict.
