# Stage 4 — Differential Slice 2 Verification and Slice 3 Scope

- **Deliverable:** independent verification of Lenovo job 20261219-2227
  (Stage 4 differential slice 2) and a ready-to-file slice-3 job spec.
  Docs only. No code was changed by this job.
- **System under verify:** `doc/mastercoin/evidence/STAGE4-DIFFERENTIAL-SLICE2.md`
  on branch `muse/2227-stage4-differential-slice2`.
- **Verification seat:** macOS sandbox, fresh clone of
  `mastercoin-MSC/mastercoin-core` in this job's workspace, 19 Dec 2026.
- **This branch:** `muse/20261219-2331-mcb-stage4-differential-slice2-verify-verify`,
  created from `origin/main`. Build status for the guest daemon:
  **NOT BUILT**. Guest dynamic test status: **NOT TESTED** (see §4).
  Local static differentials in §3 ran as recorded.
- This pack does not declare the work QA-passed. Muse owns QA verdicts.
  It states which checks exist and what they showed, nothing stronger.

## Headline verdict

Slice 2 is an honest NOT RUN report, and its local static claims
reproduce on this seat. Its guest half claims no build, no soak, and no
parse, so there is no fabricated guest result to contradict. Every
static number this verifier re-derived — freeze hashes, file counts,
activation heights, test and RPC presence — matches slice 2, with
three qualifications in §5 that slice 2 understates or phrases loosely.
None of them turns a slice-2 PASS into a FAIL, but the first one
belongs on the slice-3 scope.

The honest history matters here. Stage 4a and Stage 4b never ran:
their filings on `muse/20261217-1756-stage4a-soak-report` and
`muse/20261217-1757-stage4b-testnet-report` are NOT RUN reports, and
the earlier verification on `muse/20261219-0757-stage4-verify` reached
the same finding. Slice 2 inherits that status. No differential
result — clean rebuild, reorg soak, state-hash comparison, or testnet
parse — exists yet. Slice 3 in §8 is scoped to produce the first one,
from a seat that can reach the guest.

## 1. Provenance — exact branches and heads

All heads below were resolved with `git rev-parse` and `git log -1`
in the fresh clone for this job. Second-route check: `git ls-remote
origin` returned the same hash for the slice-2 branch.

| Ref | Head | Subject |
| --- | --- | --- |
| `origin/main` (base for this job) | `084df34991e1f84fb86fc325f4e3667ef629813e` | Merge pull request #543 from mastercoin-MSC/muse/20261219-1534-306-holder-harm |
| `origin/muse/2227-stage4-differential-slice2` (job 2227 output) | `0ed93f367a4f02966e73a7668cfe8dd4c081ff25` | test(port): Stage 4 differential slice 2 - guest still blocked, freeze clean |
| `origin/muse/2157-stage4-clean-rebuild` (predecessor, PR #627 filing) | `eb0d1e1afbdd6a7a00db618008e3c1143540a7a9` | test(port): Stage 4 clean rebuild evidence - guest NOT RUN, freeze clean |
| `origin/port/core-v32.1` (tree slice 3 will build) | `f160441ede13da4829ba1e32953bdd7f50f83e65` | Stage 2: port Omni Core hooks to Core 32.1, green build |
| Freeze manifest commit | `a7652ff0f001500131577809faf971f9db4494cb` | docs: consensus-surface freeze manifest for Core 32.1 port |
| Bitcoin Core 32.1 base cited by slice 2 | `f0de87f040621468b956f01f526a43a010310501` | (base of the port delta in §3.3) |

Diff shape, re-derived:

```text
$ git diff --stat origin/main...origin/muse/2227-stage4-differential-slice2
 .../evidence/STAGE4-DIFFERENTIAL-SLICE2.md | 295 +++++++++++++++++++++
 1 file changed, 295 insertions(+)
$ git diff --name-status origin/main...origin/muse/2227-stage4-differential-slice2
A	doc/mastercoin/evidence/STAGE4-DIFFERENTIAL-SLICE2.md
$ git log --oneline origin/main..origin/muse/2227-stage4-differential-slice2
0ed93f367a test(port): Stage 4 differential slice 2 - guest still blocked, freeze clean
```

One commit, one added evidence file, no code. The same shape holds
for the predecessor: `origin/main...origin/muse/2157-stage4-clean-rebuild`
adds only `doc/mastercoin/evidence/STAGE4-CLEAN-REBUILD.md` (252 lines).
Slice 2's header says its report branch was checked out at
`084df34991...` (== `origin/main` head). That is the base the filing
was written on; the branch tip a reader fetches is `0ed93f367a...`,
one commit ahead, adding the filing itself. The wording is loose but
not wrong. See §5.

## 2. Method

1. Cloned `mastercoin-MSC/mastercoin-core` fresh and resolved every
   branch and hash slice 2 cites (§1).
2. Read slice 2 in full from its branch tip with `git show`, plus its
   predecessor filing (PR #627) and the Stage 4a/4b verification.
3. Re-ran every build-free differential slice 2 ran, with an
   independently written script on this seat (§3). The script read
   blobs with `git show <ref>:<path>` and hashed raw bytes with
   SHA-256, so no working-tree checkout of the port was involved.
4. Spot-checked slice-2 claims at file and line in both trees (§3, §5).
5. Ran one mutation check against the freeze and height
   differentials (§6).
6. Probed the guest from this seat (§4). No credential was read or
   used, no guest file was read, and nothing was left running.
7. Walked the twelve-item security checklist against the slice-2
   diff (§7). No full test suite was run; only the targeted static
   checks named here ran.

## 3. Re-run results — targeted differential checks on this seat

Verdict key: PASS means the re-run reproduced slice 2's claim.
FAIL means it contradicted it. NOT RUN means the check needs the
guest daemon and did not execute here either.

| # | Check (slice-2 section) | This seat | Evidence |
| --- | --- | --- | --- |
| D1 | Freeze manifest re-verification (§3.1) | PASS | 172 rows, 167 unique paths, `checked=167 mismatches=0`, `set_equal True` |
| D2 | Mainnet activation heights match `main` (§3.3) | PASS, qualified (§5.1) | Six heights identical at file:line below; sentinel differs |
| D3 | File counts: `src/omnicore/` and `omni_*` functional tests (§3.3) | PASS | `main` 206 / 32, port 167 / 15, on both seats |
| D4 | Port delta over Core 32.1 base (§3.2) | PASS | 4 commits, `186 files changed, 55178 insertions(+)` |
| D5 | Omni-surface shortstat `main..port` (§3.3) | PASS | `144 files changed, 2710 insertions(+), 23727 deletions(-)` |
| D6 | Port-only / main-only file sets (§3.3) | PASS | Port-only is exactly the 3 files slice 2 names |
| D7 | Reorg-test presence (§3.4) | PASS | `omni_reorg.py` on port; `omni_peg_reorg.py` main-only |
| D8 | Tip RPC presence (§3.5) | PASS | Both RPCs implemented on the port head (file:line below) |
| D9 | Guest clean rebuild, `test_bitcoin`, reorg soak, Stage 0 scenario, testnet parse (§1–§2) | NOT RUN — NOT BUILT, NOT TESTED | Guest unreachable from this seat too (§4) |
| D10 | Stage 0 baseline hash is filed context only (§2, §3) | PASS as qualified | Hash appears only inside report branches, no baseline artifact (§5.4) |

### 3.1 Freeze manifest (D1)

The manifest lives at `FREEZE-MANIFEST.md` on commit `a7652ff0f0`
(branch `muse/20261218-port-freeze-manifest`); it freezes the tree at
`f160441ede13da4829ba1e32953bdd7f50f83e65`. This seat recomputed
SHA-256 over the raw committed bytes of every listed file at that
head and compared the listed set with `git ls-tree`:

```text
manifest_rows=172 unique_paths=167
tree_files=167 set_equal=True
extra_tree [] extra_manifest []
checked=167 mismatches=0
FREEZE_RESULT PASS
```

This reproduces slice 2 §3.1 exactly, including its refinement over
PR #627: the manifest lists 172 rows because the parser and
`rules.cpp` subset repeats after the 167-file full set, and the 167
unique paths are what `set_equal` compares. The port head has not
moved since the freeze, so the mechanical restart rule (any
frozen-file change restarts the mainnet differential) is not
triggered.

### 3.2 Activation heights (D2)

Mainnet `CMainConsensusParams` values, read at file:line on both
refs. The six heights slice 2 lists match exactly, and the seventh
height in the same block (STO) matches too:

| Constant | `origin/main` `src/omnicore/rules.cpp` | `origin/port/core-v32.1` `src/omnicore/rules.cpp` |
| --- | --- | --- |
| `MSC_SEND_BLOCK` | `249498` at line 258 | `249498` at line 245 |
| `MSC_DEX_BLOCK` | `290630` at line 259 | `290630` at line 246 |
| `MSC_SP_BLOCK` | `297110` at line 260 | `297110` at line 247 |
| `MSC_MANUALSP_BLOCK` | `323230` at line 261 | `323230` at line 248 |
| `MSC_STO_BLOCK` | `342650` at line 262 | `342650` at line 249 |
| `MSC_METADEX_BLOCK` | `400000` at line 263 | `400000` at line 250 |
| `MSC_SEND_ALL_BLOCK` | `395000` at line 264 | `395000` at line 251 |

The not-yet-active sentinel does not match. `origin/main` defines
`constexpr int NEVER_ACTIVATED_BLOCK = std::numeric_limits<int>::max();`
at `src/omnicore/rules.h:15` and uses it at `src/omnicore/rules.cpp:265`
and following. The port has no `NEVER_ACTIVATED_BLOCK` in its
`rules.h` and writes the literal `999999` instead, for example at
`src/omnicore/rules.cpp:252` (`MSC_BET_BLOCK = 999999;`). Slice 2
records the missing constant; what it does not spell out is the
consequence in §5.1.

### 3.3 File sets and port delta (D3–D6)

```text
origin/main:            src/omnicore=206  omni_functional=32
origin/port/core-v32.1: src/omnicore=167  omni_functional=15
$ git diff --shortstat origin/main..origin/port/core-v32.1 -- src/omnicore/
144 files changed, 2710 insertions(+), 23727 deletions(-)
$ git log --oneline f0de87f040..origin/port/core-v32.1
f160441ede Stage 2: port Omni Core hooks to Core 32.1, green build
de927bbee2 Stage 1: add CMake integration for Omni layer
238b392c7f Stage 1: consensus override and Core 32 trap fixes
a4118d6522 Stage 1: import Omni sources from develop (post-Epic-#1305 tree)
$ git diff --shortstat f0de87f040..origin/port/core-v32.1
186 files changed, 55178 insertions(+)
```

Port-only files under `src/omnicore/` are exactly
`src/omnicore/CMakeLists.txt`,
`src/omnicore/test/script_safeaddress_tests.cpp`, and
`src/omnicore/test/test_fees.sh`, as slice 2 §3.3 states. This seat
counted 42 main-only files there; slice 2 names representative ones
(`peg.cpp` / `peg.h`, `exoduscrowdsale.cpp` / `exoduscrowdsale.h`,
`doc/debug.md`, `doc/reducing-fees.md`, and the `qsb/` subtree),
and each named file is in fact main-only. No port-only consensus
source file exists. The port is the older `develop` (post-Epic-#1305)
import, not a copy of `main`, so file-identity equality does not
hold and slice 2 correctly does not claim it.

On the CMake line the Omni layer builds as the `bitcoin_omnicore`
static library: `add_library(bitcoin_omnicore STATIC EXCLUDE_FROM_ALL`
at `src/omnicore/CMakeLists.txt:6` on the port head, linking
`univalue` at `src/omnicore/CMakeLists.txt:63`. The daemon target is
`bitcoind`; there is no separate `omnicored` binary on this line.
The top-level file requires `cmake_minimum_required(VERSION 3.22)`
at `CMakeLists.txt:10`, so the guest's CMake 3.28.3 satisfies it.
That confirms the toolchain floor only; it does not confirm the
guest has it (see §4).

### 3.4 Reorg tests (D7)

```text
origin/main:            mempool_reorg.py, omni_peg_reorg.py, omni_reorg.py, wallet_reorgsrestore.py
origin/port/core-v32.1: mempool_reorg.py, omni_reorg.py, wallet_reorgsrestore.py
```

`test/functional/omni_reorg.py` on the port head is a 72-line,
2-node `OmniReorgTest`: `class OmniReorgTest` at
`test/functional/omni_reorg.py:10`, issuance at line 25, send at
line 33, the height-103 fork check at lines 53–56, and the
post-reorg balance assertion
`assert_equal(..., "1.00000000")` at lines 67–68. The primary
Stage 4a test exists in the tree slice 3 will build. It was not run
here, because no daemon exists on this seat for that tree.

`test/functional/omni_peg_reorg.py` exists only on `main`, exactly
as slice 2 §3.4 states, so the Stage 4a reorg-adjacent list as
originally filed cannot run verbatim on the port tree. Slice 3
must port that test first or record its absence as the reason for
the reduced list (§8).

### 3.5 Tip RPCs (D8)

Both Stage 4b tip RPCs are implemented on the port head in
`src/omnicore/rpc.cpp`: `omni_getinfo` at line 2590 and
`omni_getcurrentconsensushash` at line 2902, registered at lines
3032 and 3052. On `main` the same RPCs sit at
`src/omnicore/rpc.cpp:2845` and `src/omnicore/rpc.cpp:3147`.
Slice 2 says the consensus-hash RPC is backed by
`omnicore/consensushash.h`; the precise backing on the port head is
the `GetConsensusHash()` call at `src/omnicore/rpc.cpp:2927` in the
RPC body (tip hash read at lines 2925–2926). The header exists on
both refs. The Stage 4b collection commands therefore name real
RPCs; neither was called here, because no daemon ran.

### 3.6 Stage 2 green-build claim (context, not a result)

Slice 2 §2 quotes the Stage 2 commit message (989/990 `test_bitcoin`
cases, zero omnicore failures) as a recorded 15 Dec 2026 claim, not
a result of its run. This seat read the same message at
`f160441ede`: it records 37 omnicore suites, a clean build of
`bitcoind` + `test_bitcoin`, `989/990` cases passed, and
`27203799/27203799` assertions. Verbatim agreement confirms slice 2
quotes it faithfully. It still cannot stand in for the clean
rebuild, because the stale-object failure in job 1115 is what the
rebuild exists to exclude. Slice 2 says this, and it is right.

## 4. Guest dynamic checks — NOT RUN on this seat too

This seat is a macOS sandbox, not the Windows sandbox slice 2 ran
in, so its three probes cannot be reproduced byte-for-byte. The
equivalent probe here fails the same way — denied by the sandbox
before any banner:

```text
$ ssh -p 2223 -o ConnectTimeout=5 -o BatchMode=yes -o StrictHostKeyChecking=no ci@127.0.0.1 "echo SSH_OK"
ssh: connect to host 127.0.0.1 port 2223: Operation not permitted
SSH_EXIT:255
```

Windows reports `Permission denied` where macOS reports
`Operation not permitted`; both are the sandbox network policy
refusing the connect, not a guest authentication failure. This seat
therefore neither confirms nor contradicts slice 2's host-side
`LISTENING` observation (PID 26456), and it cannot inspect the
guest checkout `~/core32-0020/repo`, its head, its build tree, or
any datadir. Item by item, the guest half stays exactly where
slice 2 left it:

| Check | Slice-2 result | This verify |
| --- | --- | --- |
| Guest head confirmed | Blocked — unreachable | NOT RUN — unreachable here too |
| Clean rebuild from scratch | NOT RUN — NOT BUILT | NOT RUN — NOT BUILT |
| `build/src/test/test_bitcoin --report_level=short` | NOT RUN — binary NOT BUILT | NOT RUN |
| `omni_reorg.py` at extended scale (Stage 4a) | NOT RUN — 0 tests, 0 pass / 0 fail | NOT RUN |
| Reorg-adjacent tests | NOT RUN | NOT RUN |
| Stage 0 scenario + state-hash comparison | NOT RUN — no port hash obtained | NOT RUN |
| Testnet full parse + tip RPCs (Stage 4b) | NOT RUN — NOT MEASURED | NOT RUN — NOT MEASURED |
| Clean-build artifacts | NOT BUILT | NOT BUILT |

**Local rebuild is not a substitute and was not attempted.** This
seat has CMake 4.5.1 and `clang++`, so a local build is technically
possible, unlike slice 2's Windows seat. It would still measure
the wrong thing: a different tree (this clone, not the guest
checkout), a different toolchain (CMake 4.5.1, not the guest's
3.28.3), and a different operating system. Slice 2's reasoning on
this point is sound and this verify adopts it. Nothing was left
running, no datadir was created, and no credential was used.

## 5. Qualifications — where slice 2 understates or phrases loosely

### 5.1 The `999999` sentinel is a consensus-surface difference

Slice 2 §3.3 calls the missing `NEVER_ACTIVATED_BLOCK` constant a
header-surface difference and says it is not, by itself, a
consensus divergence verdict. The first half is verified (§3.2).
The second half needs one sentence more: `999999` is a reachable
mainnet height, while `std::numeric_limits<int>::max()` is not.
If the chain ever reached height 999999, the port would activate
the gated features (BET, STOv1, nonfungible, delegated issuance,
send-to-many, NFT) where `main` would not. That is a latent
consensus divergence with a far-future trigger, not a present one.
Slice 3 should carry it as an explicit decision item for the
maintainer — adopt `INT_MAX` semantics on the port, or document
`999999` as an intentional activation height. It does not block
the regtest or testnet differential, because neither chain is near
that height.

### 5.2 Testnet and regtest phrasing

Slice 2 §3.3 says testnet and regtest params are 0 on both refs.
For the six listed heights that is exact: both trees set them to 0
outside `CMainConsensusParams` (for example the port at
`src/omnicore/rules.cpp:294` and following). As a statement about
every parameter it is loose, because the sentinel fields are
`999999` on the port and `NEVER_ACTIVATED_BLOCK` on `main` in
several of those blocks too. Read slice 2's sentence as covering
the six heights it lists.

### 5.3 Report-branch head wording

Slice 2's header records its branch at `084df34991...`, which is
its base (`origin/main` head at writing time). The fetched branch
tip is `0ed93f367a...` (§1). A reader who checks out the branch and
runs `git rev-parse HEAD` gets the second value. Slice 3 filings
should record both, as this pack does, so the next verifier does
not have to re-derive which one the header meant.

### 5.4 Stage 0 baseline hash

Slice 2 repeats the filed oracle tip hash at block 980,413
(`1ce1212edc3279449a7c70488b02e6eaa5abe146ba2bef9c93f6d2f0060b925e`)
as filed context only, and says no Stage 0 baseline artifact
containing it was found in its checkout. This seat corroborates
that: `git log --all -S <hash>` finds the hash only in the four
report branches (slice 2, PR #627, the Stage 4 verification, and
Stage 4a). No baseline artifact exists in this repo to compare a
future port hash against. Slice 3 must solve this before the
Stage 0 comparison can run (§8).

### 5.5 Seat-specific claims not re-derivable here

Slice 2 §1 reports a Windows seat with no `cmake` on PATH, an
OpenSSH 9.5.6.5 client, and a host listener at PID 26456. Those are
facts about Lenovo's sandbox on 19 Dec 2026. This Mac seat cannot
re-derive them, and the PID in particular is stale by the time
anyone reads this. They are recorded here as UNSIGNED — plausible,
consistent with the predecessor filings, and contradicted by
nothing found — not as verified. The load-bearing claim, that the
sandbox rather than the guest blocks the connection, is
corroborated by the independent macOS failure in §4.

## 6. Mutation check

One mutation check ran on this seat, against the two differentials
that did pass. Target: `src/omnicore/rules.cpp` at the freeze head,
whose manifest hash is
`1ba325b4eb491cba482f75cc2418376dd47a2378e78a5d87f328365064330683`.

| Mutation | Freeze hash check | Height differential |
| --- | --- | --- |
| `MSC_SEND_BLOCK = 249498` → `249499` (+1 increment) | FAILS as required — mutated SHA-256 `a68a900af90e...` != manifest | FAILS as required — 249498 vs 249499 |
| Delete the `MSC_SEND_BLOCK = 249498;` line | FAILS as required — hash mismatch | First match falls to the testnet `0`, so the comparison reports 249498 vs 0 |
| Control: untouched `src/omnicore/consensushash.cpp` | PASS — hash matches manifest | n/a |

Result: **the checks catch the mutation.** Both the freeze
recomputation and the mainnet-height differential fail when a
critical activation value is incremented by one or deleted, and
the control file still passes. This is the property checklist
item 12 asks for, demonstrated against the static differentials.
It does not demonstrate that a daemon test fails, because no
daemon test has run yet; slice 3 §8 includes the runtime analogue
(a one-line activation mutation in the guest build tree must fail
`test_bitcoin` or the reorg soak, then be reverted and rebuilt).

## 7. Security checklist

Scope note: the slice-2 diff adds one evidence document and touches
no `src/`, consensus, Rust, or test code. Items about funds,
script, shielded-pool, HTLC/swap, reserve, or indexer behaviour
therefore have nothing to pass or fail in this diff. Where the
underlying port surface gives this verify something static to
check, the reason says what was checked and what remains open.

| # | Item | Verdict | Reason |
| --- | --- | --- | --- |
| 1 | Balances belong to addresses, not coins; absolute CLTV, not CSV | N/A | Docs-only diff; no balance, HTLC, or timelock code touched or assessed by slice 2 or this verify |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only; reject Exodus, lock, empty | N/A | No parser or script code in the diff; slice 2 did not re-check the parser, and this verify did not either — slice 3 does not cover it (guest differential only) |
| 3 | Reorg and rollback of every credit | FAIL — not demonstrated | `omni_reorg.py` exists on the port head (§3.4) but has never run against a port build; 0 tests, 0 pass / 0 fail in slice 2 and here. Not a code failure — a missing run, which slice 3 §8 closes |
| 4 | Replay of deposits, bundles, leaves | FAIL — not demonstrated | No replay check ran; the Stage 0 scenario that would exercise it never executed (§4). Same status as item 3 |
| 5 | Nullifiers and seeds bound to the note | N/A | The port tree has no shielded pool (no `qsb/` subtree, §3.3); nothing in the diff touches note, nullifier, or seed code |
| 6 | Anchors checked against real roots | N/A | No shielded or anchor code in the port tree or the diff |
| 7 | Network bound and compared | PASS (static half only) | Mainnet activation heights and network parameter blocks were compared across both trees at file:line (§3.2, §5.2); daemon-side network binding was not run and remains part of slice 3 |
| 8 | Untrusted counts capped before allocating | N/A | No count, allocation, or parsing code in the diff; the freeze count (167 files) is a manifest property, not an untrusted input |
| 9 | Crash consistency; reserve before broadcast | N/A | No wallet, broadcast, or persistence code touched; no daemon ran, so no crash path was exercised |
| 10 | Bounds at `0xffff`, `i64::MAX`, zero | FAIL — one discrepancy found | The not-yet-active sentinel is `i64`-scale `INT_MAX` on `main` (`rules.h:15`) but the reachable literal `999999` on the port (`rules.cpp:252`). Far-future trigger, maintainer decision item (§5.1); no `0xffff` or zero-bound issue found in what was checked |
| 11 | Exact script push encodings; `OP_FALSE` empty push; pinned preimage sizes | N/A | No script-construction or preimage code in the diff; not re-checked by slice 2 or this verify |
| 12 | Mutation check: deleting a critical increment fails a test | PASS (static) | §6: +1 and deletion of the `MSC_SEND_BLOCK` assignment both fail the freeze hash check and the height differential; control file passes. Runtime analogue assigned to slice 3 |

No item is marked PASS on the strength of slice 2's word alone.
Items 3 and 4 fail as *verification* items because the runs they
need do not exist; that is the central open fact of Stage 4, and
slice 2 reports it honestly.

## 8. Slice 3 — ready-to-file job spec

**Status: ready to file, with one precondition and one blocker to
name in the filing.** The precondition is a seat that can reach the
guest. The blocker is the missing Stage 0 baseline artifact
(§5.4), which gates one of the six work items, not the other five.

### 8.1 Filing header

```text
builder: muse-code
run_on: lenovo (host terminal, not a sandboxed agent shell)
model: muse-wonder-1.0
max_runtime_min: 240
repo: mastercoin-MSC/mastercoin-core
branch: muse/<filed-at-filing>-stage4-differential-slice3
base: origin/main

# Job: Stage 4 differential slice 3 — first guest run (successor to job 2227)

Job 2227 (slice 2, branch muse/2227-stage4-differential-slice2 at
0ed93f367a) and its verification (STAGE4-DIFF-SLICE2-VERIFY.md)
established that every guest dynamic check is still NOT RUN because
sandboxed shells cannot connect to the linux-ci guest at
ssh -p 2223 ci@127.0.0.1, while every local static differential
passes (freeze clean at f160441ede, activation heights match main,
omni_reorg.py and both tip RPCs present on the port head). This job
runs the guest half for the first time. Deliverable: evidence doc
doc/mastercoin/evidence/STAGE4-DIFFERENTIAL-SLICE3.md on this
job's new branch. Docs and evidence only — fix nothing inside the
measurement job; any divergence, mismatch, or crash is a
port-blocking bug to record with height and log excerpt.
```

### 8.2 Scope (in order; stop and record at the first blocker)

1. **Seat gate.** From the Lenovo host terminal (outside any agent
   sandbox), confirm `ssh -p 2223 ci@127.0.0.1 "echo SSH_OK"` exits
   0. If it does not, file the honest negative with the probe output
   and stop; do not substitute any other tree or toolchain.
2. **Guest head.** In `~/core32-0020/repo`: record `git rev-parse
   HEAD`, `git status --porcelain`, and `git rev-parse
   --abbrev-ref HEAD` verbatim. Expect head
   `f160441ede13da4829ba1e32953bdd7f50f83e65`, clean status, branch
   `port/core-v32.1`. Any mismatch is recorded, not repaired, unless
   the tree is dirty only with build output.
3. **Clean rebuild.** `rm -rf build`, then
   `cmake -B build -DENABLE_IPC=OFF` (CMake 3.28.3; omit the flag
   only if Cap'n Proto >= 1.0 is installed), then
   `cmake --build build -j"$(nproc)" --target bitcoind test_bitcoin`.
   Record `build/src/bitcoind --version` verbatim. No stale objects:
   the `rm -rf` is the point (job 1115 univalue lesson).
4. **Unit differential.** `build/src/test/test_bitcoin
   --report_level=short`. Record case and assertion counts and any
   failure verbatim. Compare against the Stage 2 recorded claim
   (989/990 cases, zero omnicore failures) as context only.
5. **Regtest reorg soak (Stage 4a).**
   `build/test/functional/test_runner.py omni_reorg.py
   mempool_reorg.py wallet_reorgsrestore.py`, then `omni_reorg.py`
   at extended scale (larger reorg depth and block count than the
   103/104-block default; record the scale used). `omni_peg_reorg.py`
   is main-only: port it first in a separate change, or record its
   absence as the reason for the reduced list. Never point any
   binary at a mainnet datadir; regtest only.
6. **Runtime mutation check.** In the guest build tree only:
   increment `MSC_SEND_BLOCK` by one in `src/omnicore/rules.cpp`,
   rebuild `test_bitcoin`, and confirm at least one omnicore suite
   or the reorg soak fails. Then revert, rebuild clean, and confirm
   green again. Record both runs. This is the daemon-side analogue
   of the static mutation check in the slice-2 verification.
7. **Stage 0 scenario + state hash.** Run the scripted scenario
   (issuance, send, MetaDEx trade, STO) per the Stage 4a rerun
   checklist and record the Omni state hash at the scenario tip.
   **Blocker:** no Stage 0 baseline artifact exists in the repo
   (§5.4 of the verification). Before this item can pass, a
   maintainer must supply the baseline artifact or re-derive the
   baseline hash from the Stage 0 seat. If it is still missing,
   record the obtained port hash, mark the comparison BLOCKED,
   and continue to item 8; do not treat the filed hash
   `1ce1212e...b925e` as a verified baseline.
8. **Testnet parse (Stage 4b).** Fresh `-testnet -txindex=1`
   datadir on the guest, full parse with the clean-built daemon.
   Poll `omni_getinfo` and `getblockcount`; at tip record both,
   plus `omni_getcurrentconsensushash`, the count of
   `consensus hash mismatch` lines in the debug log, wall time,
   and any anomaly verbatim. Record the concrete binary and
   datadir paths used (the Stage 4b filing left them as
   placeholders).
9. **Sentinel decision item.** File the `999999` vs `INT_MAX`
   finding (§5.1) as a named maintainer decision in the evidence
   doc: adopt `INT_MAX` semantics on the port, or document `999999`
   as intentional. This job records the decision need; it does not
   change `rules.cpp`.

### 8.3 Commands (exact, guest seat)

```sh
ssh -p 2223 ci@127.0.0.1 "echo SSH_OK; hostname; pwd"
cd ~/core32-0020/repo
git rev-parse HEAD; git status --porcelain; git rev-parse --abbrev-ref HEAD
rm -rf build
cmake -B build -DENABLE_IPC=OFF
cmake --build build -j"$(nproc)" --target bitcoind test_bitcoin
build/src/bitcoind --version
build/src/test/test_bitcoin --report_level=short
build/test/functional/test_runner.py omni_reorg.py mempool_reorg.py wallet_reorgsrestore.py
# extended-scale omni_reorg.py per Stage 4a checklist; record scale
# Stage 0 scenario per STAGE4A-REGTEST-SOAK.md checklist; record tip state hash
# testnet: fresh datadir, then at tip:
#   omni_getinfo, omni_getcurrentconsensushash, getblockcount,
#   grep -c "consensus hash mismatch" <datadir>/testnet3/debug.log (path as used)
```

### 8.4 Pass criteria

- Seat gate exits 0 and guest head is
  `f160441ede13da4829ba1e32953bdd7f50f83e65` on `port/core-v32.1`,
  clean. Anything else is a recorded finding, not a pass.
- Clean build exits 0 from an empty `build/`; `--version` output
  recorded verbatim.
- `test_bitcoin`: zero omnicore failures. Any failure is quoted
  verbatim with suite and case.
- Reorg soak: all run tests pass at default and extended scale;
  post-reorg balances equal on both nodes (the
  `omni_reorg.py:67` assertion). `omni_peg_reorg.py` either ran
  (after a separate port) or its absence is the recorded reason.
- Runtime mutation: mutated build fails, reverted build passes.
  Both results recorded.
- Stage 0: port state hash equals the supplied baseline hash, or
  the item is marked BLOCKED on the missing baseline artifact with
  the port hash recorded. The filed hash alone is not a baseline.
- Testnet: parse reaches tip; `consensus hash mismatch` count is
  0; tip `omni_getinfo` and `omni_getcurrentconsensushash` recorded
  verbatim with height and wall time.
- Any consensus hash mismatch, divergence, or crash at any height
  fails the job's differential and is recorded with height and log
  excerpt as a port-blocking bug. It is never fixed inside this
  measurement job.
- Docs-only filing: one evidence doc on the job's new branch,
  DCO sign-off, draft PR against `main` if push works from that
  seat. No merges, no force-push, no tags, no GitHub comments.
  State NOT BUILT or NOT TESTED plainly for anything that did not
  run, and make no audit or red-team claim.

### 8.5 What blocks slice 3 today

Two things, neither of them code. First, seat access: sandboxed
agent shells on both the Windows and macOS seats are denied the
guest connection by network policy (§4), so the job must run from
the Lenovo host terminal or another seat whose `ssh -p 2223`
connects. Second, the Stage 0 baseline artifact (§5.4) gates work
item 7 only. Everything else in §8.2 can run the first time the
seat gate passes. If the seat gate still fails at filing time,
the correct slice-3 output is another honest negative with fresh
probe output — not a substituted local build.

## 9. Scope compliance

- Docs-only change: this file under `doc/mastercoin/rereview/`.
  Scratch verification scripts ran from `/tmp` and are not part of
  this change. No `src/`, consensus, Rust, or test code was
  changed, so no adversarial attack tests are added by this job.
- No audit or red-team claim is made anywhere in this pack. The
  only PASS verdicts recorded are the mechanical recomputations in
  §3 and §6, which are hash and text comparisons, not audit
  verdicts.
- Nothing was left running. No mainnet datadir was pointed at
  anything. No credential was read, printed, or copied.
- Build status: **NOT BUILT** (guest daemon). Test status:
  **NOT TESTED** (guest dynamic checks). Local static checks in
  §3 and the mutation check in §6 ran as recorded.
