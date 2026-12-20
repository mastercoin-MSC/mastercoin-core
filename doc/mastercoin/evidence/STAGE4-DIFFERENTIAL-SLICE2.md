# Stage 4 — Differential Slice 2 (Successor Evidence to PR #627)

- **Status: guest items still NOT RUN — NOT BUILT, NOT TESTED in the guest.**
  This pack takes every item PR #627 (`STAGE4-CLEAN-REBUILD.md` on
  `muse/2157-stage4-clean-rebuild`, commit `eb0d1e1afb`) marked
  NOT RUN / NOT BUILT / blocked and either runs it in the linux-ci guest
  or records the exact current blocker. The guest could not be reached
  from this job's sandbox either, so items 1–7 below remain (b) —
  blocked, with fresh probe output from this run. Local static
  differentials that need no guest and no build **did** re-run and are
  recorded in §3; they do not substitute for the guest rebuild.
- Job: `test(port): Stage 4 differential slice 2 (successor evidence to
  PR #627)`.
- Recorded: 19 Dec 2026, 22:27 -05:00 (host clock at probe time).
- Report branch checked out for this job:
  `muse/2227-stage4-differential-slice2` at
  `084df34991e1f84fb86fc325f4e3667ef629813e` (== `origin/main` head here).
- System under test (not reached): linux-ci guest at
  `ssh -p 2223 ci@127.0.0.1`, checkout `~/core32-0020/repo` on branch
  `port/core-v32.1`, CMake 3.28.3 (per the Stage 4a/4b filings). Per the
  job instructions, no other tree was substituted for the guest checkout.
- No soak or testnet evidence is claimed: none was produced in this run.

## Summary

| Item (PR #627 status) | Slice-2 result |
| --- | --- |
| Guest head confirmed (None — unreachable) | Still blocked — guest unreachable (see §1) |
| Clean rebuild from scratch, no stale objects (NOT RUN — NOT BUILT) | NOT RUN — NOT BUILT (same blocker) |
| `omni_reorg.py` at extended scale, Stage 4a (NOT RUN) | NOT RUN — no daemon; test file confirmed present on port head (§3.4) |
| Reorg-adjacent tests (NOT RUN) | NOT RUN; one named test does not exist on the port head at all (§3.4) |
| Stage 0 scripted scenario + state-hash comparison (NOT RUN) | NOT RUN — no port hash obtained, no comparison made |
| Testnet full parse + tip RPCs, Stage 4b (NOT RUN — NOT MEASURED) | NOT RUN — NOT MEASURED; both tip RPCs confirmed present on port head (§3.5) |
| Clean-build artifacts `build/src/bitcoind`, `build/src/test/test_bitcoin` (NOT BUILT) | NOT BUILT |
| Local static differentials (RUN) | Re-run — freeze manifest clean; activation heights match `main`; file-set gaps named (§3) |
| Divergence / crash observed | None observed, because nothing ran in the guest; this is not evidence of no divergence |

## 1. Clean rebuild attempt in the guest — NOT RUN (blocker unchanged)

The attempt could not start, because SSH from this sandbox to the guest
was denied before any banner or login — the same failure mode recorded
by PR #627 and by the Stage 4a/4b filings. Three corroborating probes
from this sandbox, 19 Dec 2026 22:27 -05:00:

1. SSH attempt (sandboxed shell, OpenSSH
   `C:\WINDOWS\System32\OpenSSH\ssh.exe` 9.5.6.5):

```text
$ Get-Date -Format "yyyy-MM-dd HH:mm:ss K"
2026-12-19 22:27:00 -05:00
$ ssh -p 2223 -o ConnectTimeout=10 -o BatchMode=yes -o StrictHostKeyChecking=no ci@127.0.0.1 "echo SSH_OK; hostname; pwd"
ssh: connect to host 127.0.0.1 port 2223: Permission denied
SSH_EXIT:255
```

2. Independent TCP probe (same run):

```text
$ Test-NetConnection -ComputerName 127.0.0.1 -Port 2223
ComputerName     : 127.0.0.1
RemotePort       : 2223
TcpTestSucceeded : False
PingSucceeded    : True
```

3. Host-side listener check (same shell, immediately after):

```text
$ netstat -ano | Select-String "2223"
  TCP    127.0.0.1:2223         0.0.0.0:0              LISTENING       26456
  TCP    127.0.0.1:2223         127.0.0.1:49687        ESTABLISHED     26456
  TCP    127.0.0.1:2223         127.0.0.1:62747        ESTABLISHED     26456
```

The `LISTENING` line (PID 26456, unchanged from PR #627's probe) plus
live `ESTABLISHED` sessions show a process on the host does listen on
127.0.0.1:2223 and other host-side clients are connected. The block is
therefore this sandbox's network policy, not a guest authentication
failure and not evidence the guest is down: the connection is denied
before any SSH banner. No credential was read or used, no guest file
was read, and no build was started. Per the job instructions this
honest negative is the deliverable for the guest half; there was no
retry loop beyond the corroborating probes above.

**Local rebuild is not a substitute and was not attempted:** this seat
is Windows with no `cmake` on PATH (`cmake --version` →
`The term 'cmake' is not recognized`), the sandbox cannot start WSL,
and the system under test is the guest's Linux CMake 3.28.3 line.
Building any local tree here would measure a different tree on a
different toolchain, so §3 is limited to static, build-free
differentials.

## 2. Guest dynamic checks — NOT RUN (item by item)

| Check (PR #627 wording) | Slice-2 result |
| --- | --- |
| Guest head (`git rev-parse HEAD`, `git status --porcelain`, branch in `~/core32-0020/repo`) | NOT RUN — guest unreachable; expected head from local ref remains `f160441ede13da4829ba1e32953bdd7f50f83e65` (`origin/port/core-v32.1`), neither confirmed nor contradicted in the guest |
| Clean rebuild: `rm -rf build`, `cmake -B build -DENABLE_IPC=OFF`, `cmake --build build --target bitcoind test_bitcoin`, `bitcoind --version` | NOT RUN — NOT BUILT |
| `build/src/test/test_bitcoin --report_level=short` (omnicore suites included) | NOT RUN — binary NOT BUILT |
| `omni_reorg.py` at extended scale (Stage 4a) | NOT RUN — no daemon; 0 tests, 0 pass / 0 fail |
| Reorg-adjacent tests (`omni_peg_reorg.py`, `mempool_reorg.py`, `wallet_reorgsrestore.py`) | NOT RUN; `omni_peg_reorg.py` is absent on the port head (see §3.4), so the Stage 4a plan as filed cannot run verbatim on the tree the follow-up job will build |
| Stage 0 scripted scenario (issuance → send → MetaDEx trade → STO) + Omni state hash vs Stage 0 baseline (oracle tip hash at block 980,413: `1ce1212edc3279449a7c70488b02e6eaa5abe146ba2bef9c93f6d2f0060b925e`) | NOT RUN — no port hash obtained, no comparison made. The baseline hash remains filed context only; no Stage 0 baseline artifact containing it was found in this checkout (same finding as the Stage 4 verification filing) |
| Testnet full parse, `consensus hash mismatch` count, `omni_getinfo` / `omni_getcurrentconsensushash` at tip (Stage 4b) | NOT RUN — NOT MEASURED. No height reached, no datadir created, nothing left running |
| Clean-build artifacts (`build/src/bitcoind`, `build/src/test/test_bitcoin` on the CMake line) | NOT BUILT |

The Stage 2 commit message at the port head records a green build at
that time (989/990 `test_bitcoin` cases, zero omnicore failures). That
is a recorded claim from 15 Dec 2026, **not** a result of this run, and
the stale-object failure in job 1115 is precisely why it cannot stand
in for the clean rebuild these jobs ask for.

## 3. Local static differentials — RUN (no guest, no build)

All checks below ran against local `origin/*` refs in this checkout on
19 Dec 2026. They verify that the tree a follow-up job will rebuild is
the frozen one; they do not exercise a running daemon.

### 3.1 Freeze manifest re-verification — PASS (clean)

Recomputed SHA-256 over the raw committed bytes of every file listed in
`FREEZE-MANIFEST.md` (commit `a7652ff0f0`, branch
`muse/20261218-port-freeze-manifest`) at the pinned freeze head
`f160441ede13da4829ba1e32953bdd7f50f83e65`, and compared the listed set
against `git ls-tree` at that head:

```text
$ python .stage4-freeze-verify2.py   (scratch script, removed after the run)
manifest_entries 172
checked=172 mismatches=0
tree_files 167
set_equal True
extra_tree []
extra_manifest []
```

Findings: the port head has not moved since the freeze
(`origin/port/core-v32.1` still resolves to
`f160441ede13da4829ba1e32953bdd7f50f83e65`), all frozen files still
hash clean, and the frozen set equals the tree set. The manifest lists
172 rows because the parser/`rules.cpp` subset is listed again after
the 167-file full set; the 167 unique paths are what `set_equal`
compares. The mechanical restart rule (any frozen-file change restarts
the mainnet differential) is not triggered. This independently
reproduces PR #627 §3.1 (which reported `checked=167 mismatches=0`)
with the duplicate listing rows counted explicitly.

### 3.2 Port delta over the Bitcoin Core 32.1 base

```text
$ git log --oneline f0de87f040..origin/port/core-v32.1
f160441ede Stage 2: port Omni Core hooks to Core 32.1, green build
de927bbee2 Stage 1: add CMake integration for Omni layer
238b392c7f Stage 1: consensus override and Core 32 trap fixes
a4118d6522 Stage 1: import Omni sources from develop (post-Epic-#1305 tree)
$ git diff --stat f0de87f040..origin/port/core-v32.1   (tail)
186 files changed, 55178 insertions(+)
```

Unchanged from PR #627 §3.2. On the CMake line the Omni layer builds as
the `bitcoin_omnicore` static library (`src/omnicore/CMakeLists.txt`,
linking `univalue` among others — the library whose stale object killed
job 1115 slice-3) and the daemon target is `bitcoind`; there is no
separate `omnicored` binary on this line.

### 3.3 `main` (24.1) vs port (32.1) Omni surface — gaps named, not hidden

```text
$ git ls-tree -r --name-only <ref> -- src/omnicore/ | Measure-Object
origin/main:              206 files
origin/port/core-v32.1:   167 files
$ git diff --shortstat origin/main..origin/port/core-v32.1 -- src/omnicore/
144 files changed, 2710 insertions(+), 23727 deletions(-)
$ git ls-tree --name-only <ref> test/functional/   (omni_* count)
origin/main:              32 omni_* functional tests
origin/port/core-v32.1:   15 omni_* functional tests
```

Unchanged counts from PR #627 §3.3. The port tree is the older
`develop` (post-Epic-#1305) import, not `main`'s current tree, so
file-identity equality between `main` and the port does **not** hold
and is not claimed. What the freeze (§3.1) pins is the port's own
consensus surface. Two build-free comparisons do hold and are the
differential signal available without a daemon:

- **Mainnet activation heights match `main` exactly** in
  `src/omnicore/rules.cpp` (`CMainConsensusParams`):
  `MSC_SEND_BLOCK = 249498`, `MSC_DEX_BLOCK = 290630`,
  `MSC_SP_BLOCK = 297110`, `MSC_MANUALSP_BLOCK = 323230`,
  `MSC_METADEX_BLOCK = 400000`, `MSC_SEND_ALL_BLOCK = 395000` on both
  refs (testnet/regtest params are 0 on both). The port's `rules.h`
  does not carry `main`'s `NEVER_ACTIVATED_BLOCK` constant
  (`constexpr int NEVER_ACTIVATED_BLOCK =
  std::numeric_limits<int>::max();`, present on `origin/main` only) —
  a header-surface difference in how not-yet-active features are
  expressed, recorded here for the maintainer; it is not, by itself, a
  consensus divergence verdict.
- **File-set membership (new in slice 2):** the only port-only files
  under `src/omnicore/` are `CMakeLists.txt`,
  `test/script_safeaddress_tests.cpp`, and `test/test_fees.sh`.
  Representative `main`-only files include `peg.cpp` / `peg.h`,
  `exoduscrowdsale.cpp` / `exoduscrowdsale.h`, `doc/debug.md`,
  `doc/reducing-fees.md`, and the `qsb/` subtree — all consistent with
  the port being the older `develop` import rather than a copy of
  `main`. No port-only consensus source file was found.

### 3.4 Reorg-test presence on the port head (new in slice 2)

```text
$ git ls-tree --name-only origin/port/core-v32.1 test/functional/ | Select-String reorg
test/functional/mempool_reorg.py
test/functional/omni_reorg.py
test/functional/wallet_reorgsrestore.py
$ git ls-tree --name-only origin/main test/functional/ | Select-String reorg
test/functional/mempool_reorg.py
test/functional/omni_peg_reorg.py
test/functional/omni_reorg.py
test/functional/wallet_reorgsrestore.py
```

**`omni_reorg.py` is present on the port head** (2-node `OmniReorgTest`:
issuance, send, balance-after-reorg) — the primary Stage 4a test exists
in the tree the follow-up job will build; it was not run here (no
daemon). **`omni_peg_reorg.py` exists only on `main`**, so the Stage 4a
reorg-adjacent list as filed names one test the port tree cannot run;
a follow-up job should either port that test first or record its
absence as the reason for the reduced list. The full port `omni_*`
list (15 files) is: `omni_calculate_fee.py`, `omni_clientexpiry.py`,
`omni_deactivation.py`, `omni_delegation.py`,
`omni_delegation_disabled_rpc.notpy`, `omni_dexversionsspec.py`,
`omni_feecache.py`, `omni_freedexspec.py`, `omni_freeze.py`,
`omni_metadexphase3.py`, `omni_metadexprices.py`,
`omni_nonfungibletokens.py`, `omni_reorg.py`, `omni_safeaddress.py`,
`omni_stov1.py`.

### 3.5 Tip RPC presence on the port head (new in slice 2)

Both Stage 4b tip RPCs are implemented on the port head
(`src/omnicore/rpc.cpp` on `origin/port/core-v32.1`): `omni_getinfo`
and `omni_getcurrentconsensushash` (the latter backed by
`omnicore/consensushash.h`). The Stage 4b collection commands in §4
therefore name real RPCs on the tree to be built; they were not called
here because no daemon ran.

## 4. Follow-up collection (exact guest commands)

From a seat where `ssh -p 2223 ci@127.0.0.1` connects (host terminal,
not this sandbox):

```sh
ssh -p 2223 ci@127.0.0.1
cd ~/core32-0020/repo
git rev-parse HEAD            # expect f160441ede13da4829ba1e32953bdd7f50f83e65; record actual
git status --porcelain        # expect clean
git rev-parse --abbrev-ref HEAD   # expect port/core-v32.1

# Clean rebuild from scratch — no stale objects (job 1115 univalue lesson):
rm -rf build
cmake -B build -DENABLE_IPC=OFF   # unless Cap'n Proto >= 1.0 is installed; cmake 3.28.3
cmake --build build -j"$(nproc)" --target bitcoind test_bitcoin
build/src/bitcoind --version      # record verbatim

# Targeted differentials (regtest only; never a mainnet datadir):
build/src/test/test_bitcoin --report_level=short   # omnicore suites included
build/test/functional/test_runner.py omni_reorg.py  # then extended scale per Stage 4a filing;
# omni_peg_reorg.py is main-only (see §3.4) — port it first or record its absence
# Stage 0 scripted scenario + testnet parse: follow STAGE4A-REGTEST-SOAK.md /
# STAGE4B-TESTNET-PARSE.md rerun checklists; record state hash, mismatch count,
# omni_getinfo and omni_getcurrentconsensushash at tip.
```

Any consensus hash mismatch, divergence, or crash found there is a
port-blocking bug by definition: record height and log excerpt in this
file's successor, do not fix it inside the measurement job.

## 5. Scope compliance and security checklist

- Docs-only change: this file under `doc/mastercoin/evidence/`. The
  scratch verification script used for §3.1 was removed after the run
  and is not part of this change. No `src/`, consensus, Rust, or test
  code was changed, so no adversarial attack tests are added by this
  job. Omni-pitfalls checklist (job §B items 1–12): **N/A for every
  item** — no funds, consensus, bridge, shielded-pool, HTLC/swap,
  reserve, or indexer code is touched. Item 3 (reorg/rollback) and
  item 8 (caps on untrusted counts) govern the *design* of the
  follow-up guest run in §4 (reorg soak; fresh testnet parse), not
  this report.
- No audit or red-team claim is made anywhere in this pack (§C). The
  only PASS recorded is the mechanical freeze-manifest recomputation
  in §3.1, which is a hash check, not an audit verdict.
- No pushes, PRs, GitHub comments, labels, tags, or branch deletions
  were made from this seat. No mainnet datadir was pointed at anything.
  Nothing was left running.
- This report does not declare the work QA-passed; Muse owns QA verdicts.
  Build status: **NOT BUILT** (guest). Test status: **NOT TESTED**
  (guest dynamic checks); local static checks in §3 ran as recorded.
