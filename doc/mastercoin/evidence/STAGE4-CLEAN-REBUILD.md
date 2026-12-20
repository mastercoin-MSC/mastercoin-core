# Stage 4 — Clean Rebuild and Differential Evidence (Core 32.1 Port)

- **Status: guest clean rebuild NOT RUN — NOT BUILT, NOT TESTED in the guest.**
  The linux-ci guest could not be reached from this job's sandbox, so no
  daemon was rebuilt from scratch, no regtest soak ran, and no testnet block
  was parsed in this run. Local static differentials that need no guest and
  no build **did** run and are recorded in §3; they do not substitute for
  the guest rebuild.
- Job: `test(port): Stage 4 clean rebuild and differential evidence`,
  successor to job 1115 (whose slice-3 died on a stale univalue object; a
  clean rebuild was its stated next step). This pack is also the successor
  filing to the honest NOT RUN reports on `muse/20261217-1756-stage4a-soak-report`
  (`STAGE4A-REGTEST-SOAK.md`) and `muse/20261217-1757-stage4b-testnet-report`
  (`STAGE4B-TESTNET-PARSE.md`).
- Recorded: 19 Dec 2026, 21:58–22:00 -05:00 (host clock at probe time).
- Report branch checked out for this job: `muse/2157-stage4-clean-rebuild`
  at `084df34991e1f84fb86fc325f4e3667ef629813e` (== `origin/main` head here).
- System under test (not reached): linux-ci guest at
  `ssh -p 2223 ci@127.0.0.1`, checkout `~/core32-0020/repo` on branch
  `port/core-v32.1`, CMake 3.28.3 (per the Stage 4a/4b filings). Per the
  job instructions, no other tree was substituted for the guest checkout.
- No soak or testnet evidence is claimed: none was produced in this run.

## Summary

| Item | Result |
| --- | --- |
| Guest head confirmed | None — guest unreachable (see §1) |
| Clean rebuild from scratch (no stale objects) | NOT RUN — NOT BUILT |
| Head expected from local ref | `f160441ede13da4829ba1e32953bdd7f50f83e65` (`origin/port/core-v32.1`, "Stage 2: port Omni Core hooks to Core 32.1, green build"); filed guest head at Stage 4a/4b time was `238b392c7f`, now superseded by this ref — neither was confirmed in the guest |
| Regtest reorg soak (Stage 4a scope) | NOT RUN — 0 tests, 0 pass / 0 fail |
| Testnet full parse (Stage 4b scope) | NOT RUN — no height reached, no datadir created |
| Local static differentials (§3) | RUN — freeze manifest clean; activation heights match `main`; file-set gaps named |
| Divergence / crash observed | None observed, because nothing ran in the guest; this is not evidence of no divergence |

## 1. Clean rebuild attempt in the guest — NOT RUN

"Clean" for this job means: in the guest checkout, delete the entire
existing build tree (the stale univalue object from job 1115 lives there),
configure fresh, and build — see the exact follow-up commands in §4.
That attempt could not start, because SSH from this sandbox to the guest
was denied before any banner or login, exactly as in the Stage 4a/4b
filings. Three corroborating probes from this sandbox, 19 Dec 2026
21:58–22:00 -05:00:

1. SSH attempt (sandboxed shell, OpenSSH `C:\WINDOWS\System32\OpenSSH\ssh.exe` 9.5.6.5):

```text
$ ssh -p 2223 -o ConnectTimeout=10 -o BatchMode=yes -o StrictHostKeyChecking=no ci@127.0.0.1 "echo SSH_OK; hostname; pwd"
ssh: connect to host 127.0.0.1 port 2223: Permission denied
SSH_EXIT:255
```

2. Independent TCP probe (two runs, 21:58 and 22:00 -05:00, same result):

```text
$ Test-NetConnection -ComputerName 127.0.0.1 -Port 2223
ComputerName     : 127.0.0.1
RemotePort       : 2223
TcpTestSucceeded : False
PingSucceeded    : True
```

3. Host-side listener check (same shell, immediately after probe 1):

```text
$ netstat -ano | Select-String "2223"
  TCP    127.0.0.1:2223         0.0.0.0:0              LISTENING       26456
  TCP    127.0.0.1:2223         127.0.0.1:49687        ESTABLISHED     26456
  TCP    127.0.0.1:2223         127.0.0.1:62747        ESTABLISHED     26456
```

The `LISTENING` line plus live `ESTABLISHED` sessions show a process on
the host does listen on 127.0.0.1:2223 and other host-side clients are
connected — consistent with the tasking note that the guest is back up
after the 19 Dec 2026 ~13:05 ET Lenovo reboot and qcow2 repair. The block
is therefore this sandbox's network policy, not a guest authentication
failure and not evidence the guest is down: the connection is denied
before any SSH banner. An attempt to run the same SSH probe outside the
sandbox was refused by the session's approval configuration:

```text
tool denied: unsandboxed execution requires human approval, but approval prompts are disabled
```

No credential was read or used, no guest file was read, and no build was
started. Per the job instructions this honest negative is the deliverable
for the guest half; there was no retry loop beyond the corroborating
probes above.

**Local rebuild is not a substitute and was not attempted:** this seat is
Windows with no `cmake` on PATH (`cmake --version` →
`The term 'cmake' is not recognized`), the sandbox cannot start WSL, and
the system under test is the guest's Linux CMake 3.28.3 line. Building
any local tree here would measure a different tree on a different
toolchain, so §3 is limited to static, build-free differentials.

## 2. Guest dynamic checks — NOT RUN

| Check | Result |
| --- | --- |
| `omni_reorg.py` at extended scale (Stage 4a) | NOT RUN — no daemon |
| Reorg-adjacent tests (`omni_peg_reorg.py`, `mempool_reorg.py`, `wallet_reorgsrestore.py` — names from the Stage 4a filing) | NOT RUN |
| Stage 0 scripted scenario (issuance → send → MetaDEx trade → STO) + Omni state hash vs Stage 0 baseline (oracle tip hash at block 980,413: `1ce1212edc3279449a7c70488b02e6eaa5abe146ba2bef9c93f6d2f0060b925e`) | NOT RUN — no port hash obtained, no comparison made |
| Testnet full parse, `consensus hash mismatch` count, `omni_getinfo` / `omni_getcurrentconsensushash` at tip (Stage 4b) | NOT RUN — NOT MEASURED |
| Clean-build artifacts (`build/src/bitcoind`, `build/src/test/test_bitcoin` on the CMake line) | NOT BUILT |

The Stage 2 commit message at the port head records a green build at
that time (989/990 `test_bitcoin` cases, zero omnicore failures). That
is a recorded claim from 15 Dec 2026, **not** a result of this run, and
the stale-object failure in job 1115 is precisely why it cannot stand
in for the clean rebuild this job asked for.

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
$ python .stage4-freeze-verify.py   (scratch script, removed after the run)
frozen files at f160441ede: 167
manifest entries parsed: 167
checked=167 mismatches=0
set_equal=True
extra_in_tree=[]
extra_in_manifest=[]
origin/port/core-v32.1=f160441ede13da4829ba1e32953bdd7f50f83e65
src/omnicore/tx.cpp: in_manifest=True
src/omnicore/tx.h: in_manifest=True
src/omnicore/parsing.cpp: in_manifest=True
src/omnicore/parsing.h: in_manifest=True
src/omnicore/rules.cpp: in_manifest=True
EXIT:0
```

Findings: the port head has not moved since the freeze, all 167 frozen
files (the full `src/omnicore/` surface, with the transaction parser
`tx.cpp/.h`, `parsing.cpp/.h` and `rules.cpp` named) still hash clean,
and the frozen set equals the tree set. The mechanical restart rule
(any frozen-file change restarts the mainnet differential) is not
triggered. This corroborates the earlier verification at `9b00974a68`
by an independent recomputation in this run.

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

The port is four commits on top of Bitcoin Core 32.1 finalise
(`f0de87f040`). On the CMake line the Omni layer builds as the
`bitcoin_omnicore` static library (`src/omnicore/CMakeLists.txt`, linking
`univalue` among others — the library whose stale object killed job
1115 slice-3) and the daemon target is `bitcoind`; there is no separate
`omnicored` binary on this line.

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

The port tree is the older `develop` (post-Epic-#1305) import, not
`main`'s current tree, so file-identity equality between `main` and the
port does **not** hold and is not claimed. What the freeze (§3.1) pins
is the port's own consensus surface. Two build-free comparisons do hold
and are the differential signal available without a daemon:

- **Mainnet activation heights match `main` exactly** in
  `src/omnicore/rules.cpp` (`CMainConsensusParams`): `MSC_SEND_BLOCK =
  249498`, `MSC_DEX_BLOCK = 290630`, `MSC_SP_BLOCK = 297110`,
  `MSC_METADEX_BLOCK = 400000` on both refs (testnet/regtest params are
  0 on both). The port's `rules.h` does not carry `main`'s
  `NEVER_ACTIVATED_BLOCK` constant — a header-surface difference in how
  not-yet-active features are expressed, recorded here for the
  maintainer; it is not, by itself, a consensus divergence verdict.
- **`omni_reorg.py` is present on the port head** (2-node
  `OmniReorgTest`: issuance, send, balance-after-reorg) — the primary
  Stage 4a test exists in the tree the follow-up job will build; it was
  not run here (no daemon).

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
build/test/functional/test_runner.py omni_reorg.py  # then extended scale per Stage 4a filing
# Stage 0 scripted scenario + testnet parse: follow STAGE4A-REGTEST-SOAK.md /
# STAGE4B-TESTNET-PARSE.md rerun checklists; record state hash, mismatch count,
# omni_getinfo and omni_getcurrentconsensushash at tip.
```

Any consensus hash mismatch, divergence, or crash found there is a
port-blocking bug by definition: record height and log excerpt in this
file's successor, do not fix it inside the measurement job.

## 5. Scope compliance and security checklist

- Docs-only change: this file under `doc/mastercoin/evidence/`. No
  `src/`, consensus, Rust, or test code was changed, so no adversarial
  attack tests are added by this job. Omni-pitfalls checklist (job
  §B items 1–12): **N/A for every item** — no funds, consensus, bridge,
  shielded-pool, HTLC/swap, reserve, or indexer code is touched. Item 3
  (reorg/rollback) and item 8 (caps on untrusted counts) govern the
  *design* of the follow-up guest run in §4 (reorg soak; fresh testnet
  parse), not this report.
- No audit or red-team claim is made anywhere in this pack (§C). The
  only PASS recorded is the mechanical freeze-manifest recomputation
  in §3.1, which is a hash check, not an audit verdict.
- No pushes, PRs, GitHub comments, labels, tags, or branch deletions
  were made from this seat. No mainnet datadir was pointed at anything.
  Nothing was left running.
- This report does not declare the work QA-passed; Muse owns QA verdicts.
  Build status: **NOT BUILT** (guest). Test status: **NOT TESTED**
  (guest dynamic checks); local static checks in §3 ran as recorded.
