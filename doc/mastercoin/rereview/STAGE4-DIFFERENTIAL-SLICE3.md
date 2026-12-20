# Stage 4 — Differential Slice 3 Execution (per PR #649 §8 spec)

- **Deliverable:** execution of the slice-3 job spec filed in §8 of
  `doc/mastercoin/rereview/STAGE4-DIFF-SLICE2-VERIFY.md` on branch
  `origin/muse/20261219-2331-mcb-stage4-differential-slice2-verify-verify`
  (PR #649, head `a520cd9445c247f79faef714f117b70a7dc6ec0a`).
  Docs and evidence only. No code was changed by this job, and no
  test files were changed: §8 calls for no test change inside the
  measurement job itself (the `omni_peg_reorg.py` port, if any, is a
  separate change per §8.2 item 5, and the runtime mutation in item 6
  happens only in a guest build tree that was never reached).
- **System under execution:** the Core 32.1 port tree at
  `origin/port/core-v32.1` (`f160441ede13da4829ba1e32953bdd7f50f83e65`),
  to be built and run in the `linux-ci` guest checkout
  `~/core32-0020/repo` per §8.2–§8.3.
- **Execution seat:** this job's sandboxed agent shell on the Lenovo
  host (`vo-lenovo`, user `vo-lenovo\muse-sbx-r1`), 19 Dec 2026.
  This is **not** the Lenovo host terminal outside the sandbox that
  §8.1–§8.2 item 1 requires. That distinction is the whole result.
- **This branch:** `muse/20261219-2355-stage4-differential-slice3`,
  created from `origin/main` at
  `084df34991e1f84fb86fc325f4e3667ef629813e`. Both values are recorded
  because §5.3 of the slice-2 verification asks slice-3 filings to
  record base and tip separately; the tip moves by one commit (this
  filing) once committed.
- **Build status: NOT BUILT. Test status: NOT TESTED.** The guest
  dynamic half did not run. No local substitute build was attempted.
- This doc does not declare the work QA-passed. Muse owns QA
  verdicts. It states what was attempted, what failed, and what
  remains, nothing stronger. No audit or red-team claim is made.

## Headline verdict

**NOT RUN — seat gate failed, stopped at §8.2 item 1 as the spec
instructs.**

The guest connection was attempted from the host context available
to this job, exactly as §8.3 prescribes. Both probes were refused
by the sandbox network policy (`Permission denied` on connect,
exit 255) before any SSH banner, so no guest state was observed:
no head, no build, no `test_bitcoin`, no reorg soak, no Stage 0
hash, and no testnet parse exists from this seat. Per §8.2 ("stop
and record at the first blocker") and §8.5 ("the correct slice-3
output is another honest negative with fresh probe output — not a
substituted local build"), items 2–8 are recorded NOT RUN below and
nothing was substituted for them.

The one §8 item that does not need the guest — item 9, the
`999999` vs `INT_MAX` sentinel decision item — was executed from
local `origin/*` refs and is filed in full in §5. It needs a
maintainer decision. This job records the decision need and, as
instructed, changes no sentinel and no activation height.

## 1. Provenance — exact branches and heads

Resolved with `git rev-parse` and corroborated with `git log -1`
(second route, same hashes):

| Ref | Head | Subject |
| --- | --- | --- |
| `origin/main` (base of this job) | `084df34991e1f84fb86fc325f4e3667ef629813e` | Merge pull request #543 from mastercoin-MSC/muse/20261219-1534-306-holder-harm |
| This branch (at writing) | `084df34991e1f84fb86fc325f4e3667ef629813e` | same as base; this filing is the one commit on top |
| `origin/port/core-v32.1` (tree slice 3 will build) | `f160441ede13da4829ba1e32953bdd7f50f83e65` | Stage 2: port Omni Core hooks to Core 32.1, green build |
| `origin/muse/20261219-2331-mcb-stage4-differential-slice2-verify-verify` (PR #649, spec source) | `a520cd9445c247f79faef714f117b70a7dc6ec0a` | docs: verify Stage 4 differential slice 2 and scope slice 3 |
| `origin/muse/2227-stage4-differential-slice2` (slice 2, job 2227 output) | `0ed93f367a4f02966e73a7668cfe8dd4c081ff25` | test(port): Stage 4 differential slice 2 - guest still blocked, freeze clean |

The spec source was read in full from the PR #649 branch tip with
`git show origin/muse/20261219-2331-...:doc/mastercoin/rereview/STAGE4-DIFF-SLICE2-VERIFY.md`
(573 lines), including §8 in full. No other scope was invented:
this filing follows §8.2 item order and §8.4 pass criteria as
written, with the deliverable path taken from this job's filing
(`doc/mastercoin/rereview/STAGE4-DIFFERENTIAL-SLICE3.md`) instead
of the `doc/mastercoin/evidence/` path named in §8.1.

## 2. Method

1. Read PR #649 §8 in full from its branch (§1), plus §5.1/§5.4
   which §8 depends on.
2. Attempted the seat gate from this job's context, twice, with
   the exact §8.3 command forms (§3).
3. Stopped at the first blocker per §8.2. Items 2–8 were not
   attempted against any substitute tree, toolchain, or datadir.
4. Executed the guest-independent item 9 (§8.2) from local refs:
   re-derived the sentinel evidence at file:line on both
   `origin/main` and `origin/port/core-v32.1` (§5).
5. Corroborated the Stage 0 baseline blocker (§6) with a
   `git log --all -S` search for the filed hash.
6. No credential was read, printed, or copied. Nothing was left
   running. No mainnet datadir was pointed at anything. Only
   targeted static checks ran; no full suite was run.

## 3. Seat gate — attempted, refused by the sandbox

Host context of this job, recorded verbatim at probe time:

```text
hostname: vo-lenovo
whoami:   vo-lenovo\muse-sbx-r1
date:     2026-12-19 23:57:22 -05:00
ssh:      OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2
```

Probe 1 — §8.2 item 1 form, with batch mode and timeout so the
probe cannot hang on a prompt:

```text
$ ssh -p 2223 -o ConnectTimeout=5 -o BatchMode=yes -o StrictHostKeyChecking=no ci@127.0.0.1 "echo SSH_OK"
ssh: connect to host 127.0.0.1 port 2223: Permission denied
SSH_EXIT:255
```

Probe 2 — the exact first command of §8.3, unmodified:

```text
$ ssh -p 2223 ci@127.0.0.1 "echo SSH_OK; hostname; pwd"
ssh: connect to host 127.0.0.1 port 2223: Permission denied
SSH_EXIT:255
```

Reading of the failure: `Permission denied` here is the connect
itself being refused by the sandbox network policy, before any
SSH banner or authentication exchange — the same failure mode
slice 2 recorded from its Windows sandbox seat and the slice-2
verification corroborated independently from macOS
(`Operation not permitted`, §4 of the verify pack). It is not a
guest authentication failure, and it says nothing about whether
the guest is up. It says this seat cannot reach it. The §8.1
precondition — "a seat whose `ssh -p 2223 ci@127.0.0.1` connects
from the Lenovo host terminal" — is therefore **not met** by this
job's context, and §8.2 item 1's instruction applies: file the
honest negative and stop.

No further network routes were probed and none should be read
into this result: the sandbox refusal is a policy boundary of
this seat, not a fact about the guest.

## 4. Guest items 2–8 — NOT RUN, item by item

Every row below is a consequence of the §3 gate failure and the
§8.2 stop-at-first-blocker rule. None was attempted locally.

| §8.2 item | Check | Result |
| --- | --- | --- |
| 2 | Guest head in `~/core32-0020/repo` (`git rev-parse HEAD`, status, branch; expect `f160441e…` on `port/core-v32.1`, clean) | NOT RUN — guest unreachable; head NOT CONFIRMED from the guest |
| 3 | Clean rebuild (`rm -rf build`, `cmake -B build -DENABLE_IPC=OFF`, `cmake --build build -j$(nproc) --target bitcoind test_bitcoin`, `build/src/bitcoind --version`) | NOT RUN — NOT BUILT |
| 4 | Unit differential (`build/src/test/test_bitcoin --report_level=short` vs the Stage 2 recorded 989/990 claim) | NOT RUN — NOT TESTED; binary NOT BUILT |
| 5 | Regtest reorg soak (`omni_reorg.py mempool_reorg.py wallet_reorgsrestore.py`, then `omni_reorg.py` at extended scale; `omni_peg_reorg.py` main-only) | NOT RUN — 0 tests, 0 pass / 0 fail |
| 6 | Runtime mutation check (increment `MSC_SEND_BLOCK` in guest tree, rebuild, expect failure; revert, rebuild, expect green) | NOT RUN — no guest build tree exists to mutate |
| 7 | Stage 0 scenario + state-hash comparison | NOT RUN, and independently BLOCKED on the missing baseline artifact (§6) |
| 8 | Testnet parse (fresh `-testnet -txindex=1` datadir, `omni_getinfo`, `omni_getcurrentconsensushash`, mismatch count, wall time) | NOT RUN — NOT MEASURED |

Pass criteria (§8.4): **none met, none failed on guest evidence.**
There is no guest evidence. Any consensus mismatch, divergence,
or crash remains unobserved rather than absent — the differential
still does not exist, exactly as the slice-2 verification left it.

## 5. Sentinel decision item (§8.2 item 9) — evidence and decision needed

### 5.1 Evidence, re-derived on this seat

`origin/main` defines the never-activated sentinel once and uses
it for every not-yet-active feature:

```text
origin/main:src/omnicore/rules.h:15
  constexpr int NEVER_ACTIVATED_BLOCK = std::numeric_limits<int>::max();
origin/main:src/omnicore/rules.cpp:249
  // v0.12.0.1 never allows witness outputs/inputs on mainnet; keep that, do not use the 999999 sentinel
origin/main:src/omnicore/rules.cpp:265  MSC_BET_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:266  MSC_STOV1_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:268  MSC_NONFUNGIBLE_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:269  MSC_DELEGATED_ISSUANCE_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:270  MSC_SEND_TO_MANY_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:271  MSC_NFT_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:277  FEES_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK;
```

The port has **no** `NEVER_ACTIVATED_BLOCK` anywhere in
`src/omnicore/rules.h` (search returns no match) and writes the
reachable literal `999999` for the same fields in the mainnet
params block:

```text
origin/port/core-v32.1:src/omnicore/rules.cpp:252  MSC_BET_BLOCK = 999999;
origin/port/core-v32.1:src/omnicore/rules.cpp:253  MSC_STOV1_BLOCK = 999999;
origin/port/core-v32.1:src/omnicore/rules.cpp:255  MSC_NONFUNGIBLE_BLOCK = 999999;
origin/port/core-v32.1:src/omnicore/rules.cpp:256  MSC_DELEGATED_ISSUANCE_BLOCK = 999999;
origin/port/core-v32.1:src/omnicore/rules.cpp:257  MSC_SEND_TO_MANY_BLOCK = 999999;
origin/port/core-v32.1:src/omnicore/rules.cpp:258  MSC_NFT_BLOCK = 999999;
origin/port/core-v32.1:src/omnicore/rules.cpp:264  FEES_FEATURE_BLOCK = 999999;
origin/port/core-v32.1:src/omnicore/rules.cpp:265  FREEZENOTICE_FEATURE_BLOCK = 999999;
origin/port/core-v32.1:src/omnicore/rules.cpp:266  FREEDEX_FEATURE_BLOCK = 999999;
```

The same literal recurs in the port's other network blocks and
in its `MutableConsensusParams` defaults (`rules.cpp:610`–`658`),
while the six historical mainnet heights the differential checks
agree exactly on both trees (`MSC_SEND_BLOCK 249498`,
`MSC_DEX_BLOCK 290630`, `MSC_SP_BLOCK 297110`,
`MSC_MANUALSP_BLOCK 323230`, `MSC_STO_BLOCK 342650`,
`MSC_METADEX_BLOCK 400000`, `MSC_SEND_ALL_BLOCK 395000`; port
`rules.cpp:245`–`251`, main `rules.cpp:258`–`264`). One port
nuance worth recording: the port does use the `INT_MAX` form for
the witness fields (`rules.cpp:241`–`242`,
`WITNESS_V0_BLOCK = std::numeric_limits<int>::max();`), so the
tree is internally inconsistent — witness gates are unreachable,
feature gates are reachable at 999999.

### 5.2 Why it matters

`999999` is a reachable mainnet height; `INT_MAX`
(2,147,483,647) is not, on any realistic chain. If mainnet ever
reached height 999999, the port would activate BET, STOv1,
nonfungible tokens, delegated issuance, send-to-many, NFT, and
the fees/freeze/FreeDEX feature gates where `main` (v0.12.0.1
consensus) would not. That is a latent consensus divergence with
a far-future trigger — not a present divergence, and not a
blocker for the regtest or testnet differential, since neither
chain is near that height. It is, however, a consensus-surface
difference, and `main`'s own comment at `rules.cpp:249` records
that the `999999` sentinel was deliberately rejected there.

### 5.3 Maintainer decision needed (recorded, not taken)

A maintainer must choose one of:

1. **Adopt `INT_MAX` semantics on the port** — define
   `NEVER_ACTIVATED_BLOCK` in the port's `rules.h` and use it for
   every field now written as `999999`, restoring exact parity
   with `main`; or
2. **Document `999999` as an intentional activation height** on
   the port, accepting that the gated features activate at that
   height as a deliberate port-line consensus change.

This job takes neither option. Per this job's instructions and
§8.2 item 9, **no sentinel and no activation height was changed**:
`FORCE_EXIT_ACTIVATION_BLOCK` and every activation parameter
remain exactly as they were, in both the C++ trees and the Rust
workspace. The decision belongs on the port branch
(`port/core-v32.1`), in a separate, explicit change — never inside
a measurement job.

## 6. Stage 0 baseline blocker (§8.2 item 7) — still open

Independently of the seat gate, item 7 cannot pass yet. The filed
oracle tip hash at block 980,413
(`1ce1212edc3279449a7c70488b02e6eaa5abe146ba2bef9c93f6d2f0060b925e`)
is filed context only. This seat corroborated the slice-2
verification §5.4 finding with `git log --all -S <hash>`: the hash
appears only in report branches (slice 2, its verification, the
PR #627 clean-rebuild filing, the Stage 4 verification, and the
Stage 4a report). No Stage 0 baseline artifact exists in this
repo to compare a future port hash against. Before item 7 can
pass, a maintainer must supply that artifact or re-derive the
baseline hash from the Stage 0 seat. When the guest first runs,
the correct recording is the obtained port hash with the
comparison marked BLOCKED — the filed hash alone is not a
baseline (§8.4).

## 7. Security checklist

Scope note: this diff adds one evidence document and touches no
`src/`, consensus, Rust, or test code, so no adversarial attack
tests are added by this job and none are called for by §8 inside
the measurement job. Items with nothing to check in this diff
are marked accordingly; open verification gaps are not hidden.

| # | Item | Verdict | Reason |
| --- | --- | --- | --- |
| 1 | Balances to addresses; absolute CLTV, not CSV | N/A | Docs-only diff; no balance or timelock code touched |
| 2 | Witness outputs ignored on mainnet; P2PKH/P2SH only | N/A | No parser or script code in the diff; not covered by the guest differential (§8) |
| 3 | Reorg/rollback of every credit | FAIL — not demonstrated | `omni_reorg.py` has still never run against a port build; 0 tests (§4 item 5) |
| 4 | Replay of deposits/bundles/leaves | FAIL — not demonstrated | The Stage 0 scenario that would exercise it never executed (§4 item 7) |
| 5 | Nullifiers bound to the note | N/A | Port tree has no shielded pool; nothing in the diff touches it |
| 6 | Anchors against real roots | N/A | No shielded or anchor code in the port tree or the diff |
| 7 | Network bound and compared | PASS (static half only) | Mainnet heights and sentinel compared at file:line (§5); daemon-side binding NOT RUN |
| 8 | Untrusted counts capped before allocating | N/A | No count/allocation/parsing code in the diff |
| 9 | Crash consistency; reserve before broadcast | N/A | No wallet/broadcast/persistence code touched; no daemon ran |
| 10 | Bounds at `0xffff`, `i64::MAX`, zero | FAIL — one discrepancy recorded | Port sentinel is reachable `999999` where `main` uses `INT_MAX` (§5); maintainer decision filed, no code changed |
| 11 | Exact script push encodings | N/A | No script-construction code in the diff |
| 12 | Mutation check | NOT RUN (runtime); static analogue already PASS in slice-2 verify | Runtime analogue is §8.2 item 6, unreachable without the guest (§4) |

## 8. What remains

1. **A seat that passes the gate.** Slice 3 must be re-run from
   the Lenovo host terminal (outside any agent sandbox) or another
   seat whose `ssh -p 2223 ci@127.0.0.1 "echo SSH_OK"` exits 0.
   Until then every guest item stays NOT RUN and no substitute
   local build should be filed as slice-3 evidence (§8.5).
2. **The Stage 0 baseline artifact** (§6), gating item 7 only.
3. **The sentinel decision** (§5.3), on the port branch, by a
   maintainer, in a separate explicit change.

When the gate first passes, §8.2 items 2–8 run in order on the
guest exactly as filed in PR #649 §8.3, and §8.4 pass criteria
apply verbatim. This filing is the honest negative §8.5
prescribes for a failed gate; it is not a substitute for that run.

## 9. Scope compliance

- Single deliverable: this file under `doc/mastercoin/rereview/`,
  on this job's branch only. No existing PR branch was modified,
  rebased, or pushed to. Nothing was posted on GitHub.
- No code changes: no `src/`, consensus, Rust, CI, or test files
  were touched. No sentinel or activation height was changed
  (§5.3). No test changes were made, because §8 calls for none
  inside the measurement job.
- Nothing was left running, no datadir was created, and no
  credential was read, printed, or copied.
- Build status: **NOT BUILT**. Test status: **NOT TESTED**
  (guest dynamic checks). Static checks in §5–§6 ran as recorded.
