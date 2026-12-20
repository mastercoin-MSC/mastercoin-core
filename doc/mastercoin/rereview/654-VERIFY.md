# PR #654 — Independent Verify Pack: Stage 4 Differential Slice 3

- **Deliverable:** independent verification of PR #654 (Stage 4
  differential slice 3 execution, per PR #649 §8 spec). Docs only.
  No code was changed by this job, and this pack changes no code.
- **System under verify:** `doc/mastercoin/rereview/STAGE4-DIFFERENTIAL-SLICE3.md`
  on the PR #654 branch (see §1 for the pinned head).
- **Spec source:** §8 of `doc/mastercoin/rereview/STAGE4-DIFF-SLICE2-VERIFY.md`
  on the PR #649 branch (see §1).
- **Verification seat:** sandboxed agent shell on the Lenovo host
  (`vo-lenovo`, `vo-lenovo\muse-sbx-r1`), 20 Dec 2026. This is the
  same class of seat that failed the §8 seat gate in slice 3, which
  is why the guest items below are checked as filings, not re-run
  against the guest.
- **This branch:** `muse/20261220-0043-verify-654-stage4-slice3`,
  created from `origin/main`. Build status: **NOT BUILT** (guest
  daemon). Test status: **NOT TESTED** (guest dynamic checks). The
  one bounded differential in §4 ran as recorded.
- This pack does not declare the work QA-passed. Muse owns QA
  verdicts. It states which checks exist, what slice 3 actually
  executed, and what remains, nothing stronger.

## Headline verdict

Slice 3 is an honest NOT RUN report, and its two executed claims
reproduce on this seat. The guest half (§8.2 items 1–8) claims no
build, no soak, and no parse, so there is no fabricated guest
result to contradict: the seat-gate failure is real and was
independently reproduced here (§3), and items 2–8 follow from it
under §8.2's stop-at-first-blocker rule. The one guest-independent
item (§8.2 item 9, the `999999` vs `INT_MAX` sentinel decision) was
executed from local refs, and every file:line it cites checks out
on this seat (§4). No §8 requirement is evidenced only by a slice-2
artifact passed off as slice-3 execution; the two places slice 3
leans on prior filings are labelled as such and are flagged in §5.

That said, slice 3 still leaves the differential itself
unexecuted. No clean rebuild, no `test_bitcoin` run, no reorg
soak, no Stage 0 hash, and no testnet parse exists from any seat
yet. §6 lists what remains.

## 1. Provenance — re-pinned heads (task item 1)

Resolved with `git rev-parse` in this job's checkout and
corroborated with `git log -1` (second route, same hashes). The
sandbox cannot reach github.com, so "PR head" here means the local
`origin/*` ref the host runner fetched before this run; no fresher
ref exists on this seat and none was fetched.

| Ref | Head | Subject |
| --- | --- | --- |
| `origin/main` (base of this job) | `084df34991e1f84fb86fc325f4e3667ef629813e` | Merge pull request #543 from mastercoin-MSC/muse/20261219-1534-306-holder-harm |
| This branch (at writing) | `084df34991e1f84fb86fc325f4e3667ef629813e` | same as base; this filing is the one commit on top |
| PR #654 branch `origin/muse/20261219-2355-stage4-differential-slice3` | `4aaefae264640d0cc8d4f93399e835d3b912d890` | test(port): Stage 4 differential slice 3 - guest seat gate still blocked, sentinel decision filed |
| PR #649 branch `origin/muse/20261219-2331-mcb-stage4-differential-slice2-verify-verify` (spec source) | `a520cd9445c247f79faef714f117b70a7dc6ec0a` | docs: verify Stage 4 differential slice 2 and scope slice 3 |
| `origin/port/core-v32.1` (tree slice 3 was to build) | `f160441ede13da4829ba1e32953bdd7f50f83e65` | Stage 2: port Omni Core hooks to Core 32.1, green build |
| Slice 2 branch `origin/muse/2227-stage4-differential-slice2` (context) | `0ed93f367a4f02966e73a7668cfe8dd4c081ff25` | test(port): Stage 4 differential slice 2 - guest still blocked, freeze clean |

Diff shapes, re-derived:

```text
$ git diff --stat origin/main...4aaefae264
 .../rereview/STAGE4-DIFFERENTIAL-SLICE3.md | 311 insertions(+)
 1 file changed, 311 insertions(+)
$ git diff --name-status origin/main...4aaefae264
A	doc/mastercoin/rereview/STAGE4-DIFFERENTIAL-SLICE3.md
$ git diff --stat origin/main...a520cd9445
 .../rereview/STAGE4-DIFF-SLICE2-VERIFY.md | 573 insertions(+)
 1 file changed, 573 insertions(+)
```

One commit, one added document, no code, on both the PR #654 and
PR #649 branches. Slice 3's header records its base and tip
separately (`084df34991…` base, filing commit on top), which is
what §5.3 of the slice-2 verification asks for. Line counts
reproduce exactly: 311 lines for the slice-3 filing, 573 for the
slice-2 verification that carries §8.

## 2. The §8 checklist (task item 1, second half)

Extracted verbatim in substance from §8.2 of the PR #649 filing
(`a520cd9445`, §8.2 items 1–9; filing header §8.1, commands §8.3,
pass criteria §8.4, blockers §8.5). Item order is the spec's, and
§8.2 requires stopping at the first blocker:

1. **Seat gate.** From the Lenovo host terminal (outside any agent
   sandbox), `ssh -p 2223 ci@127.0.0.1 "echo SSH_OK"` exits 0. If
   not, file the honest negative with probe output and stop.
2. **Guest head.** In `~/core32-0020/repo`: record
   `git rev-parse HEAD`, `git status --porcelain`, and
   `git rev-parse --abbrev-ref HEAD`. Expect
   `f160441ede13da4829ba1e32953bdd7f50f83e65`, clean, on
   `port/core-v32.1`.
3. **Clean rebuild.** `rm -rf build`, `cmake -B build
   -DENABLE_IPC=OFF`, `cmake --build build -j"$(nproc)" --target
   bitcoind test_bitcoin`; record `build/src/bitcoind --version`.
4. **Unit differential.** `build/src/test/test_bitcoin
   --report_level=short`; record counts and failures verbatim;
   compare against the Stage 2 recorded claim (989/990, zero
   omnicore failures) as context only.
5. **Regtest reorg soak (Stage 4a).** `test_runner.py omni_reorg.py
   mempool_reorg.py wallet_reorgsrestore.py`, then `omni_reorg.py`
   at extended scale (record the scale). `omni_peg_reorg.py` is
   main-only: port it in a separate change or record its absence
   as the reason for the reduced list. Regtest only.
6. **Runtime mutation check.** Guest tree only: increment
   `MSC_SEND_BLOCK` in `src/omnicore/rules.cpp`, rebuild
   `test_bitcoin`, expect at least one omnicore failure; revert,
   rebuild, expect green. Record both runs.
7. **Stage 0 scenario + state hash.** Issuance, send, MetaDEx
   trade, STO; record the Omni state hash at the scenario tip.
   Blocker: no Stage 0 baseline artifact exists; record the port
   hash, mark BLOCKED, continue. The filed hash
   `1ce1212e…b925e` is not a verified baseline.
8. **Testnet parse (Stage 4b).** Fresh `-testnet -txindex=1`
   datadir; at tip record `omni_getinfo`,
   `omni_getcurrentconsensushash`, `getblockcount`, the
   `consensus hash mismatch` count, wall time, and any anomaly,
   with concrete binary and datadir paths.
9. **Sentinel decision item.** File the `999999` vs `INT_MAX`
   finding as a named maintainer decision (adopt `INT_MAX`
   semantics, or document `999999` as intentional). Record the
   need; change no sentinel and no activation height.

§8.4 pass criteria, in short: gate exits 0 with the expected guest
head; clean build from an empty `build/` with `--version`
recorded; zero omnicore failures in `test_bitcoin`; all soak tests
pass at both scales with equal post-reorg balances;
`omni_peg_reorg.py` ran or its absence is the recorded reason;
mutated build fails and reverted build passes; Stage 0 hash equals
the supplied baseline or is marked BLOCKED with the port hash
recorded; testnet reaches tip with zero `consensus hash mismatch`
lines and tip RPCs recorded. Any mismatch, divergence, or crash is
a port-blocking bug recorded with height and log excerpt, never
fixed inside the measurement job. §8.5 names the two blockers
(seat access; the Stage 0 baseline, gating item 7 only) and
prescribes another honest negative — not a substituted local
build — if the gate still fails.

## 3. Requirement-by-requirement evidence (task item 2)

Slice 3's filing is `doc/mastercoin/rereview/STAGE4-DIFFERENTIAL-SLICE3.md`
at `4aaefae264` (311 lines). The table maps each §8 requirement to
the evidence in that filing, with this seat's disposition.
"Executed" means the filing contains the actual command, input,
and output for that requirement — not a summary assertion.

| §8 item | Requirement | Evidence in slice 3 | This seat |
| --- | --- | --- | --- |
| 1 | Seat gate | §3: two probes with verbatim commands, `Permission denied`, `SSH_EXIT:255`, plus host context (`vo-lenovo`, `muse-sbx-r1`, OpenSSH 9.5p2) | EXECUTED as a negative — failure reproduced here (§3.1) |
| 2 | Guest head | §4 table row 2: NOT RUN, head NOT CONFIRMED | NOT RUN — correctly filed, no guest evidence exists |
| 3 | Clean rebuild | §4 row 3: NOT RUN — NOT BUILT | NOT RUN — no build output anywhere in the filing |
| 4 | Unit differential | §4 row 4: NOT RUN — NOT TESTED; 989/990 cited as the Stage 2 claim only | NOT RUN — the 989/990 figure is a quoted prior claim, not a slice-3 result (see §5.2) |
| 5 | Reorg soak | §4 row 5: NOT RUN — 0 tests, 0 pass / 0 fail | NOT RUN — test presence on the port head verified here (§4.2); no run |
| 6 | Runtime mutation | §4 row 6: NOT RUN — no guest build tree | NOT RUN — static analogue exists only in the slice-2 verification (§5.2) |
| 7 | Stage 0 + hash | §4 row 7 and §6: NOT RUN and BLOCKED; `git log --all -S` corroboration | NOT RUN, BLOCKED — baseline absence re-verified here (§4.2) |
| 8 | Testnet parse | §4 row 8: NOT RUN — NOT MEASURED | NOT RUN — RPC presence verified here (§4.2); no parse |
| 9 | Sentinel decision | §5: file:line evidence on both trees, consequence analysis, two-option decision, no change taken | EXECUTED — every cited line re-derived here (§4.1) |
| — | §8.4 pass criteria | §4 closing paragraph: none met, none failed on guest evidence | Accurate — there is no guest evidence to pass or fail against |

Nothing in items 2–8 is presented as executed. Each row names the
missing guest as the reason, which is exactly the honest-negative
form §8.5 prescribes. The filing does not dress any of them up.

### 3.1 Seat gate — independently reproduced

This seat ran the same probe slice 3 used:

```text
$ ssh -p 2223 -o ConnectTimeout=5 -o BatchMode=yes -o StrictHostKeyChecking=no ci@127.0.0.1 "echo SSH_OK"
ssh: connect to host 127.0.0.1 port 2223: Permission denied
SSH_EXIT:255
hostname: vo-lenovo
whoami:   vo-lenovo\muse-sbx-r1
```

Same host, same sandbox identity, same refusal before any banner.
The failure says this seat cannot reach the guest; it says nothing
about whether the guest is up, and slice 3 reads it the same way.
The §8.1 precondition (a seat whose `ssh -p 2223` connects from
the Lenovo host terminal) remains unmet by every sandboxed seat
tried so far — Windows in slices 2 and 3, macOS in the slice-2
verification (`Operation not permitted`), and this seat.

## 4. Bounded differential re-run (task item 3)

One bounded case was re-run in this job: the **static sentinel and
activation-height differential** (§8.2 item 9's evidence base),
chosen because it is the only slice-3 execution that does not need
the guest. It ran as a throwaway Python script that read blobs
with `git show <ref>:<path>` — no worktree checkout of the port,
no build, no full suite — and was deleted after the run. The guest
dynamic half was attempted through the §3.1 probe and cannot run
here: **NOT RUN**, with the probe output above as the exact record
of what was attempted. No local substitute build was attempted,
per §8.5.

### 4.1 Result: 19/19 assertions pass

```text
PASS  main rules.h:15 sentinel def  constexpr int NEVER_ACTIVATED_BLOCK = std::numeric_limits<int>::max();
PASS  port rules.h has no NEVER_ACTIVATED_BLOCK  hits=0
PASS  main rules.cpp:249 sentinel-rejection comment  // v0.12.0.1 never allows witness outputs/inputs on mainnet; keep that, do not use the 999999 sentinel
PASS  height MSC_SEND_BLOCK=249498 both trees
PASS  height MSC_DEX_BLOCK=290630 both trees
PASS  height MSC_SP_BLOCK=297110 both trees
PASS  height MSC_MANUALSP_BLOCK=323230 both trees
PASS  height MSC_STO_BLOCK=342650 both trees
PASS  height MSC_METADEX_BLOCK=400000 both trees
PASS  height MSC_SEND_ALL_BLOCK=395000 both trees
PASS  sentinel MSC_BET_BLOCK: main INT_MAX vs port 999999
PASS  sentinel MSC_STOV1_BLOCK: main INT_MAX vs port 999999
PASS  sentinel MSC_NONFUNGIBLE_BLOCK: main INT_MAX vs port 999999
PASS  sentinel MSC_DELEGATED_ISSUANCE_BLOCK: main INT_MAX vs port 999999
PASS  sentinel MSC_SEND_TO_MANY_BLOCK: main INT_MAX vs port 999999
PASS  sentinel MSC_NFT_BLOCK: main INT_MAX vs port 999999
PASS  port witness INT_MAX form (241)  WITNESS_V0_BLOCK = std::numeric_limits<int>::max();
PASS  main witness NEVER form (250)  WITNESS_V0_BLOCK = NEVER_ACTIVATED_BLOCK;
PASS  mutation MSC_SEND_BLOCK+1 detected
RESULT: ALL PASS (0 failures)
```

Exact lines behind the summary, re-derived on this seat:

```text
origin/main:src/omnicore/rules.h:15
  constexpr int NEVER_ACTIVATED_BLOCK = std::numeric_limits<int>::max();
origin/main:src/omnicore/rules.cpp:249
  // v0.12.0.1 never allows witness outputs/inputs on mainnet; keep that, do not use the 999999 sentinel
origin/main:src/omnicore/rules.cpp:250  WITNESS_V0_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:258  MSC_SEND_BLOCK = 249498;
origin/main:src/omnicore/rules.cpp:259  MSC_DEX_BLOCK = 290630;
origin/main:src/omnicore/rules.cpp:260  MSC_SP_BLOCK = 297110;
origin/main:src/omnicore/rules.cpp:261  MSC_MANUALSP_BLOCK = 323230;
origin/main:src/omnicore/rules.cpp:262  MSC_STO_BLOCK = 342650;
origin/main:src/omnicore/rules.cpp:263  MSC_METADEX_BLOCK = 400000;
origin/main:src/omnicore/rules.cpp:264  MSC_SEND_ALL_BLOCK = 395000;
origin/main:src/omnicore/rules.cpp:265  MSC_BET_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:266  MSC_STOV1_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:268  MSC_NONFUNGIBLE_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:269  MSC_DELEGATED_ISSUANCE_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:270  MSC_SEND_TO_MANY_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:271  MSC_NFT_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:277  FEES_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/main:src/omnicore/rules.cpp:278  FREEZENOTICE_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK;
origin/port/core-v32.1:src/omnicore/rules.cpp:241  WITNESS_V0_BLOCK = std::numeric_limits<int>::max();
origin/port/core-v32.1:src/omnicore/rules.cpp:242  WITNESS_V1_BLOCK = std::numeric_limits<int>::max();
origin/port/core-v32.1:src/omnicore/rules.cpp:245  MSC_SEND_BLOCK = 249498;
origin/port/core-v32.1:src/omnicore/rules.cpp:246  MSC_DEX_BLOCK = 290630;
origin/port/core-v32.1:src/omnicore/rules.cpp:247  MSC_SP_BLOCK = 297110;
origin/port/core-v32.1:src/omnicore/rules.cpp:248  MSC_MANUALSP_BLOCK = 323230;
origin/port/core-v32.1:src/omnicore/rules.cpp:249  MSC_STO_BLOCK = 342650;
origin/port/core-v32.1:src/omnicore/rules.cpp:250  MSC_METADEX_BLOCK = 400000;
origin/port/core-v32.1:src/omnicore/rules.cpp:251  MSC_SEND_ALL_BLOCK = 395000;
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

Every line slice 3 §5.1 cites matches, including the port's
internal inconsistency (witness gates unreachable at lines
241–242, feature gates reachable at 999999) and the recurrence in
the `MutableConsensusParams` defaults (port `rules.cpp:610`–`658`,
spot-checked: `MSC_METADEX_BLOCK = 999999;` at line 613,
`MSC_BET_BLOCK = 999999;` at line 616). The mutation assertion
confirms the comparison is live: incrementing `MSC_SEND_BLOCK` by
one breaks equality, so the check would catch the change it exists
to catch. `FORCE_EXIT_ACTIVATION_BLOCK` appears in neither tree's
`rules.h`/`rules.cpp` on either ref, and no sentinel or activation
height differs from what slice 3 recorded — nothing was changed
by slice 3 or by this job.

### 4.2 Supporting presence checks (context for items 5, 7, 8)

These do not execute the items; they confirm the filings' static
premises so the NOT RUN rows rest on verified ground:

```text
origin/main:            src/omnicore=206  omni_func=32
origin/port/core-v32.1: src/omnicore=167  omni_func=15
reorg tests main: mempool_reorg.py, omni_peg_reorg.py, omni_reorg.py, wallet_reorgsrestore.py
reorg tests port: mempool_reorg.py, omni_reorg.py, wallet_reorgsrestore.py
origin/port/core-v32.1:src/omnicore/rpc.cpp:2590  omni_getinfo
origin/port/core-v32.1:src/omnicore/rpc.cpp:2902  omni_getcurrentconsensushash
origin/port/core-v32.1:test/functional/omni_reorg.py:10   class OmniReorgTest
origin/port/core-v32.1:test/functional/omni_reorg.py:67-68  post-reorg balance "1.00000000" (both nodes)
omni_peg_reorg.py: present on main (177 lines), absent on port
git log --all -S 1ce1212e…b925e: only report branches
  (slice 3, slice-2 verify, slice 2, PR #627 clean rebuild, Stage 4 verify, Stage 4a)
```

So `omni_reorg.py` and both tip RPCs exist on the tree slice 3 was
to build, `omni_peg_reorg.py` would still need a separate port or
a recorded absence, and no Stage 0 baseline artifact exists in
this repo to compare a future port hash against. The filed hash
at block 980,413 remains context only.

## 5. Flags — summary-only, slice-2-carried, or loosely worded

1. **989/990 is a quoted claim, never a slice-3 result.** Slice 3
   §4 item 4 cites it only as the Stage 2 recorded claim to compare
   against, and the slice-2 verification (§3.6 there) already
   established it comes verbatim from the Stage 2 commit message
   at `f160441ede`. It is correctly labelled in both filings, but
   any reader who lifts "989/990" out of slice 3 as an executed
   count would be wrong: no `test_bitcoin` binary has been built
   by any slice. Flagged so the number does not drift into a pass.
2. **The static mutation PASS belongs to the slice-2
   verification, not to slice 3.** Slice 3 §7 item 12 says so
   ("static analogue already PASS in slice-2 verify"), and the
   runtime analogue (§8.2 item 6) remains NOT RUN. The bounded
   re-run in §4.1 adds a fresh mutation-sensitivity assertion on
   this seat, but it is still a text comparison, not a daemon
   test. No runtime mutation evidence exists yet.
3. **Deliverable path differs from §8.1.** The spec names
   `doc/mastercoin/evidence/STAGE4-DIFFERENTIAL-SLICE3.md`; slice 3
   filed under `doc/mastercoin/rereview/` instead and says so in
   its §1. Content is unaffected; the deviation is disclosed, not
   hidden. Future filings should pick one home and keep it.
4. **Seat facts are single-seat records.** Slice 3's host context
   (hostname, sandbox identity, OpenSSH version, probe times) is
   plausible and consistent with this seat's reproduction (§3.1),
   but the exact probe timestamps and the earlier PID-style host
   details cannot be re-derived after the fact. The load-bearing
   claim — the sandbox, not the guest, refuses the connect — is
   corroborated independently here and in the slice-2
   verification, on three seats across two operating systems.
5. **§8.4 verdict wording.** Slice 3 says pass criteria are "none
   met, none failed on guest evidence." That is the honest
   reading: with no guest run, a criterion can neither pass nor
   fail. This pack keeps that wording and does not upgrade any
   NOT RUN to a fail, or any static PASS to a guest pass.

## 6. Residual Stage 4 gap list (task item 4)

What remains outstanding after PR #654, as found on this seat:

1. **A seat that passes the gate.** Slice 3 must be re-run from
   the Lenovo host terminal (outside any agent sandbox) or another
   seat whose `ssh -p 2223 ci@127.0.0.1 "echo SSH_OK"` exits 0.
   Until then §8.2 items 2–8 stay NOT RUN and no substitute local
   build counts as slice-3 evidence (§8.5).
2. **Guest head confirmation** (§8.2 item 2): `f160441ede…` on
   `port/core-v32.1`, clean, in `~/core32-0020/repo` — never yet
   observed from the guest itself.
3. **Clean rebuild** (item 3): no from-scratch CMake build of the
   port tree exists as evidence; the build/--version record is
   still missing, so the job-1115 stale-object failure mode is
   still unexcluded by a fresh build.
4. **Unit differential** (item 4): `test_bitcoin` has never run
   against a clean port build in Stage 4; the 989/990 Stage 2
   claim remains unverified by any slice.
5. **Reorg soak** (item 5): `omni_reorg.py`,
   `mempool_reorg.py`, and `wallet_reorgsrestore.py` have never
   run against a port build (0 tests), at default or extended
   scale; `omni_peg_reorg.py` still needs its separate port to the
   port tree or a recorded absence.
6. **Runtime mutation check** (item 6): the daemon-side analogue
   of the static check has never run; no mutated-build failure or
   reverted-build pass exists.
7. **Stage 0 baseline artifact** (§8.2 item 7, §8.5): no baseline
   hash artifact exists in the repo (§4.2), so even a successful
   guest run can only record the port hash with the comparison
   BLOCKED until a maintainer supplies or re-derives the baseline.
8. **Testnet parse** (item 8): no fresh-datadir testnet parse, tip
   `omni_getinfo` / `omni_getcurrentconsensushash`, mismatch
   count, or wall time has ever been measured.
9. **Sentinel decision** (item 9): the maintainer must still
   choose — adopt `INT_MAX` semantics on the port, or document
   `999999` as an intentional activation height — on the port
   branch, in a separate explicit change (§4.1). Recorded by
   slice 3 and confirmed here; not taken by either job, and no
   sentinel or activation height was changed.
10. **Stage 4a/4b lineage.** The slice-3 gaps above are the same
    runs Stage 4a (regtest soak) and Stage 4b (testnet parse) filed
    as NOT RUN; slice 3 was scoped to close them and did not,
    because the seat gate has now failed from three sandboxed
    seats. The next attempt needs a genuinely different seat, not
    another sandbox retry.

## 7. Security checklist

Scope note: both the PR #654 diff and this job's diff add one
evidence document each and touch no `src/`, consensus, Rust, or
test code, so no adversarial attack tests are added by either job
and none are called for inside a measurement job (§8). No audit or
red-team claim is made. Items with nothing to check in these diffs
are marked accordingly; open verification gaps are not hidden.

| # | Item | Verdict | Reason |
| --- | --- | --- | --- |
| 1 | Balances to addresses; absolute CLTV, not CSV | N/A | Docs-only diffs; no balance or timelock code touched |
| 2 | Witness ignored on mainnet; P2PKH/P2SH only | N/A | No parser or script code in either diff; witness gates compared statically in §4.1 only |
| 3 | Reorg/rollback of every credit | FAIL — not demonstrated | `omni_reorg.py` exists on the port head (§4.2) but has never run against a port build; 0 tests (§3 item 5) |
| 4 | Replay of deposits/bundles/leaves | FAIL — not demonstrated | The Stage 0 scenario that would exercise it never executed (§3 item 7) |
| 5 | Nullifiers bound to the note | N/A | Port tree has no shielded pool; nothing in either diff touches it |
| 6 | Anchors against real roots | N/A | No shielded or anchor code in the port tree or the diffs |
| 7 | Network bound and compared | PASS (static half only) | Mainnet heights and sentinel compared at file:line (§4.1); daemon-side binding NOT RUN |
| 8 | Untrusted counts capped before allocating | N/A | No count/allocation/parsing code in either diff |
| 9 | Crash consistency; reserve before broadcast | N/A | No wallet/broadcast/persistence code touched; no daemon ran |
| 10 | Bounds at `0`, `i64::MAX`, `0xffff` | FAIL — one discrepancy recorded | Port sentinel is reachable `999999` where `main` uses `INT_MAX` (§4.1); maintainer decision filed (§6 item 9), no code changed |
| 11 | Exact script push encodings | N/A | No script-construction code in either diff |
| 12 | Mutation check | PASS (static); runtime NOT RUN | §4.1: `MSC_SEND_BLOCK` +1 breaks the height equality; the §8.2 item 6 runtime analogue still needs the guest (§6 item 6) |

Items 3, 4, and 10 fail as verification items because the runs or
the decision they need do not exist — not because slice 3 hid
them. Slice 3 reports each one openly, which is the point of the
slice.

## 8. Scope compliance

- Single deliverable: this file under `doc/mastercoin/rereview/`,
  on this job's branch only. No existing PR branch was modified,
  rebased, or pushed to. Nothing was posted on GitHub.
- No code changes: no `src/`, consensus, Rust, CI, or test files
  were touched. No sentinel or activation height was changed;
  `FORCE_EXIT_ACTIVATION_BLOCK` and every activation parameter
  remain exactly as they were. The bounded re-run script ran from
  a scratch file that was deleted and is not part of this change.
- Nothing was left running, no datadir was created, and no
  credential was read, printed, or copied. Only the targeted
  static checks in §4 and the §3.1 probe ran; no full suite ran.
- Build status: **NOT BUILT** (guest daemon). Test status:
  **NOT TESTED** (guest dynamic checks).
