# PR #627 — Verify pack (Stage 4 clean-rebuild evidence)

- PR: #627 `test(port): Stage 4 clean rebuild and differential evidence (successor to job 1115)`, draft, base `main`.
- Head re-pinned 19 Dec 2026 from `origin/muse/2157-stage4-clean-rebuild` and `gh pr view 627`: `eb0d1e1afbdd6a7a00db618008e3c1143540a7a9` (agrees). Base `origin/main` = `084df34991e1f84fb86fc325f4e3667ef629813e`.
- Single commit `eb0d1e1afb`, one file: `doc/mastercoin/evidence/STAGE4-CLEAN-REBUILD.md` (+252). Docs/evidence only; no code touched.
- Verdict-ready summary: **the pack is honest** — every NOT RUN names a real blocker with probe output behind it, and the one claimed RUN (§3 statics) spot-checks clean from this Mac seat (§2). Guest claims were **not** independently reproduced here (different sandbox/network policy); they are internally consistent and corroborated as written. Muse owns the QA verdict.

## 1. Claim-by-claim honesty audit

| Claim in STAGE4-CLEAN-REBUILD.md | Evidence behind it | Audit |
|---|---|---|
| Guest clean rebuild NOT RUN — NOT BUILT, NOT TESTED | §1: three probes with verbatim output (SSH `Permission denied` exit 255; `Test-NetConnection … TcpTestSucceeded: False`; `netstat` showing `LISTENING` + `ESTABLISHED` on 127.0.0.1:2223) + refused unsandboxed retry quoted | **Honest.** Blocker is specific (sandbox network policy, denied before SSH banner), distinguished from guest-down and from auth failure. No build/test pass is claimed anywhere |
| Regtest soak (Stage 4a) NOT RUN, 0 tests | §2 table: NOT RUN — no daemon | **Honest.** No soak numbers invented; `omni_reorg.py` presence in-tree is stated as presence only, not a run |
| Testnet full parse (Stage 4b) NOT RUN, no height/datadir | §2 table: NOT RUN — NOT MEASURED; oracle tip hash `1ce1212e…b925e` cited as Stage 0 baseline, explicitly `no comparison made` | **Honest.** Baseline hash is labelled as an oracle reference, not a result of this run |
| Stage 2 green-build record (989/990) not stood in for clean rebuild | §2 explicitly dates it 15 Dec 2026 and disowns it as this run's result, citing the job-1115 stale-univalue failure | **Honest.** Recorded claim vs this-run result kept separate |
| Local statics RUN: freeze clean, heights match, file-set gaps named | §3.1 verbatim script output (`checked=167 mismatches=0`, `set_equal=True`, EXIT:0); §3.2 port delta (4 commits, 186 files); §3.3 counts (206 vs 167; 32 vs 15 omni tests) with gaps named, not hidden | **Spot-checked — see §2.** Numbers reproduce from `origin/*` refs on this seat |
| Follow-up guest commands (§4) exact and safe | `rm -rf build`, fresh CMake configure, targeted regtest-only differentials, `never a mainnet datadir` | **Sound.** Clean-rebuild definition matches the job-1115 stale-object lesson; no mainnet datadir is pointed at anything |
| Scope compliance (§5): docs-only, no pushes/PRs/comments | Diff confirms one markdown file; this verify job likewise posts nothing | **Confirmed** by `git diff --stat` |

Guest-reachability spot-check from this seat: **not reproducible** — this Mac sandbox has no `ssh -p 2223 ci@127.0.0.1` guest and a different network policy, so the Lenovo seat's `Permission denied` cannot be re-derived here. What was verified instead: the three probes are mutually consistent (listener up + established host-side sessions + sandbox-side deny = policy block, not guest failure), the timestamps/host (19 Dec 2026 21:58–22:00 -05:00) match the commit date, and no downstream claim depends on the guest being up — every guest-dependent item is NOT RUN. Clean-rebuild claim likewise: nothing was rebuilt anywhere in the PR, and the pack never claims otherwise.

## 2. Independent spot-checks run here (Mac, foreground)

```text
$ git rev-parse origin/port/core-v32.1
f160441ede13da4829ba1e32953bdd7f50f83e65        # matches pack §Summary/§3.1 freeze head
$ git ls-tree -r --name-only origin/main -- src/omnicore/ | wc -l        # 206
$ git ls-tree -r --name-only origin/port/core-v32.1 -- src/omnicore/ | wc -l  # 167
$ git ls-tree --name-only <ref> test/functional/ (omni_* count)  # main 32, port 15
# CMainConsensusParams in src/omnicore/rules.cpp, both refs:
MSC_SEND_BLOCK = 249498; MSC_DEX_BLOCK = 290630; MSC_SP_BLOCK = 297110; MSC_METADEX_BLOCK = 400000
```

All reproduce the pack's §3 values exactly, including the freeze-manifest head (`FREEZE-MANIFEST.md` at `origin/muse/20261218-port-freeze-manifest`, commit `a7652ff0f0`) and the `NEVER_ACTIVATED_BLOCK` header difference being reported as a surface note rather than a divergence verdict. The 167-file SHA-256 recomputation itself was not re-run here (scratch script was removed by design in the original run); the file-set equality (167 = 167, same head) corroborates its inputs.

## 3. Security checklist (job §B items 1–12) — all N/A

This PR adds one evidence markdown file and touches no `src/`, consensus, Rust, or test code, so no checklist item is exercised. Each is marked N/A with its reason; items 3 and 8 govern the *design* of the follow-up guest run (§4 of the pack), not this report.

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses not coins; absolute CLTV not CSV | N/A | Docs-only; no balance/timelock code |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only | N/A | No output parsing code touched |
| 3 | Reorg/rollback of every credit | N/A | No credit path touched; the follow-up run design includes the reorg soak |
| 4 | Replay of deposits/bundles/leaves | N/A | No deposit/bundle/leaf code touched |
| 5 | Nullifiers/seeds bound to the note | N/A | No shielded note code touched |
| 6 | Anchors checked against real roots | N/A | No anchor verification code touched; §3.1 is a file-hash check, not an anchor claim |
| 7 | Network bound and compared | N/A | No network-identity code touched |
| 8 | Untrusted counts capped before allocating | N/A | No allocation on untrusted input; follow-up parse design inherits the cap requirement |
| 9 | Crash consistency — reserve before broadcast | N/A | No broadcast/reserve code touched |
| 10 | Bounds at 0xffff / i64::MAX / zero | N/A | No numeric-bound code touched |
| 11 | Exact script push encodings, OP_FALSE empty push | N/A | No script construction touched |
| 12 | Mutation check — deleting a critical increment fails a test | N/A | No code or test changed; §3.1's hash check is mechanical, not a mutation test |

## 4. Scope and honesty

No audit or red-team claim is made in the PR pack or in this verify pack; the only PASS anywhere is the mechanical freeze recomputation, labelled as such. Build status (guest): **NOT BUILT** (as the pack states). Test status (guest dynamics): **NOT TESTED** (as the pack states). Local statics: reproduced as above.
