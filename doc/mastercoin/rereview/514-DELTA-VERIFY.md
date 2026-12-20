# PR #514 delta re-verify — head move after the #562 QA pack

Docs-only delta pack. No code was changed in this job, and no QA
verdict is declared here (Muse owns QA verdicts). No audit claim
is made.

## 1. Re-pinned heads (fresh local `origin/*` refs, sandbox checkout)

| Ref | Commit | What it is |
|---|---|---|
| `origin/muse/20261219-1718-514-qa-pack` (PR #562) | `13b49ac834dc8a5f8cfcbe27c0b59e3a793c66ab` | `docs(evidence): QA pack for PR #514…`; its own header pins the audited PR head as `fd493256db77a5391f30218434488de3f1665e0c` |
| PR #514 head **as audited by #562** | `fd493256db77a5391f30218434488de3f1665e0c` | `test(shielded): signet live test of the #306 exit — harness + run report` (blocked-run version), stacked on `bbb699d37f`/`357b51d7b0` |
| PR #514 **current head** (`origin/muse/20261219-1140-306-signet-live-test`) | `a92a2e73cf24bff63a1b59c16fe5a6cd79b2b246` | `docs(shielded): signet live run PASS — deposit/exit txids + reconciliation (#306, job 20261219-1750)` on top of `82416a1eedece261bbfdedcb47d7a363b6f02a4f` (the same harness+report commit, rebased onto `main@955a3318`) |

The task brief dates the head move to 2026-12-20T00:46Z (push
time); the commit itself is authored 2026-12-19 19:46 -0500. Both
are consistent with “updated after the #562 pack” (pack commit
2026-12-19 17:22 -0500).

## 2. Exact delta `fd493256db..a92a2e73cf`

A raw `git diff fd493256db..a92a2e73cf` shows 83 files / +14,221
lines, but that is almost entirely **base movement**: run 2 rebased
the branch onto merged `main` (PRs #494 `955a3318`, #495 `13030b91`
and everything main had absorbed since the old stack point
`357b51d7b0`). Those files (CI workflows, indexer, wire settlement,
crowdsale tests, docs wave, …) are main's commits arriving via the
rebase, not PR #514 author changes, and they were already reviewed
on their own PRs.

The PR-authored delta is exactly:

- `doc/mastercoin/design/306-SIGNET-LIVE-TEST.md` — the only file
  in `git diff 82416a1eed..a92a2e73cf` (1 file, +123/−78) and the
  only PR file differing across the whole range. Hunks:
  1. Title: `(job 20261219-1140)` → `(jobs 20261219-1140 / 20261219-1750)`.
  2. §1 status paragraph: **BLOCKED at faucet funding** → **PASS on
     public signet**, naming exit txid
     `bd679275…94d652` at height 335,959.
  3. §2: new “Run-2 base” paragraph (rebase onto `main@955a3318`,
     suites re-verified 10+6, no-env skip confirmed).
  4. §5 rewritten: blocked-run faucet post-mortem replaced by the
     run-2 PASS report (3 faucet UTXOs, consolidation
     `d99b2e1f…2049` @335,951, deposit `826ac98b…aea8` @335,952,
     exit `bd679275…94d652` @335,959, refused second exit
     `db246baa…0f65`, exact sat reconciliation, unspent-by-design list).
  5. §6 deliverable map: “stacks #494/#495, rebase later” → “rebased
     onto `main@955a3318` in run 2”.
- Harness **byte-identical**: blob
  `f15deef73724fcd24c8eba1a2924145c2c58eb14` for
  `rust/crates/mastercoin-shielded/tests/exit_signet_live.rs` at
  both heads (`git rev-parse <head>:<path>`). No production file
  (`force_exit.rs`, `exit_l1.rs`) differs in the PR-authored delta;
  `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` is unchanged at the new
  head (`force_exit.rs`, `pub const FORCE_EXIT_ACTIVATION_BLOCK: i32 = i32::MAX;`).

## 3. Which #562 claims survive, which are invalidated

| #562 claim (PR514-QA-PACK.md) | Status at `a92a2e73cf` |
|---|---|
| Live run BLOCKED; “no signet txids exist yet”; treat as not-yet-performed | **INVALIDATED** — superseded by §5 PASS with txids; re-derived in §4 below |
| Verdict guidance “Do not merge on live-test credit” (premised on no run) | **INVALIDATED as premised** — a run is now claimed; whether it earns live-test credit is for QA on the §4 evidence, not decided here |
| D-QA1 rotated vault never funded/exited; green run proves only (a) registry rotation + (b) independent vault-B exit | **SURVIVES, now self-disclosed** — new §5 “Rotation (leg R)” states registry-layer only, no L1 rotation txid (G3), vault A `826ac98b…:0` remains unspent, exit spends vault B `:1`. The PASS wording (“deposit, registry rotation binding, unilateral exit…”) no longer over-reads as rotate→exit continuity |
| D-QA2 zero-value change at printed minimum 20,600 (`20600−20000−600=0`) | **SURVIVES (latent)** — harness unchanged (blob above); run 2 funded 21,000 → 400-sat change, so the bug was not triggered, not fixed |
| D-QA3 stale-A negative by construction; pre-CLTV negative silently skippable | **SURVIVES in substance** — §5 records `negative1_stale_A … utxo_half=NOT_RUNNABLE_GAP_G3` (registry half only) and does record the pre-CLTV `CltvNotMature` refusal this run, so the skip did not bite run 2; the harness can still skip it silently on a slower funding confirmation |
| Fidelity audit (production APIs only; substitutions D1/synthetic keys/structural operator death) | **SURVIVES** — harness identical, so every traced call site and line reference in #562 still resolves at the new head |
| Planned arithmetic table (payout 8,640 / fee 360 / anchor 1,000 / CLTV formula) | **SURVIVES and now matches claimed on-chain values** — see §4 |
| “Everything executable NOT RUN in sandbox; host build decides” | **SURVIVES for #562's context**; this pack repeats it for the delta (§5) |
| Unverified: real 26,208 CLTV ladder, cooperative branch, note layer (G3/G4/G5) | **SURVIVES** — explicitly restated in new §1/§5 |

## 4. Re-derivation of the invalidated claims at the current head

All values below are read from `306-SIGNET-LIVE-TEST.md` at
`a92a2e73cf` and checked internally (executed arithmetic in §5).
The sandbox cannot reach a signet node or explorer, so the report's
“explorer cross-checked” statement and the txids' existence on
public signet are **author-recorded, NOT independently verified
here**; what is verified is internal consistency + consistency
with the unchanged production arithmetic #562 already traced.

- **Consolidation** `d99b2e1f…` @335,951: 10,000+10,000+10,000 =
  21,000 (vout 0, harness funding) + 8,500 change + 500 fee = 30,000 ✓.
  Faucet UTXOs `2fbb76e5…:0` @335,926, `7e2f597b…:2` @335,927,
  `20ca3696…:0` @335,945 all precede it ✓ ordering.
- **Deposit** `826ac98b…` @335,952 spends consolidation vout 0:
  21,000 = 10,000 vault A (vout 0) + 10,000 vault B (vout 1) +
  400 change + 600 fee ✓ — and 400 ≠ 0 confirms D-QA2 was avoided
  by the 21,000 funding, exactly as #562 predicted.
- **D1/CLTV**: `funding_height 309,749 + 26,208 = 335,957` and
  `tip 335,951 + OFFSET 6 = 335,957` ✓ both routes agree; exit
  locktime 335,957 < exit height 335,959 ✓ mature; production
  constant 26,208 unchanged (deviation is in the false descriptor
  `funding_height`, as #562 traced).
- **Exit** `bd679275…` @335,959 spends `826ac98b…:1`:
  10,000 = 8,640 payout + 1,000 CPFP anchor + 360 fee
  (180 vB × 2 sat/vB, production fee model) ✓ — byte-for-byte the
  values in #562's planned-arithmetic table, now claimed observed.
  Sequence `0xfffffffe` + locktime set is the CLTV-spend shape the
  serializer emits; vout 1 as the 0-value OP_RETURN marker matches
  `parse_exit_transaction`'s strict layout as traced by #562.
- **Second exit** `db246baa…` refused by node + `DoubleClaim` on
  re-import: consistent with #562's “Negative 2 sound” row (fresh-fee
  rebuild via production serializer; spent UTXO + spent-note ledger).
- **Unspent-by-design** (vault A 10,000, A-change 8,900, B proceeds
  9,640) follows from G3 and the harness having no sweep step ✓.

Residual bound on the PASS (unchanged from #562, restated so the
PASS is not over-credited): the run proves deposit + registry
rotation binding + unilateral exit of an independently funded
vault B + evidence import + double-exit refusal on public signet.
It does **not** prove exiting a rotated vault (D-QA1/G3), the real
CLTV ladder (D1), or the shielded-note layer (G5).

## 5. Targeted test re-run (most load-bearing case for the delta)

Chosen case: `rotation_binding` (it carries the registry-rotation
claim the PASS now rests on, and would catch any production drift
smuggled in by the rebase). Attempted in a throwaway worktree at
`a92a2e73cf`:

```text
cargo : The term 'cargo' is not recognized as the name of a cmdlet, function, script file, or operable program.
```

**NOT TESTED / NOT BUILT in this sandbox** — no Rust toolchain on
PATH (same blocker #562 recorded verbatim), and the sandbox also
refused the throwaway worktree under `$env:TEMP`
(`fatal: could not create leading directories … Permission denied`).
GitHub Actions on the draft PR / the host runner's targeted build
is the tester of record; this pack claims no local pass.

What *was* executed here (independent re-derivation of the delta's
load-bearing numbers, Python, all assertions held):

```text
exit 10000        (8640+1000+360)
deposit 21000     (10000+10000+400+600)
consol 30000      (21000+8500+500)
fee 360           (180*2)
cltv 335957 335957  (309749+26208 == 335951+6)
dqa2-at-min 0     (20600-20000-600, D-QA2 still latent)
```

Plus blob-equality of the harness across heads (§2), which is the
mutation-relevant fact for the delta: because no harness or
production byte changed, every executable claim #562 made about
the code carries over unchanged; only the *run record* changed.

## 6. Security checklist (12 items, delta only)

1. **Absolute CLTV, not per-coin CSV** — N/A to delta (no script
   change); new §5 still reports absolute locktime 335,957. ✓ no regression.
2. **P2PKH/P2SH destinations (mainnet witness rule)** — delta is a
   signet run record; vaults remain P2WSH force-exit vaults as
   before, `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` keeps the path
   off mainnet. ✓ unchanged.
3. **Reorg/rollback with journal** — no state code in delta; run
   report's 2-conf evidence depth is a record, not new crediting. ✓
4. **Replay (deposits/bundles/leaves)** — PASS now *claims* the
   double-exit replay refused live (`DoubleClaim` + node refusal);
   code path unchanged from #562's trace. ✓ (author-recorded).
5. **Nullifiers bound to the note** — unchanged; D-QA1's masking
   mechanism (nullifier from `(note, outpoint)` only) is precisely
   why the rotation credit stays bounded. Noted, not introduced. ⚠ pre-existing bound.
6. **Anchors vs real roots** — evidence now claimed from a real
   third-party block (`0000000f84…e8c1`); not independently
   fetched here. ⚠ author-recorded.
7. **Network bound/compared** — signet `tb1q…`/P2WSH encodings in
   §5 are Testnet-network encodings as #562 checked; no code change. ✓
8. **Untrusted counts capped before alloc** — no parser change in delta. ✓ N/A.
9. **Crash consistency (reserve before broadcast)** — no wallet/
   broadcast code in delta; consolidation→deposit→exit sequencing
   in §5 is confirm-then-spend. ✓
10. **Bounds 0 / i64::MAX / 0xffff** — D-QA2 *is* the 0-bound case
    (0-sat change at minimum funding); survives latent (§3). ⚠ pre-existing, unfixed by delta.
11. **Exact script push encodings** — exit accepted “as built, no
    fix-ups” is claimed against signet mempool policy; serializer
    bytes unchanged. ✓ (author-recorded).
12. **Mutation check** — delta touches no check and no test, so no
    test can have been weakened by it; conversely the doc-only
    PASS flip is exactly the kind of change no test guards, which
    is why §4 re-derives its numbers instead of trusting the flip. ✓ with that caveat.

No delta item touches consensus, activation parameters, the
reserve, or indexer state. Quarantine respected: no #306 covenant
prototype work, no activation change.

## 7. Bottom line for the reviewer

- #562's code-level findings (D-QA1/D-QA2/D-QA3, fidelity audit)
  **all survive** — the harness and production code are identical.
- #562's “no live run exists” premise is **superseded**: run 2
  claims a complete PASS whose internal arithmetic, heights, and
  outpoint chain reconcile exactly (§4), with D-QA1 now disclosed
  in the report itself.
- Still outstanding for any merge decision (not decided here):
  independent on-chain confirmation of the four txids (needs a
  signet node/explorer outside this sandbox), the host/CI targeted
  build-test of `rotation_binding` + `exit_l1` at `a92a2e73cf`
  (NOT RUN here), and the author's D-QA2 harness fix if the printed
  minimum is to be safe to follow.
