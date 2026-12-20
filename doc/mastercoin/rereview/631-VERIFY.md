# PR #631 — Verification Pack (#620 build fix)

Date: 2026-12-19 · Verifier branch: `muse/20261219-2259-mcb-verify-631-634-verify-631-634`
QA verdict: owned by Muse. This pack is evidence only — no audit claim is made.

## Head re-pin

| Item | Value |
|---|---|
| PR | #631 — `fix(shielded): #306 repair PR #620 build break (stale nullifiers access)` |
| Head (re-fetched `origin/pr/631`) | `c9d1d8144474041bb8b856eb514a504c16944cb8` |
| Stack | `d556ab2400` slice 1 → `2570aec96e` slice 2 → `c9d1d81444` (tip) |
| Tip diff vs slice 2 | 1 file, 1 insertion, 1 deletion |

Tip change (`pool_server.rs`, `handle_pool_http`):

```diff
-            .nullifiers
+            .nullifiers()
```

## Build

`cargo check -p mastercoin-shielded` at head `c9d1d81444`: **BUILDS** (finished dev profile; 2 pre-existing unused-import warnings only).

## Targeted tests

`cargo test -p mastercoin-shielded --test canonical_spent_registry`: **6 passed, 0 failed** (incl. `pool_spent_note_must_not_exit_on_l1`, `queued_pool_spend_blocks_l1_exit_import`, both WAL-replay orders).

## Mutation check

Reverting the tip fix (`.nullifiers()` → `.nullifiers`) in a throwaway worktree: `cargo check` fails with `error[E0615]: attempted to take value of method 'nullifiers'`. The fix is load-bearing; restored afterwards.

## Security checklist

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances to addresses, absolute CLTV not CSV | N/A (tip) | Tip touches no exit/locktime code; inherited `force_exit.rs` pins absolute CLTV (`CLTV_INITIAL_DELAY 26_208`) |
| 2 | Mainnet Omni witness outputs ignored | N/A | No Omni parsing touched |
| 3 | Reorg/rollback of every credit | N/A (tip) | Rollback arrives in slice 3 (PR #634 stack), not in #631's slices 1–2 |
| 4 | Replay of deposits/bundles/leaves | PASS (stack) | `double-spend`/replay refusals exercised by `canonical_spent_registry` (6/6) |
| 5 | Nullifiers/seeds bound to the note | PASS (stack) | `SpentRegistry` binds pair-nullifiers + link tokens to note commitments; `registration_refusals_and_unbound_spend_still_works` passes |
| 6 | Anchors checked against real roots | N/A (tip) | No anchor/root code in tip diff |
| 7 | Network bound and compared | N/A | No network-parameter code touched |
| 8 | Untrusted counts capped before allocating | N/A (tip) | The changed handler builds `Vec` from internal state (`st.notes[start..]`), not untrusted counts |
| 9 | Crash consistency — reserve before broadcast | PASS (stack) | WAL-replay tests pass in both spend orders |
| 10 | Bounds at 0xffff / i64::MAX / zero | N/A | No arithmetic bounds touched by tip |
| 11 | Exact script push encodings / pinned preimages | N/A (tip) | No script serialization in tip diff |
| 12 | Mutation: deleting a critical increment fails a test | PASS | See Mutation check above — build fails without the fix |

## Notes

- Docs-only verification; no code changed on this branch.
- Tests listed exist and were run as shown; no audit or red-team claim is made.
