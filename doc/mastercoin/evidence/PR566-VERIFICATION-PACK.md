# Verification pack — DeepSeek report PR #566 (gap passes, light)

- **PR under review:** #566, branch `deepseek/20261219-1724-gap-code-3`,
  pinned head `743b14d57866ffe9ae6b386c3f233102b6dd17f1` ("deepseek: gap
  passes (light) — upstream #1327, #1332, #1326"). The PR adds one file,
  `doc/mastercoin/rereview/GAP-PASS-1327-1332-1326.md` (233 lines); it
  changes no code.
- **This pack:** independent verification of every finding in that report
  against current `main` (`084df34991e1f84fb86fc325f4e3667ef629813e` at
  verification time; the PR base `704abf771a` differs only by later
  merges that do not touch the cited files — each citation below was
  re-read on `origin/main`).
- **Method:** static re-reading of every cited file:line on `origin/main`,
  plus consumer searches for the changed key format. No build or test
  suite was run (see "Unverified" below). DeepSeek's findings were
  treated as leads, not verdicts.

## Confirmed defect, stated plainly (top finding)

One defect in the report is real: since upstream #1332 widened the
wallet-history sort key to 20 characters, the Qt transaction-history
dialog still parses it as the old 16-character key, so every confirmed
Omni transaction shows as "Unconfirmed" with 0 confirmations and all
confirmed rows share one sort key in that dialog
(`src/qt/txhistorydialog.cpp:239,257-259` on main).

**Real severity: low, GUI-only.** This is a display defect in the Qt
wallet's history view. It is not a consensus defect, not a funds defect,
and it does not affect the daemon, the RPC layer, or transaction
processing: the only other consumers of the same key
(`src/omnicore/rpc.cpp:2646`, `src/qt/tradehistorydialog.cpp:300`) use
the key solely for map ordering and read only the tx hash, and the new
20-character key actually fixes their ordering. The report's "FAIL
(blocking defect)" framing is correct that the Qt view is broken, but
"blocking" overstates it — nothing downstream of the dialog consumes
the mis-parsed height. Fix belongs in a follow-up PR (report-only here):
parse `length() == 20` with `substr(0,10)` / `substr(10)`.

## Finding-by-finding verification

| # | Report claim | Mark | Evidence on current main |
|---|---|---|---|
| 1 | #1327 PASS: `CDBBase::Open` null-inits, stores `openStatus` every call | CONFIRMED | `src/omnicore/dbbase.cpp:35-46` (`db = nullptr`, `pdb.reset` only on `status.ok()`, `openStatus = status`); `src/omnicore/dbbase.h` `IsOpen()` = `pdb != nullptr`, `GetOpenStatus()` |
| 2 | #1327 PASS: `CheckOmniDatabaseOpened` aborts via `InitError`, lock hint only on `IO error: lock ` | CONFIRMED | `src/omnicore/omnicore.cpp:1514-1531`; LevelDB lock contention formats as `IO error: lock <path>/LOCK: ...` (`src/leveldb/util/env_posix.cc:651,658`, prefix `src/leveldb/util/status.cc:60-61`); non-lock LOCK errors return `PosixError(filename, errno)` without the `lock ` prefix (`env_posix.cc:644-646`) |
| 3 | #1327 PASS: all 10 Omni LevelDBs checked before use | CONFIRMED | Nine-DB array checked at `src/omnicore/omnicore.cpp:1584-1597`; `OMNI_coinscache` checked at `:1652-1653` before `clear_all_state()`; `git grep "class.*: public CDBBase"` on main returns exactly the 10 production subclasses, all covered. `src/init.cpp:1586-1589` returns false when `mastercore_init(node) != 0`; `mastercore_shutdown` deletes partial DBs (`omnicore.cpp:1740-1780`) |
| 4 | #1327 residual edge: `TryCreateDirectories` can throw before `DB::Open`, caught by `bitcoind.cpp` top-level catch | CONFIRMED (non-blocking, as reported) | `src/omnicore/dbbase.cpp:35`; `src/bitcoind.cpp:236-238` catches `std::exception` around `AppInit()`, `fRet` stays false. Pre-existing, not a #1327 regression. Test-harness callers ignoring the return (`src/test/util/setup_common.cpp:255`) also confirmed |
| 5 | #1332: cutoff `999999` → `INT_MAX`, key `%06d%010d` → `%010d%010d`, inclusive filtering | CONFIRMED | `src/omnicore/walletfetchtxs.h:10,17`; `src/omnicore/walletfetchtxs.cpp:65,76`; inclusive checks at `walletfetchtxs.cpp:63` and `src/omnicore/dbstolist.cpp:89-103`. `src/omnicore/rpc.cpp:2637` keeps its own `999999999` default — confirmed unaffected |
| 6 | #1332 defect: Qt dialog still parses old 16-char key (`length() == 16`, `substr(0,6)`/`substr(6)`) against new 20-char keys | CONFIRMED (severity corrected — see top finding) | `src/qt/txhistorydialog.cpp:239` (pending) and `:257-259` (confirmed) on main; defaults `blockHeight(-1), blockByteOffset(0)` at `src/qt/txhistorydialog.h:34-35`; consequences at `txhistorydialog.cpp:342-359` (0 confirmations) and `:403-418` ("Unconfirmed", tied sort key). The 20-char key producer is `walletfetchtxs.cpp:65,76` |
| 7 | #1326 PASS: Class A BTC-payment hint gated on `parser_data` with prior `parser_readonly` guard; only the two log lines affected | CONFIRMED | `src/omnicore/omnicore.cpp:1119-1123`; `msc_debug_parser_data = 0` and `msc_debug_parser_dex = 1` at `src/omnicore/log.cpp:27,30`; real DEx payment log remains under `parser_dex` at `omnicore.cpp:1354` |
| 8 | #1326 low doc mismatch: `debug.md` still documents pre-#1326 hint ownership | CONFIRMED (doc-only, low) | `src/omnicore/doc/debug.md:45-47` on main still credits `parser_readonly`/`parser_dex` with the Class A hint and does not mention `parser_data` now gates it |

No finding is marked WRONG. One report inaccuracy too small to change
any verdict: the pending sentinel key at finding 6 is
`21474836470000000000` (20 chars: `%010d` of `INT_MAX` plus `%010d` of
0), not the 19-digit string printed in the report; the ordering
conclusion is unchanged.

## Observations (missed by the report, same surface)

1. **Blast radius is one file.** The report names the Qt dialog defect
   but does not enumerate the other `FetchWalletOmniTransactions`
   consumers. On main they are `src/omnicore/rpc.cpp:2646`
   (`omni_listtransactions`, iterates values only) and
   `src/qt/tradehistorydialog.cpp:300` (reads only `it->second`). Both
   benefit from the corrected 20-char ordering; neither parses the key.
   The defect cannot leak into RPC output or trade history.
2. **The pre-existing position fallback interacts with the fix.** When
   `FetchTransactionPosition` misses, it returns `999999`
   (`src/omnicore/dbtransaction.cpp:114-119`), which under `%010d`
   sorts after any real in-block position at the same height. The
   report notes the unchanged collision behavior; the width change
   makes the fallback consistently last-in-block rather than
   order-breaking, a small improvement the report does not mention.
3. **No regression test exists for the key-format contract.** The
   producer (`walletfetchtxs.cpp`) and the Qt parser have no shared
   constant or test pinning the 20-char layout, which is how the stale
   parser survived the upstream merge. The follow-up fix should pin
   the layout in one place or stop parsing the display key.

## Security checklist (Antony, 16 Dec 2026)

This job changes no code — docs only — so most items are N/A; items
touched by the verified surface are marked on the evidence above.

| # | Item | Mark | Reason |
|---|---|---|---|
| 1 | Omni balances belong to addresses; CLTV not CSV | N/A | No timelock or balance code in scope |
| 2 | Mainnet ignores witness outputs; P2PKH/P2SH only | N/A | No destination/script code in scope |
| 3 | Reorgs/rollbacks roll back with journal | N/A | No credit/state code in scope |
| 4 | Replay: deposits/bundles/leaves not reusable | N/A | No such code in scope |
| 5 | Nullifiers/seeds bound to note | N/A | No shielded code in scope |
| 6 | Anchors checked against real roots | N/A | No anchor code in scope |
| 7 | Network bound and compared | N/A | No network-binding code in scope |
| 8 | Untrusted counts capped before allocating | N/A | No allocation from untrusted bytes in scope |
| 9 | Crash consistency: reserve before broadcast | PASS | #1327's verified behavior is exactly this shape: DB-open failure aborts startup before any state is used (`omnicore.cpp:1514-1531,1584-1597,1652-1653`) |
| 10 | Bounds: no overflow at 0xffff / i64::MAX / zero | PASS | #1332 verified: `INT_MAX` fits `%010d` (10 digits), heights 999999/1000000 both included, no off-by-one (`walletfetchtxs.h:17`, `walletfetchtxs.cpp:63-76`) |
| 11 | Exact script push encodings | N/A | No script code in scope |
| 12 | Mutation check: deleting a critical increment fails a test | N/A | No code changed by this job; noted as observation 3 that no test pins the key layout |

## Unverified

- **NOT BUILT, NOT TESTED.** No build, unit, Qt, or functional test was
  run in this job; all marks rest on static re-reading of the cited
  code on `origin/main` (`084df34991`). The Qt defect's runtime
  symptoms ("Unconfirmed", 0 confirmations, tied sort) are derived
  from the dialog source, not observed in a running client.
- The report's Python sort-key simulation was not re-run; its claims
  were checked by hand against the format strings (`%010d%010d` is
  fixed-width 20 for all non-negative heights up to `INT_MAX`, so
  lexicographic order equals numeric order) and found correct.
- Upstream merge identities (`7a63db9e42`, `b413fa92eb`, `3d775b9f40`)
  were taken from the report; the landed code, not the merge metadata,
  is what was verified.

## Verdict summary for the maintainer

| Upstream | Report verdict | Verified |
|---|---|---|
| #1327 (DB-open abort) | PASS | PASS — confirmed as described |
| #1332 (block 999,999 / sort keys) | FAIL (blocking) | Code fix confirmed; one real follow-up defect in the Qt history dialog only — low severity, GUI display, not blocking for consensus, funds, daemon, or RPC |
| #1326 (Class A hint gating) | PASS | PASS — confirmed; stale `debug.md` rows are a doc-only low |
