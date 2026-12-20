# Verification pack — DeepSeek report PR #566 (gap passes, light)

- **PR under review:** #566, branch `deepseek/20261219-1724-gap-code-3`,
  pinned head `743b14d57866ffe9ae6b386c3f233102b6dd17f1`
  ("deepseek: gap passes (light) — upstream #1327, #1332, #1326").
  The PR adds one file,
  `doc/mastercoin/rereview/GAP-PASS-1327-1332-1326.md` (233 lines, 14197 bytes);
  it changes no code.
- **This pack:** independent verification of every finding in that report
  against current `main` (`084df34991e1f84fb86fc325f4e3667ef629813e` at
  verification time; the PR base `704abf771a` differs from `main` only by
  later merges that do not touch the cited files — `git diff HEAD..main`
  over every cited `src/` path is empty, so every `file:line` below is
  valid on both the PR head and current `main`).
- **Method:** static re-reading of every cited `file:line` on `main`, plus
  consumer searches for the changed key format and merge-identity checks
  (`git merge-base --is-ancestor`, `git diff` numstat). No build or test
  suite was run (see "Unverified" below). DeepSeek's findings were treated
  as leads, not verdicts.

## Top line

One defect in the report is real: since upstream #1332 widened the
wallet-history sort key to 20 characters, the Qt transaction-history
dialog still parses it as the old 16-character key, so every confirmed
Omni transaction shows as "Unconfirmed" with 0 confirmations and all
confirmed rows share one sort key in that dialog
(`src/qt/txhistorydialog.cpp:239,257-259` on `main`).

**Real severity: low, GUI-only.** This is a display defect in the Qt
wallet's history view. It is not a consensus defect, not a funds defect,
and it does not affect the daemon, the RPC layer, or transaction
processing: the only other consumers of the same key
(`src/omnicore/rpc.cpp:2646`, `src/qt/tradehistorydialog.cpp:300`) use
the key solely for map ordering and read only the tx hash, and the new
20-character key actually fixes their ordering. The report's "FAIL
(blocking defect)" framing is correct that the Qt view is broken, but
"blocking" overstates it — nothing downstream of the dialog consumes
the mis-parsed height, and the report PR itself changes no code so
there is nothing to block. Fix belongs in a follow-up PR (report-only
here): parse `length() == 20` with `substr(0,10)` / `substr(10)`.

## Finding-by-finding verification

Marks: **CONFIRMED** = the code does what the report claims.
**WRONG** = it does not (actual behaviour shown). **UNVERIFIABLE** =
evidence missing (stated).

### Upstream #1327 — abort startup when Omni DB cannot be opened

| # | Report claim | Mark | Evidence on current main |
|---|---|---|---|
| F-1327-1 | `CDBBase::Open` null-inits `db`, assigns `pdb` only on `status.ok()`, stores `openStatus` every call | CONFIRMED | `src/omnicore/dbbase.cpp:38-45` (`leveldb::DB* db = nullptr` at `:38`, `pdb.reset(db)` inside `if (status.ok())` at `:40-41`, `openStatus = status` at `:45`) |
| F-1327-2 | `pdb` / `openStatus` / `IsOpen()` / `GetOpenStatus()` accessors | CONFIRMED | `src/omnicore/dbbase.h:227` (`std::unique_ptr<leveldb::DB> pdb`), `:230` (`leveldb::Status openStatus`), `:338` (`IsOpen()` = `pdb != nullptr`), `:343` (`GetOpenStatus()`) |
| F-1327-3 | `CheckOmniDatabaseOpened` reports via `PrintToLog` + `InitError(Untranslated(msg))`, returns false; lock hint only on `IO error: lock ` | CONFIRMED | `src/omnicore/omnicore.cpp:1514-1531`; message format at `:1526-1527` (`Failed to open the Omni Layer database %s: %s.%s It is unsafe to continue.`), hint gate at `:1522` (`status.find("IO error: lock ")`) |
| F-1327-4 | All ten production `CDBBase` subclasses are covered (nine in array + `OMNI_coinscache`) | CONFIRMED | Nine-DB array at `src/omnicore/omnicore.cpp:1584-1597` (constructed at `:1574-1582`); `OMNI_coinscache` at `:1652-1653` before first use. `git grep "class.*: public CDBBase"` on `main` returns exactly 10 production subclasses: `COmniCoinsCache`, `COmniAddressDB`, `COmniFeeCache`, `COmniFeeHistory`, `CMPSPInfo`, `CMPSTOList`, `CMPTradeList`, `COmniTransactionDB`, `CMPTxList`, `CMPNonFungibleTokensDB` — all covered |
| F-1327-5 | `init.cpp` returns false when `mastercore_init(node) != 0`; `mastercore_shutdown` deletes partial DBs | CONFIRMED | `src/init.cpp:1586-1589`; `src/omnicore/omnicore.cpp:1740-1780` (`delete pDbTradeList ... delete pCoinsCache` with nulling, 10 deletes) |
| F-1327-6 | Message accuracy: path is the constructor path, status is LevelDB's own `ToString()`, lock contention formats as `IO error: lock <path>/LOCK: ...` | CONFIRMED | Path/status pass-through at `omnicore.cpp:1518,1526-1527`. Lock contention: `src/leveldb/util/env_posix.cc:651` (`Status::IOError("lock " + filename, "already held by process")`), `:658` (`PosixError("lock " + filename, lock_errno)`), `src/leveldb/util/env_windows.cc:603` (`WindowsError("lock " + filename, ...)`), prefix at `src/leveldb/util/status.cc:60-61` (`type = "IO error: "`) |
| F-1327-7 | Non-lock LOCK errors do NOT get the false "another process" hint | CONFIRMED | `src/leveldb/util/env_posix.cc:644-646` returns `PosixError(filename, errno)` (no `lock ` prefix) when `::open` fails, e.g. permission denied. The `omnicore.cpp:1522` `find("IO error: lock ")` correctly excludes it |
| F-1327-8 | Residual edge (non-blocking): `TryCreateDirectories(path)` can throw before `DB::Open`; caught by `bitcoind.cpp` top-level catch, startup aborts rather than continuing with a broken DB | CONFIRMED (non-blocking, as reported) | `src/omnicore/dbbase.cpp:35`; `src/util/system.cpp:1162-1174` (`TryCreateDirectories` re-throws `fs::filesystem_error` at `:1169` when the path does not exist after failure); `src/bitcoind.cpp:112-114` (`fRet = false` init), `:234` (`fRet = AppInitInterfaces(node) && AppInitMain(node)`), `:236-240` (`catch (const std::exception&)` / `catch (...)` around it). Pre-existing, not a #1327 regression |
| F-1327-9 | Unit-test callers ignore the `mastercore_init` return (`setup_common.cpp:255`, `validation_chainstatemanager_tests.cpp:81`) — test harness, not daemon startup | CONFIRMED | `src/test/util/setup_common.cpp:255` (`mastercore_init(m_node);` without check); `src/test/validation_chainstatemanager_tests.cpp:81` (same). Daemon path (`src/init.cpp:1586`) does check |
| F-1327-10 | Merge identity: #1327 is merge `7a63db9e42`, 4 files (+65/−1), second parent `fb5f633d24` | CONFIRMED | `git show --stat 7a63db9e42`: `src/init.cpp`, `src/omnicore/dbbase.cpp`, `src/omnicore/dbbase.h`, `src/omnicore/omnicore.cpp`, 65 insertions / 1 deletion. `git rev-parse 7a63db9e42^2` = `fb5f633d24aeb8056e5b13200b54e4e9fcd196ac`. `git merge-base --is-ancestor 7a63db9e42 main` exit 0 |

Report verdict **#1327 PASS is confirmed.** No abort-on-recoverable-condition
was found; LevelDB open failure is correctly treated as fatal, and the
only exceptional path (`TryCreateDirectories`) still aborts startup via
the top-level catch.

### Upstream #1332 — block 999,999 cutoff and wallet-history sort keys

| # | Report claim | Mark | Evidence on current main |
|---|---|---|---|
| F-1332-1 | Default `endBlock` is `std::numeric_limits<int>::max()` (was `999999`) | CONFIRMED | `src/omnicore/walletfetchtxs.h:10` (`#include <limits>`), `:17` (`int endBlock = std::numeric_limits<int>::max()`) |
| F-1332-2 | Map sort key is `strprintf("%010d%010d", blockHeight, blockPosition)` (was `%06d%010d`) | CONFIRMED | `src/omnicore/walletfetchtxs.cpp:65` (wallet-tx loop) and `:76` (STO-receipt loop), both `%010d%010d` |
| F-1332-3 | Block filtering is inclusive on both paths | CONFIRMED | `src/omnicore/walletfetchtxs.cpp:63` (`blockHeight < startBlock \|\| blockHeight > endBlock → continue`); `src/omnicore/dbstolist.cpp:94-95` (`key.block > endBlock`, `key.block < startBlock`) inside `getMySTOReceipts` (`:89-101`) |
| F-1332-4 | Qt emitter uses `%010d%010d` and `INT_MAX` pending sentinel; `src/omnicore/rpc.cpp:2637` keeps its own `999999999` default, unaffected | CONFIRMED | `src/qt/txhistorydialog.cpp:6` (`#include <limits>`), `:417-418` (`strprintf("%010d%010d",...)`, pending sentinel `std::numeric_limits<int>::max()`). `src/omnicore/rpc.cpp:2637` (`int64_t nEndBlock = 999999999`), fits in `int` (999,999,999 < 2,147,483,647). `git diff b413fa92eb^1 b413fa92eb -- src/qt/txhistorydialog.cpp` confirms the emitter change (`%06d%010d`/`%06d%010D` → `%010d%010d`/`INT_MAX`) |
| F-1332-5 | No off-by-one: heights `999999` and `1000000` both included by the new `INT_MAX` default | CONFIRMED | Inclusive checks at `walletfetchtxs.cpp:63` and `dbstolist.cpp:94-95` with default `INT_MAX` (`walletfetchtxs.h:17`). `INT_MAX` is 10 digits and fits `%010d` without sign |
| F-1332-6 | Boundary ordering correct: old keys ordered `(1000000,0)` before `(999999,5)`; new keys are 20 chars, correctly ordered | CONFIRMED | Hand-checked against the format strings: old `%06d%010d` gives `(999999,5)` → 16 chars, `(1000000,0)` → 17 chars (lexicographic order breaks); new `%010d%010d` is fixed-width 20 for all non-negative heights up to `INT_MAX`, so lexicographic order equals numeric order. Emit check: `strprintf("%010d%010d", INT_MAX, 7)` → `21474836470000000007` (20 chars) |
| F-1332-7 | Pre-existing position fallback (`FetchTransactionPosition` → `999999`) unchanged | CONFIRMED | `src/omnicore/dbtransaction.cpp:114-119` (`constexpr uint32_t posInBlock = 999999`, returned on miss). Under `%010d` it sorts after any real in-block position, so the width change makes it consistently last-in-block |
| F-1332-8 | **Defect:** Qt dialog still parses the old 16-char key (`length() == 16`, `substr(0,6)`/`substr(6)`) at `:239` (pending) and `:257-259` (confirmed); defaults are `blockHeight(-1), blockByteOffset(0)` | CONFIRMED | `src/qt/txhistorydialog.cpp:239` (`if (it->first.length() == 16) htxo.blockByteOffset = atoi(it->first.substr(6))`), `:257-259` (`length() == 16` → `substr(0,6)` / `substr(6)`); `src/qt/txhistorydialog.h:34-35` (`HistoryTXObject()` = `blockHeight(-1), blockByteOffset(0)`). New producer keys are 20 chars (`walletfetchtxs.cpp:65,76`), so both checks are always false. `git grep "length() == 16"` on `main` returns exactly these two sites |
| F-1332-9 | Consequences: confirmed tx shows "Unconfirmed" with 0 confirmations and tied sort key; pending txs all share offset `0` and sentinel key | CONFIRMED (one literal detail WRONG — see note) | Confirmed: `htxo.blockHeight` stays `-1` → `UpdateHistory` date cell `"Unconfirmed"` (`txhistorydialog.cpp:403-410`), hidden sort key `strprintf("%010d%010d", -1, 0)` = `-0000000010000000000` for every confirmed row (`:417`), `UpdateConfirmations` sees no positive height → 0 (`:342-359`). Pending: `:239` never fires → all offsets `0`, all share the `INT_MAX` sentinel key (`:418`). Note: the sentinel key string printed in the report (`2147483647000000000`, 19 digits) is missing one `0`; the actual 20-char key is `21474836470000000000`. Ordering conclusion unchanged |
| F-1332-10 | Merge identity: #1332 is merge `b413fa92eb`, 3 files (+6/−5), second parent `316a652953` | CONFIRMED | `git show --stat b413fa92eb`: `walletfetchtxs.cpp` (+2/−2), `walletfetchtxs.h` (+2/−1), `txhistorydialog.cpp` (+2/−2) = 6/5. `git rev-parse b413fa92eb^2` = `316a652953e2a8883db1c3c3c2d7021a578b862f`. `git merge-base --is-ancestor b413fa92eb main` exit 0 |

Report verdict **#1332 FAIL is confirmed as a real defect, but the
severity word "blocking" is wrong.** See the top line: the defect is
GUI-display-only (same section). No consensus, funds, daemon, or RPC
impact was found.

### Upstream #1326 — Class A BTC-payment hint only with `parser_data`

| # | Report claim | Mark | Evidence on current main |
|---|---|---|---|
| F-1326-1 | Only change is `src/omnicore/omnicore.cpp:1119-1123` (comment + condition + two `PrintToLog` lines) | CONFIRMED | `src/omnicore/omnicore.cpp:1119` (comment `// Mostly hit by Exodus fundraiser purchases... (#272)`), `:1120` (`if ((!bRPConly \|\| msc_debug_parser_readonly) && msc_debug_parser_data)`), `:1121-1122` (the two `"!! sender:..."` / `"!! this may be the BTC payment for an offer !!"` lines) |
| F-1326-2 | `msc_debug_parser_data` defaults disabled; `msc_debug_parser_dex` defaults enabled | CONFIRMED | `src/omnicore/log.cpp:27` (`msc_debug_parser_data = 0`), `:30` (`msc_debug_parser_dex = 1`) |
| F-1326-3 | Real DEx payment log remains under `parser_dex` | CONFIRMED | `src/omnicore/omnicore.cpp:1354` (`if (msc_debug_parser_dex) PrintToLog("payment #%d %s %s\n", ...)`) inside `HandleDExPayments` |
| F-1326-4 | Gating requires `parser_data` exactly, preserving the prior `parser_readonly` guard; with defaults the hint is now suppressed | CONFIRMED | Condition at `omnicore.cpp:1120` is `(!bRPConly \|\| msc_debug_parser_readonly) && msc_debug_parser_data` — the old `parser_dex` conjunct is replaced by `parser_data`, the read-only disjunct is untouched. `git diff 3d775b9f40^1 3d775b9f40` shows exactly this 2+/1− change |
| F-1326-5 | Merge identity: #1326 is merge `3d775b9f40`, 1 file (2+/1−), second parent `062027f047` | CONFIRMED | `git show --stat 3d775b9f40`: `src/omnicore/omnicore.cpp` 2 insertions / 1 deletion. `git rev-parse 3d775b9f40^2` = `062027f04747d9bc9519e058ef8dbb751c3c6123`. `git merge-base --is-ancestor 3d775b9f40 main` exit 0 |
| F-1326-6 | Doc mismatch (low, non-blocking): `debug.md:45-47` still documents pre-#1326 hint ownership | CONFIRMED (doc-only, low) | `src/omnicore/doc/debug.md:45` (`parser_data` row: no mention of the Class A hint it now owns), `:46` (`parser_readonly` row still credits the Class A hint without requiring `parser_data`), `:47` (`parser_dex` row still claims "also the Class A hint"). A user selecting only `-omnidebug=parser_dex` will no longer see the hint; a read-only RPC parse needs both `parser_readonly` and `parser_data` |

Report verdict **#1326 PASS (code behavior) is confirmed.** The
`debug.md` rows are a stale-doc discrepancy only.

## Observations (same surface, not in the report)

1. **Blast radius is one file.** The report names the Qt dialog defect
   but does not enumerate the other `FetchWalletOmniTransactions`
   consumers. On `main` they are `src/omnicore/rpc.cpp:2646`
   (`omni_listtransactions`, iterates values only: `it->second` at
   `:2652`) and `src/qt/tradehistorydialog.cpp:300-305` (reads only
   `it->second`). Neither parses the key string. Both benefit from
   the corrected 20-char ordering; the defect cannot leak into RPC
   output or trade history.
2. **The pre-existing position fallback (`999999`) interacts
   favourably with the fix.** `src/omnicore/dbtransaction.cpp:116`
   returns `999999` on a position miss. Under the old `%06d%010d`
   key that fallback could mis-order; under `%010d%010d` it is
   consistently last-in-block at the same height. The report notes
   the unchanged collision behaviour; the width change is a small
   improvement on this edge.
3. **No regression test pins the key-format contract.** The producer
   (`walletfetchtxs.cpp`) and the Qt parser have no shared constant
   or test for the 20-char layout, which is how the stale parser
   survived the upstream merge. The follow-up fix should parse
   `length() == 20` / `substr(0,10)` / `substr(10)` and ideally
   stop parsing the display key, or pin the layout in one place.
4. **RPC `int64_t → int` narrowing (edge, not a verdict change).**
   `src/omnicore/rpc.cpp:2637` keeps its own `999999999` default and
   passes `int64_t` values to `FetchWalletOmniTransactions(..., int,
   int)` (`rpc.cpp:2646`). The default fits; a caller-supplied
   `endblock` above `INT_MAX` would truncate. The report correctly
   calls the default unaffected.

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
| 9 | Crash consistency: reserve before broadcast | PASS | #1327's verified behaviour is exactly this shape: DB-open failure aborts startup before any state is used (`omnicore.cpp:1514-1531,1584-1597,1652-1653`) |
| 10 | Bounds: no overflow at 0xffff / i64::MAX / zero | PASS | #1332 verified: `INT_MAX` fits `%010d` (10 digits), heights 999999/1000000 both included, no off-by-one (`walletfetchtxs.h:17`, `walletfetchtxs.cpp:63-76`) |
| 11 | Exact script push encodings | N/A | No script code in scope |
| 12 | Mutation check: deleting a critical increment fails a test | N/A | No code changed by this job; noted as observation 3 that no test pins the key layout |

Checklist **C (no audit claims):** PASS. The source report makes no
audit/red-team claim; its method note says no build/test was run. This
pack makes no audit claim either. The Attack-tests rule (A) does not
apply: the report PR adds no fund/consensus/bridge/shielded/swap code.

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
- Upstream merge identities were taken from the report and confirmed
  against the local git objects above; the landed code, not the
  upstream PR text, is what was verified.

## Verdict summary for the maintainer

| Upstream | Report verdict | Verified |
|---|---|---|
| #1327 (DB-open abort) | PASS | PASS — confirmed as described |
| #1332 (block 999,999 / sort keys) | FAIL (blocking) | Code fix confirmed; one real follow-up defect in the Qt history dialog only — low severity, GUI display, not blocking for consensus, funds, daemon, or RPC |
| #1326 (Class A hint gating) | PASS | PASS — confirmed; stale `debug.md` rows are a doc-only low |
