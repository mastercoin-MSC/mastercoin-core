# Independent verify — PR #619 pack over DeepSeek report PR #566

- **Job:** `20261219-2162-mcb-verify-619-566pack` (Muse seat, docs only).
  This file is the independent check of the #619 verification pack. It
  changes no code. It does not declare any work QA-passed; QA verdicts
  belong to the maintainer.
- **Pinned heads (via `origin/*` refs, fetched 2026-12-19):**
  - PR #619 head `2234267616373a1afb870373fd756df5bfb97f14`
    (`refs/pull/619/head` = `origin/muse/2126-566-verify-pack`, one commit
    `docs(evidence): verification pack for DeepSeek PR #566 gap passes`
    adding `doc/mastercoin/evidence/PR566-VERIFICATION-PACK.md`, 179 lines).
  - PR #566 head `743b14d57866ffe9ae6b386c3f233102b6dd17f1`
    (`refs/pull/566/head` = `origin/deepseek/20261219-1724-gap-code-3`, one
    commit adding `doc/mastercoin/rereview/GAP-PASS-1327-1332-1326.md`,
    233 lines / 14197 bytes). The #619 pack's pin of #566 matches.
  - `origin/main` at verify time: `084df34991e1f84fb86fc325f4e3667ef629813e`.
    #566 merge-base with `main` is `704abf771a`; every `src/` file either
    pack cites is identical between `704abf771a` and `084df34991` (the only
    intervening `src/omnicore` changes are two test files neither pack
    cites), so all `file:line` below were re-read on `084df34991`.
  - Note: a second branch `origin/muse/20261219-1902-566-verify-pack`
    (`5360159b3f`) also exists; it is **not** the PR #619 head and was not
    used. Only the `refs/pull/*` heads above were verified.
- **Method:** static re-read of every cited `file:line` on `main`, merge
  diffs (`git diff <merge>^1 <merge>`), consumer greps, and an independent
  Python re-computation of the sort keys. **NOT BUILT, NOT TESTED** — no
  build, unit, Qt, or functional test was run; the Qt symptoms below are
  derived from source, not observed in a running client. No audit or
  red-team claim is made anywhere in this file; it only states which
  checks exist and what the code says.

## Top line

The #619 pack is accurate on every load-bearing claim. All three #566
substantive findings survive verification; only the #1332 severity word
does not:

| Upstream | #566 verdict | #619 verdict | This verify |
|---|---|---|---|
| #1327 DB-open abort (`7a63db9e42`) | PASS | PASS confirmed | **Survives — PASS behavior confirmed** |
| #1332 block-999999 / sort keys (`b413fa92eb`) | FAIL (blocking) | Real defect, low GUI-only | **Defect survives; "blocking" does not — low, Qt display only** |
| #1326 Class A hint gating (`3d775b9f40`) | PASS (+ doc low) | PASS confirmed (+ doc low) | **Survives — PASS confirmed** |

The one real defect stands exactly as both packs describe it: since
#1332 widened the wallet-history key to 20 chars, the Qt history dialog
still parses 16 (`src/qt/txhistorydialog.cpp:239,257-259`), so confirmed
Omni rows keep `blockHeight(-1)` and show "Unconfirmed" with 0
confirmations under one tied sort key. Nothing downstream consumes that
mis-parse (see blast radius), so it is not blocking for consensus,
funds, daemon, or RPC.

## Spot-verification of the #619 pack (claim → code)

Marks: CONFIRMED = code does what the pack claims; FLAG = imprecision
the pack missed or glossed (all flags here are minor).

### #1327 (F-1327-1 … F-1327-10) — all CONFIRMED

- `CDBBase::Open`: `src/omnicore/dbbase.cpp:38` `db = nullptr`, `:40-41`
  `pdb.reset(db)` only on `status.ok()`, `:45` `openStatus = status` —
  CONFIRMED. Accessors `src/omnicore/dbbase.h:227,230,338,343` —
  CONFIRMED.
- `CheckOmniDatabaseOpened` `src/omnicore/omnicore.cpp:1514-1531`:
  `PrintToLog` + `InitError(Untranslated(msg))`, false return, lock hint
  gated on `status.find("IO error: lock ")` at `:1522`, message at
  `:1526-1527` — CONFIRMED.
- Coverage: nine-DB array `omnicore.cpp:1584-1597` over constructions
  `:1574-1582`, plus `OMNI_coinscache` check `:1652-1653` before the
  `clear_all_state()` call at `:1664`. `grep "public CDBBase"` returns
  exactly the 10 production subclasses the pack lists — CONFIRMED.
- `src/init.cpp:1586-1589` returns false on `mastercore_init != 0`;
  shutdown deletes 10 DBs with nulling at `omnicore.cpp:1740-1780` —
  CONFIRMED (counted: 10 deletes).
- Lock strings: `src/leveldb/util/env_posix.cc:651,658`,
  `env_windows.cc:603`, prefix `status.cc:60-61`; non-lock `open` failure
  returns bare `PosixError(filename, errno)` at `env_posix.cc:644-646`
  with no `lock ` prefix, so no false hint — CONFIRMED.
- `TryCreateDirectories` edge: `dbbase.cpp:35`; re-throw at
  `src/util/system.cpp:1168-1169` only when the path still does not
  exist; caught around `AppInitMain` at `src/bitcoind.cpp:234-240` with
  `fRet` left false — CONFIRMED, non-blocking, pre-existing.
- Test callers ignoring the return (`setup_common.cpp:255`,
  `validation_chainstatemanager_tests.cpp:81`) — CONFIRMED; daemon path
  checks it. Merge `7a63db9e42` = 4 files +65/−1, parent
  `fb5f633d24`, ancestor of `main` — CONFIRMED.

### #1332 (F-1332-1 … F-1332-10) — all CONFIRMED, one FLAG on #566

- Default `INT_MAX` (`walletfetchtxs.h:10,17`), `%010d%010d` keys
  (`walletfetchtxs.cpp:65,76`), inclusive filters (`walletfetchtxs.cpp:63`;
  `dbstolist.cpp:94-95` in `getMySTOReceipts:89-101`), Qt emitter
  (`txhistorydialog.cpp:6,417-418`), RPC default `999999999`
  (`rpc.cpp:2637`, fits `int`) — CONFIRMED.
- Ordering re-computed independently: old `%06d%010d` gives
  `(999999,5)=9999990000000005` (16) vs `(1000000,0)=10000000000000000`
  (17, sorts first — wrong); new `%010d%010d` gives 20-char keys in
  numeric order; `INT_MAX` key `21474836470000000007` (20) — CONFIRMED.
- Stale parser: `length() == 16` at `txhistorydialog.cpp:239,257-259`,
  defaults `blockHeight(-1), blockByteOffset(0)` at
  `txhistorydialog.h:34-35`; `grep "length() == 16"` hits only these two
  sites — CONFIRMED. Consequences CONFIRMED and strengthened: column 1
  is the sort-key cell (`txhistorydialog.cpp:426`), so
  `UpdateConfirmations` (`:342-359`) reads the tied key
  `-0000000010000000000` via `toInt()` (fails/0) and still shows 0; date
  cell shows `"Unconfirmed"` (`:403-410`). The #566 sentinel literal
  `2147483647000000000` is 19 digits; the real 20-char key is
  `21474836470000000000` — the #619 pack's correction is CONFIRMED.
- FLAG (minor, missed by #619): #566 misstates the pre-merge Qt emitter
  as `%010d%010D`; the actual pre-merge code (`git diff b413fa92eb^1
  b413fa92eb`) was `%06d%010d` / `%06d%010D` with `999999`. #619 prints
  the correct old formats without noting #566's slip. No conclusion
  depends on it.
- FLAG (minor): #566's "before first use (`1664`/`1424`)" mixes the
  `clear_all_state()` call site (`:1664`) with its definition-site
  `pCoinsCache->Clear()` (`:1424`). Execution order still puts the
  `:1653` open-check first, so the claim's substance holds.
- Merge `b413fa92eb` = 3 files +6/−5, parent `316a652953`, ancestor of
  `main` — CONFIRMED. Position fallback `999999` at
  `dbtransaction.cpp:116` unchanged — CONFIRMED.

### #1326 (F-1326-1 … F-1326-6) — all CONFIRMED

- Sole change `omnicore.cpp:1119-1123`: comment, condition
  `(!bRPConly || msc_debug_parser_readonly) && msc_debug_parser_data`,
  two `PrintToLog` lines; merge diff is exactly +2/−1 — CONFIRMED.
- Defaults `log.cpp:27` (`parser_data=0`), `:30` (`parser_dex=1`); real
  DEx log stays under `parser_dex` at `omnicore.cpp:1354` — CONFIRMED.
- Stale doc rows `src/omnicore/doc/debug.md:45-47` still credit
  `parser_dex`/`parser_readonly` with the hint — CONFIRMED, doc-only low.
- Merge `3d775b9f40` = 1 file +2/−1, parent `062027f047`, ancestor of
  `main` — CONFIRMED.

### #619 observations — CONFIRMED

1. Blast radius: `FetchWalletOmniTransactions` consumers are
   `rpc.cpp:2646` (reads only `it->second`, `:2652`),
   `tradehistorydialog.cpp:300-305` (reads only `it->second`), and the
   history dialog itself (`txhistorydialog.cpp:198`). Only the dialog
   parses the key — CONFIRMED; the defect cannot reach RPC output.
2. `999999` fallback sorts consistently last-in-block under `%010d` —
   CONFIRMED.
3. No test pins the 20-char layout: grep over `src/test`,
   `src/omnicore/test`, `test/` finds no reference to
   `FetchWalletOmniTransactions` or the key format — CONFIRMED.
4. RPC `int64_t → int` narrowing at `rpc.cpp:2646` (params are `int`):
   default fits; a caller `endblock > INT_MAX` would truncate —
   CONFIRMED as an edge; it does not change any verdict.

## Which #566 findings survive

- **Survive in full:** #1327 PASS (all 10 DBs fail-fast with an accurate
  message and a correctly gated lock hint); #1326 PASS (hint now needs
  `parser_data`, read-only guard preserved, `debug.md:45-47` stale).
- **Survives as a defect, not as blocking:** #1332. The cutoff/key fix
  landed correctly; the leftover Qt parser bug is real but display-only
  (GUI history view). Follow-up fix is the 20-char parse
  (`length() == 20`, `substr(0,10)`/`substr(10)`) or dropping key
  parsing, ideally with a pinning test (observation 3).
- **Do not survive:** the word "blocking" for #1332; two literal slips
  (19-digit sentinel; `%010d%010D` old-format cite). Neither affects a
  conclusion.

## Security checklist (per upstream PR)

Surfaces: #1327 = startup/LevelDB open; #1332 = wallet fetch + Qt/RPC
display ordering; #1326 = debug logging only. PASS/FAIL/N/A with reason:

| # | Item | #1327 | #1332 | #1326 |
|---|---|---|---|---|
| 1 | Balances belong to addresses, not coins; absolute CLTV not CSV | N/A — no balance/timelock code | N/A — no balance/timelock code | N/A — log lines only |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only; reject Exodus/lock/empty | N/A — no script/destination code | N/A — no script/destination code | N/A — no script code; hint is Exodus-adjacent logging only, gating verified |
| 3 | Reorg/rollback of every credit | N/A — startup open only, no credits | N/A — read-only wallet fetch, no credits | N/A — no state |
| 4 | Replay of deposits/bundles/leaves | N/A — no deposit path | N/A — no deposit path | N/A — no deposit path |
| 5 | Nullifiers/seeds bound to the note | N/A — no shielded code | N/A — no shielded code | N/A — no shielded code |
| 6 | Anchors checked against real roots | N/A — no anchor code | N/A — no anchor code | N/A — no anchor code |
| 7 | Network bound and compared | N/A — no network binding | N/A — no network binding | N/A — no network binding |
| 8 | Untrusted counts capped before allocating | N/A — no untrusted-count allocation | PASS — `count` bounds the map (`walletfetchtxs.cpp:68`); RPC rejects negative count/from/blocks (`rpc.cpp:2630-2639`) | N/A — fixed two-line log, no allocation |
| 9 | Crash consistency — reserve before broadcast | PASS — fail-fast shape: open failure aborts via `CheckOmniDatabaseOpened` before any DB use (`omnicore.cpp:1595-1597,1653`); exception path still aborts (`bitcoind.cpp:234-240`) | N/A — no broadcast/persistence write | N/A — no broadcast |
| 10 | Bounds at 0xffff / i64::MAX / zero | N/A — no arithmetic bounds in surface | PASS — `INT_MAX` fits `%010d`, heights 999999/1000000 included, no off-by-one (`walletfetchtxs.h:17`, `walletfetchtxs.cpp:63`); edge: RPC `endblock > INT_MAX` truncates (obs. 4), defaults safe | N/A — boolean flags only |
| 11 | Exact script push encodings; OP_FALSE empty push; pinned preimage sizes | N/A — no script encoding | N/A — key is `strprintf` display ordering, not a script push | N/A — no script encoding |
| 12 | Mutation check — deleting a critical increment fails a test | N/A — docs-only verify; no test was mutated or run | N/A — no test pins the key layout (obs. 3), so no mutation signal exists either way | N/A — docs-only verify; gating has no dedicated test cited |

No FAILs: the surfaces these three merges touch do not include the
fund-moving, script, shielded, or network paths items 1–7 and 11 guard,
and where a guard does apply (8/9/10) the landed code satisfies it as
shown. This checklist states what the code and existing tests show; it
is not an audit claim.

## Checks run / unverified

- Run: `git ls-remote`/`fetch` pins above; `git diff` for all three
  merges and for `704abf771a..084df34991` over cited paths; line re-reads
  quoted above; consumer greps (`FetchWalletOmniTransactions`,
  `length() == 16`, `public CDBBase`); independent Python key simulation
  (old order wrong, new order correct, sentinel/default keys as quoted).
- **NOT BUILT, NOT TESTED.** No compilation or test suite was run in
  this job. Runtime Qt behavior ("Unconfirmed", 0 confirmations, tied
  ordering) is derived from `txhistorydialog.cpp` source including the
  column-1 mapping at `:426`, not from a running client.
