# Inherited-code audit, slice 2 — persistence and state

- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, `deepseek-v4-pro`; independent pass).
- **Repository:** `mastercoin-MSC/mastercoin-core`, branch `deepseek/20261219-1727-inherited-persistence` (base `main`).
- **Job:** `20261219-1727-deepseek-inherited-persistence`.
- **Scope:** the inherited OmniLayer-era persistence/state layer on `main` — state file serialization/deserialization, save/load round trips, reorg/rollback undo completeness, and balance/tally bookkeeping. The December 2026 wave's own changes (notably the `FEATURE_PEGGED` work under issues #38/#79: `BOND_RESERVE`/`REDEEM_RESERVE`, the `pegstate` file, the pegged `Entry` fields in `dbspinfo.h`, `peg.cpp`) are covered by the existing rereview docs and are flagged **NEW / out-of-scope** below where they border the inherited code; they are only mentioned where they changed the *shared* serialization surface that inherited readers must consume.
- **Method:** static inspection of the C++ tree. `git log` used to attribute lines as inherited vs. the peg wave. No build exists in this environment and no C++ toolchain was run; findings are code-traced, not reproduced at runtime. Commands run are recorded below.

## Commands run

| Command | Output summary |
|---|---|
| `git log --oneline -5 -- src/omnicore/persistence.cpp` | HEAD commits are `peg:`/`FEATURE_PEGGED` fixes (#79, #38); pre-peg base is `Code/Tests revamps` |
| `git log --oneline -5 -- src/omnicore/tally.h` | `db62be3d06 … FEATURE_PEGGED PR-1 — BOND/REDEEM reserves …` added TallyType 5/6 (the 6-column format) |
| `git log --oneline -5 -- src/omnicore/peg.cpp` | all recent `FEATURE_PEGGED`/`peg:` commits (issue #79/#38) — new code |
| `git log --oneline -3 -- src/omnicore/consensushash.cpp` / `dbspinfo.h` | `FEATURE_PEGGED … Stage 7 consensus hash` / peg `Entry` fields — new code |
| `git status --short` | only the new report file is modified (docs-only, no `src/` touched) |

No test/functional or unit suite was executed: this is a C++ analysis lane and there is no built `omnicored`/`test_omnicore` binary in the checkout.

## Attribution note (inherited vs. new)

The *inherited* persistence surface is: `persistence.cpp` (`write_msc_balances`/`write_mp_offers`/`write_mp_accepts`/`write_globals_state`/`write_mp_crowdsales`/`write_mp_metadex` and the matching `input_*` parsers, `prune_state_files`, `RestoreInMemoryState`, `LoadMostRelevantInMemoryState`), `tally.cpp`/`tally.h` (TallyType 0–4), `dex.h` `saveOffer`/`saveAccept`, `sp.cpp` `saveCrowdSale`/`insertDatabase`, `mdex.cpp` `saveOffer`, the non-peg `CMPSPInfo::Entry` fields, and the reorg path in `validationinterface.cpp`. The following are **new (December 2026 wave)** and are only referenced where they interact with inherited code: `write_peg_state`/`input_peg_state_string`, `FILETYPE_PEGSTATE`, `BOND_RESERVE`/`REDEEM_RESERVE` tally types and their 6th/7th balance columns, and the `peg_flag`-gated `Entry` block in `dbspinfo.h:161-213`.

---

# Findings

Severity: critical / high / medium / low. Each finding is **CONFIRMED** (failure path traced in code) or **LEAD** (plausible, needs reproduction). Live-defect vs. latent/hardening is called out per finding.

## Finding 1 (MEDIUM, CONFIRMED, latent/hardening): inherited state-file parsers throw uncaught `boost::bad_lexical_cast` on truncated/corrupt/version-skewed data

- **Files:** `src/omnicore/persistence.cpp` — `input_msc_balances_string` (232-280), `input_mp_offers_string` (284-312), `input_mp_accepts_string` (317-348), `input_globals_state_string` (351-367), `input_mp_crowdsale_string` (370-414), `input_mp_mdexorder_string` (417-443).
- Every numeric field in these parsers is read with `boost::lexical_cast<T>` **without a try/catch**. `RestoreInMemoryState` (`persistence.cpp:650-761`) calls `inputLineFunc(line)` with no exception handler, so any `boost::bad_lexical_cast` propagates out of `LoadMostRelevantInMemoryState()`.
- The exception then escapes its two call sites, both of which are also unguarded:
  - **startup** — `omnicore.cpp:1617` `LoadMostRelevantInMemoryState()` in the init path; an exception here aborts node start.
  - **reorg** — `validationinterface.cpp:170` in `RewindDBsState`; an exception here terminates a running node's block-connect thread.
- **Triggering scenario:** a state file is truncated mid-record, or written by an older release with a value that exceeds the target type's range, or a hand-edited/disk-corrupted file has a non-numeric or out-of-range token. Example: `input_mp_accepts_string` reads `amountOriginal` as `uint64_t` (`persistence.cpp:335`) while the writer emits `int64_t`; a negative `int64` (corruption) throws. Similarly any balance line `addr=prop:999999999999999999999999999999,...` throws on `lexical_cast<int64_t>`.
- **Evidence the risk is real and was recognised for new code:** the *new* peg parser `input_peg_state_string` wraps its entire body in `try { … } catch (const boost::bad_lexical_cast&) { return -1; }` (`persistence.cpp:451-501`), so a corrupt `pegstate` line degrades to "reindex needed" instead of crashing. The inherited parsers were never given the same guard.
- **Why it matters:** the intended fallback is that `RestoreInMemoryState` returns `-1` and `LoadMostRelevantInMemoryState` triggers a full reparse (`validationinterface.cpp:169-175`), printing *"Found a state inconsistency, reindex is needed..."*. The uncaught exception bypasses that graceful path entirely.
- **Severity:** latent/hardening — requires a corrupt/truncated/foreign-version file (not reachable from valid consensus data), but the failure mode is a crash/DoS rather than the designed reindex, and it sits on the untrusted-input boundary the job asked about. Not a live consensus defect.

## Finding 2 (MEDIUM, LEAD): PENDING tallies are not persisted and are not re-established by a snapshot-reload reorg

- **Files:** `write_msc_balances` persists six tally types — `BALANCE`, `SELLOFFER_RESERVE`, `ACCEPT_RESERVE`, `METADEX_RESERVE`, `BOND_RESERVE`, `REDEEM_RESERVE` — and **omits `PENDING`** (`persistence.cpp:80-103`); the reader likewise never restores `PENDING` (`persistence.cpp:271-276`).
- `LoadMostRelevantInMemoryState` → `RestoreInMemoryState` clears `mp_tally_map` and reloads only the six persisted types. It does **not** clear `my_pending` (`pending.cpp:24`) and does **not** re-apply the `-PENDING` tallies those entries imply. By contrast, the full-reparse path `clear_all_state()` explicitly clears `my_pending` (`omnicore.cpp:1407`).
- `getMoneyAvailable` subtracts a negative `PENDING` from `BALANCE` (`tally.cpp:127-141`), so `PENDING` is what keeps mempool-reserved amounts out of the spendable balance.
- **Triggering scenario:** a shallow reorg whose common ancestor is above the last persisted snapshot but below the tip — i.e. `best_state_block <= nHeight` so `RewindDBsState` takes the incremental branch (`validationinterface.cpp:169-186`) and reloads the snapshot instead of reparse. If a transaction sits in the mempool with a `-PENDING` tally at the time of the reload, the reload drops the tally while `my_pending` keeps the entry. Subsequent `PendingCheck()` (`validationinterface.cpp:358` via `EndProcessTx`) only *deletes* pending entries whose tx left the mempool; a still-valid mempool tx is left in place with no matching `-PENDING`. The result is an over-stated available balance for the pending sender.
- **Severity:** LEAD, latent. Requires the intersection of (a) a reorg within one snapshot window, (b) at least one pending (mempool) Omni tx at reorg time, and (c) the mempool reconciliation not re-running `PendingAdd`. I did not trace `mempool.cpp`'s re-add ordering against the reload, so the exact consensus impact (e.g. permitting a send that spends against pending amounts) is unproven. Worth a targeted reproduction. This is inherited behaviour, present since the snapshot-reload reorg path was introduced.

## Finding 3 (LOW, CONFIRMED, cosmetic): `CMPOffer::subaction` is not persisted (round-trip loss)

- `CMPOffer::saveOffer` writes 9 fields and omits the `subaction` member (`src/omnicore/dex.h:78-97`). The reload constructor used by `input_mp_offers_string` (`dex.h:62-69`, called from `persistence.cpp:307`) fixes `subaction = 0`.
- **Impact limited:** `getSubaction()` is only consumed for RPC display, and `rpctxobject.cpp:401-408` re-derives the subaction byte from `amountOffered` after load (0 → new-sell/1, 0 + amount 0 → cancel/3). It is not used in consensus after load. The `CMPMetaDEx` sibling *does* persist its `subaction` (`mdex.cpp:422-433` / `mdex.h:47,63`), which is the correct pattern.
- **Severity:** latent, cosmetic — no fund/consensus effect; an inherited inconsistency only.

## Finding 4 (LOW, observation): state-file integrity hash is built over non-deterministic `unordered_map` iteration

- `write_msc_balances` iterates `mp_tally_map`, a `std::unordered_map<std::string, CMPTally>` (`persistence.cpp:70-71`), and hashes lines in that order (`persistence.cpp:108`). `unordered_map` iteration order is unspecified and differs across libstdc++/libc++/MSVC (and can differ with `max_load_factor`/rehash).
- The file remains self-consistent — the writer hashes exactly the bytes it writes and the reader recomputes over the same bytes in file order (`persistence.cpp:729-755`) — so integrity checking still works. But the bytes of a given state file are not reproducible across platforms/STL versions, in contrast to `GetConsensusHash`, which deliberately copies into a sorted `std::map` before hashing (`consensushash.cpp:187-202`).
- **Severity:** latent/hardening. Not a live defect; only matters if anyone archives/diffs/forwards `MP_persist/*.dat` across heterogeneous builds. Worth aligning with the consensus-hash sorting if state files are ever used as an interchange format.

## Finding 5 (LOW, CONFIRMED, hardening): negative BALANCE/reserve values are silently dropped on load, with the file hash still validating

- `input_msc_balances_string` applies each field via `update_tally_map(...)` and ignores the boolean result (`persistence.cpp:271-276`). `updateMoney` refuses to write a negative non-`PENDING` tally (`tally.cpp:83-90`) and returns `false`, which is discarded.
- **Consequence:** a negative `BALANCE`/reserve value in a file (only reachable via corruption, a buggy prior release, or hand-editing) is *silently not loaded*, while `verifyHash` still passes because the hash covers the raw file bytes, not the post-parse in-memory state. The loaded state therefore diverges from the state the hash "covers" without any error. This is the "hashed over a different field set than the state it claims to cover" category the job asked about, applied to values rather than fields.
- **Severity:** latent/hardening. In a correct system BALANCE/reserves are never negative, so this is defensive-only; but the silent-drop + passing-hash combination would mask rather than surface a real corruption.

## Finding 6 (LOW, observation): inconsistent parser robustness (mixed `atoi` / `lexical_cast`, signed/unsigned mismatch)

- `input_mp_accepts_string` uses `atoi` for `nBlock` and `blocktimelimit` (`persistence.cpp:333,336`), which silently returns `0`/garbage on malformed input rather than failing, unlike its sibling numeric fields which use throwing `lexical_cast`. It also reads `amountOriginal` as `uint64_t` (`persistence.cpp:335`) into a value stored as `int64_t` (`dex.h:144-150`), so an out-of-range positive value wraps negative on reload.
- `input_mp_offers_string` and `input_mp_crowdsale_string` read `uint8_t` fields via `lexical_cast<unsigned int>` then narrow to `uint8_t` (`persistence.cpp:300,384-385`), so values ≥ 256 silently truncate.
- **Severity:** latent/hardening — malformed-input only, but the inconsistency (some fields fail-closed, some fail-open) is the kind of thing Finding 1 exploits.

## Finding 7 (LOW, observation, version skew): the 6-column balance format is forward-incompatible with pre-peg readers

- The writer now unconditionally emits 6 columns (`balance,sell,accept,metadex,bond,redeem`) at `persistence.cpp:96-103`; the reader accepts 4 **or** 6 and defaults `bond`/`redeem` to 0 for legacy 4-column records (`persistence.cpp:256-269`). This back-compat is correct.
- The inverse is not handled: a pre-peg binary reading a 6-column file returns `-1` (its `input_msc_balances_string` would reject 6 columns), forcing a reindex. On `main` every node runs post-peg code, so this is expected and not a live issue; it is recorded only because "version skew between what old releases wrote and what current code reads" is in scope. The legacy-4-column default of `bond=redeem=0` is the correct interpretation (pre-peg state has no bond/redeem reserves).

## Non-findings (false-positive triage)

- **`strprintf("%d", int64_t)` / `strprintf("%d", std::atomic<int64_t>)` (e.g. `persistence.cpp:150-153`):** not a bug. `tinyformat`'s `formatValue` uses stream insertion (`out << value`, `src/tinyformat.h:329-358`) for integer types, so the full 64-bit value is printed regardless of the `%d` length specifier, and `std::atomic<int64_t>` converts via its `operator T()`.
- **Map-key address decomposition (`boost::split` on `"-"`/`"-+"` in `write_mp_offers`/`write_mp_accepts`, `persistence.cpp:124,138`):** base58 addresses cannot contain `-` or `+`, so the `address-prop[-buyer]` key split is unambiguous. Not a defect.
- **Reorg watermark check (`RewindDBsState`'s `best_state_block > nHeight` height-only test, `validationinterface.cpp:168-171`):** traced and found sound — the watermark block is on the active chain iff `best_state_block <= nHeight` (common ancestor), so loading it is always correct; otherwise the full-reparse branch fires. No hash check is needed.

---

## Paths examined

- `src/omnicore/persistence.cpp`, `persistence.h` — full read (write/read parsers, pruning, restore/load, watermark).
- `src/omnicore/tally.cpp`, `tally.h` — `updateMoney`/`getMoneyAvailable`/`getMoneyReserved` and the TallyType set.
- `src/omnicore/dbspinfo.cpp`, `dbspinfo.h` — `Entry` serialization (incl. the peg-guard block), `deleteSPAboveBlock`, watermark get/set, `init`/`peekNextSPID`.
- `src/omnicore/dbbase.cpp` — LevelDB open/clear/options (integrity checksums on).
- `src/omnicore/dex.h` (and `dex.cpp` DEx-payment paths) — `CMPOffer`/`CMPAccept` save + key combos.
- `src/omnicore/sp.cpp` — `CMPCrowd` `saveCrowdSale`/`insertDatabase`, `eraseExpiredCrowdsale`.
- `src/omnicore/mdex.h`, `mdex.cpp` — `CMPMetaDEx` constructors and `saveOffer`.
- `src/omnicore/pending.cpp` — `PendingAdd`/`PendingDelete`/`PendingCheck` and the PENDING tally.
- `src/omnicore/validationinterface.cpp` — `RewindDBsState`, `BlockDisconnected`, `BeginProcessTx`/`EndProcessTx`, `SyncToTip`.
- `src/omnicore/omnicore.cpp` — `update_tally_map`, `clear_all_state`, the init/`LoadMostRelevantInMemoryState` call site.
- `src/omnicore/consensushash.cpp` — consensus-hash field sets and ordering vs. the state files.
- `src/tinyformat.h` — confirmed `%d`+`int64_t` semantics (non-finding).

## Paths NOT reached / not audited in depth

- LevelDB rollback implementations invoked from `RewindDBsState` — `dbstolist.cpp`, `dbtradelist.cpp`, `dbtxlist.cpp`, `dbtransaction.cpp`, `dbfees.cpp`, `dbaddress.cpp`, `nftdb.cpp`. I confirmed they are called (`validationinterface.cpp:187-198`) but did not line-audit each `deleteAboveBlock`/`RollBack*` for off-by-one or partial-key correctness.
- `peg.cpp` and the peg-state persistence round trip (`write_peg_state`/`input_peg_state_string`, `ClearPegRuntimeState`) — **new code**, out of scope.
- `mempool.cpp` pending reconciliation ordering across reorg (needed to close Finding 2).
- `coinscache.cpp` rewind behaviour during `BlockDisconnected`.
- `dbbase.h` `ValueToString`/`KeyToString`/`PartialKey` serialization helpers — inspected only through their `dbspinfo` consumers.
- No C++ unit/functional tests executed (no built binary in this environment).

## Summary

| # | Severity | Verdict | Location | Finding |
|---|---|---|---|---|
| 1 | Medium | CONFIRMED, latent/hardening | `persistence.cpp` input parsers (232-443) | Uncaught `boost::bad_lexical_cast` on corrupt/truncated/version-skewed state file → crash instead of "reindex needed" |
| 2 | Medium | LEAD | `persistence.cpp:80-103,271-276`; `validationinterface.cpp:169-186`; `pending.cpp:24` | `PENDING` tallies lost on snapshot-reload reorg; `my_pending` not reconciled |
| 3 | Low | CONFIRMED, cosmetic | `dex.h:78-97` | `CMPOffer::subaction` not persisted (re-derived in RPC, no consensus effect) |
| 4 | Low | observation | `persistence.cpp:70-71,108` | State-file hash over non-deterministic `unordered_map` order |
| 5 | Low | CONFIRMED, hardening | `persistence.cpp:271-276`; `tally.cpp:83-90` | Negative balance/reserve silently dropped on load while hash still validates |
| 6 | Low | observation | `persistence.cpp:300,333-336,384-385` | Mixed `atoi`/`lexical_cast`, signed/unsigned mismatch, `uint8_t` narrowing |
| 7 | Low | observation | `persistence.cpp:96-103,256-269` | 6-column balance format is forward-incompatible with pre-peg readers (expected) |

No critical/high finding. No fund-loss, double-spend, or consensus break was demonstrated on `main`. The two medium findings are a crash/DoS hardening gap on the corrupt-input boundary (Finding 1) and a reorg/pending interaction that needs a targeted reproduction (Finding 2). The remaining items are low-severity round-trip and robustness observations on the inherited OmniLayer serialization layer.
