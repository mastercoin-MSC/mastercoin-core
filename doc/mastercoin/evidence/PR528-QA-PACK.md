# PR #528 — independent QA evidence pack (consensus-divergence candidates)

Pinned head under review: `45d8d07cfbc24461d08a736f83b368b8693e7a4b`
("docs(mastercoin): evidence for consensus-divergence candidates 1-2",
branch `muse/20261219-1345-consensus-candidates`). Verified with
`git rev-parse HEAD` on this job's stacked branch before any check:
output was exactly that hash, and `git diff HEAD~1 HEAD --stat` shows
the PR is two new files only — no `src/` or consensus code touched:

```text
 contrib/mastercoin/tools/enumerate_sendtomany_testeco.py   | 140 +++++
 doc/mastercoin/evidence/CONSENSUS-DIVERGENCE-CANDIDATES.md | 274 +++++
 2 files changed, 414 insertions(+)
```

## Verdict up front: do not verdict-pass the report as written

Three defects were found. The first two are factual errors in
load-bearing tables of the report under review,
[CONSENSUS-DIVERGENCE-CANDIDATES.md](/doc/mastercoin/evidence/CONSENSUS-DIVERGENCE-CANDIDATES.md)
(cited below as "the report" with its section numbers). The third is
a wrong conclusion label in the enumeration script's raw mode.
None of the three kills Candidate 1 as a mechanism, and the central
gate claim (§1.1, apart from defect D2) is proven — but an evidence
document whose guard-attribution table is wrong on one of three rows
is not verdict-ready until corrected. This job reports defects only;
it does not fix them, per instructions.

### D1 (blocking). Report §2.2: the total-value guard is upstream, not a fork addition

The report's §2.2 table lists "Total `nValue` zero / `> MAX_INT_8_BYTES`
rejected (`-23`)" at fork `src/omnicore/tx.cpp:1978-1981` with
upstream marked **absent**, and the text says "The fork adds all
three guards." That row is wrong. Upstream `logicMath_SendToMany`
contains the identical check at both endpoints. Reproduction
(function bodies extracted by brace-matching `git show
<ref>:src/omnicore/tx.cpp`, hashed):

```text
v0.12.0.1  logicMath_SendToMany  sha256 56b1b489d6e350ac  len 3069
9352212e8  logicMath_SendToMany  sha256 56b1b489d6e350ac  len 3069
HEAD(528)  logicMath_SendToMany  sha256 368be9a1e93d06bc  len 3516
```

and the upstream body (both endpoints, byte-identical) contains:

```cpp
    if (nValue <= 0 || MAX_INT_8_BYTES < nValue) {
        PrintToLog("%s(): rejected: value out of range or zero: %d", __func__, nValue);
        return (PKT_ERROR_SEND_MANY -23);
    }
```

exactly as the fork does at
[tx.cpp:1978](/src/omnicore/tx.cpp:1978). The other two rows are
correct: upstream `interpret_SendToMany` is byte-identical at both
endpoints (`sha256 37d8648a9c6c42d0`, `nValue += valueN;` wrapping),
upstream `logicMath_SendToMany` has no per-entry zero/`>MAX` check
and no running-total overflow check, and the fork's saturating sum
([tx.cpp:419](/src/omnicore/tx.cpp:419)–426) plus per-entry checks
([tx.cpp:2009](/src/omnicore/tx.cpp:2009)–2017) are genuinely
fork-only. The report's §2.2 lead sentence — upstream "has no
per-entry zero or `> INT64_MAX` rejection" — is also correct
(`MAX_INT_8_BYTES` is `9223372036854775807` at
[omnicore.h:42](/src/omnicore/omnicore.h:42)). Only the total-value
row and "adds all three guards" are wrong.

Consequence, because `nValue` is `uint64_t` (`tx.h`, all three
builds) so upstream's `nValue <= 0` means `nValue == 0` after
wraparound: the report's §2.2 closing claim that "**a zero entry, an
entry above `INT64_MAX`, or a wrapping multi-entry sum**" each
produce different outcomes is overbroad. Checking every case
against both bodies:

| Payload shape | Upstream (both) | Fork | Diverges? |
| --- | --- | --- | --- |
| Single entry `> INT64_MAX`, sum not wrapped past 2^64 | Rejects `-23` (total check) | Rejects `-23` | **No** |
| All entries zero / total 0 | Rejects `-23` (total check) | Rejects `-23` | **No** |
| Sum in `(INT64_MAX, 2^64)`, no wrap | Rejects `-23` (total check) | Rejects `-23` (saturated total) | **No** |
| Sum wraps mod 2^64 to 0 or `> INT64_MAX` | Rejects `-23` (total check on wrapped value) | Rejects `-23` | **No** |
| A zero entry mixed with positive entries, total in `[1, INT64_MAX]`, sender funded, outputs valid | Passes validation; credits positive entries (zero entry reaches `assert(update_tally_map(...))`, and `update_tally_map` returns `false` for amount 0 at [omnicore.cpp:489](/src/omnicore/omnicore.cpp:489), so a debug/assert build aborts mid-move) | Rejects whole tx `-23` before moving tokens | **Yes** |
| Sum wraps mod 2^64 to `w` in `[1, INT64_MAX]`, `w` ≤ sender balance, outputs valid | Passes validation (`totalAmount` wraps to the same `w`, so the `totalAmount != nValue` check passes); per-entry moves convert `uint64_t` amounts to `int64_t` in `update_tally_map` | Rejects `-23` (saturated total / running-total overflow) | **Yes** |

So Candidate 1 remains mechanically sound, narrowed to the last
two rows. Any enumerator hit must be classified against those rows
(replay, as report §2.3 already instructs) — a hit whose payload is
rows 1–4 proves nothing. The report should be corrected to say so,
because as written a reader would treat any `>INT64_MAX` entry as
closing evidence.

### D2 (blocking, small). Report §1.1: `MAX_ACTIVATION_BLOCKS` is 12288 on mainnet, not 999999

The §1.1 table says it lists the **mainnet** constructor and gives
`MAX_ACTIVATION_BLOCKS` = 999999 at both endpoints, then argues
"Every sentinel is `999999 > 980413`, so no gated transaction type
or feature can activate." Extracting `CMainConsensusParams` from
`git show <ref>:src/omnicore/rules.cpp` at both endpoints gives
`MAX_ACTIVATION_BLOCKS = 12288; // ~12 weeks` on mainnet at both
(the 999999 value is the testnet constructor, the next constructor
in the same file). The value is identical at both endpoints, so
the identical-decisions conclusion is unaffected; but the table
value is wrong, and `MAX_ACTIVATION_BLOCKS` is a notice-window
length (`activationBlock > transactionBlock + MAX_ACTIVATION_BLOCKS`
is rejected in `ActivateFeature`), not an activation height, so
the "> 980413" sentinel argument does not apply to it. Fix: 12288,
identical, not a gate height. Every other row of the §1.1 table was
confirmed value-for-value on mainnet at both endpoints (§"Claim
table" below).

### D3 (non-blocking for the report, blocking for raw-mode use). Enumeration script prints "Candidate 1 is dead" in raw mode

[enumerate_sendtomany_testeco.py:131](/contrib/mastercoin/tools/enumerate_sendtomany_testeco.py:131)
prints `RESULT: EMPTY -- Candidate 1 is dead.` whenever the hit
list is empty, in both modes (the docstring at lines 26–27 says the
same). Raw mode only scans Class C OP_RETURN payloads for the
`6f6d6e69` marker (line 85). A type-7 payload can also be carried
in Class A/B encodings, which the node parses through the generic
Class B/C packet path in `src/omnicore/omnicore.cpp` — raw mode
cannot see those, so a raw-mode empty result does **not** kill
Candidate 1. Only an empty RPC-mode result does. The script should
qualify the empty verdict by mode before anyone runs `--raw` and
closes the candidate on it. The report itself (§2.3) discloses that
raw mode "scans Class-C OP_RETURN payloads" but its reading guide
("Empty result → Candidate 1 is dead") does not distinguish modes
either.

Minor script issues (not defects in the query; recorded for the
fix pass): the RPC string fallback `"SendToMany"` at line 69 never
matches the node's type string, which is `"Send To Many"`
([tx.cpp:50](/src/omnicore/tx.cpp:50)) — unreachable in practice
because `omni_gettransaction` always emits `type_int`
([rpctxobject.cpp:159](/src/omnicore/rpctxobject.cpp:159)); the
docstring's claim that raw mode needs `txindex=1` for
`getrawtransaction` is stale because the code uses `getblock <hash>
2` (line 99), which needs no txindex; and any CLI error aborts the
whole 417,705-block scan (`run_cli` raises, lines 52–53) with no
resume, so a production run wants wrapping in a restart loop.

## Build result

No build is applicable to the PR diff (docs + one Python script; no
`src/`, no build-system files), and no C++ build was attempted in
this Windows sandbox (the `main` line builds via autotools; WSL is
unavailable here per job constraints). The Python deliverable was
byte-compiled and smoke-tested; results under "Enumeration script"
below. No node binary (`omnicored`, `omnicore-cli`, `mastercoind`,
`bitcoin-cli`) is on PATH in this sandbox (`Get-Command` returned
nothing), which independently corroborates the report's §2.3
statement that its author had no reachable node from a sandbox —
though the author's own environment cannot be verified from here.

## Claim table — every load-bearing claim, checked against the code

Method: `git show`/`git diff` against the two upstream objects in
this repository, `Select-String`/numbered reads of the fork tree at
the pinned head, and Python brace-matched function extraction with
SHA-256 for the byte-identity claims. "HEAD" below is the pinned
PR head; its `src/omnicore/` is identical to `main` for every cited
file (checked: `git diff main HEAD -- src/omnicore/rules.cpp` is
empty, and the PR diff touches no `src/` file).

| # | Report claim | Verdict | Evidence |
| --- | --- | --- | --- |
| 1 | Both endpoints are objects in this repo: `v0.12.0.1` = `7d5a48f4bf`, develop tip `9352212e81` (Method) | CONFIRMED | `git rev-parse` gave `7d5a48f4bfea8a9b38d85faf16649e9fe4e878c1` (tag) and `9352212e81e29a9d5f0aaf22560ac901e07f7e20` (commit) |
| 2 | `git diff --name-status v0.12.0.1 9352212e8 -- src/omnicore/` = 95 files; 6410 insertions, 4598 deletions (§1.2) | CONFIRMED | Re-run produced exactly `95 files changed, 6410 insertions(+), 4598 deletions(-)` (both `--stat` tail and `--shortstat`), 95 name-status lines |
| 3 | Mainnet gates `MSC_BET_BLOCK`, `MSC_STOV1_BLOCK`, `MSC_NONFUNGIBLE_BLOCK`, `MSC_NFT_BLOCK`, `MSC_DELEGATED_ISSUANCE_BLOCK`, `MSC_SEND_TO_MANY_BLOCK`, `FEES_FEATURE_BLOCK`, `FREEZENOTICE_FEATURE_BLOCK`, `FREEDEX_FEATURE_BLOCK`, `NONFUNGIBLETOKEN_ISSUER_DATA` = 999999 at both endpoints (§1.1) | CONFIRMED | Extracted `CMainConsensusParams` assignments from `rules.cpp` at both refs; every listed field is 999999 at both; full lists are field-for-field identical except added witness fields (claim 5) |
| 4 | `MAX_ACTIVATION_BLOCKS` = 999999 at both endpoints (mainnet, §1.1) | **WRONG** — see D2 | Mainnet is 12288 at both; 999999 is testnet. Identical-at-both still holds |
| 5 | `WITNESS_V0_BLOCK`/`WITNESS_V1_BLOCK` absent on release, 999999 on develop (§1.1) | CONFIRMED | `git diff` on `rules.cpp`/`rules.h` shows only `+WITNESS_V0_BLOCK = 999999; +WITNESS_V1_BLOCK = 999999;` in the mainnet constructor and new `rules.h` fields; release tree has neither symbol |
| 6 | Release `IsAllowedInputType`/`IsAllowedOutputType` handle only pubkeyhash/scripthash (plus multisig/nulldata for outputs) and fall through to `false`; develop adds witness cases returning `WITNESS_V*_BLOCK <= nBlock`, i.e. `false` throughout `(562708, 980413]` (§1.1) | CONFIRMED | Rules diff hunks for both functions read verbatim; 999999 > 980413 |
| 7 | `ActivateFeature` differs only in `DoWarning({alertText, alertText})` API adaptation (§1.1) | CONFIRMED (for `rules.cpp`) | Rules diff shows that single-line change in `ActivateFeature` (same in `DeactivateFeature`). Separately, `activation.cpp` replaces an inline forced-shutdown block with `MayAbortNode(msgText)`; develop's `MayAbortNode` in `utilsbitcoin.cpp` contains the same `-overrideforcedshutdown` guard and `MP_persist` removal, so "activation decisions unchanged" holds — the report's §1.3 summary of `activation.cpp` as alert-API adaptation is fair but terse |
| 8 | `FEATURE_FREEDEX` "activated on-chain inside the window" (§1.1) | UNVERIFIABLE from code | This is a chain-history assertion; no chain data in this sandbox. Its code corollary — constructor default does not decide, the activation tx sets it — is confirmed by the `ActivateFeature` switch in `rules.cpp` at both refs |
| 9 | Fork replaces 999999 with `NEVER_ACTIVATED_BLOCK` at `src/omnicore/rules.cpp:250-282` on `main`, also above the window (§1.1) | CONFIRMED | Numbered read: lines 250–282 assign `NEVER_ACTIVATED_BLOCK` to witness/QSB/bet/STOv1/nonfungible/delegated/send-to-many/NFT/fees/freeze-notice/FreeDEx/issuer-data (one more at line 285, `AUTHORITY_ROTATION_BLOCK`, just outside the cited range); `NEVER_ACTIVATED_BLOCK` is `std::numeric_limits<int>::max()` in `rules.h` |
| 10 | §1.3 + excluded list account for all differing files | CONFIRMED | Programmatic cross-check: all 95 diff basenames appear in the report, directly or via its `parsing_*_tests` / `script_*_tests` / `sender_*_tests` / `.*` patterns (8 test files match only by pattern). No differing file is silently dropped |
| 11 | `consensushash.cpp`: `ShouldConsensusHashBlock` caching; `UintToArith256` sort keys; same strings/order (§1.3) | CONFIRMED by diff reading | Full diff read: static-set caching of `-omnishowblockconsensushash`, `emplace` conversions, `arith_uint256(ToString)` → `UintToArith256` for DEx-offer sort keys. Equivalence of hash-string → arith conversion is a code-reading verdict (both parse the same 256-bit hash big-endian), not a run — same evidence class as the report's own §1.4 caveat |
| 12 | `tally.cpp`: `int64_t&` alias replaces copy-and-assign in `updateMoney`, line-for-line equivalent (§1.3) | CONFIRMED | Whole diff is the 4-line hunk shown in the check log below; the write-back line is redundant under the reference |
| 13 | `mdex.cpp`: `recordMatchedTrade` signature slimmed; unused `getBlockTime` removed; matching arithmetic untouched (§1.3) | CONFIRMED by diff reading | Full diff: one call-site change dropping address/property args (recording only), `getBlockTime` deletion, one copy→const-ref in `MetaDEx_isOpen` |
| 14 | `sp.cpp`: map `find` replaces linear scans (§1.3) | CONFIRMED by diff reading | `isCrowdsalePurchase` scans replaced by `database.find(txid)` / `historicalData.find`-style lookups returning the same `.at(2)/.at(3)` fields; plus include trimming. `updateSP(..., block)` signature change is in `dbspinfo`/`tx` call sites as reported |
| 15 | `dbspinfo.cpp`: `getIssuer`/`getDelegate` rewritten as `upper_bound` predecessor returning the same issuer as the release scan (§1.3 †) | CONFIRMED equivalent by reading | Release loop breaks at first `currentBlock > block` over the ordered `historicalIssuers` map (key `(block, idx)`), returning last entry with `entryBlock <= block` else `issuer`; develop is `upper_bound((block, INT_MAX))` predecessor else `issuer`. Same predecessor over the same ordering. On-disk/`putSP`/`updateSP` rework in the same file (127 insertions, 379 deletions) was not fully re-derived — see "Unverified" |
| 16 | `nftdb.cpp` range rework is "(280 lines)" (§1.3 †) | CONFIRMED | `154 insertions + 126 deletions = 280` for `nftdb.cpp` (header adds 21/5) |
| 17 | `omnicore.cpp`: `GetEncodingClass` logic unchanged; Exodus purchases ended at block 255365 (§1.3) | CONFIRMED | All five `GetEncodingClass` hunks are `constexpr` marker strings and `txnouttype`→`TxoutType` enum renames; `LAST_EXODUS_BLOCK = 255365` at both refs and on the fork ([rules.cpp:238](/src/omnicore/rules.cpp:238)). Coins-cache rework (`FillTxInputCache` signature, cache-hit counters removed) matches the report's description |
| 18 | `parsing.cpp`: `HashToAddress` gains witness-v0 case; `tx.cpp` Freeze/Unfreeze gain 49-byte bech32 receivers gated at `WITNESS_*_BLOCK` (§1.3) | CONFIRMED | Parsing diff is the single `WITNESS_V0_BYTE` branch + `return {};`. Tx diff shows `pkt_size == 49` receivers with explicit `block < WITNESS_V0_BLOCK`/v1 rejection logs, in both Freeze and Unfreeze |
| 19 | `MSC_TYPE_SEND_TO_MANY` is type 7 (`omnicore.h:59`); `TEST_ECO_PROPERTY_1` is `0x80000003` (`omnicore.h:35`); `isTestEcosystemProperty` at `omnicore.cpp:328` is true for property 2 and ids `>= TEST_ECO_PROPERTY_1` (§2.1) | CONFIRMED, all three line numbers exact at HEAD | [omnicore.h:35](/src/omnicore/omnicore.h:35), [omnicore.h:59](/src/omnicore/omnicore.h:59), [omnicore.cpp:328](/src/omnicore/omnicore.cpp:328) (`OMNI_PROPERTY_TMSC == propertyId \|\| TEST_ECO_PROPERTY_1 <= propertyId`) |
| 20 | Test-ecosystem early-return snippet is byte-identical in release, develop, and fork `main` (§2.1) | CONFIRMED, stronger than claimed | Whole `IsTransactionTypeAllowed` body hashes identically at all three refs (`sha256 d415b1d4ff4227d5`, 920 chars), as does `isTestEcosystemProperty` (`efcfb268a1122228`, 163 chars) |
| 21 | A type-7 tx naming a test-ecosystem property is therefore processed on mainnet by all three builds despite `MSC_SEND_TO_MANY_BLOCK` (§2.1) | CONFIRMED by code reading | `IsTransactionTypeAllowed` returns `true` before the activation check ([rules.cpp:950](/src/omnicore/rules.cpp:950)–956 at HEAD); `logicMath_SendToMany` re-checks the same function and passes for the same reason. Reachability additionally needs the property to exist and the sender to be funded (checked in `logicMath` after the gate) — the report does not claim otherwise |
| 22 | Release→develop diff does not touch `interpret_SendToMany`/`logicMath_SendToMany` at all (§2.2) | CONFIRMED | Both bodies byte-identical between endpoints (hashes in D1); `git diff` on `tx.cpp` contains no SendToMany hunk (only a `logicMath_SendToOwners` context line) |
| 23 | Fork saturating sum absent upstream; at `tx.cpp:418-426` (§2.2) | CONFIRMED (range off by one line) | Upstream is `nValue += valueN;`. Fork guard body is lines 419–426 (418 is the `push_back`); saturation sets `nValue = MAX_INT_8_BYTES + 1` and is sticky across later entries |
| 24 | Fork total zero/`>MAX_INT_8_BYTES` rejection `-23` at `tx.cpp:1978-1981`, absent upstream (§2.2) | **WRONG** — present upstream; fork location correct | See D1 |
| 25 | Fork per-entry zero/`>INT64_MAX` + running-total overflow rejection at `tx.cpp:2009-2017`, absent upstream (§2.2) | CONFIRMED, line range exact | [tx.cpp:2009](/src/omnicore/tx.cpp:2009)–2017; upstream loop goes straight from destination check to `totalAmount += amount` |
| 26 | "Upstream credits/debits wrapped or sign-flipped amounts (or aborts on the zero-amount `assert` in debug builds)" for any zero/`>INT64_MAX`/wrapping tx (§2.2) | **WRONG as stated, right when narrowed** | See D1 case table. The zero-`assert` mechanism itself is real (`update_tally_map` returns `false` on amount 0, [omnicore.cpp:489](/src/omnicore/omnicore.cpp:489), and the move loop wraps calls in `assert(...)` at both endpoints), but it is only reachable for a zero entry mixed with positives that passes the upstream total check |
| 27 | Script's payload parser/predicate smoke-tested by author against a synthetic Class-C payload recovering type 7 / `0x80000003` (§2.3) | CONFIRMED independently | Re-run below under "Enumeration script": 15/15 local cases pass, including that exact payload |
| 28 | Enumeration was not run; no binary/synced datadir/network from author's sandbox; Mac replay node untouched (§2.3) | UNVERIFIABLE (author environment) / consistent here | No node binary on PATH in this sandbox either; this QA job also did not run the enumeration and did not touch any node. Whether a tx exists in `(562708, 980413]` remains **unknown**, exactly as report §3 states |
| 29 | Companion differential is PR #525's `CONSENSUS-HASH-DIVERGENCE-CODE-DIFFERENTIAL.md` (intro link) | UNVERIFIABLE as PR number; file exists in repo history | Not present at the pinned head (the report's root-relative link is dead on this branch until that lane merges). `git log --all` finds it in commit `b80c7324d0` "DeepSeek: consensus-hash divergence — code-side differential" (309 lines), so the referenced document does exist in the repository's fetched history |
| 30 | "No consensus code changes" in the PR (intro, commit message) | CONFIRMED | PR diff is the two files listed at the top of this pack |
| 31 | §1.3 verdicts for files not individually re-diffed here (`dbfees`, `dbtxlist`/`dbtransaction`/`dbstolist`/`dbtradelist`/`dbbase`/`dbaddress`, `persistence`, `script`, wallet/RPC/test exclusions) | PARTLY CONFIRMED | File-size and keyword spot-checks are consistent (e.g. `script.cpp` 140/26 with witness/bech32/`GetScriptPushes` present; `dbtxlist.cpp` 369/619 persistence-scale rework; `exists`→`existsMPTX` seen in the `rules.cpp` diff). But the "No" verdicts for the DB/persistence group rest on the report's argument that these files record rather than decide state during forward parsing; this QA did not independently re-derive that for every file (see "Unverified"). The report itself flags the same limit in §1.4 |

## Enumeration script — query correctness, safety, smoke test

Script under review:
[enumerate_sendtomany_testeco.py](/contrib/mastercoin/tools/enumerate_sendtomany_testeco.py)
(140 lines). Question asked: does it query what the report §2.3
says it queries — type-7 transactions on test-ecosystem properties
in `(562708, 980413]` — and is it safe to run? It was **not** run
against any node in this job, and in particular not against the
Mac replay node.

**Answer to the query question: yes, in RPC mode; partially, in
raw mode (D3).** Line-by-line:

- Constants match the C++ values checked in claim 19:
  `TEST_ECO_PROPERTY_1 = 0x80000003`, `OMNI_PROPERTY_TMSC = 2`,
  `MSC_TYPE_SEND_TO_MANY = 7`, marker `6f6d6e69` (lines 36–39).
  The marker is the node's own `strClassC = "6f6d6e69"` in
  `GetEncodingClass` (`src/omnicore/omnicore.cpp`).
- `is_test_ecosystem` (line 43) is the exact C++ predicate from
  [omnicore.cpp:330](/src/omnicore/omnicore.cpp:330):
  `prop == 2 or prop >= 0x80000003`.
- Default window `--start 562709 --end 980413` with
  `range(start, end + 1)` (lines 59, 96) scans 562709…980413
  inclusive = `(562708, 980413]`, 417,705 blocks. A caller who
  overrides `--start` owns the boundary; the defaults are the
  report's stated window.
- RPC mode (lines 57–76) calls `omni_listblockstransactions <h>`
  then `omni_gettransaction <txid>` per block/transaction — both
  RPCs exist with those names (`src/omnicore/rpc.cpp`). It keeps
  transactions whose `type_int` is 7 and `propertyid` is a
  test-ecosystem id. Both fields are really emitted for this tx
  type: `type_int` unconditionally
  ([rpctxobject.cpp:159](/src/omnicore/rpctxobject.cpp:159)),
  `propertyid` in `populateRPCTypeSendToMany`
  ([rpctxobject.cpp:347](/src/omnicore/rpctxobject.cpp:347)).
  That makes RPC mode a complete enumeration over
  node-recognised Omni transactions in the window, including
  transactions the node marked invalid (their interpreted type
  and property are still reported) — which is the right capture
  set, because a Candidate-1 tx can be valid on upstream and
  invalid on the fork while being interpreted identically.
  The `"SendToMany"` string fallback is dead code (see D3 minor
  notes) but `type_int` carries the query.
- Raw mode (lines 94–115) calls `getblockhash`/`getblock <hash> 2`
  and parses scriptPubKeys with `parse_class_c_payload`: find
  `6f6d6e69`, unpack `>HHI` version/type/property-id — the same
  `pkt[0:2]` version, `pkt[2:4]` type, `pkt[4:8]` property
  layout `interpret_SendToMany` reads — then keeps type 7 +
  test-ecosystem. Correct for Class C; blind to Class A/B (D3);
  does not verify an OP_RETURN opcode, so a marker sequence
  inside another scriptPubKey is a theoretical false-positive
  source that the replay step would have to discard.
- The script reports hits but does not classify them by amount
  shape. After D1's narrowing, classification (mixed-zero vs
  wrap-to-small-positive vs the four non-diverging shapes) is
  essential and belongs in the replay step the report §2.3
  already requires; the script's output alone cannot close the
  candidate in either direction except via a genuinely empty
  RPC-mode result.

**Safety: read-only against the node; safe to run, with a load
caveat.** Every CLI invocation is a read (`omni_listblockstransactions`,
`omni_gettransaction`, `getblockhash`, `getblock`). There is no
send, wallet, chain-state, or config mutation: `subprocess.run`
is called with an argument list and no shell (lines 46–54), and
the only file write is the optional `--out` JSON the operator
asks for (lines 133–135). The non-obvious interference is load:
two sequential CLI spawns per block across 417,705 blocks in raw
mode (RPC mode spawns one per block plus one per Omni
transaction) against a busy node will
compete with that node's work and take a long wall-clock time —
a reason to run it against a dedicated or idle synced node, as
the report §2.3 already assumes, and another reason the Mac
replay node stays untouched while its replay matters.

**Local smoke test actually run (no node).** `python -m
py_compile` passed; `--help` renders. An importable probe
exercising `is_test_ecosystem` at both boundaries
(0/1/2/3, `0x80000002`, `0x80000003`, `0xFFFFFFFF`) and
`parse_class_c_payload` on synthetic OP_RETURN scripts
(type 7 on `0x80000003`, on property 2, on property 1; type 0 on
`0x80000003`; truncated payload; P2PKH script; bad hex; empty
hex) returned, verbatim:

```text
prop 0 0x0 False expected False OK
prop 1 0x1 False expected False OK
prop 2 0x2 True expected True OK
prop 3 0x3 False expected False OK
prop 2147483650 0x80000002 False expected False OK
prop 2147483651 0x80000003 True expected True OK
prop 4294967295 0xffffffff True expected True OK
synthetic testeco type7 (7, 2147483651) expected (7, 2147483651) OK
prop2 type7 (7, 2) expected (7, 2) OK
prop1 type7 (parse only) (7, 1) expected (7, 1) OK
type0 testeco (0, 2147483651) expected (0, 2147483651) OK
truncated None expected None OK
no marker p2pkh None expected None OK
bad hex None expected None OK
empty None expected None OK
window count 417705
FAILS 0
```

15/15 pass, including the report's claimed synthetic-payload
recovery of type 7 / property `0x80000003`. The probe file was
deleted after the run; it is not part of this pack.

## Checks and tests run in this job (complete list)

1. `git rev-parse HEAD` / `git status` / `git diff HEAD~1 HEAD
   --stat` — pinned head matches the brief; PR diff is docs +
   script only. PASS (as a check of identity).
2. `git rev-parse v0.12.0.1 9352212e8`; `git diff --stat`,
   `--shortstat`, `--name-status` between them over
   `src/omnicore/` — 95 files, 6410/4598 reproduced. PASS.
3. Mainnet-constructor extraction from `rules.cpp` at both refs
   (Python slice of `git show`) — all §1.1 gate values confirmed
   except `MAX_ACTIVATION_BLOCKS`. **FAIL for that row (D2)**,
   pass for the rest.
4. Full `git diff` reads of `rules.cpp`/`rules.h`, `tally.cpp`,
   `consensushash.cpp`, `mdex.cpp`, `parsing.cpp`,
   `activation.cpp`, `sp.cpp`; targeted hunk reads of `tx.cpp`
   (Freeze/Unfreeze witness receivers), `omnicore.cpp`
   (`GetEncodingClass`, coins cache), `dbspinfo.cpp`
   (`getIssuer` predecessor). All consistent with the report's
   descriptions — see claim table rows 6, 7, 11–15, 17, 18.
   Sample `--shortstat` per file: `dbspinfo.cpp` 127/379,
   `nftdb.cpp` 154/126, `script.cpp` 140/26, `tx.cpp` 114/76,
   `omnicore.cpp` 366/745, `dbfees.cpp` 135/282, `sp.cpp` 17/27,
   `dbtxlist.cpp` 369/619, `persistence.cpp` 35/204.
5. Programmatic basename coverage of the 95-file diff against
   the report text — all 95 accounted (8 by `_*_tests` pattern).
   PASS.
6. Numbered source reads on the fork at the pinned head for
   every cited location: [omnicore.h:35](/src/omnicore/omnicore.h:35),
   [omnicore.h:42](/src/omnicore/omnicore.h:42),
   [omnicore.h:59](/src/omnicore/omnicore.h:59),
   [omnicore.cpp:328](/src/omnicore/omnicore.cpp:328),
   [omnicore.cpp:489](/src/omnicore/omnicore.cpp:489),
   [rules.cpp:238](/src/omnicore/rules.cpp:238), rules.cpp
   250–285, [rules.cpp:950](/src/omnicore/rules.cpp:950),
   [tx.cpp:50](/src/omnicore/tx.cpp:50), tx.cpp 388–437,
   1961–2040, [rpctxobject.cpp:159](/src/omnicore/rpctxobject.cpp:159),
   [rpctxobject.cpp:347](/src/omnicore/rpctxobject.cpp:347).
   All citations exact except `tx.cpp:418-426` (guard body starts
   at 419). PASS with that one-line note.
7. Brace-matched function extraction + SHA-256 over
   `interpret_SendToMany`, `logicMath_SendToMany`,
   `IsTransactionTypeAllowed`, `isTestEcosystemProperty` at
   `v0.12.0.1`, `9352212e8`, HEAD — byte-identity where claimed;
   **produced defect D1** (upstream `logicMath` body contains the
   total-value `-23` check the report marks absent).
8. Case analysis of both `logicMath_SendToMany` bodies over all
   amount shapes (zero, `>INT64_MAX`, wrapped totals) — D1 case
   table: candidate mechanism survives in two of six shapes.
9. `python -m py_compile` + `--help` + 15-case imported smoke
   probe of the enumeration script (output above). PASS 15/15.
10. Script safety read: subprocess shape, complete RPC inventory
    (4 read-only calls), only `--out` writes. PASS (read-only),
    with the load caveat and D3 label defect.
11. No C++ build, no `make check`, no unit/functional suites, no
    live-node run of anything: the PR changes no compiled code,
    the sandbox has no node binary, and the job forbids running
    the enumeration against the Mac replay node. The host
    runner's build (if any) is outside this evidence.

## What remains unverified

- **The chain question itself.** Whether any type-7
  test-ecosystem transaction — let alone one with a D1
  last-two-rows amount shape — exists in `(562708, 980413]` is
  unknown. Closing it needs the RPC-mode enumeration against a
  synced mainnet `omnicored`, then a per-hit replay through
  upstream vs fork `logicMath_SendToMany`. The script (with D3
  fixed) is ready for that run; nobody has run it.
- **FreeDEx activation history** (report §1.1 parenthetical) and
  **which build produced Adam's block-980,413 hash** — the report
  itself concludes the hash cannot answer the second; this QA
  agrees, because no †-row condition has been shown to occur
  on-chain. Both are chain/version-string questions, not code
  questions.
- **§1.3 "No" verdicts not independently re-derived here**: the
  DB/persistence group (`dbfees`, `dbtxlist`, `dbtransaction`,
  `dbstolist`, `dbtradelist`, `dbbase`, `dbaddress`,
  `persistence`), `script.cpp` beyond the witness gating, and
  `dbspinfo`'s on-disk layout/reparse behaviour (the report
  scopes its † row to forward parsing and names the residual
  risk). Spot-checks found nothing contradicting the report,
  but a claim-by-claim re-derivation of those files was not
  done; the report's own §1.4 "not proven: byte-level state
  equivalence" stands as the correct summary, and only the
  two-build replay over the window proves more.
- **`UintToArith256` sort-key equivalence** and the `tally.cpp`
  alias are confirmed by reading, not by running both builds —
  same evidence class the report uses, flagged so the verdict
  weights them correctly.
- **Candidate 2** (NFT range rework behind the same bypass,
  report §2.4) is untouched by this QA except confirming the
  280-line `nftdb.cpp` diff size. Its enumeration has not been
  written or run.

## Recommendation for the verdict

Request changes on PR #528, narrowly: correct the §2.2 guard
table (total-value row is upstream; fork adds two of the three
guards) and narrow the §2.2 divergence sentence to the two
surviving shapes; fix the §1.1 `MAX_ACTIVATION_BLOCKS` row
(12288, identical, not a sentinel height); qualify the
empty-result verdict by mode in both §2.3 and the script (RPC
mode only). With those corrections the report's remaining
content — gate proof, strong-immateriality refutation, bypass
verification on all three builds, honest not-run enumeration —
is confirmed by the evidence above and is verdict-ready. The
consensus question the report feeds (does a diverging tx exist
in the window?) stays open until someone runs the enumeration
against a synced node that is not the Mac replay node mid-replay.
