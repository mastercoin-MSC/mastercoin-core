# Verification pack — PR #568 (DeepSeek gap pass: upstream #1339, #1336, #1335)

- **Subject:** [GAP-PASS-1339-1336-1335.md](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/doc/mastercoin/rereview/GAP-PASS-1339-1336-1335.md)
  on PR branch `deepseek/20261219-1722-gap-code-1`, pinned head
  `c5cdf78ea5d3f5fd9ede4aee9e8c432a059309ef` (verified: this job's branch
  sits exactly on that commit; it is the sole commit over `704abf771a` and
  changes only that one report file, +247 lines).
- **Verifier:** Muse (independent verification; DeepSeek's findings were
  treated as leads, not verdicts). Every claim below was re-read in the
  code on current `main` (`origin/main` at
  `084df34991e1f84fb86fc325f4e3667ef629813e`). The three landed commits are
  ancestors of `main` (checked with `git merge-base --is-ancestor`):
  `5fd2e26704` (#1339), `ca9e6f4ddc` (#1336), `29a773926c` (#1335).
- **Bottom line up front:** the report's three PASS verdicts hold. No
  defect was found in the landed code for #1339, #1336, or #1335, and no
  confirmed defect of any severity is stated here because none was found.
  Two of the report's supporting claims are **WRONG** in detail (F-1339-6
  and F-1335-5 below); both errors are in the report's reasoning, not in
  the code, and neither changes a verdict. One residual hardening
  observation in the NFT DB (O-2) is reported separately; it is not
  reachable from the consensus path.
- **Build/test status:** NOT BUILT, NOT TESTED. This sandbox has no C++
  toolchain for the Core 24.1 tree, so `test/test_omnicore` was not built
  or run; verification is static, line-level, against `origin/main`. The
  regression tests the report cites exist at the cited locations (read,
  not executed). Upstream CI status could not be checked from here
  (no network), so it is marked UNVERIFIABLE where the report relies on it.

Marks: **CONFIRMED** = code does what the report claims, at the cited
location. **WRONG** = code does something else; actual behaviour stated.
**UNVERIFIABLE** = evidence needed is not available in this environment.

---

## 1. Upstream #1339 — refuse unactivated address types (wallet policy)

Landed as `5fd2e26704`, 5 files / 122 insertions — the same stat as the
upstream head commit `6866bb5cff181739c28e3c83403ff4446fd52aaf`, whose
object is present in this clone. A `git range-diff` of the two patches
shows they differ only in the commit message (cherry-pick trailer) and
one extra local test case (F-1339-9); the report's "cherry-picked
verbatim" claim is therefore accurate in substance.

| ID | Report claim | Mark | Evidence on `main` |
|---|---|---|---|
| F-1339-1 | `IsAllowedAddressType` at `rules.cpp:560-574` returns `IsValidDestination(dest) && IsAllowedInputType && IsAllowedOutputType`; declared at `rules.h:314` | CONFIRMED | [rules.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.cpp:560>) lines 560-574 match exactly (early `false` return on invalid destination at 562-564, then the AND at 573); [rules.h](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.h:314>) line 314 declares it |
| F-1339-2 | `MP_ERR_ADDRESS_TYPE = -214` at `errors.h:27`, message at `:85-89` | CONFIRMED | [errors.h](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/errors.h:27>) line 27; message text at lines 85-89 |
| F-1339-3 | `AreAddressTypesAllowed` at `wallettxbuilder.cpp:54-72`, called from `WalletTxBuilder` (:90-93), `CreateFundedTransaction` (:304-307), `CreateDExTransaction` (:525-528) | CONFIRMED | [wallettxbuilder.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/wallettxbuilder.cpp:54>) lines 54-72; call sites at lines 93, 305-306, 526-527 (inside the cited windows) returning `MP_ERR_ADDRESS_TYPE` |
| F-1339-4 | Six new tests at `output_restriction_tests.cpp:126-176` (legacy, scripthash, witness v0, witness v1, testnet, invalid) | CONFIRMED | [output_restriction_tests.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/test/output_restriction_tests.cpp:126>) lines 126-176 contain exactly those six `BOOST_AUTO_TEST_CASE`s |
| F-1339-5 | Every wallet send path funnels through the three builders; Qt dialogs call them too | CONFIRMED | All `omni_*` send RPCs in [rpctx.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rpctx.cpp:199>) call one of the three builders (30+ call sites, lines 108-2356); Qt calls `WalletTxBuilder` directly at [sendmpdialog.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/qt/sendmpdialog.cpp:407>), [metadexdialog.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/qt/metadexdialog.cpp:572>), [metadexcanceldialog.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/qt/metadexcanceldialog.cpp:401>). No fourth Omni-send builder exists in `src/` |
| F-1339-6 | "A raw/hand-built tx (`omni_sendrawtx`, or any external broadcaster) is not checked here" | WRONG (in part) | `omni_sendrawtx` **is** checked: it forwards `fromAddress`/`toAddress` into `WalletTxBuilder` at [rpctx.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rpctx.cpp:199>), which applies the gate at [wallettxbuilder.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/wallettxbuilder.cpp:93>). Its "raw transaction" argument is an Omni payload, not a pre-built Bitcoin transaction. Only a transaction broadcast outside these builders (e.g. via Bitcoin Core's own raw-tx RPCs) bypasses the gate. The report overstates the bypass; the actual gate is broader than claimed, so the PASS verdict is unaffected |
| F-1339-7 | Activation boundary is inclusive (`activation <= nBlock`); `AreAddressTypesAllowed` evaluates at `GetHeight() + 1`, the next block | CONFIRMED | [rules.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.cpp:520>) `IsAllowedInputType` lines 520-547 and `IsAllowedOutputType` lines 579-612 all use `params.X_BLOCK <= nBlock`; [wallettxbuilder.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/wallettxbuilder.cpp:56>) line 56 sets `nNextBlock = GetHeight() + 1`; `GetHeight()` returns `LastBlockHeight()` at [utilsbitcoin.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/utilsbitcoin.cpp:31>) lines 31-34 |
| F-1339-8 | No standard address type is falsely refused; `MULTISIG`/`NULL_DATA` output-only asymmetry cannot refuse a real sender/receiver | CONFIRMED | All four standard destination kinds (P2PKH, P2SH, bech32, bech32m) appear in both lists ([rules.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.cpp:526>) lines 526-537 and 585-602); `MULTISIG`/`NULL_DATA` exist only in the output list (lines 591-595) and fall to `default: return false` on the input side (line 542), and neither is produced by `Solver(GetScriptForDestination(dest))` for a decoded address (line 571) |
| F-1339-9 | Mainnet pins `WITNESS_V0_BLOCK`/`WITNESS_V1_BLOCK` to `NEVER_ACTIVATED_BLOCK` (`rules.cpp:250-251`), so bech32/taproot are refused on mainnet; local-only test `witness_never_allowed_on_mainnet_compat_v0_12_0_1` at `output_restriction_tests.cpp:179-188` is not in the upstream diff | CONFIRMED (with O-1 nuance) | [rules.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.cpp:250>) lines 250-251; `NEVER_ACTIVATED_BLOCK` is `INT_MAX` at [rules.h](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.h:15>); test at [output_restriction_tests.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/test/output_restriction_tests.cpp:179>) lines 179-188; range-diff against upstream head `6866bb5cff` confirms this test is the only code difference in the cherry-pick |
| F-1339-10 | Later local layers: `QSBHash` branch in `IsAllowedAddressType` (`rules.cpp:566-568`, from `df9e252a7c`), outright `QSBHash` refusal in `AreAddressTypesAllowed` (`wallettxbuilder.cpp:60-64`, from `79c3516ef8`), `feeAddress` checked in `CreateFundedTransaction` (:305>) | CONFIRMED | [rules.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.cpp:566>) lines 566-568; [wallettxbuilder.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/wallettxbuilder.cpp:61>) lines 61-64 and line 305 (`{senderAddress, receiverAddress, feeAddress}`); both named commits are ancestors of `main` and are the `QSBHash` introductions found by `git log -S QSBHash` on the respective files. All three are wallet-policy only; no parsing/validation code is touched, so the report's "non-consensus" severity classification is correct — this is an off-chain/wallet UX gate, not a consensus rule, exactly as the code's own comment states at [rules.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.cpp:553>) |

## 2. Upstream #1336 — NFT DB range/overflow (`src/omnicore/nftdb.cpp`)

Landed as `ca9e6f4ddc`, the same commit id as the upstream head, so
identity of the landed code with upstream needs no separate diff.

| ID | Report claim | Mark | Evidence on `main` |
|---|---|---|---|
| F-1336-1 | `MoveNonFungibleTokens` guards at `nftdb.cpp:101-102`: `tokenIdStart - 1` only when `tokenIdStart > 1`, `tokenIdEnd + 1` only when `tokenIdEnd < INT64_MAX` | CONFIRMED | [nftdb.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/nftdb.cpp:101>) lines 101-102 (spelled with `std::numeric_limits<int64_t>::max()`, the same value) |
| F-1336-2 | `ChangeNonFungibleTokenData` overlap rewrite at `:149-157`: full iterator scan collecting every range overlapping `[tokenIdStart, tokenIdEnd]` via `nkey.tokenIdEnd >= tokenIdStart && nkey.tokenIdStart <= tokenIdEnd`, replacing the old `GetRange` scan that broke on the first gap | CONFIRMED | [nftdb.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/nftdb.cpp:149>) lines 149-157; the pre-fix loop (`break` on `(0,0)`, `i = tokenRange.second + 1`) is visible in the landed commit's diff for `ca9e6f4ddc`. The scan is bounded to the `(propertyId, type)` prefix by `CDBaseIterator` validity (`it->key().starts_with(partialKey)`, [dbbase.h](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/dbbase.h:373>)) |
| F-1336-3 | Regression test `nftdb_change_data_overlap_and_max_id` at `nftdb_tests.cpp:252-277` | CONFIRMED | [nftdb_tests.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/test/nftdb_tests.cpp:252>) lines 252-277, including the gap case ([5..7] then overwrite [1..10]) and the `maxId = INT64_MAX` case |
| F-1336-4 | Overlap predicate is the standard interval test with pure comparisons, so no overflow | CONFIRMED | Line 154: comparisons only, no arithmetic on the bounds |
| F-1336-5 | Edge rewrites are overflow-safe: `tokenIdStart - 1` only when `ranges.begin()->first < tokenIdStart`, `tokenIdEnd + 1` only when `ranges.rbegin()->second > tokenIdEnd` (impossible at `tokenIdEnd == INT64_MAX`); `beforeData`/`afterData` fetched before the deletes | CONFIRMED | [nftdb.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/nftdb.cpp:162>) lines 162-176: reads at 162-163 precede deletes at 166-168; rewrites at 172 and 175 under exactly those conditions. The report's "tokenIdStart >= 2" shorthand is slightly loose (a stored range could start at 0, making `tokenIdStart` 1 and the subtraction 0), but the safety conclusion holds either way: the subtraction can only execute with `tokenIdStart >= 1` given a stored start below it, and never wraps |
| F-1336-6 | For disjoint ranges, ordering by start equals ordering by end, so `rbegin()` gives the maximum end | CONFIRMED (for the invariant the fix restores) | `ranges` is a `std::set<std::pair<int64_t,int64_t>>` (line 150), lexicographic by (start, end); for non-overlapping ranges the greatest start also carries the greatest end. See O-3 for the already-corrupt-DB caveat the report does not mention |
| F-1336-7 | Consensus caller `logicMath_NonFungibleData` (`tx.cpp:3461-3480`) bounds inputs to `1 <= start <= end <= INT64_MAX` (`MAX_INT_8_BYTES` at `omnicore.h:42`), rejects `start > end` and `amount <= 0` | CONFIRMED | [tx.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/tx.cpp:3461>) lines 3461-3480 exactly as cited; [omnicore.h](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/omnicore.h:42>) defines `MAX_INT_8_BYTES` as `9223372036854775807`. The same bounds guard the `MoveNonFungibleTokens` caller at [tx.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/tx.cpp:1903>) lines 1903-1917, which the report did not cite. `amount = end - start + 1` cannot overflow because `start >= 1` |
| F-1336-8 | `GetNonFungibleTokenValue` returns `{}` on no match, so guarded lookups degrade safely | CONFIRMED | [nftdb.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/nftdb.cpp:337>) lines 337-347 |

## 3. Upstream #1335 — fee-cache early return (`src/omnicore/dbfees.cpp`)

Landed as `29a773926c`, the same commit id as the upstream head. The
pre-fix code already logged "the fee cache is empty!" at
`cachedAmount == 0` but fell through; the landed commit adds the single
`return;`.

| ID | Report claim | Mark | Evidence on `main` |
|---|---|---|---|
| F-1335-1 | `DistributeCache()` returns immediately when `cachedAmount == 0` at `dbfees.cpp:165-168`, instead of falling through to `STO_GetReceivers` / `update_tally_map` / `RecordFeeDistribution` / `ClearCache` | CONFIRMED | [dbfees.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/dbfees.cpp:165>) lines 165-168; the skipped tail is at lines 170-199 (`RecordFeeDistribution` line 195, `assert(sent_so_far == cachedAmount)` line 198, `ClearCache` line 199) |
| F-1335-2 | `GetCachedAmount()` returns the most-recent cache entry (iterator over `CCacheAmountKey` with `BigEndian32Inv` block ordering, `:83-88`); `== 0` is the correct predicate because the amount is never negative | CONFIRMED (predicate; negativity rests on caller behaviour, see note) | [dbfees.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/dbfees.cpp:83>) lines 83-88 return the first entry's value or 0; the key uses `BigEndian32Inv` at line 60, so the first entry is the highest block. Only writers are `AddFee` (line 116) with fees from [mdex.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/mdex.cpp:269>) (`buyer_amountGot / 2000`, non-negative) and [tx.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/tx.cpp:1773>) (`transferFee`). The overflow guard at lines 107-112 only fires when the current amount is positive; a negative cached value is not constructible from these callers, but the DB layer does not itself enforce it — the report's "never negative" is a caller invariant, not a DB invariant |
| F-1335-3 | Only callers are `EvalCache` (`:153-155`) and, via it, `NotifyTotalTokensChanged` (`omnicore.cpp:628-629`); both are `void`, and skipping `ClearCache` on an empty cache is harmless | CONFIRMED | [dbfees.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/dbfees.cpp:151>) lines 151-156; [omnicore.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/omnicore.cpp:625>) lines 627-630 (`UpdateDistributionThresholds` runs first, then the `FEATURE_FEES`-gated `EvalCache`). Report omits the second `EvalCache` entry point, `AddFee` at [dbfees.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/dbfees.cpp:124>) — see O-4; the omission understates, not overstates, the branch's reachability |
| F-1335-4 | For `cachedAmount != 0` the function is unchanged; the old zero path produced a phantom zero-value fee-history entry, so the shortcut is strictly more correct | CONFIRMED | Landed diff for `29a773926c` is the single added `return;`; with amount 0 the old path recorded `RecordFeeDistribution(propertyId, block, 0, ...)` and the assert compared 0 == 0. Removing a zero-amount history record is the upstream fix's stated intent. Fee history is a record DB, not tally state, so this is a behaviour improvement, not a consensus change, on any network where the path runs |
| F-1335-5 | "On testnet/regtest (`FEES_FEATURE_BLOCK = 0`) the fix still changes nothing for a non-empty cache"; mainnet `FEES_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK` at `rules.cpp:277` makes the path inert there | WRONG on regtest; CONFIRMED on mainnet/testnet | Mainnet: [rules.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.cpp:277>) line 277 is `NEVER_ACTIVATED_BLOCK`. Testnet: line 334 is 0. **Regtest: line 446 is `NEVER_ACTIVATED_BLOCK`, not 0** ([rules.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.cpp:446>), in `CRegTestConsensusParams` starting line 403). Signet (line 391) is 0, which the report does not mention. So on regtest the `NotifyTotalTokensChanged` path is just as inert as on mainnet, and the report's network summary is wrong in one cell. This does not affect the verdict: the one-line change is input-identical for every non-zero amount on every network |

## 4. Observations (not report findings; surfaced by this verification)

Clearly separated from the finding-by-finding marks above. None of these
is a confirmed defect in the landed upstream changes.

- **O-1 — `NEVER_ACTIVATED_BLOCK` is `INT_MAX`, and the gate comparison is
  inclusive.** At exactly `nBlock == INT_MAX`,
  `WITNESS_V0_BLOCK <= nBlock` evaluates true ([rules.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.cpp:534>)),
  so "refused forever" (F-1339-9) holds for every reachable block height
  but not literally at the sentinel value. Likewise
  `GetHeight() + 1` ([wallettxbuilder.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/wallettxbuilder.cpp:56>))
  would signed-overflow if the chain tip were `INT_MAX`. Both are
  unreachable in practice (they would require ~2.1 billion blocks) and
  pre-date #1339; recorded for precision, not as a defect.
- **O-2 — Residual unguarded `+1`/`-1` in `MoveNonFungibleTokens`.**
  The #1336 guards cover lines 101-102, but lines 128 and 133 still
  compute `tokenIdStart - 1` and `tokenIdEnd + 1` unguarded
  ([nftdb.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/nftdb.cpp:128>)). They execute only when the
  adjacent-range owner equals `to`, which cannot happen at the extremes
  from the consensus path: the sole consensus caller substitutes
  `receiver = sender` when the receiver is empty
  ([tx.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/tx.cpp:1946>)), so `to` is never the empty string
  that lines 101-102 yield at `tokenIdStart == 1` / `tokenIdEnd == INT64_MAX`.
  A direct DB-layer call with `to == ""` at those extremes would hit
  signed overflow/underflow (UB). The only other callers are unit tests
  with non-empty names. Severity: none reachable today; a one-line
  defence-in-depth guard (`tokenIdStart > 1` / `tokenIdEnd < INT64_MAX`
  on the two booleans) would close it. The report did not mention these
  two lines. (The neighbouring lines 114/117 are safe: each is guarded by
  a strict range comparison that excludes the extreme.)
- **O-3 — Right-edge data source in `ChangeNonFungibleTokenData`.**
  `afterData` is read at the *first* (start) token of the highest range
  (line 163), which is correct for disjoint ranges because the value is
  uniform across a stored range. If a database already contains
  overlapping ranges written by the pre-#1336 code, `rbegin()->second`
  need not be the maximum end, and the right-edge rewrite could preserve
  the inner range's data. This only affects already-corrupt state the fix
  prevents going forward; it is not a regression introduced by #1336.
- **O-4 — The empty-cache branch is reachable via `AddFee`, not only via
  `EvalCache`'s threshold check.** `AddFee` calls `EvalCache`
  unconditionally after writing ([dbfees.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/dbfees.cpp:124>)),
  and `GetDistributionThreshold` returns 0 for a property with no stored
  threshold (line 68), so `cachedAmount >= threshold` can pass with a
  zero cache and reach the new early return. This strengthens the report's
  conclusion (the branch is live code, not dead defence), but the report's
  caller trace is incomplete.
- **O-5 — `FEATURE_FEES` is also listed as retired.**
  `IsFeatureRetired` returns true for `FEATURE_FEES`
  ([rules.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.cpp:622>)), a local Phase-1 retirement
  layered after the upstream code. It does not change any mark above, but
  it means the fee-distribution surface's activation story on this fork
  is narrower than the upstream framing the report repeats.

## 5. Security checklist (per job rules B; report-only job, no code changed)

| # | Item | Result | Reason |
|---|---|---|---|
| 1 | Address balances, not coins; CLTV not CSV | N/A | No timelock or refund path in the three changes |
| 2 | Mainnet witness destinations ignored; P2PKH/P2SH only | PASS | This is exactly F-1339's gate: mainnet pins witness blocks to `NEVER_ACTIVATED_BLOCK` ([rules.cpp](<C:/Users/lucky/AI/muse-code-jobs/work/20261219-1900-muse-mastercoin-568-verify-pack/src/omnicore/rules.cpp:250>)); Exodus/empty destinations fail `IsValidDestination`/decoding before the gate |
| 3 | Reorg/rollback of every credit | N/A | No new state records; #1335 removes a spurious zero history record, #1336 fixes range deletion within the existing journal-backed DB |
| 4 | Replay/single-use | N/A | No deposits, bundles, or signature leaves involved |
| 5 | Nullifiers/seeds bound to note | N/A | No shielded-pool code touched |
| 6 | Anchors vs real tree/roots | N/A | No anchors involved |
| 7 | Network binding compared | PASS (with F-1335-5 noted) | Address-type and feature gates are all read from the per-network `ConsensusParams`; the report mis-states the regtest cell, the code does not |
| 8 | Untrusted counts capped before allocation | N/A | No count-driven allocation in the three changes; NFT scan iterates existing DB entries |
| 9 | Crash consistency: record before broadcast | N/A | Wallet gate refuses before transaction creation; no broadcast path changed |
| 10 | Bounds at `INT64_MAX`/zero/property-0 | PASS | This is #1336's substance (F-1336-1/5/7) plus #1335's zero predicate; residual O-2 is unreachable from consensus callers |
| 11 | Exact script push encodings | N/A | No script construction changed |
| 12 | Mutation check: deleting a check must fail a test | PASS (static) | Deleting the #1339 gate fails the six tests at F-1339-4; deleting the #1336 scan/guards fails `nftdb_change_data_overlap_and_max_id` (F-1336-3), whose gap and `INT64_MAX` cases target exactly the old failure modes. Tests were read, not run (NOT TESTED) |
| A | Attack tests for funds/consensus-touching PRs | N/A to this job | This job changes no code and adds no tests; the subject PRs ship the negative-case tests cited in F-1339-4 and F-1336-3 (refusal at activation boundary minus one; gap-overwrite and `INT64_MAX` cases) |
| C | No audit claims | PASS | The report claims PASS verdicts from a named static review and states its environment limits; it makes no audit/red-team claim. This pack likewise states only what was read |

## 6. What remains unverified

1. **Test execution.** All cited unit tests were read at the cited lines
   but not compiled or run in this environment (NOT BUILT / NOT TESTED).
   Whether they pass on `main` is for CI on the stacked PR.
2. **Upstream PR metadata.** Merge dates, merger identity, upstream merge
   commit ids (`5f5c23140b`, `d99eb9244d`, `6e8d40640d`), and "upstream CI
   was green" come from the report's GitHub API reads and cannot be
   re-checked from this sandbox (no network; the merge-commit objects are
   not in this clone). What *is* locally corroborated: the upstream head
   commits `6866bb5cff` (#1339, patch-compared by range-diff),
   `ca9e6f4ddc` (#1336) and `29a773926c` (#1335) exist here, and the latter
   two are the landed commits themselves.
3. **Runtime behaviour of the Qt send dialog** with a QSB address
   (F-1339-10's refusal message) was traced statically through
   `AreAddressTypesAllowed`, not exercised in a running GUI.

## 7. Summary of marks

| PR | Report verdict | This pack |
|---|---|---|
| #1339 refuse unactivated address types | PASS | PASS upheld — 9 CONFIRMED, 1 WRONG in the report's favour (F-1339-6: `omni_sendrawtx` is gated, not bypassed) |
| #1336 NFT DB range/overflow | PASS | PASS upheld — 8 CONFIRMED; residual hardening note O-2, unreachable from consensus |
| #1335 fee-cache early return | PASS | PASS upheld — 4 CONFIRMED, 1 WRONG on a network detail (F-1335-5: regtest `FEES_FEATURE_BLOCK` is `NEVER_ACTIVATED_BLOCK`, not 0) |

No confirmed defect in the landed code. The two WRONG marks are errors
in the report's supporting text; neither undermines its verdicts, and
both should be corrected if the report is revised. This pack modifies no
`src/` code and fixes nothing, per the job's report-only scope.
