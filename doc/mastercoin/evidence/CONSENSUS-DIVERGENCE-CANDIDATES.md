# Consensus-divergence candidates — evidence for the block-980,413 split

Evidence only. No consensus code changes. Companion to
[CONSENSUS-HASH-DIVERGENCE-CODE-DIFFERENTIAL.md](/doc/mastercoin/CONSENSUS-HASH-DIVERGENCE-CODE-DIFFERENTIAL.md)
(PR #525, DeepSeek lane), which ranked the candidates but could not run
`git diff` or fetch the upstream trees. This document runs the two
checks that report named as its shortest path to close:

1. **Item 1** — the actual `src/omnicore/` diff between upstream
   `v0.12.0.1` and upstream `develop` (`9352212e8`), per file, judged
   against the window `(562708, 980413]`.
2. **Item 2** — Candidate 1 (SendToMany test-ecosystem bypass):
   code verification on all three builds, plus the on-chain
   enumeration, delivered ready-to-run.

**Method.** Both upstream endpoints are present as objects in this
repository's own history (tag `v0.12.0.1` = `7d5a48f4bf`, `develop`
tip `9352212e81`), so the diff below is the real upstream diff, not a
reconstruction. Commands used throughout:

```sh
git diff --name-status v0.12.0.1 9352212e8 -- src/omnicore/   # 95 files
git diff v0.12.0.1 9352212e8 -- src/omnicore/<file>
git show v0.12.0.1:src/omnicore/rules.cpp   # gate constants, release
git show 9352212e8:src/omnicore/rules.cpp   # gate constants, develop
```

No builds were compiled and no node was run for this document; every
"equivalent" verdict below is a code-reading verdict, and §1.4 states
plainly what that does and does not prove. The Mac replay node was not
touched in any way.

---

## 1. Item 1 — release vs develop: the actual diff

### 1.1 The gate claim: proven

DeepSeek's load-bearing claim was that every Omni gate that could fire
in the window sits at the block-`999999` sentinel on both builds. The
diff confirms this exactly. In `src/omnicore/rules.cpp`, the mainnet
constructor assigns identical values at both endpoints:

| Gate | `v0.12.0.1` | `develop 9352212e8` | In window? |
| --- | --- | --- | --- |
| `MSC_BET_BLOCK`, `MSC_STOV1_BLOCK` | 999999 | 999999 | No |
| `MSC_NONFUNGIBLE_BLOCK`, `MSC_NFT_BLOCK` | 999999 | 999999 | No |
| `MSC_DELEGATED_ISSUANCE_BLOCK` | 999999 | 999999 | No |
| `MSC_SEND_TO_MANY_BLOCK` | 999999 | 999999 | No |
| `FEES_FEATURE_BLOCK`, `FREEZENOTICE_FEATURE_BLOCK` | 999999 | 999999 | No |
| `FREEDEX_FEATURE_BLOCK`, `NONFUNGIBLETOKEN_ISSUER_DATA` | 999999 | 999999 | No |
| `MAX_ACTIVATION_BLOCKS` | 12288 | 12288 | No (notice-window length, not a gate height) |
| `WITNESS_V0_BLOCK`, `WITNESS_V1_BLOCK` | *(field absent)* | 999999 | No (see below) |

Every activation sentinel in the table (all rows except
`MAX_ACTIVATION_BLOCKS`) is `999999 > 980413`, so no gated transaction
type or feature can activate at either divergent block on either
build. `MAX_ACTIVATION_BLOCKS` is 12288 at both endpoints on mainnet
(`CMainConsensusParams` in `src/omnicore/rules.cpp`: v0.12.0.1 line
238, develop `9352212e8` line 234; the 999999 value is the testnet
constructor), and it is a notice-window length — `ActivateFeature`
rejects `activationBlock > transactionBlock + MAX_ACTIVATION_BLOCKS`
(`rules.cpp:506` at both endpoints) — not an activation height, so
the `> 980413` sentinel argument does not apply to it. Its value is
identical at both endpoints, so the identical-decisions conclusion
is unaffected (QA pack #565, D2 corrected here).
`FEATURE_FREEDEX` (activated on-chain inside the window) is set by the
activation transaction itself at both endpoints — `ActivateFeature`
differs only in a `DoWarning({alertText, alertText})` API adaptation —
so its constructor default never decides anything.

The witness rows need one sentence of care. Release has no
`WITNESS_*_BLOCK` fields at all: its `IsAllowedInputType` /
`IsAllowedOutputType` switch handles only `TX_PUBKEYHASH` /
`TX_SCRIPTHASH` (plus `TX_MULTISIG` / `TX_NULL_DATA` for outputs) and
falls through to `return false` for every witness type. Develop adds
explicit witness cases returning `WITNESS_V*_BLOCK <= nBlock`, i.e.
`false` at every height in the window. Different code, same decision
at every height in `(562708, 980413]`.

This repository's fork replaces `999999` with `NEVER_ACTIVATED_BLOCK`
(`src/omnicore/rules.cpp:250-282` on `main`), which is also above the
window, so the fork makes the same gate decisions as both upstreams at
every height in scope.

### 1.2 The whole-tree claim: refuted in its strong form

DeepSeek's further claim — that the distinction is therefore
immaterial — does not survive the actual diff in its strong form. The
diff is not plumbing-only:

```text
95 files changed, 6410 insertions(+), 4598 deletions(-)   (src/omnicore/)
```

That includes consensus-path logic: witness handling in
`script.cpp` / `parsing.cpp`, witness receivers in `tx.cpp`
Freeze/Unfreeze, a rewritten issuer-history lookup in `dbspinfo.cpp`,
a large `nftdb.cpp` rework, and restructured persistence in
`dbtxlist.cpp` / `persistence.cpp`. The correct statement is narrower:
**every differing consensus path is either gated off in the window,
provably decision-equivalent, or confined to non-hash state — with two
conditional exceptions (§1.3, rows marked †).** Release-vs-develop is
immaterial for the gate question, and almost certainly immaterial for
this divergence, but "the Omni consensus code is frozen between
release and develop" is false as written.

### 1.3 Every differing file in the consensus-relevant set

"Consensus-relevant" means the file can feed `GetConsensusHash()`
inputs (balances, DEx offers/accepts, MetaDEx trades, crowdsales,
property issuers) or decide whether/how a transaction mutates them.
Wallet construction, RPC display, tests, and docs are excluded and
listed in §1.4. Verdicts judge effect on parsed state at heights in
`(562708, 980413]` only.

| File | Release→develop change | Can it affect parsed state in the window? |
| --- | --- | --- |
| `rules.cpp`, `rules.h` | Gate fields added for witness; no mainnet gate value changes (§1.1) | No — identical gate decisions |
| `tx.cpp`, `tx.h` | Freeze/Unfreeze gain bech32 (49-byte) receivers, gated at `WITNESS_*_BLOCK`; `pindex`/`blockHash` plumbing; `updateSP(..., block)` call sites | No — witness receivers rejected on both (develop by gate, release by empty `HashToAddress`); SendToMany untouched (see §2) |
| `omnicore.cpp`, `omnicore.h` | Coins-cache rework (`FillTxInputCache`/`GetCoin`), marker-cache removal, Exodus-purchase path moved | No — `GetEncodingClass` logic unchanged; Exodus purchases ended at block 255365, far below the window |
| `consensushash.cpp` | `ShouldConsensusHashBlock` caching; `UintToArith256` sort keys | No — same strings, same sort order; display gating only |
| `tally.cpp` | `int64_t&` alias replaces copy-and-assign in `updateMoney` | No — line-for-line equivalent |
| `mdex.cpp`, `mdex.h` | `recordMatchedTrade` signature slimmed; unused `getBlockTime` removed | No — trade matching arithmetic untouched |
| `sp.cpp`, `sp.h` | Map `find` replaces linear scans; `updateSP(..., block)` | No — same results, proven by inspection of both loops |
| `dbspinfo.cpp`, `dbspinfo.h` † | `getIssuer`/`getDelegate` rewritten as `upper_bound` predecessor; `putSP`/`updateSP` take `block`; on-disk layout reworked | No for hash inputs — the predecessor lookup returns the same issuer as the release scan (last entry with `entryBlock <= block` in both); residual risk is DB-format/reparse behaviour, not forward parsing |
| `dbfees.cpp`, `dbfees.h` | Fee-cache/history restructure | No — all writers gated on inactive `FEATURE_FEES` / `MSC_STOV1_BLOCK` |
| `dbtxlist.cpp`, `dbtransaction.cpp`, `dbstolist.cpp`, `dbtradelist.cpp`, `dbbase.cpp`/`.h`, `dbaddress.cpp`/`.h` (new) | Persistence/index rework; `exists` → `existsMPTX` | No direct hash input — these record/list state; they do not decide balances, offers, or issuers during forward parsing |
| `nftdb.cpp`, `nftdb.h` † | Range storage/lookup reworked (280 lines) | **Conditional** — NFT types are gated at 999999 on both, so no effect unless a test-ecosystem NFT transaction exists in the window (DeepSeek Candidate 2); this is a genuine release↔develop logic difference behind that gate |
| `script.cpp`, `script.h` † | `GetScriptPushes` extracts witness programs; Omni bech32 encode/decode added; `TxoutType` enum migration | **Conditional, gated off** — witness inputs/outputs are rejected at `999999` on develop and by fall-through on release, so no window effect; the code paths themselves do differ |
| `parsing.cpp`, `parsing.h` | `HashToAddress` gains a witness-v0 case | No — its `tx.cpp` callers check the witness gate first and reject in the window on both builds |
| `activation.cpp`, `notifications.cpp`, `pending.cpp` | Alert/`DoWarning` API adaptation | No — activation decisions unchanged (§1.1) |
| `persistence.cpp`, `persistence.h` | State-file prune/restore rework | No for forward parsing — affects restart/reparse only |
| `coinscache.*`, `mempool.*`, `misc.*`, `validationinterface.*` (new) | Bitcoin Core rebase plumbing (chainstate/mempool glue) | No Omni state logic |
| `convert.*`, `createpayload.cpp`, `createtx.h`, `encoding.h`, `dex.h`, `errors.h`, `uint256_extensions.h`, `seedblocks.cpp`, `utilsbitcoin.*`, `log.*` | Amount/script helpers, payload construction (wallet-side), constants, logging | No — none of these decide parsed state for a mined block |

Files differing but **not** consensus-relevant (excluded above):
`rpc.cpp/.h`, `rpcpayload.cpp`, `rpcrawtx.cpp`, `rpcrequirements.cpp`,
`rpctx.cpp`, `rpctxobject.*`, `rpcvalues.*` (RPC display/creation),
`walletcache.*` (deleted), `walletfetchtxs.*`, `wallettxbuilder.*`,
`walletutils.*` (wallet), `version.cpp`, `doc/configuration.md`, and
all of `test/` (`create_tx_tests`, `encoding_b_tests`,
`funded_send_tests`, `iterator_tests`, `lock_tests`, `nftdb_tests`,
`output_restriction_tests`, `parsing_*_tests`, `script_*_tests`,
`sender_*_tests`, `test_fees.sh`).

### 1.4 What this proves, and the answer to Dexx's question

**Proven by the diff:** both upstream builds make identical gate
decisions at every height in the window; the hash algorithm and its
input ordering are unchanged; the fork's own gate values match both.

**Not proven:** byte-level state equivalence of the two builds across
the window. Two restructures (`dbspinfo`, `nftdb`) and the witness
surface in `script.cpp` are real logic differences that this document
shows are gated off or lookup-equivalent by reading, not by running
both builds over the window. A full proof would replay
`(562708, 980413]` on both builds and compare
`omni_getcurrentconsensushash` — which is exactly the replay the
divergence investigation already has running elsewhere.

**Answer to "which build produced Adam's hashes?"** — the divergence
itself cannot say. Because release and develop agree on every gate
and (per §1.3) on every ungated state transition in the window, a
release node and a develop node produce the same consensus hashes
throughout the window unless a †-row condition occurs on-chain. His
hash at 980,413 therefore carries no signal about which build he ran;
only his reported version string (or binary) answers Dexx's question.
What the diff does establish is that the fork-vs-upstream deltas —
not a release-vs-develop split — remain the prime suspect set, which
is Item 2. Since this revision, the #582 chain scan
(`doc/mastercoin/CONSENSUS-SCAN-B1B2.md` on its branch) has ruled
out the two witness-adjacent mechanisms that diff suggested: B1
(Tx 185/186 exact-size restriction) and B2 (17-20-key bare
multisig) are both DEAD in `(562708, 980413]` — 17 in-window
185/186 transactions are all unaffected 37-byte Class C packets,
and zero in-window Exodus transactions carry the marker. They
remain latent splits, not the observed divergence.

---

## 2. Item 2 — Candidate 1: SendToMany test-ecosystem bypass

### 2.1 The bypass is real, on all three builds, today

`MSC_TYPE_SEND_TO_MANY` is type **7** (`src/omnicore/omnicore.h:59`).
Its gate, `MSC_SEND_TO_MANY_BLOCK`, is inactive on mainnet on every
build (999999 upstream, `NEVER_ACTIVATED_BLOCK` on the fork). But
`IsTransactionTypeAllowed` returns `true` before ever consulting the
gate when the property is a test-ecosystem id:

```cpp
// transactions are not restricted in the test ecosystem
if (isTestEcosystemProperty(txProperty)) {
    return true;
}
```

That snippet is byte-identical in `v0.12.0.1`, in `develop 9352212e8`,
and on this fork's `main` (`src/omnicore/rules.cpp`). And
`isTestEcosystemProperty` (`src/omnicore/omnicore.cpp:328`) is true
for property 2 (TMSC) and every id `>= TEST_ECO_PROPERTY_1`
(`0x80000003`, `src/omnicore/omnicore.h:35`). So a type-7 transaction
naming a test-ecosystem property **is processed on mainnet** by
release, develop, and the fork alike. DeepSeek's mechanism checks out
in the code exactly as described.

### 2.2 Where the fork diverges from both upstreams

Upstream `interpret_SendToMany` (both endpoints — the release→develop
diff does not touch these functions at all) sums the per-recipient
8-byte values into `nValue` as raw `uint64_t`, wrapping on overflow
(`nValue += valueN;` at v0.12.0.1 `src/omnicore/tx.cpp:400`, identical
at develop `9352212e8`). Upstream `logicMath_SendToMany` has the
total-value check but no per-entry amount checks and no running-total
overflow check. Specifically:

| Guard | Fork location (`main`) | Upstream v0.12.0.1 / develop `9352212e8` |
| --- | --- | --- |
| Saturating sum, no `uint64_t` wraparound | `src/omnicore/tx.cpp:419-426` | absent: `nValue += valueN;` wraps |
| Total `nValue` zero / `> MAX_INT_8_BYTES` rejected (`-23`) | `src/omnicore/tx.cpp:1978-1981` | **present**: `if (nValue <= 0 \|\| MAX_INT_8_BYTES < nValue)` at v0.12.0.1 `tx.cpp:1619-1622` and develop `tx.cpp:1661-1664`, identical to the fork (QA pack #565, D1 corrected here — earlier revision wrongly marked this row absent) |
| Per-entry zero / `> INT64_MAX` and running-total overflow rejected (`-23`) | `src/omnicore/tx.cpp:2009-2017` | absent: loop goes straight from destination check to `totalAmount += amount` |

The fork therefore adds two guards (saturating sum + per-entry /
running-total checks), not three — the total-value check is shared
with both upstreams. `nValue` is `uint64_t` on all three builds
(`src/omnicore/tx.h:88`), so upstream's `nValue <= 0` means
`nValue == 0` after wraparound; `MAX_INT_8_BYTES` is
`9223372036854775807` (`src/omnicore/omnicore.h:42`).

Because the total check exists upstream, only two payload shapes
actually diverge (QA pack #565, D1 case table). With a funded sender
and valid output destinations:

| Payload shape | Upstream (both) | Fork | Diverges? |
| --- | --- | --- | --- |
| Single entry `> INT64_MAX`, sum not wrapped past 2^64 | Rejects `-23` (total check) | Rejects `-23` | No |
| All entries zero / total 0 | Rejects `-23` (total check) | Rejects `-23` | No |
| Sum in `(INT64_MAX, 2^64)`, no wrap | Rejects `-23` (total check) | Rejects `-23` (saturated total) | No |
| Sum wraps mod 2^64 to 0 or `> INT64_MAX` | Rejects `-23` (total check on wrapped value) | Rejects `-23` | No |
| A zero entry mixed with positive entries, total in `[1, INT64_MAX]` | Passes validation; credits positive entries (zero entry reaches `assert(update_tally_map(...))`; `update_tally_map` returns `false` for amount 0 at `src/omnicore/omnicore.cpp:487-492`, so a debug/assert build aborts mid-move) | Rejects whole tx `-23` before moving tokens | Yes |
| Sum wraps mod 2^64 to `w` in `[1, INT64_MAX]`, `w` ≤ sender balance | Passes validation (`totalAmount` wraps to the same `w`, so `totalAmount != nValue` passes); per-entry moves convert `uint64_t` amounts to `int64_t` in `update_tally_map` | Rejects `-23` (saturated total / running-total overflow) | Yes |

So the candidate is narrowed to the last two rows: one on-chain
type-7 test-ecosystem transaction in the window with a zero entry
mixed with positives (total in range), or with a multi-entry sum
wrapping mod 2^64 to a small positive `w`, produces different
outcomes — upstream applies (or aborts on) it while the fork rejects
outright. Either way the balances — consensus-hash stage 1 — differ
permanently from that block on, with identical block hashes. A hit
whose shape is one of the first four rows proves nothing; every hit
must be classified against this table (see §2.3).

Note on upstream timing (#574). The fork's production fix landed
first as `3403aa2906` ("omnicore: unconditionally validate SendToMany
per-entry amounts and prevent wraparound", 2026-12-12, ancestor of
`main`); upstream's identical fix, OmniLayer/omnicore#1340, merged
2026-12-18 (merge commit `3d216fd`) and was ported as a test here in
#574 (merged), whose byte-compare confirms the saturation block and
the per-entry/total checks are identical. So the saturating /
per-entry guards are fork-only relative to the pinned historical
endpoints (`v0.12.0.1`, `9352212e8` — both pre-#1340), and shared
with current upstream post-#1340. The divergence window long predates
both fixes, so the mechanism in the table is stated against pre-#1340
upstream behavior, which is what an Adam chain that split in the
window could have exercised. What remains is whether such a
transaction exists.

### 2.3 The enumeration: not run — no indexed source reachable

**Plainly: the enumeration was not run.** From this sandbox there is
no reachable indexed source: no `omnicored`/`mastercoind` binary on
the machine, no synced datadir, no network route to a public index,
and WSL is unavailable in this environment. The Mac replay node was
not touched, per instructions. Anyone with a synced mainnet
`omnicored` can close this in one run.

The exact query, per block `h` in `(562708, 980413]`: list the
block's Omni transactions (`omni_listblockstransactions h`), fetch
each (`omni_gettransaction <txid>`), and keep those with
`type_int == 7` and `propertyid >= 2147483651` (`0x80000003`) or
`propertyid == 2`. That logic, plus a bitcoin-cli-only raw mode that
scans Class-C OP_RETURN payloads for the `6f6d6e69` marker and type
bytes `0007` (for nodes without Omni RPC handy), is delivered as
[enumerate_sendtomany_testeco.py](/contrib/mastercoin/tools/enumerate_sendtomany_testeco.py):

```sh
python3 contrib/mastercoin/tools/enumerate_sendtomany_testeco.py \
    --cli ./omnicore-cli --start 562709 --end 980413
# or, against bitcoin-cli only:
python3 contrib/mastercoin/tools/enumerate_sendtomany_testeco.py \
    --cli ./bitcoin-cli --raw --start 562709 --end 980413
```

The script's payload parser and test-ecosystem predicate were
smoke-tested locally against a synthetic Class-C payload (it
recovers type 7 / property `0x80000003` correctly); it has not been
run against a live chain. Reading the result — the empty verdict
differs by mode (QA pack #565, D3 corrected here; raw mode scans
only Class-C OP_RETURN payloads, so a raw-mode empty result does not
see Class A/B encodings and does not kill the candidate):

- **Empty RPC-mode result → Candidate 1 is dead.** No type-7
  test-ecosystem transaction exists in the window (RPC mode is a
  complete enumeration over node-recognised Omni transactions,
  including `type_int == 7` found via `omni_listblockstransactions`
  / `omni_gettransaction`), and the fork's SendToMany guards never
  fired on mainnet. Move to Candidate 2 (same enumeration, NFT
  types) and Candidate 4.
- **Empty raw-mode result → inconclusive for Candidate 1.** Raw
  mode sees only Class-C OP_RETURN payloads; a Class A/B type-7
  payload is invisible to it. Run RPC mode (or a raw scan extended
  to Class A/B) before closing the candidate.
- **Any hit → replay that transaction's payload** through upstream
  and fork `logicMath_SendToMany` and classify it against the §2.2
  case table (only the last two rows diverge; a first-four-row
  hit proves nothing). A differing balance transition (or an
  upstream abort) at that block, with matching hashes before it,
  closes the investigation. The script does not classify hits by
  amount shape — that classification belongs in the replay step.

### 2.4 Residual note

The same bypass-plus-guard pattern is what makes Candidate 2 (NFT
range rework, §1.3 †) live as a release↔develop question as well:
upstream changed `nftdb` between release and develop, and the fork
changed it again. The SendToMany enumeration script's raw mode can
be adapted to NFT types with a one-line type filter change, but that
is Candidate 2's job, not this one, and it has not been run either.

---

## 3. Summary

| Question | Answer | Basis |
| --- | --- | --- |
| Do release and develop differ on any gate in the window? | No — proven | Gate constants identical at both endpoints (with `MAX_ACTIVATION_BLOCKS` = 12288 at both, §1.1) |
| Is release-vs-develop wholly immaterial? | Almost — strong form refuted | 95-file diff with real logic changes, all gated/equivalent in the window except two conditional † rows (§1.3) |
| Which build did Adam run? | Unknowable from his hashes | Identical gate/state decisions in the window (§1.4) |
| Are B1 (Tx 185/186 pkt_size) / B2 (17-20-key multisig) the cause? | No — both DEAD in the window | #582 chain scan (`doc/mastercoin/CONSENSUS-SCAN-B1B2.md`): 17 in-window 185/186 all 37-byte Class C, 0 affected; 0 B2 markers. Witness sizing remains a latent split, not this divergence |
| Does the SendToMany bypass exist today? | Yes, on all three builds | Byte-identical `isTestEcosystemProperty` early-return (§2.1) |
| Does the fork diverge from pre-#1340 upstream on such a tx? | Yes, narrowed to 2 shapes | Saturating + per-entry guards at `tx.cpp:419-426`, `:2009-2017` absent at the historical endpoints; total check at `:1978-1981` is shared (§2.2). Post-#1340 upstream (#574 port, merged) matches the fork |
| Does such a (diverging-shape) tx exist in `(562708, 980413]`? | **Unknown — not run** | No reachable indexed source; RPC-mode scan (only mode that can kill the candidate) + raw Class-C scan delivered (§2.3, D3) |
