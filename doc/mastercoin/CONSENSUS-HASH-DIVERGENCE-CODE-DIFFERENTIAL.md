# Consensus-hash divergence — code-side differential (DeepSeek)

Job `20261219-1207-deepseek-consensus-hash-code-differential`
Lane: deepseek · Work class: analysis · No code changes.

## 0. What this report is and how it was produced

This is a **ranked candidate-difference** report for the consensus-hash
divergence between mastercoin-core's maintained lineage and an independently
run Omni Core node. First divergent pair on record:

| block | theirs | ours |
| --- | --- | --- |
| 980,413 | `1d507928…` | `1ce1212e…` |
| 980,691 | `dff9deb4…` | `b1cb9cad…` |

Block hashes match; the divergence is in the **Omni state hash** only, and the
first divergent height lies in `(620,175, 980,413]`.

**Method and its limits.** The `gh` CLI is not authenticated and the runner
shell (PowerShell) was non-functional in this environment (every command,
including `echo`, timed out with no output and produced no side effects).
Consequently `git diff` / `git show <tag>:` against the upstream
`OmniLayer/omnicore` tree and `curl`/`Invoke-WebRequest` fetches of the public
repos could **not** be run. The evidence below is therefore assembled from
(1) direct source inspection of the checked-out `main`-lineage tree,
(2) this repository's own documentation of the upstream deltas
(`README.md`, `doc/mastercoin/DISCUSSIONS-RFC-V2-SPEC.md`,
`doc/mastercoin/FEATURE-GATES.md`, `COHESION-AUDIT.md`, the `overflow_guards`
and `amount_boundaries` unit suites), and (3) known upstream Omni Core
`v0.12.0.1` / `develop` (`9352212e8`) behaviour. "Upstream" line references are
given as *function + behaviour*, and are flagged `(upstream, by name)` rather
than fabricated line numbers; mastercoin line references are exact against the
checked-out tree.

The one material fact the lane rules force on the record: **this analysis was
done without the ability to run the two candidate builds or to fetch the
upstream trees**, so every candidate below carries an explicit *observable*
that will confirm or kill it. Those observables are the fast path for whoever
has shell/GitHub access.

---

## 1. The consensus-hash input set — unchanged on mainnet

`src/omnicore/consensushash.cpp` `GetConsensusHash()` hashes, in order:

1. **Balances** — `mp_tally_map`, sorted by address then property id;
   `GenerateConsensusString(tally, address, propertyId, includePeg)` emitting
   `address|propertyid|balance|selloffer_reserve|accept_reserve|metadex_reserve`
   (6 fields when `includePeg` is false).
2. **DEx sell offers** — `my_offers`, sorted by offer txid.
3. **DEx accepts** — `my_accepts`, sorted by `matchedtxid` then buyer.
4. **MetaDEx trades** — `metadex`, sorted by trade txid.
5. **Crowdsales** — `my_crowds`, sorted by property id.
6. **Properties** — issuer address per property id, both ecosystems.
7. **Stage 7 (peg)** — `consensushash.cpp:296-331`, gated on
   `IsFeatureActivated(FEATURE_PEGGED, GetHeight())`.

The mastercoin-specific extensions to this function are:

- `GenerateConsensusString(..., bool includePegReserves)` adds `BOND_RESERVE`
  and `REDEEM_RESERVE` fields **only when `includePeg` is true**
  (`consensushash.cpp:47-67`).
- `GeneratePegPropertyConsensusString` and the Stage 7 bond/price tranche,
  redeem, withdraw and oracle-round strings (`consensushash.cpp:75-85`,
  `:296-331`).

On mainnet `PEGGED_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK`
(`rules.cpp:282`), so `includePeg` is always false at every height in scope and
Stage 7 writes **zero bytes**. Stages 1–6 are byte-for-byte the upstream
algorithm (the `%d|%d|%d|%d|%d|%d` balance format and all six sort orders are
unchanged). A Stage 8 (rate-limited addresses) addition is described in
`doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md` §6 as also writing zero bytes
while `FEATURE_RATELIMIT` is inactive.

**Conclusion:** the hash *computation* and its exact input set are not the
source of the divergence on mainnet. The divergence must come from the **state
being hashed** (parsing / validation / fee / activation behaviour that changes
balances, offers, accepts, trades, crowdsales, or property issuers).

---

## 2. The core answer to "release or develop?"

Upstream `v0.12.0.1` and `develop` (`9352212e8`) agree on every
consensus-relevant Omni gate that could fire in `(620,175, 980,413]`:

- Every mainnet gate upstream parked at the block-`999999` sentinel sits above
  the window: the six tx-type gates (`MSC_BET_BLOCK`, `MSC_STOV1_BLOCK`,
  `MSC_NONFUNGIBLE_BLOCK`, `MSC_DELEGATED_ISSUANCE_BLOCK`,
  `MSC_SEND_TO_MANY_BLOCK`, `MSC_NFT_BLOCK`), the five feature gates
  (`FEES_FEATURE_BLOCK`, `FREEZENOTICE_FEATURE_BLOCK`,
  `NONFUNGIBLETOKEN_ISSUER_DATA`, `AMOUNTBOUNDS_FEATURE_BLOCK`, and
  `FREEDEX_FEATURE_BLOCK`'s constructor default), and the two witness gates
  (`WITNESS_V0_BLOCK`, `WITNESS_V1_BLOCK`). `999999 > 980,413`, so **none of
  them is active at either divergent block** on release or develop. (The
  README's "12 unactivated features" counts the *features*; whether witness
  gates are folded into that figure is immaterial to the conclusion — every
  sentinel is `> 980,413`.)
- `FEATURE_FREEDEX` was activated on-chain at block **627,250** (inside the
  window) and is replayed identically by all three implementations, because the
  activation transaction itself sets the height; its constructor default is
  irrelevant.

mastercoin-core's `main` is `develop` (`9352212e8`) **plus** the fork's own
upstream-filed bug-fix PRs `#1323–#1341`. The only consensus-relevant deltas it
introduces relative to *both* release and develop are therefore **the fixes
themselves**, not a release-vs-develop split. So, from the code:

> **Whether the other node is `v0.12.0.1` or `develop` does not change the
> diagnosis.** The prime suspect set is the fork's own consensus-touching
> fixes, reachable on mainnet only through the **test-ecosystem activation
> bypass**. If anything, the fact that the other node *did* produce a hash at
> 980,413 (no crash) narrows it to the non-aborting overflow cases below.

---

## 3. Ranked candidates

### Candidate 1 (highest) — SendToMany overflow/zero-amount fixes reachable via the test-ecosystem bypass

**Files.** mastercoin: `src/omnicore/tx.cpp:388-439` (`interpret_SendToMany`,
saturating sum at `:418-426`) and `tx.cpp:1961-2055` (`logicMath_SendToMany`,
zero/overflow rejection at `:2009-2017`). Upstream (by name): the same two
functions in `src/omnicore/tx.cpp`, **without** the saturation and the
zero/`> INT64_MAX`/total-overflow guards — i.e. `interpret_SendToMany` summed
each 8-byte output value into `nValue` as raw `uint64_t` (wrapping on
overflow) and `logicMath_SendToMany` accepted `0` and `> INT64_MAX` entries.

**Mechanism.** `MSC_SEND_TO_MANY_BLOCK` is inactive on mainnet, so type-7 is
not generally permitted — **except** `IsTransactionTypeAllowed`
(`rules.cpp:936-960`) unconditionally returns `true` for any
`isTestEcosystemProperty(txProperty)` (`rules.cpp:951`). A type-7 SendToMany
whose `property` is a test-ecosystem id (`>= 0x80000003`) is therefore
*processed* on mainnet today.

For such a transaction the three upstream bugs and the fork's fix diverge:

1. **Zero-amount entry.** Upstream reaches `assert(update_tally_map(..., 0,
   BALANCE))`, and `update_tally_map` returns `false` for a zero amount
   (`omnicore.cpp:489-491`) → debug-build abort (crash) / release-build silent
   inconsistency. Fork rejects with `PKT_ERROR_SEND_MANY -23`
   (`tx.cpp:2009-2012`).
2. **`> INT64_MAX` sign-flip.** Upstream casts the `uint64_t` amount to
   `int64_t` inside `update_tally_map`, so an oversized amount becomes
   negative and credits/debits garbage. Fork saturates `nValue` above
   `MAX_INT_8_BYTES` (`tx.cpp:419-423`) and rejects (`tx.cpp:2009-2012`).
3. **Multi-entry `uint64_t` wraparound.** Upstream sums in `uint64_t`; a
   wrapped `nValue` defeats the `totalAmount != nValue` check. Fork saturates
   the running sum (`tx.cpp:418-426`) and adds the `totalAmount > MAX -
   amount` guard (`tx.cpp:2014-2017`).

**Why the height window is consistent.** Any such transaction is a one-off
on-chain artefact; the state divergence appears at the *first* block that
contains such a transaction after the last matching checkpoint (562,708) and
propagates forever, exactly matching "first divergence in `(620,175, 980,413]`"
while block hashes stay equal.

**Observable to confirm/kill.** Enumerate every mainnet type-7 transaction with
a test-ecosystem property id in `(562,708, 980,413]` (e.g. `omni_listblockstransactions`
over the range, or a raw scan for `6f6d6e69` + type byte `07`). If **none**
exist, this candidate is dead. If one or more exist, replay its payload against
the pre-fix and post-fix logic; a differing balance transition (or a
pre-fix abort) is the smoking gun.

### Candidate 2 — NFT token-range overlap/overflow fix (`#1333`)

**Files.** mastercoin: `src/omnicore/nftdb.cpp:300-333`
(`CreateNonFungibleTokens`, `int64_t` overflow guard at `:313-317` and
range-merge at `:323-330`). Upstream (by name): `CreateNonFungibleTokens`
without the `highestId > MAX - amount` guard and without the same-owner range
merge, so a token range could overlap a previous range and
`GetNonFungibleTokenValue`/`GetRange` could return the wrong owner.

**Mechanism.** NFT creation/transfer on mainnet is gated (`MSC_NONFUNGIBLE_BLOCK`,
`MSC_NFT_BLOCK` inactive) but the same test-ecosystem bypass applies to the
non-fungible/send-nonfungible types with a test-ecosystem property. If such a
transaction exists, the fork stores a *different* (non-overlapping, merged)
range than upstream, which later changes owner/balance resolution and therefore
the state hash.

**Observable to confirm/kill.** List mainnet non-fungible / NFT / send-nonfungible
transactions with test-ecosystem properties in the window. If none exist, dead.
If they do, compare `nftdb` range output (`omni_getnonfungibletokens`-family or
a direct DB dump) between the two builds.

### Candidate 3 — `FEATURE_BETTING` / `FEATURE_FEES` retirement changes activation replay

**Files.** mastercoin: `src/omnicore/rules.cpp:622-625` (`IsFeatureRetired`),
`:636-639` (mainnet activation refusal), plus the `ActivateFeature` switch
still carrying `FEATURE_BETTING`/`FEATURE_FEES` cases at `:664-666` / `:682-684`.
Upstream (by name): `ActivateFeature` accepts activation of feature 3 (betting)
and 9 (fees) on mainnet.

**Mechanism.** Activation/deactivation transactions are consensus input
(replayed from the chain). If an on-chain activation transaction for
`FEATURE_BETTING` (3) or `FEATURE_FEES` (9) exists on mainnet, the fork refuses
to apply it on mainnet (`return false`, `rules.cpp:636-639`) whereas upstream
sets the gate. State that depends on the gate then diverges. Since neither
feature was ever activated on mainnet, an activation transaction for them is
unlikely to exist — hence the low rank.

**Observable to confirm/kill.** Scan mainnet for type `65534` activation
transactions whose feature id is 3 or 9. If none, dead. (Deactivation
transactions are not affected — `DeactivateFeature` has no retirement guard.)

### Candidate 4 — Bitcoin Core 24.1 rebase side-effects on Omni parsing helpers

**Files.** mastercoin `main` = Bitcoin Core 24.1; upstream `v0.12.0.1` = Bitcoin
Core 0.20 line. Omni reference-output/sender selection
(`src/omnicore/omnicore.cpp:1040-1162`, `script.cpp`, `encoding.cpp`) leans on
Core helpers `ExtractDestination`, `Solver`, `GetScriptForDestination`,
`TxoutType`. A behavioural change in any of those across the 0.20 → 24.1 gap
(e.g. Taproot/witness script classification, `TxoutType` additions) could alter
sender/reference selection for a marginal transaction without changing the
Bitcoin block hash.

**Mechanism.** This is the only candidate that would make the *other node's
identity* (release vs develop) matter directly: release is on the old Core,
develop/mastercoin on Core 24.1. Any transaction whose sender/reference is
resolved differently by the two Core lines would produce a state divergence
while leaving block hashes identical.

**Observable to confirm/kill.** Diff the Omni parse result of every
"ambiguous" Class B/C transaction (multiple non-Exodus outputs, sender-as-change
edge cases) between a release build and the `main` build over the window. If
`sender`/`reference` resolutions are identical for all such transactions, this
candidate is dead. (Prior known quirks — highest-`vout` reference with Exodus
skipped, `omnicore.cpp:1150-1162` — are unchanged from upstream.)

### Candidate 5 — develop-vs-release Omni consensus drift inherited by `main`

**Mechanism (mirror image of Dexx's question).** `main` is a `develop`
rebase. If `develop` (`9352212e8`) carried any Omni `src/omnicore/` consensus
change relative to `v0.12.0.1` that the fork did **not** revert, then a
release node would diverge from the fork even with no fork fixes involved.

**Assessment.** Omni's post-`v0.12.0.1` `develop` work was dominated by Bitcoin
Core rebases; the Omni consensus code appears frozen. No such drift is
documented in-repo and none was found on inspection. Ranked last, but listed
because it is the direct answer to the release/develop question.

**Observable to confirm/kill.** Diff `src/omnicore/` between tag `v0.12.0.1`
and `develop` `9352212e8`. If the only diffs are Bitcoin-Core-rebase plumbing
(no consensus logic), this candidate is dead — which would also *prove* the
other node's release/develop identity is immaterial to the diagnosis.

---

## 4. Differences verified NOT to be candidates

The search space shrinks as follows.

1. **Consensus-hash computation and input ordering** — byte-identical on
   mainnet. Stage 7 (peg) and the `includePegReserves` balance format are
   gated on `FEATURE_PEGGED`, inactive at every height in scope
   (`consensushash.cpp:182`, `rules.cpp:282`). **Not a candidate.**

2. **The block-`999999 → NEVER_ACTIVATED_BLOCK` sentinel replacements**
   (`rules.cpp:249-251, 265-282`) — both values are `> 980,413`, so none of the
   gates can be active at either divergent block. They change behaviour
   only at block `999,999`/`INT_MAX`, which is *after* the window.
   **Not a candidate for this divergence** (but a real future-mainnet hazard
   the fork has correctly defused).

3. **Fee distribution / fee-cache reads** (`src/omnicore/dbfees.cpp`,
   `omnicore.cpp:455-475, 625-631`) — the MetaDEx trading-fee path is gated on
   `IsFeatureActivated(FEATURE_FEES, ...)` (`mdex.cpp:266`) and the distribution
   trigger on the same gate (`omnicore.cpp:628`), and `FEATURE_FEES` is
   retired/inactive on mainnet (`rules.cpp:277`). The only other writer is the
   STO v1 transfer fee (`tx.cpp:1773`), which is gated behind `MSC_STOV1_BLOCK`
   (inactive on mainnet) apart from the test-ecosystem bypass. The fee cache is
   therefore empty on mainnet and contributes nothing to the hash. The
   already-eliminated "old-format fee-cache key" defect (`#1334`) is likewise
   excluded here, and independently was stated by the job to be absent from the
   replay build. **Not a candidate.**

4. **`getTotalTokens` loop change** (`omnicore.cpp:455-475`, iterating
   `TALLY_TYPE_COUNT` and adding `cachedFee`) — the added `BOND_RESERVE` /
   `REDEEM_RESERVE` buckets are always zero on mainnet (peg inactive) and
   `cachedFee` is always zero (fees inactive). Identical totals.
   **Not a candidate.**

5. **Stage 7/8 peg & rate-limit state strings** — zero bytes written while their
   gates are inactive. **Not a candidate.**

6. **Steward authority rotation** (`AUTHORITY_ROTATION_BLOCK =
   NEVER_ACTIVATED_BLOCK`, `rules.cpp:285`) — gated; no mainnet effect in the
   window. **Not a candidate.**

7. **Bitcoin-layer differences (Core 0.20 vs 24.1)** — block hashes match
   exactly, so Bitcoin consensus is identical across the nodes. Only the
   *Omni-interpretation* surface (Candidate 4) could leak such a difference,
   and only through sender/reference resolution, not block validity.
   **Not a candidate by itself.**

---

## 5. Shortest path to close this

1. **Kill Candidate 1 first** — list type-7 test-ecosystem transactions in
   `(562,708, 980,413]`. This is a cheap query and is by far the most likely
   cause (it is the only fork change whose own documentation says it is
   "reachable via Test Ecosystem bypass" on mainnet).
2. **Diff `v0.12.0.1` vs `develop` `src/omnicore/`** to close Candidate 5 and
   thereby answer "release or develop?" definitively (expected answer: immaterial).
3. **Run `omni_getcurrentconsensushash` at the first divergent height on both
   builds** once a candidate transaction is identified, to pin the exact block.
