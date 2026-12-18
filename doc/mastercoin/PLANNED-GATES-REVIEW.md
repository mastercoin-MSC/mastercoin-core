# Planned feature gates — decide-or-retire review

- **Date:** 18 Dec 2026
- **Repository:** `mastercoin-MSC/mastercoin-core`, base `main` at `606f88d2ed`
- **Lane:** DeepSeek pilot (`deepseek/planned-gates-decide-or-retire`), work class: analysis
- **Scope:** the 11 feature-ID gates named in job `20261218-1747-deepseek-planned-gates-decide-or-retire`
- **Nature:** analysis only. No gate, code, or registry state is changed by this document; the
  decisions remain with the maintainer.

## 1. Summary table

State legend: **Built** = code merged and parked; **Partially built** = spec in tree plus some
merged codecs/tooling, C++ consensus implementation not merged; **Spec-only** = design only.
Recommendations: **KEEP PLANNED** (with a concrete decision trigger), **RETIRE** (with the
requirements to retire), **ESCALATE** (a maintainer decision that blocks progress).

| Gate (ID) | State | Mainnet / Testnet / Regtest | Key dependency / interaction | Recommendation |
|---|---|---|---|---|
| `FEATURE_STOV1` (10) | Built | NEVER / 0 / NEVER | Generic activation authority; v1 fee uses fee-cache distribution while `FEATURE_FEES` is retired | **ESCALATE** — decide the v1 STO fee destination and whether STOV1 is in the next dated activation package |
| `FEATURE_FREEZENOTICE` (14) | Built | NEVER / 0 / NEVER | Managed-property freezing (live); pegged properties cannot enable freezing | **RETIRE** — no demand or design record; if a Phase 5 issuer needs a notice period, reopen as a new gate |
| `FEATURE_NONFUNGIBLE` (16) | Built | NEVER / 0 / 0 | `FEATURE_NONFUNGIBLE_ISSUER` (18), `FEATURE_NFTS` (20), `NFTDB`, Send All | **KEEP PLANNED** — trigger: dated Phase 3 activation package after authority rotation and Stage 0 oracle publication |
| `FEATURE_NONFUNGIBLE_ISSUER` (18) | Built | NEVER / 0 / NEVER | Companion to 16/20; also changes Send All handling of NFTs | **KEEP PLANNED** — same dated NFT activation package |
| `FEATURE_SEND_TO_MANY` (19) | Built | NEVER / 0 / 0 | Authority rotation; `FEATURE_AMOUNTBOUNDS` dependency is now stale for STM | **KEEP PLANNED** — include in next dated Phase 3 activation package after authority rotation; correct docs |
| `FEATURE_NFTS` (20) | Built (RPC/wallet gate only) | NEVER / NEVER / 0 | `FEATURE_NONFUNGIBLE` (consensus gate); gates six wallet RPC paths | **KEEP PLANNED** — activate in lockstep with `FEATURE_NONFUNGIBLE`, or consolidate into it |
| `FEATURE_AMOUNTBOUNDS` (21) | Built | NEVER / 0 / NEVER | DEx TradeOffer bounds; STM bounds are now unconditional | **ESCALATE** — confirm it is still a Phase 3 prerequisite and either schedule its height or retire it |
| `FEATURE_PEGGED` (22) | Built (PR #79) | NEVER / NEVER / NEVER | Stage 0 oracle; registry parser miss (F-1); Stage 7 consensus hash | **KEEP PLANNED** — trigger: F-1 registry disposition, Stage 0 oracle publication, then activation-height proposal or retirement |
| `FEATURE_SAVINGS` (23) | Partially built | not in `rules.h` (design: NEVER / NEVER / 0) | Unmerged C++ branch; Rust codecs merged; shares consensus-hash/stage surface with PEGGED and RATELIMIT | **ESCALATE** — record a decision: land the branch, park with a named issue, or retire |
| `FEATURE_RATELIMIT` (24) | Partially built | not in `rules.h` (design: NEVER / NEVER / 0) | Unmerged C++ branch; Rust codecs merged; stage-number conflict with PEGGED/SAVINGS | **ESCALATE** — same joint decision as FEATURE_SAVINGS |
| `FEATURE_VOTING` (25) | Spec-only (Tier 1 built in Rust) | not in `rules.h` (spec: NEVER / NEVER / 0) | Tier 1 `AnyData` (`MCVT` v1) is live; Tier 2 Types 80–82 have no code | **RETIRE** the gate reservation; keep Tier 1 live and reopen only on real DAC demand |

Counts in this review: **5 KEEP PLANNED** (16, 18, 19, 20, 22), **2 RETIRE** (14, 25),
**4 ESCALATE** (10, 21, 23, 24).

## 2. Scope, evidence, and count reconciliation

### 2.1 The registry is not the 32-gate snapshot in the job text

The job text describes the Phase 1 registry as "32 gates — 19 active, 11 planned, 2 retired".
The tree on `main` is already past that snapshot:

- `doc/mastercoin/FEATURE-GATES.md:9` says **33 gates** (mainnet: **19 active, 12 planned,
  2 retired**), and `contrib/mastercoin/tools/feature_gate_inventory.py --check` confirms it.
- The 12 planned gates in the generated registry are the seven feature gates in this review
  (STOV1, FREEZENOTICE, NONFUNGIBLE, NONFUNGIBLE_ISSUER, SEND_TO_MANY, NFTS, AMOUNTBOUNDS)
  plus five parameter-only gates outside the job's list: `AUTHORITY_ROTATION_BLOCK`,
  `QSB_BLOCK`, `QSB_ID_V2_BLOCK`, `WITNESS_V0_BLOCK`, `WITNESS_V1_BLOCK`.
- `PEGGED_FEATURE_BLOCK` is a 34th `CConsensusParams` gate field (`src/omnicore/rules.h:196`,
  brace-initialised) that the inventory parser skips, so the generated registry omits
  `FEATURE_PEGGED (22)` (documented in `doc/mastercoin/FEATURE-GATE-PARSER-FIX-SPEC.md` and
  `doc/mastercoin/COHESION-AUDIT.md:269-290`). Once counted, the C++ surface has **34 gate
  fields: 19 active, 13 planned, 2 retired** (with PEGGED's disposition still unregistered).
- The three IDs 23–25 exist only as `SPECIFIED` rows in `doc/mastercoin/MASTERCOIN-SPEC.md`
  §3.1 (`:81-83`); `FEATURE_SAVINGS`, `FEATURE_RATELIMIT` and `FEATURE_VOTING` do not exist
  in `src/omnicore/rules.h` on `main`. The inventory tool does not count them.
- `doc/mastercoin/REVIVAL-ROADMAP.md:161-187` still repeats the old "32 gates (19 active,
  11 planned, 2 retired)" count and its planned list omits `QSB_ID_V2_BLOCK` and
  `PEGGED_FEATURE_BLOCK`; that is pre-existing drift flagged in `doc/mastercoin/rereview/VERDICT-446.md:60-61,103-104`.

This review therefore covers the 11 gates the job names: **eight built feature gates in the C++
tree (including PEGGED, which the generated registry misses) plus three spec-only feature IDs**.
The five parameter-only planned gates are treated only where they are dependencies.

### 2.2 Commands run (analysis lane)

| Command | Output summary |
|---|---|
| `python contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md` | exit 0 — "in sync (33 gates)" |
| `python contrib/mastercoin/tools/feature_gate_inventory.py --check-spec doc/mastercoin/MASTERCOIN-SPEC.md` | exit 0 — 0 errors, 1 note (10 non-feature gates unlisted in §3.1) |
| `python -m unittest contrib.mastercoin.tools.tests.test_feature_gate_inventory -v` | 26 tests, all OK |
| `git grep` over `src/`, `test/`, `doc/`, `contrib/` for each feature constant, field, and test file | Used for every citation below; no savings/ratelimit/voting feature constants exist under `src/` on `main` |
| `git log -S <FEATURE_* / gate field>` and `git log --merges --ancestry-path` | Identified introducing/merging commits and upstream PRs |
| `git show origin/feature/reversible-sends:...`, `git show origin/feature/rate-limited-addresses:...`, `git diff --stat origin/main...<branch>` | Read-only inspection of the two unmerged implementation branches (details in §4.9–§4.10) |
| `git merge-base` / `git rev-list --count` against `origin/main` | `feature/reversible-sends`: 16 commits ahead, 300 behind; `feature/rate-limited-addresses`: 10 commits ahead, 265 behind |
| `cargo --version` | Not available in this environment; no Rust tests were run |

No C++ build, functional test, or mainnet replay was run: this is a docs/analysis change on a
Windows checkout without a configured C++ build or Rust toolchain. All statements about tests
below are about what exists in the tree, not a claim that suites were executed here. `gh` and
GitHub API calls were not used (lane rule); public-record references are taken from in-tree
files such as `doc/mastercoin/rereview/VERDICT-446.md`.

## 3. Cross-cutting findings

1. **`FEATURE_AMOUNTBOUNDS` no longer gates Send-to-Many.** Commit `3403aa2906` (12 Dec 2026)
   made STM per-entry/total amount validation unconditional in `tx.cpp` (`logicMath_SendToMany`,
   `interpret_SendToMany`) because STM is not live on mainnet while it is live on testnet/regtest.
   The only remaining `FEATURE_AMOUNTBOUNDS` consensus check is the DEx TradeOffer
   `amount_desired`/`min_fee` check at `src/omnicore/tx.cpp:2087-2094`. Yet the registry
   rationale (`FEATURE-GATES.md:57,66`), roadmap (`REVIVAL-ROADMAP.md:35,223-228,248`), spec
   (`MASTERCOIN-SPEC.md:77,79`), `src/omnicore/tx.h:76-82`, and the header comment in
   `src/omnicore/test/overflow_guards_tests.cpp:10-17` still describe STM as gated by
   AMOUNTBOUNDS. This is material to whether AMOUNTBOUNDS remains a prerequisite.
2. **STOV1's v1 fee path points at the retired fee-cache/tax question.** v0 STO burns 1 willet
   per recipient (`src/omnicore/sto.h:18`, `tx.cpp:1769-1770`). v1 STO charges 1000 willets
   (0.00001 MSC) per recipient (`sto.h:19`, `tx.cpp:1735-1736`) and credits it to the fee cache
   (`tx.cpp:1773`), whose `AddFee()` evaluates and distributes to MSC holders at threshold
   (`dbfees.cpp:123-124,151-199`). `FEATURE_FEES` — the trade-fee system — is permanently
   retired on mainnet (`rules.cpp:622-625`, `MASTERCOIN-SPEC.md:35`), and `MASTERCOIN-SPEC.md:43`
   records Discussion #315's proposed (not shipped) removal of the STO fee in favour of a BTC
   miner-fee floor behind a new height-gated feature. Activating STOV1 therefore needs a fee
   policy decision first.
3. **Consensus-hash stage numbering collides.** `main` now commits PEGGED state as "Stage 7"
   immediately before `hasher.Finalize` (`src/omnicore/consensushash.cpp:296-331`). The unmerged
   reversible-sends branch adds its own "Stage 7 — Savings State" at the same location
   (`doc/mastercoin/design/REVERSIBLE-SENDS.md:333`), and the rate-limit design says "Add
   Stage 8 — Rate-Limit State (after Stage 7 Savings State)"
   (`doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md:234`). Any landing order must renumber and
   fix the ordering; all three must preserve the zero-byte-when-inactive property.
4. **The savings/rate-limit implementations are real but incomplete against their own spec and
   stale against `main`.** Both feature branches predate PEGGED's merge, are 300/265 commits
   behind `origin/main`, add only a functional test each, and add no dedicated Boost unit test
   file or libFuzzer target — although both design specs require Boost unit tests and fuzz
   targets before activation (`REVERSIBLE-SENDS.md:502-516`,
   `RATE-LIMITED-ADDRESSES.md:406-420`). There is also **no recorded maintainer parking
   decision**: `VERDICT-446.md:82,109-110` found the "maintainer ruling, 17 Dec 2026, parked
   until #65 closes" claim unsupported (the only occurrence of "parked until" in history is the
   unmerged PR #446 branch commit `1d23895732`; issue #65 is the QSB milestone, with no recorded
   link). `VERDICT-446.md:81` reports the C++ implementation as open PR #412 and confirms the
   Rust wire codecs merged in PR #298 (`ce31b888ea`, 15 Dec 2026).
5. **`FEATURE_NFTS` is not a consensus gate.** It only guards RPC/wallet entry points
   (`rpc.cpp:237,304,397`; `rpctx.cpp:366,436,1271`); consensus processing of Types 5/201 is
   gated by `MSC_NONFUNGIBLE_BLOCK`/`FEATURE_NONFUNGIBLE`. The network defaults are asymmetric:
   `FEATURE_NONFUNGIBLE` is 0 on testnet/signet/regtest, but `FEATURE_NFTS` is NEVER on
   testnet/signet and 0 only on regtest (`rules.cpp:325-328,382-385,437-440`). A mainnet
   activation package needs coordinated heights for 16/18/20 (or a consolidation decision).
6. **PEGGED has no registry row or disposition and is missing from one network-default test.**
   `PEGGED_FEATURE_BLOCK` was added brace-initialised at `rules.h:196`, so
   `feature_gate_inventory.py` does not parse it; `FEATURE-GATES.md` has no row and
   `MAINNET_NEVER_DISPOSITIONS` has no entry. `params_tests.cpp:132-146`
   (`unactivated_features_stay_disabled_past_999999`) also lists the other unactivated feature
   IDs but omits `FEATURE_PEGGED`. `doc/mastercoin/FEATURE-GATE-PARSER-FIX-SPEC.md` is the
   existing fix specification (merged as PR #437, commit `098704658a`).
7. **Retirement precedent and its mechanics.** `FEATURE_BETTING` and `FEATURE_FEES` are the
   precedent (`FEATURE-GATES.md:22,28,59,62`; commit `4730fa8bf7` established the registry and
   `4355da5bd0` enforced retirement): `IsFeatureRetired()` in `rules.cpp:622-625` is consulted
   only on mainnet in `ActivateFeature()` (`rules.cpp:633-639`), so testnet/regtest replay and
   functional suites still work; `params_tests.cpp:174-201` pins both the mainnet refusal and
   the regtest exception; `MASTERCOIN-SPEC.md:64,70` marks the rows RETIRED. For a built gate,
   retirement requires the registry disposition, the `IsFeatureRetired` guard (if the feature ID
   is implemented), tests, and spec/roadmap updates. For a **spec-only** row, note that
   `check-spec` currently rejects a non-`SPECIFIED` status for an unimplemented feature row
   (`feature_gate_inventory.py:549-560`): retiring row 25 means either removing it from §3.1 or
   extending the tool to allow a RETIRED/REMOVED unimplemented row.

## 4. Gate reviews

### 4.1 `FEATURE_STOV1` (10) — `MSC_STOV1_BLOCK`

- **State: Built.** Cross-property Send-to-Owners v1 came from upstream Omni Core
  (`8de1c41c62`, 19 Jun 2016; upstream PR #390 merge `1c551988a0`; fee changed by
  `9bce7326ce`). The only consensus restriction is the v1 row in
  `src/omnicore/rules.cpp:69` (`MSC_TYPE_SEND_TO_OWNERS`, v1, `MSC_STOV1_BLOCK`); logic is in
  `logicMath_SendToOwners` (`src/omnicore/tx.cpp:1676-1805`, fee constants `sto.h:18-19`).
  Mainnet/regtest NEVER; testnet/signet 0 (`rules.cpp:266,323,380,435`).
- **Dependencies.** No other feature gate controls its logic; mainnet activation needs the
  authority-rotation gate to be usable at all (`authority-rotation.md:42-48`). Its v1 fee path
  credits `pDbFeeCache` (`tx.cpp:1773`); fee-cache distribution runs through `AddFee()` ->
  `EvalCache()` -> `DistributeCache()` (`dbfees.cpp:123-124,151-199`) and does not depend on
  `FEATURE_FEES` being active, but `FEATURE_FEES` is retired on mainnet and the fee's policy
  basis is unsettled (see §3.2 and `MASTERCOIN-SPEC.md:39,43`).
- **Carrying cost.** Small consensus surface (one restriction row plus the existing shared STO
  handler and a fee-cache branch); one functional test, `test/functional/omni_stov1.py`
  (139 lines), which explicitly activates feature 10 on regtest (`:86-104`) and checks only
  distribution balances, not the per-recipient fee, fee-cache credit, or distribution threshold.
  No dedicated unit or fuzz coverage. Reasoning load comes from the fee-cache/retired-FEES
  interaction and the roadmap's "whitepaper completion" framing
  (`REVIVAL-ROADMAP.md:258-260`).
- **Recommendation: ESCALATE.** Decision needed before anything can activate or retire:
  **what happens to the v1 STO fee?** Choose one: (a) keep the 1000-willeton fee and its
  fee-cache distribution to MSC holders (and say so explicitly despite retired `FEATURE_FEES`),
  (b) change v1 to burn like v0, or (c) align with Discussion #315's proposed BTC miner-fee
  floor / zero-MSC-fee feature. Once decided, either include STOV1 in the next dated activation
  package (after authority rotation) with the fee path tested, or retire it using the
  `FEATURE_BETTING`/`FEATURE_FEES` precedent (`IsFeatureRetired` guard, registry RETIRED row,
  spec/roadmap updates; testnet/regtest behavior retained).

### 4.2 `FEATURE_FREEZENOTICE` (14) — `FREEZENOTICE_FEATURE_BLOCK`

- **State: Built (legacy Omni source).** Present in the imported upstream source (`976f6b2040`);
  no local feature PR. The only logic branch is `logicMath_EnableFreezing`
  (`src/omnicore/tx.cpp:3108-3116`): with the feature active, enabling freezing becomes live at
  `block + OMNI_FREEZE_WAIT_PERIOD` (mainnet 4096; testnet/signet 0; regtest 10 —
  `rules.cpp:243,303,360,415`). Mainnet/regtest NEVER; testnet/signet 0
  (`rules.cpp:278,335,392,447`).
- **Dependencies.** Interacts with live managed-property freezing (Types 71/72/185/186,
  mainnet-active) and with `FEATURE_PEGGED`'s rule barring freezing on pegged properties
  (`tx.cpp:3093-3096`). It is exercised in `test/functional/omni_freeze.py:166-219`, which
  explicitly activates feature 14 on regtest, enables freezing, verifies freezing stays off
  until the 10-block regtest wait period elapses, then enables and freezes. No other test or
  design doc covers it; the only descriptions are the registry rows (`FEATURE-GATES.md:24,61`),
  spec row (`MASTERCOIN-SPEC.md:72`), roadmap mention (`REVIVAL-ROADMAP.md:258-259`), and a
  DUCTOR note that issuer freeze-notice operations need property-ownership checks
  (`DUCTOR-ADOPTION.md:249-254`).
- **Carrying cost.** Very small consensus surface (one `if` in `EnableFreezing`) and one
  functional test. The reasoning cost is disproportionate: the gate is a 2013-era consumer
  protection that has never been on mainnet, its registry target says "Phase 5" while the
  roadmap puts it under Phase 3 whitepaper completions, and activating it would impose a
  four-week delay on an issuer's ability to enable compliance freezing — a posture in tension
  with the Phase 5 stablecoin issuer pilot (`REVIVAL-ROADMAP.md:289-296`). Nothing in the tree
  records an issuer or user asking for it.
- **Recommendation: RETIRE.** Retirement requires: add `FEATURE_FREEZENOTICE` to
  `IsFeatureRetired()` (`rules.cpp:622-625`), a mainnet refusal test beside
  `params_tests.cpp:174-201`, set `FREEZENOTICE_FEATURE_BLOCK` disposition to RETIRED in
  `MAINNET_NEVER_DISPOSITIONS` and regenerate `FEATURE-GATES.md`, and update spec/roadmap
  dispositions. Testnet/signet/regtest activation stays available, so `omni_freeze.py` keeps
  passing (same mainnet-only guard as FEATURE_FEES/omni_feecache). If a real issuer later
  requires a notice period, that is a deliberate new gate/height decision, not a dormant
  placeholder.

### 4.3 `FEATURE_NONFUNGIBLE` (16) — `MSC_NONFUNGIBLE_BLOCK`

- **State: Built.** Upstream NFT implementation `ea735809be` (2 May 2021) and later upstream
  fixes (e.g. `50fe0d9035`, `ca9e6f4ddc`, merge `eb70615d09`/`b9818dee79`; local range-split
  tests merged in PR #334). The gate checks property type 5 creation
  (`src/omnicore/tx.cpp:2681-2684`) and gates Types `MSC_TYPE_SEND_NONFUNGIBLE` and
  `MSC_TYPE_NONFUNGIBLE_DATA` through `MSC_NONFUNGIBLE_BLOCK` (`rules.cpp:82-83`, mainnet/NEVER,
  testnet/signet/regtest 0 at `rules.cpp:268,325,382,437`). Implementation and tests:
  `logicMath_SendNonFungible` (`tx.cpp:1881-1957`), `logicMath_NonFungibleData`
  (`tx.cpp:3444-3520`), `nftdb`, `src/omnicore/test/nftdb_tests.cpp` (279 lines),
  `test/functional/omni_nonfungibletokens.py` (739 lines).
- **Dependencies.** Companion gates 18 and 20. 18 tightens issuer-data permissions and Send All
  behavior; 20 gates wallet/RPC access. `MSC_NONFUNGIBLE_BLOCK` is already 0 on testnet/signet
  and regtest, so consensus processing of NFT transactions is live there while RPCs are not on
  testnet/signet (because `FEATURE_NFTS` is NEVER there — see §3.5). Mainnet activation also
  requires authority rotation to be usable (`authority-rotation.md`).
- **Carrying cost.** NFT consensus surface is upstream code shared with `FEATURE_NFTS` and
  `NONFUNGIBLE_ISSUER`; test surface is moderate (`nftdb_tests.cpp`, 739-line functional test,
  amount-boundary/fuzz parse coverage touching NFT payloads). Reasoning load is the three-gate
  bundle and the asymmetry between consensus and RPC activation across networks.
- **Recommendation: KEEP PLANNED.** Trigger: the **dated Phase 3 activation package** once
  `AUTHORITY_ROTATION_BLOCK` is scheduled and the Stage 0 mainnet replay/oracle publication is
  complete (`MASTERCOIN-SPEC.md:15,232`; `REVIVAL-ROADMAP.md:223-248`). The registry/rationale
  already records approval ("approved 11 Dec 2026", `FEATURE-GATES.md:65`). Activate 16, 18 and
  20 at coordinated heights (or explicitly decide to consolidate 20 first); if the maintainer
  declines to schedule NFTs in the next Phase 3 release, retire 16/18/20 together rather than
  leaving the bundle parked indefinitely.

### 4.4 `FEATURE_NONFUNGIBLE_ISSUER` (18) — `NONFUNGIBLETOKEN_ISSUER_DATA`

- **State: Built.** Upstream commit `50fe0d9035` (19 Mar 2022, "Fix non-issuer setting of issuer
  data"). Uses the non-`_BLOCK` field `NONFUNGIBLETOKEN_ISSUER_DATA` (`rules.h:190`); mainnet
  NEVER, testnet/signet 0, regtest NEVER (`rules.cpp:280,337,394,449`). Effects:
  - non-issuer issuer-data updates are rejected once active (`tx.cpp:3503-3512`);
  - Send All rejects an NFT property before activation (`tx.cpp:1820-1825`) but skips NFT
    properties and transfers the rest once active (`tx.cpp:1853-1859`) — a behavior change
    worth calling out in any activation note;
  - `omni_nonfungibletokens.py:669-724` explicitly activates feature 18 on regtest and tests the
    before/after non-issuer update behavior.
- **Dependencies.** Companion to `FEATURE_NONFUNGIBLE` and `FEATURE_NFTS`; depends on NFT
  property existence (type 5). No other feature gates the logic.
- **Carrying cost.** Small consensus surface (three branches in `tx.cpp` plus rules plumbing);
  one functional suite covers it (inside the 739-line NFT test); no separate unit test.
  Reasoning load is the Send All semantic flip and the fact that regtest does not enable it by
  default (tests must activate explicitly).
- **Recommendation: KEEP PLANNED.** Trigger: include in the same dated NFT activation package as
  gates 16 and 20 after authority rotation and Stage 0 oracle publication. If NFTs are retired
  or deferred beyond the next Phase 3 release, retire 18 with them; never activate 16 without a
  documented decision on 18, since otherwise non-issuers can still overwrite issuer metadata.

### 4.5 `FEATURE_SEND_TO_MANY` (19) — `MSC_SEND_TO_MANY_BLOCK`

- **State: Built.** Upstream Omni Core work (`ea9038608c`, 22 Nov 2021; upstream PR #1248 merge
  `567e762d77` for RPCs, PR #1252 merge `a152caa3b9` for send/parse), plus the later Class C
  receiver-cap change `6a1e49dc75` ("Fail send-to-many with too many receivers instead of using
  Class B") and the local unconditional amount-validation change `3403aa2906`. Restriction at
  `rules.cpp:85`; logic at
  `tx.cpp:1961-2054`; mainnet NEVER, testnet/signet/regtest 0
  (`rules.cpp:270,327,384,439`).
- **Dependencies.** Mainnet activation authority (rotation) is the only live dependency.
  `FEATURE_AMOUNTBOUNDS` was the original mainnet prerequisite for STM's per-entry/total
  range hazards, but commit `3403aa2906` made zero/oversized/wrapping STM amounts rejected
  unconditionally in `logicMath_SendToMany` and saturated the parser, so STM no longer depends
  on AMOUNTBOUNDS for those hazards. AMOUNTBOUNDS still covers the DEx TradeOffer hazard
  (`tx.cpp:2087-2094`). The docs and comments saying STM is gated on AMOUNTBOUNDS are stale
  (§3.1).
- **Carrying cost.** Small-to-moderate consensus surface (one restriction row, parser/logic,
  class-C receiver-limit interactions); test surface is `omni_sendtomany_limit.py` (64 lines,
  positive 7-receiver send and limit/class-C failures), `overflow_guards_tests.cpp` (404 lines,
  including unconditional STM rejection and zero/wrap cases at `:320-402`),
  `amount_boundaries_tests.cpp` parsing cases, and `omni_safeaddress.py:53`. No dedicated unit
  test for full multi-recipient balance semantics; the main risk is the stale dependency
  narrative and the fact that testnet/regtest already run STM with unconditional bounds.
- **Recommendation: KEEP PLANNED.** Trigger: include STM in the **next dated Phase 3 activation
  package** after `AUTHORITY_ROTATION_BLOCK` is scheduled and Stage 0 oracle publication;
  registry/rationale says public disclosure is complete (`FEATURE-GATES.md:66`, upstream
  disclosure PRs `#1340/#1341` per `DISCUSSIONS-RFC-V2-SPEC.md:44-46`). Before scheduling,
  correct the registry/roadmap/spec/tx.h statements that make AMOUNTBOUNDS a prerequisite for
  STM, and explicitly decide whether AMOUNTBOUNDS is still activated first for its DEx risk.

### 4.6 `FEATURE_NFTS` (20) — `MSC_NFT_BLOCK`

- **State: Built (RPC/wallet gate).** Introduced by upstream `7862b5218a` (4 Oct 2022, "Add new
  feature ID for NFTs") and `b5ac2ab2ff` ("Disable NFT RPCs until activation"); enabled on
  regtest by `efa860b46b`. `FEATURE_NFTS` guards RPC entry points:
  `omni_getnonfungibletokens` (`rpc.cpp:237`), `omni_getnonfungibletokendata`
  (`rpc.cpp:304`), `omni_getnonfungibletokenranges` (`rpc.cpp:397`),
  `omni_sendnonfungible` (`rpctx.cpp:366`), `omni_setnonfungibledata` (`rpctx.cpp:436`), and
  `omni_sendissuancemanaged` when type 5 (`rpctx.cpp:1269-1274`). Mainnet/testnet/signet NEVER,
  regtest 0 (`rules.cpp:271,328,385,440`). It does not appear in consensus interpretation paths;
  Types 5/201 are gated by `FEATURE_NONFUNGIBLE`.
- **Dependencies.** Must be coordinated with `FEATURE_NONFUNGIBLE` (16) and
  `FEATURE_NONFUNGIBLE_ISSUER` (18); currently on testnet/signet consensus accepts NFTs but all
  wallet RPCs throw "NFTs not activated" because 20 is NEVER there. No other dependency.
- **Carrying cost.** Consensus code cost is just feature plumbing; functional cost is six RPC
  checks and one more activation height to coordinate. Test coverage is implicit:
  `omni_nonfungibletokens.py` runs on regtest where 20 is 0 by default, so it exercises the
  enabled path, not the disabled RPC errors; no test pins the mainnet/testnet NEVER error path
  besides general feature plumbing and `params_tests.cpp:49,144`.
- **Recommendation: KEEP PLANNED, with a bundling decision.** Trigger: activate 20 at the same
  time as 16 (and 18) in the dated NFT activation package. If the maintainer wants to shrink the
  live surface further, this is the cleanest consolidation candidate: replace the six
  `IsFeatureActivated(FEATURE_NFTS, ...)` checks with the consensus `FEATURE_NONFUNGIBLE` gate
  and retire ID 20 (or keep the enum/ID as an alias retired on mainnet). Either way, decide
  before the NFT activation package; leaving 20 as a separate forever-planned gate with no
  independent trigger is not necessary.

### 4.7 `FEATURE_AMOUNTBOUNDS` (21) — `AMOUNTBOUNDS_FEATURE_BLOCK`

- **State: Built.** Issue #19 audit (`9e1bc862f4`, 2026-12-11), gate added in `afca8c01b3`
  (11 Dec 2026), STM portion superseded by unconditional validation `3403aa2906` (12 Dec 2026).
  The gate is defined at `rules.h:57,192`, `rules.cpp:281,338,395,450`; mainnet NEVER,
  testnet/signet 0, regtest NEVER. The only remaining gated consensus check is
  `logicMath_TradeOffer` (`tx.cpp:2080-2094`): when active, new/updated DEx sell offers with
  `amount_desired` or `min_fee` above `INT64_MAX` are rejected; cancels are unaffected. Such
  offers are currently valid on mainnet and wrap negative when stored (audit comment
  `tx.h:68-75`).
- **Dependencies.** `FEATURE_SEND_TO_MANY` was the downstream dependent, but that dependency is
  stale for STM's own bounds after `3403aa2906` (§3.1). It still closes the DEx offer hazard on
  a live mainnet transaction type. No other gate depends on it in code. Activation authority:
  rotation.
- **Carrying cost.** Small code surface (one check, one restriction-independent feature);
  strong unit coverage: `src/omnicore/test/overflow_guards_tests.cpp` (404 lines,
  8 test cases: network defaults, activation roundtrip, pre/post activation DEx behavior,
  unconditional STM rejection) and `amount_boundaries_tests.cpp` (226 lines parse-layer
  boundaries). No functional test activates or exercises the feature through RPC. Reasoning
  load is mostly documentation drift: registry/roadmap/spec/comments still call it an STM
  prerequisite rather than the DEx-only hardening it now is.
- **Recommendation: ESCALATE.** The maintainer must confirm whether `FEATURE_AMOUNTBOUNDS`
  remains Phase 3 item 8's prerequisite (roadmap `REVIVAL-ROADMAP.md:223-228`) now that its STM
  rationale is gone, and either set a dated mainnet activation height (it is already active on
  testnet/signet and tested) or retire it. This decision blocks the ordering of the STM/NFT
  activation package: the roadmap currently says AMOUNTBOUNDS runs before new L1 feature
  activations, and the code no longer requires that for STM. No further implementation is
  needed for either outcome.

### 4.8 `FEATURE_PEGGED` (22) — `PEGGED_FEATURE_BLOCK`

- **State: Built, merged, parked.** Merged by PR #79 (`9173494e5f`, 15 Dec 2026): commit series
  `db62be3d06`, `8f1c235637`, `7e5cd170f1`, `81bb19b8a5`, `fbbb3c1d94`, `875306f0f1`,
  `e6120b6f12`, `5a0a6018f4`, `0188f947fe`, `a85bb914f9`, `a8099a6b72`. Gate surface:
  `rules.h:59` (`FEATURE_PEGGED = 22`) and `rules.h:196` (`PEGGED_FEATURE_BLOCK{INT_MAX}`);
  restrictions for Types 57–62 at `rules.cpp:87-92`; constructor values all NEVER
  (`rules.cpp:282,339,451`; signet inherits the base member initialiser `INT_MAX`); activate/deactivate/name/
  is-active plumbing `rules.cpp:712-713,807-808,848,917-918`. Implementation: `peg.h` (224
  lines), `peg.cpp` (604 lines), `tx.cpp` (Types 54 peg block, 57–62, bond/epoch hooks),
  `consensushash.cpp:182,296-331` (Stage 7 only when active), `dbspinfo.h`, `validationinterface.cpp:322`,
  `rpc.cpp/rpcpayload.cpp/rpctx.cpp`, and persistence. Tests: `peg_math_tests.cpp` (187),
  `peg_payload_tests.cpp` (468), `peg_state_tests.cpp` (1078), functional
  `omni_peg_phase_b.py` (211) and `omni_peg_reorg.py` (177), fuzz target
  `src/test/fuzz/omni_peg_parse.cpp` registered in `src/Makefile.test.include:291`; design
  `PEG-DESIGN.md`, red-team `PEG-REDTEAM.md`, prior-art `PEG-PRIOR-ART.md`.
- **Dependencies.** Generic activation authority / rotation and the Stage 0 mainnet replay or
  oracle publication (`MASTERCOIN-SPEC.md:15,232`); the activation-height row is expressly a
  separate future maintainer decision (`PEG-DESIGN.md:75-88`), and parameters were adopted
  12 Dec 2026. It intersects managed-property rules (barring freezing on pegged properties,
  bond eligibility at `tx.cpp:2691-2737`) and shares the consensus-hash tail with the unmerged
  savings/rate-limit work (§3.3). Registry dependency: `PEGGED_FEATURE_BLOCK` is currently
  invisible to `feature_gate_inventory.py` (F-1) and has no disposition in
  `MAINNET_NEVER_DISPOSITIONS`; `params_tests.cpp:132-146` omits it from the
  unactivated-features test.
- **Carrying cost.** Largest of the reviewed built gates: the PEGGED constant/field appears on
  66 lines across 10 files under `src` (including two unit-test files), 828 lines of dedicated
  `peg.h/.cpp` plus substantial `tx.cpp`/RPC/serialisation
  changes, three unit suites (~1733 lines), two functional tests, a fuzz target, and three
  design/review documents; it also adds two `TallyType` reserves and `DB` Entry fields, and a
  conditional Stage 7 consensus-hash block. Reasoning load includes red-team residuals
  (`PEG-DESIGN.md:895-1002`), activation-precondition process (independent parser review, fuzz
  before activation — `PEG-DESIGN.md:946-956`), and the Stage 7 stage-number collision.
- **Recommendation: KEEP PLANNED.** Trigger: first land the F-1 parser fix so
  `PEGGED_FEATURE_BLOCK` is parsed and given an explicit PLANNED disposition in
  `FEATURE-GATES.md`/`MAINNET_NEVER_DISPOSITIONS` (and add it to the `params_tests` disabled
  list); then after the Stage 0 oracle is published/reconciled (`REVIVAL-ROADMAP.md:143-159`,
  `FAST-SYNC-STATE-SNAPSHOT.md:63-67`, `RELEASE-READINESS.md:56-67`) and the red-team/QA
  activation preconditions are confirmed, the maintainer decides either a dated mainnet
  activation height or retirement. If no activation-height proposal is made in the next
  release cycle after those conditions, retire it under the FEATURE_BETTING precedent rather
  than leaving an unregistered gate parked.

### 4.9 `FEATURE_SAVINGS` (23) — `MSC_SAVINGS_BLOCK` (design reservation)

- **State: Partially built.** Design spec is on `main` (`doc/mastercoin/design/REVERSIBLE-SENDS.md`;
  spec PR #95 merged 13 Dec 2026, commit `9b62cd8b77`/merge history; all twelve A12 questions
  decided 13 Dec 2026 at `:519-530`). Rust wire codecs for Types 10/11/12/14 and Type 0 v1 are
  on `main` (PR #298, merge `ce31b888ea`, 15 Dec 2026; `rust/crates/mastercoin-wire/src/payload.rs:19-22,873-881,1113-1139,2071+`).
  The C++ L1 consensus implementation is **not merged**: it exists on
  `origin/feature/reversible-sends` (16 commits, 26 files, +2,077/-47): `rules.h:60`
  (`FEATURE_SAVINGS = 23`), `rules.h:176` (`MSC_SAVINGS_BLOCK`), `rules.cpp:87-89,448`
  (main/test/signet NEVER, regtest 0), `savings.h/.cpp`, `tx.cpp` (+590), persistence,
  consensus hash, RPC/REST, and `test/functional/omni_savings_reversible.py` (+238 lines).
  `VERDICT-446.md:81` reports this as open PR #412; `FEATURE_SAVINGS`/`MSC_SAVINGS_BLOCK` have
  no matches under `src/` on `main`.
- **Dependencies.** Mainnet activation authority/rotation; when both land, interacts with
  `FEATURE_RATELIMIT` (guardian sweep canceling rate-limit removals, `REVERSIBLE-SENDS.md:164`;
  decisions OPEN-4/OPEN-6 at `:528-530`); shares the consensus-hash tail with PEGGED Stage 7
  (§3.3). The branch is based on `b69611f489` (13 Dec) and is **300 commits behind**
  `origin/main`, so it needs a rebase that must preserve PEGGED's Stage 7 and renumber the
  savings stage.
- **Carrying cost.** Unmerged consensus state (new `SAVINGS_RESERVE` tally type, new maps,
  auto-expiry hook, Type 0 v1, Types 10/11, RPC/REST, Stage 7b balances-hash extension). Test
  surface on the branch is one functional test; the spec's required Boost unit suite
  (`savings_tests.cpp`) and libFuzzer targets (`REVERSIBLE-SENDS.md:502-516`) are **not
  present in the branch diff**. Reasoning load is high given the open/unrecorded landing
  decision, the cross-feature hooks, and the stage conflict.
- **Recommendation: ESCALATE.** The maintainer must make and record a decision on the Stage 2
  implementation: (a) **land** it — requiring a rebase onto current `main`, the spec's Boost
  unit tests and fuzz targets, mainnet-replay invariance proof, and independent QA; (b) **park**
  it with a named issue/owner and explicit re-entry trigger (not the unsupported 17 Dec "until
  #65" ruling — `VERDICT-446.md:82,109-110`); or (c) **retire** `FEATURE_SAVINGS`, updating
  `MASTERCOIN-SPEC.md:81`, the design spec status, and any branch/PR disposition while keeping
  or removing the already-merged Rust codecs as unused reservations. Until this is recorded the
  gate has no concrete path.

### 4.10 `FEATURE_RATELIMIT` (24) — `MSC_RATELIMIT_BLOCK` (design reservation)

- **State: Partially built.** Design spec on `main` (`doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md`;
  same PR #95/A12 decisions 13 Dec 2026, `:424-435`). Rust wire codecs merged in PR #298
  (`ce31b888ea`, `payload.rs` above). C++ implementation not merged: `origin/feature/rate-limited-addresses`
  (10 commits, 23 files, +1,573/-5): `rules.h:61` (`FEATURE_RATELIMIT = 24`), `rules.h:177`
  (`MSC_RATELIMIT_BLOCK`), `rules.cpp:87-88,450` (main/test/signet NEVER, regtest 0),
  `ratelimit.h/.cpp`, hooks in `tx.cpp` (+341), `dex.cpp`/`dex.h`, persistence, consensus hash,
  RPC, and `test/functional/omni_ratelimit.py` (+141 lines). No matches under `src/` on `main`.
- **Dependencies.** Generic activation authority/rotation; interacts with `FEATURE_SAVINGS`
  (savings marks affect rate-limit spend hooks and compromised-sweep bypass,
  `RATE-LIMITED-ADDRESSES.md:35`; `REVERSIBLE-SENDS.md:164`); `FEATURE_NONFUNGIBLE_ISSUER`
  affects Send All's eligible-property pass (`RATE-LIMITED-ADDRESSES.md:253`). Its design
  expects Stage 8 after Savings Stage 7 (`:234`), but `main` already uses Stage 7 for PEGGED
  (§3.3). Branch base `d0a35cd0b7` (14 Dec) is **265 commits behind** `origin/main`.
- **Carrying cost.** Unmerged consensus state (new persisted mark map keyed by
  address/property, rolling-window accounting, spend hooks across Simple Send, Send All, STO,
  NFTs, DEx/MetaDEx, RPC/persistence, consensus-hash extension). Branch test surface is one
  functional test; the spec's required Boost unit suite (`ratelimit_tests.cpp`) and libFuzzer
  targets (`RATE-LIMITED-ADDRESSES.md:406-420`) are absent. Reasoning load is high: mutation
  ordering in DEx/MetaDEx, cross-property atomicity, emergency shutdown semantics, and stage
  collision.
- **Recommendation: ESCALATE (jointly with FEATURE_SAVINGS).** The same recorded go/no-go
  decision applies: land both (rebase, add required unit/fuzz tests, reconcile stage ordering,
  prove zero-byte inactivity and mainnet replay parity, QA), park with a named issue/trigger, or
  retire both/gates documented in `MASTERCOIN-SPEC.md:81-82` and the design status sections.
  Deciding them separately would leave an untested cross-feature interaction half-landed.

### 4.11 `FEATURE_VOTING` (25) — `MSC_VOTING_BLOCK` (spec reservation)

- **State: Spec-only for the gate; Tier 1 voting is built and live.** `DAC-VOTING-DESIGN.md`
  (tracking issue #213) defines Tier 1 zero-consensus `AnyData` (`MCVT` v1) snapshot voting and
  Tier 2 optional consensus-binding execution behind `FEATURE_VOTING = 25` and Types 80–82
  (`:19,35-37,141-143`). On `main`, Tier 1 exists in Rust:
  `mastercoin-wire/src/vote.rs` (610 lines, 5 tests), `mastercoin-indexer/src/voting.rs`
  (1297 lines, 4 tests, `omni_listproposals`/`omni_getproposal`), `mastercoin-tx` builders, and
  `mastercoin-mcp` read tools (`WHITEPAPER-AUDIT.md:170-174`, referencing PRs #231/#233).
  Tier 2 has no C++ implementation: `FEATURE_VOTING` and `MSC_VOTING_BLOCK` have **zero**
  matches under `src/`; only the documentation rows exist (`MASTERCOIN-SPEC.md:83,108`,
  `DAC-VOTING-DESIGN.md:180-181`). The gate is therefore `SPECIFIED` in §3.1, not a real gate
  in `rules.h`/`FEATURE-GATES.md`.
- **Dependencies.** Tier 2 would touch existing property-management actions (`ChangeIssuer`,
  `AddDelegate`/`RemoveDelegate`, `Grant`, `CloseCrowdsale`, `Enable/DisableFreezing`) and
  needs its own consensus design; it does not depend on `FEATURE_STOV1` or the other planned
  gates. Its own OPEN-1 explicitly recommends Tier 1 first and staging Tier 2 only if a real
  DAC demands binding L1 execution (`DAC-VOTING-DESIGN.md:221`). Tier 1 works over live
  `AnyData` (`MSC_ANYDATA_BLOCK = 0`) with zero consensus changes (`:18,33`).
- **Carrying cost.** Zero C++/test surface today, but non-zero protocol/design cost: feature ID
  25 and transaction types 80–82 remain reserved in the canonical registry (`MASTERCOIN-SPEC.md:83,108`),
  and any future implementer must re-litigate OPEN-1..OPEN-4. The design document itself says
  Tier 1 is sufficient and Tier 2 is optional.
- **Recommendation: RETIRE the planned gate reservation (not Tier 1).** Required: change
  `MASTERCOIN-SPEC.md` §3.1 row 25 and §3.2 row 80–82 from `SPECIFIED` to retired/removed (or
  remove row 25 from the feature-gate registry), and update `DAC-VOTING-DESIGN.md` status and
  `WHITEPAPER-AUDIT.md` to say Tier 2 is not a planned gate. Because `FEATURE_VOTING` was
  never implemented in `rules.h`, no `IsFeatureRetired()` guard is needed; however, the
  inventory tool currently errors on an unimplemented feature row whose status is not
  `SPECIFIED` (`feature_gate_inventory.py:549-560`), so retirement must either remove the row
  from §3.1 or extend that check. Keep Tier 1 (`MCVT`) live and unchanged; if a real DAC later
  requests binding on-chain execution, that should be a new feature-ID decision with its own
  activation analysis.

## 5. Suggested order of maintainer decisions (non-binding)

1. **Fix the bookkeeping first:** apply the F-1 parser fix so `PEGGED_FEATURE_BLOCK` is parsed
   and dispositioned; correct the stale AMOUNTBOUNDS/STM dependency in registry, roadmap, spec,
   `tx.h`, and test comments; reconcile the roadmap's stale 32-gate count.
2. **Settle the four ESCALATE decisions:** STOV1 fee destination; AMOUNTBOUNDS prerequisite
   vs standalone DEx hardening; savings/rate-limit land-vs-park-vs-retire (jointly, with a
   recorded citation if parking is intended); and the Stage 7/8/9 consensus-hash ordering if
   they land.
3. **Apply the two RETIRE recommendations** (`FEATURE_FREEZENOTICE`, `FEATURE_VOTING`) using
   the FEATURE_BETTING/FEATURE_FEES precedent (mainnet-only refusal for the built gate; spec
   registry/tool update for the unimplemented reservation).
4. **Bundle the KEEP PLANNED activations** (NFTs 16/18/20, Send-to-Many 19, and PEGGED 22)
   behind the existing Phase 3 preconditions — authority rotation (`AUTHORITY_ROTATION_BLOCK`),
   Stage 0 replay/oracle publication, and a dated maintainer activation-height decision.
   Nothing in this review changes any gate or activates anything.
