# Inherited-code audit 4 — DEx, MetaDEx and crowdsales

- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, `deepseek-v4-pro`; independent pass, did not author any of the code below).
- **Repository:** `mastercoin-MSC/mastercoin-core`, branch `deepseek/20261219-1729-inherited-dex`.
- **Job:** `20261219-1729-deepseek-inherited-dex`.
- **Scope:** inherited OmniLayer-era exchange and issuance logic on `main`: legacy DEx (Type 20/21/22), MetaDEx, and crowdsales, with a cross-cutting look at rounding / overflow / ordering arithmetic.
- **Method:** static source inspection only. No `omnicored`/`test_omnicore` binary is present in this checkout and no toolchain build was attempted, so the unit and functional suites were **not executed**; findings are traced by hand through the code and cross-checked against the existing unit tests that pin the relevant behaviour. The December 2026 wave's own changes (in particular the `FEATURE_AMOUNTBOUNDS` gate and its tests) are **excluded** from the findings proper and only referenced where they intersect the inherited code.
- **Lineage:** independent of the existing rereview docs and of the `#499` crowdsale-regtest retro-audit; the DEx/MetaDEx/crowdsale arithmetic is its own slice.

## What was examined, and what was not reached

**Examined (all inherited, `git blame` → `976f6b2040` "Omni source/res files", 2019-07-31, unless noted):**

- `src/omnicore/dex.{h,cpp}` — offer create/update/destroy, accept create/destroy, payment, expiry sweep, the integer and legacy `calculateDesiredBTC` / `calculateDExPurchase` helpers, and the address-key helper functions.
- `src/omnicore/mdex.{h,cpp}` — `x_Trade` matching loop, `MetaDEx_ADD`/`CANCEL_*`, price arithmetic (`unitPrice`/`inversePrice`/`getAmountToFill`/`display*`), the fee strip, and the order-book containers.
- `src/omnicore/sp.{h,cpp}` — `calculateFundraiser`, `GetMissedIssuerBonus`, `eraseExpiredCrowdsale`, `eraseMaxedCrowdsale`, `CMPCrowd`.
- `src/omnicore/tx.cpp` — `logicMath_TradeOffer`, `logicMath_AcceptOffer_BTC`, `logicMath_MetaDEx*`, `logicHelper_CrowdsaleParticipation`, `logicMath_CreatePropertyVariable`, `logicMath_CloseCrowdsale`, `logicMath_SimpleSend` (passive crowdsale participation).
- `src/omnicore/uint256_extensions.h` — `ConvertTo256`/`ConvertTo64`/`DivideAndRoundUp` (assert / cast semantics used by the above).
- `src/omnicore/rules.{h,cpp}` — feature identifiers and the **mainnet** activation table (the values that decide which of the above paths are actually live).
- `src/omnicore/exoduscrowdsale.cpp` — the initial Exodus reconstruction (`calculateExodusPurchase`); reviewed for the arithmetic only.
- Existing unit tests that pin the inherited behaviour: `dex_purchase_tests.cpp`, `crowdsale_participation_tests.cpp`, `amount_boundaries_tests.cpp`, `overflow_guards_tests.cpp`.

**Not reached / out of scope:**

- The December 2026 `FEATURE_AMOUNTBOUNDS` guard (`tx.cpp:2087-2094`), its registration, and the SendToMany wraparound fix — the wave's own work, covered elsewhere; referenced below only as context.
- Fee-distribution mechanics downstream of `pDbFeeCache->AddFee` (the 0.05% MetaDEx fee is retired on mainnet — see F8).
- LevelDB/consensus-hash serialization of offers/accepts/crowdsales (`saveOffer`/`saveAccept`/`saveCrowdSale`), which the codebase covers under its own consensus-hash tests.
- The Core 32.1 port line.

## Mainnet activation state that governs everything below

From `src/omnicore/rules.cpp` (`CMainConsensusParams`):

| Gate | Mainnet value | Consequence for this audit |
|---|---|---|
| `MSC_DEX_BLOCK` | 290630 | legacy DEx is live |
| `MSC_METADEX_BLOCK` | 400000 | MetaDEx is live |
| `DEXMATH_FEATURE_BLOCK` | 395000 | **integer** DEx math + over-offer rejection are live; legacy double-math path is dead |
| `TRADEALLPAIRS_FEATURE_BLOCK` | 438500 | non-Omni MetaDEx pairs are live |
| `FEES_FEATURE_BLOCK` | `NEVER_ACTIVATED_BLOCK` (and retired) | MetaDEx fee strip is **dead** on mainnet |
| `FREEDEX_FEATURE_BLOCK` | `NEVER_ACTIVATED_BLOCK` | DEx is MSC/TMSC-only; `DEx_hasOffer`/`DEx_getTokenForSale` paths are dead |
| `AMOUNTBOUNDS_FEATURE_BLOCK` | `NEVER_ACTIVATED_BLOCK` | the Dec-2026 amount-bound gate is **not yet active** on mainnet |

# Findings

Severity: **critical / high / medium / low**. Each finding is **CONFIRMED** (failure path traced in code) or **LEAD** (plausible, needs reproduction). Findings are ordered by risk.

---

## F1 — DEx sell-offer `amount_desired` / `min_fee` wrap negative into a stored offer (CONFIRMED, medium, live on mainnet)

**Where.** The uint64_t→int64_t widening happens at the call site, not in the DEx file itself:

- `src/omnicore/tx.h:121-123` — `amount_desired` and `min_fee` are parsed from 8-byte fields and stored as `uint64_t`.
- `src/omnicore/tx.cpp:2115,2151` — `DEx_offerCreate(..., amount_desired, min_fee, ...)` passes the `uint64_t` fields into `int64_t` parameters with no range check.
- `src/omnicore/dex.cpp:199-204` — the only sanity checks are `amountDesired == 0` and "offer already exists"; a negative (wrapped) `amountDesired` passes.
- `src/omnicore/dex.h:71-76` — `CMPOffer(const CMPTransaction&)` stores `BTC_desired_original(tx.amount_desired)` (int64_t) and `min_fee(tx.min_fee)`.
- `src/omnicore/dex.cpp:536-544,558-563` — `DEx_payment` only guards `0 == amountDesired`; a negative value flows into `calculateDExPurchase`.

**Triggering scenario (amounts).** A seller broadcasts a Type 20 `TradeOffer` (V0 or V1 `NEW`) with `amount_desired = 2^63 = 9223372036854775808` and any `amount for sale > 0`. The field is preserved verbatim by parsing (`amount_boundaries_tests.cpp:68-87`), wraps to `int64_t` `-9223372036854775808` in `DEx_offerCreate`, and is stored in the offer. The offer is valid on-chain. When a buyer accepts and a BTC payment arrives:

- `DEx_payment` reads `amountDesired = -9223372036854775808`; the `0 == amountDesired` guard does not fire.
- `calculateDExPurchase` (dex.cpp:479-491) calls `ConvertTo256(amountDesired)` → `assert(number >= 0)` (`uint256_extensions.h:49`). In a debug build this aborts the node; in a release build the `static_cast<uint64_t>` of the negative value yields `2^63`, so `ceil(amountPaid * amountOffered / 2^63)` ≈ 0 — the buyer sends BTC and receives ~0 tokens.

**Severity / classification.** **Medium, live defect** on mainnet, because `AMOUNTBOUNDS_FEATURE_BLOCK` is still `NEVER_ACTIVATED_BLOCK` (`rules.cpp:281`). It requires a deliberately malformed offer and a buyer who accepts it, so it is a value-theft/DoS *vector* rather than an accidental loss. It is the already-documented "KNOWN HAZARD" in `tx.h:68-75`, and the December 2026 `FEATURE_AMOUNTBOUNDS` gate (`tx.cpp:2087-2094`) is the consensus-gated fix — but that gate is inert on mainnet today. **Recommended:** keep this as the top item on the path to activating `FEATURE_AMOUNTBOUNDS` on mainnet (a separate, explicit activation-height change per the AGENTS.md consensus rules).

---

## F2 — Legacy DEx `calculateDesiredBTC` / `calculateDExPurchase` do uint64 math before converting to double (CONFIRMED, low, latent/hardening)

**Where.** `src/omnicore/dex.cpp:147-160` (`legacy::calculateDesiredBTC`) and `:450-465` (`legacy::calculateDExPurchase`).

```cpp
uint64_t amount_des  = static_cast<uint64_t>(amountDesired);
uint64_t balanceReallyAvailable = static_cast<uint64_t>(amountAvailable);
double BTC;
BTC = amount_des * balanceReallyAvailable;   // uint64_t * uint64_t wraps modulo 2^64
BTC /= (double) nValue;
```

The product is computed in 64-bit unsigned arithmetic *before* promotion to `double`, so any `amount_des * balanceReallyAvailable > 2^64-1` wraps. The legacy `calculateDExPurchase` has the same shape (`BTC_paid / BTC_desired_original` with a `double` built from already-narrow integers).

**Triggering scenario.** Pre-`DEXMATH` only: a seller over-offers (offers more tokens than their balance), triggering the legacy adjustment path in `DEx_offerCreate` (`dex.cpp:234-246`). With `amountDesired = 2^33` BTC-sat and `balanceReallyAvailable = 2^33` willets (both individually far below INT64_MAX), the uint64 product wraps and the recomputed `amountDesired` is garbage.

**Severity / classification.** **Low, latent/hardening.** On mainnet `DEXMATH_FEATURE_BLOCK = 395000` is long activated, so `DEx_offerCreate` rejects over-offers at `dex.cpp:222-228` before this code runs, and `DEx_payment` uses the integer `calculateDExPurchase` at `dex.cpp:558-562`. The legacy functions are dead consensus code on mainnet (reachable only in a hypothetical pre-block-395000 resync, which the current params make impossible). Flagged for completeness: if this code is ever removed, the floating-point helpers can go with it.

---

## F3 — DEx address prefix matching (`find(addressSeller) == 0`) is not delimiter-bounded (CONFIRMED, low, latent/hardening)

**Where.** `src/omnicore/dex.cpp:49-53` (`DEx_hasOffer`) and `:68-93` (`DEx_getTokenForSale`, prefix test at line 71).

Both iterate `my_offers` (keys `"<addr>-<propertyId>"`) and test `offer.first.find(addressSeller) == 0` — a raw string prefix test that ignores the `-` separator. A short address that is a byte-for-byte prefix of a longer address matches the longer address's key.

**Triggering scenario (concrete).** On a network where `FEATURE_FREEDEX` is active, let seller `1ABC` hold no offer and seller `1ABCxyz…` hold an offer for property 42 (key `"1ABCxyz…-42"`). `DEx_hasOffer("1ABC")` returns true and blocks `1ABC` from creating an offer; `DEx_getTokenForSale("1ABC")` parses the wrong key and returns token 42, after which `DEx_payment`'s precise `DEx_getAccept("1ABC", 42, buyer)` lookup finds no accept and the payment fails.

**Severity / classification.** **Low, latent/hardening.** It is a denial-of-service / misassociation only — no value can be redirected, because the subsequent accept/payment lookups use the exact composite key, not a prefix. Crucially, on **mainnet** `FREEDEX_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK`, so `DEx_hasOffer` is dead (`dex.cpp:207-211`) and `DEx_getTokenForSale` is dead (`dex.cpp:521-527`, the else-branch never runs); the bug is only reachable on testnet/regtest where `FREEDEX_FEATURE_BLOCK = 0`. Hardening suggestion: `offer.first.compare(0, addressSeller.size()+1, addressSeller + "-") == 0` or a proper parse of the key.

---

## F4 — MetaDEx `x_Trade` has no self-trade guard (CONFIRMED, informational)

**Where.** `src/omnicore/mdex.cpp:133-335`. The matching loop compares properties and prices but never compares `pnew->getAddr()` with `pold->getAddr()`.

**Analysis.** A user's incoming order can match the user's own resting order. Because the transfers are keyed by address+property, the payment leg nets to zero and the "sold" leg moves the user's own tokens out of `METADEX_RESERVE` back into `BALANCE` — i.e. self-trading acts as an unadvertised way to shrink or unwind one's own resting order. With `FEATURE_FEES` retired on mainnet (F8) there is no fee to self-inflict. No external party gains or loses, so this is **informational**, not a value bug. Note it is deliberate-looking upstream behaviour (the Omni matching engine historically did not distinguish maker/taker identity) and should not be "fixed" without a consensus decision.

---

## F5 — Rounding direction in DEx and MetaDEx (CONFIRMED, informational — documented inherited design)

**Where.** `src/omnicore/dex.cpp:468-491` (`calculateDExPurchase`, round **up**, favouring the buyer) and `src/omnicore/mdex.cpp:204-244` (`x_Trade`: `iCouldBuy` floored, `iWouldPay` = `DivideAndRoundUp`, both favouring the seller).

**Analysis.**

- **DEx:** `ceil(amountPaid * amountOffered / amountDesired)` hands the buyer up to one extra willet (1e-8 of a divisible token) per payment. This is deliberate and documented ("not exploitable due to transaction fees"): each payment is a real BTC transaction, and the gain is bounded by one willet per fill. Pinned by `dex_purchase_tests.cpp:59-64` (e.g. `calculateDExPurchase(200000000000000001, 1000000000000000000, 500000000000000000) == 100000000000000001`).
- **MetaDEx:** the buyer's received amount is floored and the buyer's payment is ceiled, so the fractional remainder (dust) stays with the seller; the `xEffectivePrice > pnew->inversePrice()` guard (`mdex.cpp:235-240`) then refuses the fill if the rounded-up price exceeds the buyer's limit. This is the documented "rounding is always in favour of the maker" policy.

**Severity / classification.** **Informational.** Neither direction lets a party exceed the amounts the terms promise by more than one representable unit per fill, and both are inherited, documented behaviour. The one caveat worth recording: the MetaDEx "skip the whole fill when the rounded-up price crosses the taker's limit" behaviour (rather than retrying with a smaller `nCouldBuy`) can leave a smaller-but-valid fill unexecuted; the taker's limit is still never violated, so this is a matching-quality nuance, not a safety defect.

---

## F6 — `calculateFundraiser` max-token capping pro-rates user/issuer correctly (LEAD → no defect found)

**Where.** `src/omnicore/sp.cpp:314-335`.

**Analysis.** When `totalTokens + createdTokens_int + issuerTokens_int > INT64_MAX`, the remaining capacity `maxCreatable` is split by `ratio = (created) * 1e20 / maxCreatable`, then `issuerTokens_int = issuerTokens_int * 1e20 / ratio = floor(issuer * maxCreatable / total)` and `createdTokens_int = maxCreatable - issuerTokens_int`. The user absorbs the truncation remainder and the crowdsale is closed. I traced the arithmetic and verified it against `crowdsale_participation_tests.cpp:339-354` (`max_close_prorates_user_and_issuer`: 1000 user + 100 issuer against 500 remaining → 455/45). The intermediate `arith_uint256` values are 256-bit, so no overflow. **No defect found.** Only note: this branch is effectively unreachable in practice (a single crowdsale would have to approach 9.2e18 total tokens), so it is latent-by-construction.

---

## F7 — Crowdsale per-participation truncation destroys sub-unit dust; issuer bonus is recovered at close (CONFIRMED, informational)

**Where.** `src/omnicore/sp.cpp:253-339` (`calculateFundraiser`), `:200-236` (`GetMissedIssuerBonus`).

**Analysis.**

- User tokens: `createdTokens_int = floor(amtTransfer_satoshi * numProps * (1+bonus) / 1e8)`. For a divisible crowdsale the loss per participation is `< 1` satoshi; for an indivisible crowdsale it is `< 1` indivisible unit. This dust is destroyed (credited to nobody), not captured.
- Issuer tokens: `issuerTokens_int = floor(userTokens * issuerPerc / 100)`, truncated per participation, so the issuer's per-participation credit is always `<=` the exact bonus. `GetMissedIssuerBonus` (`sp.cpp:200-236`) recomputes `floor(userCreated * issuerPerc / 100)` and credits the accumulated difference at close/expiry (`sp.cpp:444-457` expiry, `tx.cpp:2632-2643` close). So the issuer eventually receives the exact bonus; only the user's dust is destroyed.
- The issuer percentage is an uncapped `uint8_t` (`sp.cpp:285-287`; pinned by `crowdsale_participation_tests.cpp:379-388` "255 %"), but it is chosen by the issuer at creation of their own token, so it is a parameter, not a bug.

**Severity / classification.** **Informational.** Inherent to the inherited integer design; the only value destruction is per-participation sub-unit dust on the user side, which is bounded and immaterial.

---

## F8 — MetaDEx 0.05% fee strip is dead on mainnet (CONFIRMED, informational context)

**Where.** `src/omnicore/mdex.cpp:265-279`.

**Analysis.** The fee is applied only when `FEATURE_FEES` is active *and* both sides of the trade are non-Omni (`> OMNI_PROPERTY_TMSC`). On mainnet `FEES_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK` and the feature is Phase-1 retired (`rules.cpp:277`; see also the retirement commit `4355da5bd0`). So the whole fee block, including the `buyer_amountGot / 2000` truncation and the `pDbFeeCache->AddFee` call, is unreachable on mainnet. The accounting itself is internally consistent when it does run (reserve debit = buyer credit + fee), so there is nothing further to flag beyond "retired path".

---

## Commands run

| Command / check | Output summary |
|---|---|
| `git branch --show-current` | `deepseek/20261219-1729-inherited-dex` |
| `git log --oneline -- src/omnicore/{dex,mdex,sp,rules}.cpp` | most recent touches are unrelated features; arithmetic untouched |
| `git blame -L 253,253 src/omnicore/sp.cpp` → `git log -1 <sha>` | `calculateFundraiser` = `976f6b2040` "Omni source/res files" (2019-07-31) — inherited |
| `git blame -L 133,133 src/omnicore/mdex.cpp` → `git log -1 <sha>` | `x_Trade` = `976f6b2040` — inherited |
| `git blame -L 497,497 src/omnicore/dex.cpp` → `git log -1 <sha>` | `DEx_payment` = `976f6b2040` — inherited |
| `git log --oneline -S FEATURE_AMOUNTBOUNDS -- src/omnicore/{rules.h,tx.cpp}` | `afca8c01b3` (2026-12-11) + `3403aa2906` (2026-12-12) — Dec-2026 wave (excluded) |
| `git grep -n "DEXMATH_FEATURE_BLOCK\|FEES_FEATURE_BLOCK\|FREEDEX_FEATURE_BLOCK\|AMOUNTBOUNDS_FEATURE_BLOCK" src/omnicore/rules.cpp` | mainnet: 395000 / `NEVER_ACTIVATED` / `NEVER_ACTIVATED` / `NEVER_ACTIVATED` |
| `git grep -n calculateDesiredBTC src/omnicore` | legacy form used only at `dex.cpp:240`; integer form used only in RPC (`rpc.cpp`, `rpctx.cpp`, `rpctxobject.cpp`) |
| `Test-Path src/omnicored; src/test/test_omnicore; src/bitcoind` | all `False` — no binary present; suites not run |

# Summary

| # | Area | Severity | Live / latent |
|---|---|---|---|
| F1 | DEx `amount_desired`/`min_fee` int64 wrap → negative-price offer | medium (documented known hazard) | **live on mainnet** (amount-bound gate not activated) |
| F2 | Legacy DEx double-math uint64 overflow | low | latent (dead post-`DEXMATH`) |
| F3 | DEx address prefix match not delimiter-bounded | low | latent (testnet/regtest only) |
| F4 | MetaDEx self-trading unguarded | informational | live (benign) |
| F5 | DEx/MetaDEx rounding direction & dust | informational | live (documented) |
| F6 | `calculateFundraiser` max-token capping | none | latent |
| F7 | Crowdsale dust truncation / issuer-bonus recovery | informational | live (documented) |
| F8 | MetaDEx 0.05% fee path | informational | dead on mainnet (retired) |

The one item that rises above "hardening" is **F1**: the inherited DEx amount-field wrapping is a live mainnet hazard today precisely because the December 2026 `FEATURE_AMOUNTBOUNDS` guard that would close it is still `NEVER_ACTIVATED_BLOCK` (`rules.cpp:281`). Everything else in this slice is either dead code, a documented inherited design choice, or benign. No critical or high finding.
