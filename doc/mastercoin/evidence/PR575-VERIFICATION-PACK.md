# PR #575 verification pack — inherited-code audit 4 (DEx, MetaDEx, crowdsales)

- **Source report (pinned):** PR #575, branch
  `deepseek/20261219-1729-inherited-dex`, head
  `6c36e150cb9f6ffda8d808e2b2ab92140456e9e6`
  ("deepseek: inherited-code audit 4 — DEx, MetaDEx and crowdsales").
  The report is the single file
  `doc/mastercoin/rereview/INHERITED-AUDIT-4-DEX-METADEX-CROWDSALE.md`
  (179 lines, the branch's only diff vs its base).
- **Code verified against:** current `main` at
  `4eb25ceb36cfa81f9d6d4153c16f924d63aebf8c` (origin/main at verification
  time). The PR branch's base is `704abf771ac3b2dff118adabe42efa794727ff8e`;
  `git diff origin/main -- src/omnicore/dex.cpp src/omnicore/dex.h
  src/omnicore/mdex.cpp src/omnicore/sp.cpp src/omnicore/tx.cpp
  src/omnicore/tx.h src/omnicore/rules.cpp
  src/omnicore/uint256_extensions.h` is empty, so every `file:line`
  below is valid on both the PR head and current `main`.
- **Verifier:** Muse independent verification lane (not the report
  author, not a worker of the report author). DeepSeek's findings were
  treated as leads; each was re-traced in the code on `main`.
- **Method:** static source inspection in full context, cross-checked
  against the unit tests that pin the behaviour, plus independent
  arithmetic spot-checks (Python one-liner, reproduced in the last
  section). No `omnicored` / `test_omnicore` binary exists in this
  checkout (`Test-Path` all `False`, corroborating the report's own
  Commands-run table) and no build was attempted in this sandbox, so
  no suite was executed — this matches the report's stated method.
  Every runtime consequence below that depends on build flags or an
  exception escaping a call stack is marked unverified rather than
  asserted.
- **Marks:** CONFIRMED (the code does what the report claims),
  WRONG (the code does not do what the report claims — actual
  behaviour shown), UNVERIFIABLE (named missing evidence). Where a
  finding is right in substance but wrong in a cited detail, the mark
  covers the substance and the correction is spelled out; where one
  numbered finding bundles two claims with different truth values it
  is split (F2a/F2b, F6a/F6b).

## Confirmed defect, stated plainly (the top of the pack)

**One live defect is confirmed, and it is the report's F1. No new
critical or high defect was found, by the report or by this
verification.**

F1, restated from the code: a Type 20 TradeOffer whose
`amount_desired` or `min_fee` 8-byte field exceeds `INT64_MAX` is
consensus-valid today and is stored as a **negative** `int64_t` in
the resulting DEx sell offer. The fields are parsed as `uint64_t`
(`src/omnicore/tx.h:121-123`); `logicMath_TradeOffer` range-checks
only `nValue` (`src/omnicore/tx.cpp:2075-2078`) and checks
`amount_desired`/`min_fee` solely behind `FEATURE_AMOUNTBOUNDS`
(`src/omnicore/tx.cpp:2087-2094`), which sits at
`NEVER_ACTIVATED_BLOCK` on mainnet (`src/omnicore/rules.cpp:281`).
The `uint64_t` values therefore convert implicitly to the `int64_t`
parameters of `DEx_offerCreate`/`DEx_offerUpdate` at
`src/omnicore/tx.cpp:2115,2117,2151,2155`; `DEx_offerCreate`'s only
sanity checks are `paymentWindow == 0`, `amountDesired == 0`, and
offer-already-exists (`src/omnicore/dex.cpp:196-204`), so a wrapped
negative `amountDesired` is stored via
`CMPOffer(block, amountOffered, propertyId, amountDesired, …)`
(`src/omnicore/dex.cpp:253`, fields at `src/omnicore/dex.h:40-41`).

Its **real severity is medium**, as the report says, but for slightly
different reasons than the report's "value-theft" framing:

1. The stored negative price reaches `ConvertTo256`
   (`assert(number >= 0)`, `src/omnicore/uint256_extensions.h:49`)
   on two independent paths: a BTC payment via `DEx_payment` →
   `calculateDExPurchase` (`src/omnicore/dex.cpp:536-544,558-559,482-484`),
   and ordinary offer-display RPCs via the integer
   `calculateDesiredBTC` (`src/omnicore/rpc.cpp:2301,2329`, fed by
   `getBTCDesiredOriginal()` at `src/omnicore/rpc.cpp:2284`;
   `src/omnicore/rpctx.cpp:1063`). On any build where `assert` is
   live, either path aborts the node — a consensus-path (payment)
   and RPC-path (listing) denial of service triggered by one
   malformed-but-valid offer. This checkout's `configure.ac` /
   `src/Makefile.am` define no `NDEBUG`, so asserts are live in a
   default build; whether the shipped release binaries were built
   with `NDEBUG` is **unverified** (see "What remains unverified").
2. A wrapped `min_fee` silently disables the seller's own minimum-fee
   requirement: `feePaid < offer.getMinFee()` is never true against a
   negative `min_fee` (`src/omnicore/dex.cpp:349-352`). Self-harm by
   the offer creator, but it means the stored offer does not mean
   what its fields say.
3. The "buyer sends BTC and receives ~0 tokens" consequence is real
   arithmetic in an `NDEBUG` build (the negative reinterprets as its
   `2^64` complement, e.g. `2^63`), but a buyer who inspects the
   offer first sees an absurd/negative price — except that RPC
   display of that price is itself the crash path in (1), and
   `bitcoindesired` is formatted from the negative value
   (`src/omnicore/rpc.cpp:2308`, `src/omnicore/rpctxobject.cpp:427`).
   "Theft from a careless buyer" overstates it; "a valid offer whose
   stored terms are nonsense and whose use can abort nodes"
   states it.

The fix path already exists and is consensus-gated, exactly as the
report recommends: activate `FEATURE_AMOUNTBOUNDS` on mainnet by a
separate explicit height (`src/omnicore/tx.cpp:2087-2094`,
`src/omnicore/rules.cpp:281`; hazard documented at
`src/omnicore/tx.h:68-75`). This pack makes no code change — per the
job, report only.

## Finding-by-finding verification

| # | Report claim (short) | Mark | Real severity | Live on mainnet? |
|---|---|---|---|---|
| F1 | DEx `amount_desired`/`min_fee` > INT64_MAX wrap negative into stored offer | **CONFIRMED** | medium (DoS/robustness) | yes |
| F2a | `legacy::calculateDesiredBTC` multiplies in uint64 before double | **CONFIRMED** | low | no (pre-395000 replay only) |
| F2b | `legacy::calculateDExPurchase` has "the same shape" | **WRONG** | — | no |
| F3 | DEx address prefix match not delimiter-bounded | **CONFIRMED** (example unrealistic) | low | consensus: no; wallet RPC: yes |
| F4 | MetaDEx `x_Trade` has no self-trade guard | **CONFIRMED** | informational | yes, benign |
| F5 | DEx rounds buyer-up, MetaDEx rounds maker-up | **CONFIRMED** | informational | yes, documented |
| F6a | `calculateFundraiser` cap pro-rates user/issuer correctly | **CONFIRMED** | none | latent branch |
| F6b | "No defect found" for the cap branch as a whole | **WRONG** (edge throws) | low, latent | unreachable in practice |
| F7 | Crowdsale dust truncated; issuer bonus recovered at close | **CONFIRMED** (one caveat) | informational | yes, documented |
| F8 | MetaDEx 0.05% fee strip dead on mainnet | **CONFIRMED** | informational | no (testnet/regtest: live) |
| — | Activation table governing the audit | **CONFIRMED** | — | — |
| — | Unit/functional suites not run; no binary present | **CONFIRMED** | — | — |

### Activation table — CONFIRMED

Every value in the report's table matches `CMainConsensusParams`:
`MSC_DEX_BLOCK = 290630`, `MSC_METADEX_BLOCK = 400000`
(`src/omnicore/rules.cpp:259,263`), `DEXMATH_FEATURE_BLOCK = 395000`,
`TRADEALLPAIRS_FEATURE_BLOCK = 438500`
(`src/omnicore/rules.cpp:274,276`), `FEES_FEATURE_BLOCK`,
`FREEDEX_FEATURE_BLOCK`, `AMOUNTBOUNDS_FEATURE_BLOCK` all
`NEVER_ACTIVATED_BLOCK` (`src/omnicore/rules.cpp:277,279,281`). The
report correctly derives which paths are live from these.

### F1 — CONFIRMED, medium, live (with two citation corrections)

Fully traced at the top of this pack. Two of the report's citations
need correcting, neither of which changes the conclusion:

- The report cites the `CMPOffer(const CMPTransaction&)` constructor
  (`src/omnicore/dex.h:71-76`) as the storage site. The live create
  path does not use that constructor: `DEx_offerCreate` stores via
  `CMPOffer(block, amountOffered, propertyId, amountDesired,
  minAcceptFee, paymentWindow, txid)` (`src/omnicore/dex.cpp:253`,
  constructor at `src/omnicore/dex.h:62-69`). The wrap happens one
  step earlier, at the `DEx_offerCreate`/`DEx_offerUpdate` call
  boundary itself (`src/omnicore/tx.cpp:2115,2117,2151,2155` →
  `src/omnicore/dex.cpp:190,300`). The report's opening sentence —
  "the widening happens at the call site" — is the accurate version
  of its own finding; the `dex.h:71-76` bullet is a detour.
- `DEx_payment` does not read the offer directly; it reads the
  accept, whose `BTC_desired_original` was copied from the offer at
  accept creation (`src/omnicore/dex.cpp:369`), then guards only
  `0 == amountDesired` (`src/omnicore/dex.cpp:536-544`). Same flow,
  one more hop than the report shows.

Parsing-preserves-the-value is pinned exactly as the report says:
`src/omnicore/test/amount_boundaries_tests.cpp:70-87` iterates
`{0, INT64_MAX, INT64_MAX+1}` for the TradeOffer payload, with the
"KNOWN HAZARD" comment at lines 81-82. The payment caller passes the
real BTC output value (`src/omnicore/omnicore.cpp:1357`), so the
release-build arithmetic the report sketches
(`ceil(amountPaid × amountOffered / 2^63)`) is reachable as
described; my spot-check reproduced it (1 BTC paid for a 1.0-token
offer at desired `2^63` purchases exactly 1 willet). Whether the
consequence in shipped binaries is abort or ~0-credit depends on
`NDEBUG` — UNVERIFIABLE from source alone; the report presents it
as a clean debug/release dichotomy without checking the build
flags, and this checkout defines no `NDEBUG` in
`configure.ac`/`Makefile.am`/`src/Makefile.am`.

### F2 — split: F2a CONFIRMED, F2b WRONG, plus a reachability correction

**F2a — `legacy::calculateDesiredBTC` (`src/omnicore/dex.cpp:147-160`):
CONFIRMED.** `BTC = amount_des * balanceReallyAvailable;` (line 155)
multiplies two `uint64_t` values in `uint64_t` arithmetic and only
then converts to `double`; products above `2^64−1` wrap modulo
`2^64`. The report's example verifies: `2^33 × 2^33 mod 2^64 = 0`
(spot-check section).

**F2b — `legacy::calculateDExPurchase` (`src/omnicore/dex.cpp:450-465`):
WRONG as described.** This function has no `uint64_t` multiplication
at all: it converts to `double` first (`const double
BTC_desired_original = acceptBTCDesired;` lines 456-457), then
divides and multiplies in floating point (`double perc_X = (double)
BTC_paid / BTC_desired_original; double Purchased =
offer_amount_original * perc_X;` lines 459-460) and rounds via
`rounduint64` (`src/omnicore/convert.cpp:9-12`, `fabsl` + `roundl`).
Its defect class is 53-bit-mantissa precision loss and
round-half-away behaviour, not modulo-2^64 wrap. "The same shape"
does not hold.

**Reachability correction (applies to both):** the report says the
legacy path is "reachable only in a hypothetical pre-block-395000
resync, which the current params make impossible". That is
incorrect. Feature activation is by block height
(`IsFeatureActivated(FEATURE_DEXMATH, block)`,
`src/omnicore/dex.cpp:222,558`), so every from-genesis sync and
every `-reparse` executes the legacy branch
(`src/omnicore/dex.cpp:234-246` over-offer adjustment,
`src/omnicore/dex.cpp:560-563` payment fallback) for historical
blocks below 395000. The wrap is therefore not hypothetical-dead
code; it is deterministic consensus history. That cuts the opposite
way from the report's hardening suggestion: "fixing" the wrap would
fork state for any node resyncing mainnet history. Low severity as
**do-not-touch**, not low as "remove when convenient".

### F3 — CONFIRMED as a code pattern, low (trigger example unrealistic; one live caller missed)

The prefix tests are exactly as cited: `offer.first.find(addressSeller)
== 0` at `src/omnicore/dex.cpp:50` (`DEx_hasOffer`) and
`src/omnicore/dex.cpp:71` (`DEx_getTokenForSale`), over keys built as
`"%s-%d"` (`src/omnicore/dex.h:19-22`). No `-` delimiter is checked.
The subsequent exact-key lookups (`DEx_getOffer`,
`src/omnicore/dex.cpp:100-110`; `DEx_getAccept`,
`src/omnicore/dex.cpp:127-137`) confirm the report's "no value can be
redirected" assessment — worst case is a false positive that blocks
an offer or mis-parses a token id, then fails safe.

Two corrections:

- The concrete trigger (`1ABC` vs `1ABCxyz…`) uses strings that are
  not valid Bitcoin addresses. Sender addresses in this code come
  from parsed transaction scripts; a real collision needs **two
  valid checksum-bearing addresses** (Base58Check / Bech32) where
  one is a byte-prefix of the other. The report exhibits no such
  pair, and constructing one is a checksum-grinding exercise, so
  real-world exploitability is lower than the example suggests. The
  pattern is still worth the one-line hardening the report proposes,
  behind the same consensus care.
- "Dead on mainnet" is true for the two **consensus** call sites the
  report cites (`src/omnicore/dex.cpp:207-211`,
  `src/omnicore/dex.cpp:513-527`, both behind `FEATURE_FREEDEX`),
  but `DEx_hasOffer` has a third, ungated caller the report missed:
  `RequireNoOtherDExOffer` (`src/omnicore/rpcrequirements.cpp:180-186`),
  used when *creating* a trade-offer RPC transaction. That path is
  wallet-side tooling, not consensus — it can only make the local
  node refuse to build its own user's transaction — so the
  classification (low, latent) stands, but "dead" should read "dead
  in consensus, live in local tx-creation".

### F4 — CONFIRMED, informational

`x_Trade` (`src/omnicore/mdex.cpp:133-335`) matches on price
(lines 159-161) and mirrored properties (lines 175-178) and never
compares `pnew->getAddr()` against `pold->getAddr()`; the only
address comparisons in the file are in the cancel paths
(`src/omnicore/mdex.cpp:548,597,654`). The netting the report
describes is exact: for a self-match the payment leg debits and
credits the same tally (`src/omnicore/mdex.cpp:282-283`,
`pnew->getProperty() == pold->getDesProperty()`), and the sold leg
moves the maker's own tokens `METADEX_RESERVE` → `BALANCE`
(`src/omnicore/mdex.cpp:286-287`), i.e. a self-unwind. Agreed
informational — and agreed it must not be "fixed" without a
consensus decision, since order-insertion goes straight through
`x_Trade` (`src/omnicore/mdex.cpp:484-517`) and any maker/taker
identity rule changes matching semantics. One consequence the
report does not mention: the self-match is still recorded as a
trade (`pDbTradeList->recordMatchedTrade`,
`src/omnicore/mdex.cpp:311`), so it can manufacture trade history /
volume. Still informational; noted for completeness.

### F5 — CONFIRMED, informational

- DEx integer purchase rounds up in the buyer's favour:
  `DivideAndRoundUp(amountPaid × amountOffered, amountDesired)`
  (`src/omnicore/dex.cpp:479-491`), with the "not exploitable due to
  transaction fees" rationale in the doc comment at lines 468-478.
  The report's pinned example is exact:
  `calculateDExPurchase(200000000000000001, 1000000000000000000,
  500000000000000000) == 100000000000000001`
  (`src/omnicore/test/dex_purchase_tests.cpp:64`; reproduced
  arithmetically in the spot-check).
- MetaDEx rounds in the maker's favour on both legs:
  `iCouldBuy` is integer-division floored
  (`src/omnicore/mdex.cpp:208-215`), `iWouldPay` is
  `DivideAndRoundUp` (`src/omnicore/mdex.cpp:228-229`), and the fill
  is **skipped entirely** (`++offerIt; continue`,
  `src/omnicore/mdex.cpp:235-240`) when the rounded-up effective
  price crosses the taker's inverse-price limit — no retry at a
  smaller size, exactly the matching-quality caveat the report
  records. Post-conditions at `src/omnicore/mdex.cpp:253-258`
  assert the limits are never crossed, consistent with
  "nuance, not safety defect".

### F6 — split: pro-ration CONFIRMED, "no defect" WRONG at the edge

**F6a — the pro-ration itself: CONFIRMED.** In the
`newTotalCreated > max_int64` branch (`src/omnicore/sp.cpp:314-335`),
`ratio = created × precision_ × satoshi_precision_ / maxCreatable`
(lines 319-321, i.e. `created × 10^20 / maxCreatable`),
`issuerTokens_int` becomes
`floor(issuer × maxCreatable / created)` (lines 324-326), and the
user takes the remainder `maxCreatable − issuerTokens_int`
(line 331), absorbing the truncation. This reproduces the pinned
test `max_close_prorates_user_and_issuer` — 1000 user + 100 issuer
against 500 remaining → 455 / 45
(`src/omnicore/test/crowdsale_participation_tests.cpp:339-354`) and
my independent recomputation (spot-check: `45 455`). All arithmetic
is `arith_uint256`; no overflow in this branch. The report's algebra
is right.

**F6b — "no defect found": WRONG for the boundary the branch itself
creates.** The cap test is strict (`> max_int64`), and the pinned
test `near_max_without_close` explicitly leaves a crowdsale **open**
when a purchase lands exactly on `INT64_MAX`
(`src/omnicore/test/crowdsale_participation_tests.cpp:332-336`). A
further participation against `totalTokens == INT64_MAX` then
enters the branch with `maxCreatable = 0`
(`src/omnicore/sp.cpp:315`) and divides by it at
`src/omnicore/sp.cpp:321`. `arith_uint256` division by zero
`throw uint_error("Division by zero")` (`src/arith_uint256.cpp`,
`base_uint::operator/=`), and this verification found no
`uint_error` handler on the participation path
(`logicHelper_CrowdsaleParticipation`, `src/omnicore/tx.cpp:1546-1622`
→ `calculateFundraiser`). Practical severity is still **low/latent** —
it needs a single crowdsale to have issued exactly 9.2×10^18 base
units, the same "unreachable in practice" the report notes for the
branch as a whole — but "verified, no defect" should read
"verified for `maxCreatable > 0`; the `maxCreatable == 0` edge
throws". Whether that throw aborts block processing or is caught
higher up is UNVERIFIABLE without a binary (below).

### F7 — CONFIRMED, informational (one caveat the report omits)

Per-participation truncation is real on both legs, through the
sequential floored divisions at `src/omnicore/sp.cpp:300-310`
(the report's one-line `floor(…)` formulas are a fair summary;
precisely, user tokens are `createdTokens / precision_ /
satoshi_precision_` with `createdTokens` built at lines 293-298
including the `inflateAmount` ×10^8 shift for indivisible-fuelled
sales, set by the caller at `src/omnicore/tx.cpp:1575`). Issuer
recovery is as described: `GetMissedIssuerBonus` recomputes
`floor(userCreated × percentage / 100) − alreadyCredited`
(`src/omnicore/sp.cpp:200-236`) and is credited at expiry
(`src/omnicore/sp.cpp:444-457`) and at manual close
(`src/omnicore/tx.cpp:2632-2644`). The uncapped `uint8_t` issuer
percentage is confirmed end to end: parsed as one byte
(`src/omnicore/tx.h:113`), stored without any cap check in
`logicMath_CreatePropertyVariable` (`src/omnicore/tx.cpp:2490-2584`,
stored at line 2573), and pinned at 255%
(`src/omnicore/test/crowdsale_participation_tests.cpp:379-388`).

Caveat: "the issuer eventually receives the exact bonus" fails at
the token cap. `GetMissedIssuerBonus` clamps the top-up to the
remaining `INT64_MAX` capacity (`src/omnicore/sp.cpp:228-233`), and
a maxed-out crowdsale credits no missed bonus at all
(`eraseMaxedCrowdsale`, `src/omnicore/sp.cpp:384-415` — "no
calculate fractional calls here", line 412). Same unreachable-in-
practice territory as F6; informational either way.

### F8 — CONFIRMED, informational

The fee strip (`src/omnicore/mdex.cpp:265-279`) runs only under
`FEATURE_FEES` and only when both properties exceed
`OMNI_PROPERTY_TMSC` (line 267); `tradingFee = buyer_amountGot / 2000`
(line 269, 0.05%, floored), buyer credited net, seller reserve
debited gross, difference to `pDbFeeCache->AddFee`
(lines 272-275, settled at lines 286-287) — internally conserved,
as the report says. Mainnet-dead is doubly confirmed:
`FEES_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK`
(`src/omnicore/rules.cpp:277`) **and** mainnet activation of
retired features is refused outright (`IsFeatureRetired` includes
`FEATURE_FEES`, `src/omnicore/rules.cpp:622-624,633-637`; the
report's cited retirement commit `4355da5bd0` exists:
"enforce Phase 1 mainnet retirement of FEATURE_BETTING &
FEATURE_FEES (#123)"). Worth adding to the report's record: the
same block is **live** wherever `FEES_FEATURE_BLOCK = 0` —
testnet/regtest params (`src/omnicore/rules.cpp:334,391`) — so the
accounting is exercised in test environments, just never on
mainnet.

## Observations (things the audit missed in the same surface)

These came out of the verification reading. They are **not** verdicts
on report findings and none is fixed here (report-only job). Each is
a lead for a separate issue if a maintainer wants it.

- **O1 — F1's blast radius includes read-only RPCs.** The report
  traces the negative price only through `DEx_payment`. The same
  stored value reaches `ConvertTo256` via the integer
  `calculateDesiredBTC` (`src/omnicore/dex.cpp:169-182`) from
  `src/omnicore/rpc.cpp:2301` (offer listing, fed from
  `selloffer.getBTCDesiredOriginal()` at line 2284),
  `src/omnicore/rpc.cpp:2329` (amount-to-pay for an accept), and
  `src/omnicore/rpctx.cpp:1063` (payment-tx construction). A node
  operator merely *listing* a wrapped offer hits the same
  assert/divide path as a paying buyer. This strengthens, and is
  folded into, F1 above.
- **O2 — `calculateDExPurchase` casts before the caller's cap.**
  `ConvertTo64` (`assert(number <= max_int64)`, then `GetLow64()`,
  `src/omnicore/uint256_extensions.h:56-60`) runs **inside**
  `calculateDExPurchase` (`src/omnicore/dex.cpp:490`), while the
  "buyer gets at most what's in the accept" cap runs afterwards in
  `DEx_payment` (`src/omnicore/dex.cpp:574-579`). A payment that is
  huge relative to `amountDesired` (e.g. an offer with
  `amountDesired` = 1 satoshi and a large `amountOffered`, overpaid
  by the buyer; `amountPaid` is a genuine BTC output value,
  `src/omnicore/omnicore.cpp:1357`) can make the 256-bit quotient
  exceed `INT64_MAX` before the cap ever sees it — abort in
  assert builds, `GetLow64` truncation (possibly negative, which
  `reduceAcceptAmountRemaining_andIsZero`
  (`src/omnicore/dex.h:175`) would *add back* to the
  remaining amount) in `NDEBUG` builds. Requires an absurd offer
  plus a massive overpayment, so low/latent, but it is the same
  surface and the same helper family as F1/F5 and the audit did
  not trace it. Needs a unit test to settle behaviour.
- **O3 — F6b's divide-by-zero throw (above, under F6).**
  `maxCreatable == 0` after an exactly-at-cap purchase →
  `ratio /= maxCreatable` throws `uint_error`. The audit verified
  the branch's algebra but not its zero edge.
- **O4 — Sub-unit crowdsale participation still transfers the
  investment.** `logicMath_SimpleSend` moves the sent tokens to
  the issuer and *then* calls `logicHelper_CrowdsaleParticipation`,
  ignoring its return value (`src/omnicore/tx.cpp:1666-1670`; also
  the SendAll path at `src/omnicore/tx.cpp:2888`). Inside, a
  participation so small that both token legs truncate to zero
  returns an error code that nobody checks
  (`src/omnicore/tx.cpp:1616-1619`). So for the dust case in F7
  the created-token dust is indeed "credited to nobody", but the
  *investment* is not destroyed — the issuer keeps it and the
  buyer receives nothing, in a transaction that is valid. Bounded
  by the dust economics the report describes (you can only lose
  what buys less than one base unit), hence informational, but
  "dust is destroyed" is true of only one side of the trade.
- **O5 — Minor method slip in the report (no finding impact).**
  The inherited-code provenance is dated 2019-07-31 in the report;
  the cited commit `976f6b2040` ("Omni source/res files") is dated
  2019-06-14 (`git log -1 --format=%ad 976f6b2040`; blame for e.g.
  `src/omnicore/sp.cpp:314-335` does resolve to it, as the report
  says). Cosmetic; recorded so the pack's citations are exact.

## What remains unverified

1. **No test suite was executed** — by the report or by this pack.
   No `omnicored`/`test_omnicore` binary exists in the checkout
   and no toolchain build was attempted in the sandbox. Every
   test citation above was read as source
   (`dex_purchase_tests.cpp`, `crowdsale_participation_tests.cpp`,
   `amount_boundaries_tests.cpp`), not run. A maintainer verdict
   that wants executed evidence should run, on current `main`:
   `make -C src test/test_omnicore` then
   `src/test/test_omnicore --run_test=dex_purchase_tests,crowdsale_participation_tests,amount_boundaries_tests --report_level=short`
   (Boost here rejects `--report_level=summary`, per AGENTS.md).
2. **F1's shipped-binary consequence (abort vs. wrap)** depends on
   whether release binaries are built with `NDEBUG`. Source in
   this checkout defines no `NDEBUG` (`configure.ac`,
   `Makefile.am`, `src/Makefile.am` searched), so a default build
   keeps the `assert` at `src/omnicore/uint256_extensions.h:49`
   live; the Guix release build flags were not inspected.
3. **F6b/O3's runtime outcome** — `uint_error` thrown from
   `src/omnicore/sp.cpp:321` with no handler found on the
   participation path by grep. Whether block processing catches
   it above `logicHelper_CrowdsaleParticipation` is unconfirmed;
   settling it needs either a full caller-chain exception audit
   (out of this pack's traced scope) or a regtest reproduction.
4. **O2's truncation outcome** in an `NDEBUG` build
   (`ConvertTo64` → negative purchased amount → accept-remaining
   grows) is traced statically only; it wants a
   `dex_purchase_tests` case with `amountPaid × amountOffered /
   amountDesired > INT64_MAX` before anyone quotes it as fact.
5. **F3's real-world trigger** — no pair of valid address strings
   in prefix relation was exhibited by the report or constructed
   here; the verification confirms the code pattern and its
   fail-safe aftermath, not a constructible mainnet instance.
6. Out of scope here, as in the report: LevelDB/consensus-hash
   serialisation of offers/accepts/crowdsales, downstream fee
   distribution, and the Core 32.1 port line. The Exodus
   reconstruction math (`calculateExodusPurchase`,
   `src/omnicore/sp.cpp:241-250`, mirroring
   `TXExodusFundraiser` at `src/omnicore/omnicore.cpp:689-696` —
   double bonus-percentage `rules.h:109`, `std::max(…, 0.0)`
   clamp) was spot-read during verification and nothing
   contradicted the report's no-finding for it, but it was not
   independently re-derived against historical Exodus data.

## Commands run (verification session)

| Command / check | Output summary |
|---|---|
| `git rev-parse HEAD`; `git log --oneline -3` | PR head `6c36e150cb9f…`, base `704abf771a…` |
| `git diff --stat origin/main...HEAD` | 1 file, +179 (the report only) |
| `git rev-parse origin/main` | `4eb25ceb36cf…` |
| `git diff origin/main -- <8 cited omnicore files> --stat` | empty — cited lines identical on `main` |
| `Select-String rules.cpp 'DEXMATH\|FEES\|FREEDEX\|AMOUNTBOUNDS\|…'` | mainnet 290630/400000/395000/438500/NEVER/NEVER/NEVER |
| `Select-String tx.cpp 'AMOUNTBOUNDS\|DEx_offerCreate\|…'` | gate at 2087-2094; calls at 2115/2117/2151/2155 |
| caller grep `DEx_hasOffer\|DEx_getTokenForSale\|calculateDesiredBTC` over `src/omnicore/*` | extra callers `rpcrequirements.cpp:183`, `rpc.cpp:2301,2329`, `rpctx.cpp:1063` (O1) |
| `git log -1 4355da5bd0`; `git blame -L 314,335 sp.cpp`; `git log -1 --format=%ad 976f6b2040` | retirement commit exists; blame → `976f6b2040`, dated 2019-06-14 |
| `Select-String configure.ac,Makefile.am,src/Makefile.am 'NDEBUG'` | no matches |
| `Test-Path src/omnicored{,.exe}, src/test/test_omnicore{,.exe}, src/bitcoind` | all `False` — suites not run |
| `python -c "…"` arithmetic spot-checks | `0` (F2a wrap `2^33·2^33 mod 2^64`); `100000000000000001` (F5 ceil, matches test line 64); `45 455` (F6a pro-ration); `1` (F1: 1 BTC @ desired `2^63`, 1.0 offered → 1 willet) |

## Bottom line for the verdict

The report is **substantially accurate and safe to sign from**:
its activation analysis, F1, F4, F5, F7 and F8 all check out
against current `main`, and its severity ordering is right — F1
(medium, live) is the only item above hardening, and there is no
critical/high in this slice. Sign with these corrections attached:
F2's second function does not wrap (F2b WRONG) and its legacy path
is live consensus history, not dead code; F3's example needs valid
addresses and has one live wallet-RPC caller; F6's "no defect" is
wrong at the exactly-at-cap edge, which throws (F6b); F1's
storage citation should point at `dex.cpp:253`, and its consequence
extends to read-only RPCs (O1). Two further latent leads in the
same surface (O2, O4) and the unverified items above want a binary
build and unit tests before anyone upgrades them from leads to
findings. No defect was fixed in this job and PR #575's branch was
not modified; this pack is stacked on it for evidence only.
