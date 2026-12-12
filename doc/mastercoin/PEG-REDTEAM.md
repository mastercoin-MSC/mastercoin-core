# Red team: the pegged-currency design settled in issue #38

**Scope.** Adversarial review of the bonded-redemption-fund design as settled in
the issue #38 thread on `mastercoin-MSC/mastercoin-core` (issue body, Antony's
ordering / collateral / DLC comments, the failure-rule comment, the phasing
reply, and the adversarial-map comment). Analysis only — no implementation, no
protocol changes proposed as code. Three passes: **Attack** (§2), **Harden**
(§3), **Re-attack** (§4). Codebase references are to `maintained` at
`19d903c0f`.

**The design under attack, in one paragraph.** A flagged managed property
(created with type 54, flag set at creation) is backed by a bond: another
property escrowed in a new tally reserve type that enters the consensus hash.
New transaction types deposit bond, issue against bond, and redeem. Type 55
(grant) is rejected on flagged properties; type 56 (revoke) is untouched.
Phase A redeems in-kind at a fixed ratio of the bond property — no price feed.
Phase B targets USD parity: a coverage ratio (issuance opens above a buffer,
starting point 120 % for a volatile bond asset; issuance freezes at 100 %) and
the price enters only at redemption, as t-of-n oracle attestations carried in
the redeem transaction. Failure rule, both phases: issuance freezes below the
coverage ratio; redemption is always open, pro rata at
`min(par, bond × amount / supply)`; no seniority, no auctions, no first-come.
The mechanism is bond-agnostic (any property may be bonded). DLCs are only the
bond operator's off-protocol BTC-side hedge, rolled at maturity.

---

## 1. Verdict up front, in plain language

**Phase A survives this red team — with the amendments in §3, which are not
optional.** Two breaks (issuer freeze power, §2.2; a bond property the issuer
can inflate, §2.1) each independently let one party take or trap the whole
fund, and both are cheap to close at flag time.

**Phase B, as specified, does not survive.** The coverage ratio is a USD
statement (`bond ≥ ratio × supply`), but the design only ever produces a price
at the moment of redemption. Between redemptions there is no price, so the
issuance freeze — the design's central safety rule — cannot be evaluated in
Phase B as written (§2.7). That is not a tuning problem; the spec must either
add an issuance-time price (a standing attestation / heartbeat, with its own
attack surface, §4.2) or admit that in Phase B the ratio binds only at
redemption time and issuance is effectively unpriced. Shipping Phase B on the
current wording would ship a safety rule the protocol cannot check.

Nothing here invalidates the bonded-fund approach itself. The failure rule
(freeze issuance, pro-rata redemption, no seniority) is mathematically sound
in units (§2.5 proves the sequential-redemption fairness property) — every
critical break is in the powers and prices *around* the fund, not in the
pro-rata core.

### Breaks by severity

| # | Break | Severity | Phase |
|---|-------|----------|-------|
| 1 | Self-bonding / inflatable bond property (§2.1) | **Critical** | A + B |
| 2 | Issuer freeze power defeats "redemption always open" (§2.2) | **Critical** | A + B |
| 3 | `bond × amount / supply` overflows the codebase's int64 arithmetic (§2.3) | **Critical** | A + B |
| 4 | Bond reserve invisible to / inconsistent with the consensus hash and tally consumers (§2.4) | **High** | A + B |
| 5 | Fees and congestion reintroduce seniority the pro-rata rule abolished in units (§2.5) | **High** | A + B |
| 6 | Oracle value concentrated at the redemption instant; bias, bribery, silence (§2.6) | **High** | B |
| 7 | Coverage ratio cannot be evaluated without continuous pricing (§2.7) | **Critical (Phase B)** | B |
| 8 | Unit-fairness ≠ value-fairness for a volatile bond asset (§2.8) | **High** | A + B |
| 9 | Dust, divisibility mismatch and rounding confiscate small redemptions (§2.9) | **Medium** | A + B |
| 10 | DLC hedge roll gaps, coordinator default, silent under-hedging (§2.10) | **Medium** (inherent, disclose) | B (economic) |
| 11 | New-parser / new-DB-field attack surface; activation gating (§2.11) | **High** | A + B |
| 12 | Issuer-role transfer and delegate drift quietly change who is accountable (§2.12) | **Medium** | A + B |

---

## 2. Iteration 1 — Attack

### 2.1 Self-bonding and the inflatable bond (Critical)

The mechanism is bond-agnostic and the pilot bond is "the Phase 5 private
stablecoin's issuer bond" — i.e. a managed property. Managed properties keep
their issuer powers unless a spec takes them away. The design takes away
exactly one power, on exactly one property: type 55 (grant) on the *pegged*
property. It says nothing about grant on the *bond* property.

Worked break. Issuer creates bond property B (managed, by them) and pegged
property P (flagged). B trades thinly on MetaDEx at a quoted $1.00 with, say,
$500 of real depth — painting that quote costs the issuer a few self-trades
(fees only, both sides are theirs). The issuer grants themselves
10,000,000 B (type 55 on B: fully legal, unrestricted by the design),
deposits all of it as bond, and issues 8,000,000 P against it (inside a
120 % "coverage" of the painted price). They sell P into whatever real
demand exists. At redemption, holders divide 10,000,000 B pro rata — a
property whose entire float the issuer printed for free and whose market
depth is $500. Realised backing per P ≈ $500 / 8,000,000 ≈ $0.00006.
Every rule in the design was followed: bond ≥ ratio × supply in *units of
the quoted price*, redemption always open, pro rata honoured to the base
unit. The fund was counterfeit at deposit time.

Variants that need no self-dealing: (a) bond a property issued by a
*colluding* second party — same arithmetic, one more key; (b) bond a
legitimately issued but illiquid property whose issuer later grants a large
tranche (diluting every escrowed unit's share of that property's real-world
backing); (c) bond a property whose issuer can revoke or freeze (§2.2) —
the escrow's contents are then hostage to a key the peg spec does not
mention.

Root cause: "bond-agnostic" was adopted as a *protocol* rule, but the
design's safety argument silently assumes the bond is scarce and outside
the peg issuer's control. On this codebase a managed property is neither
by default: `MSC_TYPE_GRANT_PROPERTY_TOKENS = 55`
(`src/omnicore/omnicore.h:77`) is an issuer power on every managed property,
and nothing in the flag design conditions the bond on the bond property's
own restrictions.

### 2.2 The issuer's freeze power vs "redemption always open" (Critical)

The design rejects 55 on flagged properties and leaves 56 "untouched". It
does not mention the freezing family at all: type 71
(`MSC_TYPE_ENABLE_FREEZING`, `omnicore.h:80`), type 72 (disable freezing),
and Freeze/Unfreeze Property Tokens, whose logic
(`logicMath_FreezeTokens`, `src/omnicore/tx.cpp`) lets the issuer (or their
delegate) freeze a named address for a managed property once freezing is
enabled.

Two traps follow:

1. **Freeze the redeemers.** The peg issuer enables freezing on the pegged
   property (71 is not rejected on flagged properties) and freezes holder
   addresses. A frozen address cannot move its pegged tokens, so it cannot
   redeem. "Redemption always open" becomes "redemption always open for
   addresses the issuer has not frozen" — i.e. redemption at the issuer's
   discretion, the exact custodial power the protocol feature exists to
   remove. The issuer freezes everyone except their own addresses, redeems
   their own holdings against the full bond, unfreezes the rest to divide
   the remainder. Pro rata was honoured *among those allowed to play*.
2. **Freeze the escrow / freeze the payout.** If the bond property's issuer
   enables freezing on the bond property, they can freeze redeemer
   addresses *for the bond property* — an in-kind redemption payout to a
   frozen-for-that-property address must either fail (selective redemption
   denial by a third party who is not even the peg issuer) or bypass the
   freeze check (making freeze semantics property-dependent and surprising).
   If the escrow is implemented as a special address rather than a pure
   tally reserve, the bond issuer can freeze the escrow address itself and
   trap the entire bond. The spec does not say which implementation, and
   the two have opposite failure modes — that ambiguity is itself a finding.

Note the asymmetry the design missed: it carefully removed the issuer's
ability to *create* pegged tokens out of band (55) while leaving the
issuer's ability to *immobilise* everyone else's pegged tokens (71 +
freeze) fully intact.

### 2.3 The pro-rata multiplication overflows this codebase's arithmetic (Critical)

Every amount in the tally layer is a signed 64-bit integer:
`int64_t balance[TALLY_TYPE_COUNT]` (`src/omnicore/tally.h`), and token
amounts arrive as `uint64_t` from the parsers. The redemption formula
`bond × amount / supply` multiplies two quantities that can each approach
2⁶³. This is precisely the bug class this codebase has already shipped:
`src/omnicore/test/overflow_guards_tests.cpp` documents that SendToMany's
per-output `uint64_t` total "wraps modulo 2⁶⁴, so the total-equality check
cannot catch an oversized output" — and the fix is gated behind
`FEATURE_AMOUNTBOUNDS` (feature 21, `src/omnicore/rules.h`), which "is
never activated by default on mainnet". A new formula that repeats the
pattern, in the protocol's most value-dense computation, is the single
most likely place for the next consensus bug.

Worked numbers (base units, divisible properties, 8 decimals):

- Bond B = 4×10¹⁸ (40 billion tokens), supply S = 6×10¹⁸, redemption
  amount A = 3×10¹⁸ (half the supply).
- True payout: B·A/S = 2×10¹⁸ (20 billion bond tokens).
- Computed in int64: B·A = 1.2×10³⁷ wraps modulo 2⁶⁴ to
  7,461,185,575,651,901,440; divided by S the redeemer is paid **1 base
  unit**. The other ~2×10¹⁸ stays in the fund for later redeemers —
  including the issuer — to divide. No rule was "broken"; the arithmetic
  silently transferred half the fund from this redeemer to everyone after
  them. Other operand choices wrap *negative*, and a negative payout fed
  to `updateMoney` (which rejects only `amount == 0` and out-of-range
  tally types, `tally.cpp`) is a consensus-state corruption, not a rounding
  error.
- The naive reorderings are also wrong: `(bond / supply) × amount` is 0
  whenever bond < supply (every under-collateralised fund pays nothing —
  the failure state is exactly where the formula must work), and
  `bond × (amount / supply)` is 0 for every redemption smaller than the
  whole supply.

The amounts needed are large but not exotic: 4×10¹⁸ base units of an
8-decimal property is 4×10¹⁰ tokens — a large but issuable supply for a
managed property (grant is uncapped below 2⁶³). An attacker does not need the whole fund near the limit: they
need one victim redemption whose product crosses 2⁶³, and they can
*manufacture* the conditions by bonding a high-supply property (§2.1 makes
bond supply free).

### 2.4 The new tally reserve vs the consensus hash and every other tally consumer (High)

The design says the bond escrow is "a new tally reserve in the consensus
hash". The mechanics are less forgiving than the sentence:

- `CMPTally` stores `int64_t balance[TALLY_TYPE_COUNT]` with
  `TALLY_TYPE_COUNT = 5` (`tally.h`: BALANCE, SELLOFFER_RESERVE,
  ACCEPT_RESERVE, PENDING, METADEX_RESERVE). Adding a sixth type changes
  the record layout — the "DB format bump" the thread notes for the SP
  `Entry` field applies here too, and every place that loops
  `ttype < TALLY_TYPE_COUNT` (`omnicore.cpp`, `tally.cpp`) silently changes
  behaviour.
- The consensus hash's balance string is a fixed format —
  `"address|propertyid|balance|selloffer_reserve|accept_reserve|metadex_reserve"`
  (`consensushash.cpp`, `GenerateConsensusString`). Note it does **not**
  include PENDING today. If the bond reserve is added to the enum but not
  to this string, two nodes can hold different bond states and produce the
  *same* consensus hash — the one tool meant to detect divergence is blind
  to exactly the new state. If it is added, the hash of *every* property
  changes format at activation, and the activation boundary becomes a
  hash-comparison cliff that must be specified, not discovered.
- `getMoneyReserved()` sums the reserve types. A bond reserve included in
  that sum makes escrowed bond count as "reserved" for the bond property
  everywhere reserves are consulted (available-balance checks, DEx/MetaDEx
  paths) — probably intended for the depositor, but it also means a
  property with a large bonded float reports misleading availability to
  unrelated features. Excluded from the sum, some other path will treat
  escrowed bond as spendable. Either choice has a consumer that breaks;
  the spec names neither.
- **Reorg safety.** Omni state is rebuilt by re-parsing; SP entries and
  tallies are persisted and rewound on reorg. A bond deposit in a reorged
  block must unwind the reserve, any issuance it enabled, and any
  redemption that spent it, in reverse order, across two properties. The
  dangerous case is a *deep-ish* reorg (6+ blocks, routine in a fee spike
  or a miner incident) straddling deposit → issue → redeem: after rewind,
  supply exists whose enabling bond never landed. If the re-parse is
  faithful this resolves naturally; if any of the three new tx types
  caches derived state (e.g. a stored coverage flag on the SP entry)
  instead of recomputing from tallies, the rewound state can carry a
  stale "issuance open" into the new fork. The design does not say the
  coverage state is derived, never stored — it must.

### 2.5 Pro rata is fair in units and unfair in time: fees reintroduce seniority (High)

First, what the design gets right — because the re-attack depends on it.
Sequential pro-rata redemption is order-independent *in bond units*: with
bond B and supply S, redeeming `a` pays `B·a/S` and leaves
B′ = B(1 − a/S), S′ = S − a, so the next redeemer's rate B′/S′ = B/S is
unchanged. No first-come advantage exists in the formula. The thread's
rejection of first-come semantics is correct.

The break is that redemption is not executed in formula-space; it is a
Bitcoin transaction, and Bitcoin charges for block space and orders by fee.
Worked numbers, BTC at $90,000, a ~300 vB Omni redemption transaction:

| Fee rate | Fee (sats) | Fee ($) | Redeeming $50 of peg costs |
|----------|-----------|---------|----------------------------|
| 10 sat/vB | 3,000 | $2.70 | 5 % — tolerable |
| 50 sat/vB | 15,000 | $13.50 | 27 % — small holders impaired |
| 200 sat/vB (crash congestion) | 60,000 | $54.00 | 108 % — small holders locked out entirely |

Peg breaks are precisely when fee spikes happen (everyone exits everything
at once; the March 2020 and May 2022 episodes both spiked Bitcoin fees).
So at the exact moment the failure rule is invoked, redemption is
*economically* open only above a holding size that rises with congestion.
Large holders redeem at par; small holders wait — and while they wait, if
the bond asset's *value* is falling (§2.8), waiting is losing. That is de
facto seniority by wealth, produced by the fee market, immune to the
pro-rata formula. Add miner/relay censorship or simple mempool eviction of
low-fee redemptions during a multi-day congestion event, and "always open"
has a silent asterisk: *at the market fee, eventually*.

Dust griefing compounds it from the other side: an attacker (or the
issuer, §2.1) can flood an epoch with minimum-size redemptions — each one
individually cheap in a quiet mempool — to congest the redemption channel
ahead of a planned price move, raising everyone else's cost of exit during
the window that matters. They pay fees to do it, so it is not free; the
thread's standard is "no *free* nefariousness", and this one is priced —
but it is priced in the attacker's favour when they hold a large position
whose exit the congestion protects.

### 2.6 Phase B: the oracle moment is a concentrated, bribable target (High)

Moving the price to redemption time was meant to shrink the oracle surface.
It also concentrates it: a single attested price now directly sets the
payout of the redemption that carries it, and indirectly the freeze state
everyone else reads from that redemption.

- **Bias skim.** Supply 20,000,000 P. A persistent +5 % bias in the
  attested price (within any plausible "reasonable price" tolerance band)
  overstates par, so redeemers are paid as if the fund were whole when it
  is not — or, with the sign flipped, redeemers are shorted 5 % on every
  exit. 5 % of a full exit is $1,000,000 transferred by a bias too small
  to prove malice. t-of-n helps only if the n are independent; the DLC
  ecosystem this design borrows from runs small, overlapping oracle sets.
- **Bribery economics.** An attacker holding 5,000,000 P (25 % of supply)
  who can move the attested price 10 % for one redemption window gains
  ≈ $500,000 on their own exit. Any bribe below that, split across the t
  threshold signers, is rational to offer and — for an oracle earning
  fees in the hundreds of dollars — rational to take. Attestations are
  public and attributable, which deters *detectable* lies about a price
  with a public reference; for an illiquid bond property (§2.1) there is
  no public reference to lie against — the "price" of the bond property
  may exist only on MetaDEx, where the issuer can paint it (§2.1) in the
  blocks before the attestation.
- **Redeemer-selected timing.** The redeemer chooses *when* to redeem and
  therefore which attestation window prices their exit. In a falling
  market, redeeming on a stale-high attestation overpays the early
  redeemer out of the remaining holders' share — reintroducing, through
  the price, the first-come advantage the formula abolished in units.
  Two redeemers in the same block can be priced by different attestations
  if the window boundary falls between them.
- **Silence is a freeze.** If redemption requires t attestations and the
  oracles stop signing (failure, coercion, or because signing honestly
  during a crash makes them the defendant in someone's lawsuit), Phase B
  redemption halts. "Redemption always open" then depends on the liveness
  of an off-chain set — a weaker guarantee than Phase A's, shipped in the
  phase marketed as the stronger one.

### 2.7 The coverage-ratio pricing hole (Critical, Phase B)

The failure rule is stated as arithmetic on USD values: issuance only
while `bond ≥ ratio × supply`, freeze at 100 %, open at 120 %. In Phase A
this is coherent because the ratio is in *units* — fixed by construction,
"100 % by construction" as the phasing reply says. In Phase B, `bond` and
`supply` are in different units (bond-property tokens vs USD-denominated
peg tokens) and the inequality is meaningless without a price for the bond
property *at the moment of the issuance check*.

But the design's only price mechanism produces a price at redemption.
So at issuance time the protocol has exactly three options, none of which
is the design as written:

1. **Use the last redemption's attested price.** Stale by construction.
   Attack: bond property attested at $1.00 at the last redemption; its
   real price falls to $0.55 over a quiet week with no redemptions; the
   issuer issues up to the 120 % buffer against the $1.00 figure —
   true coverage 66 %. The freeze that should have fired at 100 % never
   fires, because the protocol's only thermometer was last read before
   the fever. The buffer makes it worse, not better: it licenses issuance
   *into* the stale price.
2. **Require an attestation in the issue transaction.** Then the price
   does *not* enter "only at redemption" — the design's headline property
   is abandoned, and the issuer (who authors the issue tx) selects the
   attestation that prices their own issuance, the §2.6 bribery/selection
   problem with the roles reversed and no redeemer counterweight.
3. **Check coverage only at redemption.** Then issuance is never frozen
   by price at all in Phase B, and the failure rule — the thing the
   thread settled *first*, before any spec — does not exist in the phase
   it matters most.

This is the report's one structural finding: **Phase B's two headline
properties — "price enters only at redemption" and "issuance freezes below
the coverage ratio" — cannot both be true.** The spec must choose, and
§3.7 prices both choices honestly.

### 2.8 Unit-fairness is not value-fairness (High)

Phase A's fixed ratio guarantees every holder the same *number of bond
units* per peg token, forever. If the bond asset is volatile, that
guarantee is worth a variable amount of money, and the variance is not
shared fairly in time: holders who redeem before a bond-price fall exit
at full value; holders who redeem after absorb the entire fall, pro rata
among themselves. Worked: bond property falls 40 % over a weekend. Early
redeemers (informed, awake, able to pay §2.5's fees) realise 100 cents of
bond value per peg token on Friday; the remaining holders' identical
unit-claim is worth 60 cents on Monday. The protocol kept its promise
exactly, and the outcome is indistinguishable from a run. Phase A is
honestly described in the thread as "a receipt rather than a USD peg" —
correct — but any user-facing language that lets Phase A inherit Phase
B's peg vocabulary will manufacture the expectation the mechanism cannot
meet. In Phase B the same gap reappears inside the buffer: coverage
120 % → 100 % is a 17 % value fall absorbed entirely by whoever is still
holding when issuance freezes.

### 2.9 Dust, divisibility and rounding (Medium)

- **Divisibility mismatch.** Pegged property divisible (8 dp), bond
  property indivisible: the fixed Phase A ratio pays whole bond units.
  At a 1:3 ratio, redeeming 0.4 P earns 1.2 bond units → 1 if floored
  (17 % confiscated) and redeeming 0.1 P earns 0.3 → 0 (100 %
  confiscated). Floor rounding always rounds *against the redeemer and
  in favour of the remaining fund* — i.e. in favour of the largest
  remaining holder, often the issuer. Rounding direction is a value
  transfer rule and the design does not state it.
- **Remainder accumulation.** Even matched-divisibility payouts floor at
  the base unit; the remainders stay in the fund. Over a full wind-down,
  the final redeemer's payout is bounded by what remains, and the
  last base units of bond are unclaimable dust locked in the reserve
  forever unless the spec assigns them (to the final redeemer, to the
  issuer, or burned). Unassigned residuals are a future dispute with a
  balance attached.
- **Dust positions.** A holder of 1 base unit of P has a claim worth a
  fraction of the §2.5 transaction fee in all conditions. Their pro-rata
  right is real and worthless. Any honest spec must state a minimum
  *economic* redemption size as a disclosed limitation, not discover it
  in user complaints.

### 2.10 The DLC hedge: roll gaps, coordinator default, invisible under-hedging (Medium — inherent)

The thread already confines DLCs to the operator's hedge and labels the
hedge a non-guarantee; this pass confirms that label is load-bearing and
adds the numbers. A DLC hedge is a sequence of fixed-maturity contracts.
Between maturity of contract *k* and settlement of contract *k+1* the
operator is unhedged; rolls are negotiated exactly when volatility — the
thing being hedged — makes counterparties widen prices or refuse. A
coordinator default or refusal during a crash weekend leaves the operator
naked for the move the hedge existed for: BTC −20 % across a roll gap
translates, for an operator hedging a BTC-denominated bond obligation, to
a 20 % hole that the on-chain fund cannot see, because *none of this is
on-chain*: the protocol cannot observe hedge ratio, roll status, or
counterparty. An operator can also quietly under-hedge (run at 60 %
coverage, pocket the saved premium) indefinitely; detection is post-mortem.
No protocol amendment fixes any of this — it is the price of keeping the
hedge off-protocol. It must be disclosed as an operator-trust assumption
in the spec's residuals section, in the thread's own terms.

### 2.11 New code surface: parsers, DB field, activation (High)

The thread's adversarial map names the catastrophic outsider correctly:
"this is where this protocol's last critical bug lived for years"
(the SendToMany wrap, §2.3, is the documented instance, and the
amount-bounds fix for it remains feature-gated and inactive by default).
The peg adds: three new transaction parsers (variable oracle-attestation
payloads in Phase B are the largest new parsing surface this protocol
has taken since NFTs), a new SP `Entry` field (DB format bump — a
downgrade or a mixed-version fleet reading the new field wrong is a
state-corruption vector), a new tally type (§2.4), and a feature
activation (new tx types are gated in `rules.cpp` by
`IsTransactionTypeAllowed` and feature blocks in `rules.h`). Specific
risks: (a) a flagged property created *before* activation, or a flag bit
that survives a version boundary differently across nodes, splits the
fleet on whether 55 is rejected for that property — a consensus split
manufactured from a bookkeeping detail; (b) attestation payloads with
t-of-n signatures invite the classic parser differentials (duplicate
signer counted twice toward t; signer keys not bound to the property's
oracle set at the attested height; attestations replayed across
properties or across redemptions); (c) the DB bump means a node that
rolls back binaries mid-incident corrupts its SP view — operationally
the worst moment to discover it.

### 2.12 Issuer-role transfer and delegation (Medium)

Managed properties support change of issuer (type 70) and delegated
issuance (feature 17, `FEATURE_DELEGATEDISSUANCE`). The design's
accountability story — "the pilot issuer is present and accountable
on-chain" — attaches to an address the protocol lets that issuer hand to
anyone, at any time, including mid-crisis and including to a fresh
address with no history. A delegate can be granted issuance-adjacent
powers the flag restrictions were supposed to fence. None of this is
exotic; it is the ordinary managed-property machinery, which is exactly
why a flag spec that restricts only type 55 will be read by the machinery
as permission for everything else.

---

## 3. Iteration 2 — Harden

Smallest amendment that closes each break, or an explicit "inherent —
disclose" verdict. Numbering matches §2.

**3.1 (closes §2.1).** At flag time, freeze the bond's *rules*, not its
identity: a property is eligible as bond for a flagged property only if
(a) the bond property's issuer differs from the pegged property's issuer
and from its delegate, and (b) the bond property is itself locked against
further grant — either it is not a managed property, or its issuer has
irrevocably disabled grant-equivalent issuance, or (weakest acceptable)
any grant on the bond property after the first deposit is treated by the
peg's coverage accounting as diluting *all* escrowed units (it does —
that is the point: the *coverage ratio in units* must be computed against
the bond property's **current total supply**, so a post-deposit grant
automatically tightens the peg's coverage and can freeze its issuance).
(a) + the supply-adjusted coverage together remove the free-counterfeit:
the issuer can still bond junk, but they cannot print the junk *and*
the peg, and printing more junk visibly freezes their own peg. Residual
(colluding second issuer) is §4.1.

**3.2 (closes §2.2).** On flagged properties, reject the whole freezing
family — 71, 72, Freeze, Unfreeze — not just 55; a flagged property is
born unfreezable and stays so. For the bond side: a property with
freezing *enabled* is ineligible as bond (checked at deposit time and
continuously — enabling freezing on a bonded property freezes further
deposits and, in Phase B, issuance), and redemption payouts are specified
to credit the bond reserve tally directly to the redeemer's tally,
with freeze checks explicitly specified as applying or not applying —
the spec must pick one and say it. Pick: payouts ignore freeze lists
(redemption is a protocol settlement, not a user transfer), because the
alternative hands every bond issuer a veto over exits.

**3.3 (closes §2.3).** Specify the payout arithmetic, not just the
formula: compute `bond × amount / supply` in at least 128-bit integer
arithmetic (or arbitrary precision), with each operand range-checked
against a protocol maximum *unconditionally* — not behind a feature flag
(the `FEATURE_AMOUNTBOUNDS` precedent of an inactive-by-default guard is
the anti-pattern). Reject any deposit/issuance that would bring bond or
supply above a stated cap (e.g. 2⁵⁷ base units each) chosen so the
product fits the wide type with margin. Rounding: floor, always, stated
in the spec, with remainders remaining in the fund (§3.9).

**3.4 (closes §2.4).** (a) Add the bond reserve to
`GenerateConsensusString`'s balance format in the same activation that
creates it, and specify the activation-height hash-format change
explicitly. (b) Specify, in a table in the spec, how the new tally type
interacts with every existing tally consumer (`getMoneyReserved`,
available-balance checks, DEx/MetaDEx reserve paths, RPC balance
reporting) — "included" or "excluded", per consumer, no defaults.
(c) Specify that coverage/freeze state is **derived from tallies at
validation time, never stored** on the SP entry; the only new stored
state is the flag, the bond property id, the ratio parameters, and (Phase
B) the oracle set. Derived state rewinds correctly under reorg by
construction; stored state does not.

**3.5 (mitigates §2.5; remainder inherent).** Compress the timing channel
the thread already identifies: process redemptions in **per-block batch
semantics** — all redemptions in a block are priced and paid against the
same (bond, supply) snapshot at block start, so within a block there is
no ordering advantage to buy with fees, and fee competition buys at most
one block of priority, not a better rate. Disclose the rest plainly:
redemption costs a Bitcoin transaction fee, in congestion that fee can
exceed a small holding's value, and no protocol rule can change that.
Do not promise "always open" without the words "at the prevailing
Bitcoin fee" attached in user-facing text.

**3.6 (mitigates §2.6; remainder inherent).** (a) Price a redemption from
a **window**, not an instant: the attested price is the median of the
t-of-n set's attestations over a stated lookback (e.g. the median
attestation in the last 6 blocks), and all redemptions in a block use
the same window price (with §3.5, same price *and* same snapshot).
(b) Bind attestations to (property id, block height range, price) and
reject duplicate signers, replay across properties, and heights outside
the window — as parser rules, in the spec. (c) Oracle silence: if no
valid window price exists, Phase B redemption falls back to **Phase A
semantics** (in-kind at the fixed unit ratio) rather than halting —
redemption degrades, it does not close. (d) Disclose the residual: a
t-of-n set is a trusted set; bias within the window tolerance is
undetectable and is a priced risk of holding the token.

**3.7 (resolves §2.7 by choosing).** Recommended choice: **option 1 with
teeth — a standing attestation heartbeat.** Phase B properties require
oracle attestations on a schedule (e.g. at least one valid t-of-n
attestation per N blocks, posted as its own transaction type by any
oracle); the issuance check uses the most recent attested price, and
issuance is **closed by default** whenever the latest attestation is
older than N blocks or absent. This concedes that in Phase B the price
exists continuously (the headline becomes "price enters at attestation,
binds at issuance and redemption"), which is the honest version of the
design — and it converts the stale-price attack into a bounded one:
staleness is capped at N blocks, and §4.2 attacks what remains. The
alternative (option 3, ratio checked only at redemption) is acceptable
only if the spec deletes the issuance-freeze claim for Phase B entirely.
What is not acceptable is the current wording, which asserts both.

**3.8 (mitigates §2.8; remainder inherent).** Phase A naming and
disclosure are protocol-adjacent but spec-owned: a Phase A flagged
property must not be describable in RPC/UI surfaces as USD-pegged; the
SP entry records the phase, and wallets can show it. The value-drift
itself is inherent to in-kind redemption and is disclosed, not fixed.

**3.9 (closes §2.9).** (a) Require bond and pegged properties to share
divisibility for Phase A flagging (reject the flag otherwise) — removes
the worst confiscation case at zero ongoing cost. (b) State the rounding
rule (floor; remainder stays in fund) and the residual rule (on supply
reaching zero, residual bond dust is burned / unspendable in the
reserve — never payable to the issuer, which removes the incentive to
engineer the endgame). (c) State a protocol minimum redemption amount
(e.g. an amount whose payout is at least 1 bond base unit by
construction) so sub-unit claims are rejected by rule, disclosed in
advance, instead of silently paying 0.

**3.10 (§2.10 — inherent, disclose).** No amendment. The spec's residuals
section carries the thread's own sentence: the DLC hedge is the
operator's off-protocol arrangement, invisible to the protocol, and is a
non-guarantee. Add one factual line: hedge status, ratio and roll dates
are not observable on-chain, so no holder should price the peg as if
hedged.

**3.11 (mitigates §2.11).** (a) The flag, the 55/71-family rejections and
the new tx types activate under **one** feature id at one height; before
activation the flag bit cannot be set (type 54 payloads carrying it are
invalid, not ignored). (b) The DB format bump ships with a stated
downgrade story (refuse to start on a newer DB with older binaries, as
a hard error, tested). (c) Attestation parser rules from §3.6(b) are
consensus rules, not wallet policy. (d) The three new parsers get the
amount-bounds treatment of §3.3 unconditionally, plus fuzz targets
before activation — the spec should name this as an activation
precondition, since the codebase's history says parsers are where the
bodies are buried.

**3.12 (closes §2.12).** On flagged properties, reject change-of-issuer
(70) and reject delegation changes while supply > 0 or bond > 0; the
accountable issuer is the creating issuer for the life of the fund.
(An issuer who must rotate keys can wind the fund down and re-flag —
expensive, deliberately.)

---

## 4. Iteration 3 — Re-attack the amended design

**4.1 Colluding-issuer self-bond survives §3.1, weakened.** Two distinct
issuers (two keys, one human) satisfy "bond issuer ≠ peg issuer", and if
the junk bond property is created non-managed or with issuance locked
*after* a large pre-mint, its supply never changes again — supply-adjusted
coverage sees a stable, scarce-looking asset whose scarcity was arranged
at genesis. The amendment kills the *free, ongoing* counterfeit (print
more bond mid-flight now freezes the peg), but no on-chain rule can
distinguish "scarce because valuable" from "scarce because one person
holds all of it and there is no market". Residual: bond quality is a
market judgement, permanently. The spec should say that the protocol
guarantees the *mechanics* of the fund and nothing about the bond's
worth — and the pilot's choice of bond remains a trust decision by
Antony/the issuer's users, not a protocol property. **Accepted residual,
disclosed.**

**4.2 The heartbeat (§3.7) moves the oracle problem; it does not remove
it.** A standing attestation is a standing target: (a) the stale window
is now bounded by N blocks, so the §2.7 attack shrinks to "price moves
within N blocks" — for N = 6 (≈ 1 hour) a volatile bond asset can still
move 10–20 % inside the window during a crash, and issuance against the
hour-old price at a 120 % buffer survives a 17 % fall before true
coverage breaks 100 %: the buffer and the heartbeat must be sized
together, per bond asset, and the spec's "120 % as a starting point" is
not a substitute for that sizing. (b) Heartbeat liveness is a new
denial-of-issuance lever: suppress attestations (fee-flood the oracle's
transactions out, or coerce the set) and issuance closes — safe
direction, but a competitor or extortionist can hold issuance closed
indefinitely at fee-flood cost. (c) The oracle set now signs on a
schedule, which makes its members identifiable, always-on targets —
the bribery math of §2.6 applies continuously, not just at redemption.
**Verdict: §3.7 remains the right choice — an evaluable rule with a
bounded lie beats an unevaluable rule — but Phase B's trust section
must describe the oracle set as a permanent, load-bearing dependency,
not a redemption-time detail.**

**4.3 Batch semantics (§3.5) create a boundary game.** Paying all
redemptions in a block at the block-start snapshot removes intra-block
ordering, and creates inter-block sniping: an attacker who sees a large
bond deposit (or a price-moving attestation) in the mempool can place a
redemption in the *next* block to capture the improved rate, and miners
can still order *across* blocks by fee. This is strictly smaller than
the unbatched game — the attacker gains timing, not a better formula —
and matches the thread's "epochs compress timing advantages" position.
**Accepted residual.**

**4.4 The Phase A fallback for oracle silence (§3.6c) is an attack
surface in Phase B.** If silencing the oracles degrades redemption to
in-kind unit terms, an attacker who prefers unit terms (e.g. the bond
asset is mooning and the USD price would pay them less) can *cause* the
fallback by suppressing attestations, then redeem in-kind. The fallback
must therefore pay the **lesser of** the last window price terms and the
in-kind terms, valued at the last attested price — or the spec accepts
that oracle silence is sometimes profitable and says so. Even with the
lesser-of rule, valuing "lesser" needs the last price, which is the
thing that went stale. **Partially closed; residual disclosed: the
fallback is a safety valve for liveness, priced at the last attested
price, and a sophisticated attacker can sometimes choose their
redemption regime. Holders who cannot accept that should not hold a
Phase B token.**

**4.5 Freeze-family rejection (§3.2) pushes issuer abuse to the
remaining levers.** An issuer who cannot freeze can still: refuse to top
up the bond (no rule can compel them), wind down confidence by public
statements timed to their own exit, and — if they also issue the bond
property within §3.1's limits — squeeze the bond's market. The design's
answer is structural and already in the thread: their exit is pro rata
like everyone's, in public, at the same rate. **Accepted residual — this
is the "no free nefariousness" standard working as intended.**

**4.6 What still breaks, honestly.** (1) A worthless-but-scarce bond
passes every protocol check; the fund is exactly as good as its bond,
and the protocol cannot know what that is (§4.1). (2) Phase B rests on a
small oracle set being honest-ish and alive; every amendment bounds the
damage of their failure without removing the dependency (§4.2, §4.4).
(3) Small holders are structurally disadvantaged by Bitcoin fees in
exactly the conditions where redemption matters most (§2.5); batching
compresses but cannot repeal this. (4) The new consensus surface
(parsers, tally type, DB field) carries the codebase's historically
demonstrated bug risk; process mitigations (§3.11) reduce, not
eliminate, it. None of these is a reason not to build Phase A. Together
they are the residuals section the spec owes its users, in the thread's
own standard: every advantage costs the attacker something, happens in
public, and is written down before it happens in the wild.

---

## 5. Summary for the spec

1. Phase A: buildable as phased, **conditional on §3.1–3.4, §3.9,
   §3.11, §3.12** — bond-eligibility rules, freeze-family rejection,
   wide-arithmetic payout with unconditional bounds, consensus-hash and
   derived-state specification, divisibility/rounding rules, single
   activation, issuer lock-in.
2. Phase B: **do not spec it on the current wording.** Choose §3.7's
   heartbeat (recommended) or delete the issuance-freeze claim for
   Phase B. Then carry §3.6's window pricing and §4.2/§4.4's residuals
   into the spec verbatim.
3. Disclosures that must ship in the spec's residuals section: bond
   quality is a market judgement (§4.1); the DLC hedge is unobservable
   and a non-guarantee (§3.10); redemption costs a Bitcoin fee and small
   holdings may be uneconomic to redeem in congestion (§2.5); Phase A
   guarantees units, not value (§2.8).

*Method note: codebase mechanics were verified against `maintained`
(`19d903c0f`) — tally record layout and int64 amounts (`tally.h`),
consensus-hash balance string format (`consensushash.cpp`), tx type
numbering for 54/55/56/70/71/72 (`omnicore.h`), freeze logic
(`tx.cpp`), and the SendToMany overflow write-up and its
feature-gated fix (`overflow_guards_tests.cpp`, `rules.h`).*
