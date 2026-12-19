# Issue #38 Phase B price-source evaluation: three candidates, one standard

Status: decision document for the maintainer's ruling. Design evaluation
only. `FEATURE_PEGGED = 22` stays `NEVER_ACTIVATED_BLOCK` throughout;
nothing in this document implements or activates anything, and nothing
here amends `doc/mastercoin/PEG-DESIGN.md`. If the maintainer adopts a
recommendation, the spec amendment follows separately through the
spec's own gates (`PEG-DESIGN.md` §7.5, the Fei and Terra tests).

Scope: Phase B only. Phase A (in-kind redemption at a fixed ratio of
the bonded layer property, 100% coverage by construction, no price)
needs no price source and is not blocked, helped, or harmed by
anything decided here.

Invited reviewer: **@bvbfan**, whose 18 Dec 2026 reply on #38 prompted
this evaluation. The maintainer has stated he is open to changing his
positions (18 Dec 2026); the current sketch is treated below as a
contestant, not a conclusion, and this document is authorised to
recommend against it.

## 0. Verdicts up front

| Candidate | Verdict | Killing or saving reason in one line |
|---|---|---|
| 1. T-of-n attestation set (§8 heartbeat) | **ADOPT** as the Phase B settlement and coverage price, renamed honestly | It is a trusted federation of price witnesses — and under the pro-rata cap that trust cannot move or create funds, only mis-split a bounded fund for one public epoch at a time |
| 2. Bonded oracle market (open role, stake at risk) | **REFUTE** as a price-correctness mechanism; salvage its provable-fault staking as later hardening of candidate 1 | A wrong USD price is not provable on-chain, so the bond cannot be slashed for the failure that matters; without a dispute judge it is t-of-n with a dearer Sybil problem |
| 3. Endogenous DEX price (MetaDEx / DEx) | **REFUTE** as settlement or coverage price; **ADOPT AS FALLBACK** signal only — a freeze-only disagreement tripwire that never settles anything | The peg/bond market price measures the peg's own discount, not the bond's USD value, and on this layer's depth it can be painted for transaction fees |

Recommendation (§6, argued): keep candidate 1 as the only price that
settles or opens issuance; say in the spec, in so many words, that it
is trusted; add candidate 3 in the one role it can safely hold
(freeze issuance on sustained disagreement, never settle); and defer
candidate 2 until someone specifies a dispute judge and a stake size
that beats the profit from corruption computed in §3 — at which point
it should be re-evaluated as a *replacement selection rule* for the
same median heartbeat, not as a different kind of guarantee.

That is a recommendation *for* the maintainer's current sketch on the
settlement question and *against* its current presentation: §8.4's
"t-of-n distributes the trust; it does not remove it" is correct and
must stop being a footnote-grade admission. bvbfan's label —
"federation of oracles" — is accurate. His further step, that a
federation label settles the matter against Phase B, does not
follow, for the custody reason in §1.3. Both halves are argued below,
because an evaluation that only ratifies is not an evaluation.

## 1. What is being decided, and the standard

### 1.1 The exact slot a price fills

A Phase B pegged property targets 1 USD. The protocol consumes a
price — USD per whole bond unit, stored as `Entry.last_price`
(`PEG-DESIGN.md` §6.1, §8) — in exactly two places:

1. **Coverage at issuance** (§7.3): `cov = (last_price × B) / (10^8 × S)`,
   placing the property in OPEN / CUSHION / RECOVERY and gating
   type 58 issuance (with the graduated floor and the conservative
   `min(last_price, pending, next_pending)` rule of §8.2).
2. **Par at settlement** (§7.2): `par(a) = a × 10^8 / last_price`, with
   each queued redemption paid `pay_i = min(par(a_i), B × a_i / S)`
   from the epoch-close fund `B` and supply `S`.

Bridge bonds add a second scalar, attested `backed_supply` (§8.5).
It is not a price and is treated in this document only where a
candidate changes its trust shape (§3.2); the vault draft
(`doc/mastercoin/design/PEG-BTC-BOND-VAULT.md`, PR #428) already
covers the bond-existence question, and this evaluation does not
re-open it. In particular, moving the *bond* to BTC (bvbfan's vault
proposal) changes what backs the peg; it does not remove the price
input, as the maintainer's 17 Dec reply on #38 already states. This
document decides only: **where does `last_price` come from?**

Given constraints, not re-litigated here (per the commissioning
job): price is data, never authority — no price source can move
funds, only inform the two computations above; staleness or
disagreement beyond a band freezes issuance automatically while
redemption continues, degrading toward Phase A behaviour
(deferral, then STALE_EXIT at the last active price, §8.3); and
`FEATURE_PEGGED` stays never-activated.

### 1.2 The evaluation standard (the #306 challenge, applied to price)

Issue #306 requires every function a quorum performs to name its
mathematical replacement — a script, a hash commitment, a parser
rule — or prove none exists. The same standard is applied here, in
the form the commissioning job specifies. For each candidate:

- the trust assumption in one sentence, in the open, naming what a
  "trusted" party can and cannot do under the bounding rules;
- the worst case under a fully malicious price source, worked
  numerically against the pro-rata cap — who loses what;
- liveness under stall, fork, and censorship, and whether the
  freeze rule covers it;
- cost and complexity for a node operator and a redeemer, in code
  surface and in fees;
- a verdict: ADOPT / ADOPT AS FALLBACK / REFUTE, with the killing
  reason.

One grading distinction does most of the work in what follows. It
is taken from the vault draft (§7.2 there) because it is the honest
spine of the whole question, and this document endorses it:

- **Grade 1** — facts consensus can verify before relying on them
  (a registered outpoint exists, is unspent, matches a revealed
  script). No trust needed.
- **Grade 2** — claims consensus cannot verify up front but anyone
  can *disprove* from public data afterwards (equivocation: two
  conflicting signed values for one round from one key; a
  `backed_supply` figure falsified against a published vault set).
  Supports slashing, because the fault is objectively provable
  without judging anything.
- **Grade 3** — claims no chain data can settle, ever. "The bond
  asset traded at $X at time T" is Grade 3. Recording it on-chain
  proves who said it and when, never that it was right.

**No candidate moves a USD price out of Grade 3.** Anyone who claims
otherwise has mislabelled a bound as a proof. The candidates differ
only in *who* supplies the Grade-3 claim, *what it costs to capture*
that supply, *how* the claim fails, and *what else breaks* when it
does. That is still a real decision — capture cost and failure mode
are most of security — but it must not be sold as trust removal.

### 1.3 The Liquid comparison, answered once

bvbfan (18 Dec 2026): the Blockstream federation model "has already
all that features… oracles on other hand are pretty the same, just
call it federation of oracles."

The label is right; the equivalence is not. Liquid's federation
*custodies the BTC*: the peg-in trust is the product, and a
malicious or dead federation can withhold or lose the underlying
coins. A Phase B price set custodies nothing. The bond sits in a
protocol tally reserve (`BOND_RESERVE`); settlement is a
protocol-internal tally move no signer can block, delay, or
redirect (§7.2); an oracle key can move no funds at all (§8.1).
The worst a captured price set can do is mis-split a fund whose
total it cannot change, for as long as its lie survives in public,
one epoch at a time (§2.2 works the numbers). Custody trust and
price-input trust are different shapes with different worst cases,
and collapsing them into one word hides the only question that
matters here: *bounded how?*

The maintainer's 18 Dec reply makes the same distinction from the
other side (the layer's state is derived by parsing Bitcoin's own
chain; under the #306 construction no federation holds a holder's
coins). This document agrees, and adds the converse obligation:
because the distinction is the defence, the spec must carry the
federation label openly wherever holders meet the design — RPC
output, wallet text, §11 residuals — not merely concede it in an
issue thread when challenged. §7 lists the exact spec deltas the
recommendation would require.

### 1.4 Canonical numbers used throughout

All worked examples use the round-2 scenario from #38 so results
compare directly with the thread and with each other:

- Supply `S = 1,000,000` pegged units; bond `B = 1,300,000` bond
  units; `coverage_buffer_bps = 12000` (120%); `epoch_blocks = 6`;
  `staleness_blocks = 144`; escalation 1,440 blocks.
- True bond price $1.00 unless a scenario moves it. True coverage
  `1.00 × 1.3M / 1M = 130%` (OPEN). Pro-rata share = 1.3 bond units
  per pegged unit, worth $1.30 at the true price; par = 1.0 bond
  unit per pegged unit. The $0.30 gap is the issuer/depositor
  excess — the first-loss cushion and, under a low price lie, the
  attacker's prize (§2.2).
- Settlement identity relied on repeatedly (proved in the thread's
  round-2 comment and in `PEG-REDTEAM.md` §2.5): pro-rata
  settlement is **coverage-neutral** — paying `B × a / S` removes
  equal proportions from both sides, so redemptions themselves
  cannot spiral coverage; only a price move (true or attested)
  changes it. And `Σ pay_i ≤ B` always: the fund can be mis-split
  or drained early, never overdrawn.


## 2. Candidate 1 — T-of-n attestation set (the current sketch, §8)

Mechanism, for reference: a per-property set of oracle addresses
registered at flag time and rotated only by timelocked type 62;
standalone type 61 attestations from `t` distinct oracles within
`attest_window_blocks` (6) form a round whose **median** becomes a
pending price; the pending price activates as `last_price` one epoch
later, guaranteeing every redeemer a full epoch of cancel window at a
known price; issuance and withdrawal use the conservative minimum
across active and pending slots; a >50% median move needs a second
confirming round before it unfreezes issuance; issuance requires
`current_block − last_attestation_block ≤ 144`; stale epochs defer
settlement; at 1,440 blocks with nothing pending, STALE_EXIT settles
at `min(par at last active price, pro-rata)` with issuance and
withdrawal frozen (`PEG-DESIGN.md` §8.1–§8.3). MetaDEx prices are
explicitly never an input (§8.2).

### 2.1 Trust assumption

**One sentence: holders trust that fewer than the number needed to
move the median of a `t`-of-`n` round — in practice, that at least
half of any completing quorum — attests prices close to the public
market, and they trust the peg issuer's type 62 rotations not to
replace the set with confederates.**

What that trusted party **can** do: publish a wrong median (within
the bounds of §2.2); go silent and thereby freeze issuance and,
after 1,440 blocks, force STALE_EXIT settlement at its last price;
skim a small sustained bias that the protocol cannot detect (§8.4).

What it **cannot** do: move, freeze, or redirect any funds (oracle
keys authorise attestations only, §8.1; settlement is an internal
tally move, §7.2); overdraw the fund (`Σ pay_i ≤ B` by
construction); settle anyone at a price that was not public for a
full epoch first (§8.2 pending rule); reset the STALE_EXIT clock by
rotation or sub-threshold noise (§8.3 anti-reset); or act
unattributed — every attestation is a signed on-chain transaction
anyone can compare against public markets.

That is a federation of price witnesses. This document's position
is that the spec should call it one (§7, delta D1) *and* that the
bounds above are why the label, by itself, does not kill it.

### 2.2 Worst case under a fully malicious price source

Assume the attacker controls the median completely (bribed or
compromised quorum) and the true price stays $1.00. There are two
lie directions, and they hurt different people. This asymmetry is
the single most under-stated fact in the current spec text: §8.4
treats "too-high" and "too-low" in one breath, but under the
settlement formula they are not symmetric at all.

**Lie low (attested $0.10, true $1.00) — the overpay direction.**
Par becomes `a × 10^8 / 0.10` = 10 bond units per pegged unit, but
`pay_i = min(par, B·a_i/S)` caps every payment at the pro-rata
share, 1.3 bond units. Suppose 100,000 units (10% of supply)
redeem in the poisoned epoch: they receive 130,000 bond units —
$130,000 of true value for a $100,000 claim. The fund falls to
1,170,000 and supply to 900,000; true coverage is still
1,170,000 / 900,000 = **130%**, unchanged, because pro-rata
settlement is coverage-neutral (§1.4). If the lie persists until
everyone redeems, every holder receives 1.3 units ($1.30) and the
fund drains exactly to zero.

Who loses: **the issuer/depositors**, whose $300,000 of excess
(the 30-point cushion) is transferred to redeemers instead of being
withdrawable later. Later holders lose nothing in coverage terms;
early redeemers gain at most `(cov − 1) × Q` of bond value, and the
total transferable amount is bounded by the excess, `(B − S/par)`
in bond units — here $300k, i.e. 23% of the fund, 30% of supply
value. The pro-rata cap converts the scariest-sounding attack
("oracles print a $0.10 price and drain the fund 10×") into a
bounded, one-way transfer of the cushion. Note also the >50%
circuit breaker does **not** save anyone here on the settlement
side — by design it gates only issuance unfreezing; redemption
settles at the active price. What saves holders' coverage is the
cap, and what saves an individual redeemer from the *other*
direction is the cancel window. Saying which mechanism bounds
which direction matters, because hardening the wrong one is wasted.

**Lie high (attested $10.00, true $1.00) — the underpay and
dilute direction.** Par becomes 0.1 bond units per pegged unit.
A redeemer who does not cancel receives $0.10 of bond for a $1.00
claim — a 90% loss on that redemption. Three bounds apply, in
order of strength:

1. The pending-price rule means the $10.00 was public for a full
   epoch before it could settle anything; a watching redeemer
   cancels and loses only time and a cancel fee. The victims are
   therefore precisely the inattentive, the queued-during-deferral
   who stopped watching, and wallet software that does not surface
   pending prices. That is a real population, and §11 must name it
   as such rather than hiding behind "could have cancelled."
2. The loss is confined to epochs that settle under the lie. Once
   the lie is visible (it is on-chain and 10× off public markets),
   rational holders stop queueing; the bleed needs fresh victims
   every epoch.
3. The underpaid bond does not vanish — it stays in the fund,
   raising remaining holders' coverage. The transfer is from the
   epoch's redeemers to remaining holders and, ultimately, to
   whoever can withdraw excess — which is why the STALE_EXIT
   windfall sink (`sunk_windfall_bond`, §11.10 as amended) exists
   and why an equivalent sink question must be asked for
   lie-high epochs outside STALE_EXIT (§7, delta D3 raises this
   as an open question rather than pretending it is settled).

The high lie's second effect is worse than the first:
**over-issuance.** Coverage is computed from the attested price,
so at attested $10.00 apparent coverage is 1,300%. The graduated
floor (§7.3) is no obstacle — it too reads the attested price.
An issuer colluding with the quorum (or the quorum alone, if the
issuer is merely opportunistic) can issue against phantom
coverage: e.g. issue 9,000,000 new units, taking supply to
10,000,000 while apparent coverage still reads 130%. New buyers
pay ~$1.00 for units whose true pro-rata claim is
1,300,000 / 10,000,000 = $0.13 of bond. When an honest price
returns, coverage collapses to 13% (RECOVERY), issuance freezes,
and every holder — old and new — redeems pro-rata at $0.13.
Pre-attack holders lose $0.87 per unit ($870k in aggregate) to
dilution; the issuer captured the sale proceeds of the 9M units
off-protocol. **The pro-rata cap does not bound this loss at
all** — it bounds settlement, not issuance. The cap on the damage
is instead (a) time: the lie must survive the >50% breaker (two
confirming rounds) and the pending epoch before it unfreezes
anything, in public; (b) the conservative-min rule, which gives
no protection against a *sustained* lie, only against a pending
crash being front-run — do not mistake it for a defence here;
and (c) attribution: the attestations and the type 58s are signed
and permanent.

Honest summary of the worst case: a captured quorum plus a
complicit or asleep issuer can dilute holders arbitrarily close
to zero *through issuance*, and can tax inattentive redeemers up
to ~90% per poisoned epoch *through settlement*; a captured
quorum alone, against a non-issuing property, can do neither —
it can only hand the cushion to redeemers (lie low) or tax the
inattentive (lie high, if they stay queued). Any future hardening
budget should be spent on the issuance side first. One cheap,
already-specced lever deserves emphasis: because over-issuance
needs the lie to persist across the breaker and the pending
epoch, lengthening the confirmation requirement for
issuance-unfreezing moves buys detection time at zero settlement
cost. Whether 2 rounds is the right number is a parameter
question for the maintainer, flagged in §7 (D4).

For comparison with §3, define **profit from corruption (PfC)**
for this design as the maximum extractable from one captured
median: `PfC ≈ max(cushion transfer, per-epoch skim, dilution
proceeds)`. On the canonical numbers: cushion $300k; a subtle
5% bias skim on an epoch redeeming 10% of a 1M supply is $5k per
epoch, indefinitely repeatable until noticed (the red team's
§2.6 figure — +5% on 20M supply skims $1M — is the same arithmetic
at scale); dilution proceeds are bounded only by what buyers will
pay before the lie collapses. PfC therefore **grows with supply
and with redemption flow**, while the cost of bribing a fixed
named set does not. Every price candidate must answer how its
cost of corruption scales against this number. Candidate 1's
answer is: it doesn't — capture cost is whatever `t` reputations
cost — and that is its deepest weakness, deeper than the
federation label.

### 2.3 Liveness: stall, fork, censorship

- **Stall (oracles silent, dead, or keys lost).** Issuance freezes
  at 144 blocks; settlement defers; at 1,440 blocks STALE_EXIT
  settles the queue at the last active price with the pro-rata cap
  still applied, so a dead set cannot brick the fund forever
  (§8.3). The disclosed cost: in an unattested crash, early
  STALE_EXIT leavers can take up to `(cov−1)/cov` of the fund
  relative to true pro-rata ≈ 16.7% at the 120% buffer (§11.10),
  mitigated by the windfall sink. The freeze rule **covers** this
  case — it was designed for it.
- **Fork / split set (oracles attest divergent prices).** The
  median absorbs a minority of wild attestations; a round needs
  `t` distinct signers inside 6 blocks, so a set split below `t`
  on both sides is simply a stall (above). A set split with both
  sides ≥ `t` in successive windows produces oscillating medians:
  the >50% breaker keeps issuance frozen through the fight, and
  settlement uses each active price for an epoch with the cancel
  window intact. Ugly, public, bounded. The freeze rule covers
  the issuance side; settlement fairness during oscillation rests
  entirely on holders watching pending prices — same caveat as
  §2.2.
- **Censorship (miner excludes type 61s, or fees spike).**
  Attestations are ordinary Bitcoin transactions carrying Omni
  payloads; censoring them selectively requires the same sustained
  miner collusion as censoring any tx class, and 144 blocks is a
  long time to sustain it against fee pressure. If sustained, the
  system degrades exactly as in the stall case — freeze, defer,
  STALE_EXIT — which is the safe direction: censorship can deny
  *freshness*, never forge a price. Censorship of redemption
  *requests* delays queue entry but cannot touch queued payouts
  (protocol-internal settlement, §7.2/§7.4). Covered.

The one liveness hole the freeze rule does not cover is social:
recovery from a dead set needs the issuer alive and willing to
rotate via type 62 (timelocked). A dead set plus a dead issuer
leaves STALE_EXIT as the terminal state — holders exit at the
last price, capped pro-rata, and the property never issues again.
That is a disclosed, survivable end (§11), not a lockup.

### 2.4 Cost and complexity

- **Code surface:** already specced to implementable level —
  types 61/62 parsers, round/median/pending state in `Entry`,
  derived round state under the §6.2 reorg rules, consensus-hash
  inclusion. This is the cheapest candidate to build *because the
  work is done*, and an evaluation must discount that fact
  appropriately: incumbency is not merit. It is, however, real —
  the other candidates' surfaces (§3.4, §4.4) are strictly larger
  and currently unspecced.
- **Node operator cost:** validating `t` signatures per round per
  Phase B property and storing two pending slots — negligible
  next to block validation. No off-chain component is required to
  run a node; price *production* is the oracles' problem.
- **Fee cost (the honest bill):** the heartbeat is a perpetual
  on-chain cost borne by oracle operators (and, economically, by
  whoever subsidises them — usually the issuer, which holders
  should note when assessing oracle independence). Staying inside
  the 144-block staleness bound needs at minimum one completed
  round (`t` transactions) per day per property; a responsible
  cadence is far higher. At `t = 3`, one round per epoch (6
  blocks, 24 epochs/day) is 72 attestation txs/day/property; at
  a modest 10 sat/vB and ~250 vB per Class C tx that is
  ~180,000 sat/day (~$180/day at $100k/BTC) to keep one
  property's price fresh at epoch granularity — and ~$8/day at
  the bare minimum of one round per day, with correspondingly
  staler coverage checks. A fee-spike week at 200 sat/vB
  multiplies either figure by 20 (≈$3,600/day at epoch
  cadence), which is precisely when price freshness matters
  most.
  Whoever sets the cadence is choosing a point on this curve,
  and the spec currently says nothing about who pays. §7 (D5)
  flags this: an unfunded heartbeat is a liveness assumption in
  disguise.
- **Redeemer cost:** one redeem tx (plus a possible cancel tx).
  Settlement itself is free and infee-able (no payout tx). The
  redeemer-facing cost that matters is *attention*: the cancel
  window only protects holders whose wallets surface pending
  prices (§12 display requirements are therefore load-bearing,
  not cosmetic).

### 2.5 Verdict

**ADOPT** as the Phase B price for coverage and settlement —
with the renaming and disclosures of §7 treated as part of the
adoption, not optional polish. Saving reason: it is the only
candidate whose worst case is fully characterised, whose failure
direction is freeze-and-degrade rather than settle-wrong, and
whose trusted parties cannot touch funds. Its unfixable weakness
— capture cost does not scale with PfC (§2.2) — is shared by
candidate 3 today and by candidate 2 as specified (§3.2); it is
a reason to bound Phase B property size honestly in holder-facing
text, not a reason to prefer a mechanism that hides the same
weakness behind market language.


## 3. Candidate 2 — Bonded oracle market (bvbfan's variant)

Mechanism as commissioned: an **open role** — anyone posts a bond
and publishes prices on-chain; mispricing is arbitraged; provable
misbehaviour costs the bond; participants prove existence by
evidence on-chain (bvbfan, 17–18 Dec 2026 on #38: "everyone
participating the protocol should proof its existence by evidence
on-chain"; "everyone could be an oracle or arbiter to provide a
price feed or review parameters and guaranteed the bond, the only
thing that protocol should prevent is malicious oracle / arbiter
or malicious agreement between 2 of 3 parties").

To evaluate it fairly it must first be made implementable, because
"open market" is not yet a consensus rule. At validation time the
protocol must still answer deterministically: whose attestations
count, how many make a round, how they combine, what the bond
secures, and who decides a bond is forfeit. Every implementable
answer known to the literature is a *selection rule plus a robust
aggregate* — stake-weighted median, top-`N`-by-stake threshold
median, sortition, or optimistic assertion with a dispute window
(UMA's model: a proposer posts a bond and asserts; anyone may
dispute by posting a matching bond; disputes resolve by
token-holder vote, under the design rule `Cost of Corruption >
Profit from Corruption`). The vault draft reaches the same
reduction (§7.3 there): from consensus's chair, open and named
forms state the identical guarantee — "the active price is the
median of at least `t` qualifying signed attestations." This
section therefore evaluates the *strongest* implementable version:
open entry gated by slashable stake, median aggregation, and —
where a dispute judge is required — says explicitly what that
judge would have to be on this layer. Weak versions (open entry,
no stake) fail trivially and are dealt with in one paragraph
(§3.2, Sybil).

### 3.1 Trust assumption

**One sentence: holders trust that a majority of qualifying stake
(or of the dispute electorate) values its bond and future fees
more than the one-shot profit from a captured median — an economic
trust assumption about anonymous capital, replacing candidate 1's
reputational trust assumption about named parties.**

What the trusted aggregate **can** do: everything candidate 1's
quorum can do (§2.1) — publish a wrong median, skim bias, go
silent — plus, in dispute-based variants, capture the *judge* as
well as the feed. What it **cannot** do: move funds (price is
still only data entering §7.2/§7.3); overdraw the fund; or act
unattributed (attestations and bonds are on-chain — bvbfan's
"evidence on-chain" is genuinely delivered for *existence and
attribution*; §3.2 is about why existence is not correctness).

Note what the sentence does not say: it does not say "no party is
trusted." The trust moved — from named reputations to the
distribution of bonded capital and the honesty of a dispute
process. Whether that is an improvement is an empirical question
about numbers, which is why §3.2 insists on numbers.

### 3.2 Worst case under a fully malicious price source

The settlement arithmetic is candidate 1's, unchanged: lie low
transfers at most the cushion ($300k canonical) to redeemers;
lie high taxes non-cancelling redeemers and — the dangerous
direction — enables dilution through over-issuance (§2.2). A
bonded market changes only **what the lie costs the liar**. So
the whole evaluation collapses to one inequality, UMA's:
`CoC > PfC`, with PfC as defined in §2.2. The candidate fails or
survives on whether its bond can actually be taken, and whether
taking it costs more than the lie earns. Three problems, in
increasing order of severity:

**Problem 1 — Sybil (kills the unstaked version outright).**
"Anyone can be an oracle" without capital at risk means the
attacker is also anyone, `t` times over, at the cost of `t`
transaction fees (maintainer's 17 Dec reply; vault draft §7.3
concurs). A median of free identities is strictly weaker than
candidate 1's named set. Any serious version therefore needs
stake. This is not a detail; it is the candidate.

**Problem 2 — The bond cannot be slashed for being wrong
(the killing problem).** Slashing needs a fault consensus can
verify without judging price truth (Grade 2, §1.2). "The price
was wrong" is Grade 3: there is no on-chain fact to check it
against. The faults that *are* slashable without a judge are:
equivocation (two signed prices for one round); attesting a
falsifiable *quantity* wrongly (`backed_supply` against a
published vault set — Grade 2 because vaults are on-chain); and
silence, if the design chooses to punish it. None of these is
"the median was 10% off the public market." An attacker who
never equivocates, always shows up, and simply attests a
profitably wrong price in single file with co-captured stakers
**commits no slashable fault** under any judge-free rule. The
commissioned phrasing — "provable misbehaviour costs the bond" —
is therefore true only for the behaviours that do not include
the attack that matters. (Slashing *statistical* deviation —
"your attestation was >X% from the round median" — punishes
honest outliers during genuine crashes, rewards herding toward
whatever the majority says including a captured majority, and
still never references truth. It secures agreement, not
accuracy.)

The only known escape is a **dispute judge**: someone or
something that decides, after the fact, what the price *was*.
UMA's judge is a token-holder vote whose security rests on the
voting token's market capitalisation (corrupting the vote must
cost more than any single lie earns, and the token's value would
collapse if it visibly lied). This layer has no such asset: OMNI's
market depth cannot secure a PfC that scales with peg supply
(§2.2), and creating a new vote token to secure the peg makes
the peg's safety reflexive on that token's price — the exact
structure the design's Terra gate (§7.5) exists to refuse.
Alternatives are worse: judge = the issuer (hands the issuer the
price, rejected throughout #38); judge = a named panel
(candidate 1 with extra steps and a slashing theatre attached);
judge = "the DEX price" (candidate 3, refuted in §4). **Until a
judge is named that this layer can actually field, the bonded
market's bond secures attribution hygiene, not price
correctness.**

**Problem 3 — "Mispricing is arbitraged" does not survive
contact with the settlement rule.** Arbitrage corrects a price
when someone can profit by trading against it *at that price*
until it moves. Here nobody trades at `last_price`: it is not a
quote anyone must honour in size; it is an input to a formula
that pays `min(par, pro-rata)` once per epoch. Walk the supposed
arbitrage: median lies high ($10 attested, $1 true). The
arbitrageur's available trades are (a) don't redeem (no profit,
no correction), (b) buy pegged units cheaply on secondary markets
from panicked holders and redeem later at an honest price — a
profit extracted from *holders*, available under every candidate,
which corrects nothing about the attestation; or (c) in the
lie-low direction, redeem and collect the cushion — which
*pays* the arbitrageur from the fund's excess while leaving the
false median untouched. In no branch does arbitrage move the
attested price toward truth, because attestations are not
orders. (Contrast a real market-maker oracle, where the reporter
must trade at their quote — no such obligation exists or is
proposed here.) What discipline exists is reputational and
detective: anyone can compare attestations to public markets —
true under candidate 1 identically.

**Sizing, for completeness.** Even granting a judge, the stake
must beat PfC *per capture*. Canonical PfC components: $300k
cushion; unbounded-until-noticed dilution proceeds; $5k/epoch
skim at 5% bias and 10% flow, repeatable. A median needs
`⌈t/2⌉` captured seats; if each seat bonds `K`, deterrence needs
roughly `⌈t/2⌉ × K > PfC` *at every supply the property may
reach*, since PfC grows with supply while `K` is fixed at entry
unless the protocol dynamically scales required stake with `S`
and flow — a rule nobody has specced, which itself needs a price
to compute PfC in bond units (circularity worth one sentence:
sizing a USD-denominated deterrent needs the very price being
secured). UMA can state its inequality because one global token
capitalisation stands behind all queries; a per-property bonded
set on this layer starts from zero capitalisation per property.
Cold-start is §3.3's problem as well.

Who loses in the worst case is therefore identical to §2.2 —
non-cancelling redeemers (lie high), pre-attack holders via
dilution, depositors via the cushion (lie low) — with one
addition unique to this candidate: **honest stakers** can lose
their bonds to a captured dispute process or to deviation-based
slashing during a genuine crash, i.e. the mechanism introduces a
new class of victim without removing the old ones.

### 3.3 Liveness: stall, fork, censorship

This is the candidate's genuine strength, and it should be
recorded fairly:

- **Stall.** An open set degrades gracefully: silent attesters
  can be replaced by new entrants without an issuer-signed,
  timelocked type 62 rotation. The dead-set-plus-dead-issuer
  terminal state of §2.3 softens — anyone may bond in and
  restart the heartbeat. This is a real liveness/governance win
  (vault draft §7.3 agrees). Its size depends on the entry rule:
  if entry needs stake lockup plus an activation delay (needed
  to prevent flash-capture — bond in, lie, bond out), restart
  latency is that delay; if entry is instant, see Problem 1.
- **Fork / disagreement.** Stake-weighted medians fork the same
  way named medians do; the freeze-on-disagreement rule applies
  unchanged (no completing round → staleness → freeze →
  STALE_EXIT). Dispute-based variants add a second liveness
  dependency: during a dispute window, does the asserted price
  settle, freeze, or wait? UMA-style optimism needs settlement
  to *wait* for the liveness window — on a 6-block epoch clock
  with 10-minute blocks, a meaningful dispute window is measured
  in days, during which either redemptions queue unsettled
  (liveness cost borne by redeemers in every dispute, including
  frivolous ones — a griefing lever: dispute every round, freeze
  settlement forever at the cost of one bond per round) or they
  settle optimistically and the dispute can only punish, never
  correct, a settled epoch (funds already moved by tally; the
  protocol has no clawback, correctly, per the Fei gate). Either
  horn is worse than candidate 1's pending epoch, which buys the
  same "see it before it settles you" property in one hour
  without a judge.
- **Censorship.** Same as §2.3 for attestations, plus censorship
  of *bonds and disputes* becomes a capture tool: censor honest
  disputes during the window and the false assertion finalises.
  On Bitcoin fee markets this needs sustained miner collusion,
  but the candidate strictly enlarges the set of transactions
  whose censorship is profitable.

Net: better stall recovery, worse dispute-griefing surface. The
freeze rule covers disagreement in both candidates; it does not
cover the dispute-window dilemma, which is new machinery this
candidate alone requires.

### 3.4 Cost and complexity

- **Code surface (largest of the three):** everything in
  candidate 1 (attestation rounds, median, pending logic) *plus*
  a stake registry (bond-in/bond-out tx types or tally reserves),
  selection/weighting rules, activation and exit delays, evidence
  transactions for equivocation, slashing execution as consensus
  tally moves, dispute lifecycle state, and — if a judge exists —
  its entire voting machinery. Each is consensus code in the
  parser, with reorg and consensus-hash consequences of the kind
  `PEG-REDTEAM.md` §2.4/§2.11 already flags as this design's most
  dangerous surface. None of it is specced today; the vault draft
  explicitly defers staked attestation as "a follow-up design…
  worth writing" (§7.3 there), which is the correct status and
  should stay the status until §3.2 Problem 2 has an answer.
- **Node operator cost:** all of candidate 1's validation plus
  stake/dispute state. No off-chain duty.
- **Capital cost (the hidden fee):** attesters must lock `K`
  per seat per property and be paid for that lockup plus
  heartbeat fees (§2.4's curve), or the set stays empty. The
  design charges zero protocol fees (a redemption fee fails the
  Fei gate; §11 and `PEG-PRIOR-ART.md` §3.2), so there is **no
  honest revenue stream to pay bonded attesters with** — the
  same objection that killed the junior tranche, arriving again
  through the oracle door. Subsidy by the issuer recreates
  candidate 1's dependence with extra lockup; subsidy by
  inflation of a new token imports reflexivity. A candidate
  whose honest participants have no specified income has an
  unspecified honest set, and an unspecified honest set has no
  capture cost anyone can compute.
- **Redeemer cost:** unchanged tx fees; longer effective
  settlement latency in disputed epochs (§3.3).

### 3.5 Verdict

**REFUTE** as a price-correctness mechanism for Phase B.
Killing reason: a merely-wrong USD price is Grade 3 — no
judge-free consensus rule can slash for it — and this layer
cannot field the dispute judge (a vote token with capitalisation
> PfC) that every working bonded-oracle system ultimately rests
on, without violating the design's own Terra gate. As specified,
the candidate is candidate 1 with its trust moved from named
reputations to anonymous capital, its Sybil resistance made
conditional on unspecced stake rules, and its honest participants
left unpaid.

**Salvage, explicitly:** two parts survive the refutation and
should not be lost with it. (a) *Grade-2 staking as hardening of
candidate 1*: named oracles post bonds slashable for equivocation
and for falsified `backed_supply` — faults consensus can verify.
This converts "trust the median" into "trust the median, and
provable cheating costs a stated amount" (vault draft §7.3).
It still cannot slash a wrong price, and must never be marketed
as doing so. (b) *Open entry as a liveness repair*: a specced
path for bonded newcomers to join a stalled set without issuer
action would close §2.3's social hole. Both are follow-up specs
against candidate 1's machinery, gated on solving the
"who pays honest attesters" problem above. If bvbfan (or anyone)
specifies a fieldable judge plus stake sizing that beats §2.2's
PfC at stated supply caps, this verdict should be revisited —
the evaluation standard cuts both ways, and §7 (D6) records the
re-opening conditions so the refutation is falsifiable rather
than tribal.


## 4. Candidate 3 — Endogenous DEX price

Mechanism as commissioned: no external oracle; `last_price` is
derived by consensus from the layer's own distributed exchange —
the MetaDEx (property-vs-property order book) price of the
pegged-unit / bond-property pair, or the DEx (property-vs-BTC)
price of the bond property — presumably hardened as a median or
time-weighted average over a trailing window. The current spec
states the opposite ("MetaDEx prices are never an input", §8.2),
on the ground that painting the DEX price must buy the painter
nothing. This section tests whether that sentence can be
retired. It cannot, for a reason that comes before all questions
of depth:

### 4.1 Trust assumption — and the category error in front of it

**One sentence (the assumption the candidate needs): holders
trust that the cost of moving the DEX window price, set by honest
two-sided depth from traders with no position in the peg's
redemption queue, exceeds the profit from settling or issuing at
the moved price.**

But first: **the peg/bond DEX price answers the wrong question.**
§7 needs the bond's value in USD. The peg/bond pair's market
price is the market's valuation of *the peg itself*, in bond
units. In calm times it hovers near expected redemption value —
because traders expect redemption to work — carrying no
independent USD information: if the bond asset halves in USD
overnight and the peg is expected to haircut pro-rata, the
peg/bond price rationally stays near its pro-rata ratio while
true USD coverage collapses from 130% to 65%. Feeding that ratio
back as `last_price` tells coverage nothing moved. Worse, in a
panic the pair price *is* the discount: settling redemptions at
the market's panic valuation converts a temporary liquidity
discount into a permanent, protocol-enforced haircut — the peg
ratifies its own run. This is reflexivity in the precise sense
the Terra gate names (the input derives its value from the
system it is meant to measure), and it is disqualifying for the
settlement slot regardless of liquidity.

The DEx variant (bond-vs-BTC) escapes self-reference only to hit
the anchor problem: it yields BTC per bond unit, and §7 needs
USD per bond unit. USD/BTC must still come from somewhere —
an external attestation (candidate 1 or 2 returns through the
side door, now securing a *more* volatile ratio) or a trusted
USD property on the layer (whose own peg is then the real price
source; the DEX is a pass-through). "No external oracle" is
therefore not a property this candidate can have while the
target is USD. It could have it for a sats-denominated target —
but that target needs no price at all (Phase A with a BTC-ratio
bond; vault draft §4.6), so the DEX adds nothing there either.

What manipulation of the DEX price **can** do (if it were wired
to settlement/coverage): everything in §2.2, purchasable with
trading capital instead of bribes (§4.2 prices it). What it
**cannot** do: move funds directly, overdraw the fund — the same
caps apply. The trust is placed in anonymous market depth,
which, unlike candidate 1's oracles, cannot even be enumerated
ex ante: a holder cannot list *whom* they are trusting.

### 4.2 Worst case: what depth costs, worked honestly

Grant the category error away for one section — suppose the pair
were bond/USD-stable-property with real two-sided flow — and ask
the commissioned question: how much depth before this is a price
source rather than a hope?

The literature's scaling law (Uniswap's TWAP analysis and its
successors) is that manipulation cost grows roughly **linearly
in pool/book depth and in window length**: holding a price `x%`
off market for `W` blocks costs about `x% × (depth that must be
lifted each block) × W`, paid continuously to arbitrageurs who
trade the dislocation back. TWAPs raise cost; they do not remove
the proportionality to depth. Deep Ethereum pools make this
astronomical (a ~$1M wide-range position raising two-block
manipulation cost by orders of magnitude is the usual cited
example) precisely because their depth is in the hundreds of
millions.

Now price it on this layer. MetaDEx is an on-chain **order
book**, not an AMM: there is no passive pool that must be
bought through; the "price" over a window is a statistic of
whatever trades happened to print. On a thin book the attacker
does not fight arbitrageurs — the attacker *is* the flow.
Self-trading (wash prints between own addresses at the target
price) costs one Bitcoin tx fee per print plus any protocol
trade fees, with **zero** market loss, because both sides are
the same wallet. Worked worst case, canonical property, 144-block
TWAP/median window, one print per block at $10.00 (lie high,
to enable §2.2's dilution): 144 wash trades × ~2,500 sat
(10 sat/vB) ≈ 360k sat ≈ **$360** to author the entire window's
price history of a pair that otherwise trades a handful of times
per day. Against PfC measured in hundreds of thousands (§2.2),
`CoC / PfC ≈ 0.001`. Even a heroic assumption — honest flow of
$50k/day that must be outweighed print-for-print — puts capture
in the low thousands of dollars. For `CoC > PfC` at canonical
scale, honest depth must be *comparable to the value that can be
issued or redeemed against one window* — i.e. on the order of
the supply itself (here ~$1M of genuine two-sided flow per
window, sustained forever, from traders indifferent to the
peg's fate). No property on this layer has ever sustained
MetaDEx volume within orders of magnitude of that; the honest
depth today is, for security purposes, zero.

**Bootstrapping is circular.** The peg needs depth to be safe;
depth (market makers quoting tight two-sided books in size)
needs the peg to be trusted and redeemable at a knowable value;
market makers, asked to quote against a redemption price derived
from *their own quotes*, face an unhedgeable feedback loop and
rationally quote wide or not at all. Systems that successfully
use endogenous prices (large AMM TWAPs as *secondary* inputs)
bootstrapped depth for unrelated trading reasons over years,
then consumed the price as a by-product. A peg that must
summon its own depth into existence to secure itself has the
causality backwards. Add Bitcoin's constraints — 10-minute
blocks, no flash liquidity, fee-market latency for
arbitrageurs racing a dislocation — and the window must be
*longer* than Ethereum equivalents for the same cost, making
the price *staler* precisely when crashes make freshness matter
(§4.3).

Who loses under a painted DEX price: identically to §2.2
(dilution of pre-attack holders being the unbounded term), with
two worsenings: the attack needs no conspirators and leaves no
attributable false statement — wash prints are *valid trades*,
so even ex post there is nothing to slash, shame, or rotate
away; and the lie can be re-painted every window for the same
few hundred dollars, whereas candidate 1's captured quorum must
sign its name to every repetition.

### 4.3 Liveness: stall, fork, censorship

- **Stall (no trades).** A DEX price has a failure mode no
  attestation has: *absence of data in a crash*. Exactly when
  coverage matters most, books empty and prints stop; the
  window statistic goes stale or undefined. The freeze rule
  maps cleanly (no qualifying window → freeze issuance), but
  settlement has no "last active price" with the same semantics:
  the last prints before a halt are the *most* manipulated or
  panicked of all (§4.1), so a STALE_EXIT analogue settling on
  them imports the panic as par. Freeze covers issuance;
  redemption degrades to Phase A only by abandoning the DEX
  price entirely — conceding the candidate.
- **Fork.** DEX state *is* chain state, so there is no
  independent fork of the price source; reorgs rewrite recent
  prints, which rewrites the window — settlement must therefore
  use only deeply-confirmed windows, adding lag, or accept
  reorg-dependent settlement prices (a new consensus hazard:
  two nodes on competing tips compute different pay factors for
  the same epoch until the reorg resolves; epochs settling at
  boundaries near the tip inherit fork risk that candidate 1's
  confirmed-round-plus-pending-epoch structure was built to
  avoid).
- **Censorship.** Censoring trades = censoring the price source,
  and selectively censoring *corrective* arbitrage prints while
  admitting the attacker's is a strictly more powerful lever
  than censoring attestations (which can only deny freshness,
  §2.3): here censorship can *author* the price, by exclusion.

### 4.4 Cost and complexity

- **Code surface:** deceptively large. Consensus must derive a
  window statistic deterministically from trade history: which
  prints qualify (minimum size? distinct parties? — every filter
  is a new attack surface and a new way for honest history to be
  excluded), carry the window state in consensus state through
  reorgs, include it in the consensus hash, and bound the
  computation per block. This is index-grade state of exactly
  the kind `PEG-REDTEAM.md` §2.4 warns about, in service of the
  least trustworthy input of the three.
- **Node operator cost:** maintaining whatever trade-window state
  the rule requires for every Phase B property, forever — small
  per property, unbounded across properties, and paid by all
  nodes whether or not they care about any peg.
- **Fees:** no heartbeat bill (§2.4's curve disappears — the
  candidate's one clean cost win). The cost reappears as spread
  and slippage paid by redeemers (settlement at a market price
  *is* paying the market), and as the market-making subsidy
  someone must provide before depth exists (§4.2) — unpriced,
  unspecified, and without which the security claim is void.
- **Redeemer cost:** redemption value becomes unknowable in
  advance beyond the pro-rata floor/ceiling — the redeemer
  queues against a window that has not finished printing,
  losing candidate 1's known-price cancel guarantee entirely.
  For a design whose stated virtue is a "dumb, auditable rule"
  a holder can recompute before acting (`PEG-PRIOR-ART.md` §2),
  this alone is close to disqualifying.

### 4.5 Verdict

**REFUTE** as the settlement or coverage price. Two independent
killing reasons, either sufficient: (1) the peg/bond market price
measures the peg's own discount, not the bond's USD value —
wiring it to par is reflexive and fails the Terra gate, and the
DEx variant still needs an external USD anchor, so "no external
oracle" is unattainable for a USD target; (2) at this layer's
real depth the window price can be authored for ~hundreds of
dollars of wash-trade fees against a PfC of hundreds of
thousands, and the depth that would fix this (≈ supply-scale
honest flow per window) cannot bootstrap from the peg itself.

**ADOPT AS FALLBACK in exactly one emasculated role:**
freeze-only disagreement tripwire. Liquity's dual-oracle
precedent is the shape (primary Chainlink, fallback Tellor;
>50% round deviation or >5% inter-oracle disagreement changes
system behaviour, and both-frozen falls back to the last good
price — never to the suspect one): a *secondary* signal is used
to **stop** trusting, never to **settle**. Translated here: if a
specced DEX window statistic deviates from `last_price` by more
than a wide band for a sustained window, freeze issuance (in
addition to §8's rules) until they reconverge. A painted DEX can
then cause only a denial of issuance — the safe failure this
design already accepts from oracle silence — and a genuinely
captured attestation set (§2.2's dilution attack, the worst
case that matters) must additionally paint or explain away a
public market screaming disagreement. The tripwire must never
settle redemptions, never unfreeze anything, and never feed
coverage arithmetic. Speccing it is optional and separable
(§7, D7); the refutation of the settlement role is not
conditional on adopting it.

## 5. Head-to-head

| Dimension | 1. T-of-n (§8) | 2. Bonded market | 3. Endogenous DEX |
|---|---|---|---|
| Trust in one line | Named quorum's median ≈ market | Bonded capital's median ≈ market | Market depth > manipulation profit |
| Trusted party can move funds? | No | No | No (no party; depth itself) |
| Overdraw fund? | No (`Σ≤B`) | No (`Σ≤B`) | No (`Σ≤B`) |
| Worst settlement loss | 90%/epoch, non-cancellers only | Same | Same, minus cancel guarantee |
| Worst issuance loss | Dilution ≈ supply (collusion) | Same | Same, for ~$360 of wash fees today |
| Capture cost vs PfC (§2.2) | Fixed (reputations); PfC grows | Unspecified; needs judge + stake > PfC | ≈0.001 × PfC at real depth |
| Wrong price slashable? | N/A (no stake claimed) | **No — Grade 3** (killing) | No (wash prints are valid) |
| Measures the right quantity? | Yes (bond USD, as asserted) | Yes (bond USD, as asserted) | **No — peg's own discount** (killing) |
| Stall behaviour | Freeze → STALE_EXIT | Freeze; open re-entry (best) | Freeze; last prints are panic prints |
| Censorship can forge price? | No, only staleness | No; can forge dispute outcomes | Yes, by exclusion of arbitrage |
| Known price before settling? | Yes (pending epoch) | Only with dispute-window latency | No (window still printing) |
| New consensus surface | Specced (61/62) | Largest; unspecced | Large (window state); unspecced |
| Perpetual fee/capital bill | Heartbeat txs (§2.4) | Heartbeat + locked stake, unpaid | None; replaced by spread + MM subsidy |
| Honest participant income | Unspecified (flagged D5) | Unspecified (fatal, §3.4) | Trading profit (needs pre-existing flow) |

Reading the table vertically is the argument: the pro-rata cap
equalises the *settlement* rows across all three candidates —
which is the bounding rules working as commissioned — so the
decision is made entirely in the issuance, capture-cost,
correct-quantity, and liveness rows. Candidate 1 loses the
capture-cost-scaling row honestly and wins or ties every other
load-bearing row. Candidates 2 and 3 each have one row marked
"killing" that no parameter choice repairs.

## 6. Recommendation (for the maintainer's ruling)

1. **Adopt candidate 1 as the sole Phase B settlement and
   coverage price**, on the §8 machinery as specced. This
   endorses the maintainer's current sketch *as a mechanism*
   after subjecting it to the same standard as its challengers —
   including the finding (§2.2) that its unbounded loss runs
   through issuance dilution, not settlement, which the current
   §8.4 text understates and must correct (§7).
2. **Adopt bvbfan's label as official terminology.** Wherever
   holder-facing text describes Phase B, the oracle set is
   called trusted, the federation comparison is stated with the
   custody distinction (§1.3), and §8.4's admission is promoted
   from a closing paragraph to the section's opening position.
   An evaluation that recommends a trusted component while
   letting the documentation keep the word at arm's length
   would be doing the exact thing the 18 Dec challenge accuses
   the design of. This is the part of the recommendation that
   goes *against* the sketch as currently presented, and it is
   not severable from part 1.
3. **Refute candidate 2 for Phase B**, record the Grade-3
   killing reason in `PEG-PRIOR-ART.md`, and commission its two
   salvageable parts (Grade-2 fault staking; open re-entry for
   stalled sets) as separate follow-up specs against candidate
   1, each gated on naming honest attesters' income. Record
   the falsifiable re-opening conditions (§7, D6) so this reads
   as "not with this layer's assets today," not "never."
4. **Refute candidate 3 for settlement/coverage permanently**
   (the reflexivity reason does not expire with liquidity),
   keep §8.2's "MetaDEx prices are never an input" for all
   value-bearing uses, and *optionally* spec the freeze-only
   disagreement tripwire of §4.5 as defence-in-depth against
   §2.2's dilution attack. If specced, its only output is
   "freeze issuance"; any future proposal to let it settle must
   re-litigate §4.1, not this tripwire.
5. **Phase A proceeds regardless.** Nothing here gates the
   in-kind phase, and this document should not be readable as
   Phase B urgency: with `FEATURE_PEGGED` never-activated, the
   correct sequencing remains Phase A machinery first, Phase B
   price only when a property, an oracle set with named
   accountable operators, and a funded heartbeat (§7, D5)
   actually exist.

**What would change this recommendation:** (a) a fieldable
dispute judge for candidate 2 — concretely, an asset or
institution whose capture cost demonstrably exceeds PfC at a
stated supply cap, without reflexivity; (b) sustained,
externally-motivated DEX depth within an order of magnitude of
supply for candidate 3 *plus* an answer to §4.1's anchor problem
that does not smuggle candidate 1 back in; (c) evidence that
named-set capture is cheaper in practice than §2 assumes (e.g.
the pilot's realistic oracle set turns out to be the issuer's
own addresses — in which case Phase B should not ship at all
until a genuinely independent set exists, a stronger conclusion
than switching candidates).

## 7. Proposed spec deltas IF the recommendation is adopted

Proposals only; each must pass the Fei and Terra gates (§7.5)
on its own when actually amended into `PEG-DESIGN.md`. This
document makes no spec change itself.

- **D1 — Naming (from recommendation 2).** §8 opens by stating
  the oracle set is a trusted federation of price witnesses,
  with §1.3's custody distinction in the same paragraph; §12
  wallet/RPC text for Phase B properties must display the set
  size, threshold, and last-round age wherever a redemption can
  be initiated.
- **D2 — §8.4 rewrite by lie direction.** Replace the symmetric
  treatment with §2.2's asymmetry: lie-low bounded by the
  cushion via the pro-rata cap; lie-high settlement loss borne
  by non-cancelling redeemers (named as inattentive holders,
  not abstract "could have cancelled"); lie-high *issuance*
  dilution stated as the unbounded worst case with its actual
  bounds (breaker rounds + pending epoch + attribution).
- **D3 — Open question recorded, not resolved here:** whether
  lie-high epochs outside STALE_EXIT need a windfall-sink
  analogue so underpaid excess cannot later be withdrawn by
  the parties who benefited from the lie. Needs its own
  red-team pass; do not improvise it in the same amendment.
- **D4 — Parameter question for the maintainer:** number of
  confirming rounds before a >50% move unfreezes issuance
  (currently 2). §2.2 shows this number *is* the dilution
  defence's time constant; choose it as such, in the open.
- **D5 — Funded heartbeat.** Registration of a Phase B oracle
  set should require a stated attestation cadence and fee
  funding arrangement (off-chain agreements are fine; silence
  is not), so liveness is a disclosed operational commitment
  rather than a hope. Pairs with the §10 operator-requirements
  pattern already used for the DLC hedge.
- **D6 — Candidate 2 re-opening conditions** recorded in
  `PEG-PRIOR-ART.md`: named dispute judge fieldable on this
  layer; stake-sizing rule with `CoC > PfC` proved at the
  property's supply cap; honest-attester income stream that
  passes the Fei gate. All three, not any one.
- **D7 — Optional DEX tripwire** (§4.5): freeze-only,
  wide-band, sustained-window, settles nothing. Separate spec;
  §8.2's "never an input" amended only to carve out this single
  non-value-bearing use, in those words.

## 8. Residuals this evaluation itself carries

- PfC/CoC figures are worked at canonical scale ($1M supply)
  with stated fee assumptions; they scale as §2.2 describes but
  no live market data for this layer's DEX depth was available
  beyond the qualitative record in the repo — §4.2's conclusion
  needs depth to be wrong by ~3 orders of magnitude to flip,
  and says so.
- Candidate 2 was evaluated in its strongest implementable form
  (§3 preamble); if bvbfan's intended mechanism differs
  materially — in particular if "arbiter" custody (§3 of the
  vault draft) and price attestation are meant as one role —
  the evaluation of that merged role belongs to the vault
  markup (PR #428), and this document's §3 should be re-read
  against his corrections there. The Grade-3 point survives any
  such correction; the liveness scoring might move.
- This is a paper evaluation against specced (not implemented)
  machinery: `PEG-DESIGN.md` §7–§8 as reconciled, at
  `NEVER_ACTIVATED_BLOCK`. Implementation, when it exists, gets
  its own red-team per the thread's standing practice; nothing
  here substitutes for it.

## Sources

Repo (primary):

- Issue #38 thread, incl. maintainer summary (12 Dec 2026),
  round-2 numeric scenario (12 Dec 2026), and bvbfan replies of
  17 Dec 2026 (07:01Z, 18:20Z) and 18 Dec 2026 (06:56Z), with
  maintainer replies 17 Dec 11:25Z / 22:04Z and 18 Dec 01:48Z /
  13:14Z / 14:28Z.
- `doc/mastercoin/PEG-DESIGN.md` — §2 parameters, §6.1 formulas,
  §7.2 settlement, §7.3 coverage/regimes, §7.5 amendment gates,
  §8 heartbeat (oracle set, median, pending price, breaker,
  staleness, STALE_EXIT, §8.4 bounds, §8.5 `backed_supply`),
  §11 residuals.
- `doc/mastercoin/PEG-REDTEAM.md` — §2.5 order-independence,
  §2.6 oracle-moment concentration, §2.7 coverage-evaluation
  finding that produced the §8 heartbeat.
- `doc/mastercoin/PEG-PRIOR-ART.md` — mechanism table (Maker
  OSM / Chronicle pending price; Liquity regimes; Reflexer
  rejection), §3.2 junior-tranche rejection (no honest fee
  stream).
- `doc/mastercoin/design/PEG-BTC-BOND-VAULT.md` (PR #428) —
  §7.1 two scalars, §7.2 evidence grades, §7.3 consensus-visible
  equivalence of open vs named sets and Grade-2 staking salvage.
- Issue #306 — quorum-function replacement standard adopted in
  §1.2.

Public:

- UMA optimistic oracle: proposer/disputer bonds, dispute
  resolution by token-holder vote (DVM), and the
  `Cost of Corruption > Profit from Corruption` design rule —
  UMA whitepaper and protocol documentation.
- Uniswap TWAP manipulation-cost analysis (Adams, Wan,
  Zinsmeister, 2022) and successor write-ups: cost scales
  ~linearly with pool liquidity and window length; deep pools
  are the entire defence — §4.2's scaling law.
- Liquity `PriceFeed`: Chainlink primary / Tellor fallback,
  50% inter-round deviation = broken, 5% inter-oracle agreement
  to return, both-frozen → last good price — the dual-oracle
  "distrust, don't settle on the suspect" pattern behind §4.5.
- MakerDAO Medianizer/OSM and Chronicle pending-price delay —
  already credited in `PEG-PRIOR-ART.md` §2; the direct ancestor
  of candidate 1's §8.2 pending rule.
- Blockstream Liquid federation model (federated peg custody)
  — the comparison answered in §1.3.
- Discreet Log Contracts multi-oracle attestation
  (dlcspecs `MultiOracle.md`) — the t-of-n attestation ancestor
  cited throughout #38; note DLCs *also* treat oracle output as
  trusted-signed-data bounded by contract structure, never as
  verified truth — the same posture recommended here.

*End of evaluation. Decision requested: adopt, amend, or reject
§6 as the Phase B price-source position of record for #38.*
