# #306 Anonymity-Set Quantification — the numbers behind the privacy gate

**ANALYSIS ONLY — not built, not activated, not audited. This document
sets no denomination, no batch parameter, and no other mainnet
parameter. It changes no ruling, no claim boundary, and no build.**

**Status:** Anonymity-set quantification for issue #306, written
18 Dec 2026 (Muse, Mac seat) at the maintainer's direction. The #306
build job as amended (Antony, 17 Dec 2026) carries an ANONYMITY GATE:
no mainnet denomination or batch parameter is set until this
quantification exists, and no privacy number is claimed anywhere until
then (`FORCE-EXIT.md` §11.3). This document *is* that quantification.
Its output feeds the #306 spec pass as evidence for the maintainer's
parameter decision. It is not a parameter recommendation dressed as
math: §7 presents parameter regions that pass or fail stated
thresholds under stated patterns, and names the decisions that remain
the maintainer's.

**Working basis (public sources and this repo only):**
`doc/mastercoin/design/FORCE-EXIT.md` (PR #383 lineage,
`design/306-force-exit-complete`; rounds 1–2, §1–§12) and the
quorum-challenge evaluation `doc/mastercoin/design/QUORUM-CHALLENGE.md`
(PR #419 lineage, `muse/20261217-306-quorum-challenge`; MIXED verdict,
including its §4 cost analysis). Also: `PRIVACY-FOUNDATION.md`,
`SHIELDED-CONSENSUS-POOL.md`, `POC-MEASUREMENTS.md`, `FEES.md`, and
`rust/crates/mastercoin-shielded/src/l1_bridge.rs`. §-citations
without a filename are to `FORCE-EXIT.md`; citations to the
quorum-challenge evaluation are prefixed "QC". COST and SIZE figures
copied from those documents keep their measured/estimate labels.
Every new figure in this document is derived in §2's model and
labelled as model output under stated assumptions; arithmetic was
executed, not estimated by hand (reproduction note, Appendix B).

**Claim boundary.** Nothing in this document strengthens any public
privacy claim. §11.3 of `FORCE-EXIT.md` governs every statement here,
including the numbers: they are *candidate-set sizes under a stated
observer model*, not privacy guarantees, and no sentence in this
document may be quoted as "the anonymity set is N" without its
observer, cohort, and assumption qualifiers. Where the model cannot
support a number, this document says so and gives the bound that can
be supported (§8 registers every such case). QA owner: Muse. Merge
authority: lead maintainer only.

**Reading guide.** §1 states what an "anonymity set" can even mean
for segregated vaults — the answer is narrower than the pooled-pool
intuition, and getting it wrong inflates every later number. §2
states the model. §3 gives set size per denomination per epoch. §4
gives drain dynamics, including the elimination effect on earlier
exiters. §5 prices the entry side. §6 inventories exit leakage and
scores each stated mitigation against it. §7 maps parameter regions
against thresholds, as evidence only. §8 is the honesty register:
what cannot be quantified from public data.

---

## 1. What the anonymity set is, for segregated vaults

### 1.1 The pooled intuition does not transfer

In the pooled design (§3 baseline: co-mingled reserve, off-chain
transfers at 0 vB measured, `POC-MEASUREMENTS.md` §1), the natural
anonymity statement is about *notes*: a Triptych spend hides its real
input among a ring of `N` note commitments, and the candidate set is
the ring (measured ring points 16 / 64 / 256,
`SHIELDED-CONSENSUS-POOL.md` §4). Entry and exit amounts are the main
L1-visible leaks, and fixed denominations plus batched, shuffled
peg-outs address them directly (PoC: fixed exit denominations
`1, 5, 10, 50`, `min_batch_size >= 2`, shuffled exit order,
`POC-MEASUREMENTS.md` §8).

The recommended #306 construction (§5 as hardened in §9.3) is a
different object: **fixed-denomination segregated vault UTXOs**, one
vault backing one note, never swept or co-mingled, spent on L1 at
rotation (holder change, §9.4) and at exit (§9.3 path 2). For this
object the following is a chain fact, not a modelling choice:

> **An exit spends the vault that funded the note. The vault UTXO
> identity of every exit is therefore public, with candidate-set
> size exactly 1.** There is no ring, decoy set, or mixing step
> between vault funding and vault spend in the base construction.

So "anonymity set" for #306 can only mean one of the following three
quantities, and every number in this document names which one it is:

1. **Funder↔vault assignment ambiguity (entry anonymity).** If `B`
   deposits fund `B` same-denomination vaults in one batched funding
   transaction (or in indistinguishable transactions the observer
   cannot order against deposits), the observer sees the `B` funder
   inputs and the `B` vault outputs but not the assignment. The
   candidate set for "whose vault is this?" has size at most `B`
   (at most `log2(B)` bits), before timing, fee, address-cluster, and
   wallet-fingerprint leaks cut it down. This is QC §4.1 item 1's
   bound, restated for entry.
2. **Holder-chain ambiguity (circulation anonymity).** Between
   funding and exit, each rotation spends a vault into a fresh vault
   on L1 (§9.4). An unbatched rotation links predecessor and
   successor vault deterministically: candidate-set size 1 for that
   hop (QC §4.1 item 1). A batched rotation of `B_r`
   same-denomination vaults into `B_r` indistinguishable outputs
   gives at most `B_r` candidates per hop. The full entry→exit link
   is the composition of hops; its ambiguity is bounded above by the
   *weakest* hop, not the product of hops, because the observer
   follows UTXO identity through every unbatched hop for free.
3. **Live-count cover (existence ambiguity).** The count of unspent
   vaults of denomination `D`, `N_D(t)`, bounds how many holders
   *could* be behind any future event of that denomination. This is
   the number §5's anonymity paragraph gestures at ("live note count
   per denomination … public; … shrinks … by one note per exit"). It
   is a valid upper bound on quantities 1–2 and the right measure of
   *systemic* cover (how much crowd exists at all), but it is **not**
   the candidate set for a specific exit, which is further restricted
   to the exit's funding cohort, rotation history, and timelock
   stagger (§2.3). **Any use of `N_D(t)` alone as "the anonymity set
   of an exit" overstates privacy, by the cohort factor computed in
   §3.3.**

### 1.2 Two observers, different numbers

All numbers below are relative to an observer. This document uses
two, following the design's own split:

- **Public chain observer (PCO):** sees Bitcoin L1 only — vault
  funding transactions, rotation transactions, exit transactions
  (vault input, nullifier publication, payout output, fees, times),
  plus `MSC1` anchors. Does not see note openings, in-pool transfer
  payloads, or operator-served state. All headline numbers in §3–§7
  are PCO numbers unless stated otherwise.
- **Operator observer (OO):** a federation operator, who in the
  current design "see[s] everything a federation operator sees (note
  list, nullifier set, transfer graph as served to operators)"
  (§9.1). Against the OO, in-pool transfer privacy under the §9.3
  design with a live registry is **not quantifiable as a set size at
  all from public data** — the operator's view is defined by what
  the protocol serves it, which the §3.5/QC §3.5 ordering function
  determines, and that function is unspecified. §8 registers this as
  unquantifiable-here and gives the bound that can be supported
  (worst case: candidate set 1 for any transfer the operator served;
  the NQ base in QC §3.0 sets this term to zero extra exposure by
  having no operators, QC §4.1 item 3). No number in this document
  should be read as privacy *against operators*.

Network-layer observers (IP/Tor correlation, wallet-server logs) are
out of scope for quantification here for the same reason (§8); the
design's Tor/SOCKS5 transport (`MASTERCOIN-SPEC.md` shielded-layer
description) is noted as existing mitigation, unquantified.

### 1.3 Upper bounds, and why that is the honest direction

Every candidate-set number in this document is a **structural upper
bound**: the count of assignments consistent with the stated public
observations, assuming the observer uses *only* those observations,
perfectly. Real observers have auxiliary information (address
clustering, exchange records, payout-address reuse, timing
side-channels, fee fingerprints) that only ever *shrinks* the set.
An upper bound is therefore the strongest statement the model can
support, and the only direction in which it cannot overclaim. Where
a leak's shrinkage cannot be modelled from public data, §6 scores
the mitigation against the leak qualitatively and §8 says so,
rather than inventing a discount factor.

## 2. Model

### 2.1 State variables

Fix a denomination `D` from a denomination set `𝒟` (parameters not
set, §6 item 6 of `FORCE-EXIT.md`; existing code anchors in §2.5).
Time is in epochs (the `MSC1` anchoring cadence) or days where
stated; the choice does not affect the algebra.

| Symbol | Meaning |
|---|---|
| `N_D(t)` | Live (unspent) vaults of denomination `D` at time `t` |
| `λ_D(t)` | Vault creations per unit time (peg-ins + rotation outputs + splits), denomination `D` |
| `μ_D(t)` | Vault spends per unit time (exits + rotation inputs), denomination `D` |
| `B` | Entry batch size: vaults funded per batched peg-in transaction/round |
| `B_r` | Rotation batch size: vaults rotated per batched rotation transaction |
| `W` | Mean vault residence time (funding → spend) |
| `C_D(t)` | Funding cohort: vaults of denom. `D` funded in the same batch/stagger window as a vault of interest |
| `k` | Vaults per holder payment (amount decomposed into `k` denomination vaults) |

Recurrence (accounting identity, no assumptions):

```
N_D(t+1) = N_D(t) + λ_D(t) − μ_D(t)
```

Rotations appear on both sides (one spend, one creation) and cancel
in `N_D` but not in privacy: each rotation is a publicly observed
hop (§1.1 quantity 2). Exits and peg-ins are the only terms that
change the live count. Splits/re-denomination (§9.3 path 1) move
count between denominations.

### 2.2 Assumptions (each number below inherits these)

- **M1 (Segregation).** One vault backs one note at any height; a
  spent vault backs nothing ever again (§9.5). No vault is ever
  shown as two notes to the PCO (the vault→note direction; QC §3.2).
- **M2 (Fixed denominations).** Every vault value is exactly some
  `D ∈ 𝒟` (§5; §8 decision 3). Without M2, vault *values* are
  near-unique identifiers and most sets below collapse toward 1;
  QC §5.3 records the same sensitivity for solvency.
- **M3 (Uniform vault form).** All vaults of denomination `D` are
  indistinguishable as outputs (32-byte P2TR keys, §9.3) until spent
  via a script path. If deployments add a public vault marker (one
  way to enumerate decoys, QC §4.1 item 2), existence disclosure
  becomes exact rather than inferential; §6 scores this.
- **M4 (Observer rationality, no auxiliary info).** The PCO computes
  the exact consistent-assignment count from L1 data and nothing
  else. This is what makes every number an upper bound (§1.3).
- **M5 (Wallet conformance where stated).** Payout-address rotation
  at every re-binding (§5), fresh holder keys per vault, and no
  address reuse, *where a mitigation score assumes them*. §6 scores
  each mitigation both with and without conformance, because reuse
  is, in §5's words, "a wallet bug that links successive notes
  publicly" — i.e. common enough to model as a case, not a footnote.
- **M6 (Arrival process, §5 only).** Peg-in arrivals per denomination
  are Poisson with rate `λ_D`. Used only for wait-time expectations;
  §5.3 states what breaks if arrivals are bursty or adversarial.

Deliberately *not* assumed: any adoption level, any residence-time
distribution beyond its mean where Little's law is used, any fee
regime beyond the three stated anchors (§2.5), honest operators,
live watchers, or co-operative batching partners. Where a table
needs an adoption scenario, the scenario is labelled illustrative
and the formula is given so the maintainer can substitute real
figures when they exist.

### 2.3 Cohort restriction (the term most summaries drop)

An exit at time `t` spending vault `v` is consistent, for the PCO,
only with funders/holders who *could* hold `v` at `t`. Three public
restrictions apply before any auxiliary information:

1. **Funding cohort.** `v` was funded in a specific batch (or alone).
   Only that batch's `B` funders are entry candidates (§1.1). Vaults
   funded in other batches contribute **zero** to this exit's entry
   set, however large `N_D(t)` is.
2. **Timelock stagger.** Vault creation staggers `CLTV_T` across
   cohorts to de-correlate exit waves (§9.7, adopted as a creation
   rule). An exit via path 2 at height `h` is consistent only with
   cohorts whose `CLTV_T ≤ h`. Staggering therefore *partitions*
   the live set by maturity: it buys fee-wave smoothing (§4.4) at
   the price of a smaller per-exit cohort. This trade is priced in
   §3.3 and §7.
3. **Rotation graph.** If `v` is the product of rotations, the PCO
   follows the UTXO chain. Each unbatched hop contributes factor 1;
   each `B_r`-batched hop contributes at most factor `B_r` of
   assignment ambiguity *at that hop*, but hops compose by graph
   reachability, not multiplication: the entry→exit candidate count
   is the number of funding-batch funders with a consistent path
   through the observed rotation batches to `v`, which is at most
   `min(B, B_r1, B_r2, …)` and typically the size of the smallest
   batch on the path. One unbatched hop anywhere on the path
   collapses the composition to deterministic linkage *through that
   hop* (the segments before and after retain only their own batch
   ambiguity, joined at a known vault).

**Corollary (the headline correction).** For a vault funded in a
batch of size `B`, rotated only in batches of size at least `B_r`,
and exited after all restrictions, the PCO candidate set for the
entry funder satisfies

```
candidates(exit) ≤ min(B, B_r, |C_D(t)|) ≤ N_D(t)
```

with equality on the right only in the degenerate case where the
whole live set is one cohort. Reporting `N_D(t)` as an exit's
anonymity set overstates by the ratio `N_D(t) / min(B, B_r, |C_D|)`,
which §3.3 shows is routinely one to two orders of magnitude under
plausible parameters. Conversely, `N_D(t)` *is* the right measure
for a different question — "how many holders share fate with me
under drain?" — which is why §4 tracks it.

### 2.4 Multi-vault payments and the intersection bound

An amount `A` decomposes into `k` denomination vaults (existing
logic: `split_canonical_denominations`, §2.5). If a holder funds,
rotates, or exits their `k` vaults in one transaction, one payout
address, or one tight time window, the PCO links the `k` vaults to
one actor with candidate-set size governed by the *rarest*
denomination in the decomposition:

```
candidates(k-vault actor) ≤ min over D in decomposition of cohort(D)
```

because the actor must appear in every denomination's cohort
simultaneously, with exactly the observed multiset. Two
consequences the spec pass must not lose: (a) large payments are
inherently less private than single-vault payments in this
construction, by arithmetic, not by wallet failure; (b) a
denomination set with a rarely used large denomination gives every
user of that denomination a small set *and* drags down every
multi-vault payment containing it. Splitting funding/exit of the
`k` vaults across independent batches and times restores
per-vault sets only if the PCO cannot re-link them (distinct payout
addresses, no common inputs, decorrelated timing); §6 scores
whether the stated mitigations achieve that.

### 2.5 Anchors from existing code and measurements

Parameters are unset (§6 item 6), but the repo already contains
objects the spec pass will likely start from. They are used below
as *illustrative parameter points*, never as chosen parameters:

- **Denomination splitting (code):** `split_canonical_denominations`
  (`l1_bridge.rs`) splits into power-of-10 chunks — 10,000 / 1,000 /
  100 / 10 / 1 / 0.1 / 0.01 in token units (7 denominations) — capped
  at 6 chunks at the peg-out call site, remainder folded into the
  final chunk. Note the fold: the final chunk is in general a
  *non-standard amount*, which under M2 cannot be a vault; §7.3
  prices this mismatch.
- **PoC exit denominations (measured system):** fixed `1, 5, 10, 50`
  tokens, non-standard amounts rejected, `min_batch_size >= 2`,
  shuffled exit order (`POC-MEASUREMENTS.md` §8). A minimum batch of
  2 is an existence proof, not a privacy parameter; §5.2 shows what
  it guarantees (1 bit) in the model's terms.
- **Ring sizes (measured):** Triptych candidate sets 16 / 64 / 256
  with verify 52.6 / 67.4 / 124.1 ms (`SHIELDED-CONSENSUS-POOL.md`
  §4). These give the threshold ladder in §7 a meaning internal to
  the project: "as much structural cover as ring-64" is a statement
  the maintainer can accept or reject as a bar.
- **Sizes (estimates, QC §4.2):** vault output 43 vB marginal (P2TR
  output 43 B, `FEES.md`); §9.3 path-2 exit input ~85 vB; 1-vault
  rotation ~198 vB (§9.3) / ~137–146 vB (NQ). Exit-transaction
  totals of 150–200 vB are used in §4.4/§7.3 and labelled estimates.
- **Fee anchors:** 2 and 20 sat/vB (`POC-MEASUREMENTS.md` §1 columns)
  and the 300 sat/vB multi-day stress episode (§9.7, May 2023).
  No fee forecast is made anywhere in this document.

## 3. Anonymity-set size per denomination per epoch

### 3.1 Live count from flow: `N = λ · W`

In steady state (inflow = outflow per denomination), Little's law
gives the live count directly from the creation rate and the mean
residence time, with no distributional assumption beyond the mean:

```
N_D = λ_D · W_D        (steady state only; otherwise use §2.1 recurrence)
```

`N_D` is the *existence cover* (§1.1 quantity 3) and the reservoir
that batches draw from. It is **not** a per-exit candidate set
(§2.3 corollary). Illustrative scenarios (model output; `λ_D` is
per denomination, so total system inflow is `Σ λ_D`):

| `λ_D` (vaults/day/denom.) | `W=7d` | `W=30d` | `W=90d` | `W=365d` |
|---:|---:|---:|---:|---:|
| 1 | 7 | 30 | 90 | 365 |
| 5 | 35 | 150 | 450 | 1,825 |
| 20 | 140 | 600 | 1,800 | 7,300 |
| 100 | 700 | 3,000 | 9,000 | 36,500 |
| 500 | 3,500 | 15,000 | 45,000 | 182,500 |

Read honestly: at low adoption (`λ_D = 1`/day, month-scale holding),
the *entire* live crowd per denomination is 30 vaults — below
ring-64 structural cover before any cohort restriction. At
`λ_D = 20`/day with month holding, existence cover is 600, but a
per-exit set is still capped by batch size (§3.3). No row of this
table is a forecast; the spec pass must substitute measured signet
flows when they exist. The table's job is to show which *flow
regimes* can support which thresholds at all (§7).

Batch frequency enters here only as accounting: with entry batches
of size `B`, batches per unit time = `λ_D / B`, and the funding
transaction count falls by factor `B` against unbatched funding,
while `N_D` is unchanged. Batching does not create live cover; it
creates *assignment* ambiguity (§5). Conflating the two — "batching
of 64 gives a set of 64 on top of a live set of 600" — double-counts:
the per-exit bound is the minimum, not the sum or product (§2.3).

### 3.2 Denomination partition: more denominations, smaller sets

Total live vaults `T = Σ_D N_D` split over `|𝒟|` denominations give,
under uniform use, `T / |𝒟|` per denomination. Uniform use is the
*optimistic* case for the smallest set; real payment distributions
skew toward small denominations, starving large ones. Both cases,
model output:

| Total live `T` | `\|𝒟\|=2` | `\|𝒟\|=4` | `\|𝒟\|=7`* | `\|𝒟\|=10` |
|---:|---:|---:|---:|---:|
| 100 | 50 | 25 | 14 | 10 |
| 1,000 | 500 | 250 | 142 | 100 |
| 10,000 | 5,000 | 2,500 | 1,428 | 1,000 |

*7 = the power-of-10 count in `split_canonical_denominations`
(§2.5), shown as an illustrative point, not a proposal.

Skewed illustration (shares 50/25/12/6/3/2/2% over 7 denominations,
`T = 1,000`): per-denomination live counts are 500 / 250 / 120 / 60 /
30 / 20 / 20. The three largest denominations sit at or below
ring-16–ring-64 cover *as existence counts*, before cohort
restriction — and by §2.4 every multi-vault payment using them
inherits the minimum. The privacy-relevant summary of a
denomination set is therefore its **minimum viable per-denomination
flow**, not its total: a denomination set is only as private as its
least-used denomination that users still need. §7.2 turns this into
pass/fail regions.

Expressiveness cuts the other way and must be stated: fewer, coarser
denominations force larger remainders (§8 decision 3:
non-expressible remainders shown as exit-uncovered under the
federation form) and more vaults per payment (`k` grows), raising
L1 cost linearly in `k` (QC §4.2 lifecycle formula). The trade is
quantified as regions in §7; resolving it is the maintainer's
decision, not this document's.

### 3.3 Per-exit candidate set: the cohort number

Combining §2.3: for an exit spending a vault funded in a batch of
`B`, with all rotations in batches of at least `B_r`, in a
maturity cohort of size `|C_D|`:

```
candidates_PCO(exit) ≤ min(B, B_r, |C_D|)     bits ≤ log2 of that
```

Bits for reference points (model output): candidate set 2 / 8 / 16 /
64 / 256 / 1,024 = 1 / 3 / 4 / 6 / 8 / 10 bits; uniform-guess
probability 50% / 12.5% / 6.25% / 1.56% / 0.39% / 0.10%.

Worked illustration of the §2.3 correction factor. Suppose
`N_D = 600` (the `λ=20, W=30d` cell), entry batch `B = 16`, weekly
`CLTV_T` stagger (cohort ≈ `λ·7 = 140`), unbatched rotations
(`B_r = 1`). Then:

- Existence cover: **600**.
- Per-exit entry candidate set: `min(16, 1, 140) = 1` through the
  rotation hop — the exit links deterministically to the vault
  before rotation; entry ambiguity `B = 16` survives only for the
  pre-rotation segment, joined at a known vault (§2.3 item 3).
- With rotations batched at `B_r = 16`: per-exit set `≤ 16`
  (4 bits), i.e. the naive "600" overstates by a factor of 37.5.

The numbers are illustrative; the *structure* is not: **per-exit
privacy in this construction is bought exclusively by batch sizes
and cohort widths, never by total live count alone.** A spec that
sets denominations without setting enforceable batch minima has set
the partition (§3.2) without setting the per-exit set (§3.3) — the
gate this document exists to prevent (§7.4).

### 3.4 Epoch statement

Per epoch `e` and denomination `D`, the quantities a wallet or
auditor can actually compute from public data (given vault
identifiability, M3 caveat in §6 row L1) are: `N_D(e)` by counting
unspent vault outputs; creations/spends in the epoch by scanning
funding/rotation/exit transactions; batch-size distribution by
inspecting funding transactions; cohort sizes by `CLTV_T` where
script-path spends reveal leaves (and *not* before — unspent P2TR
vaults reveal neither leaf nor timelock, §3.2 of QC; cohort sizes
for unspent cohorts are inferable only from funding-transaction
grouping). Anything finer — which live vaults share a holder, true
residence-time distribution, in-pool transfer counts under a live
registry — is not public data and is registered in §8.

## 4. Drain dynamics: how the set shrinks

`FORCE-EXIT.md` §5 discloses the direction ("it shrinks the
remaining anonymity set by one note per exit, and in a mass exit the
last holders out exit with effectively no set left") without rates.
This section supplies the rates, for three exit patterns, and then
quantifies the effect §5 does not separate out: **later exits
deanonymise earlier exiters** (§4.5). That effect is inherent to
any per-note exit (§5 says so); what is new here is its arithmetic.

### 4.1 Steady exits (inflow ≈ outflow)

With `λ_D ≈ μ_D`, `N_D` is stationary at `λ_D · W_D` (§3.1) and the
*existence* cover does not drain. Two subtler drains still run:

- **Cohort ageing.** Each funding cohort only loses members. A
  cohort born with `B` members has, after `j` of its members have
  exited or rotated identifiably, at most `B − j` members whose
  vaults remain unspent *in that cohort's identities*. Holders who
  stay longest in an old cohort hold the smallest remaining set:
  long residence is privacy-negative in this construction once
  peers leave, the opposite of the pooled intuition that age adds
  cover. Rotating into a fresh batch resets cohort membership (at
  L1 cost and at the mercy of `B_r`); §6 scores rotation-for-privacy
  as a wallet strategy, not a protocol guarantee.
- **Denomination drift.** If inflow composition shifts (e.g. users
  migrate to a different denomination after a fee-regime change,
  §7.3), `λ_D` for the abandoned denomination falls while its
  existing holders remain: see §4.3.

### 4.2 Correlated mass exit (quorum death / refusal / panic)

Model: at `t=0` inflow stops (`λ_D = 0`: admissions halted or
operators dead, §2 requirement R) and holders exit via path 2 as
their `CLTV_T` maturities arrive. The live count is then a pure
drain, `N_D(t+1) = N_D(t) − μ_D(t)`, with `μ_D` shaped by the
stagger schedule and holder behaviour. Two bounding shapes:

- **Proportional drain** (each live holder exits with hazard `μ`
  per day): `N(t) = N_0 · e^(−μt)`. For `N_0 = 1,000` (model
  output): at `μ = 1%`/day (half-life 69 days), `N` = 932 / 741 /
  407 after 7 / 30 / 90 days; at `μ = 5%`/day (half-life 14 days),
  705 / 223 / 11; at `μ = 10%`/day (half-life 7 days), 497 / 50 /
  ~0. The last decile exits against existence cover under 100, the
  last percentile under 10 — §5's "last holders out" sentence with
  numbers attached. Which `μ` a real death event produces is
  **unquantifiable from public data** (behavioural, §8); the table
  bounds consequences *given* `μ`, it does not predict `μ`.
- **Stagger-gated drain.** `CLTV_T` staggering (§9.7) caps the drain
  rate per window at the maturing cohort size: exits cannot precede
  maturity on path 2. This smooths fee pressure (§4.4) but
  *sequentialises* deanonymisation: each maturity cohort exits (and
  is eliminated from all later cohorts' candidate sets only within
  its own cohort accounting, §4.5) in full public view before the
  next matures. Holders in late cohorts wait longer with their
  vault funding already public; holders in early cohorts exit into
  the largest remaining crowd. Stagger width is thus a privacy
  parameter, not only a fee parameter (§7.2).

Cooperative (path 1) exits before death do not change the drain
algebra; they change which ledger records the spend. A claim layer,
if D1–D2 ever resolve (§10.8), would compress the drain in time
(days-scale windows) without changing its privacy accounting —
claims publish the same (vault, nullifier) pair (§10.2).

### 4.3 Denomination abandonment

If a denomination's inflow collapses while others continue
(`λ_D → 0`, `λ_D' > 0` for `D' ≠ D`) — because fee floors make small
denominations uneconomic (§7.3), because a spec change deprecates
`D`, or because users simply stop choosing it — its live set drains
exactly as in §4.2 while headline system totals look healthy.
Holders of the abandoned denomination cannot unilaterally
re-denominate: denomination split is a cooperative-path spend
(§9.3 path 1; in NQ a holder-only spend, QC §3.1 — so the severity
of abandonment depends on the §8-decision-5 construction choice,
which this document does not make). Under §9.3 with dead operators,
an abandoned-denomination holder's only moves are wait-for-`CLTV_T`
and exit; their set is the shrinking remnant. **Any denomination
set containing a denomination near the fee floor (§7.3) carries a
standing abandonment risk for that denomination's holders**; §7.2
flags the affected region.

### 4.4 Mass-exit block space and fees (what does *not* bind)

Per-vault exit transactions at 150 vB (estimate, §2.5): 100 /
1,000 / 10,000 / 50,000 exits consume 15,000 / 150,000 / 1.5M /
7.5M vB = 0.015 / 0.15 / 1.5 / 7.5 blocks (1M vB per block).
Raw block space is therefore **not** the binding constraint at any
live-count scale in §3.1's table — even 50,000 simultaneous exits
are ~1.3 hours of full blocks. What binds is the *fee auction*:
exiters compete with each other and with ordinary demand exactly
when waiting is most costly (§7 of `FORCE-EXIT.md`: "fees rise; CPFP
anchors mitigate per-exit, nothing removes the aggregate cost").
Holders author their own exit fees on path 2 (§9.7), so fee
*adequacy* is a bound ("holder can always outbid eventually from
the payout itself"), never a confirmation-time guarantee. Privacy
interaction: fee-bidding behaviour (anchor use, RBF bumps, urgency)
is itself a fingerprint that shrinks sets below the structural
bounds; its size is unquantifiable here (§8) and §6 records it as
unmitigated by any stated mitigation.

### 4.5 The elimination effect on earlier exiters

This is the drain term that harms people who have *already* exited
"privately", and it is pure arithmetic.

**Setup.** A funding batch has `B` funders and `B` vaults; the PCO
cannot assign funders to vaults at funding time (§1.1). Exits then
spend identified vaults one by one. With *no* further information,
the PCO's uncertainty after all `B` exits is still the full
`B!`-fold assignment ambiguity — exits alone do not deanonymise
anyone. Elimination bites through **attribution**: every exit that
becomes attributed to a specific funder by *any* means outside the
batch mechanism (payout-address reuse or clustering, exchange/KYC
records at payout, the exiter's own later disclosures, rotation
linkage, timing correlation the observer trusts) removes that
funder from the candidate set of *every other* exit of the batch,
including exits that happened earlier. Formally, for an
unattributed exit `e` of the batch, after `j` *other* batch exits
have been attributed:

```
candidates(e | j attributions) = B − j        P(uniform guess) = 1/(B − j)
```

The same formula applies with `B` replaced by cohort size `|C_D|`
or live count `N_D` when the observer's candidate universe is the
cohort/live set rather than one batch (weaker attribution:
"this funder has exited" without vault-level matching still removes
them from *future*-exit candidate sets and, by contraposition,
sharpens past exits to the complement). Model output:

| Cohort `N` | `j=0` | `j=10` | 25% attrib. | 50% | 75% | 90% | 99% |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 16 | 16 (4.0 b) | 6 (2.6 b) | 12 | 8 (3.0 b) | 4 (2.0 b) | 2 (1.0 b) | — |
| 64 | 64 (6.0 b) | 54 (5.8 b) | 48 | 32 (5.0 b) | 16 (4.0 b) | 6 (2.6 b) | 1 (0 b) |
| 256 | 256 (8.0 b) | 246 (7.9 b) | 192 | 128 (7.0 b) | 64 (6.0 b) | 26 (4.7 b) | 3 (1.6 b) |
| 1,000 | 1,000 (10.0 b) | 990 (10.0 b) | 750 | 500 (9.0 b) | 250 (8.0 b) | 100 (6.6 b) | 10 (3.3 b) |

(Candidates remaining for one unattributed exiter; `b` = bits =
`log2(candidates)`. Percentages are of the cohort attributed.)

Three properties the spec pass and all public copy must respect:

1. **Retroactivity.** An exit that is 6-bit ambiguous on the day it
   confirms does not stay 6-bit ambiguous. Its set erodes at the
   attribution rate of its *peers*, which the exiter does not
   control and cannot observe. Privacy statements about exits are
   therefore statements with a half-life, and the half-life is set
   by other people's operational security. Single-number exit
   privacy claims without a time/attribution qualifier are false
   by omission; §11.3's ban on quantified privacy claims already
   implies this, and this table is the reason in arithmetic.
2. **Asymmetry of the tail.** Erosion is slow, then sudden: from
   256, losing the first half of peers costs 1 bit; losing the
   last 9% (26 → 3 candidates) costs ~3 bits. Small cohorts
   (`N = 16`) have no slow phase worth the name: 10 attributions
   (62%) leave 6 candidates. Batch/cohort size buys *erosion
   resistance* superlinearly in user-perceived terms even though
   the formula is linear — the bits are logarithmic.
3. **Attribution is endogenous.** The protocol itself manufactures
   attribution events: every exit publishes a payout address (§6
   row L5); every payout address that later consolidates, reuses,
   or touches a KYC service attributes its exit and erodes its
   whole batch. Payout rotation (M5) slows this; nothing in the
   stated mitigations stops it (§6). The model cannot supply an
   attribution *rate* — it depends on observer resources and user
   behaviour, both outside public data (§8). What the model does
   supply is the exact consequence of any realised rate, which is
   the bound the gate needs.

## 5. Entry side: what batched vault creation guarantees

### 5.1 The guarantee, exactly

`FORCE-EXIT.md` §5: "vaults must be created in batches at peg-in to
avoid one-to-one peg-in→vault linkage, and that batching is an
operational requirement, not a guarantee." In model terms, batched
creation guarantees **exactly** the following, and nothing else:

> If (a) a minimum batch size `B_min` is *enforced* (no vault is
> funded in a batch smaller than `B_min`), (b) all `B` vaults in a
> batch share denomination `D` and vault form (M2, M3), (c) funder
> inputs carry no distinguishing fingerprint the PCO can match to
> outputs beyond batch membership, and (d) no participant defects
> by funding early/late outside the batch transaction — **then**
> the PCO's entry candidate set for each vault in the batch is the
> batch's `B ≥ B_min` funders (`log2(B)` bits upper bound), at
> funding time, before §4.5 erosion.

Every clause is load-bearing. (a) fails if batching is advisory: a
lone funding transaction has `B = 1`, 0 bits — the depositor's
funding transaction *is* the one-to-one link (QC §4.3 item 3 makes
the same point for NQ, where "in NQ they [batching failures] are
the default unless holders coordinate"). (c) fails under ordinary
wallet diversity (input count, change shape, fee rate, `nSequence`
patterns); the model cannot price (c)'s failure from public data
(§8), so `log2(B)` remains an upper bound, never an achieved value.
(d) fails whenever the wait policy (§5.2) lets impatient depositors
fund alone — each defection also *shrinks the effective batch for
everyone else* if batches are counted by participation rather than
enforced as atomic joint transactions. Joint-transaction batching
with per-participant full-output verification (the CoinJoin shape,
QC §3.4 Q10) makes the coordinator untrusted but cannot make
participants patient.

Not guaranteed by entry batching, at any `B`: exit-side privacy
(§6: exits are unilateral and unbatched by construction);
circulation privacy (needs `B_r`, §2.3); privacy against the batch
coordinator/participants themselves (co-participants learn batch
membership; a Sybil participant funding `s` of `B` vaults reduces
every honest participant's set to at most `B − s` funders *including
the Sybil's own known assignments* — with `s = B − 1` Sybil vaults,
the sole honest funder has candidate set 1 against that adversary.
Sybil cost is `s` denominations of real BTC locked per batch, which
prices the attack but does not bound a well-funded observer; §8).

### 5.2 The price of a larger minimum: latency and lockup

Under M6 (Poisson arrivals, rate `λ_D` per denomination per day),
a batch of `B` fills in expected time `B / λ_D`; a depositor
arriving at a uniform position in the batch waits on average
`(B − 1) / (2λ_D)`, and the first arrival waits the full fill time.
During the wait, the depositor's BTC is either uncommitted (no
lockup, but also no vault — admission latency) or committed to a
pending joint transaction (capital lockup = `D` for the wait
duration), depending on the batching protocol the spec chooses;
either way the *time* price is the table's. Model output (days):

| `λ_D`/day | `B=8` fill / mean wait | `B=16` | `B=64` | `B=256` |
|---:|---:|---:|---:|---:|
| 1 | 8.0 / 3.5 | 16.0 / 7.5 | 64.0 / 31.5 | 256.0 / 127.5 |
| 5 | 1.6 / 0.7 | 3.2 / 1.5 | 12.8 / 6.3 | 51.2 / 25.5 |
| 20 | 0.4 / 0.2 | 0.8 / 0.4 | 3.2 / 1.6 | 12.8 / 6.4 |
| 100 | 0.08 / 0.04 | 0.16 / 0.07 | 0.64 / 0.32 | 2.6 / 1.3 |

Reference points in the same terms: the PoC's `min_batch_size >= 2`
(§2.5) guarantees 1 bit (candidate set 2, 50% uniform guess) at a
mean wait of `1/(2λ_D)` — negligible latency, negligible privacy.
Matching ring-64 *structural* cover at entry needs `B = 64`
*concurrent same-denomination* depositors (QC §4.1 item 1 reaches
the same figure for rotations); at `λ_D = 5`/day that is a ~6-day
mean wait per depositor, per denomination vault. A payment
decomposed into `k` vaults across denominations waits for the
*slowest* denomination's batch if vaults fund together, or accepts
`k` independent waits (and `k` independent batch memberships) if
they fund separately (§2.4).

Wait policy is a three-way trade the spec pass must make explicit,
because each vertex sacrifices a different §5.1 clause:

- **Size-triggered only** (batch fires at `B_min`, no timeout):
  guarantee intact; latency unbounded as `λ_D → 0` (table, top
  rows). Low-flow denominations effectively close.
- **Timeout-triggered** (batch fires at `B_min` or after `T_max`,
  whichever first): latency bounded by `T_max`; batch size becomes
  `min(B_min, arrivals in T_max)` — at low flow the *effective*
  minimum is `λ_D · T_max`, silently below `B_min`. Any privacy
  statement citing `B_min` under a timeout policy must cite the
  realised batch-size distribution instead (§3.4 makes it publicly
  measurable — one of the few privacy quantities that *is*).
- **Defect-allowed** (depositor may pay to fund alone): latency
  optimal for defectors; guarantee void for defectors and eroded
  for remainers (§5.1(d)). Wallets must display singly-funded
  vaults as entry-linked (`B = 1`), by the same conformance logic
  that requires uncovered notes to be displayed as such (§6 item 2
  of `FORCE-EXIT.md`).

### 5.3 What M6 hides

Poisson arrivals are the *kind* case. Bursty arrivals (diurnal
cycles, event-driven peg-ins) make fill times bimodal: fast during
bursts, arbitrarily slow between them, at the same mean `λ_D`.
Adversarial arrivals are worse: an observer who *is* most of the
arrival flow during a quiet window obtains small effective batches
for honest arrivals in that window without breaking any enforced
`B_min` (the batch is full — of the adversary; §5.1 Sybil term).
No public data today measures any `λ_D` (the system is unbuilt);
all §5.2 numbers are therefore conditional arithmetic for the spec
pass to re-run on signet measurements, exactly as labelled.

## 6. Exit side: leakage inventory and mitigation scores

### 6.1 What one exit reveals

A path-2 exit (§9.3) is one L1 transaction spending vault `v`,
publishing the note nullifier (pair rule, §9.5), paying a
holder-chosen address, at a holder-chosen fee, after `CLTV_T`.
Cooperative peg-outs (path 1) reveal the same fields minus the
timelock constraint, plus operator co-signature timing. The PCO
learns, per exit:

| # | Leaked field | Source in design |
|---|---|---|
| L1 | That vaults exist, count per denomination, funding times (existence) | §5 anonymity paragraph; funding txs public |
| L2 | Denomination `D` (exactly, from vault value); denomination *sum* for multi-vault exits | §5; M2 makes value = denomination |
| L3 | That an escape/exit happened, and its confirmation time (timing) | §5 |
| L4 | Note nullifier (links exit to any future/parallel use of the same nullifier; burns the note's ambiguity permanently) | §5 pair rule; §9.5 |
| L5 | Payout L1 address (future consolidations/reuse attribute backwards, §4.5) | §5 |
| L6 | Lower bound on holder's last-transfer epoch / vault maturity cohort (`CLTV_T` leaf revealed at script-path spend) | §5; §9.3 path 2 |
| L7 | Vault identity itself — the full funding→rotation→exit UTXO chain (§1.1) | Segregation (§5, §9.3) |
| L8 | Fee behaviour: feerate, CPFP anchor use, RBF pattern, urgency | §9.7 holder-authored fees |

Plus, against the OO (§1.2): everything the operator served about
the note. Not leaked by the exit transaction itself: the holder's
other unspent notes (whole-note per-vault exits, §5 item 3 — no
completeness proof is needed or published), in-pool transfer
history *as shielded payloads* (their L1 shadow is L7), and note
openings of other holders.

### 6.2 Mitigation scores

Each stated mitigation scored against the leakage it claims to
address. Scores: **Removes** (leak gone under stated assumptions),
**Bounds** (leak reduced to a stated quantity), **Does not address**
(leak unchanged; mitigation aimed elsewhere), **Conditional**
(score flips on wallet/operator conformance; both branches given).
"Inherent" means no mitigation in the design's stated set touches
the leak; it is priced as a permanent cost of the construction,
consistent with §5's "disclosed, not solved".

| Mitigation (as stated) | Claims to address | Score | Residual, exactly |
|---|---|---|---|
| Fixed denominations (§5, M2) | L2 exact-amount fingerprinting | **Bounds** | Amount leak reduced from exact value to denomination identity + vault count `k` + multiset (§2.4). Without M2 the construction has near-zero sets; with M2, L2 still partitions every set (§3.2). Does not address L1, L3–L8. |
| Batched vault creation (§5, §6 item 1) | L7 entry end: one-to-one peg-in→vault linkage | **Conditional → Bounds** | With enforced `B_min` + joint funding (§5.1): entry link bounded to `1/B` uniform guess at funding time, eroding per §4.5. Advisory/timeout/defect modes: degrades to realised batch size, down to 1 (§5.2). **Does not address the exit end of L7 at all**: force-exits are unilateral single-vault spends; no exit batching exists in the design to score. Cooperative peg-out batching/shuffling exists in the PoC (`POC-MEASUREMENTS.md` §8) but requires live operators — precisely absent in the case #306 exists for. Scoring entry batching as exit privacy is a category error this table refuses. |
| Batched rotation (§9.4 "batched where possible") | L7 middle: holder-change linkage | **Conditional → Bounds** | Batched at `B_r`: hop ambiguity ≤ `B_r` (QC §4.1). Unbatched (the always-available fallback, §9.4): deterministic link, factor 1, and one such hop joins the whole chain at a known vault (§2.3). Griefing-by-withheld-signature forces fallback under adversarial conditions (§9.4) — i.e. the bound fails open exactly under attack. |
| Payout-address rotation at every re-binding (§5) | L5 cross-note linkage via payout reuse | **Conditional → Removes (one sub-leak)** | With conformance (M5): removes *direct* address-equality linkage between a holder's successive exits. Does not remove L5 itself: each payout address remains a future attribution hook (§4.5 property 3); consolidation of two payouts into one later spend re-links them regardless of rotation at issuance. Without conformance: §5's own verdict — "reuse is a wallet bug that links successive notes publicly" — score becomes Does-not-address. Conformance is unverifiable by the protocol; it is a wallet norm (§12). |
| `(vault, nullifier)` pair publication (§5, §9.5) | (Safety mechanism; privacy cost L4) | **Creates L4; necessary** | The nullifier leak is the price of double-claim exclusion (A5 fix). It permanently burns that note's ambiguity and feeds §4.5 attribution if the nullifier is ever linked elsewhere. No stated mitigation reduces L4; hiding the nullifier would re-open A5/A1. Recorded as inherent cost, correctly traded for safety — but it must appear in privacy accounting as a cost, not vanish as plumbing. |
| `CLTV_T` cohort staggering (§9.7) | Mass-exit fee-wave correlation (liveness, not privacy) | **Privacy-negative (priced)** | Addresses fee congestion; *worsens* L6/cohort size by partitioning `N_D` into maturity cohorts (§2.3 item 2, §4.2). Net privacy effect is negative and quantified by cohort width; net system effect may still favour it — that is a maintainer trade (§7.2), not a mitigation score. |
| Holder-authored fees + CPFP anchors (§9.7) | Fee-stranding (A3 safety) | **Does not address L8** | Solves stranded-exit safety; L8 fee fingerprinting is created/exposed by holder fee choice and unmitigated by any stated mechanism. Uniform fee policies would be a *new* wallet norm, unspecified today (§8). |
| Shuffled epoch batching of in-pool transfers + Triptych rings (existing pool, §3 baseline) | In-pool transfer-graph privacy while federation lives | **Does not transfer to vault L1 graph** | Real within its domain (0 vB transfers, ring candidate sets, shuffled flush — `POC-MEASUREMENTS.md` §7–§8). Under §9.4 rotation, holder changes additionally write the L1 vault graph (L7), which rings do not hide. Citing ring sizes as vault-construction privacy conflates the two layers; §7 uses rings only as a threshold yardstick. |

Two summary judgements follow from the table and are stated as
findings, not recommendations:

- **No stated mitigation addresses L1 (existence), L3 (exit timing),
  L4 (nullifier), L6 (maturity cohort), or L8 (fee fingerprint).**
  Three of the five (L1, L4, L6) are structural consequences of
  segregation + pair rule + timelock staggering — the safety spine
  of the design. The honest privacy description of #306 is
  therefore: *denomination-granular, batch-bounded entry ambiguity
  and rotation-hop ambiguity, over a fully public vault existence,
  timing, and exit ledger, eroding by peer attribution (§4.5).*
  Any shorter public description must be checked against §11.3.
- **Every "Bounds" score is conditional on enforcement that does
  not exist yet** (batch minima, joint-funding protocol, wallet
  conformance suites, §12 deltas). Until the spec pass specifies
  enforcement and its failure displays (§5.2), the realised scores
  default to the unbatched/non-conformant branches: entry sets of
  1, deterministic rotation links, reusable payout linkage. The
  anonymity gate (§7.4) should be read as gating on *enforcement
  specification*, not only on parameter values.

## 7. Parameter implications — evidence, not a recommendation

This section maps (denomination set, batch size, flow) regions
against stated thresholds under the modelled patterns. It does not
recommend a point in the space. Threshold choice, wait-policy
choice, and stagger choice are maintainer decisions (§8 decisions
3–4 of `FORCE-EXIT.md`); what follows is the arithmetic those
decisions will be made over, with failing regions named as plainly
as passing ones.

### 7.1 Threshold ladder

Thresholds are stated as structural candidate-set floors for the
per-exit set (§3.3: `min(B, B_r, |C_D|)`), using the project's own
ring points as yardsticks (§2.5): **T16** (set ≥ 16, 4 bits), **T64**
(≥ 64, 6 bits), **T256** (≥ 256, 8 bits). They are *necessary*
conditions on parameters, evaluated at funding time before §4.5
erosion; sustaining a floor *after* erosion requires headroom
(§7.2, erosion headroom). A threshold is met for denomination `D` only if
*all three* of `B`, `B_r`, `|C_D|` meet it — the minimum binds.
Existence cover `N_D ≥` threshold is necessary but not sufficient
(§2.3 corollary) and is reported separately so the two are never
confused in the spec pass.

### 7.2 Regions

**Batch-flow feasibility** (from §5.2: `B` concurrent
same-denomination depositors must actually arrive; mean wait
`(B−1)/(2λ_D)` days). "Feasible" here means mean wait ≤ 7 days —
an *illustrative* latency budget for region-drawing only; the
maintainer may set any budget and re-derive with the formula:

| `λ_D`/day | `B` for T16 (16) | `B` for T64 (64) | `B` for T256 (256) |
|---:|---|---|---|
| 1 | wait 7.5d — borderline | 31.5d — fails 7d budget | 127.5d — fails |
| 5 | 1.5d — passes | 6.3d — passes (barely) | 25.5d — fails |
| 20 | 0.4d — passes | 1.6d — passes | 6.4d — passes (barely) |
| 100 | 0.07d — passes | 0.3d — passes | 1.3d — passes |

Equivalently, minimum per-denomination flow for a 7-day mean-wait
budget: `λ_D ≥ (B−1)/14` per day — T16 needs ≳1.1/day, T64 ≳4.5/day,
T256 ≳18.2/day, *per denomination, sustained*. Rotation batching
`B_r` must meet the same thresholds from the *rotation* flow
(holder changes per day per denomination), which is at most the
peg-in flow and typically lower early in deployment; a deployment
whose rotations are mostly unbatched fails every threshold on the
`B_r` term regardless of entry parameters (§3.3 worked example).

**Denomination-count interaction** (§3.2): with total inflow
`Λ = Σ λ_D` split over `|𝒟|` denominations, the *least-used needed*
denomination determines system-wide threshold compliance (§2.4,
§3.2). Under the §3.2 skewed illustration (smallest share 2%),
sustaining T64's ≳4.5/day in the smallest denomination requires
total inflow ≳225 vault-creations/day; T256 requires ≳910/day.
Under uniform split over 7 denominations the figures are ≳32/day
(T64) and ≳127/day (T256). These are flow *preconditions*, stated
so the parameter decision can be checked against measured signet
flows; they assert nothing about what flows will be.

**Stagger-width interaction:** cohort size `|C_D| ≈ λ_D ·`
(stagger window). Daily stagger cohorts at `λ_D = 5` give
`|C_D| ≈ 5` — failing T16 on the cohort term even with `B = B_r =
64`. Weekly cohorts give ≈35 (T16 pass, T64 fail); monthly ≈150
(T64 pass, T256 fail). Narrow staggering (good for fee smoothing,
§4.2) and wide cohorts (good for thresholds) trade directly; the
formula `|C_D| ≈ λ_D · window` is the whole trade, and any stagger
proposal should state its cohort sizes per denomination in these
terms.

**Erosion headroom** (§4.5): a funding-time set of `S` survives at
or above threshold `T` only while attributions `j ≤ S − T`. To
still meet T64 after 50% peer attribution needs funding-time
`S ≥ 128`; after 75%, `S ≥ 256`; after 90%, `S ≥ 640`. Parameter
regions that *barely* meet a threshold at funding time fail it
under any sustained attribution; whether thresholds should be
specified at funding time or at a stated post-erosion quantile is
a decision this document puts to the maintainer (§9 item 1) — but
specifying them at funding time with no erosion clause would make
the threshold a statement about day one only.

**Failing regions, collected.** Under the model, the following
regions fail T16 (the lowest rung) irrespective of other choices:
(1) any denomination with sustained `λ_D < ~1`/day under a 7-day
wait budget, or with realised batches under 16 under any budget;
(2) unbatched rotation as the dominant mode (`B_r = 1` collapses
§3.3 to 1 through that hop); (3) daily-or-narrower `CLTV_T`
staggering at low flow (cohort term < 16); (4) denominations below
the §7.3 fee floor, whose flow should be expected to abandon
(§4.3). Regions (1)–(3) are parameter/policy regions; region (4)
is an economic region no policy wording removes.

### 7.3 Fee floor on the smallest denomination

Per-exit fee at 150–200 vB (estimate, §2.5), model output (fee in
sats; share of denomination value):

| Feerate | Fee (150 vB) | Fee (200 vB) | % of 0.001 BTC | % of 0.01 BTC |
|---:|---:|---:|---:|---:|
| 2 sat/vB | 300 | 400 | 0.3–0.4% | 0.03–0.04% |
| 20 sat/vB | 3,000 | 4,000 | 3–4% | 0.3–0.4% |
| 100 sat/vB | 15,000 | 20,000 | 15–20% | 1.5–2% |
| 300 sat/vB (stress, §9.7) | 45,000 | 60,000 | 45–60% | 4.5–6% |

QC §4.2 reaches the same bound from per-input arithmetic
("denominations within a small multiple of [43,000–59,000 sats]
are uneconomic to rotate or exit under congestion in *either*
segregated design"). Rotation adds a second spend of comparable
size per holder change (QC §4.2 lifecycle:
`k × (43 + (t+1) × per-input)` vB for `t` transfers), so the floor
binds circulation before it binds exit. Consequences for the
parameter decision, as evidence: (a) the smallest denomination
must exceed worst-regime spend cost by whatever multiple the
maintainer requires for exits to remain rational under stress —
at 300 sat/vB a 0.001 BTC (100,000 sat) denomination spends
45–60% of its value to exit; (b) power-of-10 sets spanning to
0.01-token chunks (`split_canonical_denominations`, §2.5) include
chunks that are dust as *BTC vaults* under any plausible BTC
denomination mapping — the token-unit splitting logic does not
transfer to BTC vault denominations without re-derivation;
(c) the remainder fold in that function (final chunk = arbitrary
remainder) violates M2 and must be resolved in the spec (remainders
as ordinary change, per QC §4.3 item 2's NQ reading, or shown
exit-uncovered per §8 decision 3's federation reading — a decision,
not an arithmetic result).

### 7.4 What the gate should require (process finding)

The ANONYMITY GATE as directed blocks *parameter setting* until
quantification exists; this document is the quantification. The
model shows the gate's spirit needs one extension to be
un-bypassable in the spec pass, stated here as a finding for the
maintainer rather than a self-enacted rule: denomination/batch
parameters are meaningless without (i) the enforcement mechanism
for batch minima and its failure-mode wallet displays (§5.2,
§6.2), (ii) the realised-batch-size and cohort-size telemetry
(all publicly computable, §3.4) against which thresholds will be
*checked in operation*, and (iii) the erosion-time qualifier on
any threshold (§7.2). A parameter table without (i)–(iii) would
satisfy the gate's letter while leaving every "Bounds" score in
§6.2 in its failed-open branch.

## 8. Honesty register: what cannot be quantified here

Every quantity below is one the model *cannot* support a number
for, from public sources and this repo, today. Each entry gives
the bound or conditional form that *can* be supported instead.
No number elsewhere in this document secretly depends on an entry
here; dependencies are stated at each table.

| # | Unquantifiable quantity | Why | Supportable bound / conditional form |
|---|---|---|---|
| U1 | Realised flows `λ_D`, residence `W_D`, rotation rates | System unbuilt; behavioural/economic | All §3/§5/§7 results as functions of (`λ_D`, `W_D`); re-run on signet measurements (§9) |
| U2 | Attribution rate `j(t)` (§4.5) | Depends on observer resources, KYC touchpoints, user behaviour | Exact consequence `S − j` for any realised `j`; erosion table §4.5 |
| U3 | Fingerprint shrinkage of batches (§5.1 clause (c): wallet/input/fee diversity) | Needs wallet-population data that does not exist | `log2(B)` as upper bound only; achieved value ≤ bound, by unknown amount |
| U4 | Sybil share `s` of batches/rotations | Adversary budget unknown; cost is `s·D` locked BTC per batch | Honest-participant set ≤ `B − s`; worst case 1; no positive lower bound supportable |
| U5 | Privacy vs operator observer (§1.2) | Ordering/registry function unspecified (QC §3.5, §5.2) | Worst-case bound: candidate set 1 for operator-served transfers; NQ removes the observer (QC §4.1 item 3). No intermediate number is supportable until the registry spec fixes what operators see |
| U6 | Network-layer correlation (submission timing vs L1 timing) | Needs deployment topology + adversary position | Unbounded shrinkage possible; Tor transport exists, unquantified. L1-only numbers must be labelled PCO (§1.2) |
| U7 | Mass-exit hazard `μ` in a real death event | Behavioural; no precedent data for this system | Drain curves given `μ` (§4.2); block-space non-binding result (§4.4) is `μ`-independent |
| U8 | Future feerates at exit time | Market variable years out | Fee-share table across stated anchors only (§7.3); holder-can-outbid bound (§9.7), no time guarantee |
| U9 | Holder overlap (one actor, many vaults beyond observed `k`-vault linkage) | Private by definition | Candidate sets count *vaults/funders*, not distinct humans; distinct-human sets ≤ stated sets, by unknown factor. All numbers must be quoted as vault/funder counts |
| U10 | Decoy-set quality for any provisional off-chain transfers (QC §3.5) | Depends on unpublished note-set availability (QC §4.1 item 2) | Ring candidate sets as structural maxima; realised sets bounded by assemblable note set, unspecified |

Two meta-rules for anyone citing this document: (1) a number
quoted without its observer (§1.2), cohort (§2.3), and erosion-time
(§4.5) qualifiers is a misquotation, however accurate the digits;
(2) §11.3's claim boundary is unchanged by this document — the
quantification's existence satisfies the *gate on parameter
setting*, it does not authorise privacy *claims*. Public privacy
numbers require the implementation + independent review that
§11.3 already demands, plus operational telemetry (§9) showing
realised batches/cohorts meeting whatever thresholds the
maintainer sets.

## 9. Decisions and follow-ups this analysis puts to the maintainer

This section routes; it does not decide. `FORCE-EXIT.md` §8 items
1–7 remain open as stated there. This quantification adds:

1. **Threshold rung and time qualifier:** adopt T16 / T64 / T256
   (or another ladder) as the bar for `min(B, B_r, |C_D|)`, and
   specify whether the bar applies at funding time or after a
   stated erosion quantile (§7.2).
2. **Wait-policy vertex:** size-triggered, timeout-triggered (with
   `T_max`), or defect-allowed batching (§5.2) — each sacrifices a
   different clause of the §5.1 guarantee; the choice determines
   what wallets must display.
3. **Stagger width as a privacy parameter:** set `CLTV_T` stagger
   windows jointly with cohort floors (`|C_D| ≈ λ_D · window`,
   §7.2), not on fee grounds alone.
4. **Smallest-denomination fee multiple:** the required ratio of
   smallest denomination to stress-regime spend cost (§7.3), and
   the disposition of sub-denomination remainders (M2 fold, §7.3(c)).
5. **Enforcement + telemetry as gate items:** batch-minimum
   enforcement mechanism, failure displays, and public
   realised-batch/cohort telemetry (§7.4), without which the
   §6.2 "Bounds" scores stay in their failed-open branches.
6. **Measurement loop:** before any mainnet parameter is *final*
   (as opposed to provisionally set for signet), re-run §3–§7 with
   measured signet `λ_D`, `W_D`, rotation rates, and realised
   batch distributions (§3.4 lists what is measurable). Items
   U1/U3 (§8) become quantifiable only then.

## Appendix A. Formula summary

```
Live count (steady state):        N_D = λ_D · W_D
Live count (general):              N_D(t+1) = N_D(t) + λ_D(t) − μ_D(t)
Per-exit candidate set (PCO):      ≤ min(B, B_r, |C_D|) ≤ N_D
Multi-vault (k) actor set:         ≤ min over D in decomposition of cohort(D)
Batch fill / mean wait (Poisson):  B/λ_D  /  (B−1)/(2λ_D)
Cohort from stagger window:        |C_D| ≈ λ_D · window
Closed-cohort drain (hazard μ):    N(t) = N_0 · e^(−μt), half-life = ln2/μ
Elimination (j attributions):      candidates = S − j;  bits = log2(S − j)
Threshold flow (wait budget Wb):   λ_D ≥ (B−1)/(2·Wb)
Exit fee share:                    (vB_exit · feerate) / D_sats
```

## Appendix B. Reproduction note and sources

All arithmetic in §3–§7 (Little's-law grid, partition grid,
elimination table, batch wait table, drain curves, fee shares,
block-space consumption) was executed in Python during authoring
from the formulas in Appendix A and checked cell-by-cell into the
tables above; no figure is hand-estimated except those explicitly
labelled estimates inherited from QC §4.2 / `FEES.md` (vault sizes)
and the illustrative scenario choices (flows, skew shares, latency
budget), each labelled where used. Measured figures and their
sources: peg/transfer vB and fixed-denomination PoC behaviour,
`POC-MEASUREMENTS.md` §1, §7–§8; ring verify times,
`SHIELDED-CONSENSUS-POOL.md` §4; P2TR output size, `FEES.md`.
Design facts: `FORCE-EXIT.md` §1–§12 (PR #383 lineage);
quorum-challenge costing and NQ comparison, `QUORUM-CHALLENGE.md`
§3–§5 (PR #419 lineage); denomination splitting code,
`rust/crates/mastercoin-shielded/src/l1_bridge.rs`
(`split_canonical_denominations`). Public sources and this repo
only.

---

*ANALYSIS ONLY — not built, not activated, not audited. Status
until the #306 spec pass and independent review supersede it: no
mainnet denomination or batch parameter is set by this document,
no privacy number herein is a public claim (§11.3 of
`FORCE-EXIT.md` governs), and the pool has no quorum-death exit.*





