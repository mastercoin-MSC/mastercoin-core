# Scenario A — R2 round 2: privacy surface construction (#306)

**DESIGN — not built, not activated, not audited. No consensus
code. This document answers the maintainer's R2 round-2 test on
PR #438 §4.3/§6: return a construction whose epoch-conditioned
candidate set is non-decreasing as the pool grows, with the
bound derived, or a proof-grade residue. It replaces the R2
INHERENT adjudication in `SCENARIO-A-DRAWBACKS.md` §4.4. R3
(denomination floor ~713,000 sats, no sub-floor notes) and R4
(hash-by-default, escalate on observed withholding) are taken
as fixed and are not re-opened.**

All analysis is per denomination (drawbacks §4.2 rule C1:
denomination partitions every anonymity statement). The
denomination subscript is dropped. Estimates are labelled;
everything else is arithmetic on the stated profile: ring size
`R = 64`, epoch target 64 transfers, seal at `BATCH_TARGET` or
`T_BATCH_BLOCKS = 6` blocks, one ~170 vB anchor per epoch
(drawbacks §5.1, estimate).

## 1. Why round 1 worsens: the support, not the pool

Round-1 §4.3 item 2 samples `R - 1` decoys uniformly from all
`N` commitments ever created. An adversary who knows the spent
note's creation epoch `e0` (cohort size `c(e0)`) keeps only the
same-cohort ring members, with hypergeometric mean

```
E[same-cohort decoys] = (R - 1)(c(e0) - 1)/(N - 1)  ->  0 as N -> inf, c fixed
```

so the conditioned candidate set tends to 1. The variable that
fails is the sampling support: it grows with `N` while the
conditioning set `c(e0)` does not. Any sampler whose support is
the whole pool and whose distribution is fixed independently of
`e0` has the same limit, age bias included (round-1 item 3 only
replaces `N` by a window `N_window` that itself grows as the
pool ages, unless the window is bounded by construction). The
fix is therefore to bound the support by a validity rule, not
to tune a wallet distribution.

## 2. Construction: cohort-bucketed rings

### 2.1 Index and bucket

The parser already assigns every commitment a deterministic
creation index per denomination (creation epoch, then the
hash-sorted position of drawbacks §4.2 rule C3 within the
epoch). Partition the index line into consecutive buckets

```
B_j = [jK, (j+1)K),   K = 128,   R = 64.
```

`K = 2R` is derived, not chosen for roundness: sampling without
replacement needs `K >= R` for a full ring to exist inside one
bucket, and `K = 2R` leaves `K - 1 = 127` candidates for 63
decoy slots, so a uniform draw from the bucket has entropy
`log2 C(127, 63) ~= 122 bits` (estimate, Stirling) — decoy-set
reuse across two spends in one bucket is negligible, which a
`K = R` bucket would forfeit (every ring would be the bucket).

### 2.2 Validity rule V-COHORT

A transfer record is valid only if all `R` ring indices lie in
a single bucket `B_j`. Ring indices are public in the record
(they must be: Triptych verification is over the explicit ring,
SPEC §5.2/SHIELDED-CONSENSUS-POOL §M2), so any parser checks
V-COHORT in O(R) integer comparisons, with no knowledge of the
true index. This is the part round 1 declared unenforceable,
and the distinction matters: a full sampling *distribution*
is indeed unenforceable and fingerprintable (round-1 §4.3
item 3 stands), but a *support restriction* on public indices
is a validity predicate like C1–C4. Within the bucket the
wallet SHOULD sample uniformly without replacement; a wallet
that deviates narrows only its own posterior (drawbacks §0
table, age-bias row: self-harm only, validity and other users
unaffected), so the bound in §3 is stated for the honest
sampler and degrades per-wallet, never systemically.

### 2.3 Spend rule for the tail bucket

The last bucket is partial while the pool grows:
`|B_last| = N mod K` (or `K` when the remainder is 0). A note
in a partial bucket may be spent immediately — its ring is
confined to the commitments that exist — or after the bucket
fills. Both are valid; the candidate set differs and the wallet
must display which applies (§3, §5). No batch-of-one or
liveness property is affected: V-COHORT constrains ring
composition, never batch cardinality (drawbacks §4.2: a minimum
batch size as validity would break D1 self-finalization; no
such rule is introduced here).

## 3. Derived bound and the non-decreasing test

Let the spent note sit in bucket `B_j`, and let
`M_j(N) = |B_j ∩ [0, N)|` be its fill when the pool holds `N`
commitments. Under V-COHORT plus uniform in-bucket sampling,
condition on the strongest round-1 adversary: one who knows
`e0`, hence `j`, exactly (exit linkage, paying counterparty).

**Claim.** The conditioned candidate set is

```
A_cond(N) = min(R, M_j(N)),
```

and for every note in a completed bucket, `A_cond(N) = R = 64`
for all `N >= (j+1)K`. In particular `A_cond` is non-decreasing
in `N` for every note, and constant at the unconditioned bound
once its bucket completes.

**Derivation.** The ring is `R` distinct indices drawn from
`B_j` (or all `M_j` indices if `M_j < R`, giving
`min(R, M_j)` members). Every ring member is in `B_j` by
V-COHORT, so conditioning on `j` removes no member: the
conditioning set and the sampling support now coincide, which
is exactly what round 1 lacked. Triptych unlinkability
(drawbacks §4.3 item 1) makes the true index posterior-uniform
over the ring under uniform sampling, by symmetry of the draw.
Pool growth appends indices to buckets `> j` (and completes
`B_j` if it was the tail); it never enters the support of a
note in `B_j`. Hence no term in `N` survives. ∎

Contrast, at `c = 64`, `R = 64` (round-1 §4.3 worked points,
recomputed):

| Pool `N` | Round 1 uniform-from-`N`, `E[A_cond]` | This construction, completed bucket |
|---|---|---|
| 640 | ~7 | 64 |
| 6,400 | ~1–2 | 64 |
| 64,000 | ~1 | 64 |
| any larger `N` | -> 1 | 64 |

Epoch sizing enters only through bucket fill time (§5), never
through the bound: an epoch may create 1 or 64 commitments and
`A_cond` is unchanged, because buckets are index sets, not
epochs. This also removes the round-1 pressure to enlarge
epochs for privacy reasons; epoch target and cadence revert to
being latency/cost parameters (drawbacks §5), which is the
derived-parameter status the R2 ruling asked for.

## 4. Residue: what epoch disclosure still leaks (proof-grade)

Three terms survive. Each is stated with the reason no
construction in the standing proof stack removes it.

1. **Spend epoch.** The anchor sits in a Bitcoin block, and
   public replay requires every verifier to assign the
   nullifier an order position from that block (drawbacks
   §4.4). An observer learns the spend time to one cadence
   window (<= 6 blocks activity profile). Removing it requires
   batch contents opaque to verifiers — validity proofs over
   encrypted state, a different proof stack than A-PROOF and
   outside every standing #306 ruling. Residue: timing only;
   it names no note and no holder.
2. **Creation bucket.** Ring indices are public inputs to
   Triptych verification, so `B_j` is disclosed by any valid
   record; V-COHORT makes that disclosure total rather than
   partial. The creation-time window leaked is the bucket's
   fill span, `K / lambda` blocks at creation rate `lambda`
   per block (§5). This is the exact trade the construction
   makes: a bounded creation window is disclosed in exchange
   for the candidate set inside it being pinned at `R`. Any
   sampler spanning buckets re-opens the §1 limit; any ring
   hiding its indices is no longer the specified Triptych
   record. Within the window, items in round-1 §4.3 that
   intersect *epochs finer than a bucket* (a counterparty who
   knows the exact payment epoch `e0 ⊂ B_j`) gain nothing
   further: all `R` members remain candidates regardless of
   how finely the adversary slices time inside `B_j`.
3. **Cross-epoch elimination and exit tail.** Later external
   commitment↔nullifier links (authenticated exit pairs,
   a counterparty's own spends) remove known decoys. With a
   fraction `p` of the ring externally resolved over the
   observation horizon (round-1 §4.3 item 4, unchanged):

   ```
   E[A after elimination] ~= 1 + (R - 1)(1 - p)
   ```

   `p` is driven by exit/counterparty behaviour, not by `N`:
   the term does not worsen as the pool grows, and does not
   improve either. The mass-exit tail is bounded by live
   bucket membership: `A <= L_j`, the number of unspent notes
   in `B_j`, collapsing toward `L_j` as exits attribute
   nullifiers — FE §5's disclosed tail, now bucket-scoped
   instead of pool-scoped. Repeated spends by one holder do
   not compound across rings (each note is spent once; distinct
   notes give independent uniform posteriors) unless the holder
   link exists outside the protocol, which publication cannot
   add to (drawbacks §4.1: batch data contains no holder
   identifier; SPEC §5.2 rule C4 stands).

Items 1–2 are the whole epoch-disclosure residue after this
construction: a spend window, a creation window of `K` notes,
and a candidate set of exactly `R` inside the latter. No
anonymity-set number beyond `min(R, M_j)` is claimed for any
individual spend, preserving FE §5's prohibition in the form
the bound now permits: the number is a derived floor for
completed buckets, not a sampled estimate.

## 5. Cost of holding the bound

**Anchor and proof cost: zero added.** Ring size, record shape
(C2), and anchor format are unchanged, so the per-epoch anchor
stays ~170 vB (estimate, drawbacks §5.1) and Triptych
verification stays at the measured 67.4 ms per ring-64 proof
(SHIELDED-CONSENSUS-POOL, measured). V-COHORT validation is 63
integer comparisons per record. Bucket bookkeeping is one
division per commitment at index assignment. There is no
per-transfer vB increase at either data tier (R4's hash tier
unchanged; the ~790–906 vB full tier is neither commissioned
nor enlarged by this document).

**Delay: bucket maturation, bounded and priced.** A note at
position `p` in its bucket (`0 <= p < K`) reaches full bound
after `K - 1 - p` further creations in its denomination. At a
sustained creation rate `lambda` notes/block:

| `lambda` (notes/block) | Mean wait to full bucket `(K-1)/(2 lambda)` | Max wait `(K-1)/lambda` |
|---|---|---|
| 10.7 (64/epoch, 6-block epochs) | ~6 blocks | ~12 blocks |
| 1 | ~64 blocks (~11 h) | 127 blocks (~21 h) |
| 0.1 | ~635 blocks (~4.4 d) | 1,270 blocks (~8.8 d) |

Waits are estimates from `K = 128` and the stated `lambda`.
Spending before fill is valid at the disclosed bound
`A_cond = min(R, M_j)` — e.g. `M_j = 32` gives a 32-candidate
spend — so maturation is a wallet-presented privacy delay,
never a liveness delay; the exit path is untouched at every
point (the holder-only exit proof does not use a ring).
Denomination concentration helps here and is already ruled:
the R3 floor (~713,000 sats, no sub-floor notes) keeps the
denomination count small, so `lambda` per denomination is the
pool's total creation rate divided by few denominations
rather than many.

**Cover traffic (optional subsidy, quantified).** If a
deployment wants a worst-case fill bound `T_max` blocks
regardless of demand, churn (C6 self-transfers, indistinguishable
under C2) must supply the shortfall
`max(0, K/T_max - lambda)` notes/block/denomination. At
`T_max = 144` blocks (~1 day) that is `0.89 - lambda`
notes/block; at `lambda >= 0.89` the cost is zero. Churn rides
existing epochs, so marginal L1 cost is zero while epochs are
already sealing for real traffic, and at most the standing
constant-rate subsidy (~81,600 sats/day at 20 sat/vB,
drawbacks §4.2, estimate) in epochs that would otherwise be
empty. Cover traffic is therefore a funded operational choice
with the price stated, not a protocol requirement — the bound
in §3 holds without it; only the §5 delay distribution changes.

**Cadence as derived parameter.** Epoch target 64 with
`T_BATCH_BLOCKS = 6` gives a nominal bucket per 2 epochs.
Nothing in the bound rewards larger epochs or punishes smaller
ones; if latency work later changes the cadence, `K` and `R`
are the privacy parameters and they do not move. This replaces
the round-1 cadence menu (drawbacks §4.4/§6 R2) with: seal for
latency and cost; bucket for privacy.

## 6. Conformance additions (vectors, not code)

- **T18 cohort validity.** A record with ring indices spanning
  two buckets is invalid to every parser; the same record with
  all indices in one bucket is validity-equivalent to its
  round-1 form.
- **T19 tail spend.** In a pool of `N = K + 32`, a tail-bucket
  spend presents bound 32, a first-bucket spend presents bound
  64, and both remain 64/32 respectively at `N = 100K` (bound
  invariance under pool growth, by index arithmetic).
- **T20 maturation display.** A wallet spending from a partial
  bucket surfaces `min(R, M_j)` before broadcast; no spend is
  blocked by bucket fill at any lifecycle point, including exit.

## 7. Adjudication returned

R2 round 1 INHERENT is withdrawn. Replacement: **RESOLVED by
construction** (§2–§3, derived bound `A_cond = min(R, M_j)`,
non-decreasing in pool size, constant at `R = 64` for completed
buckets) **with residue** (§4 items 1–3: spend window, creation
bucket of `K = 128` notes, elimination/exit tail) stated as the
exact terms no construction in the standing Triptych/A-PROOF
stack removes. Added cost over round 1: 0 vB per anchor and per
record; a disclosed maturation delay (§5 table) that never
gates liveness or exit; optional churn subsidy at the stated
rate where a fill-time guarantee is wanted. R3 and R4 stand as
ruled. No merge is requested; merge is the maintainer's tap.
