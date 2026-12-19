# Adversarial challenge — #306 Scenario A round-2 privacy construction

- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, adversarial design
  audit — this is an attack, not a verdict; it feeds Muse's second verdict on
  the R2 ruling item).
- **Job:** `20261218-1945-deepseek-306-r2-challenge`.
- **Target:** PR #438 branch head, `SCENARIO-A-R2-PRIVACY-ROUND2.md` at commit
  `dbbf6c2` (on top of `7f0d5680`). Construction A is that document.
- **Construction B** (competing design,
  `a local workspace path outside the lane's permitted set`)
  is **unreadable from this environment** (the path is outside the permitted
  external-directory set and every access was denied). This report audits
  Construction A alone and states so in §7; no A-vs-B comparison is therefore
  offered beyond the one-line verdict in §8.
- **Base for context:** `SCENARIO-A-DRAWBACKS.md` (`7f0d5680`, the D4/R2 pass
  this document answers), `REGISTRY-SPEC.md` (`6bbfe9b4a9`, rules C1–C6 and the
  ring-size/validity clauses), `FORCE-EXIT.md` round 2 (`4343802092`, §5 and
  §11.3 the exit-time disclosure and claim boundary).
- **Line numbers** below are at `dbbf6c2` head of
  `SCENARIO-A-R2-PRIVACY-ROUND2.md` unless another file is named.

Verdict vocabulary per the task: **HOLDS** (mechanism cited to section/line),
**WEAKENED** (stronger attack, corrected bound), **BROKEN** (exact construction
defeating the claim).

---

## Commands run

| Command | Output summary |
|---|---|
| `git show dbbf6c2:doc/mastercoin/design/SCENARIO-A-R2-PRIVACY-ROUND2.md` | Construction A, 288 lines, read in full |
| `git show 7f0d5680:doc/mastercoin/design/SCENARIO-A-DRAWBACKS.md` | D4/R2 parent, read §4.3/§4.4/§6 |
| `git show 4343802092:doc/mastercoin/design/FORCE-EXIT.md` | FE §5 (exit-time disclosure) and §11.3 (claim boundary) |
| `git show 6bbfe9b4a9:doc/mastercoin/design/REGISTRY-SPEC.md` | SPEC §1.3.3 (ring size), §1.5.1 (validity V1–V10), §5.2 (C1–C6), §5.4 (per-epoch math) |
| `python3` arithmetic script (recompute of every bound in this report) | `log2 C(127,63)=123.2`; `E[A_cond|e0] completed bucket = 32.25`; `c=16→8.44, c=32→16.38, c=64→32.25, c=128→64`; `mean creations to A_cond=64 = 15.75` (doc's full-bucket mean `63.5`); maturation table reproduced (6/12, 64/127, 635/1270 blocks) |
| `Test-Path a local workspace path outside the lane's permitted set` + read attempt | Construction B unreadable (external-directory deny) |

---

## Findings summary

| # | Claim in Construction A | Result |
|---|---|---|
| 1 | V-COHORT is a parser-enforceable validity predicate on public ring indices (§2.2, L63–78) | **HOLDS** — support restriction, not distribution |
| 2 | `A_cond(N) = min(R, M_j(N)) = 64` for completed buckets, for the adversary who "knows `e0`, hence `j`" (§3, L99–111) | **WEAKENED** — correct bound `1 + (R−1)(c(e0)−1)/(M_j−1) ≈ 32` at the nominal profile |
| 3 | The §3 derivation "conditioning on `j` removes no member" (L113–117) | **WEAKENED** — valid only for a bucket-only adversary, not the `e0` adversary the claim names |
| 4 | Residue item 2: an `e0`-knowing counterparty "gain[s] nothing further" inside the bucket (L167–171) | **BROKEN** — false; the `e0` adversary halves the set |
| 5 | Maturation: "full bound after `K−1−p` further creations" (L217–218) | **WEAKENED** — off by ~4×; full bound `R=64` is reached after `max(0, R−1−p)` creations |
| 6 | Cross-epoch elimination term `1+(R−1)(1−p)` "does not worsen as the pool grows" (L182–187) | **WEAKENED** — mass-exit floor is `L_j`, not `L`; age-correlated exit amplifies |
| 7 | "Zero added anchor cost" and no record-shape change (§5, L205–215) | **HOLDS** for vB; but partial-bucket ring size *does* shrink (residue gap, §5 below) |
| 8 | "The exit path is untouched at every point" (§5, L231–232) | **HOLDS** — holder-only exit uses no ring |
| 9 | Acceptance test: `A_cond` non-decreasing in pool size (L108–110, L279–280) | **HOLDS** — survives, but at the corrected magnitude ≈32, not 64 |

Net: the acceptance criterion (non-decreasing in pool size) **is met**, so
round-2 RESOLVED-by-construction survives in shape. But the *magnitude* of the
derived bound is wrong by a factor of ~2, and one residue sub-claim is false.

---

## 1. Attack on the bound (`A_cond = min(R, M_j) = 64`)

### 1.1 The conflation

§3 conditions on "the strongest round-1 adversary: one who knows `e0`, hence
`j`, exactly" (L99–100). The round-1 adversary (DRAWBACKS §4.3 item 2, and
SPEC §5.4 item 2) knows the spent note's **creation epoch** `e0`, a cohort of
`c(e0)` commitments — *not* the bucket. `e0` is a strict subset of the bucket:
at the nominal profile the epoch creates 64 commitments and the bucket holds
`K = 128`, so `e0 ⊂ B_j` with `|e0| = K/2`.

The derivation (L113–117) conditions on `j` (the bucket) and concludes "the
conditioning set and the sampling support now coincide, so no member is
removed". That is correct *only* for an adversary who knows `j` but not `e0`.
The adversary the claim actually names knows `e0`, and conditioning on `e0`
**does** remove ring members — every ring member created in the bucket's other
epoch.

### 1.2 Corrected bound

The ring is the true note plus `R−1` decoys drawn uniformly without replacement
from `B_j ∖ {true}`. The `e0`-knowing adversary keeps only ring members that
also lie in `e0`:

```
E[A_cond | e0] = 1 + (R−1) · (c(e0) − 1) / (M_j − 1)
```

At completion `M_j = K = 128`, `R = 64`, `c(e0) = 64`:

```
E[A_cond | e0] = 1 + 63 · 63 / 127 = 32.25   (not 64)
```

The magnitude scales with the epoch cohort `c(e0)`, not with `R`:

| `c(e0)` | `E[A_cond | e0]` (completed bucket) |
|---|---|
| 16 | 8.4 |
| 32 | 16.4 |
| 64 | 32.3 |
| 128 (= bucket) | 64.0 |

Only when an epoch is exactly one bucket (`c(e0) = K`) does the doc's `64`
hold — and the doc itself fixes `K = 128` against an epoch target of 64
(L17, L52, L254–255), so the two never coincide at the nominal profile.

### 1.3 Effect on the doc's comparison table

The §3 table (L128–133) lists "This construction, completed bucket = 64"
against round-1's `~7 / ~1–2 / ~1`. Recomputing the same table against the
corrected bound:

| Pool `N` | Round 1 `E[A_cond|e0]` | Construction A `E[A_cond|e0]` |
|---|---|---|
| 640 | 7.2 | 32.3 |
| 6,400 | 1.6 | 32.3 |
| 64,000 | 1.1 | 32.3 |

Construction A still dominates round 1 and still holds constant as `N` grows —
the acceptance test survives — but its advertised margin is halved, and the
"constant at the unconditioned bound" phrasing (L110–111) is wrong: the
unconditioned bound is `R = 64`, the `e0`-conditioned bound is ~32.

### 1.4 The one sub-claim that is BROKEN

Residue item 2 (L167–171): "a counterparty who knows the exact payment epoch
`e0 ⊂ B_j` gain[s] nothing further: all `R` members remain candidates regardless
of how finely the adversary slices time inside `B_j`." This is **false**. The
`e0`-knowing adversary eliminates every ring member whose commitment was created
in the bucket's other epoch, halving the set. "Slice finer inside the bucket"
is *exactly* the round-1 conditioning attack re-applied one level down: the
variable that failed round 1 (sampling support wider than the conditioning set)
reappears as *bucket wider than epoch*.

### 1.5 Why it is not BROKEN outright

The corrected bound `1 + (R−1)(c−1)/(M_j−1)` is still independent of `N` once
the bucket completes, hence still non-decreasing in pool size. The failure is a
quantitative overstatement of the bound and a false residue sub-claim, not a
defeat of the non-decreasing property. **WEAKENED**, not BROKEN, for claim 2;
**BROKEN** for the specific "gain nothing further" sentence.

---

## 2. Enforceability of V-COHORT — HOLDS

§2.2 (L64–78) claims V-COHORT is checkable by any parser in `O(R)` integer
comparisons on public data, and draws the right distinction: a full sampling
*distribution* is unenforceable and fingerprintable (round-1 §4.3 item 3
stands), but a *support restriction* on public ring indices is a validity
predicate like C1–C4. This is correct and confirmed against SPEC:

- Ring indices are public inputs: SPEC §1.3.3 requires the M2 digest to bind
  `(index, C_i, note_pk_i)`, and SPEC §5.2 C2 states ring indices "vary — they
  must, they name the ring". V4 (SPEC §1.5.1) already replays Triptych
  verification over the explicit ring, so the parser already holds every index.
- A `V-COHORT` clause (`all R indices ∈ B_j`) is one extra batch-local validity
  check, mechanically identical in kind to the existing V1–V10 clauses. It needs
  no knowledge of the true index. **HOLDS.**

Two caveats that do not break enforceability but matter to §3/§5:

1. **The bound depends on the in-bucket *distribution*, which V-COHORT does not
   enforce.** §2.2 concedes "a wallet that deviates narrows only its own
   posterior (self-harm only)". That is the correct residual framing, but it
   means "uniform in-bucket sampling" — the premise of the §3 derivation — is a
   SHOULD, not a validity fact, exactly as in round 1. The bound is a bound on
   the honest sampler.
2. **The index basis must be the linear per-denomination counter, not the
   (epoch, hash-sorted position) pair.** §2.1 says the index is "creation epoch,
   then the hash-sorted position of C3 within the epoch". A bucket is
   `floor(index / K)`, so the parser needs a single linear index per
   denomination. That linear index is trivially derivable (epoch offsets plus
   in-epoch position), so this is an implementation note, not a defect.

---

## 3. Bucket fill at low and bursty load; maturation figures

### 3.1 The maturation *arithmetic* is off (WEAKENED)

§5 (L216–218): "A note at position `p` in its bucket (`0 <= p < K`) reaches
full bound after `K − 1 − p` further creations." "Full bound" means
`A_cond = R = 64`. But a note reaches `A_cond = 64` when `M_j ≥ 64`, i.e. after
`max(0, R − 1 − p) = max(0, 63 − p)` further creations — not `K − 1 − p =
127 − p`. The doc computes the wait to a *full bucket* (128) and labels it the
wait to the *full bound* (64). Over a uniform position `p`, the mean creations
to `A_cond = 64` is **15.75**, versus the doc's `(K−1)/2 = 63.5` (the full
bucket). At `λ = 0.1` notes/block the mean wait to the *bound* is ~158 blocks,
not the ~635 blocks the table implies — roughly **4× shorter**. The table
itself (L221–227, "mean wait to full bucket") is arithmetically correct for
what it labels (full bucket); the §5 prose misstates what milestone the delay
attaches to.

### 3.2 Low / bursty load — disclosed, but the number is the real one (WEAKENED)

At `λ = 0.1`, a *full bucket* genuinely takes ~8.8 days (L227, correct), and a
note spends from a partial bucket at `A_cond = min(R, M_j)` for most of that
span. For the first note in a fresh bucket (`p = 0`, `M_j = 1`) the candidate
set is 1. §2.3 and §5 disclose this ("`M_j = 32` gives a 32-candidate spend",
L229). What is **not** disclosed is the interaction with SPEC §1.3.3's ring-size
rule: under round 1 a note spends at ring
`min(RING_PROFILE, 2^⌊log₂ note_count⌋)` with decoys drawn from the *whole
denomination list*, so a tail note in a pool of thousands still gets ring 64.
Under V-COHORT the same note gets ring `min(R, M_j)` — *smaller*, because its
support is the bucket, not the pool. Partial-bucket confinement is thus a
**regression in nominal ring size** for tail notes at low load, not just a
"wallet-presented privacy delay". It is still non-decreasing (the ring grows as
the bucket fills), so the acceptance test holds; the cost is under-described.

Bursty load is the mirror image: a burst that fills buckets in one epoch leaves
most notes in completed buckets at the corrected bound ~32, with only the last
partial bucket degraded — bursts are *favourable* to the construction, which the
doc does not say.

---

## 4. Cross-epoch elimination and the exit tail (WEAKENED)

§4 item 3 (L179–187) states the elimination term `E[A] ≈ 1 + (R−1)(1−p)` and
claims "`p` is driven by exit/counterparty behaviour, not by `N`: the term does
not worsen as the pool grows." The formula has no `N`, so it is formally
`N`-independent. The problem is the *floor*, not the formula:

- The mass-exit tail is now `A ≤ L_j` (live notes **in the bucket**), not
  `A ≤ L` (live notes in the pool). The doc says so (L184–188) but frames it as
  a relabelling ("bucket-scoped instead of pool-scoped"). It is a *quantitative*
  tightening: with `B` completed buckets and roughly uniform liveness,
  `L_j ≈ L / B`. At `N = 6,400` (`B = 50`) the tail floor is ~50× smaller than
  round 1's pool-scoped floor.
- When exit behaviour correlates with bucket age — the case the task names,
  and the natural one in a quorum-death unwind, where holders exit in an order
  correlated with when they acquired/rebound their notes — the `p` that bites a
  given note is `p_j`, the resolved fraction *within its bucket*, not the
  pool-wide `p`. For a bucket whose members exit early, `p_j → 1` while `p` is
  still small, so the effective candidate set collapses toward `L_j` faster than
  the doc's `1 + (R−1)(1−p)` suggests; for a late-draining bucket, `p_j` lags
  `p`. The term is `N`-independent in the formula, but the bucket-scoping makes
  the *relevant* `p` the bucket-local one, and the spread between early- and
  late-draining buckets widens as the pool adds buckets.

This is disclosed in kind (FE §5's mass-exit tail is inherited) but the
bucket-scoping's magnitude and the age-correlated amplification are not. The
claim "does not worsen as the pool grows" is true only if one reads "pool
grows" as "growth is added to buckets other than `j`" and ignores that `L_j`
shrinks as its bucket-mates exit. **WEAKENED.**

---

## 5. Residue completeness — what the doc does not list

Item-by-item against the doc's three residues (§4):

1. **Spend epoch** (L148–156) — listed and complete.
2. **Creation bucket** (L157–171) — listed, but the *magnitude* gap (the bound
   is ~32, not 64, for the `e0` adversary) is not listed, and the "gain nothing
   further" sentence is false (§1.4).
3. **Elimination / exit tail** (L172–197) — listed, but the `L_j` vs `L` floor
   and age-correlated `p_j` are stated without their magnitude (§4).

Missing from the residue statement entirely:

- **Partial-bucket ring-size fingerprinting.** A ring of size `M_j < 64` is
  public and tells any observer the spent note sits in the current partial
  bucket — i.e. the note is *recent* (created in the last `< 64` creations).
  This is a new, load-dependent signal that neither §4 nor §5 names, and it is
  exactly the "record length carries a signal" failure C2 exists to prevent
  (SPEC §5.2 C2; the ring-size clause of SPEC §1.3.3 exists precisely because
  small rings are a signal). V-COHORT re-introduces a per-transfer ring-size
  signal for tail notes. It does not touch C2's *envelope* length, but it does
  undo C2's "byte-length-identical" intent for ring size at low load.
- **Denomination partitioning (the task's third strengthening).** §3's `N` is
  per-denomination (L14–18, correct), but the report should state the
  consequence: pool growth that arrives as *new denominations* (R3 keeps the
  table small, but the floor still permits several) does not fill any existing
  bucket, so `A_cond` is constant rather than growing under cross-denomination
  growth. Non-decreasing is preserved (constant), but "grows with the pool" is
  only "grows with its denomination".
- **Timing correlation** is captured by the partial-bucket/`M_j` term and the
  spend-epoch residue; no further term beyond the above. **Anchor cadence** adds
  nothing new over the spend-epoch residue (R2's cadence choice is orthogonal).

None of the missing items is a *note↔holder* link; all are note↔time/note↔bucket
structure, so the ruling's letter (SPEC §5.1, R3) is still met.

---

## 6. Interaction check: exit path and linkability

- **Exit inputs untouched.** The holder-only exit publishes an authenticated
  `(vault, nullifier)` pair (`MSCX`, SPEC §1.3.4) and "does not use a ring"
  (L232). V-COHORT is a transfer-record validity clause; the exit path
  (FE §9.3 path 2) carries no ring, no transfer record, no bucket. The input
  enumeration of DRAWBACKS §2.2 (vault outpoint, script, holder key, nullifier)
  is unchanged. **HOLDS.**
- **No new note↔holder linkability.** V-COHORT adds a note↔*bucket* (creation
  window) disclosure on every transfer; it introduces no holder identifier, and
  C4 (no free-form surface) is untouched. This is within the ruling's letter but
  is *new* public structure relative to FE §5, which disclosed creation-time
  information only at exit and only for exiters. The doc discloses the bucket
  term (residue item 2) but understates that it is now *universal* — every
  spend, not every exit, leaks a 128-note creation window. This is the exact
  trade the maintainer's R2 asked to be priced, and it is priced (bucket = 128
  notes), only the "pinned at R" half of the trade is overstated (§1).
- **Churn / self-transfers (C6).** Churn records are transfers and inherit
  V-COHORT; a churn of a note in bucket `j` is confined to `j`. No new
  fingerprint; the C6 indistinguishability of churn from payment is preserved
  (both are same-bucket, same-shape transfers).

---

## 7. Construction B — not readable from this environment

The competing design at
`a local workspace path outside the lane's permitted set`
could not be opened: the path is outside the permitted external-directory set,
and file/read/shell access were each denied. Per the job instructions ("If that
path is unreadable from your environment, audit Construction A alone and say
so"), this report covers Construction A only and offers no head-to-head
comparison of A vs B. The §8 verdict is therefore about A's standing alone,
with the B half left to whoever can read B.

---

## 8. Comparison verdict (one line)

**A, once corrected: non-decreasing and bucket-pinned, but at ~32 not 64 for
the epoch-conditioned adversary, with a false "no finer slicing" residue and a
4×-overstated maturation wait — RESOLVED-by-construction still holds in shape,
at a bound ~half what the document claims (Construction B unreadable; no
A-vs-B comparison performed).**

---

*DESIGN — not built, not activated, not audited. Adversarial analysis only; it
is not itself a verdict and does not move any #306 ruling. All figures
recomputed from the cited documents; see Commands run.*
