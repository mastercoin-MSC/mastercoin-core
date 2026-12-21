# PQSB-SegWit Gate 2 — Independent Math Check (advisory second read)

Status: **advisory second read of issue #65 Gate 2** (`deepseek`
lane, analysis work class). This document re-derives the security
profile in `PQSB-SEGWIT-DESIGN.md` §4 and
`contrib/mastercoin/tools/pqsb_gate2_math.py` from first principles and
checks every figure it quotes. **The verdict of record stays with
Muse**; nothing here changes the design doc, the math script, or any
source file, and nothing here is a consensus, funding, or broadcast
decision.

Sources checked (read-only): `doc/mastercoin/PQSB-SEGWIT-DESIGN.md`,
`contrib/mastercoin/tools/pqsb_gate2_math.py`,
`doc/mastercoin/QSB-V2-GRIND-REDUCTION.md`,
`doc/mastercoin/PQSB-PROTOTYPE-MILESTONE.md`.

---

## 0. Verdict summary

| # | Claim | Verdict |
| --- | --- | --- |
| 1 | 80–96-bit classical in-flight forgery-resistance window | **CONFIRMED** (one small table typo in the 95-bit row, §3.3) |
| 2 | ~150-bit classical at-rest security | **CONFIRMED** (conservative; exact bound is 153.3 bits) |
| 3 | Grind time "0.03–147 s on a single GPU" | **CORRECTED** (not self-consistent; see §4) |

All three are re-derived below with the recomputed numbers shown, not
just the verdicts. One substantive cross-document disagreement is
flagged in §4/§5: the "0.03–147 s" figure does **not** come from
`PQSB-SEGWIT-DESIGN.md` (which says 0.11 s – ~2 h) and does **not**
match the published 80/88/95/96-bit profiles.

---

## 1. Method

1. Ran the committed Gate 2 script and captured its output:
   ```sh
   python contrib/mastercoin/tools/pqsb_gate2_math.py
   ```
   Result: `GATE 2 DERIVATION OK`; the four owner-trial exponents it
   computes are `2^28.69 / 2^36.69 / 2^44.11 / 2^44.69` and it asserts
   agreement with the published table (which lists `28.73 / 36.73 /
   44.15 / 44.73`) to within 0.25 bits.
2. Independently recomputed every quantity from the raw construction
   parameters (`q` = secp256k1 order, `N = 105`, `h = 8`, `c = 3`) in
   an inline Python one-liner (no import of the committed script, so it
   is a genuinely independent pass). The relevant reproduced lines:
   ```
   log2(q) = 256.0          log2(105) = 6.7142455
   at-rest = 160 - log2(105) = 153.2858 bits
   log2((105)_8) = 53.3197   log2 C(105,8) = 38.0205   log2(8!) = 15.2992
   p_tot(mu=1) = 0.4351*0.5722 = 0.24896  (log2 = -2.0060)
   p_tot(mu=2) = 0.3719                     (log2 = -1.4270)
   ```
3. Cross-checked the two sources of grind-time figures against each
   other and against the implied GPU evaluation rate (see §4).

The committed script and this independent pass agree to 2 decimal
places on every profile. Where the design-doc prose disagrees with the
script's exact arithmetic, the disagreement is called out in §3/§4.

---

## 2. Claim 1 — the 80–96-bit in-flight window (CONFIRMED)

### 2.1 Per-position forger success `p = 4L/q`

With one position disclosed, the forger's distance value `d` is uniform
over `q`. The predicate accepts `d` inside `L` of `+s` or `-s`, i.e.
the two half-width-`L` intervals `[s-L, s+L]` and `[-s-L, -s+L]`,
`2L + 2L = 4L` values in total. So

```
p = 4L / q            (per-position success for the forger)
```

This is the document's formula and it is correct. `L` is then chosen so
that the *whole* 8-position forgery lands at the target:

```
alpha = mu * p^8     (mu = 1 for the strict profiles, mu = 2 for 95-bit)
in-flight bits = -log2(alpha)
```

For `mu = 1`, `-log2(p^8) = -8·log2 p = target`, so `p = 2^(-target/8)`
and `L = q·p/4`. Recomputed:

| Target | mu | `p` per position | `L = q·p/4` | forger trials `1/alpha` |
| --- | --- | --- | --- | --- |
| 80 bits | 1 | `2^-10.000` | `2^244.0` | `2^80` |
| 88 bits | 1 | `2^-11.000` | `2^243.0` | `2^88` |
| 95 bits | 2 | `2^-12.000` | `2^242.0` | `2^95` |
| 96 bits | 1 | `2^-12.000` | `2^242.0` | `2^96` |

The 95-bit profile is `mu = 2` (the forger may use up to 2 orderings),
so the target is recovered by shrinking `p`: `2·p^8 = 2^-95` ⇒ `p^8 =
2^-96` ⇒ `p = 2^-12`, matching the design doc's own footnote. The
window is therefore **80–96 bits by construction** — the "security
target" and the forgery bound are the same number, and the derivation
of `p` from `L` is what makes the claim checkable rather than circular.

### 2.2 The signer (owner) grind — trial count, distance bound, solver table

The owner holds all `N = 105` scalars sorted and binary-searches each
candidate's `d` against them (table size `2N = 210` signed targets).
The per-candidate success probability is the falling factorial over `h`
*distinct* scalars, times the pin/µ filter `p_tot`:

```
theta_0 = (N)_h · p^h          (h distinct scalars caught)
theta   = theta_0 · p_tot      (p_tot = p_val · f)
owner trials = 1 / theta
```

Recomputed (`log2((105)_8) = 53.320`, `p_tot(mu=1) = 0.4351·0.5722 =
2^-2.006`, `p_tot(mu≤2) = 0.3719 = 2^-1.427`):

| Target | `log2 (N)_8` | `h·log2 p` | `log2 p_tot` | owner trials |
| --- | --- | --- | --- | --- |
| 80 bits | 53.320 | -80 | -2.006 | `2^28.69` |
| 88 bits | 53.320 | -88 | -2.006 | `2^36.69` |
| 95 bits (µ≤2) | 53.320 | -96 | -1.427 | `2^44.11` |
| 96 bits | 53.320 | -96 | -2.006 | `2^44.69` |

The document's worked check states `2^28.73 / 2^36.73 / 2^44.15 /
2^44.73`; the difference from the exact values is 0.04–0.06 bits of
rounding (the doc uses `log2((N)_8) ≈ 53.3` and `p_tot ≈ 2^-2.0`).
**Verdict: CONFIRMED.** The grind trial count, the distance bound
(`L ~ 2^242`–`2^244` out of `q ~ 2^256`), and the solver-table sizes
(`105` scalars / `210` sorted acceptance intervals) all reconcile.

### 2.3 Mining-equivalent forgery cost (§4.3 of the design doc)

Counting one forgery trial conservatively as two header hashes, against
`2^79.04` header hashes per network block:

| Target | forgery trials | full-network blocks | subsidy | wall-clock |
| --- | --- | --- | --- | --- |
| 80 bits | `2^80` | `2^(81-79.04) ≈ 4` | ~12 BTC | ~40 min |
| 88 bits | `2^88` | `2^(89-79.04) ≈ 996` | ~3,112 BTC | ~7 days |
| 96 bits | `2^96` | `2^(97-79.04) ≈ 254,976` | ~796,799 BTC | ~1,771 days (~4.9 yr) |

The document's "~4 blocks / ~1,000 blocks (~1 week) / ~255,000 blocks
(~5 years)" matches. The only embedded assumption is the network
hashrate figure `2^79.04` (~8×10^23 hashes/block ≈ 800 EH/s), which is
a stated illustration constant, not a property of the construction.

---

## 3. Claim 2 — ~150-bit at-rest security (CONFIRMED)

### 3.1 The multi-target preimage bound

At rest no opening is public. The lock is 105 `HASH160` (160-bit)
commitments. The cheapest classical break is a multi-target preimage
against one of them:

```
at-rest bits = 160 - log2(105) = 160 - 6.714 = 153.29 bits
```

The document rounds this **down** to "~150-bit" and says so explicitly
("rounded down with headroom for the <1,000-commitment family"). The
bound is conservative in two independent directions:

1. **One preimage does not spend.** A single recovered scalar is not
   enough to forge a spend: the witness must open `h = 8` *distinct*
   scalars whose digests also satisfy all 8 distance predicates and the
   3 pins. Recovering the `8` scalars needed for a forge costs
   `≈ 8·2^160/105 = 2^156.3` (multi-target, `k`-of-`N`). So the true
   at-rest *forgery* cost is higher than the 153.3-bit single-scalar
   figure, and "~150" sits safely below both.
2. **The P2SH-P2WSH wrapper adds a hiding layer, not a weakening one.**
   Native P2WSH would hide the witness script (and the 105 commitments)
   behind 256-bit `SHA256`; the P2SH wrapper hides the program behind
   `HASH160(redeemScript)` (160-bit). The binding constraint either way
   is the 160-bit `HASH160(Σ_j)` commitment layer, exactly as the doc
   states.

**Verdict: CONFIRMED.** Exact single-scalar multi-target bound is
**153.3 bits**; the "~150-bit" claim is a deliberate, conservative
floor and is sound.

### 3.2 Quantum note (for completeness, not a separate claim)

§4.4 states Grover gives at most quadratic *query* speedup: ~`153.3/2 ≈
76.6` query-bits at rest (script prints 76.6) and `t/2` (40–48) query
bits in flight. These are query counts, correctly labelled as not
wall-clock. No error found.

---

## 4. Claim 3 — grind time "0.03–147 s on a single GPU" (CORRECTED)

### 4.1 What drives the number

Grind time is a *derived* quantity: `time = owner_trials / eval_rate`.
The owner trials are fixed by the parameters (§2.2). The remaining
input is the **GPU evaluation rate**, which is a projection — there is
no measured rate in this repository (the prover/grinder is a
fail-closed stub per design-doc §7, and the prototype in
`rust/crates/mastercoin-pqsb` runs at `N=16, h=3` test parameters, not
a production profile). So every "seconds on a GPU" figure is
`2^(t - 51.31) / R_gpu` for the `mu=1` profiles.

### 4.2 The two published grind-time claims disagree

There are **two different grind-time statements** in the tree for this
construction, and they do not agree:

| Source | Profile range | Owner trials | Single-GPU time |
| --- | --- | --- | --- |
| `PQSB-SEGWIT-DESIGN.md` §2.2 | 80 / 96 bits | `2^28.69` / `2^44.69` | **0.11 s – ~2 h** (RTX-5090-class) |
| `QSB-V2-GRIND-REDUCTION.md` §4.1 (echoed in the issue comment) | "80b – 91b" | "`2^27.5` – `2^42.6`" | **0.03 s – 147 s** (RTX 5090) |

The design doc's `0.11 s` (80-bit) and `2 h` (96-bit) are **internally
consistent**: both imply the same GPU rate,

```
R_gpu = 2^28.69 / 0.11 s ≈ 2^44.69 / 7200 s ≈ 3.93×10^9 trials/s
```

The "0.03–147 s" figure is **not** self-consistent. Its two endpoints
imply different rates:

```
2^27.5 / 0.03 s ≈ 6.3×10^9 trials/s      (low end)
2^42.6 / 147 s  ≈ 4.5×10^10 trials/s     (high end)   → 7.1× spread
```

and neither endpoint reproduces the design-doc rate. The exec-summary
variant in `QSB-V2-GRIND-REDUCTION.md` §1 (`2^27.5–2^39` → 0.03–147 s)
is much closer to self-consistent (`6.3×10^9` vs `3.7×10^9`, a 1.7×
spread), which confirms the "147 s" was originally matched to `2^39`,
not to the `2^42.6` that the §4.1 table pairs it with.

### 4.3 Trial-count disagreement for a given target

The two documents also disagree on the owner-trial count *at a fixed
security target*:

| Target | Design doc + script | `QSB-V2-GRIND-REDUCTION.md` |
| --- | --- | --- |
| 80 bits | `2^28.69` | `2^27.5` (under by 1.2 bits) |
| 91 bits | `2^39.69` (= 91 − 51.31) | `2^42.6` (over by 2.9 bits) |

`QSB-V2`'s two endpoints (`2^27.5` and `2^42.6`) are themselves
inconsistent with one another: the implied `(N)_h · p_tot` constant is
`2^52.5` from the 80b endpoint and `2^48.4` from the 91b endpoint (a
4-bit / 16× discrepancy). They are a pre-pin or differently-parameterised
figure and should not be quoted against the 80/88/95/96 profiles.

### 4.4 Corrected grind times

Using the design doc's own owner trials and its internally-consistent
GPU rate `R_gpu ≈ 3.93×10^9 trials/s` (and the doc's M3 rate
`≈ 5.0×10^7 trials/s` implied by "8.6 s for 80-bit"):

| Profile | owner trials | 1× RTX-5090-class @ 3.93e9/s | M3 @ 5.0e7/s |
| --- | --- | --- | --- |
| 80 bits | `2^28.69` | **0.11 s** | 8.6 s |
| 88 bits | `2^36.69` | **28 s** | 37 min |
| 95 bits (µ≤2) | `2^44.11` | **80 min** | ~4.4 days |
| 96 bits | `2^44.69` | **~2 h** | ~6.6 days |

**Verdict: CORRECTED.** The "0.03–147 s on a single GPU" figure is not
derivable from the published 80/88/95/96 profiles with any single GPU
rate; it comes from the older 80b–91b analysis in
`QSB-V2-GRIND-REDUCTION.md` and is internally inconsistent there. The
self-consistent range, at the design doc's stated rate, is **0.11 s
(80-bit) to ~2 h (96-bit)**, with 88-bit ≈ 28 s and 95-bit ≈ 80 min.
The one unverifiable input in *any* of these numbers is the GPU
evaluation rate (`≈ 3.9×10^9 trials/s`): it is a projection with no
measured in-repo value to back it, and it should be labelled as such
wherever the grind time is quoted.

---

## 5. Discrepancies between the design doc and the math script

The design doc §4 states that if the script and the section disagree,
the script's output is the finding. Running both surfaces three
disagreements (all flagged here; none changes a headline verdict):

1. **95-bit table row (§4.2).** The table prints
   `p = 2^-11.750` and `L ~ 2^242.4` for the 95-bit row, but the same
   section's footnote says `p = 2^(−(95+1)/8) = 2^-12`, and the script
   computes `p = 2^-12.000`, `L ~ 2^242.0`. `2^-11.750` would give
   `p^8 = 2^-94`, i.e. a 93-bit profile under `mu = 2` — the table cell
   is wrong and should read `2^-12.000` / `~2^242.0`. (The forger-trial
   column `2^95` is still correct.)
2. **"Selection factor `theta_0/alpha`" label (§4.2).** The text writes
   "selection factor `theta_0/alpha ~ 2^51.27`", but `theta_0/alpha =
   (N)_8·p^8/p^8 = (N)_8 = 2^53.32`. The value `2^51.27` is actually
   the *full* signer advantage `(N)_8·p_tot/mu` (the script's
   `selection` term = `2^51.31`). Label/value mismatch; the owner-trial
   arithmetic is unaffected.
3. **Owner-trial exponents (§4.2 worked check).** The doc rounds to
   `28.73 / 36.73 / 44.15 / 44.73`; the script computes `28.69 / 36.69
   / 44.11 / 44.69`. Consistent to ≤ 0.06 bits; pure rounding.

The larger disagreement is **between the two documents**, not the doc
and its script: §2.2 of the design doc ("0.11 s – ~2 h") vs
`QSB-V2-GRIND-REDUCTION.md` §4.1 ("0.03 s – 147 s", "2^27.5 – 2^42.6"),
covered in §4 above. The design doc and `pqsb_gate2_math.py` are in
agreement with each other.

---

## 6. Scope note on the two lines (per the standing rule)

Neither line's parameters are quoted as the other's here. Config A QSB
(`n=150`, HORS, `~3×2^44.2` three-stage grind, deep margin) is the
high-assurance treasury line and is **not** the subject of this check;
the Config A figures in the issue thread (`C(150,9) ≈ 2^46.2`, round
costs, cursor-cap bug) concern a different construction and were not
re-derived here. The 80/88/95/96-bit numbers above are exclusively the
PQSB-SegWit operational line.

---

## 7. Bottom line

- **Claim 1 (80–96-bit in-flight window): CONFIRMED.** `p = 4L/q`,
  `alpha = mu·p^8`, `bits = -log2(alpha)`; profiles land exactly at
  80/88/95/96 with `L ∈ {2^242, 2^243, 2^244}` and owner trials
  `2^28.69 … 2^44.69`. Mining-equivalent framing (4 / ~1,000 /
  ~255,000 network blocks) reproduced.
- **Claim 2 (~150-bit at-rest): CONFIRMED.** Exact multi-target
  preimage bound is `160 − log2(105) = 153.3 bits`; "~150" is a safe
  conservative floor (full forge needs 8 scalars ≈ `2^156.3`).
- **Claim 3 (0.03–147 s grind): CORRECTED.** Not self-consistent and
  not derivable from the published profiles; correct self-consistent
  range is **0.11 s – ~2 h** on one RTX-5090-class GPU at the design
  doc's implied `3.93×10^9 trials/s`, with the rate itself an
  unverified projection.
