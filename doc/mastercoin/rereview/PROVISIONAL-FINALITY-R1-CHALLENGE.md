# Adversarial challenge — provisional-finality round 2 (PR #464, issue #306)

- **Deliverable:** this file (`doc/mastercoin/rereview/PROVISIONAL-FINALITY-R1-CHALLENGE.md`).
- **Job:** `20261219-0200-deepseek-464-r1-challenge` (deepseek lane, `deepseek-opencode`).
- **Target:** PR #464 head `93807920610623f1ff50b3ca5593340acebe3657` —
  `doc/mastercoin/design/SCENARIO-A-R1-PROVISIONAL-ROUND2.md` (476 lines),
  stacked on PR #438 (`7f0d5680bf`).
- **Role:** design audit only. This is not a verdict; it feeds Muse's second
  verdict on ruling item R1. No code, no GitHub posts.
- **Per claim** the verdict is **PROVEN** (proof holds as written),
  **ARGUED** (holds under stated assumptions, with a stated residue),
  **ASSERTED** (no proof/derivation supplied), or **BROKEN** (counterexample
  supplied).
- **Sources read (git objects, not the live tree):** the target document;
  `SCENARIO-A-DRAWBACKS.md` (`7f0d5680bf`); `REGISTRY-SPEC.md` (`6bbfe9b4a9`,
  2,943 lines, read in full); `ORDERING-CHALLENGE.md` (`00ac186b3b`);
  `SCENARIO-A-R2-PRIVACY-ROUND2.md` (`dbbf6c2660`); `FORCE-EXIT.md` round 2
  (`743754a0ba`); live `FEES.md`. Citation convention follows the target:
  bare "§x" is the target document; "SPEC §x" is `REGISTRY-SPEC.md`;
  "ORDERING §x" is `ORDERING-CHALLENGE.md`; "FE §x" is `FORCE-EXIT.md`.

## Commands run

| Command | Output summary |
|---|---|
| `git show 93807920610623f1ff50b3ca5593340acebe3657:doc/mastercoin/design/SCENARIO-A-R1-PROVISIONAL-ROUND2.md` | target read in full (476 lines) |
| `git show 7f0d5680bf:doc/mastercoin/design/SCENARIO-A-DRAWBACKS.md` | round-1 drawback pass read in full (976 lines) |
| `git show 6bbfe9b4a9:doc/mastercoin/design/REGISTRY-SPEC.md` | registry spec read in full (2,943 lines) |
| `git show 00ac186b3b:doc/mastercoin/design/ORDERING-CHALLENGE.md` | ordering challenge §1 lemma, §3.4 DA tiers, §5.3 sensitivity read |
| `git show dbbf6c2660:doc/mastercoin/design/SCENARIO-A-R2-PRIVACY-ROUND2.md` | R2 cohort-bucket construction read in full |
| `git show 743754a0ba:doc/mastercoin/design/FORCE-EXIT.md` | §9.3 vault, §9.6 exit inputs, §11.1 residue table, §11.3 claim boundary read |
| `git log --all -- doc/mastercoin/design/…` | confirmed all cited commits/files exist in the object store |

Environment: Windows PowerShell; `gh` not used; no credentials used.

---

## 0. What this challenge is about

Round 2 answers R1 with three mechanisms on three surfaces — validity
(the fence, §2), inclusion (the shrink, §3), and countervalue (the price,
§4) — and then proves a "cascade accounting" over them (§5–§6) with a
proof-grade residue (§7). The headline claims to test are:

1. **V-FINAL-SPEND → provisional cascade length 0** (Thm 1, §6.2).
2. **Accelerated inclusion → 6 blocks typical, 18 worst case**, fees
   340/3,400/51,000 sats at 2/20/300 sat/vB (§3.3).
3. **Bonded acceptance → bond = face is sufficient**, trust bound = B (§4).
4. **Residual → 0 sats at risk when fenced**; 6-block + 12-block DA term
   irreducible (§6–§7).
5. **Exit independence → 0 of 4 exit inputs touched** (Thm 4, §6.4).

The short form of the result, before the detail: **the arithmetic is all
correct; the fence is a real and useful construction but its cascade-length-0
proof silently imports a parser-local data-availability predicate into
*validity*, which forks parsers and only proves the claim per-parser; the
"0 sats at risk when fenced" cell is contradicted by the document's own
Thm 3 (the demotion cascade is unbounded in hops and in time and is not
priced); and the bond is compensation, not a guarantee — it neutralises the
sender's incentive only if a series of enforceability conditions hold that
the document understates.**

---

## 1. Assumptions the construction needs (task 1)

Every mechanism below is relative to a list. Each is marked
**stated** (named in the target or the SPEC it cites), **implied** (follows
from the text but is not named), or **missing** (needed, but neither stated
nor implied).

### 1.1 About the ordering registry (PR #421 / #438)

- **A-R1 — fork-choice is "earliest valid successor in chain order."**
  The fence's predicate "the governing epoch `g(n)`" is only well-defined
  because fork-choice resolves equivocation by Bitcoin block order
  (SPEC §1.5.3, ORDERING §3.1). **Stated** (target §2.1 cites SPEC §1.5.3;
  ORDERING §1).
- **A-R2 — validity is objective (deterministic across parsers).** Thm 1's
  induction ("every valid spend's input was final when spent") is a claim
  about the *system-wide* set of valid lineages. It requires that two
  parsers with the same chain view agree on whether a record is valid.
  The target **implies** this (it says the predicate is "checkable from
  public data alone") but **it is violated by the construction itself** —
  see finding F-1: V-FINAL-SPEND makes validity depend on a parser-local DA
  predicate, so this assumption is **missing and false as stated**.
- **A-R3 — the "no-chaining" rule (§1.3.3) and governing-epoch lineage
  (§7.5).** The fence references a note's governing epoch "in its lineage."
  **Stated** (SPEC §1.3.3, §7.5).

### 1.2 About L1 reorg depth

- **A-L1 — honest-majority hashrate; reorg probability exponential in
  depth.** The 6-block depth is a reorg bound under SPEC §0.3's
  honest-majority assumption, priced by the Nakamoto catch-up table
  (§4.3). **Stated** (SPEC §0.3; target §7 item 1).
- **A-L2 — `FINALITY_MIN_DEPTH = 6` is a genesis parameter, not a derived
  constant.** The target's §7 item 1 calls 6 blocks "irreducible," but
  SPEC §2.6 and §6.4 explicitly allow a deployment to choose a smaller
  depth "trading reorg exposure for speed." **Implied** but in tension with
  the "irreducible" wording — see finding F-4.
- **A-L3 — deep reorgs (> 6) are outside the construction.** Thm 3(a)
  concedes a final note can be demoted by a reorg deeper than 6. The
  "cascade length 0" claim is not qualified by this in §6.2, so **stated
  in Thm 3 but unstated in the headline claims it undermines** — see F-2.

### 1.3 About data availability

- **A-DA1 — hash tier, bytes off-chain, content-addressed; retention duty
  makes bytes obtainable.** **Stated** (SPEC §1.5.4, §3.3; target §7 item 2).
- **A-DA2 — `DA_WAIT_BLOCKS = 12` is a *finality* term, not a *validity*
  term.** SPEC §1.5.4 is explicit: availability "delays finality, never
  validity." **Stated** in SPEC, **and violated by V-FINAL-SPEND** (F-1).
- **A-DA3 — the late-bytes demotion is a *loss* event, deterministic and
  adversarially triggerable, and unbounded in time and hops.** SPEC §1.5.4
  ("bytes that arrive in a year, hash correctly, and replay are what they
  always were") and §1.2's unwind table ("late-arriving batch bytes …
  demotes receipts") together imply this, but the target prices the DA term
  only as *latency* (+12 blocks), never as *loss to a final note and its
  descendants*. **Missing** — see F-2 and F-3.

### 1.4 About who posts bonds and when

- **A-B1 — the sender posts the bond, before delivery, toward an
  *identified* recipient (point of sale).** **Stated** (§4.1, §4.2).
- **A-B2 — the recipient verifies the bond is funded before delivering.**
  The target says "the recipient can take at most `B` by early exercise"
  but does not state the "no verified bond, no delivery" conformance rule
  the way the vault carries "no verified vault, no acceptance" (FE §9.3).
  **Implied at best; under-emphasised** — see F-6.
- **A-B3 — orphanhood is parser-decidable by anchor height + 25.** §4.2
  justifies the +25 timelock as "the full DA worst case … so a claim can
  never be exercised before orphanhood is parser-decidable." This is
  **false for the two unbounded demotion tails** (deep reorg, late-bytes),
  which can become decidable after the +25..+50 window closes. **Stated
  but wrong** — see F-5.
- **A-B4 — the bond mechanism needs the registry (fork-choice) to be live
  to determine orphanhood.** Not stated anywhere; the D2 (registry-death)
  interaction of the bond is never analysed. **Missing** — see F-8.

### 1.5 About fee markets

- **A-F1 — fee-adequate anchors confirm next block (Bitcoin liveness).**
  **Stated** (SPEC §0.3; target §3.3, §2.6).
- **A-F2 — the stress feerate is 300 sat/vB.** The whole fee table and the
  R3 floor (~713,000 sats) are calibrated to a 300 sat/vB stress ceiling.
  A spike above 300 is not modelled. **Stated** (drawbacks §5.3) but the
  *robustness* of the finality figures to a spike-above-300 is **missing** —
  see F-7.

---

## 2. The fence: V-FINAL-SPEND and "cascade length 0" (task 2)

### F-1 — V-FINAL-SPEND imports a parser-local DA predicate into validity. **BROKEN (as a system-wide claim).**

The predicate (target §2.1) is:

> A transfer record spending note `n` in epoch `e` is valid only if the
> governing epoch `g(n)` is FINAL-IN-LAYER at the anchor height of `e`:
> anchor depth of `g(n)` at that height is at least 6, `g(n)` is
> **DA-complete**, and every earlier candidate for `g(n)`'s epoch has been
> evaluated.

"DA-complete" is not an objective chain fact. SPEC §1.5.4 defines it as
"no earlier-anchored candidate for a governing-or-earlier epoch remains
unevaluated-and-unexpired," and "unevaluated" means *this parser has not
obtained the bytes*. The target itself says "DA-completeness is the
parser's own SPEC §1.5.4 state" (§2.1) — i.e. parser-local.

Consequence: the same spend record can be **valid for one parser and
invalid for another** at the same chain height. Concretely:

- Note `n` created in epoch `g`, anchored at height `h_g`.
- An adversary anchors a rival candidate `C*` for epoch `g` (spending
  `n`'s nullifier) at height `h* = h_g − 1`, and withholds `C*`'s bytes.
- Parser **P1** has obtained `C*`'s bytes and evaluated it. Parser **P2**
  has not.
- At height `h_g + 6`: for P1, `g` is DA-complete → `n` is
  FINAL-IN-LAYER → a record spending `n` is **valid**. For P2, `C*` is
  unevaluated-and-unexpired (expires at `h* + 12 = h_g + 11`) → `g` is not
  DA-complete → `n` is not FINAL-IN-LAYER → the same record is **invalid**.

P1 and P2 now disagree on the validity of a batch that P1 will accept and
P2 will reject, and they fork state. This directly violates SPEC I1
("same chain view + same fetched bytes ⇒ same governing chain and roots"
— here the fetched bytes differ, so the clause is the wrong one, but the
target's own §2.1 claims the predicate is "checkable from public data
alone," which is false: it is checkable from *public data plus this
parser's fetch state*). It also inverts the SPEC's own design principle,
stated at §1.5.4: **"It [DA] delays finality judgements, never validity
outcomes"** and at §1.5.5: local deferral "MUST NOT change any validity
outcome."

The correct formulation is to keep the DA term in the *finality*
judgement (delay the FINAL-IN-LAYER label) and out of *validity*. The
depth term (≥ 6) and the authenticated-pair term (V5/§2.1 iv) are
objective and can live in validity; the DA term cannot. **Thm 1's proof
is therefore valid only per-parser; "no provisional cascade exists" is
not established as a system-wide property.** This is the single most
serious defect in the construction.

### F-2 — "Cascade length 0" and "loss is single-hop" (Thm 2) are defeated by the demotion cascade. **BROKEN.**

Thm 1 correctly rules out *spending a note that is provisional at spend
time*. It does **not** rule out a chain of *final* notes being orphaned
retroactively, because Thm 3 admits a FINAL-IN-LAYER note can be demoted
by (a) reorg deeper than 6 or (b) the hash-tier late-bytes event.

Exact counterexample to "no downstream holder exists to lose" (Thm 2):

1. Note `N0` created in epoch `g0` (anchor `h0`). The sender double-spent
   `N0`'s nullifier: a rival candidate `C*` spending that nullifier was
   anchored at `h* < h0`, and its bytes are withheld from every fetch path
   of the victims.
2. `N0` is spent onward **after it is final** — a chain
   `N0 → N1 → N2 → … → Nk` across epochs `g1 … gk`, every hop valid under
   V-FINAL-SPEND because each input was FINAL-IN-LAYER at its spend time.
   (Provisional cascade length is genuinely 0 here; the doc's Thm 1 is
   satisfied.)
3. `C*` expires for finality at `h* + 12` without its bytes surfacing;
   the whole chain `N0 … Nk` is judged final.
4. The adversary surfaces `C*`'s bytes (valid, and earlier in chain order).
   Fork-choice re-governs `g0` to `C*` (SPEC §1.5.4 "re-governs that epoch,
   demoting affected receipts"). `N0` is orphaned, and — because every `Ni`
   derives from `N0` (drawbacks §1.2: "every note derived from it by onward
   … spends is orphaned with it, hop by hop") — `N1 … Nk` are orphaned too.

The final holder of `Nk` never accepted anything provisional, followed the
fence, and still loses face value. Cascade length is `k`, **unbounded in
hops and in elapsed time** (SPEC §1.5.4: bytes may surface "in a year").
The document's claim that the DA tail is a "12-block" term measures the
*latency* to finality, not the *cascade* the demotion then triggers. Thm 2
("total system loss is at most the value given against that one receipt")
is therefore false as a general statement: it holds only for a receipt
that is orphaned *while still provisional*, never for the demotion of a
final note whose lineage has moved on.

### F-3 — "0 sats at risk when fenced" (§6 table) is contradicted by Thm 3. **BROKEN.**

The §6 residual table's fenced row reads "At risk: 0 / 0 / 0 — latency
only." But Thm 3 (same document) says a FINAL-IN-LAYER note is demoted by
(a) deep reorg or (b) late-bytes. A fenced user who holds a final note —
or who has spent it onward, or delivered goods against it — carries face
value at risk to both tails. The late-bytes tail (b) is not probabilistic:
it is a **deterministic, adversarially-triggerable loss** costing the
attacker "one anchor fee plus `DA_WAIT_BLOCKS` of total data suppression"
(SPEC §1.5.4), i.e. the cheapest double-spend the design has (~340 sats at
low feerates) against a victim who only ever accepted "final" notes.

The honest residual is: *0 sats at risk from the provisional window
specifically; face value at risk from (a) the reorg tail, priced
probabilistically at §4.3, and (b) the late-bytes demotion, which is
deterministic, cheap, and unbounded in time and in the number of
downstream holders it orphans.* The one-line residual at §7 ("0 sats at
risk in 6 blocks typical (18 worst) fenced") overclaims by folding both
tails into "latency only."

### F-4 — "6 blocks … irreducible" overstates a parameter choice. **ARGUED with a stated overclaim.**

The 6-block depth is a deployer-chosen genesis constant (SPEC §1.2.1,
§2.6: "a deployment *choosing* a smaller depth parameter at genesis,
trading reorg exposure for speed"). "Irreducible" is true only *given*
the honest-majority reorg posture and the chosen `FINALITY_MIN_DEPTH`;
it is not a mathematical floor. The document's §7 item 1 half-says this
("Removing this term means ruling for a trusted or federated orderer")
but that is a category error: reducing the depth below 6 does not require
a trusted orderer, only a lower reorg-confidence bar. The honest claim is
"irreducible at the stated reorg-risk posture," which is a parameter
decision, not a proof.

### F-5 — The fence cannot help the must-act-before-finality case, and it freezes the deliverer. **ARGUED (disclosed) but with an understated cost.**

The point-of-sale recipient who must deliver now is the exact party the
fence cannot insulate (the doc concedes this in §4). Note the *direction*
of the fence: it removes the deliverer's ability to mitigate by spending
onward immediately (round 1's override), replacing it with a **mandatory
6-block freeze plus an optional bond**. So the fence does not merely
"leave one exposed party"; it converts a voluntary override into a
hard validity freeze on *every* onward spend of *every* note (a global
latency floor on circulation), while leaving the deliverer's orphan risk
in place unless they bond. "Final for the recipient in-layer" (the
Scenario A ruling this construction serves) now means "final but unusable
for 6 blocks," which the maintainer may or may not accept as the product;
the target labels it a latency price but does not surface it as a
potential mismatch with the Scenario A product requirement.

---

## 3. The bond: is bond = face sufficient? (task 3)

### F-6 — Bond = face *does* neutralise the sender's incentive — under enforceability. **ARGUED (ledger arithmetic correct), conditional.**

The document's §6.3 claim ("the deliverer's loss on orphan is exactly the
value given against the note; no larger loss exists to cover") is right,
and it extends further than the document states: a parallel double-spend
to `N` recipients, each with a bond of `V`, also nets the sender ~0
because the `N−1` orphaned recipients' bonds absorb exactly what the sender
kept by not delivering the vault. Ledger check (single victim):

- Honest: sender −vault `V`, +goods `V` → ends with goods `V`.
- Double-spend: sender keeps vault `V`, +goods `V`, −bond `V` → ends with
  goods `V` (same).

So bond = face correctly *neutralises* the single-hop and parallel-path
sender incentive — **provided every bond is actually honoured.** That
proviso carries the whole weight, and the document understates it:

1. **Not script-enforced.** The document admits "Bitcoin script cannot
   verify the slash condition"; leaf (b) is timelock-only. So "bond = face
   sufficient" is a **trust bound**, not a guarantee — the recipient is
   compensated only if they (i) identified the orphan in time, and
   (ii) win the claim race.
2. **Mutual-hostage race window.** Leaf (b) claim opens at anchor+25 and
   leaf (c) sender-reclaim opens at anchor+50. In the +25..+50 window it
   is a pure race: a malicious sender reclaims at +50; a malicious
   recipient can steal the bond at +25 *without any orphan* (the claim
   leaf requires no fraud proof), and an honest recipient who is not
   on-chain-active in the window, or whose orphanhood is not yet decidable,
   loses to the sender's reclaim. The document calls the honest-recipient
   non-exercise "a trust assumption" — accurate, but the *race* framing
   (whoever moves first in a 25-block window wins, independent of the
   facts) is the actual security model and it is not stated.
3. **The unbounded demotion tails are outside the window.** A late-bytes
   demotion surfacing at anchor+100 (legal: bytes "arrive in a year") or a
   reorg deeper than 6 occurring after anchor+50 leaves the recipient
   orphaned *after the sender has reclaimed the bond*. Bond = face does
   not cover the tails that §7 itself names as irreducible. The +25
   timelock is calibrated to the *latency* worst case (18 blocks), not to
   the *demotion* tail (unbounded).

### F-7 — "A bond above V buys nothing" is an overstatement in the parallel/griefing setting. **Overstated (minor).**

Per-recipient, a bond above `V` covers no additional loss — correct. But
the sender can mount an `N`-recipient double-spend at **zero expected
net loss** (F-6), tying up `N` recipients' goods and capital in a 25-block
limbo. The document does disclose the lockup cost ("Lockup is anchor+25
blocks … at `B` = face," §4.5), so the griefing is not free; but the
*per-victim* "buys nothing" framing hides the volume dimension: a bond
above `V` would raise the capital floor on `N`-way attacks beyond the
single vault `V` the sender can deliver, i.e. it buys volume-griefing
deterrence even though it buys no extra per-victim compensation. The
correct statement is "buys nothing per-victim; buys volume-griefing
deterrence."

### F-8 — Bonded acceptance quietly reintroduces a capital- and identity-privileged class. **ARGUED (the document discloses the mechanism but not the consequence).**

§4.2 restricts bonding to *identified* senders and recipients ("the
recipient is physically or commercially present by construction") and
explicitly excludes anonymous senders ("Anonymous provisional delivery is
not bonded"). The bond is denominated at face value, so the sender must
lock `V` *on top of* the vault `V` they are already spending — a 2×
capital requirement (for 1.0 BTC notes, 2.0 BTC locked) — and the fraud
statement plus "chain-derived directories … can score" makes bonded
delivery contingent on a reputation/identity signal. Net effect, which
the document does not name: **instant provisional delivery is available
only to well-capitalised, identified, reputation-scored participants;
everyone else is fenced to the 6-block wait.** That is a two-tier
participation structure standing in tension with the non-custodial,
no-toll, permissionless rulings the design repeatedly invokes. The
document should label bonded acceptance as what it is — a permissioned,
capital-gated fast lane — rather than presenting it purely as "pricing a
single hop."

### F-9 — The bond depends on registry liveness; this is never analysed. **BROKEN (unaddressed interaction).**

The bond's settlement logic (should the recipient claim at +25?) requires
deciding whether the note orphaned, which requires the registry fork-choice
to be live and consultable. Under D2 (registry stall/death) the recipient
cannot decide orphanhood, so the bond degrades to a guessing game. The
target does not mention the D2 interaction of §4 at all, even though D2 is
the adjacent resolved drawback the same stack relies on.

---

## 4. Recompute the numbers (task 4)

### N-1 — Fee table. **PROVEN (arithmetic).**

All figures check out against the 170 vB anchor and 260 vB bond-overhead
baselines:

- Anchor 170 vB → 340 / 3,400 / 51,000 sats at 2 / 20 / 300 sat/vB. ✓
- 6 = 1 inclusion + 5 depth; 18 = 6 + 12 DA. ✓
- Bond overhead 260 vB → 520 / 5,200 / 78,000 sats; as a fraction of the
  1M-sat denomination → 0.052% / 0.52% / 7.8%. ✓ (The "~260 vB for ~2
  transactions" is a labelled estimate, slightly below two 154 vB P2TR
  baselines; not load-bearing.)
- §4.3 Nakamoto table: (0.1/0.9)^d at d=1,3,6 = 0.111 / 0.00137 / 1.88e-6;
  (0.3/0.7)^d = 0.429 / 0.0787 / 0.00626; expected-loss columns are
  exactly those times 1M sats. ✓
- Insurance floor 111,000 sats = 11.1% of face. ✓
- R3 floor 10×(797 + 70,500) = 712,970 ≈ 713,000 sats. ✓

### N-2 — The finality figures are not robust to a fee spike coinciding with mass acceleration. **ASSERTED (the "6 blocks typical" silently assumes 1-block inclusion).**

"6 blocks typical" = `T_incl = 1` + `T_depth = 5`. `T_incl = 1` assumes a
fee-adequate next-block anchor. The document's own fee table stops at
300 sat/vB, and the R3 floor (~713,000 sats) is calibrated to that ceiling.
Three things break together in a spike:

1. **The spike is precisely when everyone needs acceleration.** A mass
   event (mass exit, a market move driving point-of-sale volume, a griefing
   wave) makes every recipient self-anchor simultaneously. Under §3.1's
   "self-anchoring is the default provisional flow," this is the *normal*
   path, and it both spikes fees and destroys batch amortisation (each
   transfer is a batch-of-one at the full ~170 vB instead of ~3–53 vB
   amortised at batch 64–128). The D5 cost model (§5.1, "per-transfer share
   falls as batches fill") is predicated on batching that §3.1's default
   flow abandons — an internal tension the document does not resolve.
2. **Above 300 sat/vB the floor fails.** At 1000 sat/vB: anchor 170,000,
   exit 235,000, lifecycle ≈ 405,000 sats; 10× margin = 4.05M sats, which
   exceeds the 0.01 BTC (1M sats) smallest denomination. The "smallest
   denomination's full lifecycle clears the R3 floor unchanged" claim holds
   only at the modelled 300 sat/vB stress, not against a higher spike.
   The floor is a 300-sat/vB assumption wearing a parameter's clothes.
3. **"T_fee is 0 for a self-anchoring holder at every feerate" (§3.3) is
   misleading.** It correctly removes the *publisher's* stretched-timeout
   term, but the self-anchorer still pays the *prevailing* next-block fee,
   and under a spike that fee is the spiked fee, and underpayment extends
   `T_incl`. So "6 blocks typical" is conditioned on winning the fee
   auction, which is exactly what a spike can deny.

Verdict: the block arithmetic is PROVEN; the *latency* figures (6/18) are
ASSERTED against a fee-adequate inclusion assumption that the spike case
denies, and the fee figures themselves do not survive the spike they are
meant to price.

---

## 5. Residue statement completeness (task 5)

The residue table (§6) omits, at minimum:

- **F-2/F-3 (demotion cascade / loss after finality).** The biggest gap:
  the table's "0 at risk" cells do not reflect Thm 3's two demotion paths,
  and the late-bytes loss is deterministic, cheap, and unbounded in hops
  and time. This is not a "12-block latency term"; it is a face-value loss
  vector against final notes.
- **F-8 (timing correlation with the R2 privacy surface).** The R2 sibling
  construction (cohort buckets, `V-COHORT`) depends on batches-of-many for
  its timing cover; §3.1's "self-anchor by default" is a batch-of-one that
  leaks "exactly when one transfer happened" (drawbacks §4.2). The
  acceleration surface and the privacy surface are in direct tension, and
  the residue table lists neither. The sender-funded acceleration (§3.2:
  "signed fee-bump input set — sender's own UTXOs") and the §4.2 fraud
  statement (nullifier + receipt hash + bond outpoint under a sender key)
  both introduce *note↔holder* linkage outside the published batch, which
  ruling R2 (drawbacks §4) forbids adding; bonded/accelerated delivery is a
  privacy exception the residue table does not price.
- **F-denomination partitioning.** Bond overhead (§4.5) and acceleration
  fees are flat sats, so they fall hardest on the smallest denomination
  (7.8% of a 1M-sat note at stress, before a spike). The table's per-mode
  "at risk" is face-denominated but does not show who can *afford* the
  fence's mitigations, which is where a capital-privilege (F-8) hides.
- **F-griefing via forced acceleration.** An adversary can force any
  victim's receipts to incur the full 12-block DA wait by anchoring a
  suppressed rival candidate (or a squatter invalid batch) before each of
  the victim's batches — cost one anchor fee (~340 sats) per inflicted
  12-block delay (SPEC §1.5.5, §1.5.4). The residue table presents the
  12-block term as a *one-time* worst case for a genuine race; it is in
  fact a **cheap, repeatable griefing vector** against a chosen victim.
  The "irreducible" claim is about the term's existence, not its
  triggerability.

---

## 6. Interaction check: the four exit inputs and quorum death (task 6)

### I-1 — 0 of 4 exit inputs touched. **ARGUED/PROVEN for the vault-named holder.**

Thm 4's input enumeration is correct and consistent with SPEC §4.3 and
FE §9.6: the exit consumes the vault outpoint, the script, the holder's
key, and the nullifier. The fence adds a parser predicate over batch data;
acceleration adds anchor transactions; the bond adds a Taproot output
under fresh keys. None appears in a vault script (SPEC U2), and the bond's
worst case moves only the sender's own `B`. The exit's cost and timelock
(~235 vB, `CLTV_T`) are unchanged. For the *vault-named holder* this is
PROVEN.

### I-2 — The fence does delay the in-layer recipient's path to the exit. **ARGUED (not covered by Thm 4).**

Thm 4's scope is the vault-named holder. An in-layer recipient is in
`ROTATION-PENDING` (vault names a predecessor; FE R-A3) and only reaches
the holder-only leaf-B exit *after rotation*. Rotation is kind-0
rotation-as-transfer — an in-layer spend of the recipient's note (SPEC
§1.3.4). Under V-FINAL-SPEND that spend is gated on the note being
FINAL-IN-LAYER, i.e. the recipient's rotation-as-transfer now waits the
6-block finality window before it can even be attempted. So the fence
**widens the ROTATION-PENDING window by up to 6 blocks**, during which the
recipient has no unilateral exit. This is not "0 exit inputs touched" — it
is a *delay* on one input's path (the holder key + nullifier becoming
live for this holder), which Thm 4's wording ("cannot delay, condition, or
forfeit the holder-only exit") overclaims when read beyond the
vault-named-holder case it actually proves.

### I-3 — Quorum death is not worsened in the fatal case, but is not helped either. **ARGUED.**

With the quorum dead, rotation (leaf A, 2-of-3) is unavailable regardless
of the fence, so an in-layer recipient is already stuck in ROTATION-PENDING
with no unilateral exit — the pre-existing R-A3 disclosure. The fence does
not create that, and does not worsen it beyond the I-2 delay. The
construction adds no new dependency that would stop the vault-named
holder's exit under quorum death. Net: the guaranteed exit under quorum
death is preserved *for the vault-named holder only*, exactly the scope the
document claims; the fence's contribution to the ROTATION-PENDING residue
is a real but small delay that the residue table does not list.

### I-4 — Registry dependency not supported by the drawback resolutions. **BROKEN (bond under D2, F-9).**

D2 (registry death) and D5 (cost) are RESOLVED in PR #438 on the strength
of "no acceptance input names a publisher" and "no treasury / no
fee-solvency condition." The round-2 bond (§4) quietly reintroduces a
registry-*liveness* dependency for its own settlement: the recipient's
decision to claim at +25 (and the sender's defence against a false claim)
presupposes the fork-choice can decide orphanhood. The registry's own D2
resolution does not extend to this; the bond is a new component whose D2
behaviour is unspecified. The document must state that bonded acceptance
is a registry-liveness-dependent service, or specify how orphanhood is
decided when the registry is dead.

---

## 7. Verdict table (per claim)

| # | Claim (target) | Verdict | One-line basis |
|---|---|---|---|
| V-FINAL-SPEND, cascade length 0 (Thm 1) | System-wide | **BROKEN** | Imports parser-local DA predicate into validity → forks parsers (F-1); proof holds only per-parser |
| Thm 1 (given a fixed parser view) | Per-parser | **ARGUED** | Induction correct if validity were objective; it is not (F-1) |
| Thm 2, loss single-hop and named | General | **BROKEN** | Demotion cascade orphans arbitrary descendants of a final note (F-2) |
| Thm 3, demotion paths for final notes | — | **PROVEN** | Correctly names reorg >6 and late-bytes; but the target fails to price their *loss* (F-3) |
| Thm 4, exit inputs touched = 0 of 4 | Vault-named holder | **PROVEN** | Enumeration matches SPEC §4.3 / FE §9.6 |
| Thm 4, "cannot delay … the holder-only exit" | Read broadly | **BROKEN** | Fence adds up to 6 blocks to rotation-as-transfer → widens ROTATION-PENDING (I-2) |
| 6 blocks typical / 18 worst case | — | **ASSERTED** | Arithmetic correct (N-1) but assumes fee-adequate 1-block inclusion; fails in a spike (N-2) |
| Fee table 340/3,400/51,000 | — | **PROVEN** | Arithmetic on 170 vB is exact (N-1) |
| Bond = face sufficient | Unconditional | **BROKEN** | Compensation only; not script-enforced, race window, tails uncovered (F-6) |
| Bond = face neutralises sender incentive | Under enforceability | **ARGUED** | Ledger arithmetic reduces cheat to honest outcome (F-6) |
| Bond above V buys nothing | — | **Overstated** | Per-victim true; ignores volume-griefing deterrence (F-7) |
| Residual "0 sats at risk fenced" | — | **BROKEN** | Contradicted by Thm 3's loss-bearing demotions (F-3) |
| 6 blocks + 12 blocks irreducible | — | **ARGUED** | True as latency at stated posture; "irreducible" overstates a parameter choice (F-4); DA term is also a griefing vector (F-griefing) |
| Fixed constraints kept (R3 ~713k, R4 hash tier) | — | **PROVEN** | R3 floor arithmetic and R4 sequencing unchanged |
| Test vectors T18–T20 added | — | **ASSERTED** | Vectors are named conformance burdens; no implementation, so "added" = specified, not built |

## 8. What the construction gets right (for the record)

Not a verdict, but the audit should not read as uniformly negative:

- The fence is a genuinely novel move — turning round 1's bypassable wallet
  rule into a *parser validity* rule — and, *if the DA predicate is moved
  out of validity into finality* (F-1), it does eliminate the provisional
  on-spend cascade.
- The accelerated-inclusion ladder (self-anchor + RBF + CPFP + pre-funded
  bump set) is correctly priced and its variance-removal framing ("modest
  in blocks, total in variance") is honest.
- Bond = face is a *correct* compensation construction by ledger
  arithmetic, and the document is unusually candid that the slash is not
  script-enforced — the weakness is in the *enforceability* conditions and
  the capital/identity privilege, not in the arithmetic.
- The residue section's instinct (name the exact assumption whose removal
  each term requires) is the right discipline, and it is only let down by
  the "0 at risk" headline and the "irreducible" wording.

## References

Target: `SCENARIO-A-R1-PROVISIONAL-ROUND2.md` (`9380792061`). Cited:
`SCENARIO-A-DRAWBACKS.md` (`7f0d5680bf`) §1, §2.2, §3.2–3.3, §4, §5,
§6, §7; `REGISTRY-SPEC.md` (`6bbfe9b4a9`) §0.3–§0.4, §1.2.1, §1.3.3,
§1.5 (esp. §1.5.3–§1.5.5), §2.1–§2.6, §3.3, §4.3, §5.4–§5.5, §6,
§7.5, §8; `ORDERING-CHALLENGE.md` (`00ac186b3b`) §1 lemma, §3.4, §5.3;
`SCENARIO-A-R2-PRIVACY-ROUND2.md` (`dbbf6c2660`) §2–§4;
`FORCE-EXIT.md` (`743754a0ba`) §9.3, §9.6–§9.7, §11.1, §11.3;
live `FEES.md` (154 vB P2TR baseline). Bitcoin: BIP-65/125/340–342;
Nakamoto catch-up bound. Public sources and this repo only.

---

*Challenge report — analysis only. No code ships, nothing posted to
GitHub, no verdict rendered. Feeds Muse's second verdict on R1.*
