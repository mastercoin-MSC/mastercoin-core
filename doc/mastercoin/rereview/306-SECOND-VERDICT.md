# Second verdict — adversarial review of the #306 challenge evaluations

- **Reviewer lineage:** DeepSeek pilot lane (`deepseek-opencode`, `deepseek-v4-pro`).
  Independent of the Muse seat that authored both challenge evaluations and the
  downstream `REGISTRY-SPEC.md`; not the design author (PR #383) and not the build
  author (PR #416). This is the "different lineage" verdict the repository's
  two-verdict posture requires for consensus-adjacent claims.
- **Job:** `20261218-0035-deepseek-306-second-verdict`.
- **Objects under review (both authored and self-checked by the Muse seat):**
  - `doc/mastercoin/design/QUORUM-CHALLENGE.md` (draft PR #419, branch
    `muse/20261217-306-quorum-challenge`, HEAD `b060c007b7`) — verdict MIXED.
  - `doc/mastercoin/design/ORDERING-CHALLENGE.md` (draft PR #421, branch
    `muse/20261217-306-ordering-challenge`, HEAD `00ac186b3b`) — verdict
    NON-CUSTODIAL.
- **Base held fixed for citation:** `FORCE-EXIT.md` on
  `design/306-force-exit-complete` @ `743754a0ba` (the round-2 HEAD both
  challenges name), 1,256 lines. `§`-citations are to `FORCE-EXIT.md` unless a
  file is named; `QUORUM §x` and `ORDERING §x` name the evaluation sections.
- **Method:** adversarial read, trying to refute rather than agree, in four
  passes: (1) inventory completeness + replacement-object check against the
  design text; (2) attack the non-custodial ordering construction (OC); (3) hold
  both evaluations against the anonymity constraint (bar item 7); (4) assumption
  sensitivity in the style of each document's §5.3. Supporting documents
  (`PRIVACY-FOUNDATION.md`, `SHIELDED-CONSENSUS-POOL.md`, `POC-MEASUREMENTS.md`,
  `FEES.md`, `BITVM-BRIDGE.md`, `PRIVACY-HARDENING-AUDIT.md`) read from
  `origin/main`. Analysis only — no code, no branch, no PR, no GitHub post.
- **Cross-checking note:** I read `REGISTRY-SPEC.md` /
  `SCENARIO-A-DRAWBACKS.md` (Muse, `muse/20261218-306-registry-spec`,
  `muse/20261218-0040-306-scenario-a-drawbacks`) and the independent
  `FORCE-EXIT-416-AUDIT.md` (DeepSeek, `deepseek/416-force-exit-audit-20261218`)
  as *corroborating artefacts*, not as inputs to my own verdict. Where the later
  Muse registry work admits a gap, I cite it only as evidence that the gap is
  real and was only closed downstream.

## Commands run

| Command | Output summary |
|---|---|
| `git show origin/design/306-force-exit-complete:doc/mastercoin/design/FORCE-EXIT.md` | 1,256 lines; matches the HEAD both challenges cite |
| `git show origin/muse/20261217-306-quorum-challenge:doc/mastercoin/design/QUORUM-CHALLENGE.md` | 868 lines |
| `git show origin/muse/20261217-306-ordering-challenge:doc/mastercoin/design/ORDERING-CHALLENGE.md` | 894 lines |
| `git grep -i "dual-nullifier\|InputProofV2::Linear\|canonical nullifier" origin/main -- doc/mastercoin/PRIVACY-HARDENING-AUDIT.md` | P4-F3/P4-F7: dual-nullifier double-spend via `InputProofV2` kind switching; retired to single canonical nullifier `J = sk⁻¹·U` |
| `git show origin/main:doc/mastercoin/rereview/FORCE-EXIT-416-AUDIT.md` | sibling-lineage audit of PR #416: F1 (nullifier unbound to note), F2 (one note → many vaults) |
| `git show origin/muse/20261218-306-registry-spec:.../SCENARIO-A-DRAWBACKS.md` + `REGISTRY-SPEC.md` | downstream Muse docs admitting the hash-tier "post-finality tail" and DA_WAIT_BLOCKS demotion |
| HTTPS read of issue #306 + comments (`api.github.com/.../issues/306`) | confirms the five-bar statement and the maintainer direction; no "bulletproof-bar" list is in the issue — the item-7 wording in the job matches Ruling 3 in `REGISTRY-SPEC.md` §0.2/§5 |

---

## Verdicts

| Evaluation | Reviewed verdict | My verdict |
|---|---|---|
| `QUORUM-CHALLENGE.md` | MIXED (signature quorum inherited; one ordering function load-bearing) | **CONCUR-WITH-FINDINGS** |
| `ORDERING-CHALLENGE.md` | NON-CUSTODIAL (ordering performable by anyone, verifiable by everyone) | **CONCUR-WITH-FINDINGS** (one finding, F-O1, is close to a named break and flips the hash-tier safety sub-claim) |

Neither document contains an error that overturns its headline verdict. But
both carry claims stronger than their exhibited constructions support, in
specific, citable places. The findings below are ordered by severity.

---

## Task 1 — Quorum inventory completeness and replacement-object soundness

**Inventory completeness: no quorum function in `FORCE-EXIT.md` is missing from
Q1–Q10.** I re-enumerated every operator/federation duty in §1–§12 (co-signing,
admission/refusal, peg-in attestation, checkpoint signing + anchoring, note-list
and nullifier-set custody, sequencing, ZK-solvency verification, resumption
import + fresh-epoch anchoring, batching, honest-minority data source, and the
Track B watcher role) and each maps onto one of Q1–Q10. The two candidates I
checked hardest as "missed" are not misses: the Track B watcher role is
explicitly listed in Q10 ("watcher by role"), and the claim layer's D1
checkpoint-authentication dependency is subsumed by Q6 (§10.4's analysis of
checkpoint authenticity is QUORUM §3.4's own argument). The paragraph QUORUM §2
appends listing what is *not* a quorum function (unilateral exit, the pair rule,
fee adequacy, attestation receipts) is also accurate against the design text.

**Replacement-object soundness: one exhibit overstates its coverage.**

### F-Q1 (Medium) — Q2b's commitment-in-vault replaces only the vault→note direction; the note→vault direction and the (vault, commitment, nullifier) triple are left unbound

`QUORUM §2` defines Q2b as "binding (note commitment **↔** one vault outpoint)";
`QUORUM §3.2` exhibits `T(C, P_H)` and concludes "Q2b as assignment-to-backing:
**inherited, replaced by the Taproot commitment**". The exhibit is correct only
half-way. The Taproot output-key binding proves *one vault cannot be shown as
two different notes* `C ≠ C'` (vault→note uniqueness — the direction §9.6 names:
"the anchored root commits to one binding per vault"). It does **not** prove
*one note cannot be shown as two vaults* (note→vault uniqueness). QUORUM §3.2
addresses the reverse direction only as "an attacker who funds *two* vaults
committing the same `C` … can exit each once — over-funding with their own
money, not inflation."

Two things are wrong with resting the case there:

1. **"Over-funding, not inflation" answers the wrong question.** Inflation (a
   note backed by nothing) is only one of the two uniqueness failure modes; the
   other is *double-assignment / double-sale* — one note `C` (one spend secret,
   one nullifier) bound to two vaults and handed to two recipients, each of whom
   pays and believes they hold the unique note. Under NQ's rotation-only base
   QUORUM §3.0 defuses this by excluding off-chain bearer circulation; but the
   ordering layer's whole purpose (QUORUM §3.5, ORDERING §1) is off-chain
   circulation, where the same `C` *can* be circulated, and there the
   note→vault direction is live. The sibling-lineage `FORCE-EXIT-416-AUDIT.md`
   finds exactly this in the build ("BindingRegistry keys on the vault only …
   one note → many vaults", F2), which confirms the gap is not an artifact of my
   reading.
2. **The (vault, `C`, nullifier) triple is never bound.** The exit publishes the
   pair `(vault, nullifier)` (§9.5), and `T(C, P_H)` binds `C` to the vault, but
   nothing in NQ binds the *published nullifier* to `C` — a property the quorum
   provided only implicitly via its nullifier-set bookkeeping (Q7), which NQ
   deletes. A holder who exits publishing a foreign/wrong nullifier (and the
   416-audit F1 shows the build does not even derive the nullifier from the
   note) leaves the note's true nullifier unspent, so "exit then re-present in a
   resumed pool" (§9.5's first double-claim direction) is not defeated by the
   import rule that §9.5 relies on. QUORUM §3.4/Q9 asserts the pair rule "keeps
   its meaning" without flagging that meaning depends on an unstated assumption:
   the holder publishes the *correct* nullifier.

**Effect on the verdict:** MIXED stands (Q2b's *vault→note* half is genuinely
inherited), but the INHERITED wording in §5.1 row Q2b overstates coverage. The
note→vault direction and the nullifier↔note binding are residue that belongs in
§5.2's "surviving surface" — i.e. they are *part of* the ordering/admission
function, not deleted by the Taproot commitment.

### F-Q2 (Low) — Q6's "parser-derived root" is conditional on an unspecified vault-enumeration rule, yet the verdict marks it INHERITED unconditionally

`QUORUM §3.4` exhibits the state root as *derivable* "from public chain data
under a fixed derivation". §4.1 item 2 admits this needs "either a public vault
marker … or accepting that off-chain shielded transfers … sample rings from a
recipient-local or registry-served set", and §6 item 3 commissions "the
parser-derived root's fixed derivation" as open spec work. The derivation is
therefore not an exhibited object; it is an open item the verdict's INHERITED
cell records as achieved. Minor, because QUORUM does flag it — but the §5.1
table should read "INHERITED conditional on the fixed-derivation item" rather
than "INHERITED".

### F-Q3 (Low) — §5.3's assumption-sensitivity list omits A-PROOF canonical-nullifier and A-DENOM (see Task 4)

See F-S1/F-S2. The omission matters because the entire INHERITED half (§3.2
Q2b, §3.4 Q6/Q8) and the §3.5 proof are relative to A-PROOF's single canonical
nullifier and A-DENOM's fixed denominations, and neither appears in §5.3's
"what kills each half".

---

## Task 2 — Attacks on the NON-CUSTODIAL ordering construction (OC)

The core reduction — Bitcoin block order + full replay turns the orderer into a
labourer whose signature appears nowhere in the acceptance predicate — is sound
at the full on-chain tier. Two of OC's own safety claims do not survive at the
hash tier, which ORDERING presents as "default in the cost table" and
"safety-holding".

### F-O1 (High; closest to a named break) — At the hash tier the fork-choice is not a function of the anchor set, so "equivocation mechanically resolved" and "safety holds at both tiers" are false

`ORDERING §3.1` states the governing successor is "the earliest confirmed" and
that "block order is a public total order every parser recomputes identically";
§5.1 marks O5 "NON-CUSTODIAL … resolved, not merely detected" and O4
"NON-CUSTODIAL for safety at both tiers". Clause (i)–(iii) makes acceptance
depend on *replaying* the batch — and replay needs the batch bytes, which at the
hash tier live off-chain ("served by the assembler and any mirror", §3).

Constructed divergence: publisher anchors batch `B1` at height `h` and a
conflicting batch `B2` at `h+1`, both valid successors of `prev_root`,
disagreeing on the same nullifier `J`. Verifier `V1` holds `B1`'s bytes and
replays it → `B1` governs. Verifier `V2` is denied `B1`'s bytes but holds `B2` →
`V2` cannot evaluate `B1`, treats it as unverifiable, and — under §3.1's
"replay in confirmation order until the first valid one" — accepts `B2` as
governing. Two honest parsers, identical anchor set, different governing state.
The divergence is not liveness: §1 defines the safety trust as including "make
one note's value finally acceptable twice", and here the publisher/mirror that
withholds `B1` and floats `B2` gets a *conflicting* spend of `J` accepted as
final by `V2`, then releases `B1` later. That is equivocation-by-withholding, a
safety failure the §2 O4 analysis misclassifies as "withholding … liveness
only" (its "lost by every holder" framing covers total loss, not selective
withholding to push a conflicting batch).

Corroboration that the gap is real, and was only closed downstream: the later
Muse registry work adds exactly the missing rule — `DA_WAIT_BLOCKS` = 12 and a
demotion path for "late-arriving batch bytes", explicitly labelled "a real
post-finality tail unique to the hash tier" (`SCENARIO-A-DRAWBACKS.md` §1.2/§1.4;
`REGISTRY-SPEC.md` §1.5.4), with the full tier named as the only fix. That
mechanism does not exist in `ORDERING-CHALLENGE.md`, so OC-as-exhibited delivers
mechanical equivocation resolution **only at the full tier**, and
"safety holds at both tiers" is false as written.

**Named break (for the record):** the O4/O5 sub-verdicts should read
"NON-CUSTODIAL for safety at the full tier; at the hash tier equivocation
resolution requires a DA-wait/demotion rule that OC does not exhibit." This does
not overturn the headline "trust in an orderer is not forced" (the full tier
proves the direction), but it does overturn the hash-tier safety claim the
document makes.

### F-O2 (Medium) — "Bounded work … set by how many anchor fees attackers burn" is false; a single anchor commits to an unbounded off-chain batch

`ORDERING §3.1`: "verifiers need only fully replay successors in confirmation
order until the first valid one — bounded work per epoch, with the bound set by
how many anchor fees attackers burn." The anchor carries only
`batch_hash = SHA256(B_e)`; the batch bytes are off-chain and their size is not
bounded by the anchor. An attacker spends one ~154 vB anchor to commit to a
batch containing an arbitrarily large number of Triptych/Bulletproof proofs
(§3.3 prices one M2 verify at 52.6–124.1 ms), forcing every verifier to fetch
and replay it before discovering it invalid (or, worse, accept a valid-but-huge
batch). §3.3 itself concedes the surface — "the budget parameter itself is spec
work … this evaluation does not set it" — which contradicts §3.1's "bounded by
anchor fees" claim. The DoS is liveness (verifiers fall behind → they cannot
determine the governing successor → a de facto availability trust), so it is
not a double-spend, but it falsifies a specific claim the document makes about
its own bound.

### F-O3 (Medium) — OC's acceptance predicate verifies shielded validity but not backing/binding, so "verified by everyone" does not extend to admission

OC clauses (i)–(iii) replay Triptych/Bulletproof validity and nullifier
freshness; they never check that an admitted output note is backed by a vault or
correctly bound (`commitment ↔ vault`). The decomposition §2 splits the residue
into O1–O5, none of which is *issuance/admission*, so the QUORUM Q2b binding
enters OC only as the prerequisite QUORUM §5.2 "unbundling" — and F-Q1 shows
that binding is itself one-directional and leaves the note→vault and
nullifier↔note links open. Consequence: in the off-chain-circulation mode OC
exists to order (Scenario A, final-without-rotation), a malicious assembler —
the A-THREAT pair or anyone — can order into the governing state a note backed
by nothing (mis-issuance A9) or the same commitment bound to two vaults, and
clause (ii) accepts it. The wallet-side T4 defence §9.6 names is "new work"
(§12 item 4) and, for off-chain-created notes, inapplicable (a transferred note
has no vault until rotation). ORDERING §2 is honest that "ordering is not
revocation" and that "backing safety … comes from rotation", but it does not
state that *admission* (not just revocation) is outside the NON-CUSTODIAL
verdict, and the §5.2 "changing every R1/R2 performer … changes no safety
property" claim is therefore narrower than it reads.

### F-O4 (Medium) — The recourse ladder's rung 4 assumes the vault-named holder; the off-chain transferee it is being specified for is stranded by a non-rotating sender

`ORDERING §4`'s ladder ends at "Exit by §9.3 path 2 — the rung that needs no
orderer at all, proved next", and the §4 proof shows path 2 needs "the vault
outpoint, the script, the holder's key, and the nullifier". Caveat (ii) then
notes the intra-epoch transferee "holds decrementing pre-signed cooperative
exits …, not a path-2 leaf naming their key". What the ladder does not say:
for the off-chain transferee that OC/Scenario A makes first-class, **there is no
rung 4**. Their note is final-in-layer (its nullifier spent) but backed by a
vault the *sender* still holds unrotated; if the sender collects the payment and
never rotates, the transferee's funds are stranded — no path-2 exit (they are
not the vault-named holder), no nullifier they control to spend onward (the
sender's vault is the backing), and no orderer involved at all. This is the
R-A3 exposure ORDERING §2 acknowledges in the abstract, but the §4 ladder
presents path-2 exit as a universal floor when it is exactly the one rung
unavailable to the holder class the construction is for. The later registry work
confirms it in as many words ("The note stays final in-layer but its backing is
gone … closed per note only by rotation", `SCENARIO-A-DRAWBACKS.md` §1.2).

---

## Task 3 — The anonymity constraint (bar item 7: batched, denomination-uniform publication, no added linkability)

Held against each evaluation's *exhibited* constructions.

### F-A1 (Medium, ORDERING) — OC as exhibited satisfies none of the three conjuncts; the full tier categorically violates the third, yet §6 item 2 frames the tier choice as "price, not architecture"

OC's batch is "an ordered list of M2 shielded transfers" with no
denomination-uniformity rule, no cardinality/`BUCKETS` policy, no churn, and the
batch-of-one fallback (which §4 makes a first-class holder recourse) leaks exact
transfer timing/count — the C1–C6 composition rules are exactly what the later
`REGISTRY-SPEC.md` §5 had to add, and none is in `ORDERING-CHALLENGE.md`. The
§3.2 privacy note discloses the *timing/count* leak honestly but does not
establish the *batched* or *denomination-uniform* conjuncts at all. And §3.4's
full tier ("every proof public forever") is a categorical violation of "no
added linkability" — it publishes the entire transfer graph permanently — which
§6 item 2 then describes as "price, not architecture". If bar item 7 is a hard
constraint, the full tier is disallowed and the tier choice is architectural,
not a price dial; the document should say so.

### F-A2 (Low, ORDERING) — Publisher funding-key reuse links epochs to a holder pseudonym in the batch-of-one case, unaddressed

R1 pays "one anchor fee per epoch" from the assembler's own funds. Reusing the
funding key links epochs to a publisher; when a *holder* self-anchors a
batch-of-one (the §4 rung-2 recourse), that publisher pseudonym is a holder
pseudonym linked to "exactly one transfer happened here". §3.2's privacy note
covers "when and how many" but not the funding-key↔holder link
(`REGISTRY-SPEC.md` §5.6 later flags this under "publisher anchor-funding
reuse"). Not a break, but a term the evaluation's privacy accounting omits.

### F-A3 (Low, QUORUM) — NQ fails the "batched" conjunct by default, and the evaluation never states it against the bar

`QUORUM §4.3` item 3 is explicit that in NQ "a lone depositor's funding
transaction *is* the one-to-one link unless depositors joint-fund" and that
batching "becomes a market/coordination problem with the unbatched fallback
always available at a privacy (not safety) cost". That is an honest cost, and
QUORUM does not claim NQ is anonymous — the opposite (§4.1: rotation gives
"candidate-set upper bound for that hop is 1"). So no false claim; the only
finding is presentational: the evaluation never says, in bar-item-7 language,
that NQ's *publication* is not batched or denomination-uniform by construction,
which is the exact conjunct the downstream registry was asked to enforce. For
completeness of the two-verdict record I note it here rather than count it a
defect.

---

## Task 4 — Assumption sensitivity beyond each document's §5.3

### F-S1 (Medium, both) — A-PROOF canonical-nullifier is load-bearing and unlisted

Everything both verdicts rest on — QUORUM §3.5's "no double-spend without a
common ordering" and ORDERING OC clause (ii) "every input nullifier is absent
from the spent set" — reduces to the assumption that each note has exactly one
canonical nullifier that is a deterministic function of its secret. That
assumption is not in either §1 list and not in either §5.3. It is not
hypothetical: this repository's own audit found and closed a
**dual-nullifier double-spend** (`PRIVACY-HARDENING-AUDIT.md` P4-F3/P4-F7 —
`InputProofV2::Linear` accepted alongside Triptych, two nullifier formulas for
one note). Relaxing A-PROOF to any stack that admits a second nullifier formula
flips QUORUM's Q7 from "ordering is load-bearing" to "not even an ordering can
exclude the double-spend" and breaks OC's clause (ii). §5.3 should name
"canonical single nullifier per note" as a killing assumption.

### F-S2 (Low, QUORUM) — A-DENOM is load-bearing for the Q2a/Q8 replacements and unlisted in §5.3

QUORUM §3.2's parser rule "value exactly `D`" and §3.4's solvency identity
"sum over unspent denomination-`D` vaults" both assume fixed denominations.
Relaxing A-DENOM (variable-amount vaults) breaks both replacements and the
"denomination-uniform" anonymity framing, yet §5.3 does not name it.

### F-S3 (Low, ORDERING) — §5.3 omits the two assumptions F-O1/F-O2 show are load-bearing

§5.3 names "replay can be made canonical" and "a carrier exists", but not (a)
"batch bytes for the earliest-anchored candidate are available to every
verifier" (whose failure is F-O1's equivocation-by-withholding), nor (b)
"per-batch replay work is bounded by the anchor fee" (whose failure is F-O2's
unbounded-batch DoS). Both are stated as achievements in §3.1/§3.4 when they
are assumptions, and both belong in the sensitivity list.

---

## Consolidated findings

| ID | Severity | Target doc + section | Finding |
|---|---|---|---|
| F-O1 | High | ORDERING §3.1/§3.4/§5.1 (O4, O5) | Fork-choice is availability-dependent at the hash tier; equivocation-by-withholding breaks mechanical resolution and "safety at both tiers"; two honest parsers diverge on the same anchors. Full-tier-only unless a DA-wait/demotion rule (absent here) is added. |
| F-O2 | Medium | ORDERING §3.1 (vs §3.3) | "Work bounded by anchor fees" is false — an anchor commits to an unbounded off-chain batch; DoS surface; no verification budget set. |
| F-O3 | Medium | ORDERING §2/§5.2 + QUORUM §3.2 | OC verifies proof validity, not backing/binding; admission (Q2b) is outside O1–O5, so "verified by everyone / no safety property changes" does not extend to mis-issuance of unbacked notes. |
| F-O4 | Medium | ORDERING §4 + §2 | Recourse rung 4 (path-2 exit) assumes the vault-named holder; the off-chain transferee has no rung 4 and is stranded by a non-rotating sender. |
| F-A1 | Medium | ORDERING §3/§6 item 2 | OC satisfies no bar-item-7 conjunct; full tier violates "no added linkability"; tier choice mislabeled "price, not architecture". |
| F-Q1 | Medium | QUORUM §3.2/§5.1 (Q2b) | Commitment-in-vault binds vault→note only; note→vault and (vault, `C`, nullifier) triple unbound; "over-funding, not inflation" answers inflation, not double-sale. |
| F-S1 | Medium | QUORUM §1/§5.3 + ORDERING §1/§5.3 | A-PROOF canonical-nullifier is a killing assumption, unlisted; repo's own P4-F3/F7 shows its fragility. |
| F-A2 | Low | ORDERING §3.2/§4 | Publisher funding-key reuse links epoch→holder in batch-of-one self-anchor; unaddressed. |
| F-Q2 | Low | QUORUM §3.4/§5.1 (Q6) | "Parser-derived root" marked INHERITED while its fixed derivation + vault enumeration is open spec work. |
| F-Q3 | Low | QUORUM §5.3 | §5.3 omits A-PROOF and A-DENOM sensitivity (F-S1/F-S2). |
| F-S2 | Low | QUORUM §1/§5.3 | A-DENOM is load-bearing for Q2a/Q8; unlisted in §5.3. |
| F-A3 | Low | QUORUM §4.1/§4.3 | NQ is not batched/denomination-uniform by default; disclosed as cost but never stated in bar-item-7 terms. |
| F-S3 | Low | ORDERING §5.3 | §5.3 omits the availability and bounded-replay assumptions F-O1/F-O2 expose. |

---

## Bottom line

Both challenge evaluations get their headline right and are otherwise
disciplined: the quorum inventory is complete, the §3.5 impossibility proof is
sound, and the labour-vs-authority reduction is the correct shape for
non-custodial ordering. The findings are about *coverage and precision*, not
direction:

- `QUORUM-CHALLENGE.md` **MIXED** is **CONCUR-WITH-FINDINGS** — the signature
  quorum is inherited and exactly one ordering function is load-bearing; but
  Q2b's INHERITED verdict overstates a one-directional hash binding (F-Q1), and
  the §5.3 sensitivity list is missing A-PROOF and A-DENOM (F-Q3/F-S1/F-S2).
- `ORDERING-CHALLENGE.md` **NON-CUSTODIAL** is **CONCUR-WITH-FINDINGS** — trust
  in an orderer is not forced, but the construction *as exhibited* delivers
  mechanical equivocation resolution and "safety at both tiers" only at the
  full tier (F-O1, the closest thing to a named break), the "bounded by anchor
  fees" claim is false (F-O2), and the admission/binding and anonymity
  constraints are not carried (F-O3/F-A1). None of these overturns the verdict;
  each narrows what it may claim until the downstream spec items (DA-wait/demotion,
  verification budget, canonical-nullifier dependency, batch-composition rules)
  are actually specified and independently reviewed.

*Analysis only — no code, no branch, no PR, no GitHub post. Findings are
intended to be re-derived from the cited sections before any of them counts.*

---

## Cost

| Field | Value |
|---|---|
| Model | `deepseek/deepseek-v4-pro` (`deepseek-v4-pro`) |
| Duration | ~1.0 h wall-clock |
| Tokens in (prompt + tool results) | ~120,000 (estimate; ~180 KB of design text read) |
| Tokens out (completion) | ~6,500 (estimate) |
| Cost | ~$0.55 (estimate at nominal v4-pro rates; runner accounting is authoritative) |
