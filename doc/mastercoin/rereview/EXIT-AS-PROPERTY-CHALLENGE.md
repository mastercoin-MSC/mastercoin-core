# Adversarial challenge: EXIT-AS-PROPERTY.md (#306 exit-as-property design, PR #463)

- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode` / `deepseek-v4-pro`).
  Independent adversarial pass over the design review, not the design's author
  and not the author of any cited draft PR. This is a **design audit, not a
  verdict** — it feeds Muse's verdict work on the design; nothing here is a
  ruling.
- **Challenged object:** `doc/mastercoin/design/EXIT-AS-PROPERTY.md` at PR #463
  head `15d839deeca5c87dc10477d2e22bbd2fc4f319e9` ("docs(306): exit as a
  property — simplification review of the force-exit construction"), base
  `main`. Single file, 882 lines.
- **Inputs read (in full):** `EXIT-AS-PROPERTY.md` (882 lines);
  `doc/mastercoin/design/FORCE-EXIT.md` (draft PR #383, `design/306-force-exit-complete`,
  1256 lines); `doc/mastercoin/design/SCENARIO-A-DRAWBACKS.md` (draft PR #438,
  `muse/20261218-0040-306-scenario-a-drawbacks`, 976 lines);
  `rust/crates/mastercoin-shielded/src/force_exit.rs` at the cited PR #416 head
  `79ecbb2cd00c824c5d32e2f96f46036bc985742e` (1284 lines) and at the audited
  build head `be30321997`;
  `doc/mastercoin/rereview/FORCE-EXIT-416-AUDIT.md` (the in-repo independent
  audit of PR #416, `deepseek/416-force-exit-audit-20261218`, 381 lines);
  `test/functional/omni_forceexit_drill.py` (the #306 death drill on `main`).
- **Method:** static adversarial read, held against the six task items and the
  two commissioned questions (does the guaranteed exit survive quorum death;
  does any step reintroduce custody or a trusted operator). Code line citations
  were re-derived mechanically against the cited commits. No build, no test
  run, no GitHub access, no credentials.
- **Grading vocabulary (per task):** each challenged claim is graded
  **PROVEN** (established from the cited sources), **ARGUED** (reasonable and
  partially supported but not established), or **ASSERTED** (rests on an
  unstated premise or on evidence that does not support it). Where a claim is
  defeated, it is marked **BROKEN** with the counterexample named.

---

## Commands run

| Command | Output summary |
|---|---|
| `git show --stat 15d839deeca5c87dc10477d2e22bbd2fc4f319e9` | one file: `doc/mastercoin/design/EXIT-AS-PROPERTY.md` (+882) |
| `git show 15d839dee...:doc/mastercoin/design/EXIT-AS-PROPERTY.md` | 882 lines read in full |
| `git show origin/design/306-force-exit-complete:doc/mastercoin/design/FORCE-EXIT.md` | 1256 lines |
| `git show origin/muse/20261218-0040-306-scenario-a-drawbacks:doc/mastercoin/design/SCENARIO-A-DRAWBACKS.md` | 976 lines |
| `git show 79ecbb2cd00c...:rust/crates/mastercoin-shielded/src/force_exit.rs` + `Select-String` on `DENOMINATIONS_SATS`, `CLTV_*`, `FEE_OVERPROVISION_PERCENTILE`, `CPFP_ANCHOR_SATS`, `VaultDescriptor`, `ExitPackage`, `CltvScheduleExhausted`, `NonExpressibleRemainder` | line numbers at head `79ecbb2` match the census: `:58` (denoms), `:59-61` (CLTV), `:62-63` (fee/anchor), `:398` (`ExitPackage`), `:495`+ (decomposition / `NonExpressibleRemainder`) |
| `git show c0e48fd54e:test/functional/omni_forceexit_drill.py` | drill exists on `main`; exercises funding + holder-only CLTV exit; **no rotation/supersession step present** (corroborates the "supersession never exercised live" gap) |
| `git grep` for the tier-(c) QA finding labels | the "Q1/F3, F4–F6" verdict is **not in the repo**; the in-repo audit uses F1–F7 numbering (see Task 6) |

---

## Executive summary

The design review's **mechanism-level simplification is largely sound**: a
one-key `<holder_pubkey> OP_CHECKSIG` vault genuinely removes the operator
path, the timelock, the preimage, and the package from the *exit*, and the
§1.8 "transfer without vault movement is impossible on stock Script" claim is
correct as far as it goes. The census's per-element verdicts are mostly
defensible in isolation.

But the review's **headline claims do not survive the standing Scenario A
ruling**, and the document both knows this and papers over it. Specifically:

1. **BROKEN — "exit is a standing property of every note"** is false for any
   note that has changed hands in-layer. Under the Scenario A ruling (final
   in-layer transfers required — a ruling the document says it "overrides …
   nowhere"), a transfer decouples the note holder from the vault holder. The
   simplified vault hands the exit to the *vault-named* holder (the sender),
   not the *note* holder (the recipient). The recipient's only path out is
   rotation, which needs the previous holder's key or the operators — exactly
   the dead-party dependency #306 exists to remove. PR #438 §2.2 point 3 says
   this verbatim and the document's DB-1 then asserts "the exit construction
   in §2 is identical under either decision," which is true of the mechanism
   and false of the coverage. The **14→4 count** is contingent on the
   maintainer *reversing* the standing ruling, not merely deciding DB-1.

2. **The guaranteed exit survives quorum death only in the rotation-transfer
   world.** In that world (note holder ≡ vault holder), the death case is
   genuinely clean — seed → key → scan → sign → broadcast → confirm, no
   quorum/registry/publisher on any step. In the standing-ruling world, the
   transferred note holder has no guaranteed exit at all (finding 1).

3. **The chain-scan locator is not an "ordinary" wallet function.** "A seed"
   (§2.5) understates recovery: the holder must run an *unbounded-gap* scan for
   a *non-standard* one-key P2WSH script at a *custom* derivation path, which
   is either a full-index-node burden or a third-party-indexer privacy and
   availability leak. This is a real (if named) dependency, and it is the
   closest the design comes to reintroducing a surveillable service.

4. **The decision boxes are neither complete nor correctly partitioned.**
   R2 (the privacy trade: public per-epoch cohorts + cadence profile) has no
   box; R4 (data-tier sequencing) has no box; the denomination-as-anonymity-
   partition decision is folded into a box that only cites the *floor* (R3);
   and the single-key custody regression (§2.1 removes the only key-loss
   recovery path) is not surfaced as a decision at all.

5. **Two factual-citation problems.** The code line citations are exact, but
   the "tier-(c) QA verdict (Q1/F3, F4–F6)" is not in the repo and does not map
   onto the one PR-#416 audit that is (`FORCE-EXIT-416-AUDIT.md`, F1–F7); and
   §2.5 presents a nullifier-derivation "fix" as closing the tier-(c) pair gap
   when, as stated, it only stops nullifier *substitution* by the holder and
   does not let a resumed pool recompute a note's nullifier from its public
   commitment (the F1 hole remains).

Per-claim gradings and the full argument follow.

---

## Task 1 — Attack the census

### 1.1 E4 (CLTV schedule) classified ACCRETION: **ARGUED, with a silent premise**

The document's §1.4/§2.3 price the schedule block-by-block and conclude
"where supersession is UTXO consumption the race does not exist, so no block
of the schedule buys anything." The arithmetic (decrement step = eviction
margin; initial delay = ladder headroom; floor = final race window) is a fair
reading of the *rotation-world* construction, and there the verdict is right:
a holder-only vault with no operator path and no off-chain transfer has no
stale-vs-current race for a timelock to order.

The silent premise is the same one that breaks the headline (§1.1 below):
"no off-chain transfer." The CLTV's real residual function in the original
design — which §1.4's price list omits — is to order the *previous holder's*
capability against the *current holder's* after an **off-chain** handover
(FORCE-EXIT §9.4's decrementing ladder, R-A3). §2.3 concedes exactly this
("the one case where a delay still buys something is a holder change that
skips rotation") and then parks it in DB-1. So the "zero" verdict is not
wrong *inside* the rotation world; it is wrong *as stated* — "reducible to
zero" — because it presupposes the rotation world is the one that holds. In
the standing-ruling world the schedule (or its ladder cousin) is doing real
ordering work that nothing in §2 replaces. **Verdict: ARGUED for the
rotation world; ASSERTED as a general "zero" claim.** It does not lose funds
or ordering in the rotation world itself, so it is not a BROKEN finding; it
is a scope overclaim, and it is the first symptom of the finding in §1.1.

### 1.2 E2 (denomination floor as validity) classified ACCRETION: **BROKEN as "fee economics only"**

§1.2 asserts the floor is "fee economics, not validity … an argument that
small notes are *fair-weather instruments* … not an argument that small
vaults are invalid." That is true of the *floor* considered alone, and the
arithmetic is faithfully copied from PR #438 §5.4 (`D_min ≈ 713,000 sats`,
exit term dominant). But the denomination rule the census cuts is doing
**two other jobs** the "ACCRETION" verdict does not price:

- **Anonymity partition (PR #438 R2 / C1).** PR #438 §4.2 rule C1 makes
  "per-denomination trees and rings … the denomination is the partition of
  every anonymity statement," and §4.3's entire per-epoch anonymity-set math
  is indexed by denomination. Dropping denominations as a validity rule and
  keeping them only as "wallet advisory arithmetic" (§2.2) collapses that
  partition to per-*amount*, so a unique amount is its own candidate set of
  size **1**. §2.7 concedes "no anonymity number is claimed," but the census
  still classifies E2 as pure accretion — it is load-bearing for the privacy
  construction the ruling (R2) accepts, and the review moves that load to
  DB-3 *as a floor question*, not a partition question.
- **Cost bound for small notes.** PR #438 §5.4 is explicit that the floor is
  "the stated bound against" the fee-spike correctness-of-purpose failure,
  i.e. it *excludes by construction* the case where a note's lifecycle fee
  exceeds a stated fraction of face. §2.2 converts that exclusion into a
  "warn in sats before funding" advisory, so the case is *disclosed* but no
  longer excluded; §2.7 renames it "dust-stranding" and says the note is
  "never stranded cryptographically, only economically." True of the exit
  *mechanism*; but under the issue's requirement — an exit that leaves BTC
  "controlled solely by U" — a 10,000-sat note whose stress-fee exit costs
  ~70,500 sats is not meaningfully exitable at the only time mass exits
  happen (a fee spike is precisely when the quorum-death escape would be
  exercised in anger).

The document's own PR #416 already ships 10,000 sats as the smallest
denomination, so the "two documents disagree about whether the floor binds"
observation is correct; what is wrong is the conclusion that this makes the
floor *free to drop*. It makes the floor **un-enforced in the build**, which
is the defect the review is supposed to flag, not a licence to reclassify the
constraint as cosmetic. **Verdict: BROKEN as "accretion / fee economics
only"; the floor is load-bearing for the R2 privacy partition and the small-
note cost bound, both of which survive §2 in degraded, disclosed-but-unbounded
form.**

### 1.3 E6 (CPFP anchor) classified ACCRETION: **verdict survives, one sentence is wrong**

§1.6's conclusion (the anchor is a convenience, not a safety condition) is
correct for a holder-authored exit: the holder can always RBF by re-signing
with a higher fee out of the payout. But the supporting sentence — "a holder
whose vault is their only UTXO can still bump from the payout" — is
technically false: CPFP from the payout requires the payout output to exist,
which it does not until the exit *confirms*; a single-UTXO holder with a
stuck low-fee exit cannot CPFP, only RBF. The verdict stands; the reasoning
as written is an ASSERTED step that happens to reach the right conclusion.

### 1.4 Remaining ACCRETION elements (E3, E5, E7, E9, E13): **not materially broken**

- **E3 (operator keys)** — accretion *for exit* is correct: the exit path
  never asks an operator. The residue the census understates is that the
  operators do not disappear from the *pool*: admission, note creation, the
  ZK solvency proof, and (under the ruling) the registry still need them.
  "Operators hold no refusal over vaulted funds" is true; "no operator
  dependency" is false for the privacy layer. This is developed under Task 4.
- **E5 (preimage/package)** — accretion is correct for a holder-authored
  exit, and §2.5's "derive from seed" genuinely deletes a second secret class.
  The nullifier-half of that derivation is attacked in Task 6.2.
- **E7 (re-binding ceremony)** — correctly reduced to E8.
- **E9 (ladder)** — correctly demoted once rotation is primary; the demotion
  is honest ("a fallback that … needs the primary mechanism to bound it").
- **E13 (templates)** — correctly cut with E3; no cooperative path means no
  template ceremony.

---

## Task 2 — Attack §1.8 (transfer without vault movement impossible): **PROVEN, with one caveat**

§1.8/E8 claims: script names a holder *key*; key knowledge cannot be revoked
by any message/timelock/ladder; the only event that voids a previous holder's
capability is confirmation of a spend of that UTXO; therefore either every
holder change rotates, or every unrotated change carries R-A3 exposure.

I attempted to break this in three directions, and it holds:

- **Key handover with verifiable deletion.** Fails: a private key is a
  number; the previous holder can retain it (or re-derive it from their
  seed). "Verifiable deletion" of a secret is not expressible on any platform
  Bitcoin can check. Statechain (FORCE-EXIT §9.4) concedes this by resting on
  operator honesty, which the threat model denies.
- **Script-path tricks.** Fails: a Taproot/CTV/`SIGHASH`-template can only
  fix keys and outputs at funding time (FORCE-EXIT §9.2 Fact 2); none of them
  lets an *existing* script learn a *new* holder key off-chain. A Merkle tree
  of keys is still a fixed finite set committed at funding.
- **Covenant proposals "available today".** BIP-118 (`ANYPREVOUT`), BIP-119
  (`CTV`), BIP-345 (`OP_VAULT`), `OP_CAT`+`CHECKSIGFROMSTACK`-class
  introspection — none is active on mainnet. The document's list is correct.

The caveat, which is a precision issue rather than a refutation: §1.8 states
the result as "no third option *without a covenant*," which is exact, but the
surrounding prose ("impossible," "no third option") drops the qualifier. The
accurate statement is: no third option **without** (a) accepting the R-A3
collusion exposure (which *is* an option, and is what the standing ruling
currently selects), (b) an inactive covenant, or (c) trusting a third party
to delete old keys. The document in fact names all three. So §1.8 is PROVEN;
the risk is that "impossible" gets quoted wider than the proof, which is
precisely what DB-1's "identical under either decision" then does.

**Verdict: PROVEN (as "no third option without R-A3 / covenant / trusted
deletion").** No construction was found that transfers the note while the
vault UTXO stays put without reintroducing double-claim risk.

---

## Task 3 — Guaranteed exit under quorum death (commissioned)

Walk the simplified construction end to end, split by which world the
maintainer is in.

### 3.1 Rotation world (note holder ≡ vault holder; §2.4 adopted, ruling reversed)

Steps: recover key from seed → scan chain for the vault script → read amount
→ author exit → sign → broadcast → confirm.

- **Locator scanning:** nothing can block it (chain is public); nothing can
  delay it; a hostile party *can* surveil it if the holder scans through a
  third-party indexer/Electrum they run (see Task 4).
- **Fee bumping / replacement cycling:** the exit has no deadline, so cycling
  can delay but never block; the holder RBFs by re-signing. §2.3's "exit
  latency becomes Bitcoin latency" is accurate *here*.
- **Broadcast / confirm:** needs one reachable miner and fee adequacy; the
  same assumption every Bitcoin holder makes (§2.7 names it).

In this world the guaranteed exit **survives quorum death**, on the three
assumptions §2.7 lists (seed, chain view, broadcast route) — none of which
involves a quorum, registry, or publisher. This is the design's strongest
result and it is honestly stated.

### 3.2 Standing-ruling world (in-layer transfers; the current ruling)

This is where it breaks, and it is the commissioned answer. The exact
counterexample:

> Holder **A** shields BTC (vault **V** paying to `A`'s key, `A`'s note
> admitted). Under the Scenario A ruling, **A** transfers the note to **B**
> in-layer — registry-ordered, no rotation. The 2-of-3 quorum then dies
> permanently. **B** holds a seed. What can **B** spend, with only their seed
> and the chain? Nothing: `V`'s script is `<A_pubkey> OP_CHECKSIG`, and **B**'s
> seed derives **B**'s keys, none of which satisfy `V`. **B**'s "standing
> property" is empty. **B**'s only route is rotation — a spend of `V` into a
> fresh vault naming **B** — which requires **A**'s key (a live, cooperative
> *previous holder*) or the operator path (dead). Both are the dead-party
> dependency #306 exists to remove.

PR #438 §2.2 point 3 states this verbatim and pre-empts any defence that the
review "proved" the exit registry-free: "the *vault-named holder's* exit is
untouched. The recipient's position is the disclosed ROTATION-PENDING one:
their claim on the BTC runs through rotation, which needs vault operators
(or, under the NQ variant, the sender)." The registry-free-exit proof the
review cites (PR #438 §2.2) is explicitly scoped to the vault-named holder,
with that caveat spelled out.

Consequences:

- The census's headline count — "**the holder carries 4**" and "**exit is a
  standing property of every note**" — is **BROKEN** under the standing
  ruling. It holds only for notes that never changed hands, or for a world
  (rotation-transfer) that the ruling currently forbids.
- DB-1's assertion that "**the exit construction in §2 is identical under
  either decision**" is **BROKEN as a coverage claim**: identical mechanism,
  different *beneficiary set*. Under the ruling, the exit covers vault-named
  holders only; note holders carry R-A3. The sentence is doing rhetorical
  work — making the simplification look ruling-agnostic — that the mechanism
  does not support.

**Verdict: the guaranteed exit survives quorum death only in the
rotation-transfer world; in the standing-ruling world it does not exist for
transferred notes. The document's central claim is BROKEN by the
counterexample above.**

---

## Task 4 — Custody / trust sweep (commissioned)

- **No operator custody of BTC is reintroduced** at peg-in, transfer, or
  exit. The direct-to-vault peg-in (§2.1, inherited from FORCE-EXIT §9.3)
  keeps the depositor funding their own script, and the exit is a
  holder-signed spend. This holds.
- **But "no operator dependency" is false for the *privacy function*.** The
  shielded note (admission, note-set, ZK solvency, and — under the ruling —
  the registry) still requires the operator/consensus layer. The review says
  "operators hold no refusal over vaulted funds," which is true and is a
  narrow claim; a reader can mistake it for "no operator dependency," which
  is false. The honest boundary: **the vault/exit is custody-free; the
  shielded note is not operator-free.**
- **The chain-scan locator is a privacy/availability dependency in disguise.**
  §2.5 calls it "the same scan a Bitcoin wallet already performs." It is not:
  a standard wallet runs a *bounded-gap* scan of *standard* script types at
  *standard* derivation paths. This design requires an **unbounded-gap** scan
  for a **non-standard** one-key P2WSH script at a **custom** derivation
  path, because "a seed" does not tell the wallet how many vaults exist. That
  is either (a) a full-index node (privacy-preserving, heavy), or (b) a
  third-party indexer/Electrum (light, but it logs exactly which scripts the
  holder queries — de-anonymising the holder's note set to whoever runs the
  indexer, a role the hostile operators could occupy). The review names the
  locator as one of the four remaining elements (honest) but mislabels its
  cost as "ordinary." Recovery is closer to "seed + a non-trivial index/scan
  obligation" than "seed."
- **A custody regression is introduced and not surfaced as a decision.** §2.1
  removes the cooperative holder+2-of-3 leaf, which was the only threshold
  key-loss recovery path. §2.5 rebrands the result ("loss cases collapse to
  the ordinary Bitcoin one") but "lose the seed, lose the funds" is a *worse*
  custody posture than "lose the key, recover via 2-of-3 operators," and for
  the large fixed sums this vault targets that is a maintainer-level product
  decision. It is not in any decision box.
- **No specific wallet implementation is trusted** — the canonical script
  template is public spec — but the wallet *is* the single point of
  correctness (funding to the exact script, the deposit-day check, the
  derivation path). That is ordinary Bitcoin trust-in-software, correctly
  scoped; it is not a new trusted third party.

**Verdict: custody of BTC is not reintroduced; the locator is a heavier,
surveillable dependency than advertised, and the single-key custody posture
is a silent regression that should be a decision box.**

---

## Task 5 — Decision boxes: incomplete and misrouted

DB-1..DB-4 are presented as "the complete list of places where this review's
simplification and the ruling's apparatus meet" (§5.2). They are not:

- **Missing — R2 (privacy trade).** PR #438 returns R2 as an INHERENT ruling:
  accept public per-epoch cohorts (killing operator candidate-set-1) and
  choose the cadence profile (activity-triggered vs constant-rate, ~81,600
  sats/day subsidy). The review folds the "cohort" cost into DB-1 and the
  "partition" into DB-3, but the ruling itself — the hardest privacy decision
  — has no box. Consequence: the simplification reads cleaner than it is,
  because the decision that governs whether the shield still shields is not
  put in front of the maintainer.
- **Missing — R4 (data-tier sequencing).** PR #438 R4 (hash tier vs full
  on-chain data tier; the late-bytes finality tail and keeper-dependent
  availability) is absent entirely.
- **Misrouted — denomination *partition* into a *floor* box.** DB-3 is titled
  "Denomination partition and floor" but its "ruling sought" cites only R3
  (the floor). The partition is R2/C1's concern. The review therefore makes
  E2 look like a floor question while the partition decision rides along
  unexamined (§1.2 above).
- **Misrouted — the load-bearing reversal into "the exit is identical under
  either decision."** DB-1 asks "whether in-layer finality is worth …
  against the simplified alternative." But the standing ruling has already
  answered that question, and §2's entire 14→4 reduction depends on reversing
  it. Framing it as an open box while asserting exit-identity hides that the
  review's headline is contingent on the reversal.
- **Missing — the single-key custody regression** (Task 4), and **missing —
  the P2WSH-vs-Taproot outer form** for the one-key vault (§2.6 punts it),
  a real design choice for a single-key script.

**Verdict: DB-1..DB-4 are neither the right nor the complete set. R2 and R4
are missing; the denomination-partition decision is misrouted into a
floor-only box; and DB-1 carries a standing ruling while asserting
exit-identity that only holds if the ruling is reversed.**

---

## Task 6 — Grade the factual basis

- **Code citations: ACCURATE.** Every `force_exit.rs` line the census cites
  was re-derived against the cited head `79ecbb2cd00c…`: `:58` denominations,
  `:59-61` CLTV constants, `:62-63` fee/anchor, `:398`+ `ExitPackage`, and
  the decomposition/`NonExpressibleRemainder` path at `:495`+. The
  713,000-sat floor and the "~70× below" relationship (713,000 / 10,000) are
  exact. These are the strongest parts of the document and are PROVEN.
- **Death-drill evidence: PARTIALLY VERIFIABLE, ACCURATE WHERE VERIFIABLE.**
  The drill exists on `main` (`omni_forceexit_drill.py`) and exercises funding
  + holder-only CLTV exit; it contains **no rotation step**, which
  corroborates the "supersession never exercised live" gap. The MINIMALIF
  selector claim (`0x00` → empty vector, standardness not consensus) is
  corroborated by the fix commit `c0e48fd54e` ("make omni_forceexit_drill run
  on a live node"). The drill "passed" is machine-local evidence I cannot
  re-run, but the review states it with its gaps, which is honest.
- **Tier-(c) QA verdict ("Q1/F3, F4–F6"): NOT VERIFIABLE, and the finding
  labels do not map to the in-repo audit.** The only PR-#416 audit in the
  repo is `FORCE-EXIT-416-AUDIT.md` (F1–F7 numbering). It corroborates the
  *substance* of the blocking finding — the (vault, nullifier) pair is not
  verified as a pair (audit F1, HIGH) and rotation-output verification does
  not check the recipient (audit F3, HIGH) — so "FAIL with a pair-not-verified
  blocker and a rotation-recipient gap" is supported. But the review's
  specific labels do not line up: its "F4 (rotation-output verification never
  checks the recipient)" is the audit's **F3**; its "F5 (binding-registry
  uniqueness bypassable)" is the audit's **F2**; and its "F6 (anchored roots
  unauthenticated — pool tag only, epoch discarded)" has **no counterpart** in
  the audit (whose F6 is the Taproot-vs-P2WSH spec drift). The review is
  therefore citing a machine-local Muse tier-(c) verdict with a different
  numbering than the audit in the repo; that verdict is outside what I can
  verify, and the "anchored roots unauthenticated" finding cannot be checked
  against anything in the repo.
- **The §2.5 nullifier "fix" leans on evidence it does not close.** §2.5
  claims deriving the nullifier from "the note secret and the vault outpoint"
  is "the fix direction Q1 names, arrived at by removing the free field that
  made the attack possible." That derivation does stop a holder *substituting*
  an arbitrary nullifier (the free-field attack). It does **not** close the
  audit's F1 hole: a resumed pool holding only the public note commitment
  cannot recompute the nullifier (it lacks the note secret), so the
  "import-then-verify the (vault, nullifier) pair" resumption defence is
  still not enforceable from the note alone. The review presents the
  derivation as closing the tier-(c) gap when, as stated, it closes only the
  substitution half. This is ASSERTED, and it over-claims.

**Verdict: the code arithmetic and the drill-gap statements are accurate; the
tier-(c) citation is unverifiable from the repo and its finding labels do not
match the one audit that is present; and the §2.5 "fix" overstates what the
derivation closes.**

---

## Claim-by-claim grading

| Claim (EXIT-AS-PROPERTY.md) | Grade | Basis |
|---|---|---|
| E1 vault path FORCED; segregation LOAD-BEARING | **PROVEN** | fixed-at-funding + sweep-invalidation (FORCE-EXIT §1, part-d A2) |
| E2 denomination floor = fee economics, accretion | **BROKEN** | carries R2 anonymity partition + small-note cost bound (§1.2) |
| E3 operator keys accretion *for exit* | **ARGUED** | true for exit; false for the pool/note layer (Task 4) |
| E4 CLTV reducible to zero | **ARGUED** (rotation world) / **ASSERTED** (general) | silent premise of no off-chain transfer (§1.1) |
| E5 preimage/package accretion | **PROVEN** | holder-authored exit has nothing to leak |
| E6 anchor accretion | **PROVEN** (verdict) with one wrong sentence (§1.3) | RBF suffices; CPFP-from-payout sentence is false |
| E7 ceremony accretion, revocation = E8 | **PROVEN** | transfer-as-rotation removes the second act |
| E8 rotation LOAD-BEARING; no third option | **PROVEN** | key knowledge unrevocable; no active covenant (Task 2) |
| E9 ladder accretion | **PROVEN** | weaker second supersession mechanism, honestly demoted |
| E10 binding proof LOAD-BEARING for acceptance only | **PROVEN** | A9 wallet-detectability; exit proved registry-free (vault-named holder) |
| E11 pair rule LOAD-BEARING for resumption only | **PROVEN**, with the §2.5 fix **ASSERTED** | pair rule needed; the derivation fix does not close F1 (Task 6) |
| E12 registry LOAD-BEARING only under ruling (DB-1) | **PROVEN** as to the mechanism; the "exit identical either way" framing is **BROKEN** | registry-free exit covers vault-named holder only (PR #438 §2.2.3) |
| E13 templates accretion | **PROVEN** | cut with E3 |
| E14 conformance LOAD-BEARING, reduced | **PROVEN** | one-key one-amount check is the honest minimum |
| **"Holder carries 4" / "exit a standing property of every note"** | **BROKEN** under the standing ruling | transferred-note counterexample (Task 3.2) |
| "Exit construction identical under either decision" (DB-1) | **BROKEN** as coverage | identical mechanism, different beneficiary set |
| "Guaranteed exit survives quorum death" | **PROVEN** in rotation world; **BROKEN** in ruling world | Task 3 |
| DB-1..DB-4 complete set | **BROKEN** | R2, R4, custody regression missing; partition misrouted (Task 5) |

---

## Bottom line

The mechanism is right where the review is careful: a one-key vault is a
genuine removal of operator/timelock/preimage/package from the *exit*, and
§1.8 is a correct impossibility result. The failure is at the boundary where
the simplification meets the standing Scenario A ruling. The review knows the
ruling forces in-layer transfers and that this decouples note from vault; it
says so in §1.8, E12, and DB-1. It then asserts "the exit construction is
identical under either decision" and headlines "exit is a standing property
of every note," which is true only in a world where the ruling has been
reversed. As commissioned: **the guaranteed exit survives quorum death only
for the vault-named holder; under the standing ruling, a transferred note's
holder has no unilateral exit, and the chain-scan locator plus the silent
single-key custody regression are the places where a dependency and a
reduction in safety posture are quietly introduced.** The 14→4 count is a
consequence of a maintainer reversal the review routes into DB-1 as if it
were already available.

*Adversarial challenge only — no code changes, no GitHub posts, no verdict.
This report is input to Muse's verdict work on the exit-as-property design,
per the commissioned scope.*
