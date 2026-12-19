# Shielded Pool Force-Exit — Adversarial Self-Review (sub-job -d)

**REVIEW — of a proposal. Not shipped, not activated. This review does not
claim the pool has a quorum-death exit; it tests whether the design in
`SHIELDED-FORCE-EXIT.md` earns that claim. Verdict up front: it does not
yet. Two attacks below fail the design as written (A1, A5); both have
fixes that look specifiable, but until those fixes are in the design text
the honest status is "design not complete".**

Reviewer posture: adversary, not author. Each attack states the verdict
per proposal — **survives** (design as written withstands it),
**mitigates** (design reduces it to a disclosed, bounded residual), or
**fails** (the attack works against the design as written).

---

## A1. Stale-package double-claim across a transfer (Q1/Q2) — FAILS

The design's own open risk, and it is worse than the design states. When
a note is transferred, the old holder's exit package is superseded but
not destroyed — a pre-signed transaction cannot be revoked. The design
says a replacement package "spends a *different* tranche", but the
reserve is finite: tranches are recycled as notes circulate, sweeps
consolidate, and new packages are issued. The moment any tranche that a
live stale package spends is re-issued as backing for a second note, the
first holder can wait for the stale package's `nLockTime`, broadcast it,
and be paid a second time for a note they no longer hold — draining the
backing of the current holder, whose own package now spends a spent
UTXO. The published nullifier does not save this: the stale package
publishes the *old* note's nullifier, which is already spent in-pool, so
the nullifier rule (Q2) sees a dead note dying again while the money
moves.

The only discipline that closes this is stronger than the design's sweep
rule: **a tranche UTXO must never back a second claim while any
unexpired package spends it** — i.e. tranche retirement until the
package's `nLockTime` has passed *and* the note it covered is known
spent, with the capital cost of that lockup counted in Q1's tranching
cost (currently uncounted). That converts a fast-circulating reserve
into a reserve whose velocity is bounded by the exit timelock, which may
be the real price of this construction — but the design must say so and
price it, not leave the double-claim resting on "sweeps must be careful".

*Fix shape:* tranche-retirement rule as a protocol invariant, plus a
state argument that at most one live package exists per tranche at any
height. Without it, Q1's "true unilateral exit" is also a true
unilateral double-spend.

## A2. Malicious-quorum tranche sweep before death (Q1) — FAILS as a malice defence, SURVIVES as a death defence

A pre-signed exit spends a UTXO the quorum itself can spend at any time
(the `nLockTime` gates the exit transaction, not the quorum's own
spends). A quorum that decides to defect can sweep every tranche to
itself in one block, invalidating every outstanding package, and only
then go dark. The design's invariant — "never requires the operators to
cooperate *at exit time*" — is literally met, but the threat model in
#306 includes operators who "turned malicious", and against an actively
malicious (not merely dead) quorum the package is worth nothing.

This is fundamental to pre-signing, not a drafting gap: any exit
authorized in advance over funds a counterparty can still move is
revocable by that counterparty. The design must therefore narrow its
claim honestly: **Q1 is a quorum-*death* exit, not a quorum-*malice*
exit**, unless tranche UTXOs are moved to an output type the quorum
cannot spend unilaterally before the timelock (e.g. a script path that
opens at the package's height) — which is a different, heavier
construction and is not what is specified.

*Fix shape:* either narrow the stated invariant in §4/Q1 and in the
#307-facing summary, or specify tranche outputs with a timelocked
user-path / quorum-path split and re-price it. Do not leave "malicious"
in the threat model unqualified.

## A3. Fee-market drift makes packages unbroadcastable (Q1) — FAILS as written, fixable

A fully pre-signed transaction has a fixed fee: the inputs and outputs
are signed, so the fee cannot be raised by the holder, there is no
anchor output for CPFP on the package itself, and RBF signalling cannot
be exercised without the quorum's keys. Packages are issued with a long
`nLockTime`; the fee market at issuance says nothing about the market at
expiry — and quorum death is exactly the scenario in which many packages
expire into the same congested market (Q4's mass-exit case). A package
that cannot pay its way into a block is not an exit.

Partial self-help exists and the design does not mention it: once the
exit transaction is in the mempool, the recipient can CPFP by spending
their own payout output. But that only works if the parent is relayed
at all, and it spends the user's exit proceeds to rescue the exit.

*Fix shape:* specify at issuance — (a) a dedicated small anchor/change
output to the holder for CPFP, (b) a fee over-provisioning rule with the
over-provision priced in Q1's costs, or (c) package variants at several
fee levels (which multiplies A1's stale-package surface and must be
rejected unless A1's fix bounds it). As written: fails.

## A4. Refresh withholding and partial packages (Q1) — MITIGATES

- **Withholding refresh.** A sender or quorum that refuses to issue the
  recipient's package prevents settlement under the design's own rule
  (a transfer without a package does not settle). The recipient is
  protected *if their wallet enforces the rule*; the attack degrades to
  griefing (an indefinitely pending payment), not theft. The design's
  gap is the unspecified deferred-acceptance flow for offline
  recipients: any "accept now, package later" path reintroduces exactly
  the uncovered-note risk, silently if the UX is weak. Verdict:
  mitigates, conditional on the honesty rule being a wallet-conformance
  requirement, not a recommendation.
- **Partial packages.** A note spanning several fixed-denomination
  tranches (Q3) holds several packages. Broadcasting some and not
  others is always available to the holder and harms no one else —
  *unless* a partial broadcast is treated by a returning quorum as a
  full exit of the note. Q4's resumption imports exits per tranche;
  the design should state explicitly that a note is dead only for the
  tranches whose exits reached finality, and that the remainder needs a
  re-issued package against a live quorum — meaning a partial exit
  during quorum death strands the remainder until the quorum returns.
  That stranding is a disclosed-limit candidate, currently unstated.
  Verdict: mitigates with that sentence added.

## A5. Nullifier publication griefing by non-holders (Q2) — FAILS

Q2 argues a user cannot burn another's note because publishing a
nullifier requires holding the package. That argument covers the
*package* path only. The Q2/Q4 rules as written are broader: operators
must reject in-pool spends for "every nullifier that has appeared in a
confirmed L1 exit", and Q4's resumption step (1) imports "every L1
exit". Nothing in the design binds an imported nullifier to a verified
exit transaction spending the bound tranche. Nullifiers are not secret
from everyone but the holder: operators see the nullifier of every note
spent in-pool, and anyone who learns a live note's nullifier (a
compromised or malicious operator retaining spend records, a leaked
wallet backup) can publish it in an arbitrary L1 transaction. If a
returning quorum imports bare published nullifiers, that publication
burns the victim's note with no payout to anyone — a theft-by-burning
that the design's "griefing at most" paragraph does not cover, because
that paragraph assumes the publisher must be the holder.

*Fix shape:* a nullifier counts as exit-spent **only** when it appears
in a confirmed transaction that actually spends the tranche UTXO bound
to that note in its package (the (tranche, nullifier) pair verified as
a pair, on the spend, not as two independent facts). Bare nullifier
publications are ignored. This is a small rule change; without it Q2
fails.

## A6. Same-block race and reorgs beyond the assumed depth (Q2/Q4) — MITIGATES, with a named tail

The design discloses the exit-vs-in-pool-spend race and bounds it with
an ordering rule (exit nullifier visible at or before the spend's
anchor height wins). The review confirms the bound but notes the cost
lands on the *in-pool recipient*: a spend that looked final in-pool can
be unwound by an exit anchored in the same window, so in-pool finality
is not real until one anchor depth after the spend — the design should
state in-pool finality in those terms rather than leaving readers to
derive it.

Beyond the finality depth, the design inherits the pool's existing
assumption and says so. The composition it names (deep reorg + quorum
death leaving only a superseded package) is real and has no fix inside
this design; it belongs in the final disclosed-limits list, which Q4
does. Verdict: mitigates; the tail is disclosed, not solved.

## A7. Fake "pool is back" resumption (Q4) — MITIGATES

Resumption is L1-verifiable by construction (import exits, re-verify
solvency, fresh `MSC1` anchor), and the review finds no step that asks
users to trust a quorum statement. Two soft spots: (1) the `MSC1`
anchor is a 48-byte OP_RETURN anyone can write — a wallet that treats
*any* anchor-shaped payload as a checkpoint can be fooled by a fake
epoch anchoring a state root favourable to an attacker; the design
relies on `l1_bridge.rs` checkpoint verification and equivocation
detection, and should say explicitly that an anchor is evidence only
together with the quorum-signed checkpoint it commits to, never alone.
(2) A returning-but-hostile quorum can anchor a *real* post-exit state
that quietly omits an exit import; the solvency re-verification in step
(2) catches this only if it is run against L1 exit data independently
of the quorum's own transcript — the design implies this but does not
state who runs it or what a wallet does when it fails. Verdict:
mitigates; both points are specification sentences, not redesigns.

## A8. Leaked / pre-revealed package (Q1/Q3) — MITIGATES (funds), FAILS (timing/privacy, disclosed in part)

Anyone who obtains a package (wallet backup leak, malware, a careless
cloud sync) cannot steal the payout — it pays the holder's fixed L1
address. They can, after the `nLockTime`, broadcast it at the worst
moment for the holder: forcing a public exit (with all of Q3's
leakage), killing the note in-pool, and stranding any remainder per A4.
Q3 prices the leakage of an exit the user chooses; it does not price an
exit forced by a leak. The mitigation is operational (packages deserve
the same storage posture as keys, and wallets should say so) — the
design currently treats packages as data the wallet "must durably
store" without treating them as sensitive. Verdict: funds survive;
the design should classify packages as secrets for storage purposes.

## A9. Exit that strands other users (cross-cutting) — MITIGATES, conditional on A1's fix

With per-note tranches honestly assigned, one user's exit spends only
their backing. The stranding paths are exactly A1 (tranche reuse) and
Q1's acknowledged mis-issuance (packages against under-backed tranches,
constrained in aggregate by the solvency proof but not per-tranche).
Per-tranche anchoring of issuance remains an open sub-problem in the
design; until it closes, "your exit cannot strand others" is a property
of honest issuance, not of the protocol. Verdict: mitigates under
honest issuance; fails under mis-issuance, which the design already
lists as open — the review upgrades it from open risk to a blocker for
calling the design complete.

## A10. Privacy cost of exiting vs. staying (Q3) — SURVIVES as accounting, with one correction

Q3's item-by-item accounting checks out against Q1/Q2 as written, with
one understatement: the package-issuance epoch revealed by an escape is
not merely a lower bound on entry — combined with tranche-issuance
timing (which Q3 flags qualitatively) and a forced-exit broadcast (A8),
an observer can correlate the escape with the small set of packages
issued in that epoch. Q3 already refuses to claim a number; the review
agrees no number should be claimed until the per-epoch analysis exists.
The accounting itself survives.

---

## Verdicts per proposal

| Proposal | Verdict | Strongest attack |
|---|---|---|
| Q1 pre-signed exit packages | **Fails as written** — a quorum-death exit, not yet a quorum-malice exit; fee drift unhandled | A1 stale-package double-claim; A2 tranche sweep |
| Q2 per-note nullifier publication | **Fails as written** — sound between holder and pool, griefable by non-holders | A5 bare-nullifier burning |
| Q3 privacy accounting | **Survives** as disclosed-cost accounting (no guarantee claimed) | A10 epoch-correlation, unquantified by design |
| Q4 reorg / resumption | **Mitigates** — finality discipline is sound; resumption needs its verification duties stated | A7 fake-anchor / hostile-resumption soft spots |

**Strongest attack overall: A1.** It requires no malicious quorum, no
leak, and no race — only ordinary circulation recycling a tranche while
a stale, honestly issued package is still live. It converts the exit
mechanism itself into a double-spend of the reserve.

**Is the design ready to be called design-complete? No.** A1 and A5
each have a specifiable fix (tranche retirement until package expiry;
nullifier counted only on a verified bound-tranche spend), and A2
requires an honest narrowing of the invariant or a heavier tranche
output construction, and A3 requires a fee mechanism. With those four
changes written into the design — and the A4/A7 specification sentences
added — a further review pass could plausibly call it design-complete.
As it stands, the correct public statement remains the one #306 already
makes: the pool has no quorum-death exit yet, and this design does not
yet earn the claim.

*REVIEW — of a proposal. Not shipped, not reviewed by a second party,
not activated.*
