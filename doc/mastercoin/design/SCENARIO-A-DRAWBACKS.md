# Scenario A ordering registry — drawback-resolution pass (#306)

**DESIGN — not built, not activated, not audited. This document
adjudicates five engineering requirements against an existing
specification. It implements nothing, activates nothing, and
changes no consensus rule on `main`.**

**Status:** Engineering pass written 18 Dec 2026 at the
maintainer's direction, following the Scenario A ruling of the
same night: final in-layer shielded transfers are a requirement,
and the ordering registry survives unbundled — no keys, no
custody, batched-nullifier publication only. Its five drawbacks
are requirements to resolve, not costs to accept quietly. Job
branch: `muse/20261218-0040-306-scenario-a-drawbacks` off
`main` at `4d3ea67dcc`. Intended to open as a draft PR
referencing #306 and #421. No merge is requested by this
document.

**What this builds on, and what it does not redo.** A registry
specification job ran separately the same night and produced
`REGISTRY-SPEC.md` (branch `muse/20261218-306-registry-spec`,
commit `6bbfe9b4a9`, 2,943 lines). That document specifies the
registry function exactly — genesis blob and `pool_id`, state
derivation, batch and `MSC2` anchor formats, the parser
acceptance rule and fork-choice, and a first engineering pass
over drawbacks D1–D5 in its §2–§6. This pass does not restate
that specification. It audits each drawback against a stricter
question the maintainer set: *is the drawback now resolved by a
construction tight enough to build from, or is it inherent to
the Scenario A shape and therefore a ruling item?* Where the
specification already carries the construction, this document
says so, cites the section, and adds only the missing piece —
the unwind accounting, entry-cost and discovery mechanics,
cross-epoch anonymity math, or fee-spike bound — that the
adjudication needs. The ordering verdict beneath both
documents is `ORDERING-CHALLENGE.md` (draft PR #421, commit
`00ac186b3b`, verdict NON-CUSTODIAL: ordering performed by
anyone, verified by everyone; nullifier spends anchored as
layer transactions on Bitcoin; the parser derives order from
Bitcoin itself). The vault and force-exit base is
`FORCE-EXIT.md` round 2 (draft PR #383, commit `743754a0ba`).
None of `REGISTRY-SPEC.md`, `ORDERING-CHALLENGE.md`, or
`FORCE-EXIT.md` is on `main` today; citations below name the
file so they resolve once those branches land beside this one
in `doc/mastercoin/design/`.

**Citation convention.** Bare "§x" is this document.
"SPEC §x" is `REGISTRY-SPEC.md`; "ORDERING §x" is
`ORDERING-CHALLENGE.md`; "FE §x" is `FORCE-EXIT.md`; any
other file is named where cited. Figures copied from those
documents keep their measured/estimate labels. Every new
figure in this document is derived by stated arithmetic from
those anchors and labelled estimate.

**Standing constraints, not re-opened.** Non-custodial end to
end; the registry never holds keys or funds. No fee is charged
by the protocol for a privacy service; assembler economics are
a permissionless market for a commodity task (§3.3, §5.2
below). The maintainer's §8 rulings on #383 stand, including
the P2WSH default; nothing below depends on the vault output
type because the registry appears in no vault script (SPEC
§1.1 clause U2), and where an exit cost is quoted it is SPEC
§6.1's estimate, which a vault-type change would reprice but
not restructure. BitVM stays DEFER. Quorum-death prevention
and operator incentives are separate spec layers, touched here
only where the registry meets them. Public sources only;
nothing mainnet.

**Claim boundary.** FE §11.3 governs every sentence here.
"Final" means final in-layer at anchor confirmation depth
(SPEC §2.1). It never means final before confirmation, never
means a previous holder's vault key is revoked without
rotation, and no anonymity-set number below is a guarantee.
A RESOLVED verdict below means: *the drawback no longer
threatens funds, finality, or exit under the stated rulings,
because the cited construction bounds it to a quantified,
priced, user-visible residue.* An INHERENT verdict means: *no
construction inside the Scenario A shape removes the core of
the drawback; the bounding constructions are still specified,
and the residue returns to the maintainer as a numbered ruling
item in §6.* There is no third verdict.

## Verdict summary

| # | Drawback | Verdict | One-line basis |
|---|---|---|---|
| D1 | Provisional finality | **INHERENT** | No pre-confirmation finality without trust (ORDERING §1 lemma); window bounded to 6–25 blocks and loss confined to voluntary provisional acceptance (§1) |
| D2 | Stall / death | **RESOLVED** | No acceptance input names a publisher, so no death state exists; holder-only exit proved registry-free at every lifecycle point (§2) |
| D3 | Censorship | **RESOLVED** | Assembly entry costs one anchor fee and no permission; chain-scanned discovery plus holder self-assembly bounds refusal to ≤30 blocks (§3) |
| D4 | Privacy surface | **INHERENT** | Public per-epoch cohorts are the price of public ordering; conditioned candidate sets can approach 1 and no sampler removes the term (§4) |
| D5 | Cost | **RESOLVED** | Full model priced at the ruled cadence; fee spikes degrade latency, never safety, with the denomination floor as the stated bound (§5) |

## Compromise filter for components this pass introduces

Standing rule: for every introduced component, answer "if this
is compromised, what happens?" — "funds lost" rejects it. This
pass introduces five mechanisms beyond SPEC; all five pass
because each is either local wallet policy or a view over
public data:

| Component (section) | If compromised | Funds at risk |
|---|---|---|
| Provisional-depth counter in the opening package (§1.3) | A lying sender understates depth; recipient recomputes it from governing batches, so the lie is detectable before acceptance | None — verification aid only |
| Spend-final-only wallet default (§1.3) | A wallet that ignores it exposes only its own user's voluntarily accepted provisional notes | Own user's, by their override; no third party's |
| Chain-derived assembler directory (§3.2) | Directory lists only censoring assemblers; holder escalates to self-assembly, which needs no directory | None — delay ≤ escalation bound |
| Age-biased decoy guidance (§4.3) | A bad sampler weakens its own user's conditioned privacy; validity and other users unaffected | None — privacy of the overriding user only |
| Fee-band cadence policy (§5.3) | Publishers delay sealing in high bands; self-anchor at market feerate remains open | None — latency only |

Components inherited from SPEC (publishers, mirrors,
snapshots, churn) were filtered there: a compromised publisher
can omit or equivocate but cannot falsify (SPEC §4.1); a
compromised mirror can withhold but cannot forge a hash (SPEC
§1.5.4); a compromised snapshot fails root recomputation
(SPEC §3.3). None holds a key, so none can move BTC.

---

## 1. D1 — Provisional finality

### 1.1 The exact question

A recipient receives a note whose transfer is anchored but not
yet at finality depth, and spends it onward. What can still
unwind, who bears the loss, and what construction bounds it?
SPEC §2 defines the finality this design delivers
(FINAL-IN-LAYER: governing batch, anchor depth at least
`FINALITY_MIN_DEPTH` = 6, no unevaluated earlier candidate, no
authenticated L1 pair at or below anchor height) and proves
the floor beneath it (SPEC §2.5, resting on ORDERING §1): before a
Bitcoin-ordered record confirms, two recipients' views of
competing spends are symmetric, so no local predicate gives
exclusivity without trust. This section adds the accounting
SPEC does not spell out — the unwind cascade and its bearer —
and the wallet construction that keeps the cascade at zero for
users who did not volunteer for it.

### 1.2 What can unwind, case by case

A provisional note has exactly four unwind causes. Each is a
demotion event under SPEC §2.2, which conforming wallets must
surface without waiting for a user refresh:

| Cause | Mechanism | Effect on the note and its onward chain |
|---|---|---|
| Rival governing batch | Sender double-spent the same nullifier into two batches; fork-choice (earliest confirmed valid, SPEC §1.5.3) picks one | Losing receipt is `ORPHANED` — it never existed as value. Every note derived from it by onward provisional spends is orphaned with it, hop by hop, because each derived note's lineage walks through a spend that does not govern |
| Bitcoin reorg | Reorg drops the anchor (or an ancestor epoch's anchor) before depth; parser unwinds to the last surviving anchor (SPEC §1.5.3 rule 5) | Same as rival-batch if a conflicting record wins in the new chain; otherwise the record is `REBATCHABLE` and finalizes on re-inclusion — a delay, not a loss |
| Late-arriving batch bytes (hash tier) | An earlier-anchored candidate was unavailable, expired for finality after `DA_WAIT_BLOCKS` = 12, and its bytes later surface valid (SPEC §1.5.4) | Parser re-governs the epoch and demotes receipts judged final against the skipped candidate. This is a real post-finality tail unique to the hash tier; §1.4 prices its removal |
| Predecessor exit after the anchor | A previous holder exercises the vault's holder-only path, publishing an authenticated pair after the transfer's anchor (SPEC §2.1) | The note stays final in-layer but its backing is gone (parser records deficit, SPEC §1.2.2). This is the disclosed intra-epoch R-A3 exposure, closed per note only by rotation, not by the registry |

Three facts bound the damage in all four cases. First, only
*value given against the provisional note* is at risk — goods
delivered, BTC released, or a downstream note accepted as
payment. A holder who merely waits loses time, never funds,
because an orphaned provisional receipt means the *sender's*
value went elsewhere, not that the recipient's other notes are
touched; nullifiers are per-note and there is no shared
balance to claw into. Second, the cascade length is the
number of provisional hops: notes cannot chain inside one
batch (SPEC §1.3.3 no-chaining rule), so each onward spend
costs the spender one governing epoch, and at the standing
per-block cadence (SPEC §2.3) the realistic cascade inside a
6-block finality window is single-digit hops (estimate from
the cadence, not a validity cap — successive epochs can in
principle anchor in one block, so the bound that matters is
the policy bound in §1.3, not an arithmetic one). Third, the
bearer at every hop is determinate: whoever accepted a
provisional note as if final bears that hop. The protocol
compensates nobody and slashes nobody — a double-spending
sender is provable as a cryptographic fact (two valid records,
one nullifier) but pseudonymous, and manufacturing
compensation would need a bond with an enforcer, which the
non-custodial constraint and the ruling against protocol fees
both exclude.

### 1.3 The bounding construction (wallet conformance)

SPEC §2.2 already mandates honest state display (the
`LOCAL-ONLY` … `FINAL-IN-LAYER` note axis, kept separate from
the backing axis, with mandatory demotions). Four additions
turn display into a bound:

1. **Spend-final-only default.** A conforming wallet MUST NOT
   construct an onward spend of a note below `FINAL-IN-LAYER`
   by default. This makes the cascade length exactly zero for
   default users: a note is either final and spendable, or
   provisional and inert. It costs latency (the received note
   rests for the finality window) and nothing else, and it is
   the single rule that converts D1 from a loss risk into a
   waiting period.
2. **Explicit provisional override with inherited depth.** A
   user may override per-payment (point-of-sale contexts will
   demand it), in which case the wallet MUST (a) warn in the
   `ORPHANED`-means-never-existed vocabulary of SPEC §2.2, not
   "unconfirmed"; and (b) stamp the opening package
   (SPEC §7.5) with a `provisional_depth` counter: the number
   of consecutive non-final hops behind this note, computed
   from governing anchor depths at handover. The counter is
   recipient-verifiable against batch data (each hop's epoch
   and anchor height are already in the lineage), so a sender
   cannot understate it undetectably; a recipient wallet
   recomputes it and displays the chain's weakest link — the
   minimum anchor depth over the provisional suffix — rather
   than the last hop's state alone. Provisional risk then
   propagates *visibly* instead of resetting at each hop,
   which is the exact failure mode of chained 0-conf
   acceptance on L1.
3. **Value-tiered acceptance policy (wallet policy).** Wallets
   SHOULD expose a user-set satoshi threshold below which
   provisional acceptance is automatic and above which only
   `FINAL-IN-LAYER` (or full rotation, for the backing axis)
   is accepted without manual override. The denomination
   floor of §5.4 makes denominations coarse, so in practice
   this is a per-denomination toggle: smallest denomination
   provisional-acceptable, larger ones final-only, as a sane
   shipping default (recommendation, not validity).
4. **Self-finalization as the latency release valve.** A
   recipient who wants the window shorter does not negotiate
   with anyone: SPEC §2.4 lets them assemble and anchor the
   batch themselves (`MSC2`, about 170 vB estimate — 340 /
   3,400 / 51,000 sats at 2 / 20 / 300 sat/vB) and RBF it at
   their own urgency. Finality latency is therefore a price
   the impatient can pay and the patient can refuse, never a
   permission.

### 1.4 Confirmation depth and the two tails

`FINALITY_MIN_DEPTH` = 6 is genesis-fixed (SPEC §1.2.1) and is
Bitcoin's working convention, not a derived constant: under
the honest-majority assumption inherited in SPEC §0.3, reorg
probability falls exponentially in depth, and a deployment
that wants a different point on that curve changes the
genesis parameter and says so on the record. What the depth
does *not* bound are the two tails named in §1.2, and honesty
requires pricing them rather than letting "6 confirmations"
overclaim:

- **Late-bytes tail (hash tier).** After `DA_WAIT_BLOCKS`
  expiry a receipt can be judged final and later demoted when
  a suppressed earlier batch surfaces. Triggering it against
  a victim costs the adversary one anchor fee plus twelve
  blocks of *total* data suppression against that victim's
  every fetch path (SPEC §1.5.4) — publishers, mirrors, and
  every wallet holding a record in the batch all hold the
  bytes under the retention duty, so suppression must be
  near-total to work at all. Eliminating the tail outright is
  exactly what the full on-chain data tier buys at roughly
  790–906 vB per transfer (SPEC §5.5, estimate from
  `SHIELDED-CONSENSUS-POOL.md` §6) — a 100×-class cost
  increase, held as ruling item R4 (§6).
- **Predecessor-exit tail (backing axis).** Depth never closes
  it; rotation does, per note, at rotation prices (about
  198 vB, SPEC §6.1 estimate). Wallets already carry the
  duty to show `ROTATION-PENDING` until then.

### 1.5 Worst-case window, restated

With fee-adequate anchors confirming next-block (SPEC §0.3's
liveness assumption), SPEC §2.6's table stands: at most 7
blocks standing with prompt fill, 13 at worst timeout, 25
with a DA expiry to wait out, 6 self-finalized, 18
self-finalized worst case. At Bitcoin's 10-minute target that
is roughly one hour typical, four hours worst case (estimate
over a Poisson process; blocks are the normative unit).

**INHERENT — ruling item R1.** Finality cannot precede a
confirmed Bitcoin ordering without reintroducing a trusted
orderer: that is ORDERING §1's lemma and SPEC §2.5's FORCED
line, and no construction inside Scenario A moves it. What
engineering delivers is the bound above — a 6–25 block window,
zero cascade under the spend-final-only default, visible
inherited risk under override, and a priced self-finalization
shortcut. The ruling R1 asks the maintainer to confirm that
Bitcoin-speed in-layer finality (not instant finality) is the
product requirement, and to ratify or amend the two genesis
constants that set the window, `FINALITY_MIN_DEPTH` = 6 and
`DA_WAIT_BLOCKS` = 12.

---

## 2. D2 — Stall / death of the registry

### 2.1 The degradation path

Registry "death" decomposes into events a parser can actually
observe, each with its own path. None is terminal:

| Event | Transfers | Deposits | Holder-only exit |
|---|---|---|---|
| One publisher stops | Others seal; or holders self-publish (SPEC §3.2) | Same | Unaffected |
| All current publishers stop | Queue until any interested party anchors a batch-of-one at §5 prices; epochs do not advance and no state is lost — `S_e` is re-derivable from anchored hashes plus retained bytes (SPEC §3.3) | Vault funding on L1 proceeds (it never needed admission, SPEC §1.1 U3); admission waits for the next batch | Unaffected |
| All mirrors stop serving | Finality judgements stall at `UNKNOWN-STATE`; record parties serve their own batches under the retention duty; new-spend construction needs one honest byte source | Same | Unaffected |
| A batch's bytes kept by nobody | That epoch's transfers degrade to liquidity loss for their notes (cannot prove lineage onward); backing untouched; full-tier pricing of removal in SPEC §5.5 | Vault remains exitable by its named holder | Unaffected |
| Bitcoin stalls or censors anchors generally | Queue with every other transaction class | Same | Delayed like any L1 spend — inherited assumption, not a registry property (SPEC §0.3) |

The load-bearing sentence is SPEC §3.1's: there is no event
of the form "the registry has died" distinguishable by any
parser from "no valid batch has been anchored lately," and
the second is always curable by one interested party.
Takeover is not a ceremony — it is the next anchor from new
hands (SPEC §3.2), and even a sealed-but-stuck batch can be
re-anchored byte-identically by a stranger, because the
`batch_hash` does not name its publisher.

### 2.2 Exit untouched — at every point

SPEC §4.3 proves registry-independence of the holder-only
exit by input enumeration: the exit needs the vault outpoint,
the script, the holder's key, and the nullifier — all
positioned with the holder before any registry event — and
consults no batch, anchor, root, publisher, or fork-choice.
This pass verifies the proof holds at each lifecycle point a
holder can occupy when death occurs, because "at every point"
is where exit proofs usually leak:

1. **Vault funded, deposit never admitted** (death before
   inclusion): the depositor funded the vault directly and
   holds the named holder key; the exit path is complete
   before the registry ever learns the vault exists.
2. **Deposit admitted, note unspent:** identical — admission
   added circulation, not custody.
3. **Note spent onward, transfer provisional or final,
   vault still names the original holder:** the *vault-named
   holder's* exit is untouched. The recipient's position is
   the disclosed `ROTATION-PENDING` one: their claim on the
   BTC runs through rotation, which needs vault operators
   (or, under the NQ variant, the sender) — a vault-layer
   dependency that predates the registry and is unchanged by
   its death in either direction. Stating this boundary is
   part of the resolution: registry death neither creates
   nor worsens it.
4. **After rotation to the current holder:** the new vault
   names them; case 1 applies again.
5. **Mid-exit (exit transaction broadcast, unconfirmed):**
   fee bumping is the holder's own act on their own
   transaction; no registry object can pre-burn the note
   against it, because only an authenticated pair-spend *of
   this vault* publishes an effective nullifier (SPEC §4.3),
   and this vault spends only with the holder's key on every
   live path.

Two honest caveats belong to the proof's scope, inherited
from FORCE-EXIT and restated so the RESOLVED verdict cannot
be quoted wider than it holds: the exit waits for its
timelock (`CLTV_T` under the FE §9.3 base) and assumes some
miner includes a fee-adequate transaction; and it covers the
vault-*named* holder, which is why point 3 above is phrased
as it is.

**RESOLVED.** Construction: identity-free acceptance (SPEC
§3.4 audits every input and finds no publisher slot),
permissionless takeover by next anchor, retention duties that
make batch keepers grow with usage, and the input-enumeration
exit proof verified point by point above. Residue, quantified:
publication pauses for exactly as long as no interested party
spends one anchor fee (340–51,000 sats across the modelled
feerates, estimate) — a market condition with a standing
one-party cure, while exits never wait on it at all.

---

## 3. D3 — Censorship of a nullifier batch

### 3.1 What "permissionless in practice" must show

It is easy to say assembly is open and hard to make it true in
practice. Three barriers could quietly re-centralize it even
though SPEC's acceptance rule never asks who published: entry
cost (too expensive to bother), discovery (nobody knows whom
to submit to, or an index becomes a gatekeeper), and cold
start (self-assembly needs state a new holder does not have).
SPEC §4 bounds the censorship window at 30 blocks worst case
assuming the holder can self-publish; this section supplies
the missing mechanics that make that assumption hold for an
ordinary holder, and prices each barrier.

### 3.2 Entry cost, discovery, self-assembly

**Entry cost of becoming an assembler** (all figures
estimates from SPEC §6 anchors):

| Requirement | Cost | Permission needed |
|---|---|---|
| Parser + Bitcoin node view | Hardware the party likely runs already; replay CPU about 4.3 s per 64-transfer epoch single-threaded (SPEC §6.6) | None |
| Batch storage if mirroring | About 2.0 GB/year at a sustained 64 transfers/hour (SPEC §6.6) | None |
| BTC working float for anchor fees | One anchor is about 170 vB: 340 sats at 2 sat/vB, 3,400 at 20, 51,000 at stress 300; change must clear P2TR dust (330 sats at default relay, per `FEES.md`) | None — no bond, stake, allowlist, or identity anywhere in SPEC §1.5 |
| Keys | An ordinary BTC funding key for one's own anchor fees. It authorizes nothing; swapping funders changes no outcome (SPEC vector T7) | None |

That is the entire bill. The meaningful comparison is with
barriers this design *refused*: a bond would need an enforcer
to slash it, an allowlist would need a list-keeper, and
either recreates the gatekeeper unbundling removed. Entry at
anchor-fee prices means the marginal censor must out-refuse
every current *and future* assembler plus every victim —
which is why the equilibrium is multiple concurrent standing
publishers under any real demand (SPEC §3.2): each added
publisher cuts its own users' latency and cannot be excluded
by the others.

**Discovery without a directory authority.** Anchors are
self-advertising: `MSC2` payloads carry the 8-byte `pool_tag`
derived from `pool_id` (SPEC §1.2.1, reusing the `MSC1` scan
key in `PRIVACY-FOUNDATION.md` §2.3), so any wallet scanning
the chain learns, for free, which funding keys anchored
recent epochs and at what cadence. The construction added
here is a **chain-derived assembler directory**: wallet
software maintains the empirical set "funding keys that
anchored a governing or candidate batch in the last N epochs,
with observed inclusion behaviour for records this wallet
submitted," purely from its own chain view. Submission
endpoints themselves travel out-of-band (SPEC §1.6 leaves
transport unspecified by design), but the directory solves
the trust half of discovery: a listed assembler is one whose
past batches *this wallet verified govern*, and a malicious
directory entry can at worst not-publish — the same failure
as any censor — because submitted records are self-verifying
bit-copies that reveal nothing beyond what publication itself
reveals. No signed registry of assemblers exists or is
needed; anyone can also announce an endpoint in any medium,
and the chain, not the announcement, is what wallets score.
Submission policy (SHOULD): submit each record to at least
three directory assemblers plus retain it locally; declare
suspected censorship after `ESCALATE_AFTER` = 12 blocks
absent from governing batches (SPEC §4.2), then escalate
automatically.

**Holder self-assembly (the floor under everything).** SPEC
§2.4 is the procedure; the co-requisites that make it
realistic for a cold holder are: the record itself (already
constructed; re-verifies against later state because note
lists are append-only), the governing root (public from
anchors), and — only for constructing a *new* spend, not for
anchoring an existing record — ring data from governing
batches. A wallet that has been syncing holds that data under
the retention duty; a cold wallet needs one honest byte
source among all keepers, and every source's bytes are
checked against anchored hashes, so the worst a bad source
does is waste a fetch. Total simultaneous refusal by every
keeper of history is the hash tier's stated liveness bound
(ORDERING §3.4); it still does not reach the exit (§2.2), and
its removal is the priced full tier of SPEC §5.5.

### 3.3 Economics without a toll

The FinCEN boundary set for this job: no fee charged *by the
protocol* for a privacy service. The design stays inside it
structurally, not by labelling. No record carries a fee
field, no validity clause reads a payment, and no assembler
can enforce a charge against backing (SPEC §1.1 U2/U3 forbid
the shapes that would make fees collectible from vaults).
What exists instead is reimbursement for a commodity task —
paying a Bitcoin miner fee and serving bytes — negotiated
out-of-band between submitter and assembler, in a market
whose price is capped from above by the victim's own option
to self-anchor at cost. A toll is a charge one cannot route
around; here the route-around is one anchor fee and no
one's consent, so no assembler, and no cartel of current
assemblers, occupies a toll position. Assemblers who charge
nothing (subsidy, self-interest, churn) and assemblers who
charge per record compete in the same acceptance rule, and
the protocol is indifferent between them — which is the
property the boundary actually needs.

### 3.4 The bounded window, with the ladder priced

SPEC §4.2's ladder and SPEC §4.4's arithmetic stand, now with the
mechanics above filling rungs 1–2: wait one cycle (cost 0);
resubmit across the directory (inclusion share about 53 sats
at batch 64 and 20 sat/vB, estimate); self-publish (one
anchor, 3,400 sats at 20 sat/vB, estimate); L1 rotation for
backing revocation (about 3,960 sats); holder-only exit
(about 4,700 sats) — reaching finality in at most
12 (escalation wait) + 1 (inclusion) + 5 (remaining depth) +
12 (only if a rival candidate must expire) = **30 blocks
worst case, 18 without DA expiry**, from submission height,
with no publisher having cooperated. Miner-level exclusion
of `MSC2` anchors specifically is possible (the payload is
visible for scannability) and is answered the way Bitcoin
answers it: any non-censoring miner plus fee adequacy, with
sustained majority censorship outside the inherited
assumption for rotations and exits too.

**RESOLVED.** Construction: identity-free acceptance, entry
at one anchor fee with no bond or permission, chain-derived
discovery that no party administers, holder self-assembly
from data the holder already has, and a protocol that
charges nothing and therefore operates no toll. Residue,
quantified: non-miner censorship survives only as a bounded
delay of at most 30 blocks under the default parameters,
buyable down at one self-paid anchor fee, and it never
reaches the BTC.

---

## 4. D4 — Privacy surface of published batches

### 4.1 What publication leaks, stated exactly

Per epoch and denomination, a batch reader learns the new
commitments with their note public keys and opaque envelopes,
the spent nullifiers, the ring index sets used, deposit
linkage to vault outpoints, and counts `c(e)` created /
`s(e)` spent. They do not learn which commitment any
nullifier spends (Triptych unlinkability), amounts, recipient
identities, or any holder identifier — batch data contains
none to link (SPEC §5.2 rule C4). Against the ruling's exact
wording — no added linkability between notes and *holders*
beyond FE §5's disclosed exit-time leakage — publication adds
nothing. The honest residue is note-to-note and note-to-epoch
*structure*, which matters the moment an adversary intersects
it with holder-side knowledge from outside (being a
counterparty, watching an exit, knowing when a victim was
paid). This section owes three things the tasking named: the
mitigation set, its limits, and the per-epoch anonymity-set
math, including the cross-epoch shrinkage SPEC §5.4 began.

### 4.2 The mitigation set (and why parts cannot be validity)

SPEC §5.2 fixes the structural rules: C1 denomination
uniformity (per-denomination trees and rings; transfers are
1-in/1-out same-denomination, so the denomination is the
partition of every anonymity statement); C2 shape uniformity
(fixed ring size 64, fixed envelope length, fixed arity —
record length carries no signal); C3 hash-sorted record order
(submission order unrecoverable beyond epoch); C4 no
free-form surface (no memos, timestamps, fees, or addresses
in records); C5 cadence regularity (fill-or-timeout sealing
makes a batch an interval fact, not a timestamp); C6
cardinality buckets {16, 32, 64, 128} topped up with churn —
valid self-transfers indistinguishable from payments.

Two limits are forced, not chosen, and stating them is part
of the resolution attempt. **Minimum batch size cannot be a
validity rule:** a floor would let a censor veto a victim's
finality by refusing to let them count toward it, and would
halt the system outright at low usage — D1's
self-finalization guarantee requires batch-of-one to be
valid and potentially governing (SPEC §5.3). Cardinality is
therefore bought with queueing and churn where demand exists
and is visibly absent where it does not; wallets must say so
in the self-finalize flow (a batch-of-one announces exactly
when one transfer happened, though not from whom, to whom, or
spending what beyond its ring). **Publication timing cannot
be hidden for free:** the activity-triggered default reveals
in which ≤6-block windows activity occurred; the
constant-rate profile (seal every `CADENCE_CONST_BLOCKS`,
empty batches included) hides existence-of-activity at a
priced subsidy — at one seal per 6 blocks and 20 sat/vB,
about 81,600 sats/day of empty-anchor fees whoever volunteers
pays (SPEC §6.3, estimate; six times that per-block). Timing
privacy is thus a funded operational choice, ratification
item in §6, not a default the format can smuggle in.

### 4.3 Per-epoch anonymity-set math

Notation per denomination (subscript dropped, as in SPEC
§5.4): `N` notes ever created (rings sample this list; spent
commitments remain in it), `L` live notes, `R` ring size
(64 at profile), epoch `e` creating `c(e)` and spending
`s(e)`. Every number below is a **candidate-set upper bound
or conditional estimate for structure comparison** — FE §5's
"no anonymity-set number is claimed" prohibition applies to
all of them, and intersecting multiple observations only ever
shrinks sets.

1. **Unconditioned bound (batch observer only).** A nullifier
   spent in epoch `e` corresponds to one of its record's `R`
   ring members, all created strictly before `e`:

   ```
   A_uncond(e) <= min(R, N_before_e)            [= 64 at profile]
   ```

   Epoch knowledge alone does not reduce this. For scale:
   the federation status quo gives the same `R` bound to
   chain observers but candidate set **1** to its operators,
   who see the served transfer graph (FE §9.1); an
   L1-rotation transfer gives 1 unbatched and at most batch
   size batched. The registry equalizes observers at `R` and
   gives nobody 1 by role.
2. **Creation-cohort conditioning.** Suppose the adversary
   knows from outside that the spent note was created in
   epoch `e0` with cohort size `c(e0)` (exit linkage gives
   this for genesis notes; a paying counterparty knows it
   for notes they sent). Under uniform decoy sampling from
   `N`, the expected number of *other* same-cohort decoys in
   the ring is the hypergeometric mean:

   ```
   E[same-cohort decoys] = (R - 1) * (c(e0) - 1) / (N - 1)
                         ~= (R - 1) * c(e0) / N     (estimate)
   ```

   At `R` = 64 and steady cohorts `c` = 64 (SPEC §5.4's
   worked points, recomputed on the exact form above):
   `N` = 640 → about 6.2 (conditioned
   set about 7); `N` = 6,400 → about 0.62 (set about 1–2 —
   the true note is usually its cohort's only ring member,
   so the adversary effectively names it); `N` = 64,000 →
   about 0.06 (set about 1). The direction is the finding:
   with fixed epoch sizes, pool growth *worsens*
   epoch-conditioned anonymity toward 1 under uniform
   sampling even as the unconditioned bound stays 64. Two
   levers move it, both priced: larger epochs (`c` grows
   linearly into the numerator, at latency cost via longer
   fill times) and age-biased sampling (next item).
3. **Age-biased decoy mitigation (wallet policy, SHOULD).**
   Ring indices encode creation order, so wallets should
   bias decoy selection toward notes temporally close to
   the spent note, driving same-window membership toward
   `R` and the conditioned bound back toward the
   unconditioned one. The dual cost is exact: the ring's
   index span then estimates the spent note's creation
   window (width `W` epochs, the policy's sampling window),
   and mixing degrades at pool edges (newest notes have few
   same-age peers). No sampler is mandated, because parsers
   cannot enforce one and a mandated distribution is
   fingerprintable. Net: per-spend conditioned candidate
   sets live in the range about 1 to `R`, placed by load
   and wallet policy — disclosed, not hidden:

   ```
   A_cond ~= 1 + (R - 1) * c_window / N_window   (estimate)
   ```
   where the window terms replace pool-global terms under
   age-biased sampling.
4. **Cross-epoch elimination (set shrinkage proper).** Ring
   membership is public forever at the hash tier's retention
   and permanently at the full tier, so later knowledge
   retroactively narrows earlier rings. The channel is
   narrow and worth naming precisely: a nullifier alone
   never identifies its commitment, so elimination requires
   an *external* commitment↔nullifier link — an
   authenticated exit pair (which publicly binds one genesis
   note's nullifier to one vault), or counterparty knowledge
   of one's own spends. Let `p` be the fraction of a ring's
   decoys that become known-spent-elsewhere over the
   adversary's observation horizon. Then:

   ```
   E[candidates after elimination] ~= 1 + (R - 1)(1 - p)   (estimate)
   ```

   At `R` = 64: `p` = 0.25 → about 48; `p` = 0.5 → about 33;
   `p` = 0.9 → about 7. A mass exit is the extreme: each
   public exit reduces `L` by one and attributes one
   nullifier, and as `L` → small every bound above collapses
   toward `L` itself — FE §5's disclosed tail behaviour,
   unchanged in structure by the registry. Repeated spends
   by one holder compound items 2–4 across their own rings
   (intersection of windows), which is why churn under fresh
   note keys and payout-address rotation remain wallet duties
   rather than protocol promises.
5. **Timing and counts.** Per epoch the observer learns
   `c(e)` and `s(e)` within one cadence window
   (activity profile) or one scheduled window (constant-rate).
   Finer per-transfer timestamps do not exist in the data.
   Submission timing visible to a receiving assembler is
   transport metadata (item 6).

6. **Deliberately not neutralized here.** Network-layer
   metadata — submission source, fetch patterns revealing
   which batches a wallet wants, submit-to-seal timing at
   one publisher — is outside the validity surface (SPEC
   §5.6). Because published artifacts carry no holder
   identifiers, transport is the *only* place such linkage
   can be introduced, which is a smaller surface than the
   batch format; anonymous submission/fetch transports and
   cover fetching are deployment requirements for a
   production client, not registry clauses.

### 4.4 Net comparison, honestly read

The registry trades the federation's privileged-observer
term (operators at candidate set 1, everyone else at `R`)
for a uniform public-structure term (everyone at `R`
unconditioned, 1-to-`R` conditioned, exact epochs public).
It dominates rotation-only transfer privacy at any load
where rings exceed rotation batches. It does **not**
dominate the federation against non-operator adversaries:
exact creation and spend epochs for every note are new
public structure FE §5 did not publish (it disclosed only a
lower bound at exit, for exiters). The ruling's letter — no
note↔holder link added — is met; the epoch term is the price
of *public* ordering, because a log everyone must replay to
verify is a log everyone can read. Hiding epochs from
readers while keeping replay public would require the batch
contents themselves to be opaque to verifiers, contradicting
the validity-carrying design ORDERING §3.3 chose; the named
alternative frontier is validity proofs over encrypted
state, which is a different proof stack than A-PROOF and
outside every standing ruling for #306.

**INHERENT — ruling item R2.** Public per-epoch cohort
structure is inherent to a publicly replayed ordering log
under the current proof stack: mitigations C1–C6, buckets,
churn, age-biased decoys, and the constant-rate profile move
the conditioned candidate set within the 1-to-64 range and
price the timing term, but none removes epoch disclosure,
and no anonymity-set guarantee may be claimed. R2 asks the
maintainer to rule that this trade — killing the
privileged-observer term at candidate set 1, in exchange for
public epochs with the §4.3 math on the record — is
Scenario A's accepted privacy shape, and to choose the
cadence profile (activity-triggered at zero idle cost, or
constant-rate at the stated subsidy).

---

## 5. D5 — Cost at the ruled cadence

### 5.1 The anchor and the per-transfer share

Ruled cadence: a sealing opportunity **every block when
state exists** (pending records), fill-or-timeout — seal at
`BATCH_TARGET` = 64 transfers or when the oldest pending
record reaches `T_BATCH_BLOCKS` = 6 blocks, and anchor
nothing while idle (SPEC §2.3). The anchor is one `MSC2`
transaction, about 170 vB (estimate: `FEES.md`'s measured
154 vB P2TR 1-in–2-out baseline with the 48-byte payload
output substituted, SPEC §6.1), independent of batch size at
the hash tier because batch bytes live off-chain. Hence the
whole cost model is one division:

```
per-transfer share (sats) = 170 vB x feerate / transfers_in_batch   (estimate)
```

| Batch size | 2 sat/vB | 20 sat/vB | 300 sat/vB (stress) |
|---:|---:|---:|---:|
| 1 (self-finalized) | 340 | 3,400 | 51,000 |
| 16 (bucket) | about 21 | about 213 | about 3,188 |
| 32 (bucket) | about 11 | about 106 | about 1,594 |
| 64 (`BATCH_TARGET`) | about 5 | about 53 | about 797 |
| 128 (`BATCH_MAX_TRANSFERS`) | about 3 | about 27 | about 398 |

Feerate columns are the design's standing anchors: 2 and 20
sat/vB from `POC-MEASUREMENTS.md` §1, 300 sat/vB the
multi-day stress episode of FE §9.7. Two structural facts
carry the model: the per-transfer share *falls* exactly as
batches fill (there is no per-record L1 term to floor it),
and total registry L1 spend is proportional to epochs of
activity, never to elapsed time — an idle pool costs zero.
Non-L1 running costs are priced so anchors are not mistaken
for the whole: verifier CPU about 4.3 s per 64-transfer
epoch single-threaded from the measured 67.4 ms ring-64
proof verification (SPEC §6.6, parallelizable), mirror
storage about 2.0 GB/year at 64 transfers/hour sustained
(3,590 B measured M2 transfer size), wallet storage in the
KiB–MiB per active year range.

### 5.2 Who pays

SPEC §6.2's allocation, with the §3.3 no-toll argument
attached: the anchorer fronts the miner fee from their own
inputs (nobody can be made to anchor); batch contributors
reimburse the anchorer on whatever out-of-band terms their
submission carried, with the equal split above as the market
default and any surplus or deficit being the publisher's
margin or subsidy — there is no in-protocol fee rail, no
fee field in any record, and no claim on any vault;
self-finalizers pay their own anchor in full and owe nobody
(they may carry strangers' records gratis); import-only
batches are paid by their importer, though imports normally
ride activity batches at negligible marginal share since the
L1 pair's protection is effective from L1 confirmation
before any import; churn is paid by its volunteer like any
record. A settlement rail (ordinary BTC, Lightning, account
credit) is a deployment detail whose total failure degrades
to §3's censorship ladder, where it is already answered.
Because self-anchoring at cost is always open, the market
price of inclusion is capped at one own-anchor fee; that cap
is what makes assembler economics a commodity market rather
than a protocol toll on a privacy service.

### 5.3 The fee-spike failure mode: delay, enlarge, or pay — never unsafe

Correctness has no fee-solvency condition, because the
system has no treasury: an unanchored batch is an unpublished
batch, and every safety property (validity, fork-choice,
exit) is independent of whether anyone anchors. What a fee
spike moves is *which* of three responses each participant
elects, and the construction added here is a stated band
policy so the election is predictable from `pool_id`-level
parameters rather than improvised per publisher. Bands are
policy inscribed alongside the cadence parameters (SPEC
§1.2.1's policy-in-genesis treatment); a batch sealed
outside them is valid regardless.

| Feerate band (publisher's next-block estimate) | Standing behaviour | Finality consequence |
|---|---|---|
| At most 20 sat/vB | Ruled cadence as §5.1: seal at fill 64 or timeout 6 blocks, target next block, RBF after 2 unconfirmed blocks | §1.5 windows (7–13 blocks standing) |
| 20–100 sat/vB | Raise effective fill toward `BATCH_MAX_TRANSFERS` = 128 before sealing; timeout stretches to at most 2 x `T_BATCH_BLOCKS` = 12 blocks; RBF as above | Worst standing finality grows by at most 6 blocks (the added timeout); per-transfer share at worst about 27–133 sats (128-batch at 20–100 sat/vB, estimate) |
| Above 100 sat/vB (stress) | Seal only full 128-batches or at a stretched timeout of at most 4 x `T_BATCH_BLOCKS` = 24 blocks, whichever first; publish sealed bytes widely so any holder can re-anchor the identical `batch_hash` at its own feerate | Standing worst case grows by at most 18 blocks over §1.5; any individual holder can exit the band policy instantly by self-anchoring (51,000 sats at 300 sat/vB, estimate) |

The stated bound the tasking asked for is therefore three-
part. **Delay bound:** under a band-conforming publisher,
stress feerates add at most 18 blocks (about 3 hours at
target spacing, estimate) to worst-case standing finality,
because the stretched timeout is capped, not open-ended —
and the cap is a promise users can audit against the chain
and abandon via self-anchoring the moment it is broken,
since cadence is policy they measure, never validity they
trust. **Price bound:** finality is always purchasable
immediately at the current market price of about 170 vB;
nobody's willingness-to-pay decision can be made for them,
and equally nobody can be priced out by an intermediary's
markup because there is no intermediary in the self-anchor
path. **Safety bound:** none of this touches exits,
rotations, or already-final notes — an epoch that never
anchors never happened, and the notes it would have ordered
remain spendable in a later epoch byte-identically (records
bind no epoch, SPEC §1.3.3), so a multi-week fee episode is
a pause in circulation, not an unwind.

One spam term belongs in the model: forcing parsers to
screen one invalid candidate costs the attacker one anchor
fee (340 sats at low feerates) against bounded cheap-screen
work (SPEC §1.5.5). No bond raises that floor, deliberately:
a bond needs an enforcer.

### 5.4 The denomination floor is the economic bound

Fee spikes become a *correctness-of-purpose* failure only
when a note's face value approaches its lifecycle fee total
— then rational holders neither anchor nor exit, and small
notes strand economically (never cryptographically). SPEC
§6.5's floor rule is the stated bound against it, and this
pass adopts its arithmetic unchanged:

```
D_min >= 10 x (stress anchor share + stress exit cost)        (estimate)
      >= 10 x (about 797 + about 70,500) = about 713,000 sats
```

i.e. the smallest denomination should exceed roughly
700,000 sats (about 0.007 BTC) for a full stress-feerate
lifecycle to cost under about 10% of face — with the exit
term (about 235 vB whole-transaction, SPEC §6.1) dominating
the anchor share by two orders of magnitude, so this floor
would bind with or without a registry. The example profile
{0.01, 0.1, 1.0 BTC} satisfies it and keeps denominations
few, which §4.3's math wants; adding 0.001 BTC (100,000
sats) is format-legal and fails only this recommended
margin — a deployment that chooses it records, on its face,
that its smallest notes are fair-weather instruments whose
holders wait out congestion. Remainders under `D_min` never
enter vaults and are the depositor's ordinary change.

**RESOLVED.** Construction: a per-block-when-active cadence
whose whole L1 cost is one about-170 vB anchor per epoch,
amortizing to about 3–800 sats per transfer across the
tabled batch sizes and feerates; an allocation rule with no
protocol fee rail and a self-anchor price cap; a capped
fee-band policy bounding stress delay at 18 added blocks
standing and zero for anyone who self-anchors; and a
denomination floor (about 713,000 sats at the recommended
margin, estimate) below which the fee-spike failure mode is
excluded by construction. Residue, quantified: a fee-market
exposure identical in kind to Bitcoin's own — removable
only by not anchoring, which is the trusted-orderer design
this specification exists to replace.

---

## 6. Ruling items returned to the maintainer

Only INHERENT verdicts and their parameter choices return
as rulings. RESOLVED sections need parameters *ratified*
(SPEC §9 lists the genesis [ratify] items — denomination
table within §5.4's floor, `asset_id`, operator key set or
NQ base, `H_act`, envelope profile, `CLTV_T` schedule) but
no shape decision.

- **R1 (from D1, INHERENT).** Confirm Bitcoin-speed finality
  as the product requirement: in-layer finality at anchor
  confirmation depth (6–25 blocks as tabled), provisional
  states never labelled final, spend-final-only as the
  wallet default with explicit override. Ratify or amend
  `FINALITY_MIN_DEPTH` = 6 and `DA_WAIT_BLOCKS` = 12. A
  requirement for pre-confirmation finality would flip the
  entire basis to a trusted or bonded orderer (ORDERING
  §5.3) and must be ruled as such if wanted — it cannot be
  reached by relabelling.
- **R2 (from D4, INHERENT).** Rule the privacy trade:
  privileged operator visibility at candidate set 1 dies;
  public per-epoch cohorts with conditioned candidate sets
  in the 1-to-64 range (§4.3) are the accepted shape, with
  no anonymity-set guarantee claimed publicly. Choose the
  cadence profile: activity-triggered (zero idle cost,
  activity windows visible) or constant-rate (existence of
  activity hidden at about 81,600 sats/day at 20 sat/vB and
  hourly-equivalent sealing, estimate, funded by whoever
  wants the cover).
- **R3 (parameter, from D5).** Ratify the denomination
  floor rule (§5.4) and the table inside it, thereby ruling
  on the record whether sub-floor denominations exist as
  disclosed fair-weather instruments.
- **R4 (sequencing, from D1/D2 tails).** The hash tier's
  late-bytes finality tail (§1.4) and keeper-dependent
  availability both close under the full on-chain data tier
  at about 790–906 vB per transfer (estimate). Decide
  whether to commission that tier's data carrier jointly
  with `SHIELDED-CONSENSUS-POOL.md` §5's open carrier job
  now, or run hash-by-default with tier escalation as the
  response to observed withholding (SPEC §5.5 composes
  both under one acceptance rule).

## 7. Implementation consequences (delta to SPEC §8)

SPEC §8's invariant list I1–I6 and vectors T1–T14 stand.
This pass adds three conformance burdens an implementation
must demonstrate before either document may be cited as
built, under the repository's two-verdict posture:

- **T15 Provisional cascade.** Script a rival-batch loss
  over a 3-hop provisional chain: every derived note reports
  `ORPHANED`, `provisional_depth` recomputation matches at
  each handover, and a default wallet refuses hop 1.
- **T16 Death drill.** With all publishers and mirrors
  killed mid-epoch in a regtest harness: holder-only exit
  passes at lifecycle points 1–5 of §2.2, and a stranger
  wallet resurrects publication by anchoring the next epoch
  from its own funds without any handover artifact.
- **T17 Fee-band behaviour.** Under simulated feerate bands,
  sealing follows §5.3's stretched timeouts within the
  capped delay bound, and a holder self-anchor during the
  stress band finalizes inside the §1.5 window.

Nothing here is a consensus change on `main`: the registry
is a parser-level construction over ordinary Bitcoin
transactions, specified for a feature branch behind the
standing activation discipline, and the Rust-first,
`std`-only rule for new layers applies to any implementation
of parsers, publishers, or mirrors under `rust/`.

## References

`REGISTRY-SPEC.md` (branch `muse/20261218-306-registry-spec`,
`6bbfe9b4a9`) — the specification this pass adjudicates: §1
registry function and acceptance rule, §2–§6 drawbacks D1–D5
first pass, §7 `T(C, P_H)` encoding, §8 vectors T1–T14, §9
ratifications. `ORDERING-CHALLENGE.md` (draft PR #421,
`00ac186b3b`) — §1 finality lemma, §3.3 validity-carrying
checkpoints, §3.4 data-availability tiers, §4 censorship,
§5 NON-CUSTODIAL verdict and its sensitivity conditions.
`QUORUM-CHALLENGE.md` (draft PR #419) via SPEC's citations —
§3.5 exclusivity proof, §5.2 surviving surface, §6 items.
`FORCE-EXIT.md` round 2 (draft PR #383, `743754a0ba`) — §5
privacy baseline, §8 maintainer decisions, §9.3
holder-mandatory vault and holder-only exit, §9.4 two
finalities, §9.7 fee and `CLTV` posture, §11 residue and
§11.3 claim boundary. On `main` today:
`doc/mastercoin/PRIVACY-FOUNDATION.md` §2.3 (48-byte `MSC1`
payload, `pool_tag`), `doc/mastercoin/FEES.md` (154 vB P2TR
1-in–2-out baseline, 43 B outputs, dust),
`doc/mastercoin/POC-MEASUREMENTS.md` §1 and §7 (2 and
20 sat/vB columns; fixed 96-byte envelopes),
`doc/mastercoin/design/SHIELDED-CONSENSUS-POOL.md` §4–§6
(measured M2 verify 52.6 / 67.4 / 124.1 ms at rings
16 / 64 / 256; sizes 3,136 / 3,590 B; full-tier
790–906 vB estimate); code surfaces as cited in SPEC
(`shielded_m2.rs`, `merkle.rs`, `wal.rs`). Bitcoin: BIP-65,
BIP-125, BIP-340/341/342. Public sources and this repo only.

---

*DESIGN — not built, not activated, not audited. Draft for
Muse QA and the independent second verdict; the same packet
goes to Gemini at its 19 Dec reset. Until an implementation
passes SPEC §8 plus §7 above under independent adversarial
review, FE §11.3 remains the strongest public claim for
#306.*




