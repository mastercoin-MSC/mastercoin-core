# Can Ordering Be Made Non-Custodial? — Ordering-Function Challenge (#306)

**DESIGN EVALUATION — not built, not activated, not audited. This
document answers a challenge; it does not adopt, amend, or supersede
any part of the design it evaluates.**

**Status:** Follow-up evaluation of `QUORUM-CHALLENGE.md` (draft
PR #419, verdict MIXED), written 17 Dec 2026 at the maintainer's
direction ("MIXED is not good enough" — a trusted **ordering**
function inside the design is not an acceptable resting state).
Base: `muse/20261217-306-quorum-challenge` on top of
`design/306-force-exit-complete` (PR #383 lineage);
`QUORUM-CHALLENGE.md` confirmed present at evaluation time, HEAD
`b060c007b7720859fe3bbef67b75c4c06f491aad` ("docs: #306
quorum-assumption challenge — evaluation (MIXED verdict)").
Job branch: `muse/20261217-306-ordering-challenge`.
**Second-verdict corrections (18 Dec 2026):** narrowed to answer
DeepSeek's independent second verdict (`306-SECOND-VERDICT.md`,
draft PR #445, findings F-O1–F-O4, F-A1–F-A2, F-S1, F-S3). The
NON-CUSTODIAL headline stands on the full tier; the hash-tier
safety claim, the "bounded by anchor fees" claim, the §5.2 scope
claim, the §4 ladder's floor, and the tier-choice framing are
corrected below. Where a gap was closed only downstream in
`REGISTRY-SPEC.md` (draft PR #422), the exact section is cited;
OC as exhibited does not contain those mechanisms.
Citation convention: §-citations are to `FORCE-EXIT.md` unless
another file is named; Q-numbers and references in the forms
"QUORUM §x" are to `QUORUM-CHALLENGE.md`; references marked
"below"/"above" or "this evaluation" are to this document's own
sections. Cost figures copied from those documents or from
`POC-MEASUREMENTS.md` / `FEES.md` /
`SHIELDED-CONSENSUS-POOL.md` keep their measured/estimate labels;
every new figure in §3 below is an estimate derived from those
anchors by stated arithmetic, and is labelled as such.

**Question.** QUORUM §5.2 isolated exactly one surviving
collective surface — an **ordering-and-publication function**
that totally orders shielded transfers so a nullifier spends
exactly once, serves the data wallets prove against, and
publishes attributable state roots (QUORUM Q7, with Q6's residue
inside it). Can that function be made **non-custodial** —
performed by anyone, verified by everyone, with equivocation
mechanically resolvable — or is trust in an orderer provably
forced?

**Standard.** The same test QUORUM applied, inherited from the
maintainer ("There has to be a mathematical way"): for each
ordering sub-function, either *exhibit* the object that makes
its performer a labourer rather than an authority (a parser
rule, a hash commitment, Bitcoin's own block order, a proof
anyone can check), or *prove* no such object exists under the
assumptions in §1 below and name the quoted assumption that
forces trust. A verdict that renames the quorum — sequencer,
coordinator, committee — without changing who must be trusted
does not count, and §5 below is graded against that rule.

**Claim boundary.** Nothing here strengthens any public claim.
The §11.3 boundary governs every statement in this document,
including the construction exhibited in §3 below: it is a
design exhibit under stated assumptions, not an implementation,
and no sentence here may be quoted as claiming a quorum-death
exit, a quorum-free pool, a non-custodial ordering layer in
production, or a privacy guarantee beyond what §11.3 permits.
Sections 9–12 and `QUORUM-CHALLENGE.md` are evaluated, not
redesigned: adopting anything exhibited below remains a
maintainer decision (§6 below).

**One-sentence form, quotable only under that boundary:**
ordering can be made non-custodial *for safety* **at the full
on-chain data tier** — the §3 exhibit there reduces every
ordering sub-function to labour plus liveness, verified against
Bitcoin-anchored, validity-carrying batches under a
deterministic parser fork-choice — while **at the hash tier,
equivocation resolution additionally requires a DA-wait/demotion
rule that OC does not exhibit** (§3.1, §3.4, §5.1 O4/O5), at two
further stated prices: receipt finality waits for anchor
confirmation instead of an orderer's acknowledgement (§1, §4),
and data availability is either paid for on L1 or supplied by
untrusted mirrors whose *total* failure delays but cannot
falsify — whose *selective* failure is precisely the hash-tier
gap (§3.4).

---

## 1. Assumptions, definitions, and the one impossibility that survives

Every "exhibited" and every "forced" below is relative to
QUORUM §1's assumption list, adopted unchanged: **A-SCRIPT**
(stock Script/Tapscript; no covenants or introspection),
**A-BTC** (Mastercoin consensus cannot move real BTC; no
consensus change assumed for #306), **A-PROOF** (the existing
Triptych / 64-bit Bulletproofs / surjection / Schnorr-balance
stack, zero trusted setup — **including exactly one canonical
nullifier per note, a deterministic function of its spend
secret**; OC clause (ii) in §3 is meaningless without it, §5.3
below), **A-DENOM** (fixed denominations,
batched vault creation), **A-LIVE** (the exit case assumes no
live party beyond holder and miner), **A-THREAT** (up to 2-of-3
operators actively malicious and live from day one, §9.1). Two
further inheritances are load-bearing here and are stated so
they cannot be mistaken for new results:

- **Unbundling (QUORUM §5.2) is a prerequisite, not a finding
  of this evaluation.** "Orderer" below means *whoever performs
  the §2 sub-functions*, holding — per QUORUM §3.1–§3.3 and
  §5.2 — **no vault key, no spend authority, and no seat in any
  vault script**. Where the current §9.3 design bundles the
  orderer with vault co-signers, the safety column of §2 below
  says so separately; this challenge grades the ordering
  function itself, and QUORUM already graded the bundle.
- **Bitcoin liveness (§9.1) is inherited, not solved.** "Some
  miner includes a fee-adequate, standard transaction within
  the reaction window"; sustained majority-hashrate censorship
  is out of scope there and here. Any construction anchored to
  Bitcoin inherits exactly this assumption and no stronger one.

**Definitions.** A sub-function is a **safety** trust if a
malicious performer can steal vaulted backing, make one note's
value finally acceptable twice (double-spend), or permanently
strand an honest holder's funds. It is a **liveness** trust
only if the worst a malicious performer can do is delay,
censor, or raise the price of progress while a holder-accessible
fallback exists. **Final** acceptance of a transfer means
QUORUM §3.5's definition: at acceptance time, no execution
exists in which the same note value is also finally accepted by
another recipient. A performer reduced to **labour** is one
whose output every verifier recomputes or proof-checks before
relying on it, so a wrong output is *rejected*, not *obeyed*.

**Lemma (instant finality is trust-forced; confirmed finality
is not).** QUORUM §3.5 proves no holder-only predicate gives
final acceptance of an off-chain transfer before the competing
claims meet in a common ordering (the two recipients' views are
symmetric over sender-supplied data, chain data, local state,
and local proof verification). Corollary for this challenge:
any acceptance rule that calls a receipt final *on the
orderer's acknowledgement, before any Bitcoin-ordered record
of it confirms* makes that acknowledgement load-bearing — the
orderer can acknowledge two conflicting spends to two isolated
recipients and both predicates accept. No parser rule,
commitment, or validity proof removes this, because before
confirmation there is no common record for the two predicates
to consult; the proof is §3.5's, unchanged. Conversely, the
lemma says nothing against finality *at* a Bitcoin-ordered
record: Bitcoin block order is itself the common ordering
§3.5's first corollary names. **The entire question of this
evaluation is therefore whether finality-at-confirmation can
be delivered with the orderer reduced to labour.** A product
requirement of final-before-confirmation receipts would flip
the verdict to TRUST-FORCED on this lemma alone; §5.3 below
quotes the exact wording that would force it and prices
relaxing it (confirmation latency). Nothing in §9–§12 or
QUORUM states that requirement — §9.4 prices intra-epoch
receipts as disclosed provisional exposure (R-A3), and QUORUM
§6 item 1 explicitly leaves "final-without-L1-rotation" to the
maintainer as a product decision, not a design axiom.

## 2. Decomposition of the residue: five sub-functions

QUORUM §5.2 states the residue as one surface with four duties
(accept records; totally order them; serve note/nullifier data
or proofs against published roots; publish attributable roots).
Split for attack, it is five sub-functions. "Current design"
means §9.3/§12 as QUORUM inventoried it (Q6 + Q7): quorum-signed
`MSC1` checkpoints — 48-byte payload `"MSC1" || pool_tag_8 ||
epoch_u32 || state_root_32` (`PRIVACY-FOUNDATION.md` §2.3), the
root committing to the incremental Merkle note tree plus a
Merkle root over the sorted nullifier set — with the federation
holding the note list, nullifier set, and transfer graph
(§9.1, §9.6), and the *signed checkpoint, never the anchor
alone*, as wallet evidence (§6 item 4; part-d A7 as carried
into §9.6).

| # | Sub-function | Where the current design assigns it |
|---|---|---|
| O1 | **State-root commitment:** computing the per-epoch root over note commitments + nullifier set and committing it on L1, so all wallets share one reference state | §3; §6 item 4; §9.6 second bullet; QUORUM Q6 |
| O2 | **Transfer sequencing:** admitting shielded transfers into one total order, so conflicting spends of one input cannot both take effect | §9.5; §9.6 third bullet; QUORUM Q7 ("orders off-chain transfers so a nullifier is spent once") |
| O3 | **Nullifier-set publication:** making the spent-nullifier set (33-byte Triptych linking tags, `[u8; 33]` in `shielded_m2.rs`) — or proofs against its root — available and binding, so "already spent" is checkable | §9.5 pair rule; §9.6; §10.3–§10.4 (claim challenges consume it); QUORUM Q7 |
| O4 | **Data availability for wallet proofs:** supplying note-commitment and nullifier tree data — decoy rings, membership paths, binding proofs — that wallets need to *construct* A-PROOF transfers and verify receipts | §9.6 third bullet; §11.1 R-A4; QUORUM Q7 + §4.1 item 2 (no served decoy set) |
| O5 | **Equivocation detection / resolution:** handling two conflicting roots or orders for one epoch — today detection only ("detectable by anyone holding two signed checkpoints… detection, not prevention", §9.6) | §9.6 second bullet; §10.4; §11.1 R-A5; QUORUM §3.4 (Q6) |

Per sub-function, the safety/liveness split — first under the
current design (bundled orderer = the 2-of-3 federation), then
the question §3 below must answer:

- **O1 (root commitment).** *Current:* authenticity is already
  void under A-THREAT — the malicious pair can sign a checkpoint
  whose root contains whatever serves the attack (§10.4,
  QUORUM §3.4) — so the signature buys attribution only. A
  malicious root cannot by itself spend any §9.3 vault (no
  operator-only path exists; §9.3), so O1 alone **cannot steal**.
  It can mislead a wallet that skips verification into accepting
  a mis-issued or double-assigned note (§9.6 A9; R-A5) — a
  safety failure *for that wallet's receipts*, bounded by the
  T4 verify-before-acceptance rule (§9.3, §9.6). Refusing to
  publish roots is pure delay. *Question:* can the root become
  a value every verifier recomputes, so a wrong root is ignored
  rather than merely attributable?
- **O2 (sequencing).** *Current:* this is QUORUM §3.5's core.
  The federation's order is the only thing making an off-chain
  receipt exclusive before rotation; an equivocating orderer
  can tell two recipients each that their spend came first —
  **double-spend of note-layer value against the second
  recipient who treats the receipt as final**. It still cannot
  move vault BTC (§9.3), so the loss lands on whoever accepted
  provisionally (§9.4's R-A3 window), not on vault holders
  generally. Censoring a transfer is delay until rotation or
  exit (§4 below). *Question:* can Bitcoin's block order, or a
  batch order any verifier checks, replace the orderer's say-so?
- **O3 (nullifier publication).** *Current:* the spent set is
  federation-held (§9.6); only its root is anchored. Withholding
  or lying about membership cannot spend a vault, and a bare
  nullifier publication cannot burn a note (§9.5 pair rule:
  exit-spent requires the confirmed (vault, nullifier) pair).
  It **can** strand *transferability* — a recipient who cannot
  check freshness, and a §10 challenger who cannot build
  evidence (§10.6) — which is stranding of liquidity, not of
  backing: path 2 needs no nullifier-set lookup (§4 below).
  *Question:* can the set, or membership/non-membership in it,
  be published so anyone can check it without asking?
- **O4 (data availability).** *Current:* R-A4 verbatim — "data
  withholding of note/nullifier trees blocks *transfer* proofs
  and challenge construction (never path-2 exit, which is
  data-light by design)" (§11.1). Safety for *backing*:
  **cannot steal or strand vaulted BTC**; the worst case is a
  holder who can exit but cannot transfer shielded or prove a
  binding to a transferee (§9.6). One precision an earlier draft
  of this paragraph got wrong, corrected here because §3 turns
  on it: **total** withholding (bytes lost to every verifier) is
  liveness, but **selective** withholding at the hash tier —
  denying an earlier-anchored batch's bytes to some verifiers
  while floating a conflicting later batch — is
  equivocation-by-withholding, a *safety* failure in §1's sense
  (one note's value made finally acceptable twice, to different
  verifiers); §3.1/§3.4 construct it. For backing in the
  *current* design O4 remains liveness-only — provided wallets
  mirror their own binding data at acceptance (§9.6), without
  which O4 failure degrades into receipt risk. *Question:* can
  availability itself be made permissionless (anyone may supply
  the data, verified against O1's root), what rule keeps
  selective withholding from forking honest verifiers, and what
  does guaranteeing availability on L1 cost?
- **O5 (equivocation).** *Current:* detection without
  resolution (§9.6). Two signed roots for one epoch are
  publishable evidence, but no rule in §9–§12 tells two honest
  wallets holding different roots which one governs; in
  practice the honest operator or social consensus arbitrates —
  **a trusted tie-break wearing an evidence costume**. Safety
  impact is O1/O2's (split-view receipts); the tie-break itself
  never touches vaults. *Question:* can a deterministic parser
  rule over L1 anchors *resolve* — pick one governing history
  mechanically, the way Bitcoin resolves competing chains —
  rather than merely detect?

Two boundaries the table must not blur. First, **ordering is
not revocation**: even a perfectly ordered nullifier does not
revoke a previous holder's vault key. Inside a rotation epoch
the vault script still names the sender, and §9.4's
supersession-by-spending (rotation) remains the only stock-Script
revocation; QUORUM §3.3/§4.4 price it. Making ordering
non-custodial therefore does **not** resurrect free off-chain
circulation against §9.4 — it makes the *note-layer order*
trustless wherever transfers are anchored, while backing
safety for the recipient still comes from rotation (or from
knowingly carrying R-A3 until rotation, §9.4). Any reading of
§3 below that claims otherwise overclaims. Second, **admission
is not ordering**: none of O1–O5 is *issuance/admission* —
whether an output note entering the ordered state is backed by a
vault and correctly bound (QUORUM Q2b: note→vault uniqueness and
the (vault, commitment, nullifier) triple, which
`QUORUM-CHALLENGE.md` §3.2/§5.2 as corrected assign to the
admission side of this same surface). OC's clauses (i)–(iii) in
§3 verify shielded-transfer validity and nullifier freshness;
they do not check backing or binding, so an assembler can order
an unbacked or doubly-bound note into the governing state and
clause (ii) accepts it. **Admission/backing (Q2b) is therefore
outside this evaluation's NON-CUSTODIAL verdict's scope** — the
verdict grades ordering of admitted records, and "verified by
everyone" below means ordering-verified, never
admission-verified. Third, **the exit is not an ordering
client**: §9.3 path 2 appears in none of O1–O5's consumers.
§4 below proves that from the design text, because the
censorship answer depends on it.

## 3. Candidates: construction, what it replaces, what it costs, what it assumes

One composite evaluation artefact, **OC** (ordered checkpoints),
is fixed first so that "exhibited" never rests on a gesture —
the same discipline QUORUM §3.0 imposed with NQ. OC is not a
proposal to ship and not a redesign of §9–§12; it is the
strongest form of the three required candidates combined, and
§3.1–§3.3 then grade each candidate separately, including
where it fails alone. OC changes nothing about vaults: §9.3
vaults (or QUORUM's NQ holder-only vaults) are assumed as-is,
and the orderer holds no key in either.

- **Batch.** An epoch batch `B_e` is an ordered list of M2
  shielded transfers (the A-PROOF wire objects themselves),
  each with its input nullifiers (33 B each) and output note
  commitments with their fixed-size encrypted envelopes
  (96 B measured, `POC-MEASUREMENTS.md` §7).
- **Anchor.** Whoever assembled `B_e` broadcasts one L1 anchor
  transaction carrying an extended checkpoint payload:
  `pool_tag || epoch || prev_root || new_root || batch_hash`,
  where `batch_hash = SHA256(B_e)` and `(prev_root, new_root)`
  are state roots in the §2.3-of-`PRIVACY-FOUNDATION.md` sense
  (note-tree root + sorted-nullifier-set root). The current
  48-byte `MSC1` payload carries only `new_root`; the extension
  is spec work (named in §6 below), not assumed to exist.
  Anchoring is already permissionless in form — "any party
  (operator or watchtower) anchors" (`PRIVACY-FOUNDATION.md`
  §2.3) — OC makes it permissionless in substance by deleting
  the signature requirement below.
- **Verification (every wallet / full verifier, no signatures).**
  Accept an anchored epoch iff: (i) `prev_root` equals the
  currently accepted root; (ii) replaying `B_e` in order
  against `prev_root` verifies — every Triptych/Bulletproof/
  surjection/balance proof checks, every input nullifier is
  absent from the spent set at `prev_root` and unique within
  `B_e`, output commitments append correctly; (iii) the
  recomputed root equals `new_root` and `SHA256(B_e)` equals
  `batch_hash`. A batch failing any clause is ignored, whoever
  anchored it. This is full replay, the same computation the
  federation performs today (`GET /transcript` independent
  replay already exists as a concept, `PRIVACY-FOUNDATION.md`
  §2.3), promoted from audit tool to acceptance rule.
- **Fork-choice (parser rule).** Among anchored batches
  satisfying (i)–(iii) as successors of the accepted root, the
  governing one is the **earliest confirmed**: lowest block
  height, then earliest position within the block. A receipt
  is final only when its batch is the governing successor at
  the wallet's finality depth (the pool's existing finality
  assumption, §2; reorgs roll the governing history back
  exactly as `SHIELDED-CONSENSUS-POOL.md` §2.2 describes for
  consensus-carried state). Later-confirmed valid siblings do
  not fork the state; their non-conflicting transfers are
  re-batchable by anyone onto the governing root.
- **Data.** `B_e` itself must be obtainable by verifiers —
  the two tiers are costed in §3.3. At minimum (hash tier) the
  assembler and any mirror serve `B_e`; verifiers check it
  against `batch_hash`, so a mirror can withhold but cannot
  falsify. Holders additionally receive their own note openings
  sender-to-recipient as today and mirror them (§9.6).

### 3.1 Candidate (a): Bitcoin-anchored roots with a deterministic fork-choice

*Construction:* OC's anchor + fork-choice above. *What it
replaces:* the quorum signature as root authentication (O1)
and the absent tie-break (O5). Under §9.6 the signed
checkpoint is the evidence and equivocation is detected; under
(a)+(c) the anchored, replay-verified root *is* the evidence
and equivocation is **resolved — for verifiers holding the batch
bytes**: two conflicting successors both of whose bytes a parser
holds cannot both govern, because block order is a public total
order every such parser recomputes identically. The qualifier is
load-bearing at the hash tier, where bytes live off-chain:
acceptance requires *replaying* the batch (clauses (i)–(iii)),
so the fork-choice there is a function of (anchor set × bytes
obtained), not of the anchor set alone. Constructed divergence:
a publisher anchors valid successor `B1` at height `h` and a
conflicting valid successor `B2` at `h+1` disagreeing on
nullifier `J`; verifier `V1` holds `B1`'s bytes and governs by
`B1`, while `V2`, denied `B1`'s bytes but holding `B2`, cannot
evaluate `B1` and — replaying "in confirmation order until the
first valid one" — governs by `B2`. Same anchors, two honest
parsers, two governing states, and a conflicting spend of `J`
accepted as final by `V2` that `V1`'s history rejects:
equivocation-by-withholding (§2, O4). **OC as exhibited
therefore delivers mechanical equivocation resolution at the
full tier** (bytes in blocks every parser reads by definition);
**at the hash tier it requires a DA-wait/demotion rule** — treat
an unobtained earlier candidate as *unevaluated, not invalid*,
withhold finality from later siblings until it is obtained or a
wait expires, and demote on late arrival — **that OC does not
exhibit.** Downstream status: that rule is specified only in
`REGISTRY-SPEC.md` §1.5.4 (draft PR #422: `DA_WAIT_BLOCKS = 12`,
expiry for finality judgements, re-governing with demotion of
affected receipts — there labelled a disclosed post-finality
tail unique to the hash tier); it is not part of this evaluation's
exhibit and must not be read back into it. This is the one
place Bitcoin itself is the mathematical object — the same
move `SHIELDED-CONSENSUS-POOL.md` §2.2 makes for native assets
("Ordering: Bitcoin block and transaction order"), executed
here at wallet/parser level for BTC-note *claims*, which A-BTC
permits because no BTC moves at this layer (vaults move only
by their own scripts, §9.3).

*Refutation of the naive form — "earliest anchor wins" without
validity is unsafe and is not exhibited.* If the parser
accepted the earliest anchored root *without* clauses
(i)–(iii), the first mover each epoch — anyone, including the
A-THREAT pair or an unrelated griefer — could anchor a root
committing a double-spend, a mis-issuance, or garbage, and
honest successors would be locked out by the very rule meant
to protect them: censorship-by-squatting at one anchor fee per
epoch, plus safety failure for any wallet trusting the squatted
root. The fix is not a signer; it is the validity gate:
**earliest *valid* successor wins**, invalid anchors are
non-events, and squatting buys nothing because an invalid
batch never becomes governing no matter how early it confirms.
Two *valid* conflicting successors (each internally sound,
disagreeing only on which of two double-spends to include) are
the residual case, and fork-choice handles them exactly as
Bitcoin handles competing blocks — *for verifiers holding both
batches' bytes* (the hash-tier availability qualifier above):
the earlier-confirmed history governs, receipts in the loser
were provisional until finality depth, and no value is created
— the losing recipient holds a transfer that never became
final, which is §1's lemma operating, not a safety breach.
Spam (many valid tiny batches racing each epoch) is priced by
L1 fees in *count*, not in *work*: every candidate successor
costs its assembler an anchor transaction (~154 vB estimate,
§3.2), and verifiers replay successors in confirmation order
until the first valid one — but **that replay work is not
bounded by anchor fees, and an earlier draft's claim that it
was is withdrawn.** The anchor commits only to
`batch_hash = SHA256(B_e)`; at the hash tier the batch bytes
are off-chain and their size is not bounded by the anchor, so
one ~154 vB anchor can commit verifiers to fetching and
replaying an arbitrarily large batch of
Triptych/Bulletproof proofs (§3.3 prices one M2 verify at
52.6–124.1 ms measured) before its validity is known. OC's
liveness therefore **depends on a per-batch verification
budget — batch size/count maxima every verifier enforces —
which is an open spec item this evaluation does not set**
(§3.3, §6 item 3); downstream, `REGISTRY-SPEC.md` §1.5.5 with
the genesis maxima in its §1.2.1 (`BATCH_MAX_TRANSFERS = 128`,
`BATCH_MAX_BYTES = 1,048,576`) specifies one, but OC as
exhibited contains no such bound.

*Costs:* one anchor transaction per epoch regardless of batch
size (hash tier) — identical in count to today's `MSC1`
anchoring; the extended payload needs a carrier decision
(§3.2). *New assumptions:* wallets/parsers implement clauses
(i)–(iii) and the fork-choice (new verification code — the
§12-item-4 binding-proof work's larger sibling, and like it,
new work, not existing code); recipients accept finality only
at confirmation depth (§1 lemma); at the hash tier, a
DA-wait/demotion rule and a per-batch verification budget
(above; §3.3). *Verdict for (a) alone:* **necessary, not
sufficient** — without (c)'s replay it is refuted above; with
(c) it discharges O1 at both tiers and O5 **fully at the full
tier, and at the hash tier only once the DA-wait/demotion rule
is added**.

### 3.2 Candidate (b): on-chain nullifier anchoring — Bitcoin orders directly

*Construction, two granularities.* **Per-transfer:** the
sender (or anyone the sender pays) anchors each transfer's
input nullifiers in its own L1 transaction at transfer time;
Bitcoin's order over those transactions *is* O2, and the
confirmed nullifier list *is* O3 — a second spend's nullifier
record visibly collides with the first, and every parser
applying "first confirmed wins, later duplicates void" derives
the same spent set with no orderer at all. **Per-epoch:** OC's
form — the batch's nullifiers take effect atomically when the
batch anchor confirms; intra-batch order is the assembler's
choice but safety-irrelevant, because clause (ii) rejects any
batch containing a duplicate or already-spent nullifier, so no
intra-batch ordering can make two conflicting spends both
valid. The assembler's residual power per batch is *selection*
(which pending transfers to include) — censorship, §4 below —
never *falsification*.

*What it replaces:* federation sequencing (O2) and
federation-held spent-set publication (O3). What it does
*not* replace, stated plainly: proof validity. A confirmed
nullifier record proves a spend was *ordered first*, not that
its Triptych/Bulletproof proof was sound or its outputs
conserve value; per-transfer anchoring without (c) lets the
first mover order an invalid spend and burn the nullifier
ahead of the honest one (a griefing/validity failure, bounded
for vaults by the pair rule — no vault moves without its
holder's key — but fatal to note-layer receipts). Per-transfer
(b) therefore needs its records to carry or reference the
transfer proofs verifiably (i.e. it collapses into (c) at
batch size 1), or recipients must verify proofs off-chain
before treating the anchor as meaningful. The clean exhibit
is per-epoch (b) inside OC; per-transfer (b) survives as the
self-help granularity (§4), not as the standing mechanism.

*Footprint and fees, quantified against the current batched
design.* Anchors for the arithmetic, with labels: in-pool
shielded transfer **0 vB measured** and one `MSC1` anchor per
epoch in the current design (`POC-MEASUREMENTS.md` §1;
`FORCE-EXIT.md` §3); a P2TR 1-in-2-out anchor transaction **154 vB**
(serialisation estimate, `FEES.md` — the 48-byte `MSC1`
`OP_RETURN` output serialises at the same 43 B as a P2TR
output); M2 transfer **3,136 B at ring 16 / 3,590 B at ring 64
measured** (`SHIELDED-CONSENSUS-POOL.md` §5); publishing every
proof on L1 via a witness carrier **~790–906 vB per transfer
estimate** (ditto §6). Fee columns use the design's own rates:
2 and 20 sat/vB (`POC-MEASUREMENTS.md` §1) and the 300 sat/vB
stress episode (§9.7). All rows below are estimates from those
anchors; no OC transaction exists to measure.

| Mechanism (estimate) | L1 cost per transfer | At 2 / 20 / 300 sat/vB (sats/transfer) |
|---|---|---|
| Current: federation ordering + 1 anchor/epoch (batch of 100) | 0 vB + 154/100 ≈ **1.5 vB** | ~3 / ~31 / ~462 |
| OC hash tier: 1 anchor/epoch (batch of 100), batch data off-chain | ≈ **1.5 vB** (154/100) | ~3 / ~31 / ~462 |
| OC hash tier, batch of 10 / 1,000 | 15.4 / 0.15 vB | ~31 / ~308 / ~4,620 · ~0.3 / ~3 / ~46 |
| Per-transfer nullifier anchor (batch of 1) | **~154 vB** | ~308 / ~3,080 / ~46,200 |
| Full on-chain data: batch proofs in witness carrier | **~790–906 vB** | ~1,580–1,812 / ~15,800–18,120 / ~237,000–271,800 |
| For scale — vault rotation per holder change (QUORUM §4.2 estimate) | NQ ~137–146 vB; §9.3 ~198 vB | ~274–292 / ~2,740–2,920 / ~41,100–43,800 (NQ) |

Readings, both honest. (1) *Versus the current batched
design, OC's hash tier is footprint-identical*: the anchor
count does not change, only who may broadcast it and what
verifiers check — the non-custodial upgrade at this tier is
bought with verifier CPU (§3.3), not block space. (2) *Buying
ordering per-transfer instead of per-epoch multiplies the
anchor term by the batch size forgone* (~154 vB vs ~1.5 vB at
batch 100, estimate) — still cheaper than a vault rotation,
but paid on every transfer forever, and it buys only latency
(finality at that transaction's confirmation instead of the
epoch anchor's). (3) *Full on-chain data is a different price
class* (~790–906 vB/transfer estimate): at stress rates it
exceeds QUORUM §4.2's ~43,000–59,000-sat vault-spend cost, so
denominations within a small multiple of ~270,000 sats become
uneconomic to transfer under congestion at that tier
(estimate, same denomination-floor logic as QUORUM §4.2).
Carrier caveat, inherited and unsolved here: the 83-byte
`MAX_OP_RETURN_RELAY` limit fits today's 48-byte `MSC1`
payload but not OC's extended payload (112 B with both roots
and batch hash, by addition: 4 + 8 + 4 + 32 + 32 + 32) and not batch data;
`SHIELDED-CONSENSUS-POOL.md` §5 already names this the open
Phase-1 carrier question (Class B chunks, `P2SH`-wrapped
witness data, or another option), and OC inherits that
dependency rather than answering it. A tapret-style commitment
(no extra output, 154 vB estimate, `FEES.md`) carries 32-byte
commitments invisibly and could carry `batch_hash`-class
values, at the cost of the anchor no longer being publicly
scannable without the commitment opening — a discoverability
trade-off for the spec pass, noted, not decided.

*Privacy note:* per-transfer nullifier anchoring publishes
each nullifier at transfer time, leaking transfer timing and
count to chain observers at L1 granularity; per-epoch
anchoring leaks only epoch timing and batch existence (nullifiers
themselves are linkable-spend tags designed to be revealed at
spend, A-PROOF — what leaks additionally is *when* and *how
many*, the §5 existence-disclosure family, worsened from epoch
to per-transfer resolution). One further term belongs in this
accounting and was missing from it: **publisher funding-key
reuse.** R1 (§5.2) pays each epoch's anchor fee from the
assembler's own funds; reusing that funding key links epochs
to one publisher pseudonym — and when a *holder* self-anchors
a batch of one (the §4 rung-2 recourse), the publisher
pseudonym *is* a holder pseudonym, linked on L1 to "exactly
one transfer happened here", a strictly worse leak than epoch
timing for that holder. Fresh funding keys per self-anchor
mitigate at wallet-friction cost; OC as exhibited specifies
neither the mitigation nor its absence. (Downstream,
`REGISTRY-SPEC.md` §5.6 with §1.4.2 names the same term as
"publisher anchor-funding reuse".) *New assumptions:* the carrier
above; parsers enforce first-confirmed-wins over nullifier
records. *Verdict for (b):* **exhibited per-epoch inside OC**
(discharging O2/O3 jointly with (c)); **per-transfer exhibited
as fallback** at the quantified price; **refuted as a
standalone validity mechanism** (ordering ≠ soundness).

### 3.3 Candidate (c): validity-proof-carrying checkpoints — the producer as labourer

*Construction:* OC clauses (i)–(iii). The checkpoint *carries
its validity with it*: the batch of A-PROOF transfers is the
proof, the anchor commits to it (`batch_hash`), and acceptance
is replay. Anyone who can perform the federation's batching
computation — verify pending transfers, apply them to the
trees, compute the new root — can produce a candidate epoch;
everyone else checks the result instead of trusting the
producer. This is the exact sense in which the producer is a
labourer, not an authority: their signature appears nowhere in
the acceptance predicate, and deleting it (today's checkpoint
signing context, `PRIVACY-FOUNDATION.md` §2.3) removes nothing
the predicate consults.

Two clarifications this candidate is usually muddied by, both
decided by where verification happens. (1) **No SNARK and no
trusted setup are introduced.** Verifiers here are wallets and
parsers running native code, checking Triptych/Bulletproof
proofs directly — the same verification §9.1's operators and
`verify-m2` perform today — so A-PROOF's zero-trusted-setup
posture is preserved. SNARK-wrapping (§10.5's millions-to-tens-
of-millions of constraints, estimate) is needed only when
*Bitcoin Script* must adjudicate validity (B-full claims);
OC never asks Script to see a root, so §10.4's root-
authentication obstacle (D1) does not bind here. Conflating
"validity-proof-carrying" with "SNARK-carrying" would import
§10.5's costs into a layer that does not need them. A future
succinct wrapper could compress batch verification for light
clients, but it is an optimisation with its own setup
question, not a premise of this exhibit. (2) **Light clients
get proofs, not trust, at one remove.** A wallet unwilling to
replay full batches can verify its own notes' membership and
its receipts' nullifier-freshness as Merkle paths against the
accepted root — sound *given* the root, with the root's own
validity established by whoever does replay (full verifiers,
watchtowers, the wallet vendor's public mirrors — all
checkable against each other via O5's fork-choice, since two
verifiers disagreeing on replay produce two different roots
for one `batch_hash`, an immediately publishable discrepancy).
That is the standard full-node/light-client division Bitcoin
itself uses; it is a *verification-cost* gradient, not a
custodian.

*What it replaces:* the orderer's authority over O1 (root is
recomputed), O2 (batch order is checked, duplicates rejected),
and O3 (the spent set is derived by replay, so its publication
is the batch itself). *Costs:* verifier CPU — M2 verify
**52.6 / 67.4 / 124.1 ms per transfer measured** at rings
16/64/256 (`SHIELDED-CONSENSUS-POOL.md` §4, single thread), so
a 100-transfer epoch costs ~5–12 s of single-thread replay
(estimate, linear in the measured figures; §4 of that document
already prices a block-scale equivalent at ~74–106 s for
~1,100 proofs). This is precisely the DoS surface
`SHIELDED-CONSENSUS-POOL.md` §4 caps per block for the
consensus design; at parser level the analogue is a
**per-batch verification budget** (max transfers/bytes per
candidate batch, enforced as a validity rule by every
verifier). Without one, adversarial replay load is *not*
bounded by anchor fees burned — §3.1: one anchor commits to
an unbounded off-chain batch — and verifiers falling behind
cannot determine the governing successor, degrading OC's
permissionlessness into a de facto availability trust in
whoever keeps up. **The construction depends on this budget;
it is an open spec item (§6 item 3 below) and this evaluation
does not set it.** (Downstream: `REGISTRY-SPEC.md` §1.5.5 /
§1.2.1, §3.1 above.) *New
assumptions:* a canonical batch format and replay rules
(byte-identical across implementations — the dual Python/Rust
replay already demonstrates the shape, `PRIVACY-FOUNDATION.md`
§1, but the OC acceptance rule is new work); at least the
verifying wallet's own replay or a cross-checked full-verifier
source for light operation. *Verdict for (c):* **exhibited** —
it is the load-bearing candidate; (a) and (b) are its
commitment and ordering shells.

### 3.4 Per-sub-function disposition, and the data-availability tiers

| Sub-function | (a) Anchored fork-choice | (b) Nullifier anchoring | (c) Validity-carrying batch | Disposition in OC |
|---|---|---|---|---|
| O1 Root commitment | Exhibited *with* (c); refuted alone (§3.1 squatting) | Indirect (root over anchored records) | **Exhibited**: root recomputed by replay | Labour: assembler proposes, verifiers recompute |
| O2 Sequencing | Exhibited: block order over anchors | **Exhibited**: per-epoch atomic; per-transfer granular | Exhibited: intra-batch duplicates rejected by replay | Labour + selection (censorship, §4) |
| O3 Nullifier publication | Committed via nullifier-set root in anchor | **Exhibited**: spent set derivable from confirmed batches | Exhibited: replay derives the set; membership = Merkle path vs accepted root | Labour: anyone derives/serves, paths verify |
| O4 Data availability | Anchors commit but do not carry (32-byte roots) — **refuted as carrier** | Full tier: carries at ~790–906 vB/transfer (est.) | Hash tier: batch served off-chain, hash-verified — falsification impossible; total withholding delays, **selective withholding forks** (§3.1) | **Tier choice** (below); safety for ordering **at the full tier**; at the hash tier only with a DA-wait/demotion rule OC does not exhibit |
| O5 Equivocation | **Exhibited at the full tier**: earliest-valid-successor resolves mechanically; at the hash tier, availability-dependent without a DA-wait/demotion rule (§3.1) | First-confirmed-wins per record | Invalid rivals rejected by replay — *if their bytes are obtained* | Resolved, not merely detected, at the full tier; hash tier conditional (below) |

O4 is the only sub-function where the exhibit offers a *menu*
instead of a single object, so the tiers are stated exactly:

- **Hash tier (default in the cost table).** Batches live
  off-chain, served by the assembler and any mirror, verified
  against the anchored `batch_hash`. What a mirror cannot do is
  serve false tree data that verifies (hash + Merkle paths
  against the accepted root), so R-A4's falsification residue
  is closed and *someone* must serve the bytes. But that
  someone is now **anyone who kept them**, including the
  transfer parties themselves: every recipient of a batch can
  re-serve it, every sender must hand the recipient their note
  opening directly for the transfer to be spendable at all,
  and holder mirroring (§9.6) already requires wallets to keep
  their own binding data. **The residual trust at this tier is
  not liveness-only.** *Total* loss is liveness: a batch whose
  bytes are lost by *every* holder is unreplayable and its
  outputs become unspendable-*as-shielded-transfers* (their
  vaults still exit by path 2, §4 below) — data loss degrades
  liquidity, never backing, exactly R-A4's shape with the
  trusted set widened to everyone. *Selective* withholding is
  safety: until a DA-wait/demotion rule is added (§3.1),
  a publisher/mirror set that withholds an earlier batch from
  some verifiers while serving them a conflicting later batch
  forks honest parsers on the same anchor set, and 1-of-N
  availability "eventually" does not repair a receipt already
  accepted as final on the wrong fork. The decoy-ring face
  (QUORUM §4.1 item 2) needs the global commitment list, which
  the batches collectively are; a wallet assembling rings from
  batches it has verified needs no server's say-so, only the
  bytes.
- **Full tier.** Batch bytes are published on L1 (witness
  carrier, ~790–906 vB/transfer estimate, §3.2), inheriting
  Bitcoin's availability wholesale: any future wallet rescans
  the chain and replays from genesis, the
  `SHIELDED-CONSENSUS-POOL.md` Phase-1 posture at parser level.
  This *closes* O4's availability assumption entirely — and
  with it the §3.1 selective-withholding fork, which is why the
  full tier is where OC's safety claim is unconditional — at
  the quantified fee price and a categorical privacy price:
  every proof public forever, per-transfer timing/count
  visible, the entire transfer graph permanently published
  (proof contents remain A-PROOF-private; the graph and the §5
  existence terms do not). That second price is not a dial
  setting; see the bar accounting immediately below.

**OC against the anonymity bar (batched, denomination-uniform
publication, no added linkability), conjunct by conjunct — OC
as exhibited meets none of the three.** (1) *Batched:* **not
met.** OC fixes no minimum cardinality, bucket, or cadence
rule, and §4 makes the batch-of-one self-anchor a first-class
holder recourse, leaking exact transfer timing/count (§3.2's
privacy note discloses the leak; disclosing is not meeting the
conjunct). (2) *Denomination-uniform:* **not met.** A-DENOM
gives the system fixed denominations, but OC's batch — "an
ordered list of M2 shielded transfers" (§3) — carries no
uniformity rule over what a batch may mix or how records are
shaped. (3) *No added linkability:* **not met at either tier
as exhibited** — at the hash tier by the timing/count and
funding-key terms of §3.2's note, at the full tier
categorically, by permanent publication of the whole transfer
graph. **If the bar is a hard constraint, the full tier is
disallowed and the tier choice is architectural, not a price
dial** (§6 item 2 as corrected): a deployment under the bar
must take the hash tier *plus* the missing DA-wait/demotion
rule *plus* batch-composition rules OC does not contain.
Downstream status: `REGISTRY-SPEC.md` §5.2 (draft PR #422)
specifies composition rules C1–C6 (denomination, shape and
order uniformity as validity; cadence and cardinality buckets
as policy, §5.3 there) — present in that specification, absent
from this evaluation's exhibit.

No third tier is exhibited, and one popular candidate is
**refuted**: validity proofs do *not* prove availability. A
root plus a (hypothetical succinct) validity proof establishes
that *some* valid batch exists; it gives a new wallet neither
the commitments to build rings over nor the openings to spend.
Availability is a publication fact, not a proof fact — the
validium distinction §9.6 already draws against the federation
design (L2-lessons §3.9 as cited there) — and any future draft
claiming (c) alone discharges O4 is making that category
error. OC discharges O4 by choosing a tier, not by proving.

## 4. The censorship question, answered honestly

With safety discharged at the full tier — and at the hash
tier only once §3.1's DA-wait/demotion rule is supplied —
what remains is selection: an
assembler chooses which pending transfers enter its batch, a
mirror chooses what to serve, and miners choose which anchors
confirm first. Each censor, their reach, and the holder's
recourse — no stronger claim than the design supports:

**Who can censor, and for how long.**

- *An incumbent batch assembler* (today: the federation; in OC:
  whoever usually batches) can omit a transfer from every
  batch *they* produce, indefinitely. They cannot omit it from
  batches they do not produce. Because OC batch production is
  permissionless — any party holding the pending transfer and
  the current trees can assemble and anchor a successor — one
  assembler's censorship lasts exactly until the holder finds
  another assembler or becomes one. The permission to batch is
  not granted by the censored party's censor; that is the
  entire difference from the current design, where the
  federation is the only party whose checkpoints verify
  (§9.6) and refusal is therefore total until `CLTV_T` (R-A1).
- *All willing assemblers, collectively* could refuse a class
  of transfers (e.g. under legal or economic pressure). The
  holder's floor recourse is then self-assembly: a batch of
  one — their own transfer — anchored at the per-transfer
  price (~154 vB, ~308 / ~3,080 / ~46,200 sats at 2 / 20 / 300
  sat/vB, estimates, §3.2). Self-assembly needs the current
  accepted root and the tree data to build the transfer proof
  (O4); at the hash tier a *simultaneous* total withholding of
  batch data by every mirror would block proof construction —
  the honest bound of the exhibit at that tier (the full tier
  removes it, §3.4). Note what self-assembly does not need:
  any assembler's keys, signature, or cooperation.
- *Bitcoin miners* can delay anchors (and rotations, and
  exits) by refusing the transactions. This is §9.1's standing
  assumption boundary — eventual inclusion of fee-adequate
  standard transactions is assumed for every construction in
  `FORCE-EXIT.md`, and sustained majority censorship is out of
  scope there and here. OC neither worsens nor improves it;
  anchors are ordinary transactions, fee-bumpable by whoever
  broadcast them (RBF re-signing, or CPFP from their change).
- *The fee market* censors by price: at 300 sat/vB stress
  (§9.7), self-anchored finality costs ~46,200 sats (estimate)
  and full-tier data ~237,000–271,800 sats/transfer
  (estimate) — delay-until-cheaper is a real, if impersonal,
  censor for small denominations, the same denomination floor
  QUORUM §4.2 derives for rotations.

**The recourse ladder, in order of holder cost — stated per
holder class, because the rungs are not the same ladder for
both.** (1) Submit to a different assembler/mirror — free to
try, unbounded in number, none designated. (2) Self-anchor a
batch of one (per-transfer (b), §3.2) — note-layer finality at
that anchor's confirmation (hash-tier caveat §3.1). (3) Rotate
the vault on L1 (§9.4; sender-only in QUORUM's NQ,
holder+operators in §9.3 as written — under §9.3 a *censoring
operator set* can also block this rung, which is R-A1, and
only QUORUM's unbundling closes it; ordering
non-custodiality must not be cited as closing a custody-bundle
refusal it does not touch). (4) Exit by §9.3 path 2 — the rung
that needs no orderer at all, proved next, **available only to
the vault-named holder.** Rungs 1–2 preserve shielded
transferability; rung 4 preserves the BTC *of the holder the
vault script names*. **For the off-chain transferee — the
holder class OC exists to serve — there is no rung 4:** their
note can be final-in-layer (nullifier ordered, rungs 1–2
complete) while its backing still sits in a vault naming the
*sender*; if the sender collects the payment and never rotates
(rung 3 is the sender's act before transfer, not the
transferee's recourse after it), the transferee's funds are
**stranded** — no path-2 leaf names their key, no nullifier
they control re-backs the note, and no orderer is even
involved. That non-rotating-sender stranding (§2's revocation
boundary; §9.4's R-A3 exposure) is closed per note only by
rotation, and no ordering construction in §3 changes it; the
ladder must not be read as giving every holder a path-2 floor.
A *vault-named* holder for whom every rung fails simultaneously
is facing miner-level censorship (§9.1's excluded case) or
total hash-tier data loss (§3.4) — and in the data-loss case
rung 4 still stands for them, because exit data is
holder-mirrored, not batch-served.

**Proof that §9.3 path 2 bypasses the orderer entirely.**
Path 2 is: "current holder key alone **after `CLTV_T`**… The
exit transaction is created and signed by the holder at exit
time — no operator signature is involved" (§9.3). Its complete
input list, from the design text: the vault outpoint, the
vault script (tree), the holder's key, and the note nullifier
published in the exit transaction under the pair rule —
"exit needs the vault outpoint, the script, the holder's key,
and the nullifier, all obtainable at binding time and storable
by the wallet" (§9.6). Check each against O1–O5: no state root
(O1) is consulted — Script validates the holder signature and
timelock, nothing else; no sequencing decision (O2) is
requested — Bitcoin orders the exit transaction itself; no
nullifier-set lookup (O3) gates it — the pair rule makes the
*exit* the publication, and bare-nullifier burning by third
parties is explicitly void (§9.5), so an orderer cannot pre-burn
the note to block exit; no tree data (O4) is fetched —
"Anything a wallet must fetch from operators at exit time
voids the exit and is a conformance bug" (§9.6), and §11.1
R-A4 confirms withholding blocks transfers "(never path-2
exit, which is data-light by design)"; no equivocation
resolution (O5) is needed — the exit's validity does not
depend on which root governs. Fees likewise bypass: the holder
authors the exit at exit time, sets live fees, RBFs and CPFPs
without any co-signature (§9.7). ∎ Two caveats belong to the
proof, not after it. (i) The `CLTV_T` wait (R-A2) is real
delay, but it is a *timelock*, not an orderer: it runs
identically whether the orderer censors, cooperates, or is
dead, and no ordering construction shortens it (only §10's
deferred claim layer prices that, gated on D1). In QUORUM's
NQ exhibit the wait disappears with the cooperative path it
was ordering against (QUORUM §3.1) — noted as that exhibit's
property, not §9.3's. (ii) The proof covers the *vault-named*
holder **only — for the off-chain transferee there is no
rung 4** (ladder above). An intra-epoch transferee whose vault
has not yet rotated holds decrementing pre-signed cooperative
exits (§9.4), not a path-2 leaf naming their key; their
no-live-orderer recourse is those pre-signed artefacts
(countersigned at use, §9.3 templates — no live orderer needed
at broadcast, but raced by previous-holder collusion, R-A3)
or demanding rotation — and a sender who simply never rotates
strands them outright, with their note final-in-layer and its
backing unreachable. Wallets must keep displaying that state
as provisional (§9.4); OC anchoring makes the *note order*
final at confirmation but, per §2's revocation boundary, does
not promote an unrotated transferee into the vault-named
holder.

**Admission censorship** closes the loop: an orderer refusing
a peg-in note strands nothing, because §9.3 peg-in is
direct-to-vault — "the depositor holds a vault whose path 2
they alone control" and "Operators never take custody of
peg-in funds at any point" (§9.3). Refusal of admission is refusal of
*shielded circulation*, answered by path 2 (or, in NQ,
immediate holder spend) — never loss of the BTC.

## 5. Verdict: NON-CUSTODIAL — for safety at the full tier (hash tier conditional, §5.1 O4/O5); the surviving roles are labour and liveness, named exactly

### 5.1 Per-sub-function verdicts

| # | Sub-function | Verdict | Object exhibited (or killing condition) |
|---|---|---|---|
| O1 | State-root commitment | **NON-CUSTODIAL** | Replay-verified root under anchored `batch_hash` (§3, clauses (i)–(iii)); assembler signature deleted from the predicate without loss (§3.3) |
| O2 | Transfer sequencing | **NON-CUSTODIAL** at confirmation finality | Bitcoin block order over anchors + intra-batch duplicate rejection (§3.1–§3.2). Pre-confirmation finality: trust-forced by §1 lemma (QUORUM §3.5) |
| O3 | Nullifier-set publication | **NON-CUSTODIAL** | Spent set derived by replay of governing batches; membership by Merkle path against the accepted nullifier-set root (§3.3–§3.4) |
| O4 | Data availability | **NON-CUSTODIAL for safety at the full tier; at the hash tier equivocation resolution requires a DA-wait/demotion rule that OC does not exhibit** | Full tier: L1 publication at ~790–906 vB/transfer (est.), availability assumption closed. Hash tier: hash-verified mirroring by anyone (falsification impossible), but selective withholding forks parsers absent the missing rule (§3.1, §3.4; rule specified downstream only, `REGISTRY-SPEC.md` §1.5.4) |
| O5 | Equivocation resolution | **NON-CUSTODIAL for safety at the full tier; at the hash tier equivocation resolution requires a DA-wait/demotion rule that OC does not exhibit** | Earliest-confirmed *valid* successor governs — deterministic parser fork-choice over batches whose bytes the parser holds; detection upgraded to resolution where bytes are on L1 (§3.1) |

### 5.2 The surviving roles, stated exactly

If OC (or any equivalent of its three candidates) were
adopted, the collective surface that survives is exactly the
following, and nothing else:

> **(R1) Batch assembly labour.** Someone collects pending
> transfers, replays them, computes the successor root, and
> pays one anchor fee per epoch. The role is open to anyone,
> including a censored holder acting alone at batch-of-one
> prices; its output is accepted only after independent
> replay; its failure modes are omission and delay, never
> falsification. **(R2) Data mirroring (hash tier only).**
> Someone serves batch bytes and Merkle paths. Open to anyone
> who kept the bytes; every served object verifies against
> anchored hashes/roots; failure is withholding, answered by
> another mirror or by the full tier. **(R3) Bitcoin mining.**
> Inherited unchanged from §9.1; not an ordering-layer role.

Anti-renaming check, applied as required: no surviving role
holds a vault key, appears in a vault script, signs anything
a verifier must trust, is designated, numbered, or thresholded,
or must be the same party across two consecutive epochs.
Replacing every R1/R2 performer overnight — or every holder
performing both for themselves at the §3.2 prices — changes
no safety property **within the verdict's scope, i.e. of
ordering already-admitted records (O1–O5)**. The sentence must
not be read one word wider: it says nothing about *admission*
— whether the notes being ordered are backed and uniquely
bound (QUORUM Q2b residue, §2 above) — because OC's predicate
never checks it, and a malicious assembler ordering an
unbacked note into the governing state is not excluded by
anything in §3. That is the operational meaning of
NON-CUSTODIAL here, and it is why calling R1 a "sequencer"
would be a job title for a labourer, not a quorum in disguise:
the test is not the noun but whether disobeying the role is
possible without penalty beyond doing the work oneself, and
under OC it is.

What the verdict does **not** say: that the *current* design
is non-custodial for ordering (it is not — §9.6's signed
checkpoints plus federation-held trees are exactly the trusted
form, §2 above); that the hash tier as exhibited is safe (it
is not, without the DA-wait/demotion rule — §5.1 O4/O5); that
admission/backing is verified by anyone (§2: Q2b is outside
this verdict; an unbacked note validly ordered is validly
ordered); that finality is instant (§1 lemma — it is
confirmation-latency finality, with provisional receipts
before it carrying §9.4's disclosed exposure); that rotation
becomes unnecessary (§2's revocation boundary; §4's stranded
transferee); that OC meets the anonymity bar (§3.4: none of
its three conjuncts, as exhibited); or that anything here is
built. The verdict is about the *function*: trust in an
orderer is not forced by any assumption #306 currently makes
— the full tier proves that direction. It is a residue of
the federation's shape, removable at the prices in §3, of
which the hash tier's missing rules are now itemised rather
than assumed.

### 5.3 What would flip the verdict (assumption sensitivity)

- **To TRUST-FORCED:** a single added requirement suffices —
  that off-chain shielded receipts be **final for the recipient
  before any Bitcoin confirmation of their ordering** (the
  0-vB, orderer-acknowledged receipt as final settlement).
  The forcing text would be QUORUM §3.5's finality definition
  — "Final means: at acceptance time, no execution exists in
  which the same note value is also finally accepted by
  another recipient" — combined with acceptance at
  acknowledgement time; §1's lemma then proves the orderer's
  word is the only exclusivity source and equivocation is
  undetectable until too late. *Relaxing* that requirement
  costs confirmation latency (one anchor depth, the pool's
  existing finality posture, §6 item 4's "final only one
  anchor depth after a spend" already concedes the shape) and
  nothing else in §3. No requirement in `FORCE-EXIT.md` §9–§12
  or `QUORUM-CHALLENGE.md` states pre-confirmation finality;
  §9.4 and QUORUM §6 item 1 treat its absence as a priced,
  disclosed product property. If a maintainer ever states it,
  this verdict must be re-issued as TRUST-FORCED with the
  lemma as its proof — and the honest name for the trusted
  party would again be an orderer whose acknowledgements are
  settlement, however it is labelled.
- **The NON-CUSTODIAL half fails if A-PROOF's canonical-nullifier
  content (§1: exactly one canonical nullifier per note) is
  relaxed.** Clause (ii) ("every input nullifier is absent from
  the spent set") excludes a double-spend only because both
  spends must present the *same* tag; admit a second nullifier
  formula for one note — the dual-nullifier double-spend this
  repository found and closed (`PRIVACY-HARDENING-AUDIT.md`
  P4-F3/P4-F7) — and no ordering, however non-custodial, sees
  the two spends as conflicting. This assumption was used
  throughout §3 without being named as killing; it is named
  now.
- **The NON-CUSTODIAL half fails at the hash tier if either of
  two further assumptions — stated as achievements in an
  earlier draft of §3.1/§3.4, corrected here to assumptions —
  does not hold:** (a) *batch-byte availability to every
  verifier*: the bytes of the earliest-anchored candidate must
  reach every parser, or be waited out under a DA-wait/demotion
  rule, before later siblings are judged final (failure mode:
  §3.1's equivocation-by-withholding); (b) *bounded per-batch
  replay work*: batch maxima must cap verification per
  candidate (failure mode: §3.1/§3.3's unbounded-batch replay
  DoS). OC as exhibited assumes (a) and (b); it exhibits
  neither. At the full tier (a) holds by construction and (b)
  is bounded by block space, which is exactly the asymmetry
  §5.1's O4/O5 rows now record.
- **The NON-CUSTODIAL half fails** if batch replay cannot be
  made canonical across implementations (verifiers deriving
  different roots from one batch would fork O5's rule into
  implementation-trust), or if the carrier question
  (§3.2; `SHIELDED-CONSENSUS-POOL.md` §5) resolves to "no
  standard, relayable carrier exists" for anchors *and* the
  full tier — in which case O1/O5 fall back to signed
  checkpoints and this evaluation's exhibits degrade to
  QUORUM §5.2's keyless-registry residue. Both are engineering
  facts to establish in the spec pass (§6 below), not hidden
  premises: the dual-implementation replay
  (`PRIVACY-FOUNDATION.md` §1) is evidence the first is
  achievable, and the 48-byte `MSC1` anchor's existence is
  evidence the second has at least today's floor.
- **Neither direction is affected** by the §10 claim layer:
  D1 (authenticating roots *to Script*) gates early-exit
  latency, not ordering, because OC authenticates roots to
  *wallets* by replay (§3.3). A sound claim layer would
  consume OC's nullifier publication (O3) as its evidence
  source; it is a client of non-custodial ordering, not a
  competitor to it.

**One-sentence form, quotable only under the claim boundary
above:** ordering is not the irreducible trusted residue it
appeared to be in MIXED — anchored, validity-carrying batches
under an earliest-valid-successor fork-choice make its every
sub-function performable by anyone and verifiable by everyone,
leaving only batching labour, data mirroring, and Bitcoin's
own liveness — unless final-before-confirmation receipts are
required, in which case trust is forced by QUORUM §3.5's proof
and no renaming evades it.

## 6. Decisions this evaluation puts to the maintainer

This section does not decide; it routes. `FORCE-EXIT.md` §8
items 5–7 and QUORUM §6 items 1–4 remain open as stated there;
this challenge sharpens item 1 of QUORUM §6 and adds:

1. **Ratify the finality definition.** Is confirmation-latency
   finality (receipt final when its governing anchor reaches
   finality depth; provisional before, displayed as such per
   §9.4) the accepted product semantics for shielded BTC
   receipts? This one answer selects between §5's verdicts:
   yes → NON-CUSTODIAL is available as exhibited; no
   (final-at-acknowledgement required) → TRUST-FORCED by §1's
   lemma, and the design should say so instead of reaching for
   ordering machinery that cannot deliver it.
2. **If non-custodial ordering is ever adopted for
   specification: choose the O4 tier** — hash tier (footprint
   parity with today; safety only with the §3.1
   DA-wait/demotion rule added) or full tier (~790–906
   vB/transfer estimate, availability closed, transfer graph
   permanently public) — or hash-by-default with full-tier
   anchoring as the censorship escalation. The tiers share
   clauses (i)–(iii), so *between deployments indifferent to
   the anonymity bar* the choice is price. **Under the bar
   (batched, denomination-uniform, no added linkability) it
   is architectural** (§3.4): the full tier violates the
   no-added-linkability conjunct categorically and is
   disallowed, leaving hash-tier-plus-composition-rules as
   the only bar-conforming shape — the maintainer must say
   which regime governs before the tier question is even a
   price question.
3. **Commission the spec items the exhibits leave open, as one
   batch:** canonical batch serialisation + replay rules with
   cross-implementation test vectors; the extended anchor
   payload and its carrier (jointly with
   `SHIELDED-CONSENSUS-POOL.md` §5's open question — one
   carrier decision should serve both); the per-epoch
   verification-budget parameter (§3.3, the parser analogue of
   that document's §4 cap); light-client path formats against
   the accepted root. None is specified here, and OC must not
   be implemented from this evaluation alone.
4. **Keep the claim boundary:** §11.3 remains the strongest
   public claim for #306 until implementation and independent
   adversarial review supersede it through `FORCE-EXIT.md`'s
   own process. This evaluation is an input to that review —
   in particular §3.1's validity-gated fork-choice, §3.4's
   availability-tier argument, and §4's recourse ladder each
   need adversarial checking from a different lineage, per the
   repository's two-verdict posture for consensus-adjacent
   claims, before any of them is relied on.

## References (evaluation additions)

`FORCE-EXIT.md` §1–§12 (all unattributed §-citations);
`QUORUM-CHALLENGE.md` §1–§6 (Q1–Q10, NQ, the §3.5 proof, the
§5.2 surviving surface this document decomposes);
`PRIVACY-FOUNDATION.md` §1 (dual-implementation replay), §2.3
(48-byte `MSC1` payload, any-party anchoring, checkpoint
signing context, note-tree + nullifier-set root composition),
§2.4.4 (Force-Exit Invariant);
`SHIELDED-CONSENSUS-POOL.md` §2.2 (Bitcoin-order sequencing for
consensus-carried state), §4 (M2 verify times; per-block cap
rationale), §5 (open data carrier; M2 sizes 3,136 / 3,590 B),
§6 (~790–906 vB per-transfer witness-carrier estimate);
`POC-MEASUREMENTS.md` §1 (401 / 400 / 0 vB measured figures;
2 and 20 sat/vB columns), §7 (96-byte envelopes);
`FEES.md` (154 vB P2TR anchor serialisation; 43-byte outputs);
`rust/crates/mastercoin-shielded/src/shielded_m2.rs` (33-byte
nullifier encoding) as cited in §2 above. Bitcoin: BIP-65,
BIP-68/112, BIP-340/341/342. Public sources and this repo only.

---

*DESIGN EVALUATION — not built, not activated, not audited.
Status until `FORCE-EXIT.md`'s own process supersedes it: the
pool has no quorum-death exit, nothing here claims one, and no
document may claim more for #306 than §11.3's boundary permits.*
