# Shielded Pool Force-Exit — Unilateral Escape on Quorum Death

**PROPOSAL — not shipped, not reviewed, not activated.**

**Status:** Design in progress (sub-job -a: research and outline; sub-job
-b: Q1/Q2 proposals in §4; sub-job -c: Q3/Q4 proposals and consolidation.
Adversarial self-review, sub-job -d, is complete: see SHIELDED-FORCE-EXIT-REVIEW.md - verdict: not design-complete yet (attacks A1/A5 fail the design as written, fixes specified). The shielded pool itself is not activated. Nothing in this document
is implemented unless a section explicitly says it exists in code today, with
a file reference.
**QA owner:** Muse Code is the QA owner for this design and for any
later implementation of it (separate QA run; the Muse main session keeps
final authority over verdicts).
**Issue:** mastercoin-MSC/mastercoin-core #306. Direction: #307 amendment 4.
Written so an outside reviewer can attack it (see the adversarial audit call,
#299).

---

## 1. Problem statement

The shielded pool is run by a 2-of-3 operator quorum. The ZK solvency proof
shows the assets are there, but it proves backing, not liveness: if the
quorum goes offline or stops signing, every exit that needs quorum signatures
stops with it (issue #306, "The gap"). Users need a way out that does not
depend on two of those three operators.

The direction adopted in #307 (amendment 4, "Force-exit as a stated
invariant") is a **unilateral force-exit**: a way out that never requires the
operators to cooperate, or to still exist. #307 also requires the design to
disclose the known weakness: pre-signed `nLockTime` exits degrade after the
first in-pool transfer (see §3 below and `PRIVACY-FOUNDATION.md` §2.4.4,
"Circulated in-pool balances (disclosed limit)").

**Why the #59 BitVM exit is not this exit.** The BitVM 1-of-N watcher exit
belongs to the BitVM/watcher line (#59, `BITVM-WATCHER-DESIGN.md`): it is an
optimistic bridge exit for the BitVM upgrade path, not a specified exit for
the shielded pool's quorum-death case. Issue #306 states this explicitly:
that exit "is not specified as the pool's quorum-death exit", and this issue
tracks the pool exit as its own problem. This document does not present the
BitVM exit as the answer; at most it is a later upgrade path (§5, Q1).

## 2. What exists today

All references are to `main` at 2fefe8c or newer.

- **Peg-in.** `rust/crates/mastercoin-shielded/src/l1_bridge.rs` (module
  docs): watches confirmed L1 Omni Type-0 SimpleSend deposits to the peg
  address with a confirmation finality rule and reorg rollback, then mints
  hybrid-PQ (ML-KEM-768 + X25519) shielded notes into `ShieldedPoolServer`
  (`POST /v2/pegin`, idempotent per L1 txid).
- **Pre-signed `nLockTime` peg-in exit (exists, limited).** Before a peg-in is
  admitted and circulated, the depositor holds a pre-signed, `nLockTime`-gated
  L1 Omni Type-0 SimpleSend refund capable of recovering the deposited
  property unilaterally if the quorum halts (`PRIVACY-FOUNDATION.md` §2.4.4
  item 1; `MASTERCOIN-SPEC.md` §5.1 "L1 Anchoring & Honest Custody
  Boundary").
- **Where it degrades — exactly.** `PRIVACY-FOUNDATION.md` §2.4.4 item 2:
  pre-signed `nLockTime` refunds **degrade after the first in-pool
  transfer**. Once a deposit's backing UTXO is co-mingled or swept to serve
  other peg-outs and notes circulate off-chain, no unilateral `nLockTime`
  transaction covers the post-transfer shielded balance; liveness for
  circulated funds relies on the 2-of-3 federation quorum, constrained by ZK
  solvency proofs and the L1 anchors below. The mitigation that exists today
  is operational, not a user exit: the federation sweeps each peg-in UTXO
  into the rotating reserve strictly before its `nLockTime` height
  (invalidating the stale refund) and halts new admissions if sweep
  confirmation lags (§2.4.4 item 3).
- **In-pool transfers.** `pool_server.rs`: notes move inside the pool in
  shuffled epoch batches over an incremental Merkle note tree, with 2-of-3
  operator quorum checkpoints (`QuorumCheckpoint` / `QuorumCoordinator`).
  Per `MASTERCOIN-SPEC.md` §5.1: Pedersen commitments + Bulletproof range
  proofs hide values and property IDs; Triptych ring proofs give sender
  anonymity; per-transfer ZK proofs give value conservation.
- **Peg-out.** `l1_bridge.rs` dispatches batched L1 peg-out sends from the
  2-of-3 bridge reserve, enforcing issuer freeze lists on exit addresses.
  A peg-out therefore needs quorum signatures — this is precisely the exit
  that stops on quorum death.
- **L1 anchors.** Every epoch anchors a 48-byte `MSC1` OP_RETURN payload on
  Bitcoin L1: `"MSC1" || pool_tag(8) || epoch_u32_be || state_root(32)`
  (`rust/crates/mastercoin-shielded/src/wal.rs`, `CHECKPOINT_MAGIC`,
  `checkpoint_pool_tag`; mirrored in `contrib/mastercoin/poc-rs/src/wal.rs`;
  `MASTERCOIN-SPEC.md` §1.2 anchor row). `l1_bridge.rs` verifies these
  checkpoints with reorg rollback and equivocation detection. The anchors
  commit to pool state; they do not by themselves give any user a spendable
  L1 claim.
- **Layer position.** Shielded circulation is L2-only in the §1.2 layer
  matrix of `MASTERCOIN-SPEC.md`; global supply and L1 spend authorization
  stay L1. Any force-exit design must respect that split: the exit is an L1
  spend of reserve funds against L2 note ownership, and bridging those two
  facts is the core problem in §5.

**Honest summary of today:** an un-admitted peg-in has a unilateral exit;
a circulated balance does not. That gap is the whole subject of #306.

## 3. Prior art that could inform a unilateral force-exit

Only as far as each applies to a federated, note-based pool on Bitcoin L1;
none is a drop-in.

- **Ark pre-signed exit trees.** Ark shares one on-chain UTXO among many
  users through a tree of pre-signed transactions; a user exits unilaterally
  by broadcasting their branch and leaf (`doc/mastercoin/DESIGN.md` §"Ark",
  citing Bitcoin Optech's Ark topic page). Applies here as the model for
  *refresh-time* construction: each pool state change could in principle
  extend a pre-signed exit path for the new holder. The known Ark caveats
  carry over: VTXOs expire on a timelock, and until a received VTXO is
  refreshed, a sender can collude with the operator to double-spend it,
  because payments are operator-co-signed. Our `DESIGN.md` (line 68) already
  sketches the same shape for peg-in refunds: when the claim changes hands,
  the old refund must be replaced by one paying the new holder, co-signed by
  the operator — which reintroduces operator cooperation at refresh time,
  the exact dependency a quorum-death exit must survive.
- **Lightning.** Penalty/justice transactions and watchtowers address a
  two-party channel counterparty publishing a revoked state; they do not
  give a third-party federation's note holder an exit. Relevant only for
  the pattern "pre-signed remedy transaction + timelock window to react".
- **Rollup / validium forced exits.** L2 systems with an L1 contract let a
  user force inclusion or exit by proving state membership to the contract.
  Bitcoin L1 has no such contract here; the `MSC1` anchor is a commitment,
  not an adjudicator. Applies as a requirements source (membership proof
  against an anchored state root; censorship deadline after which the exit
  becomes self-service), not as a mechanism.
- **Federation emergency exits (e.g. Liquid-style).** Federated sidechains
  typically add timelocked emergency/recovery keys held separately from the
  functionaries. Applies as a governance pattern (a distinct, rarely used
  key set with a long timelock), with the obvious cost: it replaces "trust
  the quorum" with "trust the emergency key holders", which is weaker than
  the unilateral guarantee #307 asks for and must be labelled as such if
  proposed.

## 4. Open questions

All four questions are worked to proposal level below (Q1/Q2 in sub-job
-b, Q3/Q4 in sub-job -c). Proposals are consistent with the #307
amendment 4 invariant — a way out that never requires the operators to
cooperate or to still exist — and each section states where that
invariant is achieved, narrowed, or not achieved.

### Q1. Exit with zero quorum cooperation

*Question (from #306): how does a user exit with zero quorum cooperation,
including if the operators have disappeared or turned malicious?*
**Status: PROPOSAL (sub-job -b) — not shipped, not reviewed, not activated.**

#### Proposal: refresh-time pre-signed exit, extended at every transfer

The only exit that needs no quorum cooperation *at exit time* is one whose
authorization was completed *before* the quorum died. This proposal therefore
moves all cooperation to the moments the quorum is demonstrably alive —
peg-in and every in-pool transfer — and makes the exit itself a unilateral
broadcast. It generalizes the peg-in refund that already exists (§2) instead
of inventing a new trust object.

**What the user must keep in advance.** At peg-in, and again at every
in-pool transfer that pays them, the recipient's wallet must obtain and
durably store an *exit package* before the transfer is treated as final:

1. A fully pre-signed L1 transaction (the *exit transaction*) spending a
   specifically identified reserve UTXO (or a defined tranche of one, see
   below) to an L1 address the recipient controls, carrying the Omni
   Type-0 SimpleSend payload that pays out the note's property and amount.
   The quorum's signatures on it are collected at refresh time, while the
   quorum is alive; the recipient's own signature can be added at exit time
   or pre-applied, so broadcasting needs nobody else.
2. The exit transaction is timelocked (`nLockTime` at a height safely after
   the epoch in which the transfer settles, following the existing peg-in
   refund pattern in `PRIVACY-FOUNDATION.md` §2.4.4), so it cannot race the
   pool's normal operation while the quorum is healthy.
3. The note's opening data (commitment opening, nullifier secret, and the
   epoch/state root the note was created under), which the wallet already
   needs to spend the note in-pool, plus the Merkle path of the note
   commitment in the anchored note tree. This is what ties the exit package
   to a specific anchored state (see Q2 for how it is spent).

If the wallet does not hold a complete, verified exit package for a note,
the wallet must warn that the note is *exit-uncovered*: covered only while
the quorum lives. Accepting an uncovered note is a user-visible risk
decision, never a silent default. This honesty rule is part of the proposal,
not an implementation detail.

**What the user broadcasts on L1.** When the quorum is dead (defined
objectively: no new `MSC1` checkpoint anchored for a stated number of
blocks, or a checkpoint the wallet cannot verify), the user waits for the
exit transaction's `nLockTime`, then broadcasts it as-is. No operator
signature, message, or server response is involved at this point. The
transaction is authorized the way any pre-signed Bitcoin transaction is:
the signatures were complete in advance, and the timelock is the only gate.

**How the payout amount is established.** The amount and property ID are
fixed inside the pre-signed SimpleSend payload at refresh time — they are
exactly the amount and property of the note the package was issued for, as
agreed by the quorum when it co-signed the transfer. The user cannot inflate
them (any edit invalidates the quorum signatures), and the quorum cannot
reduce them after the fact. Where a reserve UTXO backs many notes, the
reserve must be structured at sweep time into per-note or fixed-tranche
UTXOs so that one note's exit transaction spends an output whose value
matches its claim; a shared, co-mingled reserve UTXO cannot support
per-note pre-signed exits, because the first exit broadcast would consume
the backing of every other note sharing that UTXO. This reserve-tranching
requirement is a *new commitment* the pool does not make today (§2: sweeps
today consolidate into a rotating reserve), and it is the proposal's main
structural cost.

**Scope limit, stated plainly.** This construction gives a true unilateral
exit only for notes whose exit package was issued and not yet superseded:
an un-circulated peg-in (already true today) and any note whose last
transfer included a refresh. A note changes hands *without* a refresh only
if a sender and recipient bypass the transfer protocol — inside the
protocol, a transfer that does not produce the recipient's exit package
does not settle. The residual degradation from §2 is therefore narrowed,
not eliminated by magic: it survives exactly where a refresh was skipped,
failed, or was issued against a reserve UTXO that a later sweep moved
early. Sweeps must therefore never move a tranche UTXO before the
`nLockTime` of the exit transaction spending it has passed *and* a
replacement package has been issued — the existing §2.4.4 item 3 sweep
discipline, strengthened from operational practice to a protocol rule,
with admissions halted while any tranche is in an inconsistent state.

#### Alternatives considered

- **Anchor-based self-service exit** (prove note ownership against the
  last `MSC1` state root and claim from the reserve under a timelock, with
  Bitcoin Script adjudicating): *rejected for this proposal.* Bitcoin
  Script cannot verify the pool's ZK membership/non-spenditure proofs
  today, so the "claim" would in practice be adjudicated by whoever holds
  reserve keys — the quorum again. The only in-repo path to on-chain proof
  verification is the BitVM line (#59), which §1 excludes as this exit; it
  remains a possible later upgrade that could replace the pre-signing
  machinery, not a dependency this design may silently assume.
- **Emergency-key fallback** (a separate timelocked key set, Liquid-style,
  §3): *deferred, not adopted.* It is strictly weaker than the invariant in
  #307 amendment 4 — it replaces trust in the quorum with trust in the
  emergency holders — and it fails the "operators turned malicious" case
  if the sets overlap. It is retained in §5 as a decision for Antony only
  if he accepts that weaker guarantee as the disclosed limit.
- **Do nothing beyond today's peg-in refund**: *rejected.* It leaves every
  circulated balance hostage to quorum liveness, which is the gap #306
  exists to close.

#### Open risks (Q1)

- **Reserve tranching cost.** Per-note/tranche UTXOs increase reserve UTXO
  count, sweep fees, and L1 footprint, and may leak tranche structure
  (privacy cost is Q3's section, -c).
- **Refresh liveness coupling.** Making settlement conditional on exit
  package delivery couples transfer finality to the recipient's wallet
  being able to verify and store the package; offline recipients need a
  deferred-acceptance flow this sub-job does not specify.
- **Stale-package double-claim.** A superseded exit transaction and its
  replacement both exist by construction; the timelock/sweep discipline
  above is the only thing preventing an old package from being broadcast
  against a tranche that was legitimately re-issued. This needs a formal
  state argument in the -d adversarial review.
- **Quorum mis-issuance.** A malicious quorum *while alive* can issue exit
  packages against under-backed tranches; the ZK solvency proof constrains
  aggregate backing, not per-tranche assignment. Per-tranche anchoring of
  package issuance is an open sub-problem.

### Q2. Proving no unspent notes remain after escaping

*Question (from #306): how does the exit prove the user holds no unspent
instruments they could spend after escaping?*
**Status: PROPOSAL (sub-job -b) — not shipped, not reviewed, not activated.**

First, a correction to the question's framing that the design must be
honest about: *no* exit can prove a negative about instruments the pool
cannot enumerate. The pool deliberately gives a user no single identity —
subaddresses are unlinkable (`MASTERCOIN-SPEC.md` §5.1) — so "the user
holds nothing else" is unprovable in general. What *can* be achieved, and
what this proposal targets, is narrower and sufficient: **an escaped note
can never be spent again, and an exit cannot be replayed or inflated** —
so a user who keeps other notes gains nothing by escaping; those other
notes are simply other notes, spendable only on their own terms, exactly
as if the exit had never happened. Double-recovery, not continued
participation, is the harm Q2 must prevent.

#### Proposal: exit consumes the note, publicly and irreversibly

1. **Nullifier revelation at exit.** The Q1 exit transaction carries, in
   its OP_RETURN payload (or a companion anchor transaction broadcast with
   it), the nullifier of every note it escapes. Nullifiers are already the
   pool's spend-detection primitive in-pool; publishing them on L1 extends
   the same check to the exit path. When the pool next anchors an epoch
   (`MSC1`, §2), the anchored state must exclude — and any live or
   returning operator must reject spends against — every nullifier that
   has appeared in a confirmed L1 exit. A note whose nullifier is
   published is dead in both worlds: spent on L1 by the exit, unspendable
   in-pool by the nullifier set.
2. **One package, one spend.** Each exit package (Q1) spends a specific
   tranche UTXO exactly once; Bitcoin consensus itself prevents the same
   package from paying out twice. A replacement package issued at a later
   transfer spends a *different* tranche and publishes the *new* note's
   nullifier, so package chains cannot be mixed to double-claim one note:
   the claim is bound to (tranche UTXO, nullifier) as a pair, and either
   half being consumed kills the claim.
3. **Partial balances.** Exits are per-note (equivalently per-tranche),
   never whole-balance. A user may escape one note and keep others; the
   kept notes were never part of the escaped claim, so no completeness
   proof over the user's holdings is required for soundness. Partial
   *amounts* of a single note are not supported: a note escapes whole or
   not at all, matching the pool's note model and avoiding change notes
   that would need fresh exit packages issued by a possibly-dead quorum.
4. **Notes received but not yet known to the user.** A note paid to one of
   the user's subaddresses that the user's wallet has not yet scanned is
   unaffected by any exit the user makes: it was never in an exit package
   the user holds, its nullifier is unpublished, and it remains spendable
   in-pool (or exitable after a refresh) if the quorum returns. If the
   quorum never returns, such a note is exit-uncovered — the same
   disclosed limit as Q1's skipped-refresh case, and the reason wallet
   scanning state must be part of any future exit UX warning.
5. **If the user lies.** The lies available are: publishing a nullifier
   for a note they do not own (they cannot — a valid exit package exists
   only for the note's holder, and the package's pre-signed payout pays
   the holder's L1 address, so the lie spends someone else's exit only to
   that person's address, while burning the note — griefing at most, and
   only by someone who already holds the package, i.e. the holder);
   broadcasting an exit and then attempting an in-pool spend of the same
   note (rejected by the nullifier rule above once the exit confirms, and
   detectable before confirmation because the exit transaction is public
   in the mempool — operators and watchers can freeze the note's in-pool
   spend on sight of its nullifier in an unconfirmed exit); and inflating
   the amount (impossible without invalidating the quorum signatures,
   Q1). The one lie that *works* is timing: broadcasting the exit while
   racing an in-pool spend in the same block window, before either is
   visible to the other system. The mitigation is ordering discipline, not
   cryptography: in-pool spends of a note are final only after the spend's
   epoch anchors, and an exit whose nullifier appears in an L1 block at or
   before that anchor height wins; this race and its window are stated
   here as a disclosed limit for the -d review to attack.

#### Alternatives considered

- **Whole-balance exit only** (one identity commitment per user, escape
  consumes everything): *rejected.* It would make completeness provable
  by construction, but only by abolishing unlinkable subaddresses — a
  core privacy property of the pool (§5.1) — to solve a problem the
  per-note nullifier rule already reduces to a bounded race. The privacy
  loss is certain; the soundness gain is not needed.
- **Bonded exit** (bond slashable on post-escape double-spend):
  *rejected.* Slashing needs an adjudicator who can seize the bond on
  evidence; on Bitcoin L1 today that adjudicator is again a key holder,
  reintroducing the trusted party Q1 removed — and a bond sized to deter
  must approach the note's value, doubling the capital a user must lock
  to hold shielded funds.
- **Completeness proof over a committed note set** (ZK proof that the
  published nullifiers are *all* nullifiers derivable from the user's
  keys): *deferred as research.* It is the only approach that answers the
  question as literally posed, but it requires a key-derivation
  commitment the pool does not have and a circuit that does not exist in
  the codebase; listing it as the design would be overclaiming. If -d or
  later work wants it, it is an addition to, not a substitute for, the
  nullifier rule.

#### Open risks (Q2)

- **Nullifier publication is a privacy cost** (it links the exit to the
  note's future non-spendability and shrinks anonymity sets); quantified
  in Q3 (-c), not here.
- **Returning-quorum reconciliation.** Operators who come back after exits
  occurred must import L1-published nullifiers before resuming spends;
  the resumption state machine is Q4 (-c). Until specified, assume the
  pool must not resume in-pool spends for *any* note of an exited epoch
  without that import.
- **Unanchored-epoch notes.** Notes created after the last `MSC1` anchor
  have nullifiers no anchored state knows; their exit still publishes the
  nullifier on L1, but in-pool rejection depends on watchers seeing the
  exit — a monitoring assumption, stated plainly.
- **The same-block race** in item 5 above is bounded by the ordering rule
  but not eliminated; -d must either tighten it or carry it as a
  disclosed limit in the final decisions list.

### Q3. What an escape reveals publicly (privacy cost)

*Question (from #306): exactly what does an escape reveal publicly, and
what is the privacy cost of exiting?*
**Status: PROPOSAL (sub-job -c) — not shipped, not reviewed, not activated.**

An escape is an L1 event; a cooperative peg-out is also an L1 event, but a
batched and quorum-mediated one. The honest comparison is therefore
escape-vs-peg-out, item by item. Under the Q1/Q2 construction, a public
observer of L1 learns from an escape:

- **That an escape happened, and when.** The exit transaction is a public
  Bitcoin transaction spending a known reserve tranche UTXO. A cooperative
  peg-out reveals the same fact, but blended into a quorum batch with
  other peg-outs; an escape stands alone and is labelled by its form as
  an escape, which additionally reveals that the user judged the quorum
  dead or untrustworthy at that time.
- **The exact amount and property.** The SimpleSend payload is plaintext
  on L1, as it is for any peg-out; unlike a batched peg-out, there is no
  aggregation to hide which amount belongs to which payout. The reserve
  tranche structure (Q1) makes this worse if tranche sizes are
  note-exact: the tranche size itself is the amount. *Mitigation adopted
  in this proposal:* tranches are issued in a small set of fixed
  denominations, and a note's backing may span several tranches, so an
  escape reveals a sum of standard denominations rather than a unique
  fingerprinting amount — at the cost of more UTXOs and a change problem
  for non-standard amounts (a note larger than the largest tranche is
  split; a note not expressible in tranches cannot be fully packaged and
  is exit-uncovered for the remainder, disclosed under Q1's warning rule).
- **The destination L1 address.** The payout address is public, as with
  any peg-out. Unlike a peg-out — where the user hands the address to the
  quorum privately — the escape's address is chosen at package issuance
  time (it is inside the pre-signed transaction), so it may be old by
  exit time; wallets should rotate package payout addresses at every
  refresh, and this design treats a reused payout address across packages
  as a wallet bug, because reuse links the user's successive notes
  publicly.
- **The note's nullifier** (Q2). Publishing it links the escape to one
  specific in-pool note's death. It does not reveal the note's history,
  sender, or prior transfers (the nullifier is unlinkable to the note
  commitment without the note secret), but it does shrink the anonymity
  set of *remaining* users by one note per escape: after k escapes from
  an epoch, observers know k of that epoch's notes are gone, and any
  future in-pool spend is known not to be one of them.
- **The epoch/state root claimed against.** The package was issued under
  a specific anchored epoch, so the escape reveals a lower bound on when
  the user entered or last received in the pool (the package issuance
  epoch), though not which note in that epoch was theirs.
- **What it does not reveal:** the user's identity beyond their chosen L1
  payout address, their other notes or balances (Q2 exits are per-note),
  their counterparties, or any in-pool transfer history. No other user's
  privacy is directly spent by an escape except the anonymity-set
  shrinkage above.

**Proposal.** Accept the leakage above as the disclosed cost of exiting,
in the same disclosed-limit style as `PRIVACY-FOUNDATION.md` §2.4.4, with
three binding mitigations: fixed-denomination tranches (amount
coarsening), payout-address rotation at every refresh (no cross-note
linkage by address), and wallet UX that states the leakage before the
user broadcasts — an escape is a one-way public act and must never be a
silent default. Privacy while the quorum lives is unchanged; the escape
path is priced as an emergency exit, not a private one.

#### Alternatives considered

- **Batched escape windows** (escapes only take effect in periodic
  cohorts, so escapers share an anonymity set): *deferred.* It helps
  only if several users escape in the same window — precisely what does
  not happen in the common single-user quorum-death case — and it delays
  an exit whose entire point is that waiting is what the user cannot do.
  It may be added later as a wallet option for non-urgent exits.
- **Shielded payout** (exit to a fresh shielded address on another
  system, or re-entry into a successor pool): *rejected for this design.*
  It moves the trust problem to the receiving system and cannot be
  specified against code that exists in this repo today.
- **Hiding the nullifier** (commit to it now, reveal later): *rejected.*
  Q2's double-spend protection depends on the nullifier being public at
  exit time; deferring revelation reopens the race Q2 closed.

#### Open risks (Q3)

- Fixed denominations coarsen but do not hide amounts; a determined
  observer with tranche-issuance timing can still narrow an escape to a
  small set of candidate notes per epoch. No number is claimed here —
  quantifying the anonymity-set cost per epoch size is left as an
  explicit analysis task, and until it exists this section must not be
  cited as a privacy guarantee.
- Mass exit (Q4) collapses the anonymity set for the last users out;
  the final escaper from an epoch exits with effectively no set left.
  This is inherent to any per-note exit and is disclosed, not solved.
- Payout-address hygiene depends on wallet implementations this design
  does not control; the rotation rule is a requirement on them, not a
  property of the protocol.

### Q4. Reorg behaviour and resuming normal pool activity

*Question (from #306): what is the reorg behaviour, and how does normal
pool activity resume after an escape?*
**Status: PROPOSAL (sub-job -c) — not shipped, not reviewed, not activated.**

#### Proposal: escapes are final only at the pool's existing finality depth

The design reuses the finality and rollback machinery that already exists
rather than inventing a second one: `l1_bridge.rs` already applies a
confirmation finality rule with reorg rollback to peg-ins and verifies
`MSC1` checkpoints with equivocation detection, and `wal.rs` provides the
append-only transcript. Escapes are journalled into the same transcript
and obey the same depth rule.

- **Escape transaction reorged out.** Until an exit transaction reaches
  the pool's finality depth, the escaped note is in a *limbo* state: its
  nullifier is published (mempool or shallow block), in-pool spends of it
  are suspended (Q2), but the exit is not yet final. If the transaction
  is reorged out and does not reappear, the limbo lifts when the tranche
  UTXO is again unspent at finality depth and the note returns to normal
  in-pool spendability — the user's position is exactly as before the
  attempt, because nothing else about the note changed. If it reappears
  and reaches depth, the exit is final and the note is dead (Q2).
- **MSC1 anchor reorged.** An anchor that is reorged out is treated the
  way `l1_bridge.rs` already treats checkpoint reorgs: state derived from
  it is rolled back to the last anchor that survives at depth, and any
  exit package issued under the dead epoch is superseded — its tranche
  was selected under a state root that no longer stands, so the package
  must be re-issued at the next refresh against the surviving state. A
  user whose only package was under a reorged-out epoch is temporarily
  exit-uncovered; this is disclosed under Q1's warning rule, and package
  issuance must therefore prefer epochs already at finality depth.
- **Conflicting spends.** The two conflict pairs are (exit transaction vs.
  a sweep of the same tranche) and (exit vs. an in-pool spend of the same
  note). The first is decided by Bitcoin consensus: whichever transaction
  confirms at depth first spends the tranche, and the Q1 sweep discipline
  (never sweep a tranche before its exit `nLockTime` plus re-issuance)
  exists to make this conflict unreachable in honest operation; if it
  happens anyway, the loser is simply an invalid spend of a spent UTXO
  and the note falls back to the surviving claim. The second is decided
  by Q2's ordering rule (an exit nullifier visible at or before the
  spend's anchor height wins). No new adjudicator is introduced for
  either pair.
- **Resuming normal activity after an escape.** When operators return —
  or were never gone and an escape happened anyway — resumption is a
  defined sequence, not a restart: (1) import every L1 exit at finality
  depth into the nullifier set and mark the corresponding tranches spent;
  (2) verify the reserve still satisfies the ZK solvency statement
  against the post-exit state (escapes reduce both backing and claims by
  the same amount, so a solvent pool stays solvent — if it does not,
  that is evidence of mis-issuance, Q1's open risk, and admissions stay
  halted); (3) anchor a fresh `MSC1` epoch committing to the post-exit
  state root, which is the point at which the escape becomes part of the
  pool's own history rather than an external event; (4) only then resume
  admissions and in-pool transfers. Until step (3), admissions are paused
  — the same pause the pool already applies when sweep confirmation lags
  (§2) — while in-pool transfers among existing notes may continue, since
  they do not change aggregate claims.
- **Remaining users.** A user who does not escape is unaffected in
  balance and in note validity; their exit packages remain valid against
  their tranches, which an honest resumption never sweeps early. Their
  only costs are the Q3 anonymity-set shrinkage and the admissions pause.
- **Mass exit.** If most or all users escape, the sequence above still
  applies per exit; the pool drains tranche by tranche and the solvency
  check in step (2) is run against the residual state. Two limits are
  stated plainly: L1 fee pressure during a mass exit is a real cost no
  part of this design removes (all escapers are broadcasting individual
  L1 transactions in the same window), and if the reserve's non-tranche
  portion was sized assuming few escapes, late escapers may find their
  tranche intact but the pool's operational reserve gone — their exit
  still pays, because the tranche *is* their backing, but no pool
  remains to resume. A fully drained pool is a legitimate end state of
  quorum death, not a failure of the exit.

#### Alternatives considered

- **Immediate finality on first confirmation** (shorter limbo):
  *rejected.* It would let a shallow reorg resurrect a spent note or kill
  a live one, and it diverges from the finality rule peg-ins already use,
  creating two notions of "confirmed" in one bridge.
- **Pool-wide freeze during any escape's limbo** (halt transfers as well
  as admissions): *rejected as disproportionate.* One user's exit would
  become a denial-of-service lever against every other user; the
  nullifier suspension already isolates the affected note.
- **Operator-vouched resumption** (quorum signs a "resumed" statement
  users must trust): *rejected.* Resumption must be verifiable from L1
  (exit imports + a fresh anchor), because the scenario being designed
  for is precisely one where the quorum's word is in doubt.

#### Open risks (Q4)

- The limbo state's in-pool suspension depends on operators/watchers
  seeing the unconfirmed exit; a partitioned operator can miss it (the
  Q2 monitoring assumption, restated for the reorg case).
- Re-issuance of packages after an anchor reorg needs a refresh round
  with a live quorum; after quorum *death* plus a deep reorg, a user can
  be left with only a superseded package. Deep reorgs are outside the
  pool's existing finality assumptions, but the composition of the two
  failures is named here for the -d review rather than assumed away.
- The mass-exit fee dynamics are asserted, not modelled; a fee-spike
  scenario in which exit `nLockTime`s expire into an unaffordable fee
  market needs analysis before any implementation.

## 5. Summary

| Question | Proposal (one line) | Biggest risk | Status |
|---|---|---|---|
| Q1 — exit with zero quorum cooperation | Refresh-time pre-signed exit packages at peg-in and every transfer, spending fixed-denomination reserve tranches under `nLockTime`; exit is a unilateral broadcast | Reserve tranching cost; stale-package double-claim if sweep discipline fails | PROPOSAL (-b) |
| Q2 — no unspent notes after escaping | Per-note nullifier publication on L1 bound to the (tranche UTXO, nullifier) pair; whole-note exits only; no completeness proof over holdings | Same-block race between an exit broadcast and an in-pool spend, bounded by an ordering rule, not eliminated | PROPOSAL (-b) |
| Q3 — privacy cost of exiting | Accept disclosed L1 leakage (fact, amount in fixed denominations, payout address, nullifier, epoch) with tranche denomination coarsening and payout-address rotation at every refresh | Anonymity-set shrinkage per escape, unquantified; mass exit collapses the set for the last users out | PROPOSAL (-c) |
| Q4 — reorgs and resumption | Escapes final only at the pool's existing finality depth; limbo state with nullifier suspension; resumption = import exits, re-verify solvency, fresh `MSC1` anchor, then resume admissions | Returning-quorum reconciliation depends on watchers seeing unconfirmed exits; mass-exit fee dynamics unmodelled | PROPOSAL (-c) |

## 6. Open decisions for Antony

1. Guarantee level: is a true unilateral exit (no third-party key holders)
   a hard requirement, or is an emergency-key fallback with its limit
   disclosed (Q1) acceptable as the stated invariant?
2. Scope of the first specification: circulated balances only, or also a
   re-specification of the existing un-admitted peg-in refund path?
3. Ratify or overturn the Q2 choice made in this proposal: per-note
   escapes with published nullifiers (whole-balance-only was rejected
   because it would abolish unlinkable subaddresses).
4. Privacy budget: what public leakage per escape (Q3) is acceptable, and
   are fixed-denomination tranches / batched escape windows acceptable
   costs?
5. Pause semantics: may an in-flight escape pause new admissions (Q4),
   and for how long?
6. Sequencing vs. the BitVM line (#59): specify this exit independently
   now, or only up to the interface a later BitVM adjudicator would fill?

## 7. What is left (for sub-job -d)

- Sub-job (-a): branch, worktree, reading, and the outline. Done.
- Sub-job (-b): Q1 and Q2 worked to proposal level (pre-signed exit
  packages with reserve tranching; per-note nullifier publication). Done.
- Sub-job (-c): Q3 and Q4 worked to proposal level (privacy-cost
  accounting; reorg and resumption sequence), plus this consolidation
  pass over the whole document. Done.
- Sub-job (-d): adversarial self-review against the #299 standard,
  decisions list finalized for Antony, doc ready to open as a PR
  (opening the PR is not part of this job series' authorization).

---

*PROPOSAL — not shipped, not reviewed, not activated.*
