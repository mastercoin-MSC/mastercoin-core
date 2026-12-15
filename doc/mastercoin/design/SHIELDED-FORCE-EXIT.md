# Shielded Pool Force-Exit — Unilateral Escape on Quorum Death

**PROPOSAL — not shipped, not reviewed, not activated.**

**Status:** Design outline (sub-job -a of the #306 design series: research and
outline). The shielded pool itself is not activated. Nothing in this document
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

Each question is stated as in #306. All are **Status: TODO**; candidate
approaches are findings from §2–§3, not decisions.

### Q1. Exit with zero quorum cooperation

*Question (from #306): how does a user exit with zero quorum cooperation,
including if the operators have disappeared or turned malicious?*
**Status: TODO**

Candidate approaches found:

- Per-transfer pre-signed exit chains (Ark-shaped): every in-pool transfer
  produces, at transfer time, a pre-signed L1 exit for the recipient against
  the current reserve structure. Open problem: refresh needs operator
  co-signing while the quorum is alive, and the exit's validity after
  further transfers/sweeps is unproven — this is the §2 degradation in a new
  form.
- Anchor-based self-service exit: user proves note ownership and
  non-spenditure against the last `MSC1`-anchored state root and claims
  from the reserve under a timelock, with the claim itself anchored on L1.
  Open problem: Bitcoin Script cannot verify the pool's ZK proofs today;
  the BitVM line (#59) is the only in-repo path that could, and per §1 it
  is not this exit.
- Emergency-key fallback (federation pattern, §3): honest labelling —
  this is a weaker guarantee than "unilateral" and would need Antony's
  explicit acceptance as the stated limit, as #307's invariant-with-limits
  framing allows.

### Q2. Proving no unspent notes remain after escaping

*Question (from #306): how does the exit prove the user holds no unspent
instruments they could spend after escaping?*
**Status: TODO**

Candidate approaches found:

- Nullifier publication: the exit publishes the nullifiers of every note
  being escaped, so any later in-pool spend of the same notes is detectable
  and rejectable against the anchored nullifier set. Open problems: forcing
  *completeness* (the user revealing all their notes, not a subset) and the
  interaction with notes received after the last anchored epoch.
- Whole-balance exit only: an escape must consume the user's entire pool
  balance under one identity commitment, making subset-hiding impossible by
  construction. Open problem: the pool deliberately has no single identity
  per user (subaddresses are unlinkable, `MASTERCOIN-SPEC.md` §5.1), so
  "entire balance" is not currently well-defined.
- Bonded exit: the escape posts a bond slashable if a double-spend of an
  escaped note appears within a challenge window. Open problem: slashing
  needs an adjudicator (see Q1, anchor-based approach).

### Q3. What an escape reveals publicly (privacy cost)

*Question (from #306): exactly what does an escape reveal publicly, and
what is the privacy cost of exiting?*
**Status: TODO**

Candidate approaches / facts to quantify:

- A pre-signed-refund escape (un-admitted peg-in, exists today) links the
  L1 deposit and the refund publicly — the deposit was never private on L1.
- Any circulated-balance escape will at minimum reveal: that an escape
  happened, its amount or amount range (unless the reserve payout is
  denominated in fixed tranches), the epoch/state root it claims against,
  and the nullifiers from Q2 — each of which shrinks the anonymity set for
  users who remain in the pool.
- Fixed-denomination exit tranches and batched escape windows are the
  standard mitigations found in the prior art; their cost (delay, change
  handling) is unquantified. TODO: state the anonymity-set cost per escape
  under each Q1 approach, in the same disclosed-limit style as
  `PRIVACY-FOUNDATION.md` §2.4.4.

### Q4. Reorg behaviour and resuming normal pool activity

*Question (from #306): what is the reorg behaviour, and how does normal
pool activity resume after an escape?*
**Status: TODO**

Candidate approaches / facts to build on:

- Existing machinery to reuse: `l1_bridge.rs` already does reorg rollback
  for peg-ins and `MSC1` checkpoint verification with equivocation
  detection; `wal.rs` gives an append-only transcript an escape protocol
  can be journalled into.
- Open problems: an escape claim anchored in a reorged-out block; a reserve
  payout that confirms while the pool continues operating against a state
  root that included the escaped notes (double-count risk until the next
  epoch checkpoint excludes them); whether the pool must pause admissions
  (as it already does when sweep confirmation lags, §2) while an escape is
  in its challenge window; and how operators who return after an outage
  reconcile escapes that happened while they were gone.

## 5. Decisions Antony would need to make

1. Guarantee level: is a true unilateral exit (no third-party key holders)
   a hard requirement, or is an emergency-key fallback with its limit
   disclosed (Q1) acceptable as the stated invariant?
2. Scope of the first specification: circulated balances only, or also a
   re-specification of the existing un-admitted peg-in refund path?
3. Whole-balance-only escapes (Q2) vs. partial escapes with published
   nullifiers — this trades a protocol restriction against a
   completeness proof problem.
4. Privacy budget: what public leakage per escape (Q3) is acceptable, and
   are fixed-denomination tranches / batched escape windows acceptable
   costs?
5. Pause semantics: may an in-flight escape pause new admissions (Q4),
   and for how long?
6. Sequencing vs. the BitVM line (#59): specify this exit independently
   now, or only up to the interface a later BitVM adjudicator would fill?

## 6. What is left (for sub-jobs -b/-c/-d)

- This sub-job (-a): branch, worktree, reading, and this outline. Done.
- TODO (-b): work Q1 and Q2 to construction level (message flows, exact
  transactions/proofs, failure cases).
- TODO (-c): work Q3 and Q4 (privacy-cost accounting per approach; reorg
  and resumption state machine), and remove the TODO markers section by
  section as they land.
- TODO (-d): adversarial self-review against the #299 standard, decisions
  list finalized for Antony, doc ready to open as a PR (opening the PR is
  not part of this job series' authorization).

---

*End of outline. PROPOSAL — not shipped, not reviewed, not activated.*
