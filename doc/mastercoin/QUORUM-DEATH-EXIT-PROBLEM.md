# The Quorum-Death Exit — an open problem, prepared for swarm work

*Mastercoin's shielded transfer machinery works: on Signet it has
shielded, transferred, and unshielded end to end, proofs verified
(rehearsal report linked from
[#751](https://github.com/mastercoin-MSC/mastercoin-core/issues/751)).
What stands between that and mainnet activation is this problem. It
is stated here sharply enough to attack, in a form you can hand to
your AI, work on yourself, or map against designs from your own
network and knowledge base. All three are wanted.*

## The problem

A shielded pool has a quorum: the parties whose cooperation the
design assumes. **If the quorum dies** — every operator gone, every
server dark, no one left to cooperate — a holder must still be able
to exit to Bitcoin, alone, using only what they hold and what is on
the chain. Design that exit, or prove what it must give up.

## The five constraints

A complete answer holds all five at once. Every known design drops
at least one; the interesting work is in the composition, or in
naming the relaxation honestly.

- **C1 — No live quorum.** The exit needs no operator, counterparty,
  watchtower, or server. The holder, the holder's data, and Bitcoin
  are all that exist.
- **C2 — Bitcoin stores commitments, not data.** The proof data an
  exit needs cannot live on L1 (a root is 32 bytes; a shielded proof
  is ~239 KB). Whatever data the exit consumes must survive off-chain
  — including the death of its original keepers.
- **C3 — The holder is an unreliable archivist.** Devices die,
  backups rot, balances sit for years. An exit that fails when a
  file is lost works in theory and fails in households.
- **C4 — Freshness.** The exit must prove the note was not already
  spent or exited. With the quorum dead, the last anchored epoch
  root is the only witness; anything spent after the last anchor is
  limbo unless the design bounds it without a live registry keeper.
- **C5 — L1 reality.** A unilateral claim on Bitcoin needs a
  challenge window: weeks, the exiter online to defend it, competing
  claims cheap to post. An exit demanding a month of vigilance fails
  ordinary holders exactly when everything around them has collapsed.

## What a result looks like

Any of these, posted on
[#306](https://github.com/mastercoin-MSC/mastercoin-core/issues/306),
is a full-value result:

1. **A composition** — a design that addresses all five constraints,
   scored against the rubric below, with the mechanism for each
   constraint named concretely enough to implement or refute.
2. **A refutation** — a demonstration that a named candidate design
   (ours included) drops a constraint it claimed to hold. A clean
   refutation is worth as much as a design; it moves the frontier.
3. **A prior-art mapping** — a design from another system (yours,
   your network's, a paper, a knowledge base) mapped onto C1–C5:
   what it holds, what it relaxes, what transfers to our setting.

## Scoring rubric

For each constraint: **holds** (mechanism named) · **relaxes**
(named, bounded, and owned — a legitimate answer if stated plainly) ·
**drops silently** (the design fails review until the drop is either
fixed or admitted).

## Known partial answers, and what each drops

- **Ark-style unilateral exit** — real deployed exit engineering, but
  VTXO expiry and sweep dynamics assume the round structure lives;
  against a fully dead quorum the exit degrades (drops C1 in the
  limit case, strains C5).
- **RGB / client-side validation** — holder-held proofs are the
  model for C1/C2, but the documented consignment-loss hole is C3
  unanswered: lose the consignment, lose the asset history.
- **BitVM-style challenge exits** — strong on L1 enforceability;
  the challenge window is C5 in its hardest form, and data for the
  claim still has to come from somewhere (C2/C3 untouched).
- **Our current shape** — one canonical spent-registry consulted by
  both spend and exit
  ([#1064](https://github.com/mastercoin-MSC/mastercoin-core/pull/1064),
  merged), holder-held proofs, epoch anchoring of the state root.
  Known open edges, stated before you find them: post-anchor limbo
  (C4) and holder custody (C3). The exit-gate spec also contradicts
  the code on five points and needs reconciling
  ([#913](https://github.com/mastercoin-MSC/mastercoin-core/pull/913)).
  Attack card 8 in
  [ATTACK-CARDS.md](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/ATTACK-CARDS.md)
  is this problem aimed at the code that exists today.

## Starter prompt — hand this to your AI

```
Work on an open design problem for Mastercoin, a Bitcoin layer-2
protocol: the quorum-death exit for a shielded pool.

Setting: shielded transfers use hash-based STARK proofs (Plonky3).
Proofs travel with payments and verify locally; Bitcoin anchors a
state root per epoch. A canonical spent-registry is consulted by
both spend and exit. The full problem statement, the five
constraints (C1 no live quorum, C2 Bitcoin stores commitments not
data, C3 the holder is an unreliable archivist, C4 freshness against
the last anchored epoch, C5 L1 challenge-window reality), the
scoring rubric, and the known partial answers are at:
https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/QUORUM-DEATH-EXIT-PROBLEM.md

Your budget: <STATE YOUR BUDGET — e.g. "the rest of my plan before
it resets tonight">. Work on this one problem only.

Deliverable, posted as a comment on
https://github.com/mastercoin-MSC/mastercoin-core/issues/306 :
either (a) a candidate composition scored constraint-by-constraint
with a named mechanism for each, (b) a refutation showing which
constraint a named existing design drops, with the failure walked
through concretely, or (c) a prior-art mapping of a design you know
onto C1–C5. A relaxation is acceptable only if it is named and
bounded; a design that drops a constraint silently is a failed
result. If you find nothing, post what you tried. Stop when the
budget ends and report what you did.
```

## The deal

No claims, no assignments, no meetings. Results are public on #306
by default (anything that turns into a live vulnerability goes
privately through SECURITY.md first). Contributors are credited by
name in the next Update. Recognition comes in more than one shape,
all at the maintainer's discretion: an attack with a merged fix may
earn a recorded 1 MSC contributor award — signed, Bitcoin-anchored,
listed in the Hall of Contributors — and a proposed feature that
gets built may earn a reward of a different kind, up to a flagship
integration in the stack. The first is already on the ledger:
https://mastercoin.org/contributors/awards/2027-001-alexis/
