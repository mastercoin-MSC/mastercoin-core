# Holder-Harm Inventory — Mastercoin shielded layer

**Status:** living inventory, first published 19 Dec 2026. Every status
below was re-verified against the live repository on that date; where a
claim could not be verified there, it is marked unverified rather than
carried forward on the draft's word. Companions: [FORCE-EXIT.md](FORCE-EXIT.md)
(draft PR #383, build draft PR #416), [SUPPLY-CHECK.md](SUPPLY-CHECK.md)
(draft PR #466). QA owner: Muse. Merge authority: lead maintainer only.

Purpose: enumerate every way a holder of shielded notes could be harmed,
name the mechanism that prevents it, and cite the evidence that the
mechanism works. A change that touches a listed surface must cite the
row it affects. The inventory is re-run at every release and at the
weekly retro pass over merged work.

The governing axiom: there is no reason why someone who puts their
bitcoin into the Mastercoin layer cannot get it back out if it is
theirs to take out. Every row below is that axiom made specific.

---

## 1. Theft — someone takes the backing bitcoin

**Mechanism.** There is nothing pooled to take. The layer is
non-custodial: no admin keys, no operator-held funds, no freeze, seize,
or clawback function, no upgrade switch that could introduce one.
Backing sits in holder-bound vaults on Bitcoin itself.

**Evidence.**
- Design: FORCE-EXIT.md — holder-mandatory vaults, no operator-only
  path. Live state: draft PR #383 (`design/306-force-exit-complete`,
  head `743754a0ba`), open and unmerged at the 19 Dec 2026 check.
- IN FLIGHT: a privilege census — a mechanical enumeration of every
  privileged operation reachable in the codebase, each classified with
  file:line evidence, so the "the list is empty" claim is checkable
  rather than asserted (filed 18 Dec 2026, per the source draft).
  **Unverified on the live repo:** no PR, issue, or branch for the
  census was found at the 19 Dec 2026 check, so this row does not
  claim it has landed.

**Status: mechanism by construction; census in flight (unverified
on the live repo).**

## 2. Trapping — the bitcoin is there, the holder cannot get it out

**Mechanism.** The guaranteed exit. Each note carries a pre-positioned
exit its holder can execute with only a Bitcoin miner's cooperation —
no operator alive, honest, or reachable. Quorum death, operator
abandonment, and layer shutdown are the same case to the exit path:
irrelevant.

**Evidence.**
- Built: draft PR #416 (force-exit, issue #306), open and unmerged;
  current head `c8ffc66d40` at the 19 Dec 2026 check. It incorporates
  the red team's double-claim finding and its fix (see row 4).
- The live death drill has **PASSED** since the draft was written:
  peg in on regtest, every operator process stopped and operator keys
  deleted, and the holder alone exited two vaults through the CLTV
  branch on a live node (two independent runs; harness fixes pushed to
  draft PR #439, head `a5c4be65ab`). The drill report is a job report
  held outside the repo; no verdict comment is posted on PR #439, so
  the checkable repo-side evidence is the harness head itself.
- Tier-(c) QA of PR #416 **FAILED** on head `79ecbb2cd0` (verdict
  posted as a comment on PR #416, 18 Dec 2026): one blocking finding
  (Q1/F3, the (vault, nullifier) pair was never verified as a pair)
  plus moderate/minor findings F4–F6/M1–M6. The findings were fixed at
  head `4343802092`, and a delta re-QA on that head returned **PASS**
  (88 passed / 22 pre-existing sandbox socket failures, identical to
  baseline; local job report 20261218-1912 — not posted to GitHub).
  A further fix round then landed at the current head `c8ffc66d40`,
  which has **not** been re-QA'd yet.
- Independent verdicts on the design evaluations: DeepSeek second
  verdict, CONCUR-WITH-FINDINGS on both the quorum and ordering
  evaluations (draft PR #445, head `d8b45c1ba3`). All 13 findings were
  accepted and the corrections pushed to draft PR #419 (head
  `4124a21a8c`) and draft PR #421 (head `5bf4e3fe4e`). A DeepSeek
  re-audit of PR #416 at the fixed head `4343802092` sits in draft
  PR #475; it is a paper audit (no tests executed), not a verdict.
- R1/R2 round-two constructions have landed as draft documents
  (row 5; R1 is draft PR #464).

**Status: built; the death drill passes on a live node. Not solved:
the current PR #416 head (`c8ffc66d40`) still owes independent
verdicts on that same head, and Antony's tap is outstanding.**

## 3. Dilution — counterfeit value silently devalues real holders

**Mechanism.** Note issuance is bounded by proof verification and by
locked backing: supply of notes can never exceed bitcoin actually
locked, and every spend must prove ownership without revealing the
note. A soundness failure in any verifier is a counterfeiting press,
so the verifiers carry the protocol's highest review tier.

**Evidence.**
- This failure class has already fired once and been closed: the
  shielded v3 review found a note spendable eight times via seed
  variation, unchecked anchors, and a deposit replay — all fixed and
  independently re-verified (per the source draft; the associated
  draft PR #340 is still open on the live repo, and the eight-times
  detail itself is **unverified** there).
- Standing: two independent verdicts from different lineages before
  any consensus-adjacent merge; self-audit never suffices.
- The fuzz harness is **built** (draft PR #467, head `6618661d63`):
  eight cargo-fuzz targets covering the eight untrusted-input
  surfaces of the shielded crate (the three proof verifiers, KEM
  decapsulation, note parsing and nullifier derivation, Merkle paths,
  subaddress parsing, exit-claim parsing). It found one OOM in
  `ProveV2Request::deserialize` within 9,729 executions; the cap fix
  is draft PR #473. The Colab campaign itself has **not yet run**.
  On the delta re-QA head the crate suite stood at 88 passed / 22
  pre-existing sandbox failures (see row 2).
- The public supply check job has **finished**: draft PR #466
  (`muse/20261218-1811-public-supply-check`, head `cca2e95669`)
  implements the strongest supply invariant a third party can verify
  from public data alone, with an honest computability table —
  total notes outstanding is not publicly computable for the pool by
  design, and the residual trust is named, not hidden
  ([SUPPLY-CHECK.md](SUPPLY-CHECK.md)). Implemented, not activated
  on any live pool, not audited; stacked on PR #416 head
  `4343802092`, so it predates the current #416 head.

**Status: one real incident closed (per draft; detail unverified);
fuzz harness built with one finding already fixed in draft, campaign
not yet run; supply check implemented in draft PR #466.**

## 4. Sweeping — backing moved out from under the notes

**Mechanism.** The hardening trio, all test-covered: backing is
sweep-proof (no path moves vault funds except a valid exit),
supersession is ordered (vault rotation cannot orphan or double-bind
a note), and double-claim is excluded (one note, one exit, ever —
enforced by a global spent-nullifier set, not per-vault bookkeeping).
The denomination floor (R3, ruled 18 Dec 2026: ~713,000 sats, taken as
fixed in the R1/R2 round-two constructions) guarantees no note exists
that is too small to carry its own exit.

**Evidence.**
- Red team (independent, adversarial): sweep PASS, supersession PASS,
  double-claim FOUND — one note bound to two vaults, both binding
  proofs verifying. Fixed on PR #416 (per-note binding index, global
  spent-nullifier check in the exit path); the fix was re-verified
  against the red team's own tests, 2/2 passing.
- The second independent attack then landed: the tier-(c) QA (row 2)
  constructed a fresh variant of the same family (Q1/F3 — burn
  another note's nullifier from your own vault) and **FAILED** head
  `79ecbb2cd0`. Fixed at `4343802092` (nullifier derived from the
  bound (note, vault) pair and re-verified at every entry point);
  delta re-QA **PASS** on that head, including Q1 refused at all
  five entry points it exercised.
- Supersession is now proven **live**, closing the gap the death
  drill named: the extended harness on draft PR #439 (head
  `a5c4be65ab`) rotated a vault while operators lived, killed every
  operator, and the stale exit was refused by the restarted node
  (`missing-inputs`) while the current-state holder-only exit
  succeeded for the exact amount (two independent runs; local job
  report 20261219-0321, not posted to GitHub).

**Status: hardened; attacked twice independently, the second attack
found and fixed a real variant, delta re-QA passed at `4343802092`,
and supersession is proven on a live node. The current head
`c8ffc66d40` still owes its own re-QA (row 2).**

## 5. Exposure — a holder is identified and targeted

**Mechanism.** Publication is batched and denomination-uniform:
what reaches Bitcoin does not distinguish one holder's exit from
another's, and the candidate set must not shrink as the pool grows.
No design element may add a note-to-holder link that Bitcoin alone
would not reveal.

**Evidence.**
- Design: Scenario A ruling (18 Dec 2026) — the ordering registry
  survives only unbundled, holding no keys and no custody, publishing
  batched nullifiers only (draft PR #438).
- The DeepSeek second verdict's finding F-O1 flipped a safety
  sub-claim of the hash data tier. It was answered claim-by-claim:
  the corrected ordering evaluation (draft PR #421, head
  `5bf4e3fe4e`) narrows the claim — safety holds at the full tier;
  at the hash tier equivocation resolution requires the DA-wait /
  demotion rule specified in the registry spec (draft PR #422,
  `REGISTRY-SPEC.md` §1.5.4, `DA_WAIT_BLOCKS = 12`). The withdrawn
  wording does not ship; the narrowed claim is what stands.
- R2 (privacy surface) round 2 has **landed** as a construction:
  cohort-bucketed rings make the epoch-conditioned candidate set
  non-decreasing as the pool grows, with the bound derived
  (`SCENARIO-A-R2-PRIVACY-ROUND2.md` in draft PR #438, head
  `dbbf6c2660`, also stacked into draft PR #464). R1 round 2
  (provisional finality) landed alongside it as draft PR #464
  (head `9380792061`). Neither is built or merged; both are
  DESIGN-only documents.
- Supporting quantification: draft PR #471 (anonymity-set
  quantification behind the privacy gate).

**Status: still the least-closed row in this inventory. The
round-two constructions have landed as draft design documents and
F-O1 is answered by narrowing, but nothing here is built, merged,
or activated.**

## 6. Betrayal by update — the rules change under people already in

**Mechanism.** Consensus on `main` does not change. New consensus
lives only on feature branches behind activation heights that default
to never. Retired features are refused at the node level. Independent
implementations cross-check state continuously; a disagreement is a
stop-the-line event, not a statistic.

**Evidence.**
- PR #125 (**merged** 13 Dec 2026, verified on the live repo): the
  node refuses mainnet activation of the two retired features
  (`FEATURE_BETTING`, `FEATURE_FEES`).
- The disposition registry: all feature gates dispositioned in
  `doc/mastercoin/FEATURE-GATES.md` on `main`, no unowned activation
  placeholders.
- LIVE INCIDENT, being closed: an independent indexer's consensus
  hash disagrees with ours above the last embedded checkpoint
  (562,708). The divergence was caught by exactly this cross-check.
  Working assumption, at the maintainer's direction: the independent
  state is correct and ours is wrong. On the live repo the
  checkable state at 19 Dec 2026 is: the differential-harness starter
  issue #449 is **closed**, the fast-sync/snapshot issue #425 remains
  **open**, and oracle values remain held pending the consensus-hash
  cross-check (see the corrected wording in draft PRs #446/#447).
  The draft's narrower claim — that the investigation has narrowed
  to a fee-cache key form, with a reproducing test in build — is
  **unverified** on the live repo.

**Status: mechanism landed; one live incident in remediation, and
the incident is the evidence the mechanism works.**

---

## What this inventory is not

- It is not a claim that the layer cannot fail. It is the claim that
  each named failure has a named defence and named evidence, and that
  the list itself is maintained. A harm not on this list is a defect
  of the list, and finding one is a contribution.
- Two limits are information-theoretic, not engineering: there is no
  trustless price oracle, and nothing settles faster than Bitcoin
  itself. Neither is a holder-harm vector here because no mechanism
  in the layer depends on either.

## Maintenance rule

Any PR that adds a privileged operation, touches a verifier, changes
the exit path, changes publication shape, or moves an activation must
cite the row it affects and update that row's evidence in the same
PR. Rows may move from owed to landed only on evidence a second
lineage has checked.
