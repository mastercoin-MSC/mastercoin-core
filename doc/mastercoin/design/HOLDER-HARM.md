# Holder-Harm Inventory — Mastercoin shielded layer

**Status:** living inventory, first published 19 Dec 2026. Refreshed
19 Dec 2026 against `origin/main` at `084df3499` (Merge pull request
#543, `muse/20261219-1534-306-holder-harm`). Every status below was
re-verified against the live repository on that date; where a claim
could not be verified there, it is marked unverified rather than
carried forward. Companions: [FORCE-EXIT.md](FORCE-EXIT.md) (merged PR
#383, build merged PR #416, L1 serializer merged PR #495), [SUPPLY-CHECK.md](SUPPLY-CHECK.md)
(draft PR #466, OPEN), [306-HOLDER-HARM-INVENTORY.md](../evidence/306-HOLDER-HARM-INVENTORY.md)
(merged PR #543) and privilege census draft PR #484 (OPEN). QA owner:
Muse. Merge authority: lead maintainer only.

**Reconciliation with PR #543 (merged).** PR #543 merged
`doc/mastercoin/evidence/306-HOLDER-HARM-INVENTORY.md` — the
granular, code-level enumeration as merged on `main` (42 harms: 5
prevented, 23 partially mitigated, 14 open, each with `file:line`
evidence on the merged branch). This file is the companion
axiom-level view (six holder-harm classes, mechanism plus evidence
pointer). Where a harm has a granular `G`/`V`/`P` row in #543, this
file points to it rather than duplicating counts; where the two
files would read as contradictory, #543's code-level rating prevails
and the granular row is the one to act on. Cross-link: #543 is the
authoritative harm count and gate list (gates: #482, #483, rotation
re-binding, exit-wallet wiring). This file does not add a competing
count.

**Refresh note (Gemini 1736 NEEDS-FIX for #480 pre-merge draft).**
The original #480 draft (`muse/20261219-0340-holder-harm-inventory`,
head `b21a277529`) was written pre-merge and still marked #383 and
#416 as open/unmerged and #484 as unfound/unverified. Both #383 and
#416 are now MERGED on `main`; the privilege census is now OPEN as
PR #484 (`muse/20261218-1810-privilege-census`, head `bbb13a88bf`).
Every stale status row below is updated against current `main` and
merged PRs, and #484 is cross-linked in Row 1.

Purpose: enumerate every way a holder of shielded notes could be harmed,
name the mechanism that prevents it, and cite the evidence that the
mechanism works. A change that touches a listed surface must cite the
row it affects. The inventory is re-run at every release and at the
weekly retro pass over merged work. Code-level harms are re-run in
the #543 inventory; this file is updated in the same PR that changes
one of its rows.

The governing axiom: there is no reason why someone who puts their
bitcoin into the Mastercoin layer cannot get it back out if it is
theirs to take out. Every row below is that axiom made specific.

---

## 1. Theft — someone takes the backing bitcoin

**Mechanism.** For the vaulted path, there is nothing pooled to take:
the layer is non-custodial by construction — no admin keys, no
operator-held funds, no freeze, seize, or clawback function, no
upgrade switch that could introduce one. Backing sits in
holder-bound vaults on Bitcoin itself. The unqualified form of this
claim ("nothing pooled, nothing to steal") has been mechanically
checked and does **not** hold on the wider surface; see Evidence.

**Evidence.**
- Design: FORCE-EXIT.md — holder-mandatory vaults, no operator-only
  path. Live state on `origin/main` at `084df3499`: **merged PR #383**
  (`design/306-force-exit-complete`, head `743754a0ba`, MERGED;
  `FORCE-EXIT.md` on `main`). Build: **merged PR #416** (`muse/20261217-306-force-exit-build`,
  force-exit module), L1 serializer **merged PR #495**. Granular
  vault-theft rows: #543 `G1` (script-level prevented), `G2`/`G11`/
  `G13` (wallet-verification / forged-checkpoint residues).
- **Privilege census — now OPEN as draft PR #484**
  (`muse/20261218-1810-privilege-census`, head `bbb13a88bf`, OPEN).
  The census enumerates every privileged operation reachable in the
  codebase and finds **30 genuinely privileged (class c) operations**
  (C1–C30), with per-item file:line evidence in
  `doc/mastercoin/design/PRIVILEGE-CENSUS.md` on that branch. Its §6
  verdict is that Row 1's unqualified claim is **contradicted on
  `main` and on merged PR #416**: pooled value exists in ≥8 places;
  admin keys include unbacked pool mint (`pool_server.rs:306,1423`,
  C1), epoch-flush force (C2) and quorum checkpoint control (C3);
  freeze primitives exist (C8/C15); the upgrade switch exists (C16,
  activation/deactivation). Bounded truths the census retains: no
  literal seize/clawback consensus function exists, and Omni
  property 1 is not grant/freeze-able. Until #484 merges, this row
  does not claim "the list is empty"; it claims the vaulted-path
  construction is by-construction prevented and cites #484 for the
  contemporaneous finding that wider privileged power remains.
- Granular operator-trust residues are enumerated in #543
  (`P39` token-holder unbacked mint, `P40` empty-attestation epochs,
  `G19` synthetic outpoints) — consult #543 rather than duplicating
  here.

**Status: mechanism by construction for the vaulted path; census
OPEN — PR #484 finds 30 (c)-class privileged operations, so the
unqualified "nothing pooled to take" claim is contradicted pending
#484. See #484 §6 and #543 P39/P40.**

## 2. Trapping — the bitcoin is there, the holder cannot get it out

**Mechanism.** The guaranteed exit. Each note carries a pre-positioned
exit its holder can execute with only a Bitcoin miner's cooperation —
no operator alive, honest, or reachable. Quorum death, operator
abandonment, and layer shutdown are the same case to the exit path:
irrelevant.

**Evidence.**
- Built and **merged**: PR #416 (force-exit, issue #306), MERGED
  (merge commit `2a709dd0` and follow-on `91ea0d15c6` "test: #306
  supersession death drill on merged force-exit"). L1 exit serializer
  and evidence producer: **merged PR #495** (`357b51d7b0`,
  `exit_l1.rs`). The red team's double-claim finding and its fix are
  incorporated in the merged code (see Row 4). Supersession death
  drill on merged code is now on `main` (`91ea0d15c6`; PR #509 drill
  merge noted in history).
- The live death drill has **PASSED** on the pre-merge head and its
  pass is the basis for the merged code: peg in on regtest, every
  operator process stopped and operator keys deleted, and the holder
  alone exited two vaults through the CLTV branch on a live node
  (two independent runs; harness fixes on draft PR #439, head
  `a5c4be65ab`, still OPEN). The drill reports are job reports held
  outside the repo; no verdict comment is posted on PR #439, so the
  checkable repo-side evidence is the harness head plus the merged
  supersession-death-drill test on `main`.
- Tier-(c) QA history of PR #416 (pre-merge): **FAILED** on head
  `79ecbb2cd0` (verdict posted as a comment on PR #416, 18 Dec 2026;
  blocking finding Q1/F3 — the (vault, nullifier) pair was never
  verified as a pair — plus F4–F6/M1–M6), fixed at `4343802092`
  with delta re-QA **PASS** (88 passed / 22 pre-existing sandbox
  socket failures, identical to baseline; local job report
  20261218-1912 — not posted to GitHub). A further fix round landed
  at `c8ffc66d40` pre-merge; the merged tree includes those fixes.
- Independent verdicts on the design evaluations (still OPEN drafts,
  for provenance only): DeepSeek second verdict,
  CONCUR-WITH-FINDINGS on both quorum and ordering evaluations (draft
  PR #445, head `d8b45c1ba3`, OPEN). All 13 findings were accepted and
  corrections pushed to draft PRs #419/#421 (both OPEN). A DeepSeek
  re-audit of PR #416 at `4343802092` sits in draft PR #475 (OPEN; paper
  audit, not a verdict).
- R1/R2 round-two constructions: draft design documents only (Row 5;
  R1 is draft PR #464, OPEN; R2 stacked in draft PR #438, OPEN).
- Granular trapping residues are enumerated in #543 — prefer #543:
  `G3` (CLTV ~6-month delay, partially mitigated), `G4` (refusal of
  admission/rotation/peg-out), `G14` (package/preimage loss, open),
  `G16` (denomination floor, open), `P33` (pooled peg-out unwired,
  open — the most serious open harm in #543).

**Status: built and merged; the death drill passes on a live node
and its merged supersession-death-drill test is on `main`.
Open residues are named in #543 (G3/G4/G14/G16/P33); see #543 for the
authoritative list. Antony's merge tap for this layer is satisfied
by the #416 merge; ongoing usability depends on exit-wallet wiring
(see #543 gates).**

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
  independently re-verified (per the source draft; the eight-times
  detail itself remains **unverified** on the live repo and is
  carried only as per-draft). Associated PR #340 is now **MERGED**
  (merge `ba4258bc23`, `muse/20261215-0829-271-v3-settlement`) — the
  pre-refresh claim that "PR #340 is still open" is stale and is
  corrected to MERGED. Granular dilution harms: #543 `V24` (deposit
  value not bound to L1 output — open, gate #483), `V25` (L1 id
  resurrection by rollback), `V26` (rollback resurrects spent notes),
  `V27` (snapshot forgery), `V31` (overflow — prevented), `V32`
  (cross-network replay — prevented) — consult #543 for ratings.
- Standing: two independent verdicts from different lineages before
  any consensus-adjacent merge; self-audit never suffices.
- The fuzz harness is **built** (draft PR #467, head `6618661d63`,
  still OPEN): eight cargo-fuzz targets covering the eight
  untrusted-input surfaces of the shielded crate (the three proof
  verifiers, KEM decapsulation, note parsing and nullifier
  derivation, Merkle paths, subaddress parsing, exit-claim parsing).
  It found one OOM in `ProveV2Request::deserialize` within 9,729
  executions; the cap fix is draft PR #473 (OPEN). The Colab campaign
  itself has **not yet run** (verified against live PR states: both
  OPEN at refresh).
- The public supply check job has **finished** as an implementation:
  draft PR #466 (`muse/20261218-1811-public-supply-check`, head
  `cca2e95669`, OPEN) implements the strongest supply invariant a
  third party can verify from public data alone, with an honest
  computability table — total notes outstanding is not publicly
  computable for the pool by design, and the residual trust is named,
  not hidden ([SUPPLY-CHECK.md](SUPPLY-CHECK.md)). Implemented, not
  activated on any live pool, not audited; stacked on PR #416 head
  `4343802092`, so it predates the merged #416 head.

**Status: one real incident closed (eight-times detail unverified);
fuzz harness built with one finding fixed in draft PR #473 (still
OPEN), campaign not yet run; supply check implemented in draft PR
#466 (OPEN). Granular mint/dilution gates are #483 and #482 — see
#543 V24/V25/V26 for the authoritative ratings; this row does not
duplicate those counts.**

## 4. Sweeping — backing moved out from under the notes

**Mechanism.** The hardening trio, all test-covered on merged code:
backing is sweep-proof (no path moves vault funds except a valid
exit), supersession is ordered (vault rotation cannot orphan or
double-bind a note), and double-claim is excluded (one note, one
exit, ever — enforced by a global spent-nullifier set, not
per-vault bookkeeping). The denomination floor (R3, ruled 18 Dec
2026: ~713,000 sats, taken as fixed in the R1/R2 round-two
constructions) guarantees no note exists that is too small to carry
its own exit.

**Evidence.**
- Red team (independent, adversarial): sweep PASS, supersession PASS,
  double-claim FOUND — one note bound to two vaults, both binding
  proofs verifying. Fixed on merged PR #416 (per-note binding index,
  global spent-nullifier check in the exit path); the fix was
  re-verified against the red team's own tests, 2/2 passing.
- The second independent attack then landed: the tier-(c) QA (Row 2)
  constructed a fresh variant of the same family (Q1/F3 — burn
  another note's nullifier from your own vault) and **FAILED** head
  `79ecbb2cd0`. Fixed at `4343802092` (nullifier derived from the
  bound (note, vault) pair and re-verified at every entry point) and
  merged in PR #416; delta re-QA **PASS** on that head, including Q1
  refused at all five entry points it exercised.
- Supersession is now proven **live** on the merged code, closing the
  gap the death drill named: the extended harness on draft PR #439
  (head `a5c4be65ab`, OPEN) rotated a vault while operators lived,
  killed every operator, and the stale exit was refused by the
  restarted node (`missing-inputs`) while the current-state
  holder-only exit succeeded for the exact amount (two independent
  runs; local job report 20261219-0321, not posted to GitHub). The
  merged tree also carries PR #509's supersession death drill test
  (`91ea0d15c6`).
- Granular sweeping residues are enumerated in #543 (`G5` rotation
  cannot re-bind — open, gate rotation re-binding; `G6` intra-epoch
  collusion — partially mitigated; `G8` same note twice under two
  vaults — partially mitigated; `G10` forged exit evidence — open;
  `G20` no cooperative/rotation builder — open). Prefer #543 for the
  rating; this row records the attack history, not the count.

**Status: hardened; attacked twice independently, the second attack
found and fixed a real variant, delta re-QA passed at `4343802092`,
supersession proven live, and the fix is merged in PR #416. Open
residues are named in #543 (G5/G10/G20); do not duplicate their
ratings here.**

## 5. Exposure — a holder is identified and targeted

**Mechanism.** Publication is batched and denomination-uniform:
what reaches Bitcoin does not distinguish one holder's exit from
another's, and the candidate set must not shrink as the pool grows.
No design element may add a note-to-holder link that Bitcoin alone
would not reveal.

**Evidence.**
- Design: Scenario A ruling (18 Dec 2026) — the ordering registry
  survives only unbundled, holding no keys and no custody, publishing
  batched nullifiers only (draft PR #438, OPEN).
- The DeepSeek second verdict's finding F-O1 flipped a safety
  sub-claim of the hash data tier. It was answered claim-by-claim:
  the corrected ordering evaluation (draft PR #421, head
  `5bf4e3fe4e`, OPEN) narrows the claim — safety holds at the full
  tier; at the hash tier equivocation resolution requires the DA-wait /
  demotion rule specified in the registry spec (draft PR #422, OPEN,
  `REGISTRY-SPEC.md` §1.5.4, `DA_WAIT_BLOCKS = 12`). The withdrawn
  wording does not ship; the narrowed claim is what stands.
- R2 (privacy surface) round 2 has **landed** as a construction:
  cohort-bucketed rings make the epoch-conditioned candidate set
  non-decreasing as the pool grows, with the bound derived
  (`SCENARIO-A-R2-PRIVACY-ROUND2.md` in draft PR #438, head
  `dbbf6c2660`, also stacked into draft PR #464, OPEN). R1 round 2
  (provisional finality) landed alongside it as draft PR #464
  (head `9380792061`, OPEN). Neither is built or merged; both are
  DESIGN-only documents (verified OPEN at refresh).
- Supporting quantification: draft PR #471 (anonymity-set
  quantification behind the privacy gate, OPEN).
- Granular privacy residue in #543: `G22` (vault existence/
  denomination privacy leakage — partially mitigated, batching and
  P2WSH hash-hiding exist; no anonymity-set quantification). Link,
  do not duplicate.

**Status: still the least-closed row in this inventory. The
round-two constructions have landed as draft design documents
(still OPEN) and F-O1 is answered by narrowing, but nothing here is
built, merged, or activated. Granular leakage is rated in #543
G22.**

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
  checkable state at 19 Dec 2026 (verified at refresh) is: the
  differential-harness starter issue #449 is **CLOSED**, the
  fast-sync/snapshot issue #425 remains **OPEN**, and oracle values
  remain held pending the consensus-hash cross-check. The corrected
  wording previously carried in draft PRs #446/#447 is now in
  **MERGED** PRs #446/#447 (both MERGED at refresh; the pre-refresh
  "draft" label is stale for these two). The draft's narrower claim —
  that the investigation has narrowed to a fee-cache key form, with a
  reproducing test in build — is **unverified** on the live repo and
  is not carried as verified here.

**Status: mechanism landed; one live incident in remediation, and
the incident is the evidence the mechanism works. Checkable live
state: #449 CLOSED, #425 OPEN, oracle values held; #446/#447 now
merged.**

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
- It is not a competing harm count to `306-HOLDER-HARM-INVENTORY.md`
  (PR #543). That file is the granular, code-level enumeration; this
  file is the axiom-level companion. Where they overlap, #543 prevails.

## Maintenance rule

Any PR that adds a privileged operation, touches a verifier, changes
the exit path, changes publication shape, or moves an activation must
cite the row it affects and update that row's evidence in the same
PR. Rows may move from owed to landed only on evidence a second
lineage has checked. Granular code-level harms should be added to
`306-HOLDER-HARM-INVENTORY.md` (PR #543) in the same PR as the
axiom-level row here when both apply.
