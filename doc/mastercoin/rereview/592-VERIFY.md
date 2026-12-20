# PR #592 — Verify pack (holder-harm inventory refresh)

**Scope.** Independent, docs-only verification of PR #592
(`docs(shielded): #480 holder-harm inventory refreshed against current
main`). Row by row, this pack traces #592's six axiom-level rows against
PR #480 (the original inventory), PR #543 (the prior current inventory,
merged on `main`), and current `main` code; flags any row dropped,
reworded into a weaker claim, or marked closed without a merged fix on
`main`; cross-checks the census C1/C6/C8/C30 rows against PRs
#653/#664/#671; and states the open holder-harm list as found today.
It changes no code, declares no QA verdict (Muse owns verdicts), and
makes no audit claim: it reports which checks and tests exist and which
were executed here, nothing more.

**Headline result.** #592 drops none of the six axiom rows and marks no
row closed without a merged fix: its two status upgrades (Rows 2 and 4)
rest on PR #416/#495, both verified MERGED below. Its Row 1 change is a
strengthening, not a weakening — the unqualified "nothing pooled to
take" claim is explicitly contradicted via census PR #484. Three
defects are found, none of them a silent drop of an axiom row:
(1) two granular pointers #592 repeats from #543 (G5 rotation
re-binding, G10 forged exit evidence) are already stale on current
`main`, where PR #494 and PR #529 have landed the library fixes —
#592 understates progress and, read alone, would re-file finished
work; (2) Rows 2 and 4 drop #480's "current head still owes its own
re-QA / independent verdicts on that same head" caveat without any
merged-tree verdict evidence in the repo, replacing an owed check with
a pre-merge delta PASS and an unverifiable "Antony's merge tap is
satisfied" governance claim; (3) as an axiom companion #592 points to
only 24 of #543's 42 granular rows, and two of the 18 unpointed rows
are open harms a #306 scoping reader needs — P34 (census C8) and V23
(gate #482) — so #592 must never be read as the granular state; #543
remains authoritative, as #592 itself states. Detail and evidence
follow; the open list as found today is in §6.

**Build/test honesty.** NOT BUILT and NOT TESTED by this job. This is a
docs-only verification: every claim below is a source read on the refs
pinned in §1, plus `git diff`/`git show`/`gh` evidence reproduced in
§2–§5. No targeted test was executed here; where an executed result is
quoted (#671's `minor_m1` failure, §5), it is named as that pack's
evidence, not re-run. Nothing in this pack is a pass claim.

---

## 1. Re-pin: actual heads from a fresh `origin` ref

Refs were re-fetched in this seat (`git fetch origin --prune` in a
fresh clone), and every PR head below was confirmed by two independent
routes: the local `origin/muse/*` ref and `gh pr view --json
headRefOid`. Both routes agree on every pin.

| Ref | Commit | Confirmation |
|---|---|---|
| `origin/main` (this job's base; also #592's stated pin) | `084df34991e1f84fb86fc325f4e3667ef629813e` | `Merge pull request #543`; `git rev-parse origin/main` + merge subject agree |
| **PR #592 head (this pack)** | `266b1ace7d78e83638c389dd3a16b7223e0a4d86` on `muse/20261219-1932-480-holder-harm-refresh` | `gh` + `origin/` ref agree; OPEN, draft, base `main`. Diff vs `main`: `doc/mastercoin/design/HOLDER-HARM.md` (+350, new) and `.github/PULL_REQUEST_TEMPLATE.md` (+3) only |
| PR #543 head (merged; prior current inventory) | `0166e9db3ddf1f4b42d653059e150472cb128a6a` on `muse/20261219-1534-306-holder-harm` | Second parent of the `main` merge `084df34991`; adds only `doc/mastercoin/evidence/306-HOLDER-HARM-INVENTORY.md` (+456) |
| PR #480 head (original inventory) | `b21a2775291f0428e5a3f16e937c09aafcf8b97f` on `muse/20261219-0340-holder-harm-inventory` | `gh` + `origin/` ref agree; OPEN. Same two files as #592 (`HOLDER-HARM.md` +249, template +3) |
| Census source (C1–C30) | `bbb13a88bf488c84fa17cd9cbd3f92a692778a27` on `muse/20261218-1810-privilege-census` (PR #484) | `gh pr view 484` agrees; OPEN, not merged |
| PR #653 head (census scoping pack) | `97b5293b93953d68397d9a000d040b1abe8d6222` on `muse/2328-306-census-open-items` | `gh` agrees; adds `doc/mastercoin/rereview/306-CENSUS-OPEN-C1-C6-C8-C30.md` (+595) |
| PR #664 head (verify pack for #613) | `150cd6627aed99f9ede4a65302e1c20cc9065c83` on `muse/20261220-0008-mcb-verify-613-holder-harm` | `gh` agrees; adds `doc/mastercoin/rereview/613-VERIFY.md` (+455) |
| PR #671 head (second-lineage check of #653) | `0db5578080f8f5617aca05ffc82a898d1d6eadd1` on `muse/20261220-0030-mcb-verify-653-census-scoping` | `gh` agrees; adds `doc/mastercoin/rereview/653-CHECK.md` (+371) |
| PR #613 head (fix titled C1/C6/C8/C30) | `c09720581d9e42e6d17b20b35f7549e1000a3135` on `muse/20261219-2058-306-census-fixes` | `gh` agrees; OPEN, draft; 2 commits (C30, C8), 6 files (+188/−30) |
| PR #626 head (superset fix, context) | `bdb974f5c5b8a140502c2444dff65143a518daab` on `muse/2156-306-census-fixes` | `gh` agrees; OPEN; 3 commits (C30, C8, C1/C6), 11 files (+350/−52) |

Merged-state spot checks quoted by #592, re-verified with `gh` in this
seat: PR #383 MERGED, PR #416 MERGED, PR #495 MERGED (merge `357b51d7b0`
in `main` history), PR #340 MERGED (merge `ba4258bc23`), PR #446 MERGED,
PR #447 MERGED, PR #125 MERGED (13 Dec 2026 as #592 states), PR #509
MERGED (drill `91ea0d15c6` on `main`), PR #494 MERGED, PR #529 MERGED,
PR #540 MERGED. Open-state spot checks: PR #484 OPEN, PR #466 OPEN.
Issue checks: #449 CLOSED, #425 OPEN — both as #592 Row 6 states.
`FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` is unchanged on `main`
(`rust/crates/mastercoin-shielded/src/force_exit.rs:130`); #592 moves
no activation parameter. Quarantine held: #592 touches no EVM/Arbitrum,
QSB-mainnet, #38, #294, or #306-prototype surface — its diff is two
documentation files.

---

## 2. Row-by-row trace: #480 → #592, against #543 and current `main`

Both inventories carry the same six rows under the same titles
(Theft, Trapping, Dilution, Sweeping, Exposure, Betrayal by update),
plus the governing axiom, the "what this inventory is not" section, and
the maintenance rule. The template change is identical in both (+3:
cite the `HOLDER-HARM.md` row, update its evidence in the same PR).
No axiom row is dropped. Per-row verdicts use three flags from the job
brief: **DROPPED**, **WEAKENED** (reworded into a weaker claim), and
**CLOSED-WITHOUT-FIX** (marked closed with no merged fix on `main`).

### Row 1 — Theft

- **#480:** mechanism stated unqualified ("There is nothing pooled to
  take… no upgrade switch"); census "IN FLIGHT… **Unverified** on the
  live repo: no PR, issue, or branch for the census was found". Status:
  "mechanism by construction; census in flight (unverified)".
- **#592:** mechanism narrowed to "For the vaulted path…"; the
  unqualified form "has been mechanically checked and does **not**
  hold on the wider surface". Census now cited as OPEN PR #484
  (`bbb13a88bf`) finding 30 class-(c) operations (C1–C30), §6 verdict
  "contradicted on `main` and on merged PR #416", with bounded truths
  retained (no literal seize/clawback; Omni property 1 not
  grant/freeze-able). Granular pointers added: #543 G1 (Prevented),
  G2/G11/G13, P39/P40, G19.
- **Against `main`:** PR #484's head and OPEN state re-verify (§1);
  `pool_server.rs:306,1423` (C1) re-read on `main` — `apply_pegin_inner`
  (`pool_server.rs:306-337`) accepts iff both points are on-curve
  (`:313-317`) and `process_pegin` reads no deposit/amount field, so
  the census contradiction #592 reports is real, not rhetorical.
- **Verdict: not dropped; STRENGTHENED, not weakened; not closed.**
  This is the correct direction of travel — #592 gives up the broad
  claim and keeps only the vaulted-path construction claim. A reader
  must not quote #480's unqualified mechanism from #592; #592 itself
  forbids it.

### Row 2 — Trapping

- **#480:** "Built: draft PR #416… open and unmerged; current head
  `c8ffc66d40`". Status: "built; the death drill passes… **Not solved:**
  the current PR #416 head still owes independent verdicts on that same
  head, and Antony's tap is outstanding."
- **#592:** "Built and **merged**: PR #416, MERGED (merge commit
  `2a709dd0` and follow-on `91ea0d15c6`)"; L1 serializer "merged PR
  #495 (`357b51d7b0`, `exit_l1.rs`)"; status "built and merged; the
  death drill passes… Open residues are named in #543
  (G3/G4/G14/G16/P33)". Two new sentences: "Antony's merge tap for
  this layer is satisfied by the #416 merge" and "ongoing usability
  depends on exit-wallet wiring (see #543 gates)".
- **Against `main`:** the merges re-verify (§1; `2a709dd0b9` and
  `91ea0d15c6` are in `main` history, `exit_l1.rs` and `exit_wallet.rs`
  exist under `rust/crates/mastercoin-shielded/src/`). The granular
  pointers are accurate as #543 ratings: G3 Partially mitigated, G4
  Partially mitigated, G14 Open, G16 Open, P33 Open — and #543 does
  name P33 its most serious open harm (`306-HOLDER-HARM-INVENTORY.md:27-28`),
  as #592 repeats. No bin under `src/bin/` calls `wallet_verify_binding`,
  `accept_note`, or `flush_pegouts` on `main` (searched), so P33's
  "no working peg-out path in the shipped daemons" still holds today.
- **Verdict: not dropped; not closed-without-fix** (the build it claims
  is merged, and it names five residues including the most serious
  one). **WEAKENED in one clause — Finding F-592-3 (§4):** the owed
  same-head verdict caveat disappears, and the tap sentence asserts a
  governance fact no repo evidence can check.

### Row 3 — Dilution

- **#480:** v3 eight-times incident "closed… (per the source draft; the
  associated draft PR #340 is still open…, and the eight-times detail
  itself is **unverified**)"; fuzz harness draft #467, cap fix draft
  #473, "campaign has **not yet run**"; supply check draft #466.
- **#592:** "PR #340 is now **MERGED** (merge `ba4258bc23`)" with the
  stale "still open" wording explicitly corrected; eight-times detail
  still "remains **unverified**… carried only as per-draft"; #467/#473
  and #466 all still OPEN; granular pointers V24 (Open, gate #483),
  V25, V26, V27, V31 (Prevented), V32 (Prevented); gates #483/#482 named.
- **Against `main`:** PR #340 MERGED re-verifies (§1). The v3 code
  behind V23/V24 is unchanged in substance: `rollback_to` still clears
  `used_leaves` and `used_l1_deposits`
  (`rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:236-272`
  region, re-read) and `L1DepositId` is still only `(txid, vout)`
  (`shielded_v3.rs:285-289`), so V24's unbounded-mint rating — and
  #592's decision to keep the row open — is correct today.
- **Verdict: not dropped; not weakened** (the one factual upgrade,
  #340 merged, is true; the unverified detail stays unverified);
  **not closed** — the row's status keeps fuzz campaign, supply check,
  and V24/V25/V26 explicitly outstanding.

### Row 4 — Sweeping

- **#480:** hardening trio "all test-covered"; red-team double-claim
  FOUND and fixed on PR #416 (2/2 re-verified); Q1/F3 FAILED
  `79ecbb2cd0`, fixed `4343802092`, delta re-QA PASS; supersession
  proven live on draft #439. Status ends: "The current head
  `c8ffc66d40` still owes its own re-QA (row 2)."
- **#592:** same history with "merged PR #416" substituted; merged-tree
  drill `91ea0d15c6` (PR #509) added; granular pointers G5 (Open, gate
  rotation re-binding), G6 (Partially mitigated), G8 (Partially
  mitigated), G10 (Open), G20 (Open). Status: "hardened; attacked
  twice independently… and the fix is merged in PR #416. Open residues
  are named in #543 (G5/G10/G20)".
- **Against `main`:** the double-claim/Q1 fixes are in the merged #416
  tree by construction of the merge; the status does not claim the
  residues closed. Two pointers are nevertheless stale on today's
  `main` — **Findings F-592-1 and F-592-2 (§4)**: `BindingRegistry::rotate`
  now exists (`force_exit.rs:1162`, landed by merged PR #494,
  `8d87f3f1fb`), and `import_scanned_exit` now verifies the evidence
  on-chain before any ledger write (`exit_l1.rs:954`, landed by merged
  PR #529, `616cdc6c45`, whose commit message closes exactly the G10
  construction). #592, refreshed against `084df34991` — a `main` that
  already contains both merges — still cites both rows as open.
- **Verdict: not dropped; not closed-without-fix** (what it calls
  hardened is merged; what it calls open it does not close).
  **WEAKENED in one clause** (the dropped owed-re-QA caveat, F-592-3)
  and **STALE in two pointers** (F-592-1/F-592-2). The staleness errs
  conservative — it overstates openness — but an inventory whose job
  is to scope #306 fixes must not point fixers at landed work.

### Row 5 — Exposure

- **#480:** Scenario A unbundled registry (draft #438); F-O1 answered
  by narrowing (drafts #421/#422, `DA_WAIT_BLOCKS = 12`); R1/R2 round-2
  DESIGN-only (drafts #464/#438); quantification draft #471. Status:
  "still the least-closed row… nothing here is built, merged, or
  activated."
- **#592:** identical substance, each draft now explicitly "(OPEN)" /
  "(verified OPEN at refresh)"; granular pointer G22 (Partially
  mitigated) added. Status repeats "still the least-closed row…"
  verbatim in effect.
- **Against `main`:** G22's rating re-reads as Partially mitigated
  (`306-HOLDER-HARM-INVENTORY.md:244-251`: batching and P2WSH
  hash-hiding exist, no anonymity-set quantification). No
  anonymity-set code was found merged; the row's "nothing built,
  merged, or activated" remains the honest state.
- **Verdict: not dropped; not weakened; not closed.** This is the
  cleanest row in the refresh — the refresh changed only citation
  hygiene (OPEN markers), which is what a refresh should do to an
  unchanged row.

### Row 6 — Betrayal by update

- **#480:** "Consensus on `main` does not change…"; PR #125 merged
  (refuses `FEATURE_BETTING`/`FEATURE_FEES`); `FEATURE-GATES.md`
  registry on `main`; LIVE INCIDENT (indexer hash diverges above
  checkpoint 562,708), #449 closed, #425 open, "corrected wording in
  draft PRs #446/#447"; fee-cache narrowing "**unverified**".
- **#592:** "PRs #446/#447 is now in **MERGED** PRs #446/#447 (both
  MERGED at refresh; the pre-refresh 'draft' label is stale)"; #449
  **CLOSED**, #425 **OPEN** "(verified at refresh)"; fee-cache claim
  still "not carried as verified here".
- **Against `main`:** every checkable state re-verifies in this seat —
  #446/#447 MERGED, #449 CLOSED, #425 OPEN (§1). The incident itself
  stays open (oracle values held), and #592's status says so.
- **Verdict: not dropped; not weakened; not closed.** The only
  upgrades are true merge-state corrections.

### Framing sections (axiom, "is not", maintenance rule)

The governing axiom is carried verbatim. "What this inventory is not"
gains one bullet (not a competing count to #543; #543 prevails) — a
strengthening of honesty, since it subordinates #592 to the granular
file. The maintenance rule gains one sentence (granular harms go to
the #543 file in the same PR) — also a strengthening. Neither section
drops a #480 limit: both information-theoretic limits (no trustless
price oracle; nothing settles faster than Bitcoin) survive verbatim.

---

## 3. Granular coverage: what #592 points to in #543, and what it does not

#543 enumerates 42 harms (5 prevented, 23 partially mitigated, 14 open;
counts re-derived from its headings in this seat: G1–G22, V23–V32,
P33–P42). #592's reconciliation paragraph states the correct rule —
"#543 is the authoritative harm count and gate list… This file does
not add a competing count" — and then points to 24 of the 42 IDs:
G1, G2, G3, G4, G5, G6, G8, G10, G11, G13, G14, G16, G19, G20, G22,
P33, P39, P40, V24, V25, V26, V27, V31, V32. Every pointed rating was
re-checked against #543's headings and matches (including G1/V31/V32
Prevented and P33 "most serious").

The 18 unpointed rows are: G7 (CLTV ladder exhaustion, Partially
mitigated), G9 (bare-nullifier burn, Prevented), G12 (checkpoint
equivocation, Partially mitigated), G15 (exit fee under-pricing,
Partially mitigated), G17 (dust payout, Prevented), G18
(sub-denomination remainder, Partially mitigated), G21
(shallow-confirmation import, Partially mitigated), V23 (WOTS+ leaf
reuse after rollback, **Open — gate #482**), V28 (public-authorization
double-spend surface, Partially mitigated), V29 (zero-amount notes,
**Open**, minor), V30 (note-tree exhaustion, Partially mitigated),
P34 (bridge flush drops queued exits, **Open**), P35 (queued-exit
persistence failure ignored, **Open**), P36 (peg-in double-mint crash
window, Partially mitigated), P37 (unregistered-sender deposit
stranded, **Open**), P38 (reorged deposits stay minted, Partially
mitigated), P41 (forged `MSC1` anchors, Partially mitigated), P42
(saturating wallet balances, Partially mitigated, minor).

**Flag (not a silent drop, but a scoping hazard).** Because #592
declares itself a companion and names #543 authoritative, the 18
absences are not drops of record. They become a hazard only if a
reader scopes #306 work from #592 alone — and the job history shows
that is exactly how these inventories get used (#653 scoped
C1/C6/C8/C30 from the census through #543). Two absences matter most:

- **P34 has no pointer anywhere in #592**, yet P34 is census C8 — one
  of the four items #653 scoped and PR #613 was titled to fix. A
  reader tracing C8 from #592 finds C1 (via P39), C30 (via G11), and
  nothing for C8. §5 carries the item forward so it cannot be lost.
- **V23 has no pointer**, although #592 Row 3 names gate #482 in prose
  ("Granular mint/dilution gates are #483 and #482"). The gate is
  named; its harm row is not. V29 (the other unpointed Open row) is
  minor and is listed here so the open count reconciles.

One narrower wording point in the same family: Row 4's status line
names only "(G5/G10/G20)" as open residues while its own evidence
bullet also lists G6/G8 as partially mitigated. The evidence is
complete; the status line a skim-reader quotes is narrower. Rows 2
and 3 do not have this defect (their status lines match their
evidence bullets).

---

## 4. Findings on #592

**F-592-1 — G5 pointer stale: rotation re-binding has landed at
library level on `main`.** #592 Row 4 cites "#543 G5 (rotation cannot
re-bind — open, gate rotation re-binding)". On current `main`,
`BindingRegistry::rotate` exists (`force_exit.rs:1162-1230` region,
re-read: spent-note refusal, bound-pair check, old-holder-only
authorisation, `verify_rotation_outputs`, in-place leaf replacement
with `superseded_bindings` audit history), landed by merged PR #494
(`8d87f3f1fb`, in `main` history before the #543 merge itself).
#543's G5 text ("there is no `rotate` method") was true at its stated
scope (`53b1130583`) and false by the time #592 refreshed against
`084df34991`. What remains open is the daemon half: no `src/bin`
caller wires rotation (searched, §2 Row 2), and G20's cooperative L1
transaction builder is still absent (`exit_l1.rs` serializes only
the unilateral exit; `exit_wallet.rs` from merged PR #540 builds the
holder's unsigned unilateral exit, not a cooperative rotation spend).
Correct restatement for a refreshed inventory: G5 library-closed by
#494, unwired in shipped daemons; G20 still open. Severity: accuracy
— #592 overstates openness, so no holder is endangered by the error,
but the next #306 scoping round would re-file landed work.

**F-592-2 — G10 pointer stale: scanned-exit evidence is now verified
on-chain at import on `main`.** #592 Row 4 cites "#543 G10 (forged
exit evidence — open)". Merged PR #529 (`616cdc6c45`, commit message
re-read) changed `import_scanned_exit` (`exit_l1.rs:954`) to re-fetch
and re-parse the block, require the named transaction to spend the
claimed vault outpoint, and require its single MCEX nullifier to
equal both the evidence nullifier and the registry-derived pair
nullifier, with refusals preceding any spend and regression tests in
`tests/exit_l1.rs` covering the forged-txid and wrong-nullifier
shapes. That is the G10 construction closed at the importer. The
residue that survives is narrower than G10's statement: a caller can
still *construct* `ConfirmedExitEvidence` from public fields
(`force_exit.rs:1205-1209` region as #543 cites) — but after #529 the
importer no longer trusts the construction, which was the harm.
Correct restatement: G10 closed at the import path by #529;
evidence-construction hygiene remains a wiring-time discipline.
Severity: accuracy, same direction as F-592-1.

**F-592-3 — Rows 2 and 4 drop the owed same-head verdict caveat
without merged-tree evidence (the one weakening found).** #480
carried the caveat twice: Row 2 status ("the current PR #416 head
`c8ffc66d40` still owes independent verdicts on that same head") and
Row 4 status ("still owes its own re-QA"). #592 deletes both and
substitutes the pre-merge history (FAILED `79ecbb2cd0` → fixed
`4343802092` → delta re-QA PASS) plus the merge itself. The merge is
real, but nothing in the repo shows an independent verdict, a re-QA,
or executed test counts on the merged tree at `2a709dd0`/`084df34991`;
the "88 passed / 22 pre-existing sandbox socket failures" figures
#592 repeats are, by #592's own Row 2 wording for the drill reports,
"job reports held outside the repo… not posted to GitHub". Under
#592's own maintenance rule ("Rows may move from owed to landed only
on evidence a second lineage has checked"), the honest refreshed
status is "built and merged; same-head independent verdict still
owed on the merged tree", not the unqualified "built and merged; the
death drill passes". The companion sentence "Antony's merge tap for
this layer is satisfied by the #416 merge" asserts a maintainer
governance fact that no commit, PR state, or file in the repository
can confirm or refute; it should be struck or sourced. Severity:
wording — the underlying build is merged, so this weakens the
inventory's evidence discipline, not holder safety directly.

**F-592-4 — Carried QA counts and drill passes rest on out-of-repo
job reports.** Row 2's death-drill PASS (two runs, harness head
`a5c4be65ab` on still-OPEN draft PR #439) and Row 4's "2/2 passing"
red-team re-verification and delta re-QA PASS are all, as #592 partly
acknowledges, local job reports (20261218-1912, 20261219-0321) with
no GitHub-posted verdict. The merged supersession-death-drill test
(`91ea0d15c6`) is real in-repo evidence and #592 correctly adds it;
the pre-merge drill narrative around it remains unverifiable from
the repository. A refreshed inventory should mark those three claims
UNVERIFIED-per-repo (its own honesty rule for Row 3's eight-times
detail, which it does apply there) instead of stating them as fact.
Severity: evidence hygiene; no rating depends solely on these claims
except through F-592-3.

**Non-findings (checked, clean).** (a) The `084df3499` pin in #592's
header is exactly today's `origin/main` — the refresh is not stale
at its base, only in the two F-592-1/2 pointers it inherited from
#543's older scope. (b) The privilege-census head `bbb13a88bf`, the
#439/#445/#421/#464/#438/#422/#471 draft heads, and the #466/#467/#473
OPEN states #592 quotes were not all individually re-fetched; the
load-bearing ones (#484, #466, #613, #626, #653, #664, #671) were
(§1), and no finding above depends on the rest. (c) #592 adds no
competing harm count — its "42 harms: 5 prevented, 23 partially
mitigated, 14 open" restatement of #543 re-derives exactly from
#543's headings in this seat.

---

## 5. Cross-check: C1/C6/C8/C30 against PRs #653, #664 and #671

The job brief's premise — "#653 scoped C1/C6/C8/C30 from the
inventory; #613 fixed them" — is half right, and the three packs
disagree with the brief in a way #592's readers must not inherit.
What #592 itself claims about these four items is only indirect:
C1 via Row 1's census citation (`pool_server.rs:306,1423`) and P39,
C30 via Row 1/2's G11 pointer, C6/C8 not at all (C6 has no #543 rated
row; C8 is P34, unpointed per §3). The lineage as re-verified here:

| Item | On `main` today (re-read) | #653 scope | #613 fix | #664 verification | #671 second-lineage check |
|---|---|---|---|---|---|
| C1 ≈ P39 (+ P36 pool half): unbacked peg-in mint | **Open, confirmed.** `process_pegin` reads no deposit field; `apply_pegin_inner` on-curve only, no dedup (`pool_server.rs:306-337,1423-1461`) | CONFIRMED; #626 draft PARTIAL; residues: invented ids pass, restart forgets memory-only set; WAL job scoped (§2.5) | **None.** `pool_server.rs` diff vs `main` is empty | Agrees: NOT FIXED, attack not refused (§3) | Agrees; adds F-653-1: #653's "PARTIAL" over-credits #613 unless read through to #626 |
| C6: arbitrary reserve sends via bridge RPC client | **Open, confirmed.** `omni_send` (`l1_bridge.rs:201-216`) has no zero/amount/property-0/Exodus refusal; `send_to_address_btc` (`:219-231`) bounds amount only | CONFIRMED, census bound corrected (weaker than stated); #626 PARTIAL by construction; closure is multisig custody or accepted-risk | **None.** Broadcast bodies byte-identical to `main` | Agrees: NOT FIXED including in-layer guards (§4) | Agrees; adds F-653-2: #653 checklist item 10 "PASS on touched paths" overstates — #626 adds no upper amount cap |
| C8 ≈ P34: frozen peg-outs dequeued and lost | **Open, confirmed.** `flush_pegouts_for_epoch` (`l1_bridge.rs:951-1015`): frozen exits to local `blocked` only (`:962-963`), `save_state()?` before broadcast (`:978-979`), `?` drops the tail (`:1002,1009`); latent until P33 wiring | CONFIRMED; #626/#613 draft COMPLETE for the claim; landing = land stack, run e2e, then record closed | **Fixed in code** (re-queue before persist; tail re-queued on error); regression test carries stale `calls.len() == 1` (F-613-1) | Agrees: FIXED in code, test stale, tail-requeue untested (§5) | Agrees; notes tail persist is best-effort (`let _ =`) and untested — carried to §6 |
| C30 = G11: binding checkpoints verify no signatures | **Open, confirmed (modelled, unwired).** `QuorumCheckpoint { payload, signer_pubkeys }` (`force_exit.rs:1315-1318`); `wallet_verify_binding` counts distinct listed pubkeys, verifies no signature (`:1337-1372`); no `src/bin` caller | CONFIRMED; #626 draft COMPLETE (real Schnorr attestations); gate any exit-wallet wiring on the merge; `vault_unspent: bool` split named | **Fixed in code**, byte-identical `force_exit.rs` to #626; forgery-variant tests present | Agrees: FIXED in code, attack tests per variant (§6) | Agrees in code; **executed correction:** `minor_m1_degenerate_operator_keys_refused` FAILS on the #613 head (migrated `ops()` keys broke the holder/operator collision the test asserts) — missed by both #653 (executed nothing) and #664 ("C30 tests pass" prediction) |

Three consequences for anyone using #592 to scope #306 work:

1. **PR #613 must not be credited as a four-item fix.** Its title
   claims C1/C6/C8/C30; its diff discharges C8 and C30 in code only.
   C1 and C6 remain fully open on both `main` and #613. The C1/C6
   code exists only on PR #626 (`bdb974f5c5`), which per #653 and
   #671 does not compile (E0063; one-field repair on the
   `bf13823809` build-fix branch). #592 neither asserts nor implies
   the four-item credit — clean — but it also never says it, and its
   Row 1 census citation is where a hasty reader will look first.
2. **#653's scoping survives second-lineage checking.** #671
   re-verified all four census claims, all §1 pins, and the
   C27/C28 correction (neither fix branch touches C27/C28; no reader
   should treat them as closed), and found only wording-level
   overstatements (F-653-1/2/3), each corrected by #664 or #671 and
   carried into §6 here. No census item, and no half of an item, is
   silently dropped by #653.
3. **No C-item is closed on `main` today.** Until a compiling fix
   stack merges and its tests run, C1/C6/C8/C30 are open on `main`
   regardless of branch code — the standard #543 itself applies
   ("fix branches… do not reduce any rating until merged"), and
   #592 correctly applies the same standard to its own rows.

---

## 6. Open holder-harm list, as found today (on `main` at `084df34991`)

Ratings are #543's as merged, re-checked against current `main` code
in this seat; the two library-level changes since #543's scope
(F-592-1/F-592-2) are shown as re-rated here with their merged-PR
evidence. Everything else stands as #543 rated it — `main` has not
moved since the #543 merge, so no other rating can have changed.
Unmerged fix branches (#613, #626, #482, #483) reduce nothing below.

**Open at the library level (12) — fix or wiring still owed:**

| Item | Harm | Evidence on `main` today |
|---|---|---|
| G11 = C30 | Forged quorum checkpoints (listed pubkeys, no signatures) | `force_exit.rs:1315-1318,1337-1372`; fix in code on #613/#626 only (§5) |
| G14 | Exit package/preimage loss unrecoverable | #543 `force_exit.rs:526-535,686`; no daemon derives/stores packages (no `src/bin` caller) |
| G16 | Smallest denomination cannot exit at high fee rates | #543 `force_exit.rs:93,601-610`, `exit_l1.rs:343-366`; no fee-input path added |
| G19 | Synthetic (planned) outpoints mistaken for funded vaults | #543 `force_exit.rs:695-696`; direct-to-vault funding builder still absent |
| G20 | No cooperative/rotation L1 transaction builder | `exit_l1.rs:317-403` unilateral only; PR #540's `exit_wallet.rs` builds the unsigned unilateral exit, not a cooperative spend |
| V23 | WOTS+ leaf reuse after rollback (gate #482) | `shielded_v3_settlement.rs:236-272` still clears `used_leaves` on rollback (re-read) |
| V24 | Deposit value not bound to L1 output; unbounded mint (gate #483) | `shielded_v3.rs:285-289,687-692` (re-read); no production caller bounds the blast radius, not the layer |
| V29 | Zero-amount notes mintable (minor) | #543 `shielded_v3.rs:204-232`; no zero refusal added |
| P33 | Pooled peg-out unwired in every shipped daemon — most serious open harm | No `src/bin` caller of `flush_pegouts*`/`wallet_verify_binding` (searched); `wallet_daemon.rs` in-pool sends only (#543 P33) |
| P34 = C8 | Bridge flush dequeues frozen exits and drops the broadcast tail | `l1_bridge.rs:962-963,978-979,1002,1009` (re-read); fix in code on #613/#626 only (§5) |
| P35 | Queued-exit persistence failure ignored (`let _ = save_state`) | #543 `l1_bridge.rs:717-737` (current `:919,943` per #653/#671 reads); untouched by the C8 fix |
| P37 | Unregistered-sender deposit stranded silently | #543 `l1_bridge.rs:636-638,707-710`; intent-registration ordering still unbuilt |

**Library-closed since #543's scope — daemon residue only (2):**

| Item | Landed fix on `main` | What remains open |
|---|---|---|
| G5 (was Open) | `BindingRegistry::rotate` + `plan_note_rotation`, merged PR #494 (`8d87f3f1fb`), `force_exit.rs:1162` region | No shipped-daemon rotation wiring; per-transfer L1 rotation still cannot be executed by shipped code (with G20) |
| G10 (was Open) | On-chain evidence verification in `import_scanned_exit`, merged PR #529 (`616cdc6c45`), `exit_l1.rs:954`; regression tests in `tests/exit_l1.rs` | Caller-side evidence *construction* hygiene at wiring time; the importer no longer trusts the construction, which was the harm |

**Census-only open items with no rated #543 row (2):** C1's full
HTTP-endpoint form is rated as P39 (Partially mitigated — token +
WAL, trust remains; the mint itself is unguarded, §5), so C1 is open
in substance under that row. **C6** (arbitrary reserve sends; §5) has
no rated #543 row at all — #543 covers pooled custody only in its
cross-cutting prose (`306-HOLDER-HARM-INVENTORY.md:439-443`) — and
remains open on `main`, closable only by multisig/threshold reserve
custody or an explicit maintainer accepted-risk record.

**Partially mitigated residues (23 in #543; none re-rated here):**
G2, G3, G4, G6, G7, G8, G12, G13, G15, G18, G21, G22, V25, V26, V27,
V28, V30, P36, P38, P39, P40, P41, P42 — each stands exactly as #543
states it, with its named gate (#482-family rollback tombstoning for
V25/V26, rotation re-binding for G4/G6/G7, exit-wallet wiring for
G2/G3/G8/G12/G13/G15/G18/G21). Closing C1/C6/C8/C30 closes none of
the neighbouring items #653 names but does not scope (P33, P35,
bridge-side P36/P38, #482, C27/C28).

**Prevented (5, for completeness):** G1, G9, G17, V31, V32 — #592
points to G1/V31/V32 and omits G9/G17 without consequence (both are
defences a scoping reader does not need to file work against).

---

## 7. Security checklist (12 items) — walked for PR #592

Verdicts judge PR #592's own diff (two documentation files; no code,
no activation, no consensus surface). Where the checklist item is
about code #592 *describes*, the verdict states whether #592's
description is accurate on current `main`; the underlying code state
is given so the row cannot be misread as a code verdict.

| # | Item | #592 | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses, not coins; absolute CLTV, not CSV | PASS (as described) | #592 moves no balance or timelock semantics. The exit it describes uses an absolute block-height CLTV (`exit_wallet.rs` module doc: `nLockTime = cltv_height`, `OP_CHECKLOCKTIMEVERIFY`; `force_exit.rs:130` activation parked at `i32::MAX`). Peg-outs pay an exit *address* (`l1_bridge.rs` flush path). Docs-only diff cannot regress this |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only; reject Exodus/lock/empty | N/A (no code); underlying gap correctly not claimed closed | #592 adds no destination guard and claims none. The gap it would need — `omni_send`/`send_to_address_btc` broadcast without Exodus/address validation (`l1_bridge.rs:201-231`, re-read) — is census C6, still open (§5, §6). Queue-time `validate_exit_address` (`l1_bridge.rs:440` region) pre-exists and is not on the broadcast path |
| 3 | Reorg/rollback of every credit | PASS (as described); code FAIL stands unnamed in #592 | #592 correctly keeps V25/V26 (rollback resurrects deposits/spent notes) and V23 open via #543. The pooled credit half — peg-in credits keyed to no L1 deposit, bridge `minted_txids` unpurged on rollback (P38) — is real on `main` and has no pointer in #592 (§3). #592 asserts no rollback safety, so it passes as a document while the code item remains open |
| 4 | Replay of deposits/bundles/leaves | PASS (as described) | #592 keeps the deposit-replay surface open (V24 pointer; census C1 citation) and invents no replay protection. Code state: verbatim peg-in re-POST mints twice (`pool_server.rs:306-337`, no dedup); WOTS+ leaf replay is V23/#482. Both open (§6) |
| 5 | Nullifiers/seeds bound to the note | PASS (as described) | #592's Row 4 mechanism (pair-derived nullifier, global spent set) matches merged `force_exit.rs` (per-note exclusion at `force_exit.rs:1276-1292` region per #543 G8/G9). #592 changes no nullifier or seed construction |
| 6 | Anchors checked against real roots | PASS (as described); code FAIL correctly carried | #592 carries G11 (= C30) as an open residue via #543 and never claims binding anchors are authenticated. Code state: `wallet_verify_binding` checks the proof against whatever root the payload carries, authenticated by listed pubkeys (`force_exit.rs:1337-1372`) — open on `main`, fixed in code only on #613/#626 (§5) |
| 7 | Network bound and compared | PASS (as described) | #592 claims no new network surface. Described code binds `network_tag` in the binding leaf and refuses cross-network v3 replay (`shielded_v3_settlement.rs:166-168`, `shielded_v3.rs:773` per #543 V32, Prevented). The peg-in path has no network field — acceptable only because deposits are unverified there (items 3–4), which #592 does not disguise |
| 8 | Untrusted counts capped before allocating | N/A | #592 parses nothing and allocates nothing; it introduces no count, length, or envelope surface. (The `attestations`-iteration cap noted by #664/#671 concerns the #613/#626 fix code, not this docs PR.) |
| 9 | Crash consistency — reserve before broadcast | PASS (as described); code FAIL correctly not claimed closed | #592's Row 4 "one note, one exit, ever" describes the force-exit ledger, not the bridge flush. The bridge's dequeue-before-broadcast and swallowed `save_state` errors (P34/P35, `l1_bridge.rs:919,943,962-979`) remain open on `main` (§6); #592 never claims them closed — its defect is only the missing P34 pointer (§3) |
| 10 | Bounds at 0xffff / i64::MAX / zero | PASS (as described) | #592 states no amount bound and therefore misstates none. Code state it describes: v3 per-note `i64::MAX` caps hold (V31 Prevented); `omni_send` still refuses neither zero nor property-0 (C6, open). #592's silence on the latter is the §3 coverage gap, not a false bound claim |
| 11 | Exact script push encodings; OP_FALSE empty push; pinned preimage sizes | N/A | #592 constructs no script and reveals no preimage. The 32-byte preimage and canonical vault script it describes are unchanged merged code (`force_exit.rs:399-421,439-460` per #543 G1/G2) |
| 12 | Mutation check — deleting a critical increment fails a test | N/A for #592; FAIL on `main` stands | A docs PR has no guard to mutate. On the code #592 inventories, the mutation property still fails on `main` for the open items: no deposit counter, re-queue, or signature count exists to delete for C1/C8/C30, and the suites assert the vulnerable behaviours (per #653 §6, #664 §8 desk-traces). #592 claims no test result, so it neither satisfies nor misstates this item |

Summary of the walk: no checklist item FAILs against #592 as a
document — it asserts no false protection on any of the twelve. The
code-level FAILs its inventory covers (items 2, 3, 4, 6, 9, 10, 12 on
the underlying surfaces) all remain open on `main` and are carried in
§6; #592's contribution to them is descriptive, and its two stale
pointers (F-592-1/F-592-2) err toward overstating, not understating,
that openness.

---

## 8. Filing order and non-claims

**Before #592 merges:** (1) correct the G5/G10 pointers per
F-592-1/F-592-2 (library-closed by #494/#529; daemon residue only);
(2) restore the owed-verdict caveat in Rows 2/4 per F-592-3, or cite
merged-tree verdict evidence — and strike or source the "Antony's
merge tap is satisfied" sentence; (3) add pointers for P34 (C8) and
V23 (#482), or an explicit sentence that open rows P34/P35/P37/V23/V29
are carried only in #543. None of these requires code.

**Independent of #592:** land a compiling C1/C6/C8/C30 stack (#626 +
the `bf13823809` build-fix, or #613 retitled to C8/C30 with
F-613-1 repaired), run the four items' tests, repair #671's
`minor_m1` failure on the fix branch, then file the two named
residues (#653 §2.5 WAL-persistence job for C1; §3.5 custody/runbook
job or accepted-risk record for C6). Do not wire `accept_note` into
any wallet daemon before the C30 attestation fix merges (§5).

**Non-claims and limits.** This pack declares no QA verdict and no
audit or red-team result. It reports which checks exist in code,
which tests exist, and that no test was executed here (NOT BUILT /
NOT TESTED); executed results quoted from #671 are that pack's
evidence. PR and issue states were re-pinned against live GitHub
(`gh`) and fresh `origin` refs in this seat (§1); if any head moves,
§§2/5/6 must be re-pointed before use. Neighbouring open items
named but not scoped here (P33/P35, bridge-side P36/P38, #482/#483,
C27/C28) remain open exactly as §6 states. No code was changed by
this job; the only file added is this pack.
