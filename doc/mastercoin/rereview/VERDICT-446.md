# Independent verdict on PR #446 (REVIVAL-ROADMAP.md status update)

- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, independent pass; did not author PR #446).
- **Repository:** `mastercoin-MSC/mastercoin-core`, branch `deepseek/qa-pr446-roadmap`.
- **Requested by:** job `20261218-1657-deepseek-qa-pr446-roadmap`.
- **PR reviewed:** #446, author Muse, head `d60f0b083b7a2b77dc6b427bb992cef05ae3e582` on `muse/roadmap-phase1-complete`, base `main` at `a211f3d6de` (same as this checkout), state open/unmerged.
- **Diff:** one file, `doc/mastercoin/REVIVAL-ROADMAP.md`, `+28/-8` (three commits: `922369f46c`, `1d23895732`, `d60f0b083b`).
- **Method:** read the full diff against `main`; checked every changed claim against the live tree (`FEATURE-GATES.md`, `contrib/mastercoin/tools/feature_gate_inventory.py`, `src/omnicore/rules.{h,cpp}`, `PEG-DESIGN.md`, `MASTERCOIN-SPEC.md`, `README.md`, `RELEASE-READINESS.md`, `FAST-SYNC-STATE-SNAPSHOT.md`, `DOCS-WAVE-20261214.md`, `FEATURE-GATE-PARSER-FIX-SPEC.md`) and public GitHub records fetched over plain HTTPS (no `gh`, no credentials). No C++/Rust build or chain replay was performed.

## One-line verdict

**VERDICT: FAIL** — Phase 1 "complete" rests on a gate count that is wrong against `FEATURE-GATES.md` (roadmap says 32 gates / 11 planned; live registry says 33 / 12 and omits the parser-missed 34th gate), the Stage 0 17-Dec replay/consensus-hash-divergence detail is unrecorded and contradicts `README.md`/`RELEASE-READINESS.md`, and the reversible-sends parking ruling has no repo/public record; the MSC optionality section matches the spec except a minor `PEG-DESIGN` section citation.

## Commands run

| Command | Output summary |
|---|---|
| `git log --oneline -3 origin/muse/roadmap-phase1-complete` | `d60f0b083b` MSC optionality; `1d23895732` statuses; `922369f46c` Phase 1 complete |
| `git diff main...origin/muse/roadmap-phase1-complete --numstat` | `28 8 doc/mastercoin/REVIVAL-ROADMAP.md` (1 file) |
| `git diff main...origin/muse/roadmap-phase1-complete` | 36 changed lines: Phase 0 statuses, Phase 1 heading/PR #125 note, Phase 3 heading/item 8/item 11 status, MSC optionality text |
| `python contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md` | `check: doc/mastercoin/FEATURE-GATES.md is in sync (33 gates)` (exit 0) |
| `git show origin/muse/roadmap-phase1-complete:doc/mastercoin/REVIVAL-ROADMAP.md \| Select-String ...` | head lines 184-185: "all 32 gates (19 active, 11 planned, 2 retired, 0 undecided/unparsed)"; line 191 "Planned (11)" |
| `git merge-base --is-ancestor c384b74ceb HEAD` / `21ab09c8ed` / `4730fa8bf7` | all exit 0 (PR #125, #119, #124 merge commits are ancestors of `main`) |
| GitHub API `pulls/446`, `pulls/125`, `pulls/119`, `pulls/124`, `issues/123`, `issues/62`, `issues/65`, `issues/448`, `issues/449`, `releases` | see claim evidence below |
| GitHub public HTML `discussions/315` | title `Dropping the last MSC dependency: the STO fee` |
| `Select-String src/omnicore/rules.{h,cpp}` for `AUTHORITY_ROTATION_BLOCK`, `AMOUNTBOUNDS_FEATURE_BLOCK`, `PEGGED_FEATURE_BLOCK`, `FEATURE_SAVINGS`, `MSC_SAVINGS_BLOCK` | mainnet rotation/amountbounds NEVER; no savings implementation in `main` |
| `git branch -a --contains 0f947552b8` + GitHub API `pulls/412` | only `remotes/origin/feature/reversible-sends`; PR #412 open draft, unmerged |
| `git show ...:REVIVAL-ROADMAP.md \| Select-String "must\|require\|canonical\|toll\|tax\|need"` | no surviving MSC-required/canonical/toll claim; see Claim 4 |

## Claim 1 — Phase 1 marked complete; PR #125 merged; issue #123 closed; registry counts

**Status: FAIL (counts and coverage claim are factually wrong).**

Verified:
- The heading is changed to `## Phase 1 — Retire the dead-feature overhang (complete)` (PR head line 177), and the PR #125 note reads "merged in PR #125 (13 Dec 2026; `#123` closed)" (head lines 189-190).
- PR #125 is `merged=true`, `merged_at=2026-12-13T04:52:35Z`, base `maintained`; merge commit `c384b74ceb` is an ancestor of this checkout's `main` (`a211f3d6de`). Issue #123 is `closed`, `state_reason=completed`, `closed_at=2026-12-13T04:52:36Z`.
- PR #124 is `merged=true`, `merged_at=2026-12-13T04:35:27Z`; merge commit `4730fa8bf7` is an ancestor of `main`.
- The C++ enforcement described does exist: `src/omnicore/rules.cpp:622-625` `IsFeatureRetired()` returns true for `FEATURE_BETTING`/`FEATURE_FEES`, and `:636-638` refuses mainnet activation.

Contradicted:
- PR head lines 184-185 state the registry covers **"all 32 gates (19 active, 11 planned, 2 retired, 0 undecided/unparsed)"**, and lines 191-196 list **Planned (11)** (omitting `QSB_ID_V2_BLOCK`).
- Live `doc/mastercoin/FEATURE-GATES.md:9` states **`Gate count: 33 (mainnet: 19 active, 12 planned, 2 retired)`**, and `feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md` confirms `in sync (33 gates)` (exit 0). `QSB_ID_V2_BLOCK` is present in the generated table (`FEATURE-GATES.md:46`) as `PLANNED`, and `doc/mastercoin/README.md` also says "all 33".
- The discrepancy is not merely cosmetic: 19+11+2 = 32, while the live registry has 19+12+2 = 33, and the roadmap's planned list omits the extra planned gate. In addition, `doc/mastercoin/FEATURE-GATE-PARSER-FIX-SPEC.md:19,27-34,288-293` records that the inventory parser misses `PEGGED_FEATURE_BLOCK` (because of its brace initializer at `src/omnicore/rules.h:196`), so the real gate count is **34 (19 active, 13 planned, 2 retired)** once F-1 is applied.
- This same stale count was already flagged in `doc/mastercoin/rereview/DOCS-WAVE-20261214.md` under #321 and #434; PR #446 repeats it while marking Phase 1 complete and declaring "Gate passed: zero unowned activation placeholders remain" (head line 203).

A "Phase 1 complete" status on a disposition registry whose stated count/list does not match the generated inventory cannot be accepted as factually correct.

## Claim 2 — Phase 0 statuses

**Status: PARTIAL / FAIL (release facts verified; Stage 0 status is unrecorded and contradicts live docs).**

Verified:
- **PR #119 merged:** `pulls/119` is `merged=true`, `merged_at=2026-12-13T05:16:55Z`, base `maintained`; merge commit `21ab09c8ed` is an ancestor of `main`.
- **Issue #62 closed:** `issues/62` is `closed`, `state_reason=completed`, `closed_at=2026-12-14T14:30:42Z`; the supplied issue record ends with "Closing #62 per @voantony" after the 5/5 Guix second-builder sweep.
- **No release cut:** GitHub Releases API returned an empty list; local tags stop at legacy `v0.12.0.1` (27 Feb 2023); `doc/mastercoin/RELEASE-READINESS.md:77,117,147` states no Mastercoin-line tag/release exists; open issue #448 says "What has never happened is an actual release cut." The added Phase 0 item 1 note (head lines 157-159) is accurate.

Stage 0 text (head lines 160-169) asserts: replay reached tip on 17 Dec 2026 with the parser caught up; publication is held because a cross-check against the upstream maintainer's indexer records shows a consensus-hash divergence somewhere after the embedded-checkpoint range, under diagnosis with the upstream maintainer looped in.
- **Partially corroborated:** `doc/mastercoin/design/FAST-SYNC-STATE-SNAPSHOT.md:63-66` says a full reparse from genesis to tip completed 17 Dec 2026 with zero consensus mismatches against the embedded checkpoints. Maintainer-authored issue #449 (created 2026-12-18T21:51:42Z, closed 21:53:07Z) says "publication of the mainnet oracle is currently held pending a consensus-hash cross-check."
- **Not corroborated / contradicted:** No file in the tree or public issue record contains the specific divergence diagnosis (divergence after the embedded-checkpoint range, against the upstream maintainer's indexer records, upstream maintainer looped in). A repo-wide grep for `divergence|indexer records|upstream maintainer|reached tip` found no such record; GitHub issue search for "indexer records" returned 0, and the only other hit for "consensus-hash divergence" is PR #447's description, written by the same Muse lane (not independent corroboration).
- The live tree still says the opposite about completion: `README.md:26` says Stage 0 replay "is in progress and not yet completed to chain tip"; `README.md:233-235` says catch-up passed block 651,728 of 979,904 headers as of 12 Dec 2026 and parity is unconfirmed; `doc/mastercoin/RELEASE-READINESS.md:56-61` marks Stage 0 replay "open" with the same 651,728 figure. `doc/mastercoin/rereview/DOCS-WAVE-20261214.md:301-315` (#426) already flagged this exact 17 Dec claim as unrecorded in the tree and contradicting README/RELEASE-READINESS.

At minimum, PR #446 creates a new contradiction with two live Phase 0 documents and states unverified specifics; it does not satisfy "verify against the live tree and the repo record."

## Claim 3 — Phase 3 statuses

**Status: PARTIAL (authority rotation / AMOUNTBOUNDS verified; reversible-sends parking ruling has no repo/public record).**

Verified:
- **Authority rotation and `FEATURE_AMOUNTBOUNDS` not executed:** `doc/mastercoin/FEATURE-GATES.md:57-58` lists both `AMOUNTBOUNDS_FEATURE_BLOCK` and `AUTHORITY_ROTATION_BLOCK` as `PLANNED` with mainnet `NEVER (INT_MAX)`. `src/omnicore/rules.cpp:281,285` sets both to `NEVER_ACTIVATED_BLOCK` in the mainnet params; testnet sets both `0` (`:338,342`); `feature_gate_inventory.py:192-197` `MAINNET_ONCHAIN_ACTIVATIONS` contains only `FREEDEX_FEATURE_BLOCK` and `MSC_DELEGATED_ISSUANCE_BLOCK`. `doc/mastercoin/authority-rotation.md` says mainnet is "never (not scheduled)." Send-to-Many is `PLANNED` and gated on both per `FEATURE-GATES.md:37` and its rationale.
- **Reversible sends not implemented on `main`:** `src/omnicore/rules.h` / `rules.cpp` contain no `FEATURE_SAVINGS`/`MSC_SAVINGS_BLOCK`; only design docs (`design/REVERSIBLE-SENDS.md`) are present. Draft PR #412 (`feature/reversible-sends`, base `maintained`, created 2026-12-18T01:53:42Z, `draft=true`, `merged=false`, 40 commits ahead) implements it and is not merged; its commits are not ancestors of `main`. Issue #65 is still `open` (`state_reason=reopened`, updated 2026-12-17T22:04:37Z).

Unverified:
- The specific sentence added at head lines 273-277 — "Implementation is parked until issue #65 closes (maintainer ruling, 17 Dec 2026)" — has no supporting record in the tree or public GitHub history that I could find: the supplied issue #65 body/comments do not mention reversible sends; repo grep for `parked until`, `#65 closes`, or `reversible` + `65` finds only the roadmap itself; PR #412 has no comments or reviews recording a hold. The observable state (draft implementation unmerged while #65 is open) is consistent with "parked", but the ruling date and the "#65 closes" gating condition are not verifiable from the repo record.

## Claim 4 — MSC optionality text

**Status: PASS (substance matches settled spec and ruling; minor citation/qualifier notes).**

Verified:
- The added optionality text (head lines 131-135) matches the settled policy already in `doc/mastercoin/MASTERCOIN-SPEC.md` §2 items 3-4 (lines 36-43): no retail MSC toll, MSC not required, one remaining mandatory touch is the Send-To-Owners burn, and "nothing is required" except the proposed removal; PR #447's description records this as the "maintainer ruling, 18 Dec 2026" (same author, so not used as independent corroboration).
- **Peg bond asset-agnostic:** `doc/mastercoin/PEG-DESIGN.md:46-47` says the mechanism is "bond-agnostic: any eligible property (§4.2) may be bonded, and no bond asset is blessed in the protocol"; §4.2 (`PEG-DESIGN.md:148-170`) gives eligibility rules allowing any fixed-supply property or eligible managed property. The roadmap's substance (MSC natural but not required) matches `MASTERCOIN-SPEC.md:38`. Minor citation error: the quoted phrase "no bond asset is blessed" is in `PEG-DESIGN.md` §1 (lines 46-47), not §4.2; the roadmap (head line 80) attributes the quote to §4.2, whereas `MASTERCOIN-SPEC.md:38` correctly cites §1.
- **Send-To-Owners burn slated for removal under Discussion #315:** GitHub public page title/description confirm `Dropping the last MSC dependency: the STO fee` (STO v0 live since block 342650). `MASTERCOIN-SPEC.md:43` records the removal as **"Proposed, not shipped"** (BTC miner-fee floor, MSC route deprecated); the roadmap says "slated for removal: Discussion #315 replaces the burn with a Bitcoin miner-fee floor" (head lines 91-94), which matches the job's framing but omits the spec's "proposed, not shipped" qualifier and is slightly stronger wording.
- **No surviving required/canonical/toll claim:** grep across the full PR-head roadmap for `must|require|canonical|toll|tax|need` finds "canonical" only in "canonical JSON-RPC re-encoding" (Phase 2); "must hold MSC" appears only in the qualified burn sentence ("the one remaining case ... slated for removal", head lines 91-94); the text explicitly says "MSC itself is not a toll", "it is not required", "never a requirement the protocol imposes", and "no functional reason to buy MSC". No surviving claim that MSC is canonical collateral or a protocol toll.

## Additional observations

- The PR body says "**No other phase statuses are changed**", but the diff changes Phase 0 item 1/2 statuses and Phase 3 heading/item 8/item 11 statuses (commit `1d23895732`) plus the MSC optionality section (commit `d60f0b083b`). The "docs-only; single file `+28/-8`" claim is true; the "no other statuses changed" description is not.
- Muse's self-audit comment says the Stage 0 status "matches the live record"; against the tree and public record it does not (see Claim 2).
- The gate-count mismatch is a repeat of findings already in `doc/mastercoin/rereview/DOCS-WAVE-20261214.md` (#426, #434), not a new gray area.

## What would clear this verdict

1. Fix the Phase 1 registry prose/list to match the live generated inventory: 33 gates (19 active, 12 planned, 2 retired), including `QSB_ID_V2_BLOCK`; also address or note the parser-missed `PEGGED_FEATURE_BLOCK` (F-1 spec: 34 total / 19 active / 13 planned / 2 retired) before claiming complete coverage.
2. Reconcile the Stage 0 status with the live tree (update `README.md`/`RELEASE-READINESS.md` in a coordinated change or cite a durable maintainer/PR/issue record), and avoid asserting an upstream-indexer divergence unless the record exists publicly.
3. Either record the 17 Dec 2026 reversible-sends parking ruling/gating condition in the public issue/PR record (or drop the ruling/date from the roadmap while keeping the observable unmerged-draft status).
4. Fix the `PEG-DESIGN.md` quote citation (§1, not §4.2), and optionally carry the spec's "proposed, not shipped" qualifier for Discussion #315.

**One-line verdict for PR #446** (runner note: not posted as a GitHub comment; lane rules forbid `gh`/comments here):

`VERDICT: FAIL — Phase 1 "complete" cites 32 gates / 11 planned vs FEATURE-GATES.md 33 gates / 12 planned (and parser-missed PEGGED_FEATURE_BLOCK makes 34), Stage 0 17-Dec replay/divergence detail is unrecorded and contradicts README/RELEASE-READINESS, and the reversible-sends parking ruling has no repo/public record; MSC optionality matches the spec except a PEG-DESIGN §4.2-vs-§1 quote cite.`
