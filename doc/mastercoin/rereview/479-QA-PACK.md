# QA evidence pack — PR #479 (NONFUNGIBLE activation at block 711500)

- **Recommended verdict:** **CONDITIONAL PASS — hold the merge for one
  on-chain confirmation.** Everything checkable in this repo passes: the
  feature id, the gate parameter, the activation mechanism, the notice
  window arithmetic, the generator output, and clean mergeability. The
  load-bearing historical claim — that activation transaction
  `8662a331…b27c12` in block 708460 carries payload feature 16 /
  activation block 711500 / minimum version 110000000 — is **not
  verifiable from this sandbox** (no synced node reachable, no in-repo
  record of the tx, GitHub unreachable). It is internally consistent
  with the code, and nothing in the repo contradicts it, but consistency
  is not confirmation. The merge should wait until a synced mainnet node
  confirms that one record (exact commands in §5), CI is seen green on
  the pinned head, and the missing DCO sign-off is amended or waived.
  If the node record differs in any field, the verdict flips to FAIL
  until the numbers are corrected.
- **Reviewer:** Muse Code (independent QA lane; did not author PR #479).
- **Job branch:** `muse/20261219-1142-479-qa-pack`; this file is its only
  intended change. Neither PR #479 nor this pack was merged by this job.

---

## 1. Pinned head

| Item | Value |
|---|---|
| PR | #479 (per job brief: docs PR recording the NONFUNGIBLE activation at block 711500) |
| Head branch (as fetched) | `origin/docs/nonfungible-dynamic-activation-401` |
| Head commit | `4753e7fbf8cccd6a8e63e9ac04d093379e7775c3` (tree `05896a30f11cd0b3a597919d86213ec39f8f9e52`) |
| Title | `docs: record dynamic activation of NONFUNGIBLE (feature 16) at block 711500` |
| Author / date | `voantony <5393347+voantony@users.noreply.github.com>`, 2026-12-19T03:26:38-05:00 (the lead maintainer per `MAINTAINERS.md`) |
| Parent / merge-base vs `origin/main` | `13d616f0eb143f19b0193990967012102193718d` |
| `origin/main` at review | `e2d2bf6f9127e649c19d95aeb773365e59bdf0a8` (PR is 1 commit ahead, 19 behind) |
| Diff (`origin/main...HEAD`) | 4 files, +17/-11: `contrib/mastercoin/tools/feature_gate_inventory.py`, `doc/mastercoin/FEATURE-GATES.md`, `doc/mastercoin/MASTERCOIN-SPEC.md`, `doc/mastercoin/WHITEPAPER-AUDIT.md` |

**Identification caveat (read first).** The fetched refs contain no
`refs/pull/479/*`, and this sandbox must not contact github.com, so the
PR-number-to-branch mapping could not be confirmed through GitHub. The
branch above is the only fetched branch whose tip commit, branch name,
and diff match the brief (single commit, feature-16 activation record,
Refs #401). **Before issuing the verdict of record, confirm on GitHub
that PR #479's head is exactly `4753e7fbf8…`. If the head has moved,
this pack is stale for the new head.**

The record the PR adds, in full substance: `FEATURE_NONFUNGIBLE` (16)
moves in the generator from `MAINNET_NEVER_DISPOSITIONS` (PLANNED,
Phase 3) to `MAINNET_ONCHAIN_ACTIVATIONS` at block 711500, with the
activation tx cited in the rationale; `FEATURE-GATES.md` is regenerated
(gate counts 19/12/2 → 20/11/2, row ACTIVE from 711500);
`MASTERCOIN-SPEC.md` §3.1 row 16 becomes `711500` / **LIVE**;
`WHITEPAPER-AUDIT.md` now says non-fungible tokens (types 5, 201) are
already active on mainnet since block 711500. The commit message adds
the payload claim: type-65534 tx
`8662a331ac3244d196efbcc5571cd9b508e0696296886b3e9b2caf56b2b27c12`,
confirmed in block 708460 (6 Nov 2021), payload feature 16 /
activation block 711500 / minimum version 110000000; block 711500
(27 Nov 2021) is when the feature went live.

---

## 2. Sources of truth used

- **Code (primary):** `src/omnicore/rules.h`, `rules.cpp`,
  `activation.cpp`, `tx.cpp`, `omnicore.h`, `createpayload.cpp`,
  `version.h`, `rpc.cpp`, `rpctx.cpp` at `origin/main` (identical to
  the PR head for all of these — the PR changes no `src/` file).
- **In-repo evidence for the tx itself:** none. `git grep` at
  `origin/main` for `8662a331`, `711500`, and `708460` returns zero
  hits; the txid appears only in the PR branch's own new lines. The
  repo therefore cannot corroborate its own new record — the node
  check in §5 is the only primary source, exactly as the PR commit
  message itself frames it ("the activation transaction itself").
- **Synced node:** **none reachable.** TCP probes to 127.0.0.1:8332
  and :18443 failed, no Omni/Bitcoin RPC URL is set in the
  environment, and the job guardrails forbid starting WSL to reach
  the linux-ci guest. `omni_getactivations` could not be run. All
  chain-history claims below are therefore marked UNVERIFIED rather
  than passed on plausibility.

## 3. Claim-by-claim verification

Result key: **PASS** = confirmed against the cited source;
**CONSISTENT** = arithmetic/semantics check out assuming the
underlying claim, but the claim itself is unconfirmed;
**UNVERIFIED** = no source available in this sandbox contradicts or
confirms it; **FAIL** = contradicts the cited source.

| # | Claim (as written in the PR diff or commit message) | Source checked | Result |
|---|---|---|---|
| 1 | NONFUNGIBLE is feature id 16 | `src/omnicore/rules.h:47` — `const uint16_t FEATURE_NONFUNGIBLE = 16;` ("Feature identifier to enable non-fungible token support") | **PASS** |
| 2 | The gate parameter is `MSC_NONFUNGIBLE_BLOCK` (`rules.h:167` in FEATURE-GATES, `rules.h:47` for the feature constant in the spec) | `rules.h:167` declares `int MSC_NONFUNGIBLE_BLOCK;`; `rules.cpp:694-695` — `case FEATURE_NONFUNGIBLE: MutableConsensusParams().MSC_NONFUNGIBLE_BLOCK = activationBlock;`; `rules.cpp:899-900` reads it back in `IsFeatureActivated()` | **PASS** (both line citations exact) |
| 3 | Mainnet constructor value is `NEVER_ACTIVATED_BLOCK`, only a pre-activation default; testnet/regtest are 0 (FEATURE-GATES row) | `rules.cpp:268` mainnet `MSC_NONFUNGIBLE_BLOCK = NEVER_ACTIVATED_BLOCK;`; `:325` testnet `= 0`; `:437` regtest `= 0` (`:382` signet `= 0`, outside the inventory's three networks) | **PASS** |
| 4 | An on-chain activation overrides that default at runtime and is replayed from the chain (the mechanism every changed doc relies on) | `tx.cpp:3591` `logicMath_Activation()` calls `ActivateFeature(feature_id, activation_block, min_client_version, block)`; `rules.cpp:695` sets the parameter and `:721` records a pending activation; `activation.cpp:106-121` `CheckLiveActivations()` moves it to completed once `activationBlock <= blockHeight` | **PASS** (mechanism exists as described) |
| 5 | The activation message is transaction type 65534, payload = feature id / activation block / minimum version | `src/omnicore/omnicore.h:95` — `OMNICORE_MESSAGE_TYPE_ACTIVATION = 65534`; `tx.cpp:1355-1366` `interpret_Activation()` parses exactly those three fields at packet offsets 4/6/10; `createpayload.cpp:839ff` builds the same layout and `src/omnicore/test/create_payload_tests.cpp` (`payload_feature_activation`) pins a test vector | **PASS** (type and layout) |
| 6 | Activation tx `8662a331ac3244d196efbcc5571cd9b508e0696296886b3e9b2caf56b2b27c12` exists and was confirmed in block 708460 | No source in the sandbox: zero `git grep` hits for the txid or 708460 at `origin/main`; no synced node reachable (§2), so neither `omni_gettransaction` nor `omni_getactivations` could be run; GitHub/explorers unreachable by guardrail | **UNVERIFIED** — the load-bearing gap; see §5 |
| 7 | That tx's payload is feature 16 / activation block 711500 / minimum version 110000000 (commit message; the version figure appears in no changed file) | Same absence as #6. Derived check only: the claimed payload serialises (per `createpayload.cpp`) to Omni payload hex `fffffffe0010000adb4c068e7780` (version 65535, type 65534, feature 0x0010, block 0x000adb4c = 711500, min-version 0x068e7780 = 110000000), and 110000000 decodes under `src/omnicore/version.h:39-43` as client 0.11.0.0 (11 × 10^7), which the current client (0.12.0.1 → 120000001) satisfies | **UNVERIFIED** (values); derivation given so the node check in §5 is a byte comparison, not a judgement call |
| 8 | Block 711500 as the go-live height is a legal activation target from a tx in block 708460 | `rules.cpp:240-241` mainnet `MIN_ACTIVATION_BLOCKS = 2048`, `MAX_ACTIVATION_BLOCKS = 12288`; rejection at `:642-646` outside `[txBlock+2048, txBlock+12288]` = [710508, 720748]; claimed delta 711500 − 708460 = **3040**, inside the window. `rules.cpp:649-652` also requires the feature not already be live — true under the NEVER default | **CONSISTENT** — if #6/#7 hold, a v0.12.0.1-rules client replaying the chain accepts this activation rather than refusing it |
| 9 | The tx sender was authorised (implicit in "was dynamically activated") | `tx.cpp:3580-3588` rejects unauthorised senders; `activation.cpp:165-199` whitelists the legacy mainnet multisigs (`3Fc5gWzE…REJQ3`, `33jx1812…Cussh`) below `AUTHORITY_ROTATION_BLOCK`, which is `NEVER_ACTIVATED_BLOCK` on mainnet (`rules.cpp:285`). The actual sender is only visible in the tx itself | **UNVERIFIED** — subsumed by the §5 node check (an accepted, `valid: true` activation tx proves authorisation) |
| 10 | Dates: block 708460 = 6 Nov 2021; block 711500 = 27 Nov 2021 (commit message); "November 2021" (all three docs + generator) | No chain data in the sandbox to read block timestamps from. Only in-repo anchor: `src/chainparams.cpp:94` puts Taproot's `min_activation_height = 709632` at "Approximately November 12th, 2021", which places 708460 roughly a week earlier and 711500 roughly two weeks later — the claimed days sit inside that envelope | **UNVERIFIED** (exact days); **CONSISTENT** for the month/year the docs actually print; confirm via `blocktime` in §5 |
| 11 | "Block 711500 is when the feature went live" (inclusive height) | `rules.cpp:924` — `IsFeatureActivated` returns `transactionBlock >= activationBlock`; `activation.cpp:111` completes the activation at the first block `>= activationBlock`. So 711500 itself is live, not 711501 | **PASS** (semantics, conditional on #7) |
| 12 | Gate counts become 33 total (mainnet 20 active, 11 planned, 2 retired) | Generator run at the PR head (§4): `--check` reports FEATURE-GATES.md "in sync (33 gates)"; the delta vs `main` moves exactly one gate PLANNED → ACTIVE (19/12/2 → 20/11/2) | **PASS** |
| 13 | Generator mechanics: `MSC_NONFUNGIBLE_BLOCK` belongs in `MAINNET_ONCHAIN_ACTIVATIONS` at 711500 and out of `MAINNET_NEVER_DISPOSITIONS` | `feature_gate_inventory.py` `build_inventory()`: a NEVER mainnet gate listed in `MAINNET_ONCHAIN_ACTIVATIONS` renders ACTIVE with that block before the dispositions map is consulted; leaving the PLANNED entry in place would be dead data. `--check` and `--check-spec` both pass at the head (§4) | **PASS** (mechanics; the 711500 datum itself is claim #7) |
| 14 | "Generator + docs only. No changes to src/omnicore/rules.h/.cpp." | `git diff --stat origin/main...HEAD`: only `feature_gate_inventory.py` (+data/comment) and the three Markdown files; nothing under `src/`. `git diff --check` clean | **PASS** — noting the "docs PR" label is slightly loose: one file is executable tooling (its activation registry), not prose |
| 15 | Non-fungible tokens are types 5 and 201, with "complete interpreters and functional tests on main" (WHITEPAPER-AUDIT) | `omnicore.h:58` `MSC_TYPE_SEND_NONFUNGIBLE = 5`, `:93` `MSC_TYPE_NONFUNGIBLE_DATA = 201`; both restricted by `MSC_NONFUNGIBLE_BLOCK` (`rules.cpp:82-83`); interpreters `interpret_SendNonFungible` / `interpret_NonFungibleData` (`tx.cpp:366`, `:1312`, dispatched at `:166-167`, `:253-254`); `test/functional/omni_nonfungibletokens.py` exists and is registered in `test/functional/test_runner.py:365`. The functional test was not executed (needs a built `omnicored`) | **PASS** (existence/wiring; execution not run) |
| 16 | Companion gates "remain gated": `FEATURE_NFTS`/`MSC_NFT_BLOCK` and `FEATURE_NONFUNGIBLE_ISSUER` (WHITEPAPER-AUDIT parenthetical; FEATURE-GATES keeps both PLANNED) | `rules.h:55` `FEATURE_NFTS = 20`, mainnet `MSC_NFT_BLOCK = NEVER_ACTIVATED_BLOCK` (`rules.cpp:271`); `rules.h:51` `FEATURE_NONFUNGIBLE_ISSUER = 18`, mainnet `NONFUNGIBLETOKEN_ISSUER_DATA = NEVER_ACTIVATED_BLOCK` (`rules.cpp:280`); the PR diff touches neither disposition | **PASS** — with a nuance readers need: the NFT wallet/RPC surface keys off feature 20, not 16 (`omni_sendnonfungible` `rpctx.cpp:366`, `omni_setnonfungibledata` `:436`, type-5 managed issuance `:1271`, read RPCs `rpc.cpp:237,304,397` all throw "NFTs not activated" until `FEATURE_NFTS` activates). So "active since 711500" is a consensus-layer statement about types 5/201; it does not make NFT RPCs usable on mainnet. The PR's parenthetical discloses the still-gated companions, so the text is not false, but it is easy to over-read |
| 17 | "Mirroring PR #320 for FREEDEX and DELEGATEDISSUANCE" | `git log`: merge `9b51961af1` ("Merge pull request #320"), content commit `a16b68409e` records FREEDEX at 627250 and delegated issuance at 702250 through the same registry in the same four files, `Refs #319`. PR #479 follows that pattern file-for-file | **PASS** |
| 18 | "Refs #401. Completes the follow-up split out of #319/PR #320." / "the primary source #401 asked for" | The branch name (`…-activation-401`) and the #319 lineage of PR #320 (claim #17) are consistent; no text of issue #401 exists in the repo (`git grep` for 401-context at `origin/main` finds no issue record), and GitHub is unreachable, so what #401 asked for cannot be read here | **UNVERIFIED** (issue-side cross-references) |
| 19 | Feature description "Non-fungible token ranges" / "non-fungible token ranges" | `rules.cpp:842` `GetFeatureName(FEATURE_NONFUNGIBLE)` = "Uniquely identifiable tokens"; type-5 ranges are enforced via the same gate at property creation (`tx.cpp:2681`). The docs' phrasing is a fair paraphrase, unchanged from `main` | **PASS** |
| 20 | DCO sign-off on the PR commit (`CONTRIBUTING.md:262`: "Every commit carries a `Signed-off-by:` line"; `AGENTS.md` licence rule) | Full commit message of `4753e7fbf8` contains **no `Signed-off-by:` trailer** (checked programmatically). The mirrored PR #320 commit `a16b68409e` does carry one | **FAIL** (process, not fact) — amend with `git commit -s` or record a maintainer waiver before merge; author is the lead maintainer, so this is a one-command fix, but as pinned the head does not meet the stated rule |

### 3.1 Left-over stale text the PR does not fix (non-blocking follow-ups)

These contradict the PR's own record once it lands, but they sit
outside the four files PR #320 set as the pattern, so they are
follow-ups rather than blockers for this PR. They should not survive
unrecorded:

1. `doc/mastercoin/REVIVAL-ROADMAP.md:213-214` still lists
   `FEATURE_NONFUNGIBLE` (16) inside "**Planned (12)**", and
   `:286-288` still schedules "Approved feature activations behind
   dated heights: NFTs (`FEATURE_NONFUNGIBLE` [16], …)". Both stay
   wrong at the PR head. (PR #320's FREEDEX correction reached the
   roadmap through the companion PR #321, commit `45f62fdd98`, so a
   small follow-up of that shape fits precedent — remembering the
   "Planned (12)" count also drops to 11.)
2. `doc/mastercoin/MASTERCOIN-SPEC.md:98` (§3.2) still marks types
   `5`, `201` **BUILT (Gated)** citing "`FEATURE_NONFUNGIBLE = 16`,
   `FEATURE_NFTS = 20`", in the same file whose §3.1 this PR flips
   to **LIVE** (`711500`). Defensible only because feature 20 still
   gates the RPC surface (claim #16); as written it reads as a flat
   contradiction. Suggested follow-up wording: **LIVE** (`711500`,
   consensus) with NFT RPCs still gated by `FEATURE_NFTS = 20`.
3. `doc/mastercoin/COHESION-AUDIT.md:958` records NONFUNGIBLE as
   "kept planned" — that is a dated audit snapshot, not live
   documentation, and needs no change. Noted only so nobody cites it
   against this PR.

---

## 4. CI state and mergeability

**GitHub CI state on the pinned head: NOT CONFIRMED.** The sandbox
cannot reach github.com and the guardrails forbid `gh`/fetch, so no
check-run status for `4753e7fbf8` was observed. Anyone merging must
look at the head's checks on GitHub first. What *should* run, from the
workflow definitions at the head:

| Workflow | Triggers on this PR? | Why |
|---|---|---|
| Shielded Layer CI (`.github/workflows/shielded-ci.yml`) | Yes — `pull_request` with no path filter | Includes `python3 -m unittest discover -s contrib/mastercoin/tools/tests`, which covers the changed tool's test file |
| Mastercoin-Qt GUI CI (`gui-ci.yml`) | Yes — `pull_request` with no path filter | Full Qt build; unrelated to the diff but must be green |
| Linux CI (`linux-ci.yml`) | No — path-filtered to `src/**`, `test/**`, build files | PR touches none of them |
| Rust Crates CI (`rust-crates.yml`) | No — path-filtered to `rust/**`, `contrib/mastercoin/poc-rs/**` | PR touches neither |
| Guix Verify / Release Builds | No — manual dispatch / version tags only | — |

**Local equivalents actually run** (detached worktree at the pinned
head, removed afterwards):

| Check | Result |
|---|---|
| `python contrib/mastercoin/tools/feature_gate_inventory.py --repo-root <head> --check <head>/doc/mastercoin/FEATURE-GATES.md` | exit 0 — "is in sync (33 gates)" (so FEATURE-GATES.md is genuinely the generator's output for the new registry, not a hand edit) |
| `… feature_gate_inventory.py --repo-root <head> --check-spec <head>/doc/mastercoin/MASTERCOIN-SPEC.md` | exit 0 — 0 errors, 1 pre-existing note (10 non-feature gates have no §3.1 row, unchanged by this PR) |
| `python -m pytest contrib/mastercoin/tools/tests/test_feature_gate_inventory.py -q` | 26 passed |
| `python -m unittest test_feature_gate_inventory` (the unit the Shielded CI discover step runs) | Ran 26 tests — OK |
| `git diff --check origin/main...HEAD` | clean |
| C++ build / unit tests, `test/functional/omni_nonfungibletokens.py` | **Not run** — no `src/` change to build, and no built `omnicored` in the sandbox; the GUI/Linux CI question is part of the unconfirmed GitHub state above |

**Mergeability vs current `main`: PASS (clean, textual and
semantic).** `git merge-tree --write-tree origin/main <head>` exits 0
(merged tree `c80921ef58d434464fbd91a9996c51f5d9e8f1b7`, no
conflicts). Merge-base is `13d616f0eb`; the 19 commits `main` gained
since then touch **none** of the four PR files and neither
`src/omnicore/rules.h` nor `rules.cpp` (`git diff` over those paths
is empty), so the generator checks above carry over to the merged
result unchanged. No consensus code is touched, so the `AGENTS.md`
ground rule 1 (no v0.12.0.1 behaviour change on `main`) is not
engaged; this is a docs/tooling record of a 2021 event, not a new
activation decision.

---

## 5. What Muse needs for the verdict of record (the one outstanding check)

Run against a synced mainnet node on v0.12.0.1 rules:

```
omnicore-cli omni_getactivations
omnicore-cli omni_gettransaction 8662a331ac3244d196efbcc5571cd9b508e0696296886b3e9b2caf56b2b27c12
```

`omni_getactivations` (`src/omnicore/rpc.cpp:2930-2997`) returns
`featureid`, `featurename`, `activationblock`, `minimumversion` for
pending and completed activations. PASS requires **all** of:

1. `completedactivations` contains `{featureid: 16, featurename:
   "Uniquely identifiable tokens", activationblock: 711500,
   minimumversion: 110000000}`.
2. `omni_gettransaction` for the txid shows type "Feature
   Activation" (type_int 65534), `valid: true`, `block: 708460`,
   and `blocktime` on 6 Nov 2021; its decoded fields match (1), and
   block 711500's `blocktime` falls on 27 Nov 2021.
3. No later type-65533 deactivation of feature 16 in the node's
   history (a completed activation is not removed from
   `vecCompletedActivations` on deactivation, so (1) alone does not
   exclude one — the docs claim *currently active since* 711500).
4. GitHub shows PR #479's head as `4753e7fbf8…` (§1 caveat) with the
   expected checks (Shielded, GUI) green, and the DCO trailer added
   (which moves the head — re-pin and re-check (4) after the amend;
   claims above are content-identical under a trailer-only amend).

---

## 6. Verdict recommendation

**CONDITIONAL PASS.** On everything this repo can prove, PR #479 is
correct and complete for its stated scope: right feature, right gate,
right mechanism, legal notice window, genuinely regenerated
inventory, clean merge, no consensus change. The PR's historical core
(claims #6, #7, #9, exact days in #10) is asserted, plausible, and
consistent — but in this sandbox it rests solely on the PR author's
word, because the only primary source (the chain, via a synced node)
is unreachable here and the repo holds no corroborating record.
Recording a mainnet activation height in the canonical spec and
feature-gate inventory on an unconfirmed tx read would be exactly the
failure mode independent QA exists to catch, so:

- **Merge once §5 items 1–4 confirm.** The two stale follow-ups in
  §3.1 can land after; they do not block.
- **FAIL / send back if any §5 field differs** (different tx, block,
  activation height, minimum version, a deactivation, or an invalid
  tx) — every changed file would then carry the wrong number.

Discrepancies found, stated plainly:

1. **Unverified activation record** (claims #6/#7/#9/#10) — blocker
   for this pack to clear alone; resolvable in minutes with a node.
2. **Missing DCO `Signed-off-by:`** on the pinned commit (claim #20).
3. **PR-number pin is by fetched-branch identity, not GitHub** (§1).
4. **GitHub CI state unseen** (§4) — local equivalents of the
   relevant Python gates are green (26/26, both `--check` modes).
5. **Two stale passages remain** after merge (§3.1 items 1–2),
   including one apparent self-contradiction inside
   `MASTERCOIN-SPEC.md` (§3.1 LIVE vs §3.2 BUILT (Gated)).

## 7. Limits

- Docs/tooling review only; no C++ build, functional suite, or chain
  replay was run, and no mainnet node was queried (none reachable —
  §2). `test/functional/omni_nonfungibletokens.py` was checked for
  existence/registration, not executed.
- Issue #401, the PR conversation, reviews, and check-runs could not
  be read (no github.com access, per guardrails); cross-references to
  them are marked UNVERIFIED rather than assumed.
- This pack itself is one new file on the job branch; no PR branch
  was edited, and nothing was pushed, merged, or commented on GitHub.
