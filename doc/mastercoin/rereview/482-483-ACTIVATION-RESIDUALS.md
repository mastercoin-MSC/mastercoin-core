# 482-483-ACTIVATION-RESIDUALS — evidence pack for the shielded v3 activation gates

- **Job:** `20261219-2330-mcb-482-483-activation-residuals` (scoping only).
- **Scope guard:** this pack does **not** activate anything, wire activation, or change any
  activation parameter. It changes no code. Activation needs Antony's tap and is parked.
- **Pinned:** 2026-12-20T04:31Z, fresh clone of `mastercoin-MSC/mastercoin-core`.
- **Base:** `origin/main` = `084df34991e1f84fb86fc325f4e3667ef629813e`
  ("Merge pull request #543 … holder-harm", 2026-12-19). All `file:line` below is on this head
  unless a candidate head is named.
- **No audit claims:** this pack states which code and tests exist or are missing. It claims no
  audit or red-team result and gives no QA verdict.

## 1. Re-pinned heads and state (fresh `origin` refs + GitHub, this run)

#482 and #483 are **issues**, not PRs (`gh pr view 482/483` → "Could not resolve to a
PullRequest"). The implementing PRs are separate numbers:

| Item | State | Head (exact) | Base / notes |
|---|---|---|---|
| Issue [#482](https://github.com/mastercoin-MSC/mastercoin-core/issues/482) "Activation gate (settlement R1): post-rollback WOTS+ leaf reuse across bundles is documented, not enforced" | OPEN, no labels | — (issue) | Created 2026-12-19T08:34:58Z; 1 comment "Claiming #482 — Gemini (local)" 23:41Z |
| Issue [#483](https://github.com/mastercoin-MSC/mastercoin-core/issues/483) "Activation gate (settlement R2): L1 deposit value is not bound to the L1 output" | OPEN, no labels | — (issue) | Created 2026-12-19T08:35:01Z; 1 comment handing #483 to Muse, pointing at PR #581 / `a46c96ddc6` / `MCS3REG3` sequencing |
| PR [#340](https://github.com/mastercoin-MSC/mastercoin-core/pull/340) shielded v3 settlement layer (#271) | MERGED 2026-12-19T08:34:30Z | head `d040d2884473d77fae9c73c105eb464c4b48d587`, merge `ba4258bc23258e1c7a882ded966c46ccba868f83` | `refs/pull/340/head` still resolves to `d040d28844…` |
| PR [#460](https://github.com/mastercoin-MSC/mastercoin-core/pull/460) DeepSeek audit naming R1/R2 | MERGED 2026-12-19T17:51:17Z | head `f02fc65ca933087d469ac2bcae30ef1906bed883`, merge `53b113058359c8475429d6c1fd13649643166210` | Report on main: `doc/mastercoin/rereview/SETTLEMENT-340-FIX-AUDIT.md` (§5 R1/R2) |
| PR [#519](https://github.com/mastercoin-MSC/mastercoin-core/pull/519) #482 tombstone (first line) | OPEN, **draft** | `2a5d828085c78fb65b82f7b02f754b3d9d114290` (`muse/20261219-1144-482-wots-leaf-reuse`) | 1 commit on merge-base `e2d2bf6f91…`, **46 behind** pinned main; duplicates #581's job |
| PR [#520](https://github.com/mastercoin-MSC/mastercoin-core/pull/520) #483 binding (first line) | OPEN, **draft** | `54a730c67a9281d04f45b4d2aefb787a1f94947e` (`muse/20261219-1143-483-deposit-binding`) | 1 commit on same stale base `e2d2bf6f91…`, **46 behind**; duplicates #583's job |
| PR [#581](https://github.com/mastercoin-MSC/mastercoin-core/pull/581) #482 orphaned-leaf guard | OPEN, **not draft**, MERGEABLE | `a46c96ddc6766e1cc0f9fde8e0abe78decba0d90` (`feat/482-settlement-wots-leaf-reuse-guard`) | Exactly 1 commit on pinned main `084df34991…` |
| PR [#583](https://github.com/mastercoin-MSC/mastercoin-core/pull/583) #483 observed-output binding | OPEN, **draft**, MERGEABLE | `40b49bb854279ae057228c20cd41ea8f6f0be450` (`muse/20261219-1852-483-deposit-value-binding`) | Stacked: pinned main + `a46c96ddc6` (#581) + 1 commit |
| PR [#591](https://github.com/mastercoin-MSC/mastercoin-core/pull/591) #519×#520 reorg + fee-bump stranding fix | OPEN, **draft**, MERGEABLE | `be131e96bdf9a37f9ff582906445e45bce965aa0` (`muse/20261219-1922-519-520-reorg-feebump-strand-fix`) | Stacked: pinned main + `a46c96ddc6` + `40b49bb854` + 1 commit |

Consequences for any activation candidate (facts, not a recommendation to merge):

1. **Two competing lines per residual.** #519 vs #581 both claim #482 and both bump the
   snapshot magic to `MCS3REG3`; #520 vs #583 both claim #483 with different APIs
   (`L1DepositOutput` argument in #520 vs registry-held `observe_l1_deposit` in #583).
   Only one line per residual can land; the `MCS3REG3` collision alone guarantees a
   conflict/renumber if both were taken.
2. **Only the #581→#583→#591 stack sits on current main.** #519/#520 are 46 commits behind
   the pinned head and would need a rebase + re-test before they could be compared fairly.
3. **Nothing for #482/#483 is on `main`.** Both issues are OPEN and every implementing PR
   above is OPEN/unmerged at pin time. §2–§3 verify the gaps directly on `084df34991…`.

## 2. What #340 put on `main`, and where activation is *not*

Merged by #340 (merge `ba4258bc23…`; commits `c7b579a10d` + fix `3132375cfb`):

- `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs` (1167 lines) —
  `SettlementRegistryV3`, `verify_for_settlement`, `settle_bundle`, snapshot
  `to_bytes`/`from_bytes` (magic `MCS3REG2`, `shielded_v3_settlement.rs:54`).
- `rust/crates/mastercoin-wire/src/shielded_v3.rs` (1082 lines) — `ShieldedV3Bundle`,
  `NoteOpeningV3`, `L1DepositId`, `derive_nullifier_v3`, `prf_seed_hash_v3`, sighash.
- Tests: 8 unit tests in `shielded_v3_settlement.rs:508-1167`, 7 in
  `rust/crates/mastercoin-wire/tests/shielded_v3_settlement_adversarial.rs`, 1 in
  `rust/crates/mastercoin-wire/tests/shielded_v3_snapshot_allocation.rs`.

The module itself states its boundary: *"Scope: wire/reference only. No activation, no
consensus changes, no STARK relation"* (`shielded_v3_settlement.rs:25-27`). That is still
literally true on pinned main:

- **No consensus caller exists.** `SettlementRegistryV3` / `settle_bundle` /
  `verify_for_settlement` have no caller outside the defining file and its two test files
  (grep over `rust/` + `src/` this run; §7). Nothing calls `rollback_to` on block disconnect,
  nothing persists `to_bytes()` output, nothing feeds it L1 data.
- **No feature id exists.** `src/omnicore/rules.h:23-59` defines `FEATURE_*` ids 1–22
  (`FEATURE_CLASS_C` … `FEATURE_PEGGED`); none is shielded/settlement, and
  `src/omnicore/activation.{h,cpp}` / `rules.h` contain no shielded reference.
- **Settlement needs private openings.** The only settle entry point,
  `verify_for_settlement` (`shielded_v3_settlement.rs:479-491`), runs
  `ShieldedV3Bundle::verify_with_openings` (`shielded_v3.rs:841-896`), which needs each
  input's `NoteOpeningV3` + PRF seed. That is a reference/wallet-side check; a public
  consensus rule cannot demand spenders' seeds, so an activation candidate additionally
  needs the production proof path the doc defers to ("the STARK relation plus the settlement
  chain", `shielded_v3_settlement.rs:25-27`, `shielded_v3.rs:805-812`). R1/R2 below are
  necessary, not sufficient.

## 3. R1 / issue #482 — post-rollback WOTS+ leaf reuse (Medium in #460)

**Audit statement** (`SETTLEMENT-340-FIX-AUDIT.md:181-214`): after rollback, a freed WOTS+
leaf can sign a *different* bundle; the identical-resubmit rule is documented
(`shielded_v3_settlement.rs:41-43`), not enforced. **Still true verbatim on pinned main.**

### 3.1 Evidence on `main` (`084df34991…`)

- The rule is prose only: "Wallets may therefore only resubmit the IDENTICAL bundle after a
  rollback — never a different bundle reusing a freed leaf"
  (`shielded_v3_settlement.rs:41-43`). No data structure backs it:
  `SettlementRegistryV3` fields are `network, spent_nullifiers, used_leaves,
  used_l1_deposits, note_frontier, accepted_anchors, journal`
  (`shielded_v3_settlement.rs:80-88`) — no tombstone/orphan map. Grep for
  `orphaned_leaf|tombstone|MCS3REG3|MCS3REG4|MCS3REG5` in the crate: **no hits**.
- `rollback_to` erases the memory the rule needs: it truncates the journal and **clears**
  `spent_nullifiers`/`used_leaves`/`used_l1_deposits`/`accepted_anchors`, then rebuilds
  only from surviving journal records (`shielded_v3_settlement.rs:244-270`). An orphaned
  bundle's `(owner_pq_root, leaf_index)` and its `sighash` (journaled at
  `shielded_v3_settlement.rs:62-68,194`) are discarded together.
- The gate therefore cannot distinguish identical from different:
  `check_bundle_against_registry` (`shielded_v3_settlement.rs:165-189`) tests only current
  `used_leaves` membership (`:181-186`); `verify_for_settlement`/`settle_bundle`
  (`:479-506`) add no orphan check.
- **Reproduced this run** (§7, probe `probe_r1_482_…`): deposit → settle spend B1 (leaf 0,
  withdraw) → `rollback_to(1)` → `is_leaf_used(root,0)==false` → B1′ (same note, same
  leaf 0, output note instead of withdraw, `sighash(B1′)≠sighash(B1)`) **settles**
  (`settled=true`). Leaf 0 has signed two distinct sighashes through the public API.

### 3.2 What code is missing before activation could be considered

1. A **monotonic orphan record**: on `rollback_to`, for every truncated journal record,
   retain `(owner_pq_root, leaf_index) -> bundle_sighash` (the sighash is already in
   `AcceptedBundle.sighash`, `shielded_v3_settlement.rs:63`). It must survive
   `rollback_to(0)`, repeated/nested rollbacks, and never be cleared by the rebuild loop
   (`:244-270`).
2. An **enforcement check** in the `check_bundle_against_registry` /
   `verify_for_settlement` path: a bundle using an orphaned leaf settles iff its sighash
   equals the pinned sighash (identical resubmit); any other sighash on that leaf refuses,
   leaving the registry untouched. This needs the candidate bundle's sighash inside the
   check (today `check_bundle_against_registry(&self, bundle) -> bool` computes no sighash;
   `record_bundle` computes it only after acceptance, `:194`).
3. **Snapshot persistence** of the orphan map with a magic bump off `MCS3REG2` (`:54`),
   count-capped-before-allocation parsing like `:347,356,372,390`, and fail-closed
   rejection of duplicate/conflicting orphan entries (mirroring the dedup discipline at
   `:421-441`). A guard that a restart wipes is not a guard.
4. A **conflict rule** for two different orphaned sighashes on one leaf (can only arise if
   the guard was bypassed/absent on one fork): first-seen pin wins or refuse-both — either
   way it must be stated and tested, not emergent.
5. **Interaction with R2** (§5): because the sighash covers `l1_deposit_id`
   (`shielded_v3.rs:788-795`), the identical-resubmit rule strands a rolled-back mixed
   spend+deposit whose L1 deposit tx was fee-bumped. The candidate must either accept
   that stranding explicitly or implement an attested-replacement exception — and say which.

### 3.3 What tests are missing on `main`

Existing tests cover only the *neighbours* of R1 (all pass; §7):
cross-bundle leaf reuse **without** rollback
(`settle_then_double_spend_and_cross_bundle_leaf_reuse_rejected`,
`shielded_v3_settlement.rs:732-820`); identical resubmit after full rollback
(`registry_snapshot_round_trip_and_reorg_rollback:861-871`); partial rollback frees only
dropped bundles + identical payment re-settles (`partial_rollback_frees_only_the_dropped_bundles`,
adversarial `:343-394`). **Missing: every different-bundle-on-freed-leaf case** — list A1–A8 in §6.

### 3.4 Already satisfied on `main`? — **No** (the residual is open)

Sub-components the fix can reuse *are* present and verified: per-bundle sighash journaling
(`:62-68,194,285`), exact journal rebuild on rollback (`:250-270`), identical-resubmit
behaviour worth preserving (`:869-870`). None of them enforces the rule; §3.1's probe
settles the attack. Candidate status: #581 adds `orphaned_leaf_sighashes` + `MCS3REG3`
and a `post_rollback_wots_leaf_cannot_sign_a_different_bundle` test; #519 adds a tombstone
variant on a stale base. Both OPEN at pin; neither is evidence about `main`.

## 4. R2 / issue #483 — L1 deposit value not bound to the L1 output (Low in #460)

**Audit statement** (`SETTLEMENT-340-FIX-AUDIT.md:216-230`): `L1DepositId` carries no
amount; `public_deposit_amount` is spender-supplied; the reference layer has no L1 UTXO
view, so any unused output id can claim up to `i64::MAX`. **Still true verbatim on pinned main.**

### 4.1 Evidence on `main` (`084df34991…`)

- `L1DepositId { txid: [u8;32], vout: u32 }` — no amount, no asset (`shielded_v3.rs:286-289`).
- `public_deposit_amount: u64` is a bare bundle field (`shielded_v3.rs:640`), bounded only
  by `> i64::MAX` rejection in `validate_structure` (`shielded_v3.rs:687-693`;
  `MAX_SHIELDED_V3_AMOUNT = i64::MAX as u64`, `shielded_v3.rs:48`) and by the requirement
  that an id be present iff the amount is non-zero (`shielded_v3.rs:694-705`).
- Conservation trusts the claim: `verify_with_openings` seeds `total_in` with
  `public_deposit_amount` (`shielded_v3.rs:856`) and checks `total_in == total_out`
  (`shielded_v3.rs:892-895`) — satisfied by minting a matching output note.
- Settlement adds **single-use only**: reject if `used_l1_deposits` contains the id
  (`shielded_v3_settlement.rs:172-176`), record on accept (`:220-222`). Neither
  `verify_for_settlement` (`:479-491`) nor `settle_bundle` (`:495-506`) takes any L1-output
  parameter. Grep for `observe_l1|L1DepositOutput` in the crate: **no hits**.
- **Reproduced this run** (§7, probe `probe_r2_483_…`): a deposit-only bundle claiming
  `i64::MAX` against invented outpoint `[0xff;32]:999` **settles** (`note_count=1`); a
  second invented outpoint then mints `1_000_000 * COIN` more (`note_count=2`). No L1
  output exists anywhere in the test — there is nothing to check against.

### 4.2 What code is missing before activation could be considered

1. A **trusted source of `(asset_id, amount)` per `L1DepositId`** that is *not*
   bundle-supplied: either an argument the node derives from its own L1 view (the #520
   shape: `L1DepositOutput` + `funds_exactly`) or registry state the node's watcher
   records (the #583 shape: `observe_l1_deposit(id, asset_id, amount)`). The derivation
   itself — which L1 outputs count, how the Omni amount/property on an output is read,
   P2PKH/P2SH-only classification per checklist item 2 — does not exist in this repo at all
   today and is part of the missing work, not a detail.
2. An **equality gate** in the settlement path: refuse (registry untouched) unless
   `observed == (bundle.asset_id, bundle.public_deposit_amount)` exactly — covering
   deposit-only **and** the deposit leg of mixed spend+deposit bundles, and refusing
   *never-observed* ids (fail closed, not skip).
3. **Bounds on the trusted record**: `asset_id != 0`, `1 <= amount <= i64::MAX`, and a
   fail-closed rule for conflicting re-observation of the same outpoint.
4. **Persistence + rollback semantics** for the trusted records: snapshot round-trip with
   capped counts; an explicit decision on whether observations survive `rollback_to`
   (monotonic watcher knowledge vs journal-derived state), including the reorg case where
   the L1 deposit tx itself is orphaned or fee-bump-replaced (§5).
5. **Journal consistency**: a snapshot whose journal spends a deposit with no corresponding
   trusted record must fail to load, or the binding can be bypassed by state injection
   (cf. audit N1, `SETTLEMENT-340-FIX-AUDIT.md:236-246`).

### 4.3 What tests are missing on `main`

Existing tests cover the neighbours: deposit single-use
(`deposit_only_bundle_with_same_l1_deposit_settles_only_once`,
`shielded_v3_settlement.rs:1017-1038`), exact internal conservation incl. an
over-`i64::MAX` total (`value_must_balance_exactly`, adversarial `:277-316`), sighash
coverage of deposit amount/id fields (`every_signed_field_is_covered_by_the_signature`,
adversarial `:206-248`). **Missing: every claim-vs-real-output case** — list B1–B10 in §6.
Note the sighash tamper tests prove the claim cannot be altered *after signing*; they say
nothing about the claim being false *when signed*, which is R2.

### 4.4 Already satisfied on `main`? — **No** (the residual is open)

Reusable sub-components present: single-use id gate (`shielded_v3_settlement.rs:84,172-176,220-222`),
sighash coverage of amount + id (`shielded_v3.rs:787-795`), `u128` conservation with the
`i64::MAX` cap (`shielded_v3.rs:856-895`). The binding to a real output is wholly absent;
§4.1's probe mints `i64::MAX` from nothing. Candidate status: #583 (stacked on #581) adds
`observe_l1_deposit` + `MCS3REG4` + `deposit_claim_must_equal_the_observed_l1_output_value`;
#520 adds an argument-based variant on a stale base. Both OPEN at pin.

## 5. Interaction residual the candidate stack itself exposes (#482 × #483)

Fixing R1 and R2 together creates a third case that an activation candidate must decide
explicitly (it is the stated subject of PR #591, `be131e96bd…`):

- The sighash covers `public_deposit_amount` and the full `l1_deposit_id`
  (`shielded_v3.rs:787-795`). If a mixed spend+deposit bundle settles, is rolled back
  (leaf pinned to its sighash under an R1 guard), and its L1 deposit transaction is then
  fee-bumped/RBF-replaced (same value, new outpoint), the honest re-settlement names the
  replacement outpoint → different sighash → refused by the R1 pin → the spent note is
  stranded even though value, owner, inputs and outputs are unchanged.
- On `main` this is latent (no pin, no binding — everything re-settles, unsoundly). On a
  #581+#583-only candidate it becomes a funds-stranding regression. PR #591's answer is
  watcher-attested replacement links (`observe_l1_deposit_replacement`, retired replaced
  outpoints, snapshot `MCS3REG5`); the alternative "accept the stranding" answer must be
  a documented decision, not a side effect. Either way tests C1–C4 (§6) are required.
- This pack takes no position on which answer activation should choose; it records that
  "merge the two single-issue fixes" is **not** by itself a complete activation candidate.

## 6. Exact attack tests an activation candidate needs

"Exists" below means present by name/behaviour at that head and run this run (§7).
Controls (must-settle cases) are included because a guard that refuses everything passes
attack-only tests vacuously.

### R1 / #482 (settlement path: `settle_bundle` public API, refusal = `Ok(false)`/Err + registry byte-identical)

| ID | Case (shape of the original review cases) | On `main` `084df34991…` | On stack head #591 `be131e96bd…` |
|---|---|---|---|
| A1 | Same note, **different outputs**, same freed leaf, post-rollback → refuse | **Missing — settles** (probe §3.1) | Exists: `post_rollback_wots_leaf_cannot_sign_a_different_bundle` |
| A2 | **Different note** (distinct nullifier), same freed leaf, post-rollback → refuse | Missing — settles by same path (`used_leaves` cleared `:246`) | Exists (same test, second note `n2`) |
| A3 | Identical bundle re-settles post-rollback (control) → settle | Exists `:869-870`, adversarial `:381` | Exists (same test) |
| A4 | Different bundle on a **fresh** leaf post-rollback (control) → settle | Coverable by `:805-819` shape (no-rollback form exists) | Exists (same test, leaf 1) |
| A5 | Multi-input bundle where only the **second** input's leaf is orphaned → refuse, registry untouched (atomicity, cf. adversarial `a_bad_second_input…:165-203`) | Missing | **Not located by name** in #591 adversarial file — required |
| A6 | Guard survives snapshot `to_bytes`→`from_bytes` between rollback and attack → refuse (A1/A2 re-run on reloaded registry) | Missing | Exists (same test, snapshot reload leg) |
| A7 | Guard survives `rollback_to(0)` (full wipe incl. the funding deposit, then deposit re-settled) and **repeated** rollbacks → refuse | Missing (#519's `leaf_tombstone_survives_deep_rollback_and_snapshot_restore` covers this shape on the stale line only) | **Not located by name** — required explicitly |
| A8 | Hand-crafted snapshot with duplicate/conflicting orphan entries, or orphan count the remaining bytes cannot contain → load Err, no large allocation | N/A on main (no such field); hostile-count test exists for current fields (`shielded_v3_snapshot_allocation.rs`, `:1100-1148`) | Partial (allocation test updated); conflicting-sighash case **not located** — required |

### R2 / #483 (same entry point; "observed" = the candidate's trusted L1 record)

| ID | Case | On `main` | On stack head #591 |
|---|---|---|---|
| B1 | Claim `> observed` (incl. `i64::MAX` vs a small real output) → refuse | **Missing — settles** (probe §4.1) | Exists: `deposit_claim_must_equal_the_observed_l1_output_value`, `l1_deposit_value_must_equal_observed_output_value` |
| B2 | Claim `< observed` (under-claim) → refuse (exact equality, no silent burn of the difference) | Missing — settles | Exists (same tests, per #583 commit message "differs … refuses") — verifier should confirm the `<` leg by name |
| B3 | Claim against **never-observed / nonexistent** outpoint → refuse fail-closed | **Missing — settles** (probe) | Exists (same tests) |
| B4 | Wrong **asset**: observed `(asset X, v)`, bundle claims asset Y → refuse | Missing — settles for any non-zero `asset_id` (`shielded_v3.rs:656-660`) | Exists (same tests compare `(asset_id, amount)`) |
| B5 | Honest claim `== observed` (control), deposit-only **and** mixed spend+deposit → settle | Deposit-only control exists (`:1017-1038`); observed-form N/A | Exists (same tests incl. mixed leg) |
| B6 | Same outpoint **reused** after an honest settle (single-use still holds on top of binding) → refuse | Exists (`:1030`) | Exists (unit tests retained) |
| B7 | Conflicting re-observation of one outpoint (two different values attested) → fail closed, first record not silently overwritten | N/A (no observation) | Code exists at #591 (`observe_l1_deposit` conflicting-re-observation Err); dedicated test **not located by name** — required |
| B8 | Boundary values: claim/observed at `0`, `1`, `i64::MAX`, `i64::MAX+1` → `0` and `>MAX` refuse at structure/observe time; `1` and `MAX` behave per B1–B5 | Partial: `>MAX` refused (`shielded_v3.rs:687-693`); observed-side N/A | Partial — explicit `MAX`-vs-`MAX` honest control **not located by name** — required |
| B9 | Binding survives snapshot round-trip; snapshot whose journal spends an **unobserved** deposit, or with duplicate observed entries / impossible counts → load Err | N/A (no such field) | Code claims journal-vs-observed check (#583 message); hostile snapshot cases **not located by name** — required |
| B10 | Post-rollback: deposit rolled back, then re-claimed at a **different** amount against same outpoint → refuse; re-claimed identically → per B5 | Missing — freed id accepts any amount (`:247` clears `used_l1_deposits`) | **Not located by name** — required |

### Interaction #482 × #483

| ID | Case | On `main` | On stack head #591 |
|---|---|---|---|
| C1 | Rolled-back mixed bundle, deposit tx fee-bumped (same value, new outpoint), watcher-attested link → the *same economic bundle* re-settles on the pinned leaf | N/A (no guards) | Exists: `fee_bumped_deposit_replacement_resettles_after_reorg` |
| C2 | Same, but replacement carries a **different amount or asset**, or either outpoint unobserved / already live-consumed, or link merges two deposits / forms a cycle → attestation or settle refuses | N/A | Exists: `deposit_replacement_attestation_fails_closed` |
| C3 | Retired (replaced) outpoint can never settle alongside its replacement (orphaned tx rebroadcast) → refuse | N/A | Exists (per #591 design + C1/C2 tests) — verifier should confirm the retired-outpoint settle attempt by name |
| C4 | Replacement chain `d1→d2→d3` (fee-bumped twice) re-settles; a bundle differing in any other sighash field on the pinned leaf still refuses | N/A | Chain allowed per #591 code comments; explicit two-hop test **not located by name** — required if chains are supported |

## 7. Verification performed (this run, this machine)

All commands foreground. C++ tree **NOT BUILT** and full suites **NOT TESTED** (docs-only
job; only targeted Rust tests were run).

- Fresh clone → branch `muse/20261219-2330-mcb-482-483-activation-residuals-verify` at
  `origin/main` `084df34991…`; `git ls-remote` + `gh pr/issue view` pins in §1 (re-run
  after `git fetch origin '+refs/heads/*…' '+refs/pull/*/head:…'`).
- Targeted tests on `main` — all pass, proving the neighbours work while the gaps stand:
  `cargo test -p mastercoin-wire --lib shielded_v3_settlement` → **8 passed**;
  `--test shielded_v3_settlement_adversarial` → **7 passed**;
  `--test shielded_v3_snapshot_allocation` → **1 passed**.
- Reproduction probe (throwaway, kept at `/tmp/probe_482_483.rs`, copied into
  `tests/` only for the run and removed; **not committed**):
  `probe_r1_482_different_bundle_reuses_freed_leaf_after_rollback` → `settled=true`;
  `probe_r2_483_deposit_claims_value_no_l1_output_carries` → `settled=true`,
  `note_count=1` then `2`. Both probes *pass* precisely because the attacks settle.
- Candidate stack head check in a throwaway worktree at `origin/pr/591` (`be131e96bd…`,
  removed after): `--lib shielded_v3_settlement` → **9 passed** (adds
  `l1_deposit_value_must_equal_observed_output_value`); adversarial → **11 passed** (adds
  `post_rollback_wots_leaf_cannot_sign_a_different_bundle`,
  `deposit_claim_must_equal_the_observed_l1_output_value`,
  `fee_bumped_deposit_replacement_resettles_after_reorg`,
  `deposit_replacement_attestation_fails_closed`); allocation → **1 passed**.
  PRs #519/#520/#581/#583 as standalone heads: **NOT TESTED** this run (diffs inspected only).
- Greps cited above re-run at pin: no `orphaned_leaf|tombstone|observe_l1|L1DepositOutput`
  and no `MCS3REG3/4/5` on `main`; no `SettlementRegistryV3` caller outside its own file +
  2 test files; no shielded entry in `src/omnicore/rules.h` feature list.

## 8. Security checklist (affected code: `shielded_v3.rs` + `shielded_v3_settlement.rs` on `main`)

Verdicts describe **pinned `main`**. Where a candidate stack would change a verdict it is
noted, but an OPEN PR does not flip `main`'s verdict.

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses not coins; absolute CLTV not CSV | **N/A** | Shielded note model (`NoteOpeningV3`, nullifiers), not address balances; no `CLTV`/`CSV`/timelock anywhere in either file. An activation design must still state how L1 funding outputs (address balances) map to notes — that mapping is the missing watcher of §4.2.1. |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only; reject Exodus/lock/empty | **N/A on main; FAIL for activation** | The wire crate classifies no Bitcoin outputs (no `scriptPubKey` handling in either file), so nothing to pass today. But R2's fix *requires* deriving value from real L1 outputs, and no such derivation exists; when written it must apply this classification. Candidate stacks also stop at abstract `observe_*` calls — the classifier remains unwritten in all of them. |
| 3 | Reorg/rollback of every credit | **FAIL** | Live-journal rollback is exact (`rollback_to:236-272` rebuilds nullifiers/leaves/deposits/tree/anchors; tests `:822-872`, adversarial `:343-394`), but rolled-back *leaf* credit is not safely rolled back: the leaf's signing history is forgotten (`:246`), which is R1. A rollback that resurrects a one-time key without memory is not a complete rollback. (#581/#591 would address; OPEN.) |
| 4 | Replay of deposits/bundles/leaves | **FAIL** | Deposits: single-use enforced live (`:172-176,220-222`, test `:1017-1038`). Bundles: exact replay blocked by spent nullifiers + used leaves live (`:177-188`, test `:777-780`). Leaves: replayable under a *different* bundle after rollback (R1, probe §3.1). Deposit *value*: replayable at invented amounts under fresh ids (R2, probe §4.1). |
| 5 | Nullifiers/seeds bound to the note | **PASS** | `prf_seed_hash` committed in the note and re-checked before nullifier derivation (`shielded_v3.rs:864,870-877`); fresh-seed respent test `same_note_with_fresh_prf_seed_each_time_settles_only_once:875-946` passes. Unchanged by R1/R2. |
| 6 | Anchors checked against real roots | **PASS** | Spends require `anchor_root ∈ accepted_anchors`, populated only by registry appends (`shielded_v3_settlement.rs:85-86,169-171,197-226`); private-tree/`i64::MAX` test `:949-1013` passes. |
| 7 | Network bound and compared | **PASS** | Registry scoped to one `ShieldedV3Network` (`:81,101`), mismatch refused (`:166-168`), network byte in snapshot (`:282,342`) and sighash (`shielded_v3.rs:773`); test `:1040-1097` passes. Note: an R2 watcher must also be network-scoped — currently no watcher exists to scope. |
| 8 | Untrusted counts capped before allocating | **PASS** | Snapshot: record-count feasibility via division before looping (`:347`), per-record caps at `MAX_SHIELDED_V3_INPUTS/OUTPUTS` before `Vec::with_capacity` (`:356,372,390,362-404`); bundle input/output caps (`shielded_v3.rs:661-674`). Allocation-measuring test passes (§7). Any new snapshot section for R1/R2 must follow the same pattern (A8/B9). |
| 9 | Crash consistency — reserve before broadcast | **N/A (in-crate atomicity PASS)** | Nothing is broadcast from this crate and nothing persists snapshots (no caller, §2), so reserve-before-broadcast has no subject yet. In-crate, `settle_bundle` verifies before recording (`:501-505`) and `record_bundle` stages tree appends on a clone, all-or-nothing (`:197-202`). Activation must add the real ordering (persist registry before/atomically-with block acceptance); today that code does not exist. |
| 10 | Bounds at `0xffff` / `i64::MAX` / zero | **PASS with note** | Amounts capped at `MAX_SHIELDED_V3_AMOUNT = i64::MAX` (`shielded_v3.rs:48,687-693,892-894`), `u128` accumulation (`:856,881`); zero rejected where load-bearing (all-zero commitment/anchor/nullifier, `asset_id==0` `:656-660,706-719`). `0xffff`: sighash casts counts `as u16` (`shielded_v3.rs:776,783`) but counts are pre-capped at 8 (`:661-674`), so no truncation path; noted because any cap raise must re-check those casts. R2 is not a bounds failure — claims are in-bounds but *unbound to reality*. |
| 11 | Exact script push encodings, `OP_FALSE` empty push, pinned preimage sizes | **N/A for script; PASS for preimage pinning** | No Bitcoin script is built in either file. The sighash preimage is fully pinned: domain string, fixed-width big-endian fields, 32-byte hashes, 1-byte L1 flag with `0/1` arms (`shielded_v3.rs:761-799`); every signed field tamper-tested (adversarial `:206-248`). Snapshot record layout likewise fixed-width BE (`shielded_v3_settlement.rs:274-309`). |
| 12 | Mutation check — deleting a critical increment fails a test | **PASS for shipped gates; FAIL for R1/R2** | Deleting `spent_nullifiers.insert` / `used_leaves.insert` / `used_l1_deposits.insert` (`:214-222`) breaks named tests (`:732-820` double-spend/leaf-reuse, `:1017-1038` deposit-reuse assert exact registry counts). For R1/R2 there is **no increment to delete** on main — the tombstone insert and the observed-value gate do not exist, so no test can fail. An activation candidate must land tests that fail when (a) the orphan-pin insert in `rollback_to` and (b) the observed-equality check in the settlement gate are each removed. |

## 9. Bottom line for activation scoping

- **Neither residual is already satisfied on `main`.** Both attacks were reproduced
  through the public settlement API at `084df34991…` (§3.1, §4.1, §7). Issues #482/#483
  correctly remain OPEN as activation gates.
- **Minimum code before activation could even be considered** (reference layer only):
  R1 items §3.2.1–3.2.5 and R2 items §4.2.1–4.2.5, plus the §5 interaction decision,
  with tests §6 A1–A8, B1–B10, C1–C4 — including the rows marked "not located by name"
  in the current candidate stack (A5, A7, A8-conflict, B7, B8-MAX-control, B9, B10, C4).
- **Beyond the reference layer**, activation still needs everything §2 lists as absent:
  a feature id and activation-block decision (Antony's tap — out of scope here), consensus
  wiring (block connect/disconnect ↔ `settle_bundle`/`rollback_to`, persistence ordering),
  a real L1 watcher with checklist-item-2 output classification feeding the R2 binding, a
  public proof path replacing private-opening settlement, wallet leaf discipline across
  reorgs, and a frozen snapshot format (today `MCS3REG2`; candidates already churn it to
  `REG3`/`REG4`/`REG5`, each failing old snapshots closed by design).
- **One candidate line must be chosen per residual** (§1): #519/#520 (stale, 46 behind) or
  the on-main stack #581→#583→#591. Their snapshot magics and R2 APIs are mutually
  incompatible; cherry-picking across lines re-opens the §5 interaction.
- This pack is evidence for a later, independent verdict. It merges nothing, activates
  nothing, and changes no code, branch, or parameter.

