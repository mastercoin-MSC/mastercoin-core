# Re-review pack — PRs #519 / #520 at their ACTUAL heads (supersedes #628 packs for these PRs)

- **QA verdict:** owned by Muse QA — **not declared in this pack.** Evidence and defects only; nothing posted on GitHub.
- **Reviewer lane:** Muse job `20261219-2258-muse-mastercoin-rereview-519-520-actual`, docs only — no code changed, no reviewed branch modified.
- **Why this pack exists:** the verify pack for PR #628 (`628-VERIFY.md`, draft PR #637) showed #628's 519/520 packs reviewed a different stacked lineage (`a46c96ddc6` / `40b49bb854`, now the base of draft PR #591) instead of the actual PR heads. The 1740–1742 second-lineage debt for #519/#520 is therefore still open. This pack re-derives everything against the actual heads.
- **Build/test status on this seat: NOT BUILT / NOT TESTED** — no Rust toolchain (`cargo`/`rustc` absent from PATH and `~/.cargo`). Every test below is named with its exact command for the tester of record; pass/fail per test is **NOT TESTED**, not inferred. Mutation checks are specified exactly and marked **NOT RUN** for the same reason. No audit or red-team result is claimed anywhere in this pack.

## 1. Re-pin (fresh at review time, this session)

No `origin/pr/*` refs exist in this clone (the sandbox cannot fetch github.com); heads were pinned from the `origin/muse/*` branch refs the host runner fetched before this run, and each was confirmed with `git rev-parse` + `git log` in this session. Do not trust any head quoted in #628 or in the job text — the table below is what this session actually found.

| PR | Branch (per local `origin/*` ref) | Head (exact, re-pinned this session) | Parent / merge-base | State (per #628 verify, not re-fetched here) |
|---|---|---|---|---|
| #519 | `muse/20261219-1144-482-wots-leaf-reuse` | `2a5d828085c78fb65b82f7b02f754b3d9d114290` | `e2d2bf6f91` (single commit on old main) | OPEN, draft |
| #520 | `muse/20261219-1143-483-deposit-binding` | `54a730c67a9281d04f45b4d2aefb787a1f94947e` | `e2d2bf6f91` (single commit, **not stacked** on #519) | OPEN, draft |
| #591 (follow-up, not a subject) | `muse/20261219-1922-519-520-reorg-feebump-strand-fix` | `be131e96bdf9a37f9ff582906445e45bce965aa0` | stacked: `084df34991` + `a46c96ddc6` + `40b49bb854` + `be131e96bd` | OPEN, draft |
| #594 (follow-up, not a subject) | `muse/20261219-1921-508-equivocation-unsigned-fix` | `d727cbd0ec…` (tip commit `fix(shielded): reject unsigned payloads in detect_equivocation`) | on `4bdff165e6` + old main | OPEN, draft |

Diffstats vs `origin/main` (`084df34991`), recomputed this session with `git diff --stat`:

| PR | Files | Insertions / deletions |
|---|---|---|
| #519 (`2a5d828085`) | `shielded_v3_settlement.rs`, `tests/shielded_v3_settlement_adversarial.rs` | +400 / −33 |
| #520 (`54a730c67a`) | `shielded_v3.rs`, `shielded_v3_settlement.rs`, `tests/shielded_v3_settlement_adversarial.rs` | +338 / −50 |

#628's claimed heads verify as the first two commits of PR #591's stack (`a46c96ddc6` = "post-rollback WOTS+ leaf-reuse guard", `40b49bb854` = "bind deposit value to observed L1 output"), not of PRs #519/#520. Every #519/#520 claim in #628 (branch names, diffstats, snapshot magics `MCS3REG4`, test names) therefore describes PR #591's lineage, and none of it is carried into the verdicts below.

## 2. Spot-checks at file:line on the actual heads

All line numbers below were read this session via `git show <head>:<path>` on the pinned heads — not copied from #628.

### PR #520 — deposit-value-to-L1-output binding (head `54a730c67a`)

#628 claims a registry-held `observed_l1_deposits` map persisted under magic `MCS3REG4`. **None of that exists at the actual head.** The actual mechanism is a caller-supplied L1 view, checked exactly at settlement:

- `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:61-68` — `pub type L1DepositOutputs = BTreeMap<L1DepositId, L1DepositOutput>`, documented as built by the node "from its own L1 state … never from bundle fields"; an absent id "funds nothing and is refused".
- `shielded_v3_settlement.rs:188-216` — `check_bundle_against_registry(bundle, l1_deposit_outputs)`: a positive `public_deposit_amount` with no `l1_deposit_id` is refused (:204-206), a consumed id is refused (:207-209), an unknown id is refused (:210-212), and `!output.funds_exactly(bundle.asset_id, bundle.public_deposit_amount)` is refused (:213-215). A zero amount carrying an id is also refused (:199-201).
- Snapshot magic stays `MCS3REG2` (`shielded_v3_settlement.rs:70`); there is no `MCS3REG4`, no observed-record persistence, and no watcher `observe_l1_deposit` API. #628's D-520-3/D-520-4/D-520-5 therefore do **not** apply to PR #520 as filed.
- Actual test names (this session): in-module `deposit_credits_exactly_the_l1_output_it_references` and adversarial `deposit_value_is_bound_to_the_l1_output` (`tests/shielded_v3_settlement_adversarial.rs`) — not #628's `l1_deposit_value_must_equal_observed_output_value`.

The binding itself **holds** on the actual head: exact asset **and** amount equality, with over-claim, under-claim, and wrong-asset all refused. The trust question that remains is who builds `L1DepositOutputs` and when it is refreshed across L1 reorgs/restarts — the PR documents that the node builds it from L1 state, but nothing in the PR authenticates, persists, or reorg-refreshes that view (gap G-3 below).

### PR #519 — post-rollback WOTS+ leaf guard (head `2a5d828085`)

#628 claims an `orphaned_leaf_sighashes` map populated only inside `rollback_to`, and magic `MCS3REG2`→`MCS3REG3` so pre-guard snapshots "fail closed". The actual head implements a stronger and different design:

- `shielded_v3_settlement.rs:107-111` — `leaf_tombstones: BTreeMap<([u8;32], u32), [u8;32]>` records **every** leaf an accepted bundle consumes, inserted in `record_bundle` (:295), not only at rollback; `rollback_to` (:315+) deliberately does not rebuild or clear it, including `rollback_to(0)`.
- `shielded_v3_settlement.rs:220-252` — `check_bundle_against_registry` refuses any input leaf tombstoned by a *different* sighash; the identical bundle (same sighash) is the only permitted reuse, and an uncomputable sighash fails closed on any tombstone hit (:232-249). `record_bundle` re-checks and errors rather than rebinding (:256-270).
- Snapshots: `MCS3REG3` with 68-byte tombstone entries (`SNAPSHOT_TOMBSTONE_BYTES = 32+4+32`, :77-79) — but `MCS3REG2` snapshots are still **readable** (both magics defined :70-71), with tombstones derived from the journal. #628's fail-closed-`REG2` claim is wrong for the actual head; tombstones from pre-v3 rollbacks are unrecoverable from a v2 snapshot.
- The actual head also states a caveat #628 never mentions (`shielded_v3_settlement.rs:50-59`): tombstones are history-dependent — a registry that never saw the orphaned bundle has no tombstone and can accept the replacement bundle another registry refuses, and "the production settlement rules must pin down how tombstones become canonical shared state" before activation.
- Actual test names (this session): in-module `rolled_back_leaf_reusable_only_by_identical_bundle`, `leaf_tombstone_survives_deep_rollback_and_snapshot_restore`, and adversarial `partial_rollback_frees_only_the_dropped_bundles` — not #628's `post_rollback_wots_leaf_cannot_sign_a_different_bundle`.

## 3. Targeted tests — NOT TESTED on this seat

No Rust toolchain is installed on this seat, so **no test was run here**. The exact commands for the tester of record, per actual head (run on a disposable worktree/checkout of the pinned head):

**PR #519** (`2a5d828085`):
```
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-wire --lib shielded_v3_settlement
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-wire --test shielded_v3_settlement_adversarial
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-wire --test shielded_v3_snapshot_allocation
```
Named tests that must pass: `rolled_back_leaf_reusable_only_by_identical_bundle`, `leaf_tombstone_survives_deep_rollback_and_snapshot_restore`, `partial_rollback_frees_only_the_dropped_bundles`, plus the full lib suite of that module. **Result on this seat: NOT TESTED (per test).**

**PR #520** (`54a730c67a`):
```
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-wire --lib shielded_v3_settlement
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-wire --test shielded_v3_settlement_adversarial
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-wire --test shielded_v3_snapshot_allocation
```
Named tests that must pass: `deposit_credits_exactly_the_l1_output_it_references`, `deposit_value_is_bound_to_the_l1_output`, plus the full lib suite of that module. **Result on this seat: NOT TESTED (per test).**

Note: #628's verify pack (`628-VERIFY.md` §3) reports these same tests PASS on the Mac seat at these same heads. That is recorded here as someone else's evidence, **not** re-verified on this seat, and it is not a QA verdict.

## 4. Mutation checks — NOT RUN on this seat

One per PR, specified exactly for the tester of record (apply on a disposable worktree of the pinned head, run the named test, expect FAIL, then restore):

- **PR #520:** in `check_bundle_against_registry` (`shielded_v3_settlement.rs:213-215` at `54a730c67a`), neuter the `funds_exactly` refusal (e.g. replace the condition with `false`). Expected: `deposit_value_is_bound_to_the_l1_output` FAILS. **This seat: NOT RUN.**
- **PR #519:** in `check_bundle_against_registry` (`shielded_v3_settlement.rs:245-249` at `2a5d828085`), neuter the tombstone sighash comparison (e.g. replace `sighash.as_ref() != Some(consuming)` with `false`). Expected: `rolled_back_leaf_reusable_only_by_identical_bundle` FAILS. **This seat: NOT RUN.**

#628's verify pack reports both mutations behaving as expected on the Mac seat. Again: recorded, not re-verified here.

## 5. Security checklist (12 items, per PR, on the actual heads)

Reasons cite the actual heads; "surface" means the code the PR touches. Items marked PASS are code-inspection results from §2; the mutation item (12) is NOT RUN here (see §4).

### PR #520 (deposit value binding, `54a730c67a`)

| # | Item | Result | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses; absolute CLTV not CSV | N/A | Wire settlement registry; no address balances or timelocks touched |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only | N/A | No L1 script construction; which outputs the node admits into `L1DepositOutputs` is node policy outside this PR (gap G-3) |
| 3 | Reorg/rollback of every credit | PASS with note | `rollback_to` rebuilds journal-derived state incl. `used_l1_deposits`, so a rolled-back deposit credit frees its id exactly once; the ephemeral L1 view must be rebuilt by the node across L1 reorgs (G-3) |
| 4 | Replay of deposits/bundles/leaves | PASS | Consumed `l1_deposit_id` refused (:207-209); `deposit_only_bundle_with_same_l1_deposit_settles_only_once` exists in-module |
| 5 | Nullifiers/seeds bound to the note | PASS | Unchanged settlement checks still gate; binding is additional |
| 6 | Anchors checked against real roots | PASS | Anchor membership check unchanged (:196-198) |
| 7 | Network bound and compared | PASS | `bundle.network != self.network` refused (:193-195); `bundle_signed_for_another_network_is_refused` exists |
| 8 | Untrusted counts capped before allocating | PASS | Snapshot record count checked against remaining bytes at `MIN_SNAPSHOT_RECORD_BYTES` before looping; `hostile_counts_do_not_cause_large_allocations` exists |
| 9 | Crash consistency — reserve before broadcast | N/A | No broadcast path; settlement is atomic per bundle (`record_bundle` stages the tree clone before mutating) |
| 10 | Bounds at 0 / `i64::MAX` / `0xffff` | PASS | `L1DepositOutput::validate` refuses 0 and `> MAX_SHIELDED_V3_AMOUNT`; a claim of `i64::MAX`-scale on a 1-unit output is refused by exact equality |
| 11 | Exact script push encodings; OP_FALSE empty push; pinned preimages | N/A | No script encodings in this layer |
| 12 | Mutation check | NOT RUN | §4: deleting the exact-equality refusal must fail `deposit_value_is_bound_to_the_l1_output` — specified, not executed on this seat |

### PR #519 (WOTS+ leaf tombstone guard, `2a5d828085`)

| # | Item | Result | Reason |
|---|---|---|---|
| 1 | Balances/CLTV | N/A | Registry layer; no balances or timelocks |
| 2 | Witness outputs / P2PKH-P2SH | N/A | No L1 script/output construction |
| 3 | Reorg/rollback of every credit | PASS with note | This is the reorg path: tombstones survive every rollback incl. to genesis and persist in snapshots; journal-derived credits roll back exactly. History-dependence caveat at :50-59 is unresolved pre-activation (gap G-4) |
| 4 | Replay of deposits/bundles/leaves | PASS | A tombstoned leaf replays only its identical sighash (:245-250); different-bundle reuse refused in check and again in `record_bundle` |
| 5 | Nullifiers/seeds bound to the note | PASS | Nullifier checks unchanged and still gate; tombstone is additional |
| 6 | Anchors checked against real roots | PASS | Bundles settle only against registry-produced anchors; guard does not weaken this |
| 7 | Network bound and compared | PASS | Registry/bundle network match unchanged; pinned identity is the sighash, which covers the network field |
| 8 | Untrusted counts capped before allocating | PASS | Tombstone count checked against remaining bytes at 68 bytes/entry before allocating; duplicates/journal conflicts refused |
| 9 | Reserve before broadcast | N/A | No broadcast path |
| 10 | Bounds at 0 / `i64::MAX` / `0xffff` | PASS | Leaf indices are `u32` map keys; no arithmetic on untrusted values in the guard |
| 11 | Script push encodings | N/A | No script encodings in this layer |
| 12 | Mutation check | NOT RUN | §4: deleting the tombstone sighash comparison must fail `rolled_back_leaf_reusable_only_by_identical_bundle` — specified, not executed on this seat |

No pack in #628, and nothing in either PR diff, claims an audit or red-team result; this pack makes no such claim either (Security Rule C).

## 6. Where the fee-bump strand and the #591/#594 fixes stand vs the actual heads

- **The #519×#520 fee-bump strand is real post-merge and untested on both actual heads.** Deposit amount and L1 id are signed bundle fields (the adversarial suite's `every_signed_field_is_covered_by_the_signature` mutates both), so re-pointing a rolled-back bundle to a fee-bumped replacement output changes its sighash — and #519's tombstone then refuses it while the original names a dead outpoint. Neither actual head carries a test for this scenario.
- **The fix exists only in open draft PR #591** (`be131e96bd`, "unstrand fee-bumped deposit replacements after reorg"): watcher-attested replacement links on the *other* lineage (`a46c96ddc6` + `40b49bb854`), persisting under `MCS3REG5`. PR #591 is **not** stacked on PRs #519/#520 as filed, and nothing from it is in either actual head. Merging #519+#520 without #591 (or an equivalent) leaves the strand live; #628 found this (its D-520-2/D-519-2) but attributed it to a stack the filed PRs do not have.
- **PR #594's fix is for PR #508, not for #519/#520**, and is likewise **not** in any actual head here: `d727cbd0ec` ("reject unsigned payloads in `detect_equivocation`") sits on the #508 lineage. It matters to this pack only as the pattern to copy: follow-up fixes live in separate open drafts and must not be treated as closing the surface on the PRs under review until they land or are folded in.

## 7. Open gaps for Muse QA (not a verdict)

- **G-1 (process, high):** #628's 519/520 packs pin the wrong heads (`a46c96ddc6`/`40b49bb854`, PR #591's base) instead of `2a5d828085`/`54a730c67a`. Any verdict must cite the actual heads in §1; #628's diffstats and test names do not describe these PRs.
- **G-2 (evidence, high):** #520's mechanism is an ephemeral caller-supplied `L1DepositOutputs` map with exact equality at settlement (§2), not a persisted observed registry under `MCS3REG4`. #628's D-520-3/D-520-4/D-520-5 are artifacts of the other lineage and must not be carried into a #520 verdict.
- **G-3 (trust boundary, medium, actual #520):** the binding is exactly as strong as the construction of `L1DepositOutputs`. Nothing in the PR authenticates, persists, or reorg-refreshes that view; a stale entry for an orphaned L1 output would still fund a bundle whose id it names. Needs explicit acceptance at verdict/activation time.
- **G-4 (design, medium, actual #519):** tombstone sets are history-dependent (head's own caveat :50-59), so registries that did vs. did not witness an orphaned bundle can disagree on the replacement bundle, and no canonical tombstone rule is decided. Also, `MCS3REG2` snapshots load with journal-derived tombstones only, so a pre-v3 rollback's tombstones are silently unrecoverable on upgrade — the opposite of #628's fail-closed claim. Tombstones are also never pruned (unbounded monotonic growth).
- **G-5 (interaction, high, actual #519×#520):** the fee-bump strand (§6) — real post-merge, untested on both actual heads, fixed only in open draft PR #591 on the other lineage.
- **G-6 (evidence, this seat):** tests and mutations are **NOT TESTED / NOT RUN** here (no Rust toolchain). The tester of record must run §3/§4 on the pinned heads before any verdict rests on them; #628-VERIFY's Mac-seat PASS reports are prior evidence, not a substitute.

**Bottom line for Muse QA (not a verdict):** do not accept #628's #519/#520 packs as reviews of those PRs — use §§2–5 of this pack, on heads `2a5d828085` and `54a730c67a`, instead. On code inspection the core mechanisms on the actual heads (exact deposit-value equality; identical-sighash-only leaf reuse) hold; the open blockers are G-5, with G-3/G-4 needing explicit acceptance before any activation, and G-6 needing a tester-of-record run.
