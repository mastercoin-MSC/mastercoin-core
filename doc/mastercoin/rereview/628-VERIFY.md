# Verify pack — PR #628 (re-reviews of PRs #520, #519, #508; re-run of failed jobs 1740–1742)

- **QA verdict:** owned by Muse QA — **not declared in this pack.** This pack
  records evidence and defects only; nothing was posted on any GitHub PR.
- **Reviewer lane:** Muse job `20261219-2232-mcb-verify-628-verify-628`,
  docs only — no code was changed, and no reviewed PR branch was modified.
- **Subject:** PR #628, `docs(evidence): second-lineage re-review packs for
  PRs #520, #519, #508` (Lenovo job `20261219-2158`), which claims to re-run
  the failed second-lineage reviews 1740–1742.
- **Method:** re-pinned every head from `origin/pr/*` refs fetched fresh in
  this session, read #628's three packs in full, spot-checked each
  load-bearing claim at `file:line` on the *actual* PR heads, ran the
  targeted Rust tests and one mutation per PR on disposable worktrees of
  the actual heads, and walked the 12-item security checklist per PR.
  Tests that exist are named; no audit or red-team result is claimed.

## 1. Re-pin: #628 and the three reviewed PRs

All heads below were re-fetched in this session
(`git fetch origin refs/pull/<n>/head:refs/remotes/origin/pr/<n>`);
`gh pr view` agrees with each `headRefOid`.

| PR | Branch (per GitHub) | Head (exact, re-pinned) | State |
|---|---|---|---|
| #628 | `muse/2158-520-519-508-rereview` | `d9d720fef0ec3530e0b304ff1c623ce5a5577227` | OPEN, draft |
| #520 | `muse/20261219-1143-483-deposit-binding` | `54a730c67a9281d04f45b4d2aefb787a1f94947e` | OPEN, draft |
| #519 | `muse/20261219-1144-482-wots-leaf-reuse` | `2a5d828085c78fb65b82f7b02f754b3d9d114290` | OPEN, draft |
| #508 | `muse/20261219-1131-checkpoint-attestation` | `a6cf51b37e251fef7625559e10529d9bb5f42282` | OPEN, draft |

#628's own pin is exact: its single commit `d9d720fef0` on
`origin/main` (`084df34991e1f84fb86fc325f4e3667ef629813e`) adds only the
three packs (`508/519/520-REREVIEW.md`, +348 lines), matching its PR body.

The merge-base of each reviewed PR with `origin/main` is
`e2d2bf6f9127e649c19d95aeb773365e59bdf0a8` — all three PRs predate current
`origin/main` and are independent, single-commit, unstacked PRs.

### The central finding: #628 pinned the wrong heads for #519 and #520

| Pack | Head #628 claims to review | Actual PR head | Match? |
|---|---|---|---|
| 508-REREVIEW | `a6cf51b37e…` on `muse/20261219-1131-checkpoint-attestation` | `a6cf51b37e…` | Yes — exact |
| 519-REREVIEW | `a46c96ddc6…` on `feat/482-settlement-wots-leaf-reuse-guard` | `2a5d828085…` on `muse/20261219-1144-482-wots-leaf-reuse` | **No** |
| 520-REREVIEW | `40b49bb854…` on `muse/20261219-1852-483-deposit-value-binding`, "stacked on PR #519 (`a46c96ddc6`)" | `54a730c67a…` on `muse/20261219-1143-483-deposit-binding`, parent `e2d2bf6f91` (not stacked) | **No** |

Both claimed heads exist (`git cat-file -t` = commit) and are real code:
`a46c96ddc6` and its child `40b49bb854` are the first two commits of the
later follow-up branch `muse/20261219-1922-519-520-reorg-feebump-strand-fix`
(open draft PR #591, head `be131e96bd…`), not of PRs #519/#520. In other
words, #628 reviewed a *successor stacked lineage* that re-implements
#482/#483 differently, and reported its branch names, diffstats, snapshot
magics, and test names as if they were the PRs'. Every #519/#520 claim in
#628 must therefore be re-derived against the actual heads — done below.
The #508 pack needs no such correction.

## 2. Spot-checks at file:line on the actual PR heads

### PR #520 — deposit-value-to-L1-output binding (the load-bearing claim)

#628 claims (520-REREVIEW §1) a registry-held
`observed_l1_deposits: BTreeMap<L1DepositId, (asset_id, amount)>` written by
`observe_l1_deposit`, persisted in 48-byte snapshot entries under magic
`MCS3REG4`, with load requiring an observed record per settled deposit.
**None of that exists at the actual head.** The actual mechanism is a
caller-supplied L1 view, checked exactly at settlement:

- `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:60-69` —
  `pub type L1DepositOutputs = BTreeMap<L1DepositId, L1DepositOutput>`,
  documented as built by the node "from its own L1 state … never from
  bundle fields"; an absent id "funds nothing and is refused".
- `shielded_v3_settlement.rs:188-216` —
  `check_bundle_against_registry(bundle, l1_deposit_outputs)`: a positive
  `public_deposit_amount` with no `l1_deposit_id` is refused (:202-204), a
  consumed id is refused (:206-208), an unknown id is refused (:209-211),
  and `!output.funds_exactly(bundle.asset_id, bundle.public_deposit_amount)`
  is refused (:213-215). A zero amount carrying an id is also refused
  (:199-201).
- `rust/crates/mastercoin-wire/src/shielded_v3.rs:301-335` —
  `L1DepositOutput::new`/`validate` refuse asset 0 and amounts outside
  `1..=MAX_SHIELDED_V3_AMOUNT`; `funds_exactly` (:333-335) re-validates, so
  even a struct-literal entry that bypassed `new` fails closed, then
  requires exact asset **and** amount equality — over-claim, under-claim,
  and wrong-asset all refuse. This is the binding #628 set out to verify,
  and on the actual head it **holds**.
- Snapshot magic stays `MCS3REG2` (`shielded_v3_settlement.rs:70`); there
  is no `MCS3REG4`, no observed-record persistence, and no watcher
  `observe_l1_deposit` API. #628's D-520-3 (monotonic observed records
  surviving an L1 reorg), D-520-4 (load pairing a settled deposit with a
  mismatched record), and D-520-5 (`REG3`→`REG4` migration) therefore do
  **not** apply to PR #520 as filed; the equivalent trust question on the
  actual head is who builds `L1DepositOutputs` and when it is refreshed
  across L1 reorgs/restarts — the type docs place that on the node, and
  the PR neither authenticates nor persists the view (see gap G-3).
- Test names also differ from #628's: the actual head carries
  `deposit_credits_exactly_the_l1_output_it_references` (in-module,
  six refused shapes including "claims i64-bound fortune on a small
  output", then exact-funding settles) and
  `deposit_value_is_bound_to_the_l1_output` in
  `tests/shielded_v3_settlement_adversarial.rs` — not #628's
  `l1_deposit_value_must_equal_observed_output_value`.

### PR #519 — post-rollback WOTS+ leaf guard

#628 claims (519-REREVIEW §1) an `orphaned_leaf_sighashes` map populated
only inside `rollback_to`, and magic `MCS3REG2`→`MCS3REG3` so pre-guard
snapshots "fail closed". The actual head implements a stronger and
different design:

- `shielded_v3_settlement.rs:107-111` — `leaf_tombstones:
  BTreeMap<([u8;32], u32), [u8;32]>` records **every** leaf an accepted
  bundle consumes, inserted in `record_bundle` (:295), not only at
  rollback; `rollback_to` (:312-315) deliberately does not rebuild or
  clear it, including `rollback_to(0)`.
- `shielded_v3_settlement.rs:220-252` — `check_bundle_against_registry`
  refuses any input leaf tombstoned by a *different* sighash; the
  identical bundle (same sighash) is the only permitted reuse, and an
  uncomputable sighash fails closed on any tombstone hit (:233-235).
  `record_bundle` re-checks and errors rather than rebinding (:259-267).
- Snapshots: `MCS3REG3` with 68-byte tombstone entries, count checked
  against remaining bytes before allocating (:557-561), duplicates and
  journal disagreements refused (:566-586) — but `MCS3REG2` snapshots are
  still **readable**, with tombstones derived from the journal and the
  code itself noting tombstones from pre-v3 rollbacks are "unrecoverable
  from a v2 snapshot" (:425-427). #628's fail-closed-`REG2` claim is
  wrong for the actual head.
- The actual head also states a caveat #628 never mentions
  (`shielded_v3_settlement.rs:50-59`): tombstones are history-dependent —
  a registry that never saw the orphaned bundle has no tombstone and can
  accept the replacement bundle another registry refuses, and "the
  production settlement rules must pin down how tombstones become
  canonical shared state" before activation. #628's D-519-1 (unbounded
  monotonic growth) is real but secondary to this consensus question.
- Actual test names: `rolled_back_leaf_reusable_only_by_identical_bundle`,
  `leaf_tombstone_survives_deep_rollback_and_snapshot_restore` (in-module)
  and `partial_rollback_frees_only_the_dropped_bundles` (adversarial) —
  not #628's `post_rollback_wots_leaf_cannot_sign_a_different_bundle`.

### PR #508 — force-exit checkpoint attestation

Here #628's pin and reading match the actual head, and its claims verify:

- `rust/crates/mastercoin-shielded/src/force_exit.rs:1063-1079` —
  `CheckpointAttestation { pubkey, signature }` replaces bare signer
  pubkeys on `QuorumCheckpoint`; `signer_pubkeys()` (:1083-1086) is kept
  only as a naming view.
- `force_exit.rs:1152-1202` — `wallet_verify_binding` decodes the MSC1
  payload, checks the pool tag, then counts only **distinct expected
  operators** whose 65-byte Schnorr proof verifies via `verify_schnorr`
  over `checkpoint_signing_context` (`Mastercoin:Checkpoint:v2 ||
  pool_id || epoch || root`, :1057-1061, :1100), at most one verification
  attempt per distinct expected pubkey (:1177-1181), requiring ≥2
  (:1194-1196 region, `distinct_attesters.len() < 2` →
  `CheckpointNotAuthenticated`).
- `force_exit.rs:171-181` — pub `synthetic_secret(label)` derives real
  secp256k1 operator-capable secrets deterministically from a public
  label (#628's D-508-3, confirmed; test-only callers at :1574, :1867).
- `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` (:94) — quarantine intact.
- Tests: `tests/checkpoint_attestation.rs` carries
  `n3_a_checkpoint_listing_operator_pubkeys_without_signatures_refused`,
  `n3_b_checkpoint_signed_below_quorum_threshold_refused`,
  `n3_c_correctly_signed_checkpoint_accepted`, plus the in-module
  `attack_forged_checkpoint_listing_operator_keys_refused` — as #628 says.

And #628's headline defect verifies on the actual head:
`detect_equivocation(a: &[u8], b: &[u8])` (`force_exit.rs:1228-1240`)
decodes two raw MSC1 payloads and reports equivocation when pool tag and
epoch match and roots differ — **no signature, quorum, or
expected-operator check at all** (D-508-1, high). D-508-2 also verifies:
the stale-epoch check returns `StaleCheckpoint` (:1163-1167) *before* any
authentication, giving an unauthenticated stale/current oracle.

## 3. Tests run on this seat (actual heads, disposable worktrees)

This seat has Rust (`cargo 1.100.1` under `~/.cargo/bin`); #628's
"NOT TESTED (no toolchain)" does not hold here. Targeted runs only:

| PR | Command (per worktree) | Result |
|---|---|---|
| #520 | `cargo test --release -p mastercoin-wire --test shielded_v3_settlement_adversarial --test shielded_v3_snapshot_allocation --lib shielded_v3_settlement` | PASS — 9 lib (incl. `deposit_credits_exactly_the_l1_output_it_references`), 8 adversarial (incl. `deposit_value_is_bound_to_the_l1_output`), 1 snapshot-allocation |
| #519 | `cargo test --release -p mastercoin-wire --test shielded_v3_settlement_adversarial --test shielded_v3_snapshot_allocation --lib` | PASS — 54 lib (incl. `rolled_back_leaf_reusable_only_by_identical_bundle`, `leaf_tombstone_survives_deep_rollback_and_snapshot_restore`), 7 adversarial, 1 snapshot-allocation |
| #508 | `cargo test --release -p mastercoin-shielded --test checkpoint_attestation --test qa_findings_fix --test redteam_trio --lib force_exit` | PASS — 8 lib, 3 checkpoint-attestation, 8 qa-findings, 12 redteam-trio |

Mutation check (checklist item 12), one per PR, on the disposable
worktrees (restored afterwards): neutering the `funds_exactly` refusal
(#520) fails `deposit_value_is_bound_to_the_l1_output`; neutering the
tombstone sighash comparison (#519) fails
`rolled_back_leaf_reusable_only_by_identical_bundle`; replacing
`verify_schnorr(...)` with `true` (#508) fails both `n3_a_…` and
`n3_b_…`. GitHub Actions on each PR also reports green (incl. Workspace
and shielded-tests) at the re-pinned heads — noted as the PRs' own CI,
not as a QA verdict.

## 4. Security checklist, item by item, per PR (actual heads)

Reasons cite the actual heads; "surface" means the code the PR touches.

### PR #520 (deposit value binding)

| # | Item | Result | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses; absolute CLTV not CSV | N/A | Wire settlement registry; no address balances or timelocks touched |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only | N/A | No L1 script construction; which outputs the node admits into `L1DepositOutputs` is node policy outside this PR (gap G-3) |
| 3 | Reorg/rollback of every credit | PASS with note | `rollback_to` rebuilds journal-derived state incl. `used_l1_deposits` (:276-300), so a rolled-back deposit credit frees its id exactly once; the ephemeral L1 view must be rebuilt by the node across L1 reorgs (G-3) |
| 4 | Replay of deposits/bundles/leaves | PASS | Consumed `l1_deposit_id` refused (:206-208); `deposit_only_bundle_with_same_l1_deposit_settles_only_once` passes |
| 5 | Nullifiers/seeds bound to the note | PASS | Unchanged settlement checks still gate; binding is additional |
| 6 | Anchors checked against real roots | PASS | Anchor membership check unchanged (:195-197) |
| 7 | Network bound and compared | PASS | `bundle.network != self.network` refused (:192-194); `bundle_signed_for_another_network_is_refused` passes |
| 8 | Untrusted counts capped before allocating | PASS | Snapshot record count checked against remaining bytes at `MIN_SNAPSHOT_RECORD_BYTES` before looping (:383-391); `hostile_counts_do_not_cause_large_allocations` passes |
| 9 | Crash consistency — reserve before broadcast | N/A | No broadcast path; settlement is atomic per bundle (`record_bundle` stages the tree clone before mutating) |
| 10 | Bounds at 0 / `i64::MAX` / `0xffff` | PASS | `L1DepositOutput::validate` refuses 0 and `> MAX_SHIELDED_V3_AMOUNT`; a claim of `i64::MAX`-scale on a 1-unit output is refused by exact equality (in-module test case b) |
| 11 | Exact script push encodings; OP_FALSE empty push; pinned preimages | N/A | No script encodings in this layer |
| 12 | Mutation check | PASS (run) | §3: deleting the exact-equality refusal fails `deposit_value_is_bound_to_the_l1_output` |

### PR #519 (WOTS+ leaf tombstone guard)

| # | Item | Result | Reason |
|---|---|---|---|
| 1 | Balances/CLTV | N/A | Registry layer; no balances or timelocks |
| 2 | Witness outputs / P2PKH-P2SH | N/A | No L1 script/output construction |
| 3 | Reorg/rollback of every credit | PASS with note | This is the reorg path: tombstones survive every rollback incl. to genesis and persist in snapshots; journal-derived credits roll back exactly. History-dependence caveat at :50-59 is unresolved pre-activation (gap G-4) |
| 4 | Replay of deposits/bundles/leaves | PASS | A tombstoned leaf replays only its identical sighash (:245-250); different-bundle reuse refused in check and again in `record_bundle` |
| 5 | Nullifiers/seeds bound to the note | PASS | Nullifier checks unchanged and still gate; tombstone is additional |
| 6 | Anchors checked against real roots | PASS | Bundles settle only against registry-produced anchors; guard does not weaken this |
| 7 | Network bound and compared | PASS | Registry/bundle network match unchanged; pinned identity is the sighash, which covers the network field |
| 8 | Untrusted counts capped before allocating | PASS | Tombstone count checked against remaining bytes at 68 bytes/entry before allocating (:557-561); duplicates/journal conflicts refused |
| 9 | Reserve before broadcast | N/A | No broadcast path |
| 10 | Bounds at 0 / `i64::MAX` / `0xffff` | PASS | Leaf indices are `u32` map keys; no arithmetic on untrusted values in the guard |
| 11 | Script push encodings | N/A | No script encodings in this layer |
| 12 | Mutation check | PASS (run) | §3: deleting the tombstone sighash comparison fails `rolled_back_leaf_reusable_only_by_identical_bundle` |

### PR #508 (checkpoint attestation)

| # | Item | Result | Reason |
|---|---|---|---|
| 1 | Balances/CLTV | N/A | No address balances; force-exit CLTV ladder untouched; activation parked at `i32::MAX` (:94) |
| 2 | Witness outputs / P2PKH-P2SH | N/A | No L1 script construction in this diff |
| 3 | Reorg/rollback of every credit | N/A | No journal/credit state changed |
| 4 | Replay of deposits/bundles/leaves | PASS for wallet path; FAIL for equivocation path | Signing context binds pool+epoch+root, transplanted-epoch signatures refused (`n3_b`); but `detect_equivocation` accepts unsigned payloads, so equivocation "evidence" is replayable/fabricable by anyone (D-508-1) |
| 5 | Nullifiers/seeds bound to the note | N/A | No nullifier/seed handling in this diff |
| 6 | Anchors checked against real roots | FAIL | `wallet_verify_binding` verifies against the signed anchored root, but `detect_equivocation` (:1228-1240) authenticates no anchor at all (D-508-1) |
| 7 | Network bound and compared | PASS | Context binds pool/epoch/root; binding proof still checks `network_tag` as before (unchanged) |
| 8 | Untrusted counts capped before allocating | PASS | At most one Schnorr verification per distinct expected pubkey over the 3-operator set (:1177-1181); attestation count cannot amplify work |
| 9 | Reserve before broadcast | N/A | No broadcast or release path |
| 10 | Bounds at 0 / `i64::MAX` / `0xffff` | N/A | No amounts/counters introduced; quorum is the constant 2-of-3 |
| 11 | Script push encodings | N/A | No script encodings in this diff |
| 12 | Mutation check | PASS (run) | §3: forcing `verify_schnorr` to `true` fails `n3_a_…` and `n3_b_…` |

No pack in #628, and nothing in the three PR diffs, claims an audit or
red-team result; this pack makes no such claim either.

## 5. Does #628 discharge the 1740–1742 re-review debt?

**Partly — for #508 yes; for #519 and #520 no, not as written.** #628 is a
genuine second-lineage re-review of the *code lineage that became PR
#591*, and several of its defect findings are real and valuable (they
were acted on: PR #591 for the strand, PR #594 for D-508-1 — both still
open drafts, neither merged into the reviewed PR heads). But as evidence
about PRs #519 and #520 themselves it reviews different commits, branch
names, diffs, snapshot formats, and test names than the PRs carry, so a
QA verdict resting on #628 alone would be resting on the wrong heads.
This verify pack re-derives the #519/#520 conclusions on the actual
heads; the gaps that remain open are:

- **G-1 (process, high): mis-pinned subjects for #519/#520.** 519-REREVIEW
  and 520-REREVIEW pin `a46c96ddc6`/`40b49bb854` (PR #591's base commits)
  instead of `2a5d828085`/`54a730c67a`. Any verdict must cite the actual
  heads above; #628's diffstats (+267/−18, +470/−11 stacked) do not
  describe the PRs (+400/−33, +338/−50 vs merge-base).
- **G-2 (evidence, high): #520 mechanism misdescribed.** The actual
  binding is an ephemeral caller-supplied `L1DepositOutputs` map with
  exact equality at settlement (verified §2), not a persisted observed
  registry under `MCS3REG4`. #628's D-520-3/D-520-4/D-520-5 are artifacts
  of the other lineage and must not be carried into a #520 verdict.
- **G-3 (trust boundary, medium, actual #520):** the binding is exactly
  as strong as the construction of `L1DepositOutputs`. The PR documents
  that the node builds it from L1 state, but nothing in the PR
  authenticates, persists, or reorg-refreshes that view; a stale view
  entry for an orphaned L1 output would still fund a bundle whose id it
  names. This is the actual-head analogue of #628's D-520-1/D-520-3 and
  needs explicit acceptance at verdict/activation time.
- **G-4 (design, medium, actual #519):** beyond #628's unbounded-growth
  note (D-519-1, confirmed — tombstones are never pruned), the actual
  head's own caveat stands: tombstone sets are history-dependent, so
  registries that did vs. did not witness an orphaned bundle can
  disagree on the replacement bundle, and no canonical tombstone rule
  is decided. Also, `MCS3REG2` snapshots load with journal-derived
  tombstones only, so a pre-v3 rollback's tombstones are silently
  unrecoverable on upgrade — the opposite of #628's fail-closed claim.
- **G-5 (interaction, high, actual #519×#520): the fee-bump strand is
  real post-merge and untested on both actual heads.** Deposit amount
  and L1 id are signed bundle fields (`every_signed_field_is_covered_by_the_signature`
  mutates both), so re-pointing a rolled-back bundle to a fee-bumped
  replacement output changes its sighash, and #519's tombstone then
  refuses it while the original names a dead outpoint. Neither actual
  head carries a test for this scenario; the fix exists only in open
  draft PR #591 on the other lineage. #628 found this (D-520-2/D-519-2)
  but attributed it to a stack that the filed PRs do not have.
- **G-6 (high, actual #508): D-508-1 confirmed and still open on the PR
  head.** `detect_equivocation` authenticates nothing (§2). The fix is
  in open draft PR #594 (`d727cbd0ec`), not in PR #508; #508 must not be
  treated as closing the checkpoint-authentication surface until that
  lands or is folded in. D-508-2 (stale-before-auth oracle) and D-508-3
  (pub `synthetic_secret`) also remain unaddressed on the head.

**Bottom line for Muse QA (not a verdict):** accept the #508 pack's
evidence (correct head, claims verified, D-508-1 real); do not accept
the #519/#520 packs as reviews of those PRs — use §2–§4 of this pack,
on heads `2a5d828085` and `54a730c67a`, instead. The core mechanisms on
the actual heads (exact deposit-value equality; identical-sighash-only
leaf reuse; 2-of-3 verified Schnorr attestations) hold under the
targeted tests and mutations run here. The open blockers are G-5 and
G-6, with G-3/G-4 needing explicit acceptance before any activation.
