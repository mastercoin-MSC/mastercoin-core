# Verify pack — PR #601, the #494 rotation-binding follow-up fix (job 1919)

- **Purpose:** verdict-ready evidence for Muse's QA verdict. This pack
  declares no QA verdict of its own; it records what was pinned, run, and
  observed on this Mac seat. Nothing was posted on PR #601, and neither the
  PR nor its branch was modified.
- **Verify job:** `20261219-2060-mcb-verify-494-530` (this file's branch:
  `muse/20261219-2060-verify-494-530`, based on `origin/main`).
- **Fix job under review:** `20261219-1919-mcb-fix-494-rotation-binding`
  (Lenovo seat).
- **Method:** fresh clone of `mastercoin-MSC/mastercoin-core`; PR found by
  its job branch under `origin/*` after `git fetch`; targeted tests only
  (no full suite on this Mac, per lane rules; GitHub Actions on the draft
  PR remains the tester of record). All test runs below were executed in a
  disposable worktree at the pinned head (`/tmp/w494`), never on the PR
  branch itself.

---

## 1. Pinned head and diff

| Item | Value |
|---|---|
| PR | [#601](https://github.com/mastercoin-MSC/mastercoin-core/pull/601), draft, OPEN — "fix(shielded): rotation binding reorg rollback, pre-confirmation payout and off-curve holder checks (follow-up to #494)" |
| Branch | `muse/20261219-1919-494-rotation-binding-fixes` |
| Pinned head (exact) | `b21d5a60b3de1ae0d122978acf4616129aa4e3b3` |
| Merge base with `origin/main` | `084df34991e1…` (= current `origin/main` head; PR is based on the fetched main tip, no drift) |
| Commits in PR | 1 (`b21d5a60b3`, DCO `Signed-off-by` present) |
| Diff (base → head) | 3 files, +950 / −10: `rust/crates/mastercoin-shielded/src/force_exit.rs` (+443), `rust/crates/mastercoin-shielded/tests/rotation_494_fixes.rs` (new, 500 lines), `rust/crates/mastercoin-shielded/tests/rotation_binding.rs` (+17/−… call-site updates) |
| Activation constant | `FORCE_EXIT_ACTIVATION_BLOCK: i32 = i32::MAX` — unchanged (verified in the head source and by the PR's own assertion) |
| Dependency changes | None. No `Cargo.toml`/`Cargo.lock` in the diff; no outside crates added |

The single commit addresses the three second-lineage findings against the
original #494 rotation binding:

- **494-F1 (reorg):** `BindingRegistry` journals the inverse of every
  `bind`/`rotate`; `rollback_to(journal_checkpoint())` restores leaves,
  both indexes, retained bindings, and superseded history.
  `ExitLedger::rollback_to` un-spends with the same discipline. A strict,
  count-capped `MCBR` persistence codec (`BindingRegistry::encode`/`decode`)
  carries the journal across restart.
- **494-F2 (pre-confirmation):** `BindingRegistry::rotate` and
  `plan_note_rotation` take the L1 rotation's confirmation depth and
  refuse `RotationNotFinal` below `ROTATION_CONFIRMATIONS` (= 6) before
  any binding moves and before any preimage-bearing exit package is minted.
- **494-F3 (off-curve burn):** `validate_quorum` rejects any holder or
  operator key that is not a valid on-curve compressed secp256k1 point
  (`InvalidPubkey`), on every construction path (`VaultDescriptor::new`,
  `rebind`/`new_holder`); `synthetic_pubkey` now derives `scalar * G`
  points instead of raw `0x02 || SHA256(label)` bytes.

## 2. Tests run by this verify job (at pinned head `b21d5a60b3`)

Command (disposable worktree `/tmp/w494`, this Mac):

```
cargo test -p mastercoin-shielded --test rotation_494_fixes --test rotation_binding
```

Observed result — **16 passed, 0 failed:**

```
running 10 tests
test f1_exit_ledger_rollback_unspends_a_reorged_out_exit ... ok
test f1_persistence_codec_fails_closed_on_corrupt_or_hostile_bytes ... ok
test f3_off_curve_keys_fail_validation_and_synthetic_keys_are_on_curve ... ok
test f2_rotation_at_exact_finality_boundary_succeeds ... ok
test f1_reorg_rollback_of_a_rotation_restores_the_old_live_binding ... ok
test f1_persistence_codec_round_trips_and_rollback_survives_restart ... ok
test f1_rollback_of_binds_and_double_rotation_unwinds_in_reverse ... ok
test f2_pre_confirmation_rotation_is_refused_and_moves_nothing ... ok
test f3_rotation_to_off_curve_new_holder_is_refused_and_moves_nothing ... ok
test f3_vault_construction_refuses_off_curve_holder_or_operator ... ok
test result: ok. 10 passed; 0 failed

running 6 tests
test rotate_a_spent_note_is_refused_and_moves_nothing ... ok
test exit_against_old_vault_refused_after_rotation_new_vault_works ... ok
test rotate_without_the_old_holders_authority_is_refused ... ok
test rotation_moves_the_one_live_binding_and_mints_a_fresh_exit ... ok
test rotate_to_a_vault_the_holder_does_not_control_is_refused ... ok
test rotate_twice_in_sequence_only_the_latest_binding_is_live ... ok
test result: ok. 6 passed; 0 failed
```

`cargo check -p mastercoin-shielded --bins` also passes at the head
(warnings only, pre-existing).

### 2.1 Canonical variant, run independently (494)

In addition to the PR's own tests, this job wrote and ran a throwaway
probe (kept outside the repo, in `/tmp`; not part of the PR and not
committed anywhere): a rotation that rebinds a note to a vault that does
**not** name the stated recipient. The attacker vault names `holder-C`,
is in every other respect exactly one verified rebind step from the old
vault (same operators, denomination, funding height, ladder decremented),
and the caller states `holder-B` as the intended recipient.

```
cargo test -p mastercoin-shielded --test verify2060_canonical_494
test canonical_rotation_to_vault_not_naming_recipient_is_refused ... ok
```

Observed: `BindingRegistry::rotate` and `verify_rotation_outputs` both
refuse with `ScriptMismatch`; registry root, journal length, live binding,
and superseded history are unchanged, and the attacker vault stays
unbound. The control case (same rotation to a vault naming `holder-B`)
succeeds and moves the binding. This matches the PR's own pre-existing
`rotate_to_a_vault_the_holder_does_not_control_is_refused` test, which
also passes above.

### 2.2 Mutation check (494-F3)

In the disposable worktree, the `InvalidPubkey` check was deleted from
`validate_quorum` and the F3 tests were re-run:

```
test result: FAILED. 1 passed; 2 failed
    f3_rotation_to_off_curve_new_holder_is_refused_and_moves_nothing
    f3_vault_construction_refuses_off_curve_holder_or_operator
```

The guard is load-bearing. The mutation was reverted immediately and the
worktree discarded; the PR branch was never touched.

## 3. Security checklist (hard rules, 16 Dec 2026) — PR #601

| # | Item | Result | Reason / evidence |
|---|---|---|---|
| A | Adversarial attack tests, each showing a concrete attack refused | PASS | `rotation_494_fixes.rs`: pre-confirmation solo-spend window (F2), reorg stranding/double-spend (F1), off-curve burn (F3), hostile codec bytes, double-import after rollback. All 10 pass at head (§2), plus this job's independent canonical probe (§2.1). |
| B1 | Balances belong to addresses; absolute CLTV | PASS | Rotation preserves the note→vault binding identity; `verify_rotation_outputs` requires `cltv_height = old − CLTV_DECREMENT_STEP` exactly, so a rotation cannot extend or reset the exit timelock. |
| B2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only | N/A | This PR changes no output form and builds no Omni class-B output. Vault outer-form handling (`form.ensure_usable()`) is pre-existing and untouched in behaviour. |
| B3 | Reorgs roll back with the journal | PASS | This is 494-F1 itself: journaled inverses for `bind`/`rotate` and for ledger spent-marks, checkpoint/rollback tested including double rotation unwinding in reverse and rollback across a codec restart (§2). |
| B4 | No replay of deposits/bundles/leaves | PASS | Rollback frees a note/vault for exactly one re-bind on the surviving fork; codec `decode` refuses duplicate notes/vaults smuggled through the store (`DoubleClaim` case in `f1_persistence_codec_fails_closed_on_corrupt_or_hostile_bytes`). |
| B5 | Nullifiers bound to the note | PASS | Rotation refuses spent notes under either spent key (`is_note_spent`, old-pair and new-pair nullifiers) before moving anything; after rollback, an exit against the reorged-out vault is refused and the restored old-vault exit imports exactly once, then `DoubleClaim`. |
| B6 | Anchors against real roots | PASS | Rollback restores the exact pre-rotation Merkle root (`root()` equality asserted in F1 tests, including rollback to empty). |
| B7 | Network bound | PASS | `network_tag` is committed in every binding leaf and persisted in the codec; a decoded registry keeps its tag (`network_tag()` asserted in the round-trip test). |
| B8 | Untrusted counts capped before allocating | PASS | `decode` caps `binding_count` by `MAX_BINDING_COUNT` and by remaining bytes, and superseded/journal counts by remaining bytes, before any allocation sized by them; a `u32::MAX` count yields `CountTooLarge` (tested). |
| B9 | Reserve before broadcast | N/A | The PR builds and broadcasts nothing. Its F2 gate is the binding-side analogue: no binding moves and no exit package is minted before the rotation is final on L1. |
| B10 | Bounds at 0, `i64::MAX`, `0xffff` | PASS | Confirmation boundary exercised at 0, 1, `ROTATION_CONFIRMATIONS − 1` (refused) and exactly `ROTATION_CONFIRMATIONS` (succeeds). No amount arithmetic is changed by this PR; denomination equality across rotation is enforced. |
| B11 | Exact script push encodings | N/A | No script encoding changes. The F3-adjacent change (`synthetic_pubkey` deriving on-curve points) is key generation for tests/harnesses, validated by `is_valid_compressed_pubkey` assertions. |
| B12 | Mutation check | PASS | Verified by this job (§2.2): deleting the on-curve check in `validate_quorum` fails 2 of the 3 F3 tests. |
| C | No audit claims in PR descriptions or docs | PASS | The head commit message and module docs describe fixes and tests only; no audit claim was found in the diff. (This pack likewise claims no audit.) |
| — | Quarantine / activation | PASS | `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` unchanged; no EVM/Arbitrum, QSB-mainnet, #38/#294/#306-covenant content in the diff; no new crates. |

## 4. Remaining defects and observations (494)

No defect was found in the reviewed scope. Two observations are recorded
for the QA verdict, neither reproduced as a failure:

1. **Rollback is journal-trusting after decode.** `decode` validates
   journal indexes against the leaf count and finishes with `audit()`,
   but it does not fully cross-validate each journaled `Rotate` inverse
   against the superseded history it must invert. `rollback_to` checks
   each entry against live state before applying it, yet entries are
   undone in order, so a corrupted journal that passes `decode` could in
   principle undo an early entry and then fail on a later one, leaving a
   partially rolled-back registry that reports `BindingMismatch`. This is
   reachable only from a corrupted persisted store (the codec otherwise
   fails closed), and no test in the PR exercises a mid-rollback failure.
2. **Breaking registry API, no production caller yet in this diff.**
   `rotate`/`plan_note_rotation` gained a mandatory
   `rotation_confirmations` parameter. This job confirmed there are no
   in-repo callers outside `force_exit` tests, so the crate and its bins
   compile clean; the production sync layer that must supply confirmation
   depth and take per-block journal checkpoints is not part of this PR.
   The F1/F2 protection is therefore proven at the registry layer, and
   end-to-end reorg behaviour will depend on that future wiring driving
   `journal_checkpoint`/`rollback_to` per block.

## 5. Not run / not tested (494)

- Full test suite: **NOT TESTED** on this Mac (lane rule: targeted tests
  only; GitHub Actions on draft PR #601 is the tester of record for the
  full suite).
- Regtest/omnicored end-to-end: not applicable to this PR's diff and
  **NOT TESTED** here.
- The public-signet node and `~/AI/mastercoin-replay` were not touched.
