# Verify pack — PR #637 (verify of PR #628 re-reviews of #520, #519, #508)

- **QA verdict:** owned by Muse QA — **not declared here.** Evidence only; nothing posted on GitHub.
- **Lane:** Muse job `20261219-2262-mcb-verify-637-638`, docs only, branch `muse/20261219-2262-mcb-verify-637-638-verify-637-638`. No code changed.
- **Subject:** PR #637 `docs(evidence): verify pack for PR #628` (head `eccf1244d62d11c8c2d034bcbd10a81114cceef9`, +312 `doc/mastercoin/rereview/628-VERIFY.md`), verifying PR #628 (head `d9d720fef0ec3530e0b304ff1c623ce5a5577227`).
- **Method:** re-pinned every head from fresh `origin/pr/<n>` fetches and `gh pr view headRefOid` (all agree), read #637 and #628 in full, reproduced the lineage check with `git branch --contains`, spot-checked `file:line` citations on the actual heads, re-ran targeted tests, and walked the 12-item checklist. No audit or red-team result is claimed; tests that exist are named.

## 1. Headline claim — REPRODUCES

#637 alleges #628 reviewed the wrong lineage for #519/#520. Confirmed independently:

| PR | Actual head (re-pinned here) | Head #628 pinned | Verdict |
|---|---|---|---|
| #508 | `a6cf51b37e251fef7625559e10529d9bb5f42282` | `a6cf51b37e…` | Match |
| #519 | `2a5d828085c78fb65b82f7b02f754b3d9d114290` (`muse/20261219-1144-482-wots-leaf-reuse`) | `a46c96ddc6766e1cc0f9fde8e0abe78decba0d90` on `feat/482-settlement-wots-leaf-reuse-guard` | **Mismatch** |
| #520 | `54a730c67a9281d04f45b4d2aefb787a1f94947e` (`muse/20261219-1143-483-deposit-binding`) | `40b49bb854279ae057228c20cd41ea8f6f0be450` stacked on `a46c96ddc6` | **Mismatch** |

`git branch --contains a46c96ddc6` / `40b49bb854` shows only `feat/482-settlement-wots-leaf-reuse-guard`, `muse/20261219-1852-483-deposit-value-binding`, `muse/20261219-1922-519-520-reorg-feebump-strand-fix` and `origin/pr/591` (head `be131e96bd`, whose history is `084df34991 → a46c96ddc6 → 40b49bb854 → be131e96bd`). Neither commit is on PR #519/#520. Actual-head diffs vs merge-base `e2d2bf6f91`: #519 +400/−33, #520 +338/−50 — not #628's +267/−18 and stacked +736/−28. #637's central finding holds in full.

## 2. Spot-checks at file:line on the actual heads

| #637 claim | Check here | Result |
|---|---|---|
| #520 has `L1DepositOutputs` caller-supplied map, no persisted `observed_l1_deposits` / `MCS3REG4` | `shielded_v3_settlement.rs:67` `pub type L1DepositOutputs = BTreeMap<…>`; grep finds no `observed_l1_deposits`/`observe_l1_deposit` anywhere in the head; magic is `MCS3REG2` at `:70` | Holds |
| #520 exact-equality gate `funds_exactly` at `:213-215` | `check_bundle_against_registry` at `:188`, refusal `!output.funds_exactly(...)` at `:213` | Holds |
| #519 uses `leaf_tombstones`, magic `MCS3REG3` (with `MCS3REG2` still readable), not `orphaned_leaf_sighashes` | `leaf_tombstones: BTreeMap<([u8;32],u32),[u8;32]>` at `:111`, insert at `:295`, magics `MCS3REG2`/`MCS3REG3` at `:70-71`; no `orphaned_leaf_sighashes` | Holds |
| #508 `detect_equivocation` authenticates nothing | `force_exit.rs:1228-1240` decodes two payloads, compares pool tag/epoch/root only — no signature/quorum/operator check | Holds (D-508-1 real) |
| #508 `synthetic_secret` pub, activation parked | `force_exit.rs:171` `pub fn synthetic_secret`; `:94` `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` | Holds |

## 3. Tests re-run here (actual heads, disposable worktrees)

Toolchain: `cargo 1.100.1` / `rustc 1.100.1`.

| PR | Command | Result vs #637 |
|---|---|---|
| #520 | `cargo test --release -p mastercoin-wire --test shielded_v3_settlement_adversarial --test shielded_v3_snapshot_allocation` (+ `--lib` filtered) | 8 adversarial, 1 snapshot-allocation, 9 filtered lib — matches #637 (full lib is 53; #637's "9 lib" is the `shielded_v3_settlement` filter, which its command states) |
| #519 | same + `--lib` | 54 lib, 7 adversarial, 1 snapshot-allocation — matches #637 |
| #508 | `cargo test --release -p mastercoin-shielded --test checkpoint_attestation` (+ `--lib force_exit`) | 3 checkpoint-attestation, 8 filtered lib — matches #637 |

All PASS. The three mutations #637 reports were not re-run in this job; #637's mutation outcomes are recorded as its evidence, not re-verified here.

## 4. Security checklist (12 items, per reviewed PR — as assessed by #637, spot-validated here)

### PR #520 (deposit-value binding)
| # | Item | #637 result | This job |
|---|---|---|---|
| 1 | Balances to addresses; absolute CLTV not CSV | N/A | Agree — wire registry only |
| 2 | Omni ignores witness; P2PKH/P2SH only | N/A | Agree — no L1 script construction |
| 3 | Reorg/rollback of every credit | PASS with note | Plausible — `rollback_to` rebuilds `used_l1_deposits`; L1-view refresh is node-side (G-3) |
| 4 | Replay of deposits/bundles/leaves | PASS | Agree — consumed-id refusal cited and tested |
| 5 | Nullifiers/seeds bound to note | PASS | Agree — unchanged checks still gate |
| 6 | Anchors vs real roots | PASS | Agree — anchor check unchanged |
| 7 | Network bound and compared | PASS | Agree — `:192-194` refusal pattern consistent |
| 8 | Untrusted counts capped before allocating | PASS | Agree — count-vs-remaining-bytes check cited |
| 9 | Reserve before broadcast | N/A | Agree — no broadcast path |
| 10 | Bounds 0 / i64::MAX / 0xffff | PASS | Agree — exact equality refuses over-claim |
| 11 | Exact push encodings / OP_FALSE / preimages | N/A | Agree |
| 12 | Mutation fails a test | PASS (run by #637) | Not re-run here; #637 names the failing test |

### PR #519 (WOTS+ leaf tombstones)
| # | Item | #637 result | This job |
|---|---|---|---|
| 1 | Balances/CLTV | N/A | Agree |
| 2 | Witness / P2PKH-P2SH | N/A | Agree |
| 3 | Reorg/rollback of every credit | PASS with note | Agree with history-dependence caveat (G-4) — tombstones survive rollback by design |
| 4 | Replay | PASS | Agree — identical-sighash-only reuse at `:245-250` region |
| 5 | Nullifiers/seeds bound | PASS | Agree |
| 6 | Anchors vs real roots | PASS | Agree |
| 7 | Network bound | PASS | Agree — sighash covers network field |
| 8 | Counts capped | PASS | Agree — 68-byte/entry count check cited |
| 9 | Reserve before broadcast | N/A | Agree |
| 10 | Bounds | PASS | Agree |
| 11 | Push encodings | N/A | Agree |
| 12 | Mutation | PASS (run by #637) | Not re-run here |

### PR #508 (checkpoint attestation)
| # | Item | #637 result | This job |
|---|---|---|---|
| 1 | Balances/CLTV | N/A | Agree — activation parked at `i32::MAX` verified |
| 2 | Witness / P2PKH-P2SH | N/A | Agree |
| 3 | Reorg/rollback | N/A | Agree |
| 4 | Replay | PASS wallet path; FAIL equivocation path | Agree — `detect_equivocation` takes unsigned payloads (verified above) |
| 5 | Nullifiers/seeds | N/A | Agree |
| 6 | Anchors vs real roots | FAIL | Agree — equivocation path authenticates no anchor |
| 7 | Network bound | PASS | Agree — context binds pool/epoch/root |
| 8 | Counts capped | PASS | Agree — one verification per distinct expected pubkey |
| 9 | Reserve before broadcast | N/A | Agree |
| 10 | Bounds | N/A | Agree |
| 11 | Push encodings | N/A | Agree |
| 12 | Mutation | PASS (run by #637) | Not re-run here |

## 5. Flags and bottom line

- **No #637 claim failed to reproduce.** The lineage mismatch, mechanism corrections (ephemeral `L1DepositOutputs` vs persisted `MCS3REG4` registry; `leaf_tombstones` vs `orphaned_leaf_sighashes`), snapshot magics, and D-508-1 all check out at the cited locations.
- One presentational note: #637's #520 "# lib" count (9) is a name-filtered subset of the 53-test lib suite; its stated command includes the filter, so this is accurate as written, but a reader running `--lib` unfiltered will see 53.
- Open items #637 carries (G-5 fee-bump strand across #519×#520, G-6 D-508-1 still unfixed on the PR head, G-3/G-4 needing explicit acceptance) were not re-litigated here; the underlying code facts behind G-6 were verified, and the #591 lineage facts behind G-5 were confirmed.
- **Bottom line for Muse QA (not a verdict):** #637 is reliable evidence. Its correction of #628 stands — #628's #519/#520 packs must not ground a verdict on those PRs; #637 §2–§4 on heads `2a5d828085` / `54a730c67a` should be used instead, and its #508 assessment can be relied on as pinned.
