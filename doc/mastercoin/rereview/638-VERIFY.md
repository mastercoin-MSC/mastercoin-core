# Verify pack — PR #638 (verify of PR #625, #306 spent-registry slice 3)

- **QA verdict:** owned by Muse QA — **not declared here.** Evidence only; nothing posted on GitHub.
- **Lane:** Muse job `20261219-2262-mcb-verify-637-638`, docs only, branch `muse/20261219-2262-mcb-verify-637-638-verify-637-638`. No PR code changed; harness fix and mutations below were worktree-only.
- **Subject:** PR #638 `docs(rereview): verify pack for PR #625` (head `ba561e35698a49f45819d054784172033414d739`, +229 `doc/mastercoin/rereview/625-VERIFY.md`), verifying PR #625 head `3cf369706cfab700bfa49356dad49ab0e7b26eb0` (branch `muse/2155-306-spent-registry-slice3`, stacked on PR #620 head `2570aec96e`). All heads re-pinned here from fresh `origin/pr/<n>` fetches; `gh pr view headRefOid` agrees with each.
- **Method:** attempted the #625 build exactly as pinned, re-ran the targeted suites under #638's one-token harness fix, re-ran finding F2's mutation exactly as described, spot-checked `file:line` citations, and walked the 12-item checklist. Toolchain: `cargo 1.100.1` / `rustc 1.100.1`. No audit or red-team result is claimed.

## 1. Headline defect D1 — REPRODUCES (as pinned: NOT BUILT)

On a detached checkout of `3cf369706c` with no changes:

```text
$ cargo check --manifest-path rust/Cargo.toml -p mastercoin-shielded
error[E0615]: attempted to take value of method `nullifiers` on type
`std::sync::MutexGuard<'_, ShieldedPoolState>`
    --> crates/mastercoin-shielded/src/pool_server.rs:1682:14
```

`pool_server.rs:1681-1684` reads `st.nullifiers.iter()` in the read-only `GET /v2/notes` handler while `ShieldedPoolState::nullifiers()` is a method (`pool_server.rs:668`). The site is not spend-authorizing, but it breaks compilation of the whole crate: **PR #625 as pinned is NOT BUILT / NOT TESTED**, exactly as #638 reports. The one-token fix is `.nullifiers` → `.nullifiers()`.

## 2. Tests under the harness fix — REPRODUCE

With only that one-token change in the detached worktree (`git diff` = 1 line):

| Suite | #638 result | This job |
|---|---|---|
| `canonical_spent_registry` | 9 passed, 0 failed | **9 passed, 0 failed** |
| `exit_l1` | 14 passed, 0 failed | **14 passed, 0 failed** |
| Pinned head, no fix | NOT BUILT (E0615 :1682) | NOT BUILT (same error, §1) |

The canonical-attack tests #638 names (`l1_exited_note_must_not_spend_in_pool`, `pool_spent_note_must_not_exit_on_l1`, both WAL-replay variants, `queued_pool_spend_blocks_l1_exit_import`, both slice-3 `canonical_import_*` tests in `exit_l1`) are present and pass. `check_shielded_mirror.py` was not re-run here; that one #638 claim is carried as its evidence, not re-verified.

## 3. Finding F2 (pair-present gate mutation) — REPRODUCES

#638 claims the `canonical_spent_registry.rs` header statement — deleting `check_l1_exit_rollback`'s pair-present gate "lets a rollback resurrect a pool-spent note (the slice-3 rollback test fails)" — does **not** hold. Re-ran exactly that mutation here (removed only the `spent_pair_nullifiers.contains(pair_nullifier)` early-return at `pool_server.rs:495-502`, on top of the harness fix):

```text
running 9 tests  -> test result: ok. 9 passed; 0 failed
running 14 tests -> test result: ok. 14 passed; 0 failed
```

**F2 holds:** no test fails. The lineage-state branches (`Spent{PoolSpend}` / `Unspent` refusals in `check_l1_exit_rollback`) still refuse on every tested path, so the pair gate is redundant on tested paths and load-bearing only for the untested unregistered-lineage path #638 identifies (`mark_l1_exit_spent` recording pair + commitment with no lineage). #638's recommendation — add that one test or correct the header — stands. The broader eligibility check is mutation-covered (neutralizing all of `check_l1_exit_rollback` is #638's first mutation row, not re-run here), so checklist item 12 still passes overall with the F2 caveat, as #638 states.

## 4. Security checklist (12 items, PR #625 — as assessed by #638, validated here)

| # | Item | #638 verdict | This job |
|---|---|---|---|
| 1 | Balances to addresses; absolute CLTV not CSV | N/A | Agree — no vault script/balance change; CLTV ladder unchanged |
| 2 | Omni ignores witness; P2PKH/P2SH only | N/A | Agree — Rust shielded crates only, no `src/` change |
| 3 | Reorg/rollback of every credit | PASS (scoped) | Agree — per-exit rollback un-writes ledger + registry together, WAL-recorded; bulk `unwind_to_height` deferred, activation parked |
| 4 | Replay of deposits/bundles/leaves | PASS | Agree — double canonical import refused; WAL replay rebuilds identical `state_root` (tests pass) |
| 5 | Nullifiers/seeds bound to the note | PASS | Agree — rollback re-verifies via shared `verify_exit_evidence`; wrong-pair rollback refused `BindingMismatch` in-test |
| 6 | Anchors checked against real roots | N/A | Agree — no anchor change; scanned paths compare against live best chain via `ConfirmedChainView` |
| 7 | Network bound and compared | N/A | Agree — no network selection in diff |
| 8 | Untrusted counts capped before allocating | PASS | Agree — rollback WAL record fixed 66-byte, exact-length checked on replay; no new untrusted-count allocation |
| 9 | Crash consistency — reserve before broadcast | PASS | Agree — pre-check → WAL `sync_all` append → mutate both sides, mirroring import |
| 10 | Bounds 0xffff / i64::MAX / zero | PASS | Agree — no new amounts/counters; heights `u32` verbatim |
| 11 | Exact push encodings; OP_FALSE; preimage sizes | N/A | Agree — no script construction; exact `EXIT_MARKER ‖ nullifier` OP_RETURN comparison is pre-existing, now shared |
| 12 | Mutation check | PASS (with F2) | Agree with caveat — F2 re-verified in §3; whole-check and WAL-arm mutations are #638's runs, not re-run here |

## 5. Flags and bottom line

- **No #638 headline claim failed to reproduce.** D1 builds exactly as described, both suite counts match, and F2's negative result (pair-gate-only deletion fails nothing) reproduces precisely.
- Carried without re-verification: #638's `check_shielded_mirror.py` parity line, its CI-red corroboration, and its first two mutation rows (whole-check neutralization, WAL-arm no-op). None is load-bearing for D1 or F2.
- Stacking caveat confirmed: #625's branch carries slices 1+2 (PR #620's `2570aec96e`) plus slice 3; the D1 fix must land on or be inherited by this branch — a fix on #620's branch alone does not repair this head until the stack is rebased/restacked.
- **Bottom line for Muse QA (not a verdict):** #638 is reliable evidence. PR #625 as pinned does not build (D1, blocker); once the one-token fix lands, the targeted evidence #638 reports (9/9 + 14/14, canonical attack both orders, exit-side reorg/rollback) is what this job reproduced, subject to the F2 coverage gap: the pair-present gate's unique unregistered-lineage path has no test.
