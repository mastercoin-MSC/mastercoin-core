# PR #634 — Verification Pack (#306 exit-wallet wiring)

Date: 2026-12-19 · Verifier branch: `muse/20261219-2259-mcb-verify-631-634-verify-631-634`
QA verdict: owned by Muse. This pack is evidence only — no audit claim is made.

## Head re-pin

| Item | Value |
|---|---|
| PR | #634 — `feat(shielded): #306 exit-wallet endpoint on the canonical registry` |
| Head (re-fetched `origin/pr/634`) | `a0f11f97ca678cd5b1aa7a12f3ecb4cb985fc817` |
| Stack | slice 1 `d556ab2400` → slice 2 `2570aec96e` → slice 3 `3cf369706c` → tip `a0f11f97ca` |
| Tip diff vs slice 3 | `exit_wallet.rs` (+130/−2: new `submit_force_exit`, `SubmittedForceExit`, `RegistryRefusal`) + `tests/exit_wallet_registry.rs` (358 lines, 5 tests) |

## Build — HEAD DOES NOT BUILD (blocker)

`cargo check -p mastercoin-shielded` at head `a0f11f97ca`: **FAILS**

```
error[E0615]: attempted to take value of method `nullifiers` on type `std::sync::MutexGuard<'_, ShieldedPoolState>`
    --> crates/mastercoin-shielded/src/pool_server.rs:1682:14
```

PR #634 carries the same stale `.nullifiers` field access that PR #631 fixes (there at the shifted line 1682; #631 fixed its copy at line 1535). **#634 needs #631's one-line fix (or a rebase over it) before it can merge or be QA-passed.** All test results below were obtained in a throwaway worktree with only that one-line fix applied locally; no PR branch was modified.

## Targeted tests (with the one-line build fix applied locally only)

- `cargo test -p mastercoin-shielded --test exit_wallet_registry`: **5 passed, 0 failed**
- `cargo test -p mastercoin-shielded --test canonical_spent_registry`: **9 passed, 0 failed**

### Canonical attack — same note as L1 exit and in-pool spend, both orders, through the new wallet path

| Order | Test | Result |
|---|---|---|
| In-pool spend → L1 exit via `submit_force_exit` | `exit_for_in_pool_spent_note_refused` | PASS — second attempt refused (`RegistryRefusal`) |
| L1 exit via `submit_force_exit` → in-pool spend | `l1_exited_note_must_not_spend_in_pool` (+ `exit_for_already_spent_note_refused`) | PASS — second attempt refused |
| Same exit submitted twice | `double_exit_attempt_refused` | PASS — replay refused |
| Foreign evidence replay | `submit_refuses_evidence_for_a_different_exit` | PASS — position/evidence mismatch refused before mutation |

`submit_force_exit` routes exclusively through `ShieldedPoolState::import_confirmed_l1_exit` (canonical `SpentRegistry` pre-check `check_l1_exit_unspent` before any write); it never calls `ExitLedger::import_confirmed_exit` alone.

## Mutation check

Deleting `spent_pair_nullifiers.insert(pair_nullifier)` from `SpentRegistry::mark_l1_exit_spent` in the throwaway worktree: **4 tests fail** (`l1_exited_note_must_not_spend_in_pool`, both reorg-rollback tests, `l1_exit_survives_wal_replay_then_pool_spend_refused`). The insert is load-bearing; worktree restored afterwards.

## Security checklist

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances to addresses, absolute CLTV not CSV | PASS (inherited) | `force_exit.rs` pins absolute CLTV delays (`CLTV_INITIAL_DELAY 26_208`, floor `2_016`); tip adds no CSV path |
| 2 | Mainnet Omni witness outputs ignored | N/A | No Omni parsing touched |
| 3 | Reorg/rollback of every credit | PASS | `l1_exit_reorg_rollback_then_re_exit_succeeds`, `l1_exit_reorg_rollback_then_pool_spend_succeeds`, `l1_exit_rollback_survives_wal_replay` pass |
| 4 | Replay of deposits/bundles/leaves | PASS | `double_exit_attempt_refused`, `submit_refuses_evidence_for_a_different_exit` pass |
| 5 | Nullifiers/seeds bound to the note | PASS | Binding-registry pin in `submit_force_exit` (`bound_vault_for_note`) + evidence (vault, pair-nullifier) match before import |
| 6 | Anchors checked against real roots | N/A (tip) | Tip adds no anchor verification; pool spend path unchanged |
| 7 | Network bound and compared | N/A | No network-parameter code touched |
| 8 | Untrusted counts capped before allocating | N/A (tip) | No untrusted-count allocation added; handler `Vec::with_capacity` derives from internal state |
| 9 | Crash consistency — reserve before broadcast | PASS | WAL-before-write import path; WAL-replay tests pass in both orders |
| 10 | Bounds at 0xffff / i64::MAX / zero | N/A (tip) | No new arithmetic bounds; payout floor enforced via existing `DUST_LIMIT_SATS` audit |
| 11 | Exact script push encodings / pinned preimages | PASS (inherited) | `audit_signed_exit` strict-parses and pins vault, locktime, nullifier, preimage and witness script against the holder position before registry submission |
| 12 | Mutation: deleting a critical increment fails a test | PASS | See Mutation check above (4 failures) |

## Blocking note for QA

Do not QA-pass #634 at head `a0f11f97ca` as-is: it does not compile. Land/rebase #631's fix first, then re-run the two test files above.

## Notes

- Docs-only verification; no code changed on this branch and no PR branch was modified.
- Tests listed exist and were run as shown; no audit or red-team claim is made.
