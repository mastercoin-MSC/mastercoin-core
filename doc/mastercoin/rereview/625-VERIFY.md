# PR #625 Verify Pack — #306 Canonical Spent-Registry Slice 3 (L1 Exit-Path Wiring)

Verdict-ready evidence for Muse QA. This pack reports what was run and
observed; it makes no QA-pass claim and no audit claim. Docs only: this
branch changes no PR code.

## Pins (re-pinned live, 2026-12-19)

| Item | Value |
|---|---|
| PR | [#625](https://github.com/mastercoin-MSC/mastercoin-core/pull/625), draft, OPEN, base `main` |
| PR head branch | `origin/muse/2155-306-spent-registry-slice3` |
| PR head commit | `3cf369706cfab700bfa49356dad49ab0e7b26eb0` (matches filing-time head) |
| Stack | `d556ab2400` slice 1 + `2570aec96e` slice 2 ([#620](https://github.com/mastercoin-MSC/mastercoin-core/pull/620) head) + `3cf369706c` slice 3, all on this branch, none on `origin/main` |
| Verify base | `origin/main` at `084df34991e1f84fb86fc325f4e3667ef629813e` |
| Verify branch | `muse/20261219-2230-mcb-verify-625-verify-625` (this doc only) |
| Diff vs `main` | 11 files, +1624/−62 (slices 1+2+3 combined; merge order: #620 first, then this) |
| Slice-3 increment vs #620 head | 5 files, +674/−18: `exit_l1.rs`, `force_exit.rs`, `pool_server.rs`, `tests/canonical_spent_registry.rs`, `tests/exit_l1.rs` |
| Toolchain here | `cargo 1.100.1` / `rustc 1.100.1` via `~/.cargo/bin` (not on default PATH) |

Stacking warning: the diff against `main` contains slices 1, 2 and 3.
None is merged to `main`, so QA must review/merge #620 first or review
the combined diff as one unit. No `src/` (C++) or consensus change;
no new crates; `FORCE_EXIT_ACTIVATION_BLOCK` untouched (still parked
at `i32::MAX`, `force_exit.rs:130`).

## Headline defect

**D1 (blocker, same break as #620): PR head as pinned does NOT BUILD.**
Yes — the same stale `.nullifiers` field access found by the #630
verify pack on #620's head is present, unchanged, in #625's head. It
was carried forward when slice 3 stacked on the #620 tip:

```text
error[E0615]: attempted to take value of method `nullifiers` on type
`std::sync::MutexGuard<'_, ShieldedPoolState>`
    --> crates/mastercoin-shielded/src/pool_server.rs:1682:14
```

Reproduced locally in this job with
`cargo check --manifest-path rust/Cargo.toml -p mastercoin-shielded`
on a detached checkout of `3cf369706c`. The site is the read-only
`GET /v2/notes` handler (`st.nullifiers.iter()`, lines 1681–1684 at
head); it is not spend-authorizing, but it breaks compilation of the
whole crate, so **as pinned: NOT BUILT / NOT TESTED**. Corroboration:
PR checks on the same head are red (`Workspace` macOS/Ubuntu/Windows
and `shielded-tests` all FAILURE; `build-and-test-qt` and poc-rs pass
because they do not compile this crate path the same way — CI log text
was not retrieved in this run; the local E0615 reproduction is the
identified cause). The author's commit message already states NOT
BUILT / NOT TESTED locally. Fix is the one-token `nullifiers` →
`nullifiers()` change on the PR branch; the parallel fix job
(20261219-2225) targets #620's branch — QA should confirm the fix also
lands on, or is inherited by, this branch before merge, since #625
stacks on the broken tip.

All test results below were obtained with that single-token change
applied as a throwaway local harness fix in a detached worktree
(`/tmp/wt625-pinned`) and never committed or pushed to the PR branch
(`git diff` on the worktree shows exactly that one line). They show
what the PR will do once D1 is fixed; they are not results for the
pinned head.

## What slice 3 adds (code-level summary)

- `exit_l1.rs`: `verify_scanned_exit` extracted unchanged from
  `import_scanned_exit`; new `import_scanned_exit_canonical` (same
  best-chain verification, then
  `ShieldedPoolState::import_confirmed_l1_exit` at
  `scanned.block_height`, refusals mapped to new
  `ExitL1Error::CanonicalRegistry`) and
  `rollback_reorged_scanned_exit` (`Ok(false)` no-op while
  `scanned.block_hash` is still best-chain at its height; otherwise
  pool rollback). Ledger-only `import_scanned_exit` kept and now
  documented as NOT blocking in-pool spends.
- `force_exit.rs`: `ExitLedger::verify_confirmed_exit` split into
  shared `verify_exit_evidence` (registry-sourced bound pair,
  derived pair-nullifier, exact `EXIT_MARKER ‖ nullifier` OP_RETURN;
  spent-state deliberately left to each caller) plus new
  `verify_rollback_exit`, `rollback_confirmed_exit` and private
  `unmark_spent`. `verify_confirmed_exit` behavior unchanged.
- `pool_server.rs`: `SpentRegistry::check_l1_exit_rollback` +
  `rollback_l1_exit_spent` (pair-nullifier, commitment and live link
  token un-spent in one mutation; lineage returns to `Unspent`; raw
  spent key images never touched);
  `ShieldedPoolState::rollback_confirmed_l1_exit` (verify, pre-check,
  WAL-append `WAL_REC_L1_EXIT_ROLLBACK` 0x09, then un-mark ledger and
  registry together); `replay_from_wal` arm for 0x09 with exact
  66-byte length validation.
- `shielded_v3.rs` (inherited from slice 1): comment-only #306 fence
  on `derive_nullifier_v3`; no behavior change in slice 3.

## Targeted tests run by this job

Command shape:
`cargo test --manifest-path rust/Cargo.toml -p mastercoin-shielded --test <name>`
in the harness-fixed worktree. No full suite was run (targeted-only
rule).

| Suite | Result (with harness fix) | Notes |
|---|---|---|
| `canonical_spent_registry` (9 tests) | **9 passed, 0 failed** (7.02s; re-run 6.53s) | 6 slice-1/2 tests + 3 new slice-3 rollback tests |
| `exit_l1` (14 tests) | **14 passed, 0 failed** (12.94s; re-run 12.07s) | 12 pre-existing + 2 new slice-3 canonical tests |
| `check_shielded_mirror.py` (on PR head) | `OK: 12 mirrored shielded modules in byte-for-byte parity` | Matches author claim; no mirrored module touched |
| Pinned head (no harness fix) | **NOT BUILT** — E0615 at `pool_server.rs:1682` | See D1 |

## Canonical attack (required check)

The same note attempted as an L1 exit AND an in-pool spend, both
orders, second attempt refused — verified at both the pool-state
entry point (inherited slice-1/2 tests, still passing) and the new
scanned L1 entry point (slice 3):

| Test | Attack | Observed |
|---|---|---|
| `l1_exited_note_must_not_spend_in_pool` | exit → submit + queue spend | refused `already spent`; second exit import also refused |
| `pool_spent_note_must_not_exit_on_l1` | pool spend → exit import | refused `already spent`; exit ledger unwritten |
| `l1_exit_survives_wal_replay_then_pool_spend_refused` | exit → `replay_from_wal` → spend | refused; replayed `state_root` identical; `torn == 0` |
| `pool_spend_survives_wal_replay_then_l1_exit_refused` | spend → replay → exit vs fresh ledger | refused by pool registry alone; fresh ledger unwritten |
| `queued_pool_spend_blocks_l1_exit_import` | queue spend → exit import → flush | refused `already queued`; post-flush exit refused `already spent` |
| `canonical_import_writes_pool_registry_and_reorg_rollback_unwrites_it` | scanned canonical import → double import | second import refused `CanonicalRegistry(..)`; registry + ledger both written by first |
| `canonical_import_refused_when_note_already_pool_spent` | pool spend (`mark_pool_spent`) → scanned canonical import | refused `CanonicalRegistry(..)`; ledger unwritten; pair-nullifier unspent |

Fixture soundness carries over from the #630 pack: the transfer key
image is asserted equal to the registered Triptych nullifier, and the
L1 evidence nullifier is `derive_nullifier(commitment, vault)` from
the registry-sourced binding — the tests name the same note on both
paths; they do not stub the refusal.

## Exit-side reorg/rollback (required check, new in slice 3)

| Test | Scenario | Observed |
|---|---|---|
| `l1_exit_reorg_rollback_then_pool_spend_succeeds` | exit → rollback → pool spend; then re-exit AND second rollback | rollback un-spends ledger + registry, lineage back to `Unspent`; pool spend succeeds once; re-exit refused `already spent`; second rollback refused `rollback refused` (pool spend cannot be resurrected); spend replay refused. Negatives first: never-exited rollback refused, `None` evidence is `Ok(false)` no-op, wrong-pair-nullifier rollback refused `BindingMismatch` — none mutates (`state_root` unchanged) |
| `l1_exit_reorg_rollback_then_re_exit_succeeds` | exit → rollback → same exit re-imports at `EXIT_HEIGHT + 3` | re-exit succeeds, lineage `Spent{L1Exit, height: EXIT_HEIGHT+3}`; pool spend refused `already spent`, `state_root` unchanged |
| `l1_exit_rollback_survives_wal_replay` | exit → rollback → `replay_from_wal` → pool spend | `torn == 0`; replayed `state_root` equals pre-restart root; lineage `Unspent`; pair-nullifier unspent; note spends in-pool on restarted pool |
| `canonical_import_writes_pool_registry_and_reorg_rollback_unwrites_it` (rollback half) | canonical import → rollback while best-chain → reorg → rollback | while best-chain: `Ok(false)`, nothing touched; after `reorg_replace`, orphaned scan refuses `ReorgedOut`, rollback returns `Ok(true)` and un-writes BOTH sides; second rollback refused `CanonicalRegistry(..)` |
| `canonical_import_refused_when_note_already_pool_spent` (rollback half) | pool spend → (no exit imported) → reorg → rollback attempt | refused `CanonicalRegistry(..)`; lineage stays `Spent{PoolSpend}` — exit-side rollback never resurrects a pool spend |

Code-level properties behind these results, read at head:

- Eligibility is narrow: pair-nullifiers are written ONLY by
  `mark_l1_exit_spent`, so `check_l1_exit_rollback` requires a present
  pair, and a `Spent{PoolSpend}` lineage (or `Unspent` lineage with a
  pair) is refused. `rollback_l1_exit_spent` removes pair, commitment
  and the lineage's live link token in one mutation and never touches
  raw spent key images.
- Ordering is verify → pre-check → WAL-append → mutate in
  `rollback_confirmed_l1_exit`, mirroring import: a refusal anywhere
  mutates neither side and appends nothing. The ledger removal
  (`unmark_spent`) is idempotent by design, so a post-restart ledger
  that lacks the mark does not block the registry rollback.
- `exit_l1::rollback_reorged_scanned_exit` gates on the real chain:
  it compares `scanned.block_hash` against
  `block_hash_at_height(scanned.block_height)` and no-ops while they
  match (confirmation depth is irrelevant to rollback).
- Residual scope (author-stated, confirmed absent here): bulk
  `unwind_to_height` with confirm depths is still deferred — slice 3
  rolls back one verified exit at a time as the scanner reports it;
  production wiring (daemon/HTTP routes calling
  `import_scanned_exit_canonical`, peg-in bind) is not in this PR;
  activation remains parked.

## Mutation checks (checklist item 12, run by this job)

Each mutation was applied locally on top of the harness fix in the
detached worktree, tests run, then the file restored
(`git diff` afterwards shows only the harness fix):

| Mutation | Expected failure | Observed |
|---|---|---|
| Neutralize `check_l1_exit_rollback` (early `Ok(())`) | rollback tests fail | **FAILED as expected**: `l1_exit_reorg_rollback_then_pool_spend_succeeds` (never-exited rollback accepted), plus both `exit_l1` canonical tests — 3 failures total |
| No-op the `WAL_REC_L1_EXIT_ROLLBACK` replay arm in `replay_from_wal` | `l1_exit_rollback_survives_wal_replay` fails | **FAILED as expected** at the replayed `state_root` equality assertion |
| Delete ONLY the pair-present gate in `check_l1_exit_rollback` (test header's claim) | header says a test fails | **Did NOT fail**: all 9 + 14 tests still pass (see F2) |

**F2 (coverage gap, not a blocker):** the canonical test header
claims deleting the pair-present gate "lets a rollback resurrect a
pool-spent note (the slice-3 rollback test fails)". That does not
reproduce: in every tested scenario the lineage-state branches
(`PoolSpend` / `Unspent` refusals) still refuse, so the pair gate is
redundant on tested paths. The gate is load-bearing only where no
lineage exists — `mark_l1_exit_spent` records pair + commitment even
for a note with no registered lineage, and `rollback_l1_exit_spent`
then has no lineage branch to refuse it — but no test imports an exit
for an unregistered-lineage note and rolls it back. Recommendation
for QA: ask for that one test (exit imported without
`register_bound_note`, then rollback, asserting pair/commitment
un-spent and a forged-pair rollback refused), or correct the header
claim. The eligibility check as a whole IS covered (first mutation
row), so item 12 still passes overall.

## Security checklist (per-item, this PR)

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses not coins; absolute CLTV not CSV | N/A | Slice touches no L1 vault script or balance ownership; the `force_exit` CLTV ladder (absolute `funding_height + delay` constants at `force_exit.rs:133-135`) is pre-existing and unchanged |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only; reject Exodus/lock/empty | N/A | No Omni/L1 parsing in diff (Rust shielded crates only, no `src/` change) |
| 3 | Reorg/rollback of every credit | PASS (scoped) | New in slice 3: per-exit rollback un-writes ledger + canonical registry together, WAL-recorded, replay-safe, and pool spends can never be resurrected by it (tests above). Scope limit: bulk `unwind_to_height` and deposit-side rescan remain deferred (Jobs 2/6); activation parked, not wired in production |
| 4 | Replay of deposits/bundles/leaves | PASS | Double canonical import refused (`CanonicalRegistry` + registry pre-check); WAL replay rebuilds identical `state_root` including rollback records; rolled-back exit does not resurrect on restart. L1 deposit rescan remains Job 6, out of slice |
| 5 | Nullifiers/seeds bound to the note | PASS | Rollback re-verifies evidence exactly as import (registry-sourced bound pair, `derive_nullifier(commitment, vault)`, exact OP_RETURN) via shared `verify_exit_evidence`; wrong-pair-nullifier rollback refused `BindingMismatch` in-test; link token remains `H("Mastercoin:306:KeyImageLink:v1" ‖ key_image)` |
| 6 | Anchors checked against real roots | N/A | No anchor concept changes; scanned import/rollback compare against the live best chain (`block_hash_at_height` vs scanned hash, tip height) through `ConfirmedChainView`, and epoch WAL replay's checkpoint `state_root` verification is pre-existing |
| 7 | Network bound and compared | N/A | No network/chain selection in diff; `pool_id` binding in proof verification and state root unchanged |
| 8 | Untrusted counts capped before allocating | PASS | New rollback WAL record is fixed-size (66 bytes, exact-length checked before slicing on replay); WAL frame cap (16 MiB) and epoch `with_capacity(tx_count.min(1024))` bounds are inherited unchanged; no untrusted count drives a new allocation |
| 9 | Crash consistency — reserve before broadcast | PASS | Rollback path is pre-check → `append_wal_record` (`sync_all`) → mutate both sides, same order as import; replay applies exit and rollback records in order, so a crash mid-rollback replays to exactly the recorded fact. No broadcast path in slice |
| 10 | Bounds at 0xffff / i64::MAX / zero | PASS | No new amounts or counters; WAL encode keeps `u32::try_from`/`u16::try_from` conversions; heights are `u32` carried verbatim; zero-confirmation import still refused (`InvalidMinConfirmations`, pre-existing). No i64 amounts introduced |
| 11 | Exact script push encodings; OP_FALSE empty push; pinned preimage sizes | N/A | No Bitcoin script construction in diff; exit verification compares the exact expected `EXIT_MARKER ‖ nullifier` OP_RETURN payload (pre-existing, now shared by import and rollback) |
| 12 | Mutation check — deleting a critical increment fails a test | PASS (with F2) | Neutralizing `check_l1_exit_rollback` fails 3 tests and no-oping the rollback replay arm fails the restart test (table above). Caveat F2: the header's pair-gate-only claim does not reproduce; that gate's unique path (unregistered lineage) has no test |

## What was not verified

- Pinned head does not compile (D1), so nothing above is a result on
  the pinned head itself; re-run `canonical_spent_registry` and
  `exit_l1` after the D1 fix lands on the PR branch (and confirm the
  parallel #620 fix propagates through the stack).
- Production wiring is absent by design (commit message and code
  agree): no daemon/HTTP route calls `import_scanned_exit_canonical`
  or `rollback_reorged_scanned_exit` yet, and no live regtest e2e of
  the canonical scanned path was run here — the `exit_l1` tests use
  an in-test chain view, not a real node.
- HTTP-listener e2e suites were not run in this sandbox (the #630
  pack showed `bind 127.0.0.1:0` EPERM failures identical on
  unmodified `main`); slice 3 adds no HTTP surface, so nothing new is
  left untested on that axis beyond the inherited D1 handler.
- Bulk reorg handling (`unwind_to_height`), DB-1 lineage
  Reserved/confirm/abort states, rotation signature authority and
  binding-endpoint auth remain deferred per the commit message and
  were only confirmed absent, not tested.

...[truncated 9437 chars]