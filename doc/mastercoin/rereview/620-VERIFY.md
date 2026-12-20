# PR #620 Verify Pack — #306 Canonical Spent-Registry Slice 2

Verdict-ready evidence for Muse QA. This pack reports what was run and
observed; it makes no QA-pass claim and no audit claim. Docs only: no PR
code is changed by this branch.

## Pins (re-pinned live, 2026-12-19)

| Item | Value |
|---|---|
| PR | [#620](https://github.com/mastercoin-MSC/mastercoin-core/pull/620), draft, OPEN, base `main` |
| PR head branch | `origin/muse/2125-306-spent-registry-slice2` |
| PR head commit | `2570aec96e2f4ccc30834b353ad406858145dc7a` (matches filing-time head) |
| Stack parent | `d556ab2400` slice 1, on the same branch, NOT on `origin/main` |
| Verify base | `origin/main` at `084df34991e1f84fb86fc325f4e3667ef629813e` |
| Verify branch | `muse/20261219-2159-verify-620` (this doc only) |
| Diff vs `main` | 9 files, +963/−57 (slices 1+2 combined; merge order: slice 1 first) |
| Toolchain here | `cargo 1.100.1` / `rustc 1.100.1` via `~/.cargo/bin` (not on default PATH) |

Stacking warning: the PR diff against `main` contains slice 1
(`d556ab2400`) plus slice 2 (`2570aec9`). Slice 1 is not merged to `main`,
so QA must review/merge slice 1 first or review the combined diff as one
unit. Files: `pool_server.rs`, `force_exit.rs` (`VerifiedExit` +
`verify_confirmed_exit` only), `shielded_v3.rs` (fence comment only), new
`tests/canonical_spent_registry.rs`, and `nullifiers()` accessor updates
in four existing test files. No `src/` (C++) or consensus change; FORCE_EXIT
activation untouched (still parked).

## Headline defect

**D1 (blocker): PR head as pinned does NOT BUILD.** One stale field access
survived the `nullifiers` field-to-method conversion:

```text
error[E0615]: attempted to take value of method `nullifiers` on type
`std::sync::MutexGuard<'_, ShieldedPoolState>`
    --> crates/mastercoin-shielded/src/pool_server.rs:1535:14
```

The site is the read-only `GET /v2/notes` handler
(`st.nullifiers.iter()`, lines 1534–1538 at head); every other site was
converted. It is not spend-authorizing, but it breaks compilation of the
whole crate, so **as pinned: NOT BUILT / NOT TESTED**. Corroboration: PR
checks on the same head are red (`Workspace` macOS/Ubuntu/Windows and
`shielded-tests` all fail; CI log text was not retrieved in this run, the
local E0615 reproduction is the identified cause). The author's commit
message already states NOT BUILT / NOT TESTED locally on the Lenovo seat;
GitHub Actions cannot pass until D1 is fixed on the PR branch (a one-token
`nullifiers` → `nullifiers()` change; not made here per docs-only rule).

All test results below were obtained with that single-token change applied
as a throwaway local harness fix on a detached checkout and reverted
afterwards (`git status` clean on the PR branch; nothing committed or
pushed to it). They show what the PR will do once D1 is fixed; they are
not results for the pinned head.

## Targeted tests run by this job

Command shape: `cargo test --manifest-path rust/Cargo.toml -p mastercoin-shielded --test <name>`.

| Suite | Result (with harness fix) | Notes |
|---|---|---|
| `canonical_spent_registry` (6 tests) | **6 passed, 0 failed** (5.81s) | The PR's own attack suite; detail below |
| `wal_epoch_atomicity::wal_rejects_malformed_and_tampered_epoch_records` | passed | In-process WAL rejection test |
| `wal` lib tests (`test_wal_append_replay_torn_tail…`, `test_msc1_checkpoint_codec`) | passed | Also pass on unmodified `main` |
| `check_shielded_mirror.py` (run on PR head) | `OK: 12 mirrored shielded modules in byte-for-byte parity` | Matches author claim |
| HTTP-binding e2e tests (pool/wallet, privacy, subaddress live, tor, wal quorum-atomicity, 2 wallet-daemon lib tests) | FAILED in this sandbox | Every failure is `bind 127.0.0.1:0: Operation not permitted (os error 1)`; the same tests fail identically on unmodified `origin/main`, so these are sandbox limits, NOT TESTED here, not PR regressions |

No full suite was run (targeted-only rule).

## Canonical attack (required check)

The same note attempted as an L1 exit AND an in-pool spend, both orders,
including across restart — all refused the second time (with harness fix):

| Test | Attack | Observed |
|---|---|---|
| `l1_exited_note_must_not_spend_in_pool` | exit → submit + queue spend | refused `already spent`; note count, queue length and `state_root` unchanged; second exit import also refused |
| `pool_spent_note_must_not_exit_on_l1` | pool spend → exit import | refused `already spent`; exit ledger unwritten; pair-nullifier unspent |
| `l1_exit_survives_wal_replay_then_pool_spend_refused` | exit → `replay_from_wal` → spend | refused on submit and queue; replayed `state_root` identical to pre-restart; `torn == 0` |
| `pool_spend_survives_wal_replay_then_l1_exit_refused` | spend → replay → exit vs fresh ledger | refused by pool registry alone against a fresh `ExitLedger`/`BindingRegistry`; fresh ledger unwritten |
| `queued_pool_spend_blocks_l1_exit_import` | queue spend → exit import → flush | refused `already queued`; batch still flushes; post-flush exit refused `already spent` |
| `registration_refusals_and_unbound_spend_still_works` | duplicate/token-reuse/retroactive binds; unbound spend | binds refused; ordinary unbound note still spends (plan 2.8 boundary intact) |

Fixture soundness checked in-test: the transfer's key image is asserted
equal to the registered Triptych nullifier (`spend_bytes` assertion), and
the L1 evidence nullifier is `derive_nullifier(commitment, vault)` from
the registry-sourced binding — the test names the same note on both paths,
it does not stub the refusal.

## WAL durability / rollback

Claim verified at code level (`wal.rs`, `pool_server.rs` at head) and by
the restart tests above:

- `append_wal_record` frames `MCWL || len_be || payload || sha256`,
  rejects payloads over `MAX_WAL_RECORD_LEN` (16 MiB) before writing, and
  does one `write_all` + `sync_all`, plus parent-dir `fsync` on first
  creation. There is no unsynced append path among the new records.
- Ordering is record-before-mutate in both new paths:
  `register_bound_note` pre-checks (`check_lineage_registrable`), appends
  `WAL_REC_REGISTER_LINEAGE` (0x07, 66 bytes), then mutates;
  `import_confirmed_l1_exit` verifies evidence, pre-checks
  (`check_l1_exit_unspent`), appends `WAL_REC_L1_EXIT_SPENT` (0x08,
  70 bytes), then writes ledger and registry. A WAL failure or refusal
  therefore mutates neither side. The later `mark_l1_exit_spent` cannot
  newly refuse under `&mut` (no interleaving registry mutation), so the
  WAL-first write has no live-state divergence window beyond a crash,
  after which replay applies exactly the recorded fact.
- `replay_from_wal` uses `recover_wal_truncate`: torn trailing frames are
  tolerated and physically truncated, checksum mismatch and mid-file
  length corruption are hard errors, unknown tags fail closed. Both new
  arms enforce exact lengths (66/70) before slicing. Replay calls the
  registry methods directly (no re-append), and transfer replay re-runs
  `apply_transfer_m2_inner`, so pool-spend lineage marks are rebuilt from
  the same path that created them.
- Queued (unflushed) spends are not WAL-persisted until `flush_epoch`
  writes the epoch record; a restart loses the queue and its reservation
  together, so no spent fact is lost asymmetrically. In-process, the
  reservation is what blocks the exit import (queue-race test).

**Rollback gap (D2):** there is no reorg rollback of an L1-exit credit.
`LineageState::Spent{how: L1Exit, height}` records the confirmation
height, but nothing unwinds it (`unwind_to_height` is explicitly deferred
to slice 3 / Job 6, like `ExitLedger`/`BindingRegistry` rebuild-from-L1).
If the L1 exit reorgs out, the pool keeps the note spent. Mitigation
today: activation is parked and production exit-import wiring is not on
`main`, so no live credit can be stranded yet; it must land before
wiring. WAL replay itself is restart-rollback only (rebuild from the
recorded prefix), not chain-reorg rollback.

Other observations (not blockers): swap-lock marks inputs spent at lock
time via `mark_pool_spent`, so claim needs no second spend check; every
spend-authorizing site in `pool_server.rs` now consults
`is_key_image_spent_or_reserved` (submit, queue, apply-inner, swap-lock,
epoch submit, HTTP transfer pre-verify and TOCTOU re-check, epoch-record
replay via apply-inner) — the only remaining stale `nullifiers` use is
the read-only D1 site. `state_root` stays byte-identical for pools with
no exit facts (`has_exit_facts` gate), preserving pre-#306 roots.

## Mutation checks (checklist item 12, run by this job)

Each mutation was applied locally on top of the harness fix, one test run,
then reverted; the PR branch was left clean:

| Mutation | Expected failure | Observed |
|---|---|---|
| Disable reserved-token check in `check_l1_exit_unspent` | `queued_pool_spend_blocks_l1_exit_import` fails | FAILED at the `already queued` expectation (test line 414) |
| No-op the `WAL_REC_L1_EXIT_SPENT` replay arm | `l1_exit_survives_wal_replay…` fails | FAILED at replayed lineage assertion (line 331) |
| Ignore `check_l1_exit_unspent` result in `import_confirmed_l1_exit` | `pool_spent_note_must_not_exit_on_l1` fails | FAILED at ledger-unwritten assertion (line 256); exit reaches the ledger before the registry refuses |

The test header's fourth claim (deleting the spent/reserved check in
`queue_transfer_m2`/`apply_transfer_m2_inner` breaks Direction A) was not
independently re-run by this job; the three mutations above were.

## Security checklist (per-item, this PR)

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses not coins; absolute CLTV not CSV | N/A | Slice touches no L1 vault script or balance ownership; underlying `force_exit` CLTV ladder (absolute `funding_height + delay`, `checked_add`) is pre-existing and unchanged |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH only; reject Exodus/lock/empty | N/A | No Omni/L1 parsing in diff (Rust shielded crates only, no `src/` change) |
| 3 | Reorg/rollback of every credit | **FAIL** | D2: no `unwind_to_height`; L1-exit spent mark survives a chain reorg. Deferred by design to slice 3/Job 6; activation parked, not wired in production |
| 4 | Replay of deposits/bundles/leaves | PASS | WAL replay rebuilds identical `state_root`; double exit import refused (`DoubleClaim` + registry pre-check); pool-spend replay re-runs the refusing path. L1-side deposit rescan remains Job 6, out of slice |
| 5 | Nullifiers/seeds bound to the note | PASS | Link token is `H("Mastercoin:306:KeyImageLink:v1" ‖ key_image)`; key image is the note-secret Triptych nullifier; pair nullifier is `derive_nullifier(commitment, vault)`; tests pin transfer key image == registered token's preimage |
| 6 | Anchors checked against real roots | N/A | No anchor concept changes; epoch WAL replay does verify checkpoint `state_root` against recomputed root and rejects mismatch (pre-existing) |
| 7 | Network bound and compared | N/A | No network/chain selection in diff; `pool_id` binding in proof verification and state root is unchanged |
| 8 | Untrusted counts capped before allocating | PASS | WAL frame length capped at 16 MiB before allocation; new records exact-length (66/70); epoch decode clamps `with_capacity(tx_count.min(1024))` and bounds every length against the record before slicing |
| 9 | Crash consistency — reserve before broadcast | PASS | WAL append (`sync_all` + create-time dir fsync) precedes every new mutation; transfer/epoch paths keep the same order; queued spends reserve the link token before epoch flush. No broadcast path in slice |
| 10 | Bounds at 0xffff / i64::MAX / zero | PASS | Epoch counter `checked_add` overflow refused in replay; WAL encode uses `u32::try_from`/`u16::try_from` for counts and lengths; zero-length transfer/operator fields rejected in epoch decode. No i64 amounts introduced |
| 11 | Exact script push encodings; OP_FALSE empty push; pinned preimage sizes | N/A | No Bitcoin script construction in diff; exit verification compares the exact expected `EXIT_MARKER ‖ nullifier` OP_RETURN payload (pre-existing `verify_confirmed_exit`, now shared) |
| 12 | Mutation check — deleting a critical increment fails a test | PASS | Three mutations run by this job each failed their test (table above); fourth claimed mutation not re-run |

## What was not verified

- Pinned head does not compile (D1), so nothing above is a result on the
  pinned head itself; re-run `canonical_spent_registry` after the D1 fix
  lands on the PR branch.
- All HTTP-listener tests are NOT TESTED in this sandbox (bind EPERM,
  pre-existing on `main`); the HTTP `process_transfer` spent-or-reserved
  change was reviewed in the diff but not exercised over HTTP here.
- Slice-3 items (rotation signature authority, DB-1 lineage states, reorg
  unwind, production wiring, daemon e2e) are absent by design and were
  only confirmed absent, not tested.
