# Verify pack — PR #596 remaining parse-bounds clamps (#504)

- **Job:** `20261220-0011-mcb-verify-596-parse-bounds` (verify pack for PR #596;
  parent task `20261219-2357`). Docs only — this pack changes no code.
- **Subject PR:** [#596 `fix(shielded): #504 remaining parse-bounds clamps rebased onto main`](https://github.com/mastercoin-MSC/mastercoin-core/pull/596),
  which lands the #504 remainder of the PR #477 shielded parsing audit
  (Findings 1, 2 and 4). Issue/PR #504 itself
  (`fix(shielded): remaining parse-bounds clamps (PR #477 remainder)`) is the
  docs-only remainder report; PR #596 is the rebased code landing of the same
  fix onto current `main`.
- **No QA verdict is claimed here.** Muse owns the verdict. This file records
  which tests exist and what was observed when they ran; it makes no audit or
  red-team claim.

## Re-pin (fresh origin refs, this seat, 20 Dec 2026)

| Ref | Value |
|---|---|
| PR #596 state (GitHub API + `gh pr view`) | `OPEN`, not merged (`mergedAt: null`) |
| PR #596 head (fresh `refs/pull/596/head` fetch) | `3e9d3586bdf077fe821ec36358aa56d48f8500ce` (`docs(shielded): addendum for #504 rebase onto main (post-#505)`) |
| PR #596 head branch | `muse/20261219-1937-504-parse-bounds-rebase-resume` |
| PR #596 merge ref (fresh `refs/pull/596/merge` fetch) | `d8222abede86b3d061be12b9c5b964ab9ee7e98f`, parents `084df34991…` + `3e9d3586bd…` |
| Mergeability (GitHub API) | `mergeable: true`, `mergeable_state: clean` |
| Base `origin/main` | `084df34991e1f84fb86fc325f4e3667ef629813e` (`Merge pull request #543 …`) |
| Merge-base of PR head vs `origin/main` | `084df34991e1f84fb86fc325f4e3667ef629813e` (PR is directly on top of `main`; no drift) |

PR commits on top of `main` (5): `f10594b7cc` (clamps), `c0325e8198` (hostile
u16-count tests), `791d3a8146` (remainder report), `6379007461` (0/max/max+1
boundary tests), `3e9d3586bd` (addendum). Diff vs `main`: 8 files, +500 lines
(6 mirrored source files, 1 test file, 1 remainder report). No activation
parameter, consensus, script, or EVM/Arbitrum file is touched, and no #38 /
#294 / #306 covenant prototype is touched.

## Every parse-bounds clamp the diff adds (file:line evidence)

Each clamp sits immediately **before** the `Vec::with_capacity(count)` it
guards, so a refused count never reaches the allocator. Line numbers are from
the PR head tree; the `rust/crates/mastercoin-shielded/src/` and
`contrib/mastercoin/poc-rs/src/` copies are blob-identical (see Parity), so
the same line numbers hold in both trees.

| # | Deserializer | Untrusted field | Clamp (before allocation) | Evidence (both trees) |
|---|---|---|---|---|
| 1 | `ProveV2Request::deserialize` | u32 `ring_len` | `remaining() < ring_len * 66 → Err` | `shielded_v2.rs:716` → alloc `:722` |
| 2 | `ProveV2Request::deserialize` | u16 `num_inputs` | `> MAX_WIRE_INPUTS (256)` or `remaining() < n * 84 → Err` | `shielded_v2.rs:730` → alloc `:733` |
| 3 | `ProveV2Request::deserialize` | u16 `num_outputs` | `> MAX_WIRE_OUTPUTS (256)` or `remaining() < n * 81 → Err` | `shielded_v2.rs:752` → alloc `:755` |
| 4 | `ProveV2Request::deserialize` | u16 `num_exits` | `> MAX_WIRE_EXITS (256)` or `remaining() < n * 14 → Err` | `shielded_v2.rs:773` → alloc `:776` |
| 5 | `ProveM2Request::deserialize` | u16 `acnt` (`allowed_asset_ids`) | `remaining() < acnt * 4 → Err` | `shielded_m2.rs:363` → alloc `:369` |
| 6 | `ProveM2Request::deserialize` | u32 `n_notes` (`pool_notes`) | `remaining() < n_notes * 66 → Err` | `shielded_m2.rs:376` → alloc `:382` |
| 7 | `ProveM2Request::deserialize` | u16 `n_in` | `> MAX_WIRE_INPUTS` or `remaining() < n * 80 → Err` | `shielded_m2.rs:389-390` → alloc `:394` |
| 8 | `ProveM2Request::deserialize` (per input) | u16 `k` (`ring_indices`) | `> MAX_WIRE_RING_SIZE (65,536)` or `remaining() < k * 4 → Err` | `shielded_m2.rs:397` → alloc `:400` |
| 9 | `ProveM2Request::deserialize` | u16 `n_out` | `> MAX_WIRE_OUTPUTS` or `remaining() < n * 113 → Err` | `shielded_m2.rs:419-420` → alloc `:424` |
| 10 | `ProveM2Request::deserialize` | u16 `n_ex` | `> MAX_WIRE_EXITS` or `remaining() < n * 14 → Err` | `shielded_m2.rs:443` → alloc `:446` |
| 11 | `ShieldedTransfer::deserialize` (legacy v1) | u16 `num_outputs` | `remaining() < num_outputs * 80 → Err` | `shielded.rs:307` → alloc `:313` |

That is 11 count-driven sites (4 in `ProveV2Request`, 6 in `ProveM2Request`,
1 in legacy `ShieldedTransfer`) × 2 mirrored trees = 22 hunks, matching the
Findings 1, 2 and 4 site table in the PR's own remainder report
([SHIELDED-PARSE-BOUNDS-REMAINDER-20261219.md](SHIELDED-PARSE-BOUNDS-REMAINDER-20261219.md)).
Multipliers are minimum wire bytes per element re-derived from the parsers
(ring/pool note 66 = 33+33; V2 input 84; V2 output 81; M2 input 80 plus ring
indices; M2 output 113; exit 14; legacy output 80 = 4-byte length prefix +
76-byte minimum blob), and every product uses `saturating_mul`, so a hostile
count saturates instead of wrapping. The `MAX_WIRE_*` caps (256) and
`MAX_WIRE_RING_SIZE` (65,536) are pre-existing constants in `shielded_v2.rs:127-129`
and `shielded.rs:68`; the diff wires them into the two proof-request parsers,
following the existing `ShieldedTransferV2::deserialize` style.

### Which #504 sites remain unclamped?

**None in scope.** Independently re-scanned on the PR head: every
`Vec::with_capacity` in the three named deserializers that is fed by a wire
count is now either (a) one of the 11 clamped sites above, or (b) already
bounded by construction — the neighbouring transfer parsers allocate with
`count.min(remaining() / per-element-bytes)` (e.g. `shielded_v2.rs:376,399,410`;
`shielded_m2.rs:262,288,316`), and the remaining wire lengths (`ev_len`,
`ob_len`, `rp_len`, `bp_len`, `addr_len`/`alen`) go through
`Cursor::read_exact`, which rejects `n > remaining()` before any copy. All
other `with_capacity` calls in these files take compile-time constants or
lengths of already-parsed in-memory vectors, not wire counts. Finding 5 of
the audit (fuzz-corpus routing on the unmerged PR #467 harness) is out of
scope for this PR and is left to the #467 owner, as the remainder report
already records.

### Parity

`python3 contrib/mastercoin/tools/check_shielded_mirror.py` on the PR head:
**OK — 12 mirrored shielded modules in byte-for-byte parity** (exit 0).
Blob hashes confirm it directly: `shielded.rs` `1a51ed8b…`,
`shielded_m2.rs` `28095f1e…`, `shielded_v2.rs` `2a26b9fa…` are identical in
`rust/crates/mastercoin-shielded/src/` and `contrib/mastercoin/poc-rs/src/`.

## Targeted tests on the PR head (throwaway worktree)

Worktree at the pinned head `3e9d3586bd`, targeted tests only (no full suite):

```
cargo test --manifest-path rust/Cargo.toml -p mastercoin-shielded --test prove_request_oom_regression
test result: ok. 16 passed; 0 failed; 0 ignored
```

All 16 tests in `rust/crates/mastercoin-shielded/tests/prove_request_oom_regression.rs`
passed: `prove_v2_oversized_ring_len_errors_cleanly`,
`prove_v2_ring_len_larger_than_remaining_errors_cleanly`,
`prove_v2_truncated_and_empty_buffers_error_cleanly`,
`prove_v2_oversized_output_and_exit_counts_error_cleanly`,
`prove_v2_valid_minimal_request_still_parses`,
`prove_m2_oversized_pool_notes_len_errors_cleanly`,
`prove_m2_pool_notes_len_larger_than_remaining_errors_cleanly`,
`prove_m2_truncated_and_oversized_inner_counts_error_cleanly`,
`prove_m2_oversized_u16_counts_error_cleanly`,
`prove_m2_valid_minimal_request_still_parses`,
`shielded_transfer_huge_output_count_errors_cleanly`,
`prove_v2_all_zero_counts_parse`, `prove_m2_all_zero_counts_parse`,
`prove_v2_max_exits_boundary`, `prove_m2_max_exits_boundary`,
`prove_v2_ring_len_exact_fit_parses`.

Neighbouring guard file `adversarial_fuzz_harness`: the wire-parser test
(`test_adversarial_fuzz_wire_parsers_and_crypto_boundaries`) and the decoy
test passed; `test_canonical_denomination_split_and_delayed_shuffled_pegouts`
failed with `PermissionDenied` binding a loopback socket under the sandbox.
The identical failure occurs on unmodified `origin/main` in the same sandbox,
so it is a pre-existing environmental failure, not a PR #596 regression; it
is left to CI.

## Canonical cases (refused or safely clamped before allocation)

| Case | Wire value | Path exercised | Observed result |
|---|---|---|---|
| Zero counts | all counts `0` | `ProveV2Request`, `ProveM2Request` | Parses to empty vectors (no allocation, no error) — `prove_v2_all_zero_counts_parse`, `prove_m2_all_zero_counts_parse` |
| Oversized u32 count | `ring_len = u32::MAX`, no payload | `ProveV2Request::deserialize` (`shielded_v2.rs:716`) | `Err` before `Vec::with_capacity` — `prove_v2_oversized_ring_len_errors_cleanly` |
| Oversized u32 count | `n_notes = u32::MAX`, no payload | `ProveM2Request::deserialize` (`shielded_m2.rs:376`) | `Err` before allocation — `prove_m2_oversized_pool_notes_len_errors_cleanly` |
| `0xffff` u16 count | `num_outputs` / `num_exits` / `acnt` / inner `k` = `u16::MAX` (65,535), no/short payload | V2 + M2 + legacy parsers | `Err` before allocation (both the `MAX_WIRE_*` cap, since 65,535 > 256, and the remaining-bytes check fire) — `prove_v2_oversized_output_and_exit_counts_error_cleanly`, `prove_m2_oversized_u16_counts_error_cleanly`, `prove_m2_truncated_and_oversized_inner_counts_error_cleanly`, `shielded_transfer_huge_output_count_errors_cleanly` |
| `i64::MAX` boundary class | counts are u16/u32 on the wire, so `i64::MAX` cannot appear directly; the extreme reachable value is `u32::MAX` | All `remaining() < count.saturating_mul(k)` checks | `saturating_mul` saturates at `usize::MAX` instead of wrapping, so the check still refuses (`Err`) rather than passing a wrapped small product into the allocator; covered by the `u32::MAX` cases above |
| Exact max | `num_exits = MAX_WIRE_EXITS (256)` with full 14-byte payload per exit | `ProveV2Request`, `ProveM2Request` | Parses; `exits.len() == 256` — `prove_v2_max_exits_boundary`, `prove_m2_max_exits_boundary` |
| Max + 1 | `num_exits = 257` with full payload (enough bytes that only the cap can refuse) | `ProveV2Request`, `ProveM2Request` | `Err` from the `MAX_WIRE_EXITS` cap alone — same two tests |
| Count > remaining | `ring_len = 2` with only one 66-byte note present; exact-fit `ring_len = 2` with both notes | `ProveV2Request::deserialize` | Over-remaining `Err`; exact-fit parses (`ring.len() == 2`) — `prove_v2_ring_len_larger_than_remaining_errors_cleanly`, `prove_v2_ring_len_exact_fit_parses`, `prove_m2_pool_notes_len_larger_than_remaining_errors_cleanly` |
| Truncated / empty | `[]`, 5–10-byte prefixes, header-then-EOF | Both proof-request parsers | `Err` (cursor underflow), no panic — `prove_v2_truncated_and_empty_buffers_error_cleanly`, `prove_m2_truncated_and_oversized_inner_counts_error_cleanly` |

In every refused case the error is a normal parse `Err(String)` returned
before the guarded `Vec::with_capacity` line (see clamp table), so no
hostile allocation is attempted.

## Mutation check (at least one clamp)

In the throwaway worktree only: removed the `num_exits > MAX_WIRE_EXITS ||`
disjunct from `ProveV2Request::deserialize` (`shielded_v2.rs:773`), leaving
the remaining-bytes check intact, then re-ran the single boundary test:

```
cargo test -p mastercoin-shielded --test prove_request_oom_regression prove_v2_max_exits_boundary
test prove_v2_max_exits_boundary ... FAILED
assertion failed: ProveV2Request::deserialize(&build(max + 1)).is_err()
```

The max+1 buffer carries a full payload, so only the deleted cap could refuse
it — the test failure proves the cap is load-bearing. The file was then
restored byte-for-byte and the full targeted file re-ran green (16 passed).
A deleting mutation on the critical check therefore fails a test, as required.

## Security checklist (item by item)

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances belong to addresses not coins — absolute CLTV not CSV | N/A | Diff touches only Rust proof-request deserializers; no balance, address, or timelock logic. |
| 2 | Mainnet Omni ignores witness outputs — P2PKH/P2SH only, reject Exodus/lock/empty | N/A | No Omni transaction parsing, output-type, or mainnet activation code in the diff. |
| 3 | Reorg/rollback of every credit | N/A | No credit, chain-state, or reorg handling in the diff; parsers are pure functions of the input buffer. |
| 4 | Replay of deposits/bundles/leaves | N/A | No deposit, bundle, or leaf submission path in the diff. |
| 5 | Nullifiers/seeds bound to the note | N/A | Nullifier bytes are read as before (`read_33`); the diff adds no nullifier/seed derivation or binding change. |
| 6 | Anchors checked against real roots | N/A | No anchor/root verification in the diff. |
| 7 | Network bound and compared | N/A | No network identifier read or compared in these parsers. |
| 8 | Untrusted counts capped before allocating | **PASS** | All 11 wire-count `Vec::with_capacity` sites in the three deserializers are preceded by a `MAX_WIRE_*` cap and/or `remaining() < count.saturating_mul(min-bytes)` check returning `Err` (clamp table above); verified by the 16 targeted tests on the PR head. |
| 9 | Crash consistency — reserve before broadcast | N/A | No persistence, reservation, or broadcast path in the diff. |
| 10 | Bounds at `0xffff` / `i64::MAX` / zero | **PASS** | Zero parses (empty vectors); `0xffff` (`u16::MAX`) counts refused; the `i64::MAX` class is unreachable on u16/u32 wire counts and the extreme `u32::MAX` is refused via saturating arithmetic; exact-max (256) parses and max+1 is refused — canonical-cases table above, each row backed by a named passing test. |
| 11 | Exact script push encodings, OP_FALSE empty push, pinned preimage sizes | N/A | No script encoding or preimage construction in the diff. |
| 12 | Mutation check — deleting a critical increment fails a test | **PASS** | Deleting the `MAX_WIRE_EXITS` cap made `prove_v2_max_exits_boundary` fail (`max+1` accepted); restored tree passes 16/16 (mutation section above). |

Quarantine honoured: no EVM/Arbitrum, no QSB mainnet activation, no #38,
#294, or #306 covenant prototype was read into scope or modified, and every
activation parameter is unchanged.

## What was not done

- No full test suite was run (targeted tests only, per lane rules).
- The `contrib/mastercoin/poc-rs` mirror has no separate test target; it is
  covered by the byte-parity check above, not by an independent test run.
- The sandbox `PermissionDenied` loopback failure in
  `adversarial_fuzz_harness` was confirmed pre-existing on `origin/main` and
  was not fixed here (docs-only pack; the failing test is unrelated to the
  parse-bounds diff).
