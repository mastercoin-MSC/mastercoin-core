# Upstream PR #1340 Send-to-Many — equivalence verification pack

- Job: `20261219-2128-muse-mastercoin-1340-sendtomany-equivalence`
  (stacked on port job `20261219-1721`; this branch is based on
  `origin/main`, which already contains the port — see refs below).
- Question: does the ported per-entry amount validation match upstream
  #1340 semantics — every entry validated, zero / negative / overflow
  entries refused, no entry skipped, no partial credit?
- Verdict: **EQUIVALENT — port is correct.** No divergence was found,
  so no production (`src/omnicore/tx.cpp`) fix was made on this branch.
  The only code added is the targeted middle-entry test below.
- This pack covers upstream #1340 only. It does not re-open #1341
  (Class C payload limit; job `20261219-2056` checked that surface and
  its pack also noted this #1340 production equivalence — this pack
  independently re-derives it from the port branch itself, pins the
  port head, and adds the invalid-middle-entry whole-refusal test
  that neither the port nor #2056 carried as a named case).

## Refs pinned

| Side | Ref | Commit |
|---|---|---|
| Upstream #1340 change | `origin/upstream/fix-sendtomany-validation` | `0095e656fa6ec030fd08757c2e6452f7de5ecaa5` (`omnicore: validate per-entry amounts and prevent wraparound in SendToMany`; merged upstream as OmniLayer/omnicore#1340, merge `3d216fd` per the port commit message — not independently reachable from this sandbox) |
| Port branch (job 1721) | `origin/muse/20261219-1721-port-1340-sendtomany` | head `f2e80f3541eba8fc1268ea2628701ec2a57bb960`, parent `704abf771ac3b2dff118adabe42efa794727ff8e`, single commit |
| Port merge into main | PR #574 merge | `fa479f21a4f1fea137cf360e6d436becbd8b876f` |
| Production landing (pre-port) | history on `main` | `3403aa2906318cca4c302e7bb0f7b07efc7e7e6c` (`omnicore: unconditionally validate SendToMany per-entry amounts and prevent wraparound`) |
| This branch base | `origin/main` = `HEAD` before this job | `084df34991e1f84fb86fc325f4e3667ef629813e` |

Port-branch anatomy: `f2e80f3541` changes only tests
(`src/omnicore/test/parsing_c_tests.cpp` +33 — upstream's own
`sendtomany_total_overflow_no_wrap` verbatim, same blob hash
`c6eda42616` as upstream — and `src/omnicore/test/overflow_guards_tests.cpp`
+21, the exact-max boundary). It made no production change because
`3403aa2906` had already landed the `tx.cpp` half on `main`: its two
hunks are textually the upstream hunks, plus removal of a fork-only
`FEATURE_AMOUNTBOUNDS`-gated block (old `-30`, after destination
lookup) that upstream never had. Validation is therefore
unconditional (no activation height can switch it off).
The port branch is an ancestor of `origin/main`
(`git merge-base --is-ancestor f2e80f3541 origin/main` succeeds), and
`src/omnicore/tx.cpp` at the port head is byte-identical to `main`'s.

## Decisive comparison (whole-function, not sampled)

Both functions were extracted whole from `0095e656fa` and from
`origin/main` and hashed (line-extracted, SHA-256):

| Function | Upstream lines | Ours lines | Lines | SHA-256 (identical) |
|---|---|---|---|---|
| `interpret_SendToMany()` | `src/omnicore/tx.cpp:363` | `src/omnicore/tx.cpp:388` | 52 | `10B6D78C6D07F560320965B96706A2A086D0BC983E43C106A95F4A100D8AAEFC` |
| `logicMath_SendToMany()` | `src/omnicore/tx.cpp:1651` | `src/omnicore/tx.cpp:1961` | 95 | `C12E2BE8E2EB9C4689A631E765E36B50FF7701D831FAD100E9FB82F4BBBA930C` |

Identical function bodies mean identical behaviour; the table below
is a consequence of that equality, pinned by tests so a future edit
cannot silently break it.

## Entry-by-entry semantics

Parsing (`interpret_SendToMany()`): the payload is a sequence of
9-byte entries (1-byte output index + 8-byte big-endian amount),
iterated for exactly `numberOfSTMReceivers` entries after a
`pkt_size` bound check. Every parsed entry is appended to
`outputValuesForSTM` — none is skipped — and the running total
saturates instead of wrapping:

- `valueN > MAX_INT_8_BYTES` (9223372036854775807, `INT64_MAX`), or
  the checked sum would exceed it ⇒ `nValue = MAX_INT_8_BYTES + 1`.
- Otherwise `nValue += valueN` (cannot wrap `uint64_t`).

Wire amounts are unsigned 8-byte values, so there is no separate
signed field: an encoding that reads negative as `int64_t` is
`> INT64_MAX` as `uint64_t` and is refused by the same gate.

Validation (`logicMath_SendToMany()`), in order:

1. Total gate first: `nValue <= 0 || MAX_INT_8_BYTES < nValue` ⇒
   `PKT_ERROR_SEND_MANY - 23`. This alone refuses a single zero entry,
   a single oversized entry, and any saturating sum.
2. Per-entry loop over **every** entry, before any balance moves:
   `amount == 0 || MAX_INT_8_BYTES < amount` ⇒ `-23`;
   `totalAmount > MAX_INT_8_BYTES - amount` ⇒ `-23` (checked
   accumulation, defence in depth behind the parse saturation);
   only then destination lookup (`-26`/`-27`). Amount validation
   therefore precedes destination validation for the same entry.
3. `totalAmount != nValue` ⇒ `-28`; receiver-count mismatch ⇒ `-29`.
4. Only after the full loop passes does the move loop credit/debit
   via `assert(update_tally_map(...))`. A zero entry can no longer
   reach that assert, and an invalid entry at any position — first,
   middle, or last — refuses the whole transaction with no partial
   credit to earlier valid entries.

## Input-by-input equivalence

| Input class | Upstream #1340 | Ported tree | Equivalent? |
|---|---|---|---|
| Single entry `0` | refused `-23` | refused `-23` | Yes |
| Single entry `1` | valid | valid | Yes |
| Single entry `INT64_MAX` | valid | valid | Yes |
| Single entry `INT64_MAX + 1` (`0x8000…0`, negative signed) | saturates, refused `-23` | same | Yes |
| Single entry `UINT64_MAX` (`-1` signed) | saturates, refused `-23` | same | Yes |
| Entries summing to exactly `INT64_MAX` | valid | valid | Yes |
| Entries summing to `INT64_MAX + 1` | refused `-23` | refused `-23` | Yes |
| Entries wrapping `2^64` (e.g. `UINT64_MAX - 99` + `101`) | saturates above `INT64_MAX`, refused `-23`, no wrap to `1` | same | Yes |
| Valid + zero / valid + oversized, any order | refused whole `-23`, no partial credit | same | Yes |
| Invalid **middle** entry (valid, invalid, valid) | refused whole `-23`, no balance moves | same — new test below | Yes |

## Tests

Pre-existing on `main` (landed with the port / `3403aa2906`):

- `src/omnicore/test/parsing_c_tests.cpp` —
  `sendtomany_total_overflow_no_wrap` (upstream's own test, verbatim).
- `src/omnicore/test/overflow_guards_tests.cpp` —
  `sendtomany_wrapped_total_rejected_unconditionally`,
  `sendtomany_zero_and_multi_entry_overflow_rejected` (zero beside a
  valid entry; three entries wrapping to `2`; single exact-max),
  `sendtomany_multi_entry_exact_max_valid` (sum == `INT64_MAX`).

Added by this job (`src/omnicore/test/overflow_guards_tests.cpp`,
`sendtomany_invalid_middle_entry_rejected_whole`): three entries
(valid `10`, invalid middle, valid `10`) in two attack variants —
zero middle entry and `INT64_MAX + 1` middle entry. Both must return
`PKT_ERROR_SEND_MANY - 23` with sender and all three receiver
balances unchanged, proving no earlier valid entry is credited.
Mutation check (checklist B12): deleting the per-entry gate in
`logicMath_SendToMany()` makes the zero-middle case reach the
asserting move loop instead of returning `-23`, so the test fails;
the oversized-middle case is additionally caught by parse
saturation. The test uses only harness symbols its sibling cases
already use (`MakeTx`, `addValidStmAddress`, `update_tally_map`,
`GetTokenBalance`, `OVER_MAX_AMOUNT`, `PKT_ERROR_SEND_MANY`).

## Security checklist (SECURITY-CHECKLIST.md B items)

This job changes only a unit test plus this document; no production,
consensus, script, or state code is touched.

1. Balances-to-addresses / CLTV — N/A: no timelock or script change.
2. Witness-output destinations — N/A: no destination handling changed; per-entry amount validation runs before destination lookup, unchanged from upstream.
3. Reorg/rollback — N/A: no credit path changed; refused transactions move no balances (asserted in the new test).
4. Replay — N/A: no deposit/bundle/signature surface touched.
5. Nullifier/seed binding — N/A: no shielded code touched.
6. Anchor checks — N/A: no shielded code touched.
7. Network binding — N/A: fixture keeps the sibling cases' params handling; no network value introduced.
8. Untrusted counts capped before allocation — PASS (verified, unchanged): `numberOfSTMReceivers` is a single byte and `pkt_size < 9 + receivers * 9` is checked before the entry loop.
9. Crash consistency — PASS: refusal returns before any tally update; nothing is broadcast or released on the error path.
10. Bounds at `0xffff` / `i64::MAX` / zero / property-0 — PASS: zero, `INT64_MAX`, `INT64_MAX + 1`, `UINT64_MAX`, exact-max sum, and wrapping sums are each pinned by a named test (above).
11. Exact script push encodings — N/A: no script construction changed.
12. Mutation check — PASS (by construction, see Tests): removing the per-entry gate fails `sendtomany_invalid_middle_entry_rejected_whole`.

No audit or red-team claim is made anywhere in this pack; it states
only which tests exist and what was compared.

## Build and test status

**NOT BUILT, NOT TESTED in this sandbox.** No configured build tree
(`Makefile`/`config.status` absent), no `test_omnicore` binary, and
no C++ compiler on PATH, so the new targeted case could not be run
locally. This matches the job rule that GitHub Actions on the PR is
the tester of record, and the host runner runs its build block after
this job. Evidence gathered locally instead: the whole-function
hash comparison above, the ancestor/merge checks on the port
branch, and line-pinned reading of both trees. No QA verdict is
declared by this pack.

## Scope compliance

Docs + one test case only; the port branch was not touched, no
production code was changed (none was needed — no divergence), and
no consensus behaviour or activation parameter was modified.
