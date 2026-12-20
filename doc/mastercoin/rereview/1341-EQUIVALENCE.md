# Upstream SendToMany per-entry amount validation — equivalence verdict

- Job: `20261219-2056-muse-mastercoin-1341-equivalence`
- Question: does our `main` behave identically to upstream for Send-to-Many
  (Tx 7) per-entry amount validation — zero entries, entries above
  `MAX_INT_8_BYTES`, and multi-entry totals that overflow `uint64_t` /
  `INT64_MAX`?
- Verdict: **EQUIVALENT**

## Numbering note (read first)

Two upstream numbers sit next to each other and the gap passes used both:

| Number | Subject | Where verified |
|---|---|---|
| Upstream PR #1340 | Per-entry amount validation in `interpret_SendToMany()` / `logicMath_SendToMany()` (`src/omnicore/tx.cpp`) | This document |
| Upstream PR #1341 | SendToMany Class C payload limit (`-datacarriersize` → Class C guard) | `GAP-PASS-1341-1331-1338.md`, independently confirmed in `doc/mastercoin/evidence/PR569-VERIFICATION-PACK.md` (equivalent for every non-negative `-datacarriersize`; ours fail-closed on negative values) |

This job closes the per-entry half. Nothing here re-opens the #1341
Class C verdict, and no finding below touches it.

## Refs pinned

| Side | Ref | Commit |
|---|---|---|
| Upstream change | `origin/upstream/fix-sendtomany-validation` | `0095e656fa6ec030fd08757c2e6452f7de5ecaa5` (`omnicore: validate per-entry amounts and prevent wraparound in SendToMany`; merged upstream as OmniLayer/omnicore#1340, merge `3d216fd` per the port record) |
| Our tree | `origin/main` = this branch's base | `084df34991e1f84fb86fc325f4e3667ef629813e` |
| Our production landing | history on `main` | `3403aa2906318cca4c302e7bb0f7b07efc7e7e6c` (`omnicore: unconditionally validate SendToMany per-entry amounts and prevent wraparound`) |
| Our test landing | PR #574 merge | `fa479f21a4f1fea137cf360e6d436becbd8b876f` over `f2e80f3541eba8fc1268ea2628701ec2a57bb960` |

## Decisive file:line pairs

Both functions were extracted whole from each ref and compared: the
bodies are byte-identical (same length, same text), so every behavioural
row below is the same code executing, not two similar implementations.

| Behaviour | Upstream `0095e656fa` (`src/omnicore/tx.cpp`) | Ours `084df34991` (`src/omnicore/tx.cpp`) |
|---|---|---|
| Parse entry, saturate total | `interpret_SendToMany()` :363; saturation `if (valueN > MAX_INT_8_BYTES \|\| nValue > MAX_INT_8_BYTES - valueN) nValue = MAX_INT_8_BYTES + 1;` :394–:401 | `interpret_SendToMany()` :388; same saturation :419–:426 |
| Total gate before logic | `if (nValue <= 0 \|\| MAX_INT_8_BYTES < nValue)` :1668 → `PKT_ERROR_SEND_MANY -23` | same :1978 → `PKT_ERROR_SEND_MANY -23` |
| Per-entry gate | `if (amount == 0 \|\| MAX_INT_8_BYTES < amount)` :1699 → `-23` | same :2009 → `-23` |
| Checked accumulation | `if (totalAmount > MAX_INT_8_BYTES - amount)` :1704 → `-23` | same :2014 → `-23` |
| Amount check precedes destination lookup | per-entry amount test runs before `getValidStmAddressAt()` in the same loop iteration (:1699 before the address call) | identical order (:2009 before the address call) |
| Totals must match | `if (totalAmount != nValue)` :1723 → `-28` | same :2033 → `-28` |
| Credit path guarded by the checks | move loop asserts `update_tally_map(...)` per entry (a zero entry reaching it aborts the node — the bug #1340 fixed) | identical move loop and asserts |

`MAX_INT_8_BYTES` is `9223372036854775807UL` (`src/omnicore/omnicore.h:42`,
both trees). Our tree carries no extra SendToMany gate and no missing
one: the only historical difference, a fork-only
`FEATURE_AMOUNTBOUNDS`-gated SendToMany block that upstream never had,
was removed by `3403aa2906`, which is what made the functions identical
rather than merely equivalent. Validation is therefore unconditional on
our `main` (no activation height can switch it off), matching upstream.

## Input-by-input equivalence

| Input class | Upstream #1340 | Ours | Equivalent? |
|---|---|---|---|
| Single entry `0` | rejected `-23` (total gate, then per-entry gate) | rejected `-23` | Yes |
| Single entry `1` (lower-bound neighbour) | valid | valid | Yes |
| Single entry `INT64_MAX` | valid | valid | Yes |
| Single entry `INT64_MAX + 1` (`0x8000…0`, reads as `INT64_MIN` signed) | parse saturates to `INT64_MAX + 1`, rejected `-23` | same | Yes |
| Single entry `UINT64_MAX` (reads as `-1` signed) | parse saturates, rejected `-23` | same | Yes |
| Entries summing to exactly `INT64_MAX` | valid | valid | Yes |
| Entries summing to `INT64_MAX + 1` | rejected `-23` | rejected `-23` | Yes |
| Entries wrapping `2^64` (e.g. `UINT64_MAX - 99` + `101`) | parse saturates above `INT64_MAX` (no wrap to `1`), rejected `-23` | same | Yes |
| Mixed valid + zero / valid + oversized, either order | rejected `-23`, no partial credit (validation loop completes before the move loop) | same | Yes |
| Zero entry at an unregistered output index, valid first entry | `-23` (amount test precedes address test), not `-26` | same | Yes |

No input class was found where one side admits and the other refuses.
Because the two function bodies are byte-identical, this table is a
consequence of the code equality; the tests below pin it so a future
edit cannot silently break it.

## Tests

Pre-existing on `main` (landed with the port, not re-run in this job):

- `src/omnicore/test/parsing_c_tests.cpp:438` —
  `sendtomany_total_overflow_no_wrap` (upstream's own test, verbatim):
  `UINT64_MAX - 99` + `101` parses without wrapping and
  `getAmount() > MAX_INT_8_BYTES`.
- `src/omnicore/test/overflow_guards_tests.cpp:320` —
  `sendtomany_wrapped_total_rejected_unconditionally`.
- `src/omnicore/test/overflow_guards_tests.cpp:351` —
  `sendtomany_zero_and_multi_entry_overflow_rejected` (zero beside a
  valid entry; three entries wrapping to `2`; single exact-max valid).
- `src/omnicore/test/overflow_guards_tests.cpp:404` —
  `sendtomany_multi_entry_exact_max_valid` (sum == `INT64_MAX` valid).

Added by this job (`src/omnicore/test/overflow_guards_tests.cpp`,
`sendtomany_per_entry_amount_validation_differential`): single zero;
single `INT64_MAX + 1`; single `UINT64_MAX`; two entries summing to
`INT64_MAX + 1`; mixed valid/invalid in both orders with no-partial-credit
balance assertions; amount-before-destination precedence (`-23`, not
`-26`); parse-level saturation pins (oversized entry saturates to
`MAX_INT_8_BYTES + 1`, exact-max entry does not); smallest valid amounts
(`1 + 1`) accepted end to end. Deleting the per-entry checks in
`logicMath_SendToMany()` fails this case — a zero entry would reach the
asserting move loop instead of returning `-23` (mutation sensitivity,
security rule B12).

## Build and test status

**NOT BUILT, NOT TESTED in this sandbox.** The checkout has no configured
build tree (`Makefile`/`config.status` absent, no `test_omnicore` binary)
and no C++ toolchain on PATH, so no local run was possible; this matches
the job rule that GitHub Actions on the PR is the tester of record.
Evidence gathered locally instead: whole-function byte comparison of
both SendToMany functions across the pinned refs (`interpret` 1706/1706
chars equal, `logicMath` 3536/3536 chars equal), line-pinned reading of
both trees, and the pre-existing test inventory above. The new test uses
only harness symbols already exercised by its sibling cases in the same
file (`MakeTx`, `addValidStmAddress`, `update_tally_map`,
`GetTokenBalance`, `OVER_MAX_AMOUNT`, `MAX_AMOUNT`,
`PKT_ERROR_SEND_MANY`). No QA verdict is declared by this pack.

## Scope and hard-rule compliance

Report plus tests only; no production code changed, so no divergence
fix was needed and none was attempted. `FORCE_EXIT_ACTIVATION_BLOCK` /
`NEVER_ACTIVATED_BLOCK` untouched. No consensus behaviour changes: the
added test exercises the already-landed validation on regtest-style
unit-test params (`MSC_SEND_TO_MANY_BLOCK = 0` in the fixture, as before).
