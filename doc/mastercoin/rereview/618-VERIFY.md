# PR #618 (upstream #1340 Send-to-Many equivalence) — verification evidence pack

- Job: `20261219-2161-mcb-verify-623-618` (this branch). Docs-only job; no code changed here.
- Purpose: verdict-ready evidence for Muse's QA decision. This pack states which tests
  exist and what was observed when they were run. It makes no audit or red-team claim and
  declares no QA verdict — Muse owns the verdict.
- Date of verification: 19 Dec 2026, on this machine (macOS; autotools build against
  Homebrew Boost).

## Refs pinned (live head, three independent routes agree)

| Ref | Commit |
|---|---|
| PR #618 head `muse/2128-1340-sendtomany-equivalence` | `8246b247857d8147ca0971d7533800143e8d33c6` |
| Base `origin/main` | `084df34991e1f84fb86fc325f4e3667ef629813e` |
| Upstream #1340 change `origin/upstream/fix-sendtomany-validation` | `0095e656fa6ec030fd08757c2e6452f7de5ecaa5` |
| Port branch head (job 1721, ancestor of `main`) | `f2e80f3541eba8fc1268ea2628701ec2a57bb960` |

Pinned via `git ls-remote origin`, `git rev-parse`, and `gh pr view 618` (`headRefOid`
matches, state OPEN, draft, base `main`). The PR is a single commit on `origin/main` adding
one test case (`sendtomany_invalid_middle_entry_rejected_whole` in
`src/omnicore/test/overflow_guards_tests.cpp`) and the author's equivalence pack
(`doc/mastercoin/evidence/PR1340-EQUIVALENCE-PACK.md`). No production code changes:
`git diff origin/main...HEAD -- src/omnicore/tx.cpp` is empty, and
`git merge-base --is-ancestor f2e80f3541 origin/main` succeeds, confirming the port is
already on `main`.

## Equivalence re-derived independently (whole functions, not sampled)

Both functions were extracted whole (brace-matched from their definitions) from upstream
`0095e656fa` and from `origin/main`, then hashed with SHA-256:

| Function | Upstream lines | Ours lines | SHA-256 (identical both sides) |
|---|---|---|---|
| `CMPTransaction::interpret_SendToMany()` (`tx.cpp:363` / `tx.cpp:388`) | 52 | 52 | `0FC7A7D21B3A2F085CACB262D27E90BE7CB64B2E214F0794CF74FFDB9702E600` |
| `CMPTransaction::logicMath_SendToMany()` (`tx.cpp:1651` / `tx.cpp:1961`) | 95 | 95 | `140997BCDFAA361370632EA1135F89BFA4F9D4F1E4E8EFC5B115BF173C9394FC` |

Bodies are byte-identical, so behaviour is identical by construction; the tests below pin
that behaviour so a future edit cannot silently break it. (Hash values differ from the PR
pack's because that pack hashed line-extracted ranges; the line counts match — 52 and 95 —
and the identity conclusion is the same.) Semantics, from the identical code: parsing
saturates the running total above `INT64_MAX` instead of wrapping; `logicMath_SendToMany`
first refuses a non-positive or over-max total with `PKT_ERROR_SEND_MANY - 23`, then
validates every entry (`amount == 0 || MAX_INT_8_BYTES < amount` ⇒ `-23`, checked
accumulation ⇒ `-23`) before any balance moves, and only after the full loop passes does
the move loop credit/debit. An invalid entry at any position therefore refuses the whole
transaction with no partial credit.

## Tests run (targeted, built and run on the pinned head)

The author's sandbox reported NOT BUILT / NOT TESTED (no C++ toolchain). This job built the
unit-test binary in a detached worktree at the pinned head
(`./autogen.sh`; `./configure --without-gui --disable-wallet --with-boost=/opt/homebrew`;
`make -j8 test/test_omnicore` in `src/`) and ran the targeted suites. Observed:

| Suite / case | Result |
|---|---|
| `omnicore_overflow_guards_tests` (10 cases, incl. the new one) | **No errors detected** (exit 0) |
| `sendtomany_invalid_middle_entry_rejected_whole` (new) | Entered and left cleanly, ~26 ms |
| `sendtomany_wrapped_total_rejected_unconditionally` | passed |
| `sendtomany_zero_and_multi_entry_overflow_rejected` | passed |
| `sendtomany_multi_entry_exact_max_valid` | passed |
| `omnicore_parsing_c_tests` (incl. upstream's `sendtomany_total_overflow_no_wrap`) | **No errors detected** |

### Canonical variant required by the job — observed

A Send-to-Many payload with an invalid middle entry must be refused whole, not partially
applied. The new case drives exactly this: three entries (valid 10, invalid middle, valid
10) in two variants — zero middle entry and `INT64_MAX + 1` middle entry (negative as
`int64_t`). Both return `PKT_ERROR_SEND_MANY - 23` and the test asserts the sender (100)
and all three receiver balances (0) are unchanged. The suite passing means the first valid
entry was not credited before the refusal — no partial application, observed end-to-end
through `interpretPacket()`.

### Mutation check (checklist item 12) — observed, not just by construction

In the throwaway worktree, the per-entry gate at `src/omnicore/tx.cpp:2009`
(`amount == 0 || MAX_INT_8_BYTES < amount`) was neutralized and the binary rebuilt: the
zero-middle case then reached the move loop and aborted on
`assert(update_tally_map(...))` (`tx.cpp:2050`), failing
`sendtomany_invalid_middle_entry_rejected_whole` with SIGABRT — exactly the failure the PR
pack predicted. The file was restored byte-identical, the binary rebuilt, and the full
`omnicore_overflow_guards_tests` suite passes again. Deleting the critical check fails the
test, as required.

## Security checklist (item by item)

This PR changes only a unit test plus documentation; no production, consensus, script, or
state code is touched. Items marked PASS below describe the pre-existing behaviour on
`main` that the identical-code comparison and the tests pin, not new behaviour this PR
introduces.

1. **Balances belong to addresses not coins; absolute CLTV not CSV** — N/A. No timelock,
   script, or balance-ownership change.
2. **Mainnet Omni ignores witness outputs (P2PKH/P2SH only; reject Exodus/lock/empty)** —
   N/A. No destination handling changed; in the identical code, per-entry amount
   validation runs before destination lookup for the same entry, unchanged from upstream.
3. **Reorg/rollback of every credit** — N/A for the change; supporting observation: a
   refused transaction moves no balances at all (asserted in the new test), so there is no
   new credit for a reorg to roll back. Existing credit rollback paths are untouched.
4. **Replay of deposits/bundles/leaves** — N/A. No deposit, bundle, or signature surface
   is touched.
5. **Nullifiers/seeds bound to the note** — N/A. No shielded code is touched.
6. **Anchors checked against real roots** — N/A. No shielded code is touched.
7. **Network bound and compared** — N/A. No network value is introduced; the test fixture
   keeps the sibling cases' params handling.
8. **Untrusted counts capped before allocating** — PASS (verified in the identical code):
   `numberOfSTMReceivers` is a single byte read from the payload, and
   `pkt_size < (9 + (numberOfSTMReceivers * (1 + 8)))` is checked before the entry loop
   appends anything to `outputValuesForSTM`.
9. **Crash consistency — reserve before broadcast** — PASS. Refusal returns before any
   tally update; nothing is broadcast or released on the error path, and the new test
   asserts all balances are unchanged after refusal.
10. **Bounds at 0xffff / i64::MAX / zero** — PASS. Zero, `INT64_MAX`, `INT64_MAX + 1`,
    `UINT64_MAX` (negative signed), exact-max sums, and wrapping sums are each pinned by a
    named passing case: the new middle-entry case (zero and `INT64_MAX + 1`), plus
    pre-existing `sendtomany_zero_and_multi_entry_overflow_rejected`,
    `sendtomany_multi_entry_exact_max_valid`, `sendtomany_wrapped_total_rejected_unconditionally`,
    and upstream's `sendtomany_total_overflow_no_wrap`. There is no 16-bit count in this
    payload format, so the `0xffff` sub-case is N/A.
11. **Exact script push encodings, OP_FALSE empty push, pinned preimage sizes** — N/A. No
    script construction is changed; the payload is built by the existing
    `CreatePayload_SendToMany` helper, untouched.
12. **Mutation check — deleting a critical increment fails a test** — PASS, observed (see
    above): neutralizing the per-entry gate makes the new test abort in the move loop.

## Scope and limits of this evidence

- Only the two targeted suites above were run; no full unit suite and no functional tests.
- The equivalence claim covers upstream #1340's two functions only. It does not re-open
  #1341 (Class C payload limit) or any other Omni surface.
- Wire amounts are unsigned 8-byte values; the "negative as signed" cases are the same
  encodings above `INT64_MAX`, refused by the same gate — there is no separate signed
  field to diverge.
