# QA evidence pack — PR #511 (reversible sends rebuild)

Verdict-ready evidence pack for PR #511 in `mastercoin-MSC/mastercoin-core`.
Docs only: this pack does not modify PR #511 or its branch, and nothing has
been posted on the PR. The verdict of record is Muse's, issued from this pack.

## Pinned head and base

- PR #511 head branch: `muse/20261219-1133-reversible-sends-repair`
  (opened by seat job `20261219-1133`, per the task brief).
- Pinned head: `aa5cd888228859a624a536e0c4c3850fefc128ab`
  ("omnicore: repair savings persistence port to maintained (drop peg-state
  leftovers, FILETYPE_SAVINGS enum, 5-column balances)").
- Actual base in the fetched refs: `origin/maintained` at
  `8e4d36fe350b6553a6f2ab8e7fe5f4689f91baf3` (merge of PR #208). The merge-base
  of the head with both `maintained` and current `main` is that same commit.
  Current `main` at pack time is `53b113058359c8475429d6c1fd13649643166210`.
- PR #511 is therefore **not based on current `main`**. It is a port onto the
  old `maintained` tip, which predates the pegged-currency merge on `main`
  (no `FEATURE_PEGGED`, no `BOND_RESERVE`/`REDEEM_RESERVE`, `DB_VERSION 9`).
- 9 commits over the base, 15 files changed, 1059 insertions, 5 deletions:

  | Commit | Subject |
  |---|---|
  | `4edd347968` | savings scaffolding `FEATURE_SAVINGS=23`, `MSC_SAVINGS_BLOCK`, `SAVINGS_RESERVE` tally |
  | `3f0bb771c6` | Type 10/11 savings payload constructors |
  | `c496f693c6` | savings state module (REVERSIBLE-SENDS s.5.2) |
  | `2295a0770d` | Type 10/11 savings interpreters (s.4.1/s.4.2) |
  | `c26df4335d` | savings block-begin processing and state clear wiring (s.5.3/s.5.4) |
  | `435d1bbadd` | Type 0 v1 reversible Simple Send (s.4.3) |
  | `62ba13b486` | savings state persistence `FILETYPE_SAVINGS` (s.5.4) |
  | `746ae1fdc3` | consensus hash Stage 7 savings entries (s.6) |
  | `aa5cd88822` | repair savings persistence port to maintained |

- Files: `src/Makefile.omnicore.include`, `consensushash.cpp`,
  `createpayload.{cpp,h}`, `omnicore.{cpp,h}`, `persistence.cpp`,
  `rules.{cpp,h}`, `savings.{cpp,h}` (new), `tally.h`, `tx.{cpp,h}`,
  `validationinterface.cpp`. No docs, no tests, no RPC files.

## PR #501 outstanding list, item by item

PR #501's branch for comparison is `muse/20261219-0832-reversible-sends`
(head `3a472d2270`, based on newer `main` at `2a709dd0b9`): 16 commits,
26 files, 2038 insertions. It carries the full change set including the RPC
surface (s.9), the s.7 plain-send intercept, the OPEN-4 sweep hook, a
functional test, and tally/rules test updates. PR #511 does not carry those
commits over; it stops at the consensus core (s.4–s.6).

| Item | Evidence | Result |
|---|---|---|
| `DB_VERSION` bump | Head keeps `DB_VERSION 9` (`src/omnicore/omnicore.h:38` on the head; unchanged from `maintained`). The balances reader accepts legacy 4-column lines and the writer always writes 5 columns (`persistence.cpp`, `write_msc_balances` / `savingsReserved = (curBalance.size() == 5) ? … : 0`). Spec s.5.4 step 1 offers exactly this choice (legacy-accepting reader *or* bump 9→10), and s.5.4's coordination note says whichever of peg/savings merges second adjusts `DB_VERSION`. On current `main`, `DB_VERSION` is already 10 (pegged, commit `fbbb3c1d94`, which bumped despite a compatible reader). Merging #511 as-is inherits 10 from `main`; there is no savings bump to 11. | **Partially closed / needs maintainer ruling.** Defensible on its own `maintained` base under the spec's legacy-reader branch, but not closed against `main`: no coordinated bump, and the 5-column assumption is stale against `main`'s 6-column balances format (PR #501 correctly writes 7 columns and accepts 4/6/7). |
| FEATURE-GATES regeneration | The head changes zero documentation files. Running `contrib/mastercoin/tools/feature_gate_inventory.py --check` against a clean checkout of the pinned head exits 1 with `DRIFT`: generated inventory has 34 gates vs 32 in `doc/mastercoin/FEATURE-GATES.md`, adds `MSC_SAVINGS_BLOCK \| FEATURE_SAVINGS (23) \| NEVER (INT_MAX) mainnet/testnet, 0 regtest`, disposition `UNDECIDED` / "Missing Phase 1 disposition entry". Controls run the same way: `main` is in sync (33 gates, exit 0); the `maintained` base already drifts (33 generated vs 32 filed, pre-existing `QSB_ID_V2_BLOCK` gap). | **FAIL — not regenerated.** #511 adds a gate and does not regenerate; it also stacks new drift on top of the base's pre-existing drift. A rebase to `main` would need a fresh regeneration (34 gates) including a Phase 1 disposition for `MSC_SAVINGS_BLOCK`. |
| Missing try/catch hardening | New parser `input_savings_string` (`src/omnicore/persistence.cpp`) checks field counts (12 for `M|`, 10 for `P|`) but then calls `boost::lexical_cast` unguarded. The established pattern on `main` is `input_peg_state_string` (`persistence.cpp:451-500` on `main`), which wraps all casts in `try { … } catch (const boost::bad_lexical_cast&) { return -1; }`. No `try`/`catch` appears anywhere in the #511 diff; #501's copy of the same parser has the same gap. A malformed numeric field in a state file therefore throws out of state loading instead of returning the parser's `-1` error path. | **FAIL — not done.** Carried over unchanged from #501. Fix is mechanical: wrap the `M|`/`P|` bodies matching the peg parser, ideally with the peg parser's value checks (non-empty addresses, positive amounts) as well. |
| Spec audit | Spec `doc/mastercoin/design/REVERSIBLE-SENDS.md` is byte-identical on `maintained`, `main`, #501 and #511 (no doc diffs anywhere). Implementation coverage on the head: s.4.1/s.4.2 interpreters and logic (`tx.cpp` `interpret_SavingsMark/Compromised`, `logicMath_SavingsMark/Compromised`), s.4.3 Type 0 v1 (`logicMath_SimpleSendReversible`), s.5.1 tally (`SAVINGS_RESERVE`), s.5.2 state module (`savings.{h,cpp}`), s.5.3 block-begin (`ProcessSavingsBlockBegin`), s.5.4 persistence with invariant check, s.6 consensus-hash Stage 7 — all present. Missing: s.7 interaction matrix — plain sends from savings-marked addresses are not intercepted and `PKT_ERROR_SAVINGS -29` is never returned anywhere in `src/`; s.9 RPC surface — no payload-constructor RPCs, wallet send RPCs, read RPCs, tx decode, or REST balance fields (all present in #501, all absent here); s.12 OPEN-4 — the rate-limit hook in the `COMPROMISED_SWEEP` path is a comment-only stub ("The rate-limit state module is not yet on this branch"); s.4.4's planned `errors.h` mapping is absent. | **FAIL — audit not closed.** The core consensus sections are implemented, but three spec areas present in #501 (s.7, s.9, s.12 hook) were dropped in the rebuild, so the claim that #511 "carries over the change set from PR #501" is not accurate for the head as fetched. |
| `savings_tests.cpp` presence and coverage | No `savings_tests.cpp` exists on the head (or on #501), no entry in `src/Makefile.omnitest.include`, and — unlike #501 — no functional test either (`test/functional/omni_savings_reversible.py` and its `test_runner.py` entry are absent) and no tally/rules test updates. Worse, the head adds the `{MSC_TYPE_SIMPLE_SEND, MP_TX_PKT_V1, …, MSC_SAVINGS_BLOCK}` restriction row without #501's `rules_txs_tests.cpp` fix. By the code in `IsTransactionTypeAllowed` (`rules.cpp`): at `MAX_BLOCK` (== `NEVER_ACTIVATED_BLOCK` == `INT_MAX`) the v1 row now returns true for MSC, and test-ecosystem properties return true immediately — so the existing `simple_send_restrictions` checks `!IsTransactionTypeAllowed(MAX_BLOCK, MSC, SIMPLE_SEND, V1)` and `!IsTransactionTypeAllowed(MAX_BLOCK, TMSC, SIMPLE_SEND, V1)` should now fail. That is a prediction from reading the code (no C++ toolchain in this sandbox to run the suite), corroborated by #501 having had to change exactly those assertions (commit `43cca0b4db`). | **FAIL — absent.** No new savings/reversible coverage of any kind, and an existing unit test is left expecting pre-feature behaviour. |
| DCO sign-off on every commit | All 9 commits on the head carry `Signed-off-by:` (8× `Muse <muse@mastercoin.org>`, tip `aa5cd88822` by Antony Vo). For contrast, #501's tip `3a472d2270` has no sign-off (its other 15 commits do). | **PASS.** The one outstanding item #511 genuinely closes — by rebuilding rather than carrying #501's unsigned tip. |

## Additional findings from the full-diff read

1. **The pinned head does not compile.** In `src/omnicore/validationinterface.cpp`,
   `BeginProcessTx` gained a stray closing brace (introduced in `c26df4335d`):

   ```cpp
       eraseExpiredCrowdsale(pindex);
       }
       ProcessSavingsBlockBegin(pindex->nHeight);
   }
   ```

   The extra `}` closes the function, leaving the call at file scope with an
   undefined `pindex` and an unmatched final brace. #501's version of the same
   hunk is correct. This alone makes the head unbuildable.
2. **Enum/format collisions against `main` if merged or rebased naively.**
   `SAVINGS_RESERVE = 5` collides with `main`'s `BOND_RESERVE = 5`
   (`REDEEM_RESERVE = 6`); #501 correctly appends `SAVINGS_RESERVE = 7`.
   Balances persistence is 5 columns here vs 6 on `main` (7 in #501).
   `FEATURE_SAVINGS = 23` itself is collision-free against `main`
   (`FEATURE_PEGGED = 22`), but the head tree has no pegged feature at all,
   and the `FEATURE_SAVINGS` doc comment in `rules.h` still carries the
   misplaced pegged-currencies `//!` line above it.
3. **Port artifacts:** dead double `break;` statements after the
   `FEATURE_AMOUNTBOUNDS` cases in `rules.cpp` (×3) and after
   `FILETYPE_MDEXORDERS` in `persistence.cpp` (×2). Harmless, but they show
   the port was not cleaned up.
4. **What is sound:** strict packet sizes (10 / 20 / 37 bytes), window range
   checks, compromised-address guards, pending-send cap
   (`MAX_PENDING_SENDS_PER_ADDRESS = 256`), deterministic `std::map`
   iteration and consensus-hash ordering, the post-load
   `SAVINGS_RESERVE` invariant check, and activation params
   (`MSC_SAVINGS_BLOCK`: NEVER on mainnet/testnet/signet, 0 on regtest;
   window bounds 6–12960, change delay 144; regtest 1–12960 / 5). The
   consensus-core logic reads coherently against spec s.4–s.6. The problem
   is the port, the dropped change set, and the unfinished items — not the
   underlying design. (Static read only; nothing was built or run.)

## CI state and mergeability

- **GitHub CI could not be confirmed from this sandbox** (no network access
  to github.com and no `gh` use, per the job guardrails). This pack does not
  claim a checks-tab result for the pinned head. The maintainer/host should
  read the actual checks on `aa5cd88822` before acting.
- Local evidence says CI on this head cannot be green if it ran the C++
  build: finding 1 is a compile error in `validationinterface.cpp`, and the
  `rules_txs_tests` reasoning above predicts a unit-test failure even once
  the brace is fixed. Treat "CI state: unverified from here, expected red"
  as the honest summary.
- **Mergeability into current `main`: conflicts.** `git merge-tree
  --write-tree origin/main aa5cd88822` reports content conflicts in 8 files:
  `consensushash.cpp`, `omnicore.cpp`, `persistence.cpp`, `rules.cpp`,
  `rules.h`, `tally.h`, `tx.cpp`, `validationinterface.cpp`. (Against its
  own `maintained` base it is conflict-free by construction.) For
  contrast, #501's branch merges into the same `main` with a single conflict
  (`test/functional/test_runner.py`).
- PR #511's GitHub base could not be inspected from here; if it targets
  `main`, GitHub will show the same conflicts. If it targets `maintained`,
  merging it there would land the feature on a branch `main` has moved
  beyond, with the collisions in finding 2 waiting at the next sync.

## Recommended verdict

**BLOCK — request changes; do not merge PR #511 as pinned, and do not treat
it as closing PR #501's outstanding list.** One item of six is closed
(DCO). The rebuild is a partial, stale-base port that drops #501's RPC
surface, s.7 intercept, functional test and test fixes, does not compile,
conflicts with `main` in 8 files, and leaves `DB_VERSION` coordination,
FEATURE-GATES regeneration, try/catch hardening, the spec-audit gaps and
`savings_tests.cpp` untouched.

Suggested path to a mergeable PR, in order:

1. Rebase/rebuild onto current `main` (or revive #501's branch, which is
   already based there and merges with one conflict), resolving the tally
   enum (`SAVINGS_RESERVE = 7` after pegged reserves) and 7-column balances
   format as #501 already does.
2. Fix the `BeginProcessTx` brace; drop the dead double-`break;` artifacts.
3. Add try/catch hardening to `input_savings_string` matching
   `input_peg_state_string`, with value checks.
4. Decide and record the `DB_VERSION` question against `main` (bump to 11
   or documented legacy-reader rationale kept in sync with the 7-column
   format).
5. Regenerate `doc/mastercoin/FEATURE-GATES.md` (34 gates) and add the
   `MSC_SAVINGS_BLOCK` Phase 1 disposition.
6. Restore the dropped change set: s.7 intercept (`-29`), s.9 RPC surface
   and REST fields, s.12 OPEN-4 hook (real implementation, not the comment
   stub), functional test.
7. Add `savings_tests.cpp` covering Types 10/11, Type 0 v1, clawback,
   early-finalize, sweep, expiry, persistence round-trip and the invariant
   check; carry the tally/rules test updates so the existing suite passes.
8. Re-verify: build + `test_omnicore` + the savings functional test on the
   exact new head, then fresh independent QA. As a consensus-touching
   change it will still need maintainer approval and the two-verdict rule
   satisfied on the final head.

Discrepancies stated plainly: the brief describes #511 as carrying over
#501's change set and closing its list; the fetched head does neither,
except for DCO. If a newer #511 head exists on GitHub than the fetched
`aa5cd88822`, this pack must be re-run against that head before any verdict
is relied on.
