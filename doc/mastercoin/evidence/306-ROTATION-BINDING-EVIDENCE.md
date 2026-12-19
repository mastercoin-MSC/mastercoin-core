# #306 rotation-binding evidence pack — PR #494

Verdict-ready evidence for the rotation-binding follow-on to the
shielded force-exit module: a shielded note that changed hands can
be re-bound to its rotated vault so that its pre-positioned exit
survives circulation (FORCE-EXIT ss9.4). This pack records what was
run, on exactly which code, with the commands and outputs observed.
It makes no merge recommendation; it exists so the verdict of
record (and the Bloqarl reply held on it) can cite observed
behaviour rather than the PR's own claims.

## Subject under test (pinned)

| Item | Value |
|---|---|
| PR | [#494](https://github.com/mastercoin-MSC/mastercoin-core/pull/494) `feat(shielded): rotation binding — re-bind a note to its rotated vault (#306, N1 follow-on)` |
| State at test time | OPEN, draft (`isDraft: true`), opened 2026-12-19T10:37:09Z by `voantony` from this seat |
| Head branch | `muse/20261219-0520-306-rotation-binding` (contains `rotation`, as specified) |
| **Pinned head** | `8d87f3f1fb443222372f145e63cdcee5a8e1074e` |
| Head parent | `5ecd32d34258f4f2dee55b765a5198fef08f7911` (pre-merge tip of the #416 branch `muse/20261217-306-force-exit-build`; see D1) |
| Base ref | `main`; PR-API base SHA `2a709dd0b9eaebff599df62b87d6fa4ffde04e10` (the #416 merge commit) |
| `main` at test time | `e2d2bf6f9127e649c19d95aeb773365e59bdf0a8` |
| Merge-base(main, head) | `5ecd32d34258f4f2dee55b765a5198fef08f7911` |
| Diff vs merge-base | 3 files, +715/-1: `doc/mastercoin/design/FORCE-EXIT.md` (+13), `rust/crates/mastercoin-shielded/src/force_exit.rs` (+263/-1), `rust/crates/mastercoin-shielded/tests/rotation_binding.rs` (+440, new) |
| Force-exit base | PR [#416](https://github.com/mastercoin-MSC/mastercoin-core/pull/416) MERGED 2026-12-19T10:27:46Z, merge commit `2a709dd0b9eaebff599df62b87d6fa4ffde04e10` |
| PR CI at test time | mergeable `true` / `clean`; all 7 checks pass (Workspace macos/ubuntu/windows, Shielded Layer poc-rs ubuntu/windows, build-and-test-qt, shielded-tests) via `gh pr checks 494` |
| DCO | head commit carries `Signed-off-by: Antony Vo <antonyvo@Antonys-MacBook-Pro.local>` |

How the PR was found (no PR number was given in the job): the only
open PR whose branch or title contains `rotation`, opened 19 Dec
2026, implementing rotation binding over the #416 force-exit
module:

```sh
gh pr list --repo mastercoin-MSC/mastercoin-core --state open --limit 100 \
  --json number,title,headRefName,isDraft,createdAt,url,headRefOid
# -> {'createdAt': '2026-12-19T10:37:09Z',
#     'headRefName': 'muse/20261219-0520-306-rotation-binding',
#     'headRefOid': '8d87f3f1fb443222372f145e63cdcee5a8e1074e',
#     'isDraft': True, 'number': 494, ...}
gh pr view 494 --repo mastercoin-MSC/mastercoin-core \
  --json number,title,isDraft,state,headRefName,headRefOid,baseRefName,createdAt,url,author,body
gh pr view 416 --repo mastercoin-MSC/mastercoin-core \
  --json number,title,state,mergedAt,mergeCommit,headRefName,baseRefName,url
# -> 416: state MERGED, mergedAt 2026-12-19T10:27:46Z,
#    mergeCommit 2a709dd0b9eaebff599df62b87d6fa4ffde04e10
```

## Method

All runs were made 2026-12-19 (Mac seat, macOS 27.3 Darwin arm64,
cargo/rustc 1.100.1, Python 3.15.3) in a **separate worktree of
the pinned head**. The rotation PR's branch was not checked out,
committed to, or otherwise modified (`git worktree add` at the
detached pinned SHA; the temporary probe file below was untracked
and was deleted afterwards, leaving that worktree clean — verified
with `git -C rotation-head status --short`, empty output).

```sh
git clone https://github.com/mastercoin-MSC/mastercoin-core.git repo
git -C repo fetch origin muse/20261219-0520-306-rotation-binding main
git -C repo worktree add ../rotation-head 8d87f3f1fb443222372f145e63cdcee5a8e1074e
git -C rotation-head rev-parse HEAD
# -> 8d87f3f1fb443222372f145e63cdcee5a8e1074e
```

Evidence comes in two layers, kept distinct throughout:

1. **The PR's own tests** (`--test rotation_binding`, 6 tests),
   re-run here so the counts are this seat's observation, not a
   quote of the PR body.
2. **Independent evidence probes** written for this pack
   (`rotation_evidence_probe.rs`, 6 tests, full source in
   Appendix A). They were placed temporarily at
   `rust/crates/mastercoin-shielded/tests/rotation_evidence_probe.rs`
   in the pinned-head worktree, run, then removed before the
   Case-5 full-suite run (so Case 5 numbers are the PR's code
   alone). The probes deliberately strengthen the PR's tests
   where the acceptance wording demands more than the PR asserts:
   exact payout arithmetic (the PR asserts only `payout > 0`),
   spend-via-mining as well as spend-via-import, stepwise
   liveness after each leg of a double rotation, and two
   adversarial layering probes (1b, 3c).

The model under test is the Rust `mastercoin-shielded` crate's
force-exit module (`force_exit.rs`): `BindingRegistry::rotate`,
`plan_note_rotation`, `ExitLedger::import_confirmed_exit`, and the
`L1Harness` UTXO model. No live L1/regtest run is part of this
pack (see "Not covered").

Fixture amounts used by the probes: one note bound to one vault
of denomination 100,000 sats. The unilateral-exit payout is fixed
arithmetic (`build_unilateral_exit`, `force_exit.rs:638-645`):
`fee = 180 * fee_rate`, `payout = denomination - fee - 1_000`
(CPFP anchor). At the probe fee rate of 2 sat/vB the exact
expected payout is therefore **100,000 - 360 - 1,000 = 98,640
sats**. "Pays the exact amount" (Case 2) is judged against that
figure.

## Summary

| Case | Requirement | Result |
|---|---|---|
| 1 | Exit against OLD vault after rotation refused | **PASS** (L1 leg has a stated precondition; see probe 1b / D3) |
| 2 | Exit against NEW vault pays the exact amount | **PASS** — 98,640 sats exactly |
| 3 | Already spent/exited, then rotated: not revivable | **PASS** under the recording ledger (caller-supplied-ledger caveat; see probe 3c / D4) |
| 4 | Double rotation A→B→C: exactly one live exit at each step, current vault only | **PASS** at each step |
| 5 | Existing module suite + shielded mirror check | **PASS** — 128 passed / 0 failed / 2 ignored outside sandbox; mirror 12/12 parity |

No case failed. Four discrepancies/qualifications between the
PR's claims and observed behaviour are recorded in the
Discrepancies section; none of them is a failing acceptance case,
and two (D3, D4) are preconditions of the modelled API that the
verdict should be aware of when quoting the PR's one-line claims.

---

## Case 1 — exit against the OLD vault after a rotation: refused

Requirement: after a rotation, an exit against the old vault must
be refused. Observed at both layers of the module: shielded-side
import of a confirmed old-vault exit fails with `BindingMismatch`
(no live bound pair), and L1-side mining of the stale package
fails with `BackingSpent` once the rotation spend has consumed
the old UTXO (the refusal spends nothing in either case).

### Commands

```sh
export PATH="$HOME/.cargo/bin:$PATH"; cd rotation-head
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test rotation_binding -- --exact \
  exit_against_old_vault_refused_after_rotation_new_vault_works
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test rotation_evidence_probe -- --exact --nocapture \
  probe_case1_exit_against_old_vault_after_rotation_is_refused
```

### Output (observed)

```
test exit_against_old_vault_refused_after_rotation_new_vault_works ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out

running 1 test
EVIDENCE case1 import(old) = Err(BindingMismatch)
EVIDENCE case1 mine(old_pkg) after L1 rotation spend = Err(BackingSpent)
test probe_case1_exit_against_old_vault_after_rotation_is_refused ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out
```

**PASS.**

### Probe 1b (layering precondition, recorded plainly)

`mine_unilateral_exit` consults the spent ledger and the UTXO
set, not the `BindingRegistry`. So a *registry-only* rotation —
without the L1 rotation spend that consumes the old vault UTXO —
leaves the old package still spendable at the L1 layer. This does
not contradict the modelled flow (a rotation *is* an L1 spend of
the old vault; the PR's own Case-1 test performs that spend
explicitly), but "exit against the old vault is refused" is
unconditional only at the import/registry layer; at the L1 layer
it holds from the moment the rotation spend lands.

```sh
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test rotation_evidence_probe -- --exact --nocapture \
  probe_case1b_registry_rotation_without_l1_spend_leaves_old_exit_l1_spendable
```

```
EVIDENCE case1b mine(old_pkg), old UTXO still funded = Ok(ExitTx {
  ... payout_sats: 98640, anchor_sats: 1000, fee_sats: 360, ... })
test probe_case1b_... ... ok
```

## Case 2 — exit against the NEW vault after the same rotation: exact amount

Requirement: the exit against the new vault must pay the exact
amount. For the 100,000-sat fixture at 2 sat/vB the exact payout
is 98,640 sats (fee 360, anchor 1,000). The PR's own test asserts
only `tx.payout_sats > 0` (`rotation_binding.rs:196`), so the
exact figure is pinned by the independent probe. The fresh
package also carries the new pair-derived nullifier
(`derive_nullifier(note, new_outpoint)`, different from the old
package's), and a second exit under either pair is `DoubleClaim`
— exactly once.

### Commands

```sh
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test rotation_binding -- --exact \
  exit_against_old_vault_refused_after_rotation_new_vault_works
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test rotation_evidence_probe -- --exact --nocapture \
  probe_case2_exit_against_new_vault_pays_exact_amount
```

### Output (observed)

```
test exit_against_old_vault_refused_after_rotation_new_vault_works ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out

running 1 test
EVIDENCE case2 payout=98640 fee=360 anchor=1000 denom=100000 fee_rate=2
EVIDENCE case2 second mine(new)=DoubleClaim mine(old)=DoubleClaim
test probe_case2_exit_against_new_vault_pays_exact_amount ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out
```

**PASS** — payout exactly 98,640 sats, as required by the
module's own arithmetic; no second payment under either pair.

## Case 3 — already spent/exited, then rotated: not revivable

Requirement: a note that was already spent/exited, then rotated,
must not be revivable — its exit stays dead. Observed for both
ways a spend is recorded:

- **(a) Spent by shielded import** (`import_confirmed_exit` →
  `Ok(true)`): rotation refused with `DoubleClaim`; registry root
  unchanged, no superseded entry appended, live binding
  untouched; re-import of the same evidence is also `DoubleClaim`.
  This is the route the PR's own spent-note test covers.
- **(b) Spent by an actual mined L1 exit** (not covered by the
  PR's test): rotation under the recording ledger likewise
  `DoubleClaim`, and re-mining the old package is `DoubleClaim`.

### Commands

```sh
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test rotation_binding -- --exact \
  rotate_a_spent_note_is_refused_and_moves_nothing
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test rotation_evidence_probe -- --exact --nocapture \
  probe_case3_spent_note_cannot_rotate_or_revive
```

### Output (observed)

```
test rotate_a_spent_note_is_refused_and_moves_nothing ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out

running 1 test
EVIDENCE case3a rotate(import-spent) = Err(DoubleClaim)
EVIDENCE case3a re-import(old) = Err(DoubleClaim)
EVIDENCE case3b mined exit payout=98640
EVIDENCE case3b rotate(mined-spent) = Err(DoubleClaim)
EVIDENCE case3b re-mine(old) = DoubleClaim
test probe_case3_spent_note_cannot_rotate_or_revive ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out
```

**PASS.**

### Probe 3c (adversarial: caller-supplied ledger)

`BindingRegistry::rotate` checks spentness only in the
`ExitLedger` the caller passes (`force_exit.rs:1177-1182`). If a
caller hands it a fresh, uninformed ledger for a note that has
already exited, the *registry binding does move* — but the exit
still cannot be revived, because both spend-recording paths
check the ledger that actually recorded the spend:
`mine_unilateral_exit` refuses with `DoubleClaim` per-note, and
`import_confirmed_exit` into the spent ledger refuses with
`DoubleClaim`. The PR's claim "a note spent before rotation stays
spent and cannot rotate" is therefore true when rotation is given
the canonical spent ledger; the API itself does not bind the
registry to a canonical ledger.

```sh
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test rotation_evidence_probe -- --exact --nocapture \
  probe_case3c_rotation_under_fresh_ledger_after_spend
```

```
EVIDENCE case3c rotate(spent, FRESH ledger) ok=true
EVIDENCE case3c mine(new) in spent harness = Err(DoubleClaim)
EVIDENCE case3c import(new) into spent ledger = Err(DoubleClaim)
test probe_case3c_rotation_under_fresh_ledger_after_spend ... ok
```

## Case 4 — double rotation A → B → C: exactly one live exit at each step

Requirement: across a double rotation exactly one live exit
exists *at each step*, against the current vault only. The PR's
test verifies the end state; the probe additionally verifies the
intermediate step-B state before rotating on. Because importing
an exit spends the note, mid-sequence liveness is tested with
throwaway scratch ledgers (import succeeds/fails without
polluting the real sequence); the final leg is a real mined exit
at the exact amount. Observed:

- After A→B: exactly `[B]` resolves as live, leaf count still 1;
  scratch import A fails, B succeeds.
- After B→C: exactly `[C]` resolves, leaf count still 1,
  superseded history has 2 entries (A and B, audit-only);
  scratch imports A and B fail, C succeeds. Rotating back onto
  A, B, or the live C is refused in all three attempts.
- L1: mining A or B is `BackingSpent`; mining C pays exactly
  98,640 sats.

### Commands

```sh
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test rotation_binding -- --exact \
  rotate_twice_in_sequence_only_the_latest_binding_is_live
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test rotation_evidence_probe -- --exact --nocapture \
  probe_case4_double_rotation_exactly_one_live_at_each_step
```

### Output (observed; live outpoints abbreviated)

```
test rotate_twice_in_sequence_only_the_latest_binding_is_live ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out

running 1 test
EVIDENCE case4 stepB live=[Outpoint { tx_hash: [119, ...], vout: 0 }] leaves=1
EVIDENCE case4 stepC live=[Outpoint { tx_hash: [120, ...], vout: 0 }] leaves=1 superseded=2
EVIDENCE case4 rotate-back onto A/B/C all refused
EVIDENCE case4 mine(C) payout=98640 mine(A)=BackingSpent mine(B)=BackingSpent
test probe_case4_double_rotation_exactly_one_live_at_each_step ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out
```

(119 = 0x77, the B outpoint byte; 120 = 0x78, the C outpoint
byte — see Appendix A.)

**PASS** at each step, not only at the end state.

## Case 5 — existing module suite + shielded mirror check

### Full `mastercoin-shielded` suite

```sh
export PATH="$HOME/.cargo/bin:$PATH"; cd rotation-head
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded
```

Run *inside* the seat sandbox, the lib target reports exactly the
two failures the PR body discloses — nothing more:

```
test wallet_daemon::unified_addr_tests::wallet_http_backup_export_seed_and_restore_roundtrip ... FAILED
test wallet_daemon::unified_addr_tests::test_network_scoped_hrps_and_cross_network_rejection ... FAILED
called `Result::unwrap()` on an `Err` value: "bind 127.0.0.1:0: Operation not permitted (os error 1)"
test result: FAILED. 37 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out
```

(Cargo stops at the failing lib target in that configuration, so
the integration suites do not execute in the sandboxed run.)

The *same two* tests fail identically on the PR's parent commit
`5ecd32d34258...` (i.e. the #416 base, which has no
`rotation_binding.rs`), proving them pre-existing and unrelated
to this change rather than taking the PR's word for it:

```sh
git -C repo worktree add ../base-head 5ecd32d34258f4f2dee55b765a5198fef08f7911
cd base-head
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --lib wallet_daemon::unified_addr_tests
# -> test result: FAILED. 2 passed; 2 failed  (same two, same bind error)
```

Run *outside* the seat sandbox (loopback bind permitted), the
full package is green — 26 test-result lines (lib, 4 bins, 20
integration files, doc-tests), **128 passed, 0 failed,
2 ignored**, including `rotation_binding` at 6/6:

```
Running unittests src/lib.rs            ... 39 passed
Running tests/rotation_binding.rs       ...  6 passed
... (full per-binary list in Appendix B)
test result: ok  (every binary)
```

This matches the PR's verification claim exactly, including the
identity of the two sandbox-only failures.

### Shielded mirror check

```sh
python3 rotation-head/contrib/mastercoin/tools/check_shielded_mirror.py
# -> OK: 12 mirrored shielded modules in byte-for-byte parity   (exit 0)
python3 rotation-head/contrib/mastercoin/tools/check_shielded_mirror.py \
  --root rotation-head --json
# -> { "ok": true, "checked": ["bulletproofs.rs", "keccak.rs", "merkle.rs",
#      "pq_kem.rs", "secp256k1.rs", "sha256.rs", "shielded.rs",
#      "shielded_m2.rs", "shielded_v2.rs", "surjection.rs", "triptych.rs",
#      "wal.rs"], "drifted": [], "missing": [], "symlinks": [],
#      "unregistered": [], "registry_errors": [] }
```

Note for the verdict: `force_exit.rs` is **not** one of the 12
mirrored modules, so the mirror check constrains this PR only in
the negative sense (the change did not disturb any mirrored
module). It passes.

**Case 5: PASS.**

## Discrepancies between the PR's claims and observed behaviour

Stated plainly, in descending order of importance to the verdict.
None of these is a failing acceptance case.

**D1 — Provenance wording (PR body) is not literally true; the
effective diff is as claimed.** The PR body says the PR "is now
based directly on `main` with the identical one-commit diff". In
git ancestry the pinned head's parent is `5ecd32d34258...`, the
pre-merge tip of the #416 branch — not any `main` commit:

```sh
git log -1 --format="%H parents:%P" 8d87f3f1fb443222372f145e63cdcee5a8e1074e
# -> 8d87f3f1fb... parents:5ecd32d34258f4f2dee55b765a5198fef08f7911
git diff --stat 2a709dd0b9ea... 8d87f3f1fb...
# -> 4 files: the 3 rotation files PLUS doc/mastercoin/COHESION-AUDIT.md
#    absent at head (it exists on the main side of the #416 merge)
git merge-base origin/main 8d87f3f1fb...   # -> 5ecd32d34258...
git diff --stat origin/main...8d87f3f1fb...
# -> exactly 3 files, +715/-1
```

Because `5ecd32d...` is an ancestor of `main` via the #416 merge,
GitHub's diff against `main` is exactly the claimed one-commit
rotation change and the PR is mergeable/clean. But a reader who
checks out the head tree is *not* looking at "`main` plus one
commit", and evidence (like this pack) must pin the head SHA
rather than assume the base. All runs above were on the pinned
head tree, so the behavioural evidence is unaffected.

**D2 — Exact-amount behaviour is real but is not asserted by the
PR's own tests.** Commit message and body claim the new pair
"imports/exits exactly once" and the fresh package is a working
exit; the shipped test asserts only `tx.payout_sats > 0`
(`rotation_binding.rs:196`). The exact payout (98,640 sats for
the 100,000-sat / 2 sat-vB fixture) had to be pinned by this
pack's probe (Case 2, Case 4). A regression that paid, say, 1 sat
would pass the PR's suite. Behaviour observed: correct today.

**D3 — "Exit against the old vault is refused" needs its layer
stated.** At the registry/import layer the refusal is immediate
and unconditional (`BindingMismatch`). At the L1 layer the
refusal is `BackingSpent`, which exists only once the rotation
spend has consumed the old UTXO; a registry-only rotation leaves
the old package L1-spendable (probe 1b). In the intended flow
rotation necessarily includes that spend — the PR's test models
it explicitly — so this is a claim-scoping note, not a
counterexample to the flow. Any verdict wording quoted
externally (e.g. in the Bloqarl reply) should say "once the
rotation is spent/confirmed, the stale exit is void", not merely
"after rotation".

**D4 — "A note spent before rotation … cannot rotate" is
conditional on the ledger argument.** `rotate` consults only the
`ExitLedger` instance it is handed. Handed a fresh ledger, the
binding of an already-exited note does move (probe 3c); the
protection that then remains is that both spend-recording paths
(mine, import) refuse per-note against the ledger that recorded
the spend, so funds cannot be paid twice *within a state that
saw the first spend*. Production wiring must therefore guarantee
rotation is always given the canonical spent ledger; the module
itself does not enforce that (the registry and the ledger are
separate caller-held values).

**D5 — Minor test duplication (cosmetic).**
`rotate_to_a_vault_the_holder_does_not_control_is_refused`
asserts the same-outpoint refusal twice with identical arguments
(`rotation_binding.rs:351-360`). No behavioural impact; the
"6 tests" claim is accurate (6 test functions, re-run here at
6/6 both individually and in the full suite).

Claims checked and found **accurate**: six new tests with the
names and coverage listed in the PR body (all six re-run
individually, 6/6); full `mastercoin-shielded` suite green
outside the sandbox (128/0/2) with exactly the two named
`wallet_daemon` socket-bind failures inside it, and those two
failures reproduced byte-identically on the parent commit
(pre-existing, as claimed); diff confined to
`force_exit.rs`, its test file and one `FORCE-EXIT.md` paragraph
(no `src/` or consensus surface, as claimed); in-place leaf move
with stable index/leaf count and audit-only superseded history
(`rotation_moves_the_one_live_binding_and_mints_a_fresh_exit`,
plus probe Case 4); holder-only authorisation
(`rotate_without_the_old_holders_authority_is_refused`, re-run);
refusal to rotate to a vault naming anyone but the stated holder
(`rotate_to_a_vault_the_holder_does_not_control_is_refused`,
re-run); DCO sign-off present on the head commit.

## Not covered by this pack

- **Live L1 behaviour.** All L1 observations are through the
  crate's `L1Harness` UTXO model (the same model the PR's tests
  use), plus the pure `build_unilateral_exit` arithmetic. No
  `omnicored`/regtest run, no real vault script spend, and no
  reorg/finality behaviour was exercised here; those belong to
  the supersession-drill/regtest evidence line, not to this
  registry change, which touches no L1 serialisation.
- **Cryptographic identity.** Holder "authority" in this module
  is modelled as synthetic-pubkey equality (as throughout
  `force_exit.rs`), not signature verification. The probes
  therefore evidence the registry's authorisation *logic*, not
  signature soundness.
- **Concurrency.** `rotate` is a single `&mut` check-then-mutate
  operation; no concurrent-registry access was tested (none is
  representable in the single-threaded harness).
- **Interaction with other open #306 branches** (e.g. the L1
  serialisation follow-on). Evidence is for PR #494's pinned
  head alone, against the #416 module as merged.

## Appendix B — full-suite per-binary results (outside sandbox)

Pinned head `8d87f3f...`, command as in Case 5. Totals:
**128 passed, 0 failed, 2 ignored** across 26 result lines.

```
unittests src/lib.rs                              39 passed
unittests src/bin/mastercoin-shielded-bridge.rs    5 passed
unittests src/bin/mastercoin-shielded-operator.rs  0 passed
unittests src/bin/mastercoin-shielded-pool.rs      0 passed
unittests src/bin/mastercoin-shielded-wallet.rs    0 passed
tests/adversarial_fuzz_harness.rs                  3 passed
tests/bridge_durable_state_e2e.rs                  2 passed
tests/bridge_min_conf_rescan.rs                    6 passed
tests/crypto_reference_kats.rs                     6 passed
tests/incremental_sync_and_batch_only_e2e.rs       3 passed
tests/native_btc_sbtc_bridge_e2e.rs                3 passed
tests/network_timing_equalization.rs               4 passed, 1 ignored
tests/p4_f8_production_hardening.rs                5 passed
tests/pool_and_wallet_e2e.rs                       2 passed
tests/privacy_full_stack_e2e.rs                    3 passed
tests/qa_findings_fix.rs                           8 passed
tests/qa_round2_fix.rs                             6 passed
tests/qsb_pegin_and_cli_quorum_e2e.rs              2 passed
tests/redteam_trio.rs                             12 passed
tests/rotation_binding.rs                          6 passed
tests/subaddress_e2e.rs                            5 passed
tests/timing_harness.rs                            0 passed, 1 ignored
tests/tor_operators_and_epoch_policy_e2e.rs        3 passed
tests/triptych_fs_and_p4_f7.rs                     3 passed
tests/wal_epoch_atomicity.rs                       2 passed
Doc-tests mastercoin_shielded                      0 passed
```

The PR's own rotation suite alone
(`--test rotation_binding -- --nocapture`):

```
running 6 tests
test exit_against_old_vault_refused_after_rotation_new_vault_works ... ok
test rotate_twice_in_sequence_only_the_latest_binding_is_live ... ok
test rotate_to_a_vault_the_holder_does_not_control_is_refused ... ok
test rotate_a_spent_note_is_refused_and_moves_nothing ... ok
test rotate_without_the_old_holders_authority_is_refused ... ok
test rotation_moves_the_one_live_binding_and_mints_a_fresh_exit ... ok
test result: ok. 6 passed; 0 failed; 0 ignored
```

The independent probes alone
(`--test rotation_evidence_probe -- --nocapture`, EVIDENCE lines
verbatim, order interleaved by the test harness):

```
EVIDENCE case1 import(old) = Err(BindingMismatch)
EVIDENCE case1 mine(old_pkg) after L1 rotation spend = Err(BackingSpent)
EVIDENCE case1b mine(old_pkg), old UTXO still funded = Ok(ExitTx { ... payout_sats: 98640, anchor_sats: 1000, fee_sats: 360, ... })
EVIDENCE case2 payout=98640 fee=360 anchor=1000 denom=100000 fee_rate=2
EVIDENCE case2 second mine(new)=DoubleClaim mine(old)=DoubleClaim
EVIDENCE case3a rotate(import-spent) = Err(DoubleClaim)
EVIDENCE case3a re-import(old) = Err(DoubleClaim)
EVIDENCE case3b mined exit payout=98640
EVIDENCE case3b rotate(mined-spent) = Err(DoubleClaim)
EVIDENCE case3b re-mine(old) = DoubleClaim
EVIDENCE case3c rotate(spent, FRESH ledger) ok=true
EVIDENCE case3c mine(new) in spent harness = Err(DoubleClaim)
EVIDENCE case3c import(new) into spent ledger = Err(DoubleClaim)
EVIDENCE case4 stepB live=[Outpoint { tx_hash: [119, ...], vout: 0 }] leaves=1
EVIDENCE case4 stepC live=[Outpoint { tx_hash: [120, ...], vout: 0 }] leaves=1 superseded=2
EVIDENCE case4 rotate-back onto A/B/C all refused
EVIDENCE case4 mine(C) payout=98640 mine(A)=BackingSpent mine(B)=BackingSpent
test result: ok. 6 passed; 0 failed; 0 ignored
```

## Appendix A — independent probe source

Reproduce Cases 1-4 by saving this file as
`rust/crates/mastercoin-shielded/tests/rotation_evidence_probe.rs`
in a worktree of the pinned head, running the per-case commands
above, and deleting it afterwards (it is evidence tooling, not
part of PR #494 and not proposed for merge).

```rust
//! INDEPENDENT EVIDENCE PROBES for PR #494 (rotation binding, #306).
//! Written by the evidence seat, not part of the PR. Each probe maps
//! to one numbered acceptance case in the 306 evidence job and prints
//! EVIDENCE lines under --nocapture. Non-obvious strengthening vs the
//! PR's own tests: exact payout arithmetic, spend-via-mining (not only
//! spend-via-import), stepwise liveness in the double rotation, and
//! two adversarial layering probes (1b, 3b).

use mastercoin_shielded::force_exit::*;

fn ops() -> [[u8; 33]; 3] {
    [synthetic_pubkey(b"ev-op1"), synthetic_pubkey(b"ev-op2"), synthetic_pubkey(b"ev-op3")]
}
fn holder(seed: &[u8]) -> [u8; 33] {
    synthetic_pubkey(seed)
}
fn op(byte: u8, vout: u32) -> Outpoint {
    Outpoint { tx_hash: [byte; 32], vout }
}
fn evidence(vault: Outpoint, nullifier: [u8; 32]) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&nullifier);
    ConfirmedExitEvidence::from_l1_observation(vault, payload).unwrap()
}

struct Fx {
    plan: PeginPlan,
    reg: BindingRegistry,
}
fn fixture(seed: u8, denom: u64) -> Fx {
    let plan = plan_direct_pegin(denom, holder(b"ev-holder-A"), ops(), 810_000, &[seed; 32]).unwrap();
    assert_pegin_mints_exit_alongside(&plan).unwrap();
    let pkg = &plan.exit_packages[0];
    let mut reg = BindingRegistry::new(0);
    reg.bind(&pkg.note_commitment, &pkg.vault_outpoint, pkg.vault.denomination_sats()).unwrap();
    Fx { plan, reg }
}
fn rotate(f: &mut Fx, ledger: &ExitLedger, old: &(Outpoint, VaultDescriptor), new_op: Outpoint,
          new_holder: [u8; 33], preimage: u8, authorizer: &[u8; 33]) -> Result<NoteRotation, ForceExitError> {
    let note = f.plan.exit_packages[0].note_commitment;
    plan_note_rotation(&mut f.reg, ledger, &note, old, new_op, new_holder, [preimage; 32], authorizer)
}
// Exact arithmetic of build_unilateral_exit (force_exit.rs:639-645):
// payout = denomination - 180*fee_rate - CPFP_ANCHOR_SATS(1_000).
fn expected_payout(denom: u64, fee_rate: u64) -> u64 {
    denom - 180 * fee_rate - 1_000
}

/// CASE 1: exit against the OLD vault after a rotation is refused,
/// at the import layer (BindingMismatch) and at the L1 layer once
/// the rotation spend consumed the old UTXO (BackingSpent).
#[test]
fn probe_case1_exit_against_old_vault_after_rotation_is_refused() {
    let mut f = fixture(101, 100_000);
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let mut ledger = ExitLedger::new();
    let new_op = op(0x71, 0);
    let nr = rotate(&mut f, &ledger, &(old_op, old_vault.clone()), new_op,
                    holder(b"ev-holder-B"), 71, &holder(b"ev-holder-A")).unwrap();

    let import_old = ledger.import_confirmed_exit(&f.reg, Some(&evidence(old_op, old_pkg.nullifier)));
    println!("EVIDENCE case1 import(old) = {:?}", import_old);
    assert_eq!(import_old, Err(ForceExitError::BindingMismatch));
    assert!(!ledger.is_note_spent(&old_pkg.note_commitment), "refused import spends nothing");

    let mut l1 = L1Harness::new(810_000);
    l1.fund_vault(old_op, old_vault.clone());
    l1.try_cooperative_spend(&old_op, true).unwrap(); // the L1 rotation spend
    l1.fund_vault(new_op, nr.rotation.new_vault.clone());
    l1.kill_all_operators();
    l1.advance_to(old_vault.cltv_height() + 10);
    let mine_old = l1.mine_unilateral_exit(&old_pkg, 2);
    println!("EVIDENCE case1 mine(old_pkg) after L1 rotation spend = {:?}", mine_old);
    assert_eq!(mine_old, Err(ForceExitError::BackingSpent));
}

/// CASE 1b (layering scope): registry rotation ALONE, without the
/// L1 rotation spend, does not stop L1 mining of the old package --
/// mine_unilateral_exit does not consult BindingRegistry. Records
/// the precondition on Case 1's L1 leg.
#[test]
fn probe_case1b_registry_rotation_without_l1_spend_leaves_old_exit_l1_spendable() {
    let mut f = fixture(102, 100_000);
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();
    let _nr = rotate(&mut f, &ledger, &(old_op, old_vault.clone()), op(0x72, 0),
                     holder(b"ev-holder-B"), 72, &holder(b"ev-holder-A")).unwrap();
    // NB: no cooperative spend -- old UTXO still funded.
    let mut l1 = L1Harness::new(810_000);
    l1.fund_vault(old_op, old_vault.clone());
    l1.kill_all_operators();
    l1.advance_to(old_vault.cltv_height() + 10);
    let mine_old = l1.mine_unilateral_exit(&old_pkg, 2);
    println!("EVIDENCE case1b mine(old_pkg), old UTXO still funded = {:?}", mine_old);
    assert!(mine_old.is_ok(), "documents L1 layer independence from the registry");
}

/// CASE 2: exit against the NEW vault after the same rotation pays
/// the EXACT amount: 100_000 - 180*2 - 1_000 = 98_640 sats.
#[test]
fn probe_case2_exit_against_new_vault_pays_exact_amount() {
    let mut f = fixture(103, 100_000);
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();
    let new_op = op(0x73, 1);
    let nr = rotate(&mut f, &ledger, &(old_op, old_vault.clone()), new_op,
                    holder(b"ev-holder-B"), 73, &holder(b"ev-holder-A")).unwrap();
    let new_pkg = nr.new_exit_package.clone();
    assert_eq!(new_pkg.nullifier, derive_nullifier(&old_pkg.note_commitment, &new_op));
    assert_ne!(new_pkg.nullifier, old_pkg.nullifier);

    let mut l1 = L1Harness::new(810_000);
    l1.fund_vault(old_op, old_vault.clone());
    l1.try_cooperative_spend(&old_op, true).unwrap();
    l1.fund_vault(new_op, nr.rotation.new_vault.clone());
    l1.kill_all_operators();
    l1.advance_to(old_vault.cltv_height() + 10);
    let tx = l1.mine_unilateral_exit(&new_pkg, 2).unwrap();
    println!("EVIDENCE case2 payout={} fee={} anchor={} denom=100000 fee_rate=2",
             tx.payout_sats, tx.fee_sats, tx.anchor_sats);
    assert_eq!(tx.payout_sats, expected_payout(100_000, 2));
    assert_eq!(tx.payout_sats, 98_640);
    assert_eq!(tx.fee_sats, 360);
    assert_eq!(tx.anchor_sats, 1_000);
    assert_eq!(tx.nullifier, new_pkg.nullifier);
    assert_eq!(tx.vault_outpoint, new_op);
    // Exactly once: second exit under either pair is a double claim.
    assert_eq!(l1.mine_unilateral_exit(&new_pkg, 2), Err(ForceExitError::DoubleClaim));
    assert_eq!(l1.mine_unilateral_exit(&old_pkg, 2), Err(ForceExitError::DoubleClaim));
    println!("EVIDENCE case2 second mine(new)=DoubleClaim mine(old)=DoubleClaim");
}

/// CASE 3: a note already spent/exited, then rotated, is not
/// revivable. Two spend routes: (a) shielded import of a confirmed
/// exit, (b) an actual mined L1 exit. Rotation must refuse under
/// the ledger that recorded the spend, move nothing, and the exit
/// stays dead on re-presentation.
#[test]
fn probe_case3_spent_note_cannot_rotate_or_revive() {
    // (a) spent via import
    let mut f = fixture(104, 100_000);
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let mut ledger = ExitLedger::new();
    assert_eq!(ledger.import_confirmed_exit(&f.reg, Some(&evidence(old_op, old_pkg.nullifier))), Ok(true));
    let root_before = f.reg.root();
    let rot = rotate(&mut f, &ledger, &(old_op, old_vault.clone()), op(0x74, 0),
                     holder(b"ev-holder-B"), 74, &holder(b"ev-holder-A"));
    println!("EVIDENCE case3a rotate(import-spent) = {:?}", rot);
    assert_eq!(rot, Err(ForceExitError::DoubleClaim));
    assert_eq!(f.reg.root(), root_before);
    assert_eq!(f.reg.bound_vault_for_note(&old_pkg.note_commitment), Some(old_op));
    assert!(f.reg.superseded_bindings().is_empty());
    let reimport = ledger.import_confirmed_exit(&f.reg, Some(&evidence(old_op, old_pkg.nullifier)));
    println!("EVIDENCE case3a re-import(old) = {:?}", reimport);
    assert_eq!(reimport, Err(ForceExitError::DoubleClaim));
    assert!(ledger.is_note_spent(&old_pkg.note_commitment));

    // (b) spent via an actual mined exit (L1Harness ledger is the
    // recording ledger); the PR's own spent test covers only (a).
    let mut f2 = fixture(105, 100_000);
    let old_pkg2 = f2.plan.exit_packages[0].clone();
    let (old_op2, old_vault2) = f2.plan.vaults[0].clone();
    let mut l1 = L1Harness::new(810_000);
    l1.fund_vault(old_op2, old_vault2.clone());
    l1.kill_all_operators();
    l1.advance_to(old_vault2.cltv_height() + 10);
    let tx = l1.mine_unilateral_exit(&old_pkg2, 2).unwrap();
    println!("EVIDENCE case3b mined exit payout={}", tx.payout_sats);
    assert_eq!(tx.payout_sats, 98_640);
    let rot2 = rotate(&mut f2, &l1.ledger.clone(), &(old_op2, old_vault2.clone()), op(0x75, 0),
                      holder(b"ev-holder-B"), 75, &holder(b"ev-holder-A"));
    println!("EVIDENCE case3b rotate(mined-spent) = {:?}", rot2);
    assert_eq!(rot2, Err(ForceExitError::DoubleClaim));
    assert_eq!(f2.reg.bound_vault_for_note(&old_pkg2.note_commitment), Some(old_op2));
    assert_eq!(l1.mine_unilateral_exit(&old_pkg2, 2), Err(ForceExitError::DoubleClaim));
    println!("EVIDENCE case3b re-mine(old) = DoubleClaim");
}

/// CASE 3c (adversarial): rotation refuses a spent note only via
/// the ExitLedger the CALLER passes. With a fresh empty ledger the
/// registry binding moves -- but the ledger that recorded the spend
/// still refuses to revive the exit at both recording paths.
#[test]
fn probe_case3c_rotation_under_fresh_ledger_after_spend() {
    let mut f = fixture(106, 100_000);
    let old_pkg = f.plan.exit_packages[0].clone();
    let (old_op, old_vault) = f.plan.vaults[0].clone();
    let mut l1 = L1Harness::new(810_000);
    l1.fund_vault(old_op, old_vault.clone());
    l1.kill_all_operators();
    l1.advance_to(old_vault.cltv_height() + 10);
    l1.mine_unilateral_exit(&old_pkg, 2).unwrap(); // spent in l1.ledger

    let fresh = ExitLedger::new();
    let new_op = op(0x76, 0);
    let rot = rotate(&mut f, &fresh, &(old_op, old_vault.clone()), new_op,
                     holder(b"ev-holder-B"), 76, &holder(b"ev-holder-A"));
    println!("EVIDENCE case3c rotate(spent, FRESH ledger) ok={}", rot.is_ok());
    let nr = rot.expect("observed: registry moves when handed an uninformed ledger");
    let new_pkg = nr.new_exit_package.clone();

    l1.fund_vault(new_op, nr.rotation.new_vault.clone());
    let revive_mine = l1.mine_unilateral_exit(&new_pkg, 2);
    println!("EVIDENCE case3c mine(new) in spent harness = {:?}", revive_mine);
    assert_eq!(revive_mine, Err(ForceExitError::DoubleClaim));
    let mut spent_ledger = l1.ledger.clone();
    let revive_import = spent_ledger.import_confirmed_exit(&f.reg, Some(&evidence(new_op, new_pkg.nullifier)));
    println!("EVIDENCE case3c import(new) into spent ledger = {:?}", revive_import);
    assert_eq!(revive_import, Err(ForceExitError::DoubleClaim));
}

/// CASE 4: double rotation A -> B -> C. At EACH step exactly one
/// live binding/exit exists, against the current vault only.
/// Scratch-ledger imports test liveness without spending the real
/// note mid-sequence; the final C exit is mined for the exact pay.
#[test]
fn probe_case4_double_rotation_exactly_one_live_at_each_step() {
    let mut f = fixture(107, 100_000);
    let old_pkg = f.plan.exit_packages[0].clone();
    let (op_a, vault_a) = f.plan.vaults[0].clone();
    let ledger = ExitLedger::new();
    let live = |reg: &BindingRegistry, cands: &[Outpoint]| -> Vec<Outpoint> {
        cands.iter().copied().filter(|o| reg.bound_note_for_vault(o).is_some()).collect()
    };
    let scratch_import = |reg: &BindingRegistry, o: Outpoint, nf: [u8; 32]| {
        let mut s = ExitLedger::new();
        s.import_confirmed_exit(reg, Some(&evidence(o, nf)))
    };

    // Step 1: A -> B
    let op_b = op(0x77, 0);
    let r1 = rotate(&mut f, &ledger, &(op_a, vault_a.clone()), op_b,
                    holder(b"ev-holder-B"), 77, &holder(b"ev-holder-A")).unwrap();
    let pkg_b = r1.new_exit_package.clone();
    println!("EVIDENCE case4 stepB live={:?} leaves={}", live(&f.reg, &[op_a, op_b]), f.reg.leaf_count());
    assert_eq!(live(&f.reg, &[op_a, op_b]), vec![op_b]);
    assert_eq!(f.reg.leaf_count(), 1);
    assert!(scratch_import(&f.reg, op_a, old_pkg.nullifier).is_err());
    assert_eq!(scratch_import(&f.reg, op_b, pkg_b.nullifier), Ok(true));

    // Step 2: B -> C
    let op_c = op(0x78, 0);
    let r2 = rotate(&mut f, &ledger, &(op_b, r1.rotation.new_vault.clone()), op_c,
                    holder(b"ev-holder-C"), 78, &holder(b"ev-holder-B")).unwrap();
    let pkg_c = r2.new_exit_package.clone();
    println!("EVIDENCE case4 stepC live={:?} leaves={} superseded={}",
             live(&f.reg, &[op_a, op_b, op_c]), f.reg.leaf_count(), f.reg.superseded_bindings().len());
    assert_eq!(live(&f.reg, &[op_a, op_b, op_c]), vec![op_c]);
    assert_eq!(f.reg.leaf_count(), 1);
    assert!(scratch_import(&f.reg, op_a, old_pkg.nullifier).is_err());
    assert!(scratch_import(&f.reg, op_b, pkg_b.nullifier).is_err());
    assert_eq!(scratch_import(&f.reg, op_c, pkg_c.nullifier), Ok(true));

    // Rotating back onto any earlier (or current) vault is refused.
    for target in [op_a, op_b, op_c] {
        assert!(plan_note_rotation(&mut f.reg, &ledger, &old_pkg.note_commitment,
            &(op_c, r2.rotation.new_vault.clone()), target, holder(b"ev-holder-A"),
            [79u8; 32], &holder(b"ev-holder-C")).is_err());
    }
    println!("EVIDENCE case4 rotate-back onto A/B/C all refused");

    // Final: only C mines, exact amount, once.
    let mut l1 = L1Harness::new(910_000);
    l1.fund_vault(op_c, r2.rotation.new_vault.clone());
    l1.kill_all_operators();
    assert_eq!(l1.mine_unilateral_exit(&old_pkg, 2), Err(ForceExitError::BackingSpent));
    assert_eq!(l1.mine_unilateral_exit(&pkg_b, 2), Err(ForceExitError::BackingSpent));
    let tx = l1.mine_unilateral_exit(&pkg_c, 2).unwrap();
    println!("EVIDENCE case4 mine(C) payout={} mine(A)=BackingSpent mine(B)=BackingSpent", tx.payout_sats);
    assert_eq!(tx.payout_sats, expected_payout(100_000, 2));
    assert_eq!(tx.payout_sats, 98_640);
}
```
