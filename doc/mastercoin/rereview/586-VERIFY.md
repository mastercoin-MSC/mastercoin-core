# Verify pack — PR #586 signet e2e rebase (repairs #536/#517)

Scope: docs-only verification of PR #586 (`fix(shielded-test): signet e2e
rebased onto main, duplicate #494 dropped — repairs #536/#517`). No code
was changed on this branch. This pack states which tests exist and what
was run; it makes no audit or red-team claim. Muse owns the QA verdict.

## 1. Re-pin: PR #586 actual head (fresh origin ref)

Fetched fresh in this seat (`git fetch origin '+refs/pull/586/head:…'`):

| Ref | Hash |
|---|---|
| PR #586 head | `5fb342faaba3619326c09d5163634ea0cf8afcb3` |
| PR #586 parent (= base) | `084df34991e1f84fb86fc325f4e3667ef629813e` (`origin/main` at fetch time) |
| PR #494 head | `8d87f3f1fb443222372f145e63cdcee5a8e1074e` |
| PR #517 head / PR #536 head | `c90c10837f13bab4f369785bc9f6295c940dcc08` (both, identical) |

PR #586 is a single commit on top of current `main`:

- `5fb342faab test(shielded): signet end-to-end for the #306 production exit path`
- `git diff --stat origin/main..origin/pr-586-head`: 3 files, +872 lines —
  `rust/crates/mastercoin-shielded/tests/exit_l1_signet_e2e.rs` (+757),
  `test/functional/omni_forceexit_signet.py` (+114),
  `test/functional/test_runner.py` (+1). No production source is touched.
- The commit is a cherry-pick of `c90c10837f` (the #517/#536 signet commit):
  `git show 5fb342faab | git patch-id --stable` and
  `git show c90c10837f | git patch-id --stable` both give
  `c861eb805de99868d9565c7ae01cbe3a826b8594`. The rebase preserved the
  signet test byte-for-byte at patch level.

## 2. Duplicate #494: really absent, nothing lost, nothing double-applied

The duplicate is real and is now gone:

- PR #494's commit `8d87f3f1fb` (`feat(shielded): rotation binding — re-bind
  a note to its rotated vault (#306)`) and the copy stacked in #517/#536,
  `b6b3c043c57479973798ee0039eeadd616f27d27`, have the **same patch-id**
  `bf43665b401ff2a919f113f1740985a7459b705a` — they are the same change.
- `8d87f3f1fb` is already an ancestor of `main`
  (`git merge-base --is-ancestor 8d87f3f1fb origin/main` → yes; it entered
  via merge `955a331835 Merge pull request #494`). The stack base
  `357b51d7b0` is likewise already on `main`.
- `b6b3c043c5` is **not** an ancestor of PR #586, and PR #586's parent is
  `origin/main` itself, which already contains the #494 change. Dropping
  the duplicate was therefore correct: re-applying it would have been a
  double-apply.
- No behaviour lost: `main` (and hence the PR #586 tree) already carries
  the rotation binding in
  `rust/crates/mastercoin-shielded/src/force_exit.rs` —
  `plan_note_rotation` at line 860, `BindingRegistry::rotate` at line
  1162, `superseded_bindings` audit history at lines 991–1019. The signet
  e2e consumes exactly this API
  (`exit_l1_signet_e2e.rs:511` `BindingRegistry::new`,
  `:590` `plan_note_rotation`, `:628` `superseded_bindings().len()`).
- No double-apply: the PR #586 diff does not touch `force_exit.rs` at all
  (file list in §1), so the merged #494 code exists exactly once.

Behaviour check on the PR head (throwaway worktree, see §4):
`rotation_binding` — 6 passed, 0 failed, including
`exit_against_old_vault_refused_after_rotation_new_vault_works` and
`rotate_a_spent_note_is_refused_and_moves_nothing`. The #494 behaviour
the signet e2e depends on is present and exercised.

## 3. Exit-evidence path verifies the exit tx in its block (#517 shape)

PR #517 previously failed QA because the exit importer trusted
caller-built evidence and never verified the exit transaction in its
block. The repaired path on `main` (unchanged by PR #586, consumed by
its signet e2e) does verify in-block, in
`rust/crates/mastercoin-shielded/src/exit_l1.rs`:

- `parse_block` (line 684) re-parses the raw block and checks the merkle
  root over the parsed txids against the header (line 724,
  `MerkleMismatch`) — transactions are proven to be the block's txs.
- `scan_confirmed_block` (line 861) requires the block hash to be the
  best-chain hash at the claimed height, the parent to link to height−1,
  and a caller-stated confirmation depth ≥ 1; `scan_block_at_height`
  (line 907) fetches through the chain view but still fully verifies.
- `import_scanned_exit` (line 954) never trusts the caller-built
  `ScannedExit`. Before any ledger write it re-fetches and re-parses the
  claimed block and requires: (1) a tx with `scanned.txid` is present in
  the block whose hash is `scanned.block_hash` at `scanned.block_height`
  in the best chain (else `NotAnExitTx` / `ReorgedOut`, lines 966–1008);
  (2) that tx actually spends `scanned.evidence.vault_outpoint` (else
  `VaultOutpointMismatch`, line 1017); (3) its single `MCEX` nullifier
  equals both the evidence nullifier and the nullifier the importer
  derives itself from the registry's bound (note, vault) pair (else
  `NullifierMismatch`, line 1046), and the rebuilt on-chain observation
  equals the presented evidence (else `OpReturnMismatch`, line 1057).
  Only then does it call the registry-verified writer.
- The writer, `ExitLedger::import_confirmed_exit` in
  `rust/crates/mastercoin-shielded/src/force_exit.rs` (line 1574),
  sources the note from the registry's bound pair for the spent vault
  (no caller-supplied note is accepted), re-checks the pair-derived
  nullifier and the exact `EXIT_MARKER`‖nullifier OP_RETURN, and treats
  `None` evidence as a no-op (`Ok(false)`, burns nothing). Per-note and
  per-nullifier exclusion are checked before any mutation in
  `mark_spent` (line 1537), so a refused import spends nothing.

The signet e2e uses this exact path:
`exit_l1_signet_e2e.rs:718` `scan_block_at_height(…, MIN_CONFS)`, then
`:731` `import_scanned_exit` → `Ok(true)`, note/nullifier spent, and a
second import of the same evidence → `DoubleClaim`. Evidence is produced
only from the scanned confirmed block, never built from registry-public
data alone.

## 4. Targeted tests run on the PR head (throwaway worktree)

Worktree: detached checkout of `origin/pr-586-head` (`5fb342faab`) at
`/tmp/mcb586-prhead`. Toolchain: `cargo 1.100.1` from `~/.cargo/bin`.
Commands were run in the foreground; only targeted tests, no full suite.

| Test target | Result |
|---|---|
| `cargo test -p mastercoin-shielded --test exit_l1` | **12 passed, 0 failed** (9.45s) — includes `importer_refuses_forged_scanned_evidence`, `importer_refuses_real_tx_with_wrong_nullifier`, `producer_reorged_out_exit_not_importable`, `producer_refuses_wrong_block_unconfirmed_and_shallow`, `block_parser_never_panics_on_malformed_bytes` |
| `cargo test -p mastercoin-shielded --test rotation_binding` | **6 passed, 0 failed** |
| `cargo test -p mastercoin-shielded --test exit_l1_signet_e2e` (no env) | 1 passed via the documented skip path (`skipping: opt-in long-running signet e2e`, `exit_l1_signet_e2e.rs:312`) |
| Live signet e2e (`REQUIRE_EXIT_L1_SIGNET=1`) | **NOT RUN** — see below |

Live signet run — exactly what was attempted: with
`REQUIRE_EXIT_L1_SIGNET=1` and no `OMNICORED` set, the test panicked at
`exit_l1_signet_e2e.rs:317` (`REQUIRE_EXIT_L1_SIGNET set but no
omnicored binary found`). No `omnicored` binary exists on this seat
(`src/omnicored` absent in both the worktree and this branch), and the
harness header (`exit_l1_signet_e2e.rs:52`) states the full run mines
several thousand custom-signet blocks (~35 min) against a built node.
Building the full C++ node plus that mining run was not attempted in
this seat, so the live signet result is reported **NOT RUN**, not passed.
The functional driver `test/functional/omni_forceexit_signet.py` is
opt-in on the same gate and was likewise not run. The in-process
evidence/importer behaviour the live run exercises is covered by the
`exit_l1` FakeChain tests above, which did run green on the PR head.

## 5. Mutation check on the in-block verification

In the throwaway worktree only, the in-block txid-presence refusal in
`import_scanned_exit` was deleted (the `find(…txid…)` lookup fell back
to the block's first transaction instead of returning
`NotAnExitTx("scanned txid not present in claimed block")`):

- Mutated run: `exit_l1` — **11 passed, 1 failed**:
  `importer_refuses_forged_scanned_evidence` failed at
  `tests/exit_l1.rs:707` (forged-txid case no longer refused as
  `NotAnExitTx`). The check is load-bearing.
- Mutation reverted (`git checkout -- …/exit_l1.rs`, worktree clean) and
  re-run: **12 passed, 0 failed**. No mutated code remains anywhere.

## 6. Security checklist (item by item)

PR #586 is test-only (§1), so items about production behaviour are
marked N/A for the diff itself, with the pre-existing behaviour the
harness exercises noted where relevant. Activation parameters are
unchanged; nothing here activates anything.

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Balances to addresses, absolute CLTV not CSV | PASS | Exit path uses absolute CLTV: `CLTV_INITIAL_DELAY` (`force_exit.rs:133`), `OP_CHECKLOCKTIMEVERIFY` (`force_exit.rs:451`), fixed `EXIT_SEQUENCE = 0xFFFF_FFFE` (`force_exit.rs:600`); signet e2e asserts `cltv_height == funding + CLTV_INITIAL_DELAY` and waits it out by mining. No CSV introduced by this PR. |
| 2 | Mainnet Omni ignores witness outputs (P2PKH/P2SH only) | N/A | PR touches no C++ Omni parsing and no mainnet path; it adds a custom-signet (`-signetchallenge=51`, fresh datadir) test only. |
| 3 | Reorg/rollback of every credit | PASS | Importer refuses reorged-out exits (`ReorgedOut`, `exit_l1.rs:966`); `producer_reorged_out_exit_not_importable` passes on the PR head; signet scan requires best-chain hash + parent linkage at the claimed height. |
| 4 | Replay of deposits/bundles/leaves | PASS | Confirmed-exit import is exactly-once: second import of identical evidence → `DoubleClaim` (asserted in the signet e2e at `:737` and in `producer_happy_path_and_double_import_refused`); per-note + per-nullifier spent sets checked before mutation (`force_exit.rs:1537`). |
| 5 | Nullifiers/seeds bound to the note | PASS | Nullifier is pair-derived from (note, vault) and re-derived by the importer itself (`exit_l1.rs:1046`); wrong-nullifier and other-note-nullifier cases refused (`importer_refuses_real_tx_with_wrong_nullifier`, `tests/exit_l1.rs:773`). |
| 6 | Anchors checked against real roots | N/A | This PR adds no anchor/root verification code; the binding-root machinery (`anchor_binding_root`, `force_exit.rs:1374`) is pre-existing on `main` and untouched. The e2e's payout anchor output is reconciled by amount, not by a new root check. |
| 7 | Network bound and compared | PASS | Harness is confined to an isolated custom signet in a fresh datadir (never mainnet/public signet, per `exit_l1_signet_e2e.rs:16–22`); keys/addresses are constructed with `Network::Testnet` (`:285`, `:392–396`) and the chain view compares block hash/height against the node's best chain before import. |
| 8 | Untrusted counts capped before allocating | N/A | PR allocates nothing from untrusted counts. Pre-existing guard noted: `parse_block` refuses absurd tx counts / counts exceeding available bytes, covered by the passing `block_parser_never_panics_on_malformed_bytes`. |
| 9 | Crash consistency — reserve before broadcast | N/A | Test-only PR; no broadcast or persistence path is added. Broadcasts inside the harness are preceded by `testmempoolaccept` (`exit_l1_signet_e2e.rs:155`), but that is test discipline, not a production reserve protocol. |
| 10 | Bounds at 0xffff / i64::MAX / zero | N/A | No new numeric boundary handling in the diff. Existing explicit bounds exercised by the run: confirmation depth must be ≥ 1 (`InvalidMinConfirmations`), rotations bounded `1..=23` (`exit_l1_signet_e2e.rs` test body). |
| 11 | Exact script push encodings, OP_FALSE empty push, pinned preimage sizes | PASS | Serializer uses the empty-vector OP_IF selector (MINIMALIF) — witness `[sig, preimage, "", witnessScript]` (`exit_l1.rs:385`), strict parser refuses a non-empty selector (`:498`) and any preimage ≠ 32 bytes (`:500`); `serializer_round_trip_and_accounting` and `strict_parser_rejects_non_exit_shapes` pass on the PR head. |
| 12 | Mutation check — deleting a critical increment fails a test | PASS | §5: deleting the in-block txid-presence refusal makes `importer_refuses_forged_scanned_evidence` fail (11/12); reverting restores 12/12. |

## 7. Fidelity summary for the #536/#517 repair question

- The #494 duplicate (`b6b3c043c5` ≡ `8d87f3f1fb`, same patch-id) is
  genuinely absent from PR #586, and correctly so: the change is already
  merged on `main` (`955a331835`), the PR is based directly on `main`,
  and its diff never touches `force_exit.rs` — no loss, no double-apply.
- The signet commit itself survived the rebase unchanged
  (patch-id `c861eb80…` before and after).
- The #517 failure shape (importer trusting caller-built evidence) is
  repaired in the code the e2e exercises: `import_scanned_exit`
  re-verifies tx-in-block, vault spend, and pair-derived nullifier
  against a re-fetched, merkle-checked, best-chain block before any
  ledger write, and the forged-evidence regression tests pass on the
  PR head. The mutation check confirms those tests detect removal of
  the in-block verification.
- The one thing not demonstrated in this seat is the live custom-signet
  mining run itself (NOT RUN, §4): no `omnicored` binary was available,
  and no pass is claimed for it.
