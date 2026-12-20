# Verify pack — PR #599 (uncovenanted-MCEX double-exit fix)

- **Conclusion:** the fix closes the stated hole at code level. A scanned
  exit can no longer leave the shielded note live after a marker-less
  unilateral vault spend, and a cooperative spend can no longer burn the
  note via the public marker. Two gaps are stated plainly in section 5;
  neither is introduced by this PR. **Tests were NOT RUN in this sandbox**
  (no Rust toolchain), so this pack rests on line-level code evidence
  plus the exact host commands in section 6. This pack makes no audit claim.
- **Reviewer:** Muse lane (`muse-wonder-full-1.0`), independent of the
  PR author. Nothing was posted on GitHub; this file is the record.
- **Scope of this job:** docs only. PR #599's branch was not modified.

---

## 1. Pinned head (re-pinned from local `origin/*` refs, 20 Dec 2026)

| Item | Value |
|---|---|
| PR | #599, `fix(shielded): close uncovenanted-MCEX double-exit in scanned-exit import`, follow-up to #529 (findings 529-F1/F2) |
| Branch (local ref) | `origin/muse/20261219-1917-529-double-exit-fix` |
| Pinned head (exact) | `fe25eb06c25372eb74fe9423eca60855342026a3` (2026-12-19 19:39 -0500, single commit, DCO-signed) |
| Merge base / `origin/main` | `084df34991e1f84fb86fc325f4e3667ef629813e` — the PR head sits directly on current `main`; no rebase drift |
| Diff | 2 files, +575/−96: `rust/crates/mastercoin-shielded/src/exit_l1.rs`, `rust/crates/mastercoin-shielded/tests/exit_l1.rs` |
| Untouched | `force_exit.rs` (0-line diff), so `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` at `force_exit.rs:130` and every activation parameter are unchanged. No consensus (`src/`) change. No new crates. `exit_l1.rs` has no `poc-rs` mirror, so shielded-mirror parity does not apply (verified: no `contrib/mastercoin/poc-rs/src/exit_l1.rs`). |

All `file:line` below refer to the PR head above, read in a throwaway
detached worktree at that commit (removed after inspection).

## 2. The bug and the fix mechanism

Before the PR, both the scanner (`extract_exits`) and the importer
(`import_scanned_exit`) recognised an exit solely by the `MCEX` OP_RETURN.
That marker is uncovenanted — nothing in the vault script forces its
presence, and its nullifier is publicly derivable from the bound
(note, vault) pair. Two failure modes followed (529-F1/F2):

1. **Double exit (F1).** The holder spends the vault through the `OP_ELSE`
   unilateral branch, omits or corrupts the marker, and the shielded note
   stays live for a second exit inside the pool.
2. **Forced burn (F2).** A cooperative `OP_IF` spend (e.g. a rotation)
   carrying the publicly derivable marker burns the recipient note.

The PR makes the witness branch, not the marker, decide:

- `VaultSpendBranch` (`exit_l1.rs:813`) — `UnilateralExit`, `Cooperative`,
  `Ambiguous`.
- `canonical_vault_preimage_hash` (`exit_l1.rs:851`) strictly parses the
  canonical v2 vault witnessScript (exact opcodes, exact 33-byte key
  pushes with `0x02`/`0x03` prefixes, holder key repeated in the `OP_ELSE`
  branch, CLTV push length 1..=5, exact end-of-script). Any deviation,
  including `OP_PUSHDATA` encodings, returns `None` and fails closed.
- `classify_vault_spend` (`exit_l1.rs:923`) requires an empty scriptSig
  and at least 2 witness items (`:924`), a canonical script (`:928`),
  Bitcoin `CastToBool` selector semantics including negative zero
  (`script_bool`, `:830`), then exact shapes: cooperative needs 6 items
  with an empty CHECKMULTISIG dummy and three sighash-suffixed
  signatures (`:934`); unilateral needs 4 items and
  `SHA256(preimage) == script-committed hash` (`:946–948`). Everything
  else is `Ambiguous`.
- Scanner `extract_exits` (`exit_l1.rs:976`): only a proven unilateral
  spend produces evidence, carrying the nullifier derived in-scanner from
  the registry pair (`:997`), regardless of marker presence or content.
  Cooperative spends are ignored as `CooperativeSpend` (`:1012`),
  ambiguous witnesses as `AmbiguousWitness` (`:1015`).
- Importer `import_scanned_exit` (`exit_l1.rs:1130`) re-validates from
  scratch: block still in best chain or `ReorgedOut` (`:1141–1149`),
  confirmation depth (`:1151`), raw block re-fetched, re-hashed and
  parent-linked (`:1162–1178`), tx present (`:1179`), vault spent
  **exactly once** in that tx (`:1197–1201`), that spend classified
  `UnilateralExit` or refused as `NotAnExitTx` (`:1203–1215`), evidence
  nullifier equal to the importer's own pair derivation (`:1226–1228`),
  rebuilt observation byte-equal to the presented evidence (`:1238`),
  and only then `ledger.import_confirmed_exit` (`:1241`). The tx's own
  marker is never consulted on this path (`:1218–1222`).

The final spend itself goes through pre-existing code the PR does not
touch: `ExitLedger::import_confirmed_exit` (`force_exit.rs:1574`)
re-derives the pair nullifier (`:1587`) and `mark_spent`
(`force_exit.rs:1537`) refuses with `DoubleClaim` if either the note or
the nullifier is already spent (`:1544–1547`), before any mutation.

**Assumption stated plainly:** the classifier checks witness *shape*,
not signature validity (`is_sig_like`, `exit_l1.rs:839`, only checks the
sighash suffix and length ≥ 9). That is sound only because the spend
sits in a confirmed block whose script execution Bitcoin consensus has
already enforced — a block containing a non-executing `OP_ELSE` witness
cannot be in the best chain. In production the chain view is the local
`omnicored` RPC (`exit_l1.rs:1248`), so block validity is the node's.
A caller who supplies a lying `ConfirmedChainView` can lie equally to
every other check in this module; that trust boundary predates the PR.

## 3. Canonical attacks

Test file on the PR head has 17 `#[test]` cases (12 on `main`).

### 3.1 Replay the same scanned exit twice — REFUSED

- Guard: `mark_spent` per-note and per-nullifier uniqueness
  (`force_exit.rs:1544–1547`) → `ForceExitError::DoubleClaim`.
- Tests: `producer_happy_path_and_double_import_refused`
  (`tests/exit_l1.rs:421`, second import asserted `DoubleClaim` at
  `:441`); `producer_unilateral_marker_variants_all_retire`
  (`:534`) scans three unilateral variants of one vault (no marker,
  wrong-vault marker, duplicate marker) and asserts the first import
  retires the note while the second is a `DoubleClaim` (`:589`), with
  the other vault's note and nullifier untouched (`:594–595`).
- Replay under a *different* vault for the same note is also refused,
  because uniqueness keys on the note commitment as well as the
  nullifier (`force_exit.rs:1544`, `is_note_spent` at `:1616`).

### 3.2 Mix covenanted (cooperative) and uncovenanted (unilateral) exits for the same note — REFUSED

- Cooperative leg: `attack_cooperative_spend_with_public_mcex_does_not_burn_note`
  (`tests/exit_l1.rs:916`) — scan produces no evidence and a hand-built
  `ScannedExit` naming the real cooperative tx is refused `NotAnExitTx`
  at import, spending nothing (`:943–948`). Guard:
  `classify_vault_spend` cooperative shape (`exit_l1.rs:934`) plus the
  import-time branch match (`:1205`).
- Uncovenanted leg: `attack_uncovenanted_exit_without_mcex_still_retires_note`
  (`tests/exit_l1.rs:885`) drops the `MCEX` output entirely; the scan
  still produces derived evidence and the import retires the note
  (`:896–909`), so the BTC cannot leave on L1 while the note survives.
- Ambiguous middle ground: `attack_ambiguous_witness_with_mcex_refused`
  (`tests/exit_l1.rs:1012`) puts an ambiguous-witness spend and a
  cooperative spend of the same vault in one block; both are ignored
  with distinct reasons (`:1027–1033`) and import refuses.
- Classifier unit coverage: `classifier_distinguishes_branches_and_ambiguity`
  (`tests/exit_l1.rs:952`) — true/false selectors (including the
  minable nonstandard `[0x00]` false), wrong preimage, truncated
  witness, non-canonical script, selector/count mismatch, empty witness.
- **Minor gap (compositional, not single-test):** no single test places
  a *valid* cooperative tx and a *valid* unilateral tx for the same
  vault in one block and asserts exactly one retirement. On a real
  chain both cannot spend the same UTXO, and the two legs are each
  covered above, so the composition holds; a combined test would still
  be a cheap addition for a follow-up.

### 3.3 Import after a reorg rollback — REFUSED (with one pre-existing gap)

- Guard: import re-checks `block_hash_at_height` against the current
  best chain before anything else (`exit_l1.rs:1144–1149`) and returns
  `ReorgedOut`; re-scanning orphaned bytes returns `WrongBlock`.
- Test: `producer_reorged_out_exit_not_importable`
  (`tests/exit_l1.rs:497`) scans, replaces the exit block via
  `reorg_replace`, extends the new fork, and asserts import is refused
  with the note unspent (`:514–518`).
- **Gap (pre-existing, not introduced here):** the reverse order —
  import first, *then* a reorg deeper than `min_confirmations` orphans
  the exit block — has no rollback path: `ExitLedger`'s spent sets are
  insert-only and no undo/un-spend function exists in `force_exit.rs`.
  The caller-stated confirmation depth is the only mitigation. This PR
  neither worsens nor fixes that; it should be tracked against the
  ledger-persistence work, not against #599.

### 3.4 Supporting refusal coverage

- `importer_unilateral_wrong_or_missing_marker_uses_derived`
  (`tests/exit_l1.rs:784`): evidence repeating the tx's wrong nullifier
  is refused `NullifierMismatch`; evidence asserting the derived
  nullifier imports even when the tx published another note's marker,
  and the wrong marker's nullifier is never spent (`:839`).
- `importer_refusal_branches` (`tests/exit_l1.rs:1078`): unstated and
  shallow confirmations, tampered evidence payload (`OpReturnMismatch`),
  unbound vault (`BindingMismatch`), missing raw block
  (`UnknownBlock`), wrong raw block (`WrongBlock`) — all spend nothing.
- `producer_refuses_wrong_block_unconfirmed_and_shallow` (`:451`) and
  `block_parser_never_panics_on_malformed_bytes` (`:630`) cover the
  scanner side, unchanged in intent.

## 4. Mutation check (static — NOT TESTED by execution in this sandbox)

No `cargo`/`rustc` exists in this sandbox, so each mutation below is a
predicted failure derived from reading the assertions, with the exact
host recipe. None of these predictions has been observed failing.

| # | Mutation on PR head | Test predicted to fail |
|---|---|---|
| M1 | In `import_scanned_exit`, accept `Cooperative` alongside `UnilateralExit` (`exit_l1.rs:1203–1209`) | `attack_cooperative_spend_with_public_mcex_does_not_burn_note` (`:916`) — forged import would return `Ok(true)` |
| M2 | In `extract_exits`, gate evidence on marker presence again (pre-PR behaviour) | `attack_uncovenanted_exit_without_mcex_still_retires_note` (`:885`), `producer_unilateral_marker_variants_all_retire` (`:534`) |
| M3 | Drop `sha256(&inp.witness[1]) == preimage_hash` (`exit_l1.rs:948`) | `classifier_distinguishes_branches_and_ambiguity` wrong-preimage case (`:971`), `attack_ambiguous_witness_with_mcex_refused` (`:1012`) |
| M4 | Drop `derived != scanned.evidence.nullifier` (`exit_l1.rs:1227`) | `importer_unilateral_wrong_or_missing_marker_uses_derived` (`:784`), `importer_refuses_forged_scanned_evidence` (`:675`) |
| M5 | Drop the `DoubleClaim` check in `mark_spent` (`force_exit.rs:1544`; pre-existing guard this PR relies on) | `producer_happy_path_and_double_import_refused` (`:421`) |

Host recipe per mutation: apply the one-line change in a throwaway
worktree at `fe25eb06c2`, run the targeted command in section 6,
confirm the named test fails, revert.

## 5. Gaps and leftovers (plain list)

1. **NOT TESTED by execution here.** The PR commit itself records the
   same limitation. Section 6 is the tester-of-record path.
2. **Import-then-deep-reorg has no ledger rollback** (section 3.3).
   Pre-existing; `min_confirmations` is the mitigation.
3. **Combined cooperative+unilateral same-block test absent**
   (section 3.2). Compositional coverage only.
4. **Dead `IgnoredReason` variants retained:** `VaultSpendWithoutMarker`,
   `NullifierMismatch`, `MultipleMarkers` (`exit_l1.rs:748–754`) are no
   longer constructed anywhere; the doc comment at `:746` says they are
   kept for API compatibility. Harmless, but a future cleanup should
   either remove them or mark them deprecated so scanners' consumers
   don't wait for reasons that can no longer occur.
5. **Shape-only signature check** (`is_sig_like`) is sound only under
   the confirmed-block assumption in section 2. Acceptable, documented
   in the code at `exit_l1.rs:908–922`, and worth keeping in mind if
   `classify_vault_spend` is ever reused on mempool transactions.

None of gaps 2–5 is a reason to block this PR; gap 1 must be closed by
the host/CI run before merge per repo rules.

## 6. Tests: NOT RUN here — exact host commands

This sandbox has no Rust toolchain (`cargo`/`rustc` absent; checked
PATH and `%USERPROFILE%\.cargo\bin`) and cannot start WSL, so targeted
tests on the PR head were **NOT TESTED**. The PR head was checked out
in a throwaway worktree for code inspection only. On the host:

```sh
git worktree add --detach ../wt-599 fe25eb06c25372eb74fe9423eca60855342026a3
cd ../wt-599
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded --test exit_l1
# expected: 17 passed, 0 failed (12 pre-existing + 5 net new/changed cases)
```

GitHub Actions on the draft PR for this verify pack, plus the command
above on PR #599's own head, are the testers of record. No full suite
was run, per job rules.

## 7. Twelve-item security checklist (16 Dec 2026 rules)

| # | Item | Finding for PR #599 |
|---|---|---|
| 1 | Absolute CLTV, not per-coin CSV | N/A to the diff; the classifier only *parses* the existing CLTV push (`exit_l1.rs:889–895`), it does not change timelock semantics |
| 2 | Mainnet Omni destinations P2PKH/P2SH; witness outputs ignored | N/A — no Omni send path touched; vault is P2WSH on the shielded side by existing design |
| 3 | Reorgs/rollbacks: every credit rolls back with the journal | Import-after-reorg refused (`:1141–1149`, test `:497`); import-*then*-reorg rollback absent — gap 2, pre-existing |
| 4 | Replay: deposits, bundles, leaves cannot be reused | Same scanned exit replayed → `DoubleClaim` (`force_exit.rs:1544`, tests `:441`, `:589`); cross-vault replay of one note also refused |
| 5 | Nullifiers bound to the note | Nullifier always re-derived from the registry-bound (note, vault) pair (`exit_l1.rs:997`, `:1226`; `force_exit.rs:1587`); caller- or tx-asserted nullifiers never trusted |
| 6 | Anchors checked against real roots | Block merkle-checked at parse; block hash and parent re-checked against the best chain at import (`:1167–1178`); tampered-block test at `tests:486` |
| 7 | Network bound and compared | N/A to the diff — no network field added or changed; chain view is the caller's node |
| 8 | Untrusted counts capped before allocating | No new allocation from untrusted counts; witness handling indexes existing parsed items only, lengths checked before use (`:924`, `:934`, `:946`) |
| 9 | Crash consistency: reserve before broadcast | N/A — import-only path; every refusal is checked before the single mutation at `force_exit.rs:1596`, so a refused import spends nothing (asserted in tests `:518`, `:823`, `:1130`) |
| 10 | Bounds at 0, `i64::MAX`, `0xffff` | `min_confirmations == 0` refused (`:1137`); confirmations use height arithmetic pre-existing at `:805`; no amount arithmetic in the diff. Activation stays `i32::MAX` (`force_exit.rs:130`, untouched) |
| 11 | Exact script push encodings | `canonical_vault_preimage_hash` accepts only direct-length minimal pushes and exact opcode sequence (`:851–907`); non-canonical encodings classify `Ambiguous` and are refused — fail-closed in the safe direction |
| 12 | Mutation check: deleting a critical check must fail a test | Section 4 — five mutations mapped to named tests; **predicted, NOT TESTED by execution** (no toolchain in sandbox) |

## 8. Bottom line

At the pinned head `fe25eb06c2`, the scanner and importer now decide
retirement from the proven witness branch and the registry-derived
nullifier, which is exactly the property 529-F1/F2 required: omitting
the uncovenanted marker cannot keep a note alive after a unilateral
exit, and publishing the public marker cannot burn a note on a
cooperative spend. Subject to the section 6 host run going green (and
the mutation spot-checks in section 4), this pack supports merging
PR #599. It declares nothing about the wider shielded design and
makes no audit claim.
