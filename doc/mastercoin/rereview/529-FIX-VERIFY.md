# 529 fix — verification evidence pack (double-exit via uncovenanted MCEX)

Evidence only. This pack makes no QA verdict; Muse owns the verdict.

## Pinned subject

| Item | Value |
|---|---|
| Fix branch | `origin/muse/20261219-1917-529-double-exit-fix` |
| Head SHA | `fe25eb06c25372eb74fe9423eca60855342026a3` |
| Base | `origin/main` at `084df34991` (job checkout) |
| Diff | `rust/crates/mastercoin-shielded/src/exit_l1.rs`, `rust/crates/mastercoin-shielded/tests/exit_l1.rs` (+575/−96) |
| Commit | `fe25eb06c2` "fix(shielded): close uncovenanted-MCEX double-exit in scanned-exit import" (DCO-signed) |

## Original defect (as fixed)

The confirmed-block scanner (`extract_exits`) and `import_scanned_exit` in
[exit_l1.rs](/rust/crates/mastercoin-shielded/src/exit_l1.rs) keyed exit
recognition solely on the `MCEX` OP_RETURN. That marker is uncovenanted:
a holder could spend a bound vault through the `OP_ELSE` unilateral branch,
omit or corrupt the marker, and keep the shielded note live for a second
exit (529-F1). Conversely a cooperative `OP_IF` spend (e.g. a rotation)
carrying the publicly derivable marker burned the recipient note (529-F2).

## What the fix does (traced at the pinned head)

1. New `classify_vault_spend(&TxIn) -> VaultSpendBranch`
   (`UnilateralExit` / `Cooperative` / `Ambiguous`):
   - rejects non-empty `script_sig` or fewer than 2 witness items;
   - `canonical_vault_preimage_hash` strictly parses the canonical v2
     witnessScript shape (OP_IF … OP_ELSE … OP_CHECKLOCKTIMEVERIFY …
     OP_SHA256 `<32-byte hash>` OP_EQUALVERIFY … OP_ENDIF, exact length,
     compressed-pubkey prefixes `0x02/0x03`, CLTV push length 1–5) and
     returns the script-committed preimage hash — any deviation is `None`;
   - branch selector read with Bitcoin `CastToBool` semantics
     (`script_bool`, negative-zero aware);
   - unilateral requires exactly 4 witness items, a signature-shaped
     first item, and `sha256(preimage) == script-committed hash`;
   - cooperative requires exactly 6 witness items (empty CHECKMULTISIG
     dummy + 3 signature-shaped items);
   - everything else is `Ambiguous`.
2. `extract_exits` no longer collects `MCEX` markers at all. A proven
   unilateral spend emits evidence carrying the nullifier derived in the
   scanner from the registry's bound (note, vault) pair, whatever marker
   is present (correct, wrong, duplicate, or none). Cooperative and
   ambiguous spends emit no evidence and are reported as
   `IgnoredReason::CooperativeSpend` / `AmbiguousWitness`.
3. `import_scanned_exit` re-derives everything at import time: the tx
   must be in the named best-chain block, must spend the claimed vault
   exactly once (a second spend of the same outpoint in one tx is
   refused), that input must classify `UnilateralExit`, and the evidence
   nullifier must equal the importer's own `derive_nullifier(bound_note,
   vault)`. The tx's own marker is deliberately not consulted. The
   rebuilt `ConfirmedExitEvidence::from_l1_observation` must equal the
   presented evidence before the ledger spends the note.

## Attack tests present in the PR (static inventory)

In `rust/crates/mastercoin-shielded/tests/exit_l1.rs` at the pinned head:

| Test | Attack / case | Expected |
|---|---|---|
| `attack_uncovenanted_exit_without_mcex_still_retires_note` | Unilateral spend, marker omitted | Note retired; second exit impossible |
| `producer_unilateral_marker_variants_all_retire` | Unilateral with wrong / missing / duplicate marker | All retire under derived nullifier |
| `importer_unilateral_wrong_or_missing_marker_uses_derived` | Importer-side marker variants | Import uses derived nullifier only |
| `attack_cooperative_spend_with_public_mcex_does_not_burn_note` | Cooperative rotation + correct public marker | No burn (`CooperativeSpend`) |
| `attack_ambiguous_witness_with_mcex_refused` | Ambiguous witness + marker | Refused, nothing spent |
| `classifier_distinguishes_branches_and_ambiguity` | Witness shape matrix | Correct branch per shape |
| `importer_refusal_branches` | Confirmations, tampered payload, unbound vault, missing/wrong raw block | Each refused |
| `importer_refuses_forged_scanned_evidence` | Caller-built evidence with no real exit | Refused before spending |
| `producer_happy_path_and_double_import_refused` | Import same exit twice | Second import refused |
| `producer_reorged_out_exit_not_importable` | Exit reorged out after scan | `ReorgedOut`, nothing spent |

## Canonical variant check (reviewer's own trace)

Canonical variant of the 529 attack: unilateral `OP_ELSE` spend that
publishes a *wrong* nullifier in `MCEX` (rather than omitting it), then a
second exit attempt on the same note. Traced through the pinned code:
`extract_exits` ignores the published value entirely and derives the
nullifier from the registry pair, so the note is retired under the
correct nullifier on the first spend; the second attempt meets the
ledger's already-spent refusal (covered by
`producer_happy_path_and_double_import_refused`). The wrong-marker case
is also directly exercised by
`producer_unilateral_marker_variants_all_retire`. No code path at the
pinned head reads the marker for the retirement decision.

## Test execution

**NOT TESTED locally.** This sandbox has no Rust toolchain (`cargo` /
`rustc` not found), the same limitation the fix job recorded. No test
was executed for this pack; the inventory above is from reading the
test bodies at the pinned head. GitHub Actions on the fix PR is the
tester of record. Suggested targeted command for a host with the
toolchain:

```sh
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded --test exit_l1
```

## Security checklist (SECURITY-CHECKLIST.md, 16 Dec 2026)

### A. Attack tests — PASS (present, not executed here)
The PR adds concrete refused-attack tests for both halves of the
defect (marker-less unilateral exit; cooperative spend with public
marker), plus ambiguous-witness and importer refusal branches. Each
attempts the attack and asserts refusal / correct retirement.

### B. Omni pitfalls

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Address balances, absolute CLTV | PASS | Vault script keeps absolute `OP_CHECKLOCKTIMEVERIFY`; the strict canonical parse pins its position and the 1–5-byte push. No per-coin CSV introduced. |
| 2 | Destination address types | N/A | This change decides note retirement only; it creates no token destination. Payout script checks live in unchanged `is_standard_spendable_script` paths. |
| 3 | Reorgs and rollbacks | PASS | Import re-validates against the current best chain; a reorged-out exit is refused (`producer_reorged_out_exit_not_importable`). Ambiguous/cooperative spends fail closed (no burn). |
| 4 | Replay and single use | PASS | Note is spent in the ledger on first import; double import refused. A vault spent twice in one tx is refused at import. |
| 5 | Nullifiers bound to the note | PASS | Nullifier is always `derive_nullifier(bound_note, vault)` from the registry pair, in scanner and importer alike; caller-asserted values are never accepted. |
| 6 | Anchors against real roots | N/A | No anchor/root logic touched; retirement keys off the registry binding and the confirmed block, not a claimed root. |
| 7 | Network binding | N/A | No network field or address is introduced or compared by this change; L1 block evidence is chain-view sourced. |
| 8 | Untrusted counts capped | PASS | No new allocation is sized from untrusted bytes; witness/script parsing is index-checked (`script.get(...)`) with fixed item counts (4 / 6) and exact script length. |
| 9 | Crash consistency | PASS | Import validates fully (chain, branch, derived nullifier, rebuilt evidence equality) before `ledger.import_confirmed_exit` spends anything; every refusal spends nothing. |
| 10 | Bounds (0, i64::MAX, 0xffff) | PASS | Checked arithmetic retained; CLTV push length bounded 1–5; no new amount arithmetic. Boundary literals are exercised by retained pre-existing tests, not re-run here. |
| 11 | Exact script encodings | PASS | Canonical witnessScript parse is byte-exact (opcodes, 33-byte compressed keys, 32-byte hash push, terminal length equality); preimage pinned by `sha256(preimage) == committed hash`; selector uses `CastToBool`. |
| 12 | Mutation check | PASS (by construction, not executed) | Deleting the branch check in `import_scanned_exit` makes `attack_cooperative_spend_with_public_mcex_does_not_burn_note` fail; deleting the derived-nullifier retirement makes `attack_uncovenanted_exit_without_mcex_still_retires_note` fail. Not mutation-run in this sandbox (no toolchain). |

### C. No audit claims — PASS
The commit message and module docs state findings as mechanism and
test names only ("Tests: adversarial uncovenanted double-exit, …").
No audit or red-team result is claimed. The commit also honestly
records "NOT TESTED locally: no Rust toolchain in the sandbox".

## Observations (not blockers, for the verdict owner)

1. `IgnoredReason::VaultSpendWithoutMarker`, `NullifierMismatch` and
   `MultipleMarkers` are no longer produced by `extract_exits`; the
   first is explicitly retained for API compatibility. No stale-marker
   logic remains on the retirement path.
2. The scanner can emit two `ScannedExit`s if one tx spends the same
   vault twice via two unilateral inputs; the importer refuses that
   shape, and the ledger refuses a second spend, so the duplicate is
   inert. The gate is at import, which is where state changes.
3. `classify_vault_spend` proves witness *shape* plus the preimage
   opening; signature/script validity is taken from the confirmed
   block's own guarantee, as before. That assumption is documented in
   the function doc and is sound only for confirmed-block inputs —
   which is the sole call path (scanner and best-chain importer).

## Activation / quarantine check

`FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` (NEVER_ACTIVATED_BLOCK) is
unchanged at the pinned head. No EVM/Arbitrum, QSB-activation, #38,
#294 or #306 material is touched; the diff is confined to
`mastercoin-shielded` exit scanning/import.

## Bottom line for the verdict owner

Static evidence supports that both 529 findings are closed at
`fe25eb06c2`: marker-less or marker-corrupted unilateral exits retire
the note under the derived nullifier, and cooperative spends can no
longer burn it. Execution evidence is outstanding — this pack is
NOT TESTED locally and relies on the PR's GitHub Actions run.
