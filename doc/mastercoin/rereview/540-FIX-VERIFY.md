# 540 fix — verification evidence pack (signed-exit audit)

Evidence only. This pack makes no QA verdict; Muse owns the verdict.

## Pinned subject

| Item | Value |
|---|---|
| Fix branch | `origin/muse/20261219-1918-540-signed-exit-audit-fix` |
| Head SHA | `b552921be3739ca3a9830e3e5801eabd7889a0d7` |
| Base | `origin/main` at `084df34991` (job checkout) |
| Diff | `exit_wallet.rs`, `force_exit.rs`, `tests/exit_l1.rs`, `tests/exit_wallet.rs`, new `tests/exit_wallet_audit_540.rs` (+584/−37) |
| Commit | `b552921be3` "fix(shielded): verify ECDSA signature and bind network in audit_signed_exit" (DCO-signed) |

## Original findings (as fixed)

The pre-broadcast audit `audit_signed_exit` in
[exit_wallet.rs](/rust/crates/mastercoin-shielded/src/exit_wallet.rs)
checked structure and field pinning but:

- **540-F1** never verified the witness ECDSA signature;
- **540-F2** never bound the network — P2WPKH scriptPubKeys are
  byte-identical across networks, so a payout/anchor pair swapped to
  another network passed;
- **540-F3** accepted holder/operator pubkeys that are not valid
  compressed secp256k1 points (unspendable vaults built silently);
- **540-F4** sized the fee on a 180 vB estimate that underpaid the
  signed transaction's true vsize.

## What the fix does (traced at the pinned head)

1. **F1 — signature verification.** New
   `audit_signed_exit_with_fee_rate(position, raw, fee_rate)` strictly
   parses the raw bytes (`deserialize_canonical` +
   `parse_exit_transaction`), then computes the BIP-143 SIGHASH_ALL
   digest via `bip143_p2wsh_sighash(tx, 0, witness_script,
   pegged_amount)` over exactly the audited bytes, requires the witness
   signature to end in `SIGHASH_ALL` (0x01) with length ≥ 9, and calls
   `mastercoin_tx::verify_ecdsa_der(holder_pubkey, sighash, der)`
   (strict DER + low-S). Any decode error or `false` verdict returns
   `ExitWalletError::InvalidSignature` — fail-closed, never a pass.
   `audit_signed_exit(position, raw)` is retained as a wrapper at the
   1 sat/vB relay floor.
2. **F2 — network binding.** `ExitPosition` gains an
   `expected_network: Network` field, supplied independently of both
   addresses at construction (`ExitPosition::new(pkg, payout, anchor,
   expected_network)`). `validate()` compares each address's
   `network` field against it and returns `NetworkMismatch`. Because
   the expectation is not derived from either destination, swapping
   both destinations to another network cannot move it.
3. **F3 — pubkey validity.** `validate()` runs
   `mastercoin_tx::validate_compressed_pubkey` over the holder and
   all three operator pubkeys (`InvalidPubkey` on failure). The
   pre-existing `exit_wallet.rs` tests were migrated from synthetic
   pubkeys to real curve points (`pubkey_of(sha256(label))`), which
   the new check requires.
4. **F4 — true-vsize fee.** `force_exit::EXIT_TX_MAX_VSIZE_VB = 267`
   (documented worst case: 184 base bytes, 332-byte witness, weight
   1068 → 267 vB) replaces the 180 vB estimate in
   `build_unilateral_exit` (checked multiply, `max(1)` rate as
   before). The audit re-checks the built fee against the *measured*
   `tx.vsize() * fee_rate_sat_per_vb` with checked multiplication and
   returns `FeeBelowTrueVsize { fee_sats, vsize, fee_rate,
   required_sats }`. A fee+anchor consuming the whole denomination
   now returns `ZeroAmount` instead of `Overflow` (same refusal,
   correct reason).
5. API surface: the only callers of `ExitPosition::new` /
   `audit_signed_exit` in the tree are inside `mastercoin-shielded`
   (source + its tests) — verified by `git grep` at the pinned head;
   the struct-literal construction in `tests/exit_wallet.rs` was
   updated with the new field. No external crate breakage.

## Attack tests present in the PR (static inventory)

New file `rust/crates/mastercoin-shielded/tests/exit_wallet_audit_540.rs`:

| Test | Attack / case | Expected |
|---|---|---|
| `audit_refuses_garbage_high_s_and_wrong_key_signatures` | Garbage sig, high-S malleation (`s -> n - s` via DER re-encode), wrong-key sig, valid-sig control | First three refused `InvalidSignature`; control passes |
| `position_refuses_wrong_network_payout_or_anchor` | Payout or anchor on wrong network; both swapped; wrong `expected_network` (constructed via `ExitPosition { .. }` literal) | Each refused `NetworkMismatch` |
| `position_refuses_off_curve_or_uncompressed_pubkeys` | Off-curve x, `0x04`-prefixed uncompressed slot, operator-slot variant | Refused `InvalidPubkey` |
| `fee_covers_true_vsize_and_underfee_fails_audit` | Built exits at several rates; hand-built underfee exit; zero audited rate; measured vsize < bound | Built exits pass at their rate; underfee refused `FeeBelowTrueVsize`; rate 0 refused `ZeroFeeRate` |

Retained `exit_wallet.rs` tests were re-based on the new fee bound
(rates 519/520 → 350/351 with exact payout literals 5_550 / 5_283)
and the fee assertion now reads `EXIT_TX_MAX_VSIZE_VB * 2`.

## Canonical variant check (reviewer's own trace)

Canonical variant of 540-F1: a signed exit whose signature is valid
ECDSA but over a *different* digest (e.g. signed for another amount
or another vault's script). The audit recomputes the sighash from the
audited bytes, this position's witness script and pegged amount, so
such a signature verifies `false` and is refused as
`InvalidSignature`; the wrong-key sub-case of
`audit_refuses_garbage_high_s_and_wrong_key_signatures` exercises the
same fail-closed path. Canonical variant of F2: both destinations
moved to mainnet while the position's `expected_network` stays
regtest — refused, since the expectation is stored independently of
the addresses (directly tested by the both-swapped case).

## Test execution

**NOT TESTED locally.** This sandbox has no Rust toolchain (`cargo` /
`rustc` not found). No test was executed for this pack; the inventory
above is from reading the test bodies at the pinned head. GitHub
Actions on the fix PR is the tester of record. Suggested targeted
command for a host with the toolchain:

```sh
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded --test exit_wallet --test exit_wallet_audit_540 --test exit_l1
```

## Security checklist (SECURITY-CHECKLIST.md, 16 Dec 2026)

### A. Attack tests — PASS (present, not executed here)
Each of the four findings has a concrete refused-attack test:
garbage/high-S/wrong-key signatures, wrong-network destinations,
off-curve pubkeys, and a hand-built underfee exit. Happy-path controls
(valid signature, correct network, built fee) assert the refusals are
not vacuous.

### B. Omni pitfalls

| # | Item | Verdict | Reason |
|---|---|---|---|
| 1 | Address balances, absolute CLTV | PASS | No timelock change; the vault's absolute CLTV path is untouched and fee sizing does not alter maturity checks. |
| 2 | Destination address types | PASS | Audit still requires standard spendable payout/anchor scripts, and now additionally binds both addresses to `expected_network` — the network check the script bytes alone cannot provide (P2WPKH cross-network byte-identity is the stated reason). |
| 3 | Reorgs and rollbacks | N/A | Pre-broadcast wallet audit; no chain state is credited or rolled back by this change. |
| 4 | Replay and single use | PASS | The signature is bound to the exact audited bytes (BIP-143 digest over this tx, script and amount); a signature replayed onto different bytes fails verification. Note-level single-use is enforced by the exit ledger, unchanged. |
| 5 | Nullifiers bound to the note | PASS | Unchanged pair derivation re-verified in `ExitPosition::validate` (`pkg.nullifier == derive_nullifier(note, vault)`); the audit path runs `position.validate()` first. |
| 6 | Anchors against real roots | N/A | No anchor/root logic in scope; the CPFP anchor output is a destination address, now network-checked like the payout. |
| 7 | Network binding | PASS | This is 540-F2 itself: `expected_network` is bound into the position and compared on both `Address` values at validation and audit. |
| 8 | Untrusted counts capped | PASS | No new untrusted-count allocation; raw bytes go through the existing canonical deserializer and strict exit parser before any check reads them. |
| 9 | Crash consistency | PASS | Audit is read-only and runs before broadcast; every new check refuses (spends/broadcasts nothing) on failure, including `verify_ecdsa_der` decode errors. |
| 10 | Bounds (0, i64::MAX, 0xffff) | PASS | Fee requirement uses `checked_mul` (overflow → refusal); `fee_rate == 0` refused in the audit entry; fee+anchor ≥ denomination returns `ZeroAmount`; signature length floor (≥ 9) checked before slicing. |
| 11 | Exact script encodings | PASS | Sighash byte must be exactly `SIGHASH_ALL`; DER must be strict with low-S (`verify_ecdsa_der`); pubkeys must be canonical 33-byte compressed points. |
| 12 | Mutation check | PASS (by construction, not executed) | Deleting the `verify_ecdsa_der` call makes the garbage-signature case pass audit and fails `audit_refuses_garbage_high_s_and_wrong_key_signatures`; deleting the network comparison fails `position_refuses_wrong_network_payout_or_anchor`; reverting the fee bound fails the re-based `exit_wallet.rs` fee literals. Not mutation-run in this sandbox (no toolchain). |

### C. No audit claims — PASS
The commit subject and code comments name the mechanism and test
intent only. No audit or red-team result is claimed in the commit
message or docs at the pinned head.

## Observations (not blockers, for the verdict owner)

1. `audit_signed_exit` (the retained wrapper) audits at 1 sat/vB
   only. A caller who built at a higher target rate must call
   `audit_signed_exit_with_fee_rate`, or an exit underpaying that
   rate still passes the wrapper. This is documented on both
   functions; whether any caller needs the stricter form is a
   verdict-owner call.
2. `build_unilateral_exit` now reports `ZeroAmount` where it
   previously reported `Overflow` when fee+anchor consumes the
   denomination. Same refusal, more accurate variant; downstream
   `match` arms keyed on `Overflow` for that case would need the
   new variant (none found in-tree at the pinned head).
3. The 267 vB bound is conservative by construction (worst-case
   34-byte output scripts); typical P2WPKH exits measure ~226–243 vB,
   so built fees overpay slightly at a given rate. The audit checks
   the measured vsize, so the overpay is a cost note, not a safety
   gap.

## Activation / quarantine check

`FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX` (NEVER_ACTIVATED_BLOCK) is
unchanged at the pinned head (asserted in retained tests). No
EVM/Arbitrum, QSB-activation, #38, #294 or #306 material is touched;
no outside crates added (`verify_ecdsa_der` and
`validate_compressed_pubkey` are existing `mastercoin-tx` helpers).

## Bottom line for the verdict owner

Static evidence supports that all four 540 findings are closed at
`b552921be3`: the audit now verifies the holder signature over the
exact bytes, binds both destinations to an independently stored
network, refuses unusable pubkeys at position validation, and sizes
and re-checks the fee against true vsize. Execution evidence is
outstanding — this pack is NOT TESTED locally and relies on the
PR's GitHub Actions run.
