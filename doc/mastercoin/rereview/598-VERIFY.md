# PR #598 — verify pack (ECDSA signature + network binding in `audit_signed_exit`)

Evidence only. This pack makes no QA verdict; Muse owns verdicts
(`AGENTS.md` two-verdict rule for cryptographic changes). No audit
claim is made for the subject PR or for this pack.

## Pinned subject (re-pinned from a fresh local `origin/*` ref, 20 Dec 2026)

| Item | Value |
|---|---|
| PR | #598 `fix(shielded): verify ECDSA signature and bind network in audit_signed_exit` (follow-up to #540) |
| Head branch | `origin/muse/20261219-1918-540-signed-exit-audit-fix` |
| Head SHA | `b552921be3739ca3a9830e3e5801eabd7889a0d7` (single commit, DCO-signed; `git rev-parse` re-checked this run) |
| Base | `origin/main` at `084df34991` (this job's checkout point) |
| Diff | 5 files, +584/−37: `rust/crates/mastercoin-shielded/src/exit_wallet.rs`, `src/force_exit.rs`, `tests/exit_l1.rs`, `tests/exit_wallet.rs`, new `tests/exit_wallet_audit_540.rs` |
| Note | A static pack for the same head exists as `540-FIX-VERIFY.md` on the unmerged branch `origin/muse/20261219-2059-verify-529-540` (`93c98f2bc4`); it isn't on `main`. This pack is the #598-numbered one and adds the canonical-attack table, the gaps below, and the mutation patches. |

## Test execution — NOT TESTED in this sandbox

**NOT BUILT / NOT TESTED locally.** This sandbox has no Rust
toolchain (`cargo` isn't on `PATH`; `~/.cargo/bin/cargo.exe` doesn't
exist), so the targeted suite couldn't run here. A throwaway
detached worktree at `b552921be3` was created for the line evidence
and mutation patches below, then removed (`git worktree remove`);
the PR branch was never modified.

Exact targeted command for the host runner / GitHub Actions (tester
of record):

```sh
cargo test --release --manifest-path rust/Cargo.toml \
  -p mastercoin-shielded --test exit_wallet_audit_540 \
  -p mastercoin-shielded --test exit_wallet --test exit_l1
```

## File:line evidence at the pinned head

All lines are in
`rust/crates/mastercoin-shielded/src/exit_wallet.rs` at `b552921be3`
unless named otherwise.

### Signature verification runs before accept

`audit_signed_exit_with_fee_rate` (`:651`) is the real entry point;
`audit_signed_exit` (`:729-733`) delegates at 1 sat/vB. Order inside
the audit, in execution sequence:

1. `:656-659` — zero fee rate refused; `position.validate()?` runs
   first (network + pubkey checks, below), so no raw bytes are
   parsed against an unbound position.
2. `:660-661` — `deserialize_canonical(raw)?` then
   `parse_exit_transaction(&tx)?` (strict parse of the audited
   bytes, not a caller-supplied descriptor).
3. `:662-671` — `verify_parsed_against_position(...)` pins vault
   outpoint, CLTV locktime, nullifier, payout/anchor
   scriptPubKeys, anchor amount, and payout floor
   (definition `:538-577`; payout script `:558-560`, anchor script
   `:561-563`).
4. `:676-681` — witness script and witness preimage pinned to this
   vault/package (`PositionMismatch` otherwise).
5. `:687-698` — fee must cover the *measured* `tx.vsize()` at the
   audited rate (checked multiply `:688-690`,
   `FeeBelowTrueVsize` otherwise).
6. `:705-711` — `bip143_p2wsh_sighash(&tx, 0, witness_script,
   pegged_amount)` recomputed over exactly the audited bytes.
7. `:713-714` — signature shorter than 9 bytes or not ending in
   `SIGHASH_ALL` → `InvalidSignature`.
8. `:717-720` — `verify_ecdsa_der(holder_pubkey, &sighash, der)`;
   only `Ok(true)` continues, every other outcome (`Ok(false)` or
   `Err`) returns `InvalidSignature`. `Ok(parsed)` is reachable
   only after this (`:721`).

The helper is strict and fail-closed:
`rust/crates/mastercoin-tx/src/crypto.rs:1041-1043`
(`verify_ecdsa_der` → `verify_ecdsa_der_sec1` `:1015-1038`):
strict DER decode, `r`/`s` nonzero, `r < n`, low-S (`s ≤ n/2`,
`:1021-1027`), point-at-infinity → `Ok(false)` (`:1036`). Import
at `exit_wallet.rs:66`. No new external crate: `mastercoin-tx` is
the in-workspace `std`-only crate.

### Network is bound and compared before accept

- `ExitPosition.expected_network: Network` (`:209`) is supplied
  independently of both addresses in `ExitPosition::new`
  (`:214-223`) — it isn't derived from either destination, so
  swapping both destinations can't move the expectation.
- `ExitPosition::validate()` compares each address's `network`
  field on the `Address` values (scriptPubKeys are byte-identical
  across networks for P2WPKH): payout `:269-270`, anchor
  `:272-273`, both → `NetworkMismatch` (`:125`, `InvalidSignature`
  at `:132`).
- `validate()` is called at construction and again at the top of
  the audit (`:659`), so a position whose stored addresses were
  swapped after construction is refused at audit time too, before
  the signature check. (`ExitPosition` fields are `pub`, so this
  re-check is load-bearing, not redundant.)
- Related hardening in the same `validate()`: holder + operator
  pubkeys must be valid compressed secp256k1 points
  (`validate_compressed_pubkey`, `InvalidPubkey`), and the fee
  bound moved to `EXIT_TX_MAX_VSIZE_VB = 267`
  (`src/force_exit.rs`, replaces the 180 vB estimate).
- Callers: `git grep audit_signed_exit|ExitPosition::new` at the
  head hits only `mastercoin-shielded` source and its tests — no
  un-updated external caller. `exit_wallet.rs`/`force_exit.rs`
  aren't among the twelve mirrored shielded modules in
  `AGENTS.md`, so no `poc-rs` mirror edit is owed.
- `FORCE_EXIT_ACTIVATION_BLOCK` stays parked:
  `src/force_exit.rs:130` `pub const FORCE_EXIT_ACTIVATION_BLOCK:
  i32 = i32::MAX;` (asserted at `:1815`). No activation parameter
  moves in this PR.

## Canonical attacks

Tests are in
`rust/crates/mastercoin-shielded/tests/exit_wallet_audit_540.rs`
at the head (line numbers there).

| # | Attack | Present? | Evidence / expected refusal |
|---|---|---|---|
| 1 | Wrong-key signature (well-formed low-S DER by a non-holder key over the correct sighash) | Yes | `audit_refuses_garbage_high_s_and_wrong_key_signatures` (`:180`); wrong-key sub-case builds the sighash, signs with `sha256(b"540 not the holder")`, asserts `Err(InvalidSignature)` (`:204-222`). Same test also refuses garbage DER and a high-S malleation (`s → n−s`), with a genuine-signature control passing (`:183`). |
| 2 | Signature over tampered payload | Partial — see gap | Lifted-signature form present: holder signs a tampered copy (`outputs[0].value -= 1`), that signature is attached to the original tx, audit recomputes the sighash over the audited bytes and refuses `InvalidSignature` (`:224-245`). **Gap:** no test mutates the *raw signed bytes after signing* while keeping the genuine signature. By trace that case is still refused — a changed payout script/amount trips `verify_parsed_against_position` (`exit_wallet.rs:662-671`, `:558-575`) or the fee check (`:691-698`) before the signature check, and any field not pinned there changes the BIP-143 sighash so `:717-720` refuses — but the explicit post-signing-mutation test doesn't exist. |
| 3 | Signature valid on another network | Partial — see gap | Important framing: BIP-143 sighashes and ECDSA signatures carry no network byte, so "valid on another network" can't be refused by signature verification alone — the refusal *must* come from the network binding, which is exactly what this PR adds. Present at the position layer: mainnet payout into a regtest position, mainnet anchor, both destinations testnet, and regtest addresses under a mainnet expectation all refused `NetworkMismatch` (`:250-295`); post-construction swap refused by `validate()` (`:337-342`). **Gap:** no end-to-end test feeds `audit_signed_exit(&pos, &raw)` signed raw bytes built for another network's addresses and asserts the refusal at the audit entry point. By trace it is refused: the audit calls `position.validate()?` first (`exit_wallet.rs:659`), and the parsed payout/anchor scripts are pinned to the position's on-network addresses (`:558-563`). Same-network cross-position replay *is* covered end-to-end in `tests/exit_wallet.rs` (foreign-position raw refused at `:402-424` there). |

Neither gap is a code hole by static trace; both are missing
*test* cases at the audit entry point. This pack is docs-only and
adds no tests — the two cases above are the concrete follow-ups if
a maintainer requires entry-point coverage before merge.

## Mutation check — patches prepared, NOT EXECUTED

Both mutations were applied in the throwaway worktree, diffed, and
reverted (`git checkout --`); the worktree was then removed.
Because there's no `cargo` in this sandbox, **neither mutation was
run** — the "must fail" column is a static prediction for the host
runner to confirm, not an observed result.

**MUT-A — ignore the ECDSA verdict** (`exit_wallet.rs:717-720`):

```diff
-    match verify_ecdsa_der(position.package.vault.holder_pubkey(), &sighash, der) {
-        Ok(true) => {}
-        _ => return Err(ExitWalletError::InvalidSignature),
-    }
+    let _ = verify_ecdsa_der(position.package.vault.holder_pubkey(), &sighash, der); // MUT-A: verdict ignored
```

Must fail (predicted): `audit_refuses_garbage_high_s_and_wrong_key_signatures`
— garbage, high-S, wrong-key, and lifted-signature sub-cases would
all return `Ok(parsed)` instead of `Err(InvalidSignature)`. The
length/`SIGHASH_ALL` gate at `:713-714` still fires under MUT-A,
so this mutation cleanly isolates the ECDSA verdict itself.

**MUT-B — delete the payout network comparison**
(`exit_wallet.rs:269-270`):

```diff
-        if self.payout_address.network != self.expected_network {
-            return Err(ExitWalletError::NetworkMismatch("payout address network"));
-        }
+        // MUT-B: payout network check removed
```

Must fail (predicted): `position_refuses_wrong_network_payout_or_anchor`,
first sub-case only (mainnet payout + regtest anchor + regtest
expectation would now construct `Ok`). Honest limit: MUT-B is
only *partially* discriminating — the both-swapped and anchor
sub-cases are still caught by the surviving anchor check
(`:272-273`), so a green run under MUT-B would not prove the
payout check dead unless that first sub-case is the one observed
failing. A stronger mutation (delete both comparisons) is the
follow-up if the host run is ambiguous.

Host-runner procedure: apply one mutation at the PR head, run the
targeted command in §"Test execution", expect the named test red,
revert, expect green. Per checklist item 12, #598 shouldn't be
called mutation-checked until that red/green pair is observed
somewhere with a toolchain.

## 12-item security checklist walk

Scope note: #598 is a holder-side pre-broadcast audit in the Rust
shielded crate. It doesn't touch `src/omnicore`, consensus
parsing, or any activation height.

1. **Absolute CLTV, not per-coin CSV** — unchanged by this PR;
   the audit still pins `locktime` to the vault CLTV height
   (`exit_wallet.rs:552-554`). N/A beyond that pin.
2. **Mainnet Omni destinations P2PKH/P2SH (witness ignored)** —
   applies to Omni token destinations on L1. This exit pays BTC
   from a P2WSH vault to the holder's own addresses and carries
   the nullifier in `OP_RETURN`; no Omni balance is credited to a
   witness output by this code. The PR does require
   standard-spendable destination scripts (pre-existing check in
   `validate()`). Token-side destination policy stays with the
   (parked, unactivated) force-exit design, not this audit.
3. **Reorgs/rollbacks** — the audit is a pure function of
   `(position, raw bytes, fee rate)`; it writes no journal, ledger,
   or index state, so there's nothing to roll back. N/A.
4. **Replay (deposits, bundles, signature leaves)** — a signature
   lifted from another exit (different sighash) is refused
   (`tests/exit_wallet_audit_540.rs:224-245`); a foreign
   position's signed raw is refused (`tests/exit_wallet.rs:424`
   at the head); the nullifier is pinned per position
   (`exit_wallet.rs:555-557`). Replaying the *same* signed exit
   is just re-broadcasting the same L1 tx (same outpoint spend),
   which Bitcoin itself deduplicates.
5. **Nullifiers bound to the note** — pre-existing (note, vault)
   pair re-derivation in `validate()` is untouched; the parsed
   nullifier is pinned at `:666` / `:555-557`.
6. **Anchors checked against real roots** — no Merkle anchor in
   this code path (the "anchor" here is the CPFP fee-bump
   output). Its amount and script are pinned
   (`:561-566`). N/A.
7. **Network bound and compared** — the subject of this PR:
   independent `expected_network` compared on both `Address`
   values at construction and at audit start (`:269-273`,
   `:659`). Covered above, with the entry-point test gap noted.
8. **Untrusted counts capped before allocating** — raw bytes go
   through `deserialize_canonical` + the strict exit parser
   (`:660-661`), both pre-existing; this PR adds no
   count-driven allocation. The signature length is checked
   (`:713`) before slicing (`:716`).
9. **Crash consistency (reserve before broadcast)** — the audit
   reserves and broadcasts nothing; it's the last pure check
   *before* broadcast and fails closed (`_` arm at `:719`,
   helper `Ok(false)` paths in `crypto.rs:1026,1036`). N/A
   beyond fail-closed.
10. **Bounds at 0, `i64::MAX`, `0xffff`** — fee rate 0 refused
    (`:656-658`, tested); fee requirement uses checked multiply
    with an explicit overflow refusal (`:688-690`); amounts use
    checked add (`:570-575`). No `i64::MAX`/`0xffff` boundary
    test is added by this PR — amounts here are `u64` sats
    bounded by the pegged denomination; noted as not exercised.
11. **Exact script push encodings** — serialization is
    pre-existing (`exit_l1`); this PR's audit re-parses the raw
    bytes strictly rather than trusting constructed pushes
    (`:660-661`), and requires the trailing `SIGHASH_ALL` byte
    exactly (`:713`). No new script is built here.
12. **Mutation check** — prepared, **not executed** (no toolchain
    in sandbox). MUT-A/MUT-B patches and predicted failures are
    above; this item stays open until the host runner or CI
    observes the red/green pair.

## Bottom line for the reviewer

- Signature verification and network comparison are both present,
  fail-closed, and ordered before acceptance at the pinned head
  `b552921be3` (file:line above).
- Canonical attacks 1 is fully tested; 2 and 3 are tested in a
  neighbouring form with two plainly-stated entry-point test gaps.
- **NOT TESTED / mutation NOT EXECUTED in this sandbox** (no
  `cargo`). GitHub Actions on PR #598 is the tester of record;
  the mutation red/green pair still needs one observed run.
- No code changed by this pack; no QA verdict claimed.
