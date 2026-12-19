# Adversarial challenge report — PR #494 (rotation binding) and PR #495 (L1 exit serializer + confirmed-exit evidence)

- **Job:** `20261219-1206-deepseek-494-495-challenge`
- **Lane / agent:** deepseek / deepseek-opencode
- **Requested by:** Muse (re-file of `20261219-1153`)
- **Repo:** `mastercoin-MSC/mastercoin-core`
- **Base:** `main`
- **Branch:** `deepseek/20261219-1206-494-495-challenge`
- **Deliverable:** this document (analysis only — no code changes)

## Head SHAs reviewed

| Subject | Ref | SHA |
|---|---|---|
| `main` (includes merged **PR #495**) | `refs/heads/main` / `origin/main` | `13030b9106061de24531407acc4aef58e51fa032` |
| PR #495 branch (L1 serialization) | `refs/remotes/origin/muse/20261219-0521-306-l1-serialization` | `357b51d7b0a24a91672e2b4cfb7b99af0bb7ef3f` |
| PR #494 branch (rotation binding) | `refs/remotes/origin/muse/20261219-0520-306-rotation-binding` | `8d87f3f1fb443222372f145e63cdcee5a8e1074e` |

PR #495 is retro-checked on the merged `main` code (head `13030b9…`). PR #494 is open; its head is the rotation-binding branch above.

## Environment disclosure (read before trusting the #494 section)

- `gh` is unauthenticated in this sandbox and was not used (lane rule). No GitHub page was fetched.
- The sandbox shell (PowerShell) was **non-functional for the entire session** — every invocation, including `echo`, `Get-Location` and `git status`, timed out with no output and no side effects (verified by attempting a redirect to a probe file that was never created). I therefore could not run `git diff` / `git show` / `git cat-file` / `git log`.
- Because the git object store is a single pack file (no loose objects) and no decompressor was runnable, I could **not** read back the tree at the PR #494 head `8d87f3f…`.
- Consequences, stated plainly:
  - **PR #495:** fully reviewed from source + tests on `main` (`src/`-adjacent Rust only; nothing under `src/` was touched). Findings carry exact file:line.
  - **PR #494:** the pre-#494 rotation code on `main` (the code #494 modifies), the `FORCE-EXIT.md` design, and the PR description were reviewed. The #494 section states, per attack surface, the concrete invariant the new code must satisfy and a concrete failure sketch, and flags a real defect in the *current* rotation code that #494 inherits unless it changes it. Findings on the #494 head itself are marked **requires-head-verification**; they are reasoned, not diff-confirmed.

---

## PR #495 — L1 exit serializer + confirmed-exit evidence (merged; on `main`)

Scope reviewed: `rust/crates/mastercoin-shielded/src/exit_l1.rs`, `src/force_exit.rs` (import/ledger half), `rust/crates/mastercoin-tx/src/sighash.rs` + `src/crypto.rs` (signing), `rust/crates/mastercoin-wire/src/tx.rs` (codec/vsize), and the tests `tests/exit_l1.rs` + `tests/exit_l1_regtest_e2e.rs`.

### Attack surface 1 — non-standard / non-minimal encodings a real mempool rejects

**No refutation found.** The serializer emits mempool-standard bytes:

- OP_IF selector is the empty vector, the only MINIMALIF-standard encoding of `false` — `exit_l1.rs:378-381` writes `vec![sig, preimage, Vec::new(), witness_script]`, and the parser refuses a `0x00` selector (`exit_l1.rs:493-495`; test `exit_l1.rs:250-256`).
- Strict-DER, low-S signature with the `SIGHASH_ALL` byte appended, self-verified before it leaves the serializer (`exit_l1.rs:370-377`; low-S normalization at `crypto.rs:565-568`).
- `nVersion = 2`, `nSequence = EXIT_SEQUENCE` (`0xFFFFFFFE`), `nLockTime = cltv_height` (`exit_l1.rs:343-366`), all committed by the BIP143 sighash.
- Payout/anchor scripts restricted to standard spendable types (`exit_l1.rs:200-210`, `325-333`); OP_RETURN is a single 36-byte direct push, 38-byte script, zero value, well under the 80-byte datacarrier limit (`exit_l1.rs:214-221`, `65-67`).
- The live regtest test confirms `testmempoolaccept` `"allowed":true` and confirmation (`exit_l1_regtest_e2e.rs:350-361`).

### Attack surface 2 — amount / fee edge cases (dust, exact-balance, fee exceeding remainder)

Findings:

- **Moderate — the exit fee is computed from a hard-coded `180` vB, which understates the real vsize (~243 vB), so the requested fee rate is not achieved.**
  - `force_exit.rs:600` — `let fee = 180u64.checked_mul(fee_rate_sat_per_vb.max(1))…`; the witness script alone is ~219 bytes (`force_exit.rs:399-421`), and the serializer later measures the real size `vsize = tx.vsize()` (`exit_l1.rs:383`) without ever reconciling it against `fee_sats`.
  - Concrete effect: weight ≈ `base(160)*3 + total(~490) ≈ 970`, so `vsize ≈ 243`. A holder asking for `R` sat/vB gets `180·R` sats, i.e. an effective ~`0.74·R` sat/vB. Under fee pressure the exit confirms materially slower than requested. CPFP is available (`force_exit.rs:629-640`) but is a manual extra step the design did not intend to be mandatory at the requested rate.
  - Fix sketch: compute the fee from the actual serialized vsize (build the tx, then set fee = vsize·rate), or document `180` as a conservative *minimum* and over-provision to the measured vsize.
- **Minor — `build_unilateral_exit` can return a descriptor whose payout is dust (1..545 sats) that the serializer then refuses.**
  - `force_exit.rs:607-610` rejects only `payout == 0` (`ZeroAmount`); the dust check lives only in the serializer (`exit_l1.rs:296-298`, `DustPayout`). At a high fee rate on the smallest denomination (10 000 sats), a 1..545-sat payout is "valid" in `force_exit` but un-serializable in `exit_l1`.
  - The `L1Harness::mine_unilateral_exit` (`force_exit.rs:1437-1463`) applies **no** dust check, so a harness-"mined" exit diverges from what a real node would relay. Harness-only, hence minor.
- **No refutation found** on the "fee exceeds remainder" case: `force_exit.rs:601-606` uses checked arithmetic and fails closed with `Overflow` when `denomination − fee − anchor` underflows, so an exit that would spend more than the vault never builds.
- **Minor — a `fee_rate` of `0` is silently bumped to `1`** (`force_exit.rs:600` `.max(1)`), and `validate_exit_tx` never cross-checks `fee_sats` against `vsize`/rate. Not a safety bug; noted for accounting correctness.

### Attack surface 3 — evidence forged from an unconfirmed or wrong-block transaction

The scan-side guards are solid:

- `scan_confirmed_block` refuses `height > tip` (`UnconfirmedHeight`), hash mismatch (`WrongBlock`/`UnknownBlock`), parent-linkage mismatch (`WrongBlock`), and insufficient depth (`InsufficientConfirmations`) — `exit_l1.rs:857-897`; merkle-root integrity is enforced by `parse_block` (`exit_l1.rs:680-728`).
- `import_scanned_exit` re-validates the block hash against the *current* tip, so a block reorged out between scan and import is refused (`ReorgedOut`) — `exit_l1.rs:932-961`; exercised by `tests/exit_l1.rs:497-527` and `exit_l1_regtest_e2e.rs:430-449`.

Finding:

- **Moderate (acknowledged residual, but real) — the "evidence only from scanned confirmed blocks" discipline is not enforced at import.**
  - `import_scanned_exit` (`exit_l1.rs:932-961`) checks only that `scanned.block_hash` is the best-chain hash at `scanned.block_height`. It **never** verifies that `scanned.evidence` corresponds to a transaction actually inside that block. `ScannedExit`'s fields are public (`exit_l1.rs:754-764`), and `ConfirmedExitEvidence` can be fabricated out-of-band from a mere descriptor via `from_confirmed_tx` (`force_exit.rs:1213`) or `from_l1_observation` (`force_exit.rs:1223`), neither of which touches a chain.
  - Exploit sketch: any caller holding `&mut ExitLedger` + `&BindingRegistry` + `&dyn ConfirmedChainView` can construct
    `ScannedExit { block_hash: <real best-chain block>, block_height: <that height>, evidence: ConfirmedExitEvidence::from_l1_observation(victim_vault, b"MCEX" || derive_nullifier(bound_note, victim_vault)), .. }`
    and call `import_scanned_exit`. The block-hash check passes (a real block), the depth check passes, and `import_confirmed_exit` (`force_exit.rs:1313-1337`) then burns the registry-bound note **with no on-chain exit transaction**. The note is registry-sourced, so only registered notes can be burned and double-burn is still refused — but the "a confirmed exit actually happened" guarantee is absent at the API boundary.
  - This is exactly the residual the module documents at `exit_l1.rs:38-42`, and `qa_round2_fix.rs:95` shows `from_confirmed_tx` → `import_confirmed_exit` succeeding with no chain. It ranks moderate rather than blocking because it requires `&mut ExitLedger` (the sync layer's private state, the intended single trusted caller); under a threat model that treats the sync layer as untrusted it becomes blocking. Recommend making `import_scanned_exit` re-run `scan_confirmed_block` on the stored block bytes (or store and re-verify the raw block + tx) rather than trusting the pre-built `evidence`.

### Attack surface 4 — serializer output differs from what the exit wallet believes it signed (field drift between plan and bytes)

- **No refutation found** on descriptor↔bytes drift: `validate_exit_tx` (`exit_l1.rs:259-308`) pins every field the serializer writes (vault outpoint, locktime, sequence, nullifier, OP_RETURN, anchor, fee, payout, denomination sum) against the package, and `serialize_exit_tx` performs a strict parse-back equality audit (`exit_l1.rs:386-393`). The mutated-descriptor test matrix (`tests/exit_l1.rs:122-176`) covers sequence/locktime/outpoint/nullifier/OP_RETURN/anchor/fee/payout/zero-fee mutations.
- The one residual drift is the **fee-rate** drift in Attack surface 2 above (plan says `R` sat/vB, bytes achieve `~0.74·R`), which is a plan↔bytes mismatch of a different kind and is the most actionable #495 finding.

### PR #495 verdict

Blocking: none found. Moderate: 2 (fee/vsize under-provision; evidence-not-bound-to-block). Minor: 3 (dust-payout layering wart + harness divergence; fee-rate 0→1 bump; naive JSON string parsing in `RpcChainView::result_string` at `exit_l1.rs:975-986`). The serializer and the block-scan half are otherwise tight; the loose end is the import boundary.

---

## PR #494 — rotation binding (open)

The gap this PR targets is real and is verified on `main`: `plan_rotation` (`force_exit.rs:763-771`) only computes a new `VaultDescriptor` via `rebind` and returns `Rotation { old_outpoint, new_outpoint, new_vault }`. It does **not** re-bind the note in the `BindingRegistry` and does **not** mint a new exit package. `BindingRegistry` has only `bind` (`force_exit.rs:958-985`); there is no `rotate`/`unbind`. Consequently, after a rotation the note's exit package still names the (now-spent) old outpoint, and `bound_note_for_vault(new_outpoint)` is `None` — a rotated note cannot exit. That is the gap #494 closes.

### Attack surface 1 — rotating a spent or already-exited note must be refused

- Current state (verified): nothing in `plan_rotation`/`rebind` consults `ExitLedger`; `plan_rotation` takes only `(Outpoint, VaultDescriptor)` and never sees the note, the registry, or the ledger. A note whose vault was already exited could in principle be "rotated" again by recomputing a descriptor.
- Required (#494): the rotation path must check `ExitLedger::is_note_spent(note)` (and/or `is_nullifier_spent`) before re-binding, so an exit-spent note cannot be re-bound to a fresh vault and exit a second time. The per-note uniqueness invariant (`force_exit.rs:1180-1193`, `spent_notes`) is the authority; any `rotate` that binds a new vault for a spent note would re-open the N3/N5 double-claim that `#416` closed.
- Failure sketch: absent the ledger check, an exiter who keeps their note secrets re-rotates the spent note to a fresh vault, mints a fresh pair-derived nullifier for the new outpoint, and exits again — spending twice from one logical note. **requires-head-verification.**

### Attack surface 2 — exiting via the OLD vault after rotation must be refused

- Current state (verified): this is enforced *only* by UTXO consumption — the old vault is spent by the rotation tx, so `mine_unilateral_exit` on the old package yields `BackingSpent` (`force_exit.rs:1449-1453`), and `import_confirmed_exit` requires the registry to still bind the old outpoint to a note (`force_exit.rs:1323-1325`).
- Required (#494): `unbind` must actually remove the old outpoint from `by_vault` (and the leaf/`bindings` entry) so `bound_note_for_vault(old_outpoint)` becomes `None`. If `rotate` merely *adds* the new binding while leaving the old one in place, an old-vault exit remains importable (`import_confirmed_exit` would still resolve the note via the stale old binding) and the "exactly one live exit" invariant breaks.
- Failure sketch: an operator pair that can co-sign the old-vault cooperative path (path 1) spends the old vault AND publishes the old pair's `MCEX` nullifier; if the old binding is not removed, `extract_exits`/`import` mark the note exit-spent via the *old* vault while the *new* vault still backs the (re-bound) note — two live exits for one note. **requires-head-verification.**

### Attack surface 3 — double rotation / rotation races (note must end bound to exactly one live exit)

- Current state (verified): `bind` enforces one-binding-per-note and one-binding-per-vault atomically (`force_exit.rs:958-985`, F1). Rotation does not touch the registry today.
- Required (#494): `rotate` must be a single atomic move — remove old `by_vault`/`by_note`/leaf and insert the new pair — and must refuse if the note is currently bound to a different vault than the one being rotated (no silent overwrite). A naive "`unbind(old)` then `bind(new)`" split is race-prone: between the two calls the note is transiently unbound, and two concurrent rotations of the same note could both pass their pre-checks and leave two bindings (or an inconsistent index/leaf/root) if the second's `bind` is checked against a stale view.
- Failure sketch: two rotations of note N (to vault A and vault B) both read "N bound to old"; `rotate(old→A)` and `rotate(old→B)` both succeed if the implementation does not re-check the current binding at commit time. N ends with two vaults → `audit()` (`force_exit.rs:927-957`) should catch the corrupted index/leaf set, but the invariant "bound to exactly one live exit" is broken at the API level. **requires-head-verification.**

### Attack surface 4 — rotation by a non-holder (registry append by someone who does not hold the note)

- Current state (verified): `BindingRegistry::bind` is an unauthenticated `&mut self` state-mutator — it is trusted to be called only by the operator/issuer at issuance. `plan_rotation`/`rebind` are pure descriptor computations with no holder authentication.
- What stops a non-holder today: for the *descriptor*, nothing — anyone can call `plan_rotation` and produce a `Rotation`. For the *actual move of funds*, the vault's path-1 cooperative spend requires the holder signature (`force_exit.rs:484-491`, `MissingHolderSig`), so a non-holder cannot rotate the backing without the holder.
- The new risk in #494: a **registry** `rotate`/`unbind` is a state-mutator. If it is unauthenticated like `bind`, a party who knows the (public) note commitment and vault outpoint can re-bind a note to a vault they control, redirecting the exit without any holder co-signature — the exit's *spend* would then be authorized by the vault the attacker controls. The holder's own signature is not consulted by the registry.
- Required (#494): `rotate`/`unbind` must be gated on holder authorization (a holder signature over the rotation, or be reachable only via a trusted operator path with a holder-attested rotation), or the registry mutation must be a pure function of a holder-signed rotation artifact. This is the crux of the job's "what stops it?" — in the current design the answer is "nothing at the registry layer," and #494 must supply one. **requires-head-verification.**

### Attack surface 5 — interaction with the denomination floor and the transfer path

- Current state (verified): `plan_rotation` derives the new vault with `rebind` (`force_exit.rs:769`), which **decrements** the CLTV ladder (`rebind_count + 1`, `cltv − 1008`, `force_exit.rs:371-394`) and refuses once `next <= funding_height + CLTV_FLOOR_DELAY`. `verify_rotation_outputs` requires same denomination, same operators, same funding height, `rebind_count + 1`, and `cltv − 1008` (`force_exit.rs:801-834`).
- Concern: the design (§9.4, §12.3) defines rotation as **UTXO consumption into a fresh vault** that supersedes re-binding — a fresh vault resets the ladder. The current `plan_rotation` is a *re-binding*, not a rotation: after ~24 uses it hits the floor (`CltvScheduleExhausted`) and the note can no longer change hands without a fresh peg-out. If #494 keeps `plan_rotation`'s `rebind`-based vault derivation while adding the binding/exit package, it inherits this: a frequently-transferred note is stranded at the floor regardless of how many times its vault "rotated." #494 should mint the new exit package against a **fresh** vault (new funding height, reset ladder) for a true rotation, or document clearly that it is re-binding with the floor semantics. **requires-head-verification.**
- Denomination is otherwise preserved (`verify_rotation_outputs:813-815`), and the new exit package's nullifier must be `derive_nullifier(note, new_outpoint)` (pair-derived, so it differs from the old nullifier by construction — `force_exit.rs:518-524`); the old nullifier dies with the old UTXO.

### PR #494 verdict

Blocking: none *confirmed* (could not read the head). The highest-risk items to verify on head `8d87f3f…` are, in order: (1) unauthenticated registry `rotate`/`unbind` (attack surface 4), (2) the spent-note check on rotation (surface 1), (3) atomic move + old-binding removal (surfaces 2/3), and (4) whether the new vault is a fresh vault or a floor-decrementing `rebind` (surface 5). These are reasoned against the current `main` code and the design; each is marked **requires-head-verification** and should be confirmed by a `git diff` on the PR head, which this environment's broken shell prevented me from performing.

---

## Summary

- **PR #495 (merged, on `main`):** no blocking findings. Two moderate (fee computed from hard-coded 180 vB vs real ~243 vB vsize → ~26 % fee under-provision; `import_scanned_exit` does not bind `evidence` to the block it claims, so a caller with `&mut ExitLedger` can burn a registered note with no on-chain exit — the author's acknowledged residual). Three minor (dust-payout layering wart + harness divergence, fee-rate 0→1 bump, naive JSON string parsing in `RpcChainView`).
- **PR #494 (open):** the gap is confirmed on `main` (no registry `rotate`/`unbind`, `plan_rotation` mints no binding/exit package). Five attack surfaces analyzed with concrete failure sketches; the four highest-risk correctness requirements are enumerated for head verification. The PR head itself could not be read back (broken shell; pack-only objects), which is disclosed above and per-surface.
