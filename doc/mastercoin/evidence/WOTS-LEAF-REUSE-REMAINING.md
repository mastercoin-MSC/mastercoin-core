# #271 hash-only — remaining WOTS+ leaf-reuse paths: audit, fix, attack tests

Date: 19 Dec 2026. Branch-only. No activation changes; nothing in this document is a
merge-readiness claim for Wave 1. This document records which tests exist; it makes no
audit or red-team claim.

Tests have **NOT been run by the author**: the authoring sandbox has no Rust toolchain
(`cargo` not found). Verification is the host runner's targeted build and GitHub Actions
on the draft PR. Every "now refused" below states what the cited code does, not an
observed test pass.

## 1. What #482/#519 already cover (excluded here, verified against local refs)

Both are branch-only and are **not** ancestors of `origin/main` as of this audit
(`git merge-base --is-ancestor` returns 1 for `2a5d828085` and `be131e96bd`):

- `origin/muse/20261219-1144-482-wots-leaf-reuse` — tombstones `(owner_pq_root,
  leaf_index) -> bundle sighash` in `SettlementRegistryV3` so a rollback cannot free a
  WOTS+ leaf for a different bundle (identical bundle may return).
- `origin/muse/20261219-1922-519-520-reorg-feebump-strand-fix` — watcher-attested
  deposit-replacement links so the #482 pin does not strand fee-bumped deposits.

Both branches touch only `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs` and
its tests. On `main` (this branch's base) the registry still frees leaves on rollback
(`rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs:236` `rollback_to`, `:246`
`used_leaves.clear()` then rebuild-from-journal). That path is #482's, so it is **not**
re-fixed here; re-implementing it would collide with that branch. Everything below is a
different path: the signer.

## 2. Finding R1 (fixed): the signer itself allowed same-leaf two-digest signing

All WOTS+ signing in the Rust workspace funnels through `HashMerkleKeypair` in
`rust/crates/mastercoin-wire/src/pq_hash.rs` (`sign_next`/`sign_at_leaf` are the only
callers of the private `sign_wots_internal`). Affected entry points before the fix:

- `sign_at_leaf(&self, leaf_index, msg_hash)` kept **no record of signed leaves**. Any
  caller could sign two different digests at one one-time leaf and obtain two valid
  signatures. Reachable from production code at
  `rust/crates/mastercoin-tx/src/main.rs:2015` (`pq-sign`, `--leaf` is a free CLI argument
  at `:1948`), `:2241` (`pq-sign-claim`, builder at `:2134`), and the stateless WoT CLI
  wrappers `create_initial_at_leaf` (`rust/crates/mastercoin-escrow/src/wot_pq.rs:1848`),
  `create_rotation_at_leaves` (`:1896`), and the `create_signed_at_leaf` family.
- **Mixed-API path:** `sign_next` tracked only its own `next_leaf` cursor, so
  `sign_at_leaf(0, a)` followed by `sign_next(b)` signed leaf 0 twice.
- **Concurrent path:** because `sign_at_leaf` takes `&self`, two threads sharing an
  `Arc<HashMerkleKeypair>` could race the same leaf with different digests; nothing
  serialized or recorded either call.
- **Crash/restart path:** `from_seed`/`from_zeroizing_seed` always initialized
  `next_leaf: 0`, the cursor had **no getter**, and there was no resume constructor. A
  signer that crashed after publishing a signature restarted at leaf 0 and reused it.
  The stateless CLIs amplify this: every process invocation is a fresh instance whose
  only leaf-discipline is the operator typing a correct `--leaf` value.

In-repo test helpers proved the behavior was relied on accidentally: three helpers signed
a dummy digest (`0x99…`/`[9;32]`) at a leaf and then signed the real sighash at the same
leaf (former `shielded_v3.rs` dummy_sig block, former `shielded_v3_settlement.rs:661`,
former `shielded_v3_settlement_adversarial.rs:116`). The sighash does not cover
signatures, so those dummies never needed to be real signatures.

### Fix (this branch, `rust/crates/mastercoin-wire/src/pq_hash.rs`)

- `signed_leaves: Mutex<BTreeMap<u32, [u8;32]>>` + `reserve_leaf` (`:731`): every signing
  entry point reserves `leaf -> msg_hash` **before** any chain value is produced
  (reserve-before-release; a panic after reservation burns the leaf). Same leaf + same
  digest stays allowed — WOTS+ is deterministic, so the identical signature is reproduced
  and nothing new leaks; this preserves identical-resubmission after a crash. Same leaf +
  different digest, a below-floor leaf, or poisoned reservation state all fail closed.
  The `Mutex` is what closes the concurrent `&self`/`Arc` race: exactly one digest wins.
- `sign_at_leaf` (`:791`) calls `reserve_leaf` after the bounds check, before deriving the
  leaf secret. Bounds/refusal errors burn nothing.
- `sign_next` (`:768`) now skips leaves reserved by either API (`is_leaf_used`) and still
  advances its cursor before signing.
- Restart/resume: `next_leaf()` getter (`:694`), `used_leaf_indices()`,
  `is_leaf_used()`, and resume constructors `from_seed_with_next_leaf` (`:598`) /
  `from_zeroizing_seed_with_next_leaf` (`:581`). Leaves below the resumed cursor become a
  `signing_floor` that refuses every digest (their original digests are unknown after a
  restart). `next_leaf > 2^height` refuses construction; `next_leaf == 2^height` is a
  validly exhausted tree that refuses all signing. `from_seed` still starts at 0 and is
  documented as new-tree-only.
- `remaining_signatures()` now counts leaves taken by **either** API plus the resumed
  floor (previously it only subtracted the `sign_next` cursor, so `sign_at_leaf` usage was
  invisible to callers that check it before signing, e.g. `wot_pq.rs:318`).
- The three dummy-signing test helpers now build zero-chain placeholder
  `HashMerkleSignature`s without signing (`shielded_v3.rs`, `shielded_v3_settlement.rs`,
  `tests/shielded_v3_settlement_adversarial.rs`), and two verifier-side fixtures that
  must *produce* a reuse signature to attack the registry now do so through a fresh
  cloned keypair instance from the same seed (same root, empty reservations) — which is
  exactly how a cloned/stateless signer reaches a verifier, so the registry tests still
  test the registry.

### Attack tests (`rust/crates/mastercoin-wire/tests/wots_leaf_reuse_attack.rs`)

Through the public API only, each showing a concrete attack refused:

- `second_digest_at_same_leaf_is_refused` — second different digest at one leaf returns
  the refusal error; same_digest re-sign reproduces the identical signature bytes; other
  leaves still sign and verify.
- `sign_next_never_reuses_a_leaf_taken_by_sign_at_leaf` — mixed-API attack in both
  directions, plus exhaustion across both APIs fails closed.
- `concurrent_signers_cannot_sign_two_digests_at_one_leaf` — two threads race one leaf
  through an `Arc`; exactly one signature is produced; the losing digest stays refused.
- `restart_with_persisted_cursor_burns_old_leaves` — sign, persist `next_leaf()`, drop
  (crash boundary), resume: old leaves refuse every digest including their originals,
  signing continues at the persisted cursor.
- `resumed_cursor_bounds_are_fail_closed` — cursor at capacity constructs but signs
  nothing; cursor beyond capacity (incl. `u32::MAX`) refuses construction.
- `fresh_instance_is_a_new_tree_not_a_resume` — pins the documented `from_seed` contract.

## 3. Verifier-side paths audited, no new hole found beyond R1/#482

- **Shielded v3 bundles:** intra-bundle `(owner_pq_root, leaf_index)` duplicates refused
  in `validate_structure` (`rust/crates/mastercoin-wire/src/shielded_v3.rs:741`);
  `verify_public_authorization` (`:813`) is documented as not-a-settlement-gate.
  Cross-bundle: `SettlementRegistryV3::check_bundle_against_registry`
  (`shielded_v3_settlement.rs:165`) refuses used leaves; rollback freeing is #482's
  tombstone (branch-only, §1). Snapshot restore rebuilds `used_leaves` from the journal
  and rejects snapshots that repeat a leaf, so a registry restart does not lose pinning
  for *accepted* bundles.
- **WoT overlay / bond ledger:** `PqWotOverlay` and `BondCapacityLedger` each keep a
  `used_wots_leaves` set (`rust/crates/mastercoin-escrow/src/wot_pq.rs:679`, `:1413`) and
  refuse a second artifact on a consumed `(pq_root, leaf_index)` (rotation checks both
  roots and the new==prev alias). These are in-memory verifier stores whose restart path
  is artifact replay through the same accept functions, which re-populates the sets.
- **`WotsPlusSecretKey` latch:** `sign_once` (`pq_hash.rs:378`) sets `used` before signing
  and zeroizes the seed; a second call on the *same instance* errors (existing unit test).
  It is used only inside `HashMerkleKeypair` construction, not as a standalone signer.

## 4. Residual risks (not fixed here, stated plainly)

- **Cloned/fresh instances (inherent):** anyone holding the master seed can construct a
  new `HashMerkleKeypair` with an empty reservation map, or a fresh `WotsPlusSecretKey`
  via `from_seeds` (`pq_hash.rs:351`); determinism makes this a key-copy, and no
  in-library state can prevent it without breaking legitimate multi-process signers.
  Defense is necessarily verifier-side `(root, leaf_index)` pinning: present for shielded
  v3 settlement and the WoT/bond stores, absent below.
- **MCQR claim verification has no leaf pinning:**
  `PqRecoveryState::verify_emergency_claim`
  (`rust/crates/mastercoin-indexer/src/pq_recovery.rs:183`, signature check at `:312`) is
  a stateless `&self` report — the same `(pq_root, leaf_index)` with a different claim
  digest (different destination/cutoff) verifies as `valid: true` again, and no accepted
  claim is recorded. That is safe only while the report moves no funds and any future
  recovery-settlement consumer pins leaf→first-digest itself, tombstone-style like #482.
  Recorded as a remaining item; adding claim-consumption state touches indexer snapshot
  formats and belongs in its own change, not bundled into this signer fix.
- **Stateless CLI leaf choice remains operator-supplied:** `pq-sign`/`pq-sign-claim`
  (`rust/crates/mastercoin-tx/src/main.rs:1948`, `:2134`) and `mastercoin-wot` take the
  leaf as a flag and construct a fresh keypair per process, so cross-invocation reuse is
  prevented only by the operator and the verifiers above. A `-next-leaf` state file for
  these CLIs (persist-before-print, resume via `from_zeroizing_seed_with_next_leaf`) is
  the obvious follow-up; it changes CLI UX/file formats, so it is proposed, not snuck in.
- **Signer crash-consistency is a caller duty:** the library now makes the persisted
  cursor expressible (`next_leaf()`, `used_leaf_indices()`) but cannot fsync for the
  caller. The documented contract is persist-before-publish, then resume; publishing
  before persisting can still reuse a leaf after a crash.

## 5. Security checklist (per SECURITY-CHECKLIST.md items 1–12)

1. Per-coin timelocks / OP_CSV vs CLTV — **N/A**: no scripts or timelocks touched.
2. Witness-output / address-class restrictions; Exodus/lock/empty rejection — **N/A**:
   no output or address handling touched; MCQR findings above don't change address rules.
3. Reorgs/rollbacks roll back with the journal — **PASS (unchanged here)**: settlement
   rollback semantics untouched; the rollback-frees-leaf case remains #482's branch fix.
4. Replay: deposits, bundles, signature leaves cannot be reused — **PASS for the signer
   paths in scope**: R1 refusals above; bundle/deposit replay already covered by existing
   settlement tests; MCQR stateless-report exception recorded in §4.
5. Nullifiers/seeds bound to the note — **N/A**: no nullifier derivation changed.
6. Anchors checked against real roots — **N/A**: anchor gates untouched.
7. Network bound and compared — **N/A**: no network handling changed (claim digests
   already bind the network tag).
8. Counts from untrusted bytes capped before allocating — **PASS**: the only new count is
   the caller-supplied resumed `next_leaf`, bounds-checked against `2^height` (≤1,024)
   before any allocation that depends on it; `used_leaf_indices` output is likewise ≤1,024.
9. Crash consistency: reserve/record before broadcast, never release on error — **PASS**:
   leaf reserved before signing and never un-reserved; cursor advanced before signing;
   bounds errors reserve nothing; the persist-before-publish contract is documented in code.
10. Bounds (0xffff / i64::MAX / zero / property-0) — **PASS for touched code**: leaf
    bounds use `>= 2^height`; `u32::MAX` resumed cursor is attack-tested; no amounts touched.
11. Exact script push encodings / preimage sizes — **N/A**: no scripts or preimages changed;
    signature byte formats are unchanged.
12. Mutation check — **PASS by construction (execution NOT TESTED, see header)**: removing
    the `reserve_leaf` check/insert must fail three named attack tests, and removing the
    `signing_floor` check must fail the two restart tests; the host/CI run is the judge.

## 6. Scope

Touched: `rust/crates/mastercoin-wire/src/pq_hash.rs` (signer guard + resume API),
two `mastercoin-wire` test helpers and one integration-test helper that were themselves
reusing leaves, new `rust/crates/mastercoin-wire/tests/wots_leaf_reuse_attack.rs`, and
this file. No `src/` (L1), no consensus, no activation heights, no wire-format changes:
existing signatures, roots, and snapshot formats are byte-identical to before.
