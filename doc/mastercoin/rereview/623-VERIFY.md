# PR #623 (#271 WOTS+ leaf reuse, remaining signer paths) — verification evidence pack

- Job: `20261219-2161-mcb-verify-623-618` (this branch). Docs-only job; no code changed here.
- Purpose: verdict-ready evidence for Muse's QA decision. This pack states which tests
  exist and what was observed when they were run. It makes no audit or red-team claim and
  declares no QA verdict — Muse owns the verdict.
- Date of verification: 19 Dec 2026, on this machine (macOS, `cargo 1.100.1`).

## Refs pinned (live head, three independent routes agree)

| Ref | Commit |
|---|---|
| PR #623 head `muse/2130-271-wots-leaf-reuse-remaining` | `79f3be82ccf37a074807e01ccda1e84907dbdc52` |
| Base `origin/main` | `084df34991e1f84fb86fc325f4e3667ef629813e` |
| This verify branch base | `origin/main` at the same commit above |

Pinned via `git ls-remote origin`, `git rev-parse origin/muse/2130-271-wots-leaf-reuse-remaining`,
and `gh pr view 623` (`headRefOid` matches, state OPEN, draft, base `main`). The PR is a single
commit on top of `origin/main`: `wire: refuse signer-side WOTS+ leaf reuse + restart resume (#271)`.
Files: `rust/crates/mastercoin-wire/src/pq_hash.rs` (guard), `shielded_v3.rs`,
`shielded_v3_settlement.rs`, `tests/shielded_v3_settlement_adversarial.rs` (fixture updates),
new `tests/wots_leaf_reuse_attack.rs`, and the author's
`doc/mastercoin/evidence/WOTS-LEAF-REUSE-REMAINING.md`.

## What the change does (from the diff, not the commit message)

`HashMerkleKeypair` gains `signed_leaves: Mutex<BTreeMap<u32, [u8;32]>>` and a
`signing_floor`. Every signing entry point calls `reserve_leaf` before any chain value is
produced: same leaf + same digest re-derives the identical deterministic signature; same
leaf + different digest, a below-floor leaf, or poisoned mutex state all fail closed.
`sign_next` skips leaves reserved by either API. New resume constructors
(`from_seed_with_next_leaf` / `from_zeroizing_seed_with_next_leaf`) burn leaves below the
persisted cursor for every digest, and `next_leaf()` / `used_leaf_indices()` /
`is_leaf_used()` expose the state a wallet must persist. The author's sandbox reported
NOT TESTED (no cargo); the runs below are this job's, on the pinned head.

## Tests run (targeted, on the pinned head in a detached worktree)

Command: `cargo test -p mastercoin-wire` (plus the named suite first). Observed:

| Suite | Result |
|---|---|
| `tests/wots_leaf_reuse_attack.rs` (new, 6 cases) | 6 passed, 0 failed |
| Unit tests `src/lib.rs` | 52 passed, 0 failed |
| `tests/shielded_v3_settlement_adversarial.rs` | 7 passed, 0 failed |
| `tests/shielded_v3_snapshot_allocation.rs` | 1 passed, 0 failed |
| Total | **66 passed, 0 failed** |

### Canonical variant required by the job — observed

Reusing a WOTS+ leaf / one-time key a second time must be refused, including across a
restart/resume. Covered by named cases in `wots_leaf_reuse_attack.rs`, all passing:

- `second_digest_at_same_leaf_is_refused` — second, different digest at leaf 2 returns the
  `refusing WOTS+ one-time leaf reuse` error; the same digest re-signs to byte-identical
  signature bytes; other leaves still sign and verify.
- `restart_with_persisted_cursor_burns_old_leaves` — sign two digests, persist
  `next_leaf()` (= 2), drop the keypair (crash boundary), resume with
  `from_zeroizing_seed_with_next_leaf`: leaves 0 and 1 refuse every digest including their
  originals, the Merkle root is unchanged, and signing continues at leaf 2.
- `concurrent_signers_cannot_sign_two_digests_at_one_leaf` — two threads race leaf 5
  through an `Arc`; exactly one signature is produced and the losing digest stays refused.
- `sign_next_never_reuses_a_leaf_taken_by_sign_at_leaf` — mixed-API reuse refused in both
  directions; exhaustion across both APIs fails closed.
- `resumed_cursor_bounds_are_fail_closed` — cursor at capacity constructs but signs
  nothing; cursor beyond capacity (including `u32::MAX`) refuses construction.
- `fresh_instance_is_a_new_tree_not_a_resume` — pins that plain `from_seed` starts at
  leaf 0, so cross-process protection still depends on the caller persisting the cursor
  and on verifier-side `(root, leaf_index)` pinning. This is a documented contract, not a
  hidden gap: a brand-new instance from the same seed has an empty reservation map by
  design, and the resumed-constructor docs state the persist-before-publish requirement.

### Mutation check (checklist item 12) — observed, not just by construction

In the throwaway worktree, the different-digest refusal arm in `reserve_leaf` was replaced
with `Ok(())` and the suite re-run: `second_digest_at_same_leaf_is_refused`,
`sign_next_never_reuses_a_leaf_taken_by_sign_at_leaf`, and
`concurrent_signers_cannot_sign_two_digests_at_one_leaf` all failed (3 passed, 3 failed).
The file was then restored byte-identical (`git status` clean) and the suite passes again.
Deleting the critical check fails tests, as required.

## Security checklist (item by item)

1. **Balances belong to addresses not coins; absolute CLTV not CSV** — N/A. The change is
   signer-side WOTS+ bookkeeping in `mastercoin-wire`; it touches no balance, timelock, or
   script code.
2. **Mainnet Omni ignores witness outputs (P2PKH/P2SH only; reject Exodus/lock/empty)** —
   N/A. No destination or output-type handling is changed.
3. **Reorg/rollback of every credit** — N/A for this PR, with a named boundary. Settlement
   rollback leaf-freeing (`shielded_v3_settlement.rs` `rollback_to`) is the #482/#519
   surface, branch-only and explicitly not re-fixed here; re-implementing it would collide
   with that branch. Nothing in this PR changes credit or rollback behaviour. Reviewers
   should not read this PR as covering reorg safety of credits.
4. **Replay of deposits/bundles/leaves** — PASS (leaf level). A reserved leaf refuses any
   different digest on replay, sequentially, mixed-API, concurrently, and after a resumed
   restart; same-digest replay reproduces the identical signature and leaks nothing new.
   Deposit/bundle replay is untouched (verifier-side registry pinning, #482's surface).
5. **Nullifiers/seeds bound to the note** — N/A. No nullifier or note concept exists in
   this signer. Seed handling is unchanged apart from the resume constructors: non-zero
   32-byte seed still enforced, temporary seed buffers still zeroized.
6. **Anchors checked against real roots** — PASS. Every attack test verifies signatures
   against the keypair's Merkle root via `verify_hash_merkle_signature`, and the restart
   test asserts the resumed keypair's root equals the pre-crash root.
7. **Network bound and compared** — N/A. `HashMerkleKeypair` signing takes no network
   parameter and this change introduces none; network binding lives in other wire types
   (`McqrBinding`) that are untouched.
8. **Untrusted counts capped before allocating** — PASS. Tree height is bounded to
   `1..=10` (`MIN/MAX_HASH_MERKLE_HEIGHT`), so leaves are at most 1,024;
   `from_seed_with_next_leaf` refuses `next_leaf > 2^height` before deriving the tree, and
   `used_leaf_indices()` output is bounded by the same 1,024.
9. **Crash consistency — reserve before broadcast** — PASS. `reserve_leaf` runs before any
   chain value is produced (a panic after reservation burns the leaf), `sign_next` advances
   its cursor before signing, and the resume constructors document the
   persist-cursor-before-publish contract. The restart test exercises exactly this
   crash boundary.
10. **Bounds at 0xffff / i64::MAX / zero** — PASS for the bounds this code has. Leaf index
    at or beyond `2^height` is refused; a resumed cursor of `u32::MAX` refuses
    construction; an exhausted tree (cursor at capacity) refuses every signature. There is
    no 16-bit count or i64 amount in this signer, so the `0xffff` / `i64::MAX` sub-cases
    are N/A.
11. **Exact script push encodings, OP_FALSE empty push, pinned preimage sizes** — N/A. No
    script construction or preimage handling is changed.
12. **Mutation check — deleting a critical increment fails a test** — PASS, observed (see
    above): neutralizing the different-digest refusal fails 3 of the 6 new tests.

## Scope and limits of this evidence

- Only `mastercoin-wire` targeted tests were run; no full workspace suite, no C++ tests.
- The stateless CLI callers (e.g. `pq-sign --leaf`) still depend on the operator or caller
  persisting leaf usage across processes; this PR makes that state expressible and
  fail-closed on resume but cannot fsync for the caller. The evidence pack on the PR
  branch states the same limit.
- No claim is made about #482/#519 settlement-registry behaviour; those branches were not
  ancestors of the tested head and were not tested here.
