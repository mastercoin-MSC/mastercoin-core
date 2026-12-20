# PR #623 — #271 WOTS+ leaf-reuse attack tests: verification pack

- Job branch: `muse/20261220-0027-verify-623-wots271`. Docs only; no code changed in this job.
- This pack records evidence and named gaps. It declares no QA verdict and makes no audit claim; Muse owns the verdict.
- **NOT TESTED / NOT BUILT in this sandbox** (see §3). Host CI on the draft PR is the tester of record for execution.

## 1. Re-pinned head (local `origin/*` refs; sandbox cannot reach github.com)

| Ref | Commit |
|---|---|
| PR #623 head, `origin/muse/2130-271-wots-leaf-reuse-remaining` | `79f3be82ccf37a074807e01ccda1e84907dbdc52` |
| Base, `origin/main` (also this job branch's HEAD before this doc) | `084df34991e1f84fb86fc325f4e3667ef629813e` |

The PR is one commit on `origin/main`: `wire: refuse signer-side WOTS+ leaf reuse + restart resume (#271)`.
Corroboration: `git rev-parse origin/muse/2130-271-wots-leaf-reuse-remaining`, `git log --oneline origin/main..79f3be82cc` (1 commit), and the commit body naming `wots_leaf_reuse_attack.rs` all agree.
Diff (`origin/main...79f3be82cc`, 6 files, +591/−13): `rust/crates/mastercoin-wire/src/pq_hash.rs`, `src/shielded_v3.rs`, `src/shielded_v3_settlement.rs`, `tests/shielded_v3_settlement_adversarial.rs`, new `tests/wots_leaf_reuse_attack.rs`, new `doc/mastercoin/evidence/WOTS-LEAF-REUSE-REMAINING.md`.
No activation parameter, `src/`, consensus, or wire-format change appears in the diff (grep for `ACTIVATION|FORCE_EXIT` over the diff returns only the author's prose stating none).

## 2. What each claimed leaf-reuse test proves (file:line on the pinned head)

Guard under test: `pq_hash.rs:731` `reserve_leaf` (different-digest and below-floor arms refuse; same leaf+same digest is idempotent), called by `sign_at_leaf` at `pq_hash.rs:803` before `sign_wots_internal` (`pq_hash.rs:805`); `sign_next` (`pq_hash.rs:768`) skips reserved leaves (`:770`) and advances before signing (`:779`).

| Test (in `rust/crates/mastercoin-wire/tests/wots_leaf_reuse_attack.rs`) | Proves |
|---|---|
| `second_digest_at_same_leaf_is_refused` `:34` | Sequential attack: leaf 2 signs digest A (`:40`, verifies `:41`), digest B is refused with `refusing WOTS+ one-time leaf reuse` (`:45-49`); same-digest re-sign is byte-identical (`:57-58`); leaf 3 still signs B (`:62`). |
| `sign_next_never_reuses_a_leaf_taken_by_sign_at_leaf` `:67` | Mixed-API both directions: `sign_at_leaf(0)` then `sign_next` lands on leaf 1 (`:79-80`); `sign_at_leaf(1, other)` refused (`:85`); exhaustion across both APIs fails closed (`:88-91`). |
| `concurrent_signers_cannot_sign_two_digests_at_one_leaf` `:95` | Two threads race leaf 5 via `Arc`/`&self` (`:104-106`); exactly one wins and verifies, both-win/both-lose panic (`:108-120`); loser stays refused, winner re-derives (`:129-130`). |
| `restart_with_persisted_cursor_burns_old_leaves` `:134` | Persist `next_leaf()==2` (`:149,152`), drop (crash boundary `:150`), resume via `from_zeroizing_seed_with_next_leaf` (`:157`): leaves 0–1 refuse every digest incl. originals (`:162-163`), root unchanged (`:159`), signing continues at leaf 2 (`:164-165`). |
| `resumed_cursor_bounds_are_fail_closed` `:171` | Cursor == capacity (4/4) constructs but signs nothing (`:174-178`); cursor 5 and `u32::MAX` refuse construction (`:182-185`). |
| `fresh_instance_is_a_new_tree_not_a_resume` `:189` | Pins the contract only: plain `from_seed` starts at leaf 0 with empty reservations (`:195-197`). It does **not** attempt a reuse attack (see gap G1). |

Fixture changes are consistent with the guard, not test-weakening by inspection: dummy signatures that burned leaves become unsigned placeholders in `shielded_v3.rs` (diff at `:996`), `shielded_v3_settlement.rs` (diff at `:658`) and `tests/shielded_v3_settlement_adversarial.rs:116-128`; registry-reuse fixtures now sign via a fresh cloned keypair (same file `:158-172`), so the verifier gate is still exercised by a signer that really reuses a leaf.

## 3. Test execution — NOT TESTED in this sandbox

A detached throwaway worktree at `79f3be82cc` was created inside the workspace (`.verify623-tmp/`, removed afterwards). The targeted command was attempted verbatim:

```text
cargo test --release --manifest-path .verify623-tmp/rust/Cargo.toml -p mastercoin-wire --test wots_leaf_reuse_attack --test wots_probe_untested_attack
cargo : The term 'cargo' is not recognized as the name of a cmdlet, function, script file, or operable program.
```

No `cargo`/`rustc` exists on this machine (`$env:USERPROFILE\.cargo\bin` absent), and the sandbox cannot reach github.com or start WSL, so no toolchain could be fetched. Therefore: **0 tests run, 0 passed — execution is NOT TESTED here**, matching the PR author's own `NOT TESTED locally (no cargo in sandbox)` note. The exact command above (drop `--test wots_probe_untested_attack`, which was a throwaway probe, §5) is what host CI must run on the PR head.

## 4. Coverage challenge — WOTS+ signing paths vs. leaf-reuse attack tests

Signing/entry paths enumerated on the pinned head:

| Path | Location | Leaf-reuse attack test in PR #623? |
|---|---|---|
| `HashMerkleKeypair::sign_at_leaf` (`&self`) | `pq_hash.rs:791` | Yes — sequential, concurrent, mixed-reverse (§2). |
| `HashMerkleKeypair::sign_next` (`&mut`) | `pq_hash.rs:768` (delegates `:780`) | Yes — mixed, exhaustion, restart continuation. |
| Resume constructors `from_seed_with_next_leaf` / `from_zeroizing_seed_with_next_leaf` | `pq_hash.rs:598` / `:581` | Yes — floor burn + bounds. Plain `from_seed`/`from_zeroizing_seed` (`:592`/`:568`) — contract pin only. |
| `WotsPlusSecretKey::sign_once` / `from_seeds` (public, low-level) | `pq_hash.rs:378` / `:351` | **No new test.** Only the pre-existing same-instance latch unit test (`pq_hash.rs:1126-1138`). See G2. |
| `sign_wots_internal` (private) | `pq_hash.rs:391` | Not directly reachable; only via the two paths above. |
| Stateless CLI signers: `mastercoin-tx` `pq-sign` / `pq-sign-claim` | `mastercoin-tx/src/main.rs:2015`, `:2241` (fresh keypair per process) | **No.** See G3. |
| Escrow WoT wrappers `create_initial_at_leaf` / `create_rotation_at_leaves` / `create_signed_at_leaf` family | `mastercoin-escrow/src/wot_pq.rs:1875`, `:1942`, `:1945`, `:2121` | **No** signer-side attack test in this PR (verifier-side `used_wots_leaves` at `wot_pq.rs:679` is pre-existing). See G3. |
| Shielded-v3 settlement verifier (cross-bundle `(root, leaf)`) | `shielded_v3_settlement.rs:165` `check_bundle_against_registry` | Covered by pre-existing/updated registry tests via cloned signer (§2), not by the new file. Rollback path is G4. |
| MCQR emergency-claim verifier | `mastercoin-indexer/src/pq_recovery.rs:183` `verify_emergency_claim` | **No.** See G5. |

### Named gap list (no leaf-reuse attack test in PR #623)

- **G1 — Cloned/fresh `HashMerkleKeypair` instance, same seed.** A second instance has an empty `signed_leaves` map (`pq_hash.rs:667`), so it can sign a different digest at an already-used leaf and both signatures verify. The PR documents this as inherent (author evidence §4) and only pins the empty state (`wots_leaf_reuse_attack.rs:189`). No test in the PR drives the attack or shows a verifier refusing it at the signer layer — by design there is nothing to refuse; defence is verifier-side `(root, leaf_index)` pinning.
- **G2 — Low-level `WotsPlusSecretKey` clone.** Two `from_seeds([0x11;32],[0x22;32],7)` instances each `sign_once` a different digest; the `used` latch (`pq_hash.rs:379-384`) is per-instance. Publicly exported (`lib.rs:34`). No attack test; the PR's evidence (§3) notes it is used only inside keypair construction, but the type is public API.
- **G3 — Cross-process stateless CLIs.** `pq-sign`/`pq-sign-claim` and the WoT wrappers build a fresh keypair per invocation with an operator-supplied `--leaf`; in-library state cannot persist. No test; author proposes a `-next-leaf` state file as a follow-up (evidence §4).
- **G4 — Settlement rollback frees leaves on `main`.** `shielded_v3_settlement.rs:236` `rollback_to` clears `used_leaves` at `:246` and rebuilds from the journal, so a rolled-back leaf can be re-pinned to a different bundle on this base. Explicitly left to branch-only #482/#519; this PR must not be read as covering it.
- **G5 — MCQR claim verification has no leaf pinning.** `verify_emergency_claim` (`pq_recovery.rs:183`) is a stateless report: the same `(pq_root, leaf_index)` with a different claim digest verifies again, and no accepted claim is recorded. Safe only while it moves no funds; any future settlement consumer must pin leaf→first-digest itself. No test in this PR.
- **G6 — Poisoned-mutex fail-closed arm.** `reserve_leaf`'s poisoned-lock refusal (`pq_hash.rs:738-742`) and `remaining_signatures()==0` on poison (`:685`) have no test; triggering poisoning through the public API requires a panic while the lock is held, which no current public path does.

## 5. One untested attack attempted (probe, throwaway worktree only)

A probe test file `wots_probe_untested_attack.rs` was written **only** in the throwaway worktree (deleted with it; never on this branch) driving G1+G2: (a) `kp1.sign_at_leaf(2, A)`, then a fresh same-seed `kp2.sign_at_leaf(2, B)`, asserting both verify; (b) two cloned `WotsPlusSecretKey`s signing different digests, asserting both verify against one `public_key()`.
**Result: NOT RUN** — same `cargo not recognized` failure as §3. Statically (labelled inference, not observation): both attacks succeed, because `sign_wots_internal` (`pq_hash.rs:391`) is deterministic in `(sk_seed, pub_seed, leaf_index, msg_hash)`, a fresh keypair starts with an empty reservation map (`pq_hash.rs:667`), and `sign_once`'s latch is per-instance (`pq_hash.rs:363,379`). This confirms G1/G2 are real signer-layer holes whose only defence today is verifier-side pinning; host CI can confirm by adding the probe to the PR head.

## 6. Mutation check — attempted, NOT OBSERVED, restored

In the throwaway worktree, the different-digest arm of `reserve_leaf` (`pq_hash.rs:749-752`) was replaced with `Some(_) => Ok(())` and the targeted suite re-attempted. It failed to run (`cargo not recognized`, §3), so **no mutation failure was observed in this sandbox**. By construction (inference): `second_digest_at_same_leaf_is_refused` calls `.unwrap_err()` at `wots_leaf_reuse_attack.rs:45`, which would panic on the mutated `Ok`, and the concurrent/mixed tests assert refusal at `:85` and `:117` — so the weakened guard should fail those three tests, matching the claim in the PR evidence §5 item 12. Host CI should re-run this mutation to convert it to an observation. The mutation and probe were reverted/removed and `git status` in the worktree verified clean before the worktree was deleted.

## 7. Security checklist (12 items, for the touched code)

1. Balances-to-addresses / absolute CLTV vs CSV — N/A: no balance, script or timelock code touched.
2. Mainnet Omni witness-output rejection (P2PKH/P2SH; Exodus/lock/empty) — N/A: no output or address handling touched.
3. Reorg/rollback with journal — **Gap G4**: settlement rollback still frees leaves on `main` (`shielded_v3_settlement.rs:246`); owned by #482/#519, not this PR.
4. Replay (deposits/bundles/leaves) — Signer leaves: refused in-instance per §2. Bundle/registry replay: pre-existing registry gate (`:165`). Cross-instance and MCQR replay: G1/G5.
5. Nullifiers bound to note — N/A: no nullifier derivation changed.
6. Anchors vs real roots — N/A: no anchor gate touched; resumed keypairs keep the identical root (`wots_leaf_reuse_attack.rs:159`).
7. Network bound/compared — N/A: no network handling changed.
8. Untrusted counts capped before allocation — Pass by inspection: resumed `next_leaf` is bounds-checked against `2^height` (≤1024) before use (`pq_hash.rs:613-621` diff hunk); `used_leaf_indices` output ≤1024 (`pq_hash.rs:705`).
9. Crash consistency (reserve before broadcast) — Pass by inspection at the library layer: reservation precedes signing (`pq_hash.rs:803` before `:805`), cursor advances before signing (`:779`), bounds errors reserve nothing (`:796-802` returns first). Persist-before-publish remains a caller duty (G3).
10. Bounds at 0 / `i64::MAX` / `0xffff` — Partial: `u32::MAX` resumed cursor refused (`wots_leaf_reuse_attack.rs:185`); leaf `>= 2^height` refused (`pq_hash.rs:796`). No new `i64::MAX`/amount bounds apply (no amounts touched).
11. Exact script-push encodings — N/A: no scripts, preimages or signature byte formats changed.
12. Mutation check — **Not observed here** (§6); by-construction argument only. Host CI must run it.

## 8. Scope and limits of this pack

- This job changed exactly one file: this document. The throwaway worktree, probe test and mutation were removed/restored and never committed here.
- All execution claims are **NOT TESTED / NOT BUILT** in this sandbox (no Rust toolchain). Static claims cite file:line on `79f3be82cc` and were read from that head, not from the PR description.
- Gaps G1–G6 are the coverage answer: PR #623 covers the in-instance signer paths (sequential, mixed-API, concurrent, restart/resume) and does not cover cloned instances, the low-level one-time key, cross-process CLIs, settlement rollback, MCQR claim pinning, or the poisoned-mutex arm.
