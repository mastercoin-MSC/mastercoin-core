# Verify pack — PR #602 (#391 encrypted exit payloads rebased onto main)

Docs-only verify pack. No code changed on this branch. No QA verdict is
claimed here; Muse owns QA verdicts. No audit or red-team result is claimed;
this file states which tests exist, what they cover, and what was observed
when they were run on the PR head.

## 1. Re-pinned heads (fresh origin refs, this seat, 19 Dec 2026)

- Repository: `mastercoin-MSC/mastercoin-core` only, fresh clone in this job's
  workspace.
- PR: [#602](https://github.com/mastercoin-MSC/mastercoin-core/pull/602)
  `fix(shielded): #391 encrypted exit payloads rebased onto main with
  shielded-tests CI fix`, state `OPEN` at fetch time.
- PR head re-pinned from `refs/pull/602/head` and cross-checked with
  `gh pr view 602`: `02375b0c7448de82a62a32da20c9b59d866e1358`
  (branch `muse/20261219-1928-391-encrypted-exits-ci-fix`).
- Base at fetch time: `origin/main` = `084df34991e1f84fb86fc325f4e3667ef629813e`.
- Commits on PR over base (`git log origin/main..origin/pr/602`):

  1. `61443ae755` shielded: encrypt peg-out exits to the exiting user
  2. `2cc9bbb816` fix: bring swap test and Python poc in line with encrypted shielded exits
  3. `02375b0c74` Merge #391 encrypted shielded exits onto main; keep #410 address validation at claim reveal

- Diff size: 18 files, 2164 insertions, 246 deletions
  (`git diff --stat origin/main...origin/pr/602`). Rust is mirrored in
  `contrib/mastercoin/poc-rs/`; Python PoC in `contrib/mastercoin/poc/v2.py`.
  All file:line citations below are on PR head `02375b0c74` in
  `rust/crates/mastercoin-shielded/` unless stated otherwise.

## 2. What changed, in one paragraph

On `origin/main`, `ShieldedExitV2` carried a plaintext `exit_address: String`
(`shielded_v2.rs:111` on main). On the PR head it carries only cleartext
`asset_id` and `amount`, a hiding `exit_commitment`, and an opaque
`exit_envelope` (`src/shielded_v2.rs:131`). The bridge queue
(`PendingPegout`, `src/l1_bridge.rs:477`) is destination-blind until the
exiting user decrypts the envelope and reveals `(exit_address, blinding)`
through `reveal_pegout_claim` (`src/l1_bridge.rs:1015`). Wire version bumps
to `WIRE_VERSION_V2 = 3` (`src/shielded_v2.rs:47`) and legacy bytes fail
closed; bridge state moves to schema v2 and v1 files fail closed.

## 3. How exit payloads are encrypted, and to whom

### 3.1 Recipient

The envelope is encrypted to the exiting user only — the holder of the
Hybrid PQ keypair (X25519 + ML-KEM-768) whose public keys are passed to
`encrypt_shielded_exit` (`src/shielded_v2.rs:280`). The wallet entry point is
`ShieldedWallet::build_encrypted_exit` (`src/wallet_daemon.rs:660`), which
encrypts to the wallet's own keys; `decrypt_encrypted_exit`
(`src/wallet_daemon.rs:680`) is the matching local decrypt. Neither the pool
nor the bridge receives any exit decryption key; the pool checks only
envelope structure during transfer verification
(`src/shielded_v2.rs:1028`), and the bridge stores the envelope opaquely
(`src/l1_bridge.rs:490`).

### 3.2 Construction (`encrypt_shielded_exit`, `src/shielded_v2.rs:280`)

1. Fresh OS randomness per exit: ephemeral X25519 secret, ML-KEM message,
   and a 256-bit commitment `blinding` (`src/shielded_v2.rs:296`).
2. Hybrid encapsulation to the recipient
   (`hybrid_encaps_deterministic`, fed the fresh randomness) yields the
   shared secret, ephemeral public key, and ML-KEM ciphertext
   (`src/shielded_v2.rs:302`).
3. Commitment: `compute_exit_commitment` is
   `SHA256("Mastercoin:ShieldedExitCommit:v1" || pool_id || asset_id ||
   amount || len16(addr) || addr || blinding)` (`src/shielded_v2.rs:200`).
4. Plaintext `addr_len(2) || addr || blinding(32)`, zero-padded to a
   multiple of `EXIT_ENVELOPE_BLOCK_SIZE = 80` (`src/shielded_v2.rs:150`,
   encryption at `:320`), XORed with a SHAKE256 keystream derived under
   domain `Mastercoin:ExitEnvEnc:v1` from the hybrid shared secret
   (`src/shielded_v2.rs:331`).
5. MAC: SHA3-256 under a key derived with domain
   `Mastercoin:ExitEnvMacKey:v1`; the MAC input binds `pool_id`,
   `asset_id`, `amount`, `exit_commitment`, ephemeral key, ML-KEM
   ciphertext, and ciphertext (`exit_envelope_mac`,
   `src/shielded_v2.rs:250`).
6. Wire form: `version(1)=4 || eph_pk(32) || mlkem_ct(1088) || mac(32) ||
   ct(padded)` (`src/shielded_v2.rs:355`). Version byte 4 is distinct from
   note (2) and subaddress (3) envelopes (`src/shielded_v2.rs:147`), and
   the keystream/MAC domains are exit-specific, so envelopes cannot be
   transplanted across protocols.
7. Bounds enforced before use: `amount > 0`, address passes
   `validate_exit_address` (non-empty, at most
   `MAX_EXIT_ADDRESS_BYTES = 256`, printable ASCII, no quotes, backslashes,
   or whitespace; `src/shielded_v2.rs:179`), envelope length between
   `MIN_EXIT_ENVELOPE_BYTES` and `MAX_EXIT_ENVELOPE_BYTES = 2048` with
   block-padded ciphertext (`validate_exit_envelope_structure`,
   `src/shielded_v2.rs:223`). Secrets are volatile-zeroized after use
   (`zeroize_exit_bytes`, `src/shielded_v2.rs:164`).

### 3.3 Decrypt and claim

- `decrypt_shielded_exit` (`src/shielded_v2.rs:371`) returns
  `Option<(String, [u8;32])>` and returns `None` — with no partial
  plaintext — on structural failure, zero amount, decapsulation failure,
  MAC mismatch (constant-time `ct_eq_32`, `src/shielded_v2.rs:172`),
  bad padding, invalid address bytes, or a decrypted opening that does
  not reproduce `exit_commitment` (`src/shielded_v2.rs:436`). The MAC is
  checked before the keystream is applied.
- `verify_exit_claim` (`src/shielded_v2.rs:453`) recomputes the commitment
  from `(pool_id, asset_id, amount, exit_address, blinding)` and compares
  in constant time; zero amount or an invalid address fails.
- `reveal_pegout_claim` (`src/l1_bridge.rs:1015`) is the first moment the
  bridge learns a destination: it validates the address (the #410 check,
  applied at reveal because a queued exit has no address), finds the entry
  by `exit_commitment`, refuses an already-claimed entry, verifies the
  opening against the entry's exact `(pool_id, asset_id, amount_atomic)`,
  refuses issuer-frozen addresses, then records the address and persists.
- `flush_pegouts_for_epoch` (`src/l1_bridge.rs:1061`) pays only mature,
  claimed, non-frozen entries (freeze re-checked at flush); unclaimed
  entries stay queued because the bridge has no destination to pay.
  Dequeued state is persisted before any L1 broadcast
  (`src/l1_bridge.rs:1086` comment and `save_state` call), so a crash
  mid-flush cannot re-pay from stale state.

## 4. What a non-recipient can and cannot learn

A relay, pool operator, bridge operator (pre-claim), or anyone holding the
serialized transfer or the persisted bridge state can learn:

- `asset_id` and exact `amount` per exit — cleartext by design, because
  the Pedersen balance equation accumulates `amount * H_asset`
  (`src/shielded_v2.rs:1028`) and bridge turnstile accounting needs them.
  The PR commit message states this residual explicitly.
- `pool_id`, the input nullifiers and ring data of the transfer itself
  (pre-existing V2/M2 fields, unchanged by this PR), `exit_commitment`
  (hiding: the 256-bit blinding exists only inside the envelope), the
  envelope bytes and their length, and in bridge state
  `release_after_epoch` (`src/l1_bridge.rs:487`).
- Envelope length reveals the address length only to within an 80-byte
  padded block (`EXIT_ENVELOPE_BLOCK_SIZE`, `src/shielded_v2.rs:150`);
  addresses up to 256 bytes span at most a few blocks, so length is a
  coarse signal, not the address.
- After a claim reveal, the bridge (and its persisted state, and the L1
  broadcast) learns that one destination, by design: payment requires it.
  The reveal links that destination to the queued `(asset_id, amount,
  release_after_epoch)` entry at claim time.

A non-recipient cannot learn, from the payloads alone:

- The L1 destination address before claim. It appears only inside the
  Hybrid PQ envelope; the commitment is blinded, so dictionary search over
  address strings does not open it (`src/shielded_v2.rs:197`).
- Whether two exits share a destination: fresh blinding and ephemeral
  keys make commitment and envelope differ for identical
  `(asset, amount, address)` triples (tested, §6).
- The `blinding`, so a non-recipient cannot forge a claim or redirect a
  queued exit to a different address (§5.1).

Residual metadata leakage that remains (not refused, documented): exact
amount and asset per exit, timing field `release_after_epoch`, envelope
block-count, and the pool/epoch linkage between a transfer's exits and its
inputs as already present in V2. Amount/asset hiding would need a different
balance/turnstile design and is out of scope for #391; canonical-split and
epoch delay at flush (`src/l1_bridge.rs:1061`) decorrelate broadcast
amounts/order but do not hide the queued amounts from the bridge operator.

## 5. Canonical attacks — refused / not refused / untestable

### 5.1 Payload substitution / replay to a different exit — REFUSED

- Envelope transplant across pool, asset, amount, or commitment fails at
  decrypt: the MAC binds all four plus the KEM material
  (`src/shielded_v2.rs:250`), and the decrypted opening must reproduce the
  exit's own `exit_commitment` (`src/shielded_v2.rs:436`). Tested:
  cross-pool decrypt and tampered commitment return `None`
  (`tests/encrypted_shielded_exits.rs:266` `tampered_...`).
- Swapping the envelope bytes stored in bridge state cannot redirect
  payment: the bridge never decrypts; it pays the address from a verified
  commitment opening (`src/l1_bridge.rs:1015`). A substituted envelope
  only breaks the legitimate user's later decrypt (denial of service
  against that exit, fund-locking not fund-stealing); the commitment in
  the verified transfer and in `PendingPegout` is what a claim must open.
- Claim replay / double-pay refused at three points: duplicate
  `exit_commitment` refused at queue (`src/l1_bridge.rs:979`); second
  reveal on a claimed entry refused (`src/l1_bridge.rs:1028`); flushed
  entries leave the queue with state persisted before broadcast
  (`src/l1_bridge.rs:1086`). Tested end-to-end: replayed opening pays
  nothing (`tests/encrypted_shielded_exits.rs:198`).
- Redirect attempt (valid blinding, attacker address) refused because the
  commitment binds the address (`verify_exit_claim`,
  `src/shielded_v2.rs:453`; tested at bridge level,
  `tests/encrypted_shielded_exits.rs:266`).
- Note on transfer-level binding: the balance-proof message hashes each
  exit's `exit_commitment` (`src/shielded_v2.rs:667`) but not the envelope
  bytes; envelope integrity comes from its own MAC and the commitment
  check on decrypt. That is sufficient for the substitution cases above,
  but verifiers should not treat an envelope as authenticated by the
  transfer proof alone.

### 5.2 Decryption oracle via malformed payloads — REFUSED (local decrypt); PARTIAL at bridge reveal

- `decrypt_shielded_exit` is an `Option` API with a single failure value
  (`None`), MAC verified (constant-time) before decryption, padding and
  address checks after MAC, and plaintext zeroized on the failure paths
  (`src/shielded_v2.rs:371`). No error string distinguishes wrong-key,
  bad-MAC, bad-padding, or bad-commitment cases, so the function exposes
  no decryption-oracle signal beyond success/failure to a caller who
  already holds the key. Single-byte flips at eight envelope positions
  (version, ephemeral key, ML-KEM ciphertext, MAC, ciphertext head/tail)
  all fail closed in test (`tests/encrypted_shielded_exits.rs:266`).
- Structural pre-checks (`validate_exit_envelope_structure`) run without
  any key and reveal only length/version/padding validity, which an
  attacker can compute locally; no secret-dependent branch.
- Bridge reveal does return distinct error strings (`no queued peg-out
  matches`, `already claimed`, `does not open exit_commitment`, frozen;
  `src/l1_bridge.rs:1015`). Whoever can call the bridge's claim path can
  therefore test commitment existence and claimed status, and can use
  `does not open` as an opening-verification oracle — but that oracle
  only confirms a guessed `(address, blinding)` pair, and the blinding is
  256-bit, so it gives no practical search advantage. Rated PARTIAL only
  in the narrow sense that error strings are not unified; no key material
  or plaintext is at risk from it. Untestable here: timing side channels
  of the underlying Hybrid PQ decapsulation (inherited from `pq_kem.rs`,
  not changed by this PR) — no timing test exists in the PR.

### 5.3 Metadata leakage — PARTIALLY REFUSED, residual documented

- Refused: plaintext destination in wire bytes, bridge state (raw and
  hex), and any `exit_address` field in persisted state; unlinkability of
  repeated exits to the same destination. Tested by scanning serialized
  state (`tests/encrypted_shielded_exits.rs:126`).
- Not refused (by design, stated in the PR): exact `asset_id` and
  `amount` per exit on the wire and in bridge state; `release_after_epoch`
  in bridge state; envelope length to an 80-byte block; nullifiers remain
  transfer-level cleartext as before this PR (they are spend tags, not
  exit data, and #391 does not change them).
- Sizes are capped before allocation on untrusted paths:
  `MAX_EXIT_ENVELOPE_BYTES = 2048` checked against the wire length prefix
  before `read_exact` (`src/shielded_v2.rs:761`), exit count capped at
  `MAX_WIRE_EXITS = 256` (`src/shielded_v2.rs:478`), and vectors
  pre-sized by `min(count, remaining/min_entry)` rather than by the raw
  count (`src/shielded_v2.rs:760`).

## 6. Targeted tests run on the PR head (throwaway worktree)

Tests ran in a throwaway worktree at `02375b0c74` (`/tmp/pr602`), never on
this job's branch. The first run under the shell sandbox failed all three
integration tests at mock-server bind (`Operation not permitted`,
`tests/encrypted_shielded_exits.rs:62`) — an environment limit, not a code
failure; rerun with socket permission:

```
$ cargo test -p mastercoin-shielded --test encrypted_shielded_exits
running 3 tests
test round_trip_user_decrypts_reveals_and_bridge_pays_exactly_once ... ok
test tampered_exit_ciphertext_and_claims_fail_closed ... ok
test exit_payload_opaque_in_bridge_state_and_undecryptable_without_recipient_key ... ok
test result: ok. 3 passed; 0 failed

$ cargo test -p mastercoin-shielded --lib l1_bridge
test l1_bridge::exit_address_tests::exit_address_validation_accepts_valid_and_rejects_malformed ... ok
test l1_bridge::exit_address_tests::malformed_exit_address_is_refused_and_never_claimed ... ok
test result: ok. 2 passed; 0 failed
```

Coverage of the three integration tests: opacity of envelope/commitment
and of persisted bridge state, wrong-key refusal, re-encryption
unlinkability (`:126`); decrypt → reveal → pay exactly once, unclaimed
flush pays nothing, replayed claim pays nothing (`:198`); byte-flip
tamper in every envelope region, tampered commitment, cross-pool
transplant, truncation, oversize, claim binding to pool/asset/amount/
address/blinding, duplicate queue, pre-claimed queue entry, redirect,
single-use reveal, freeze re-check at flush, zero amount, empty/spaced/
257-byte addresses, legacy wire (`0x22`) and legacy bridge-state v1
fail-closed (`:266`).

NOT TESTED in this pack: the Python PoC mirror
(`contrib/mastercoin/poc/test_v2_foundation.py`), the swap and
full-stack e2e suites touched by the PR (`all_swap_use_cases_e2e.rs`,
`privacy_full_stack_e2e.rs`, `native_btc_sbtc_bridge_e2e.rs`,
`bridge_durable_state_e2e.rs`, `adversarial_fuzz_harness.rs`), and any
C++ build. Only the targeted Rust tests above were run; no full suite.

## 7. Mutation checks (binding between payload and exit)

Both mutations were made only in the throwaway worktree and reverted
(`git -C /tmp/pr602 status` clean afterwards; the restored tree re-passed
`round_trip_...`).

1. Amount binding: deleted `h.update(&amount.to_be_bytes())` from
   `compute_exit_commitment` (`src/shielded_v2.rs:200`). Result:
   `tampered_exit_ciphertext_and_claims_fail_closed` FAILED at
   `tests/encrypted_shielded_exits.rs:302` — a claim at the wrong amount
   was accepted under the mutation, so the test does catch a broken
   payload↔exit amount binding. Mutation killed.
2. Replay binding: deleted the duplicate-`exit_commitment` guard in
   `queue_pegout` (`src/l1_bridge.rs:979`). Result:
   `tampered_exit_ciphertext_and_claims_fail_closed` FAILED (duplicate
   queue accepted under the mutation). Mutation killed.

Not mutated in this pack: the MAC's commitment input and the
single-reveal guard; both have direct assertions in the same test
(tampered commitment byte, second reveal) but were not separately
mutation-probed.

## 8. Security checklist (item by item, for this PR)

1. Balances belong to addresses not coins; absolute CLTV not CSV —
   N/A: this PR touches shielded exit payloads and bridge queueing; it
   introduces no coin-balance accounting and no timelock script (epoch
   delay is a bridge scheduling field, `release_after_epoch`).
2. Mainnet Omni ignores witness outputs; P2PKH/P2SH only; reject
   Exodus/lock/empty — N/A: no L1 Omni parsing changes. Exit addresses
   get shape validation (`validate_exit_address`) at encrypt and reveal,
   with full address-type/network validation left to `omnicored` at
   broadcast, as the doc comment states (`src/shielded_v2.rs:179`);
   final-policy behaviour is therefore inherited, not weakened here.
3. Reorg/rollback of every credit — PASS (unchanged scope): exits are
   debits queued from already-verified transfers; the PR adds no credit
   path and does not alter the bridge's block-hash/reorg tracking or
   minted-txid idempotence. Peg-out side is crash-safe per item 9.
4. Replay of deposits/bundles/leaves — PASS for exits: duplicate
   `exit_commitment` refused at queue, single-use reveal, flushed
   entries dequeued before broadcast (§5.1, mutation 2). Deposit replay
   machinery untouched.
5. Nullifiers/seeds bound to the note — N/A to the delta: nullifier
   derivation unchanged; the new secret (exit `blinding`) is bound to
   its exit by the commitment and MAC (§3.2, mutation 1).
6. Anchors checked against real roots — N/A: no anchor/root logic in the
   diff; transfer verification order and ring checks unchanged apart
   from structural exit validation.
7. Network bound and compared — PARTIAL: `pool_id` is bound into the
   commitment, MAC, decrypt, and claim paths, so exits cannot cross
   pools. No chain/network parameter is bound into the envelope itself;
   network correctness of the revealed address rests on `omnicored` at
   broadcast (inherited). Cross-pool transplant is tested refusal;
   wrong-network address strings are not tested in this PR.
8. Untrusted counts capped before allocating — PASS: envelope length
   prefix capped at 2048 before read, exit count capped at 256,
   capacity hints clamped by remaining bytes (§5.3); bridge queue
   validates envelope structure before storing.
9. Crash consistency; reserve before broadcast — PASS: queue, reveal,
   and pre-broadcast dequeue each persist state (`save_state` in
   `queue_pegout`, `reveal_pegout_claim`, and before sends in
   `flush_pegouts_for_epoch`, `src/l1_bridge.rs:964`); a crash after
   dequeue-persist cannot double-pay from this state file.
10. Bounds at `0xffff` / `i64::MAX` / zero — PASS for the values this PR
    owns: zero amount refused at encrypt, transfer-verify, queue,
    decrypt, and claim; address length 0 and 257 refused and tested;
    envelope 2049 refused and tested; address length is encoded as
    `u16` after the 256-byte cap, so no truncation path. `u64` amounts
    near `i64::MAX` are bounded by the unchanged balance/range-proof
    machinery, not re-tested here.
11. Exact script push encodings; `OP_FALSE` empty push; pinned preimage
    sizes — N/A: no L1 script construction in the diff. The new wire
    encodings are pinned (fixed header sizes, version byte 4, v3 wire
    version, legacy versions fail closed and tested).
12. Mutation check — PASS: two mutations on the payload↔exit binding
    and the replay guard each failed the PR's own targeted test (§7).

## 9. Scope and quarantine notes

- Docs only on this branch; no code, no activation parameter, and no
  existing PR branch was modified. No EVM/Arbitrum, QSB mainnet
  activation, #38, #294, or #306 material is touched or relied on.
- The Python PoC and `poc-rs` mirrors in the PR were read only as diff
  stat; behaviour claims above rest on the `rust/` sources and the
  targeted Rust tests actually run. Anything beyond those tests is
  marked NOT TESTED in §6 rather than inferred.
