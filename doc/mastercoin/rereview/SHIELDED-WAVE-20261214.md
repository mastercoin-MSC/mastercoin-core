# Independent re-review: shielded/crypto merged wave (14–15 Dec 2026)

- **Reviewer lineage:** `deepseek-opencode` (`deepseek-v4-pro`) — independent pass, not an author of any reviewed PR.
- **Requested by:** Muse (merged-PR scrutiny at Antony's direction).
- **Date:** 18 Dec 2026.
- **Scope:** PRs #263, #265, #268, #277, #280, #284, #285 (all merged to `main`, no independent QA verdict on record).
- **Method:** Each PR's merge diff was read from `main` history (`git diff <merge>^1 <merge>`); the merged tree was read directly where needed. Where a check could be a command, it was run (300k-sample differential simulation of `Scalar::mul`; targeted adversarial reads of the HTTP parser, WAL recovery, DLEQ cross-curve mapping).

## Summary

| PR | Verdict |
|----|---------|
| #263 | no defect found |
| #265 | no defect found (1 low observation) |
| #268 | 1 low |
| #277 | 1 medium (pre-existing), 1 low |
| #280 | no defect found |
| #284 | no defect found |
| #285 | 3 low |

No high-severity defect was found in any of the seven merges. No finding is a fund-loss / double-spend / consensus-break. The findings below are ordered by severity within each PR; every finding carries file/line evidence and a concrete failure scenario.

---

## #263 — `shielded: harden crypto toward constant time, KATs`

Merge `89f84e8402`. Files: `pq_kem.rs`, `secp256k1.rs`, `bulletproofs.rs`, `shielded.rs`, `triptych.rs`, `surjection.rs`, `keccak.rs`, `timing.rs`, `check_ct_disasm.py` (+ mirrored `contrib/mastercoin/poc-rs` copies).

**Verdict: no defect found.**

Specific checks performed:

- **`barrett_mod_q` / `cond_sub_q` / `cond_add_q` / `compress`** (`pq_kem.rs`): division-free reductions are exact over the claimed domains. Verified the `2^36` Barrett constants by hand (`floor(2^36/3329)=20_642_678`, `ceil=20_642_679`); the in-crate test `test_barrett_mod_q_and_compress_ct_exhaustive_parity` additionally sweeps `cond_sub_q` over `[0,2Q)`, `cond_add_q` over `[-Q,Q)`, `barrett_mod_q` over `0..=100_000`, `22_100_000..=22_200_000`, and every `k*Q±1` boundary to 25M.
- **`Fe::mul` / `Scalar::mul`** (`secp256k1.rs`): the rewritten branchless Montgomery-complement reductions are correct. The only non-obvious case is the final `carry3` / `carry2` flag on the third fold; I re-derived it and confirmed that when the carry flag is set, the corresponding low word is necessarily `< P` (resp. `< N`), so the wrapping `sub_u256_ct` returns `low + COMPLEMENT` exactly, and the second conditional subtraction is a no-op. A 300 000-sample differential simulation against big-integer `(a*b) mod N` produced **0 mismatches** (command run, output recorded). The `carry3=1` branch is unreachable by random sampling (~2^-127 probability) but is correct on the valid branch as shown.
- **`prove_range` OR-proof made branchless** (`shielded.rs`): `prove_range_bit_ct` matches the legacy branching formula byte-for-byte (covered by `test_prove_range_bit0_and_bit1_branchless_transcript_identical`, which also re-checks the verifier equations). Selection via `ct_select_scalar` is used in the correct order for both `b_i=0` and `b_i=1`.
- **`wrap_inc_ct`** (duplicated in `shielded.rs` and `surjection.rs`): correct for `0 <= idx < len`; the `(diff | diff.wrapping_neg()) >> 63` non-zero trick and the `next & mask` zero-wrap are sound. It is *not* a full memory-access CT fix (the legacy v1 ring still indexes by secret position), which the code documents explicitly and which pre-dates this PR.
- **`sample_ntt` / `Shake128Xof`** (`keccak.rs`, `pq_kem.rs`): streaming XOF absorb/pad/squeeze matches the fixed-length `shake128` path; the ML-KEM ACVP keygen + encaps/decap KATs (`tests/crypto_reference_kats.rs`) transitively pin `sample_ntt`.
- **Zeroization completeness** across `pq_kem.rs`, `bulletproofs.rs`, `shielded.rs`, `triptych.rs`, `surjection.rs`: prover witnesses/blindings/nonces are scrubbed on all early-error and success paths; `ipa_a`/`ipa_b` are read *before* the final zeroize of `a_ipa`/`b_ipa`.

---

## #265 — `shielded: heap-box secrets, harden HTTP intake/framing`

Merge `befa4cea63`. Files: `zeroize.rs`, `subaddress.rs`, `wallet_daemon.rs`, `wallet_store.rs`, `pool_server.rs`, `operator.rs`, `l1_bridge.rs`, `timing.rs`, `wal.rs`.

**Verdict: no defect found** (one low observation below).

Specific checks performed:

- **`SecretBytes` / `SecretScalar` heap-boxing** (`zeroize.rs`): `Box`-backed so moves keep a stable address; `new`/`clone` scrub the source; `PartialEq` is constant-time (`ct_eq_bytes`/`ct_eq_u64s`). The `test_secret_wrappers_keep_stable_heap_address_across_moves_and_ct_eq` test pins the address-stability and CT-equality guarantees.
- **HTTP intake/framing** (`timing.rs::read_http_request_with_deadline`, `parse_strict_http11_headers`): strict header deadline + body deadline before a processing slot is taken; body size caps (2 MiB pool, 256 KiB wallet, 64 KiB operator); request-smuggling guards (reject `Transfer-Encoding`, duplicate/non-digit/space-before-colon `Content-Length`, control chars in request line, non-`HTTP/1.x`). All malformed paths return an error response with no panic — `body_start + content_len` is bounded by the read loop, and `raw.windows(4)` is safe.
- **`process_transfer` / `process_epoch_submit` lock restructure** (`pool_server.rs`): proof verification moved outside `state.lock()`; the nullifier set is re-checked *inside* the second lock acquisition, immediately before WAL append and commit, so there is no check/commit TOCTOU. The WAL append, nullifier insert, and note append are all under one `MutexGuard`.
- **Crash-safety ordering**: WAL write (`write_all` + `sync_all`) precedes in-memory commit for `peg_in`, immediate `transfer`, and `flush_epoch`; `queue_transfer_m2` mutates only non-persistent `pending_*`. Replay reconstructs state deterministically (verified against `state_root`).
- **Atomic wallet/state file writes** (`wallet_store.rs`, `l1_bridge.rs`): `create_new(true)` + CSPRNG nonce temp name + `sync_all` + atomic rename + parent-dir fsync; 0600 perms; temp file removed on every error path.

**LOW** — WAL `sync_all` now runs while holding the pool state mutex. `process_transfer` (`pool_server.rs`) calls `append_wal_record` (which `sync_all`s) inside the second `state.lock()` critical section. On a slow filesystem this stalls all concurrent workers (status/notes/other transfers) for the fsync duration, partially undercutting the commit's stated "hold the lock for microseconds" goal. The 80 ms proof verification *is* correctly moved out; only the (typically short) fsync remains under the lock. No correctness/security impact.

---

## #268 — `shielded,desktop,qt: network-scoped shielded HRPs (msc1/tmsc1/rmsc1)`

Merge `c80baf986a`. Files: `subaddress.rs`, `wallet_daemon.rs`, `mastercoin-desktop/*`, `mastercoin-mobile-ffi/*`, `src/qt/shieldeddialog.cpp/h`, `src/qt/test/uritests.cpp`.

**Verdict: 1 low finding.**

What was verified clean:

- HRP mapping (`Mainnet→msc1`, `Signet|Testnet→tmsc1`, `Regtest→rmsc1`) is consistent across Rust and C++; checksums are domain-separated per HRP (`hrp + ':'` appended to the pre-image for non-mainnet), so `msc1`/`tmsc1`/`rmsc1` are mutually incompatible even when a leading `t`/`r` is stripped/added (pinned by `wallet_daemon.rs` test and the Qt `uritests.cpp` additions).
- Decode paths reject mixed-case, reject trailing non-canonical padding, and never slice out of bounds (length checked before `payload[..]`).
- C++ `activeShieldedHrp()` and `--network` are both derived from the same `Params().NetworkIDString()`, so they cannot disagree; `decodeRecipientAddress` rejects wrong-network prefixes before checksum verification (fails closed).
- No secret is newly logged or placed in an error string; the checksum comparison is constant-time (`ct_eq_bytes`).

**LOW — mobile-FFI validator accepts non-mainnet addresses the send path rejects.** `validate_address_impl` (`rust/crates/mastercoin-mobile-ffi/src/lib.rs:589,598`) was broadened to `decode_unified_any`, reporting `"valid":true` (with a `network` field) for `tmsc1…`/`rmsc1…`; but `wallet_send_shielded_impl` (`:531`) still calls `HybridShieldedAddress::decode_unified` (mainnet-only). Failure scenario: a mobile client validates a `tmsc1…` recipient (gets `valid:true`), then `wallet_send_shielded` to it fails hard with a network-mismatch error. Fails closed (no fund loss); it is a validator/sender inconsistency introduced by the PR.

(Related cosmetic note, not counted as a finding: a `tmsc1` address is always labelled `"signet"` rather than `"testnet"` because the HRP is shared and `split_prefix` maps it to `Signet`.)

---

## #277 — `feat(shielded,pilot): live multi-operator issuer pilot + atomic WAL epoch recovery`

Merge `38c72f2e24`. Files: `pool_server.rs`, `wal_epoch_atomicity.rs`, `regtest_issuer_shielded_pilot.py`, `OPERATOR-CONFIG.md`.

**Verdict: 1 medium (pre-existing), 1 low.**

The atomicity fix itself is correct: `flush_epoch` builds a `staged` clone → applies the batch (no WAL) → `collect_checkpoint` (fail-closed, no mutation) → `encode_wal_epoch_record` → `append_wal_record` (fsync) → *then* commits notes/nullifiers/note_tree, clears pending, and advances `epoch`. Crash at any point replays to a consistent state; `state_root()` on replay matches the checkpoint's root, so no nullifier is lost or double-counted. Quorum verification (`collect_checkpoint`/`verify_quorum`) is against the `v2` checkpoint context over `(pool_id, epoch, state_root)`, counts each `operator_id` once, and fails closed when `valid < quorum`.

**MEDIUM — a failed WAL append can leave a torn tail that a subsequent retry turns into an unrecoverable WAL (availability, not fund loss).** `append_wal_record` (`rust/crates/mastercoin-shielded/src/wal.rs:100,121`) does a single `write_all` + `sync_all`. If `write_all` fails partway (e.g. `ENOSPC`), `flush_epoch` returns `Err` without mutating state, but a torn frame (`MCWL || len || partial-payload`) is left at the tail. The auto-flush loop and the admin `/v2/epoch/flush` retry the *same* batch, appending a valid epoch frame *after* the torn tail. On the next restart, `replay_wal_handle` reaches the torn frame and `tail_contains_valid_frame` (`wal.rs:131`) detects the later valid frame, returning `"mid-file WAL record_len corruption … precedes valid committed frame"` (`wal.rs:201-203`) instead of truncating — the pool cannot start until the WAL is repaired by hand. This is a pre-existing `wal.rs` design limitation (unchanged by this PR), but the new single large epoch frame (up to `MAX_WAL_RECORD_LEN` = 16 MiB) and the retry semantics make a partial write substantially more probable. It does not cause double-spend or fund loss.

**LOW — epoch attestations are not re-verified on WAL replay.** The `WAL_REC_EPOCH` replay branch (`pool_server.rs`, around the `WAL_REC_EPOCH =>` arm, commit `38c72f2e24`) reconstructs `QuorumCheckpoint { attestations, … }` and stores it in `latest_checkpoint` without calling `verify_quorum`, and the WAL frame checksum is unkeyed SHA-256. Anyone with filesystem write access can rewrite an epoch record + checksum to plant arbitrary `operator_id -> sig` pairs, which `/v2/checkpoint` then reports. Impact is limited to displayed attestation metadata: the consensus-relevant state (notes/nullifiers/epoch) is still protected by the `state_root` recomputation on replay.

---

## #280 — `escrow(wot): add post-algebraic HashMerkle WoT overlay & cryptographic BondDelegationProof`

Merge `faeb38be9f`. Files: `rust/crates/mastercoin-escrow/src/wot_pq.rs` (new), `lib.rs`.

**Verdict: no defect found.**

Specific checks performed:

- **`PqIdentityBinding`** (`wot_pq.rs`): `signing_digest` binds `version, identity_pubkey, role, scheme, pq_root, previous_pq_root, bound_at`; `verify` always requires the pure-SHA256 `pq_signature` proof-of-possession, requires `previous_pq_signature` when rotating, and requires ECDSA in `HybridDual`. `HashOnlyEmergency` rejects initial (`previous_pq_root == None`) bindings, blocking a Shor adversary from hijacking unbound `secp256k1` keys.
- **Rotation lock / WOTS+ one-time leaf non-reuse**: `ingest_identity_binding` requires `previous_pq_root == active root`, `bound_at` strictly newer, and tracks `(pq_root, leaf_index)` in `used_wots_leaves` so no leaf is accepted for two digests; checks are done before any mutation.
- **Fail-closed bond attribution** (`BondCapacityLedger`): `credited_bond_willets` returns 0 unless a verified `BondDelegationProof` exists, the delegation is unexpired, and (when required) the `bond_pq_root` matches the L1 `MCQR` root. `verify_pubkey_controls_bond_address` enforces the canonical `P2PKH`/`P2WPKH`/`P2SH-P2WPKH` templates and rejects `P2TR` raw-key-at-rest bonds; Bech32 case-alias is defeated via canonical `Address::parse().encode()`.
- **Anti-whale / anti-over-leverage**: `ingest_delegation` sums active `share_bps` across all other non-expired operators on the same `bond_address` and rejects any new total `> 10_000` bps; per-address and global caps enforced; `credited_bond_willets`/`max_trade_exposure_willets` use `u128` so the `willets * share_bps / 10_000` arithmetic cannot overflow.
- **Revocation pairing** (`ingest_revocation`): strips the matching delegation only when `revoked_at >= issued_at`; stale/older revocations rejected; empty per-address maps pruned.
- JSON parsing is strict (`check_allowed_json_keys` rejects unknown fields, `field_unique_nullable_u64` rejects duplicates/non-digit integers, `parse_pq_sig_hex` enforces even-hex and `MAX_PQ_SIG_HEX_LEN`).

The WOTS+/HashMerkle signature scheme itself lives in `mastercoin_wire::pq_hash` (pre-existing, outside this PR's diff) and is only *called* here; the overlay logic is consistent with its API.

---

## #284 — `rust(wire): hash-only shielded v3 reference primitives`

Merge `fdcf80ee82`. Files: `rust/crates/mastercoin-wire/src/shielded_v3.rs` (new), `lib.rs`, `HASH-ONLY-CRYPTO-RESILIENCE.md`.

**Verdict: no defect found.**

Specific checks performed:

- **`NoteOpeningV3`** (`shielded_v3.rs`): `commitment()` is `SHA256(domain || asset_id_be || amount_be || owner_pq_root || blinding)`; `validate()` rejects zero `asset_id`, `amount > i64::MAX`, all-zero `owner_pq_root`/`blinding`; `Drop` zeroizes `blinding` and `amount`.
- **`derive_nullifier_v3`**: `HMAC-SHA256(key=domain, msg=prf_seed || commitment || leaf_position_be)`; rejects all-zero commitment and out-of-range `leaf_position`; the PRF seed is domain-separated from WOTS+ keys.
- **Merkle tree** (`NoteMerkleFrontierV3`, `SparseNoteTreeV3`, `NoteMerkleProofV3`): depth-20, strict leaf/node/empty domain separation, `676`-byte proof with `implied_root`/`verify` recomputation. Frontier and sparse tree were checked for agreement (the in-crate `incremental_frontier_matches_sparse_tree_and_merkle_proof_roundtrips` test pins this).
- **`ShieldedV3Bundle`**: `sighash` binds `version, network_id, asset_id, anchor_root,` every input's `(leaf_position, note_commitment, nullifier, owner_pq_root)`, all outputs, and the public deposit/withdraw/binding-context; `validate_structure` enforces `<= 8` inputs/outputs, non-zero commitments/roots, and intra-bundle nullifier / leaf-position / WOTS+ `(owner_pq_root, leaf_index)` uniqueness; `verify_with_openings` enforces `i64::MAX`-bounded value conservation in `u128`.
- The follow-up `bf51cd2a59` (already on `main`) correctly scopes `verify_public_authorization` as not-a-settlement-gate (nullifier derivation and cross-bundle WOTS+ leaf reuse are settlement-layer duties); the code and `HASH-ONLY-CRYPTO-RESILIENCE.md` are now consistent on that point.

---

## #285 — `rust(swap,shielded): support all shielded, L1 Omni, submarine, 2-party DEX, and LTC swap use cases`

Merge `a55fc456b1`. Files: `swap_lock.rs`, `mastercoin-swap/*` (`daemon.rs`, `shielded_leg.rs`, `utxo_leg.rs`, `monero_leg.rs`, `dleq.rs`, `btc_rpc.rs`, `journal.rs`, `live.rs`), `pool_server.rs`, `wallet_daemon.rs`.

**Verdict: 3 low findings** (no high/medium).

What was verified clean:

- **`swap_lock.rs` state machine**: `claim_adaptor_swap` requires `status == Locked` and `current_epoch < refund_epoch`; `refund_adaptor_swap` requires `status == Locked` and `current_epoch >= refund_epoch`; both run under the single `Arc<Mutex<ShieldedPoolState>>`, so claim/refund are disjoint and neither can double-fire; `lock_adaptor_swap` reserves input nullifiers up front and rejects `refund_epoch <= self.epoch`.
- **Adaptor balance Schnorr**: `s_hat = k − e·dr`, completion `s = s_hat + t`, extraction `t = s − s_hat` under a bound challenge; the `ShieldedTransferM2::digest` excludes `balance_proof` (no circularity) and `swap_id` binds both tx bodies; `verify_adaptor_balance_presig` pins `r_nonce + t_secp == r_total`.
- **Serialization**: `ShieldedAdaptorLockM2::deserialize` uses `saturating_add` bounds checks, exact field sizes, `Scalar::from_be_bytes_exact`, and rejects trailing bytes — no panic path on malformed input.
- **BIP-340 adaptor / DLEQ soundness**: 128-bit Fiat–Shamir challenge over a length-prefixed transcript; small-order/prime-order Ed25519 rejection; response range checks make the cross-group witness canonical. No forge constructed.
- **Secret handling**: no leaking `Debug` on secret states; witness blindings/`note_sk`/`refund_sk`/`adaptor_secret` zeroized on drop; comparisons use `ct_eq_bytes`/`mul_g_ct`.

Findings:

**LOW — `map_secp_adaptor_secret_to_ed_scalar` diverges from `extract_cross_curve_scalar` for the middle scalar range.** `rust/crates/mastercoin-swap/src/dleq.rs:779` (`extract_cross_curve_scalar`) *rejects* a revealed `t_secp` in `[2^250+2^192, N−2^250−2^192)` (returns `None`), while `map_secp_adaptor_secret_to_ed_scalar` (`:821`, fallthrough `ed_reduce_mod_l(t_u256)` at `:847`) maps the same range as a *positive* witness. If such a scalar ever reached `combine_monero_spend_keys` without first passing the `extract_cross_curve_scalar` gate, the Monero spend key would be derived inconsistently with the 2-of-2 lock, stranding funds. Today all callers either use the canonical 192-bit secret from `generate_adaptor_secret` or go through `extract_cross_curve_scalar` first, so the divergent branch is currently unreachable — a latent inconsistency, not an exploitable bug.

**LOW — `parse_omni_balance_atomic` accepts malformed decimal strings.** `rust/crates/mastercoin-swap/src/btc_rpc.rs:485`: `"5."` (trailing decimal point, empty fraction) parses as `5*10^8`, and `"+5"` parses as `5` (Rust `u64::from_str` accepts a leading `+`). No overflow (`checked_mul`/`checked_add`), and amounts ultimately come from the maker's own quote, so this is lax input validation rather than a fund-safety defect.

**LOW — refund path mints a permanent zero-value note.** `rust/crates/mastercoin-shielded/src/wallet_daemon.rs:1308` (`build_out(&maker_refund_target, 0, b"swap:dummy")`): every shielded swap refund appends a 0-amount output note. Such a note can never be owned (`scan_pool_note` returns `None` for `amount == 0`), so it lingers as an unspendable decoy. Harmless to fund-safety (a 0-value commitment contributes nothing to the balance equation) but permanently pollutes the pool's anonymity set.

---

## Notes for the verifier

- The only finding with availability/operational impact is the #277 **medium** (torn WAL tail on failed append). It is pre-existing `wal.rs` behavior; it is surfaced here because the PR's large epoch frames and retry semantics make it more reachable, and because it interacts with the PR's "atomic WAL epoch recovery" claim. Muse should decide whether it counts against #277 or is tracked as a pre-existing `wal.rs` hardening item.
- All other findings are low-severity and none affects consensus, fund custody, or double-spend resistance.
- Commands run and recorded: (1) `git diff <merge>^1 <merge>` for each of the seven merges; (2) a 300k-sample Python differential simulation of `Scalar::mul` vs `(a*b) mod N` → 0 mismatches; (3) a targeted algebraic re-derivation of the `Fe::mul`/`Scalar::mul` third-fold carry handling; (4) adversarial reads of `parse_strict_http11_headers`, `replay_wal_handle`/`tail_contains_valid_frame`, and the DLEQ cross-curve mapping.
