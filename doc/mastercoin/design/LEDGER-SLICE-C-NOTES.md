# LEDGER Slice C — daemon wiring notes (PR body / QA)

Wires `mastercoin-ledger-core` for daemon use: inert on mainnet,
full path on signet/regtest. Frozen Slice A/B core untouched
(`state.rs`, `wal.rs`, `types.rs`, `error.rs` unmodified; spec
amended only with dated Slice C paragraphs in §8/§10).

## What landed, by deliverable

1. **Daemon wiring** — `rust/crates/mastercoin-ledger-core/src/daemon.rs`:
   `LedgerDaemon` (state + WAL sink + activation + anchor tracker,
   maintained alongside Omni state), startup load via
   `load_daemon_from_file` / `load_daemon_from_wal_bytes`,
   `FileWalSink` (append + `sync_all` per record, before in-memory
   mutation). Crash-safety (red-team round 2, B-1): sequential
   fsync'd appends mean a kill mid-write tears only the tail.
   `recover_wal_bytes` truncates ONLY an incomplete final frame
   (or zero tail) with no valid record chain after it; any
   complete frame failing tag/checksum — final-record bit-rot on
   a clean WAL included — fails closed and nothing is truncated.
   `FileWalSink` also persists an fsync'd `<wal>.ckpt` committed
   length after every append; a valid checkpoint is
   authoritative (its prefix must decode cleanly or startup
   refuses, file untouched; only bytes past it are torn tail).
   Unknown WAL tags on complete frames fail closed (I10), and
   core `replay*` still refuses a torn WAL (I11).
   Read-only queries `balance_of` / `nonce_of` / `state_commitment`
   / `current_epoch` are exposed to the C++ daemon through the
   established `mastercoin-consensus-ffi` path as `mcl_balance_of`,
   `mcl_nonce_of`, `mcl_state_commitment`, `mcl_current_epoch`
   (plus `mcl_ledger_active`, `mcl_anchor_carrier_vbytes`), all
   fail-closed like the existing `mcpt_*` reads. Header updated in
   sync. No `src/omnicore` change was needed: the daemon already
   loads ledger state through this FFI (`mcpt_restore`/snapshot; `mcpt_restore` does not use `recover_wal_bytes` and `LedgerDaemon` is not wired through the FFI),
   so no C++ unit-suite run applies to this slice.
2. **Pinned anchor** — merged-root carrier measures in the
   pinned set **{195, 196} vB** (inside the fixed 168–201 band;
   196 is the pinned maximum): 44-byte fixed-width
   `"MCLA"||epoch||merged_root` OP_RETURN payload,
   `merged_root = SHA256("MCLA"||state||payload)`, template
   1×P2WPKH in + OP_RETURN + P2WPKH change + a **funded** P2WPKH
   CPFP output (330 sats). Round-2 B-5: a zero-value BIP-433 P2A
   output is dust-rejected by `mastercoind` (Core 24.1, no
   BIP-431/433), and 70–72-byte DER sigs make an exact single
   vsize unattainable, hence the pair. `anchor_carrier_vbytes()`
   recomputes from BIP-141 weights; `build_epoch_anchor` refuses
   outside the set. Pinned in spec §8.
3. **Anyone-can-relay** — (a) `RelayEnvelope` requires
   `SIGHASH_ALL|ANYONECANPAY` (0x81) and a **holder signature**
   over `"MCL1RELAY1"||signing_bytes||signature||holder_prevout
   ||sighash_type` binding the prevout (round-2 B-4: the unkeyed
   `SHA256(signing_bytes||signature||holder_prevout||sighash_type
   ||holder_authorization)` digest is only a malleation
   tripwire); daemon acceptance runs
   `verify_relay_package_authorized`. FP-1 bars the holder's
   prevout from the funder set. (b) FP-4: first confirmed anchor
   committing the daemon's current state by
   `(block_height, tx_index)`, across payloads — a later anchor
   with a different payload loses (`AnchorNotWinner`); merged-
   root-only anchors additionally need a payload the daemon
   verified and registered. (c) Mempool anchors are observed,
   never applied (`AnchorNotConfirmed`); RBF-replaced carriers
   are forgotten with state untouched; a reorged confirmed
   anchor demotes and pairs with frozen `UnwindEpoch`, and
   restart rehydration honours `EpochUnwound` (unwound anchors
   stay dead, B-2).
4. **Sponsor absorption** — `mastercoin-sponsor::mode2`:
   `verify_sponsored_batch` enforces FP-1 (exclusive, duplicate-
   free funder inputs; attribution prevout must be a real funder),
   FP-2 (CPFP child fee stripped; attribution must claim exactly
   the stripped fee), FP-3 (`MIN_REAL_SUBSIDY_SATS = 150`), and
   returns the two-branch, single-encoding
   `SHA256("MCL1PAY1"||network(1)||epoch(8 BE)||transitions_root||sponsor_commitment)`
   (unsponsored branch = zero commitment, checked never to alias a
   real attribution hash; `verify_payload_commitment` checks both
   branches through this same encoding, and funder evidence must
   be 1-to-1 with the funder set with the sponsor key's
   contributions summing to the stripped fee — round-2 B-3). `SponsorAttributionV1` is dual-key:
   funding signature over a prevout+root+fee-bound message, brand
   signature by a separate offline key over root+funding-sig+
   dedication-hash. Dedication is a 32-byte hash field only — no
   text field exists to put on-chain.
5. **Inert** — `LedgerActivation::for_network`: Mainnet/Testnet →
   `NEVER_ACTIVATED_BLOCK` (unchanged constant), Signet/Regtest → 0.
   `LedgerDaemon::submit` refuses everything while inactive.
   `mainnet_rejects_ledger_transfer_signet_accepts` proves a funded,
   validly signed mainnet transfer is refused (`NotActivated`,
   nothing changes) while the identical signet flow applies.
6. **Tests** — `mastercoin-ledger-core/tests/daemon_wiring_suite.rs`
   (header classifies new-surface vs pre-existing-partial per test)
   and `mastercoin-sponsor/tests/mode2_absorption.rs` + `mode2`
   unit tests: WAL crash-replay (bytes + file truncation + retry
   after crash), RBF-replaced anchor, reorged anchor
   unwind/re-anchor, FP-4 competition, unconfirmed anchor,
   ANYONECANPAY/FP-1/malleation, sponsor forgery (wrong brand key,
   wrong prevout, transplanted funding sig), FP-2/FP-3 refusals,
   dedication-hash-only structural check.

## Dependency note

The spent-registry consolidation job (20261229-1336) had not
merged when this slice started, so this branch is based on
`origin/main` (`b1e41589ba`) per the job's fallback instruction.
Slice C touches no shielded/exit registry state (it adds a daemon
shell around the same single `LedgerState`), so a rebase over that
repair should be mechanical; re-verify before merge either way.

## Not in this slice (honest bounds)

- No C++ `omni_*` RPC registration in `src/omnicore`: the read
  surface ships as the `mcl_*` FFI the daemon already links for
  ledger state; registering user-visible RPC names is a small
  follow-up once QA accepts the FFI shapes.
- The anchor carrier is constructed at template level (payload +
  pinned vsize assertion for the daemon's tx builder), not signed
  in Rust; wallet signing stays with the daemon's existing builder.
- Mainnet activation remains a separate maintainer-only change.
