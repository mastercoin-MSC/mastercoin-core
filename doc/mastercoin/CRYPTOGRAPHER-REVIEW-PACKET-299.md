# Mastercoin Core — Independent Cryptographer Review Packet (#299)

**Pinned `origin/main` commit:** `fdfd082` (2026-12-29)
**Repository:** `mastercoin-MSC/mastercoin-core`
**Review posture:** Adversarial, bounded, code-first. We want concrete breaks, soundness gaps, side-channel regressions, and flawed spec assumptions — not a polite read-through.

---

## 1. Scope, Shipped Milestones & Architecture Framing

**Live verifiable milestones already shipped:**

- **#30 (`CLOSED`) — BTC ↔ XMR Trustless Atomic Swap:** Public Bitcoin Signet P2TR lock [`4f804166bffa4b7b5471fb5ce5733f43a91fd9579dfaecaaee3eba181302813e`](https://mempool.space/signet/tx/4f804166bffa4b7b5471fb5ce5733f43a91fd9579dfaecaaee3eba181302813e) (block `335,944`) spent via a 64-byte BIP-340 Schnorr adaptor key-path claim [`386bda9658123b6d64f6ebf3f993dbb0efb2eeeaf7fabf7a82126e74b7aabcac`](https://mempool.space/signet/tx/386bda9658123b6d64f6ebf3f993dbb0efb2eeeaf7fabf7a82126e74b7aabcac) (block `335,945`), paired with Monero Stagenet lock `0e24d5e8ed2cb7e5f3954cd0be999431570504369de47dc3ea6b223c40e220d0` and witness-extracted sweep `f874488cfd728b4469e31943b8fa0b4c6843144e84d8f7df968c1e54375eb8e0`.
- **#65 (`CLOSED`) — Mainnet & Signet BTC-Only QSB Spend:** Confirmed Bitcoin mainnet `PQSB-SegWit` (`bits80`) spend [`4164f23ff822136509cba0c4b0dd5d541c2c3d2040d6a549eb1d19ccff3db27a`](https://mempool.space/tx/4164f23ff822136509cba0c4b0dd5d541c2c3d2040d6a549eb1d19ccff3db27a) in block `981,797` (`101,600` sats from `3BsBWERe7x1LoiW7kDrBe13E3zPkYQv7tJ` → `91,600` sats to `1K74q3yPqAa7uanr9NLPGBCFQXXvuCt45K`, `4,708` WU, `45` witness items / `2,526`-byte script, `0` `OP_RETURN`), plus public Signet `rehearsal56` spend `bd21b7c1cb17739dc79219deefd34b71049f0cb3f6c7cfdf3fb247f6fee4d855` (block `336,864`). *Honest caveat:* `bits80` provides ~80-bit classical in-flight mempool resistance (~39.7-bit Grover query bound) and `153.29` bits at-rest preimage security; Config A QSB remains the higher-assurance treasury line.
- **#751 (`OPEN`, Signet rehearsal live):** Public Signet shielded rehearsal (`Shield` / `Private Transfer` / `Unshield`) is live on `https://signet.mastercoin.org/` and `https://signet.mastercoin.org/faucet`. **All new mainnet consensus features remain OFF (`NEVER_ACTIVATED_BLOCK`).**

**Architecture boundary (everyday workhorse vs. L1 vault):**

- **Native Mastercoin layer-level PQ** (`MCQR` / `WOTS+-SHA256` hash-based signatures + Plonky3 STARK shielded transfers) is the **everyday asset workhorse** — CPU proving/verifying, zero GPU grinding, ordinary Bitcoin fees.
- **QSB / PQSB-SegWit / PQB (#65)** is the narrower **Bitcoin L1 UTXO vault complement** protecting raw Bitcoin L1 UTXOs behind hash-based Bitcoin Script; hash-grinding applies *only* at that L1 vault boundary.

### Maintainer Top-3 Review Priorities (Start Here)

If you have limited time, attack these three failure classes first — they represent our highest-consequence risk surface:

1. **Breakage during cross-chain swaps (Target 1):** Any path that steals, strands, or misroutes funds across `BTC ↔ XMR`, `BTC ↔ Arbitrum USDT/USDC`, `BTC ↔ Omni/MSC`, or `BTC/LTC/DOGE` — including mempool RBF/adaptor races, timelock inversion, Arbitrum L1 delayed-inbox censorship, ERC-20 quirks, crash-recovery state loss, or a false-green `mastercoin-preflight` receipt (`SAFE_TO_SIGN`).
2. **Breakage when redeeming L2 tokens / exiting shielding (Target 2):** Any path that permanently traps, freezes, or double-spends user funds during `Unshield` (L1 Plonky3 STARK tree exhaustion, terminal drain, C++↔Rust FFI rollback, issuer `isAddressFrozen` interaction, `MCSR1` seed-only recovery) or L2 shielded BTC/token peg-out (`vault_tx.rs` rotation/CPFP at high fee rates, `BindingRegistry::rotate` / `ensure_ring_not_exited` L1-vs-L2 races, BIP-67 `m-of-n` partial-flush corruption).
3. **Privacy breakages — protocol, network & side-channel (Target 3):** Any linkability, witness/balance leakage, metadata correlation, or constant-time break across Triptych/surjection rings, `subaddress.rs` (`ML-KEM-768 + X25519` + classical `C_i` scan tag), `MCPM2` memos, Plonky3 Taproot carrier/batcher metadata, peg-in/peg-out denomination & `ResponsePacer` timing, Tor/SOCKS5 isolation, or `mastercoin-badge` ZK tier proofs.

*(Targets 4 and 5 below cover Plonky3 STARK AIR/FRI/recursion soundness and `MCQR` / `WOTS+` single-use state hardening in full detail.)*

---

## 2. Formal Cryptographic Parameters & Assumptions Summary (`fdfd082`)

| Construction | Parameters Pinned on `main` (`fdfd082`) | Hardness / Security Claim (Exact 10x Audit Bounds) | Known Weaknesses / Caveats |
| --- | --- | --- | --- |
| **Plonky3 STARK (`mastercoin-stark`)** | `BabyBear` ($p = 2^{31}-2^{27}+1$), degree-5 binomial extension (`Challenge::bits() = 155`), `Poseidon2-24` (8 ext + 21 int rounds, $x^7$, SAFE headers), SHA-256 `HidingFriPcs` (`NUM_RANDOM_CODEWORDS = 5`); v1 `log_blowup=4`, `34` queries, query PoW `16`, `FRI_BATCH_POW_BITS = 0` (`#1036`, preserving pre-`#960` v1 proof verification), `degree_bits=8`; v2/v3 batch `log_blowup=5`, `26` queries, `BATCH_FRI_BATCH_POW_BITS = 16` (`#960`) | Transparent (no trusted setup); **exact `p3-security-0.8.0` bounds on `fdfd082`:** conjectured classical batching RLC = **132.3973 bits** for v1 ($N=1$, `degree_bits=8`, $k=1556$) and **141.3743 bits** for v2/v3 batch ($N=100$, `degree_bits=16`, $k=396$, up from `125.3743` pre-`#960`); `P3I3` 8-limb BabyBear digest collision = **123.63 bits**; proven Johnson-bound (LDR) = **80.96–83.81 bits**; Grover-adjusted PQ query bound = **72.23–75.15 bits conjectured / 40.48–41.90 bits proven** *(note: stale `138`-bit comment remains in `inner_config.rs:14`)* | Mainnet parked (`NEVER_ACTIVATED_BLOCK`); `P3A3` v2 recursive verifier (`#975` / closed `#878`) has 51-mutation AIR harness coverage and re-verifies raw `P3I3` inner proofs, but has no external human audit yet; digest width / query count bump required before any mainnet PQ-128 activation claim |
| **Cross-Curve Adaptor & DLEQ (`mastercoin-swap`)** | BIP-340 Schnorr adaptors (`secp256k1`); `Mastercoin:CrossCurveDLEQ:v2` 128-round binary Chaum-Pedersen (`secp256k1 ↔ Ed25519`, 192-bit adaptor scalar, small-order point rejection) | $2^{-128}$ DLEQ soundness; **~96-bit classical Pollard Kangaroo DLP margin** on the 192-bit adaptor scalar and **58-bit** per-round statistical ZK gap (NOT 128-bit DLP) | **Live `BTC ↔ XMR` in `daemon.rs` currently uses `agg_internal_xonly` (`P_maker + T`)** rather than BIP-327 MuSig2 over `(P_maker, P_taker)` — carries a 0-conf mempool RBF both-legs theft risk if counterparties act before Bitcoin finality until migrated to MuSig2; `#1017` (`SWAP-C3`/`H4`) and `#956` (DLEQ/BIP-340 guards) are merged on `fdfd082`; Wave 8C signing-oracle/adapter fixes remain in open PR `#977` |
| **BTC ↔ Arbitrum USDT/USDC Adaptor (`btc_evm_swap.rs`)** | BIP-327 2-of-2 MuSig2 Taproot key-path adaptor (`P_agg = a_bob·P_bob + a_alice·P_alice`, decoupled from `T = t·G`); mainnet 26h post-BTC-CSV margin (>24h Arbitrum L1 delayed-inbox force-inclusion) | Classical ECDLP + MuSig2 nonce uniqueness (zeroized on `Drop`; **note:** on `fdfd082`, `musig2_generate_nonce` still hashes only the caller's `nonce_seed` — OS-CSPRNG hedging is in open PR `#947`) | Single-session nonce reuse leaks Taproot key; relies on Arbitrum L1 delayed-inbox ≤24h inclusion and live `gettxout` ≥6 confs; `#919` and `#1008` (`SWAP-C1`/`C2`/`H2`/`M3`) are merged on `fdfd082`; exact `txout.value_sats` check and OS-CSPRNG nonce hedging await open PR `#947` |
| **L2 Shielded Pool (`mastercoin-shielded`)** | Pure-Rust `secp256k1`, Triptych ring sigs, 64-bit Bulletproofs, asset surjection proofs (`v3`, merged in `#956`), FIPS 203 `ML-KEM-768` + `X25519` hybrid KEM (`subaddress.rs`) | Unconditional Pedersen hiding; classical soundness (DL); PQ confidentiality against HNDL (`ML-KEM-768`) | `surjection.rs::prove_asset_surjection` write order still starts at `secret_pos + 1` (cache-access pattern); `C_i = view_sk·D_i` O(1) scan tag breaks metadata privacy under a future CRQC; `#1013` (Janus subaddress fix, crash-safe exit recovery & peg-outs), `#956` (`v3` AssetSurjection Frozen Heart & CT `hash_to_curve_ct`), and `#976` (v2 inflation `S-01`, `INFINITY` quorum forgery `S-02`, pinned `pool_server.rs` rotation `F-06`, CT dummy-output `S-03`) are all merged on `fdfd082`; superseded for PQ soundness by `mastercoin-stark` |
| **PQSB-SegWit (`mastercoin-pqsb`)** | `N=105` `HASH160` commitments, `h=8` Distance Puzzle diffs across `OP_CODESEPARATOR`, 2,526-byte P2SH-P2WSH script | `153.29`-bit at-rest preimage; **`bits80` = ~80-bit classical (~39.7-bit Grover) in-flight** during the 10–60 min mempool window | Strictly one-time-use; in-flight margin is NOT 128-bit (Config A QSB is the higher-assurance treasury line); `#956` and `#976` (merged on `fdfd082`) add `SegwitKeyMaterial::tags` volatile Drop zeroization, `verify_segwit_spend` script/wrapper binding, `OP_PUSHDATA4` `checked_add`, and `0o700` lock-dir hardening |
| **Hash-Only `WOTS+` / `HashMerkle` (`mastercoin-wire`)** | `WOTS+-SHA256` ($w=16, n=32, \ell=67$), XMSS-style binary Merkle ($h \in 1..=10$), OS-locked WAL `SingleUseStore` (with fd-pinned signer-side leaf pinning & arch-correct `O_NOFOLLOW` via `#1033`) | 128-bit PQ (SHA-256 second-preimage / PRF; zero ECC or lattice assumptions); note `pq_hash.rs` uses unrandomized message hashing (relies on SHA-256 collision resistance for message digest) | Stateful one-time leaves: any rollback/restore of `SingleUseStore` after broadcast causes catastrophic forgery (`#1033` landed signer-side leaf pinning; `#482` / `#932` tracks remaining cross-bundle enforcement gate) |

---

## 3. Five Bounded Attack Targets (Pinned to `fdfd082`)

### Target 1 — Priority 1: Cross-Chain Atomic Swap Breakage (`mastercoin-swap`)

- **Pinned code (merged on `fdfd082`):**
  - `rust/crates/mastercoin-swap/src/btc_evm_swap.rs`: BIP-327 2-of-2 MuSig2 Taproot key-path adaptor handshake (`musig2_key_agg`, anti-RBF double-spend), mainnet 26h post-BTC-CSV Arbitrum L1 delayed-inbox margin, and live `gettxout` verification (`evm_depositor_verify_and_claim_btc`). *(Note: OS-CSPRNG nonce hedging and exact `txout.value_sats` check are in open PR `#947`.)*
  - `rust/crates/mastercoin-swap/src/adapter/evm.rs` & `adapter/evm_rpc.rs`: ERC-20 allowance handling (`ensure_erc20_allowance`), escrow bytecode hash pinning (`verify_escrow_bytecode`), `SwapLocked` receipt recovery (`resolve_locked_swap_from_receipt`), duplicate-commitment/self-swap refusal (`#1005`), and bounded JSON-RPC log parsing (merged via `#919`).
  - `rust/crates/mastercoin-swap/src/safety_receipt.rs` & `src/bin/mastercoin-preflight.rs`: zero-trust `SAFE_TO_SIGN` / `REFUSE_TO_SIGN` gate (`verify_btc_msc_preflight`, `verify_btc_usdt_arb_preflight`, `verify_shielded_vault_preflight`), BIP-327 MuSig2 preflight & BTC/MSC cross-leg custody checks (`#1008`), single-party key-doubling checks (`P.x == T.x`), fail-closed missing EVM state, and network prefix isolation.
  - `rust/crates/mastercoin-swap/src/taproot_leg.rs`, `secp340.rs`, `dleq.rs`, `omni_p2sh_leg.rs`, `utxo_htlc_leg.rs`, `live.rs`, and `journal.rs`: BIP-68 CSV Tapscripts, BIP-340 adaptors, 128-round `secp256k1 ↔ Ed25519` DLEQ, confirmation-gated secret scrub (`#1017`), Omni Class C P2SH CLTV refund leg, LTC/DOGE HTLCs, and crash-recovery journal.
  - **Active open PRs in this surface (not yet merged on `fdfd082`):** PR **#947** (OS-CSPRNG MuSig2 nonce hedging + exact BIP-341 funding amount check) and PR **#977** (Wave 8C `POST /swap/propose` signing-oracle guards + EVM/Solana/LN adapter criticals).
- **Assumptions:** 6-conf Bitcoin finality; Arbitrum `safe` block tag + 26h margin (>24h L1 delayed-inbox force-inclusion); honest caller runs `mastercoin-preflight` before signing and runs a watchtower/refund check before CSV/CLTV expiry.
- **Try to break this:**
  1. **Steal via mempool/RBF or MuSig2 flaws:** Can a counterparty exploit MuSig2 key/nonce aggregation, even-y Taproot parity negation, rogue-key collapse, or mempool-reveal + CSV-refund races to steal both legs?
  2. **False-green `mastercoin-preflight` bypass:** Can a malicious counterparty craft EVM escrow state (`Stage.Pending` early-abort, proxy/delegatecall bytecode, non-standard ERC-20 return/fee-on-transfer, or forged RPC payload) or Taproot/Omni script parameters that still yield `SAFE_TO_SIGN` (exit `0`)?
  3. **Omni Class C / cross-chain stranding:** Can Omni Class C's highest-`vout` reference rule, `ExodusAddress` skip, address-balance vs UTXO `OP_CSV` semantics (`SECURITY-REVIEW-CHECKLIST.md` §2.1–2.2), or a mid-swap crash/journal reload leave funds permanently unclaimable and unrefundable?
  4. **DLEQ soundness / bias:** Can an adversary pass `Mastercoin:CrossCurveDLEQ:v2` with mismatched secrets, exploit small-order Ed25519 torsion components, or recover partial key bits from the 192-bit adaptor scalar range?

### Target 2 — Priority 2: L2 Token Redemption & Guaranteed Shielded Exit Breakage

- **Pinned code (merged on `fdfd082`):**
  - **L1 Plonky3 STARK guaranteed `Unshield` (#857, #962, #976):**
    - `rust/crates/mastercoin-ledger-core/src/types.rs` & `state.rs`: `NOTE_TREE_CAPACITY` ($2^{20}$), `NOTE_TREE_ENTRY_CAP` (2/3 tree reserved strictly for `Unshield`, enforced on both single `PrivateTransfer` and `PrivateBatch` via `validate_private_batch`), terminal full-tree zero-change drain (`terminal_drain_zero_commitment`), turnstile hard cap (`shielded_pool_supply`), and pure WAL sync extractor (`extract_private_pool_sync_from_wal`).
    - `rust/crates/mastercoin-consensus-ffi/src/lib.rs`: decoupled `Pool::note_leaves` (O(1) rollback without cloning 33.5 MB `LedgerState`), fail-closed inside-lock panic barrier & `i64::MAX` supply cap (`#976`), and exit-only pre-validation.
    - `rust/crates/mastercoin-private-sender/src/exit_recovery.rs` & `lib.rs`: `MCSR1` SHA-256 authenticated self-recovery memos, `parse_private_pool_wal_input` (`omnicored` `privatepool-<blockhash>.dat` checksum verifier), `sync_wallet_from_wal`, descending note selection, and multi-batch zero-change `prepare_full_drain_unshields`.
    - `src/omnicore/privatetransfer.cpp`: C++↔Rust FFI settlement, `isAddressFrozen` check on `Unshield`, and atomic `mcpt_rollback` on C++ tally failure.
  - **L2 Shielded Pool segregated-vault force-exit & BIP-67 peg-out (#306, #829, #865, #1013, #976, #1015):**
    - `doc/mastercoin/design/FORCE-EXIT.md` (§§9–12), `rust/crates/mastercoin-shielded/src/force_exit.rs`, `exit_l1.rs`, and `vault_tx.rs`: live BIP-143 P2WSH vault funding (`build_vault_funding_tx`), cooperative rotation (`build_cooperative_rotation_tx`), 500 sat/vB CPFP exit bump (`build_cpfp_exit_bump_tx`), decrementing CLTV ladder (`26,208` / step `1,008` / floor `2,016`), and mandatory pinned `vault_digests` in `BindingRegistry::rotate` (`#976`).
    - `rust/crates/mastercoin-shielded/src/pool_server.rs`: `ensure_ring_not_exited` across transfers/epochs/adaptor swaps, pinned `bind_vault()` (`#976`), reorg-safe exit nullifiers (`#1015`), and `import_confirmed_l1_exit` evicting queued epoch txs + active `Locked` adaptor swaps (`#1013`).
    - `rust/crates/mastercoin-shielded/src/l1_bridge.rs`: `flush_pegouts_for_epoch`, BIP-67 `m-of-n` threshold peg-out signing, crash-safe partial-flush persistence (`#1013`), and reorg rollback.
    - `rust/crates/mastercoin-bitvm-watcher/` (`#1009`, `#1020`): BitVM2 watcher/challenger & N-of-N setup-signature enforcement.
  - **Active open PRs in this surface (not yet merged on `fdfd082`):** PR **#913** (bounded `#306` quorum-death exit mainnet-gate spec & vectors) and PR **#880** (read-only `omni_getprivatepool*` sync RPCs).
- **Assumptions:** For L1 `Unshield`, holder retains their 32-byte seed and can read Bitcoin L1 blocks/WAL; for managed properties with issuer freezing enabled, an issuer could freeze a specific `unshieldRecipient` address on L1 (`privatetransfer.cpp`), so wrapped-BTC / exit-critical assets MUST disable freezing (or holders unshield to a fresh address). For `#306` L2 vaults, holder runs `wallet_verify_vault` and saves `ExitPackage` before broadcast; intra-epoch transfers carry a disclosed prior-holder collusion window until L1 rotation confirms (`FORCE-EXIT.md` §11.3).
- **Try to break this:**
  1. **Trap funds in unified `msc1...` `Unshield`:** Can an attacker fill the note tree via `PrivateBatch` or single transfers to block exits, corrupt terminal-drain leaf indices / Merkle roots across multi-batch drains, cause C++ `tally` vs Rust `mcpt_rollback` desync during a reorg, or silently burn change during terminal drain?
  2. **Break `#306` unilateral L1 vault exit or double-exit:** Can a malicious 2-of-3 quorum (alone or colluding with a prior holder) sweep vault BTC, forge a `BindingRegistry::rotate` transition, race an L1 force-exit against a `Locked` in-pool adaptor swap or queued epoch tx to double-spend, or strand a 10,000-sat vault under 500 sat/vB mempool congestion despite CPFP?
  3. **Corrupt BIP-67 `m-of-n` bridge peg-outs:** Can a partial flush crash, duplicate proposal, Bech32m/P2TR address edge case, or chain reorg cause `l1_bridge.rs` to either permanently drop a queued peg-out or pay it twice?

### Target 3 — Priority 3: Privacy Breakages (Protocol, Cryptographic, Network & Side-Channel)

- **Pinned code (merged on `fdfd082`):**
  - **Protocol & cryptographic unlinkability:**
    - `rust/crates/mastercoin-shielded/src/triptych.rs`, `surjection.rs` (`v3` via `#956`), `shielded_m2.rs`, `shielded_v2.rs` (`#976` S-01/S-02/S-03 fixes): Triptych ring membership, decoy padding (`padded_triptych_ring`), asset surjection proofs (`prove_asset_surjection` — known secret-index memory access), and linkable nullifiers.
    - `rust/crates/mastercoin-shielded/src/subaddress.rs`: `ML-KEM-768 + X25519` stealth subaddress encryption (`encrypt_subaddress_note_envelope`, Janus fix via `#1013`), O(1) `masked_key_id` scanning, and classical `C_i = view_sk·D_i` CRQC metadata boundary.
    - `rust/crates/mastercoin-badge/src/zk_badge.rs`: 64-bit Bulletproofs threshold range proofs + dual-key linkable AOS ring signatures for opt-in `MSC` partial-reveal badges (`scope_nullifier_generator`, cross-scope unlinkability).
  - **Amount, timing & network correlation:**
    - `rust/crates/mastercoin-shielded/src/denom.rs` & `l1_bridge.rs`: canonical power-of-10 denomination splitting (`split_canonical_denominations`) and `pegout_delay_epochs` timing decorrelation.
    - `rust/crates/mastercoin-shielded/src/timing.rs` & `wallet_daemon.rs`: `ResponsePacer` slot equalization & overrun rounding, `ConcurrencyCap`, fresh-note spending guard, and Tor `.onion` / SOCKS5 RFC 1929 stream isolation.
    - `rust/crates/mastercoin-batcher/src/` (`clearing.rs`, `envelope.rs`, `sequencer.rs`, L1 deposit value binding via `#962`) & `mastercoin-private-sender/src/exit_recovery.rs`: `MCPM2` view-tag / `MCSR1` self-recovery memo distinguishability, Taproot witness-size fingerprinting across `Shield`/`Transfer`/`Unshield`/`Batch`, and batcher metadata visibility.
  - **Constant-time & CPU side-channel surface:**
    - `rust/crates/mastercoin-shielded/src/secp256k1.rs`, `pq_kem.rs`, and `contrib/mastercoin/tools/check_ct_disasm.py` (hardened in `#956` with `__udivti3` + SIMD FP div checks).
- **Assumptions & honest gaps:** Pure-Rust `black_box` barriers, `check_ct_disasm.py` (ELF `objdump`), and Welch's t-test harness (`tests/timing_harness.rs`, `--ignored`) are empirical checks, not formal machine-code CT proofs; `surjection.rs::prove_asset_surjection` write order still starts at `secret_pos + 1`; on-chain `Shield`/`Unshield` amounts are public at the turnstile boundary, so immediate exact-amount roundtrips link sender and receiver unless split/delayed.
- **Try to break this:**
  1. **Deanonymize notes or link senders/receivers:** Can a passive chain observer or malicious pool/batcher operator link `Shield` → `Transfer` → `Unshield`, link two `subaddress.rs` outputs via `masked_key_id` / `MCPM2` / `MCSR1` padding or witness-size fingerprinting, or correlate `mastercoin-badge` ZK proofs across two distinct scopes?
  2. **Break ring/surjection anonymity or decoy selection:** Can an adversary poison decoy pools, exploit `padded_triptych_ring` or recency-weighted sampling to identify the real spent note with high probability, or extract the real asset index from `prove_asset_surjection`?
  3. **Leak secrets via LLVM / timing / Tor bypass:** Can LLVM on x86_64/aarch64 emit a secret-dependent branch, hardware division (KyberSlash), or elided zeroize inside `secp256k1` or `pq_kem` (`compress`/`mlkem768_decaps`) that bypasses `check_ct_disasm.py`, leak note-scan hits via `ResponsePacer` overrun quantization, or leak clearnet DNS/IPs around `wallet_daemon.rs`'s SOCKS5 Tor guard?

### Target 4 — Plonky3 STARK Soundness & Recursive Batching (`mastercoin-stark`)

- **Pinned code (merged on `fdfd082`):**
  - `rust/crates/mastercoin-stark/src/air.rs` & `batch_air.rs`: `TransferAir::eval` & `BatchTransferAir::eval` — step-counter & `when_last_row` trace-height pin, SAFE Poseidon2 headers, input/Merkle/output bindings, 16-bit limb range checks, mode shape & signed carry-ripple conservation `c in {-2..2}`, plus Wave 8A 51-mutation AIR harness (`#975`).
  - `rust/crates/mastercoin-stark/src/params.rs`, `config.rs`, & `inner_config.rs`: domain constants (`MCL1-STARK-v1`, `v2`, `v3-INNER`, `v3-AGG`), `BabyBear` + `BinomialExtensionField<_, 5>`, `HidingFriPcs` + `MerkleTreeHidingMmcs` + SHA-256 `SerializingChallenger32`, v1 FRI (`log_blowup=4`, `34` queries, query PoW `16`, `FRI_BATCH_POW_BITS = 0` per `#1036`, `EXPECTED_PROOF_DEGREE_BITS=8`), v2/v3 batch FRI (`log_blowup=5`, `26` queries, `BATCH_FRI_BATCH_POW_BITS = 16` per `#960`).
  - `rust/crates/mastercoin-stark/src/public_inputs.rs`, `verifier.rs`, `batch_verifier.rs`: 69-word public input layout, `< BABY_BEAR_P` anti-aliasing, fixint bincode bounds, `degree_bits` pin, panic barrier.
  - `rust/crates/mastercoin-stark/src/recursive_aggregator.rs` & `inner_transcript.rs`: `P3A3` v2 recursive aggregator re-deriving `DuplexChallenger` transcript, OOD residuals, FRI fold chains, and depth-15 positional Merkle openings (`#975` cross-binding bounds + `MAX_BATCH_ROOTS`).
- **Assumptions:** `Plonky3 =0.8.0` `HidingFriPcs` soundness/ZK in ROM (SHA-256 outer FRI, Poseidon2-24 inner/note hashes, `Challenge::bits() = 155`); **exact security bounds from Section 2 apply** (`132.40` / `141.37`-bit conjectured classical batching RLC, `123.63`-bit `P3I3` digest collision, `80.96–83.81`-bit proven Johnson LDR, `72.23–75.15`-bit conjectured / `40.48–41.90`-bit proven Grover-adjusted PQ query bound — **NOT** `≥128`-bit PQ soundness without a parameter bump); strict `< p` canonical digest encoding; mainnet activation parked.
- **Try to break this:** Bypassing the honest witness builder, can a malicious prover forge a `TransferAir` (v1), `BatchTransferAir` (v2), or `P3A3` recursive aggregate (v3) proof that (a) inflates supply via signed carry wraparound, dummy-input bypass, or `< p` aliasing, (b) breaks cross-binding between inner transcript, OOD constraints, FRI folds, and depth-15 positional Merkle openings, or (c) recovers witness bits across proofs through `HidingFriPcs`?

### Target 5 — MCQR / WOTS+ Hash-Based PQ Signatures & `SingleUseStore`

- **Pinned code (merged on `fdfd082`):**
  - `rust/crates/mastercoin-wire/src/pq_hash.rs`: domain tags, `ZeroizingSeed`, base-16 checksum & tweakable `wots_chain`, `WotsPlusSecretKey::sign_once` latch + scrub, `HashMerkleKeypair` (`sign_next`/`sign_at_leaf`, height-bound `derive_merkle_leaf_sk`), `verify_hash_merkle_signature`, `McqrBinding` & network-separated `mcqr_claim_digest_with_network_tag` (distinct `"mainnet"|"testnet"|"signet"|"regtest"` tags).
  - `rust/crates/mastercoin-wire/src/single_use.rs`: non-normalizing canonical parsers, fixed-byte `CanonicalOutpoint` & tagged `CanonicalDepositKey`, x-only `NoncePoint33` collapsing `R`/`-R` to `0x02 || x`, checksummed `WotsLeafPinSet`, and OS-locked append-only WAL `SingleUseStore` (with signer-side leaf pinning, fd binding, and arch-correct `O_NOFOLLOW` landed via `#1033`).
  - Reference for L1 steward key rotation: `doc/mastercoin/authority-rotation.md` (`AUTHORITY_ROTATION_BLOCK`, inert on mainnet).
- **Assumptions:** SHA-256 / HMAC-SHA256 second-preimage and PRF security (zero ECC/lattice assumptions); callers persist `SingleUseStore` / `next_leaf` via OS `File::try_lock` + `sync_all()` before broadcasting.
- **Try to break this:** Can an attacker (a) alias two spellings of one txid/outpoint, ECDSA nonce `R`/`-R`, or WOTS+ leaf across heights or networks (`signet` vs `testnet`), (b) force WOTS+ leaf reuse across concurrent handles, crashes, or symlink/hard-link store aliases, or (c) forge an `MCQR` recovery claim or transplant a chain across trees/leaves?

---

## 4. Hardening Ledger & Known Parked / In-Flight Items (`fdfd082`)

All new mainnet consensus features remain parked at `NEVER_ACTIVATED_BLOCK`. **Adversarial critiques of both the merged hardening waves and the open items below are welcome:**

- **Hardening PRs merged on `fdfd082` (already in the pinned code above):**
  - **#1013 (replaced `#944`):** Crash-safe L2 exit recovery, Janus subaddress fix, L1-exit/swap race fixes, and BIP-67 peg-out hardening (plus `#1015` reorg-safe exit nullifiers).
  - **#956 (Wave 4A):** AssetSurjection Frozen Heart (`v3`), constant-time `hash_to_curve_ct` & `Scalar::from_be_bytes_exact`, SHA-3/ML-KEM/PQSB/wire secret zeroization, PQSB `verify_segwit_spend` & `OP_PUSHDATA4` overflow guard, DLEQ/BIP-340/ECDSA guards, and `check_ct_disasm.py` (`__udivti3` + SIMD FP div checks).
  - **#919, #1005, #1008 (replaced `#958`), & #1017:** `BTC ↔ Arbitrum USDT/USDC` & `BTC ↔ MSC` preflight/custody fail-closed hardening (`SWAP-C1`/`C2`/`H2`/`M3`), duplicate-commitment/self-swap refusal, and confirmation-floor secret scrubbing (`SWAP-C3`) + `-txindex=0` spending-tx fallback (`SWAP-H4`).
  - **#960 & #1036 (Wave 5B):** `BATCH_FRI_BATCH_POW_BITS = 16`, `final_poly` domain pin, `MAX_BATCH_ROOTS`, and v1 `FRI_BATCH_POW_BITS = 0` legacy proof compatibility.
  - **#962 (closed `#483`):** Settlement R2 batcher L1 Shield deposit value binding.
  - **#963 & #966 (Wave 6):** Web/Extension WASM SHA-256 pin + SRI + secret zeroization, and GitHub Actions 40-char SHA pinning.
  - **#968 (Wave 7A):** Sponsor/proxy criticals.
  - **#975 (Wave 8A, closed `#878`) & #976 (Wave 8B):** 51-mutation STARK AIR harness & recursive cross-binding bounds; shielded v2 inflation (`S-01`), `INFINITY` quorum forgery (`S-02`), live `pool_server.rs` pinned vault rotation (`F-06`), CT dummy-output (`S-03`), FFI panic/supply cap, PQSB & WASM fixes.
  - **#1009 (replaced `#925`) & #1020:** BitVM2 watcher vault-drain fixes and N-of-N setup-signature enforcement.
  - **#1033:** Signer-side WOTS+ leaf pinning with `SingleUseStore` fd binding and arch-correct `O_NOFOLLOW`.
- **Remaining open `#299` hardening PRs (in review / awaiting 2-of-2 distinct-lineage QA):**
  - **#947 (rebased `743733e`):** OS-CSPRNG MuSig2 nonce hedging (`musig2_generate_nonce`), exact BIP-341 `txout.value_sats` check, and Wave 3B regression suite.
  - **#969 (Wave 7B — `mastercoin-perps`):** `reduce_only` & unrealized-PnL vault drains, oracle replay, funding rounding, server DoS.
  - **#977 (Wave 8C — `mastercoin-swap`):** `POST /swap/propose` signing-oracle replay/sighash lock, DLEQ fail-closed, EVM/Solana/LN adapter criticals.
- **Open protocol / milestone gates:**
  - **#751** — Live Signet shielded tx milestone closure (Signet rehearsal is live for testing; mainnet shielded activation remains parked at `NEVER_ACTIVATED_BLOCK`).
  - **#482** — Remaining cross-bundle WOTS+ post-rollback leaf-pin enforcement gate (`#932`; signer-side leaf pinning landed in `#1033`).
  - **#306** — Production daemon/consensus wiring for quorum-death exit beyond the design spec and prototype/test primitives (`FORCE-EXIT.md`, `force_exit.rs`, `exit_l1.rs`, `vault_tx.rs`, and open gate-spec PR `#913`; read-only sync RPCs in open PR `#880`).
  - **#59** — BitVM2 watcher/challenger service & wrapped-BTC (`mBTC`) bridge (spec in `BITVM-BRIDGE.md` / `BITVM-WATCHER-DESIGN.md`, watcher crate landed via `#1009` / `#1020`).

---

## 5. Local Repro Commands (Verified on `fdfd082`)

```sh
# 1. Read-only live verification of #30 (Signet/Stagenet), #65 (Mainnet block 981,797 & Signet), and #751 (Signet rehearsal):
python3 contrib/mastercoin/tools/verify_milestones.py --live --json

# 2. Target 1 — Cross-Chain Swaps (MuSig2 BTC<->Arb USDT, preflight safety receipts, XMR/Omni/UTXO adversarial suites):
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-swap \
  --test btc_arbitrum_usdt_e2e --test safety_receipt_e2e \
  --test no_gameable_leg_refund --test swap_crypto_legs_security_audit --test legacy_utxo_htlc_e2e

# 3. Target 2 — L2 Token Redemption & Guaranteed Shielded Exit (L1 STARK Unshield + L2 #306 vaults/rotation/CPFP):
cargo test --release --locked --manifest-path rust/Cargo.toml \
  -p mastercoin-ledger-core -p mastercoin-consensus-ffi -p mastercoin-private-sender
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-shielded \
  --test rotation_binding --test vault_guaranteed_exit_e2e --test exit_l1

# 4. Target 3 — Privacy, Constant-Time KATs & ZK Threshold Badges:
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-shielded --test crypto_reference_kats
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-badge
# Optional (Linux ELF with objdump) — Constant-time disassembly gate:
cargo build --release --locked --manifest-path rust/Cargo.toml -p mastercoin-shielded --bin mastercoin-shielded-wallet
python3 contrib/mastercoin/tools/check_ct_disasm.py rust/target/release/mastercoin-shielded-wallet

# 5. Target 4 & Target 5 — Plonky3 STARK Soundness/OOM DoS & WOTS+ SingleUseStore:
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-stark --test ledger_plonky3_e2e --test stark_codec_oom_dos
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-wire --test single_use_and_wots_attack
```

*(Full STARK adversarial regression suite: `cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-stark --test stark_plonky3_attack_suite`.)*

---

## 6. Responsible Disclosure & Rules of Engagement

- **Private / exploitable vulnerabilities:** Use **GitHub Private Vulnerability Reporting** on `mastercoin-MSC/mastercoin-core` or email **`antonyvo@mastercoin.org`** before public disclosure.
- **Design critiques & non-exploitable findings:** Open a public GitHub issue referencing `#299` and the pinned commit SHA.
- **Rules of engagement:** Regtest, testnet, and public Signet are yours to break. Do not probe Bitcoin mainnet with anyone's assets except your own. Verified findings are credited by name in the repository.
