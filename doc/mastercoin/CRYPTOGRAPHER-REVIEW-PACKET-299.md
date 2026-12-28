# Mastercoin Core — Independent Cryptographer Review Packet (#299)

**Pinned `origin/main` commit:** `ebc2925` (2026-12-27; active hardening waves `#944`, `#947`, `#956`)
**Repository:** `mastercoin-MSC/mastercoin-core`
**Review posture:** Adversarial, bounded, code-first. We want concrete breaks, soundness gaps, side-channel regressions, and flawed spec assumptions — not a polite read-through.

---

## 1. Scope, Shipped Milestones & Architecture Framing

**Live verifiable milestones already shipped:**

- **#30 (`CLOSED`) — BTC ↔ XMR Trustless Atomic Swap:** Public Bitcoin Signet P2TR lock [`4f804166bffa4b7b5471fb5ce5733f43a91fd9579dfaecaaee3eba181302813e`](https://mempool.space/signet/tx/4f804166bffa4b7b5471fb5ce5733f43a91fd9579dfaecaaee3eba181302813e) (block `335,944`) spent via a 64-byte BIP-340 Schnorr adaptor key-path claim [`386bda9658123b6d64f6ebf3f993dbb0efb2eeeaf7fabf7a82126e74b7aabcac`](https://mempool.space/signet/tx/386bda9658123b6d64f6ebf3f993dbb0efb2eeeaf7fabf7a82126e74b7aabcac) (block `335,945`), paired with Monero Stagenet lock `0e24d5e8ed2cb7e5f3954cd0be999431570504369de47dc3ea6b223c40e220d0` and witness-extracted sweep `f874488cfd728b4469e31943b8fa0b4c6843144e84d8f7df968c1e54375eb8e0`.
- **#65 (`CLOSED`) — Mainnet & Signet BTC-Only QSB Spend:** Confirmed Bitcoin mainnet `PQSB-SegWit` (`bits80`) spend [`4164f23ff822136509cba0c4b0dd5d541c2c3d2040d6a549eb1d19ccff3db27a`](https://mempool.space/tx/4164f23ff822136509cba0c4b0dd5d541c2c3d2040d6a549eb1d19ccff3db27a) in block `981,797` (`101,600` sats from `3BsBWERe7x1LoiW7kDrBe13E3zPkYQv7tJ` → `91,600` sats to `1K74q3yPqAa7uanr9NLPGBCFQXXvuCt45K`, `4,708` WU, `45` witness items / `2,526`-byte script, `0` `OP_RETURN`), plus public Signet `rehearsal56` spend `bd21b7c1cb17739dc79219deefd34b71049f0cb3f6c7cfdf3fb247f6fee4d855` (block `336,864`). *Honest caveat:* `bits80` provides ~80-bit classical in-flight mempool resistance (~40-bit Grover query bound) and `153.29` bits at-rest preimage security; Config A QSB remains the higher-assurance treasury line.
- **#751 (`OPEN`, Signet rehearsal live):** Public Signet shielded rehearsal (`Shield` / `Private Transfer` / `Unshield`) is live on `https://signet.mastercoin.org/` and `https://faucet.mastercoin.org/`. **All new mainnet consensus features remain OFF (`NEVER_ACTIVATED_BLOCK`).**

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

## 2. Formal Cryptographic Parameters & Assumptions Summary (`ebc2925` + Open Hardening Waves)

| Construction | Parameters Pinned on `main` (`ebc2925`) | Hardness / Security Claim (Exact 10x Audit Bounds) | Known Weaknesses / Caveats |
| --- | --- | --- | --- |
| **Plonky3 STARK (`mastercoin-stark`)** | `BabyBear` ($p = 2^{31}-2^{27}+1$), degree-5 binomial extension (~154.5 bits), `Poseidon2-24` (8 ext + 21 int rounds, $x^7$, SAFE headers), SHA-256 `HidingFriPcs`; v1 `log_blowup=4`, `34` queries, `16` PoW bits, `degree_bits=8`; v2/v3 batch `log_blowup=5`, `26` queries, `batch_proof_of_work_bits=0` | Transparent (no trusted setup); **exact `p3-security-0.8.0` bounds:** v2/v3 conjectured batching RLC at $N=100$ is **124.85–124.91 bits** (`< 128`, due to `batch_proof_of_work_bits=0`); `P3I3` 8-limb BabyBear digest collision = **123.63 bits**; proven Johnson-bound (LDR) = **80.96–83.81 bits**; Grover-adjusted PQ query bound = **72.23–75.15 bits conjectured / 40.48–41.90 bits proven** *(correcting the stale `138`-bit comment in `params.rs:100`)* | Mainnet parked (`NEVER_ACTIVATED_BLOCK`); **recursive `P3A3`/`P3U3` verifier (`#853`/`#878`) has 4 known soundness decoupling breaks** (blocked on `main` because `verify_recursive_inner_batch` still verifies all raw `P3I3` proofs natively); parameter bump (`batch_proof_of_work_bits`, query count, digest width) required before activation |
| **Cross-Curve Adaptor & DLEQ (`mastercoin-swap`)** | BIP-340 Schnorr adaptors (`secp256k1`); `Mastercoin:CrossCurveDLEQ:v2` 128-round binary Chaum-Pedersen (`secp256k1 ↔ Ed25519`, 192-bit adaptor scalar, small-order point rejection) | $2^{-128}$ DLEQ soundness; **~96-bit classical Pollard Kangaroo DLP margin** on the 192-bit adaptor scalar and **58-bit** per-round statistical ZK gap (NOT 128-bit DLP) | **Live `BTC ↔ XMR` in `daemon.rs` currently uses `agg_internal_xonly` (`P_maker + T`)** rather than BIP-327 MuSig2 over `(P_maker, P_taker)` — carries a 0-conf mempool RBF both-legs theft risk if counterparties act before Bitcoin finality until migrated to MuSig2; Wave 3B (`#947`) and Wave 4A (`#956`) harden nonce hedging, confirmation-gated secret scrub, and DLEQ/BIP-340 guards |
| **BTC ↔ Arbitrum USDT/USDC Adaptor (`btc_evm_swap.rs`)** | BIP-327 2-of-2 MuSig2 Taproot key-path adaptor (`P_agg = a_bob·P_bob + a_alice·P_alice`, decoupled from `T = t·G`); mainnet 26h post-BTC-CSV margin (>24h Arbitrum L1 delayed-inbox force-inclusion) | Classical ECDLP + MuSig2 nonce uniqueness (OS CSPRNG hedged in `#947`, zeroized on `Drop`) | Single-session nonce reuse leaks Taproot key; relies on Arbitrum L1 delayed-inbox ≤24h inclusion and live `gettxout` ≥6 confs; preflight/adapter hardening tracked in `#919` (`SWAP-C1`/`C2`/`H2`/`H3` advisory posted) |
| **L2 Shielded Pool (`mastercoin-shielded`)** | Pure-Rust `secp256k1`, Triptych ring sigs, 64-bit Bulletproofs, asset surjection proofs (`v3` in `#956`), FIPS 203 `ML-KEM-768` + `X25519` hybrid KEM (`subaddress.rs`) | Unconditional Pedersen hiding; classical soundness (DL); PQ confidentiality against HNDL (`ML-KEM-768`) | `surjection.rs::prove_asset_surjection` write order still starts at `secret_pos + 1` (cache-access pattern); `C_i = view_sk·D_i` O(1) scan tag breaks metadata privacy under a future CRQC; Wave 3A (`#944`) closes the Janus subaddress linking oracle + L1-exit/swap races, and Wave 4A (`#956`) closes AssetSurjection Frozen Heart (`v3`) + try-and-increment `hash_to_curve_ct` timing leaks; superseded for PQ soundness by `mastercoin-stark` |
| **PQSB-SegWit (`mastercoin-pqsb`)** | `N=105` `HASH160` commitments, `h=8` Distance Puzzle diffs across `OP_CODESEPARATOR`, 2,526-byte P2SH-P2WSH script | `153.29`-bit at-rest preimage; **`bits80` = ~80-bit classical (~39.7-bit Grover) in-flight** during the 10–60 min mempool window | Strictly one-time-use; in-flight margin is NOT 128-bit (Config A QSB is the higher-assurance treasury line); Wave 4A (`#956`) adds `SegwitKeyMaterial::tags` Drop zeroization, `verify_segwit_spend` script/wrapper binding, `OP_PUSHDATA4` `checked_add`, and `0o700` lock-dir hardening |
| **Hash-Only `WOTS+` / `HashMerkle` (`mastercoin-wire`)** | `WOTS+-SHA256` ($w=16, n=32, \ell=67$), XMSS-style binary Merkle ($h \in 1..=10$), OS-locked WAL `SingleUseStore` | 128-bit PQ (SHA-256 second-preimage / PRF; zero ECC or lattice assumptions); note `pq_hash.rs` uses unrandomized message hashing (relies on SHA-256 collision resistance for message digest) | Stateful one-time leaves: any rollback/restore of `SingleUseStore` after broadcast causes catastrophic forgery (`#482` / `#932` tracks remaining bundle pin gate + 5 `SingleUseStore` `flock`/WAL hardening fixes) |

---

## 3. Five Bounded Attack Targets (Pinned to `7bc93bb2da`)

### Target 1 — Priority 1: Cross-Chain Atomic Swap Breakage (`mastercoin-swap`)

- **Pinned code (merged on `7bc93bb2da`):**
  - `rust/crates/mastercoin-swap/src/btc_evm_swap.rs` (`L69-L95`, `L142-L249`, `L790-L890`): BIP-327 2-of-2 MuSig2 Taproot key-path adaptor handshake (`musig2_key_agg`, anti-RBF double-spend), mainnet 26h post-BTC-CSV Arbitrum L1 delayed-inbox margin, and live `gettxout` verification (`evm_depositor_verify_and_claim_btc`).
  - `rust/crates/mastercoin-swap/src/adapter/evm.rs` (`L425-L580`) & `adapter/evm_rpc.rs`: ERC-20 allowance handling (`ensure_erc20_allowance`), escrow bytecode hash pinning (`verify_escrow_bytecode`), `SwapLocked` receipt recovery (`resolve_locked_swap_from_receipt`), and bounded JSON-RPC log parsing.
  - `rust/crates/mastercoin-swap/src/safety_receipt.rs` (`L305-L450`, `L897-L1050`, `L1316-L1430`) & `src/bin/mastercoin-preflight.rs`: zero-trust `SAFE_TO_SIGN` / `REFUSE_TO_SIGN` gate (`verify_btc_msc_preflight`, `verify_btc_usdt_arb_preflight`, `verify_shielded_vault_preflight`), single-party key-doubling checks (`P.x == T.x`), fail-closed missing EVM state, and network prefix isolation.
  - `rust/crates/mastercoin-swap/src/taproot_leg.rs` (`L65-L106`, `L124-L214`), `secp340.rs` (`L948-L1330`), `dleq.rs` (`L704-L1040`), `omni_p2sh_leg.rs`, `utxo_htlc_leg.rs` (`L231-L320`), and `journal.rs`: BIP-68 CSV Tapscripts, BIP-340 adaptors, 128-round `secp256k1 ↔ Ed25519` DLEQ, Omni Class C P2SH CLTV refund leg, LTC/DOGE HTLCs, and crash-recovery journal.
  - **Active open PR in this surface (not yet merged on `7bc93bb2da`):** PR **#919** (`BTC ↔ EVM USDT/USDC` adapter/RPC hardening & mandatory `mastercoin-preflight` gate).
- **Assumptions:** 6-conf Bitcoin finality; Arbitrum `safe` block tag + 26h margin (>24h L1 delayed-inbox force-inclusion); honest caller runs `mastercoin-preflight` before signing and runs a watchtower/refund check before CSV/CLTV expiry.
- **Try to break this:**
  1. **Steal via mempool/RBF or MuSig2 flaws:** Can a counterparty exploit MuSig2 key/nonce aggregation, even-y Taproot parity negation, rogue-key collapse, or mempool-reveal + CSV-refund races to steal both legs?
  2. **False-green `mastercoin-preflight` bypass:** Can a malicious counterparty craft EVM escrow state (`Stage.Pending` early-abort, proxy/delegatecall bytecode, non-standard ERC-20 return/fee-on-transfer, or forged RPC payload) or Taproot/Omni script parameters that still yield `SAFE_TO_SIGN` (exit `0`)?
  3. **Omni Class C / cross-chain stranding:** Can Omni Class C's highest-`vout` reference rule, `ExodusAddress` skip, address-balance vs UTXO `OP_CSV` semantics (`SECURITY-REVIEW-CHECKLIST.md` §2.1–2.2), or a mid-swap crash/journal reload leave funds permanently unclaimable and unrefundable?
  4. **DLEQ soundness / bias:** Can an adversary pass `Mastercoin:CrossCurveDLEQ:v2` with mismatched secrets, exploit small-order Ed25519 torsion components, or recover partial key bits from the 192-bit adaptor scalar range?

### Target 2 — Priority 2: L2 Token Redemption & Guaranteed Shielded Exit Breakage

- **Pinned code (merged on `7bc93bb2da`):**
  - **L1 Plonky3 STARK guaranteed `Unshield` (#857):**
    - `rust/crates/mastercoin-ledger-core/src/types.rs` (`L48-L62`) & `state.rs` (`L542-L660`, `L778-L870`, `L1874-L1940`): `NOTE_TREE_CAPACITY` ($2^{20}$), `NOTE_TREE_ENTRY_CAP` (2/3 tree reserved strictly for `Unshield`, enforced on both single `PrivateTransfer` and `PrivateBatch` via `validate_private_batch`), terminal full-tree zero-change drain (`terminal_drain_zero_commitment`), turnstile hard cap (`shielded_pool_supply`), and pure WAL sync extractor (`extract_private_pool_sync_from_wal`).
    - `rust/crates/mastercoin-consensus-ffi/src/lib.rs` (`L131-L360`): decoupled `Pool::note_leaves` (O(1) rollback without cloning 33.5 MB `LedgerState`), panic-safe FFI boundary, and exit-only pre-validation.
    - `rust/crates/mastercoin-private-sender/src/exit_recovery.rs` (`L104-L360`) & `lib.rs` (`L446-L760`): `MCSR1` SHA-256 authenticated self-recovery memos, `parse_private_pool_wal_input` (`omnicored` `privatepool-<blockhash>.dat` checksum verifier), `sync_wallet_from_wal`, descending note selection, and multi-batch zero-change `prepare_full_drain_unshields`.
    - `src/omnicore/privatetransfer.cpp` (`L310-L435`): C++↔Rust FFI settlement, `isAddressFrozen` check on `Unshield` (`L359`), and atomic `mcpt_rollback` (`L422`) on C++ tally failure.
  - **L2 Shielded Pool segregated-vault force-exit & BIP-67 peg-out (#306, #829, #865):**
    - `doc/mastercoin/design/FORCE-EXIT.md` (`L1-L250`, §§9–12), `rust/crates/mastercoin-shielded/src/force_exit.rs` (`L133-L148`, `L482-L599`, `L1263-L1360`, `L1808-L1855`), `exit_l1.rs` (`L274-L440`, `L962-L1200`), and `vault_tx.rs` (`L123-L680`): live BIP-143 P2WSH vault funding (`build_vault_funding_tx`), cooperative rotation (`build_cooperative_rotation_tx`), 500 sat/vB CPFP exit bump (`build_cpfp_exit_bump_tx`), decrementing CLTV ladder (`26,208` / step `1,008` / floor `2,016`), and `BindingRegistry::rotate` vault-digest pinning.
    - `rust/crates/mastercoin-shielded/src/pool_server.rs` (`L317-L360`, `L1047-L1150`): `ensure_ring_not_exited` across transfers/epochs/adaptor swaps and `import_confirmed_l1_exit` evicting queued epoch txs + active `Locked` adaptor swaps.
    - `rust/crates/mastercoin-shielded/src/l1_bridge.rs` (`L1013-L1120`, `L2238-L2700`): `flush_pegouts_for_epoch`, BIP-67 `m-of-n` threshold peg-out signing (`build_btc_threshold_pegout`, `sign_btc_threshold_pegout`, `finalize_btc_pegout_tx`), partial-flush persistence, and reorg rollback.
  - **Active open PRs in this surface (not yet merged on `7bc93bb2da`):** PR **#913** (bounded `#306` quorum-death exit mainnet-gate spec & vectors), PR **#880** (read-only `omni_getprivatepool*` sync RPCs), and PR **#925** (`mastercoin-bitvm-watcher` + Federation/BitVM2 `mBTC` backing verifier).
- **Assumptions:** For L1 `Unshield`, holder retains their 32-byte seed and can read Bitcoin L1 blocks/WAL; for managed properties with issuer freezing enabled, an issuer could freeze a specific `unshieldRecipient` address on L1 (`privatetransfer.cpp:L359`), so wrapped-BTC / exit-critical assets MUST disable freezing (or holders unshield to a fresh address). For `#306` L2 vaults, holder runs `wallet_verify_vault` and saves `ExitPackage` before broadcast; intra-epoch transfers carry a disclosed prior-holder collusion window until L1 rotation confirms (`FORCE-EXIT.md` §11.3).
- **Try to break this:**
  1. **Trap funds in `mscp1...` `Unshield`:** Can an attacker fill the note tree via `PrivateBatch` or single transfers to block exits, corrupt terminal-drain leaf indices / Merkle roots across multi-batch drains, cause C++ `tally` vs Rust `mcpt_rollback` desync during a reorg, or silently burn change during terminal drain?
  2. **Break `#306` unilateral L1 vault exit or double-exit:** Can a malicious 2-of-3 quorum (alone or colluding with a prior holder) sweep vault BTC, forge a `BindingRegistry::rotate` transition, race an L1 force-exit against a `Locked` in-pool adaptor swap or queued epoch tx to double-spend, or strand a 10,000-sat vault under 500 sat/vB mempool congestion despite CPFP?
  3. **Corrupt BIP-67 `m-of-n` bridge peg-outs:** Can a partial flush crash, duplicate proposal, Bech32m/P2TR address edge case, or chain reorg cause `l1_bridge.rs` to either permanently drop a queued peg-out or pay it twice?

### Target 3 — Priority 3: Privacy Breakages (Protocol, Cryptographic, Network & Side-Channel)

- **Pinned code (merged on `7bc93bb2da`):**
  - **Protocol & cryptographic unlinkability:**
    - `rust/crates/mastercoin-shielded/src/triptych.rs` (`L81-L520`), `surjection.rs` (`L29-L170`), `shielded_m2.rs` (`L1-L80`): Triptych ring membership, decoy padding (`padded_triptych_ring`), asset surjection proofs (`prove_asset_surjection` — known secret-index memory access), and linkable nullifiers.
    - `rust/crates/mastercoin-shielded/src/subaddress.rs` (`L205-L260`, `L501-L630`, `L688-L800`): `ML-KEM-768 + X25519` stealth subaddress encryption (`encrypt_subaddress_note_envelope`), O(1) `masked_key_id` scanning, and classical `C_i = view_sk·D_i` CRQC metadata boundary.
    - `rust/crates/mastercoin-badge/src/zk_badge.rs` (`L171-L480`): 64-bit Bulletproofs threshold range proofs + dual-key linkable AOS ring signatures for opt-in `MSC` partial-reveal badges (`scope_nullifier_generator`, cross-scope unlinkability).
  - **Amount, timing & network correlation:**
    - `rust/crates/mastercoin-shielded/src/denom.rs` & `l1_bridge.rs` (`L267-L310`, `L506-L509`): canonical power-of-10 denomination splitting (`split_canonical_denominations`) and `pegout_delay_epochs` timing decorrelation.
    - `rust/crates/mastercoin-shielded/src/timing.rs` (`L107-L320`) & `wallet_daemon.rs`: `ResponsePacer` slot equalization & overrun rounding, `ConcurrencyCap`, fresh-note spending guard, and Tor `.onion` / SOCKS5 RFC 1929 stream isolation.
    - `rust/crates/mastercoin-batcher/src/` (`clearing.rs`, `envelope.rs`, `sequencer.rs`) & `mastercoin-private-sender/src/exit_recovery.rs` (`L104-L195`): `MCPM2` view-tag / `MCSR1` self-recovery memo distinguishability, Taproot witness-size fingerprinting across `Shield`/`Transfer`/`Unshield`/`Batch`, and batcher metadata visibility.
  - **Constant-time & CPU side-channel surface:**
    - `rust/crates/mastercoin-shielded/src/secp256k1.rs` (`L1-L49`, `L135-L180`, `L250-L336`, `L438-L509`, `L724-L823`, `L975-L1054`), `pq_kem.rs` (`L103-L184`, `L204-L232`, `L281-L405`, `L722-L804`, `L886-L940`), and `contrib/mastercoin/tools/check_ct_disasm.py` (`L45-L115`, `L240-L361`).
- **Assumptions & honest gaps:** Pure-Rust `black_box` barriers, `check_ct_disasm.py` (ELF `objdump`), and Welch's t-test harness (`tests/timing_harness.rs`, `--ignored`) are empirical checks, not formal machine-code CT proofs; `surjection.rs::prove_asset_surjection` and retired `prove_ring_spend` still index memory by secret position (`secp256k1.rs:L39-L43`); on-chain `Shield`/`Unshield` amounts are public at the turnstile boundary, so immediate exact-amount roundtrips link sender and receiver unless split/delayed.
- **Try to break this:**
  1. **Deanonymize notes or link senders/receivers:** Can a passive chain observer or malicious pool/batcher operator link `Shield` → `Transfer` → `Unshield`, link two `subaddress.rs` outputs via `masked_key_id` / `MCPM2` / `MCSR1` padding or witness-size fingerprinting, or correlate `mastercoin-badge` ZK proofs across two distinct scopes?
  2. **Break ring/surjection anonymity or decoy selection:** Can an adversary poison decoy pools, exploit `padded_triptych_ring` or recency-weighted sampling to identify the real spent note with high probability, or extract the real asset index from `prove_asset_surjection`?
  3. **Leak secrets via LLVM / timing / Tor bypass:** Can LLVM on x86_64/aarch64 emit a secret-dependent branch, hardware division (KyberSlash), or elided zeroize inside `secp256k1` or `pq_kem` (`compress`/`mlkem768_decaps`) that bypasses `check_ct_disasm.py`, leak note-scan hits via `ResponsePacer` overrun quantization, or leak clearnet DNS/IPs around `wallet_daemon.rs`'s SOCKS5 Tor guard?

### Target 4 — Plonky3 STARK Soundness & Recursive Batching (`mastercoin-stark`)

- **Pinned code:**
  - `rust/crates/mastercoin-stark/src/air.rs` (`L199-L485`): `TransferAir::eval` — step-counter & `when_last_row` trace-height pin (`L222-L246`), SAFE Poseidon2 headers (`L262-L271`), input/Merkle/output bindings (`L273-L390`), 16-bit limb range checks (`L399-L408`), mode shape & signed carry-ripple conservation `c in {-2..2}` (`L410-L484`).
  - `rust/crates/mastercoin-stark/src/params.rs` (`L6-L115`, `L177-L245`) & `config.rs` (`L25-L126`): domain constants (`MCL1-STARK-v1`, `v2`, `v3-INNER`, `v3-AGG`), `BabyBear` + `BinomialExtensionField<_, 5>`, `HidingFriPcs` + `MerkleTreeHidingMmcs` + SHA-256 `SerializingChallenger32`, v1 FRI (`log_blowup=4`, `34` queries, `16` PoW bits, `EXPECTED_PROOF_DEGREE_BITS=8`), v2/v3 batch FRI (`log_blowup=5`, `26` queries).
  - `rust/crates/mastercoin-stark/src/public_inputs.rs` (`L31-L97`), `verifier.rs` (`L17-L95`), `batch_verifier.rs` (`L30-L109`): 69-word public input layout, `< BABY_BEAR_P` anti-aliasing, fixint bincode bounds, `degree_bits` pin, panic barrier.
  - `rust/crates/mastercoin-stark/src/recursive_aggregator.rs` (`L198-L250`, `L316-L749`, `L874-L989`, `L1083-L1133`) & `inner_transcript.rs` (`L46-L248`): `P3A3` v2 recursive aggregator re-deriving `DuplexChallenger` transcript, OOD residuals, FRI fold chains, and depth-15 positional Merkle openings.
- **Assumptions:** `Plonky3 =0.8.0` `HidingFriPcs` soundness/ZK in ROM (SHA-256 outer FRI, Poseidon2-24 inner/note hashes, ~154.5-bit extension field, conjectured batching RLC 124.85–124.91 bits and P3I3 digest collision 123.63 bits, both below 128); strict `< p` canonical digest encoding; mainnet activation parked.
- **Try to break this:** Bypassing the honest witness builder, can a malicious prover forge a `TransferAir` (v1), `BatchTransferAir` (v2), or `P3A3` recursive aggregate (v3) proof that (a) inflates supply via signed carry wraparound, dummy-input bypass, or `< p` aliasing, (b) breaks cross-binding between inner transcript, OOD constraints, FRI folds, and depth-15 positional Merkle openings, or (c) recovers witness bits across proofs through `HidingFriPcs`?

### Target 5 — MCQR / WOTS+ Hash-Based PQ Signatures & `SingleUseStore`

- **Pinned code:**
  - `rust/crates/mastercoin-wire/src/pq_hash.rs`: domain tags (`L55-L63`), `ZeroizingSeed` (`L75-L169`), base-16 checksum & tweakable `wots_chain` (`L181-L250`), `WotsPlusSecretKey::sign_once` latch + scrub (`L339-L413`), `HashMerkleKeypair` (`L560-L804`: `sign_next`/`sign_at_leaf` `L703-L793`, height-bound `derive_merkle_leaf_sk` `L795-L804`), `verify_hash_merkle_signature` (`L807-L832`), `McqrBinding` & network-separated `mcqr_claim_digest_with_network_tag` (`L951-L1064`, distinct `"mainnet"|"testnet"|"signet"|"regtest"` tags).
  - `rust/crates/mastercoin-wire/src/single_use.rs`: non-normalizing canonical parsers (`L32-L77`), fixed-byte `CanonicalOutpoint` & tagged `CanonicalDepositKey` (`L84-L195`), x-only `NoncePoint33` collapsing `R`/`-R` to `0x02 || x` (`L208-L252`), checksummed `WotsLeafPinSet` (`L260-L433`), and OS-locked append-only WAL `SingleUseStore` (`L439-L836`: issuer binding, prefix-hash anti-shrink/swap guard `L562-L570` & `L717-L761`, `claim_burn_once` / `claim_pin_digest` `L788-L836`).
  - Reference for L1 steward key rotation: `doc/mastercoin/authority-rotation.md` (`AUTHORITY_ROTATION_BLOCK`, inert on mainnet).
- **Assumptions:** SHA-256 / HMAC-SHA256 second-preimage and PRF security (zero ECC/lattice assumptions); callers persist `SingleUseStore` / `next_leaf` via OS `File::try_lock` + `sync_all()` before broadcasting.
- **Try to break this:** Can an attacker (a) alias two spellings of one txid/outpoint, ECDSA nonce `R`/`-R`, or WOTS+ leaf across heights or networks (`signet` vs `testnet`), (b) force WOTS+ leaf reuse across concurrent handles, crashes, or symlink/hard-link store aliases, or (c) forge an `MCQR` recovery claim or transplant a chain across trees/leaves?

---

## 4. Known Parked / In-Flight Items (Already Tracked — Critiques of Existing Code/Specs Still Welcome)

To save reviewers from re-reporting work already in flight, the items below are known open gates and pre-publication hardening PRs (all new mainnet consensus features remain parked at `NEVER_ACTIVATED_BLOCK`). **Adversarial critiques of the existing specs, primitives, and open hardening PRs below are still welcome:**

- **Active `#299` pre-publication hardening PRs (in review / awaiting 2-of-2 distinct-lineage QA):**
  - **#944 (Wave 3A — Redemption/Exit & Privacy):** Closes 9 Critical/High/Medium findings (`PreVerifiedProof` terminal drain, `ensure_ring_not_exited` across transfer/epoch/swap phases, L1-exit swap nullifier release, decoy-ring parity across claim/refund, Envelope v3 Janus subaddress linking oracle fix, sub-dust peg-out & SOCKS5 peg-in fix, mempool-shifted WAL leaf relocation, canonical batcher fill ordering).
  - **#947 (Wave 3B — Atomic Swaps):** Closes 5 fund-safety findings (confirmation-gated secret scrubbing, OS CSPRNG MuSig2 nonce hedging, exact `txout.value_sats` guard, 65-byte explicit `SIGHASH_ALL` witness recovery, `-txindex=0` spending-tx fallback).
  - **#956 (Wave 4A — 10x Cryptographer Hardening):** Closes AssetSurjection Frozen Heart (`v3`), constant-time `hash_to_curve_ct` & `Scalar::from_be_bytes_exact`, SHA-3/ML-KEM/PQSB/wire secret zeroization, PQSB `verify_segwit_spend` script/wrapper binding & `OP_PUSHDATA4` overflow guard, DLEQ/BIP-340/ECDSA helper guards, and hardened `check_ct_disasm.py` (`__udivti3` + SIMD FP div checks).
  - **#919 / #932 / #853:** Open advisories posted for `BTC ↔ Arbitrum USDT/USDC` preflight/HTLC bindings (`#919`), `SingleUseStore` `flock`/WAL rollback hardening (`#932`), and `P3A3`/`P3U3` recursive STARK decoupling breaks (`#853`).
- **#751** — Live Signet shielded tx milestone closure (Signet rehearsal is live for testing; mainnet shielded activation remains parked at `NEVER_ACTIVATED_BLOCK`).
- **#482** — Settlement R1 / SR-2 WOTS+ post-rollback leaf-pin enforcement across bundles (documented, enforcement gate open in `#932`).
- **#483** — Settlement R2 L1 deposit value binding to the L1 output.
- **#306** — Production daemon/consensus wiring for quorum-death exit beyond the design spec and prototype/test primitives (`FORCE-EXIT.md`, `force_exit.rs`, `exit_l1.rs`, `vault_tx.rs`, and open gate-spec PR `#913`).
- **#59** — BitVM2 watcher/challenger service & wrapped-BTC (`mBTC`) bridge (spec in `BITVM-BRIDGE.md` / `BITVM-WATCHER-DESIGN.md`, initial watcher crate in open PR `#925`).

---

## 5. Local Repro Commands (Verified on `ebc2925`)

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
