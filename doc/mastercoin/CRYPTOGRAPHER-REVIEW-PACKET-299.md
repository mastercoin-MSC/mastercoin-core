# Mastercoin Core — Independent Cryptographer Review Packet (#299)

**Pinned `origin/main` commit:** `7bc93bb2da8410dceded7f0387e8fc46119e0678` (2026-12-27)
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

---

## 2. Four Bounded Attack Targets (Pinned to `7bc93bb2da`)

### Target 1 — Plonky3 STARK Shielded Transfer Soundness

- **Pinned code:**
  - `rust/crates/mastercoin-stark/src/air.rs` (`L199-L485`): `TransferAir::eval` — step-counter & `when_last_row` trace-height pin (`L222-L246`), SAFE Poseidon2 headers (`L262-L271`), input/Merkle/output bindings (`L273-L390`), 16-bit limb range checks (`L399-L408`), mode shape & signed carry-ripple conservation `c in {-2..2}` (`L410-L484`).
  - `rust/crates/mastercoin-stark/src/params.rs` (`L6-L115`, `L177-L245`) & `config.rs` (`L25-L126`): domain constants (`MCL1-STARK-v1`, `v2`, `v3-INNER`, `v3-AGG`), `BabyBear` + `BinomialExtensionField<_, 5>`, `HidingFriPcs` + `MerkleTreeHidingMmcs` + SHA-256 `SerializingChallenger32`, v1 FRI (`log_blowup=4`, `34` queries, `16` PoW bits, `EXPECTED_PROOF_DEGREE_BITS=8`), v2/v3 batch FRI (`log_blowup=5`, `26` queries).
  - `rust/crates/mastercoin-stark/src/public_inputs.rs` (`L31-L97`), `verifier.rs` (`L17-L95`), `batch_verifier.rs` (`L30-L109`): 69-word public input layout, `< BABY_BEAR_P` anti-aliasing, fixint bincode bounds, `degree_bits` pin, panic barrier.
  - `rust/crates/mastercoin-stark/src/recursive_aggregator.rs` (`L198-L250`, `L316-L749`, `L874-L989`, `L1083-L1133`) & `inner_transcript.rs` (`L46-L248`): `P3A3` v2 recursive aggregator re-deriving `DuplexChallenger` transcript, OOD residuals, FRI fold chains, and depth-15 positional Merkle openings.
  - `rust/crates/mastercoin-ledger-core/src/state.rs` (`L542-L660`): single-state nullifier/commitment uniqueness, terminal-drain zero-change enforcement, and turnstile conservation.
  - `rust/crates/mastercoin-shielded/src/shielded_m2.rs` (`L1-L80`): legacy discrete-log shielded pool (Triptych/Bulletproofs/surjection — signet/prototype only; superseded for PQ privacy by `mastercoin-stark`).
- **Assumptions:** `Plonky3 =0.8.0` `HidingFriPcs` soundness/ZK in ROM (SHA-256 outer FRI, Poseidon2-24 inner/note hashes, ~154.5-bit extension field, conjectured >=128-bit PQ soundness); strict `< p` canonical digest encoding; mainnet activation parked.
- **Try to break this:** Bypassing the honest witness builder, can a malicious prover forge a `TransferAir` (v1), `BatchTransferAir` (v2), or `P3A3` recursive aggregate (v3) proof that (a) inflates supply via signed carry wraparound, dummy-input bypass, or `< p` aliasing, (b) breaks cross-binding between inner transcript, OOD constraints, FRI folds, and depth-15 positional Merkle openings, or (c) recovers witness bits across proofs through `HidingFriPcs`?

### Target 2 — MCQR / WOTS+ Hash-Based PQ Signatures & `SingleUseStore`

- **Pinned code:**
  - `rust/crates/mastercoin-wire/src/pq_hash.rs`: domain tags (`L55-L63`), `ZeroizingSeed` (`L75-L169`), base-16 checksum & tweakable `wots_chain` (`L181-L250`), `WotsPlusSecretKey::sign_once` latch + scrub (`L339-L413`), `HashMerkleKeypair` (`L560-L804`: `sign_next`/`sign_at_leaf` `L703-L793`, height-bound `derive_merkle_leaf_sk` `L795-L804`), `verify_hash_merkle_signature` (`L807-L832`), `McqrBinding` & network-separated `mcqr_claim_digest_with_network_tag` (`L951-L1064`, distinct `"mainnet"|"testnet"|"signet"|"regtest"` tags).
  - `rust/crates/mastercoin-wire/src/single_use.rs`: non-normalizing canonical parsers (`L32-L77`), fixed-byte `CanonicalOutpoint` & tagged `CanonicalDepositKey` (`L84-L195`), x-only `NoncePoint33` collapsing `R`/`-R` to `0x02 || x` (`L208-L252`), checksummed `WotsLeafPinSet` (`L260-L433`), and OS-locked append-only WAL `SingleUseStore` (`L439-L836`: issuer binding, prefix-hash anti-shrink/swap guard `L562-L570` & `L717-L761`, `claim_burn_once` / `claim_pin_digest` `L788-L836`).
  - Reference for L1 steward key rotation: `doc/mastercoin/authority-rotation.md` (`AUTHORITY_ROTATION_BLOCK`, inert on mainnet).
- **Assumptions:** SHA-256 / HMAC-SHA256 second-preimage and PRF security (zero ECC/lattice assumptions); callers persist `SingleUseStore` / `next_leaf` via OS `File::try_lock` + `sync_all()` before broadcasting.
- **Try to break this:** Can an attacker (a) alias two spellings of one txid/outpoint, ECDSA nonce `R`/`-R`, or WOTS+ leaf across heights or networks (`signet` vs `testnet`), (b) force WOTS+ leaf reuse across concurrent handles, crashes, or symlink/hard-link store aliases, or (c) forge an `MCQR` recovery claim or transplant a chain across trees/leaves?

### Target 3 — Constant-Time & Side-Channel Surface

- **Pinned code:**
  - `rust/crates/mastercoin-shielded/src/secp256k1.rs`: documented CT boundary & known variable-time exceptions (`L1-L49`), branchless `sub_u256_ct` / `ct_select_u256_limbs` / volatile `zeroize_*` (`L135-L180`), `Fe::ct_is_zero`/`Fe::mul` (`L250-L336`), `Scalar::add`/`sub`/`mul` (`L438-L509`), complete Jacobian `double_ct`/`add_ct`/`to_affine_ct` (`L724-L823`), `ct_select_*` + `mul_g_ct`/`scalar_mul_ct`/`pedersen_commit_asset` (`L975-L1054`).
  - `rust/crates/mastercoin-shielded/src/pq_kem.rs`: X25519 Montgomery ladder & `cswap` (`L103-L184`), division-free `cond_sub_q`/`cond_add_q`/`barrett_mod_q` (`L204-L232`), `ntt`/`inv_ntt`/`compress`/`decompress` (`L281-L405`), `mlkem768_decaps` (`L722-L804`), `hybrid_decaps` (`L886-L940`).
  - `rust/crates/mastercoin-shielded/src/timing.rs`: `ResponsePacer` slot equalization & overrun rounding (`L107-L235`), `ConcurrencyCap` (`L244-L320`).
  - `contrib/mastercoin/tools/check_ct_disasm.py` (`L45-L115`, `L240-L361`): `objdump -d -C` gate enforcing zero `div`/`idiv`/`udiv`/`sdiv`, zero conditional jumps in straight-line CT primitives, fixed-loop bounds on `scalar_mul_ct`/`mul_g_ct`, and non-elided zeroize routines.
- **Assumptions & honest gaps:** Pure-Rust `black_box` barriers, `check_ct_disasm.py` (ELF `objdump`), and Welch's t-test harness (`tests/timing_harness.rs`, `--ignored`) are empirical checks, not formal machine-code CT proofs; `surjection.rs` (`prove_asset_surjection`) and retired `prove_ring_spend` still index memory by secret position (documented at `secp256k1.rs:L39-L43`).
- **Try to break this:** Can LLVM on x86_64/aarch64 introduce a secret-dependent branch, hardware division (KyberSlash), or elided zeroize inside `secp256k1`, `pq_kem` (`compress`/`mlkem768_decaps`), or inlined callers that bypasses `check_ct_disasm.py`, or can a network attacker distinguish secret note-scan hits/misses via `ResponsePacer` overrun slot quantization?

### Target 4 — Trustless Atomic Swaps & Quorum-Death Exit (`#306` / `#913` / `#919`)

- **Pinned code (merged on `7bc93bb2da`):**
  - `rust/crates/mastercoin-swap/src/taproot_leg.rs` (`L65-L106`, `L124-L214`): single-key & dual-key BIP-68 CSV refund Tapscripts (`build_csv_refund_tapscript_dual`) and P2TR descriptor derivation.
  - `rust/crates/mastercoin-swap/src/secp340.rs` (`L948-L1330`) & `dleq.rs` (`L704-L1040`): BIP-340 adaptor `presign`/`preverify`/`complete`/`extract` and 128-round `Mastercoin:CrossCurveDLEQ:v2` (`secp256k1 ↔ Ed25519`, 192-bit adaptor secret, small-order rejection).
  - `rust/crates/mastercoin-swap/src/btc_evm_swap.rs` (`L69-L95`, `L142-L249`): BIP-327 2-of-2 MuSig2 Taproot key-path adaptor handshake (anti-RBF theft) and mainnet 26h post-BTC-CSV Arbitrum L1 delayed-inbox margin.
  - `rust/crates/mastercoin-swap/src/utxo_htlc_leg.rs` (`L231-L320`): P2SH HTLC (`OP_SIZE 0x20 OP_EQUALVERIFY` + CLTV refund).
  - `doc/mastercoin/design/FORCE-EXIT.md` (`L1-L250`, §§9–12), `rust/crates/mastercoin-shielded/src/force_exit.rs` (`L133-L148`, `L482-L599`, `L1263-L1360`, `L1808-L1855`), & `exit_l1.rs` (`L274-L440`, `L962-L1200`): segregated P2WSH vaults, decrementing CLTV ladder (`26,208` / step `1,008` / floor `2,016`), `BindingRegistry::rotate` vault-digest pinning, and `ExitLedger` per-note spent uniqueness.
  - **Active open PRs in this surface (not yet merged on `7bc93bb2da`):** PR **#913** (`doc/mastercoin/design/QUORUM-DEATH-EXIT-306-GATE-SPEC.md`, bounded `#306` mainnet-gate spec & vectors) and PR **#919** (`BTC ↔ EVM USDT/USDC` adapter/RPC hardening & mandatory `mastercoin-preflight` safety-receipt gate).
- **Assumptions:** 6-conf Bitcoin finality and Arbitrum `safe` tag + 26h margin (>24h L1 delayed-inbox force-inclusion delay); for `#306`, holder holds their own key + preimage and runs `wallet_verify_vault` before trusting a note; intra-epoch transfers carry a disclosed prior-holder collusion window until L1 rotation confirms (`FORCE-EXIT.md` §11.3).
- **Try to break this:** (a) In `mastercoin-swap`, can a counterparty exploit timelock ordering, MuSig2/adaptor parity or nonce handling, DLEQ scalar range mapping (`[1, 2^192)` vs `ED_L`/`SECP_N`), or mempool-reveal + CSV-refund races to steal or strand funds? (b) In `#306`, can a malicious 2-of-3 quorum (alone or colluding with a prior holder) sweep backing, forge a `BindingRegistry::rotate` transition, or double-exit across L1 and L2?

---

## 3. Known Open Gates (Out-of-Scope to Re-Report)

- **#751** — Live Signet shielded tx milestone closure (Signet rehearsal is live for testing; mainnet shielded activation remains parked at `NEVER_ACTIVATED_BLOCK`).
- **#482** — Settlement R1 / SR-2 WOTS+ post-rollback leaf-pin enforcement across bundles (documented, enforcement gate open).
- **#483** — Settlement R2 L1 deposit value binding to the L1 output.
- **#306** — Production daemon/consensus wiring for quorum-death exit beyond the design spec and prototype/test primitives (`FORCE-EXIT.md`, `force_exit.rs`, `exit_l1.rs`, and open gate-spec PR #913).

---

## 4. 2-Minute Local Repro Commands

```sh
# 1. Read-only live verification of #30 (Signet/Stagenet), #65 (Mainnet block 981,797 & Signet), and #751 (Signet rehearsal):
python3 contrib/mastercoin/tools/verify_milestones.py --live --json

# 2. Target 1 — Plonky3 STARK E2E, OOM/codec DoS, and ledger-core private-transfer attack suite:
cargo test --manifest-path rust/Cargo.toml -p mastercoin-stark --test ledger_plonky3_e2e --test stark_codec_oom_dos
cargo test --manifest-path rust/Cargo.toml -p mastercoin-ledger-core --test stark_private_attack_suite

# 3. Target 2 — Canonical replay keys, SingleUseStore WAL, and WOTS+ / HashMerkle leaf-reuse attacks:
cargo test --manifest-path rust/Cargo.toml -p mastercoin-wire --test single_use_and_wots_attack

# 4. Target 3 & Target 4 — Crypto KATs (secp256k1/X25519/ML-KEM-768), #306 exit/rotation, and atomic swaps:
cargo test --manifest-path rust/Cargo.toml -p mastercoin-shielded --test crypto_reference_kats --test rotation_binding --test vault_guaranteed_exit_e2e
cargo test --manifest-path rust/Cargo.toml -p mastercoin-swap --test no_gameable_leg_refund --test swap_crypto_legs_security_audit --test legacy_utxo_htlc_e2e

# Optional (Linux ELF with objdump) — Constant-time disassembly gate on compiled shielded release binary:
cargo build --manifest-path rust/Cargo.toml --release -p mastercoin-shielded --bin mastercoin-shielded-wallet
python3 contrib/mastercoin/tools/check_ct_disasm.py rust/target/release/mastercoin-shielded-wallet
```

*(Full STARK adversarial regression suite: `cargo test --manifest-path rust/Cargo.toml -p mastercoin-stark --test stark_plonky3_attack_suite`.)*

---

## 5. Responsible Disclosure & Rules of Engagement

- **Private / exploitable vulnerabilities:** Use **GitHub Private Vulnerability Reporting** on `mastercoin-MSC/mastercoin-core` or email **`antonyvo@mastercoin.org`** before public disclosure.
- **Design critiques & non-exploitable findings:** Open a public GitHub issue referencing `#299` and the pinned commit SHA.
- **Rules of engagement:** Regtest, testnet, and public Signet are yours to break. Do not probe Bitcoin mainnet with anyone's assets except your own. Verified findings are credited by name in the repository.
