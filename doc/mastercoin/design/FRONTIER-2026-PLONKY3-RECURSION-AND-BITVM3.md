# ADR: 2026 Frontier Architecture Evaluation & Upgrade Roadmap — `Plonky3-recursion`, BitVM3 / PQ-Hybrid Vaults, BIP-360 / BIP-361, and Zcash Hinoki / Bonsai (`#1055`)

**Status:** Architecture Decision Record (ADR) — Evaluation & Migration Roadmap (December 2026). No consensus code, no `Cargo.lock` changes, no mainnet activation.  
**Base Commit:** `mastercoin-MSC/mastercoin-core` `main` (`e3829792b1`).  
**Companion Specifications & Open PRs:**
- STARK stack: [`STARK-PRIVATE-TRANSFER-SPEC.md`](../STARK-PRIVATE-TRANSFER-SPEC.md), [`STARK-BATCHING-DESIGN.md`](../STARK-BATCHING-DESIGN.md), [`CRYPTOGRAPHER-REVIEW-PACKET-299.md`](../CRYPTOGRAPHER-REVIEW-PACKET-299.md); `#853` (`P3U3`), `#960` (Wave 5B, merged), `#975` (Wave 8A).
- BitVM & Peg vaults: [`BITVM-BRIDGE.md`](../BITVM-BRIDGE.md), [`BITVM-WATCHER-DESIGN.md`](../BITVM-WATCHER-DESIGN.md), [`PEG-DESIGN.md`](../PEG-DESIGN.md); `#925` (`mastercoin-bitvm-watcher`), `#978` (`PQ-HYBRID-BITVM-VAULT.md` + `pq_covenant_bench.py`, merged).
- Post-quantum L1 & layer identity: [`HASH-ONLY-CRYPTO-RESILIENCE.md`](../HASH-ONLY-CRYPTO-RESILIENCE.md), [`PQSB-SEGWIT-DESIGN.md`](../PQSB-SEGWIT-DESIGN.md), [`QSB-MAINNET-RUN.md`](../QSB-MAINNET-RUN.md), [`QSB-ADOPTION.md`](../QSB-ADOPTION.md); closed milestone `#65`, open milestone `#751`, `#943` & `#979` (unified `msc1...` Bech32m + MCQR, merged), tracking issue `#1055`.

---

## 0. Executive Summary & Decision Matrix

Mastercoin Core's post-quantum privacy, settlement, and wrapped-BTC peg architecture was designed under four non-negotiable engineering constraints (`AGENTS.md`): (1) **zero `v0.12.0.1` consensus regressions**, (2) **zero external `crates.io` dependencies outside the explicitly excepted `mastercoin-stark` boundary**, (3) **four-tier hash-only cryptographic resilience** (surviving ECC, RSA, and structured-lattice breaks; [`HASH-ONLY-CRYPTO-RESILIENCE.md`](../HASH-ONLY-CRYPTO-RESILIENCE.md) §1), and (4) **economic honesty** (*making dishonesty strictly costlier than honesty*, [`BITVM-BRIDGE.md`](../BITVM-BRIDGE.md)).

This ADR evaluates four major 2026 ecosystem developments against our shipped code and active PR stack using verified upstream source and protocol specifications:

| Frontier Technology | Mastercoin Baseline | Decision | Rationale (Code-Grounded Summary) |
| --- | --- | --- | --- |
| **`Plonky3/Plonky3-recursion`** (upstream `0.1.0`, `p3-* = "0.9.0-rc.2"`, Rust 2024) | Custom `P3A3` / `P3U3` recursive verifier over pinned `p3-* = "=0.8.0"` (`mastercoin-stark`, `#853`, `#960`, `#975`) | **DEFER** to post-audit `MCPT v4` (**REJECT** immediate swap) | Upstream is explicitly **unaudited**, has **0 release tags**, requires `edition = "2024"` + pre-release `0.9.0-rc.2` (deprecating `p3-poseidon2-air`), expands `Cargo.lock` registry deps **3.3×** (`62 → 204`), and has **zero SHA-256 outer FRI** and **no `BabyBearD5`** in `SuiteIdV1`. Keep `=0.8.0` + `P3B2` / `P3U3` (`192,644 B`, `48.5%` of Taproot cap) now; revisit `p3-recursion` (`TrustedPreparedAggregation` + `WHIR`) once `p3 1.0` + external audit land, preserving a SHA-256 outer L1 wrapper. |
| **BitVM3** (Garbled Circuits / Cut-and-Choose / BABE, ~$5–$10 disputes) | [`BITVM-BRIDGE.md`](../BITVM-BRIDGE.md) + [`BITVM-WATCHER-DESIGN.md`](../BITVM-WATCHER-DESIGN.md) + `#925` (`ClaimFormatAdapter`) + `#978` (`PQ-HYBRID-BITVM-VAULT.md`) | **ADOPT** dual-lane PQ-hybrid target & watcher adapter boundary; **DEFER** mainnet BitVM3 verifier until audited; **REJECT** pure-`P2TR`/`BN254` or RSA-garbled BitVM3 | BitVM3's ~$5–$10 standard-tx disproofs crush BitVM2's ~14.9M sat (~$9k–$16k) non-standard dispute wall, making `S > M > K` hold broadly. However, zero BitVM3 bridges hold mainnet BTC today, raw BitVM3 hits a 40.5 GiB–TB storage wall (and RSA garbling has published cryptanalysis, ePrint 2025/1291), and `BABE` (~22.2 MiB) relies on quantum-fragile `BN254` + `P2TR`. `#925`'s bridge-agnostic watcher + `#978`'s Dual-Lane `P2WSH`/`P2MR` (`BABE` Fast Lane + Garbled-STARK PQ Backstop) captures ~$5–$10 disputes without sacrificing Tier-1/2/3 quantum safety. |
| **Bitcoin BIP-360 (`P2MR`, `bc1z...`) & BIP-361 (PQ Migration / Legacy Sunset)** | Live `#65` `PQSB-SegWit` (`block 981,797`), Config A QSB (`qs1...`), `MCQR` v1 (`Type 200`), Plonky3 STARKs (`#751`) + `msc1...` (`#943`, `#979`) | **ADOPT** BIP-360 `P2MR` as Day-1 L1 upgrade target & advocate `P2MR + OP_TEMPLATEHASH` + `12,000 WU` TRUC child cap; **KEEP** Mastercoin's live zero-fork stack as the 5–7 year bridge | BIP-360 is a Draft soft fork mitigating **long-exposure attacks only** (no PQ signatures yet), and BIP-361 schedules a 5-year post-activation sunset requiring an unassigned PQ-signature BIP (~5–7+ years away). Mastercoin ships **live, zero-soft-fork PQ spends (`#65`)**, **hash-only L1 recovery (`MCQR`)**, and **everyday layer-level PQ STARK transfers (`#751`) today**, and maps cleanly onto `bc1z...` P2MR vaults and carriers if/when BIP-360 activates. |
| **Zcash Hinoki (`BitZ + BEEP`), `ZIP 274` Bonsai, & `pqzcash` Ecosystem (`#1055`)** | Stateful `WOTS+-SHA256` (`MCQR` v1), `Plonky3 =0.8.0` batched STARKs, shipped `ML-KEM-768 + X25519` note encryption (`mastercoin-shielded`), SHA-pinned CI (`#966`) | **ADOPT** SHA-256 Bonsai-profile stateless hypertree-pruned signatures (`MCQR v2`), `Hqk` hardware-wallet split-proving, proof-agnostic in-place pool upgrades, and `zizmor` / `cargo-vet` + verifier-fingerprint export; **DEFER** `BitZ+BEEP` / `Tanuki` to `MCPT v4`; **REJECT** swapping out Plonky3 today or adopting lattice (`Kishu`/`Akita`) / `FROST` recovery | Hinoki (`~68 KiB`, `306 ms` M3 Pro / `529 ms` iPhone 16e) has **no batching/recursion**, carries legacy Pallas curve overhead, lacks a completed ZK masking security proof, and still leaves PQ note encryption open (where Mastercoin's Envelope v3 is already shipped). Conversely, `ZIP 274`'s stateless hypertree-pruned SPHINCS+ (`<10s` Ledger signing, zero state), `Hqk` hardware-wallet split-proving, in-place pool upgrades (avoiding NU8's `0.06%` opt-in trap), and `zizmor` / Lean-fixture verifier fingerprints are high-leverage wins for Mastercoin (`#1055`). |

---

## 1. Pillar 1 — `Plonky3/Plonky3-recursion` vs. Mastercoin's Custom `P3A3` / `P3U3` Recursive Verifier

### 1.1 Ground-Truth Audit of Both Codebases

#### Mastercoin Core (`rust/crates/mastercoin-stark`, `main` + `#853`, `#960`, `#975`)

- **Pinned Dependency Surface (`rust/crates/mastercoin-stark/Cargo.toml`):** Exactly 14 Plonky3 crates pinned with `=` to `0.8.0` (`p3-air`, `p3-baby-bear`, `p3-challenger`, `p3-commit`, `p3-dft`, `p3-field`, `p3-fri`, `p3-matrix`, `p3-merkle-tree`, `p3-poseidon2`, `p3-poseidon2-air`, `p3-sha256`, `p3-symmetric`, `p3-uni-stark`) plus `rand = "=0.10.1"`, `serde = "=1.0.219"`, and `bincode = "=1.3.3"`. Across the entire 22-crate Rust workspace (`edition = "2021"`), `rust/Cargo.lock` contains **84 total packages (`62` crates.io registry packages)**, strictly isolated to the `mastercoin-stark` boundary (`contrib/mastercoin/tools/audit_codebase_cohesion.py` enforces zero leakage into the other workspace crates).
- **Frozen Algebraic & Hash Parameters (`params.rs`, `config.rs`, `inner_config.rs`):**
  - Base field: `BabyBear` ($p = 2^{31} - 2^{27} + 1$).
  - Extension field: `BinomialExtensionField<BabyBear, 5>` (`EXTENSION_DEGREE = 5`, ~154.5-bit field, ~140.5-bit algebraic soundness).
  - In-circuit hash: `Poseidon2BabyBear<24>` (width `24`, rate `16`, capacity `8`, S-box $x^7$, `8` external + `21` internal rounds, SAFE sponge headers with domain-separated `PROTO_*` constants).
  - Mandatory ZK PCS: `HidingFriPcs` + `MerkleTreeHidingMmcs` (`HIDING_REQUIRED = true`, `NUM_RANDOM_CODEWORDS = 5`, `ZK_DEGREE_BITS_OFFSET = 1`, OS `SysRng` CSPRNG on prover). Plain `TwoAdicFriPcs` is never wired.
  - **Inner `P3I3` (`inner_config.rs`):** `Poseidon2BabyBear<24>` FRI (`PaddingFreeSponge<24, 16, 8>` + `TruncatedPermutation<2, 8, 24>` + `DuplexChallenger<24, 16>`), `EXPECTED_INNER_PROOF_DEGREE_BITS = 10`, `BATCH_FRI_LOG_BLOWUP = 5`, `BATCH_FRI_NUM_QUERIES = 26`, `BATCH_FRI_QUERY_POW_BITS = 16`, `BATCH_FRI_MAX_LOG_ARITY = 3`.
  - **Outer L1 Proof (`config.rs`):** **SHA-256 outer FRI** (`SerializingHasher<Sha256>` + `CompressionFunctionFromHasher<Sha256, 2, 32>` + `SerializingChallenger32<Val, HashChallenger<u8, Sha256, 32>>`), guaranteeing that Bitcoin L1 full-node verification rests on SHA-256 rather than an algebraic hash alone.
- **Custom Recursive Verifier Implementation:**
  - `main` (`P3A3` v2, `5,936` LOC across 10 files: `inner_config.rs` 77, `inner_codec.rs` 663, `inner_stark.rs` 263, `inner_transcript.rs` 248, `ext5_air.rs` 126, `poseidon2_merkle_air.rs` 512, `recursive_sponge_air.rs` 801, `recursive_ood_air.rs` 696, `recursive_fri_air.rs` 1,417, `recursive_aggregator.rs` 1,133): deterministically re-derives every inner `P3I3` transcript, OOD residual (448 constraints), FRI fold chain (`[3, 3, 3, 1]` arities), and positional depth-15 `InnerValMmcs` Merkle opening, then proves them across four separate outer SHA-256-FRI STARKs (`sponge_proof`, `ood_proof`, `fri_proof`, `merkle_proof`). At `N = 2`, 4-proof `P3A3` totals **`451,102 B`** — **113.6%** of Bitcoin's `397,235 B` (`400,000 WU`) Taproot standardness ceiling.
  - **PR `#853` (`P3U3` `UnifiedRecursiveAir`, `+2,257` LOC in `unified_recursive_air.rs` + `626` LOC tests):** Collapses all four outer verifier AIRs into **one** periodic-gated `UNIFIED_AIR_WIDTH = 156`, `height = 4,096`, `log_q = 2` (`8` hiding quotient chunks) outer SHA-256-FRI STARK (`MCL1-STARK-v3-AGG-UNIFIED`). Measured (`--release --locked`, `N = 2` real `P3I3` proofs): **`104,058 B`** single outer proof; **`192,644 B`** total `P3U3` bundle (**48.5%** of `397,235 B` Taproot cap), **`6.58 s`** prove / **`104.70 ms`** verify.
  - **Wave 5B (PR `#960`) & Wave 8A (PR `#975`) Hardening:**
    - `#960` wires non-zero `batch_proof_of_work_bits = 16` on the v2 batch and inner `P3I3` configs (`BATCH_FRI_BATCH_POW_BITS`). `#1036` restored plain v1 `FRI_BATCH_POW_BITS = 0` so pre-`#960` v1 proofs still verify; `FRI_BATCH_POW_BITS = 16` does not apply to v1. The batch path keeps 16 bits, fixing the pre-Wave-5B `124.85`-bit classical conjectured batching RLC shortfall at `N = 100` and lifting it `> 140` bits. `#960` also fixes `final_poly` evaluation domain derivation in `extract_real_inner_fri_fold_chains` (`log_final_height`), caps `MAX_BATCH_ROOTS` in `check_statement_batch`, and documents exact `p3-security-0.8.0` bounds: classical conjectured query soundness `146` bits (`26 * 5 + 16`), proven Johnson-bound (LDR) ~81–84 bits, Grover-adjusted PQ query bound ~72–75 bits conjectured / ~40–42 bits proven, and `123.63`-bit inner 8-limb BabyBear digest collision bound.
    - `#975` executes **51 surgical live AIR trace mutations** across `BatchTransferAir` (28), `Poseidon2MerkleAir` (8), `DuplexSpongeAir` (6 + 2 padding checks), and `RecursiveOodAir` (9) with **0 under-constrained cells found**, pins `ood.constraints.len() == 448` and `last_checked_idx + 1 == sponge.steps.len()`, and documents the prototype security boundary on `verify_inner_cross_binding`.

#### Upstream `Plonky3/Plonky3-recursion` (Inspected Directly from `main` @ `3a69ba61`)

- **Maturity & Audit Status:** Created August 2025, workspace version `0.1.0`, **0 release tags**, 29 GitHub stars, dual-licensed `MIT OR Apache-2.0`. Its own `README.md` carries an explicit warning:
  > **"⚠️ This codebase is under active development and hasn't been audited yet. As such, we do not recommend its use in any production software."**
  Recent commits (`537fc01d`, `58fc58db`, `b98b737a`, October 2026) actively patched critical circuit-soundness bugs (binding arity-2 Merkle direction bits and digests, pinning empty sponge chain start lanes to zero, rejecting unequal-halves Poseidon1 Merkle rows) — confirming active pre-audit churn.
- **Architecture & Capabilities:** Provides a genuine **fixed-circuit recursive verifier** (`p3-circuit`, `p3-circuit-prover`, `p3-recursion`) for both `p3-uni-stark` and `p3-batch-stark` proofs with a unified API (`PreparedLayer`, `TrustedPreparedLayer`, `TrustedPreparedAggregation`, `build_and_prove_aggregation_layer`), modular non-primitive ops (`Poseidon1`, `Poseidon2`), binary/quaternary FRI, ZK modes (`RandomCodewordFri` via `HidingFriPcs`, `SaltedFri`), and **WHIR** (`p3-whir`, `WhirUniPcs`) as well as binary-field multi-STARK verifiers.
- **Dependency & Toolchain Footprint (`Cargo.toml`, `Cargo.lock`):**
  - Requires Rust **`edition = "2024"`** (Mastercoin workspace is `edition = "2021"`).
  - Pins **31 pre-release `p3-* = "0.9.0-rc.2"` crates** (whereas `mastercoin-stark/src/params.rs:192-194` locks `=0.8.0` because `0.9.0-rc` deprecates `p3-poseidon2-air`).
  - Pulls in **7 recursion workspace crates** plus `blake3`, `hashbrown`, `itertools`, `postcard`, `rayon`, `serde`, `smallvec`, `spin`, `strum`, `thiserror`, `tracing`, `unroll`, etc. — **`211` total packages (`204` crates.io registry packages)** in `Cargo.lock` vs. Mastercoin's **`62` registry packages** (**3.3×** external dependency bloat).
- **Hard Cryptographic Mismatches Against Mastercoin's Frozen Spec (`recursion/src/builtin_config/registry.rs`):**
  - **Zero SHA-256 support:** Searching the entire `Plonky3-recursion` repository for `sha256` returns **0 matches**. All 21 built-in `SuiteIdV1` suites use `HashFamilyV1::{Poseidon1, Poseidon2}` only.
  - **No `BabyBearD5` built-in suite:** All built-in `BabyBear` suites (`0x0101`, `0x0102`, `0x0201`, `0x0301`, `0x0302`, `0x0501`) hardcode **extension degree 4** (`BinomialExtensionField<BabyBear, 4>`, ~124-bit field). Quintic (`D5`, `QuinticTrinomialExtensionField`) is only wired for **`KoalaBear`** (`0x0107`, `0x0108`, `0x0204`), not `BabyBear`.
  - **Poseidon2 width mismatch:** Built-in binary FRI / WHIR suites use `Poseidon2BabyBear<16>` (`width = 16, rate = 8`), and quaternary uses `<32>` (`width = 32, rate = 24`), whereas Mastercoin's frozen note/nullifier/Merkle hash is `Poseidon2BabyBear<24>` (`width = 24, rate = 16`).

### 1.2 Side-by-Side Comparison Table

| Dimension | Mastercoin `MCPT v2` (`P3B2`, Phase 2A) | Mastercoin `P3A3` v2 (`main`) | Mastercoin `P3U3` (PR `#853`) | Upstream `Plonky3/Plonky3-recursion` (`0.1.0`) |
| --- | --- | --- | --- | --- |
| **Plonky3 Version** | `=0.8.0` (14 crates, pinned) | `=0.8.0` (14 crates, pinned) | `=0.8.0` (14 crates, pinned) | `0.9.0-rc.2` (31 pre-release crates; deprecates `p3-poseidon2-air`) |
| **Rust Edition / Offline `Cargo.lock`** | `2021` / `62` registry pkgs | `2021` / `62` registry pkgs | `2021` / `62` registry pkgs | `2024` / **`204` registry pkgs (3.3×)** |
| **Multi-User Zero-Trust Aggregation** | No (self-batch only; keys stay on sender device) | Prototype (carries `P3I3` inners + 4 outer proofs) | Prototype (carries claims + 1 outer proof; full tree fold pending) | **Yes** — native arbitrary-depth 2-to-1 `TrustedPreparedAggregation` (`O(1)` wire proof) |
| **Proof / Wire Size vs. `397,235 B` Taproot Cap** | `75,114 B` (`N=1`, `19.1%`) → `132,190 B` wire (`N=100`, `33.4%`) | `451,102 B` (`N=2`, **`113.6%` — OVER CAP**) | `104,058 B` outer / **`192,644 B` bundle (`N=2`, `48.5%`)** | Constant outer proof (FRI or compact **WHIR**); exact bytes depend on `SuiteIdV1` & `TablePacking` (no SHA-256 outer suite) |
| **Base Field & Extension Degree** | `BabyBear^5` (~154.5-bit) | `BabyBear^5` (~154.5-bit) | `BabyBear^5` (~154.5-bit) | `BabyBear^4` (~124-bit) or `KoalaBear^5` (~155-bit); no `BabyBear^5` suite |
| **Outer L1 Hash Assumption** | **SHA-256** (`HidingFriPcs`) | **SHA-256** (`HidingFriPcs`) | **SHA-256** (`HidingFriPcs`) | **Poseidon1 / Poseidon2 only** (0 SHA-256 configs) |
| **Soundness Bounds (Post-`#960`)** | `146`-bit classical conjectured query (`>140`-bit batch RLC at `N=100`); ~81–84-bit LDR; ~72–75-bit PQ conj. | Same + `123.63`-bit inner 8-limb BabyBear digest collision bound | Same as `P3A3` (`width=156`, `H=4096`, `log_q=2`) | Configurable FRI/WHIR; `BabyBearD4` caps extension-field soundness below `BabyBearD5`; active circuit-soundness churn |
| **Custom Verifier Audit Surface** | `0` recursive AIR LOC (`BatchTransferAir` only) | `5,936` LOC custom recursive Rust (`main`) | `~8,193` LOC (`main` + `unified_recursive_air.rs`); 51 Wave 8A mutations (`#975`) | `0` custom verifier AIR LOC in Mastercoin, **but** shifts trust to **unaudited** upstream `p3-circuit` + `p3-recursion` |
| **Mainnet Readiness (`#299`)** | Parked (`NEVER_ACTIVATED_BLOCK`); closest to audit | Superseded by `P3U3` for L1 cap | Signet rehearsal ready; needs external audit | **Explicitly NOT production-ready** per upstream `README.md` |

### 1.3 Architectural Decision & Migration Milestones (Pillar 1)

- **ADOPT (Now — v2 / Signet / External Audit `#299`):**
  1. Keep `p3-* = "=0.8.0"` pinned for `MCPT v1` (`#767`), `MCPT v2` (`P3B2` self-batching, immediate `3.1×` single-tx and `180×` self-batch reduction), and `P3U3` (`#853` + `#960` + `#975`) for Signet zero-trust multi-user rehearsal.
  2. Do **not** ship `P3A3` to L1 (`451,102 B > 397,235 B` cap); complete `#960` and `#975` merges and finish `P3U3` statement-only outer verification (eliminating raw inner proof bytes from the wire bundle so `N = 100..256` stays ~`106–127 KB` per [`STARK-BATCHING-DESIGN.md`](../STARK-BATCHING-DESIGN.md) §2.4) before requesting external audit of Phase 2B.
- **DEFER (2027+ — `MCPT v4` Candidate Track):**
  Re-evaluate `Plonky3/Plonky3-recursion` as the engine for a future **`MCPT v4`** recursive aggregation backend **only when all four objective exit gates pass**:
  - **Gate R1 (Upstream Stability):** Stable non-RC `p3-* >= 0.9` / `1.0` and tagged `p3-recursion >= 0.2` published on crates.io without deprecating Mastercoin's prover primitives.
  - **Gate R2 (Independent External Audit):** Published third-party cryptographic audit of `p3-circuit`, `p3-circuit-prover`, and `p3-recursion` covering Merkle direction-bit binding, sponge-lane zeroing, and `TrustedPreparedAggregation` statement binding.
  - **Gate R3 (Hash Conservatism & Field Parity):** Either `KoalaBearD5` / `BabyBearD5` (`>= 154`-bit extension field) is used for inner recursion **wrapped inside a final SHA-256 `HidingFriPcs` outer L1 proof** (preserving Mastercoin's zero-algebraic-hash L1 verification boundary), or an explicit cryptographer review approves algebraic-hash outer commitments.
  - **Gate R4 (Offline / Guix Build Hygiene):** Full transitive dependency graph stays confined behind `mastercoin-stark` with reproducible vendored `--locked` offline builds verified by `audit_codebase_cohesion.py`.
- **REJECT:** Migrating `mastercoin-stark` to unaudited `Plonky3-recursion 0.1.0` / `0.9.0-rc.2` today, downgrading `BabyBear^5 → BabyBear^4`, or surrendering SHA-256 outer FRI at L1.

---

## 2. Pillar 2 — BitVM3 (Garbled Circuits & BABE) vs. Mastercoin's BitVM2/3 Specs, Watcher (`#925`), & PQ Hybrid Vault (`#978`)

### 2.1 Ground-Truth Economics & Threat Comparison

Mastercoin's peg bond architecture ([`BITVM-BRIDGE.md`](../BITVM-BRIDGE.md), [`PEG-DESIGN.md`](../PEG-DESIGN.md)) depends on wrapped BTC (`mBTC`) whose dispute economics satisfy **$S > M > K$** (*operator stake > challenger dispute cost > operator defense cost*).

1. **BitVM2 (Chunked Groth16 in Tapscript — Citrea Clementine Mainnet):**
   - Only BitVM bridge live on mainnet as of December 2026 (~210 BTC cumulative volume, GPL-3.0, 10 BTC fixed tranches, 36h challenge window, 2 operators, **3-of-5 security council unilateral spend path**).
   - Measured mainnet dispute (3 June 2025): 42 blocks, **~14.9M sats** (~US\$9k–\$16k depending on BTC/USD; paper reported ~US\$14k) across ~3 **non-standard** transactions requiring direct miner relay deals.
   - Economic consequence: High $M$ forces large operator bonds $S$, restricts effective challengers to well-funded institutions, and introduces a direct miner-censorship surface.
2. **Vanilla BitVM3 (Boolean-Garbled Groth16 + Cut-and-Choose + Adaptor Signatures, May 2026):**
   - Replaces megabytes of on-chain Script chunks with a ~93–200 B standard-tx `Disprove` witness (**~US\$5–\$10.91**, ~1,000× cheaper than BitVM2; BOB reports ~$10.91).
   - **Two hard flaws:** (a) **40.5 GiB per honest instance** (scaling to **terabytes** under cut-and-choose across operator instances) breaks lightweight watchtowers, and (b) its original RSA-based label-propagation scheme suffered published cryptanalysis (Eagen / Fairgate, IACR ePrint 2025/1291). Zero BitVM3 bridges carry mainnet BTC as of December 2026 (Clementine V2 announced 10 Dec 2026 in audit/regtest, GPL-3.0; GOAT Network V3 on testnet since 29 Jan 2026, MIT).
3. **BABE / Argo MAC (Jan 2026) & Mastercoin's Dual-Lane PQ Hybrid Vault (PR `#978`):**
   - **BABE** shrinks BitVM3's off-chain footprint ~1,900× to **~22.2 MiB** (~175 ms setup) while keeping ~US\$5–\$9 standard-tx disputes — solving classical storage and cost — **but** relies on `BN254` pairings (`Groth16`) and `P2TR` vaults, which fail at **Tier 1** (`P2TR` exposed `secp256k1` key at rest) and **Tier 2** (Shor breaks `BN254` pairings).
   - **PR `#978` (`doc/mastercoin/design/PQ-HYBRID-BITVM-VAULT.md`)** resolves both walls by combining:
     - **Strict `P2WSH` (today) / `P2MR` (post-BIP-360) at-rest quantum hygiene** (zero `P2TR` outputs) + `WOTS+-SHA256` (`mastercoin-wire::pq_hash`) `Assert` commitments.
     - **Lane A (`BABE` Fast Lane):** ~22–25 MiB off-chain artifact, ~200 vB (~$5–$10) `OP_SHA256 <H_A>` standard disproof, **anti-grief isolated** (never pays vault principal to a challenger; co-gated by refundable bond or `1-of-K` watcher `WOTS+-SHA256` attestation; cleanly removable if `H_cutoff` fires).
     - **Lane B (Hash-Only Garbled-STARK / WHIR PQ Backstop):** ~1.5–2.8 GB archival artifact over `SHA-256`/`BLAKE3` gates, ~200 vB (~$5–$10) 100% permissionless `OP_SHA256 <H_B>` disproof — **Tier-3 post-algebraic safe**.
4. **Mastercoin's Implemented Watcher Core (PR `#925`, `mastercoin-bitvm-watcher`):**
   - Zero-dependency (`std`-only, `#![forbid(unsafe_code)]`) implementation of [`BITVM-WATCHER-DESIGN.md`](../BITVM-WATCHER-DESIGN.md) §§1–8: append-only SHA-256 claim ledger + 49-byte `MCBW` v1 daily L1 anchor + 6h dead-man monitor + graceful exit (`ledger.rs`), content-addressed dual-store bundle store (`bundle.rs`), deadline-ordered 21h-within-36h scheduler + `>=3` parallel relay paths (`budget.rs`), 1.0 BTC float / 0.20 BTC dispute ceiling + 3-class key separation (`capital.rs`), and `MbtcPropertyProfile::verify()` enforcing `freezing_enabled == false` and 1:1 solvency (`mbtc_bridge.rs`).
   - Crucially isolates BitVM2 logic behind the **`ClaimFormatAdapter` trait** (`claim_format.rs`) so the watcher core survives a BitVM3/BABE/PQ-Hybrid retarget unchanged.
   - **Concrete Code Gap Identified by This Evaluation:** In PR `#925`, `bundle.rs` enforces a **`16 MiB` hard OOM cap** on assert bundles — right-sized for BitVM2 chunk bundles, **just under BABE Lane A's ~22–25 MiB artifact, and 175× below Lane B's ~1.5–2.8 GB Garbled-STARK table**. Migrating to BitVM3 / `#978` requires extending `bundle.rs` to a **tiered content-addressed store** (small in-memory hot tier `<= 32 MiB` for Lane A / BitVM2 chunks + disk-streamed SHA-256-chunked archival tier `<= 4 GiB` for Lane B).

### 2.2 Side-by-Side Comparison Table

| Dimension | BitVM2 (Clementine Mainnet) | Vanilla BitVM3 (May 2026 Paper) | Pure `BABE` (Jan 2026) | Mastercoin `#925` Watcher + `#978` Dual-Lane PQ Hybrid |
| --- | --- | --- | --- | --- |
| **On-Chain Dispute Cost ($M$)** | **~14.9M sats (~US\$9k–\$16k)**, ~42 blocks, ~3 txs | **~US\$5–\$10.91**, ~93–200 B single tx | **~US\$5–\$9**, ~200 vB single tx | **~US\$5–\$10**, ~200 vB `OP_SHA256` preimage (both lanes) |
| **Mempool Relay Policy** | **Non-standard** (requires `>=3` direct miner relays) | Standard tx | Standard tx | **Standard tx** (BitVM2 adapter keeps `>=3` miner relays in `#925`) |
| **Off-Chain Artifact Size** | ~few MB (Groth16 chunks + graph) | **~40.5 GiB – terabytes** (cut-and-choose) | **~22.2 MiB** (~175 ms setup) | **Tiered:** Lane A **~22–25 MiB** (light watchers) + Lane B **~1.5–2.8 GB** (archival core watchers) |
| **Cryptographic Soundness** | `BN254` Groth16 + `P2TR` | `BN254` + RSA garbling (**cryptanalyzed**, ePrint 2025/1291) | `BN254` pairing WE + `P2TR` | **Lane A:** `BABE` (anti-grief isolated) + **Lane B:** Hash-only Garbled-STARK/WHIR (**Tier-3 safe**) |
| **Vault At-Rest Quantum Hygiene** | **FAILS Tier 1** (`P2TR` raw pubkey at rest) | **FAILS Tier 1** (`P2TR`) | **FAILS Tier 1 & 2** (`P2TR` + `BN254`) | **PASSES Tier 1** (`P2WSH` today, `P2MR` ready); **PASSES Tier 2/3** with keyless `OP_TEMPLATEHASH` |
| **Covenant / Setup Committee** | $N$-of-$N$ `MuSig2` (`N=10`) + 3-of-5 security council | $N$-of-$N$ pre-signed `P2TR` | $N$-of-$N$ pre-signed `P2TR` | Pluggable `CovenantBackend`: `PresignedP2wshCommittee` today → `NativeKeylessTemplate` (`P2MR + BIP-446`, **`501 WU` / `126 vB`**, **`N = 0`**) |
| **Production Status (Dec 2026)** | **Mainnet** (~210 BTC, GPL-3.0) | Testnet / audit only (0 mainnet BTC) | Research / prototype | Watcher `#925` ready for BitVM2 today; `#978` Dual-Lane spec + `pq_covenant_bench.py` ready for Signet R&D |

### 2.3 Architectural Decision & Migration Milestones (Pillar 2)

- **ADOPT (Now):**
  1. Ship `#925` (`mastercoin-bitvm-watcher`) as Mastercoin's bridge-agnostic watcher service targeting Clementine BitVM2 first (with explicit 3-of-5 security-council trust disclosure on every `SignedStatusReport`), preserving Mastercoin's *"watcher first, never hand-roll a v2 verifier"* discipline ([`BITVM-BRIDGE.md`](../BITVM-BRIDGE.md)).
  2. Adopt `#978`'s **Dual-Lane `P2WSH`/`P2MR` PQ-Hybrid Vault** and its two trait boundaries (`DisputeVerifier` + `CovenantBackend`) as the normative post-v2 target for wrapped-BTC peg vaults.
  3. Extend `bundle.rs` in a follow-up watcher PR (Milestone B2 below) from a single `16 MiB` flat cap to a **two-tier SHA-256-verified store** (`<= 32 MiB` memory-pinned hot tier + `<= 4 GiB` chunk-streamed disk archival tier) so the watcher core accommodates both `BABE` Lane A and Garbled-STARK Lane B without OOM risk.
- **DEFER:** Production BitVM3 mainnet collateral onboarding until an audited, licence-compatible (MIT preferred, e.g., GOAT V3 lineage or audited dual-lane vault) BitVM3-generation bridge carries real mainnet BTC and completes Signet dual-lane `Disprove` drills (Milestone V2 of `#978`).
- **REJECT:** Adopting pure-`P2TR` / pure-`BN254` BitVM3 or `BABE` vaults without `P2WSH`/`P2MR` at-rest hygiene and Lane B hash-only backstop; adopting RSA-garbled BitVM3 (ePrint 2025/1291); or hand-rolling a custom BitVM2/BitVM3 verifier for v2.

---

## 3. Pillar 3 — Bitcoin BIP-360 (`P2MR`) / BIP-361 vs. Mastercoin's Live Zero-Soft-Fork PQ Stack

### 3.1 Factual Scope of BIP-360 & BIP-361 (Verified Against `bitcoin/bips`)

- **BIP-360 (`Pay-to-Merkle-Root / P2MR`, Draft v0.13.0, assigned 18 Dec 2024):**
  - Soft fork defining SegWit version 2 (`OP_2 OP_PUSHBYTES_32 <32B script-tree Merkle root>`, Bech32m mainnet prefix `bc1z...`, control block `1 + 32*m` bytes with `c[0] & 0x01 == 1`).
  - Removes the `P2TR` internal `secp256k1` key and key-path spend, making Tapscript trees resistant to **long-exposure (at-rest) quantum attacks**.
  - **Explicitly NOT a complete PQ spend solution:** BIP-360's own Abstract states that P2MR **does not protect against short-exposure (in-mempool) attacks** because spending a script leaf still reveals and verifies classical ECC public keys until a *separate future soft fork* adds PQ signature opcodes (e.g., `BIP-363` `SHRINCS` / `SLH-DSA`).
- **BIP-361 (`Post Quantum Migration and Legacy Signature Sunset`, Draft Informational, assigned 11 Feb 2026):**
  - Explicitly `Requires: TBD Post Quantum Signature BIP` (not yet activated or finalized).
  - Schedules **Phase A** (`160,000` blocks ≈ **3 years** after BIP-361 activation: disallows sends to quantum-vulnerable addresses) followed by **Phase B** (**+2 years** after Phase A: encumbers remaining legacy ECDSA/Schnorr spends behind a PQ rescue protocol) — a **5-year post-activation runway**, meaning **5–7+ years** from today including Bitcoin consensus review and activation. Notes that as of 1 March 2026, **>34% of all BTC** has an exposed public key on-chain.

### 3.2 How Mastercoin Bridges the 5–7 Year Gap Today — Zero Bitcoin Soft Fork Required

Mastercoin does not wait 5–7 years for Bitcoin L1 soft forks to deliver practical post-quantum protection. Four complementary, already-shipped or active-rehearsal layers cover distinct operational needs right now:

| Capability / Layer | Mechanism | Bitcoin Soft Fork Needed? | At-Rest Security | In-Flight (Mempool) Security | On-Chain Footprint & Status (Dec 2026) |
| --- | --- | --- | --- | --- | --- |
| **L1 Operational PQ BTC Spend (`#65`, `CLOSED`)** | `PQSB-SegWit` (`bits80`–`bits96`, `P2SH-P2WSH` Distance Puzzle, [`PQSB-SEGWIT-DESIGN.md`](../PQSB-SEGWIT-DESIGN.md)) | **None** (stock Bitcoin mainnet) | **`153.29`-bit** classical (`105` `HASH160` commitments) | **`80–96`-bit** classical (~40–48-bit Grover query bound; one-time lock) | **LIVE MAINNET:** block **`981,797`** (`4164f23f...`, `4,708 WU` / `~1,177 vB`, `2,526 B` witness script, standard relay) + Signet `336,864` |
| **L1 Cold-Treasury PQ Vault (`qs1...`)** | Config A QSB (`src/omnicore/qsb/`, `n=150`, HORS-style bare script, [`QSB-MAINNET-RUN.md`](../QSB-MAINNET-RUN.md)) | **None** (stock Bitcoin consensus; miner relay e.g. Slipstream) | Deep HORS preimage margin | Deep HORS in-flight margin (no 80-bit trade-off) | Mainnet precedent block `964,199` (Aug 2026); Mastercoin Signet funding block `335,509` (`~9.9 k vB` fund / `~1.4–3.5 k vB` spend) |
| **L1 Asset Ownership Emergency Recovery** | `MCQR` v1 (`Type 200 AnyData` 38 B payload, `HashMerkle` `WOTS+-SHA256`, [`HASH-ONLY-CRYPTO-RESILIENCE.md`](../HASH-ONLY-CRYPTO-RESILIENCE.md) §3.3) | **None** (live Omni Class C `OP_RETURN`) | **Tier-3 Hash-Only** (`SHA-256` 32 B root) | **Tier-3 Hash-Only** (`omni_verifypqclaim` at `H_cutoff`) | **SHIPPED on `main`:** `mastercoin-tx`, `mastercoin-issuer`, `MSCSNAP4` indexer snapshots, `omni_getpqrecovery` / `omni_verifypqclaim` |
| **Everyday Private PQ Transfers (`#751`, `#943`, `#979`)** | Plonky3 STARKs (`BabyBear^5`, `Poseidon2-24`, SHA-256 outer FRI) + unified `msc1...` Bech32m (`v0` 63 chars / `v1` 116 chars w/ MCQR root) | **None** (stock Taproot envelope; upgrades to `P2MR` when BIP-360 activates) | **Tier-3 Hash-Only** (note commitments & nullifiers) | **Tier-3 Hash-Only** inside layer (no grind, no puzzle; `335 vB/tx` `v2` / `270 vB/tx` `v3` at `N=100`) | **Signet live** (`#767`, `#943`, `#979`); mainnet activation parked (`NEVER_ACTIVATED_BLOCK`) pending `#299` audit |
| **Future Bitcoin L1 Base (`BIP-360` + `BIP-361`)** | `P2MR` (`bc1z...`) + future PQ signature BIP + 5-yr legacy sunset | **Yes (2+ soft forks, ~5–7+ yrs)** | **Safe** (script-tree Merkle root, no EC key) | **Classical ECC only** until separate PQ-sig soft fork | Draft BIPs (`360` v0.13.0; `361` Informational) |

### 3.3 BIP-360 (`P2MR`) & Waystone Covenant Interoperability Plan

Rather than competing with BIP-360 / BIP-361, Mastercoin's architecture is designed for **seamless Day-1 interoperability** the moment Bitcoin activates `P2MR` (`bc1z...`) and companion covenants:

1. **At-Rest Quantum Hygiene Extension (`mastercoin-tx`, `mastercoin-escrow`, `mastercoin-issuer`, `mastercoin-sponsor`):**
   - `QuantumHygienePolicy::StrictAtRest` already classifies `P2WSH` (`SHA-256`) as `HashedAtRest` and hard-rejects `P2TR` (`OP_1 <32B>`). Adding SegWit v2 `OP_2 <32B>` (`P2MR`, `bc1z...`) as a first-class `HashedAtRest` output type is a localized, fail-closed policy addition with zero breaking changes to legacy or `QSB` paths.
2. **STARK Carrier Upgrade (`mastercoin-private-sender`, `mastercoin-consensus-ffi`):**
   - Today's `MCPT` reveal uses a single-use ephemeral Taproot script-path envelope (`vin[0]` `[64B sig, leaf, 33B control]`). Because the commit output carries only minimal dust/fee for ~1 block (or 0-conf via 1p1c package relay), it avoids multi-year at-rest exposure — **but** under a Tier-2 fast in-mempool CRQC, `P2TR`'s tweaked key path remains a residual surface.
   - Once BIP-360 activates, adding a `P2MR` (`OP_2 <32B>`) carrier option eliminates the 32-byte dummy NUMS internal key from the control block (`1 + 32*m` bytes vs. `33 + 32*m` bytes, saving **32 witness bytes / 8 vB per reveal**) and removes the last `secp256k1` point from the carrier `scriptPubKey`.
3. **BitVM3 / PQ-Hybrid Vault Covenant Upgrade (`#978` "Position C" Two-Step):**
   - As proven by `#978`'s byte-level benchmark harness (`pq_covenant_bench.py`), adding PQ signatures (`P2MR + SHRINCS`/`SLH-DSA`) **without** covenants breaks pre-signed BitVM graphs: non-aggregatable hash signatures push an $N = 10$ committee hop to **`58,780 WU` (`SHRINCS` stateless)** or **`79,400 WU` (`SLH-DSA-128s`)**, breaching BIP-431's `40,000 WU` TRUC v3 parent limit, while a 1-input static-seed CPFP rescue child jumps to **`6,378 WU` (`SHRINCS`) / `8,440 WU` (`SLH-DSA-128s`)**, breaching today's `4,000 WU` `TRUC_CHILD_MAX_WEIGHT` cap.
   - Mastercoin therefore advocates and targets:
     - **Step 1 (Mandatory Waystone Baseline):** `P2MR` (BIP-360) + `OP_TEMPLATEHASH` (BIP-446) + raising `TRUC_CHILD_MAX_WEIGHT` to **`12,000 WU` (`3,000 vB`)** — cutting keyless BitVM vault transitions to **`501 WU` (`126 vB`)** with **`N = 0` setup signers**.
     - **Step 2 (Opt-In Stateful Omnibus Vaults):** `P2MR-CCV` ("Hash-CCV"), replacing `BIP-443`'s quantum-broken `P2TR` EC-tweak with `TaggedHash("P2MRContractData", script_merkle_root || SHA256(data))` for `797 vB` (`3,188 WU`) single-tx partial vault withdrawals.
4. **BIP-361 Phase A / Phase B Migration Alignment:**
   - Holders who pre-bind `MCQR` v1 (`Type 200 AnyData`) and adopt unified `msc1...` `v1` (`UnifiedReceiver::ShieldedMcqrV1`, PRs `#943` & `#979`) already hold a 32-byte pure-hash PQ root (`scheme 0x01` `HashMerkle-WOTS+-SHA256`; `scheme 0x02` reserved for NIST FIPS 205 `SLH-DSA-SHA2-128s`) anchored on L1 — ensuring zero-drama transition through BIP-361's Phase A legacy-send restriction and Phase B legacy-signature sunset.

---

## 4. Pillar 4 — Zcash Hinoki (`BitZ + BEEP`), `ZIP 274` Bonsai, & Broader ZEC 2026 Audit (`#1055`)

### 4.1 Ground-Truth Comparison: Zcash Hinoki (`NU9`) vs. Mastercoin Core

Unveiled December 29, 2026 by Zakura (Tal Derei / Sean Bowe / Valar Group / Shielded Labs) for Zcash's planned **NU9** upgrade, **Hinoki** bolts a hash-only post-quantum SNARK (`BitZ` + `BEEP` polynomial commitment + binary-field hash relation + native Pallas arithmetic) underneath existing Halo 2 circuits to protect Zcash's **Ironwood** shielded pool (~4.4M ZEC) in-place, paired with **Bonsai / Bonsai Lite** (`ZIP 274`, stateless hypertree-pruned SPHINCS+ live in NU8).

| Dimension | Zcash Hinoki + `ZIP 274` Bonsai (Dec 2026) | Mastercoin Core (`main` + `#853`, `#943`, `#979`, `#984`) | Verdict |
| --- | --- | --- | --- |
| **Core Proof Backend** | `BitZ + BEEP` over Pallas + binary field; **`~68 KiB`** single tx (`306 ms` M3 Pro / `529 ms` iPhone 16e; `39 ms` verify; `57 MiB` RAM). **No batching / no recursion** (recursion PR *"not for merge"*). | Greenfield `BabyBear^5` + `Poseidon2-24` + **SHA-256 outer FRI** (`75.1 KiB` at `N=1`, amortizing to **`335 vB/tx`** in `MCPT v2` and **`270 vB/tx`** in `P3U3` at `N=100`). | **Keep Plonky3 now;** track `BitZ+BEEP` / `Tanuki` as an `MCPT v4` mobile-latency candidate alongside `WHIR`. |
| **ZK Security Proof** | `zcash/pqzcash` notes: *"The end-to-end zero-knowledge analysis for that masking remains open."* Audits in progress (zkSecurity, OpenZeppelin). | Mandatory `HidingFriPcs` + `MerkleTreeHidingMmcs` + `16`-bit FRI batch PoW (`#960`) + 51-mutation AIR harness (`#975`). | **Reject** unproven custom masking. |
| **PQ Note Encryption (HNDL)** | **Open design goal** for NU9; Hinoki fixes proof soundness only, not note encryption. | **Shipped:** Hybrid `ML-KEM-768 + X25519` Envelope v3 (`O(1)` scan, HNDL-safe) + unified `msc1...` (`#943`, `#979`, `#984`). | **Mastercoin is ahead** — preserve lead. |
| **PQ Spend / Recovery Signatures** | **Bonsai (`ZIP 274`):** Stateless SPHINCS+ (`40 B` pk, `7,812 B` sig, 160-bit BLAKE2s/2b) with **signer-side hypertree pruning** (`<10s` setup / `~9s` sign on Ledger Nano S Plus; same verifier for pruned & server profiles). | Stateful `WOTS+-SHA256` Merkle (`MCQR` v1, `SingleUseStore` `#932`/`#971`) — seed-restore state sync hazard across devices. | **ADOPT (`#1055`):** Build pure-`std` **SHA-256 Bonsai-profile** stateless signer for `MCQR v2`, `MCPR1`, and BitVM watchers. |
| **Hardware Wallet Shielded Proving** | **`Hqk` split-proving:** Hardware device signs only a compact PQ spend-auth leaf; untrusted host generates the ZK proof with the signature as witness. | Not yet split across hardware secure elements. | **ADOPT (`#1055`):** Wire split-proving `Hqk` boundary into `mastercoin-stark` + desktop/mobile wallets. |
| **Pool Migration / Turnstile** | NU8 opt-in transparent PQ got **`0.06%` adoption** (~7,300 ZEC). Ironwood + Hinoki proves **in-place verifier swap** preserves the full anonymity set (~4.4M ZEC). | `MCPT` note tree can version verifier dispatch cleanly before mainnet activation. | **ADOPT (`#1055`):** Decouple `MCPT` note commitments/nullifiers from prover backend so `v2/v3 → v4` is an in-place upgrade. |
| **Supply-Chain & Formal Verification** | `zcash/halo2` runs `zizmor` + `cargo-vet` and exports compiled verifier fingerprints & circuit layouts directly into **Lean 4** (`zcash/pqzcash` `v4.35.0`). | 40-char SHA-pinned Actions (`#966`) + 51-mutation AIR harness (`#975`). | **ADOPT (`#1055`):** Ship SHA-pinned `zizmor` workflow now; add `cargo-vet` + deterministic AIR verifier-fingerprint export for `#299`. |
| **Broader ZEC Stack (`Tachyon`, `ZIP 311`, `ZIP 320`, `UFVK`, `ZSA`, `FROST`)** | **Tachyon** (oblivious sync via PIR / PCD), **ZIP 311** (`zreceipt` single-payment selective disclosure), **ZIP 320** (`TEX` exchange-compat transparent-only addresses), **UFVK/OVK** (read-only audit + outgoing history recovery), **ZSA** (multi-asset shielded tokens), **FROST** (Dec 23 emergency exit advisory due to PQ recovery incompatibility). | Mastercoin already has multi-asset shielded tokens (`sBTC`, `sMSC`, `sUSDT`, Smart Properties), unified `msc1...` (`#943`), `mastercoin://pay` URIs, and avoids `FROST` in PQ recovery. Gaps: **single-tx ZK payment receipts (`ZIP 311`)**, **OVK outgoing-payment recovery**, and **PIR / oblivious light-client sync**. | **ADOPT** selective-disclosure single-tx receipts + OVK in wallet roadmap; **TRACK** Tachyon PIR oblivious sync; **REJECT** `FROST` in PQ recovery and Zcash PoS `Crosslink` (Bitcoin L1 PoW is our security anchor). |

---

## 5. Concrete Engineering Migration Milestones

| Milestone | Target Window | Scope & Deliverables | Concrete Exit Gate |
| --- | --- | --- | --- |
| **M1 — `mastercoin-stark` Audit Readiness (`#299`)** | Q1 2027 (Active) | Land PRs `#960` (merged), `#975` (Wave 8A 51-mutation harness), and `#853` (`P3U3` `192,644 B` unified outer proof); strip raw inner proofs from `P3U3` wire bundle for constant `~106–127 KB` batches at `N = 100..256`; add deterministic AIR verifier-fingerprint export (`#1055`). | 2-of-2 distinct-lineage QA PASS on `#975`, `#853`; external human cryptographer sign-off on `MCPT v2` / `P3U3` (`#299`). Mainnet stays `NEVER_ACTIVATED_BLOCK` until sign-off. |
| **M2 — Unified `msc1...` + BitVM Watcher Deployment** | Q1 2027 (Active) | Land `#943` + `#979` + `#984` (merged), Phase 2B wallet/pool `mscpool1...` migration, `#925` (`mastercoin-bitvm-watcher` targeting Clementine BitVM2), and `#978` (merged). | Green CI + required QA verdicts; live Signet watcher drill passing with `MCBW` v1 daily anchor & `verify-mbtc` fail-closed checks. |
| **M3 — Tiered Watcher Store & Signet Dual-Lane `Disprove` Drill** | Q2 2027 | Upgrade `mastercoin-bitvm-watcher`'s `bundle.rs` from `16 MiB` flat cap to two-tier SHA-256-chunked storage (`<= 32 MiB` hot Lane A + `<= 4 GiB` archival Lane B); implement `DisputeVerifier` + `CovenantBackend::PresignedP2wshCommittee` prototype on public Signet + `NativeKeylessTemplate` (`P2MR + OP_TEMPLATEHASH`) on Bitcoin Inquisition Signet. | Reproducible ~200 vB Lane A & Lane B `OP_SHA256` `Disprove` cancellations on Signet; `126 vB` keyless covenant transition verified on Inquisition Signet. |
| **M4 — `Plonky3-recursion` & `BitZ+BEEP` (`MCPT v4`) Gate Review** | H2 2027+ | Re-evaluate `Plonky3/Plonky3-recursion` (`WHIR` / `TrustedPreparedAggregation`, Gates **R1–R4**) alongside audited `BitZ+BEEP` / `Tanuki` as an in-place proof-backend upgrade over the existing `MCPT` note commitment tree. | Written benchmark & audit-parity ADR approving or rejecting `MCPT v4` behind a new feature gate (`NEVER_ACTIVATED_BLOCK`), with zero pool migration. |
| **M5 — BIP-360 `P2MR` Activation Readiness** | Upon Bitcoin BIP-360 Activation | Whitelist SegWit v2 `bc1z...` (`P2MR`) in `QuantumHygienePolicy::StrictAtRest`, add `P2MR` script-path carrier (`-32 B` control block) to `mastercoin-private-sender` / `mastercoin-consensus-ffi`, and enable `CovenantBackend::NativeKeylessTemplate` (and opt-in `NativeHashCcvOmnibus` if Hash-CCV activates). | Regtest + Signet E2E verification of `P2MR` `MCPT` reveals and keyless `P2MR` BitVM vaults; zero regressions on `P2WSH` / `QSB` / `PQSB-SegWit` paths. |
| **M6 — Stateless SHA-256 Bonsai Signer, `Hqk` Hardware-Wallet Split-Proving & Selective-Disclosure Receipts (`#1055`)** | Q2–Q3 2027 | Ship SHA-pinned `zizmor` workflow CI immediately; specify & prototype pure-`std` SHA-256 hypertree-pruned stateless signatures (`MCQR v2`, `<8.5 KiB` sig, `40 B` pk, zero signer state), `Hqk` hardware-wallet split-proving boundary, OVK outgoing-payment recovery, and `ZIP 311`-style single-tx verifiable payment receipts. | Pure-`std` test vectors & hardware-wallet latency benchmarks (`<15s` on Ledger-class MCU), 2-of-2 crypto QA PASS, and live Signet split-proved `msc1...` transfer. |

---

## 6. Summary of Formal Decisions (Adopt / Defer / Reject)

1. **ADOPT:**
   - Keep `p3-* = "=0.8.0"` + SHA-256 outer `HidingFriPcs` + `BabyBear^5` for `MCPT v1/v2` and `P3U3` (`#853`, `#960`, `#975`) through `#299` audit, with verifier version dispatch preserving in-place pool upgrades.
   - Ship `#925`'s bridge-agnostic `mastercoin-bitvm-watcher` (`ClaimFormatAdapter`) and adopt `#978`'s Dual-Lane `P2WSH`/`P2MR` PQ-Hybrid BitVM3/BABE architecture + two-tier (`32 MiB` hot / `4 GiB` archival) bundle store upgrade.
   - Operate Mastercoin's live zero-soft-fork PQ stack (`#65` `PQSB-SegWit`, Config A `QSB`, `MCQR` v1, `#751` Plonky3 STARKs + `msc1...`) as the 5–7 year bridge to Bitcoin BIP-360/BIP-361, while building Day-1 `P2MR` (`bc1z...`) + `OP_TEMPLATEHASH` + `12,000 WU` TRUC child interoperability.
   - Adopt the `#1055` Zcash steal pack: pure-`std` **SHA-256 Bonsai-profile** stateless hypertree-pruned signatures (`MCQR v2`), **`Hqk` hardware-wallet split-proving**, **`zizmor` + `cargo-vet` + verifier-fingerprint export**, and **single-tx selective-disclosure receipts / OVK**.
2. **DEFER:**
   - Adopting `Plonky3/Plonky3-recursion` or `BitZ+BEEP` / `Tanuki` (`MCPT v4` candidates) until upstream stability, third-party ZK security proofs/audits, `D5` / SHA-256 outer wrapper compatibility, and bounded offline `Cargo.lock` hygiene pass (Gates R1–R4).
   - Mainnet BitVM3 bridge collateral onboarding until an audited, MIT-compatible BitVM3/BABE bridge secures real mainnet BTC and Signet dual-lane drills pass.
   - PIR / oblivious light-client sync (Tachyon pattern) until `MCPT` note volume exceeds `O(1)` `masked_key_id` scanning budgets.
3. **REJECT:**
   - Replacing `mastercoin-stark`'s pinned `=0.8.0` SHA-256 outer FRI or `BabyBear^5` extension with unaudited `Plonky3-recursion 0.1.0` / `0.9.0-rc.2` or unbatched Hinoki today.
   - Deploying pure-`P2TR` / pure-`BN254` BitVM3/BABE vaults (broken at Tier 1/2), RSA-garbled BitVM3 (ePrint 2025/1291), lattice-only proof systems (`Kishu`/`Akita`), or classical `FROST` threshold ECC on PQ recovery paths.
   - Delaying Mastercoin's post-quantum protections to wait for Bitcoin BIP-360/BIP-361 activation.

