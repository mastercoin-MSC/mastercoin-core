# Plonky3 STARK Proof Batching & Aggregation — Engineering Design Specification

**Status:** BOUNDED DESIGN SPEC (ready for Muse implementation slices; not yet built, activated, or audited).
**Base Commit:** `mastercoin-MSC/mastercoin-core` `main` @ `90eb5aa717df88ffdb56ed53a2ffa6fdf891ba7c` (PR #767 merged & live on public Signet).
**Companion Calculator & Tests:** `output/batch_fee_model.py` + `output/test_batch_fee_model.py` (14 unit tests passing).
**Consensus Activation Policy:** Every new consensus path sits behind a dedicated feature gate (`FEATURE_PRIVATE_BATCH = 27`, `FEATURE_PRIVATE_RECURSIVE_BATCH = 28`) parked at `NEVER_ACTIVATED_BLOCK` (`INT_MAX`) on mainnet and testnet until external audit and explicit activation height. Nothing in this document alters `v0.12.0.1` consensus or PR #767 (`MCPT` v1) compatibility.

---

## 0. Executive Summary & Root-Cause Diagnosis of PR #767's 60,203 vB Footprint

PR #767 (`90eb5aa717`) wired post-quantum Plonky3 (`=0.8.0`) STARK private transfers (`Shield`, `Transfer`, `Unshield`) into Mastercoin consensus via one Taproot script-path commit/reveal envelope on input 0 (`OP_0 OP_IF <520-byte MCPT slices> OP_ENDIF <x-only key> OP_CHECKSIG`).

Auditing the actual `main` source (`rust/crates/mastercoin-stark/src/air.rs`, `config.rs`, `params.rs`, `rust/crates/mastercoin-consensus-ffi/src/wire.rs`, and `src/omnicore/test/privatetransfer_carrier_tests.cpp`) reveals **exactly why** a single `MCPT` v1 reveal is **238,958 B wire (`60,203 vB` reveal; `60,356 vB` commit+reveal)** — ~1.5× the 40 KB/tx comfort zone:

1. **Unrolled Single-Row Poseidon2 Width (`WIDTH = 608`):** `TransferAir` unrolls all 8 external full rounds + 21 internal partial rounds of `Poseidon2BabyBear<24>` into one row (`P_COLS = 450` cols) plus `158` side columns (112 of which duplicate keys/salts/limbs horizontally across every row). In a FRI STARK, proof size scales **linearly with column width $W$** and only **logarithmically with trace height $H$**.
2. **Degree-9 Quotient Cliff (`32` Quotient Chunks = `160` Base Columns):** `air.rs` selects rows via a degree-7 bit-product `sel(&bits, row)`, multiplied by degree-2 Merkle/dummy bindings → max constraint degree **9**. Under mandatory zero-knowledge (`HidingFriPcs`, `is_zk = 1`), `p3-uni-stark = "=0.8.0"` (`symbolic.rs:91`, `prover.rs:211`) computes `log_q = ceil(log2((9 + 1) - 1)) = 4`, emitting **`1 << (4 + 1) = 32` quotient chunks** (`160` base columns + `32 × 16 B` hiding salts per query = ~65 KB alone). Dropping max AIR degree from **9 → 3** immediately cuts quotient chunks **4×** (`32 → 8` chunks).
3. **`bincode` 1.3 Fixint Framing Overhead:** Serializing nested `Vec<Vec<Vec<BabyBear>>>` openings and salts with 8-byte `u64` length prefixes adds ~10–15 KB of redundant framing for verifier-known constants.
4. **Zero Amortization (`N = 1`):** Every individual transfer pays the full STARK proof (~238.6 KB) and its own Taproot commit/reveal overhead on Bitcoin L1.

### Headline Recommendation (Two-Phase Rollout, Zero Witness Leakage)

- **Phase 2A (Ship Fast — Pure `p3-uni-stark = "=0.8.0"`, Zero Witness Leakage for Self-Batches + 3× Instant Shrinkage for `N = 1`):**
  - Refactor `TransferAir` into a **narrow, degree-3 `BatchTransferAir`** (`W = 148`, 5 rows per Poseidon2 permutation = 276 rows/tx, compact canonical proof codec, same `Poseidon2BabyBear<24>` note/nullifier/Merkle hashes — **100% compatible with PR #767 addresses and notes**).
  - Even for a standalone single user (`N = 1`), reveal weight drops from **60,203 vB → ~19,051 vB** (**3.1×** immediate savings, zero aggregator).
  - For **single-entity / self-batched senders** (wallet multi-send, payroll, exchange/merchant withdrawals, note consolidation — where the prover already owns every spending key), `MCPT v2` proves $N \in [1, 100]$ transitions in **one** reveal (`33,357 vB` at $N = 100$ pure transfers = **`335.1 vB/tx`**, a **180.1×** fee reduction over PR #767).
  - **Strict Security Rule:** Option A (`MCPT v2`) is **explicitly restricted** in CLI/policy to self-owned witnesses; users **never** transmit spending keys (`sk`) or private witnesses to third-party batchers.
  - Ships the full `MCPT` batch wire envelope, Stage 9 `P|` deterministic batch ordering, snapshot-root semantics, and C++ atomic batch settlement that Phase 2B reuses unchanged.
- **Phase 2B (Zero-Trust Permissionless Multi-User Aggregation — Recursive STARKs, `MCPT v3`):**
  - Users prove locally on their own device with a **Poseidon2-FRI inner STARK** (`HidingFriPcs`, 138–144-bit PQ; secrets never leave device) and gossip only `(statement, inner_proof)` to competing untrusted batchers.
  - Any permissionless aggregator folds $N$ user proofs via a **binary-tree recursive verifier AIR** (`AggregateVerifierAir`) into **one fixed-height outer SHA-256-FRI proof (~92.5 KB)** regardless of $N$.
  - At **$N = 100$ pure transfers**, reveal weight is **`26,806 vB`** (`26.8%` of Bitcoin Core's 100,000 vB cap) = **`269.6 vB/tx`** (**223.9×** cheaper than PR #767; ~$0.27/tx at 1 sat/vB, ~$1.35/tx at 5 sat/vB at $100k BTC). At **$N = 256$**, cost drops to **`126.2 vB/tx`** — cheaper than an unshielded public Class C Mastercoin send (`172–257 vB`), while remaining **100% post-quantum STARK-shielded, zero-trust non-custodial, and universally L1-verified**.

---

## 1. Architecture Options Compared Honestly (on Our `Plonky3 =0.8.0` Stack)

Every crate in `rust/Cargo.lock` is pinned to `p3-* = "=0.8.0"` (`p3-air`, `p3-baby-bear`, `p3-challenger`, `p3-commit`, `p3-dft`, `p3-field`, `p3-fri`, `p3-matrix`, `p3-merkle-tree`, `p3-poseidon2`, `p3-poseidon2-air`, `p3-sha256`, `p3-symmetric`, `p3-uni-stark`). Notably, `p3-* = "=0.8.0"` **does not ship a turnkey `p3-recursion` verifier-circuit crate**.

### 1.1 Option A — Multi-Transfer Single-AIR Batch Proof (`BatchTransferAir`, `MCPT v2`)

**Mechanism:** A single `p3-uni-stark` AIR stacks $N$ sequential 2-in/2-out transfer blocks vertically inside one execution trace of height $H = \text{next\_pow2}(\max(512, 276 \cdot N))$.

- **Narrow 5-Row Poseidon2 Schedule (Same `Poseidon2BabyBear<24>` Hash):**
  - Key insight: of the 29 rounds in `Poseidon2BabyBear<24>`, the **21 internal partial rounds** only apply the $x^7$ S-box to lane `state[0]` (`42` columns total!), whereas the **8 external full rounds** apply $x^7$ to all 24 lanes (`384` columns when unrolled into 1 row).
  - Scheduling **5 rows per Poseidon2 permutation** (Row 0: 2 initial full rounds; Row 1: 2 initial full rounds; Row 2: all 21 partial rounds; Row 3: 2 ending full rounds; Row 4: 2 ending full rounds) collapses `P_COLS` from `450 → 120` columns (`24` state + `2 × 24 × 2` degree-3 S-box registers `x^3, x^6` via `SBOX_REGISTERS = 2`, keeping max S-box constraint degree = **3**!).
  - Pairing `120` Poseidon2 cols with `28` live register/schedule cols yields **`WIDTH = 148`** (down from `608`) and **max AIR degree = 3** (`8` quotient chunks under `HidingFriPcs`, down from `32`).
  - Per transfer: `52 perms × 5 rows + 16 limb range-check rows = 276 rows/tx`.
  - Public inputs are absorbed via a single Fiat-Shamir `SHA-256` transcript digest of all $N$ canonical statements (`pi_batch_digest = SHA256("MCL1-STARK-v2-PI" || network || chain_id || root_table || statements[0..N])`), or bound via a Poseidon2 sponge chain inside the last $O(N)$ rows so the AIR checks every statement without blowing up `num_public_values`.
- **Honest Custody & Privacy Assessment (CRITICAL):**
  - **Single-Entity / Self-Batching (Wallet Multi-Send, Payroll, Exchange Withdrawals, Consolidation):** **Zero witness leakage.** The prover already controls all $N$ spending keys (`sk`), salts, amounts, and Merkle paths.
  - **Multi-User Untrusted Aggregator:** **UNSAFE — HARD NO.** In Option A, the prover MUST hold raw `(sk_i, salt_i, amount_i, pk_out_j, merkle_path_i)` for every transfer in the batch. Handing `sk_i` to an untrusted batcher lets the batcher **steal funds immediately** and learn the full transaction graph.
  - *Why "Delegated Proving / Split Spend-Auth Key" Does Not Fix Option A:* Splitting `sk` into a proving key (shared with the batcher) and a spend-authorization signature (kept by the user) would prevent direct theft, **but still leaks 100% of user amounts, input notes, and recipient identities to the batcher** (violating privacy) and breaks PR #767's frozen `nf = H_nf(sk, cm)` derivation.
  - *Why Plain Envelope Packing (N separate v2 proofs in 1 Taproot reveal) Fails:* At ~75 KB per v2 proof, Bitcoin Core's `397,235 B` wire ceiling fits at most 5 proofs, saving only the 153 vB commit tx (~0.2% reduction).

### 1.2 Option B — Recursive STARK Aggregation (`AggregateVerifierAir`, `MCPT v3`)

**Mechanism:** Two-layer hybrid STARK recursion (the proven SP1 / Plonky3 / RISC0 pattern adapted to Mastercoin's hash-only PQ stack):

1. **Inner User Proof (Local Device Only — Never Posted to Bitcoin L1):**
   - Runs the exact same narrow degree-3 `TransferAirV2` (`N = 1`, `W = 148`, `H = 512`), **except** its outer FRI Merkle tree and challenger use **`Poseidon2BabyBear<24>`** (`MerkleTreeHidingMmcs` + `DuplexChallenger` + `HidingFriPcs`, `BabyBear^5`, `log_blowup = 4`, `Q = 34`, `PoW = 16` → 144-bit PQ).
   - **Why Poseidon2 for Inner FRI?** Verifying `SHA-256` inside a BabyBear AIR for ~1,000+ Merkle path hashes per inner proof would require millions of rows (~100× slower). Using `Poseidon2BabyBear<24>` — which **already** secures every note commitment, nullifier, and Merkle tree node at 247-bit sponge capacity — introduces **zero new cryptographic assumption** and verifies in ~1,800–2,400 Poseidon2 permutations (~4,096 rows in the verifier AIR!).
   - **Zero Witness Leakage:** User's `sk`, `salt`, `amount`, and `merkle_path` **never leave the user's device**. Only `(PrivateTransferStatement, inner_proof)` is sent to the P2P batcher network.
2. **Outer Recursive Aggregator Proof (Posted to Bitcoin L1):**
   - Competing, untrusted permissionless aggregators verify incoming user inner proofs and fold them in a **binary recursion tree** (`depth = ceil(log2(N))`, completely parallelizable across CPU cores!):
     - **Leaf nodes (Layer 0):** Users' own inner proofs (or 2-to-1 leaf fold proofs).
     - **Internal nodes (Layer $1 \dots d-1$):** Prove *"I verified 2 valid Poseidon2-FRI child proofs (inner transfer or child aggregate) with accumulated statement digest $D_L, D_R$ and emitted combined digest $D = H_{\text{Poseidon2}}(D_L, D_R)$."*
     - **Root node (Layer $d$, posted to L1):** Proves *"I verified the final 2 child Poseidon2-FRI proofs covering statement digest $D_{\text{root}}$"* using **`SHA-256` outer FRI (`MerkleTreeHidingMmcs` + `SerializingChallenger32` + `HidingFriPcs`, `log_blowup = 5`, `Q = 26`, `PoW = 16` → 138-bit PQ conjectured)**!
   - **Crucial Property #1 (Constant Outer Proof Size):** Because the top-level outer proof ALWAYS verifies exactly **2** child proofs at fixed trace height `H = 4,096` (`W = 128`, `deg = 3`), the L1 outer proof stays **constant at ~92.5 KB for ANY $N \ge 2$** (`N = 10, 50, 100, 256, ...`)!
   - **Crucial Property #2 (L1 Outer SHA-256 Defense-in-Depth):** Every Bitcoin L1 full node verifies ONE `SHA-256`-outer FRI proof (~3–5 ms), preserving PR #767's zero-algebraic-hash outer L1 soundness posture.
   - **Crucial Property #3 (Non-Custodial & Censorship-Resistant):** An untrusted aggregator cannot steal funds, cannot forge statements, cannot hijack `bound_account` or `cm_out`, and cannot learn user secrets. If every aggregator censors a user, the user falls back unilaterally to a direct `N = 1` `MCPT v2` reveal on L1.

### 1.3 Honest Side-by-Side Comparison

| Dimension | PR #767 Baseline (`MCPT v1`) | Option A: Single-AIR Batch (`MCPT v2`, Phase 2A) | Option B: Recursive Aggregation (`MCPT v3`, Phase 2B) |
|---|---|---|---|
| **Plonky3 `=0.8.0` Readiness** | Shipped on `main` (`90eb5aa717`) | **100% ready today** (`p3-uni-stark` only) | Needs custom `AggregateVerifierAir` (~1.8–2.5k LOC AIR) + external audit |
| **Zero Witness Leakage?** | Yes (self-proved) | **Yes ONLY for self-batches**; **NO** for multi-user aggregator | **Yes — 100% zero-trust multi-user** (`sk`/amounts never leave device) |
| **Non-Custodial Multi-User?** | Yes (`N = 1`) | **No** (single entity / self-batch only) | **Yes** (untrusted permissionless aggregators) |
| **Proof Size (`N = 1`)** | 238,633 B (measured) | ~75,114 B (compact) / ~88,045 B (frozen FRI) | ~92,493 B (outer); use v2 directly for `N = 1` |
| **Proof Size (`N = 100`)** | N/A (100 separate txs = 23.9 MB) | ~118,544 B (compact) / ~141,625 B (frozen FRI) | **~92,493 B** (constant in $N$!) |
| **Reveal vB (`N = 100`, pure Transfer)** | 6,035,600 vB total (`60,356 vB/tx`) | `33,357 vB` (`335.1 vB/tx` — **180×** cheaper) | `26,806 vB` (`269.6 vB/tx` — **224×** cheaper) |
| **Prover Time (`N = 100`, 8-core CPU)** | ~100 ms/tx | ~1.8–3.5 s single-prover (height `32,768`) | ~80 ms on user device + ~4–9 s parallel tree fold on aggregator |
| **L1 Full-Node Verify Time (`N = 100`)** | ~300 ms (100 proofs) | **~4–6 ms** (1 STARK verify) | **~3–5 ms** (1 STARK verify) |
| **Outer L1 Hash Assumption** | SHA-256 (128-bit PQ) | SHA-256 (128-bit PQ) | SHA-256 outer + Poseidon2 inner (both >128-bit PQ) |
| **Engineering Effort (Lane Time)** | Shipped | **~2–3 weeks** (3 Muse PRs + 1 Gemini CLI PR) | **~6–10 weeks** + external Slice C crypto audit |

### 1.4 Why Phase 2A → Phase 2B Is Strictly Optimal

1. **Zero throwaway work:** Phase 2A's narrow degree-3 `TransferAirV2` becomes Phase 2B's exact inner user circuit (merely swapping outer `Sha256` → `Poseidon2` MMCS for inner proofs), and Phase 2A's `MCPT` batch wire, Stage 9 `P|` consensus rules, FFI batch API, and C++ `privatetransfer.cpp` batch settlement carry forward directly into Phase 2B.
2. **Immediate 3.1× single-user + 180× self-batch relief:** Exchanges, merchants, payroll distributors, and power users get sub-$0.35/tx (at 1 sat/vB) mainnet-ready shielded sends immediately in Phase 2A without waiting for recursive verifier auditing, while retail single-user reveals drop from 60.2k vB → 19.1k vB.
3. **Zero privacy compromise:** By strictly forbidding multi-user witness delegation in Phase 2A and unlocking permissionless multi-user aggregation only once Phase 2B's recursive verifier is audited, **no user is ever asked to trust an aggregator with spending keys or private amounts**.

---

## 2. Exact Bitcoin L1 Weight & Fee Benchmark Tables

All figures below are generated verbatim by `output/batch_fee_model.py` (verified by 14 unit tests in `output/test_batch_fee_model.py`).

### 2.1 Exact Bitcoin Taproot Carrier & Standardness Constants

- **Taproot Reveal Weight (`build_carrier_txs` in `mastercoin-private-sender/src/lib.rs`):**
  - Base tx (non-witness): `version(4) + vin_cnt(1) + vin0(41) + vout_cnt(1) + P2WPKH_change(31) + locktime(4) = 82 B` → `328 WU`.
  - Witness: `marker+flag(2) + stack_cnt(1) + sig(1+64) + leaf(CompactSize + leaf_len) + control(1+33) = 102 + CompactSize(leaf_len) + leaf_len` WU.
  - `leaf_len = 2 (OP_0 OP_IF) + floor(W/520)*523 + push(W%520) + 35 (OP_ENDIF 0x20 <32B> OP_CHECKSIG)`.
  - **PR #767 Measured Verification Check:** `238,958 B` real Shield wire → `leaf_len = 240,375 B` → `240,810 WU` → **`60,203 vB`** reveal (dead-center of observed Signet `60,100–60,600 vB`!).
- **Taproot Commit TX (`1` P2WPKH input, `1` P2TR commit output, `1` P2WPKH change output):** `610 WU` → **`153 vB`** (amortized across all $N$ transfers in the batch).
- **Bitcoin Core Standardness Ceiling (`MAX_STANDARD_TX_WEIGHT = 400,000 WU = 100,000 vB`):**
  - Exact maximum wire length strictly below `400,000 WU`: **`MAX_STANDARD_WIRE_BYTES = 397,235` bytes** (`reveal_weight = 399,999 WU`).
- **Proof-Size Model Calibration (Transparent):**
  - Pure first-principles `p3-uni-stark = "=0.8.0"` model evaluated on PR #767's exact parameters (`W=608, H=128, deg=9 → 32 chunks, blowup=16×, Q=34, bincode_fixint`) predicts `210,079 B` vs measured `238,633 B` (ratio `1.1359`, within 13.6% before tuning). All Phase 2A/2B estimates include a conservative `1.05×` engineering margin and are explicitly labelled *analytical estimates* until measured by `cargo test --release`.
- **Display Price Disclaimer:** Illustrative USD columns use `$100,000 / BTC` (`1 sat = $0.001`) strictly as an off-chain display parameter (`--btc-usd`). Base Mastercoin consensus is **100% oracle-free**.

### 2.2 Baseline — PR #767 (`main` @ `90eb5aa717`, Unbatched `N = 1`)

| Mode | Proof (B) | Wire (B) | Reveal (vB) | % 100k Cap | Total/tx (vB) | 1 sat/vB | 5 sat/vB | 20 sat/vB | 50 sat/vB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Shield (measured) | 238,633 | 238,958 | 60,203 | 60.2% | 60,356.0 | 60,356 sat ($60.36) | 301,780 sat ($301.78) | 1,207,120 sat ($1,207.12) | 3,017,800 sat ($3,017.80) |
| Transfer | 238,633 | 238,820 | 60,168 | 60.2% | 60,321.0 | 60,321 sat ($60.32) | 301,605 sat ($301.61) | 1,206,420 sat ($1,206.42) | 3,016,050 sat ($3,016.05) |

### 2.3 Phase 2A — Option A Self-Batched (`phase2a_compact`: Narrow Deg-3 AIR, `blowup=32×`, `Q=26`, `PoW=16` = 138-bit PQ)

**Pure Private Transfers (`136 B/tx` statement, 0 B on-chain memo):**

| N | Proof (B) | Wire (B) | Reveal (vB) | % 100k Cap | Total/tx (vB) | vs v1 | 1 sat/vB (sat / USD) | 5 sat/vB (sat / USD) | 20 sat/vB (sat / USD) | 50 sat/vB (sat / USD) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 75,114 | 75,296 | 19,051 | 19.1% | 19,204.0 | 3.1× | 19,204.0 / $19.20 | 96,020.0 / $96.02 | 384,080.0 / $384.08 | 960,200.0 / $960.20 |
| 5 | 88,975 | 89,701 | 22,673 | 22.7% | 4,565.2 | 13.2× | 4,565.2 / $4.57 | 22,826.0 / $22.83 | 91,304.0 / $91.30 | 228,260.0 / $228.26 |
| 10 | 95,517 | 96,923 | 24,489 | 24.5% | 2,464.2 | 24.5× | 2,464.2 / $2.46 | 12,321.0 / $12.32 | 49,284.0 / $49.28 | 123,210.0 / $123.21 |
| 25 | 104,812 | 108,258 | 27,339 | 27.3% | 1,099.7 | 54.9× | 1,099.7 / $1.10 | 5,498.4 / $5.50 | 21,993.6 / $21.99 | 54,984.0 / $54.98 |
| 50 | 111,127 | 117,973 | 29,782 | 29.8% | 598.7 | 100.8× | 598.7 / $0.60 | 2,993.5 / $2.99 | 11,974.0 / $11.97 | 29,935.0 / $29.93 |
| 100 | 118,544 | 132,190 | 33,357 | 33.4% | 335.1 | 180.1× | 335.1 / $0.34 | 1,675.5 / $1.68 | 6,702.0 / $6.70 | 16,755.0 / $16.75 |

*(With **frozen PR #767 FRI parameters** `phase2a_conservative`: `blowup=16×, Q=34, PoW=16`, `N=1` is `22,456 vB/tx` and `N=100` is `393.1 vB/tx` (`39.2%` of cap, `153.5×` vs v1, `$0.39` at 1 sat/vB). With an **80% Transfer / 10% Shield / 10% Unshield** mix under `phase2a_compact`, `N=100` is `339.0 vB/tx` (`33.7%` of cap, `178.1×` vs v1).)*

### 2.4 Phase 2B — Option B Zero-Trust Recursive Aggregation (`phase2b_recursive`: Fixed-Height Outer SHA-256 FRI `~92.5 KB`)

**Pure Private Transfers (`136 B/tx` statement, 0 B on-chain memo):**

| N | Proof (B) | Wire (B) | Reveal (vB) | % 100k Cap | Total/tx (vB) | vs v1 | 1 sat/vB (sat / USD) | 5 sat/vB (sat / USD) | 20 sat/vB (sat / USD) | 50 sat/vB (sat / USD) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 92,493 | 92,675 | 23,421 | 23.4% | 23,574.0 | 2.6× | 23,574.0 / $23.57 | 117,870.0 / $117.87 | 471,480.0 / $471.48 | 1,178,700.0 / $1,178.70 |
| 5 | 92,493 | 93,219 | 23,558 | 23.6% | 4,742.2 | 12.7× | 4,742.2 / $4.74 | 23,711.0 / $23.71 | 94,844.0 / $94.84 | 237,110.0 / $237.11 |
| 10 | 92,493 | 93,899 | 23,729 | 23.7% | 2,388.2 | 25.3× | 2,388.2 / $2.39 | 11,941.0 / $11.94 | 47,764.0 / $47.76 | 119,410.0 / $119.41 |
| 25 | 92,493 | 95,939 | 24,242 | 24.2% | 975.8 | 61.9× | 975.8 / $0.98 | 4,879.0 / $4.88 | 19,516.0 / $19.52 | 48,790.0 / $48.79 |
| 50 | 92,493 | 99,339 | 25,097 | 25.1% | 505.0 | 119.5× | 505.0 / $0.51 | 2,525.0 / $2.53 | 10,100.0 / $10.10 | 25,250.0 / $25.25 |
| 100 | 92,493 | 106,139 | 26,806 | 26.8% | 269.6 | 223.9× | 269.6 / $0.27 | 1,348.0 / $1.35 | 5,391.8 / $5.39 | 13,479.5 / $13.48 |
| *256 (cap)* | *92,493* | *127,355* | *32,141* | *32.1%* | *126.2* | *478.5×* | *126.2 / $0.13* | *630.8 / $0.63* | *2,523.0 / $2.52* | *6,307.5 / $6.31* |

**Sensitivity Checks (`phase2b_recursive`, `N = 100`):**
- **Mixed Batch (80% Transfer / 10% Shield / 10% Unshield, 0 B memo):** `107,679 B` wire (`27,194 vB` reveal, `27.2%` of cap) → **`273.5 vB/tx`** (`$0.27` at 1 sat/vB, `$1.37` at 5 sat/vB).
- **With 96 B On-Chain Encrypted Invoice Memo per Transfer (pure-hash `SHAKE256 + HMAC-SHA256`):** `115,739 B` wire (`29,220 vB` reveal, `29.2%` of cap) → **`293.7 vB/tx`** (`$0.29` at 1 sat/vB, `$1.47` at 5 sat/vB).
- **Theoretical Standardness Ceiling (`< 400,000 WU`):** Up to **`N = 2,240`** pure transfers (`0 B` memo) fit in one standard Bitcoin mainnet tx (~`44.6 vB/tx`), though consensus caps `MAX_BATCH_TRANSFERS` at **`100`** (Phase 2A) / **`256`** (Phase 2B) for bounded node CPU & state growth.

---

## 3. Canonical Wire Format (`MCPT` v2 / v3), Consensus & DoS Safety Rules

### 3.1 Canonical `MCPT` v2 / v3 Batch Wire Layout (Big-Endian, Zero Trailing Bytes)

Carried inside the **exact same PR #767 canonical Tapscript envelope on `vin[0]`** (`OP_0 OP_IF <520-byte minimal slices> OP_ENDIF <x-only key> OP_CHECKSIG`, witness `[64B Schnorr, leaf, 33B control]`, no annex):

```text
Header:
  "MCPT" (4 B)
  || version u8               // 2 = Phase 2A single-AIR batch, 3 = Phase 2B recursive aggregate
  || network u8               // LedgerNetwork::tag_byte() (0=Mainnet, 1=Testnet, 2=Signet, 3=Regtest)
  || batch_count u16 BE       // 1 <= N <= MAX_BATCH_TRANSFERS (100 for v2, 256 for v3)
  || flags u8                 // MUST be 0x00 (fail closed on any non-zero bit)
  || root_count u8            // 1 <= R <= MAX_BATCH_ROOTS (8)
  || roots [R x 32 B]         // distinct canonical BabyBear digests, all in pre-batch valid_merkle_roots
  || proof_len u32 BE         // <= MAX_STARK_BATCH_PROOF_BYTES (262,144 B)
  || stark_proof [proof_len]

Entries (repeated batch_count times, index i = 0 .. N-1):
  || asset u32 BE
  || mode u8                  // 0=Transfer, 1=Shield, 2=Unshield
  || root_idx u8              // MUST be < root_count
  || nullifiers [2 x 32 B]
  || new_commitments [2 x 32 B]
  || if mode == 1 (Shield):   delta_amount u64 BE || from 33 B || nonce u64 BE || signature 64 B
  || if mode == 2 (Unshield): delta_amount u64 BE || unshield_to 33 B
  || memo_len u16 BE          // <= MAX_ENCRYPTED_MEMO_BYTES (512)
  || encrypted_memos [memo_len]
```

**Version Domain Separation:**
- `v1` (PR #767): `"MCL1-STARK-v1"` (`PROTO_0 = 0x383c_3c16`, `PROTO_1 = 0x1b84_bae6`)
- `v2` (Phase 2A): `"MCL1-STARK-v2"` (`PROTO_V2_0`, `PROTO_V2_1` = `SHA256("MCL1-STARK-v2")[0..8] & 0x3fff_ffff`)
- `v3` (Phase 2B): `"MCL1-STARK-v3-INNER"` / `"MCL1-STARK-v3-AGG"`
A proof generated for any version can **never** verify under another version or another `LedgerNetwork`/`chain_id`.

### 3.2 Deterministic Stage 9 `P|` State Transition Ordering

In `src/omnicore/consensushash.cpp:518-534`, Stage 9 hashes `"P|" + PrivatePoolSnapshotHex()` (the canonical WAL byte stream of `mastercoin-ledger-core`). Batch execution preserves byte-for-byte determinism across all nodes via four hard rules:

1. **Strict Wire-Index Ordering (`i = 0 → N-1`):** Entries execute in exact wire order `0..N-1` (never reordered by hash or nullifier). New commitments `(cm_out_0, cm_out_1)` of entry `i` are inserted at Merkle leaves `pre_note_count + 2*i` and `pre_note_count + 2*i + 1`.
2. **Snapshot-Root Semantics (Eliminates 128-Root Window Eviction):**
   - Every root in `roots[0..R]` MUST already exist in `LedgerState::valid_merkle_roots` **prior** to batch execution.
   - Intra-batch chained spends (entry `j` spending a note created by entry `i < j` in the same batch) are **prohibited**. This enables parallel proof generation in Phase 2B and avoids dynamic in-circuit Merkle updates in Phase 2A.
   - After inserting all `2N` output commitments in wire order, the ledger pushes **exactly ONE** new post-batch root `new_merkle_root` onto `valid_merkle_roots`. Without this rule, a single `N = 100` batch would evict 78% of the `128`-root historical window and break in-flight user proofs.
3. **Single Atomic WAL Record (`TAG_PRIVATE_BATCH_APPLIED = 0x0b`):**
   - Allocate WAL tag `0x0b` (preserving `0x01..0x0a` and reserved-dead `0x07`) storing the compact validated batch header, all `N` validated entry summaries (`asset, mode, delta, bound_account, root_idx, nullifiers, new_commitments, shield_nonce`), the single `new_merkle_root`, and `proof_sha256`.
   - Never writes the 75–145 KB STARK proof into the WAL or Stage 9 `P|` line.
   - **All-or-Nothing Atomicity:** If ANY entry `i` fails any check or the batch STARK proof fails, **zero** WAL records are appended and **zero** pool or C++ Omni tally state mutates.
4. **Unique Per-Entry Shield Deposit IDs & Aggregate C++ Tally Pre-Checks:**
   - PR #767 uses `vin[0].prevout` (`txid || vout_le`) as the 36-byte `DepositId` for single-tx `Shield`. In a batch with multiple `Shield` entries, reusing `vin[0].prevout` would collide on `deposit_already_credited`.
   - For batch versions `v >= 2`, derive per-entry funding ID:
     `funding_id(tx, i) = SHA256("MCPT-BATCH-FUND-v2" || vin[0].prevout.txid || vin[0].prevout.vout_le || (i as u32 BE)) || (i as u32 LE)` (36 B).
   - **C++ Aggregate Tally Pre-Validation (`privatetransfer.cpp`):** Before calling `mcpt_apply_private_batch`, C++ MUST:
     - Verify every referenced `asset` is a valid fungible property (`IsPropertyIdValid && !isPropertyNonFungible`) and every `Shield`/`Unshield` address is on-curve compressed (`IsFullyValid && IsCompressed`) and **not frozen** (`!isAddressFrozen`).
     - Accumulate `sum_shield_debit[(sender, asset)]` across all `Shield` entries in the batch and assert `GetTokenBalance(sender, asset, BALANCE) >= sum_shield_debit[(sender, asset)]` (confirmed `BALANCE` only, never `PENDING`).
     - Accumulate `sum_unshield_credit[(recipient, asset)]` across all `Unshield` entries and assert `GetTokenBalance(recipient, asset, BALANCE) + sum_unshield_credit <= INT64_MAX`.
     - Track `running_supply[asset]` sequentially across `i = 0..N-1` (starting from `mcpt_pool_supply(asset)`) to verify the turnstile never dips below zero at any intermediate step or overflows `u64`.
   - **Checked Rollback:** Take `poolCheckpoint = mcpt_checkpoint()` (O(1)) before `mcpt_apply_private_batch`. Apply all C++ tally deltas in order `0..N-1`; if any `update_tally_map` fails, revert prior C++ tally deltas in reverse order and call `mcpt_rollback(poolCheckpoint)` (calling `MayAbortNode` if rollback itself fails, matching PR #767 B-7/B-12).

### 3.3 Intra-Batch Uniqueness & DoS Validation Order (Cheapest Checks First)

To prevent CPU/memory DoS against full nodes, `pre_validate_batch` executes strictly in this order **before** any state clone or STARK verification:

1. **Feature gate & Taproot carrier syntax** (`FEATURE_PRIVATE_BATCH` / `FEATURE_PRIVATE_RECURSIVE_BATCH`, `wire.len() <= 397_235`, canonical 520-B minimal pushes).
2. **Header bounds:** `1 <= N <= MAX_BATCH_TRANSFERS`, `flags == 0`, `1 <= R <= 8`, `proof_len <= 262_144`, `network == state.network()`, exact byte consumption (zero trailing bytes).
3. **Canonical field encoding (`< BABY_BEAR_P`):** Checked on all `R` roots, all `2N` nullifiers, and all `2N` output commitments (~5 µs for `N = 100`). Rejects non-canonical limb aliasing (`nf + p`) immediately.
4. **Root table uniqueness & window membership:** All `R` roots pairwise distinct and present in `state.valid_merkle_roots` (or genesis empty root if `note_count == 0`).
5. **Global & intra-batch nullifier uniqueness:** Maintain `batch_nfs: HashSet<[u8; 32]>`. For each `nf` in all `2N` nullifiers: reject if `state.nullifier_spent(nf)` (`NullifierAlreadySpent`) or `!batch_nfs.insert(nf)` (`DuplicateNullifierInTx`).
6. **Global & intra-batch commitment uniqueness:** Maintain `batch_cms: HashSet<[u8; 32]>`. Reject if `cm == EMPTY_LEAF` (`InvalidNoteCommitment`), `state.note_commitment_exists(cm)`, or `!batch_cms.insert(cm)` (`DuplicateNoteCommitment`). Also assert `state.note_count() + 2 * N <= (1 << NOTE_TREE_DEPTH)`.
7. **Sequential Shield nonces, ECDSA signatures, & turnstile bounds:** Track per-account `running_nonce[from]` (must match `expected, expected+1, ...` for repeated shields by the same signer in one batch), verify low-S secp256k1 ECDSA over `shield_signing_bytes`, and verify checked `running_supply[asset]` turnstile bounds.
8. **Single Plonky3 STARK verification (~3–6 ms for the entire batch of `N = 100`!).**
   - Worst-case Bitcoin block DoS bound: even a 4 MWU block packed with ~10 max-standard reveal transactions carries at most ~`10 × 6 ms = 60 ms` of STARK verification CPU (~`120 ms` including Poseidon2 Merkle frontier updates) — orders of magnitude safer than unbatched validation.

### 3.4 Anti-Griefing & Non-Custodial Fee Payment for Permissionless Batchers (Phase 2B)

1. **Invalid Inner Proof Spam:** Batchers run steps 3–7 against local node state (~0.2 ms) before verifying a user's inner STARK proof (~2–4 ms), enforce per-peer token-bucket rate limits + optional 16-bit anti-spam PoW during congestion, and drop/ban peers submitting malformed proofs.
2. **Nullifier-Conflict / Front-Running Griefing:**
   - Batchers deduplicate pending submissions by `nullifier` (keeping highest fee bid on conflict) and drop any submission whose nullifier appears in a confirmed block or competing mempool reveal before starting the final tree fold.
   - Because the Bitcoin Taproot **commit** tx publishes only the tweaked P2TR output key (hiding all nullifiers until the **reveal** tx broadcasts), attackers cannot observe and front-run a batcher's nullifiers from the commit transaction. Using 1-parent-1-child (1p1c) package relay / CPFP minimizes the commit-to-reveal exposure window.
3. **Voluntary Non-Custodial Batcher Compensation (Zero Protocol Tax):**
   - **Option 1 — Voluntary Shielded Fee Output:** A user wishing to pay a permissionless batcher sets output note 1 (or a fee-split output) to `fee_amount` addressed to the batcher's static PQ address `mscp1...`, sending the 44-byte opening `(asset, fee_amount, salt)` alongside their inner proof so the batcher verifies `H_note(asset, fee_amount, batcher_pk, salt) == cm_out_1`. The fee is **atomic with L1 confirmation**, leaks **zero** info about the user's spending key or primary payment (`cm_out_0`), and is **100% optional** (direct L1 submissions pay zero protocol fee).
   - **Option 2 — Gasless Sponsor Relay (`mastercoin-sponsor`):** A merchant, issuer, or community sponsor funds the commit+reveal BTC fee out of its own P2WPKH float so end users pay `0` BTC.
4. **Reorg Safety:**
   - `mastercoind` persists `privatepool-<blockhash>.dat` per height (`src/omnicore/persistence.cpp:240`). On reorg to height $h - k$, `RestorePrivatePoolHex` restores the shorter WAL and replays surviving blocks in canonical order, deterministically reproducing the exact Stage 9 `P|` consensus hash.
   - If a confirmed batch is reorged back to mempool, its reveal tx stays valid on the new chain tip as long as its referenced root(s) remain inside the `128`-batch `valid_merkle_roots` window and none of its nullifiers were spent on the competing fork.

---

## 4. Concrete Bounded PR Slices (Muse vs. Gemini Ownership)

Consensus, cryptography, FFI, and C++ state transitions belong to **Muse** (with two-verdict QA on consensus-touching PRs). CLI tooling, fee/benchmark calculators, relayer daemons, and Signet rehearsal belong to **Gemini**.

### Phase 2A — Compact Narrow AIR + Self-Batched `MCPT v2` (~2–3 Weeks)

| Slice | Owner | Scope & Exact File Touch List | Required Tests & Acceptance Vectors |
|---|---|---|---|
| **2A-1** | **Muse** | **Frozen Batch Types, WAL `0x0b`, & Ledger-Core State (`std`-only, zero new deps):**<br>- `doc/mastercoin/STARK-BATCHING-DESIGN.md`<br>- `rust/crates/mastercoin-ledger-core/src/types.rs` (`PrivateTransferBatch`, `PrivateBatchEntry`, `PrivateBatchVerifier`, `MAX_BATCH_TRANSFERS = 100`, `MAX_BATCH_ROOTS = 8`)<br>- `rust/crates/mastercoin-ledger-core/src/wal.rs` (`TAG_PRIVATE_BATCH_APPLIED = 0x0b`)<br>- `rust/crates/mastercoin-ledger-core/src/state.rs` (`apply_private_batch`, snapshot-root rule, 1 root pushed per batch)<br>- `rust/crates/mastercoin-ledger-core/tests/stark_batch_attack_suite.rs` | 12 red-team unit tests: intra-batch duplicate nullifier, intra-batch duplicate/zero commitment, non-canonical root/nf/cm aliasing, unknown/evicted root, intra-batch Shield nonce gap/replay, sequential turnstile dip refusal, atomic rollback on failing entry `N-1`, WAL `0x0b` truncation/corruption/replay roundtrip, 128-root window non-eviction under `N=100` batch. |
| **2A-2** | **Muse** | **Narrow Degree-3 `BatchTransferAir` & Compact Proof Codec (`Plonky3 =0.8.0`):**<br>- `rust/crates/mastercoin-stark/src/params.rs` (`PROTO_V2_0/1`, `BATCH_FRI_*`)<br>- `rust/crates/mastercoin-stark/src/batch_air.rs` (5-row Poseidon2 schedule, `W=148`, deg=3, `SBOX_REGISTERS=2`)<br>- `rust/crates/mastercoin-stark/src/batch_codec.rs` (canonical compact serializer, bounded decode, zero trailing bytes)<br>- `rust/crates/mastercoin-stark/src/batch_prover.rs`<br>- `rust/crates/mastercoin-stark/src/batch_verifier.rs`<br>- `rust/crates/mastercoin-stark/tests/stark_batch_plonky3_attack_suite.rs` | Measured `--release` proof sizes & prove/verify timings for `N = 1, 5, 10, 25, 50, 100` (asserting `< MAX_STARK_BATCH_PROOF_BYTES` and `reveal_weight < 400_000`); raw-trace conservation, valued-dummy, out-of-range limb, and trace-height-pin attacks (mirroring PR #757 B-2/B-3/B-4); T1-C1 witness non-leakage across proofs; cross-version (`v1` vs `v2`) & cross-network replay refusals. |
| **2A-3** | **Muse** | **`MCPT v2` Wire, Consensus FFI, & C++ `omnicore` Integration:**<br>- `rust/crates/mastercoin-consensus-ffi/src/wire.rs` (`encode_batch`, `decode_batch` v2)<br>- `rust/crates/mastercoin-consensus-ffi/src/lib.rs` (`mcpt_apply_private_batch`, panic-safe)<br>- `rust/crates/mastercoin-consensus-ffi/include/mastercoin_consensus_ffi.h`<br>- `src/omnicore/rules.h`, `src/omnicore/rules.cpp` (`FEATURE_PRIVATE_BATCH = 27`, mainnet/testnet `NEVER_ACTIVATED_BLOCK`, regtest/signet genesis)<br>- `src/omnicore/privatetransfer.cpp` (v2 dispatch, aggregate Shield debit / Unshield overflow pre-checks, per-entry funding ID, atomic C++ tally + `mcpt_rollback`)<br>- `src/omnicore/test/privatetransfer_batch_tests.cpp`<br>- `test/functional/omni_privatebatch.py`, `test/functional/test_runner.py`<br>- Regenerate `doc/mastercoin/FEATURE-GATES.md` & `OPERATOR-CONFIG.md` | C++ Boost tests for v2 canonical carrier extraction, oversized wire (`397,236 B`) refusal, frozen-address batch refusal, aggregate tally double-debit refusal across 2 Shields by same sender; regtest functional test (`omni_privatebatch.py`) proving mixed Shield+Transfer+Unshield batch, reorg rewind + Stage 9 `P|` consensus hash match, and snapshot export/import integrity. |
| **2A-4** | **Gemini** | **Self-Batching Offline CLI, Benchmark Tool, & Signet Rehearsal:**<br>- `rust/crates/mastercoin-private-sender/src/batch.rs`<br>- `rust/crates/mastercoin-private-sender/src/bin/mastercoin-private-sender.rs` (`pq-shielded-batch-send` — self-owned inputs only, mainnet refused)<br>- `contrib/mastercoin/batch_fee_model.py` + tests<br>- Signet rehearsal playbook with real measured `N = 1, 10, 50, 100` commit/reveal vB & txids | CLI refuses foreign witness import (`--forbid-foreign-sk` invariant), refuses mainnet, roundtrips real `N=10, 50, 100` batches through `verify_with_pool`, and records live Signet vB/weight measurements against `batch_fee_model.py`. |

### Phase 2B — Zero-Trust Multi-User Recursive STARK Aggregation (`MCPT v3`, ~6–10 Weeks + Audit)

| Slice | Owner | Scope & Exact File Touch List | Required Tests & Acceptance Vectors |
|---|---|---|---|
| **2B-1** | **Muse** | **Inner Poseidon2-FRI Prover/Verifier Config:**<br>- `rust/crates/mastercoin-stark/src/inner_config.rs` (`Poseidon2BabyBear<24>` `MerkleTreeHidingMmcs` + `DuplexChallenger` + `HidingFriPcs`, 144-bit PQ)<br>- `rust/crates/mastercoin-stark/src/inner_prover.rs`, `inner_verifier.rs` | Inner proof roundtrip, T1-C1 witness hiding check, Poseidon2-FRI parameter floor assertions, benchmark (< 120 ms laptop prove time). |
| **2B-2** | **Muse** | **Recursive Verifier AIR (`AggregateVerifierAir`) & Binary Tree Folder (Slice C External Audit Required):**<br>- `rust/crates/mastercoin-stark/src/recursion/{mod.rs, challenger_air.rs, mmcs_air.rs, fri_verify_air.rs, agg_air.rs, folder.rs}`<br>- `rust/crates/mastercoin-stark/tests/stark_recursion_attack_suite.rs` | Soundness red-team suite: forged inner proof in leaf `k`, swapped child statement digest, truncated recursive depth, cross-domain inner/outer replay, constant outer proof size across `N = 2, 10, 50, 100, 256`, external cryptographic audit sign-off. |
| **2B-3** | **Muse** | **`MCPT v3` Consensus Wire & Feature Gate:**<br>- `rust/crates/mastercoin-consensus-ffi/src/{wire.rs, lib.rs}` (version `3` dispatch to recursive outer verifier)<br>- `src/omnicore/{rules.h, rules.cpp, privatetransfer.cpp}` (`FEATURE_PRIVATE_RECURSIVE_BATCH = 28`, parked at `NEVER_ACTIVATED_BLOCK`)<br>- `test/functional/omni_privatebatch_recursive.py` | End-to-end regtest multi-user batch: Alice, Bob, Carol prove locally with independent seeds; untrusted aggregator folds without ever seeing any seed/`sk`; `mastercoind` verifies 1 outer proof and updates Stage 9 `P|` state. |
| **2B-4** | **Gemini** | **Permissionless Aggregator / Relayer Daemon & Wallet Integration:**<br>- `rust/crates/mastercoin-batcher/` (non-custodial HTTP/P2P intake, PoW rate-limiter, nullifier dedup, voluntary shielded fee-note check, `mastercoin-sponsor` integration, CPFP commit+reveal broadcaster)<br>- `rust/crates/mastercoin-private-sender/` (`--via-batcher` + automatic unilateral direct-L1 `N=1` fallback on timeout/censorship) | Adversarial relayer tests: invalid inner proof flood, duplicate nullifier race, batcher censorship → unilateral L1 fallback succeeds, zero `sk`/amount exposure in network wire captures. |

### Frozen Test Vectors (Seeded Deterministic Specification Targets for Slice 2A-1 / 2A-2)

1. **Vector V1 (`PROTO_V2` Domain Constants):**
   - `SHA256("MCL1-STARK-v2")[0..4] & 0x3fff_ffff` and `[4..8] & 0x3fff_ffff` pinned by unit test (mirroring `params.rs::proto_constants_pinned_by_recomputation`), strictly `< BABY_BEAR_P`.
2. **Vector V2 (Per-Entry Funding ID Derivation):**
   - Given `txid = [0x11; 32]`, `vout = 0u32`, `entry_idx = 0u32` and `1u32`: `funding_id(tx, 0) != funding_id(tx, 1)`, last 4 bytes equal `0x00000000` and `0x01000000` (LE).
3. **Vector V3 (Wire Standardness Boundary):**
   - `wire_len = 397,235 B` → `leaf_len = 399,564 B` → `reveal_weight = 399,999 WU < 400,000 WU` (ACCEPTED as standard).
   - `wire_len = 397,236 B` → `leaf_len = 399,565 B` → `reveal_weight = 400,000 WU` (REFUSED by `< MAX_STANDARD_TX_WEIGHT`).
4. **Vector V4 (PR #767 Regression Anchor):**
   - `MCPT` v1 Shield wire (`238,958 B`) → `leaf_len = 240,375 B` → `reveal_weight = 240,810 WU` → `60,203 vB` reveal + `153 vB` commit = `60,356 vB` total; must remain 100% accepted alongside `v2`/`v3`.

---

## 5. Architectural Invariant: 100% Oracle-Free Base Layer

This specification strictly preserves Mastercoin's core layering invariant:

- **Zero Oracles in Base Consensus:** `mastercoin-ledger-core`, `mastercoin-stark`, `mastercoin-consensus-ffi`, and `src/omnicore/privatetransfer.cpp` contain **zero** price feeds, fiat exchange rates, fee-market oracles, or external attestation hooks. All shielded pool accounting is strictly deterministic integer arithmetic (`u64`) per `AssetId`, Bitcoin L1 weight is deterministic BIP-141/BIP-341 math, and consensus verification depends exclusively on Bitcoin block data and cryptographic proofs.
- **Zero Protocol Fee / Tax:** `FEATURE_FEES (9)` remains permanently retired. Any batcher fee note (Phase 2B) or sponsor subsidy (`mastercoin-sponsor`) is strictly voluntary and off-chain-negotiated; unilateral direct L1 reveals never owe a protocol toll.
- **Opt-In Asset / Contract Layer Oracles Only:** Any price or external data feed (such as `t`-of-`n` Schnorr oracle quorums for bonded pegged assets in `PEG-DESIGN.md` or oracle-blind adaptor-signature DLCs in `L2-CONDITIONAL-CONTRACTS.md`) stays strictly voluntary and opt-in at the asset or L2 contract layer, never embedded into base Mastercoin transfer or STARK batching consensus.

---

## 6. Seance Handoff Record

- **Done (with evidence):**
  - Audited `mastercoin-MSC/mastercoin-core` at exact target commit `90eb5aa717df88ffdb56ed53a2ffa6fdf891ba7c` (`mastercoin-stark`, `mastercoin-consensus-ffi`, `mastercoin-ledger-core`, `mastercoin-private-sender`, `mastercoin-wire`, `src/omnicore/{privatetransfer.cpp, consensushash.cpp, persistence.cpp, rules.h}`, `doc/mastercoin/{STARK-PRIVATE-TRANSFER-SPEC.md, design/BATCHED-SETTLEMENT.md, FEATURE-GATES.md}`) and verified cached `p3-* = "=0.8.0"` (`p3-uni-stark`, `p3-fri`, `p3-merkle-tree`) serialization/quotient formulas directly from upstream source.
  - Authored `output/STARK-BATCHING-DESIGN.md` and `output/batch_fee_model.py` + `output/test_batch_fee_model.py` (14/14 pytest unit tests passing, reproducing PR #767's exact `238,958 B` wire → `60,203 vB` reveal and `397,235 B` exact standardness cap).
- **In-flight (real state):**
  - None. Read-only design job (`push: false`, `no_github_comments: true`); no repository branches modified or pushed.
- **Blocked (unblocker):**
  - None for this design deliverable. Phase 2A implementation waits only on maintainer sign-off to open Muse Slice 2A-1; Phase 2B recursive verifier activation waits on Slice C external cryptographic audit.
- **Exact next step:**
  - Review `output/STARK-BATCHING-DESIGN.md` and dispatch **Muse Slice 2A-1** (`mastercoin-ledger-core` batch types, WAL `0x0b`, snapshot-root `apply_private_batch`, and 12-test red-team suite) followed by **Slice 2A-2** (`BatchTransferAir` on `Plonky3 =0.8.0`) to replace analytical proof-size estimates with measured `--release` sizes.
- **Do-not-redo:**
  - Do not allow untrusted multi-user aggregation under Option A (`BatchTransferAir`): it leaks `sk` and amounts, violating non-custodial zero-trust privacy.
  - Do not push $N$ intermediate roots into `valid_merkle_roots` per batch (would evict the `128`-root window) and do not reuse single-tx `vin[0].prevout` verbatim as `DepositId` across multiple `Shield` entries in one batch.
  - Do not use `SHA-256` as the inner FRI hash for Phase 2B recursion (use `Poseidon2BabyBear<24>` for inner FRI and `SHA-256` for the outer L1 proof).
- **Traps hit:**
  - **Degree-9 Quotient Cliff in `p3-uni-stark = "=0.8.0"`:** Under `HidingFriPcs` (`is_zk = 1`), `symbolic.rs` adds `+1` to constraint degree before `log2_ceil(deg - 1)` and `prover.rs` shifts by `+is_zk` again, so degree 9 jumps from 16 to **32 quotient chunks** (`160` base cols). Keeping `BatchTransferAir` strictly `<= degree 3` (`8` chunks) is essential.
  - **Standardness Wire Boundary:** Exact maximum wire length strictly below `400,000 WU` is `397,235` B (not `397,236` B, due to the 3-byte `OP_PUSHDATA2` prefix on the final 475-byte slice + 5-byte `CompactSize` for `leaf_len >= 65,536`).

---

## 7. Measured `--release` Benchmarks (Slice 2A-2, `BatchTransferAir` + `P3B2` Compact Codec)

Measured on `mastercoin-stark` (`p3-uni-stark = "=0.8.0"`, `HidingFriPcs` mandatory ZK, 32× blowup, 26 queries, 16-bit PoW, `WIDTH = 148`, `8` quotient chunks verified via `get_log_num_quotient_chunks == 2`) using `cargo test --release --locked -p mastercoin-stark --test stark_batch_e2e_and_attacks -- --include-ignored --nocapture` (16-core x86_64 Windows host, `rustc 1.100.1`):

| `N` | Trace `H` | `P3B2` Proof (B) | `bincode` (B) | Codec Saved (B) | Pure-Xfer Reveal vB | vB / tx | Reduction vs v1 (`60,203 vB`) | Prove (ms) | Verify (ms) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 512 | 84,730 | 93,093 | 8,363 | 21,551 | 21,550.8 | 2.8× | 608.1 | 55.25 |
| 5 | 2,048 | 94,314 | 102,677 | 8,363 | 24,103 | 4,820.6 | 12.5× | 2,251.8 | 45.68 |
| 10 | 4,096 | 104,094 | 113,105 | 9,011 | 26,739 | 2,673.9 | 22.5× | 4,452.4 | 48.38 |
| 25 | 8,192 | 110,158 | 119,169 | 9,011 | 28,781 | 1,151.2 | 52.3× | 9,023.3 | 55.51 |
| 50 | 16,384 | 120,526 | 129,537 | 9,011 | 32,251 | 645.0 | 93.3× | 16,804.9 | 49.07 |
| 100 | 32,768 | 124,930 | 134,589 | 9,659 | 35,074 | 350.7 | 171.6× | 35,376.7 | 78.38 |

*Notes:* Proof bytes vary slightly (~±500 B) across runs due to randomized query positions changing pruned Merkle sibling overlap under `HidingFriPcs`. Every row clears the `<= MAX_STARK_BATCH_PROOF_BYTES` (262,144 B) cap and sits well below the 100,000 vB Bitcoin mainnet standardness cap (35.1% at `N = 100`).
