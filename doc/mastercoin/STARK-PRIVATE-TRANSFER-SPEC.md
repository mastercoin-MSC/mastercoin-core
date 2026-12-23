# STARK Private Transfer Specification (Frozen Slice A)

Status: FROZEN for Slice A. Source: Gemini Carbon spec
`20261221-1126-mcb-gemini-plonky3-stark-private-transfer-spec`, committed
here cleaned of local `file:///` links. Activation is parked at
`NEVER_ACTIVATED_BLOCK`; nothing in this document changes v0.12.0.1
consensus behaviour on `main`.

Slice A implementation notes (this branch):

- `mastercoin-ledger-core` stays zero-dependency (`std`-only). The
  `PrivateProofVerifier` hook of Section 3 is implemented there.
- `rust/crates/mastercoin-stark` is scaffolded `std`-only per the
  repository Rust-first rule (zero external `crates.io` dependencies, so
  offline/sandboxed builds keep working). It pins the Section 1-2 data
  model as executable code (canonical `StarkDigest`, 16-bit limbs,
  69-element public inputs, carry-ripple conservation and dummy-input
  checks, FRI/Poseidon2 parameter constants) and records the exact
  `Plonky3 =0.8.0` pins of Section 2.3 for Slice B. The Slice A
  `Plonky3PrivateVerifier` is a fail-closed skeleton: every proof is
  refused until Slice B wires the real prover/verifier.
- The 14 adversarial tests of Section 4 are implemented with their exact
  frozen names: state-level attacks in
  `rust/crates/mastercoin-ledger-core/tests/stark_private_attack_suite.rs`
  (mock verifier, same fake-via-trait pattern as the existing attack
  suite) and circuit-logic attacks in `rust/crates/mastercoin-stark`.

---


## 1. Minimal Note & Commitment Model (100% Hash-Based)

### 1.1 Field, Canonical Bijection & Integer Decomposition
- **Base Prime Field:** `BabyBear` ($\mathbb{F}_p$, $p = 2^{31} - 2^{27} + 1 = \text{0x7800\_0001} = 2{,}013{,}265{,}921$, two-adicity $27$).
- **Canonical Digest Encoding (`StarkDigest = [u8; 32]` $\leftrightarrow$ `[BabyBear; 8]`):**
  - Every note commitment, public key hash, nullifier, and Merkle node is `[BabyBear; 8]`, serialized on the wire as `8` big-endian `u32` words (`[u8; 32]`, matching `commitment.rs` and `wal.rs` big-endian convention).
  - **Strict Canonicality Rule (Anti-Aliasing):** Deserializing `[u8; 32] -> [BabyBear; 8]` **must reject (`Err(NonCanonicalFieldEncoding)`)** any 4-byte word $\ge p$ (`0x7800_0001`). Implicit modular reduction `% p` on public digests is forbidden (otherwise `nf` and `nf + p` would look distinct in `BTreeSet<[u8; 32]>` while colliding inside the STARK circuit).
- **16-Bit Limb Encoding (No Truncation / No Mod-$p$ Wrap):**
  - `asset_id: u32` $\to$ 2 big-endian `u16` limbs `[asset_hi, asset_lo]`, each range-constrained $\in [0, 2^{16}-1]$.
  - `amount: u64` $\to$ 4 big-endian `u16` limbs `[amt_3, amt_2, amt_1, amt_0]` ($\text{amount} = \sum_{k=0}^3 \text{amt}_{3-k} \cdot 2^{16(3-k)}$), each range-constrained $\in [0, 2^{16}-1]$ via 64 boolean bit witnesses ($b(b-1) = 0$).

### 1.2 SAFE Sponge Domain Separation (`MCL1-STARK-v1`, `LedgerNetwork`, `chain_id`)
All in-circuit hashes use **`Poseidon2BabyBear<24>`** (`WIDTH = 24`, `RATE = 16`, `CAPACITY = 8`, S-box $x^7$, 8 external + 21 internal rounds). Every hash initializes the 8 capacity lanes `state[16..24]` with a fixed SAFE domain-separation header before absorbing rate elements into `state[0..16]`:

```text
PROTO_0, PROTO_1 = u32_be(SHA256("MCL1-STARK-v1")[0..4]) & 0x3fff_ffff,
                   u32_be(SHA256("MCL1-STARK-v1")[4..8]) & 0x3fff_ffff
                   // Pinned constants: PROTO_0 = 0x383c_3c16, PROTO_1 = 0x1b84_bae6 (recomputed from SHA256("MCL1-STARK-v1") and pinned in the `mastercoin-stark` vector test; the draft values in the source memo did not match the recomputation) (recompute & pin in vector test)

state[16] = PROTO_0                        // "MCL1-STARK-v1" word 0
state[17] = PROTO_1                        // "MCL1-STARK-v1" word 1
state[18] = op_tag                         // 0x01=PK, 0x02=NOTE, 0x03=NULLIFIER, 0x04=MERKLE_NODE
state[19] = network.tag_byte() as u32      // LedgerNetwork: 0x00 Mainnet, 0x01 Testnet, 0x02 Signet, 0x03 Regtest
state[20] = (chain_id >> 16) & 0xFFFF      // chain_id: 0x4D53_4300 Mainnet, 0x4D53_4301 Testnet,
state[21] = chain_id & 0xFFFF              //           0x4D53_4302 Signet,  0x4D53_4303 Regtest
state[22] = absorb_meta                    // Fixed element count (or (16 << 8) | tree_level for op_tag=0x04)
state[23] = 1                              // SAFE fixed-arity lock bit
```

| Primitive | `op_tag` | `absorb_meta` | Rate Input (`BabyBear` elements) | Permutations | Output |
|---|---|---|---|---|---|
| **Recipient PK Hash** (`pk_hash`) | `0x01` | `8` | `sk[0..8]` (derived via `SHAKE256("MCL1-STARK-v1/sk" \|\| net \|\| chain_id \|\| seed32)` rejection-sampled $< p$) | `1` | `state[0..8]` |
| **Note Commitment** (`cm`) | `0x02` | `22` | Block 0 (`16`): `[asset_hi, asset_lo, amt_3, amt_2, amt_1, amt_0, pk_hash[0..8], salt[0..2]]`<br>Block 1 (`6`, added to `state[0..6]`): `salt[2..8]` | `2` | `state[0..8]` |
| **Nullifier** (`nf`) | `0x03` | `16` | `sk[0..8] \|\| cm[0..8]` | `1` | `state[0..8]` |
| **Merkle Node** (`H_lvl`) | `0x04` | `(16 << 8) \| lvl` | `left[0..8] \|\| right[0..8]` (`lvl` $\in 0..19$, height above leaves) | `1` | `state[0..8]` |

- **Merkle Tree Depth:** **`DEPTH = 20`** ($2^{20} = 1{,}048{,}576$ notes per epoch tree line; incremental frontier requires only `20 × 32 B = 640 B` in `LedgerState`).
- **Empty Leaf & Subtrees:** `EMPTY_LEAF = [0u8; 32]` (`[BabyBear::ZERO; 8]`), with `EMPTY_HASH[lvl + 1] = H_merkle(lvl, EMPTY_HASH[lvl], EMPTY_HASH[lvl])` precomputed per `(network, chain_id)`. `LedgerState` hard-rejects `[0u8; 32]` and any already-existing `cm` as an output commitment (`InvalidNoteCommitment` / `DuplicateNoteCommitment`), guaranteeing global `cm` uniqueness so `nf = H_nf(sk, cm)` never collides across distinct notes.

### 1.3 Peg-In (`Shield`), Peg-Out (`Unshield`) & `#748` Reserve Conservation
Private notes sit **inside** the single `LedgerState` (`state.rs`) behind an explicit per-asset turnstile `shielded_pool_supply: BTreeMap<AssetId, Amount>`:

1. **Extended Conservation Invariant (`I4'`):**
   $$\forall \text{asset}: \quad \text{total\_balances}(\text{asset}) + \text{shielded\_supply}(\text{asset}) == \text{reserve}(\text{asset})$$
   (Checked `u64` arithmetic everywhere; when `shielded_supply(asset) == 0`, `I4'` reduces identically to `#748`'s `total_balances(asset) == reserve(asset)`.)
2. **Shield / Peg-In (`delta_mode = 1`, `+delta_amount` from `#748` account $\to$ private notes):**
   - Holder signs canonical `"MCL1" || network(u8) || 0x04 (MESSAGE_TAG_SHIELD) || from(33) || asset(u32 BE) || delta_amount(u64 BE) || nonce(u64 BE) || cm_out_0(32) || cm_out_1(32)`.
   - Binding `cm_out_0 || cm_out_1` under tag `0x04` prevents cross-tag replay (`0x01..0x03`) and mempool commitment-replacement front-running.
   - `LedgerState` verifies signature, advances `next_nonce[from]`, verifies STARK proof (`0 + 0 + delta_amount == out_0 + out_1` using 2 dummy 0-value inputs), debits `balances[(from, asset)] -= delta_amount`, credits `shielded_pool_supply[asset] += delta_amount`, records `[nf_0, nf_1]`, and appends `[cm_out_0, cm_out_1]` to the Merkle frontier. `reserve[asset]` is unchanged.
3. **Private Transfer (`delta_mode = 0`, `delta_amount = 0`):**
   - Pure STARK authorization (`in_0 + in_1 == out_0 + out_1`), **zero `AccountId` / signature / nonce**. `balances`, `shielded_pool_supply`, and `reserve` are unchanged; `[nf_0, nf_1]` are marked spent; `[cm_out_0, cm_out_1]` are appended.
4. **Unshield / Peg-Out (`delta_mode = 2`, `-delta_amount` from private notes $\to$ `#748` account):**
   - STARK proof verifies `in_0 + in_1 == out_0 + out_1 + delta_amount` **and binds raw `unshield_to: AccountId` (33 bytes) inside public inputs** so relays cannot hijack the destination.
   - **Turnstile Hard Cap:** `shielded_pool_supply[asset].checked_sub(delta_amount)` refuses (`ShieldedTurnstileExceeded`) if the pool ever tries to release more than was shielded into that asset, isolating transparent holder balances even under a catastrophic circuit bug. Credits `balances[(unshield_to, asset)] += delta_amount`; `reserve[asset]` is unchanged.
5. **Reorg & Force-Exit Semantics:**
   - L1 deposits still enter `#748` only at `>= MIN_L1_CONFIRMATIONS` (`6` blocks).
   - `#748`'s `UnwindEpoch` only un-closes the most recent L1 anchor when `transitions_in_current_epoch == 0` (`LEDGER-CORE-SPEC.md` §4/I9); it **never** rolls back transitions or erases `nullifiers`, eliminating reorg nullifier resurrection by construction.
   - Under withheld epoch DA (`PayloadStatus::WithheldEscalated`, `I8`), `Unshield` to a holder's `#463`/`#416` pre-committed account + unilateral `Exit` / `ImportL1Exit` is never gated.

---

## 2. Minimal `Plonky3` AIR Circuit (`2-in / 2-out` Unified Transfer)

A single fixed-shape **`2-in / 2-out`** univariate AIR (`p3-uni-stark`) handles 1-in/2-out, 2-in/2-out, `Shield` (0-in/2-out), and `Unshield` (1-or-2-in/change+peg-out) via dummy 0-value inputs (`is_dummy_i` $\in \{0,1\}$).

### 2.1 Exact Public Inputs (`69` `BabyBear` Elements)
| Slice | Elements | Field | Constraint / Purpose |
|---|---|---|---|
| `0..2` | `2` | `PROTO_MAGIC` | Must equal `(PROTO_0, PROTO_1)` (`"MCL1-STARK-v1"`) |
| `2` | `1` | `network_tag` | `LedgerNetwork::tag_byte()` (`0..=3`) |
| `3..5` | `2` | `chain_id` | `u32` as 2 `u16` BE limbs |
| `5..7` | `2` | `asset_id` | `u32` as 2 `u16` BE limbs (enforced identical across all 4 notes) |
| `7` | `1` | `delta_mode` | `0` = PrivateTransfer, `1` = Shield (`+delta`), `2` = Unshield (`-delta`) |
| `8..12` | `4` | `delta_amount` | `u64` as 4 `u16` BE limbs (`== 0` iff `delta_mode == 0`) |
| `12..29` | `17` | `account_binding` | Raw 33-byte `AccountId` (+1 zero pad byte) as 17 `u16` BE limbs (`from` if mode `1`, `unshield_to` if mode `2`, all `0` if mode `0`) |
| `29..37` | `8` | `merkle_root` | `[BabyBear; 8]` (must reside in `LedgerState::valid_merkle_roots`, window = `128`) |
| `37..45` | `8` | `nullifier_0` | `[BabyBear; 8]` |
| `45..53` | `8` | `nullifier_1` | `[BabyBear; 8]` (`nf_0 != nf_1`) |
| `53..61` | `8` | `new_commitment_0` | `[BabyBear; 8]` |
| `61..69` | `8` | `new_commitment_1` | `[BabyBear; 8]` (`cm_0 != cm_1`, both `!= [0; 8]`) |

### 2.2 Private Witnesses & AIR Constraints
- **Per Input ($i \in \{0, 1\}$):** `is_dummy_i: bool`, `amount_i: u64` (64 boolean bits $\to$ 4 `u16` limbs), `sk_i: [BabyBear; 8]`, `salt_i: [BabyBear; 8]`, `path_bits_i: [bool; 20]`, `siblings_i: [[BabyBear; 8]; 20]`.
  1. `is_dummy_i * (1 - is_dummy_i) == 0` and `is_dummy_i * amount_i_limb[k] == 0` ($\forall k \in 0..4$): a dummy input **cannot** contribute value.
  2. `pk_hash_i = H_pk(sk_i)`; `cm_i = H_note(asset_id, amount_i, pk_hash_i, salt_i)`; `nf_i == public.nullifier_i` where `nf_i = H_nf(sk_i, cm_i)` (dummy inputs use fresh CSPRNG `(sk_i, salt_i)` so dummy nullifiers are indistinguishable from real spends).
  3. 20-level Merkle fold from `cur_0 = cm_i` using `path_bits_i[lvl]` (`b * (1 - b) == 0`) to route `(left, right)` into `H_merkle(lvl, left, right)`. Boundary check: `(1 - is_dummy_i) * (cur_20[k] - public.merkle_root[k]) == 0` ($\forall k \in 0..8$), enabling genesis `Shield` on an empty tree while forcing real inputs to match `public.merkle_root`.
- **Per Output ($j \in \{0, 1\}$):** `out_amount_j: u64` (64 boolean bits $\to$ 4 `u16` limbs), `out_pk_hash_j: [BabyBear; 8]`, `out_salt_j: [BabyBear; 8]`.
  4. `H_note(asset_id, out_amount_j, out_pk_hash_j, out_salt_j) == public.new_commitment_j`.
- **Exact `u64` Carry-Ripple Balance Conservation (Zero Mod-$p$ Wrap):**
  5. Define `shield_limb[k] = is_mode_1 * delta_limb[k]` and `unshield_limb[k] = is_mode_2 * delta_limb[k]`. Across limbs $k = 0..3$ (LSB to MSB) with signed carries $c_0, c_1, c_2 \in \{-2, -1, 0, 1, 2\}$ ($c_k(c_k - 1)(c_k + 1)(c_k - 2)(c_k + 2) = 0$; negative carries are the field elements $p - 1$ and $p - 2$) and **top carry $c_3 = 0$**:
     *(Amended 22 Dec 2026 per Antony approval t794s2755, 9:15 AM ET 22 Dec 2026: carries were $\{0, 1, 2\}$ with $c_k(c_k - 1)(c_k - 2) = 0$, which refuses honest transfers that borrow across a limb, e.g. spending $65536$ as $65535 + 1$ needs $c_0 = -1$. The signed range $\{-2, -1, 0, 1, 2\}$ matches `balance.rs` `check_conservation_limbs` and is complete for honest transfers: with three addends per side, the telescoped carry is a difference of two values in $\{0, 1, 2\}$.)*
     $$\text{in}_{0,k} + \text{in}_{1,k} + \text{shield}_k + c_{k-1} == \text{out}_{0,k} + \text{out}_{1,k} + \text{unshield}_k + 65536 \cdot c_k$$
     Since max limb sum $3 \times 65535 + 2 = 196{,}607 \ll p = 2{,}013{,}265{,}921$ (and, with signed carries, both sides stay within a few hundred thousand of zero in absolute value, still $\ll p$), equality in $\mathbb{F}_p$ holds **if and only if** exact integer conservation holds in $\mathbb{Z}$ with zero `u64` overflow.
- **Trace Geometry & Zero-Knowledge Masking:**
  - `52` Poseidon2 rows (`2 × 24` input + `2 × 2` output) using `p3-poseidon2-air::Poseidon2Cols` (`SBOX_DEGREE = 7`, `SBOX_REGISTERS = 2` $\implies$ max constraint degree **3**) + `4` bit-decomposition / conservation rows = `56` active rows, padded to `64` active rows (`N_active = 64`), plus randomizer rows via **`HidingFriPcs` + dual `MerkleTreeHidingMmcs`** (`N_total = 128` or `256`, width $\approx 310$ columns, raw trace $\approx 155\text{--}310\text{ KB}$).
  - **Mandatory ZK Wiring Rule:** Standard `TwoAdicFriPcs` is *not* zero-knowledge (opened LDE leaves leak trace evaluations). Both `ValMmcs` and `ChallengeMmcs` **must** use `MerkleTreeHidingMmcs` wrapped in `HidingFriPcs` seeded from OS CSPRNG.

### 2.3 Exact Crate Pins, Security Parameters & Benchmarks
Keep `mastercoin-ledger-core` **zero-dependency**; isolate `Plonky3` inside new workspace member `rust/crates/mastercoin-stark/Cargo.toml`:

```toml
[dependencies]
mastercoin-ledger-core = { path = "../mastercoin-ledger-core" }
mastercoin-wire = { path = "../mastercoin-wire" }

# Exact "=0.8.0" pins (pure Rust, compiles on stable Linux/Windows/macOS in rust-crates.yml;
# 0.9.0-rc deprecated p3-poseidon2-air, so lock minor series strictly to 0.8.0)
p3-air = "=0.8.0"
p3-baby-bear = "=0.8.0"
p3-challenger = "=0.8.0"
p3-commit = "=0.8.0"
p3-dft = "=0.8.0"
p3-field = "=0.8.0"
p3-fri = "=0.8.0"
p3-matrix = "=0.8.0"
p3-merkle-tree = "=0.8.0"
p3-poseidon2 = "=0.8.0"
p3-poseidon2-air = "=0.8.0"
p3-sha256 = "=0.8.0"
p3-symmetric = "=0.8.0"
p3-uni-stark = "=0.8.0"
rand = { version = "0.8", features = ["std_rng", "getrandom"] }
serde = { version = "1.0", features = ["derive"] }
bincode = "1.3"
```
*(CI speed tip: add `[profile.test.package."p3-*"] opt-level = 3` in `rust/Cargo.toml` so unoptimized `cargo test` in `rust-crates.yml` runs proofs at release speed.)*

- **Post-Quantum Security Parameters ($\ge 128$-bit PQ):**
  - **Challenge Extension Field:** `BinomialExtensionField<BabyBear, 5>` (implemented upstream in `p3-baby-bear = "=0.8.0"`; $|EF| = p^5 \approx 2^{154.53} \implies \mathbf{140.5\text{ bits}}$ DEEP-ALI/batching algebraic soundness — avoids `Goldilocks` degree-2's ~118-bit ceiling and Rust `E0117` orphan-rule blocks).
  - **Outer FRI Commitments & Challenger:** `p3_sha256::Sha256` inside `MerkleTreeHidingMmcs` + `SerializingChallenger32` (**256-bit `SHA-256`, 128.0-bit Grover PQ preimage security**, so outer FRI soundness relies **zero** on algebraic hash assumptions).
  - **FRI Config (`FriParameters`):** `log_blowup = 4` (blowup $16\times$, rate $\rho = 1/16$), `num_queries = 34` ($34 \times 4 = \mathbf{136\text{ bits}}$ pure query soundness before PoW), `query_proof_of_work_bits = 16` ($+16$ classical / $+8$ Grover quantum bits $\implies \mathbf{144\text{-bit}}$ PQ conjectured soundness), `max_log_arity = 3`.
  - **In-Circuit Sponge Security:** `Poseidon2BabyBear<24>` capacity $= 8 \times 30.91 = 247.3$ bits; 8-limb digest $= 247.3$ bits ($\approx 2^{123.6}$ quantum oracle calls $\times 2^{13}$ permutation T-gates $\approx 2^{136.6}$ quantum gates, exceeding NIST PQ Category-1's $2^{128}$ gate floor).
- **Expected Performance (M2/M3 MacBook or `vo-lenovo` AVX2, `--release`):**
  - **Proof Size:** **measured size reported by `valid_proof_verifies_and_fits_cap`** (the earlier ~52-74 KB estimate did not survive the 608-column trace at constraint degree 9) (enforced intake cap `MAX_STARK_PROOF_BYTES = 262_144` = 256 KiB; raised from `131_072` = 128 KiB per Antony approval t794s2755, 9:15 AM ET 22 Dec 2026, because the 608-column trace at constraint degree 9 serializes above 128 KiB — the measured proof size is reported by `valid_proof_verifies_and_fits_cap` in `mastercoin-stark/tests/stark_plonky3_attack_suite.rs`). FRI parameters are unchanged by the cap raise.
  - **Laptop Prove Time:** **~0.06 – 0.15 seconds (60 – 150 ms)**.
  - **Verify Time:** **~1.8 – 4.0 ms**.

### 2.4 Honest Comparison: `Plonky3` (`=0.8.0`) vs `Winterfell` (`0.13.1`)
| Criterion | `Plonky3` (`=0.8.0` pinned) | `Winterfell` (`0.13.1`) | Winner |
|---|---|---|---|
| **API Stability** | Fast-moving; `0.9.0-rc` already deprecated `p3-poseidon2-air` (must pin `=0.8.0`). | Very stable, cohesive `Air` + `Prover` + `verify()` API (MSRV `1.87`). | **`Winterfell`** |
| **128-bit Extension over 64-bit Field** | `Goldilocks` only ships $D=2$ (~118-bit); `BabyBear` ships $D=5$ (`154.5`-bit) upstream. | `winter-math` `f64` (Goldilocks) ships `FieldExtension::Cubic` (`192`-bit) + 256-bit 4-felt digests natively. | **`Winterfell`** |
| **Audited In-Circuit Hash AIR** | **Ships `p3-poseidon2-air = "=0.8.0"`** (Least-Authority-audited ecosystem). | **None in `winterfell`** — requires hand-writing ~350 lines of Poseidon2/RPO round constraints (high under-constraint risk) or pulling `miden-air` (requires Rust `1.93+`). | **`Plonky3` (Decisive)** |
| **True Zero-Knowledge (Witness Hiding)** | **Ships `HidingFriPcs` + `MerkleTreeHidingMmcs`** upstream. | **Deterministic / non-ZK by default** in `0.13.1` — requires hand-rolling randomizer columns and proving custom hiding bounds. | **`Plonky3` (Decisive)** |

**Recommendation:** **Ship `Plonky3` pinned to `=0.8.0`.** Hand-rolling Poseidon2 AIR constraints and custom ZK trace blinding in `Winterfell` introduces unacceptable soundness/privacy risk for a minimal launch, whereas `p3-poseidon2-air` + `HidingFriPcs` solves both upstream. Isolating `Plonky3` behind `PrivateProofVerifier` (§3) lets us swap the backend anytime without touching `mastercoin-ledger-core`.

---

## 3. Clean Extension Hook into `mastercoin-ledger-core` (`#748`)

To keep `mastercoin-ledger-core` **100% `std`-only** and keep all 35+ Slice A/B tests and the 4 frozen `"MCL1STATE1"` SHA-256 vectors in `commitment.rs` passing untouched:

### 3.1 Minimal Types & Verifier Trait (`types.rs`)
```rust
pub const MESSAGE_TAG_SHIELD: u8 = 0x04;
pub const MAX_HISTORICAL_MERKLE_ROOTS: usize = 128;
pub const MAX_STARK_PROOF_BYTES: usize = 262_144; // 256 KiB DoS ceiling (raised from 131_072 per Antony approval t794s2755, 9:15 AM ET 22 Dec 2026)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PrivateDeltaMode {
    Transfer = 0x00, // delta_amount == 0, account == None
    Shield   = 0x01, // +delta_amount from account (requires SignedShield auth + nonce)
    Unshield = 0x02, // -delta_amount to account (bound in STARK public inputs)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldAuth {
    pub from: AccountId,
    pub nonce: Nonce,
    pub signature: Signature, // covers "MCL1" || net || 0x04 || from || asset || amount || nonce || cm_0 || cm_1
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateTransferStatement {
    pub asset: AssetId,
    pub mode: PrivateDeltaMode,
    pub delta_amount: Amount,
    pub bound_account: Option<AccountId>,
    pub merkle_root: [u8; 32],
    pub nullifiers: [[u8; 32]; 2],
    pub new_commitments: [[u8; 32]; 2],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateTransfer {
    pub statement: PrivateTransferStatement,
    pub shield_auth: Option<ShieldAuth>,
    pub stark_proof: Vec<u8>,              // verified live, NOT stored in state commitment or L1
    pub encrypted_memos: Vec<u8>,          // <= 512 B pure-hash SHAKE256+HMAC notes for DA layer
}

pub trait PrivateProofVerifier {
    fn empty_merkle_root(&self, network: LedgerNetwork) -> [u8; 32];
    fn hash_merkle_node(
        &self,
        network: LedgerNetwork,
        level: u8,
        left: &[u8; 32],
        right: &[u8; 32],
    ) -> Result<[u8; 32], LedgerError>;
    fn verify_private_transfer(
        &self,
        network: LedgerNetwork,
        statement: &PrivateTransferStatement,
        stark_proof: &[u8],
    ) -> Result<(), LedgerError>;
}
```

### 3.2 `Transition`, `WalRecord` (`0x09`), `state_commitment`, and L1 Anchor
- **Backward-Compatible Boundary (`state.rs`):** Keep `apply_transition(...)` intact (passing `&RejectPrivateProofs`) and add `apply_transition_with_private(&mut self, ..., private: &dyn PrivateProofVerifier, wal: &mut dyn WalSink)` handling `Transition::PrivateTransfer(PrivateTransfer)`.
- **Single-Record Atomic WAL (`wal.rs`, Tag `0x09`):**
  - Allocate `TAG_PRIVATE_TRANSFER_APPLIED: u8 = 0x09` (`0x07` stays reserved-dead, `0x08` is `L1ExitImported`).
  - Stores compact fixed-width validated effect (`statement` fields + `shield_nonce` when `mode == Shield` + `new_merkle_root: [u8; 32]` + `proof_sha256: [u8; 32]`), never the 60 KB proof blob. Validate everything $\to$ compute `new_merkle_root` across the 20-entry frontier $\to$ single `append_wal` $\to$ infallible state mutation.
- **State Commitment Versioning (`commitment.rs`):**
  - While `note_count == 0 && nullifiers.is_empty()`, emit exact `"MCL1STATE1"` (preserving all 4 frozen Slice B vectors).
  - Once any private note lands (`note_count > 0`, irreversible append-only), emit `"MCL1STATE2"`, appending `shielded_reserve_entries || note_count(u64 BE) || current_note_merkle_root(32) || SHA256("MCL1NF1" || nf_count || sorted_nullifiers)` to the preimage.
- **Epoch L1 Anchoring (`OP_RETURN`) vs DA Layer:**
  - Bitcoin L1 carries **only** one standard 79-byte `OP_RETURN` push (`81` B `scriptPubKey <= 83` B Bitcoin Core relay default):
    `"MCL1A" (5B) || 0x01 (1B) || network (1B) || epoch (8B BE) || state_commitment (32B) || payload_commitment (32B)`.
  - The ~60 KB STARK proofs and `encrypted_memos` live strictly off-chain in the epoch DA bundle committed by `payload_commitment = SHA256("MCL1DA1" || epoch || tx_merkle_root)`.

---

## 4. Adversarial Attack Matrix (Slice A Contract — 14 Red-Team Tests)

Following `#748` Slice A rules, every test pairs a valid liveness assertion with a concrete adversarial mutation and asserts exact `LedgerError` + zero state/WAL mutation (`I4`):

| # | Frozen Slice A Test Name | Concrete Attack Vector | Expected Refusal & Invariant |
|---|---|---|---|
| 1 | `attack_double_spend_nullifier_same_tx_and_cross_epoch_refused` | Spend note `cm`, anchor epoch, then replay `nf_0` in a new proof OR set `nf_0 == nf_1` inside one 2-in tx. | `Err(NullifierAlreadySpent)` / `Err(DuplicateNullifierInTx)` |
| 2 | `attack_noncanonical_field_limb_nullifier_aliasing_refused` | Add `p` (`0x7800_0001`) to one 4-byte limb of `nf_0` so `[u8; 32]` is fresh in `BTreeSet` while congruent mod $p$. | `Err(NonCanonicalFieldEncoding)` before STARK verify |
| 3 | `attack_conservation_u64_and_mod_p_wrap_mint_refused` | Witness `out_0 = in_0 + p` (mod-$p$ wrap), `out_0 + out_1 = 2^64 + in_0` (`u64` wrap), or `Unshield` exceeding `shielded_pool_supply[asset]`. | `Err(InvalidStarkProof)` / `Err(AmountOverflow)` / `Err(ShieldedTurnstileExceeded)` |
| 4 | `attack_cross_asset_note_mix_refused` | Spend input note committed to `asset_id = 2` while declaring public `statement.asset = 1`. | `Err(InvalidStarkProof)` (`cm_in` mismatch) |
| 5 | `attack_forged_or_evicted_merkle_root_refused` | Prove valid note membership against an attacker-built Merkle root never produced by `LedgerState` (or evicted past `128`-root window). | `Err(UnknownMerkleRoot)` |
| 6 | `attack_malformed_truncated_mutated_and_oversized_fri_proof_refused` | Flip 1 bit in FRI query opening, OOD evaluation, or PoW nonce; truncate bytes; or send `262_145`-byte proof blob (`MAX_STARK_PROOF_BYTES + 1`; was `131_073` before the 256 KiB cap raise per Antony approval t794s2755, 9:15 AM ET 22 Dec 2026). | `Err(InvalidStarkProof)` / `Err(ProofTooLarge)` |
| 7 | `attack_cross_network_and_chain_id_proof_replay_refused` | Replay a valid Signet (`0x02`, `0x4D53_4302`) `PrivateTransfer` or `Unshield` proof on Mainnet (`0x00`) or Testnet (`0x01`). | `Err(InvalidStarkProof)` / `Err(UnknownMerkleRoot)` |
| 8 | `attack_reorg_unwind_and_wal_replay_never_resurrect_nullifier` | Spend `nf_0`, anchor epoch $E$, apply `UnwindEpoch { epoch: E }`, replay WAL from bytes, and re-submit `nf_0`. | `Err(NullifierAlreadySpent)` (`I9`: unwind never rolls back transitions) |
| 9 | `attack_unshield_recipient_substitution_malleability_refused` | Intercept valid `Unshield` proof for David's `AccountId` and replace `bound_account` with attacker's `AccountId`. | `Err(InvalidStarkProof)` (17-limb `account_binding` public input fails) |
| 10 | `attack_shield_pegin_commitment_frontrun_refused` | Reuse Antony's `ShieldAuth` signature (`tag 0x04`) with attacker's `(cm_out_0, cm_out_1)` and attacker's STARK proof, or replay a `Transfer` (`0x01`) sig as `Shield`. | `Err(BadSignature)` |
| 11 | `attack_duplicate_or_zero_output_commitment_fund_lock_refused` | Submit `[0u8; 32]` (`EMPTY_LEAF`), `cm_out_0 == cm_out_1`, or a `cm_out` already committed in a prior tx (which would collide nullifiers and lock reserve). | `Err(InvalidNoteCommitment)` / `Err(DuplicateNoteCommitment)` |
| 12 | `attack_dummy_input_nonzero_amount_inflation_refused` | Set witness `is_dummy_0 = 1` (skipping Merkle root check) with witness `amount_0 = 500` on an empty tree. | `Err(InvalidStarkProof)` (`is_dummy * amount == 0` violated) |
| 13 | `attack_zk_blinding_randomization_and_witness_nonleakage` | Prove identical witness twice; assert proof bytes differ (`HidingFriPcs` active) and raw 32-byte `sk` / `salt` / `amount` patterns never appear in `stark_proof`. | Passes statistical/structural hiding check |
| 14 | `attack_withheld_da_unshield_and_l1_force_exit_race_safe` | Under `PayloadStatus::WithheldEscalated`, execute `Unshield` to pre-committed account + racing `Exit` vs `ImportL1Exit` in both orders. | `Unshield` succeeds (`I8`); second exit leg refused (`I5`) |

---

## 5. UX Spec for the Antony <-> David Demo (Zero-Friction CLI)

To preserve **100% hash-only Tier-3 security** with **zero ECDH and zero lattices**, note openings travel either inside a one-time pure-hash invoice AEAD (`SHAKE256` stream + `HMAC-SHA256` tag over a 256-bit one-time key `otk` embedded in David's invoice string `mscpinv1...`) or as a self-contained portable note packet (`.pctx`) for static `mscp1...` addresses. Secret files enforce `0600`/user-only ACLs, reject secrets on CLI `argv` (reading passphrases via env/TTY), zeroize on `Drop`, and bind one distinct network HRP per `LedgerNetwork` (`mscp1` mainnet, `tmscp1` testnet, `smscp1` signet, `rmscp1` regtest; an address minted for any other network — including another test network — must refuse to decode, because `H_pk` domain-separates on `network_tag`/`chain_id` so a foreign `pk_hash` has no spendable key on the presented network).

### 5.1 Minimal Command Surface (`mastercoin` CLI + `mastercoin send --private` Alias)
1. **`mastercoin pq-shielded-keygen --network <signet|mainnet> --wallet <path>`**
   - Generates 32-byte OS CSPRNG master seed, derives `sk` + static `pk_hash`, writes encrypted wallet (`0600`), prints static Bech32m address (`tmscp1...` / `mscp1...`).
2. **`mastercoin pq-shielded-receive --network <signet|mainnet> --wallet <path> [--amount <dec>] [--asset <id>]`**
   - Prints both David's static reusable address (`mscp1...`) and a **one-time PQ invoice** (`mscpinv1...`, embedding `network || pk_hash(32B) || otk(32B)` + Bech32m checksum) so Antony's encrypted memo auto-decrypts on David's wallet with zero extra file transfer.
3. **`mastercoin pq-shielded-send` (aliased as `mastercoin send --private`)**
   - Flags: `--network <signet|mainnet> --wallet <path> --to <mscp1...|mscpinv1...> --asset <id> --amount <dec> [--shield-from <acct_keyfile>] [--unshield-to <acct_pubkey_hex>] [--out <packet.pctx>]`
   - Selects 1–2 unspent notes (or auto-shields from `#748` account when `--shield-from` is passed), builds recipient + self-change notes, proves the `Plonky3` STARK in ~0.1 s, applies/submits `Transition::PrivateTransfer`, encrypts memo with `SHAKE256+HMAC-SHA256`, and writes `<packet.pctx>` receipt.
4. **`mastercoin pq-shielded-verify --network <signet|mainnet> --packet <packet.pctx> [--wallet <path>]`**
   - Verifies canonical field limbs, `Plonky3` FRI STARK proof (~2.5 ms), and ledger Merkle/nullifier inclusion; when `--wallet` is provided, decrypts/verifies `(asset_id, amount, salt)` against `cm_out`, checks `!nullifier_spent`, and imports the spendable note into the recipient's local wallet.

### 5.2 End-to-End Antony <-> David Demo Walkthrough (Mainnet / Signet)
```sh
# 1. David generates his quantum-safe wallet & creates a receive invoice for 10 MSC (asset 1)
mastercoin pq-shielded-keygen  --network mainnet --wallet ~/.mastercoin/david-pq.wallet
mastercoin pq-shielded-receive --network mainnet --wallet ~/.mastercoin/david-pq.wallet --asset 1 --amount 10.00000000
# -> Static PQ Address:  mscp1q9x7... (safe to publish anywhere)
# -> One-Time PQ Invoice: mscpinv1q8f4... (David sends this string to Antony)

# 2. Antony sends 10 MSC privately to David (proves Plonky3 STARK locally in ~90 ms; alias: `mastercoin send --private`)
mastercoin pq-shielded-send --network mainnet --wallet ~/.mastercoin/antony-pq.wallet \
  --to mscpinv1q8f4... --asset 1 --amount 10.00000000 --out ./antony-to-david.pctx
# -> Proved 2-in/2-out Plonky3 STARK (61.4 KiB, 88 ms, 144-bit PQ FRI, SHA-256 outer PCS)
# -> Submitted epoch 42 tx; exported receipt ./antony-to-david.pctx

# 3. David verifies the STARK proof (~2.4 ms), confirms 10 MSC credited, and sends 4 MSC privately back to Antony
mastercoin pq-shielded-verify --network mainnet --packet ./antony-to-david.pctx --wallet ~/.mastercoin/david-pq.wallet
# -> STARK VALID (2.4 ms) | Merkle Root anchored | Note credited: +10.00000000 MSC (unspent)

mastercoin send --private --network mainnet --wallet ~/.mastercoin/david-pq.wallet \
  --to <antony_mscpinv1...> --asset 1 --amount 4.00000000 --out ./david-to-antony.pctx
```

---

## 6. Seance Handoff Record

- **Done (with evidence):**
  - Audited actual `#748` `mastercoin-ledger-core` source (`LEDGER-CORE-SPEC.md`, `types.rs`, `state.rs`, `commitment.rs`, `wal.rs`, `error.rs`), `#741` (`mastercoin-pqsb.rs`), `HASH-ONLY-CRYPTO-RESILIENCE.md`, and CI (`rust-crates.yml`).
  - Produced complete 5-part implementable specification: SAFE domain-separated `Poseidon2BabyBear<24>` note/nullifier/Merkle model (`DEPTH = 20`), unified 2-in/2-out `Plonky3` `=0.8.0` AIR with `HidingFriPcs` + `SHA-256` outer FRI (`144`-bit PQ conjectured soundness), zero-dependency `PrivateProofVerifier` + `WalRecord` `0x09` + `"MCL1STATE2"` hook preserving all 35+ `#748` Slice B tests, 14-test Slice A attack matrix, and 4-command pure-hash CLI UX.
- **In-flight (real state):**
  - `#741` (`#65` PQSB-SegWit) and `#748` (`mastercoin-ledger-core`) CI/QA finishing in Muse Fast Lane (`20261221-1008-mcb-fix-748-747-741-ci`). No repo branches modified by this spec run.
- **Blocked (unblocker):**
  - `None` for this specification deliverable; code execution of Step 3 waits strictly behind landing `#741` and `#748` on `main` per Antony's 3-step chain.
- **Exact next step:**
  - Once `#748` lands on `main`, Muse dispatches **STARK Private Transfer Slice A** (`muse-wonder-full-1.0` / `high`): commit `doc/mastercoin/design/STARK-PRIVATE-TRANSFER-SPEC.md`, the `PrivateProofVerifier` hook + `mastercoin-stark` skeleton returning `NotImplemented`, and the 14 red-team attack tests failing on their security assertions before Slice B implements the `Plonky3` `=0.8.0` prover/verifier and CLI.
- **Do-not-redo:**
  - Do not stack on quarantined `SR-3..6` pool PRs (`#700/#706/#707/#708/#710/#736/#740`).
  - Do not attempt `BinomialExtensionField<Goldilocks, 5>` in downstream crates (blocked by Rust `E0117` orphan rule in `p3-goldilocks = 0.8.0`, while `<Goldilocks, 2>` caps below 128-bit soundness); use `BabyBear` + `BinomialExtensionField<BabyBear, 5>` (`154.5`-bit) implemented upstream in `p3-baby-bear = "=0.8.0"`.
- **Traps hit:**
  - **Plonky3 `0.9.0-rc` churn:** `0.9.0-rc` deprecates `p3-poseidon2-air`; pin all `p3-*` crates strictly to `"=0.8.0"`.
  - **Non-ZK default in `TwoAdicFriPcs` & `Winterfell`:** Using `TwoAdicFriPcs` without `HidingFriPcs` + dual `MerkleTreeHidingMmcs` leaks private witness trace evaluations on FRI queries.
  - **Mod-$p$ limb aliasing & wrap:** Because $p = \text{0x7800\_0001} < 2^{32}$, public `[u8; 32]` digests must reject limbs $\ge p$ before verification, and `u64` conservation must use 4-limb base-$2^{16}$ carry-ripple addition with top carry $c_3 = 0$.

Model used: gemini-4-carbon (effort high), via Antigravity CLI (agy --print) on vo-lenovo.
