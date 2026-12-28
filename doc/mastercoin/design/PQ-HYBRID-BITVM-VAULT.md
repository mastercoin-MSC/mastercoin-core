# Post-Quantum Hybrid BitVM Vault & Peg-Bond Verification Design

**Status:** Design specification (post-v2 R&D track — no consensus changes on `main`; all pegged-currency L1 rules remain parked at `NEVER_ACTIVATED_BLOCK`).  
**Companion specs:** [`../PEG-DESIGN.md`](../PEG-DESIGN.md) (issue #38), [`../BITVM-BRIDGE.md`](../BITVM-BRIDGE.md), [`../BITVM-WATCHER-DESIGN.md`](../BITVM-WATCHER-DESIGN.md) (issue #59), [`../HASH-ONLY-CRYPTO-RESILIENCE.md`](../HASH-ONLY-CRYPTO-RESILIENCE.md) (issue #271), [`FORCE-EXIT.md`](FORCE-EXIT.md) (issue #306).

---

## 1. Problem Statement: Three Walls in Existing BTC Peg Vaults

Prototyping the stock-Script BTC bond vault for issue #38 (24/24 P2WSH & P2TR tests, Dec 2026; closed reference draft #428) and surveying deployed BitVM bridges ([`../BITVM-BRIDGE.md`](../BITVM-BRIDGE.md) §1–§2) exposed three distinct engineering walls:

1. **Stock-Script Collusion Residual (`#38` / `#428`):** Without covenants or optimistic fraud proofs, a BTC vault with an issuer and a `3-of-5` arbiter set delays and claws back unilateral early spends, **but cannot stop a colluding issuer + arbiter quorum from spending the BTC**. Fixed-denomination tranches and in-block issuance freezes bound and expose the theft; stock Script alone cannot prevent it.
2. **BitVM2 Dispute-Cost Floor vs. BitVM3 Storage Wall:**
   - **BitVM2** (chunked Groth16 in Tapscript) upgrades ongoing `3-of-5` custody trust to `1-of-N` setup + `1-of-N` challenger, but measured mainnet disputes cost **~14.9M sats (~US\$14k–\$16k)** across non-standard transactions requiring direct mining-pool relay deals ([`../BITVM-BRIDGE.md`](../BITVM-BRIDGE.md) §1.1, §6). That prices out small vaults and narrows the challenger set to well-funded operators.
   - **Raw BitVM3** (Boolean-garbled Groth16 verifier) drops on-chain `Disprove` witnesses to ~93–200 B (**~US\$5–\$10**, standard transactions), but inflates off-chain setup/storage to **~40.5 GiB per honest instance and terabytes under cut-and-choose**, while its original RSA-based label propagation suffered published cryptanalysis (Eagen / Fairgate, ePrint 2025/1291).
3. **Quantum Fragility of `P2TR` and Pairing-Based Witness Encryption (`BABE`):**
   - **BABE / Argo MAC** (Garg et al., Jan 2026) shrinks BitVM3's off-chain footprint ~1,900× (to **~22.2 MiB** and **~175 ms** setup) while preserving ~US\$5 on-chain disputes—solving the classical cost wall—**but relies on linear witness encryption over `BN254` pairings (`Groth16`)**.
   - Under Mastercoin's four-tier threat model ([`../HASH-ONLY-CRYPTO-RESILIENCE.md`](../HASH-ONLY-CRYPTO-RESILIENCE.md) §1), `P2TR` vaults fail at **Tier 1** (exposed raw `secp256k1` key at rest), and `BN254` pairings fail at **Tier 2** (Shor CRQC breaks both `Groth16` soundness and `BABE` witness encryption).

This specification resolves walls (1)–(3) through Tier 1 and Tier 2/3 proof soundness via a **Dual-Lane Hybrid Optimistic Vault (`P2WSH` + `BABE` Fast Lane + Hash-Only Garbled-STARK PQ Backstop)**, pairs it with **Phase B oracle majority/delay hardening** from the Dec 28 `#38` review, and isolates the single remaining Tier-2 Bitcoin L1 boundary (`OP_CHECKSIG` covenant emulation in the mempool) behind a pluggable `CovenantBackend` ready for native Bitcoin covenants.

---

## 2. Architecture: `P2WSH` Dual-Lane Hybrid Vault

```mermaid
flowchart TD
    V["Vault UTXO (P2WSH SHA-256 hidden script — zero P2TR raw key at rest)"]
    A["Operator Assert Tx (commits via WOTS+-SHA256 to Plonky3 STARK + Groth16 wrapper)"]
    W["Operator Withdraw Tx (after challenge timelock T_challenge)"]
    DA["Disprove Lane A: BABE Fast Lane (~22 MiB off-chain, ~200 B SHA-256 preimage)"]
    DB["Disprove Lane B: Garbled-STARK PQ Backstop (~1.5-2.8 GB off-chain, ~200 B SHA-256 preimage)"]
    C["Claim Cancelled -> Funds returned to Staged Recovery / Vault (never paid to challenger)"]

    V -->|"Pre-signed SIGHASH_ALL (today) or Keyless Covenant (soft fork)"| A
    A -->|"No valid disproof within T_challenge"| W
    A -->|"Light watcher detects classical fraud"| DA
    A -->|"Core watcher detects classical OR quantum BN254-forged fraud"| DB
    DA --> C
    DB --> C
```

### 2.1 Layer 1 — Strict At-Rest Quantum Hygiene (`P2WSH` today, `P2MR` ready)

- **No `P2TR` vault or staging outputs.** Every published BitVM2, BitVM3, Glock, and BABE paper places vault trees inside Taproot (`bc1p...`), leaving a 32-byte `secp256k1` public key exposed on-chain for the vault's entire lifetime (broken under Tier-1 slow ECC cryptanalysis; see also the Dec 2026 Delving Bitcoin `Waystone` / `P2MR` analysis noting NUMS internal keys do not disable the `P2TR` key path against a discrete-log solver).
- **`P2WSH` (`SHA-256` script hash) mandatory.** All vault, `Assert`, and staged-recovery outputs use `P2WSH` (consistent with `mastercoin-tx --quantum-safe-hygiene` and `mastercoin-escrow::funding_policy`). As demonstrated in our Dec 2026 vault prototype, factoring common authorization checks brings multi-branch `P2WSH` witness scripts to ~327–450 bytes—adding <30 vB on cooperative paths while exposing **zero** elliptic-curve points at rest.
- **Hash-only state commitments (`WOTS+-SHA256`).** All bit/field commitments binding the operator's `Assert` statement reuse `mastercoin-wire::pq_hash` (`WOTS+-SHA256` with domain-separated `Mastercoin:WOTS+:Chain:v1` tweaks, [`../HASH-ONLY-CRYPTO-RESILIENCE.md`](../HASH-ONLY-CRYPTO-RESILIENCE.md) §3.2).

### 2.2 Layer 2 — Dual-Proof `Assert` & OR-Dispute Verification Engine

To verify that an operator's withdrawal claim matches finalized Mastercoin peg-out / redemption burns (`Type 59` epoch settlements or bridge burns) without paying BitVM2's ~14.9M sat chunked-Script cost *and* without trusting `BN254` against a quantum adversary:

1. **Canonical Truth Anchor (`Plonky3` / Hash-Only STARK):**
   - The statement *"Operator $O$ honored Mastercoin redemption batch $R$ anchored in Bitcoin headers $H_{1..k}$"* is proven first in a **100% hash-based STARK** (`Plonky3` / binary-field WHIR over `SHA-256` or `BLAKE3`—zero pairings, zero RSA, zero lattices; Tier-3 post-algebraic safe).
2. **Classical Compression Wrapper (`Groth16` for `BABE`):**
   - While `Tier 0/1` classical assumptions hold, the operator additionally wraps the STARK verification into a constant-size `BN254` `Groth16` proof keyed to a **BABE** witness-encryption lock.
3. **Dual Commitment in `Assert`:**
   - The operator's `Assert` transaction commits via `WOTS+-SHA256` to **both** the STARK proof transcript/root $\pi_{\text{STARK}}$ and the `Groth16` wrapper $\pi_{\text{G16}}$. Omitting or mismatching either commitment is itself an immediately disprovable fault.
4. **Two Parallel `SHA-256` Hashlock `Disprove` Leaves (~200 B witness, standard mempool relay):**

| Property | Lane A — `BABE` Fast Lane | Lane B — Garbled-STARK PQ Backstop |
| --- | --- | --- |
| **Off-chain verifier primitive** | Linear witness encryption over `BN254` + lean garbled scalar-mult (BABE / Argo MAC) | Garbled binary-field STARK / WHIR verifier (`SHA-256` / `BLAKE3` gates only) |
| **Off-chain artifact size** | **~22–25 MiB** per instance (~175 ms setup) | **~1.5–2.8 GB** per instance (archival watcher tier) |
| **On-chain `Disprove` script** | `OP_SHA256 <H_A> OP_EQUALVERIFY` (+ anti-grief guard, §2.3) | `OP_SHA256 <H_B> OP_EQUALVERIFY` (100% permissionless) |
| **On-chain dispute cost** | **~200 vB (~US\$5–\$10)**, standard relay | **~200 vB (~US\$5–\$10)**, standard relay |
| **Who runs it** | Everyday light watchers, desktop/CLI monitors, LPs | Mastercoin core watchers ([`../BITVM-WATCHER-DESIGN.md`](../BITVM-WATCHER-DESIGN.md)), issuers, archival challengers |
| **Quantum security** | Broken at Tier 2 (`BN254` Shor break) | **Tier-3 Post-Algebraic Safe (`SHA-256` only)** |

### 2.3 Asymmetry & Quantum Anti-Grief Isolation on Lane A

A naive `OR(Lane A, Lane B)` dispute design has a subtle quantum failure mode: if a Tier-2 adversary breaks `BN254`, they face two temptations:

1. **Theft attempt (forging `Groth16` for an unbacked withdrawal):** **DEFEATED by Lane B.** Forging $\pi_{\text{G16}}$ keeps `BABE` (Lane A) silent, **but the adversary cannot forge $\pi_{\text{STARK}}$** (`SHA-256` preimage/collision resistance). Any watcher evaluating Lane B's garbled STARK circuit extracts preimage $s_B$ (`SHA256(s_B) = H_B`) and broadcasts the ~200 vB Lane B `Disprove` transaction, blocking the theft.
2. **Griefing attempt (inverting `BABE` witness encryption against an *honest* operator to extract $s_A$):** **CONTAINED by two structural rules:**
   - **No principal capture on `Disprove`:** Neither `Disprove` leaf ever pays vault principal to the challenger. Executing `Disprove` cancels the operator's withdrawal claim and routes the tranche back into the locked vault / timelocked recovery path (slashing at most the operator's separate claim bond, or burning a fixed anti-fraud fee). Breaking `BABE` **can never steal vault BTC**.
   - **Watcher `WOTS+-SHA256` co-gate & clean sunset on Lane A:** Lane A (`BABE`) requires *either* a refundable challenger bond *or* a `1-of-K` registered watcher `HashMerkle` (`WOTS+-SHA256`) anti-grief attestation alongside $s_A$, whereas **Lane B (hash-only Garbled-STARK) is 100% permissionless**. If [`../HASH-ONLY-CRYPTO-RESILIENCE.md`](../HASH-ONLY-CRYPTO-RESILIENCE.md) §3.3's `H_cutoff` quantum circuit-breaker ever fires, subsequent vault setups omit Lane A completely and run pure Lane B with zero protocol redesign.

---

## 3. Tier 0–3 Survival Audit & the Covenant Emulation Boundary

Following [`../HASH-ONLY-CRYPTO-RESILIENCE.md`](../HASH-ONLY-CRYPTO-RESILIENCE.md) §1–§2, every surface of the vault is audited honestly across all four adversarial tiers without hiding Bitcoin L1's remaining constraint:

| Vault Surface | Tier 0 (Classical) | Tier 1 (Slow ECC Break — hrs/days) | Tier 2 (Fast In-Mempool Shor CRQC) | Tier 3 (ECC + RSA + Lattice Break) |
| --- | --- | --- | --- | --- |
| **Vault UTXO at rest (`P2WSH`)** | SAFE | **SAFE** (`SHA-256` hides script & keys) | **SAFE at rest** | **SAFE at rest** |
| **Proof soundness (`Lane A + Lane B`)** | SAFE (~22 MiB fast path) | **SAFE** | **SAFE** (Lane B Garbled-STARK blocks forged `Groth16`) | **SAFE** (`SHA-256` only) |
| **`WOTS+-SHA256` `Assert` commitments** | SAFE | **SAFE** | **SAFE** | **SAFE** (`SHA-256` only) |
| **Covenant emulation (`N-of-N` pre-signed `secp256k1` `OP_CHECKSIG`)** | SAFE (1-of-N deleted setup key) | **SAFE at rest**; safe in flight if `10-min block < break time` | **BROKEN in mempool** (revealing `P2WSH` witness exposes `secp256k1` pubkeys to live mempool forgery) | **BROKEN in mempool** until L1 covenants activate |
| **Native Keyless Covenant backend (`OP_CTV` / `TEMPLATEHASH` / `OP_CCV` / `OP_CAT`)** | SAFE (0 setup committee) | **SAFE** | **SAFE** (keyless `SHA-256` template check; no `secp256k1` key to forge) | **SAFE (End-to-End Hash-Only PQ)** |

### 3.1 Why Post-Quantum Signatures Alone (`P2MR` + `SHRINCS`) Break Pre-Signed Graphs & TRUC Fee-Bumping

Reproducible byte-level serialization (`python3 contrib/mastercoin/tools/pq_covenant_bench.py`) proves that adding post-quantum signatures to Bitcoin Script (`Waystone` / `P2MR` + `SHRINCS`) **without** covenants hits two hard Bitcoin policy cliffs:

1. **The Non-Aggregation & `TRUC_MAX_WEIGHT` (`40,000 WU`) Parent Cliff:**
   - Classical BitVM/BABE emulates covenants with an $N$-of-$N$ `secp256k1` setup committee ($N = 10$ in production Clementine) because `MuSig2` aggregates $N$ signers into **64 B** (`496 WU` / `124 vB` total hop).
   - **Hash-based post-quantum signatures (`BIP-363` `SHRINCS`, `SLH-DSA`, `WOTS+`) do not admit non-interactive linear signature aggregation** (and `Waystone`'s `P-521` curve still falls to Shor). At $N = 10$, a single pre-signed `P2MR` hop weighs **`58,780 WU` (`14,695 vB`)** under stateless `BIP-363` `SHRINCS` (`5,777 B`, `49 B` `CHECKSIGMUX` key) and **`79,400 WU` (`19,850 vB`)** under NIST `SLH-DSA-SHA2-128s` (`7,856 B`)—**exceeding BIP-431 TRUC v3's `40,000 WU` parent limit** and forfeiting anti-pinning package-relay fee-bumping (even single-use `q = 1` `548 B` stateful `SHRINCS` requires `10 × M` distinct 49-byte keys across `M` graph branches at `6,490 WU`, `13×` heavier than `OP_TEMPLATEHASH`).
   - Replacing the committee with **`P2MR + OP_TEMPLATEHASH` (BIP-446)** drops the hop to **`501 WU` (`126 vB`)** (`13×`–`316×` smaller across stateful/stateless $N = 10..20$), restoring TRUC v3 compliance (`7,984` sweeps/block) with **$N = 0$ setup signers**.
2. **The Ephemeral-Dust + `TRUC_CHILD_MAX_WEIGHT` (`4,000 WU`) Static-Backup Bricking Bug:**
   - Under Bitcoin Core's Ephemeral Dust policy, a `0-sat` `BIP-433` `P2A` parent must pay `0` endogenous fee and *cannot* enter the mempool without its TRUC v3 child. A 1-input CPFP child weighs **`1,149 WU`** (`548 B` `q = 1` stateful `SHRINCS`, intact device) or **`2,957 WU`** (`WOTS+-Merkle` `h = 6`, `2,373 B`), **but jumps to `6,378 WU` (`1,595 vB`) under `BIP-363` stateless `SHRINCS` (`5,777 B`, mandatory on static-seed restore)** and **`8,440 WU` (`2,110 vB`)** under `SLH-DSA-128s`—**hard-rejected by today's `4,000 WU` TRUC child cap**, bricking static-seed emergency rescues. Waystone deployments should raise `TRUC_CHILD_MAX_WEIGHT` to `12,000 WU` (`3,000 vB`).
3. **Hidden Post-Quantum Bugs in `BIP-443` (`OP_CCV`) and `BIP-347` (`OP_CAT`-only covenants):**
   - `BIP-443` (`OP_CCV`) as currently drafted hardcodes `P2TR` (`bc1p`) and commits `<data>` via a `secp256k1` elliptic-curve tweak ($Q = P + H(\text{data})\cdot G + H(\text{taptree})\cdot G$). Even with `BIP341_NUMS_KEY`, a Shor adversary computes $\log_G(Q)$ from the `scriptPubKey` and spends the contract via the key path (**broken at Tier 1**).
   - `BIP-347` (`OP_CAT`) *alone* relies on Poelstra's `secp256k1` Schnorr generator-point linearity ($s = 1 + e \bmod n$) inside `OP_CHECKSIG`; `SHRINCS` has no algebraic sighash bijection, so `OP_CAT` cannot substitute for `O(1)` `OP_TEMPLATEHASH` introspection in pure-hash `P2MR`.

### 3.2 Adopted Covenant Posture ("Position C" Two-Step) & Pluggable Rust Trait Boundary

Mastercoin adopts a two-tier covenant target for public Bitcoin advocacy and our pluggable backend:

- **Step 1 (Non-Negotiable Waystone Baseline — `P2MR + OP_TEMPLATEHASH` + `12,000 WU` TRUC child cap):** Strictly non-recursive (~30 lines of C++), eliminates $N$-of-$N$ setup committees (`126 vB` transitions), cuts `3-of-5` institutional PQ cold-vault clawbacks by **`4.7×` (stateful `q=1`) to `35.9×`–`48.1×` (stateless seed-restore)** (`595`–`6,055 vB` → `126 vB`), and carries zero perpetual-encumbrance risk.
- **Step 2 (Opt-In Stateful Omnibus Extension — `P2MR-CCV` / "Hash-CCV"):** Replaces `BIP-443`'s quantum-broken `P2TR` EC-tweak with a pure-`SHA-256` `P2MR` state commitment `TaggedHash("P2MRContractData", script_merkle_root || SHA256(data))` while preserving `CCV_MODE_CHECK_OUTPUT_DEDUCT_AMOUNT` residual-amount deduction. This unlocks **1-tx `797 vB` (`3,188 WU`) omnibus shared-pool partial withdrawals** (e.g., pulling `0.37 BTC` directly from a `1,000-BTC` vault to a fresh `bc1z` recipient with zero operator fronting). Encumbrance is strictly opt-in: participants voluntarily assume contract risk on their own vaulted UTXOs for its custody/liquidity benefits, while withdrawn recipient outputs are ordinary unencumbered UTXOs with zero fungibility taint.

When engineering begins (post-v2), the Rust vault/watcher crate (`rust/crates/mastercoin-bitvm-vault`, `std`-only) separates graph binding from proof verification behind two traits:

1. **`DisputeVerifier`:**
   - `BabeGroth16Lane` (22 MiB fast watcher default)
   - `GarbledStarkPqLane` (hash-only `Plonky3`/WHIR backstop)
2. **`CovenantBackend`:**
   - `PresignedP2wshCommittee` — deployable on **stock Bitcoin mainnet/Signet today** (Tier 0 & Tier 1 safe).
   - `NativeKeylessTemplate` (`P2MR + OP_TEMPLATEHASH`) — testable on **Bitcoin Inquisition Signet today**, eliminating the setup committee for fixed-tranche vaults.
   - `NativeHashCcvOmnibus` (`P2MR + OP_TEMPLATEHASH + P2MR-CCV`) — opt-in hash-only stateful omnibus pool backend removing operator fronting.

---

## 4. Candidate Phase B Oracle Hardening (from `#38` Dec 28 Review)

For sats-denominated pegs (**Phase A**), no price oracle exists at all. For USD-parity pegs (**Phase B**, [`../PEG-DESIGN.md`](../PEG-DESIGN.md) §8), contributor review on issue #38 (`@bvbfan`, 28 Dec 2026) pressed on two requirements: *(i)* requiring `>50%` of the oracle set to collude before an unrealistic price can print, and *(ii)* preventing single-round "dump by a mile" shocks without breaking coverage-neutrality during real market crashes.

Simply clamping price movement per epoch (or using a lagging TWAP for settlement) **fails the Terra test** ([`../PEG-DESIGN.md`](../PEG-DESIGN.md) §7.5): during a genuine −30% BTC crash, a lagged/clamped redemption price overpays early redeemers in bond units and drains `BOND_RESERVE` at the expense of remaining holders. Two candidate amendments achieve the anti-manipulation goal **without** violating coverage-neutrality:

1. **Strict Majority Consensus Floor (`t > n / 2`):**
   - Tighten [`../PEG-DESIGN.md`](../PEG-DESIGN.md) §3 (`1 ≤ t ≤ n ≤ 15`) and Type 62 oracle updates to enforce **`t > n / 2` (and `n ≥ 3`)** at consensus for `peg_mode = 2`. Because round settlement takes the **median** of at least `t` distinct oracles (and all `n` oracles may submit within `attest_window_blocks`), shifting the median to a fraudulent outlier requires corrupting at least $\lceil t/2 \rceil$ signers in a threshold round and **`> 50%` of all active participating oracles** when honest oracles are live and attesting in every window.
   - **Full-window collection rule:** Do not close an attestation round early at the `t`-th transaction inside `attest_window_blocks`; collect **every** distinct oracle attestation across the full `attest_window_blocks` window (once count $\ge t$) before taking the median, so honest oracles cannot be front-run inside a block by a fast minority subset of `t`.
2. **Shock-Triggered Confirmation-Delay Escalation (Time Damping, Never Price Clamping):**
   - Keep [`../PEG-DESIGN.md`](../PEG-DESIGN.md) §8.2's 1-epoch pending-price cancel window for normal moves ($\le 15\%$ vs. `last_price`).
   - If a completed round's median moves by **`> 15%`** relative to `last_price`:
     - **Tighten issuance and bond withdrawal immediately** via `min(last_price, pending_price)` (already in §8.2).
     - **Extend redemption promotion from 1 epoch to `k = 3` consecutive confirmed rounds/epochs** agreeing within 10% before `pending_price` promotes to `last_price` (deferring epoch settlement during those 3 epochs while keeping `Type 59` `amount = 0` cancellation open).
   - **Why this satisfies both `#38` and the Terra test:** A real market crash stays down across 3 hours and settles at the true crashed price (100% coverage-neutral; zero overpayment drain). A transient oracle flash-spoof fails to confirm across 3 consecutive windows, never settles a single redemption, and gives holders a 3-hour public window to cancel queued redemptions.

---

## 5. Phased Signet R&D Plan (Post-v2)

1. **Milestone V1 — Full-Window Majority Oracle Sim & Spec Gate (`#38`):** Model the full-window median + 3-epoch shock-confirmation delay against flash-crash and `>50%` coup traces; verify Fei and Terra test invariants.
2. **Milestone V2 — `P2WSH` Dual-Lane `Disprove` Prototype on Bitcoin Signet:** Implement `CovenantBackend::PresignedP2wshCommittee` + `DisputeVerifier` harness in Rust (`std`-only), demonstrating both a ~200 vB Lane A (`BABE`-mocked hashlock) and Lane B (binary-field STARK hashlock) `Disprove` cancellation on public Signet alongside a parallel `NativeKeylessCovenant` test on Bitcoin Inquisition Signet.
3. **Milestone V3 — Watcher Integration (`#59`):** Wire [`../BITVM-WATCHER-DESIGN.md`](../BITVM-WATCHER-DESIGN.md) to pin both the ~22 MiB fast artifact and the archival Garbled-STARK table for registered wrapped-BTC / peg-bond vaults.
