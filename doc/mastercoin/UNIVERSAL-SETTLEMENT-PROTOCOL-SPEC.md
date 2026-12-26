# Mastercoin Universal Cross-Protocol Settlement Layer (MUCS v1)

> **Status:** Upfront Bounded Protocol Specification — Draft (`main` baseline `8aa2e69`, 26 Dec 2026).  
> **Scope:** Zero `src/` or L1 consensus changes. Pure protocol & Rust L2/settlement architecture building directly on what is already merged on `main` (zero duplication).  
> **Governing Axioms:**
> 1. **Bitcoin is the neutral long-term settlement clock** for Mastercoin's private, post-quantum layer.
> 2. **Work *with* Ethereum/EVM, Solana, Monero, and Bitcoin-family rails** — never require custodians, wrapped bridge honeypots, or rival L1 forks.
> 3. **Base Mastercoin settlement stays strictly ORACLE-FREE.** Optional opt-in oracles exist solely above MUCS at the asset (`FEATURE_PEGGED = 22` Types `61/62`) or bilateral contract (`mastercoin-escrow::dlc`) layer.
> 4. **Zero protocol trade tax (`protocol_fee_bps == 0`), zero mandatory `MSC` toll, zero unguarded allocations.**
> 5. **Dishonesty must cost strictly more than honesty** (Antony Vo, 11 Dec 2026).

---

## Table of Contents

1. [Canonical Architecture: "Protocol to Join All Protocols"](#1-canonical-architecture-protocol-to-join-all-protocols)
2. [Unified Intent + Atomic Settlement State Machine](#2-unified-intent--atomic-settlement-state-machine)
3. [Chain-Adapter Interface Spec, Timelock Safety Margins & Economics](#3-chain-adapter-interface-spec-timelock-safety-margins--economics)
4. [Wire Message Schema (`MUCS-WIRE-v1`)](#4-wire-message-schema-mucs-wire-v1)
5. [Threat Model & Adversarial Attack Matrix](#5-threat-model--adversarial-attack-matrix)
6. [Phased Implementation Slice Plan (Slice A / B / C)](#6-phased-implementation-slice-plan-slice-a--b--c)
7. [Related Specifications & Existing `main` Modules](#7-related-specifications--existing-main-modules)

---

## 1. Canonical Architecture: "Protocol to Join All Protocols"

### 1.1 Architectural Thesis

Every major blockchain ecosystem optimizes a different point on the decentralization–expressiveness–privacy frontier:

- **Bitcoin L1** provides the hardest, most ossified Proof-of-Work settlement clock and neutral monetary base ([MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) §1.4).
- **Mastercoin L1 + Plonky3 STARK PQ Layer** adds user-issued properties, deterministic accounting, and 100% hash-based post-quantum private circulation (`mastercoin-stark` + `mastercoin-ledger-core`, [STARK-PRIVATE-TRANSFER-SPEC.md](STARK-PRIVATE-TRANSFER-SPEC.md)) anchored directly to Bitcoin.
- **Ethereum / EVM Rollups** (`Ethereum`, `Arbitrum`, `Base`, `Optimism`, `Polygon`) host global stablecoin liquidity (`USDT`, `USDC`, `DAI`) and fast programmable settlement.
- **Solana (SVM)** provides sub-second high-throughput consumer execution and SPL stablecoin rails (`SOL`, `USDC`, `USDT`) natively on Ed25519.
- **Monero (`XMR`)** provides battle-tested default-private Proof-of-Work ring-signature/stealth-address liquidity with zero scripting language.
- **Lightning (`LN-BTC`) & Legacy UTXO chains (`LTC`, `DOGE`, `BCH`, `DASH`)** provide instant retail payments and broad UTXO liquidity.

Traditional cross-chain bridges try to *replace* or *wrap* these ecosystems inside custodial multisigs, federated validator committees, or oracle-verified light clients — concentrating billions of dollars in single-point-of-failure honeypots.

**MUCS (Mastercoin Universal Cross-Protocol Settlement Layer)** takes the opposite architecture: it joins Bitcoin, Mastercoin L1 & PQ Shielded assets, Ethereum/EVM, Solana, Monero, Lightning, and legacy UTXO chains into **one unified, zero-custodian, oracle-free atomic clearing and routing fabric**. Value moves across chains strictly by **bilateral cryptographic atomicity** (adaptor signatures, discrete-log precompile reveals, or hashlocks) paired with **STARK-verifiable shielded entry/exit** into Mastercoin's post-quantum privacy hub — with **zero pooled custody, zero protocol fees, and zero L1 consensus forks**.

```mermaid
flowchart TD
    subgraph UserEdge["Layer 1: Universal Intent & Privacy Edge (Wallet / CLI / Agent)"]
        PI["pay_intent.rs\nAuto-Rail Classifier +\nPrivacy/Gasless Planner"]
        SR["stealth_route.rs\n1-2-5x10^k Bucketing +\nMulti-Maker Tor Jitter"]
        PL["private_link.rs\nTorStrict + Pinned pk +\nAEAD + Fixed-Bucket Padding"]
    end

    subgraph Clearing["Layer 2: Oracle-Free Decentralized Clearing & Routing"]
        CH["clearinghouse.rs\nBIP-340 Signed Maker RFQs\n(protocol_fee_bps == 0)\n1-Hop & 2-Hop Staggered Router"]
        WOT["mastercoin-escrow (wot.rs / wot_pq.rs)\nOpt-In MSC Bond Capacity +\nPrivate WoT Reputation (Non-Gating)"]
    end

    subgraph Engine["Layer 3: MUCS Unified Atomic Settlement Engine & Crash Recovery"]
        SM["UniversalSettlementEngine\nUnified Intent -> Lock -> Verify ->\nReady/Claim/Refund -> Sweep"]
        J2["SwapJournal v2 (0600 atomic WAL)\n+ Multi-Chain Watchtower v2"]
        CRYPTO["dleq.rs (128-rd CrossCurveDLEQ:v2)\nsecp340.rs (BIP-340/341)\npq_hash.rs (SHA-256 / WOTS+ HTLC)"]
    end

    subgraph Adapters["Layer 4: Minimal Chain-Adapter Surface (MucsSettlementAdapter)"]
        BTC["Bitcoin / Omni / LN / UTXO\n(taproot_leg, omni_leg, ln_leg,\nutxo_leg, utxo_htlc_leg)"]
        PQ["Mastercoin PQ Shielded Hub\n(mastercoin-stark Plonky3 +\nmastercoin-ledger-core +\nmastercoin-private-sender)"]
        EVM["Ethereum / EVM L2s\n(adapter/evm.rs +\nMastercoinXmrEvmSwap.sol)"]
        SOL["Solana SVM\n(adapter/solana.rs +\n257B PDA Ed25519SigVerify)"]
        XMR["Monero Privacy Rail\n(monero_leg.rs\n2-of-2 Additive Ed25519)"]
    end

    PI --> SR --> PL --> CH
    WOT -.->|"Opt-in ranking & bond sizing"| CH
    CH --> SM
    SM --- J2
    SM --- CRYPTO
    SM --> BTC
    SM --> PQ
    SM --> EVM
    SM --> SOL
    SM --> XMR
```

### 1.2 Strict Oracle-Free Base Layer Invariant

MUCS enforces a hard architectural wall between **base settlement** and **optional higher-layer oracle applications**:

| Layer | Oracle Policy | Price Discovery / External Data Mechanism | Code Boundary on `main` |
|---|---|---|---|
| **Base MUCS Settlement & Clearing** | **STRICTLY ORACLE-FREE.** No price feeds, no validator quorums, no cross-chain relay committees, no attestors. | Bilateral, Maker-signed exact-rational quotes (`rate_num / rate_den`, `u128`, zero floats) verified via `SignedMakerQuote` + on-chain cryptographic preimage/discrete-log release. | [`mastercoin-swap`](../../rust/crates/mastercoin-swap/src/lib.rs), [`mastercoin-wire`](../../rust/crates/mastercoin-wire/src/lib.rs), [`mastercoin-stark`](../../rust/crates/mastercoin-stark/src/lib.rs), [`mastercoin-ledger-core`](../../rust/crates/mastercoin-ledger-core/src/lib.rs) |
| **Optional Asset-Layer Pegs** | **Opt-in per property only.** Never touches non-pegged properties or MUCS swap rails. | `FEATURE_PEGGED = 22` Types `61/62` `t`-of-`n` price heartbeats ([PEG-DESIGN.md](PEG-DESIGN.md) §8), parked at `NEVER_ACTIVATED_BLOCK` on mainnet. | [`mastercoin-wire/src/peg.rs`](../../rust/crates/mastercoin-wire/src/peg.rs) |
| **Optional Bilateral Contracts (DLCs / CFDs)** | **Opt-in per bilateral contract only.** Oracle is blind to counterparties and never custodies funds. | Schnorr `OracleAnnouncement` / `OracleAttestation` with equivocation key-extraction ([L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md)). | [`mastercoin-escrow/src/dlc.rs`](../../rust/crates/mastercoin-escrow/src/dlc.rs) |
| **Optional Tranche Bridges (BitVM)** | **Explicitly separate from MUCS atomic settlement.** Trust-minimized `1-of-N` + disclosed council surface, never labelled "trustless". | Long-horizon wrapped-BTC bond collateral & independent watcher/challenger service ([BITVM-BRIDGE.md](BITVM-BRIDGE.md), [BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md)). | Research/watcher profile only; zero custody coupling with MUCS |

**Normative Rule (`MUCS-INV-01`):** No module in MUCS wire decoding, intent planning, route validation, lock verification, claim/refund execution, or watchtower recovery may ever query, require, or branch on a third-party price oracle or cross-chain validator attestation.

### 1.3 Zero-Duplication Reuse Map Against `main`

MUCS builds directly on existing crates and contracts on `main` (commit `8aa2e69`), unifying them rather than duplicating them:

| Existing `main` Component | Exact Path | Current Role on `main` | Exact Role in MUCS (Zero Duplication) | Known Gap Closed by MUCS |
|---|---|---|---|---|
| **Cross-Curve DLEQ & Ed25519 CT Math** | [`mastercoin-swap/src/dleq.rs`](../../rust/crates/mastercoin-swap/src/dleq.rs) | 192-bit `AdaptorSecret`, 128-round `Mastercoin:CrossCurveDLEQ:v2`, torsion-rejecting Ed25519. | Reused verbatim for all `secp256k1 ↔ Ed25519` cross-curve rails. | Bound to canonical `MUCS-WIRE-v1` `DleqCommitProof` (`0x04`). |
| **BIP-340 / BIP-341 & Eth Address** | [`mastercoin-swap/src/secp340.rs`](../../rust/crates/mastercoin-swap/src/secp340.rs) | Constant-time Schnorr, parity-aware adaptor sigs, Taproot tweaks, `AffinePoint::eth_address`. | Reused verbatim by Bitcoin/Omni/LTC/EVM adapters and RFQ signing. | Wrapped in `BitcoinAdapter` implementing `MucsSettlementAdapter`. |
| **Legacy `SwapLeg` Adapters** | `taproot_leg.rs`, `utxo_leg.rs`, `omni_leg.rs`, `omni_p2sh_leg.rs`, `monero_leg.rs`, `ln_leg.rs`, `utxo_htlc_leg.rs`, `shielded_leg.rs` | Separate 2-party `SwapLeg` trait (`SwapSession<A, B>`). | Wrapped behind zero-overhead `MucsSettlementAdapter` bridges; zero rewrite of Bitcoin/Omni/LN/Monero/HTLC mechanics. | Unifies `SwapLeg` and `CounterpartySettlementAdapter` under one trait & state machine. |
| **EVM Escrow & Adapter** | [`contracts/evm/MastercoinXmrEvmSwap.sol`](../../contracts/evm/MastercoinXmrEvmSwap.sol), [`adapter/evm.rs`](../../rust/crates/mastercoin-swap/src/adapter/evm.rs), [`adapter/evm_rpc.rs`](../../rust/crates/mastercoin-swap/src/adapter/evm_rpc.rs) | Immutable `ecrecover` `R=G` (~3,000 gas) escrow + `revealedSecret[id]` O(1) recovery + EIP-1559 RPC; Sepolia ↔ Stagenet live-proven. | Canonical EVM adapter for Ethereum, Arbitrum, Base, Optimism, Polygon (`ETH` + `ERC-20`). | Generalized beyond XMR-only counterparty so EVM settles directly with BTC, Omni, Solana, and Mastercoin PQ STARK. |
| **Solana Adapter** | [`adapter/solana.rs`](../../rust/crates/mastercoin-swap/src/adapter/solana.rs) | 257-byte PDA escrow codec, `SolanaRpcClient` (4 MiB bounded cap), `Ed25519SigVerify` fixed-`R = G_ed`. | Canonical Solana SVM adapter (`SOL` + SPL / Token-2022 `USDC`/`USDT`). | Anchor on-chain program deployment + cross-curve DLEQ mode when paired with `secp256k1` chains (BTC/EVM). |
| **Clearinghouse & Intent Edge** | [`clearinghouse.rs`](../../rust/crates/mastercoin-swap/src/clearinghouse.rs), [`pay_intent.rs`](../../rust/crates/mastercoin-swap/src/pay_intent.rs), [`stealth_route.rs`](../../rust/crates/mastercoin-swap/src/stealth_route.rs), [`private_link.rs`](../../rust/crates/mastercoin-swap/src/private_link.rs) | Signed RFQs (`protocol_fee_bps == 0`), 1/2-hop router, destination classifier, `1-2-5 × 10^k` bucketing, `TorStrict` ChaCha20-Poly1305 tunnel. | Forms MUCS Layers 1 & 2 verbatim. | Adds deterministic binary `MUCS-WIRE-v1` framing, PQ-hybrid `PrivateLink` v2 upgrade path, and STARK auto-routing. |
| **Journal & Watchtower** | [`journal.rs`](../../rust/crates/mastercoin-swap/src/journal.rs), [`watchtower.rs`](../../rust/crates/mastercoin-swap/src/watchtower.rs) | `JOURNAL_SCHEMA_VERSION = 1` (BTC-Taproot-coupled) + BTC-height-only watchtower. | Base `0600` atomic write-fsync-rename + volatile secret zeroization preserved. | Upgraded in Slice A/B to `SwapJournal` v2 (`UniversalSwapRecord` + `CounterpartyJournalEnvelope`) and multi-chain clock watchtower. |
| **Plonky3 STARK PQ Shielded Layer** | [`mastercoin-stark`](../../rust/crates/mastercoin-stark/src/lib.rs), [`mastercoin-ledger-core`](../../rust/crates/mastercoin-ledger-core/src/lib.rs), [`mastercoin-private-sender`](../../rust/crates/mastercoin-private-sender/src/lib.rs) | Consensus-enforced 100% hash-based STARK (`BabyBear`, `Poseidon2BabyBear<24>`, `HidingFriPcs`, 144-bit PQ FRI; Signet/Regtest active, mainnet `NEVER_ACTIVATED_BLOCK`). | Canonical **PQ shielded hub** (`PrivateDeltaMode::{Shield, Transfer, Unshield}`). | Adds **STARK-verifiable atomic turnstile adapter** (§2.3) so any chain enters/exits `mscp1...` without custodians or L1 forks. |
| **Federation Shielded Pool** | [`mastercoin-shielded`](../../rust/crates/mastercoin-shielded/src/lib.rs), [`shielded_leg.rs`](../../rust/crates/mastercoin-swap/src/shielded_leg.rs) | Signet/prototype-only 2-of-3 M2 pool (`msc1...`, `ShieldedAdaptorLockM2`). | Explicitly scoped as **Signet/prototype rail only** (never promoted as mainnet custody path; see [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) §1.2). | Clearly fenced off from mainnet-path Plonky3 consensus pool. |
| **Wire, PQ Hash, Escrow & WoT** | [`mastercoin-wire`](../../rust/crates/mastercoin-wire/src/lib.rs) (`pq_hash.rs`, `single_use.rs`, `uri.rs`), [`mastercoin-escrow`](../../rust/crates/mastercoin-escrow/src/lib.rs) (`wot.rs`, `wot_pq.rs`, `receipt_merkle.rs`) | WOTS+/Merkle hash sigs, `SingleUseStore` anti-replay, `BondCapacityLedger`, `SelectiveReceiptProof`. | Supplies replay guards, PQ quote auth (PQ Mode), opt-in `MSC` bond capacity, and verifiable settlement receipts. | Integrated directly into Clearinghouse quote ranking & PQ Mode. |

---

## 2. Unified Intent + Atomic Settlement State Machine

### 2.1 Settlement Cryptographic Rail Matrix

MUCS unifies every chain pair under **three orthogonal settlement modes** selected automatically by the pair's curves and the user's quantum-threat policy:

| Settlement Mode | Cryptographic Primitive | Supported Chains | On-Chain Privacy / Footprint | Quantum Posture (Details §5.2) |
|---|---|---|---|---|
| **Mode 1: Discrete-Log / Adaptor Rail** *(Default Classical High-Privacy)* | Same-curve BIP-340 Schnorr adaptor (`secp256k1`), native `Ed25519SigVerify` fixed-`R = G_ed` (Solana ↔ XMR), `ecrecover` `R = G_secp` (EVM), or 128-round `Mastercoin:CrossCurveDLEQ:v2` (`secp256k1 ↔ Ed25519`). | BTC, Omni L1, LTC, EVM, Solana, Monero, Signet `mastercoin-shielded` | Scriptless on BTC/LTC/XMR (indistinguishable from ordinary Taproot/stealth spends); ~3,000 gas on EVM; ~8,000 CUs on Solana. | Classical discrete-log during swap window `[t0, t1)`; no HNDL exposure on STARK/Monero assets after sweep. |
| **Mode 2: Hashlock-Timelock (HTLC) Rail** *(Universal & PQ-Safe Settlement)* | `H = SHA256(preimage)` (32-byte CSPRNG preimage, `OP_SHA256` / EVM `sha256` precompile `0x02` / Solana `sol_sha256` / BOLT-11 `payment_hash`). | BTC (P2WSH/P2TR script-path), Omni P2SH, Lightning (`LN-BTC`), EVM, Solana, DOGE, BCH, DASH | Reveals hashlock linkage across legs unless routed via 2-hop privacy hub (`XMR` or Mastercoin PQ STARK) with fresh independent secrets per hop. | **Post-Quantum Settlement Soundness** (128-bit Grover security on SHA-256; zero elliptic-curve reliance when combined with `mastercoin-pqsb` QSB + `mastercoin-stark` + `WOTS+` quotes). |
| **Mode 3: STARK-Verifiable Shielded Entry/Exit** *(PQ Hub Rail)* | Frozen `MCL1-STARK-v1` Plonky3 STARK (`PrivateDeltaMode::{Shield, Unshield}`) composited atomically with Mode 1 or Mode 2 on Bitcoin/Mastercoin L1 (zero AIR changes, zero L1 forks). | **Any** chain in Mode 1 or Mode 2 $\leftrightarrow$ Mastercoin `mscp1...` PQ STARK notes | Full 144-bit PQ FRI zero-knowledge hiding (`HidingFriPcs`) inside the Mastercoin consensus shielded pool; zero custodians. | **144-bit PQ Privacy + PQ Pool Soundness** (`BabyBear` + `Poseidon2BabyBear<24>` + `SHA-256` outer FRI). |

### 2.2 Unified Intent-to-Settlement Lifecycle State Machine

Every 1-hop or 2-hop MUCS swap executes the exact same crash-safe, fail-closed state machine across all adapters (`UniversalSwapPhase` in `SwapJournal` v2):

```mermaid
stateDiagram-v2
    [*] --> IntentClassified : classify_destination + plan_pay_intent
    IntentClassified --> Quoted : SignedMakerQuote(s) verified\n(protocol_fee_bps == 0, DLEQ/Hash bound)
    Quoted --> Proposed : Persist UniversalSwapRecord (0600 fsync)\nBEFORE any chain broadcast
    Proposed --> Aborted : Timeout or pre-lock cancel\n(zero funds locked -> scrub_secrets)

    Proposed --> Leg1Locked : Initiator broadcasts Lock 1\n(Taker on fast/smart chains;\nMaker on BTC->XMR)
    Leg1Locked --> Leg1Verified : Counterparty verifies finality +\ntoken/freeze checks + lead time\n-> mints VerifiedCounterpartyLock
    Leg1Locked --> Leg1Refunded : Counterparty never locks Leg 2\n(early abort < t0 or expiry >= t1)

    Leg1Verified --> BothLocked : Counterparty broadcasts Lock 2\n(e.g. XMR 2-of-2, BTC P2TR, EVM,\nSOL PDA, or STARK Turnstile)
    BothLocked --> ReadyFastPath : Optional fast-path\n(>= min_confs on Leg 2;\nEVM/SOL setReady or presig release)

    BothLocked --> Leg1Claimed : Claim window open (now >= t0)\nClaim broadcasts secret s_b / preimage
    ReadyFastPath --> Leg1Claimed : Fast-path claim (now < t1)\nClaim broadcasts secret s_b / preimage

    Leg1Claimed --> Settled : Peer extracts s_b / preimage,\npersists before sweep, claims Leg 2\n(+ optional auto-Shield into STARK)\n-> scrub_secrets

    BothLocked --> Leg1Refunded : Expiry >= t1 (or early abort < t0)\nRefund reveals s_a on-chain\n(or CSV/CLTV refund on non-XMR rail)
    ReadyFastPath --> Leg1Refunded : Expiry >= t1 (claimer offline)\nRefund reveals s_a on-chain

    Leg1Refunded --> RefundRecovered : Leg 2 locker extracts s_a (if XMR)\nor executes Leg 2 timelock refund\n-> scrub_secrets

    Settled --> [*]
    RefundRecovered --> [*]
    Aborted --> [*]
```

#### Strict State Transition Invariants

1. **Pre-Broadcast Persistence (`MUCS-SM-01`):** A node MUST atomically write (`0600` + `fsync` + rename) `UniversalSwapPhase::Proposed` — including all keys, counterparty commitments, domain contexts, and timelocks — **before** signing or broadcasting any funding transaction on any chain.
2. **Capability-Gated Leg 2 Funding (`MUCS-SM-02`):** Leg 2 MUST NEVER be funded without a `VerifiedCounterpartyLock` (`#[non_exhaustive]`) minted strictly by `MucsSettlementAdapter::verify_lock_finalized`, proving finality depth, exact `(asset, amount, commitments, t0, t1)`, unblacklisted/unfrozen token status, and remaining lead time `>= min_leg2_lock_lead_secs`.
3. **Disjoint Claim/Refund Windows (`MUCS-SM-03`):** On every dual-timelock chain (EVM, Solana, Mastercoin Shielded), claim and refund MUST be mutually exclusive at every timestamp/height:
   - `Pending && now < t0`: refund allowed (reveals `s_a`); claim **forbidden**.
   - `(Ready && now < t1) || (Pending && t0 <= now < t1)`: claim allowed (reveals `s_b`); refund **forbidden**.
   - `now >= t1`: refund allowed (still reveals `s_a` on Monero-coupled swaps!); claim **forbidden**.
4. **Secret-Before-Sweep Persistence (`MUCS-SM-04`):** Whenever `inspect_settlement` extracts `s_b`, `s_a`, or a hash preimage `p` from Leg 1, the engine MUST validate the secret cryptographically (`s * G == S` or `SHA256(p) == H`) and persist it to `SwapJournal` v2 **before** invoking the Leg 2 wallet RPC to sweep.
5. **Mutual-Exclusion Recovery for 2-Hop Routes (`MUCS-SM-05`):** In a 2-hop route (`Chain A → Hub → Chain B`), **Hop 2 (outermost/destination) MUST use a strictly shorter timelock** than Hop 1 (`t_hop1_claim_end >= t_hop2_claim_end + Δ_stagger`), and when routing through a **privacy hub (`XMR` or Mastercoin PQ STARK)**, Hop 1 and Hop 2 MUST use **cryptographically independent secrets** `(s_1, s_2)` or re-randomized adaptor tweaks `(T_2 = T_1 + r * G)` so on-chain observers cannot link Chain A's lock to Chain B's claim via identical hashes or adaptor points!
   - *Clarification on Privacy-Hub 2-Hop Atomicity:*
     - **Case A — Single Maker owns Hub inventory** (`Chain A ↔ Hub` and `Hub ↔ Chain B` settled sequentially by User with 2 distinct Makers via `stealth_route.rs`): User first atomically swaps `Chain A → Hub` (`s_1`) into User's own self-custodial XMR / `mscp1...` STARK address, waits a randomized decorrelation delay (plus optional 1-hop in-pool STARK transfer), then atomically swaps `Hub → Chain B` (`s_2`) with a **different** Maker. **Zero correlation between `s_1` and `s_2`**, zero trust in either Maker, and exact 1-hop atomic invariants on both legs!
     - **Case B — Atomic Concurrent 2-Hop (`Chain A → Hub → Chain B`) via Re-Randomized Adaptor Shift:** When a single atomic ticket spans `Maker 1` (`Chain A → Hub`) and `Maker 2` (`Hub → Chain B`), the Hub leg uses re-randomized adaptor point `T_2 = T_1 + r * G` (with `r` known only to the routing intermediary/User). Claiming `Chain B` reveals `t_2 = t_1 + r`, enabling immediate extraction of `t_1 = t_2 - r` to claim `Chain A` — **zero shared hash/point visible across Chain A and Chain B!** (If either rail is HTLC-only without homomorphic re-randomization, the router MUST warn that same-hash 2-hop leaks cross-chain linkage and default to Case A sequential privacy-hub settlement whenever `require_privacy_hop == true`.)

### 2.3 STARK-Verifiable Shielded Entry/Exit (Zero Custodians, Zero L1 Forks)

A core requirement of MUCS is letting **any** external chain (`BTC`, `ETH/Arbitrum/Base/OP/Polygon`, `SOL`, `XMR`, `LN-BTC`) settle into or out of Mastercoin's post-quantum Plonky3 STARK shielded layer (`mastercoin-stark` + `mastercoin-ledger-core`, `FEATURE_PRIVATE_TRANSFER = 26`) **without trusted custodians and without changing Bitcoin L1 or the frozen `MCL1-STARK-v1` AIR**.

MUCS specifies a two-phase design: **Path C1 (Immediate, Frozen `MCL1-STARK-v1` Atomic Turnstile)** and **Path C2 (Optional Future `MCL1-STARK-v2` Direct Hash-Locked Note Extension)**.

#### Path C1 — Immediate Atomic Turnstile Into/Out of Frozen `MCL1-STARK-v1` (Works on `main` AIR Today)

Recall from [STARK-PRIVATE-TRANSFER-SPEC.md](STARK-PRIVATE-TRANSFER-SPEC.md) §1.3 & §2.1 that the frozen `MCL1-STARK-v1` 2-in/2-out AIR already enforces:
- `PrivateDeltaMode::Shield (0x01)`: `ShieldAuth` binds `from || asset || delta_amount || nonce || cm_out_0 || cm_out_1` under `MESSAGE_TAG_SHIELD = 0x04`, moving transparent L1 balance from `from` into private notes `[cm_out_0, cm_out_1]`.
- `PrivateDeltaMode::Unshield (0x02)`: Public inputs `12..29` cryptographically bind `unshield_to: AccountId` (33-byte compressed pubkey) inside the STARK proof, moving private notes to transparent L1 balance at `unshield_to` subject to the hard turnstile cap `shielded_pool_supply[asset]`.

**Exit Flow (`Mastercoin PQ STARK Note → External Chain X`, e.g. `mscp1... → Arbitrum USDT` or `SOL` or `XMR`):**

```mermaid
sequenceDiagram
    autonumber
    participant Alice as Alice (PQ STARK Wallet)
    participant MC as Mastercoin L1 + STARK Pool\n(FEATURE_PRIVATE_TRANSFER=26)
    participant Bob as Bob (MUCS Liquidity Maker)
    participant ChainX as External Chain X\n(Arbitrum / Solana / BTC / XMR)

    Alice->>Bob: MUCS Intent + Quote Request over PrivateLink (TorStrict)
    Bob-->>Alice: SignedMakerQuote (0 bps fee) + DLEQ/Hash Commitment (S_b / H)
    Note over Alice,Bob: Derive deterministic L1 swap-lock key/address L_swap\n(OmniPropertyLeg P2TR adaptor OR OmniP2shLeg CLTV-HTLC)\nusing fresh ephemeral keypair — NEVER Alice's static identity
    Alice->>MC: PrivateTransfer (mode=Unshield, bound_account=L_swap)\nPlonky3 STARK proves note ownership + binds L_swap in public inputs 12..29
    Note over Bob: Bob verifies L1 confirmation (>= 6 BTC confs) +\nSTARK Unshield settled into L_swap -> mints VerifiedCounterpartyLock
    Bob->>ChainX: Broadcast Chain X Lock (to Alice's destination, claimable with s_b or p)
    Note over Alice: Alice verifies Chain X finality (e.g. Arbitrum safe / Solana finalized / 10 XMR confs)
    Alice->>ChainX: Claim Chain X Lock -> reveals s_b (or preimage p)
    Note over Bob: Bob extracts s_b (or p) from Chain X -> persists to SwapJournal v2
    Bob->>MC: Spend L_swap (OmniPropertyLeg / OmniP2shLeg claim) -> receives L1 asset
```

**Entry Flow (`External Chain X → Mastercoin PQ STARK Note`, e.g. `Arbitrum USDT → mscp1...`):**

1. **Negotiation (`Proposed`):** Alice (holding `Arbitrum USDT`, wanting private `mscp1...` `MSC` or `USDT`) and Bob (MUCS Maker holding L1 `MSC`/`USDT`) agree on a `SignedMakerQuote` over `PrivateLink` (`TorStrict`), exchanging commitments `(S_a, S_b)` + `CrossCurveDLEQ:v2` (or PQ hashlock `H = SHA256(p)`).
2. **Lock 1 (Chain X):** Alice locks `Arbitrum USDT` in `MastercoinXmrEvmSwap` (or Solana PDA / BTC P2TR) under `(S_b, S_a, t0, t1)`.
3. **Lock 2 (Mastercoin L1 Atomic Lock):** After minting `VerifiedCounterpartyLock`, Bob locks exact L1 Mastercoin property into a fresh ephemeral `OmniPropertyLeg` (Taproot adaptor) or `OmniP2shLeg` (CLTV-HTLC) output redeemable by Alice's fresh one-time key `K_ephem` upon reveal of `s_b` (or `p`), refundable to Bob after `t_mc_refund`.
4. **Atomic Claim + Auto-Shield:**
   - Bob claims Alice's Chain X lock, revealing `s_b` (or `p`) on-chain.
   - Alice's watchtower/wallet extracts `s_b` (or `p`), claims Bob's Mastercoin L1 lock to `K_ephem`, and **in the same wallet workflow** constructs `PrivateTransfer(mode = Shield, from = K_ephem, cm_out_0 = H_note(asset, amt, alice_pk_hash, salt))` via `mastercoin-private-sender` (optionally gas-sponsored by `mastercoin-sponsor` so Alice needs **0 BTC**!).
   - **Privacy & Atomicity Guarantees:**
     - **Zero custody:** Neither Bob nor any relayer ever controls Alice's funds or can steal `K_ephem`.
     - **Zero L1 fork & zero AIR change:** Uses the exact frozen `MCL1-STARK-v1` circuit (`mastercoin-stark`) and existing `OmniPropertyLeg` / `OmniP2shLeg` on `main`.
     - **Zero long-term address linkability:** `K_ephem` is single-use, unlinked to Alice's static `mscp1...` address, and after `Shield` Alice's note enters the 144-bit PQ Plonky3 anonymity set (and `stealth_route.rs` bucketing prevents exact-amount edge correlation).
     - **Zero-BTC UX:** Combined with `mastercoin-sponsor` 2-phase PSBT sponsorship, Alice moves from `Arbitrum USDT` straight into a shielded `mscp1...` note without ever buying BTC for gas.

#### Path C2 — Optional Future Direct Shielded-Note Hashlock (`MCL1-STARK-v2`, Non-Blocking Post-Slice-C)

To eliminate even the temporary transparent `K_ephem` turnstile transaction (reducing L1 footprint from 2 tx to 1 and hiding the swap's asset/amount on Bitcoin L1 entirely), a future **non-consensus-breaking L2/STARK circuit revision (`MCL1-STARK-v2`)** may add an optional 256-bit `lock_hash` + `refund_epoch` note tag inside `H_note`:
- A note with `lock_hash != [0; 8]` can be spent by `recipient_pk_hash` **iff** `current_epoch < refund_epoch` and witness `preimage` satisfies `Poseidon2(preimage) == lock_hash` (or `SHA256` gadget), OR refunded by `depositor_pk_hash` when `current_epoch >= refund_epoch`.
- **Governance gate:** Path C2 is **strictly deferred until post-Slice-C** so Slices A–C ship with **zero mutations to the frozen `MCL1-STARK-v1` AIR** (`STARK-PRIVATE-TRANSFER-SPEC.md`).

> **Honest Mainnet Status Boundary (26 Dec 2026):** `FEATURE_PRIVATE_TRANSFER = 26` (`mastercoin-stark` + `mastercoin-consensus-ffi`) is built on `main`, active on **Signet & Regtest** for rehearsal (issue #751), and **double-gated OFF (`NEVER_ACTIVATED_BLOCK`) on mainnet** pending security audit and explicit maintainer activation. Until mainnet activation, Path C1 runs end-to-end on Signet/Regtest, while mainnet MUCS swaps settle natively across Bitcoin L1, Mastercoin L1 (`OmniP2shLeg` / `OmniPropertyLeg`), Monero (`XMR`), EVM, Solana, Lightning, and legacy UTXO rails.

---

## 3. Chain-Adapter Interface Spec, Timelock Safety Margins & Economics

### 3.1 Minimal Canonical Rust Trait (`MucsSettlementAdapter`)

MUCS reconciles `swap_leg::SwapLeg` (simple 1-secret rails) and `adapter::CounterpartySettlementAdapter` (dual-secret `(s_a, s_b)` + dual-timelock `(t0, t1)` rails) into one minimal, zero-dependency trait boundary in `rust/crates/mastercoin-swap/src/mucs/adapter.rs`:

```rust
//! Canonical MUCS Chain-Adapter Trait (zero external dependencies).
//! Unifies Bitcoin L1, Mastercoin L1/PQ-STARK, EVM, Solana, Monero, Lightning,
//! and Legacy UTXO rails behind one deterministic, fail-closed interface.

use crate::adapter::{CounterpartyJournalEnvelope, VerifiedCounterpartyLock};
use crate::swap_leg::SwapError;

/// Canonical chain family identifier (matches `clearinghouse::RailKind` + `MUCS-WIRE-v1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MucsChainFamily {
    BitcoinL1          = 0x01, // P2TR BIP-340 adaptor / P2WSH SHA-256 HTLC / QSB
    MastercoinOmniL1   = 0x02, // Class C Omni Taproot / P2SH-CLTV
    MastercoinStarkPq  = 0x03, // Plonky3 STARK consensus pool turnstile (FEATURE_PRIVATE_TRANSFER=26)
    MastercoinShielded = 0x04, // Signet/prototype federation M2 pool (non-mainnet)
    EthereumEvm        = 0x05, // EIP-155 EVM chains via MastercoinXmrEvmSwap.sol
    SolanaSvm          = 0x06, // Solana 257-byte PDA escrow + Ed25519SigVerify
    Monero             = 0x07, // 2-of-2 additive Ed25519 stealth lock (zero scripting)
    BitcoinLightning   = 0x08, // BOLT-11 LND/CLN hold-invoice HTLC
    LegacyUtxo         = 0x09, // LTC Taproot; DOGE / BCH / DASH P2SH HTLC
}

/// Cryptographic atomicity primitive negotiated for a given leg.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SettlementPrimitive {
    Secp256k1AdaptorDleq = 0x01, // BIP-340 / EVM ecrecover + 128-round CrossCurveDLEQ:v2
    Ed25519NativeReveal  = 0x02, // Solana <-> Monero same-curve Ed25519 fixed-R = G_ed
    Sha256HtlcPqSafe     = 0x03, // 32B CSPRNG preimage, SHA-256 hashlock (PQ settlement safe)
}

/// Deterministic chain finality & clock model advertised by each adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainFinalityProfile {
    pub family: MucsChainFamily,
    pub chain_id_or_net: u64,          // EIP-155 chain_id, BIP-122/net tag, or Solana cluster tag
    pub avg_block_time_ms: u64,        // Nominal slot/block interval
    pub min_finality_confs: u64,       // Confs or rooted slots before VerifiedCounterpartyLock
    pub finality_wait_secs: u64,       // Conservative p99 finality wall-clock time
    pub min_leg2_lead_secs: u64,       // Minimum time left before t0 to fund Leg 2 safely
    pub min_claim_window_secs: u64,    // Minimum [t0, t1) exclusive claim window (incl. L2 force-inclusion)
    pub max_clock_skew_secs: u64,      // Bounded timestamp drift (e.g. BTC MTP 7200s vs EVM 30s)
    pub supports_dual_secret_refund: bool, // True if refund reveals s_a (mandatory when paired w/ XMR)
    pub supports_pq_hashlock: bool,    // True if Mode 2 SHA-256 HTLC is supported
}

/// Observed settlement status on any MUCS chain leg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MucsLegStatus {
    Unfunded,
    LockedPending { confirmations: u64, finalized: bool },
    ClaimWindowOpen { confirmations: u64 },
    Claimed { tx_id: String, revealed_secret: [u8; 32] },
    Refunded { tx_id: String, revealed_refund_secret: Option<[u8; 32]> },
}

/// Canonical MUCS chain-adapter contract.
pub trait MucsSettlementAdapter: Send + Sync {
    type LockParams: Clone + std::fmt::Debug;
    type LockHandle: Clone + std::fmt::Debug;

    /// Immutable adapter slug (e.g. `"btc-taproot-v1"`, `"mc-stark-turnstile-v1"`,
    /// `"evm-escrow-v1"`, `"solana-anchor-v1"`, `"monero-2of2-v1"`).
    fn adapter_id(&self) -> &'static str;

    /// Advertised finality, clock skew, and capability profile used by the router
    /// to verify cross-chain timelock safety inequalities before quoting/locking.
    fn finality_profile(&self) -> ChainFinalityProfile;

    /// Supported cryptographic settlement primitives for this adapter.
    fn supported_primitives(&self) -> &'static [SettlementPrimitive];

    /// Deterministic domain-separated transcript bytes bound into DLEQ proofs or HTLC quotes.
    fn domain_context(&self, params: &Self::LockParams, role_tag: &[u8]) -> Vec<u8>;

    /// Verify on-chain lock existence, exact asset/amount, unblacklisted/unfrozen status,
    /// finality gate, and timelock safety margins. ONLY this method mints `VerifiedCounterpartyLock`.
    fn verify_lock_finalized(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
        expected_claim_commit: &[u8],
        expected_refund_commit: Option<&[u8]>,
    ) -> Result<VerifiedCounterpartyLock, SwapError>;

    /// Broadcast/construct Lock transaction and return opaque journal envelope for `SwapJournal` v2.
    fn fund_lock(
        &self,
        params: &Self::LockParams,
    ) -> Result<(Self::LockHandle, CounterpartyJournalEnvelope), SwapError>;

    /// Optional fast-path readiness signal after Leg 2 confirms (e.g. EVM/Solana `setReady`).
    fn signal_ready(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
    ) -> Result<Option<String>, SwapError>;

    /// Claim locked funds by publishing `secret` (`s_b` or HTLC preimage).
    /// `payout_override` enables mid-swap token blacklist/freeze rescue when signed by recipient.
    fn claim(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
        secret: &[u8; 32],
        payout_override: Option<&str>,
    ) -> Result<String, SwapError>;

    /// Refund locked funds (early abort `< t0` or post-expiry `>= t1`).
    /// `refund_secret` (`Some(s_a)`) MUST be provided and published on-chain whenever paired with Monero.
    fn refund(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
        refund_secret: Option<&[u8; 32]>,
        payout_override: Option<&str>,
    ) -> Result<String, SwapError>;

    /// Inspect current on-chain settlement state and extract any revealed secret (`s_b`, `s_a`, or preimage).
    fn inspect(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
    ) -> Result<MucsLegStatus, SwapError>;

    /// Deterministically rehydrate `(LockParams, LockHandle)` from `SwapJournal` v2 after crash/restart.
    fn rehydrate(
        &self,
        envelope: &CounterpartyJournalEnvelope,
    ) -> Result<(Self::LockParams, Self::LockHandle), SwapError>;
}
```

### 3.2 Minimal Per-Chain ABI / Script Contract Matrix

| Ecosystem | On-Chain Mechanism / ABI Surface | Exact Secret-Reveal Primitive | Existing `main` Implementation |
|---|---|---|---|
| **1. Bitcoin L1 & Mastercoin L1** | **Mode 1:** BIP-341 P2TR key-path (`lift_x(P_maker) + T_secp`) + BIP-68 CSV dual-key Tapscript refund (`737-F2`).<br>**Mode 2 (PQ):** P2WSH/P2TR `OP_SHA256 <H> OP_EQUALVERIFY <P_claim> OP_CHECKSIG` / `OP_CLTV` refund; Omni Class C carrier with strict highest-`vout` recipient rule ([MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) §3.4). | **Mode 1:** Extract `t = (s_sig - s_hat) mod N_secp` from Taproot witness sig.<br>**Mode 2:** Extract 32-byte `preimage` directly from witness stack. | [`taproot_leg.rs`](../../rust/crates/mastercoin-swap/src/taproot_leg.rs), [`omni_leg.rs`](../../rust/crates/mastercoin-swap/src/omni_leg.rs), [`omni_p2sh_leg.rs`](../../rust/crates/mastercoin-swap/src/omni_p2sh_leg.rs) |
| **2. Mastercoin PQ Shielded (`mscp1...`)** | **Path C1 (Immediate):** `PrivateTransfer(mode=Unshield, bound_account=L_swap)` or `PrivateTransfer(mode=Shield, from=K_ephem)` verified by `Plonky3PrivateVerifier` (`MAX_STARK_PROOF_BYTES = 262_144`, `DEPTH = 20`, 69 `BabyBear` public inputs) + Bitcoin L1 Tapscript carrier (`mastercoin-private-sender`). | Composes atomically with Bitcoin/Mastercoin L1 `L_swap` (Mode 1 or Mode 2). Zero custody; zero AIR change. | [`mastercoin-stark`](../../rust/crates/mastercoin-stark/src/lib.rs), [`mastercoin-ledger-core`](../../rust/crates/mastercoin-ledger-core/src/lib.rs), [`mastercoin-private-sender`](../../rust/crates/mastercoin-private-sender/src/lib.rs) |
| **3. Ethereum & EVM L2s** | Immutable [`MastercoinXmrEvmSwap.sol`](../../contracts/evm/MastercoinXmrEvmSwap.sol): `lock(...)`, `lockWithPermit(...)`, `setReady(Swap)`, `claim(Swap, bytes32 secret, address to)`, `refund(Swap, bytes32 secret, address to)`, `revealedSecret(bytes32 swapId)` O(1) getter.<br>**Mode 2 (PQ) Extension:** Immutable sibling `MastercoinHtlcEvmSwap.sol` replacing `_verifySecret` with `sha256(abi.encodePacked(secret)) == claimHash` (~72 gas precompile `0x02`). | **Mode 1:** Precompile `0x01` `ecrecover(0, 27, GX, mulmod(k, GX, N)) == ethAddr(k*G)` (~3,000 gas).<br>**Mode 2:** Precompile `0x02` `sha256(preimage) == claimHash`.<br>Both emit `SwapClaimed`/`SwapRefunded` and persist `revealedSecret[swapId]` for O(1) crash recovery. | [`contracts/evm/MastercoinXmrEvmSwap.sol`](../../contracts/evm/MastercoinXmrEvmSwap.sol), [`adapter/evm.rs`](../../rust/crates/mastercoin-swap/src/adapter/evm.rs), [`adapter/evm_rpc.rs`](../../rust/crates/mastercoin-swap/src/adapter/evm_rpc.rs) |
| **4. Solana SVM** | Anchor PDA program (`SOLANA_ESCROW_ACCOUNT_LEN = 257` B): `lock_sol`, `lock_spl` (`TransferChecked` rejecting Token-2022 `TransferFeeConfig`), `set_ready`, `claim(secret_le)`, `refund(secret_le)` + monotonic `DepositorNonce` PDA preventing closed-PDA replay. | **Mode 1:** Genesis precompile `Ed25519SigVerify` (~2,280 CUs) with fixed $R = G_{\text{ed}}$, $S = (1 + k \cdot s) \bmod L_{\text{ed}}$ + `sysvar::instructions` `u16::MAX` self-contained offset check.<br>**Mode 2:** `solana_program::hash::hash(&preimage) == claim_hash`. | [`adapter/solana.rs`](../../rust/crates/mastercoin-swap/src/adapter/solana.rs), [MULTICHAIN-XMR-SWAP-SPEC.md](MULTICHAIN-XMR-SWAP-SPEC.md) §4 |
| **5. Monero (`XMR`)** | Zero-script 2-of-2 additive Ed25519 stealth output $S_{\text{lock}} = S_{a,\text{ed}} + S_{b,\text{ed}}$, shared view key $v_{\text{lock}} = (v_a + v_b) \bmod L_{\text{ed}}$. Monero NEVER has an on-chain timelock — **every** counterparty adapter paired with Monero MUST set `supports_dual_secret_refund = true` so refund reveals $s_a$. | Claim sweeps via $(s_a + s_b) \bmod L_{\text{ed}}$ after counterparty `claim` reveals $s_b$; refund sweeps via $(s_b + s_a) \bmod L_{\text{ed}}$ after counterparty `refund` reveals $s_a$. | [`monero_leg.rs`](../../rust/crates/mastercoin-swap/src/monero_leg.rs), [`dleq.rs`](../../rust/crates/mastercoin-swap/src/dleq.rs) |
| **6. Lightning & Legacy UTXO** | **Lightning:** BOLT-11 hold-invoice (`ACCEPTED` only + incoming-HTLC CLTV delta verification).<br>**DOGE / BCH / DASH:** P2SH `OP_SHA256` + `OP_CLTV` (BCH `SIGHASH_FORKID = 0x41`; ZEC-t fail-closed pending ZIP-244).<br>**LTC:** P2TR BIP-340 adaptor (L1 canonical, excluding MWEB). | **LN / DOGE / BCH / DASH:** 32-byte `SHA-256` preimage.<br>**LTC:** BIP-340 adaptor scalar extraction. | [`ln_leg.rs`](../../rust/crates/mastercoin-swap/src/ln_leg.rs), [`utxo_htlc_leg.rs`](../../rust/crates/mastercoin-swap/src/utxo_htlc_leg.rs), [`utxo_leg.rs`](../../rust/crates/mastercoin-swap/src/utxo_leg.rs) |

### 3.3 Exact Timelock Safety Margins (Reorg & Finality Asymmetry per Chain)

Because Bitcoin (~10 min PoW), Monero (~2 min PoW + 10-block spend lock), Ethereum (~12 s PoS + 2-epoch Casper FFG finality), Optimistic L2s (250 ms–2 s soft blocks + 5–10 min L1 batch posting + **24 h L1 sequencer force-inclusion delay**), and Solana (~400 ms slots + 31-slot TowerBFT root finality) have radically asymmetric reorg and censorship envelopes, MUCS enforces **machine-checkable timelock inequalities** derived from `ChainFinalityProfile`.

#### Per-Chain Production Finality & Timelock Table (Mainnet)

| Chain / Rail | Block / Slot Time | Finality Model & Verification Gate | `min_finality_confs` | `finality_wait_secs` (p99) | `min_leg2_lead_secs` (before `t0`) | `min_claim_window_secs` (`t1 - t0` / CSV) | `max_clock_skew_secs` | Censorship / Reorg Envelope Notes |
|---|---|---|---|---|---|---|---|---|
| **Bitcoin L1 (`BTC` / Omni L1)** | ~600 s | PoW probabilistic (`gettxout` + tip depth) | `6` blocks (`3` for `< 0.01 BTC` micro-swaps) | `5,400 s` (90 min) | `3,600 s` (6 blocks) | `144` blocks (~24 h) CSV/CLTV (`72` blocks Leg 2) | `7,200 s` (BIP-113 MTP) | Must cover fee-spike mempool congestion & RBF bumping. |
| **Mastercoin PQ STARK (`mscp1...`)** | ~600 s (Bitcoin L1) | Bitcoin L1 `MIN_L1_CONFIRMATIONS = 6` + deterministic STARK state root (`valid_merkle_roots` window = `128`) | `6` BTC blocks | `5,400 s` (90 min) | `3,600 s` | `144` blocks (~24 h) on `L_swap` | `7,200 s` | `UnwindEpoch` never resurrects nullifiers (`I9`). |
| **Ethereum L1 (`eip155:1`)** | 12 s | PoS Casper FFG: `"safe"` (1 justified epoch, ~6.4 min) for `< $5k`; `"finalized"` (2 epochs, ~12.8 min) for `>= $5k` | `"safe"` / `"finalized"` tag | `900 s` (15 min) | `2,100 s` (35 min) | `21,600 s` (6 h) | `30 s` | Zero soft-block trust; reject `latest`-only locks. |
| **Arbitrum One (`42161`) / Base (`8453`) / Optimism (`10`)** | 0.25–2 s | **L1-batch-posted `"safe"` tag ONLY** (defeats soft-sequencer reorg) | `"safe"` (L1 batch) | `900 s` (15 min) | `2,100 s` (35 min; `t0 = lock + 2,700s`) | **`93,600 s` (26 h)** (`>= $500`); `14,400 s` (4 h) micro | `60 s` (sequencer lag check `<= 30s`) | **26 h strictly exceeds Arbitrum's 24 h `SequencerInbox.forceInclusion` L1 escape delay** so a malicious/offline sequencer cannot steal funds via timeout! |
| **Polygon PoS (`137`)** | ~2 s | Bor + Heimdall `"finalized"` checkpoint | `"finalized"` tag | `1,800 s` (30 min) | `2,400 s` (40 min) | `21,600 s` (6 h) | `60 s` | Deep Bor reorgs historically reached >100 blocks; `"finalized"` mandatory. |
| **Solana (`mainnet-beta`)** | ~400 ms | TowerBFT `commitment: "finalized"` (31+ rooted slots) | `31` rooted slots (`finalized`) | `30 s` | `2,100 s` (35 min when paired w/ XMR; `600 s` w/ EVM) | `21,600 s` (6 h) | `120 s` (Solana `Clock` drift) | Accounts for Solana congestion/priority-fee spikes + `Clock` drift. |
| **Monero (`XMR`)** | ~120 s | PoW + protocol `CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE = 10` unlock blocks | **`10` blocks** (hard floor) | `2,100 s` (35 min) | N/A (no XMR timelock) | N/A (governed by counterparty `t1`) | `600 s` | Output is unspendable before 10 confs; counterparty `t0` MUST leave `>= 2,100 s` after Lock 1 finality. |
| **Bitcoin Lightning (`LN-BTC`)** | Instant | Hold-invoice `ACCEPTED` state + incoming-HTLC `cltv_expiry_delta` | `ACCEPTED` (0-conf) | `5 s` | `1,800 s` (3 blocks) | Incoming HTLC CLTV `>= 40` blocks (~6.7 h) | `600 s` | Never accept `OPEN` invoice; cancel hold-invoice if CLTV margin `< 40` blocks. |
| **Litecoin (`LTC` P2TR)** | ~150 s | PoW canonical L1 P2TR (excluding MWEB extension blocks) | `24` blocks | `4,200 s` (70 min) | `3,600 s` | `576` blocks (~24 h) | `1,800 s` | 4x faster blocks than BTC; 24 confs matches 60-min PoW work depth. |
| **DOGE / BCH / DASH (HTLC)** | 60 / 600 / 150 s | PoW P2SH CLTV | `60` / `15` / `24` blocks | `4,200–9,600 s` | `3,600 s` | `1,440` / `144` / `576` blocks (~24 h) | `7,200 s` | BCH enforces `SIGHASH_FORKID = 0x41`; ZEC-t stays fail-closed until ZIP-244. |

#### Universal Cross-Chain Timelock Safety Inequalities (Router-Enforced)

Let Leg 1 be the **first-locked** leg and Leg 2 be the **second-locked** leg (and in a 2-hop route, Hop 1 = outer/user-locked leg, Hop 2 = inner/destination leg). The MUCS router and `verify_lock_finalized` MUST fail closed unless ALL three inequalities hold:

1. **Leg 2 Funding Lead-Time Safety (for Dual-Timelock Rails with `t0`):**
   $$t_{0,\text{leg1}} - \text{now}_{\text{leg1}} \;\ge\; \text{finality\_wait\_secs}(\text{leg2}) + \Delta_{\text{skew}}(\text{leg1}, \text{leg2}) + 600\text{ s}$$
   *(For EVM/Solana ↔ XMR: `2,100 s` = 10 XMR confs + drift + buffer.)*

2. **Single-Hop Asymmetric Expiry Margin (for Two Timelocked Chains, e.g. BTC ↔ EVM or EVM ↔ Solana):**
   $$T_{\text{expiry}}(\text{leg1}) \;\ge\; T_{\text{expiry}}(\text{leg2}) + \text{finality\_wait\_secs}(\text{leg2}) + \Delta_{\text{inclusion}}(\text{leg1}) + \Delta_{\text{skew}}(\text{leg1}, \text{leg2}) + \Delta_{\text{censorship}}(\text{leg1})$$
   where $\Delta_{\text{censorship}}(\text{leg1})$ is `86,400 s` (24 h) for Optimistic Rollups (L1 force-inclusion), `14,400 s` (4 h) for Bitcoin L1 (24 blocks fee-spike/mempool margin), and `3,600 s` (1 h) for Ethereum L1 / Solana.

3. **2-Hop Atomic Route Stagger (`clearinghouse.rs` Generalization):**
   $$T_{\text{expiry}}(\text{hop}_1) \;\ge\; T_{\text{expiry}}(\text{hop}_2) + \max\!\Big(\texttt{MIN\_MULTI\_HOP\_TIMELOCK\_STAGGER\_SECS}\;(3{,}600\text{ s}),\; \text{finality\_wait\_secs}(\text{hop}_2) + \Delta_{\text{inclusion}}(\text{hop}_1) + \Delta_{\text{censorship}}(\text{hop}_1)\Big)$$
   *Note:* On `main`, `clearinghouse.rs` currently enforces a flat `MIN_MULTI_HOP_TIMELOCK_STAGGER_SECS = 3_600` s. MUCS upgrades this to **chain-aware stagger** so a 2-hop route involving Bitcoin L1 or Arbitrum L1-force-inclusion NEVER under-provisions its stagger window!

### 3.4 Griefing & American Free-Option Bounds

In any cross-chain atomic swap, the party who locks **first** grants the counterparty a short-lived **American free option** (the right to complete the swap if the market moves favorably, or let it expire at zero cost except gas). MUCS bounds both **free-option duration** and **capital-lockup griefing** deterministically:

1. **Lock-Order Assignment (Eliminating Maker Free-Option Exposure on Fast Chains):**
   - When the Taker initiates from a fast/programmable chain (**EVM / Solana / LN → XMR / BTC / Mastercoin**), **Taker locks FIRST** (`CounterpartyToXmr`), with `t0 = lock + 45 min`. The Maker never locks a single atomic unit until `VerifiedCounterpartyLock` confirms Taker's lock is final. If Taker aborts early (`< t0`), Taker paid EVM/Solana gas and burned `s_a`; Maker's capital lockup is **zero** if Maker has not yet broadcast, or **<= 10 XMR blocks (~20 min)** if Maker already broadcast.
   - When Maker locks first (e.g. **BTC → XMR** where BTC carries the Taproot adaptor script), Maker enforces a strict **quote & funding TTL (`valid_until_unix - now <= 120 s`)** and **short Taker lock deadline (`<= 6` BTC blocks / `<= 60` min)** before Maker broadcasts, capping the free-option window $\Delta_{\text{opt}}$ to the settlement finality latency rather than the full 24 h refund timeout.
2. **Maximum Free-Option Exposure Formula:**
   For volatility $\sigma$ (annualized) and option window $\Delta_{\text{opt}}$ (in years), the Black-Scholes upper bound on the one-sided free-option value is:
   $$V_{\text{opt}} \approx 0.4 \cdot P \cdot \sigma \cdot \sqrt{\Delta_{\text{opt}}}$$
   - Example: $\sigma = 0.80$ (80% annualized crypto volatility), $\Delta_{\text{opt}} = 30\text{ min} = 5.71 \times 10^{-5}\text{ yr} \implies V_{\text{opt}} \approx 0.24\%$. Makers rationally price this exact spread inside `rate_num / rate_den` — zero protocol fee, zero oracle needed!
   - For high-value swaps (`>= $10,000`), MUCS splits execution into `1-2-5 × 10^k` tranches (`stealth_route.rs`) OR allows Makers to require a **WoT reputation threshold (`reputation_score`)** / **refundable anti-griefing commitment** on the Taker's first-locked leg.
3. **Anti-Griefing Protocol Defenses:**
   - **Per-Key Active Ticket Quota:** `ClearinghouseOrderbook` enforces a bounded per-pubkey concurrent ticket cap (`MAX_TICKETS_PER_TAKER = 4`, global `MAX_CLEARING_TICKETS = 1024`) and automatic expiry pruning (`prune_expired_tickets`).
   - **Token Issuer Blacklist / Freeze Pre-Flight + Rescue Override:** Before locking Leg 2, `EvmAdapter` and `SolanaAdapter` simulate `claim` and check `isBlackListed` / `paused` / `vault.is_frozen()`. If an issuer blacklists a participant *mid-swap*, both `MastercoinXmrEvmSwap.sol` and the Solana Anchor program allow the authenticated `recipient`/`depositor` to pass a non-zero `payout_override` address on `claim`/`refund` so funds are never permanently grief-trapped.
   - **Fee-on-Transfer Rejection:** Both `MastercoinXmrEvmSwap.sol` (`received != amount -> revert FeeOnTransferUnsupported`) and Solana `lock_spl` (`vault.reload()?.amount == amount`) reject fee-on-transfer / Token-2022 transfer-fee mints at lock time.
   - **Zero-Griefing `lockWithPermit`:** `try IERC20Permit(asset).permit(...) {} catch {}` prevents mempool permit-front-running from reverting an honest lock transaction.

### 3.5 Fee & Liquidity-Router Economics

1. **Zero Protocol Fee (`protocol_fee_bps == 0`):** Enforced structurally in `SignedMakerQuote::verify_structural()` (`clearinghouse.rs:306`) and in `MUCS-WIRE-v1`. Neither Mastercoin L1 nor any MUCS contract/router collects a protocol toll.
2. **Exact-Rational Maker Spreads:** Every Maker prices inventory risk, gas cost, and free-option value strictly via integer ratios `to_atomic = floor(from_atomic * rate_num / rate_den)` (`u128` checked arithmetic; zero floating-point non-determinism).
3. **Gasless User Onboarding (Sponsor & Paymaster Rail):**
   - **Bitcoin / Mastercoin L1 / PQ STARK:** Users holding `0 BTC` attach a 2-phase non-custodial PSBT sponsorship leg via `mastercoin-sponsor` (`--fee-utxo`), paying the sponsor a micro-amount of the swapped Mastercoin asset atomically inside the same Bitcoin transaction.
   - **EVM:** XMR/BTC sellers (`Bob`) need **0 ETH** natively because `claim(swap, s_b, address(0))` is permissionless to relay and always pays `swap.recipient`. EVM depositors (`Alice` with `0 ETH`) use EIP-7702 / ERC-4337 Paymasters or a stateless `Permit2LockRouter` witnessing the full `Swap` tuple (never bare ERC-2612 relay; see [MULTICHAIN-XMR-SWAP-SPEC.md](MULTICHAIN-XMR-SWAP-SPEC.md) §3).
   - **Solana:** Any fee-payer relayer may co-sign `claim` while funds strictly route to `escrow.recipient`'s ATA.
4. **Opt-In `MSC` (`#1`) Maker Bonds & Private WoT Discovery:**
   - Liquidity Makers and Clearinghouse routers may optionally publish a verifiable on-chain `MSC` (`#1`) bond via `mastercoin-escrow::wot_pq` (`BondCapacityLedger` + `BondDelegationProof` enforcing `verify_pubkey_controls_bond_address` and `∑ share_i <= 10,000 bps` to prevent whale-spoofing and double-counting; [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) §2.5).
   - Wallets rank routes by: **(1) highest exact `output_atomic`**, **(2) fewest hops**, **(3) highest verified `WotGraph` + bond-backed `reputation_score`** — while keeping bonding **100% opt-in and never a permissioning gate**.
5. **Deterministic Route Privacy Selection (`stealth_route.rs`):**
   - For swaps above `policy.unit_base`, wallets automatically offer **Stealth Route** decomposition into `1-2-5 × 10^k` standard liquidity denominations distributed across `>= 2` independent Tor v3 `.onion` Makers with CSPRNG Fisher-Yates order shuffling, randomized inter-tranche delays (`45–420 s`), and per-tranche RFC 1929 Tor SOCKS5 stream isolation tokens.

---

## 4. Wire Message Schema (`MUCS-WIRE-v1`)

All off-chain MUCS negotiation, proof exchange, lock notification, and watchtower messages travel over **`PrivateLink`** (`mastercoin-swap/src/private_link.rs`, `TorStrict` SOCKS5 `ATYP = 0x03`, RFC 8439 ChaCha20-Poly1305 AEAD, fixed-bucket padding `512 B .. 128 KiB`, post-AEAD bounded replay cache of `4,096` entries).

### 4.1 Hard Decoder Safety Rules (Zero Unguarded `Vec` Allocations)

Every MUCS binary decoder MUST obey five mandatory memory-safety invariants (`MUCS-WIRE-01..05`):

1. **Exact Envelope Cap:** Total decoded frame MUST satisfy `frame.len() <= MAX_MUCS_FRAME_BYTES` (`131_068` B — matching `MAX_PRIVATE_PLAINTEXT_BYTES` in `private_link.rs:42` so every MUCS message fits inside one `PrivateLink` 128 KiB padded bucket; STARK proofs up to `MAX_STARK_PROOF_BYTES = 262_144` travel via hash-referenced `StarkShieldedHandoff` chunked DA or L1 Tapscript witness, NEVER inline in an unbounded RFQ frame!).
2. **Zero Unguarded `Vec::with_capacity`:** Before allocating ANY variable-length vector or string with declared length `n` (bytes or element count), the decoder MUST assert BOTH:
   - `n <= FIELD_MAX_BOUND` (compile-time constant), AND
   - `remaining_input_bytes >= n.checked_mul(MIN_ELEMENT_WIRE_BYTES)` (proving the wire buffer physically contains the claimed data before allocating a single heap byte).
3. **Canonical Big-Endian Integers & Zero Trailing Garbage:** All fixed integers (`u16`, `u32`, `u64`, `u128`) are big-endian. After reading the declared message body, `cursor == frame.len()` MUST hold; any trailing bytes return `Err(TrailingBytes)`.
4. **Canonical Field & Point Validation at Parse Boundary:**
   - Every `StarkDigest` (`[u8; 32]`) MUST reject any 4-byte BE limb `>= 0x7800_0001` (`BabyBear` prime $p$).
   - Every compressed `secp256k1` pubkey (`[u8; 33]`) MUST start with `0x02` or `0x03` and parse on-curve.
   - Every `Ed25519` point (`[u8; 32]`) MUST decode canonically and satisfy `[L_ed]P == O` and `P != O` (rejecting identity and 8-torsion).
   - Every ASCII/UTF-8 string field (`endpoint`, `symbol`, `network`, `tx_id`) MUST reject control chars (`<= 0x20`, `>= 0x7f`) and HTML/JSON injection delimiters (`<`, `>`, `"`, `'`, `\`).
5. **Domain-Separated Signing Tags:** Every signed message computes `SHA256("Mastercoin:MUCS:v1:" || msg_type_u8 || canonical_body_without_sig)` — guaranteeing zero cross-message or cross-protocol signature replay.

### 4.2 Canonical Frame Header (`16` Fixed Bytes)

```text
Offset  Size  Field           Type / Constraint
------  ----  --------------  ---------------------------------------------------------
0       4     magic           [u8; 4] = b"MUCS" (0x4D 0x55 0x43 0x53)
4       1     version         u8      = 0x01 (reject unknown versions fail-closed)
5       1     msg_type        u8      = 0x01..=0x0B (see §4.3)
6       2     flags           u16 BE  = bit 0: PQ_MODE (1=SHA-256/WOTS+ PQ mode, 0=Adaptor)
                                        bit 1: PRIVACY_HUB_REQUIRED
                                        bits 2..15: MUST be 0 (reject unknown flags)
8       4     network_domain  u32 BE  = 0x4D53_4300 Mainnet | 0x4D53_4301 Testnet |
                                        0x4D53_4302 Signet  | 0x4D53_4303 Regtest
                                        (matches STARK-PRIVATE-TRANSFER-SPEC.md §1.2!)
12      4     body_len        u32 BE  <= MAX_MUCS_BODY_BYTES (131_052); MUST equal frame.len() - 16
```

### 4.3 Message Type Catalog & Exact Bounded Field Caps

| `msg_type` | Message Name | Fixed / Max Wire Size | Key Fields & Strict Compile-Time Bounds |
|---|---|---|---|
| `0x01` | `IntentAnnouncement` | `<= 1,024 B` | `intent_id[32]`, `from_asset` (`AssetRefWire <= 96 B`), `to_asset` (`<= 96 B`), `from_amount_u128`, `min_to_amount_u128`, `dest_rail_u8`, `dest_target` (`<= 512 B`, validated by `classify_destination`), `max_hops_u8` (`1..=2`), `require_privacy_u8`, `expires_at_u64`. |
| `0x02` | `QuoteOffer` | `<= 2,560 B` (classical) / `<= 4,096 B` (PQ WOTS+) | `quote_id[32]`, `maker_id[32]` (`xonly` or `WOTS+` root), `endpoint` (`<= 256 B`, Tor v3 `.onion:port` under `TorStrict`), `from_asset` (`<= 96 B`), `to_asset` (`<= 96 B`), `min_from_u128`, `max_from_u128`, `rate_num_u128`, `rate_den_u128`, `protocol_fee_bps_u16` (**MUST be `0`**), `reputation_u32`, `valid_until_u64`, `sig_scheme_u8` (`0x01` BIP-340 64 B, `0x02` `HashMerkleSignature <= 2,688 B` from `mastercoin-wire::pq_hash`), `sig_bytes`. |
| `0x03` | `RouteLockProposal` | `<= 4,096 B` | `clearing_id[32]`, `route_id[32]`, `hop_count_u8` (`1..=2`), per-hop (`<= 2` items): `{ quote_id[32], rail_u8, primitive_u8, chain_id_u64, input_u128, output_u128, t0_u64, t1_u64, claim_commit_len_u8 (20\|32\|33), refund_commit_len_u8 (0\|20\|32\|33) }`, `quote_nonce[32]`. |
| `0x04` | `DleqCommitProof` | `<= 12,288 B` | `clearing_id[32]`, `role_u8` (`0x01` depositor, `0x02` recipient), `t_secp[33]`, `t_ed[32]`, `context_hash[32]` (`SHA256(adapter.domain_context)`), `proof_len_u16` (`<= 10,240 B`, exact canonical 128-round `Mastercoin:CrossCurveDLEQ:v2` blob). |
| `0x05` | `LockReceiptProof` | `<= 1,024 B` | `clearing_id[32]`, `hop_index_u8` (`0..=1`), `rail_u8`, `chain_id_u64`, `lock_tx_id` (`<= 128 B`), `lock_height_or_slot_u64`, `escrow_or_address` (`<= 128 B`), `nonce_or_vout_u64`, `t0_u64`, `t1_u64`. |
| `0x06` | `ReadySignal` | `<= 512 B` | `clearing_id[32]`, `hop_index_u8`, `ready_tx_id` (`<= 128 B`), `leg2_confs_u64`, `signer_sig` (`64 B` BIP-340 or optional `presig` `97 B`). |
| `0x07` | `ClaimReveal` | `<= 512 B` | `clearing_id[32]`, `hop_index_u8`, `claim_tx_id` (`<= 128 B`), `revealed_secret[32]` (validated immediately against `claim_commit` before persistence). |
| `0x08` | `RefundReveal` | `<= 512 B` | `clearing_id[32]`, `hop_index_u8`, `refund_tx_id` (`<= 128 B`), `has_secret_u8` (`0\|1`), `revealed_s_a[32]` (mandatory `has_secret_u8 == 1` when paired with Monero). |
| `0x09` | `StarkShieldedHandoff` | `<= 1,024 B` | `clearing_id[32]`, `direction_u8` (`0x01` ShieldEntry, `0x02` UnshieldExit), `asset_id_u32`, `delta_amount_u64`, `bound_account[33]`, `merkle_root[32]` (canonical `BabyBear`), `nullifiers[64]`, `new_commitments[64]`, `proof_sha256[32]`, `btc_commit_txid[32]`, `btc_reveal_txid[32]`, `encrypted_memo_len_u16` (`<= 512 B`). |
| `0x0A` | `WatchtowerAlert` | `<= 512 B` | `clearing_id[32]`, `rail_u8`, `alert_code_u16`, `remaining_secs_or_blocks_u64`, `recommended_action_u8` (strictly secret-free telemetry!). |
| `0x0B` | `ProtocolError` | `<= 512 B` | `clearing_id[32]` (or zero), `error_code_u16`, `detail_len_u16` (`<= 256 B` sanitized ASCII). |

### 4.4 Deterministic Compile-Time Bounds Table

```rust
pub const MUCS_MAGIC: [u8; 4] = *b"MUCS";
pub const MUCS_VERSION_V1: u8 = 0x01;
pub const MUCS_HEADER_LEN: usize = 16;
pub const MAX_MUCS_FRAME_BYTES: usize = 131_068; // Fits inside 1 PrivateLink 128 KiB bucket
pub const MAX_MUCS_BODY_BYTES: usize = MAX_MUCS_FRAME_BYTES - MUCS_HEADER_LEN;
pub const MAX_MUCS_HOPS: usize = 2;
pub const MAX_ENDPOINT_BYTES: usize = 256;
pub const MAX_DEST_TARGET_BYTES: usize = 512;
pub const MAX_ASSET_SYMBOL_BYTES: usize = 32;
pub const MAX_NETWORK_STR_BYTES: usize = 32;
pub const MAX_TX_ID_BYTES: usize = 128;
pub const MAX_DLEQ_PROOF_BYTES: usize = 10_240;
pub const MAX_PQ_SIG_BYTES: usize = 2_688;       // Bounded HashMerkleSignature from pq_hash.rs
pub const MAX_ENCRYPTED_MEMO_BYTES: usize = 512; // Matches STARK-PRIVATE-TRANSFER-SPEC §3.1
pub const MAX_ERROR_DETAIL_BYTES: usize = 256;
```

---

## 5. Threat Model & Adversarial Attack Matrix

### 5.1 Adversary Model

MUCS assumes a **Byzantine, financially motivated adversary** capable of any combination of:
- Operating malicious Makers, Takers, Clearinghouse relays, or RPC nodes;
- Controlling an EVM L2 centralized sequencer (soft-block reorgs or up to 24 h transaction censorship);
- Mining short PoW reorgs on Bitcoin/Litecoin/Monero (up to `min_finality_confs - 1` blocks);
- Issuing centralized stablecoin blacklists/freezes (`USDT` / `USDC`) mid-swap;
- Attempting Eclipse attacks, Bitcoin mempool RBF pinning, or network traffic correlation;
- Feeding adversarial/fuzzed wire packets, malformed STARK/DLEQ proofs, or multi-gigabyte HTTP/RPC responses;
- Operating either a **Harvest-Now-Decrypt-Later (HNDL)** quantum recorder today OR a **future live Cryptographically Relevant Quantum Computer (CRQC)** capable of running Shor's algorithm on `secp256k1` and `Ed25519`.

### 5.2 Complete Adversarial Attack Matrix

| # | Threat Class | Concrete Attack Vector | MUCS Structural Defense & Enforcement Point | Deterministic Refusal / Test Target |
|---|---|---|---|---|
| **A1** | **Reorg Race (PoW & PoS)** | Attacker funds Lock 1 on Arbitrum (`latest` soft block), Solana (`processed`/`confirmed`), or BTC (0–1 conf), waits for victim to fund Lock 2, then reorgs Lock 1 out. | `verify_lock_finalized` refuses `latest`/`confirmed` tags: requires Arbitrum/Base/OP `"safe"` (L1 batch-posted), Polygon `"finalized"`, Solana `"finalized"` (31+ rooted slots), BTC `>= 6` confs, Monero `>= 10` confs. `VerifiedCounterpartyLock` is `#[non_exhaustive]`. | `SwapError::InsufficientConfirmations` / `attack_reorg_soft_block_lock_refused` |
| **A2** | **Timelock Expiry Sandwich** | Attacker delays Leg 2 funding until `t0 - now < finality_wait_secs(leg2)` or proposes 2-hop route with `t_hop1 <= t_hop2 + stagger`, forcing victim to miss claim before `t1` while attacker claims AND refunds. | Disjoint `(t0, t1)` contract windows (`MastercoinXmrEvmSwap.sol`, Solana PDA) eliminate claim-vs-refund races; `verify_lock_finalized` checks exact lead-time & expiry inequalities (§3.3); Monero-coupled refunds ALWAYS reveal `s_a` so victim recovers 100% of XMR even after `t1`. | `SwapError::InvalidState("insufficient_timelock_margin")` / `attack_timelock_sandwich_and_stagger_collapse_refused` |
| **A3** | **Cross-Chain Clock Drift** | Exploiting skew between Bitcoin MTP (up to 2 h behind wall clock), Solana `Clock` drift, and EVM `block.timestamp` to trigger premature refund/expiry. | `ChainFinalityProfile::max_clock_skew_secs` (`7,200 s` BTC, `120 s` Solana, `60 s` EVM L2) is explicitly added to every cross-chain timelock inequality (§3.3) and sequencer head lag `> 30 s` fails closed. | `SwapError::InvalidState("clock_skew_exceeded")` / `attack_cross_chain_clock_drift_rejected` |
| **A4** | **Cross-Chain Griefing & Free-Option Abuse** | Attacker floods Clearinghouse with quote locks / opens swaps on volatile moves and abandons unfavorable legs, tying up Maker capital. | Fast-chain Taker locks FIRST (`CounterpartyToXmr`); quote TTL `<= 120 s`; per-pubkey cap `MAX_TICKETS_PER_TAKER = 4`; global `MAX_CLEARING_TICKETS = 1024` with expiry pruning; Makers price $\Delta_{\text{opt}}$ spread in `rate_num / rate_den`; optional WoT/bond reputation filter (`wot_pq.rs`). | `SwapError::InvalidState("ticket_quota_exceeded")` / `attack_clearinghouse_griefing_quota_and_expiry_prune` |
| **A5** | **Mid-Swap Stablecoin Blacklist / Fee-on-Transfer** | Tether/Circle blacklists `recipient` or `depositor` EOA/ATA mid-swap, or attacker locks a fee-on-transfer / Token-2022 transfer-fee token to under-fund escrow. | Pre-flight `isBlackListed`/`paused`/`is_frozen()` checks + `eth_call` claim dry-run; `FeeOnTransferUnsupported` balance-delta check on EVM & `vault.reload()?.amount == amount` on Solana; authenticated `payout_override` parameter on `claim` & `refund` rescues blacklisted accounts. | `FeeOnTransferUnsupported` / `UnauthorizedPayoutOverride` / `attack_blacklist_rescue_and_fee_token_refused` |
| **A6** | **ERC-2612 Permit Front-Run / Relay Theft** | Attacker front-runs `lockWithPermit` in mempool to consume nonce, OR untrusted relayer substitutes `recipient` using bare ERC-2612 permit. | `lockWithPermit` wraps `permit()` in `try/catch` (front-run tolerant) AND pins `depositor = msg.sender` (forbids bare ERC-2612 third-party relay); zero-ETH depositors must use EIP-7702/ERC-4337 Paymaster or `Permit2LockRouter` witnessing full `Swap` tuple. | `attack_permit_frontrun_tolerant_and_relay_theft_blocked` |
| **A7** | **Eclipse & Clearnet IP/DNS Leak** | Attacker eclipses user's single RPC or forces clearnet DNS resolution via crafted URI/endpoint to deanonymize Tor user or hide a `SwapClaimed` event. | `PrivacyTransportPolicy::TorStrict` (`private_link.rs`) permits ONLY 56-char Tor v3 `.onion` via SOCKS5 `ATYP = 0x03` (zero OS DNS) + pinned `pk` + checksum `cs`; per-tranche RFC 1929 stream isolation; Watchtower supports multi-RPC quorum comparison before declaring a lock unconfirmed or expired. | `SwapError::InvalidProof("clearnet_forbidden_in_tor_strict")` / `attack_clearnet_leak_and_pk_mitm_refused` |
| **A8** | **Mempool Pinning & L2 Sequencer Censorship** | Attacker pins a Bitcoin claim/refund tx via BIP-125 descendant chains, OR Arbitrum/OP sequencer censors Bob's `claim` across `[t0, t1)`. | Bitcoin P2TR key-path claim has single clean witness (no third-party spendable outputs to pin) + Watchtower RBF fee-bumping + `min_claim_window >= 144` blocks; Optimistic L2s enforce `t1 - t0 >= 93,600 s` (26 h > 24 h `SequencerInbox.forceInclusion` L1 escape hatch); EVM `revealedSecret[id]` avoids 10k-block `eth_getLogs` RPC truncation. | `attack_l2_window_below_force_inclusion_refused` |
| **A9** | **Malformed Proof & Codec OOM / Parser Differential** | Attacker sends `body_len = 0xFFFF_FFFF` to trigger `Vec::with_capacity` OOM panic; sends `262,145`-byte STARK proof; adds `p = 0x7800_0001` to a `BabyBear` nullifier limb; sends 8-torsion Ed25519 point or `s == 0`/`s >= N` secp256k1 scalar; replays Signet proof on Mainnet. | `MUCS-WIRE-01..05` strict bounds checked BEFORE any allocation (`MAX_MUCS_FRAME_BYTES = 131_068`, `MAX_SOLANA_RPC_RESPONSE_BYTES = 4 MiB`, `MAX_CLIENT_HTTP_RESPONSE_BYTES = 144 KiB`); canonical `BabyBear < p` limb check; `[L_ed]P == O && P != O` torsion check; `network_domain` + `chain_id` bound in every DLEQ/STARK/Solidity domain tag; post-AEAD replay cache (`4,096` entries). | `Err(WireBoundsExceeded)` / `Err(NonCanonicalFieldEncoding)` / `Err(InvalidProof)` / `attack_codec_oom_and_torsion_aliasing_refused` |
| **A10** | **Cross-Chain Edge Amount/Timing Correlation** | Passive chain observer links `1,234.567891 USDT` locked on Arbitrum at `T` to `X` XMR/STARK output at `T + 20m` across chains. | `stealth_route.rs` decomposes into canonical `1-2-5 × 10^k` denominations (`drop_unique_remainder = true`), splits across `>= 2` independent Tor Makers, CSPRNG Fisher-Yates shuffles order, adds random `45–420 s` jitter, and uses independent secrets on sequential privacy-hub hops. | `assess_edge_linkability` flags exact-amount / single-maker / zero-jitter schedules |
| **A11** | **Post-Trade Bond Spoofing / Whale Double-Counting** | 0-`MSC` Sybil Maker points `bond_address` at a dormant whale or splits one bond across 10 Sybil Makers for `10x` fake reputation. | `wot_pq::BondCapacityLedger` enforces `verify_pubkey_controls_bond_address` + explicit `BondDelegationProof` with `∑ share_i <= 10,000 bps` (`FULL_BOND_SHARE_BPS`). | `attack_bond_spoofing_and_overdelegation_refused` |
| **A12** | **Quantum Adversary (HNDL vs. Live CRQC)** | (1) Adversary records today's encrypted traffic & on-chain swaps to decrypt later (HNDL); (2) Future live CRQC solves `secp256k1`/`Ed25519` discrete log during `[t0, t1)` to forge adaptor claims or steal `s_b`. | **Exact two-regime defense detailed in §5.3 below.** | `attack_pq_mode_rejects_classical_only_sig_and_adaptor` |

### 5.3 Honest Quantum-Adversary Analysis: Privacy vs. Settlement Guarantees

MUCS does **not** hand-wave post-quantum security. It draws an explicit mathematical line between **Harvest-Now-Decrypt-Later (HNDL) privacy** and **live CRQC settlement soundness**:

| Surface | Today (`main`, Dec 2026) | Threat from HNDL (Record Today, Decrypt in 10 Years) | Threat from Live CRQC (Real-Time Shor's Algorithm) | MUCS Upgrade & Mode Selection |
|---|---|---|---|---|
| **Mastercoin PQ STARK Pool (`mastercoin-stark`)** | `BabyBear` + `Poseidon2BabyBear<24>` + `HidingFriPcs` + `SHA-256` outer FRI (`144`-bit PQ). | **SAFE.** Zero elliptic curves, zero pairings, zero lattices; recorded proofs reveal zero witness bits. | **SAFE.** Pure hash-based soundness (`>= 128`-bit PQ Grover/collision resistance). | Core PQ anchor of MUCS (active Signet/Regtest; mainnet gated at `NEVER_ACTIVATED_BLOCK`). |
| **Bitcoin L1 UTXO Spend Authorization** | Standard P2TR/P2WPKH (`secp256k1`) live; `mastercoin-pqsb` (`QSB_BLOCK`) built & Signet-rehearsed. | Public chain (no confidentiality claim). | Classical P2TR/ECDSA vulnerable once live CRQC runs faster than block confirmation; **QSB hash-based spends are SAFE.** | Mode 2 (PQ) pairs `mastercoin-pqsb` QSB funding/sweeps with SHA-256 HTLCs once `QSB_BLOCK` activates. |
| **Off-Chain Transport (`private_link.rs`)** | Ephemeral `secp256k1` ECDH + RFC 8439 ChaCha20-Poly1305 over Tor v3. | **EXPOSED TO HNDL!** A state adversary capturing Tor/link ciphertexts today could break ephemeral `secp256k1` ECDH in the future and read historical RFQ intents/endpoints. | **EXPOSED** to live MITM against pinned `secp256k1` `pk`. | **Slice C deliverable (`PrivateLink` v2):** Upgrade key exchange to **Hybrid `ML-KEM-768` (already in `mastercoin-shielded/src/pq_kem.rs`!) + `secp256k1` ECDH** (or PSK-hybrid `derive_psk_hybrid_key` from `mastercoin-wire/src/pq_hash.rs`), closing HNDL completely! |
| **Cross-Chain Swap Settlement (Mode 1 vs. Mode 2)** | Mode 1 uses `secp256k1` / `Ed25519` adaptor signatures + DLEQ. | **Minimal privacy loss on STARK/XMR**, EXCEPT a future CRQC solving `S_a`/`S_b` on public chains could link Monero 2-of-2 stealth outputs *retroactively* if `v_lock` or `S_lock` was observed on-chain! | **Mode 1 is EXPOSED** if a live CRQC solves `s_b` from `S_b` inside `[t0, t1)` and steals locked funds! | **MUCS Flag `PQ_MODE` (Mode 2):** Switches settlement to **100% hash-based `SHA-256` HTLCs** (`0x03`) + **`WOTS+` / `HashMerkleSignature`** (`mastercoin-wire::pq_hash`) for Maker quote authentication + **STARK PQ Shielded Hub (`mscp1...`)** — achieving **full post-quantum settlement AND privacy** across BTC (QSB), Mastercoin STARK, EVM, and Solana without elliptic-curve assumptions! *(Note: Monero's own L1 curve remains Ed25519 until Monero adopts a PQ curve; MUCS discloses this residual honestly rather than hiding it.)* |

---

## 6. Phased Implementation Slice Plan (Slice A / B / C)

To preserve zero-dependency discipline (`std`-only across all crates except `mastercoin-stark`'s pinned `Plonky3 =0.8.0`), zero `src/` consensus churn, and clear separation of concerns between **Gemini Ultra** (specs, wire schemas, CLI/UX, chain adapters, Solidity/Anchor contracts, integration/E2E harnesses) and **Muse Code** (Rust core state machine, cryptographic primitives & constant-time audits, `mastercoin-ledger-core`/`mastercoin-stark` boundaries, adversarial QA & security sign-off):

### Slice A — Frozen Spec, `MUCS-WIRE-v1` Codec, Unified Trait & Red-Team Attack Vectors

- **Goal:** Lock the canonical `MucsSettlementAdapter` trait, `MUCS-WIRE-v1` bounded codec, `SwapJournal` v2 schema (`JOURNAL_SCHEMA_VERSION = 2`, transparent v1 reader), and a complete 14-test red-team adversarial test suite before wiring live multi-chain execution.
- **Concrete Deliverables:**
  1. **Frozen Spec:** `doc/mastercoin/UNIVERSAL-SETTLEMENT-PROTOCOL-SPEC.md` (this document, reviewed and frozen by maintainer).
  2. **Bounded Wire & Trait Module (`rust/crates/mastercoin-swap/src/mucs/`):**
     - `mucs/wire.rs`: `MUCS-WIRE-v1` encoder/decoder for `0x01..=0x0B` enforcing `MUCS-WIRE-01..05` (zero unguarded `Vec` allocations, canonical `BabyBear`/point/string checks, golden hex test vectors).
     - `mucs/adapter.rs`: `MucsSettlementAdapter`, `ChainFinalityProfile`, `MucsChainFamily`, `SettlementPrimitive`, and zero-overhead compatibility bridges for existing `SwapLeg` and `CounterpartySettlementAdapter`.
     - `mucs/timelock.rs`: Pure, deterministic cross-chain timelock inequality & clock-skew validator (§3.3).
  3. **`SwapJournal` v2 (`journal.rs`):** Upgrade `JOURNAL_SCHEMA_VERSION = 2` adding `UniversalSwapRecord` + `UniversalSwapPhase` + `CounterpartyJournalEnvelope::{Bitcoin, Evm, Solana, MastercoinStark, Monero, Lightning, LegacyUtxo}`, with backward-compatible read migration for all v1 journals and unchanged `0600` fsync + volatile secret zeroization.
  4. **Slice A Adversarial Attack Suite (`rust/crates/mastercoin-swap/tests/mucs_attack_suite.rs`):** Deterministic unit/fuzz tests covering Attacks **A1–A12** (soft-block reorg refusal, timelock sandwich/stagger collapse, clock-skew overflow, codec OOM `u32::MAX` length prefix, trailing bytes, non-canonical `BabyBear >= p`, Ed25519 8-torsion, `protocol_fee_bps != 0`, clearnet leak under `TorStrict`, bond spoofing, PQ-mode classical refusal).
- **Agent Split:**
  - **Gemini Ultra:** Spec authoring/revisions, `mucs/wire.rs` golden vectors, `mucs/timelock.rs` per-chain tables, adversarial test vector scaffolding, CLI spec.
  - **Muse Code:** Core `MucsSettlementAdapter` + `SwapJournal` v2 persistence/zeroization review, constant-time/allocation audit of `mucs/wire.rs`, independent adversarial QA & CI verification.

### Slice B — Unified `BTC + Mastercoin + XMR + EVM` Adapter Engine & Multi-Chain Watchtower

- **Goal:** Wire Bitcoin L1, Mastercoin L1 + Path C1 STARK Turnstile, Monero, and EVM (`MastercoinXmrEvmSwap.sol` + optional PQ `MastercoinHtlcEvmSwap.sol`) into one `UniversalSettlementEngine` with crash-proof multi-chain `watchtower.rs` v2 and live public testnet E2E proofs.
- **Concrete Deliverables:**
  1. **`BitcoinAdapter` (`adapter/bitcoin.rs`):** Wraps existing `taproot_leg.rs`, `omni_leg.rs`, `omni_p2sh_leg.rs`, `utxo_leg.rs`, `ln_leg.rs`, and `utxo_htlc_leg.rs` into `MucsSettlementAdapter` (both Mode 1 Taproot adaptor and Mode 2 PQ SHA-256 HTLC).
  2. **`MastercoinStarkTurnstileAdapter` (`adapter/stark_turnstile.rs`):** Implements Path C1 (§2.3) composing `mastercoin-private-sender` (`Shield`/`Unshield` with `bound_account = L_swap`) + `mastercoin-sponsor` optional 0-BTC gas sponsorship against Signet/Regtest `FEATURE_PRIVATE_TRANSFER = 26`.
  3. **`UniversalSettlementEngine` (`mucs/engine.rs`):** Chain-neutral state machine orchestrating any pair `(AdapterA, AdapterB)` over `SwapJournal` v2, plus chain-aware 2-hop stagger inside `clearinghouse.rs`.
  4. **Multi-Chain Watchtower v2 (`watchtower.rs`):** Generalizes `evaluate_record` from BTC-height-only to `UniversalSwapRecord` across BTC heights, EVM `"safe"`/`"finalized"` timestamps, and Monero 10-block unlock sweeps, with multi-RPC quorum support.
  5. **EVM Mode 2 PQ Contract (`contracts/evm/MastercoinHtlcEvmSwap.sol`):** Minimal immutable SHA-256 HTLC sibling (~72 gas `0x02` precompile) with Foundry attack tests.
  6. **Live Public Testnet Proof:** `Ethereum Sepolia ↔ Monero Stagenet ↔ Bitcoin Signet ↔ Signet Plonky3 STARK (smscp1...)` end-to-end settlement & crash-recovery rehearsal.
- **Agent Split:**
  - **Gemini Ultra:** `EvmAdapter` Mode 2 + `MastercoinHtlcEvmSwap.sol` + Foundry tests, `BitcoinAdapter` & `MastercoinStarkTurnstileAdapter` integration, CLI commands (`mastercoin-swap mucs-quote|mucs-swap|mucs-resume`), Signet/Sepolia/Stagenet live E2E harness.
  - **Muse Code:** `UniversalSettlementEngine` state machine & crash-recovery invariants, `mastercoin-stark`/`mastercoin-ledger-core` turnstile boundary verification, `watchtower.rs` v2 concurrency/isolation audit, full adversarial QA sign-off.

### Slice C — Solana Adapter Deployment, STARK Shielded Auto-Routing & Hybrid-PQ `PrivateLink` v2

- **Goal:** Complete the 5-ecosystem matrix with live Solana SVM Anchor deployment, 1-click shielded auto-routing (`pay_intent` + `stealth_route` + `clearinghouse`), and Hybrid-PQ (`ML-KEM-768 + secp256k1`) `PrivateLink` v2 transport eliminating HNDL exposure.
- **Concrete Deliverables:**
  1. **Solana Anchor Escrow Program (`contracts/solana/programs/mastercoin_xmr_sol_swap/`):** Complete immutable Anchor program matching `adapter/solana.rs` 257-byte PDA layout (`lock_sol`, `lock_spl` Token/Token-2022 fee-check, `set_ready`, `claim` via `Ed25519SigVerify` `u16::MAX` introspection + Mode 2 `sol_sha256` HTLC, `refund`, `DepositorNonce` replay guard) + Devnet deployment & Devnet ↔ Stagenet/Signet E2E proof.
  2. **Unified Shielded Auto-Router (`pay_intent.rs` + `clearinghouse.rs` + `stealth_route.rs`):** One-command `mastercoin pay <any-chain-address-or-uri> --private` that automatically classifies destination, chooses 1-hop or sequential 2-hop privacy-hub routing (`XMR` or `mscp1...` STARK), applies `1-2-5 × 10^k` Stealth Route bucketing across independent Tor Makers, and attaches gasless sponsorship when native gas is zero.
  3. **Hybrid-PQ `PrivateLink` v2 (`private_link.rs`):** Integrates `mastercoin-shielded/src/pq_kem.rs` (`ML-KEM-768`) + `secp256k1` hybrid key exchange (plus optional `mastercoin-wire::pq_hash::derive_psk_hybrid_key` and `WOTS+` PQ quote authentication when `PQ_MODE` flag is set), closing the HNDL transport gap identified in §5.3.
  4. **Desktop & Mobile FFI Integration (`mastercoin-desktop`, `mastercoin-mobile-ffi`):** Exposes MUCS quote/intent/status surfaces with zero private keys leaving the local device.
- **Agent Split:**
  - **Gemini Ultra:** Solana Anchor program & Devnet E2E harness, `pay_intent` + `stealth_route` auto-routing CLI/Desktop UX, `mastercoin-mobile-ffi` bindings, operator runbook.
  - **Muse Code:** Hybrid-PQ `PrivateLink` v2 (`ML-KEM-768 + secp256k1` KEM combiner, key zeroization, RFC 8439 + FIPS 203 KAT parity), Solana `sysvar::instructions` offset-spoofing & SPL Token-2022 adversarial audit, final cross-crate QA gate.

### Summary Responsibility Matrix (Gemini Ultra vs. Muse Code)

| Area | Primary Owner | Reviewer / QA Gate |
|---|---|---|
| Protocol Specs, Wire Schemas, Timelock & Economic Tables | **Gemini Ultra** | Muse Code + Maintainer |
| Solidity (`contracts/evm/`) & Solana Anchor (`contracts/solana/`) Contracts | **Gemini Ultra** | Muse Code (Adversarial Audit) |
| Chain Adapters (`EvmAdapter`, `SolanaAdapter`, `BitcoinAdapter`, Turnstile) & CLI / Desktop UX | **Gemini Ultra** | Muse Code |
| `UniversalSettlementEngine`, `SwapJournal` v2, `watchtower.rs` v2 | **Muse Code** | Gemini Ultra (Integration E2E) |
| Cryptographic Core (`dleq.rs`, `secp340.rs`, `mastercoin-stark`, `mastercoin-ledger-core`, `PrivateLink` v2 PQ-KEM) | **Muse Code** | Independent Security Review |
| Adversarial Attack Suites (`mucs_attack_suite.rs`, Foundry, Fuzzing) | **Shared** (Gemini vectors + Muse red-team QA) | CI + Maintainer Sign-Off |
| Any Mainnet Activation Gate (`NEVER_ACTIVATED_BLOCK` / `QSB_BLOCK` / `FEATURE_PRIVATE_TRANSFER`) | **Maintainer Only** | Never automated by agents |

---

## 7. Related Specifications & Existing `main` Modules

- **[MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md)** — Canonical Mastercoin v2 L1/L2 architecture, registries, `MSC` zero-toll monetary model, and layer placement matrix.
- **[MULTICHAIN-XMR-SWAP-SPEC.md](MULTICHAIN-XMR-SWAP-SPEC.md)** — Mathematical proof of EVM `ecrecover` `R = G` (~3,000 gas), Solana `Ed25519SigVerify` fixed-`R = G_ed`, and Arbitrum `USDT → XMR` hero flow.
- **[CLEARINGHOUSE-AND-PRIVATE-LINK.md](CLEARINGHOUSE-AND-PRIVATE-LINK.md)** — Live operator guide for `clearinghouse.rs`, `private_link.rs` (`mastercoin://link?...`), and verified Sepolia ↔ Stagenet / Signet ↔ Stagenet testnet proofs.
- **[STARK-PRIVATE-TRANSFER-SPEC.md](STARK-PRIVATE-TRANSFER-SPEC.md)** — Frozen `MCL1-STARK-v1` Plonky3 `=0.8.0` 144-bit PQ STARK specification (`BabyBear`, `Poseidon2BabyBear<24>`, `HidingFriPcs`, 69 public inputs, 14 red-team tests).
- **[BITVM-BRIDGE.md](BITVM-BRIDGE.md)** & **[BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md)** — Honest `1-of-N` BitVM wrapped-BTC collateral profile and watcher/challenger design (explicitly separate from zero-custodian MUCS atomic settlement).
- **[PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md)** & **[PRIVACY-EDGE-CORRELATION.md](PRIVACY-EDGE-CORRELATION.md)** — Shielded pool privacy model and cross-chain amount/timing edge-correlation defenses.
- **[HASH-ONLY-CRYPTO-RESILIENCE.md](HASH-ONLY-CRYPTO-RESILIENCE.md)** & **[QSB-ADOPTION.md](QSB-ADOPTION.md)** — Hash-only post-quantum resilience primitives (`WOTS+`, `QSB_BLOCK`, `PQSB-SegWit`).
- **[PEG-DESIGN.md](PEG-DESIGN.md)**, **[L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md)**, **[COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md)**, & **[M8-SECURITY-AUDIT.md](M8-SECURITY-AUDIT.md)** — Optional higher-layer oracle-enabled applications (pegs, DLCs), escrow/WoT/bonds, and `mastercoin-swap` cryptographic audit baseline.
