# Mastercoin Privacy Foundation & Whitepaper Feature Architecture

This document reviews PR #12 (`cursor/mastercoin-layer-design-e10b`) and PR #15
(`prototype/mastercoin-shielded-poc`), specifies the hardened **Privacy Foundation v2**
implemented on top of PR #15, and defines how the original Mastercoin whitepaper
features layer cleanly on top while keeping Bitcoin/Omni L1 strictly consensus-compatible
(standard Type-0 SimpleSend and `OP_RETURN` anchors only; no Type 7 Send-to-Many or
unactivated consensus features).

---

## 1. Review of PR #12 & PR #15: Solid vs. Needs Hardening

### What Is Solid
- **Zero-consensus L1 boundary**: All shielded logic lives outside `src/`. Peg-in,
  peg-out, and unilateral refunds use standard Omni Class C Type-0 SimpleSend against a
  2-of-3 P2SH multisig (~400–401 vB measured on regtest `omnicored`).
- **Zero-trusted-setup cryptography**: Pedersen commitments (`C = v*H + r*G`), linkable
  1-of-N ring spend proofs (membership + re-randomized value + spend auth + deterministic
  key-image nullifier `I = sk * H_p(P)`), Schnorr balance conservation, ChaCha20-Poly1305
  stealth envelopes with read-only incoming auditor view keys (`(spend_pk, view_sk)`),
  and a pure-Rust 64-bit Bulletproofs IPA implementation (`688 B` vs. `5,162 B` for 40-bit AOS).
- **Dual-implementation auditability**: Independent Python and Rust implementations
  replay the exact same binary pool transcript to the identical `state_root`.
- **Compliance & liveness proofs**: Issuer freeze enforcement at peg-out without freezing
  the bridge reserve address; per-deposit `nLockTime` pre-signed Omni refunds proven to
  recover funds unilaterally under 2-of-3 operator halt.

### What Needs Hardening for the Real Foundation

| Area | PR #15 Prototype State | Hardening Required |
| --- | --- | --- |
| **Range proofs & precision** | `ShieldedTransfer` still uses 40-bit AOS (`2^40 - 1` ≈ 10,995.11 divisible tokens; ~12 KB/tx). `bulletproofs.rs` is standalone. | **Wire 64-bit Bulletproofs into `ShieldedTransferV2`** (full `u64` Omni precision, ~2.7 KB/tx, ~4.5× smaller). |
| **Input arity** | Single input only (`c_in_blinded`, `nullifier`). Fragmented notes cannot be consolidated. | **Multi-input `ShieldedTransferV2`** (`inputs: Vec<ShieldedInputV2>`, distinct-nullifier check, single aggregated balance proof). |
| **Asset model** | Single `property_id` per pool; single generator `H`; `tx.digest()` does not bind `pool_id`. | **Multi-asset Confidential Commitments** (`H_asset = HashToCurve("Mastercoin:AssetGen:v1", asset_id)`) + `pool_id` domain binding to prevent cross-pool replay and enable atomic multi-asset swaps. |
| **Ring scaling** | O(N) ring over full note prefix `[0..ring_size)`. | M1: fixed-size decoy index sets / CLSAG in M2; Merkle/accumulator membership in M3. |
| **State persistence & root** | In-memory Python lists/sets; O(N) full-rehash `compute_state_root()`. | **Durable append-only transcript WAL** with startup replay verification (M1); incremental Merkle tree (M2). |
| **L1 anti-equivocation** | Off-chain operator Schnorr attestations only. | **40-byte L1 `OP_RETURN` checkpoint** (`"MSC1" \|\| epoch_u32 \|\| state_root_32`, well within `MAX_OP_RETURN_RELAY = 83` B). |
| **Key custody & constant-time** | Single process holds all 3 operator WIFs; `poc-rs/src/secp256k1.rs` is not constant-time. | Split operators into independent signing daemons (M2); migrate signing/proving to audited constant-time `k256`/`secp256k1` (M3). |
| **Client proving UX** | Python proves in ~1.15s (AOS); Bulletproofs in Python would be prohibitive. | **Native Rust `prove-v2` / `verify-v2` CLI** (~100–250 ms prove, ~55 ms verify) invoked by wallets and proxy daemons. |

---

## 2. Privacy Foundation v2 Specification (Milestone 1)

### 2.1 Confidential Asset Generators
Each Omni property `asset_id: u32` has an independent, verifiable nothing-up-my-sleeve
Pedersen value generator:
```
H_asset = HashToCurve("Mastercoin:AssetGen:v1", be32(asset_id))
C(v, r, asset_id) = v * H_asset + r * G
```
Because the discrete logarithm between `H_a` and `H_b` (`a != b`) is unknown, any
valid balance proof:
```
sum_i(C_in'[i]) - sum_j(C_out[j]) - sum_k(exit_amount[k] * H_{exit_asset[k]}) = dr * G
```
mathematically enforces **per-asset value conservation** across arbitrarily many inputs,
outputs, and assets in a single transaction.

### 2.2 `ShieldedTransferV2` Wire Statement
- `version: u8 = 2`
- `pool_id: [u8; 32]` — binds the transaction to a specific federation/network instance
  (prevents cross-pool or testnet/mainnet replay).
- `inputs: Vec<ShieldedInputV2>` — each input provides `(ring_size, c_in_blinded, nullifier, ring_proof)`.
  All nullifiers within a transfer must be pairwise distinct and absent from the spent set.
- `outputs: Vec<ShieldedOutputV2>` — each output provides `(commitment, asset_tag, note_pk, envelope_bytes, bulletproof_64)`.
  `bulletproof_64` is a 688-byte 64-bit IPA range proof over base `asset_tag` (which is
  `H_asset` in M1, and generalizes seamlessly to blinded `H_asset + r_a*G` + surjection
  proofs for hidden-asset mode in M2).
- `exits: Vec<ShieldedExitV2>` — `(asset_id, amount, exit_address)` for peg-out burns.
- `balance_proof: SchnorrProof` — proves knowledge of `dr` over the aggregated balance point.

### 2.3 L1 `OP_RETURN` State-Root Checkpoints
To prevent silent federation rollback or equivocation without changing Omni consensus or
relay policy (`MAX_OP_RETURN_RELAY = 83` bytes):
```
Payload (40 bytes):  b"MSC1" (4 B) || epoch (u32 BE, 4 B) || state_root (32 B)
```
Operators sign `(pool_id || epoch || state_root)` with their quorum attestation keys,
and any party (operator or watchtower) anchors the 40-byte `OP_RETURN` on Bitcoin L1.
Clients verify `GET /checkpoint` against L1 `OP_RETURN` history and can download the
full binary log from `GET /transcript` for independent Rust replay.

---

## 3. Layering Original Mastercoin Whitepaper Features

All four flagship features from J.R. Willett's original Mastercoin whitepaper layer
directly on top of the v2 Note + Nullifier + Multi-Asset + Multi-Input foundation with
**zero L1 consensus changes**:

```
┌─────────────────────────────────────────────────────────────────────────┐
│  Whitepaper Application Layer (off-chain / shielded pool transitions)   │
│  ┌────────────────┐ ┌────────────────┐ ┌──────────────┐ ┌────────────┐  │
│  │ Savings / Rate │ │ Smart          │ │ Atomic       │ │ Bets /     │  │
│  │ Limited Vaults │ │ Properties     │ │ Shielded DEX │ │ CFDs (DLC) │  │
│  └───────┬────────┘ └───────┬────────┘ └──────┬───────┘ └─────┬──────┘  │
├──────────┴──────────────────┴─────────────────┴───────────────┴─────────┤
│  Mastercoin Privacy Foundation v2                                       │
│  • Multi-Input ShieldedTransferV2 + 64-bit Bulletproofs (688 B/out)     │
│  • Confidential Asset Generators H_asset + Stealth Envelopes / ViewKey  │
│  • Durable Transcript WAL + Quorum Attestations + 40-byte L1 Anchors    │
├─────────────────────────────────────────────────────────────────────────┤
│  Unmodified Omni Core / Bitcoin L1                                      │
│  • Standard Type-0 SimpleSend pegs (2-of-3 P2SH)                        │
│  • Per-deposit nLockTime pre-signed Omni refunds (unilateral exit)      │
│  • 40-byte OP_RETURN state-root checkpoints (<= 83 B relay limit)       │
└─────────────────────────────────────────────────────────────────────────┘
```

### 3.1 Savings / Rate-Limited Wallets (Guardian Vaults)
- **Whitepaper goal**: Protect cold/savings holdings with a per-epoch withdrawal limit
  and a Guardian key that can freeze/recover funds if the spending key is compromised.
- **Shielded design**: Add a **Vault Policy Predicate** to note spending:
  - Spending a Vault note enters a **Pending-Exit Note** locked until `unlock_epoch = current_epoch + D`
    (with an optional per-epoch cap verified via range proof on the withdrawn delta).
  - Before `unlock_epoch`, `guardian_pk` can co-sign a **Clawback Transfer** redirecting
    the pending-exit note to a fresh recovery stealth address.
  - After `unlock_epoch`, the owner's normal stealth spend key completes the withdrawal.
  - All amounts remain Pedersen-committed; only the epoch lock / guardian authorization
    is verified by the pool state machine.

### 3.2 Smart Properties (User-Issued Tokens)
- **Whitepaper goal**: Fixed-supply and managed-supply user currencies with issuer grant,
  revoke, and freeze controls.
- **Shielded design**:
  - **L1-bridged Omni properties**: Any existing Omni property pegs into the unified
    multi-asset shielded pool under `H_{property_id}` via standard Type-0 SimpleSend.
  - **Managed issuance & compliance**: Issuer `issuer_pk` can mint/burn within the pool's
    public supply ledger (`pegged_in / minted / burned`), while L1 `omni_sendfreeze`
    enforcement blocks frozen peg-out destinations without freezing the bridge reserve.
  - **Selective disclosure**: Incoming auditor view keys `(spend_pk, view_sk)` remain
    per-user and read-only.

### 3.3 Distributed Exchange (Atomic Shielded DEX)
- **Whitepaper goal**: Trustless exchange between OMNI/BTC and Smart Properties.
- **Shielded design**: **Atomic Multi-Asset Shielded Swaps** directly using `ShieldedTransferV2`:
  - Maker holds Asset A (`v_A * H_A + r_1 * G`) and wants Asset B (`v_B * H_B`).
  - Taker holds Asset B (`v_B * H_B + r_3 * G`) and wants Asset A (`v_A * H_A`).
  - Both construct a **single 2-input, 2+ output `ShieldedTransferV2`**:
    - Input 0 (Maker): spends `v_A` of Asset A.
    - Input 1 (Taker): spends `v_B` of Asset B.
    - Output 0 (to Maker): `v_B` of Asset B (plus optional Asset A change).
    - Output 1 (to Taker): `v_A` of Asset A (plus optional Asset B change).
  - Because `sum(C_in') - sum(C_out) = (r_in - r_out) * G`, the federation verifies
    **atomic settlement** across both assets in one ~3 KB transaction at 0 vB on L1,
    with zero counterparty risk and hidden amounts/identities.
  - Order discovery runs on a separate off-chain Intent/RFQ relay; the federation only
    sees and settles matched atomic transfers.

### 3.4 Bets / Contracts for Difference (Oracle-Attested CFDs)
- **Whitepaper goal**: Price-backed currencies and peer-to-peer bets/CFDs settled by a
  data feed / oracle.
- **Shielded design**: **DLC-Style Conditional Escrow Notes**:
  - **Open**: Long and Short submit a 2-input `ShieldedTransferV2` locking collateral
    into a **Contract Note** committed to `(oracle_pk, contract_id, expiry_epoch, payout_curve_hash, long_view_pk, short_view_pk)`.
  - **Settle**: After `expiry_epoch`, the Oracle signs `sig_oracle = SchnorrSign(oracle_sk, contract_id || price)`.
    Either party (or a watchtower) submits a settlement transfer providing `sig_oracle`
    and proving `payout_long + payout_short == collateral` under the committed curve,
    minting fresh shielded stealth notes to Long and Short.
  - **Timeout / Cancel**: Mutual cooperative close or expiry refund path returns collateral
    if the oracle disappears.

---

## 4. Implementation Milestones

- **Milestone 1 (this branch, `feat/mastercoin-privacy-v2`)**:
  - Wire 64-bit Bulletproofs (`688 B/output`) into `ShieldedTransferV2` in Rust & Python.
  - Add multi-input spends + Confidential Asset generators `H_asset` + `pool_id` binding.
  - Add native Rust `prove-v2` / `verify-v2` / `bench-v2` / `asset-gen` CLI subcommands.
  - Add 40-byte L1 `OP_RETURN` checkpoint codec, durable transcript save/load, and
    `GET /checkpoint` + `GET /transcript` HTTP endpoints.
  - Prove end-to-end: 64-bit amounts (`> 2^40`), multi-input consolidation, and an
    **Atomic Multi-Asset Shielded DEX Swap** (with cross-asset inflation tamper tests).
- **Milestone 2**: Fixed-size decoy ring / CLSAG + blinded asset tags with surjection
  proofs + incremental Merkle note tree + split multi-process operator signers.
- **Milestone 3**: Savings/Guardian Vault note predicates + Oracle-attested CFD escrow
  notes + constant-time `k256`/`secp256k1` signing backend.
- **Milestone 4**: Signet end-to-end deployment with live `OP_RETURN` L1 checkpoints and
  Mastercoin-Qt wallet proxy integration.
