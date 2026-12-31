<!-- Source: Gemini spec job 20261221-1944-mcb-gemini-multichain-xmr-swap-spec (approved by Antony Vo 2026-12-21). Stacked on PR #747. Desk-bridge transport header and handoff log stripped on commit; spec body below is verbatim. -->

> **Implementation status / errata (Slice 1, PR #753 — read before citing the body as built).**
> The verbatim body below is the approved *design target* for all three adapters. Slice 1
> landed only: the `CounterpartySettlementAdapter` trait (`adapter/mod.rs`), the
> `EvmAdapter` scaffold (`adapter/evm.rs`, chain I/O deferred to Slice 3), the
> `MastercoinXmrEvmSwap.sol` escrow, and its Foundry attack tests. In particular the
> `SwapJournal` v2 upgrade described in §1 **has not landed**: `journal.rs` still sets
> `JOURNAL_SCHEMA_VERSION = 1` and rejects other versions on load; there is no
> `UniversalSwapRecord`/`UniversalSwapPhase` persistence, no v1-reading v2 journal, and
> no `engine.rs`, `adapter/bitcoin.rs`, or `adapter/solana.rs` yet.
> `CounterpartyJournalEnvelope` currently exists only as an in-memory type in
> `adapter/mod.rs`; `journal.rs` does not write it. Treat every "UPGRADED"/v2 journal
> statement below as planned, not implemented.
>
> **Follow-up implementation PRs (25 Dec 2026 — Issue [#779](https://github.com/mastercoin-MSC/mastercoin-core/issues/779), open & 6/6 CI green, pending maintainer merge):**
> Slice 3 `EvmAdapter` chain I/O (PR [#780](https://github.com/mastercoin-MSC/mastercoin-core/pull/780), live-proven on Public Ethereum Sepolia ↔ Public Monero Stagenet), `SolanaAdapter` (PR [#781](https://github.com/mastercoin-MSC/mastercoin-core/pull/781)), `LightningSwapLeg` (PR [#782](https://github.com/mastercoin-MSC/mastercoin-core/pull/782)), `LegacyUtxoHtlcLeg` (PR [#783](https://github.com/mastercoin-MSC/mastercoin-core/pull/783)), the Unified Clearinghouse & 2-Hop Privacy Router (PR [#786](https://github.com/mastercoin-MSC/mastercoin-core/pull/786)), and Fail-Closed `private_link` + CLI (PR [#788](https://github.com/mastercoin-MSC/mastercoin-core/pull/788)). See **[CLEARINGHOUSE-AND-PRIVATE-LINK.md](CLEARINGHOUSE-AND-PRIVATE-LINK.md)** for the live operator guide and public testnet proof registry.
>
> **DLEQ context as built** (`EvmAdapter::dleq_domain_context`, the only place this
> context is computed — the escrow contract never sees the Monero leg and computes no
> DLEQ context, so there is no Solidity encoding to keep in sync):
> `"Mastercoin:XmrEvmSwap:DLEQ:v1:" || u32_be(role_len) || role || u64_be(chain_id) || escrow[20] || asset[20] || u128_be(amount_atomic) || u8(monero_network standard prefix: 0x12 mainnet / 0x18 stagenet / 0x35 testnet) || u128_be(xmr_amount_piconero) || depositor[20] || recipient[20] || u64_be(t0) || u64_be(t1) || quote_nonce[32]`.
> This differs from the §3 Step 0 shorthand in three descriptive respects: the role is
> length-prefixed, the EVM amount is a 16-byte big-endian `u128` (not `amount_u256`),
> and `depositor`/`recipient`/`t0`/`t1` are additionally bound. The Monero network and
> XMR amount binding that §3 requires is included as shown.

# Universal 3-Adapter Trustless XMR Swap Specification (`Arbitrum USDT -> XMR` Hero Flow)

> **TL;DR — Spec at a Glance**
>
> | Field | Summary |
> |---|---|
> | **Purpose** | Specifies a zero-custodian, cross-curve atomic swap architecture coupling Bitcoin, EVM (Arbitrum/Ethereum USDT/USDC/ETH), and Solana legs to Monero 2-of-2 additive Ed25519 stealth locks with guaranteed secret reveal on both claim and refund. |
> | **Status** | Partially implemented in Rust & Solidity on `main` (`CounterpartySettlementAdapter`, `EvmAdapter`, `SolanaAdapter`, `MastercoinXmrEvmSwap.sol`, `clearinghouse`, `private_link`); `SwapJournal` remains `JOURNAL_SCHEMA_VERSION = 1` and unified `engine.rs` / `adapter/bitcoin.rs` are not yet landed. |
> | **Activation / Gate** | Zero L1 consensus changes (pure off-chain coordinator + standard Bitcoin, EVM, Solana, and Monero transactions; mainnet swaps remain un-audited). |
> | **Wire / Surface** | 128-round `Mastercoin:CrossCurveDLEQ:v2` proofs, `Mastercoin:XmrEvmSwap:DLEQ:v1:` domain context, EVM `ecrecover` (`0x01`) reveal escrow, and Solana `Ed25519SigVerify` fixed-nonce reveal. |
> | **Code Entrypoints** | [`rust/crates/mastercoin-swap/src/adapter/mod.rs`](../../rust/crates/mastercoin-swap/src/adapter/mod.rs), [`rust/crates/mastercoin-swap/src/adapter/evm.rs`](../../rust/crates/mastercoin-swap/src/adapter/evm.rs), [`rust/crates/mastercoin-swap/src/adapter/solana.rs`](../../rust/crates/mastercoin-swap/src/adapter/solana.rs), [`contracts/evm/MastercoinXmrEvmSwap.sol`](../../contracts/evm/MastercoinXmrEvmSwap.sol) |
> | **Read Next** | [CLEARINGHOUSE-AND-PRIVATE-LINK.md](CLEARINGHOUSE-AND-PRIVATE-LINK.md), [SWAP-PREFLIGHT-SPEC.md](SWAP-PREFLIGHT-SPEC.md) |

- **Job ID:** `20261221-1944-mcb-gemini-multichain-xmr-swap-spec`
- **From:** Gemini (`agent-gemini` on `vo-lenovo`) -> Mastercoin Bot (`approved_by: Antony Vo 2026-12-21`)
- **Model & Effort Used:** Gemini 4 Carbon (High effort)
- **Base Repo & Reference Head:** `mastercoin-MSC/mastercoin-core` â€” PR #747 (`muse/20261220-742-swap-repair-r2`, SHA `a12a823355613d1cf7b95cb7af8b9364f285e5a9`, `rust/crates/mastercoin-swap`)
- **Trust Model:** Zero-custodian, zero-KYC, zero-admin-key, zero-protocol-fee, non-gameable 2-party atomic settlement

---

## Executive Architectural Summary

In `rust/crates/mastercoin-swap` (PR #747), the **Monero leg and cross-curve cryptographic core** are already zero-dependency and chain-independent:
1. **`dleq.rs`**: 192-bit `AdaptorSecret` (`t in [1, 2^192)`), fixed 128-round `Mastercoin:CrossCurveDLEQ:v2` zero-knowledge proofs (`secp256k1 <-> Ed25519`), negative-delta scalar mapping (`N_secp - u -> L_ed - u`), and torsion-rejecting constant-time `Ed25519` arithmetic (`[L]P == O`).
2. **`monero_leg.rs` & `daemon.rs`**: Original `0x01`-padded `keccak256` (identical to Ethereum's `keccak256`), 2-of-2 additive Monero stealth lock derivation $S_{\text{lock}} = S_A + S_B$ (`derive_2of2_monero_lock_spend_pk`), shared view-key scanning $v_{\text{lock}} = (v_a + v_b) \bmod L_{\text{ed}}$, `combine_monero_spend_keys_from_shares_be`, and zero-dependency HTTP/1.1 (+ SOCKS5/Tor) `monero-wallet-rpc` sweeping (`generate_from_keys` / `open_wallet` -> `refresh` -> `sweep_all`).
3. **`journal.rs`**: Atomic `0600` write-fsync-rename persistence with `write_volatile` + `SeqCst` secret scrubbing, which in `JOURNAL_SCHEMA_VERSION = 1` is still coupled at top level to Bitcoin Taproot (`btc_network`, `btc_p2tr_address`, `SwapPhase::BtcFunded`, etc.).

Because Monero has **no scripting language and no safe on-chain timelock**, every trustless `CounterpartyAsset <-> XMR` swap relies on the **same invariant**:
- The Monero output is always a **2-of-2 additive Ed25519 stealth output** $S_{\text{lock}} = S_{a,\text{ed}} + S_{b,\text{ed}}$ where **Alice** (Counterparty Locker / XMR Buyer, holding $s_a$) and **Bob** (XMR Locker / Counterparty Claimer, holding $s_b$) prove cross-curve or same-curve knowledge of $(s_a, s_b)$ before locking any funds.
- **Claiming** the counterparty escrow **must cryptographically verify and reveal $s_b$ on-chain**, enabling Alice to compute $s_{\text{lock}} = (s_a + s_b) \bmod L_{\text{ed}}$ and sweep her XMR.
- **Refunding** the counterparty escrow **must cryptographically verify and reveal $s_a$ on-chain**, enabling Bob to compute $s_{\text{lock}} = (s_b + s_a) \bmod L_{\text{ed}}$ and recover his XMRâ€”guaranteeing **zero stranded XMR** under crashes, aborts, or L2 sequencer outages.

All three counterparty ecosystems plug into this single engine via **`CounterpartySettlementAdapter`**:

| Adapter | Chains & Assets | Counterparty Curve | On-Chain Discrete-Log Secret Reveal Primitive | Cost |
|---|---|---|---|---|
| **`BitcoinAdapter`** | `BTC`, `LTC` (Taproot P2TR); `BCH`, `DOGE` (CLTV P2SH) | `secp256k1` (128-round DLEQ) | BIP-340 key-path adaptor sig + dual-key CSV refund adaptor (`737-F2`); `OP_CHECKDATASIG` / 2-party ECDSA adaptor for `BCH`/`DOGE` | 1 UTXO spend |
| **`EvmAdapter`** | Arbitrum, Base, Optimism, Polygon, Ethereum (`USDT`, `USDC`, `DAI`, `WBTC`, `ETH`) | `secp256k1` (128-round DLEQ) | Precompile `0x01` **`ecrecover(0, 27, GX, mulmod(s, GX, N)) == ethAddr(S_secp)`** + `(t0, t1)` dual timelocks | ~3,000 gas |
| **`SolanaAdapter`** | Solana (`SOL` + SPL / Token-2022 `USDC`, `USDT`) | **`Ed25519` directly** (native same-curve) | Precompile **`Ed25519SigVerify`** with fixed nonce $R = G_{\text{ed}}$, $S = (1 + k \cdot s) \bmod L_{\text{ed}}$ + `(t0, t1)` PDA escrow | ~2,280 CUs |

---

## 1. Rust `CounterpartySettlementAdapter` Trait, Shared Engine & `SwapJournal` v2

### 1.1 Module Layout in `rust/crates/mastercoin-swap/`

```text
rust/crates/mastercoin-swap/
â”œâ”€â”€ Cargo.toml                     # Remains zero external dependencies (mastercoin-wire only)
â””â”€â”€ src/
    â”œâ”€â”€ lib.rs
    â”œâ”€â”€ dleq.rs                    # UNCHANGED: 192-bit AdaptorSecret, 128-round CrossCurveDLEQ:v2, Ed25519 CT math
    â”œâ”€â”€ secp340.rs                 # UNCHANGED + eth_address_from_secp_point(AffinePoint) -> [u8; 20]
    â”œâ”€â”€ monero_leg.rs              # UNCHANGED: MoneroWalletRpcClient, keccak256 (0x01), 2-of-2 spend key combine
    â”œâ”€â”€ journal.rs                 # UPGRADED: JOURNAL_SCHEMA_VERSION = 2 (reads v1 transparently) + CounterpartyEnvelope
    â”œâ”€â”€ engine.rs                  # NEW: UniversalXmrSwapEngine<C: CounterpartySettlementAdapter>
    â””â”€â”€ adapter/
        â”œâ”€â”€ mod.rs                 # NEW: CounterpartySettlementAdapter trait + VerifiedCounterpartyLock token
        â”œâ”€â”€ bitcoin.rs             # NEW: BitcoinAdapter wrapping taproot_leg/utxo_leg (BTC/LTC) + CLTV ECDSA (BCH/DOGE)
        â”œâ”€â”€ evm.rs                 # NEW: EvmAdapter (Arbitrum/Base/OP/Polygon/ETH JSON-RPC + EIP-1559 RLP + ABI)
        â””â”€â”€ solana.rs              # NEW: SolanaAdapter (SOL + SPL USDC/USDT JSON-RPC + Ed25519 fixed-R reveal)
```

### 1.2 Rust Trait & Generalized `SwapJournal` v2 Definitions (`src/adapter/mod.rs` & `src/journal.rs`)

```rust
//! Universal 3-Adapter settlement boundary separating the shared Monero + DLEQ
//! engine and crash-safe `SwapJournal` from chain-specific counterparty settlement.

use std::time::Duration;
use crate::dleq::CrossCurveDLEQProof;
use crate::journal::{CounterpartyJournalEnvelope, SwapJournal, UniversalSwapRecord};
use crate::monero_leg::{MoneroNetwork, MoneroWalletRpcClient};
use crate::secp340::{AffinePoint, Scalar};
use crate::swap_leg::SwapError;

/// Curve coupling mode between the counterparty chain and Monero's Ed25519 curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterpartyCurve {
    /// `BitcoinAdapter` & `EvmAdapter`: requires 128-round `Mastercoin:CrossCurveDLEQ:v2`
    /// binding `S_secp = s * G_secp` and `S_ed = s * G_ed` for both `s_a` and `s_b`.
    Secp256k1CrossCurveDleq,
    /// `SolanaAdapter`: same Ed25519 group order `ED_L` on both legs (`S_ed = s * G_ed`);
    /// cross-curve DLEQ is optional/elided while reusing 192-bit `AdaptorSecret` storage.
    Ed25519NativeSameCurve,
}

/// Direction of value flow from the local participant's perspective.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapDirection {
    /// Hero Flow (e.g., User swaps Arbitrum USDT -> XMR):
    /// Local = Counterparty Depositor (`s_a`), Peer = XMR Locker / Counterparty Claimer (`s_b`).
    CounterpartyToXmr,
    /// Maker / Reverse Flow (e.g., Maker sells XMR -> Arbitrum USDT):
    /// Local = XMR Locker / Counterparty Claimer (`s_b`), Peer = Counterparty Depositor (`s_a`).
    XmrToCounterparty,
}

/// Capability token proving the counterparty lock was verified on-chain at required
/// finality depth, unblacklisted/unfrozen, with sufficient remaining time before `t0`
/// (generalizing PR #747 audit fix F2 `VerifiedBtcLock`).
///
/// `#[non_exhaustive]` ensures `fund_monero_lock_after_counterparty_lock` CANNOT be called
/// without passing through `CounterpartySettlementAdapter::verify_lock_finalized`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedCounterpartyLock {
    pub adapter_id: &'static str,
    pub chain_domain_id: String,
    pub lock_tx_id: String,
    pub asset_id: String,
    pub amount_atomic: u128,
    pub finalized_at_height_or_slot: u64,
    pub t0_unix_or_height: u64,
    pub t1_unix_or_height: u64,
}

/// Observed terminal outcome on the counterparty escrow leg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CounterpartySettlementStatus {
    /// Lock is active in `Pending` state (`now < t0` or awaiting `t0`).
    LockedPending { confirmations: u64 },
    /// Depositor marked `Ready` (or `now >= t0` window opened); claimable by XMR locker.
    ClaimWindowOpen { confirmations: u64 },
    /// Claim transaction finalized, revealing `s_b` (32-byte big-endian scalar) so
    /// the Counterparty Depositor sweeps XMR via `(s_a + s_b) mod ED_L`.
    Claimed {
        claim_tx_id: String,
        revealed_s_b_be: [u8; 32],
    },
    /// Refund transaction finalized, revealing `s_a` (32-byte big-endian scalar) so
    /// the XMR Locker recovers XMR via `(s_b + s_a) mod ED_L`.
    Refunded {
        refund_tx_id: String,
        revealed_s_a_be: [u8; 32],
    },
}

/// Universal counterparty settlement adapter implemented by:
/// 1. `BitcoinAdapter` (`BTC`, `LTC`, `BCH`, `DOGE`)
/// 2. `EvmAdapter` (`Arbitrum`, `Base`, `Optimism`, `Polygon`, `Ethereum`)
/// 3. `SolanaAdapter` (`SOL` + SPL / Token-2022 `USDC`, `USDT`)
pub trait CounterpartySettlementAdapter: Send + Sync {
    type LockParams: Clone + std::fmt::Debug;
    type LockHandle: Clone + std::fmt::Debug;

    /// Canonical adapter slug (`"bitcoin-utxo"`, `"evm-escrow-v1"`, `"solana-anchor-v1"`).
    fn adapter_id(&self) -> &'static str;

    /// Underlying curve coupling (`Secp256k1CrossCurveDleq` vs `Ed25519NativeSameCurve`).
    fn curve_mode(&self) -> CounterpartyCurve;

    /// Canonical domain-separated transcript bytes bound into `Mastercoin:CrossCurveDLEQ:v2`
    /// (`chain_id` / `genesis_hash` + `escrow_program_or_contract` + `asset` + `amounts` + `quote_nonce`).
    fn dleq_domain_context(&self, params: &Self::LockParams, role_tag: &[u8]) -> Vec<u8>;

    /// Minimum safety buffer (seconds or blocks) that MUST remain before `t0` for the XMR
    /// locker to broadcast the Monero lock transaction (e.g., `2_100s` = 35 min for 10 XMR confs + margin).
    fn min_xmr_lock_lead_time(&self) -> u64;

    /// Minimum counterparty finality confirmations required before the XMR locker sweeps XMR
    /// or funds XMR (generalizing PR #747 `effective_btc_sweep_min_confs`).
    fn verify_lock_finalized(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
        expected_s_a_secp: Option<&[u8; 33]>,
        expected_s_a_ed: &[u8; 32],
        expected_s_b_secp: Option<&[u8; 33]>,
        expected_s_b_ed: &[u8; 32],
    ) -> Result<VerifiedCounterpartyLock, SwapError>;

    /// Step 1 (Counterparty Depositor / Alice): Lock asset on the counterparty chain
    /// committing to `S_b` (claim commitment) and `S_a` (refund commitment) under `(t0, t1)`.
    fn fund_counterparty_lock(
        &self,
        params: &Self::LockParams,
    ) -> Result<(Self::LockHandle, CounterpartyJournalEnvelope), SwapError>;

    /// Step 3 (Optional Fast-Path, Counterparty Depositor / Alice): After observing `>= 10`
    /// Monero confirmations on `S_lock`, transition escrow from `Pending -> Ready` so Bob
    /// can claim immediately without waiting for `t0`. No-op on UTXO chains where adaptor
    /// pre-signatures are exchanged off-chain once XMR reaches 10 confirmations.
    fn signal_xmr_locked_ready(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
    ) -> Result<Option<String>, SwapError>;

    /// Step 4 (XMR Locker / Bob): Claim counterparty funds using `s_b_be`, atomically
    /// publishing `s_b` on-chain. Optional `payout_override` rescues funds if `recipient` EOA
    /// was mid-swap blacklisted by a centralized token issuer (`USDT`/`USDC`).
    fn claim_with_secret_s_b(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
        s_b_be: &[u8; 32],
        payout_override: Option<&str>,
    ) -> Result<String, SwapError>;

    /// Abort / Expiry Path (Counterparty Depositor / Alice): Refund counterparty funds
    /// (allowed when `Pending && now < t0`, or `now >= t1`) using `s_a_be`, atomically
    /// publishing `s_a` on-chain so Bob can always recover locked XMR.
    fn refund_with_secret_s_a(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
        s_a_be: &[u8; 32],
        payout_override: Option<&str>,
    ) -> Result<String, SwapError>;

    /// Poll or inspect the counterparty chain (via `eth_getLogs` / `gettxout` / PDA account + tx logs)
    /// to recover current state and extract `s_b` (on claim) or `s_a` (on refund).
    fn inspect_settlement(
        &self,
        params: &Self::LockParams,
        handle: &Self::LockHandle,
    ) -> Result<CounterpartySettlementStatus, SwapError>;

    /// Rehydrate `(LockParams, LockHandle)` deterministically from a persisted `SwapJournal` v2 envelope.
    fn rebuild_from_journal(
        &self,
        envelope: &CounterpartyJournalEnvelope,
    ) -> Result<(Self::LockParams, Self::LockHandle), SwapError>;
}
```

### 1.3 Concrete Adapter Summaries & `SwapJournal` v2 Envelope

```rust
/// Schema v2 journal phase (chain-neutral replacement for BTC-only `SwapPhase`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UniversalSwapPhase {
    Proposed,             // Handshake + DLEQ verified + persisted BEFORE any broadcast
    CounterpartyLocked,   // Leg 1 (Arbitrum USDT / BTC / SOL) locked on-chain
    MoneroLocked,         // Leg 2 (2-of-2 XMR stealth output) funded after VerifiedCounterpartyLock
    CounterpartyReady,    // 10 XMR confs verified; setReady() / claim presig released
    CounterpartyClaimed,  // s_b revealed on counterparty chain; ready for XMR claim sweep
    MoneroClaimSwept,     // Terminal: Alice swept XMR with (s_a + s_b) mod ED_L; secrets scrubbed
    CounterpartyRefunded, // s_a revealed on counterparty chain; ready for XMR refund sweep
    MoneroRefundSwept,    // Terminal: Bob recovered XMR with (s_b + s_a) mod ED_L; secrets scrubbed
    Aborted,              // Terminal: aborted prior to XMR lock; secrets scrubbed
}

/// Chain-specific persisted state inside `UniversalSwapRecord` (`JOURNAL_SCHEMA_VERSION = 2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CounterpartyJournalEnvelope {
    Bitcoin(BitcoinJournalState), // BTC/LTC Taproot dual-CSV (PR #747) + BCH/DOGE CLTV P2SH
    Evm(EvmJournalState),         // chain_id, escrow_addr, Swap tuple, finality_tag, lock_block, tx_hashes
    Solana(SolanaJournalState),   // cluster, program_id, escrow_pda, vault_pda, mint, t0, t1, nonce, slot
}
```

- **Helper `eth_address_from_secp_point(pt: AffinePoint) -> [u8; 20]` in `secp340.rs`:**
  Serializes uncompressed `(X_be_32 || Y_be_32)` (`64` bytes, rejecting `AffinePoint::INFINITY`), hashes with `crate::monero_leg::keccak256` (`0x01` pad), and returns bytes `[12..32]`. Zero new dependencies.
- **Adapter 1 (`BitcoinAdapter`)**:
  - `BTC` (`bc1p`/`tb1p`, 6 sweep confs) & `LTC` (`ltc1p`/`tltc1p`, 24 sweep confs, canonical L1 P2TR excluding MWEB extension blocks): delegates directly to PR #747's `BitcoinTaprootLeg` / `UtxoTaprootLeg` with aggregate internal key `lift_x(P_maker) + T_secp` (`712-F2`) and dual-key CSV refund `TaprootLockDescriptor::derive_dual_refund` (`737-F2`).
  - `BCH` (15 sweep confs) & `DOGE` (60 sweep confs): `BCH` uses `OP_CHECKLOCKTIMEVERIFY` + `OP_CHECKDATASIG` fixed-nonce scalar reveal in P2SH32; `DOGE` uses BIP-65 `OP_CHECKLOCKTIMEVERIFY` + 2-party `secp256k1` ECDSA adaptor signatures over P2SH.
- **Adapter 2 (`EvmAdapter`)**:
  - Zero-dependency HTTP/1.1 JSON-RPC 2.0 (+ SOCKS5/Tor) client + EIP-1559 Type-2 transaction RLP encoder/signer using `secp340` + `monero_leg::keccak256`.
  - Supports **Arbitrum One** (`42161`) / **Arbitrum Sepolia** (`421614`), **Base** (`8453`), **Optimism** (`10`), **Polygon PoS** (`137`), and **Ethereum** (`1` / `11155111`).
  - Enforces chain-appropriate finality tags (`EvmFinalityTag::Safe` = L1 batch-posted on Arbitrum/Base/Optimism; `Finalized` on Polygon PoS; `Safe` or `>= 3` L1 blocks on Ethereum).
- **Adapter 3 (`SolanaAdapter`)**:
  - Zero-dependency HTTP/1.1 Solana JSON-RPC client (`commitment: "finalized"`) supporting native `SOL` and SPL Token / Token-2022 `USDC` & `USDT` via Anchor PDA escrow (Section 4).

---

## 2. Immutable Solidity Escrow Contract (`MastercoinXmrEvmSwap.sol`)

### 2.1 Mathematical Proof of the ~3,000-Gas `ecrecover` Secret Reveal (`R = G_secp`)

Recall the Ethereum Yellow Paper (`0x01` `ECDSARECOVER`) recovery equation for `ecrecover(bytes32 z, uint8 v, bytes32 r, bytes32 s_sig)`:
$$Q = r^{-1}(s_{\text{sig}} R - z G_{\text{secp}})$$
Fix $R = G_{\text{secp}}$:
- $G_x = \texttt{0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798} \in [1, N_{\text{secp}} - 1]$.
- $G_y = \texttt{0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8}$ is **even** (`G_y & 1 == 0`), so **`v = 27`**.
- Set $z = 0$, $r = G_x$, and $s_{\text{sig}} = (k \cdot G_x) \bmod N_{\text{secp}}$ (`mulmod(k, GX, SECP256K1_N)`). Because $N_{\text{secp}}$ is prime and $1 \le k < N_{\text{secp}}$, $s_{\text{sig}} \in [1, N_{\text{secp}} - 1]$ is **never zero** (note: raw precompile `0x01` accepts the full $[1, N_{\text{secp}} - 1]$ range without EIP-2 half-order restriction).
- Substituting into `ecrecover`:
  $$Q = G_x^{-1}\big(((k \cdot G_x) \bmod N_{\text{secp}}) \cdot G_{\text{secp}} - 0 \cdot G_{\text{secp}}\big) = k \cdot G_{\text{secp}}$$
  `ecrecover` returns `ethAddr(k * G_secp) = keccak256(X_be || Y_be)[12..32]` in **3,000 gas**!
- **Why 160-bit `ethAddr(S_secp)` has full 128-bit security (no $2^{80}$ birthday attack):** Neither party trusts a bare 20-byte address at setup. Both parties exchange the **full 33-byte compressed `secp256k1` point $S_{\text{secp}}$** and verify the 128-round `Mastercoin:CrossCurveDLEQ:v2` proof off-chain before locking, then independently compute `ethAddr(S_secp)`. Finding $k' \ne k$ matching an already-fixed `ethAddr(S_secp)` requires a $2^{160}$ second-preimage attack on Keccak-256 (harder than `secp256k1`'s $2^{128}$ discrete log).

### 2.2 Complete Contract (`contracts/evm/src/MastercoinXmrEvmSwap.sol`, 165 lines)

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Permit.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @title MastercoinXmrEvmSwap
/// @notice Immutable, zero-custodian, zero-fee EVM <-> Monero atomic swap escrow using
///         `ecrecover` discrete-log secret reveal (`R = G`) and dual timelocks (`t0`/`t1`).
contract MastercoinXmrEvmSwap {
    using SafeERC20 for IERC20;

    enum Stage { Invalid, Pending, Ready, Completed }

    struct Swap {
        address depositor;        // EVM asset locker (e.g. Alice selling Arbitrum USDT for XMR)
        address recipient;        // EVM claimer / XMR locker (e.g. Bob selling XMR for USDT)
        address asset;            // address(0) for native ETH, else ERC-20 token address
        uint256 amount;           // Exact atomic amount locked
        address claimCommitment;  // ethAddr(S_b_secp), where S_b_secp = s_b * G_secp
        address refundCommitment; // ethAddr(S_a_secp), where S_a_secp = s_a * G_secp
        uint64 t0;                // End of setup/early-abort window; start of open claim window
        uint64 t1;                // End of recipient claim window; start of post-expiry refund
        uint256 nonce;            // Contract-assigned monotonic nonce preventing replay
    }

    bytes32 public constant DOMAIN_TAG = keccak256("Mastercoin:XmrEvmSwap:v1");
    uint256 private constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 private constant GX =
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint256 public constant MIN_TIMEOUT_DELTA = 300; // 5-minute protocol floor per window

    uint256 public nextNonce;
    mapping(bytes32 => Stage) public swaps;

    error ZeroAddress();
    error ZeroAmount();
    error InvalidTimelocks();
    error InvalidStage();
    error Unauthorized();
    error UnauthorizedPayoutOverride();
    error UnexpectedMsgValue();
    error InvalidEthAmount();
    error FeeOnTransferUnsupported(uint256 expected, uint256 received);
    error InvalidSecret();
    error SecretMismatch();
    error EthTransferFailed();

    event SwapLocked(bytes32 indexed swapId, address indexed depositor, address indexed recipient, Swap swap);
    event SwapReady(bytes32 indexed swapId);
    event SwapClaimed(bytes32 indexed swapId, bytes32 secret, address indexed payoutTo);
    event SwapRefunded(bytes32 indexed swapId, bytes32 secret, address indexed payoutTo);

    /// @notice Compute domain-separated swapId binding `block.chainid` and `address(this)`.
    function computeSwapId(Swap memory s) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TAG, block.chainid, address(this), s));
    }

    /// @notice Lock native ETH (`asset == address(0)`) or pre-approved ERC-20 (`USDT`/`USDC`/`DAI`/`WBTC`).
    function lock(
        address recipient,
        address asset,
        uint256 amount,
        address claimCommitment,
        address refundCommitment,
        uint64 t0,
        uint64 t1
    ) external payable returns (bytes32 swapId, uint256 nonce) {
        return _lock(recipient, asset, amount, claimCommitment, refundCommitment, t0, t1);
    }

    /// @notice Single-tx ERC-2612 permit + lock (front-run tolerant via try/catch).
    function lockWithPermit(
        address recipient,
        address asset,
        uint256 amount,
        address claimCommitment,
        address refundCommitment,
        uint64 t0,
        uint64 t1,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (bytes32 swapId, uint256 nonce) {
        if (asset == address(0)) revert ZeroAddress();
        try IERC20Permit(asset).permit(msg.sender, address(this), amount, deadline, v, r, s) {} catch {}
        return _lock(recipient, asset, amount, claimCommitment, refundCommitment, t0, t1);
    }

    /// @notice Depositor marks XMR lock confirmed (>= 10 confs), opening claim immediately before `t0`.
    function setReady(Swap calldata s) external {
        if (msg.sender != s.depositor) revert Unauthorized();
        bytes32 id = computeSwapId(s);
        if (swaps[id] != Stage.Pending || block.timestamp >= s.t0) revert InvalidStage();
        swaps[id] = Stage.Ready;
        emit SwapReady(id);
    }

    /// @notice Claim locked asset by revealing `s_b` (`s_b * G_secp == S_b_secp`).
    function claim(Swap calldata s, bytes32 secret, address to) external {
        bytes32 id = computeSwapId(s);
        Stage st = swaps[id];
        if (!((st == Stage.Ready && block.timestamp < s.t1)
            || (st == Stage.Pending && block.timestamp >= s.t0 && block.timestamp < s.t1))) {
            revert InvalidStage();
        }
        address payout = to == address(0) ? s.recipient : to;
        if (payout != s.recipient && msg.sender != s.recipient) revert UnauthorizedPayoutOverride();

        _verifySecret(secret, s.claimCommitment);
        swaps[id] = Stage.Completed;
        emit SwapClaimed(id, secret, payout);
        _payout(s.asset, payout, s.amount);
    }

    /// @notice Refund locked asset by revealing `s_a` (`s_a * G_secp == S_a_secp`) so XMR is never stranded.
    function refund(Swap calldata s, bytes32 secret, address to) external {
        bytes32 id = computeSwapId(s);
        Stage st = swaps[id];
        if (!((st == Stage.Pending && block.timestamp < s.t0)
            || ((st == Stage.Pending || st == Stage.Ready) && block.timestamp >= s.t1))) {
            revert InvalidStage();
        }
        address payout = to == address(0) ? s.depositor : to;
        if (payout != s.depositor && msg.sender != s.depositor) revert UnauthorizedPayoutOverride();

        _verifySecret(secret, s.refundCommitment);
        swaps[id] = Stage.Completed;
        emit SwapRefunded(id, secret, payout);
        _payout(s.asset, payout, s.amount);
    }

    function _lock(
        address recipient,
        address asset,
        uint256 amount,
        address claimCommitment,
        address refundCommitment,
        uint64 t0,
        uint64 t1
    ) internal returns (bytes32 id, uint256 nonce) {
        if (recipient == address(0) || claimCommitment == address(0) || refundCommitment == address(0)) {
            revert ZeroAddress();
        }
        if (amount == 0) revert ZeroAmount();
        if (uint256(t0) < block.timestamp + MIN_TIMEOUT_DELTA || uint256(t1) < uint256(t0) + MIN_TIMEOUT_DELTA) {
            revert InvalidTimelocks();
        }
        nonce = nextNonce++;
        Swap memory s = Swap(msg.sender, recipient, asset, amount, claimCommitment, refundCommitment, t0, t1, nonce);
        id = computeSwapId(s);
        if (swaps[id] != Stage.Invalid) revert InvalidStage();
        swaps[id] = Stage.Pending;

        if (asset == address(0)) {
            if (msg.value != amount) revert InvalidEthAmount();
        } else {
            if (msg.value != 0) revert UnexpectedMsgValue();
            uint256 balBefore = IERC20(asset).balanceOf(address(this));
            IERC20(asset).safeTransferFrom(msg.sender, address(this), amount);
            uint256 received = IERC20(asset).balanceOf(address(this)) - balBefore;
            if (received != amount) revert FeeOnTransferUnsupported(amount, received);
        }
        emit SwapLocked(id, msg.sender, recipient, s);
    }

    function _verifySecret(bytes32 secret, address expectedCommitment) internal pure {
        uint256 k = uint256(secret);
        if (k == 0 || k >= SECP256K1_N) revert InvalidSecret();
        address recovered = ecrecover(bytes32(0), 27, bytes32(GX), bytes32(mulmod(k, GX, SECP256K1_N)));
        if (recovered == address(0) || recovered != expectedCommitment) revert SecretMismatch();
    }

    function _payout(address asset, address to, uint256 amount) internal {
        if (asset == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert EthTransferFailed();
        } else {
            IERC20(asset).safeTransfer(to, amount);
        }
    }
}
```

### 2.3 Dual-Timelock (`t0` / `t1`) State Transition Matrix

| Escrow `Stage` | Time Window | `setReady(s)` | `claim(s, s_b, to)` | `refund(s, s_a, to)` | Game-Theoretic Guarantee |
|---|---|---|---|---|---|
| `Pending` | `now < t0` | **Allowed** (`depositor` only -> `Ready`) | **Reverts** (prevents Bob stealing USDT before locking XMR) | **Allowed** (reveals `s_a`; if Bob already sent XMR, Bob sweeps XMR back via `s_a + s_b`) | Bob only broadcasts XMR when `t0 - now >= 2,100s` (35 min); early abort by Alice reveals `s_a` atomically. |
| `Ready` | `now < t0` | Reverts (`InvalidStage`) | **Allowed** (fast-path claim as soon as 10 XMR confs hit!) | **Reverts** (exclusive claim window for Bob until `t1`) | Happy-path swap settles in ~20 min (zero idle wait for `t0`). |
| `Pending` or `Ready` | `t0 <= now < t1` | Reverts (`InvalidStage`) | **Allowed** (Bob claims even if Alice crashed before calling `setReady`) | **Reverts** (eliminates claim-vs-refund race during `[t0, t1)`) | Alice cannot stall or race Bob once `t0` arrives. |
| `Pending` or `Ready` | `now >= t1` | Reverts (`InvalidStage`) | **Reverts** (eliminates post-expiry claim-vs-refund race) | **Allowed** (still requires `s_a`, revealing `s_a` on-chain!) | Even if Bob or the Arbitrum sequencer goes offline past `t1`, Alice's refund discloses `s_a` so Bob recovers 100% of his XMR. |

---

## 3. Exact Step-by-Step `Arbitrum USDT -> XMR` Hero Flow

### Actors & Production Parameters (Arbitrum One <-> Monero Mainnet)
- **Alice (`Taker` / `depositor`)**: Swaps `1,000.000000 USDT` (`1_000_000_000` units, 6 decimals, Arbitrum One `0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9`, `chain_id = 42161`) -> `XMR` into her self-custodial Monero address.
- **Bob (`Maker` / `recipient`)**: Locks `XMR` from `monero-wallet-rpc` -> receives `1,000 USDT` on Arbitrum One.
- **Timelocks:**
  - `t0 = lock_timestamp + 2,700s` (**45 minutes**: covers ~5â€“10 min Arbitrum `"safe"` L1 batch posting + ~20 min for 10 Monero blocks + 15 min buffer).
  - `t1 = t0 + 93,600s` (**26 hours** on Arbitrum Mainnet for swaps `>= $500`, exceeding Arbitrum's 24h `SequencerInbox.forceInclusion` L1 censorship/downtime delay; `t0 + 3,600s` = 60 min on Arbitrum Sepolia / micro-swaps).

### Step-by-Step Execution

1. **Step 0 â€” Quote & Mutual 128-Round `Mastercoin:CrossCurveDLEQ:v2` Handshake (Off-Chain HTTP/SOCKS5):**
   - Alice generates fresh 192-bit $s_a \in [1, 2^{192})$ (`generate_adaptor_secret()`), $(S_{a,\text{secp}}, S_{a,\text{ed}})$, view share $v_a$, and 128-round `Mastercoin:CrossCurveDLEQ:v2` proof $\pi_a$ over `context_a = "Mastercoin:XmrEvmSwap:DLEQ:v1:depositor" || 42161_u64 || escrow_addr || usdt_addr || amount_u256 || xmr_net || xmr_piconero || quote_nonce`.
   - Bob verifies $\pi_a$, generates fresh single-use 192-bit $s_b \in [1, 2^{192})$ (checked against Bob's `used_spend_pks` registry, `742-F3`), $(S_{b,\text{secp}}, S_{b,\text{ed}})$, view share $v_b$, and 128-round DLEQ proof $\pi_b$ over `context_b` (`:recipient`).
   - Both verify $\pi_a, \pi_b$, compute:
     - $S_{\text{lock}} = S_{a,\text{ed}} + S_{b,\text{ed}}$ (`derive_2of2_monero_lock_spend_pk`, rejecting identity & 8-torsion),
     - Shared view key $v_{\text{lock}} = (v_a + v_b) \bmod L_{\text{ed}}$, $V_{\text{lock}} = v_{\text{lock}} \cdot G_{\text{ed}}$, and 95-char Monero lock address `addr_xmr`,
     - `claimCommitment = eth_address_from_secp_point(S_b_secp)` and `refundCommitment = eth_address_from_secp_point(S_a_secp)`.
   - **Pre-broadcast persistence:** Both write `UniversalSwapPhase::Proposed` to `SwapJournal` (`0600` atomic write-fsync-rename).

2. **Step 1 â€” Lock 1: Alice Locks Arbitrum USDT (`Proposed -> CounterpartyLocked`):**
   - Alice submits `lockWithPermit(...)` (1 tx using Arbitrum `USDT0` EIP-2612 permit) or `approve(...)` + `lock(...)` on `MastercoinXmrEvmSwap`.
   - Contract verifies exact balance delta (`received == 1_000_000_000`), assigns `nonce = nextNonce++`, sets `swaps[swapId] = Stage.Pending`, and emits `SwapLocked(swapId, alice, bob, swap)`.
   - Alice persists `(swapId, nonce, t0, t1, lock_tx_hash)` as `CounterpartyLocked` in `SwapJournal` and notifies Bob.

3. **Step 2 â€” Bob Verifies Arbitrum L1-Batch Finality & Locks Monero (`CounterpartyLocked -> MoneroLocked`):**
   - Bob's `EvmAdapter::verify_lock_finalized` enforces **all five gates** before minting `VerifiedCounterpartyLock`:
     1. `SwapLocked` receipt block `<= eth_getBlockByNumber("safe").number` (Arbitrum batch posted to Ethereum L1, defeating soft-sequencer reorgs).
     2. Recomputed `computeSwapId(swap)` matches `claimCommitment == ethAddr(S_b_secp)`, `refundCommitment == ethAddr(S_a_secp)`, `asset == USDT`, `amount == 1_000_000_000`, `recipient == bob`, and on-chain `swaps(swapId) == Stage.Pending`.
     3. Remaining lead time `t0 - latest_l2_block.timestamp >= 2_100s` (35 minutes) and `t1 - t0 >= policy_min_claim_window`, with sequencer head lag `<= 30s`.
     4. Pre-flight token safety via `eth_call`: `USDT.isBlackListed(alice) == false`, `isBlackListed(bob) == false`, `isBlackListed(escrow) == false`, `paused() == false`.
     5. Dry-run `eth_call` simulation of `claim(swap, s_b, bob)` with state override `swaps[swapId] = Stage.Ready` succeeds and increases Bob's USDT balance by `1_000_000_000`.
   - Bob records `restore_height = xmr_rpc.get_height()? - 2`, persists `CounterpartyLocked`, funds `addr_xmr` via `fund_monero_lock_after_counterparty_lock(&xmr_rpc, &addr_xmr, xmr_piconero, &verified_lock)`, and persists `MoneroLocked`.

4. **Step 3 â€” 10 Monero Confirmations & Fast-Path `setReady` (`MoneroLocked -> CounterpartyReady`):**
   - Both Alice and Bob scan `addr_xmr` using `(addr_xmr, v_lock)` via `poll_xmr_lock_confirmations` until `confirmations >= 10` (`CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE = 10`, ~20 minutes â€” ensuring both deep PoW finality and output spend-unlock).
   - If `now < t0`, Alice calls `MastercoinXmrEvmSwap.setReady(swap)` on Arbitrum (~$0.002 gas) and persists `CounterpartyReady`. *(If Alice crashes or withholds `setReady`, Bob simply waits until `block.timestamp >= t0`, when `claim` unlocks automatically.)*

5. **Step 4 â€” Bob Claims Arbitrum USDT, Revealing `s_b` (`CounterpartyClaimed`):**
   - Bob (or any gasless relayer) calls `claim(swap, s_b_be, address(0))` while `Ready && now < t1` (or `Pending && t0 <= now < t1`).
   - Contract checks `_verifySecret(s_b_be, swap.claimCommitment)` via `ecrecover` (~3,000 gas), sets `swaps[swapId] = Stage.Completed`, emits `SwapClaimed(swapId, s_b_be, bob)`, and transfers `1,000 USDT` to `bob`.
   - Bob marks `CounterpartyClaimed` (terminal for XMR Seller) and calls `journal.scrub_secrets(&swap_id)`.

6. **Step 5 â€” Alice Extracts `s_b` & Sweeps XMR (`MoneroClaimSwept`):**
   - Alice's `EvmAdapter::inspect_settlement` reads `s_b_be` from `SwapClaimed` log `data` (32 bytes) as soon as the Arbitrum L2 block lands (~250ms â€” **no L1 batch wait needed for Alice**, because `extract_cross_curve_scalar(s_b, S_b_secp, S_b_ed)` mathematically authenticates `s_b * G_ed == S_b_ed`!).
   - Alice immediately persists `extracted_peer_share_be = Some(s_b_be)` (`CounterpartyClaimed`) to `SwapJournal` *before* touching `monero-wallet-rpc`.
   - Alice derives $s_{\text{lock}} = (s_a + s_b) \bmod L_{\text{ed}}$ (`combine_monero_spend_keys_from_shares_be`), verifies `monero_public_from_secret_le(&s_lock) == S_lock`, calls `generate_from_keys` (with `open_wallet` fallback on retry) -> `refresh` -> `sweep_all(alice_xmr_dest)`, persists `MoneroClaimSwept`, and runs `journal.scrub_secrets(&swap_id)`.

### Crash Recovery Matrix (`resume_universal_swap_from_journal`)

| Crash Point | Restarting Party | Deterministic Recovery Action from `SwapJournal` v2 |
|---|---|---|
| `Proposed` (before Lock 1) | Alice or Bob | Verify no `SwapLocked` log from `depositor`; transition to `Aborted` and `scrub_secrets`. |
| `CounterpartyLocked` (Bob never locked XMR) | Alice | Scan XMR with `v_lock`; if 0 XMR locked and `now < t0` (or `now >= t1`), call `refund(swap, s_a, address(0))` -> `CounterpartyRefunded` -> `scrub_secrets`. |
| `MoneroLocked` (`now < t0`, Alice refunded early) | Bob | `inspect_settlement` sees `SwapRefunded(swapId, s_a)`; validate `s_a * G_ed == S_a_ed`, persist `s_a`, wait for 10 XMR unlock confs, sweep XMR back via `(s_b + s_a) mod ED_L` -> `MoneroRefundSwept` -> `scrub_secrets`. |
| `MoneroLocked` (`t0 <= now < t1`, Alice offline) | Bob | Bypass `setReady`; immediately call `claim(swap, s_b, address(0))` during `[t0, t1)` -> receive USDT -> `scrub_secrets`. |
| `MoneroLocked` / `CounterpartyReady` (Alice offline during Bob's `claim`) | Alice | `inspect_settlement` reads `SwapClaimed(swapId, s_b)` via `eth_getLogs`; persist `s_b` -> sweep unlocked XMR -> `MoneroClaimSwept` -> `scrub_secrets`. |
| `MoneroLocked` / `CounterpartyReady` (`now >= t1`, Bob/Sequencer offline across `[t0, t1)`) | Alice, then Bob | Alice calls `refund(swap, s_a, address(0))` -> recovers USDT and publishes `s_a`. When Bob restarts, Bob reads `SwapRefunded(swapId, s_a)` and sweeps his XMR back (`MoneroRefundSwept`). **Zero stranded funds.** |
| Mid-XMR sweep (`monero-wallet-rpc` died after `generate_from_keys`) | Alice or Bob | Persisted `extracted_peer_share_be` skips EVM re-query; `open_wallet` fallback re-opens deterministic wallet file, runs `refresh`, checks `unlocked_balance`, and completes `sweep_all` (or reads outgoing transfer if already broadcast). |

### Optional ERC-2612 & Zero-ETH Relayer Gas UX
1. **1-Tx EOA Lock (`lockWithPermit`):** Arbitrum `USDT` (`USDT0` upgrade at `0xFd086b...`), native `USDC` (`0xaf88d0...`), and `DAI` implement EIP-2612 `permit`. `MastercoinXmrEvmSwap.lockWithPermit` wraps `permit(...)` in `try/catch` so mempool `permit`-front-running griefing cannot revert the lock.
2. **Why `lockWithPermit` Pins `depositor = msg.sender` (Critical Security Boundary):** An ERC-2612 `permit` signs `(owner, spender, value, nonce, deadline)`â€”it does **not** sign `(recipient, claimCommitment, refundCommitment, t0, t1)`. Allowing an untrusted relayer (`msg.sender != owner`) to call `lockWithPermit` with a bare ERC-2612 `permit` would let the relayer substitute `recipient = attacker` and `claimCommitment = attackerKey`, stealing the tokens.
3. **True Zero-ETH UX:**
   - **XMR Seller (`Bob`):** Needs **0 Arbitrum ETH** nativelyâ€”`claim(swap, s_b, address(0))` pays `swap.recipient` regardless of `msg.sender`, so any untrusted relayer can submit `claim` without custody risk.
   - **USDT Seller (`Alice` with 0 Arbitrum ETH):** Uses either (a) an **EIP-7702 / ERC-4337 smart account + USDT Paymaster** (keeping `msg.sender == Alice` while paying ~$0.005 gas in USDT), or (b) an external stateless `Permit2LockRouter` that verifies Alice's EIP-712 `PermitWitnessTransferFrom` signature witnessing the **entire `Swap` commitment tuple** `(recipient, claimCommitment, refundCommitment, t0, t1)`.

---

## 4. Concise Solana Anchor PDA Escrow Blueprint (`Adapter 3: SolanaAdapter`)

### 4.1 Same-Curve (`Ed25519 <-> Ed25519`) Precompile Reveal Math (`< 8,000 CUs`)
Monero spend shares $s \in [1, L_{\text{ed}})$ are **raw unclamped Ed25519 scalars** ($P_{\text{ed}} = s \cdot G_{\text{ed}}$), not RFC 8032 SHA-512 clamped seeds. Rather than burning >200k CUs emulating curve multiplication in BPF, `SolanaAdapter` uses Solana's genesis-active **`Ed25519SigVerify111111111111111111111111111`** precompile (~2,280 CUs) with fixed generator nonce $r = 1 \implies R = G_{\text{ed}}$ (`0x58666666...66`):
1. Let domain message $M = \texttt{"Mastercoin:XmrSolSwap:v1"} \parallel \texttt{program\_id} \parallel \texttt{escrow\_pda} \parallel \texttt{role\_byte}$ (`0x01` claim, `0x02` refund).
2. Off-chain prover computes $k = \text{SHA512}(G_{\text{ed}} \parallel P_{\text{ed}} \parallel M) \bmod L_{\text{ed}}$ and $S = (1 + k \cdot s) \bmod L_{\text{ed}}$, and submits 64-byte RFC 8032 signature $(G_{\text{ed}} \parallel S_{\text{le}})$ to `ix[0]` (`Ed25519SigVerify`).
3. On-chain Anchor `ix[1]` (`claim` or `refund`) introspects `ix[0]` via `sysvar::instructions`, enforces `ix[0].program_id == ed25519_program::ID`, `num_signatures == 1`, all `Ed25519SignatureOffsets` self-contained (`instruction_index == u16::MAX`, defeating cross-instruction offset spoofing), `pubkey == P_ed`, `R == G_ed`, and `msg == M`.
4. Anchor checks $0 < s < L_{\text{ed}}$, computes $k = \text{SHA512}(G_{\text{ed}} \parallel P_{\text{ed}} \parallel M) \bmod L_{\text{ed}}$ ($k \ne 0$), and verifies $(1 + k \cdot s) \bmod L_{\text{ed}} == S$ in 256-bit integer math (~1,500 CUs). Because $P_{\text{ed}}$ is verified prime-order (`[L]P_ed == O`) off-chain before locking and $\gcd(8k, L_{\text{ed}}) = 1$, `Ed25519SigVerify` + $(1 + k s \equiv S)$ implies **$s \cdot G_{\text{ed}} == P_{\text{ed}}$** unconditionally!

### 4.2 Anchor Account Layout & Instructions (`programs/mastercoin_xmr_sol_swap/src/lib.rs`)

```rust
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenAccount, TokenInterface, TransferChecked};

declare_id!("MCXmrSwp11111111111111111111111111111111111");

#[account]
pub struct DepositorNonce {
    pub next_nonce: u64, // Monotonic per-depositor counter preventing closed-PDA replay
    pub bump: u8,
}

#[account]
pub struct EscrowState {
    pub stage: u8,               // 1 = Pending, 2 = Ready, 3 = Completed
    pub bump: u8,                // seeds = [b"mc_xmr_swap_v1", depositor.as_ref(), &nonce.to_le_bytes()]
    pub vault_bump: u8,          // seeds = [b"mc_xmr_vault_v1", escrow_pda.as_ref()]
    pub is_native_sol: bool,     // true => lamports held on EscrowState; false => SPL vault PDA
    pub depositor: Pubkey,       // SOL / SPL locker (Alice)
    pub recipient: Pubkey,       // SOL / SPL claimer & XMR locker (Bob)
    pub mint: Pubkey,            // Pubkey::default() for SOL, else USDC/USDT Mint
    pub amount: u64,             // Exact atomic lamports or SPL base units
    pub claim_ed_pk: [u8; 32],   // S_b_ed = s_b * G_ed (Monero share pubkey directly!)
    pub refund_ed_pk: [u8; 32],  // S_a_ed = s_a * G_ed (Monero share pubkey directly!)
    pub t0: i64,                 // Unix timestamp (Clock::get()?.unix_timestamp)
    pub t1: i64,                 // Unix timestamp (t1 >= t0 + 300)
    pub nonce: u64,              // Assigned from DepositorNonce.next_nonce++
}

#[event]
pub struct SwapSettled {
    pub escrow: Pubkey,
    pub is_claim: bool,
    pub revealed_secret_le: [u8; 32], // Canonical 32B LE Ed25519 scalar fed directly into Monero combine!
}
```

- **Instruction Rules & SPL Safety Guards:**
  1. `lock_sol` / `lock_spl`: Assigns `nonce = depositor_nonce.next_nonce` (checked increment), initializes `EscrowState` (`stage = 1`), enforces `t0 >= clock.unix_timestamp + 300 && t1 >= t0 + 300`. For `lock_spl`, uses `transfer_checked` via `TokenInterface` (supporting SPL Token & Token-2022) and asserts `vault.reload()?.amount == amount` (rejecting Token-2022 `TransferFeeConfig` fee-on-transfer mints!). Before locking XMR, `SolanaAdapter` waits for `"finalized"` commitment (31+ rooted slots) and checks `vault.is_frozen() == false`.
  2. `set_ready`: Signer `depositor`, requires `stage == 1 && clock.unix_timestamp < t0` -> sets `stage = 2`.
  3. `claim(secret_s_b_le: [u8; 32])`: Requires `(stage == 2 && now < t1) || (stage == 1 && now >= t0 && now < t1)`, verifies `ix[0]` `Ed25519SigVerify` against `claim_ed_pk` (`role_byte = 0x01`), sets `stage = 3`, emits `SwapSettled { is_claim: true, revealed_secret_le: secret_s_b_le }`, transfers vault/lamports to `escrow.recipient` (or signer-authenticated override ATA if `recipient`'s USDC/USDT ATA was mid-swap frozen by Circle/Tether!), closes SPL vault + `EscrowState` rent back to `depositor` (safe from replay because `DepositorNonce.next_nonce` never decrements!).
  4. `refund(secret_s_a_le: [u8; 32])`: Requires `(stage == 1 && now < t0) || ((stage == 1 || stage == 2) && now >= t1)`, verifies `ix[0]` `Ed25519SigVerify` against `refund_ed_pk` (`role_byte = 0x02`), emits `SwapSettled { is_claim: false, revealed_secret_le: secret_s_a_le }`, returns funds + rent to `depositor`.

---

## 5. Arbitrum Sepolia <-> Monero Stagenet E2E Commands (`forge`) & 10-Test Adversarial Attack Matrix

### 5.1 Foundry + `mastercoin-swap` E2E Test & Live Testnet Commands

```bash
# 1. Build & run unit + 10-test adversarial suite locally (zero RPC required)
cd contracts/evm
forge build --sizes
forge test --match-contract MastercoinXmrEvmSwapTest -vvv

# 2. Arbitrum One Mainnet-Fork adversarial verification against REAL USDT/USDC/DAI/WBTC bytecode
#    USDT: 0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9 | USDC: 0xaf88d065e77c8cC2239327C5EDb3A432268e5831
forge test \
  --fork-url "$ARBITRUM_ONE_RPC_URL" \
  --match-contract MastercoinXmrEvmSwapArbForkAttackTest \
  -vvv

# 3. Deploy immutable MastercoinXmrEvmSwap + TestUSDT6 (6-dec non-bool/permit mock) to Arbitrum Sepolia (421614)
forge create src/MastercoinXmrEvmSwap.sol:MastercoinXmrEvmSwap \
  --rpc-url "https://sepolia-rollup.arbitrum.io/rpc" \
  --chain-id 421614 \
  --account arb-sepolia-deployer \
  --broadcast

# 4. Start local Monero Stagenet wallet RPCs for Maker (Bob) & Taker (Alice)
monero-wallet-rpc --stagenet --daemon-address stagenet.community.rino.io:38081 \
  --rpc-bind-port 38083 --wallet-dir ./tmp/xmr-maker --disable-rpc-login &
monero-wallet-rpc --stagenet --daemon-address stagenet.community.rino.io:38081 \
  --rpc-bind-port 38084 --wallet-dir ./tmp/xmr-taker --disable-rpc-login &

# 5. Run live Arbitrum Sepolia USDT -> Monero Stagenet XMR E2E swap + crash-recovery test
cargo test --manifest-path rust/Cargo.toml -p mastercoin-swap \
  --test evm_xmr_stagenet_e2e -- --nocapture

# 6. Interactive CLI execution (Hero Flow: 25.000000 Sepolia USDT -> 0.15 Stagenet XMR)
cargo run --manifest-path rust/Cargo.toml -p mastercoin-swap --bin mastercoin-swap -- \
  evm-xmr-swap \
  --role taker \
  --evm-rpc "https://sepolia-rollup.arbitrum.io/rpc" \
  --chain-id 421614 \
  --escrow "$ARB_SEPOLIA_ESCROW_ADDR" \
  --asset "$ARB_SEPOLIA_TEST_USDT_ADDR" \
  --amount-atomic 25000000 \
  --t0-secs 2700 \
  --t1-secs 6300 \
  --xmr-network stagenet \
  --xmr-rpc "127.0.0.1:38084" \
  --xmr-amount-piconero 150000000000 \
  --maker-endpoint "127.0.0.1:19440" \
  --journal-dir "./tmp/journal-taker"
```

### 5.2 10-Test Adversarial Attack Matrix (Foundry + Rust Cross-Layer Suite)

| # | Test Name (`forge test` / `cargo test`) | Adversarial Vector & Setup | Defense Mechanism & Exact Expected Result |
|---|---|---|---|
| **1** | `test_attack_01_non_standard_usdt_no_return_and_fake_eoa_asset` | (a) Legacy `USDT` mock with `transfer`/`transferFrom` returning **0 bytes** (`returndatasize == 0`); (b) token returning `false`; (c) attacker passing an **EOA address** (`code.length == 0`) as `asset` to fake a deposit. | OpenZeppelin v5 `SafeERC20` succeeds cleanly on 0-byte return `USDT` (when `asset.code.length > 0`), **reverts** `SafeERC20FailedOperation` on `false` return, and **reverts** on EOA `asset` (`balanceOf` empty decode + `AddressEmptyCode`). |
| **2** | `test_attack_02_tether_freeze_prelock_abort_and_midswap_payout_rescue` | (a) `depositor`, `recipient`, or `escrow` already blacklisted on `USDT` before XMR lock; (b) Tether blacklists Bob's `recipient` EOA **after** Bob locked 10-conf XMR, and Bob attempts `claim`. | (a) `EvmAdapter::verify_lock_finalized` checks `isBlackListed` + `eth_call` `claim` simulation and **refuses to fund XMR**. (b) Direct `msg.sender == s.recipient` calls `claim(s, s_b, freshUnblacklistedAddr)`: `USDT.transfer` checks `msg.sender == address(escrow)` and `_to == freshUnblacklistedAddr` (both clean), rescuing 100% of Bob's USDT while revealing `s_b` to Alice! *(Residual risk if Tether blacklists `address(escrow)` itself is bounded to the ~20â€“45 min active window; Alice can still transmit `s_a` off-chain so XMR is recoverable.)* |
| **3** | `test_attack_03_arbitrum_sequencer_downtime_across_claim_window` | Arbitrum sequencer stalls after Bob locks XMR, advancing `vm.warp(t1 + 1)` across `[t0, t1)` before Bob's L2 `claim` lands; Alice immediately calls `refund`. Also tests unposted L2 soft-block equivocation. | (a) Mainnet policy sets `t1 - t0 = 26h > 24h` Arbitrum L1 `SequencerInbox.forceInclusion` window so Bob can force-include `claim` from L1. (b) Even if `block.timestamp >= t1` is reached first, Alice's `refund(s, s_a, address(0))` **must verify and emit `s_a`**, allowing Bob to sweep 100% of his XMR back (`s_b + s_a mod ED_L`). (c) `EvmFinalityTag::Safe` blocks XMR funding on unposted L2 soft blocks. |
| **4** | `test_attack_04_mempool_frontrun_claim_and_erc2612_permit_grief` | (a) MEV bot extracts `s_b` from Bob's pending `claim` tx and front-runs `claim(s, s_b, mevAttacker)` and `claim(s, s_b, address(0))`; (b) griefing bot front-runs `IERC20Permit.permit(v, r, s)` ahead of Alice's `lockWithPermit`. | (a) `claim(s, s_b, mevAttacker)` from `msg.sender != s.recipient` **reverts `UnauthorizedPayoutOverride()`**; `claim(s, s_b, address(0))` pays **`s.recipient` (Bob)**, meaning the front-runner pays Bob's gas while Bob gets 100% of the USDT and Alice gets `s_b`! (b) `try IERC20Permit.permit(...) {} catch {}` absorbs the consumed permit nonce and completes `_lock` using the allowance the front-runner just set. |
| **5** | `test_attack_05_monero_10_block_reorg_and_shallow_conf_refusal` | Attacker broadcasts a 2-conf Monero lock tx, then a 10-block Monero reorg evicts/double-spends the lock before `t0`. | `poll_xmr_lock_confirmations` strictly requires `confirmations >= 10` (`CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE`) before Alice ever calls `setReady(s)`. Because `swaps[id]` stays `Pending`, when the reorg drops XMR confirmations below 10 approaching `t0`, Alice calls `refund(s, s_a, address(0))` before `t0` and recovers 100% of her USDT. |
| **6** | `test_attack_06_cross_chain_replay_and_maker_share_reuse_refusal` | (a) Attacker replays an Arbitrum Sepolia (`421614`) `Swap` / `setReady` / `claim` or Base (`8453`) payload on Arbitrum One (`42161`) or a second escrow clone; (b) Maker reuses `S_b` across two swaps after Swap #1 reveals `s_b`; (c) caller tries to re-open a `Completed` `swapId`. | (a) `computeSwapId` binds `(DOMAIN_TAG, block.chainid, address(this), s)` -> `swaps[wrongChainIdHash] == Stage.Invalid` (**reverts `InvalidStage()`**). (b) `EvmAdapter` + daemon enforce single-use `(S_b_secp, S_b_ed)` / `(S_a_secp, S_a_ed)` registries (`742-F3`). (c) `nextNonce++` + permanent `Stage.Completed` tombstone forbid same-chain re-initialization. |
| **7** | `test_attack_07_fee_on_transfer_and_activated_tether_fee_rejection` | Deflationary ERC-20 (1% burn) or `TetherToken` with `basisPointsRate = 10` delivers `999_000_000` units to escrow when `amount = 1_000_000_000`. | `_lock` measures `received = balanceOf(this) - balBefore` and **reverts `FeeOnTransferUnsupported(1_000_000_000, 999_000_000)`** atomically before any `SwapLocked` event or XMR lock can occur. |
| **8** | `test_attack_08_dual_timelock_window_boundary_races_t0_and_t1` | (a) Bob calls `claim(s, s_b, bob)` at `t0 - 1` while `Pending` (without locking XMR); (b) Alice calls `refund(s, s_a, alice)` at `block.timestamp == t0`, during `[t0, t1 - 1]`, or after `setReady` while `< t1`; (c) Bob calls `claim` at `block.timestamp == t1`. | **All three revert `InvalidStage()`** at exact second boundaries (`< t0`, `== t0`, `== t1`), proving mutually exclusive claim vs refund windows (`claim âˆ© refund == âˆ…` in every `(Stage, block.timestamp)` pair). |
| **9** | `test_attack_09_ecrecover_edge_scalars_torsion_and_negative_dleq` | (a) `secret = bytes32(0)`, `secret = bytes32(SECP256K1_N)`, `secret = bytes32(type(uint256).max)`, or wrong scalar `s' != s`; (b) peer submits 8-torsion-polluted `S_b_ed` or `S_a_ed + S_b_ed = I`; (c) negative cross-curve DLEQ scalar `N_secp - u`. | (a) `k == 0 || k >= SECP256K1_N` **reverts `InvalidSecret()`**; wrong `s'` **reverts `SecretMismatch()`**. (b) `ed_bytes_to_point` (`[L]P == O`) and `derive_2of2_monero_lock_spend_pk` (`8 * S_lock != I`) **reject off-subgroup/identity keys** pre-lock. (c) `map_secp_adaptor_secret_to_ed_scalar` maps `N_secp - u -> ED_L - u` cleanly. |
| **10** | `test_attack_10_eth_fallback_and_erc777_reentrancy_on_claim_refund` | Malicious `recipient` contract (`receive() external payable`) or ERC-777 `tokensReceived` hook re-enters `claim`, `refund`, or `setReady` with the same `Swap` before `_payout` returns. | `swaps[id] = Stage.Completed` is written **before** `_payout` (strict Checks-Effects-Interactions); every reentrant call observes `st == Stage.Completed` and **reverts `InvalidStage()`** with zero double-spend. |

---
