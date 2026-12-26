# Mastercoin Private Perps & Hyperliquid Integration Design

Tracking issue: #816

## Core Invariant: Zero Tollman

Every layer of Mastercoin's perpetuals and high-speed CLOB stack obeys the **Zero-Tollman Rule**:
- **No rent-seeking middleman or hidden builder fee:** Mastercoin Wallet and `mastercoin-hyperliquid` never attach a third-party `builder` fee or tollman surcharge (`builder_fee_bps = 0`).
- **No custodian or KYC gatekeeper:** Users sign directly from their own device (Desktop, Mobile, Webapp, or local MCP).
- **Peer-to-peer funding & exit:** Cross-chain collateral moves via zero-custodian atomic swaps (no centralized bridge tollman).

---

## Phase 1: Direct Hyperliquid Integration with Privacy Wrapper (`mastercoin-hyperliquid`)

Gives Mastercoin users and AI agents immediate access to deep perpetuals & spot liquidity today, while wrapping it in Mastercoin's privacy and safety guarantees:

1. **Zero-Dep `std`-Only EIP-712 + MessagePack Signer (`rust/crates/mastercoin-hyperliquid`):**
   - Encodes Hyperliquid L1 actions (`order`, `cancel`, `updateLeverage`) in canonical MessagePack (`rmp`-compatible).
   - Computes Hyperliquid Phantom Agent `connectionId = keccak256(msgpack(action) || nonce_be8 || vault_flag)` and EIP-712 digest under domain `Exchange` (`chainId = 1337`, `verifyingContract = 0x0000...0000`, `source = "a"` mainnet / `"b"` testnet).
   - Enforces **zero builder/tollman fees** at the protocol encoder level.
2. **Trade-Only API Agent Wallets:**
   - Hyperliquid natively supports authorizing a scoped Agent Wallet that can place/cancel orders and set leverage, **but cannot withdraw funds**.
   - `HyperliquidAgentWallet` in Rust volatile-zeroizes its key on `Drop` and has **no API to construct or sign withdrawal actions** (`withdraw3`, `usdSend`, `spotSend`).
3. **Privacy Wrapper (Breaking On-Chain & Network Linkability):**
   - **Network layer:** Route `/exchange` and `/info` calls through Tor SOCKS5 (`--socks5`).
   - **Funding & Profit Sweep:** Fund a fresh Arbitrum USDC address via a 2-hop zero-custodian atomic swap (`Shielded msc1... / BTC -> XMR -> Arbitrum USDC`), and sweep profits back to `XMR` or `msc1...` — never linking your long-term Bitcoin/Mastercoin identity to your Hyperliquid trading address.
4. **AI MCP Control Plane (`mastercoin-mcp`):**
   - `hl_build_order_intent`: validates against `TradeRiskPolicy` (`max_notional_usd`, `max_leverage`, `allowed_assets`, testnet-by-default) and returns the canonical action + EIP-712 digest for human approval.
   - `hl_plan_private_funding`: plans the 2-hop zero-tollman private deposit/withdraw bridge.

---

## Phase 2: Native "Mastercoin Private Perps" (Bitcoin-Settled Sovereign CLOB L2)

Hyperliquid's main limitations are that it is **public** (every whale position and liquidation price is visible on-chain, inviting liquidation hunting) and **anchored to its own L1/Arbitrum rather than Bitcoin**. Mastercoin Core already has every cryptographic building block needed to build a **private, Bitcoin-settled, zero-tollman Hyperliquid**:

| Layer | Mastercoin Primitive (Already Built) | Role in Private Perps |
|---|---|---|
| **Collateral & Force-Exit** | `mastercoin-shielded` + `mastercoin-ledger-core` | Users deposit BTC / USDT / MSC into a shielded L2 margin vault with **unilateral Bitcoin L1 force-exit** if the matching engine halts or censors. |
| **Private Order Routing** | Tor `.onion` + `mastercoin-swap` E2EE private links | Encrypted order submission over Tor; no public position explorer, eliminating copy-trading and liquidation hunting. |
| **Zero-Gas High-Speed CLOB** | Ephemeral trade-only session keys | Sub-second off-chain limit/market/stop/TWAP orders & cancels with **0 sat L1 fee** and **0 protocol tollman fee** (100% of spread/funding is P2P maker ↔ taker). |
| **Mark Price Oracles** | `mastercoin-escrow` t-of-n Schnorr Oracle Quorum (`L2-CONDITIONAL-CONTRACTS.md`) | Decentralized threshold-signed mark prices driving funding rates and fair liquidations without a single oracle point of failure. |
| **Verifiable Solvency** | `mastercoin-stark` + `mastercoin-ledger-core` | Periodic STARK proofs committed to Bitcoin L1 proving `sum(user_equity) <= vault_reserves` and valid state transitions (no fractional reserve, no fake fills). |
| **Post-Quantum Safety** | Hybrid ML-KEM-768 + X25519 (`msc1...`) + WOTS+/STARK | Margin deposits, withdrawals, and L1 checkpoints remain quantum-safe. |

### Phase 2 Implementation Milestones
1. **Milestone 2A (`mastercoin-perps-core`):** Deterministic `std`-only CLOB orderbook, cross/isolated margin accounting, funding rate accumulator, and liquidation engine (pure state machine, fuzz-tested).
2. **Milestone 2B (Oracle & Session Keys):** Bind t-of-n Schnorr oracle price attestations (`mastercoin-escrow`) and ephemeral trade-only session keys (no withdraw permission).
3. **Milestone 2C (Private Tor Matching + STARK L1 Checkpoints):** Tor `.onion` matching server + `mastercoin-stark` solvency checkpoint + unilateral Bitcoin L1 force-exit integration.
