# Pegged Currencies on Mastercoin: End-to-End Launch, BTC Liquidity, Verification & Privacy Guide

> **Power to the people — with verifiable math and honest trust boundaries.** Anyone can launch a transparent, publicly verifiable pegged currency on Bitcoin via Mastercoin today (USD, EUR, Gold, or custom fiat/commodity pegs), trade it into **real Bitcoin (BTC)** without a centralized exchange listing, verify reserves 24/7 via public RPC or `signet.mastercoin.org`, and let holders transfer it privately peer-to-peer using **Plonky3 STARK `smsc1` / `msc1` shielded notes**.

Refs: [#38](https://github.com/mastercoin-MSC/mastercoin-core/issues/38), [#30](https://github.com/mastercoin-MSC/mastercoin-core/issues/30), [#70](https://github.com/mastercoin-MSC/mastercoin-core/issues/70), [#751](https://github.com/mastercoin-MSC/mastercoin-core/issues/751).

---

## Table of Contents

1. [Network Readiness Matrix (Mainnet vs. Signet vs. Regtest)](#1-network-readiness-matrix-mainnet-vs-signet-vs-regtest)
2. [Architecture Overview: Two Peg Tracks](#2-architecture-overview-two-peg-tracks)
3. [Choosing Your Pegging Model](#3-choosing-your-pegging-model)
4. [Verified Canonical Mainnet EVM Reserve Contracts](#4-verified-canonical-mainnet-evm-reserve-contracts)
5. [Step-by-Step Launch Playbook (CLI & Browser Launch Kit)](#5-step-by-step-launch-playbook-cli--browser-launch-kit)
6. [Exchanging Your Stablecoin into Real BTC & Holding the Peg](#6-exchanging-your-stablecoin-into-real-btc--holding-the-peg)
7. [Public Verifier & Live Orderbook HTTP API Reference](#7-public-verifier--live-orderbook-http-api-reference)
8. [Private Peer-to-Peer Transfers (`smsc1` / `msc1` Plonky3 STARKs)](#8-private-peer-to-peer-transfers-smsc1--msc1-plonky3-starks)
9. [Bankless Bitcoin-Surplus-Backed Stablecoins (`>= 120%` `mBTC` Bond)](#9-bankless-bitcoin-surplus-backed-stablecoins--120-mbtc-bond)
10. [Pre-Launch Security Checklist & Troubleshooting](#10-pre-launch-security-checklist--troubleshooting)
11. [Related Specifications & Guides](#11-related-specifications--guides)

---

## 1. Network Readiness Matrix (Mainnet vs. Signet vs. Regtest)

| Capability | Bitcoin Mainnet | Public Signet (`signet.mastercoin.org`) | Local Regtest |
|---|---|---|---|
| **Managed Token Issuance (`Type 54/55/56`) + `MCPR1` Proof-of-Reserve (`Type 200`)** | **LIVE today** (zero soft forks required) | **LIVE today** | **LIVE today** |
| **Disclosed EVM Proxy Pegs (`USDC`, `USDT`, `EURC`, `PAXG`, `XAUt`, Circle `xReserve`)** | **LIVE today** (`mcpr1_reserve_report_v1` hashes into existing `MCPR1`) | **LIVE today** + browser Launch Kit & `eth_call` verifier | **LIVE today** |
| **Native Bitcoin L1 DEx (`Type 20` / `Type 22` / `dex-pay`, Token → real BTC)** | **LIVE since block `627,250`** (`FEATURE_FREEDEX`) | **LIVE from genesis** + browser orderbook | **LIVE** (activate `FEATURE_FREEDEX`) |
| **Native Bitcoin L1 MetaDEx (`Type 25`, Token ↔ Token order book)** | **LIVE since block `400,000`** (`FEATURE_METADEX`) | **LIVE from genesis** + browser orderbook | **LIVE from genesis** |
| **Two-Way Atomic Swaps (`mastercoin-swap`: Token ↔ L1 BTC / LN / EVM USDC)** | **Implemented** *(experimental / unaudited — test small amounts first)* | **Testable today** | **LIVE E2E** |
| **Post-Quantum Private Transfers (`#751` Plonky3 STARK `smsc1` / `msc1`)** | Parked at `NEVER_ACTIVATED_BLOCK` | **LIVE from genesis (`smsc1...`)** | **LIVE from genesis** |
| **Bankless `>= 120%` `mBTC`-Bonded Pegs (`FEATURE_PEGGED = 22`, `Types 57–62`)** | Parked at `NEVER_ACTIVATED_BLOCK` (needs audit + BitVM2 `mBTC` bridge) | Parked at `NEVER_ACTIVATED_BLOCK` (awaiting Signet activation) | **LIVE E2E** ([`regtest_peg_e2e.py`](../../contrib/mastercoin/tools/regtest_peg_e2e.py)) |

---

## 2. Architecture Overview: Two Peg Tracks

```text
TRACK 1 — LIVE ON BITCOIN MAINNET & SIGNET TODAY (Proxy EVM / Fiat MCPR1)
=========================================================================
  [Public EVM Vault: USDC/USDT/EURC/PAXG/XAUt]     [Off-chain Bank / T-Bills]
                   |                                           |
                   +--------------------+----------------------+
                                        v
            canonical reserve_report.json (mcpr1_reserve_report_v1)
                       | sha256(canonical_json_bytes)
                       v
        Dual-Signed BIP-340 Attestation (Issuer + Independent Auditor)
                       | 72-byte MCPR1 OP_RETURN (Type 200)
                       v
    +-------------------------------------------------------------------+
    | Bitcoin L1 Managed Property (Type 54/55/56)                       |
    |  * Anyone checks live: eth_call balanceOf(vault) >= totaltokens   |
    |  * Native L1 DEx (Type 20/22/dex-pay) -> direct Token -> BTC      |
    |  * Native L1 MetaDEx (Type 25) + mastercoin-swap -> 2-way BTC     |
    |  * Shield into smsc1 (Signet) / msc1 (future Mainnet) for privacy |
    +-------------------------------------------------------------------+

TRACK 2 — BANKLESS ENDGAME (FEATURE_PEGGED = 22; Regtest E2E Live Today)
========================================================================
  [BitVM2 / Waystone BTC Bridge] -> mBTC -> [Protocol BOND_RESERVE (>= 120%)]
                                                   |
          3-of-5 mastercoin-peg-oracle (Type 61) --+--> Type 58 Mint / Type 59 Freeze-Proof Redeem
          mastercoin-bitvm-watcher (MBTC-PROFILE-V2)    (min($1 par, pro-rata mBTC) — zero issuer freeze)
```

---

## 3. Choosing Your Pegging Model

| Model | Backing Asset | Who Holds Reserves | Works on Mainnet Today? | Primary Risk / Trust Boundary |
|---|---|---|---|---|
| **1. Disclosed EVM Proxy Peg (`MCPR1`)** | 1:1 on-chain `USDC`, `USDT`, `EURC`, `PAXG`, or `XAUt` on Ethereum, Optimism, Arbitrum One, or Base | Issuer multisig / timelock / immutable lock contract on EVM, auditable 24/7 via `eth_call balanceOf()` | **Yes** (`Type 54/55/56/200`) | **Upstream EVM issuer (Circle / Tether / Paxos) can freeze/blacklist the EVM reserve vault**, plus wrapper/multisig key custody |
| **2. Circle xReserve (`USDCx` / `EURCx`) Interop (`MCPR1`)** | 1:1 Circle-attested xReserve deposit (`evm_vault_kind = "circle_xreserve"`) for `USDC` or `EURC` | Circle xReserve programmatic vault + issuer attestation | **Yes** (schema & verifier ready; live programmatic attestations require Circle xReserve integration) | Same Circle freeze/compliance boundary + xReserve operator attestation |
| **3. Bank / T-Bill Audited Fiat Peg (`MCPR1`)** | Off-chain cash & short-term Treasury bills | Licensed custodian + independent CPA/auditor co-signing BIP-340 `MC_ISSUER_POR_V1` | **Yes** (`Type 54/55/56/200`) | Off-chain custodian solvency, legal seizure, and issuer/auditor honesty |
| **4. Bankless `mBTC`-Bonded Peg (`FEATURE_PEGGED`)** | `>= 120%` (`12,000 bps`) on-chain `mBTC` locked inside protocol `BOND_RESERVE` | **Protocol consensus** (`src/omnicore/peg.cpp`), `3-of-5` oracle quorum + BitVM2 vault watcher | **Not yet** (`NEVER_ACTIVATED_BLOCK`; regtest E2E live) | Extreme single-block BTC crash `> 16.7%` enters fair pro-rata `RECOVERY`; `3-of-5` oracle quorum; BitVM2 challenger liveness |

---

## 4. Verified Canonical Mainnet EVM Reserve Contracts

`mastercoin-issuer reserve-report`, [`contrib/signet-verifier/verifier.py`](../../contrib/signet-verifier/verifier.py), and the browser **Peg Launch Kit** on `https://signet.mastercoin.org/` pin these **12 canonical mainnet ERC-20 contracts** by default (matching `mastercoin-swap/src/adapter/evm.rs`) so issuers cannot silently point at spoofed contracts or testnet tokens on mainnet:

| Chain | Chain ID | Asset | Backing Model | Decimals | Canonical Mainnet Contract Address |
|---|---:|---|---|---:|---|
| **Ethereum** | `1` | `USDC` | `evm_usdc_backed` | `6` | `0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48` |
| **Ethereum** | `1` | `USDT` | `evm_usdt_backed` | `6` | `0xdac17f958d2ee523a2206206994597c13d831ec7` |
| **Ethereum** | `1` | `EURC` | `evm_eurc_backed` | `6` | `0x1abaea1f7c830bd89acc67ec4af516284b1bc33c` |
| **Ethereum** | `1` | `PAXG` | `evm_paxg_backed` | `18` | `0x45804880de22913dafe09f4980848ece6ecbaf78` |
| **Ethereum** | `1` | `XAUT` | `evm_xaut_backed` | `6` | `0x68749665ff8d2d112fa859aa293f07a622782f38` |
| **Optimism** | `10` | `USDC` | `evm_usdc_backed` | `6` | `0x0b2c639c533813f4aa9d7837caf62653d097ff85` |
| **Optimism** | `10` | `USDT` | `evm_usdt_backed` | `6` | `0x94b008aa00579c1307b0ef2c499ad98a8ce58e58` |
| **Arbitrum One** | `42161` | `USDC` | `evm_usdc_backed` | `6` | `0xaf88d065e77c8cc2239327c5edb3a432268e5831` |
| **Arbitrum One** | `42161` | `USDT` | `evm_usdt_backed` | `6` | `0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9` |
| **Base** | `8453` | `USDC` | `evm_usdc_backed` | `6` | `0x833589fcd6edb6e08f4c7c32d4f71b54bda02913` |
| **Base** | `8453` | `USDT` | `evm_usdt_backed` | `6` | `0xfde4c96c8593536e31f229ea8f37b2ada2699bb2` |
| **Base** | `8453` | `EURC` | `evm_eurc_backed` | `6` | `0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42` |

**Enforced safety invariants:**
- **Anti-impersonation guard:** Exact bare trademark labels (`USDC`, `USDT`, `USDCx`, `EURC`, `Euro Coin`, `PAXG`, `PAX Gold`, `Paxos Gold`, `XAUt`, `Tether Gold`, `USD Coin`, `Tether`) are rejected across Rust, Python, and the browser UI. Always use an honest descriptive label such as `"mUSD (OP USDC-backed)"`, `"mEUR (Base EURC-backed)"`, or `"mGold (ETH PAXG-backed)"`.
- **Circle-only `circle_xreserve`:** `--evm-vault-kind circle_xreserve` is accepted only for `evm_usdc_backed` and `evm_eurc_backed` (never USDT, PAXG, or XAUt).
- **Precision floor (zero rounding up):** 18-decimal ERC-20 tokens (`PAXG`) are integer-floored (`raw / 10^10`) when converting base units to Mastercoin's 8-decimal willets (`10^8` per token) so reserves can never be overstated by even 1 willet.
- **No EVM testnets on Bitcoin Mainnet:** Sepolia (`11155111`), Arbitrum Sepolia (`421614`), Base Sepolia (`84532`), and OP Sepolia (`11155420`) are rejected whenever `--network-tag mainnet` is set.

---

## 5. Step-by-Step Launch Playbook (CLI & Browser Launch Kit)

> **Interactive option:** Open `https://signet.mastercoin.org/`, expand **Launch Your Own Pegged Currency**, and generate the deterministic `reserve_report.json` + 5-step CLI script directly in your browser (100% local, zero keys touch the browser).

### Prerequisites

Build the zero-dependency Rust CLI tools once:

```sh
cargo build --release --manifest-path rust/Cargo.toml \
  --bin mastercoin-issuer --bin mastercoin-tx --bin mastercoin-private-sender
```

Store private keys in `0600` files (`issuer.wif`, `auditor.wif`, `buyer.wif`) and pass them via `--wif-file` or `@path` inside `--utxo` so secrets never leak into shell history or `ps` output.

### Step 0 — Create Your Managed Property on L1 (`Type 54`)

```sh
# Signet uses p2wpkh (tb1q...); Bitcoin Mainnet requires p2pkh (1...) or p2sh-p2wpkh (3...)
./rust/target/release/mastercoin-issuer issue-managed \
  --name "mUSD (OP USDC-backed)" --category "USD" --subcategory "EVM-PoR" \
  --url "example.com/reserve_report.json" --data "MCPR1 Disclosed OP USDC Peg" --divisible \
  --utxo "<txid>:<vout>:<sats>:p2wpkh:@issuer.wif" \
  --change "<tb1q_issuer>" --rate 2
```

Broadcast `raw_tx_hex`, wait 1 confirmation, and note your assigned `propertyid` (e.g. `8`).

### Step 1 — Emit Canonical Reserve Disclosure (`reserve_report.json`)

```sh
# Example A: Optimism USDC-backed Dollar (chain 10)
./rust/target/release/mastercoin-issuer reserve-report \
  --backing-model evm_usdc_backed --network-tag signet --property 8 \
  --token-label "mUSD (OP USDC-backed)" --l1-freeze-enabled true \
  --evm-chain-id 10 --evm-vault 0x1111111111111111111111111111111111111111 \
  --evm-vault-kind multisig --out reserve_report.json
```

**Other supported currencies & vault kinds (swap Step 1 flags only):**

```sh
# Example B: Base EURC-backed Euro (chain 8453)
./rust/target/release/mastercoin-issuer reserve-report \
  --backing-model evm_eurc_backed --network-tag signet --property 9 \
  --token-label "mEUR (Base EURC-backed)" --l1-freeze-enabled true \
  --evm-chain-id 8453 --evm-vault 0x2222222222222222222222222222222222222222 \
  --evm-vault-kind multisig --out eur_reserve.json

# Example C: Ethereum PAXG-backed Gold (chain 1; 18 decimals pinned automatically)
./rust/target/release/mastercoin-issuer reserve-report \
  --backing-model evm_paxg_backed --network-tag signet --property 10 \
  --token-label "mGold (ETH PAXG-backed)" --l1-freeze-enabled true \
  --evm-chain-id 1 --evm-vault 0x3333333333333333333333333333333333333333 \
  --evm-vault-kind immutable_contract --out gold_reserve.json

# Example D: Circle xReserve (USDCx / EURCx programmatic vault; Circle assets only)
./rust/target/release/mastercoin-issuer reserve-report \
  --backing-model evm_usdc_backed --network-tag signet --property 11 \
  --token-label "mUSD (Circle xReserve)" --l1-freeze-enabled true \
  --evm-chain-id 1 --evm-vault 0x4444444444444444444444444444444444444444 \
  --evm-vault-kind circle_xreserve --out xreserve_report.json
```

### Step 2 — Dual-Sign `MC_ISSUER_POR_V1` & Verify Offline

```sh
# Dual-signed by Issuer + Independent Auditor (105,000 reserve vs 100,000 supply = 10,500 bps)
./rust/target/release/mastercoin-issuer por-sign \
  --network-tag signet --property 8 --epoch 1 \
  --l1-circulating 10000000000000 --offchain-reserves 10500000000000 \
  --issuer-wif-file issuer.wif --auditor-wif-file auditor.wif \
  --report-file reserve_report.json \
  --timestamp "$(date +%s)" --expiry "$(($(date +%s) + 2592000))" \
  > por_epoch1.json

# Anyone can verify both BIP-340 Schnorr signatures & sha256(reserve_report.json) offline
# (fails closed if even 1 byte of reserve_report.json is altered)
./rust/target/release/mastercoin-issuer por-verify \
  --issuer-pubkey "<issuer_xonly_64hex>" --auditor-pubkey "<auditor_xonly_64hex>" \
  --network-tag signet --attestation-file por_epoch1.json \
  --report-file reserve_report.json
```

### Step 3 — Anchor `MCPR1` on Bitcoin L1 (`Type 200`) & Mint (`Type 55`)

Always anchor `MCPR1` from the **property issuer address** before or alongside minting so verifiers never flag a supply shortfall:

```sh
./rust/target/release/mastercoin-issuer anchor-por \
  --issuer-pubkey "<issuer_xonly_64hex>" --auditor-pubkey "<auditor_xonly_64hex>" \
  --network-tag signet --attestation-file por_epoch1.json \
  --report-file reserve_report.json \
  --utxo "<txid>:<vout>:<sats>:p2wpkh:@issuer.wif" \
  --change "<tb1q_issuer>" --rate 2

./rust/target/release/mastercoin-issuer mint \
  --property 8 --amount 10000000000000 --memo "Epoch 1 PoR Mint" \
  --utxo "<change_txid>:<vout>:<sats>:p2wpkh:@issuer.wif" \
  --change "<tb1q_issuer>" --rate 2
```

Publish `reserve_report.json` and `por_epoch1.json` at the URL recorded in your property metadata so holders and explorers can verify the full chain of custody.

---

## 6. Exchanging Your Stablecoin into Real BTC & Holding the Peg

A stablecoin only holds real `$1.00` (or `€1.00` / `1 oz gold`) value when holders can **reliably trade it into real Bitcoin (BTC) or redeem it 1:1 for its reserve** at tight spreads. Mastercoin provides **four non-custodial exchange rails** — zero centralized exchange listings required:

| Exchange Rail | Direction & Assets | Protocol Status | How It Works |
|---|---|---|---|
| **1. Native Bitcoin L1 DEx (`Type 20` / `Type 22` / `dex-pay`)** | Sell **any** Mastercoin stablecoin directly for **native L1 BTC** | **LIVE on Bitcoin Mainnet** (`FEATURE_FREEDEX` since block `627,250`) & Signet genesis | Seller locks tokens in L1 protocol escrow (`build-dex-sell`); buyer reserves (`build-dex-accept`, paying `fee >= min_fee`) and sends an Exodus-marked Class A BTC payment (`build-dex-pay`) within `time_limit` blocks. Protocol releases tokens deterministically on confirmation. |
| **2. Two-Way Trustless Atomic Swaps (`mastercoin-swap`)** | `YourUSD ↔ L1 BTC`, `YourUSD ↔ Lightning BTC`, and `YourUSD ↔ EVM USDC/USDT` | **Implemented in `rust/crates/mastercoin-swap`** *(experimental / unaudited — test small amounts on Signet/regtest first)* | Uses mainnet-compatible P2SH BIP-65 `OP_CHECKLOCKTIMEVERIFY` HTLCs ([`omni_p2sh_leg.rs`](../../rust/crates/mastercoin-swap/src/omni_p2sh_leg.rs)) paired with Taproot BTC ([`taproot_leg.rs`](../../rust/crates/mastercoin-swap/src/taproot_leg.rs)), Lightning ([`ln_leg.rs`](../../rust/crates/mastercoin-swap/src/ln_leg.rs)), or EVM HTLCs ([`btc_evm_swap.rs`](../../rust/crates/mastercoin-swap/src/btc_evm_swap.rs)) so independent market makers can quote 2-way BTC liquidity with zero custody. |
| **3. Native Bitcoin L1 MetaDEx (`Type 25`)** | Two-sided limit order book between **any two Mastercoin properties** (`YourUSD ↔ MSC`, `YourUSD ↔ USDT #31`, `YourUSD ↔ YourEUR`, `YourUSD ↔ mBTC`) | **LIVE on Bitcoin Mainnet** (`FEATURE_METADEX` since block `400,000`) & Signet/regtest | Protocol-matched on-chain order book via `mastercoin-tx build-swap` / `omni_sendtrade`. Once `mBTC` is live via BitVM2, `YourUSD ↔ mBTC` gives native 2-sided BTC-denominated price discovery on L1. |
| **4. Direct Protocol Redemption (`Type 59`)** | Burn Path A `mUSD` directly for `$1` of `mBTC` at the `3-of-5` oracle price | **Regtest E2E live** (`FEATURE_PEGGED` parked at `NEVER_ACTIVATED_BLOCK` on mainnet) | Freeze-proof floor: even if every market maker goes offline, holders redeem `mUSD` directly against `BOND_RESERVE` for `mBTC`, then exit `mBTC → L1 BTC`. |

### Arbitrage Mechanics That Hold the Peg

1. **Below-par (`$0.99`):** Arbitrageurs buy `YourUSD` with BTC on `mastercoin-swap` or MetaDEx for `$0.99` worth of BTC, redeem 1:1 with the issuer for `$1.00` of Arbitrum/Optimism/Base `USDC` (or `$1.00` bank wire), pocket `$0.01`, and bid the BTC price back to `$1.00`.
2. **Above-par (`$1.01`):** Arbitrageurs deposit `$1.00` of `USDC` into the verified EVM vault, mint `YourUSD` (covered by the next `MCPR1` anchor), and sell it for `$1.01` worth of BTC via `build-dex-sell` or `mastercoin-swap`.

### Native L1 DEx (`YourUSD → BTC`) CLI Walkthrough

Live today on **Bitcoin Mainnet** and **Public Signet**. Inspect live open offers anytime at `https://signet.mastercoin.org/#dex-orderbook-section` or `GET https://signet-api.mastercoin.org/dex`.

```sh
# 1. Seller lists 100.00000000 of Property #8 for 0.00105000 BTC (105,000 sats)
#    Payment window: 10 blocks; minimum buyer accept mining fee: 1,000 sats
./rust/target/release/mastercoin-tx build-dex-sell \
  --property 8 --action new --amount 10000000000 --btc-desired 105000 \
  --time-limit 10 --min-fee 1000 \
  --utxo "<seller_txid>:<vout>:<sats>:p2wpkh:@seller.wif" \
  --change "<tb1q_seller>" --rate 2

#    (To adjust price/amount later use --action update; to cancel use --action cancel --property 8)

# 2. Buyer accepts (Type 22; --min-fee-sats enforces the seller's min_fee floor!)
./rust/target/release/mastercoin-tx build-dex-accept \
  --property 8 --amount 10000000000 --seller "<tb1q_seller>" --min-fee-sats 1000 \
  --utxo "<buyer_txid>:<vout>:<sats>:p2wpkh:@buyer.wif" \
  --change "<tb1q_buyer>" --rate 2

# 3. Buyer pays BTC within the 10-block window (Class A Exodus-marked; ZERO OP_RETURN!)
#    Pass --expected-seller and --expected-amount-sats to pin the offer terms fail-closed.
./rust/target/release/mastercoin-tx build-dex-pay \
  --seller "<tb1q_seller>" --amount-sats 105000 \
  --expected-seller "<tb1q_seller>" --expected-amount-sats 105000 \
  --utxo "<buyer_txid>:<vout>:<sats>:p2wpkh:@buyer.wif" \
  --change "<tb1q_buyer>" --rate 2
```

> **Critical Native DEx Safety Rules (Enforced Fail-Closed by `mastercoin-tx`):**
> 1. **Mainnet address types:** On Bitcoin Mainnet, `WITNESS_V0_BLOCK` and `WITNESS_V1_BLOCK` remain at `NEVER_ACTIVATED_BLOCK`. Use **P2PKH (`1...`) or P2SH-P2WPKH (`3...`)** inputs and seller/change addresses (`p2pkh` or `p2sh-p2wpkh` in `--utxo`). `mastercoin-tx` refuses native SegWit/Taproot (`bc1q`/`bc1p`) on mainnet so BTC is never sent without Omni crediting tokens.
> 2. **Single-buyer-address UTXOs on `build-dex-pay`:** Unlike Class C (`vin[0]` sender), Class A DEx payments determine `strSender` by the **largest sum of input values per address** (`src/omnicore/omnicore.cpp`). `build-dex-pay` rejects mixed-address multi-UTXO inputs (and unkeyed multi-UTXO inputs) so a second wallet address can never hijack `strSender` and cause an uncredited BTC payment.
> 3. **No `OP_RETURN` on `build-dex-pay`:** `build-dex-pay` intentionally emits `[vout[0]: Exodus 546 sat, vout[1]: Seller payment, vout[2]: Buyer change]` with **no `OP_RETURN`**, which is required for `omnicored` to invoke `HandleDExPayments`.
> 4. **Protected change address:** Both `build-dex-accept` and `build-dex-pay` refuse `--change <seller>` and `build-dex-pay` refuses `--change <ExodusAddress>`.

---

## 7. Public Verifier & Live Orderbook HTTP API Reference

Operators running [`contrib/signet-verifier/verifier.py`](../../contrib/signet-verifier/verifier.py) (powering `https://signet-api.mastercoin.org` and `https://signet.mastercoin.org`) expose read-only endpoints for reserve proofs and live L1 DEx / MetaDEx books:

| Endpoint | Method | Purpose | Status Codes |
|---|---|---|---|
| `/dex[?property=<u32>&address=<addr>]` | `GET` | Active L1 DEx (`Token → BTC`) sell offers + active MetaDEx markets, enriched with `backing_disclosure` badges (15s cache, 200-item cap) | `200` (or `available: false` if node offline), `400` on invalid `uint32`/address |
| `/orderbook/<prop_a>[/<prop_b>]` | `GET` | Single-property or two-sided MetaDEx order book (`asks` + `bids`) plus L1 DEx BTC sells for `prop_a` (15s cache) | `200`, `400` on invalid/identical IDs, `404` if property doesn't exist |
| `/evm-reserve/<chain_id>/<asset>/<vault>[?property=<u32>]` | `GET` | Live SSRF-safe `eth_call balanceOf()` check against canonical mainnet ERC-20 contracts and optional L1 `totaltokens` | `200`, `400` on unsupported pair / invalid address / invalid `uint32` |
| `/por/inspect` | `POST` | Validates canonical `reserve_report.json` (16 KiB max), checks SHA-256 attestation binding, optional on-chain `MCPR1` TXID match, and optional offline BIP-340 verification | `200`, `400`, `413` |

### Operator Environment Variables

| Variable | Purpose |
|---|---|
| `SIGNET_EVM_PUBLIC_RPC=1` | Enables fallback public HTTPS JSON-RPC endpoints for chains `1`, `10`, `42161`, `8453` |
| `SIGNET_EVM_RPC_<chain_id>` | Dedicated HTTPS RPC URL override (`SIGNET_EVM_RPC_1`, `_10`, `_42161`, `_8453`; non-HTTPS / private IPs refused) |
| `SIGNET_ISSUER_BIN` | Path to compiled `mastercoin-issuer` binary for server-side BIP-340 signature verification on `POST /por/inspect` |
| `SIGNET_POR_DISCLOSURES_JSON` | Path to operator-pinned `por-disclosures.json` attaching Trust & Freeze-Risk badges to `/tx`, `/dex`, and `/orderbook` |

---

## 8. Private Peer-to-Peer Transfers (`smsc1` / `msc1` Plonky3 STARKs)

Any Mastercoin pegged currency — whether bank-backed, EVM `USDC`/`USDT`/`EURC`/`PAXG`/`XAUt`-backed, or `mBTC`-bonded — works out of the box with Mastercoin's **Plonky3 STARK post-quantum shielded pool** (`mastercoin-private-sender --asset <property_id>`), active on **Public Signet today** (`smsc1...`; mainnet `#751` activation parked at `NEVER_ACTIVATED_BLOCK`):

```sh
# 1. Generate Alice & Bob's post-quantum shielded wallets
#    (Keep P2PKH shield_address for L1 token custody separate from tb1q carrier_address for Taproot fees)
./rust/target/release/mastercoin-private-sender pq-shielded-keygen --network signet --wallet alice.wallet
./rust/target/release/mastercoin-private-sender pq-shielded-keygen --network signet --wallet bob.wallet

# 2. Shield your pegged token (e.g. Property #8) from Alice's P2PKH shield_address into smsc1...
./rust/target/release/mastercoin-private-sender pq-shielded-send \
  --wallet alice.wallet --network signet --asset 8 --amount 25000000000 \
  --shield --utxos alice_btc.utxos --fee-rate 2

# 3. Private peer-to-peer transfer to Bob's smsc1... address (hides sender, recipient & internal amount)
./rust/target/release/mastercoin-private-sender pq-shielded-send \
  --wallet alice.wallet --network signet --asset 8 --amount 10000000000 \
  --to "<bob_smsc1_address>" --utxos alice_btc.utxos --fee-rate 2

# 4. Unshield back to a transparent L1 address whenever Bob wants to redeem or sell for BTC on L1 DEx
./rust/target/release/mastercoin-private-sender pq-shielded-send \
  --wallet bob.wallet --network signet --asset 8 --amount 10000000000 \
  --unshield "<bob_p2pkh_address>" --utxos bob_btc.utxos --fee-rate 2
```

### Honest Privacy & Freeze Boundaries

- **What `smsc1` / `msc1` hides:** Peer-to-peer transfers inside the shielded pool hide the **sender, recipient, and internal transfer amounts** inside hash-based, post-quantum Plonky3 STARK proofs (and L1 `Type 185` freezes cannot target shielded internal transfers).
- **What stays public:** **Shield** (entry) and **Unshield** (exit) boundary amounts and property IDs are visible on Bitcoin L1 (`MCPT` Taproot envelopes).
- **What shielding CANNOT remove:** For EVM proxy pegs (`USDC`, `USDT`, `EURC`, `PAXG`, `XAUt`), **Circle, Tether, or Paxos can still freeze or blacklist the underlying EVM reserve vault** at the ERC-20 contract level. Only bankless `mBTC`-backed `FEATURE_PEGGED` `mUSD` removes upstream fiat/EVM freeze switches.

---

## 9. Bankless Bitcoin-Surplus-Backed Stablecoins (`>= 120%` `mBTC` Bond)

For users who want a **freeze-proof, bankless** stablecoin backed by a surplus of Bitcoin (`>= 120%` `mBTC` locked inside protocol consensus `BOND_RESERVE`, `3-of-5` `mastercoin-peg-oracle` `Type 61` price heartbeats, `MBTC-PROFILE-V2` BitVM2 vault-solvency tripwire, and unstoppable `Type 59` `min($1 par, pro-rata)` redemptions):

- **Run the 2-minute local rehearsal today (zero faucet coins required):**
  ```sh
  python3 contrib/mastercoin/tools/signet_musd_demo.py --online
  ```
- **Run the full 6-binary regtest E2E suite:**
  ```sh
  python3 contrib/mastercoin/tools/regtest_peg_e2e.py
  ```
- **What remains before Mainnet / Public Signet activation:**
  1. Maintainer review & merge of consensus hardening PRs (`FEATURE_PEGGED` oracle quorum & rolling circuit breaker).
  2. Public Signet activation of `PEGGED_FEATURE_BLOCK` (currently `NEVER_ACTIVATED_BLOCK` in `src/omnicore/rules.h`) so bankless `mUSD` pairs live with Signet's already-active `smsc1...` private pool.
  3. Live **BitVM2 `mBTC` bridge** + `3-of-5` independent oracle operators + external security audits before any Mainnet activation height is set.

---

## 10. Pre-Launch Security Checklist & Troubleshooting

- **Before minting (`Type 55`):** Fund the EVM vault (or custodian account), generate `reserve_report.json`, dual-sign `por_epoch1.json` with an **independent** auditor key (`auditor_pubkey != issuer_pubkey`), verify offline with `mastercoin-issuer por-verify --report-file`, and broadcast `anchor-por` from the exact property issuer address.
- **Keep `MCPR1` fresh:** Renew `MCPR1` before `expiry_unix` and before any net supply increase; `verifier.py` marks expired anchors or `l1_circulating < totaltokens` red automatically.
- **Check Class C reference output order:** Always use `mastercoin-issuer` / `mastercoin-tx` rather than hand-crafting raw transactions — `omnicored` picks the **highest-`vout`** non-Exodus spendable output as the recipient reference.
- **Common errors:**
  - `witness sender input ... cannot be used on mainnet` → switch mainnet `--utxo` and `--seller`/`--change` from `bc1q`/`bc1p` to `P2PKH` (`1...`) or `P2SH-P2WPKH` (`3...`).
  - `mixed buyer input addresses in Class A DEx payment` → spend UTXOs belonging to the exact single buyer address that submitted `build-dex-accept`.
  - `DEx accept rejected on-chain` → verify your `build-dex-accept --min-fee-sats` meets or exceeds the offer's `minimumfee` and your buyer balance covers `reference_sats + fee`.
  - `pq-shielded-send --shield refused` → fund L1 tokens onto the wallet's `P2PKH` `shield_address` (`m...`/`n...`), not its `tb1q...` `carrier_address`.

---

## 11. Related Specifications & Guides

- [SIGNET-MUSD-DEMO.md](SIGNET-MUSD-DEMO.md) — 2-minute Signet `mUSD` rehearsal, cheat/attack defense matrix & `MCPR1` verification
- [PEG-DESIGN.md](PEG-DESIGN.md) — Normative Phase A / Phase B bonded peg specification (`FEATURE_PEGGED = 22`, `Types 54-pegged, 57–62`)
- [BITVM-BRIDGE.md](BITVM-BRIDGE.md) & [BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md) — `mBTC` BitVM2 bridge design & `MBTC-PROFILE-V2` watcher receipts
- [ISSUER-QUICKSTART.md](ISSUER-QUICKSTART.md) — Managed token issuance quick-start on Signet and Regtest
- [CLEARINGHOUSE-AND-PRIVATE-LINK.md](CLEARINGHOUSE-AND-PRIVATE-LINK.md) — Non-custodial cross-chain `mastercoin-swap` clearinghouse & atomic swaps
- [SIGNET-PQ-TRY-IT.md](SIGNET-PQ-TRY-IT.md) — Post-quantum `smsc1` / `tmsc1` private transfer walkthrough
- [SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md) — 12 Omni consensus pitfalls & contributor security review checklist
