# Pegged Currencies on Mastercoin: Everyday Launch, BTC Liquidity & Private Transfers Guide

> **Power to the people — with honest trust boundaries.** Anyone can launch a transparent, publicly verifiable pegged currency on Bitcoin via Mastercoin today (USD, EUR, Gold, or custom fiat/commodity pegs), trade it into **real Bitcoin (BTC)** without a centralized exchange, and let users send it privately peer-to-peer using **Plonky3 STARK `smsc1` / `msc1` shielded notes**.

Refs: [#38](https://github.com/mastercoin-MSC/mastercoin-core/issues/38), [#30](https://github.com/mastercoin-MSC/mastercoin-core/issues/30), [#70](https://github.com/mastercoin-MSC/mastercoin-core/issues/70), [#751](https://github.com/mastercoin-MSC/mastercoin-core/issues/751).

---

## 1. Choose Your Pegging Model (What Works Today vs. Upcoming)

| Model | Backing Asset | Who Holds Reserves | Works Today? | Primary Risk / Trust Boundary |
|---|---|---|---|---|
| **1. Disclosed EVM Proxy Peg (`MCPR1`)** | 1:1 on-chain `USDC`, `USDT`, `EURC`, `PAXG`, or `XAUt` on Ethereum, Optimism, Arbitrum One, or Base | Issuer multisig / timelock / custodian vault on EVM, publicly auditable via `eth_call balanceOf()` | **Yes — Live on Signet & Bitcoin Mainnet** (`Type 54/55/56/200`) | **Upstream EVM issuer (Circle / Tether / Paxos) can freeze/blacklist the EVM reserve vault**, plus issuer key custody |
| **2. Circle xReserve (`USDCx` / `EURCx`) Interop (`MCPR1`)** | 1:1 Circle-attested xReserve deposit (`evm_vault_kind = "circle_xreserve"`) for `USDC` or `EURC` | Circle xReserve programmatic vault + issuer attestation | **Yes — Schema & disclosure live today** (requires Circle xReserve partnership for live programmatic attestations) | Same Circle freeze/compliance boundary + xReserve operator attestation |
| **3. Bank / T-Bill Audited Fiat Peg (`MCPR1`)** | Off-chain cash & short-term Treasury bills | Licensed custodian + independent CPA/auditor co-signing BIP-340 `MC_ISSUER_POR_V1` | **Yes — Live on Signet & Bitcoin Mainnet** | Off-chain custodian solvency & auditor honesty |
| **4. Bankless `mBTC`-Bonded Peg (`FEATURE_PEGGED`)** | `>= 120%` (`12,000 bps`) on-chain `mBTC` locked inside protocol `BOND_RESERVE` | **Protocol consensus** (`src/omnicore/peg.cpp`), `3-of-5` oracle quorum + BitVM2 vault watcher | **Regtest E2E live**; mainnet `PEGGED_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK` | Extreme single-block BTC crash `> 16.7%` enters fair pro-rata `RECOVERY`; `3-of-5` oracle quorum; BitVM2 challenger liveness |

---

## 2. Verified Canonical Mainnet EVM Reserve Contracts

`mastercoin-issuer reserve-report`, [`contrib/signet-verifier/verifier.py`](../../contrib/signet-verifier/verifier.py), and the browser **Peg Launch Kit** on `https://signet.mastercoin.org/` pin these canonical mainnet ERC-20 addresses by default so issuers cannot silently point at spoofed contracts or testnet tokens on mainnet:

| Chain | Chain ID | Asset | Backing Model | Decimals | Canonical Contract Address |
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

> **Anti-Impersonation Guard:** Exact bare trademark labels (`USDC`, `USDT`, `USDCx`, `EURC`, `Euro Coin`, `PAXG`, `PAX Gold`, `Paxos Gold`, `XAUt`, `Tether Gold`, `USD Coin`, `Tether`) are rejected by `mastercoin-issuer`, the Signet verifier, and the Launch Kit UI. Always use a clear, honest label such as `"mUSD (OP USDC-backed)"`, `"mEUR (Base EURC-backed)"`, or `"mGold (ETH PAXG-backed)"`.
>
> **Precision Floor:** 18-decimal ERC-20 tokens (`PAXG`) are floored — never rounded up — when converting base units to Mastercoin's 8-decimal willets (`10^8` per token) so reserves can never be overstated by even 1 willet.

---

## 3. Launch Your Own Pegged Currency in 4 Commands

You can also generate these exact files and commands interactively in your browser using the **Launch Your Own Pegged Currency** builder on `https://signet.mastercoin.org/`.

### Example A — Optimism USDC-Backed Dollar (`mUSD (OP USDC-backed)`)

```sh
# 1. Create the canonical reserve disclosure JSON (binds Optimism canonical USDC)
./rust/target/release/mastercoin-issuer reserve-report \
  --backing-model evm_usdc_backed --network-tag signet --property 8 \
  --token-label "mUSD (OP USDC-backed)" --l1-freeze-enabled true \
  --evm-chain-id 10 --evm-vault 0x1111111111111111111111111111111111111111 \
  --evm-vault-kind multisig --out reserve_report.json

# 2. Dual-sign MC_ISSUER_POR_V1 attestation binding sha256(reserve_report.json)
./rust/target/release/mastercoin-issuer por-sign \
  --network-tag signet --property 8 --epoch 1 \
  --l1-circulating 10000000000000 --offchain-reserves 10500000000000 \
  --issuer-wif-file issuer.wif --auditor-wif-file auditor.wif \
  --report-file reserve_report.json \
  --timestamp "$(date +%s)" --expiry "$(($(date +%s) + 2592000))" \
  > por_epoch1.json

# 3. Verify both BIP-340 signatures + byte-exact reserve_report.json hash offline
./rust/target/release/mastercoin-issuer por-verify \
  --issuer-pubkey "<issuer_xonly_64hex>" --auditor-pubkey "<auditor_xonly_64hex>" \
  --network-tag signet --attestation-file por_epoch1.json \
  --report-file reserve_report.json

# 4. Anchor the 72-byte MCPR1 digest on Bitcoin L1 (from the property issuer address)
./rust/target/release/mastercoin-issuer anchor-por \
  --issuer-pubkey "<issuer_xonly_64hex>" --auditor-pubkey "<auditor_xonly_64hex>" \
  --network-tag signet --attestation-file por_epoch1.json \
  --report-file reserve_report.json \
  --utxo "<txid>:<vout>:<sats>:p2wpkh:@issuer.wif" \
  --change "<your_tb1q_address>" --rate 2
```

### Example B — Base Euro (`EURC`), Ethereum Gold (`PAXG`), or Circle xReserve (`USDCx`)

Swap only step 1's flags:

```sh
# Base EURC-backed Euro:
./rust/target/release/mastercoin-issuer reserve-report \
  --backing-model evm_eurc_backed --network-tag signet --property 9 \
  --token-label "mEUR (Base EURC-backed)" --l1-freeze-enabled true \
  --evm-chain-id 8453 --evm-vault 0x2222222222222222222222222222222222222222 \
  --evm-vault-kind multisig --out eur_reserve.json

# Ethereum PAXG-backed Gold (18 decimals pinned automatically):
./rust/target/release/mastercoin-issuer reserve-report \
  --backing-model evm_paxg_backed --network-tag signet --property 10 \
  --token-label "mGold (ETH PAXG-backed)" --l1-freeze-enabled true \
  --evm-chain-id 1 --evm-vault 0x3333333333333333333333333333333333333333 \
  --evm-vault-kind timelock --out gold_reserve.json

# Circle xReserve (USDCx) programmatic vault (Circle-issued USDC/EURC only):
./rust/target/release/mastercoin-issuer reserve-report \
  --backing-model evm_usdc_backed --network-tag signet --property 11 \
  --token-label "mUSD (Circle xReserve)" --l1-freeze-enabled true \
  --evm-chain-id 1 --evm-vault 0x4444444444444444444444444444444444444444 \
  --evm-vault-kind circle_xreserve --out xreserve_report.json
```

---

## 4. How Your Stablecoin Gets Real Value: Exchanging into BTC (and Holding the Peg)

A stablecoin only holds real `$1.00` (or `€1.00` / `1 oz gold`) value when holders can **reliably trade it into real Bitcoin (BTC) or redeem it for the underlying reserve** at tight spreads. Mastercoin gives issuers and independent market makers **four non-custodial liquidity rails** — no centralized exchange listing required:

| Exchange Rail | Direction & Assets | Protocol Status | How It Works |
|---|---|---|---|
| **1. Native Bitcoin L1 DEx (`Type 20` / `Type 22`)** | Sell **any** Mastercoin stablecoin directly for **native L1 BTC** | **LIVE on Bitcoin Mainnet** (`FEATURE_FREEDEX` active since block `627,250`) & regtest | Seller locks stablecoins in L1 protocol escrow (`omni_senddexsell`); buyer accepts (`omni_senddexaccept`) and pays BTC directly on-chain within the block payment window. Protocol releases the stablecoin deterministically on confirmation. |
| **2. Two-Way Trustless Atomic Swaps (`mastercoin-swap`)** | `YourUSD ↔ L1 BTC`, `YourUSD ↔ Lightning BTC`, and `YourUSD ↔ EVM USDC/USDT` | **Implemented in `rust/crates/mastercoin-swap`** *(experimental / unaudited — test small amounts on Signet/regtest first)* | Uses legacy P2SH BIP-65 `OP_CHECKLOCKTIMEVERIFY` HTLCs ([`omni_p2sh_leg.rs`](../../rust/crates/mastercoin-swap/src/omni_p2sh_leg.rs)) for mainnet-compatible Mastercoin custody paired with Taproot BTC ([`taproot_leg.rs`](../../rust/crates/mastercoin-swap/src/taproot_leg.rs)), Lightning ([`ln_leg.rs`](../../rust/crates/mastercoin-swap/src/ln_leg.rs)), or EVM HTLCs ([`btc_evm_swap.rs`](../../rust/crates/mastercoin-swap/src/btc_evm_swap.rs)) so anyone can run a 2-way `YourUSD ↔ BTC` liquidity desk with zero custody. |
| **3. Native Bitcoin L1 MetaDEx (`Type 25`)** | Two-sided limit order book between **any two Mastercoin properties** (`YourUSD ↔ mBTC`, `YourUSD ↔ MSC`, `YourUSD ↔ USDT #31`, `YourUSD ↔ YourEUR`) | **LIVE on Bitcoin Mainnet** (`FEATURE_METADEX` active since block `400,000`) & Signet/regtest | Protocol-matched on-chain order book via `mastercoin-tx build-swap` / `omni_sendtrade`. Once `mBTC` is live via the BitVM2 bridge, `YourUSD ↔ mBTC` gives native 2-sided BTC-denominated price discovery directly on L1. |
| **4. Direct Protocol Redemption (`Type 59`)** | Burn Path A `mUSD` directly for `$1` of `mBTC` at the `3-of-5` oracle price | **Regtest E2E live** (`FEATURE_PEGGED` parked at `NEVER_ACTIVATED_BLOCK` on mainnet) | Freeze-proof floor: even if every market maker goes offline, holders redeem `mUSD` directly against the protocol `BOND_RESERVE` for `mBTC`, then exit `mBTC → L1 BTC`. |

### Why Market Making + Redemption Creates Real Value

1. **Primary arbitrage loop:** If `YourUSD` trades at `$0.99` worth of BTC on `mastercoin-swap` or MetaDEx, any arbitrageur buys `YourUSD` for `$0.99` of BTC and redeems it 1:1 with the issuer for `$1.00` of Arbitrum/Optimism/Base `USDC` (or `$1.00` bank wire), pocketing `$0.01` and pulling the BTC exchange rate back to `$1.00`.
2. **Reverse loop:** If `YourUSD` trades at `$1.01` worth of BTC, arbitrageurs deposit `$1.00` of `USDC` into the verified EVM vault, mint `YourUSD` (covered by the next `MCPR1` anchor), and sell it for `$1.01` of BTC on the L1 DEx (`Type 20`) or `mastercoin-swap`.
3. **Issuer-seeded liquidity:** An issuer doesn't need Binance or Coinbase to bootstrap real value — posting resting `YourUSD ↔ BTC` liquidity via native L1 DEx (`Type 20`) + a `mastercoin-swap` maker node + an open 1:1 redemption desk is enough to give every holder immediate BTC convertibility.

### Native L1 DEx (`YourUSD → BTC`) CLI Walkthrough

Live today on **Bitcoin Mainnet** (`FEATURE_FREEDEX` active since block `627,250`) and **Public Signet** (genesis). Browse live open offers anytime at `https://signet.mastercoin.org/#dex-orderbook-section` or `GET https://signet-api.mastercoin.org/dex`.

```sh
# 1. Seller lists 100.00000000 of Property #8 for 0.00105000 BTC (105,000 sats)
#    Payment window: 10 blocks; minimum buyer accept mining fee: 1,000 sats
./rust/target/release/mastercoin-tx build-dex-sell \
  --property 8 --action new --amount 10000000000 --btc-desired 105000 \
  --time-limit 10 --min-fee 1000 \
  --utxo "<seller_txid>:<vout>:<sats>:p2wpkh:@seller.wif" \
  --change "<tb1q_seller>" --rate 2

# 2. Buyer accepts (Type 22; --min-fee-sats enforces the seller's min_fee floor)
./rust/target/release/mastercoin-tx build-dex-accept \
  --property 8 --amount 10000000000 --seller "<tb1q_seller>" --min-fee-sats 1000 \
  --utxo "<buyer_txid>:<vout>:<sats>:p2wpkh:@buyer.wif" \
  --change "<tb1q_buyer>" --rate 2

# 3. Buyer pays BTC within the 10-block window (Class A Exodus-marked; NO OP_RETURN!)
./rust/target/release/mastercoin-tx build-dex-pay \
  --seller "<tb1q_seller>" --amount-sats 105000 \
  --utxo "<buyer_txid>:<vout>:<sats>:p2wpkh:@buyer.wif" \
  --change "<tb1q_buyer>" --rate 2
```

> **Mainnet Address Note:** On Bitcoin Mainnet, `WITNESS_V0_BLOCK` and `WITNESS_V1_BLOCK` remain at `NEVER_ACTIVATED_BLOCK`, so `mastercoin-tx` enforces **P2PKH (`1...`) or P2SH-P2WPKH (`3...`)** inputs/recipients for `build-dex-sell`, `build-dex-accept`, and `build-dex-pay` (use `p2pkh` / `p2sh-p2wpkh` instead of `p2wpkh` in `--utxo`). Never attach third-party `--fee-utxo` inputs to `build-dex-pay`, because Omni identifies the buyer from the largest-value input address.

---

## 5. Private Peer-to-Peer Transfers (`smsc1` / `msc1` Shielding)

Any Mastercoin pegged currency — whether bank-backed, EVM `USDC`/`USDT`/`EURC`/`PAXG`/`XAUt`-backed, or `mBTC`-bonded — works out of the box with Mastercoin's **Plonky3 STARK post-quantum shielded pool** (`mastercoin-private-sender --asset <property_id>`), active on Public Signet today (`smsc1...`, mainnet `#751` activation parked at `NEVER_ACTIVATED_BLOCK`):

```sh
# 1. Generate Alice & Bob's post-quantum shielded wallets (keep P2PKH shield_address separate from tb1q carrier_address)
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

# 4. Unshield back to a transparent L1 address whenever Bob wants to redeem or trade on L1 DEx/MetaDEx
./rust/target/release/mastercoin-private-sender pq-shielded-send \
  --wallet bob.wallet --network signet --asset 8 --amount 10000000000 \
  --unshield "<bob_p2pkh_address>" --utxos bob_btc.utxos --fee-rate 2
```

### Honest Privacy & Freeze Boundaries (Read Before Shielding)

- **What `smsc1` / `msc1` hides:** Once inside the shielded pool, peer-to-peer transfers hide the **sender, recipient, and internal transfer amounts** inside Plonky3 STARK proofs (quantum-resistant hash-based cryptography).
- **What stays public:** The **Shield** (entry) and **Unshield** (exit) boundary amounts are visible on Bitcoin L1 (`MCPT` Taproot envelopes).
- **What shielding CANNOT remove:** For `evm_usdc_backed`, `evm_usdt_backed`, `evm_eurc_backed`, `evm_paxg_backed`, and `evm_xaut_backed` pegs, **Circle, Tether, or Paxos can still freeze or blacklist the underlying EVM reserve vault** at the ERC-20 contract level. Only bankless `mBTC`-backed `FEATURE_PEGGED` `mUSD` removes upstream fiat/EVM freeze switches.

---

## 6. Related Guides & Specifications

- [SIGNET-MUSD-DEMO.md](SIGNET-MUSD-DEMO.md) — 2-minute Signet `mUSD` rehearsal, threat matrix & `MCPR1` verification
- [PEG-DESIGN.md](PEG-DESIGN.md) — Normative Phase A / Phase B bonded peg specification (`Types 54-pegged, 57–62`)
- [BITVM-BRIDGE.md](BITVM-BRIDGE.md) — `mBTC` BitVM2 bridge design & vault custody
- [ISSUER-QUICKSTART.md](ISSUER-QUICKSTART.md) — Managed token issuance quick-start
- [SIGNET-PQ-TRY-IT.md](SIGNET-PQ-TRY-IT.md) — Post-quantum `smsc1` / `tmsc1` private transfer walkthrough
