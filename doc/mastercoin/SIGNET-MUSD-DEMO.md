# Public Signet `mUSD` Stablecoin Demo, Security Model & Issuer Setup Guide

> **TL;DR** — Run a 2-minute rehearsal of **both** Mastercoin USD stablecoin paths on Bitcoin Signet (`tb1q...` + `smsc1...`): **(1) Bankless `mBTC`-backed Phase B `mUSD`** ([PEG-DESIGN.md](PEG-DESIGN.md), `120%` locked `mBTC` bond, `3-of-5` `mastercoin-peg-oracle` heartbeats, `MBTC-PROFILE-V2` vault-solvency tripwire, and freeze-proof `Type 59` redemptions) and **(2) Auditor-Attested `MCPR1` USD** (`Type 54/55/56` + dual-signed 72-byte `MCPR1` Proof-of-Reserve L1 anchor) — plus a real **Plonky3 STARK `smsc1` `Shield -> Private Transfer -> Unshield` loop** of `mUSD`. Mainnet `PEGGED_FEATURE_BLOCK` and `#751` shielded activation remain parked at `NEVER_ACTIVATED_BLOCK`.

Refs: [#38](https://github.com/mastercoin-MSC/mastercoin-core/issues/38), [#59](https://github.com/mastercoin-MSC/mastercoin-core/issues/59), [#70](https://github.com/mastercoin-MSC/mastercoin-core/issues/70), [#751](https://github.com/mastercoin-MSC/mastercoin-core/issues/751).

---

## 1. Two Ways to Issue a Stablecoin or Pegged Asset on Mastercoin

| Dimension | Path A — Bankless `mBTC`-Backed `mUSD` ([PEG-DESIGN.md](PEG-DESIGN.md)) | Path B — Auditor-Attested `MCPR1` USD ([ISSUER-QUICKSTART.md](ISSUER-QUICKSTART.md)) |
|---|---|---|
| **Backing collateral** | `>= 120%` (`12,000 bps`) on-chain `mBTC` locked in protocol `BOND_RESERVE` | Off-chain cash & short-term US Treasury bills held by a licensed custodian |
| **Mint / redemption rule** | Protocol-enforced `Type 58` (`IssueAgainstBond`) & freeze-proof `Type 59` (`min($1 par, pro-rata)`) | Issuer `Type 55` (`Grant`) / `Type 56` (`Revoke`) gated by dual-signed `MCPR1` Proof-of-Reserve |
| **Solvency proof** | `3-of-5` `mastercoin-peg-oracle` `Type 61` heartbeats + watcher-signed `MBTC-PROFILE-V2` vault `backed_supply` | 72-byte `MCPR1` (`Type 200` `AnyData`) anchor binding `tagged_hash("MC_ISSUER_POR_V1", ...)` signed by Issuer + Auditor |
| **Private `smsc1` transfers** | Supported (`mastercoin-private-sender --asset <musd_id>`) | Supported (`mastercoin-private-sender --asset <musd_id>`) |
| **Gasless sends** | Supported via `mastercoin-sponsor` | Supported via `mastercoin-sponsor` |
| **Network status** | Regtest E2E ([`regtest_peg_e2e.py`](../../contrib/mastercoin/tools/regtest_peg_e2e.py)) & Signet payload verifier live; mainnet `PEGGED_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK` | Active on Public Bitcoin Signet (`signet.mastercoin.org`) & Bitcoin mainnet (`Type 54/55/56/200` live today) |

---

## 2. How Can It Be Cheated — And How Mastercoin Defends Against Each Cheat

Every pegged asset has explicit trust boundaries. Here is every realistic attack vector against **Path A (`mBTC`-backed `mUSD`)** and **Path B (`MCPR1` Fiat/T-Bill USD)**, what stops it in code, and what residual trust assumption remains:

| Attack / Cheat Vector | How an Attacker Tries It | Protocol & Verifier Defense | Residual Trust Boundary |
|---|---|---|---|
| **1. Fake third-party `MCPR1` Proof-of-Reserve (`Type 200` spoofing)** | Because Omni `Type 200` (`AnyData`) is permissionless on L1, a random user broadcasts a 72-byte `MCPR1` `OP_RETURN` claiming `\$100M` reserves for someone else's `mUSD` (`Property #3`). | [`verifier.py`](../../contrib/signet-verifier/verifier.py) (`verify_mcpr1_on_node`) resolves `vin[0]`'s sender address directly from the local Bitcoin node and cross-checks `sender == omni_getproperty(prop)["issuer"]`. Non-issuer anchors are rejected red (`Spoofed MCPR1`). | None (enforced deterministically against L1 `omni_getproperty`). |
| **2. Under-reported `l1_circulating` / Mint-after-Anchor (`MCPR1`)** | Crooked issuer anchors `MCPR1` claiming `\$100,000` reserves and `\$100,000` supply (`10,000 bps`), then mints `\$50,000,000` `mUSD` via `Type 55` without anchoring new reserves. | `verify_mcpr1_on_node` queries live `omni_getproperty(prop)["totaltokens"]` and rejects any `MCPR1` anchor where `l1_circulating < totaltokens` or `offchain_reserves < totaltokens`, plus enforces `expiry_unix >= max(blocktime, now)`. | Off-chain bank/T-bill custody still relies on the **Issuer + Independent Auditor** not colluding on `por_attestation.json` (verified via `mastercoin-issuer por-verify`). |
| **3. Bare L1 digest without real Auditor signature (`MCPR1`)** | Issuer puts a random 32-byte hash into `attestation_digest` on L1 without obtaining an auditor's BIP-340 signature (since two 64B Schnorr signatures don't fit inside an 83B `OP_RETURN`). | Bare L1 `MCPR1` anchors never set `solvency_verified: true`; they are labeled `Issuer-Anchored L1 Claim` until `mastercoin-issuer por-verify` validates both `issuer_sig` and `auditor_sig` against pinned x-only pubkeys. | Users/integrators must pin a reputable independent `auditor_pubkey` when running `por-verify`. |
| **4. Unbacked minting or rug-pulling the `mBTC` bond (Path A Phase B `mUSD`)** | Issuer tries to mint `mUSD` above `120%` collateralization (`Type 58`) or drain the `mBTC` bond (`Type 60`) before holders can exit. | L1 consensus (`src/omnicore/peg.cpp`) locks `mBTC` inside `BOND_RESERVE`, rejects `Type 58` below the Curve-LLAMMA graduated floor, timelocks `Type 60` withdrawals behind `withdraw_delay_blocks`, and makes `Type 59` redemptions **freeze-proof** (`min(\$1 par, pro-rata)`). | Severe single-block BTC crash `> 16.7%` faster than redemptions pushes `mUSD` into `RECOVERY` (`< 100%`), where `Type 59` pays fair `pro-rata` `mBTC` (`0` bank run advantage). |
| **5. Rogue or split-market BTC/USD price feeds (Path A Oracle)** | `1–2` compromised venues post `\$750,000/BTC` (to mint unbacked `mUSD`) or `3-of-6` broken feeds post `\$1/BTC` (50/50 split market). | `mastercoin-peg-oracle` requires a **strict majority** (`max(min_sources, floor(N/2) + 1)`) agreeing within `max_quorum_spread_bps` (`250 bps`) + `<= 120s` age, and L1 requires `t-of-n` (`3-of-5`) on-chain oracle quorum with 1-epoch MakerDAO OSM delay (`min(current, pending)`) and `> 50%` circuit breaker. | A `t-of-n` (`3-of-5`) majority of on-chain oracle keys colluding across consecutive epochs could skew the USD price within the `50%` circuit-breaker band until `withdraw_delay` / governance response. |
| **6. Drained upstream BTC bridge vault / `mBTC` dilution** | Upstream bridge vault loses BTC or mints unbacked `mBTC` to inflate `mUSD` collateral. | `mastercoin-bitvm-watcher` signs `MBTC-PROFILE-V2` vault receipts (`SAFE_FOR_MSCP1`); `mastercoin-peg-oracle` attests `backed_supply` in `Type 61`, and L1 freezes `Type 58` minting & `Type 60` withdrawals the instant `totaltokens(mBTC) > backed_supply`. | BitVM2 `1-of-N` honest challenger liveness (`BITVM-BRIDGE.md`) until Bitcoin L1 covenants (`Waystone`) eliminate presigned operator committees. |
| **7. `P2PKH` (`m...`) vs `P2WPKH` (`tb1q...`) L1 tally mismatch when shielding `mUSD`** | User receives `mUSD` at `tb1q...` (`carrier_address`) and tries `pq-shielded-send --shield`, getting refused because `#767` `MCPT` debits/credits legacy `P2PKH` (`m...`/`n...`). | `pq-shielded-keygen` outputs `shield_address` (`P2PKH`, for holding L1 tokens to shield/unshield) separately from `carrier_address` (`tb1q...`, for Taproot BTC commit/reveal fees). | Always fund L1 tokens onto `shield_address` before running `pq-shielded-send --shield`. |

---

## 3. Run the 2-Minute Local Signet `mUSD` Rehearsal (Zero Faucet Coins Needed)

Build the release Rust binaries once, then run [`signet_musd_demo.py`](../../contrib/mastercoin/tools/signet_musd_demo.py):

```sh
CARGO_PROFILE_RELEASE_LTO=off cargo build --release --locked --manifest-path rust/Cargo.toml \
  --bin mastercoin-peg-oracle --bin mastercoin-bitvm-watcher \
  --bin mastercoin-issuer --bin mastercoin-tx --bin mastercoin-private-sender

python3 contrib/mastercoin/tools/signet_musd_demo.py --online
```

---

## 4. How Anyone Sets Up Their Own Stablecoin / Pegged Token

### Option B (Live Today on Public Signet & Mainnet): Auditor-Attested `MCPR1` Stablecoin

1. **Generate keys & fund ~`20,000` Signet sats** onto your issuer `tb1q...` P2WPKH address (keep your WIF in a `0600` file `issuer.wif` so it never touches shell `argv`):
   ```sh
   ./rust/target/release/mastercoin-tx derive-address --wif-file issuer.wif --network testnet
   ```
2. **Step 1 — Create your Managed Stablecoin (`Type 54`, `<= 83` B `OP_RETURN`):**
   ```sh
   ./rust/target/release/mastercoin-issuer issue-managed \
     --name "MyUSD" --category "USD" --subcategory "PoR" \
     --url "example.com/por" --data "MCPR1 Audited USD" --divisible \
     --utxo "<txid>:<vout>:<sats>:p2wpkh:@issuer.wif" \
     --change "<your_tb1q_address>" --rate 2
   ```
   Broadcast `raw_tx_hex`, wait 1 block, and note the assigned `propertyid` (e.g. `8`) on `https://signet.mastercoin.org/`.
3. **Step 2 — Dual-sign & anchor your `MCPR1` Proof-of-Reserve (`Type 200`, `83` B `OP_RETURN`) BEFORE minting:**
   ```sh
   # Co-signed by Issuer + Independent Auditor (100.50% reserve ratio = 10,050 bps):
   ./rust/target/release/mastercoin-issuer por-sign \
     --network-tag signet --property 8 --epoch 1 \
     --l1-circulating 10000000000000 --offchain-reserves 10050000000000 \
     --issuer-wif-file issuer.wif --auditor-wif-file auditor.wif \
     --report-sha256 "<64hex_sha256_of_pdf_audit_report>" \
     --timestamp "$(date +%s)" --expiry "$(($(date +%s) + 2592000))" \
     > por_epoch1.json

   # Anyone can verify both BIP-340 signatures offline:
   ./rust/target/release/mastercoin-issuer por-verify \
     --issuer-pubkey "<issuer_xonly_64hex>" --auditor-pubkey "<auditor_xonly_64hex>" \
     --network-tag signet --attestation-file por_epoch1.json

   # Anchor the 72-byte MCPR1 commitment onto Bitcoin L1 from the property issuer address:
   ./rust/target/release/mastercoin-issuer anchor-por \
     --issuer-pubkey "<issuer_xonly_64hex>" --auditor-pubkey "<auditor_xonly_64hex>" \
     --network-tag signet --attestation-file por_epoch1.json \
     --utxo "<change_txid>:<vout>:<sats>:p2wpkh:@issuer.wif" \
     --change "<your_tb1q_address>" --rate 2
   ```
4. **Step 3 — Mint (`Type 55`) & Send (`Type 0`) — or Shield into `smsc1...` Private Transfers:**
   ```sh
   ./rust/target/release/mastercoin-issuer mint \
     --property 8 --amount 10000000000000 --memo "Epoch 1 PoR Mint" \
     --utxo "<change_txid>:<vout>:<sats>:p2wpkh:@issuer.wif" \
     --change "<your_tb1q_address>" --rate 2

   # To enable Plonky3 STARK private transfers of your stablecoin (--asset 8):
   # Send tokens to the recipient's P2PKH `shield_address` (m.../n...) from pq-shielded-keygen, then:
   ./rust/target/release/mastercoin-private-sender pq-shielded-keygen --network signet --wallet alice.wallet
   ./rust/target/release/mastercoin-private-sender pq-shielded-send \
     --wallet alice.wallet --network signet --asset 8 --amount 25000000000 \
     --shield --utxos alice_btc.utxos --fee-rate 2
   ```
   *(Or automate the 4-transaction Signet L1 chain once you know the next `--property-id` via `python3 contrib/mastercoin/tools/signet_musd_demo.py --broadcast-signet --utxo "<txid>:<vout>:<sats>:p2wpkh" --wif-file issuer.wif --property-id <next_id>`.)*

### Option B2 — Disclosed EVM USDC / USDT-Backed Proxy Dollar (`mcpr1_reserve_report_v1`)

For teams holding **1:1 public on-chain USDC or USDT** on Ethereum (`1`), Arbitrum One (`42161`), or Base (`8453`) instead of an off-chain bank account, `mastercoin-issuer reserve-report` emits a canonical JSON disclosure document hashed directly into `MCPR1`'s `report_sha256` (zero changes to the 72-byte L1 anchor wire format).

- **Anti-impersonation & canonical pinning:** Rejects exact trademark labels (`USDC`, `USDT`, `USD Coin`, `Tether`), pins canonical mainnet ERC-20 contracts by default, and rejects EVM testnet chain IDs on `mainnet`.
- **Mandatory risk & shielding disclosure:** Verifiers (`mastercoin-issuer por-verify`, `signet-api.mastercoin.org`, and `signet.mastercoin.org`) always surface a non-suppressible disclosure stating that **Circle/Tether hold a global EVM freeze/blacklist switch over the backing vault** (even inside an immutable contract). Shielding into `smsc1...`/`msc1...` hides Mastercoin senders, recipients, and internal transfer amounts inside Plonky3 STARKs, **but cannot remove upstream Circle/Tether freeze power over the EVM vault or hide Shield/Unshield edge amounts**.

```sh
# 1. Generate canonical reserve_report.json (binds Arbitrum One canonical USDC vault)
./rust/target/release/mastercoin-issuer reserve-report \
  --backing-model evm_usdc_backed --network-tag signet --property 8 \
  --token-label "mUSD (Arb USDC-backed)" --l1-freeze-enabled true \
  --evm-chain-id 42161 --evm-vault 0x1111111111111111111111111111111111111111 \
  --evm-vault-kind multisig --out reserve_report.json

# 2. Dual-sign MC_ISSUER_POR_V1 attestation binding sha256(reserve_report.json)
./rust/target/release/mastercoin-issuer por-sign \
  --network-tag signet --property 8 --epoch 1 \
  --l1-circulating 10000000000000 --offchain-reserves 10500000000000 \
  --issuer-wif-file issuer.wif --auditor-wif-file auditor.wif \
  --report-file reserve_report.json \
  --timestamp "$(date +%s)" --expiry "$(($(date +%s) + 2592000))" \
  > por_epoch1.json

# 3. Verify offline (fails closed if even 1 byte of reserve_report.json changes)
./rust/target/release/mastercoin-issuer por-verify \
  --issuer-pubkey "<issuer_xonly_64hex>" --auditor-pubkey "<auditor_xonly_64hex>" \
  --network-tag signet --attestation-file por_epoch1.json \
  --report-file reserve_report.json

# 4. Anchor the 72-byte MCPR1 digest on Bitcoin L1
./rust/target/release/mastercoin-issuer anchor-por \
  --issuer-pubkey "<issuer_xonly_64hex>" --auditor-pubkey "<auditor_xonly_64hex>" \
  --network-tag signet --attestation-file por_epoch1.json \
  --report-file reserve_report.json \
  --utxo "<change_txid>:<vout>:<sats>:p2wpkh:@issuer.wif" \
  --change "<your_tb1q_address>" --rate 2
```

Operators hosting `contrib/signet-verifier/verifier.py` can enable live EVM `eth_call` `balanceOf()` cross-checks against `omni_getproperty(prop).totaltokens` by setting `SIGNET_EVM_RPC_42161` / `SIGNET_EVM_RPC_8453` / `SIGNET_EVM_RPC_10` / `SIGNET_EVM_RPC_1` (or `SIGNET_EVM_PUBLIC_RPC=1`), and pin published disclosures in `por-disclosures.json` (`SIGNET_POR_DISCLOSURES_JSON`). For Optimism, EUR (`EURC`), Gold (`PAXG` / `XAUt`), Circle xReserve (`circle_xreserve`), BTC exchange liquidity rails, and `smsc1` private transfers, see [PEGGED-CURRENCIES-GUIDE.md](PEGGED-CURRENCIES-GUIDE.md).

### Option A (Regtest / Feature-Branch Activation): Bankless `120%` `mBTC`-Backed Phase B `mUSD`

Run the full 6-binary bankless `mBTC` + `mUSD` stack locally in one command via [`regtest_peg_e2e.py`](../../contrib/mastercoin/tools/regtest_peg_e2e.py), or step-by-step:
1. Issue or bridge `mBTC` (`issue-pegged --peg-mode phase-a --ratio-num 1 --ratio-den 1`) and verify vault solvency with `mastercoin-bitvm-watcher verify-mbtc`.
2. Deploy Phase B `mUSD` (`issue-pegged --peg-mode phase-b --bond-property <mbtc_id> --coverage-bps 12000 --epoch-blocks 6 --withdraw-delay 144 --oracle-threshold 3 --oracle <o1> ... --oracle <o5>`).
3. Run `mastercoin-peg-oracle attest-once` across your `3-of-5` oracle operators (`StrictAtRest` quantum hygiene enforced), lock `mBTC` via `mastercoin-issuer deposit-bond`, mint `mUSD` via `issue-against-bond`, and redeem permissionlessly via `redeem-request`.

---

## 5. Related Specifications

- [PEGGED-CURRENCIES-GUIDE.md](PEGGED-CURRENCIES-GUIDE.md) — Everyday multi-currency launch kit (USD / EUR / Gold / Circle xReserve), BTC exchange rails & private `smsc1` transfers
- [PEG-DESIGN.md](PEG-DESIGN.md) — Normative Phase A / Phase B bonded peg specification (`Types 54-pegged, 57–62`)
- [BITVM-BRIDGE.md](BITVM-BRIDGE.md) & [BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md) — `mBTC` vault custody & `MBTC-PROFILE-V2` solvency receipts
- [ISSUER-QUICKSTART.md](ISSUER-QUICKSTART.md) — Managed token issuance quick-start on Signet and Regtest
- [SIGNET-PQ-TRY-IT.md](SIGNET-PQ-TRY-IT.md) — 2-minute everyday post-quantum `smsc1` / `tmsc1` Signet guide
