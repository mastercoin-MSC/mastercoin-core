# Public Signet `mUSD` Stablecoin Demo & Verifier Guide

> **TL;DR** — Run a 2-minute rehearsal of **both** Mastercoin USD stablecoin paths on Bitcoin Signet (`tb1q...` + `smsc1...`): **(1) Bankless `mBTC`-backed Phase B `mUSD`** ([PEG-DESIGN.md](PEG-DESIGN.md), `120%` locked `mBTC` bond, `3-of-5` `mastercoin-peg-oracle` heartbeats, `MBTC-PROFILE-V2` vault-solvency tripwire, and freeze-proof `Type 59` redemptions) and **(2) Auditor-Attested `MCPR1` USD** (`Type 54/55/56` + dual-signed 72-byte `MCPR1` Proof-of-Reserve L1 anchor) — plus a real **Plonky3 STARK `smsc1` `Shield -> Private Transfer -> Unshield` loop** of `mUSD`. Mainnet `PEGGED_FEATURE_BLOCK` and `#751` shielded activation remain parked at `NEVER_ACTIVATED_BLOCK`.

Refs: [#38](https://github.com/mastercoin-MSC/mastercoin-core/issues/38), [#59](https://github.com/mastercoin-MSC/mastercoin-core/issues/59), [#70](https://github.com/mastercoin-MSC/mastercoin-core/issues/70), [#751](https://github.com/mastercoin-MSC/mastercoin-core/issues/751).

---

## 1. Two Ways to Run USD on Mastercoin

| Dimension | Path A — Bankless `mBTC`-Backed `mUSD` ([PEG-DESIGN.md](PEG-DESIGN.md)) | Path B — Auditor-Attested `MCPR1` USD ([ISSUER-QUICKSTART.md](ISSUER-QUICKSTART.md)) |
|---|---|---|
| **Backing collateral** | `>= 120%` (`12,000 bps`) on-chain `mBTC` locked in protocol `BOND_RESERVE` | Off-chain cash & short-term US Treasury bills held by a licensed custodian |
| **Mint / redemption rule** | Protocol-enforced `Type 58` (`IssueAgainstBond`) & freeze-proof `Type 59` (`min($1 par, pro-rata)`) | Issuer `Type 55` (`Grant`) / `Type 56` (`Revoke`) gated by dual-signed `MCPR1` Proof-of-Reserve |
| **Solvency proof** | `3-of-5` `mastercoin-peg-oracle` `Type 61` heartbeats + watcher-signed `MBTC-PROFILE-V2` vault `backed_supply` | 72-byte `MCPR1` (`Type 200` `AnyData`) anchor binding `tagged_hash("MC_ISSUER_POR_V1", ...)` signed by Issuer + Auditor |
| **Private `smsc1` transfers** | Supported (`mastercoin-private-sender --asset <musd_id>`) | Supported (`mastercoin-private-sender --asset <musd_id>`) |
| **Gasless sends** | Supported via `mastercoin-sponsor` | Supported via `mastercoin-sponsor` |
| **Network status** | Regtest E2E ([`regtest_peg_e2e.py`](../../contrib/mastercoin/tools/regtest_peg_e2e.py)) & Signet payload verifier live; mainnet `PEGGED_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK` | Active on Public Bitcoin Signet (`signet.mastercoin.org`) & Bitcoin mainnet (`Type 54/55/56/200` live today) |

---

## 2. Run the 2-Minute Local Signet `mUSD` Rehearsal (Zero Faucet Coins Needed)

Build the release Rust binaries once, then run [`signet_musd_demo.py`](../../contrib/mastercoin/tools/signet_musd_demo.py):

```sh
CARGO_PROFILE_RELEASE_LTO=off cargo build --release --locked --manifest-path rust/Cargo.toml \
  --bin mastercoin-peg-oracle --bin mastercoin-bitvm-watcher \
  --bin mastercoin-issuer --bin mastercoin-tx --bin mastercoin-private-sender

python3 contrib/mastercoin/tools/signet_musd_demo.py
```

What this verifies in ~3 seconds (stdlib Python 3.9+, zero external packages, never broadcasts):

1. **`phase_b_mbtc_musd_peg`:** Signs & verifies a BitVM2 `MBTC-PROFILE-V2` vault receipt (`SAFE_FOR_MSCP1`), aggregates 5-venue BTC/USD spot quotes via `mastercoin-peg-oracle`, builds Signet (`tb1q...`) `Type 54-pegged` (`mBTC` Phase A + `mUSD` Phase B `3-of-5` oracles), `Type 57` bond deposit, `Type 61` `StrictAtRest` oracle heartbeat, `Type 58` `mUSD` issuance, and `Type 59` redemption transactions, and decodes every transaction through [`contrib/signet-verifier/verifier.py`](../../contrib/signet-verifier/verifier.py).
2. **`mcpr1_por_usd_issuance`:** Builds a Signet `Type 54` Managed `"mUSD"` property (`<= 83` B `OP_RETURN`), dual-signs an Issuer + independent Auditor `MC_ISSUER_POR_V1` reserve attestation (`$100,500.00` reserves >= `$100,000.00` liabilities, `10,050 bps`), builds & verifies the 72-byte `MCPR1` `Type 200` L1 anchor (`83` B `scriptPubKey`), mints `100,000.00000000 mUSD`, sends `250.00000000 mUSD`, and cross-checks `MCPR1` decoding in `verifier.py`.
3. **`stark_smsc1_private_musd_loop`:** Generates two fresh Signet `smsc1...` wallets (Alice & Bob) and proves real Plonky3 STARK `Shield 250 mUSD -> Private Transfer 125 mUSD -> Import Note -> Unshield 125 mUSD` (`--asset 5`), decoding all three Taproot `MCPT` reveal transactions through `verifier.py`.

Add `--online` to also cross-check live `https://signet-api.mastercoin.org/summary` and `https://mempool.space/signet/api`:

```sh
python3 contrib/mastercoin/tools/signet_musd_demo.py --online
```

---

## 3. Broadcast a Live `mUSD` + `MCPR1` Lifecycle on Public Bitcoin Signet

Once you have a single funded Signet P2WPKH UTXO (`>= 12,000` sats, e.g. a `50,000`-sat drip from `https://signet.mastercoin.org/faucet`), you can chain and broadcast the 4-transaction Signet `mUSD` + `MCPR1` Proof-of-Reserve sequence directly to public Bitcoin Signet (passing the WIF via `--wif-file` or `SIGNET_SENDER_WIF` so secrets stay off `argv`; the sender `tb1q...` address is derived automatically from the WIF):

```sh
python3 contrib/mastercoin/tools/signet_musd_demo.py \
  --broadcast-signet \
  --utxo "<txid>:<vout>:<sats>:p2wpkh" \
  --wif-file /path/to/signet_sender.wif \
  --recipient "<tb1q_recipient_address>" \
  --write-featured-json /tmp/featured-musd.json
```

Safety guardrails:
- **Signet-only fail-closed:** Any mainnet address (`1...`, `3...`, `bc1...`, `msc1...`), `ExodusAddress`, shielded `smsc1...` on L1 outputs, or mainnet `0x80` WIF (`5...`, `K...`, `L...`) is rejected before any transaction is built or transmitted, and WIF strings are scrubbed from any error output.
- **Public Verifier integration:** Copying `featured-musd.json` into `SIGNET_VERIFIER_STATE_DIR/featured-musd.json` (or setting `SIGNET_FEATURED_MUSD_JSON`) surfaces the confirmed `mUSD` transactions automatically under `featured.musd` on `https://signet-api.mastercoin.org/summary` and `https://signet.mastercoin.org/`.

---

## 4. Related Specifications

- [PEG-DESIGN.md](PEG-DESIGN.md) — Normative Phase A / Phase B bonded peg specification (`Types 54-pegged, 57–62`)
- [BITVM-BRIDGE.md](BITVM-BRIDGE.md) & [BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md) — `mBTC` vault custody & `MBTC-PROFILE-V2` solvency receipts
- [ISSUER-QUICKSTART.md](ISSUER-QUICKSTART.md) — Managed token issuance quick-start on Signet and Regtest
- [SIGNET-PQ-TRY-IT.md](SIGNET-PQ-TRY-IT.md) — 2-minute everyday post-quantum `smsc1` / `tmsc1` Signet guide
