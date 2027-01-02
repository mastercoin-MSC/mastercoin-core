# Unified 2-Minute Milestone Verification Pack (#30, #65, #751)

One self-contained, zero-dependency (Python 3.9+ stdlib) verification pack so anyone — without trusting screenshots or announcements — can independently verify all three Mastercoin milestones in a single command:

1. **#30 — BTC ↔ XMR Atomic Swap** (Public Bitcoin Signet ↔ Monero Stagenet proof + local zero-dep Rust swap E2E suite)
2. **#65 — Mainnet & Signet BTC-only QSB Spend** (Confirmed Bitcoin Mainnet `bits80` spend in block `981,797` + Public Bitcoin Signet `rehearsal56` spend in block `336,864`, plus Gate 2 security-math derivation)
3. **#751 — Shielded Quantum-Safe Mastercoin Transfer** (Wraps [SIGNET-PQ-TRY-IT.md](SIGNET-PQ-TRY-IT.md) / `contrib/mastercoin/tools/signet_pq_try_it.py` against `https://signet.mastercoin.org/` and `https://signet.mastercoin.org/faucet`)

---

## Quick Start (One Command)

```sh
# Live verification of all three milestones (#30, #65, #751) via read-only HTTPS:
python3 contrib/mastercoin/tools/verify_milestones.py --live

# Verify a single milestone:
python3 contrib/mastercoin/tools/verify_milestones.py --only 30 --live
python3 contrib/mastercoin/tools/verify_milestones.py --only 65 --live
python3 contrib/mastercoin/tools/verify_milestones.py --only 751 --live

# Offline-only verification (no network requests; verifies repo crates, proofs & Gate 2 math):
python3 contrib/mastercoin/tools/verify_milestones.py --offline

# Machine-readable JSON output:
python3 contrib/mastercoin/tools/verify_milestones.py --live --json

# Also run local Rust tests (#30 mastercoin-swap E2E + #751 Plonky3 STARK / tmsc1 rehearsal):
python3 contrib/mastercoin/tools/verify_milestones.py --live --with-cargo
```

> **Safety invariant:** `verify_milestones.py` is strictly read-only. It refuses non-HTTPS URLs, caps HTTP responses at 2 MiB, rejects non-standard JSON (`NaN`/`Infinity`), never claims faucet funds, never broadcasts transactions, and never handles private keys or seeds.

---

## macOS Prerequisites (System Python vs Homebrew Python)

macOS system Python (`/usr/bin/python3`, Python 3.9) links against **LibreSSL 2.8.3**, whose TLS stack predates modern TLS 1.3 and fails with `TLSv1_ALERT_PROTOCOL_VERSION` against `https://signet.mastercoin.org/faucet` and `https://signet.mastercoin.org/`. Homebrew Python (OpenSSL) works fine.

`verify_milestones.py` handles this automatically: when `urllib` fails with an SSL/TLS error — or when `ssl.OPENSSL_VERSION` is LibreSSL < 3.x — it retries via system `/usr/bin/curl` (Apple SecureTransport, modern TLS), so `--live` works out-of-the-box with no extra setup. If both paths fail it prints an actionable hint. As an alternative you can install Homebrew Python (`brew install python`) and rerun with that `python3`.

---

## Honest Framing (Read First)

| Architecture Layer | Role | Security / Cost Profile | Live Status |
| --- | --- | --- | --- |
| **Native Mastercoin-Layer PQ** (`MCQR` hash-only L1 recovery + Plonky3 STARK shielded pool `smscp1...` / Hybrid-PQ `tmsc1...`) | **Everyday workhorse** — private, post-quantum transfers inside the Mastercoin layer | Seconds on CPU (sub-second in `--release`), **zero GPU grinding**, ordinary Bitcoin fee | **Live on Public Bitcoin Signet** ([signet.mastercoin.org](https://signet.mastercoin.org/), [signet.mastercoin.org/faucet](https://signet.mastercoin.org/faucet)); **OFF on Mainnet** (`NEVER_ACTIVATED_BLOCK`, gated on #306) |
| **QSB / PQSB-SegWit / PQB (#65)** (`3...` / `2...` P2SH-P2WSH) | **Bitcoin L1 UTXO vault complement** — protects raw L1 UTXOs behind a hash-based Bitcoin Script | Hash-grinding applies **only** at the L1 vault boundary. Mainnet #65 used **`bits80`**: **~80 bits classical in-flight** during the mempool window (~40-bit Grover query bound) and **~150 bits** (`153.29` bits) **at rest**. Config A QSB remains the higher-assurance treasury line. | **Confirmed on Bitcoin Mainnet** (block `981,797`) and **Public Bitcoin Signet** (block `336,864`) |
| **Trustless BTC ↔ XMR Atomic Swaps (#30)** (`mastercoin-swap`) | **Zero-custodian cross-chain settlement** via BIP-340 Schnorr adaptors + 128-round `secp256k1 ↔ ed25519` DLEQ + BIP-68 CSV refund | Zero external `crates.io` dependencies; standard Taproot key-path claim + script-path timeout refund | **Verified & CLOSED** on Public Bitcoin Signet ↔ Monero Stagenet and Regtest ↔ Stagenet (PR #232) |

---

## What Each Milestone Verifies

### Milestone #30 — BTC ↔ XMR Atomic Swap

- **Live Signet Proof (`--live`):** Queries `https://mempool.space/signet/api` to verify:
  - **Signet P2TR Lock Tx:** [`4f804166bffa4b7b5471fb5ce5733f43a91fd9579dfaecaaee3eba181302813e`](https://mempool.space/signet/tx/4f804166bffa4b7b5471fb5ce5733f43a91fd9579dfaecaaee3eba181302813e) — confirmed in Signet block `335,944`, funding `20,000` sats to Taproot address `tb1p3uygclnky8qzu8rwvghts5525fg3y8areer5sc6h90l2e3zhjcnqpd86cu` (`vout 0`).
  - **Signet Taproot Schnorr Claim Tx:** [`386bda9658123b6d64f6ebf3f993dbb0efb2eeeaf7fabf7a82126e74b7aabcac`](https://mempool.space/signet/tx/386bda9658123b6d64f6ebf3f993dbb0efb2eeeaf7fabf7a82126e74b7aabcac) — confirmed in Signet block `335,945`, spending `vout 0` with a single 64-byte BIP-340 Schnorr witness signature (revealing the adaptor secret used to sweep the Monero Stagenet lock).
  - **Recorded Monero Stagenet Proof Links (PR #232 / [CLEARINGHOUSE-AND-PRIVATE-LINK.md](CLEARINGHOUSE-AND-PRIVATE-LINK.md)):**
    - Stagenet lock: [`0e24d5e8ed2cb7e5f3954cd0be999431570504369de47dc3ea6b223c40e220d0`](https://stagenet.xmrchain.net/tx/0e24d5e8ed2cb7e5f3954cd0be999431570504369de47dc3ea6b223c40e220d0)
    - Stagenet witness-extracted sweep: [`f874488cfd728b4469e31943b8fa0b4c6843144e84d8f7df968c1e54375eb8e0`](https://stagenet.xmrchain.net/tx/f874488cfd728b4469e31943b8fa0b4c6843144e84d8f7df968c1e54375eb8e0)
- **Local Rust Swap Test Commands:**
  ```sh
  cargo test --manifest-path rust/Cargo.toml -p mastercoin-swap --test live_btc_xmr_swap_e2e
  cargo test --manifest-path rust/Cargo.toml -p mastercoin-swap --test stage_e_live_and_recovery
  ```
  (Pass `--with-cargo` to `verify_milestones.py` to execute `live_btc_xmr_swap_e2e` automatically.)

### Milestone #65 — Mainnet & Signet BTC-only QSB Spend (`mastercoin-pqsb spend-btc`)

- **Bitcoin Mainnet Confirmed Spend (`bits80`, live via `https://mempool.space/api`):**
  - **Txid:** [`4164f23ff822136509cba0c4b0dd5d541c2c3d2040d6a549eb1d19ccff3db27a`](https://mempool.space/tx/4164f23ff822136509cba0c4b0dd5d541c2c3d2040d6a549eb1d19ccff3db27a)
  - **Block:** `981,797` (`00000000000000000001fedb5793bd05cda55c1e2f0e6323c084bf9c9d757335`)
  - **Input:** `101,600` sats from one-time P2SH-P2WSH lock `3BsBWERe7x1LoiW7kDrBe13E3zPkYQv7tJ` (funding tx `e61aac926e14a14372b41d0ce947a9106bb376540128d77f44c3a1670f904739`, `vout 1`)
  - **Output:** Single P2PKH output of `91,600` sats to `1K74q3yPqAa7uanr9NLPGBCFQXXvuCt45K`
  - **Fee / Weight / Script:** `10,000` sats fee, `4,708` WU (`1,177` vB), `45` witness items (`44` stack items + `2,526`-byte / `201`-op P2WSH witness script), `35`-byte P2SH `scriptSig`, **`0` `OP_RETURN` outputs** (pure BTC-only)
  - **Grind Hit Parameters:** `locktime = 1798324762`, `sequence = 3551041063`, `mu = 1`
  - **Honest `bits80` Caveat:** ~80 bits classical in-flight resistance during the mempool window (~40-bit Grover query bound), ~150 bits (`153.29` bits) at rest. Not Config A treasury strength.
- **Public Bitcoin Signet Confirmed Rehearsal (`rehearsal56`, live via `https://mempool.space/signet/api`):**
  - **Txid:** [`bd21b7c1cb17739dc79219deefd34b71049f0cb3f6c7cfdf3fb247f6fee4d855`](https://mempool.space/signet/tx/bd21b7c1cb17739dc79219deefd34b71049f0cb3f6c7cfdf3fb247f6fee4d855)
  - **Block:** `336,864` (`0000000ffb323ff258a891212582e812778b4e5fe1dc1a3650eec5bcdb5dbc9d`)
  - **Input / Outputs / Fee / Weight:** `10,000` sats from `2NG7m6bH7EnDWxANes3Zhf15jFnmGRzmWWv` → `8,000` sats across 2 P2PKH outputs (`7,454` + `546`), `2,000` sat fee, `4,847` WU (`1,212` vB), `45` witness items (`2,526`-byte script), **`0` `OP_RETURN` outputs**.
- **Offline Gate 2 Math Check:** Automatically executes `contrib/mastercoin/tools/pqsb_gate2_math.py` (`GATE 2 DERIVATION OK`), independently reproducing the `153.29`-bit at-rest and `bits80`/`bits88`/`bits95`/`bits96` owner-trial derivations.

### Milestone #751 — Shielded Quantum-Safe Mastercoin Transfer (Signet Rehearsal)

- **Wraps `contrib/mastercoin/tools/signet_pq_try_it.py` (PR #867):**
  - **Live checks (`--live`):** Read-only reachability check on **https://signet.mastercoin.org/faucet** (never auto-claims) + live consensus verification against **https://signet.mastercoin.org/** (`https://signet-api.mastercoin.org/summary` and `/tx/<txid>`) confirming the `#767` Signet `Shield -> Private Transfer -> Unshield` loop and cross-checking Signet tip height against `mempool.space/signet`.
  - **Custom Signet Txid Check:** Pass `--verify-txid <64_HEX_TXID>` to query your own broadcast Signet reveal tx on `signet-api.mastercoin.org`.
  - **Local Rust Rehearsal (`--with-cargo`):** Runs `signet_pq_try_it.py`'s local `tmsc1...` Hybrid-PQ address check, offline Plonky3 STARK `Shield -> Transfer -> Unshield` loop (`smscp1...`), and in-process `mastercoin-consensus-ffi::Pool` acceptance test.
  - **Mainnet Gate:** Mainnet shielded activation remains parked at `NEVER_ACTIVATED_BLOCK` pending #306 (audit, canonical spent-registry repair, and guaranteed unilateral exit bar).

---

## Running the Unit Tests

```sh
python3 -m unittest contrib/mastercoin/tools/test_verify_milestones.py -v
```

*(Also auto-discovered by CI under `contrib/mastercoin/tools/tests/`.)*

---

## Related Documentation

- [SIGNET-PQ-TRY-IT.md](SIGNET-PQ-TRY-IT.md) — Detailed 2-minute Signet everyday PQ shielded walkthrough (#751)
- [PQSB-SIGNET-REHEARSAL-65.md](PQSB-SIGNET-REHEARSAL-65.md) — #65 PQSB-SegWit rehearsal report, vectors, and safety checklist
- [CLEARINGHOUSE-AND-PRIVATE-LINK.md](CLEARINGHOUSE-AND-PRIVATE-LINK.md) — #30 BTC ↔ XMR swap proofs and multi-rail clearinghouse guide
- [HASH-ONLY-CRYPTO-RESILIENCE.md](HASH-ONLY-CRYPTO-RESILIENCE.md) — Native `MCQR` hash-only L1 recovery architecture
- [ADDRESS-FORMATS.md](ADDRESS-FORMATS.md) — Complete Mastercoin address prefix guide (`1...`/`3...`, `qs1...`, `smscp1...`, `tmsc1...`)
