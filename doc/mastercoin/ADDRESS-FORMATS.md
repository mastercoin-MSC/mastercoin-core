# Mastercoin Address Formats & When to Use Each One

Mastercoin Core is **one protocol layer anchored to Bitcoin L1** with trustless atomic-swap and STARK bridges outward to other chains. It spans **Bitcoin L1**, **Quantum-Safe Bitcoin vaults (QSB / PQSB)**, and **two distinct private/shielded transfer layers**. This guide maps every address prefix in the codebase so users, operators, and agents never send the wrong address type for the wrong milestone or tool.

> **Recommended Defaults (TL;DR):**
> - **Everyday shielded / private Mastercoin → `mscp1...`** *(Signet: `smscp1...`)* — **default recommendation**. Short 65-char Bech32m address (`mscp` = **M**aster**c**oin **P**rivate, `1` = standard Bech32m separator like Bitcoin's `bc1...`), zero central server, post-quantum Plonky3 STARKs, L1 consensus-enforced guaranteed exit (`#857`), and seed-only recovery.
> - **Public L1 MSC / Omni tokens → `1...` or `3...`** (classical P2PKH/P2SH; Omni Class C ignores SegWit/Taproot recipients).
> - **Standard BTC & atomic swaps (`BTC ↔ MSC`, `BTC ↔ Arb USDT`) → `bc1q...` / `bc1p...`** (SegWit / Taproot).
> - **Quantum-safe L1 BTC cold storage → `3...` PQSB-SegWit vault** (`#65`, `mastercoin-pqsb`).
> - **Transitional L2 native-BTC pool *(non-default)* → `msc1...`** *(~2,050 chars, requires a pool server; only use if you specifically need native `BTC_ASSET_ID = 0` on L2 with `#865` segregated vaults + `mastercoin-preflight` until wrapped BTC lives natively in `mscp1...`)*.

---

## Quick Reference Matrix

| Layer / Rail | Mainnet | Signet | Testnet | Regtest | Typical Length | Central Pool Needed? | Milestone / Tooling |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **On-Chain Plonky3 Private Transfer *(Recommended Default)*** | **`mscp1...`** *(parked behind activation gate)* | **`smscp1...`** | `tmscp1...` | `rmscp1...` | **64–65 chars** | **No** (Taproot commit/reveal verified by `omnicored` consensus via #767) | **Issue #751** · `mastercoin-private-sender` (`rust/crates/mastercoin-stark/src/address.rs`) |
| **Public L1 Bitcoin & Omni/MSC** *(Class C `OP_RETURN`)* | `1...`, `3...` *(prefer classical for Omni recipients)*; `bc1...` for BTC | `m...`, `n...`, `2...`; `tb1...` for sBTC | `m...`, `n...`, `2...`; `tb1...` | `m...`, `n...`, `2...`; `bcrt1...` | 26–62 chars | No (on-chain L1) | `omnicored` / `Mastercoin-Qt` / `mastercoin-tx` |
| **L1 Quantum-Safe Vault (PQSB-SegWit)** | `3...` *(P2SH-P2WSH lock)* | `2...` *(P2SH-P2WSH lock)* | `2...` | `2...` | 34–35 chars | No (on-chain L1, standard relay) | **Issue #65** · `mastercoin-pqsb` (`bits80` / `bits96`) |
| **L1 Config A QSB (bare-script, gated)** | `qs1...` | `qst1...` | `qst1...` | `qsrt1...` | ~42–62 chars | No (gated behind `QSB_BLOCK`) | `omnicored` QSB RPCs (`NEVER_ACTIVATED_BLOCK` on mainnet) |
| **Pool-Based Hybrid-PQ Shielded Wallet *(Legacy / Non-Default L2)*** | `msc1...` *(parked behind #306)* | `tmsc1...` *(shared with Testnet — no `smsc1...`)* | `tmsc1...` | `rmsc1...` | **~2,050 chars** | **Yes** (`mastercoin-shielded-pool`, e.g., over Tor `.onion`) | `mastercoin-shielded-wallet` · `mastercoin-desktop` · Flutter mobile (`rust/crates/mastercoin-shielded/src/subaddress.rs`) |

---

## Which Address Do I Give Someone?

1. **Private / shielded Mastercoin transfers (Recommended Default)?**
   Give your **65-char `mscp1...` address** (Signet: `smscp1...`, generated via `mastercoin-private-sender pq-shielded-receive`).
   - Verified natively by any synced `omnicored` node running `main` (#767) via standard Taproot `commit_tx` + `reveal_tx` — no central pool needed, with unconditional L1 `Unshield` exit guarantees (#857).
   - Because transfers are private on-chain, the sender passes the recipient the `--out` note packet file (or encrypted memo) so the receiver can import it via `pq-shielded-import-note`.
2. **Sending or receiving ordinary public L1 MSC / Omni tokens?**
   Give a **classical Bitcoin address** (`1...` or `3...` on Mainnet; `m...`, `n...`, or `2...` on Signet). On L1, Omni Class C tokens ride on top of standard Bitcoin transactions — your Bitcoin address *is* your public Mastercoin address.
   - *Class C pitfall:* Mainnet Omni `v0.12.0.1` ignores SegWit/Taproot (`bc1q...` / `bc1p...`) reference outputs, picks the **highest-`vout`** spendable output as recipient, and explicitly skips `ExodusAddress` (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` / `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`).
3. **Running the #65 Quantum-Safe Bitcoin / Mastercoin L1 vault ceremony (`mastercoin-pqsb`)?**
   Use **Bitcoin P2SH (`3...` Mainnet / `2...` Signet)** — **never** `msc1...`, `tmsc1...`, `mscp1...`, or `smscp1...`.
   - **How standard BTC becomes quantum-safe:** Bitcoin coins are only as safe as the script locking them. Locking ordinary BTC (and optional ceremonial Property 1 MSC) into a PQSB-SegWit `3...` vault locks it behind a 2,526-byte hash-based Bitcoin Script (~150-bit quantum security at rest, `bits80` / `bits96` hash-grind protection in flight) with **no Bitcoin soft fork required**.
   - **One-time-use rule:** Every PQSB lock retires on its first spend attempt (burn before grind). Wait for **≥ 1 confirmation** on funding before grinding, and never reuse a spent lock address.
4. **Using the Legacy / Transitional Pool-Based L2 Shielded Wallet (`mastercoin-desktop` / native L2 BTC)?**
   Give your **~2,050-char `tmsc1...` address** (Signet/Testnet) or **`msc1...`** (Mainnet, once activated).
   - Both sender and receiver must connect to the **same reachable `mastercoin-shielded-pool` instance** (e.g., over Tor `.onion`); a default `127.0.0.1:18700` pool only works locally on one machine.
   - Because `tmsc1...` encodes a full `ML-KEM-768 + secp256k1` stealth subaddress (~2,050 chars), QR sharing uses V27–V40 or animated multi-frame QR (`MSCQR:<i/N>:<chunk>`).
   - For native BTC (`BTC_ASSET_ID = 0`), verify the segregated vault script and save your pre-signed `ExitPackage` with `mastercoin-preflight` (`#865`, `#891`) before funding.

---

## Interoperability & Wrapped BTC (`mBTC`) in `mscp1...`

- **Can `mscp1...` send directly to `msc1...` (or vice versa)?** **No** — they are separate cryptographic pools with separate note trees. Moving the same Mastercoin L1 token between them takes two steps through public L1 (`Unshield` / peg-out to `1...`/`3...`, then peg-in / `Shield` into the other pool).
- **How wrapped BTC (`mBTC`) works in `mscp1...`:** The L1 Plonky3 STARK verifier (`src/omnicore/privatetransfer.cpp`) already accepts **any valid fungible Mastercoin L1 property ID** (`asset: u32`). A non-freezable divisible wrapped-BTC property (`mBTC`) therefore works natively inside `mscp1...` with zero STARK changes:
  - **Short-term (Signet/testnet):** BIP-67 `m-of-n` federation vault (`#829`) + continuous Proof-of-Reserve (`MCPR1`), explicitly disclosed as `m-of-n` custodial backing.
  - **Long-term (trust-minimized 1-of-N):** BitVM2/BitVM3 vault backing monitored by Mastercoin's watcher/challenger service ([BITVM-BRIDGE.md](BITVM-BRIDGE.md), [BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md)).

---

## Why Are There Two Shielded Address Formats (`mscp1...` vs `msc1...`)?

| Dimension | `mscp1...` / `smscp1...` *(Recommended Default)* | `msc1...` / `tmsc1...` *(Transitional L2 Pool)* |
| --- | --- | --- |
| **Prefix meaning** | `mscp` = Mastercoin Private; `1` = Bech32m separator | `msc` = Mastercoin Shielded; `1` = Bech32m separator |
| **Architecture** | **Pool-less consensus-verified** on-chain Plonky3 STARK private transfers (#767, #857) | Off-chain federation/pool (`mastercoin-shielded-pool`) with L1 `"MSC1"` epoch anchors |
| **Address payload** | `version (0x00) \|\| pk_hash (32 bytes)` (33 bytes → **64–65 Bech32m chars**) | Hybrid `ML-KEM-768` public key + `secp256k1` spend/view keys (~1,254–1,255 bytes → ~2,050 Bech32m chars) |
| **Network separation** | Strict per-network HRPs: `mscp1` (mainnet), `smscp1` (signet), `tmscp1` (testnet), `rmscp1` (regtest) | `msc1` (mainnet), `tmsc1` (shared Signet + Testnet), `rmsc1` (regtest) |
| **Current status** | Signet consensus verification & guaranteed exit merged on `main` (#767, #857); mainnet parked behind activation gate & #306 | Signet/prototype-only; segregated vault force-exit merged (#865); mainnet parked behind #306 audit |

See also:
- [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md) — `mastercoin-shielded` pool & `msc1...` architecture
- [design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md) — consensus-enforced private transfer architecture
- [BITVM-BRIDGE.md](BITVM-BRIDGE.md) & [BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md) — wrapped-BTC (`mBTC`) BitVM2/3 backing & watcher design
- [PQSB-SIGNET-REHEARSAL-65.md](PQSB-SIGNET-REHEARSAL-65.md) — #65 PQSB-SegWit vault & mainnet guardrails
- [QSB-ADOPTION.md](QSB-ADOPTION.md) — Config A QSB (`qs1...` / `qsb1...`) design
