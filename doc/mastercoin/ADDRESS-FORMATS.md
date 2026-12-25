# Mastercoin Address Formats & When to Use Each One

Mastercoin Core is **one protocol layer anchored to Bitcoin L1** with trustless atomic-swap and STARK bridges outward to other chains. It spans **Bitcoin L1**, **Quantum-Safe Bitcoin vaults (QSB / PQSB)**, and **two distinct private/shielded transfer layers**. This guide maps every address prefix in the codebase so users, operators, and agents never send the wrong address type for the wrong milestone or tool.

> **Architecture summary:** **Bitcoin L1 (`1...`/`3...`)** is the sovereign settlement anchor; **PQSB (`3...`/`2...`, #65)** is the L1 quantum-safe vault door (grinding applies only at this L1 boundary); and **pool-less Plonky3 (`mscp1...`/`smscp1...`, #751)** is the target everyday private, zero-grind, quantum-safe transfer address. The older ~2,050-char **`msc1...`/`tmsc1...`** format is the signet/prototype pool-based wallet.

---

## Quick Reference Matrix

| Layer / Rail | Mainnet | Signet | Testnet | Regtest | Typical Length | Central Pool Needed? | Milestone / Tooling |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Public L1 Bitcoin & Omni/MSC** *(Class C `OP_RETURN`)* | `1...`, `3...` *(prefer classical for Omni recipients)*; `bc1...` for BTC | `m...`, `n...`, `2...`; `tb1...` for sBTC | `m...`, `n...`, `2...`; `tb1...` | `m...`, `n...`, `2...`; `bcrt1...` | 26–62 chars | No (on-chain L1) | `omnicored` / `Mastercoin-Qt` / `mastercoin-tx` |
| **L1 Quantum-Safe Vault (PQSB-SegWit)** | `3...` *(P2SH-P2WSH lock)* | `2...` *(P2SH-P2WSH lock)* | `2...` | `2...` | 34–35 chars | No (on-chain L1, standard relay) | **Issue #65** · `mastercoin-pqsb` (`bits80` / `bits96`) |
| **L1 Config A QSB (bare-script, gated)** | `qs1...` | `qst1...` | `qst1...` | `qsrt1...` | ~42–62 chars | No (gated behind `QSB_BLOCK`) | `omnicored` QSB RPCs (`NEVER_ACTIVATED_BLOCK` on mainnet) |
| **On-Chain Plonky3 Private Transfer** *(pool-less STARK)* | `mscp1...` *(parked behind activation gate)* | `smscp1...` | `tmscp1...` | `rmscp1...` | **64–65 chars** | **No** (Taproot commit/reveal verified by `omnicored` consensus via #767) | **Issue #751** · `mastercoin-private-sender` (`rust/crates/mastercoin-stark/src/address.rs`) |
| **Pool-Based Hybrid-PQ Shielded Wallet** *(ML-KEM-768 + secp256k1)* | `msc1...` *(parked behind #306)* | `tmsc1...` *(shared with Testnet — no `smsc1...`)* | `tmsc1...` | `rmsc1...` | **~2,050 chars** | **Yes** (`mastercoin-shielded-pool`, e.g., over Tor `.onion`) | `mastercoin-shielded-wallet` · `mastercoin-desktop` · Flutter mobile (`rust/crates/mastercoin-shielded/src/subaddress.rs`) |

---

## Which Address Do I Give Someone?

1. **Sending or receiving ordinary public L1 MSC / Omni tokens?**
   Give a **classical Bitcoin address** (`1...` or `3...` on Mainnet; `m...`, `n...`, or `2...` on Signet). On L1, Omni Class C tokens ride on top of standard Bitcoin transactions — your Bitcoin address *is* your public Mastercoin address.
   - *Class C pitfall:* Mainnet Omni `v0.12.0.1` ignores SegWit/Taproot (`bc1q...` / `bc1p...`) reference outputs, picks the **highest-`vout`** spendable output as recipient, and explicitly skips `ExodusAddress` (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` / `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`).
2. **Running the #65 Quantum-Safe Bitcoin / Mastercoin L1 vault ceremony (`mastercoin-pqsb`)?**
   Use **Bitcoin P2SH (`3...` Mainnet / `2...` Signet)** — **never** `msc1...`, `tmsc1...`, `mscp1...`, or `smscp1...`.
   - **How standard BTC becomes quantum-safe:** Bitcoin coins are only as safe as the script locking them. Locking ordinary BTC (and optional ceremonial Property 1 MSC) into a PQSB-SegWit `3...` vault locks it behind a 2,526-byte hash-based Bitcoin Script (~150-bit quantum security at rest, `bits80` / `bits96` hash-grind protection in flight) with **no Bitcoin soft fork required**.
   - **One-time-use rule:** Every PQSB lock retires on its first spend attempt (burn before grind). Wait for **≥ 1 confirmation** on funding before grinding, and never reuse a spent lock address.
3. **Running a #751 Signet Private Quantum-Safe Transfer with NO central server (`mastercoin-private-sender`)?**
   Give your **65-char `smscp1...` address** (from `mastercoin-private-sender pq-shielded-receive`).
   - Verified natively by any synced Signet `omnicored` node running `main` (#767) via standard Taproot `commit_tx` + `reveal_tx` — no central pool needed.
   - Because transfers are private on-chain, the sender must also pass the recipient the `--out` note packet file so the receiver can import it via `pq-shielded-import-note`.
4. **Testing the Pool-Based Hybrid-PQ Shielded Wallet (`mastercoin-desktop` / Flutter mobile)?**
   Give your **~2,050-char `tmsc1...` address** (Signet/Testnet) or **`msc1...`** (Mainnet, once activated).
   - Both sender and receiver must connect to the **same reachable `mastercoin-shielded-pool` instance** (e.g., over Tor `.onion`); a default `127.0.0.1:18700` pool only works locally on one machine.
   - Because `tmsc1...` encodes a full `ML-KEM-768 + secp256k1` stealth subaddress (~2,050 chars), QR sharing uses V27–V40 or animated multi-frame QR (`MSCQR:<i/N>:<chunk>`).

---

## Why Are There Two Shielded Address Formats (`msc1...` vs `mscp1...`)?

| Dimension | `msc1...` / `tmsc1...` (`mastercoin-shielded`) | `mscp1...` / `smscp1...` (`mastercoin-stark` / `mastercoin-private-sender`) |
| --- | --- | --- |
| **Architecture** | Off-chain federation/pool (`mastercoin-shielded-pool`) with L1 `"MSC1"` epoch anchors | **Pool-less consensus-verified** on-chain Plonky3 STARK private transfers (#767) |
| **Address payload** | Hybrid `ML-KEM-768` public key + `secp256k1` spend/view keys (~1,254–1,255 bytes → ~2,050 Bech32m chars) | `version (0x00) \|\| pk_hash (32 bytes)` (33 bytes → **64–65 Bech32m chars**) |
| **Network separation** | `msc1` (mainnet), `tmsc1` (shared Signet + Testnet), `rmsc1` (regtest) | Strict per-network HRPs: `mscp1` (mainnet), `smscp1` (signet), `tmscp1` (testnet), `rmscp1` (regtest) |
| **Current status** | Signet/prototype-only; mainnet parked behind #306 audit & force-exit bar | Signet consensus verification merged on `main` (#767); mainnet parked behind activation gate & #306 |

See also:
- [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md) — `mastercoin-shielded` pool & `msc1...` architecture
- [design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md) — consensus-enforced private transfer architecture
- [PQSB-SIGNET-REHEARSAL-65.md](PQSB-SIGNET-REHEARSAL-65.md) — #65 PQSB-SegWit vault & mainnet guardrails
- [QSB-ADOPTION.md](QSB-ADOPTION.md) — Config A QSB (`qs1...` / `qsb1...`) design
