# Mastercoin Address Formats & When to Use Each One

Mastercoin Core is **one protocol layer anchored to Bitcoin L1** with trustless atomic-swap and STARK bridges outward to other chains. Users only need **one simple rule** across the entire stack:

> **One Simple Rule:**
> - **Public Bitcoin / Omni L1:** classical Bitcoin **`1...` / `3...`** (Signet: `m...`, `n...`, `2...`).
> - **L1 Quantum-Safe Vault (#65 PQSB):** Bitcoin P2SH-P2WSH **`3...`** (Signet: `2...`) — grinding applies only at this L1 vault door.
> - **Everyday Private, Quantum-Safe Mastercoin Transfers (#751 Plonky3 STARK):** unified Bech32m **`msc1...`** (Signet: **`smsc1...`**, Testnet: **`tmsc1...`**, Regtest: **`rmsc1...`**) — compact (63–64 chars `v0`; 116–117 chars `v1` with `#271` MCQR), zero grinding, zero central pool server.

For the normative Bech32m wire format, payload versions (`v0` / `v1`), and test vectors, see **[UNIFIED-MSC1-ADDRESS-SPEC.md](UNIFIED-MSC1-ADDRESS-SPEC.md)**.

---

## Quick Reference Matrix

| Layer / Rail | Mainnet | Signet | Testnet | Regtest | Typical Length | Central Pool Needed? | Milestone / Tooling |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Public L1 Bitcoin & Omni/MSC** *(Class C `OP_RETURN`)* | `1...`, `3...` *(prefer classical for Omni recipients)*; `bc1...` for BTC | `m...`, `n...`, `2...`; `tb1...` for sBTC | `m...`, `n...`, `2...`; `tb1...` | `m...`, `n...`, `2...`; `bcrt1...` | 26–62 chars | No (on-chain L1) | `omnicored` / `Mastercoin-Qt` / `mastercoin-tx` |
| **L1 Quantum-Safe Vault (PQSB-SegWit)** | `3...` *(P2SH-P2WSH lock)* | `2...` *(P2SH-P2WSH lock)* | `2...` | `2...` | 34–35 chars | No (on-chain L1, standard relay) | **Issue #65** · `mastercoin-pqsb` (`bits80` / `bits96`) |
| **Everyday Private, Quantum-Safe Mastercoin** *(pool-less Plonky3 STARK + optional MCQR)* | **`msc1...`** *(parked behind `#306` / activation gate)* | **`smsc1...`** | **`tmsc1...`** | **`rmsc1...`** | **63–64 chars (`v0`)** / **116–117 chars (`v1`)** | **No** (Taproot commit/reveal verified by `omnicored` consensus via #767) | **Issue #751** · `mastercoin-private-sender` · `mastercoin-wire::unified_addr` |
| **L1 Config A QSB (bare-script, gated)** | `qs1...` | `qst1...` | `qst1...` | `qsrt1...` | ~42–62 chars | No (gated behind `QSB_BLOCK`) | `omnicored` QSB RPCs (`NEVER_ACTIVATED_BLOCK` on mainnet) |

> **Pre-Mainnet Naming Cleanup (27 Dec 2026):**
> - Separate `mscp1...` / `smscp1...` / `tmscp1...` / `rmscp1...` and `mscq1...` prefixes are **retired and removed**. Mastercoin exposes **one** user-facing `msc1...` prefix family (`msc1` / `smsc1` / `tmsc1` / `rmsc1`) with an explicit payload version byte (`v0` = compact `#751` Plonky3 STARK; `v1` = unified `#751` STARK + `#271` MCQR).
> - The legacy/deferred ~2,050-char off-chain federation-pool prototype (`rust/crates/mastercoin-shielded/src/subaddress.rs`) is **moved off `msc1...`** to internal Phase-2-prototype prefixes (`mscpool1...` / `smscpool1...` / `tmscpool1...` / `rmscpool1...`) so users never confuse a ~2,050-char prototype pool string with an everyday `msc1...` address.

---

## Which Address Do I Give Someone?

1. **Sending or receiving ordinary public L1 MSC / Omni tokens?**
   Give a **classical Bitcoin address** (`1...` or `3...` on Mainnet; `m...`, `n...`, or `2...` on Signet). On L1, Omni Class C tokens ride on top of standard Bitcoin transactions — your Bitcoin address *is* your public Mastercoin address.
   - *Class C pitfall:* Mainnet Omni `v0.12.0.1` ignores SegWit/Taproot (`bc1q...` / `bc1p...`) reference outputs, picks the **highest-`vout`** spendable output as recipient, and explicitly skips `ExodusAddress` (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` / `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`).
2. **Locking BTC / MSC in a #65 Quantum-Safe L1 Vault (`mastercoin-pqsb`)?**
   Use **Bitcoin P2SH (`3...` Mainnet / `2...` Signet)** — **never** `msc1...` or `smsc1...`.
   - **How standard BTC becomes quantum-safe:** Bitcoin coins are only as safe as the script locking them. Locking ordinary BTC (and optional ceremonial Property 1 MSC) into a PQSB-SegWit `3...` vault locks it behind a 2,526-byte hash-based Bitcoin Script (~150-bit quantum security at rest, `bits80` / `bits96` hash-grind protection in flight) with **no Bitcoin soft fork required**.
   - **One-time-use rule:** Every PQSB lock retires on its first spend attempt (burn before grind). Wait for **≥ 1 confirmation** on funding before grinding, and never reuse a spent lock address.
3. **Sending or receiving everyday private, quantum-safe Mastercoin transfers (#751)?**
   Give your unified **`msc1...`** address (Mainnet, once activated) or **`smsc1...`** address (Signet rehearsal, live today via `mastercoin-private-sender pq-shielded-receive`).
   - **Zero central pool server:** Verified natively by any synced Signet `omnicored` node running `main` (#767) via standard Taproot `commit_tx` + `reveal_tx`.
   - **Strict network isolation:** `msc1...` (Mainnet), `smsc1...` (Signet), `tmsc1...` (Testnet), and `rmsc1...` (Regtest) are mutually incompatible — a Signet address will never decode on Mainnet, Testnet, or Regtest.
   - **Compact & QR-friendly:** `v0` (`0x00 || pk_hash`) is 63–64 chars (fits a small single-frame QR code); `v1` (`0x01 || pk_hash || mcqr_scheme || mcqr_pq_root`) is 116–117 chars and is accepted transparently by all `#751` senders.
   - Because transfers are private on-chain, the sender passes the recipient the `--out` note packet file so the receiver can import it via `pq-shielded-import-note`.

---

## Cross-Rail Auto-Shield Routing into `msc1...`

> **Proposed design only.** The URI codec in `mastercoin-wire` (`parse_mastercoin_uri` / `encode_mastercoin_uri`) exists. `wallet.mastercoin.org`, `Mastercoin-Qt`, and `mastercoin-tx` do **not** implement the routing paths below. Treat this section as a design target, not current wallet behaviour.

The design goal is for `msc1...` (Signet: `smsc1...`, Testnet: `tmsc1...`, Regtest: `rmsc1...`) to become the **single universal destination** across rails. Normative routing, URI grammar, and fail-closed invariants live in **[CROSS-RAIL-MSC1-ROUTING-SPEC.md](CROSS-RAIL-MSC1-ROUTING-SPEC.md)**.

- **Intended Mastercoin-aware wallet flow** (not implemented): a future wallet would accept a pasted `msc1...`.
  - From L1 BTC/MSC: a direct shield deposit into the recipient's `msc1...` note.
  - From cross-chain rails such as XMR, EVM/USDT, or Lightning: an RFQ maker would settle into the recipient's `msc1...` note. This spec does **not** define an atomic lock-to-note mechanism, so that path is not trustless.
- **Intended legacy fallback** (not implemented in wallets): publish `mastercoin:msc1...?fallback=<3.../1...>`. Outside wallets that reject `msc1...` would pay a classical P2PKH/P2SH L1 address. Native witness fallbacks (`bc1...` / `tb1...` / `bcrt1...`) are forbidden because Mainnet Omni `v0.12.0.1` ignores SegWit/Taproot reference outputs. The codec checks network match and address type only; it does **not** bind the fallback address to the `msc1...` recipient.

---

## Internal / Deferred Phase-2 Pool Prototype (Not for Everyday Users)

| Internal Prototype Format | Prefixes | Length | Status |
| --- | --- | --- | --- |
| **Off-Chain Hybrid-PQ Pool Prototype** (`mastercoin-shielded`, ML-KEM-768 + secp256k1) | `mscpool1...` (Mainnet, internal) · `smscpool1...` (Signet) · `tmscpool1...` (Testnet) · `rmscpool1...` (Regtest) | ~2,015–2,017 chars | **Internal / Deferred Phase-2 Prototype only.** Requires a shared `mastercoin-shielded-pool` server (e.g., over Tor `.onion`) and uses 4-byte SHA-256d/SHA3-256 checksums. Moved off `msc1...` per [UNIFIED-MSC1-ADDRESS-SPEC.md](UNIFIED-MSC1-ADDRESS-SPEC.md) so `msc1...` belongs solely to the pool-less `#751` rail. |

---

## Related Specifications

- [UNIFIED-MSC1-ADDRESS-SPEC.md](UNIFIED-MSC1-ADDRESS-SPEC.md) — Normative `msc1` / `smsc1` / `tmsc1` / `rmsc1` Bech32m spec, payload registry, deprecation plan & 41 verified test vectors
- [CROSS-RAIL-MSC1-ROUTING-SPEC.md](CROSS-RAIL-MSC1-ROUTING-SPEC.md) — Cross-rail auto-shield routing into `msc1...`, unified `mastercoin:` payment URI grammar, and fail-closed network matching
- [PQSB-SIGNET-REHEARSAL-65.md](PQSB-SIGNET-REHEARSAL-65.md) — #65 PQSB-SegWit L1 vault (`3...` / `2...`) & mainnet guardrails
- [STARK-PRIVATE-TRANSFER-SPEC.md](STARK-PRIVATE-TRANSFER-SPEC.md) — #751 pool-less Plonky3 STARK private transfer protocol
- [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md) — Deferred Phase-2 `mastercoin-shielded` pool architecture
- [QSB-ADOPTION.md](QSB-ADOPTION.md) — Config A QSB (`qs1...` / `qsb1...`) design
