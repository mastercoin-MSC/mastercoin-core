# Cross-Rail Auto-Shield Routing into `msc1...`

- **Status:** Proposed design specification (non-consensus). **Only the URI codec is implemented.**
- **Companion docs:** [ADDRESS-FORMATS.md](ADDRESS-FORMATS.md), [UNIFIED-MSC1-ADDRESS-SPEC.md](UNIFIED-MSC1-ADDRESS-SPEC.md)
- **Reference codec:** `rust/crates/mastercoin-wire/src/payment_uri.rs` (`PaymentUri`, `parse_mastercoin_uri`, `encode_mastercoin_uri`)
- **Not implemented:** `wallet.mastercoin.org`, `Mastercoin-Qt`, and `mastercoin-tx` do not perform Path A, Path B, or Path C routing. This document describes intended behaviour for a future implementation.
- **Scope:** Wallet, CLI, and URI behaviour only. Zero Bitcoin L1 or Omni Core `v0.12.0.1` consensus changes. Shielded `#751` settlement remains parked at `NEVER_ACTIVATED_BLOCK` on mainnet until a separate activation change.

---

## 1. Purpose

The design goal is that a recipient publishes **one** unified shielded address (`msc1...` / `smsc1...` / `tmsc1...` / `rmsc1...`) and senders route value into that destination over three proposed paths:

1. **Direct L1 Shield** — a Mastercoin-aware sender pays from Bitcoin L1 / Mastercoin L1 and the recipient wallet shields into the `msc1...` note.
2. **Cross-Rail RFQ Settle-to-`msc1`** — the sender holds value on another rail; an RFQ maker is asked to settle into the recipient's `msc1...` shielded note. This path is **not trustless**: this spec does not define an atomic mechanism binding a foreign-rail lock to the note credit.
3. **Legacy Fallback Auto-Shield Deposit** — the sender's wallet or exchange rejects `msc1...`; payment goes to a classical P2PKH/P2SH L1 fallback address. A future recipient wallet would sweep and shield into `msc1...`. The URI codec does not derive, bind, or sweep that address.

---

## 2. Address & Network Bijection

Primary destinations MUST decode with `mastercoin_wire::unified_addr::decode_unified_address` ([UNIFIED-MSC1-ADDRESS-SPEC.md](UNIFIED-MSC1-ADDRESS-SPEC.md)).

Fallback addresses MUST be classical P2PKH or P2SH only. Native witness programs (`bc1...`, `tb1...`, `bcrt1...`, including Taproot) MUST be rejected on every network. Mainnet Omni `v0.12.0.1` ignores SegWit/Taproot reference outputs, so MSC or other tokens paid to a `bc1q` / `bc1p` fallback can be lost or misrouted. Existing code does not prove native witness recipients are safe Omni destinations on Signet, Testnet, or Regtest either, so the same P2PKH/P2SH rule applies everywhere.

| Network | Unified prefix | Compatible L1 fallback |
| --- | --- | --- |
| Mainnet | `msc1...` | P2PKH `1...`, P2SH `3...` |
| Signet | `smsc1...` | P2PKH `m...` / `n...`, P2SH `2...` |
| Testnet | `tmsc1...` | P2PKH `m...` / `n...`, P2SH `2...` |
| Regtest | `rmsc1...` | P2PKH `m...` / `n...`, P2SH `2...` |

Signet, Testnet, and Regtest share Base58 versions for `m...` / `n...` / `2...`. The **primary unified HRP is authoritative**. A fallback is accepted only when the parsed L1 `Address` network is compatible with that HRP:

- `msc1...` requires a Mainnet P2PKH/P2SH address
- `smsc1...` and `tmsc1...` require a Testnet-family P2PKH/P2SH address (`Address::parse` reports Signet and Testnet Base58 as Testnet)
- `rmsc1...` requires a Testnet-family or Regtest P2PKH/P2SH address (Regtest Base58 currently parses as Testnet)

Cross-family pairs fail closed, including `msc1...` + Signet `2...` and `smsc1...` + Mainnet `1...`.

The Exodus `hash160` values MUST be rejected under any 20-byte script type (P2PKH or P2SH):

- Mainnet: `946cb2e08075bcbaf157e47bcb67eb2b2339d242` (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`)
- Testnet family: `643ce12b1590633077b8620316f43a9362ef18e5` (`mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`)

Legacy prefixes (`mscp1...`, `mscq1...`, `mscpool1...`) and Config A QSB identifiers (`qs1...`) MUST be rejected as the primary destination of this URI.

---

## 3. Routing Paths

These paths are proposed wallet behaviour. They are not implemented in current wallets.

### 3.1 Path A — Direct L1 Shield

Intended when the sender holds Bitcoin L1 or Mastercoin L1 and a future sending wallet understands `msc1...`.

1. Sender pastes `msc1...` or `mastercoin:msc1...`.
2. Wallet validates the unified address for the active network (`decode_unified_address_for`).
3. Wallet constructs a direct shield deposit that credits the recipient's shielded note.
4. Recipient imports the note packet through the existing `#751` receive path.

A future sender wallet MUST NOT rewrite the destination to a classical L1 address on this path.

### 3.2 Path B — Cross-Rail RFQ Settle-to-`msc1`

Intended when the sender holds value on a foreign rail (privacy-coin rail, EVM token rail, or Lightning payment-channel rail).

1. A future wallet parses `mastercoin:msc1...?amount=<atomic>&asset=<id>&rfq=<token>` or requests a quote naming the same `msc1...`.
2. An RFQ maker returns a quote whose intended settlement output is the recipient's `msc1...` shielded note.
3. After a foreign-rail lock confirms, the maker is expected to settle into that note.

**Trust assumption:** this specification does **not** define an atomic settlement mechanism that binds a confirmed foreign-rail lock to credit of the recipient note. A maker that receives a confirmed lock can simply not settle. Path B therefore requires trusting the maker unless and until a separate atomic protocol is specified and implemented.

`rfq=` is an opaque lowercase hex token. The URI codec checks only hex length and charset. It does **not** bind `rfq=` to a quote, amount, asset, recipient, or maker identity.

### 3.3 Path C — Legacy Fallback Auto-Shield Deposit

Intended when a legacy exchange or outside wallet rejects `msc1...`.

1. A future recipient wallet would derive a one-time classical P2PKH/P2SH deposit address.
2. Recipient publishes `mastercoin:msc1...?fallback=<l1_addr>`.
3. Outside wallet pays the `fallback=` L1 address.
4. After the confirmation floor in §5.3, a future recipient wallet would sweep the deposit and shield into `msc1...`.

**What the codec actually checks:** `fallback=` is a valid P2PKH/P2SH address, its parsed network is compatible with the primary unified HRP, and its 20-byte hash is not an Exodus `hash160`. The codec does **not** bind the fallback address to the `msc1...` recipient, amount, asset, or `rfq=` token. One-time derivation, recipient binding, sweep, and reuse tracking are wallet responsibilities that are not implemented here.

---

## 4. Unified Payment URI Grammar

```
mastercoin-uri  = "mastercoin:" unified-addr [ "?" query ]
unified-addr    = msc1-addr / smsc1-addr / tmsc1-addr / rmsc1-addr
query           = param *( "&" param )
param           = fallback-param / amount-param / asset-param / rfq-param
fallback-param  = "fallback=" l1-addr
amount-param    = "amount=" atomic-uint
asset-param     = "asset=" property-id
rfq-param       = "rfq=" rfq-id
```

Canonical example:

```
mastercoin:<msc1_addr>?fallback=<l1_addr>&amount=<...>&asset=<...>&rfq=<...>
```

### 4.1 Lexical rules (fail-closed)

- Scheme MUST be `mastercoin:` (parsers MAY accept ASCII case-insensitive scheme; encoders MUST emit lowercase `mastercoin:`).
- The URI MUST be printable ASCII. Whitespace, C0/C1 controls, DEL, non-ASCII, `#` fragments, and `mastercoin://` authority form MUST be rejected. No silent trimming.
- Maximum length: **512 bytes**.
- Query keys MUST be lowercase and unique. Duplicate keys, empty keys, empty values, missing `=`, trailing `?`, trailing `&`, unknown keys, and BIP-21 `req-*` keys MUST be rejected.
- Parameter order is not significant on parse. Encoders MUST emit `fallback`, `amount`, `asset`, `rfq` in that order, omitting absent optionals.
- Percent-encoding is forbidden in `fallback`, `amount`, `asset`, and `rfq` values.

### 4.2 Field rules

| Field | Rule |
| --- | --- |
| Primary address | Canonical unified Bech32m (`v0` or `v1`). Mixed case inside the address is rejected. |
| `fallback` | Valid Bitcoin P2PKH or P2SH address (`Address::parse`) whose parsed network matches §2. Native witness addresses are rejected. Exodus `hash160` is forbidden under P2PKH or P2SH. |
| `amount` | Canonical unsigned integer atomic units, no leading zeros, range `1..=i64::MAX`. |
| `asset` | Canonical unsigned 32-bit Mastercoin property ID, no leading zeros (`0` = BTC, `1` = MSC). |
| `rfq` | Lowercase hex, even length, 32–128 characters (16–64 bytes). Uppercase hex is rejected. Opaque token only. |

**Absent `asset`:** if `asset` is omitted, the asset is unspecified. The codec MUST NOT default a missing `asset` to BTC (`0`) or MSC (`1`). Callers that intend to pay a Mastercoin property MUST set `asset` explicitly. A missing `asset` is not evidence that a fallback payment is BTC-only.

A bare `mastercoin:msc1...` URI with no query is valid as a codec input. It does not by itself select or execute Path A or Path B.

---

## 5. Strict Security Invariants

### 5.1 Fail-closed network matching

Wallets and the reference parser MUST reject any URI whose primary unified address and `fallback=` L1 address are not compatible under §2. Cross-network mismatches MUST NOT be coerced, rewritten, or paid. Classification MUST use the parsed `Address` network and script type, not string prefixes alone.

### 5.2 Zero maker/router private-key custody

- Future RFQ makers, routers, and fallback coordinators MUST NOT hold sender or recipient private keys, seed phrases, or note spend keys.
- Path C sweep keys, if implemented later, MUST be derived and held only by the recipient wallet that published the URI.
- Zero key custody does **not** make Path B trustless: the maker can still fail to settle after a confirmed foreign-rail lock.

### 5.3 Confirmation floor before irreversible sweep or secret scrub

Zero-confirmation deposits MUST NOT trigger an irreversible sweep or secret scrub.

| Network | Minimum confirmations |
| --- | --- |
| Mainnet | `>= 6` |
| Signet, Testnet, Regtest | `>= 1` |

Until the floor is met, a future recipient wallet MUST NOT broadcast a sweep, import a note as final, or scrub the one-time sweep secret.

### 5.4 One-time-use anti-reuse for fallback deposit addresses

These are proposed wallet rules. The URI codec does not enforce them.

- Each Path C fallback address SHOULD be derived once per payment intent.
- After a confirmed sweep, the address SHOULD be retired in a single-use store.
- A previously seen or spent fallback address SHOULD be rejected if presented again.
- Publishing the same fallback address for two different `msc1...` recipients SHOULD be forbidden.

---

## 6. Intended Wallet Behaviour Summary

This table is a design target. Current wallets do not implement it.

| Sender environment | Recipient publishes | Intended wallet action |
| --- | --- | --- |
| Mastercoin-aware, L1 BTC/MSC | `msc1...` | Path A direct shield deposit |
| Mastercoin-aware, foreign rail | `msc1...` or URI with `rfq=` | Path B RFQ settle-to-`msc1` (maker trust required) |
| Legacy exchange / outside wallet | URI with `fallback=` | Pay P2PKH/P2SH L1 fallback; future recipient Path C auto-shield |

If validation fails at any step, a future wallet MUST refuse the payment and MUST NOT fall back to an unauthenticated address supplied by the sender.

---

## 7. Reference Implementation

`mastercoin-wire` currently provides only the URI codec:

- `parse_mastercoin_uri` / `parse_mastercoin_uri_for` — fail-closed parse and network check
- `encode_mastercoin_uri` — canonical encoder
- Unit and adversarial tests covering P2PKH/P2SH-only fallbacks, witness rejection, cross-network fallback, Exodus `hash160`, duplicate/malformed params, non-ASCII/control input, amount bounds, and the 512-byte cap

This codec does not derive fallback addresses, bind `rfq=` or `fallback=` to a recipient, run RFQ quotes, or broadcast sweeps.
