# Cross-Rail Auto-Shield Routing into `msc1...`

- **Status:** Normative routing & URI specification (non-consensus)
- **Companion docs:** [ADDRESS-FORMATS.md](ADDRESS-FORMATS.md), [UNIFIED-MSC1-ADDRESS-SPEC.md](UNIFIED-MSC1-ADDRESS-SPEC.md)
- **Reference codec:** `rust/crates/mastercoin-wire/src/payment_uri.rs` (`PaymentUri`, `parse_mastercoin_uri`, `encode_mastercoin_uri`)
- **Scope:** Wallet, CLI, and URI behaviour only. Zero Bitcoin L1 or Omni Core `v0.12.0.1` consensus changes. Shielded `#751` settlement remains parked at `NEVER_ACTIVATED_BLOCK` on mainnet until a separate activation change.

---

## 1. Purpose

A recipient publishes **one** unified shielded address (`msc1...` / `smsc1...` / `tmsc1...` / `rmsc1...`). Senders and wallets route value into that destination over three paths:

1. **Direct L1 Shield** — Mastercoin-aware sender pays from Bitcoin L1 / Mastercoin L1 and the recipient wallet shields into the `msc1...` note.
2. **Trustless Cross-Rail RFQ Settle-to-`msc1`** — sender holds value on another rail; a trustless RFQ maker settles the quoted amount directly into the recipient's `msc1...` shielded note.
3. **Legacy Fallback Auto-Shield Deposit** — sender's wallet or exchange rejects `msc1...`; payment goes to a one-time classical L1 fallback address that later sweeps and shields into `msc1...`.

Mastercoin-aware wallets (`wallet.mastercoin.org`, `Mastercoin-Qt`, `mastercoin-tx`) MUST accept a pasted `msc1...` address or a `mastercoin:` URI and select among these paths without asking the recipient for a second address.

---

## 2. Address & Network Bijection

Primary destinations MUST decode with `mastercoin_wire::unified_addr::decode_unified_address` ([UNIFIED-MSC1-ADDRESS-SPEC.md](UNIFIED-MSC1-ADDRESS-SPEC.md)):

| Network | Unified prefix | Compatible L1 fallback prefixes |
| --- | --- | --- |
| Mainnet | `msc1...` | `1...`, `3...`, `bc1...` |
| Signet | `smsc1...` | `m...`, `n...`, `2...`, `tb1...` |
| Testnet | `tmsc1...` | `m...`, `n...`, `2...`, `tb1...` |
| Regtest | `rmsc1...` | `m...`, `n...`, `2...`, `bcrt1...` |

Signet, Testnet, and Regtest share Base58 versions for `m...` / `n...` / `2...`. The **primary unified HRP is authoritative**. A fallback is accepted only when its L1 family is compatible with that HRP. Cross-family pairs fail closed, including:

- `msc1...` + Signet/Testnet/Regtest `2...` / `m...` / `n...` / `tb1...` / `bcrt1...`
- `smsc1...` + Mainnet `1...` / `3...` / `bc1...` or Regtest `bcrt1...`
- `tmsc1...` + Mainnet or `bcrt1...`
- `rmsc1...` + Mainnet or Signet/Testnet `tb1...`

Legacy prefixes (`mscp1...`, `mscq1...`, `mscpool1...`) and Config A QSB identifiers (`qs1...`) MUST be rejected as the primary destination of this URI.

---

## 3. Routing Paths

### 3.1 Path A — Direct L1 Shield

Used when the sender holds Bitcoin L1 or Mastercoin L1 and the sending wallet understands `msc1...`.

1. Sender pastes `msc1...` or `mastercoin:msc1...`.
2. Wallet validates the unified address for the active network (`decode_unified_address_for`).
3. Wallet constructs a one-click direct shield deposit that credits the recipient's shielded note.
4. Recipient imports the note packet through the existing `#751` receive path.

The sender wallet MUST NOT rewrite the destination to a classical L1 address on this path.

### 3.2 Path B — Trustless Cross-Rail RFQ Settle-to-`msc1`

Used when the sender holds value on a foreign rail (privacy-coin rail, EVM token rail, or Lightning payment-channel rail) and a Mastercoin-aware wallet can request quotes.

1. Wallet parses `mastercoin:msc1...?amount=<atomic>&asset=<id>&rfq=<quote-id>` (or requests a fresh quote bound to the same `msc1...`).
2. A trustless RFQ maker returns a firm quote whose **settlement output is the recipient's `msc1...` shielded note**, not a maker-controlled address.
3. After the foreign-rail lock confirms, the maker settles into that note. The maker MUST NOT learn or hold the recipient spend key.
4. If the quote expires, mismatches `amount`/`asset`/`rfq`, or names a different destination, the wallet MUST abort fail-closed.

RFQ makers and routers operate with **zero private-key custody** of sender or recipient keys. Quote identifiers in `rfq=` bind the URI to one firm quote; they are not payment secrets.

### 3.3 Path C — Legacy Fallback Auto-Shield Deposit

Used when a legacy exchange or outside wallet rejects `msc1...`.

1. Recipient wallet derives a **one-time** classical L1 deposit address bound to `(network, msc1 recipient, amount, asset, rfq)`.
2. Recipient publishes the unified URI `mastercoin:msc1...?fallback=<l1_addr>`.
3. Outside wallet pays the `fallback=` L1 address (the only address it can parse).
4. After the confirmation floor in §5.3, the recipient wallet sweeps the deposit and shields into the bound `msc1...` note, then scrubs sweep secrets.
5. The fallback address is retired. Reuse is forbidden (§5.4).

Mastercoin-aware wallets that receive a URI with `fallback=` MUST still prefer Path A or Path B when they can settle directly to `msc1...`. They MUST verify that `fallback=` matches the primary address network before displaying or paying it.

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
| `fallback` | Valid Bitcoin L1 address (`Address::parse`) whose prefix family matches §2. `ExodusAddress` (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` / `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`) is forbidden. |
| `amount` | Canonical unsigned integer atomic units, no leading zeros, range `1..=i64::MAX`. |
| `asset` | Canonical unsigned 32-bit Mastercoin property ID, no leading zeros (`0` = BTC). |
| `rfq` | Lowercase hex, even length, 32–128 characters (16–64 bytes). Uppercase hex is rejected. |

A bare `mastercoin:msc1...` URI with no query is valid and selects Path A or Path B according to the sender's rail.

---

## 5. Strict Security Invariants

### 5.1 Fail-closed network-prefix matching

Wallets and the reference parser MUST reject any URI whose primary unified address and `fallback=` L1 address are not compatible under §2. Cross-network mismatches MUST NOT be coerced, rewritten, or paid.

### 5.2 Zero maker/router private-key custody

- RFQ makers, routers, and fallback coordinators MUST NOT hold sender or recipient private keys, seed phrases, or note spend keys.
- Path B settlement MUST credit the recipient's `msc1...` note directly.
- Path C sweep keys MUST be derived and held only by the recipient wallet that published the URI.

### 5.3 Confirmation floor before irreversible sweep or secret scrub

Zero-confirmation deposits MUST NOT trigger an irreversible sweep or secret scrub.

| Network | Minimum confirmations |
| --- | --- |
| Mainnet | `>= 6` |
| Signet, Testnet, Regtest | `>= 1` |

Until the floor is met, the fallback deposit remains reversible from the recipient wallet's point of view: no sweep broadcast, no note-import side effect that assumes finality, and no scrub of the one-time sweep secret.

### 5.4 One-time-use anti-reuse for fallback deposit addresses

- Each Path C fallback address MUST be derived once per payment intent and bound to the primary `msc1...` destination.
- After a confirmed sweep, the address MUST be retired in a single-use store.
- A previously seen or spent fallback address MUST be rejected if presented again.
- Publishing the same fallback address for two different `msc1...` recipients is forbidden.

---

## 6. Wallet Behaviour Summary

| Sender environment | Recipient publishes | Wallet action |
| --- | --- | --- |
| Mastercoin-aware, L1 BTC/MSC | `msc1...` | Path A direct shield deposit |
| Mastercoin-aware, foreign rail | `msc1...` or URI with `rfq=` | Path B RFQ settle-to-`msc1` |
| Legacy exchange / outside wallet | URI with `fallback=` | Pay L1 fallback; recipient Path C auto-shield |

If validation fails at any step, the wallet MUST refuse the payment and MUST NOT fall back to an unauthenticated address supplied by the sender.

---

## 7. Reference Implementation

`mastercoin-wire` provides:

- `parse_mastercoin_uri` / `parse_mastercoin_uri_for` — fail-closed parse and network check
- `encode_mastercoin_uri` — canonical encoder
- Unit and adversarial tests covering cross-network fallback, duplicate/malformed params, non-ASCII/control input, Exodus fallback, and unified-address checksum failures

This codec does not itself derive fallback addresses, run RFQ quotes, or broadcast sweeps. Those layers MUST still enforce §§5.2–5.4.
