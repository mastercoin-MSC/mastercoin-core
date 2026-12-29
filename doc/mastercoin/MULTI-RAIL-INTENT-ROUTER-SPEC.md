# Trustless Multi-Rail Wallet & Any-to-Any Intent Router

- **Status:** Lane 2 reference design (non-consensus). Companion crate: `rust/crates/mastercoin-rail-router/`.
- **Scope:** Wallet identity, per-rail receive policy, Exact-Output RFQ selection, and settlement state. Zero L1 parsing, validation, or state changes.
- **Trust model:** One Mastercoin master seed. Native assets on native rails. Zero custodial wrapped tokens (`wXMR`, `wBTC`, and similar) in the core receive or convert path. `trustless_only` is a custody flag: it admits only native base assets (`MSC`, `BTC`, `XMR`, `ETH`, `ALEO`, `SOL`). Issuer-backed stables and invented tickers are outside that flag.
- **User-facing asset name:** `MSC` (Mastercoin, property `#1`).

This document is the Lane 2 companion to existing swap and address work. It does **not** replace `ADDRESS-FORMATS.md`, `CROSS-RAIL-MSC1-ROUTING-SPEC.md`, or `mastercoin-wire`. Address *encoding* of `msc1...` remains the job of the unified address codecs; this spec defines how a wallet **derives, binds, and routes** those identities across rails.

---

## 1. Single-seed multi-rail identity

A Mastercoin wallet holds one master seed `S` (32 or 64 bytes). From `S` the wallet deterministically derives:

1. Shielded / PQ receive key material that a wallet encoder later renders as `msc1...` / `smsc1...` / `tmsc1...` / `rmsc1...`.
2. Native external-rail receive material for Bitcoin L1, Bitcoin Lightning, Monero (`XMR` standard and subaddresses), Ethereum / ERC-20, Aleo / `USDCx`, Solana, and future custom rails.

The user never deposits into a custodian and never has to hold a wrapped IOU to receive or convert. Incoming `XMR` lands on an `XMR` subaddress the same seed controls. Incoming Aleo `USDCx` lands on an Aleo account the same seed controls. Conversion, when requested, is a settlement protocol — not a custody hand-off.

### 1.1 Domain-separated reference derivation

The reference KDF (`ReferenceKeyDeriver`) is:

```
PRK  = HKDF-SHA256-Extract(
         salt = "Mastercoin:RailRouter:v1",
         IKM  = S
       )
CTX  = BLAKE3(
         "Mastercoin:RailRouter:BLAKE3:v1"
         || rail_tag (u8)
         || custom_rail_id (u32 BE, 0 if builtin)
         || index (u32 BE)
         || role  ("spend" | "view")
       )
OKM  = HKDF-SHA256-Expand(PRK, info = CTX, L = 32)
```

`spend` and `view` secrets are derived independently. The published **public descriptor** is:

```
SHA-256("Mastercoin:RailRouter:pub:v1" || spend || view || rail_tag || custom_id || index)
```

The wallet **identity fingerprint** is:

```
SHA-256("Mastercoin:RailRouter:id:v1" || S)
```

Properties:

- Distinct `(rail, index)` pairs produce distinct spend/view material.
- Observing one rail's public descriptor does not yield another rail's secrets (one-way hash of already domain-separated keys).
- The master seed never appears in a payment profile or contact card.
- This crate derives key material and public descriptors. It does **not** emit spendable receive addresses. `descriptor_receive_address` fails closed; callers supply checksum-validated rail-native addresses. Placeholder strings are never emitted outside `cfg(test)`.

### 1.2 Universal payment profile

`UniversalPaymentProfile` is a contact card that binds:

| Field | Meaning |
| --- | --- |
| `identity_fingerprint` | 32-byte wallet identity (hex in JSON) |
| `msc1` | Optional canonical `msc1`/`smsc1`/`tmsc1`/`rmsc1` receive string |
| `rails[]` | Active receive rails: rail id, native address, `ReceivePolicy` |
| `trustless_only` | Custody flag. When true, only native base assets are accepted: `MSC`, `BTC`, `XMR`, `ETH`, `ALEO`, `SOL`. Issuer-backed stables (`USDC`, `USDT`, `USDCx`, `DAI`) and invented tickers are rejected. |

Canonical encoding is deterministic JSON: UTF-8, lexicographically sorted object keys, integer amounts as decimal strings, no floating point. `AutoConvert` policies include `target_rail_id` when the target is `Rail::Custom(id)`, so distinct custom rails cannot share a digest. A bech32-friendly compact form prefixes the SHA-256 of the canonical JSON with `mscprofile1`. Aleo destinations must use HRP exactly `aleo` (Bech32m, 32-byte payload).

---

## 2. Per-rail receive policy (3 modes)

Each active rail carries exactly one `ReceivePolicy`:

### 2.1 `HoldNative`

Incoming funds land on the seed-derived native rail address/subaddress and **stay native**. Zero swap. Zero counterparty. Example: inbound `XMR` remains `XMR` on the wallet's Monero subaddress.

### 2.2 `AutoConvert { target_rail, target_asset }`

Incoming funds trigger an Exact-Output RFQ settlement into the user's target asset, delivered to a seed-controlled address on `target_rail`. Examples:

- Aleo `USDCx` → native `XMR` is a conversion example and requires `trustless_only = false`, because `USDCx` is issuer-backed.
- Native `XMR` → shielded `MSC` credited to the wallet's `msc1...` identity.

The user specifies the **exact output amount** they want to receive. Solvers compete on the input they require. Price movement during the quote window cannot reduce the promised output; it can only cause the quote to expire.

### 2.3 `OnDemand`

Funds land native first (`HoldNative` behaviour at receipt). The wallet later offers one-tap outbound or inbound conversion. No automatic solver is contacted at receive time.

### 2.4 Policy bounds

A `PolicyRule` additionally binds:

- `min_amount` / `max_amount` (inclusive, `u128` minor units)
- `max_fee_bps` (hard cap, `10_000` = 100%)
- `max_quote_ttl_secs`
- `allowed_modes`: any subset of `DirectAtomic`, `TwoHopAtomic`, `BondedSolverRfq`

`PolicyEngine::evaluate_inbound` and `evaluate_outbound` return a deterministic `RoutingDecision`. Out-of-bounds amounts, disallowed modes, and wrapped-asset targets (`trustless_only = true`) fail closed.

---

## 3. Full-duplex any-to-any settlement

The router is full-duplex: the same identity can receive on rail A and pay out on rail B.

### 3.1 Direct 1-hop atomic swap (`DirectAtomic`)

Used where a native atomic protocol exists. Examples:

- `XMR <-> BTC` via adaptor signatures (Monero 2-of-2 lock + Bitcoin Taproot/adaptor claim).
- `BTC <-> Lightning` via submarine swap / HTLC.

Neither party can take the other's asset without revealing the adaptor secret or hash preimage. Timeout refunds return the locked input to the locker.

### 3.2 Two-hop atomic route (`TwoHopAtomic`)

Used when no direct 1-hop exists. A hub asset (typically `BTC` / HTLC) connects the legs:

- Aleo `USDCx` ↔ `BTC`/HTLC ↔ `XMR` adaptor swap
- `XMR` ↔ `BTC` ↔ ERC-20 `USDT` HTLC

Each hop is independently atomic. The route is bound by a single intent id and a shared timeout schedule (`t_user_refund > t_hub_refund > t_solver_claim` on the appropriate legs). A failed second hop refunds the first; it does not leave the user in a wrapped IOU.

### 3.3 Bonded-solver Exact-Output RFQ (`BondedSolverRfq`)

When atomic paths are unavailable or the user prefers a quoted exact output, competing solvers bid:

| Quote field | Role |
| --- | --- |
| `input_amount` | What the solver requires from the payer (`u128` minor units) |
| `output_amount` | Must equal the request's exact output |
| `fee_bps` | Solver fee, capped by policy |
| `expires_at` | Unix seconds; must be in the future and within `max_quote_ttl` |
| `settlement_mode` | Must be allowed by policy |
| `solver_bond_amount` | Slashable collateral in output-asset minor units |
| `nonce` / `quote_id` | Replay uniqueness |

**Bond coverage:** for `BondedSolverRfq`,

```
solver_bond_amount >= ceil(output_amount * 125 / 100)
```

computed with checked `u128` arithmetic (equivalently `output * 5 / 4` when `output * 5` does not overflow and the division is exact-or-ceil as specified by `required_bond`). Under-collateralized quotes are rejected. The solver posts the bond **before** the user locks input. On timeout or default the bond is slashed to the user (delivery compensation), and the user's input is refunded by the settlement timeout path. The user never gives the solver custody of the output asset "on account".

### 3.4 Exact-Output RFQ selection

`QuoteRequest` carries the exact `output_amount`. `select_best_quote`:

1. Drops expired, not-yet-valid, replayed, over-fee, disallowed-mode, and under-bonded quotes.
2. Requires `quote.output_amount == request.output_amount`.
3. Selects the **lowest `input_amount`**.
4. Tie-break: lowest `fee_bps`, then earliest `expires_at`, then lexicographically smallest `solver_id`, then smallest `quote_id`.

Selection is deterministic given the same book, request, and clock.

---

## 4. Settlement state machine

```
Quoted ──► InputLocked ──► OutputDelivered ──► Finalized
   │             │
   │             └── timeout / default ──► Defaulted ─┬─► Refunded
   │                                                   └─► SolverSlashed ─► Refunded
   └── expiry before lock ──► Expired ──► Refunded
```

Rules:

- Transitions are **strictly monotonic**. Skipping a state, reversing a state, double-finalizing, or double-slashing is rejected.
- `OutputDelivered` requires a hash-lock / delivery proof: `SHA-256(preimage) == expected_proof_hash`, and for bonded RFQ a delivery receipt binding `intent_id`, `output_amount`, and destination.
- `Expired` is reachable only from `Quoted` (quote died before input lock). After `InputLocked`, a timeout is `Defaulted`, not `Expired`.
- After `Defaulted`, atomic modes refund the locked input. Bonded RFQ slashes once, then refunds the locked input.
- `quote_id` commits to `created_at` as well as the other canonical quote terms. `QuoteBook::insert`, `validate_against`, and `select_best_quote` reject a non-canonical `quote_id` or `request_id`.
- `request_id` commits to source/target symbols, rail tags, custom rail ids, length-prefixed destination, policy bounds (`max_fee_bps`, `max_quote_ttl_secs`, `allowed_modes`), and `trustless_only`. Distinct `Custom` rail ids cannot collide.
- `SettlementIntent::open` requires the originating `QuoteRequest`, re-validates the quote against that request (assets, destination, fee cap, TTL, allowed modes, expiry), and requires `destination.rail == target_asset.rail`.
- After `Defaulted`, atomic modes may refund directly. Bonded RFQ must slash once before refund; `Defaulted -> Refunded` is rejected for `BondedSolverRfq`.
- `lock_input` rejects `now < created_at` and `now >= expires_at`.
- A `quote_id` and solver `nonce` may be filled only once, even if the destination string changes.
- Intent ids and quote ids are single-use (no double-fill).

Inbound examples the crate tests:

1. `XMR → msc1` under `HoldNative` (stay `XMR`), `AutoConvert` to shielded `MSC`, and `OnDemand`.
2. Aleo `USDCx` → native `XMR` on the receiver's seed-derived subaddress (`trustless_only = false`; `USDCx` is not a native base asset).

Outbound examples:

1. Native `XMR` → native `BTC` via `DirectAtomic` adaptor-signature swap.
2. Native `XMR` → ERC-20 `USDT` via `TwoHopAtomic` and via `BondedSolverRfq` (`trustless_only = false`; `USDT` is issuer-backed).

---

## 5. Threat model and invariants

| Invariant | Enforcement |
| --- | --- |
| **Exact-output / price-fluctuation protection** | User names `output_amount`. Solver bears input-side price risk until `expires_at`. A quote cannot be filled for less output. |
| **Slippage / expiry** | `expires_at` is checked at quote acceptance and at `Quoted → InputLocked`. Stale quotes cannot lock funds. TTL cannot exceed policy `max_quote_ttl_secs`. |
| **Replay protection** | `quote_id`, solver `nonce`, and `intent_id` are recorded in a spend set. Reuse fails closed. |
| **No double-fill** | An intent that reached `Finalized`, `Refunded`, or `SolverSlashed` rejects any further fill. |
| **Overflow-safe arithmetic** | All fee, bond, and notional math uses `checked_mul` / `checked_add` / `checked_div` on `u128`. Overflow is an error, never a wrap. No floating point in accounting. |
| **Deterministic canonical serialization** | Profiles, quote ids, and intent ids hash a canonical byte encoding (fixed field order, big-endian integers, length-prefixed strings). |
| **Trustless receive** | `trustless_only` is a custody flag: it accepts only native base assets (`MSC`, `BTC`, `XMR`, `ETH`, `ALEO`, `SOL`) and rejects wrapped IOUs, issuer-backed stables, and invented tickers. |
| **Address format** | `msc1` uses `mastercoin-wire` Bech32m decode; BTC uses `mastercoin-wire::Address::parse`; Monero verifies Base58 + Keccak checksum and rejects 106-char `8…` strings; Lightning/Aleo verify Bech32/Bech32m checksums. Malformed or bad-checksum addresses never enter a profile or intent. |
| **Proof binding** | Wrong preimage or mismatched delivery hash cannot advance `InputLocked → OutputDelivered`. |
| **Bond slashing** | Slash amount equals the posted bond and is accounted once. |
| **Unlinkability** | Per-rail, per-index derivation is domain-separated; public descriptors are one-way. |

Adversaries considered: a solver that under-posts bond, replays a spent quote, races expiry, supplies a wrong preimage, or tries to skip/double-apply state; a network attacker that reorders messages; a chain observer correlating receive addresses across rails; integer overflow in fee or bond math.

Out of scope for this Lane 2 crate: live chain I/O, consensus changes, and the cryptographic implementation of adaptor signatures / HTLCs (those remain in `mastercoin-swap`). This crate decides **whether and how** to route, verifies **accounting and state**, and refuses unsafe quotes.

---

## 6. Crate layout

```
rust/crates/mastercoin-rail-router/
  src/rail.rs         Rail, AssetId, RailAddress, wrapped-asset rejection
  src/identity.rs     MultiRailKeyDeriver, ReferenceKeyDeriver, UniversalPaymentProfile
  src/policy.rs       ReceivePolicy, PolicyRule, PolicyEngine
  src/rfq.rs          QuoteRequest, SolverQuote, QuoteBook, select_best_quote
  src/settlement.rs   SettlementIntent state machine
  src/hash.rs         SHA-256, HMAC-SHA256, HKDF, BLAKE3 (std-only)
  tests/adversarial_routing.rs
```

The crate is `#![forbid(unsafe_code)]`, `std`-only, and has zero `crates.io` dependencies.

---

## 7. Non-goals

- No change to Omni Core `v0.12.0.1` consensus.
- No custodial inventory, no wrapped `wXMR` mint, no protocol fee.
- No edits to `mastercoin-wire`, `mastercoin-shielded`, or `src/omnicore/`.
- Lightning invoices, Aleo records, and Solana accounts are validated at the format layer here; live broadcast stays in rail-specific adapters.
