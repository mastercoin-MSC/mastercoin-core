# Mastercoin Open Standardized RFQ + Anti-Griefing Maker Protocol (`v1`)

> **Status:** Draft protocol specification and reference Rust schema/engine (`rust/crates/mastercoin-swap/src/rfq.rs`) for [Discussion #916](https://github.com/orgs/mastercoin-MSC/discussions/916).
> **Consensus impact:** **Strictly non-consensus.** Zero changes to Bitcoin L1, Omni v0.12.0.1, or `mastercoin-ledger-core` consensus rules. Zero protocol toll (`protocol_fee_bps == 0`).

---

## 1. Motivation & Threat Model

Private, non-custodial atomic swaps — especially **BTC <-> XMR** (Taproot adaptor signatures + Monero Ed25519 cross-curve DLEQ) and **BTC <-> Arbitrum One USDT** (Taproot + EVM escrow) — require a clean, standardized Request-for-Quote (RFQ) surface so wallets, CLIs, and liquidity makers can interoperate without proprietary lock-in.

At the same time, real-world atomic swap maker operations (notably Boltz's August 2026 shutdown) demonstrated that naive swap makers are systematically killed by low-cost griefing attacks:

1. **Unpaid lock squatting:** An attacker opens hundreds of accepted quotes without ever funding the taker leg, pinning the maker's hot-wallet inventory or state slots until expiry.
2. **Free-option quote abuse:** Long-lived firm quotes give takers a free short-dated option against spot price volatility; takers only fund when the market moves against the maker.
3. **Request / memory flooding:** Unbounded per-IP or per-key quote requests exhaust CPU (signing/pricing) and RAM (active quote/swap tables).
4. **Cross-network confusion:** A misconfigured or adversarial client mixes mainnet and testnet/signet/stagenet parameters, risking real funds on a test flow or vice versa.
5. **Ambiguous prose errors:** Free-form error strings break automated wallets and retry logic.

This specification defines a minimal, deterministic, fail-closed **RFQ v1** protocol over HTTP/1.1 JSON (and optional WebSocket framing) with mandatory anti-griefing controls and machine-readable error codes.

---

## 2. Global Invariants

Every compliant maker and taker MUST enforce these invariants (aligned with [`SWAP-PREFLIGHT-SPEC.md`](./SWAP-PREFLIGHT-SPEC.md)):

1. **Zero Protocol Toll (`RFQ-INV-01` / `SWAP-INV-01`):** `protocol_fee_bps` MUST equal `0` on every pair and quote. Makers earn spread voluntarily; Mastercoin imposes zero protocol fee.
2. **Exact Integer Atomic Amounts (`RFQ-INV-02` / `SWAP-INV-02`):** All asset amounts, fees, spreads, heights, and timestamps are exact integers (`u64` / `i64`). Floating-point numbers, booleans, and scientific notation MUST be rejected (`ERR_INVALID_REQUEST`).
3. **Strict Network Isolation (`RFQ-INV-03`):** Every maker instance binds to exactly one `(network, counter_network)` pair at startup. Mainnet Bitcoin (`mainnet`) may ONLY pair with mainnet counter-chains (`monero_mainnet`, `arbitrum_one`, `ethereum_mainnet`). Non-mainnet Bitcoin (`signet`, `testnet`, `regtest`) may ONLY pair with non-mainnet counter-chains (`monero_stagenet`, `monero_testnet`, `arbitrum_sepolia`, `ethereum_sepolia`). Any mismatch fails closed with `ERR_NETWORK_MISMATCH`.
4. **Short Firm-Quote TTL (`RFQ-INV-04`):** Firm quotes MUST expire within `max_firm_quote_ttl_secs` (default `30` s, hard protocol ceiling `120` s). Indicative quotes are non-binding and CANNOT be accepted (`ERR_INDICATIVE_QUOTE_NOT_ACCEPTABLE`).
5. **Cryptographic Quote Binding (`RFQ-INV-05`):** Every `"firm"` quote MUST carry a valid 64-byte BIP-340 Schnorr signature from `maker_xonly_pubkey` over the canonical domain-separated digest `SHA256("Mastercoin:RFQQuote:v1" || canonical_fields)`.
6. **Asymmetric Timelock Safety Margin (`RFQ-INV-06` / `SWAP-INV-06`):** Refund expiry terms MUST preserve the required asymmetric claim buffer (`>= 7,200 s` on mainnet; `>= 26 h` post-BTC-CSV on Arbitrum One per `safety_receipt.rs`) and confirmation floor (`btc_min_confs >= 6` on mainnet, `>= 1` on testnet/signet/regtest).
7. **Deterministic Error Codes Only (`RFQ-INV-07`):** Error responses MUST emit deterministic enum codes (`ERR_*`), HTTP status, optional `retry_after_secs`, and optional `field` name — never free-form prose.

---

## 3. Canonical Identifiers & Enums

### 3.1 Networks
- **`network` (Bitcoin L1):** `"mainnet"`, `"signet"`, `"testnet"`, `"regtest"`
- **`counter_network`:**
  - Monero: `"monero_mainnet"`, `"monero_stagenet"`, `"monero_testnet"`
  - EVM: `"arbitrum_one"`, `"arbitrum_sepolia"`, `"ethereum_mainnet"`, `"ethereum_sepolia"`

### 3.2 Quote Kinds
- `"indicative"` — Non-binding price preview for UI/discovery. Does not reserve inventory and MUST be rejected by `POST /v1/accept`.
- `"firm"` — Cryptographically signed, short-TTL commitment (`signature` required) that can be accepted once via `POST /v1/accept` before `expires_at`.

### 3.3 Single-Screen Swap State Machine (`GET /v1/swap/{id}`)

```text
Quoted ──► Locked ──► Confirmed ──┬──► Claimed   (terminal)
                                  └──► Refunded  (terminal)
```

| State | Meaning | Allowed Next States |
| :--- | :--- | :--- |
| `Quoted` | Firm quote accepted; maker reserved an unpaid-lock slot awaiting taker's on-chain funding tx before `lock_deadline_timestamp`. | `Locked` |
| `Locked` | Funding transaction observed in mempool/on-chain; unpaid-lock slot released into active swap tracking. | `Confirmed` |
| `Confirmed` | Funding transaction reached `btc_min_confs` / counter-chain finality; maker leg funded and ready for claim/refund. | `Claimed`, `Refunded` |
| `Claimed` | **Terminal.** Adaptor/HTLC claim transaction confirmed; swap settled. Optional anti-griefing bond is refunded. | *(none)* |
| `Refunded` | **Terminal.** Timelock expired and unilateral refund transaction confirmed. | *(none)* |

> **Unpaid expiry:** If a swap remains in `Quoted` past `lock_deadline_timestamp` without entering `Locked`, the maker's background reaper reclaims the taker's unpaid-lock slot (and forfeits any taker no-show bond if configured) and marks the swap `expired_unpaid: true`. Attempting any illegal state transition returns `ERR_INVALID_STATE_TRANSITION`.

---

## 4. HTTP/1.1 JSON API (`v1`)

All endpoints use `Content-Type: application/json; charset=utf-8`. Request bodies MUST NOT exceed `65,536` bytes.

### 4.1 `GET /v1/pairs`

Lists all pairs actively quoted by this maker, along with network binding, limits, and anti-griefing policy.

**Response (`200 OK`):**
```json
{
  "protocol_version": "rfq/v1",
  "maker_xonly_pubkey": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
  "network": "signet",
  "counter_network": "monero_stagenet",
  "protocol_fee_bps": 0,
  "anti_griefing": {
    "read_rate_limit_per_min": 60,
    "quote_rate_limit_per_min": 20,
    "accept_rate_limit_per_min": 6,
    "firm_quote_ttl_secs": 30,
    "max_firm_quote_ttl_secs": 120,
    "lock_deadline_secs": 900,
    "max_concurrent_unpaid_locks_per_taker": 2,
    "max_global_unpaid_locks": 64,
    "bond_required": false,
    "bond_amount_sats": 0
  },
  "pairs": [
    {
      "pair_id": "BTC-XMR",
      "send_asset": "BTC",
      "receive_asset": "XMR",
      "min_send_atomic": 50000,
      "max_send_atomic": 5000000,
      "btc_min_confs": 1,
      "spread_bps": 35,
      "protocol_fee_bps": 0,
      "eta_seconds": 900
    }
  ]
}
```

### 4.2 `POST /v1/quote`

Requests an `"indicative"` or `"firm"` quote for a supported pair.

**Request:**
```json
{
  "pair_id": "BTC-XMR",
  "network": "signet",
  "counter_network": "monero_stagenet",
  "send_amount_atomic": 100000,
  "quote_kind": "firm",
  "taker_key": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
  "requested_ttl_secs": 30,
  "client_nonce": "0102030405060708090a0b0c0d0e0f10"
}
```

**Response (`200 OK`):**
```json
{
  "quote_id": "a1b2c3...64hex",
  "quote_kind": "firm",
  "pair_id": "BTC-XMR",
  "network": "signet",
  "counter_network": "monero_stagenet",
  "send_asset": "BTC",
  "receive_asset": "XMR",
  "send_amount_atomic": 100000,
  "receive_amount_atomic": 498250000000,
  "protocol_fee_bps": 0,
  "spread_vs_spot_bps": 35,
  "spot_price_num": 500000000000,
  "spot_price_den": 100000,
  "fee_breakdown": {
    "l1_miner_fee_sats": 1200,
    "l2_gas_fee_atomic": 0,
    "counter_chain_fee_atomic": 50000000,
    "maker_spread_atomic": 1750000000
  },
  "eta_seconds": 900,
  "refund_terms": {
    "worst_case_refund_cost_sats": 1800,
    "worst_case_counter_refund_cost_atomic": 50000000,
    "expiry_height": 250144,
    "expiry_timestamp": 1798400000,
    "btc_csv_blocks": 24,
    "counter_timelock_secs": 7200
  },
  "issued_at": 1798380000,
  "expires_at": 1798380030,
  "quote_ttl_secs": 30,
  "anti_griefing_bond": {
    "required": false,
    "bond_amount_sats": 0,
    "bond_asset": "BTC",
    "refund_condition": "ON_LOCK_OR_CLAIM",
    "forfeit_condition": "ON_UNPAID_EXPIRY"
  },
  "maker_xonly_pubkey": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
  "signature": "e90783...128hex"
}
```

#### Canonical Quote Signing Digest (`Mastercoin:RFQQuote:v1`)
For `"firm"` quotes, the maker signs the 32-byte digest:
```text
digest = SHA256(
  "Mastercoin:RFQQuote:v1"
  || quote_id[32]
  || quote_kind_u8 (0=indicative, 1=firm)
  || len_u16_be(pair_id) || pair_id
  || network_u8
  || counter_network_u8
  || send_amount_atomic_u64_be
  || receive_amount_atomic_u64_be
  || protocol_fee_bps_u16_be
  || spread_vs_spot_bps_i32_be
  || l1_miner_fee_sats_u64_be
  || l2_gas_fee_atomic_u64_be
  || counter_chain_fee_atomic_u64_be
  || maker_spread_atomic_u64_be
  || eta_seconds_u32_be
  || worst_case_refund_cost_sats_u64_be
  || worst_case_counter_refund_cost_atomic_u64_be
  || expiry_height_u32_be
  || expiry_timestamp_u64_be
  || btc_csv_blocks_u32_be
  || counter_timelock_secs_u64_be
  || issued_at_u64_be
  || expires_at_u64_be
  || bond_required_u8
  || bond_amount_sats_u64_be
  || maker_xonly_pubkey[32]
)
```
The signature is a 64-byte BIP-340 Schnorr signature verified against `maker_xonly_pubkey`. Takers MUST independently verify this signature before locking funds.

### 4.3 `POST /v1/accept`

Accepts a previously issued, unexpired `"firm"` quote and reserves an unpaid-lock slot.

**Request:**
```json
{
  "quote_id": "a1b2c3...64hex",
  "network": "signet",
  "counter_network": "monero_stagenet",
  "taker_key": "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
  "swap_commitment_hex": "f9308a...64hex",
  "bond_proof": null
}
```

When `anti_griefing_bond.required == true`, `bond_proof` MUST be supplied:
```json
{
  "bond_id": "9f8e7d...64hex",
  "bond_amount_sats": 10000,
  "bond_commitment_hex": "112233...64hex"
}
```

**Response (`201 Created`):**
```json
{
  "swap_id": "d4e5f6...64hex",
  "quote_id": "a1b2c3...64hex",
  "state": "Quoted",
  "network": "signet",
  "counter_network": "monero_stagenet",
  "lock_deadline_timestamp": 1798380900,
  "bond_status": "NotRequired"
}
```

### 4.4 `GET /v1/swap/{id}`

Returns the single-screen swap state and settlement/refund telemetry.

**Response (`200 OK`):**
```json
{
  "swap_id": "d4e5f6...64hex",
  "quote_id": "a1b2c3...64hex",
  "pair_id": "BTC-XMR",
  "network": "signet",
  "counter_network": "monero_stagenet",
  "state": "Confirmed",
  "send_amount_atomic": 100000,
  "receive_amount_atomic": 498250000000,
  "lock_txid": "aa11bb...64hex",
  "settlement_txid": null,
  "confirmations": 1,
  "required_confirmations": 1,
  "lock_deadline_timestamp": 1798380900,
  "expiry_height": 250144,
  "expiry_timestamp": 1798400000,
  "expired_unpaid": false,
  "bond_status": "NotRequired",
  "updated_at": 1798380320
}
```

---

## 5. WebSocket Transport (`/v1/ws`)

Makers MAY expose the identical schema over WebSocket (`/v1/ws`) for low-latency quote streaming and push state transitions. Every frame is a UTF-8 JSON object:

- **Client -> Maker:**
  - `{ "op": "get_pairs", "req_id": "..." }`
  - `{ "op": "quote", "req_id": "...", "payload": <QuoteRequest> }`
  - `{ "op": "accept", "req_id": "...", "payload": <AcceptRequest> }`
  - `{ "op": "subscribe_swap", "req_id": "...", "swap_id": "<64-hex>" }`
- **Maker -> Client:**
  - `{ "op": "pairs", "req_id": "...", "payload": <PairsResponse> }`
  - `{ "op": "quote", "req_id": "...", "payload": <SignedQuote> }`
  - `{ "op": "accept", "req_id": "...", "payload": <AcceptResponse> }`
  - `{ "op": "swap_update", "req_id": null, "payload": <SwapStatusView> }`
  - `{ "op": "error", "req_id": "...", "error": <RfqError> }`

All rate limits, quote TTLs, unpaid-lock caps, bond checks, and network isolation rules apply identically across HTTP and WebSocket connections.

---

## 6. Anti-Griefing Controls

| Control | Mechanism | Default | Hard Bound | Error Code |
| :--- | :--- | :--- | :--- | :--- |
| **Per-IP & Per-Key Rate Limits** | Sliding 60-second window per client IP **and** per `taker_key`, with separate read / quote / accept buckets. Bounded tracker table (`<= 4,096` keys) with stale eviction; fails closed if saturated. | 60 read / 20 quote / 6 accept per min | Configurable | `ERR_RATE_LIMITED` (`429`) |
| **Short Firm-Quote TTL** | Firm quotes expire quickly to cap free-option inventory risk. Requests exceeding `max_firm_quote_ttl_secs` are rejected. | `30 s` | `<= 120 s` | `ERR_QUOTE_TTL_EXCEEDED` (`400`), `ERR_QUOTE_EXPIRED` (`410`) |
| **Max Concurrent Unpaid Locks** | Caps how many `Quoted` (unfunded) swaps a single `taker_key` or IP may hold simultaneously, plus a global maker cap. Slots release immediately upon transitioning to `Locked` or expiring past `lock_deadline_timestamp`. | `2` / taker, `64` global | Configurable | `ERR_MAX_UNPAID_LOCKS_EXCEEDED` (`429`), `ERR_GLOBAL_LOCK_CAP_EXCEEDED` (`503`) |
| **Optional Refundable Anti-Griefing Bond** | When enabled, taker posts a refundable commitment bond (e.g., Lightning hold invoice or refundable Taproot bond). **100% refunded** when swap reaches `Claimed` (or maker-fault refund); **forfeited** only if taker abandons an accepted quote past `lock_deadline_timestamp` without locking. Strictly non-custodial; zero protocol toll. | Disabled on testnet; optional on mainnet | Exact integer sats | `ERR_BOND_REQUIRED` (`402`), `ERR_BOND_INVALID` (`400`) |
| **Strict Network Isolation** | Maker binds to one `(network, counter_network)` at startup. Cross-network pairings (e.g., BTC mainnet + XMR stagenet) are structurally forbidden at config load and on every request. | Fail-closed | Non-overridable | `ERR_NETWORK_MISMATCH` (`400`) |

---

## 7. Deterministic JSON Error Schema (Never Prose)

Every error response MUST follow this exact JSON object structure with **no free-form prose message field**:

```json
{
  "error": {
    "code": "ERR_MAX_UNPAID_LOCKS_EXCEEDED",
    "http_status": 429,
    "retry_after_secs": 30,
    "field": "taker_key"
  }
}
```

### Normative Error Code Registry

| Code | HTTP | Meaning |
| :--- | :--- | :--- |
| `ERR_INVALID_REQUEST` | `400` | Malformed JSON, missing required field, invalid hex length, or non-integer numeric value. |
| `ERR_UNSUPPORTED_PAIR` | `400` | Requested `pair_id` is not offered by this maker. |
| `ERR_NETWORK_MISMATCH` | `400` | Request `network`/`counter_network` does not match maker binding or mixes mainnet/testnet. |
| `ERR_AMOUNT_OUT_OF_RANGE` | `400` | `send_amount_atomic` is zero, below `min_send_atomic`, or above `max_send_atomic`. |
| `ERR_ZERO_PROTOCOL_FEE_VIOLATION` | `400` | Any non-zero `protocol_fee_bps` detected (`SWAP-INV-01`). |
| `ERR_INVALID_QUOTE_KIND` | `400` | Unknown `quote_kind` value (must be `"indicative"` or `"firm"`). |
| `ERR_QUOTE_TTL_EXCEEDED` | `400` | Requested TTL is zero or exceeds `max_firm_quote_ttl_secs`. |
| `ERR_QUOTE_NOT_FOUND` | `404` | `quote_id` does not exist on this maker. |
| `ERR_QUOTE_EXPIRED` | `410` | `now > quote.expires_at`. |
| `ERR_QUOTE_ALREADY_ACCEPTED` | `409` | Single-use firm quote was already accepted. |
| `ERR_INVALID_SIGNATURE` | `400` | BIP-340 Schnorr signature verification failed on a firm quote. |
| `ERR_INDICATIVE_QUOTE_NOT_ACCEPTABLE` | `400` | Client attempted `POST /v1/accept` on an `"indicative"` quote. |
| `ERR_RATE_LIMITED` | `429` | Per-IP or per-key sliding-window rate limit exceeded (`retry_after_secs` populated). |
| `ERR_MAX_UNPAID_LOCKS_EXCEEDED` | `429` | Taker reached `max_concurrent_unpaid_locks_per_taker`. |
| `ERR_GLOBAL_LOCK_CAP_EXCEEDED` | `503` | Maker reached `max_global_unpaid_locks`. |
| `ERR_BOND_REQUIRED` | `402` | Maker requires an anti-griefing bond and `bond_proof` was omitted. |
| `ERR_BOND_INVALID` | `400` | Supplied `bond_proof` is underfunded, malformed, or fails commitment validation. |
| `ERR_SWAP_NOT_FOUND` | `404` | `swap_id` does not exist. |
| `ERR_INVALID_STATE_TRANSITION` | `409` | Requested transition violates `Quoted -> Locked -> Confirmed -> Claimed | Refunded`. |
| `ERR_TIMELOCK_SAFETY_VIOLATION` | `400` | Timelock or confirmation parameters violate `SWAP-INV-03` / `SWAP-INV-06`. |
| `ERR_INTERNAL_OVERFLOW` | `500` | Checked integer arithmetic overflow during pricing or fee computation. |

---

## 8. Reference Implementation

The zero-dependency Rust schema, BIP-340 quote signer/verifier, anti-griefing maker engine, deterministic JSON codec, and adversarial test suite live in:

- `rust/crates/mastercoin-swap/src/rfq.rs`

Run unit and adversarial tests with:
```bash
cargo test --manifest-path rust/Cargo.toml -p mastercoin-swap rfq
```
