# Mastercoin Recurring Subscriptions, Membership & Creator Patronage

Zero-dependency web application for non-custodial recurring subscriptions, memberships, and creator patronage on Mastercoin / Omni Layer.

## Protocol Parity

All bounds, domain separation tags, and non-custodial invariants mirror the merged Rust implementation in `rust/crates/mastercoin-escrow/src/subscriptions.rs`:

- **Zero merchant pull custody:** Every recurring charge is evaluated locally against `maxPerPeriodAtomic`, `maxLifetimeAtomic`, billing window (`startUnix + periodIndex * periodSeconds`), expiration, anti-replay `settledPeriods`, and active/paused/cancelled state.
- **0% protocol fee invariant:** `PROTOCOL_FEE_BPS === 0n` is enforced in plan validation, mandate creation, renewal authorization, pro-rata refund math, and `mastercoin-draft://pay?` URI parsing.
- **Exact `BigInt` atomic integer math:** All token quantities (`1..=9223372036854775807n`), MRR/ARR projections, and pro-rata refunds use exact `BigInt` arithmetic with strict conservation (`creatorEarnedAtomic + subscriberRefundAtomic === cycleAmountAtomic`).
- **Address hygiene:** Rejects retired/internal prefixes (`mscp1`, `smscp1`, `tmscp1`, `rmscp1`, `mscq1`, `mscpool1`, etc.), `ExodusAddress`, and mainnet native SegWit/Taproot recipients (`bc1...`).
- **1-click irrevocable revocation:** Permanently transitions a mandate to `cancelled`, computes any applicable pro-rata refund, and issues an offline-verifiable SHA-256 cancellation receipt. Cancelled mandates cannot be paused, resumed, or recharged.

## Files

- `subscriptions_engine.mjs` — Pure ESM core engine (`createSubscriptionPlan`, `createSubscriberMandate`, `computeSpendCapSummary`, `generateRenewalSchedule`, `authorizeRenewalCharge`, `calculateProRataRefund`, `revokeMandateWithReceipt`, `verifyCancellationReceipt`, `buildMandateDraftUri`, `parseMandateDraftUri`, `computeCreatorMrrSummary`, `exportMandatesCsv`, `SubscriptionBook`).
- `index.html`, `styles.css`, `app.js` — Strict-CSP Sapphire Teal UI with **Creator Studio** and **Subscriber Vault** views, zero `innerHTML`, zero inline scripts/styles, and formula-safe CSV export.
- `tests/subscriptions_engine.test.mjs` — `node --test` suite covering happy paths, Rust protocol bounds parity, adversarial edge cases, and static security hygiene.

## Security Model

- Strict CSP: `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'`
- Zero npm/CDN dependencies
- DOM construction via `document.createElement` and `textContent` only (no `innerHTML` or inline `.style` mutations)
- Spreadsheet formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`) on CSV export

## Running Tests

```sh
node --test web/mastercoin-subscriptions/tests/subscriptions_engine.test.mjs
```

## Serving Locally

Serve the directory over any static HTTP server (so ES modules load cleanly under strict CSP):

```sh
python3 -m http.server 8080 --directory web/mastercoin-subscriptions
```
