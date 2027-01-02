# Unified Mastercoin Commerce E2E Harness & Local Demo Runner

Zero-dependency end-to-end integration test suite and local demo runner
exercising the merged Wave 1–5 Mastercoin Commerce components together using
**100% Python 3 stdlib** + **Node.js 22 built-ins**.

## Architecture

```text
+-------------------------------------------------------------------------+
| Stage 1: Merchant Bridge (contrib/mastercoin/merchant-bridge/)          |
|   Shopify CSV -> universal_offers.json + pos_feed.json (ZIP-3 only)     |
|               -> canonical mastercoin-draft://pay?...&cs=<4B> URIs      |
|               -> .well-known/mastercoin-catalog.json (RFC 9162 Merkle)  |
+------------------------------------+------------------------------------+
                                     | Loopback HTTP (127.0.0.1:<ephemeral>)
                                     v
+-------------------------------------------------------------------------+
| Stage 2: Discovery Indexer (contrib/mastercoin/discovery-indexer/)      |
|   catalog_crawler.fetch_manifest() -> SSRF guard + RFC 9162 Merkle      |
|   DiscoveryIndexerServer:                                               |
|     GET  /api/v1/announce -> paid_ad_slots == 0                         |
|     POST /api/v1/ingest   -> atomic manifest ingest + SoldOut tombstone |
|     POST /api/v1/query    -> GTIN-14 shard, ZIP-3, max_price_atomic     |
+------------------------------------+------------------------------------+
                                     | Multi-indexer scatter-gather
                                     v
+-------------------------------------------------------------------------+
| Stage 4: Classifieds Engine (web/mastercoin-classifieds/                |
|                              classifieds_engine.mjs via Node.js 22)     |
|   - Pure-JS secp256k1 ECDSA verification of listings & tombstones       |
|   - Composite (sellerPubkey, listingId) keying (no cross-seller clash)  |
|   - Irrevocable tombstone suppression + rogue-indexer quarantine        |
|   - Doorstep delivery QR custody claim verification                     |
+------------------------------------+------------------------------------+
                                     | Blind-shipping fulfillment & returns
                                     v
+-------------------------------------------------------------------------+
| Stage 3: 3PL / Retail Hub Kit (contrib/mastercoin/3pl-hub-kit/)         |
|   HubHTTPServer + return_intake.py:                                     |
|     POST /register -> operator pubkey, SLA bond, origin_zip3, cutoff    |
|     POST /stock    -> warehouse-inspected stock + blind-ship depletion  |
|     POST /dispatch -> on-time SLA scorecard ("Fast & Verified" badge)   |
|     POST /returns  -> weight-tolerance intake + HMAC-SHA256 receipt MAC |
+-------------------------------------------------------------------------+
```

## Quickstart

Run the local end-to-end demo (spins up ephemeral loopback HTTP servers, runs
all 4 stages, tears down cleanly):

```sh
python3 contrib/mastercoin/commerce-e2e/run_commerce_e2e.py
# Full JSON summary:
python3 contrib/mastercoin/commerce-e2e/run_commerce_e2e.py --json
```

Run the full E2E + adversarial test suite:

```sh
python3 -m pytest contrib/mastercoin/commerce-e2e/ -v
# Or pure stdlib unittest with ResourceWarning as error:
python3 -W error::ResourceWarning -m unittest discover -s contrib/mastercoin/commerce-e2e -v
```

## What the E2E Suite Proves

### Happy-Path Cross-Component Guarantees
- **Catalog & Checkout Draft Parity:** `merchant_bridge.convert()` produces
  GS1-validated GTIN-14 offers, PII-free ZIP-3 POS feeds, and canonical
  `mastercoin-draft://pay?` URIs verified by `verify_draft_pay_uri()`.
- **Authenticated Crawling & Zero-Ad Discovery:** Loopback HTTP serving of
  `/.well-known/mastercoin-catalog.json` passes `catalog_crawler.fetch_manifest()`
  (RFC 9162 Merkle root + monotonic revision tracking), ingests atomically into
  `DiscoveryIndexerServer`, routes by deterministic GTIN-14 shard bucket, and
  enforces `paid_ad_slots == 0`.
- **Blind Shipping, SLA & Custody Proof:** `HubHTTPServer` tracks inventory and
  fulfillment strictly by SKU, weight, and `zip3`/`origin_zip3` (zero buyer
  street-address PII), awards/revokes the `Fast & Verified` SLA badge, produces
  a deterministic custody `state_digest` + Doorstep delivery QR, and issues
  HMAC-SHA256 authenticated return receipts.
- **Multi-Indexer Frontend Convergence:** `classifieds_engine.mjs` merges
  responses from multiple indexers under composite `(sellerPubkey, listingId)`
  keys, deduplicates honest mirrors, enforces irrevocable seller-signed
  tombstones, and quarantines rogue indexers.

### Adversarial Negative Cases
- **Tampered Catalog / Merkle Mismatch:** Modifying any catalog item after
  computing `merkle_root` fails `fetch_manifest()` and rolls back
  `IndexerState.ingest_manifest()` atomically (zero state mutated).
- **Tampered Listing Signature & Forged Tombstone:** Price tampering or a
  wrong-key tombstone fails secp256k1 verification and quarantines the rogue
  indexer (`forged-signature-or-tampered-price`, `forged-tombstone`).
- **SSRF, Redirects, Origin Hijack & CSRF:** Private/loopback/metadata URLs,
  HTTP 302 redirects, cross-origin `catalog_url` mismatches, cross-merchant
  origin hijacks, and cross-site `Origin`/`Sec-Fetch-Site` POSTs are rejected.
- **Tombstone Resurrection Attempt:** Re-ingesting a tombstoned listing at
  `revision <= tombstone.revision` fails in `IndexerState` without affecting
  other sellers using the same `listing_id`; in `classifieds_engine.mjs`,
  both stale and higher-revision resurrection attempts are suppressed and
  quarantined.
- **Invalid / Injected `mastercoin-draft://pay?` URIs:** Tampered amounts, bad
  checksums, duplicate/injected parameters, fragments, extra `?`, out-of-order
  keys, `sig=` in drafts, wrong scheme, control characters, and non-ASCII are
  all rejected.
- **Unauthorized 3PL State Transitions:** Missing/wrong admin tokens (401),
  pre-registration stock/dispatch mutations (400), operator pubkey hijack
  (400), negative stock depletion (400), brick-in-box weight mismatch
  (`rejected_weight_mismatch`), tampered return receipt MACs, and duplicate
  `(sku, serial)` return replays (400) all fail closed.

## Cross-Language Commerce -> `DCAN` v1 Settlement E2E (`regtest_commerce_dcan_e2e.py`)

Connects the 4-stage local Commerce E2E above to real compiled Rust `mastercoin-tx`
signing/verification and loopback JSON-RPC confirmation (both Omni Class C Type 0
`SimpleSend` payment and Type 200 `AnyData` 75-byte `DCAN` v1 ownership/warranty
transfer anchor):

```sh
# 1. Build real Rust mastercoin-tx binary:
cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-tx

# 2. Run in auto mode (uses omnicored -regtest if present, else simulated loopback RPC):
python3 contrib/mastercoin/commerce-e2e/regtest_commerce_dcan_e2e.py --mode simulated --json

# 3. Run against a live omnicored -regtest daemon:
python3 contrib/mastercoin/commerce-e2e/regtest_commerce_dcan_e2e.py \
  --mode regtest --omnicored ./src/omnicored --json

# 4. Run all commerce-e2e unit tests with ResourceWarning as error:
python3 -W error::ResourceWarning -m unittest discover -s contrib/mastercoin/commerce-e2e -v
```

