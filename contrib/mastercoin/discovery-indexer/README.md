# Mastercoin Discovery Indexer

A regional / vertical, sharded HTTP/JSON search indexer for Mastercoin
merchant catalogs. Python 3 stdlib only — zero external dependencies.
It indexes signed merchant listings but **trusts nothing**: it returns
raw signed listing objects plus highest-revision tombstones so every
client verifies signatures, GTIN routing and Merkle roots locally.

## Components

| File | Role |
|---|---|
| `catalog_crawler.py` | Parses/validates `.well-known/mastercoin-catalog.json` manifests and item feeds: strict SSRF guard, canonical bounds, GTIN-14 shard bucket, ZIP-3/geohash validation, Merkle-root verification, monotonic revision per `merchant_pubkey`. |
| `indexer_node.py` | `DiscoveryIndexerServer(ThreadingHTTPServer)`: `GET /api/v1/announce`, `POST /api/v1/ingest`, `POST /api/v1/query`. |
| `test_discovery_indexer.py` | `unittest` suite (SSRF, manifest, sharding, tombstones, quota/PoW, HTTP framing/CSRF/auth/concurrency, teardown). |

## Running

```sh
# Local (loopback, no token needed for ingest in dev mode):
python3 contrib/mastercoin/discovery-indexer/indexer_node.py --host 127.0.0.1 --port 8765

# Public / regional deployment — ALWAYS set an admin token. A
# non-loopback bind without --admin-token is fail-closed read-only
# (announce + query only, ingest returns 403):
python3 contrib/mastercoin/discovery-indexer/indexer_node.py \
  --host 0.0.0.0 --port 8765 --admin-token "$DISCOVERY_ADMIN_TOKEN"
```

Run a node per region or vertical: pick the shards / ZIP-3 prefixes /
categories you serve, advertise them via `supported_shards`, and let
clients fan out across indexers. Indexers are interchangeable and
disposable — authoritative state is the merchants' signed catalogs.

## API

### `GET /api/v1/announce`
Returns a `RelayAnnouncement`: `supported_shards`,
`max_results_per_query` (100), `curator_fee_bps` (≤ 250), and zero
paid ad slots (`paid_ad_slots: 0`). Ranking is never for sale.

### `POST /api/v1/ingest` (admin-token required when set)
Body shapes (any combination): `{"manifest": {...}}`,
`{"listings": [...]}`, `{"listing": {...}}`,
`{"tombstones": [{"type":"SoldOut"|"Delisted","listing_id":"...","revision":N}]}`.
Rules: manifests need `version == 1`, monotonic `revision` per
`merchant_pubkey`, `1 <= item_count <= 10000`, valid Merkle root.
Unverified sellers are capped at `MAX_UNVERIFIED_PER_SELLER = 3`
active listings and must present a proof-of-work `pow_nonce`
(admission check in `indexer_node.verify_pow`); sellers in the
server-bound trusted set are exempt. Tombstones converge by highest
revision and suppress listings at or below that revision.

### `POST /api/v1/query`
Filters: `keyword`, `category`, `zip3` (strict `\A[0-9]{3}\Z`),
`geohash` (lowercase base32, 3–6 chars, prefix match), `gtin14`,
`max_price_atomic` (exact integer `1..=9223372036854775807`),
`limit` (clamped to ≤ 100). Response:
`{"results": [raw signed listings], "tombstones": [...], "count": N}`.

## Sharding

GTIN-14 shard bucket (0–255), identical everywhere:

```
SHA256(b"Mastercoin/GtinShard/v1\0" + gtin14.encode())[0]
```

## Security model

- **Crawler/SSRF:** only `https://` clearnet FQDNs (raw IP literals —
  RFC1918, loopback, link-local, CGNAT, IPv6 ULA — rejected) or
  56-char lowercase base32 Tor v3 `.onion[:port]`. Loopback IPs only
  with explicit `allow_loopback_for_tests=True`. Manifests capped at
  `MAX_MANIFEST_BYTES = 262144`, `allow_nan=False`, no bool/non-finite
  numbers, no control characters.
- **HTTP:** negative/signed/duplicate `Content-Length` rejected,
  missing → `411`, `Transfer-Encoding` rejected, body cap
  `MAX_BODY_BYTES = 65536` → `413`, 5 s socket timeout, 
  `BoundedSemaphore(32)` → `503`, `RLock` on all state, exact
  `Content-Type: application/json` → `415`, same-origin
  `Origin`/`Sec-Fetch-Site` CSRF checks on mutating endpoints, and
  `--admin-token` compared with `hmac.compare_digest`.

## Tests

```sh
python3 -W error::ResourceWarning -m unittest -v \
  contrib/mastercoin/discovery-indexer/test_discovery_indexer.py
python3 contrib/mastercoin/tools/skeptic_verify.py --no-cargo
```

Refs #70, #806.
