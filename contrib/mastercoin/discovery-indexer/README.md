# Mastercoin Discovery Indexer

A regional / vertical, sharded HTTP/JSON search indexer for Mastercoin
merchant catalogs. Python 3 stdlib only — zero external dependencies.
It indexes signed merchant listings but **trusts nothing**: it returns
raw signed listing objects plus highest-revision tombstones so every
client verifies signatures, GTIN routing and Merkle roots locally.

## Components

| File | Role |
|---|---|
| `catalog_crawler.py` | Parses/validates `.well-known/mastercoin-catalog.json` manifests and item feeds: strict SSRF guard (no HTTP redirects, DNS resolution & IP pinning, strict lowercase public DNS labels, no userinfo/path traversal, explicit `.onion:port`), canonical bounds, GS1 Mod-10 GTIN-14 shard bucket, ZIP-3/geohash validation, RFC 9162 domain-separated Merkle verification, origin-bound monotonic revision tracking. |
| `indexer_node.py` | `DiscoveryIndexerServer(ThreadingHTTPServer)`: `GET /api/v1/announce`, `POST /api/v1/ingest`, `POST /api/v1/query`. |
| `test_discovery_indexer.py` | `unittest` suite (SSRF/redirects/DNS pinning, GS1 GTIN-14, RFC 9162 Merkle, origin hijack, cross-seller isolation, PoW anti-replay, atomic manifest rollback, HTTP/1.1 anti-smuggling, saturation 503, CSRF/auth, teardown). |

## Running

```sh
# Local (loopback, no token needed for ingest in dev mode):
python3 contrib/mastercoin/discovery-indexer/indexer_node.py --host 127.0.0.1 --port 8765

# Public / regional deployment — ALWAYS set an admin token. A
# non-loopback bind (including "" or 0.0.0.0) without --admin-token is
# fail-closed read-only (announce + query only, ingest returns 403):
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
`{"tombstones": [{"type":"SoldOut"|"Delisted","seller":"...","listing_id":"...","revision":N}]}`.
Rules:
- Manifests require `version == 1`, monotonic `revision` per
  `merchant_pubkey`, origin-to-merchant binding (preventing cross-merchant
  origin hijacks), `1 <= item_count <= 10000`, valid RFC 9162 Merkle root,
  and two-phase atomic ingestion (all items validated before any state mutates).
- Listings and tombstones are keyed by composite `(seller, listing_id)`.
- Unverified sellers are capped at `MAX_UNVERIFIED_PER_SELLER = 3` active
  listings and must present a fresh, unconsumed domain-separated PoW stamp
  (`Mastercoin/DiscoveryPoW/v1\0`) on both creates and updates; sellers in
  the server-bound trusted set are exempt.
- Tombstones require valid `seller`, `listing_id`, and monotonic `revision`
  (`>=` any active listing revision), and suppress resurrection at `<=`
  the tombstone revision.

### `POST /api/v1/query`
Filters: `keyword`, `category`, `seller`, `zip3` (strict `\A[0-9]{3}\Z`),
`geohash` (lowercase base32, 3–6 chars, prefix match), `gtin14` (GS1 Mod-10),
`max_price_atomic` (exact integer `1..=9223372036854775807`),
`limit` (clamped to ≤ 100). Response returns deep copies:
`{"results": [raw signed listings], "tombstones": [...], "count": N}`.

## Sharding

GTIN-14 shard bucket (0–255), identical everywhere:

```
SHA256(b"Mastercoin/GtinShard/v1\0" + gtin14.encode("ascii"))[0]
```

## Security model

- **Crawler/SSRF:** HTTP redirects completely disabled (`SsrfError` on any
  3xx); all DNS results from `socket.getaddrinfo` validated against
  private/RFC1918, loopback, link-local, CGNAT (`100.64.0.0/10`), IPv6 ULA,
  IPv4-mapped IPv6, multicast, reserved, and unspecified ranges with pinned
  socket connections; only `https://` strict lowercase public DNS FQDNs
  (alphabetic TLD blocking hex/octal/decimal/short IPv4 literals and local
  suffixes) or 56-char lowercase base32 Tor v3 `.onion:<port>` (explicit
  canonical port required); no userinfo (`@`), no traversal, path restricted
  to `/.well-known/mastercoin-catalog.json` or
  `/.well-known/mastercoin-catalog/<name>.json`. Manifests capped at
  `MAX_MANIFEST_BYTES = 262144`, `MAX_JSON_DEPTH = 16`, `allow_nan=False`,
  no control characters, strict non-bool integer validation.
- **HTTP:** `BoundedSemaphore(32)` acquired in `process_request` before
  thread creation (raw `503 Service Unavailable` + `Connection: close` on
  saturation), 5 s socket timeout, `Connection: close` + `close_connection = True`
  on every error response (blocking HTTP/1.1 keep-alive smuggling), security
  headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`), negative/signed/duplicate `Content-Length`
  rejected, missing → `411`, `Transfer-Encoding` rejected, `MAX_BODY_BYTES = 65536`
  → `413`, `application/json` (optional `charset=utf-8`) → `415`, strict
  same-origin `Host`/`Origin`/`Sec-Fetch-Site` CSRF checks, UTF-8 bytes
  `hmac.compare_digest` for `--admin-token`, and bounded state collections
  protected by `RLock`.

## Tests

```sh
python3 -W error::ResourceWarning -m unittest -v \
  contrib/mastercoin/discovery-indexer/test_discovery_indexer.py
python3 contrib/mastercoin/tools/skeptic_verify.py --no-cargo
```

Refs #70, #806.
