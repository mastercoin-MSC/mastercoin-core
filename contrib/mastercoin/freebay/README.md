# Freebay — Self-Hostable Sovereign P2P Marketplace

Freebay is a sovereign, self-hostable P2P marketplace frontend plus a
zero-dependency Python directory/mirror node. It never custodies funds:
it lists, ranks by Web-of-Trust (WoT), and exports — settlement happens
wallet-to-wallet via canonical `mastercoin://pay?...` / `mastercoin://escrow?...`
commerce links and scannable ISO/IEC 18004 QR codes. There are **zero paid
promoted slots**; search order is deterministic WoT ranking (trust
descending, then price, then age).

Refs: #70 (product direction), #806 (this app).

## 60-second start (local / clearnet on your own box)

Requirements: Python 3.9+ (standard library only — no `pip install`, ever).

```sh
cd contrib/mastercoin/freebay
python3 freebay_node.py --bind 127.0.0.1 --port 8788 --admin-token "$FREEBAY_ADMIN_TOKEN"
# open http://127.0.0.1:8788/
```

That's it. The node serves `index.html`/`styles.css`/`app.js` and the JSON
API on the same origin (`default-src 'self'; frame-ancestors 'none'; form-action 'self'`
CSP, `X-Frame-Options: DENY`, `nosniff`).

## Security & Authentication Model

- **Operator admin token (`--admin-token` / `FREEBAY_ADMIN_TOKEN`):**
  Destructive and trust-mutating endpoints (`/api/v1/sellers/verify`,
  `/api/v1/sellers/revoke`, `/api/v1/listings/update`) require a configured
  operator token supplied via `X-Freebay-Admin-Token: <token>` (or
  `Authorization: Bearer <token>`), verified in constant time with
  `hmac.compare_digest`. Without `--admin-token`, admin endpoints fail closed
  (`403 admin_auth_not_configured`).
- **No self-asserted trust or verification:** Unauthenticated `POST /api/v1/listings`
  cannot set `seller_verified: true` or overwrite `seller_trust` (`403`). All
  unverified sellers obey `MAX_UNVERIFIED_LISTINGS_PER_SELLER = 3` until an
  operator verifies them via `/api/v1/sellers/verify`.
- **Non-loopback read-only default:** Binding to any non-loopback address (e.g.
  `--bind 0.0.0.0`) **without** `--admin-token` automatically starts the node in
  read-only mirror mode (`403 read_only_mode` on all mutating endpoints; search,
  listing reads, CSV export, and static UI remain available). You can also pass
  `--read-only` explicitly.
- **Localhost CSRF protection:** All `POST` endpoints strictly require
  `Content-Type: application/json` (`415` otherwise) and reject cross-origin
  `Origin` or `Sec-Fetch-Site` headers (`403`).
- **Authoritative server clock:** Auction deadlines and final-300s anti-snipe
  extensions always use the node's own clock — client-supplied timestamps are
  ignored.
- **DoS & input bounds:** `Content-Length` is strictly validated (`0..=65536`;
  negative/malformed -> `400`, missing -> `411`, `Transfer-Encoding` -> `400`,
  oversized -> `413`), sockets enforce a 5s timeout with bounded concurrent
  handlers (`503` when saturated), JSON rejects `NaN`/`Infinity`, and memory is
  capped (`MAX_TOTAL_LISTINGS = 1024`, `MAX_BIDS_PER_LISTING = 256`, bounded
  field lengths, control characters rejected in IDs/titles/sellers).

For a LAN/clearnet host you operate yourself, put your own TLS/reverse-proxy in
front and supply a strong `--admin-token` (or omit it for a public read-only
mirror):

```sh
python3 freebay_node.py --bind 0.0.0.0 --port 8788                           # read-only mirror
python3 freebay_node.py --bind 0.0.0.0 --port 8788 --admin-token "<secret>"  # operator-authenticated
```

## Tor `.onion` hidden service (recommended for sellers)

Keep the node on loopback and let Tor publish it. In `torrc`:

```
HiddenServiceDir /var/lib/tor/freebay/
HiddenServicePort 80 127.0.0.1:8788
```

Restart Tor, then read your address:

```sh
cat /var/lib/tor/freebay/hostname   # e.g. <56-char>.onion
python3 freebay_node.py --bind 127.0.0.1 --port 8788 --admin-token "<secret>"
```

Share the `.onion` URL. No domain, no certificate, no hosting account —
and if one mirror is deplatformed, anyone can re-host the same static
files + node and import Storefront Passports exported from the UI.

## API (`/api/v1`)

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/api/v1/health` | Public | liveness, limits, `read_only` & `admin_auth_configured` flags |
| GET | `/api/v1/listings` | Public | list all listings in deterministic order |
| POST | `/api/v1/listings` | Writable | create listing (unverified cap: 3 active; cannot self-assert verified/trust) |
| POST | `/api/v1/listings/update` | Admin token | monotonic tombstones: `SoldOut` / `Delisted` only, never back to Active |
| POST | `/api/v1/auctions/bid` | Writable | seller self-bids rejected; final-300s bids extend `+300s` (server clock) |
| POST | `/api/v1/search` | Public | WoT-ranked deterministic order, revoked sellers excluded, `promoted: []` always |
| POST | `/api/v1/sellers/verify` | Admin token | mark a seller verified/unverified and optionally set server trust score |
| POST | `/api/v1/sellers/revoke` | Admin token | mark a seller revoked (blocked from publishing + search) |
| GET | `/api/v1/export/csv` | Public | CPA CSV, formula-injection-safe (collapses control/newline whitespace, prefixes `'`) |

Limits: HTTP bodies are capped at 65,536 bytes (`413` beyond that);
amounts are canonical integers in `1..=9223372036854775807` atomic units.
The frontend does exact 8-decimal math with `BigInt` — no floating point —
and builds canonical `mastercoin://pay?...&cs=...` / `mastercoin://escrow?...&cs=...`
URIs matching `rust/crates/mastercoin-escrow/src/commerce_link.rs` with real
ISO/IEC 18004 Level-M QR SVG codes (4-module quiet zone).

## Tests

```sh
python3 -m unittest -v contrib/mastercoin/freebay/test_freebay_node.py
node --check contrib/mastercoin/freebay/app.js
node --test contrib/mastercoin/freebay/test_freebay_ui.mjs
```

State is in-memory (a directory/mirror, not a ledger); restarting the
node clears listings. Mirror operators can re-seed from CSV/passports.
