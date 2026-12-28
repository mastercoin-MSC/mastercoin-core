# Freebay — Self-Hostable Sovereign P2P Marketplace

Freebay is a sovereign, self-hostable P2P marketplace frontend plus a
zero-dependency Python directory/mirror node. It never custodies funds:
it lists, ranks by Web-of-Trust (WoT), and exports — settlement happens
wallet-to-wallet. There are **zero paid promoted slots**; search order is
deterministic WoT ranking (trust descending, then price, then age).

Refs: #70 (product direction), #806 (this app).

## 60-second start (local / clearnet on your own box)

Requirements: Python 3.9+ (standard library only — no `pip install`, ever).

```sh
cd contrib/mastercoin/freebay
python3 freebay_node.py --bind 127.0.0.1 --port 8788
# open http://127.0.0.1:8788/
```

That's it. The node serves `index.html`/`styles.css`/`app.js` and the JSON
API on the same origin (`default-src 'self'` CSP, `nosniff`).

For a LAN/clearnet host you operate yourself, bind the address you intend
to expose and put your own TLS/reverse-proxy in front if you need HTTPS:

```sh
python3 freebay_node.py --bind 0.0.0.0 --port 8788   # your host, your risk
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
python3 freebay_node.py --bind 127.0.0.1 --port 8788
```

Share the `.onion` URL. No domain, no certificate, no hosting account —
and if one mirror is deplatformed, anyone can re-host the same static
files + node and import Storefront Passports exported from the UI.

## API (`/api/v1`)

| Method | Path | Notes |
|---|---|---|
| GET | `/api/v1/health` | liveness + limits |
| GET/POST | `/api/v1/listings` | list / create (unverified cap: 3 active per seller) |
| POST | `/api/v1/listings/update` | monotonic tombstones: `SoldOut` / `Delisted` only, never back to Active |
| POST | `/api/v1/auctions/bid` | seller self-bids rejected; final-300s bids extend `+300s` |
| POST | `/api/v1/search` | WoT-ranked deterministic order, revoked sellers excluded, `promoted: []` always |
| POST | `/api/v1/sellers/revoke` | mark a seller revoked (blocked from publishing + search) |
| GET | `/api/v1/export/csv` | CPA CSV, formula-injection-safe (incl. leading-newline `\n=CMD`) |

Limits: HTTP bodies are capped at 65,536 bytes (`413` beyond that);
amounts are canonical integers in `1..=9223372036854775807` atomic units.
The frontend does exact 8-decimal math with `BigInt` — no floating point.

## Tests

```sh
python3 -m unittest contrib/mastercoin/freebay/test_freebay_node.py
node --check contrib/mastercoin/freebay/app.js
node --test contrib/mastercoin/freebay/test_freebay_ui.mjs
```

State is in-memory (a directory/mirror, not a ledger); restarting the
node clears listings. Mirror operators can re-seed from CSV/passports.
