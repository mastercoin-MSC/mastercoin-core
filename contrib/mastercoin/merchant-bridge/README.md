# Merchant Bridge — leave Amazon / eBay / Google Shopping ads in 5 minutes

Convert your existing product catalog into 0%-fee Mastercoin Commerce
artifacts. No account, no ad spend, no new catalog to maintain: export from
the platform you already use, run one stdlib-only Python command, publish
the output. Settlement is wallet-to-wallet via seller-signed `mastercoin://pay`
links; this tool emits unsigned `mastercoin-draft://pay` drafts, never
custodies funds, and never phones home.

Refs: #70 (product direction), #806 (Freebay storefront).

## 1. Export (2 minutes)

| Platform | Export |
|---|---|
| Shopify | Products → Export → CSV (`Handle, Title, Body (HTML), Variant SKU, Variant Barcode, Variant Price, Variant Inventory Qty, Status`) |
| WooCommerce | Products → Export (`SKU, Name, Short description, Regular price, Sale price, Stock, GTIN/UPC/EAN/ISBN, Categories`) |
| Square | Item Library → Export (`Token, Item Name, Description, SKU, GTIN, Price, Current Quantity, Location Name`) |
| Google Merchant Center | Products feed TSV (`id, title, description, price, availability, gtin, mpn, brand, condition`) |

You need a valid non-zero barcode (GTIN/UPC/EAN/ISBN) per product — the same
one Google already requires. Rows with an all-zero GTIN, bad GS1 check digit,
unsupported non-USD currency, invalid price, or malformed stock quantity are
recorded in `validation_report.json` with their exact source CSV line number,
never silently guessed or rounded.

## 2. Convert (1 minute)

Requires Python 3.12, standard library only — nothing to `pip install`.

```sh
python3 contrib/mastercoin/merchant-bridge/merchant_bridge.py \
  --format shopify --input products.csv --out-dir out/ \
  --zip3 902 --same-day-cutoff-hour 14 --seller your-shop-name
# --format woocommerce|square|gmc for the other exporters
```

Outputs in `out/`:

- `universal_offers.json` / `universal_offers.csv` — canonical offers:
  GS1-validated 14-digit `gtin14` (all-zero GTINs rejected), exact integer
  USD `price_atomic` (cents, parsed via pure integer arithmetic with zero
  float/Decimal rounding; range `1..9223372036854775807`; foreign currencies
  such as `EUR`/`GBP`/`CAD`/`AUD`/`£`/`€` explicitly rejected), normalized
  lowercase ASCII `[a-z0-9_-]` category slugs, explicit unsigned-draft flags
  (`"signed": false, "is_draft": true`), and an unsigned
  `mastercoin-draft://pay?pk=...&asset=...&amt=...&net=...&rails=...&exp=...&memo=...&cs=...`
  URI matching the canonical parameter order, token rules, `MAX_URI_LEN = 2048`,
  and 4-byte `cs` checksum of `commerce_link.rs`
  (`SHA256("Mastercoin:CommerceLinkCS:v1\0" || payload)[:4]`, with
  `memo = SHA256(gtin14 + ":" + sku)`). Draft URIs use the distinct
  `mastercoin-draft://pay?` scheme and default to an all-zero placeholder `pk`
  and `exp=1` sentinel so they can never be mistaken for a signed
  `mastercoin://pay?` invoice; sign the final link with your seller key and
  real expiry before publishing.
- `pos_feed.json` — Decentralized Prime local-pickup feed: only strict
  3-ASCII-digit `zip3`, integer `same_day_cutoff_hour` (`0..23`), and
  `stock_qty`. No street address or location name ever leaves your machine.
- `freebay_bundle.json` — active in-stock listings ready for your Freebay
  node (out-of-stock offers are skipped instead of promoted to `quantity: 1`,
  and listing `id`s are deduplicated deterministically so SKUs like `SKU/1`
  and `SKU:1` never collide with `409 listing_exists`).
- `validation_report.json` — accepted/rejected counts and per-row error
  reasons with exact source CSV line numbers.

Safety built in: bounded 10 MiB file read (`fh.read(MAX_IMPORT_BYTES + 1)`) /
10,000-row caps, HTML stripped to plain text, spreadsheet formula-injection
(`=`, `+`, `-`, `@`, `|`, `%`, including leading Unicode `C*` format/control
chars such as `\ufeff` and `\u200b`) neutralized in CSV output,
`allow_nan=False` JSON, strict ASCII validation on prices/GTINs/ZIP-3/stock,
and per-row error resilience.

## 3. Publish (2 minutes)

```sh
cd contrib/mastercoin/freebay
python3 freebay_node.py --bind 127.0.0.1 --port 8788 --admin-token "<secret>"
# POST each listing in freebay_bundle.json to /api/v1/listings,
# or import them with your own script against FreebayStore.create_listing.
```

> **Note on Freebay Sybil cap:** `contrib/mastercoin/freebay/freebay_node.py`
> enforces `MAX_UNVERIFIED_LISTINGS_PER_SELLER = 3` (`403 sybil_cap_exceeded`)
> for unverified sellers. When bulk-importing more than 3 active listings into
> your self-hosted Freebay node, mark your seller verified first via the node's
> admin endpoint (`POST /api/v1/admin/sellers` with `--admin-token`) or
> `store.verified_sellers.add(seller)` in-process.

Share your storefront link and seller-signed `mastercoin://pay` QR codes
wherever you used to buy ads. There is no listing fee, no promoted slot, and
no percentage taken from a sale — ranking is deterministic Web-of-Trust,
not pay-to-play.

## What you stop paying

Marketplace referral fees, per-click Shopping ads, and promoted-listing
fees all drop to zero; you keep your existing catalog workflow (re-export
and re-run the bridge whenever prices or stock change). You still handle
your own shipping, taxes, and customer support — the bridge moves your
catalog, not your business obligations.

## Tests

```sh
python3 -W error::ResourceWarning -m unittest -v contrib/mastercoin/merchant-bridge/test_merchant_bridge.py
python3 contrib/mastercoin/tools/skeptic_verify.py --no-cargo
```
