# Merchant Bridge — leave Amazon / eBay / Google Shopping ads in 5 minutes

Convert your existing product catalog into 0%-fee Mastercoin Commerce
artifacts. No account, no ad spend, no new catalog to maintain: export from
the platform you already use, run one stdlib-only Python command, publish
the output. Settlement is wallet-to-wallet via `mastercoin://pay` links;
this tool never custodies funds and never phones home.

Refs: #70 (product direction), #806 (Freebay storefront).

## 1. Export (2 minutes)

| Platform | Export |
|---|---|
| Shopify | Products → Export → CSV (`Handle, Title, Body (HTML), Variant SKU, Variant Barcode, Variant Price, Variant Inventory Qty, Status`) |
| WooCommerce | Products → Export (`SKU, Name, Short description, Regular price, Sale price, Stock, GTIN/UPC/EAN/ISBN, Categories`) |
| Square | Item Library → Export (`Token, Item Name, Description, SKU, GTIN, Price, Current Quantity, Location Name`) |
| Google Merchant Center | Products feed TSV (`id, title, description, price, availability, gtin, mpn, brand, condition`) |

You need a valid barcode (GTIN/UPC/EAN/ISBN) per product — the same one
Google already requires. Rows with a bad GS1 check digit are listed in
`validation_report.json`, never silently guessed.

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
  GS1-validated 14-digit `gtin14`, integer `price_atomic` (cents, parsed
  exactly from the decimal string — zero float rounding, range
  `1..9223372036854775807`), and a draft `mastercoin://pay?...&cs=...` URI
  whose 4-byte `cs` checksum matches `commerce_link.rs`
  (`SHA256("Mastercoin:CommerceLinkCS:v1\0" || payload)[:4]`). Drafts are
  unsigned: sign the final link with your seller key before publishing.
- `pos_feed.json` — Decentralized Prime local-pickup feed: only `zip3`
  (3-digit prefix), `same_day_cutoff_hour`, and `stock_qty`. No street
  address or location name ever leaves your machine.
- `freebay_bundle.json` — listings ready for your Freebay node (below).
- `validation_report.json` — accepted/rejected counts and per-row reasons.

Safety built in: 10 MiB / 10,000-row caps, HTML stripped to plain text,
spreadsheet formula-injection (`=`, `+`, `-`, `@`, `|`) neutralized in CSV
output, `allow_nan=False` JSON, zero/negative/overflow prices rejected.

## 3. Publish (2 minutes)

```sh
cd contrib/mastercoin/freebay
python3 freebay_node.py --bind 127.0.0.1 --port 8788 --admin-token "<secret>"
# POST each listing in freebay_bundle.json to /api/v1/listings,
# or import them with your own script against FreebayStore.create_listing.
```

Share your storefront link and `mastercoin://pay` QR codes wherever you
used to buy ads. There is no listing fee, no promoted slot, and no
percentage taken from a sale — ranking is deterministic Web-of-Trust,
not pay-to-play.

## What you stop paying

Marketplace referral fees, per-click Shopping ads, and promoted-listing
fees all drop to zero; you keep your existing catalog workflow (re-export
and re-run the bridge whenever prices or stock change). You still handle
your own shipping, taxes, and customer support — the bridge moves your
catalog, not your business obligations.

## Tests

```sh
python3 -m unittest -v contrib/mastercoin/merchant-bridge/test_merchant_bridge.py
python3 contrib/mastercoin/tools/skeptic_verify.py --no-cargo
```
