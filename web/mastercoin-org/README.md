# mastercoin.org — Official Protocol Website

Zero-dependency static site + Cloudflare Worker for **mastercoin.org** (Sapphire Teal design system built around [`doc/mastercoin/assets/mastercoin-logo.svg`](../../doc/mastercoin/assets/mastercoin-logo.svg): `#063b52`, `#0066AC`, `#0A9FE3`).

## Security & Cutover Guarantees

- **Zero external CDNs or npm dependencies:** Serves local HTML, CSS, vanilla JS, and official SVG/PNG brand assets only.
- **Strict CSP:** `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'` (zero `'unsafe-inline'`), enforced via both `public/_headers` and `<meta http-equiv="Content-Security-Policy">`.
- **Automatic preview vs. production `robots.txt`:** `worker.js` serves `Disallow: /` on staging/preview hosts (`next.mastercoin.org`, `*.workers.dev`) and flips automatically to `Allow: /` on `mastercoin.org` and `www.mastercoin.org`.
- **Legacy 2017 link preservation:** `/download.html`, `/download`, and `/omnicore` redirect (`302`) to `mastercoin-core`.

## Local Preview & Verification

```sh
node --check web/mastercoin-org/public/app.js
node --check web/mastercoin-org/worker.js
python3 -m http.server 8787 --directory web/mastercoin-org/public
```

## Deploy to Cloudflare Workers (`next.mastercoin.org` → `mastercoin.org`)

Run from the Cloudflare account that owns the `mastercoin.org` DNS zone:

```sh
cd web/mastercoin-org
npx wrangler deploy
```

Then in Cloudflare **Workers & Pages → `mastercoin-org` → Settings → Domains & Routes → Add Custom Domain**:
1. Stage first on `next.mastercoin.org` (auto-provisions TLS + DNS without cross-account CNAME issues).
2. When ready to replace the 2017 apex page, add `mastercoin.org` and `www.mastercoin.org` as Custom Domains on the same Worker.
