# mastercoin.org — Official Protocol Website

Zero-dependency static site for **mastercoin.org** (Sapphire Teal design system built around [`doc/mastercoin/assets/mastercoin-logo.svg`](../../doc/mastercoin/assets/mastercoin-logo.svg): `#063b52`, `#0066AC`, `#0A9FE3`).

## Site Guarantees

- **Zero external CDNs or npm dependencies:** Serves local HTML, CSS, vanilla JS, and official SVG/PNG brand assets only.
- **Strict CSP:** The homepage and Contributors page declare `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'` (zero `'unsafe-inline'`) in `<meta http-equiv="Content-Security-Policy">`. GitHub Pages ignores `public/_headers`, which remains only from the former Cloudflare setup.
- **Indexing:** `public/robots.txt` allows indexing on `mastercoin.org`.
- **Legacy download link:** `public/download.html` uses a static meta refresh to redirect to `mastercoin-core` releases.

## Source

The committed files in `public/` are the source of the website. Make website changes there through a pull request to `mastercoin-MSC/mastercoin-core`. `contributors.html` is hand-curated; the contributor generator leaves it unchanged unless it contains generated-block markers.

## Local Preview & Verification

```sh
node --check web/mastercoin-org/public/app.js
node web/mastercoin-org/scripts/generate-contributors.mjs --check
node --test web/mastercoin-org/test/contributors_test.mjs
node web/mastercoin-org/scripts/generate-digest-feed.mjs --check
node --test web/mastercoin-org/test/digest_test.mjs
python3 -m http.server 8787 --directory web/mastercoin-org/public
```

## Digest

Each permanent issue is a static page at `public/digest/NNN-<progression-slug>.html`.
The feed generator reads the headline, dated byline and description metadata from these pages.
To publish a new issue, add its page, add it as the first entry in `public/digest/index.html`,
update the single latest-progress line on the homepage, and run:

```sh
node web/mastercoin-org/scripts/generate-digest-feed.mjs
```

Commit the generated `public/digest/feed.xml`. The tests verify that the index, homepage and feed agree.

## Deploy to GitHub Pages (`mastercoin.org`)

GitHub Pages serves **mastercoin.org** from the root of the `main` branch of [`mastercoin-MSC/mastercoin-org`](https://github.com/mastercoin-MSC/mastercoin-org).

There is currently no automatic deployment from this repository. Until it is set up, publish the reviewed contents of `public/` through a pull request to the deployment repository. Before publishing, check the deployment repository for edits that exist only there and bring them back here first.

- Keep `CNAME` (`mastercoin.org`) and `.nojekyll`.
- Keep the deployment repository's own `README.md`.
- Do not publish `public/_headers`; GitHub Pages does not use it.

`mastercoin-MSC/mastercoin-core` uses its own GitHub Pages site for `wallet.mastercoin.org`, which is why `mastercoin.org` is hosted in a separate repository. The remaining `worker.js`, `wrangler.jsonc`, and `public/_headers` files belong to the former Cloudflare setup and do not deploy `mastercoin.org`.
