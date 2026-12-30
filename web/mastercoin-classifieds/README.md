# Mastercoin Local Classifieds Explorer

Zero-dependency, dark-mode, vanilla ES2020 demo. It simulates federated
mirrors/indexers locally, then verifies every listing and tombstone in the
browser with pure-JS SHA-256 and secp256k1 ECDSA before rendering anything.

It demonstrates the rogue-indexer case on purpose: `rogue-indexer-c` serves a
bike listing with its price tampered to `1`, `stale` copies of a sold listing
lose to irrevocable seller-signed `SoldOut` tombstones, and both are quarantined
in the federation bar. Private `TrustedCircle` listings travel as SHA-256 CTR +
HMAC-SHA256 sealed envelopes with zero plaintext fields until decrypted with the
matching circle key (and undecrypted entries are never counted in public status),
Web-of-Trust scores come strictly from local buyer data, and no listing carries
an email, phone, street address, or member list — only ZIP-3 / geohash, a photo
hash, and a seller pubkey.

## Run it

From the repository root, serve this folder statically and open it in a browser:

```sh
python3 -m http.server 8765 --directory web/mastercoin-classifieds
```

Then open `http://localhost:8765/` in your browser. Anything started here
stops when this session ends; the command above is the way to start it again.
No build step, no npm install, and no network calls.

## Files

- [index.html](index.html) — page shell with the strict CSP meta tag.
- [styles.css](styles.css) — dark browsing UI.
- [app.js](app.js) — DOM rendering (createElement/textContent only) and demo federation data using throwaway keys 1-3.
- [classifieds_engine.mjs](classifieds_engine.mjs) — scatter-gather merge, tombstone convergence, indexer quarantine, BigInt price and ZIP-3/geohash validation, commerce-link checksum, QR encoder, MSCM1 and Doorstep QR helpers. Crypto adapted from `web/mastercoin-extension/crypto_secp256k1.js`; commerce-link and QR logic adapted from `contrib/mastercoin/freebay/app.js` (`commerce_link.rs` parity).

## Tests

```sh
node --check web/mastercoin-classifieds/app.js
node --check web/mastercoin-classifieds/classifieds_engine.mjs
node --test web/mastercoin-classifieds/tests/classifieds_engine.test.mjs
```

Demo keys and data are throwaway fixtures only. Listings are unsigned drafts
for checkout until a real wallet signs the `mastercoin://pay` /
`mastercoin://escrow` URI; the UI labels unsigned drafts as such.
