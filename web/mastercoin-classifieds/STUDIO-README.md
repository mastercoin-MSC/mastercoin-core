# Mastercoin Listing Studio & Hash-Verified Buyer Gallery

Zero-dependency, strict-CSP listing composer and hash-verified gallery (`studio.html`, `studio.js`, `studio.css`, `studio_engine.mjs`).

## Full User Guide
See [`doc/mastercoin/LISTING-STUDIO-USER-GUIDE.md`](../../doc/mastercoin/LISTING-STUDIO-USER-GUIDE.md) for:
- 60-second seller & buyer quickstart
- Fail-closed Web vs. Native (`mastercoin-qt`, `mastercoin-desktop`, Mobile, Extension, PWA) privacy & wallet cut-off matrix
- Photo & short-video (`WebM` / `MP4`) metadata scrubbing and blackout redaction
- Safe Telegram / Signal / SimpleX handoff against bot and mirrored chatrooms

## Run Locally
Serve the repository root with any static HTTP server (no build step, no npm install):

```sh
python3 -m http.server 8080
# Open http://127.0.0.1:8080/web/mastercoin-classifieds/studio.html
```

## Run Tests
```sh
node --test sdk/mastercoin-commerce-js/test/listing_media.test.mjs
node --test web/mastercoin-classifieds/tests/listing_studio.test.mjs
python3 contrib/mastercoin/tools/audit_codebase_cohesion.py
```
