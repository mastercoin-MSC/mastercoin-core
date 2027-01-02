# Mastercoin Merchant POS & Tap-to-Pay Checkout

Zero-dependency, offline-ready Merchant Point-of-Sale (POS) & Tap-to-Pay Checkout web app written in pure HTML, CSS, and ES2020 modules with a strict Content Security Policy.

## Features

- **Exact `BigInt` Atomic Math**: All money calculations use 8-decimal atomic integer `BigInt` units (`sUSDT`, `mUSD`, `BTC`, `MSC`) — floating-point numbers are strictly rejected.
- **Cart, Tax & Tip Engine**: Quick-tap SKU catalog and custom exact-string keypad with integer basis-point tax (`0..10000` bps, half-up rounding) and percentage or fixed atomic tip.
- **N-Way Split-Bill Conservation**: Exact integer split-bill calculator (`1..100` ways) proving `sum(shares) === totalAtomic` across all prime and odd splits.
- **Canonical `mastercoin-draft://pay?` URIs**: Strict canonical parameter ordering, RFC 3986 encoding, and parser/validator rejecting retired address prefixes (`mscp1`, `tmscp1`, `mscq1`, `mscpool1`), control characters, duplicate parameters, and zero/overflow amounts.
- **Pure-JS ISO/IEC 18004 QR Code Generator**: Zero-dependency QR Code (Byte mode, Level M, Versions 1..22) rendered safely via SVG DOM nodes (`createElementNS`, zero `innerHTML`).
- **45-Minute Undo/Void Window**: Tracks order creation timestamps and enforces the 45-minute void window with live countdown.
- **Selective-Disclosure Receipts & Formula-Safe CSV Ledger**: Exports redacted JSON receipts with a deterministic SHA-256 commitment to the full order, plus RFC 4180 CSV ledgers neutralizing spreadsheet formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).

## Run Locally

Serve `web/mastercoin-pos/` with any static HTTP server from the repository root:

```sh
python3 -m http.server 8766 --directory web/mastercoin-pos
```

Open `http://localhost:8766/` in a browser. No build step, no `npm install`, and no external network requests.

## Files

- `index.html` — Strict-CSP semantic HTML shell (`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'`).
- `styles.css` — Sapphire Teal dark-mode POS stylesheet.
- `app.js` — Interactive POS DOM controller (`createElement` / `createElementNS` / `textContent` only).
- `pos_engine.mjs` — Pure-JS `BigInt` POS core engine, URI builder/parser, ISO/IEC 18004 QR encoder, undo window tracker, and receipt/CSV exporters.
- `tests/pos_engine.test.mjs` — `node --test` unit, adversarial, and static security hygiene test suite.

## Verify & Test

```sh
node --check web/mastercoin-pos/pos_engine.mjs
node --check web/mastercoin-pos/app.js
node --test web/mastercoin-pos/tests/pos_engine.test.mjs
```
