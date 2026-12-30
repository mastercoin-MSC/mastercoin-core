# Mastercoin Standalone Web Wallet (Rust WASM + Offline PWA)

Zero-install, non-custodial browser wallet running the Rust cryptographic core (`rust/crates/mastercoin-wasm`) compiled to `wasm32-unknown-unknown` with **zero `npm` dependencies**. The shielded prototype path stays `std`-only. The Signet `smsc1` private-note view reuses `mastercoin-stark` Poseidon2 and `mastercoin-ledger-core`, so `mastercoin-wasm` is a Plonky3 boundary crate.

Works on **macOS, Linux, Windows, Android, and iOS** browsers and deploys directly to **Cloudflare Workers Static Assets**.

Unlocked wallets show a canonical Signet `smsc1` receive address derived from the wallet secret, can import `mastercoin-private-sender` note packets, and compute the unspent private balance in the browser. Live Signet pool sync is not exposed by the public Signet API and this page keeps `connect-src 'self'`, so spent status is checked only against a private-pool WAL file the user imports. Until that file is imported, the shown amounts come only from the imported note packets. Reopening a saved wallet restores the notes, then treats them as unchecked until a WAL file is imported again in that session.

`lookup.html` is a separate read-only page. It checks a pasted mainnet Bitcoin address locally, then asks OmniExplorer for Mastercoin-layer tokens and mempool.space for bitcoin. It does not load the wallet vault or WASM key module. The wallet page keeps `connect-src 'self'`.

## Build & Test Locally

```sh
# 1. Install wasm32 target once
rustup target add wasm32-unknown-unknown

# 2. Run Rust unit tests + build wasm32 binary + stage dist/
cargo test --release -p mastercoin-wasm --manifest-path rust/Cargo.toml
bash web/mastercoin-wallet/build.sh

# 3. Run live Node.js WebAssembly smoke test against compiled .wasm
node web/mastercoin-wallet/test/wasm_smoke.mjs
node --test web/mastercoin-wallet/test/lookup_test.mjs
```

## Deploy to GitHub Pages (`wallet.mastercoin.org`)

`.github/workflows/web-wallet-pages.yml` builds `mastercoin_wasm.wasm` directly from `main`, runs both the Rust test suite and Node.js WASM smoke test, generates `SHA256SUMS.txt`, and publishes `dist/` to GitHub Pages with public CI provenance.

One-time setup for `wallet.mastercoin.org`:
1. In **Repository Settings → Pages → Build and deployment**, set **Source** to **GitHub Actions**, set **Custom domain** to `wallet.mastercoin.org`, and enable **Enforce HTTPS**.
2. In `mastercoin.org` DNS, add one `CNAME` record:
   - **Name:** `wallet`
   - **Target:** `mastercoin-msc.github.io`

### Verify the Live Bundle
```sh
curl -fsSL https://wallet.mastercoin.org/SHA256SUMS.txt
```
Compare `mastercoin_wasm.wasm` against a local `bash web/mastercoin-wallet/build.sh` build.

> **Security note:** Any hosted web wallet is trust-on-first-load for the served `index.html`/`app.js`. GitHub Pages does not serve Cloudflare `_headers`, so `index.html` enforces CSP via `<meta http-equiv="Content-Security-Policy">` (note that browsers ignore HTTP-only directives such as `frame-ancestors 'none'` inside `<meta>` tags; place Cloudflare/reverse-proxy headers in front of Pages if clickjacking header enforcement is required). Use `wallet.mastercoin.org` for onboarding, Signet/Testnet, small balances, and instant demos; use signed **Mastercoin Desktop** or **Mastercoin Mobile** binaries for serious balances.

## Deploy to Cloudflare Workers (Alternative)

```sh
cd web/mastercoin-wallet
npx wrangler deploy
```
