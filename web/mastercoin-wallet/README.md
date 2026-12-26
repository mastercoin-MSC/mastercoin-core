# Mastercoin Standalone Web Wallet (Rust WASM + Offline PWA)

Zero-install, non-custodial browser wallet running the audited `std`-only Rust cryptographic core (`rust/crates/mastercoin-wasm`) compiled to `wasm32-unknown-unknown` with **zero `crates.io` and zero `npm` dependencies**.

Works on **macOS, Linux, Windows, Android, and iOS** browsers and deploys directly to **Cloudflare Workers Static Assets**.

## Build & Test Locally

```sh
# 1. Install wasm32 target once
rustup target add wasm32-unknown-unknown

# 2. Run Rust unit tests + build wasm32 binary + stage dist/
cargo test --release -p mastercoin-wasm --manifest-path rust/Cargo.toml
bash web/mastercoin-wallet/build.sh

# 3. Run live Node.js WebAssembly smoke test against compiled .wasm
node web/mastercoin-wallet/test/wasm_smoke.mjs
```

## Deploy to Cloudflare Workers

```sh
cd web/mastercoin-wallet
npx wrangler deploy
```
