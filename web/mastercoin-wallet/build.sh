#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WEB="$ROOT/web/mastercoin-wallet"
DIST="$WEB/dist"

cargo build --release --target wasm32-unknown-unknown -p mastercoin-wasm \
  --manifest-path "$ROOT/rust/Cargo.toml"

rm -rf "$DIST"
mkdir -p "$DIST"
cp "$WEB/index.html" "$WEB/styles.css" "$WEB/app.js" "$WEB/manifest.webmanifest" "$WEB/sw.js" "$DIST/"
cp "$ROOT/rust/target/wasm32-unknown-unknown/release/mastercoin_wasm.wasm" "$DIST/mastercoin_wasm.wasm"

echo "Built Mastercoin Web Wallet PWA into $DIST ($(du -h "$DIST/mastercoin_wasm.wasm" | cut -f1) WASM)"
