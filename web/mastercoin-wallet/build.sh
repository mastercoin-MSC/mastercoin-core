#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WEB="$ROOT/web/mastercoin-wallet"
DIST="$WEB/dist"

cargo build --release --target wasm32-unknown-unknown -p mastercoin-wasm \
  --manifest-path "$ROOT/rust/Cargo.toml"

rm -rf "$DIST"
mkdir -p "$DIST"
cp "$WEB/index.html" "$WEB/styles.css" "$WEB/app.js" "$WEB/manifest.webmanifest" "$WEB/sw.js" "$WEB/_headers" "$DIST/"
cp "$ROOT/rust/target/wasm32-unknown-unknown/release/mastercoin_wasm.wasm" "$DIST/mastercoin_wasm.wasm"
: > "$DIST/.nojekyll"

if [ -n "${WALLET_CUSTOM_DOMAIN:-}" ]; then
  printf '%s\n' "$WALLET_CUSTOM_DOMAIN" > "$DIST/CNAME"
fi

(
  cd "$DIST"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum mastercoin_wasm.wasm app.js index.html styles.css sw.js manifest.webmanifest > SHA256SUMS.txt
  else
    shasum -a 256 mastercoin_wasm.wasm app.js index.html styles.css sw.js manifest.webmanifest > SHA256SUMS.txt
  fi
)

echo "Built Mastercoin Web Wallet PWA into $DIST ($(du -h "$DIST/mastercoin_wasm.wasm" | cut -f1) WASM)"
