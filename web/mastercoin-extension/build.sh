#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
EXT="$ROOT/web/mastercoin-extension"
DIST="$EXT/dist"

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/rust/target}"

cargo build --locked --release --target wasm32-unknown-unknown -p mastercoin-wasm \
  --manifest-path "$ROOT/rust/Cargo.toml"

rm -rf "$DIST"
mkdir -p "$DIST"

cp "$EXT/manifest.json" \
   "$EXT/wasm_client.js" \
   "$EXT/inpage.js" \
   "$EXT/content.js" \
   "$EXT/background.js" \
   "$EXT/popup.html" \
   "$EXT/popup.css" \
   "$EXT/popup.js" \
   "$DIST/"

cp "$TARGET_DIR/wasm32-unknown-unknown/release/mastercoin_wasm.wasm" \
   "$DIST/mastercoin_wasm.wasm"

(
  cd "$DIST"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum manifest.json mastercoin_wasm.wasm wasm_client.js inpage.js content.js background.js popup.html popup.css popup.js > SHA256SUMS.txt
  else
    shasum -a 256 manifest.json mastercoin_wasm.wasm wasm_client.js inpage.js content.js background.js popup.html popup.css popup.js > SHA256SUMS.txt
  fi
)

echo "Built Mastercoin Chrome/Brave MV3 Extension into $DIST ($(du -h "$DIST/mastercoin_wasm.wasm" | cut -f1) WASM)"
