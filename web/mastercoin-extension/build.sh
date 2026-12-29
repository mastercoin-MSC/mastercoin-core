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
   "$EXT/origin_utils.js" \
   "$EXT/crypto_secp256k1.js" \
   "$EXT/uri_parser.js" \
   "$EXT/inpage.js" \
   "$EXT/content.js" \
   "$EXT/background.js" \
   "$EXT/popup.html" \
   "$EXT/popup.css" \
   "$EXT/popup.js" \
   "$DIST/"

cp "$TARGET_DIR/wasm32-unknown-unknown/release/mastercoin_wasm.wasm" \
   "$DIST/mastercoin_wasm.wasm"

# Pin exact mastercoin_wasm.wasm SHA-256 into dist/wasm_client.js before checksum generation.
python3 - "$DIST" <<'PY'
import hashlib, pathlib, sys

dist = pathlib.Path(sys.argv[1])
wasm_sha256 = hashlib.sha256((dist / "mastercoin_wasm.wasm").read_bytes()).hexdigest()
client_path = dist / "wasm_client.js"
src = client_path.read_text(encoding="utf-8")
needle = 'export const EXPECTED_WASM_SHA256 = "__WASM_SHA256__";'
assert needle in src, "wasm_client.js missing EXPECTED_WASM_SHA256 placeholder"
src = src.replace(needle, f'export const EXPECTED_WASM_SHA256 = "{wasm_sha256}";', 1)
client_path.write_text(src, encoding="utf-8")
PY

(
  cd "$DIST"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum manifest.json mastercoin_wasm.wasm wasm_client.js origin_utils.js crypto_secp256k1.js uri_parser.js inpage.js content.js background.js popup.html popup.css popup.js > SHA256SUMS.txt
  else
    shasum -a 256 manifest.json mastercoin_wasm.wasm wasm_client.js origin_utils.js crypto_secp256k1.js uri_parser.js inpage.js content.js background.js popup.html popup.css popup.js > SHA256SUMS.txt
  fi
)

echo "Built Mastercoin Chrome/Brave MV3 Extension into $DIST ($(du -h "$DIST/mastercoin_wasm.wasm" | cut -f1) WASM)"
