#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WEB="$ROOT/web/mastercoin-wallet"
DIST="$WEB/dist"

cargo build --release --locked --target wasm32-unknown-unknown -p mastercoin-wasm \
  --manifest-path "$ROOT/rust/Cargo.toml"

rm -rf "$DIST"
mkdir -p "$DIST"
cp "$WEB/index.html" "$WEB/lookup.html" "$WEB/404.html" "$WEB/styles.css" "$WEB/app.js" "$WEB/lookup.js" "$WEB/rollover.js" "$WEB/hw_wallet.js" "$WEB/hw_panel.js" "$WEB/manifest.webmanifest" "$WEB/sw.js" "$WEB/_headers" "$WEB/favicon.svg" "$DIST/"
cp "$ROOT/rust/target/wasm32-unknown-unknown/release/mastercoin_wasm.wasm" "$DIST/mastercoin_wasm.wasm"
: > "$DIST/.nojekyll"

if [ -n "${WALLET_CUSTOM_DOMAIN:-}" ]; then
  if [ "${#WALLET_CUSTOM_DOMAIN}" -gt 253 ] || ! [[ "$WALLET_CUSTOM_DOMAIN" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$ ]]; then
    echo "ERROR: invalid WALLET_CUSTOM_DOMAIN (must be a valid DNS hostname)" >&2
    exit 1
  fi
  printf '%s\n' "$WALLET_CUSTOM_DOMAIN" > "$DIST/CNAME"
fi

# Stamp cryptographic Subresource Integrity (SHA-384), pinned WASM SHA-256,
# and per-build Service Worker cache key into dist/ before checksum generation.
python3 - "$DIST" <<'PY'
import base64, hashlib, pathlib, re, sys

dist = pathlib.Path(sys.argv[1])
wasm_bytes = (dist / "mastercoin_wasm.wasm").read_bytes()
styles_bytes = (dist / "styles.css").read_bytes()
app_bytes = (dist / "app.js").read_bytes()
rollover_bytes = (dist / "rollover.js").read_bytes()
hw_wallet_bytes = (dist / "hw_wallet.js").read_bytes()
hw_panel_bytes = (dist / "hw_panel.js").read_bytes()
lookup_bytes = (dist / "lookup.js").read_bytes()
favicon_bytes = (dist / "favicon.svg").read_bytes()

wasm_sha256 = hashlib.sha256(wasm_bytes).hexdigest()
styles_sri = "sha384-" + base64.b64encode(hashlib.sha384(styles_bytes).digest()).decode("ascii")
app_sri = "sha384-" + base64.b64encode(hashlib.sha384(app_bytes).digest()).decode("ascii")
rollover_sri = "sha384-" + base64.b64encode(hashlib.sha384(rollover_bytes).digest()).decode("ascii")
hw_panel_sri = "sha384-" + base64.b64encode(hashlib.sha384(hw_panel_bytes).digest()).decode("ascii")
lookup_sri = "sha384-" + base64.b64encode(hashlib.sha384(lookup_bytes).digest()).decode("ascii")

html_path = dist / "index.html"
html = html_path.read_text(encoding="utf-8")
assert "__WASM_SHA256__" in html, "index.html missing __WASM_SHA256__ placeholder"
html = html.replace("__WASM_SHA256__", wasm_sha256, 1)
assert '<link rel="stylesheet" href="./styles.css" />' in html, "index.html missing styles.css link"
html = html.replace(
    '<link rel="stylesheet" href="./styles.css" />',
    f'<link rel="stylesheet" href="./styles.css" integrity="{styles_sri}" crossorigin="anonymous" />',
    1,
)
assert '<script type="module" src="./app.js"></script>' in html, "index.html missing app.js script"
html = html.replace(
    '<script type="module" src="./app.js"></script>',
    f'<script type="module" src="./app.js" integrity="{app_sri}" crossorigin="anonymous"></script>',
    1,
)
assert '<script type="module" src="./rollover.js"></script>' in html, "index.html missing rollover.js script"
html = html.replace(
    '<script type="module" src="./rollover.js"></script>',
    f'<script type="module" src="./rollover.js" integrity="{rollover_sri}" crossorigin="anonymous"></script>',
    1,
)
assert '<script type="module" src="./hw_panel.js"></script>' in html, "index.html missing hw_panel.js script"
html = html.replace(
    '<script type="module" src="./hw_panel.js"></script>',
    f'<script type="module" src="./hw_panel.js" integrity="{hw_panel_sri}" crossorigin="anonymous"></script>',
    1,
)
html_path.write_text(html, encoding="utf-8")

lookup_html_path = dist / "lookup.html"
lookup_html = lookup_html_path.read_text(encoding="utf-8")
assert '<link rel="stylesheet" href="./styles.css" />' in lookup_html, "lookup.html missing styles.css link"
lookup_html = lookup_html.replace(
    '<link rel="stylesheet" href="./styles.css" />',
    f'<link rel="stylesheet" href="./styles.css" integrity="{styles_sri}" crossorigin="anonymous" />',
    1,
)
assert '<script type="module" src="./lookup.js"></script>' in lookup_html, "lookup.html missing lookup.js script"
lookup_html = lookup_html.replace(
    '<script type="module" src="./lookup.js"></script>',
    f'<script type="module" src="./lookup.js" integrity="{lookup_sri}" crossorigin="anonymous"></script>',
    1,
)
lookup_html_path.write_text(lookup_html, encoding="utf-8")

not_found = (dist / "404.html").read_text(encoding="utf-8")
assert "Content-Security-Policy" in not_found, "404.html missing meta CSP"
assert "./" not in not_found, "404.html must not use relative asset links"

build_fp = hashlib.sha256(wasm_bytes + styles_bytes + app_bytes + rollover_bytes + hw_wallet_bytes + hw_panel_bytes + lookup_bytes + html.encode("utf-8") + lookup_html.encode("utf-8") + not_found.encode("utf-8") + favicon_bytes).hexdigest()[:12]
sw_path = dist / "sw.js"
sw = sw_path.read_text(encoding="utf-8")
# Match whatever CACHE name the source sw.js declares (v3 today) so a
# cache-version bump in sw.js can never silently break this stamping.
sw, n_stamped = re.subn(
    r'^const CACHE = "mastercoin-pwa-[^"]+";$',
    f'const CACHE = "mastercoin-pwa-{build_fp}";',
    sw,
    count=1,
    flags=re.MULTILINE,
)
assert n_stamped == 1, "sw.js missing CACHE declaration"
sw_path.write_text(sw, encoding="utf-8")
PY

(
  cd "$DIST"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum mastercoin_wasm.wasm app.js lookup.js rollover.js hw_wallet.js hw_panel.js index.html lookup.html 404.html styles.css sw.js manifest.webmanifest favicon.svg > SHA256SUMS.txt
  else
    shasum -a 256 mastercoin_wasm.wasm app.js lookup.js rollover.js hw_wallet.js hw_panel.js index.html lookup.html 404.html styles.css sw.js manifest.webmanifest favicon.svg > SHA256SUMS.txt
  fi
)

echo "Built Mastercoin Web Wallet PWA into $DIST ($(du -h "$DIST/mastercoin_wasm.wasm" | cut -f1) WASM)"
