#!/usr/bin/env bash
# Build a standalone native Apple Silicon / Intel macOS Mastercoin.app bundle
# embedding std-only libmastercoin_mobile.dylib (zero Homebrew/external dylibs),
# verified with otool -L + codesign, with optional --dmg packaging.
#
# Usage:
#   mobile/mastercoin_wallet/scripts/build_macos_app.sh [--dmg] [--out-dir dist]
set -euo pipefail

BUILD_DMG=0
OUT_DIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    --dmg) BUILD_DMG=1; shift ;;
    --out-dir)
      if [ $# -lt 2 ]; then echo "error: --out-dir requires a value" >&2; exit 1; fi
      OUT_DIR="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,8p' "$0"
      exit 0 ;;
    *)
      echo "error: unknown option: $1" >&2; exit 1 ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
APP_DIR="$ROOT/mobile/mastercoin_wallet"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/rust/target}"
DYLIB="$TARGET_DIR/release/libmastercoin_mobile.dylib"
ARCH="$(uname -m)"

echo "==> [1/4] Building std-only Rust FFI (mastercoin-mobile-ffi --release)"
CARGO_TARGET_DIR="$TARGET_DIR" cargo build --release -p mastercoin-mobile-ffi \
  --manifest-path "$ROOT/rust/Cargo.toml"
if [ ! -f "$DYLIB" ]; then
  echo "error: expected dylib at $DYLIB" >&2
  exit 1
fi

echo "==> [2/4] Building native macOS Flutter app (Mastercoin.app)"
(
  cd "$APP_DIR"
  flutter build macos --release
)

APP_BUNDLE="$APP_DIR/build/macos/Build/Products/Release/Mastercoin.app"
if [ ! -d "$APP_BUNDLE" ]; then
  echo "error: expected app bundle at $APP_BUNDLE" >&2
  exit 1
fi

echo "==> [3/4] Embedding libmastercoin_mobile.dylib and verifying zero external refs"
FRAMEWORKS="$APP_BUNDLE/Contents/Frameworks"
mkdir -p "$FRAMEWORKS"
cp -f "$DYLIB" "$FRAMEWORKS/libmastercoin_mobile.dylib"
chmod 755 "$FRAMEWORKS/libmastercoin_mobile.dylib"
install_name_tool -id "@rpath/libmastercoin_mobile.dylib" "$FRAMEWORKS/libmastercoin_mobile.dylib"

# Verify libmastercoin_mobile.dylib depends ONLY on Apple system libraries.
BAD_DEPS="$(otool -L "$FRAMEWORKS/libmastercoin_mobile.dylib" | tail -n +2 | awk '{print $1}' | grep -Ev '^(/usr/lib/|/System/Library/|@rpath/)' || true)"
if [ -n "$BAD_DEPS" ]; then
  echo "error: unexpected non-system dylib dependency in libmastercoin_mobile.dylib:" >&2
  echo "$BAD_DEPS" >&2
  exit 1
fi

echo "==> [4/4] Re-signing embedded dylib and Mastercoin.app bundle"
SIGN_ID="${APPLE_CODESIGN_IDENTITY:--}"
codesign --force --sign "$SIGN_ID" "$FRAMEWORKS/libmastercoin_mobile.dylib"
codesign --force --deep --sign "$SIGN_ID" --entitlements "$APP_DIR/macos/Runner/Release.entitlements" "$APP_BUNDLE"
codesign --verify --deep --strict "$APP_BUNDLE"

echo "Built standalone macOS app: $APP_BUNDLE"

if [ -n "$OUT_DIR" ]; then
  mkdir -p "$OUT_DIR"
  rm -rf "$OUT_DIR/Mastercoin.app"
  cp -R "$APP_BUNDLE" "$OUT_DIR/Mastercoin.app"
  APP_BUNDLE="$OUT_DIR/Mastercoin.app"
fi

if [ "$BUILD_DMG" -eq 1 ]; then
  DMG_DIR="${OUT_DIR:-$APP_DIR/build/macos/Build/Products/Release}"
  DMG_STAGE="$(mktemp -d)"
  trap 'rm -rf "$DMG_STAGE"' EXIT
  cp -R "$APP_BUNDLE" "$DMG_STAGE/Mastercoin.app"
  ln -s /Applications "$DMG_STAGE/Applications"
  DMG_OUT="$DMG_DIR/Mastercoin-macOS-${ARCH}.dmg"
  rm -f "$DMG_OUT"
  hdiutil create -volname "Mastercoin" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_OUT"
  echo "Created macOS installer DMG: $DMG_OUT"
fi
