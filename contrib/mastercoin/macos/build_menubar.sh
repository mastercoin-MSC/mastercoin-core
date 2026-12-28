#!/bin/bash
# Build MastercoinMenuBar.app — zero-dependency native macOS menu bar companion.
# Usage: build_menubar.sh [--out <dir>] [--help]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SWIFT_SRC="$SCRIPT_DIR/MastercoinMenuBar.swift"
OUT_DIR="$SCRIPT_DIR/build"
APP_NAME="MastercoinMenuBar"

usage() {
    cat <<'EOF'
Usage: build_menubar.sh [--out <dir>] [--help]

Compiles MastercoinMenuBar.swift with swiftc -O into a standalone
MastercoinMenuBar.app bundle (LSUIElement=true, ad-hoc signed).

Options:
  --out <dir>   Directory that will contain MastercoinMenuBar.app
                (default: contrib/mastercoin/macos/build)
  --help        Show this help and exit 0.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --out)
            [ $# -ge 2 ] || { echo "error: --out requires a directory" >&2; exit 2; }
            OUT_DIR="$2"; shift 2 ;;
        --out=*)
            OUT_DIR="${1#--out=}"; shift ;;
        --help|-h)
            usage; exit 0 ;;
        *)
            echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[ -f "$SWIFT_SRC" ] || { echo "error: not found: $SWIFT_SRC" >&2; exit 1; }
command -v swiftc >/dev/null 2>&1 || { echo "error: swiftc not found (macOS Xcode CLT required)" >&2; exit 1; }

mkdir -p "$OUT_DIR"
APP="$OUT_DIR/$APP_NAME.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "Compiling $SWIFT_SRC -> $APP"
MODULE_CACHE="$OUT_DIR/.module-cache"
mkdir -p "$MODULE_CACHE"
CLANG_MODULE_CACHE_PATH="$MODULE_CACHE" swiftc -O -module-cache-path "$MODULE_CACHE" -o "$APP/Contents/MacOS/$APP_NAME" "$SWIFT_SRC"
rm -rf "$MODULE_CACHE"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>Mastercoin Menu Bar</string>
    <key>CFBundleExecutable</key>
    <string>MastercoinMenuBar</string>
    <key>CFBundleIdentifier</key>
    <string>org.mastercoin.menubar</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>MastercoinMenuBar</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>11.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
PLIST

plutil -lint "$APP/Contents/Info.plist"

# Ad-hoc sign, then verify strictly.
codesign --force --sign - "$APP"
codesign --verify --deep --strict "$APP"

echo "Built and verified: $APP"
