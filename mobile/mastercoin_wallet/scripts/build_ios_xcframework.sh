#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT="$ROOT/mobile/mastercoin_wallet/ios/Frameworks/MastercoinMobile.xcframework"
HEADERS="$ROOT/rust/crates/mastercoin-mobile-ffi/include"

cargo build --release --target aarch64-apple-ios -p mastercoin-mobile-ffi \
  --manifest-path "$ROOT/rust/Cargo.toml"
cargo build --release --target aarch64-apple-ios-sim -p mastercoin-mobile-ffi \
  --manifest-path "$ROOT/rust/Cargo.toml"

rm -rf "$OUT"
mkdir -p "$(dirname "$OUT")"
xcodebuild -create-xcframework \
  -library "$ROOT/rust/target/aarch64-apple-ios/release/libmastercoin_mobile.a" \
  -headers "$HEADERS" \
  -library "$ROOT/rust/target/aarch64-apple-ios-sim/release/libmastercoin_mobile.a" \
  -headers "$HEADERS" \
  -output "$OUT"

echo "Built iOS XCFramework at $OUT"
