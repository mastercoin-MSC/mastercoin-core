#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
JNILIBS="$ROOT/mobile/mastercoin_wallet/android/app/src/main/jniLibs"

TARGETS=(
  "aarch64-linux-android:arm64-v8a"
  "armv7-linux-androideabi:armeabi-v7a"
  "x86_64-linux-android:x86_64"
)

for entry in "${TARGETS[@]}"; do
  triple="${entry%%:*}"
  abi="${entry##*:}"
  echo "==> Building mastercoin-mobile-ffi for $triple ($abi)"
  cargo build --release --target "$triple" -p mastercoin-mobile-ffi \
    --manifest-path "$ROOT/rust/Cargo.toml"
  mkdir -p "$JNILIBS/$abi"
  cp "$ROOT/rust/target/$triple/release/libmastercoin_mobile.so" \
    "$JNILIBS/$abi/libmastercoin_mobile.so"
done

echo "Staged Android jniLibs in $JNILIBS"
