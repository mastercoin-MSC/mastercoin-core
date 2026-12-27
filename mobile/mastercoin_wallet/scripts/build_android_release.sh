#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: build_android_release.sh [options]

Build a reproducible Mastercoin Android release (Rust FFI + Flutter).

Options:
  --apk             Build a release APK (default).
  --aab             Build a release Android App Bundle.
  --all             Build both the APK and the app bundle.
  --skip-ffi        Reuse the staged jniLibs instead of rebuilding the Rust FFI.
  --out-dir <dir>   Directory for release artifacts and SHA256SUMS.
  --help            Show this help and exit.

Release signing is optional: set MASTERCOIN_ANDROID_KEYSTORE,
MASTERCOIN_ANDROID_KEYSTORE_PASSWORD, MASTERCOIN_ANDROID_KEY_ALIAS and
MASTERCOIN_ANDROID_KEY_PASSWORD (see android/app/build.gradle.kts).
EOF
}

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
WALLET_DIR="$ROOT/mobile/mastercoin_wallet"
JNILIBS="$WALLET_DIR/android/app/src/main/jniLibs"
MODE="apk"
SKIP_FFI=0
OUT_DIR=""

while (($#)); do
    case "$1" in
        --apk) MODE="apk" ;;
        --aab) MODE="aab" ;;
        --all) MODE="all" ;;
        --skip-ffi) SKIP_FFI=1 ;;
        --out-dir)
            if [[ -z "${2:-}" ]]; then
                echo "error: --out-dir requires a directory argument" >&2
                exit 2
            fi
            OUT_DIR="$2"
            shift
            ;;
        --out-dir=*)
            OUT_DIR="${1#--out-dir=}"
            if [[ -z "$OUT_DIR" ]]; then
                echo "error: --out-dir requires a directory argument" >&2
                exit 2
            fi
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

if [[ -z "$OUT_DIR" ]]; then
    OUT_DIR="$WALLET_DIR/build/release-artifacts"
elif [[ "$OUT_DIR" != /* ]]; then
    OUT_DIR="$(pwd)/$OUT_DIR"
fi

TARGETS=(
    "aarch64-linux-android:arm64-v8a"
    "armv7-linux-androideabi:armeabi-v7a"
    "x86_64-linux-android:x86_64"
)

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "error: required command not found: $1" >&2
        exit 1
    fi
}

READER=""
if command -v readelf >/dev/null 2>&1; then
    READER="readelf"
elif command -v llvm-readobj >/dev/null 2>&1; then
    READER="llvm-readobj"
fi

needed_libs() {
    if [[ "$READER" == "readelf" ]]; then
        readelf -d "$1" | sed -n 's/.*Shared library: \[\(.*\)\].*/\1/p'
    elif [[ "$READER" == "llvm-readobj" ]]; then
        llvm-readobj --needed-libs "$1" | awk '
            /NeededLibraries \[/ { inside = 1; next }
            inside && /\]/ { inside = 0 }
            inside { gsub(/^[ \t]+|[ \t]+$/, ""); if (length($0) > 0) print }
        '
    fi
}

verify_needed_libs() {
    local so="$1"
    if [[ -z "$READER" ]]; then
        echo "==> Skipping dynamic dependency check for $so (no readelf/llvm-readobj)"
        return 0
    fi
    echo "==> Verifying dynamic dependencies of $so"
    local libs
    libs="$(needed_libs "$so")"
    local lib
    while IFS= read -r lib; do
        [[ -z "$lib" ]] && continue
        case "$lib" in
            libc.so|libm.so|libdl.so|liblog.so) ;;
            *)
                echo "error: unexpected dynamic dependency $lib in $so" >&2
                exit 1
                ;;
        esac
    done <<< "$libs"
}

if [[ "$SKIP_FFI" -eq 0 ]]; then
    need_cmd cargo
    for entry in "${TARGETS[@]}"; do
        triple="${entry%%:*}"
        abi="${entry##*:}"
        echo "==> Building mastercoin-mobile-ffi for $triple ($abi)"
        cargo build --locked --release --target "$triple" -p mastercoin-mobile-ffi \
            --manifest-path "$ROOT/rust/Cargo.toml"
        mkdir -p "$JNILIBS/$abi"
        cp "${CARGO_TARGET_DIR:-$ROOT/rust/target}/$triple/release/libmastercoin_mobile.so" \
            "$JNILIBS/$abi/libmastercoin_mobile.so"
    done
else
    echo "==> Skipping Rust FFI build (--skip-ffi); reusing staged jniLibs"
fi

for entry in "${TARGETS[@]}"; do
    abi="${entry##*:}"
    so="$JNILIBS/$abi/libmastercoin_mobile.so"
    if [[ ! -f "$so" ]]; then
        echo "error: missing staged FFI library for $abi: $so" >&2
        exit 1
    fi
    verify_needed_libs "$so"
done

need_cmd flutter
mkdir -p "$OUT_DIR"
ARTIFACTS=()

if [[ "$MODE" == "apk" || "$MODE" == "all" ]]; then
    echo "==> Building release APK"
    (cd "$WALLET_DIR" && flutter build apk --release)
    cp "$WALLET_DIR/build/app/outputs/flutter-apk/app-release.apk" \
        "$OUT_DIR/app-release.apk"
    ARTIFACTS+=("app-release.apk")
fi

if [[ "$MODE" == "aab" || "$MODE" == "all" ]]; then
    echo "==> Building release app bundle"
    (cd "$WALLET_DIR" && flutter build appbundle --release)
    cp "$WALLET_DIR/build/app/outputs/bundle/release/app-release.aab" \
        "$OUT_DIR/app-release.aab"
    ARTIFACTS+=("app-release.aab")
fi

echo "==> Writing $OUT_DIR/SHA256SUMS"
(
    cd "$OUT_DIR"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${ARTIFACTS[@]}" > SHA256SUMS
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${ARTIFACTS[@]}" > SHA256SUMS
    else
        echo "error: neither sha256sum nor shasum found" >&2
        exit 1
    fi
)

echo "Release artifacts in $OUT_DIR:"
for artifact in "${ARTIFACTS[@]}"; do
    echo "  $OUT_DIR/$artifact"
done
echo "  $OUT_DIR/SHA256SUMS"
