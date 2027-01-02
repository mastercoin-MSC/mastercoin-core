#!/usr/bin/env bash
# Package a self-contained macOS release bundle (Mastercoin-Qt.app + CLI + Rust suite)
# with zero external Homebrew (/opt/homebrew, /usr/local) dynamic library references
# and valid ad-hoc Apple Silicon code signatures.
#
# Usage:
#   contrib/mastercoin/tools/bundle_macos_release.sh --tag v24.1.0 [--out-dir dist] [--dmg] [--allow-missing-rust]
#       [--sign-identity "Developer ID Application: ..."] [--notarize-profile <profile>]
#       [--flutter-app path/to/Mastercoin.app]
# Without --sign-identity the bundle is ad-hoc signed (unchanged default).
# --notarize-profile requires --sign-identity (Developer ID signing is mandatory for notarization).
set -euo pipefail

TAG=""
OUT_DIR="dist"
BUILD_DMG=0
ALLOW_MISSING_RUST=0
SIGN_IDENTITY=""
NOTARIZE_PROFILE=""
FLUTTER_APP=""
ARCH="$(uname -m)"

while [ $# -gt 0 ]; do
  case "$1" in
    --tag)
      if [ $# -lt 2 ]; then echo "error: --tag requires a value" >&2; exit 1; fi
      TAG="$2"; shift 2 ;;
    --out-dir)
      if [ $# -lt 2 ]; then echo "error: --out-dir requires a value" >&2; exit 1; fi
      OUT_DIR="$2"; shift 2 ;;
    --dmg) BUILD_DMG=1; shift ;;
    --allow-missing-rust) ALLOW_MISSING_RUST=1; shift ;;
    --arch)
      if [ $# -lt 2 ]; then echo "error: --arch requires a value" >&2; exit 1; fi
      ARCH="$2"; shift 2 ;;
    --sign-identity)
      if [ $# -lt 2 ]; then echo "error: --sign-identity requires a value" >&2; exit 1; fi
      SIGN_IDENTITY="$2"; shift 2 ;;
    --notarize-profile)
      if [ $# -lt 2 ]; then echo "error: --notarize-profile requires a value" >&2; exit 1; fi
      NOTARIZE_PROFILE="$2"; shift 2 ;;
    --flutter-app)
      if [ $# -lt 2 ]; then echo "error: --flutter-app requires a value" >&2; exit 1; fi
      FLUTTER_APP="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

if [ -z "${TAG}" ]; then
  TAG="dev-$(git rev-parse --short HEAD)"
fi

if [[ ! "${TAG}" =~ ^[A-Za-z0-9._-]+$ ]] || [[ "${TAG}" == "." ]] || [[ "${TAG}" == ".." ]] || [[ "${TAG}" == *..* ]]; then
  echo "error: invalid --tag '${TAG}' (must match ^[A-Za-z0-9._-]+$ without '..')" >&2
  exit 1
fi
if [[ ! "${ARCH}" =~ ^[A-Za-z0-9_-]+$ ]]; then
  echo "error: invalid --arch '${ARCH}' (must match ^[A-Za-z0-9_-]+$)" >&2
  exit 1
fi
if [ -z "${OUT_DIR}" ]; then
  echo "error: --out-dir must not be empty" >&2
  exit 1
fi
if [ -n "${NOTARIZE_PROFILE}" ] && [ -z "${SIGN_IDENTITY}" ]; then
  echo "error: --notarize-profile requires --sign-identity (Developer ID signing is mandatory for notarization)" >&2
  exit 1
fi
if [ -n "${FLUTTER_APP}" ]; then
  if [ ! -d "${FLUTTER_APP}" ]; then
    echo "error: --flutter-app path is not a directory: ${FLUTTER_APP}" >&2
    exit 1
  fi
  case "${FLUTTER_APP}" in
    *.app|*.app/) ;;
    *) echo "error: --flutter-app must point to a .app bundle: ${FLUTTER_APP}" >&2; exit 1 ;;
  esac
fi

# sign_path <path> [--deep]: ad-hoc by default; Developer ID + hardened runtime when requested.
sign_path() {
  local target="$1"; local deep="${2:-}"
  if [ -n "${SIGN_IDENTITY}" ]; then
    if [ "${deep}" = "--deep" ]; then
      codesign --force --deep --options runtime --timestamp --sign "${SIGN_IDENTITY}" "${target}"
    else
      codesign --force --options runtime --timestamp --sign "${SIGN_IDENTITY}" "${target}"
    fi
  else
    if [ "${deep}" = "--deep" ]; then
      codesign --force --deep --sign - "${target}"
    else
      codesign --force --sign - "${target}"
    fi
  fi
}

# notarize_path <path-to-app-or-dmg>: submit, wait, staple. Apps are zipped first.
notarize_path() {
  local target="$1"
  local submit_path="${target}"
  local tmp_zip=""
  if [ -d "${target}" ]; then
    tmp_zip="$(mktemp -d)/notarize.zip"
    ditto -c -k --keepParent "${target}" "${tmp_zip}"
    submit_path="${tmp_zip}"
  fi
  echo "==> Notarizing ${target} (profile: ${NOTARIZE_PROFILE})"
  xcrun notarytool submit "${submit_path}" --keychain-profile "${NOTARIZE_PROFILE}" --wait
  xcrun stapler staple "${target}"
  xcrun stapler validate "${target}"
  if [ -n "${tmp_zip}" ]; then rm -rf "$(dirname "${tmp_zip}")"; fi
}

if [ -z "${QT5_PREFIX:-}" ]; then
  if command -v brew >/dev/null 2>&1; then
    QT5_PREFIX="$(brew --prefix qt@5)"
  else
    echo "error: QT5_PREFIX not set and brew not found" >&2
    exit 1
  fi
fi

MACDEPLOYQT="${QT5_PREFIX}/bin/macdeployqt"
if [ ! -x "${MACDEPLOYQT}" ]; then
  echo "error: macdeployqt not found at ${MACDEPLOYQT}" >&2
  exit 1
fi

for req in src/omnicored src/omnicore-cli src/bitcoin-tx src/bitcoin-wallet src/qt/omnicore-qt; do
  if [ ! -x "${req}" ]; then
    echo "error: required binary missing: ${req}" >&2
    exit 1
  fi
done

PKG="mastercoin-core-${TAG}-${ARCH}-apple-darwin"
STAGE="${OUT_DIR}/${PKG}"
APP="${STAGE}/Mastercoin-Qt.app"

rm -rf "${STAGE}"
mkdir -p "${STAGE}/bin" "${STAGE}/lib"

echo "==> Building Mastercoin-Qt.app bundle metadata"
rm -rf Mastercoin-Qt.app
make \
  Mastercoin-Qt.app/Contents/PkgInfo \
  Mastercoin-Qt.app/Contents/Resources/empty.lproj \
  Mastercoin-Qt.app/Contents/Resources/bitcoin.icns \
  Mastercoin-Qt.app/Contents/Info.plist \
  Mastercoin-Qt.app/Contents/Resources/Base.lproj/InfoPlist.strings
mkdir -p Mastercoin-Qt.app/Contents/MacOS
cp src/qt/omnicore-qt Mastercoin-Qt.app/Contents/MacOS/Mastercoin-Qt
chmod 755 Mastercoin-Qt.app/Contents/MacOS/Mastercoin-Qt

cp -R Mastercoin-Qt.app "${APP}"
strip -x "${APP}/Contents/MacOS/Mastercoin-Qt" || true

echo "==> Running macdeployqt on ${APP}"
"${MACDEPLOYQT}" "${APP}" -verbose=1

BREW_PREFIX=""
if command -v brew >/dev/null 2>&1; then
  BREW_PREFIX="$(brew --prefix)"
fi

# Helper: returns 0 if path is a Mach-O binary/dylib
is_macho() {
  local f="$1"
  [ -f "$f" ] && [ ! -L "$f" ] && file -b "$f" | grep -q 'Mach-O'
}

# Helper: list non-system dylib dependencies that may need bundling
candidate_deps() {
  local f="$1"
  otool -L "$f" | tail -n +2 | awk '{print $1}' | grep -E '^(/opt/homebrew/|/usr/local/|@rpath/|@loader_path/)' || true
}

# Helper: resolve a @rpath/... or @loader_path/... dylib basename on the build host
resolve_host_dylib() {
  local dep="$1"
  local base="$(basename "${dep}")"
  if [ -f "${dep}" ]; then
    echo "${dep}"
    return 0
  fi
  for root in "${BREW_PREFIX}/lib" "${QT5_PREFIX}/lib" /opt/homebrew/lib /usr/local/lib; do
    if [ -n "${root}" ] && [ -f "${root}/${base}" ]; then
      echo "${root}/${base}"
      return 0
    fi
  done
  if [ -n "${BREW_PREFIX}" ] && [ -d "${BREW_PREFIX}/opt" ]; then
    local found
    found="$(find "${BREW_PREFIX}/opt" -maxdepth 3 -name "${base}" 2>/dev/null | head -n 1 || true)"
    if [ -n "${found}" ]; then
      echo "${found}"
      return 0
    fi
  fi
  return 1
}

echo "==> Sweeping remaining Homebrew/local and @rpath dylibs inside ${APP}"
mkdir -p "${APP}/Contents/Frameworks"
for pass in 1 2 3 4 5 6 7 8; do
  changed=0
  while IFS= read -r -d '' macho; do
    if ! is_macho "${macho}"; then
      continue
    fi
    self_id="$(otool -D "${macho}" | tail -n +2 | head -n 1 || true)"
    while IFS= read -r dep; do
      [ -z "${dep}" ] && continue
      if [ "${dep}" = "${self_id}" ]; then
        continue
      fi
      # Skip @rpath/Qt*.framework/... references that already resolve inside Contents/Frameworks
      if [[ "${dep}" == @rpath/*.framework/* ]]; then
        fw_rel="${dep#@rpath/}"
        if [ -f "${APP}/Contents/Frameworks/${fw_rel}" ]; then
          continue
        fi
      fi
      # Skip @loader_path/... if the target already exists alongside the referencing binary
      if [[ "${dep}" == @loader_path/* ]]; then
        lp_rel="${dep#@loader_path/}"
        macho_dir="$(dirname "${macho}")"
        if [ -f "${macho_dir}/${lp_rel}" ]; then
          continue
        fi
      fi
      base="$(basename "${dep}")"
      dest="${APP}/Contents/Frameworks/${base}"
      if [ ! -f "${dest}" ]; then
        src_dylib="$(resolve_host_dylib "${dep}" || true)"
        if [ -z "${src_dylib}" ]; then
          echo "error: could not locate transitive dylib ${dep} (referenced by ${macho})" >&2
          exit 1
        fi
        cp -L "${src_dylib}" "${dest}"
        chmod 755 "${dest}"
        install_name_tool -id "@executable_path/../Frameworks/${base}" "${dest}"
        changed=1
      fi
      chmod u+w "${macho}"
      install_name_tool -change "${dep}" "@executable_path/../Frameworks/${base}" "${macho}"
      changed=1
    done < <(candidate_deps "${macho}")
  done < <(find "${APP}/Contents" -type f -print0)
  if [ "${changed}" -eq 0 ]; then
    break
  fi
done

# Fix any framework/dylib self-IDs that still point to /opt/homebrew or /usr/local
while IFS= read -r -d '' macho; do
  if ! is_macho "${macho}"; then
    continue
  fi
  self_id="$(otool -D "${macho}" | tail -n +2 | head -n 1 || true)"
  if echo "${self_id}" | grep -qE '^(/opt/homebrew/|/usr/local/)'; then
    base="$(basename "${macho}")"
    chmod u+w "${macho}"
    install_name_tool -id "@executable_path/../Frameworks/${base}" "${macho}"
  fi
done < <(find "${APP}/Contents/Frameworks" "${APP}/Contents/PlugIns" -type f -print0 2>/dev/null || true)

echo "==> Staging CLI and Rust binaries into ${STAGE}/bin"
cp src/omnicored src/omnicore-cli src/bitcoin-tx src/bitcoin-wallet "${STAGE}/bin/"

RUST_BINS=(
  contrib/mastercoin/poc-rs/target/release/mastercoin-shielded
  rust/target/release/mastercoin-desktop
  rust/target/release/mastercoin-dlc
  rust/target/release/mastercoin-indexer
  rust/target/release/mastercoin-issuer
  rust/target/release/mastercoin-mcp
  rust/target/release/mastercoin-pqsb
  rust/target/release/mastercoin-private-sender
  rust/target/release/mastercoin-proxy
  rust/target/release/mastercoin-shielded-bridge
  rust/target/release/mastercoin-shielded-operator
  rust/target/release/mastercoin-shielded-pool
  rust/target/release/mastercoin-shielded-wallet
  rust/target/release/mastercoin-sponsor
  rust/target/release/mastercoin-swap
  rust/target/release/mastercoin-tx
  rust/target/release/mastercoin-wot
)

for bin in "${RUST_BINS[@]}"; do
  if [ -x "${bin}" ]; then
    cp "${bin}" "${STAGE}/bin/"
  elif [ "${ALLOW_MISSING_RUST}" -eq 1 ]; then
    echo "note: skipping unbuilt Rust binary ${bin} (--allow-missing-rust)"
  else
    echo "error: required Rust release binary missing: ${bin}" >&2
    exit 1
  fi
done

for f in "${STAGE}/bin/"*; do
  if is_macho "$f"; then
    strip -x "$f" || true
  fi
done

echo "==> Bundling non-system dylibs for CLI binaries into ${STAGE}/lib"
for pass in 1 2 3 4 5 6 7 8; do
  changed=0
  for dir in "${STAGE}/bin" "${STAGE}/lib"; do
    while IFS= read -r -d '' macho; do
      if ! is_macho "${macho}"; then
        continue
      fi
      self_id="$(otool -D "${macho}" | tail -n +2 | head -n 1 || true)"
      while IFS= read -r dep; do
        [ -z "${dep}" ] && continue
        if [ "${dep}" = "${self_id}" ]; then
          continue
        fi
        if [[ "${dep}" == @loader_path/* ]]; then
          lp_rel="${dep#@loader_path/}"
          macho_dir="$(dirname "${macho}")"
          if [ -f "${macho_dir}/${lp_rel}" ]; then
            continue
          fi
        fi
        base="$(basename "${dep}")"
        dest="${STAGE}/lib/${base}"
        if [ ! -f "${dest}" ]; then
          src_dylib="$(resolve_host_dylib "${dep}" || true)"
          if [ -z "${src_dylib}" ]; then
            echo "error: could not locate transitive CLI dylib ${dep} (referenced by ${macho})" >&2
            exit 1
          fi
          cp -L "${src_dylib}" "${dest}"
          chmod 755 "${dest}"
          install_name_tool -id "@loader_path/${base}" "${dest}"
          changed=1
        fi
        chmod u+w "${macho}"
        if [ "${dir}" = "${STAGE}/bin" ]; then
          install_name_tool -change "${dep}" "@executable_path/../lib/${base}" "${macho}"
        else
          install_name_tool -change "${dep}" "@loader_path/${base}" "${macho}"
        fi
        changed=1
      done < <(candidate_deps "${macho}")
    done < <(find "${dir}" -maxdepth 1 -type f -print0)
  done
  if [ "${changed}" -eq 0 ]; then
    break
  fi
done

# Convenience aliases (Mastercoin-Qt CLI points to the self-contained .app binary)
(
  cd "${STAGE}/bin"
  ln -sf omnicored mastercoind
  ln -sf omnicore-cli mastercoin-cli
  ln -sf ../Mastercoin-Qt.app/Contents/MacOS/Mastercoin-Qt omnicore-qt
  ln -sf ../Mastercoin-Qt.app/Contents/MacOS/Mastercoin-Qt mastercoin-qt
)

FLUTTER_APP_DEST=""
if [ -n "${FLUTTER_APP}" ]; then
  flutter_base="$(basename "${FLUTTER_APP%/}")"
  FLUTTER_APP_DEST="${STAGE}/${flutter_base}"
  echo "==> Staging Flutter app ${FLUTTER_APP} as ${FLUTTER_APP_DEST}"
  rm -rf "${FLUTTER_APP_DEST}"
  cp -R "${FLUTTER_APP}" "${FLUTTER_APP_DEST}"
fi

if [ -n "${SIGN_IDENTITY}" ]; then
  echo "==> Developer ID signing (${SIGN_IDENTITY}) with hardened runtime"
else
  echo "==> Ad-hoc code signing Mach-O binaries and Mastercoin-Qt.app (required on Apple Silicon)"
fi
for dylib in "${STAGE}/lib/"*.dylib; do
  if [ -f "${dylib}" ]; then
    sign_path "${dylib}"
  fi
done
for f in "${STAGE}/bin/"*; do
  if is_macho "$f"; then
    sign_path "$f"
  fi
done
sign_path "${APP}" --deep
if [ -n "${FLUTTER_APP_DEST}" ]; then
  sign_path "${FLUTTER_APP_DEST}" --deep
fi

echo "==> Verifying zero host-local dependencies and complete transitive closure"
LEAKS=0
while IFS= read -r -d '' macho; do
  if ! is_macho "${macho}"; then
    continue
  fi
  self_id="$(otool -D "${macho}" | tail -n +2 | head -n 1 || true)"
  macho_dir="$(dirname "${macho}")"
  while IFS= read -r dep; do
    [ -z "${dep}" ] && continue
    if [ "${dep}" = "${self_id}" ]; then
      continue
    fi
    case "${dep}" in
      /usr/lib/*|/System/Library/*)
        ;;
      /opt/homebrew/*|/usr/local/*)
        echo "ERROR: non-portable host dylib reference in ${macho}: ${dep}" >&2
        LEAKS=1
        ;;
      @executable_path/*)
        rel="${dep#@executable_path/}"
        if [[ "${macho}" == "${APP}/"* ]]; then
          target="${APP}/Contents/MacOS/${rel}"
        else
          target="${STAGE}/bin/${rel}"
        fi
        if [ ! -e "${target}" ]; then
          echo "ERROR: missing @executable_path target in ${macho}: ${dep} (expected ${target})" >&2
          LEAKS=1
        fi
        ;;
      @loader_path/*)
        rel="${dep#@loader_path/}"
        target="${macho_dir}/${rel}"
        if [ ! -e "${target}" ]; then
          echo "ERROR: missing @loader_path target in ${macho}: ${dep} (expected ${target})" >&2
          LEAKS=1
        fi
        ;;
      @rpath/*)
        rel="${dep#@rpath/}"
        if [[ "${macho}" == "${APP}/"* ]] && [ -e "${APP}/Contents/Frameworks/${rel}" ]; then
          :
        elif [ -e "${STAGE}/lib/${rel}" ]; then
          :
        else
          echo "ERROR: unresolved @rpath target in ${macho}: ${dep}" >&2
          LEAKS=1
        fi
        ;;
      *)
        echo "ERROR: unexpected dylib reference in ${macho}: ${dep}" >&2
        LEAKS=1
        ;;
    esac
  done < <(otool -L "${macho}" | tail -n +2 | awk '{print $1}')
done < <(find "${STAGE}" -type f -print0)

if [ "${LEAKS}" -ne 0 ]; then
  echo "error: release bundle has non-portable or missing dynamic library references!" >&2
  exit 1
fi

echo "==> Verifying Apple Silicon code signatures"
codesign --verify --deep --strict "${APP}"
if [ -n "${FLUTTER_APP_DEST}" ]; then
  codesign --verify --deep --strict "${FLUTTER_APP_DEST}"
fi
for dylib in "${STAGE}/lib/"*.dylib; do
  if [ -f "${dylib}" ]; then
    codesign --verify --strict "${dylib}"
  fi
done
for f in "${STAGE}/bin/"*; do
  if is_macho "$f"; then
    codesign --verify --strict "$f"
  fi
done

cp README.md COPYING SECURITY.md "${STAGE}/"

echo "==> Creating tarball ${OUT_DIR}/${PKG}.tar.gz"
tar -C "${OUT_DIR}" -czf "${OUT_DIR}/${PKG}.tar.gz" "${PKG}"
(cd "${OUT_DIR}" && shasum -a 256 "${PKG}.tar.gz" > "${PKG}.tar.gz.sha256")
ls -lh "${OUT_DIR}/${PKG}.tar.gz"
cat "${OUT_DIR}/${PKG}.tar.gz.sha256"

if [ "${BUILD_DMG}" -eq 1 ]; then
  echo "==> Creating drag-and-drop DMG ${OUT_DIR}/${PKG}.dmg"
  DMG_STAGE="${OUT_DIR}/.dmg-stage-${PKG}"
  rm -rf "${DMG_STAGE}"
  mkdir -p "${DMG_STAGE}"
  cp -R "${APP}" "${DMG_STAGE}/Mastercoin-Qt.app"
  if [ -n "${FLUTTER_APP_DEST}" ]; then
    cp -R "${FLUTTER_APP_DEST}" "${DMG_STAGE}/$(basename "${FLUTTER_APP_DEST}")"
  fi
  ln -s /Applications "${DMG_STAGE}/Applications"
  hdiutil create \
    -volname "Mastercoin Core ${TAG}" \
    -srcfolder "${DMG_STAGE}" \
    -ov -format UDZO \
    "${OUT_DIR}/${PKG}.dmg"
  rm -rf "${DMG_STAGE}"
  (cd "${OUT_DIR}" && shasum -a 256 "${PKG}.dmg" > "${PKG}.dmg.sha256")
  ls -lh "${OUT_DIR}/${PKG}.dmg"
  cat "${OUT_DIR}/${PKG}.dmg.sha256"
fi

if [ -n "${NOTARIZE_PROFILE}" ]; then
  notarize_path "${APP}"
  if [ -n "${FLUTTER_APP_DEST}" ]; then
    notarize_path "${FLUTTER_APP_DEST}"
  fi
  if [ "${BUILD_DMG}" -eq 1 ]; then
    notarize_path "${OUT_DIR}/${PKG}.dmg"
    (cd "${OUT_DIR}" && shasum -a 256 "${PKG}.dmg" > "${PKG}.dmg.sha256")
  fi
fi

echo "==> macOS release bundle verified cleanly!"
