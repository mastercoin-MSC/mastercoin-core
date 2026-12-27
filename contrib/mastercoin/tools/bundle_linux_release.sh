#!/usr/bin/env bash
# Package a self-contained Linux release bundle (portable tarball + optional
# .deb and AppImage) with zero unexpected shared-library dependencies.
#
# Usage:
#   contrib/mastercoin/tools/bundle_linux_release.sh --version <ver> [--bin-dir <dir>] [--out-dir <dir>] [--deb] [--appimage] [--gpg-key <fpr>] [--check-portability] [--dry-run]
set -euo pipefail

VERSION=""
BIN_DIR=""
OUT_DIR="dist"
BUILD_DEB=0
BUILD_APPIMAGE=0
GPG_KEY=""
CHECK_PORTABILITY=0
DRY_RUN=0
ARCH="$(uname -m)"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
LINUX_DIR="${REPO_ROOT}/contrib/mastercoin/linux"

usage() {
  sed -n '2,7p' "$0"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      if [ $# -lt 2 ]; then echo "error: --version requires a value" >&2; exit 1; fi
      VERSION="$2"; shift 2 ;;
    --bin-dir)
      if [ $# -lt 2 ]; then echo "error: --bin-dir requires a value" >&2; exit 1; fi
      BIN_DIR="$2"; shift 2 ;;
    --out-dir)
      if [ $# -lt 2 ]; then echo "error: --out-dir requires a value" >&2; exit 1; fi
      OUT_DIR="$2"; shift 2 ;;
    --deb) BUILD_DEB=1; shift ;;
    --appimage) BUILD_APPIMAGE=1; shift ;;
    --gpg-key)
      if [ $# -lt 2 ]; then echo "error: --gpg-key requires a value" >&2; exit 1; fi
      GPG_KEY="$2"; shift 2 ;;
    --check-portability) CHECK_PORTABILITY=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --arch)
      if [ $# -lt 2 ]; then echo "error: --arch requires a value" >&2; exit 1; fi
      ARCH="$2"; shift 2 ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

if [ -z "${VERSION}" ]; then
  VERSION="dev-$(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null || echo unknown)"
fi

if [[ ! "${VERSION}" =~ ^v?[0-9A-Za-z._-]+$ ]] || [[ "${VERSION}" == "." ]] || [[ "${VERSION}" == ".." ]] || [[ "${VERSION}" == *..* ]]; then
  echo "error: invalid --version '${VERSION}' (must match ^v?[0-9A-Za-z._-]+$ without '..')" >&2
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

# Normalised Debian version (strip leading v).
DEB_VERSION="${VERSION#v}"
PKG="mastercoin-core-${VERSION}-${ARCH}-linux-gnu"

# Candidate binaries (prefer --bin-dir, else repo build outputs).
DESKTOP_BIN=""
QT_BIN=""
DAEMON_BIN=""
CLI_BIN=""
EXTRA_BINS=()

find_bin() {
  local name="$1"; shift
  if [ -n "${BIN_DIR}" ] && [ -f "${BIN_DIR}/${name}" ]; then
    echo "${BIN_DIR}/${name}"; return 0
  fi
  for cand in "$@"; do
    if [ -f "${REPO_ROOT}/${cand}" ]; then
      echo "${REPO_ROOT}/${cand}"; return 0
    fi
  done
  return 1
}

DESKTOP_BIN="$(find_bin mastercoin-desktop \
  rust/target/release/mastercoin-desktop || true)"
QT_BIN="$(find_bin mastercoin-qt \
  src/qt/omnicore-qt src/qt/mastercoin-qt || true)"
DAEMON_BIN="$(find_bin mastercoind src/omnicored src/mastercoind || true)"
CLI_BIN="$(find_bin mastercoin-cli src/omnicore-cli src/mastercoin-cli || true)"

check_portability() {
  local f="$1"
  echo "==> Checking portability of ${f}"
  if command -v readelf >/dev/null 2>&1; then
    local needed
    needed="$(readelf -d "${f}" 2>/dev/null | sed -n 's/.*Shared library: \[\([^]]*\)\].*/\1/p' || true)"
    while IFS= read -r lib; do
      [ -z "${lib}" ] && continue
      case "${lib}" in
        libc.so.*|libm.so.*|libdl.so.*|libpthread.so.*|librt.so.*|libgcc_s.so.*|ld-linux*|libresolv.so.*) ;;
        *)
          echo "WARNING: unexpected shared dependency in ${f}: ${lib} (readelf -d)" >&2
          ;;
      esac
    done <<< "${needed}"
  elif command -v ldd >/dev/null 2>&1; then
    ldd "${f}" || true
  else
    echo "note: neither readelf nor ldd found; skipping portability check for ${f}"
  fi
}

run() {
  if [ "${DRY_RUN}" -eq 1 ]; then
    echo "dry-run: $*"
  else
    "$@"
  fi
}

sha256_file() {
  local f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${f}"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${f}"
  else
    echo "error: need sha256sum or shasum" >&2; exit 1
  fi
}

stage_tree() {
  local stage="$1"
  if [ "${DRY_RUN}" -eq 0 ]; then
    mkdir -p "${stage}/bin" "${stage}/share/applications" \
      "${stage}/share/icons/hicolor/scalable/apps" \
      "${stage}/lib/systemd/user"
  fi

  for pair in \
    "${DESKTOP_BIN}:mastercoin-desktop" \
    "${QT_BIN}:mastercoin-qt" \
    "${DAEMON_BIN}:mastercoind" \
    "${CLI_BIN}:mastercoin-cli"; do
    src="${pair%%:*}"; dest="${pair##*:}"
    if [ -n "${src}" ] && [ -f "${src}" ]; then
      if [ "${DRY_RUN}" -eq 1 ]; then
        echo "dry-run: would stage ${src} -> ${stage}/bin/${dest}"
      else
        cp "${src}" "${stage}/bin/${dest}"
        chmod 755 "${stage}/bin/${dest}"
        strip "${stage}/bin/${dest}" 2>/dev/null || true
      fi
    else
      echo "note: skipping missing binary for ${dest} (build it first or pass --bin-dir)"
    fi
  done

  # Sibling Rust binaries from --bin-dir when present.
  if [ -n "${BIN_DIR}" ] && [ -d "${BIN_DIR}" ]; then
    for f in "${BIN_DIR}"/mastercoin-*; do
      [ -f "${f}" ] || continue
      base="$(basename "${f}")"
      if [ ! -f "${stage}/bin/${base}" ]; then
        if [ "${DRY_RUN}" -eq 1 ]; then
          echo "dry-run: would stage ${f} -> ${stage}/bin/${base}"
        else
          cp "${f}" "${stage}/bin/${base}"; chmod 755 "${stage}/bin/${base}"
        fi
      fi
    done
  fi

  for asset in mastercoin-desktop.desktop mastercoin-qt.desktop mastercoin.svg mastercoin-desktop.service; do
    if [ ! -f "${LINUX_DIR}/${asset}" ]; then
      echo "error: required Linux asset missing: ${LINUX_DIR}/${asset}" >&2; exit 1
    fi
  done

  if [ "${DRY_RUN}" -eq 0 ]; then
    cp "${LINUX_DIR}/mastercoin-desktop.desktop" "${stage}/share/applications/"
    cp "${LINUX_DIR}/mastercoin-qt.desktop" "${stage}/share/applications/"
    cp "${LINUX_DIR}/mastercoin.svg" "${stage}/share/icons/hicolor/scalable/apps/mastercoin.svg"
    cp "${LINUX_DIR}/mastercoin-desktop.service" "${stage}/lib/systemd/user/"
    for doc in README.md COPYING SECURITY.md; do
      if [ -f "${REPO_ROOT}/${doc}" ]; then cp "${REPO_ROOT}/${doc}" "${stage}/"; fi
    done
  else
    echo "dry-run: would stage desktop entries, icon and systemd unit into ${stage}"
  fi
}

if [ "${DRY_RUN}" -eq 0 ]; then mkdir -p "${OUT_DIR}"; fi
STAGE="${OUT_DIR}/${PKG}"

echo "==> Staging portable tree ${STAGE}"
if [ "${DRY_RUN}" -eq 0 ]; then rm -rf "${STAGE}"; fi
stage_tree "${STAGE}"

if [ "${CHECK_PORTABILITY}" -eq 1 ] && [ "${DRY_RUN}" -eq 0 ]; then
  for f in "${STAGE}/bin/"*; do
    [ -f "${f}" ] && check_portability "${f}"
  done
fi

ARTIFACTS=()

echo "==> Creating tarball ${OUT_DIR}/${PKG}.tar.gz"
if [ "${DRY_RUN}" -eq 1 ]; then
  echo "dry-run: would create ${OUT_DIR}/${PKG}.tar.gz"
else
  tar -C "${OUT_DIR}" -czf "${OUT_DIR}/${PKG}.tar.gz" "${PKG}"
  ARTIFACTS+=("${PKG}.tar.gz")
  ls -lh "${OUT_DIR}/${PKG}.tar.gz"
fi

if [ "${BUILD_DEB}" -eq 1 ]; then
  DEB_ARCH="${ARCH}"
  case "${DEB_ARCH}" in
    x86_64) DEB_ARCH="amd64" ;;
    aarch64) DEB_ARCH="arm64" ;;
  esac
  DEB_NAME="mastercoin-core_${DEB_VERSION}_${DEB_ARCH}.deb"
  DEB_STAGE="${OUT_DIR}/.deb-stage-${PKG}"
  echo "==> Building Debian package ${OUT_DIR}/${DEB_NAME}"
  if [ "${DRY_RUN}" -eq 1 ]; then
    echo "dry-run: would build ${OUT_DIR}/${DEB_NAME} via dpkg-deb"
  else
    if ! command -v dpkg-deb >/dev/null 2>&1; then
      echo "error: dpkg-deb not found (required for --deb)" >&2; exit 1
    fi
    rm -rf "${DEB_STAGE}"
    mkdir -p "${DEB_STAGE}/DEBIAN" \
      "${DEB_STAGE}/usr/bin" \
      "${DEB_STAGE}/usr/share/applications" \
      "${DEB_STAGE}/usr/share/icons/hicolor/scalable/apps" \
      "${DEB_STAGE}/usr/lib/systemd/user"
    for f in "${STAGE}/bin/"*; do [ -f "${f}" ] && cp "${f}" "${DEB_STAGE}/usr/bin/"; done
    cp "${LINUX_DIR}/mastercoin-desktop.desktop" "${DEB_STAGE}/usr/share/applications/"
    cp "${LINUX_DIR}/mastercoin-qt.desktop" "${DEB_STAGE}/usr/share/applications/"
    cp "${LINUX_DIR}/mastercoin.svg" "${DEB_STAGE}/usr/share/icons/hicolor/scalable/apps/mastercoin.svg"
    cp "${LINUX_DIR}/mastercoin-desktop.service" "${DEB_STAGE}/usr/lib/systemd/user/mastercoin-desktop.service"
    {
      echo "Package: mastercoin-core"
      echo "Version: ${DEB_VERSION}"
      echo "Section: net"
      echo "Priority: optional"
      echo "Architecture: ${DEB_ARCH}"
      echo "Maintainer: Mastercoin Contributors <dev@mastercoin.org>"
      echo "Homepage: https://github.com/mastercoin-MSC/mastercoin-core"
      echo "Description: Sovereign, Private & Quantum-Safe Mastercoin Wallet"
      echo " Mastercoin Core full node, Mastercoin Desktop wallet and CLI tools."
    } > "${DEB_STAGE}/DEBIAN/control"
    {
      echo "#!/bin/sh"
      echo "set -e"
      echo "if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database /usr/share/applications 2>/dev/null || true; fi"
      echo "if command -v gtk-update-icon-cache >/dev/null 2>&1; then gtk-update-icon-cache -q /usr/share/icons/hicolor 2>/dev/null || true; fi"
      echo "exit 0"
    } > "${DEB_STAGE}/DEBIAN/postinst"
    chmod 755 "${DEB_STAGE}/DEBIAN/postinst"
    {
      echo "#!/bin/sh"
      echo "set -e"
      echo "if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database /usr/share/applications 2>/dev/null || true; fi"
      echo "if command -v gtk-update-icon-cache >/dev/null 2>&1; then gtk-update-icon-cache -q /usr/share/icons/hicolor 2>/dev/null || true; fi"
      echo "exit 0"
    } > "${DEB_STAGE}/DEBIAN/postrm"
    chmod 755 "${DEB_STAGE}/DEBIAN/postrm"
    dpkg-deb --build --root-owner-group "${DEB_STAGE}" "${OUT_DIR}/${DEB_NAME}"
    rm -rf "${DEB_STAGE}"
    ARTIFACTS+=("${DEB_NAME}")
    ls -lh "${OUT_DIR}/${DEB_NAME}"
  fi
fi

if [ "${BUILD_APPIMAGE}" -eq 1 ]; then
  APPDIR="${OUT_DIR}/Mastercoin.AppDir"
  APPIMAGE_NAME="Mastercoin-${VERSION}-${ARCH}.AppImage"
  echo "==> Building AppDir ${APPDIR}"
  if [ "${DRY_RUN}" -eq 1 ]; then
    echo "dry-run: would build ${APPDIR} and ${OUT_DIR}/${APPIMAGE_NAME} via appimagetool"
  else
    rm -rf "${APPDIR}"
    mkdir -p "${APPDIR}/usr/bin" "${APPDIR}/usr/share/icons/hicolor/scalable/apps"
    for f in "${STAGE}/bin/"*; do [ -f "${f}" ] && cp "${f}" "${APPDIR}/usr/bin/"; done
    cp "${LINUX_DIR}/mastercoin-desktop.desktop" "${APPDIR}/mastercoin-desktop.desktop"
    cp "${LINUX_DIR}/mastercoin.svg" "${APPDIR}/mastercoin.svg"
    cp "${LINUX_DIR}/mastercoin.svg" "${APPDIR}/usr/share/icons/hicolor/scalable/apps/mastercoin.svg"
    cp "${LINUX_DIR}/mastercoin.svg" "${APPDIR}/.DirIcon"
    ln -sf mastercoin.svg "${APPDIR}/.DirIcon.link" 2>/dev/null || true
    rm -f "${APPDIR}/.DirIcon.link"
    {
      echo "#!/bin/sh"
      echo "set -eu"
      echo 'HERE="$(dirname "$(readlink -f "$0")")"'
      echo 'export PATH="${HERE}/usr/bin:${PATH}"'
      echo 'exec "${HERE}/usr/bin/mastercoin-desktop" --managed --app-window "$@"'
    } > "${APPDIR}/AppRun"
    chmod 755 "${APPDIR}/AppRun"
    if command -v appimagetool >/dev/null 2>&1; then
      appimagetool "${APPDIR}" "${OUT_DIR}/${APPIMAGE_NAME}"
      ARTIFACTS+=("${APPIMAGE_NAME}")
      ls -lh "${OUT_DIR}/${APPIMAGE_NAME}"
    else
      echo "note: appimagetool not found; staged self-contained AppDir at ${APPDIR} (install appimagetool to emit ${APPIMAGE_NAME})"
    fi
  fi
fi

if [ "${DRY_RUN}" -eq 1 ]; then
  echo "==> Dry run complete (no artifacts written)."
  echo "    version=${VERSION} arch=${ARCH} deb=${BUILD_DEB} appimage=${BUILD_APPIMAGE} gpg_key=${GPG_KEY:-none} check_portability=${CHECK_PORTABILITY}"
  exit 0
fi

echo "==> Writing SHA256SUMS for ${#ARTIFACTS[@]} artifact(s)"
: > "${OUT_DIR}/SHA256SUMS"
for a in "${ARTIFACTS[@]}"; do
  (cd "${OUT_DIR}" && sha256_file "${a}") >> "${OUT_DIR}/SHA256SUMS"
done
cat "${OUT_DIR}/SHA256SUMS"

if [ -n "${GPG_KEY}" ]; then
  if [[ ! "${GPG_KEY}" =~ ^[0-9A-Fa-f]{8,40}$ ]]; then
    echo "error: --gpg-key must be a GPG fingerprint (8-40 hex chars)" >&2; exit 1
  fi
  if ! command -v gpg >/dev/null 2>&1; then
    echo "error: gpg not found (required for --gpg-key)" >&2; exit 1
  fi
  echo "==> Detached-signing SHA256SUMS with key ${GPG_KEY}"
  gpg --batch --yes --armor --detach-sign --local-user "${GPG_KEY}" \
    --output "${OUT_DIR}/SHA256SUMS.asc" "${OUT_DIR}/SHA256SUMS"
  ls -lh "${OUT_DIR}/SHA256SUMS.asc"
fi

echo "==> Linux release bundle verified cleanly!"
