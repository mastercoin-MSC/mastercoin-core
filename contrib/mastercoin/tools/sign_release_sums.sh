#!/usr/bin/env bash
# Maintainer GPG signing ceremony helper for Mastercoin Core releases (#448).
#
# Runs locally on the maintainer's signing machine (never in CI):
#   1. Verifies the downloaded release artifact directory (hashes + archive
#      contents) before signing via verify_release_artifacts.py --allow-unsigned.
#   2. Produces detached ASCII-armored SHA256SUMS.asc using the pinned
#      SECURITY.md signing key (5E2B CEFB ED00 B4FE 2F58 0628 11C9 6EA5 94D5 694D).
#   3. Re-verifies the signed directory with --gpg-verify from a clean isolated
#      temporary keyring seeded strictly from SECURITY.md.
#
# Usage:
#   contrib/mastercoin/tools/sign_release_sums.sh --dir <release_dir> --tag v24.1.0 [--platform all|linux|macos|windows]

set -euo pipefail

EXPECTED_FPR="5E2BCEFBED00B4FE2F58062811C96EA594D5694D"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
VERIFIER="${SCRIPT_DIR}/verify_release_artifacts.py"
SECURITY_MD="${REPO_ROOT}/SECURITY.md"

RELEASE_DIR=""
TAG=""
PLATFORM="all"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir) RELEASE_DIR="${2:-}"; shift 2 ;;
    --tag) TAG="${2:-}"; shift 2 ;;
    --platform) PLATFORM="${2:-}"; shift 2 ;;
    -h|--help)
      sed -n '2,15p' "$0"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "${RELEASE_DIR}" || -z "${TAG}" ]]; then
  echo "ERROR: --dir <release_dir> and --tag <vX.Y.Z> are required." >&2
  exit 2
fi

if [[ ! -f "${RELEASE_DIR}/SHA256SUMS" ]]; then
  echo "ERROR: ${RELEASE_DIR}/SHA256SUMS not found." >&2
  exit 1
fi

echo "==> Step 1: Pre-sign artifact & hash verification (${TAG}, platform=${PLATFORM})"
python3 "${VERIFIER}" "${RELEASE_DIR}" --tag "${TAG}" --platform "${PLATFORM}" --allow-unsigned

echo "==> Step 2: Signing SHA256SUMS -> SHA256SUMS.asc with key ${EXPECTED_FPR}"
gpg --batch --yes --armor --detach-sign \
  --local-user "${EXPECTED_FPR}!" \
  --output "${RELEASE_DIR}/SHA256SUMS.asc" \
  "${RELEASE_DIR}/SHA256SUMS"

echo "==> Step 3: Post-sign isolated verification against SECURITY.md"
python3 "${VERIFIER}" "${RELEASE_DIR}" \
  --tag "${TAG}" \
  --platform "${PLATFORM}" \
  --gpg-verify \
  --security-md "${SECURITY_MD}" \
  --expected-fpr "${EXPECTED_FPR}"

echo "DONE: ${RELEASE_DIR}/SHA256SUMS.asc signed and verified against ${EXPECTED_FPR}."
