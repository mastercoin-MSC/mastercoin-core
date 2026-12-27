#!/usr/bin/env bash
# 1-command WSL2 Ubuntu deploy helper for public-signet-swap-maker.service (#916).
# Usage (from repository root):
#   sudo bash contrib/mastercoin/signet-maker/deploy.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
INSTALL_DIR="/opt/mastercoin/signet-maker"
ENV_DIR="/etc/mastercoin"
ENV_FILE="${ENV_DIR}/signet-maker.env"
UNIT_DEST="/etc/systemd/system/public-signet-swap-maker.service"
BIN_DEST="/usr/local/bin/mastercoin-swap"
SERVICE_USER="mastercoin"

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: run with sudo (e.g. sudo bash contrib/mastercoin/signet-maker/deploy.sh)" >&2
  exit 1
fi

# 1. Ensure dedicated unprivileged service user exists.
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/mastercoin-signet-maker --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

# 2. Build mastercoin-swap release binary if not already installed.
if [[ ! -x "${BIN_DEST}" ]]; then
  echo "[deploy] Building mastercoin-swap (--release)..."
  BUILD_USER="${SUDO_USER:-root}"
  if [[ "${BUILD_USER}" != "root" ]]; then
    sudo -u "${BUILD_USER}" cargo build --release -p mastercoin-swap --manifest-path "${REPO_ROOT}/rust/Cargo.toml"
  else
    cargo build --release -p mastercoin-swap --manifest-path "${REPO_ROOT}/rust/Cargo.toml"
  fi
  install -m 0755 "${REPO_ROOT}/rust/target/release/mastercoin-swap" "${BIN_DEST}"
else
  echo "[deploy] Using existing ${BIN_DEST}"
fi

# 3. Install wrapper service script & systemd unit.
install -d -m 0755 "${INSTALL_DIR}"
install -m 0755 "${SCRIPT_DIR}/signet_maker_service.py" "${INSTALL_DIR}/signet_maker_service.py"
install -m 0644 "${SCRIPT_DIR}/public-signet-swap-maker.service" "${UNIT_DEST}"

# 4. Install env template without overwriting existing operator secrets.
install -d -m 0750 -o root -g "${SERVICE_USER}" "${ENV_DIR}"
if [[ ! -f "${ENV_FILE}" ]]; then
  install -m 0640 -o root -g "${SERVICE_USER}" "${SCRIPT_DIR}/signet-maker.env.example" "${ENV_FILE}"
  echo "[deploy] Created ${ENV_FILE} from template — set SIGNET_MAKER_BTC_AUTH / SIGNET_MAKER_XMR_AUTH if your RPCs require auth."
else
  echo "[deploy] Preserving existing ${ENV_FILE}"
fi

# 5. Run testnet-only preflight check before enabling systemd unit.
echo "[deploy] Running strict Signet + Stagenet preflight check..."
set -a
# shellcheck disable=SC1090
source "${ENV_FILE}"
set +a
python3 "${INSTALL_DIR}/signet_maker_service.py" --check-only

# 6. Enable and start systemd unit alongside public-signet-verifier.service.
systemctl daemon-reload
systemctl enable --now public-signet-swap-maker.service
sleep 2
systemctl --no-pager --full status public-signet-swap-maker.service || true

echo "[deploy] Verifying local /status endpoint..."
curl -fsS "http://${SIGNET_MAKER_LISTEN_HOST:-127.0.0.1}:${SIGNET_MAKER_LISTEN_PORT:-18800}/status"
echo ""
echo "[deploy] Done. Expose via Cloudflare Tunnel (maker.signet.mastercoin.org -> http://127.0.0.1:${SIGNET_MAKER_LISTEN_PORT:-18800})."
