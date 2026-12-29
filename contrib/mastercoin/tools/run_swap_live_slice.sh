#!/usr/bin/env bash
# One-command local rerun of the swap live slice:
# Anvil USDT/XMR rehearsal + forge escrow tests + BTC/XMR happy/refund/adversarial
# against bitcoind regtest and monerod fakechain. No public network.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
WORKDIR="${MASTERCOIN_LIVE_SLICE_DIR:-/tmp/mastercoin-live-slice}"
BTC_DIR="$WORKDIR/bitcoin"
XMR_DIR="$WORKDIR/monero"
XMR_WALLET_DIR="$WORKDIR/xmr-wallets"
LOG_DIR="$WORKDIR/logs"
rm -rf "$WORKDIR"
mkdir -p "$BTC_DIR" "$XMR_DIR" "$XMR_WALLET_DIR" "$LOG_DIR"

export PATH="${HOME}/.foundry/bin:/tmp/tools/bitcoin-24.1/bin:/tmp/tools/monero-extract/monero-x86_64-linux-gnu-v0.18.5.5:${PATH}"
export CARGO_PROFILE_RELEASE_LTO=off

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }; }
need bitcoind
need bitcoin-cli
need monerod
need monero-wallet-rpc
need anvil
need forge
need cargo
need curl

BTC_RPC_PORT=18443
BTC_P2P_PORT=18444
XMR_RPC_PORT=18081
XMR_P2P_PORT=18080
XMR_WALLET_PORT=18083
BTC_AUTH="swapuser:swappass"

cleanup() {
  bitcoin-cli -regtest -rpcport="$BTC_RPC_PORT" -rpcuser=swapuser -rpcpassword=swappass stop >/dev/null 2>&1 || true
  if [[ -f "$WORKDIR/monerod.pid" ]]; then kill "$(cat "$WORKDIR/monerod.pid")" >/dev/null 2>&1 || true; fi
  if [[ -f "$WORKDIR/wallet-rpc.pid" ]]; then kill "$(cat "$WORKDIR/wallet-rpc.pid")" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

# bitcoind regtest
bitcoind -regtest -datadir="$BTC_DIR" -daemon -rpcport="$BTC_RPC_PORT" -port="$BTC_P2P_PORT" \
  -rpcuser=swapuser -rpcpassword=swappass -fallbackfee=0.0002 -txindex=1 \
  >"$LOG_DIR/bitcoind.log" 2>&1
for _ in $(seq 1 50); do
  bitcoin-cli -regtest -rpcport="$BTC_RPC_PORT" -rpcuser=swapuser -rpcpassword=swappass getblockchaininfo >/dev/null 2>&1 && break
  sleep 0.2
done
bitcoin-cli -regtest -rpcport="$BTC_RPC_PORT" -rpcuser=swapuser -rpcpassword=swappass getblockchaininfo >/dev/null

# monerod fakechain / regtest
monerod --regtest --offline --fixed-difficulty 1 --data-dir "$XMR_DIR" \
  --rpc-bind-ip 127.0.0.1 --rpc-bind-port "$XMR_RPC_PORT" --p2p-bind-port "$XMR_P2P_PORT" \
  --no-igd --hide-my-port --non-interactive --log-file "$LOG_DIR/monerod.log" \
  --pidfile "$WORKDIR/monerod.pid" --detach
for _ in $(seq 1 50); do
  if curl -sf "http://127.0.0.1:${XMR_RPC_PORT}/get_info" | grep -q '"status": "OK"\|"status":"OK"'; then
    break
  fi
  sleep 0.2
done
curl -sf "http://127.0.0.1:${XMR_RPC_PORT}/get_info" >/dev/null
sleep 1

# This monerod --regtest fakechain accepts mainnet-format addresses and rejects testnet-format ones.
monero-wallet-rpc --rpc-bind-ip 127.0.0.1 --rpc-bind-port "$XMR_WALLET_PORT" --disable-rpc-login \
  --wallet-dir "$XMR_WALLET_DIR" --daemon-address "127.0.0.1:${XMR_RPC_PORT}" \
  --trusted-daemon --allow-mismatched-daemon-version --log-file "$LOG_DIR/wallet-rpc.log" \
  --detach --pidfile "$WORKDIR/wallet-rpc.pid"
for _ in $(seq 1 50); do
  if curl -sf "http://127.0.0.1:${XMR_WALLET_PORT}/json_rpc" -d '{"jsonrpc":"2.0","id":"0","method":"get_version"}' -H 'Content-Type: application/json' | grep -q version; then
    break
  fi
  sleep 0.2
done
curl -sf "http://127.0.0.1:${XMR_WALLET_PORT}/json_rpc" -d '{"jsonrpc":"2.0","id":"0","method":"get_version"}' -H 'Content-Type: application/json' >/dev/null
sleep 1

curl -s "http://127.0.0.1:${XMR_WALLET_PORT}/json_rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":"0","method":"create_wallet","params":{"filename":"miner","password":"","language":"English"}}' >/dev/null
OPEN_RESP="$(curl -s "http://127.0.0.1:${XMR_WALLET_PORT}/json_rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":"0","method":"open_wallet","params":{"filename":"miner","password":""}}')"
echo "$OPEN_RESP" | grep -q '"error"' && { echo "open_wallet failed: $OPEN_RESP" >&2; exit 1; }
XMR_ADDR="$(curl -s "http://127.0.0.1:${XMR_WALLET_PORT}/json_rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":"0","method":"get_address","params":{"account_index":0}}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["result"]["address"])')"
GEN="$(curl -sf "http://127.0.0.1:${XMR_RPC_PORT}/json_rpc" -H 'Content-Type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"generateblocks\",\"params\":{\"amount_of_blocks\":80,\"wallet_address\":\"${XMR_ADDR}\",\"starting_nonce\":0}}")"
echo "$GEN" | grep -q '"status": "OK"\|"status":"OK"' || { echo "generateblocks failed: $GEN" >&2; exit 1; }
HEIGHT="$(curl -sf "http://127.0.0.1:${XMR_RPC_PORT}/get_info" | python3 -c 'import sys,json; print(json.load(sys.stdin)["height"])')"
[[ "$HEIGHT" -ge 80 ]] || { echo "fakechain height $HEIGHT < 80" >&2; exit 1; }
echo "[live-slice] fakechain height=$HEIGHT miner=$XMR_ADDR"
curl -sf "http://127.0.0.1:${XMR_WALLET_PORT}/json_rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":"0","method":"refresh"}' >/dev/null
UNLOCKED="$(curl -sf "http://127.0.0.1:${XMR_WALLET_PORT}/json_rpc" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":"0","method":"get_balance","params":{"account_index":0}}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["result"]["unlocked_balance"])')"
[[ "$UNLOCKED" -gt 0 ]] || { echo "miner unlocked_balance is $UNLOCKED" >&2; exit 1; }
echo "[live-slice] miner unlocked_balance=$UNLOCKED"

echo "[live-slice] forge escrow tests"
( cd "$ROOT/contracts/evm" && forge test )

echo "[live-slice] Anvil USDT/XMR rehearsal"
cargo test --release --manifest-path "$ROOT/rust/Cargo.toml" -p mastercoin-swap \
  --test evm_anvil_usdt_xmr_rehearsal -- --nocapture

echo "[live-slice] live BTC/XMR happy, refund, adversarial"
MASTERCOIN_LIVE_SLICE=1 \
MASTERCOIN_LIVE_BTC_RPC="127.0.0.1:${BTC_RPC_PORT}" \
MASTERCOIN_LIVE_BTC_AUTH="$BTC_AUTH" \
MASTERCOIN_LIVE_XMR_RPC="127.0.0.1:${XMR_WALLET_PORT}" \
MASTERCOIN_LIVE_XMR_DAEMON="127.0.0.1:${XMR_RPC_PORT}" \
cargo test --release --manifest-path "$ROOT/rust/Cargo.toml" -p mastercoin-swap \
  --test live_btc_xmr_regtest_fakechain -- --ignored --nocapture

echo "[live-slice] mastercoin-swap suite"
cargo test --release --manifest-path "$ROOT/rust/Cargo.toml" -p mastercoin-swap

echo "[live-slice] PASS"
