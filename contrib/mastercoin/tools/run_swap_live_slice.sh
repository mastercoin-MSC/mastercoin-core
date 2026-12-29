#!/usr/bin/env bash
# Local rerun of the swap live slice.
# Default: forge + Anvil rehearsal + production BTC/XMR daemon swap + mastercoin-swap suite.
# MASTERCOIN_LIVE_SLICE_ONLY=btc-xmr runs just the BTC-XMR live daemon test.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
CALLER_DIR="${MASTERCOIN_LIVE_SLICE_DIR:-}"
if [[ -n "$CALLER_DIR" ]]; then
  mkdir -p "$CALLER_DIR"
  WORKDIR="$(mktemp -d "$CALLER_DIR/run.XXXXXX")"
else
  WORKDIR="$(mktemp -d /tmp/mastercoin-live-slice.XXXXXX)"
fi
BTC_DIR="$WORKDIR/bitcoin"
XMR_DIR="$WORKDIR/monero"
MAKER_WALLET_DIR="$WORKDIR/xmr-maker"
TAKER_WALLET_DIR="$WORKDIR/xmr-taker"
LOG_DIR="$WORKDIR/logs"
ONLY="${MASTERCOIN_LIVE_SLICE_ONLY:-all}"
mkdir -p "$BTC_DIR" "$XMR_DIR" "$MAKER_WALLET_DIR" "$TAKER_WALLET_DIR" "$LOG_DIR"

export PATH="${HOME}/.foundry/bin:${PATH}"
export CARGO_PROFILE_RELEASE_LTO=off

require_test_ran() {
  local log="$1" name="$2"
  if grep -q "running 0 tests" "$log" || grep -q "0 passed" "$log" && ! grep -q "[1-9][0-9]* passed" "$log"; then
    echo "$name did not run" >&2
    exit 1
  fi
  if grep -Eq "test result:.*[1-9][0-9]* ignored" "$log" && ! grep -Eq "test .* ok" "$log"; then
    echo "$name was skipped" >&2
    exit 1
  fi
  grep -Eq "test result: ok\. [1-9][0-9]* passed" "$log" || { echo "$name did not report a passing test" >&2; exit 1; }
}

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }; }
need bitcoind
need bitcoin-cli
need monerod
need monero-wallet-rpc
need cargo
need curl
if [[ "$ONLY" != "btc-xmr" ]]; then
  need anvil
  need forge
fi

BTC_RPC_PORT=18443
BTC_P2P_PORT=18444
XMR_RPC_PORT=38281
XMR_P2P_PORT=38280
XMR_ZMQ_PORT=38282
MAKER_WALLET_PORT=38284
TAKER_WALLET_PORT=38285
BTC_AUTH="swapuser:swappass"

cleanup() {
  bitcoin-cli -regtest -rpcport="$BTC_RPC_PORT" -rpcuser=swapuser -rpcpassword=swappass stop >/dev/null 2>&1 || true
  if [[ -f "$WORKDIR/monerod.pid" ]]; then kill "$(cat "$WORKDIR/monerod.pid")" >/dev/null 2>&1 || true; fi
  if [[ -f "$WORKDIR/maker-wallet.pid" ]]; then kill "$(cat "$WORKDIR/maker-wallet.pid")" >/dev/null 2>&1 || true; fi
  if [[ -f "$WORKDIR/taker-wallet.pid" ]]; then kill "$(cat "$WORKDIR/taker-wallet.pid")" >/dev/null 2>&1 || true; fi
  curl -sf "http://127.0.0.1:${XMR_RPC_PORT}/stop_mining" >/dev/null 2>&1 || true
  pkill -f "mastercoin-swap maker-serve --bind 127.0.0.1:1884" >/dev/null 2>&1 || true
}
trap cleanup EXIT

bitcoind -regtest -datadir="$BTC_DIR" -daemon -rpcport="$BTC_RPC_PORT" -port="$BTC_P2P_PORT" \
  -rpcuser=swapuser -rpcpassword=swappass -fallbackfee=0.0002 -txindex=1 \
  >"$LOG_DIR/bitcoind.log" 2>&1
for _ in $(seq 1 50); do
  bitcoin-cli -regtest -rpcport="$BTC_RPC_PORT" -rpcuser=swapuser -rpcpassword=swappass getblockchaininfo >/dev/null 2>&1 && break
  sleep 0.2
done
bitcoin-cli -regtest -rpcport="$BTC_RPC_PORT" -rpcuser=swapuser -rpcpassword=swappass createwallet maker >/dev/null
MINER_BTC="$(bitcoin-cli -regtest -rpcport="$BTC_RPC_PORT" -rpcuser=swapuser -rpcpassword=swappass -rpcwallet=maker getnewaddress miner bech32)"
bitcoin-cli -regtest -rpcport="$BTC_RPC_PORT" -rpcuser=swapuser -rpcpassword=swappass -rpcwallet=maker generatetoaddress 101 "$MINER_BTC" >/dev/null

# Offline stagenet keeps production stagenet address encoding. generateblocks is
# regtest-only, so this chain is mined with start_mining at fixed difficulty 1.
monerod --stagenet --offline --fixed-difficulty 1 --data-dir "$XMR_DIR" \
  --rpc-bind-ip 127.0.0.1 --rpc-bind-port "$XMR_RPC_PORT" --p2p-bind-port "$XMR_P2P_PORT" \
  --zmq-rpc-bind-port "$XMR_ZMQ_PORT" --no-igd --hide-my-port --non-interactive \
  --log-file "$LOG_DIR/monerod.log" --pidfile "$WORKDIR/monerod.pid" --detach
for _ in $(seq 1 50); do
  if curl -sf "http://127.0.0.1:${XMR_RPC_PORT}/get_info" | grep -q '"status": "OK"\|"status":"OK"'; then
    break
  fi
  sleep 0.2
done
NETTYPE="$(curl -sf "http://127.0.0.1:${XMR_RPC_PORT}/get_info" | python3 -c 'import sys,json; print(json.load(sys.stdin)["nettype"])')"
[[ "$NETTYPE" == "stagenet" ]] || { echo "expected stagenet daemon, got $NETTYPE" >&2; exit 1; }

start_wallet() {
  local port="$1" dir="$2" log="$3" pid="$4"
  monero-wallet-rpc --stagenet --rpc-bind-ip 127.0.0.1 --rpc-bind-port "$port" --disable-rpc-login \
    --wallet-dir "$dir" --daemon-address "127.0.0.1:${XMR_RPC_PORT}" \
    --trusted-daemon --allow-mismatched-daemon-version --log-file "$log" \
    --detach --pidfile "$pid"
  sleep 1
  if [[ ! -f "$pid" ]] || ! kill -0 "$(cat "$pid")" 2>/dev/null; then
    echo "wallet-rpc on $port failed to bind" >&2
    exit 1
  fi
  for _ in $(seq 1 50); do
    if curl -sf "http://127.0.0.1:${port}/json_rpc" -d '{"jsonrpc":"2.0","id":"0","method":"get_version"}' -H 'Content-Type: application/json' | grep -q version; then
      return 0
    fi
    sleep 0.2
  done
  echo "wallet-rpc on $port did not start" >&2
  exit 1
}

start_wallet "$MAKER_WALLET_PORT" "$MAKER_WALLET_DIR" "$LOG_DIR/maker-wallet.log" "$WORKDIR/maker-wallet.pid"
start_wallet "$TAKER_WALLET_PORT" "$TAKER_WALLET_DIR" "$LOG_DIR/taker-wallet.log" "$WORKDIR/taker-wallet.pid"

wallet_rpc() {
  local port="$1" method="$2" params="$3"
  curl -sf "http://127.0.0.1:${port}/json_rpc" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"${method}\",\"params\":${params}}"
}

wallet_rpc "$MAKER_WALLET_PORT" create_wallet '{"filename":"maker","password":"","language":"English"}' >/dev/null
wallet_rpc "$TAKER_WALLET_PORT" create_wallet '{"filename":"taker","password":"","language":"English"}' >/dev/null
MAKER_ADDR="$(wallet_rpc "$MAKER_WALLET_PORT" get_address '{"account_index":0}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["result"]["address"])')"
TAKER_ADDR="$(wallet_rpc "$TAKER_WALLET_PORT" get_address '{"account_index":0}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["result"]["address"])')"
[[ "${MAKER_ADDR:0:1}" == "5" || "${MAKER_ADDR:0:1}" == "7" ]] || { echo "maker address is not stagenet: $MAKER_ADDR" >&2; exit 1; }

echo "[live-slice] mining stagenet until maker coinbase unlocks"
curl -sf "http://127.0.0.1:${XMR_RPC_PORT}/start_mining" -H 'Content-Type: application/json' \
  -d "{\"miner_address\":\"${MAKER_ADDR}\",\"threads_count\":1,\"do_background_mining\":false,\"ignore_battery\":true}" >/dev/null
for _ in $(seq 1 180); do
  HEIGHT="$(curl -sf "http://127.0.0.1:${XMR_RPC_PORT}/get_info" | python3 -c 'import sys,json; print(json.load(sys.stdin)["height"])')"
  if [[ "$HEIGHT" -ge 220 ]]; then break; fi
  sleep 1
done
curl -sf "http://127.0.0.1:${XMR_RPC_PORT}/stop_mining" >/dev/null
wallet_rpc "$MAKER_WALLET_PORT" refresh '{}' >/dev/null
UNLOCKED="$(wallet_rpc "$MAKER_WALLET_PORT" get_balance '{"account_index":0}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["result"]["unlocked_balance"])')"
[[ "$UNLOCKED" -gt 200000000000 ]] || { echo "maker unlocked_balance is $UNLOCKED" >&2; exit 1; }
echo "[live-slice] stagenet height=$HEIGHT maker_unlocked=$UNLOCKED maker=$MAKER_ADDR"

# Fund the taker wallet, then mine until that transfer unlocks.
XFER="$(wallet_rpc "$MAKER_WALLET_PORT" transfer "{\"destinations\":[{\"amount\":2000000000000,\"address\":\"${TAKER_ADDR}\"}],\"account_index\":0,\"priority\":1,\"get_tx_key\":false}")"
echo "$XFER" | grep -q '"tx_hash"' || { echo "taker funding transfer failed: $XFER" >&2; exit 1; }
curl -sf "http://127.0.0.1:${XMR_RPC_PORT}/start_mining" -H 'Content-Type: application/json' \
  -d "{\"miner_address\":\"${MAKER_ADDR}\",\"threads_count\":1,\"do_background_mining\":false,\"ignore_battery\":true}" >/dev/null
for _ in $(seq 1 60); do
  wallet_rpc "$TAKER_WALLET_PORT" refresh '{}' >/dev/null || true
  TAKER_UNLOCKED="$(wallet_rpc "$TAKER_WALLET_PORT" get_balance '{"account_index":0}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["result"]["unlocked_balance"])')"
  if [[ "$TAKER_UNLOCKED" -ge 1000000000000 ]]; then break; fi
  sleep 1
done
curl -sf "http://127.0.0.1:${XMR_RPC_PORT}/stop_mining" >/dev/null
[[ "${TAKER_UNLOCKED:-0}" -ge 1000000000000 ]] || { echo "taker unlocked_balance is ${TAKER_UNLOCKED:-0}" >&2; exit 1; }
echo "[live-slice] taker_unlocked=$TAKER_UNLOCKED taker=$TAKER_ADDR"

if [[ "$ONLY" != "btc-xmr" ]]; then
  echo "[live-slice] forge escrow tests"
  ( cd "$ROOT/contracts/evm" && forge test ) | tee "$LOG_DIR/forge.log"
  grep -q "12 tests passed\|passed" "$LOG_DIR/forge.log" || { echo "forge tests did not run" >&2; exit 1; }
  echo "[live-slice] Anvil USDT/XMR rehearsal"
  cargo test --release --manifest-path "$ROOT/rust/Cargo.toml" -p mastercoin-swap \
    --test evm_anvil_usdt_xmr_rehearsal -- --nocapture | tee "$LOG_DIR/anvil.log"
  require_test_ran "$LOG_DIR/anvil.log" "Anvil rehearsal"
fi

echo "[live-slice] live BTC/XMR daemon happy, refund, adversarial"
MASTERCOIN_LIVE_SLICE=1 \
MASTERCOIN_LIVE_BTC_RPC="127.0.0.1:${BTC_RPC_PORT}" \
MASTERCOIN_LIVE_BTC_AUTH="$BTC_AUTH" \
MASTERCOIN_LIVE_XMR_DAEMON="127.0.0.1:${XMR_RPC_PORT}" \
MASTERCOIN_LIVE_XMR_MAKER_RPC="127.0.0.1:${MAKER_WALLET_PORT}" \
MASTERCOIN_LIVE_XMR_TAKER_RPC="127.0.0.1:${TAKER_WALLET_PORT}" \
cargo test --release --manifest-path "$ROOT/rust/Cargo.toml" -p mastercoin-swap \
  --test live_btc_xmr_regtest_fakechain -- --ignored --nocapture | tee "$LOG_DIR/live-btc-xmr.log"
require_test_ran "$LOG_DIR/live-btc-xmr.log" "live BTC-XMR harness"

if [[ "$ONLY" != "btc-xmr" ]]; then
  echo "[live-slice] mastercoin-swap suite"
  cargo test --release --manifest-path "$ROOT/rust/Cargo.toml" -p mastercoin-swap
fi

echo "[live-slice] PASS"
