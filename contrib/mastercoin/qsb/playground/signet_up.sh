#!/usr/bin/env bash
# PQB signet playground: stand up a custom Mastercoin signet (block producer side).
#
#   signet_up.sh init            generate the block-signing key in the node's own wallet and write node.conf
#   signet_up.sh start           start the producer node (custom signet, -acceptnonstdtxn=1, RPC on 127.0.0.1 only)
#   signet_up.sh mine [N]        run contrib/signet/miner: N blocks, or forever when N is omitted
#   signet_up.sh faucet-send ADDR [AMOUNT]   pay signet coins from the faucet wallet (CLI faucet)
#   signet_up.sh join-config     print the public config a user's node needs to join
#   signet_up.sh status          chain, height, mempool and network magic
#   signet_up.sh stop            stop the producer node
#   signet_up.sh challenge-from-pubkey HEX   print the 1-of-1 signet challenge for a compressed pubkey
#
# Key handling (hard rule): the block-signing private key is created by the node's
# wallet on THIS host and never leaves it. This script never calls dumpprivkey,
# dumpwallet, listdescriptors, importprivkey or backupwallet, never prints key
# material and never enables shell tracing. Only the PUBLIC key and the challenge
# script derived from it are written out.
#
# Signet only. The script refuses to run against mainnet or testnet.

set -euo pipefail
set +x
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${REPO_ROOT:-$(cd "$SCRIPT_DIR/../../../.." && pwd)}"

# Optional local overrides (copy playground.env.example to playground.env).
if [[ -f "$SCRIPT_DIR/playground.env" ]]; then
  # shellcheck disable=SC1091
  source "$SCRIPT_DIR/playground.env"
fi

PG_HOME="${PG_HOME:-$HOME/.mastercoin-pqb-playground}"
PG_NETWORK="${PG_NETWORK:-signet}"
BIN_DIR="${BIN_DIR:-$REPO_ROOT/src}"
RPC_PORT="${RPC_PORT:-38332}"
P2P_BIND="${P2P_BIND:-127.0.0.1:38333}"
BOOT_RPC_PORT="${BOOT_RPC_PORT:-38442}"
NBITS="${NBITS:-}"                        # empty = --min-nbits
FAUCET_AMOUNT="${FAUCET_AMOUNT:-0.003}"
FAUCET_MAX="${FAUCET_MAX:-0.01}"
MINER="${MINER:-$REPO_ROOT/contrib/signet/miner}"

NODE_DIR="$PG_HOME/node"
WALLET_DIR="$PG_HOME/wallets"
BOOT_DIR="$PG_HOME/bootstrap"
CHALLENGE_FILE="$PG_HOME/challenge.hex"
CONF="$NODE_DIR/node.conf"

die() { echo "error: $*" >&2; exit 1; }
log() { echo "[playground] $*" >&2; }

# --- safety guards -----------------------------------------------------------

refuse_non_signet() {
  [[ "$PG_NETWORK" == "signet" ]] || die "PG_NETWORK must be 'signet' (got '$PG_NETWORK'). This playground never runs on mainnet or testnet."
  local a
  for a in "$@"; do
    case "$a" in
      -main|-main=*|-testnet|-testnet=*|-regtest|-chain=*|--chain=*)
        die "refusing argument '$a': signet only" ;;
    esac
  done
}

find_bins() {
  if [[ -x "$BIN_DIR/mastercoind" ]]; then DAEMON="$BIN_DIR/mastercoind"; else DAEMON="$BIN_DIR/omnicored"; fi
  if [[ -x "$BIN_DIR/mastercoin-cli" ]]; then CLI_BIN="$BIN_DIR/mastercoin-cli"; else CLI_BIN="$BIN_DIR/omnicore-cli"; fi
  UTIL_BIN="$BIN_DIR/bitcoin-util"
  [[ -x "$DAEMON" ]] || die "no mastercoind/omnicored in BIN_DIR=$BIN_DIR (build first, or set BIN_DIR)"
  [[ -x "$CLI_BIN" ]] || die "no mastercoin-cli/omnicore-cli in BIN_DIR=$BIN_DIR"
  case "$PG_HOME$BIN_DIR$REPO_ROOT" in
    *" "*) die "paths must not contain spaces (contrib/signet/miner splits --cli on spaces)" ;;
  esac
}

# Every RPC the script makes goes through ncli/bcli. Key-exporting RPCs are refused.
deny_key_rpcs() {
  local a
  for a in "$@"; do
    case "$a" in
      dumpprivkey|dumpwallet|backupwallet|listdescriptors|importprivkey|sethdseed|walletpassphrase)
        die "refusing RPC '$a': this script never touches private key material" ;;
    esac
  done
}

ncli() { deny_key_rpcs "$@"; "$CLI_BIN" -datadir="$NODE_DIR" -conf="$CONF" "$@"; }
bcli() { deny_key_rpcs "$@"; "$CLI_BIN" -regtest -datadir="$BOOT_DIR" -rpcport="$BOOT_RPC_PORT" "$@"; }

json_field() { python3 -c 'import json,sys; v=json.load(sys.stdin); print(v[sys.argv[1]])' "$1"; }

wait_rpc() {
  local fn="$1" _
  for _ in $(seq 1 120); do
    if "$fn" getblockchaininfo >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  die "node RPC did not come up"
}

assert_signet_running() {
  local chain
  chain="$(ncli getblockchaininfo | json_field chain)"
  if [[ "$chain" != "signet" ]]; then
    ncli stop >/dev/null 2>&1 || true
    die "node reports chain '$chain', expected 'signet'; stopped it"
  fi
}

challenge_from_pubkey() {
  local pk
  pk="$(printf '%s' "${1:-}" | tr 'A-F' 'a-f')"
  [[ "$pk" =~ ^0[23][0-9a-f]{64}$ ]] || die "expected a 33-byte compressed public key in hex"
  # OP_1 <33-byte pubkey> OP_1 OP_CHECKMULTISIG  (1-of-1 bare multisig, as in contrib/signet)
  printf '5121%s51ae\n' "$pk"
}

network_magic() {
  # Message start for a custom signet: first 4 bytes of sha256d(compact_size(len) || challenge).
  python3 - "$1" <<'PY'
import hashlib, sys
c = bytes.fromhex(sys.argv[1])
assert 0 < len(c) < 253
data = bytes([len(c)]) + c
print(hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4].hex())
PY
}

# --- commands ----------------------------------------------------------------

cmd_init() {
  find_bins
  [[ -f "$CHALLENGE_FILE" ]] && die "already initialised ($CHALLENGE_FILE exists). A new key means a new chain: move $PG_HOME aside first."
  mkdir -p "$NODE_DIR" "$WALLET_DIR" "$BOOT_DIR"
  chmod 700 "$PG_HOME" "$WALLET_DIR"

  log "starting a throwaway regtest node (no P2P) so the node's own wallet can create the signing key"
  "$DAEMON" -regtest -datadir="$BOOT_DIR" -walletdir="$WALLET_DIR" -listen=0 -server=1 \
    -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcport="$BOOT_RPC_PORT" -daemon >/dev/null
  wait_rpc bcli

  # Legacy (BDB) wallet: an SQLite descriptor wallet records the regtest network magic and
  # will not load on the custom signet ("Data is not in recognized format").
  bcli -named createwallet wallet_name=signer descriptors=false >/dev/null
  local addr pubkey
  addr="$(bcli -rpcwallet=signer getnewaddress signet-block-signer bech32)"
  pubkey="$(bcli -rpcwallet=signer getaddressinfo "$addr" | json_field pubkey)"
  bcli -rpcwallet=signer unloadwallet >/dev/null
  bcli stop >/dev/null
  sleep 3
  rm -rf "${BOOT_DIR:?}/regtest"

  local challenge
  challenge="$(challenge_from_pubkey "$pubkey")"
  printf '%s\n' "$challenge" > "$CHALLENGE_FILE"
  chmod 644 "$CHALLENGE_FILE"

  cat > "$CONF" <<EOF
# PQB signet playground producer node. Generated by signet_up.sh init.
signet=1

[signet]
signetchallenge=$challenge
# Bare Config A QSB scripts (~9.78 KB) are consensus-valid but nonstandard (#65).
acceptnonstdtxn=1
server=1
# RPC never leaves this host. Do NOT expose it through a tunnel or firewall rule.
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpcport=$RPC_PORT
# P2P on loopback by default. Expose it only on purpose (see README).
listen=1
bind=$P2P_BIND
dnsseed=0
# The explorer backend (electrs/esplora) needs a full tx index.
txindex=1
walletdir=$WALLET_DIR
wallet=signer
fallbackfee=0.0002
EOF
  log "initialised. Public challenge written to $CHALLENGE_FILE"
  log "network magic: $(network_magic "$challenge")"
  log "next: $0 start && $0 mine"
}

cmd_start() {
  find_bins
  [[ -f "$CONF" ]] || die "run '$0 init' first"
  grep -q '^signetchallenge=' "$CONF" || die "node.conf has no signetchallenge; refusing (it would join the global signet)"
  "$DAEMON" -datadir="$NODE_DIR" -conf="$CONF" -daemon "$@" >/dev/null
  wait_rpc ncli
  assert_signet_running
  if ! ncli listwallets | grep -q '"faucet"'; then
    if ! ncli loadwallet faucet >/dev/null 2>&1; then
      ncli createwallet faucet >/dev/null
    fi
  fi
  log "producer node is up on custom signet (RPC 127.0.0.1:$RPC_PORT, P2P $P2P_BIND)"
}

cmd_mine() {
  find_bins
  assert_signet_running
  [[ -f "$MINER" ]] || die "contrib/signet/miner not found at $MINER"
  [[ -x "$UTIL_BIN" ]] || die "bitcoin-util not found at $UTIL_BIN (needed for 'bitcoin-util grind')"
  local reward
  reward="$(ncli -rpcwallet=faucet getnewaddress block-reward bech32)"
  local diff=(--min-nbits)
  [[ -n "$NBITS" ]] && diff=(--nbits="$NBITS")
  local count=()
  if [[ $# -ge 1 ]]; then
    [[ "$1" =~ ^[0-9]+$ ]] || die "mine takes a block count"
    count=(--max-blocks="$1")
  else
    count=(--ongoing)
  fi
  # The miner signs each block PSBT with walletprocesspsbt on the signer wallet.
  # Only the block signature leaves the wallet; the key stays in wallet.dat.
  python3 "$MINER" --cli="$CLI_BIN -datadir=$NODE_DIR -conf=$CONF -rpcwallet=signer" \
    generate --grind-cmd="$UTIL_BIN grind" --address="$reward" "${diff[@]}" "${count[@]}"
}

cmd_faucet_send() {
  find_bins
  assert_signet_running
  local addr="${1:-}" amount="${2:-$FAUCET_AMOUNT}"
  [[ -n "$addr" ]] || die "usage: faucet-send ADDRESS [AMOUNT]"
  python3 -c 'import sys; a=float(sys.argv[1]); m=float(sys.argv[2]); sys.exit(0 if 0 < a <= m else 1)' "$amount" "$FAUCET_MAX" \
    || die "amount must be > 0 and <= $FAUCET_MAX"
  ncli validateaddress "$addr" | grep -q '"isvalid": true' || die "not a valid address on this signet"
  ncli -rpcwallet=faucet sendtoaddress "$addr" "$amount"
}

cmd_join_config() {
  [[ -f "$CHALLENGE_FILE" ]] || die "run '$0 init' first"
  local challenge
  challenge="$(cat "$CHALLENGE_FILE")"
  cat <<EOF
# Mastercoin PQB playground signet: config for a user's node (public, safe to publish)
signet=1

[signet]
signetchallenge=$challenge
acceptnonstdtxn=1
# HTTPS-only path (default): no peers; blocks come from the explorer API via esplora_sync.py.
connect=0
listen=0
# Advanced P2P path (only if a seed is published): remove connect=0 and add
# signetseednode=<SEED_HOST:PORT>
# network magic (for explorers and indexers): $(network_magic "$challenge")
EOF
}

cmd_status() {
  find_bins
  assert_signet_running
  ncli getblockchaininfo | python3 -c 'import json,sys; v=json.load(sys.stdin); print(json.dumps({k: v[k] for k in ("chain","blocks","bestblockhash","initialblockdownload")}, indent=1))'
  ncli getmempoolinfo | python3 -c 'import json,sys; v=json.load(sys.stdin); print("mempool txs:", v["size"])'
  echo "network magic: $(network_magic "$(cat "$CHALLENGE_FILE")")"
}

cmd_stop() { find_bins; ncli stop; }

main() {
  local cmd="${1:-}"
  shift || true
  refuse_non_signet "$@"
  case "$cmd" in
    init) cmd_init ;;
    start) cmd_start "$@" ;;
    mine) cmd_mine "$@" ;;
    faucet-send) cmd_faucet_send "$@" ;;
    join-config) cmd_join_config ;;
    status) cmd_status ;;
    stop) cmd_stop ;;
    challenge-from-pubkey) challenge_from_pubkey "${1:-}" ;;
    network-magic) network_magic "${1:-}" ;;
    *) sed -n '2,13p' "$0"; exit 2 ;;
  esac
}

main "$@"
