#!/usr/bin/env bash
# Signet rehearsal & private send operator helper for Mastercoin (#751).
#
# Implements the preflight checks, automatic timestamped wallet backup, and
# commit-confirmation wait guard from SIGNET-REHEARSAL-RUNBOOK-751.md.
#
# SAFETY:
# - Non-broadcasting by default (dry-run). Only calls sendrawtransaction when
#   explicitly given --broadcast.
# - `send` proves against a staging COPY of the wallet: the real wallet
#   file advances only after the tx passes mempool checks (with
#   --broadcast, after the commit/reveal flow). A dry-run parks the
#   advanced state at <wallet>.pending (the real wallet is untouched)
#   and refuses further sends until the operator resolves it.
# - Sending to another private address without --out <packet> is
#   refused: the recipient note salt lives only in that packet.
# - broadcast-tx is idempotent: an already-broadcast commit/reveal is
#   resumed, not re-broadcast, so timeouts/crashes are recoverable by
#   re-running with the same --out-tx file.
# - Signet only: hardcodes -signet (and -datadir when set) on RPC
#   calls, asserts chain=="signet", and passes --network signet to
#   mastercoin-private-sender.
# - Never prints or copies seed words, private keys, or wallet file contents.

set -euo pipefail

MASTERCOIN_CLI="${MASTERCOIN_CLI:-./src/mastercoin-cli}"
PRIVATE_SENDER="${PRIVATE_SENDER:-./rust/target/release/mastercoin-private-sender}"
SIGNET_RPCWALLET="${SIGNET_RPCWALLET:-}"
SIGNET_DATADIR="${SIGNET_DATADIR:-}"

BROADCAST=0
EXPECT_EMPTY_POOL=0
MIN_CONFS=1
POLL_SECS=15
WAIT_TIMEOUT=1800

# send() staging-wallet state (see cmd_send / send_staging_cleanup).
LAST_BACKUP=""
SEND_STAGING_WALLET=""
SEND_WALLET_PATH=""
SEND_SENDER_DONE=0
BROADCAST_TXID=""

usage() {
    cat <<'EOF'
Usage:
  contrib/signet-private-rehearsal.sh [global options] <command> [command options]

Commands:
  preflight       Run Signet preflight checks (default): node sync, Stage 9
                  consensus hash, privatepool-<tip>.dat state, MSC & BTC balances.
  backup          Create a timestamped backup of a private sender wallet file.
  send            Run preflight, create an automatic timestamped wallet backup,
                  build commit/reveal via mastercoin-private-sender, and
                  testmempoolaccept (broadcasts ONLY with --broadcast).
  broadcast-tx    Dry-run or broadcast an existing --out-tx file with the
                  commit-confirmation wait guard (broadcasts ONLY with --broadcast).
  wait-confirm    Poll getrawtransaction until a txid reaches --min-confs.

Global options:
  --cli <path>           Path to mastercoin-cli (default: ./src/mastercoin-cli)
  --rpcwallet <name>     Signet L1 RPC wallet name (env: SIGNET_RPCWALLET)
  --datadir <dir>        Bitcoin datadir parent containing signet/ (default: auto)
  --sender <path>        Path to mastercoin-private-sender binary
  --broadcast            Actually broadcast via sendrawtransaction (default: OFF)
  --expect-empty-pool    Fail preflight if privatepool-<tip>.dat is non-empty
  --min-confs <N>        Confirmations required by wait guard (default: 1)
  --poll-secs <N>        Seconds between confirmation polls (default: 15)
  --wait-timeout <N>     Max seconds to wait for confirmation (default: 1800)
  -h, --help             Show this help

Command options:
  preflight:
    --msc-address <addr> Check confirmed MSC (property 1) balance for this address
    --utxos <file>       Verify txid:vout:sats lines via gettxout & fee budget
    --fee-rate <sat/vb>  Fee rate for UTXO budget check (default: 2)

  backup:
    --wallet <path>      Private wallet file to back up (required)
    --backup-dir <dir>   Directory for backup (default: alongside wallet file)

  send:
    --wallet <path>      Private wallet file (required; backed up before send)
    --amount <units>     Amount in base units (required)
    --utxos <file>       Funding UTXO file (required)
    --out-tx <file>      Output path for commit_tx/reveal_tx hex (required)
    --asset <id>         Asset / property ID (default: 1)
    --shield             Shield transparent MSC into private pool
    --to <smscp1...>     Recipient Signet private address
    --unshield-to <pk33> Recipient 33-byte compressed pubkey hex
    --out <packet>       Recipient note packet output path (REQUIRED when
                         --to is another wallet's private address)
    --fee-rate <sat/vb>  Fee rate in sat/vB (default: 2)
    --backup-dir <dir>   Directory for automatic pre-send wallet backup
    --msc-address <addr> Optional transparent MSC address to check in preflight

  broadcast-tx:
    --tx-file <file>     File containing commit_tx=... and reveal_tx=... (required)

  wait-confirm:
    --txid <hex>         64-hex transaction ID to wait on (required)
EOF
}

die() {
    echo "error: $*" >&2
    exit 1
}

note() {
    echo "[rehearsal] $*"
}

warn() {
    echo "[rehearsal] WARNING: $*" >&2
}

detect_datadir() {
    if [[ -n "$SIGNET_DATADIR" ]]; then
        echo "$SIGNET_DATADIR"
        return
    fi
    if [[ "$(uname -s)" == "Darwin" ]]; then
        echo "$HOME/Library/Application Support/Bitcoin"
    else
        echo "$HOME/.bitcoin"
    fi
}

# Run mastercoin-cli strictly on Signet (never mainnet). Forward the
# selected datadir so RPC calls hit the same node whose omnicore.log
# and MP_persist files the preflight checks read (no split-brain).
rpc() {
    local args=("-signet")
    if [[ -n "$SIGNET_DATADIR" ]]; then
        args+=("-datadir=$SIGNET_DATADIR")
    fi
    if [[ -n "$SIGNET_RPCWALLET" ]]; then
        args+=("-rpcwallet=$SIGNET_RPCWALLET")
    fi
    "$MASTERCOIN_CLI" "${args[@]}" "$@"
}

# Like rpc(), but passes a single (potentially ~480 KB) argument on stdin
# via bitcoin-cli's -stdin (one argument per line) instead of argv, which
# can exceed command-line limits for large reveal transactions.
rpc_stdin() {
    local method="$1"
    local payload="$2"
    local args=("-signet")
    if [[ -n "$SIGNET_DATADIR" ]]; then
        args+=("-datadir=$SIGNET_DATADIR")
    fi
    if [[ -n "$SIGNET_RPCWALLET" ]]; then
        args+=("-rpcwallet=$SIGNET_RPCWALLET")
    fi
    args+=("-stdin" "$method")
    printf '%s\n' "$payload" | "$MASTERCOIN_CLI" "${args[@]}"
}

# Extract a field from JSON on stdin using jq or python3/python.
# Usage: json_get "<dot_path>"
# Supported paths: simple keys ("chain"), nested keys ("mine.trusted"),
# or array index ("0.allowed", "0.reject-reason").
json_get() {
    local path="$1"
    if command -v jq >/dev/null 2>&1; then
        local jq_expr="."
        local IFS='.'
        local part
        for part in $path; do
            if [[ "$part" =~ ^[0-9]+$ ]]; then
                jq_expr="${jq_expr}[${part}]"
            else
                jq_expr="${jq_expr}[\"${part}\"]"
            fi
        done
        jq -r "($jq_expr) | if . == null then empty else . end" | tr -d '\r'
        return
    fi

    local py=""
    if command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then
        py="python3"
    elif command -v python >/dev/null 2>&1 && python --version >/dev/null 2>&1; then
        py="python"
    else
        die "need jq or python3 on PATH to parse RPC JSON output"
    fi

    "$py" -c '
import json, sys
path = sys.argv[1]
raw = sys.stdin.read().strip()
if not raw:
    sys.exit(0)
cur = json.loads(raw)
for part in path.split("."):
    if cur is None:
        sys.exit(0)
    if isinstance(cur, list):
        idx = int(part)
        cur = cur[idx] if idx < len(cur) else None
    elif isinstance(cur, dict):
        cur = cur.get(part)
    else:
        cur = None
if cur is None:
    sys.exit(0)
if isinstance(cur, bool):
    print("true" if cur else "false")
elif isinstance(cur, (dict, list)):
    print(json.dumps(cur))
else:
    print(cur)
' "$path" | tr -d '\r'
}

require_positive_int() {
    local name="$1"
    local val="$2"
    [[ "$val" =~ ^[0-9]+$ ]] && [[ "$val" -gt 0 ]] || die "$name must be a positive integer, got '$val'"
}

check_signet_sync() {
    note "1/4 Checking Signet node sync..."
    local info chain ibd blocks omni_info omni_block
    info="$(rpc getblockchaininfo)" || die "failed to query getblockchaininfo via $MASTERCOIN_CLI -signet"
    chain="$(printf '%s' "$info" | json_get "chain")"
    ibd="$(printf '%s' "$info" | json_get "initialblockdownload")"
    blocks="$(printf '%s' "$info" | json_get "blocks")"

    [[ "$chain" == "signet" ]] || die "refusing non-signet chain '$chain' (Signet only)"
    [[ "$ibd" == "false" ]] || die "Signet node is still in initialblockdownload (blocks=$blocks)"

    omni_info="$(rpc omni_getinfo)" || die "failed to query omni_getinfo"
    omni_block="$(printf '%s' "$omni_info" | json_get "block")"
    [[ "$omni_block" == "$blocks" ]] || die "Omni block ($omni_block) does not match chain tip ($blocks)"
    note "    OK: chain=signet ibd=false height=$blocks omni_block=$omni_block"
}

check_stage9_consensus_hash() {
    note "2/4 Checking Stage 9 consensus hash (FEATURE_PRIVATE_TRANSFER ID 26)..."
    local datadir signet_dir omni_log chash block hash stage9_line
    datadir="$(detect_datadir)"
    signet_dir="${datadir}/signet"
    omni_log="${signet_dir}/omnicore.log"

    chash="$(rpc omni_getcurrentconsensushash)" || die "omni_getcurrentconsensushash failed"
    block="$(printf '%s' "$chash" | json_get "block")"
    hash="$(printf '%s' "$chash" | json_get "consensushash")"
    note "    omni_getcurrentconsensushash: block=$block hash=$hash"

    [[ -f "$omni_log" ]] || die "omnicore.log not found at $omni_log (set --datadir to your Bitcoin datadir)"
    stage9_line="$(grep "Adding private pool data to consensus hash:" "$omni_log" | tail -n 1 || true)"
    if [[ -z "$stage9_line" ]]; then
        die "Stage 9 line not found in $omni_log; start mastercoind with -signet -server=1 -txindex=1 -omnidebug=consensus_hash (note: omni_getactivations does not list genesis-active ID 26)"
    fi
    if ! printf '%s\n' "$stage9_line" | grep -Eq 'Adding private pool data to consensus hash: P\|(-|[0-9a-fA-F]+)$'; then
        die "unexpected Stage 9 log format: $stage9_line"
    fi
    note "    OK: Stage 9 active ($stage9_line)"
}

check_privatepool_state() {
    note "3/4 Checking MP_persist/privatepool-<tip>.dat state..."
    local datadir pool_file tip line1 line2
    datadir="$(detect_datadir)"
    tip="$(rpc getbestblockhash)" || die "getbestblockhash failed"
    pool_file="${datadir}/signet/MP_persist/privatepool-${tip}.dat"

    [[ -f "$pool_file" ]] || die "privatepool state file missing: $pool_file"
    line1="$(sed -n '1p' "$pool_file" | tr -d '\r')"
    line2="$(sed -n '2p' "$pool_file" | tr -d '\r')"

    if [[ ! "$line2" =~ ^![0-9a-fA-F]{64}$ ]]; then
        die "privatepool state file $pool_file has unexpected checksum line 2"
    fi

    if [[ "$line1" == "-" ]]; then
        note "    OK: $pool_file exists (empty pool '-', hash=${line2#!})"
    elif [[ "$line1" =~ ^[0-9a-fA-F]+$ ]]; then
        note "    OK: $pool_file exists (non-empty WAL, ${#line1} hex chars, hash=${line2#!})"
        if [[ "$EXPECT_EMPTY_POOL" -eq 1 ]]; then
            die "privatepool is non-empty but --expect-empty-pool was set (fresh wallet leaves would diverge; see runbook §4.5)"
        fi
        warn "privatepool is non-empty; ensure your private sender wallet's local Merkle tree is synced with the latest on-chain leaves"
    else
        die "privatepool state file $pool_file has malformed line 1"
    fi
}

check_balances() {
    local msc_addr="${1:-}"
    local utxos_file="${2:-}"
    local fee_rate="${3:-2}"

    note "4/4 Checking Signet MSC and BTC balances..."
    local prop total_tokens
    prop="$(rpc omni_getproperty 1)" || die "omni_getproperty 1 failed"
    total_tokens="$(printf '%s' "$prop" | json_get "totaltokens")"
    note "    MSC (property 1) totaltokens=$total_tokens"

    if [[ -n "$msc_addr" ]]; then
        local msc_bal confirmed reserved
        msc_bal="$(rpc omni_getbalance "$msc_addr" 1)" || die "omni_getbalance failed for $msc_addr"
        confirmed="$(printf '%s' "$msc_bal" | json_get "balance")"
        reserved="$(printf '%s' "$msc_bal" | json_get "reserved")"
        note "    MSC address $msc_addr: confirmed=$confirmed reserved=$reserved"
    else
        local holders
        holders="$(rpc omni_getallbalancesforid 1)" || die "omni_getallbalancesforid 1 failed"
        note "    MSC holders queried via omni_getallbalancesforid 1 (pass --msc-address <addr> to inspect one address)"
        [[ -n "$holders" ]] || warn "omni_getallbalancesforid 1 returned empty output"
    fi

    local btc_balances btc_trusted
    if btc_balances="$(rpc getbalances 2>/dev/null)"; then
        btc_trusted="$(printf '%s' "$btc_balances" | json_get "mine.trusted")"
        note "    Signet RPC wallet trusted sBTC balance: ${btc_trusted:-unknown}"
    else
        warn "getbalances unavailable (pass --rpcwallet <name> if checking a loaded Signet L1 wallet)"
    fi

    if [[ -n "$utxos_file" ]]; then
        [[ -f "$utxos_file" ]] || die "UTXO file not found: $utxos_file"
        local total_sats=0 count=0 line txid vout sats out_json
        # Runbook §2 budget: reveal (~60,203 vB) + commit (~153 vB) + 100,000 reveal change + 546 dust
        local min_sats=$(( fee_rate * 60356 + 100546 ))
        while IFS= read -r line || [[ -n "$line" ]]; do
            line="$(printf '%s' "$line" | tr -d '\r')"
            [[ -z "${line// /}" ]] && continue
            IFS=':' read -r txid vout sats extra <<< "$line"
            [[ -n "${txid:-}" && -n "${vout:-}" && -n "${sats:-}" && -z "${extra:-}" ]] || \
                die "invalid UTXO line in $utxos_file (expected txid:vout:satoshis): $line"
            [[ "$vout" =~ ^[0-9]+$ && "$sats" =~ ^[0-9]+$ ]] || \
                die "invalid vout/satoshis in $utxos_file: $line"
            out_json="$(rpc gettxout "$txid" "$vout" true)" || die "gettxout failed for ${txid}:${vout}"
            if [[ -z "${out_json// /}" ]]; then
                die "UTXO ${txid}:${vout} in $utxos_file is missing or already spent"
            fi
            total_sats=$(( total_sats + sats ))
            count=$(( count + 1 ))
        done < "$utxos_file"
        [[ "$count" -gt 0 ]] || die "UTXO file $utxos_file has no UTXOs"
        note "    Verified $count unspent carrier UTXO(s), total=${total_sats} sat (runbook min @ ${fee_rate} sat/vB: ~${min_sats} sat)"
        if [[ "$total_sats" -lt "$min_sats" ]]; then
            die "carrier UTXO total (${total_sats} sat) is below recommended minimum (~${min_sats} sat @ ${fee_rate} sat/vB)"
        fi
    fi
}

backup_wallet() {
    local wallet="$1"
    local backup_dir="${2:-}"
    [[ -f "$wallet" ]] || die "wallet file not found: $wallet"

    local ts base target_dir dest
    ts="$(date -u +%Y%m%d-%H%M%S)"
    base="$(basename "$wallet")"
    if [[ -n "$backup_dir" ]]; then
        mkdir -p "$backup_dir"
        target_dir="$backup_dir"
    else
        target_dir="$(dirname "$wallet")"
    fi
    dest="${target_dir}/${base}.pre-send-${ts}.bak"
    if [[ -e "$dest" ]]; then
        dest="${target_dir}/${base}.pre-send-${ts}-$$.bak"
    fi
    [[ ! -e "$dest" ]] || die "backup target already exists: $dest"

    # Preserve restrictive permissions without ever printing wallet contents.
    umask 077
    cp "$wallet" "$dest"
    chmod 600 "$dest" 2>/dev/null || true
    LAST_BACKUP="$dest"
    note "Created automatic timestamped wallet backup: $dest"
}

wait_for_confirmations() {
    local txid="$1"
    local label="${2:-tx}"
    [[ "$txid" =~ ^[0-9a-fA-F]{64}$ ]] || die "invalid $label txid: '$txid'"
    require_positive_int "--min-confs" "$MIN_CONFS"
    require_positive_int "--poll-secs" "$POLL_SECS"
    require_positive_int "--wait-timeout" "$WAIT_TIMEOUT"

    local start_ts now elapsed raw confs
    start_ts="$(date +%s)"
    note "Waiting for $label $txid to reach >= $MIN_CONFS confirmation(s) (poll=${POLL_SECS}s, timeout=${WAIT_TIMEOUT}s)..."
    while true; do
        raw="$(rpc getrawtransaction "$txid" true 2>/dev/null || true)"
        confs=""
        if [[ -n "$raw" ]]; then
            confs="$(printf '%s' "$raw" | json_get "confirmations")"
        fi
        if [[ "$confs" =~ ^[0-9]+$ ]] && [[ "$confs" -ge "$MIN_CONFS" ]]; then
            note "Confirmed: $label $txid has $confs confirmation(s)."
            return 0
        fi
        now="$(date +%s)"
        elapsed=$(( now - start_ts ))
        if [[ "$elapsed" -ge "$WAIT_TIMEOUT" ]]; then
            die "timed out after ${elapsed}s waiting for $label $txid confirmation (current confs=${confs:-0}); do NOT rebuild a second spend of the same note — reuse the saved --out-tx file"
        fi
        note "  $label $txid confs=${confs:-0} (elapsed ${elapsed}s/${WAIT_TIMEOUT}s); sleeping ${POLL_SECS}s..."
        sleep "$POLL_SECS"
    done
}

assert_mempool_accept() {
    local hex="$1"
    local label="$2"
    local res allowed reason vsize
    res="$(rpc_stdin testmempoolaccept "[\"$hex\"]")" || die "testmempoolaccept RPC failed for $label"
    allowed="$(printf '%s' "$res" | json_get "0.allowed")"
    reason="$(printf '%s' "$res" | json_get "0.reject-reason")"
    vsize="$(printf '%s' "$res" | json_get "0.vsize")"
    if [[ "$allowed" != "true" ]]; then
        die "testmempoolaccept rejected $label (allowed=${allowed:-empty}, reason=${reason:-unknown})"
    fi
    note "testmempoolaccept OK for $label (vsize=${vsize:-unknown})"
}

# Decode a raw tx hex to its txid via the node. Prints only the txid.
txid_of_hex() {
    local hex="$1"
    local label="$2"
    local decoded txid
    decoded="$(rpc_stdin decoderawtransaction "$hex")" || die "decoderawtransaction failed for $label"
    txid="$(printf '%s' "$decoded" | json_get "txid")"
    [[ "$txid" =~ ^[0-9a-fA-F]{64}$ ]] || die "could not decode $label txid from decoderawtransaction output"
    printf '%s' "$txid"
}

# Succeeds iff the node already knows this txid (in mempool or
# confirmed). This is what makes broadcast-tx resumable after a
# timeout/crash once commit_tx (or reveal_tx) is already on its way.
tx_is_known() {
    local txid="$1"
    local raw=""
    raw="$(rpc getrawtransaction "$txid" true 2>/dev/null || true)"
    [[ -n "${raw// /}" ]] && return 0
    raw="$(rpc getmempoolentry "$txid" 2>/dev/null || true)"
    [[ -n "${raw// /}" ]]
}

# Idempotent broadcast of one raw tx: skips testmempoolaccept +
# sendrawtransaction when the node already knows the tx, and resumes
# if sendrawtransaction loses a race with an earlier broadcast.
# Sets BROADCAST_TXID to the txid decoded from the hex.
broadcast_raw_tx() {
    local hex="$1"
    local label="$2"
    local txid sent=""
    txid="$(txid_of_hex "$hex" "$label")"
    BROADCAST_TXID="$txid"

    if tx_is_known "$txid"; then
        note "$label $txid is already in mempool or confirmed; skipping re-broadcast (resume)."
        return 0
    fi

    assert_mempool_accept "$hex" "$label"
    if sent="$(rpc_stdin sendrawtransaction "$hex" 2>/dev/null | tr -d '\r')"; then
        note "Broadcasted ${label}_txid=${sent:-$txid}"
        return 0
    fi
    if tx_is_known "$txid"; then
        note "$label $txid reached the node despite the sendrawtransaction error; resuming."
        return 0
    fi
    die "sendrawtransaction failed for $label $txid"
}

process_tx_file() {
    local tx_file="$1"
    [[ -f "$tx_file" ]] || die "tx file not found: $tx_file"
    require_positive_int "--min-confs" "$MIN_CONFS"
    require_positive_int "--poll-secs" "$POLL_SECS"
    require_positive_int "--wait-timeout" "$WAIT_TIMEOUT"

    local commit_hex reveal_hex
    commit_hex="$(grep '^commit_tx=' "$tx_file" | head -n 1 | cut -d= -f2- | tr -d '\r')"
    reveal_hex="$(grep '^reveal_tx=' "$tx_file" | head -n 1 | cut -d= -f2- | tr -d '\r')"
    [[ -n "$commit_hex" && "$commit_hex" =~ ^[0-9a-fA-F]+$ ]] || die "missing or malformed commit_tx= in $tx_file"
    [[ -n "$reveal_hex" && "$reveal_hex" =~ ^[0-9a-fA-F]+$ ]] || die "missing or malformed reveal_tx= in $tx_file"

    local commit_txid
    commit_txid="$(txid_of_hex "$commit_hex" "commit_tx")"

    if [[ "$BROADCAST" -ne 1 ]]; then
        if tx_is_known "$commit_txid"; then
            note "commit_tx $commit_txid is already in mempool or confirmed; a --broadcast re-run will resume from it."
        else
            assert_mempool_accept "$commit_hex" "commit_tx"
        fi
        note "[DRY-RUN] Not broadcasting (default safe mode; pass --broadcast to send)."
        note "[DRY-RUN] Next steps when ready:"
        note "  1) Re-run with: $0 --broadcast broadcast-tx --tx-file $tx_file"
        note "  2) Commit broadcasts first (or resumes if already broadcast), wait guard confirms >= $MIN_CONFS block(s), then reveal broadcasts."
        return 0
    fi

    note "Broadcasting commit_tx (--broadcast enabled)..."
    broadcast_raw_tx "$commit_hex" "commit_tx"
    commit_txid="$BROADCAST_TXID"

    # Mandatory commit-confirmation wait guard before reveal broadcast.
    wait_for_confirmations "$commit_txid" "commit_tx"

    note "Broadcasting reveal_tx..."
    broadcast_raw_tx "$reveal_hex" "reveal_tx"
    local reveal_txid="$BROADCAST_TXID"

    wait_for_confirmations "$reveal_txid" "reveal_tx"
    note "Done. Check omnicore.log for 'MCPT: applied' and recycle commit:1 + reveal:0 (100000 sat) change UTXOs."
}

cmd_preflight() {
    local msc_addr="" utxos_file="" fee_rate="2"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --msc-address)       msc_addr="${2:?missing value for --msc-address}"; shift 2 ;;
            --utxos)             utxos_file="${2:?missing value for --utxos}"; shift 2 ;;
            --fee-rate)          fee_rate="${2:?missing value for --fee-rate}"; shift 2 ;;
            --expect-empty-pool) EXPECT_EMPTY_POOL=1; shift ;;
            -h|--help)           usage; exit 0 ;;
            *)                   die "unknown preflight option: $1" ;;
        esac
    done
    require_positive_int "--fee-rate" "$fee_rate"
    check_signet_sync
    check_stage9_consensus_hash
    check_privatepool_state
    check_balances "$msc_addr" "$utxos_file" "$fee_rate"
    note "All Signet preflight checks passed."
}

cmd_backup() {
    local wallet="" backup_dir=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --wallet)     wallet="${2:?missing value for --wallet}"; shift 2 ;;
            --backup-dir) backup_dir="${2:?missing value for --backup-dir}"; shift 2 ;;
            -h|--help)    usage; exit 0 ;;
            *)            die "unknown backup option: $1" ;;
        esac
    done
    [[ -n "$wallet" ]] || die "backup requires --wallet <path>"
    backup_wallet "$wallet" "$backup_dir"
}

# EXIT trap for cmd_send's staging wallet. On a failed --broadcast
# run after the sender built a transaction, the outcome is uncertain
# (commit_tx may be in flight), so the advanced staging state is kept
# as <wallet>.pending and blocks the next send until the operator
# resolves it. In dry-run or pre-broadcast failures nothing reached
# the chain, so the staging copy is discarded and $wallet is intact.
send_staging_cleanup() {
    local rc=$?
    if [[ -n "$SEND_STAGING_WALLET" && -f "$SEND_STAGING_WALLET" ]]; then
        if [[ "$BROADCAST" -eq 1 && "$SEND_SENDER_DONE" -eq 1 && $rc -ne 0 ]]; then
            local pending="${SEND_WALLET_PATH}.pending"
            if [[ -e "$pending" ]]; then
                pending="${SEND_WALLET_PATH}.pending-$$"
            fi
            if mv "$SEND_STAGING_WALLET" "$pending" 2>/dev/null; then
                chmod 600 "$pending" 2>/dev/null || true
                echo "[rehearsal] WARNING: broadcast outcome is uncertain; the advanced wallet state was saved to $pending and $SEND_WALLET_PATH was left untouched." >&2
                echo "[rehearsal] WARNING: check whether the saved --out-tx reached the chain. If it did (or once you broadcast it), install the advanced state with: cp '$pending' '$SEND_WALLET_PATH' && rm '$pending'" >&2
                echo "[rehearsal] WARNING: only if you are certain it never broadcast and you discard that tx, run: rm '$pending'" >&2
            fi
        else
            rm -f "$SEND_STAGING_WALLET"
        fi
    fi
}

cmd_send() {
    local wallet="" amount="" utxos="" out_tx="" asset="1" fee_rate="2"
    local to_addr="" unshield_to="" out_packet="" backup_dir="" msc_addr=""
    local shield=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --wallet)      wallet="${2:?missing value for --wallet}"; shift 2 ;;
            --amount)      amount="${2:?missing value for --amount}"; shift 2 ;;
            --utxos)       utxos="${2:?missing value for --utxos}"; shift 2 ;;
            --out-tx)      out_tx="${2:?missing value for --out-tx}"; shift 2 ;;
            --asset)       asset="${2:?missing value for --asset}"; shift 2 ;;
            --fee-rate)    fee_rate="${2:?missing value for --fee-rate}"; shift 2 ;;
            --shield)      shield=1; shift ;;
            --to)          to_addr="${2:?missing value for --to}"; shift 2 ;;
            --unshield-to) unshield_to="${2:?missing value for --unshield-to}"; shift 2 ;;
            --out)         out_packet="${2:?missing value for --out}"; shift 2 ;;
            --backup-dir)        backup_dir="${2:?missing value for --backup-dir}"; shift 2 ;;
            --msc-address)       msc_addr="${2:?missing value for --msc-address}"; shift 2 ;;
            --broadcast)         BROADCAST=1; shift ;;
            --expect-empty-pool) EXPECT_EMPTY_POOL=1; shift ;;
            --min-confs)         MIN_CONFS="${2:?missing value for --min-confs}"; shift 2 ;;
            --poll-secs)         POLL_SECS="${2:?missing value for --poll-secs}"; shift 2 ;;
            --wait-timeout)      WAIT_TIMEOUT="${2:?missing value for --wait-timeout}"; shift 2 ;;
            -h|--help)           usage; exit 0 ;;
            *)                   die "unknown send option: $1" ;;
        esac
    done

    [[ -n "$wallet" ]] || die "send requires --wallet <path>"
    [[ -n "$amount" ]] || die "send requires --amount <base units>"
    [[ -n "$utxos" ]] || die "send requires --utxos <file>"
    [[ -n "$out_tx" ]] || die "send requires --out-tx <file> (always save raw commit/reveal for recovery)"
    require_positive_int "--amount" "$amount"
    require_positive_int "--asset" "$asset"
    require_positive_int "--fee-rate" "$fee_rate"
    require_positive_int "--min-confs" "$MIN_CONFS"
    require_positive_int "--poll-secs" "$POLL_SECS"
    require_positive_int "--wait-timeout" "$WAIT_TIMEOUT"
    [[ -x "$PRIVATE_SENDER" ]] || die "private sender binary not executable: $PRIVATE_SENDER (set --sender)"

    if [[ "$shield" -eq 1 && -n "$unshield_to" ]]; then
        die "--shield and --unshield-to cannot be combined"
    fi
    if [[ "$shield" -ne 1 && -z "$to_addr" && -z "$unshield_to" ]]; then
        die "send requires --shield, --to <private address>, or --unshield-to <pk33>"
    fi

    # An unresolved pending wallet state from an earlier send blocks
    # any new spend of the same notes / shield nonce (fail closed).
    local pending_wallet="${wallet}.pending"
    if [[ -e "$pending_wallet" ]]; then
        die "unresolved pending wallet state $pending_wallet from an earlier send: if its --out-tx broadcast, install it with: cp '$pending_wallet' '$wallet' && rm '$pending_wallet'; only if you are certain it never broadcast and you discard that tx, run: rm '$pending_wallet'"
    fi

    # Sending to a DIFFERENT private address without --out <packet>
    # would drop the recipient note salt and burn the funds (the
    # sender writes no encrypted memo), so refuse it here, before
    # preflight, backup, or proving. The Rust sender enforces the
    # same rule; this guard fails faster with the script's own flags.
    if [[ -n "$to_addr" && -z "$unshield_to" ]]; then
        local own_priv=""
        own_priv="$("$PRIVATE_SENDER" pq-shielded-receive --network signet --wallet "$wallet" 2>/dev/null \
            | sed -n 's/^private_address=//p' | head -n 1 | tr -d '\r')" || true
        [[ -n "$own_priv" ]] || die "could not read this wallet's private address via $PRIVATE_SENDER pq-shielded-receive --wallet $wallet (needed to check --to against --out)"
        if [[ "$to_addr" != "$own_priv" && -z "$out_packet" ]]; then
            die "sending to another private address requires --out <packet>: without it the recipient note salt is lost and the funds are burned"
        fi
        if [[ "$to_addr" == "$own_priv" && -n "$out_packet" ]]; then
            die "--out is only valid when sending to another private address (--to is this wallet's own address)"
        fi
    elif [[ -n "$unshield_to" && -n "$out_packet" ]]; then
        die "--out is only valid when sending to another private address (unshield has no recipient note)"
    fi

    # 1. Run full Signet preflight before touching wallet or proving.
    check_signet_sync
    check_stage9_consensus_hash
    check_privatepool_state
    check_balances "$msc_addr" "$utxos" "$fee_rate"

    # 2. Automatic timestamped wallet backup, then stage a COPY of
    # the wallet for the sender. The real $wallet is never handed to
    # mastercoin-private-sender: its on-disk state only advances once
    # the built tx passes mempool checks (and, with --broadcast,
    # after the commit/reveal flow completes), so a rejected tx or a
    # dry-run cannot poison the local Merkle tree or shield_nonce.
    backup_wallet "$wallet" "$backup_dir"
    local staging_wallet=""
    staging_wallet="$(mktemp "${wallet}.staging.XXXXXX")" || die "could not create staging wallet next to $wallet"
    SEND_WALLET_PATH="$wallet"
    SEND_STAGING_WALLET="$staging_wallet"
    SEND_SENDER_DONE=0
    trap send_staging_cleanup EXIT
    umask 077
    cp "$wallet" "$staging_wallet"
    chmod 600 "$staging_wallet" 2>/dev/null || true

    # 3. Build commit + reveal offline via mastercoin-private-sender,
    # against the staging wallet copy only.
    local sender_args=(
        pq-shielded-send
        --network signet
        --wallet "$staging_wallet"
        --asset "$asset"
        --amount "$amount"
        --utxos "$utxos"
        --fee-rate "$fee_rate"
        --out-tx "$out_tx"
    )
    if [[ "$shield" -eq 1 ]]; then
        sender_args+=(--shield)
    fi
    if [[ -n "$to_addr" ]]; then
        sender_args+=(--to "$to_addr")
    fi
    if [[ -n "$unshield_to" ]]; then
        sender_args+=(--unshield-to "$unshield_to")
    fi
    if [[ -n "$out_packet" ]]; then
        sender_args+=(--out "$out_packet")
    fi

    note "Running offline prover ($PRIVATE_SENDER)..."
    "$PRIVATE_SENDER" "${sender_args[@]}" >/dev/null
    SEND_SENDER_DONE=1
    note "Saved commit/reveal hex to $out_tx"

    # Defense in depth: the sender was given only the staging copy,
    # so the real wallet must still be byte-identical to the backup.
    if [[ -n "$LAST_BACKUP" ]] && ! cmp -s "$wallet" "$LAST_BACKUP"; then
        warn "$PRIVATE_SENDER modified $wallet directly (it should only touch its --wallet staging copy); restoring it from $LAST_BACKUP"
        cp "$LAST_BACKUP" "$wallet"
        chmod 600 "$wallet" 2>/dev/null || true
    fi

    # 4. Dry-run mempool check (or broadcast with commit-confirmation wait guard if --broadcast).
    # On any failure here, the EXIT trap discards (dry-run / nothing
    # broadcast) or parks (<wallet>.pending, uncertain broadcast)
    # the staging wallet, and $wallet stays untouched.
    process_tx_file "$out_tx"

    # 5. Commit the advanced staging wallet state.
    if [[ "$BROADCAST" -eq 1 ]]; then
        mv "$staging_wallet" "$wallet"
        chmod 600 "$wallet" 2>/dev/null || true
        SEND_STAGING_WALLET=""
        note "Advanced wallet state committed to $wallet (pre-send backup: $LAST_BACKUP)"
    else
        mv "$staging_wallet" "$pending_wallet"
        chmod 600 "$pending_wallet" 2>/dev/null || true
        SEND_STAGING_WALLET=""
        warn "[DRY-RUN] $wallet was NOT modified. The wallet state matching $out_tx is parked at $pending_wallet"
        warn "[DRY-RUN] After you broadcast $out_tx (broadcast-tx --broadcast), install it with: cp '$pending_wallet' '$wallet' && rm '$pending_wallet'"
        warn "[DRY-RUN] If you discard $out_tx instead, run: rm '$pending_wallet' -- do NOT run another send until you resolve it (this script refuses while it exists). Pre-send backup: $LAST_BACKUP"
    fi
}

cmd_broadcast_tx() {
    local tx_file=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --tx-file)      tx_file="${2:?missing value for --tx-file}"; shift 2 ;;
            --broadcast)    BROADCAST=1; shift ;;
            --min-confs)    MIN_CONFS="${2:?missing value for --min-confs}"; shift 2 ;;
            --poll-secs)    POLL_SECS="${2:?missing value for --poll-secs}"; shift 2 ;;
            --wait-timeout) WAIT_TIMEOUT="${2:?missing value for --wait-timeout}"; shift 2 ;;
            -h|--help)      usage; exit 0 ;;
            *)              die "unknown broadcast-tx option: $1" ;;
        esac
    done
    [[ -n "$tx_file" ]] || die "broadcast-tx requires --tx-file <file>"
    require_positive_int "--min-confs" "$MIN_CONFS"
    require_positive_int "--poll-secs" "$POLL_SECS"
    require_positive_int "--wait-timeout" "$WAIT_TIMEOUT"
    check_signet_sync
    process_tx_file "$tx_file"
}

cmd_wait_confirm() {
    local txid=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --txid)         txid="${2:?missing value for --txid}"; shift 2 ;;
            --min-confs)    MIN_CONFS="${2:?missing value for --min-confs}"; shift 2 ;;
            --poll-secs)    POLL_SECS="${2:?missing value for --poll-secs}"; shift 2 ;;
            --wait-timeout) WAIT_TIMEOUT="${2:?missing value for --wait-timeout}"; shift 2 ;;
            -h|--help)      usage; exit 0 ;;
            *)              die "unknown wait-confirm option: $1" ;;
        esac
    done
    [[ -n "$txid" ]] || die "wait-confirm requires --txid <txid>"
    check_signet_sync
    wait_for_confirmations "$txid" "commit_tx"
}

main() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --cli)               MASTERCOIN_CLI="${2:?missing value for --cli}"; shift 2 ;;
            --rpcwallet)         SIGNET_RPCWALLET="${2:?missing value for --rpcwallet}"; shift 2 ;;
            --datadir)           SIGNET_DATADIR="${2:?missing value for --datadir}"; shift 2 ;;
            --sender)            PRIVATE_SENDER="${2:?missing value for --sender}"; shift 2 ;;
            --broadcast)         BROADCAST=1; shift ;;
            --expect-empty-pool) EXPECT_EMPTY_POOL=1; shift ;;
            --min-confs)         MIN_CONFS="${2:?missing value for --min-confs}"; shift 2 ;;
            --poll-secs)         POLL_SECS="${2:?missing value for --poll-secs}"; shift 2 ;;
            --wait-timeout)      WAIT_TIMEOUT="${2:?missing value for --wait-timeout}"; shift 2 ;;
            -h|--help)           usage; exit 0 ;;
            preflight|backup|send|broadcast-tx|wait-confirm)
                break ;;
            *)
                die "unknown option or command: $1 (try --help)" ;;
        esac
    done

    local cmd="${1:-preflight}"
    if [[ $# -gt 0 ]]; then
        shift
    fi

    case "$cmd" in
        preflight)    cmd_preflight "$@" ;;
        backup)       cmd_backup "$@" ;;
        send)         cmd_send "$@" ;;
        broadcast-tx) cmd_broadcast_tx "$@" ;;
        wait-confirm) cmd_wait_confirm "$@" ;;
        *)            die "unknown command: $cmd" ;;
    esac
}

main "$@"
