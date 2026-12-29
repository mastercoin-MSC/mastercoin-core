#!/usr/bin/env bash
# Mock-CLI attack/regression tests for contrib/signet-private-rehearsal.sh.
#
# Covers:
#  - B-1: send to another private address without --out <packet> is
#    refused before proving (it would drop the recipient note salt
#    and burn the funds), with the wallet untouched.
#  - B-2: broadcast-tx resumes when commit_tx is already in
#    mempool/confirmed instead of aborting in testmempoolaccept.
#  - B-3: send proves against a staging wallet copy: a rejected tx
#    and a default dry-run never mutate the real wallet; the dry-run
#    parks <wallet>.pending and blocks further sends until resolved;
#    only a completing --broadcast run advances the real wallet.
#  - B-4: rpc() forwards -datadir=$SIGNET_DATADIR to the CLI.
#  - Wait-guard parameters are validated before any broadcast.
#
# Pure bash + the same jq-or-python requirement as the rehearsal
# script itself. No node, no network, no real keys.

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REHEARSAL="$SCRIPT_DIR/signet-private-rehearsal.sh"
[[ -f "$REHEARSAL" ]] || { echo "missing $REHEARSAL" >&2; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/signet-rehearsal-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

export COMMIT_TXID="1111111111111111111111111111111111111111111111111111111111111111"
export REVEAL_TXID="2222222222222222222222222222222222222222222222222222222222222222"
export COMMIT_HEX="c0ffee1234"
export REVEAL_HEX="deadbeef5678"
export MOCK_OWN_ADDR="smscp1ownaddress"
export MOCK_STATE="$WORK/state"
export MOCK_CLI_LOG="$WORK/cli.log"
export MOCK_SENDER_LOG="$WORK/sender.log"
mkdir -p "$MOCK_STATE"
TIP="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

# --- fake datadir the rehearsal preflight reads -------------------
DATADIR="$WORK/bitcoin"
mkdir -p "$DATADIR/signet/MP_persist"
printf 'Adding private pool data to consensus hash: P|-\n' > "$DATADIR/signet/omnicore.log"
printf -- '-\n!%s\n' "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" \
    > "$DATADIR/signet/MP_persist/privatepool-${TIP}.dat"

# --- mock mastercoin-cli ------------------------------------------
MOCK_CLI="$WORK/mock-cli"
cat > "$MOCK_CLI" <<'MOCK_EOF'
#!/usr/bin/env bash
printf 'CLI %s\n' "$*" >> "$MOCK_CLI_LOG"
method=""; args=()
seen_method=0; use_stdin=0
for a in "$@"; do
    if [[ "$a" == "-stdin" ]]; then use_stdin=1; continue; fi
    if [[ $seen_method -eq 0 && "$a" == -* ]]; then continue; fi
    if [[ $seen_method -eq 0 ]]; then method="$a"; seen_method=1; else args+=("$a"); fi
done
if [[ $use_stdin -eq 1 ]]; then
    while IFS= read -r line; do args+=("$line"); done
fi
printf 'CLI %s %s\n' "$method" "${args[*]}" >> "$MOCK_CLI_LOG"
txid_for_hex() {
    case "$1" in
        *"$COMMIT_HEX"*) printf '%s' "$COMMIT_TXID" ;;
        *"$REVEAL_HEX"*) printf '%s' "$REVEAL_TXID" ;;
        *) printf '%s' "9999999999999999999999999999999999999999999999999999999999999999" ;;
    esac
}
case "$method" in
  getblockchaininfo)        printf '{"chain":"signet","initialblockdownload":false,"blocks":100}\n' ;;
  omni_getinfo)             printf '{"block":100}\n' ;;
  omni_getcurrentconsensushash) printf '{"block":100,"consensushash":"abc123"}\n' ;;
  getbestblockhash)         printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' ;;
  omni_getproperty)         printf '{"totaltokens":"21000000.00000000"}\n' ;;
  omni_getallbalancesforid) printf '[{"address":"x","balance":"1"}]\n' ;;
  omni_getbalance)          printf '{"balance":"5","reserved":"0"}\n' ;;
  getbalances)              printf '{"mine":{"trusted":1.5}}\n' ;;
  gettxout)                 printf '{"value":0.05,"confirmations":10,"scriptPubKey":{"type":"witness_v0_keyhash"}}\n' ;;
  decoderawtransaction)     printf '{"txid":"%s"}\n' "$(txid_for_hex "${args[0]:-}")" ;;
  getrawtransaction|getmempoolentry)
      txid="${args[0]:-}"
      if [[ -f "$MOCK_STATE/known-$txid" ]]; then
          confs="$(cat "$MOCK_STATE/known-$txid")"
          printf '{"txid":"%s","confirmations":%s}\n' "$txid" "${confs:-1}"
      else
          echo "error: No such mempool or blockchain transaction" >&2; exit 1
      fi ;;
  testmempoolaccept)
      blob="${args[0]:-}"
      # An already-known commit is reported the way a real node does,
      # so a resume path that wrongly re-checks it must fail here.
      if [[ "$blob" == *"$COMMIT_HEX"* && -f "$MOCK_STATE/known-$COMMIT_TXID" ]]; then
          printf '[{"allowed":false,"reject-reason":"txn-already-in-mempool"}]\n'
      elif [[ -f "$MOCK_STATE/reject-mempool" ]]; then
          printf '[{"allowed":false,"reject-reason":"mock-reject"}]\n'
      else
          printf '[{"allowed":true,"vsize":100}]\n'
      fi ;;
  sendrawtransaction)
      txid="$(txid_for_hex "${args[0]:-}")"
      if [[ -f "$MOCK_STATE/known-$txid" ]]; then
          echo "error: Transaction already in block chain / mempool" >&2; exit 1
      fi
      printf '1\n' > "$MOCK_STATE/known-$txid"
      printf '%s\n' "$txid" ;;
  *) echo "mock-cli: unhandled method $method" >&2; exit 1 ;;
esac
MOCK_EOF
chmod +x "$MOCK_CLI"

# --- mock mastercoin-private-sender --------------------------------
MOCK_SENDER="$WORK/mock-sender"
cat > "$MOCK_SENDER" <<'MOCK_EOF'
#!/usr/bin/env bash
printf 'SENDER %s\n' "$*" >> "$MOCK_SENDER_LOG"
cmd="${1:-}"; shift || true
wallet=""; out_tx=""; out_pkt=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --wallet) wallet="$2"; shift 2 ;;
        --out-tx) out_tx="$2"; shift 2 ;;
        --out)    out_pkt="$2"; shift 2 ;;
        *)        shift ;;
    esac
done
case "$cmd" in
  pq-shielded-receive) printf 'private_address=%s\n' "$MOCK_OWN_ADDR" ;;
  pq-shielded-send)
      # Mutate whichever wallet file we were handed, like the real
      # sender does (nonce bump / spent notes / new leaves).
      printf 'MUTATED_NONCE=1\n' >> "$wallet"
      printf 'commit_tx=%s\nreveal_tx=%s\n' "$COMMIT_HEX" "$REVEAL_HEX" > "$out_tx"
      [[ -z "$out_pkt" ]] || printf 'version=1\n' > "$out_pkt"
      printf 'commit_tx=%s\nreveal_tx=%s\n' "$COMMIT_HEX" "$REVEAL_HEX" ;;
  *) echo "mock-sender: unhandled command $cmd" >&2; exit 1 ;;
esac
MOCK_EOF
chmod +x "$MOCK_SENDER"

# --- fixtures -------------------------------------------------------
WALLET="$WORK/alice.wallet"
WALLET_ORIG="$WORK/alice.orig"
printf 'version=1\nnetwork=3\nseed=00\nshield_nonce=0\n' > "$WALLET_ORIG"
UTXOS="$WORK/utxos.txt"
printf '%s:0:5000000\n' "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" > "$UTXOS"
TXFILE="$WORK/pair.txt"
printf 'commit_tx=%s\nreveal_tx=%s\n' "$COMMIT_HEX" "$REVEAL_HEX" > "$TXFILE"

RUN_OUT="$WORK/run.out"
FAILS=0
CASE=""

reset_state() {
    cp "$WALLET_ORIG" "$WALLET"
    rm -f "$WORK"/*.pending "$WORK"/alice.wallet.staging.* "$WORK"/*.bak
    rm -f "$MOCK_STATE"/known-* "$MOCK_STATE/reject-mempool"
    rm -f "$WORK/out.txt" "$WORK/note.packet"
    : > "$MOCK_CLI_LOG"; : > "$MOCK_SENDER_LOG"
}

# run_rehearsal <args...>; sets RC, output in $RUN_OUT.
run_rehearsal() {
    set +e
    "$REHEARSAL" --cli "$MOCK_CLI" --sender "$MOCK_SENDER" --datadir "$DATADIR" \
        --poll-secs 1 --wait-timeout 30 "$@" > "$RUN_OUT" 2>&1
    RC=$?
    set -e
}
set -e

fail() { echo "FAIL [$CASE] $*" >&2; FAILS=$((FAILS+1)); }
expect_rc()     { [[ "$RC" -eq "$1" ]] || fail "exit code $RC, want $1; output: $(tail -n 3 "$RUN_OUT")"; }
expect_in()     { grep -q -- "$1" "$2" || fail "expected '$1' in $2"; }
expect_not_in() { ! grep -q -- "$1" "$2" || fail "did not expect '$1' in $2"; }
expect_file()   { [[ -e "$1" ]] || fail "expected file $1"; }
expect_nofile() { [[ ! -e "$1" ]] || fail "unexpected file $1"; }
expect_wallet_orig()    { cmp -s "$WALLET" "$WALLET_ORIG" || fail "real wallet was mutated"; }
expect_wallet_mutated() { grep -q 'MUTATED_NONCE=1' "$WALLET" || fail "real wallet was not advanced"; }

# === B-4: rpc() forwards -datadir ==================================
CASE="B-4 datadir forwarding"
reset_state
run_rehearsal preflight --utxos "$UTXOS"
expect_rc 0
expect_in "-datadir=$DATADIR" "$MOCK_CLI_LOG"
echo "ok: $CASE"

# === B-1: send-to-other without --out refused before proving =======
CASE="B-1 shield-to-other without --out"
reset_state
run_rehearsal send --wallet "$WALLET" --amount 1000 --utxos "$UTXOS" \
    --out-tx "$WORK/out.txt" --shield --to smscp1otheraddress
expect_rc 1
expect_in "requires --out" "$RUN_OUT"
expect_not_in "pq-shielded-send" "$MOCK_SENDER_LOG"
expect_wallet_orig
expect_nofile "$WORK/out.txt"
echo "ok: $CASE"

CASE="B-1 transfer-to-other without --out"
reset_state
run_rehearsal send --wallet "$WALLET" --amount 1000 --utxos "$UTXOS" \
    --out-tx "$WORK/out.txt" --to smscp1otheraddress
expect_rc 1
expect_in "requires --out" "$RUN_OUT"
expect_wallet_orig
expect_nofile "$WORK/out.txt"
echo "ok: $CASE"

CASE="B-1 to self with --out refused"
reset_state
run_rehearsal send --wallet "$WALLET" --amount 1000 --utxos "$UTXOS" \
    --out-tx "$WORK/out.txt" --shield --to "$MOCK_OWN_ADDR" --out "$WORK/note.packet"
expect_rc 1
expect_in "only valid when sending to another private address" "$RUN_OUT"
expect_wallet_orig
echo "ok: $CASE"

# === B-3: dry-run never mutates the real wallet; pending guard =====
CASE="B-3 dry-run staging + pending"
reset_state
run_rehearsal send --wallet "$WALLET" --amount 1000 --utxos "$UTXOS" \
    --out-tx "$WORK/out.txt" --shield --to smscp1otheraddress --out "$WORK/note.packet"
expect_rc 0
expect_wallet_orig
expect_file "$WORK/note.packet"
expect_file "${WALLET}.pending"
grep -q 'MUTATED_NONCE=1' "${WALLET}.pending" || fail "pending wallet lacks the advanced state"
expect_in "was NOT modified" "$RUN_OUT"
[[ -z "$(ls "$WORK"/alice.wallet.staging.* 2>/dev/null)" ]] || fail "staging wallet left behind"
expect_not_in "sendrawtransaction" "$MOCK_CLI_LOG"
# The pending state must block a second send of the same wallet.
run_rehearsal send --wallet "$WALLET" --amount 1000 --utxos "$UTXOS" \
    --out-tx "$WORK/out.txt" --shield
expect_rc 1
expect_in "unresolved pending wallet state" "$RUN_OUT"
expect_wallet_orig
echo "ok: $CASE"

# === B-3: testmempoolaccept rejection leaves wallet untouched ======
CASE="B-3 mempool rejection staging"
reset_state
touch "$MOCK_STATE/reject-mempool"
run_rehearsal send --wallet "$WALLET" --amount 1000 --utxos "$UTXOS" \
    --out-tx "$WORK/out.txt" --shield
expect_rc 1
expect_in "testmempoolaccept rejected commit_tx" "$RUN_OUT"
expect_wallet_orig
expect_nofile "${WALLET}.pending"
[[ -z "$(ls "$WORK"/alice.wallet.staging.* 2>/dev/null)" ]] || fail "staging wallet left behind"
expect_not_in "sendrawtransaction" "$MOCK_CLI_LOG"
echo "ok: $CASE"

# === B-3: a completing --broadcast run advances the real wallet ====
CASE="B-3 broadcast commits staging"
reset_state
run_rehearsal --broadcast send --wallet "$WALLET" --amount 1000 --utxos "$UTXOS" \
    --out-tx "$WORK/out.txt" --shield
expect_rc 0
expect_wallet_mutated
expect_nofile "${WALLET}.pending"
expect_in "sendrawtransaction $COMMIT_HEX" "$MOCK_CLI_LOG"
expect_in "sendrawtransaction $REVEAL_HEX" "$MOCK_CLI_LOG"
expect_in "Advanced wallet state committed" "$RUN_OUT"
echo "ok: $CASE"

# === B-2: broadcast-tx resumes past an already-broadcast commit ====
CASE="B-2 resume already-known commit"
reset_state
printf '1\n' > "$MOCK_STATE/known-$COMMIT_TXID"
run_rehearsal --broadcast broadcast-tx --tx-file "$TXFILE"
expect_rc 0
expect_not_in "sendrawtransaction $COMMIT_HEX" "$MOCK_CLI_LOG"
expect_not_in "testmempoolaccept [\"$COMMIT_HEX\"]" "$MOCK_CLI_LOG"
expect_in "sendrawtransaction $REVEAL_HEX" "$MOCK_CLI_LOG"
expect_in "already in mempool or confirmed; skipping re-broadcast" "$RUN_OUT"
echo "ok: $CASE"

CASE="B-2 fresh broadcast-tx still broadcasts both"
reset_state
run_rehearsal --broadcast broadcast-tx --tx-file "$TXFILE"
expect_rc 0
expect_in "sendrawtransaction $COMMIT_HEX" "$MOCK_CLI_LOG"
expect_in "sendrawtransaction $REVEAL_HEX" "$MOCK_CLI_LOG"
echo "ok: $CASE"

CASE="B-2 fully broadcast pair is a no-op resume"
reset_state
printf '2\n' > "$MOCK_STATE/known-$COMMIT_TXID"
printf '1\n' > "$MOCK_STATE/known-$REVEAL_TXID"
run_rehearsal --broadcast broadcast-tx --tx-file "$TXFILE"
expect_rc 0
expect_not_in "sendrawtransaction" "$MOCK_CLI_LOG"
echo "ok: $CASE"

# === Wait-guard params validated before any broadcast ==============
CASE="late param validation"
reset_state
run_rehearsal --broadcast broadcast-tx --tx-file "$TXFILE" --poll-secs 10s
expect_rc 1
expect_in "--poll-secs must be a positive integer" "$RUN_OUT"
expect_not_in "sendrawtransaction" "$MOCK_CLI_LOG"
echo "ok: $CASE"

if [[ "$FAILS" -ne 0 ]]; then
    echo "$FAILS check(s) FAILED" >&2
    exit 1
fi
echo "all signet rehearsal mock tests passed"
