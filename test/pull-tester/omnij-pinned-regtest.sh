#!/usr/bin/env bash
# Run the pinned OmniLayer/OmniJ integration suite against a locally built
# omnicored on regtest. Used by .github/workflows/omnij-ci.yml; see
# doc/mastercoin/OMNIJ-CI.md. Unlike omnicore-rpc-tests.sh this script does
# not clone OmniJ itself: the caller checks OmniJ out at OMNIJ_COMMIT and
# this script verifies that SHA before running anything.
#
# Required environment:
#   OMNIJ_COMMIT  exact OmniJ commit the checkout must match
#   OMNIJ_DIR     OmniJ checkout (default: $PWD/omnij)
# Optional:
#   DATADIR       node data directory (default: $PWD/omnij-datadir)
#
# The exit status is the Gradle suite's exit status. The node is always
# stopped before exiting. A single retry covers transient Gradle Plugin
# Portal resolution failures (observed 19 Dec 2025); a failing suite is
# retried once as-is and its final status is what this script returns.

export LC_ALL=C

OMNIJ_DIR="${OMNIJ_DIR:-$PWD/omnij}"
DATADIR="${DATADIR:-$PWD/omnij-datadir}"
OMNICORED="$PWD/src/omnicored"
OMNICORECLI="$PWD/src/omnicore-cli"

if [ -z "${OMNIJ_COMMIT:-}" ]; then
  echo "OMNIJ_COMMIT is not set" >&2
  exit 1
fi
if [ ! -x "$OMNICORED" ] || [ ! -x "$OMNICORECLI" ]; then
  echo "omnicored/omnicore-cli not built in $PWD/src" >&2
  exit 1
fi

ACTUAL="$(git -C "$OMNIJ_DIR" rev-parse HEAD)"
echo "OmniJ SHA: $ACTUAL"
if [ "$ACTUAL" != "$OMNIJ_COMMIT" ]; then
  echo "OmniJ checkout $ACTUAL does not match pinned $OMNIJ_COMMIT" >&2
  exit 1
fi

# Node config mirrors OmniJ's own CI: the bitcoin.conf in the OmniJ root
# (server, txindex, omniseedblockfilter=0, regtest rpcport 18443, rpcauth
# for bitcoinrpc).
rm -rf "$DATADIR"
mkdir -p "$DATADIR/regtest"
cp "$OMNIJ_DIR/bitcoin.conf" "$DATADIR/bitcoin.conf"
touch "$DATADIR/regtest/omnicore.log"

# Flags mirror OmniJ's test-omni-integ-regtest.sh. Both flags that look
# unusual were checked against this tree: -experimental-btc-balances is
# defined in src/init.cpp, and -addresstype is an ALLOW_ANY wallet arg
# (src/wallet/init.cpp), so passing it twice is accepted.
"$OMNICORED" -regtest -datadir="$DATADIR" -daemon \
  -experimental-btc-balances=1 \
  -omnialertallowsender=any -omniactivationallowsender=any \
  -addresstype=legacy -addresstype=p2sh-segwit \
  -acceptnonstdtxn=1 -paytxfee=0.0001 -minrelaytxfee=0.00001 \
  -limitancestorcount=750 -limitdescendantcount=750

# Wait until RPC answers (cookie auth via -datadir).
"$OMNICORECLI" -regtest -datadir="$DATADIR" -rpcwait -rpcclienttimeout=300 getblockchaininfo
"$OMNICORECLI" -regtest -datadir="$DATADIR" -rpcwait -rpcclienttimeout=60 omni_getinfo

STATUS=1
cd "$OMNIJ_DIR" || exit 1
for attempt in 1 2; do
  echo "OmniJ suite attempt $attempt: ./gradlew clean regTest --stacktrace"
  ./gradlew clean regTest --stacktrace
  STATUS=$?
  if [ $STATUS -eq 0 ]; then
    break
  fi
  if [ $attempt -eq 1 ]; then
    echo "Attempt 1 failed (status $STATUS); retrying once in 60s (covers transient Gradle Plugin Portal failures)"
    sleep 60
  fi
done

cd "$OLDPWD" || exit 1
"$OMNICORECLI" -regtest -datadir="$DATADIR" -rpcwait -rpcclienttimeout=60 stop || true

if [ $STATUS -ne 0 ]; then
  echo "OmniJ suite failed with status $STATUS; tail of omnicore.log:"
  tail -100 "$DATADIR/regtest/omnicore.log" || true
fi

exit $STATUS
