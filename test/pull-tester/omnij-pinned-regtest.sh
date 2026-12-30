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
# stopped before exiting. A single retry covers only a first attempt that
# failed before any test ran with a dependency or plugin resolution error
# (observed 19 Dec 2026); if any test ran and failed there is no retry.
# After the suite, a python3 summary of the JUnit XML results is printed
# for reporting only: it never changes the exit status.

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

has_test_results() {
  [ -n "$(find "$OMNIJ_DIR" -path '*/build/test-results/*' -name 'TEST-*.xml' -print -quit 2>/dev/null)" ]
}

is_resolution_failure() {
  # $1: captured Gradle output of the failed attempt.
  grep -Eq 'Could not resolve|was not found in any of the following sources|Plugin Repositories' "$1"
}

summarize_test_results() {
  # Reporting only: the caller ignores this function's exit status, so the
  # summary can never turn a passing suite red or hide a failing one (the
  # failed tests it lists are also in the Gradle output above).
  python3 - "$OMNIJ_DIR" <<'PYEOF' || true
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

omnij_dir = Path(sys.argv[1])
files = sorted(omnij_dir.glob("*/build/test-results/**/TEST-*.xml"))
print("=== OmniJ JUnit XML summary ===")
if not files:
    print("No JUnit XML files found under */build/test-results/**/TEST-*.xml")
    sys.exit(0)

def task_key(path):
    parts = path.relative_to(omnij_dir).parts
    if "test-results" in parts:
        i = parts.index("test-results")
        module = parts[0] if i >= 1 else "?"
        task = parts[i + 1] if i + 1 < len(parts) - 1 else "?"
        return f"{module}:{task}"
    return str(path.parent)

totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
per_task = {}
failed_or_skipped = []
for path in files:
    key = task_key(path)
    bucket = per_task.setdefault(key, {"tests": 0, "failures": 0, "errors": 0, "skipped": 0})
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        print(f"WARNING: could not parse {path}: {exc}")
        continue
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    for suite in suites:
        cases = list(suite.iter("testcase"))
        counts = {
            "tests": int(suite.get("tests", len(cases))),
            "failures": int(suite.get("failures", sum(1 for c in cases if c.find("failure") is not None))),
            "errors": int(suite.get("errors", sum(1 for c in cases if c.find("error") is not None))),
            "skipped": int(suite.get("skipped", sum(1 for c in cases if c.find("skipped") is not None))),
        }
        for name, value in counts.items():
            bucket[name] += value
            totals[name] += value
        for case in cases:
            label = f"{case.get('classname', '?')}.{case.get('name', '?')}"
            if case.find("failure") is not None or case.find("error") is not None:
                failed_or_skipped.append(f"FAILED {key} {label}")
            elif case.find("skipped") is not None:
                failed_or_skipped.append(f"SKIPPED {key} {label}")

for key in sorted(per_task):
    c = per_task[key]
    print(f"{key}: tests={c['tests']} failures={c['failures']} errors={c['errors']} skipped={c['skipped']}")
print(f"TOTAL: tests={totals['tests']} failures={totals['failures']} errors={totals['errors']} skipped={totals['skipped']}")
if failed_or_skipped:
    print("Failed or skipped tests:")
    for line in failed_or_skipped:
        print(f"  {line}")
else:
    print("No failed or skipped tests in the JUnit XML.")
PYEOF
}

STATUS=1
cd "$OMNIJ_DIR" || exit 1
for attempt in 1 2; do
  echo "OmniJ suite attempt $attempt: ./gradlew clean regTest --stacktrace"
  GRADLE_LOG="$(mktemp)"
  ./gradlew clean regTest --stacktrace 2>&1 | tee "$GRADLE_LOG"
  STATUS=${PIPESTATUS[0]}
  if [ $STATUS -eq 0 ]; then
    rm -f "$GRADLE_LOG"
    break
  fi
  if [ $attempt -eq 1 ] && ! has_test_results && is_resolution_failure "$GRADLE_LOG"; then
    echo "Attempt 1 failed (status $STATUS) before any test ran with a dependency/plugin resolution error; retrying once in 60s"
    rm -f "$GRADLE_LOG"
    sleep 60
  else
    rm -f "$GRADLE_LOG"
    if [ $attempt -eq 1 ]; then
      echo "Attempt 1 failed (status $STATUS); not retrying (a test ran, or the failure was not a dependency/plugin resolution error)"
    fi
    break
  fi
done

cd "$OLDPWD" || exit 1
"$OMNICORECLI" -regtest -datadir="$DATADIR" -rpcwait -rpcclienttimeout=60 stop || true
summarize_test_results

if [ $STATUS -ne 0 ]; then
  echo "OmniJ suite failed with status $STATUS; tail of omnicore.log:"
  tail -100 "$DATADIR/regtest/omnicore.log" || true
fi

exit $STATUS
