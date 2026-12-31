#!/bin/sh
# Driver: run the differential RPC harness against two built binaries.
# Usage: run_omni_rpc_differential.sh <upstream-omnicored> <mastercoin-omnicored> [report.json]
set -eu
UPSTREAM="${1:?upstream omnicored binary}"
MASTERCOIN="${2:?mastercoin omnicored binary}"
REPORT="${3:-omni-rpc-differential-report.json}"
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
python3 "$ROOT/test/functional/omni_rpc_differential.py" --self-test
exec python3 "$ROOT/test/functional/omni_rpc_differential.py" \
  --upstream-binary "$UPSTREAM" --mastercoin-binary "$MASTERCOIN" \
  --allowlist "$ROOT/test/functional/omni_rpc_differential_allowlist.json" \
  --report "$REPORT"
