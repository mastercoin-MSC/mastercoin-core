#!/bin/bash
# Launch the port differential detached (survives the launching session,
# same nohup pattern as the Stage 0 replay node on this Mac).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export DIFF_HOME="${DIFF_HOME:-$HOME/AI/mastercoin-differential}"
mkdir -p "$DIFF_HOME"
if [ -f "$DIFF_HOME/harness.pid" ] && kill -0 "$(cat "$DIFF_HOME/harness.pid")" 2>/dev/null; then
  echo "harness already running: pid $(cat "$DIFF_HOME/harness.pid")"
  exit 0
fi
nohup python3 "$HERE/differential.py" >> "$DIFF_HOME/harness.log" 2>&1 &
echo $! > "$DIFF_HOME/harness.pid"
disown 2>/dev/null || true
echo "harness launched: pid $(cat "$DIFF_HOME/harness.pid"), home $DIFF_HOME"
