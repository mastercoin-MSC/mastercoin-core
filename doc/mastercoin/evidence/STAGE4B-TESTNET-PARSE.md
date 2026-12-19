# Stage 4b — Testnet full parse on the Core 32.1 port build

## Status

**NOT RUN** — the system under test was unreachable from this job's
sandbox, so no daemon was built, no testnet datadir was created, and
no block was parsed in this run. Per the job instructions, no other
tree was substituted for the guest checkout.

## Job

- Job: Stage 4b — testnet full parse on the Core 32.1 port build.
- Filed: 17 Dec 2026, re-filed to this seat 19 Dec 2026.
- Report branch checked out for this job:
  `muse/20261217-1757-stage4b-testnet-report`.
- System under test (not reached): linux-ci guest at
  `ssh -p 2223 ci@127.0.0.1`, checkout `~/core32-0020/repo` on branch
  `port/core-v32.1`.
- Report generated: 19 Dec 2026 (host clock
  `2026-12-19 04:33:28 -05:00` at probe time).

## Head tested

- Head tested: **none** (NOT RUN).
- Head at filing time, as stated in the job: `238b392c7f` on
  `port/core-v32.1` in the guest. This value was not independently
  confirmed in this run because the guest was unreachable.
- For context only, the local `origin/port/core-v32.1` ref in this
  report checkout resolves to
  `f160441ede13da4829ba1e32953bdd7f50f83e65`
  (`Stage 2: port Omni Core hooks to Core 32.1, green build`). This
  local ref was **not** built, run, or treated as the system under
  test, and it does not establish the guest checkout's current head.

## Results

| Measurement | Value |
|---|---|
| Final testnet height parsed | NOT RUN — no height reached |
| `consensus hash mismatch` count in node log | NOT MEASURED — no node log exists |
| `omni_getinfo` block at tip | NOT MEASURED — daemon never started |
| `omni_getcurrentconsensushash` at tip | NOT MEASURED |
| Wall time of parse | NOT APPLICABLE — parse never started |
| Anomalies (mismatch, stall, crash) | None observed; see blocker below |

## Blocker and evidence

Both probes below were run from this job's Windows sandbox on
19 Dec 2026. They agree: TCP port 2223 on 127.0.0.1 is not reachable
from the sandbox.

Probe 1 — SSH to the guest (OpenSSH `C:\WINDOWS\System32\OpenSSH\ssh.exe`,
version 9.5.6.5):

```text
ssh -p 2223 -o ConnectTimeout=10 -o BatchMode=yes -o StrictHostKeyChecking=no ci@127.0.0.1 "echo SSH_OK; uname -a; pwd"
ssh: connect to host 127.0.0.1 port 2223: Permission denied
exit code: 255
```

Probe 2 — independent TCP check:

```text
Test-NetConnection -ComputerName 127.0.0.1 -Port 2223
ComputerName     : 127.0.0.1
RemotePort       : 2223
TcpTestSucceeded : False
PingSucceeded    : True
```

The exact SSH error is `ssh: connect to host 127.0.0.1 port 2223:
Permission denied`. Because the guest could not be reached, task
steps 1–4 (record guest head, reuse or rebuild the daemon, launch a
fresh testnet datadir with txindex and Omni parsing, poll the sync,
grep for consensus hash mismatches, and read `omni_getinfo` /
`omni_getcurrentconsensushash`) were not executed. No testnet datadir
was created, no process was launched, and nothing was left running to
collect later from this run.

## Collection instructions for a follow-up job

A follow-up job with working SSH access to the guest finishes the
measurement as follows. All commands run in the guest unless noted;
the testnet datadir must stay on testnet and must never point at a
mainnet datadir.

1. Confirm the guest head and reuse the Stage 4a build only if the
   head still matches; otherwise rebuild from that head:

   ```sh
   ssh -p 2223 ci@127.0.0.1
   cd ~/core32-0020/repo
   git rev-parse HEAD          # record this exact head in the report
   git status --porcelain      # expect clean
   ls build/src/omnicored build/src/bitcoind 2>/dev/null
   # If the build is missing or stale for that head, configure and
   # build with cmake 3.28.3 per the port branch's build docs, then
   # record the binary path and `omnicored --version` output.
   ```

2. Start a fresh testnet datadir with txindex and Omni parsing,
   detached so the parse survives the session (adjust the datadir
   path to the guest's D:-backed storage per lane norms):

   ```sh
   DATADIR=$HOME/stage4b-testnet-parse   # guest D:-backed path
   mkdir -p "$DATADIR"
   nohup <built-omnicored> -testnet -datadir="$DATADIR" \
     -txindex=1 -server=1 -daemon=0 \
     > "$DATADIR/node.out" 2>&1 &
   echo $!   # record the PID and process state in the report
   ```

3. Poll the sync while it runs:

   ```sh
   <built-omnicore-cli> -testnet -datadir="$DATADIR" omni_getinfo
   <built-omnicore-cli> -testnet -datadir="$DATADIR" getblockcount
   grep -c "consensus hash mismatch" "$DATADIR/testnet3/debug.log"
   ```

4. At the testnet tip, record the final values and stop conditions:

   ```sh
   <built-omnicore-cli> -testnet -datadir="$DATADIR" omni_getinfo
   <built-omnicore-cli> -testnet -datadir="$DATADIR" omni_getcurrentconsensushash
   grep -n "consensus hash mismatch" "$DATADIR/testnet3/debug.log"
   ```

   If the parse is still running when the follow-up runtime ends,
   leave the process running and report the height reached, the
   mismatch count so far, the datadir path, the process state
   (`ps -p <PID>`), and these same commands for a later collection
   pass. Any consensus hash mismatch, parse stall, or crash is
   reported with its height and log excerpt and is not fixed inside
   the measurement job.

## Verification of this report

- This run changed no code: the only deliverable is this evidence
  file. No build was attempted (NOT BUILT) and no test suite was run
  (NOT TESTED), because the system under test was unreachable.
- The two reachability probes above are the verification for the
  NOT RUN status; their outputs are quoted verbatim from this run.
