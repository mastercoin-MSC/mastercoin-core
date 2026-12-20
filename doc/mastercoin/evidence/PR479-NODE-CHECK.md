# PR #479 node check — NONFUNGIBLE (feature 16) activation evidence

## Comment-ready summary

**BLOCKED — NOT VERIFIED.** From the Lenovo Muse Code seat on
2026-12-19, no synced mainnet `omnicored` at height >= 711500 was
reachable, so neither required fact could be queried: (1) the feature-16
activation transaction in block 708460 is **NOT VERIFIED**, and
(2) completed activation of feature 16 at block 711500 is
**NOT VERIFIED**. The linux-ci guest at `ssh -p 2223 ci@127.0.0.1` could
not be reached at all from this sandboxed seat (`connect to address
127.0.0.1 port 2223: Permission denied`, at TCP connect, before SSH
auth), so Fast Lane job 1115's `~/work-1115/status.txt` was **NOT READ**
and the guest was not disturbed. Every host datadir found holds signet
data only; no mainnet `chainstate`/`blocks` exists on this host. This
note does **not** release PR #479. The unblock path and the exact RPC
commands to run are at the end.

## What PR #479 needs confirmed (the claim under check)

The in-repo record (this is the claim, not evidence for it) is in
[FEATURE-GATES.md](/doc/mastercoin/FEATURE-GATES.md:65) and
[MASTERCOIN-SPEC.md](/doc/mastercoin/MASTERCOIN-SPEC.md:88):

> `MSC_NONFUNGIBLE_BLOCK | ACTIVE | block 711500, on-chain activation |
> Activated on mainnet by on-chain feature activation (November 2021;
> activation tx
> 8662a331ac3244d196efbcc5571cd9b508e0696296886b3e9b2caf56b2b27c12 in
> block 708460); the NEVER default is only pre-activation.`

That txid and both heights are reproduced here only to name what a
synced node must confirm. They were **not** confirmed by any node query
in this job.

## Evidence log (verbatim outputs)

Seat: Lenovo host, sandboxed Muse Code session, branch
`muse/20261219-2001-479-node-check` at `084df34991`. Times are host
local (-05:00) on 2026-12-19, around 20:29.

### 1. linux-ci guest (step 1 of the brief) — unreachable from this seat

Command: `ssh -p 2223 -o ConnectTimeout=15 -o BatchMode=yes ci@127.0.0.1 "cat ~/work-1115/status.txt"`

```
ssh: connect to host 127.0.0.1 port 2223: Permission denied
```

Verbose form (`ssh -v ... "echo hi"`), decisive lines verbatim:

```
debug1: Connecting to 127.0.0.1 [127.0.0.1] port 2223.
debug1: connect to address 127.0.0.1 port 2223: Permission denied
ssh: connect to host 127.0.0.1 port 2223: Permission denied
```

The denial happens at TCP `connect()`, before any SSH banner or auth —
it is the sandbox seat's network policy refusing loopback port 2223, not
an SSH-level refusal by the guest. An escalated (unsandboxed) retry was
denied by the runtime (`unsandboxed execution requires human approval,
but approval prompts are disabled`). Consequence:
`~/work-1115/status.txt` is **NOT READ** by this job, and no statement
about job 1115's build or hash-ladder state is made here. Nothing in
the guest was touched.

Host-side observation only (read-only, does not describe guest-internal
state): a `qemu-system-x86_64` process (PID 26456) is running on this
host, and the guest disk image is present and recently written:

```
qcow2 sizeGB=378.82 lastwrite=12/19/2026 20:29:05
---console tail---
Ubuntu 24.04.5 LTS vo-linux-ci ttyS0
vo-linux-ci login:
```

(from `Get-Item D:\linux-ci\vm\ocv-linux-ci.qcow2` and
`Get-Content D:\linux-ci\vm\console.log -Tail 5`.)
The host's own guest launcher `C:\Users\lucky\AI\diag-guest.ps1` confirms
the intended route is QEMU user networking
`hostfwd=tcp:127.0.0.1:2223-:22` — the exact loopback endpoint the
sandbox blocks.

### 2. Host node processes and RPC ports — no node running/reachable

Command: `Test-NetConnection 127.0.0.1 -Port <2223|8332|28832>` and a
process filter for `omnicore|bitcoin|mastercoin|VBox|vmwp|qemu`:

```
TcpTestSucceeded RemotePort
---------------- ----------
           False       2223
           False       8332
           False      28832

ProcessName           Id
-----------           --
qemu-system-x86_64 26456
vmwp               20580
```

No `omnicored`/`bitcoind`/`mastercoind` process runs on this host, no
`omnicored`/`omnicore-cli`/`mastercoind`/`bitcoind` binary is on PATH
(`Get-Command` returned nothing), and this workspace has no built
`src/omnicored`. Per the brief's hard rules (read-only queries against a
*running* node only), no node was started.

### 3. Host datadirs searched — signet only, no mainnet chain

- `C:\Users\lucky\AppData\Roaming\Bitcoin` contains only an (empty)
  `wallets` directory; no `bitcoin.conf`/`omnicore.conf`, no blocks.
- Bounded search (directory names `chainstate`/`blocks`, depth 3) over
  `C:\Users\lucky\AppData\Roaming`, `C:\Users\lucky\AI\mastercoin-win`,
  `C:\Users\lucky\AI\muse-code-jobs\work`, `D:\mastercoin-win`,
  `D:\AI`, and `D:\linux-ci` found exactly one chain, and it is signet:

```
D:\mastercoin-win\data\signet\blocks
D:\mastercoin-win\data\signet\chainstate
```

  `D:\mastercoin-win\data` contains only the `signet` directory
  (`Test-Path ...\data\blocks` and `...\data\chainstate` both `False`),
  and its last `debug.log` tip lines are signet at height 10123
  (2026-12-13), not mainnet >= 711500:

```
2026-12-13T09:55:10Z UpdateTip: new best=0000010ae49744168b16708bd567f7c0daf6af7513f31aa15d2b9e4034202d45 height=10123 version=0x20000000 log2_work=36.814659 tx=10316 date='2020-11-03T10:30:00Z' progress=0.002035 cache=1.4MiB(10322txo)
```

- The many `src\omnicore` directories under `muse-code-jobs\work` are
  source checkouts, not datadirs.

So no host-side source can answer a mainnet question at blocks
708460/711500. Antony's Mac / Mac Stage 0 replay node was not touched,
per the brief.

### 4. RPC queries — NOT RUN

`omni_getactivations`, `omni_gettransaction`, `getblockhash 711500`,
and the block-708460 lookup were **NOT RUN**: there is no reachable
synced mainnet node to run them against. No RPC output is quoted in
this note because none was produced. (These RPC names exist in this
tree: `src/omnicore/rpc.cpp`, `src/omnicore/rpctxobject.cpp`.)

## Exactly what unblocks this check

Any one of these, then the commands below:

1. **Guest access from an unsandboxed seat** (or a sandbox rule allowing
   loopback TCP 2223): re-run step 1 first — read
   `~/work-1115/status.txt` and only work read-only around job 1115 —
   then, if the guest by then holds mainnet chain data at height
   >= 711500, query its `omnicored`. At filing time the guest reportedly
   held signet data only with ~135 GB free, so guest access alone may
   still leave the check blocked on mainnet data; a from-genesis sync
   stays out of scope.
2. **Mainnet chain data reaching a reachable node** (guest or host):
   a datadir synced past 711500 that a running `omnicored` serves, or
3. **Access to any named synced mainnet `omnicored`** reachable from
   the checking seat (RPC endpoint + credentials supplied by its
   operator; none was named for this job).

Commands to run against that node, with verbatim output pasted into a
follow-up note (CLI binary name per the node's build):

```
omnicore-cli getblockcount
omnicore-cli omni_getactivations
omnicore-cli omni_gettransaction 8662a331ac3244d196efbcc5571cd9b508e0696296886b3e9b2caf56b2b27c12
omnicore-cli getblockhash 708460
omnicore-cli getblock <708460 hash> 1
omnicore-cli getblockhash 711500
omnicore-cli omni_getcurrentconsensushash   # current-tip only; no per-height variant in src/omnicore/rpc.cpp
```

Confirmation requires: the transaction above present and valid in
block 708460; `omni_getactivations` showing feature id 16 with a
completed activation at block 711500; node height >= 711500. Until
those outputs exist, the PR #479 activation record remains
**NOT VERIFIED** by a node.

## Scope compliance

- No GitHub writes: no comment on PR #479, no labels, no push by this
  job (host runner pushes this branch and opens the draft PR).
- No process was started, stopped, or reconfigured; the guest VM and
  job 1115 were not disturbed (the guest was not reachable at all).
- No credential was read. The Mac / Stage 0 replay node was not touched.
- This note makes no audit claim and no QA verdict; it records only the
  commands above and their verbatim outputs.
