# Core 32.1 port differential — Mac run

Draft-PR harness for the Stage 4 consensus differential, run on the Mac
where the mainnet chain data already lives (Antony's ruling, 2026-12-20).
The full replay is a multi-day run; this directory carries the harness,
the exact run configuration, and the checkpointed progress record
(`PROGRESS.md`, refreshed by follow-on commits as the run proceeds).

## Frozen subjects

| Side | Head | Build on this Mac |
|---|---|---|
| Port | `f160441ede13da4829ba1e32953bdd7f50f83e65` on `port/core-v32.1` (freeze candidate, manifest PR #443) | CMake build in `~/AI/mastercoin-32.1-build/` → `build/bin/bitcoind` (Bitcoin Core v32.1.0 + Omni layer) |
| Baseline | `b3f96767b7e96a904d21bc1f8a1911abefd75deb` on `maintained` (v0.12.0.1 consensus, Core 24.1 base) | `~/AI/mastercoin-replay/repo/src/omnicored`, already built and running as the Stage 0 oracle |

Any change to the consensus surface (`src/omnicore/`, the transaction
parser, `rules.cpp` values) invalidates the run. This branch touches
none of it; it only adds this `contrib/port-differential/` directory.

Mac build note (not a source change): the first Mac CMake attempt on
2026-12-16 failed with `fatal error: 'boost/signals2/signal.hpp' file
not found` in `src/node/interface_ui.h` because the `bitcoin_common`
target does not inherit the Homebrew Boost include path. The successful
2026-12-20 rebuild passed `-DCMAKE_CXX_FLAGS=-I/opt/homebrew/include`
(and the C equivalent) at configure time; no file in the frozen tree
was edited. The Linux "green build" claim in the port head commit is
unaffected.

## Hard constraint honoured

The live Stage 0 replay node at `~/AI/mastercoin-replay/` (datadir
`~/AI/mastercoin-replay/datadir`) stays running and untouched. It was
never stopped and no second daemon was opened on its datadir. The port
run uses a separate datadir, `~/AI/mastercoin-differential/port-datadir`,
seeded once with APFS copy-on-write clones (`cp -c`) of the blk/rev
files only — `blocks/index` was deliberately not copied from the live
node, and the port node builds fresh chainstate + indexes via
`-reindex` (which also wipes Omni state in both builds, so the Omni
parse restarts at genesis). Clone snapshot: 2026-12-20, live tip at
clone time ≈ height 980952 (last complete block in the seed is whatever
`-reindex` finds; the progress record reports it as the seeded tip).

## Method — and its limit

Neither build has a per-height consensus-hash RPC: both expose only
`omni_getcurrentconsensushash` at the currently parsed tip. Exact
height-by-height comparison therefore uses the 29 consensus checkpoints
embedded in `src/omnicore/rules.cpp`
(`CMainConsensusParams::GetCheckpoints`: every 10,000 blocks from
250,000 to 520,000, plus 562,708 — see `checkpoints.tsv`). The table
was machine-verified identical between the two frozen trees on
2026-12-20. The baseline parsed genesis→tip in Stage 0 and
self-verified those checkpoints in-node; the port replay must do the
same. `VerifyCheckpoint` logs only on mismatch, so the harness scans
the port node's `omnicore.log` incrementally and treats the first
mismatch line as the first divergence (height recovered from the
expected hash). Beyond 562,708 there are no embedded checkpoints; that
range is covered by the polled tip hashes and by an attempted exact
capture at the Stage 0 oracle block (980,413, hash
`1ce1212edc3279449a7c70488b02e6eaa5abe146ba2bef9c93f6d2f0060b925e`, from
`~/AI/mastercoin-replay/oracle-consensushashes.txt`). Because the
consensus hash is a cumulative hash over the full balance/state set,
equality at 980,413 plus clean embedded checkpoints is strong evidence
for the whole range; a transient divergence that re-converged by
980,413 would not be detected by tip comparison alone. If the parse
crosses 980,413 between polls, the progress record says the exact
capture was missed rather than claiming it.

Oracle hygiene note: `STATUS.md` in the replay directory reports zero
"consensus hash mismatch" lines in `debug.log`, but `VerifyCheckpoint`
logs via `PrintToLog` to `omnicore.log`. A full grep of the baseline
`omnicore.log` on 2026-12-20 found exactly two such lines, both for
height 250,000 on 2026-12-11 (23:28Z and 23:38Z, received
`4acbf70236a0f46d7aa9b30d30fb3ecbd122c6db33386de84eea8a1c24768b3c`),
during that evening's aborted reparse attempts (see the
`-reindex-chainstate`/`txindex` error in `sync.log`). The surviving
Stage 0 parse emitted no mismatch at any later checkpoint, which a
state divergence at 250,000 would have caused; the oracle tip hash at
980,413 stands. This nuance belongs in the Stage 0 record.

## Run configuration

- Start height: 0 (genesis) for the port replay; baseline range
  genesis→980,598 completed 2026-12-17 (Stage 0), node still live at tip.
- Port node: `-datadir=~/AI/mastercoin-differential/port-datadir
  -dbcache=4096 -reindex` (reindex on first launch only), config
  `server=1, txindex=1, listen=0, dnsseed=0, connect=0, rpcport=38332,
  port=38333, rpcbind/rpcallowip 127.0.0.1`. Networking is off so the
  compared tip cannot move mid-run and the live oracle keeps the real
  p2p ports.
- Harness: `launch.sh` starts `differential.py` detached via `nohup`
  (macOS has no `setsid` service pattern here; this matches how the
  Stage 0 node itself was launched). It polls heights every 30 s, the
  tip consensus hash every 5 min (every poll near block 980,413),
  appends a row to `checkpoints-observed.tsv` at every 10,000-block
  boundary crossed, and rewrites `progress.json` + `PROGRESS.md` each
  poll. The node is relaunched (without `-reindex`) up to 5 times if it
  exits early; completion stops the node via RPC.
- Live artifacts of record: `~/AI/mastercoin-differential/`
  (`PROGRESS.md`, `progress.json`, `checkpoints-observed.tsv`,
  `harness.log`, `node.log`, `port-datadir/omnicore.log`).

## Files

- `differential.py` — launcher + monitor (stdlib only; `--dry-run`
  validates checkpoints/binaries/datadir without launching).
- `launch.sh` — detached start; refuses to double-launch.
- `checkpoints.tsv` — the embedded checkpoint table, extracted from the
  port tree and verified equal in the baseline tree.
- `PROGRESS.md` — snapshot of the live progress record at PR time;
  updated by follow-on commits as the run proceeds.

Verify current state any time with:
`cat ~/AI/mastercoin-differential/progress.json` and
`pgrep -fl differential.py` / the live node on RPC 38332.
