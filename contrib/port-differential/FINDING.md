# Finding 2026-12-20: freeze head's `bitcoind` contains no Omni layer

**Headline:** the differential cannot run on the exact frozen heads.
The port daemon built from `f160441ede13da4829ba1e32953bdd7f50f83e65`
behaves as plain Bitcoin Core 32.1: the Omni layer is compiled as a
static library but never initialised, so the linker strips it and no
Omni RPC, logging, or parsing exists at runtime. Per the job's frozen
subject rule, the run was stopped and reported rather than adapted;
wiring the init call would create a new head and invalidate the
comparison. Re-freezing after a wiring fix is Antony's / the port
owner's call.

## Evidence (all observed on the Mac, 2026-12-20)

1. Port node (separate datadir, `-reindex` from genesis) reindexed and
   connected blocks normally as a Bitcoin node (height 372,419 by
   17:25Z), but `omni_getinfo` returned `-32601 Method not found`,
   `help` listed no `omni_*` methods, no `MP_*`/`OMNI_*` directories or
   `omnicore.log` were created, and `debug.log` contains zero `omni`
   lines.
2. `grep -rn mastercore_init src/` in the port tree finds exactly two
   hits — the definition (`src/omnicore/omnicore.cpp:1495`) and its
   declaration (`src/omnicore/omnicore.h:179`) — and no caller.
   `src/init.cpp`, `src/node/*.cpp`, and `src/validation.cpp` contain
   no `mastercore` references at all; no port commit touched
   `src/init.cpp`. The baseline calls it from `src/init.cpp:1586`.
3. `src/CMakeLists.txt` adds `src/omnicore` and links
   `bitcoin_omnicore` if it exists (lines 184, 294), but with no
   referenced symbols the archive contributes nothing. `nm` and
   `strings` on the built `bitcoind` show no `mastercore_init`,
   `omni_getinfo`, or `Omni Core` symbols/text.
4. This also explains the Mac-only Boost failure fixed at configure
   time: nothing in the failing path was exercised by a running Omni
   daemon before. The green `test_bitcoin` result in the head commit
   (37 omnicore suites) exercised the library through the test harness,
   which does not cover daemon init wiring.

## Run disposition

- Launched detached 2026-12-20T16:44:01Z (harness pid 36113, node pid
  36117); progress verified advancing across checks at 16:44Z, 16:51Z,
  and 16:54Z (reindex 3% → 25%, headers → 577,372, blocks → 128,365,
  then 370,983 at 17:25Z). Heights compared: **0** — no Omni parse ever
  started, so no checkpoint passed and no divergence could occur.
- Stopped cleanly 2026-12-20T17:27Z (harness first, then RPC `stop`;
  "Shutdown done" in `node.log`). The live Stage 0 oracle was verified
  still running afterwards (block 980,955); it was never touched.
- The seeded datadir and its fresh (Bitcoin-only) chainstate remain at
  `~/AI/mastercoin-differential/port-datadir`. For a re-run after a
  re-freeze: build the new head, delete
  `~/AI/mastercoin-differential/.reindex-launched` so the harness
  passes `-reindex` again (Omni state wipe is tied to that flag), and
  relaunch `harness/launch.sh`. Bitcoin-only observations for sizing:
  block-file scan plus activation reached height ~372k in ~41 minutes
  (~9k blocks/min through the 2015 era, DB cache 4 GB); the Omni-parsed
  rate — the number that sets the multi-day estimate — remains
  unmeasured for the port build. The only parsed anchor is Stage 0
  itself: genesis → 980,598 with network IBD in ~6.5 days.
- Harness hardened after the fact: absent/erroring `omni_getinfo` no
  longer masquerades as "parsed block 0" (`omni_rpc_ok` in
  `progress.json`; status becomes `omni-rpc-absent` after 10
  consecutive failures).

## Suggested next step (not taken here)

Wire `mastercore_init`/`mastercore_shutdown` and the block-connection
notifications into the Core 32 init/validation paths (the Stage 2
commit message describes this as done; the tree shows it is not),
rebuild, prove `omni_getinfo` answers on a regtest/signet smoke run,
then re-freeze and relaunch this differential unchanged.
