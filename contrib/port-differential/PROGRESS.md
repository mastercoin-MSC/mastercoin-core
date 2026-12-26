# Port differential (Mac) — live progress record

- Port head: `f160441ede13da4829ba1e32953bdd7f50f83e65` (`port/core-v32.1`, freeze candidate)
- Baseline: `b3f96767b7e96a904d21bc1f8a1911abefd75deb` (`maintained`, v0.12.0.1 consensus, Stage 0 oracle)
- Start height: 0 (genesis; fresh chainstate + fresh Omni parse via `-reindex`)
- Port datadir: `/Users/antonyvo/AI/mastercoin-differential/port-datadir` (APFS-cloned blk/rev files, network off, RPC 38332)
- Live oracle node: `~/AI/mastercoin-replay/datadir` — untouched, not opened by this run
- Started: 2026-12-20T16:44:01Z; last update: 2026-12-20T17:26:47Z; status: **running**
- Bitcoin height (reindexed chain): 375087 (headers 577372)
- Omni parsed / heights compared: **0**
- Embedded checkpoints passed (0/29): none yet
- Checkpoint mismatches seen: 0
- Oracle tip target: block 980413 hash `1ce1212edc3279449a7c70488b02e6eaa5abe146ba2bef9c93f6d2f0060b925e`; exact capture: pending

Method and limits: see README.md in this directory. This file is rewritten by the harness each poll; snapshots are committed to the PR branch as follow-on commits.
