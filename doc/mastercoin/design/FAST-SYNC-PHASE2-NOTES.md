# Fast sync Phase 2 — implementation notes (issue #425)

First implementation slice on top of the approved Phase 1 spec
(`FAST-SYNC-STATE-SNAPSHOT.md`, PR #426). Where this note and the spec
disagree, the spec wins. No validation rule changed and no checkpoint
was added; the consensus *hash definition* was extended as the
spec's §3 rule requires (see the hash section below — replay
checkpoint verification is preserved, and embedding an extended
checkpoint hash remains a maintainer decision).

## What shipped

- `src/omnicore/snapshot.{h,cpp}`: `ExportSnapshot()`,
  `VerifySnapshotFiles()`, `ImportSnapshot()`, manifest parsing, and
  anchor verification, reusing the existing `MP_persist` writers and
  the shared `RestoreInMemoryState(..., verifyHash=true)` loader.
- Snapshot layout (spec §4): a directory with `manifest.txt`, the
  seven `MP_persist` payloads for the cutover block (balances, offers,
  accepts, globals, crowdsales, mdexorders, pegstate — each with its
  embedded `!<hash>`), and `spinfo.dat`, a versioned export of the
  full `CMPSPInfo` entries (restored via the new
  `CMPSPInfo::RestoreSP()`). The manifest records format version,
  network, cutover height and block hash, `GetConsensusHash()`,
  `GetMetaDExHash()`, a per-property `GetBalancesHash()` set, the
  SHA-256 of every payload file, the build version, and the genesis
  block.
- Verification (spec §5): manifest, anchors, every file SHA-256, and
  every embedded file hash are checked before anything loads; after
  the load the consensus, MetaDEx, and per-property balances hashes
  must match the manifest. Any mismatch rejects the snapshot in full;
  the node falls back to a full reparse. Anchors are (a) an embedded
  checkpoint in `CMainConsensusParams::GetCheckpoints()` carrying an
  extended-definition consensus hash (see the hash section below),
  and (b) the replay-oracle hash supplied via
  `-omnisnapshotoraclehash` / the `omni_verifysnapshot` RPC. A
  snapshot with neither anchor is rejected. The claimed
  (cutover height, block hash) pair is never taken from the manifest
  on faith: it is resolved against the node's own active chain (the
  block at that height must hash to the claimed value), or, beyond
  the chain tip, against an embedded checkpoint at that height; a
  pair neither source confirms is rejected before anything loads, so
  a relabelled snapshot cannot set the restored watermark.
- Startup wiring in `mastercore_init()`: `-omnisnapshot=<dir>`
  imports before any state is served; `-omnisnapshotcutover=<n>`
  pins the expected height; `-omniforcefullreplay` forces a full
  replay from genesis and wins over the snapshot and local persisted
  state. A verified snapshot writes the same SP watermark the persist
  path writes, so no marker distinguishes the bootstrap path once the
  node is at the cutover state. The transaction-existence check is
  skipped for snapshot-imported state because the history databases
  it samples are excluded below.
- RPCs: `omni_exportsnapshot <dir>`, `omni_verifysnapshot <dir>
  [oracleconsensushash]`. Bootstrap itself happens at startup so
  verification completes before the node serves queries.

## Consensus hash extension (spec §3 design rule)

The pre-extension consensus hash sampled only part of several
restored records — most critically, Stage 6 committed a property as
`propertyid|issuer` while the snapshot restores the full
`CMPSPInfo::Entry`, so a snapshot with attacker-chosen property name,
divisibility, or total supply was hash-indistinguishable from a
replayed node. Per the spec's §3 rule ("the hash definition — not
the snapshot — is what Phase 2 must extend"), `GetConsensusHash()`
now commits to the complete persisted record of every state class:
full property entries via their canonical database serialization
(every field, including `prop_type`, `num_tokens`, history maps, and
peg fields), the full offer/accept/MetaDEx/crowdsale records the
`MP_persist` writers store, peg reserves and peg runtime state
whether or not `FEATURE_PEGGED` is active, and the globals record
(Exodus state and next property IDs). The exact stage definitions
live in `src/omnicore/consensushash.cpp`.

The pre-extension definition is retained as
`GetLegacyConsensusHash()` for exactly one purpose: verifying the
embedded mainnet checkpoints, whose hashes full replays produced
under the old definition (`VerifyCheckpoint()` accepts either
definition, so replay checkpointing is unchanged). Nothing may
anchor new trust to the legacy hash. Consequences to be aware of:
`omni_getcurrentconsensushash` and the snapshot manifest now carry
extended-definition values (replay-oracle hashes must be produced by
a build with the extension; pre-extension snapshots are refused by
hash mismatch), and every currently embedded checkpoint is
legacy-only — it binds the cutover block hash, and anchors snapshots
together with a replay-oracle hash, but cannot anchor one alone
until a maintainer embeds a replay-produced extended hash in
`ConsensusCheckpoint::extendedConsensusHash` (a §10 decision, like
adding a checkpoint).

## History database verdicts (spec §3)

| Database | Verdict | Post-cutover behaviour |
| --- | --- | --- |
| `MP_spinfo` | Include (`spinfo.dat`) | Full entries restored |
| Balances/offers/accepts/globals/crowdsales/MetaDEx/peg `MP_persist` files | Include | Restored via the shared loader |
| `MP_txlist`, `Omni_TXDB` | Exclude | Pre-cutover transaction lookups report not-found; the tx-existence startup check is replaced by snapshot verification |
| `MP_tradelist`, `MP_stolist` | Exclude | Pre-cutover trade/STO history RPCs return no entries |
| `OMNI_feecache`, `OMNI_feehistory` | Rebuildable (start empty) | Fee state accumulates from the cutover; the fee feature is parked at `NEVER_ACTIVATED_BLOCK` |
| `OMNI_nftdb` | Exclude (start empty) | Sound only while the NFT features stay inactive at the cutover |
| `OMNI_addressindex`, `OMNI_coinscache` | Rebuildable (start empty) | Index/cache repopulate from the cutover |

Known limitation: pre-cutover freeze and feature-activation state is
rebuilt from `MP_txlist` on restart today, so it is not carried by
this slice; a snapshot cutover must not be chosen where that state
affects later processing until those records are exported too.

## Cutover working value

Working value: **562708**, the most recent embedded checkpoint. The
spec (§7) offers four options and no measured parse-cost curve; the
curve the task prompt describes is not defined in the spec as
written, and a mainnet per-era curve can only be measured on the
replay-oracle machine (the 17 Dec 2026 full reparse), not in this
slice. The working value therefore follows spec option 1 / §5.2: at
an existing checkpoint the block is already anchored in every
binary. Since the hash extension above, that checkpoint is
legacy-only, so a snapshot at 562708 additionally needs a
replay-oracle extended hash until the maintainer embeds the
extended hash for that height. It is a
parameter (`-omnisnapshotcutover`), not a hard-coded choice, and it
is not Antony's final ruling. To move it: run a full reparse, time
each 10,000-block era between checkpoints (250000–562708), publish
the per-era costs and the consensus hash at the candidate height,
have an independent replay reproduce it, then set the parameter.

## Spec items not implementable as written in this slice

- §5.2 checkpoint anchoring at a non-checkpoint height needs a new
  embedded checkpoint, which §10 parks behind a separate maintainer
  decision; the working cutover is restricted to existing checkpoints.
- §4.1/§3 canonical exports for all ten databases: only `MP_spinfo`
  has a versioned export here; the other databases have the explicit
  exclude/rebuildable verdicts above instead of silent omission.
- §5.5 background replay verification: not built (optional in the
  spec); the format does not preclude it.
- A measured mainnet parse-cost curve: see the cutover section.

## Tests

- `src/omnicore/test/snapshot_tests.cpp`: export/import-verify-accept
  with the differential check (snapshot state hash equals replay state
  hash at the cutover, balances and full SP entries restored),
  tampered-payload rejection in full, wrong-oracle / unanchored /
  wrong-height rejection, the mainnet checkpoint anchor including
  the working cutover value, and rejection of the forged-property,
  forged-height, and forged-block-hash snapshots (genuine payloads
  with both self-consistency hash layers repaired or consistently
  relabelled) with full state discard.
- `test/functional/omni_snapshot.py`: export and verify over RPC,
  snapshot bootstrap after `-startclean` matching the replay hash,
  tampered snapshot falling back to full reparse, and
  `-omniforcefullreplay`.
