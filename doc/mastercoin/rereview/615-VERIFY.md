# Verify pack — PR #615 snapshot root/height/hash verification fix

- **Scope of this pack:** independent, docs-only verification of PR #615
  (`fix(shielded): verify snapshot root/height/hash before import`,
  follow-up to PR #500). No code was changed by this job, PR #615's branch
  was not modified, and nothing was posted on GitHub. This file does not
  declare QA PASS; Muse owns QA verdicts.
- **Job branch:** `muse/20261219-2357-verify-615-snapshot`, based on
  `origin/main` at `084df34991e1f84fb86fc325f4e3667ef629813e`.
- **Headline result:** on the pinned head below, the code now refuses a
  snapshot unless (a) its `state_hash` matches a caller-supplied
  replay-oracle hash, (b) its `(cutover_height, block_hash)` pair resolves
  against the node's own active chain or an embedded checkpoint, and
  (c) the restored state re-hashes to the manifest after load. Targeted
  C++ tests were **NOT BUILT / NOT TESTED** in this sandbox (no C++
  toolchain, no WSL); the evidence here is file:line code inspection plus
  a restored mutation, and the exact Linux commands for the tester of
  record are given in section 5.

## 1. Re-pinned head and relationship to PR #597 / PR #500

All refs below are the local `origin/*` refs fetched by the host runner
before this run; the sandbox cannot reach github.com, so no fresher ref
was available and none was fetched.

| Item | Value |
|---|---|
| PR #615 branch | `origin/muse/20261219-2057-500-snapshot-fix` |
| PR #615 head (exact) | `ac10c47edc52bf7324ddf33312f021ed7fa1124a` |
| Head subject | `omnicore: anchor snapshot imports to full state hash and chain` (2026-12-19T21:03:35-05:00, DCO sign-off present) |
| Commits over `origin/main` | 2: `db00b400e0` (PR #500 / #425 snapshot bootstrap) then `ac10c47edc` (the #615 fix) |
| Diff vs `origin/main` | 19 files, +1534/-12 (snapshot feature plus fix) |
| Diff of fix commit alone | 13 files, +556/-52 |
| PR #597 branch / head | `origin/muse/20261219-1930-500-fastsync-ci-fix` at `65ee2031533948176e191080e86fa8e45ebb5495` (`fix(fastsync): stabilize snapshot tests and regen inventory docs`) |
| PR #500 original | `db00b400e0` `omnicore: verified state snapshot bootstrap (Fast sync Phase 2, #425)` |

Relationship, stated plainly so this pack does not duplicate PR #597:

- PR #500 introduced `src/omnicore/snapshot.{cpp,h}`. It anchored imports
  only to the legacy `GetConsensusHash()` (oracle compared against
  `manifest.consensus_hash`; an embedded checkpoint alone set
  `anchored = true`). The legacy hash commits to a smart property only as
  `propertyid|issuer`, so forged restored fields (name, `num_tokens`,
  globals, full offer/accept/crowdsale records) were invisible to it, and
  no check resolved the manifest height/block hash against the node's own
  chain. That is the PR #500 QA failure this PR fixes.
- PR #597 (`65ee203153`) is the sibling CI/tamper-stabilisation branch off
  the same #500 base. This pack does not re-verify its CI scope, its
  regenerated `FEATURE-GATES.md` / `OPERATOR-CONFIG.md`, or its
  `rules.{cpp,h}` edits. PR #615 does not touch `rules.{cpp,h}` at all
  (empty diff for those paths), so no activation parameter moves.
- PR #615 (`ac10c47edc`) is the verification-semantics fix on top of the
  #500 slice. Everything below is read at that exact head in a throwaway
  worktree (created, inspected, mutated, restored, and removed; the job
  branch tree was never checked out to the PR head).

Terminology: this snapshot format has no separate Merkle "root" field.
In the task's root/height/hash terms, the **root** is the manifest
`state_hash` produced by `GetSnapshotStateHash()`, the **height** is
`cutover_height`, and the **hash** is `block_hash` (with the legacy
`consensus_hash` as a second, weaker commitment). The manifest struct is
`src/omnicore/snapshot.h:36-54`.

## 2. File:line evidence that import verifies before accepting

All line numbers are at `ac10c47edc`.

### 2.1 Verify-first ordering (nothing loads before verification)

- `ImportSnapshot()` calls `VerifySnapshotFiles()` first and returns on
  failure before any `RestoreInMemoryState()` call:
  `src/omnicore/snapshot.cpp:397-406` (verify) vs `:411-419` (restore).
  A static probe in this job confirmed
  `VerifySnapshotFiles` precedes `RestoreInMemoryState` in the function.
- The startup caller passes only operator-supplied trust inputs, never
  manifest values: `-omnisnapshotoraclehash` and `-omnisnapshotcutover`
  at `src/omnicore/omnicore.cpp:1630-1632`, then
  `ImportSnapshot(...)` at `:1653`. On rejection it falls back to full
  reparse (`:1657-1661`); it does not keep partial state.
- The caller also seeds the validation interface's chain tip from the
  node's own chainstate before import (`omnicore.cpp:1643-1650`), with a
  comment stating the reason: without trusted chain data the import
  "would have to take the manifest's height and block hash on faith".

### 2.2 Root: `state_hash` must match the replay-oracle hash

- `VerifySnapshotAnchors()` (`snapshot.cpp:166-217`) rejects on format
  version (`:172-175`), network (`:176-179`), and configured height
  (`:180-184`).
- An embedded checkpoint at the cutover height binds `block_hash` and the
  legacy `consensus_hash` (`:186-204`) but deliberately does **not** set
  `anchored` — the exact reversal of PR #500, where the checkpoint alone
  anchored the import.
- Only the oracle comparison anchors: `manifest.state_hash !=
  oracleStateHash` rejects at `:205-211`, and with no oracle the import
  is refused outright at `:212-215`. A probe counted exactly one
  `anchored = true;` in the file, inside the oracle branch.
- The oracle value itself is `GetSnapshotStateHash()` =
  `ComputeConsensusHash(true)` (`src/omnicore/consensushash.cpp:477-480`),
  which keeps every legacy stage and additionally commits to full
  `CMPSPInfo::Entry` serialisation (stage 6, `:403-404`), extended
  offer/accept/MetaDEx/crowdsale fields (`:319-320`, `:338-339`,
  `:359-360`, `:380-381`), peg state (`:413-447`), and globals including
  next property IDs (stage 8, `:455-462`). Export writes it as
  `state_hash` (`snapshot.cpp:354-355`, `:384`) and
  `omni_exportsnapshot` returns it as `statehash`, described as "the
  replay-oracle hash that anchors an import"
  (`src/omnicore/rpc.cpp:3273`, `:3294`).
- Legacy parity is preserved: `GetConsensusHash()` stays
  `ComputeConsensusHash(false)` (`consensushash.cpp:472-475`), so
  embedded checkpoints and consensus-hash RPCs keep their v0.12 values.
  The snapshot hash is a new, separate commitment and does not change
  consensus hashing on `main`.

### 2.3 Height + hash: resolved against the node's own chain

- New in #615, `VerifySnapshotChainBinding()` (`snapshot.cpp:227-252`):
  if the active chain reaches `cutover_height`, the block at that height
  must hash to `block_hash` (`:230-238`); beyond the tip, an embedded
  checkpoint at exactly that height must carry the same block hash
  (`:241-248`); otherwise the snapshot is refused (`:249-251`). No value
  used for comparison is derived from the manifest.
- It runs inside `VerifySnapshotFiles()` after the anchors and before
  per-file hashing (`snapshot.cpp:254-264`, probe-confirmed ordering).
- `VerifySnapshotFiles()` then requires every payload to be listed in
  the manifest, match its SHA-256, and match its embedded `!<hash>`
  line (`:265-287`). Payload filenames are derived from
  `manifest.block_hash` (`:268`), which gives the block-hash label a
  second, independent binding (see the mutation note in section 4).

### 2.4 Post-load re-verification and discard-in-full

- After restore, the live state must re-hash to the manifest on four
  axes, in this order (probe-confirmed): legacy consensus hash
  (`snapshot.cpp:449-453`), snapshot state hash (`:459-463`), MetaDEx
  hash (`:464-468`), and every per-property balances hash (`:469-475`).
- Every post-load failure calls `ClearRestoredState()` (`:108-117`)
  before returning, so no partial snapshot state survives. The watermark
  is written only after all four checks pass (`:478-480`).
- Manifest completeness is enforced at parse time: a missing
  `cutover_height`, `block_hash`, `consensus_hash`, or the new
  `state_hash` rejects before any anchor logic (`:158-162`; `state_hash`
  parsing at `:145` is new in #615).

## 3. Canonical attack tests

The PR head carries 8 cases in `src/omnicore/test/snapshot_tests.cpp`
(suite `omnicore_snapshot_tests`, registered at
`src/Makefile.omnitest.include:50`), up from 4 on the PR #500 base
`db00b400e0`. Attacker helpers at `snapshot_tests.cpp:92-158` repair both
self-consistency layers (manifest SHA-256 and embedded `!<hash>`), so
the forged cases can only be refused by a check anchored outside the
snapshot — the correct shape for these tests.

| Canonical attack | Test at `ac10c47edc` | Refusing check |
|---|---|---|
| Genuine accept + replay differential | `snapshot_export_import_verify_accept_and_differential` (`:164`) | Restored hash = replay hash (`:201-206`) |
| Tampered payload (unrepaired) | `snapshot_import_rejects_tampered_payload_in_full` (`:214`) | File SHA-256 (`snapshot.cpp:278-281`) |
| Wrong oracle / legacy hash as oracle / no oracle / wrong configured height | `snapshot_import_rejects_wrong_oracle_and_unanchored` (`:238`) | Oracle + no-anchor refusal (`snapshot.cpp:205-215`) |
| Forged root content: `name`/`num_tokens` edited, both hash layers repaired, legacy hash unchanged | `snapshot_import_rejects_forged_spinfo_fields_outside_legacy_hash` (`:270`) | Post-load state hash (`snapshot.cpp:459-463`); state discarded (`snapshot_tests.cpp:312-318`) |
| Forged root label: `state_hash` relabelled | `snapshot_import_rejects_forged_state_hash_label` (`:326`) | Oracle comparison (`snapshot.cpp:207-210`) |
| Forged height: genuine height-100 snapshot relabelled 95, `expectedHeight=-1` | `snapshot_import_rejects_forged_cutover_height_label` (`:349`) | Chain binding only (`snapshot.cpp:231-237`) |
| Forged hash: `block_hash` relabelled to height-90 block, `expectedHeight=-1` | `snapshot_import_rejects_forged_block_hash_label` (`:374`) | Chain binding (`snapshot.cpp:231-237`), backed by filename binding (`:268`) |
| Checkpoint binds legacy tuple but cannot anchor alone; wrong `consensus_hash` at checkpoint height | `snapshot_checkpoint_anchor_uses_embedded_checkpoints` (`:396`) | `snapshot.cpp:196-215` via direct `VerifySnapshotAnchors` calls (`snapshot_tests.cpp:422-426`) |

Functional coverage exists but is narrower: `test/functional/omni_snapshot.py`
(export/verify/accept equality at `:42-55`, tampered-payload reject with
full-reparse fallback at `:59-66`, `-omniforcefullreplay` at `:69-73`).
It does not exercise the forged height/hash/root labels; those live only
in the unit suite above.

### Gaps (stated plainly)

1. **No simultaneously-moved triple test.** Each forged-label case moves
   one component while the other two stay genuine, so each already
   presents a mismatched triple. But no test moves
   `(height, block_hash, state_hash)` together to another block's
   genuine triple while keeping the cutover payload. That cross-height
   replay would pass chain binding (height and block hash agree with
   each other) and should be refused by the oracle comparison and the
   post-load re-hash; the refusal is entailed by the code in sections
   2.2/2.4 but is not directly executed by a named test.
2. **No named forged-`consensus_hash`-label import test.** The legacy
   hash label is pinned at checkpoint heights
   (`snapshot_tests.cpp:425-426`) and by the post-load comparison
   (`snapshot.cpp:449-453`), but no regtest import case relabels only
   `consensus_hash` in the manifest.
3. **Beyond-tip checkpoint path unexecuted.** The
   `cutover_height > chain tip` arm of `VerifySnapshotChainBinding`
   (`snapshot.cpp:241-248`) and the no-validation-interface fallback
   (`:229`) have no test; the checkpoint test calls
   `VerifySnapshotAnchors` directly, not the chain-binding function.
4. **No negative-height / boundary manifest test.** `cutover_height < 0`
   and null hashes reject at `snapshot.cpp:158-162`, but no case feeds
   `0`, `-1`, or an overflowing height string through
   `ReadSnapshotManifest`. Malformed values are caught generically at
   `:153-156`.

None of these gaps re-opens the PR #500 failure on the inspected code:
the original forged snapshot/height/hash moves are each refused by at
least one executed-in-source check with a named test. The gaps are
missing witnesses for entailed refusals, and they should be closed by
follow-up tests, not by weakening this pack's reading of the code.

## 4. Mutation check (applied, NOT RUN, restored)

In the throwaway worktree at `ac10c47edc`, the chain-binding call was
deleted:

```diff
@@ snapshot.cpp VerifySnapshotFiles
-    if (!VerifySnapshotChainBinding(manifest, error)) {
-        return false;
-    }
+    // MUTATION (verify pack only, restored): chain binding deleted
```

The mutated tree could not be built here (section 5), so the test
failure is **inferred from code, not observed**: with that call deleted,
`snapshot_import_rejects_forged_cutover_height_label` must fail,
because with `expectedHeight=-1` nothing else compares the relabelled
height — anchors pass (oracle genuine, no regtest checkpoint at 95) and
file hashes pass (filenames still derive from the genuine
`block_hash`). The same deletion does **not** by itself free the
forged-block-hash case, since payload filenames derive from the forged
`block_hash` and then miss the manifest file list
(`snapshot.cpp:268-276`); that case has defence in depth, which is a
strength, but it means the height case is the pure mutation witness for
chain binding. Symmetrically, deleting the post-load state-hash
comparison (`snapshot.cpp:459-463`) or the oracle comparison
(`:207-210`) must fail
`snapshot_import_rejects_forged_spinfo_fields_outside_legacy_hash`,
whose tamper is constructed to pass the file layer and the legacy hash
(`snapshot_tests.cpp:301-305`); the test comments at `:262-269` and
`:321-325` state the same expectation.

The mutation was restored with `git checkout --` in the worktree,
`git status` was clean at `ac10c47edc`, and the worktree was removed.
No mutated code is in this job's commit.

## 5. Test execution status

**NOT BUILT / NOT TESTED in this sandbox.** The PR head was checked out
in a throwaway worktree and inspected, but this Windows sandbox has no
`g++`, `make`, or `cmake` on PATH and cannot start WSL, so neither
`test_omnicore` nor the functional test could run here. No test count
from this job should be quoted as a pass.

What was executed here was limited to git inspection and a Python static
probe over the pinned sources, which confirmed: 8 named cases in
`snapshot_tests.cpp`; verify-before-restore ordering in
`ImportSnapshot`; post-load check order
consensus → state → MetaDEx → balances → watermark; chain binding
before per-file hashing; and exactly one `anchored = true;` (the oracle
branch). Those are source facts, not behavioural test results.

For the tester of record (Linux CI on the draft PR, per job rules), the
targeted commands on the pinned head are:

```sh
git checkout ac10c47edc52bf7324ddf33312f021ed7fa1124a
./autogen.sh && ./configure
make -C src -j"$(nproc)" test/test_omnicore
src/test/test_omnicore --run_test=omnicore_snapshot_tests --report_level=short
test/functional/test_runner.py omni_snapshot
# Mutation re-run: delete the VerifySnapshotChainBinding call in
# src/omnicore/snapshot.cpp (section 4), rebuild, re-run the suite
# above; snapshot_import_rejects_forged_cutover_height_label must fail.
# Then restore the file and re-run to green.
```

## 6. Twelve-item security checklist (as applied to #615)

1. **Absolute CLTV, not per-coin CSV** — N/A: no HTLC/lock code in the
   diff; the cutover is a block height, not a coin lock.
2. **P2PKH/P2SH destinations (mainnet witness rule)** — N/A: no
   transaction construction; import restores address-keyed tally state
   unchanged.
3. **Reorgs/rollbacks roll back with the journal** — import only sets
   the parse watermark after full verification
   (`snapshot.cpp:478-480`); a rejected import falls back to full
   reparse (`omnicore.cpp:1657-1661`), so no snapshot credit can survive
   outside the normal reparse/reorg path. No new journal bypass found.
4. **Replay (deposits/bundles/leaves cannot be reused)** — the snapshot
   analogue is cross-height reuse of a genuine snapshot. Height and
   block hash are bound to the active chain (`snapshot.cpp:227-252`)
   and the state to the oracle hash (`:205-211`); the one unexecuted
   witness is the simultaneously-moved triple (gap 1, section 3).
5. **Nullifiers bound to the note** — N/A: this PR touches the L1
   fast-sync snapshot, not the shielded pool, despite the PR title's
   `fix(shielded)` scope label. No shielded files are in the diff.
6. **Anchors checked against real roots** — the core of the fix: the
   state root is checked against the operator-supplied replay-oracle
   hash before load (`snapshot.cpp:207-210`) and re-derived from the
   restored state after load (`:459-463`). Embedded checkpoints no
   longer anchor alone (`:186-215`).
7. **Network bound and compared** — manifest `network` must equal
   `Params().NetworkIDString()` via `VerifySnapshotAnchors`
   (`snapshot.cpp:176-179`, wired at `:258-259`); export stamps the
   node's own network (`:351`).
8. **Untrusted counts capped before allocating** — import restores via
   the existing `MP_persist` loaders; this PR adds no new
   attacker-sized allocation. Manifest parsing is line-based with
   per-value exception handling (`:139-156`). No new cap was added, and
   none of the new code allocates from a manifest count.
9. **Crash consistency (reserve before broadcast analogue)** —
   verify-first, serve-after (`:402-406`); every failure after a partial
   restore discards the restored state in full (`:416-475`), and the
   watermark is the last write (`:478`). A crash mid-import therefore
   cannot leave a trusted watermark over unverified state.
10. **Bounds at 0, `i64::MAX`, `0xffff`** — partial: negative and null
    manifest values reject (`:158-162`), height equality is exact
    (`:180-184`, `:231-237`), but there is no boundary-value test
    (gap 4). `std::stoi` overflow on a huge height string throws into
    the generic reject at `:153-156` by inspection.
11. **Exact script push encodings** — N/A: no script building in the
    diff.
12. **Mutation check (deleting a critical check must fail a test)** —
    mutation applied and restored; failure inferred, NOT RUN (section
    4). The pure witnesses are the forged-height case for chain binding
    and the forged-spinfo case for the state-hash comparisons. Closing
    this item to "observed" needs the Linux re-run in section 5.

Additional invariants confirmed by inspection: no activation parameter
changes (empty `rules.{cpp,h}` diff; `NEVER_ACTIVATED_BLOCK` assignments
untouched), no outside crates or Rust changes, no consensus-hash
definition change (`consensushash.cpp:472-475`), and no audit claim is
made anywhere in this pack.

## 7. Bottom line for the reviewer

On code inspection at `ac10c47edc`, PR #615 closes the PR #500 failure
mode it claims to close: a forged snapshot root, height, or block hash
no longer reaches `RestoreInMemoryState` or the watermark, because the
root is pinned to an external oracle hash, the height/hash pair is
resolved against the node's own chain, and the restored state must
re-hash to the manifest or be discarded whole. Four test-witness gaps
remain (section 3), the targeted suites and the mutation failure still
need an observed Linux run (section 5), and no QA verdict is declared
here.
