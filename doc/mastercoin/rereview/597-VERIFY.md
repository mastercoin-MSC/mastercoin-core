# Verify pack — PR #597 fastsync snapshot bootstrap CI failures and must-refuse tamper checks

- **Scope of this pack:** independent, docs-only verification of PR #597
  (`fix(fastsync): #500 snapshot bootstrap CI failures and must-refuse
  tamper checks`). No code was changed by this job, PR #597's branch was
  not modified, and nothing was posted on GitHub. This file does not
  declare QA PASS; Muse owns QA verdicts.
- **Job branch:** `muse/20261220-0028-verify-597-fastsync`, based on
  `origin/main` at `084df34991e1f84fb86fc325f4e3667ef629813e`.
- **Headline result:** on the pinned head below, the snapshot import path
  refuses tampered payload bytes, forged property records, and forged
  height/block-hash labels through checks anchored outside the snapshot,
  and discards restored state in full on any post-load mismatch. Of the
  two CI failures the PR cites, the `shielded-tests` inventory drift is
  **executed-verified fixed** in this job (35 Python tests pass, both
  `--check` modes in sync, pre-fix parent drifts with exit 1), while the
  `build-and-test` intermittency fix is verified by code inspection only:
  the C++ suite was **NOT BUILT / NOT TESTED** in this sandbox (no C++
  toolchain, no WSL), so the author's local 3/3-runs claim in the commit
  message is recorded here as unverified by this job. Two canonical
  attacks have no named test (truncated snapshot, wrong network); both
  are refused by inspected code but lack an executed witness — see
  section 4. One design decision needs an explicit maintainer ruling
  before this PR can land: PR #597 redefines `GetConsensusHash()` itself
  (section 2.3), where PR #615 deliberately does not.

## 1. Re-pinned head and boundary vs PR #615 / PR #500

All refs below are the local `origin/*` refs fetched by the host runner
before this run; the sandbox cannot reach github.com, so no fresher ref
was available and none was fetched.

| Item | Value |
|---|---|
| PR #597 branch | `origin/muse/20261219-1930-500-fastsync-ci-fix` |
| PR #597 head (exact) | `65ee2031533948176e191080e86fa8e45ebb5495` |
| Head subject | `fix(fastsync): stabilize snapshot tests and regen inventory docs` (2026-12-19T19:36:30-05:00, DCO sign-off present) |
| Commits over `origin/main` | 5: `eaa595a74e` (#500/#425 snapshot bootstrap), `e8bd276542` (F-0/F-1/F-2 fix), `f443b7e53a` (forged-snapshot regression tests), `91bfcc30ad` (merge of the #500 line onto main), `65ee203153` (the #597 CI-fix commit) |
| Diff vs `origin/main` | 23 files, +1643/-63 (snapshot feature plus both fixes) |
| Diff of head commit alone | 3 files, +64/-47 (`snapshot_tests.cpp` fixture, `FEATURE-GATES.md`, `OPERATOR-CONFIG.md`) |
| PR #615 branch / head | `origin/muse/20261219-2057-500-snapshot-fix` at `ac10c47edc52bf7324ddf33312f021ed7fa1124a`, verified separately in `615-VERIFY.md` (PR #657); not duplicated here |
| PR #500 original | `eaa595a74e` on this branch (`db00b400e0` on the #615 branch — same subject, rebased copies) |

Boundary, stated plainly so this pack does not duplicate the #615 pack:
PR #597 and PR #615 are **alternative fixes for the same PR #500 QA
failure** (#518 findings F-0/F-1/F-2), not stacked changes. They touch 19
files in common, and `git merge-tree` between the two heads reports
conflicts in 9 of them (`snapshot.{cpp,h}`, `consensushash.{cpp,h}`,
`snapshot_tests.cpp`, `omni_snapshot.py`, `FAST-SYNC-PHASE2-NOTES.md`,
`init.cpp`, `rpc.cpp`), so at most one can land without a rework of the
other. The material differences a reviewer must choose between:

| Axis | PR #597 (this pack) | PR #615 |
|---|---|---|
| Anchored hash | `GetConsensusHash()` **redefined** to the extended definition; `GetLegacyConsensusHash()` retained for old checkpoints (`consensushash.cpp:474-482`) | Legacy `GetConsensusHash()` unchanged; new separate `GetSnapshotStateHash()` anchors snapshots only |
| Manifest | One hash field: `consensus_hash` (extended), `snapshot.h:38`; no `state_hash` field exists | Adds a separate `state_hash` field alongside legacy `consensus_hash` |
| `rules.{cpp,h}` | Touched: `ConsensusCheckpoint` gains `extendedConsensusHash` (`rules.h:85-98` region); `VerifyCheckpoint` accepts extended **or** legacy match (`rules.cpp:984-995`) | Untouched (empty diff) |
| Anchor rule | Extended checkpoint **or** oracle anchors (`anchored = true` twice, `snapshot.cpp:200` and `:208`); legacy-only checkpoint binds block hash but does not anchor | Only the oracle anchors (one `anchored = true`); checkpoints never anchor alone |
| CI scope | Fixture queue-drain + both inventory docs regenerated (head commit) | No CI/doc-regen scope |
| Unit cases | 7 in `omnicore_snapshot_tests` | 8 (adds a forged `state_hash` label case the #597 manifest cannot express) |

Everything below was read at `65ee203153` in a throwaway worktree
(created, inspected, mutated, restored, and removed; the job branch tree
was never checked out to the PR head). Line numbers are at that head.

Terminology: this snapshot format has no Merkle "root" field. In the
task's root/height/hash terms, the **root** is the manifest
`consensus_hash` under the extended definition, the **height** is
`cutover_height`, and the **hash** is `block_hash`. The manifest struct
is `src/omnicore/snapshot.h:32-45`.

## 2. The two CI failures the PR cites, and whether each is fixed

The head commit message names exactly two red checks on PR #500. Each is
checked separately below, because the evidence available for them in this
sandbox differs.

### 2.1 `shielded-tests`: inventory-doc drift — EXECUTED, fixed

The `shielded-tests` job (`.github/workflows/shielded-ci.yml:22-45`) runs
the Python tools suite, which includes live-repo doc-sync tests for both
inventory documents. PR #500 added four `-omnisnapshot*` flags
(`src/init.cpp:609-612`) and shifted `rules.h` line numbers, drifting
both generated docs. In the throwaway worktree at the pinned head, this
job executed:

```text
$ python -m unittest contrib.mastercoin.tools.tests.test_feature_gate_inventory \
    contrib.mastercoin.tools.tests.test_operator_config_inventory
Ran 35 tests in 6.412s
OK
$ python contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md
check: doc/mastercoin/FEATURE-GATES.md is in sync (33 gates)   [exit 0]
$ python contrib/mastercoin/tools/operator_config_inventory.py --check doc/mastercoin/OPERATOR-CONFIG.md
check: doc/mastercoin/OPERATOR-CONFIG.md is in sync (17 C++ flags, 72 Rust fields)   [exit 0]
```

To confirm the fix was needed (not merely that the tree happens to be in
sync), the pre-fix parent `91bfcc30ad` copy of `FEATURE-GATES.md` was
checked against the pinned sources and **drifted with exit 1**
(`check: DRIFT …`), and the head-commit diff shows the regeneration is
mechanical: counts move 13→17 C++ flags with the four new
`-omnisnapshot*` rows, and `rules.h` source lines shift by the +9 lines
of the new checkpoint field. Gate values do not move: the
`origin/main...65ee203153` diff for `rules.{cpp,h}` contains no
`*_BLOCK` or `NEVER_ACTIVATED_BLOCK` value change — only the new
`extendedConsensusHash` field and the `VerifyCheckpoint` match logic.
This failure is fixed at the pinned head, by executed evidence.

### 2.2 `build-and-test`: intermittent snapshot-test failures — inspected, NOT RUN here

The cited failures are `snapshot_import_rejects_tampered_payload_in_full`
and `snapshot_import_rejects_forged_property_record` failing
intermittently. The stated mechanism checks out against the code: Omni
`BlockConnected` handling is asynchronous on the validation-interface
queue, and a block still in flight changes two values the extended hash
commits to — Dev MSC credited to the Exodus address (Stage 1 balances,
`consensushash.cpp:301-312`) and `exodus_prev` (Stage 8 globals,
`consensushash.cpp:457-464`, fed by the `extern` at `:30`). Hashes taken
in `PopulateState()` (`snapshot_tests.cpp:89`), at export
(`snapshot.cpp:357`), and after import (`snapshot.cpp:450`) can therefore
legitimately differ, failing tamper cases for a timing reason. The fix
drains the queue in the fixture before clearing state
(`SyncWithValidationInterfaceQueue()` at `snapshot_tests.cpp:53`, with
the reasoning at `:42-52`; a static probe in this job confirmed the drain
precedes `mp_tally_map.clear()`), which is the same pattern `AGENTS.md`
prescribes for regtest harnesses. The F-0 compile fix travels in commit
`e8bd276542`: `fs::create_directories`/`fs::copy_file` spellings replaced
with `std::filesystem::` forms and `fs::u8path(name)` path construction
(`snapshot.cpp:305`, `:314`, `:282-286`, `:369`, `:415` at head).

**NOT BUILT / NOT TESTED in this sandbox.** This Windows sandbox has no
`g++`, `clang++`, `cl`, `make`, or `cmake` on PATH and cannot start WSL,
so `test_omnicore` could not run here and no pass count from this job
exists for the C++ suite. The head commit message claims a local
macOS/clang build, 3/3 suite runs, and an author-run mutation check; a
pass claim copied from a commit is recorded intent, not a result this job
observed, so all three are marked **unverified by this job** and left to
Linux CI (`linux-ci.yml:85-91` builds and runs `make check`) with the
exact commands in section 6.

### 2.3 Reviewer decision point: `GetConsensusHash()` is redefined

Unlike PR #615, PR #597 makes the extended definition **the** consensus
hash: `GetConsensusHash()` returns `ComputeConsensusHash(true)`
(`consensushash.cpp:474-476`). Every existing caller therefore changes
value, not just snapshot code — `omni_getcurrentconsensushash` and the
snapshot RPCs (`rpc.cpp:3169`, `:3292`), the per-block hash logging path
(`validationinterface.cpp:370`, `omnicore.cpp:1903`), and checkpoint
verification. Replay compatibility with pre-extension embedded
checkpoints is preserved by an OR-fallback in `VerifyCheckpoint`: a
checkpoint passes if the extended hash, its explicitly carried extended
hash, **or** `GetLegacyConsensusHash()` matches (`rules.cpp:984-995`).
That fallback is weaker than the snapshot anchor rule by design — during
ordinary replay, state matching only the legacy definition still verifies
against an old checkpoint, while a snapshot anchored only by that same
checkpoint is refused (`snapshot.cpp:192-205`). No transaction parsing,
validation, or state-transition code changes, and no activation parameter
moves; but reported consensus-hash values change for every operator, and
future checkpoints recorded from this build will be extended-definition
values. Whether that is acceptable on `main` under the
consensus-compatibility rule, versus #615's separate snapshot-only hash,
is a maintainer decision this pack cannot make; it is the single largest
difference between the two candidate fixes.

## 3. Must-refuse tamper checks (file:line evidence)

All checks below run before or during `ImportSnapshot()`
(`src/omnicore/snapshot.cpp:398-472`). A static probe in this job
confirmed the load-bearing orderings: `VerifySnapshotFiles` precedes
`RestoreInMemoryState`, chain binding precedes per-file hashing, and the
post-load order is consensus → MetaDEx → balances → watermark.

### 3.1 Verify-first ordering (nothing loads before verification)

- `ImportSnapshot()` calls `VerifySnapshotFiles()` first and returns on
  failure before any restore: verify at `snapshot.cpp:405-407`, restores
  at `:413-420` and `:421-448`.
- The startup caller passes only operator-supplied trust inputs
  (`-omnisnapshotoraclehash`, `-omnisnapshotcutover` at
  `omnicore.cpp:1630-1632`), seeds the validation interface's chain tip
  from the node's own chainstate before import (`:1643-1650`, with the
  comment at `:1633-1642` stating that without trusted chain data the
  manifest height/block hash would be taken on faith), calls
  `ImportSnapshot` at `:1653`, and on rejection falls back to full
  reparse (`:1657-1661`). `-omniforcefullreplay` bypasses the snapshot
  entirely (`:1622-1628`).

### 3.2 Anchors: the root must match an external trust value

- `VerifySnapshotAnchors()` (`snapshot.cpp:164-219`) rejects on format
  version (`:170-173`), network mismatch against
  `Params().NetworkIDString()` wired at `:262-263` (check at `:174-177`),
  and configured-height mismatch (`:178-182`).
- A checkpoint at the cutover height always binds `block_hash`
  (`:188-191`). It anchors the state only if it carries a non-null
  `extendedConsensusHash`, which must then equal `consensus_hash`
  (`:199-205`). Every currently embedded checkpoint is legacy-only
  (asserted in the unit test, see section 4), so today no checkpoint can
  anchor a snapshot alone — the exact reversal of PR #500.
- The replay-oracle comparison anchors independently:
  `manifest.consensus_hash != oracleConsensusHash` rejects (`:207-212`),
  and with neither an extended checkpoint nor an oracle the import is
  refused outright (`:214-217`). Probe count: exactly two
  `anchored = true;` assignments (`:200` and `:208`).
- The anchored value is the extended hash (`consensushash.cpp:284-482`):
  full `CMPSPInfo::Entry` canonical serialisation in Stage 6
  (`:405-406`, generator at `:131-210` region), extended offer/accept/
  MetaDEx/crowdsale records (`:321-322`, `:340-341`, `:361-362`,
  `:382-383`), peg state regardless of `FEATURE_PEGGED` (`:415-449`),
  and globals including next property IDs (Stage 8, `:457-464`). Export
  writes it as `consensus_hash` (`snapshot.cpp:357`, manifest at `:385`).

### 3.3 Height + hash: resolved against the node's own chain

- `VerifySnapshotChainBinding()` (`snapshot.cpp:231-256`): if the active
  chain reaches `cutover_height`, the block at that height must hash to
  `block_hash` (`:235-242`); beyond the tip (or with no validation
  interface), an embedded checkpoint at exactly that height must carry
  the same block hash (`:245-252`); otherwise the pair is refused as
  unverifiable (`:253-255`). Payload filenames derive from `block_hash`
  (`:271-273`), so a forged hash also breaks the manifest file list —
  defence in depth behind the chain check.

### 3.4 File integrity and post-load re-verification

- Every required payload (7 MP_persist files + `spinfo.dat`) must be
  listed in the manifest, match its SHA-256, and match its embedded
  `!<hash>` line (`snapshot.cpp:275-290`; hashers at `:65-80` and
  `:85-106`, the latter refusing a file with no embedded hash at `:102`).
- Manifest completeness is enforced at parse: missing file, malformed
  line/value, negative height, or null `block_hash`/`consensus_hash`
  all reject (`:121-124`, `:133-136`, `:152-155`, `:157-160`).
- After restore, live state must re-hash to the manifest on three axes:
  consensus hash (`:450-454`), MetaDEx hash (`:455-459`), and every
  per-property balances hash (`:460-466`). Every failure path after a
  partial restore calls `ClearRestoredState()` (`:108-117`; 6 call sites
  including restore failures at `:417`, `:445`), and the watermark is
  written only after all checks pass (`:469-470`).

## 4. Canonical attacks: executed-or-located test for each

The PR head carries 7 cases in `src/omnicore/test/snapshot_tests.cpp`
(suite `omnicore_snapshot_tests`, registered at
`src/Makefile.omnitest.include:50`; `snapshot.{h,cpp}` at
`src/Makefile.omnicore.include:48` and `:111`). Attacker helpers at
`snapshot_tests.cpp:92-158` repair both self-consistency layers
(manifest SHA-256 and embedded `!<hash>`), so the forged cases can only
be refused by a check anchored outside the snapshot — the correct shape
for these tests. **None of the C++ cases was executed in this sandbox**
(section 6); "located" below means the named test exists at the pinned
head and, by inspection, exercises the refusing check.

| Canonical attack | Test at `65ee203153` | Refusing check |
|---|---|---|
| Tampered snapshot bytes (unrepaired append to balances payload) | `snapshot_import_rejects_tampered_payload_in_full` (`:208-229`); asserts live state untouched (`:227-228`) | File SHA-256 / embedded hash (`snapshot.cpp:282-289`), before any load |
| Tampered snapshot bytes (forged `name`/`num_tokens` in `spinfo.dat`, both file-hash layers repaired, genuine oracle) | `snapshot_import_rejects_forged_property_record` (`:293-347`); asserts file verification **passes** (`:329`), import refuses, balances/property/watermark all gone (`:340-346`) | Post-load extended consensus hash (`snapshot.cpp:450-454`) via Stage 6 full-record commit |
| Tampered height metadata (genuine snapshot relabelled `tip-5`, no configured height) | `snapshot_import_rejects_forged_height_label` (`:349-378`, first half) | Chain binding only (`snapshot.cpp:235-242`) |
| Height beyond the node's chain, no checkpoint there | Same case, second half (`:371-377`) — a witness PR #615 lacks | Unverifiable-pair refusal (`snapshot.cpp:253-255`) |
| Tampered block-hash metadata (relabelled to height-90 block, payloads renamed, manifest keys rewritten) | `snapshot_import_rejects_forged_blockhash_label` (`:380-421`) | Chain binding (`snapshot.cpp:235-242`), backed by filename binding (`:271-279`) |
| Tampered root label / wrong or absent trust anchor (wrong oracle, no oracle, wrong configured height) | `snapshot_import_rejects_wrong_oracle_and_unanchored` (`:231-247`) | Oracle + no-anchor refusal (`snapshot.cpp:207-217`); configured-height check (`:178-182`) |
| Legacy-only checkpoint offered as sole anchor; wrong extended hash / wrong block hash at checkpoint height | `snapshot_checkpoint_anchor_uses_embedded_checkpoints` (`:249-291`); legacy-only asserted then refused (`:273-275`), extended binds both hashes (`:285-290`) | `VerifySnapshotAnchors` called directly (`snapshot.cpp:188-205`) |
| Genuine accept + replay differential (control) | `snapshot_export_import_verify_accept_and_differential` (`:164-206`) | Restored hash = replay hash (`:196-205`), incl. restored `name`/`num_tokens` |

Functional coverage is narrower: `test/functional/omni_snapshot.py`
(export/verify/accept equality, tampered-payload reject with
full-reparse fallback still reaching replay state, and
`-omniforcefullreplay` — `run_test` at `:24-73`; registered in
`test/functional/test_runner.py`). It exercises none of the forged
label cases; those live only in the unit suite.

### Gaps (stated plainly)

1. **Truncated snapshot — NO named test.** No case deletes or truncates
   a payload file, `spinfo.dat`, or the manifest. (The only `trunc`
   token in the test file is `std::ios::trunc` in the attacker
   `WriteLines` helper at `:107`.) By inspection every truncation shape
   is still refused: a missing/short payload fails SHA-256
   (`snapshot.cpp:282-285`; `Sha256File` returns false on an absent file
   at `:67-68`), a payload cut before its `!<hash>` line fails the
   embedded check (`:102`), a truncated manifest loses required fields
   (`:157-160`) or file entries (`:277-280`), and a mid-record
   `spinfo.dat` cut with both hashes repaired fails restore or the
   post-load hash (`:425-447`, `:450-454`). The refusal is entailed, not
   witnessed; a follow-up should add one case per truncation point.
2. **Snapshot from the wrong network — NO named test.** The check exists
   and is wired (`snapshot.cpp:174-177`, expected value
   `Params().NetworkIDString()` at `:262-263`; export stamps the node's
   own network at `:354`), but no test feeds a mismatched `network`
   value: the checkpoint case always passes the matching `"main"`
   (`snapshot_tests.cpp:262`), and no import case edits the manifest
   `network=` line. A one-line `EditManifestValue(dir, "network", …)`
   case would close this; until then the wrong-network refusal rests on
   inspection alone.
3. **No simultaneously-moved pair test.** Each forged-label case moves
   one component while the others stay genuine. No test moves
   `(cutover_height, block_hash)` together to another block's genuine
   pair while keeping the cutover payload; that replay passes chain
   binding and should fall to the oracle/post-load hash (sections
   3.2/3.4). Entailed, not witnessed.
4. **No boundary-value manifest test.** Negative/null values reject at
   parse (`snapshot.cpp:157-160`) and `std::stoi` overflow falls into
   the generic reject (`:152-155`), but no case feeds `0`, `-1`, or an
   overflowing height string through `ReadSnapshotManifest`.
5. **Extended-checkpoint-only anchoring is untestable with real data
   today.** No embedded checkpoint carries an `extendedConsensusHash`
   yet (unit test asserts null at `snapshot_tests.cpp:273` and
   synthesises one in-memory at `:281-285`), so the checkpoint-anchor
   path has only a synthetic witness; until a maintainer embeds a real
   extended checkpoint, every production import needs the operator
   oracle flag.

None of gaps 1–4 re-opens the PR #500/#518 failure on the inspected
code: each original forgery is refused by at least one check with a
named test. The gaps are missing witnesses for entailed refusals and
should be closed by follow-up tests on whichever fix lands.

## 5. Mutation check (applied, NOT RUN, restored)

In the throwaway worktree at `65ee203153`, the chain-binding call was
deleted (1 file, +1/-3):

```diff
@@ snapshot.cpp VerifySnapshotFiles (line 263)
-    if (!VerifySnapshotChainBinding(manifest, error)) {
-        return false;
-    }
+    // MUTATION (verify pack only, restored): chain binding deleted
```

The mutated tree could not be built here (section 6), so the test
failure is **inferred from code, not observed**: with that call deleted,
`snapshot_import_rejects_forged_height_label` (both halves) must fail,
because with `expectedHeight=-1` nothing else compares the relabelled
height — anchors pass (genuine oracle, no regtest checkpoint at
`tip-5` or `tip+5`) and file hashes pass (filenames still derive from
the genuine `block_hash`). The same deletion does not by itself free
the forged-block-hash case, whose renamed payloads then miss the
manifest file list (`snapshot.cpp:277-280`); the height case is the
pure mutation witness for chain binding. Symmetrically, reverting
Stage 6 to the legacy generator (`consensushash.cpp:405-406`) must fail
`snapshot_import_rejects_forged_property_record`, whose tamper is
constructed to pass both file layers (asserted at
`snapshot_tests.cpp:329`) and differs only in fields the legacy hash
never sampled. The head commit message claims the author ran exactly
this combined mutation locally and saw the three must-refuse tests
fail; per section 2.2 that claim is unverified by this job.

The mutation was restored with `git checkout --` in the worktree,
`git status` was clean at `65ee203153` (only this job's probe script,
since deleted), and the worktree was removed. No mutated code is in
this job's commit.

## 6. Test execution status

Executed in this job, in the throwaway worktree at the pinned head:

- Python inventory suites (the `shielded-tests` tools subset):
  `test_feature_gate_inventory` + `test_operator_config_inventory` —
  **35 tests, OK** (section 2.1), plus both `--check` modes in sync at
  exit 0 and the pre-fix parent drifting at exit 1.
- A Python static probe over the pinned sources confirming: 7 named
  cases; verify-before-restore ordering; chain binding before per-file
  hashing; exactly two `anchored = true;` sites; post-load order
  consensus → MetaDEx → balances → watermark; fixture drain before
  state clear; no `state_hash` field in `snapshot.h`; no wrong-network
  test; `GetConsensusHash()` = extended definition with
  `GetLegacyConsensusHash()` present. These are source facts, not
  behavioural test results.
- `git merge-tree` between the #597 and #615 heads (9 conflicting
  files, section 1) and the mutation apply/restore (section 5).

**NOT BUILT / NOT TESTED:** the C++ unit suite
(`omnicore_snapshot_tests`) and `test/functional/omni_snapshot.py`. This
sandbox has no C++ compiler, `make`, or `cmake`, and cannot start WSL.
No C++ test count from this job should be quoted as a pass, and the
author's macOS build / 3-of-3 runs / mutation claims in the head commit
message remain unverified here.

For the tester of record (Linux CI on the draft PR), the targeted
commands on the pinned head are:

```sh
git checkout 65ee2031533948176e191080e86fa8e45ebb5495
./autogen.sh && ./configure
make -C src -j"$(nproc)" test/test_omnicore
# Run 3x: the failure this PR fixes was intermittent (section 2.2)
for i in 1 2 3; do src/test/test_omnicore --run_test=omnicore_snapshot_tests --report_level=short || break; done
test/functional/test_runner.py omni_snapshot
python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py' -v
# Mutation re-run: delete the VerifySnapshotChainBinding call in
# src/omnicore/snapshot.cpp (section 5), rebuild, re-run the suite;
# snapshot_import_rejects_forged_height_label must fail.
# Then revert Stage 6 to the legacy generator in consensushash.cpp;
# snapshot_import_rejects_forged_property_record must fail.
# Restore both files and re-run to green.
```

## 7. Twelve-item security checklist (as applied to #597)

1. **Absolute CLTV, not per-coin CSV** — N/A: no HTLC/lock code in the
   diff; the cutover is a block height, not a coin lock.
2. **P2PKH/P2SH destinations (mainnet witness rule)** — N/A: no
   transaction construction; import restores address-keyed tally state
   through the existing MP_persist loaders unchanged.
3. **Reorgs/rollbacks roll back with the journal** — import sets the
   parse watermark only after full verification
   (`snapshot.cpp:469-470`); rejection falls back to full reparse
   (`omnicore.cpp:1657-1661`), and post-load failures discard restored
   state whole (`snapshot.cpp:450-466`), so no snapshot credit survives
   outside the normal reparse/reorg path. No new journal bypass found.
4. **Replay (deposits/bundles/leaves cannot be reused)** — the snapshot
   analogue is cross-height reuse of a genuine snapshot. Height and
   block hash are bound to the active chain (`snapshot.cpp:231-256`)
   and the state to the oracle/extended checkpoint (`:199-212`); the
   unexecuted witness is the simultaneously-moved pair (gap 3).
5. **Nullifiers bound to the note** — N/A: no shielded-pool code in the
   diff; the `shielded-tests` involvement is only the shared Python
   tools suite (section 2.1).
6. **Anchors checked against real roots** — the core of the fix: the
   root (`consensus_hash`, extended definition) must equal an
   operator-supplied oracle hash or an embedded extended checkpoint
   before load (`snapshot.cpp:199-212`) and is re-derived from restored
   state after load (`:450-454`). Legacy-only checkpoints no longer
   anchor snapshots (`:192-205`), though they still verify ordinary
   replay via the OR-fallback (section 2.3).
7. **Network bound and compared** — manifest `network` must equal
   `Params().NetworkIDString()` (`snapshot.cpp:174-177`, wired at
   `:262-263`); export stamps the node's own network (`:354`).
   **Gap:** no named wrong-network test (gap 2).
8. **Untrusted counts capped before allocating** — import restores via
   the existing `MP_persist` loaders; the PR adds no new
   attacker-sized allocation. Manifest parsing is line-based with
   per-value exception handling (`snapshot.cpp:127-156`); `spinfo.dat`
   restore parses per line with failure → discard (`:425-447`). No new
   cap was added and none of the new code allocates from a manifest
   count — but note a forged `balances_hash.<id>` key set only ever
   *adds* post-load comparisons (`:460-466`), never removes the
   consensus-hash comparison, so it cannot weaken verification.
9. **Crash consistency (reserve-before-broadcast analogue)** —
   verify-first, serve-after (`snapshot.cpp:405-407`); every failure
   after a partial restore discards state in full (`:413-466`), and
   the watermark is the last write (`:469`). A crash mid-import cannot
   leave a trusted watermark over unverified state.
10. **Bounds at 0, `i64::MAX`, `0xffff`** — partial: negative/null
    manifest values reject (`snapshot.cpp:157-160`), `std::stoi`
    overflow rejects generically (`:152-155`), height comparisons are
    exact (`:178-182`, `:235-242`); no boundary-value test exists
    (gap 4). Truncation shapes reject by inspection but are untested
    (gap 1).
11. **Exact script push encodings** — N/A: no script building in the
    diff.
12. **Mutation check (deleting a critical check must fail a test)** —
    chain-binding deletion applied and restored; failure inferred, NOT
    RUN (section 5). Pure witnesses: forged-height for chain binding,
    forged-property for Stage 6. The author's claimed observed
    mutation failure is unverified by this job; closing this item to
    "observed" needs the Linux re-run in section 6.

Additional invariants confirmed by inspection and diff: no activation
parameter changes (`*_BLOCK` / `NEVER_ACTIVATED_BLOCK` values absent
from the `rules.{cpp,h}` diff; `FEATURE-GATES.md` regeneration moves
only source line numbers), no Rust changes and no outside crates
(the 23-file diff is C++/Python/docs only), `FORCE_EXIT` and QSB
surfaces untouched, and no audit claim is made anywhere in this pack.

## 8. Bottom line for the reviewer

On the evidence above, PR #597 at `65ee203153` does what its title
claims in two verifiable halves: the `shielded-tests` drift is
executed-verified fixed (35 tests pass, both inventories in sync), and
the must-refuse tamper checks are present, correctly ordered, and
covered by located tests for tampered bytes, forged property records,
and forged height/block-hash labels, with discard-in-full on every
post-load mismatch. What this job could not do is run the C++ suite:
the `build-and-test` intermittency fix, the author's 3/3-runs and
mutation claims, and every C++ attack case above still need an
observed Linux run before anyone quotes a pass. Two canonical attacks
(truncated snapshot, wrong network) have no named test at this head
and should be added as follow-ups. Finally, #597 and
#615 cannot both land — they conflict in 9 files — and the choice
between them turns on section 2.3: #597 redefines
`GetConsensusHash()` for every caller with a legacy OR-fallback for
old checkpoints, while #615 confines the new commitment to snapshots.
That is a maintainer ruling, and no QA verdict is declared here.
