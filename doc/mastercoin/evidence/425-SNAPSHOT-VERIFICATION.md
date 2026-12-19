# #425 snapshot verification — adversarial evidence pack (PR #500)

Subject: PR #500 `feat: fast-sync Phase 2 - verified state snapshot bootstrap (#425)`,
branch `muse/20261218-0830-fastsync-phase2`, head `eaa595a74e151eb2b16645e436c698803d83d54d`
(parent `2a709dd0b9eaebff599df62b87d6fa4ffde04e10`).
PR: https://github.com/mastercoin-MSC/mastercoin-core/pull/500

This pack is the adversarial half of the #425 verification: it tries to make the
snapshot verification in PR #500 accept something it must refuse. It does not modify
PR #500's branch. Job 20261219-1135 (Lenovo) runs the PR's own tests separately.

## Findings — acceptances that should have been refusals

Three attacks were **accepted**. All three must block merge of the snapshot path
as-is. Details and verbatim output are in the cases below.

- **F-0 (build): PR #500 head does not compile unmodified on macOS/clang.**
  `src/omnicore/snapshot.cpp`, `src/omnicore/omnicore.cpp:1635`,
  `src/omnicore/rpc.cpp:3274,3313` and `src/omnicore/test/snapshot_tests.cpp:131`
  use `fs::path` operations that `src/fs.h` explicitly deletes for `std::string`
  arguments (`operator/(path, T) = delete`, `path(std::string) = delete`).
  Eleven compiler errors result (case 0). Behavioural cases below were run with a
  disclosed, worktree-only path-spelling fix that changes no verification logic
  (appendix B).

- **F-1 (case 1d): tampering with smart-property fields the consensus hash does
  not cover is accepted, even with a fully valid anchor.** Editing a property's
  `name` (`SnapshotTest` -> `EvilTokenXYZ`) and `num_tokens` (`10000` ->
  `999999999`) inside `spinfo.dat`, then repairing the file's embedded `!<hash>`
  and its manifest SHA-256, passes `VerifySnapshotFiles()` and is **accepted** by
  `ImportSnapshot()` with the correct replay-oracle hash. The restored state
  carries the attacker's values while `GetConsensusHash()` still equals the
  anchored hash, so no later consensus-hash check can see the divergence.
  `num_tokens` is live state, not display text: transaction processing does
  supply accounting against it (`src/omnicore/tx.cpp:2962`). Root cause: the
  post-load check covers only `GetConsensusHash()`, `GetMetaDExHash()` and
  per-property `GetBalancesHash()` (`src/omnicore/snapshot.cpp:399-414`), and the
  consensus hash commits to a smart property only as `propertyid|issuer`
  (`src/omnicore/consensushash.cpp:120`). Every restored field outside those
  inputs is unverified; `name`/`num_tokens` are the tested instance.

- **F-2 (cases 2b, 2c): in replay-oracle mode the snapshot's claimed height and
  block are not bound to the state.** `manifest.txt` carries no integrity check
  of its own. The oracle anchor compares only `consensus_hash`
  (`src/omnicore/snapshot.cpp:164-207`), and nothing in the import path ever
  resolves `manifest.block_hash` or `manifest.cutover_height` against the actual
  chain. With the correct oracle hash and the startup-default
  `-omnisnapshotcutover` (unset, `expectedHeight=-1`), relabelling a genuine
  height-100 snapshot as height 95 is **accepted** (`importedHeight=95`,
  watermark block 95), and relabelling its block hash to the height-90 block is
  **accepted** (watermark set to the wrong block hash). At startup
  `mastercore_init()` then trusts `importedHeight` as the parse waterline
  (`src/omnicore/omnicore.cpp:1635-1638`, resumed at
  `src/omnicore/omnicore.cpp:1706`), checking only that the tip is not below it
  (`src/omnicore/omnicore.cpp:1690`). Scope limit, by code reading: a
  checkpoint-anchored import (e.g. mainnet working cutover 562708 with no oracle
  argument) refuses both relabels, because the checkpoint binds height, block
  hash and consensus hash jointly and a non-checkpoint height is unanchored.
  Operator pinning with `-omnisnapshotcutover` stops the height relabel but, by
  code reading, not the block-hash relabel (inferred, not executed).

Everything else attacked was refused correctly. Overall verdict: **FAIL** —
cases 1 and 2 each contain an acceptance that must be a refusal, and the PR head
does not build clean on this platform.

## Case summary

| Case | Attack / property | Required | Observed | Verdict |
|---|---|---|---|---|
| 0 | Build PR head unmodified (macOS/clang) | compiles | 11 errors, deleted `fs::path` ops | FAIL (F-0) |
| 1a | Append tamper to balances payload | refuse | refused, SHA-256 layer | PASS |
| 1b | Tamper + repair manifest SHA-256 | refuse | refused, embedded-hash layer | PASS |
| 1c | Balance edit + repair both hashes | refuse | refused post-load, state discarded | PASS |
| 1d | `spinfo.dat` name/num_tokens edit + repair both hashes | refuse | **accepted**, tampered values live | FAIL (F-1) |
| 1e | Manifest sabotage family (6 variants) | refuse all | refused all | PASS |
| 2a | Cross-height oracle hashes (90 vs 100) | refuse | refused all | PASS |
| 2b | Forged `cutover_height` label, oracle mode | refuse | **accepted** at forged height 95 | FAIL (F-2) |
| 2c | Forged `block_hash` label, oracle mode | refuse | **accepted**, wrong watermark hash | FAIL (F-2) |
| 3 | Equalize at boundary after import | indistinguishable | hashes/watermark/content equal* | PASS* |
| 4 | Full replay, snapshot flag off | untouched vs base | untouched by construction + tests | PASS |

* Case 3 passes the spec's own criterion (consensus-hash indistinguishability,
identical watermark, identical persisted records, no marker). One payload file's
byte order is not stable across restore; see case 3 for why that is a note, not
a failure.

## Scope, method, environment

- Host: MacBook Pro, Darwin 27.3.0 arm64; Apple clang 21.0.0. Targeted unit
  tests only; the full test suite was not run on this machine.
- Worktree at `eaa595a74e` (detached), separate from the main checkout. The
  Stage 0 replay node and its datadir at `~/AI/mastercoin-replay` were not
  touched, read from, or needed: every case is self-contained regtest state.
- Method: one adversarial Boost suite, `omnicore_snapshot_adversarial_tests`
  (appendix A), added in the worktree only, reusing the PR test's fixture
  pattern (property with balances 7000 + 250 reserve / 3000 at chain height
  100). Each case encodes "must refuse" as a test assertion, so a failing test
  case is a reproduced finding, not a harness problem. The PR's own suite
  `omnicore_snapshot_tests` was run first as a sanity oracle: 4/4 passed.
- Scaffolding disclosure: because of F-0, the worktree carries an 11-line
  path-spelling patch (appendix B) before anything runs: `dir / name` becomes
  `dir / fs::u8path(name)`, `fs::path(dir)` becomes `fs::u8path(dir)`, and two
  `fs::copy_file`/`create_directories` calls get their `std::filesystem` forms.
  It changes no condition, hash, comparison or error path. Without it nothing
  in the PR compiles here at all.
- Build: `./autogen.sh`, then
  `./configure --without-gui --disable-bench --with-incompatible-bdb BDB_CFLAGS=-I/opt/homebrew/opt/berkeley-db/include 'BDB_LIBS=-L/opt/homebrew/opt/berkeley-db/lib -ldb_cxx' CPPFLAGS=-I/opt/homebrew/include LDFLAGS=-L/opt/homebrew/lib`,
  then `make -C src test/test_omnicore -j10`.
- Run commands:
  `src/test/test_omnicore --run_test=omnicore_snapshot_tests --log_level=test_suite`
  and `src/test/test_omnicore --run_test=omnicore_snapshot_adversarial_tests --log_level=all --report_level=detailed`.
- Verification layers under attack, for reference: manifest parse ->
  `VerifySnapshotAnchors()` (version, network, configured height, embedded
  checkpoint, replay-oracle) -> per-file manifest SHA-256 -> per-file embedded
  `!<hash>` -> `RestoreInMemoryState(..., verifyHash=true)` + `spinfo.dat`
  restore -> post-load consensus/MetaDEx/balances hash equality -> watermark
  (`src/omnicore/snapshot.cpp:164-422`). Regtest has no embedded checkpoints, so
  the replay-oracle hash is the anchor in every executed case.

## Case 0 — pristine build (F-0)

Command (worktree at `eaa595a74e`, no local changes):

```
./autogen.sh
./configure --without-gui --disable-bench --with-incompatible-bdb \
  BDB_CFLAGS=-I/opt/homebrew/opt/berkeley-db/include \
  'BDB_LIBS=-L/opt/homebrew/opt/berkeley-db/lib -ldb_cxx' \
  CPPFLAGS=-I/opt/homebrew/include LDFLAGS=-L/opt/homebrew/lib
make -k -C src omnicore/libbitcoin_node_a-snapshot.o \
  omnicore/libbitcoin_node_a-omnicore.o omnicore/libbitcoin_node_a-rpc.o \
  omnicore/test/test_test_omnicore-snapshot_tests.o
```

Observed (verbatim, complete error list; `make` exit 2):

```
omnicore/snapshot.cpp:231:29: error: overload resolution selected deleted operator '/'
omnicore/snapshot.cpp:235:41: error: overload resolution selected deleted operator '/'
omnicore/snapshot.cpp:254:5: error: call to deleted function 'create_directories'
omnicore/snapshot.cpp:263:38: error: overload resolution selected deleted operator '/'
omnicore/snapshot.cpp:263:50: error: overload resolution selected deleted operator '/'
omnicore/snapshot.cpp:318:29: error: overload resolution selected deleted operator '/'
omnicore/snapshot.cpp:364:39: error: overload resolution selected deleted operator '/'
omnicore/omnicore.cpp:1635:28: error: functional-style cast from 'const std::string' (aka 'const basic_string<char>') to 'fs::path' uses deleted function
omnicore/rpc.cpp:3274:25: error: functional-style cast from 'const std::string' (aka 'const basic_string<char>') to 'fs::path' uses deleted function
omnicore/rpc.cpp:3313:30: error: functional-style cast from 'const std::string' (aka 'const basic_string<char>') to 'fs::path' uses deleted function
omnicore/test/snapshot_tests.cpp:131:31: error: overload resolution selected deleted operator '/'
```

`src/fs.h` deletes these operations by design (`path(std::string) = delete`,
`template<typename T> operator/(path, T) = delete`); existing code joins paths
with `.c_str()` or `fs::u8path()` (e.g. `src/omnicore/persistence.cpp:510`).
The PR joins with runtime `std::string` values throughout. A secondary error of
the same family (`fs::copy_file` called with an `error_code` argument the `fs.h`
wrapper does not accept, `src/omnicore/snapshot.cpp:263`) only becomes visible
once the `/` errors are fixed. Whether other platforms select different
overloads was not tested here; on this platform the PR's own test file does not
compile either. **Verdict: FAIL.**

## Case 1 — tampered snapshot contents must be refused

All sub-cases export a genuine snapshot with the PR's `ExportSnapshot()`, tamper
in the worktree, then call `VerifySnapshotFiles()` / `ImportSnapshot()` with the
correct replay-oracle hash and the true height. Commands are the suite run
above; each sub-case names its Boost test case.

### 1a Append tamper — `adv_case1a_append_tamper_refused` — PASS

Attack: append `1TamperedAddress1111111111111111=1:999,0,0,0;` to
`balances-<blockhash>.dat`, hashes unrepaired. Observed: refused before any
load, and the live state is untouched.

```
snapshot file failed SHA-256 verification: balances-571d80a9967ae599cec0448b0b0ba1cfb606f584d8069bd7166b86854ba7a191.dat
check !ImportSnapshot(...) has passed; check imported == -1 has passed;
check GetConsensusHash() == replayHash has passed  (9/9 assertions)
```

### 1b Tamper with manifest SHA-256 repaired — `adv_case1b_tamper_manifest_rehash_refused` — PASS

Attack: same append, then recompute the manifest `file.balances-…=` SHA-256 so
the manifest agrees with the tampered bytes. Observed: refused at the next
layer, the payload's embedded `!<hash>`; nothing loaded (9/9 assertions).

### 1c Balance edit with both hashes repaired — `adv_case1c_tamper_both_rehashes_refused_postload` — PASS

Attack: change Alice's persisted balance `7000` -> `9000` in the balances
payload, recompute the embedded `!<hash>` exactly as `VerifyEmbeddedFileHash()`
does, and repair the manifest SHA-256. Observed: file-layer verification
passes — only the post-load consensus check can catch this attack, and it does,
discarding the partially restored state in full (11/11 assertions).

```
file-layer verify with both hashes repaired: PASS
import error: restored state consensus hash does not match snapshot manifest
check GetTokenBalance(ADV_ALICE, g_adv_property, BALANCE) == 0 has passed
check GetTokenBalance(ADV_BOB, g_adv_property, BALANCE) == 0 has passed
```

### 1d Smart-property fields outside the consensus hash — `adv_case1d_spinfo_uncovered_field_tamper_refused` — FAIL (F-1)

Attack: rewrite the property's `CMPSPInfo::Entry` inside `spinfo.dat` with
`name=EvilTokenXYZ` and `num_tokens=999999999` (re-serialised with the same
`ValueToString()` the exporter uses), then repair both hashes as in 1c. Import
is offered the correct oracle hash and true height. Observed: **accepted**
(4 of 12 assertions fail; test exit 201).

```
spinfo tamper file-layer verify: PASS
import result ok=true error:
error: FINDING: spinfo name/num_tokens tamper (outside consensus-hash inputs) was ACCEPTED
error: check imported == -1 has failed [100 != -1]
restored name=EvilTokenXYZ num_tokens=999999999 consensus==replay: true
error: check restored.name == "SnapshotTest" has failed [EvilTokenXYZ != SnapshotTest]
error: check restored.num_tokens == 10000 has failed [999999999 != 10000]
```

Why it works: `ImportSnapshot()`'s post-load equality covers only
`GetConsensusHash()`, `GetMetaDExHash()` and the manifest's per-property
`GetBalancesHash()` values (`src/omnicore/snapshot.cpp:399-414`). The consensus
hash commits to a property only through `propertyid|issuer`
(`src/omnicore/consensushash.cpp:120-124`, Stage 6; peg-flagged bond/price
fields join only under the gated Stage 7). The manifest's own `file.*` SHA-256
entries are repaired by the attacker and anchor nothing by themselves, so the
snapshot's most sensitive payload, the full `CMPSPInfo` export restored by
`CMPSPInfo::RestoreSP()` (`src/omnicore/snapshot.cpp:383`,
`src/omnicore/dbspinfo.cpp:283`), is verified only for self-consistency.
Consequences: the bootstrapped node serves attacker-chosen property metadata
and supply figures, with `num_tokens` feeding later grant/revoke supply
accounting (`src/omnicore/tx.cpp:2962`), while every hash an operator can check
reports the genuine state. The same hole applies in principle to any restored
field outside the three hashes' inputs; only `name` and `num_tokens` were
executed. Unlike F-2, no anchor choice mitigates this: checkpoint-anchored
imports check the same consensus hash.

Suggested direction (not implemented here): post-load verification must commit
to everything `spinfo.dat` (and every other payload) restores, under a value the
anchor actually binds — for example an anchored hash over the full exported SP
entries in the manifest's trust-checked portion, rather than self-consistent
file hashes.

### 1e Manifest sabotage family — `adv_case1e_manifest_sabotage_family_refused` — PASS

Six variants of a genuine snapshot, each imported with the correct oracle hash
and height; all refused (68/68 assertions). Observed refusal reasons, verbatim:

```
format_version=2            -> unsupported snapshot format version 2
network=main (on regtest)   -> snapshot network main does not match regtest
offers payload deleted      -> snapshot file failed SHA-256 verification: offers-571d80a9….dat
file.spinfo.dat line removed-> snapshot manifest does not list spinfo.dat
consensus_hash edited       -> snapshot consensus hash does not match replay-oracle consensus hash
block_hash edited (1 char)  -> snapshot manifest does not list balances-071d80a9….dat
```

## Case 2 — snapshot offered for the wrong cutover height must be refused

### 2a Cross-height oracle hashes — `adv_case2a_cross_height_oracle_refused` — PASS

Attack: two genuine snapshots of different states, exported at chain heights 90
and 100. Offer each with the other height's consensus hash as the
replay-oracle, and offer the height-90 snapshot at a configured cutover of 100.
Observed: all three refused, live state unchanged (13/13 assertions). A
snapshot bound to its own height's hash cannot be transplanted to another
height through the oracle value.

### 2b Forged height label — `adv_case2b_forged_height_label_refused` — FAIL (F-2)

Attack: genuine height-100 snapshot; edit only `cutover_height=95` in
`manifest.txt` (the manifest has no hash or signature of its own, so no repair
is needed). Import with the correct oracle hash and `expectedHeight=-1`, which
is the startup default when `-omnisnapshotcutover` is not given
(`src/omnicore/omnicore.cpp:1632` at `eaa595a74e`). Observed: **accepted**
(3 of 9 assertions fail).

```
forged-height import ok=true importedHeight=95 error:
error: FINDING: forged cutover_height label accepted under oracle-only anchor (expectedHeight=-1)
error: check imported == -1 has failed [95 != -1]
watermark block=95 (true tip 100)
error: check wmBlock == tip->nHeight has failed [95 != 100]
```

### 2c Forged block label — `adv_case2c_forged_blockhash_label_refused` — FAIL (F-2)

Attack: same genuine snapshot; rename the seven payload files from the
height-100 block hash to the height-90 block hash, and rewrite `block_hash=` and
the manifest `file.*` keys to match. File bytes, both hash layers and the
consensus hash are untouched. Import as in 2b. Observed: **accepted**
(3 of 9 assertions fail), and the SP watermark — the value case 3 relies on to
claim indistinguishability — is set to the wrong block
(`src/omnicore/snapshot.cpp:418`).

```
forged-blockhash import ok=true importedHeight=100 error:
error: FINDING: forged block_hash label accepted under oracle-only anchor (expectedHeight=-1)
error: check imported == -1 has failed [100 != -1]
watermark hash=49e48e12d8498da3ab2617050403fb4b14e66fffff5c279b28df11a7ab0613af (true tip hash 571d80a9967ae599cec0448b0b0ba1cfb606f584d8069bd7166b86854ba7a191)
error: check wmHash == tip->GetBlockHash() has failed
```

Why they work: `VerifySnapshotAnchors()` binds the oracle to `consensus_hash`
only; payload filenames are derived from the manifest's own `block_hash`
(`src/omnicore/snapshot.cpp:221`), so relabelling is self-consistent; and no
code in `VerifySnapshotFiles()`, `ImportSnapshot()` or the startup caller ever
checks that the chain block at `cutover_height` has hash `block_hash`. The
state itself is genuine — the damage is positional: startup sets the parse
waterline from `importedHeight` and resumes after it
(`src/omnicore/omnicore.cpp:1706`), so a low label re-applies already-reflected
blocks and a high label skips blocks, on top of state that passes every hash
check at import time.

Mitigation scope (code reading, not executed against mainnet parameters): with
no oracle argument, a height carrying an embedded checkpoint binds block and
consensus hashes to that height (`src/omnicore/snapshot.cpp:184-196`), and a
height with neither checkpoint nor oracle is refused as unanchored
(`src/omnicore/snapshot.cpp:203-207`). The documented mainnet flow (cutover
562708, checkpoint anchor) is therefore not exposed to 2b/2c. Oracle mode —
which the PR's functional test itself uses, without `-omnisnapshotcutover` —
is exposed to both, and `omni_verifysnapshot` hardcodes `expectedHeight=-1`
(`src/omnicore/rpc.cpp:3313` at `eaa595a74e`).

Suggested direction (not implemented here): before serving imported state,
resolve the manifest's claim against the chain (block at `cutover_height` must
hash to `block_hash`, or `block_hash` must resolve to an index at
`cutover_height`), for every anchor mode.

## Case 3 — equalize at the boundary — `adv_case3_equalize_at_boundary` — PASS (with note)

Property (PR #426 spec): after import and restart, snapshot-bootstrapped state
must carry no marker of its origin and must be indistinguishable from
full-replay state to the consensus-hash check.

Executed form: export the replay state (export E1), capture the watermark the
normal persist path wrote, wipe all live state, import, then re-export the
imported state at the same tip (export E2) — E2 is the persisted form a restart
leaves behind. Observed (61 assertions; the only 2 failures are the byte-order
note below):

- Import succeeds against the oracle hash; restored
  `GetConsensusHash()`, `GetMetaDExHash()` and `GetBalancesHash()` all equal
  the replay values.
- Watermark after import equals the replay-path watermark exactly:
  `replay-path watermark present=true block=100 hash=571d80a9967ae599cec0448b0b0ba1cfb606f584d8069bd7166b86854ba7a191`,
  written by the same `setWatermark(block_hash, height)` call shape as the
  persist path (`src/omnicore/snapshot.cpp:418` vs
  `src/omnicore/persistence.cpp:642`).
- E2's manifest equals E1's on every parsed field (format, network, height,
  block, consensus, MetaDEx, genesis, balances-hash map) and on raw manifest
  key set; 7 of 8 payload files are byte-identical; no payload contains the
  marker words `omnisnapshot`, `bootstrap` or `imported`.

Note (not a failure of the specified property): the eighth payload,
`balances-…dat`, differs in bytes between E1 and E2. Its data records are
identical once the `!<hash>` line is excluded and lines are sorted — verbatim:

```
replay-export line: 1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P=3:7000,250,0,0,0,0;
replay-export line: 1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh=3:3000,0,0,0,0,0;
replay-export line: mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv=1:966,0,0,0,0,0;
snapshot-export line: 1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P=3:7000,250,0,0,0,0;
snapshot-export line: 1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh=3:3000,0,0,0,0,0;
snapshot-export line: mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv=1:966,0,0,0,0,0;
sorted data-lines (excl !hash) equal: true
```

The writer iterates `mp_tally_map`, an `unordered_map`, in
`write_msc_balances()` (`src/omnicore/persistence.cpp:68-71`), a file PR #500
does not touch; restore inserts addresses in file order, so re-persisted line
order (and therefore the embedded hash and file SHA-256) can rotate. The
normal restart path restores through the same loader and has the same
property, and the consensus hash — the spec's indistinguishability criterion —
sorts before hashing and is unaffected. Recorded so nobody later mistakes a
balances-file byte difference for a state difference. Note the interaction
with F-1: this case proves equality only up to what the consensus hash sees.

Limitation: a full process restart between import and re-export was not
executed here (unit-level persist round-trip instead). The PR's functional
test `test/functional/omni_snapshot.py` does restart the node; running it is
the Lenovo seat job's remit and was not duplicated on this machine.

## Case 4 — full replay with the snapshot flag off — PASS

Claim under test: with neither `-omnisnapshot` nor `-omniforcefullreplay`
given, behaviour is identical to the base tree. Base for "identical" is the
PR's parent `2a709dd0b9` (main at the branch point), not today's `main`.

Evidence, code first. `git show --stat eaa595a74e` touches 13 files;
`persistence.cpp`, `consensushash.cpp`, tally and parsing code are untouched.
The only change inside shared startup logic is the gated block in
`mastercore_init()` (`src/omnicore/omnicore.cpp:1619-1655` at `eaa595a74e`):

```
const bool forceFullReplay = gArgs.GetBoolArg("-omniforcefullreplay", false);
const std::string snapshotDir = gArgs.GetArg("-omnisnapshot", "");
...
if (!snapshotImported && !forceFullReplay && snapshotDir.empty()) {
    nWaterlineBlock = wrongDBVersion ? -1 : LoadMostRelevantInMemoryState();
}
...
bool inconsistentDb = !snapshotImported && !VerifyTransactionExistence(nWaterlineBlock);
```

With both new arguments at their defaults (`false`, `""`;
`src/init.cpp` adds them as plain optional args), the middle statement runs the
exact pre-PR expression `wrongDBVersion ? -1 : LoadMostRelevantInMemoryState()`,
`snapshotImported` is `false`, and the consistency check reduces to the pre-PR
`!VerifyTransactionExistence(nWaterlineBlock)`. Every behavioural difference
requires an operator to pass a new flag: `-omniforcefullreplay` (skip local and
snapshot state), or `-omnisnapshot` (attempt import; on rejection fall back to
full reparse rather than local persisted state — the safe direction, and only
reachable with the flag set). The remaining shared-tree changes are additive:
two RPCs (`omni_exportsnapshot`, `omni_verifysnapshot`) and
`CMPSPInfo::RestoreSP()` (`src/omnicore/dbspinfo.cpp:283`), whose sole caller
in the tree is `ImportSnapshot()` (`src/omnicore/snapshot.cpp:383`).

Evidence, execution (same binary as cases 1-3, targeted neighbouring suites on
the consensus/tally machinery the flag-off path depends on):

```
src/test/test_omnicore --run_test=omnicore_checkpoint_tests,omnicore_tally_tests --log_level=test_suite
-> exit 0, *** No errors detected
```

Scope limit: "identical" is proven by the gated-code argument plus these
suites, not by an A/B run of the full suite against the parent, which this
machine was instructed not to run.

## Reproduction

```
git worktree add wt-500 eaa595a74e151eb2b16645e436c698803d83d54d
# add appendix A as src/omnicore/test/snapshot_adversarial_tests.cpp and the
# one line `omnicore/test/snapshot_adversarial_tests.cpp \` after
# omnicore/test/snapshot_tests.cpp in src/Makefile.omnitest.include
# apply appendix B (only needed where the pristine tree fails F-0)
./autogen.sh
./configure --without-gui --disable-bench --with-incompatible-bdb \
  BDB_CFLAGS=-I/opt/homebrew/opt/berkeley-db/include \
  'BDB_LIBS=-L/opt/homebrew/opt/berkeley-db/lib -ldb_cxx' \
  CPPFLAGS=-I/opt/homebrew/include LDFLAGS=-L/opt/homebrew/lib
make -C src test/test_omnicore -j10
src/test/test_omnicore --run_test=omnicore_snapshot_tests --log_level=test_suite
src/test/test_omnicore --run_test=omnicore_snapshot_adversarial_tests --log_level=all --report_level=detailed
src/test/test_omnicore --run_test=omnicore_checkpoint_tests,omnicore_tally_tests --log_level=test_suite
```

Expected: PR suite 4/4 pass; adversarial suite 9 cases, 5 pass / 4 fail
(the finding cases 1d/2b/2c, plus case 3 failing only its two byte-identity
assertions documented above); neighbour suites pass.
Suite exit codes observed here: PR suite 0, adversarial suite 201 (Boost
"test failures"), neighbour suites 0.

Raw logs from this run (not committed): `pristine-build.log`,
`pr-snapshot-suite.log`, `adversarial-suite.log`, `case3-rerun.log`,
`case4-neighbour-suites.log` in the job workspace `evidence-raw/`. All quoted
lines above are copied from those logs; hash `571d80a9…` is this run's regtest
tip and will differ on re-run only if the fixture state changes.



## Appendix A — adversarial test source

File: `src/omnicore/test/snapshot_adversarial_tests.cpp` (worktree only, applied on top of `eaa595a74e`; plus the one-line `src/Makefile.omnitest.include` addition described under Reproduction). Verbatim as executed.

```cpp
// Adversarial verification tests for issue #425 / PR #500 (eaa595a74e).
// Worktree-only test file for doc/mastercoin/evidence/425-SNAPSHOT-VERIFICATION.md:
// every case encodes "this tampered or mislabelled snapshot MUST be refused".
// A failing case is a finding, quoted verbatim in the evidence pack.

#include <omnicore/consensushash.h>
#include <omnicore/dbbase.h>
#include <omnicore/dbspinfo.h>
#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/snapshot.h>
#include <omnicore/sp.h>
#include <omnicore/tally.h>
#include <omnicore/utilsbitcoin.h>

#include <chain.h>
#include <crypto/sha256.h>
#include <fs.h>
#include <hash.h>
#include <span.h>
#include <tinyformat.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <fstream>
#include <string>
#include <vector>

using namespace mastercore;

namespace {

class AdvSnapshotSetup : public TestChain100Setup
{
public:
    AdvSnapshotSetup()
    {
        mp_tally_map.clear();
        if (pDbSpInfo) pDbSpInfo->Clear();
        dir = fs::temp_directory_path() / "omni_snapshot_adv_tests";
        fs::remove_all(dir);
        fs::create_directories(dir);
    }
    ~AdvSnapshotSetup()
    {
        mp_tally_map.clear();
        fs::remove_all(dir);
    }
    fs::path dir;
};

const std::string ADV_ALICE = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const std::string ADV_BOB = "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh";
uint32_t g_adv_property = 0;

uint256 AdvPopulate()
{
    CMPSPInfo::Entry sp;
    sp.issuer = ADV_ALICE;
    sp.updateIssuer(10, 0, ADV_ALICE);
    sp.txid = uint256S("00000000000000000000000000000000000000000000000000000000000000aa");
    const uint256 blk = GetActiveChain()[10]->GetBlockHash();
    sp.creation_block = blk;
    sp.update_block = blk;
    sp.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    sp.name = "SnapshotTest";
    sp.fixed = true;
    sp.num_tokens = 10000;
    g_adv_property = pDbSpInfo->putSP(OMNI_PROPERTY_MSC, sp, 10);
    BOOST_REQUIRE_GT(g_adv_property, 2u);
    BOOST_REQUIRE(update_tally_map(ADV_ALICE, g_adv_property, 7000, BALANCE));
    BOOST_REQUIRE(update_tally_map(ADV_ALICE, g_adv_property, 250, SELLOFFER_RESERVE));
    BOOST_REQUIRE(update_tally_map(ADV_BOB, g_adv_property, 3000, BALANCE));
    return GetConsensusHash();
}

void AdvWipe()
{
    mp_tally_map.clear();
    pDbSpInfo->Clear();
}

std::vector<std::string> ReadLines(const fs::path& p)
{
    std::ifstream in(p);
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(in, line)) lines.push_back(line);
    return lines;
}

void WriteLines(const fs::path& p, const std::vector<std::string>& lines)
{
    std::ofstream out(p, std::ios::trunc);
    for (const std::string& l : lines) out << l << "\n";
}

std::string ReadBinary(const fs::path& p)
{
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

std::string Sha256Hex(const fs::path& p)
{
    std::ifstream file(p, std::ios::binary);
    CSHA256 hasher;
    char buf[8192];
    while (file.good()) {
        file.read(buf, sizeof(buf));
        const std::streamsize n = file.gcount();
        if (n > 0) hasher.Write(reinterpret_cast<const unsigned char*>(buf), n);
    }
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(digest);
    return HexStr(Span<const unsigned char>(digest, CSHA256::OUTPUT_SIZE));
}

// Mirrors VerifyEmbeddedFileHash() in snapshot.cpp exactly.
void RehashEmbedded(const fs::path& p)
{
    std::vector<std::string> lines = ReadLines(p);
    CHash256 hasher;
    for (std::string line : lines) {
        if (line.empty() || line[0] == '#') continue;
        line.erase(std::remove(line.begin(), line.end(), '\r'), line.end());
        if (!line.empty() && line[0] == '!') continue;
        hasher.Write(reinterpret_cast<const unsigned char*>(line.c_str()), line.length());
    }
    uint256 hash;
    hasher.Finalize(hash);
    for (std::string& l : lines) {
        if (!l.empty() && l[0] == '!') l = "!" + hash.ToString();
    }
    WriteLines(p, lines);
}

void EditManifestValue(const fs::path& d, const std::string& key, const std::string& value)
{
    const fs::path m = d / "manifest.txt";
    std::vector<std::string> lines = ReadLines(m);
    const std::string prefix = key + "=";
    for (std::string& l : lines) {
        if (l.rfind(prefix, 0) == 0) l = prefix + value;
    }
    WriteLines(m, lines);
}

void RemoveManifestLine(const fs::path& d, const std::string& prefix)
{
    const fs::path m = d / "manifest.txt";
    std::vector<std::string> lines = ReadLines(m);
    lines.erase(std::remove_if(lines.begin(), lines.end(),
            [&](const std::string& l) { return l.rfind(prefix, 0) == 0; }), lines.end());
    WriteLines(m, lines);
}

void RehashManifestFileEntry(const fs::path& d, const std::string& name)
{
    EditManifestValue(d, "file." + name, Sha256Hex(d / fs::u8path(name)));
}

void CopySnapshot(const fs::path& src, const fs::path& dst)
{
    fs::remove_all(dst);
    fs::create_directories(dst);
    std::error_code ec;
    for (const auto& e : fs::directory_iterator(src)) {
        std::filesystem::copy_file(e.path(), dst / fs::path(e.path().filename()), fs::copy_options::overwrite_existing, ec);
        BOOST_REQUIRE_MESSAGE(!ec, ec.message());
    }
}

std::string BalancesName(const CBlockIndex* tip)
{
    return strprintf("balances-%s.dat", tip->GetBlockHash().ToString());
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(omnicore_snapshot_adversarial_tests, AdvSnapshotSetup)

// Case 1a (baseline): appended tamper, no hash repair -> SHA-256 layer refuses.
BOOST_AUTO_TEST_CASE(adv_case1a_append_tamper_refused)
{
    const uint256 replayHash = AdvPopulate();
    const CBlockIndex* tip = GetActiveChain().Tip();
    const fs::path snap = dir / "a1";
    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(snap, tip, error), error);
    {
        std::ofstream out(snap / fs::u8path(BalancesName(tip)), std::ios::app);
        out << "1TamperedAddress1111111111111111=1:999,0,0,0;\n";
    }
    SnapshotManifest m;
    BOOST_CHECK_MESSAGE(!VerifySnapshotFiles(snap, replayHash, true, tip->nHeight, m, error),
            "tampered payload passed file verification: " + error);
    int imported = -1;
    BOOST_CHECK(!ImportSnapshot(snap, replayHash, true, tip->nHeight, imported, error));
    BOOST_CHECK_EQUAL(imported, -1);
    BOOST_CHECK(GetConsensusHash() == replayHash);
}

// Case 1b: tamper + attacker repairs the manifest SHA-256 -> embedded !<hash> must refuse.
BOOST_AUTO_TEST_CASE(adv_case1b_tamper_manifest_rehash_refused)
{
    const uint256 replayHash = AdvPopulate();
    const CBlockIndex* tip = GetActiveChain().Tip();
    const fs::path snap = dir / "a2";
    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(snap, tip, error), error);
    const std::string bal = BalancesName(tip);
    {
        std::ofstream out(snap / fs::u8path(bal), std::ios::app);
        out << "1TamperedAddress1111111111111111=1:999,0,0,0;\n";
    }
    RehashManifestFileEntry(snap, bal);
    SnapshotManifest m;
    BOOST_CHECK_MESSAGE(!VerifySnapshotFiles(snap, replayHash, true, tip->nHeight, m, error),
            "tampered payload with repaired manifest SHA passed file verification");
    BOOST_TEST_MESSAGE("verify error (expected embedded-hash layer): " << error);
    int imported = -1;
    BOOST_CHECK(!ImportSnapshot(snap, replayHash, true, tip->nHeight, imported, error));
    BOOST_CHECK_EQUAL(imported, -1);
    BOOST_CHECK(GetConsensusHash() == replayHash);
}

// Case 1c: balance edit + attacker repairs BOTH hashes. File verification is
// expected to pass; only the post-load consensus check can refuse, and the
// partially restored state must be discarded in full.
BOOST_AUTO_TEST_CASE(adv_case1c_tamper_both_rehashes_refused_postload)
{
    const uint256 replayHash = AdvPopulate();
    const CBlockIndex* tip = GetActiveChain().Tip();
    const fs::path snap = dir / "a3";
    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(snap, tip, error), error);
    const std::string bal = BalancesName(tip);
    {
        std::vector<std::string> lines = ReadLines(snap / fs::u8path(bal));
        bool edited = false;
        for (std::string& l : lines) {
            if (l.rfind(ADV_ALICE + "=", 0) == 0) {
                const size_t pos = l.find("7000");
                BOOST_REQUIRE_MESSAGE(pos != std::string::npos, l);
                l.replace(pos, 4, "9000");
                edited = true;
            }
        }
        BOOST_REQUIRE(edited);
        WriteLines(snap / fs::u8path(bal), lines);
    }
    RehashEmbedded(snap / fs::u8path(bal));
    RehashManifestFileEntry(snap, bal);
    SnapshotManifest m;
    const bool filesOk = VerifySnapshotFiles(snap, replayHash, true, tip->nHeight, m, error);
    BOOST_TEST_MESSAGE("file-layer verify with both hashes repaired: "
            << (filesOk ? std::string("PASS") : "FAIL: " + error));
    AdvWipe();
    int imported = -1;
    const bool ok = ImportSnapshot(snap, replayHash, true, tip->nHeight, imported, error);
    BOOST_TEST_MESSAGE("import error: " << error);
    BOOST_CHECK_MESSAGE(!ok, "FINDING: balance tamper with both hashes repaired was ACCEPTED");
    BOOST_CHECK_EQUAL(imported, -1);
    // No partial state may survive a post-load refusal.
    BOOST_CHECK_EQUAL(GetTokenBalance(ADV_ALICE, g_adv_property, BALANCE), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(ADV_BOB, g_adv_property, BALANCE), 0);
}

// Case 1d: tamper smart-property fields the consensus hash does not cover
// (Stage 6 hashes only propertyid|issuer): name and num_tokens in spinfo.dat,
// with both file hashes repaired. Import must refuse.
BOOST_AUTO_TEST_CASE(adv_case1d_spinfo_uncovered_field_tamper_refused)
{
    const uint256 replayHash = AdvPopulate();
    const CBlockIndex* tip = GetActiveChain().Tip();
    const fs::path snap = dir / "a4";
    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(snap, tip, error), error);
    {
        CMPSPInfo::Entry entry;
        BOOST_REQUIRE(pDbSpInfo->getSP(g_adv_property, entry));
        entry.name = "EvilTokenXYZ";
        entry.num_tokens = 999999999;
        const std::string serialized = ValueToString(entry);
        const std::string newLine = strprintf("%u %s", g_adv_property,
                HexStr(Span<const unsigned char>(
                        reinterpret_cast<const unsigned char*>(serialized.data()), serialized.size())));
        const std::string prefix = strprintf("%u ", g_adv_property);
        std::vector<std::string> lines = ReadLines(snap / "spinfo.dat");
        bool edited = false;
        for (std::string& l : lines) {
            if (l.rfind(prefix, 0) == 0) { l = newLine; edited = true; }
        }
        BOOST_REQUIRE(edited);
        WriteLines(snap / "spinfo.dat", lines);
    }
    RehashEmbedded(snap / "spinfo.dat");
    RehashManifestFileEntry(snap, "spinfo.dat");
    SnapshotManifest m;
    const bool filesOk = VerifySnapshotFiles(snap, replayHash, true, tip->nHeight, m, error);
    BOOST_TEST_MESSAGE("spinfo tamper file-layer verify: "
            << (filesOk ? std::string("PASS") : "FAIL: " + error));
    AdvWipe();
    int imported = -1;
    const bool ok = ImportSnapshot(snap, replayHash, true, tip->nHeight, imported, error);
    BOOST_TEST_MESSAGE("import result ok=" << ok << " error: " << error);
    BOOST_CHECK_MESSAGE(!ok,
            "FINDING: spinfo name/num_tokens tamper (outside consensus-hash inputs) was ACCEPTED");
    BOOST_CHECK_EQUAL(imported, -1);
    if (ok) {
        CMPSPInfo::Entry restored;
        BOOST_REQUIRE(pDbSpInfo->getSP(g_adv_property, restored));
        BOOST_TEST_MESSAGE("restored name=" << restored.name << " num_tokens=" << restored.num_tokens
                << " consensus==replay: " << (GetConsensusHash() == replayHash));
        BOOST_CHECK_EQUAL(restored.name, "SnapshotTest");
        BOOST_CHECK_EQUAL(restored.num_tokens, 10000);
    }
}

// Case 1e: manifest-level sabotage family. Each variant must be refused.
BOOST_AUTO_TEST_CASE(adv_case1e_manifest_sabotage_family_refused)
{
    const uint256 replayHash = AdvPopulate();
    const CBlockIndex* tip = GetActiveChain().Tip();
    const fs::path base = dir / "a5base";
    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(base, tip, error), error);
    SnapshotManifest good;
    BOOST_REQUIRE(ReadSnapshotManifest(base, good, error));
    int imported = -1;

    const fs::path v1 = dir / "a5v1";
    CopySnapshot(base, v1);
    EditManifestValue(v1, "format_version", "2");
    BOOST_CHECK_MESSAGE(!ImportSnapshot(v1, replayHash, true, tip->nHeight, imported, error),
            "format_version=2 accepted; error: " + error);

    const fs::path v2 = dir / "a5v2";
    CopySnapshot(base, v2);
    EditManifestValue(v2, "network", "main");
    BOOST_CHECK_MESSAGE(!ImportSnapshot(v2, replayHash, true, tip->nHeight, imported, error),
            "network=main on regtest accepted; error: " + error);

    const fs::path v3 = dir / "a5v3";
    CopySnapshot(base, v3);
    fs::remove(v3 / fs::u8path(strprintf("offers-%s.dat", tip->GetBlockHash().ToString())));
    BOOST_CHECK_MESSAGE(!ImportSnapshot(v3, replayHash, true, tip->nHeight, imported, error),
            "missing payload file accepted; error: " + error);

    const fs::path v4 = dir / "a5v4";
    CopySnapshot(base, v4);
    RemoveManifestLine(v4, "file.spinfo.dat=");
    BOOST_CHECK_MESSAGE(!ImportSnapshot(v4, replayHash, true, tip->nHeight, imported, error),
            "unlisted spinfo.dat accepted; error: " + error);

    const fs::path v5 = dir / "a5v5";
    CopySnapshot(base, v5);
    std::string flipped = good.consensus_hash.ToString();
    flipped[0] = (flipped[0] == '0' ? '1' : '0');
    EditManifestValue(v5, "consensus_hash", flipped);
    BOOST_CHECK_MESSAGE(!ImportSnapshot(v5, replayHash, true, tip->nHeight, imported, error),
            "edited manifest consensus_hash accepted vs oracle; error: " + error);

    const fs::path v6 = dir / "a5v6";
    CopySnapshot(base, v6);
    std::string flippedBlock = good.block_hash.ToString();
    flippedBlock[0] = (flippedBlock[0] == '0' ? '1' : '0');
    EditManifestValue(v6, "block_hash", flippedBlock);
    BOOST_CHECK_MESSAGE(!ImportSnapshot(v6, replayHash, true, tip->nHeight, imported, error),
            "edited manifest block_hash accepted; error: " + error);

    BOOST_CHECK_EQUAL(imported, -1);
    BOOST_CHECK(GetConsensusHash() == replayHash);
}

// Case 2a: two genuine snapshots at different heights/states; crossing their
// oracle hashes (hash of a different height) must be refused both ways, as
// must a genuine snapshot offered at the wrong configured cutover.
BOOST_AUTO_TEST_CASE(adv_case2a_cross_height_oracle_refused)
{
    const uint256 hashLow = AdvPopulate();
    const CBlockIndex* low = GetActiveChain()[90];
    const CBlockIndex* tip = GetActiveChain().Tip();
    std::string error;
    const fs::path snapLow = dir / "b1low";
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(snapLow, low, error), error);
    BOOST_REQUIRE(update_tally_map(ADV_BOB, g_adv_property, 500, BALANCE));
    const uint256 hashHigh = GetConsensusHash();
    BOOST_REQUIRE(!(hashHigh == hashLow));
    const fs::path snapHigh = dir / "b1high";
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(snapHigh, tip, error), error);

    int imported = -1;
    BOOST_CHECK_MESSAGE(!ImportSnapshot(snapLow, hashHigh, true, low->nHeight, imported, error),
            "snapshot@90 accepted with oracle hash of height 100 state; error: " + error);
    BOOST_CHECK_MESSAGE(!ImportSnapshot(snapHigh, hashLow, true, tip->nHeight, imported, error),
            "snapshot@100 accepted with oracle hash of height 90 state; error: " + error);
    BOOST_CHECK_MESSAGE(!ImportSnapshot(snapLow, hashLow, true, tip->nHeight, imported, error),
            "snapshot@90 accepted at configured cutover 100; error: " + error);
    BOOST_CHECK_EQUAL(imported, -1);
    BOOST_CHECK(GetConsensusHash() == hashHigh);
}

// Case 2b: forged cutover_height label (genuine state, correct oracle,
// startup-default expectedHeight=-1 i.e. no -omnisnapshotcutover).
// The manifest itself carries no integrity check; import must refuse.
BOOST_AUTO_TEST_CASE(adv_case2b_forged_height_label_refused)
{
    const uint256 replayHash = AdvPopulate();
    const CBlockIndex* tip = GetActiveChain().Tip();
    const fs::path snap = dir / "b2";
    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(snap, tip, error), error);
    EditManifestValue(snap, "cutover_height", std::to_string(tip->nHeight - 5));
    AdvWipe();
    int imported = -1;
    const bool ok = ImportSnapshot(snap, replayHash, true, -1, imported, error);
    BOOST_TEST_MESSAGE("forged-height import ok=" << ok << " importedHeight=" << imported
            << " error: " << error);
    BOOST_CHECK_MESSAGE(!ok,
            "FINDING: forged cutover_height label accepted under oracle-only anchor (expectedHeight=-1)");
    BOOST_CHECK_EQUAL(imported, -1);
    if (ok) {
        uint256 wmHash;
        int wmBlock = -2;
        BOOST_REQUIRE(pDbSpInfo->getWatermark(wmHash, wmBlock));
        BOOST_TEST_MESSAGE("watermark block=" << wmBlock << " (true tip " << tip->nHeight << ")");
        BOOST_CHECK_EQUAL(wmBlock, tip->nHeight);
    }
}

// Case 2c: forged block_hash label: payload files renamed to height-90 block
// hash, manifest block_hash and file.* keys updated, consensus untouched,
// oracle-only anchor with expectedHeight=-1. Import must refuse.
BOOST_AUTO_TEST_CASE(adv_case2c_forged_blockhash_label_refused)
{
    const uint256 replayHash = AdvPopulate();
    const CBlockIndex* tip = GetActiveChain().Tip();
    const CBlockIndex* low = GetActiveChain()[90];
    const fs::path snap = dir / "b3";
    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(snap, tip, error), error);
    const std::string oldHash = tip->GetBlockHash().ToString();
    const std::string newHash = low->GetBlockHash().ToString();
    static const char* prefixes[] = {"balances", "offers", "accepts", "globals",
            "crowdsales", "mdexorders", "pegstate"};
    for (const char* prefix : prefixes) {
        fs::rename(snap / fs::u8path(strprintf("%s-%s.dat", prefix, oldHash)),
                snap / fs::u8path(strprintf("%s-%s.dat", prefix, newHash)));
    }
    {
        std::vector<std::string> lines = ReadLines(snap / "manifest.txt");
        for (std::string& l : lines) {
            if (l.rfind("block_hash=", 0) == 0 || l.rfind("file.", 0) == 0) {
                const size_t pos = l.find(oldHash);
                if (pos != std::string::npos) l.replace(pos, oldHash.size(), newHash);
            }
        }
        WriteLines(snap / "manifest.txt", lines);
    }
    AdvWipe();
    int imported = -1;
    const bool ok = ImportSnapshot(snap, replayHash, true, -1, imported, error);
    BOOST_TEST_MESSAGE("forged-blockhash import ok=" << ok << " importedHeight=" << imported
            << " error: " << error);
    BOOST_CHECK_MESSAGE(!ok,
            "FINDING: forged block_hash label accepted under oracle-only anchor (expectedHeight=-1)");
    BOOST_CHECK_EQUAL(imported, -1);
    if (ok) {
        uint256 wmHash;
        int wmBlock = -2;
        BOOST_REQUIRE(pDbSpInfo->getWatermark(wmHash, wmBlock));
        BOOST_TEST_MESSAGE("watermark hash=" << wmHash.ToString()
                << " (true tip hash " << oldHash << ")");
        BOOST_CHECK(wmHash == tip->GetBlockHash());
    }
}

// Case 3: equalize at the boundary. Export replay state, wipe, import, then
// re-export (the persisted form a restart would leave behind). The second
// export must be indistinguishable from the first: same hashes, same
// watermark the persist path writes, same payload content, no marker words.
BOOST_AUTO_TEST_CASE(adv_case3_equalize_at_boundary)
{
    const uint256 replayHash = AdvPopulate();
    const uint256 replayMdex = GetMetaDExHash();
    const uint256 replayBalances = GetBalancesHash(g_adv_property);
    const CBlockIndex* tip = GetActiveChain().Tip();
    const fs::path snap1 = dir / "c1";
    std::string error;
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(snap1, tip, error), error);
    SnapshotManifest m1;
    BOOST_REQUIRE(ReadSnapshotManifest(snap1, m1, error));
    uint256 wmHashReplay;
    int wmBlockReplay = -2;
    const bool hadWmReplay = pDbSpInfo->getWatermark(wmHashReplay, wmBlockReplay);
    BOOST_TEST_MESSAGE("replay-path watermark present=" << hadWmReplay
            << " block=" << wmBlockReplay << " hash=" << wmHashReplay.ToString());

    AdvWipe();
    int imported = -1;
    BOOST_REQUIRE_MESSAGE(ImportSnapshot(snap1, replayHash, true, tip->nHeight, imported, error), error);
    BOOST_CHECK_EQUAL(imported, tip->nHeight);
    BOOST_CHECK_MESSAGE(GetConsensusHash() == replayHash, "snapshot-state consensus != replay consensus");
    BOOST_CHECK(GetMetaDExHash() == replayMdex);
    BOOST_CHECK(GetBalancesHash(g_adv_property) == replayBalances);

    uint256 wmHashSnap;
    int wmBlockSnap = -2;
    BOOST_REQUIRE(pDbSpInfo->getWatermark(wmHashSnap, wmBlockSnap));
    BOOST_CHECK(wmHashSnap == tip->GetBlockHash());
    BOOST_CHECK_EQUAL(wmBlockSnap, tip->nHeight);
    if (hadWmReplay) {
        BOOST_CHECK(wmHashSnap == wmHashReplay);
        BOOST_CHECK_EQUAL(wmBlockSnap, wmBlockReplay);
    }

    const fs::path snap2 = dir / "c2";
    BOOST_REQUIRE_MESSAGE(ExportSnapshot(snap2, tip, error), error);
    SnapshotManifest m2;
    BOOST_REQUIRE(ReadSnapshotManifest(snap2, m2, error));
    BOOST_CHECK_EQUAL(m2.format_version, m1.format_version);
    BOOST_CHECK_EQUAL(m2.network, m1.network);
    BOOST_CHECK_EQUAL(m2.cutover_height, m1.cutover_height);
    BOOST_CHECK(m2.block_hash == m1.block_hash);
    BOOST_CHECK(m2.consensus_hash == m1.consensus_hash);
    BOOST_CHECK(m2.metadex_hash == m1.metadex_hash);
    BOOST_CHECK_EQUAL(m2.genesis_block, m1.genesis_block);
    BOOST_CHECK_MESSAGE(m2.balances_hashes == m1.balances_hashes, "balances-hash maps differ after import");
    BOOST_CHECK_MESSAGE(m2.file_sha256 == m1.file_sha256,
            "payload SHA-256 map differs after import (see byte/line detail below)");

    for (const auto& kv : m1.file_sha256) {
        const std::string bytes1 = ReadBinary(snap1 / fs::u8path(kv.first));
        const std::string bytes2 = ReadBinary(snap2 / fs::u8path(kv.first));
        BOOST_CHECK_MESSAGE(bytes1 == bytes2, "payload bytes differ: " << kv.first);
        if (bytes1 != bytes2) {
            auto dataLines = [](const fs::path& p) {
                std::vector<std::string> v;
                for (const std::string& l : ReadLines(p)) {
                    if (l.empty() || l[0] == '!' || l[0] == '#') continue;
                    v.push_back(l);
                }
                std::sort(v.begin(), v.end());
                return v;
            };
            const std::vector<std::string> d1 = dataLines(snap1 / fs::u8path(kv.first));
            const std::vector<std::string> d2 = dataLines(snap2 / fs::u8path(kv.first));
            BOOST_TEST_MESSAGE("sorted data-lines (excl !hash) equal for " << kv.first << ": " << (d1 == d2));
            for (const std::string& l : d1) BOOST_TEST_MESSAGE("replay-export line: " << l);
            for (const std::string& l : d2) BOOST_TEST_MESSAGE("snapshot-export line: " << l);
            BOOST_CHECK_MESSAGE(d1 == d2, "payload data lines differ after import: " << kv.first);
        }
    }
    // Marker scan over the persisted payload files only (manifest.txt is the
    // snapshot's own envelope, not node state). Words are chosen so the
    // hex-encoded spinfo content cannot false-positive.
    for (const auto& kv : m1.file_sha256) {
        std::string content = ReadBinary(snap2 / fs::u8path(kv.first));
        std::transform(content.begin(), content.end(), content.begin(),
                [](unsigned char c) { return std::tolower(c); });
        for (const char* word : {"omnisnapshot", "bootstrap", "imported"}) {
            BOOST_CHECK_MESSAGE(content.find(word) == std::string::npos,
                    "marker word '" << word << "' persisted in " << kv.first);
        }
    }
    // The second manifest must have exactly the same key set as the first.
    auto keySet = [](const fs::path& d) {
        std::vector<std::string> keys;
        for (const std::string& l : ReadLines(d / "manifest.txt")) {
            const size_t eq = l.find('=');
            if (eq != std::string::npos) keys.push_back(l.substr(0, eq));
        }
        std::sort(keys.begin(), keys.end());
        return keys;
    };
    BOOST_CHECK_MESSAGE(keySet(snap1) == keySet(snap2), "manifest key sets differ after import");
}

BOOST_AUTO_TEST_SUITE_END()



```

## Appendix B — build scaffolding patch (F-0 workaround, worktree only)

Path-spelling only; no verification logic changed. `git diff` against `eaa595a74e` in the test worktree, excluding appendix A itself (untracked) — the `src/Makefile.omnitest.include` hunk adds appendix A to the build.

```diff
diff --git a/src/Makefile.omnitest.include b/src/Makefile.omnitest.include
index 01191ab897..9c639e1afb 100644
--- a/src/Makefile.omnitest.include
+++ b/src/Makefile.omnitest.include
@@ -48,6 +48,7 @@ OMNICORE_TEST_CPP = \
   omnicore/test/sender_bycontribution_tests.cpp \
   omnicore/test/sender_firstin_tests.cpp \
   omnicore/test/snapshot_tests.cpp \
+  omnicore/test/snapshot_adversarial_tests.cpp \
   omnicore/test/strtoint64_tests.cpp \
   omnicore/test/swapbyteorder_tests.cpp \
   omnicore/test/tally_tests.cpp \
diff --git a/src/omnicore/omnicore.cpp b/src/omnicore/omnicore.cpp
index 88be623f53..fc9cfef79e 100644
--- a/src/omnicore/omnicore.cpp
+++ b/src/omnicore/omnicore.cpp
@@ -1632,7 +1632,7 @@ int mastercore_init(node::NodeContext& node)
         const int expectedHeight = static_cast<int>(gArgs.GetIntArg("-omnisnapshotcutover", -1));
         std::string snapshotError;
         int importedHeight = -1;
-        if (ImportSnapshot(fs::path(snapshotDir), oracleHash, hasOracle, expectedHeight, importedHeight, snapshotError)) {
+        if (ImportSnapshot(fs::u8path(snapshotDir), oracleHash, hasOracle, expectedHeight, importedHeight, snapshotError)) {
             snapshotImported = true;
             nWaterlineBlock = importedHeight;
             PrintToConsole("Loading snapshot state: OK [block %d]\n", nWaterlineBlock);
diff --git a/src/omnicore/rpc.cpp b/src/omnicore/rpc.cpp
index c85d458a63..2284f58f68 100644
--- a/src/omnicore/rpc.cpp
+++ b/src/omnicore/rpc.cpp
@@ -3271,7 +3271,7 @@ static UniValue omni_exportsnapshot(const JSONRPCRequest& request)
     auto* pblockindex = GetActiveChain().Tip();
     if (pblockindex == nullptr) throw JSONRPCError(RPC_INTERNAL_ERROR, "No active chain tip");
     std::string error;
-    if (!ExportSnapshot(fs::path(dir), pblockindex, error)) {
+    if (!ExportSnapshot(fs::u8path(dir), pblockindex, error)) {
         throw JSONRPCError(RPC_INTERNAL_ERROR, "Snapshot export failed: " + error);
     }
     UniValue response(UniValue::VOBJ);
@@ -3310,7 +3310,7 @@ static UniValue omni_verifysnapshot(const JSONRPCRequest& request)
     const uint256 oracleHash = hasOracle ? ParseHashV(request.params[1], "oracleconsensushash") : uint256();
     SnapshotManifest manifest;
     std::string error;
-    if (!VerifySnapshotFiles(fs::path(dir), oracleHash, hasOracle, -1, manifest, error)) {
+    if (!VerifySnapshotFiles(fs::u8path(dir), oracleHash, hasOracle, -1, manifest, error)) {
         throw JSONRPCError(RPC_INVALID_PARAMS, "Snapshot verification failed: " + error);
     }
     UniValue response(UniValue::VOBJ);
diff --git a/src/omnicore/snapshot.cpp b/src/omnicore/snapshot.cpp
index eb558845a3..63fc2e7f43 100644
--- a/src/omnicore/snapshot.cpp
+++ b/src/omnicore/snapshot.cpp
@@ -228,11 +228,11 @@ bool VerifySnapshotFiles(const fs::path& dir, const uint256& oracleConsensusHash
             return false;
         }
         std::string actual;
-        if (!Sha256File(dir / name, actual) || actual != it->second) {
+        if (!Sha256File(dir / fs::u8path(name), actual) || actual != it->second) {
             error = "snapshot file failed SHA-256 verification: " + name;
             return false;
         }
-        if (!VerifyEmbeddedFileHash(dir / name)) {
+        if (!VerifyEmbeddedFileHash(dir / fs::u8path(name))) {
             error = "snapshot file failed embedded hash verification: " + name;
             return false;
         }
@@ -251,7 +251,7 @@ bool ExportSnapshot(const fs::path& dir, const CBlockIndex* pBlockIndex, std::st
     const uint256 blockHash = pBlockIndex->GetBlockHash();
 
     std::error_code ec;
-    fs::create_directories(dir, ec);
+    std::filesystem::create_directories(dir, ec);
     if (ec) {
         error = "cannot create snapshot directory";
         return false;
@@ -260,7 +260,7 @@ bool ExportSnapshot(const fs::path& dir, const CBlockIndex* pBlockIndex, std::st
     std::vector<std::string> written;
     for (int i = 0; i < NUM_FILETYPES; ++i) {
         const std::string name = PersistFileName(SNAPSHOT_FILE_PREFIX[i], blockHash);
-        fs::copy_file(pathStateFiles / name, dir / name, fs::copy_options::overwrite_existing, ec);
+        std::filesystem::copy_file(pathStateFiles / fs::u8path(name), dir / fs::u8path(name), fs::copy_options::overwrite_existing, ec);
         if (ec) {
             error = "cannot copy persisted state file " + name;
             return false;
@@ -315,7 +315,7 @@ bool ExportSnapshot(const fs::path& dir, const CBlockIndex* pBlockIndex, std::st
     }
     for (const std::string& name : written) {
         std::string hex;
-        if (!Sha256File(dir / name, hex)) {
+        if (!Sha256File(dir / fs::u8path(name), hex)) {
             error = "cannot hash snapshot file " + name;
             return false;
         }
@@ -361,7 +361,7 @@ bool ImportSnapshot(const fs::path& dir, const uint256& oracleConsensusHash,
     pDbSpInfo->Clear();
     for (int i = 0; i < NUM_FILETYPES; ++i) {
         const std::string name = PersistFileName(SNAPSHOT_FILE_PREFIX[i], manifest.block_hash);
-        if (RestoreInMemoryState((dir / name).string(), i, true) < 0) {
+        if (RestoreInMemoryState((dir / fs::u8path(name)).string(), i, true) < 0) {
             error = "failed to restore snapshot file " + name;
             ClearRestoredState();
             return false;
diff --git a/src/omnicore/test/snapshot_tests.cpp b/src/omnicore/test/snapshot_tests.cpp
index 79d26dcb39..30913f817a 100644
--- a/src/omnicore/test/snapshot_tests.cpp
+++ b/src/omnicore/test/snapshot_tests.cpp
@@ -128,7 +128,7 @@ BOOST_AUTO_TEST_CASE(snapshot_import_rejects_tampered_payload_in_full)
     // Tamper with the balances payload after export.
     const std::string balancesName = strprintf("balances-%s.dat", tip->GetBlockHash().ToString());
     {
-        std::ofstream out(dir / balancesName, std::ios::app);
+        std::ofstream out(dir / fs::u8path(balancesName), std::ios::app);
         out << "1TamperedAddress1111111111111111=1:999,0,0,0;\n";
     }
 

```
