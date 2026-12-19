# Fast-sync Phase 2 test evidence — PR #500 (issue #425)

Job: fastsync-500-evidence (stacked on PR #500's branch).

## PR head under test

- Branch: `muse/20261218-0830-fastsync-phase2`
- Head: `eaa595a74e151eb2b16645e436c698803d83d54d` ("omnicore: verified state snapshot bootstrap (Fast sync Phase 2, #425)")
- Job branch: `muse/20261219-1135-fastsync-500-evidence`, stacked on the PR branch; local HEAD verified identical to the PR head above. PR #500's code was not modified.

## Build result

**NOT RUN in this sandbox — blocked, not failed.** The task routes the build through the linux-ci guest (`ssh -p 2223 ci@127.0.0.1`), but this sandbox denies that connection and unsandboxed execution is unavailable. The host runner should run the commands under "Commands for the linux-ci guest" after this job finishes, before pushing.

Guest probe (verbatim):

```text
ssh: connect to host 127.0.0.1 port 2223: Permission denied
```

No local fallback build is possible: the workspace has no C++ compiler or `make` on PATH (Bitcoin Core 24.1 line builds with autotools on Linux), and starting WSL is out of scope for this job.

## Tests added by PR #500 — outcomes

None of the following were executed. Verdicts and tests were inventoried and statically checked (see "Static checks done locally").

### Unit tests (`src/test/test_omnicore --run_test=omnicore_snapshot_tests`, 4 cases)

| Test case | Outcome |
| --- | --- |
| `snapshot_export_import_verify_accept_and_differential` (export, hash-verified import, snapshot state hash equals replay hash) | NOT RUN — blocked by sandbox/guest access |
| `snapshot_import_rejects_tampered_payload_in_full` | NOT RUN — same blocker |
| `snapshot_import_rejects_wrong_oracle_and_unanchored` (wrong oracle, no anchor, wrong cutover height) | NOT RUN — same blocker |
| `snapshot_checkpoint_anchor_uses_embedded_checkpoints` (cutover behaviour, embedded checkpoint anchor) | NOT RUN — same blocker |

### Functional test (`test/functional/omni_snapshot.py` via `test_runner.py`)

Outcomes: NOT RUN — blocked by the same guest-access failure. Static review confirms the file covers export/`omni_verifysnapshot`, import-verify-accept (`-startclean -omnisnapshot`), tampered-snapshot fallback to full reparse, and `-omniforcefullreplay`. Python compile check passed locally (`py_compile` OK).

No failing test output exists to quote — no test ran. No defect is alleged from this review alone, and none was fixed.

## Static checks done locally (verified)

- HEAD equals pinned PR head `eaa595a74e151eb2b16645e436c698803d83d54d` (`git rev-parse HEAD`).
- Test registration present: `src/Makefile.omnitest.include` adds `omnicore/test/snapshot_tests.cpp`; `test/functional/test_runner.py` lists `omni_snapshot.py`; `src/Makefile.omnicore.include` builds `omnicore/snapshot.cpp`.
- Startup wiring present: `-omnisnapshot`, `-omnisnapshotcutover`, `-omnisnapshotoraclehash`, `-omniforcefullreplay` registered in `src/init.cpp`; `mastercore_init()` imports after full verification and falls back to full reparse on rejection in `src/omnicore/omnicore.cpp`.
- `test/functional/omni_snapshot.py` compiles (`PY_COMPILE_OK`).

## What remains unverified

Everything dynamic: the autotools build (`omnicored`, `test_omnicore`), all four snapshot unit tests above, the affected omnicore unit suites, and `omni_snapshot.py`. The PR code remains unverified until the guest run completes.

## Commands for the linux-ci guest (run before push)

```sh
# In the existing fast-sync checkout (verify head first; reuse only if exact):
git rev-parse HEAD   # must print eaa595a74e151eb2b16645e436c698803d83d54d
# otherwise: git fetch origin muse/20261218-0830-fastsync-phase2 && git checkout eaa595a74e151eb2b16645e436c698803d83d54d
./autogen.sh
./configure
make -j"$(nproc)" src/omnicored src/test/test_omnicore
src/test/test_omnicore --run_test=omnicore_snapshot_tests --report_level=detailed
make -C src -j"$(nproc)" test/test_omnicore
src/test/test_omnicore --report_level=short
test/functional/test_runner.py omni_snapshot
```

Record pass/fail per case (with failing output verbatim) in a follow-up commit on this evidence branch; do not merge on green alone.
