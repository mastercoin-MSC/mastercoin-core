# PR #492 QA Evidence Pack — Nightly scheduled workflow

**PR:** [mastercoin-MSC/mastercoin-core#492](https://github.com/mastercoin-MSC/mastercoin-core/pull/492)  
**Title:** ci: nightly scheduled workflow (full suite, flake hunt, repo hygiene)  
**Branch pinned:** `muse/20261219-0429-nightly-ci` head `d689c14a1e09ac15b92f612f26ec0938ce931103` (detached HEAD, scratch clone, Stage 0 node untouched)  
**QA pack branch:** `muse/20261219-1721-492-qa-pack` (this file) — draft PR, DCO-signed, evidence only.  
**Repo at QA:** `main` `704abf7`, PR base `ba4258b`.  
**Date:** 2026-12-19. Evidence inspected from raw file ` .github/workflows/nightly.yml` at the pinned head, not from PR description alone.

---

## Verdict — plain top line

> **NO — the workflow as written would NOT do what the PR claims. It is blocked by one YAML / shell defect in the `Build` step of both heavy jobs. The `hygiene` job is sound and would run green; `full-suite` and `flake-hunt` would fail immediately at `Build` before any test runs, so the nightly full-suite baseline and the flake hunt would never execute.**

If the two-line `run: |` fix is applied, the rest of the workflow matches the PR claims (triggers, job graph, timeouts, artifacts, flake list, hygiene commands). Remaining notes are version drift and cost, not correctness blockers. Details below.

---

## 1. What was checked (method)

Checked at pinned head `d689c14` in a scratch clone (`_scratch_492/`, detached HEAD). No changes to the workflow, no merge, no enablement (Antony's gate class — evidence only).

- Parsed `.github/workflows/nightly.yml` with Ruby `YAML.load_file` — **YAML OK** (`true` key for `on:` is normal YAML 1.1 → `true`).
- Extracted every `run:` scalar and passed each through `bash -n`.
- Compared build steps line-by-line against `.github/workflows/linux-ci.yml` (the PR claims a mirror).
- Audited triggers, `permissions:`, `concurrency:`, `timeout-minutes:`, `retention-days:`, `uses:` pins, secrets, and `needs:` graph.
- Ran the hygiene commands locally: `python3 -m unittest discover` + `check_doc_links.py doc/mastercoin`.
- Confirmed the 10-fix claim by running the checker against `ba4258b` vs `d689c14`.
- `actionlint` — **not installed on seat** (`command not found`), so that check remains **unverified** — matches the PR's own caveat.

---

## 2. Workflow YAML — file facts (not description)

File: `.github/workflows/nightly.yml`, 242 lines, 3 jobs, 0 `needs:` (all parallel).

### 2.1 Triggers — **correct as claimed**

```yaml
on:
  schedule:
    - cron: '17 6 * * *'   # 06:17 UTC daily — claimed "17 6 * * *", confirmed
  workflow_dispatch:
    inputs:
      ref:
        description: 'Branch, tag or commit to test ...'
        required: false
        default: ''
```

- `schedule` exists — this is the **first** scheduled workflow in the repo (`grep -rn schedule: .github/workflows/` returns only `nightly.yml`). Claim verified.
- `workflow_dispatch` with optional `ref` input — present. All three `Checkout` steps honour it: `ref: ${{ inputs.ref || github.ref }}` (lines 52, 125, 213) and `run-name: "Nightly: ${{ inputs.ref || github.ref_name }}"` (line 21). Pattern matches `linux-ci.yml`.
- Scheduled runs use default branch only (GitHub semantics); manual `ref` is the only way to exercise a PR branch — header comment states this correctly.

### 2.2 Permissions — **least-privilege, correct**

```yaml
permissions:
  contents: read
```

Top-level `contents: read` only. No `secrets.*`, no `GITHUB_TOKEN`, no `id-token:`, no `issues:`, no `pull-requests:`, no `pull_request_target`. Matches every other workflow except `release.yml` (`contents: write`). **No over-broad permissions.**

### 2.3 Job graph — 3 jobs, no dependencies

| Job | `runs-on` | `timeout-minutes` | Build? | Claimed behaviour | In file? |
|---|---|---|---|---|---|
| `full-suite` | `ubuntu-24.04` | **150** | Yes | deps + `<cstdint>` + ccache + configure + `make check` + full `omni_*.py` suite | Yes (lines 43–114) |
| `flake-hunt` | `ubuntu-24.04` | **180** | Yes | 5× repeats of `FLAKE_TESTS` (`omni_nonfungibletokens.py`) | Yes (lines 116–205) |
| `hygiene` | `ubuntu-24.04` | **15** | No | contrib tools tests + link scan | Yes (lines 207–242) |

- No `needs:` — all three run in parallel. Wall clock is `max(150, 180, 15)` = 180 min, runner-minutes is `150+180+15 = 345` per scheduled run.
- `full-suite` does mirror `linux-ci.yml` step-for-step: same deps string, same `<cstdint>` guard (`grep -q '#include <cstdint>'` → `sed` fallback), same `CCACHE_DIR`/`CCACHE_MAXSIZE: 1G`, same `configure --without-gui --disable-bench --with-incompatible-bdb CC="ccache gcc" CXX="ccache g++"`, same `make -j"$(nproc)"` + `make -j"$(nproc)" check`, same `mapfile -t OMNI_TESTS …; test_runner.py -j"$(nproc)" --combinedlogslen=200 "${OMNI_TESTS[@]}"`. **Mirror claim holds** for the steps that run (modulo the defect below and version drift).
- `flake-hunt` repeats each test in `FLAKE_TESTS` ×5 (`FLAKE_REPETITIONS=5`), logs `Flake hunt PASS/FAILED: <test> repetition <i>/5`, writes `nightly-logs/flake-<test>-rep<i>.log`, and `exit 1` if any repetition fails. **Matches PR table row**, including the "one line to add a test" UX. Currently exactly one entry: `omni_nonfungibletokens.py` (issue #476 holderdata assertion).
- `hygiene` runs verbatim what the PR table says: `python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py'` and `python3 contrib/mastercoin/tools/check_doc_links.py doc/mastercoin`.

### 2.4 Timeouts — present on all jobs

`full-suite: 150`, `flake-hunt: 180`, `hygiene: 15`. `full-suite` 150 is identical to `linux-ci.yml` 150. `flake-hunt` 180 is a new bound but reasonable for 5 sequential runs of a single functional test. `hygiene` 15 is ample (local run: 104 tests in 1.65 s). No job lacks a timeout → no unbounded runaway.

### 2.5 Concurrency

```yaml
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: false
```

`cancel-in-progress: false` means a slow nightly is never cancelled by a later manual dispatch on the same ref — it queues. This is intentional for a nightly baseline (you don't want it flapping), but note that `linux-ci.yml` *does* cancel on non-main branches. Net effect: minimal queueing risk (one cron/day), not a cost concern.

### 2.6 Artifacts — correct, unique names, 14-day retention

- `nightly-full-suite-logs` / `nightly-flake-hunt-logs` / `nightly-hygiene-logs`, each `retention-days: 14`, each `if: always()` → logs survive failure. Paths are `nightly-logs/` (full-suite, flake-hunt) and `nightly-logs/` (hygiene). Names are unique per job, so no collision. Claim verified.

---

## 3. Blocker — `Build` step YAML defect (both heavy jobs)

### 3.1 What the file says

`.github/workflows/nightly.yml` lines 90–91 and 163–164 (identical in both jobs):

```yaml
      - name: Build
        run: mkdir -p nightly-logs
          make -j"$(nproc)" 2>&1 | tee nightly-logs/build.log
```

**Missing the block scalar `|`**. Every other multi-line `run:` in the file uses `run: |`. These two do not.

### 3.2 What YAML parses it as

Ruby `YAML.load_file` returns a **single scalar**, not a two-line script:

```
full-suite Build run scalar: "mkdir -p nightly-logs make -j\"$(nproc)\" 2>&1 | tee nightly-logs/build.log"
flake-hunt Build run scalar: "mkdir -p nightly-logs make -j\"$(nproc)\" 2>&1 | tee nightly-logs/build.log"
```

So the action runs one shell line: `mkdir -p nightly-logs make -j"$(nproc)" 2>&1 | tee nightly-logs/build.log`.

`bash -n` on that scalar passes (it's syntactically valid shell — that's why it slipped past `bash -n`), but *execution* fails: `mkdir -p` creates directories literally named `make`, `-j`, `$(nproc)`-expanded value, etc., and `make` is never invoked (the `| tee` attaches to `mkdir`). Local reproduction on macOS (no `nproc`):

```
/tmp/x.sh: line 1: nproc: command not found
tee: nightly-logs/build.log: No such file or directory
```

On `ubuntu-24.04` (`nproc` exists) it would not error on `nproc`, but it still never runs `make`; it creates junk directories and `tee` fails on the wrong path. The job then fails at `Build` and never reaches `make check` / functional tests / flake loop.

### 3.3 Consequence

- `full-suite`: **never builds, never tests**. Daily main baseline claim fails.
- `flake-hunt`: **never builds, never hunts**. #476 flake remains unhunted.
- `hygiene`: **unaffected** — its `run:` blocks all use `run: |` and both commands pass locally (see §4).

This is exactly the `actionlint`-would-have-caught class the PR flags as unverified. `YAML OK` + `bash -n OK` do not catch it because both check syntax, not scalar intent. The fix is `run: |` + indent the `make` line (two lines), or fold into the previous `Configure` block. Not applied here — evidence only.

All other `run:` scalars (15 of 17) pass `bash -n`; the two `Build` scalars also pass `bash -n` but are semantically wrong, as shown above.

---

## 4. Hygiene & link-checker verification (runs green)

### 4.1 Contrib tools discovery — passes

```
Ran 104 tests in 1.650s
OK (skipped=2)
```

Matches PR claim (`104 tests incl. the 3 new ones, 2 skipped`). The 3 new tests are in `contrib/mastercoin/tools/tests/test_check_doc_links.py` (38 lines): slug, resolving/broken links, and setext-anchor pass.

### 4.2 Link checker — passes after fix, 10 broken before

- With PR fix: `check_doc_links: all relative links under doc/mastercoin resolve` (exit 0).  
- With `ba4258b` version of `doc/mastercoin/design/SHIELDED-CONSENSUS-POOL.md` (restored temporarily):

```
ERROR ...design/SHIELDED-CONSENSUS-POOL.md: broken relative link 'BITVM-BRIDGE.md' (no such file)
ERROR ... 'BITVM-WATCHER-DESIGN.md' (no such file)
ERROR ... 'PRIVACY-FOUNDATION.md' (no such file) ×3
ERROR ... 'POC-MEASUREMENTS.md' (no such file)
ERROR ... 'MASTERCOIN-SPEC.md' (no such file) ×3
ERROR ... 'FEES.md' (no such file)
check_doc_links: 10 broken relative link(s) under doc/mastercoin (exit 1)
```

PR fixes all 10 by adding `../` prefix (targets live in `doc/mastercoin/`, not `doc/mastercoin/design/`). Count verified. `check_doc_links.py` is 134 lines, stdlib-only (`os`, `re`, `sys`, `pathlib`, `urllib.parse`), handles ATX + setext headings, fenced/inline-code correctly. No third-party deps.

`hygiene` job would be green on the pinned head.

---

## 5. Risk assessment

| # | Area | Finding | Severity |
|---|---|---|---|
| R1 | Permissions | `contents: read` only, no secrets, no `pull_request_target`, no token exfil paths. Matches repo baseline. | **None** |
| R2 | Actions pinning | All `uses:` are **tag-pinned**, not SHA-pinned (`actions/checkout@v4`, `actions/cache@v4`, `actions/upload-artifact@v4`). This is the **repo-wide convention** (no workflow SHA-pins), so nightly is not an outlier. Official `actions/*` org only — no third-party runner market or untrusted actor. | **Low** (tag-pinned official actions, conventional) |
| R3 | Version drift | Nightly uses `checkout@v4`/`cache@v4`/`upload-artifact@v4`, while the rest of the repo at `d689c14` uses `checkout@v7`, `cache@v6`, `upload-artifact@v7` (7× `checkout@v7`, 7× `cache@v6`, 5× `upload-artifact@v7` vs nightly's 3× `v4`). PR says "mirror existing workflows (`…@v4`)" but at head **existing is `v7`/`v6`**. No functional break, but nightly is 3 majors behind — maintenance drift to align. | **Low** (align to `v7`/`v6` on next touch; not a merge blocker) |
| R4 | Cost / runaway | Two heavy jobs in parallel, `timeout-minutes` 150+180. Worst case 345 runner-min/day + manual re-runs. Finite, bounded, and (`cancel-in-progress: false`) won't queue excessively. ccache key `ccache-${{ runner.os }}-${{ github.run_id }}` (run-scoped) with `restore-keys` fallback mirrors `linux-ci.yml` — cache still restores via fallback; key churn is inherited, not new. No infinite loop. | **Low** |
| R5 | `flake-hunt` without `-j` | Full-suite passes `-j"$(nproc)"` to `test_runner.py`; flake-hunt omits `-j`, so its 5× sequential single-test runs are single-threaded. Correct for hunt stability (parallel would muddy flake signal) but slower — covered by the 180-min timeout. | **Info** |
| R6 | Hygiene `python3-cryptography` install | `hygiene` installs `python3-cryptography`, but `grep` shows no `contrib/mastercoin/tools/` or `tests/` file imports it (only `contrib/mastercoin/poc/` does, not exercised by hygiene). Harmless — may be cargo-cult from an earlier draft. | **Info** |

No secrets exposure, no over-broad permissions, no fork-trigger (`pull_request_target` absent), no dynamic `ref` injection beyond the documented `inputs.ref` (user-supplied ref is passed to `checkout` only, not eval'd in shell).

---

## 6. Claim-by-claim verdict

| PR claim | Verdict |
|---|---|
| First scheduled workflow, cron `17 6 * * *` + `workflow_dispatch` | **Confirmed** — first `schedule:` in repo, cron exact, dispatch + `ref` input present |
| `full-suite` mirrors `linux-ci.yml` (deps, `<cstdint>`, ccache, configure, build) then `make check` + full `omni_*.py` | **Confirmed except `Build` is broken** (§3) — steps exist verbatim, but `Build` never runs `make` |
| `flake-hunt` 5× per `FLAKE_TESTS`, fails if any rep fails, per-rep logs, one-line to add | **Confirmed except `Build` broken** (§3) — loop, `FLAKE_TESTS=(omni_nonfungibletokens.py)`, `overall=1` + `exit 1`, per-rep logs all present |
| `hygiene`: contrib tests + link scan, no build | **Confirmed** — both commands present, both pass locally (104 tests OK, links clean) |
| Artifacts `nightly-*-logs`, 14-day retention | **Confirmed** — 3 unique names, `retention-days: 14`, `if: always()` |
| Action versions mirror existing (`checkout@v4` etc.) | **Drift** — repo uses `v7`/`v6`; nightly is `v4` (R3) |
| `actionlint` unverified, `bash -n` + Ruby YAML OK | **Confirmed** — `YAML OK`, all `run:` pass `bash -n`, `actionlint` not installed; the §3 defect passes both checks (syntax, not semantics) |
| 10 broken links fixed in `SHIELDED-CONSENSUS-POOL.md` | **Confirmed** — 10 errors before, 0 after (§4.2) |
| 104 tests incl. 3 new, 2 skipped; link checker clean | **Confirmed** — reproduced locally |

---

## 7. What Antony's gate needs

- The workflow file must not be edited by this pack. The **one fix** needed before this workflow does its job is `run: |` on the two `Build` steps (or equivalent). That's a two-line change in `nightly.yml` at lines 90 and 163.
- After that fix, re-run `workflow_dispatch` from the PR branch and report the result (handoff note already promises this).
- Optional alignment: bump `actions/checkout`→`v7`, `actions/cache`→`v6`, `actions/upload-artifact`→`v7` to match `linux-ci.yml` etc., so nightly doesn't drift from the blessed pins.

This pack is evidence only. No workflow edit, no merge, no enablement. DCO-signed commit.

---

## Appendix — evidence commands (reproducible)

```sh
# Pinned head
git rev-parse HEAD  # d689c14a1e09ac15b92f612f26ec0938ce931103 (detached, scratch clone)

# YAML parse
ruby -ryaml -e "YAML.load_file('.github/workflows/nightly.yml'); puts 'YAML OK'"  # YAML OK

# Every run: through bash -n (17 steps: 15 OK, 2 Build scalars also "OK" but semantically wrong — see §3)
# ruby -ryaml extraction loop → "ALL bash -n OK"

# Hygiene
python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py' -v
# Ran 104 tests in 1.650s / OK (skipped=2)

python3 contrib/mastercoin/tools/check_doc_links.py doc/mastercoin
# with fix: "all relative links under doc/mastercoin resolve"
# with ba4258b SHIELDED-CONSENSUS-POOL.md: "10 broken relative link(s)"

# Pins / permissions
grep -n "uses:" .github/workflows/*.yml
grep -A1 "permissions:" .github/workflows/*.yml
grep -rn "secrets\.\|pull_request_target" .github/workflows/  # empty

# Build defect — parsed scalar
ruby -ryaml -e "p YAML.load_file('.github/workflows/nightly.yml')['jobs']['full-suite']['steps'].find{|s| s['name']=='Build'}['run']"
# "mkdir -p nightly-logs make -j\"$(nproc)\" 2>&1 | tee nightly-logs/build.log"  ← single-line, not a script
```

Branch: `muse/20261219-1721-492-qa-pack` → draft PR to `main`.  
Files changed by this pack: `doc/mastercoin/evidence/PR492-QA-PACK.md` only.
