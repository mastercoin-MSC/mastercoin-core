# Omni Core — voantony fork (maintained line)

This is Antony Vo's maintained fork of Omni Core
(https://github.com/voantony/omnicore, upstream:
https://github.com/OmniLayer/omnicore). The names Omni / Omni Core are
unchanged; this fork renames nothing.

## Why this fork exists

Facts, as of 10 Dec 2026:

- The upstream default branch (`master`, v0.11.0) last received a commit on
  2 Jul 2021.
- The upstream `develop` branch last received a commit on 1 Dec 2023.
- Antony's upstream PRs #1323–#1329 have been open without merge since
  19 Nov 2026.

This fork carries those fixes on a maintained branch so they are usable and
reviewable in one place, while every fix remains available upstream as a
clean single-purpose PR.

## Branches

- `muse/20261210-2325-se-muse-omnicore-maintained-branch` — the maintained
  line. Base: upstream `develop`
  (9352212e81e29a9d5f0aaf22560ac901e07f7e20, 1 Dec 2023), an
  integration/staging tree on Bitcoin Core 24.1. It is NOT a tagged release.
- `muse/20261210-2325-se-muse-omnicore-maintained-branch-stable` — the
  release-compatible line, based on tag `v0.12.0.1` (25 Oct 2022), the last
  tagged release, on the Bitcoin Core 0.20 line. Only cherry-picks that
  applied cleanly and are obviously correct were kept; see the note at the
  end of this file on that branch.
- The fork's default branch is `master` (= upstream master). It is not
  changed by this work.

## Compatibility promise

No consensus changes. No feature activations. For the same block range, the
Omni Layer state and consensus hash are identical to upstream. The
maintained line carries only fixes, docs, tests, CI and build changes.
Anything consensus-adjacent goes only on a separate branch behind explicit
activation, never on this line. A per-file consensus audit accompanies this
branch (produced with the job that created it).

## Included changes (maintained line)

| Change | Upstream PR |
|---|---|
| Include `<cstdint>` in `omnicore/parsing.h` | #1325 |
| Abort startup with a clear error when an Omni database cannot be opened; only show the lock hint for LevelDB lock contention | #1327 |
| Log the Class A "BTC payment" hint only with `parser_data` | #1326 |
| Document the omnidebug log categories | #1324 |
| Document that `redeemaddress` applies only to Class B | #1323 |
| Add a page on reducing transaction fees | (docs branch, no PR) |
| Skip `omni_freedexspec.py` when compiled without BDB | #1328 |
| Handle 53-bit long double in `rounduint64_limits` | #1329 |
| Add Linux CI workflow | (ci/linux branch, no PR) |

Deliberately excluded (consensus-adjacent or behaviour-changing wallet
policy; analysis in the job's consensus audit): `omni-dust-min-relay-fee`,
`refuse-unactivated-address-types`, `sendtomany-classc-limit`.

## How fixes flow back upstream

Every fix stays a clean single-purpose PR on OmniLayer/omnicore. This fork
merges the same commits. Upstream may take them at any time; nothing here
depends on this fork being the only home of a fix.

## Reporting issues

Open an issue on this fork for fork-specific problems (branch, CI, docs),
and on OmniLayer/omnicore for protocol or upstream bugs.

## Build / test verification

(verification pending) — build and functional-test results for the exact
head of this branch are recorded in the job result that created it; this
branch was not built on the Lenovo (no native Windows build attempted).

## License

MIT, unchanged from upstream (see COPYING).

## This branch: the stable (release-compatible) line

This branch is based on tag `v0.12.0.1`, the last tagged release (Bitcoin
Core 0.20 line), not on `develop`. It is the release-compatible line: it
carries only cherry-picks of the same fixes that applied cleanly to the
0.20 tree and are obviously correct.

Applied cleanly: #1325 (`<cstdint>` in parsing.h), #1326 (Class A hint log
category), #1323 (redeemaddress Class B docs, code-help text in rpctx.cpp),
#1329 (rounduint64 long-double test), #1328 (freedexspec BDB skip, test
only), docs-reducing-fees, ci/linux.

Skipped: #1327 (LevelDB lock / database-open abort — both commits conflict
in init.cpp, dbbase.cpp/h and omnicore.cpp against the 0.20 tree) and #1324
(omnidebug docs — conflicts in init.cpp against the 0.20 tree). Both remain
on the maintained (`develop`-based) line only.
