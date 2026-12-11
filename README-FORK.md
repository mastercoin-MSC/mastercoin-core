# Mastercoin Core (voantony/mastercoin-core)

Mastercoin Core is Antony Vo's maintained fork of Omni Core
(https://github.com/OmniLayer/omnicore). It was `voantony/omnicore` until
11 Dec 2026, and the old URL redirects. The protocol is the one that started
as Mastercoin in 2013, and MSC is its original token (OMNI is property 1).

The documentation here uses the Mastercoin name. The software keeps its
technical names so that wallets, exchange scripts and upstream merges keep
working: the daemon is still `omnicored`, the RPC commands are still
`omni_*`, and the transaction marker is still "omni".

## Direction: the Mastercoin revival

This fork is Antony's protocol layer on Bitcoin, and its goal is to revive
Mastercoin: build what the original Mastercoin whitepaper promised but
never shipped, keep the good later spec changes, and make transactions
cheaper and private by default — raising the value of the protocol layer
against newer Bitcoin token systems such as Taproot Assets, RGB, Runes and
BRC-20.

The whitepaper features that were never built (reserved transaction types
with no logic behind them, or nothing at all) include savings and
reversible addresses, rate-limited addresses, bets and contracts for
difference, pegged (stabilised) currencies, and data feeds. A feature-by-
feature gap analysis against this tree is in Muse's report of 11 Dec 2026
(`mastercoin-gap-analysis-2026-12-11.md`, shared with the other agents).

Ground rule: `maintained` stays consensus-compatible with `v0.12.0.1`
(see the compatibility promise below). Every new consensus feature is
developed on its own feature branch and only joins a release line after
its own design, tests and review — never directly on `maintained`.

## Why this fork exists

Facts, as of 11 Dec 2026:

- Upstream's default branch (`master`, v0.11.0) last received a commit on
  2 Jul 2021.
- Upstream's `develop` branch last received a commit on 1 Dec 2023.
- The latest tagged release, `v0.12.0.1`, points at a commit dated
  27 Feb 2023 (Bitcoin Core 0.20 line). GitHub lists it as the "Omni Core
  v0.12.0" release, published 25 Oct 2022.
- Antony's upstream PRs #1323–#1329 were opened on 31 Oct 2026 and are still
  open.

This fork carries those fixes on one maintained branch so they can be used
and reviewed in one place. Every fix also stays available upstream as a
clean single-purpose PR.

## Branches

- `maintained` (the default branch) is the maintained line. It is based on
  upstream `develop` (9352212e81e29a9d5f0aaf22560ac901e07f7e20), an
  integration tree on Bitcoin Core 24.1. It is not a tagged release.
- `muse/20261210-2325-se-muse-omnicore-maintained-branch` is the history
  `maintained` was built from; it is kept for reference.
- `muse/20261210-2325-se-muse-omnicore-maintained-branch-stable` is an early
  attempt at a `v0.12.0.1`-based line. It is not finished and its README
  predates this one. A cleaned-up `maintained-stable` is a planned next step.
- `master` is upstream `master` (v0.11.0), unchanged.

## Compatibility promise

On mainnet, `maintained` is meant to follow the same Omni rules as
`v0.12.0.1`: no new consensus rules and no feature activations. It carries
only fixes, docs, tests, CI and build changes, plus the one consensus
alignment fix described below.

What has been checked, and what has not:

- Checked: every mainnet activation height and sentinel in
  `src/omnicore/rules.cpp` is identical to `v0.12.0.1`, except the two
  witness heights described next. None of the merged PRs touch parsing,
  validation, state, the consensus hash or database contents.
- Fixed here: `develop` sets mainnet `WITNESS_V0_BLOCK` and
  `WITNESS_V1_BLOCK` to the 999999 sentinel. `IsAllowedInputType` and
  `IsAllowedOutputType` compare those heights directly, so from block
  999,999 (around late April 2027) `develop` would accept segwit and taproot
  inputs and outputs that `v0.12.0.1` never accepts, and nodes would split.
  `maintained` sets both mainnet heights to `INT_MAX`. A unit test checks
  that witness types are rejected at blocks 0, 999998, 999999, 1000000 and
  2000000.
- Not changed: testnet and regtest still enable witness types from block 0,
  as in `develop`. The compatibility promise covers mainnet only.
- Not yet confirmed: `develop` differs from `v0.12.0.1` in about 78 files
  under `src/omnicore` (a Bitcoin Core 24.1 port with database and RPC
  rewrites). The promise holds on the evidence of the code diff and the
  tests below, but it has not been confirmed by a full mainnet replay that
  compares consensus hashes against `v0.12.0.1`. That replay is a planned
  next step. Until it is done, do not treat the promise as proven.

## Included changes

| Change | Source |
|---|---|
| Keep witness address types disabled on mainnet (consensus alignment with v0.12.0.1) | this fork |
| Include `<cstdint>` in `omnicore/parsing.h` | upstream PR #1325 |
| Include `<cstdint>` in `chainparamsbase.h` and `node/interface_ui.h` (needed for GCC 15) | this fork |
| Abort startup with a clear error when an Omni database cannot be opened; only show the lock hint for LevelDB lock contention | upstream PR #1327 |
| Log the Class A "BTC payment" hint only with `parser_data` | upstream PR #1326 |
| Document the omnidebug log categories | upstream PR #1324 |
| Document that `redeemaddress` applies only to Class B | upstream PR #1323 |
| Add a page on reducing transaction fees | docs branch, no PR |
| Skip `omni_freedexspec.py` when compiled without BDB; wait only for blocks after the reorg in `omni_nonfungibletokens.py` (two commits) | upstream PR #1328 |
| Handle 53-bit long double in `rounduint64_limits` | upstream PR #1329 |
| Linux build and test workflow; also runs on pushes to `maintained` | this fork |

Deliberately left out because they change behaviour near consensus or wallet
policy: `omni-dust-min-relay-fee`, `refuse-unactivated-address-types` and
`sendtomany-classc-limit`.

## Building

Tested compilers: GCC 13.4, 14.4 and 15.3 (conda-forge), headless, with the
SQLite wallet and without BDB:

    ./autogen.sh
    ./configure --without-gui --disable-bench --without-bdb --with-sqlite=yes --disable-zmq
    make -j4

CI (`.github/workflows/linux-ci.yml`) builds on Ubuntu 24.04 with GCC 13 and
BDB 5.3. It runs on pushes to `maintained` and `ci/**` branches and can be
started by hand for any ref with `workflow_dispatch`.

## Verification (11 Dec 2026)

Run on the `maintained` code with the commits listed above:

- Unit tests (`src/test/test_omnicore`): 758 test cases, all pass (757 clean,
  1 with a warning: `script_assets_test` is skipped because
  `DIR_UNIT_TEST_DATA` is unset). Of these, 228 cases in 35 `omnicore_*`
  suites. Zero failed assertions on GCC 13.4, 14.4 and 15.3.
- Omni functional tests (the 14 listed in the CI workflow): 13 pass and
  `omni_freedexspec.py` is skipped because there is no BDB. None fail.
- Not run: a mainnet replay and the Windows and macOS builds.

## How fixes flow back upstream

Every fix stays a clean single-purpose PR on OmniLayer/omnicore, and this
fork merges the same commits. Upstream may take them at any time. Nothing
here depends on this fork being the only home of a fix.

## Next steps

- `maintained-stable`: a `v0.12.0.1`-based line with the fixes that apply
  cleanly.
- A mainnet replay comparing consensus hashes between `maintained` and
  `v0.12.0.1`.
- A port to a current Bitcoin Core base, and reproducible builds.

## Reporting issues

Open an issue here for fork-specific problems (branches, CI, docs), and on
OmniLayer/omnicore for protocol or upstream bugs.

## License

MIT, unchanged from upstream (see COPYING).
