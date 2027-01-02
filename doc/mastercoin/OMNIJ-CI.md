# OmniJ integration CI

`.github/workflows/omnij-ci.yml` builds `omnicored`/`omnicore-cli` the same
way `linux-ci.yml` does (same apt dependencies, `<cstdint>` guard, pinned
Rust stable toolchain, ccache), starts the node on regtest, and runs
[OmniLayer/OmniJ](https://github.com/OmniLayer/OmniJ)'s integration test
suite (Gradle, Spock, ConsensusJ) against it. OmniJ is an independent,
human-written check of our RPC and consensus behaviour. The workflow runs
on pull requests and pushes to `main` touching C++ node, consensus FFI,
build, pull-tester, or workflow paths, and on `workflow_dispatch`.

The job's exit status is the suite's exit status. There are no test
filters, exclusions, or `continue-on-error`: if the suite fails, the job
is red. The workflow always uploads the node's `debug.log` and
`omnicore.log` plus the Gradle HTML reports and JUnit XML results, so
the counts below can be checked after a passing run too. After the
suite, the runner script prints a JUnit XML summary (per Gradle task
and in total: tests, failures, errors and skipped, plus the class and
name of every failed or skipped test) for reporting only; it never
changes the exit status.

## Pinned OmniJ commit

OmniJ is pinned to `759e7b713830939b9d77b507895c9604bc9a381b`, the head of
OmniJ PR #280 (one commit on top of OmniJ master
`74f8ac37fe0758d30060cdd5079f27211f68a5cb`). The workflow fetches that exact
commit (falling back to `refs/pull/280/head`), verifies `git rev-parse
HEAD` against the pin, and prints the SHA in the log.

Why not OmniJ master: after omnicore PR #1341 (SendToMany Class C payload
limit), `omni_sendtomany` errors when the receiver count exceeds the
Class C OP_RETURN limit. OmniJ's two Class B SendToMany specs predated
that change and expected success (OmniJ issue #279); PR #280 updates those
two specs to expect the error, which is the correct new behaviour. If
PR #280 has merged, the pin still resolves to the same commit; moving the
pin is a deliberate follow-up, not something CI should do implicitly.

## Node flags

The runner script is `test/pull-tester/omnij-pinned-regtest.sh` (a sibling
of `omnicore-rpc-tests.sh`, which is unchanged). It mirrors OmniJ's own CI
(`regtest.yml` → `test-omni-integ-regtest.sh`):

- `bitcoin.conf` is copied from the OmniJ checkout root: `server=1`,
  `rpcallowip=127.0.0.1`, `txindex=1`, `debug=1`, `logtimestamps=1`,
  `omniseedblockfilter=0`, and under `[regtest]` `rpcport=18443` with
  `rpcauth` for user `bitcoinrpc`.
- `omnicored` flags: `-regtest -datadir=$DATADIR
  -experimental-btc-balances=1 -omnialertallowsender=any
  -omniactivationallowsender=any -addresstype=legacy
  -addresstype=p2sh-segwit -acceptnonstdtxn=1 -paytxfee=0.0001
  -minrelaytxfee=0.00001 -limitancestorcount=750 -limitdescendantcount=750`
  (plus `-daemon` so the script can stop the node cleanly).
- The suite runs as `./gradlew clean regTest --stacktrace` from the OmniJ
  checkout, on JDK 21 (OmniJ CI's matrix is Temurin 17 and 21; the
  workflow installs OpenJDK 21). OmniJ CI's `--scan` flag is skipped
  because it needs an external service.
- One retry of the Gradle invocation covers only a first attempt that
  failed before any test ran with a dependency or plugin resolution
  error (the output contains `Could not resolve`, `was not found in any
  of the following sources`, or `Plugin Repositories`, and no
  test-results XML exists; observed 19 Dec 2026, run 50525281628). If
  any test ran and failed, there is no retry and that failure is
  returned. The retry runs the full suite again via `clean`; the final
  exit status is the suite's.

Both unusual-looking flags were checked against this tree:
`-experimental-btc-balances` is defined in `src/init.cpp`, and
`-addresstype` is an `ALLOW_ANY` wallet argument (`src/wallet/init.cpp`),
so passing it twice is accepted. No OmniJ flag had to be dropped.

## First run

The first GitHub Actions run of this workflow,
[run 52783597181](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/52783597181),
ran on head `6e298adf` and passed: `omnij-regtest` succeeded in 6m21s
on the first attempt (`BUILD SUCCESSFUL` in 4m 8s, OmniJ SHA
`759e7b713830939b9d77b507895c9604bc9a381b`). `./gradlew clean regTest`
ran three test tasks (`:omnij-cli:regTest`,
`:omnij-rpc:activationRegTest` and `:omnij-rpc:regTest`) and no test
printed `FAILED`. Gradle printed no "tests completed" summary, so
that run's log gives no pass/fail/skip counts: the counts were not
printed and will be reported by the new JUnit XML summary on the next
run (and can be checked against the always-uploaded XML artifacts).

## Expected differences

This list is empty because the first run had no failures. Any OmniJ
test that fails against mastercoin-core on a later run gets an entry
here classified as one of: (a) real bug in mastercoin-core, (b) test
assumes old behavior, or (c) v2 difference, with the reason. Nothing is
excluded or skipped in the meantime — an unlisted failure keeps the
job red.

For context, the last run of the superseded draft (PR #489, 19 Dec 2026)
completed 279 tests with 3 failures and 30 skipped: the two Class B
SendToMany specs (addressed by the pinned OmniJ PR #280 above, so not
expected to recur) and "Sender does not have sufficient MSC for STO
amount + transfer fee" (`SendToOwnersTestPlanSpec.groovy:441`, balance
`0E-8` where `1.0` was expected). The STO failure has no known
classification yet; if it recurs it will be recorded here rather than
filtered out.
