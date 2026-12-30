# OmniJ integration CI

`.github/workflows/omnij-ci.yml` builds `omnicored`/`omnicore-cli` the same
way `linux-ci.yml` does (same apt dependencies, `<cstdint>` guard, pinned
Rust stable toolchain, ccache), starts the node on regtest, and runs
[OmniLayer/OmniJ](https://github.com/OmniLayer/OmniJ)'s integration test
suite (Gradle, Spock, ConsensusJ) against it. OmniJ is an independent,
human-written check of our RPC and consensus behaviour. The workflow runs
on pull requests to `main`, pushes to `main`, and `workflow_dispatch`.

The job's exit status is the suite's exit status. There are no test
filters, exclusions, or `continue-on-error`: if the suite fails, the job
is red. On failure the workflow uploads the node's `debug.log` and
`omnicore.log` plus the Gradle HTML reports and JUnit XML results.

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
- One retry of the Gradle invocation covers transient Gradle Plugin
  Portal resolution failures (observed 19 Dec 2025, run 50525281628,
  before any test ran). The retry runs the full suite again via `clean`;
  its final exit status is the job's.

Both unusual-looking flags were checked against this tree:
`-experimental-btc-balances` is defined in `src/init.cpp`, and
`-addresstype` is an `ALLOW_ANY` wallet argument (`src/wallet/init.cpp`),
so passing it twice is accepted. No OmniJ flag had to be dropped.

## Expected differences

This list is currently empty. It will be filled from the first GitHub
Actions run of this workflow: any OmniJ test that fails against
mastercoin-core gets an entry here with its classification (expected
protocol change, known upstream bug, environment difference, or real
regression) and the reason. Nothing is excluded or skipped in the
meantime — an unlisted failure keeps the job red.

For context, the last run of the superseded draft (PR #489, 19 Dec 2025)
completed 279 tests with 3 failures and 30 skipped: the two Class B
SendToMany specs (addressed by the pinned OmniJ PR #280 above, so not
expected to recur) and "Sender does not have sufficient MSC for STO
amount + transfer fee" (`SendToOwnersTestPlanSpec.groovy:441`, balance
`0E-8` where `1.0` was expected). The STO failure has no known
classification yet; if it recurs it will be recorded here rather than
filtered out.
