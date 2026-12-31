# Omni RPC differential: mastercoin-core vs Omni Core 0.12.0.1

Status: **NOT TESTED locally** — the sandbox cannot bind loopback sockets, so
the live two-node comparison runs only in GitHub Actions
(`.github/workflows/omni-rpc-differential.yml`). CI on GitHub Actions is the
tester of record. No live result is claimed here until that workflow has run;
its JSON report is uploaded as a workflow artifact, and any difference it
finds must be added below and to the allowlist before CI can go green.

## Build runners and artifact transfer

The workflow builds each node on the runner that compiles it, because no
single runner builds both: upstream v0.12.0.1 (commit
`9f4b286d04771ecfcc672fe5396bb3045909e4da`, verified in CI) builds only on
ubuntu-22.04 (GCC 11; GCC 13 on ubuntu-24.04 fails in `net_processing.cpp`
with an incomplete `std::array` type), and mastercoin-core builds only on
ubuntu-24.04 (GCC 11 on ubuntu-22.04 fails in `omnicore/coinscache.h` with
an incomplete `Coin` type in `std::unordered_map<COutPoint, Coin>`).
Upstream source stays unmodified, and no `src/` change accommodates the old
runner.

Each build uploads its `omnicored` as an artifact together with the runtime
libraries resolved by `ldd` (excluding the glibc/libstdc++ set that
ubuntu-24.04 provides in a newer backward-compatible form), because the
harness executes only the binary path while the upstream binary needs its
22.04 Boost/Berkeley DB/libevent SONAMEs on ubuntu-24.04. The differential
job on ubuntu-24.04 downloads both artifacts, restores the executable bits,
puts both staged `lib/` directories on `LD_LIBRARY_PATH`, and smoke-tests
`omnicored --version` under that path before the live run, so a transfer
problem fails there rather than appearing as an RPC difference.

## What is compared

Harness: `test/functional/omni_rpc_differential.py`, driven by
`contrib/mastercoin/tools/run_omni_rpc_differential.sh`. It launches
unmodified Omni Core v0.12.0.1 (OmniLayer/omnicore tag `v0.12.0.1`; CI checks
out the tag and records its resolved commit SHA in the report artifact) and
mastercoin-core built from the PR head, each on regtest, and feeds both the
same scenario. Identical deterministic private keys are imported on both
nodes, so wallet-created transactions should receive identical txids; the
harness does **not** normalize txids away — a txid mismatch is recorded as a
`value` difference. Only timing fields (`confirmations`, `blocktime`,
`time`, `timereceived`) are exempt from value comparison; their types are
still compared.

Covered RPCs: `omni_getbalance`, `omni_getallbalancesforaddress`,
`omni_getallbalancesforid`, `omni_getwalletbalances`, `omni_gettransaction`,
`omni_getproperty`, `omni_listproperties`, `omni_send`, `omni_funded_send`
(whose result is re-read via `omni_gettransaction`), `omni_listtransactions`,
`omni_listblocktransactions`. The scenario creates a managed divisible
property (id 3) with grant, enable-freezing, freeze and unfreeze, and an
indivisible fixed property (id 4), so `reserved` and `frozen` fields are
exercised.

For each call the comparator checks: RPC availability, result type, key
set, value types, amount formatting (string decimals), values, and — for
invalid inputs — error codes and error messages.

## Negative tests

`omni_gettransaction` with an unknown txid and with a non-Omni (plain BTC)
txid; `omni_getproperty`/`omni_getbalance` with property id 0, negative,
unknown, and `2147483647`; `omni_send` with insufficient balance, an invalid
address, and zero/negative amounts; wrong argument types (string or number
where the other is expected). The comparator itself is tested by
`--self-test`: a deliberately mutated recorded balance, a missing key, a
value-type change, an amount-format change, and an error-code change must
each make the comparison fail.

## Differences found

None recorded yet (**NOT TESTED** live). The machine-readable list lives in
`test/functional/omni_rpc_differential_differences.json`; tolerated
differences (including intentional additive mastercoin-core fields) must
also appear in `test/functional/omni_rpc_differential_allowlist.json`, each
explained in this section. Any new, unlisted difference fails CI.

| RPC | Inputs | Omni Core 0.12.0.1 | mastercoin-core | Kind |
| --- | ------ | ------------------ | --------------- | ---- |
| — | NOT TESTED | NOT TESTED | NOT TESTED | — |

## Not tested

Live two-node execution, upstream build, and the full negative-test matrix
against real nodes are NOT TESTED until the Actions workflow runs. Only the
comparator self-test (`--self-test`, no sockets) is runnable locally.
