---
name: verify-mastercoin
description: Drive Mastercoin Core on isolated omnicored regtest through omnicore-cli, with mastercoin-desktop and the Rust CLIs where a journey needs them. Use when proving a change on the real node and wallet, mapping issue/send, msc1 receive/pay, MetaDEx trade, shielded peg-in/transfer/peg-out, or an atomic swap.
---

# Verify Mastercoin

Primary surface: a real `omnicored` on isolated `-regtest`, driven through `omnicore-cli`. Secondary surfaces: `mastercoin-desktop` (loopback UI/API), `mastercoin-shielded-*`, `mastercoin-swap`, and `mcpt-gen`. Read [features/README.md](features/README.md) before driving.

This skill is for agents. Commands are literal. Regtest only: no public-network broadcasts, no real funds, no reused seeds.

## Launch

Build once if the matching binaries are missing. Reuse a prebuilt `omnicored` / `omnicore-cli` only when `omnicore-cli -regtest getnetworkinfo` reports this tree's Omni version. Otherwise:

```sh
./autogen.sh
./configure --without-gui --disable-bench --with-incompatible-bdb
make -j"$(nproc)"
cargo build --release --locked --manifest-path rust/Cargo.toml \
  -p mastercoin-tx -p mastercoin-issuer -p mastercoin-desktop \
  -p mastercoin-swap -p mastercoin-shielded -p mastercoin-private-sender --bins
```

C++ `make` also builds `rust/crates/mastercoin-consensus-ffi` into `omnicored`. Wallet support must be enabled (`ENABLE_WALLET`).

Start one isolated instance (empty datadir, loopback RPC, 110 mature blocks):

```sh
export VERIFY_MASTERCOIN_RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
export VERIFY_MASTERCOIN_EVIDENCE="/tmp/verify-mastercoin-evidence/${VERIFY_MASTERCOIN_RUN_ID}"
.cursor/skills/verify-mastercoin/scripts/verify-mastercoin launch --id default
```

Ready means `getblockchaininfo.chain == "regtest"`, height ≥ 110, `omni_getinfo.block` equals that height, and a wallet is loaded. The helper writes `/tmp/verify-mastercoin/<id>/state.json`. `--id` must be a single path segment matching `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`.

Two instances side by side:

```sh
.cursor/skills/verify-mastercoin/scripts/verify-mastercoin dual
```

Each instance gets its own datadir, RPC port, P2P port, and pid. Never drive a node this run did not start.

Teardown of one instance is `cleanup --id <id>`. Full teardown is `cleanup`. See Cleanup.

## Doctor

```sh
.cursor/skills/verify-mastercoin/scripts/verify-mastercoin doctor --id default
```

Read-only. Requires: launched pid alive and still matching the recorded `/proc` identity (`-datadir` / `-rpcport`, plus starttime when recorded), chain `regtest`, height ≥ 110, Omni height matches, RPC port owned by the launched pid (when `ss` can see it), `omni_getinfo` answers. Run doctor first whenever anything looks off. Refuse a shared or foreign node.

## Drive

Harness: `.cursor/skills/verify-mastercoin/scripts/verify-mastercoin`. It shells out to `src/omnicore-cli -regtest -datadir=… -rpcport=…` and, where needed, the Rust daemons.

```sh
.cursor/skills/verify-mastercoin/scripts/verify-mastercoin drive issue-and-send --id default
.cursor/skills/verify-mastercoin/scripts/verify-mastercoin drive msc1-receive-pay --id default
.cursor/skills/verify-mastercoin/scripts/verify-mastercoin drive metadex-trade --id default
.cursor/skills/verify-mastercoin/scripts/verify-mastercoin drive shielded --id default
.cursor/skills/verify-mastercoin/scripts/verify-mastercoin drive atomic-swap --id default
.cursor/skills/verify-mastercoin/scripts/verify-mastercoin run-all --id default
```

Direct CLI form (same node the helper launched):

```sh
src/omnicore-cli -regtest -datadir=<datadir> -rpcport=<rpcport> \
  -rpcuser=<user> -rpcpassword=<pass> omni_getbalance <addr> 1
```

Property ID 1 is MSC. Seed MSC on a fresh regtest chain by paying the Exodus crowdsale address `moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP`, then mining one block. Use legacy addresses for Omni holders. After `generatetoaddress`, call `syncwithvalidationinterfacequeue` before reading `omni_*` state.

Do not call `omni_sendactivation`. Do not set an activation height. FEATURE_TRADEALLPAIRS is `NEVER_ACTIVATED_BLOCK` on regtest, so a MetaDEx pair must include MSC.

Journey recipes live in `features/`. Drive every mapped journey when proving a release candidate; a single convenient path is incomplete.

## Evidence

Proof artifacts go under `$VERIFY_MASTERCOIN_EVIDENCE` (default `/tmp/verify-mastercoin-evidence/<run-id>/`). Cleanup never deletes that directory.

Standards:

- Exercise the real user path: `omnicore-cli` / wallet HTTP / `mastercoin-swap`, not test-only setters.
- Capture the action and the resulting state (`omni_gettransaction`, `omni_getbalance`, wallet `/wallet/balance`).
- CLI proof keeps command, stdout, stderr, and exit code (`cli/*.json`). The helper redacts `-rpcpassword=` and the per-run RPC password before writing those files.
- Mutation proof includes a second read of the stored balance.
- Record the journey id with every artifact.
- Mocks only at a production boundary that already isolates an external system. This skill does not mock `omnicored`.
- A dry-run (`mastercoin-tx` without `--broadcast`, `taker-swap` without RPC flags) is not a settled trade. Observe chain or pool state.

## Cleanup

```sh
.cursor/skills/verify-mastercoin/scripts/verify-mastercoin cleanup --id default
.cursor/skills/verify-mastercoin/scripts/verify-mastercoin cleanup
```

Kills only pids recorded in that instance's `state.json` (node first-class children, then `omnicored`) after re-checking `/proc` identity so a reused pid is left alone. Never `killall omnicored`. Removes `/tmp/verify-mastercoin/<id>/`. Leaves `$VERIFY_MASTERCOIN_EVIDENCE` in place. After cleanup, confirm the evidence files still exist.

## Helpers

The helper is executable. Invocation is shown above. Subcommands: `launch`, `doctor`, `drive <journey>`, `run-all`, `dual`, `cleanup`. Stdlib regression tests: `python3 .cursor/skills/verify-mastercoin/scripts/test_verify_mastercoin.py`.

If `omnicored` is missing, the helper prints the build line and exits. If a journey's precondition is missing, the journey fails; do not weaken it.

Maintenance: `/maintain-verification-skill`.
