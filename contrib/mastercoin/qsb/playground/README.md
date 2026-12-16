# PQB signet playground: operator notes

This folder runs the **block producer side** of the PQB signet playground: a custom
Mastercoin signet that accepts nonstandard transactions, so bare Config A QSB spends
(~9.78 KB, consensus-valid but nonstandard, see [#65 runbook](../../../../doc/mastercoin/QSB-SIGNET-MILESTONE-65.md))
can be mined. The stranger's walkthrough is [doc/mastercoin/PQB-PLAYGROUND.md](../../../../doc/mastercoin/PQB-PLAYGROUND.md).

Signet only. No real BTC. Nothing here is deployed; going public needs the maintainer's yes.

| file | what it does |
|---|---|
| `signet_up.sh` | `init` (signing key + node.conf), `start`, `mine [N]`, `faucet-send`, `join-config`, `status`, `stop` |
| `faucet.py` | small HTTP faucet (127.0.0.1:8124 by default), rate-limited, pays from the node's `faucet` wallet |
| `esplora_sync.py` | user side: pull blocks from the explorer API into a local node (`submitblock`), and `POST /tx` |
| `cloudflared-config.example.yml` | tunnel template: explorer, explorer API and faucet over HTTPS; never RPC |
| `playground.env.example` | optional overrides |
| `test_playground.py` | unit tests (no node, no network) |

## Key handling

- `signet_up.sh init` starts a throwaway regtest node that shares `-walletdir` with the
  signet node, has the **node's own wallet** create the block-signing key (`createwallet signer`),
  reads back only the **public** key, and builds the 1-of-1 challenge
  `OP_1 <pubkey> OP_1 OP_CHECKMULTISIG` (`5121<pubkey>51ae`).
- The private key stays in `$PG_HOME/wallets/signer` (mode 700) on the host. The script
  never calls `dumpprivkey`, `dumpwallet`, `listdescriptors`, `importprivkey` or `backupwallet`
  (they are on a deny list), never prints key material and never turns on shell tracing.
- The miner signs block PSBTs with `walletprocesspsbt` on that wallet; only the block
  signature leaves it.
- The signer wallet is unencrypted so the miner can sign unattended. Protect the host.
  If the key is lost the chain just stops; start a new chain with a new `PG_HOME` and
  publish the new challenge. Backups, if any, are the host owner's own step; no tool or
  agent copies the wallet off the host.

## Running it

```sh
# 1. Build (see doc/build-unix.md). You need mastercoind/omnicored, mastercoin-cli and bitcoin-util in src/.
# 2. Create the signing key and node.conf (once per chain):
contrib/mastercoin/qsb/playground/signet_up.sh init
# 3. Start the producer node:
contrib/mastercoin/qsb/playground/signet_up.sh start
# On the live playground, ongoing block production is handled by the miner
# service (pqb-miner.service), which mines one block about every 10 minutes.
# Do not start a second manual miner (signet_up.sh mine) while that service runs.
# 4. Faucet:
CLI="src/mastercoin-cli -datadir=$HOME/.mastercoin-pqb-playground/node -conf=$HOME/.mastercoin-pqb-playground/node/node.conf"
python3 contrib/mastercoin/qsb/playground/faucet.py --cli "$CLI" --state ~/.mastercoin-pqb-playground/faucet-state.json serve
# 5. Public config for users:
contrib/mastercoin/qsb/playground/signet_up.sh join-config
```

Two things that look like faults but are not:

- The "ready" count reported by `qsbpoolstatus` can flicker between 0 and 5 while
  the pregenerated pool refills. A momentary 0 does not mean the pool is broken;
  wait and check again.
- The faucet allows one claim per client IP per day, and every request made
  locally on the host shows up as 127.0.0.1, so all local claims share that one
  daily allowance. Testing locally more than once a day will hit the limit;
  that is expected, not a faucet fault.

The script refuses `PG_NETWORK` other than `signet`, refuses `-main`/`-testnet`/`-chain=...`
arguments, refuses a node.conf without `signetchallenge` (which would join the global signet),
and stops the node if it reports any chain other than `signet`.

`contrib/signet/miner` is in the tree and is used directly. If you run this outside the
repo, the equivalent is the explicit pipeline in [contrib/signet/README.md](../../../signet/README.md)
(`getblocktemplate | miner genpsbt | walletprocesspsbt | miner solvepsbt | submitblock`).

## Ports

| port | service | exposure |
|---|---|---|
| 38332 | node RPC | **127.0.0.1 only. Never tunnelled, never forwarded.** |
| 38333 | node P2P | 127.0.0.1 by default. Not needed by strangers (they sync over HTTPS). |
| 3002 | electrs REST (esplora API) | 127.0.0.1, published through the tunnel |
| 5000 | esplora web UI | 127.0.0.1, published through the tunnel |
| 8124 | faucet | 127.0.0.1, published through the tunnel |

## Explorer (placeholder, not deployed)

The stranger path depends on an **esplora-compatible REST API**, because it needs
`GET /block-height/:h`, `GET /block/:hash/raw` and `POST /tx`.

Recommended: **Blockstream esplora** = [Blockstream/electrs](https://github.com/Blockstream/electrs)
(REST API) + the [esplora](https://github.com/Blockstream/esplora) static web UI.
Sketch, to be verified by a build job before anyone relies on it:

```sh
electrs --network signet --daemon-dir $HOME/.mastercoin-pqb-playground/node \
  --daemon-rpc-addr 127.0.0.1:38332 --cookie <cookie-path-or-user:pass> \
  --jsonrpc-import --http-addr 127.0.0.1:3002 --db-dir $HOME/.mastercoin-pqb-playground/electrs
```

Open points to check: a custom signet has its own network magic (`signet_up.sh status` prints
it); `--jsonrpc-import` reads blocks over RPC instead of `blk*.dat`, which avoids magic
mismatch in the block-file reader. If that is not enough, a fork with custom signet magic
support is needed. mempool.space self-hosted is the heavier alternative (its backend still
needs an electrs plus MariaDB) and is better looking; esplora is the smaller first step.
The choice is the maintainer's.

## Hosting on vo-lenovo behind a Cloudflare Tunnel (template only)

**Hostnames (interim, approved):** `signet.antonyvo.com` (explorer UI), `signet-api.antonyvo.com`
(explorer API) and `faucet.antonyvo.com`. mastercoin.org is not on the Cloudflare account yet, so the
hostnames move to `signet.` / `signet-api.` / `faucet.mastercoin.org` later. Creating the tunnel or DNS
records, and any public exposure, waits for the maintainer's final go.

**Always-on, low priority:** the maintainer approved running the node, explorer and tunnel on
vo-lenovo around the clock, at low priority, tunnel-only, with the GPU going to OCV jobs first
(none of these services uses the GPU).

Chosen direction: run on vo-lenovo and publish only HTTPS through a Cloudflare Tunnel,
so the home IP stays hidden and no inbound port is opened.

- **Node, miner, faucet, electrs: run in WSL2 (Ubuntu).** mastercoind and electrs are
  built and tested on Linux; WSL2 forwards `localhost` to Windows by default, so a
  Windows `cloudflared` can reach `127.0.0.1:3002/5000/8124`. Keep the repo and `PG_HOME`
  on the WSL filesystem (`~/...`), not `/mnt/c`, for speed and permissions.
- **cloudflared:** Windows service or inside WSL; either works. Use
  `cloudflared-config.example.yml`. Steps, for when the maintainer says go:
  `cloudflared tunnel login` (Cloudflare account, domain on Cloudflare) →
  `cloudflared tunnel create pqb-playground` → `cloudflared tunnel route dns pqb-playground <hostname>` (signet / signet-api / faucet .antonyvo.com)
  for each hostname → fill the config → `cloudflared service install`.
- **Keep WSL running:** WSL2 shuts its VM down when idle. Start the stack from a
  Windows logon task (`wsl -d Ubuntu -- bash -lc '...'`) or similar; vo-lenovo already
  stays awake on AC power.
- **Faucet behind Cloudflare:** run `faucet.py serve --trust-cf-header` so limits apply per
  visitor (`CF-Connecting-IP`). Optional extra: a Cloudflare rate-limiting rule or
  Turnstile on the faucet hostname.
- **P2P for advanced users (later, optional):** a tunnel can carry raw TCP only to clients
  running `cloudflared access tcp`; that is an extra decision. Default: no P2P exposure.

## Disk and uptime

- Chain: an empty signet block is a few hundred bytes; at ~10-minute blocks that is about
  52,600 blocks a year, well under 1 GB a year unless the chain is spammed. Each QSB spend
  is ~10 KB.
- Build tree with objects: several GB. electrs index: small for this chain.
- Budget **~15 GB** free on the WSL disk for build + node + electrs + logs.
- Uptime: a stopped miner only pauses the chain (no data loss); strangers wait for the next block.
