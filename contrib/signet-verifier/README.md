# Public Signet verifier

Source of the Mastercoin public Signet verifier: a web UI, a read-only JSON API, and a Signet faucet, served by one Python 3 process with the standard library only.

It reads two loopback nodes:

- a Bitcoin Core node on public default Signet, for block and transaction data
- a Mastercoin Core node on the same Signet, for Omni state and the MCPT shielded-transfer consensus log

Transaction lookups that the local Bitcoin node cannot answer without `-txindex`, and address history, come from the public mempool.space Signet API.

## Configuration

Deployment paths, ports and the faucet wallet name are read from the environment. The defaults are placeholders, not a deployment.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SIGNET_BTC_CLI` | `bitcoin-cli` | Bitcoin Core CLI, used only as a fallback label path |
| `SIGNET_BTC_DATADIR` | `~/.bitcoin` | Bitcoin Core Signet datadir |
| `SIGNET_BTC_RPCPORT` | `38332` | Bitcoin Core Signet RPC port |
| `SIGNET_BTC_COOKIE` | `<SIGNET_BTC_DATADIR>/signet/.cookie` | Bitcoin Core RPC cookie |
| `SIGNET_MC_CLI` | `mastercoin-cli` | Mastercoin Core CLI |
| `SIGNET_MC_DATADIR` | `~/.mastercoin-signet-verifier` | Mastercoin Core Signet datadir |
| `SIGNET_MC_RPCPORT` | `38332` | Mastercoin Core Signet RPC port |
| `SIGNET_MC_COOKIE` | `<SIGNET_MC_DATADIR>/signet/.cookie` | Mastercoin Core RPC cookie |
| `SIGNET_VERIFIER_STATE_DIR` | directory of `verifier.py` | faucet state and the consensus log snapshot |
| `SIGNET_FAUCET_WALLET` | `signet-faucet` | Bitcoin Core wallet the faucet pays from |
| `SIGNET_FAUCET_REFILL_ADDRESS` | auto (`faucet-refill` label) | optional explicit public Signet `tb1…` address displayed for community refills |
| `SIGNET_UI_PORT`, `SIGNET_API_PORT`, `SIGNET_FAUCET_PORT` | `5000`, `3002`, `8124` | loopback listen ports |
| `MC_BUILD_LABEL` | `Mastercoin Core #767 (8c2d808e4d)` | build label shown in status output |

RPC authentication uses the node cookie files. No credentials are stored in this source.

## Behaviour worth knowing

- `synced` in `/summary` and `/health` means the Mastercoin node is not in initial block download and is within 2 blocks of the Bitcoin Signet tip reported by the local Bitcoin Core node. `blocks_behind_tip` and `signet_tip` are reported alongside it. If the Bitcoin tip cannot be read, `synced` is false.
- Mastercoin private receive addresses (`smsc1`, `tmsc1`, `rmsc1`, `msc1` and the `*pool1` forms) return HTTP 200 with `public_history: false`. They are wallet-side and never appear on chain.
- MCPT carriers are decoded into their public fields: mode, asset, delta, bound account, Merkle root, nullifiers, new commitments, shield authorization public key and nonce, and memo and proof lengths. The proof itself is not verified by this decoder; the consensus verdict comes from the Mastercoin node log.
- The faucet role can spend from the configured wallet. Run it only where that is intended.

## Run

```
python3 contrib/signet-verifier/verifier.py
```
