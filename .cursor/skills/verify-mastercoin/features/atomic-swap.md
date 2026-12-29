# Atomic swap

An atomic swap lets two parties exchange assets without a custodian. On isolated regtest the wired path is `mastercoin-swap shielded-dex-swap` against a local pool. Live BTC↔XMR needs `monero-wallet-rpc`.

## Sub-features

- `swap-pool` starts a local shielded pool that the swap CLI can reach.
- `swap-shielded-dex` runs `mastercoin-swap shielded-dex-swap` for asset 1 versus asset 31.
- `swap-btc-status` asks `mastercoin-swap btc-status` for the launched `omnicored` height.
- `swap-btc-xmr` attempts a live BTC↔XMR swap when Monero RPC is present.

## How to get to it (user POV)

- Run `mastercoin-swap shielded-dex-swap --pool 127.0.0.1:<port> …`.
- Run `mastercoin-swap maker-serve` / `taker-swap` for BTC↔XMR when both RPCs exist.
- Desktop Swap Studio lists journals from `--swap-journal-dir`; listing is not a settled swap.

## Driving it with verify-mastercoin

Preconditions:

- `verify-mastercoin doctor --id default` is healthy.
- `rust/target/release/mastercoin-swap` and the shielded pool binaries exist.
- Throwaway 32-byte seeds are generated for the run and never written to evidence.

- **Pool.** Start the same 2-of-3 shielded stack used by the msc1 journey.
- **Shielded DEX.** Run `verify-mastercoin drive atomic-swap --id default`, which calls `mastercoin-swap shielded-dex-swap --pool 127.0.0.1:<pool> --maker-asset-id 1 --maker-amount 1000000000 --maker-seed-hex <throwaway> --taker-asset-id 31 --taker-amount 300000000 --taker-seed-hex <throwaway>`. Success is exit 0 and JSON with `"ok": true` and a `tx_digest`.
- **BTC status.** `mastercoin-swap btc-status --rpc 127.0.0.1:<rpcport> --auth <user:pass>` must see the launched node.
- **BTC-XMR.** If `monerod` / `monero-wallet-rpc` is absent, record that live BTC↔XMR cannot run. Do not treat `btc-status` as a completed swap.
- **Proof.** `$VERIFY_MASTERCOIN_EVIDENCE/<id>/atomic-swap.json`.

## Gotchas

- `shielded-dex-swap` builds wallets from seeds and looks for notes those wallets own. Notes pegged into unrelated HTTP wallets do not fund the CLI swap.
- If `--wallet-file` already exists, `mastercoin-shielded-wallet` loads that file and ignores `--seed-hex`. Use a fresh wallet file when seeding a swap.
- Live `taker-swap` for `l1_btc` fail-closes without `--btc-rpc`, `--xmr-rpc`, `--btc-claim-dest`, and `--journal-dir`.
- Maker/taker BTC↔XMR defaults `--network signet`. This skill stays on regtest and does not point swap RPC at a public network.
- Desktop `GET /api/v1/swap/list` reads a journal directory. An empty list is not a swap.
- Atomic swaps are experimental. This journey uses throwaway regtest seeds only.
