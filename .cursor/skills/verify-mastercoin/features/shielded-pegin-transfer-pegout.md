# Shielded peg-in, private transfer and peg-out

This journey pegs MSC into a private pool, moves value privately, and pegs value back to a transparent address. On `main` the node-settled path is L1 STARK Shield → Transfer → Unshield (`FEATURE_PRIVATE_TRANSFER` is active on regtest). The federation pool can peg-in and transfer; wallet peg-out is not wired.

## Sub-features

- `shield-l1-pegin` shields MSC with an `mcpt-gen` commit/reveal pair; the shield address balance falls.
- `shield-l1-transfer` submits a private transfer; the transparent shield balance stays unchanged.
- `shield-l1-pegout` unshields; the shield address balance rises by the unshield amount.
- `shield-fed-pegin` mints federation-pool notes through `/wallet/pegin-payload` and `/v2/pegin`.
- `shield-fed-transfer` pays another `rmsc1` wallet and flushes the epoch.
- `shield-fed-pegout` asks the federation wallet or pool to peg out to L1.

## How to get to it (user POV)

- L1: a private-transfer wallet builds Shield / Transfer / Unshield carriers and the user broadcasts them; `omnicored` settles transparent MSC.
- Federation: Mastercoin-Qt Shielded dialog or `mastercoin-shielded-wallet` peg-in, send, and (if offered) peg-out.
- `mcpt-gen scenario --name shield|transfer|unshield` prints unsigned-broadcast raw hex only.

## Driving it with verify-mastercoin

Preconditions:

- `verify-mastercoin doctor --id default` is healthy.
- Node started with `-txindex=1`.
- `mcpt-gen` is built (`mastercoin-private-sender`).
- Shield address holds at least `2` MSC; carrier address holds several `0.005` BTC UTXOs.

- **L1 peg-in.** Fund the `mcpt-gen` shield address with MSC. Run `verify-mastercoin drive shielded --id default`. `mcpt-gen scenario --name shield --amount 100000000` prints `commit=` / `reveal=`. Broadcast commit, mine, broadcast reveal, mine. Shield-address MSC falls by `1`.
- **L1 private transfer.** Same helper with `--name transfer`. Transparent MSC on the shield address does not change.
- **L1 peg-out.** Same helper with `--name unshield`. Shield-address MSC rises by `0.25`.
- **Federation peg-in and transfer.** Start pool + Alice/Bob `rmsc1` wallets, peg-in asset 1, Alice pays Bob, flush epoch, Bob syncs a higher asset-1 balance.
- **Federation peg-out.** Probe wallet and pool routes. On current `main` there is no `/wallet/pegout`, `/wallet/unshield`, or `/v2/pegout`. Record the miss; do not call the L1 unshield a federation peg-out.
- **Proof.** `$VERIFY_MASTERCOIN_EVIDENCE/<id>/shielded.json` holds L1 balances and the federation result. `omni_gettransaction` does not describe MCPT carriers; use transparent balances.

## Gotchas

- `FEATURE_PRIVATE_TRANSFER` is active on regtest and parked on mainnet. Do not activate anything.
- MCPT reveal spends the commit P2TR output; the commit must confirm first.
- `omni_gettransaction(...).valid` cannot be used for MCPT carriers.
- Federation peg-in in the existing E2E mints notes from wallet payloads; it does not debit L1 MSC. That is not an L1 peg-in.
- `mastercoin-shielded-wallet` on `main` has no peg-out HTTP route. `mastercoin-shielded-bridge watch` can flush bridge peg-outs, but the wallet cannot request one.
- Immediate federation peg-in → peg-out is linkable; the wallet enforces `--min-exit-epochs` when an exit path exists.
- STARK proving needs the release `mcpt-gen`.
- MCPT commit/reveal hex is too large for `omnicore-cli` argv (`Argument list too long`). Broadcast those carriers with JSON-RPC `sendrawtransaction`.
