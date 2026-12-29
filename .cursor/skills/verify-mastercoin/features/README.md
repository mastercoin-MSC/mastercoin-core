# Mastercoin verification map

This directory is the maintained source for verifying user-facing Mastercoin behavior on a real isolated `omnicored -regtest`. Read this index, then the matching feature file.

## Baseline preconditions

- Build or reuse matching `src/omnicored` and `src/omnicore-cli` from this tree.
- Build Rust helpers when a journey needs them: `mastercoin-shielded-{pool,wallet,operator}`, `mastercoin-swap`, `mastercoin-desktop`, `mcpt-gen`.
- Launch with `.cursor/skills/verify-mastercoin/scripts/verify-mastercoin launch --id <id>`.
- Set `VERIFY_MASTERCOIN_EVIDENCE` so concurrent runs do not share proof directories.
- Run `verify-mastercoin doctor --id <id>` and require regtest, height ≥ 110, matching Omni height, and our pid.
- Never drive an instance that this verification run did not start.
- Property ID 1 is MSC. Seed it from the Exodus crowdsale `moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP`.
- Regtest only. Do not broadcast on public networks. Do not activate an L1 feature.

## Driving conventions

- Start every recipe from a freshly launched instance unless its preconditions say otherwise.
- Drive L1 through `omnicore-cli` (or the helper, which calls it).
- Drive shielded `rmsc1` wallets through the localhost wallet HTTP API with the per-wallet bearer token.
- After every mined block that must affect Omni state, `syncwithvalidationinterfacequeue` runs before the next `omni_*` read.
- Use legacy addresses for Omni holders.
- Class C recipient selection uses the highest-`vout` spendable output and skips Exodus. Do not place change after the recipient output, and do not use Exodus as a placeholder recipient.
- Restore nothing from a previous run. Each launch starts from an empty datadir.
- Cleanup removes instances, never evidence.

## Proof and skip reporting

- Capture the user action and the resulting `omni_*` or wallet balance, not only a txid.
- CLI proof includes command, stdout, stderr, and exit code.
- Report an unreachable path with the attempted command and the unmet precondition.
- Do not report a skipped entry point as verified through a different path.
- A journey that is broken or unwired on `main` fails and records the reason in that feature's Gotchas.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph. It then uses exactly four H2 sections in this order: `Sub-features`, `How to get to it (user POV)`, `Driving it with verify-mastercoin`, `Gotchas`.

## Features

- [Issue and send a property](./issue-and-send.md) covers Exodus MSC seed, fixed issuance, and `omni_send`.
- [msc1 address receive/pay](./msc1-receive-pay.md) covers regtest `rmsc1` receive and pay on the shielded wallet.
- [MetaDEx or Easy Exchange trade](./metadex-trade.md) covers an MSC MetaDEx fill and the desktop Easy Exchange quote surface.
- [Shielded peg-in, private transfer and peg-out](./shielded-pegin-transfer-pegout.md) covers L1 STARK shield/transfer/unshield and federation peg-in/transfer.
- [Atomic swap](./atomic-swap.md) covers in-pool shielded DEX swap and the BTC-XMR live path.
