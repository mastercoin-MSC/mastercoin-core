# Issue and send a property

Issue and send lets a holder create a fixed-supply property in the MSC ecosystem and pay units of it to another address, then confirm both balances on the node.

## Sub-features

- `issue-seed-msc` obtains MSC (property ID 1) from the Exodus crowdsale.
- `issue-fixed` creates a new divisible property with `omni_sendissuancefixed`.
- `issue-send` pays units of that property with `omni_send`.
- `issue-confirm` reads `omni_gettransaction` and `omni_getbalance` after the confirming block.

## How to get to it (user POV)

- In Mastercoin-Qt, use the Omni send / issuance dialogs against a local wallet.
- Run `omnicore-cli omni_sendissuancefixed …` and `omnicore-cli omni_send …` against a wallet-enabled node.
- Pay BTC to `moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP` to obtain MSC on a fresh regtest chain.

## Driving it with verify-mastercoin

Preconditions:

- `verify-mastercoin doctor --id default` reports regtest height ≥ 110.
- The launched wallet can spend mature coinbases.
- Property ID 1 is MSC.

- **Seed MSC.** Buy from Exodus. The helper funds a legacy address, pays `10` BTC to `moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP`, and mines one block. `omni_getallbalancesforid 1` shows a holder with MSC.
- **Issue.** Create a divisible property. Run `verify-mastercoin drive issue-and-send --id default`, which calls `omni_sendissuancefixed <issuer> 1 2 0 "Verify" "Skill" "VERIFYPROP" "" "issue-and-send" "1000"`. After one confirming block, `omni_gettransaction` reports `valid: true` and a new `propertyid`.
- **Send.** Pay 25 units to a second legacy address with `omni_send <issuer> <recipient> <propertyid> "25"`. After one confirming block, `omni_gettransaction` is valid.
- **Proof.** `omni_getbalance <recipient> <propertyid>` balance is `25`. Evidence: `$VERIFY_MASTERCOIN_EVIDENCE/<id>/issue-and-send.json`.

## Gotchas

- A fresh regtest chain has no MSC until the Exodus crowdsale is paid and mined. Issuance without MSC fails.
- `omni_gettransaction` is only meaningful after the tx is mined and Omni has processed the block.
- Class C sends skip Exodus as the recipient reference. Do not use `moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP` as the payee.
- Ecosystem `1` is the MSC ecosystem. Ecosystem `2` is the test ecosystem and uses TMSC, not MSC.
- `--disable-wallet` builds cannot issue or send. Doctor must see a loaded wallet.
- Omni `SelectCoins` spends only UTXOs on the from-address. After an Exodus buy, refund that holder from miner coinbases; a later wallet-wide `sendtoaddress` can otherwise drain the fee UTXO and the next `omni_*` send fails with `-206`.
