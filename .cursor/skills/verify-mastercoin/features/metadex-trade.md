# MetaDEx or Easy Exchange trade

A trade lets one holder sell a property for MSC on MetaDEx, or quote Easy Exchange on the desktop shell. Settlement proof is the MetaDEx fill on `omnicored`.

## Sub-features

- `trade-list` places a MetaDEx offer with `omni_sendtrade`.
- `trade-fill` places the matching opposite offer so the book fills.
- `trade-balances` reads both property and MSC balances after the fill.
- `trade-desktop-quote` starts `mastercoin-desktop` and probes `GET /api/v1/health` and `POST /api/v1/exchange/quote`.

## How to get to it (user POV)

- In Mastercoin-Qt, open the MetaDEx trade dialog and sell a property for MSC.
- Run `omnicore-cli omni_sendtrade <addr> <prop> <amount> 1 <msc>`.
- In Mastercoin Desktop, open Easy Exchange and request a quote.

## Driving it with verify-mastercoin

Preconditions:

- `verify-mastercoin doctor --id default` is healthy.
- Two addresses each hold MSC from Exodus.
- FEATURE_TRADEALLPAIRS is inactive on regtest, so one side of the pair is MSC (property ID 1).

- **Issue the traded property.** Seller issues `VERIFYTRADE` via `omni_sendissuancefixed`.
- **List.** Seller runs `omni_sendtrade <seller> <prop> "50" 1 "10"`. After mining, `omni_gettransaction` is valid and `omni_getorderbook <prop> 1` can show the rest.
- **Fill.** Buyer runs `omni_sendtrade <buyer> 1 "10" <prop> "50"`. After mining, the buy tx is valid.
- **Proof.** Buyer `omni_getbalance <buyer> <prop>` is at least `50`. Evidence: `$VERIFY_MASTERCOIN_EVIDENCE/<id>/metadex-trade.json`.
- **Desktop quote.** If `mastercoin-desktop` is built, launch it on loopback with `--network regtest --no-auto-tor`. `GET /api/v1/health` returns 200. A quote is attempted; a quote is not a settled L1 trade.

## Gotchas

- On regtest, `TRADEALLPAIRS_FEATURE_BLOCK` is `NEVER_ACTIVATED_BLOCK`. A property-for-property MetaDEx offer that does not include MSC is invalid. Do not activate feature 8.
- `omni_sendtrade` argument order is `propertyidforsale`, `amountforsale`, `propertiddesired`, `amountdesired` (the RPC spelling is `propertiddesired`).
- Easy Exchange on desktop returns a quote. It does not by itself move Omni balances.
- L1 DEx (`omni_senddexsell` / accept / pay) is a BTC-for-token book, distinct from MetaDEx. This journey settles MetaDEx.
- Desktop `/api/v1/*` except `/api/v1/health` needs the per-launch session token. A failed quote with a healthy MetaDEx fill is recorded, not treated as a MetaDEx failure.
