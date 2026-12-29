# msc1 address receive/pay

msc1 receive/pay lets a user publish a unified shielded address, receive a peg-in to that wallet, and pay another unified address. On regtest the user-facing prefix on current `main` is `rmsc1…`.

## Sub-features

- `msc1-receive` returns a checksummed `rmsc1` address from `GET /wallet/address`.
- `msc1-pegin` mints pool notes for that wallet.
- `msc1-pay` sends asset 1 (MSC units in the pool) to another `rmsc1` address.
- `msc1-confirm` syncs the recipient and reads `/wallet/balance`.

## How to get to it (user POV)

- In Mastercoin-Qt Shielded dialog, refresh the receiving address (`rmsc1…` on regtest) and paste a recipient unified address.
- Run `mastercoin-shielded-wallet --network regtest` and read `GET /wallet/address`.
- Pay with `POST /wallet/send` using the recipient `address` field.

## Driving it with verify-mastercoin

Preconditions:

- `verify-mastercoin doctor --id default` is healthy.
- `rust/target/release/mastercoin-shielded-{pool,wallet,operator}` exist.
- Pool assets include `1` (MSC).

- **Receive.** Start the 2-of-3 pool and two wallets. Run `verify-mastercoin drive msc1-receive-pay --id default`. Alice and Bob `GET /wallet/address` each return `address` starting with `rmsc1`.
- **Peg-in.** Each wallet builds `POST /wallet/pegin-payload` and the pool accepts `POST /v2/pegin`. Eight notes are minted so the ring size of 8 can be satisfied. Alice holds `10000000000` units of asset 1.
- **Pay.** Alice `POST /wallet/send` with `{"address":"<bob rmsc1>","asset_id":1,"amount":3500000000,"batched":true}`. The pool `POST /v2/epoch/flush` commits the batch.
- **Proof.** Bob `POST /wallet/sync` then `GET /wallet/balance` shows asset `1` increased by `3500000000`. Evidence: `$VERIFY_MASTERCOIN_EVIDENCE/<id>/msc1-receive-pay.json`. Addresses are recorded by prefix and length only.

## Gotchas

- On current `main`, compact L1 STARK private addresses still encode as `rmscp1…` (`mcpt-gen` `private_address`). The `rmsc1` prefix is the federation-wallet unified address. Do not treat `rmscp1` as a successful `rmsc1` receive.
- Mainnet `msc1` / signet `tmsc1` strings are rejected by a `--network regtest` wallet.
- `POST /wallet/send` accepts either `address` or the three raw key fields, never both.
- Batched sends stay invisible to the recipient until `POST /v2/epoch/flush`.
- A ring-size-8 pool needs at least eight notes before a private pay can prove.
- Wallet `/wallet/send` proving is slow in debug builds. Use `--release`.
