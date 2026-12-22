# Track B rehearsal: L1 Mastercoin (Omni/MSC) Signet <-> Monero Stagenet

The `mastercoin-swap` CLI can now fund, claim, and refund a persisted
`L1Omni` swap end to end (previously `omni_send` was never called and
the taker-side Omni claim was never broadcast). Start a maker as usual
(`maker-serve --omni-property-id <id> --omni-amount <atomic>
--journal-dir <dir> --btc-rpc <host:port> --xmr-rpc <host:port>`), then
drive its journaled swap:

```sh
mastercoin-swap fund-omni-lock --journal-dir <dir> --swap-id <64hex> \
  --btc-rpc 127.0.0.1:38332 --btc-auth <u:p> --omni-from <signet funding address>
mastercoin-swap claim-omni --journal-dir <dir> --swap-id <64hex> \
  --btc-rpc 127.0.0.1:38332 --btc-auth <u:p> --xmr-rpc 127.0.0.1:38084
mastercoin-swap omni-refund --journal-dir <dir> --swap-id <64hex> \
  --btc-rpc 127.0.0.1:38332 --btc-auth <u:p>   # only if it never completed
```

Funding is two journaled steps (BTC lock UTXO, then `omni_send`) and is
safe to re-run after a crash; it never double-funds. Claim and refund
resolve to exactly one spend, mainnet Omni P2TR+CSV is refused
(712-F3), and secrets are never printed. Use `--omni-indivisible`
for indivisible properties.

Offline mocked-RPC coverage:
`cargo test --release -p mastercoin-swap --test track_b_omni_live_driver`

Live rehearsal against local `omnicored -signet` +
`monero-wallet-rpc --stagenet` (needs a funded signet address holding
the property; see the test's doc comment for all env vars):

```sh
MASTERCOIN_LIVE_OMNI_FROM=<signet address> cargo test --release \
  -p mastercoin-swap --test track_b_omni_live_driver \
  test_track_b_live_omni_signet_xmr_stagenet_rehearsal -- --ignored --nocapture
```

Still manual before a headline live run: point real Signet/Stagenet
nodes at it and do one full pass; the daemon negotiation binds the
claim sighash supplied during propose, so verify it matches the funded
lock before broadcast.

## Signet CSV lead-time (B6)

Signet block intervals are controlled by the Signet authority, not a true 10-minute Poisson process. Rehearsals must use generous `csv_refund_blocks >= 144`, and the taker must re-check the *remaining* CSV window (`csv_refund_blocks - current_btc_confs`, enforced by `verify_btc_lock_confirmed` via `validate_timeout_ordering_elapsed`) before locking XMR.
