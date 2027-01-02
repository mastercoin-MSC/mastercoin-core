# Mastercoin Signet BTC Shield & Emergency Exit Lab

Zero-dependency, offline-safe Sapphire Teal web app for **Milestone #1216**.
Demonstrates how a user shields Signet BTC into a client-verified P2WSH vault,
understands the honest 2-state finality model (C4 pending rotation vs.
vault-backed sovereign exit), and plans a seed-only unilateral exit with
BIP-125 RBF fee bumping to **any** Signet Bitcoin address (`tb1q...` or `tb1p...`).

- **Signet/Regtest only:** Mainnet network mode and `bc1...` / `1...` / `3...`
  destination addresses are strictly refused.
- **Bit-exact cross-language parity:** Matches
  `rust/crates/mastercoin-shielded/src/signet_vault_drill.rs` and
  `force_exit::VaultDescriptor::witness_script()` byte-for-byte.
- **Strict CSP:** `default-src 'self'`, `connect-src 'self'`, zero external CDNs.

## Test

```sh
node --test web/mastercoin-btc-exit/test/exit_lab_test.mjs
```
