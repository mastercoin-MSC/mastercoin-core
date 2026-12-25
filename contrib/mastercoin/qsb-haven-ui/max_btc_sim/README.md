# `max_btc_sim` — Max-Out Bitcoin Protocol Simulator & Adversarial Test Suite

Zero-dependency Python 3.12 simulator proving the complete 4-hop architecture on a real Script-VM-verified Bitcoin L1 chain:

1. **Hop 1 (`qsb_pqsb.py`):** `#65 PQSB-SegWit` Distance Puzzle (`P2SH-P2WSH`, real fixed-$R$ ECDSA + `OP_CODESEPARATOR` + `(nLockTime, nSequence)` grinding, single-use burn-first lock, exact Gate 2 security math).
2. **Hop 2 (`bond_vault.py`):** `#38 / #428` Hardened Tail-Factored P2WSH Oracle-Free BTC Bond Vault (`327 B` main script, `251 B` `U_arb`/`U_iss`, zero pubkeys on-chain at rest, per-tranche fresh keys, counterparty `SIGHASH_ALL` pre-signatures on L2/L3/U2, P2A CPFP anchors).
3. **Hop 3 (`stark_pool.py`):** `#767` Plonky3 STARK Private Pool & Taproot Witness Envelope (`BabyBear` canonical encoding, SAFE domain-separated sponge, 20-level Merkle tree, 69-element public inputs, 4-limb signed carry-ripple conservation, randomized ZK blinding, `MCPT` wire format, real BIP 341 Taproot Commit + Reveal verified `< 400,000 WU`).
4. **Hop 4 (`protocol_engine.py`):** Unified Mastercoin sats-asset ledger + L1 COOP & issuer-absent L2 redemption paying straight back to a fresh L1 PQSB-SegWit cold vault.

## Run Tests & Generate Verified Metrics

```sh
cd contrib/mastercoin/qsb-haven-ui
python -m pytest max_btc_sim/tests -v
python -m max_btc_sim.metrics
```
