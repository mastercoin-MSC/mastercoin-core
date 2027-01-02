# `mastercoin-output-assets` (Experimental, Regtest Only)

> **Experimental, regtest only, not audited — do not use real funds.**
> The CLI refuses `mainnet`, `testnet`, and `signet`.

Regtest prototype of a **one-way, transparent move from Omni Layer address balances to Bitcoin UTXO-bound assets**, built with zero external dependencies (`std`-only Rust on top of `mastercoin-wire`, `mastercoin-tx`, and `mastercoin-shielded`) and **zero L1 consensus changes** to either Omni Core `v0.12.0.1` or Mastercoin Core.

## How the vertical slice works

1. **Ordinary L1 Omni Lock (no consensus change):**
   - A deterministic, unspendable legacy P2SH lock address is derived from:
     - `redeem_script = OP_RETURN <SHA-256("Mastercoin/one-way/v1/lock" || lp(network) || lp(genesis_hash) || lp(property_id) || lp(initial_owner_p2wpkh_spk))>`
     - `lock_script_pubkey = OP_HASH160 <HASH160(redeem_script)> OP_EQUAL`
   - The user sends fungible Omni property `X` (`property_id >= 1`, e.g. MSC property `1`) to that P2SH lock address using an ordinary version-0, type-0 Class C SimpleSend (`omni_send` or `mastercoin-output-assets build-lock`).
   - Omni Core `v0.12.0.1` and Mastercoin Core process the SimpleSend identically and keep the credited Omni balance at the lock address permanently.
   - Because `redeem_script` starts with `OP_RETURN`, the small Bitcoin dust output at the lock address cannot be spent. Validity does **not** depend on that dust output remaining unspent, because no valid Bitcoin witness or `scriptSig` can satisfy an `OP_RETURN` P2SH `redeemScript`.
   - **Permanent fund-loss warning:** Binding `network`, `genesis_hash`, `property_id`, and `initial_owner_p2wpkh_spk` into the P2SH lock address prevents anyone else from claiming a lock for a different owner or property. Anyone who sends the wrong property ID, non-fungible tokens, or funds to a lock address derived for a wrong owner/network/genesis **loses those funds permanently**.

2. **Transparent Mint (`MCOA` v1 commitment + P2WPKH carrier):**
   - After the lock reaches `min_confirmations` (default `6`, `0` is always rejected), a separate Bitcoin transaction creates:
     - `output 0`: P2WPKH carrier UTXO for `initial_owner_p2wpkh_spk` (funded by default with `50,000` sats to cover fees across multiple future transfers without external fee inputs),
     - `output 1`: zero-value 39-byte `OP_RETURN` carrying `"MCOA" (4B) || 0x01 (1B) || commitment_sha256 (32B)` (within Bitcoin's standard 83-byte relay limit and ignored by both Omni Core and Mastercoin Core),
     - `output 2` (optional): standard spendable BTC change output.
   - Local minting (`build-mint --state <claims.wal>`) scans the active chain and atomically records `CanonicalDepositKey::BtcOutpoint(lock_outpoint)` in an OS-locked, hash-chained local WAL **before** emitting an unsigned mint transaction, refusing duplicate claims across restarts.

3. **Whole-Asset Transfer (1-in-2-out P2WPKH spend):**
   - A transfer spends **only** the current carrier UTXO (`1` input, `SIGHASH_ALL` P2WPKH witness; extra inputs are rejected) into:
     - `output 0`: one new P2WPKH carrier UTXO for the recipient (`value = prev_carrier_sats - fee_sats >= 546`),
     - `output 1`: zero-value `MCOA` v1 `OP_RETURN` committing to the new step, `prev_commitment`, and `prev_carrier_outpoint`.
   - The full integer atomic token amount and `property_id` move together. Splits and merges are not supported in this prototype.

4. **Stateless Read-Only Verification (`verify`):**
   - Anyone can independently verify a portable binary proof file (`AssetProof`) using only their own Bitcoin/Omni node, with **no operator, bridge daemon, federation, or signer** approving mints or transfers:
     1. Pins `(tip_height, tip_hash)` at the start and re-checks at the end (failing closed if the tip moved or any RPC fails).
     2. Reads `(network, genesis_hash)` from its own node (never trusting address version bytes, which testnet and regtest share), recomputes the P2SH lock address, verifies `omni_getproperty` (`non-fungibletoken == false`) and `omni_gettransaction` (`valid == true`, `version == 0`, `type_int == 0`, exact amount, property, reference address, confirmations `>= 6`), and checks raw block merkle inclusion (`parse_block` + `merkle_root_checked`) and strict Class C reference rules matching `src/omnicore/omnicore.cpp`.
     3. Enforces **one lock -> one asset** with **no local database**: scans every active-chain block from `lock_block_height` through `mint_block_height` and rejects the presented mint if any earlier valid mint in strict `(block_height, tx_index)` chain order claimed the same lock (while a *later* duplicate mint never invalidates the canonical first valid mint). The scan span `mint_block_height - lock_block_height + 1` is bounded by `DEFAULT_MAX_MINT_SCAN_BLOCKS = 4,096` blocks (`--max-scan-blocks`, hard ceiling `65,536`) and fails closed if exceeded.
     4. Walks every transfer forward in strict chain order, verifying merkle inclusion on the active chain, strict 1-in-2-out transaction shape, chained `MCOA` commitments, and BIP-143 `SIGHASH_ALL` P2WPKH ECDSA witness signatures against each previous carrier.
     5. Calls `gettxout(final_txid, 0, true)` (including mempool spends) to verify the final carrier UTXO is currently unspent.

## What is and is not verified or trustless

- **No operator or mint signer:** There is no custodian, pool server, or federation signing mints or transfers. Ownership is possession of the current P2WPKH carrier UTXO's Bitcoin key plus the valid proof chain back to the confirmed L1 Omni lock.
- **Relies on the verifier's own node:** The verifier trusts its configured `omnicored` / `mastercoind` JSON-RPC endpoint for active Bitcoin chain state (`getblockchaininfo`, `getblockhash`, `getblock`, `gettxout`) and Omni ledger validity (`omni_getproperty`, `omni_gettransaction`), while independently checking raw block headers, CVE-2012-2459 merkle roots, parent hashes, commitments, and P2WPKH witness signatures in Rust.
- **Client-side validation only:** Only software that recognizes this `MCOA` proof format treats the output-bound asset as valid. Neither Bitcoin consensus nor Omni consensus enforces `MCOA` commitments: spending a carrier UTXO in an ordinary Bitcoin transaction without a valid `MCOA` transfer output destroys the output-bound asset chain permanently.
- **No privacy:** Every lock, mint, transfer, amount, property ID, and P2WPKH carrier UTXO is public on Bitcoin L1.
- **Irreversible migration:** Locked Omni tokens remain permanently immobilized at the unspendable P2SH lock address on the Omni ledger.

## What is missing from this prototype

- No return path (peg-out / unlock) back to Omni balances.
- No wallet integration, coin-selection guardrails (preventing accidental non-`MCOA` spending of carrier UTXOs), or GUI support.
- No splits, partial sends, or multi-input merges.
- No Lightning / off-chain channel integration.
- No recovery mechanism if the carrier UTXO private key is lost, if a user sends the wrong property or locks to the wrong owner address, or if the carrier UTXO is spent without a valid `MCOA` commitment.
- No security audit. Experimental, regtest only — **never use with real funds**.

## Build and test

```sh
# Crate unit tests:
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-output-assets

# Build the regtest CLI binary:
cargo build --release --manifest-path rust/Cargo.toml -p mastercoin-output-assets --bin mastercoin-output-assets

# End-to-end regtest suite (requires a built omnicored / mastercoind binary):
MASTERCOIN_OUTPUT_ASSETS=rust/target/release/mastercoin-output-assets \
  python3 test/functional/test_runner.py test/functional/omni_output_assets_e2e.py
```
