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

2. **Owner-Authorized Transparent Mint (`MCOA` v1 commitment + P2WPKH carrier):**
   - After the lock reaches `min_confirmations` (default `6`, `0` is always rejected), the **initial owner committed in the lock address** authorizes a Bitcoin mint transaction:
     - `input 0`: spends a confirmed active-chain P2WPKH UTXO paying `initial_owner_p2wpkh_spk` (`100` confirmations required if coinbase), with empty `scriptSig` and a 2-item BIP-143 `SIGHASH_ALL` (`0x01`) ECDSA witness (`[der_sig || 0x01, compressed_pubkey_33]`) whose `HASH160(compressed_pubkey_33)` matches `initial_owner_p2wpkh_spk`. Every non-`SIGHASH_ALL` mode (`NONE`, `SINGLE`, `ANYONECANPAY`) is rejected so no third party can alter the carrier BTC value or add/replace inputs or outputs. Up to `MAX_MINT_INPUTS = 16` unique non-coinbase inputs are permitted, all bound by `input 0`'s `SIGHASH_ALL` signature.
     - `output 0`: P2WPKH carrier UTXO for `initial_owner_p2wpkh_spk` (`>= 546` sats; funded by default with `50,000` sats to cover fees across multiple future transfers without external fee inputs),
     - `output 1`: zero-value 51-byte `OP_RETURN` carrying the 49-byte single push `"MCOA" (4B) || 0x01 (1B) || commitment_sha256 (32B) || auth_block_height (4B BE) || auth_value_sats (8B BE)` (within Bitcoin's standard 83-byte relay limit and ignored by both Omni Core and Mastercoin Core), where `commitment_sha256` domain-separates and binds `(network, genesis_hash, lock_outpoint, property_id, amount, carrier_vout=0, carrier_value_sats, carrier_script_pubkey, auth_outpoint, auth_block_height, auth_value_sats)`. Missing or legacy 37-byte mint `OP_RETURN` payloads without the 12-byte authorization trailer fail closed.
     - `output 2` (optional): standard spendable BTC change output.
   - Local minting (`build-mint --state <claims.wal> --funding-utxo <owner_txid:vout:sats>`) verifies the lock, scans the active chain (ignoring unauthorized griefing mints), verifies `--funding-utxo` is a confirmed active-chain P2WPKH UTXO controlled by `--owner-address` before touching the WAL, and atomically records `CanonicalDepositKey::BtcOutpoint(lock_outpoint)` in an OS-locked, hash-chained local WAL **before** emitting the unsigned mint transaction (`auth_block_height=<u32>` and `unsigned_tx_hex=<hex>` for `signrawtransactionwithwallet`), refusing duplicate claims across restarts.
   - Lock address derivation (`derive_lock_descriptor`) and the portable binary `AssetProof` format (`MCOAPRF\x00` v1) are unchanged.

3. **Whole-Asset Transfer (1-in-2-out P2WPKH spend):**
   - A transfer spends **only** the current carrier UTXO (`1` input, `SIGHASH_ALL` P2WPKH witness; extra inputs are rejected) into:
     - `output 0`: one new P2WPKH carrier UTXO for the recipient (`value = prev_carrier_sats - fee_sats >= 546`),
     - `output 1`: zero-value 39-byte `MCOA` v1 `OP_RETURN` (`37`-byte push `"MCOA" (4B) || 0x01 (1B) || commitment_sha256 (32B)`) committing to the new step, `prev_commitment`, and `prev_carrier_outpoint`.
   - The full integer atomic token amount and `property_id` move together. Splits and merges are not supported in this prototype.

4. **Stateless Read-Only Verification (`verify`):**
   - Anyone can independently verify a portable binary proof file (`AssetProof`) using only their own Bitcoin/Omni node (without `-txindex`), with **no operator, bridge daemon, federation, or signer** approving mints or transfers:
     1. Pins `(tip_height, tip_hash)` at the start and re-checks at the end (failing closed if the tip moved or any RPC fails).
     2. Reads `(network, genesis_hash)` from its own node (never trusting address version bytes, which testnet and regtest share), recomputes the P2SH lock address, verifies `omni_getproperty` (`non-fungibletoken == false`) and `omni_gettransaction` (`valid == true`, `version == 0`, `type_int == 0`, exact amount, property, reference address, confirmations `>= 6`), and checks raw block merkle inclusion (`parse_block` + `merkle_root_checked`) and strict Class C reference rules matching `src/omnicore/omnicore.cpp`.
     3. Verifies the mint transaction's **initial-owner authorization** from active-chain data: checks the 51-byte mint `MCOA` `OP_RETURN`, recomputes `commitment_sha256`, verifies `input 0`'s BIP-143 `SIGHASH_ALL` P2WPKH witness signature under `initial_owner_p2wpkh_spk`, and fetches the merkle-verified active-chain block at `auth_block_height` to confirm `input 0`'s spent prevout exists on the active chain strictly before the mint (with `>= 100`-block maturity if coinbase), pays `initial_owner_p2wpkh_spk`, and has exact value `auth_value_sats`.
     4. Enforces **one lock -> one asset** with **no local database** using the **exact same owner-authorized mint validity rule**: scans every active-chain block from `lock_block_height` through `mint_block_height` and rejects the presented mint if any earlier valid, owner-authorized mint in strict `(block_height, tx_index)` chain order claimed the same lock. Earlier third-party or non-conforming griefing mints (such as an unauthorized 546-sat dust-carrier front-run, wrong-key signature, replayed authorization from another lock, missing metadata, or non-`SIGHASH_ALL` signature) are rejected, never become canonical, and never block the initial owner's valid mint. The scan span `mint_block_height - lock_block_height + 1` is bounded by `DEFAULT_MAX_MINT_SCAN_BLOCKS = 4,096` blocks (`--max-scan-blocks`, hard ceiling `65,536`, plus `MAX_MINT_AUTH_LOOKUPS = 64` Stage-B block lookups) and fails closed if exceeded.
     5. Walks every transfer forward in strict chain order, verifying merkle inclusion on the active chain, strict 1-in-2-out transaction shape, chained `MCOA` commitments, and BIP-143 `SIGHASH_ALL` P2WPKH ECDSA witness signatures against each previous carrier.
     6. Calls `gettxout(final_txid, 0, true)` (including mempool spends) to verify the final carrier UTXO is currently unspent.

## What is and is not verified or trustless

- **No operator or mint signer:** There is no custodian, pool server, or federation signing mints or transfers. Ownership is possession of the current P2WPKH carrier UTXO's Bitcoin key plus the valid proof chain back to the confirmed L1 Omni lock.
- **Relies on the verifier's own node:** The verifier trusts its configured `omnicored` / `mastercoind` JSON-RPC endpoint for active Bitcoin chain state (`getblockchaininfo`, `getblockhash`, `getblock`, `gettxout`) and Omni ledger validity (`omni_getproperty`, `omni_gettransaction`), while independently checking raw block headers, CVE-2012-2459 merkle roots, parent hashes, commitments, and P2WPKH witness signatures in Rust.
- **Client-side validation only:** Only software that recognizes this `MCOA` proof format treats the output-bound asset as valid. Neither Bitcoin consensus nor Omni consensus enforces `MCOA` commitments: spending a carrier UTXO in an ordinary Bitcoin transaction without a valid `MCOA` transfer output destroys the output-bound asset chain permanently.
- **No privacy:** Every lock, mint, transfer, amount, property ID, and P2WPKH carrier UTXO is public on Bitcoin L1.
- **Irreversible migration:** Locked Omni tokens remain permanently immobilized at the unspendable P2SH lock address on the Omni ledger.

## What is missing from this prototype (remaining limits)

- **Owner UTXO prerequisite for minting:** Because the initial mint must spend a confirmed P2WPKH UTXO controlled by `--owner-address` in `input 0`, a fresh owner address with zero confirmed BTC UTXOs must receive a confirmed P2WPKH UTXO before minting.
- **Finite carrier fee budget across transfers:** While owner authorization prevents third parties from front-running a lock with a 546-sat dust carrier, transfers still spend only the current carrier UTXO and reject external fee inputs; once cumulative transfer fees deplete the carrier down to dust (`546` sats), or if L1 fee rates exceed the remaining carrier balance, no further transfers can be paid (no carrier top-up transaction exists yet).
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
