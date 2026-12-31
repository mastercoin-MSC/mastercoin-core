# Mastercoin Home Services Demo — Document Vault

**Experimental, Signet only, not audited, no real funds.** Never enter seed
words or private keys. This page never signs or broadcasts.

A user picks a file, gets a salted commitment, an operator anchors that
commitment in a Signet `OP_RETURN`, and anyone can later verify the file
against that txid.

## Run

Open `index.html` in a browser (or serve this folder statically). Pick a
file under **Commit a file** to get `file_sha256`, `salt_hex`, the
`OP_RETURN` hex, and the `mastercoin-tx build-ductor-anchor` arguments.
Download the receipt JSON (`{v:1, network:"signet", file_sha256, salt_hex,
anchor_txid, op_return_hex}`), fill `anchor_txid` after anchoring, and use
it under **Verify against Signet**.

Tests: `node test/docvault_test.mjs` (vectors in
`test/doc_vault_vectors.json`, shared with the Python tool). The recorded
regtest fixture (`test/fixture_regtest_tx.json`) is only present after
`regtest_doc_vault_e2e.py` has run; otherwise the test builds a synthetic
fixture from the same 75-byte script `mastercoin-tx` produces.

## Encoding (chosen, byte-for-byte)

Checked against `rust/crates/mastercoin-wire/src/ductor_anchor.rs` and
accepted by `mastercoin-tx verify-ductor-anchor`:

- `file_sha256 = SHA-256(file bytes)` (browser: WebCrypto)
- `commitment = SHA-256("mastercoin-doc-vault/v1" || 0x00 || file_sha256 || salt[32])`
- `chain_hash = ` lowercase hex of the commitment, fed to the existing
  `ductor_merkle_root` leaf encoding:
  `leaf = SHA-256("\x00sj-chain-hash-v1\n" || chain_hash)`; with one entry
  the RFC 9162 root is the leaf itself
- `profile_digest = ductor_profile_digest("mastercoin-doc-vault/v1")`
- DCAN v1 (65 B): `"DCAN" || 0x01 || epoch_seq u64be || entry_count u32be
  || merkle_root[32] || profile_digest[16]`
- Class C OP_RETURN (75 B): `0x6a 0x49 || "omni" || 0x0000 || 0x00c8 || DCAN`

## Signet operator steps

1. `python3 contrib/mastercoin/tools/doc_vault_anchor.py commit --file F`
   (or use the page) to get the `build-ductor-anchor` arguments.
2. `mastercoin-tx build-ductor-anchor --epoch-seq 1 --entry-count 1
   --merkle-root <root> --profile mastercoin-doc-vault/v1 --utxo
   <txid:vout:sats:p2wpkh:WIF> --change <address> --rate <sat/vB>` on your
   own Signet wallet machine; sign and broadcast with your own tooling.
   Fees are whatever the network relay requires; no protocol fee is added.
3. Put the resulting txid in the receipt. Anyone can then verify on the
   page, which fetches `https://signet-api.mastercoin.org/tx/<txid>`,
   requires at least 1 confirmation, and reports MATCH, MISMATCH,
   NOT AN ANCHOR, WRONG PROFILE, NOT CONFIRMED, TX NOT FOUND, or BAD INPUT.

## Trust note

The page verifies against the public Signet API, which is a **trusted**
data source. For an independent check, fetch the raw transaction from your
own node and run
`doc_vault_anchor.py verify --tx-hex <hex> --file F --salt <hex>`, or
`mastercoin-tx verify-ductor-anchor --tx <hex> --expected-profile
mastercoin-doc-vault/v1 --index 0 --chain-hash <commitment>`.

## Regtest proof

`python3 contrib/mastercoin/tools/regtest_doc_vault_e2e.py` runs the whole
flow on an isolated regtest node (never Signet or mainnet) with throwaway
regtest keys generated in the test.
