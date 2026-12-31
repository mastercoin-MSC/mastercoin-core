# Mastercoin Home Services Demo — Document Vault

**Experimental, Signet only, not audited, no real funds.** Never enter seed
words or private keys. This page never signs or broadcasts.

## Installation flow (clickable demo)

One local server drives the real `mastercoin-home-demo` CLI so a person can
create an installation record, issue a warranty, transfer it to a new owner,
and verify the result on one page ([installation.html](./installation.html)).

```sh
# Build the CLI binary first (from the repo root):
cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-home-demo
# Start the demo (binds 127.0.0.1 only; state lives outside the repo):
python3 contrib/mastercoin/tools/home_services_demo_server.py \
  --bin rust/target/release/mastercoin-home-demo
# Open http://127.0.0.1:8734/ in a browser.
```

On Windows use `rust/target/release/mastercoin-home-demo.exe` as `--bin`.
Options: `--port N` (default 8734), `--data-dir DIR` (default
`<system temp>/mastercoin-home-demo-data`). Demo keys are generated with
the CLI `keygen` command inside that data directory and are never sent to
the browser. Records are labelled **not anchored** until a confirmed Signet
txid matching the page's DCAN anchor payload is entered and checked against
`https://signet-api.mastercoin.org/tx/<txid>`. Broadcasting stays disabled
unless the operator enables it as described below.

### Anchor to Signet (operator-enabled, optional)

By default the server never broadcasts. To enable the **Anchor to Signet**
button, the operator first creates a dedicated Bitcoin Signet wallet with
their own Bitcoin Core node (never reuse a wallet holding real funds):

```sh
# On the operator's Signet node (Bitcoin Core, -signet):
bitcoin-cli -signet createwallet mastercoin-home-demo-signet
bitcoin-cli -signet -rpcwallet=mastercoin-home-demo-signet getnewaddress
# Fund that address with Signet coins from a Signet faucet, then start:
python3 contrib/mastercoin/tools/home_services_demo_server.py \
  --bin rust/target/release/mastercoin-home-demo \
  --signet-rpc http://127.0.0.1:38332 \
  --signet-wallet mastercoin-home-demo-signet \
  --signet-cookie-file ~/.bitcoin/signet/.cookie
```

The server checks `getblockchaininfo` and refuses any chain other than
`signet` (regtest is accepted only in tests). It builds one Omni Class C
transaction — a single 75-byte `OP_RETURN` (`omni` + type 200 + the
passport's DCAN payload from `mastercoin-home-demo anchor-payload`), plus
wallet change back to the same wallet — signs it with the wallet, checks
the fee is at most 5,000 sats and `testmempoolaccept` passes, persists the
signed transaction and txid, and only then broadcasts. Repeated clicks
reuse that same transaction (rate-limited); no user-supplied destination
is ever used, and no credentials or keys are returned or logged.

**What the anchor covers:** the on-chain DCAN (profile
`mastercoin-warranty-passport/v1`) commits to the passport `chain_hashes`
— every warranty registration/claim and ownership transfer at broadcast
time. The installation record document is bound alongside it: the server
stores a SHA-256 binding over the passport merkle root/profile/epoch/
entry count and the record's doc-vault commitment, and re-checks it on
every status read. A later warranty, transfer, or record change makes
the old anchor show as **stale**, never as current. Status is **pending**
until **Refresh anchor status** fetches the txid through the public
read-only Signet API, matches every DCAN field with at least one
confirmation, and `mastercoin-home-demo verify` succeeds against that
transaction's `OP_RETURN`; only then is it **confirmed**. The manual
txid check below the button is unchanged.

Tests: `python3 contrib/mastercoin/tools/test_home_services_demo_server.py`
(create → issue warranty → transfer → verify against the real CLI, plus
unknown-record, out-of-order, bad-origin, path-traversal and tampered-
attestation negatives). It drives the request handler directly, so it runs
even where sockets cannot be bound; serving over a live socket is then
NOT TESTED in that environment.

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
