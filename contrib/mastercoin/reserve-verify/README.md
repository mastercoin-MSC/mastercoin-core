# reserve-verify — USDT liabilities snapshot, Merkle root, MCPR1 anchor

Experimental, not audited. Python 3 standard library only. No broadcasts
on any network are made by this tool.

This is **NOT an audit** and must never be presented as one. Mastercoin
is **not affiliated with Tether**. The asset is USDT (Tether's token);
where the Mastercoin property is relevant it is called MSC / property 31.

## Why

A public record, anchored on Bitcoin, that anyone can recompute: how
much USDT exists on each chain, read from that chain.

## Method and sources

Tether's transparency feed <https://app.tether.to/transparency.json>
publishes per chain: total authorized (`totaltokens_<chain>`),
authorized but not issued (`reserve_balance_<chain>`), and quarantined
amounts. Definitions are on <https://tether.to/en/transparency/>:
"authorized" = tokens created by Tether; "authorized but not issued" =
created but not outstanding; "quarantined" = frozen at their last
reported address. In circulation would be
`authorized - not issued - quarantined`.

This tool does **not** take those published figures as chain reads. It
reads `totalSupply()` directly from each chain (see Readers). Tether's
page contained no treasury addresses, so "authorized but not issued"
and "quarantined" cannot be recomputed from chain unless treasury
addresses are supplied as an input (see Optional inputs). The Ethereum
contract owner holds only a small balance; do not assume the owner is
the treasury.

Checked 31 Dec 2026 (values recorded in the task, used for synthetic
fixtures): Ethereum block 26748306 USDT totalSupply 80277818764.39061
(6 decimals, base units `80277818764390610`); Tron block 89340419
totalSupply 91178109622.66168 (6 decimals, base units
`91178109622661680`).

## Chains

| Chain | Identifier | Decimals |
|---|---|---|
| Ethereum | USDT `0xdAC17F958D2ee523a2206206994597C13D831ec7` | 6 |
| Tron | USDT TRC-20 `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t` | 6 |
| Omni | property 31 (MSC layer) | 8 |

## Readers (stdlib `urllib` only)

- **Ethereum:** JSON-RPC `eth_getBlockByNumber` for height+hash, then
  `eth_call` `totalSupply()` (selector `0x18160ddd`) at that block tag.
  The block is read again afterwards and the read fails if its hash
  changed.
- **Tron:** TronGrid-style HTTP API (`/wallet/getnowblock`,
  `/wallet/triggerconstantcontract` with `totalSupply()` and
  `"visible": true` so base58 addresses are accepted; the endpoint's
  own error text is surfaced on failure). `triggerconstantcontract`
  reads current state only, so the tip is re-read after the call and
  the read retries a bounded number of times (3) if it moved.
  Historical Tron reads are not supported.
- **Omni property 31:** JSON-RPC to a node given by the user
  (`omni_getproperty` `totaltokens`, `getblockhash`, `getblockcount`).
  `omni_getproperty` reads current tip state only, so the block count
  is re-read afterwards and the read retries a bounded number of
  times (3) if it moved; the recorded height is the actual tip, never
  a requested height. The response is checked to be for property 31,
  and `totaltokens` are token units: whole numbers with no decimal
  point are converted to 8-decimal base units like any other value.
  If no node is given, the Omni leaf is recorded as `NOT READ`. No
  explorer or aggregator figure is ever substituted as a chain read.
  Omni Explorer is a third-party index; if it were ever supported it
  would be labelled `third-party-index`, never `chain` (it is not
  supported by this tool).

Endpoints are command-line inputs with public defaults
(`https://ethereum-rpc.publicnode.com`, `https://api.trongrid.io`).
No API keys are stored in this repository.

## Amounts

Integer base units internally and in hashed content, stored as decimal
strings. Floats (JSON floats, Python floats, decimal strings with a
fraction in a base-unit field) are rejected.

## Optional inputs

- **Treasury address list per chain** (JSON containing only a
  `"source"` field saying where the list came from and an
  `"addresses"` list; any balance key in the input is rejected).
  Each balance is read from chain at the recorded block — Ethereum
  `eth_call balanceOf(address)` at that block, Tron
  `triggerconstantcontract balanceOf(address)`, Omni
  `omni_getbalance` for property 31 — and the raw responses are saved
  with endpoint, height and hash in the raw file's `_meta` and
  `treasury_calls`. Duplicate addresses (including Ethereum addresses
  differing only by case), invalid addresses, and addresses with no
  chain-read balance are rejected, as is a treasury total greater
  than total supply. Only in this case is the derived
  `authorized_minus_treasury_base_units` produced. User-supplied
  balances are never labelled `chain`.
- **Published comparison file:** Tether feed values with `source_url`
  and `retrieved_at`, labelled source `tether-published`. Chain values
  are compared with them, every difference is shown, and non-zero
  differences are labelled `unexplained` unless the input explains
  them. Chain values are never adjusted to match.

## Source labels

Every value in the snapshot carries a source label: `chain`,
`tether-published`, `third-party-index`, or `input`. The verifier
rejects a leaf where a field labelled `chain` does not match the saved
raw chain response, rejects raw data whose `_meta.source` is not
`chain`, and rejects a leaf whose `synthetic_fixture` flag disagrees
with its raw data. Treasury balances and derived treasury totals are
recomputed offline from the saved raw responses.

## Snapshot format

Canonical JSON: sorted keys, `,`/`:` separators, LF line ending, no
timestamps inside hashed content except recorded block times. The raw
responses used for each read are saved next to the snapshot under
`raw/`, each with endpoint, height and hash in its `_meta`. `SHA256SUMS`
covers the outputs. The snapshot header carries the Merkle root.

The `btc_address_balance` leaf type (slice 2, below) is optional:
snapshots without it (the original v1 shape) still verify, and the
verifier rejects unknown leaf types.

## BTC address balances (`btc_address_balance` leaf)

An optional input file lists Bitcoin addresses plus where the list
came from:

```json
{"source": "<where this list came from>", "addresses": ["<address>", "..."]}
```

The list is **user-supplied**: this tool does not claim any address
belongs to Tether or to anyone else. With `--btc-addresses`, one
`btc_address_balance` leaf (chain name `bitcoin`, so it sorts first
under the existing leaf-ordering rule: leaves ordered by chain name)
joins the Merkle tree. Without the input, no BTC leaf is produced.

It records, per address, the balance in **satoshis** (decimal-string
integers), their sum (`total_balance_satoshis`), and the Bitcoin
block height and hash. BTC amounts are kept entirely separate from
the USDT totals, do not enter any MCPR1 amount, and are not proof of
solvency. This shows coins existed at those addresses at that
height. It does **not** prove who controls them — proof of control
by signed messages is out of scope. This is not an audit.

Supported mainnet address types: P2PKH, P2SH, P2WPKH, P2WSH and
P2TR (every standard type the sources below return). Testnet and
other witness versions are rejected. Duplicate addresses —
including equivalent spellings such as uppercase vs lowercase
bech32, which decode to the same payload — invalid addresses,
negative amounts, floats, and sums over 21,000,000 BTC in satoshis
are rejected. The input list is bounded at 1,000 addresses.
Addresses are recorded sorted by their normalized form, which is
the leaf's deterministic ordering (verified offline).

### BTC sources (configurable, no API keys)

- **Your own Bitcoin node (preferred)**, `--btc-source-type
  bitcoin-node-rpc --btc-endpoint <your node URL>`: reads the tip,
  runs `scantxoutset start` with `addr(<address>)` descriptors,
  attributes each returned UTXO to an address by its output script,
  and reads the tip again. Balances from this source are labelled
  `chain`. RPC credentials, if needed, come only from environment
  variables named by `--btc-rpc-user-env` / `--btc-rpc-pass-env`;
  they are never stored in this repo or printed. Node BTC amounts
  are stored in raw responses as decimal strings so satoshis are
  recomputed exactly (never via binary floats).
- **Public explorer**, `--btc-source-type explorer --btc-endpoint
  <API base>` (default `https://mempool.space/api`): reads the tip
  and each address (Esplora shape, integer-satoshi `chain_stats`),
  then reads the tip again. This is **explorer-derived data** from a
  third party: its values are labelled `third-party-index`, never
  `chain`, and never presented as a read from your own node.

The exact source type and endpoint are recorded in the leaf and in
the raw response `_meta`. Public endpoints are trusted for what they
return unless you run your own node.

Both sources are **tip-only**. If the tip changes during a read, the
read retries up to 3 times and then fails. Neither source can read
an older height, so `verify --refetch` against a BTC leaf fails
clearly when the recorded height is no longer the tip.

Raw BTC responses are saved at `raw/bitcoin_raw.json` (with
endpoint, height and hash in `_meta`) and covered by `SHA256SUMS`.
Offline verify recomputes every per-address balance and the sum
from that raw response; `verify --refetch` re-reads the source at
the tip (see the tip-only limit above).

## Merkle tree

Leaves are ordered by chain name (`ethereum`, `omni`, `tron`).

- leaf hash = `SHA-256(0x00 || canonical leaf bytes)`
- node hash = `SHA-256(0x01 || left || right)`
- an odd node is promoted unchanged (not duplicated)

The root is in the snapshot header (`merkle_root`).

## MCPR1 anchor payload

The anchor uses the existing MCPR1 format from
`rust/crates/mastercoin-issuer` (`src/proof_of_reserve.rs`, `por-sign` /
`anchor-por`) and `doc/mastercoin/L1-ANCHOR-SPEC.md` section 3. This
Python tool produces byte-identical MCPR1 payloads (72 bytes) and the
83-byte Class C `OP_RETURN` script, and computes the attestation
digest exactly as `ReserveClaim::signing_digest()` does
(`tagged_hash("MC_ISSUER_POR_V1", ...)`), with pure-Python BIP-340
Schnorr signing/verification (stdlib only).

`report_sha256` in the off-chain attestation is the SHA-256 of the
canonical snapshot file. **MCPR1 carries the attestation digest on
chain, not the report hash**, so verification needs the off-chain
attestation (`attestation.json`): the verifier recomputes the digest
from the attestation, checks both signatures, checks
`report_sha256 == SHA-256(snapshot)`, and checks the digest equals the
MCPR1 anchor's `attestation_digest`.

MCPR1 refuses `offchain_reserves < l1_circulating` and names one
property. This tool uses **property 31** and sets both amount fields to
**0 / 0**. `0 >= 0` satisfies the MCPR1 check, and 0/0 is a neutral
value that cannot be read as a solvency claim about USDT: this tool
makes no claim that anything backs USDT, and the anchor must not be
quoted as "100% reserved" (the Rust `reserve_ratio_bps` returns 10000
for `l1 == 0` by convention; that convention is not a claim here).

Signing needs an issuer key and a **distinct** auditor key. Keys are
supplied via `env:VAR` or `file:PATH` (hex) and are never printed or
committed. Tests generate throwaway keys in memory inside the test.

**Nothing is broadcast, on any network, including Signet.** The anchor
command produces the unsigned anchor payload only. Signet anchoring is
**NOT DONE**. A local regtest anchor would be allowed but is not done
here.

## Usage

```sh
cd contrib/mastercoin/reserve-verify

# Offline snapshot from recorded fixtures (synthetic, labelled as such)
python3 reserve_verify.py snapshot --fixtures fixtures --out out/

# Live snapshot (public endpoints by default; Omni NOT READ without a node)
python3 reserve_verify.py snapshot --out out/ \
  --eth-endpoint https://ethereum-rpc.publicnode.com \
  --tron-endpoint https://api.trongrid.io \
  --omni-endpoint http://127.0.0.1:8332   # optional, your own node

# Optional inputs
python3 reserve_verify.py snapshot --fixtures fixtures --out out/ \
  --treasury treasury.json --published published.json

# BTC balances from recorded (synthetic) fixture + user-supplied list
python3 reserve_verify.py snapshot --fixtures fixtures --out out/ \
  --btc-addresses fixtures/bitcoin_addresses.json

# BTC balances live from your own node (preferred) or an explorer
python3 reserve_verify.py snapshot --out out/ --btc-addresses btc.json \
  --btc-source-type bitcoin-node-rpc --btc-endpoint http://127.0.0.1:8332
python3 reserve_verify.py snapshot --out out/ --btc-addresses btc.json \
  --btc-source-type explorer --btc-endpoint https://mempool.space/api

# Anchor payload (keys via env, never committed). NOT broadcast.
ISSUER_SK=<hex> AUDITOR_SK=<hex> python3 reserve_verify.py anchor \
  --snapshot out/snapshot.json --out out/ \
  --issuer-key env:ISSUER_SK --auditor-key env:AUDITOR_SK

# Verify offline
python3 reserve_verify.py verify --snapshot out/snapshot.json \
  --attestation out/attestation.json --anchor out/anchor_payload.hex

# Verify + check anchor bytes are inside a supplied transaction/script hex
python3 reserve_verify.py verify --snapshot out/snapshot.json \
  --attestation out/attestation.json --tx tx.hex

# Verify + refetch at the recorded heights from user-chosen endpoints
python3 reserve_verify.py verify --snapshot out/snapshot.json \
  --attestation out/attestation.json --refetch \
  --eth-endpoint https://ethereum-rpc.publicnode.com \
  --tron-endpoint https://api.trongrid.io
```

Anchor-in-transaction checking can also reuse
`contrib/mastercoin/tools/verify_l1_anchor.py`, which decodes MCPR1.

## Verify command

Offline verification recomputes each leaf from the saved raw responses,
rebuilds the Merkle root, checks the snapshot SHA-256 equals the
attestation `report_sha256`, checks the attestation digest equals the
MCPR1 anchor, and (if a transaction is supplied) checks the anchor
bytes are in it. Any mismatch exits non-zero.

With `--refetch`, each chain is re-read at the recorded height from a
user-chosen endpoint and block hash, values and treasury balances
must match. Ethereum supports historical reads at the recorded
block. Tron and Omni do not: their calls read current state only, so
if the recorded height is not the current tip, `--refetch` fails with
a clear `historical refetch unsupported` error instead of comparing
current state to an old block. A public endpoint is trusted for what
it returns unless you run your own node.

## Tests

```sh
python3 -m unittest discover -s contrib/mastercoin/reserve-verify -p 'test_*.py' -v
```

Offline only. Negative tests (each must fail non-zero, not warn):
tampered leaf amount; wrong block height with hash unchanged; block
hash not matching the height; removed chain leaf; added chain leaf; a
tether-published figure placed in a field labelled `chain`; float or
non-integer amount; attestation `report_sha256` mismatch; anchor
digest mismatch; a user-supplied treasury balance labelled `chain`;
an altered treasury balance; duplicate (case-variant), invalid or
missing treasury balances and treasury totals over supply; changed
Tron/Omni block during a read; historical Tron/Omni refetch; raw
`_meta.source` not `chain`; a synthetic flag disagreeing with raw
data. Positive checks cover Tron `"visible": true` and error
surfacing, and Omni whole-number `totaltokens` conversion.
BTC (`test_btc_balances.py`): altered per-address
balance; altered sum; wrong height or hash; duplicate address
counted twice (including uppercase/lowercase bech32 duplicates at
input time); an address the source cannot parse / missing from the
raw response; missing raw response; explorer data mislabelled as
`chain`; tip-only `--refetch` of an older height.

## Fixtures

`fixtures/` contains recorded-shape chain responses saved with
endpoint, height and hash. They are **synthetic**: the block hashes are
derived hashes and only the heights/totalSupply values above are real
(checked 31 Dec 2026). They are labelled `"synthetic": true` in
`_meta`, and synthetic fixtures are kept only as explicitly labelled
test data. Replacing the main positive fixtures with real recorded
responses is **NOT DONE**: the sandbox used for this change could not
reach public endpoints, and no recorded response was fabricated.
**LIVE READ NOT TESTED** in CI. No Omni fixture exists: Omni
is `NOT READ` in fixture mode. `fixtures/bitcoin_raw.json` is likewise
**synthetic** (invented balances at height 900000, labelled as such);
a real recorded BTC response is **NOT DONE**, and a live BTC read is
**NOT TESTED**.

## Limits

- This is **not an audit**. No affiliation with Tether.
- "Authorized but not issued" and "quarantined" are Tether-reported
  unless treasury addresses are supplied and read from chain.
- Chains not included (only Ethereum, Tron, Omni property 31) are not
  covered.
- Public RPC endpoints are trusted for what they return unless you run
  your own node.
- BTC balances show coins existed at the listed (user-supplied)
  addresses at that height only. They do not prove who controls the
  addresses, do not claim any address belongs to Tether, and are not
  proof of solvency. BTC sources are tip-only (no older heights).
- The MCPR1 anchor's 0/0 amounts make no solvency claim.
- MCPR1 carries the attestation digest, not the report hash:
  verification needs the off-chain attestation.
- Experimental, not audited.

