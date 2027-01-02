# Explorer Integration Guide — Mastercoin on Bitcoin Signet (including #751 shielded transfers)

This is a plain guide for a block explorer maintainer who wants to list and decode
Mastercoin transactions on public Bitcoin Signet, including the Plonky3 STARK
shielded transfers from #751. Every claim in this document was checked against the
source in this tree. Where something is not available, it says so plainly.

> **A note on names.** The built binaries provide `mastercoin-qt`
> (`omnicore-qt`), `mastercoind` (`omnicored`) and `mastercoin-cli`
> (`omnicore-cli`). The RPCs are still called `omni_*` and the consensus code is
> still under `src/omnicore` for compatibility.

## 1. Networks and activation

Public Bitcoin Signet is selected with `-signet` (or `-chain=signet`). Both forms
are defined in `src/chainparamsbase.cpp` (`SetupChainParamsBaseOptions`).

Shielded private transfers are gated by `PRIVATE_TRANSFER_FEATURE_BLOCK`
(`FEATURE_PRIVATE_TRANSFER`). The exact values in `src/omnicore/rules.cpp` are:

Mainnet (`CMainConsensusParams`, around line 283):

```cpp
PRIVATE_TRANSFER_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK;
```

Testnet (`CTestNetConsensusParams`, around line 341):

```cpp
PRIVATE_TRANSFER_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK;
```

Signet (`CSigNetConsensusParams`, around line 398):

```cpp
PRIVATE_TRANSFER_FEATURE_BLOCK = 0; // Plonky3 private transfers active from genesis on signet (issue #751)
```

Regtest (`CRegTestConsensusParams`, around line 455):

```cpp
PRIVATE_TRANSFER_FEATURE_BLOCK = 0; // Plonky3 private transfers active from genesis on regtest (issue #751)
```

So shielded transfers are active from genesis on Signet and Regtest, and stay
off on Mainnet and Testnet. Mainnet shielded activation stays off until a
maintainer sets an activation height in a separate, explicit change. An explorer
that follows Mainnet only will never see shielded activity.

## 2. Running your own Signet node

Build per [`doc/build-unix.md`](../build-unix.md) (autotools):

```sh
./autogen.sh
./configure
make -j"$(nproc)"
```

Start the daemon with `-signet` (for example `mastercoind -signet`, or
`omnicored -signet`). The options `-signet` / `-chain=signet` are defined in
`src/chainparamsbase.cpp`; `-signetchallenge` and `-signetseednode` are the
standard Bitcoin Core Signet options for choosing a challenge or seed.

The default Signet RPC port is **38332**, defined in `src/chainparamsbase.cpp`:

```cpp
} else if (chain == CBaseChainParams::SIGNET) {
    return std::make_unique<CBaseChainParams>("signet", 38332, 38334);
```

(Mainnet 8332, testnet 18332, regtest 18443 — same file.)

### Does an explorer need `-txindex`?

Not for block-by-block scanning. The following is how this code behaves; see the
cited lines before relying on it:

- The `-txindex` flag maintains a full transaction index "used by the
  `getrawtransaction` rpc call" (`src/init.cpp`, `argsman.AddArg("-txindex", ...)`
  and `src/node/transaction.cpp` / `src/node/transaction.h`).
- An explorer that walks blocks with `getblock <hash> 2` reads each block from
  the block files; it does not need the txindex. (`omni_listblocktransactions`
  itself reads the block with `node::ReadBlockFromDisk` in `src/omnicore/rpc.cpp`.)
- `getrawtransaction` on arbitrary confirmed txids does need the txindex when
  the tx is not in the mempool or a wallet. Without it, confirmed txids must be
  found by scanning blocks.

So: a block-walking explorer does not need `-txindex`. A lookup-by-txid explorer
does, or it must resolve txids through blocks. There is no Mastercoin-specific
extra flag for shielded transfers; the pool state is rebuilt from consensus
during block processing (`omnicore.log` lines in §7).

## 3. Transparent Mastercoin (Omni Class C) transactions

Ordinary Mastercoin token transfers are Omni Class C transactions: an
`OP_RETURN` output whose push starts with the bytes `omni` followed by the
Omni payload.

The two RPCs explorers already know are:

- `omni_listblocktransactions` — lists the Omni txids in one block, by height or
  block hash (`src/omnicore/rpc.cpp`, `omni_listblocktransactions`).
- `omni_gettransaction` — returns the decoded Omni fields for one txid
  (`src/omnicore/rpc.cpp`, `omni_gettransaction`). A txid with no Omni protocol
  message returns the error string `No Omni Layer Protocol transaction`
  (thrown in `src/omnicore/rpc.cpp` and mapped from `MP_TX_IS_NOT_OMNI_PROTOCOL`
  in `src/omnicore/errors.h`).

An offline decoder for the payloads is provided at
`contrib/mastercoin/tools/decode_mastercoin_tx.py` (stdlib Python 3.9+, no
dependencies). It decodes raw payloads, `OP_RETURN` `scriptPubKey`s, and full
serialized transactions, and it computes a recipient reference output using
the simplified rule noted under "Class C recipient reference rule" below.

### Class C recipient reference rule

`omnicored` picks the Class C recipient reference from the spendable outputs,
**skipping `ExodusAddress`** (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` on mainnet,
`mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv` on testnet/Signet), in
`src/omnicore/omnicore.cpp:1140-1171`. With exactly one potential reference
output, that output is the reference. With multiple potential reference
outputs, the code first ignores the **first output paying the sender** as
change (`addr == strSender && !changeRemoved`,
`src/omnicore/omnicore.cpp:1162-1163`), then picks the **highest-`vout`**
remaining output (`strReference = addr; // this may be set several times, but
last time will be highest vout`, `src/omnicore/omnicore.cpp:1166`). So placing
BTC change after the recipient output does not by itself misroute tokens:
that change is ignored when it is the first sender-paying output. Using the
Exodus address as a placeholder recipient still misroutes, because Exodus
outputs are never the reference. Explorer code that re-implements this
selection must copy the multi-candidate sender-change rule exactly.
`contrib/mastercoin/tools/decode_mastercoin_tx.py` only implements the
simpler highest-`vout` non-Exodus rule (`decode_mastercoin_tx.py:402-404`);
it does not implement the first-sender-output change ignore, so do not rely
on it for the multi-candidate case.

## 4. Shielded transfers (#751): how to recognise the carrier

A shielded transfer is not an `OP_RETURN` at all. It is a Taproot script-path
spend. The rules below come from `src/omnicore/privatetransfer.h` and
`src/omnicore/privatetransfer.cpp`.

- The carrier is input 0 only. Later inputs are never inspected
  (`HasPrivateTransferCarrier` checks `tx.vin[0]`).
- Input 0 must spend a **P2TR output**: a witness-program output with version 1
  and a 32-byte program (`IsP2TRInput` in `privatetransfer.cpp`). Spends through
  the key path do not carry a transfer.
- The witness of input 0 is exactly three stack items, with no annex:
  `[64-byte Schnorr signature, leaf script, 33-byte control block]`
  (`ProcessPrivateTransfer` in `privatetransfer.cpp`). The old P2WSH
  witness-chunk carrier is not recognised.
- The control block must satisfy `(byte & 0xfe) == 0xc0` on its first byte
  (consensus checks `(stack[2][0] & 0xfe) != 0xc0` and refuses otherwise), and
  the control block bytes 1..33 must equal the leaf key. So the accepted first
  bytes are `0xc0` and `0xc1`.
- The leaf script is one envelope:
  `OP_0 OP_IF <pushes> OP_ENDIF <32-byte x-only key> OP_CHECKSIG`
  (`ExtractPrivateTransferWire` in `privatetransfer.cpp`). The pushes are
  canonical minimal pushes, each at most 520 bytes (Bitcoin's push limit), with
  every non-final slice exactly 520 bytes. Any extra opcode, non-minimal push,
  or trailing byte refuses the carrier.
- Concatenating the pushes gives the full MCPT wire (next section). The first
  push starts with `MCPT` (checked by `LeafStartsWithMCPT`).

A practical detection recipe for an explorer: for each tx, look at input 0; if
it spends a P2TR output and its witness has exactly 3 items with a 64-byte first
item and a 33-byte third item, and the middle item parses as an envelope whose
first push starts with `MCPT`, then decode the concatenated pushes as the wire
below. The node classifies candidates with `HasPrivateTransferCarrier`. If the
strict parse then fails, only the carrier is refused (negative return from
`ProcessPrivateTransfer`, `src/omnicore/privatetransfer.cpp`). The Bitcoin block
is **not** refused: `ProcessTransaction` (`src/omnicore/omnicore.cpp` lines
1908-1916) records the result and block processing continues
(`src/omnicore/validationinterface.cpp` lines 282-284 and 461-466), so a
confirmed block **can** contain a refused carrier (log lines in §7).

## 5. MCPT wire layout

Source: `rust/crates/mastercoin-consensus-ffi/src/wire.rs` (layout comment plus
`encode` / `decode`). All integers are **big-endian**; decoding fails closed on
any truncation, unknown tag, oversize length, or trailing byte.

```text
"MCPT" || version u8 (=1) || network u8 || asset u32 || mode u8
|| delta_amount u64 || bound_flag u8 [|| bound_account 33]
|| merkle_root 32 || nullifiers 2x32 || new_commitments 2x32
|| shield_flag u8 [|| from 33 || nonce u64 || signature 64]
|| memo_len u16 || memo || proof_len u32 || proof
```

Field notes:

- `asset` is the property id (for example `1` = MSC).
- `mode` is one of `0` Private Transfer, `1` Shield, `2` Unshield
  (`PrivateDeltaMode` in `rust/crates/mastercoin-ledger-core/src/types.rs`).
- `network` is the `LedgerNetwork` tag (`rust/crates/mastercoin-ledger-core/src/types.rs`):
  `0` mainnet, `1` testnet, `2` signet, `3` regtest.
- `bound_flag` is `1` when `bound_account` (33 bytes) is present, else `0`.
- `shield_flag` is `1` when the shield authorisation block
  (`from` 33, `nonce` u64 BE, `signature` 64) is present, else `0`.
- `memo` is at most 512 bytes (`MAX_ENCRYPTED_MEMO_BYTES` in
  `rust/crates/mastercoin-ledger-core/src/types.rs`); `proof` is at most 262144
  bytes (`MAX_STARK_PROOF_BYTES`).
- The whole wire is capped in C++ at `262144 + 512 + 1024` bytes
  (`MAX_MCPT_WIRE_BYTES` in `privatetransfer.cpp`).

### What `bound_account` means per mode

Verified in `rust/crates/mastercoin-consensus-ffi/src/lib.rs`
(`pre_validate`) and `rust/crates/mastercoin-ledger-core/src/types.rs`
(`PrivateTransferStatement::bound_account`):

- `Shield` (mode 1): `bound_account` is `Some(auth.from)` — the transparent
  sender key debited on the transparent side. The code requires
  `st.bound_account == Some(auth.from)` exactly.
- `Unshield` (mode 2): `bound_account` is the transparent recipient key
  credited. The credited address is derived from these 33 bytes; an off-curve
  key is refused (it has no private key, so the credit would be unspendable).
- `Transfer` (mode 0): `bound_account` is `None`; the code requires
  `delta_amount == 0`, `bound_account.is_none()`, and `shield_auth.is_none()`.
  Transfer delta is therefore always `0`.

## 6. Public vs private

Almost everything in the wire is **public on chain** — it sits in the
witness in plain form. The one exception is the memo: the wire carries
encrypted memo bytes (`encrypted_memos`, capped at
`MAX_ENCRYPTED_MEMO_BYTES` = 512 in
`rust/crates/mastercoin-ledger-core/src/types.rs:66`), so the memo field is
on chain but its contents are ciphertext, opaque to an explorer.

| Public in the witness | Private (not on chain) |
| --- | --- |
| `mode`, `asset` (property id), `delta` (Shield/Unshield amount; Transfer delta is 0) | Amounts and recipients of Private Transfers (`delta` is 0) |
| `bound_account` (sender key on Shield, recipient key on Unshield) | Note contents |
| `merkle_root` (current note root) | `smsc1` / `msc1` shielded addresses do **not** appear on chain — a shielded address is a wallet-side receive address, not a chain identifier |
| Both `nullifiers` (32 bytes each) | |
| Both `new_commitments` (32 bytes each) | |
| Shield authorisation (`from`, `nonce`, `signature`) when present | |
| Encrypted memo bytes (opaque to an explorer) | |
| Proof bytes (verifiable by the node, not by an explorer renderer) | |

Nullifiers and commitments are **public identifiers, not amounts**. A nullifier
proves "this note is spent" without revealing which one; a commitment proves
"a new note exists" without revealing its amount or recipient. An explorer can
display them as hex identifiers. It cannot recover amounts or recipients from
the wire.

## 7. How an explorer learns the consensus verdict today

Plainly: today there is **no RPC that returns the consensus verdict for one
shielded tx**.

- `omni_gettransaction` returns **`No Omni Layer Protocol transaction`** for a
  shielded carrier. `omni_gettransaction` calls
  `populateRPCTransactionObject` (`src/omnicore/rpc.cpp:2535-2536`), which
  calls `ParseTransaction` (`src/omnicore/rpctxobject.cpp:92`). A negative
  parse result other than `-101` becomes `MP_TX_IS_NOT_OMNI_PROTOCOL`
  (`src/omnicore/rpctxobject.cpp:93-98`), because a Taproot MCPT carrier has
  no Omni Class A/B/C marker; `PopulateFailure` then throws the error
  (`src/omnicore/rpc.cpp:104-105`).
- `omni_listblocktransactions` **does not list** shielded carriers. Its loop in
  `src/omnicore/rpc.cpp` only appends txids with `pDbTransactionList->existsMPTX(tx->GetHash())`.

Both behaviours were also observed live against the public Signet #767 node on
**30 Dec 2026** (this is a dated observation, not a claim about every future
node).

The only verdicts an explorer can read today are the log lines in
`omnicore.log`, written from `ProcessPrivateTransfer` in
`src/omnicore/privatetransfer.cpp`. Internally the node also records the
processing result for a diverted carrier in its transaction database
(`pDbTransaction->RecordTransaction(tx, nBlock, idx, pt_ret)` in
`src/omnicore/omnicore.cpp:1911`, stored by `COmniTransactionDB` in
`src/omnicore/dbtransaction.cpp:110`), but no RPC surfaces that record for a
shielded carrier, because `omni_gettransaction` fails at the parse step
above. The log lines are:

- Applied: `MCPT: applied mode <m> delta <d> property <p> in tx <txid>`
- Refused lines (from the same file):
  - `MCPT: non-canonical taproot carrier in tx <txid>`
  - `MCPT: malformed carrier in tx <txid> (have <n>, want <m>)`
  - `MCPT: refused for invalid or non-fungible property <p> in tx <txid>`
  - `MCPT: shield refused, <addr> is frozen for property <p>`
  - `MCPT: shield refused, <addr> lacks <d> of property <p>`
  - `MCPT: unshield refused, <addr> is frozen for property <p>`
  - `MCPT: unshield of <d> exceeds pool reserve for property <p>`
  - `MCPT: unshield of <d> would overflow <addr> for property <p>`
  - `MCPT: pool checkpoint failed before apply in tx <txid>`
  - `MCPT: private transfer refused by FFI (code <n>) in tx <txid>`
  - `MCPT: tally settlement failed, pool rolled back in tx <txid>`

An explorer that wants the verdict today must either parse these log lines
from a node it controls or decode the wire and verify the proof itself. This
guide deliberately does not propose consensus changes.

## 8. Read-only pool RPCs (from #880, on current main)

Three read-only RPCs exist on current `main` to query the shielded pool. They
are **node-local JSON-RPC** (run them against your own node, e.g. with
`mastercoin-cli -signet …`), not a public endpoint. Field names below are
copied from the `RPCHelpMan` definitions in `src/omnicore/rpc.cpp`.

### `omni_getprivatepoolinfo`

Argument: `propertyid` (optional number). Returns:

| Field | Meaning |
| --- | --- |
| `activated` (bool) | whether `FEATURE_PRIVATE_TRANSFER` is active at the current height |
| `block` (number) | current Omni consensus block height |
| `note_count` (number) | note commitments currently in the Merkle tree |
| `entry_cap` (number) | leaf count at which new Shield/Transfer entries stop (exit reserve) |
| `tree_capacity` (number) | total leaf capacity (`2^20`) |
| `remaining_entry_slots` (number) | remaining 2-leaf Shield/Transfer slots before exit-only mode |
| `exit_only_mode` (bool) | Shield/Transfer closed while Unshield exits stay open |
| `terminal_drain_mode` (bool) | tree full; Unshield drains without leaf insertion |
| `current_note_root` (hex) | current 32-byte Poseidon2 Merkle root hex (empty if tree empty) |
| `propertyid` (number, optional) | queried property id (when supplied) |
| `shielded_supply` (string, optional) | formatted shielded supply (when supplied) |
| `shielded_supply_raw` (number, optional) | raw base-unit shielded supply (when supplied) |

### `omni_getprivatepoolleaves`

Arguments: `startindex` (number, default `0`), `count` (number, default `1024`,
range **1..4096**). Returns:

| Field | Meaning |
| --- | --- |
| `activated` (bool) | whether the feature is active at the current height |
| `block` (number) | current Omni consensus block height |
| `total_leaves` (number) | total leaves in the note Merkle tree |
| `start_index` (number) | requested starting leaf index |
| `returned` (number) | leaves returned in this page |
| `current_note_root` (hex) | current Merkle root hex (empty if tree empty) |
| `leaves` (array of hex) | ordered 64-char hex note commitments |

### `omni_isprivatenullifierspent`

Argument: `nullifier` (64-character hex, 32 bytes). Returns:

| Field | Meaning |
| --- | --- |
| `activated` (bool) | whether the feature is active at the current height |
| `block` (number) | current Omni consensus block height |
| `nullifier` (hex) | normalized lowercase 64-char hex nullifier |
| `spent` (bool) | true if the nullifier is in the spent set |

Availability note: the public verifier's #767 node predates these RPCs — a live
call on **30 Dec 2026** returned `method not found`. Use a recent node build
from `main` for these calls.

## 9. Address formats

Mastercoin exposes **one** user-facing Bech32m shielded address family —
`msc1` / `smsc1` / `tmsc1` / `rmsc1` — defined normatively in
`UNIFIED-MSC1-ADDRESS-SPEC.md` (copied from its §3.1 table; checked against
`ADDRESS-FORMATS.md`). The payload has a leading version byte: `v0` is
`version(0x00) || pk_hash(32)` (33 bytes) and `v1` is
`version(0x01) || pk_hash(32) || mcqr_scheme(1) || mcqr_pq_root(32)` (66 bytes).
`msc1` `v1` adds the `#271` MCQR post-quantum recovery root to `v0`.

| Prefix | Network (HRP) | `v0` length (33 B) | `v1` length (66 B) | Status |
| --- | --- | --- | --- | --- |
| `msc1...` | Mainnet (`msc`) | 63 chars | 116 chars | live format; mainnet shielded use parked behind activation gate |
| `smsc1...` | Signet (`smsc`) | 64 chars | 117 chars | live on public Signet |
| `tmsc1...` | Testnet (`tmsc`) | 64 chars | 117 chars | same format; testnet shielded use not activated |
| `rmsc1...` | Regtest (`rmsc`) | 64 chars | 117 chars | same format |

Retired prefixes: `mscp1...` / `smscp1...` (and `tmscp1...` / `rmscp1...`) were
the old pool-less Plonky3 prefixes; they are **retired and rejected** (see the
`InvalidHrp` rejection vectors in `UNIFIED-MSC1-ADDRESS-SPEC.md` §6.2). The
deferred off-chain pool prototype uses internal prefixes **`mscpool1...` /
`smscpool1...`** (plus `tmscpool1...` / `rmscpool1...`), ~2,015–2,017 chars with
4-byte hash checksums — never confuse them with `msc1...` addresses.

### Canonical vectors (from `UNIFIED-MSC1-ADDRESS-SPEC.md` §6.1, copied exactly)

Reference inputs: `pk_hash` = `0000000b00000016000000210000002c00000037000000420000004d00000058`,
`mcqr_scheme` = `0x01`, `mcqr_pq_root` = `101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f`.

| Vector | Version | Len | Address |
| --- | --- | --- | --- |
| `V0_MAINNET` | `0x00` | 63 | `msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6` |
| `V0_SIGNET` | `0x00` | 64 | `smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu` |
| `V0_TESTNET` | `0x00` | 64 | `tmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sgclhu0` |
| `V0_REGTEST` | `0x00` | 64 | `rmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sjpr0e8` |
| `V1_MAINNET` | `0x01` | 116 | `msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ul680km` |
| `V1_SIGNET` | `0x01` | 117 | `smsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9u0hpdln` |
| `V1_TESTNET` | `0x01` | 117 | `tmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ue4ujr3` |
| `V1_REGTEST` | `0x01` | 117 | `rmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uxyc8mq` |

(Lengths re-checked against these strings: mainnet is one character shorter
because its HRP is 3 bytes, not 4.)

## 10. Public Signet verifier

- Viewer: <https://signet.mastercoin.org/>
- Read-only JSON API: <https://signet-api.mastercoin.org/>
  (endpoints include `/`, `/blocks/tip/height`, `/blocks/tip/hash`,
  `/tx/<txid>`, `/address/<addr>`, `/verify/<txid>`, `/summary`, `/health`)
- Faucet: <https://signet.mastercoin.org/faucet>

The verifier is a **convenience viewer, not a consensus source**. Treat its
display of a verdict as what its node decided, not as the network rule.

Dated observations (**30 Dec 2026**): the verifier's Mastercoin node was at
block **336596** while the Signet tip was **337435**, so it can miss newer
Mastercoin transactions. `/address` returns **HTTP 500 for `smsc1` strings**.
These are point-in-time observations, not guarantees about later behaviour.

## 11. Live examples

Real confirmed Signet carriers (dated observation, **30 Dec 2026**):

| Kind | Tx | Block |
| --- | --- | --- |
| Shield | `aac3787846d44b3000e371b4f4dd5490893eae98edaf72227e24f0db9db5d8d9` | 336583 |
| Private Transfer | `bd16d3aa3e99ecbf8533e8dd16e48349bbb892502e040d758cd8a407bb2e1dd3` | 336585 |
| Unshield | `4371e359309fb510c93acf448e145dc610d79f7c0ec0fec691852fe42faa7317` | 336587 |
| Funding Simple Send | `ebcc24d0f59889d44ce9171031a8705db1d445ca687539d32d7832a52a8af06f` | 336580 |

Decoded public wire fields for these (from `wire.rs`): Shield has mode `1`,
delta `10000000`, property `1`, network `2` (Signet); Private Transfer has mode
`0`, delta `0`; Unshield has mode `2`, delta `6000000`. The funding Simple Send
is an ordinary Class C transaction (§3); the other three are MCPT carriers (§4
+ §5).

## 12. Not available yet

Saying plainly what an explorer cannot do today:

- **No public RPC endpoint for shielded data.** The pool RPCs in §8 are
  node-local JSON-RPC; there is no hosted public endpoint to point a UI at.
- **No RPC or index listing shielded transfers.** The
  `omni_listblocktransactions` help says it "Lists all Omni transactions in
  a block" (`src/omnicore/rpc.cpp:2385`), but its loop only returns txids in
  the MPTX list (`pDbTransactionList->existsMPTX`,
  `src/omnicore/rpc.cpp:2441`), and shielded carriers are diverted before
  any `recordTX` into that list (§7), so they are never listed. An explorer
  must scan Taproot witnesses for the carrier shape in §4.
- **No decoded nullifiers/commitments in the verifier API.** The verifier's
  JSON API does not return the decoded §6 public fields (nullifiers,
  commitments, Merkle root) — an explorer must decode the wire itself (§5).
- **No Signet lookup in the web wallet balance page.** `wallet.mastercoin.org/lookup.html`
  is mainnet only.
- **No sending from the web wallet.** Shielded sends are done from the CLI
  (`mastercoin-private-sender`), not from the web wallet.

