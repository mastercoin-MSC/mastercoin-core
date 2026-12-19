# Indexer parity audit: `mastercoin-indexer` vs `omnicored` Class A/B/C parsing

- **Author:** DeepSeek pilot lane (`deepseek-opencode`, `deepseek-v4-pro`).
- **Repository:** `mastercoin-MSC/mastercoin-core`, branch `deepseek/indexer-parity-audit-20261219` (base `main`).
- **Job:** `20261219-1055-deepseek-indexer-parity-audit`.
- **Target:** `rust/crates/mastercoin-indexer` (and the `mastercoin-wire` primitives it leans on)
  vs `src/omnicore` parsing rules on current `main`.
- **Method:** static read of both code paths. C++ side: `src/omnicore/omnicore.cpp`
  (`GetEncodingClass`, `parseTransaction`), `src/omnicore/rules.cpp` (`IsAllowedInputType` /
  `IsAllowedOutputType`, consensus params), `src/omnicore/tx.cpp` (`interpret_*`),
  `src/omnicore/script.cpp` (`SafeSolver`, `GetScriptPushes`, `ExtractOmniDestination`).
  Rust side: `rust/crates/mastercoin-indexer/src/{parse,rpc,state}.rs`,
  `rust/crates/mastercoin-wire/src/{script,payload,address}.rs`. No Rust toolchain is
  guaranteed in this environment; findings are static-inspection (code-path traced on both
  sides). This audit is the systematic sweep; the fix job for finding 456-3 is filed separately
  and is not performed here.

---

## 0. The one-line diagnosis

`parse_class_c_tx` never receives a **block height**, so it cannot apply any of the
activation/allow-list gating that `omnicored` centralises in `IsAllowedOutputType` /
`IsAllowedInputType`. On mainnet the most consequential gate is not a historical threshold but a
**permanent** one: `WITNESS_V0_BLOCK` and `WITNESS_V1_BLOCK` are `NEVER_ACTIVATED_BLOCK`, so
`omnicored` never treats a native-segwit or taproot output as a valid Omni reference, whereas the
indexer always does. That single difference (finding 456-3) is live on current mainnet, and two
further divergences compound it (empty-reference send-to-self, and the sender-input type gate).

---

## 1. Parity surface summary

| Area | Verdict |
|---|---|
| Encoding-class detection | **Class C only.** Class A and Class B not implemented (F-4). |
| Sender identification (Class C) | Mostly parity; input-type gate missing (F-3); QSB sender not implemented (F-7). |
| Output enumeration + reference selection | Algorithm parity, but the output allow-list is not applied (F-1). |
| Exodus handling (reference skip) | Parity, except cross-network hash matching (F-6); Exodus crowdsale not reconstructed (F-4). |
| Class C payload extraction | Parity (F-9). |
| Payload decoding | Parity for consensus-active types (F-10); strictness drift on pegged types (F-8). |
| Validity edge cases | Empty reference divergence (F-2); empty/truncated payloads parity (F-10). |
| Dust thresholds | Not part of the parsing surface (wallet-side); N/A (F-11). |

---

## 2. Findings

### F-1 — Class C reference selection ignores `IsAllowedOutputType` (finding 456-3)

**Verdict: DIVERGENT — CONFIRMED — HIGH (wrong credit on mainnet).**

`omnicored` builds the candidate list `address_data` (used both for reference selection and the
SendToMany valid-address map) only from outputs that pass *three* gates:

```cpp
// src/omnicore/omnicore.cpp:1008-1034
if (!GetOutputType(wtx.vout[n].scriptPubKey, whichType))   continue;
if (!IsAllowedOutputType(whichType, nBlock))               continue;   // <-- the gate
if (ExtractOmniDestination(wtx.vout[n].scriptPubKey, nBlock, dest)) {
    if (!(dest == ExodusAddress())) { ... mp_tx.addValidStmAddress(n, address); }
}
```

On mainnet, `IsAllowedOutputType` is *permanently* false for witness programs, because the
v0.12.0.1 consensus parameters deliberately never activate them:

```cpp
// src/omnicore/rules.cpp:249-251  (CMainConsensusParams)
// v0.12.0.1 never allows witness outputs/inputs on mainnet; keep that, do not use the 999999 sentinel
WITNESS_V0_BLOCK = NEVER_ACTIVATED_BLOCK;
WITNESS_V1_BLOCK = NEVER_ACTIVATED_BLOCK;
```

```cpp
// src/omnicore/rules.cpp:597-602
case TxoutType::WITNESS_V0_KEYHASH:
case TxoutType::WITNESS_V0_SCRIPTHASH:
    return (params.WITNESS_V0_BLOCK <= nBlock);   // INT_MAX <= nBlock == false, always
case TxoutType::WITNESS_V1_TAPROOT:
    return (params.WITNESS_V1_BLOCK <= nBlock);   // same
```

The indexer has no such gate. `script_pubkey_to_address` recognises `P2WPKH`/`P2WSH`/`P2TR`
unconditionally and `parse_class_c_tx` puts them straight into `non_exodus_outputs`:

```rust
// rust/crates/mastercoin-indexer/src/parse.rs:178-189
for (vout_idx, txo) in tx.outputs.iter().enumerate() {
    if let Some(addr) = script_pubkey_to_address(&txo.script_pubkey, network) {
        if is_exodus_address(&addr) { continue; }
        ... stm_outputs.insert(...); non_exodus_outputs.push(encoded);
    }
}
```

`parse_class_c_tx` (parse.rs:166) takes `(tx, sender, network)` — **no `nBlock`** — so it could not
apply the height-dependent forms of the gate even if it wanted to. (The mainnet witness gate is not
height-dependent, so the fix needs only a mainnet-specific "drop witness outputs" rule, but the
missing height parameter is the reason the whole allow-list surface was never mirrored.)

**Exact diverging transaction shape (mainnet, current height):** a Class C `SimpleSend` with
`outputs = [ OP_RETURN "omni"+payload , P2PKH(change to sender, vout 1) , P2WPKH(recipient, vout 2) ]`.

- `omnicored`: `address_data = [ P2PKH ]` (witness output filtered) → single candidate →
  `reference = P2PKH` (send to the change address / self).
- indexer: `non_exodus_outputs = [ P2PKH, P2WPKH ]` → change-removal drops the first sender output
  → `reference = P2WPKH` → **credits the bech32 recipient**.

The same divergence corrupts the SendToMany map (`stm_outputs`) and the "potential reference
output count" that drives the change-removal decision, so it is not limited to the single-candidate
case. Severity **HIGH** because it is live on mainnet for any Class C transaction that includes a
witness output, and it misroutes token credit.

### F-2 — Empty reference: `SimpleSend` / `SendAll` "send to self" default not mirrored

**Verdict: DIVERGENT — CONFIRMED — HIGH (missed transaction; compounds F-1 into wrong credit).**

When no non-Exodus reference output exists, `omnicored` defaults the receiver to the sender at
*parse* time:

```cpp
// src/omnicore/tx.cpp:302-305 (interpret_SimpleSend)
if (receiver.empty()) { receiver = sender; }

// src/omnicore/tx.cpp:353-356 (interpret_SendAll)
if (receiver.empty()) { receiver = sender; }
```

The indexer instead fails the transaction at apply time:

```rust
// rust/crates/mastercoin-indexer/src/state.rs:789-792
let recip = tx.reference.as_deref().ok_or("SimpleSend missing reference output")?;

// rust/crates/mastercoin-indexer/src/state.rs:810-813
let recip = tx.reference.as_deref().ok_or("SendAll missing reference output")?;
```

**Exact diverging transaction shape:** Class C `SimpleSend`, `outputs = [ OP_RETURN "omni"+payload ]`
(no spendable output, or only an Exodus-paying output).

- `omnicored`: `reference = ""` → `receiver = sender` → **valid** (net-zero send-to-self, recorded).
- indexer: `reference = None` → `Err` → **invalid** (transaction dropped from the valid set).

By itself the balance impact is nil (self-send), but it becomes a **wrong-credit** bug when
combined with F-1: a SimpleSend whose only spendable output is a mainnet witness address is seen by
`omnicored` as "no reference → send to self", while the indexer credits that witness address.

Note: `Grant` is *not* affected — the indexer mirrors the default (state.rs:985
`unwrap_or(tx.sender.as_str())`) matching `tx.cpp:917-920`.

### F-3 — Class C sender: input type allow-list not applied

**Verdict: DIVERGENT — CONFIRMED — MEDIUM (transaction accepted vs rejected).**

`omnicored` validates the type of the `vin[0]` prevout before accepting it as the sender:

```cpp
// src/omnicore/omnicore.cpp:973-985
if (!GetOutputType(txOut.scriptPubKey, whichType))  return -108;
if (!IsAllowedInputType(whichType, nBlock))         return -109;
if (ExtractOmniDestination(txOut.scriptPubKey, nBlock, source)) { strSender = ...; }
else return -110;
```

On mainnet `IsAllowedInputType` is also permanently false for witness programs (rules.cpp:250-251,
520-547). The indexer resolves the sender with no such gate:

```rust
// rust/crates/mastercoin-indexer/src/rpc.rs:324-327
let Some(sender_addr) = script_pubkey_to_address(&spk_bytes, network) else { continue; };
...
if let Ok(Some(parsed)) = parse_class_c_tx(&tx, sender_addr.encode(), network) { ... }
```

**Exact diverging transaction shape (mainnet):** a Class C transaction whose `vin[0]` spends a
native-segwit (`P2WPKH`/`P2WSH`) or taproot prevout.

- `omnicored`: returns `-109` → the transaction is **not** an Omni transaction.
- indexer: resolves the bech32 sender and applies the payload.

This is the same systemic root (no activation gating) as F-1. It matters because the canonical
mainnet Omni state excludes all segwit-spending Class C transactions; the indexer would include them.

### F-4 — Class A and Class B parsing not implemented (incl. Exodus fundraiser reconstruction)

**Verdict: NOT IMPLEMENTED — silent mis-parse for a full-chain index — HIGH for historical
reconstruction, safe for post-395000 Class C-only windows.**

`omnicored` classifies and parses three encoding classes (`GetEncodingClass`, omnicore.cpp:727-822;
Class A omnicore.cpp:1037-1125; Class B omnicore.cpp:1165-1250). The indexer only ever extracts
Class C:

```rust
// rust/crates/mastercoin-indexer/src/rpc.rs:313-316
if mastercoin_wire::script::extract_tx_omni_class_c_payload(&tx).is_none() { continue; }
```

Consequences:

- Every pre-`Class C` transaction (all of the early Mastercoin/Omni history before block 395000,
  including the initial Exodus crowdsale purchases that minted MSC/TMSC) is invisible to the
  indexer. This is a **silent mis-parse** for any "index from genesis" run: the resulting state
  would silently under-count balances rather than error.
- The Exodus fundraiser is not reconstructed. `state.rs:240-302` seeds property #1 (`Omni`) and
  #2 (`Test Omni`) with `total_tokens: 0`, `issuer: ""` and no balances, whereas `omnicored`
  reconstructs the crowdsale (`TXExodusFundraiser`, `ExodusCrowdsaleCache`) and Dev-MSC vesting
  (`calculate_devmsc`). The indexer therefore cannot reproduce mainnet MSC/TMSC balances without an
  external seed/snapshot.

This is *not* a per-transaction mis-parse (each Class C transaction it does see is handled), but it
is a whole-surface absence that any operator relying on the indexer for genesis-to-tip state must
account for.

### F-5 — Class C marker detection lacks the `block >= 395000` mainnet gate

**Verdict: DIVERGENT — LEAD — LOW (cosmetic).**

`GetEncodingClass` fast-searches for the `"omni"` marker only from block 395000 on mainnet
(omnicore.cpp:745), and `IsAllowedOutputType(NULL_DATA)` is false before `NULLDATA_BLOCK = 395000`
(rules.cpp:248). The indexer's `extract_tx_omni_class_c_payload` has no height gate, so an
`OP_RETURN "omni…"` output appearing on mainnet before block 395000 would be parsed by the indexer
and ignored by `omnicored`. Unreachable in practice on current mainnet (no such pre-395000
`"omni"` OP_RETURNs are known), hence LEAD/LOW.

### F-6 — Exodus address matching ignores network

**Verdict: DIVERGENT — LEAD — LOW (cosmetic).**

```rust
// rust/crates/mastercoin-indexer/src/parse.rs:24-29
pub fn is_exodus_address(addr: &Address) -> bool {
    match addr.kind {
        AddressKind::P2pkh(h) => h == EXODUS_MAINNET_PKH || h == EXODUS_TESTNET_PKH,
        _ => false,
    }
}
```

The indexer skips an output if it matches *either* Exodus HASH160, regardless of network.
`omnicored`'s `ExodusAddress()` returns exactly one per network (omnicore.cpp:1899-1907). So on
mainnet an output paying the *testnet* Exodus hash (or vice-versa) is wrongly skipped as "Exodus"
by the indexer but treated as a normal output by `omnicored`. Requires someone to pay the other
network's Exodus hash — effectively never — hence LEAD/LOW.

### F-7 — QSB (`QSB_BARE`) inputs and outputs not implemented

**Verdict: NOT IMPLEMENTED — safe on mainnet, divergent on testnet/signet/regtest — LOW.**

`omnicored` recognises `QSB_BARE` scripts (script.cpp:174-188), gates them on `QSB_BLOCK`, and
special-cases a single-QSB-input Class C sender (omnicore.cpp:936-961). The indexer's
`script_pubkey_to_address` does not recognise QSB scripts at all. On mainnet `QSB_BLOCK` is
`NEVER_ACTIVATED_BLOCK` (rules.cpp:254), so the indexer's absence matches `omnicored` (both ignore
QSB). On testnet/signet/regtest `QSB_BLOCK = 0` (rules.cpp:311/368/423), so `omnicored` would
enumerate QSB outputs into `address_data` and apply the QSB sender rule while the indexer would not.
LEAD, LOW (QSB is not live on mainnet).

### F-8 — Pegged types 57–62: stricter decode than `interpret_*`

**Verdict: DIVERGENT — LEAD — LOW (non-live).**

The indexer's `OmniPayload::decode` enforces `pos == data.len()` (no trailing bytes) and
`amount <= MAX_INT_8_BYTES` for `BondDeposit`/`IssueAgainstBond`/`RedeemRequest`/`BondWithdraw`/
`PriceAttestation` (payload.rs:1297-1380). `omnicored`'s `interpret_*` uses exact-size checks
(`pkt_size != 16`, `pkt_size != 17`, `pkt_size != 24`; tx.cpp:952-1028) but defers the amount
range-check to `logicMath_*`. Net outcome is the same (an out-of-range amount is rejected either
way); the indexer simply rejects at decode rather than at logic-apply, and it additionally rejects a
trailing-byte payload that `omnicored`'s `interpret_*` would also reject via the exact-size check.
`PEGGED_FEATURE_BLOCK` is `NEVER_ACTIVATED_BLOCK` on every network (rules.cpp:282/339/451), so this
surface is not consensus-live. LEAD, LOW.

### F-9 — Class C payload extraction parity (confirmed)

**Verdict: PARITY.**

`extract_tx_omni_class_c_payload` (script.rs:236-270) matches omnicore.cpp:1253-1311 on:

- marker detection: first push `>= 4` bytes and starts with `"omni"` (script.rs:247 vs
  omnicore.cpp:1273-1278);
- marker strip from the first push only, then concatenation of all pushes across all tagged
  `NULL_DATA` outputs in vout order (script.rs:253-266 vs omnicore.cpp:1281-1283, 1292-1310);
- the 7905-byte cap (`MAX_PACKETS * PACKET_SIZE = 255 * 31`; script.rs:10,258-265 vs
  omnicore.cpp:1298-1308).

OP_RETURN push parsing (`parse_op_return_pushes`, script.rs:141-210) matches `SafeSolver` +
`GetScriptPushes` (script.cpp:69-98, 111-273): pushes `0x00..0x4e`, skips `0x4f..0x60`
(`OP_1NEGATE`/`OP_RESERVED`/`OP_1..OP_16`), and rejects any opcode `> 0x60` (which `SafeSolver`'s
`IsPushOnly` would reject as `NONSTANDARD`, so the output is skipped by both).

### F-10 — Payload decode parity for consensus-active types

**Verdict: PARITY.**

`OmniPayload::decode` (payload.rs:994-1504) mirrors `interpret_TransactionType` + per-type
`interpret_*` (tx.cpp:266-949) for the consensus-active types:

- version/type dispatch, minimum-size (`pkt_size < N`) vs `read_uXX` EOF checks — truncated payloads
  are rejected by both; trailing bytes are tolerated by both for the types where `omnicored` uses
  `< N` (e.g. SimpleSend v0, Grant, Revoke);
- empty payload (`< 4` bytes) rejected by both (`interpret_TransactionType` returns false for
  `pkt_size < 4`; the indexer's `read_u16_be` returns `UnexpectedEof`);
- unknown `(version, type)` → indexer decodes `Unknown` and state.rs:1922 rejects it
  (`other => Err(...)`), matching `interpret_Transaction` returning `false` for an unhandled type;
- golden-vector round-trips for the core types are pinned in
  `test_cpp_create_payload_golden_vectors` (payload.rs:1512-1782) against
  `src/omnicore/test/create_payload_tests.cpp`.

Amount interpretation parity: the `MAX_INT_8_BYTES` / zero-amount rejection for the live types
(SimpleSend, Issuance, Grant, Revoke, SendToMany) is applied at apply time in state.rs and at
`logicMath_*` in tx.cpp — same outcome (invalid). The `SendToMany` per-leg overflow saturation in
`interpret_SendToMany` (tx.cpp:418-426) and the indexer's `checked_add` clamp (state.rs:864-867)
both cap at `MAX_INT_8_BYTES` and reject.

### F-11 — Dust thresholds: not part of the parsing surface

**Verdict: NOT APPLICABLE.**

`OmniGetDustThreshold` is used by the wallet/encoding layer (encoding.cpp, wallettxbuilder.cpp), not
by `parseTransaction`. The indexer correctly applies no dust rule while parsing. No parity issue.

---

## 3. Severity ranking

| # | Finding | Consequence | Severity | Status |
|---|---|---|---|---|
| F-1 | Reference/STM output allow-list missing (witness outputs never allowed on mainnet) | Wrong credit | **HIGH** | CONFIRMED (456-3) |
| F-2 | Empty-reference SimpleSend/SendAll rejected instead of send-to-self | Missed tx; wrong credit when combined with F-1 | **HIGH** | CONFIRMED |
| F-4 | Class A/B + Exodus fundraiser not implemented | Silent under-count of pre-395000 history | **HIGH** (historical) | CONFIRMED |
| F-3 | Sender input-type allow-list missing (segwit inputs on mainnet) | Tx accepted vs rejected | **MEDIUM** | CONFIRMED |
| F-5 | Class C marker block-395000 gate missing | Pre-activation mis-parse | LOW | LEAD |
| F-6 | Exodus hash matched cross-network | Cosmetic | LOW | LEAD |
| F-7 | QSB inputs/outputs not implemented | Testnet/regtest-only | LOW | LEAD |
| F-8 | Pegged type 57–62 decode strictness | Non-live | LOW | LEAD |

## 4. Root-cause note for the fix jobs

F-1 and F-3 share a single root: the indexer's parser has **no notion of activation height and no
mirror of `IsAllowedOutputType` / `IsAllowedInputType`**. `parse_class_c_tx` and
`parse_getblock_v3_omni_txs` would each need the block height threaded through (and, on mainnet, a
permanent "no witness outputs/inputs" rule to match `WITNESS_V0_BLOCK`/`WITNESS_V1_BLOCK =
NEVER_ACTIVATED_BLOCK`). F-2 is independent (apply the `receiver.empty() -> sender` default in
`SimpleSend`/`SendAll` rather than erroring). F-4 is a scope decision (document the Class A/B
absence and the empty property #1/#2 seed, or defer to a seeded-snapshot workflow).

## 5. Verification (commands run, with output summaries)

- `cargo --version`, `rustc --version` → both `not recognized` (no Rust toolchain in this
  environment). Rust findings are static code-path reads only; the `mastercoin-wire` payload tests
  were not executed.
- `Select-String src/omnicore/rules.cpp "WITNESS_V0_BLOCK = NEVER_ACTIVATED_BLOCK","WITNESS_V1_BLOCK = NEVER_ACTIVATED_BLOCK"`
  → `250: WITNESS_V0_BLOCK = NEVER_ACTIVATED_BLOCK;` / `251: WITNESS_V1_BLOCK = NEVER_ACTIVATED_BLOCK;`
  (confirms F-1/F-3 mainnet gate).
- `Select-String rust/crates/mastercoin-indexer/src/parse.rs "pub fn parse_class_c_tx"`
  → `166: pub fn parse_class_c_tx(` (signature takes `tx, sender, network`; no `nBlock`, confirming
  the missing-height root cause).
- `git status --short` → only `doc/mastercoin/rereview/INDEXER-PARITY-AUDIT.md` untracked; no file
  under `src/` modified.
