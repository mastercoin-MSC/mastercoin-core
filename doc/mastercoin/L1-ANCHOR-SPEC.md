# Bitcoin L1 `OP_RETURN` Anchor Specification (`MCPP1`, `MCPR1`, `DCAN`)

This document specifies the canonical binary wire formats, Bitcoin Core relay
standardness envelopes, fail-closed verification invariants, and shared
cross-language golden test vectors for Mastercoin's three Bitcoin L1
`OP_RETURN` anchor commitments.

All three formats require **zero L1 consensus changes** to Omni Core v0.12.0.1:
they ride inside mainnet-live `OP_RETURN` outputs (or Omni Class C `AnyData`,
Transaction Type `200`, `ver = 0`), are excluded from `OmniState::state_hash()`,
and impose **zero mandatory MSC tolling**.

---

## 1. Bitcoin Core Standard Class C `AnyData` Envelope

When wrapped inside an Omni Class C `AnyData` (`ver = 0`, `type = 200`)
`OP_RETURN` `scriptPubKey`, the script has the layout:

| Offset | Size | Field | Value / Constraint |
| --- | --- | --- | --- |
| `0` | 1 B | `OP_RETURN` | `0x6a` |
| `1..1+k` | 1 or 2 B | Minimal data push | `0x01..=0x4b` for `<= 75 B`, or `0x4c <len>` (`OP_PUSHDATA1`) for `76..=80 B`. Non-minimal `OP_PUSHDATA1` for `<= 75 B` MUST be rejected. |
| `p+0..4` | 4 B | Omni Class C marker | `b"omni"` (`0x6f6d6e69`) |
| `p+4..6` | 2 B | Omni version (`u16` BE) | `0x0000` |
| `p+6..8` | 2 B | Omni tx type (`u16` BE) | `0x00c8` (`200` = `MSC_TYPE_ANYDATA`) |
| `p+8..` | `N` B | Anchor body | `MCPR1` (72 B) or `DCAN` (65 B) |

**Bitcoin Core 24.1 `MAX_OP_RETURN_RELAY` (`83 B` total `scriptPubKey`, `80 B` data push):**

- `DCAN` (`65 B` body) -> `73 B` push -> **`75 B` `scriptPubKey`** (`<= 83 B`).
- `MCPR1` (`72 B` body) -> `80 B` push -> **`83 B` `scriptPubKey`** (exact `MAX_OP_RETURN_RELAY` ceiling).
- `MCPP1` (`76 B` body) -> `76 B` raw `OP_RETURN` push -> **`79 B` `scriptPubKey`** (`<= 83 B`), or `84 B` push inside `AnyData` Type `200` on nodes permitting `> 83 B` datacarrier relay.

All verifiers MUST reject non-minimal `OP_PUSHDATA1`, trailing bytes after the
pushed payload, NUL bytes in hex input, and Class C `OP_RETURN` scripts
exceeding `83 B`.

---

## 2. `MCPP1` v1 — Private Perps Solvency Checkpoint (76 bytes)

Published periodically by a Mastercoin Private Perps venue to anchor its
merkleized account state, vault reserves, insurance fund, and zero-tollman
fee commitment onto Bitcoin L1.

| Offset | Size | Type | Field | Required Invariant |
| --- | --- | --- | --- | --- |
| `0..5` | 5 B | ASCII | `magic` | Exact `b"MCPP1"` (`4d43505031`) |
| `5` | 1 B | `u8` | `version` | Must equal `1` |
| `6..14` | 8 B | `u64` BE | `epoch` | Must be `>= 1` |
| `14..46` | 32 B | `[u8; 32]` | `state_root` | Must not be all-zero |
| `46..54` | 8 B | `u64` BE | `mark_price` | Must be `> 0` |
| `54..62` | 8 B | `u64` BE | `vault_reserves_atomic` | Exact unsigned 64-bit integer |
| `62..70` | 8 B | `u64` BE | `insurance_fund_atomic` | Must satisfy `insurance_fund <= vault_reserves` |
| `70..74` | 4 B | `u32` BE | `account_count` | Number of active margined accounts |
| `74..76` | 2 B | `u16` BE | `protocol_fee_bps` | **MUST equal `0`** (zero-tollman invariant) |

### Unilateral Force-Exit Halt Evaluation

Given `last_checkpoint_height`, `current_tip_height`, `equivocation_detected`,
and `halt_threshold_blocks` (default `144` Bitcoin blocks, ~24 hours):

1. Reject if `current_tip_height < last_checkpoint_height` or `halt_threshold_blocks == 0`.
2. `blocks_since_checkpoint = current_tip_height - last_checkpoint_height`.
3. `force_exit_open = equivocation_detected || (blocks_since_checkpoint >= halt_threshold_blocks)`.
4. Indexers authenticating the `vin[0]` operator address MUST normalize Bech32/Bech32m
   prefixes (`bc1` / `tb1` / `bcrt1`) to lowercase before keying `(operator, epoch)`
   so mixed-case addresses cannot evade equivocation detection.

---

## 3. `MCPR1` v1 — Issuer Proof-of-Reserve Anchor (72 bytes)

Published by a Mastercoin managed-property issuer (dual-signed off-chain by
both the Issuer and an independent Auditor via BIP-340 Schnorr over
`tagged_hash("MC_ISSUER_POR_V1", ...)`, with `issuer_pubkey != auditor_pubkey`).

| Offset | Size | Type | Field | Required Invariant |
| --- | --- | --- | --- | --- |
| `0..5` | 5 B | ASCII | `magic` | Exact `b"MCPR1"` (`4d43505231`) |
| `5` | 1 B | `u8` | `version` | Must equal `1` |
| `6..10` | 4 B | `u32` BE | `property_id` | Must be `>= 1` |
| `10..18` | 8 B | `u64` BE | `epoch` | Must be `>= 1` |
| `18..26` | 8 B | `u64` BE | `l1_circulating_atomic` | Exact unsigned 64-bit integer |
| `26..34` | 8 B | `u64` BE | `offchain_reserves_atomic` | **MUST satisfy `offchain_reserves >= l1_circulating`** (100% full reserve) |
| `34..40` | 6 B | `u48` BE | `expiry_unix` | Must be `>= 1`; fail closed if caller supplies `now_unix > expiry_unix` |
| `40..72` | 32 B | `[u8; 32]` | `attestation_digest` | Must not be all-zero |

---

## 4. `DCAN` v1 — Ductor RFC 9162 STH Witness Anchor (65 bytes)

Anchored onto Bitcoin L1 inside `MSC_TYPE_ANYDATA` (Type `200`) to timestamp
and witness Ductor selective-disclosure and `receipt-batch/v1` Merkle trees.

| Offset | Size | Type | Field | Required Invariant |
| --- | --- | --- | --- | --- |
| `0..4` | 4 B | ASCII | `magic` | Exact `b"DCAN"` (`4443414e`) |
| `4` | 1 B | `u8` | `version` | Must equal `1` |
| `5..13` | 8 B | `u64` BE | `epoch_seq` | Must be `>= 1` |
| `13..17` | 4 B | `u32` BE | `entry_count` | Must satisfy `1 <= entry_count <= 50_000` |
| `17..49` | 32 B | `[u8; 32]` | `merkle_root` | RFC 9162 §2.1 SHA-256 root; must not be all-zero |
| `49..65` | 16 B | `[u8; 16]` | `profile_digest` | 16-byte SHA-256 prefix of profile/manifest; must not be all-zero |

---

## 5. Cross-Language Golden Test Vectors

All 64-bit unsigned fields MUST be parsed without IEEE-754 53-bit truncation
(using `u64` in Rust, `BigInt` in JavaScript/TypeScript/Dart, and arbitrary-precision
`int` in Python).

### 5.1 `MCPP1` Raw Payload (76 bytes)

Fields: `version=1`, `epoch=42`, `state_root=aa*32`, `mark_price=95000000000`,
`vault_reserves=500000000`, `insurance_fund=25000000`, `account_count=128`,
`protocol_fee_bps=0`.

```text
4d4350503101000000000000002aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa000000161e70f600000000001dcd650000000000017d7840000000800000
```

### 5.2 `MCPR1` Raw Payload (72 bytes) & Class C `OP_RETURN` Script (83 bytes)

Fields: `version=1`, `property_id=31`, `epoch=7`, `l1_circulating=1000000000`,
`offchain_reserves=1050000000` (`reserve_surplus=50000000`),
`expiry_unix=1800000000`, `attestation_digest=bb*32`.

Raw 72-byte body:

```text
4d43505231010000001f0000000000000007000000003b9aca00000000003e95ba8000006b49d200bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
```

Exact 83-byte standard Bitcoin Class C `OP_RETURN` `scriptPubKey`:

```text
6a4c506f6d6e69000000c84d43505231010000001f0000000000000007000000003b9aca00000000003e95ba8000006b49d200bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
```

### 5.3 `DCAN` Raw Payload (65 bytes) & Class C `OP_RETURN` Script (75 bytes)

Fields: `version=1`, `epoch_seq=9`, `entry_count=1024`,
`merkle_root=cc*32`, `profile_digest=dd*16`.

Raw 65-byte body:

```text
4443414e01000000000000000900000400ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccdddddddddddddddddddddddddddddddd
```

75-byte standard Bitcoin Class C `OP_RETURN` `scriptPubKey`:

```text
6a496f6d6e69000000c84443414e01000000000000000900000400ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccdddddddddddddddddddddddddddddddd
```

---

## 6. Reference Implementations Across Runtimes

| Runtime / Surface | Implementation |
| --- | --- |
| Rust L1 Wire (`DCAN`) | `rust/crates/mastercoin-wire/src/ductor_anchor.rs` |
| Rust Perps & Indexer (`MCPP1`) | `mastercoin-perps` & `mastercoin-indexer` (`perps_checkpoint.rs`) |
| Rust Issuer PoR (`MCPR1`) | `mastercoin-issuer` (`proof_of_reserve.rs`) |
| Rust WebAssembly (`wasm32`) | `rust/crates/mastercoin-wasm/src/lib.rs` (`wasm_verify_l1_anchor`) |
| TypeScript / ESM SDK | `sdk/ts/index.mjs` (`decodeMcpp1Checkpoint`, `decodeDcanAnchor`, `evaluatePerpsHaltStatus`) |
| MV3 Browser Extension | `web/mastercoin-extension/background.js` (`mastercoin_verifyL1Anchor`) |
| Offline Web Wallet PWA | `web/mastercoin-wallet/app.js` (`verifyL1AnchorHex`) |
| Flutter / Dart Mobile | `mobile/mastercoin_wallet/lib/utils/l1_anchor_verifier.dart` |
| Stdlib Python CLI | `contrib/mastercoin/tools/verify_l1_anchor.py` |
