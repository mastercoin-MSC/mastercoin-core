# Client-Side Plonky3 STARK Proof-of-Innocence (Privacy Pools)

**Status:** Implemented off-chain in `rust/crates/mastercoin-private-sender` (`mc_asp_v1` + `mc_poi_v1`) with a pure-`std` redemption-desk policy gate in `rust/crates/mastercoin-issuer` (`poi-check`). Zero L1 consensus changes, zero edits to frozen `mastercoin-stark` (`TransferAir`), and zero new `crates.io` dependencies. **Mainnet status:** `PRIVATE_TRANSFER` remains **off on mainnet**; all ASP and POI APIs and CLI subcommands refuse `mainnet` and mainnet `0x80` WIF keys.

For operator deployment, key rotation, bad-apple incident response, and redemption-desk settlement checks with `mastercoin-issuer poi-check`, see **[PRIVACY-POOLS-REDEMPTION-RUNBOOK.md](PRIVACY-POOLS-REDEMPTION-RUNBOOK.md)**.

## 1. Overview & Design Principle

The Mastercoin shielded pool stays **100% permissionless** at L1/L2 consensus: nodes never check blacklists, whitelists, or Association Set Provider (ASP) signatures. Anyone can shield, transfer, or unshield valid notes using the global Poseidon2 `NoteTree` root.

Separately, **voluntary client-side Privacy Pools** let honest users dissociate their funds from tainted ("bad-apple") deposits when interacting with risk-averse redemption desks, merchants, or cross-chain bridges — without revealing *which* clean deposit they own.

Because this layer runs purely off-chain in `mastercoin-private-sender` (plus an optional pure-`std` policy gate in `mastercoin-issuer`):

- There is **no protocol backdoor**, no viewing-key escrow, and no consensus censorship list.
- Multiple independent ASPs can operate in a federated Web-of-Trust (users pick whichever ASP root their counterparty accepts, or none at all for peer-to-peer transfers).
- The frozen, audited `TransferAir` circuit in `mastercoin-stark` is reused **byte-for-byte unmodified**.

## 2. Architecture

```mermaid
flowchart LR
    Clean["Clean Shield (cm_A)"] --> GlobalTree["Global Pool NoteTree (root_global)"]
    Tainted["Tainted Shield (cm_H)"] --> GlobalTree
    Clean --> AspV1["ASP v1 Clean NoteTree (root_asp_v1, BIP-340 signed)"]
    Alice["Alice Wallet"] -->|"1. On-chain STARK (root_global)"| GlobalTree
    Alice -->|"2. Off-chain POI STARK (root_asp_v1)"| Desk["Redemption Desk / Verifier"]
    Tainted -.->|"Excluded from AspV1; cannot prove POI"| Desk
    Alice -->|"Transfer T1 + POI(T1)"| ASP["ASP Operator"]
    ASP -->|"asp_admit_spend: verify & append T1.new_commitments"| AspV2["ASP v2 Clean NoteTree (root_asp_v2)"]
    AspV2 -->|"1 POI STARK (no multi-hop chain to Alice)"| Bob["Bob Unshield to Desk"]
```

## 3. Zero-Change Soundness on Frozen `TransferAir`

Every confirmed `Unshield` or `Transfer` (`onchain_stmt`) commits to the following public inputs inside `mastercoin-stark`'s frozen `TransferAir`:

1. **Membership:** Every non-dummy input note commitment `cm_i = H_note(PROTO_0, PROTO_1, OP_TAG_NOTE, network, chain_id, asset, amount_i, pk(sk_i), salt_i)` (SAFE `Poseidon2BabyBear<24>` sponge) folds along a 20-level Poseidon2 Merkle path to `public_inputs[29..37]` (`merkle_root`).
2. **Dummy Enforcement:** Every dummy input (`is_dummy == 1`) is algebraically forced to `amount_i == 0`.
3. **Nullifier Binding:** Every input's nullifier `nf_i = H_nf(sk_i, cm_i)` is bound to `public_inputs[37..53]`.
4. **Output & Recipient Binding:** Output commitments `new_commitments[0..2]` are bound to `public_inputs[53..69]`; `delta_amount` and `bound_account` are bound to `public_inputs[8..29]`.

### Dual-Proof Protocol (`Unshield` or `Transfer` Only)

When spending 1 or 2 clean notes, the sender produces **two** Plonky3 STARK proofs over the exact same private witness (`amount`, `sk`, `salt`, `is_dummy`, and `outputs`):

1. **On-chain proof:** Proved against the global pool `NoteTree` root (`onchain_stmt.merkle_root`) and broadcast inside the Bitcoin tapscript carrier.
2. **Off-chain POI proof (`mc_poi_v1`):** Proved against the ASP's clean `NoteTree` root (`asp_manifest.asp_merkle_root`) using the Merkle path of each non-dummy input inside `asp_manifest.clean_commitments`. Any dummy input slot (`is_dummy == true`) is cloned verbatim so its nullifier stays identical.

The verifier runs `verify_proof_of_innocence_against_transfer`, which:

- Refuses `PrivateDeltaMode::Shield` (deposits have no input notes to prove innocent) and enforces consensus-shape rules (`shield_auth.is_none()`, `encrypted_memos.len() <= MAX_ENCRYPTED_MEMO_BYTES`, and for `Unshield`: `delta_amount <= i64::MAX` plus curve-valid compressed `bound_account`).
- Verifies the on-chain `PrivateTransfer` STARK proof against `onchain_stmt`.
- Verifies the ASP manifest (`mc_asp_v1`) — checking `expected_asp_pubkey_xonly`, network, asset, `issued_at_unix <= now_unix <= expiry_unix`, canonical `asp_merkle_root`, and the **BIP-340 Schnorr signature BEFORE running up to 65,535 Poseidon2 permutations** (preventing pre-signature Merkle DoS) — then enforces non-empty, unique, non-`EMPTY_LEAF`, canonical BabyBear commitments and recomputed `NoteTree` root equality.
- Enforces exact field-by-field equality between `poi` and `onchain_stmt` for `asset`, `mode`, `delta_amount`, `bound_account`, `nullifiers`, `new_commitments`, and `onchain_merkle_root`.
- Constructs `poi_statement` with `merkle_root = asp_manifest.asp_merkle_root` and calls `mastercoin_stark::verify_stark_proof`.

### Why Every Naive Forgery Fails

- **Dummy-flipping of positive-value tainted notes:** Setting a tainted input (`amount > 0`) to `is_dummy = true` forces `amount = 0`, which changes `cm_i` and therefore changes `nf_i`, breaking `poi.nullifiers == onchain_stmt.nullifiers`. (Zero-value dummy notes carry no funds; see §7 regarding vacuous 2-dummy zero-value `Transfer`s under the frozen AIR.)
- **Decoy substitution:** Proving membership of a different clean note changes `nf_i`, breaking `nullifiers` equality.
- **Replaying the raw on-chain proof:** The verifier substitutes `merkle_root = asp_manifest.asp_merkle_root`; unless the ASP admitted every single deposit in the global tree, the on-chain proof fails verification.
- **Swapping another user's POI onto a tainted spend:** Fails `nullifiers` and `new_commitments` equality.
- **Redemption front-running:** Mutating `bound_account` breaks `poi_statement` public-input binding and fails STARK verification.
- **Mixed wallet contamination:** `Wallet::select_in_set` only selects unspent positive notes whose commitment exists in `asp.clean_commitments`. If clean notes alone cannot cover `amount`, proving fails closed without touching tainted notes.

## 4. Canonical Wire Schemas

Both artifacts serialize as canonical flat JSON and parse via a strict zero-dependency flat JSON codec (`mastercoin_private_sender::innocence`, mirrored in `mastercoin-issuer::poi_gate`). The parser enforces per-schema key/string/array limits, rejects oversized payloads, control characters (`< 0x20`, `0x7f`, and UTF-8 C1 `U+0080..=U+009F`), backslash escapes, leading-zero or negative integers, floats, duplicate/unknown/missing keys, trailing commas, trailing bytes, non-canonical network aliases (`"test"` / uppercase), and uppercase hex. (Whitespace and key ordering are accepted on input; `to_canonical_json` always emits deterministic order.)

### `mc_asp_v1` — Signed Association Set Manifest

Limits: `MAX_ASP_ID_LEN = 64` (`[A-Za-z0-9._:-]`), `MAX_ASP_COMMITMENTS = 65_536` (`<= NOTE_TREE_CAPACITY`), `MAX_ASP_MANIFEST_BYTES = 8 MiB`.

| Field | Type | Description |
| :--- | :--- | :--- |
| `schema` | string | Fixed `"mc_asp_v1"` |
| `network` | string | Strictly `"signet"`, `"regtest"`, or `"testnet"` (`"mainnet"` / `"test"` / uppercase refused) |
| `asset` | `u32` | Mastercoin property ID (`>= 1`) |
| `asp_id` | string | ASCII identifier (`1..=64` chars, `[A-Za-z0-9._:-]`) |
| `epoch` | `u64` | Epoch number (`>= 1`; incremented by `asp_admit_spend`; operators must persist latest epoch per `asp_id` to prevent forks) |
| `issued_at_unix` | `u64` | Issue timestamp (`> 0`) |
| `expiry_unix` | `u64` | Expiry timestamp (`> issued_at_unix`; `asp_admit_spend` also requires `new_expiry >= now_unix`) |
| `asp_merkle_root` | 64 lowercase hex | Recomputed 20-level Poseidon2 `NoteTree` root of `clean_commitments` |
| `clean_commitments` | string array | Verified by `verify_asp_manifest`: non-empty, deduplicated, non-`EMPTY_LEAF`, canonical BabyBear `StarkDigest` leaves |
| `asp_pubkey_xonly` | 64 lowercase hex | ASP BIP-340 x-only public key (must match verifier's pinned key) |
| `asp_sig` | 128 lowercase hex | BIP-340 Schnorr signature over `MC_ASP_ROOT_V1` digest |

**Signing domain (`MC_ASP_ROOT_V1`):**

```text
leaves_sha256 = SHA256(concat(clean_commitments[0..len]))
preimage =
  "mc_asp_v1" || network_tag_u8 || asset_u32_be ||
  asp_id_len_u16_be || asp_id_utf8 ||
  epoch_u64_be || issued_at_unix_u64_be || expiry_unix_u64_be ||
  asp_merkle_root[32] || leaf_count_u32_be || leaves_sha256[32] ||
  asp_pubkey_xonly[32]
digest = tagged_hash("MC_ASP_ROOT_V1", preimage)
```

### `mc_poi_v1` — Client-Side Proof-of-Innocence

Limits: `MAX_POI_JSON_BYTES = 2 MiB`, `poi_stark_proof` length in `1..=MAX_STARK_PROOF_BYTES` (256 KiB; hex cap enforced prior to decode).

| Field | Type | Description |
| :--- | :--- | :--- |
| `schema` | string | Fixed `"mc_poi_v1"` |
| `network` | string | Strictly `"signet"`, `"regtest"`, or `"testnet"` (`"mainnet"` / `"test"` / uppercase refused) |
| `asp_id` | string | Must match manifest `asp_id` |
| `asp_epoch` | `u64` | Must match manifest `epoch` |
| `asp_merkle_root` | 64 lowercase hex | Must match manifest `asp_merkle_root` |
| `asp_pubkey_xonly` | 64 lowercase hex | Must match manifest `asp_pubkey_xonly` |
| `onchain_merkle_root` | 64 lowercase hex | Must match `onchain_stmt.merkle_root` |
| `asset` | `u32` | Must match `onchain_stmt.asset` |
| `mode` | string | `"unshield"` or `"transfer"` (`"shield"` refused) |
| `delta_amount` | `u64` | Must match `onchain_stmt.delta_amount` |
| `bound_account` | 66 lowercase hex or `null` | Must match `onchain_stmt.bound_account` |
| `nullifiers` | `[hex32, hex32]` | Must match `onchain_stmt.nullifiers` |
| `new_commitments` | `[hex32, hex32]` | Must match `onchain_stmt.new_commitments` |
| `poi_stark_proof` | lowercase hex | Plonky3 STARK proof over `poi_statement` |

## 5. Multi-Hop Unlinkable Renewal (`asp_admit_spend`)

Without renewal, Bob receiving a private transfer `T1` from Alice would have to recursively chain proofs back to the original clean shield, leaking transfer-graph hops. `asp_admit_spend` avoids chaining:

1. Alice creates private transfer `T1` (or partial unshield with change) spending notes in `asp_v1` and attaches `POI(T1)` proved against `asp_v1`.
2. The ASP operator runs `asp_admit_spend`: verifies both `T1`'s on-chain STARK proof (plus consensus shape checks) and `POI(T1)` against `asp_v1`, rejects deterministic terminal-drain `Unshield` tombstones (`H_note(asset, 0, 0, nf_i)`), checks `new_issued_at >= current.issued_at`, `new_expiry > new_issued_at`, and `new_expiry >= now_unix`, appends any canonical non-`EMPTY_LEAF` `T1.new_commitments` not already present (requiring at least one new commitment), increments `epoch += 1`, recomputes `NoteTree` root, and signs `asp_v2`.
   - For standard `Transfer` and non-terminal-drain `Unshield`, both output commitments in `new_commitments[0..2]` are hiding Poseidon2 hashes and are admitted together, so the ASP does not learn which slot is payment vs. change or dummy.
3. Bob later spends or unshields his received note by generating his normal on-chain STARK proof plus **one single POI STARK proof** directly against `asp_v2` (no multi-hop proof chain back to Alice). Effective unlinkability depends on the size and activity of the admitted cohort in `asp_v2`.

The same renewal path admits change outputs from partial (non-terminal-drain) `Unshield` spends so users can exit remaining funds cleanly in later epochs.

## 6. CLI Walkthrough (Signet Example)

Build both binaries first (note: `mastercoin-private-sender` has zero network access, prints raw transactions only, never broadcasts, enforces strict flag allowlists, rejects `--flag=value` and duplicate flags, rejects path collisions between `--wallet` and output files, and stages outputs atomically before committing wallet state):

```sh
cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-private-sender --bin mastercoin-issuer
BIN=rust/target/release/mastercoin-private-sender
```

### 1. ASP Operator: Generate Key & Publish `asp_v1.json`

```sh
# Atomically creates a brand-new 0600 WIF file (create_new + O_NOFOLLOW; refuses symlinks, existing files, and mainnet).
$BIN pq-asp-keygen --network signet --out-wif asp.wif
# Prints: asp_pubkey_xonly=<ASP_PK>

# Create signed manifest from clean shield commitment(s).
# Accepts either --commitments-file <file> OR repeated --commitment <64hex> flags.
$BIN pq-asp-create \
  --network signet \
  --asset 2147483651 \
  --asp-id asp.example:v1 \
  --epoch 1 \
  --issued-at 1767300000 \
  --expiry 1767386400 \
  --commitments-file clean_cms.txt \
  --asp-wif-file asp.wif \
  --out asp_v1.json

# Anyone can verify the manifest against the pinned ASP pubkey.
$BIN pq-asp-verify \
  --manifest asp_v1.json \
  --asp-pubkey <ASP_PK> \
  --network signet \
  --asset 2147483651 \
  --now 1767300100
```

### 2. Alice: Private Transfer (or Unshield) With Proof-of-Innocence

(`send --private` is accepted as an alias for `pq-shielded-send`.)

```sh
$BIN pq-shielded-send \
  --wallet alice.wallet \
  --network signet \
  --asset 2147483651 \
  --amount 60000 \
  --to <BOB_SMSC1_ADDR> \
  --utxos alice_utxos.txt \
  --out t1.packet \
  --out-tx t1.tx \
  --out-wire t1.mcpt \
  --asp-manifest asp_v1.json \
  --asp-pubkey <ASP_PK> \
  --poi-out t1.poi.json \
  --now 1767300100
```

For a direct exit to a redemption desk, replace `--to <BOB_SMSC1_ADDR> --out t1.packet` with `--unshield-to <DESK_PUBKEY33_HEX>`.

### 3. Verifier / Redemption Desk: Verify POI

Note: Real `MCPT` wires are ~239 KB binary (~478 KB hex), which exceeds Linux's 128 KiB `MAX_ARG_STRLEN` limit if passed directly as an argv value. Always prefer `--onchain-wire <file>` (accepts raw binary `MCPT` or UTF-8 hex files) or `--onchain-wire-hex -` (reads hex from stdin, capped at 2 MiB).

```sh
$BIN pq-poi-verify \
  --manifest asp_v1.json \
  --poi t1.poi.json \
  --asp-pubkey <ASP_PK> \
  --onchain-wire t1.mcpt \
  --network signet \
  --asset 2147483651 \
  --now 1767300100
```

For an `Unshield` redemption desk, also pass `--expected-bound-account <DESK_PUBKEY33_HEX>` (or use `mastercoin-issuer poi-check` as documented in [PRIVACY-POOLS-REDEMPTION-RUNBOOK.md](PRIVACY-POOLS-REDEMPTION-RUNBOOK.md)). Output prints `valid mode=... asset=... delta=... asp_id=... epoch=... bound_account=... onchain_root=...`.

### 4. ASP Operator: Admit Clean Spend Outputs Into `asp_v2.json`

```sh
$BIN pq-asp-admit-spend \
  --network signet \
  --manifest asp_v1.json \
  --poi t1.poi.json \
  --onchain-wire t1.mcpt \
  --asp-wif-file asp.wif \
  --issued-at 1767300100 \
  --expiry 1767390000 \
  --now 1767300100 \
  --out asp_v2.json
```

Bob then imports `t1.packet` (`$BIN pq-shielded-import-note --wallet bob.wallet --packet t1.packet`) and unshields with `--asp-manifest asp_v2.json`, producing a fresh POI verified identically by step 3.

## 7. Threat Model & Honest Limitations

- **On-chain confirmation & epoch serialization are the operator's responsibility:** `verify_proof_of_innocence_against_transfer` and `asp_admit_spend` run offline without RPC access. Before crediting funds or admitting outputs into `asp_v2`, operators MUST (a) confirm the `MCPT` wire actually confirmed on-chain at the expected block height (preventing unconfirmed conflicting spends from admitting arbitrary preimages), and (b) serialize `asp_admit_spend` calls against a persistent monotonic latest-epoch + spent-nullifier store per `asp_id`.
- **Frozen-AIR vacuous 2-dummy zero-value `Transfer` limitation:** Because `TransferAir` keeps `is_dummy[0..2]` private and multiplies the Merkle constraint by `(1 - is_dummy[i])`, anyone with zero clean notes can craft a zero-value `Transfer` (`is_dummy = [true, true]`, `amount_in = amount_out = [0, 0]`, `delta_amount = 0`) that satisfies both `verify_stark_proof` and `asp_admit_spend`. It cannot mint value or launder positive tainted notes (conservation forces `out0 = out1 = 0`), but without L1 confirmation and operator rate-limiting / fee-or-bond policy it could fill `MAX_ASP_COMMITMENTS = 65_536`. Closing this cryptographically requires a future v2 AIR constraint (`is_dummy[0] * is_dummy[1] == 0` in `Transfer` mode).
- **ASP trust is purely exclusion-policy trust:** A malicious or compromised ASP cannot forge spend proofs or steal funds, nor can it censor the L1 shielded pool. It *can* omit legitimate deposits from its own signed list or admit tainted deposits into its own list — which is why redemption desks pin specific ASP keys and users can switch ASPs at any time.
- **Timing & size correlation remain separate concerns:** Proof-of-Innocence proves clean ancestry; it does not eliminate deposit/withdrawal amount or timing correlation. See [PRIVACY-EDGE-CORRELATION.md](PRIVACY-EDGE-CORRELATION.md) for denomination and queueing mitigations.
- **Anonymity set shrinks to the clean subset:** Excluding bad-apple deposits narrows the proven anonymity set from the entire global pool to the ASP's admitted set. Keeping inclusion criteria broad and transparent maximizes privacy for honest users.
- **Test-network scope only:** `PRIVATE_TRANSFER` remains disabled on Bitcoin mainnet (`NEVER_ACTIVATED_BLOCK`), and every operational entry point in `innocence.rs` (including `asp_manifest_signing_digest`) and `poi_gate.rs` refuses `mainnet` and mainnet `0x80` WIF keys.
- **2-input note ceiling per spend:** Matching `TransferAir`'s fixed 2-in/2-out shape, `Wallet::select_in_set` picks at most 2 clean notes per spend. Users with 3+ fragmented clean notes must consolidate or drain first.
- **Measured Signet performance (`contrib/mastercoin/tools/privacy_pools_poi_e2e.py`, release build):** Dual-proof `Unshield`/`Transfer` generation takes `~1.23–1.39 s` (`onchain_stark ~238–240 KB`, `poi_stark ~237–240 KB`, `poi.json ~476–480 KB`), `pq-poi-verify` takes `~67–90 ms`, and `pq-asp-admit-spend` takes `~152–171 ms`.
