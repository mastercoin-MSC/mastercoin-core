# Mastercoin Record Vault Extensions (`mastercoin-record-vault/v1`)

**Status:** non-consensus L2 specification + `std`-only Rust reference crate
(`rust/crates/mastercoin-record-vault`) and `mastercoin-wasm` JSON entrypoints.
**Zero L1 consensus changes.** Anchors reuse the live 65-byte Bitcoin L1
`DCAN` v1 `AnyData` (Type `200`) envelope from
[`L1-ANCHOR-SPEC.md`](L1-ANCHOR-SPEC.md).
**Property ID 1** is **MSC**. Existing `omni_*` RPC names are unchanged.

This document specifies three modules that sit on top of an encrypted
household/property record bundle:

1. P2P Record / Title Bundle Transfer (`transfer_record_bundle`)
2. Permissioned AI Agent Read Capabilities (`grant_agent_read` /
   `verify_agent_claim`)
3. Non-Security Brand Loyalty / Perks Pass (`issue_loyalty_pass` /
   `verify_loyalty_pass` / `redeem_perk`)

---

## 1. Domain separation

Every digest, AEAD key, and signature in this specification is tagged with
the ASCII domain prefix:

```text
mastercoin-record-vault/v1
```

Canonical tagged hash:

```text
tagged_hash(tag, data) = SHA-256(SHA-256(tag) || SHA-256(tag) || data)
```

| Tag | Purpose |
| --- | --- |
| `mastercoin-record-vault/v1/bundle-id` | Bundle identifier |
| `mastercoin-record-vault/v1/record-commit` | Per-record field commitment |
| `mastercoin-record-vault/v1/dek-wrap` | DEK wrap key from ECDH |
| `mastercoin-record-vault/v1/aead` | HMAC-SHA256 counter AEAD |
| `mastercoin-record-vault/v1/transfer` | Transfer transcript digest |
| `mastercoin-record-vault/v1/accept` | Buyer acceptance digest |
| `mastercoin-record-vault/v1/legal-hold` | Legal-hold attestation digest |
| `mastercoin-record-vault/v1/legal-release` | Legal-hold release digest |
| `mastercoin-record-vault/v1/delete` | Delete / burn digest |
| `mastercoin-record-vault/v1/agent-grant` | Agent capability token digest |
| `mastercoin-record-vault/v1/agent-revoke` | Agent revocation digest |
| `mastercoin-record-vault/v1/loyalty-pass` | Loyalty pass digest |
| `mastercoin-record-vault/v1/perk-redeem` | Perk redemption nullifier |
| `mastercoin-record-vault/v1/dcan-leaf` | DCAN provenance leaf / chain hash |
| `mastercoin-record-vault/v1/bundle-header` | Owner-signed bundle header digest |

Length-prefixed encoding (`u32` BE length || bytes) is used for every
variable-length field so concatenations cannot collide.

---

## 2. Shared cryptographic invariants

- Signatures are secp256k1 ECDSA (RFC 6979, BIP-62 low-S DER) over the
  tagged digest of the canonical payload. Compressed SEC1 public keys
  (`33` bytes, prefix `0x02`/`0x03`) are mandatory.
- AEAD is HMAC-SHA256 in counter mode with a separate HMAC-SHA256 tag
  truncated to 16 bytes (encrypt-then-MAC). Keys are 32 bytes. Nonces
  are 12 bytes and MUST be unique per key.
- ECDH uses the existing Mastercoin tagged ECDH
  (`tagged_hash("Mastercoin/ECDH/v1", d * Q)`).
- All-zero keys, all-zero nonces, all-zero DCAN roots, empty identifiers,
  and truncated encodings MUST fail closed.
- Untrusted JSON MUST reject duplicate keys, wrong types, oversized
  strings, and trailing garbage.
- Secret keys never appear in successful verification outputs.

### 2.1 HMAC-SHA256 counter AEAD

```text
enc_key = HMAC-SHA256(key, "enc")
mac_key = HMAC-SHA256(key, "mac")
block_i = HMAC-SHA256(enc_key, nonce || u32_be(i))
ciphertext = plaintext XOR concat(block_i)
tag = HMAC-SHA256(mac_key, u32_be(|aad|) || aad || nonce || ciphertext)[0..16]
```

Open verifies the tag in constant time before XOR.

### 2.2 DEK wrap

```text
wrap_key = tagged_hash("mastercoin-record-vault/v1/dek-wrap",
                       ecdh(ephemeral_sk, recipient_pk) || recipient_pk || bundle_id)
wrapped  = AEAD_seal(wrap_key, wrap_nonce, aad=bundle_id, dek)
```

The recipient unwraps with `ecdh(recipient_sk, ephemeral_pk)`. A wrong
recipient key MUST fail authentication and MUST NOT return the DEK.

---

## 3. Record bundle wire schema

A bundle is an off-chain object. Ciphertext may contain deed, insurance,
maintenance, and warranty records. The public header carries no plaintext
record fields.

| Field | Type | Constraint |
| --- | --- | --- |
| `version` | `u8` | `1` |
| `bundle_id` | 32-byte hex | `tagged_hash(.../bundle-id, owner_pk \|\| created_unix \|\| entropy)` |
| `owner_pubkey` | 33-byte hex | Current controller |
| `created_unix` | `u64` | `>= 1` |
| `transfer_seq` | `u64` | Starts at `0`, increments on each successful transfer |
| `ciphertext_hex` | hex | AEAD ciphertext of canonical record JSON |
| `data_nonce_hex` | 12-byte hex | Unique per DEK |
| `data_tag_hex` | 16-byte hex | AEAD tag |
| `wrapped_dek_hex` | hex | DEK wrapped to `owner_pubkey` |
| `wrap_ephemeral_pubkey` | 33-byte hex | Ephemeral wrap key |
| `wrap_nonce_hex` | 12-byte hex | |
| `wrap_tag_hex` | 16-byte hex | |
| `prev_anchor_digest` | 32-byte hex | Previous DCAN merkle root, or 32 zero bytes at genesis |
| `chain_hashes` | array of 32-byte hex | Append-only DCAN provenance leaves |
| `legal_hold` | object or null | Active hold attestation |
| `records_commit` | array | `{record_id, fields: {name: value_commit_hex}}` public commitments only |

Record kinds in the encrypted payload: `deed`, `insurance`, `maintenance`,
`warranty`. Claim field names are dotted paths such as
`insurance.active_through` and `warranty.coverage_years`.

---

## 4. Module 1 — `transfer_record_bundle`

Transfers the encrypted bundle and its Bitcoin L1 `DCAN` v1 provenance
chain from Seller to Buyer.

### 4.1 Inputs

- Seller secret key (must match `owner_pubkey`)
- Buyer recipient public key (must differ from seller)
- Buyer secret key (acceptance signature)
- Seller DEK (or seller unwrap of the current wrap)
- `now_unix`
- Optional legal-hold release attestation
- Fresh entropy for re-wrap nonce / ephemeral key

### 4.2 Fail-closed legal-hold fence

Hold placement and any held-bundle operation MUST receive a non-empty
`trusted_hold_authorities` set. A self-asserted authority that is not in
that set MUST fail closed. Placing a hold appends a `legal-hold` leaf to
the DCAN provenance chain; a release appends a `legal-release` leaf.
`verify_record_bundle_transfer` MUST enforce the previous bundle's hold
and MUST reject a hold-stripped proof against a held previous bundle.

If `legal_hold` is present and active:

- `transfer_record_bundle` MUST reject
- `delete_record_bundle` MUST reject
- `burn_record_bundle` MUST reject

unless a release attestation is supplied that:

1. Names the same `hold_id` and `bundle_id`
2. Is signed by the hold authority public key
3. Has `released_unix <= now_unix`
4. Verifies under tag `.../legal-release`

A forged, truncated, wrong-authority, or mismatched release MUST fail
closed. Absence of a hold is the only other success path.

### 4.3 Transfer transcript

`transfer_payload` is one shared function. Call sites MUST NOT append
extra fields after it. The payload covers every new-bundle field that
the Buyer could otherwise rewrite after signing:

```text
transfer_digest = tagged_hash(".../transfer",
    version || created_unix || bundle_id || transfer_seq ||
    seller_pk || buyer_pk || SHA-256(new_ciphertext) ||
    data_nonce || data_tag || SHA-256(new_wrapped_dek) ||
    prev_anchor_digest || now_unix || epoch || records_commit)

accept_digest = tagged_hash(".../accept", transfer_digest || buyer_pk)
```

The Seller signs `transfer_digest`. The Buyer signs `accept_digest`.
Both signatures are required. The DEK is re-wrapped to the Buyer.
`owner_pubkey` becomes the Buyer. `transfer_seq` increments.
`prev_anchor_digest` is updated to the new DCAN merkle root.
`version` and `created_unix` MUST remain unchanged. The new chain MUST
be exactly the previous chain, plus a `legal-release` leaf when a hold
was active, plus the `transfer` leaf.

### 4.4 DCAN v1 provenance chain

The owner signs one canonical header digest covering `bundle_id`,
ciphertext hash, data nonce and tag, wrap hash, `records_commit`,
`epoch`, and the **owner-controlled prefix** of the provenance chain.
Legal-hold state and any hold-appended leaf are **not** part of that
signature, so `place_legal_hold` MUST succeed without the owner's key.
Create, transfer, revoke, and delete MUST refresh the owner signature.
`verify_bundle_header` accepts at most one extra trailing leaf, and only
when that leaf equals the leaf for the attached, validly signed hold and
`prev_anchor_digest` recomputes to the full chain root. Stripping the
hold while leaving the hold leaf, or attaching a hold whose leaf is
absent, MUST fail closed. `verify_agent_claim`, `open_record_bundle`,
`grant_agent_read`, and `verify_record_bundle_transfer` MUST verify the
header. When the DEK is available, `records_commit` MUST be recomputed
from the decrypted records.

Each successful create/transfer/delete-denied-or-accepted event appends a
canonical chain hash:

```text
chain_hash = hex(tagged_hash(".../dcan-leaf", event_bytes))  // 64 lowercase hex
```

The DCAN merkle root is the RFC 9162 §2.1 Ductor root over those chain
hashes. The 65-byte anchor is:

```text
DCAN || 0x01 || epoch_seq_be64 || entry_count_be32 || merkle_root || profile_digest
profile_digest = SHA-256("mastercoin-record-vault/v1")[0..16]
```

`epoch_seq >= 1`, `1 <= entry_count <= 50_000`, non-zero root.

### 4.5 Verification (`verify_record_bundle_transfer`)

Reject if any of the following hold:

- Seller or Buyer signature invalid
- `prev_anchor_digest` does not match the supplied previous chain
- `bundle_id` mismatch (cross-bundle replay)
- `transfer_seq` not exactly previous + 1 (replay)
- Header signature invalid or `records_commit` unbound
- DCAN payload fails `DuctorL1Anchor` validation or profile mismatch
- Active legal hold without a valid release

If `buyer_sk` is supplied, an unwrappable DEK MUST be rejected and
`buyer_decryption_verified` is true. A third-party check without
`buyer_sk` MAY succeed on signatures and header binding, but MUST report
`buyer_decryption_verified: false`.

---

## 5. Module 2 — Agent capability tokens

### 5.1 `grant_agent_read`

The vault owner signs a scoped, time-bounded, revocable token:

| Field | Constraint |
| --- | --- |
| `token_id` | 32-byte hex, unique |
| `bundle_id` | Must match the vault bundle |
| `owner_pubkey` | Current owner |
| `agent_pubkey` | Assistant identity |
| `record_ids` | Non-empty whitelist, max 32 |
| `claim_fields` | Non-empty whitelist, max 32 dotted names |
| `expires_at_unix` | Must be `> issued_at_unix` |
| `epoch` | Owner revocation epoch, `>= 1` |
| `signature` | Owner ECDSA over `.../agent-grant` |

The token MUST NOT contain the master vault key, DEK, or unapproved
records. Grants that list `*` or empty scopes fail closed.

### 5.2 `verify_agent_claim`

Inputs: token, requested `record_id`, requested `claim_field`, presented
field value, `now_unix`, verifier-supplied `trusted_epoch`,
verifier-supplied `expected_owner_pubkey`, verifier-supplied
`expected_bundle_id`, and a list of owner-signed revocation objects.
Missing `trusted_epoch`, missing trust anchors, or missing revocation
list MUST fail closed. Each revocation signature MUST verify.
The epoch MUST NOT default from the possibly stale bundle, and the
revocation list MUST NOT default to empty. A self-signed bundle and
capability MUST fail unless they match the verifier's expected owner
and bundle id.

Fail closed if:

- Header signature invalid
- Bundle `owner_pubkey` or `bundle_id` does not match the verifier anchors
- `bundle.epoch != trusted_epoch`
- Signature invalid or owner mismatch
- `now_unix > expires_at_unix`
- `token.epoch != current_epoch` or `token_id` is on the revocation list
- `record_id` not in `record_ids`
- `claim_field` not in `claim_fields`
- Presented value does not match the bundle field commitment
- Token `bundle_id` does not match

Success returns only `{record_id, claim_field, value}` — never the DEK
or sibling fields.

### 5.3 Revocation

Owner signs `revoke_agent_read` for a `token_id` and/or increments the
bundle epoch. Verifiers MUST apply the latest epoch and revocation list
before accepting a claim.

---

## 6. Module 3 — Non-security loyalty / perks pass

A loyalty pass is an issuer-signed perk credential. It is **not** a
security, **not** MSC, and **not** a claim on Bitcoin or Property ID 1.

### 6.1 `issue_loyalty_pass`

| Field | Constraint |
| --- | --- |
| `pass_id` | 32-byte hex |
| `issuer_pubkey` | Brand issuer |
| `holder_address` | Mastercoin/Bitcoin address string, 14..=90 chars |
| `vault_commitment` | 32-byte hex binding to a vault/bundle |
| `perk_id` | Non-empty, max 64 bytes |
| `quota` | `1..=10_000` redemptions |
| `expires_at_unix` | Optional; `0` means no expiry |
| `anchor_payload_hex` | Optional 65-byte DCAN hex |
| `signature` | Issuer ECDSA over `.../loyalty-pass` |

### 6.2 `verify_loyalty_pass`

Checks issuer signature, holder binding, expiry, and optional DCAN
anchor (`profile = mastercoin-record-vault/v1`). Forged issuer keys fail.

### 6.3 `redeem_perk`

Deterministic single-use or quota-capped redemption:

```text
nullifier = tagged_hash(".../perk-redeem",
    pass_id || perk_id || holder_address || redemption_index_be32)
```

The native Rust API records spent nullifiers in `PerkLedger`. The
JSON/WASM `redeem_perk` call is honestly stateless: it verifies the
pass, computes the nullifier, and returns it. It MUST NOT accept
`spent_nullifiers` or `issuer_ledger`. The host MUST atomically check
and record the returned nullifier in its own ledger. Verification and
redemption MUST pin `issuer_pubkey`; a self-issued pass MUST fail
closed. `now_unix == 0` MUST fail closed. `quota` and
`redemption_index` MUST be converted with checked `u32` bounds.
Reject if:

- Pass fails verification
- `redemption_index >= quota` (over-quota)
- Nullifier already present (double-redemption replay)
- Holder address mismatch
- Pass expired

Success appends the nullifier. The same `(pass_id, perk_id, holder,
index)` always yields the same nullifier.

---

## 7. `mastercoin-wasm` JSON ABI

Each entrypoint accepts a UTF-8 JSON object and returns
`{"ok":true,...}` or `{"ok":false,"error":"..."}`.

| Export | Function |
| --- | --- |
| `wasm_record_vault_create_bundle` | Create encrypted bundle |
| `wasm_transfer_record_bundle` | Module 1 transfer |
| `wasm_verify_record_bundle_transfer` | Module 1 verify |
| `wasm_delete_record_bundle` | Delete with legal-hold fence |
| `wasm_place_legal_hold` | Place a signed legal-hold attestation |
| `wasm_sign_legal_release` | Sign a legal-hold release attestation |
| `wasm_grant_agent_read` | Module 2 grant |
| `wasm_verify_agent_claim` | Module 2 verify |
| `wasm_revoke_agent_read` | Module 2 revoke |
| `wasm_issue_loyalty_pass` | Module 3 issue |
| `wasm_verify_loyalty_pass` | Module 3 verify |
| `wasm_redeem_perk` | Module 3 redeem |

These names do **not** redefine `wasm_verify_l1_anchor` or
`wasm_free_string`. Hosts free returned strings with the existing
`wasm_free_string`.

`u64` values in responses are decimal strings where they may exceed
IEEE-754 integer precision (`expires_at_unix`, `now_unix`, `quota`).

---

## 8. Threat model

| Threat | Mitigation |
| --- | --- |
| Transfer or delete while a court/authority hold is active | Fail-closed legal-hold fence; release must be signed by the hold authority |
| Forged hold release | ECDSA verify + hold_id/bundle_id binding |
| Stolen transfer proof replayed on another bundle | `bundle_id` + `transfer_seq` + `prev_anchor_digest` in the signed transcript |
| Tampered ciphertext or wrap | AEAD tags + signed payload hashes |
| Wrong buyer tries to decrypt | ECDH wrap authenticated to buyer pubkey |
| Agent token used after expiry or revoke | `expires_at_unix` + epoch + revocation list |
| Agent reads an unapproved field or record | Explicit whitelists; commitments checked |
| Agent token leaks master vault key | Token schema has no DEK/key fields; verify returns one claim |
| Loyalty double spend | Deterministic nullifier set |
| Over-quota perk farm | `redemption_index < quota` |
| Forged brand issuer | Issuer signature required |
| Cross-protocol signature reuse | Distinct tagged hashes under `mastercoin-record-vault/v1` |
| JSON injection / duplicate keys | Strict parser, fail closed |
| DCAN profile confusion | Profile digest pinned to `mastercoin-record-vault/v1` |

Out of scope: L1 consensus, MSC issuance, securities classification
opinions, and network transport. Legal-hold enforcement is cryptographic
and local to this L2 object; it does not freeze Bitcoin UTXOs.

---

## 9. Reference implementation

| Surface | Path |
| --- | --- |
| Spec | `doc/mastercoin/RECORD-VAULT-EXTENSIONS-SPEC.md` |
| Rust crate | `rust/crates/mastercoin-record-vault` |
| WASM | `rust/crates/mastercoin-wasm` (`wasm_*` names in §7) |
