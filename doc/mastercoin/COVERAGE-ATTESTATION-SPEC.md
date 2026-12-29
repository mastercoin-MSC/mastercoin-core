# Coverage Attestation & Reserve Proof Specification (`mastercoin-coverage-proof/v1`)

**Status:** Lane 2 non-consensus reference (`rust/crates/mastercoin-record-vault`).
**Layer:** Off-chain signed objects + Bitcoin L1 Class C `OP_RETURN` commitment.
**Consensus:** Zero Omni Core `v0.12.0.1` parsing, validation, or state changes.

This document specifies a two-sided proof-of-coverage pipeline for Mastercoin
Record Vault (`mastercoin-record-vault`) and non-custodial milestone escrow.
A holder proves that coverage is active **without disclosing the full policy
document**. An underwriter (insurer, home-warranty provider, or certified
surety / arbiter) cryptographically signs and anchors:

1. the active policy commitment,
2. a reserve / bond floor attestation, and
3. an instant revocation / lapse bitmap.

Verification is fail-closed: any missing field, bad signature, expired window,
revoked index, under-insured amount, mismatched holder commitment, or tampered
reserve commitment is a hard reject.

---

## 1. Roles

| Role | Holds | Reveals |
| --- | --- | --- |
| **Holder** | Policy document, salt, holder key | `policy_commitment` only (document stays private) |
| **Underwriter** | Signing key, reserve evidence, revocation bitmap | Signed `CoverageAttestation`, `ReserveProof`, `RevocationBitmap` |
| **Verifier** (wallet, escrow agent, Certified & Insured Arbiter) | Public keys + presented proofs | Accept / reject |
| **Bitcoin L1** | Class C `OP_RETURN` `MCCV1` commitment | 72-byte anchor of the underwriter state root |

Certified & Insured Arbiters are underwriters for dispute coverage: they MUST
present a live `CoverageAttestation` whose `coverage_ceiling` is at least the
escrow or claim amount before a milestone release that relies on insured
arbitration.

---

## 2. Two-sided proof model

### 2.1 Holder side — coverage without the policy PDF

The holder computes a hiding commitment:

```
policy_commitment = SHA256(
    "mastercoin-coverage-proof/v1/holder" ||
    holder_pubkey[33] ||
    policy_id[32] ||
    policy_document_hash[32] ||
    salt[32]
)
```

- `policy_document_hash` is `SHA256(policy document bytes)`.
- The holder **never** sends the document to the verifier.
- The holder presents the opening `(holder_pubkey, policy_document_hash, salt)`.
  The verifier recomputes `policy_commitment` and requires it to equal both
  the presented commitment and the underwriter-signed commitment.
- Copying the public commitment out of the attestation is not a holder proof.

A mismatched holder commitment or opening fails closed. Knowing
`policy_commitment` does not recover the document or the salt.

The opening is a bearer secret: anyone who obtains
`(holder_pubkey, policy_document_hash, salt)` plus a live attestation triple
can present coverage until expiry or revocation. Salt MUST be 32 bytes of
CSPRNG entropy.

### 2.2 Underwriter side — signed coverage, reserve, and revocation

The underwriter signs three domain-separated objects with secp256k1 ECDSA
(RFC 6979, BIP-62 low-S DER), using `mastercoin-tx` verification:

| Object | Domain tag | Purpose |
| --- | --- | --- |
| `CoverageAttestation` | `MC_COVERAGE_ATTEST_V1` | Active policy, ceiling, window, reserve commitment, revocation epoch |
| `ReserveProof` | `MC_COVERAGE_RESERVE_V1` | Bond / reserve floor and off-chain evidence commitment |
| `RevocationBitmap` | `MC_COVERAGE_REVOKE_V1` | Instant lapse / cancel bits for every issued `policy_index` |

All three signatures bind the underwriter compressed pubkey. A signature from
any other key is a forged-underwriter reject.

---

## 3. `CoverageAttestation` canonical body

Fixed-width concatenation, big-endian integers:

| Field | Size | Constraint |
| --- | --- | --- |
| `underwriter_pubkey` | 33 B | Compressed secp256k1; must parse as a curve point |
| `policy_id` | 32 B | Must not be all-zero |
| `policy_index` | 4 B `u32` | Dense index into the underwriter revocation bitmap |
| `policy_commitment` | 32 B | Must not be all-zero |
| `coverage_ceiling` | 8 B `u64` | Must be `> 0` |
| `reserve_floor_commitment` | 32 B | Must equal the signed `ReserveProof.commitment` |
| `valid_from` | 8 B `u64` | Unix seconds; must be `>= 1` |
| `valid_until` | 8 B `u64` | Must be `> valid_from` and `>= 1` |
| `revocation_epoch` | 8 B `u64` | Must equal the signed bitmap epoch |

The signed digest is:

```
tagged_hash("MC_COVERAGE_ATTEST_V1", canonical_body)
```

(`tagged_hash` is BIP-340: `SHA256(SHA256(tag) \|\| SHA256(tag) \|\| data)`.)

---

## 4. Reserve / bond floor attestation

```
commitment = SHA256(
    "mastercoin-coverage-proof/v1/reserve" ||
    underwriter_pubkey[33] ||
    epoch_be64 ||
    reserve_floor_be64 ||
    assets_commitment[32]
)
```

`ReserveProof` carries `underwriter_pubkey`, `epoch`, `reserve_floor`,
`assets_commitment`, `commitment`, and an ECDSA signature over
`tagged_hash("MC_COVERAGE_RESERVE_V1", canonical_reserve_body)`.

Verifier rules (all fail-closed):

1. Recompute `commitment` from the presented fields; reject on mismatch
   (tampered reserve commitment).
2. Verify the underwriter signature.
3. Require `ReserveProof.underwriter_pubkey == CoverageAttestation.underwriter_pubkey`.
4. Require `ReserveProof.commitment == CoverageAttestation.reserve_floor_commitment`.
5. Require `reserve_floor >= coverage_ceiling` (the attested policy cannot
   exceed the bonded / reserved floor).
6. Require `assets_commitment` is not all-zero.

The reserve evidence itself stays off-chain. Only `assets_commitment` and
`reserve_floor` are verified.

This is an attestation of a per-policy floor, not a solvency proof. One
`ReserveProof` can be bound into many policies, each up to the full floor.
`ReserveProof.epoch` MUST equal `CoverageAttestation.revocation_epoch`.

---

## 5. Instant revocation / lapse bitmap

`RevocationBitmap`:

| Field | Constraint |
| --- | --- |
| `underwriter_pubkey` | Same key as the attestation |
| `epoch` | Must equal `CoverageAttestation.revocation_epoch` |
| `bit_len` | `1 ..= 1_048_576` |
| `bits` | Exactly `ceil(bit_len / 8)` bytes; unused high bits in the last byte MUST be zero |
| `merkle_root` | RFC-style SHA-256 Merkle root of 32-byte bitmap chunks (see below) |
| signature | ECDSA over `tagged_hash("MC_COVERAGE_REVOKE_V1", canonical_revoke_body)` |

Bitmap Merkle:

- Split `bits` into 32-byte chunks (final chunk zero-padded).
- Leaf `i`: `SHA256(0x00 \|\| i_be32 \|\| chunk)`.
- Node: `SHA256(0x01 \|\| left \|\| right)`; an odd leftover node is promoted.
- Empty / oversize inputs are rejected.

A policy is **revoked / lapsed** when `policy_index < bit_len` and the
corresponding bit is `1`. If `policy_index >= bit_len`, verification fails
closed (unknown index is not treated as active).

The underwriter publishes a new signed bitmap (higher `epoch`) to lapse a
policy instantly. Verifiers MUST pin freshness from a trusted channel:

- `UnderwriterRegistry`: underwriter registered; presented epoch equals the
  registered latest epoch; presented `merkle_root` equals the registered root.
  `register` rejects a same-epoch root change.
- Or a host-supplied `FreshnessAnchor` (`expected_underwriter_pubkey` +
  `min_revocation_epoch` + `expected_merkle_root`) that the presented
  underwriter and bitmap MUST match exactly. An unpinned issuer fails closed.

A presenter-supplied triple with no host pin fails closed. Yesterday's
epoch-matched bitmap cannot satisfy a pin taken from a newer publication.

---

## 6. Fail-closed verifier

`verify_coverage_attestation` accepts only when **all** of the following hold:

1. Underwriter, holder, and reserve pubkeys parse as compressed secp256k1 points.
2. `CoverageAttestation` signature verifies under `underwriter_pubkey`.
3. `now_unix >= 1` and `valid_from <= now_unix <= valid_until` (zero time,
   not-yet-valid, and expired all reject).
4. Signed `RevocationBitmap` verifies; epochs match; `policy_index` is in range
   and the bit is clear.
5. `coverage_ceiling >= requested_amount` (under-insured escrow / claim rejects).
6. Holder opening recomputes `policy_commitment` and matches the attestation.
7. `ReserveProof` recomputes, verifies, matches `reserve_floor_commitment`,
   and `ReserveProof.epoch == CoverageAttestation.revocation_epoch`.
8. Freshness is mandatory: either a registered `UnderwriterRegistry` pin or a
   host `FreshnessAnchor`. Missing, stale, issuer-mismatched, or
   root-mismatched pins reject. If both pins are supplied, both MUST pass.

Any error returns `Err`. There is no anonymous fallback and no "treat as
uninsured but continue" path.

---

## 7. Bitcoin L1 Class C `OP_RETURN` anchor (`MCCV1`, 72 bytes)

The underwriter periodically anchors coverage state. The 72-byte body rides
inside Omni Class C `AnyData` (Type `200`):

`4 B "omni" + 4 B (ver=0, type=200) + 72 B = 80 B` push,
`83 B` `scriptPubKey` — exact Bitcoin Core `MAX_OP_RETURN_RELAY`.

| Offset | Size | Field | Constraint |
| --- | --- | --- | --- |
| `0..5` | 5 B | `magic` | Exact `b"MCCV1"` |
| `5` | 1 B | `version` | Must equal `1` |
| `6..14` | 8 B | `epoch` | Must be `>= 1` |
| `14..46` | 32 B | `state_root` | `tagged_hash("MC_COVERAGE_STATE_V1", reserve_commitment \|\| revocation_merkle_root \|\| attestation_digest)`; not all-zero |
| `46..52` | 6 B | `expiry_unix` | `u48`; reject if `now_unix == 0` or `now_unix > expiry_unix` |
| `52..72` | 20 B | `underwriter_id` | First 20 bytes of `SHA256(underwriter_pubkey)`; not all-zero |

The L1 anchor timestamps the off-chain objects. ECDSA verification of the
attestation, reserve proof, and bitmap remains mandatory; the anchor alone
never authorizes coverage.

---

## 8. Binding to non-custodial milestone escrow

Milestone escrow (`mastercoin-escrow` chained Type-0 / 2-of-3 releases) MAY
require coverage before releasing a tranche that depends on insured work or
Certified & Insured Arbiter performance:

1. Parties agree `requested_amount` = milestone or claim value.
2. Holder presents the commitment opening (not the policy document).
3. Underwriter (or the arbiter acting as surety) presents
   `CoverageAttestation` + `ReserveProof` + current `RevocationBitmap`.
4. The escrow agent supplies a freshness pin and calls
   `verify_coverage_attestation`. Reject ⇒ the insured-release path is
   unavailable; ordinary timeout refund still applies.
5. Optional: require a confirmed `MCCV1` Class C output whose `state_root`
   matches the presented reserve + bitmap + attestation digest.

This binding does **not** custody funds. Escrow remains the existing
non-custodial multisig; coverage is an authorization predicate only.

---

## 9. Certified & Insured Arbiters

An arbiter who advertises insured dispute coverage MUST:

- Register `underwriter_pubkey` in the local `UnderwriterRegistry`.
- Keep `coverage_ceiling` at least the maximum dispute value they accept.
- Publish a fresh signed revocation bitmap whenever a surety bond lapses.
- Present the same three signed objects a holder would present.

Wallets MUST NOT treat an unsigned "insured" label as coverage.

---

## 10. WASM verifier

Browser and wallet hosts call:

```
wasm_verify_coverage_attestation(presenter_json, host_json)
    -> {"ok":true,...} | {"ok":false,"error":"..."}
```

The entrypoint uses the same fail-closed Rust verifier. JSON integers are
parsed as `u64` (no IEEE-754 truncation). Hex fields are fixed-width.

`presenter_json` carries the signed triple and holder opening.
`host_json` is a separate host parameter and MUST supply `now_unix`,
`requested_amount`, `expected_underwriter_pubkey_hex`,
`min_revocation_epoch`, and `expected_revocation_merkle_root_hex` from a
trusted channel. Presenter copies of those host-controlled keys fail closed.
The presenter-supplied triple alone is not sufficient. `now_unix == 0` fails
closed.

Native and WASM share the same size caps:
`MAX_COVERAGE_PRESENTER_JSON_BYTES` (384 KiB) and
`MAX_COVERAGE_HOST_JSON_BYTES` (2 KiB). Oversized input is rejected before
hex decoding or further allocation. A max-size revocation bitmap
(`MAX_REVOCATION_BITS = 1_048_576`) fits under the presenter cap.

---

## 11. Implementation map

| Component | Path |
| --- | --- |
| Spec | `doc/mastercoin/COVERAGE-ATTESTATION-SPEC.md` |
| Library | `rust/crates/mastercoin-record-vault` (`coverage_attestation`, `reserve_proof`, `underwriter_registry`) |
| WASM | `rust/crates/mastercoin-wasm` (`wasm_verify_coverage_attestation`) |
| Crypto | `mastercoin-tx` ECDSA + `mastercoin-wire` SHA-256 / Class C `OP_RETURN` |

Adversarial tests cover forged underwriter signatures, expired policies,
revoked bitmap bits, under-insured amounts, mismatched holder commitments,
tampered reserve commitments, missing or stale freshness pins, unpinned
issuers, and zero timestamps.
