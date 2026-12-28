# Certified & Insured Arbiters + Non-Custodial Channel Escrow

**Status:** Specification + reference implementation draft (Lane 2, non-consensus).
**Date:** 2026-12-28
**Scope approval:** Antony, 27 Dec 2026.
**Tracking:** Refs #70.
**Companion:** [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) §1 (2-of-3 escrow),
[FREEBAY-MARKETPLACE-SPEC.md](FREEBAY-MARKETPLACE-SPEC.md),
[HASH-ONLY-CRYPTO-RESILIENCE.md](HASH-ONLY-CRYPTO-RESILIENCE.md).
**Implementation:** `rust/crates/mastercoin-channel-escrow/` (`std`-only, zero
`crates.io` dependencies). Zero L1 consensus changes.

This document specifies two wallet-level, fail-closed layers that sit **above**
Omni Core v0.12.0.1 and Bitcoin script:

1. A **certified and insured arbiter registry** whose eligibility checks reject
   expired surety, insufficient bond ceiling, revocation, and invalid signatures.
2. A **non-custodial 2-of-3 Taproot / PSBT milestone escrow** whose chat-channel
   coordinator builds unsigned PSBTs and policy proofs and **never** holds
   private keys or custody of funds.

Nothing in this spec is a consensus rule. Bonds remain a publicly visible
skin-in-the-game signal plus an off-chain surety attestation. Current Omni
consensus does not slash bonds (`COMMERCE-PRIMITIVES.md` §1.5). Slashing and
bond-claim rules below are **coordinator and registry policy**, enforced by
clients that refuse to proceed, not by a new L1 opcode.

---

## 1. Design constraints

| Constraint | Rule |
|---|---|
| Custody | The channel coordinator, registry, and any bot process hold **zero** private keys and **zero** spend authority. |
| Fail-closed | Any missing, expired, revoked, under-bonded, forged, or replayed artifact aborts the transition. There is no anonymous or "best effort" fallback. |
| Happy path | Buyer + seller settle. The arbiter key is unused unless a dispute is open. |
| Dispute path | Arbiter may co-sign only while the escrow is `Disputed` and the arbiter is currently eligible. |
| Omni mainnet Class C | Native Taproot (`P2TR`) outputs are ignored by Omni Core v0.12.0.1 Class C reference selection. Token funding to a `P2TR` escrow on Omni **mainnet** is refused. Use the existing P2SH 2-of-3 convention in `mastercoin-escrow` for mainnet tokens until `WITNESS_V1` activates. BTC-only Taproot locks, and token locks on regtest/testnet, may use this Taproot path. |
| Quantum hygiene | A long-lived `P2TR` lock exposes a tweaked secp256k1 key for the lock lifetime (`HASH-ONLY-CRYPTO-RESILIENCE.md`). Prefer short-lived milestone locks. |
| Naming | Artifacts use Bitcoin / Mastercoin names only. |

---

## 2. Certified & insured arbiter registry

### 2.1 Arbiter identity

An arbiter is identified by a compressed secp256k1 public key
`arbiter_pubkey` (33 bytes). The matching secret never leaves the arbiter's
own signer.

### 2.2 Surety / bond ceiling

Each registered profile carries:

- `bond_ceiling_atomic` — maximum escrow value this surety covers, in the
  escrow asset's atomic units.
- `bond_address` — optional public address holding a visible MSC (`#1`) or
  other collateral bond. Absence of a bond address does **not** waive the
  ceiling check; the ceiling is still attested by the insurer/surety.
- `surety_attestation_ref` — 32-byte reference (typically SHA-256 of the
  off-chain policy document or a prior L1 `AnyData` anchor). All-zero is
  invalid.

### 2.3 Active insurer / surety attestation

The active attestation is a signed record:

```
SuretyAttestation {
  version: u8 = 1
  arbiter_pubkey: [u8; 33]
  insurer_pubkey: [u8; 33]
  bond_ceiling_atomic: u64
  attestation_ref: [u8; 32]
  valid_from_unix: u64
  valid_until_unix: u64
  insurer_signature: DER ECDSA
  arbiter_signature: DER ECDSA
}
```

Both signatures cover the same domain-separated digest
(`mastercoin-surety-attestation-v1`). `valid_until_unix` must be strictly
greater than `valid_from_unix`. A verifier evaluating at time `now` rejects
the attestation unless `valid_from_unix <= now < valid_until_unix`.

### 2.4 Registry record

```
ArbiterSuretyProfile {
  version: u8 = 1
  arbiter_pubkey: [u8; 33]
  fee_bps: u16                  // 0..=1000
  bond_ceiling_atomic: u64
  bond_address: optional utf-8
  attestation: SuretyAttestation
  revoked: bool
  profile_signature: DER ECDSA by arbiter_pubkey
}
```

The registry is an in-memory / file-backed map keyed by `arbiter_pubkey`.
Registration replaces a prior profile only when the new profile verifies and
is not a silent un-revoke of a revoked key without a fresh surety window.

### 2.5 Fail-closed eligibility

`verify_arbiter_eligible(profile, escrow_value, now)` returns success only
when **all** of the following hold:

1. `arbiter_pubkey` is a valid compressed curve point, and it equals
   `attestation.arbiter_pubkey`.
2. `insurer_pubkey` is a valid compressed curve point and is **distinct**
   from `arbiter_pubkey`.
3. Profile, arbiter, and insurer signatures all verify.
4. `revoked == false`.
5. `attestation_ref` is non-zero.
6. The surety window contains `now`.
7. `bond_ceiling_atomic >= escrow_value` and `escrow_value > 0`.
8. `fee_bps <= 1000`.
9. `bond_ceiling_atomic` on the profile equals the attestation ceiling.

Any other case is an error. Callers must not treat a verification error as
"uninsured but usable".

### 2.6 Revocation

A revocation is a signed statement by the arbiter **or** the insurer:

```
ArbiterRevocation {
  arbiter_pubkey
  revoked_at_unix
  reason_code: u8
  signer_pubkey
  signature
}
```

After a verified revocation is applied, eligibility fails closed even if the
surety window has not expired. Re-admission requires a new attestation whose
`valid_from_unix` is `>= revoked_at_unix`.

### 2.7 Slashing / bond-claim dispute rules

These rules produce a `BondClaim` artifact. They do not move coins by
themselves.

A claim is justified when any of the following is proven:

| Code | Evidence | Effect on eligibility |
|---|---|---|
| `Equivocation` | Two distinct arbiter-signed rulings for the same `escrow_id` + `dispute_id` | Immediate revoke |
| `RulingWithoutDispute` | Arbiter-signed ruling whose escrow state was not `Disputed` | Immediate revoke |
| `ExpiredSuretyRuling` | Arbiter-signed ruling whose surety was expired or revoked at ruling time | Immediate revoke |
| `ForgedAttestation` | Profile or attestation signature fails verification after a prior accept | Immediate revoke |

A `BondClaim` binds `arbiter_pubkey`, `escrow_id`, evidence hashes, and the
claimant's signature. The registry applies the revoke; payout of any on-chain
bond remains a separate, publicly auditable spend of `bond_address` under
whatever script that address uses. This crate never holds that key.

---

## 3. Non-custodial 2-of-3 Taproot / PSBT milestone escrow

### 3.1 Roles

- **Buyer** funds the lock and acknowledges milestones.
- **Seller** delivers milestones.
- **Arbiter** is a registry-eligible certified/insured key used only on dispute.
- **Channel coordinator** (chat-channel bot) parses commands, checks policy,
  and emits **unsigned** PSBTs plus attestation payloads. It never signs.

Keys are pairwise distinct. Buyer, seller, or arbiter colliding with another
role is rejected (a seller naming itself as arbiter would otherwise reach
2-of-3 alone).

### 3.2 Taproot lock

Internal key: BIP-341 NUMS point
`lift_x(0x50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0)`
so the key path is unspendable.

Three tapscript leaves, leaf version `0xc0`, each a 2-of-2:

```
<xonly_A> OP_CHECKSIGVERIFY <xonly_B> OP_CHECKSIG
```

| Leaf | Signers | Use |
|---|---|---|
| `HappyPath` | buyer + seller | `Released` |
| `BuyerArbiter` | buyer + arbiter | dispute refund / buyer-favored ruling |
| `SellerArbiter` | seller + arbiter | dispute release / seller-favored ruling |

X-only keys inside a leaf are sorted lexicographically so the leaf is
canonical. The three leaf hashes form a BIP-341 tree (pair hashes in sorted
order). The output key is `TapTweak(NUMS || merkle_root)`.

### 3.3 Unsigned PSBT

Funding, release, refund, and ruling spends are BIP-174 PSBTs that contain:

- global unsigned transaction
- `PSBT_IN_WITNESS_UTXO`
- BIP-371 taproot internal key, merkle root, and leaf scripts

The coordinator never inserts a partial signature. Wallets sign offline.

Class C token spends keep the existing output order: `OP_RETURN` first,
optional BTC change second, recipient reference **highest** `vout`.
`ExodusAddress` is refused as a recipient.

### 3.4 State machine

```
Proposed -> Funded -> MilestonePending -> Released
                 \         |                 ^
                  \        v                 |
                   +--> Disputed -> ArbiterResolved
                   |         |
                   +---------+--> Refunded
Proposed -> Refunded          (cancel before funding)
Funded   -> Refunded          (timeout / mutual refund)
```

| From | Event | To | Guard |
|---|---|---|---|
| — | `propose` | `Proposed` | eligible arbiter; distinct keys; amount > 0; surety covers amount |
| `Proposed` | `fund` | `Funded` | funding outpoint recorded; arbiter re-checked eligible |
| `Proposed` | `refund` | `Refunded` | cancel; no funds moved |
| `Funded` | `milestone` | `MilestonePending` | seller-authenticated milestone id |
| `Funded` | `dispute` | `Disputed` | buyer or seller |
| `Funded` | `refund` | `Refunded` | timeout reached **or** buyer+seller refund authorization |
| `MilestonePending` | `release` | `Released` | buyer+seller authorization; settlement nonce unused |
| `MilestonePending` | `dispute` | `Disputed` | buyer or seller |
| `Disputed` | `rule` | `ArbiterResolved` | arbiter eligible; ruling signature valid; dispute open |
| `Disputed` | `refund` | `Refunded` | buyer-favored ruling **or** mutual refund |
| terminal | any | — | rejected (`AlreadySettled` / invalid transition) |

`Released`, `ArbiterResolved`, and `Refunded` are terminal.

### 3.5 Strict transition guards

- Release from any state other than `MilestonePending` fails.
- Arbiter ruling without an open dispute fails (`UnauthorizedArbiterRuling`).
- A second release, refund, or ruling after a terminal state fails
  (`DoubleSettlementReplay`).
- Settlement nonces are single-use.
- Authorizations are domain-separated signatures over
  `(escrow_id, action, nonce, payload_hash)`. Forged signatures fail closed.
- Funding on Omni mainnet with a Mastercoin property id refuses `P2TR`.

### 3.6 Milestone accounting

A schedule is 1..=16 milestones whose atomic amounts sum **exactly** to the
escrow amount. This package's state machine tracks one active milestone at a
time (`MilestonePending`). Completing the last milestone is what authorizes
`Released`. Partial milestone bookkeeping is recorded; coin movement still
requires a 2-of-3 spend.

---

## 4. Chat-channel coordinator interface

The coordinator is a command parser plus payload builder. Transport is a
trait so tests inject a mock. Production transports are out of scope for
this package; tests perform **zero** live network calls.

### 4.1 Commands

```
/escrow propose <escrow_hex> <amount> <buyer_pk> <seller_pk> <arbiter_pk>
/escrow fund <escrow_hex> <txid_hex> <vout>
/escrow milestone <escrow_hex> <milestone_id>
/escrow release <escrow_hex> <nonce_hex>
/escrow dispute <escrow_hex> <party_pk>
/escrow rule <escrow_hex> <outcome> <nonce_hex>
/escrow refund <escrow_hex> <nonce_hex>
/arbiter status <arbiter_pk>
```

Unknown verbs, truncated arguments, oversized lines (`> 4096` bytes), and
non-hex fields fail closed.

### 4.2 Outputs

Each successful command returns a `CoordinatorPayload`:

- human-readable status line
- optional unsigned PSBT (base64)
- optional attestation / policy proof (hex digest + eligibility verdict)

The payload never contains a private key, WIF, seed, or PSBT partial sig
created by the coordinator.

---

## 5. Adversarial cases (must fail closed)

The reference tests cover at least:

1. Invalid state transitions (release from `Proposed` / `Funded`, fund twice).
2. Under-bonded arbiter (`bond_ceiling < escrow value`).
3. Expired surety window.
4. Revoked arbiter.
5. Double-release replay.
6. Arbiter ruling without an open dispute.
7. Forged profile, attestation, release, or ruling signatures.
8. Role-key collision (seller == arbiter).
9. Omni mainnet token funding to `P2TR`.

---

## 6. Non-goals

- No L1 consensus change, no new Omni type, no activation height.
- No live chat-network client in this package.
- No custodian, hosted wallet, or coordinator-held refund key.
- No protocol slashing opcode.
- No claim that a surety attestation is an insurance contract under any
  particular jurisdiction; it is a signed coverage ceiling that clients
  enforce fail-closed.
