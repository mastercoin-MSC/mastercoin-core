# Certified & Insured Arbiters + Non-Custodial Channel Escrow

**Status:** Specification + reference implementation draft (Lane 2, non-consensus).
**Date:** 2026-12-29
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
   expired surety, insufficient bond ceiling, aggregate exposure above the
   ceiling, revocation, and invalid signatures.
2. A **non-custodial 2-of-3 Taproot / PSBT escrow** whose chat-channel
   coordinator builds unsigned PSBTs and policy proofs and **never** holds
   private keys or custody of funds.

Nothing in this spec is a consensus rule. Bonds remain a publicly visible
skin-in-the-game signal plus an off-chain surety attestation. Current Omni
consensus does not slash bonds (`COMMERCE-PRIMITIVES.md` §1.5). Bond-claim
rules below are **registry policy**, enforced by clients that refuse to
proceed, not by a new L1 opcode.

The escrow amount is denominated in **MSC** atomic units for eligibility and
exposure accounting. The Taproot lock itself holds the BTC sats that carry
the trade; this crate does not build Omni Class C token spends.

---

## 1. Design constraints

| Constraint | Rule |
|---|---|
| Custody | The channel coordinator, registry, and any bot process hold **zero** private keys and **zero** spend authority. |
| Fail-closed | Any missing, expired, revoked, under-bonded, forged, or replayed artifact aborts the transition. There is no anonymous or "best effort" fallback. |
| Happy path | Buyer + seller settle. The arbiter key is unused unless a dispute is open. |
| Dispute path | Arbiter may co-sign only while the escrow is `Disputed` and the arbiter is currently eligible. |
| Omni mainnet Class C | Native Taproot (`P2TR`) outputs are ignored by Omni Core v0.12.0.1 Class C reference selection. Token funding to a `P2TR` escrow on Omni **mainnet** is refused. Use the existing P2SH 2-of-3 convention in `mastercoin-escrow` for mainnet MSC/token settlement until `WITNESS_V1` activates. BTC-only Taproot locks, and token locks on regtest/testnet, may use this Taproot path. |
| Quantum hygiene | A long-lived `P2TR` lock exposes a tweaked secp256k1 key for the lock lifetime (`HASH-ONLY-CRYPTO-RESILIENCE.md`). Prefer short-lived locks. |
| Naming | Artifacts use Bitcoin / MSC names only. |
| Text commands | Chat-channel text commands are **unsigned**. Wallets are the final check before any spend. |

---

## 2. Certified & insured arbiter registry

### 2.1 Arbiter identity

An arbiter is identified by a compressed secp256k1 public key
`arbiter_pubkey` (33 bytes). The matching secret never leaves the arbiter's
own signer. Canonical identity is the 32-byte x-only key: `0x02||X` and
`0x03||X` are the same key holder. Every comparison, map key, lookup,
revocation, reservation, and distinctness check uses that x-only identity.
The 33-byte encoding is kept only where a signature scheme needs it.

### 2.2 Surety / bond ceiling

Each registered profile carries:

- `bond_ceiling_atomic` — maximum **aggregate** open MSC escrow value this
  surety covers. Five concurrent escrows each equal to the full ceiling are
  rejected once reserved exposure would exceed the ceiling.
- `bond_address` — optional advertisement of a public collateral address.
  **This crate does not check** that the address exists, holds MSC, or is
  spendable. Absence of a bond address does not waive the ceiling check.
- `surety_attestation_ref` — 32-byte reference. All-zero is invalid.
- `fee_bps` — advertised fee in basis points, `0..=1000`. **This crate does
  not charge or collect that fee.** Settlement PSBTs pay `funding_sats -
  fee_sats` to the buyer or seller; `fee_sats` is a miner-fee budget, not
  `fee_bps`.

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

The registry holds an explicit set of trusted insurer public keys.
Registration and insurer-signed revocation reject any `insurer_pubkey`
that is not in that set. An arbiter cannot certify itself by minting a
second key and calling it an insurer.

### 2.4 Registry record

```
ArbiterSuretyProfile {
  version: u8 = 1
  arbiter_pubkey: [u8; 33]
  fee_bps: u16                  // advertised only; not charged here
  bond_ceiling_atomic: u64
  bond_address: optional utf-8  // advertised only; not checked here
  attestation: SuretyAttestation
  revoked: bool
  profile_signature: DER ECDSA by arbiter_pubkey
}
```

The registry is an in-memory map keyed by the arbiter's x-only identity.
Registration of a live profile may replace it only when the new profile
verifies, its attestation `valid_from_unix` is not older than the stored
one, and the new `bond_ceiling_atomic` is at least the currently reserved
exposure. A revoked arbiter cannot be re-registered.

### 2.5 Fail-closed eligibility

`verify_arbiter_eligible(profile, escrow_value, now)` returns success only
when **all** of the following hold:

1. `arbiter_pubkey` is a valid compressed curve point, and it equals
   `attestation.arbiter_pubkey`.
2. `insurer_pubkey` is a valid compressed curve point and is **distinct**
   from `arbiter_pubkey` as an x-only identity.
3. Profile, arbiter, and insurer signatures all verify.
4. `revoked == false`.
5. `attestation_ref` is non-zero.
6. The surety window contains `now`.
7. `bond_ceiling_atomic >= escrow_value` and `escrow_value > 0`.
8. `fee_bps <= 1000`.
9. `bond_ceiling_atomic` on the profile equals the attestation ceiling.

`propose` records the `escrow_id` and does **not** reserve exposure.
`mark_funded` reserves exposure and requires
`reserved_exposure + amount <= ceiling`. A duplicate `escrow_id` is
rejected rather than overwritten. Eligibility fails closed whenever
reserved exposure exceeds the active ceiling.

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

After a verified revocation or equivocation claim is applied, eligibility
fails closed even if the surety window has not expired. Revocation is
permanent in this crate: re-admission is not implemented. Replaying old
equivocation evidence against an already-revoked arbiter fails closed.

A failed claim or revocation must not mutate registry state.

### 2.7 Bond-claim dispute rules

These rules produce a `BondClaim` artifact. They do not move coins.

**Enforced in this crate:** `Equivocation` only. The claim must carry two
distinct arbiter-signed `ACTION_RULE` authorizations for the same
`escrow_id` with conflicting `payload_hash` values. Each ruling must
commit to a valid `RulingOutcome` payload (`ReleaseToSeller` or
`RefundToBuyer`). A claimant signature alone, or an arbitrary evidence
hash, is not enough.

The following reasons are **not implemented** and are not accepted:

- `RulingWithoutDispute`
- `ExpiredSuretyRuling`
- `ForgedAttestation`

Payout of any on-chain bond remains a separate spend of `bond_address`
under whatever script that address uses. This crate never holds that key
and never verifies the address balance.

---

## 3. Non-custodial 2-of-3 Taproot / PSBT escrow

### 3.1 Roles

- **Buyer** funds the lock and acknowledges delivery.
- **Seller** marks the single delivery milestone.
- **Arbiter** is a registry-eligible certified/insured key used only on dispute.
- **Channel coordinator** parses commands, checks policy, and emits
  **unsigned** PSBTs plus attestation payloads. It never signs.

Keys are pairwise distinct as x-only identities. Buyer, seller, or arbiter
colliding with another role, including the opposite-parity encoding of the
same X coordinate, is rejected. A 2-of-2 leaf refuses equal x-only keys.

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
| `HappyPath` | buyer + seller | release to seller, or mutual refund to buyer, including from `Disputed` |
| `BuyerArbiter` | buyer + arbiter | arbiter-ruled dispute refund |
| `SellerArbiter` | seller + arbiter | dispute release |

There is **no timelock leaf**. A timeout is coordinator policy only. Recovering
locked sats always needs a second signer: the seller on the happy-path leaf,
or the arbiter after a dispute. Buyer-only timeout refund is not offered.

X-only keys inside a leaf are sorted lexicographically so the leaf is
canonical. The three leaf hashes form a BIP-341 tree (pair hashes in sorted
order). The output key is `TapTweak(NUMS || merkle_root)`.

### 3.3 Unsigned PSBT

Release, refund, and ruling spends are BIP-174 PSBTs that contain:

- global unsigned transaction
- `PSBT_IN_WITNESS_UTXO`
- BIP-371 taproot internal key, merkle root, and leaf scripts
- one payout output to the **buyer or seller payout script**, value
  `funding_value_sats - fee_sats`

The coordinator never inserts a partial signature. Wallets sign offline.
Settlement PSBTs must not pay the escrow lock script.

This crate does **not** build Omni Class C token transactions, does **not**
enforce Class C `OP_RETURN` / change / highest-`vout` ordering, and does
**not** inspect `ExodusAddress`. Those rules remain the job of
`mastercoin-escrow` / `mastercoin-tx` when a Class C spend is built.

### 3.4 State machine

```
Proposed -> Funded -> MilestonePending -> Released
                 \         |                 ^
                  \        v                 |
                   +--> Disputed -> ArbiterResolved
                   |         |
                   +---------+--> Refunded
Proposed -> Refunded          (cancel before funding)
Funded / MilestonePending / Disputed -> Refunded   (mutual buyer+seller)
```

| From | Event | To | Guard |
|---|---|---|---|
| — | `propose` | `Proposed` | eligible arbiter; distinct keys; amount > 0; `timeout_unix > now`; unique `escrow_id`; no exposure reserved |
| `Proposed` | `fund` | `Funded` | funding outpoint recorded; arbiter re-checked eligible; exposure reserved; BTC (`property_id == 0`) requires `funding_value_sats >= amount_atomic` |
| `Proposed` | `refund` | `Refunded` | buyer cancel; no funds moved |
| `Funded` | `milestone` | `MilestonePending` | seller-authenticated milestone |
| `Funded` | `dispute` | `Disputed` | buyer or seller |
| `Funded` | `refund` | `Refunded` | mutual buyer+seller refund authorization |
| `MilestonePending` | `release` | `Released` | buyer+seller; same nonce **and** same `payload_hash` |
| `MilestonePending` | `dispute` | `Disputed` | buyer or seller |
| `MilestonePending` | `refund` | `Refunded` | mutual buyer+seller refund authorization |
| `Disputed` | `rule` | `ArbiterResolved` or `Refunded` | arbiter eligible; ruling signature valid; dispute open |
| `Disputed` | `refund` | `Refunded` | mutual buyer+seller refund; **not** buyer-only |
| terminal | any | — | rejected (`AlreadySettled` / invalid transition) |

`Released`, `ArbiterResolved`, and `Refunded` are terminal.

If surety expires while the escrow is `Disputed`, `rule` fails closed. The
defined exit is mutual buyer+seller refund. The buyer does not receive a
unilateral refund.

### 3.5 Strict transition guards

- Release from any state other than `MilestonePending` fails.
- Arbiter ruling without an open dispute fails (`UnauthorizedArbiterRuling`).
- A second release, refund, or ruling after a terminal state fails
  (`DoubleSettlementReplay`).
- Settlement nonces are single-use.
- Co-signers must share nonce **and** `payload_hash`.
- Authorizations are domain-separated signatures over
  `(escrow_id, action, nonce, payload_hash)`. Forged signatures fail closed.
- Funding on Omni mainnet with an MSC/property id refuses `P2TR`.
- `unsigned_settlement_psbt` is gated on state, leaf, and recipient script.
- Mutual refund PSBTs use the `HappyPath` leaf even while `Disputed`, so a
  surety expiry cannot block the only remaining exit.
- Payout scripts longer than 10,000 bytes are rejected before the `u16`
  length prefix is written.

### 3.6 Milestone accounting

**Cut:** multi-milestone schedules. This crate accepts exactly one milestone
whose amount equals the escrow amount. `release` is terminal. Partial
settlement with change back to a fresh lock is not implemented.

---

## 4. Chat-channel coordinator interface

The coordinator is a command parser plus payload builder. Transport is a
trait so tests inject a mock. Production transports are out of scope for
this package; tests perform **zero** live network calls.

Text commands are unsigned. A successful coordinator reply is an intent or
an unsigned PSBT, not a state transition. Wallets are the final check.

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
non-hex fields fail closed. Every command is gated by the same validation
functions the escrow API uses. `propose` checks curve validity, x-only
distinctness, amount bounds, and that the escrow does not already exist.
`fund` re-checks arbiter eligibility and remaining aggregate capacity.
`fund`, `milestone`, and `dispute` replies must not claim that a
transition already happened.

### 4.2 Outputs

Each successful command returns a `CoordinatorPayload`:

- human-readable status line
- optional unsigned PSBT (base64) paying the buyer or seller payout script
- optional attestation / policy proof

The payload never contains a private key, WIF, seed, or PSBT partial sig
created by the coordinator.

---

## 5. Adversarial cases (must fail closed)

The reference tests cover at least:

1. Invalid state transitions (release from `Proposed` / `Funded`, fund twice).
2. Under-bonded arbiter (`bond_ceiling < escrow value`).
3. Aggregate exposure above the ceiling.
4. Expired surety window.
5. Revoked arbiter; re-admission is not implemented and re-registration fails closed.
6. Double-release replay.
7. Arbiter ruling without an open dispute.
8. Buyer-only refund from `Disputed`.
9. Forged profile, attestation, release, or ruling signatures.
10. Role-key collision (seller == arbiter).
11. Omni mainnet token funding to `P2TR`.
12. Claimant-only bond claim, and a claim against an unregistered arbiter.
13. Coordinator PSBT paying the lock script or claiming a transition that did not happen.
14. Co-signers with mismatched `payload_hash`.
15. Propose with a past timeout.

---

## 6. Non-goals

- No L1 consensus change, no new Omni type, no activation height.
- No live chat-network client in this package.
- No custodian, hosted wallet, or coordinator-held refund key.
- No protocol slashing opcode.
- No on-chain verification of `bond_address` or collection of `fee_bps`.
- No multi-milestone partial settlement.
- No Class C token PSBT builder.
- No claim that a surety attestation is an insurance contract under any
  particular jurisdiction; it is a signed coverage ceiling that clients
  enforce fail-closed.
