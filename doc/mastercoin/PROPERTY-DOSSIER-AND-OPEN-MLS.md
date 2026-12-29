# Property Dossier & Open MLS — Open Protocol Specification

**Status:** Normative specification. Refs #70, #806.
**Scope:** This document specifies the Property Dossier and Open MLS
protocol: a hard-partitioned personal/property record vault (Layer 1),
property health scoring and selective disclosure (Layer 2), a
decentralized open listing registry (Layer 3), and wire-fraud-proof
earnest-money escrow with atomic closing settlement (Layer 4).

**Naming.** All protocol objects use plain, neutral, descriptive names:
`PropertyDossier`, `PropertyHealthReport`, `OpenMlsRegistry`,
`PropertyVault`. No object, field, profile string, or domain tag in this
specification is branded after any company or trademark. The protocol is
an open specification: any implementer may build a compatible client,
registry mirror, or verifier.

**Drop-in compatibility.** This protocol is specified as an open
Bitcoin-L1 backend. It is designed to serve as a drop-in backend for
home/life record wallets and for property/MLS-style listing, showing,
and closing systems — including Ductor-style systems — without
hard-branding after any corporate trademark and without requiring any
counterparty to adopt a particular vendor's software. Compatibility is
at the signed-artifact and anchor level: any system that can produce
and verify the canonical preimages in this document and read the 65-byte
Bitcoin L1 anchor in §2.4 can interoperate.

**Zero L1 consensus changes.** Everything in this specification runs
today with **zero Bitcoin or Mastercoin L1 consensus changes**. The
only on-chain footprint is an ordinary Mastercoin `AnyData`
transaction (`MSC_TYPE_ANYDATA = 200`) carrying a 65-byte `DCAN`
anchor body (§2.4). All other objects are off-chain signed artifacts
that any mirror can carry and any client can verify offline. The base
layer is specified in [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md); escrow
composition follows [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md);
the generic anchor format is specified in
[L1-ANCHOR-SPEC.md](L1-ANCHOR-SPEC.md).

**Grounding.** Where this specification names an existing type, that
type exists in the tree today, in
`rust/crates/mastercoin-escrow/src/property_mls.rs` unless otherwise
noted:

- Layer 1: `PropertyDossier`, `SignedDossierEvent`,
  `DossierEventKind`, `DossierRecordScope`, `DossierVerifierRole`;
  `PropertyVault`, `LegalHold`, `VaultStatus`
  (`record_contract.rs`).
- Layer 2: `PropertyHealthReport`, `compute_property_health_report`,
  `UnderwritingDisclosurePacket`, `DisclosedDossierEvent`,
  `DisasterRecoveryManifest`, `transfer_property_dossier`.
- Layer 3: `OpenMlsRegistry`, `SignedMlsListing`,
  `SignedMlsListingStatusUpdate`, `MlsListingStatus`,
  `SignedBrokerAgreement`, `SignedShowingPass`.
- Layer 4: `SignedMlsOffer`, `ContingencyKind`,
  `SignedContingencySignoff`, `MlsEscrowContract`,
  `MlsClosingEngine`, `MlsClosingPayouts`, `MlsClosingSettlement`.
- Merkle proofs: `ReceiptMerkleTree`, `leaf_hash_bytes`,
  `verify_inclusion_path` (`receipt_merkle.rs`), implementing
  RFC 9162 §2.1 ordered proofs.
- Anchors: `DuctorL1Anchor` (`mastercoin-wire`, `ductor_anchor.rs`).
- Trust: `WotGraph`, `IdentityCard`, `WotAttestation`, `TrustVerdict`
  (`wot.rs`).
- Privacy: `PrivateEscrowSession`, `PrivateCommerceEnvelope`,
  `private_receipt_commitment` (`privacy.rs`).
- Commercial composition: `CommercialProjectContract`,
  `WarrantyPassport`, `ScopedProofPacket` (`commercial_desk.rs`).

The reference implementation is `std`-only Rust with zero external
crates. Conforming implementations in other languages MUST produce
byte-identical canonical preimages (§1.3) and MUST enforce every
MUST-level failure mode in §§2–5.

**Culture constraint.** The Open MLS charges no platform cut, ever
(§5.4: `mls_platform_cut_atomic` is identically `0`). There is no
protocol fee, no listing fee, and no privileged operator. The only
compensation at closing is the explicitly agreed, hard-capped broker
and title/escrow amounts the parties themselves signed for.

---

## 1. Conventions and common machinery

### 1.1 Keys and signatures

All identities are secp256k1 compressed public keys (33 bytes). All
signatures are ECDSA in DER encoding over a 32-byte SHA-256 signing
digest, as provided by `mastercoin_tx::crypto` (`SecretKey`,
`verify_ecdsa_der`, `validate_compressed_pubkey`). A public key that
fails `validate_compressed_pubkey` MUST be rejected in every object.

### 1.2 Amounts

All amounts are unsigned integers in Omni atomic units. Every amount
in Layers 1–4 MUST satisfy `amount <= PROPERTY_MLS_MAX_OMNI_ATOMIC`,
where `PROPERTY_MLS_MAX_OMNI_ATOMIC = i64::MAX as u64` — the Omni
consensus signed 64-bit token ceiling. Closing arithmetic (§5.4) MUST
use checked `u128` intermediates and checked `u64` results; overflow
is a hard failure, never a wrap.

### 1.3 Canonical binary preimages

Every signing digest in this protocol is:

```
digest = SHA256( DOMAIN || canonical_fields )
```

where `DOMAIN` is a NUL-terminated, injective domain-separation tag
(§1.4) and `canonical_fields` encodes each field in declaration order
using exactly these rules (the `push_lp_*` / `push_opt_pubkey` helpers
in `property_mls.rs`):

| Field type | Encoding |
|---|---|
| `u8` / enum discriminant | 1 byte, the `#[repr(u8)]` value |
| `u16`, `u32`, `u64` | big-endian, fixed width |
| `[u8; 32]`, `[u8; 33]` | raw bytes, fixed width |
| `String` / byte string | `u32` big-endian length prefix, then raw UTF-8 bytes |
| `Option<[u8; 33]>` | `0x00` if `None`; `0x01 \|\| key` if `Some` |
| `Option<enum>` / `Option<signature>` | presence and value bound exactly as in the reference `signing_digest` for that type |
| signature fields | **excluded** from the object's own signing digest |

Because every variable-length field is length-prefixed and every
domain tag is distinct and NUL-terminated, the encoding is injective:
two different field tuples never produce the same preimage, and a
digest for one object type can never be replayed as another type.
Implementations MUST NOT substitute JSON, CBOR, or any other encoding
for signing digests; JSON forms, where they exist, are display and
transport only.

### 1.4 Domain separation tags (normative)

| Object | Domain tag |
|---|---|
| Dossier event (owner) | `Mastercoin/PropertyDossierEvent/v1\0` |
| Dossier event chain hash | `Mastercoin/PropertyDossierEventChain/v1\0` |
| Dossier verifier countersignature | `Mastercoin/PropertyDossierVerifierAttest/v1\0` |
| Underwriting packet | `Mastercoin/PropertyUnderwriting/v1\0` |
| Disaster recovery manifest | `Mastercoin/PropertyDisasterManifest/v1\0` |
| MLS listing | `Mastercoin/MlsListing/v1\0` |
| MLS listing status update | `Mastercoin/MlsListingStatus/v1\0` |
| Broker agreement | `Mastercoin/MlsBrokerAgreement/v1\0` |
| MLS offer | `Mastercoin/MlsOffer/v1\0` |
| Contingency signoff | `Mastercoin/MlsContingencySignoff/v1\0` |
| Showing pass | `Mastercoin/MlsShowingPass/v1\0` |
| Closing settlement digest | `Mastercoin/MlsClosingSettlement/v1\0` |
| MLS registry leaf | `Mastercoin/MlsRegistryLeaf/v1\0` |

The protocol version byte `PROPERTY_DOSSIER_VERSION = 1` is bound
into every signed structure in Layers 1–4. A verifier MUST reject any
object whose version byte is not `1`.

### 1.5 Bounded collections and clocks

| Bound | Value |
|---|---|
| `MAX_DOSSIER_EVENTS_PER_VAULT` | 2,048 events |
| `MAX_DOSSIER_DISCLOSED_EVENTS` | 64 events per disclosure packet |
| `MAX_MLS_LISTINGS` | 4,096 per registry |
| `MAX_MLS_OFFERS_PER_LISTING` | 64 |
| `MAX_MLS_CONTRACTS` | 2,048 per registry |
| `MAX_MLS_SHOWING_PASSES` | 256 per registry |
| `MAX_BROKER_FEE_BPS` | 500 bps (5.00%) per broker side |
| `MAX_TITLE_FEE_BPS` | 300 bps (3.00%) |
| `MAX_MLS_LISTING_TTL_SECS` | 365 days |
| `MAX_SHOWING_PASS_TTL_SECS` | 7 days |
| `MAX_UNDERWRITING_PACKET_TTL_SECS` | 30 days |
| `MAX_PROPERTY_MLS_CLOCK_SKEW_SECS` | 300 s forward skew |

Exceeding any bound is a hard rejection, not truncation. Signed
timestamps more than 300 seconds in the future relative to the
verifier's clock MUST be rejected.

### 1.6 Web of Trust

Trust decisions use `WotGraph` (`wot.rs`): signed `IdentityCard`s,
`WotAttestation`s, and `TrustVerdict` evaluation against locally
configured trusted seeds. The protocol never dictates a global trust
root: each verifier configures its own seeds. A key for which
`is_actor_revoked` returns true — a revocation attestation evaluated
by the local `WotGraph` — MUST be treated as untrusted everywhere in
this specification, regardless of any signature it has produced.

---

## 2. Layer 1 — Hard-Partitioned PropertyDossier

### 2.1 The vault: `PropertyVault`

Layer 1 is anchored to a `PropertyVault` (`record_contract.rs`): a
controller-governed vault identified by a `vault_id` string, with a
current controller key, optional co-owners (at most
`MAX_CO_OWNERS = 16`), recovery recipients (at most
`MAX_RECOVERY_RECIPIENTS = 16`), a `VaultStatus`, and a set of
`LegalHold`s (at most `MAX_LEGAL_HOLDS_PER_VAULT = 64`).

A `LegalHold` freezes the vault: while any hold is active,
`PropertyVault` rejects co-owner changes, `transfer_sale`, controller
recovery, disputed-claim clearing, cancellation, split, and merge with
`RecordContractError::LegalHoldActive`. The same fencing applies to
`RecordProject` operations in `record_contract.rs`. No Layer 1–4
operation in this specification may bypass an active legal hold.

### 2.2 The two partitions

A `PropertyDossier` is an append-only, hash-chained event log bound to
exactly one `PropertyVault`. Every event is a `SignedDossierEvent`
whose `DossierEventKind` **derives** its partition — the scope is a
function of the kind (`DossierEventKind::scope()`), never a free field,
so scope can never be spoofed by relabelling:

| Partition | Discriminants | Kinds |
|---|---|---|
| `PersonalRecord` (1) | 1–6 | `BirthRecord`, `MedicalSummary`, `EducationCredential`, `PersonalInsurancePolicy`, `FinancialAccountRef`, `EstateDirective` |
| `PropertyAsset` (2) | 101–109 | `DeedAndTitle`, `SurveyAndParcel`, `PermitAndInspection`, `RenovationAndUpgrade`, `ApplianceAndSystemInstall`, `MaintenanceEvent`, `HomeInsurancePolicy`, `InsuranceClaim`, `DisasterInventorySnapshot` |

The partition is a hard privacy firewall with three normative
consequences, each enforced again in Layer 2:

1. `PersonalRecord` events are **never** included in an underwriting
   disclosure packet (§3.3).
2. `PersonalRecord` events are **never** carried across a sale
   transfer (§3.5): a transfer preserves 100% of the
   signature-verifiable `PropertyAsset` history and strips 100% of the
   seller's personal records.
3. `PersonalRecord` events are **completely ignored** by health
   scoring (§3.2).

### 2.3 `SignedDossierEvent` and zero on-chain PII

A `SignedDossierEvent` carries: `version`, `event_id: [u8; 32]`,
`vault_id`, `network`, `seq: u64`, `prev_chain_hash: [u8; 32]`,
`kind`, `record_commitment: [u8; 32]`,
`encrypted_envelope_digest: [u8; 32]`,
`declared_replacement_value_atomic: u64`, `recorded_at_unix: u64`,
`owner_pubkey: [u8; 33]`, the owner signature, and an optional
third-party verifier triple (§2.5).

**Zero-PII rule.** An event contains no plaintext personal data at
all — on-chain or off-chain in the signed object. The underlying
record lives off-chain in an encrypted envelope (composition with
`PrivateCommerceEnvelope` in `privacy.rs` is the reference envelope
mechanism); the signed event binds only:

- `record_commitment` — a salted commitment to the off-chain record;
- `encrypted_envelope_digest` — the digest of the encrypted envelope.

Neither value reveals record contents. A conforming implementation
MUST NOT place names, addresses, document numbers, or any other PII in
any event field, and verifiers SHOULD reject string fields that fail
the reference clean-string validation (bounded length, no control
characters; `vault_id` at most 128 bytes).

**Chain.** Events are hash-chained: `seq` starts at 1 with
`prev_chain_hash = PROPERTY_DOSSIER_GENESIS_CHAIN_HASH = [0u8; 32]`,
and each event's chain hash is

```
event_chain_hash = SHA256( PROPERTY_DOSSIER_EVENT_CHAIN_DOMAIN
                           || <owner signing digest preimage fields>
                           || prev_chain_hash )
```

exactly as computed by `SignedDossierEvent::event_chain_hash`.
`PropertyDossier::append_event` MUST reject an event whose `seq` is
not the next sequence, whose `prev_chain_hash` does not equal the
current tip chain hash, whose `vault_id`/`network` do not match the
dossier, or whose signature does not verify. The dossier holds at most
2,048 events (§1.5).

### 2.4 The 65-byte DCAN anchor

Periodically, the dossier's event chain hashes are committed to
Bitcoin L1:

1. Build a `ReceiptMerkleTree` over the events' chain hashes
   (`PropertyDossier::build_merkle_tree`).
2. Form a `DuctorL1Anchor` with profile string
   `PROPERTY_DOSSIER_DCAN_PROFILE = "mastercoin-property-dossier/v1"`.
3. Publish the anchor as a Mastercoin `AnyData`
   (`MSC_TYPE_ANYDATA = 200`) payload.

The anchor body is exactly 65 bytes (`DUCTOR_ANCHOR_LEN`), riding in a
75-byte Class C `OP_RETURN`:

```
offset  len  field
0       4    magic "DCAN"
4       1    version = 1
5       8    epoch_seq (u64 BE, >= 1)
13      4    entry_count (u32 BE, 1..=50_000)
17      32   merkle_root (RFC 9162 §2.1 root)
49      16   profile_digest = SHA256(profile string)[0..16]
65           end
```

`DuctorL1Anchor::decode` strictly validates length, magic, version,
non-zero `epoch_seq`, `entry_count` in range, and a non-zero Merkle
root; any deviation MUST be rejected.
`decode_property_dossier_dcan_anchor` additionally binds the anchor
to the dossier profile and returns `(merkle_root, entry_count)`. The
anchor contains zero PII by construction: a root, a count, a sequence
number, and a profile digest only.

**Merkle proofs (RFC 9162 §2.1).** `ReceiptMerkleTree`
(`receipt_merkle.rs`) is an ordered, non-padded binary tree: the split
at each node is `k =` the largest power of two strictly less than the
leaf count; leaf and node hashes are domain-separated:

```
leaf_hash = SHA256( 0x00 || b"msc-chain-hash-v1\n" || chain_hash[32] )
node_hash = SHA256( 0x01 || left[32] || right[32] )
```

`verify_inclusion_path` recomputes the root from a leaf and its audit
path and MUST reject paths whose length does not match the exact
RFC 9162 depth for `(index, count)`. A single-leaf tree's root is its
leaf hash.

### 2.5 Third-party verifier countersignatures

An event MAY carry one verifier countersignature: `verifier_pubkey`,
`verifier_role: DossierVerifierRole`, and `verifier_signature`, where
the role is one of `CountyRecorder` (1), `LicensedInspector` (2),
`LicensedContractor` (3), `Insurer` (4), `HealthcareProvider` (5),
`Manufacturer` (6), or `Appraiser` (7). The countersignature is over a
distinct digest:

```
verifier digest = SHA256( PROPERTY_DOSSIER_VERIFIER_ATTEST_DOMAIN
                          || <event fields> || verifier_role )
```

as computed by `SignedDossierEvent::verifier_signing_digest`. The
three verifier fields are all-or-nothing: an event with only some of
them present MUST be rejected by `SignedDossierEvent::verify`. A
countersignature attests that the named role-holder examined the
underlying off-chain record; it does not disclose the record.

### 2.6 Layer 1 threat table

| Threat | Mitigation (normative) |
|---|---|
| PII leakage on-chain | Only commitments/digests in signed events; 65-byte anchor carries root+count+profile only (§§2.3–2.4) |
| Scope spoofing (personal record relabelled as property asset, or vice versa) | Scope is derived from `DossierEventKind`; no free scope field exists (§2.2) |
| History rewriting / event deletion | Append-only hash chain + Merkle root anchored on Bitcoin L1; deletion breaks the chain and the root (§§2.3–2.4) |
| Forged countersignature | Distinct verifier domain; all-or-nothing verifier triple; ECDSA verification in `verify` (§2.5) |
| Replay across vaults/networks | `vault_id`, `network`, `seq`, `prev_chain_hash` all bound in both digests (§§1.3, 2.3) |
| Legal-process bypass | Active `LegalHold` fences vault mutation, transfer, recovery, and settlement (§2.1) |
| Memory/DoS via unbounded logs | Hard caps: 2,048 events/vault, 64 holds/vault (§1.5) |
| Key compromise of owner | Vault controller recovery via pre-registered recovery recipients (`record_contract.rs`); compromised-key events remain attributable, never silently erasable |

### 2.7 Layer 1 failure modes

- **FM-1.1** Chain break (wrong `seq` or `prev_chain_hash`):
  `append_event` rejects; the dossier tip does not move.
- **FM-1.2** Bad owner or verifier signature: `verify` rejects the
  event; it MUST NOT be appended or disclosed.
- **FM-1.3** Malformed anchor (wrong length/magic/version, zero root,
  zero `epoch_seq`, out-of-range `entry_count`): `decode` rejects.
- **FM-1.4** Operation under an active legal hold: rejected with
  `LegalHoldActive`; state is unchanged.
- **FM-1.5** Duplicate `event_id` anywhere in dossier history:
  rejected by health-report computation and transfer (§§3.2, 3.5).

---

## 3. Layer 2 — Health Report, Selective Disclosure, Recovery, Handoff

### 3.1 Overview

Layer 2 derives shareable statements from a Layer 1 dossier without
ever widening access to the underlying records: a deterministic score
(§3.2), a selective-disclosure packet for insurers and lenders (§3.3),
a disaster-recovery manifest (§3.4), and a privacy-clean sale handoff
(§3.5).

### 3.2 `PropertyHealthReport` scoring

`compute_property_health_report(dossier, property_vault,
trusted_verifiers, wot)` is deterministic: the same dossier, vault,
verifier set, and WoT state always produce the same report. Rules:

1. Only `PropertyAsset` events countersigned by a verifier whose key
   is in the caller-supplied `trusted_verifiers` set **and** is not
   revoked in the local `WotGraph` count as verified. Self-attested
   events (no verifier) are counted separately in
   `self_attested_property_event_count` and **never** increase the
   score — self-attested spam cannot inflate a report.
2. `PersonalRecord` events are completely ignored.
3. If the vault status is not `VaultStatus::Active`, or any
   `LegalHold` is active, then `health_score_bps = 0` and
   `insurance_discount_tier_bps = 0`, unconditionally.
4. Otherwise the score starts at 5,000 bps and adjusts (all bps):
   verified deed +1,000; verified survey +750; verified inspection
   +1,000; verified maintenance +750 each, at most 2 counted;
   verified renovation +500; disaster inventory present +750;
   each verified insurance claim −1,250. The result is clamped to
   `0..=10_000`.
5. The insurance discount tier is a pure function of the clamped
   score: ≥9,000 → 1,500 bps; ≥7,500 → 1,000 bps; ≥6,000 → 500 bps;
   otherwise 0.

The report exposes counts and booleans only (`has_verified_deed`,
`has_verified_survey`, `has_verified_inspection`,
`has_disaster_inventory`, `verified_claims_count`, …) — never record
contents, commitments' preimages, or personal data. A mismatch between
dossier and vault (`property_vault_id`, controller vs. dossier owner),
an event owned by a key that is neither the current nor a prior vault
controller, a duplicate `event_id`, or an unverifiable event MUST
abort report computation with an error.

### 3.3 Selective disclosure: `UnderwritingDisclosurePacket`

An owner discloses selected property history to an insurer or lender
by exporting an `UnderwritingDisclosurePacket` via
`export_underwriting_packet`. The packet contains at most
`MAX_DOSSIER_DISCLOSED_EVENTS = 64` `DisclosedDossierEvent`s — each a
`PropertyAsset` event plus its RFC 9162 inclusion path against the
dossier Merkle root — bound by an owner signature over
`PROPERTY_UNDERWRITING_DOMAIN`, and time-boxed to at most
`MAX_UNDERWRITING_PACKET_TTL_SECS = 30` days.

Normative properties:

- **Firewall.** The exporter MUST refuse to include any
  `PersonalRecord` event. There is no override flag.
- **Offline verification.** `verify_underwriting_packet` re-verifies
  every event signature and countersignature, recomputes every
  inclusion path to the packet's Merkle root, checks the root against
  the dossier's L1 DCAN anchor (§2.4), checks packet expiry, and
  checks that disclosed indices are within the anchored
  `entry_count`. Verification requires no network access and no
  cooperation from the owner.
- **Minimality.** A verifier learns exactly the disclosed events and
  the fact that the remaining leaves exist (their count follows from
  `entry_count`); sibling hashes in inclusion paths reveal nothing
  about sibling record contents, which are themselves only commitments
  (§2.3).

The same selective-proof pattern exists for record-contract projects
(`RecordSelectiveProof`, `record_contract.rs`) and settlement receipts
(`SelectiveReceiptProof`, `receipt_merkle.rs`); the underwriting
packet is the property-specific profile of that pattern, and
`commercial_desk.rs`'s `ScopedProofPacket` is its commercial-desk
analogue.

### 3.4 Disaster recovery

A `DisasterRecoveryManifest` is an owner-signed inventory (domain
`PROPERTY_DISASTER_MANIFEST_DOMAIN`, via
`DisasterRecoveryManifest::create_signed`) enumerating the dossier's
`DisasterInventorySnapshot` events and their declared replacement
values, for catastrophic-loss contents claims. Because every inventory
item is a pre-loss, hash-chained, optionally verifier-countersigned
dossier event anchored on Bitcoin L1, a manifest presented after a
loss proves the inventory existed before the loss: backdating would
require rewriting the anchored chain. `DisasterRecoveryManifest::verify`
re-checks the manifest signature, every referenced event, and the
anchor binding. Declared values are bounded by
`PROPERTY_MLS_MAX_OMNI_ATOMIC` per event (§1.2). A manifest over a
vault with an active legal hold or a disputed/non-active status MUST
be flagged as such by verifiers; the reference `verify` surfaces the
vault state it was checked against rather than silently passing.

Recovery of control (lost key) is a vault operation, not a manifest
operation: `PropertyVault::recover_controller` rotates control to a
pre-registered recovery recipient and is fenced by legal holds
(§2.1). The dossier history is not rewritten by recovery; events
signed by prior controllers remain valid history (and §3.2 explicitly
accepts prior controllers as event owners).

### 3.5 Privacy-clean sale handoff

`transfer_property_dossier` produces the buyer's dossier at sale:

- **Preserved 100%:** every `PropertyAsset` event, in order, with
  signatures and countersignatures intact, re-verifiable against the
  same chain and anchors; these become the transferred dossier's
  prior-property history.
- **Stripped 100%:** every `PersonalRecord` event of the seller. No
  personal event, commitment, or envelope digest of the seller crosses
  the transfer.
- The vault itself changes controller via
  `PropertyVault::transfer_sale`, which is fenced by legal holds and
  dispute state (§2.1).

A recipient MUST be able to verify the transferred `PropertyAsset`
history end-to-end (signatures, chain linkage within the preserved
history, Merkle roots) without receiving any seller personal data.

### 3.6 Layer 2 threat table

| Threat | Mitigation (normative) |
|---|---|
| Score inflation by self-attested spam | Self-attested events never score; only trusted, non-revoked countersignatures count (§3.2) |
| Score laundering through a held/disputed vault | Non-`Active` status or any active hold forces score and discount to 0 (§3.2) |
| Insurer/lender over-collection | Packet discloses at most 64 chosen `PropertyAsset` events with inclusion proofs; `PersonalRecord` inclusion is refused (§3.3) |
| Post-loss fabricated inventory | Inventory must pre-exist as anchored, hash-chained events; backdating breaks the anchor (§3.4) |
| Seller privacy leakage at sale | Transfer strips 100% of `PersonalRecord` events (§3.5) |
| Buyer receiving forged history | Transferred history is signature- and chain-verifiable in full (§3.5) |
| Stale disclosure reused indefinitely | Packets expire after at most 30 days (§3.3) |
| Revoked verifier propping up a score | Revoked keys (`is_actor_revoked`) never count as trusted (§§1.6, 3.2) |

### 3.7 Layer 2 failure modes

- **FM-2.1** Dossier/vault identity mismatch (vault id, controller):
  report, packet export, and transfer abort with an error.
- **FM-2.2** Packet containing (or requesting) a `PersonalRecord`
  event: export refuses; a hand-built packet containing one fails
  `verify_underwriting_packet`.
- **FM-2.3** Inclusion path that does not recompute to the anchored
  root, or a root that does not match the DCAN anchor: verification
  fails.
- **FM-2.4** Expired packet: verification fails.
- **FM-2.5** Duplicate `event_id` in history: computation aborts
  (FM-1.5).

---

## 4. Layer 3 — Decentralized Open MLS (`OpenMlsRegistry`)

### 4.1 Registry model

`OpenMlsRegistry` is a deterministic state machine over signed
artifacts. Anyone may run a registry mirror: mirrors ingest signed
listings, status updates, broker agreements, showing passes, offers,
and contracts, apply the transition rules of this section, and arrive
at identical state, because every transition is gated on signature
verification and monotonic counters. A mirror's registry state can be
committed to Bitcoin L1 with the same 65-byte DCAN format (§2.4)
under profile `MLS_DCAN_PROFILE = "mastercoin-open-mls/v1"`:
`OpenMlsRegistry::seal_mls_l1_dcan_anchor` seals per-listing state
commitments (`MlsListingRecord::state_commitment`, leaf domain
`MLS_REGISTRY_LEAF_DOMAIN`) into an RFC 9162 tree and anchor, and
`decode_mls_dcan_anchor` decodes such anchors. There is no central
operator whose copy is authoritative; the signatures and the anchor
are.

### 4.2 `SignedMlsListing`

A listing is seller-signed over `MLS_LISTING_DOMAIN` and binds:
`listing_id: [u8; 32]`, `property_vault_id`, `network`,
`seller_pubkey`, `dossier_dcan_root: [u8; 32]` (the Layer 1 dossier
Merkle root the listing's claims rest on), `property_health_score_bps`
(§3.2, at most 10,000), `parcel_id`, `geohash` (4–12 characters —
coarse location only, never a street address), `living_area_sqft`,
`bedrooms`, `bathrooms_tenths`, `asking_price_atomic`,
`offered_buyer_broker_bps`, optional `listing_broker_pubkey` with
`listing_broker_bps`, `seller_disclosures_digest: [u8; 32]`,
`status`, `revision`, `issued_at_unix`, and `expires_at_unix`.

Validation (in `SignedMlsListing::verify` and registry ingestion)
MUST enforce: version = 1; non-zero `listing_id` and
`dossier_dcan_root`; clean bounded strings; valid compressed seller
key; `asking_price_atomic` in `1..=PROPERTY_MLS_MAX_OMNI_ATOMIC`;
both broker rates at most `MAX_BROKER_FEE_BPS` (500 bps); a non-zero
broker rate requires the corresponding broker key; listing TTL
(`expires_at − issued_at`) at most 365 days. Initial `status` is
`ComingSoon` (1) or `Active` (2); `revision` starts at the value the
seller signed and only moves under §4.3.

`OpenMlsRegistry::register_listing` additionally requires that the
seller key matches the referenced vault's controller and that the
listing is not expired at ingestion.

### 4.3 Monotonic status updates

Listing status is `MlsListingStatus`: `ComingSoon` (1), `Active` (2),
`PendingUnderContract` (3), `Closed` (4), `Withdrawn` (5),
`Expired` (6); `Closed`, `Withdrawn`, and `Expired` are terminal.

A `SignedMlsListingStatusUpdate` (domain `MLS_LISTING_STATUS_DOMAIN`)
carries the `listing_id`, the new status, a strictly increasing
`revision`, and a timestamp, signed by the seller.
`OpenMlsRegistry::apply_status_update` MUST reject an update whose
signature fails, whose revision is not exactly greater than the
current revision, that moves a terminal listing anywhere, or that
attempts a transition the reference state machine does not permit.
Because revisions are monotonic and seller-signed, two mirrors can
never be split by replaying an older update: the older revision loses
everywhere.

### 4.4 Post-NAR dual-signed broker agreements

Following the post-NAR settlement environment — in which a buyer's
broker compensation must rest on a written agreement signed by the
buyer before touring/offering — a `SignedBrokerAgreement` (domain
`MLS_BROKER_AGREEMENT_DOMAIN`) is **dual-signed**: created by
`SignedBrokerAgreement::create_dual_signed`, it carries both the
broker's and the client's signatures over the same canonical
preimage, binding the parties, the broker rate (at most
`MAX_BROKER_FEE_BPS`), and the agreement's validity window.
`SignedBrokerAgreement::verify` MUST require both signatures to
verify over the identical digest; a single-signed or
signature-mismatched agreement is invalid.
`OpenMlsRegistry::register_broker_agreement` ingests only verified
agreements. Layer 4 binds an offer to the buyer's agreement by
`buyer_broker_agreement_id` (§5.2), so the rate actually paid at
closing can never exceed the rate the buyer pre-agreed in writing.

### 4.5 WoT-gated showing passes

A `SignedShowingPass` (domain `MLS_SHOWING_PASS_DOMAIN`) is a
time-boxed, single-listing access credential: `pass_id`, `listing_id`,
the showing agent's/visitor's key, the window
(`starts_at_unix`/`ends_at_unix`, spanning at most
`MAX_SHOWING_PASS_TTL_SECS = 7` days), signed by the seller or the
listing broker via `SignedShowingPass::create_signed`.
`OpenMlsRegistry::issue_showing_pass` MUST, before issuing:

1. verify the pass signature and window;
2. require the listing to exist and be in a showable (non-terminal)
   status;
3. evaluate the visitor key in the local `WotGraph` and refuse
   issuance when the key is revoked (`is_actor_revoked`) or fails the
   registry's configured `TrustVerdict` threshold.

A pass is a bearer-verifiable signed artifact: the property-side
client verifies the signature, listing binding, and window offline —
no phone-home to any central service. Expired passes MUST be rejected
by verifiers. The registry holds at most 256 passes (§1.5).

### 4.6 Layer 3 threat table

| Threat | Mitigation (normative) |
|---|---|
| Listing spoofing (listing someone else's property) | Seller key must be the vault controller; listing binds the dossier DCAN root (§4.2) |
| Stale-status replay / mirror split | Strictly monotonic seller-signed revisions; terminal states are final (§4.3) |
| Broker fee surprise / post-hoc rate change | Hard 500 bps caps; buyer rate locked by a dual-signed pre-agreement (§§4.2, 4.4) |
| Unvetted strangers obtaining showing access | WoT gate + revocation check before pass issuance; 7-day maximum window (§4.5) |
| Precise-location doxxing | Listings carry a bounded-length geohash and parcel id, never a street address (§4.2) |
| Registry operator censorship/forgery | State is a pure function of signed artifacts; anchors let any mirror prove its state (§4.1) |
| Expired listing trading | TTL at most 365 days; expiry is a terminal status (§§4.2–4.3) |

### 4.7 Layer 3 failure modes

- **FM-3.1** Bad seller signature, non-controller seller, or expired
  listing at ingestion: `register_listing` rejects.
- **FM-3.2** Non-monotonic revision or transition out of a terminal
  status: `apply_status_update` rejects; current state is retained.
- **FM-3.3** Broker agreement with only one valid signature, or a rate
  above 500 bps: verification/ingestion rejects.
- **FM-3.4** Showing pass for a revoked or below-threshold key, a
  terminal listing, or a window over 7 days: issuance refuses.
- **FM-3.5** Registry bound exceeded (listings, passes, agreements):
  ingestion rejects; existing state is unchanged.

---

## 5. Layer 4 — Earnest Money Escrow & Atomic Closing

### 5.1 Wire-fraud model

The dominant real-world closing fraud is instruction fraud: a buyer
is emailed "updated" wiring instructions and sends earnest money or
closing funds to an attacker's account. Layer 4 removes the channel
entirely: **there are no out-of-band payment instructions.** Every
payout key is inside a signed object, locked at the moment of
acceptance (§5.3), and settlement pays exactly those keys (§5.4). An
email, phone call, or message purporting to change a payout key is,
by protocol definition, fraud — no signed amendment path exists.

### 5.2 `SignedMlsOffer`

A `SignedMlsOffer` (domain `MLS_OFFER_DOMAIN`) is buyer-signed and
binds: `offer_id`, `listing_id`, `property_vault_id`, `network`,
`buyer_pubkey`, `escrow_arbiter_pubkey`, `offer_price_atomic`,
`earnest_money_atomic`, optional `buyer_broker_agreement_id` and
`buyer_broker_pubkey`, `requested_buyer_broker_bps`, `title_fee_bps`,
four deadlines (`inspection_deadline_unix`, `appraisal_deadline_unix`,
`financing_deadline_unix`, `closing_deadline_unix`), and
`offer_expires_unix`. Verification MUST enforce: version = 1; valid
compressed keys; price in `1..=PROPERTY_MLS_MAX_OMNI_ATOMIC`;
earnest money not exceeding the price; buyer-broker rate at most
500 bps and — when a broker agreement is referenced — not exceeding
that agreement's dual-signed rate; title fee at most
`MAX_TITLE_FEE_BPS` (300 bps); deadlines in order and the offer
unexpired. `OpenMlsRegistry::submit_offer` ingests at most 64 offers
per listing.

### 5.3 Acceptance locks the escrow

`OpenMlsRegistry::accept_offer_into_escrow` creates the
`MlsEscrowContract` from the accepted offer and the listing. At
acceptance, the contract **immutably locks**: the escrow arbiter key,
the seller/buyer/broker payout keys, all fee rates, the earnest
amount, and all four contingency deadlines. No later message — signed
or otherwise — can mutate a locked payout key or rate; the contract
type exposes no such transition. This immutability, not vigilance by
the buyer, is the wire-fraud defence.

### 5.4 The 4-contingency signoff gate and atomic settlement

Closing is gated on exactly four contingencies, `ContingencyKind`:

| # | Kind | Discriminant | Authorized signer (role-enforced) |
|---|---|---|---|
| 1 | `InspectionCleared` | 1 | licensed inspector |
| 2 | `AppraisalCleared` | 2 | appraiser |
| 3 | `FinancingCleared` | 3 | lender/financing signer |
| 4 | `TitleAndLienCleared` | 4 | title/escrow signer |

Each clearance is a `SignedContingencySignoff` (domain
`MLS_CONTINGENCY_SIGNOFF_DOMAIN`) recorded via
`OpenMlsRegistry::record_contingency_signoff`, which MUST enforce:
the signer key is the authorized key for that contingency kind on
this contract; the signoff is before that contingency's deadline;
and the signoff is **single-use** — a second signoff for the same
kind on the same contract is rejected.
`MlsClosingEngine::verify_all_contingencies` requires all four kinds
present; there is no partial-closing path and no waiver flag.

`OpenMlsRegistry::finalize_mls_closing` then settles atomically:

1. `MlsClosingEngine::compute_payouts` computes, with checked `u128`
   multiplication and checked `u64` results:
   `listing_broker = price × listing_broker_bps / 10_000`,
   `buyer_broker = price × buyer_broker_bps / 10_000`,
   `title_fee = price × title_fee_bps / 10_000`, and
   `seller_net = price − (listing_broker + buyer_broker + title_fee)`.
   Strict conservation MUST hold:
   `seller_net + listing_broker + buyer_broker + title_fee == offer_price`,
   accounting for the earnest money already held in escrow
   (the buyer's remaining balance due is `seller_net − earnest_money`
   plus fee shares exactly as the reference engine computes them;
   any underflow aborts closing).
   **`mls_platform_cut_atomic` is identically `0`** — the protocol
   takes no cut of the closing (the "0% MLS cartel cut": no central
   listing cartel is paid for the transaction to occur).
2. The closing digest (domain `MLS_CLOSING_DIGEST_DOMAIN`,
   `MlsClosingEngine::compute_closing_digest`) binds the contract,
   the four signoffs, and the payout tuple into the
   `MlsClosingSettlement`.
3. Settlement is **two-phase and atomic**: the `PropertyVault`
   transfers to the buyer and the `PropertyDossier` handoff of §3.5
   (100% `PropertyAsset` preserved, 100% `PersonalRecord` stripped)
   complete together with the payout split, or none of them do. A
   failure at any step — an unverifiable signoff, a missed deadline,
   an arithmetic overflow, an active legal hold on the vault — aborts
   the entire closing with state unchanged.
4. The listing transitions to terminal `Closed` (§4.3).

Cancellation before closing is
`OpenMlsRegistry::cancel_contract`, which follows the contract's
signed cancellation terms; earnest-money disposition on cancellation
is exactly what the accepted offer/contract signed for, paid to the
locked keys — again, never to instructions received out-of-band.

Composition: the escrow holding itself is ordinary Mastercoin escrow
(see [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md)), optionally
session-blinded with `PrivateEscrowSession` (`privacy.rs`), whose
ephemeral per-trade keys and blinded receipt commitments
(`private_receipt_commitment`) keep escrow counterparties' long-term
keys unlinked across trades. Milestone-style staged release, where a
deal needs it, composes with `commercial_desk.rs` contracts; it does
not alter the closing gate above.

### 5.5 Layer 4 threat table

| Threat | Mitigation (normative) |
|---|---|
| Wire/instruction fraud (fake "updated" payout details) | No out-of-band instructions exist; payout keys are locked in the signed contract at acceptance (§§5.1, 5.3) |
| Payout-key substitution after acceptance | Contract exposes no mutation transition for locked keys/rates (§5.3) |
| Closing without genuine clearances | All 4 role-enforced, deadline-bound, single-use signoffs required; no waiver path (§5.4) |
| Signoff replay (one clearance reused for two closings) | Single-use per (contract, kind); signoff digest binds the contract (§5.4) |
| Wrong-role signoff (seller "clearing" inspection) | Signer key must be the contract's authorized key for that kind (§5.4) |
| Arithmetic theft (rounding/overflow skimming) | Checked `u128`/`u64` math; strict conservation equality or abort (§5.4) |
| Platform rent extraction | `mls_platform_cut_atomic = 0` identically (§5.4) |
| Partial settlement (money moves, title doesn't) | Two-phase atomic closing: payouts, vault transfer, and dossier handoff succeed or fail together (§5.4) |
| Deadline pressure / expired contingency | Per-kind deadlines from the signed offer; late signoffs are rejected (§§5.2, 5.4) |
| Escrow arbiter collusion | Arbiter key is buyer-chosen in the signed offer and locked at acceptance; settlement math is deterministic and publicly re-verifiable (§§5.2–5.4) |

### 5.6 Layer 4 failure modes

- **FM-4.1** Offer with earnest money above price, a fee above its
  cap, out-of-order deadlines, or an expired offer: `submit_offer` /
  verification rejects.
- **FM-4.2** Missing, late, wrong-role, or duplicate contingency
  signoff: closing refuses; the contract remains open until its
  deadlines, then follows the signed cancellation path.
- **FM-4.3** Payout computation overflow or conservation mismatch:
  `compute_payouts` errors; no settlement is produced.
- **FM-4.4** Active legal hold on the vault at closing: closing
  aborts atomically (FM-1.4); no funds or title move.
- **FM-4.5** Attempted payout-key change after acceptance: no such
  transition exists; the attempt is a no-op against the registry and
  MUST be treated by clients as attempted fraud (§5.1).

---

## 6. End-to-end invariants

A conforming implementation MUST preserve, across all four layers:

1. **Zero L1 consensus changes; zero on-chain PII.** The only chain
   footprint is the 65-byte DCAN anchor (§2.4).
2. **Partition integrity.** `PersonalRecord` data is never disclosed,
   scored, or transferred (§§2.2, 3.2, 3.3, 3.5).
3. **Determinism.** Health reports, registry transitions, and closing
   payouts are pure functions of the signed artifacts and the
   verifier's configured trust set.
4. **Offline verifiability.** Every claim in Layers 2–4 can be
   verified offline against signatures, RFC 9162 inclusion paths, and
   the L1 anchor.
5. **No platform rent.** No layer charges a protocol cut; closing
   pays `mls_platform_cut_atomic = 0` (§5.4).
6. **Legal holds fence everything.** No layer's operation proceeds
   against a vault under an active `LegalHold` (§2.1).

## 7. References

- RFC 9162 — Certificate Transparency Version 2.0, §2.1 (Merkle tree
  inclusion proofs).
- [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) — base Mastercoin layer.
- [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) — escrow and
  commerce primitives this protocol composes with.
- [L1-ANCHOR-SPEC.md](L1-ANCHOR-SPEC.md) — generic L1 anchor format.
- Reference implementation:
  `rust/crates/mastercoin-escrow/src/property_mls.rs`,
  `record_contract.rs`, `receipt_merkle.rs`, `privacy.rs`,
  `commercial_desk.rs`, `wot.rs`; anchor codec in
  `rust/crates/mastercoin-wire/src/ductor_anchor.rs`.
