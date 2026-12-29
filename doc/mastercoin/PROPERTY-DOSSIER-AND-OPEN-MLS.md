# Property Dossier & Open MLS — Open Protocol Specification

**Status:** Normative specification. Refs #70, #806.
**Scope:** This document specifies the Property Dossier and Open MLS
protocol: a hard-partitioned personal/property record vault (Layer 1),
property health scoring and selective disclosure (Layer 2), a
decentralized open listing registry (Layer 3), and wire-fraud-proof
earnest-money escrow with atomic closing settlement (Layer 4).

**Naming.** All new Layer 1–4 protocol objects, fields, profile strings,
and domain tags use plain, neutral, descriptive names:
`PropertyDossier`, `PropertyHealthReport`, `OpenMlsRegistry`,
`PropertyVault`, `"mastercoin-property-dossier/v1"`,
`"mastercoin-open-mls/v1"`. No new Layer 1–4 object, field, profile
string, or domain tag in this specification is branded after any company
or trademark; the L1 anchor layer reuses the existing `mastercoin-wire`
`DuctorL1Anchor` / `DUCTOR_ANCHOR_LEN` codec (`ductor_anchor.rs`) and
`DCAN` wire magic (§2.4). The protocol is an open specification: any
implementer may build a compatible client, registry mirror, or verifier.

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
using exactly these rules (the `push_lp_bytes` / `push_lp_str` /
`push_opt_pubkey` / `push_opt_hash32` / `push_opt_u8` helpers in
`property_mls.rs`):

| Field type | Encoding |
|---|---|
| `u8` / enum discriminant | 1 byte, the `#[repr(u8)]` value |
| `u16`, `u32`, `u64` | big-endian, fixed width |
| `[u8; 32]`, `[u8; 33]` | raw bytes, fixed width |
| `String` / byte string | `u32` big-endian length prefix, then raw UTF-8 / raw bytes |
| `Option<[u8; 33]>` | `0x00` if `None`; `0x01 \|\| key[33]` if `Some` |
| `Option<[u8; 32]>` | `0x00` if `None`; `0x01 \|\| hash[32]` if `Some` |
| `Option<u8>` / `Option<enum>` | `0x00` if `None`; `0x01 \|\| disc_u8` if `Some` (`push_opt_u8`) |
| `Vec<T>` | `u32` big-endian element count, then each element's canonical encoding |
| signature fields | **excluded** from the object's own signing digest |

Note on derived fields: `SignedDossierEvent::owner_signing_digest`
explicitly emits the derived `self.kind.scope() as u8` byte immediately
after `self.kind as u8` (§2.3), even though `scope` is derived from
`kind` rather than stored as a separate struct field.

Because every variable-length field is length-prefixed and every
domain tag is distinct and NUL-terminated, the encoding is injective:
two different field tuples never produce the same preimage, and a
digest for one object type can never be replayed as another type.
Implementations MUST NOT substitute JSON, CBOR, or any other encoding
for signing digests; JSON forms, where they exist, are display and
transport only.

**String and network validation.** Every string identifier (`vault_id`,
`property_vault_id`, `parcel_id`) MUST be non-empty after whitespace
trimming, within its byte cap (§1.5), and contain zero ASCII or Unicode
control characters. Every `network` field across Layers 1–4 MUST be one
of `"mainnet"`, `"signet"`, or `"regtest"`; any other value MUST be
rejected.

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
| `MAX_MLS_BROKER_AGREEMENTS` | 4,096 per registry |
| `MAX_MLS_OFFERS_PER_LISTING` | 64 |
| `MAX_MLS_CONTRACTS` | 2,048 per registry |
| `MAX_MLS_SHOWING_PASSES` | 256 per registry |
| `MAX_VAULT_ID_BYTES` | 128 UTF-8 bytes |
| `MAX_PARCEL_ID_BYTES` | 128 UTF-8 bytes |
| `MIN_GEOHASH_LEN..=MAX_GEOHASH_LEN` | 4..=12 lowercase base32 chars |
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
root: each verifier configures its own seeds. `is_actor_revoked`
evaluates the target compressed pubkey across **all four** `WotRole`
variants (`Seller`, `Arbiter`, `PoolOperator`, `SponsorRelay`) and
returns `true` if any role evaluates to `TrustVerdict::Revoked`. A
revoked key MUST be treated as untrusted everywhere in this
specification, regardless of any signature it has produced.

---

## 2. Layer 1 — Hard-Partitioned PropertyDossier

### 2.1 The vault: `PropertyVault`

Layer 1 is anchored to a `PropertyVault` (`record_contract.rs`): a
controller-governed vault identified by a `vault_id` string, with a
current controller key, optional co-owners (at most
`MAX_CO_OWNERS = 16`), recovery recipients (at most
`MAX_RECOVERY_RECIPIENTS = 16`), a `VaultStatus`, and a set of
`LegalHold`s (at most `MAX_LEGAL_HOLDS_PER_VAULT = 64`).

A `LegalHold` freezes vault mutations and MLS sale transitions:

- **Fenced (rejected while any hold is active):** `PropertyVault`
  mutations (co-owner changes, `transfer_sale`, controller recovery,
  disputed-claim clearing, cancellation, split, and merge — returning
  `RecordContractError::LegalHoldActive`; the same fencing applies to
  `RecordProject` operations in `record_contract.rs`),
  `transfer_property_dossier` (§3.5),
  `OpenMlsRegistry::register_listing` (§4.2),
  `OpenMlsRegistry::submit_offer` (§5.2),
  `OpenMlsRegistry::accept_offer_into_escrow` (§5.3), and
  `OpenMlsRegistry::finalize_mls_closing` (§5.4).
- **Intentionally not fenced (allowed to proceed):**
  `PropertyDossier::append_event` (§2.3, so audit and evidence records
  can still be appended during a hold),
  `DisasterRecoveryManifest::create_signed` / `verify` (§3.4), and
  `compute_property_health_report` (§3.2, which intentionally proceeds
  and surfaces `active_legal_holds` while unconditionally zeroing
  `health_score_bps = 0` and `insurance_discount_tier_bps = 0`).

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
2. `PersonalRecord` events — as well as self-attested
   (`verifier_pubkey.is_none()`) `PropertyAsset` events — are **never**
   carried across a sale transfer (§3.5): a transfer preserves 100% of
   **verifier-countersigned** `PropertyAsset` events verbatim in
   `prior_property_events` (with intact individual signatures and
   `lineage_parent_root` anchoring the seller's pre-transfer root) and
   strips 100% of both `PersonalRecord` and self-attested
   `PropertyAsset` events.
3. `PersonalRecord` events are **completely ignored** by health
   scoring (§3.2).

### 2.3 `SignedDossierEvent` and zero on-chain PII

A `SignedDossierEvent` carries: `version`, `event_id: [u8; 32]`,
`vault_id`, `network` (`"mainnet" | "signet" | "regtest"`), `seq: u64`,
`prev_chain_hash: [u8; 32]`, `kind`, `record_commitment: [u8; 32]`,
`encrypted_envelope_digest: [u8; 32]`,
`declared_replacement_value_atomic: u64`, `recorded_at_unix: u64`,
`owner_pubkey: [u8; 33]`, the owner signature, and an optional
third-party verifier triple (`verifier_pubkey`, `verifier_role`,
`verifier_signature`, §2.5).

`SignedDossierEvent::owner_signing_digest` hashes the domain tag
`PROPERTY_DOSSIER_EVENT_DOMAIN` followed by every non-signature field in
declaration order, **explicitly encoding the derived
`self.kind.scope() as u8` byte immediately after `self.kind as u8`**:

```
owner_signing_digest = SHA256(
    PROPERTY_DOSSIER_EVENT_DOMAIN
    || version (u8)
    || event_id[32]
    || lp_str(vault_id)
    || lp_str(network)
    || seq (u64 BE)
    || prev_chain_hash[32]
    || kind (u8)
    || kind.scope() (u8)
    || record_commitment[32]
    || encrypted_envelope_digest[32]
    || declared_replacement_value_atomic (u64 BE)
    || recorded_at_unix (u64 BE)
    || owner_pubkey[33]
    || opt_pubkey(verifier_pubkey)
    || opt_u8(verifier_role)
)
```

**Zero-PII rule.** An event contains no plaintext personal data at
all — on-chain or off-chain in the signed object. The underlying
record lives off-chain in an encrypted envelope (composition with
`PrivateCommerceEnvelope` in `privacy.rs` is the reference envelope
mechanism); the signed event binds only:

- `record_commitment` — a salted commitment to the off-chain record;
- `encrypted_envelope_digest` — the digest of the encrypted envelope.

Neither value reveals record contents. A conforming implementation
MUST NOT place names, addresses, document numbers, or any other PII in
any event field, and verifiers MUST reject string fields that fail
the reference clean-string validation (non-empty after trim, zero
control characters, `vault_id` at most `MAX_VAULT_ID_BYTES = 128`
bytes, `network` in `{"mainnet", "signet", "regtest"}`).

**Chain.** Events are hash-chained: `seq` starts at 1 with
`prev_chain_hash = PROPERTY_DOSSIER_GENESIS_CHAIN_HASH = [0u8; 32]`
(`prev_chain_hash == [0u8; 32]` if and only if `seq == 1`), and each
event's chain hash is

```
event_chain_hash = SHA256( PROPERTY_DOSSIER_EVENT_CHAIN_DOMAIN
                           || owner_signing_digest[32] )
```

exactly as computed by `SignedDossierEvent::event_chain_hash` (note that
`prev_chain_hash` is already committed inside `owner_signing_digest`,
not appended separately). `PropertyDossier::append_event` MUST reject an
event whose `seq` is not the next sequence, whose `prev_chain_hash` does
not equal the current tip chain hash, whose `event_id` duplicates any
existing event in `events` or `prior_property_events`, whose
`vault_id`/`network`/`owner_pubkey` do not match the dossier or vault,
whose `recorded_at_unix` fails clock-skew validation, whose owner or
optional verifier key is revoked in `wot`, or whose signature does not
verify. `append_event` is not fenced by `LegalHold` (§2.1). The dossier
holds at most `MAX_DOSSIER_EVENTS_PER_VAULT = 2,048` events (§1.5).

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
non-zero `epoch_seq`, `entry_count` in `1..=50_000`, and a non-zero
Merkle root; any deviation MUST be rejected.
`decode_property_dossier_dcan_anchor` additionally binds the anchor to
`PROPERTY_DOSSIER_DCAN_PROFILE`, enforces
`entry_count <= MAX_DOSSIER_EVENTS_PER_VAULT` (`2,048`), and returns
`(merkle_root, entry_count)`. The anchor contains zero PII by
construction: a root, a count, a sequence number, and a profile digest
only.

**Merkle proofs (RFC 9162 §2.1).** `ReceiptMerkleTree`
(`receipt_merkle.rs`) is an ordered, non-padded binary tree: the split
at each node is `k =` the largest power of two strictly less than the
leaf count; leaf and node hashes are domain-separated:

```
leaf_hash = SHA256( 0x00 || b"msc-chain-hash-v1\n" || hex::encode(chain_hash) )
node_hash = SHA256( 0x01 || left[32] || right[32] )
```

where `hex::encode(chain_hash)` is the **64-byte lowercase ASCII hex**
encoding of the 32-byte `chain_hash` (not 32 raw bytes), matching
`leaf_hash_bytes` in `receipt_merkle.rs`. `verify_inclusion_path`
recomputes the root from a leaf and its audit path and MUST reject paths
whose length does not match the exact RFC 9162 depth for
`(index, count)`. A single-leaf tree's root is its leaf hash.

### 2.5 Third-party verifier countersignatures

An event MAY carry one verifier countersignature: `verifier_pubkey`,
`verifier_role: DossierVerifierRole`, and `verifier_signature`, where
the role is one of `CountyRecorder` (1), `LicensedInspector` (2),
`LicensedContractor` (3), `Insurer` (4), `HealthcareProvider` (5),
`Manufacturer` (6), or `Appraiser` (7). The countersignature is over a
distinct digest:

```
verifier_signing_digest = SHA256( PROPERTY_DOSSIER_VERIFIER_ATTEST_DOMAIN
                                  || event_chain_hash[32]
                                  || verifier_pubkey[33]
                                  || verifier_role_u8 )
```

as computed by `SignedDossierEvent::verifier_signing_digest`. The
three verifier fields are all-or-nothing: an event with only some of
them present, or with `verifier_pubkey == owner_pubkey`, MUST be
rejected by `SignedDossierEvent::verify`. A countersignature attests
that the named role-holder examined the underlying off-chain record; it
does not disclose the record.

### 2.6 Layer 1 threat table

| Threat | Mitigation (normative) |
|---|---|
| PII leakage on-chain | Only commitments/digests in signed events; 65-byte anchor carries root+count+profile only (§§2.3–2.4) |
| Scope spoofing (personal record relabelled as property asset, or vice versa) | Scope is derived from `DossierEventKind`; no free scope field exists (§2.2) |
| History rewriting / event deletion | Append-only hash chain + Merkle root anchored on Bitcoin L1; deletion breaks the chain and the root (§§2.3–2.4) |
| Forged countersignature | Distinct verifier domain; all-or-nothing verifier triple; ECDSA verification in `verify` (§2.5) |
| Replay across vaults/networks | `vault_id`, `network`, `seq`, `prev_chain_hash` all bound in both digests (§§1.3, 2.3) |
| Legal-process bypass | Active `LegalHold` fences `PropertyVault` mutations, `transfer_property_dossier`, and MLS listing/offer/escrow/closing transitions, and zeros health score/discount (§§2.1, 3.2) |
| Memory/DoS via unbounded logs | Hard caps: 2,048 events/vault, 64 holds/vault (§1.5) |
| Key compromise of owner | Vault controller recovery via pre-registered recovery recipients (`record_contract.rs`); compromised-key events remain attributable, never silently erasable |

### 2.7 Layer 1 failure modes

- **FM-1.1** Chain break (wrong `seq` or `prev_chain_hash`):
  `append_event` rejects; the dossier tip does not move.
- **FM-1.2** Bad owner or verifier signature (or `verifier_pubkey ==
  owner_pubkey`, or partial verifier triple): `verify` rejects the
  event; it MUST NOT be appended or disclosed.
- **FM-1.3** Malformed anchor (wrong length/magic/version, zero root,
  zero `epoch_seq`, out-of-range `entry_count`, or wrong profile):
  `decode` / `decode_property_dossier_dcan_anchor` rejects.
- **FM-1.4** Fenced operation under an active legal hold (`PropertyVault`
  mutation, `transfer_property_dossier`, `register_listing`,
  `submit_offer`, `accept_offer_into_escrow`, `finalize_mls_closing`):
  rejected (`LegalHoldActive` on `PropertyVault` or an error in
  `property_mls.rs`); state is unchanged.
- **FM-1.5** Duplicate `event_id` anywhere in dossier history (across
  `events` and `prior_property_events`): rejected immediately by
  `PropertyDossier::append_event`, and also rejected by
  `build_merkle_tree`, `compute_property_health_report`,
  `verify_underwriting_packet`,
  `DisasterRecoveryManifest::create_signed`, and
  `transfer_property_dossier` (§§2.3, 3.2–3.5).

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
   `LegalHold` is active, computation intentionally proceeds (it does
   not error) and sets `health_score_bps = 0` and
   `insurance_discount_tier_bps = 0` unconditionally while surfacing
   `vault_status` and `active_legal_holds`.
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
`export_underwriting_packet`. The packet is audience-scoped
(`audience_pubkey`, which MUST differ from `owner_pubkey`), contains
`1..=MAX_DOSSIER_DISCLOSED_EVENTS` (64) unique `DisclosedDossierEvent`s
— each a **verifier-countersigned** `PropertyAsset` event plus its
RFC 9162 inclusion path against the dossier Merkle root — bound by an
owner signature over `PROPERTY_UNDERWRITING_DOMAIN`, and time-boxed to
at most `MAX_UNDERWRITING_PACKET_TTL_SECS = 30` days.

Normative properties:

- **Firewall & mandatory verifier countersignature.** Both
  `export_underwriting_packet` and `verify_underwriting_packet` MUST
  reject any `PersonalRecord` event **and** MUST reject any
  self-attested (`verifier_pubkey.is_none()`) `PropertyAsset` event.
  There is no override flag.
- **Offline verification.** `verify_underwriting_packet(packet,
  expected_dcan_anchor_bytes, expected_audience_pubkey,
  trusted_verifiers, wot, now_unix)` enforces:
  1. valid version (`1`), non-zero `packet_id`, clean
     `property_vault_id`, valid `network`, valid compressed
     `owner_pubkey` and `audience_pubkey` (`owner_pubkey !=
     audience_pubkey`), and exact audience binding
     (`packet.audience_pubkey == *expected_audience_pubkey`);
  2. clock-skew check on `issued_at_unix`, `expires_at_unix >
     issued_at_unix`, TTL `<= 30` days, and `now_unix <=
     expires_at_unix`;
  3. L1 anchor match via `decode_property_dossier_dcan_anchor`
     (binding `anchored_merkle_root`, `anchored_event_count <= 2,048`,
     and `PROPERTY_DOSSIER_DCAN_PROFILE`);
  4. `owner_pubkey` non-revoked in `wot` (`ensure_actor_not_revoked`)
     and valid `owner_signature`;
  5. `1..=64` disclosed events with unique `leaf_index` and unique
     `event_id`, `leaf_index < anchored_event_count`, `event.seq ==
     leaf_index + 1`, genesis `prev_chain_hash` iff `seq == 1`,
     matching `vault_id`/`network`/`owner_pubkey`, `PropertyAsset`
     scope, valid event signatures (`ev.verify()`), non-`None`
     `verifier_pubkey` present in the caller-pinned `trusted_verifiers`
     set and non-revoked in `wot`, and a valid RFC 9162 inclusion path
     recomputing to `l1_root`.
  Verification requires no network access and no cooperation from the
  owner.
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

A `DisasterRecoveryManifest` is an owner-signed catastrophic-loss
summary (domain `PROPERTY_DISASTER_MANIFEST_DOMAIN`, via
`DisasterRecoveryManifest::create_signed`) containing: `version`,
`property_vault_id`, `network`, `owner_pubkey`, `anchored_merkle_root`,
`anchored_event_count`, `verified_contents_replacement_value_atomic`,
`recovery_guardians: Vec<[u8; 33]>`, `encrypted_backup_digest: [u8; 32]`,
`created_at_unix`, and `owner_signature`.

`DisasterRecoveryManifest::create_signed` audits the dossier history
(`prior_property_events` + `events`, rejecting duplicate `event_id`s,
vault/network/controller mismatches, or invalid event signatures), binds
the dossier's current Merkle root and `events.len()`, validates
`encrypted_backup_digest != [0u8; 32]` and `recovery_guardians` (a
non-empty list of `1..=MAX_RECOVERY_RECIPIENTS` distinct non-owner
keys, every one registered in `property_vault.recovery_recipients` and
non-revoked in `wot`), and computes the aggregate
`verified_contents_replacement_value_atomic` (checked `u64`, capped at
`PROPERTY_MLS_MAX_OMNI_ATOMIC`) by summing
`declared_replacement_value_atomic` over **ONLY** the **3**
mandatory-verifier-countersigned event kinds:

- `DisasterInventorySnapshot`
- `ApplianceAndSystemInstall`
- `RenovationAndUpgrade`

whose `verifier_pubkey` is `Some(vpk)` with `vpk` in the caller-pinned
`trusted_verifiers` set and non-revoked in `wot`. Self-attested events
and all other event kinds contribute `0`.

`DisasterRecoveryManifest::verify(&self, property_vault,
expected_dcan_anchor_bytes, wot, now_unix) -> Result<(), String>` takes
**no dossier or event list** and returns `Result<(), String>`. It
enforces: version (`1`), clean `property_vault_id` matching
`property_vault.vault_id`, valid `network`, owner controller binding
(`self.owner_pubkey == property_vault.current_controller`), non-zero
`encrypted_backup_digest`, `verified_contents_replacement_value_atomic
<= PROPERTY_MLS_MAX_OMNI_ATOMIC`, clock skew on `created_at_unix`, L1
DCAN anchor match (`decode_property_dossier_dcan_anchor`), owner
non-revocation in `wot`, `recovery_guardians` validation (strict
non-empty subset of `property_vault.recovery_recipients`, distinct,
non-owner, all non-revoked in `wot`), and `owner_signature`
verification over `signing_digest()`. Neither `create_signed` nor
`verify` checks `property_vault.status` or
`property_vault.legal_holds()` (§2.1); verifiers that require an active,
unheld vault inspect `property_vault` or
`compute_property_health_report` (§3.2) separately.

Recovery of control (lost key) is a vault operation, not a manifest
operation: `PropertyVault::recover_controller` rotates control to a
pre-registered recovery recipient and is fenced by legal holds
(§2.1). The dossier history is not rewritten by recovery; events
signed by prior controllers remain valid history (and §3.2 explicitly
accepts prior controllers as event owners).

### 3.5 Privacy-clean sale handoff

`transfer_property_dossier` produces the buyer's dossier after
`PropertyVault::transfer_sale`:

- **Preserved 100%:** every **verifier-countersigned** `PropertyAsset`
  event (from both `prior_property_events` and `events`), in order and
  verbatim in the buyer's `prior_property_events`, with original owner
  and verifier signatures intact (`ev.verify()` remains valid).
  `lineage_parent_root` is set to `Some(seller_dossier.merkle_root()?)`
  when `seller_dossier.events` is non-empty (or inherits
  `seller_dossier.lineage_parent_root` when empty).
- **Stripped 100%:** every `PersonalRecord` event **and** every
  self-attested (`verifier_pubkey.is_none()`) `PropertyAsset` event of
  the seller. No personal event, commitment, or envelope digest of the
  seller crosses the transfer.
- **Vault preconditions:** `property_vault` MUST be
  `VaultStatus::Active`, have zero active `LegalHold`s (§2.1), already
  have `current_controller == new_owner_pubkey`, and already include
  `seller_dossier.owner_pubkey` in `prior_controllers`.

Because stripped `PersonalRecord` and self-attested `PropertyAsset`
events are omitted from `prior_property_events`, the preserved
`prior_property_events` do **not** form a contiguous `prev_chain_hash`
chain across stripped gaps; instead, each preserved event is
individually verified via its intact owner and verifier signatures
(with `owner_pubkey` checked against `property_vault.prior_controllers`)
while `lineage_parent_root` commits to the seller's full pre-transfer
dossier Merkle root.

### 3.6 Layer 2 threat table

| Threat | Mitigation (normative) |
|---|---|
| Score inflation by self-attested spam | Self-attested events never score; only trusted, non-revoked countersignatures count (§3.2) |
| Score laundering through a held/disputed vault | Non-`Active` status or any active hold forces score and discount to 0 (§3.2) |
| Insurer/lender over-collection or unverified claims | Packet discloses 1–64 chosen verifier-countersigned `PropertyAsset` events with inclusion proofs, audience-pinned, trusted-verifier-pinned, and non-revoked; `PersonalRecord` and self-attested events are refused (§3.3) |
| Post-loss fabricated inventory | Aggregate replacement value sums only trusted-verifier-countersigned `DisasterInventorySnapshot`, `ApplianceAndSystemInstall`, and `RenovationAndUpgrade` events bound to the L1 anchor (§3.4) |
| Seller privacy leakage or unverified noise at sale | Transfer strips 100% of `PersonalRecord` and self-attested `PropertyAsset` events (§3.5) |
| Buyer receiving forged history | Every transferred verifier-countersigned `PropertyAsset` event retains intact individual owner/verifier signatures, prior-controller binding, and `lineage_parent_root` (§3.5) |
| Stale disclosure reused indefinitely | Packets expire after at most 30 days and are audience-bound (§3.3) |
| Revoked verifier propping up a score or packet | Revoked keys (`is_actor_revoked`) never count as trusted in health reports, underwriting packets, or disaster manifests (§§1.6, 3.2–3.4) |

### 3.7 Layer 2 failure modes

- **FM-2.1** Dossier/vault identity mismatch (vault id, controller):
  report, packet export, disaster manifest creation/verification, and
  transfer abort with an error.
- **FM-2.2** Packet containing (or requesting) a `PersonalRecord`
  event, a self-attested `PropertyAsset` event, an untrusted or revoked
  verifier, a revoked owner, or a mismatched `audience_pubkey`: export
  refuses; a hand-built packet fails `verify_underwriting_packet`.
- **FM-2.3** Inclusion path that does not recompute to the anchored
  root, or a root/count that does not match the DCAN anchor:
  verification fails.
- **FM-2.4** Expired packet (or TTL > 30 days): verification fails.
- **FM-2.5** Duplicate `event_id` in history: computation/creation/
  verification/transfer aborts (FM-1.5).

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
`decode_mls_dcan_anchor` decodes such anchors while pinning
`MLS_DCAN_PROFILE` and enforcing `entry_count <= MAX_MLS_LISTINGS`
(`4,096`). There is no central operator whose copy is authoritative;
the signatures and the anchor are.

### 4.2 `SignedMlsListing`

A listing is seller-signed over `MLS_LISTING_DOMAIN` and binds:
`listing_id: [u8; 32]`, `property_vault_id`, `network`
(`"mainnet" | "signet" | "regtest"`), `seller_pubkey`,
`dossier_dcan_root: [u8; 32]` (the Layer 1 dossier Merkle root the
listing's claims rest on), `property_health_score_bps` (§3.2, at most
10,000), `parcel_id` (clean string, at most `MAX_PARCEL_ID_BYTES = 128`
bytes), `geohash` (4–12 characters from the lowercase geohash base32
alphabet `"0123456789bcdefghjkmnpqrstuvwxyz"` with zero control
characters — coarse location only, never a street address),
`living_area_sqft` (`> 0`), `bedrooms`, `bathrooms_tenths` (`> 0`),
`asking_price_atomic`, `offered_buyer_broker_bps`, optional
`listing_broker_pubkey` with `listing_broker_bps`,
`seller_disclosures_digest: [u8; 32]`, `status`, `revision`,
`issued_at_unix`, and `expires_at_unix`.

Validation (in `SignedMlsListing::verify` and registry ingestion)
MUST enforce: version = 1; non-zero `listing_id`, `dossier_dcan_root`,
and `seller_disclosures_digest`; clean bounded strings (`vault_id` and
`parcel_id` `<= 128` bytes, valid `network`, valid lowercase base32
`geohash`); `living_area_sqft > 0` and `bathrooms_tenths > 0`; valid
compressed seller key; `asking_price_atomic` in
`1..=PROPERTY_MLS_MAX_OMNI_ATOMIC`; both `offered_buyer_broker_bps` and
`listing_broker_bps` at most `MAX_BROKER_FEE_BPS` (500 bps); **only
`listing_broker_bps`** requires `listing_broker_pubkey` on
`SignedMlsListing` (`listing_broker_bps` MUST be `0` when
`listing_broker_pubkey` is `None`, and when `Some`,
`listing_broker_pubkey` MUST be valid and differ from `seller_pubkey`,
whereas `offered_buyer_broker_bps` carries no buyer-broker key on the
listing); listing TTL (`expires_at_unix − issued_at_unix`) in
`1..=MAX_MLS_LISTING_TTL_SECS` (365 days); and `revision >= 1`.

`OpenMlsRegistry::register_listing` additionally requires: initial
`listing.revision == 1`; initial `status` is `ComingSoon` (1) or
`Active` (2); no duplicate `listing_id` and no existing non-terminal
listing for the same `property_vault_id`; `property_vault` is
`VaultStatus::Active` with zero active `LegalHold`s (§2.1) and
`current_controller == listing.seller_pubkey`; `dossier_dcan_root`
matches `decode_property_dossier_dcan_anchor`; clock skew passes and
`now_unix <= expires_at_unix`; and neither `seller_pubkey` nor optional
`listing_broker_pubkey` is revoked in `wot`.

### 4.3 Monotonic status updates

Listing status is `MlsListingStatus`: `ComingSoon` (1), `Active` (2),
`PendingUnderContract` (3), `Closed` (4), `Withdrawn` (5),
`Expired` (6); `Closed`, `Withdrawn`, and `Expired` are terminal.

A `SignedMlsListingStatusUpdate` (domain `MLS_LISTING_STATUS_DOMAIN`)
carries `version`, `listing_id`, `property_vault_id`, `network`,
`seller_pubkey`, `new_status`, a strictly increasing `revision` (which
MUST satisfy `revision >= 2`), and `updated_at_unix`, signed by the
seller. `OpenMlsRegistry::apply_status_update` MUST reject an update:

- whose signature, field validation, or clock-skew check fails, or
  whose `property_vault_id`/`network`/`seller_pubkey` does not match
  the registered listing;
- whose seller is revoked in `wot`;
- whose `revision <= record.current_revision`;
- that attempts to move a terminal listing (`Closed`, `Withdrawn`,
  `Expired`) anywhere;
- that attempts any manual status mutation while the listing's
  `current_status` is `PendingUnderContract`; or
- that attempts to set `new_status` to `PendingUnderContract` or
  `Closed` (both transitions are restricted exclusively to the Layer 4
  escrow workflow: `accept_offer_into_escrow` and
  `finalize_mls_closing`).

Because revisions are monotonic and seller-signed (and also incremented
by escrow acceptance, cancellation, and closing), two mirrors can never
be split by replaying an older update: the older revision loses
everywhere.

### 4.4 Post-NAR dual-signed broker agreements

Following the post-NAR settlement environment — in which a buyer's
broker compensation must rest on a written agreement signed by the
buyer before touring/offering — a `SignedBrokerAgreement` (domain
`MLS_BROKER_AGREEMENT_DOMAIN`) is **dual-signed**: created by
`SignedBrokerAgreement::create_dual_signed`, it carries both the
buyer's and the broker's signatures over the same canonical preimage,
binding `version`, `agreement_id`, `network`, distinct `buyer_pubkey`
and `broker_pubkey`, `max_commission_bps` (at most
`MAX_BROKER_FEE_BPS`), and the agreement's validity window
(`valid_from_unix`, `expires_at_unix`, TTL at most
`MAX_MLS_LISTING_TTL_SECS = 365` days).
`SignedBrokerAgreement::verify` MUST require both signatures to
verify over the identical digest; a single-signed or
signature-mismatched agreement is invalid.
`OpenMlsRegistry::register_broker_agreement` enforces the
`MAX_MLS_BROKER_AGREEMENTS = 4,096` registry cap (§1.5), rejects
duplicate `agreement_id`s, expired agreements, and revoked buyer or
broker keys, and ingests only verified agreements. Layer 4 binds an
offer to the buyer's agreement by `buyer_broker_agreement_id` (§5.2),
so the rate actually paid at closing can never exceed the rate the
buyer pre-agreed in writing.

### 4.5 WoT-gated showing passes

A `SignedShowingPass` (domain `MLS_SHOWING_PASS_DOMAIN`) is a
time-boxed, single-listing access credential carrying: `version`,
`pass_id: [u8; 32]`, `listing_id: [u8; 32]`, `property_vault_id`,
`network`, `issuer_pubkey: [u8; 33]`, `visitor_pubkey: [u8; 33]`,
`valid_from_unix: u64`, `expires_at_unix: u64` (spanning
`1..=MAX_SHOWING_PASS_TTL_SECS`, at most 7 days), and
`issuer_signature`, created via `SignedShowingPass::create_signed`.
`OpenMlsRegistry::issue_showing_pass` MUST, before issuing:

1. enforce the `MAX_MLS_SHOWING_PASSES = 256` cap and reject duplicate
   `pass_id`s;
2. verify the pass signature, field bounds (`visitor_pubkey !=
   issuer_pubkey`, window `<= 7` days), and unexpired status
   (`now_unix > 0` and `now_unix <= pass.expires_at_unix`);
3. require the listing to exist, match `property_vault_id` and
   `network`, be non-terminal and unexpired (`now_unix <=
   listing.expires_at_unix`), and satisfy `pass.expires_at_unix <=
   listing.expires_at_unix`;
4. require `issuer_pubkey` to be `listing.seller_pubkey` or
   `listing.listing_broker_pubkey`, and `visitor_pubkey !=
   listing.seller_pubkey`;
5. check Web of Trust non-revocation via `ensure_actor_not_revoked` on
   **both** `issuer_pubkey` and `visitor_pubkey` across all four
   `WotRole` variants (`Seller`, `Arbiter`, `PoolOperator`,
   `SponsorRelay`, §1.6) — refusing issuance if either key is revoked.

A pass is a bearer-verifiable signed artifact: the property-side
client verifies the signature, listing binding, and window offline —
no phone-home to any central service. Expired passes MUST be rejected
by verifiers. The registry holds at most 256 passes (§1.5).

### 4.6 Layer 3 threat table

| Threat | Mitigation (normative) |
|---|---|
| Listing spoofing (listing someone else's property) | Seller key must be the vault controller; vault must be `Active` and unheld; listing binds the dossier DCAN root (§4.2) |
| Stale-status replay / mirror split | Strictly monotonic seller-signed revisions (`>= 2`); terminal states are final; `PendingUnderContract`/`Closed` restricted to escrow workflow (§4.3) |
| Broker fee surprise / post-hoc rate change | Hard 500 bps caps; buyer rate locked by a dual-signed pre-agreement (§§4.2, 4.4) |
| Unvetted or revoked actors obtaining showing access | Authorized issuer (seller/listing broker) + `ensure_actor_not_revoked` check on both issuer and visitor across all 4 `WotRole` variants; 7-day maximum window (§4.5) |
| Precise-location doxxing | Listings carry a 4–12 char lowercase base32 geohash and bounded parcel id, never a street address (§4.2) |
| Registry operator censorship/forgery | State is a pure function of signed artifacts; anchors let any mirror prove its state (§4.1) |
| Expired listing trading | TTL at most 365 days; expiry is a terminal status (§§4.2–4.3) |

### 4.7 Layer 3 failure modes

- **FM-3.1** Bad seller signature, initial `revision != 1`, non-controller
  seller, held/non-`Active` vault, mismatched DCAN root, duplicate active
  listing for the vault, or expired listing at ingestion:
  `register_listing` rejects.
- **FM-3.2** Non-monotonic revision (`revision <= current_revision` or
  `< 2`), transition out of a terminal status, manual mutation while
  `PendingUnderContract`, or manual transition to
  `PendingUnderContract` / `Closed`: `apply_status_update` rejects;
  current state is retained.
- **FM-3.3** Broker agreement with only one valid signature, expired
  window, revoked party, or a rate above 500 bps:
  verification/ingestion rejects.
- **FM-3.4** Showing pass for a revoked issuer or visitor key, an
  unauthorized issuer, a terminal or expired listing, a pass outliving
  the listing, or a window over 7 days: issuance refuses.
- **FM-3.5** Registry bound exceeded (`MAX_MLS_LISTINGS = 4,096`,
  `MAX_MLS_BROKER_AGREEMENTS = 4,096`, `MAX_MLS_SHOWING_PASSES = 256`,
  `MAX_MLS_OFFERS_PER_LISTING = 64`, `MAX_MLS_CONTRACTS = 2,048`):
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
compressed keys (with `escrow_arbiter_pubkey != buyer_pubkey`); price in
`1..=PROPERTY_MLS_MAX_OMNI_ATOMIC`; `earnest_money_atomic` in
`1..=offer_price_atomic` (`>= 1`); `buyer_broker_agreement_id` and
`buyer_broker_pubkey` either both `Some` or both `None` (with
`requested_buyer_broker_bps == 0` when `None`); buyer-broker rate at
most 500 bps and — when a broker agreement is referenced — not exceeding
that agreement's dual-signed rate; title fee at most
`MAX_TITLE_FEE_BPS` (300 bps); all five timestamps `> 0` and
`closing_deadline_unix >= max(inspection_deadline_unix,
appraisal_deadline_unix, financing_deadline_unix, offer_expires_unix)`
(the individual contingency deadlines and `offer_expires_unix` need not
be mutually ordered, only bounded above by `closing_deadline_unix`).
`OpenMlsRegistry::submit_offer` additionally enforces an `Active`
unexpired listing, an `Active` `PropertyVault` with zero active
`LegalHold`s (§2.1), unexpired offer and contingency/closing deadlines
(within 365 days of `now_unix`), distinct non-revoked parties, and at
most 64 offers per listing.

### 5.3 Acceptance locks the escrow

`OpenMlsRegistry::accept_offer_into_escrow` creates the
`MlsEscrowContract` from the accepted offer and the listing (requiring
an `Active` unexpired listing, an `Active` `PropertyVault` with zero
active `LegalHold`s (§2.1), valid broker agreement if referenced,
non-revoked parties, and a passing `MlsClosingEngine::compute_payouts`
precheck; transitioning the listing to `PendingUnderContract` with
`revision += 1` and consuming `offer_id`). At acceptance, the contract
**immutably locks**: the escrow arbiter key, the seller/buyer/broker
payout keys, all fee rates, the earnest amount, and all four
contingency deadlines. No later message — signed or otherwise — can
mutate a locked payout key or rate; the contract type exposes no such
transition. This immutability, not vigilance by the buyer, is the
wire-fraud defence.

### 5.4 The 4-contingency signoff gate and atomic settlement

Closing is gated on exactly four contingencies, `ContingencyKind`:

| # | Kind | Discriminant | Authorized signer (enforced by `MlsEscrowContract`) | Enforced deadline |
|---|---|---|---|---|
| 1 | `InspectionCleared` | 1 | `contract.buyer_pubkey` | `contract.inspection_deadline_unix` |
| 2 | `AppraisalCleared` | 2 | `contract.buyer_pubkey` | `contract.appraisal_deadline_unix` |
| 3 | `FinancingCleared` | 3 | `contract.buyer_pubkey` | `contract.financing_deadline_unix` |
| 4 | `TitleAndLienCleared` | 4 | `contract.escrow_arbiter_pubkey` | `contract.closing_deadline_unix` |

(Optional off-chain third-party inspector, appraiser, or lender dossier
attestations — committed via `SignedContingencySignoff::evidence_digest`
— may inform the buyer or escrow arbiter, but the on-protocol signoff
authority enforced by `record_contingency_signoff` and
`verify_all_contingencies` is strictly `contract.buyer_pubkey` for
`InspectionCleared`, `AppraisalCleared`, and `FinancingCleared`, and
`contract.escrow_arbiter_pubkey` for `TitleAndLienCleared`.)

Each clearance is a `SignedContingencySignoff` (domain
`MLS_CONTINGENCY_SIGNOFF_DOMAIN`) recorded via
`OpenMlsRegistry::record_contingency_signoff`, which MUST enforce:
the signer key equals the contract's authorized key for that contingency
kind and is not revoked in `wot`; `signed_at_unix >=
contract.accepted_at_unix` and `signed_at_unix <= deadline` (and
`now_unix <= deadline` at recording); and the signoff is
**single-use** — both per `(contract, kind)` and globally by
`signoff_id` replay tracking.
`MlsClosingEngine::verify_all_contingencies` requires all four kinds
present with distinct `signoff_id`s; there is no partial-closing path
and no waiver flag.

`OpenMlsRegistry::finalize_mls_closing` then settles atomically:

1. `MlsClosingEngine::compute_payouts` enforces `offer_price_atomic` in
   `1..=PROPERTY_MLS_MAX_OMNI_ATOMIC`, `earnest_money_atomic` in
   `1..=offer_price_atomic` (`>= 1`), and fee caps, and computes with
   checked `u128` multiplication and checked `u64` results:
   `listing_broker = price × listing_broker_bps / 10_000`,
   `buyer_broker = price × buyer_broker_bps / 10_000`,
   `title_fee = price × title_fee_bps / 10_000`,
   `total_fees = listing_broker + buyer_broker + title_fee` (requiring
   `total_fees < offer_price_atomic`),
   `seller_net = offer_price_atomic.checked_sub(total_fees)`,
   `earnest_money_applied_atomic = earnest_money_atomic`, and
   `remaining_cash_to_close_atomic =
   offer_price_atomic.checked_sub(earnest_money_atomic)` (so 100%
   earnest money yields `remaining_cash_to_close_atomic == 0` without
   underflow). Strict conservation MUST hold:
   `seller_net + listing_broker + buyer_broker + title_fee ==
   offer_price_atomic`.
   **`mls_platform_cut_atomic` is identically `0`** — the protocol
   takes no cut of the closing (the "0% MLS cartel cut": no central
   listing cartel is paid for the transaction to occur).
2. The closing digest (domain `MLS_CLOSING_DIGEST_DOMAIN`,
   `MlsClosingEngine::compute_closing_digest`) binds the contract
   identifiers and locked party keys, all 8 `MlsClosingPayouts` fields,
   the `PropertyVault::transfer_sale` digest, the optional lineage
   parent root, and `closed_at_unix`:

   ```
   closing_digest = SHA256(
       MLS_CLOSING_DIGEST_DOMAIN
       || PROPERTY_DOSSIER_VERSION (u8)
       || contract.contract_id[32]
       || contract.listing_id[32]
       || lp_str(contract.property_vault_id)
       || lp_str(contract.network)
       || contract.seller_pubkey[33]
       || contract.buyer_pubkey[33]
       || contract.escrow_arbiter_pubkey[33]
       || opt_pubkey(contract.listing_broker_pubkey)
       || opt_pubkey(contract.buyer_broker_pubkey)
       || offer_price_atomic (u64 BE)
       || earnest_money_applied_atomic (u64 BE)
       || remaining_cash_to_close_atomic (u64 BE)
       || seller_net_payout_atomic (u64 BE)
       || listing_broker_payout_atomic (u64 BE)
       || buyer_broker_payout_atomic (u64 BE)
       || title_escrow_fee_atomic (u64 BE)
       || mls_platform_cut_atomic (u64 BE)
       || sale_transfer_digest[32]
       || opt_hash32(lineage_parent_root)
       || closed_at_unix (u64 BE)
   )
   ```

   While all four `SignedContingencySignoff`s are strictly verified in
   Phase 1 before closing can proceed, `compute_closing_digest` does
   **not** hash the four `SignedContingencySignoff` structs into
   `closing_digest`.
3. Settlement is **two-phase and atomic**: the `PropertyVault`
   transfers to the buyer and the `PropertyDossier` handoff of §3.5
   (100% verifier-countersigned `PropertyAsset` events preserved
   verbatim with `lineage_parent_root`, 100% `PersonalRecord` and
   self-attested `PropertyAsset` events stripped) complete together with
   the payout split, or none of them do. A failure at any step — an
   unverifiable signoff, a missed deadline, an arithmetic overflow, an
   active legal hold on the vault — aborts the entire closing with state
   unchanged.
4. The contract transitions to `MlsContractStatus::Closed` and the
   listing transitions to terminal `MlsListingStatus::Closed` with
   `revision += 1` (§4.3).

Cancellation before closing is `OpenMlsRegistry::cancel_contract(
contract_id, actor_sk, now_unix) -> Result<(), String>`: any of the
locked `buyer_pubkey`, `seller_pubkey`, or `escrow_arbiter_pubkey` may
unilaterally cancel an `UnderContract` contract, transitioning the
contract to `MlsContractStatus::Cancelled` and reverting the listing's
status to `MlsListingStatus::Active` (or `MlsListingStatus::Expired` if
`now_unix > listing.expires_at_unix`) with `revision += 1`. There is no
signed cancellation-terms struct on `SignedMlsOffer` or
`MlsEscrowContract`; any earnest-money refund or forfeiture on
cancellation is handled by the underlying Mastercoin escrow layer using
the locked keys — never via out-of-band instructions.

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
| Signoff replay (one clearance reused for two closings) | Single-use per `(contract, kind)` and global `signoff_id`; signoff digest binds the contract (§5.4) |
| Wrong-role signoff (seller "clearing" inspection, or buyer "clearing" title) | Signer key must equal `contract.buyer_pubkey` for inspection/appraisal/financing and `contract.escrow_arbiter_pubkey` for title & lien (§5.4) |
| Arithmetic theft (rounding/overflow skimming) | Checked `u128`/`u64` math; `total_fees < offer_price_atomic`; strict conservation equality or abort (§5.4) |
| Platform rent extraction | `mls_platform_cut_atomic = 0` identically (§5.4) |
| Partial settlement (money moves, title doesn't) | Two-phase atomic closing: payouts, vault transfer, and dossier handoff succeed or fail together (§5.4) |
| Deadline pressure / expired contingency | Per-kind deadlines from the signed offer; pre-acceptance and late signoffs are rejected (§§5.2, 5.4) |
| Escrow arbiter collusion | Arbiter key is buyer-chosen in the signed offer and locked at acceptance; settlement math is deterministic and publicly re-verifiable (§§5.2–5.4) |

### 5.6 Layer 4 failure modes

- **FM-4.1** Offer with earnest money zero or above price, a fee above
  its cap, `closing_deadline_unix` earlier than any contingency deadline
  or `offer_expires_unix`, or an expired offer: `submit_offer` /
  verification rejects.
- **FM-4.2** Missing, pre-acceptance, late, wrong-role, or duplicate
  contingency signoff: closing refuses; the contract remains
  `UnderContract` until closed or cancelled via `cancel_contract`.
- **FM-4.3** Payout computation overflow, `total_fees >=
  offer_price_atomic`, or conservation mismatch: `compute_payouts`
  errors; no settlement is produced.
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
2. **Partition and verifier-attestation integrity.** `PersonalRecord`
   data is never disclosed, scored, or transferred, and self-attested
   (`verifier_pubkey.is_none()`) `PropertyAsset` events are never
   scored, disclosed in underwriting packets, summed into disaster
   recovery manifests, or transferred across sales (§§2.2, 3.2–3.5).
3. **Determinism.** Health reports, registry transitions, and closing
   payouts are pure functions of the signed artifacts and the
   verifier's configured trust set.
4. **Offline verifiability.** Every claim in Layers 2–4 can be
   verified offline against signatures, RFC 9162 inclusion paths, and
   the L1 anchor.
5. **No platform rent.** No layer charges a protocol cut; closing
   pays `mls_platform_cut_atomic = 0` (§5.4).
6. **Legal holds fence vault mutations and MLS sale transitions.**
   `PropertyVault` mutations, `transfer_property_dossier`,
   `register_listing`, `submit_offer`, `accept_offer_into_escrow`, and
   `finalize_mls_closing` all reject an active `LegalHold`, while
   `compute_property_health_report` intentionally proceeds and zeros
   score and discount; `PropertyDossier::append_event` and
   `DisasterRecoveryManifest` remain unfenced (§§2.1, 3.2, 3.4).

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
