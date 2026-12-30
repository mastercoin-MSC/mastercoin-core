# Freebay — P2P Marketplace Protocol Specification

> **TL;DR — Spec at a Glance**
>
> | Field | Summary |
> |---|---|
> | **Purpose** | Defines a zero-platform-cut P2P marketplace protocol built on portable seller-signed listings, non-custodial auctions/best-offer negotiation, Web-of-Trust ranked discovery, and direct or 2-of-3 escrow checkout. |
> | **Status** | Specification draft with core Rust marketplace engine, WoT graph, commerce links, and encrypted order envelopes implemented in `mastercoin-escrow`; mirror listing/tombstone HTTP extensions and clearnet HTTPS front-ends remain proposed. |
> | **Activation / Gate** | Zero L1 consensus changes (settles via standard Omni Core v0.12.0.1 Type `0` Simple Send, 2-of-3 P2SH multisig with `nLockTime` refunds, and `DCAN` Type `200` anchors). |
> | **Wire / Surface** | `mastercoin://pay` & `mastercoin://escrow` URIs, `MCE1` encrypted commerce envelopes, `DCAN` (`MSC_TYPE_ANYDATA = 200`) Merkle anchors, and signed listing/tombstone/offer JSON objects. |
> | **Code Entrypoints** | [`rust/crates/mastercoin-escrow/src/freebay.rs`](../../rust/crates/mastercoin-escrow/src/freebay.rs), [`rust/crates/mastercoin-escrow/src/commerce_link.rs`](../../rust/crates/mastercoin-escrow/src/commerce_link.rs), [`rust/crates/mastercoin-escrow/src/wot.rs`](../../rust/crates/mastercoin-escrow/src/wot.rs), [`rust/crates/mastercoin-escrow/src/privacy.rs`](../../rust/crates/mastercoin-escrow/src/privacy.rs) |
> | **Read Next** | [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md), [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) |

**Status:** Specification draft (job 20261227-1424). Refs #70, #806.
**Scope:** This document specifies the Freebay peer-to-peer marketplace
protocol: portable signed listings, UTXO-backed auctions and best-offer
negotiation, web-of-trust ranked discovery, and checkout composition.
Freebay is an application-layer protocol. Everything in this spec that
runs today on Omni Core v0.12.0.1 requires **zero L1 consensus
changes**: every on-chain action it uses today is an ordinary Omni Core
v0.12.0.1 transaction (such as Type 0 Simple Send, including 2-of-3 P2SH
convention escrow with pre-signed `nLockTime` refunds) or an ordinary
Bitcoin transaction, and every marketplace object (listing, offer,
review, tombstone) is an off-chain signed artifact that any mirror can
carry and any client can verify. (Where §5.4 notes optional future
composition with true L1 reversible sends from
[COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) §2, that L1 primitive
explicitly requires a separate future consensus transaction type gated
behind `NEVER_ACTIVATED_BLOCK` per §2.6 and is not required for
Freebay.)

**Grounding.** Where this spec names an existing type, that type exists
in the tree today: `CommercePaymentLink` (`mastercoin://pay` `DirectPay`
and `mastercoin://escrow` `EscrowTermsAdvertisement`,
`rust/crates/mastercoin-escrow/src/commerce_link.rs`), the web-of-trust
store (`wot.rs`: `IdentityCard`, `WotAttestation`, `BlindedTradeProof`,
`BlindReviewToken`, `AnonymousReview`, `WotGraph`, plus
`SingleUseStore` in `mastercoin-wire`), escrow-optional trade receipts
(`reputation.rs`: `DirectTradeReceipt`, `TradeSettlementMode`), the
loopback WoT mirror feed (`wot_mirror.rs`: `WotMirrorServer`,
`MirrorFeedPage`), commerce privacy (`privacy.rs`:
`PrivateEscrowSession`, `PrivateCommerceEnvelope`), selective-disclosure
receipts (`receipt_merkle.rs`: `ReceiptMerkleTree`,
`LEAF_CHAIN_HASH_LABEL = b"msc-chain-hash-v1\n"`, and `record_contract.rs`
for Bitcoin L1 `DCAN` anchoring), and milestone escrow & non-custodial
subscriptions (`subscriptions.rs`: `MilestoneReleaseTrigger`,
`DoorstepDeliveryPair`, `SubscriptionMandate`,
`RecurringInvoiceRequest`, `SubscriptionBook`). Types and extensions
introduced by this spec are marked **PROPOSED** and do not exist yet.
The escrow and reversible-send semantics this spec composes with are
specified in [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md); the base
layer is specified in [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md).

**Culture constraint.** Freebay charges no platform cut, ever. There is
no protocol fee, no listing fee, and no privileged operator. Fees that
exist are the ordinary Bitcoin/Omni transaction fees and the optional,
explicitly agreed compensation of an escrow agent a buyer and seller
choose themselves (see COMMERCE-PRIMITIVES.md §1.5). Any use of MSC in
Freebay is an option, never a requirement.

---

## 1. Architecture & threat model

### 1.1 Why centralised marketplaces fail

A centralised marketplace is a single operator that holds four assets
hostage at once:

1. **Fees.** The operator extracts a percentage (commonly 13–15% once
   payment processing is included) because it can: the seller's
   inventory, reputation, and buyer relationships all live on the
   operator's servers.
2. **Locked reputation.** A seller's review history is not portable.
   Leaving the platform means starting from zero, which is the lock-in
   that makes the fee in (1) collectable.
3. **Arbitrary deplatforming.** The operator can delist, demonetise, or
   ban a seller unilaterally, with no appeal to any rule the seller
   could verify in advance.
4. **Honeypot databases.** Shipping addresses, order histories, and
   identity documents for every buyer and seller sit in one database —
   one breach, subpoena, or insider away from exposure.

### 1.2 Freebay's answer

Freebay removes the operator rather than regulating it:

- **Listings are signed artifacts, not database rows.** A listing is a
  seller-signed object (§2). It can be carried by any mirror — via a
  **PROPOSED** Freebay listing/tombstone extension to `WotMirrorServer`
  (`wot_mirror.rs`, which today serves loopback plain HTTP/1.1 for WoT
  artifacts only and is exposed via Tor `HiddenServicePort`, with any
  clearnet HTTPS reverse-proxy TLS front-end also **PROPOSED**; §6) —
  and verified by any client without trusting the mirror. Delisting by
  one mirror is a local editorial act, not a protocol event; the
  artifact remains valid everywhere else.
- **Reputation is portable.** Reviews and trade receipts are
  buyer/seller-signed artifacts in the WoT store (§4). A seller carries
  their history to any client or mirror by exporting the signed objects
  that reference their key.
- **There is no platform cut to extract.** Settlement is a direct
  `mastercoin://pay` payment or an interactively constructed 2-of-3
  escrow the parties choose (§3, §5). No Freebay component sits in the
  payment path.
- **No honeypot.** Mirrors store only public signed artifacts. Shipping
  details travel only inside the end-to-end encrypted order chat
  (`MCE1`, §5.4) between buyer and seller.

### 1.3 Threat model

In scope:

- **Malicious mirror:** can withhold, reorder, or delay artifacts, and
  can serve stale state. Cannot forge, alter, or resurrect artifacts:
  every object is signed and sequence-checked (§2.2). Withholding is
  mitigated by multi-mirror sync (`MirrorSyncReport`); clients SHOULD
  sync from at least two independent mirrors.
- **Malicious seller:** can shill-bid (§3.2 mitigations), refuse to
  ship (escrow holds funds; §5), or farm reputation with sockpuppets
  (§4.2, §4.3 mitigations). Cannot forge a buyer-countersigned receipt.
- **Malicious buyer:** can grief auctions with unpaid winning bids
  (referencing an unspent UTXO locks zero on-chain capital, so real
  anti-griefing relies on key-possession proof, WoT trust gating,
  per-bidder rate/slot caps, bounded extensions `MAX_AUCTION_EXTENSIONS`,
  and optional refundable escrow deposits; §3.1, §3.2), or attempt
  spam/retaliatory reviews (anonymous reviews require a blind-signed
  `BlindReviewToken`, and `WotGraph::evaluate()` weights positive
  averages strictly from independent WoT-trusted issuers while excluding
  self-issued tokens from positive scores; §4.3).
- **Sybil attacker:** bounded by cold-start caps (§4.2) and by the fact
  that trust is evaluated from the *viewer's* seeds (`WotGraph`), not
  from a global score an attacker can farm in isolation.

Out of scope: endpoint compromise, coercion, and the physical-world
truth of a shipment beyond the attestation rules in §5.3.

---

## 2. Portable signed listings & monotonic tombstones

### 2.1 `SignedFreebayListing` — PROPOSED

A listing is a seller-signed, content-addressed artifact:

| Field | Meaning |
|---|---|
| `version` | `1` |
| `seller_pubkey` | Seller's WoT identity key (an `IdentityCard` key in `wot.rs`) |
| `listing_id` | `SHA-256(domain ‖ seller_pubkey ‖ seller_nonce)` — globally unique, seller-chosen nonce |
| `sequence` | Monotonic per-listing counter, starting at `0` (§2.2) |
| `title`, `description` | UTF-8 display text, length-capped by mirror policy |
| `media_commitments` | Ordered list of `SHA-256(media_bytes)` — media itself is content-addressed and fetched by hash; the listing commits to the hash, never to a URL |
| `price` | Amount + asset id (Omni property id, or BTC), or `AUCTION` / `BEST_OFFER` mode flags (§3) |
| `quantity` | Units available; decremented only by a state update (§2.2) |
| `expiry_height` | Bitcoin block height after which the listing is void |
| `signature` | Seller signature over the preimage in §2.3 |

### 2.2 `SignedListingStateUpdate` and tombstones — PROPOSED

Every change to a listing — price change, quantity change, sale, or
withdrawal — is a `SignedListingStateUpdate` carrying the same
`listing_id`, a `sequence` exactly one greater than the state it
supersedes, and the seller's signature over the new state.

- **Monotonicity rule.** A client or mirror MUST accept an update only
  if its `sequence` is strictly greater than the highest sequence it
  has seen for that `listing_id`, and MUST retain the highest-sequence
  state. Equal-sequence conflicting states are a seller equivocation:
  mirrors MUST keep both as evidence and clients MUST treat the listing
  as untrusted.
- **Tombstone.** A withdrawal is a state update of kind `TOMBSTONE`.
  Because acceptance is monotonic, a tombstone is **irrevocable**: no
  later (lower- or equal-sequence) "un-withdraw" can resurrect the
  listing, and a mirror that missed the tombstone converges as soon as
  it syncs any higher-sequence state. A seller who wants to sell the
  item again creates a *new* listing with a new `listing_id`.

### 2.3 Signing preimage

All Freebay signatures use injective, domain-separated binary preimages
hashed with SHA-256. The preimage for a listing (and, with its own
null-terminated tag, for a state update, offer, or acceptance) is:

```
preimage = tag ‖ field_1 ‖ field_2 ‖ …
tag      = b"freebay/listing/v1\0" | b"freebay/state/v1\0" |
           b"freebay/offer/v1\0"   | b"freebay/accept/v1\0"
```

Encoding rules (guaranteeing 1-to-1 injectivity with zero field-shift
ambiguity):

- **Domain tags:** unique, null-terminated ASCII byte strings (`\0`).
- **Variable-length byte strings, UTF-8 strings, and vectors:** prefixed
  with an explicit `u32` big-endian length (byte length for
  bytes/strings; element count for vectors, with each variable-length
  element itself `u32` big-endian length-prefixed).
- **`Option<T>` fields:** prefixed with an explicit 1-byte presence tag
  (`0x00` for `None` with no trailing bytes; `0x01` followed immediately
  by the canonical encoding of `T` for `Some(T)`).
- **Fixed-width scalars and hashes:** fixed-width big-endian integers
  (`u8`/`u16`/`u32`/`u64`/`u128`) and fixed-length raw byte arrays
  (e.g., 32-byte SHA-256 digests, 33-byte compressed public keys),
  serialized in the fixed field order of their defining table.
- **Keys & signatures:** identity keys are 33-byte compressed
  `secp256k1` public keys (`validate_compressed_pubkey`), and signatures
  are strict BIP-66 low-S DER ECDSA signatures (`verify_ecdsa_der`),
  matching `IdentityCard::create_signed` in `wot.rs`.

Because every tag is unique and null-terminated and every variable-width
or optional field is explicitly framed, no two distinct artifacts of any
Freebay type can share a preimage, and no Freebay preimage can collide
with a `CommercePaymentLink`, WoT, subscription, or receipt preimage.

### 2.4 Anchoring a listing in an Omni transaction (Class C rules)

A listing *may* be announced on-chain by embedding its `listing_id` in
an Omni Class C transaction. Implementations MUST follow the Omni Core
v0.12.0.1 Class C recipient rules already enforced by the reference
implementation:

- the recipient is taken from the **highest-`vout`** eligible output;
- the **Exodus address output is skipped** when selecting the recipient;
- on mainnet, only **P2PKH / P2SH** outputs are eligible recipients.

An on-chain announcement is a discovery hint only. The signed artifact
in §2.1 is authoritative; a client MUST NOT treat an announcement whose
`listing_id` does not hash-match a valid signed listing as a listing.

---

## 3. Auctions & best-offer negotiation

### 3.1 UTXO-backed English auctions

Freebay auctions are English (ascending) auctions in which **every bid
demonstrates point-in-time proof of funds and key possession over a
real, unspent UTXO**:

- A bid is a signed offer (§3.3) naming a specific UTXO outpoint whose
  unspent value is at least the bid amount, accompanied by a
  **proof-of-key-possession signature** by that UTXO's spending key over
  the bid preimage. A mirror or client verifies both the UTXO spending
  key signature and that the outpoint exists and is unspent before
  ranking the bid.
- **Honest capital-lock boundary:** pointing to an unspent UTXO locks
  **zero on-chain capital**. The bidder retains full spend authority and
  can reuse the same UTXO across multiple auctions or spend it before
  settlement; similarly, an outbid bid simply lapses with nothing to
  refund because nothing was encumbered on-chain. UTXO backing therefore
  filters trivial zero-balance spam and proves key possession, but is
  **not** by itself an economic penalty against non-settlement or
  extension griefing.
- The winning bid settles through §3.3 acceptance. If the winner refuses
  to settle or spends the referenced UTXO away, the seller MAY accept
  the next-highest valid bid; verifiable non-settlement is negative
  evidence any client can compute from the signed record. When genuine
  capital lock is desired (e.g. high-value auctions), a listing MAY
  require an **optional refundable escrow deposit / fidelity bond**
  (funded into a 2-of-3 `nLockTime` escrow prior to bidding).

### 3.2 Anti-shill, anti-griefing, and anti-sniping rules

- **Seller self-bid prohibition (and key-possession requirement).** A
  bid signed by the seller's key, or whose UTXO proof-of-key-possession
  signature comes from the seller's listing key, is invalid and MUST be
  rejected by mirrors and clients. Requiring the UTXO's spending key to
  sign the bid preimage prevents a bidder from pointing to an arbitrary
  third-party UTXO and lets verifiers check key distinctness against the
  seller's key (while acknowledging honestly that a seller holding a
  separate unlinked key can still shill-bid unless filtered by WoT trust
  or deposit rules).
- **Anti-sniping extension with hard cap and real anti-griefing
  defenses.** A bid placed within the final `EXTENSION_WINDOW` (default
  10 minutes of wall-clock by block-height estimate, specified per
  listing) extends the auction end by `EXTENSION_WINDOW`, subject to a
  hard extension cap:
  ```
  MAX_AUCTION_EXTENSIONS   (PROPOSED per-listing cap, bounded by mirror policy)
  ```
  Because referencing an unspent UTXO locks no capital, anti-griefing
  MUST NOT rely on UTXO references alone; listings, mirrors, and clients
  combine four real defenses:
  1. **WoT trust gating:** sellers and clients MAY require bidder WoT
     standing above a configured threshold to place bids or trigger
     extensions.
  2. **Per-bidder rate/slot caps** and minimum bid increments enforced
     per auction.
  3. **Bounded extensions (`MAX_AUCTION_EXTENSIONS`):** once the cap is
     reached, the auction closes deterministically regardless of late
     bids.
  4. **Optional refundable escrow deposit / fidelity bond:** for
     high-value items where true capital lock is required, the seller
     can require a pre-funded refundable escrow bond before bids qualify.
- **Deterministic winner.** The winner is the highest valid bid at the
  (possibly extended, capped) end height; ties break by lowest bid
  preimage hash. Every client computing over the same artifact set
  reaches the same winner.

### 3.3 Best-offer and `SignedOfferAcceptance` — PROPOSED

In `BEST_OFFER` mode (and for auction settlement), negotiation ends
with a `SignedOfferAcceptance`: the seller's signature over the buyer's
signed offer, binding — deterministically and without further
parameters — to exactly one payment or escrow-terms link:

- acceptance of a direct sale yields a `mastercoin://pay`
  `CommercePaymentLink` (`CommerceLinkKind::DirectPay`) whose amount,
  asset, and seller identity are copied field-for-field from the
  accepted offer and the listing;
- acceptance into escrow yields a `mastercoin://escrow`
  `CommercePaymentLink` (`CommerceLinkKind::EscrowTermsAdvertisement`)
  advertising the seller's proposed arbiter, timeout, and arbiter fee
  per `commerce_link.rs`.

**Critical fund-safety invariant (`commerce_link.rs`):** a
`mastercoin://escrow` URI (`EscrowTermsAdvertisement`) encodes **only**
`seller_pubkey` (`pk`), `arbiter_pubkey` (`arb`), `timeout_blocks`
(`to`), and `arbiter_fee_bps` (`fee`). It contains **NO buyer public
key, NO 2-of-3 P2SH redeem script or escrow address, and NO pre-signed
refund**, and naming an arbiter in the URI does not prove the arbiter
has agreed to arbitrate the trade. It is strictly a **proposed-terms
advertisement**, NOT an enforceable 2-of-3 escrow. A buyer MUST NEVER
send funds on the strength of a `mastercoin://escrow` advertisement
alone. Enforceable 2-of-3 escrow begins **only** after interactive
2-of-3 setup: constructing and verifying the 2-of-3 P2SH redeem script
and address from buyer, seller, and arbiter pubkeys (`multisig.rs`),
confirming arbiter acceptance/terms, and exchanging a pre-signed
`nLockTime` buyer refund transaction **before** funding (`flow.rs`).

Because the `mastercoin://pay` invoice or `mastercoin://escrow`
proposed-terms advertisement is *derived* from the signed offer and
listing by a fixed rule, a seller cannot accept an offer and then
silently substitute a different amount, asset, or proposed arbiter: any
wallet can recompute the expected link from the artifacts and refuse a
mismatch before paying directly or entering interactive 2-of-3 setup.

---

## 4. WoT-ranked search, anti-Sybil caps, and blind reviews

### 4.1 Ranked search is local

Search ranking is computed by the *client*, from the viewer's own
`WotGraph`: the viewer's trusted seeds (`add_trusted_seed`), the
`WotAttestation`s and receipts reachable from them, and the resulting
`TrustEvaluation` per seller. Mirrors serve artifacts
(`MirrorFeedPage`, default limit `DEFAULT_FEED_LIMIT = 256`); they do
not rank. Two users with different seeds correctly see different
rankings — there is no global Freebay score to game.

### 4.2 Cold-start caps

A seller with no buyer-countersigned receipts is *unverified*. Mirrors
and clients MUST apply the cold-start quota:

```
MAX_UNVERIFIED_LISTINGS_PER_SELLER = 3   (PROPOSED constant)
```

An unverified seller may have at most 3 live (non-tombstoned) listings.
The cap lifts progressively as countersigned receipts accumulate. This
makes throwaway-seller spam cost a fresh identity per 3 listings while
imposing no cost or permission on a seller who actually completes
trades.

### 4.3 Retaliation-proof blind-Schnorr reviews

Reviews use the blind-signature machinery already in `wot.rs`
(`BlindReviewToken`, `AnonymousReview`), which is distinct from
`BlindedTradeProof` (the separate counterparty-signed trade receipt
commitment):

1. **Cryptographic binding & single-use nonce guard.** On completed
   settlement, the buyer prepares a blinded challenge
   (`BlindReviewToken::prepare_blind_request`) over
   `blind_review_token_digest`, which hashes
   `(issuer_pubkey, subject_pubkey, subject_role, token_id,
   reviewer_ephemeral_pubkey)` under the tagged hash domain
   `"Mastercoin/WotBlindReviewToken/v1"` — not a `BlindedTradeProof`.
   The issuer (an independent escrow arbiter or the seller) signs the
   blinded challenge without learning `token_id` or
   `reviewer_ephemeral_pubkey`. Issuers MUST use
   `BlindReviewToken::issue_blind_signature_guarded` backed by
   `SingleUseStore`, which burns each nonce point `R = k * G` before
   signing; reusing a blind-Schnorr nonce across two challenges leaks
   the issuer's private key.
2. **Unblinding & `WotGraph::evaluate()` self-issued token rule.** The
   buyer unblinds the token (`BlindReviewToken::finalize_unblinded`) and
   attaches it to an `AnonymousReview` signed by the throwaway
   `reviewer_ephemeral_sk`, making the published review unlinkable to
   the buyer's identity or invoice. During local scoring,
   `WotGraph::evaluate()` intentionally **excludes self-issued tokens
   (`issuer == subject`) from positive rating averages**:
   `wot_weighted_anon_reviews` and `anon_rating_avg_tenths` count
   **only** independent WoT-trusted issuers (`issuer != subject`),
   blocking sellers from self-issuing fake 5-star reviews. Self-issued
   tokens (`issuer == subject`) can **only** apply a bounded negative
   penalty (ratings `<= 2`, capped at 30 score points), preserving
   direct buyer-seller anti-retaliation for negative reviews without
   allowing self-inflation.
3. **Buyer-countersigned receipt rule.** Separate from anonymous
   reviews, a trade receipt (`BlindedTradeProof` or
   `DirectTradeReceipt`) counts toward a seller's standing only when
   signed by the *buyer* and weighted by the buyer's independent WoT
   standing (`WotGraph::evaluate()` /
   `DirectTradeReceipt::effective_buyer_weight`). A seller plus a
   sockpuppet "buyer" therefore cannot manufacture reputation: the
   sockpuppet's signature carries weight only to viewers whose WoT
   graph independently trusts the sockpuppet, because trust weight flows
   from the viewer's seeds, not from raw trade volume alone.

Because the review token is blind, neither the issuer nor the seller
can retaliate against a negative review by linking it to its author.

### 4.4 Reputation graduation: escrow as insurance, then direct pay

Per [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) §1.7.1, commerce on
Mastercoin never requires an escrow, and buyer protection graduates with
portable seller reputation:

- **Cold start (§1.7.1):** a new vendor with no prior history can
  bootstrap verifiable standing through any of three paths — (a) 2-of-3
  escrowed trades (`TradeReceipt`), (b) fulfilling free or micro-value
  samples to established buyers (`DirectTradeReceipt` with
  `TradeSettlementMode::FreeSample`), or (c) receiving explicit
  `WotAttestation` vouches from already-trusted peers. When a buyer
  uses a 2-of-3 `nLockTime` escrow (at cold start or as optional
  buyer-protection insurance via
  `TradeSettlementMode::OptionalInsuredEscrow`), the escrow locks
  **100%** of the escrowed trade value for the `nLockTime` dispute
  window, plus any market-negotiated arbiter fee (for example, `0.5%`
  as an illustrative market rate; fee sizing is explicitly left to the
  market per COMMERCE-PRIMITIVES.md §1.5, not fixed by the protocol).
- **Graduated:** a seller whose buyer-weighted receipt history clears
  the client-side trust threshold MAY be offered **0% Direct Pay** —
  a plain `mastercoin://pay` settlement
  (`TradeSettlementMode::DirectPayment`) with no escrow lock and no
  arbiter fee.

Graduation is a per-viewer, per-client decision computed from the WoT
graph; it is never a platform flag, and any buyer may insist on escrow
for any trade regardless of graduation.

---

## 5. Checkout composition

Freebay checkout is a composition of existing Mastercoin primitives.
This section names the composition; the primitives' own documents and
code govern their internals.

### 5.1 Zero-gas pay-in-anything

A buyer who holds a different asset than the listing price settles via
`mastercoin-swap` (atomic swap into the priced asset) with the swap's
Bitcoin-side fee sponsored via `mastercoin-sponsor` (anyone-can-pay,
custody-free sponsorship), so the buyer needs no BTC "gas" balance of
their own to complete a purchase. Where privacy is wanted, the swap
output can route through the shielded PQ batcher (`mastercoin-shielded`
+ `mastercoin-batcher`). Sponsorship is an option offered per trade,
never a toll: an unsponsored direct payment is always valid.

### 5.2 Zero-escrow atomic digital-goods fair exchange — PROPOSED types

For digital goods, escrow is replaced by cryptography:

- `KeyCommittedPayload`: the seller chooses a secp256k1 adaptor scalar
  `k`, derives the symmetric content-encryption key `K` from `k` (e.g.,
  via domain-separated SHA-256), and publishes the encrypted payload,
  the adaptor **curve point `T = k * G`** (not `SHA-256(K)`), and a
  commitment to the plaintext hash.
- `VerifiableScalarLicense`: the license terms as a signed scalar
  artifact bound to `T = k * G` and the payload commitment.
- Payment releases `k` by ECDSA adaptor-signature fair exchange locked
  on the curve point `T = k * G`: the buyer pre-signs an adaptor payment
  signature under `T`, which the seller can only decrypt and finalize on
  chain using `k`. Once the finalized payment transaction appears, the
  buyer extracts `k` from the adaptor and final signature, derives `K`,
  and decrypts — making payment and key disclosure one atomic event.
- `DigitalGoodFraudProof`: if decrypting the committed ciphertext with
  the key derived from the extracted scalar `k` does not match the
  committed plaintext hash (or fails authentication), the buyer
  publishes a compact fraud proof — the seller's signed commitment,
  `k` (verified against `T = k * G`), and the mismatching payload —
  which any client can verify and which counts as a permanently
  negative, non-repudiable artifact against the seller.

### 5.3 Chained Type-0 milestone escrow (physical goods)

Physical-goods trades MAY chain Type-0 milestone escrows
(`subscriptions.rs`), one milestone per delivery stage, released by
`MilestoneReleaseTrigger`:

- `DoorstepQrConfirmation` — the **buyer** generates a
  `DoorstepDeliveryPair` (`delivery_point = delivery_secret * G`),
  commits `delivery_point` in the tranche schedule, and pre-signs the
  ECDSA adaptor signature for the delivery milestone release before
  handoff. At doorstep handoff (or digital sign-off), the **buyer
  displays** the domain-bound, checksummed QR
  (`mastercoin://delivery-confirm?...`) containing `delivery_secret`;
  the **seller** (or courier) scans the buyer's QR to extract
  `delivery_secret`, decrypt the buyer's pre-signed adaptor signature,
  and claim the delivery milestone tranche on-chain in one step without
  arbiter involvement. (Reversing these roles — having the seller
  generate and present `delivery_secret` in a QR for the buyer to scan —
  would be broken, because the seller would already possess
  `delivery_secret` before delivery and could decrypt the buyer's
  adaptor signature to claim the milestone tranche unilaterally without
  ever delivering the goods.)
- `CarrierOracleAttestation` — the buyer pre-signs an ECDSA adaptor
  signature under the carrier oracle's deterministic DLC anticipated
  outcome point `S = R_O + e * P_O`; once the carrier oracle publishes
  its Schnorr attestation scalar `s`, the seller unlocks the buyer's
  signature for unattended delivery.

Each milestone is independently timed out and refundable per
COMMERCE-PRIMITIVES.md §1.6, so a stalled chain refunds the un-released
milestones without touching released ones.

### 5.4 Subscriptions, order chat, receipts, and undo holds

- **Non-custodial spending-capped subscriptions.** Recurring purchases
  use a buyer-signed `SubscriptionMandate` paired with merchant-signed
  `RecurringInvoiceRequest` messages evaluated locally by the buyer's
  `SubscriptionBook` (`subscriptions.rs`): settlement is strictly a
  **non-custodial buyer-signed push** — the merchant has **zero pull
  custody** and can never pull funds unilaterally. For each billing
  period, the buyer's wallet verifies the merchant's
  `RecurringInvoiceRequest` against the per-period cap, lifetime cap,
  billing window, expiration, and mandate status before signing and
  broadcasting an on-chain Type 0 `SimpleSend` (requiring explicit user
  approval when `auto_approve_under_cap == false`). The buyer can pause,
  resume, or revoke unilaterally (emitting a signed
  `SubscriptionCancellationReceipt`), and no party custodies funds in
  between.
- **`MCE1` E2EE order chat.** Order communication (including shipping
  details) uses the `MCE1` envelope over `PrivateCommerceEnvelope`
  (`privacy.rs`: `encrypt_commerce_memo` / `decrypt_commerce_memo`,
  memo cap `MAX_COMMERCE_MEMO_BYTES = 4096`). Mirrors never see
  plaintext.
- **RFC 9162 selective-disclosure receipts.** Each completed trade
  yields a receipt committed in a `ReceiptMerkleTree`
  (`receipt_merkle.rs`, where `LEAF_CHAIN_HASH_LABEL` is
  `b"msc-chain-hash-v1\n"` — including the trailing `\n` — with leaf
  hash `SHA256(0x00 || b"msc-chain-hash-v1\n" ||
  canonical_64_lower_hex)`). For tax or warranty purposes a party
  discloses exactly one receipt with its Merkle inclusion path
  (`inclusion_path` / `verify_inclusion_path`) in the RFC 9162 §2.1
  style — proving that one trade without revealing any other. Where L1
  witness anchoring is desired, `record_contract.rs` binds RFC 9162
  roots to Bitcoin L1 `DCAN` (`MSC_TYPE_ANYDATA = 200`) anchors under
  `RECORD_CONTRACT_DCAN_PROFILE = "mastercoin-record-contract/v1"`.
- **Undo holds today vs future L1 reversible sends.** On Omni Core
  v0.12.0.1 today (with **zero L1 consensus changes**), a buyer can
  only get either a local wallet-level delayed-broadcast "Undo" UX
  window (cancelling before broadcast) or the convention-variant 2-of-3
  `nLockTime` escrow approximation described in
  COMMERCE-PRIMITIVES.md §2.6. True L1 protocol-enforced reversible
  sends (`PENDING_REVERSIBLE` balance state with on-chain clawback
  under COMMERCE-PRIMITIVES.md §2) do **not** exist on Omni Core
  v0.12.0.1 today; per COMMERCE-PRIMITIVES.md §2.6 (Fork 2a), they
  explicitly require a future L1 consensus transaction type gated behind
  `NEVER_ACTIVATED_BLOCK` in `src/omnicore/rules.cpp` and a separate
  activation decision. If and when such an L1 primitive is activated in
  the future, Freebay Direct Pay MAY optionally compose with it; until
  then, wallets MUST NOT present a broadcast Type 0 Simple Send as
  reversible.

---

## 6. Mirror operation

Today, `WotMirrorServer` (`wot_mirror.rs`) binds strictly to loopback
(`127.0.0.1` / `::1`) and serves plain HTTP/1.1 (`GET /wot/feed`,
`POST /wot/submit`) for signed WoT artifacts only (`IdentityCard`,
`WotAttestation`, `BlindedTradeProof`, `AnonymousReview`), designed to
be exposed publicly via a Tor `HiddenServicePort`.

A Freebay mirror extends `WotMirrorServer` with two **PROPOSED**
capabilities:

1. **Freebay listing/state-update/tombstone ingestion — PROPOSED:**
   extending the feed store and validation pipeline to accept, verify,
   and serve signed Freebay listings, monotonic state updates,
   tombstones, and auction bids alongside WoT artifacts.
2. **Clearnet reverse-proxy TLS — PROPOSED:** fronting the
   loopback-bound `WotMirrorServer` with an external HTTPS reverse proxy
   when an operator chooses to serve clearnet clients in addition to a
   Tor `.onion` service from the same store.

Mirror limits already in code apply: `MAX_MIRROR_FEED_ITEMS = 16_384`,
`MAX_MIRROR_ITEMS_PER_SIGNER = 64`,
`MAX_MIRROR_FEED_FILE_BYTES = 32 MiB`, with revocation reserve
`MIRROR_REVOCATION_RESERVE = 2_048`. A mirror MUST NOT alter artifacts,
MUST apply the monotonicity rule of §2.2, and MAY apply its own
additional editorial policy (e.g. refusing categories) — which affects
only what that mirror serves, never artifact validity.

---

## 7. What this spec does not do

- **No L1 consensus changes required for Freebay.** Everything in
  Freebay that runs on Omni Core v0.12.0.1 today — listings, auctions,
  WoT discovery, `mastercoin://pay`, interactive 2-of-3 `nLockTime`
  escrow, chained milestone escrow, non-custodial subscriptions, and
  selective-disclosure receipts — ships entirely at the application
  layer with zero new Omni transaction types and zero activation.
  (True L1 reversible sends from COMMERCE-PRIMITIVES.md §2 are
  explicitly out of v0.12.0.1 scope and require a separate future L1
  consensus transaction type gated behind `NEVER_ACTIVATED_BLOCK` per
  COMMERCE-PRIMITIVES.md §2.6.)
- No global reputation score, no platform token requirement, no
  listing or settlement fee to any Freebay component.
- No custody: at no point does Freebay, a mirror, or a sponsor hold
  buyer or seller funds.

## 8. Open questions

1. Exact `EXTENSION_WINDOW` and `MAX_AUCTION_EXTENSIONS` defaults and
   the block-height estimation rule under fee spikes (§3.2).
2. Whether `MAX_UNVERIFIED_LISTINGS_PER_SELLER` should scale with
   receipt *value* as well as count (§4.2).
3. Fraud-proof size bounds for large digital goods (§5.2) — hash-chain
   sampling vs full-payload publication.
