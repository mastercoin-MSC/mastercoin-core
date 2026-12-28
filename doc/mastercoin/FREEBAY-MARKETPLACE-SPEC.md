# Freebay — P2P Marketplace Protocol Specification

**Status:** Specification draft (job 20261227-1424). Refs #70, #806.
**Scope:** This document specifies the Freebay peer-to-peer marketplace
protocol: portable signed listings, UTXO-backed auctions and best-offer
negotiation, web-of-trust ranked discovery, and checkout composition.
Freebay is an application-layer protocol. It requires **zero L1 consensus
changes**: every on-chain action it uses is an ordinary Omni Core
v0.12.0.1 transaction or an ordinary Bitcoin transaction, and every
marketplace object (listing, offer, review, tombstone) is an off-chain
signed artifact that any mirror can carry and any client can verify.

**Grounding.** Where this spec names an existing type, that type exists
in the tree today: `CommercePaymentLink` (`mastercoin://pay` and
`mastercoin://escrow`, `rust/crates/mastercoin-escrow/src/commerce_link.rs`),
the web-of-trust store (`wot.rs`: `IdentityCard`, `WotAttestation`,
`BlindedTradeProof`, `BlindReviewToken`, `AnonymousReview`, `WotGraph`),
the mirror feed (`wot_mirror.rs`: `WotMirrorServer`, `MirrorFeedPage`),
commerce privacy (`privacy.rs`: `PrivateEscrowSession`,
`PrivateCommerceEnvelope`), selective-disclosure receipts
(`receipt_merkle.rs`: `ReceiptMerkleTree`), and milestone escrow triggers
(`subscriptions.rs`: `MilestoneReleaseTrigger`). Types introduced by
this spec are marked **PROPOSED** and do not exist yet. The escrow and
reversible-send semantics this spec composes with are specified in
[COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md); the base layer is
specified in [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md).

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
  seller-signed object (§2). It can be carried by any mirror — clearnet
  HTTP mirrors and Tor `.onion` mirrors running `WotMirrorServer`
  (`wot_mirror.rs`) — and verified by any client without trusting the
  mirror. Delisting by one mirror is a local editorial act, not a
  protocol event; the artifact remains valid everywhere else.
- **Reputation is portable.** Reviews and trade receipts are
  buyer/seller-signed artifacts in the WoT store (§4). A seller carries
  their history to any client or mirror by exporting the signed objects
  that reference their key.
- **There is no platform cut to extract.** Settlement is a direct
  `mastercoin://pay` payment or a 2-of-3 escrow the parties choose
  (§3, §5). No Freebay component sits in the payment path.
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
- **Malicious buyer:** can grief with unpaid winning bids (the bid is
  UTXO-backed, §3.1 — griefing locks the buyer's own funds), or attempt
  retaliatory reviews (reviews require a blinded trade proof, §4.3).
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

All Freebay signatures use injective, domain-separated binary preimages.
The preimage for a listing (and, with its own tag, for a state update,
offer, or acceptance) is:

```
preimage = tag ‖ len(field_1) ‖ field_1 ‖ len(field_2) ‖ field_2 ‖ …
tag      = "freebay/listing/v1" | "freebay/state/v1" |
           "freebay/offer/v1"   | "freebay/accept/v1"
```

Every field is length-prefixed; fields appear in the fixed order of
their defining table; integers are fixed-width big-endian. No two
distinct artifacts of any Freebay type can share a preimage, and no
Freebay preimage can collide with a `CommercePaymentLink`, WoT, or
receipt preimage, because the tag differs. Signature scheme is the
seller key's native scheme as used by `IdentityCard::create_signed`.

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
is backed by a real, unspent UTXO** the bidder controls:

- A bid is a signed offer (§3.3) naming a specific UTXO outpoint whose
  value is at least the bid amount. A mirror or client verifies the
  outpoint exists and is unspent before ranking the bid.
- An outbid bidder's UTXO is released by protocol rule (the bid simply
  lapses); there is nothing to refund because nothing was spent.
- The winning bid settles through §3.3 acceptance. A winner who refuses
  to settle has burned their own time and revealed their outpoint, and
  the seller MAY accept the next-highest bid; repeated non-settlement
  is negative evidence any client can compute from the signed record.

### 3.2 Anti-shill and anti-sniping rules

- **Seller self-bid prohibition.** A bid signed by the seller's key, or
  naming a UTXO whose spending key is the seller's listing key, is
  invalid and MUST be rejected by mirrors and clients.
- **Anti-sniping extension.** A bid placed within the final
  `EXTENSION_WINDOW` (default 10 minutes of wall-clock by block-height
  estimate, specified per listing) extends the auction end by
  `EXTENSION_WINDOW`. Extensions are unbounded in count but each
  requires a strictly higher, UTXO-backed bid, so extension griefing
  costs the griefer locked capital.
- **Deterministic winner.** The winner is the highest valid bid at the
  (possibly extended) end height; ties break by lowest bid preimage
  hash. Every client computing over the same artifact set reaches the
  same winner.

### 3.3 Best-offer and `SignedOfferAcceptance` — PROPOSED

In `BEST_OFFER` mode (and for auction settlement), negotiation ends
with a `SignedOfferAcceptance`: the seller's signature over the buyer's
signed offer, binding — deterministically and without further
parameters — to exactly one payment instruction:

- acceptance of a direct sale yields a `mastercoin://pay`
  `CommercePaymentLink` whose amount, asset, and recipient are copied
  field-for-field from the accepted offer and the listing;
- acceptance into escrow yields a `mastercoin://escrow`
  `CommercePaymentLink` naming the 2-of-3 participants per
  COMMERCE-PRIMITIVES.md §1.

Because the link is *derived* from the signed offer and listing by a
fixed rule, a seller cannot accept an offer and then substitute a
different amount or recipient: any wallet can recompute the expected
link from the artifacts and refuse a mismatch.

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
(`BlindReviewToken`, `BlindedTradeProof`, `AnonymousReview`):

1. On completed settlement, the seller issues a blind-signed review
   token against the trade's `BlindedTradeProof`. The seller signs a
   blinded token and learns nothing about the token's final form.
2. The buyer unblinds the token (`finalize_unblinded`) and attaches it
   to an `AnonymousReview`. Anyone can verify the review is backed by
   a real completed trade; nobody — including the seller — can link
   the review to the buyer.
3. **Buyer-countersigned receipt rule.** A trade counts toward a
   seller's reputation only if its receipt is countersigned by the
   *buyer*. A seller plus a sockpuppet "buyer" therefore cannot
   manufacture reputation: the sockpuppet's countersignature is only
   worth anything to viewers whose WoT graph independently trusts the
   sockpuppet, and a `(seller + sockpuppet_agent)` pair cannot fake
   the weight of a genuinely trusted whale buyer, because trust weight
   flows from the viewer's seeds, not from trade volume alone.

Because the review token is blind, a seller cannot retaliate against a
negative review by identifying its author — the unlinkability is the
retaliation protection.

### 4.4 Reputation graduation: escrow as insurance, then direct pay

Per COMMERCE-PRIMITIVES.md §1.7.1, buyer protection graduates with
seller reputation:

- **Cold start:** trades settle in 2-of-3 escrow with a Buyer
  Protection hold of `+0.5%` of trade value locked for the
  `nLockTime` dispute window (the 2-of-3 `nLockTime` hold).
- **Graduated:** a seller whose countersigned-receipt history clears
  the client-side trust threshold MAY be offered **0% Direct Pay** —
  a plain `mastercoin://pay` settlement with no escrow and no hold.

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

- `KeyCommittedPayload`: the seller publishes the good encrypted under
  a key `K`, together with a commitment `SHA-256(K)` and a commitment
  to the plaintext hash.
- `VerifiableScalarLicense`: the license terms as a signed scalar
  artifact bound to the payload commitment.
- Payment releases `K` by adaptor-signature fair exchange: the buyer's
  payment signature is only completable with knowledge of `K`, so
  paying and learning the key are the same atomic event.
- `DigitalGoodFraudProof`: if the decrypted payload does not hash to
  the committed plaintext hash, the buyer publishes a compact fraud
  proof — the commitment, `K`, and the mismatching payload — which any
  client can verify and which counts as a permanently negative,
  non-repudiable artifact against the seller.

### 5.3 Chained Type-0 milestone escrow (physical goods)

Physical-goods trades MAY chain Type-0 milestone escrows
(`subscriptions.rs`), one milestone per delivery stage, released by
`MilestoneReleaseTrigger`:

- `DoorstepQrConfirmation` — the buyer scans a QR presented at the
  doorstep, completing the adaptor signature that releases the
  delivery milestone.
- `CarrierOracleAttestation` — a carrier oracle's attestation of a
  delivery scan completes the release adaptor instead, for
  unattended delivery.

Each milestone is independently timed out and refundable per
COMMERCE-PRIMITIVES.md §1.6, so a stalled chain refunds the un-released
milestones without touching released ones.

### 5.4 Subscriptions, order chat, receipts, and undo holds

- **Non-custodial spending-capped subscriptions.** Recurring purchases
  use a buyer-signed mandate with a hard per-period spending cap
  (`subscriptions.rs`); the seller can pull at most the cap, the buyer
  can revoke unilaterally, and no party custodies funds in between.
- **`MCE1` E2EE order chat.** Order communication (including shipping
  details) uses the `MCE1` envelope over `PrivateCommerceEnvelope`
  (`privacy.rs`: `encrypt_commerce_memo` / `decrypt_commerce_memo`,
  memo cap `MAX_COMMERCE_MEMO_BYTES = 4096`). Mirrors never see
  plaintext.
- **RFC 9162 selective-disclosure receipts.** Each completed trade
  yields a receipt committed in a `ReceiptMerkleTree`
  (`receipt_merkle.rs`, chain-hash label `msc-chain-hash-v1`). For tax
  or warranty purposes a party discloses exactly one receipt with its
  Merkle inclusion path (`inclusion_path` / `verify_inclusion_path`)
  in the RFC 9162 style — proving that one trade without revealing
  any other.
- **Reversible Undo Holds.** A Direct Pay payment MAY be sent as a
  reversible send under COMMERCE-PRIMITIVES.md §2, giving the buyer
  the Undo Hold window (clawback before finalisation) as a lighter
  alternative to full escrow for mid-trust trades.

---

## 6. Mirror operation

A Freebay mirror is a `WotMirrorServer` (`wot_mirror.rs`) serving the
signed artifact feed over clearnet HTTPS and/or a Tor `.onion` service
from the same store. Mirror limits already in code apply:
`MAX_MIRROR_FEED_ITEMS = 16_384`, `MAX_MIRROR_ITEMS_PER_SIGNER = 64`,
`MAX_MIRROR_FEED_FILE_BYTES = 32 MiB`, with revocation reserve
`MIRROR_REVOCATION_RESERVE = 2_048`. A mirror MUST NOT alter artifacts,
MUST apply the monotonicity rule of §2.2, and MAY apply its own
additional editorial policy (e.g. refusing categories) — which affects
only what that mirror serves, never artifact validity.

---

## 7. What this spec does not do

- No L1 consensus changes, no new Omni transaction types, no
  activation. Anything here can ship — or not — entirely at the
  application layer.
- No global reputation score, no platform token requirement, no
  listing or settlement fee to any Freebay component.
- No custody: at no point does Freebay, a mirror, or a sponsor hold
  buyer or seller funds.

## 8. Open questions

1. Exact `EXTENSION_WINDOW` default and its block-height estimation
   rule under fee spikes (§3.2).
2. Whether `MAX_UNVERIFIED_LISTINGS_PER_SELLER` should scale with
   receipt *value* as well as count (§4.2).
3. Fraud-proof size bounds for large digital goods (§5.2) — hash-chain
   sampling vs full-payload publication.
