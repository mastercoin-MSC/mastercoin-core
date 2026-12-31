# Federated Commerce Discovery — Federated Indexing Without a Platform

**Status:** PROPOSED specification, v1 draft. Refs #70, #806.
**Scope:** This document specifies how Mastercoin commerce is *found* at
global scale — merchant self-publishing, sharded indexing by untrusted
competing relays, and local cryptographic verification by the buyer's
wallet — without a central marketplace, a global peer-to-peer (P2P)
listing flood, or any change to Omni Core v0.12.0.1 consensus.
Everything in §§2–6 that is new is marked **PROPOSED / v1** and does not
exist in the tree today. Everything not so marked is grounded in merged
code on `main`, cited by module and symbol so a reader can check it.

**Grounding (existing code, verbatim).**

- Signed portable listings and tombstones:
  `SignedFreebayListing`, `FreebayListingKind` (`BuyItNow`,
  `AtomicDigitalDownload`, `MilestoneCustomService`, `EnglishAuction`),
  `SignedListingStateUpdate` with `ListingLifecycleState` (`Active`,
  `SoldOut`, `Delisted`), `FreebaySearchQuery`,
  `RankedFreebayListing`, and the local `FreebayDirectory`
  (`ingest_listing`, `apply_state_update`, `search`) in
  `rust/crates/mastercoin-escrow/src/freebay.rs`. Domains include
  `FREEBAY_LISTING_DOMAIN = b"Mastercoin:FreebayListing:v1\0"` and
  `FREEBAY_LISTING_UPDATE_DOMAIN = b"Mastercoin:FreebayListingUpdate:v1\0"`;
  bounds include `FREEBAY_VERSION_V1 = 1`,
  `MAX_LISTING_TTL_SECS = 90 * 86_400`, and `MAX_CLOCK_SKEW_SECS = 300`.
- Canonical product identity and ad-free comparison:
  `CanonicalProductCode` (`Gtin14`, `Isbn13`, `Mpn`, `SpecDigest`),
  `compute_canonical_sku_id`, `CanonicalProductCard`,
  `UniversalOfferQuote`, `UniversalProductIndex` (`register_product`,
  `upsert_offer`, `compare_offers`), and `ComparisonSortMode` in
  `rust/crates/mastercoin-escrow/src/universal_shopping.rs`, under
  `UNIVERSAL_SKU_DOMAIN = b"Mastercoin/UniversalSku/v1\0"` and
  `UNIVERSAL_OFFER_DOMAIN = b"Mastercoin/UniversalOffer/v1\0"`, with
  `MAX_OFFERS_PER_SKU = 256` and `MAX_OFFERS_PER_SELLER_PER_SKU = 4`.
- Fulfilment, geography, and curator splits:
  `SignedFulfillmentHubProfile` (`geohash`, `origin_zip3`,
  `zone1_2_zip3_prefixes`), `RegionalStockAttestation`,
  `SignedCuratorEndorsement` (`referral_fee_bps`), and
  `ShipmentSlaLedger::claim_curator_split` in
  `rust/crates/mastercoin-escrow/src/fulfillment_routing.rs`, with
  `MAX_CURATOR_FEE_BPS = 500` and `MAX_HUB_CLOCK_SKEW_SECS = 300`.
- Property listings: `SignedMlsListing` (`revision`, `geohash`,
  `dossier_dcan_root`), `MlsListingStatus` (`ComingSoon`, `Active`,
  `PendingUnderContract`, `Closed`, `Withdrawn`, `Expired`),
  `SignedMlsListingStatusUpdate`, `PROPERTY_DOSSIER_DCAN_PROFILE`, and
  `MLS_DCAN_PROFILE` in
  `rust/crates/mastercoin-escrow/src/property_mls.rs`, with
  `MAX_MLS_LISTING_TTL_SECS = 365 * 86_400`.
- Checkout links: `CommercePaymentLink` and `CommerceLinkKind`
  (`DirectPay` for `mastercoin://pay`, `EscrowTermsAdvertisement` for
  `mastercoin://escrow`) in
  `rust/crates/mastercoin-escrow/src/commerce_link.rs`. A
  `mastercoin://escrow` link is only a seller-signed advertisement of
  proposed terms; it does not itself create an escrow, lock funds, or
  carry a pre-signed refund.
- Web of Trust: `IdentityCard`, `WotAttestation`, `BlindedTradeProof`,
  `BlindReviewToken`, `AnonymousReview`, `WotGraph::evaluate`,
  `TrustEvaluation`, and `TrustVerdict` (`Trusted`, `Cautious`,
  `Untrusted`, `Revoked`) in `rust/crates/mastercoin-escrow/src/wot.rs`.
- Receipt Merkle trees and L1 anchors: `ReceiptMerkleTree`,
  `leaf_hash_bytes`, `leaf_hash`, `node_hash`, `verify_inclusion_path`,
  and `LEAF_CHAIN_HASH_LABEL = b"msc-chain-hash-v1\n"` in
  `rust/crates/mastercoin-escrow/src/receipt_merkle.rs`; the 65-byte
  Bitcoin L1 `DCAN` anchor (`MSC_TYPE_ANYDATA = 200`) that
  `property_mls.rs` seals via `PropertyDossier::seal_l1_dcan_anchor`
  (for property dossiers) and `OpenMlsRegistry::seal_mls_l1_dcan_anchor`
  (for MLS registries), and pins with
  `decode_property_dossier_dcan_anchor` /
  `decode_mls_dcan_anchor`.
- Optional MSC badge tiers: `MscTier` and `verify_l1_msc_badge` in
  `rust/crates/mastercoin-badge/src/tiers.rs` and
  `rust/crates/mastercoin-badge/src/l1_badge.rs`. These are opt-in
  today and play no part in `FreebayDirectory::search` ranking.

Related specifications: [FREEBAY-MARKETPLACE-SPEC.md](FREEBAY-MARKETPLACE-SPEC.md),
[COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md), and
[MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md).

**Culture constraint.** Discovery charges no platform cut, ever. There
is no protocol fee for publishing, indexing, or being found, no listing
fee, and no paid or promoted result slot in any ranking defined here.
The only compensated discovery-adjacent role is an optional curator
referral that a buyer and seller have themselves chosen, paid only
after a clean return window (§3.3, §5). Any use of MSC in discovery is
an option, never a requirement (§5.2).

---

## 1. Architecture Overview

### 1.1 Why naive global P2P sync fails at trillion-item scale

The obvious decentralised design — every wallet and relay replicates
every listing, in the manner of a global gossip or flood-fill network —
does not scale, for reasons that are arithmetic rather than ideological:

1. **Storage and bandwidth grow with the global catalogue, not with
   local interest.** At `10^12` items, even a compact 1 KiB signed
   listing is a petabyte before indexes, media references, and state
   updates. No buyer wallet, and few relays, can hold or sync that, so
   "everyone replicates everything" quietly becomes "only a few large
   operators replicate everything" — a centralised platform rebuilt
   from gossip, with worse consistency.
2. **Update churn dominates.** Listings are not write-once: prices,
   quantities, `SoldOut` and `Delisted` tombstones, and expiries arrive
   continuously. Global replication pays the global write rate at every
   node, so the busiest marketplace traffic is carried by nodes that
   will never transact in those categories or regions.
3. **Unbounded ingest is a Sybil invitation.** A relay that must accept
   everything cannot apply local admission rules at ingest scale. The
   existing code already assumes the opposite: `FreebayDirectory` is
   deliberately bounded (`MAX_DIRECTORY_LISTINGS = 4_096`, §5.1) and
   ranks locally by Web of Trust rather than pretending to be a global
   database.
4. **Search cannot be an afterthought.** A replicated pile of signed
   blobs still needs inverted indexes over title, category, geography,
   and product code. Rebuilding identical trillion-item indexes at
   every node duplicates the most expensive part of a search engine
   everywhere, while agreeing on ranking across nodes reintroduces a
   global ranking authority — and with it, paid placement.

The conclusion is not that discovery must be centralised. It is that
*publishing*, *indexing*, and *verification* are different jobs with
different trust and scale properties, and conflating them into one
replicated database is what fails.

### 1.2 Three separated layers

This specification separates the three jobs:

1. **Publishing (merchant-sovereign, §2).** A merchant publishes one
   signed catalogue at one canonical origin it controls —
   `/.well-known/mastercoin-catalog.json` (**PROPOSED / v1**) — and
   mirrors may copy it. The merchant's secp256k1 key, not the host,
   is the authority: a mirror serving a stale or altered catalogue
   serves bytes that either fail signature verification or are
   provably superseded by a higher revision.
2. **Sharded indexing (untrusted, competing, §3–§4).** Independent
   search relays — including relays operated by AI shopping agents
   acting under an owner-signed `AgentShoppingMandate` (existing, in
   `universal_shopping.rs`) — crawl origins, index only the shards
   they choose to cover, and answer queries. Relays are *untrusted*:
   a relay response is a transport hint, never evidence. Competition
   is on coverage, latency, and honesty, because §4 makes dishonesty
   locally detectable and §4.4 makes it locally punishable without any
   global arbiter.
3. **Local cryptographic verification (buyer wallet, §4).** The
   buyer's wallet takes the top-K candidate hits, re-verifies every
   signature, expiry, and query constraint itself, checks the seller
   against its own local `WotGraph`, and — where a listing claims an
   anchored dossier or registry root — checks the RFC 9162 inclusion
   proof against the Bitcoin L1 `DCAN` anchor. A relay therefore
   cannot sell rank, forge a price, or resurrect a sold item: it can
   only *omit*, and §4.3–§4.4 make omission from one relay harmless
   and omission by all of a buyer's relays visible as disagreement.

**PROPOSED / v1 performance target (not a measured claim):** local
verification of a top-K page (K ≤ 32) — K secp256k1 verifications plus
field, expiry, WoT, and optional Merkle-path checks over already
fetched bytes — completes in approximately 5 ms on a desktop wallet.
This is a design budget for implementers to measure against, not a
benchmark result recorded in this repository.

### 1.3 Why this scales, and what it costs

Publishing is O(catalogue) at the merchant and O(1) per mirror.
Indexing is sharded by the 4-key space of §3, so a relay holds only
the cells, regions, categories, and GTIN buckets it covers, and the
global index is the union of competing partial indexes rather than
one replicated whole. Verification is O(K) at the only party whose
trust matters — the buyer. Total system storage can therefore grow
toward trillions of items while no single participant — merchant,
relay, or wallet — stores, syncs, or indexes more than its chosen
slice plus a top-K working set.

Two numbers do not scale because they are fixed at zero by
construction: the platform rent is `0%` (no component in the
publishing, indexing, or verification path takes a cut of a sale;
settlement remains the direct `mastercoin://pay` payment or the
parties' own escrow as in `commerce_link.rs`), and paid ad slots are
`0` (neither `FreebayDirectory::search` nor
`UniversalProductIndex::compare_offers` has a promoted-placement
input, and §3.3 forbids introducing one at the relay layer).

---

## 2. Merchant Self-Publishing Standard

All of §2 except the cited existing types is **PROPOSED / v1**.

### 2.1 Canonical origin rules

**PROPOSED / v1 — `CatalogOrigin`.** A merchant catalogue has exactly
one canonical origin, which is either:

- an HTTPS origin, `https://<host>[:<port>]`, with a valid WebPKI
  certificate for `<host>`; or
- a Tor v3 onion service, `http://<stem>.onion:<port>`, where `<stem>`
  is exactly 56 characters of lowercase `a-z2-7`. This is the same
  shape the existing `is_valid_v3_onion_ep` check enforces for
  `CommercePaymentLink.private_onion` in `commerce_link.rs` (56-char
  stem, canonical decimal non-zero `u16` port), reused here so a
  catalogue origin and a commerce-link endpoint cannot disagree about
  what a valid v3 onion endpoint is.

The catalogue document is fetched from exactly
`<origin>/.well-known/mastercoin-catalog.json` (or, for chunked
catalogues exceeding `50_000` entries as defined in §2.2–§2.3, from
same-origin sub-manifest paths under
`<origin>/.well-known/mastercoin-catalog/<shard>.json`). The following
are prohibited, and a crawler or wallet MUST reject or refuse to follow
them:

- Any other scheme (`http:` on clearnet, `ftp:`, `file:`, `data:`,
  `javascript:`), any userinfo (`user@host`), any fragment, raw IP
  literals (IPv4 or bracketed IPv6 hosts), non-public TLDs (`.local`,
  `.internal`, `.lan`, `.home.arpa`, `.localhost`), and any origin that
  differs from the origin named inside the signed manifest (§2.2) —
  the signed origin wins; a mirror may *serve* the bytes but may not
  *redefine* the origin.
- Redirects that change origin, downgrade HTTPS to HTTP, or move
  between clearnet and onion forms. A same-origin redirect to the
  canonical `/.well-known/` path is the only permitted redirect.
- **SSRF surface (crawler-side, PROPOSED / v1):** a catalogue is a
  list of signed objects and content hashes, never a list of URLs to
  fetch. Existing listings already follow this rule — media is carried
  as `media_sha256s: Vec<[u8; 32]>` hashes in `SignedFreebayListing`,
  not as fetchable links. A crawler MUST NOT fetch any URL extracted
  from catalogue entry content, MUST reject raw IP literals and
  non-public TLDs (`.local`, `.internal`, `.lan`, `.home.arpa`,
  `.localhost`), MUST refuse origins that resolve to loopback,
  RFC 1918, CGNAT (`100.64.0.0/10`), link-local, IPv6 ULA (`fc00::/7`),
  IPv4-mapped IPv6 (`::ffff:0:0/96`), multicast, or unspecified
  addresses (including via DNS rebinding: resolve once, pin the answer
  for the fetch, and re-validate any redirect target identically), MUST
  cap response size and fetch time, and MUST fetch onion origins only
  through its Tor client, never by resolving `.onion` through clearnet
  DNS. Merchant origins are the only hosts a crawler contacts; a
  catalogue cannot nominate third-party hosts.

Mirrors (HTTP caches, relay-operated copies, IPFS-style content
stores) are explicitly permitted and explicitly untrusted: a mirror
is a byte source, and §2.2 makes byte provenance irrelevant to
validity.

### 2.2 `SignedCatalogManifest` (PROPOSED / v1)

**PROPOSED / v1.** A catalogue is a JSON document whose header is a
`SignedCatalogManifest` and whose body is a list of entries, each of
which is an existing signed object (a `SignedFreebayListing` with its
`SignedListingStateUpdate` chain, a `UniversalOfferQuote` against a
`CanonicalProductCard`, a `SignedMlsListing` with its
`SignedMlsListingStatusUpdate` chain, or a `RegionalStockAttestation`)
serialised in that object's existing canonical form. Discovery v1
defines no new listing format.

| Field (PROPOSED / v1) | Rule |
|---|---|
| `version` | Must be `1` |
| `merchant_pubkey` | 33-byte compressed secp256k1 key; signs the manifest |
| `origin` | Canonical origin (§2.1); must equal the fetch origin or a declared mirror source origin |
| `revision` | Monotonic, `revision >= 1`; every republication increments it |
| `issued_at_unix` | `> 0`; not more than 300 s in the future at verification time |
| `expires_at_unix` | `> issued_at_unix`; TTL cap `<= DISCOVERY_MAX_MANIFEST_TTL_SECS` (§2.4) |
| `entry_count` | Exact number of entries in the body: `1 <= entry_count <= 50_000` (`MAX_WITNESS_PREFIX_ENTRIES`) for any single unmodified `ReceiptMerkleTree` manifest (§2.3); empty catalogues use withdrawal/tombstone or an explicit `entry_count == 0` sentinel outside `ReceiptMerkleTree`; catalogues above `50_000` entries split across chunked sub-manifests under `/.well-known/mastercoin-catalog/<shard>.json` |
| `catalog_merkle_root` | 32-byte RFC 9162 root over the entry leaves (§2.3) when `1 <= entry_count <= 50_000`, or the explicit `[0u8; 32]` sentinel when `entry_count == 0` (outside `ReceiptMerkleTree`), lowercase hex in JSON |
| `prev_manifest_digest` | Digest of the `revision - 1` manifest, or zero at `revision == 1` |
| `network` | `mainnet`, `signet`, or `regtest` |
| `signature` | secp256k1 ECDSA over the manifest signing digest |

**PROPOSED / v1** signing digest: SHA-256 over
`b"Mastercoin/CatalogManifest/v1\0"` followed by every field above
except `signature`, in the order listed, using the length-prefixed
string and big-endian integer encoding style of the existing modules.
The domain string is new and is not any existing module's domain.

Rules a verifier MUST apply, all **PROPOSED / v1** unless noted:

1. Signature verifies under `merchant_pubkey`, and every entry's own
   existing signature verifies under its own seller key (for example
   `SignedFreebayListing::verify(now_unix)` or
   `SignedMlsListing::verify()`, which already exist).
2. Where an entry names a different seller than `merchant_pubkey`
   (a multi-seller storefront), the manifest signature is a
   *carriage* assertion only; price and terms authority remains the
   entry's own signer. A wallet MUST NOT treat the manifest signer as
   the seller of someone else's listing.
3. `revision` is strictly greater than any previously accepted
   revision for `(merchant_pubkey, origin)`; an equal revision with
   different bytes is equivocation evidence (§4.4), and a lower
   revision is stale and dropped.
4. `entry_count` matches the body length and satisfies the §2.3 bounds
   (`1 <= entry_count <= 50_000`, or the explicit `entry_count == 0`
   with `catalog_merkle_root == [0u8; 32]` empty-catalogue sentinel
   outside `ReceiptMerkleTree`), and when `entry_count >= 1` the
   recomputed §2.3 root equals `catalog_merkle_root`; any mismatch or
   out-of-bounds count invalidates the whole manifest, not just one
   entry, because a partial catalogue must never be silently
   searchable.
5. No entry is expired at fetch time under its own existing TTL
   rules; expired entries make the manifest non-conformant rather
   than extending by one second at the crawler's discretion.

### 2.3 Merkle commitment over catalogue entries

The manifest root reuses the existing `ReceiptMerkleTree`
construction from `receipt_merkle.rs` without modification, including
its strict size invariant (`MAX_WITNESS_PREFIX_ENTRIES = 50_000`):
`ReceiptMerkleTree::from_chain_hashes`,
`ReceiptMerkleTree::from_leaf_hashes`, and `verify_inclusion_path`
all require `1 <= entry_count <= 50_000` and fail closed with
`ReceiptProofError::InvalidTreeSize` for `0` or `> 50_000`.

- **Single-manifest cardinality bound:** every single unmodified
  `ReceiptMerkleTree` manifest MUST satisfy
  `1 <= entry_count <= 50_000` (`MAX_WITNESS_PREFIX_ENTRIES`).
- **Catalogues exceeding 50,000 items (PROPOSED / v1):** merchants
  carrying more than `50_000` entries partition their inventory into
  chunked sub-manifests published under
  `/.well-known/mastercoin-catalog/<shard>.json`, each signed as its
  own `SignedCatalogManifest` whose unmodified `ReceiptMerkleTree`
  holds `1 <= entry_count <= 50_000` entries.
- **Empty catalogues (PROPOSED / v1):** because `ReceiptMerkleTree`
  and `verify_inclusion_path` reject `count == 0`, an empty catalogue
  is represented either by withdrawing/tombstoning prior listings or
  by an explicit `entry_count == 0` / `catalog_merkle_root == [0u8; 32]`
  sentinel handled strictly outside `ReceiptMerkleTree` (no inclusion
  proof is ever valid for an `entry_count == 0` manifest).
- Each entry's leaf input is a 32-byte entry digest (**PROPOSED / v1**:
  SHA-256 over the entry's canonical serialised bytes, domain-tagged
  per entry type by that type's existing signing domain, for example
  `FREEBAY_LISTING_DOMAIN` for a `SignedFreebayListing`).
- The leaf hash is `leaf_hash_bytes` exactly as merged:
  `SHA256(0x00 || b"msc-chain-hash-v1\n" || canonical_64_lower_hex)`,
  where the leaf input is encoded as 64 lowercase ASCII hex characters
  (64 bytes) — `parse_canonical_lower_hex_32` rejects anything that
  is not exactly 64 characters of `0-9a-f`, so uppercase or padded
  encodings are malformed, never normalised.
- Internal nodes are `node_hash = SHA256(0x01 || left[32] || right[32])`,
  and the tree is the ordered, non-padded RFC 9162 §2.1 tree whose
  left split is the largest power of two strictly less than the entry
  count (`receipt_merkle_split`), strictly enforcing
  `1 <= entry_count <= 50_000` (`MAX_WITNESS_PREFIX_ENTRIES`).

A wallet that has pinned a non-empty manifest root (`1 <= entry_count <= 50_000`)
— directly from the merchant origin, or from the Bitcoin L1 `DCAN`
profile of §2.5 — can verify any single entry with
`verify_inclusion_path` in O(log entry_count) hashes, without
downloading the catalogue. That is what lets a relay serve one entry
plus a proof instead of the whole catalogue (§4).

### 2.4 Revision and TTL caps

Existing TTL bounds, which discovery v1 inherits unchanged for the
underlying entries: a Freebay listing lives at most
`MAX_LISTING_TTL_SECS = 90 * 86_400` (`freebay.rs`); a
`UniversalOfferQuote` at most `MAX_OFFER_TTL_SECS = 90 * 86_400` and a
regional stock attestation at most
`MAX_STOCK_ATTESTATION_TTL_SECS = 7 * 86_400`
(`fulfillment_routing.rs`); an MLS listing at most
`MAX_MLS_LISTING_TTL_SECS = 365 * 86_400` (`property_mls.rs`); curator
endorsements at most `MAX_ENDORSEMENT_TTL_SECS = 180 * 86_400`.

**PROPOSED / v1 caps on the manifest itself:**
`expires_at_unix - issued_at_unix <= DISCOVERY_MAX_MANIFEST_TTL_SECS`
where `DISCOVERY_MAX_MANIFEST_TTL_SECS = 30 * 86_400` (30-day hard
protocol ceiling; merchants carrying short-lived entries such as
regional stock attestations remain bound by each entry's own TTL, e.g.
`MAX_STOCK_ATTESTATION_TTL_SECS = 7 * 86_400`, and MAY republish more
frequently), clock skew tolerance of 300 s (matching
`MAX_CLOCK_SKEW_SECS`, `MAX_SHOPPING_CLOCK_SKEW_SECS`,
`MAX_HUB_CLOCK_SKEW_SECS`, and `MAX_PROPERTY_MLS_CLOCK_SKEW_SECS`, all
300 in the existing modules), and republication only at a strictly
higher `revision`. A manifest past `expires_at_unix` is not "probably
still fine": crawlers stop serving its entries as fresh, wallets treat
its hits as stale, and the merchant — who alone holds the key — is the
only party who can extend it, by signing `revision + 1`.

### 2.5 Optional L1 anchoring (existing mechanism, new profile PROPOSED)

A merchant or MLS registry MAY anchor a catalogue root using the
existing 65-byte Bitcoin L1 `DCAN` anchor (`MSC_TYPE_ANYDATA = 200`)
exactly as `property_mls.rs` already does for dossier and MLS
registry roots (`PropertyDossier::seal_l1_dcan_anchor` with
`PROPERTY_DOSSIER_DCAN_PROFILE = "mastercoin-property-dossier/v1"`,
and `OpenMlsRegistry::seal_mls_l1_dcan_anchor` with
`MLS_DCAN_PROFILE = "mastercoin-open-mls/v1"`). A dedicated catalogue
profile string is **PROPOSED / v1** and is not defined here as merged;
until one is, catalogues that anchor MUST reuse an existing profile
only where its semantics genuinely are that profile's (an MLS
registry root is an MLS root), and MUST NOT squat a profile name.
Anchoring is optional, costs an ordinary L1 transaction fee, requires
no consensus change, and gives wallets a root that no relay or mirror
can backdate.

---

## 3. 4-Key Consistent Sharding

All shard-key types in §3 are **PROPOSED / v1** as discovery keys.
Their alphabets and bounds are deliberately taken from validators that
already exist, so a discovery key can never name a cell the underlying
commerce modules would reject.

### 3.1 The four keys

A catalogue entry is indexed under a composite shard key with up to
four components. An entry carries only the components that genuinely
apply to it (a digital download has no meaningful `Zip3Region`), and a
query names only the components it is willing to reveal (§4.5).

1. **`GeohashCell` (PROPOSED / v1).** A geohash prefix of length
   `3..=6`, lowercase base32 over the alphabet `0-9b-hjkmnp-z`. The
   existing `validate_geohash` in `fulfillment_routing.rs` accepts
   `3..=12` characters over exactly that alphabet (rejecting, for
   example, `a`, which is not in geohash base32, and all uppercase);
   `property_mls.rs` uses `MIN_GEOHASH_LEN = 4` / `MAX_GEOHASH_LEN = 12`
   for `SignedMlsListing.geohash`. Discovery narrows the *index key*
   to `3..=6` because a shard key is a coarse bucket, not a location:
   length 3–4 selects a metropolitan area, 5–6 a neighbourhood-scale
   cell, and anything finer is withheld from the index entirely.
   Fulfilment routing already reasons at this coarseness — hub
   profiles carry one `geohash` (requiring `geohash.len() >= 4` for
   `DeliveryTier::Pickup15Min`) and `zone1_2_zip3_prefixes`, and
   `DeliveryRoutePlanner::plan_routes` compares the first **4** geohash
   characters (`[..4]`) for `DeliveryTier::Pickup15Min`, and the first
   **3** geohash characters (`[..3]`) or `origin_zip3 == buyer_zip3`
   for `DeliveryTier::SameDayCourier`.
2. **`Zip3Region` (PROPOSED / v1).** An ISO 3166-1 alpha-2 country
   code (two uppercase ASCII letters) followed by exactly 3 ASCII
   digits — for example `US752` — and nothing else. The existing
   `validate_zip3` in `fulfillment_routing.rs` requires exactly
   `3 ASCII digits` for `origin_zip3` and each
   `zone1_2_zip3_prefixes` entry, and `SignedFreebayListing` caps
   `ships_from_region` at `MAX_SHIPS_FROM_REGION_CHARS = 32`.
   **PROPOSED / v1** adds the country prefix so shards do not collide
   across national postal systems. By construction this key contains
   zero street-level personally identifying information (PII): no
   house number, street, recipient name, or full postal code is ever
   a shard key, an index field, or a query field. The fine-grained
   destination exists only inside the existing end-to-end encrypted
   commerce envelopes, never in discovery.
3. **`Category` (PROPOSED / v1 as an index key).** For Freebay
   entries, the existing `FreebayCategory` discriminant:
   `Electronics = 1`, `Collectibles = 2`, `DigitalSoftware = 3`,
   `CustomServices = 4`, `HomeAndTools = 5`, `Apparel = 6`,
   `BooksAndMedia = 7`, `Other = 8` (string forms `electronics`,
   `collectibles`, `digital_software`, `custom_services`,
   `home_and_tools`, `apparel`, `books_and_media`, `other`). For
   universal-shopping entries, the existing validated category slug
   carried by `CanonicalProductCard.category` and
   `UniversalOfferQuote`. A relay indexes the category exactly as
   signed; inventing a finer marketing taxonomy at the relay is a
   §4.4 reputation event, because the wallet re-checks the signed
   category against its query (§4.2).
4. **`GtinHashPrefix` (PROPOSED / v1).** One byte,
   `SHA256("Mastercoin/GtinShard/v1\0" || gtin14)[0]`, i.e. the first
   byte of SHA-256 over the domain string
   `b"Mastercoin/GtinShard/v1\0"` followed by the canonical 14-digit
   GTIN, yielding 256 buckets. The input is the existing
   `CanonicalProductCode::Gtin14` value after
   `CanonicalProductCode::gtin14` validation (GS1 Mod-10 check digit,
   accepting 8/12/13/14 digits on input and canonicalising to 14) in
   `universal_shopping.rs`. Hashing before sharding is deliberate:
   raw GTIN prefixes are manufacturer prefixes, so sharding on raw
   digits would hand whole manufacturers to single relays and leak
   brand distribution; the hash prefix spreads one manufacturer's
   catalogue uniformly over all 256 buckets while remaining
   deterministic for any wallet to recompute. Entries identified by
   `Isbn13`, `Mpn`, or `SpecDigest` have no `GtinHashPrefix` and are
   indexed under `Category` plus, where applicable, the geographic
   keys; **PROPOSED / v1** defines no substitute hash for them in v1.

Consistent sharding means exactly this: given the same signed entry,
every relay and every wallet computes the same composite key with no
coordination, so coverage can be advertised (§3.2), queries can be
routed only to relays that claim the relevant shards (§4.1), and a
relay that silently drops a shard is distinguishable from a relay
that never claimed it.

### 3.2 `SignedRelayAnnouncement` (PROPOSED / v1)

**PROPOSED / v1.** A relay publishes a signed announcement so wallets
can discover relays the same way relays discover catalogues — as
signed bytes from a canonical origin (§2.1 rules apply unchanged),
never as a trusted registry entry.

| Field (PROPOSED / v1) | Rule |
|---|---|
| `version` | Must be `1` |
| `relay_pubkey` | 33-byte compressed secp256k1 key; signs the announcement |
| `endpoints` | 1..=4 canonical origins (§2.1), at least one onion endpoint recommended |
| `shard_coverage` | Explicit list of covered `GeohashCell` prefixes, `Zip3Region` values, `Category` values, and `GtinHashPrefix` ranges |
| `catalog_origins_seen` | Count only (no origin list required in v1) |
| `curator_fee_bps` | `0..=250`; §3.3 |
| `accepts_pow_admission` | Whether the relay accepts §5.3 stamps for unvouched keys |
| `issued_at_unix` / `expires_at_unix` | TTL `<= DISCOVERY_MAX_RELAY_TTL_SECS` (`30 * 86_400`), 300 s skew, as §2.4 |
| `revision` | Monotonic, `>= 1`, as §2.2 |
| `signature` | secp256k1 ECDSA over a **PROPOSED / v1** domain `DISCOVERY_RELAY_ANNOUNCE_DOMAIN = b"Mastercoin/RelayAnnounce/v1\0"` |

An announcement is a claim, not a credential. Claiming coverage a
relay does not serve is detectable (§4.4) and costs the relay its
local reputation at every wallet that detects it; claiming no
coverage is always safe and always useless. There is no approval
process, no relay registry operated by this specification, and no
fee for announcing.

### 3.3 Curator fees: capped, return-gated, and never an auction

Discovery's only fee-bearing role is the existing curator pattern,
tightened. In merged code, `SignedCuratorEndorsement.referral_fee_bps`
must be in `1..=MAX_CURATOR_FEE_BPS` with `MAX_CURATOR_FEE_BPS = 500`
(`fulfillment_routing.rs`), and the money is not paid at click, cart,
or delivery time: `ShipmentSlaLedger::claim_curator_split` succeeds
only when the shipment status is `Delivered`, the return window has
fully closed (`now_unix > return_window_ends_unix`), the split was
not forfeited by a verified return, was not already claimed, the
curator is not WoT-revoked, and `curator_fee_bps` is within the cap —
paying out `item_subtotal_atomic * curator_fee_bps / 10_000` exactly
once and crediting `CuratorGuildStats.clean_orders`.

**PROPOSED / v1** discovery rule: a `SignedRelayAnnouncement` with
`curator_fee_bps > 250` is non-conformant for discovery, and a wallet
MUST NOT attribute a discovery referral through an announcement above
250 bps, even though the underlying `fulfillment_routing.rs` ledger
would accept an endorsement up to 500 bps outside discovery. The
250 bps discovery cap is a *subset* of the existing 500 bps cap, not
a contradiction of it. Three further rules are normative:

- The split remains return-gated exactly as `claim_curator_split`
  gates it: a returned order pays the curator nothing and forfeits
  the split permanently. A curator paid on a returned order is
  evidence of a non-conformant client, not a new fee model.
- There are **zero ad auctions**: no relay may sell rank, insertion,
  ordering, or exclusion, and `curator_fee_bps` buys no placement.
  Ranking inputs are enumerated in §4.2 and contain no payment field,
  as in the existing code — `FreebayDirectory::search` ranks by WoT
  verdict tier, composite WoT/receipt/review score, then recency,
  and `UniversalProductIndex::compare_offers` sorts by
  `ComparisonSortMode` (e.g. `BestTrustAdjustedValue` or
  `LowestLandedPrice`, across all five variants:
  `BestTrustAdjustedValue`, `LowestLandedPrice`, `FastestDelivery`,
  `LocalPickupFirst`, and `HighestWotTrust`) — neither has a bid,
  sponsor, or promotion parameter.
- Declaring `curator_fee_bps = 0` is always conformant and is the
  default assumption for any relay response that does not name a
  pre-agreed endorsement.

---

## 4. Untrusted Multi-Indexer Scatter-Gather Verification

Everything about relay interaction in §4 is **PROPOSED / v1**; the
verification primitives it calls are the existing `verify` methods
cited inline.

### 4.1 Fan-out

**PROPOSED / v1.** For one user query the wallet selects `k` relays
(default `k = 3`, wallet-configurable, hard floor `k >= 2` for any
result presented as converged) that (a) have distinct `relay_pubkey`
values, (b) announce coverage of the query's shard keys in an
unexpired `SignedRelayAnnouncement`, and (c) are not quarantined in
the wallet's local `IndexerReputationLedger` (§4.4). Relays run by
an AI agent are selected identically; an agent relay's
`AgentShoppingMandate` (existing, `universal_shopping.rs`) constrains
what the *agent* may buy, and confers no indexing authority
whatsoever.

The wallet sends each selected relay the same query terms (shard
keys plus the existing query surface: `FreebaySearchQuery.category`,
`keyword`, `max_price_atomic`, `required_rail`,
`trusted_network_only`, `zero_escrow_digital_only`, and the
`compare_offers` sort mode where applicable). Each relay returns a
page of candidate hits — the full signed entry bytes, the manifest
header they came from, and, on request, the §2.3 inclusion path —
plus the relay's own view of each entry's lifecycle state.

### 4.2 Local verification of every hit

A hit is a hint until the wallet verifies it locally. For each
candidate in the merged top-K, the wallet MUST, **PROPOSED / v1** as
a composition of existing checks:

1. **Verify the secp256k1 signature** with the entry's existing
   verifier — `SignedFreebayListing::verify(now_unix)`,
   `SignedListingStateUpdate::verify()`,
   `UniversalOfferQuote::verify(now_unix)`,
   `SignedMlsListing::verify()`, or
   `RegionalStockAttestation::verify(now_unix)`, as applicable — and
   the §2.2 manifest signature and §2.3 Merkle root where a manifest
   is supplied. Any failure discards the hit and is recorded against
   the serving relay (§4.4): serving an unsigned or badly signed
   price is tampering with a proof, not an opinion.
2. **Verify expiry and clock discipline:** `now_unix <
   expires_at_unix` under the entry's own TTL (§2.4), the manifest
   unexpired, and no timestamp more than 300 s in the future (the
   existing `MAX_CLOCK_SKEW_SECS`-family bound).
3. **Verify query constraints against the signed fields, locally:**
   recompute `headline_price_atomic()` and compare with
   `max_price_atomic`; compare the signed `category`, the signed
   `accepted_rails` against `required_rail`, the signed geographic
   fields against the queried `GeohashCell`/`Zip3Region`, and the
   recomputed `GtinHashPrefix` against the queried bucket. A relay
   that returns a hit outside the query has either a broken index or
   a ranking motive; the wallet drops the hit either way, and §4.4
   counts it. This step is what makes relay-side *price tampering*
   (§6) a nullity: the displayed price is recomputed from signed
   bytes, so a relay can only lie by serving different signed bytes
   — which step 1 rejects — or by omitting the true entry, which
   §4.3 addresses.
4. **Verify trust locally:** evaluate `WotGraph::evaluate(seller_pubkey,
   WotRole::Seller)` (existing, `wot.rs`) against the wallet's own
   seeds, and for any `SignedFreebayListing` carrying
   `advertised_arbiter()` also evaluate
   `WotGraph::evaluate(arb.arbiter_pubkey, WotRole::Arbiter)` (matching
   `FreebayDirectory::search` and §5.1). For MLS entries, apply the
   4-role revocation check (`WotRole::Seller`, `WotRole::Arbiter`,
   `WotRole::PoolOperator`, `WotRole::SponsorRelay`) matching
   `is_actor_revoked` in `property_mls.rs`. Any `TrustVerdict::Revoked`
   verdict on the seller (or advertised escrow arbiter, or any of the 4
   roles on an MLS actor) hides the hit regardless of relay enthusiasm;
   `trusted_network_only` keeps only `Trusted` when the query sets it.
   WoT state is never accepted from a relay.
5. **Verify anchored claims where present:** for an MLS entry,
   `dossier_dcan_root` and any `UnderwritingDisclosurePacket` are
   checked against the 65-byte L1 `DCAN` anchor with the existing
   `verify_underwriting_packet` / `decode_mls_dcan_anchor` pinning
   (`property_mls.rs`); for receipt-backed claims, the existing
   `verify_inclusion_path` / offline receipt verification in
   `receipt_merkle.rs`. A relay supplies hashes and paths; Bitcoin
   L1 is the root it cannot rewrite.
6. **Rank only verified hits**, with the existing ranking inputs:
   WoT tier and composite score as in `FreebayDirectory::search`, or
   `ComparisonSortMode` as in `compare_offers`. Relay-provided order
   is discarded before ranking, so even the *sequence* of a response
   is not a ranking input.

Only then does the wallet show the top-K. The relay's contribution
was bandwidth and an index; every fact on screen traces to a
signature the wallet checked or a chain the wallet holds.

### 4.3 Highest-revision tombstone convergence

State converges by signed monotonic state, never by relay vote:

- Freebay lifecycle state is the existing
  `SignedListingStateUpdate` chain: `seq >= 1`, seller-signed, applied
  by `FreebayDirectory::apply_state_update` only when
  `seller_pubkey` matches the listing, with a higher `seq` superseding
  (`StateUpdateOutcome::Applied`), a lower `seq` ignored as
  `Superseded`, an identical replay a `Duplicate`, and an equal-`seq`
  conflicting state rejected outright as equivocation. `SoldOut` and
  `Delisted` are terminal for search: `search` excludes both.
- MLS lifecycle state is the existing `SignedMlsListingStatusUpdate`
  carrying a monotonic `revision` toward `MlsListingStatus` (the
  listing itself starts at `revision >= 1`, and a status update must
  carry `revision >= 2` under its `validate_fields`),
  whose terminal values are `Closed`, `Withdrawn`, and `Expired`
  (`is_terminal`).

**PROPOSED / v1 convergence rule.** Across the `k` relay responses,
the wallet MUST key and group every listing and state claim by the
composite tuple **`(seller_pubkey, listing_id)`** — never by
`listing_id` alone. Neither `SignedFreebayListing::validate_fields`
nor `SignedMlsListing::validate_fields` binds `listing_id` to
`seller_pubkey` (both validate only that `listing_id` is non-zero),
so keying by `listing_id` alone would allow an arbitrary attacker to
sign a high-`seq`/`revision` tombstone for another seller's
`listing_id` under the attacker's own key, censoring the victim's
listing and triggering false §4.4 tombstone-suppression quarantine
strikes against honest relays.

Before applying any state update or recording a §4.4
tombstone-suppression strike, the wallet MUST verify both the update
signature (§4.2) and strict binding to the target listing:
- `update.seller_pubkey == listing.seller_pubkey`;
- for Freebay (`SignedListingStateUpdate`),
  `update.updated_at_unix >= listing.created_at_unix` and, when
  `new_state` is `Active { remaining_qty }`,
  `remaining_qty <= listing.initial_quantity()` (matching
  `FreebayDirectory::apply_state_update`);
- for MLS (`SignedMlsListingStatusUpdate`),
  `update.property_vault_id == listing.property_vault_id` and
  `update.network == listing.network` (matching
  `OpenMlsRegistry::apply_status_update`).

Within each verified `(seller_pubkey, listing_id)` group, the wallet
adopts the claim with the highest verified `seq` (Freebay) or
`revision` (MLS). Consequently a valid `SoldOut` or `Delisted`
tombstone at the highest sequence signed by that same `seller_pubkey`,
obtained from *any one* honest relay, overrides stale `Active` copies
served by every other relay — one honest relay is sufficient to retire
an item, because retirement is a fact about the seller's signed chain,
not a consensus of relays. Symmetrically, a low-sequence tombstone
does *not* override a higher-sequence signed state: the rule is
highest-verified-sequence wins, and "any honest relay" means any
relay carrying the highest chain element, not any relay asserting
lateness. A tombstone higher than anything the seller has signed
cannot exist without the seller's key (§6).

Stale copies are not an error by themselves — relays sync at
different times — but suppressing the highest tombstone is
distinguishable from not yet having it only when another relay
supplies it, which is exactly the `k >= 2` scatter-gather condition:
convergence is claimed only over the union of verified chains.

### 4.4 `IndexerReputationLedger` (PROPOSED / v1)

**PROPOSED / v1.** Each wallet (and each relay that consumes other
relays) keeps a local, never-published-by-default
`IndexerReputationLedger` keyed by `relay_pubkey`. It is a local
scoring table, not a global reputation chain, and it records
*provable* events with their evidence bytes:

| Event (PROPOSED / v1) | Evidence required |
|---|---|
| Invalid signature served | The served bytes plus the failing entry identifier |
| Query-constraint violation | The verified signed entry plus the query it was served under |
| Price or field tampering | The relay's rendered claim plus the signed entry contradicting it |
| Tombstone suppression | A higher-`seq`/`revision` verified tombstone for the same `(seller_pubkey, listing_id)` passing all §4.3 binding checks from another relay, plus this relay's lower-state response for the same query window |
| Manifest equivocation relayed | Two conflicting manifests at one `revision` |
| Repeated stale responses | Counted verified-stale hits above a wallet-set threshold |

Omission alone is not in the table: a relay that returns nothing
proves nothing, and censorship by silence is handled by §4.1
redundancy rather than punished as fraud. On a wallet-set threshold
of recorded events, the relay is **quarantined**: excluded from
§4.1 selection for a wallet-set cooling period, with its
`SignedRelayAnnouncement` ignored meanwhile. Quarantine is local and
unilateral, needs no one's permission, and ends locally; a relay
regains different wallets at different times by behaving verifiably
well elsewhere, which is precisely why no central delisting authority
is needed or defined. Wallets MAY export signed ledger excerpts to
their own WoT peers as ordinary `WotAttestation` evidence **(PROPOSED
/ v1 binding)**; they MUST NOT accept a third party's quarantine as
their own without the underlying evidence bytes.

### 4.5 Privacy-preserving query routing

Queries reveal shopping intent, so **PROPOSED / v1** routing rules
are normative, not advisory:

- Queries travel over Tor (to the relay's onion endpoint) or
  Oblivious HTTP (OHTTP) through a relay-oblivious gateway wherever
  available; a wallet MUST NOT send a catalogue query from a clearnet
  address it also uses for settlement. Existing commerce code already
  treats the onion endpoint as the private channel
  (`CommercePaymentLink.private_onion`,
  `SignedFreebayListing.private_onion`).
- A buyer identity key is never a query field. The query contains
  shard keys, category/keyword/price/rail constraints, and nothing
  that names the buyer, the wallet, or a delivery address (§3.1:
  `Zip3Region` and `GeohashCell` length ≤ 6 are the finest geography
  a query may carry).
- Split knowledge: because shards are independent, a wallet may send
  different shard components to different relays (geography to one,
  GTIN bucket to another) and join the verified results locally, so
  no single relay sees the full intent. Padding query timing and
  batching a real query among shard-neighbour decoys are **PROPOSED
  / v1** wallet behaviours; the protocol requires only that decoys
  are indistinguishable in shape from real queries.
- Relays learn at most what one query says. A relay that logs and
  correlates queries is a §6 privacy adversary; the protocol answer
  is that nothing in a query is needed again at checkout, where the
  buyer contacts the *seller* through the signed listing's own
  endpoint, not through the discovering relay.

---

## 5. Anti-Spam Relay Economics

Discovery has no gatekeeper, so admission cost must be paid in
something a Sybil cannot mint: vouches from a local Web of Trust,
an opt-in on-chain badge, or computation. All three mechanisms below
are quotas and weights at *indexing and ranking* time; none is a fee,
none is paid to any platform, and none can block a direct
buyer–seller contact that never touches a relay.

### 5.1 WoT-gated quotas (existing, applied by relays PROPOSED / v1)

The binding quota in merged code is in `FreebayDirectory::ingest_listing`
(`freebay.rs`): after pruning expired and WoT-revoked listings,
rejecting future-dated listings beyond `MAX_CLOCK_SKEW_SECS`, checking
`listing.verify(now_unix)`, and rejecting any seller — or advertised
escrow arbiter — whose `WotGraph::evaluate` verdict is `Revoked`, a
seller whose verdict is not `Trusted` (i.e. `Untrusted` or `Cautious`)
is capped at **`MAX_UNVERIFIED_LISTINGS_PER_SELLER = 3`**, while a
`Trusted` seller may hold `MAX_TRUSTED_LISTINGS_PER_SELLER = 128`,
inside a directory of at most `MAX_DIRECTORY_LISTINGS = 4_096` that
evicts the oldest non-trusted listing rather than ever blocking a
trusted seller behind Sybil churn. The WoT store applies the same
shape one layer down: `MAX_UNTRUSTED_ENTRIES_PER_ACTOR = 32`
(`wot.rs`) bounds unverified cards, attestations, receipts, and
reviews per actor, and `universal_shopping.rs` caps offers at
`MAX_OFFERS_PER_SKU = 256` globally and
`MAX_OFFERS_PER_SELLER_PER_SKU = 4` per seller per SKU.

**PROPOSED / v1 relay rule.** A conformant relay applies the same
quotas at crawl/ingest time, against the relay operator's own
declared WoT view, before an entry enters its index. The quota a
*buyer's* wallet enforces is always the buyer's own `FreebayDirectory`
evaluation — a relay's WoT view is never imported (§4.2 step 4) — so
a lenient relay can waste its own index on Sybil catalogue, but
cannot push a fourth unverified listing per seller into a wallet
that enforces the cap of 3. Three properties matter:

- **The cap is per verified key, and keys are free — which is the
  point of the next two layers.** Thirty Sybil keys get thirty quotas
  of 3 at an unvouched relay, but they get no WoT receipts, no reviews
  that count (`wot.rs` counts only WoT-weighted receipts and
  independently issued blind review tokens toward ranking trust), and
  therefore no rank: `FreebayDirectory::search` places every
  `Untrusted` seller below every `Trusted` one before price is
  considered, and `derive_trust_badge` returns
  `BADGE_ATOMIC_DIGITAL_ZERO_FEE` for `AtomicDigitalDownload` (even
  for an `Untrusted` seller, because atomic digital settlement is
  cryptographically zero-escrow) and `BADGE_ESCROW_RECOMMENDED` for
  every other listing kind from a non-`Trusted` seller — never
  `BADGE_TRUSTED_DIRECT_ZERO_FEE`.
  Flooding buys presence at the bottom, not visibility at the top.
- **Revocation is retroactive.** `FreebayDirectory` prunes listings
  whose seller or advertised arbiter has *since become* `Revoked` on
  every subsequent ingest, so a vouch spent on a seller who later
  defects does not leave permanent residue in any conformant index.
- **No quota is purchasable.** There is no listing fee, staking
  payment, or boost that raises 3 to 4. The only way up is the way
  the existing code defines: become `Trusted` in counterparties' own
  graphs, through vouches and settled trades they chose to record.

### 5.2 L1 MSC badge weighting (opt-in weighting, PROPOSED / v1)

In merged code, `mastercoin-badge` provides opt-in L1 MSC tiers:
`MscTier` in `tiers.rs` (`Spark` at ≥ 0.01 MSC / 1,000,000 willets,
`Holder` at ≥ 1 MSC, `Steward` at ≥ 10 MSC, `Patron` at ≥ 100 MSC,
`Whale` at ≥ 1,000 MSC, plus `Custom` thresholds, with
`WILLETS_PER_MSC = 100_000_000`), and
`L1BadgeProof` / `verify_l1_msc_badge` in `l1_badge.rs`, which checks
a claimed tier against an `L1BalanceSnapshot` (confirmed balance and
holding age) without requiring disclosure of the exact balance beyond
`>= tier`. Today these proofs gate nothing in `freebay.rs` ranking —
`FreebayDirectory::search` has no badge input — and this document
does not claim otherwise.

**PROPOSED / v1 weighting rule.** A wallet MAY accept a seller's
valid `L1BadgeProof` as one additional, bounded ranking signal and
one additional quota consideration, under three limits: (1) it can
only *add* weight comparable to a modest WoT receipt contribution,
never substitute for `Trusted` verdict, never lift the §5.1 cap from
3 to 128 by itself, and never outrank a `Trusted` seller with no
badge; (2) it is ignored entirely where the user has not opted in to
badge weighting, and holding MSC is never a condition of publishing,
indexing, buying, or being verified; (3) the badge is verified
against L1 state the wallet itself trusts (`verify_l1_msc_badge`
against its own `L1BalanceSnapshot`), never against a relay's
assertion about a balance. A badge is therefore a cost signal — it
is expensive to fake at scale because the willets are real — but it
is deliberately too weak to become a plutocracy lever: money can
rent a little initial visibility, it cannot buy the receipt history
that §4.2 ranking actually rewards.

### 5.3 Bounded SHA-256 PoW admission stamps (PROPOSED / v1)

**PROPOSED / v1.** For a pubkey with no WoT vouch and no badge, a
relay MAY require a proof-of-work admission stamp before indexing
its catalogue manifest:

- The stamp commits to `(merchant_pubkey, catalog_merkle_root,
  revision, relay_pubkey, epoch_hour)` under the **PROPOSED / v1**
  domain `DISCOVERY_POW_STAMP_DOMAIN = b"Mastercoin/DiscoveryPoW/v1\0"`,
  using fixed-width big-endian `u64` encodings (`u64` BE, 8 bytes
  each) for all integer fields alongside fixed-length 33-byte
  compressed pubkeys and the 32-byte Merkle root so the preimage is
  strictly injective:
  `SHA256(DISCOVERY_POW_STAMP_DOMAIN || merchant_pubkey[33] ||
  catalog_merkle_root[32] || revision_u64_be[8] || relay_pubkey[33]
  || epoch_hour_u64_be[8] || nonce_u64_be[8])` must have at least
  `D` leading zero bits. Binding the relay's own key and the
  manifest root stops stamps being resold, replayed across relays,
  or ground once for a flood of different manifests.
- `D` is relay policy bounded by the **PROPOSED / v1** hard protocol
  cap `DISCOVERY_MAX_POW_BITS = 28` (with 16–24 bits recommended for
  routine operation): expected work is `2^D` hashes (seconds to
  minutes on one core in the recommended band) — trivial for one
  honest merchant republishing periodically under §2.4 TTLs, and
  linearly expensive per Sybil identity,
  per manifest, per hour. Verification is one SHA-256, so the stamp
  costs the verifier nothing measurable and never belongs in the
  §1.2 wallet verification budget.
- A stamp buys *indexing consideration only*: it does not raise the
  §5.1 quota (an unvouched key remains capped at 3 in any wallet
  applying `FreebayDirectory` rules), does not affect ranking, does
  not transfer between relays, and expires with its epoch hour.
  WoT-vouched (`Trusted`) and badge-carrying keys are exempt at
  relay discretion, because they have already paid in reputation or
  in verifiable L1 cost.
- PoW is an admission throttle for *unvouched* keys, not a consensus
  mechanism, not a fee (nothing is paid to anyone), and not a
  substitute for verification: every stamped entry still passes
  §4.2 in full at the buyer's wallet.

### 5.4 What this economics deliberately excludes

No listing fees, no promoted slots, no ranking auctions, no
relay-operated featured sections in protocol outputs, and no global
ban list. Each excluded mechanism is one that requires a collector
or a ranking authority; discovery's collectors do not exist and its
ranking authority is the buyer's own wallet, so the mechanisms have
nowhere to attach.

---

## 6. Threat Model & Failure Modes

In scope are the relay, catalogue, and query layers defined here.
Key compromise of a seller's own secp256k1 key, consensus attacks on
Bitcoin/Omni L1, and escrow or settlement disputes after discovery
are out of scope: discovery ends where the existing `commerce_link.rs`
checkout begins, and a stolen seller key is a seller-key problem the
WoT revocation path (existing, `wot.rs`) already handles by pruning.

| Adversary / failure | What they try | Why it fails or degrades safely |
|---|---|---|
| Malicious search engine: price tampering | Serve a lower (or higher) price than the seller signed | The displayed price is recomputed from signed bytes in §4.2 step 3 (`headline_price_atomic()` against `max_price_atomic`); altered bytes fail §4.2 step 1 signature verification. The only residual lie is omission, covered below. Evidence of tampering enters the `IndexerReputationLedger` (§4.4) and quarantines the relay locally |
| Malicious relay: rank selling | Order or insert hits for payment | Relay order is discarded (§4.2 step 6); ranking inputs are the buyer's WoT evaluation and `ComparisonSortMode` only. With `0` paid slots in the ranking function, a payment buys nothing the wallet will honour |
| Compromised relay: tombstone hidden (or cross-seller `listing_id` collision) | Keep serving `Active` after the seller signed `SoldOut`/`Delisted`, or inject a third-party tombstone reusing another seller's `listing_id` | §4.3 keys convergence by `(seller_pubkey, listing_id)` and enforces `update.seller_pubkey == listing.seller_pubkey` plus the Freebay (`updated_at_unix >= listing.created_at_unix`, `remaining_qty <= listing.initial_quantity()`) and MLS (`property_vault_id`, `network`) binding checks before applying updates or recording strikes. Within each `(seller_pubkey, listing_id)` group, the highest verified `seq`/`revision` from *any* of the `k >= 2` relays wins, so one honest relay retires the item while cross-seller `listing_id` collisions cannot censor listings or cause false §4.4 quarantine. Residual hiding risk is real only if *all* `k` relays collude or the buyer asks one relay — which is why converged results require `k >= 2` |
| Relay or mirror: stale catalogue | Serve an old manifest revision | `revision` monotonicity (§2.2 rule 3): lower revisions are dropped, equal-revision conflicts are equivocation evidence, and §2.4 expiry makes staleness self-limiting even if no newer copy is reachable |
| Sybil catalog flood | Mint keys and manifests to drown shards | §5.1 caps each unvouched key at `MAX_UNVERIFIED_LISTINGS_PER_SELLER = 3` in buyer-side ingest and ranks all of them below every `Trusted` seller; §5.3 makes each new identity pay fresh bounded PoW per manifest per relay; media is hash-referenced (§2.1) so a flood carries no crawler-side fetch amplification |
| SSRF crawler attack | Catalogue entries naming internal hosts, raw IP literals, non-public TLDs, redirect chains into private/CGNAT/ULA/IPv4-mapped IPv6 space, DNS rebinding, or clearnet `.onion` resolution | §2.1 crawler rules: fetch only the canonical merchant origin, reject raw IP literals and non-public TLDs (`.local`, `.internal`, `.lan`, `.home.arpa`, `.localhost`), refuse loopback, RFC 1918, CGNAT (`100.64.0.0/10`), link-local, IPv6 ULA (`fc00::/7`), IPv4-mapped IPv6 (`::ffff:0:0/96`), multicast, and unspecified resolutions with the DNS answer pinned, no cross-origin or downgrade redirects, no fetching of entry-embedded URLs at all, onion only via Tor. The existing data model helps: `media_sha256s` are hashes, not URLs, so conformant content gives the crawler nothing to chase |
| Seller equivocation | Sign two manifests (or two state updates) at one revision/`seq` | Existing behaviour rejects it in-directory (`apply_state_update` errors on an equal-`seq` conflicting state); **PROPOSED / v1** treats the pair of signed objects as portable evidence — either object alone verifies, both together prove the key double-signed, and counterparties revoke in their own `WotGraph` |
| Query-tracking privacy leakage | Relay logs queries, correlates across shards, or links a query to checkout | §4.5: Tor/OHTTP transport, no buyer key in queries, geography capped at `GeohashCell` ≤ 6 / `Zip3Region`, shard-splitting across relays, and checkout that contacts the seller's own signed endpoint rather than the discovering relay. A relay sees intent fragments; it never sees identity, destination address, or settlement |
| Relay censorship of one seller | Silently exclude a merchant's entries | Indistinguishable from non-coverage per relay, so not a §4.4 fraud event; handled structurally by §4.1 — the merchant can self-host (§2), be carried by mirrors, and be indexed by any competing relay, and the buyer can query the origin directly. Censorship by *all* relays a buyer uses is visible as empty coverage against the relay's own signed `shard_coverage` claim |
| AI-agent relay overreach | An agent indexes (or buys) beyond its owner's intent | Indexing confers no authority (§4.1), and buying remains bound by the existing owner-signed `AgentShoppingMandate` in `universal_shopping.rs` — per-order and cumulative caps, category/SKU allowlists, single-use nonces, and 1-tap revocation via `SignedMandateRevocation`. A relay that is also an agent gets neither more trust nor more mandate from being indexed |
| L1 anchor withholding | Relay omits the `DCAN` anchor for an MLS/dossier claim | The wallet pins the anchor from L1 itself (`decode_mls_dcan_anchor` / `verify_underwriting_packet` against the 65-byte anchor, `property_mls.rs`); a relay can only *supply* a path, and `verify_inclusion_path` fails closed if the path does not reconstruct the L1-pinned root |

**Failure-mode posture.** Every failure above degrades toward the
buyer seeing *less*, from *fewer* relays, with a local record of
why — never toward the buyer seeing something false with confidence.
A wallet that cannot reach `k >= 2` non-quarantined relays, cannot
verify a manifest root, or cannot pin an L1 anchor presents the
result as unverified or stale rather than converged, and says which
check it could not run. That honesty is load-bearing: the system's
claim is not that relays are trustworthy, it is that trust in a hit
never has to pass through a relay at all.

**Non-goals for v1.** Global relay reputation consensus, cross-wallet
quarantine synchronisation, substitute GTIN hashes for
`Isbn13`/`Mpn`/`SpecDigest` entries (§3.1), a dedicated catalogue
`DCAN` profile string (§2.5), anonymous *seller*-side catalogue
fetch indistinguishability beyond Tor, and any change to
`src/omnicore/` consensus, to the merged commerce modules, or to the
existing ranking functions. Each is either unnecessary for the
guarantees above or belongs in a separately reviewed change.

---

*End of PROPOSED / v1 federated discovery specification.*
