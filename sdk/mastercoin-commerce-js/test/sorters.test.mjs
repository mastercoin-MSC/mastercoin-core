import test from "node:test";
import assert from "node:assert/strict";

import {
  AUTO_QUARANTINE_STRIKES,
  MAX_SUBSCRIBED_SORTERS,
  SorterRegistry,
  evaluateSorters,
  mergeIndexerResponses,
  rankListingsWithWoT,
} from "../src/index.mjs";

const SELLER_A = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const SELLER_B = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const SELLER_C = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
const NOW = 1_750_000_100;
const EXP = 1_752_592_000;

function mkListing(sellerPk, id, extra = {}) {
  return {
    listing_id: id,
    seller_pubkey: sellerPk,
    title: `Item ${id}`,
    price_atomic: "100000000",
    asset: "USD",
    category: "electronics",
    network: "mainnet",
    created_at_unix: 1_750_000_000,
    expires_at_unix: EXP,
    ...extra,
  };
}

test("SorterRegistry: subscribe, pin, mute, SSRF guards, Tor v3 onion, capacity, and profile portability", () => {
  const reg = new SorterRegistry();
  reg.subscribe({ id: "alpha", name: "Alpha Feed", url: "https://alpha.example.com", specialty: "general" });
  reg.subscribe({
    id: "tor-local",
    name: "Local Tor Mirror",
    url: "http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:8080",
    specialty: "local",
    pinned: true,
  });

  // Pinned healthy comes first
  assert.equal(reg.list()[0].id, "tor-local");

  // SSRF / bad URL rejections
  for (const badUrl of [
    "http://alpha.example.com",
    "https://localhost",
    "https://127.0.0.1",
    "https://169.254.169.254",
    "https://user:pass@alpha.example.com",
    "https://alpha.example.com/path",
  ]) {
    assert.throws(() => reg.subscribe({ id: "bad", name: "Bad", url: badUrl }));
  }

  // Mute drops from includeMuted: false and sorts after healthy
  reg.setMuted("tor-local", true);
  assert.deepEqual(reg.list({ includeMuted: false }).map((s) => s.id), ["alpha"]);
  assert.equal(reg.list()[0].id, "alpha");

  // Auto-quarantine after 3 ordinary strikes
  reg.subscribe({ id: "flaky", name: "Flaky", url: "https://flaky.example.com" });
  assert.equal(AUTO_QUARANTINE_STRIKES, 3);
  reg.recordStrikes({
    flaky: [
      { reason: "invalid_listing" },
      { reason: "invalid_listing" },
      { reason: "payload_divergence" },
    ],
  });
  assert.equal(reg.get("flaky").quarantined, true);
  assert.equal(reg.get("flaky").honestyScore, 55);

  // Severe strike immediately quarantines with score 0
  reg.subscribe({ id: "evil", name: "Evil", url: "https://evil.example.com" });
  reg.recordStrikes({ evil: [{ reason: "resurrection_attempt" }] });
  assert.equal(reg.get("evil").quarantined, true);
  assert.equal(reg.get("evil").honestyScore, 0);

  // Portable profile round-trip
  const json = JSON.stringify(reg.exportProfile());
  const restored = SorterRegistry.fromProfile(json);
  assert.equal(restored.get("evil").quarantined, true);
  assert.equal(restored.get("evil").honestyScore, 0);
  assert.equal(restored.get("tor-local").muted, true);
  assert.equal(restored.get("alpha").url, "https://alpha.example.com");

  // Unsubscribe & capacity cap
  assert.equal(restored.unsubscribe("flaky"), true);
  const full = new SorterRegistry();
  for (let i = 0; i < MAX_SUBSCRIBED_SORTERS; i += 1) {
    full.subscribe({ id: `s-${i}`, name: `Sorter ${i}`, url: `https://s${i}.example.com` });
  }
  assert.throws(() => full.subscribe({ id: "overflow", name: "Over", url: "https://over.example.com" }));
});

test("evaluateSorters: rewards honest coverage, penalizes omission & revoked exposure, quarantines rogue", () => {
  const item1 = mkListing(SELLER_A, "item-1");
  const item2 = mkListing(SELLER_B, "item-2");
  const scamItem = mkListing(SELLER_C, "scam-1");
  const sold = mkListing(SELLER_A, "sold-9");
  const tomb = {
    seller_pubkey: SELLER_A,
    listing_id: "sold-9",
    state: "SoldOut",
    seq: 2,
    updated_at_unix: NOW - 10,
  };
  const resurrect = {
    seller_pubkey: SELLER_A,
    listing_id: "sold-9",
    state: "Active",
    seq: 3,
    updated_at_unix: NOW,
  };

  const responses = [
    { indexerId: "honest-best", listings: [item1, item2], stateUpdates: [tomb] },
    { indexerId: "censor-mid", listings: [item1], stateUpdates: [tomb] },
    { indexerId: "scam-pusher", listings: [item1, item2, scamItem], stateUpdates: [tomb] },
    { indexerId: "rogue-resurrect", listings: [item1, sold], stateUpdates: [resurrect] },
  ];
  const merged = mergeIndexerResponses(responses, {
    minQuorum: 2,
    nowUnix: NOW,
    expectedNetwork: "mainnet",
  });
  const card = evaluateSorters(responses, merged, { revokedSellers: new Set([SELLER_C]) });
  assert.equal(card.zeroPaidPlacement, true);
  assert.equal(card.rankings[0].indexerId, "honest-best");
  assert.equal(card.rankings[0].honestyScore, 100);
  assert.equal(card.rankings[0].quarantined, false);

  const byId = new Map(card.rankings.map((r) => [r.indexerId, r]));
  assert.equal(byId.get("censor-mid").omissionCount, 1);
  assert.equal(byId.get("censor-mid").honestyScore, 95);
  assert.equal(byId.get("scam-pusher").revokedSellerExposure, 1);
  assert.equal(byId.get("scam-pusher").honestyScore, 90);
  assert.equal(byId.get("rogue-resurrect").quarantined, true);
  assert.equal(byId.get("rogue-resurrect").honestyScore, 0);
  assert.deepEqual(card.quarantinedIds, ["rogue-resurrect"]);
});

test("rankListingsWithWoT: hard-blocks revoked sellers, enforces BigInt sort, and ignores paid ad fields", () => {
  const whale = "9007199254740995"; // > Number.MAX_SAFE_INTEGER
  const whalePlusOne = "9007199254740996";
  const cheapUnvouched = mkListing(SELLER_B, "cheap-unvouched", {
    price_atomic: whale,
    created_at_unix: 1_750_000_050,
    sponsored: true,
    ad_boost: 999999,
    indexer_rank: 1,
  });
  const directVouched = mkListing(SELLER_A, "direct-vouched", {
    price_atomic: whalePlusOne,
    created_at_unix: 1_750_000_010,
  });
  const revokedHighQuorum = mkListing(SELLER_C, "revoked-scam", {
    price_atomic: "1",
    sponsored: true,
  });

  const responses = [
    { indexerId: "s1", listings: [cheapUnvouched, directVouched, revokedHighQuorum] },
    { indexerId: "s2", listings: [cheapUnvouched, directVouched, revokedHighQuorum] },
    { indexerId: "s3", listings: [cheapUnvouched, revokedHighQuorum] },
  ];
  // Use custom merge stub since validateListing rejects unknown keys (sponsored/ad_boost);
  // simulate a compromised sorter injecting ad fields into listing object directly.
  const merged = mergeIndexerResponses(
    [
      {
        indexerId: "s1",
        listings: [
          mkListing(SELLER_B, "cheap-unvouched", { price_atomic: whale, created_at_unix: 1_750_000_050 }),
          mkListing(SELLER_A, "direct-vouched", { price_atomic: whalePlusOne, created_at_unix: 1_750_000_010 }),
          mkListing(SELLER_C, "revoked-scam", { price_atomic: "1" }),
        ],
      },
      {
        indexerId: "s2",
        listings: [
          mkListing(SELLER_B, "cheap-unvouched", { price_atomic: whale, created_at_unix: 1_750_000_050 }),
          mkListing(SELLER_A, "direct-vouched", { price_atomic: whalePlusOne, created_at_unix: 1_750_000_010 }),
          mkListing(SELLER_C, "revoked-scam", { price_atomic: "1" }),
        ],
      },
    ],
    { minQuorum: 2, nowUnix: NOW, expectedNetwork: "mainnet" }
  );
  // Inject untrusted sponsored / ad_boost fields onto cheapUnvouched
  const unv = merged.active.find((x) => x.listing.listing_id === "cheap-unvouched");
  unv.listing = { ...unv.listing, sponsored: true, ad_boost: 999999, indexer_rank: 1 };

  const wot = {
    directVouches: new Set([SELLER_A]),
    hop2Vouches: new Set(),
    revokedSellers: new Set([SELLER_C]),
  };
  const card = evaluateSorters(responses, merged, wot);

  // trust_first: direct vouch beats unvouched even with sponsored/ad_boost; revoked hard-blocked
  const byTrust = rankListingsWithWoT(merged, wot, { sortBy: "trust_first", scorecard: card });
  assert.equal(byTrust.zeroPaidPlacement, true);
  assert.deepEqual(byTrust.ranked.map((r) => r.listing.listing_id), ["direct-vouched", "cheap-unvouched"]);
  assert.equal(byTrust.ranked[0].trustLabel, "direct_vouch");
  assert.deepEqual(byTrust.blockedRevoked.map((b) => b.listing_id), ["revoked-scam"]);

  // Exact BigInt price_asc & price_desc above Number.MAX_SAFE_INTEGER
  const byPriceAsc = rankListingsWithWoT(merged, wot, { sortBy: "price_asc" });
  assert.deepEqual(byPriceAsc.ranked.map((r) => r.listing.listing_id), ["cheap-unvouched", "direct-vouched"]);
  const byPriceDesc = rankListingsWithWoT(merged, wot, { sortBy: "price_desc" });
  assert.deepEqual(byPriceDesc.ranked.map((r) => r.listing.listing_id), ["direct-vouched", "cheap-unvouched"]);
});
