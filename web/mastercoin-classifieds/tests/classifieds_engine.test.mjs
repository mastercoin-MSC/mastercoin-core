import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import * as E from "../classifieds_engine.mjs";

const priv = (n) => {
  const b = new Uint8Array(32);
  b[31] = n;
  return b;
};
const NOW = 1800000000;
const CIRCLE_KEY = E.sha256Hex(E.utf8ToBytes("test-circle-key-1"));
const WRONG_CIRCLE_KEY = E.sha256Hex(E.utf8ToBytes("test-circle-key-wrong"));
const OFF_CURVE_PUB = "02" + "00".repeat(31) + "05"; // x=5 -> x^3+7=132 is not a quadratic residue mod secp256k1 P

const base = (over = {}) => ({
  listingId: "bike-001",
  title: "Steel bike",
  category: "bikes",
  priceAtomic: "250000000",
  zip3: "941",
  geohash: "9q8yy",
  delivery: "pickup",
  revision: 1,
  expiresAt: NOW + 10000,
  endsAt: NOW + 10000,
  photoHash: "a".repeat(64),
  trustedCircle: false,
  sellerPubkey: E.privToPubHex(priv(1)),
  ...over,
});
const signed = (over = {}, key = priv(1)) => E.signListing(base(over), key);

test("sha256 matches node:crypto", () => {
  for (const s of ["", "abc", "a".repeat(200)]) {
    assert.equal(E.sha256Hex(s), crypto.createHash("sha256").update(s).digest("hex"));
  }
});

test("privToPubHex known generator point", () => {
  assert.equal(E.privToPubHex(priv(1)), "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
});

test("secp256k1 signature verifies", () => {
  assert.equal(E.verifyListing(signed()), true);
});

test("tampered price fails signature", () => {
  const l = signed();
  assert.equal(E.verifyListing({ ...l, priceAtomic: "1" }), false);
});

test("tampered endsAt fails signature (endsAt is seller-signed)", () => {
  const l = signed({ endsAt: NOW + 5000, expiresAt: NOW + 10000 });
  assert.equal(E.verifyListing(l), true);
  assert.equal(E.verifyListing({ ...l, endsAt: NOW + 100 }), false);
  assert.equal(E.verifyListing({ ...l, endsAt: NOW + 10000 }), false);
});

test("wrong seller key fails", () => {
  const l = signed({}, priv(2));
  assert.equal(E.verifyListing({ ...l, sellerPubkey: E.privToPubHex(priv(1)) }), false);
});

test("real high-S (N - s) ECDSA signature and malformed DER are rejected", () => {
  const l = signed();
  const { r, s } = E.decodeDerSig(E.hexToBytes(l.sig));
  assert.ok(s >= 1n && s <= E.HALF_N);
  const highS = E.N - s;
  assert.ok(highS > E.HALF_N);
  const highSDer = E.encodeDerSig(r, highS);
  const highSHex = E.bytesToHex(highSDer);

  // Direct ECDSA verification rejects high-S
  assert.equal(E.verifyEcdsaDer(E.hexToBytes(l.sellerPubkey), E.listingDigest(l), highSDer), false);
  // Listing verification rejects high-S
  assert.equal(E.verifyListing({ ...l, sig: highSHex }), false);
  // BIP-66 validator rejects high-S
  assert.throws(() => E.validateBip66LowSDerHex(highSHex));
  // Malformed DER rejected
  assert.throws(() => E.decodeDerSig(E.hexToBytes("3006020181020101")));
  assert.throws(() => E.decodeDerSig(E.hexToBytes("3006020101")));
  assert.equal(E.verifyListing({ ...l, sig: "00" }), false);
});

test("invalid and off-curve pubkeys rejected", () => {
  assert.throws(() => E.validatePubkeyHex("04" + "00".repeat(32)));
  assert.throws(() => E.validatePubkeyHex("zz"));
  assert.throws(() => E.validatePubkeyHex(OFF_CURVE_PUB));
});

test("BigInt price bounds and JS number rejection across all entrypoints", () => {
  assert.equal(E.parsePriceAtomic("1"), 1n);
  assert.equal(E.parsePriceAtomic("9223372036854775807"), 9223372036854775807n);
  assert.equal(E.formatPrice("250000000"), "250000000");
  assert.equal(E.formatPrice(250000000n), "250000000");

  assert.throws(() => E.parsePriceAtomic("0"));
  assert.throws(() => E.parsePriceAtomic("9223372036854775808"));
  assert.throws(() => E.parsePriceAtomic("1.5"));
  assert.throws(() => E.parsePriceAtomic("-1"));
  assert.throws(() => E.parsePriceAtomic("01"));

  // JS numbers MUST be rejected without String() coercion everywhere
  assert.throws(() => E.parsePriceAtomic(250000000));
  assert.throws(() => E.formatPrice(250000000));
  assert.throws(() => E.validateListing(base({ priceAtomic: 250000000 })));
  assert.throws(() => E.filterListings([signed()], { maxPriceAtomic: 300000000 }));
  assert.throws(() =>
    E.buildCommerceLinkUri({
      kind: "pay",
      pk: E.privToPubHex(priv(1)),
      asset: "MSC",
      amt: 250000000,
      net: "mainnet",
      rails: ["msc-l1"],
      exp: NOW,
    }),
  );
});

test("ZIP-3 strict ASCII", () => {
  assert.equal(E.validateZip3("941"), "941");
  for (const bad of ["94", "9411", "94a", "９４１", " 941", ""]) assert.throws(() => E.validateZip3(bad));
});

test("geohash strict", () => {
  assert.equal(E.validateGeohash("9q8yy"), "9q8yy");
  for (const bad of ["a", "i", "l", "o", "9Q8", "", "9".repeat(13)]) assert.throws(() => E.validateGeohash(bad));
});

test("merge deduplicates by (sellerPubkey, listingId)", () => {
  const l = signed();
  const m = E.mergeIndexerResults([{ indexerId: "a", listings: [l] }, { indexerId: "b", listings: [l] }], { now: NOW });
  assert.equal(m.listings.length, 1);
  assert.equal(m.duplicatesRemoved, 1);
});

test("cross-seller listingId collision attacks all fail safely (composite sellerPubkey:listingId key)", () => {
  const pubA = E.privToPubHex(priv(1));
  const pubB = E.privToPubHex(priv(2));

  // Attack 1: Seller B publishes higher revision with Seller A's listingId -> must NOT overwrite Seller A
  const listingA = signed({ listingId: "shared-id", title: "Seller A bike", revision: 1, sellerPubkey: pubA }, priv(1));
  const listingBHigh = signed({ listingId: "shared-id", title: "Seller B hijack", revision: 99, sellerPubkey: pubB }, priv(2));
  const m1 = E.mergeIndexerResults([
    { indexerId: "honest-a", listings: [listingA] },
    { indexerId: "honest-b", listings: [listingBHigh] },
  ], { now: NOW });
  assert.equal(m1.listings.length, 2);
  assert.equal(m1.quarantined.length, 0);
  assert.ok(m1.listings.some((x) => x.sellerPubkey === pubA && x.title === "Seller A bike"));
  assert.ok(m1.listings.some((x) => x.sellerPubkey === pubB && x.title === "Seller B hijack"));

  // Attack 2: Seller B publishes equal revision with Seller A's listingId -> must NOT trigger false conflicting-revision quarantine
  const listingBEq = signed({ listingId: "shared-id", title: "Seller B same rev", revision: 1, sellerPubkey: pubB }, priv(2));
  const m2 = E.mergeIndexerResults([
    { indexerId: "honest-a", listings: [listingA] },
    { indexerId: "honest-b", listings: [listingBEq] },
  ], { now: NOW });
  assert.equal(m2.listings.length, 2);
  assert.equal(m2.quarantined.length, 0);

  // Attack 3: Seller B publishes higher-revision tombstone with Seller A's listingId -> must NOT censor Seller A
  const tombB = E.signTombstone({ listingId: "shared-id", kind: "SoldOut", revision: 99, sellerPubkey: pubB }, priv(2));
  const m3 = E.mergeIndexerResults([
    { indexerId: "honest-a", listings: [listingA] },
    { indexerId: "attacker-b", listings: [], tombstones: [tombB] },
  ], { now: NOW });
  assert.equal(m3.listings.length, 1);
  assert.equal(m3.listings[0].sellerPubkey, pubA);
  assert.equal(m3.quarantined.length, 0);

  // Attack 4: Seller A's listing is sold out; Seller B reusing shared-id must NOT resurrect Seller A's listing
  const tombA = E.signTombstone({ listingId: "shared-id", kind: "SoldOut", revision: 2, sellerPubkey: pubA }, priv(1));
  const m4 = E.mergeIndexerResults([
    { indexerId: "honest-a", listings: [], tombstones: [tombA] },
    { indexerId: "honest-b", listings: [listingBHigh], tombstones: [] },
  ], { now: NOW });
  assert.equal(m4.listings.length, 1);
  assert.equal(m4.listings[0].sellerPubkey, pubB);
  assert.equal(m4.listings.some((x) => x.sellerPubkey === pubA), false);
});

test("irrevocable tombstones: higher-revision listing from same seller cannot resurrect tombstoned listing", () => {
  const pubA = E.privToPubHex(priv(1));
  const tomb = E.signTombstone({ listingId: "bike-001", kind: "SoldOut", revision: 2, sellerPubkey: pubA }, priv(1));
  const resurrect = signed({ listingId: "bike-001", revision: 3, title: "Resurrected bike", sellerPubkey: pubA }, priv(1));
  const m = E.mergeIndexerResults([
    { indexerId: "honest", listings: [], tombstones: [tomb] },
    { indexerId: "zombie-mirror", listings: [resurrect], tombstones: [] },
  ], { now: NOW });
  assert.equal(m.listings.length, 0);
  assert.ok(m.quarantined.some((q) => q.indexerId === "zombie-mirror"));
});

test("verifyTombstone enforces listingId and safe integer revision bounds", () => {
  const pubA = E.privToPubHex(priv(1));
  // Manually sign raw forged/malformed tombstones bypassing signTombstone
  const rawSign = (t) => ({ ...t, sig: E.bytesToHex(E.signEcdsaDer(priv(1), E.tombstoneDigest(t))) });

  for (const badRev of [Infinity, -Infinity, NaN, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    const t = rawSign({ listingId: "bike-001", kind: "SoldOut", revision: badRev, sellerPubkey: pubA });
    assert.equal(E.verifyTombstone(t), false, `expected revision=${String(badRev)} to be rejected`);
  }
  for (const badId of ["bike\x1f001", "bike\n001", "bike 001", "", "a".repeat(65)]) {
    const t = rawSign({ listingId: badId, kind: "SoldOut", revision: 2, sellerPubkey: pubA });
    assert.equal(E.verifyTombstone(t), false, `expected listingId=${JSON.stringify(badId)} to be rejected`);
  }
  // Valid tombstone verifies
  const ok = E.signTombstone({ listingId: "bike-001", kind: "SoldOut", revision: 2, sellerPubkey: pubA }, priv(1));
  assert.equal(E.verifyTombstone(ok), true);
});

test("tampered-price indexer quarantined", () => {
  const l = signed();
  const bad = { ...l, priceAtomic: "1" };
  const m = E.mergeIndexerResults([{ indexerId: "rogue", listings: [bad] }], { now: NOW });
  assert.equal(m.listings.length, 0);
  assert.equal(m.quarantined[0].indexerId, "rogue");
  assert.match(m.quarantined[0].reasons.join(","), /forged-signature-or-tampered-price/);
});

test("tombstone convergence removes stale listing and quarantines stale server", () => {
  const l = signed();
  const tomb = E.signTombstone({ listingId: l.listingId, kind: "SoldOut", revision: 2, sellerPubkey: l.sellerPubkey }, priv(1));
  const m = E.mergeIndexerResults([{ indexerId: "honest", listings: [], tombstones: [tomb] }, { indexerId: "stale", listings: [l] }], { now: NOW });
  assert.equal(m.listings.length, 0);
  assert.equal(m.tombstonesApplied.length, 1);
  assert.ok(m.quarantined.some((q) => q.indexerId === "stale"));
});

test("forged tombstone quarantined", () => {
  const l = signed();
  const t1 = E.signTombstone({ listingId: l.listingId, kind: "Delisted", revision: 2, sellerPubkey: l.sellerPubkey }, priv(1));
  const forged = { ...t1, revision: 99 };
  const m = E.mergeIndexerResults([{ indexerId: "x", listings: [l], tombstones: [forged] }], { now: NOW });
  assert.equal(m.listings.length, 1);
  assert.ok(m.quarantined.some((q) => q.indexerId === "x"));
});

test("highest revision listing wins on dedupe", () => {
  const v1 = signed({ revision: 1 });
  const v2 = signed({ revision: 2, title: "Steel bike v2" });
  const m = E.mergeIndexerResults([{ indexerId: "a", listings: [v1] }, { indexerId: "b", listings: [v2] }], { now: NOW });
  assert.equal(m.listings[0].revision, 2);
});

test("expired listing dropped", () => {
  const l = signed({ expiresAt: NOW - 1, endsAt: NOW - 1 });
  const m = E.mergeIndexerResults([{ indexerId: "a", listings: [l] }], { now: NOW });
  assert.equal(m.listings.length, 0);
});

test("federation bounds enforced (MAX_RESPONSES, MAX_HITS_PER_RESPONSE, MAX_TOMBSTONES_PER_RESPONSE)", () => {
  const l = signed();
  const t = E.signTombstone({ listingId: l.listingId, kind: "SoldOut", revision: 2, sellerPubkey: l.sellerPubkey }, priv(1));

  const tooManyResps = Array.from({ length: E.MAX_RESPONSES + 1 }, (_, i) => ({ indexerId: `idx-${i}`, listings: [] }));
  assert.throws(() => E.mergeIndexerResults(tooManyResps, { now: NOW }), /MAX_RESPONSES/);

  const tooManyHits = Array.from({ length: E.MAX_HITS_PER_RESPONSE + 1 }, () => l);
  assert.throws(() => E.mergeIndexerResults([{ indexerId: "flood", listings: tooManyHits }], { now: NOW }), /MAX_HITS_PER_RESPONSE/);

  const tooManyTombs = Array.from({ length: E.MAX_TOMBSTONES_PER_RESPONSE + 1 }, () => t);
  assert.throws(() => E.mergeIndexerResults([{ indexerId: "flood", listings: [], tombstones: tooManyTombs }], { now: NOW }), /MAX_TOMBSTONES_PER_RESPONSE/);
});

test("TrustedCircle real ciphertext box: zero plaintext on wire, wrong-key opacity, MAC tamper rejection", () => {
  const sealed = E.sealTrustedCircleListing(
    base({ listingId: "circle-1", title: "Secret Rare Tool", priceAtomic: "7777777", zip3: "941", geohash: "9q8yy" }),
    priv(1),
    CIRCLE_KEY,
  );
  const merged = E.mergeIndexerResults([{ indexerId: "mirror-a", listings: [sealed] }], { now: NOW });
  assert.equal(merged.listings.length, 1);
  assert.equal(merged.quarantined.length, 0);

  // Wire / merged.listings entry contains ZERO plaintext title, price, zip3, or geohash
  const wire = merged.listings[0];
  assert.equal(wire.visibility, "TrustedCircle");
  assert.equal(typeof wire.sealedBoxHex, "string");
  assert.equal(typeof wire.macHex, "string");
  assert.equal(wire.title, undefined);
  assert.equal(wire.priceAtomic, undefined);
  assert.equal(wire.zip3, undefined);
  assert.equal(wire.geohash, undefined);
  const wireJson = JSON.stringify(wire);
  assert.equal(wireJson.includes("Secret Rare Tool"), false);
  assert.equal(wireJson.includes("7777777"), false);
  assert.equal(wireJson.includes("9q8yy"), false);

  // Locked (no key) or wrong key reveals NOTHING
  assert.equal(E.publicView(wire), null);
  assert.equal(E.publicView(wire, { circleKeyHex: WRONG_CIRCLE_KEY }), null);
  assert.equal(E.filterListings(merged.listings, {}).length, 0);
  assert.equal(E.filterListings(merged.listings, { circleKeyHex: WRONG_CIRCLE_KEY }).length, 0);
  assert.throws(() => E.openTrustedCircleListing(wire, WRONG_CIRCLE_KEY), /MAC/);

  // Tampered MAC or ciphertext fails decryption
  const flippedMac = (wire.macHex[0] === "0" ? "1" : "0") + wire.macHex.slice(1);
  assert.throws(() => E.openTrustedCircleListing({ ...wire, macHex: flippedMac }, CIRCLE_KEY));
  const flippedBox = (wire.sealedBoxHex[0] === "0" ? "1" : "0") + wire.sealedBoxHex.slice(1);
  assert.throws(() => E.openTrustedCircleListing({ ...wire, sealedBoxHex: flippedBox }, CIRCLE_KEY));

  // Correct key decrypts and verifies inner signature
  const unlocked = E.filterListings(merged.listings, { circleKeyHex: CIRCLE_KEY });
  assert.equal(unlocked.length, 1);
  assert.equal(unlocked[0].title, "Secret Rare Tool");
  assert.equal(unlocked[0].priceAtomic, "7777777");
  assert.equal(unlocked[0].trustedCircle, true);
  const unlockedJson = JSON.stringify(unlocked);
  assert.equal(unlockedJson.includes("member"), false);
  assert.equal(unlockedJson.includes("email"), false);
  assert.equal(unlockedJson.includes("phone"), false);

  // Unsealed plaintext trustedCircle listing from rogue indexer is quarantined and dropped
  const unsealed = signed({ trustedCircle: true, listingId: "leak-1" });
  const mUnsealed = E.mergeIndexerResults([{ indexerId: "leaky-mirror", listings: [unsealed] }], { now: NOW });
  assert.equal(mUnsealed.listings.length, 0);
  assert.ok(mUnsealed.quarantined.some((q) => q.indexerId === "leaky-mirror" && q.reasons.includes("unsealed-trusted-circle-listing")));
});

test("unsigned indexer-supplied trust is ignored; local wotScores controls trust & sort", () => {
  const pub1 = E.privToPubHex(priv(1));
  const pub2 = E.privToPubHex(priv(2));
  // Malicious indexer injects fake huge trust score on seller 1
  const fakeHigh = { ...signed({ listingId: "a1", sellerPubkey: pub1 }, priv(1)), trust: { verifiedBy: 99999, trades: 99999 } };
  const honest = { ...signed({ listingId: "b2", sellerPubkey: pub2 }, priv(2)), trust: { verifiedBy: 0, trades: 0 } };
  const merged = E.mergeIndexerResults([{ indexerId: "rogue-boost", listings: [fakeHigh, honest] }], { now: NOW });

  // Without local wotScores, both have 0 trust (fake boost stripped/ignored)
  const noWot = E.filterListings(merged.listings, { sort: "trust" });
  assert.deepEqual(noWot.map((x) => x.trust), [{ verifiedBy: 0, trades: 0 }, { verifiedBy: 0, trades: 0 }]);

  // With local buyer wotScores trusting seller 2, seller 2 ranks first
  const wotScores = new Map([[pub2, { verifiedBy: 15, trades: 42 }]]);
  const withWot = E.filterListings(merged.listings, { sort: "trust", wotScores });
  assert.equal(withWot[0].listingId, "b2");
  assert.deepEqual(withWot[0].trust, { verifiedBy: 15, trades: 42 });
  assert.deepEqual(withWot[1].trust, { verifiedBy: 0, trades: 0 });
  assert.match(E.trustStrip(withWot[0]), /Verified by 15 people in your network · 42 trades · 0% Direct Pay/);
});

test("filter by max BigInt price, zip, geohash, delivery, query", () => {
  const a = signed();
  const b = signed({ listingId: "sofa-2", title: "Sofa", category: "furniture", priceAtomic: "900000000", zip3: "606", geohash: "dp3wm", delivery: "shipped" });
  const all = [a, b];
  assert.equal(E.filterListings(all, { maxPriceAtomic: "300000000" }).length, 1);
  assert.equal(E.filterListings(all, { zip3: "941" })[0].listingId, "bike-001");
  assert.equal(E.filterListings(all, { geohash: "9q8" }).length, 1);
  assert.equal(E.filterListings(all, { delivery: "shipped" }).length, 1);
  assert.equal(E.filterListings(all, { query: "sofa" }).length, 1);
  assert.throws(() => E.filterListings(all, { zip3: "94" }));
});

test("sort by price uses BigInt and ending/trust sort work", () => {
  const pub1 = E.privToPubHex(priv(1));
  const pub2 = E.privToPubHex(priv(2));
  const a = signed({ priceAtomic: "900000000", endsAt: NOW + 9000, sellerPubkey: pub1 }, priv(1));
  const b = signed({ listingId: "x2", priceAtomic: "100000000", endsAt: NOW + 1000, sellerPubkey: pub2 }, priv(2));
  const wotScores = { [pub2]: { verifiedBy: 99, trades: 1 } };
  assert.equal(E.filterListings([a, b], { sort: "price" })[0].listingId, "x2");
  assert.equal(E.filterListings([a, b], { sort: "ending" })[0].listingId, "x2");
  assert.equal(E.filterListings([a, b], { sort: "trust", wotScores })[0].listingId, "x2");
});

test("commerce link checksum golden parity + strict commerce_link.rs validation", () => {
  const pk = E.privToPubHex(priv(1));
  const arb = E.privToPubHex(priv(2));
  const validSig = E.bytesToHex(E.signEcdsaDer(priv(1), E.sha256("commerce-link-test")));
  const { r, s } = E.decodeDerSig(E.hexToBytes(validSig));
  const highSSig = E.bytesToHex(E.encodeDerSig(r, E.N - s));

  const link = E.buildCommerceLinkUri({ kind: "pay", pk, asset: "MSC", amt: 250000000n, net: "mainnet", rails: ["msc-l1", "btc-ln"], exp: 1800000000 });
  const body = link.uri.slice(0, link.uri.lastIndexOf("&cs="));
  const expected = crypto.createHash("sha256").update(Buffer.concat([Buffer.from("Mastercoin:CommerceLinkCS:v1\0"), Buffer.from(body)])).digest("hex").slice(0, 8);
  assert.equal(link.checksum, expected);
  assert.deepEqual(E.verifyCommerceLinkChecksum(link.uri), { ok: true, kind: "pay", signed: false, checksum: expected });
  assert.throws(() => E.verifyCommerceLinkChecksum(link.uri.replace("amt=250000000", "amt=1")));

  // Valid signed link sets signed: true
  const signedLink = E.buildCommerceLinkUri({ kind: "pay", pk, asset: "MSC", amt: 100n, net: "regtest", rails: ["msc-l1"], exp: 1800000000, sig: validSig });
  assert.equal(E.verifyCommerceLinkChecksum(signedLink.uri).signed, true);

  // buildCommerceLinkUri rejects off-curve arb, non-canonical exp (" 0x10 ", floats, > MAX_EXPIRY_UNIX, > u64::MAX), high-S sig
  assert.throws(() => E.buildCommerceLinkUri({ kind: "escrow", pk, asset: "MSC", amt: 100n, net: "signet", rails: ["msc-l1"], exp: 1800000000, arb: OFF_CURVE_PUB, to: 144, fee: 50 }));
  for (const badExp of [" 0x10 ", "0x10", "01", "+1", "1.5", 1.5, 0, 0n, 4102444801, 4102444801n, "18446744073709551616", 18446744073709551616n]) {
    assert.throws(
      () => E.buildCommerceLinkUri({ kind: "pay", pk, asset: "MSC", amt: 100n, net: "regtest", rails: ["msc-l1"], exp: badExp }),
      `expected exp=${String(badExp)} to throw`,
    );
  }
  assert.throws(() => E.buildCommerceLinkUri({ kind: "pay", pk, asset: "MSC", amt: 100n, net: "regtest", rails: ["msc-l1"], exp: 1800000000, sig: highSSig }));

  // Helper to append valid checksum to crafted raw URI body so we test parser validation beyond checksum
  const withCs = (rawBody) => `${rawBody}&cs=${E.commerceLinkChecksum(rawBody)}`;

  // Out-of-order params rejected
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://pay?asset=MSC&pk=${pk}&amt=100&net=regtest&rails=msc-l1&exp=1800000000`)));
  // Duplicate param rejected
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://pay?pk=${pk}&pk=${pk}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=1800000000`)));
  // Unknown param rejected
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://pay?pk=${pk}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=1800000000&evil=1`)));
  // Cross-kind escrow params on pay rejected
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://pay?pk=${pk}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=1800000000&arb=${arb}&to=144&fee=50`)));
  // Missing escrow params on escrow rejected
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://escrow?pk=${pk}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=1800000000`)));
  // Off-curve pk / off-curve arb / self-arb rejected
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://pay?pk=${OFF_CURVE_PUB}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=1800000000`)));
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://escrow?pk=${pk}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=1800000000&arb=${OFF_CURVE_PUB}&to=144&fee=50`)));
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://escrow?pk=${pk}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=1800000000&arb=${pk}&to=144&fee=50`)));
  // Fee > 1000, timeout < 6 or > 100800, amt out of bounds, exp out of bounds rejected
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://escrow?pk=${pk}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=1800000000&arb=${arb}&to=144&fee=1001`)));
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://escrow?pk=${pk}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=1800000000&arb=${arb}&to=5&fee=50`)));
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://escrow?pk=${pk}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=1800000000&arb=${arb}&to=100801&fee=50`)));
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://pay?pk=${pk}&asset=MSC&amt=0&net=regtest&rails=msc-l1&exp=1800000000`)));
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://pay?pk=${pk}&asset=MSC&amt=9223372036854775808&net=regtest&rails=msc-l1&exp=1800000000`)));
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://pay?pk=${pk}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=4102444801`)));
  // Malformed or high-S sig rejected (never sets signed: true)
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://pay?pk=${pk}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=1800000000&sig=${highSSig}`)));
  assert.throws(() => E.verifyCommerceLinkChecksum(withCs(`mastercoin://pay?pk=${pk}&asset=MSC&amt=100&net=regtest&rails=msc-l1&exp=1800000000&sig=3006020181020101`)));
});

test("escrow link rules: arb distinct, timeout/fee bounds, pay rejects escrow terms", () => {
  const pk = E.privToPubHex(priv(1));
  const arb = E.privToPubHex(priv(2));
  const esc = E.buildCommerceLinkUri({ kind: "escrow", pk, asset: "MSC", amt: 100n, net: "signet", rails: ["msc-l1"], exp: 1800000000, arb, to: 144, fee: 50 });
  assert.ok(esc.uri.startsWith("mastercoin://escrow?"));
  assert.equal(E.verifyCommerceLinkChecksum(esc.uri).kind, "escrow");
  assert.throws(() => E.buildCommerceLinkUri({ kind: "escrow", pk, asset: "MSC", amt: 100n, net: "signet", rails: ["msc-l1"], exp: 1, arb: pk, to: 144, fee: 50 }));
  assert.throws(() => E.buildCommerceLinkUri({ kind: "pay", pk, asset: "MSC", amt: 100n, net: "signet", rails: ["msc-l1"], exp: 1, arb, to: 144, fee: 50 }));
});

test("Doorstep QR Meetup Mode: subscriptions.rs DoorstepDeliveryPair parity & negative cases", () => {
  const txid = "11".repeat(32);
  const tranche = 7;
  const secretHex = "00".repeat(31) + "01"; // scalar = 1 -> G
  const d = E.buildDoorstepPayload({ txid, tranche, secret: secretHex });

  // Upfront deliveryPoint = scalarMulG(secret) == generator point G
  assert.equal(d.deliveryPoint, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
  assert.equal(d.deliveryPoint, E.scalarMulG(secretHex));

  // Golden parity against exact subscriptions.rs preimage:
  // sha256("Mastercoin:DoorstepDeliveryQr:v1\0" || txid_32bytes || tranche_be32 || secret_32bytes)
  const trancheBuf = Buffer.alloc(4);
  trancheBuf.writeUInt32BE(tranche, 0);
  const expectedCs = crypto
    .createHash("sha256")
    .update(Buffer.concat([
      Buffer.from("Mastercoin:DoorstepDeliveryQr:v1\0"),
      Buffer.from(txid, "hex"),
      trancheBuf,
      Buffer.from(secretHex, "hex"),
    ]))
    .digest("hex");
  assert.equal(d.checksum, expectedCs);
  assert.equal(d.uri, `mastercoin://delivery-confirm?txid=${txid}&tranche=${tranche}&secret=${secretHex}&cs=${expectedCs}`);

  // Valid claim verifies
  assert.equal(E.verifyDoorstepClaim(d.uri, txid, tranche, d.deliveryPoint), true);

  // Negative cases
  const otherPoint = E.privToPubHex(priv(2));
  assert.equal(E.verifyDoorstepClaim(d.uri, "22".repeat(32), tranche, d.deliveryPoint), false); // wrong txid
  assert.equal(E.verifyDoorstepClaim(d.uri, txid, tranche + 1, d.deliveryPoint), false); // wrong tranche
  assert.equal(E.verifyDoorstepClaim(d.uri, txid, tranche, otherPoint), false); // wrong deliveryPoint
  assert.equal(E.verifyDoorstepClaim(d.uri.slice(0, -1) + (expectedCs.endsWith("0") ? "1" : "0"), txid, tranche, d.deliveryPoint), false); // tampered cs
  assert.equal(E.verifyDoorstepClaim(d.uri + "&extra=1", txid, tranche, d.deliveryPoint), false); // extra param
  assert.equal(E.verifyDoorstepClaim(`mastercoin://delivery-confirm?tranche=${tranche}&txid=${txid}&secret=${secretHex}&cs=${expectedCs}`, txid, tranche, d.deliveryPoint), false); // wrong param order
  assert.equal(E.verifyDoorstepClaim(`mastercoin://delivery-confirm?txid=${txid}&tranche=07&secret=${secretHex}&cs=${expectedCs}`, txid, tranche, d.deliveryPoint), false); // non-canonical tranche
  assert.equal(E.verifyDoorstepClaim(d.uri.replace("delivery-confirm", "doorstep"), txid, tranche, d.deliveryPoint), false); // wrong scheme
  assert.throws(() => E.buildDoorstepPayload({ txid, tranche: 0, secret: "00".repeat(32) })); // zero scalar rejected
});

test("QR invariants V1", () => {
  const qr = E.encodeQrByteM("HELLO");
  assert.equal(qr.version, 1);
  assert.equal(qr.size, 21);
  assert.equal(qr.quietZone, 4);
  assert.equal(qr.modules.length, 21);
  assert.equal(qr.modules[20 - 12 + 4][8] !== undefined, true);
  assert.equal(qr.modules[qr.size - 8][8], true);
  for (let i = 8; i < qr.size - 8; i++) assert.equal(qr.modules[6][i], i % 2 === 0);
  const svg = E.qrSvgString("HELLO", 4);
  assert.ok(svg.includes('viewBox="0 0 116 116"'));
  assert.ok(svg.includes("#ffffff"));
});

test("QR oversized payload fails closed", () => {
  assert.throws(() => E.encodeQrByteM("x".repeat(2000)));
});

test("QR for commerce URI auto-sizes", () => {
  const link = E.buildCommerceLinkUri({ kind: "pay", pk: E.privToPubHex(priv(1)), asset: "MSC", amt: 100n, net: "regtest", rails: ["msc-l1"], exp: 1800000000 });
  const qr = E.encodeQrByteM(link.uri);
  assert.ok(qr.version >= 5 && qr.version <= 22);
  assert.equal(qr.size, 17 + 4 * qr.version);
});

test("MSCM1 message preview has no email/phone", () => {
  const l = signed();
  const p = E.buildMessagePreview(l, E.privToPubHex(priv(9)), "Hi there");
  assert.equal(p.scheme, "MSCM1");
  const j = JSON.stringify(p);
  assert.equal(j.includes("email"), false);
  assert.equal(j.includes("phone"), false);
});

test("delivery labels", () => {
  assert.match(E.deliveryLabel("pickup"), /Doorstep QR/);
  assert.match(E.deliveryLabel("same-day"), /Same-Day 3PL/);
});

test("hygiene & app.js UI safety invariants (no unsafe DOM sinks, CSP, no CDN, stale QR clear, unsigned banner)", () => {
  const dir = new URL("../", import.meta.url);
  const app = fs.readFileSync(new URL("app.js", dir), "utf8");
  const html = fs.readFileSync(new URL("index.html", dir), "utf8");
  const eng = fs.readFileSync(new URL("classifieds_engine.mjs", dir), "utf8");
  for (const src of [app, eng]) {
    assert.equal(src.includes("inner" + "HTML"), false);
    assert.equal(src.includes("outer" + "HTML"), false);
    assert.equal(src.includes("insertAdjacent" + "HTML"), false);
  }
  assert.equal(/\son\w+\s*=/i.test(html), false);
  assert.ok(html.includes("default-src 'self'"));
  assert.ok(html.includes("script-src 'self'"));
  assert.equal(/src="https?:/i.test(html), false);
  assert.equal(app.includes("parse" + "Float"), false);

  // Verify app.js clears stale QR/output on listing switch
  const showActionBody = app.slice(app.indexOf("function showAction("), app.indexOf("function render("));
  assert.ok(showActionBody.includes('$("qr-host").replaceChildren()'));
  assert.ok(showActionBody.includes('out.textContent = ""'));

  // Verify BOTH payBtn and escBtn emit explicit UNSIGNED DRAFT warning
  const unsignedMatches = showActionBody.match(/UNSIGNED DRAFT — sign in wallet before paying/g) || [];
  assert.equal(unsignedMatches.length, 2);

  // Verify app.js never leaks undecrypted TrustedCircle count via merged.listings.length
  assert.equal(app.includes("merged.listings.length"), false);
});

test("scoreSorters ranks honest coverage #1, penalizes omission & revoked exposure, and zeroes quarantined sorters", () => {
  const s1 = priv(1);
  const s2 = priv(2);
  const s3 = priv(3);
  const l1 = signed({ listingId: "l-1", title: "Bike", sellerPubkey: E.privToPubHex(s1) }, s1);
  const l2 = signed({ listingId: "l-2", title: "Desk", sellerPubkey: E.privToPubHex(s2) }, s2);
  const lScam = signed({ listingId: "scam-1", title: "Scam", sellerPubkey: E.privToPubHex(s3) }, s3);
  const lSold = signed({ listingId: "sold-1", title: "Old", sellerPubkey: E.privToPubHex(s1) }, s1);
  const tomb = E.signTombstone(
    { listingId: "sold-1", kind: "SoldOut", revision: 2, sellerPubkey: E.privToPubHex(s1) },
    s1,
  );
  const tampered = { ...l1, priceAtomic: "1" };

  const responses = [
    { indexerId: "best-honest", listings: [l1, l2], tombstones: [tomb] },
    { indexerId: "omitting", listings: [l1], tombstones: [tomb] },
    { indexerId: "scam-host", listings: [l1, l2, lScam], tombstones: [tomb] },
    { indexerId: "rogue", listings: [tampered, lSold], tombstones: [] },
  ];
  const merged = E.mergeIndexerResults(responses, { now: NOW });
  const ranked = E.scoreSorters(responses, merged, { revokedSellers: new Set([E.privToPubHex(s3)]) });

  assert.equal(ranked[0].indexerId, "best-honest");
  assert.equal(ranked[0].honestyScore, 100);
  assert.equal(ranked[0].quarantined, false);
  const byId = new Map(ranked.map((r) => [r.indexerId, r]));
  assert.equal(byId.get("omitting").omissionCount, 1);
  assert.equal(byId.get("omitting").honestyScore, 95);
  assert.equal(byId.get("scam-host").revokedSellerExposure, 1);
  assert.equal(byId.get("scam-host").honestyScore, 90);
  assert.equal(byId.get("rogue").quarantined, true);
  assert.equal(byId.get("rogue").honestyScore, 0);
});

test("filterListings enforces revokedSellers hard-exclusion and enabledIndexers seenOn toggle", () => {
  const s1 = priv(1);
  const s2 = priv(2);
  const l1 = signed({ listingId: "a-1", title: "Only A", sellerPubkey: E.privToPubHex(s1) }, s1);
  const l2 = signed({ listingId: "b-1", title: "Only B", sellerPubkey: E.privToPubHex(s2) }, s2);
  const merged = E.mergeIndexerResults(
    [
      { indexerId: "sorter-a", listings: [l1], tombstones: [] },
      { indexerId: "sorter-b", listings: [l2], tombstones: [] },
    ],
    { now: NOW },
  );

  // Revoking seller 1 hard-excludes l1 even when both sorters are enabled
  const afterRevoke = E.filterListings(merged.listings, {
    revokedSellers: new Set([E.privToPubHex(s1)]),
    seenOnByKey: merged.seenOn,
  });
  assert.deepEqual(afterRevoke.map((x) => x.listingId), ["b-1"]);

  // Disabling sorter-b shows only listings seen on sorter-a
  const onlyA = E.filterListings(merged.listings, {
    enabledIndexers: new Set(["sorter-a"]),
    seenOnByKey: merged.seenOn,
  });
  assert.deepEqual(onlyA.map((x) => x.listingId), ["a-1"]);
  assert.deepEqual(onlyA[0].seenOn, ["sorter-a"]);

  // Disabling all sorters yields empty list
  const none = E.filterListings(merged.listings, {
    enabledIndexers: new Set(),
    seenOnByKey: merged.seenOn,
  });
  assert.equal(none.length, 0);
});

test("buildWalletHandoffUrl validates schemes, loopback rules, and blocks SSRF/userinfo/injection", () => {
  const pk = E.privToPubHex(priv(1));
  const link = E.buildCommerceLinkUri({
    kind: "pay",
    pk,
    asset: "MSC",
    amt: 100n,
    net: "signet",
    rails: ["msc-l1"],
    exp: 1800000000,
  });

  const prod = E.buildWalletHandoffUrl(link.uri);
  assert.equal(prod, `https://wallet.mastercoin.org/#commerce=${encodeURIComponent(link.uri)}`);
  const local = E.buildWalletHandoffUrl(link.uri, "http://127.0.0.1:8080");
  assert.ok(local.startsWith("http://127.0.0.1:8080/#commerce="));

  // Rejected URI schemes & wallet base URLs
  assert.throws(() => E.buildWalletHandoffUrl("javascript:alert(1)"));
  assert.throws(() => E.buildWalletHandoffUrl("https://evil.example/pay"));
  assert.throws(() => E.buildWalletHandoffUrl(link.uri, "javascript:alert(1)"));
  assert.throws(() => E.buildWalletHandoffUrl(link.uri, "http://wallet.mastercoin.org"));
  assert.throws(() => E.buildWalletHandoffUrl(link.uri, "https://user:pass@wallet.mastercoin.org"));
  assert.throws(() => E.buildWalletHandoffUrl(link.uri, "https://169.254.169.254"));
  assert.throws(() => E.buildWalletHandoffUrl(link.uri, "https://10.0.0.1"));
  assert.throws(() => E.buildWalletHandoffUrl(link.uri, "https://wallet.mastercoin.org?evil=1"));
  assert.throws(() => E.buildWalletHandoffUrl(link.uri, "https://wallet.mastercoin.org#frag"));
});

test("verifyDcanRecordProvenance validates 65-byte DCAN v1 anchor, owner, vault status, and anti-stranger-release legal holds", () => {
  const ownerPub = E.privToPubHex(priv(1));
  const otherPub = E.privToPubHex(priv(2));
  const chainHashHex = E.sha256Hex(E.utf8ToBytes("bike-chain-event-1"));
  const anchor = E.encodeDcanRecordAnchor({ epochSeq: 9n, entryCount: 1, chainHashHex, profile: E.DCAN_RECORD_PROFILE });
  assert.equal(anchor.dcanHex.length, 130);
  assert.ok(anchor.dcanHex.startsWith("4443414e01"));

  const baseRec = {
    vaultId: "vault-bike-1",
    vaultStatus: "Active",
    ownerPubkey: ownerPub,
    dcanHex: anchor.dcanHex,
    chainHashHex,
    profile: E.DCAN_RECORD_PROFILE,
    legalHolds: [],
    holdReleases: [],
  };

  const ok = E.verifyDcanRecordProvenance(baseRec, ownerPub);
  assert.equal(ok.ok, true);
  assert.equal(ok.verified, true);
  assert.equal(ok.legalHoldActive, false);
  assert.equal(ok.epochSeq, "9");

  // Owner mismatch, inactive vault, Merkle mismatch, profile mismatch
  assert.equal(E.verifyDcanRecordProvenance(baseRec, otherPub).code, "deny/owner_mismatch");
  assert.equal(E.verifyDcanRecordProvenance({ ...baseRec, vaultStatus: "Frozen" }, ownerPub).code, "deny/vault_not_active");
  assert.equal(E.verifyDcanRecordProvenance({ ...baseRec, chainHashHex: "ff".repeat(32) }, ownerPub).code, "deny/merkle_mismatch");
  assert.equal(E.verifyDcanRecordProvenance({ ...baseRec, profile: "mastercoin-title/v1" }, ownerPub).code, "deny/profile_mismatch");

  // Stranger release, cross-vault release, and pre-dated release MUST NOT clear hold
  const heldRec = {
    ...baseRec,
    legalHolds: [{ holdId: "hold-1", vaultId: "vault-bike-1", placedBy: "court-a", placedUnix: "1800000100" }],
    holdReleases: [
      { holdId: "hold-1", vaultId: "vault-bike-1", releasedBy: "stranger", releasedUnix: "1800000200" },
      { holdId: "hold-1", vaultId: "vault-other", releasedBy: "court-a", releasedUnix: "1800000200" },
      { holdId: "hold-1", vaultId: "vault-bike-1", releasedBy: "court-a", releasedUnix: "1800000099" },
    ],
  };
  const denied = E.verifyDcanRecordProvenance(heldRec, ownerPub);
  assert.equal(denied.verified, false);
  assert.equal(denied.legalHoldActive, true);
  assert.equal(denied.code, "deny/legal_hold_active");
  assert.deepEqual(
    denied.rejectedReleases.map((r) => r.reason),
    ["stranger_release_denied", "cross_vault_release", "release_before_hold"],
  );

  // Legitimate release from same authority & vault at >= placedUnix clears hold
  const cleared = E.verifyDcanRecordProvenance({
    ...heldRec,
    holdReleases: [
      ...heldRec.holdReleases,
      { holdId: "hold-1", vaultId: "vault-bike-1", releasedBy: "court-a", releasedUnix: "1800000100" },
    ],
  }, ownerPub);
  assert.equal(cleared.verified, true);
  assert.equal(cleared.legalHoldActive, false);
});

test("filterListings enforces legal-hold hard-exclusion & recordVerifiedOnly; scoreSorters quarantines legal-hold-suppression", () => {
  const s1 = priv(1);
  const s2 = priv(2);
  const s3 = priv(3);
  const p1 = E.privToPubHex(s1);
  const p2 = E.privToPubHex(s2);
  const p3 = E.privToPubHex(s3);

  const lVerified = signed({ listingId: "rec-ok", title: "Verified Bike", sellerPubkey: p1 }, s1);
  const lUnanchored = signed({ listingId: "unanchored", title: "Plain Sofa", sellerPubkey: p2 }, s2);
  const lHeld = signed({ listingId: "held-1", title: "Held Laptop", sellerPubkey: p3 }, s3);

  const chOk = E.sha256Hex(E.utf8ToBytes("ev-ok"));
  const chHeld = E.sha256Hex(E.utf8ToBytes("ev-held"));
  const aOk = E.encodeDcanRecordAnchor({ epochSeq: 1n, entryCount: 1, chainHashHex: chOk });
  const aHeld = E.encodeDcanRecordAnchor({ epochSeq: 2n, entryCount: 1, chainHashHex: chHeld });

  const recordStates = new Map([
    [`${p1}:rec-ok`, {
      vaultId: "v-ok", vaultStatus: "Active", ownerPubkey: p1, dcanHex: aOk.dcanHex, chainHashHex: chOk,
      legalHolds: [], holdReleases: [],
    }],
    [`${p3}:held-1`, {
      vaultId: "v-held", vaultStatus: "Active", ownerPubkey: p3, dcanHex: aHeld.dcanHex, chainHashHex: chHeld,
      legalHolds: [{ holdId: "h-9", vaultId: "v-held", placedBy: "authority", placedUnix: "1800000000" }],
      holdReleases: [],
    }],
  ]);

  const responses = [
    { indexerId: "honest-suppressor", listings: [lVerified, lUnanchored], tombstones: [] },
    { indexerId: "hold-violator", listings: [lVerified, lUnanchored, lHeld], tombstones: [] },
  ];
  const merged = E.mergeIndexerResults(responses, { now: NOW });

  // Legal-hold item is hard-excluded even when recordVerifiedOnly is false
  const all = E.filterListings(merged.listings, { recordStates, recordVerifiedOnly: false });
  assert.deepEqual(all.map((x) => x.listingId).sort(), ["rec-ok", "unanchored"]);
  assert.equal(all.find((x) => x.listingId === "rec-ok").recordProvenance.verified, true);
  assert.equal(all.find((x) => x.listingId === "unanchored").recordProvenance, undefined);

  // recordVerifiedOnly keeps only DCAN-verified listings
  const onlyRec = E.filterListings(merged.listings, { recordStates, recordVerifiedOnly: true });
  assert.deepEqual(onlyRec.map((x) => x.listingId), ["rec-ok"]);

  // Sorter serving held item is quarantined with 0/100; honest sorter omitting held item scores 100/100
  const ranked = E.scoreSorters(responses, merged, { recordStates });
  const byId = new Map(ranked.map((r) => [r.indexerId, r]));
  assert.equal(byId.get("honest-suppressor").honestyScore, 100);
  assert.equal(byId.get("honest-suppressor").quarantined, false);
  assert.equal(byId.get("honest-suppressor").omissionCount, 0);
  assert.equal(byId.get("hold-violator").quarantined, true);
  assert.equal(byId.get("hold-violator").honestyScore, 0);
  assert.equal(byId.get("hold-violator").legalHoldExposure, 1);
  assert.ok(byId.get("hold-violator").reasons.includes("legal-hold-suppression"));
});
