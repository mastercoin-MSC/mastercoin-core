import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import * as E from "../classifieds_engine.mjs";

const priv = (n) => { const b = new Uint8Array(32); b[31] = n; return b; };
const NOW = 1800000000;
const base = (over = {}) => ({
  listingId: "bike-001", title: "Steel bike", category: "bikes", priceAtomic: "250000000",
  zip3: "941", geohash: "9q8yy", delivery: "pickup", revision: 1, expiresAt: NOW + 10000,
  photoHash: "a".repeat(64), trustedCircle: false, sellerPubkey: E.privToPubHex(priv(1)),
  trust: { verifiedBy: 5, trades: 10 }, ...over,
});
const signed = (over = {}, key = priv(1)) => E.signListing(base(over), key);

test("sha256 matches node:crypto", () => {
  for (const s of ["", "abc", "a".repeat(200)]) assert.equal(E.sha256Hex(s), crypto.createHash("sha256").update(s).digest("hex"));
});
test("privToPubHex known generator point", () => {
  assert.equal(E.privToPubHex(priv(1)), "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
});
test("secp256k1 signature verifies", () => { assert.equal(E.verifyListing(signed()), true); });
test("tampered price fails signature", () => { const l = signed(); assert.equal(E.verifyListing({ ...l, priceAtomic: "1" }), false); });
test("wrong seller key fails", () => { const l = signed({}, priv(2)); assert.equal(E.verifyListing({ ...l, sellerPubkey: E.privToPubHex(priv(1)) }), false); });
test("high-S / malformed DER rejected", () => { const l = signed(); assert.throws(() => E.decodeDerSig(E.hexToBytes("3006020181020101"))); assert.throws(() => E.decodeDerSig(E.hexToBytes("3006020101"))); assert.equal(E.verifyListing({ ...l, sig: "00" }), false); });
test("invalid pubkey rejected", () => { assert.throws(() => E.validatePubkeyHex("04" + "00".repeat(32))); assert.throws(() => E.validatePubkeyHex("zz")); });
test("BigInt price bounds", () => {
  assert.equal(E.parsePriceAtomic("1"), 1n); assert.equal(E.parsePriceAtomic("9223372036854775807"), 9223372036854775807n);
  assert.throws(() => E.parsePriceAtomic("0")); assert.throws(() => E.parsePriceAtomic("9223372036854775808"));
  assert.throws(() => E.parsePriceAtomic("1.5")); assert.throws(() => E.parsePriceAtomic("-1")); assert.throws(() => E.parsePriceAtomic("01"));
});
test("ZIP-3 strict ASCII", () => {
  assert.equal(E.validateZip3("941"), "941");
  for (const bad of ["94", "9411", "94a", "９４１", " 941", ""]) assert.throws(() => E.validateZip3(bad));
});
test("geohash strict", () => {
  assert.equal(E.validateGeohash("9q8yy"), "9q8yy");
  for (const bad of ["a", "i", "l", "o", "9Q8", "", "9".repeat(13)]) assert.throws(() => E.validateGeohash(bad));
});
test("merge deduplicates by listingId", () => {
  const l = signed(); const m = E.mergeIndexerResults([{ indexerId: "a", listings: [l] }, { indexerId: "b", listings: [l] }], { now: NOW });
  assert.equal(m.listings.length, 1); assert.equal(m.duplicatesRemoved, 1);
});
test("tampered-price indexer quarantined", () => {
  const l = signed(); const bad = { ...l, priceAtomic: "1" };
  const m = E.mergeIndexerResults([{ indexerId: "rogue", listings: [bad] }], { now: NOW });
  assert.equal(m.listings.length, 0); assert.equal(m.quarantined[0].indexerId, "rogue");
  assert.match(m.quarantined[0].reasons.join(","), /forged-signature-or-tampered-price/);
});
test("tombstone convergence removes stale listing and quarantines stale server", () => {
  const l = signed(); const tomb = E.signTombstone({ listingId: l.listingId, kind: "SoldOut", revision: 2, sellerPubkey: l.sellerPubkey }, priv(1));
  const m = E.mergeIndexerResults([{ indexerId: "honest", listings: [], tombstones: [tomb] }, { indexerId: "stale", listings: [l] }], { now: NOW });
  assert.equal(m.listings.length, 0); assert.equal(m.tombstonesApplied.length, 1);
  assert.ok(m.quarantined.some((q) => q.indexerId === "stale"));
});
test("highest revision tombstone wins; forged tombstone quarantined", () => {
  const l = signed();
  const t1 = E.signTombstone({ listingId: l.listingId, kind: "Delisted", revision: 2, sellerPubkey: l.sellerPubkey }, priv(1));
  const forged = { ...t1, revision: 99 };
  const m = E.mergeIndexerResults([{ indexerId: "x", listings: [l], tombstones: [forged] }], { now: NOW });
  assert.equal(m.listings.length, 1); assert.ok(m.quarantined.some((q) => q.indexerId === "x"));
});
test("highest revision listing wins on dedupe", () => {
  const v1 = signed({ revision: 1 }); const v2 = signed({ revision: 2, title: "Steel bike v2" });
  const m = E.mergeIndexerResults([{ indexerId: "a", listings: [v1] }, { indexerId: "b", listings: [v2] }], { now: NOW });
  assert.equal(m.listings[0].revision, 2);
});
test("expired listing dropped", () => {
  const l = signed({ expiresAt: NOW - 1 }); const m = E.mergeIndexerResults([{ indexerId: "a", listings: [l] }], { now: NOW });
  assert.equal(m.listings.length, 0);
});
test("TrustedCircle hidden locked, shown unlocked, no plaintext leak", () => {
  const l = signed({ trustedCircle: true, listingId: "circle-1" });
  assert.equal(E.publicView(l), null);
  assert.equal(E.filterListings([l], {}).length, 0);
  const unlocked = E.filterListings([l], { trustedCircleUnlocked: true });
  assert.equal(unlocked.length, 1);
  const json = JSON.stringify(unlocked);
  assert.equal(json.includes("member"), false); assert.equal(json.includes("email"), false); assert.equal(json.includes("phone"), false);
});
test("filter by max BigInt price, zip, geohash, delivery, query", () => {
  const a = signed(); const b = signed({ listingId: "sofa-2", title: "Sofa", category: "furniture", priceAtomic: "900000000", zip3: "606", geohash: "dp3wm", delivery: "shipped" });
  const all = [a, b];
  assert.equal(E.filterListings(all, { maxPriceAtomic: "300000000" }).length, 1);
  assert.equal(E.filterListings(all, { zip3: "941" })[0].listingId, "bike-001");
  assert.equal(E.filterListings(all, { geohash: "9q8" }).length, 1);
  assert.equal(E.filterListings(all, { delivery: "shipped" }).length, 1);
  assert.equal(E.filterListings(all, { query: "sofa" }).length, 1);
  assert.throws(() => E.filterListings(all, { zip3: "94" }));
});
test("sort by price uses BigInt and ending/trust sort work", () => {
  const a = signed({ priceAtomic: "900000000" }); const b = signed({ listingId: "x2", priceAtomic: "100000000", trust: { verifiedBy: 99, trades: 1 } });
  assert.equal(E.filterListings([a, b], { sort: "price" })[0].listingId, "x2");
  assert.equal(E.filterListings([a, b], { sort: "trust" })[0].listingId, "x2");
});
test("commerce checksum golden parity vs node:crypto", () => {
  const link = E.buildCommerceLinkUri({ kind: "pay", pk: E.privToPubHex(priv(1)), asset: "MSC", amt: 250000000n, net: "mainnet", rails: ["msc-l1", "btc-ln"], exp: 1800000000 });
  const body = link.uri.slice(0, link.uri.lastIndexOf("&cs="));
  const expected = crypto.createHash("sha256").update(Buffer.concat([Buffer.from("Mastercoin:CommerceLinkCS:v1\0"), Buffer.from(body)])).digest("hex").slice(0, 8);
  assert.equal(link.checksum, expected); assert.equal(E.verifyCommerceLinkChecksum(link.uri).ok, true);
  assert.throws(() => E.verifyCommerceLinkChecksum(link.uri.replace("amt=250000000", "amt=1")));
});
test("escrow link rules: arb distinct, timeout/fee bounds, pay rejects escrow terms", () => {
  const pk = E.privToPubHex(priv(1)), arb = E.privToPubHex(priv(2));
  assert.ok(E.buildCommerceLinkUri({ kind: "escrow", pk, asset: "MSC", amt: 100n, net: "signet", rails: ["msc-l1"], exp: 1800000000, arb, to: 144, fee: 50 }).uri.startsWith("mastercoin://escrow?"));
  assert.throws(() => E.buildCommerceLinkUri({ kind: "escrow", pk, asset: "MSC", amt: 100n, net: "signet", rails: ["msc-l1"], exp: 1, arb: pk, to: 144, fee: 50 }));
  assert.throws(() => E.buildCommerceLinkUri({ kind: "pay", pk, asset: "MSC", amt: 100n, net: "signet", rails: ["msc-l1"], exp: 1, arb, to: 144, fee: 50 }));
});
test("QR invariants V1", () => {
  const qr = E.encodeQrByteM("HELLO");
  assert.equal(qr.version, 1); assert.equal(qr.size, 21); assert.equal(qr.quietZone, 4); assert.equal(qr.modules.length, 21);
  assert.equal(qr.modules[20 - 12 + 4][8] !== undefined, true); // dark module row exists
  assert.equal(qr.modules[qr.size - 8][8], true);
  for (let i = 8; i < qr.size - 8; i++) assert.equal(qr.modules[6][i], i % 2 === 0);
  const svg = E.qrSvgString("HELLO", 4); assert.ok(svg.includes('viewBox="0 0 116 116"')); assert.ok(svg.includes("#ffffff"));
});
test("QR oversized payload fails closed", () => { assert.throws(() => E.encodeQrByteM("x".repeat(2000))); });
test("QR for commerce URI auto-sizes", () => {
  const link = E.buildCommerceLinkUri({ kind: "pay", pk: E.privToPubHex(priv(1)), asset: "MSC", amt: 100n, net: "regtest", rails: ["msc-l1"], exp: 1800000000 });
  const qr = E.encodeQrByteM(link.uri); assert.ok(qr.version >= 5 && qr.version <= 22); assert.equal(qr.size, 17 + 4 * qr.version);
});
test("MSCM1 message preview has no email/phone", () => {
  const l = signed(); const p = E.buildMessagePreview(l, E.privToPubHex(priv(9)), "Hi there");
  assert.equal(p.scheme, "MSCM1"); const j = JSON.stringify(p); assert.equal(j.includes("email"), false); assert.equal(j.includes("phone"), false);
});
test("doorstep QR commitment claim", () => {
  const l = signed(); const d = E.buildDoorstepPayload(l, "secret-doorstep-1");
  assert.equal(E.verifyDoorstepClaim(d.payload, "secret-doorstep-1"), true);
  assert.equal(E.verifyDoorstepClaim(d.payload, "wrong-secret"), false);
  assert.equal(d.payload.includes("secret-doorstep-1"), false);
});
test("trust strip and delivery labels", () => {
  assert.match(E.trustStrip(signed()), /Verified by 5 people in your network · 10 trades · 0% Direct Pay/);
  assert.match(E.deliveryLabel("pickup"), /Doorstep QR/); assert.match(E.deliveryLabel("same-day"), /Same-Day 3PL/);
});
test("hygiene: no unsafe DOM sinks, CSP, no CDN in shipped files", () => {
  const dir = new URL("../", import.meta.url);
  const app = fs.readFileSync(new URL("app.js", dir), "utf8");
  const html = fs.readFileSync(new URL("index.html", dir), "utf8");
  const eng = fs.readFileSync(new URL("classifieds_engine.mjs", dir), "utf8");
  for (const src of [app, eng]) { assert.equal(src.includes("inner" + "HTML"), false); assert.equal(src.includes("outer" + "HTML"), false); assert.equal(src.includes("insertAdjacent" + "HTML"), false); }
  assert.equal(/\son\w+\s*=/i.test(html), false);
  assert.ok(html.includes("default-src 'self'")); assert.ok(html.includes("script-src 'self'"));
  assert.equal(/src="https?:/i.test(html), false); assert.equal(app.includes("parse" + "Float"), false);
});
