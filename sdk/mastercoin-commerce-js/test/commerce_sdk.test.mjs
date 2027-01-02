import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  // crypto
  MAX_ATOMIC,
  isValidCompressedPubkeyHex,
  parseExactBigInt,
  sha256Hex,
  // payment_link
  DEFAULT_DRAFT_PK,
  buildPaymentLink,
  computeCommerceLinkChecksum,
  computeMemoHash,
  parsePaymentLink,
  validatePaymentLink,
  // catalog
  EMPTY_MERKLE_ROOT,
  buildCatalog,
  computeCatalogDigest,
  computeGtinShard,
  normalizeGtin14,
  serializeCanonicalJson,
  validateCatalog,
  validateListing,
  // discovery
  isPrivateOrReservedIp,
  makeListingKey,
  mergeIndexerResponses,
  validateCatalogUrl,
  validateOriginUrl,
  validateRedirectTarget,
  // receipt
  LEAF_CHAIN_HASH_LABEL,
  MAX_WITNESS_PREFIX_ENTRIES,
  buildReceiptMerkleTree,
  exportReceiptsToCsv,
  leafHash,
  nodeHash,
  receiptMerkleSplit,
  sanitizeCsvCell,
  verifyInclusionPath,
  verifyReceipt,
} from "../src/index.mjs";

// Valid secp256k1 compressed public keys (G and 2*G)
const PUBKEY_A =
  "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const PUBKEY_B =
  "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const VALID_ONION =
  "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:8333";

function nodeSha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function makeListing(overrides = {}) {
  return {
    listing_id: "sku-001",
    seller_pubkey: PUBKEY_A,
    title: "Mastercoin Hardware Signer",
    price_atomic: "19900",
    asset: "USD",
    category: "electronics",
    network: "mainnet",
    created_at_unix: 1750000000,
    expires_at_unix: 1752592000,
    ...overrides,
  };
}

// ============================================================================
// 1. Crypto & BigInt Primitives
// ============================================================================

test("crypto: pure-JS SHA-256 matches node:crypto across boundary lengths", () => {
  const inputs = [
    "",
    "abc",
    "a".repeat(55),
    "a".repeat(56),
    "a".repeat(63),
    "a".repeat(64),
    "a".repeat(128),
    "Mastercoin:CommerceLinkCS:v1\0test-payload",
    "UTF-8 café 🚀 ₿",
  ];
  for (const s of inputs) {
    assert.equal(sha256Hex(s), nodeSha256Hex(Buffer.from(s, "utf8")));
  }
});

test("crypto: secp256k1 compressed pubkey validation", () => {
  assert.equal(isValidCompressedPubkeyHex(PUBKEY_A), true);
  assert.equal(isValidCompressedPubkeyHex(PUBKEY_B), true);
  // All-zero draft placeholder is NOT a valid curve point
  assert.equal(isValidCompressedPubkeyHex(DEFAULT_DRAFT_PK), false);
  // Invalid prefix 04
  assert.equal(isValidCompressedPubkeyHex("04" + PUBKEY_A.slice(2)), false);
  // Uppercase hex rejected
  assert.equal(isValidCompressedPubkeyHex(PUBKEY_A.toUpperCase()), false);
  // x = 5 has x^3 + 7 = 132 which is non-residue mod p (off-curve)
  assert.equal(
    isValidCompressedPubkeyHex("02" + "0".repeat(63) + "5"),
    false,
  );
});

test("crypto: parseExactBigInt rejects NaN, Infinity, floats, booleans, overflow, leading zeros", () => {
  assert.equal(parseExactBigInt(42n), 42n);
  assert.equal(parseExactBigInt("9223372036854775807", { max: MAX_ATOMIC }), MAX_ATOMIC);
  assert.throws(() => parseExactBigInt(NaN));
  assert.throws(() => parseExactBigInt(Infinity));
  assert.throws(() => parseExactBigInt(-Infinity));
  assert.throws(() => parseExactBigInt(12.34));
  assert.throws(() => parseExactBigInt(true));
  assert.throws(() => parseExactBigInt("01"));
  assert.throws(() => parseExactBigInt("-5"));
  assert.throws(() => parseExactBigInt("9223372036854775808", { max: MAX_ATOMIC }));
});

// ============================================================================
// 2. Payment Links (src/payment_link.mjs)
// ============================================================================

test("payment_link: builds and strictly parses canonical mastercoin-draft://pay? URI", () => {
  const memoHash = computeMemoHash("00012345678905", "WIDGET-1");
  const uri = buildPaymentLink({
    pk: PUBKEY_A,
    asset: "USD",
    amt: 9223372036854775807n,
    net: "mainnet",
    rails: ["btc-ln", "msc-shielded"],
    exp: 1800000000n,
    dest: "msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
    onion: VALID_ONION,
    memo: memoHash,
  });

  assert.ok(uri.startsWith("mastercoin-draft://pay?pk="));
  const parsed = parsePaymentLink(uri, {
    expectedNetwork: "mainnet",
    nowUnix: 1750000000n,
  });
  assert.equal(parsed.pk, PUBKEY_A);
  assert.equal(parsed.isDraftPlaceholderPk, false);
  assert.equal(parsed.asset, "USD");
  assert.equal(parsed.amt, MAX_ATOMIC);
  assert.equal(parsed.net, "mainnet");
  assert.deepEqual(parsed.rails, ["btc-ln", "msc-shielded"]);
  assert.equal(parsed.exp, 1800000000n);
  assert.equal(parsed.dest, "msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq");
  assert.equal(parsed.onion, VALID_ONION);
  assert.equal(parsed.memo, memoHash);
  assert.equal(parsed.canonicalUri, uri);

  // Checksum matches node:crypto with exact commerce_link.rs domain
  const withoutCs = uri.slice(0, uri.lastIndexOf("&cs="));
  const expectedCs = nodeSha256Hex(
    Buffer.from(`Mastercoin:CommerceLinkCS:v1\0${withoutCs}`, "ascii"),
  ).slice(0, 8);
  assert.equal(parsed.cs, expectedCs);
});

test("payment_link: strict RFC 3986 percent-encoding for UTF-8 memo", () => {
  const uri = buildPaymentLink({
    asset: "USD",
    amt: 2500n,
    net: "signet",
    dest: "smsc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
    memo: "Order #42 (Coffee & Tea!)",
  });
  assert.ok(uri.includes("memo=Order%20%2342%20%28Coffee%20%26%20Tea%21%29"));
  const parsed = parsePaymentLink(uri, { expectedNetwork: "signet" });
  assert.equal(parsed.memo, "Order #42 (Coffee & Tea!)");
  assert.equal(parsed.isDraftPlaceholderPk, true);
});

test("payment_link: rejects parameter smuggling (duplicate keys, out-of-order, sig, fragments)", () => {
  const valid = buildPaymentLink({ asset: "USD", amt: 100n, net: "mainnet" });
  const base = valid.slice(0, valid.lastIndexOf("&cs="));

  // Duplicate amt parameter with valid recomputed checksum
  const dupPayload = base.replace("amt=100", "amt=100&amt=999999");
  const dupUri = `${dupPayload}&cs=${computeCommerceLinkChecksum(dupPayload)}`;
  assert.throws(() => parsePaymentLink(dupUri), /Duplicate query key/);

  // Out-of-order parameters (asset before pk)
  const reordered = `mastercoin-draft://pay?asset=USD&pk=${DEFAULT_DRAFT_PK}&amt=100&net=mainnet&rails=btc-ln&exp=1`;
  const reorderedUri = `${reordered}&cs=${computeCommerceLinkChecksum(reordered)}`;
  assert.throws(() => parsePaymentLink(reorderedUri), /Non-canonical parameter order/);

  // Forbidden sig parameter on draft URI
  const withSig = `${base}&sig=${"aa".repeat(64)}`;
  const withSigUri = `${withSig}&cs=${computeCommerceLinkChecksum(withSig)}`;
  assert.throws(() => parsePaymentLink(withSigUri), /Unknown or forbidden query key/);

  // Fragment injection
  assert.throws(() => parsePaymentLink(`${valid}#evil`), /must not contain/);

  // Wrong scheme (mastercoin://pay?)
  assert.throws(
    () => parsePaymentLink(valid.replace("mastercoin-draft://pay?", "mastercoin://pay?")),
    /must start with/,
  );

  // Tampered checksum
  const badCs = valid.slice(0, -1) + (valid.endsWith("0") ? "1" : "0");
  assert.throws(() => parsePaymentLink(badCs), /checksum mismatch/);
});

test("payment_link: rejects control characters and non-canonical percent encoding", () => {
  assert.throws(
    () => buildPaymentLink({ asset: "USD", amt: 100n, memo: "hello\nworld" }),
    /Control characters/,
  );
  assert.throws(
    () => buildPaymentLink({ asset: "USD", amt: 100n, memo: "bad\x00null" }),
    /Control characters/,
  );

  // Percent-encoded NUL byte (%00) with valid checksum
  const valid = buildPaymentLink({ asset: "USD", amt: 100n });
  const base = valid.slice(0, valid.lastIndexOf("&cs="));
  const nulMemo = `${base}&memo=ok%00evil`;
  assert.throws(
    () => parsePaymentLink(`${nulMemo}&cs=${computeCommerceLinkChecksum(nulMemo)}`),
    /Percent-encoded control character/,
  );

  // Lowercase %20 -> %2a non-canonical hex escape
  const lowerEsc = `${base}&memo=hi%2a`;
  assert.throws(
    () => parsePaymentLink(`${lowerEsc}&cs=${computeCommerceLinkChecksum(lowerEsc)}`),
    /Non-canonical or malformed percent-encoding/,
  );
});

test("payment_link: rejects retired prefixes (mscp1, tmscp1, smscp1, rmscp1, mscq1, mscpool1)", () => {
  const retiredAddrs = [
    "mscp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
    "tmscp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
    "smscp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
    "rmscp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
    "mscq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
    "mscpool1qqqqqqqqqqqqqqqqqqqqqqqqqqqq",
  ];
  for (const addr of retiredAddrs) {
    assert.throws(
      () => buildPaymentLink({ asset: "USD", amt: 100n, net: "mainnet", dest: addr }),
      /Retired address prefix/,
    );
    // Also reject if smuggled via raw URI with valid checksum
    const payload = `mastercoin-draft://pay?pk=${DEFAULT_DRAFT_PK}&asset=USD&amt=100&net=mainnet&rails=btc-ln&exp=1&dest=${addr}`;
    const res = validatePaymentLink(`${payload}&cs=${computeCommerceLinkChecksum(payload)}`);
    assert.equal(res.valid, false);
    assert.match(res.error, /Retired address prefix/);
  }
});

test("payment_link: rejects cross-network mismatches and invalid amounts", () => {
  // Signet address on mainnet link
  assert.throws(
    () =>
      buildPaymentLink({
        asset: "USD",
        amt: 500n,
        net: "mainnet",
        dest: "smsc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
      }),
    /Cross-network destination mismatch/,
  );
  // Mainnet address on regtest link
  assert.throws(
    () =>
      buildPaymentLink({
        asset: "USD",
        amt: 500n,
        net: "regtest",
        dest: "msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
      }),
    /Cross-network destination mismatch/,
  );
  // Signet link rejected when caller expects mainnet
  const signetUri = buildPaymentLink({ asset: "USD", amt: 500n, net: "signet" });
  assert.throws(
    () => parsePaymentLink(signetUri, { expectedNetwork: "mainnet" }),
    /Cross-network mismatch/,
  );

  // Overflow, zero, NaN, float amounts
  assert.throws(() => buildPaymentLink({ asset: "USD", amt: 0n }));
  assert.throws(() => buildPaymentLink({ asset: "USD", amt: -1n }));
  assert.throws(() => buildPaymentLink({ asset: "USD", amt: MAX_ATOMIC + 1n }));
  assert.throws(() => buildPaymentLink({ asset: "USD", amt: NaN }));
  assert.throws(() => buildPaymentLink({ asset: "USD", amt: 10.5 }));
});

// ============================================================================
// 3. Catalog Schema, Canonical JSON & Validator (src/catalog.mjs)
// ============================================================================

test("catalog: canonical JSON serializer is deterministic regardless of key insertion order", () => {
  const a = { z: 1, a: { d: "x", b: [3, 2, 1] }, m: true };
  const b = { m: true, a: { b: [3, 2, 1], d: "x" }, z: 1 };
  assert.equal(serializeCanonicalJson(a), serializeCanonicalJson(b));
  assert.equal(computeCatalogDigest(a), computeCatalogDigest(b));
  assert.equal(serializeCanonicalJson(a), '{"a":{"b":[3,2,1],"d":"x"},"m":true,"z":1}');

  // Rejects NaN, Infinity, control chars, raw BigInt, undefined
  assert.throws(() => serializeCanonicalJson({ x: NaN }), /Non-finite/);
  assert.throws(() => serializeCanonicalJson({ x: Infinity }), /Non-finite/);
  assert.throws(() => serializeCanonicalJson({ x: "bad\x07bell" }), /Control character/);
  assert.throws(() => serializeCanonicalJson({ x: 1n }), /Raw BigInt/);
  assert.throws(() => serializeCanonicalJson({ x: undefined }), /Undefined/);
});

test("catalog: builds and validates .well-known/mastercoin-catalog.json with Merkle root and GTIN shard", () => {
  const payLink = buildPaymentLink({
    pk: PUBKEY_A,
    asset: "USD",
    amt: 19900n,
    net: "mainnet",
    exp: 1800000000n,
  });
  const listing = makeListing({
    gtin14: normalizeGtin14("012345678905"),
    geohash: "9vg4",
    zip3_region: "US752",
    payment_link: payLink,
  });

  // Verify GTIN shard matches FEDERATED-COMMERCE-DISCOVERY.md §3.1
  const shard = computeGtinShard("012345678905");
  const expectedShard = createHash("sha256")
    .update(Buffer.from("Mastercoin/GtinShard/v1\0" + "00012345678905", "utf8"))
    .digest()[0];
  assert.equal(shard, expectedShard);

  const catalog = buildCatalog({
    merchant_pubkey: PUBKEY_A,
    origin: "https://shop.example.com",
    revision: 1,
    issued_at_unix: 1750000000,
    expires_at_unix: 1750086400,
    network: "mainnet",
    entries: [listing],
    name: "Example Shop",
  });

  const check = validateCatalog(catalog, {
    nowUnix: 1750000100,
    expectedOrigin: "https://shop.example.com",
    expectedNetwork: "mainnet",
  });
  assert.equal(check.valid, true);
  assert.equal(check.entryCount, 1);
  assert.equal(check.merkleRoot, catalog.catalog_merkle_root);
  assert.equal(check.digest, computeCatalogDigest(catalog));

  // Empty catalog sentinel
  const emptyCat = buildCatalog({
    merchant_pubkey: PUBKEY_A,
    origin: "https://shop.example.com",
    revision: 2,
    prev_manifest_digest: check.digest,
    issued_at_unix: 1750000200,
    expires_at_unix: 1750086600,
    network: "mainnet",
    entries: [],
  });
  assert.equal(emptyCat.catalog_merkle_root, EMPTY_MERKLE_ROOT);
  assert.equal(validateCatalog(emptyCat, { nowUnix: 1750000300 }).valid, true);
});

test("catalog: fail-closed rejection of tampered Merkle root, unknown keys, TTL overflow, bad GTIN", () => {
  const catalog = buildCatalog({
    merchant_pubkey: PUBKEY_A,
    origin: "https://shop.example.com",
    revision: 1,
    issued_at_unix: 1750000000,
    expires_at_unix: 1750086400,
    network: "mainnet",
    entries: [makeListing()],
  });

  // Tampered merkle root
  const tampered = { ...catalog, catalog_merkle_root: "ff".repeat(32) };
  assert.equal(validateCatalog(tampered).valid, false);

  // Unknown top-level key
  const extraKey = { ...catalog, promoted_rank: 999 };
  assert.equal(validateCatalog(extraKey).valid, false);

  // Manifest TTL > 30 days
  const longTtl = { ...catalog, expires_at_unix: 1750000000 + 31 * 86400 };
  assert.equal(validateCatalog(longTtl).valid, false);

  // Expired at nowUnix
  assert.equal(validateCatalog(catalog, { nowUnix: 1750086400 }).valid, false);

  // All-zero GTIN and bad check digit
  assert.throws(() => normalizeGtin14("00000000000000"), /All-zero GTIN/);
  assert.throws(() => normalizeGtin14("00012345678909"), /check digit/);

  // Listing with mismatched payment_link amount
  const badListing = makeListing({
    price_atomic: "19900",
    payment_link: buildPaymentLink({ asset: "USD", amt: 99999n, net: "mainnet" }),
  });
  const lCheck = validateListing(badListing);
  assert.equal(lCheck.valid, false);
  assert.ok(lCheck.errors.some((e) => e.includes("does not match listing price_atomic")));
});

// ============================================================================
// 4. Discovery Merger & SSRF Guards (src/discovery.mjs)
// ============================================================================

test("discovery: multi-indexer quorum merge and cross-seller (sellerPubkey, listingId) isolation", () => {
  // Seller A and Seller B both use listing_id "shared-sku-1"
  const listingA = makeListing({ listing_id: "shared-sku-1", seller_pubkey: PUBKEY_A, price_atomic: "5000" });
  const listingB = makeListing({ listing_id: "shared-sku-1", seller_pubkey: PUBKEY_B, price_atomic: "7000" });

  // Seller B tombstones their own "shared-sku-1" — MUST NOT censor Seller A's "shared-sku-1"!
  const tombstoneB = {
    seller_pubkey: PUBKEY_B,
    listing_id: "shared-sku-1",
    state: "Delisted",
    seq: 2,
    updated_at_unix: 1750000500,
  };

  const merged = mergeIndexerResponses(
    [
      { indexerId: "idx-1", listings: [listingA, listingB], stateUpdates: [] },
      { indexerId: "idx-2", listings: [listingA, listingB], stateUpdates: [tombstoneB] },
    ],
    { minQuorum: 2, nowUnix: 1750001000, expectedNetwork: "mainnet" },
  );

  // Seller A's listing survives with quorum 2
  assert.equal(merged.active.length, 1);
  assert.equal(merged.active[0].key, makeListingKey(PUBKEY_A, "shared-sku-1"));
  assert.equal(merged.active[0].quorumCount, 2);

  // Seller B's listing is tombstoned by 1 honest indexer (idx-2)
  assert.equal(merged.tombstoned.length, 1);
  assert.equal(merged.tombstoned[0].key, makeListingKey(PUBKEY_B, "shared-sku-1"));
  assert.equal(merged.tombstoned[0].state, "Delisted");

  // idx-1 receives a tombstone_suppression strike for serving Seller B's tombstoned item as active
  assert.ok(merged.strikes["idx-1"].some((s) => s.reason === "tombstone_suppression"));
});

test("discovery: rejects tombstone resurrection, equivocation, and quorum inflation", () => {
  const listing = makeListing({ listing_id: "rare-1", seller_pubkey: PUBKEY_A });

  const merged = mergeIndexerResponses(
    [
      {
        indexerId: "honest-1",
        listings: [listing],
        stateUpdates: [
          {
            seller_pubkey: PUBKEY_A,
            listing_id: "rare-1",
            state: "SoldOut",
            seq: 2,
            updated_at_unix: 1750000200,
          },
        ],
      },
      {
        indexerId: "evil-resurrector",
        listings: [listing],
        stateUpdates: [
          {
            seller_pubkey: PUBKEY_A,
            listing_id: "rare-1",
            state: "Active",
            seq: 3, // Attempt to resurrect after SoldOut
            updated_at_unix: 1750000300,
          },
        ],
      },
      // Duplicate indexerId trying to inflate quorum
      {
        indexerId: "evil-resurrector",
        listings: [listing],
        stateUpdates: [],
      },
    ],
    { minQuorum: 2, nowUnix: 1750001000 },
  );

  assert.equal(merged.active.length, 0);
  assert.equal(merged.tombstoned.length, 1);
  assert.equal(merged.tombstoned[0].state, "SoldOut");
  assert.ok(merged.strikes["evil-resurrector"].some((s) => s.reason === "resurrection_attempt"));
  assert.ok(merged.strikes["evil-resurrector"].some((s) => s.reason === "duplicate_indexer_response"));
});

test("discovery: SSRF guard rejects private IPs, localhost, userinfo, non-HTTPS, traversal, redirects", () => {
  // Valid public HTTPS origins & catalog URLs
  assert.equal(validateOriginUrl("https://shop.example.com").origin, "https://shop.example.com");
  assert.equal(
    validateCatalogUrl("https://shop.example.com/.well-known/mastercoin-catalog.json").path,
    "/.well-known/mastercoin-catalog.json",
  );
  assert.equal(
    validateCatalogUrl("https://shop.example.com/.well-known/mastercoin-catalog/shard-01.json").path,
    "/.well-known/mastercoin-catalog/shard-01.json",
  );
  // Tor v3 onion allowed only when opted in
  assert.throws(() => validateOriginUrl(`http://${VALID_ONION}`));
  assert.equal(validateOriginUrl(`http://${VALID_ONION}`, { allowOnion: true }).isOnion, true);

  // SSRF attack vectors MUST all be rejected
  const badOrigins = [
    "http://shop.example.com",
    "ftp://shop.example.com",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "https://user:pass@shop.example.com",
    "https://127.0.0.1",
    "https://10.0.0.1",
    "https://172.16.0.1",
    "https://192.168.1.1",
    "https://169.254.169.254",
    "https://100.64.0.1",
    "https://8.8.8.8",
    "https://2130706433",
    "https://0x7f000001",
    "https://[::1]",
    "https://[::ffff:127.0.0.1]",
    "https://[fc00::1]",
    "https://localhost",
    "https://sub.localhost",
    "https://printer.local",
    "https://metadata.google.internal",
    "https://router.lan",
    "https://nas.home.arpa",
    "https://intranet",
  ];
  for (const url of badOrigins) {
    assert.throws(() => validateOriginUrl(url), `Expected SSRF rejection for ${url}`);
  }

  // Path traversal & redirect attacks
  assert.throws(() =>
    validateCatalogUrl("https://shop.example.com/.well-known/mastercoin-catalog/../secret.json"),
  );
  assert.throws(() =>
    validateCatalogUrl("https://shop.example.com/.well-known/mastercoin-catalog/%2e%2e/a.json"),
  );
  assert.throws(() =>
    validateRedirectTarget(
      "https://shop.example.com/.well-known/mastercoin-catalog.json",
      "https://evil.example.org/.well-known/mastercoin-catalog.json",
    ),
  );
  assert.throws(() =>
    validateRedirectTarget(
      "https://shop.example.com/.well-known/mastercoin-catalog.json",
      "https://evil.example.org/.well-known/mastercoin-catalog.json",
      { allowSameOriginRedirect: true },
    ),
  );

  // Private IP classifier checks
  assert.equal(isPrivateOrReservedIp("127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("100.64.0.1"), true);
  assert.equal(isPrivateOrReservedIp("169.254.169.254"), true);
  assert.equal(isPrivateOrReservedIp("::ffff:127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("fc00::1"), true);
  assert.equal(isPrivateOrReservedIp("fe80::1"), true);
  assert.equal(isPrivateOrReservedIp("1.1.1.1"), false);
});

// ============================================================================
// 5. Selective-Disclosure Receipts, RFC 9162 Merkle & Safe CSV (src/receipt.mjs)
// ============================================================================

test("receipt: RFC 9162 leafHash, nodeHash, and inclusion paths match receipt_merkle.rs byte-for-byte", () => {
  const ch0 = "11".repeat(32);
  const ch1 = "22".repeat(32);

  // Verify exact domain separation: SHA256(0x00 || "msc-chain-hash-v1\n" || hex)
  const expectedLeaf0 = nodeSha256Hex(
    Buffer.concat([Buffer.from([0x00]), Buffer.from(LEAF_CHAIN_HASH_LABEL, "ascii"), Buffer.from(ch0, "ascii")]),
  );
  assert.equal(leafHash(ch0), expectedLeaf0);

  // Verify exact internal node: SHA256(0x01 || left[32] || right[32])
  const l0 = leafHash(ch0);
  const l1 = leafHash(ch1);
  const expectedNode = nodeSha256Hex(
    Buffer.concat([Buffer.from([0x01]), Buffer.from(l0, "hex"), Buffer.from(l1, "hex")]),
  );
  assert.equal(nodeHash(l0, l1), expectedNode);

  // Verify split helper & all inclusion paths across odd/even/power-of-2 tree sizes
  assert.equal(receiptMerkleSplit(1), 0);
  assert.equal(receiptMerkleSplit(2), 1);
  assert.equal(receiptMerkleSplit(3), 2);
  assert.equal(receiptMerkleSplit(4), 2);
  assert.equal(receiptMerkleSplit(5), 4);
  assert.equal(receiptMerkleSplit(7), 4);

  for (const size of [1, 2, 3, 4, 5, 7, 8, 13]) {
    const hashes = Array.from({ length: size }, (_, i) => sha256Hex(`entry-${size}-${i}`));
    const tree = buildReceiptMerkleTree(hashes);
    for (let idx = 0; idx < size; idx++) {
      const path = tree.inclusionPath(idx);
      const res = verifyInclusionPath({
        index: idx,
        count: size,
        leafHash: leafHash(hashes[idx]),
        path,
        expectedRoot: tree.root,
      });
      assert.equal(res.valid, true, `Failed for size=${size}, idx=${idx}`);
      assert.equal(res.root, tree.root);
    }
  }
});

test("receipt: rejects tampered Merkle proof, wrong path length, uppercase hex, and bad totals", () => {
  const hashes = ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32), "dd".repeat(32)];
  const tree = buildReceiptMerkleTree(hashes);
  const validPath = tree.inclusionPath(2);

  // Tampered sibling hash
  const tamperedPath = [validPath[0].slice(0, -1) + (validPath[0].endsWith("0") ? "1" : "0"), validPath[1]];
  assert.equal(
    verifyInclusionPath({
      index: 2,
      count: 4,
      leafHash: leafHash(hashes[2]),
      path: tamperedPath,
      expectedRoot: tree.root,
    }).valid,
    false,
  );

  // Truncated path
  assert.equal(
    verifyInclusionPath({
      index: 2,
      count: 4,
      leafHash: leafHash(hashes[2]),
      path: [validPath[0]],
      expectedRoot: tree.root,
    }).valid,
    false,
  );

  // Uppercase hex rejected
  assert.throws(() => leafHash("AA".repeat(32)), /Malformed/);

  // Tree size bounds (0 and > 50,000)
  assert.equal(
    verifyInclusionPath({ index: 0, count: 0, leafHash: leafHash(hashes[0]), path: [] }).valid,
    false,
  );
  assert.equal(
    verifyInclusionPath({
      index: 0,
      count: MAX_WITNESS_PREFIX_ENTRIES + 1,
      leafHash: leafHash(hashes[0]),
      path: [],
    }).valid,
    false,
  );

  // Full receipt verification happy path
  const receipt = {
    receipt_id: "rcpt-2027-001",
    network: "mainnet",
    seller_pubkey: PUBKEY_A,
    asset: "USD",
    timestamp_unix: 1750000900,
    line_items: [
      { sku: "ITEM-A", quantity: 2n, unit_price_atomic: 1500n, line_total_atomic: 3000n },
      { sku: "ITEM-B", quantity: 1n, unit_price_atomic: 500n, line_total_atomic: 500n },
    ],
    subtotal_atomic: 3500n,
    tax_atomic: 280n,
    shipping_atomic: 400n,
    fee_atomic: 20n,
    discount_atomic: 200n,
    total_atomic: 4000n,
    payout_splits: [
      { role: "seller", amount_atomic: 3900n },
      { role: "curator", amount_atomic: 100n },
    ],
    merkle_proof: {
      index: 2,
      count: 4,
      chain_hash: hashes[2],
      path: validPath,
      checkpoint_root: tree.root,
    },
    memo: "=CMD|' /C calc'!A0",
  };

  const ok = verifyReceipt(receipt, {
    expectedNetwork: "mainnet",
    trustedRoots: [tree.root],
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.totalAtomic, 4000n);
  assert.equal(ok.computedRoot, tree.root);

  // Tampered total_atomic
  assert.equal(verifyReceipt({ ...receipt, total_atomic: 3999n }).valid, false);
  // Tampered payout_splits
  assert.equal(
    verifyReceipt({
      ...receipt,
      payout_splits: [{ role: "seller", amount_atomic: 3999n }],
    }).valid,
    false,
  );
  // Untrusted checkpoint root
  assert.equal(
    verifyReceipt(receipt, { trustedRoots: ["00".repeat(32)] }).valid,
    false,
  );
  // NaN / overflow amount
  assert.equal(verifyReceipt({ ...receipt, total_atomic: NaN }).valid, false);
});

test("receipt: CSV export neutralizes spreadsheet formula injection including Unicode bypasses", () => {
  assert.equal(sanitizeCsvCell("=SUM(A1:A10)"), "'=SUM(A1:A10)");
  assert.equal(sanitizeCsvCell("+cmd|' /C calc'!A0"), "'+cmd|' /C calc'!A0");
  assert.equal(sanitizeCsvCell("-2+3"), "'-2+3");
  assert.equal(sanitizeCsvCell("@SUM(1+1)"), "'@SUM(1+1)");
  assert.equal(sanitizeCsvCell("|calc"), "'|calc");
  assert.equal(sanitizeCsvCell("%20"), "'%20");
  // Leading spaces, BOM (\uFEFF), ZWSP (\u200B), and CR/LF before formula prefix
  assert.equal(sanitizeCsvCell("   =1+1"), "'   =1+1");
  assert.equal(sanitizeCsvCell("\uFEFF=HYPERLINK(\"http://evil\")"), "'=HYPERLINK(\"http://evil\")");
  assert.equal(sanitizeCsvCell("\u200B+1+1"), "'+1+1");
  assert.equal(sanitizeCsvCell("\r\n=1+1"), "'  =1+1");
  // Safe text untouched
  assert.equal(sanitizeCsvCell("Normal Order 42"), "Normal Order 42");

  const csv = exportReceiptsToCsv([
    {
      receipt_id: "=EVIL()",
      timestamp_unix: 1750000900,
      network: "mainnet",
      seller_pubkey: PUBKEY_A,
      asset: "USD",
      subtotal_atomic: 1000n,
      total_atomic: 1000n,
      merkle_proof: { checkpoint_root: "aa".repeat(32) },
      memo: "\uFEFF+1+1, \"quoted\"",
    },
  ]);
  const lines = csv.trim().split("\n");
  assert.equal(lines.length, 2);
  assert.ok(lines[1].startsWith("'=EVIL(),"));
  assert.ok(lines[1].includes("\"' +1+1") === false);
  assert.ok(lines[1].includes("\"'+1+1, \"\"quoted\"\"\""));
});
