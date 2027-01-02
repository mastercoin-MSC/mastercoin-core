import test from "node:test";
import assert from "node:assert/strict";

import {
  DCAN_ANCHOR_BYTES,
  DCAN_CLASS_C_OP_RETURN_BYTES,
  RECORD_CONTRACT_DCAN_PROFILE,
  TITLE_DCAN_PROFILE,
  buildDuctorMerkleTree,
  buildRecordTransferBundle,
  bytesToHex,
  decodeDcanAnchor,
  ductorLeafHash,
  ductorProfileDigest,
  encodeDcanAnchor,
  evaluateSorters,
  mergeIndexerResponses,
  rankListingsWithWoT,
  sha256Hex,
  unwrapDcanClassCOpReturn,
  verifyDuctorInclusionPath,
  verifyRecordForCheckout,
  wrapDcanClassCOpReturn,
} from "../src/index.mjs";

const SELLER = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const BUYER = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const AUTHORITY = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
const STRANGER = "03e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13";
const NOW = 1_750_000_100;
const EXP = 1_752_592_000;

test("DCAN v1 65-byte anchor and 75-byte Class C OP_RETURN parity with ductor_anchor.rs", () => {
  const chainHash = "11".repeat(32);
  const root = ductorLeafHash(chainHash);
  const dcan = encodeDcanAnchor({
    epochSeq: 42n,
    entryCount: 1,
    merkleRoot: root,
    profile: RECORD_CONTRACT_DCAN_PROFILE,
  });
  assert.equal(dcan.length, DCAN_ANCHOR_BYTES);
  const dcanHex = bytesToHex(dcan);
  assert.ok(dcanHex.startsWith("4443414e01000000000000002a00000001"));
  assert.equal(
    dcanHex.slice(98, 130),
    bytesToHex(ductorProfileDigest(RECORD_CONTRACT_DCAN_PROFILE))
  );

  const script = wrapDcanClassCOpReturn(dcan);
  assert.equal(script.length, DCAN_CLASS_C_OP_RETURN_BYTES);
  assert.ok(script.length <= 83);
  assert.ok(bytesToHex(script).startsWith("6a496f6d6e69000000c84443414e01"));

  const decoded = unwrapDcanClassCOpReturn(script, RECORD_CONTRACT_DCAN_PROFILE);
  assert.equal(decoded.epochSeq, 42n);
  assert.equal(decoded.entryCount, 1);
  assert.equal(decoded.merkleRootHex, bytesToHex(root));

  assert.throws(() => decodeDcanAnchor(dcan, TITLE_DCAN_PROFILE), /profileDigest/);
  const badMagic = new Uint8Array(dcan);
  badMagic[0] = 0x58;
  assert.throws(() => decodeDcanAnchor(badMagic), /invalid DCAN magic/);
  const badScript = new Uint8Array(script);
  badScript[9] = 0xc9;
  assert.throws(() => unwrapDcanClassCOpReturn(badScript), /type 200/);
});

test("DCAN multi-leaf RFC 9162 sj-chain-hash-v1 Merkle tree and inclusion proofs", () => {
  const hashes = ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32), "dd".repeat(32), "ee".repeat(32)];
  const tree = buildDuctorMerkleTree(hashes);
  assert.equal(tree.count, 5);
  for (let i = 0; i < hashes.length; i += 1) {
    const path = tree.inclusionPath(i);
    assert.equal(verifyDuctorInclusionPath(i, tree.count, hashes[i], path, tree.root), true);
  }
  const p2 = tree.inclusionPath(2);
  assert.equal(verifyDuctorInclusionPath(2, tree.count, "ff".repeat(32), p2, tree.root), false);
  assert.equal(verifyDuctorInclusionPath(2, tree.count, hashes[2], ["00".repeat(32), ...p2.slice(1)], tree.root), false);
  assert.equal(verifyDuctorInclusionPath(2, tree.count, hashes[2], p2, "00".repeat(32)), false);
});

test("verifyRecordForCheckout enforces owner match, Active vault, and anti-stranger-release legal holds", () => {
  const chainHash = sha256Hex("record-event-1");
  const root = ductorLeafHash(chainHash);
  const dcanHex = bytesToHex(
    encodeDcanAnchor({ epochSeq: 7n, entryCount: 1, merkleRoot: root, profile: RECORD_CONTRACT_DCAN_PROFILE })
  );
  const baseRecord = {
    vault_id: "vault-bike-01",
    vault_status: "Active",
    owner_pubkey: SELLER,
    dcan_hex: dcanHex,
    chain_hash: chainHash,
    legal_holds: [],
    hold_releases: [],
  };

  assert.equal(
    verifyRecordForCheckout(baseRecord, {
      expectedSellerPubkey: SELLER,
      expectedProfile: RECORD_CONTRACT_DCAN_PROFILE,
    }).checkoutAllowed,
    true
  );

  // Wrong owner fails closed
  assert.equal(
    verifyRecordForCheckout(baseRecord, { expectedSellerPubkey: BUYER }).code,
    "deny/owner_mismatch"
  );

  // Non-active vault fails closed
  assert.equal(
    verifyRecordForCheckout({ ...baseRecord, vault_status: "Frozen" }).code,
    "deny/vault_not_active"
  );

  // Active legal hold blocks checkout
  const hold = {
    hold_id: "hold-1",
    vault_id: "vault-bike-01",
    placed_by: AUTHORITY,
    reason: "stolen-property-report",
    placed_unix: 1_750_000_000,
  };
  const held = verifyRecordForCheckout({ ...baseRecord, legal_holds: [hold] });
  assert.equal(held.checkoutAllowed, false);
  assert.equal(held.code, "deny/legal_hold_active");

  // Stranger-signed release MUST fail closed and keep hold active
  const strangerRelease = verifyRecordForCheckout({
    ...baseRecord,
    legal_holds: [hold],
    hold_releases: [
      { hold_id: "hold-1", vault_id: "vault-bike-01", released_by: STRANGER, released_unix: 1_750_000_050 },
    ],
  });
  assert.equal(strangerRelease.checkoutAllowed, false);
  assert.equal(strangerRelease.rejectedReleases[0].reason, "stranger_release_denied");

  // Cross-vault release MUST fail closed
  const crossVault = verifyRecordForCheckout({
    ...baseRecord,
    legal_holds: [hold],
    hold_releases: [
      { hold_id: "hold-1", vault_id: "other-vault", released_by: AUTHORITY, released_unix: 1_750_000_050 },
    ],
  });
  assert.equal(crossVault.checkoutAllowed, false);
  assert.equal(crossVault.rejectedReleases[0].reason, "cross_vault_release");

  // Genuine authority release after hold placement unblocks checkout
  const released = verifyRecordForCheckout({
    ...baseRecord,
    legal_holds: [hold],
    hold_releases: [
      { hold_id: "hold-1", vault_id: "vault-bike-01", released_by: AUTHORITY, released_unix: 1_750_000_050 },
    ],
  });
  assert.equal(released.checkoutAllowed, true);
});

test("buildRecordTransferBundle round-trips through OP_RETURN unwrap and verifyRecordForCheckout", () => {
  const bundle = buildRecordTransferBundle({
    recordId: "rec-watch-99",
    vaultId: "vault-watch-99",
    sellerPubkey: SELLER,
    buyerPubkey: BUYER,
    asset: "sUSDT",
    amountAtomic: 250_000_000n,
    warrantyDays: 730,
    itemSerialHash: "42".repeat(32),
    epochSeq: 3n,
    issuedAtUnix: NOW,
  });
  assert.equal(bundle.dcan_hex.length, 130);
  assert.equal(bundle.op_return_hex.length, 150);

  const anchor = unwrapDcanClassCOpReturn(bundle.op_return_hex, RECORD_CONTRACT_DCAN_PROFILE);
  assert.equal(anchor.epochSeq, 3n);
  assert.equal(anchor.merkleRootHex, bundle.merkle_root);

  const check = verifyRecordForCheckout(
    {
      vault_id: bundle.vault_id,
      vault_status: "Active",
      owner_pubkey: BUYER,
      op_return_hex: bundle.op_return_hex,
      chain_hash: bundle.chain_hash,
    },
    { expectedSellerPubkey: BUYER, expectedProfile: RECORD_CONTRACT_DCAN_PROFILE }
  );
  assert.equal(check.checkoutAllowed, true);
  assert.throws(() =>
    buildRecordTransferBundle({
      recordId: "r",
      vaultId: "v",
      sellerPubkey: SELLER,
      buyerPubkey: SELLER,
      asset: "MSC",
      amountAtomic: 1n,
      issuedAtUnix: NOW,
    })
  );
});

test("evaluateSorters quarantines sorters hiding legal holds & rankListingsWithWoT enforces requireRecordVerified", () => {
  const cleanRec = {
    listing_id: "bike-dcan",
    seller_pubkey: SELLER,
    title: "Bike with DCAN record",
    price_atomic: "100000000",
    asset: "USD",
    category: "bikes",
    network: "mainnet",
    created_at_unix: 1_750_000_000,
    expires_at_unix: EXP,
  };
  const unrec = {
    ...cleanRec,
    listing_id: "bike-bare",
    seller_pubkey: BUYER,
    title: "Bike without record",
  };
  const held = {
    ...cleanRec,
    listing_id: "bike-held",
    seller_pubkey: AUTHORITY,
    title: "Stolen bike under legal hold",
  };

  const responses = [
    { indexerId: "honest", listings: [cleanRec, unrec] },
    { indexerId: "peer", listings: [cleanRec, unrec] },
    { indexerId: "hides-hold", listings: [cleanRec, held] },
  ];
  const merged = mergeIndexerResponses(responses, { minQuorum: 2, nowUnix: NOW, expectedNetwork: "mainnet" });
  const recordStates = new Map([
    [`${SELLER}::bike-dcan`, { recordVerified: true, legalHoldActive: false }],
    [`${BUYER}::bike-bare`, { recordVerified: false, legalHoldActive: false }],
    [`${AUTHORITY}::bike-held`, { recordVerified: true, legalHoldActive: true }],
  ]);

  const card = evaluateSorters(responses, merged, {}, { recordStates });
  const byId = new Map(card.rankings.map((r) => [r.indexerId, r]));
  assert.equal(byId.get("hides-hold").quarantined, true);
  assert.equal(byId.get("hides-hold").honestyScore, 0);
  assert.ok(byId.get("hides-hold").strikeReasons.includes("legal_hold_suppression"));
  assert.equal(byId.get("honest").quarantined, false);

  const onlyVerified = rankListingsWithWoT(merged, {}, {
    recordStates,
    requireRecordVerified: true,
    includeUnconfirmed: true,
  });
  assert.deepEqual(onlyVerified.ranked.map((r) => r.listing.listing_id), ["bike-dcan"]);
  assert.deepEqual(onlyVerified.blockedLegalHold.map((b) => b.listing_id), ["bike-held"]);
});
