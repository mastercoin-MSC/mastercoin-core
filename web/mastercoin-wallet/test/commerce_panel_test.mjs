import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  MAINNET_EXODUS_ADDRESS,
  RETIRED_PREFIXES,
  SIGNET_ASSET_PROPERTY_MAP,
  TESTNET_EXODUS_ADDRESS,
  TRUST_LABEL_DRAFT,
  TRUST_LABEL_SIGNED,
  TRUST_SIGNED_LINK,
  TRUST_UNVERIFIED_DRAFT,
  buildRfc9162InclusionPath,
  buildSignetSendParamsFromCommerce,
  bytesToHex,
  computeCommerceLinkChecksum,
  computeRfc9162MerkleRoot,
  computeSubscriptionMandateDigest,
  createMandateReplayGuard,
  formatAtomicAmount,
  inspectCommerceInput,
  inspectCommerceUri,
  inspectSubscriptionMandate,
  parseExactAtomicDecimal,
  rfc9162ChainLeafHash,
  rfc9162LeafHash,
  sha256Hex,
  verifySelectiveReceipt,
} from "../commerce.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");

const MERCHANT_PK = "02" + "11".repeat(32);
const ARBITER_PK = "03" + "22".repeat(32);
// Structurally valid DER ECDSA signature (30 <len> 02 20 <r> 02 20 <s>)
const VALID_DER_SIG = "30440220" + "33".repeat(32) + "0220" + "44".repeat(32);
const NOW_UNIX = 1750000000;
const FUTURE_EXP = 1800000000;

function withCs(uriBeforeCs) {
  return `${uriBeforeCs}&cs=${computeCommerceLinkChecksum(uriBeforeCs)}`;
}

// ---------------------------------------------------------------------------
// 1. Pure-JS SHA-256 & Exact BigInt 8-Decimal Arithmetic
// ---------------------------------------------------------------------------

test("pure-JS SHA-256 matches FIPS 180-4 empty and abc vectors", () => {
  assert.equal(
    sha256Hex(""),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  );
  assert.equal(
    sha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
});

test("exact BigInt 8-decimal atomic parsing and formatting avoids float drift", () => {
  assert.equal(parseExactAtomicDecimal("0.00000001"), 1n);
  assert.equal(parseExactAtomicDecimal("1.23456789"), 123456789n);
  // Larger than Number.MAX_SAFE_INTEGER (9007199254740991)
  assert.equal(parseExactAtomicDecimal("90071992.54740993"), 9007199254740993n);
  assert.equal(formatAtomicAmount(9007199254740993n), "90071992.54740993");
  assert.throws(() => parseExactAtomicDecimal("0"), /greater than zero/);
  assert.throws(() => parseExactAtomicDecimal("-1"), /Invalid/);
  assert.throws(() => parseExactAtomicDecimal("1.000000001"), /Invalid/);
  assert.throws(() => parseExactAtomicDecimal("92233720368.54775808"), /i64::MAX/);
});

// ---------------------------------------------------------------------------
// 2. Signed Commerce Link (`mastercoin://pay?` & `mastercoin://escrow?`)
// ---------------------------------------------------------------------------

test("signed mastercoin://pay? URI passes and classifies as Signed Commerce Link", () => {
  const uri = withCs(
    `mastercoin://pay?pk=${MERCHANT_PK}&asset=MSC&amt=150000000&net=signet&rails=msc-l1,btc&exp=${FUTURE_EXP}&memo=Coffee&sig=${VALID_DER_SIG}`
  );
  const res = inspectCommerceUri(uri, { activeNetwork: "signet", nowUnix: NOW_UNIX });
  assert.equal(res.ok, true);
  assert.equal(res.kind, "pay");
  assert.equal(res.trustClass, TRUST_SIGNED_LINK);
  assert.equal(res.trustLabel, TRUST_LABEL_SIGNED);
  assert.equal(res.isSigned, true);
  assert.equal(res.amountAtomic, "150000000");
  assert.equal(res.amountFormatted, "1.50000000");
  assert.equal(res.network, "signet");
  assert.equal(res.protocolFeeBps, 0);
  assert.deepEqual(res.rails, ["msc-l1", "btc"]);
  assert.equal(res.memo, "Coffee");
});

test("signed mastercoin://escrow? URI validates terms and computes exact BigInt fee split", () => {
  const uri = withCs(
    `mastercoin://escrow?pk=${MERCHANT_PK}&asset=MSC&amt=250000000&net=signet&rails=msc-l1&exp=${FUTURE_EXP}&arb=${ARBITER_PK}&to=144&fee=250&sig=${VALID_DER_SIG}`
  );
  const res = inspectCommerceUri(uri, { activeNetwork: "signet", nowUnix: NOW_UNIX });
  assert.equal(res.ok, true);
  assert.equal(res.kind, "escrow");
  assert.equal(res.trustClass, TRUST_SIGNED_LINK);
  assert.equal(res.trustLabel, TRUST_LABEL_SIGNED);
  assert.equal(res.escrow.arbiterPubkey, ARBITER_PK);
  assert.equal(res.escrow.timeoutBlocks, 144);
  assert.equal(res.escrow.arbiterFeeBps, 250);
  // 2.5% of 250,000,000 = 6,250,000
  assert.equal(res.escrow.arbiterFeeAtomic, "6250000");
  assert.equal(res.escrow.netToMerchantAtomic, "243750000");
});

test("signed URI fails closed on tampered checksum, missing sig, expiry, self-arbitration, and parameter pollution", () => {
  const base = `mastercoin://pay?pk=${MERCHANT_PK}&asset=MSC&amt=100000000&net=signet&rails=msc-l1&exp=${FUTURE_EXP}&sig=${VALID_DER_SIG}`;
  const valid = withCs(base);

  // Tampered checksum
  const badCs = `${base}&cs=deadbeef`;
  assert.equal(inspectCommerceUri(badCs, { activeNetwork: "signet", nowUnix: NOW_UNIX }).ok, false);

  // Missing sig
  const noSig = withCs(`mastercoin://pay?pk=${MERCHANT_PK}&asset=MSC&amt=100000000&net=signet&rails=msc-l1&exp=${FUTURE_EXP}`);
  assert.match(inspectCommerceUri(noSig, { activeNetwork: "signet", nowUnix: NOW_UNIX }).error, /sig/i);

  // Expired
  assert.match(
    inspectCommerceUri(valid, { activeNetwork: "signet", nowUnix: FUTURE_EXP + 1 }).error,
    /expired/i
  );

  // Self-arbitration
  const selfArb = withCs(
    `mastercoin://escrow?pk=${MERCHANT_PK}&asset=MSC&amt=100000000&net=signet&rails=msc-l1&exp=${FUTURE_EXP}&arb=${MERCHANT_PK}&to=144&fee=100&sig=${VALID_DER_SIG}`
  );
  assert.match(
    inspectCommerceUri(selfArb, { activeNetwork: "signet", nowUnix: NOW_UNIX }).error,
    /Self-arbitration/i
  );

  // Arbiter fee > 1000 bps (10%)
  const highFee = withCs(
    `mastercoin://escrow?pk=${MERCHANT_PK}&asset=MSC&amt=100000000&net=signet&rails=msc-l1&exp=${FUTURE_EXP}&arb=${ARBITER_PK}&to=144&fee=1001&sig=${VALID_DER_SIG}`
  );
  assert.match(
    inspectCommerceUri(highFee, { activeNetwork: "signet", nowUnix: NOW_UNIX }).error,
    /1000/
  );

  // Escrow params forbidden on pay URI
  const leakEscrow = withCs(
    `mastercoin://pay?pk=${MERCHANT_PK}&asset=MSC&amt=100000000&net=signet&rails=msc-l1&exp=${FUTURE_EXP}&arb=${ARBITER_PK}&to=144&fee=50&sig=${VALID_DER_SIG}`
  );
  assert.match(
    inspectCommerceUri(leakEscrow, { activeNetwork: "signet", nowUnix: NOW_UNIX }).error,
    /forbidden on pay/i
  );

  // Duplicate query key
  const dupKey = `mastercoin-draft://pay?net=signet&net=signet&asset=MSC&amount=1&recipient=tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx`;
  assert.match(inspectCommerceUri(dupKey, { activeNetwork: "signet" }).error, /Duplicate/);

  // Unknown req-* parameter
  const reqUnknown = `mastercoin-draft://pay?net=signet&asset=MSC&amount=1&recipient=tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx&req-foo=1`;
  assert.match(inspectCommerceUri(reqUnknown, { activeNetwork: "signet" }).error, /critical/i);
});

// ---------------------------------------------------------------------------
// 3. Unsigned Merchant Draft (`mastercoin-draft://pay?`)
// ---------------------------------------------------------------------------

test("mastercoin-draft://pay? classifies strictly as Unverified Merchant Draft", () => {
  const uri =
    "mastercoin-draft://pay?net=signet&asset=MSC&amount=2.75&recipient=tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx&memo=Classifieds%20Listing";
  const res = inspectCommerceUri(uri, { activeNetwork: "signet" });
  assert.equal(res.ok, true);
  assert.equal(res.trustClass, TRUST_UNVERIFIED_DRAFT);
  assert.equal(res.trustLabel, TRUST_LABEL_DRAFT);
  assert.equal(res.isSigned, false);
  assert.equal(res.amountAtomic, "275000000");
  assert.equal(res.amountFormatted, "2.75000000");
  assert.ok(res.warnings.length > 0);
});

// ---------------------------------------------------------------------------
// 4. Cross-Network, Retired-Prefix, and Exodus Rejection
// ---------------------------------------------------------------------------

test("cross-network URIs and mismatched recipient addresses fail closed", () => {
  const mainnetSigned = withCs(
    `mastercoin://pay?pk=${MERCHANT_PK}&asset=MSC&amt=100000000&net=mainnet&rails=msc-l1&exp=${FUTURE_EXP}&sig=${VALID_DER_SIG}`
  );
  const res = inspectCommerceUri(mainnetSigned, { activeNetwork: "signet", nowUnix: NOW_UNIX });
  assert.equal(res.ok, false);
  assert.match(res.error, /Network mismatch/i);

  // Signet URI carrying a mainnet recipient address
  const badRecipient =
    "mastercoin-draft://pay?net=signet&asset=MSC&amount=1&recipient=bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
  const res2 = inspectCommerceUri(badRecipient, { activeNetwork: "signet" });
  assert.equal(res2.ok, false);
  assert.match(res2.error, /mismatches URI network/i);
});

test("retired address prefixes (mscp1, tmscp1, mscq1, mscpool1) are rejected fail-closed", () => {
  for (const prefix of RETIRED_PREFIXES) {
    const addr = `${prefix}qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs`;
    const uri = `mastercoin-draft://pay?net=signet&asset=MSC&amount=1&recipient=${addr}`;
    const res = inspectCommerceUri(uri, { activeNetwork: "signet" });
    assert.equal(res.ok, false, `Expected retired prefix ${prefix} to fail`);
    assert.match(res.error, /Retired address prefix/i);
  }
});

test("mainnet and testnet Exodus addresses are rejected fail-closed", () => {
  const mainExodus = `mastercoin-draft://pay?net=mainnet&asset=MSC&amount=1&recipient=${MAINNET_EXODUS_ADDRESS}`;
  const resMain = inspectCommerceUri(mainExodus, { activeNetwork: "mainnet" });
  assert.equal(resMain.ok, false);
  assert.match(resMain.error, /Exodus address/i);

  const testExodus = `mastercoin-draft://pay?net=signet&asset=MSC&amount=1&recipient=${TESTNET_EXODUS_ADDRESS}`;
  const resTest = inspectCommerceUri(testExodus, { activeNetwork: "signet" });
  assert.equal(resTest.ok, false);
  assert.match(resTest.error, /Exodus address/i);
});

// ---------------------------------------------------------------------------
// 5. Subscription Mandate Inspection (Zero-Tollman + BigInt Spend Caps)
// ---------------------------------------------------------------------------

test("subscription mandate verifies protocolFeeBps === 0 and computes exact BigInt worst-case spend", () => {
  // Case A: maxRenewals binds (12 * 5 MSC = 60 MSC < 100 MSC lifetime cap)
  const mandateRenewalsBound = {
    kind: "subscription_mandate",
    network: "signet",
    asset: "MSC",
    merchantLabel: "Signet Fiber ISP",
    merchantAddress: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
    protocolFeeBps: 0,
    perCycleCapAtomic: "500000000",
    lifetimeCapAtomic: "10000000000",
    maxRenewals: 12,
    periodSeconds: 2592000,
  };
  const r1 = inspectSubscriptionMandate(mandateRenewalsBound, { activeNetwork: "signet" });
  assert.equal(r1.ok, true);
  assert.equal(r1.protocolFeeBps, 0);
  assert.equal(r1.uncappedTotalAtomic, "6000000000");
  assert.equal(r1.worstCaseSpendAtomic, "6000000000");
  assert.equal(r1.worstCaseSpendFormatted, "60.00000000");
  assert.equal(r1.bindingConstraint, "max_renewals");

  // Case B: lifetimeCap binds with exact >MAX_SAFE_INTEGER BigInt arithmetic
  const mandateLifetimeBound = {
    network: "signet",
    asset: "MSC",
    protocolFeeBps: 0,
    perCycleCapAtomic: "9007199254740993",
    lifetimeCapAtomic: "18014398509481985",
    maxRenewals: 10,
  };
  const r2 = inspectSubscriptionMandate(mandateLifetimeBound, { activeNetwork: "signet" });
  assert.equal(r2.ok, true);
  assert.equal(r2.uncappedTotalAtomic, "90071992547409930");
  assert.equal(r2.worstCaseSpendAtomic, "18014398509481985");
  assert.equal(r2.bindingConstraint, "lifetime_cap");

  // Case C: Non-zero protocolFeeBps fails closed
  const rFee = inspectSubscriptionMandate(
    { ...mandateRenewalsBound, protocolFeeBps: 10 },
    { activeNetwork: "signet" }
  );
  assert.equal(rFee.ok, false);
  assert.match(rFee.error, /Zero-tollman/i);

  // Case D: Missing protocolFeeBps fails closed
  const { protocolFeeBps: _omit, ...noFee } = mandateRenewalsBound;
  assert.equal(inspectSubscriptionMandate(noFee, { activeNetwork: "signet" }).ok, false);

  // Case E: Lifetime cap < per-cycle cap fails closed
  const rBadCap = inspectSubscriptionMandate(
    { ...mandateRenewalsBound, lifetimeCapAtomic: "400000000" },
    { activeNetwork: "signet" }
  );
  assert.equal(rBadCap.ok, false);
  assert.match(rBadCap.error, /less than perCycleCapAtomic/);

  // Case F: Cross-network & Exodus merchant rejected
  assert.equal(
    inspectSubscriptionMandate(mandateRenewalsBound, { activeNetwork: "mainnet" }).ok,
    false
  );
  assert.equal(
    inspectSubscriptionMandate(
      { ...mandateRenewalsBound, merchantAddress: TESTNET_EXODUS_ADDRESS },
      { activeNetwork: "signet" }
    ).ok,
    false
  );
});

// ---------------------------------------------------------------------------
// 6. Offline Selective-Disclosure Receipt Verifier (RFC 9162 §2.1 Merkle)
// ---------------------------------------------------------------------------

test("offline RFC 9162 selective-disclosure receipt verifies valid inclusion proof and exact BigInt split conservation", () => {
  // Build a 5-leaf non-power-of-two RFC 9162 tree matching receipt_merkle.rs
  const chainHashes = [
    "aa".repeat(32),
    "bb".repeat(32),
    "cc".repeat(32),
    "dd".repeat(32),
    "ee".repeat(32),
  ];
  const leafHashes = chainHashes.map(rfc9162ChainLeafHash);
  const rootHex = bytesToHex(computeRfc9162MerkleRoot(leafHashes));

  // Verify every single leaf index 0..4 in the 5-leaf tree
  for (let idx = 0; idx < chainHashes.length; idx += 1) {
    const auditPath = buildRfc9162InclusionPath(leafHashes, idx);
    const receipt = {
      kind: "selective_receipt",
      receiptId: `rcpt-2027-00${idx}`,
      asset: "MSC",
      protocolFeeBps: 0,
      totalAtomic: "9007199254740995",
      splits: [
        {
          label: "merchant",
          recipient: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
          amountAtomic: "9007199254740990",
        },
        {
          label: "escrow-arbiter",
          amountAtomic: "5",
        },
      ],
      merkle: {
        chainHash: chainHashes[idx],
        leafIndex: idx,
        treeSize: chainHashes.length,
        auditPath,
        merkleRoot: rootHex,
      },
    };
    const res = verifySelectiveReceipt(JSON.stringify(receipt));
    assert.equal(res.ok, true, `Leaf index ${idx} should verify`);
    assert.equal(res.verifiedOffline, true);
    assert.equal(res.conservationValid, true);
    assert.equal(res.merkle.inclusionValid, true);
    assert.equal(res.merkle.merkleRootHex, rootHex);
    assert.equal(res.totalFormatted, "90071992.54740995");
  }

  // Also test leafPayload mode (SHA256(0x00 || payload))
  const rawPayloads = ["leaf-0", "leaf-1", "leaf-2"];
  const rawLeaves = rawPayloads.map(rfc9162LeafHash);
  const rawRoot = bytesToHex(computeRfc9162MerkleRoot(rawLeaves));
  const rawPath = buildRfc9162InclusionPath(rawLeaves, 1);
  const rawReceipt = {
    asset: "MSC",
    totalAtomic: "100000000",
    splits: [{ label: "merchant", amountAtomic: "100000000" }],
    merkle: {
      leafPayload: "leaf-1",
      leafIndex: 1,
      treeSize: 3,
      auditPath: rawPath,
      merkleRoot: rawRoot,
    },
  };
  assert.equal(verifySelectiveReceipt(rawReceipt).ok, true);
});

test("offline receipt verifier fails closed on tampered Merkle proof, split mismatch, Exodus, and retired prefixes", () => {
  const chainHashes = ["11".repeat(32), "22".repeat(32), "33".repeat(32)];
  const leafHashes = chainHashes.map(rfc9162ChainLeafHash);
  const rootHex = bytesToHex(computeRfc9162MerkleRoot(leafHashes));
  const auditPath = buildRfc9162InclusionPath(leafHashes, 1);

  const validReceipt = {
    asset: "MSC",
    protocolFeeBps: 0,
    totalAtomic: "100000000",
    splits: [
      { label: "merchant", amountAtomic: "99500000" },
      { label: "arbiter", amountAtomic: "500000" },
    ],
    merkle: {
      chainHash: chainHashes[1],
      leafIndex: 1,
      treeSize: 3,
      auditPath,
      merkleRoot: rootHex,
    },
  };

  // Tampered leaf chainHash
  const badLeaf = structuredClone(validReceipt);
  badLeaf.merkle.chainHash = "ff".repeat(32);
  assert.match(verifySelectiveReceipt(badLeaf).error, /Merkle inclusion proof mismatch/i);

  // Tampered sibling hash
  const badSib = structuredClone(validReceipt);
  badSib.merkle.auditPath[0] = "00".repeat(32);
  assert.match(verifySelectiveReceipt(badSib).error, /Merkle inclusion proof mismatch/i);

  // Truncated audit path
  const shortPath = structuredClone(validReceipt);
  shortPath.merkle.auditPath = [];
  assert.match(verifySelectiveReceipt(shortPath).error, /inclusion path length/i);

  // Split conservation mismatch (off by 1 atomic unit)
  const badSplit = structuredClone(validReceipt);
  badSplit.splits[1].amountAtomic = "500001";
  assert.match(verifySelectiveReceipt(badSplit).error, /conservation failed/i);

  // Non-zero protocolFeeBps
  const badToll = structuredClone(validReceipt);
  badToll.protocolFeeBps = 1;
  assert.match(verifySelectiveReceipt(badToll).error, /Zero-tollman/i);

  // Exodus recipient in split
  const exodusSplit = structuredClone(validReceipt);
  exodusSplit.splits[0].recipient = MAINNET_EXODUS_ADDRESS;
  assert.match(verifySelectiveReceipt(exodusSplit).error, /Exodus/i);

  // Retired prefix in split
  const retiredSplit = structuredClone(validReceipt);
  retiredSplit.splits[0].recipient = "tmscp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs";
  assert.match(verifySelectiveReceipt(retiredSplit).error, /Retired address prefix/i);
});

// ---------------------------------------------------------------------------
// 7. Unified Auto-Dispatch (`inspectCommerceInput`)
// ---------------------------------------------------------------------------

test("inspectCommerceInput routes URIs, subscription JSON, and receipt JSON cleanly", () => {
  const draftUri =
    "mastercoin-draft://pay?net=signet&asset=MSC&amount=0.5&recipient=tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
  assert.equal(inspectCommerceInput(draftUri, { activeNetwork: "signet" }).kind, "pay");

  const subJson = JSON.stringify({
    network: "signet",
    asset: "MSC",
    protocolFeeBps: 0,
    perCycleCapAtomic: "100000000",
    lifetimeCapAtomic: "500000000",
    maxRenewals: 5,
  });
  assert.equal(inspectCommerceInput(subJson, { activeNetwork: "signet" }).kind, "subscription_mandate");

  const leafHash = bytesToHex(rfc9162LeafHash("single-leaf"));
  const receiptJson = JSON.stringify({
    asset: "MSC",
    totalAtomic: "100",
    splits: [{ label: "merchant", amountAtomic: "100" }],
    merkle: { leafPayload: "single-leaf", leafIndex: 0, treeSize: 1, auditPath: [], merkleRoot: leafHash },
  });
  const r = inspectCommerceInput(receiptJson);
  assert.equal(r.ok, true);
  assert.equal(r.kind, "selective_receipt");
});

// ---------------------------------------------------------------------------
// 8. Static HTML/JS/SW/build.sh CSP & Zero-innerHTML Hygiene
// ---------------------------------------------------------------------------

test("static HTML, JS, SW, and build.sh preserve strict CSP and zero-innerHTML hygiene", () => {
  const html = fs.readFileSync(path.join(webDir, "index.html"), "utf8");
  const commerceJs = fs.readFileSync(path.join(webDir, "commerce.js"), "utf8");
  const appJs = fs.readFileSync(path.join(webDir, "app.js"), "utf8");
  const swJs = fs.readFileSync(path.join(webDir, "sw.js"), "utf8");
  const buildSh = fs.readFileSync(path.join(webDir, "build.sh"), "utf8");

  // HTML structure & strict CSP
  assert.ok(html.includes('id="panel-commerce"'), "index.html must include panel-commerce");
  assert.ok(html.includes('data-nav="commerce"'), "index.html must include Commerce nav button");
  assert.ok(html.includes("Commerce Pay &amp; Receipts"), "index.html must title the Commerce panel");
  assert.ok(html.includes("connect-src 'self'"), "index.html must preserve connect-src 'self'");
  assert.ok(!/<script(?![^>]*src=)/i.test(html), "index.html must not contain inline scripts");
  assert.ok(!/<style[\s>]/i.test(html), "index.html must not contain inline <style> blocks");
  assert.ok(!/\sstyle=/i.test(html), "index.html must not contain inline style attributes");

  // Zero-innerHTML, zero-eval, zero-storage, zero-network in commerce.js
  for (const forbidden of [
    "innerHTML",
    "outerHTML",
    "document.write",
    "eval(",
    "new Function",
    "localStorage",
    "sessionStorage",
    "indexedDB",
    "fetch(",
    "XMLHttpRequest",
    "WebSocket",
  ]) {
    assert.ok(!commerceJs.includes(forbidden), `commerce.js must not use '${forbidden}'`);
  }

  // Zero-innerHTML in app.js and proper wiring
  for (const forbidden of ["innerHTML", "outerHTML", "document.write", "eval(", "new Function"]) {
    assert.ok(!appJs.includes(forbidden), `app.js must not use '${forbidden}'`);
  }
  assert.ok(appJs.includes('from "./commerce.js"'), "app.js must import commerce.js");
  assert.ok(appJs.includes("wireCommercePanel"), "app.js must wire the Commerce panel");
  assert.ok(appJs.includes("clearCommercePanel"), "app.js must scrub the Commerce panel on lock");

  // PWA offline packaging
  assert.ok(swJs.includes("./commerce.js"), "sw.js must precache commerce.js");
  assert.ok(buildSh.includes("commerce.js"), "build.sh must stage commerce.js");

  // Signet handoff controls & non-auto-signing checks
  assert.ok(html.includes('id="btn-commerce-load-signet"'), "index.html must include Load into Signet Send button");
  assert.ok(html.includes('id="commerce-signet-handoff"'), "index.html must include commerce-signet-handoff");
  assert.ok(appJs.includes("buildSignetSendParamsFromCommerce"), "app.js must wire buildSignetSendParamsFromCommerce");
  assert.ok(appJs.includes("#commerce="), "app.js must support read-only #commerce= hash prefill");
});

// ---------------------------------------------------------------------------
// 9. Experimental Signet/Regtest Commerce -> Send Handoff Builder
// ---------------------------------------------------------------------------

test("buildSignetSendParamsFromCommerce converts Signet BTC and legacy Omni drafts cleanly", () => {
  assert.equal(SIGNET_ASSET_PROPERTY_MAP.MSC, 1);
  assert.equal(SIGNET_ASSET_PROPERTY_MAP.TMSC, 2);
  assert.equal(SIGNET_ASSET_PROPERTY_MAP.sUSDT, 31);

  const btcDraft = inspectCommerceUri(
    "mastercoin-draft://pay?net=signet&asset=BTC&amount=0.00050000&recipient=tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
    { activeNetwork: "signet" }
  );
  assert.equal(btcDraft.ok, true);
  const btcPlan = buildSignetSendParamsFromCommerce(btcDraft);
  assert.equal(btcPlan.ok, true);
  assert.equal(btcPlan.isDraft, true);
  assert.deepEqual(btcPlan.sendParams, {
    network: "signet",
    kind: "btc",
    to: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
    amount_sats: 50000,
  });

  const legacyP2pkh = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";
  const tmscDraft = inspectCommerceUri(
    `mastercoin-draft://pay?net=signet&asset=TMSC&amount=1.25&recipient=${legacyP2pkh}`,
    { activeNetwork: "signet" }
  );
  assert.equal(tmscDraft.ok, true);
  const tmscPlan = buildSignetSendParamsFromCommerce(tmscDraft);
  assert.equal(tmscPlan.ok, true);
  assert.deepEqual(tmscPlan.sendParams, {
    network: "signet",
    kind: "omni-simple-send",
    to: legacyP2pkh,
    property_id: 2,
    amount: 125000000,
  });

  const susdtDraft = inspectCommerceUri(
    `mastercoin-draft://pay?net=regtest&asset=sUSDT&amount=2.5&recipient=${legacyP2pkh}`,
    { activeNetwork: "regtest" }
  );
  assert.equal(susdtDraft.ok, true);
  const susdtPlan = buildSignetSendParamsFromCommerce(susdtDraft);
  assert.equal(susdtPlan.ok, true);
  assert.deepEqual(susdtPlan.sendParams, {
    network: "regtest",
    kind: "omni-simple-send",
    to: legacyP2pkh,
    property_id: 31,
    amount: 250000000,
  });
});

test("buildSignetSendParamsFromCommerce fails closed on mainnet, escrow, witness Omni, cross-net, Exodus, retired prefixes, overflow, and unknown asset", () => {
  const legacyP2pkh = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";
  const base = {
    ok: true,
    kind: "pay",
    isSigned: false,
    trustLabel: TRUST_LABEL_DRAFT,
    network: "signet",
    asset: "BTC",
    amountAtomic: "5000",
    recipient: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
  };

  // Mainnet refused
  assert.match(buildSignetSendParamsFromCommerce({ ...base, network: "mainnet" }).error, /refuses mainnet/i);
  assert.match(
    buildSignetSendParamsFromCommerce({ ...base, recipient: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" }).error,
    /Mainnet recipient/i
  );

  // Escrow refused
  assert.match(buildSignetSendParamsFromCommerce({ ...base, kind: "escrow" }).error, /multi-party escrow/i);

  // Witness recipient refused for Omni Simple Send
  assert.match(
    buildSignetSendParamsFromCommerce({ ...base, asset: "sUSDT" }).error,
    /witness recipient/i
  );

  // Cross-network mismatch
  assert.match(
    buildSignetSendParamsFromCommerce({ ...base, network: "signet", recipient: "bcrt1q958g2y8j4g8y4v5z0l5l2v2y8n8q0z0v8y4q2l" }).error,
    /Regtest recipient/i
  );
  assert.match(
    buildSignetSendParamsFromCommerce({ ...base, network: "regtest", recipient: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx" }).error,
    /Signet recipient/i
  );

  // Exodus refused
  assert.match(
    buildSignetSendParamsFromCommerce({ ...base, recipient: TESTNET_EXODUS_ADDRESS }).error,
    /Exodus/i
  );
  assert.match(
    buildSignetSendParamsFromCommerce({ ...base, recipient: MAINNET_EXODUS_ADDRESS }).error,
    /Exodus/i
  );

  // Retired prefixes refused
  for (const prefix of ["mscp1", "tmscp1", "smscp1", "rmscp1", "mscq1", "mscpool1"]) {
    assert.match(
      buildSignetSendParamsFromCommerce({ ...base, recipient: `${prefix}qqqqqqqqqqqqqqqqqqqqqqqqqqqq` }).error,
      /Retired address prefix/i
    );
  }

  // Overflow > Number.MAX_SAFE_INTEGER refused
  assert.match(
    buildSignetSendParamsFromCommerce({ ...base, amountAtomic: "9007199254740992" }).error,
    /safe integer/i
  );
  assert.match(
    buildSignetSendParamsFromCommerce({ ...base, amountAtomic: "0" }).error,
    /safe integer/i
  );

  // Unknown Omni asset refused
  assert.match(
    buildSignetSendParamsFromCommerce({ ...base, asset: "NOPE", recipient: legacyP2pkh }).error,
    /Unknown Omni asset/i
  );
});

test("attack: replayed subscription mandate (exact, reused mandateId, stripped mandateId, stateless Set) is refused fail-closed", () => {
  const guard = createMandateReplayGuard({ maxEntries: 16 });
  const mandate = {
    kind: "subscription_mandate",
    mandateId: "sub-replay-001",
    network: "signet",
    asset: "MSC",
    merchantLabel: "Replay Guard Cloud",
    merchantPubkey: MERCHANT_PK,
    protocolFeeBps: 0,
    perCycleCapAtomic: "100000000",
    lifetimeCapAtomic: "1200000000",
    maxRenewals: 12,
    periodSeconds: 2_592_000,
  };

  // First authorization succeeds and records both mandateDigest and mandateId.
  const first = guard.authorize(mandate, { activeNetwork: "signet" });
  assert.equal(first.ok, true);
  assert.equal(first.mandateId, "sub-replay-001");
  assert.equal(first.mandateDigest, computeSubscriptionMandateDigest(first));
  assert.equal(guard.size(), 1);

  // Re-presenting exact same mandate via guard -> refused.
  const exactReplay = guard.authorize(mandate, { activeNetwork: "signet" });
  assert.equal(exactReplay.ok, false);
  assert.match(exactReplay.error, /replay/i);

  // Re-presenting via stateless inspectSubscriptionMandate with consumedMandates Set -> refused.
  const statelessReplay = inspectSubscriptionMandate(mandate, {
    activeNetwork: "signet",
    consumedMandates: new Set([first.mandateDigest]),
  });
  assert.equal(statelessReplay.ok, false);
  assert.match(statelessReplay.error, /replay/i);

  // Re-presenting modified mandate reusing same mandateId (higher cap) -> refused.
  const idReplay = guard.authorize(
    { ...mandate, perCycleCapAtomic: "500000000", lifetimeCapAtomic: "6000000000" },
    { activeNetwork: "signet" }
  );
  assert.equal(idReplay.ok, false);
  assert.match(idReplay.error, /replay/i);

  // Re-presenting same mandate without mandateId (digest collision replay) -> refused.
  const { mandateId: _omitted, ...stripped } = mandate;
  const digestReplay = guard.authorize(stripped, { activeNetwork: "signet" });
  assert.equal(digestReplay.ok, false);
  assert.match(digestReplay.error, /replay/i);

  // Fresh mandate with distinct mandateId and parameters still succeeds.
  const fresh = guard.authorize(
    { ...mandate, mandateId: "sub-fresh-002", perCycleCapAtomic: "200000000" },
    { activeNetwork: "signet" }
  );
  assert.equal(fresh.ok, true);
  assert.equal(guard.size(), 2);
});
