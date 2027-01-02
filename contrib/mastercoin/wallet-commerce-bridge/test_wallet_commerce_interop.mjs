import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  DEFAULT_DRAFT_PK,
  DEFAULT_PWA_BASE_URL,
  MAINNET_EXODUS_ADDRESS,
  TESTNET_EXODUS_ADDRESS,
  RETIRED_ADDRESS_PREFIXES,
  bytesToHex,
  commerceLinkChecksum,
  computeMandateFingerprint,
  computeRfc9162InclusionPath,
  computeRfc9162MerkleRoot,
  createMandateReplayTracker,
  detectMastercoinWallets,
  requestCommerceCheckout,
  requestSubscriptionApproval,
  sha256Hex,
  validateCommerceUri,
  validateDesktopLoopbackUrl,
  validateMastercoinAddress,
  verifyReceiptAcrossWallets,
  verifyRfc9162InclusionPath,
} from "./wallet_provider_client.mjs";

import {
  buildCommerceLinkUri as classifiedsBuildCommerceLinkUri,
  commerceLinkChecksum as classifiedsCommerceLinkChecksum,
  privToPubHex as classifiedsPrivToPubHex,
  signEcdsaDer as classifiedsSignEcdsaDer,
  verifyCommerceLinkChecksum as classifiedsVerifyCommerceLinkChecksum,
  sha256 as classifiedsSha256,
  bytesToHex as classifiedsBytesToHex,
} from "../../../web/mastercoin-classifieds/classifieds_engine.mjs";

import {
  bytesToHex as mlsBytesToHex,
  computeRfc9162InclusionPath as mlsComputeRfc9162InclusionPath,
  computeRfc9162MerkleRoot as mlsComputeRfc9162MerkleRoot,
  verifyRfc9162InclusionPath as mlsVerifyRfc9162InclusionPath,
} from "../../../web/mastercoin-property-mls/property_mls_engine.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));

// Deterministic synthetic test keys (never used on mainnet).
const SELLER_PRIV = new Uint8Array(32).fill(0x11);
const ARBITER_PRIV = new Uint8Array(32).fill(0x22);
const BUYER_PRIV = new Uint8Array(32).fill(0x33);
const SELLER_PK = classifiedsPrivToPubHex(SELLER_PRIV);
const ARBITER_PK = classifiedsPrivToPubHex(ARBITER_PRIV);
const BUYER_PK = classifiedsPrivToPubHex(BUYER_PRIV);

function makeCanonicalPayUri(overrides = {}) {
  const { uri } = classifiedsBuildCommerceLinkUri({
    kind: "pay",
    pk: SELLER_PK,
    asset: "sUSDT",
    amt: 250000000n,
    net: "mainnet",
    rails: ["btc-ln", "msc-shielded"],
    exp: 1800000000n,
    memo: sha256Hex("order-12345"),
    ...overrides,
  });
  return uri;
}

function makeCanonicalEscrowUri(overrides = {}) {
  const { uri } = classifiedsBuildCommerceLinkUri({
    kind: "escrow",
    pk: SELLER_PK,
    asset: "MSC",
    amt: 1000000000n,
    net: "mainnet",
    rails: ["btc-ln", "msc-shielded"],
    exp: 1800000000n,
    arb: ARBITER_PK,
    to: 144,
    fee: 100,
    ...overrides,
  });
  return uri;
}

function makeDraftPayUri({
  pk = DEFAULT_DRAFT_PK,
  asset = "sUSDT",
  amt = "50000000",
  net = "signet",
  rails = "btc-ln,msc-l1",
  exp = "1800000000",
  memo = sha256Hex("00012345678905:SKU-COFFEE-01"),
} = {}) {
  const payload =
    `mastercoin-draft://pay?pk=${pk}&asset=${asset}&amt=${amt}&net=${net}&rails=${rails}&exp=${exp}&memo=${memo}`;
  const cs = commerceLinkChecksum(payload);
  return `${payload}&cs=${cs}`;
}

function makeValidMandate(overrides = {}) {
  return {
    version: 1,
    protocolFeeBps: 0,
    mandateId: sha256Hex("mandate-saas-monthly-001"),
    buyerPubkey: BUYER_PK,
    merchantPubkey: SELLER_PK,
    merchantReceiveAddress: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    buyerRefundOrChangeAddress: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
    network: "mainnet",
    propertyId: 31,
    maxPerPeriodAtomic: 1500000000n,
    maxLifetimeAtomic: 18000000000n,
    periodSeconds: 2_592_000, // 30 days
    startUnix: 1750000000n,
    expiresAtUnix: 1781104000n,
    merchantLabel: "Acme Cloud Pro Plan",
    autoApproveUnderCap: false,
    ...overrides,
  };
}

// ============================================================================
// 1. Wallet Detection Across All 4 Mastercoin Wallet Surfaces
// ============================================================================

test("detectMastercoinWallets detects extension, desktop loopback, mobile, and PWA fallback", () => {
  const mockExt = {
    isMastercoin: true,
    version: "0.2.0",
    requestFreebayCheckout: async () => ({ queued: true }),
    requestDraftCheckout: async () => ({ queued: true, draft: true }),
    requestSubscriptionMandate: async () => ({ approved: true }),
    verifyCommerceReceipt: async () => ({ valid: true }),
  };

  const detectedAll = detectMastercoinWallets({
    window: { mastercoin: mockExt },
    desktopBridgeUrl: "http://127.0.0.1:18499",
    navigator: { userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)" },
  });

  assert.equal(detectedAll.surfaces.extension.available, true);
  assert.equal(detectedAll.surfaces.desktop.available, true);
  assert.equal(detectedAll.surfaces.desktop.endpoint, "http://127.0.0.1:18499");
  assert.equal(detectedAll.surfaces.mobile.available, true);
  assert.equal(detectedAll.surfaces.pwa.available, true);
  assert.equal(detectedAll.surfaces.pwa.baseUrl, DEFAULT_PWA_BASE_URL);
  assert.equal(detectedAll.preferred, "extension");
  assert.deepEqual(detectedAll.availableIds, ["extension", "desktop", "mobile", "pwa"]);

  // Clean environment with no extension/desktop/mobile falls back to PWA.
  const pwaOnly = detectMastercoinWallets({});
  assert.equal(pwaOnly.surfaces.extension.available, false);
  assert.equal(pwaOnly.surfaces.desktop.available, false);
  assert.equal(pwaOnly.surfaces.mobile.available, false);
  assert.equal(pwaOnly.surfaces.pwa.available, true);
  assert.equal(pwaOnly.preferred, "pwa");
  assert.deepEqual(pwaOnly.availableIds, ["pwa"]);

  // Desktop loopback preferred over PWA when extension is absent.
  const desktopEnv = detectMastercoinWallets({
    desktopBridgeUrl: "http://127.0.0.1:19444",
  });
  assert.equal(desktopEnv.preferred, "desktop");
  assert.deepEqual(desktopEnv.availableIds, ["desktop", "pwa"]);
});

// ============================================================================
// 2. Happy-Path Commerce Checkout Routing (Extension, Desktop, PWA)
// ============================================================================

test("requestCommerceCheckout routes pay, escrow, and draft URIs across extension, desktop, and PWA", async () => {
  const payUri = makeCanonicalPayUri();
  const escrowUri = makeCanonicalEscrowUri();
  const draftUri = makeDraftPayUri();

  const calls = [];
  const mockProvider = {
    isMastercoin: true,
    async requestFreebayCheckout(u) {
      calls.push(["requestFreebayCheckout", u]);
      return { queued: true, kind: "freebay" };
    },
    async requestDraftCheckout(u, parsed) {
      calls.push(["requestDraftCheckout", u, parsed.isDraft]);
      return { queued: true, kind: "draft" };
    },
  };

  // Extension pay
  const r1 = await requestCommerceCheckout({
    uri: payUri,
    network: "mainnet",
    provider: mockProvider,
  });
  assert.equal(r1.ok, true);
  assert.equal(r1.transport, "extension");
  assert.equal(r1.method, "requestFreebayCheckout");
  assert.equal(r1.isDraft, false);
  assert.equal(r1.kind, "pay");

  // Extension escrow
  const r2 = await requestCommerceCheckout({
    uri: escrowUri,
    network: "mainnet",
    provider: mockProvider,
  });
  assert.equal(r2.ok, true);
  assert.equal(r2.transport, "extension");
  assert.equal(r2.kind, "escrow");
  assert.equal(r2.parsed.escrow.timeoutBlocks, 144);
  assert.equal(r2.parsed.escrow.feeBps, 100);

  // Extension draft -> requestDraftCheckout (never requestFreebayCheckout)
  const r3 = await requestCommerceCheckout({
    uri: draftUri,
    network: "signet",
    provider: mockProvider,
  });
  assert.equal(r3.ok, true);
  assert.equal(r3.transport, "extension-draft");
  assert.equal(r3.method, "requestDraftCheckout");
  assert.equal(r3.isDraft, true);
  assert.equal(calls.length, 3);
  assert.equal(calls[2][0], "requestDraftCheckout");
  assert.equal(calls[2][2], true);

  // PWA deep-link fallback
  const r4 = await requestCommerceCheckout({
    uri: payUri,
    network: "mainnet",
    fallbackBaseUrl: "https://wallet.mastercoin.org",
  });
  assert.equal(r4.ok, true);
  assert.equal(r4.transport, "pwa-deeplink");
  const handoff = new URL(r4.handoffUrl);
  assert.equal(handoff.origin, "https://wallet.mastercoin.org");
  assert.equal(handoff.searchParams.get("action"), "checkout");
  assert.equal(handoff.searchParams.get("net"), "mainnet");
  assert.equal(handoff.searchParams.get("uri"), payUri);

  // Desktop loopback bridge with mock fetch
  let fetchedUrl = null;
  let fetchedBody = null;
  const r5 = await requestCommerceCheckout({
    uri: escrowUri,
    network: "mainnet",
    desktopBridgeUrl: "http://127.0.0.1:18499",
    fetchImpl: async (url, init) => {
      fetchedUrl = url;
      fetchedBody = JSON.parse(init.body);
      return {
        ok: true,
        status: 200,
        json: async () => ({ accepted: true, sessionId: "desk-01" }),
      };
    },
  });
  assert.equal(r5.ok, true);
  assert.equal(r5.transport, "desktop-loopback");
  assert.equal(fetchedUrl, "http://127.0.0.1:18499/v1/commerce/checkout");
  assert.equal(fetchedBody.uri, escrowUri);
  assert.equal(fetchedBody.kind, "escrow");
  assert.equal(r5.result.sessionId, "desk-01");
});

// ============================================================================
// 3. Cross-Surface Canonical Vector Parity (Classifieds & Property MLS)
// ============================================================================

test("canonical vector parity with web/mastercoin-classifieds/classifieds_engine.mjs", () => {
  const sigBytes = classifiedsSignEcdsaDer(
    SELLER_PRIV,
    classifiedsSha256("canonical-classifieds-vector")
  );
  const sigHex = classifiedsBytesToHex(sigBytes);

  const builtPay = classifiedsBuildCommerceLinkUri({
    kind: "pay",
    pk: SELLER_PK,
    asset: "MSC",
    amt: 123456789n,
    net: "signet",
    rails: ["btc-ln", "xmr", "msc-shielded"],
    exp: 1850000000n,
    onion: "mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm.onion:18900",
    memo: sha256Hex("classifieds-listing-42"),
    sig: sigHex,
  });

  const builtEscrow = classifiedsBuildCommerceLinkUri({
    kind: "escrow",
    pk: SELLER_PK,
    asset: "sUSDT",
    amt: 987654321n,
    net: "regtest",
    rails: ["btc-l1", "msc-l1"],
    exp: 1850000000n,
    arb: ARBITER_PK,
    to: 288,
    fee: 250,
    sig: sigHex,
  });

  // Checksum function parity
  const payBody = builtPay.uri.slice(0, builtPay.uri.lastIndexOf("&cs="));
  assert.equal(commerceLinkChecksum(payBody), classifiedsCommerceLinkChecksum(payBody));

  // Both engines agree on pay & escrow URIs
  const clsPay = classifiedsVerifyCommerceLinkChecksum(builtPay.uri);
  const brPay = validateCommerceUri(builtPay.uri, { expectedNetwork: "signet", requireSigned: true });
  assert.equal(clsPay.ok, true);
  assert.equal(brPay.checksum, clsPay.checksum);
  assert.equal(brPay.signed, true);
  assert.equal(brPay.amountAtomic, 123456789n);

  const clsEsc = classifiedsVerifyCommerceLinkChecksum(builtEscrow.uri);
  const brEsc = validateCommerceUri(builtEscrow.uri, { expectedNetwork: "regtest", requireSigned: true });
  assert.equal(clsEsc.ok, true);
  assert.equal(brEsc.checksum, clsEsc.checksum);
  assert.equal(brEsc.escrow.arbiterPubkey, ARBITER_PK);
  assert.equal(brEsc.escrow.timeoutBlocks, 288);
  assert.equal(brEsc.escrow.feeBps, 250);
});

test("canonical RFC 9162 Merkle vector parity with web/mastercoin-property-mls/property_mls_engine.mjs", async () => {
  // Test multiple non-power-of-two and power-of-two tree sizes: 1, 2, 3, 5, 7
  for (const count of [1, 2, 3, 5, 7]) {
    const chainHashes = Array.from({ length: count }, (_, i) =>
      sha256Hex(`property-dossier-event-${count}-${i}`)
    );

    const mlsRootHex = mlsBytesToHex(mlsComputeRfc9162MerkleRoot(chainHashes));
    const bridgeRootHex = bytesToHex(
      computeRfc9162MerkleRoot(chainHashes, { mode: "msc-chain-hash-v1" })
    );
    assert.equal(bridgeRootHex, mlsRootHex, `root mismatch for tree size ${count}`);

    for (let idx = 0; idx < count; idx += 1) {
      const mlsPath = mlsComputeRfc9162InclusionPath(chainHashes, idx);
      const bridgePath = computeRfc9162InclusionPath(chainHashes, idx, {
        mode: "msc-chain-hash-v1",
      });
      assert.deepEqual(bridgePath, mlsPath, `path mismatch for size=${count} idx=${idx}`);

      assert.equal(
        mlsVerifyRfc9162InclusionPath(idx, count, chainHashes[idx], mlsPath, mlsRootHex),
        true
      );

      const receipt = {
        leafIndex: idx,
        treeSize: count,
        chainHashHex: chainHashes[idx],
        merkleProof: mlsPath,
        merkleRootHex: mlsRootHex,
      };
      const verified = await verifyReceiptAcrossWallets({ receipt });
      assert.equal(verified.valid, true);
      assert.equal(verified.localValid, true);
      assert.equal(verified.computedRootHex, mlsRootHex);
    }
  }
});

test("offline RFC 9162 raw (0x00/0x01) Merkle inclusion proof verification", async () => {
  const leaves = ["receipt-0", "receipt-1", "receipt-2", "receipt-3", "receipt-4"];
  const rootHex = bytesToHex(computeRfc9162MerkleRoot(leaves, { mode: "raw" }));
  const proof = computeRfc9162InclusionPath(leaves, 3, { mode: "raw" });

  const goodProvider = {
    async verifyCommerceReceipt() {
      return { valid: true };
    },
  };

  const res = await verifyReceiptAcrossWallets({
    receipt: {
      leafIndex: 3,
      treeSize: leaves.length,
      leafData: leaves[3],
      merkleProof: proof,
      merkleRootHex: rootHex,
    },
    provider: goodProvider,
  });
  assert.equal(res.valid, true);
  assert.equal(res.localValid, true);
  assert.equal(res.providerChecked, true);
  assert.equal(res.providerValid, true);
  assert.equal(res.providerDisagreement, false);
});

// ============================================================================
// 4. Subscription Mandate Approval Happy Path
// ============================================================================

test("requestSubscriptionApproval validates subscriptions.rs invariants and routes to provider", async () => {
  const mandate = makeValidMandate();
  let received = null;
  const mockProvider = {
    async requestSubscriptionMandate(m) {
      received = m;
      return { signed: true, mandateId: m.mandateId };
    },
  };

  const res = await requestSubscriptionApproval({ mandate, provider: mockProvider });
  assert.equal(res.ok, true);
  assert.equal(res.transport, "extension");
  assert.equal(res.method, "requestSubscriptionMandate");
  assert.equal(received.protocolFeeBps, 0);
  assert.equal(received.maxPerPeriodAtomic, 1500000000n);
  assert.equal(received.maxLifetimeAtomic, 18000000000n);
  assert.equal(received.periodSeconds, 2_592_000);

  // PWA fallback when no provider is present
  const pwaRes = await requestSubscriptionApproval({ mandate });
  assert.equal(pwaRes.ok, true);
  assert.equal(pwaRes.transport, "pwa-deeplink");
  assert.match(pwaRes.handoffUrl, /protocolFeeBps=0/);
});

// ============================================================================
// 5. Adversarial Negative Tests (Fail-Closed Security Matrix)
// ============================================================================

test("SSRF defense: rejects all non-127.0.0.1 desktop loopback URLs", async () => {
  const maliciousUrls = [
    "http://169.254.169.254:80",
    "http://169.254.169.254/latest/meta-data/",
    "http://localhost:18499",
    "http://0.0.0.0:18499",
    "http://127.0.0.2:18499",
    "http://[::1]:18499",
    "http://10.0.0.1:18499",
    "http://192.168.1.10:18499",
    "http://127.0.0.1.evil.com:18499",
    "http://user:pass@127.0.0.1:18499",
    "http://2130706433:18499",
    "http://0x7f000001:18499",
    "http://127.0.0.1", // missing explicit port
    "http://127.0.0.1:0",
    "http://127.0.0.1:70000",
    "ftp://127.0.0.1:18499",
    "javascript:alert(1)",
    "http://127.0.0.1:18499?next=http://evil.com",
    "http://127.0.0.1:18499\r\nX-Injected: 1",
  ];

  const payUri = makeCanonicalPayUri();

  for (const badUrl of maliciousUrls) {
    assert.throws(
      () => validateDesktopLoopbackUrl(badUrl),
      /desktopBridgeUrl/,
      `validateDesktopLoopbackUrl must reject ${badUrl}`
    );
    assert.throws(
      () => detectMastercoinWallets({ desktopBridgeUrl: badUrl }),
      /desktopBridgeUrl/,
      `detectMastercoinWallets must reject ${badUrl}`
    );
    await assert.rejects(
      () => requestCommerceCheckout({ uri: payUri, desktopBridgeUrl: badUrl }),
      /desktopBridgeUrl/,
      `requestCommerceCheckout must reject ${badUrl}`
    );
  }
});

test("rejects retired address prefixes (mscp1, tmscp1, mscq1, mscpool1, etc.)", async () => {
  const payUri = makeCanonicalPayUri();

  for (const prefix of RETIRED_ADDRESS_PREFIXES) {
    const retiredAddr = `${prefix}${"q".repeat(58)}`;
    assert.throws(
      () => validateMastercoinAddress(retiredAddr),
      /retired/i,
      `must reject retired prefix ${prefix}`
    );
    await assert.rejects(
      () => requestCommerceCheckout({ uri: payUri, recipient: retiredAddr }),
      /retired/i,
      `checkout must reject retired recipient prefix ${prefix}`
    );
  }

  // Also reject retired prefix embedded in URI fields (e.g. asset/rail smuggling)
  const smuggledPayload =
    `mastercoin://pay?pk=${SELLER_PK}&asset=mscp1qqqqqqqq&amt=100&net=mainnet&rails=btc-ln&exp=1800000000`;
  const smuggledUri = `${smuggledPayload}&cs=${commerceLinkChecksum(smuggledPayload)}`;
  await assert.rejects(
    () => requestCommerceCheckout({ uri: smuggledUri }),
    /retired/i
  );
});

test("rejects mainnet and testnet Exodus addresses everywhere", async () => {
  const payUri = makeCanonicalPayUri();

  for (const exodus of [MAINNET_EXODUS_ADDRESS, TESTNET_EXODUS_ADDRESS]) {
    assert.throws(() => validateMastercoinAddress(exodus), /Exodus/i);
    await assert.rejects(
      () => requestCommerceCheckout({ uri: payUri, recipient: exodus }),
      /Exodus/i
    );
    await assert.rejects(
      () =>
        requestSubscriptionApproval({
          mandate: makeValidMandate({ merchantReceiveAddress: exodus }),
        }),
      /Exodus/i
    );
  }
});

test("rejects cross-network mismatch, duplicate params, and control characters", async () => {
  const mainnetPay = makeCanonicalPayUri({ net: "mainnet" });

  // Cross-network mismatch
  await assert.rejects(
    () => requestCommerceCheckout({ uri: mainnetPay, network: "signet" }),
    /cross-network mismatch/i
  );

  // Mainnet URI paired with testnet/signet recipient address
  await assert.rejects(
    () =>
      requestCommerceCheckout({
        uri: mainnetPay,
        network: "mainnet",
        recipient: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
      }),
    /mismatches expected network/i
  );

  // Duplicate query param (with valid checksum over tampered payload)
  const dupPayload =
    `mastercoin://pay?pk=${SELLER_PK}&asset=MSC&asset=USDT&amt=100&net=mainnet&rails=btc-ln&exp=1800000000`;
  const dupUri = `${dupPayload}&cs=${commerceLinkChecksum(dupPayload)}`;
  await assert.rejects(
    () => requestCommerceCheckout({ uri: dupUri }),
    /duplicate/i
  );

  // Control characters
  await assert.rejects(
    () => requestCommerceCheckout({ uri: `${mainnetPay}\n` }),
    /control|whitespace|forbidden/i
  );
  await assert.rejects(
    () => requestCommerceCheckout({ uri: mainnetPay.replace("sUSDT", "sU\x00DT") }),
    /control|forbidden/i
  );
});

test("rejects draft-spoofing-as-signed attacks", async () => {
  const sigHex = classifiedsBytesToHex(
    classifiedsSignEcdsaDer(SELLER_PRIV, classifiedsSha256("draft-spoof"))
  );

  // 1) mastercoin-draft://pay? carrying a `sig` parameter must be rejected
  const spoofedDraftPayload =
    `mastercoin-draft://pay?pk=${SELLER_PK}&asset=sUSDT&amt=50000000&net=signet&rails=btc-ln&exp=1800000000&sig=${sigHex}`;
  const spoofedDraftUri = `${spoofedDraftPayload}&cs=${commerceLinkChecksum(spoofedDraftPayload)}`;
  await assert.rejects(
    () => requestCommerceCheckout({ uri: spoofedDraftUri, network: "signet" }),
    /draft-spoofing-as-signed|must not contain 'sig'/i
  );

  // 2) Valid draft passed where requireSigned: true is rejected
  const validDraft = makeDraftPayUri();
  await assert.rejects(
    () => requestCommerceCheckout({ uri: validDraft, network: "signet", requireSigned: true }),
    /unsigned mastercoin-draft/i
  );

  // 3) All-zero draft placeholder pk smuggled into mastercoin://pay? is rejected
  const zeroPkPayload =
    `mastercoin://pay?pk=${DEFAULT_DRAFT_PK}&asset=sUSDT&amt=50000000&net=signet&rails=btc-ln&exp=1800000000`;
  const zeroPkUri = `${zeroPkPayload}&cs=${commerceLinkChecksum(zeroPkPayload)}`;
  await assert.rejects(
    () => requestCommerceCheckout({ uri: zeroPkUri, network: "signet" }),
    /placeholder pk is forbidden/i
  );

  // 4) Provider lacking requestDraftCheckout must NOT silently route draft to requestFreebayCheckout
  let calledFreebay = false;
  const signedOnlyProvider = {
    isMastercoin: true,
    async requestFreebayCheckout() {
      calledFreebay = true;
      return { ok: true };
    },
  };
  await assert.rejects(
    () =>
      requestCommerceCheckout({
        uri: validDraft,
        network: "signet",
        provider: signedOnlyProvider,
      }),
    /refusing to spoof draft as signed/i
  );
  assert.equal(calledFreebay, false);
});

test("rejects invalid subscription mandates (non-zero protocolFeeBps, float caps, invalid interval, mainnet witness)", async () => {
  // Non-zero or missing protocolFeeBps
  for (const badFee of [1, 25, -1, undefined, null, "0", 0n]) {
    await assert.rejects(
      () => requestSubscriptionApproval({ mandate: makeValidMandate({ protocolFeeBps: badFee }) }),
      /protocolFeeBps must be strictly 0/i
    );
  }

  // Float / JS number cap rejected (exact BigInt required)
  await assert.rejects(
    () =>
      requestSubscriptionApproval({
        mandate: makeValidMandate({ maxPerPeriodAtomic: 1500000000 }),
      }),
    /BigInt/i
  );

  // Lifetime cap < period cap
  await assert.rejects(
    () =>
      requestSubscriptionApproval({
        mandate: makeValidMandate({
          maxPerPeriodAtomic: 2000n,
          maxLifetimeAtomic: 1000n,
        }),
      }),
    /maxLifetimeAtomic/i
  );

  // Invalid periodSeconds (< 60 or > 31_536_000)
  await assert.rejects(
    () => requestSubscriptionApproval({ mandate: makeValidMandate({ periodSeconds: 59 }) }),
    /periodSeconds/i
  );
  await assert.rejects(
    () => requestSubscriptionApproval({ mandate: makeValidMandate({ periodSeconds: 31_536_001 }) }),
    /periodSeconds/i
  );

  // Mainnet native witness recipient rejected (Omni Class C consensus rule)
  await assert.rejects(
    () =>
      requestSubscriptionApproval({
        mandate: makeValidMandate({
          network: "mainnet",
          merchantReceiveAddress: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        }),
      }),
    /mainnet native witness/i
  );
});

test("malicious provider claiming tampered Merkle receipt is valid STILL fails closed", async () => {
  const leaves = ["order-a", "order-b", "order-c", "order-d"];
  const rootHex = bytesToHex(computeRfc9162MerkleRoot(leaves, { mode: "raw" }));
  const proof = computeRfc9162InclusionPath(leaves, 1, { mode: "raw" });

  // Tamper the leaf payload!
  const tamperedReceipt = {
    leafIndex: 1,
    treeSize: leaves.length,
    leafData: "order-b-TAMPERED",
    merkleProof: proof,
    merkleRootHex: rootHex,
  };

  const maliciousProvider = {
    async verifyCommerceReceipt() {
      // Compromised wallet claims the tampered receipt is valid!
      return { valid: true };
    },
  };

  const result = await verifyReceiptAcrossWallets({
    receipt: tamperedReceipt,
    provider: maliciousProvider,
  });

  assert.equal(result.valid, false, "must fail closed despite malicious provider returning valid:true");
  assert.equal(result.localValid, false);
  assert.equal(result.providerChecked, true);
  assert.equal(result.providerValid, true);
  assert.equal(result.providerDisagreement, true);
  assert.equal(result.reason, "provider_disagreed_with_local_merkle_proof");

  // Also test tampered sibling in proof
  const tamperedSiblingProof = [...proof];
  tamperedSiblingProof[0] = "ff".repeat(32);
  const resSib = verifyRfc9162InclusionPath({
    index: 1,
    count: leaves.length,
    leafData: leaves[1],
    merkleProof: tamperedSiblingProof,
    expectedRootHex: rootHex,
  });
  assert.equal(resSib.valid, false);

  // Also test provider rejecting a locally valid receipt -> fails closed with disagreement flag
  const rejectingProvider = {
    async verifyCommerceReceipt() {
      return { valid: false };
    },
  };
  const validReceipt = {
    leafIndex: 1,
    treeSize: leaves.length,
    leafData: leaves[1],
    merkleProof: proof,
    merkleRootHex: rootHex,
  };
  const resDisagree = await verifyReceiptAcrossWallets({
    receipt: validReceipt,
    provider: rejectingProvider,
  });
  assert.equal(resDisagree.valid, false);
  assert.equal(resDisagree.localValid, true);
  assert.equal(resDisagree.providerValid, false);
  assert.equal(resDisagree.providerDisagreement, true);
});

test("static hygiene: wallet_provider_client.mjs has zero innerHTML, zero external imports, zero node:* imports", () => {
  const src = readFileSync(join(__dirname, "wallet_provider_client.mjs"), "utf8");
  assert.equal(/\binnerHTML\b/.test(src), false, "innerHTML is strictly forbidden");
  assert.equal(/\beval\s*\(/.test(src), false, "eval is strictly forbidden");
  assert.equal(/^\s*import\s/m.test(src), false, "wallet_provider_client.mjs must have zero external/node imports");
});

test("attack: mandate replay and concurrent duplicate submission refused fail-closed in requestSubscriptionApproval", async () => {
  const tracker = createMandateReplayTracker({ maxEntries: 16 });
  const mandate = makeValidMandate({ mandateId: "55".repeat(32) });
  let providerCalls = 0;
  const mockProvider = {
    async requestSubscriptionMandate(m) {
      providerCalls += 1;
      return { ok: true, mandateId: m.mandateId };
    },
  };

  // 1. First submission succeeds and records consumed mandate.
  const first = await requestSubscriptionApproval({
    mandate,
    provider: mockProvider,
    replayTracker: tracker,
  });
  assert.equal(first.ok, true);
  assert.equal(providerCalls, 1);
  assert.equal(tracker.size(), 1);
  assert.match(computeMandateFingerprint(first.mandate), /^[0-9a-f]{64}$/);

  // 2. Re-presenting exact same mandate -> rejected, providerCalls stays 1.
  await assert.rejects(
    () => requestSubscriptionApproval({ mandate, provider: mockProvider, replayTracker: tracker }),
    /replay/i
  );
  assert.equal(providerCalls, 1);

  // 3. Same mandateId with higher caps -> rejected, providerCalls stays 1.
  await assert.rejects(
    () =>
      requestSubscriptionApproval({
        mandate: { ...mandate, maxPerPeriodAtomic: 9000000000n, maxLifetimeAtomic: 90000000000n },
        provider: mockProvider,
        replayTracker: tracker,
      }),
    /replay/i
  );
  assert.equal(providerCalls, 1);

  // 4. Stateless consumedMandateIds Set -> rejected, providerCalls stays 1.
  await assert.rejects(
    () =>
      requestSubscriptionApproval({
        mandate: makeValidMandate({ mandateId: "66".repeat(32) }),
        provider: mockProvider,
        consumedMandateIds: new Set(["66".repeat(32)]),
      }),
    /replay/i
  );
  assert.equal(providerCalls, 1);

  // 4b. Re-ID'd mandate with identical canonical terms -> rejected by fingerprint replay guard.
  await assert.rejects(
    () =>
      requestSubscriptionApproval({
        mandate: makeValidMandate({ mandateId: "99".repeat(32) }),
        provider: mockProvider,
        replayTracker: tracker,
      }),
    /replay/i
  );
  assert.equal(providerCalls, 1);

  // 5. Re-presenting in PWA fallback mode (provider: null) with tracker -> rejected.
  const pwaMandate = makeValidMandate({
    mandateId: "77".repeat(32),
    merchantLabel: "PWA Replay Merchant",
  });
  const pwaFirst = await requestSubscriptionApproval({ mandate: pwaMandate, replayTracker: tracker });
  assert.equal(pwaFirst.ok, true);
  await assert.rejects(
    () => requestSubscriptionApproval({ mandate: pwaMandate, replayTracker: tracker }),
    /replay/i
  );

  // 6. Concurrent in-flight duplicate submission while provider promise is unresolved -> rejected.
  let resolveSlow;
  const slowMandate = makeValidMandate({
    mandateId: "88".repeat(32),
    merchantLabel: "Slow InFlight Merchant",
  });
  let slowCalls = 0;
  const slowProvider = {
    requestSubscriptionMandate(m) {
      slowCalls += 1;
      return new Promise((resolve) => {
        resolveSlow = () => resolve({ ok: true, mandateId: m.mandateId });
      });
    },
  };
  const pendingPromise = requestSubscriptionApproval({
    mandate: slowMandate,
    provider: slowProvider,
    replayTracker: tracker,
  });
  await assert.rejects(
    () =>
      requestSubscriptionApproval({
        mandate: slowMandate,
        provider: slowProvider,
        replayTracker: tracker,
      }),
    /replay|duplicate/i
  );
  assert.equal(slowCalls, 1);
  resolveSlow();
  const slowRes = await pendingPromise;
  assert.equal(slowRes.ok, true);
});
