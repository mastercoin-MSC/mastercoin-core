import test from "node:test";
import assert from "node:assert/strict";

import {
  MAX_LISTING_MEDIA_HASHES,
  MCLISTING_SCHEMA,
  WALLET_TYPES,
  buildMclistingBundle,
  buildWalletCheckoutHandoff,
  createPublishJitterWindow,
  decryptMediaBlob,
  detectImageMime,
  detectMediaMime,
  detectRuntimeSurface,
  encryptMediaBlob,
  enforceRuntimePrivacyPolicy,
  enforceWalletTransactionPolicy,
  evaluateRuntimeCapabilities,
  evaluateWalletCapabilities,
  generateMediaKey,
  inspectMediaSafety,
  padToBucket,
  quantizeTimestamp,
  unpadFromBucket,
  verifyMclistingBundle,
  verifyMediaBytes,
} from "../src/listing_media.mjs";
import { sha256Hex } from "../src/crypto.mjs";

// Minimal clean binary fixtures (valid magic bytes, zero EXIF/metadata)
function makeCleanWebp(extra = 16) {
  const buf = new Uint8Array(12 + 8 + extra);
  buf.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
  const view = new DataView(buf.buffer);
  view.setUint32(4, buf.length - 8, true);
  buf.set([0x57, 0x45, 0x42, 0x50], 8); // WEBP
  buf.set([0x56, 0x50, 0x38, 0x20], 12); // VP8
  view.setUint32(16, extra, true);
  for (let i = 0; i < extra; i++) buf[20 + i] = (i * 17 + 3) & 0xff;
  return buf;
}

function makeWebpWithExif() {
  const buf = new Uint8Array(12 + 8 + 8);
  buf.set([0x52, 0x49, 0x46, 0x46], 0);
  const view = new DataView(buf.buffer);
  view.setUint32(4, buf.length - 8, true);
  buf.set([0x57, 0x45, 0x42, 0x50], 8);
  buf.set([0x45, 0x58, 0x49, 0x46], 12); // EXIF chunk
  view.setUint32(16, 8, true);
  return buf;
}

function makeJpegWithExif() {
  // SOI (FFD8) + APP1 EXIF (FFE1 0008 "Exif\0\0") + SOS (FFDA) + EOI (FFD9)
  return new Uint8Array([
    0xff, 0xd8,
    0xff, 0xe1, 0x00, 0x08, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00,
    0xff, 0xda, 0x00, 0x02,
    0xff, 0xd9,
  ]);
}

function makeCleanPng() {
  // 8B PNG signature + minimal IHDR + IEND
  return new Uint8Array([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
  ]);
}

function makeCleanWebm() {
  // EBML header 1A 45 DF A3 + clean payload
  return new Uint8Array([
    0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81,
    0x01, 0x42, 0xf7, 0x81, 0x01, 0x42, 0x82, 0x84, 0x77, 0x65, 0x62, 0x6d,
  ]);
}

function makeMp4WithGps() {
  // [00 00 00 10]["ftyp"]["isom"][00 00 00 00]["udta"]["©xyz"]
  return new Uint8Array([
    0x00, 0x00, 0x00, 0x10, 0x66, 0x74, 0x79, 0x70,
    0x69, 0x73, 0x6f, 0x6d, 0x00, 0x00, 0x00, 0x00,
    0x75, 0x64, 0x74, 0x61, 0xa9, 0x78, 0x79, 0x7a,
  ]);
}

test("detectMediaMime & inspectMediaSafety accept clean images/videos and reject SVG/HTML", () => {
  const webp = makeCleanWebp();
  assert.equal(detectMediaMime(webp), "image/webp");
  assert.equal(detectImageMime(webp), "image/webp");
  const webpSafe = inspectMediaSafety(webp, "image/webp");
  assert.equal(webpSafe.safe, true);
  assert.equal(webpSafe.mediaKind, "image");
  assert.equal(webpSafe.hasExifOrMetadata, false);

  const webm = makeCleanWebm();
  assert.equal(detectMediaMime(webm), "video/webm");
  assert.equal(detectImageMime(webm), null);
  const webmSafe = inspectMediaSafety(webm, "video/webm");
  assert.equal(webmSafe.safe, true);
  assert.equal(webmSafe.mediaKind, "video");
  assert.equal(webmSafe.hasExifOrMetadata, false);

  const svg = new TextEncoder().encode("<svg onload=alert(1)></svg>");
  assert.equal(detectMediaMime(svg), null);
  const svgCheck = inspectMediaSafety(svg, "image/webp");
  assert.equal(svgCheck.safe, false);
});

test("inspectMediaSafety detects EXIF/GPS metadata in JPEG, WebP, and MP4", () => {
  const jpgCheck = inspectMediaSafety(makeJpegWithExif(), "image/jpeg");
  assert.equal(jpgCheck.safe, true);
  assert.equal(jpgCheck.hasExifOrMetadata, true);
  assert.ok(jpgCheck.detectedMarkers.includes("JPEG_APP1_EXIF_XMP"));

  const webpCheck = inspectMediaSafety(makeWebpWithExif(), "image/webp");
  assert.equal(webpCheck.hasExifOrMetadata, true);
  assert.ok(webpCheck.detectedMarkers.includes("WEBP_EXIF"));

  const mp4Check = inspectMediaSafety(makeMp4WithGps(), "video/mp4");
  assert.equal(mp4Check.safe, true);
  assert.equal(mp4Check.mediaKind, "video");
  assert.equal(mp4Check.hasExifOrMetadata, true);
  assert.ok(mp4Check.detectedMarkers.includes("MP4_UDTA"));
  assert.ok(mp4Check.detectedMarkers.includes("MP4_GPS_XYZ"));
});

test("padToBucket & unpadFromBucket produce uniform fixed sizes and fail closed on tampering", () => {
  const a = makeCleanWebp(16);
  const b = makeCleanWebp(4096);
  const padA = padToBucket(a, 65536);
  const padB = padToBucket(b, 65536);
  assert.equal(padA.length, 65536);
  assert.equal(padB.length, 65536);
  assert.deepEqual(unpadFromBucket(padA), a);
  assert.deepEqual(unpadFromBucket(padB), b);

  // Corrupt magic fails closed
  const bad = padA.slice();
  bad[0] ^= 0xff;
  assert.throws(() => unpadFromBucket(bad), /Invalid MCMP padding magic/);
});

test("encryptMediaBlob & decryptMediaBlob round-trip with AES-256-GCM + 64 KiB padding and reject tamper", async () => {
  const key = generateMediaKey();
  const wrongKey = generateMediaKey();
  const photo = makeCleanWebp(128);

  const env = await encryptMediaBlob(photo, key, {
    mime: "image/webp",
    privacyTier: "circle_sealed_fbp1",
    bucketBytes: 65536,
  });
  // AES-GCM adds 16B tag to 65536B padded plaintext => 65552B uniform ciphertext
  assert.equal(env.ciphertextBytes, 65536 + 16);

  const dec = await decryptMediaBlob(env, key);
  assert.deepEqual(dec.bytes, photo);
  assert.equal(dec.mime, "image/webp");

  // Wrong key fails closed
  await assert.rejects(() => decryptMediaBlob(env, wrongKey));

  // Tampered AAD privacyTier fails closed
  await assert.rejects(() => decryptMediaBlob({ ...env, privacyTier: "direct_mscm1" }, key));

  // Tampered ciphertext hash fails closed
  await assert.rejects(
    () => decryptMediaBlob({ ...env, ciphertextSha256: "0".repeat(64) }, key),
    /Ciphertext SHA-256 mismatch/
  );
});

test("verifyMediaBytes catches mirror photo substitution", () => {
  const realPhoto = makeCleanWebp(32);
  const fakePhoto = makeCleanWebp(32);
  fakePhoto[25] ^= 0x01;
  const expectedHash = sha256Hex(realPhoto);

  assert.equal(verifyMediaBytes(realPhoto, expectedHash, "image/webp").ok, true);
  const attack = verifyMediaBytes(fakePhoto, expectedHash, "image/webp");
  assert.equal(attack.ok, false);
  assert.match(attack.error, /SHA-256 mismatch/);
});

test("buildMclistingBundle & verifyMclistingBundle round-trip for public + circle-sealed encrypted + video", async () => {
  const key = generateMediaKey();
  const photo = makeCleanPng();
  const clip = makeCleanWebm();

  const bundle = await buildMclistingBundle({
    title: "Coldcard Q Hardware Signer (Sealed Box)",
    summary: "Factory sealed, verified DCAN provenance record attached.",
    category: "electronics",
    condition: "new_sealed",
    priceAtomic: "25000000",
    assetSymbol: "BTC",
    settlementMode: "escrow_2of3",
    zip3: "941",
    geohashPrefix: "9q8y",
    specs: [
      { key: "Condition", value: "Factory sealed" },
      { key: "Shipping", value: "Insured parcel or local QR pickup" },
    ],
    privacyTier: "circle_sealed_fbp1",
    transport: "mixnet_sphinx",
    paddingBucketBytes: 65536,
    coarseTimestampSec: quantizeTimestamp(1767360123, 3600),
    publishJitterSec: createPublishJitterWindow(1767360123, 300, 900).delaySec,
    mediaItems: [
      { bytes: photo, mime: "image/png", alt: "Front box seal" },
      { bytes: clip, mime: "video/webm", alt: "360-degree tamper seal clip" },
    ],
    encryptionKey: key,
  });

  assert.equal(bundle.schema, MCLISTING_SCHEMA);
  assert.equal(bundle.media_sha256s.length, 2);
  assert.equal(bundle.privacy.coarseTimestampSec % 3600, 0);

  // Without circle key: verifies ciphertext integrity, stays locked
  const locked = await verifyMclistingBundle(bundle);
  assert.equal(locked.ok, true);
  assert.equal(locked.verifiedMediaCount, 2);
  assert.equal(locked.decryptedCount, 0);
  assert.equal(locked.media[0].locked, true);

  // With circle key: decrypts & verifies both photo and video clip
  const unlocked = await verifyMclistingBundle(bundle, { decryptionKey: key });
  assert.equal(unlocked.ok, true);
  assert.equal(unlocked.decryptedCount, 2);
  assert.deepEqual(unlocked.media[0].bytes, photo);
  assert.deepEqual(unlocked.media[1].bytes, clip);

  // Rejects unstripped EXIF by default
  await assert.rejects(
    () =>
      buildMclistingBundle({
        title: "Camera with GPS EXIF",
        summary: "Should be blocked",
        category: "electronics",
        priceAtomic: "100000",
        mediaItems: [{ bytes: makeJpegWithExif(), mime: "image/jpeg" }],
      }),
    /strip EXIF\/GPS/
  );

  // Rejects > MAX_LISTING_MEDIA_HASHES (12)
  const tooMany = Array.from({ length: MAX_LISTING_MEDIA_HASHES + 1 }, () => ({
    bytes: photo,
    mime: "image/png",
  }));
  await assert.rejects(
    () =>
      buildMclistingBundle({
        title: "Too many photos",
        summary: "Should fail",
        category: "general",
        priceAtomic: "1000",
        mediaItems: tooMany,
      }),
    /MAX_LISTING_MEDIA_HASHES/
  );
});

test("fail-closed runtime privacy policy allows public commerce in web, closes compromised private modes to offline .mclisting export, and unlocks all in mastercoin-qt & mastercoin-desktop", () => {
  assert.equal(detectRuntimeSurface({ nativeSurface: "mastercoin_qt" }), "mastercoin_qt");
  assert.equal(detectRuntimeSurface({ nativeSurface: "mastercoin_desktop" }), "mastercoin_desktop");
  assert.equal(detectRuntimeSurface({ protocol: "http:", hostname: "abc123.onion" }), "browser_tor_onion");
  assert.equal(detectRuntimeSurface({ protocol: "https:", hostname: "classifieds.mastercoin.org" }), "browser_clearnet");

  // Clearnet web app: public commerce is ALLOWED (no compromise)
  const webPublic = enforceRuntimePrivacyPolicy({
    surface: "browser_clearnet",
    privacyTier: "public_clearnet",
    transport: "clearnet_https",
    action: "live_publish",
  });
  assert.equal(webPublic.allowed, true);
  assert.equal(webPublic.effectiveAction, "live_publish");

  // Clearnet web app: Mixnet / Tor / Circle-Sealed live publish is HARD-BLOCKED with offline bundle fallback
  const webPrivate = enforceRuntimePrivacyPolicy({
    surface: "browser_clearnet",
    privacyTier: "circle_sealed_fbp1",
    transport: "mixnet_sphinx",
    action: "live_publish",
  });
  assert.equal(webPrivate.allowed, false);
  assert.equal(webPrivate.effectiveAction, "blocked");
  assert.equal(webPrivate.fallbackAction, "export_bundle");
  assert.equal(webPrivate.recommendedRuntime, "mastercoin_qt");

  // Clearnet web app: Offline .mclisting export is ALLOWED so users can hand off to mastercoin-qt/desktop
  const webExport = enforceRuntimePrivacyPolicy({
    surface: "browser_clearnet",
    privacyTier: "circle_sealed_fbp1",
    transport: "mixnet_sphinx",
    action: "export_bundle",
  });
  assert.equal(webExport.allowed, true);
  assert.equal(webExport.effectiveAction, "export_bundle");

  // Tor Browser (.onion): allows .onion live publish, blocks Mixnet live publish
  const torOnionOk = enforceRuntimePrivacyPolicy({
    surface: "browser_tor_onion",
    privacyTier: "public_tor",
    transport: "tor_onion",
    action: "live_publish",
  });
  assert.equal(torOnionOk.allowed, true);

  const torMixnetBlocked = enforceRuntimePrivacyPolicy({
    surface: "browser_tor_onion",
    privacyTier: "circle_sealed_fbp1",
    transport: "mixnet_sphinx",
    action: "live_publish",
  });
  assert.equal(torMixnetBlocked.allowed, false);

  // Native mastercoin-qt & mastercoin-desktop: full Mixnet + Circle-Sealed + MSCM1 unlocked
  for (const native of ["mastercoin_qt", "mastercoin_desktop"]) {
    const caps = evaluateRuntimeCapabilities(native);
    assert.equal(caps.isNative, true);
    assert.equal(caps.canSignL1Directly, true);
    const res = enforceRuntimePrivacyPolicy({
      surface: native,
      privacyTier: "direct_mscm1",
      transport: "mixnet_sphinx",
      action: "live_publish",
    });
    assert.equal(res.allowed, true);
    assert.equal(res.effectiveAction, "live_publish");
  }
});

test("fail-closed wallet cut-offs block unsafe transaction classes by wallet type and emit native mastercoin-qt handoff", async () => {
  assert.equal(WALLET_TYPES.length, 5);

  // Small public BuyItNow (0.01 BTC = 1,000,000 sats) — allowed on ALL 5 wallets
  const smallPublic = await buildMclistingBundle({
    title: "Used USB-C Cable",
    summary: "Local or shipped.",
    category: "electronics",
    priceAtomic: "1000000",
    assetSymbol: "BTC",
    settlementMode: "buy_it_now",
    privacyTier: "public_clearnet",
    transport: "clearnet_https",
    mediaItems: [{ bytes: makeCleanPng(), mime: "image/png" }],
  });

  for (const wt of WALLET_TYPES) {
    const res = enforceWalletTransactionPolicy({ walletType: wt, bundle: smallPublic });
    assert.equal(res.allowed, true, `small public BuyItNow should be allowed on ${wt}`);
  }

  // Medium 2-of-3 Escrow (0.05 BTC = 5,000,000 sats) — CUT OFF on pwa_wallet, allowed on browser_extension / mobile / desktop / qt
  const medEscrow = await buildMclistingBundle({
    title: "Hardware Wallet",
    summary: "2-of-3 escrow protected.",
    category: "electronics",
    priceAtomic: "5000000",
    assetSymbol: "BTC",
    settlementMode: "escrow_2of3",
    privacyTier: "public_clearnet",
    transport: "clearnet_https",
    mediaItems: [{ bytes: makeCleanPng(), mime: "image/png" }],
  });

  const pwaEscrow = enforceWalletTransactionPolicy({ walletType: "pwa_wallet", bundle: medEscrow });
  assert.equal(pwaEscrow.allowed, false);
  assert.equal(pwaEscrow.handoffTarget, "mastercoin_qt");
  assert.ok(pwaEscrow.blockedReasons.some((r) => r.includes("escrow_2of3")));
  assert.ok(pwaEscrow.blockedReasons.some((r) => r.includes("safety cap")));

  assert.equal(
    enforceWalletTransactionPolicy({ walletType: "browser_extension", bundle: medEscrow }).allowed,
    true
  );

  // High-value + Circle-Sealed FBP1 + Mixnet + DCAN v1 (0.75 BTC = 75,000,000 sats)
  // CUT OFF on pwa_wallet, browser_extension, AND mobile_wallet; ALLOWED on mastercoin_qt & mastercoin_desktop
  const key = generateMediaKey();
  const highPrivDcan = await buildMclistingBundle({
    title: "High-Value Collectible w/ DCAN Provenance",
    summary: "Circle-sealed Mixnet listing with DCAN v1 record.",
    category: "electronics",
    priceAtomic: "75000000",
    assetSymbol: "BTC",
    settlementMode: "escrow_2of3",
    dcanRecordRef: "dcan1:epoch1:abc123",
    privacyTier: "circle_sealed_fbp1",
    transport: "mixnet_sphinx",
    paddingBucketBytes: 65536,
    mediaItems: [{ bytes: makeCleanPng(), mime: "image/png" }],
    encryptionKey: key,
  });

  for (const restricted of ["pwa_wallet", "browser_extension", "mobile_wallet"]) {
    const handoff = buildWalletCheckoutHandoff(highPrivDcan, { walletType: restricted });
    assert.equal(handoff.allowedToSignDirectly, false, `${restricted} must be cut off`);
    assert.equal(handoff.targetWallet, "mastercoin_qt");
    assert.ok(handoff.draftUri.startsWith("mastercoin-draft://checkout?"));
    assert.ok(handoff.draftUri.includes(highPrivDcan.bundleSha256));
    assert.ok(handoff.blockedReasons.length >= 2);
  }

  for (const native of ["mastercoin_qt", "mastercoin_desktop"]) {
    const caps = evaluateWalletCapabilities(native);
    assert.equal(caps.canBroadcastDcanAnchor, true);
    const handoff = buildWalletCheckoutHandoff(highPrivDcan, { walletType: native });
    assert.equal(handoff.allowedToSignDirectly, true, `${native} should allow full checkout`);
    assert.equal(handoff.targetWallet, native);
    assert.match(handoff.verifyCode, /^MC-[0-9A-F]{8}$/);
  }

  // Tampered bundleSha256 refuses checkout handoff entirely
  assert.throws(
    () => buildWalletCheckoutHandoff({ ...smallPublic, bundleSha256: "f".repeat(64) }, { walletType: "mastercoin_qt" }),
    /bundleSha256 mismatch/
  );
});

test("adversarial negative cases: MIME spoofing, malformed inputs, ZIP-3/title/price injection, and bundle tampering", async () => {
  // MIME spoofing: PNG bytes claiming image/webp
  const spoof = inspectMediaSafety(makeCleanPng(), "image/webp");
  assert.equal(spoof.safe, false);
  assert.match(spoof.error, /does not match magic bytes/);

  // Truncated / malformed MCMP frame
  assert.throws(() => unpadFromBucket(new Uint8Array([0x4d, 0x43, 0x4d, 0x50])), /too short/);
  const badLenFrame = new Uint8Array(64);
  badLenFrame.set([0x4d, 0x43, 0x4d, 0x50, 1, 0x00, 0x01, 0x00, 0x00], 0); // claims 65536 bytes in 64B buffer
  assert.throws(() => unpadFromBucket(badLenFrame), /Invalid MCMP payload length/);

  // Multi-line title injection rejected
  await assert.rejects(
    () =>
      buildMclistingBundle({
        title: "Line1\nLine2",
        summary: "ok",
        category: "general",
        priceAtomic: "1000",
        mediaItems: [],
      }),
    /single-line/
  );

  // Full 5-digit ZIP (PII leak) rejected; only 3-digit ZIP-3 allowed
  await assert.rejects(
    () =>
      buildMclistingBundle({
        title: "Safe Item",
        summary: "ok",
        category: "general",
        priceAtomic: "1000",
        zip3: "94107",
        mediaItems: [],
      }),
    /zip3 must be 3 ASCII digits/
  );

  // Non-canonical price (leading zero / zero / overflow) rejected
  for (const badPrice of ["0", "0100", "-50", "9223372036854775808"]) {
    await assert.rejects(
      () =>
        buildMclistingBundle({
          title: "Bad Price",
          summary: "ok",
          category: "general",
          priceAtomic: badPrice,
          mediaItems: [],
        }),
      /priceAtomic/
    );
  }

  // Tampering with bundle price after build fails verifyMclistingBundle
  const valid = await buildMclistingBundle({
    title: "Tamper Test",
    summary: "Original summary",
    category: "general",
    priceAtomic: "50000",
    privacyTier: "public_clearnet",
    transport: "clearnet_https",
    mediaItems: [{ bytes: makeCleanPng(), mime: "image/png" }],
  });
  const tampered = structuredClone(valid);
  tampered.listing.priceAtomic = "50001";
  const vRes = await verifyMclistingBundle(tampered);
  assert.equal(vRes.ok, false);
  assert.ok(vRes.errors.some((e) => e.includes("bundleSha256 mismatch")));
});

