import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  LISTING_TEMPLATES,
  buildChatShareSnippet,
  buildMclistingBundle,
  computeListingVerifyCode,
  enforceRuntimePrivacyPolicy,
  formatAtomicPrice,
  generateMediaKey,
  parseSafeSummaryAst,
  verifyMclistingBundle,
} from "../studio_engine.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLASSIFIEDS_DIR = path.resolve(__dirname, "..");

function makeCleanPng() {
  return new Uint8Array([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
  ]);
}

test("formatAtomicPrice uses exact BigInt arithmetic without float drift", () => {
  assert.equal(formatAtomicPrice("25000000", 8, "BTC"), "0.25 BTC");
  assert.equal(formatAtomicPrice("100000000", 8, "BTC"), "1 BTC");
  assert.equal(formatAtomicPrice("1", 8, "BTC"), "0.00000001 BTC");
  assert.equal(formatAtomicPrice("9223372036854775807", 8, "MSC"), "92233720368.54775807 MSC");
  assert.throws(() => formatAtomicPrice("1.5", 8, "BTC"));
  assert.throws(() => formatAtomicPrice("-100", 8, "BTC"));
});

test("parseSafeSummaryAst parses bold and bullets as plain text tokens (zero HTML execution)", () => {
  const ast = parseSafeSummaryAst(
    "Hello **World** <script>alert(1)</script>\n- Item **one**\n- Item two"
  );
  assert.equal(ast.length, 2);
  assert.equal(ast[0].type, "paragraph");
  assert.equal(ast[0].runs[1].bold, true);
  assert.equal(ast[0].runs[1].text, "World");
  assert.equal(ast[0].runs[2].text, " <script>alert(1)</script>");
  assert.equal(ast[1].type, "list");
  assert.equal(ast[1].items.length, 2);
});

test("buildChatShareSnippet allows external fast chat on public_clearnet with anti-fake-chatroom verify code and strips it on private tiers", async () => {
  const pubBundle = await buildMclistingBundle({
    title: "Public Coffee Roaster",
    summary: "Local pickup or shipped.",
    category: "electronics",
    priceAtomic: "15000000",
    assetSymbol: "BTC",
    settlementMode: "escrow_2of3",
    privacyTier: "public_clearnet",
    transport: "clearnet_https",
    mediaItems: [{ bytes: makeCleanPng(), mime: "image/png" }],
  });

  const pubShare = buildChatShareSnippet(pubBundle, {
    platform: "telegram",
    handle: "@roaster_shop",
  });
  assert.equal(pubShare.externalContactAllowed, true);
  assert.equal(pubShare.handle, "@roaster_shop");
  assert.match(pubShare.verifyCode, /^MC-[0-9A-F]{8}$/);
  assert.ok(pubShare.snippetText.includes("NEVER pay an address or arbiter pasted in chat"));
  assert.ok(pubShare.snippetText.includes(pubBundle.bundleSha256));

  // Private tier MUST strip any external Telegram/Signal handle (fail-closed)
  const key = generateMediaKey();
  const privBundle = await buildMclistingBundle({
    title: "Circle-Only Hardware",
    summary: "Private circle listing.",
    category: "electronics",
    priceAtomic: "30000000",
    assetSymbol: "BTC",
    settlementMode: "escrow_2of3",
    privacyTier: "circle_sealed_fbp1",
    transport: "mixnet_sphinx",
    paddingBucketBytes: 65536,
    mediaItems: [{ bytes: makeCleanPng(), mime: "image/png" }],
    encryptionKey: key,
  });

  const privShare = buildChatShareSnippet(privBundle, {
    platform: "telegram",
    handle: "@should_be_stripped",
  });
  assert.equal(privShare.externalContactAllowed, false);
  assert.equal(privShare.handle, null);
  assert.equal(privShare.snippetText.includes("@should_be_stripped"), false);
  assert.equal(computeListingVerifyCode(privBundle).length, 8);

  const verified = await verifyMclistingBundle(privBundle, { decryptionKey: key });
  assert.equal(verified.ok, true);
  assert.equal(verified.decryptedCount, 1);
});

test("LISTING_TEMPLATES & runtime policy enforce cross-form compatibility", () => {
  assert.ok(LISTING_TEMPLATES.electronics);
  assert.ok(LISTING_TEMPLATES.local_pickup);
  assert.ok(LISTING_TEMPLATES.digital_download);
  assert.ok(LISTING_TEMPLATES.custom_service);

  const webPublic = enforceRuntimePrivacyPolicy({
    surface: "browser_clearnet",
    privacyTier: "public_clearnet",
    transport: "clearnet_https",
    action: "live_publish",
  });
  assert.equal(webPublic.allowed, true);

  const webMixnet = enforceRuntimePrivacyPolicy({
    surface: "browser_clearnet",
    privacyTier: "direct_mscm1",
    transport: "mixnet_sphinx",
    action: "live_publish",
  });
  assert.equal(webMixnet.allowed, false);
  assert.equal(webMixnet.fallbackAction, "export_bundle");
});

test("studio.html and studio.js enforce strict CSP, zero innerHTML, and zero external CDN requests", () => {
  const html = fs.readFileSync(path.join(CLASSIFIEDS_DIR, "studio.html"), "utf8");
  const js = fs.readFileSync(path.join(CLASSIFIEDS_DIR, "studio.js"), "utf8");

  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /default-src 'self'/);
  assert.match(html, /object-src 'none'/);
  assert.equal(/https?:\/\//.test(html), false, "studio.html must not contain external URLs");
  assert.equal(/\bon[a-z]+\s*=/i.test(html), false, "studio.html must not have inline event handlers");
  assert.equal(/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b/.test(js), false, "studio.js must never use innerHTML");
  assert.ok(html.includes("lightbox-wallet-select"), "studio.html must expose wallet checkout cut-off gate");
});

test("studio_engine exposes fail-closed wallet checkout handoff", async () => {
  const { buildWalletCheckoutHandoff } = await import("../studio_engine.mjs");
  const bundle = await buildMclistingBundle({
    title: "Escrow Laptop",
    summary: "2-of-3 escrow required.",
    category: "electronics",
    priceAtomic: "15000000",
    assetSymbol: "BTC",
    settlementMode: "escrow_2of3",
    privacyTier: "public_clearnet",
    transport: "clearnet_https",
    mediaItems: [{ bytes: makeCleanPng(), mime: "image/png" }],
  });

  // PWA & browser extension are cut off (0.15 BTC > 0.1 BTC cap; PWA also cuts off escrow_2of3)
  const pwa = buildWalletCheckoutHandoff(bundle, { walletType: "pwa_wallet" });
  assert.equal(pwa.allowedToSignDirectly, false);
  assert.equal(pwa.targetWallet, "mastercoin_qt");

  const ext = buildWalletCheckoutHandoff(bundle, { walletType: "browser_extension" });
  assert.equal(ext.allowedToSignDirectly, false);

  // Mobile (<= 0.5 BTC), Desktop, and Qt can sign directly
  assert.equal(buildWalletCheckoutHandoff(bundle, { walletType: "mobile_wallet" }).allowedToSignDirectly, true);
  assert.equal(buildWalletCheckoutHandoff(bundle, { walletType: "mastercoin_desktop" }).allowedToSignDirectly, true);
  assert.equal(buildWalletCheckoutHandoff(bundle, { walletType: "mastercoin_qt" }).allowedToSignDirectly, true);
});

