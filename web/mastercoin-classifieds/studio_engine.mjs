/**
 * Pure-ESM engine for the Mastercoin Listing Studio & Rich Hash-Verified Gallery.
 *
 * Zero external dependencies. Zero HTML string generation (all formatting returns
 * safe structured AST tokens for DOM rendering via textContent / createElement).
 *
 * Features:
 * - Category templates (Electronics, Local Pickup, Digital Download, Custom Service)
 * - Exact BigInt atomic price formatting
 * - Safe Markdown-lite parser (bullets, paragraphs, bold spans — zero XSS)
 * - Fail-closed runtime privacy policy (allows public commerce everywhere; closes
 *   compromised private/Tor/I2P/Mixnet live publish in browsers to offline
 *   `.mclisting` export for `mastercoin-qt` or `mastercoin-desktop`)
 * - Anti-fake-chatroom External Chat Handoff (Telegram/Signal/SimpleX/Matrix/Nostr)
 *   that pins the cryptographic bundle hash + verification code and strips external
 *   handles automatically in high-privacy tiers.
 */

import {
  ALLOWED_IMAGE_MIMES,
  ALLOWED_MEDIA_MIMES,
  ALLOWED_VIDEO_MIMES,
  MAX_LISTING_MEDIA_HASHES,
  MCLISTING_SCHEMA,
  MEDIA_PADDING_BUCKETS,
  PRIVACY_TIERS,
  RUNTIME_SURFACES,
  SETTLEMENT_MODES,
  TRANSPORT_MODES,
  WALLET_TYPES,
  buildMclistingBundle,
  buildWalletCheckoutHandoff,
  createPublishJitterWindow,
  detectRuntimeSurface,
  enforceRuntimePrivacyPolicy,
  enforceWalletTransactionPolicy,
  evaluateRuntimeCapabilities,
  evaluateWalletCapabilities,
  generateMediaKey,
  inspectMediaSafety,
  quantizeTimestamp,
  verifyMclistingBundle,
} from "../../sdk/mastercoin-commerce-js/src/listing_media.mjs";
import { sha256Hex } from "../../sdk/mastercoin-commerce-js/src/crypto.mjs";

export {
  ALLOWED_IMAGE_MIMES,
  ALLOWED_MEDIA_MIMES,
  ALLOWED_VIDEO_MIMES,
  MAX_LISTING_MEDIA_HASHES,
  MCLISTING_SCHEMA,
  MEDIA_PADDING_BUCKETS,
  PRIVACY_TIERS,
  RUNTIME_SURFACES,
  SETTLEMENT_MODES,
  TRANSPORT_MODES,
  WALLET_TYPES,
  buildMclistingBundle,
  buildWalletCheckoutHandoff,
  createPublishJitterWindow,
  detectRuntimeSurface,
  enforceRuntimePrivacyPolicy,
  enforceWalletTransactionPolicy,
  evaluateRuntimeCapabilities,
  evaluateWalletCapabilities,
  generateMediaKey,
  inspectMediaSafety,
  quantizeTimestamp,
  verifyMclistingBundle,
};

export const EXTERNAL_CHAT_PLATFORMS = Object.freeze([
  "none_mscm1_only",
  "simplex",
  "signal",
  "telegram",
  "matrix",
  "nostr",
]);

export const LISTING_TEMPLATES = Object.freeze({
  electronics: Object.freeze({
    id: "electronics",
    label: "Electronics & Hardware",
    category: "electronics",
    condition: "used_like_new",
    settlementMode: "escrow_2of3",
    placeholderTitle: "Hardware Signer / Laptop (Model, Year, Condition)",
    placeholderSummary:
      "Describe condition, included accessories, and testing performed.\n- Factory reset & verified\n- Original box included\n- Ships insured or local QR pickup",
    defaultSpecs: Object.freeze([
      { key: "Condition", value: "Like New" },
      { key: "Model", value: "" },
      { key: "Warranty / Provenance", value: "DCAN v1 record available" },
      { key: "Delivery", value: "Insured shipping or local QR pickup" },
    ]),
  }),
  local_pickup: Object.freeze({
    id: "local_pickup",
    label: "Local Pickup (Zero-PII ZIP-3)",
    category: "local_goods",
    condition: "used_good",
    settlementMode: "buy_it_now",
    placeholderTitle: "Item for Local Pickup (ZIP-3 Region Only)",
    placeholderSummary:
      "Meet in a public place and settle via Doorstep QR.\n- No home address shared\n- Inspect item before signing payment",
    defaultSpecs: Object.freeze([
      { key: "Condition", value: "Good" },
      { key: "Handoff", value: "Public meetup + Doorstep QR" },
      { key: "Inspection", value: "Buyer inspects before settlement" },
    ]),
  }),
  digital_download: Object.freeze({
    id: "digital_download",
    label: "Atomic Digital Download",
    category: "digital_goods",
    condition: "new_digital",
    settlementMode: "atomic_digital_download",
    placeholderTitle: "Digital Asset / Dataset / Template (Hash-Verified)",
    placeholderSummary:
      "Delivered atomically via encrypted blob + SHA-256 commitment.\n- Instant key release on confirmed settlement\n- Zero platform middleman",
    defaultSpecs: Object.freeze([
      { key: "Format", value: "Archive / PDF / Media" },
      { key: "License", value: "Single-buyer commercial license" },
      { key: "Delivery", value: "Atomic key release" },
    ]),
  }),
  custom_service: Object.freeze({
    id: "custom_service",
    label: "Milestone Custom Service",
    category: "services",
    condition: "service",
    settlementMode: "milestone_service",
    placeholderTitle: "Custom Engineering / Design / Repair Service",
    placeholderSummary:
      "Paid in verifiable milestones with optional 2-of-3 WoT arbiter.\n- Milestone 1: Scope & prototype\n- Milestone 2: Final delivery & sign-off",
    defaultSpecs: Object.freeze([
      { key: "Milestones", value: "2 tranches (50% / 50%)" },
      { key: "Turnaround", value: "5 business days" },
      { key: "Escrow", value: "2-of-3 WoT Arbiter" },
    ]),
  }),
});

/**
 * Format an exact integer atomic amount as a human-readable decimal string
 * using pure BigInt arithmetic (never IEEE-754 floating point).
 *
 * @param {string | bigint} atomicValue
 * @param {number} [decimals=8]
 * @param {string} [symbol="BTC"]
 * @returns {string}
 */
export function formatAtomicPrice(atomicValue, decimals = 8, symbol = "BTC") {
  const s = typeof atomicValue === "bigint" ? atomicValue.toString() : String(atomicValue ?? "0").trim();
  if (!/^(?:0|[1-9][0-9]*)$/.test(s)) {
    throw new Error("Invalid canonical atomic integer");
  }
  const bi = BigInt(s);
  const scale = 10n ** BigInt(decimals);
  const whole = bi / scale;
  const fracRaw = (bi % scale).toString().padStart(decimals, "0");
  const fracTrimmed = fracRaw.replace(/0+$/, "");
  const formatted = fracTrimmed.length > 0 ? `${whole}.${fracTrimmed}` : `${whole}`;
  return symbol ? `${formatted} ${symbol}` : formatted;
}

/**
 * Parse safe Markdown-lite summary text into structured AST blocks/runs.
 * Never returns HTML strings — callers render each token using DOM textContent.
 *
 * Supports:
 * - Bullet lines starting with `- ` or `* `
 * - Paragraphs
 * - Inline `**bold**` segments
 *
 * @param {string} text
 * @returns {Array<{ type: "paragraph" | "list", runs?: Array<{ bold: boolean, text: string }>, items?: Array<Array<{ bold: boolean, text: string }>> }>}
 */
export function parseSafeSummaryAst(text) {
  const raw = String(text ?? "").replace(/\r\n/g, "\n");
  const lines = raw.split("\n");
  const blocks = [];
  let currentList = null;

  const parseInline = (line) => {
    const runs = [];
    const parts = line.split(/(\*\*[^*]+\*\*)/g);
    for (const part of parts) {
      if (!part) continue;
      if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
        runs.push({ bold: true, text: part.slice(2, -2) });
      } else {
        runs.push({ bold: false, text: part });
      }
    }
    return runs.length > 0 ? runs : [{ bold: false, text: "" }];
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      currentList = null;
      continue;
    }
    if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
      if (!currentList) {
        currentList = { type: "list", items: [] };
        blocks.push(currentList);
      }
      currentList.items.push(parseInline(trimmed.slice(2).trim()));
    } else {
      currentList = null;
      blocks.push({ type: "paragraph", runs: parseInline(trimmed) });
    }
  }
  return blocks;
}

/**
 * Compute a short 8-hex cryptographic verification code for out-of-band chat
 * handoff so buyers in Telegram/Signal/SimpleX can detect fake-chatroom
 * address/price/escrow substitution immediately.
 *
 * @param {object} bundle
 * @returns {string}
 */
export function computeListingVerifyCode(bundle) {
  const preimage = `Mastercoin:ChatVerify:v1|${bundle.bundleSha256}|${bundle.listing.priceAtomic}|${bundle.listing.settlementMode}`;
  return sha256Hex(preimage).slice(0, 8).toUpperCase();
}

/**
 * Build a safe share snippet for fast external chat apps (Telegram, Signal,
 * SimpleX, Matrix, Nostr) while keeping settlement strictly inside Mastercoin.
 *
 * Fail-closed privacy rule:
 * - If `bundle.privacy.tier !== "public_clearnet"`, any external chat handle is
 *   AUTOMATICALLY STRIPPED so a seller can never accidentally dox themselves on
 *   a Tor / Circle-Sealed (`FBP1`) / `MSCM1` private listing.
 *
 * @param {object} bundle
 * @param {{ platform?: string, handle?: string }} [contact]
 * @returns {{
 *   externalContactAllowed: boolean,
 *   platform: string,
 *   handle: string | null,
 *   verifyCode: string,
 *   snippetText: string,
 *   antiScamNotice: string,
 * }}
 */
export function buildChatShareSnippet(bundle, contact = {}) {
  const isPublicClearnet = bundle?.privacy?.tier === "public_clearnet";
  const rawPlatform = EXTERNAL_CHAT_PLATFORMS.includes(contact.platform)
    ? contact.platform
    : "none_mscm1_only";
  const rawHandle = String(contact.handle ?? "").trim().slice(0, 80);

  // Fail-closed: strip external chat handles on any private/Tor/encrypted tier
  const externalContactAllowed = isPublicClearnet && rawPlatform !== "none_mscm1_only";
  const platform = externalContactAllowed ? rawPlatform : "none_mscm1_only";
  const handle = externalContactAllowed && rawHandle ? rawHandle : null;

  const verifyCode = computeListingVerifyCode(bundle);
  const priceText = formatAtomicPrice(
    bundle.listing.priceAtomic,
    8,
    bundle.listing.assetSymbol || "BTC"
  );

  const antiScamNotice =
    "SECURITY: Chatrooms can contain bots or fake escrow admins. NEVER pay an address or arbiter pasted in chat. Always verify bundle hash & verify code inside mastercoin-qt, mastercoin-desktop, or your wallet before paying.";

  const lines = [
    `[Mastercoin Listing] ${bundle.listing.title}`,
    `Price: ${priceText} (${bundle.listing.settlementMode})`,
    `Photos/Media: ${bundle.media_sha256s.length} SHA-256 verified item(s)`,
    `Bundle SHA-256: ${bundle.bundleSha256}`,
    `Verify Code: MC-${verifyCode}`,
  ];
  if (bundle.listing.dcanRecordRef) {
    lines.push(`DCAN Provenance: ${bundle.listing.dcanRecordRef}`);
  }
  if (handle) {
    lines.push(`Fast Chat (${platform}): ${handle} (chat only — settle via Mastercoin escrow/wallet)`);
  } else {
    lines.push("Chat: Native MSCM1 stealth chat only (no external handles on private listings)");
  }
  lines.push(antiScamNotice);

  return {
    externalContactAllowed,
    platform,
    handle,
    verifyCode: `MC-${verifyCode}`,
    snippetText: lines.join("\n"),
    antiScamNotice,
  };
}
