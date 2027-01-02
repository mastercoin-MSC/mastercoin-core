// Manifest V3 Service Worker for Mastercoin Wallet Extension.
// Manages per-origin dApp permissions, pending approval prompts, and stateless WASM helpers.
// SECURITY: Never reads, decrypts, or transmits raw wallet seeds or MCW1 vault bytes to pages.

import { MastercoinWasm } from "./wasm_client.js";
import {
  computeCheckoutDigest,
  computeDraftCheckoutDigest,
  computeSubscriptionMandateDigest,
  validateDraftCheckout,
  validateFreebayCheckout,
  validateSubscriptionMandate,
  verifyCommerceReceipt,
} from "./uri_parser.js";
import {
  isMandateReplayed,
  isValidOrigin,
  toPlainObject,
  toSafeDigestMap,
  toSafeOriginMap,
} from "./origin_utils.js";

export { isValidOrigin };

export const ALLOWED_DAPP_METHODS = new Set([
  "mastercoin_connect",
  "mastercoin_getAddress",
  "mastercoin_classifyAddress",
  "mastercoin_buildPaymentUri",
  "mastercoin_verifyL1Anchor",
  "mastercoin_requestFreebayCheckout",
  "mastercoin_requestDraftCheckout",
  "mastercoin_requestSubscriptionMandate",
  "mastercoin_verifyCommerceReceipt",
  "mastercoin_disconnect",
]);

export const STORAGE_APPROVED = "approved_origins";
export const STORAGE_PENDING = "pending_connect_requests";
export const STORAGE_PENDING_CHECKOUT = "pending_freebay_checkouts";
export const STORAGE_PENDING_DRAFT = "pending_draft_checkouts";
export const STORAGE_PENDING_MANDATE = "pending_subscription_mandates";
export const STORAGE_APPROVED_MANDATE = "approved_subscription_mandates";
export const STORAGE_CONSUMED_MANDATES = "consumed_subscription_mandates";
export const MAX_CONSUMED_MANDATES = 256;
export const MAX_PENDING_REQUESTS = 32;
export const PENDING_TTL_MS = 10 * 60 * 1000;
const MAX_U32 = 0xffff_ffff;
const MAX_U64 = 18446744073709551615n;

let wasmPromise = null;
function getWasm() {
  if (!wasmPromise) {
    wasmPromise = MastercoinWasm.load(chrome.runtime.getURL("mastercoin_wasm.wasm")).catch(
      (err) => {
        wasmPromise = null;
        throw err;
      }
    );
  }
  return wasmPromise;
}

async function getStore(key, fallback) {
  const data = await chrome.storage.local.get(key);
  const val = data[key];
  return val && typeof val === "object" && !Array.isArray(val) ? val : fallback;
}

function generateRequestId() {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export async function updateBadge(deps = {}) {
  const loadStore = deps.getStore || getStore;
  const actionApi = deps.action || (typeof chrome !== "undefined" ? chrome.action : null);
  if (!actionApi) return 0;
  const now = deps.now ? deps.now() : Date.now();
  const nowUnix = Math.floor(now / 1000);
  const pendingConnect = toSafeOriginMap(await loadStore(STORAGE_PENDING, {}));
  const pendingCheckout = toSafeOriginMap(await loadStore(STORAGE_PENDING_CHECKOUT, {}));
  const pendingDraft = toSafeOriginMap(await loadStore(STORAGE_PENDING_DRAFT, {}));
  const pendingMandate = toSafeOriginMap(await loadStore(STORAGE_PENDING_MANDATE, {}));
  let count = 0;
  for (const key of Object.keys(pendingConnect)) {
    const req = pendingConnect[key];
    if (req && typeof req.requestedAt === "number" && now >= req.requestedAt && now - req.requestedAt <= PENDING_TTL_MS) {
      count += 1;
    }
  }
  for (const key of Object.keys(pendingCheckout)) {
    const req = pendingCheckout[key];
    const linkNotExpired = !req?.checkout || typeof req.checkout.exp !== "number" || nowUnix <= req.checkout.exp;
    if (
      req &&
      typeof req.requestedAt === "number" &&
      now >= req.requestedAt &&
      now - req.requestedAt <= PENDING_TTL_MS &&
      linkNotExpired
    ) {
      count += 1;
    }
  }
  for (const key of Object.keys(pendingDraft)) {
    const req = pendingDraft[key];
    const draftNotExpired =
      !req?.draft ||
      typeof req.draft.exp !== "number" ||
      req.draft.exp === 1 ||
      nowUnix <= req.draft.exp;
    if (
      req &&
      typeof req.requestedAt === "number" &&
      now >= req.requestedAt &&
      now - req.requestedAt <= PENDING_TTL_MS &&
      draftNotExpired
    ) {
      count += 1;
    }
  }
  for (const key of Object.keys(pendingMandate)) {
    const req = pendingMandate[key];
    const mandateNotExpired =
      !req?.mandate ||
      req.mandate.expires_at_unix === null ||
      req.mandate.expires_at_unix === undefined ||
      nowUnix <= req.mandate.expires_at_unix;
    if (
      req &&
      typeof req.requestedAt === "number" &&
      now >= req.requestedAt &&
      now - req.requestedAt <= PENDING_TTL_MS &&
      mandateNotExpired
    ) {
      count += 1;
    }
  }
  await actionApi.setBadgeText({ text: count > 0 ? String(count) : "" });
  if (count > 0) {
    await actionApi.setBadgeBackgroundColor({ color: "#016fa2" });
  }
  return count;
}

/**
 * Strictly resolve a trusted top-level tab origin from MV3's `MessageSender`.
 * Never trusts caller-supplied `message.origin` and rejects cross-origin/nested
 * iframes (`frameId !== 0`) or foreign extension IDs.
 */
export function resolveSenderOrigin(sender, expectedExtensionId) {
  if (!sender || typeof sender !== "object") return null;
  if (expectedExtensionId && sender.id !== expectedExtensionId) return null;
  if (!sender.tab || sender.frameId !== 0) return null;
  const raw =
    typeof sender.url === "string"
      ? sender.url
      : typeof sender.origin === "string"
        ? sender.origin
        : "";
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.username || parsed.password) return null;
    const origin = parsed.origin;
    return isValidOrigin(origin) ? origin : null;
  } catch {
    return null;
  }
}

export function validatePaymentUriParams(params, fallbackAddress = "") {
  const recipient =
    (params && typeof params.recipient === "string" && params.recipient) ||
    (params && typeof params.address === "string" && params.address) ||
    fallbackAddress ||
    "";
  if (!recipient || recipient.length > 256 || recipient.includes("\0")) {
    return {
      ok: false,
      error: "recipient/address must be a non-empty string <= 256 chars without NUL bytes",
    };
  }

  const rawAsset = params?.asset_id ?? 1;
  if (typeof rawAsset !== "number" || !Number.isSafeInteger(rawAsset) || rawAsset < 1 || rawAsset > MAX_U32) {
    return { ok: false, error: "asset_id must be a safe integer in 1..=4294967295" };
  }

  const rawAmount = params?.amount_atomic ?? params?.amount;
  let amountAtomic;
  if (typeof rawAmount === "number") {
    if (!Number.isSafeInteger(rawAmount) || rawAmount < 1) {
      return { ok: false, error: "amount_atomic must be a positive safe integer" };
    }
    amountAtomic = rawAmount;
  } else if (typeof rawAmount === "string" && /^[1-9][0-9]{0,19}$/.test(rawAmount)) {
    const big = BigInt(rawAmount);
    if (big < 1n || big > MAX_U64) {
      return { ok: false, error: "amount_atomic exceeds u64 range" };
    }
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
      return {
        ok: false,
        error: "amount_atomic exceeds JS safe integer bound for JSON bridge",
      };
    }
    amountAtomic = Number(big);
  } else {
    return { ok: false, error: "amount_atomic must be a positive safe integer" };
  }

  const rails = Array.isArray(params?.accepted_rails)
    ? params.accepted_rails
        .filter((r) => typeof r === "string" && !r.includes("\0"))
        .slice(0, 8)
        .join(",")
        .slice(0, 128)
    : typeof params?.rails === "string" && !params.rails.includes("\0")
      ? params.rails.slice(0, 128)
      : "btc,xmr";

  return {
    ok: true,
    value: {
      recipient,
      asset_id: rawAsset,
      amount_atomic: amountAtomic,
      rails,
    },
  };
}

export async function handleDappRequest(origin, method, params, deps = {}) {
  if (!isValidOrigin(origin)) {
    return { ok: false, error: "Invalid or insecure origin (HTTPS or localhost required)" };
  }
  if (!ALLOWED_DAPP_METHODS.has(method)) {
    return { ok: false, error: `Disallowed method: ${String(method)}` };
  }

  const loadStore = deps.getStore || getStore;
  const saveStore =
    deps.setStore || ((obj) => chrome.storage.local.set(obj));
  const refreshBadge = deps.updateBadge || updateBadge;
  const loadWasm = deps.getWasm || getWasm;
  const now = deps.now ? deps.now() : Date.now();

  const approved = toSafeOriginMap(await loadStore(STORAGE_APPROVED, {}));

  if (method === "mastercoin_disconnect") {
    if (Object.hasOwn(approved, origin)) {
      delete approved[origin];
      await saveStore({ [STORAGE_APPROVED]: toPlainObject(approved) });
    }
    return { ok: true, result: { disconnected: true } };
  }

  if (method === "mastercoin_getAddress") {
    const grant = Object.hasOwn(approved, origin) ? approved[origin] : null;
    if (!grant || typeof grant.address !== "string" || !grant.address) {
      return {
        ok: false,
        error: "Origin not connected. Call mastercoin.connect() and approve in the Mastercoin popup.",
      };
    }
    return { ok: true, result: { address: grant.address, origin } };
  }

  if (method === "mastercoin_connect") {
    const grant = Object.hasOwn(approved, origin) ? approved[origin] : null;
    if (grant && typeof grant.address === "string" && grant.address) {
      return { ok: true, result: { connected: true, address: grant.address, origin } };
    }
    const pending = toSafeOriginMap(await loadStore(STORAGE_PENDING, {}));
    // Prune expired pending requests so stale origins cannot occupy queue capacity.
    for (const key of Object.keys(pending)) {
      const req = pending[key];
      if (!req || typeof req.requestedAt !== "number" || now - req.requestedAt > PENDING_TTL_MS) {
        delete pending[key];
      }
    }
    if (!Object.hasOwn(pending, origin) && Object.keys(pending).length >= MAX_PENDING_REQUESTS) {
      return {
        ok: false,
        error:
          "Too many pending connection requests — review or dismiss pending requests in the Mastercoin popup.",
      };
    }
    pending[origin] = { origin, requestedAt: now };
    await saveStore({ [STORAGE_PENDING]: toPlainObject(pending) });
    await refreshBadge();
    return {
      ok: false,
      error:
        "Connection pending user approval — click the Mastercoin Wallet extension icon to approve this site.",
    };
  }

  if (method === "mastercoin_classifyAddress") {
    const addr = params && typeof params.address === "string" ? params.address : "";
    if (!addr || addr.length > 256 || addr.includes("\0")) {
      return {
        ok: false,
        error: "address must be a non-empty string <= 256 chars without NUL bytes",
      };
    }
    const wasm = await loadWasm();
    const res = wasm.validateAddress(addr);
    return { ok: true, result: res };
  }

  if (method === "mastercoin_buildPaymentUri") {
    const grant = Object.hasOwn(approved, origin) ? approved[origin] : null;
    const validated = validatePaymentUriParams(params, grant?.address || "");
    if (!validated.ok) {
      return validated;
    }
    const wasm = await loadWasm();
    const res = wasm.buildPaymentUri(validated.value);
    return { ok: true, result: res };
  }

  if (method === "mastercoin_requestFreebayCheckout") {
    // Strict origin + cryptographic schema validation, then USER-APPROVAL GATING ONLY:
    // this handler never signs, broadcasts, or completes a checkout. It queues a
    // pending checkout bound to a unique CSPRNG request_id + SHA-256 checkout_digest
    // keyed by the resolved sender origin, and refuses silent overwrites of any
    // active unexpired pending checkout for the same origin (TOCTOU protection).
    const rawCheckout =
      params && typeof params === "object" && "checkout" in params ? params.checkout : params;
    const nowUnix = Math.floor(now / 1000);
    const validated = validateFreebayCheckout(rawCheckout, { nowUnix });
    if (!validated.ok) {
      return { ok: false, error: `Invalid Freebay checkout: ${validated.error}` };
    }
    const pendingCheckouts = toSafeOriginMap(await loadStore(STORAGE_PENDING_CHECKOUT, {}));
    let prunedAny = false;
    for (const key of Object.keys(pendingCheckouts)) {
      const req = pendingCheckouts[key];
      const expiredTtl =
        !req ||
        typeof req.requestedAt !== "number" ||
        !Number.isFinite(req.requestedAt) ||
        now < req.requestedAt ||
        now - req.requestedAt > PENDING_TTL_MS;
      const expiredLink =
        req && req.checkout && typeof req.checkout.exp === "number" && nowUnix > req.checkout.exp;
      if (expiredTtl || expiredLink) {
        delete pendingCheckouts[key];
        prunedAny = true;
      }
    }
    if (Object.hasOwn(pendingCheckouts, origin)) {
      if (prunedAny) {
        await saveStore({ [STORAGE_PENDING_CHECKOUT]: toPlainObject(pendingCheckouts) });
        await refreshBadge();
      }
      return {
        ok: false,
        error:
          "An active pending Freebay checkout already exists for this origin — approve or reject it in the Mastercoin popup first.",
      };
    }
    if (Object.keys(pendingCheckouts).length >= MAX_PENDING_REQUESTS) {
      return {
        ok: false,
        error: "Too many pending Freebay checkouts — review pending checkouts in the Mastercoin popup.",
      };
    }
    const nextRequestId = deps.generateRequestId || generateRequestId;
    const requestId = nextRequestId();
    const checkoutDigest = computeCheckoutDigest(validated.value);
    pendingCheckouts[origin] = {
      origin,
      request_id: requestId,
      checkout_digest: checkoutDigest,
      requestedAt: now,
      checkout: validated.value,
    };
    await saveStore({ [STORAGE_PENDING_CHECKOUT]: toPlainObject(pendingCheckouts) });
    await refreshBadge();
    return {
      ok: false,
      error:
        "Freebay checkout pending user approval — open the Mastercoin popup to review and explicitly confirm; nothing was signed.",
    };
  }

  if (method === "mastercoin_requestDraftCheckout") {
    // Unsigned merchant draft checkout: strictly validated fail-closed, NEVER
    // auto-signed, and queued with a CSPRNG request_id + TOCTOU SHA-256 draft_digest
    // so the popup displays a prominent UNVERIFIED MERCHANT DRAFT warning banner.
    const rawDraft =
      params && typeof params === "object" && "draft" in params ? params.draft : params;
    const nowUnix = Math.floor(now / 1000);
    const validateOpts = { nowUnix };
    if (deps.expectedNetwork) validateOpts.expectedNetwork = deps.expectedNetwork;
    const validated = validateDraftCheckout(rawDraft, validateOpts);
    if (!validated.ok) {
      return { ok: false, error: `Invalid draft checkout: ${validated.error}` };
    }
    const pendingDrafts = toSafeOriginMap(await loadStore(STORAGE_PENDING_DRAFT, {}));
    let prunedAny = false;
    for (const key of Object.keys(pendingDrafts)) {
      const req = pendingDrafts[key];
      const expiredTtl =
        !req ||
        typeof req.requestedAt !== "number" ||
        !Number.isFinite(req.requestedAt) ||
        now < req.requestedAt ||
        now - req.requestedAt > PENDING_TTL_MS;
      const expiredDraft =
        req &&
        req.draft &&
        typeof req.draft.exp === "number" &&
        req.draft.exp !== 1 &&
        nowUnix > req.draft.exp;
      if (expiredTtl || expiredDraft) {
        delete pendingDrafts[key];
        prunedAny = true;
      }
    }
    if (Object.hasOwn(pendingDrafts, origin)) {
      if (prunedAny) {
        await saveStore({ [STORAGE_PENDING_DRAFT]: toPlainObject(pendingDrafts) });
        await refreshBadge();
      }
      return {
        ok: false,
        error:
          "An active pending draft checkout already exists for this origin — approve or reject it in the Mastercoin popup first.",
      };
    }
    if (Object.keys(pendingDrafts).length >= MAX_PENDING_REQUESTS) {
      return {
        ok: false,
        error: "Too many pending draft checkouts — review pending drafts in the Mastercoin popup.",
      };
    }
    const nextRequestId = deps.generateRequestId || generateRequestId;
    const requestId = nextRequestId();
    const draftDigest = computeDraftCheckoutDigest(validated.value);
    pendingDrafts[origin] = {
      origin,
      request_id: requestId,
      draft_digest: draftDigest,
      requestedAt: now,
      draft: validated.value,
    };
    await saveStore({ [STORAGE_PENDING_DRAFT]: toPlainObject(pendingDrafts) });
    await refreshBadge();
    return {
      ok: false,
      error:
        "UNVERIFIED MERCHANT DRAFT pending user approval — open the Mastercoin popup to verify recipient & amount before confirming; nothing was signed.",
    };
  }

  if (method === "mastercoin_requestSubscriptionMandate") {
    // Non-custodial Subscription Mandate: validates subscriptions.rs bounds fail-closed
    // (protocolFeeBps === 0, exact BigInt per-period & lifetime caps, interval, non-retired
    // recipient), then queues a TOCTOU digest-pinned approval request in the popup.
    const rawMandate =
      params && typeof params === "object" && "mandate" in params ? params.mandate : params;
    const nowUnix = Math.floor(now / 1000);
    const validateOpts = { nowUnix };
    if (deps.expectedNetwork) validateOpts.expectedNetwork = deps.expectedNetwork;
    const validated = validateSubscriptionMandate(rawMandate, validateOpts);
    if (!validated.ok) {
      return { ok: false, error: `Invalid subscription mandate: ${validated.error}` };
    }
    const mandateDigest = computeSubscriptionMandateDigest(validated.value);
    const consumedMandates = toSafeDigestMap(await loadStore(STORAGE_CONSUMED_MANDATES, {}));
    const approvedMandates = toSafeOriginMap(await loadStore(STORAGE_APPROVED_MANDATE, {}));
    if (isMandateReplayed(consumedMandates, approvedMandates, mandateDigest, validated.value.mandate_id)) {
      return {
        ok: false,
        error: "Subscription mandate replay refused — mandate was already approved/consumed.",
      };
    }
    const pendingMandates = toSafeOriginMap(await loadStore(STORAGE_PENDING_MANDATE, {}));
    let prunedAny = false;
    for (const key of Object.keys(pendingMandates)) {
      const req = pendingMandates[key];
      const expiredTtl =
        !req ||
        typeof req.requestedAt !== "number" ||
        !Number.isFinite(req.requestedAt) ||
        now < req.requestedAt ||
        now - req.requestedAt > PENDING_TTL_MS;
      const expiredMandate =
        req &&
        req.mandate &&
        typeof req.mandate.expires_at_unix === "number" &&
        nowUnix > req.mandate.expires_at_unix;
      if (expiredTtl || expiredMandate) {
        delete pendingMandates[key];
        prunedAny = true;
      }
    }
    if (Object.hasOwn(pendingMandates, origin)) {
      if (prunedAny) {
        await saveStore({ [STORAGE_PENDING_MANDATE]: toPlainObject(pendingMandates) });
        await refreshBadge();
      }
      return {
        ok: false,
        error:
          "An active pending subscription mandate already exists for this origin — approve or reject it in the Mastercoin popup first.",
      };
    }
    if (Object.keys(pendingMandates).length >= MAX_PENDING_REQUESTS) {
      return {
        ok: false,
        error:
          "Too many pending subscription mandates — review pending mandates in the Mastercoin popup.",
      };
    }
    const nextRequestId = deps.generateRequestId || generateRequestId;
    const requestId = nextRequestId();
    pendingMandates[origin] = {
      origin,
      request_id: requestId,
      mandate_digest: mandateDigest,
      requestedAt: now,
      mandate: validated.value,
    };
    await saveStore({ [STORAGE_PENDING_MANDATE]: toPlainObject(pendingMandates) });
    await refreshBadge();
    return {
      ok: false,
      error:
        "Subscription mandate pending user approval — open the Mastercoin popup to review spend caps & 0% protocol fee; nothing was signed.",
    };
  }

  if (method === "mastercoin_verifyCommerceReceipt") {
    // Read-only offline RFC 9162 Merkle proof & BigInt total-conservation verifier (no popup).
    const rawReceipt =
      params && typeof params === "object" && "receipt" in params ? params.receipt : params;
    const verified = verifyCommerceReceipt(rawReceipt);
    if (!verified.ok) {
      return { ok: false, error: verified.error };
    }
    return { ok: true, result: verified.value };
  }

  if (method === "mastercoin_verifyL1Anchor") {
    const payloadHex =
      params && typeof params.payload_hex === "string"
        ? params.payload_hex
        : params && typeof params.payloadHex === "string"
          ? params.payloadHex
          : "";
    return verifyL1AnchorHex(payloadHex);
  }

  return { ok: false, error: "Unhandled method" };
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function isAllZero(bytes) {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

/**
 * Verify a raw Bitcoin L1 Mastercoin anchor payload hex (`MCPP1` 76 B Private Perps
 * solvency checkpoint, `MCPR1` 72 B Stablecoin Proof-of-Reserve anchor, or `DCAN`
 * 65 B Ductor RFC 9162 witness anchor) with exact decimal-string u64 outputs.
 */
export function verifyL1AnchorHex(rawHex) {
  if (typeof rawHex !== "string" || rawHex.includes("\0")) {
    return { ok: false, error: "payload_hex must be a non-empty hex string without NUL bytes" };
  }
  const clean = rawHex.trim().toLowerCase().replace(/^0x/, "");
  if (clean.length === 0 || clean.length > 256 || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
    return { ok: false, error: "payload_hex must be valid even-length hex <= 128 bytes" };
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  const view = new DataView(bytes.buffer);

  // 1. MCPP1 (76 bytes): Mastercoin Private Perps L1 Solvency Checkpoint
  if (bytes.length === 76 && bytes[0] === 0x4d && bytes[1] === 0x43 && bytes[2] === 0x50 && bytes[3] === 0x50 && bytes[4] === 0x31) {
    if (bytes[5] !== 1) return { ok: false, error: `Unsupported MCPP1 version ${bytes[5]}` };
    const epoch = view.getBigUint64(6, false);
    const stateRoot = bytes.subarray(14, 46);
    const markPrice = view.getBigUint64(46, false);
    const vaultReserves = view.getBigUint64(54, false);
    const insuranceFund = view.getBigUint64(62, false);
    const accountCount = view.getUint32(70, false);
    const protocolFeeBps = view.getUint16(74, false);
    if (epoch === 0n) return { ok: false, error: "MCPP1 epoch must be >= 1" };
    if (isAllZero(stateRoot)) return { ok: false, error: "MCPP1 state_root must be non-zero" };
    if (markPrice === 0n) return { ok: false, error: "MCPP1 mark_price must be > 0" };
    if (protocolFeeBps !== 0) {
      return { ok: false, error: `MCPP1 zero-tollman violation: protocol_fee_bps=${protocolFeeBps} != 0` };
    }
    if (insuranceFund > vaultReserves) {
      return { ok: false, error: "MCPP1 insurance_fund exceeds vault_reserves" };
    }
    return {
      ok: true,
      result: {
        kind: "MCPP1",
        version: 1,
        epoch: epoch.toString(10),
        state_root_hex: bytesToHex(stateRoot),
        mark_price: markPrice.toString(10),
        vault_reserves_atomic: vaultReserves.toString(10),
        insurance_fund_atomic: insuranceFund.toString(10),
        account_count: accountCount,
        protocol_fee_bps: 0,
      },
    };
  }

  // 2. MCPR1 (72 bytes): Mastercoin Stablecoin Issuer Proof-of-Reserve Anchor
  if (bytes.length === 72 && bytes[0] === 0x4d && bytes[1] === 0x43 && bytes[2] === 0x50 && bytes[3] === 0x52 && bytes[4] === 0x31) {
    if (bytes[5] !== 1) return { ok: false, error: `Unsupported MCPR1 version ${bytes[5]}` };
    const propertyId = view.getUint32(6, false);
    const epoch = view.getBigUint64(10, false);
    const l1Circulating = view.getBigUint64(18, false);
    const offchainReserves = view.getBigUint64(26, false);
    let expiryUnix = 0n;
    for (let i = 34; i < 40; i++) {
      expiryUnix = (expiryUnix << 8n) | BigInt(bytes[i]);
    }
    const digest = bytes.subarray(40, 72);
    if (propertyId === 0) return { ok: false, error: "MCPR1 property_id must be >= 1" };
    if (epoch === 0n) return { ok: false, error: "MCPR1 epoch must be >= 1" };
    if (offchainReserves < l1Circulating) {
      return { ok: false, error: "MCPR1 under-collateralized: offchain_reserves < l1_circulating" };
    }
    if (expiryUnix === 0n) return { ok: false, error: "MCPR1 expiry_unix must be >= 1" };
    if (isAllZero(digest)) return { ok: false, error: "MCPR1 attestation_digest must be non-zero" };
    return {
      ok: true,
      result: {
        kind: "MCPR1",
        version: 1,
        property_id: propertyId,
        epoch: epoch.toString(10),
        l1_circulating_atomic: l1Circulating.toString(10),
        offchain_reserves_atomic: offchainReserves.toString(10),
        expiry_unix: expiryUnix.toString(10),
        attestation_digest_hex: bytesToHex(digest),
      },
    };
  }

  // 3. DCAN (65 bytes): Ductor RFC 9162 Bitcoin L1 Witness Anchor
  if (bytes.length === 65 && bytes[0] === 0x44 && bytes[1] === 0x43 && bytes[2] === 0x41 && bytes[3] === 0x4e) {
    if (bytes[4] !== 1) return { ok: false, error: `Unsupported DCAN version ${bytes[4]}` };
    const epochSeq = view.getBigUint64(5, false);
    const entryCount = view.getUint32(13, false);
    const merkleRoot = bytes.subarray(17, 49);
    const profileDigest = bytes.subarray(49, 65);
    if (epochSeq === 0n) return { ok: false, error: "DCAN epoch_seq must be >= 1" };
    if (entryCount === 0 || entryCount > 50_000) {
      return { ok: false, error: `DCAN entry_count ${entryCount} outside 1..=50000` };
    }
    if (isAllZero(merkleRoot)) return { ok: false, error: "DCAN merkle_root must be non-zero" };
    if (isAllZero(profileDigest)) return { ok: false, error: "DCAN profile_digest must be non-zero" };
    return {
      ok: true,
      result: {
        kind: "DCAN",
        version: 1,
        epoch_seq: epochSeq.toString(10),
        entry_count: entryCount,
        merkle_root_hex: bytesToHex(merkleRoot),
        profile_digest_hex: bytesToHex(profileDigest),
      },
    };
  }

  return { ok: false, error: "Unrecognized or malformed Bitcoin L1 anchor payload (expected MCPP1 76B, MCPR1 72B, or DCAN 65B)" };
}

// Register MV3 service-worker listeners only outside window/popup contexts.
if (
  typeof window === "undefined" &&
  typeof chrome !== "undefined" &&
  chrome.runtime &&
  chrome.runtime.onMessage
) {
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message || message.type !== "dapp_request") return false;
    const senderOrigin = resolveSenderOrigin(sender, chrome.runtime.id);
    if (!senderOrigin) {
      sendResponse({ ok: false, error: "Untrusted or non-top-level sender origin" });
      return false;
    }
    handleDappRequest(senderOrigin, message.method, message.params)
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: err.message || String(err) }));
    return true;
  });

  if (chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (
        area === "local" &&
        (changes[STORAGE_PENDING] ||
          changes[STORAGE_PENDING_CHECKOUT] ||
          changes[STORAGE_PENDING_DRAFT] ||
          changes[STORAGE_PENDING_MANDATE])
      ) {
        updateBadge().catch(() => {});
      }
    });
  }
}
