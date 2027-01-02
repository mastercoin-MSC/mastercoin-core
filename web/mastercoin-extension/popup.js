import { MastercoinWasm, requireSignetSendSupport } from "./wasm_client.js";
import {
  isMandateReplayed,
  isValidOrigin,
  pruneConsumedMandates,
  toPlainObject,
  toSafeDigestMap,
  toSafeOriginMap,
} from "./origin_utils.js";
import { ctEqualStrings, sha256Hex } from "./crypto_secp256k1.js";
import {
  HIGH_TICKET_ATOMIC,
  MAINNET_EXODUS_ADDRESS,
  RETIRED_PREFIXES,
  TESTNET_EXODUS_ADDRESS,
  UNDO_WINDOW_MINUTES,
  computeBuyerProtectionFee,
  computeCheckoutDigest,
  computeDraftCheckoutDigest,
  computeSubscriptionMandateDigest,
  freebayTrustStrip,
  validateDraftCheckout,
  validateFreebayCheckout,
  validateSubscriptionMandate,
} from "./uri_parser.js";

export { freebayTrustStrip, validateDraftCheckout, validateFreebayCheckout, validateSubscriptionMandate };
export const STORAGE_PENDING_CHECKOUT = "pending_freebay_checkouts";
export const STORAGE_APPROVED_CHECKOUT = "approved_freebay_checkouts";
export const STORAGE_PENDING_DRAFT = "pending_draft_checkouts";
export const STORAGE_APPROVED_DRAFT = "approved_draft_checkouts";
export const STORAGE_PENDING_MANDATE = "pending_subscription_mandates";
export const STORAGE_APPROVED_MANDATE = "approved_subscription_mandates";
export const STORAGE_CONSUMED_MANDATES = "consumed_subscription_mandates";
export const MAX_CONSUMED_MANDATES = 256;
export const STORAGE_TRUSTED_SELLERS = "trusted_freebay_sellers";
export const PENDING_TTL_MS = 10 * 60 * 1000;
export const MAX_APPROVED_CHECKOUTS = 64;
export const DRAFT_WARNING_BANNER =
  "UNVERIFIED MERCHANT DRAFT — verify recipient & amount before paying";

const COMPRESSED_PK_RE = /^(02|03)[0-9a-f]{64}$/;
const REQUEST_ID_RE = /^[0-9a-f]{16,64}$/;
const DIGEST_HEX_RE = /^[0-9a-f]{64}$/;

/**
 * Derive seller trust ONLY from the local extension trust/WoT store passed
 * explicitly by trusted extension code — never from untrusted dApp input.
 */
export function isSellerLocallyTrusted(pubkeyHex, trustedSellers) {
  if (typeof pubkeyHex !== "string" || !COMPRESSED_PK_RE.test(pubkeyHex)) {
    return false;
  }
  if (!trustedSellers) return false;
  if (trustedSellers instanceof Set) {
    return trustedSellers.has(pubkeyHex);
  }
  if (Array.isArray(trustedSellers)) {
    return trustedSellers.includes(pubkeyHex);
  }
  if (typeof trustedSellers === "object") {
    return Object.hasOwn(trustedSellers, pubkeyHex) && trustedSellers[pubkeyHex] === true;
  }
  return false;
}

/** Pure view model for the Freebay 1-Tap Checkout Sheet (no DOM, unit-testable). */
export function buildFreebayCheckoutViewModel(checkout, { trustedSellers = null, nowUnix } = {}) {
  const validated = validateFreebayCheckout(checkout, nowUnix !== undefined ? { nowUnix } : {});
  if (!validated.ok) return { ok: false, error: validated.error };
  const value = validated.value;
  // Trust is derived strictly from local extension WoT store, NEVER from untrusted input.
  const trustedLocal = isSellerLocallyTrusted(value.pk, trustedSellers);
  const strip = freebayTrustStrip({
    trusted: trustedLocal,
    amountAtomic: BigInt(value.amt),
    adaptorPoint: value.adaptor_point,
  });
  const checkoutDigest = computeCheckoutDigest(value);
  return {
    ok: true,
    value: {
      ...value,
      checkout_digest: checkoutDigest,
      trusted_local: trustedLocal,
      trust: strip,
      trust_label: strip.label,
      adaptor_badge: strip.adaptor_badge,
      gas_label: strip.gas_label,
      undo_label: strip.undo_label,
      undo_window_minutes: strip.undo_window_minutes,
      default_rail: value.rails[0],
    },
  };
}

function pruneApprovedCheckoutMap(approvedMap, cap = MAX_APPROVED_CHECKOUTS) {
  const keys = Object.keys(approvedMap);
  if (keys.length <= cap) return;
  keys.sort((a, b) => {
    const ta = typeof approvedMap[a]?.approvedAt === "number" ? approvedMap[a].approvedAt : 0;
    const tb = typeof approvedMap[b]?.approvedAt === "number" ? approvedMap[b].approvedAt : 0;
    return ta - tb;
  });
  const excess = keys.length - cap;
  for (let i = 0; i < excess; i += 1) {
    delete approvedMap[keys[i]];
  }
}

/**
 * Origin-isolated, TOCTOU-bound popup approval:
 * Verifies:
 *  (a) wallet session is unlocked,
 *  (b) request has not expired (`PENDING_TTL_MS`),
 *  (c) exact constant-time `requestId` and `expectedDigest` match,
 *  (d) checkout re-validates cleanly at current time and recomputes the same digest.
 * Approval is the ONLY path from pending to approved — background/dApp code can never approve.
 */
export async function approvePendingFreebayCheckout(
  origin,
  requestId,
  expectedDigest,
  userOptions = {},
  deps = {}
) {
  const storageApi = deps.storageApi || chrome.storage.local;
  const now = deps.now ? deps.now() : Date.now();
  const nowUnix = Math.floor(now / 1000);
  const unlocked =
    typeof deps.isUnlocked === "function"
      ? Boolean(deps.isUnlocked())
      : deps.isUnlocked !== undefined
        ? Boolean(deps.isUnlocked)
        : session !== null;

  if (!unlocked) {
    return {
      ok: false,
      error: "Unlock your vault first before confirming a Freebay checkout.",
    };
  }
  if (!isValidOrigin(origin)) {
    return { ok: false, error: "Invalid origin" };
  }
  if (typeof requestId !== "string" || !REQUEST_ID_RE.test(requestId)) {
    return { ok: false, error: "Missing or invalid checkout request_id" };
  }
  if (typeof expectedDigest !== "string" || !DIGEST_HEX_RE.test(expectedDigest)) {
    return { ok: false, error: "Missing or invalid expected checkout_digest" };
  }
  if (userOptions !== null && userOptions !== undefined && (typeof userOptions !== "object" || Array.isArray(userOptions))) {
    return { ok: false, error: "userOptions must be a plain object" };
  }
  const opts = userOptions || {};

  const res = await storageApi.get(STORAGE_PENDING_CHECKOUT);
  const pending = toSafeOriginMap(res[STORAGE_PENDING_CHECKOUT]);
  if (!Object.hasOwn(pending, origin)) {
    return { ok: false, error: "No pending Freebay checkout for this origin" };
  }
  const entry = pending[origin];
  if (!entry || entry.origin !== origin) {
    return { ok: false, error: "Pending checkout origin mismatch — refused" };
  }
  if (
    typeof entry.requestedAt !== "number" ||
    !Number.isFinite(entry.requestedAt) ||
    now < entry.requestedAt ||
    now - entry.requestedAt > PENDING_TTL_MS
  ) {
    delete pending[origin];
    await storageApi.set({ [STORAGE_PENDING_CHECKOUT]: toPlainObject(pending) });
    return { ok: false, error: "Pending Freebay checkout expired — request a fresh checkout" };
  }
  if (typeof entry.request_id !== "string" || !ctEqualStrings(entry.request_id, requestId)) {
    return {
      ok: false,
      error: "Pending checkout request_id mismatch — possible TOCTOU substitution refused",
    };
  }
  if (
    typeof entry.checkout_digest !== "string" ||
    !ctEqualStrings(entry.checkout_digest, expectedDigest)
  ) {
    return {
      ok: false,
      error: "Pending checkout digest mismatch — possible TOCTOU substitution refused",
    };
  }

  const revalidated = validateFreebayCheckout(entry.checkout, { nowUnix });
  if (!revalidated.ok) {
    return {
      ok: false,
      error: `Pending checkout failed re-validation: ${revalidated.error}`,
    };
  }
  const actualDigest = computeCheckoutDigest(revalidated.value);
  if (!ctEqualStrings(actualDigest, expectedDigest)) {
    return {
      ok: false,
      error: "Recomputed checkout digest mismatch — possible storage tampering refused",
    };
  }

  const selectedRail =
    opts.selectedRail !== undefined ? opts.selectedRail : revalidated.value.rails[0];
  if (typeof selectedRail !== "string" || !revalidated.value.rails.includes(selectedRail)) {
    return {
      ok: false,
      error: `Selected rail '${String(selectedRail)}' is not accepted by this checkout`,
    };
  }

  const trustedSellers =
    deps.trustedSellers !== undefined
      ? deps.trustedSellers
      : (await storageApi.get(STORAGE_TRUSTED_SELLERS))[STORAGE_TRUSTED_SELLERS];
  const trustedLocal = isSellerLocallyTrusted(revalidated.value.pk, trustedSellers);
  const amountBig = BigInt(revalidated.value.amt);
  const highTicket = amountBig >= HIGH_TICKET_ATOMIC;

  let buyerProtection;
  if (opts.buyerProtection !== undefined) {
    if (typeof opts.buyerProtection !== "boolean") {
      return { ok: false, error: "buyerProtection option must be a boolean" };
    }
    buyerProtection = opts.buyerProtection;
  } else {
    buyerProtection = !(trustedLocal && !highTicket);
  }
  let protectionFee = 0n;
  if (buyerProtection) {
    try {
      protectionFee = computeBuyerProtectionFee(amountBig);
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : String(err) };
    }
  }
  const undoWindow = opts.undoWindow === true;

  const approvedRes = await storageApi.get(STORAGE_APPROVED_CHECKOUT);
  const approved = toSafeOriginMap(approvedRes[STORAGE_APPROVED_CHECKOUT]);
  const approvedRecord = {
    origin,
    request_id: requestId,
    checkout_digest: actualDigest,
    requestedAt: entry.requestedAt,
    approvedAt: now,
    status: "user-confirmed",
    checkout: revalidated.value,
    selected_rail: selectedRail,
    buyer_protection: buyerProtection,
    protection_fee_atomic: protectionFee.toString(),
    total_atomic: (amountBig + protectionFee).toString(),
    undo_window: undoWindow,
    undo_window_minutes: undoWindow ? UNDO_WINDOW_MINUTES : 0,
    trusted_local: trustedLocal,
  };
  approved[origin] = approvedRecord;
  pruneApprovedCheckoutMap(approved, MAX_APPROVED_CHECKOUTS);

  delete pending[origin];
  await storageApi.set({
    [STORAGE_PENDING_CHECKOUT]: toPlainObject(pending),
    [STORAGE_APPROVED_CHECKOUT]: toPlainObject(approved),
  });
  return { ok: true, value: approvedRecord };
}

export async function rejectPendingFreebayCheckout(origin, requestId = null, deps = {}) {
  const storageApi = deps.storageApi || chrome.storage.local;
  if (!isValidOrigin(origin)) return { ok: false, error: "Invalid origin" };
  const res = await storageApi.get(STORAGE_PENDING_CHECKOUT);
  const pending = toSafeOriginMap(res[STORAGE_PENDING_CHECKOUT]);
  if (!Object.hasOwn(pending, origin)) {
    return { ok: false, error: "No pending Freebay checkout for this origin" };
  }
  if (requestId !== null && requestId !== undefined) {
    const entry = pending[origin];
    if (typeof requestId !== "string" || !entry || typeof entry.request_id !== "string" || !ctEqualStrings(entry.request_id, requestId)) {
      return { ok: false, error: "Pending checkout request_id mismatch — reject refused" };
    }
  }
  delete pending[origin];
  await storageApi.set({ [STORAGE_PENDING_CHECKOUT]: toPlainObject(pending) });
  return { ok: true };
}

/** Pure view model for an unverified merchant draft checkout (no DOM, unit-testable). */
export function buildDraftCheckoutViewModel(draft, { nowUnix, expectedNetwork } = {}) {
  const opts = {};
  if (nowUnix !== undefined) opts.nowUnix = nowUnix;
  if (expectedNetwork !== undefined) opts.expectedNetwork = expectedNetwork;
  const validated = validateDraftCheckout(draft, opts);
  if (!validated.ok) return { ok: false, error: validated.error };
  const value = validated.value;
  const draftDigest = computeDraftCheckoutDigest(value);
  return {
    ok: true,
    value: {
      ...value,
      draft: true,
      signatureVerified: false,
      draft_digest: draftDigest,
      warning_banner: DRAFT_WARNING_BANNER,
      default_rail: value.rails[0],
    },
  };
}

/**
 * Origin-isolated, TOCTOU-bound popup approval for an unsigned merchant draft checkout.
 * Enforces unlocked vault, TTL, constant-time requestId + draftDigest match, and
 * full fail-closed re-validation before promoting to STORAGE_APPROVED_DRAFT.
 */
export async function approvePendingDraftCheckout(
  origin,
  requestId,
  expectedDigest,
  userOptions = {},
  deps = {}
) {
  const storageApi = deps.storageApi || chrome.storage.local;
  const now = deps.now ? deps.now() : Date.now();
  const nowUnix = Math.floor(now / 1000);
  const unlocked =
    typeof deps.isUnlocked === "function"
      ? Boolean(deps.isUnlocked())
      : deps.isUnlocked !== undefined
        ? Boolean(deps.isUnlocked)
        : session !== null;

  if (!unlocked) {
    return {
      ok: false,
      error: "Unlock your vault first before confirming a draft checkout.",
    };
  }
  if (!isValidOrigin(origin)) return { ok: false, error: "Invalid origin" };
  if (typeof requestId !== "string" || !REQUEST_ID_RE.test(requestId)) {
    return { ok: false, error: "Missing or invalid draft request_id" };
  }
  if (typeof expectedDigest !== "string" || !DIGEST_HEX_RE.test(expectedDigest)) {
    return { ok: false, error: "Missing or invalid expected draft_digest" };
  }
  if (
    userOptions !== null &&
    userOptions !== undefined &&
    (typeof userOptions !== "object" || Array.isArray(userOptions))
  ) {
    return { ok: false, error: "userOptions must be a plain object" };
  }
  const opts = userOptions || {};

  const res = await storageApi.get(STORAGE_PENDING_DRAFT);
  const pending = toSafeOriginMap(res[STORAGE_PENDING_DRAFT]);
  if (!Object.hasOwn(pending, origin)) {
    return { ok: false, error: "No pending draft checkout for this origin" };
  }
  const entry = pending[origin];
  if (!entry || entry.origin !== origin) {
    return { ok: false, error: "Pending draft origin mismatch — refused" };
  }
  if (
    typeof entry.requestedAt !== "number" ||
    !Number.isFinite(entry.requestedAt) ||
    now < entry.requestedAt ||
    now - entry.requestedAt > PENDING_TTL_MS
  ) {
    delete pending[origin];
    await storageApi.set({ [STORAGE_PENDING_DRAFT]: toPlainObject(pending) });
    return { ok: false, error: "Pending draft checkout expired — request a fresh draft" };
  }
  if (typeof entry.request_id !== "string" || !ctEqualStrings(entry.request_id, requestId)) {
    return {
      ok: false,
      error: "Pending draft request_id mismatch — possible TOCTOU substitution refused",
    };
  }
  if (
    typeof entry.draft_digest !== "string" ||
    !ctEqualStrings(entry.draft_digest, expectedDigest)
  ) {
    return {
      ok: false,
      error: "Pending draft digest mismatch — possible TOCTOU substitution refused",
    };
  }

  const validateOpts = { nowUnix };
  if (deps.expectedNetwork) validateOpts.expectedNetwork = deps.expectedNetwork;
  const revalidated = validateDraftCheckout(entry.draft, validateOpts);
  if (!revalidated.ok) {
    return {
      ok: false,
      error: `Pending draft failed re-validation: ${revalidated.error}`,
    };
  }
  const actualDigest = computeDraftCheckoutDigest(revalidated.value);
  if (!ctEqualStrings(actualDigest, expectedDigest)) {
    return {
      ok: false,
      error: "Recomputed draft digest mismatch — possible storage tampering refused",
    };
  }

  const selectedRail =
    opts.selectedRail !== undefined ? opts.selectedRail : revalidated.value.rails[0];
  if (typeof selectedRail !== "string" || !revalidated.value.rails.includes(selectedRail)) {
    return {
      ok: false,
      error: `Selected rail '${String(selectedRail)}' is not accepted by this draft`,
    };
  }

  const approvedRes = await storageApi.get(STORAGE_APPROVED_DRAFT);
  const approved = toSafeOriginMap(approvedRes[STORAGE_APPROVED_DRAFT]);
  const approvedRecord = {
    origin,
    request_id: requestId,
    draft_digest: actualDigest,
    requestedAt: entry.requestedAt,
    approvedAt: now,
    status: "user-confirmed-draft",
    draft: true,
    signatureVerified: false,
    warning_acknowledged: DRAFT_WARNING_BANNER,
    checkout: revalidated.value,
    selected_rail: selectedRail,
  };
  approved[origin] = approvedRecord;
  pruneApprovedCheckoutMap(approved, MAX_APPROVED_CHECKOUTS);

  delete pending[origin];
  await storageApi.set({
    [STORAGE_PENDING_DRAFT]: toPlainObject(pending),
    [STORAGE_APPROVED_DRAFT]: toPlainObject(approved),
  });
  return { ok: true, value: approvedRecord };
}

export async function rejectPendingDraftCheckout(origin, requestId = null, deps = {}) {
  const storageApi = deps.storageApi || chrome.storage.local;
  if (!isValidOrigin(origin)) return { ok: false, error: "Invalid origin" };
  const res = await storageApi.get(STORAGE_PENDING_DRAFT);
  const pending = toSafeOriginMap(res[STORAGE_PENDING_DRAFT]);
  if (!Object.hasOwn(pending, origin)) {
    return { ok: false, error: "No pending draft checkout for this origin" };
  }
  if (requestId !== null && requestId !== undefined) {
    const entry = pending[origin];
    if (
      typeof requestId !== "string" ||
      !entry ||
      typeof entry.request_id !== "string" ||
      !ctEqualStrings(entry.request_id, requestId)
    ) {
      return { ok: false, error: "Pending draft request_id mismatch — reject refused" };
    }
  }
  delete pending[origin];
  await storageApi.set({ [STORAGE_PENDING_DRAFT]: toPlainObject(pending) });
  return { ok: true };
}

/** Pure view model for a non-custodial Subscription Mandate approval (no DOM, unit-testable). */
export function buildSubscriptionMandateViewModel(mandate, { nowUnix, expectedNetwork } = {}) {
  const opts = {};
  if (nowUnix !== undefined) opts.nowUnix = nowUnix;
  if (expectedNetwork !== undefined) opts.expectedNetwork = expectedNetwork;
  const validated = validateSubscriptionMandate(mandate, opts);
  if (!validated.ok) return { ok: false, error: validated.error };
  const value = validated.value;
  const mandateDigest = computeSubscriptionMandateDigest(value);
  return {
    ok: true,
    value: {
      ...value,
      mandate_digest: mandateDigest,
      protocol_fee_label: "0% Protocol Fee",
    },
  };
}

/**
 * Origin-isolated, TOCTOU-bound popup approval for a non-custodial Subscription Mandate.
 * Enforces unlocked vault, TTL, constant-time requestId + mandateDigest match, and
 * full fail-closed re-validation (including protocolFeeBps === 0 and BigInt caps).
 */
export async function approvePendingSubscriptionMandate(
  origin,
  requestId,
  expectedDigest,
  deps = {}
) {
  const storageApi = deps.storageApi || chrome.storage.local;
  const now = deps.now ? deps.now() : Date.now();
  const nowUnix = Math.floor(now / 1000);
  const unlocked =
    typeof deps.isUnlocked === "function"
      ? Boolean(deps.isUnlocked())
      : deps.isUnlocked !== undefined
        ? Boolean(deps.isUnlocked)
        : session !== null;

  if (!unlocked) {
    return {
      ok: false,
      error: "Unlock your vault first before approving a subscription mandate.",
    };
  }
  if (!isValidOrigin(origin)) return { ok: false, error: "Invalid origin" };
  if (typeof requestId !== "string" || !REQUEST_ID_RE.test(requestId)) {
    return { ok: false, error: "Missing or invalid mandate request_id" };
  }
  if (typeof expectedDigest !== "string" || !DIGEST_HEX_RE.test(expectedDigest)) {
    return { ok: false, error: "Missing or invalid expected mandate_digest" };
  }

  const res = await storageApi.get(STORAGE_PENDING_MANDATE);
  const pending = toSafeOriginMap(res[STORAGE_PENDING_MANDATE]);
  if (!Object.hasOwn(pending, origin)) {
    return { ok: false, error: "No pending subscription mandate for this origin" };
  }
  const entry = pending[origin];
  if (!entry || entry.origin !== origin) {
    return { ok: false, error: "Pending mandate origin mismatch — refused" };
  }
  if (
    typeof entry.requestedAt !== "number" ||
    !Number.isFinite(entry.requestedAt) ||
    now < entry.requestedAt ||
    now - entry.requestedAt > PENDING_TTL_MS
  ) {
    delete pending[origin];
    await storageApi.set({ [STORAGE_PENDING_MANDATE]: toPlainObject(pending) });
    return { ok: false, error: "Pending subscription mandate expired — request a fresh mandate" };
  }
  if (typeof entry.request_id !== "string" || !ctEqualStrings(entry.request_id, requestId)) {
    return {
      ok: false,
      error: "Pending mandate request_id mismatch — possible TOCTOU substitution refused",
    };
  }
  if (
    typeof entry.mandate_digest !== "string" ||
    !ctEqualStrings(entry.mandate_digest, expectedDigest)
  ) {
    return {
      ok: false,
      error: "Pending mandate digest mismatch — possible TOCTOU substitution refused",
    };
  }

  const validateOpts = { nowUnix };
  if (deps.expectedNetwork) validateOpts.expectedNetwork = deps.expectedNetwork;
  const revalidated = validateSubscriptionMandate(entry.mandate, validateOpts);
  if (!revalidated.ok) {
    return {
      ok: false,
      error: `Pending mandate failed re-validation: ${revalidated.error}`,
    };
  }
  const actualDigest = computeSubscriptionMandateDigest(revalidated.value);
  if (!ctEqualStrings(actualDigest, expectedDigest)) {
    return {
      ok: false,
      error: "Recomputed mandate digest mismatch — possible storage tampering refused",
    };
  }

  const approvedRes = await storageApi.get(STORAGE_APPROVED_MANDATE);
  const approved = toSafeOriginMap(approvedRes[STORAGE_APPROVED_MANDATE]);
  const consumedRes = await storageApi.get(STORAGE_CONSUMED_MANDATES);
  const consumed = toSafeDigestMap(consumedRes[STORAGE_CONSUMED_MANDATES]);
  if (isMandateReplayed(consumed, approved, actualDigest, revalidated.value.mandate_id)) {
    delete pending[origin];
    await storageApi.set({ [STORAGE_PENDING_MANDATE]: toPlainObject(pending) });
    return {
      ok: false,
      error: "Subscription mandate replay refused — mandate was already approved/consumed.",
    };
  }
  const approvedRecord = {
    origin,
    request_id: requestId,
    mandate_digest: actualDigest,
    mandate_id: revalidated.value.mandate_id ?? null,
    requestedAt: entry.requestedAt,
    approvedAt: now,
    status: "user-confirmed-mandate",
    protocol_fee_bps: 0,
    mandate: revalidated.value,
  };
  approved[origin] = approvedRecord;
  pruneApprovedCheckoutMap(approved, MAX_APPROVED_CHECKOUTS);
  consumed[actualDigest] = {
    mandate_digest: actualDigest,
    mandate_id: revalidated.value.mandate_id ?? null,
    origin,
    approvedAt: now,
  };
  pruneConsumedMandates(consumed, MAX_CONSUMED_MANDATES);

  delete pending[origin];
  await storageApi.set({
    [STORAGE_PENDING_MANDATE]: toPlainObject(pending),
    [STORAGE_APPROVED_MANDATE]: toPlainObject(approved),
    [STORAGE_CONSUMED_MANDATES]: toPlainObject(consumed),
  });
  return { ok: true, value: approvedRecord };
}

export async function rejectPendingSubscriptionMandate(origin, requestId = null, deps = {}) {
  const storageApi = deps.storageApi || chrome.storage.local;
  if (!isValidOrigin(origin)) return { ok: false, error: "Invalid origin" };
  const res = await storageApi.get(STORAGE_PENDING_MANDATE);
  const pending = toSafeOriginMap(res[STORAGE_PENDING_MANDATE]);
  if (!Object.hasOwn(pending, origin)) {
    return { ok: false, error: "No pending subscription mandate for this origin" };
  }
  if (requestId !== null && requestId !== undefined) {
    const entry = pending[origin];
    if (
      typeof requestId !== "string" ||
      !entry ||
      typeof entry.request_id !== "string" ||
      !ctEqualStrings(entry.request_id, requestId)
    ) {
      return { ok: false, error: "Pending mandate request_id mismatch — reject refused" };
    }
  }
  delete pending[origin];
  await storageApi.set({ [STORAGE_PENDING_MANDATE]: toPlainObject(pending) });
  return { ok: true };
}

// ---------------------------------------------------------------------------
// Experimental Signet/Regtest Checkout Signing (Raw Hex, Never Auto-Broadcast)
// ---------------------------------------------------------------------------

export const SIGNET_ASSET_PROPERTY_MAP = Object.freeze({
  MSC: 1,
  TMSC: 2,
  USDT: 31,
  sUSDT: 31,
  SUSDT: 31,
});

export const SIGNET_CHECKOUT_REVIEW_DOMAIN = "Mastercoin:SignetCheckoutReview:v1\0";
export const SIGNET_BROADCAST_NOTE =
  "Experimental Signet/regtest only — never auto-broadcasts. Copy raw hex and broadcast via your Signet node (sendrawtransaction).";

const MAX_SAFE_INT_BIG = BigInt(Number.MAX_SAFE_INTEGER);
const EXTRA_RETIRED_PREFIXES = Object.freeze([
  ...RETIRED_PREFIXES,
  "mscp1",
  "tmscp1",
  "smscp1",
  "rmscp1",
  "mscq1",
  "mscpool1",
]);

function canonicalJson(val) {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return `[${val.map(canonicalJson).join(",")}]`;
  return `{${Object.keys(val)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(val[k])}`)
    .join(",")}}`;
}

function validateSignetOrRegtestAddr(addr, net, label, requireLegacyOmni = false) {
  if (typeof addr !== "string" || addr.trim().length === 0) {
    return `${label} address is required.`;
  }
  const s = addr.trim();
  if (/[\x00-\x1f\x7f]/.test(s)) {
    return `${label} address contains control characters.`;
  }
  const lower = s.toLowerCase();
  if (
    s === MAINNET_EXODUS_ADDRESS ||
    s === TESTNET_EXODUS_ADDRESS ||
    lower === MAINNET_EXODUS_ADDRESS.toLowerCase() ||
    lower === TESTNET_EXODUS_ADDRESS.toLowerCase()
  ) {
    return `${label} is the Exodus address — refused fail-closed.`;
  }
  for (const prefix of EXTRA_RETIRED_PREFIXES) {
    if (lower.startsWith(prefix)) {
      return `${label} uses retired prefix '${prefix}' — refused fail-closed.`;
    }
  }
  if (s.startsWith("1") || s.startsWith("3") || lower.startsWith("bc1") || lower.startsWith("msc1")) {
    return `${label} is a mainnet address — refused (experimental Signet/regtest only).`;
  }
  if (net === "signet" && (lower.startsWith("bcrt1") || lower.startsWith("rmsc1"))) {
    return `${label} is a regtest address and does not match Signet.`;
  }
  if (net === "regtest" && (lower.startsWith("tb1") || lower.startsWith("smsc1"))) {
    return `${label} is a Signet address and does not match regtest.`;
  }
  if (lower.startsWith("smsc1") || lower.startsWith("tmsc1") || lower.startsWith("rmsc1")) {
    return `${label} is a shielded unified address; use the shielded wallet flow instead of L1 simple send.`;
  }
  if (requireLegacyOmni) {
    if (lower.startsWith("tb1") || lower.startsWith("bcrt1")) {
      return `Omni Simple Send refuses witness ${label} address (tb1/bcrt1): legacy P2PKH/P2SH (m/n/2) required for omnicored Class C safety.`;
    }
    const ch = s[0];
    if (ch !== "m" && ch !== "n" && ch !== "2") {
      return `Omni Simple Send requires a Signet/regtest legacy P2PKH/P2SH ${label} address (m/n/2).`;
    }
  }
  return null;
}

/**
 * Derive validated `wasm_signet_build_send` params from a user-confirmed
 * Signet/regtest non-escrow checkout record.
 */
export function buildSignetSendFromApprovedCheckout(approvedRecord, opts = {}) {
  try {
    if (!approvedRecord || typeof approvedRecord !== "object") {
      return { ok: false, error: "No approved checkout record provided." };
    }
    const status = approvedRecord.status;
    if (status !== "user-confirmed" && status !== "user-confirmed-draft") {
      return {
        ok: false,
        error: "Checkout must be explicitly user-confirmed before Signet transaction building.",
      };
    }
    const checkoutDigest = approvedRecord.checkout_digest || approvedRecord.draft_digest || "";
    if (typeof checkoutDigest !== "string" || !DIGEST_HEX_RE.test(checkoutDigest)) {
      return { ok: false, error: "Approved checkout is missing a valid 64-hex digest." };
    }
    const checkout = approvedRecord.checkout;
    if (!checkout || typeof checkout !== "object") {
      return { ok: false, error: "Approved checkout payload is missing." };
    }
    if (checkout.kind === "escrow") {
      return {
        ok: false,
        error: "Escrow checkouts require a multi-party escrow funding transaction, not a direct simple send.",
      };
    }
    const net = String(checkout.net || checkout.network || "").trim().toLowerCase();
    if (net !== "signet" && net !== "regtest") {
      return {
        ok: false,
        error: "Live Signet signing refuses mainnet: experimental Signet/regtest only, no real funds.",
      };
    }

    const { handle, utxos, changeAddress, feeRateSatVb, propertyId, recipientOverride } = opts || {};
    if (!Number.isSafeInteger(handle) || handle < 0) {
      return { ok: false, error: "Unlocked wallet handle must be a non-negative safe integer." };
    }
    if (!Array.isArray(utxos) || utxos.length === 0) {
      return { ok: false, error: "Provide at least one Signet/regtest UTXO array entry." };
    }
    if (!Number.isSafeInteger(feeRateSatVb) || feeRateSatVb < 1) {
      return { ok: false, error: "Fee rate must be a positive integer (sat/vB)." };
    }

    const rawRecipient =
      checkout.recipient && String(checkout.recipient).trim().length > 0
        ? String(checkout.recipient).trim()
        : recipientOverride
          ? String(recipientOverride).trim()
          : "";
    if (!rawRecipient) {
      return {
        ok: false,
        error: "Approved checkout has no recipient address. Provide recipientOverride for Signet send.",
      };
    }

    const rawAmt = String(checkout.amt ?? checkout.amount_atomic ?? "").trim();
    if (!/^\d+$/.test(rawAmt)) {
      return { ok: false, error: "Approved checkout amount must be a positive integer." };
    }
    const amtBig = BigInt(rawAmt);
    if (amtBig < 1n || amtBig > MAX_SAFE_INT_BIG) {
      return {
        ok: false,
        error: `Amount ${rawAmt} exceeds safe integer range (1..=${Number.MAX_SAFE_INTEGER}); refused to avoid precision loss.`,
      };
    }

    const asset = String(checkout.asset || checkout.settle_asset || "").trim();
    const assetUpper = asset.toUpperCase();
    const isBtc = assetUpper === "BTC" || assetUpper === "TBTC" || assetUpper === "SBTC";

    const recipErr = validateSignetOrRegtestAddr(rawRecipient, net, "Recipient", !isBtc);
    if (recipErr) return { ok: false, error: recipErr };
    const changeErr = validateSignetOrRegtestAddr(
      typeof changeAddress === "string" ? changeAddress : "",
      net,
      "Change",
      !isBtc
    );
    if (changeErr) return { ok: false, error: changeErr };

    if (isBtc) {
      return {
        ok: true,
        checkout_digest: checkoutDigest,
        params: {
          network: net,
          kind: "btc",
          handle,
          to: rawRecipient,
          change_address: changeAddress.trim(),
          amount_sats: Number(amtBig),
          fee_rate_sat_vb: feeRateSatVb,
          utxos,
        },
      };
    }

    let resolvedProp = null;
    if (propertyId !== undefined && propertyId !== null && propertyId !== "") {
      if (!Number.isSafeInteger(propertyId) || propertyId < 1) {
        return { ok: false, error: "propertyId override must be a positive safe integer." };
      }
      resolvedProp = propertyId;
    } else if (Object.hasOwn(SIGNET_ASSET_PROPERTY_MAP, asset)) {
      resolvedProp = SIGNET_ASSET_PROPERTY_MAP[asset];
    } else if (Object.hasOwn(SIGNET_ASSET_PROPERTY_MAP, assetUpper)) {
      resolvedProp = SIGNET_ASSET_PROPERTY_MAP[assetUpper];
    }
    if (!resolvedProp) {
      return {
        ok: false,
        error: `Unknown Omni asset '${asset}' for Signet send (no mapped property ID).`,
      };
    }

    return {
      ok: true,
      checkout_digest: checkoutDigest,
      params: {
        network: net,
        kind: "omni-simple-send",
        handle,
        to: rawRecipient,
        change_address: changeAddress.trim(),
        property_id: resolvedProp,
        amount: Number(amtBig),
        fee_rate_sat_vb: feeRateSatVb,
        utxos,
      },
    };
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : String(err) };
  }
}

const signetUtf8Encoder = new TextEncoder();

export function computeSignetReviewDigest(checkoutDigest, params) {
  return sha256Hex(
    signetUtf8Encoder.encode(
      `${SIGNET_CHECKOUT_REVIEW_DOMAIN}${checkoutDigest}\n${canonicalJson(params)}`
    )
  );
}

export function reviewSignetCheckoutSign(approvedRecord, opts = {}, deps = {}) {
  const builtParams = buildSignetSendFromApprovedCheckout(approvedRecord, opts);
  if (!builtParams.ok) return builtParams;
  const wasmLike = deps.wasm;
  const supportErr = requireSignetSendSupport(wasmLike);
  if (supportErr) return { ok: false, error: supportErr };
  try {
    const built = wasmLike.signetBuildSend(builtParams.params);
    const reviewDigest = computeSignetReviewDigest(
      builtParams.checkout_digest,
      builtParams.params
    );
    return {
      ok: true,
      review_digest: reviewDigest,
      checkout_digest: builtParams.checkout_digest,
      unsigned_tx_hex: built.unsigned_tx_hex || "",
      fee_sats: built.fee_sats,
      change_sats: built.change_sats,
      summary: built.summary || "",
      params: builtParams.params,
    };
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : String(err) };
  }
}

export function executeSignetCheckoutSign(
  approvedRecord,
  opts = {},
  expectedReviewDigest = "",
  deps = {}
) {
  if (typeof expectedReviewDigest !== "string" || !DIGEST_HEX_RE.test(expectedReviewDigest)) {
    return {
      ok: false,
      error: "Missing or malformed review_digest — run Review Signet TX first.",
    };
  }
  const builtParams = buildSignetSendFromApprovedCheckout(approvedRecord, opts);
  if (!builtParams.ok) return builtParams;
  const actualDigest = computeSignetReviewDigest(
    builtParams.checkout_digest,
    builtParams.params
  );
  if (!ctEqualStrings(actualDigest, expectedReviewDigest)) {
    return {
      ok: false,
      error: "Signet review digest mismatch — inputs changed since review (TOCTOU refused).",
    };
  }
  const wasmLike = deps.wasm;
  const supportErr = requireSignetSendSupport(wasmLike);
  if (supportErr) return { ok: false, error: supportErr };
  try {
    const signed = wasmLike.signetSignSend(builtParams.params);
    return {
      ok: true,
      signed_tx_hex: signed.signed_tx_hex || "",
      txid: signed.txid || null,
      review_digest: actualDigest,
      network: builtParams.params.network,
      broadcast_note: SIGNET_BROADCAST_NOTE,
    };
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : String(err) };
  }
}

export const STORAGE_VAULT = "mcw_encrypted_vault_b64";
export const STORAGE_APPROVED = "approved_origins";
export const STORAGE_PENDING = "pending_connect_requests";
export const STORAGE_NEXT_SUBINDEX = "next_subaddress_index";
const CLIPBOARD_CLEAR_MS = 60_000;

const $ = (id) => document.getElementById(id);
let wasm = null;
let session = null;
let clipboardTimer = null;
let activeSignetApproved = null;
let activeSignetReviewDigest = null;

function clearSignetReviewOnly() {
  activeSignetReviewDigest = null;
  const signBtn = $("btn-signet-sign");
  if (signBtn) signBtn.classList.add("hidden");
  const reviewOut = $("signet-review-output");
  if (reviewOut) {
    reviewOut.textContent = "";
    reviewOut.classList.add("hidden");
  }
  const signedBox = $("signet-signed-box");
  if (signedBox) signedBox.classList.add("hidden");
  const signedHex = $("signet-signed-hex");
  if (signedHex) signedHex.value = "";
  const note = $("signet-broadcast-note");
  if (note) note.textContent = "";
}

function clearSignetSignUi() {
  activeSignetApproved = null;
  clearSignetReviewOnly();
  const sec = $("signet-sign-section");
  if (sec) sec.classList.add("hidden");
  const sum = $("signet-sign-checkout-summary");
  if (sum) sum.textContent = "";
  for (const id of ["signet-change-input", "signet-utxos-input"]) {
    const el = $(id);
    if (el) el.value = "";
  }
  const feeEl = $("signet-fee-rate-input");
  if (feeEl) feeEl.value = "1";
}

function showBanner(msg, isErr = false) {
  const b = $("banner");
  b.textContent = msg;
  b.classList.toggle("error", isErr);
  b.classList.remove("hidden");
}

async function getStore(key, fallback) {
  const res = await chrome.storage.local.get(key);
  return res[key] ?? fallback;
}

/**
 * Allocate the next monotonic subaddress index persisted in storage so distinct
 * popup sessions and approved origins NEVER reuse the same subaddress index.
 */
export async function allocateNextSubaddressIndex(storageApi = chrome.storage.local) {
  const res = await storageApi.get(STORAGE_NEXT_SUBINDEX);
  const raw = res[STORAGE_NEXT_SUBINDEX];
  const idx = typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 1 ? raw : 1;
  await storageApi.set({ [STORAGE_NEXT_SUBINDEX]: idx + 1 });
  return idx;
}

function scrubDomSecrets() {
  const mBox = $("mnemonic-once");
  if (mBox) {
    mBox.textContent = "";
    mBox.classList.add("hidden");
  }
  const pAddr = $("primary-addr");
  if (pAddr) pAddr.textContent = "";
  const sList = $("subaddr-list");
  if (sList) sList.textContent = "";
  const fbList = $("freebay-pending-list");
  if (fbList) fbList.textContent = "";
  const fbSec = $("freebay-section");
  if (fbSec) fbSec.classList.add("hidden");
  const fbBadge = $("freebay-adaptor-badge");
  if (fbBadge) {
    fbBadge.textContent = "";
    fbBadge.classList.add("hidden");
  }
  const fbProt = $("freebay-protection-toggle");
  if (fbProt) fbProt.checked = false;
  const fbUndo = $("freebay-undo-toggle");
  if (fbUndo) fbUndo.checked = false;
  const draftList = $("draft-pending-list");
  if (draftList) draftList.textContent = "";
  const draftSec = $("draft-checkout-section");
  if (draftSec) draftSec.classList.add("hidden");
  const mandateList = $("mandate-pending-list");
  if (mandateList) mandateList.textContent = "";
  const mandateSec = $("mandate-section");
  if (mandateSec) mandateSec.classList.add("hidden");
  clearSignetSignUi();
  for (const id of [
    "create-pass",
    "create-pass2",
    "unlock-pass",
    "restore-secret",
    "restore-pass",
  ]) {
    const el = $(id);
    if (el) el.value = "";
  }
}

function lockAndScrub(showUi = false) {
  if (session && wasm) {
    try {
      wasm.lockWallet(session.handle);
    } catch {
      // Best-effort zeroization on lock/unload.
    }
  }
  session = null;
  scrubDomSecrets();
  if (showUi) {
    $("view-unlocked").classList.add("hidden");
    $("view-locked").classList.remove("hidden");
    switchTab("unlock");
    showBanner("Vault locked.");
  }
}

async function confirmVaultOverwriteIfExists() {
  const existing = await getStore(STORAGE_VAULT, null);
  if (!existing) return true;
  return window.confirm(
    "An encrypted Mastercoin MCW1 vault already exists in this browser. Overwriting it will permanently erase the previous vault unless you have backed up its 24-word seed or MCW1 file. Continue?"
  );
}

export async function renderFreebayPending(deps = {}) {
  const doc = deps.doc || document;
  const byId = (id) => doc.getElementById(id);
  const storageApi = deps.storageApi || chrome.storage.local;
  const now = deps.now ? deps.now() : Date.now();
  const nowUnix = Math.floor(now / 1000);
  const onApprove = deps.approve || ((o, rid, dig, uo) => approvePendingFreebayCheckout(o, rid, dig, uo, deps));
  const onReject = deps.reject || ((o, rid) => rejectPendingFreebayCheckout(o, rid, deps));
  const onNotify = deps.showBanner || showBanner;
  const onRefresh = deps.refresh || renderPendingAndConnected;

  const section = byId("freebay-section");
  const list = byId("freebay-pending-list");
  if (!section || !list) return;

  const [pendingRes, trustedRes] = await Promise.all([
    storageApi.get(STORAGE_PENDING_CHECKOUT),
    storageApi.get(STORAGE_TRUSTED_SELLERS),
  ]);
  const pending = toSafeOriginMap(pendingRes[STORAGE_PENDING_CHECKOUT]);
  const trustedSellers =
    deps.trustedSellers !== undefined ? deps.trustedSellers : trustedRes[STORAGE_TRUSTED_SELLERS];

  list.textContent = "";
  const origins = Object.keys(pending);
  if (origins.length === 0) {
    section.classList.add("hidden");
    return;
  }
  section.classList.remove("hidden");

  // Read shared default controls once — NEVER overwrite shared singletons inside the loop.
  const globalProtectionEl = byId("freebay-protection-toggle");
  const globalRailEl = byId("freebay-rail");
  const globalUndoEl = byId("freebay-undo-toggle");
  const defaultProtection = Boolean(globalProtectionEl && globalProtectionEl.checked);
  const defaultRailPref = globalRailEl ? globalRailEl.value : "";
  const defaultUndo = Boolean(globalUndoEl && globalUndoEl.checked);

  for (const origin of origins) {
    const entry = pending[origin];
    const row = doc.createElement("div");
    row.className = "stack freebay-row";
    row.dataset.origin = origin;

    const title = doc.createElement("span");
    title.className = "muted";
    title.textContent = origin;
    row.append(title);

    const entryExpired =
      !entry ||
      entry.origin !== origin ||
      typeof entry.requestedAt !== "number" ||
      !Number.isFinite(entry.requestedAt) ||
      now < entry.requestedAt ||
      now - entry.requestedAt > PENDING_TTL_MS;
    const hasBinding =
      Boolean(entry) &&
      typeof entry.request_id === "string" &&
      REQUEST_ID_RE.test(entry.request_id) &&
      typeof entry.checkout_digest === "string" &&
      DIGEST_HEX_RE.test(entry.checkout_digest);

    const vm =
      !entryExpired && hasBinding
        ? buildFreebayCheckoutViewModel(entry.checkout, { trustedSellers, nowUnix })
        : {
            ok: false,
            error: entryExpired
              ? "Pending checkout expired or origin mismatch"
              : "Pending checkout missing request_id or digest binding",
          };
    const digestMatches =
      vm.ok && hasBinding && ctEqualStrings(vm.value.checkout_digest, entry.checkout_digest);
    const isValidRow = vm.ok && digestMatches;

    const actions = doc.createElement("div");
    actions.className = "row";

    if (isValidRow) {
      row.dataset.requestId = entry.request_id;
      row.dataset.checkoutDigest = entry.checkout_digest;

      const trustBadge = doc.createElement("span");
      trustBadge.className = "badge";
      trustBadge.dataset.role = "trust-label";
      trustBadge.textContent = vm.value.trust_label;
      row.append(trustBadge);

      if (vm.value.adaptor_badge) {
        const adaptorEl = doc.createElement("span");
        adaptorEl.className = "badge";
        adaptorEl.dataset.role = "adaptor-badge";
        adaptorEl.textContent = vm.value.adaptor_badge;
        row.append(adaptorEl);
      }

      const detail = doc.createElement("span");
      detail.className = "mono-box";
      detail.dataset.role = "checkout-detail";
      const parts = [
        `${vm.value.kind}`,
        `${vm.value.asset} ${vm.value.amt}`,
        `net ${vm.value.net}`,
        `pk ${vm.value.pk.slice(0, 14)}…`,
      ];
      if (vm.value.kind === "escrow") {
        parts.push(`arb ${vm.value.arb.slice(0, 14)}…`, `to ${vm.value.to}`, `fee ${vm.value.fee}bps`);
      }
      if (vm.value.onion) {
        parts.push(`onion ${vm.value.onion}`);
      }
      parts.push(`digest ${entry.checkout_digest.slice(0, 12)}…`);
      detail.textContent = parts.join(" · ");
      row.append(detail);

      // Per-item Buyer Protection toggle
      const protLabel = doc.createElement("label");
      protLabel.className = "muted";
      const protInput = doc.createElement("input");
      protInput.type = "checkbox";
      protInput.dataset.role = "protection-toggle";
      protInput.checked = vm.value.trust.mode === "protection" || defaultProtection;
      const updateRowTrustLabel = () => {
        trustBadge.textContent = protInput.checked
          ? "Add Buyer Protection · +0.5% · 7d Auto-Refund"
          : "Pay Direct · 0% Fee";
      };
      updateRowTrustLabel();
      protInput.addEventListener("change", updateRowTrustLabel);
      protLabel.append(protInput, " Buyer Protection (+0.5% · 7d Auto-Refund)");
      row.append(protLabel);

      // Per-item Payment Rail selector populated strictly from accepted rails
      const railLabel = doc.createElement("label");
      railLabel.className = "muted";
      railLabel.textContent = "Payment rail";
      const railSelect = doc.createElement("select");
      railSelect.dataset.role = "rail-select";
      for (const rail of vm.value.rails) {
        const opt = doc.createElement("option");
        opt.value = rail;
        opt.textContent = rail;
        railSelect.append(opt);
      }
      railSelect.value = vm.value.rails.includes(defaultRailPref)
        ? defaultRailPref
        : vm.value.rails[0];
      row.append(railLabel, railSelect);

      // Per-item Undo Window toggle
      const undoLabel = doc.createElement("label");
      undoLabel.className = "muted";
      const undoInput = doc.createElement("input");
      undoInput.type = "checkbox";
      undoInput.dataset.role = "undo-toggle";
      undoInput.checked = defaultUndo;
      const undoStatus = doc.createElement("span");
      undoStatus.className = "muted";
      undoStatus.dataset.role = "undo-status";
      const updateRowUndoStatus = () => {
        undoStatus.textContent = undoInput.checked
          ? "Pending · Final in 45 min"
          : "Final immediately on confirmation";
      };
      updateRowUndoStatus();
      undoInput.addEventListener("change", updateRowUndoStatus);
      undoLabel.append(undoInput, " Undo Window hold (45 min)");
      row.append(undoLabel, undoStatus);

      const confirmBtn = doc.createElement("button");
      confirmBtn.className = "btn sm primary";
      confirmBtn.dataset.role = "confirm-btn";
      confirmBtn.textContent = "Confirm Checkout";
      confirmBtn.addEventListener("click", async () => {
        const res = await onApprove(origin, entry.request_id, entry.checkout_digest, {
          buyerProtection: protInput.checked,
          selectedRail: railSelect.value,
          undoWindow: undoInput.checked,
        });
        onNotify(res.ok ? `Freebay checkout confirmed for ${origin}.` : res.error, !res.ok);
        await onRefresh();
      });
      actions.append(confirmBtn);
    } else {
      // NEVER render or enable Confirm Checkout when !vm.ok or digest mismatch.
      const errDetail = doc.createElement("span");
      errDetail.className = "muted";
      errDetail.dataset.role = "checkout-error";
      const errMsg = !vm.ok ? vm.error : "Pending checkout digest mismatch";
      errDetail.textContent = `Invalid checkout refused: ${errMsg}`;
      row.append(errDetail);
    }

    const rejectBtn = doc.createElement("button");
    rejectBtn.className = "btn sm danger";
    rejectBtn.dataset.role = "reject-btn";
    rejectBtn.textContent = "Reject";
    rejectBtn.addEventListener("click", async () => {
      await onReject(origin, hasBinding ? entry.request_id : null);
      await onRefresh();
    });
    actions.append(rejectBtn);
    row.append(actions);
    list.append(row);
  }
}

export async function renderDraftPending(deps = {}) {
  const doc = deps.doc || document;
  const byId = (id) => doc.getElementById(id);
  const storageApi = deps.storageApi || chrome.storage.local;
  const now = deps.now ? deps.now() : Date.now();
  const nowUnix = Math.floor(now / 1000);
  const onApprove =
    deps.approve || ((o, rid, dig, uo) => approvePendingDraftCheckout(o, rid, dig, uo, deps));
  const onReject = deps.reject || ((o, rid) => rejectPendingDraftCheckout(o, rid, deps));
  const onNotify = deps.showBanner || showBanner;
  const onRefresh = deps.refresh || renderPendingAndConnected;

  const section = byId("draft-checkout-section");
  const list = byId("draft-pending-list");
  if (!section || !list) return;

  const pendingRes = await storageApi.get(STORAGE_PENDING_DRAFT);
  const pending = toSafeOriginMap(pendingRes[STORAGE_PENDING_DRAFT]);
  list.textContent = "";
  const origins = Object.keys(pending);
  if (origins.length === 0) {
    section.classList.add("hidden");
    return;
  }
  section.classList.remove("hidden");

  for (const origin of origins) {
    const entry = pending[origin];
    const row = doc.createElement("div");
    row.className = "stack draft-row";
    row.dataset.origin = origin;

    const title = doc.createElement("span");
    title.className = "muted";
    title.textContent = origin;
    row.append(title);

    const warnBanner = doc.createElement("div");
    warnBanner.className = "alert warn-banner";
    warnBanner.dataset.role = "draft-warning-banner";
    warnBanner.textContent = DRAFT_WARNING_BANNER;
    row.append(warnBanner);

    const entryExpired =
      !entry ||
      entry.origin !== origin ||
      typeof entry.requestedAt !== "number" ||
      !Number.isFinite(entry.requestedAt) ||
      now < entry.requestedAt ||
      now - entry.requestedAt > PENDING_TTL_MS;
    const hasBinding =
      Boolean(entry) &&
      typeof entry.request_id === "string" &&
      REQUEST_ID_RE.test(entry.request_id) &&
      typeof entry.draft_digest === "string" &&
      DIGEST_HEX_RE.test(entry.draft_digest);

    const vm =
      !entryExpired && hasBinding
        ? buildDraftCheckoutViewModel(entry.draft, {
            nowUnix,
            ...(deps.expectedNetwork ? { expectedNetwork: deps.expectedNetwork } : {}),
          })
        : {
            ok: false,
            error: entryExpired
              ? "Pending draft expired or origin mismatch"
              : "Pending draft missing request_id or digest binding",
          };
    const digestMatches =
      vm.ok && hasBinding && ctEqualStrings(vm.value.draft_digest, entry.draft_digest);
    const isValidRow = vm.ok && digestMatches;

    const actions = doc.createElement("div");
    actions.className = "row";

    if (isValidRow) {
      row.dataset.requestId = entry.request_id;
      row.dataset.draftDigest = entry.draft_digest;

      const detail = doc.createElement("span");
      detail.className = "mono-box";
      detail.dataset.role = "draft-detail";
      const parts = [
        "UNSIGNED DRAFT",
        `${vm.value.asset} ${vm.value.amt}`,
        `net ${vm.value.net}`,
        vm.value.recipient ? `to ${vm.value.recipient}` : `pk ${vm.value.pk.slice(0, 14)}…`,
      ];
      if (vm.value.label) parts.push(`label ${vm.value.label}`);
      parts.push(`digest ${entry.draft_digest.slice(0, 12)}…`);
      detail.textContent = parts.join(" · ");
      row.append(detail);

      const railLabel = doc.createElement("label");
      railLabel.className = "muted";
      railLabel.textContent = "Payment rail";
      const railSelect = doc.createElement("select");
      railSelect.dataset.role = "draft-rail-select";
      for (const rail of vm.value.rails) {
        const opt = doc.createElement("option");
        opt.value = rail;
        opt.textContent = rail;
        railSelect.append(opt);
      }
      railSelect.value = vm.value.rails[0];
      row.append(railLabel, railSelect);

      const confirmBtn = doc.createElement("button");
      confirmBtn.className = "btn sm primary";
      confirmBtn.dataset.role = "confirm-draft-btn";
      confirmBtn.textContent = "Confirm Draft Checkout";
      confirmBtn.addEventListener("click", async () => {
        const res = await onApprove(origin, entry.request_id, entry.draft_digest, {
          selectedRail: railSelect.value,
        });
        onNotify(res.ok ? `Draft checkout confirmed for ${origin}.` : res.error, !res.ok);
        await onRefresh();
      });
      actions.append(confirmBtn);
    } else {
      const errDetail = doc.createElement("span");
      errDetail.className = "muted";
      errDetail.dataset.role = "draft-error";
      const errMsg = !vm.ok ? vm.error : "Pending draft digest mismatch";
      errDetail.textContent = `Invalid draft refused: ${errMsg}`;
      row.append(errDetail);
    }

    const rejectBtn = doc.createElement("button");
    rejectBtn.className = "btn sm danger";
    rejectBtn.dataset.role = "reject-draft-btn";
    rejectBtn.textContent = "Reject";
    rejectBtn.addEventListener("click", async () => {
      await onReject(origin, hasBinding ? entry.request_id : null);
      await onRefresh();
    });
    actions.append(rejectBtn);
    row.append(actions);
    list.append(row);
  }
}

export async function renderMandatePending(deps = {}) {
  const doc = deps.doc || document;
  const byId = (id) => doc.getElementById(id);
  const storageApi = deps.storageApi || chrome.storage.local;
  const now = deps.now ? deps.now() : Date.now();
  const nowUnix = Math.floor(now / 1000);
  const onApprove =
    deps.approve || ((o, rid, dig) => approvePendingSubscriptionMandate(o, rid, dig, deps));
  const onReject = deps.reject || ((o, rid) => rejectPendingSubscriptionMandate(o, rid, deps));
  const onNotify = deps.showBanner || showBanner;
  const onRefresh = deps.refresh || renderPendingAndConnected;

  const section = byId("mandate-section");
  const list = byId("mandate-pending-list");
  if (!section || !list) return;

  const pendingRes = await storageApi.get(STORAGE_PENDING_MANDATE);
  const pending = toSafeOriginMap(pendingRes[STORAGE_PENDING_MANDATE]);
  list.textContent = "";
  const origins = Object.keys(pending);
  if (origins.length === 0) {
    section.classList.add("hidden");
    return;
  }
  section.classList.remove("hidden");

  for (const origin of origins) {
    const entry = pending[origin];
    const row = doc.createElement("div");
    row.className = "stack mandate-row";
    row.dataset.origin = origin;

    const title = doc.createElement("span");
    title.className = "muted";
    title.textContent = origin;
    row.append(title);

    const entryExpired =
      !entry ||
      entry.origin !== origin ||
      typeof entry.requestedAt !== "number" ||
      !Number.isFinite(entry.requestedAt) ||
      now < entry.requestedAt ||
      now - entry.requestedAt > PENDING_TTL_MS;
    const hasBinding =
      Boolean(entry) &&
      typeof entry.request_id === "string" &&
      REQUEST_ID_RE.test(entry.request_id) &&
      typeof entry.mandate_digest === "string" &&
      DIGEST_HEX_RE.test(entry.mandate_digest);

    const vm =
      !entryExpired && hasBinding
        ? buildSubscriptionMandateViewModel(entry.mandate, {
            nowUnix,
            ...(deps.expectedNetwork ? { expectedNetwork: deps.expectedNetwork } : {}),
          })
        : {
            ok: false,
            error: entryExpired
              ? "Pending subscription mandate expired or origin mismatch"
              : "Pending subscription mandate missing request_id or digest binding",
          };
    const digestMatches =
      vm.ok && hasBinding && ctEqualStrings(vm.value.mandate_digest, entry.mandate_digest);
    const isValidRow = vm.ok && digestMatches;

    const actions = doc.createElement("div");
    actions.className = "row";

    if (isValidRow) {
      row.dataset.requestId = entry.request_id;
      row.dataset.mandateDigest = entry.mandate_digest;

      const feeBadge = doc.createElement("span");
      feeBadge.className = "badge fee-zero-badge";
      feeBadge.dataset.role = "mandate-fee-badge";
      feeBadge.textContent = vm.value.protocol_fee_label;
      row.append(feeBadge);

      const detail = doc.createElement("span");
      detail.className = "mono-box";
      detail.dataset.role = "mandate-detail";
      const parts = [
        vm.value.merchant_label,
        `per-cycle cap ${vm.value.max_per_period_atomic}`,
        `lifetime cap ${vm.value.max_lifetime_atomic}`,
        `interval ${vm.value.period_seconds}s`,
        `to ${vm.value.recipient}`,
        `net ${vm.value.net}`,
        "0% protocol fee",
      ];
      if (vm.value.max_renewals !== null) {
        parts.push(`max renewals ${vm.value.max_renewals}`);
      }
      parts.push(`digest ${entry.mandate_digest.slice(0, 12)}…`);
      detail.textContent = parts.join(" · ");
      row.append(detail);

      const confirmBtn = doc.createElement("button");
      confirmBtn.className = "btn sm primary";
      confirmBtn.dataset.role = "confirm-mandate-btn";
      confirmBtn.textContent = "Approve Mandate";
      confirmBtn.addEventListener("click", async () => {
        const res = await onApprove(origin, entry.request_id, entry.mandate_digest);
        onNotify(res.ok ? `Subscription mandate approved for ${origin}.` : res.error, !res.ok);
        await onRefresh();
      });
      actions.append(confirmBtn);
    } else {
      const errDetail = doc.createElement("span");
      errDetail.className = "muted";
      errDetail.dataset.role = "mandate-error";
      const errMsg = !vm.ok ? vm.error : "Pending mandate digest mismatch";
      errDetail.textContent = `Invalid mandate refused: ${errMsg}`;
      row.append(errDetail);
    }

    const rejectBtn = doc.createElement("button");
    rejectBtn.className = "btn sm danger";
    rejectBtn.dataset.role = "reject-mandate-btn";
    rejectBtn.textContent = "Reject";
    rejectBtn.addEventListener("click", async () => {
      await onReject(origin, hasBinding ? entry.request_id : null);
      await onRefresh();
    });
    actions.append(rejectBtn);
    row.append(actions);
    list.append(row);
  }
}

async function renderSignetSignSection() {
  const sec = $("signet-sign-section");
  const sum = $("signet-sign-checkout-summary");
  if (!sec || !sum) return;
  if (!session) {
    clearSignetSignUi();
    return;
  }
  const [fbApprovedRaw, draftApprovedRaw] = await Promise.all([
    getStore(STORAGE_APPROVED_CHECKOUT, {}),
    getStore(STORAGE_APPROVED_DRAFT, {}),
  ]);
  const candidates = [
    ...Object.values(toSafeOriginMap(fbApprovedRaw)),
    ...Object.values(toSafeOriginMap(draftApprovedRaw)),
  ]
    .filter((rec) => {
      if (!rec || typeof rec !== "object" || !rec.checkout) return false;
      if (rec.status !== "user-confirmed" && rec.status !== "user-confirmed-draft") return false;
      if (rec.checkout.kind === "escrow") return false;
      const net = String(rec.checkout.net || rec.checkout.network || "").toLowerCase();
      return net === "signet" || net === "regtest";
    })
    .sort((a, b) => (Number(b.approvedAt) || 0) - (Number(a.approvedAt) || 0));

  if (candidates.length === 0) {
    clearSignetSignUi();
    return;
  }
  const latest = candidates[0];
  const prevDigest = activeSignetApproved
    ? activeSignetApproved.checkout_digest || activeSignetApproved.draft_digest
    : null;
  const nextDigest = latest.checkout_digest || latest.draft_digest;
  if (prevDigest !== nextDigest) {
    clearSignetReviewOnly();
  }
  activeSignetApproved = latest;
  const net = String(latest.checkout.net || latest.checkout.network || "signet").toLowerCase();
  const asset = String(latest.checkout.asset || latest.checkout.settle_asset || "");
  const amt = String(latest.checkout.amt ?? latest.checkout.amount_atomic ?? "");
  const label = latest.draft ? "UNVERIFIED DRAFT" : "Signed Checkout";
  sum.textContent = `${label} · ${net} · ${amt} atomic ${asset} · origin ${latest.origin}`;
  const changeEl = $("signet-change-input");
  if (changeEl && !changeEl.value.trim() && wasm && wasm.hasSignetSendSupport()) {
    try {
      const addrs = wasm.signetWalletAddresses(session.handle, net);
      changeEl.value = addrs.change.p2pkh.address;
    } catch (_) {
      // Leave blank if WASM lacks signet addresses or wallet handle unavailable.
    }
  }
  sec.classList.remove("hidden");
}

async function renderPendingAndConnected() {
  await renderFreebayPending();
  await renderDraftPending();
  await renderMandatePending();
  await renderSignetSignSection();
  const pending = await getStore(STORAGE_PENDING, {});
  const pendingKeys = Object.keys(pending).filter(isValidOrigin);
  const pSec = $("pending-section");
  const pList = $("pending-list");
  pList.textContent = "";

  if (pendingKeys.length > 0) {
    pSec.classList.remove("hidden");
    for (const origin of pendingKeys) {
      const row = document.createElement("div");
      row.className = "row-between";
      const label = document.createElement("span");
      label.className = "muted";
      label.textContent = origin;

      const actions = document.createElement("div");
      actions.className = "row";

      const approveBtn = document.createElement("button");
      approveBtn.className = "btn sm primary";
      approveBtn.textContent = "Approve";
      approveBtn.addEventListener("click", async () => {
        if (!session) {
          showBanner(
            "Unlock your vault first to assign an unlinkable msc1... address to this site.",
            true
          );
          return;
        }
        try {
          // Re-read fresh storage so concurrent connect/disconnect events are never clobbered.
          const [freshPending, freshApproved] = await Promise.all([
            getStore(STORAGE_PENDING, {}),
            getStore(STORAGE_APPROVED, {}),
          ]);
          let assignedAddr =
            Object.hasOwn(freshApproved, origin) && freshApproved[origin]?.address
              ? freshApproved[origin].address
              : null;
          if (!assignedAddr) {
            const idx = await allocateNextSubaddressIndex();
            const sub = wasm.deriveSubaddress(session.handle, 0, idx);
            assignedAddr = sub.address;
          }
          freshApproved[origin] = { address: assignedAddr, approvedAt: Date.now() };
          delete freshPending[origin];
          await chrome.storage.local.set({
            [STORAGE_APPROVED]: freshApproved,
            [STORAGE_PENDING]: freshPending,
          });
          showBanner(`Approved ${origin} with dedicated unlinkable subaddress.`);
          renderPendingAndConnected();
        } catch (err) {
          showBanner(err.message || String(err), true);
        }
      });

      const rejectBtn = document.createElement("button");
      rejectBtn.className = "btn sm danger";
      rejectBtn.textContent = "Reject";
      rejectBtn.addEventListener("click", async () => {
        const freshPending = await getStore(STORAGE_PENDING, {});
        delete freshPending[origin];
        await chrome.storage.local.set({ [STORAGE_PENDING]: freshPending });
        renderPendingAndConnected();
      });

      actions.append(approveBtn, rejectBtn);
      row.append(label, actions);
      pList.append(row);
    }
  } else {
    pSec.classList.add("hidden");
  }

  const connected = await getStore(STORAGE_APPROVED, {});
  const cList = $("connected-list");
  cList.textContent = "";
  const origins = Object.keys(connected).filter(isValidOrigin);
  if (origins.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No connected sites yet.";
    cList.append(empty);
    return;
  }
  for (const origin of origins) {
    const row = document.createElement("div");
    row.className = "row-between";
    const label = document.createElement("span");
    label.className = "muted";
    label.textContent = origin;

    const revoke = document.createElement("button");
    revoke.className = "btn sm danger";
    revoke.textContent = "Revoke";
    revoke.addEventListener("click", async () => {
      const freshConnected = await getStore(STORAGE_APPROVED, {});
      delete freshConnected[origin];
      await chrome.storage.local.set({ [STORAGE_APPROVED]: freshConnected });
      renderPendingAndConnected();
    });
    row.append(label, revoke);
    cList.append(row);
  }
}

function showUnlocked(sess, mnemonicOnce = null) {
  session = sess;
  $("view-locked").classList.add("hidden");
  $("view-unlocked").classList.remove("hidden");
  $("primary-addr").textContent = sess.address;
  const mBox = $("mnemonic-once");
  if (mnemonicOnce) {
    mBox.textContent = `SAVE THIS 24-WORD SEED OFFLINE (shown once): ${mnemonicOnce}`;
    mBox.classList.remove("hidden");
  } else {
    mBox.textContent = "";
    mBox.classList.add("hidden");
  }
  renderPendingAndConnected();
}

function switchTab(name) {
  document.querySelectorAll(".tab").forEach((el) => {
    el.classList.toggle("active", el.dataset.tab === name);
  });
  ["create", "unlock", "restore"].forEach((t) => {
    $(`form-${t}`).classList.toggle("hidden", t !== name);
  });
}

async function init() {
  window.addEventListener("pagehide", () => lockAndScrub(false));

  document.querySelectorAll(".tab").forEach((el) => {
    el.addEventListener("click", () => switchTab(el.dataset.tab));
  });

  try {
    wasm = await MastercoinWasm.load(chrome.runtime.getURL("mastercoin_wasm.wasm"));
    const v = wasm.version();
    $("wasm-pill").textContent = `WASM v${v.version}`;
  } catch (e) {
    $("wasm-pill").textContent = "WASM Error";
    showBanner(`Failed to load mastercoin_wasm.wasm: ${e.message}`, true);
    return;
  }

  const savedMcw = await getStore(STORAGE_VAULT, null);
  if (savedMcw) {
    switchTab("unlock");
  }
  await renderPendingAndConnected();

  $("form-create").addEventListener("submit", async (e) => {
    e.preventDefault();
    const p1 = $("create-pass").value;
    const p2 = $("create-pass2").value;
    if (p1 !== p2) return showBanner("Passphrases do not match.", true);
    if (!(await confirmVaultOverwriteIfExists())) {
      return showBanner("Cancelled — existing encrypted vault preserved.");
    }
    try {
      const created = wasm.createWallet(p1);
      await chrome.storage.local.set({
        [STORAGE_VAULT]: created.mcw_base64,
        [STORAGE_APPROVED]: {},
        [STORAGE_NEXT_SUBINDEX]: 1,
      });
      $("create-pass").value = "";
      $("create-pass2").value = "";
      showUnlocked(created, created.mnemonic);
      showBanner("Encrypted MCW1 vault created locally.");
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  $("form-unlock").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const mcw = await getStore(STORAGE_VAULT, null);
      if (!mcw) return showBanner("No saved vault found.", true);
      const unlocked = wasm.unlockMcw(mcw, $("unlock-pass").value);
      $("unlock-pass").value = "";
      showUnlocked(unlocked);
      showBanner("Vault unlocked.");
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  $("form-restore").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!(await confirmVaultOverwriteIfExists())) {
      return showBanner("Cancelled — existing encrypted vault preserved.");
    }
    try {
      const restored = wasm.restoreWallet($("restore-secret").value, $("restore-pass").value);
      await chrome.storage.local.set({
        [STORAGE_VAULT]: restored.mcw_base64,
        [STORAGE_APPROVED]: {},
        [STORAGE_NEXT_SUBINDEX]: 1,
      });
      $("restore-secret").value = "";
      $("restore-pass").value = "";
      showUnlocked(restored);
      showBanner("Wallet restored and sealed as encrypted MCW1.");
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  $("btn-lock").addEventListener("click", () => lockAndScrub(true));

  const undoToggle = $("freebay-undo-toggle");
  if (undoToggle) {
    undoToggle.addEventListener("change", () => {
      $("freebay-undo-status").textContent = undoToggle.checked
        ? "Pending · Final in 45 min"
        : "Final immediately on confirmation";
    });
  }
  const protectionToggle = $("freebay-protection-toggle");
  if (protectionToggle) {
    protectionToggle.addEventListener("change", () => {
      $("freebay-trust-label").textContent = protectionToggle.checked
        ? "Add Buyer Protection · +0.5% · 7d Auto-Refund"
        : "Pay Direct · 0% Fee";
    });
  }

  $("btn-copy-addr").addEventListener("click", async () => {
    if (!session) return;
    try {
      await navigator.clipboard.writeText(session.address);
      if (clipboardTimer) clearTimeout(clipboardTimer);
      clipboardTimer = setTimeout(() => {
        navigator.clipboard.writeText("").catch(() => {});
        clipboardTimer = null;
      }, CLIPBOARD_CLEAR_MS);
      showBanner("Copied primary msc1... address (auto-clears in 60s).");
    } catch (err) {
      showBanner(`Clipboard write failed: ${err.message || String(err)}`, true);
    }
  });

  $("btn-subaddr").addEventListener("click", async () => {
    if (!session) return;
    try {
      const idx = await allocateNextSubaddressIndex();
      const sub = wasm.deriveSubaddress(session.handle, 0, idx);
      const box = document.createElement("div");
      box.className = "mono-box";
      box.textContent = `#${sub.index}: ${sub.address}`;
      $("subaddr-list").prepend(box);
    } catch (err) {
      showBanner(err.message || String(err), true);
    }
  });

  $("btn-export-mcw").addEventListener("click", async () => {
    const mcw = await getStore(STORAGE_VAULT, null);
    if (!mcw) return showBanner("No encrypted MCW1 vault to export.", true);
    const blob = new Blob([mcw], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "mastercoin-vault.mcw.b64";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    showBanner("Downloaded encrypted MCW1 backup.");
  });

  function collectSignetSignOpts() {
    if (!session) throw new Error("Unlock your vault first.");
    const feeRaw = ($("signet-fee-rate-input")?.value || "").trim();
    if (!/^\d+$/.test(feeRaw)) throw new Error("Fee rate must be a positive integer (sat/vB).");
    const feeRateSatVb = Number(feeRaw);
    const utxoRaw = ($("signet-utxos-input")?.value || "").trim();
    let utxos;
    try {
      utxos = JSON.parse(utxoRaw);
    } catch (_) {
      throw new Error("UTXOs must be a valid JSON array.");
    }
    return {
      handle: session.handle,
      changeAddress: ($("signet-change-input")?.value || "").trim(),
      feeRateSatVb,
      utxos,
    };
  }

  for (const id of ["signet-change-input", "signet-fee-rate-input", "signet-utxos-input"]) {
    const el = $(id);
    if (el) {
      el.addEventListener("input", clearSignetReviewOnly);
      el.addEventListener("change", clearSignetReviewOnly);
    }
  }

  const signetReviewBtn = $("btn-signet-review");
  if (signetReviewBtn) {
    signetReviewBtn.addEventListener("click", () => {
      clearSignetReviewOnly();
      try {
        if (!activeSignetApproved) throw new Error("No confirmed Signet/regtest checkout selected.");
        const opts = collectSignetSignOpts();
        const reviewed = reviewSignetCheckoutSign(activeSignetApproved, opts, { wasm });
        if (!reviewed.ok) throw new Error(reviewed.error);
        activeSignetReviewDigest = reviewed.review_digest;
        const reviewOut = $("signet-review-output");
        if (reviewOut) {
          reviewOut.textContent =
            `${reviewed.summary}\nFee: ${reviewed.fee_sats} sats · Change: ${reviewed.change_sats} sats\nDigest: ${reviewed.review_digest}\nUnsigned: ${reviewed.unsigned_tx_hex}`;
          reviewOut.classList.remove("hidden");
        }
        const signBtn = $("btn-signet-sign");
        if (signBtn) signBtn.classList.remove("hidden");
      } catch (err) {
        clearSignetReviewOnly();
        showBanner(err.message || String(err), true);
      }
    });
  }

  const signetSignBtn = $("btn-signet-sign");
  if (signetSignBtn) {
    signetSignBtn.addEventListener("click", () => {
      try {
        if (!activeSignetApproved || !activeSignetReviewDigest) {
          throw new Error("Run '1. Review Signet TX' first.");
        }
        const opts = collectSignetSignOpts();
        const signed = executeSignetCheckoutSign(
          activeSignetApproved,
          opts,
          activeSignetReviewDigest,
          { wasm }
        );
        if (!signed.ok) throw new Error(signed.error);
        const signedHexEl = $("signet-signed-hex");
        if (signedHexEl) signedHexEl.value = signed.signed_tx_hex;
        const signedBox = $("signet-signed-box");
        if (signedBox) signedBox.classList.remove("hidden");
        const noteEl = $("signet-broadcast-note");
        if (noteEl) noteEl.textContent = signed.broadcast_note;
        showBanner("Signed experimental Signet transaction hex ready (not broadcast).");
      } catch (err) {
        showBanner(err.message || String(err), true);
      }
    });
  }

  const signetCopyBtn = $("btn-signet-copy");
  if (signetCopyBtn) {
    signetCopyBtn.addEventListener("click", async () => {
      const hex = $("signet-signed-hex")?.value || "";
      if (!hex) return;
      try {
        await navigator.clipboard.writeText(hex);
        showBanner("Copied signed Signet raw hex.");
      } catch (err) {
        showBanner(`Clipboard write failed: ${err.message || String(err)}`, true);
      }
    });
  }
}

if (typeof document !== "undefined") {
  init();
}
