// Manifest V3 Service Worker for Mastercoin Wallet Extension.
// Manages per-origin dApp permissions, pending approval prompts, and stateless WASM helpers.
// SECURITY: Never reads, decrypts, or transmits raw wallet seeds or MCW1 vault bytes to pages.

import { MastercoinWasm } from "./wasm_client.js";

export const ALLOWED_DAPP_METHODS = new Set([
  "mastercoin_connect",
  "mastercoin_getAddress",
  "mastercoin_classifyAddress",
  "mastercoin_buildPaymentUri",
  "mastercoin_disconnect",
]);

export const STORAGE_APPROVED = "approved_origins";
export const STORAGE_PENDING = "pending_connect_requests";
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

function toSafeMap(obj) {
  const out = Object.create(null);
  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    for (const k of Object.keys(obj)) {
      if (isValidOrigin(k)) {
        out[k] = obj[k];
      }
    }
  }
  return out;
}

function toPlainObject(map) {
  const out = {};
  for (const k of Object.keys(map)) {
    out[k] = map[k];
  }
  return out;
}

async function updateBadge() {
  const pending = toSafeMap(await getStore(STORAGE_PENDING, {}));
  const count = Object.keys(pending).length;
  await chrome.action.setBadgeText({ text: count > 0 ? String(count) : "" });
  if (count > 0) {
    await chrome.action.setBadgeBackgroundColor({ color: "#016fa2" });
  }
}

export function isValidOrigin(origin) {
  if (typeof origin !== "string" || origin.length === 0 || origin.length > 256) return false;
  try {
    const u = new URL(origin);
    if (u.username || u.password) return false;
    if (u.origin !== origin) return false;
    if (u.protocol === "https:") return true;
    if (u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1")) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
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

  const approved = toSafeMap(await loadStore(STORAGE_APPROVED, {}));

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
    const pending = toSafeMap(await loadStore(STORAGE_PENDING, {}));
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

  return { ok: false, error: "Unhandled method" };
}

if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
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

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes[STORAGE_PENDING]) {
      updateBadge().catch(() => {});
    }
  });
}
