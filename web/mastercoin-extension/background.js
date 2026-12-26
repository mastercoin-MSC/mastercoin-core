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

const STORAGE_APPROVED = "approved_origins";
const STORAGE_PENDING = "pending_connect_requests";

let wasmPromise = null;
function getWasm() {
  if (!wasmPromise) {
    wasmPromise = MastercoinWasm.load(chrome.runtime.getURL("mastercoin_wasm.wasm"));
  }
  return wasmPromise;
}

async function getStore(key, fallback) {
  const data = await chrome.storage.local.get(key);
  return data[key] ?? fallback;
}

async function updateBadge() {
  const pending = await getStore(STORAGE_PENDING, {});
  const count = Object.keys(pending).length;
  await chrome.action.setBadgeText({ text: count > 0 ? String(count) : "" });
  if (count > 0) {
    await chrome.action.setBadgeBackgroundColor({ color: "#016fa2" });
  }
}

export function isValidOrigin(origin) {
  if (typeof origin !== "string") return false;
  try {
    const u = new URL(origin);
    if (u.protocol === "https:") return true;
    if (u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1")) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

async function handleDappRequest(origin, method, params) {
  if (!isValidOrigin(origin)) {
    return { ok: false, error: "Invalid or insecure origin (HTTPS or localhost required)" };
  }
  if (!ALLOWED_DAPP_METHODS.has(method)) {
    return { ok: false, error: `Disallowed method: ${method}` };
  }

  const approved = await getStore(STORAGE_APPROVED, {});

  if (method === "mastercoin_disconnect") {
    if (approved[origin]) {
      delete approved[origin];
      await chrome.storage.local.set({ [STORAGE_APPROVED]: approved });
    }
    return { ok: true, result: { disconnected: true } };
  }

  if (method === "mastercoin_getAddress") {
    const grant = approved[origin];
    if (!grant || !grant.address) {
      return { ok: false, error: "Origin not connected. Call mastercoin.connect() and approve in the Mastercoin popup." };
    }
    return { ok: true, result: { address: grant.address, origin } };
  }

  if (method === "mastercoin_connect") {
    if (approved[origin] && approved[origin].address) {
      return { ok: true, result: { connected: true, address: approved[origin].address, origin } };
    }
    const pending = await getStore(STORAGE_PENDING, {});
    pending[origin] = { origin, requestedAt: Date.now() };
    await chrome.storage.local.set({ [STORAGE_PENDING]: pending });
    await updateBadge();
    return {
      ok: false,
      error: "Connection pending user approval — click the Mastercoin Wallet extension icon to approve this site.",
    };
  }

  if (method === "mastercoin_classifyAddress") {
    const addr = params && typeof params.address === "string" ? params.address : "";
    if (!addr || addr.length > 256) {
      return { ok: false, error: "address must be a non-empty string <= 256 chars" };
    }
    const wasm = await getWasm();
    const res = wasm.validateAddress(addr);
    return { ok: true, result: res };
  }

  if (method === "mastercoin_buildPaymentUri") {
    const grant = approved[origin];
    const recipient =
      (params && typeof params.recipient === "string" && params.recipient) ||
      (params && typeof params.address === "string" && params.address) ||
      (grant && grant.address) ||
      "";
    if (!recipient) {
      return { ok: false, error: "recipient/address required (or connect origin first)" };
    }
    const asset_id = Number(params?.asset_id ?? 1);
    const amount_atomic = Number(params?.amount_atomic ?? params?.amount ?? 0);
    if (!Number.isInteger(asset_id) || asset_id < 1) {
      return { ok: false, error: "asset_id must be a positive integer" };
    }
    if (!Number.isInteger(amount_atomic) || amount_atomic < 1) {
      return { ok: false, error: "amount_atomic must be a positive integer" };
    }
    const rails = Array.isArray(params?.accepted_rails)
      ? params.accepted_rails.filter((r) => typeof r === "string").slice(0, 8).join(",")
      : typeof params?.rails === "string"
        ? params.rails.slice(0, 128)
        : "btc,xmr";
    const wasm = await getWasm();
    const res = wasm.buildPaymentUri({ recipient, asset_id, amount_atomic, rails });
    return { ok: true, result: res };
  }

  return { ok: false, error: "Unhandled method" };
}

if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message || message.type !== "dapp_request") return false;
    const senderOrigin = sender && sender.url ? new URL(sender.url).origin : message.origin;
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
