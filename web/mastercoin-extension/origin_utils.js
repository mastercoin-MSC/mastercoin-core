// Shared origin validation & null-prototype map helpers for Mastercoin Wallet Extension.
// Extracted so popup.js and background.js share origin checks without popup.js
// importing background.js (preventing duplicate chrome.runtime.onMessage listeners).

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

export function toSafeOriginMap(obj) {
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

export function toPlainObject(map) {
  const out = {};
  for (const k of Object.keys(map)) {
    out[k] = map[k];
  }
  return out;
}
