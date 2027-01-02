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

const DIGEST_KEY_RE = /^[0-9a-f]{64}$/;

function ctStrEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function toSafeDigestMap(obj) {
  const out = Object.create(null);
  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    for (const k of Object.keys(obj)) {
      if (DIGEST_KEY_RE.test(k) && obj[k] && typeof obj[k] === "object" && !Array.isArray(obj[k])) {
        out[k] = obj[k];
      }
    }
  }
  return out;
}

export function isMandateReplayed(consumedMap, approvedMap, mandateDigest, mandateId = null) {
  const hasId = typeof mandateId === "string" && mandateId.length > 0;
  if (typeof mandateDigest === "string" && DIGEST_KEY_RE.test(mandateDigest)) {
    if (consumedMap && Object.hasOwn(consumedMap, mandateDigest)) return true;
  }
  for (const map of [consumedMap, approvedMap]) {
    if (!map || typeof map !== "object") continue;
    for (const k of Object.keys(map)) {
      const entry = map[k];
      if (!entry || typeof entry !== "object") continue;
      if (
        typeof mandateDigest === "string" &&
        typeof entry.mandate_digest === "string" &&
        ctStrEq(entry.mandate_digest, mandateDigest)
      ) {
        return true;
      }
      if (hasId) {
        const entryId =
          typeof entry.mandate_id === "string" && entry.mandate_id.length > 0
            ? entry.mandate_id
            : entry.mandate && typeof entry.mandate.mandate_id === "string" && entry.mandate.mandate_id.length > 0
              ? entry.mandate.mandate_id
              : null;
        if (entryId !== null && ctStrEq(entryId, mandateId)) {
          return true;
        }
      }
    }
  }
  return false;
}

export function pruneConsumedMandates(map, maxEntries = 256) {
  const keys = Object.keys(map);
  if (keys.length <= maxEntries) return;
  keys.sort((a, b) => {
    const ta = typeof map[a]?.approvedAt === "number" ? map[a].approvedAt : 0;
    const tb = typeof map[b]?.approvedAt === "number" ? map[b].approvedAt : 0;
    return ta - tb;
  });
  const dropCount = keys.length - maxEntries;
  for (let i = 0; i < dropCount; i += 1) {
    delete map[keys[i]];
  }
}
