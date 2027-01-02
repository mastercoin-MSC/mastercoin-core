import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dir = path.dirname(fileURLToPath(import.meta.url));
const html = fs.readFileSync(path.join(dir, "index.html"), "utf8");
const appJs = fs.readFileSync(path.join(dir, "app.js"), "utf8");

// 1. Strict CSP + Referrer-Policy + secret input hygiene in index.html
assert.match(html, /http-equiv="Content-Security-Policy"/, "missing CSP meta tag");
assert.match(html, /script-src 'self'/, "CSP must restrict script-src to 'self'");
assert.match(html, /object-src 'none'/, "CSP must forbid plugins/objects");
assert.match(html, /connect-src 'self'/, "CSP must restrict connect-src to 'self'");
assert.match(html, /name="referrer"\s+content="no-referrer"/, "missing no-referrer meta");
assert.doesNotMatch(html, /autocomplete="(?:current|new)-password"/, "passphrase inputs must use autocomplete=off");
assert.match(
  html,
  /id="onb-import-code"[^>]*autocomplete="off"[^>]*spellcheck="false"/,
  "mnemonic import textarea must disable autocomplete and spellcheck"
);

// 2. Zero XSS sinks and zero floating-point parseFloat() amount parsing in app.js
for (const forbidden of [
  "innerHTML",
  "outerHTML",
  "insertAdjacentHTML",
  "document.write",
  "eval(",
  "new Function",
  "parseFloat(",
]) {
  assert.ok(!appJs.includes(forbidden), `forbidden pattern found in app.js: ${forbidden}`);
}

// 3. Recovery-secret clipboard auto-clear & full secret scrub on modal close / wallet lock
assert.ok(appJs.includes("SECRET_CLIPBOARD_CLEAR_MS = 60000"), "missing 60s secret clipboard clear timeout");
assert.ok(appJs.includes("copySecretWithAutoClear(modalSeedCache)"), "modal seed copy must auto-clear clipboard");
assert.ok(appJs.includes("copySecretWithAutoClear(freshRecoveryCode)"), "onboarding seed copy must auto-clear clipboard");
assert.ok(appJs.includes("copySecretWithAutoClear(revealedRecoveryCode)"), "shielded backup seed copy must auto-clear clipboard");
assert.ok(appJs.includes("clearAllRevealedSecrets()"), "wallet lock must scrub all revealed secrets and DOM nodes");
assert.match(
  appJs,
  /function closeBackupModal\(\)\s*\{\s*modalSeedCache = "";/,
  "closeBackupModal must wipe modalSeedCache"
);

// 4. Verify no localStorage secret persistence (only explicit non-secret UI preferences)
const lsKeys = [...appJs.matchAll(/localStorage\.setItem\(\s*"([^"]+)"/g)].map((m) => m[1]);
assert.deepEqual(
  lsKeys.sort(),
  [
    "mastercoin-desktop-backup-banner-dismissed",
    "mastercoin-desktop-mode",
    "mastercoin-desktop-privacy-mask",
    "mastercoin-desktop-theme",
  ],
  `unexpected localStorage keys: ${lsKeys.join(", ")}`
);

// 5. Verify native Desktop UX polish (Command Palette, Privacy Mask, Theme, Pending URI loader, Clipboard Countdown)
assert.match(html, /id="cmdk-modal"/, "missing Command Palette modal");
assert.match(html, /id="uri-modal"/, "missing Payment Link modal");
assert.match(html, /id="shortcuts-modal"/, "missing Keyboard Shortcuts modal");
assert.match(html, /id="clipboard-countdown-pill"/, "missing clipboard auto-clear countdown pill");
assert.ok(appJs.includes("/api/v1/platform"), "missing platform capability probe");
assert.ok(appJs.includes("/api/v1/ui/pending-uri"), "missing pending launch URI consumer");
assert.ok(appJs.includes("startClipboardCountdown("), "copySecretWithAutoClear must drive visible countdown");

// 6. Canonical StarkPrivate URIs must not be prefilled into Hybrid-PQ Send Studio
assert.ok(appJs.includes("isCanonicalStarkPrivate("), "missing canonical StarkPrivate detector");
assert.ok(appJs.includes('d.recipient_kind === "stark_private"'), "incoming StarkPrivate URIs must be refused");
assert.ok(appJs.includes("low.startsWith(\"smsc1\")"), "Signet smsc1 must be treated as a shielded destination");
assert.ok(
  appJs.includes("Canonical unified StarkPrivate recipients are not supported by Hybrid-PQ Send Studio."),
  "Send Studio must refuse StarkPrivate recipients"
);
assert.ok(
  html.includes("msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6"),
  "Easy Exchange default destination must be a canonical unified StarkPrivate address"
);
assert.ok(!html.includes("mscp1qqqq"), "Easy Exchange must not default to retired mscp1 prefixes");

// 7. Cross-Chain Swap Studio DOM controls and authenticated API routes
for (const id of [
  "ex-maker-endpoints",
  "btn-ex-inspect-maker",
  "ex-live-maker-status",
  "swap-preflight-card",
  "btn-swap-preflight",
  "btn-swap-preflight-download",
  "swap-preflight-verdict",
  "swap-preflight-checks",
  "swap-recovery-card",
  "btn-swap-recovery-refresh",
  "swap-active-list",
]) {
  assert.ok(html.includes(`id="${id}"`), `missing Swap Studio element #${id}`);
}
for (const route of [
  "/api/v1/swap/maker-quote",
  "/api/v1/swap/preflight",
  "/api/v1/swap/recovery-health",
  "/api/v1/swap/list",
]) {
  assert.ok(appJs.includes(route), `missing Swap Studio route wiring: ${route}`);
}

// 8. refreshSwapRecoveryAndList must be sequential & fail-closed (never Promise.all)
const fnStart = appJs.indexOf("async function refreshSwapRecoveryAndList()");
assert.ok(fnStart >= 0, "missing refreshSwapRecoveryAndList()");
const fnEnd = appJs.indexOf('if ($("btn-swap-recovery-refresh"))', fnStart);
assert.ok(fnEnd > fnStart, "could not bound refreshSwapRecoveryAndList()");
const refreshFn = appJs.slice(fnStart, fnEnd);
assert.ok(!refreshFn.includes("Promise.all"), "refreshSwapRecoveryAndList must not use Promise.all");
const healthCallIdx = refreshFn.indexOf('await api("GET", "/api/v1/swap/recovery-health")');
const listCallIdx = refreshFn.indexOf('await api("GET", "/api/v1/swap/list")');
assert.ok(healthCallIdx >= 0, "refreshSwapRecoveryAndList must await recovery-health");
assert.ok(listCallIdx > healthCallIdx, "refreshSwapRecoveryAndList must await recovery-health BEFORE /api/v1/swap/list");
assert.ok(
  refreshFn.includes('typeof h.journal_perms_ok === "boolean"'),
  "refreshSwapRecoveryAndList must render health badges/warnings even on HTTP 403"
);
const gateSlice = refreshFn.slice(healthCallIdx, listCallIdx);
assert.ok(gateSlice.includes("!h.journal_refused"), "list call must be gated on !h.journal_refused");
assert.ok(gateSlice.includes("h.journal_perms_ok"), "list call must be gated on h.journal_perms_ok");
assert.ok(gateSlice.includes("hRes.ok"), "list call must be gated on hRes.ok");
assert.ok(gateSlice.includes("return;"), "list call must return early when recovery-health fails closed");
assert.ok(gateSlice.includes("listEl.textContent ="), "refusal notice must be rendered via textContent");

console.log("mastercoin-desktop UI security hardening checks: PASS");
