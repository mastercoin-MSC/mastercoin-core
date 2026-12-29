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

// 7. Verify Commerce UI uses signed L1 badge attestation (never spoofable bare badge_tier) and
//    keeps Order Hub secret signing keys out of autocomplete/history
assert.doesNotMatch(html, /id="cm-chk-badge"/, "spoofable bare badge_tier selector must be removed");
assert.match(html, /id="cm-chk-signed-badge"/, "signed L1 badge JSON input must be present");
assert.ok(!appJs.includes("payload.badge_tier"), "app.js must never submit bare unverified badge_tier");
assert.ok(appJs.includes("payload.signed_badge"), "app.js must submit cryptographically signed_badge");
assert.ok(appJs.includes("/api/v1/commerce/orders/confirm-funding"), "app.js must wire explicit confirm-funding endpoint");
assert.match(
  html,
  /id="oh-witness-sk"[^>]*autocomplete="off"[^>]*spellcheck="false"/,
  "witness signing key input must disable autocomplete and spellcheck"
);
assert.match(
  html,
  /id="oh-signer-sk"[^>]*autocomplete="off"[^>]*spellcheck="false"/,
  "receipt signer key input must disable autocomplete and spellcheck"
);

console.log("mastercoin-desktop UI security hardening checks: PASS");
