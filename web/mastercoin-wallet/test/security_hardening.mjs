import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");
const webDir = path.join(repoRoot, "web/mastercoin-wallet");
const mobileDir = path.join(repoRoot, "mobile/mastercoin_wallet");

// 1. Cloudflare PWA _headers & build.sh packaging
const headers = fs.readFileSync(path.join(webDir, "_headers"), "utf8");
for (const required of [
  "Content-Security-Policy:",
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  "/*",
  "/lookup.html",
  "! Content-Security-Policy",
  "https://api.omniexplorer.info",
  "https://mempool.space",
  "X-Frame-Options: DENY",
  "X-Content-Type-Options: nosniff",
  "Referrer-Policy: no-referrer",
  "Cache-Control: no-store",
  "Permissions-Policy:",
  "Cross-Origin-Opener-Policy: same-origin",
  "Cross-Origin-Resource-Policy: same-origin",
]) {
  assert.ok(headers.includes(required), `_headers missing '${required}'`);
}
const buildSh = fs.readFileSync(path.join(webDir, "build.sh"), "utf8");
assert.ok(buildSh.includes("_headers"), "build.sh must copy _headers into dist/");
assert.ok(buildSh.includes("404.html"), "build.sh must copy 404.html into dist/");
const notFound = fs.readFileSync(path.join(webDir, "404.html"), "utf8");
assert.ok(notFound.includes('http-equiv="Content-Security-Policy"'));
assert.ok(notFound.includes("connect-src 'self'"), "404.html CSP must keep connect-src 'self'");
assert.ok(!notFound.includes("api.omniexplorer.info"), "404.html must not allow OmniExplorer");
assert.ok(!notFound.includes("stylesheet"), "404.html must be self-contained");
assert.ok(notFound.includes('href="/"'), "404.html must link back to /");
assert.ok(headers.includes("/lookup.html/"), "_headers must cover /lookup.html/");

// 2. PWA index.html CSP, referrer, and secret input hygiene
const html = fs.readFileSync(path.join(webDir, "index.html"), "utf8");
assert.ok(html.includes('http-equiv="Content-Security-Policy"'));
assert.ok(html.includes("connect-src 'self'"), "index.html CSP must keep connect-src 'self'");
assert.ok(!html.includes("api.omniexplorer.info"), "index.html must not allow OmniExplorer");
assert.ok(html.includes('name="referrer" content="no-referrer"'));
assert.ok(html.includes('id="restore-secret"') && html.includes('spellcheck="false"'));
assert.ok(!/<script(?![^>]*src=)/i.test(html), "index.html must not contain inline scripts");

// 3. PWA app.js XSS, zero-localStorage, DOM secret scrub, and Blob URL hygiene
const appJs = fs.readFileSync(path.join(webDir, "app.js"), "utf8");
for (const forbidden of [
  "innerHTML",
  "outerHTML",
  "document.write",
  "eval(",
  "new Function",
  "localStorage",
  "sessionStorage",
]) {
  assert.ok(!appJs.includes(forbidden), `app.js must not use '${forbidden}'`);
}
assert.ok(appJs.includes("scrubUnlockedDomAndLock"));
assert.ok(appJs.includes('addEventListener("pagehide"'));
assert.ok(appJs.includes("URL.revokeObjectURL"));

// 4. PWA Service Worker cache purge & same-origin GET scoping
const swJs = fs.readFileSync(path.join(webDir, "sw.js"), "utf8");
assert.ok(swJs.includes('addEventListener("activate"'));
assert.ok(swJs.includes("caches.delete"));
assert.ok(swJs.includes('ev.request.method !== "GET"'));
assert.ok(swJs.includes("reqUrl.origin !== self.location.origin"));
// Atomic per-build cache: precache bypasses HTTP cache, and the fetch
// handler never mutates a build cache with live network responses
// (a 404/5xx error page must not overwrite SRI/WASM-pinned assets).
assert.ok(swJs.includes('cache: "reload"'), "sw.js precache must bypass HTTP cache (one generation = one deploy)");
assert.ok(!swJs.includes(".put("), "sw.js must never put network responses into the per-build cache");
assert.ok(
  appJs.indexOf("hadController") !== -1 && appJs.indexOf("hadController") < appJs.indexOf(".register("),
  "app.js must capture hadController before register() (no first-visit reload)"
);
assert.ok(appJs.includes("pendingUpdate"), "app.js must defer SW updates while the vault is unlocked");

// 5. Android Manifest & Keystore native security invariants
const manifest = fs.readFileSync(
  path.join(mobileDir, "android/app/src/main/AndroidManifest.xml"),
  "utf8"
);
assert.ok(manifest.includes('android:allowBackup="false"'));
assert.ok(manifest.includes('android:fullBackupContent="false"'));
assert.ok(manifest.includes('android:usesCleartextTraffic="false"'));

const mainActivity = fs.readFileSync(
  path.join(mobileDir, "android/app/src/main/kotlin/org/mastercoin/mastercoin_wallet/MainActivity.kt"),
  "utf8"
);
assert.ok(mainActivity.includes("FLAG_SECURE"));
assert.ok(mainActivity.includes("allowedKeys"));
assert.ok(mainActivity.includes("updateAAD"));
assert.ok(mainActivity.includes("Arrays.fill(plainBytes, 0.toByte())"));
assert.ok(mainActivity.includes("Arrays.fill(pt, 0.toByte())"));
assert.ok(mainActivity.includes(".commit()"));
assert.ok(!mainActivity.includes("e.message"), "MainActivity must not echo raw exception messages");

// 6. iOS Keychain & app-switcher privacy invariants
const appDelegate = fs.readFileSync(
  path.join(mobileDir, "ios/Runner/AppDelegate.swift"),
  "utf8"
);
assert.ok(appDelegate.includes("kSecAttrAccessibleWhenUnlockedThisDeviceOnly"));
assert.ok(appDelegate.includes("allowedKeys"));
assert.ok(appDelegate.includes("SecItemUpdate"));
assert.ok(appDelegate.includes("errSecItemNotFound"));
assert.ok(appDelegate.includes("applicationWillResignActive"));
assert.ok(appDelegate.includes("privacyCurtain"));

// 7. Wave 6 DPRK supply-chain & memory-safety invariants:
//    WASM SHA-256 pinning, SHA-384 SRI stamping, atomic SW cache version, and WASM zeroization.
assert.ok(
  html.includes('name="mastercoin-wasm-sha256"'),
  "index.html must carry mastercoin-wasm-sha256 integrity meta tag"
);
assert.ok(buildSh.includes("sha384-"), "build.sh must stamp SHA-384 SRI into dist/index.html");
assert.ok(buildSh.includes("__WASM_SHA256__"), "build.sh must stamp pinned WASM SHA-256");
assert.ok(appJs.includes("verifyWasmIntegrity"), "app.js must verify WASM SHA-256 before instantiate");
assert.ok(appJs.includes("REQUIRED_WASM_EXPORTS"), "app.js must validate required WASM exports");
assert.ok(appJs.includes("notesLoadFailed"), "app.js must remember a failed saved-notes load");
assert.ok(
  appJs.includes("Saved private notes could not be loaded. They were left unchanged."),
  "app.js must refuse to overwrite saved notes that failed to load"
);
assert.ok(appJs.includes("requireSavedNotesWritable"), "app.js must block note writes after a failed load");
assert.ok(appJs.includes("encoded.fill(0)"), "app.js must zeroize JS secret input buffer");
assert.ok(appJs.includes("memNow.fill(0, ptr, ptr + total)"), "app.js must zeroize WASM input memory");
assert.ok(
  !appJs.includes("memNow.fill(0, ptr, end)"),
  "app.js must NOT zeroize WASM output memory before wasm_free_string (strlen-based free panics); Rust zeroizes on free"
);
assert.ok(appJs.includes("this.e.wasm_free_string(ptr)"), "app.js must free WASM output via wasm_free_string");

const distDir = path.join(webDir, "dist");
if (fs.existsSync(path.join(distDir, "index.html")) && fs.existsSync(path.join(distDir, "mastercoin_wasm.wasm"))) {
  const { createHash } = await import("node:crypto");
  const distHtml = fs.readFileSync(path.join(distDir, "index.html"), "utf8");
  const distWasm = fs.readFileSync(path.join(distDir, "mastercoin_wasm.wasm"));
  const distCss = fs.readFileSync(path.join(distDir, "styles.css"));
  const distApp = fs.readFileSync(path.join(distDir, "app.js"));
  const distSw = fs.readFileSync(path.join(distDir, "sw.js"), "utf8");

  const expectedWasmHex = createHash("sha256").update(distWasm).digest("hex");
  const expectedCssSri = "sha384-" + createHash("sha384").update(distCss).digest("base64");
  const expectedAppSri = "sha384-" + createHash("sha384").update(distApp).digest("base64");

  assert.ok(!distHtml.includes("__WASM_SHA256__"), "dist/index.html must replace __WASM_SHA256__");
  assert.ok(
    distHtml.includes(`name="mastercoin-wasm-sha256" content="${expectedWasmHex}"`),
    "dist/index.html pinned WASM SHA-256 must match dist/mastercoin_wasm.wasm"
  );
  assert.ok(
    distHtml.includes(`integrity="${expectedCssSri}"`),
    "dist/index.html styles.css SRI must match dist/styles.css"
  );
  assert.ok(
    distHtml.includes(`integrity="${expectedAppSri}"`),
    "dist/index.html app.js SRI must match dist/app.js"
  );
  // Non-vacuous: dist must carry the per-build content-addressed name
  // and must not keep whatever CACHE name the source sw.js declares.
  const sourceCache = swJs.match(/const CACHE = "([^"]+)";/)?.[1];
  assert.ok(sourceCache, "sw.js must declare const CACHE");
  assert.ok(
    /const CACHE = "mastercoin-pwa-[0-9a-f]{12}";/.test(distSw),
    "dist/sw.js must stamp per-build atomic cache name mastercoin-pwa-<12 hex>"
  );
  assert.ok(
    !distSw.includes(`"${sourceCache}"`),
    "dist/sw.js must not keep the unstamped source CACHE name"
  );
}

console.log("PASS: Mobile (Android/iOS) & Cloudflare PWA security hardening audit checks passed.");
