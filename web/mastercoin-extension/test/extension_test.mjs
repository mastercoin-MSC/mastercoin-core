import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { MastercoinWasm } from "../wasm_client.js";
import { ALLOWED_DAPP_METHODS, isValidOrigin } from "../background.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_DIR = path.resolve(__dirname, "..");
const DIST_DIR = path.join(EXT_DIR, "dist");

test("MV3 manifest enforces minimal permissions, strict CSP, and HTTPS/loopback-only matches", () => {
  const manifestPath = path.join(EXT_DIR, "manifest.json");
  const m = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  assert.equal(m.manifest_version, 3);
  assert.deepEqual(m.permissions, ["storage"]);
  assert.equal(m.host_permissions, undefined);
  assert.equal(m.background.type, "module");
  assert.equal(m.background.service_worker, "background.js");
  assert.equal(m.action.default_popup, "popup.html");

  const csp = m.content_security_policy.extension_pages;
  assert.match(csp, /'wasm-unsafe-eval'/);
  assert.doesNotMatch(csp, /'unsafe-eval'/);
  assert.doesNotMatch(csp, /https?:\/\//);

  const matches = m.content_scripts[0].matches;
  assert.ok(matches.includes("https://*/*"));
  assert.ok(!matches.includes("http://*/*"), "must not inject on arbitrary insecure HTTP");
  assert.ok(!matches.includes("<all_urls>"));
});

test("background origin validator and method allowlist fail closed", () => {
  assert.equal(isValidOrigin("https://wallet.mastercoin.org"), true);
  assert.equal(isValidOrigin("http://localhost:8787"), true);
  assert.equal(isValidOrigin("http://127.0.0.1:8787"), true);

  assert.equal(isValidOrigin("http://evil.example.com"), false);
  assert.equal(isValidOrigin("javascript:alert(1)"), false);
  assert.equal(isValidOrigin("file:///etc/passwd"), false);
  assert.equal(isValidOrigin(""), false);

  assert.equal(ALLOWED_DAPP_METHODS.has("mastercoin_connect"), true);
  assert.equal(ALLOWED_DAPP_METHODS.has("mastercoin_getAddress"), true);
  assert.equal(ALLOWED_DAPP_METHODS.has("mastercoin_exportSeed"), false);
  assert.equal(ALLOWED_DAPP_METHODS.has("mastercoin_exportMcw"), false);
});

test("live mastercoin_wasm.wasm in dist/ runs create, unlock, subaddress, and URI roundtrip", async () => {
  const wasmPath = path.join(DIST_DIR, "mastercoin_wasm.wasm");
  assert.ok(fs.existsSync(wasmPath), "Run bash web/mastercoin-extension/build.sh first");

  const bytes = fs.readFileSync(wasmPath);
  const wasm = await MastercoinWasm.loadFromBytes(bytes);

  const ver = wasm.version();
  assert.equal(ver.ok, true);

  const created = wasm.createWallet("extension-test-passphrase-123");
  assert.ok(created.address.startsWith("msc1"));
  assert.ok(created.mcw_base64.length > 40);

  const sub1 = wasm.deriveSubaddress(created.handle, 0, 1);
  const sub2 = wasm.deriveSubaddress(created.handle, 0, 2);
  assert.ok(sub1.address.startsWith("msc1"));
  assert.ok(sub2.address.startsWith("msc1"));
  assert.notEqual(sub1.address, sub2.address);
  assert.notEqual(sub1.address, created.address);

  const cls = wasm.validateAddress(sub1.address);
  assert.equal(cls.ok, true);

  const uriRes = wasm.buildPaymentUri({
    recipient: sub1.address,
    asset_id: 31,
    amount_atomic: 100000000,
    rails: "btc,xmr",
  });
  assert.ok(uriRes.uri.startsWith("mastercoin:"));

  wasm.lockWallet(created.handle);

  const unlocked = wasm.unlockMcw(created.mcw_base64, "extension-test-passphrase-123");
  assert.equal(unlocked.address, created.address);
  wasm.lockWallet(unlocked.handle);

  // Verify SHA256SUMS.txt was generated in dist/
  const sums = fs.readFileSync(path.join(DIST_DIR, "SHA256SUMS.txt"), "utf8");
  assert.match(sums, /mastercoin_wasm\.wasm/);
  assert.match(sums, /manifest\.json/);
});
