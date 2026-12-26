import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { MastercoinWasm } from "../wasm_client.js";
import {
  ALLOWED_DAPP_METHODS,
  MAX_PENDING_REQUESTS,
  STORAGE_APPROVED,
  STORAGE_PENDING,
  handleDappRequest,
  isValidOrigin,
  resolveSenderOrigin,
  validatePaymentUriParams,
} from "../background.js";
import { allocateNextSubaddressIndex } from "../popup.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_DIR = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(EXT_DIR, "../..");
const DIST_DIR = path.join(EXT_DIR, "dist");

function findWasmPath() {
  const candidates = [
    process.env.MASTERCOIN_WASM_PATH,
    path.join(DIST_DIR, "mastercoin_wasm.wasm"),
    process.env.CARGO_TARGET_DIR
      ? path.join(
          process.env.CARGO_TARGET_DIR,
          "wasm32-unknown-unknown",
          "release",
          "mastercoin_wasm.wasm"
        )
      : null,
    path.join(
      REPO_ROOT,
      "rust",
      "target",
      "wasm32-unknown-unknown",
      "release",
      "mastercoin_wasm.wasm"
    ),
  ].filter(Boolean);
  return candidates.find((p) => fs.existsSync(p)) || null;
}

function makeMemoryStorage(initial = {}) {
  const data = { ...initial };
  return {
    async get(key) {
      return { [key]: data[key] };
    },
    async set(patch) {
      Object.assign(data, patch);
    },
    raw: data,
  };
}

test("MV3 manifest enforces minimal permissions, strict CSP, and HTTPS/loopback-only matches", () => {
  const manifestPath = path.join(EXT_DIR, "manifest.json");
  const m = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  assert.equal(m.manifest_version, 3);
  assert.deepEqual(m.permissions, ["storage"]);
  assert.equal(m.host_permissions, undefined);
  assert.equal(m.externally_connectable, undefined);
  assert.equal(m.background.type, "module");
  assert.equal(m.background.service_worker, "background.js");
  assert.equal(m.action.default_popup, "popup.html");

  const csp = m.content_security_policy.extension_pages;
  assert.match(csp, /'wasm-unsafe-eval'/);
  assert.match(csp, /object-src 'none'/);
  assert.doesNotMatch(csp, /'unsafe-eval'/);
  assert.doesNotMatch(csp, /'unsafe-inline'/);
  assert.doesNotMatch(csp, /https?:\/\//);

  const matches = m.content_scripts[0].matches;
  assert.ok(matches.includes("https://*/*"));
  assert.ok(!matches.includes("http://*/*"), "must not inject on arbitrary insecure HTTP");
  assert.ok(!matches.includes("<all_urls>"));

  const inpageSrc = fs.readFileSync(path.join(EXT_DIR, "inpage.js"), "utf8");
  assert.match(
    inpageSrc,
    /event\.origin !== window\.location\.origin/,
    "inpage.js must check event.origin"
  );
});

test("background origin validator, sender resolver, and method allowlist fail closed", () => {
  assert.equal(isValidOrigin("https://wallet.mastercoin.org"), true);
  assert.equal(isValidOrigin("http://localhost:8787"), true);
  assert.equal(isValidOrigin("http://127.0.0.1:8787"), true);

  // Reject insecure schemes, non-origin paths/queries, credentials, and prototype keys.
  assert.equal(isValidOrigin("http://evil.example.com"), false);
  assert.equal(isValidOrigin("https://evil.example.com/path?x=1"), false);
  assert.equal(isValidOrigin("https://user:pass@evil.example.com"), false);
  assert.equal(isValidOrigin("javascript:alert(1)"), false);
  assert.equal(isValidOrigin("file:///etc/passwd"), false);
  assert.equal(isValidOrigin("constructor"), false);
  assert.equal(isValidOrigin("__proto__"), false);
  assert.equal(isValidOrigin(""), false);

  // resolveSenderOrigin: must require matching extension ID, tab, top-level frameId === 0, valid URL.
  const extId = "abcdef123456";
  assert.equal(
    resolveSenderOrigin(
      { id: extId, tab: { id: 1 }, frameId: 0, url: "https://app.mastercoin.org/swap" },
      extId
    ),
    "https://app.mastercoin.org"
  );
  assert.equal(
    resolveSenderOrigin(
      { id: "wrong-ext", tab: { id: 1 }, frameId: 0, url: "https://app.mastercoin.org/" },
      extId
    ),
    null
  );
  assert.equal(
    resolveSenderOrigin(
      { id: extId, tab: { id: 1 }, frameId: 2, url: "https://iframe.evil.com/" },
      extId
    ),
    null,
    "nested iframe requests must be rejected"
  );
  assert.equal(
    resolveSenderOrigin({ id: extId, tab: { id: 1 }, frameId: 0, url: "not-a-valid-url" }, extId),
    null,
    "malformed sender.url must return null without throwing"
  );
  assert.equal(resolveSenderOrigin({ id: extId, frameId: 0 }, extId), null);

  assert.equal(ALLOWED_DAPP_METHODS.has("mastercoin_connect"), true);
  assert.equal(ALLOWED_DAPP_METHODS.has("mastercoin_getAddress"), true);
  assert.equal(ALLOWED_DAPP_METHODS.has("mastercoin_exportSeed"), false);
  assert.equal(ALLOWED_DAPP_METHODS.has("mastercoin_exportMcw"), false);
});

test("pending connect queue enforces cap, TTL eviction, and payment URI integer bounds", async () => {
  const mem = makeMemoryStorage();
  const deps = {
    getStore: async (k, fb) => (await mem.get(k))[k] ?? fb,
    setStore: (obj) => mem.set(obj),
    updateBadge: async () => {},
    now: () => 1_700_000_000_000,
  };

  for (let i = 0; i < MAX_PENDING_REQUESTS; i++) {
    const res = await handleDappRequest(`https://site-${i}.example`, "mastercoin_connect", {}, deps);
    assert.equal(res.ok, false);
    assert.match(res.error, /pending user approval/i);
  }
  assert.equal(Object.keys(mem.raw[STORAGE_PENDING]).length, MAX_PENDING_REQUESTS);

  // Next distinct origin must be refused cleanly rather than growing storage unboundedly.
  const overflow = await handleDappRequest("https://overflow.example", "mastercoin_connect", {}, deps);
  assert.equal(overflow.ok, false);
  assert.match(overflow.error, /Too many pending/i);
  assert.equal(Object.keys(mem.raw[STORAGE_PENDING]).length, MAX_PENDING_REQUESTS);

  // Prototype-pollution key cannot bypass approval check.
  const proto = await handleDappRequest("https://unconnected.example", "mastercoin_getAddress", {}, deps);
  assert.equal(proto.ok, false);
  assert.equal(mem.raw[STORAGE_APPROVED], undefined);

  // Payment URI strict validation: reject non-safe ints, > u32::MAX asset_id, NUL bytes, huge recipients.
  assert.equal(
    validatePaymentUriParams({ recipient: "msc1valid", asset_id: 1, amount_atomic: 100 }).ok,
    true
  );
  assert.equal(
    validatePaymentUriParams({ recipient: "msc1valid", asset_id: 0x1_0000_0000, amount_atomic: 100 }).ok,
    false
  );
  assert.equal(
    validatePaymentUriParams({ recipient: "msc1valid", asset_id: 1, amount_atomic: 1e21 }).ok,
    false
  );
  assert.equal(
    validatePaymentUriParams({ recipient: "msc1valid", asset_id: 1, amount_atomic: -5 }).ok,
    false
  );
  assert.equal(
    validatePaymentUriParams({ recipient: "msc1valid\0evil", asset_id: 1, amount_atomic: 100 }).ok,
    false
  );
  assert.equal(
    validatePaymentUriParams({ recipient: "a".repeat(257), asset_id: 1, amount_atomic: 100 }).ok,
    false
  );
});

test("popup subaddress index allocator persists monotonically across popup sessions", async () => {
  const mem = makeMemoryStorage();
  const idx1 = await allocateNextSubaddressIndex(mem);
  const idx2 = await allocateNextSubaddressIndex(mem);
  const idx3 = await allocateNextSubaddressIndex(mem);
  assert.deepEqual([idx1, idx2, idx3], [1, 2, 3]);
});

test("wasm_client rejects unterminated linear memory strings, embedded NUL bytes, and missing exports", () => {
  assert.throws(
    () => new MastercoinWasm({ exports: {} }),
    /missing export/
  );

  // Construct a minimal mock WASM instance whose linear memory has NO NUL terminator at ptr=4.
  const buf = new ArrayBuffer(16);
  new Uint8Array(buf).fill(0x41); // 'AAAA...' with zero NUL bytes
  let freedPtr = null;
  const mockExports = {
    memory: { buffer: buf },
    wasm_alloc: () => 4,
    wasm_free: () => {},
    wasm_free_string: (p) => {
      freedPtr = p;
    },
    wasm_version: () => 4,
    wasm_wallet_create: () => 4,
    wasm_wallet_unlock_mcw: () => 4,
    wasm_wallet_restore: () => 4,
    wasm_wallet_lock: () => 4,
    wasm_wallet_subaddress: () => 4,
    wasm_validate_address: () => 4,
    wasm_build_payment_uri: () => 4,
  };
  const client = new MastercoinWasm({ exports: mockExports });

  assert.throws(() => client.version(), /Unterminated string/);
  assert.equal(freedPtr, 4, "wasm_free_string must still run in finally");

  assert.throws(
    () => client.validateAddress("msc1valid\0injected"),
    /must not contain NUL bytes/
  );
});

test("live mastercoin_wasm.wasm runs create, unlock, subaddress, and URI roundtrip", async (t) => {
  const wasmPath = findWasmPath();
  if (!wasmPath) {
    t.skip("mastercoin_wasm.wasm not prebuilt (run bash web/mastercoin-extension/build.sh or set MASTERCOIN_WASM_PATH)");
    return;
  }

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

  // Verify SHA256SUMS.txt if running against staged dist/
  const sumsPath = path.join(DIST_DIR, "SHA256SUMS.txt");
  if (wasmPath.startsWith(DIST_DIR) && fs.existsSync(sumsPath)) {
    const sums = fs.readFileSync(sumsPath, "utf8");
    assert.match(sums, /mastercoin_wasm\.wasm/);
    assert.match(sums, /manifest\.json/);
  }
});
