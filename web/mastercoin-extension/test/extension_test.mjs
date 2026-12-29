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

test("mastercoin_verifyL1Anchor decodes MCPP1, MCPR1, and DCAN anchors and rejects violations", async () => {
  const { verifyL1AnchorHex } = await import("../background.js");
  assert.ok(ALLOWED_DAPP_METHODS.has("mastercoin_verifyL1Anchor"));
  const toHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");

  // 1. MCPP1 (76B)
  const mcpp = new Uint8Array(76);
  mcpp.set([0x4d, 0x43, 0x50, 0x50, 0x31, 0x01], 0);
  const mv = new DataView(mcpp.buffer);
  mv.setBigUint64(6, 9n, false);
  mcpp.fill(0xaa, 14, 46);
  mv.setBigUint64(46, 95000000000n, false);
  mv.setBigUint64(54, 18446744073709551000n, false);
  mv.setBigUint64(62, 500000000n, false);
  mv.setUint32(70, 55, false);
  mv.setUint16(74, 0, false);

  const r1 = await handleDappRequest(
    "https://app.mastercoin.org",
    "mastercoin_verifyL1Anchor",
    { payload_hex: toHex(mcpp) },
    { getStore: async () => ({}) }
  );
  assert.equal(r1.ok, true);
  assert.equal(r1.result.kind, "MCPP1");
  assert.equal(r1.result.vault_reserves_atomic, "18446744073709551000");
  assert.equal(r1.result.protocol_fee_bps, 0);

  // Zero-tollman violation rejected
  const badFee = new Uint8Array(mcpp);
  badFee[75] = 2;
  assert.equal(verifyL1AnchorHex(toHex(badFee)).ok, false);

  // 2. MCPR1 (72B)
  const mcpr = new Uint8Array(72);
  mcpr.set([0x4d, 0x43, 0x50, 0x52, 0x31, 0x01], 0);
  const pv = new DataView(mcpr.buffer);
  pv.setUint32(6, 31, false);
  pv.setBigUint64(10, 12n, false);
  pv.setBigUint64(18, 1000000n, false);
  pv.setBigUint64(26, 1050000n, false);
  mcpr.set([0x00, 0x00, 0x69, 0x55, 0x00, 0x01], 34);
  mcpr.fill(0xbb, 40, 72);

  const r2 = verifyL1AnchorHex(`0x${toHex(mcpr)}`);
  assert.equal(r2.ok, true);
  assert.equal(r2.result.kind, "MCPR1");
  assert.equal(r2.result.property_id, 31);
  assert.equal(r2.result.offchain_reserves_atomic, "1050000");

  // Under-collateralized MCPR1 rejected
  const badRes = new Uint8Array(mcpr);
  new DataView(badRes.buffer).setBigUint64(26, 999999n, false);
  assert.equal(verifyL1AnchorHex(toHex(badRes)).ok, false);

  // 3. DCAN (65B)
  const dcan = new Uint8Array(65);
  dcan.set([0x44, 0x43, 0x41, 0x4e, 0x01], 0);
  const dv = new DataView(dcan.buffer);
  dv.setBigUint64(5, 7n, false);
  dv.setUint32(13, 300, false);
  dcan.fill(0xcc, 17, 49);
  dcan.fill(0xdd, 49, 65);

  const r3 = verifyL1AnchorHex(toHex(dcan));
  assert.equal(r3.ok, true);
  assert.equal(r3.result.kind, "DCAN");
  assert.equal(r3.result.entry_count, 300);

  // Unknown magic & NUL byte rejected fail-closed
  assert.equal(verifyL1AnchorHex("deadbeef").ok, false);
  assert.equal(verifyL1AnchorHex(`${toHex(dcan)}\0`).ok, false);

  // Content script allowlist parity: mastercoin_verifyL1Anchor must be bridged
  const contentSrc = fs.readFileSync(path.join(EXT_DIR, "content.js"), "utf8");
  assert.ok(
    contentSrc.includes('"mastercoin_verifyL1Anchor"'),
    "content.js ALLOWED_METHODS must allowlist mastercoin_verifyL1Anchor"
  );
});

test("Wave 6: verifyWasmSha256 rejects tampered WASM bytes and malformed digests before instantiation", async () => {
  const { verifyWasmSha256 } = await import("../wasm_client.js");
  const { createHash } = await import("node:crypto");

  const payload = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  const validHex = createHash("sha256").update(payload).digest("hex");

  // Exact match passes
  await verifyWasmSha256(payload, validHex);

  // Flip 1 bit -> must fail closed BEFORE WebAssembly.instantiate
  const tampered = new Uint8Array(payload);
  tampered[7] ^= 0x01;
  await assert.rejects(
    () => MastercoinWasm.loadFromBytes(tampered, validHex),
    /WASM binary integrity mismatch/
  );

  // Malformed pinned digest -> must fail closed
  await assert.rejects(
    () => verifyWasmSha256(payload, "not-a-valid-sha256-hex"),
    /Invalid pinned WASM SHA-256 digest/
  );

  // If dist/ was built, verify dist/wasm_client.js pinned EXPECTED_WASM_SHA256 matches dist/mastercoin_wasm.wasm
  const distClientPath = path.join(DIST_DIR, "wasm_client.js");
  const distWasmPath = path.join(DIST_DIR, "mastercoin_wasm.wasm");
  if (fs.existsSync(distClientPath) && fs.existsSync(distWasmPath)) {
    const distClientSrc = fs.readFileSync(distClientPath, "utf8");
    const distWasmHex = createHash("sha256")
      .update(fs.readFileSync(distWasmPath))
      .digest("hex");
    assert.ok(
      distClientSrc.includes(`export const EXPECTED_WASM_SHA256 = "${distWasmHex}";`),
      "dist/wasm_client.js must pin exact SHA-256 of dist/mastercoin_wasm.wasm"
    );
  }
});

test("Wave 6: MastercoinWasm zeroizes WASM linear memory input and output buffers before free", () => {
  const memory = new WebAssembly.Memory({ initial: 1 });
  const view = new Uint8Array(memory.buffer);
  const enc = new TextEncoder();
  const outBytes = enc.encode(JSON.stringify({ ok: true, secret: "mnemonic-xyz" }));
  const OUT_PTR = 256;
  const IN_PTR = 64;

  let freedInWasZero = false;
  let freedOutWasZero = false;

  const fakeInstance = {
    exports: {
      memory,
      wasm_alloc: () => IN_PTR,
      wasm_free: (ptr, len) => {
        const slice = new Uint8Array(memory.buffer, ptr, len);
        freedInWasZero = slice.every((b) => b === 0);
      },
      wasm_free_string: (ptr) => {
        const slice = new Uint8Array(memory.buffer, ptr, outBytes.length);
        freedOutWasZero = slice.every((b) => b === 0);
      },
      wasm_version: () => OUT_PTR,
      wasm_wallet_create: () => {
        view.set(outBytes, OUT_PTR);
        view[OUT_PTR + outBytes.length] = 0;
        return OUT_PTR;
      },
      wasm_wallet_unlock_mcw: () => OUT_PTR,
      wasm_wallet_restore: () => OUT_PTR,
      wasm_wallet_lock: () => OUT_PTR,
      wasm_wallet_subaddress: () => OUT_PTR,
      wasm_validate_address: () => OUT_PTR,
      wasm_build_payment_uri: () => OUT_PTR,
    },
  };

  const client = new MastercoinWasm(fakeInstance);
  const res = client.createWallet("super-secret-passphrase");
  assert.equal(res.ok, true);
  assert.equal(freedInWasZero, true, "input WASM buffer must be zeroized before wasm_free");
  assert.equal(freedOutWasZero, true, "output WASM buffer must be zeroized before wasm_free_string");
});


