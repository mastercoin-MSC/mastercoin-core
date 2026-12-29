import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { paymentRailsCsv, wholeUnitsToAtomic } from "../app.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = path.resolve(
  __dirname,
  "../../../rust/target/wasm32-unknown-unknown/release/mastercoin_wasm.wasm"
);

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const bytes = fs.readFileSync(wasmPath);
const { instance } = await WebAssembly.instantiate(bytes, {});
const e = instance.exports;

function readAndFree(ptr) {
  assert.ok(ptr !== 0, "WASM returned null pointer");
  try {
    const mem = new Uint8Array(e.memory.buffer);
    let end = ptr;
    while (mem[end] !== 0) end++;
    const parsed = JSON.parse(decoder.decode(mem.subarray(ptr, end)));
    assert.equal(parsed.ok, true, `WASM error: ${parsed.error}`);
    return parsed;
  } finally {
    e.wasm_free_string(ptr);
  }
}

function callStr(fn, input) {
  const buf = encoder.encode(input);
  const total = buf.length + 1;
  const ptr = e.wasm_alloc(total);
  assert.ok(ptr !== 0);
  try {
    const mem = new Uint8Array(e.memory.buffer);
    mem.set(buf, ptr);
    mem[ptr + buf.length] = 0;
    return readAndFree(fn(ptr));
  } finally {
    e.wasm_free(ptr, total);
  }
}

// 0. Regression: a host that zeroes the returned string BEFORE calling
// wasm_free_string (the old app.js _readAndFree behaviour) must not panic
// the allocator — the free path must not depend on strlen of the buffer.
{
  const ptr = e.wasm_version();
  assert.ok(ptr !== 0);
  const mem = new Uint8Array(e.memory.buffer);
  let end = ptr;
  while (mem[end] !== 0) end++;
  mem.fill(0, ptr, end);
  e.wasm_free_string(ptr); // would abort with RuntimeError before the fix
}

// 1. Version
const ver = readAndFree(e.wasm_version());
assert.equal(ver.abi_version, 1);
assert.equal(ver.target, "wasm32");

// 2. Create wallet with 32-byte CSPRNG entropy + 16-byte salt
const created = callStr(
  e.wasm_wallet_create,
  JSON.stringify({
    passphrase: "wasm-node-smoke-pass",
    entropy_hex: "42".repeat(32),
    salt_hex: "11".repeat(16),
    kdf_rounds: 1000,
  })
);
assert.ok(created.address.startsWith("msc1"));
assert.equal(created.mnemonic.split(" ").length, 24);
assert.ok(created.mcw_base64.startsWith("TUNXMQ"));

// 3. Derive PQ subaddress + classify
const sub = readAndFree(e.wasm_wallet_subaddress(created.handle, 0, 1));
assert.ok(sub.address.startsWith("msc1"));
assert.notEqual(sub.address, created.address);
const cls = callStr(e.wasm_validate_address, sub.address);
assert.equal(cls.kind, "shielded_subaddress_v2");
assert.equal(cls.quantum_safe, true);

// 4. Build Universal Payment URI
const uriRes = callStr(
  e.wasm_build_payment_uri,
  JSON.stringify({
    recipient: created.address,
    asset_id: 31,
    amount_atomic: 100000000,
    rails: "btc,xmr,arb-usdt",
  })
);
assert.ok(uriRes.uri.startsWith("mastercoin:msc1"));

// 4b. Payment-request helpers: MSC units, rails, URI identity, overwrite guard
assert.equal(wholeUnitsToAtomic("1"), "100000000");
assert.equal(wholeUnitsToAtomic("1.5"), "150000000");
assert.equal(wholeUnitsToAtomic("0.00000001"), "1");
assert.equal(wholeUnitsToAtomic(".5"), "50000000");
assert.throws(() => wholeUnitsToAtomic("0"), /greater than zero/);
assert.throws(() => wholeUnitsToAtomic(".0"), /greater than zero/);
assert.throws(() => wholeUnitsToAtomic("1.123456789"), /decimal places/);
assert.throws(() => wholeUnitsToAtomic("01"), /whole units/);
assert.throws(() => wholeUnitsToAtomic("1e8"), /whole units/);
assert.throws(() => wholeUnitsToAtomic("-1"), /whole units/);
assert.equal(paymentRailsCsv(["sol", "btc", "arb-usdt", "xmr"]), "btc,xmr,arb-usdt,sol");
assert.throws(() => paymentRailsCsv([]), /at least one payment method/);

const previousUri = callStr(
  e.wasm_build_payment_uri,
  JSON.stringify({
    recipient: created.address,
    asset_id: 1,
    amount_atomic: 100000000,
    rails: "btc,xmr,arb-usdt,sol",
  })
);
const nextUri = callStr(
  e.wasm_build_payment_uri,
  JSON.stringify({
    recipient: created.address,
    asset_id: 1,
    amount_atomic: Number(wholeUnitsToAtomic("1")),
    rails: paymentRailsCsv(["btc", "xmr", "arb-usdt", "sol"]),
  })
);
assert.equal(nextUri.uri, previousUri.uri);

const appJs = fs.readFileSync(path.join(__dirname, "../app.js"), "utf8");
const html = fs.readFileSync(path.join(__dirname, "../index.html"), "utf8");
assert.match(html, /Amount \(MSC\)/);
assert.equal(html.includes("uri-asset-select"), false);
assert.equal(html.includes("uri-asset-custom"), false);
assert.equal(appJs.includes("resolvePaymentAssetId"), false);
assert.match(appJs, /A wallet was just saved in another tab\. Reload this page to unlock it\./);
assert.match(appJs, /clearPaymentLink\(\)/);
const createIdx = appJs.indexOf('form-create").addEventListener("submit"');
const restoreIdx = appJs.indexOf('form-restore").addEventListener("submit"');
const createBlock = appJs.slice(createIdx, restoreIdx);
const restoreBlock = appJs.slice(restoreIdx, restoreIdx + 900);
assert.ok(createBlock.includes("idbGet(MCW_KEY)"));
assert.ok(restoreBlock.includes("idbGet(MCW_KEY)"));
assert.ok(createBlock.indexOf("idbGet(MCW_KEY)") < createBlock.indexOf("idbSet(MCW_KEY"));
assert.ok(restoreBlock.indexOf("idbGet(MCW_KEY)") < restoreBlock.indexOf("idbSet(MCW_KEY"));
assert.ok(createBlock.includes("A wallet was just saved in another tab. Reload this page to unlock it."));
assert.ok(restoreBlock.includes("A wallet was just saved in another tab. Reload this page to unlock it."));

// 5. Lock, unlock from MCW1, and restore from 24-word BIP-39 mnemonic
const locked = readAndFree(e.wasm_wallet_lock(created.handle));
assert.equal(locked.locked, true);

const unlocked = callStr(
  e.wasm_wallet_unlock_mcw,
  JSON.stringify({ mcw_base64: created.mcw_base64, passphrase: "wasm-node-smoke-pass" })
);
assert.equal(unlocked.address, created.address);
readAndFree(e.wasm_wallet_lock(unlocked.handle));

const restored = callStr(
  e.wasm_wallet_restore,
  JSON.stringify({
    mnemonic: created.mnemonic,
    passphrase: "new-wasm-passphrase",
    salt_hex: "22".repeat(16),
    kdf_rounds: 1000,
  })
);
assert.equal(restored.address, created.address);
readAndFree(e.wasm_wallet_lock(restored.handle));

console.log(`PASS: Mastercoin WASM live Node.js smoke test (${(bytes.length / 1024).toFixed(1)} KiB .wasm)`);
