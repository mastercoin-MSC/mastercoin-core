import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  paymentRailsCsv,
  resolvePaymentAssetId,
  wholeUnitsToAtomic,
} from "../app.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = path.resolve(
  __dirname,
  "../../../rust/target/wasm32-unknown-unknown/release/mastercoin_wasm.wasm"
);

test("whole MSC units convert to the previous atomic default", () => {
  assert.equal(wholeUnitsToAtomic("1"), "100000000");
  assert.equal(wholeUnitsToAtomic("1.5"), "150000000");
  assert.equal(wholeUnitsToAtomic("0.00000001"), "1");
});

test("amount validation rejects unsafe or oversized fractions", () => {
  assert.throws(() => wholeUnitsToAtomic("0"), /greater than zero/);
  assert.throws(() => wholeUnitsToAtomic("1.123456789"), /decimal places/);
  assert.throws(() => wholeUnitsToAtomic("01"), /whole units/);
  assert.throws(() => wholeUnitsToAtomic("1e8"), /whole units/);
  assert.throws(() => wholeUnitsToAtomic("-1"), /whole units/);
});

test("default rails stay in the previous comma-separated order", () => {
  assert.equal(paymentRailsCsv(["sol", "btc", "arb-usdt", "xmr"]), "btc,xmr,arb-usdt,sol");
  assert.equal(resolvePaymentAssetId("1", ""), "1");
  assert.equal(resolvePaymentAssetId("1", "31"), "31");
});

test("equivalent payment inputs produce the same URI as the previous raw fields", async () => {
  const bytes = fs.readFileSync(wasmPath);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const e = instance.exports;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function callStr(fn, input) {
    const buf = encoder.encode(input);
    const ptr = e.wasm_alloc(buf.length + 1);
    const mem = new Uint8Array(e.memory.buffer);
    mem.set(buf, ptr);
    mem[ptr + buf.length] = 0;
    const out = fn(ptr);
    let end = out;
    const memOut = new Uint8Array(e.memory.buffer);
    while (memOut[end] !== 0) end++;
    const parsed = JSON.parse(decoder.decode(memOut.subarray(out, end)));
    e.wasm_free_string(out);
    e.wasm_free(ptr, buf.length + 1);
    assert.equal(parsed.ok, true, parsed.error);
    return parsed;
  }

  const created = callStr(
    e.wasm_wallet_create,
    JSON.stringify({
      passphrase: "payment-request-test",
      entropy_hex: "42".repeat(32),
      salt_hex: "11".repeat(16),
      kdf_rounds: 1000,
    })
  );

  const previous = callStr(
    e.wasm_build_payment_uri,
    JSON.stringify({
      recipient: created.address,
      asset_id: 1,
      amount_atomic: 100000000,
      rails: "btc,xmr,arb-usdt,sol",
    })
  );
  const next = callStr(
    e.wasm_build_payment_uri,
    JSON.stringify({
      recipient: created.address,
      asset_id: Number(resolvePaymentAssetId("1", "")),
      amount_atomic: Number(wholeUnitsToAtomic("1")),
      rails: paymentRailsCsv(["btc", "xmr", "arb-usdt", "sol"]),
    })
  );
  assert.equal(next.uri, previous.uri);
  e.wasm_free_string(e.wasm_wallet_lock(created.handle));
});

test("create and restore refuse to overwrite a saved wallet", () => {
  const appJs = fs.readFileSync(path.join(__dirname, "../app.js"), "utf8");
  assert.match(appJs, /Remove it from Settings before creating another/);
  assert.match(appJs, /Remove it from Settings before restoring another/);
  const createIdx = appJs.indexOf('form-create").addEventListener("submit"');
  const restoreIdx = appJs.indexOf('form-restore").addEventListener("submit"');
  const createBlock = appJs.slice(createIdx, restoreIdx);
  const restoreBlock = appJs.slice(restoreIdx, restoreIdx + 900);
  assert.ok(createBlock.includes("idbGet(MCW_KEY)"));
  assert.ok(restoreBlock.includes("idbGet(MCW_KEY)"));
  assert.ok(createBlock.indexOf("idbGet(MCW_KEY)") < createBlock.indexOf("idbSet(MCW_KEY"));
  assert.ok(restoreBlock.indexOf("idbGet(MCW_KEY)") < restoreBlock.indexOf("idbSet(MCW_KEY"));
});
