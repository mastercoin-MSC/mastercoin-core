import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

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

// 6. Rollover inspect + unsigned plan (new exports; no key material)
assert.equal(typeof e.wasm_assess_address_exposure, "function");
assert.equal(typeof e.wasm_build_rollover_plan, "function");
const rollInspect = callStr(
  e.wasm_assess_address_exposure,
  JSON.stringify({
    address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
    spent_from: true,
    utxos: [{ txid: "11".repeat(32), vout: 0, sats: 500000 }],
    properties: [{ property_id: 1, balance: 1000 }],
  })
);
assert.equal(rollInspect.pubkey_exposed, true);
assert.equal(rollInspect.legacy_p2pkh, true);
const rollPlan = callStr(
  e.wasm_build_rollover_plan,
  JSON.stringify({
    address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
    spent_from: true,
    utxos: [{ txid: "11".repeat(32), vout: 0, sats: 500000 }],
    properties: [
      { property_id: 1, balance: 1000 },
      { property_id: 31, balance: 5 },
    ],
    l1_destination: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    order: "send_all_then_btc",
  })
);
assert.deepEqual(rollPlan.order, ["send_all_ecosystem_1", "btc_sweep"]);
assert.ok(String(rollPlan.steps[0].psbt_base64).startsWith("cHNidP8"));

console.log(`PASS: Mastercoin WASM live Node.js smoke test (${(bytes.length / 1024).toFixed(1)} KiB .wasm)`);
