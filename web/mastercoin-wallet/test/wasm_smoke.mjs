import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  idbAddNew,
  idbDeleteIfMatch,
  idbGet,
  idbReplaceIfMatch,
  paymentRailsCsv,
  scrubSessionSecrets,
  showBackupStep,
  wholeUnitsToAtomic,
} from "../app.js";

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
assert.equal(wholeUnitsToAtomic("90071992.54740991"), "9007199254740991");
assert.throws(() => wholeUnitsToAtomic("90071992.54740992"), /too large/);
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
assert.match(html, /id="form-remove-saved"/);
assert.match(html, /Type remove/);
assert.match(html, /recovery phrase/);

function makeClassList(initial = []) {
  const set = new Set(initial);
  return {
    add: (name) => set.add(name),
    remove: (name) => set.delete(name),
    contains: (name) => set.has(name),
    toggle: (name, force) => {
      if (force === true) set.add(name);
      else if (force === false) set.delete(name);
      else if (set.has(name)) set.delete(name);
      else set.add(name);
    },
  };
}

function makeEl(hidden = false) {
  return {
    classList: makeClassList(hidden ? ["hidden"] : []),
    textContent: "",
    hidden: false,
  };
}

const fakeDom = {
  "view-locked": makeEl(),
  "view-unlocked": makeEl(true),
  "view-backup": makeEl(true),
  "backup-box": makeEl(),
  "backup-mnemonic": makeEl(),
  "btn-lock": makeEl(),
};
globalThis.document = {
  getElementById: (id) => fakeDom[id] || null,
};

showBackupStep({ handle: 1 }, "first phrase");
assert.equal(fakeDom["backup-mnemonic"].textContent, "first phrase");
assert.equal(fakeDom["backup-box"].classList.contains("hidden"), false);
assert.equal(fakeDom["view-backup"].classList.contains("hidden"), false);
scrubSessionSecrets();
assert.equal(fakeDom["backup-mnemonic"].textContent, "");
assert.equal(fakeDom["backup-box"].classList.contains("hidden"), true);
showBackupStep({ handle: 2 }, "second phrase");
assert.equal(fakeDom["backup-mnemonic"].textContent, "second phrase");
assert.equal(fakeDom["backup-box"].classList.contains("hidden"), false);
assert.equal(fakeDom["view-backup"].classList.contains("hidden"), false);

function installFakeIndexedDB() {
  const databases = new Map();
  globalThis.indexedDB = {
    open(name) {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
      queueMicrotask(() => {
        const created = !databases.has(name);
        if (created) databases.set(name, new Map());
        const dbStores = databases.get(name);
        const db = {
          createObjectStore(storeName) {
            if (!dbStores.has(storeName)) dbStores.set(storeName, new Map());
          },
          transaction(storeName) {
            if (!dbStores.has(storeName)) dbStores.set(storeName, new Map());
            const data = dbStores.get(storeName);
            const tx = {
              error: null,
              oncomplete: null,
              onabort: null,
              onerror: null,
              aborted: false,
              abort() {
                if (this.aborted) return;
                this.aborted = true;
                queueMicrotask(() => this.onabort && this.onabort());
              },
              objectStore() {
                const finish = () => {
                  queueMicrotask(() => {
                    if (!tx.aborted && tx.oncomplete) tx.oncomplete();
                  });
                };
                return {
                  get(key) {
                    const r = { result: undefined, error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      if (tx.aborted) return;
                      r.result = data.has(key) ? data.get(key) : undefined;
                      if (r.onsuccess) r.onsuccess();
                    });
                    return r;
                  },
                  add(val, key) {
                    const r = { result: key, error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      if (tx.aborted) return;
                      if (data.has(key)) {
                        r.error = { name: "ConstraintError" };
                        tx.error = r.error;
                        tx.aborted = true;
                        if (r.onerror) r.onerror({ preventDefault() {} });
                        if (tx.onabort) tx.onabort();
                        return;
                      }
                      data.set(key, val);
                      if (r.onsuccess) r.onsuccess();
                      finish();
                    });
                    return r;
                  },
                  put(val, key) {
                    const r = { result: key, error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      if (tx.aborted) return;
                      data.set(key, val);
                      if (r.onsuccess) r.onsuccess();
                      finish();
                    });
                    return r;
                  },
                  delete(key) {
                    const r = { result: undefined, error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      if (tx.aborted) return;
                      data.delete(key);
                      if (r.onsuccess) r.onsuccess();
                      finish();
                    });
                    return r;
                  },
                };
              },
            };
            return tx;
          },
        };
        req.result = db;
        if (created && req.onupgradeneeded) req.onupgradeneeded();
        if (req.onsuccess) req.onsuccess();
      });
      return req;
    },
  };
}

installFakeIndexedDB();
const vaultKey = "mcw_base64";
const firstAdd = idbAddNew(vaultKey, "vault-a");
const secondAdd = idbAddNew(vaultKey, "vault-b");
const addResults = await Promise.allSettled([firstAdd, secondAdd]);
const winners = addResults.filter((r) => r.status === "fulfilled");
const losers = addResults.filter((r) => r.status === "rejected");
assert.equal(winners.length, 1);
assert.equal(losers.length, 1);
assert.equal(losers[0].reason.name, "ConstraintError");
const stored = await idbGet(vaultKey);
assert.ok(stored === "vault-a" || stored === "vault-b");
await assert.rejects(() => idbAddNew(vaultKey, "vault-c"), /another tab/);
assert.equal(await idbGet(vaultKey), stored);
await assert.rejects(() => idbReplaceIfMatch(vaultKey, "other-vault", "vault-d"), /changed/);
assert.equal(await idbGet(vaultKey), stored);
await idbReplaceIfMatch(vaultKey, stored, "vault-updated");
assert.equal(await idbGet(vaultKey), "vault-updated");
await assert.rejects(() => idbDeleteIfMatch(vaultKey, stored), /changed/);
assert.equal(await idbGet(vaultKey), "vault-updated");
await idbDeleteIfMatch(vaultKey, "vault-updated");
assert.equal(await idbGet(vaultKey), null);
await idbAddNew(vaultKey, "vault-after-delete");
assert.equal(await idbGet(vaultKey), "vault-after-delete");
await idbDeleteIfMatch(vaultKey, "vault-after-delete");
assert.equal(await idbGet(vaultKey), null);
for (const bad of [null, undefined, ""]) {
  await assert.rejects(() => idbReplaceIfMatch(vaultKey, bad, "V_NULL_RESURRECT"), /changed/);
  await assert.rejects(() => idbDeleteIfMatch(vaultKey, bad), /changed/);
  assert.equal(await idbGet(vaultKey), null);
}
await assert.rejects(() => idbReplaceIfMatch(vaultKey, "vault-after-delete", ""), /changed/);
assert.equal(await idbGet(vaultKey), null);
await idbAddNew(vaultKey, "vault-kept");
await assert.rejects(() => idbReplaceIfMatch(vaultKey, null, "V_NULL_RESURRECT"), /changed/);
assert.equal(await idbGet(vaultKey), "vault-kept");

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
const boatPrevTx =
  "01000000011111111111111111111111111111111111111111111111111111111111111111ffffffff0111feffffff0120a10700000000001976a9147680adec8eabcabac676be9e83854ade0bd22cdb88ac00000000";
const boatTxid = "b626a601da0f25d18e6f6651af5c324f4b0cdb1cc0606970ccf20a0803af6b4b";
const rollInspect = callStr(
  e.wasm_assess_address_exposure,
  JSON.stringify({
    address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
    spent_from: true,
    utxos: [{ txid: boatTxid, vout: 0, sats: 500000, prev_tx_hex: boatPrevTx }],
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
    utxos: [{ txid: boatTxid, vout: 0, sats: 500000, prev_tx_hex: boatPrevTx }],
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

await import("./rollover_panel.mjs");

console.log(`PASS: Mastercoin WASM live Node.js smoke test (${(bytes.length / 1024).toFixed(1)} KiB .wasm)`);

await import("./lookup_test.mjs");
