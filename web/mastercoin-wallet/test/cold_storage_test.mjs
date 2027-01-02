import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, "../dist");

async function loadWasm() {
  const wasmPath = path.join(distDir, "mastercoin_wasm.wasm");
  assert.ok(fs.existsSync(wasmPath), "Run bash web/mastercoin-wallet/build.sh first");
  const { instance } = await WebAssembly.instantiate(fs.readFileSync(wasmPath), {});
  const e = instance.exports;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  return {
    e,
    call(fn, obj) {
      const raw = enc.encode(JSON.stringify(obj));
      const ptr = e.wasm_alloc(raw.length + 1);
      const mem = new Uint8Array(e.memory.buffer);
      mem.set(raw, ptr);
      mem[ptr + raw.length] = 0;
      const outPtr = fn(ptr);
      e.wasm_free(ptr, raw.length + 1);
      const mem2 = new Uint8Array(e.memory.buffer);
      let end = outPtr;
      while (mem2[end] !== 0) end++;
      const parsed = JSON.parse(dec.decode(mem2.subarray(outPtr, end)));
      e.wasm_free_string(outPtr);
      return parsed;
    },
  };
}

test("Shamir 2-of-3 & 3-of-5 split/combine roundtrip and tamper/duplicate rejection", async () => {
  const { e, call } = await loadWasm();
  const secret =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const randHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

  // 3-of-5 split
  const split = call(e.wasm_backup_split_shares, {
    secret,
    threshold: 3,
    total: 5,
    random_hex: randHex,
  });
  assert.equal(split.ok, true);
  assert.equal(split.shares.length, 5);
  assert.ok(split.shares[0].startsWith("mscshare1-3-5-1-"));

  // Any 3 shares reconstruct identically
  const comb = call(e.wasm_backup_combine_shares, {
    shares: [split.shares[0], split.shares[2], split.shares[4]],
  });
  assert.equal(comb.ok, true);
  assert.equal(comb.secret, secret);

  // Fewer than 3 shares MUST fail
  const tooFew = call(e.wasm_backup_combine_shares, {
    shares: [split.shares[0], split.shares[1]],
  });
  assert.equal(tooFew.ok, false);
  assert.match(tooFew.error, /at least 3/i);

  // Tampered checksum MUST fail
  const badShare =
    split.shares[0].slice(0, -1) + (split.shares[0].endsWith("0") ? "1" : "0");
  const badChk = call(e.wasm_backup_combine_shares, {
    shares: [badShare, split.shares[1], split.shares[2]],
  });
  assert.equal(badChk.ok, false);
  assert.match(badChk.error, /checksum mismatch/i);

  // Extra consistent share in 2-of-3 succeeds; inconsistent valid-checksum share from backup B fails closed
  const secretA = "alpha beta gamma delta";
  const secretB = "ALPHA BETA GAMMA DELTA";
  const splitA = call(e.wasm_backup_split_shares, {
    secret: secretA,
    threshold: 2,
    total: 3,
    random_hex: "aa".repeat(32),
  });
  const splitB = call(e.wasm_backup_split_shares, {
    secret: secretB,
    threshold: 2,
    total: 3,
    random_hex: "bb".repeat(32),
  });
  assert.equal(splitA.ok, true);
  assert.equal(splitB.ok, true);
  const allConsistent = call(e.wasm_backup_combine_shares, {
    shares: [splitA.shares[0], splitA.shares[1], splitA.shares[2]],
  });
  assert.equal(allConsistent.ok, true);
  assert.equal(allConsistent.secret, secretA);
  const mixed = call(e.wasm_backup_combine_shares, {
    shares: [splitA.shares[0], splitA.shares[1], splitB.shares[2]],
  });
  assert.equal(mixed.ok, false);
  assert.match(mixed.error, /inconsistent/i);
});

test("Dry-run MCW1 backup verifier confirms valid backup & rejects wrong passphrase", async () => {
  const { e, call } = await loadWasm();

  const created = call(e.wasm_wallet_create, {
    passphrase: "cold-storage-test-pass-99",
    entropy_hex: "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
    salt_hex: "00112233445566778899aabbccddeeff",
  });
  assert.equal(created.ok, true);
  e.wasm_wallet_lock(created.handle);

  // Valid passphrase + matching expected address
  const verified = call(e.wasm_backup_verify_mcw, {
    mcw_base64: created.mcw_base64,
    passphrase: "cold-storage-test-pass-99",
    expected_address: created.address,
  });
  assert.equal(verified.ok, true);
  assert.equal(verified.verified, true);
  assert.equal(verified.matches_expected, true);
  assert.equal(verified.address, created.address);

  // Wrong passphrase MUST fail closed
  const wrong = call(e.wasm_backup_verify_mcw, {
    mcw_base64: created.mcw_base64,
    passphrase: "wrong-passphrase",
  });
  assert.equal(wrong.ok, false);
});
