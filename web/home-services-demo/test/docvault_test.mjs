// Node tests for docvault.js against shared vectors. Run: node test/docvault_test.mjs
import { readFileSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const DV = require("../docvault.js");
const vectors = JSON.parse(readFileSync(new URL("./doc_vault_vectors.json", import.meta.url), "utf8"));
let passed = 0, failed = 0;
function check(name, cond) { if (cond) { passed++; console.log(`ok - ${name}`); } else { failed++; console.log(`FAIL - ${name}`); } }
function eq(name, a, b) { check(`${name} (got ${a})`, a === b); }

for (const v of vectors.vectors) {
  const fileBytes = new TextEncoder().encode(v.file_text);
  const fh = DV.sha256Bytes(fileBytes);
  eq(`${v.name} file_sha256`, DV.bytesToHex(fh), v.file_sha256);
  const c = DV.commitFor(fh, DV.hexToBytes(v.salt_hex), v.epoch_seq);
  eq(`${v.name} commitment`, c.commitment, v.commitment);
  eq(`${v.name} merkle_root`, c.merkle_root, v.merkle_root);
  eq(`${v.name} profile_digest`, c.profile_digest, v.profile_digest);
  eq(`${v.name} dcan_hex`, c.dcan_hex, v.dcan_hex);
  eq(`${v.name} op_return_hex`, c.op_return_hex, v.op_return_hex);
}

// Minimal raw tx builder: 1 fake input, given output scripts, locktime 0.
function buildTxHex(scripts) {
  const parts = [];
  const push = (h) => parts.push(Buffer.from(h, "hex"));
  push("02000000"); push("01");
  push("00".repeat(32) + "ffffffff" + "00" + "ffffffff");
  parts.push(Buffer.from([scripts.length]));
  for (const s of scripts) {
    const val = Buffer.alloc(8); parts.push(val);
    parts.push(Buffer.from([s.length])); parts.push(Buffer.from(s));
  }
  push("00000000");
  return Buffer.concat(parts).toString("hex");
}
const v0 = vectors.vectors[0];
const fh = DV.sha256Bytes(new TextEncoder().encode(v0.file_text));
const salt = DV.hexToBytes(v0.salt_hex);
const goodScript = DV.hexToBytes(v0.op_return_hex);
const goodTx = buildTxHex([goodScript]);
const anchor = DV.anchorFromTxHex(goodTx);
check("fixture tx contains anchor", !!anchor);
eq("MATCH", DV.verifyAnchor(anchor, fh, salt, 1), "MATCH");
eq("modified file -> MISMATCH", DV.verifyAnchor(anchor, DV.sha256Bytes(new TextEncoder().encode("tampered")), salt, 1), "MISMATCH");
eq("wrong salt -> MISMATCH", DV.verifyAnchor(anchor, fh, new Uint8Array(32).fill(7), 1), "MISMATCH");
eq("unconfirmed -> NOT CONFIRMED", DV.verifyAnchor(anchor, fh, salt, 0), "NOT CONFIRMED");
const noAnchorTx = buildTxHex([DV.hexToBytes("76a914" + "00".repeat(20) + "88ac")]);
eq("no OP_RETURN -> NOT AN ANCHOR", DV.verifyAnchor(DV.anchorFromTxHex(noAnchorTx), fh, salt, 1), "NOT AN ANCHOR");
// different profile
const otherPd = DV.profileDigest("receipt-batch/v1");
const otherDcan = DV.encodeDcan(1, 1, DV.hexToBytes(v0.merkle_root), otherPd);
const otherAnchor = DV.anchorFromScript(DV.wrapClassC(otherDcan));
eq("wrong profile -> WRONG PROFILE", DV.verifyAnchor(otherAnchor, fh, salt, 1), "WRONG PROFILE");
// truncated OP_RETURN
let truncOutcome;
try { DV.anchorFromScript(goodScript.subarray(0, 40)); truncOutcome = "NO-THROW"; }
catch { truncOutcome = "NOT AN ANCHOR"; }
eq("truncated OP_RETURN -> NOT AN ANCHOR", truncOutcome, "NOT AN ANCHOR");
// optional recorded regtest fixture
const fixturePath = new URL("./fixture_regtest_tx.json", import.meta.url);
if (existsSync(fixturePath)) {
  const fx = JSON.parse(readFileSync(fixturePath, "utf8"));
  const a = DV.anchorFromTxHex(fx.tx_hex);
  check("recorded regtest fixture verifies", !!a && DV.verifyAnchor(a, DV.hexToBytes(fx.file_sha256), DV.hexToBytes(fx.salt_hex), 1) === "MATCH");
} else {
  console.log("note - no recorded regtest fixture (fixture_regtest_tx.json absent); synthetic fixture used");
}
console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
