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
// --- Regression: actual Signet API shape (contrib/signet-verifier/verifier.py) ---
// outputs: {n, value_sats, type, address, scriptpubkey};
// mastercoin.omni_class_c_payloads: {vout, class, payload} objects, payload
// starting with the 4-byte version/type header (0000 00c8 for DCAN).
const apiPayloadHex = "000000c8" + v0.dcan_hex;
function actualApiTx(outputs, payloads) {
  return {
    txid: "00".repeat(32), confirmations: 1,
    outputs,
    mastercoin: { omni_class_c_payloads: payloads },
  };
}
const p2wpkhScript = "0014" + "11".repeat(20);
const actualGood = actualApiTx(
  [
    { n: 0, value_sats: 0, type: "nulldata", address: null, scriptpubkey: v0.op_return_hex },
    { n: 1, value_sats: 5000, type: "witness_v0_keyhash", address: "tb1qexample", scriptpubkey: p2wpkhScript },
  ],
  [{ vout: 0, class: "C (OP_RETURN)", payload: apiPayloadHex, tx_version: 0, tx_type: 200 }],
);
const apiAnchor = DV.anchorFromApiTx(actualGood);
check("actual API shape: anchor found (was NOT AN ANCHOR)", !!apiAnchor);
eq("actual API shape: MATCH", DV.verifyAnchor(apiAnchor, fh, salt, 1), "MATCH");
eq("actual API shape: modified file -> MISMATCH",
  DV.verifyAnchor(apiAnchor, DV.sha256Bytes(new TextEncoder().encode("tampered")), salt, 1), "MISMATCH");
eq("actual API shape: wrong salt -> MISMATCH", DV.verifyAnchor(apiAnchor, fh, new Uint8Array(32).fill(7), 1), "MISMATCH");
// Anchor recoverable from the omni payload objects alone (no output scripts).
const payloadOnly = actualApiTx([], [{ vout: 0, class: "C (OP_RETURN)", payload: apiPayloadHex, tx_version: 0, tx_type: 200 }]);
eq("actual API shape: payload-object only -> MATCH", DV.verifyAnchor(DV.anchorFromApiTx(payloadOnly), fh, salt, 1), "MATCH");
// Non-anchor in the actual shape.
const actualNonAnchor = actualApiTx(
  [{ n: 0, value_sats: 5000, type: "witness_v0_keyhash", address: "tb1qexample", scriptpubkey: p2wpkhScript }],
  [],
);
check("actual API shape: non-anchor -> no anchor", DV.anchorFromApiTx(actualNonAnchor) === null);
eq("actual API shape: non-anchor -> NOT AN ANCHOR", DV.verifyAnchor(DV.anchorFromApiTx(actualNonAnchor), fh, salt, 1), "NOT AN ANCHOR");
// Omni payload with a non-DCAN type must not be re-wrapped as type 200.
const wrongType = actualApiTx([], [{ vout: 0, class: "C (OP_RETURN)", payload: "00000000" + v0.dcan_hex, tx_version: 0, tx_type: 0 }]);
eq("actual API shape: non-200 omni type -> NOT AN ANCHOR", DV.verifyAnchor(DV.anchorFromApiTx(wrongType), fh, salt, 1), "NOT AN ANCHOR");
// Truncated OP_RETURN ahead of a valid output must not abort the search.
const truncThenGood = actualApiTx(
  [
    { n: 0, value_sats: 0, type: "nulldata", address: null, scriptpubkey: DV.bytesToHex(goodScript.subarray(0, 40)) },
    { n: 1, value_sats: 0, type: "nulldata", address: null, scriptpubkey: v0.op_return_hex },
  ],
  [],
);
eq("actual API shape: truncated then valid -> MATCH", DV.verifyAnchor(DV.anchorFromApiTx(truncThenGood), fh, salt, 1), "MATCH");
// Different profile via the actual shape.
const otherApiAnchor = DV.anchorFromApiTx(actualApiTx(
  [{ n: 0, value_sats: 0, type: "nulldata", address: null, scriptpubkey: DV.bytesToHex(DV.wrapClassC(otherDcan)) }], []));
eq("actual API shape: wrong profile -> WRONG PROFILE", DV.verifyAnchor(otherApiAnchor, fh, salt, 1), "WRONG PROFILE");
// Preserved legacy formats.
eq("legacy raw_hex still works", DV.verifyAnchor(DV.anchorFromApiTx({ raw_hex: goodTx }), fh, salt, 1), "MATCH");
eq("legacy scriptPubKey.hex still works",
  DV.verifyAnchor(DV.anchorFromApiTx({ vout: [{ scriptPubKey: { hex: v0.op_return_hex } }] }), fh, salt, 1), "MATCH");
eq("legacy script_hex still works",
  DV.verifyAnchor(DV.anchorFromApiTx({ outputs: [{ script_hex: v0.op_return_hex }] }), fh, salt, 1), "MATCH");
eq("legacy string omni payload still works",
  DV.verifyAnchor(DV.anchorFromApiTx({ mastercoin: { omni_class_c_payloads: [apiPayloadHex] } }), fh, salt, 1), "MATCH");
eq("legacy payload_hex object still works",
  DV.verifyAnchor(DV.anchorFromApiTx({ mastercoin: { omni_class_c_payloads: [{ payload_hex: apiPayloadHex }] } }), fh, salt, 1), "MATCH");
// Malformed input: no uncaught errors, no anchor.
for (const [name, bad] of [
  ["null", null], ["non-object", "junk"], ["empty object", {}],
  ["outputs not array", { outputs: "nope" }],
  ["bad output hex", { outputs: [{ scriptpubkey: "zz" }, { scriptpubkey: 42 }, null] }],
  ["bad payloads", { mastercoin: { omni_class_c_payloads: [{ payload: "zz" }, { payload: 42 }, null, 7] } }],
  ["mastercoin not object", { mastercoin: "nope", outputs: [] }],
  ["bad raw hex falls through", { raw_hex: "zz", outputs: [{ scriptpubkey: v0.op_return_hex }] }],
]) {
  let outcome;
  try { outcome = DV.verifyAnchor(DV.anchorFromApiTx(bad), fh, salt, 1); }
  catch { outcome = "THREW"; }
  eq(`malformed (${name})`, outcome, name === "bad raw hex falls through" ? "MATCH" : "NOT AN ANCHOR");
  check(`malformed (${name}): scriptsFromApiTx returns array`, Array.isArray(DV.scriptsFromApiTx(bad)));
}

// --- Attack tests: Gemini B-1/B-2/B-3 + NB-1 (fail before fix) ---
function outcomeFromTxHex(hex) {
  try { return DV.verifyAnchor(DV.anchorFromTxHex(hex), fh, salt, 1); }
  catch { return "NOT AN ANCHOR"; }
}
function omniScript(payloadBytes) {
  const pushed = Buffer.concat([Buffer.from("omni"), Buffer.from(payloadBytes)]);
  return Buffer.concat([Buffer.from([0x6a, pushed.length]), pushed]);
}
// B-1: 71B headerless "omni"||DCAN script, verifier payload is raw DCAN.
const headerlessScript = Buffer.concat([Buffer.from([0x6a, 0x45]), Buffer.from("omni"), Buffer.from(v0.dcan_hex, "hex")]);
const headerlessTx = actualApiTx(
  [{ n: 0, value_sats: 0, type: "nulldata", address: null, scriptpubkey: headerlessScript.toString("hex") }],
  [{ vout: 0, class: "C (OP_RETURN)", payload: v0.dcan_hex, tx_version: 17475, tx_type: 16718 }]);
eq("B-1 headerless omni||DCAN via API -> NOT AN ANCHOR", DV.verifyAnchor(DV.anchorFromApiTx(headerlessTx), fh, salt, 1), "NOT AN ANCHOR");
// B-1: 77B "XXomni" non-Omni OP_RETURN, verifier substring-matches omni.
const xxScript = Buffer.concat([Buffer.from([0x6a, 0x4b]), Buffer.from("XXomni"), Buffer.from(apiPayloadHex, "hex")]);
const xxTx = actualApiTx(
  [{ n: 0, value_sats: 0, type: "nulldata", address: null, scriptpubkey: xxScript.toString("hex") }],
  [{ vout: 0, class: "C (OP_RETURN)", payload: apiPayloadHex, tx_version: 0, tx_type: 200 }]);
eq("B-1 XXomni via API -> NOT AN ANCHOR", DV.verifyAnchor(DV.anchorFromApiTx(xxTx), fh, salt, 1), "NOT AN ANCHOR");
// B-1: payload-only headerless DCAN must not be re-wrapped as Type 200.
eq("B-1 payload-only raw DCAN -> NOT AN ANCHOR",
  DV.verifyAnchor(DV.anchorFromApiTx(actualApiTx([], [{ vout: 0, payload: v0.dcan_hex }])), fh, salt, 1), "NOT AN ANCHOR");
// B-1: correct header bytes but tx_type field says non-200.
eq("B-1 payload tx_type!=200 -> NOT AN ANCHOR",
  DV.verifyAnchor(DV.anchorFromApiTx(actualApiTx([], [{ vout: 0, payload: apiPayloadHex, tx_version: 0, tx_type: 0 }])), fh, salt, 1), "NOT AN ANCHOR");
eq("B-1 payload tx_version!=0 -> NOT AN ANCHOR",
  DV.verifyAnchor(DV.anchorFromApiTx(actualApiTx([], [{ vout: 0, payload: apiPayloadHex, tx_version: 1, tx_type: 200 }])), fh, salt, 1), "NOT AN ANCHOR");
// B-1: entry_count != 1 is not a single-document anchor.
const count2Dcan = DV.encodeDcan(1, 2, DV.hexToBytes(v0.merkle_root), DV.profileDigest());
let count2Outcome;
try { count2Outcome = DV.verifyAnchor(DV.anchorFromScript(DV.wrapClassC(count2Dcan)), fh, salt, 1); }
catch { count2Outcome = "NOT AN ANCHOR"; }
eq("B-1 entry_count=2 script -> NOT AN ANCHOR", count2Outcome, "NOT AN ANCHOR");
eq("B-1 entry_count=2 object -> NOT AN ANCHOR",
  DV.verifyAnchor({ profileDigest: DV.profileDigest(), merkleRoot: DV.hexToBytes(v0.merkle_root), entryCount: 2 }, fh, salt, 1), "NOT AN ANCHOR");
// B-1: Type 0 omni output before DCAN output (Class C concatenation parity).
const type0Script = omniScript(Buffer.concat([Buffer.from("00000000", "hex"), Buffer.alloc(16, 7)]));
eq("B-1 Type0+DCAN raw tx -> NOT AN ANCHOR", outcomeFromTxHex(buildTxHex([type0Script, goodScript])), "NOT AN ANCHOR");
eq("B-1 Type0+DCAN API outputs -> NOT AN ANCHOR",
  DV.verifyAnchor(DV.anchorFromApiTx(actualApiTx([
    { n: 0, scriptpubkey: type0Script.toString("hex") },
    { n: 1, scriptpubkey: v0.op_return_hex }], [])), fh, salt, 1), "NOT AN ANCHOR");
// B-1 positive parity: DCAN split across two omni OP_RETURN outputs concatenates.
const omniPayload = Buffer.from(apiPayloadHex, "hex");
const split1 = omniScript(omniPayload.subarray(0, 30));
const split2 = omniScript(omniPayload.subarray(30));
eq("B-1 split Class C raw tx -> MATCH", outcomeFromTxHex(buildTxHex([split1, split2])), "MATCH");
// B-2: untrusted confirmations must fail closed.
for (const [label, conf] of [["string pending", "pending"], ["object", {}], ["array", [1, 2]], ["bool true", true], ["NaN", NaN], ["string 1", "1"], ["Infinity", Infinity], ["negative", -1]]) {
  eq(`B-2 confirmations ${label} -> NOT CONFIRMED`, DV.verifyAnchor(anchor, fh, salt, conf), "NOT CONFIRMED");
}
eq("B-2 confirmations 1 -> MATCH", DV.verifyAnchor(anchor, fh, salt, 1), "MATCH");
eq("B-2 confirmations 2.5 -> MATCH", DV.verifyAnchor(anchor, fh, salt, 2.5), "MATCH");
// B-3: truncated / trailing-garbage raw tx must not MATCH.
eq("B-3 truncated raw tx -> NOT AN ANCHOR", outcomeFromTxHex(goodTx.slice(0, goodTx.length - 20)), "NOT AN ANCHOR");
eq("B-3 trailing garbage raw tx -> NOT AN ANCHOR", outcomeFromTxHex(goodTx + "00"), "NOT AN ANCHOR");
let txScriptsThrew = false;
try { DV.txOutputScripts(DV.hexToBytes(goodTx.slice(0, 30))); } catch { txScriptsThrew = true; }
check("B-3 txOutputScripts truncated throws", txScriptsThrew);
// B-3 positive: SegWit tx (marker/flag + witness) with anchor verifies.
function buildSegwitTxHex(scripts) {
  const parts = [Buffer.from("02000000", "hex"), Buffer.from([0, 1]), Buffer.from([1]),
    Buffer.from("00".repeat(32) + "ffffffff" + "00" + "ffffffff", "hex"), Buffer.from([scripts.length])];
  for (const s of scripts) { parts.push(Buffer.alloc(8)); parts.push(Buffer.from([s.length])); parts.push(Buffer.from(s)); }
  parts.push(Buffer.from([0])); parts.push(Buffer.from("00000000", "hex"));
  return Buffer.concat(parts).toString("hex");
}
eq("B-3 segwit anchor tx -> MATCH", outcomeFromTxHex(buildSegwitTxHex([goodScript])), "MATCH");
eq("B-3 truncated segwit tx -> NOT AN ANCHOR", outcomeFromTxHex(buildSegwitTxHex([goodScript]).slice(0, -8)), "NOT AN ANCHOR");
// NB-1: app.js must reset the outcome class before early-return errors.
const appSrc = readFileSync(new URL("../app.js", import.meta.url), "utf8");
check("NB-1 app.js resets outcome class on verify errors", appSrc.includes('out.className = "outcome err"'));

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
