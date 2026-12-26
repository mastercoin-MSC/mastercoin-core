import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
await import(path.join(__dirname, "app.js"));

const { verifyL1AnchorHex, evaluatePerpsHalt } = globalThis.__mastercoinUiL1Anchor;

function hexFromBytes(arr) {
  return Buffer.from(arr).toString("hex");
}

function wrapClassCAnyData(payloadBuf) {
  const omni = Buffer.concat([
    Buffer.from("omni", "ascii"),
    Buffer.from([0x00, 0x00, 0x00, 0xc8]),
    payloadBuf,
  ]);
  const pushPrefix =
    omni.length <= 75
      ? Buffer.from([0x6a, omni.length])
      : Buffer.from([0x6a, 0x4c, omni.length]);
  return Buffer.concat([pushPrefix, omni]);
}

test("decodes MCPP1 (76B) with exact BigInt u64 fields and 144-block halt rule", () => {
  const buf = Buffer.alloc(76);
  buf.write("MCPP1", 0, "ascii");
  buf[5] = 1;
  buf.writeBigUInt64BE(42n, 6);
  buf.fill(0xab, 14, 46);
  buf.writeBigUInt64BE(9007199254740993n, 46); // > Number.MAX_SAFE_INTEGER
  buf.writeBigUInt64BE(10000000000n, 54);
  buf.writeBigUInt64BE(500000000n, 62);
  buf.writeUInt32BE(128, 70);
  buf.writeUInt16BE(0, 74);

  const res = verifyL1AnchorHex(buf.toString("hex"), {
    lastAnchorHeight: "900000",
    tipHeight: "900144",
  });
  assert.equal(res.kind, "MCPP1");
  assert.equal(res.epoch, "42");
  assert.equal(res.mark_price_e8, "9007199254740993");
  assert.equal(res.protocol_fee_bps, 0);
  assert.equal(res.halt_status.halted, true);
  assert.equal(res.halt_status.unilateral_force_exit_open, true);
  assert.equal(res.halt_status.reason, "stale_anchor_144_blocks");

  // Non-zero protocol_fee_bps rejected
  const badFee = Buffer.from(buf);
  badFee.writeUInt16BE(1, 74);
  assert.throws(() => verifyL1AnchorHex(badFee.toString("hex")), /protocol_fee_bps/);

  // Active below 144 blocks
  const active = evaluatePerpsHalt(900000, 900143, false);
  assert.equal(active.halted, false);
  assert.equal(active.reason, "active");
});

test("decodes Class C OP_RETURN wrapped MCPR1 (83B exact) and enforces reserves + expiry", () => {
  const payload = Buffer.alloc(72);
  payload.write("MCPR1", 0, "ascii");
  payload[5] = 1;
  payload.writeUInt32BE(31, 6);
  payload.writeBigUInt64BE(7n, 10);
  payload.writeBigUInt64BE(1000000000n, 18);
  payload.writeBigUInt64BE(1050000000n, 26);
  // expiry_unix (u48) = 1_800_000_000
  const exp = 1800000000n;
  for (let i = 0; i < 6; i += 1) {
    payload[34 + i] = Number((exp >> BigInt((5 - i) * 8)) & 0xffn);
  }
  payload.fill(0xcd, 40, 72);

  const script = wrapClassCAnyData(payload);
  assert.equal(script.length, 83);

  const ok = verifyL1AnchorHex(script.toString("hex"), { nowUnix: "1799999999" });
  assert.equal(ok.kind, "MCPR1");
  assert.equal(ok.framing, "class_c_anydata_type_200");
  assert.equal(ok.script_bytes, 83);
  assert.equal(ok.property_id, 31);
  assert.equal(ok.surplus_atomic, "50000000");
  assert.equal(ok.expired, false);

  const expired = verifyL1AnchorHex(script.toString("hex"), { nowUnix: "1800000000" });
  assert.equal(expired.expired, true);

  // Undercollateralized rejected
  const badRes = Buffer.from(payload);
  badRes.writeBigUInt64BE(999999999n, 26);
  assert.throws(() => verifyL1AnchorHex(badRes.toString("hex")), /undercollateralized/);

  // Non-minimal OP_PUSHDATA1 rejected for short payload
  const nonMinimal = Buffer.concat([Buffer.from([0x6a, 0x4c, 73]), Buffer.alloc(73)]);
  assert.throws(() => verifyL1AnchorHex(nonMinimal.toString("hex")), /Non-minimal/);
});

test("decodes Class C OP_RETURN wrapped DCAN (75B) and enforces entry_count bounds", () => {
  const payload = Buffer.alloc(65);
  payload.write("DCAN", 0, "ascii");
  payload[4] = 1;
  payload.writeBigUInt64BE(9n, 5);
  payload.writeUInt32BE(250, 13);
  payload.fill(0x11, 17, 49);
  payload.fill(0x22, 49, 65);

  const script = wrapClassCAnyData(payload);
  assert.equal(script.length, 75);

  const ok = verifyL1AnchorHex(script.toString("hex"));
  assert.equal(ok.kind, "DCAN");
  assert.equal(ok.epoch_seq, "9");
  assert.equal(ok.entry_count, 250);
  assert.equal(ok.merkle_root_hex, "11".repeat(32));
  assert.equal(ok.profile_digest_hex, "22".repeat(16));

  // entry_count = 0 rejected
  const zeroEntries = Buffer.from(payload);
  zeroEntries.writeUInt32BE(0, 13);
  assert.throws(() => verifyL1AnchorHex(zeroEntries.toString("hex")), /entry_count/);
});

test("Commerce UI static XSS and CSP security hygiene holds", () => {
  const html = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
  const js = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");

  assert.match(html, /http-equiv="Content-Security-Policy"/i);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i);
  assert.doesNotMatch(html, /\son(?:click|load|error|submit|input|change)=/i);

  for (const sink of [
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
    "localStorage",
  ]) {
    assert.ok(!js.includes(sink), `app.js must not contain forbidden sink: ${sink}`);
  }
  assert.ok(hexFromBytes([0x6a]) === "6a");
});
