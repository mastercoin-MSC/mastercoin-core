import test from "node:test";
import assert from "node:assert/strict";
import { verifyL1AnchorHex } from "../app.js";

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function buildMcpp1({
  version = 1,
  epoch = 42n,
  stateRootByte = 0xaa,
  markPrice = 95_000_000_000n,
  vaultReserves = 500_000_000n,
  insuranceFund = 25_000_000n,
  accountCount = 128,
  protocolFeeBps = 0,
} = {}) {
  const buf = new Uint8Array(76);
  const view = new DataView(buf.buffer);
  buf.set([0x4d, 0x43, 0x50, 0x50, 0x31], 0); // "MCPP1"
  buf[5] = version;
  view.setBigUint64(6, epoch, false);
  buf.fill(stateRootByte, 14, 46);
  view.setBigUint64(46, markPrice, false);
  view.setBigUint64(54, vaultReserves, false);
  view.setBigUint64(62, insuranceFund, false);
  view.setUint32(70, accountCount, false);
  view.setUint16(74, protocolFeeBps, false);
  return buf;
}

function buildMcpr1({
  version = 1,
  propertyId = 31,
  epoch = 7n,
  l1Circulating = 1_000_000_000n,
  offchainReserves = 1_050_000_000n,
  expiryUnix = 1_800_000_000n,
  digestByte = 0xbb,
} = {}) {
  const buf = new Uint8Array(72);
  const view = new DataView(buf.buffer);
  buf.set([0x4d, 0x43, 0x50, 0x52, 0x31], 0); // "MCPR1"
  buf[5] = version;
  view.setUint32(6, propertyId, false);
  view.setBigUint64(10, epoch, false);
  view.setBigUint64(18, l1Circulating, false);
  view.setBigUint64(26, offchainReserves, false);
  let exp = expiryUnix;
  for (let i = 39; i >= 34; i--) {
    buf[i] = Number(exp & 0xffn);
    exp >>= 8n;
  }
  buf.fill(digestByte, 40, 72);
  return buf;
}

function buildDcan({
  version = 1,
  epochSeq = 9n,
  entryCount = 1024,
  rootByte = 0xcc,
  profileByte = 0xdd,
} = {}) {
  const buf = new Uint8Array(65);
  const view = new DataView(buf.buffer);
  buf.set([0x44, 0x43, 0x41, 0x4e], 0); // "DCAN"
  buf[4] = version;
  view.setBigUint64(5, epochSeq, false);
  view.setUint32(13, entryCount, false);
  buf.fill(rootByte, 17, 49);
  buf.fill(profileByte, 49, 65);
  return buf;
}

function wrapClassCAnydata(body) {
  const pushed = new Uint8Array(8 + body.length);
  pushed.set([0x6f, 0x6d, 0x6e, 0x69, 0x00, 0x00, 0x00, 0xc8], 0);
  pushed.set(body, 8);
  const header = pushed.length <= 75 ? [0x6a, pushed.length] : [0x6a, 0x4c, pushed.length];
  const script = new Uint8Array(header.length + pushed.length);
  script.set(header, 0);
  script.set(pushed, header.length);
  return script;
}

test("PWA verifyL1AnchorHex decodes MCPP1, MCPR1, DCAN and Class C OP_RETURN envelopes", () => {
  const mcpp = verifyL1AnchorHex("0x" + toHex(buildMcpp1()));
  assert.equal(mcpp.ok, true);
  assert.equal(mcpp.result.kind, "MCPP1");
  assert.equal(mcpp.result.epoch, "42");
  assert.equal(mcpp.result.protocol_fee_bps, 0);
  assert.equal(mcpp.result.unwrapped_class_c, false);

  // MCPR1 wrapped in exact 83-byte standard Class C OP_RETURN
  const mcprScript = wrapClassCAnydata(buildMcpr1());
  assert.equal(mcprScript.length, 83);
  const mcpr = verifyL1AnchorHex(toHex(mcprScript));
  assert.equal(mcpr.ok, true);
  assert.equal(mcpr.result.kind, "MCPR1");
  assert.equal(mcpr.result.property_id, 31);
  assert.equal(mcpr.result.reserve_surplus_atomic, "50000000");
  assert.equal(mcpr.result.unwrapped_class_c, true);

  // DCAN wrapped in 75-byte standard Class C OP_RETURN
  const dcanScript = wrapClassCAnydata(buildDcan());
  assert.equal(dcanScript.length, 75);
  const dcan = verifyL1AnchorHex(toHex(dcanScript));
  assert.equal(dcan.ok, true);
  assert.equal(dcan.result.kind, "DCAN");
  assert.equal(dcan.result.entry_count, 1024);
  assert.equal(dcan.result.unwrapped_class_c, true);
});

test("PWA verifyL1AnchorHex fails closed on zero-tollman, solvency, Class C, and hygiene violations", () => {
  const toll = verifyL1AnchorHex(toHex(buildMcpp1({ protocolFeeBps: 1 })));
  assert.equal(toll.ok, false);
  assert.match(toll.error, /zero-tollman/);

  const under = verifyL1AnchorHex(toHex(buildMcpr1({ l1Circulating: 500n, offchainReserves: 499n })));
  assert.equal(under.ok, false);
  assert.match(under.error, /under-collateralized/);

  const badCount = verifyL1AnchorHex(toHex(buildDcan({ entryCount: 50_001 })));
  assert.equal(badCount.ok, false);

  // Non-minimal OP_PUSHDATA1 for 73-byte push rejected
  const nonMin = new Uint8Array([0x6a, 0x4c, 73, 0x6f, 0x6d, 0x6e, 0x69, 0, 0, 0, 0xc8, ...buildDcan()]);
  assert.equal(verifyL1AnchorHex(toHex(nonMin)).ok, false);

  // NUL byte & unknown magic rejected
  assert.equal(verifyL1AnchorHex(toHex(buildDcan()) + "\0").ok, false);
  assert.equal(verifyL1AnchorHex("deadbeef").ok, false);
});
